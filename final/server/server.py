import hashlib
import hmac
import json
import logging
import os
import sqlite3
import socket
import struct
from contextlib import closing
from pathlib import Path
from os import listdir
from os.path import isfile, join

import pyotp
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from PIL import Image
from scapy.all import IP, TCP, UDP, ICMP, rdpcap
from collections import defaultdict

host = "127.0.0.1"
port = 4444

password_scrypt_n = 2**14
password_scrypt_r = 8
password_scrypt_p = 1
password_salt_size = 16
password_hash_size = 32

def hash_password(password, salt):
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=password_scrypt_n,
        r=password_scrypt_r,
        p=password_scrypt_p,
        dklen=password_hash_size,
    )

# user database
def load_env_file(env_path):
    for line in env_path.read_text(encoding="utf-8").splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue

        name, value = entry.split("=", 1)
        os.environ[name.strip()] = value.strip().strip("\"'")
load_env_file(Path(__file__).with_name("server.env"))
user_database_path = Path(__file__).with_name("users.sqlite3")

def initialize_user_database():
    username = os.environ.get("USERNAME")
    password = os.environ.get("PASSWORD")
    totp_secret = os.environ.get("TOTP_SECRET")
    configured_values = (username, password, totp_secret)
    if any(value is not None for value in configured_values) and any(
        value is None for value in configured_values
    ):
        raise RuntimeError("USERNAME, PASSWORD, and TOTP_SECRET must all be configured together.")

    with closing(sqlite3.connect(user_database_path)) as connection:
        with connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_salt BLOB NOT NULL,
                    password_hash BLOB NOT NULL,
                    totp_secret TEXT NOT NULL
                )
            """)

            if username is not None:
                existing_user = connection.execute(
                    "SELECT 1 FROM users WHERE username = ?",
                    (username,),
                ).fetchone()
                if existing_user is None:
                    salt = os.urandom(password_salt_size)
                    connection.execute(
                        """
                        INSERT INTO users (username, password_salt, password_hash, totp_secret)
                        VALUES (?, ?, ?, ?)
                        """,
                        (username, salt, hash_password(password, salt), totp_secret),
                    )

            if connection.execute("SELECT 1 FROM users LIMIT 1").fetchone() is None:
                raise RuntimeError(
                    "No users are stored. Configure USERNAME, PASSWORD, and TOTP_SECRET to initialize the database."
                )

def get_user(username):
    with closing(sqlite3.connect(user_database_path)) as connection:
        return connection.execute(
            """
            SELECT password_salt, password_hash, totp_secret
            FROM users
            WHERE username = ?
            """,
            (username,),
        ).fetchone()

initialize_user_database()

# server logging of authentication, errors, and operations
logging.basicConfig(
    level=logging.INFO,
    format="[%(levelname)s] @ %(asctime)s: %(message)s",
    handlers=[
        logging.FileHandler("server.log", encoding="utf-8"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# AESE-GCM encryption
def load_cipher():
    key_hex = os.environ.get("FCST_AES_KEY")
    if key_hex is None or len(key_hex) != 64:
        raise RuntimeError("FCST_AES_KEY must contain a 32-byte key encoded as 64 hex characters.")
    try:
        master_key = bytes.fromhex(key_hex)
    except ValueError as error:
        raise RuntimeError("FCST_AES_KEY must be hexadecimal.") from error

    return AESGCM(master_key)
cipher = load_cipher()

# byte frame boundaries
nonce_size = 12
tag_size = 16
max_frame_size = 64 * 1024 + nonce_size + tag_size
frame_header = struct.Struct("!I")
def recv_exact(client_socket, size):
    data = bytearray()
    while len(data) < size:
        chunk = client_socket.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Client disconnected while receiving data")
        data.extend(chunk)
    return bytes(data)

def send_frame(client_socket, payload):
    header = frame_header.pack(len(payload) + nonce_size + tag_size)
    nonce = os.urandom(nonce_size)
    ciphertext = cipher.encrypt(nonce, payload, header)
    client_socket.sendall(header + nonce + ciphertext)

def recv_frame(client_socket):
    header = recv_exact(client_socket, frame_header.size)
    frame_size = frame_header.unpack(header)[0]
    if frame_size < nonce_size + tag_size or frame_size > max_frame_size:
        raise ValueError("Encrypted frame has an invalid size")
    nonce = recv_exact(client_socket, nonce_size)
    ciphertext = recv_exact(client_socket, frame_size - nonce_size)
    return cipher.decrypt(nonce, ciphertext, header)


# authentication process
def authenticate(client_socket):
    message = recv_frame(client_socket).decode().strip()
    # disconnection during auth
    if not message:
        logger.info("Client disconnected during authentication")
        return False

    # authentication protocol
    parts = message.split("|")
    if len(parts) != 3 or parts[0] != "AUTH":
        send_frame(client_socket, b"ERROR|Invalid authentication request")
        logger.error("Unknown authentication mechanism")
        return False

    username = parts[1]
    password = parts[2]

    # lookup username and password
    user = get_user(username)
    if user is None:
        send_frame(client_socket, b"ACCESS_DENIED")
        logger.warning("Access denied to user")
        return False
    password_salt, password_hash, totp_secret = user
    password_attempt_hash = hash_password(password, password_salt)
    if not hmac.compare_digest(password_attempt_hash, password_hash):
        send_frame(client_socket, b"ACCESS_DENIED")
        logger.warning("Access denied to user")
        return False

    send_frame(client_socket, b"OTP_REQUIRED")

    # disconnection during OTP auth
    message = recv_frame(client_socket).decode().strip()
    if not message:
        logger.info("Client disconnected during OTP verification")
        return False

    # OTP protocol
    parts = message.split("|")
    if len(parts) != 2 or parts[0] != "OTP":
        send_frame(client_socket, b"ERROR|Invalid OTP request")
        logger.error("Invalid OTP request")
        return False
    otp = parts[1]
    totp = pyotp.TOTP(totp_secret)

    # OTP auth
    if totp.verify(otp):
        send_frame(client_socket, b"ACCESS_GRANTED")
        logger.info("Access granted to user")
        return True
    else:
        send_frame(client_socket, b"ACCESS_DENIED")
        logger.warning("Access denied to user")
        return False

# the menu for the interface selection
def menu(client_socket):
    send_frame(client_socket, """
    Choices:
    [0] - Upload image
    [1] - Analyze image
    Type [exit] to quit
    """.encode())
    message = recv_frame(client_socket).decode().strip()
    if not message:
        return None
    message = message.casefold()

    if message == "0":
        logger.info("Upload selected")
        send_frame(client_socket, b"UPLOAD")
        upload(client_socket)
        return True

    elif message == "1":
        logger.info("Steganography check selected")
        send_frame(client_socket, b"STEGO")
        check_steganography(client_socket)
        return True
    
    # quit the program
    elif message == "exit" or message == "n":
        logger.info("Stopping server service...")
        send_frame(client_socket, b"EXIT")
        return True
    
    # errors
    else:
        logger.error("Invalid error selected")
        send_frame(client_socket, b"ERROR|Invalid option")
        return True

# uploaded files
upload_directory = Path(__file__).resolve().parent / "uploads"
def upload(client_socket):
    send_frame(
        client_socket,
        b"Select a file on the client to upload (leave blank to cancel)."
    )

    metadata = json.loads(recv_frame(client_socket).decode("utf-8"))
    if metadata.get("cancel") is True:
        send_frame(client_socket, b"Upload canceled.")
        return

    filename = metadata["filename"]
    file_size = metadata["size"]
    filename = Path(filename.replace("\\", "/")).name
    if filename in ("", ".", ".."):
        filename = "uploaded_file"

    try:
        upload_directory.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        send_frame(client_socket, f"Upload failed: {error}".encode("utf-8"))
        return

    destination = upload_directory / filename
    file_created = False
    checksum = hashlib.sha256()
    try:
        with destination.open("wb") as output_file:
            file_created = True
            send_frame(client_socket, b"READY")
            remaining = file_size
            while remaining:
                chunk = recv_frame(client_socket)
                if not chunk or len(chunk) > remaining:
                    raise ValueError("Uploaded data does not match the declared file size")
                output_file.write(chunk)
                checksum.update(chunk)
                remaining -= len(chunk)
        received_checksum = recv_frame(client_socket)
    except (ConnectionError, InvalidTag, ValueError):
        if file_created:
            destination.unlink(missing_ok=True)
        raise
    except OSError as error:
        if file_created:
            destination.unlink(missing_ok=True)
        send_frame(client_socket, f"Upload failed: {error}".encode("utf-8"))
        return

    if not hmac.compare_digest(checksum.digest(), received_checksum):
        destination.unlink(missing_ok=True)
        send_frame(client_socket, b"Upload failed: SHA-256 checksum mismatch.")
        return

    send_frame(
        client_socket,
        f"Upload complete: SHA-256 verified for {filename} ({checksum.hexdigest()}).".encode("utf-8")
    )
    logger.info(f"Received uploaded file {filename} ({file_size} bytes)")

def get_LSB(value):
    return value & 1

def check_steganography(client_socket):
    send_frame(client_socket, f"""
    Enter the file you want to analyse.
    Files available: {listdir(upload_directory)}
    """.encode())
    requested_name = recv_frame(client_socket).decode("utf-8").strip()
    filename = Path(requested_name.replace("\\", "/")).name
    image_path = upload_directory / filename

    with Image.open(image_path) as image:
        rgb = image.convert("RGB").tobytes()

    out = bytearray()
    for i in range(0, len(rgb) - 8, 9):
        group = rgb[i:i + 9]
        out.append(int("".join(str(get_LSB(v)) for v in group[:8]), 2))
        if get_LSB(group[8]) == 1:
            message = out.decode("utf-8")
            send_frame(client_socket, message.encode("utf-8"))
            return
        if len(out) > 100000:
            break
    send_frame(client_socket, b"No terminated hidden message was found.")


#
# main logic
#

server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

try:
    server_socket.bind((host, port))
    server_socket.listen(5)
except OSError as error:
    logger.critical(f"Could not start server on {host}:{port}")
    server_socket.close()
    raise SystemExit(1)

print(f"Server listening on {host}:{port}")
logger.info("Server started")

server_running = True
try:
    while server_running:
        try:
            client_socket, address = server_socket.accept()
        except OSError as error:
            logger.error("Could not accept client connection")
            break

        logger.info(f"Client connected from {address}")

        try:
            if authenticate(client_socket):
                logger.info("User successfully authenticated")
                # menu reselection after previous selection
                while True:
                    menu_result = menu(client_socket)
                    if menu_result is False:
                        server_running = False
                        break
                    if menu_result is None:
                        break
            else:
                logger.warning("Failed authentication")

        except Exception as error:
            logger.exception(f"Error while handling client {address}")
            try:
                send_frame(client_socket, f"ERROR|{error}".encode())
            except OSError:
                logger.debug(f"Could not send error to disconnected client {address}")
        finally:
            client_socket.close()

except KeyboardInterrupt:
    logger.info("Server stopped by operator")

finally:
    server_socket.close()
    logger.info("Server socket closed")
