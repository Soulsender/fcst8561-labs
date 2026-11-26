import hashlib
import hmac
import json
import logging
import os
import socket
import struct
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

# user database
def load_env_file(env_path):
    for line in env_path.read_text(encoding="utf-8").splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue

        name, value = entry.split("=", 1)
        os.environ[name.strip()] = value.strip().strip("\"'")
load_env_file(Path(__file__).with_name("server.env"))
users = {
    os.environ.get("USERNAME"): {
        "password_hash": hashlib.sha256(os.environ.get("PASSWORD").encode()).hexdigest(),
        "totp_secret": os.environ.get("TOTP_SECRET")
    }
}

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
    password_hash = hashlib.sha256(password.encode()).hexdigest()

    # lookup username and password
    if username not in users:
        send_frame(client_socket, b"ACCESS_DENIED")
        logger.warning("Access denied to user")
        return False
    if password_hash != users[username]["password_hash"]:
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
    totp = pyotp.TOTP(users[username]["totp_secret"])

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


def extract_hidden_message(image_path):
    with Image.open(image_path) as image:
        if image.format != "PNG":
            raise ValueError("Selected image is not a PNG.")
        rgba_image = image.convert("RGBA")
        pixels = iter(rgba_image.getdata())

        message = []
        while True:
            first_pixel = next(pixels, None)
            second_pixel = next(pixels, None)
            if first_pixel is None or second_pixel is None:
                break
            bits = "".join(
                str(channel & 1)
                for pixel in (first_pixel, second_pixel)
                for channel in pixel
            )
            value = int(bits, 2)
            if value == 0:
                break
            message.append(chr(value))

        return "".join(message)

def check_steganography(client_socket):
    msg = f"""
    Enter the file you want to analyse.
    Files available: {listdir(upload_directory)}
    """.encode()
    send_frame(client_socket, msg)
    requested_name = recv_frame(client_socket).decode("utf-8").strip()
    filename = Path(requested_name.replace("\\", "/")).name
    image_path = upload_directory / filename

    if image_path.suffix.lower() != ".png":
        send_frame(client_socket, b"Choose a PNG file from the server's uploads.")
        return

    try:
        message = extract_hidden_message(image_path)
    except (OSError, ValueError) as error:
        send_frame(client_socket, f"Could not read PNG: {error}".encode("utf-8"))
        return

    if not message.endswith("The Architect"):
        send_frame(client_socket, b"No hidden message ending with 'The Architect' was found.")
        return

    message_path = image_path.with_name(f"{image_path.stem}_message.txt")
    try:
        message_path.write_text(message, encoding="utf-8")
    except OSError as error:
        send_frame(client_socket, f"Could not export message: {error}".encode("utf-8"))
        return

    send_frame(client_socket, f"Hidden message exported to {message_path.name}.".encode("utf-8"))
    logger.info("Extracted hidden message from %s to %s", filename, message_path.name)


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
