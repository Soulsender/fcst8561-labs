import hashlib
import ipaddress
import json
import logging
import nmap
import os
import socket
import struct
from pathlib import Path
from getpass import getpass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_port = 4444
port_range = "4443-4445"
nonce_size = 12
tag_size = 16
max_frame_size = 64 * 1024 + nonce_size + tag_size
frame_header = struct.Struct("!I")
cipher = None
max_targets = 256
allowed_networks = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)


def load_env_file(env_path):
    for line in env_path.read_text(encoding="utf-8").splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue

        name, value = entry.split("=", 1)
        os.environ[name.strip()] = value.strip().strip("\"'")


load_env_file(Path(__file__).with_name("client.env"))


# nmap logging
logging.basicConfig(
    level=logging.INFO,
    format="[%(levelname)s] @ %(asctime)s: %(message)s",
    handlers=[
        logging.FileHandler("client.log", encoding="utf-8"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

def load_cipher():
    key_hex = os.environ.get("FCST_AES_KEY")
    if key_hex is None or len(key_hex) != 64:
        raise RuntimeError("FCST_AES_KEY must contain a 32-byte key encoded as 64 hex characters.")
    try:
        master_key = bytes.fromhex(key_hex)
    except ValueError as error:
        raise RuntimeError("FCST_AES_KEY must be hexadecimal.") from error

    return AESGCM(master_key)


def recv_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Server disconnected while receiving data")
        data.extend(chunk)
    return bytes(data)


def send_frame(sock, payload):
    header = frame_header.pack(len(payload) + nonce_size + tag_size)
    nonce = os.urandom(nonce_size)
    ciphertext = cipher.encrypt(nonce, payload, header)
    sock.sendall(header + nonce + ciphertext)


def recv_frame(sock):
    header = recv_exact(sock, frame_header.size)
    frame_size = frame_header.unpack(header)[0]
    if frame_size < nonce_size + tag_size or frame_size > max_frame_size:
        raise ValueError("Encrypted frame has an invalid size")
    nonce = recv_exact(sock, nonce_size)
    ciphertext = recv_exact(sock, frame_size - nonce_size)
    return cipher.decrypt(nonce, ciphertext, header)


# port scanner
def port_scan():
    print("Enter a private IPv4 network to scan (ex. 192.168.0.0/24)")
    target = input("> ").strip()
    if not target:
        print("A target is required")
        return

    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        print("Invalid network")
        return

    print(f"Scanning {network} for open TCP ports {port_range}...")
    try:
        scanner = nmap.PortScanner()
        scanner.scan(hosts=str(network), ports=port_range, arguments="-n -sT")
    except (nmap.PortScannerError, OSError) as error:
        print(f"Port scan failed: {error}")
        return

    server_host = None
    for host in scanner.all_hosts():
        for protocol in scanner[host].all_protocols():
            for port in sorted(scanner[host][protocol]):
                port_info = scanner[host][protocol][port]
                if port_info.get("state") != "open":
                    continue

                service = port_info.get("name", "unknown")
                logger.info(f"Open port found: {host}:{port}/{protocol} running {service}")
                if protocol == "tcp" and port == server_port and server_host is None:
                    server_host = host

    if server_host is None:
        print(f"No server found on port {server_port} in {network}.")
    else:
        print(f"The forensic server was located at {server_host}:{server_port}")
    return server_host

# authentication process
def authenticate():
    username = input("Username: ")
    password = getpass("Password: ")

    # authentication protocol
    send_frame(client_socket, f"AUTH|{username}|{password}".encode())

    # OTP protocol
    response = recv_frame(client_socket).decode().strip()
    if response == "OTP_REQUIRED":
        otp = input("OTP: ")

        send_frame(client_socket, f"OTP|{otp}".encode())

        response = recv_frame(client_socket).decode().strip()

    if response == "ACCESS_GRANTED":
        return True
    elif response == "ACCESS_DENIED":
        return False
    elif response.startswith("ERROR|"):
        print(response)
    else:
        print("Unexpected server response")


def upload_file():
    prompt = recv_frame(client_socket).decode("utf-8")
    print(prompt)
    file_path = input("File path (blank to cancel): ").strip()
    if not file_path:
        send_frame(client_socket, json.dumps({"cancel": True}).encode("utf-8"))
        print(recv_frame(client_socket).decode("utf-8"))
        return

    try:
        source_file = Path(file_path).open("rb")
    except OSError as error:
        send_frame(client_socket, json.dumps({"cancel": True}).encode("utf-8"))
        recv_frame(client_socket)
        print(f"Could not open file: {error}")
        return

    with source_file:
        source_file.seek(0, 2)
        file_size = source_file.tell()
        source_file.seek(0)

        metadata = json.dumps({
            "filename": Path(file_path).name,
            "size": file_size,
        }).encode("utf-8")
        send_frame(client_socket, metadata)

        response = recv_frame(client_socket)
        if response != b"READY":
            print(response.decode("utf-8"))
            return

        checksum = hashlib.sha256()
        remaining = file_size
        while remaining:
            chunk = source_file.read(min(64 * 1024, remaining))
            if not chunk:
                raise OSError("File changed or ended before the upload completed.")
            send_frame(client_socket, chunk)
            checksum.update(chunk)
            remaining -= len(chunk)
        send_frame(client_socket, checksum.digest())

    print(recv_frame(client_socket).decode("utf-8"))


def check_steganography():
    prompt = recv_frame(client_socket).decode("utf-8")
    print(prompt)
    filename = input("Uploaded PNG filename: ").strip()
    send_frame(client_socket, filename.encode("utf-8"))
    print(recv_frame(client_socket).decode("utf-8"))


try:
    host = port_scan()
    if host is not None:
        cipher = load_cipher()
        client_socket.connect((host, server_port))
        if authenticate():
            while True:
                # show the menu
                menu = recv_frame(client_socket).decode().strip()
                if not menu:
                    break
                print(menu)

                # prompt user
                choice = input("> ").strip()
                is_exit = choice.casefold() == "exit"
                send_frame(client_socket, b"exit" if is_exit else choice.encode())

                response = recv_frame(client_socket).decode("utf-8").strip()
                
                if not response:
                    break
                if response == "UPLOAD":
                    upload_file()
                    continue
                if response == "STEGO":
                    check_steganography()
                    continue
                print(response)
                if is_exit or response.casefold() == "exit":
                    break

# generic conneciton errors
except (OSError, EOFError) as error:
    print(f"Client connection/input error: {error}")
except InvalidTag:
    print("Encrypted data authentication failed; check that FCST_AES_KEY matches the server.")
except RuntimeError as error:
    print(error)
except KeyboardInterrupt:
    print("Client stopped.")
finally:
    try:
        client_socket.close()
    except OSError:
        pass