import hashlib
import ipaddress
import json
import logging
import nmap
import os
import socket
import ssl
import struct
from pathlib import Path
from getpass import getpass

client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server_port = 4444
port_range = "4443-4445"
max_frame_size = 64 * 1024
frame_header = struct.Struct("!I")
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

def recv_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Server disconnected while receiving data")
        data.extend(chunk)
    return bytes(data)


def send_frame(sock, payload):
    header = frame_header.pack(len(payload))
    sock.sendall(header + payload)


def recv_frame(sock):
    header = recv_exact(sock, frame_header.size)
    frame_size = frame_header.unpack(header)[0]
    if frame_size > max_frame_size:
        raise ValueError("Frame has an invalid size")
    return recv_exact(sock, frame_size)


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
    tls_context = ssl.create_default_context(
        cafile=str(Path(__file__).with_name("server.crt"))
    )
    tls_context.check_hostname = False
    tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
    host = port_scan()
    if host is not None:
        client_socket.connect((host, server_port))
        client_socket = tls_context.wrap_socket(client_socket)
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
except ssl.SSLCertVerificationError as error:
    print(f"TLS certificate verification failed: {error}")
except (OSError, EOFError) as error:
    print(f"Client connection/input error: {error}")
except RuntimeError as error:
    print(error)
except KeyboardInterrupt:
    print("Client stopped.")
finally:
    try:
        client_socket.close()
    except OSError:
        pass