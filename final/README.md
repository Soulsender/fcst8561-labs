
# Setup

### Install the requirements
```bash
pip install -r requirements.txt
```

### Generate certificate and key for TLS
```bash
openssl req -x509 -newkey rsa:3072 -nodes \
-keyout server.key \
-out server.crt -days 365 \
-subj "/CN=FCST8561 Server" \
-addext "basicConstraints=critical,CA:TRUE"
```
Copy the `server.crt` certificate to the client directory (`/final/client/`).
Copy the `server.crt` certificate and the private key `server.key` to the server directory (`/final/server/`) 

### User database fields
Database should be at `/final/server/`
- `username`
- `password_salt`
- `password_hash`
- `totp_secret`

### Login
- Username: `user`
- Password: `password`
- TOTP: `PQE6UTKFIXGA`

### Network
The client and server programs need to run on the same local network to connect.
