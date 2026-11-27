
# Setup

### Generate certificate and key for TLS
```bash
openssl req -x509 -newkey rsa:3072 -nodes \
-keyout server.key \
-out server.crt -days 365 \
-subj "/CN=FCST8561 Server" \
-addext "basicConstraints=critical,CA:TRUE"
```
Be sure to copy the `server.crt` certificate to the client.

### User database
- `username`
- `password_salt`
- `password_hash`
- `totp_secret`

### Login
- Username: `user`
- Password: `password`
- TOTP: `PQE6UTKFIXGA`
