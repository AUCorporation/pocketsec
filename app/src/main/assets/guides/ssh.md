# SSH Client

## Overview
The OpenSSH client (`ssh`) provides encrypted remote shell access to Linux and Unix lab hosts. It is commonly used once you recover a username, password, or SSH private key during a CTF.

## Key Flags
- **`-l <user>` (Username):** Remote login username.
- **`-p <port>` (Port):** Non-standard SSH port (default `22`).
- **`-v` (Verbose):** Displays handshake, key exchange, and authentication debug messages.
- **`-N` (No Command):** Connects without starting a remote shell.
- **`-C` (Compression):** Compresses session data to save mobile bandwidth.

## Common CTF Scenarios

### 1. Standard Login (Port 22)
Matches preset: **Standard Login (Port 22)** (`-p 22 -C`)

Connects on the default port with compression enabled for smoother mobile sessions.

```sh
ssh -p 22 -C 10.10.10.10
```

### 2. Verbose Auth Debug
Matches preset: **Verbose Auth Debug** (`-p 22 -v`)

Prints detailed authentication logs when diagnosing why a login or key is rejected.

```sh
ssh -p 22 -v 10.10.10.10
```

## Reading the Output
- **`Permission denied`:** Authentication failed; verify username, password, or offered keys with `-v`.
- **`Connection refused`:** SSH is not listening on the selected port.
- **`Authentications that can continue`:** Shows which auth methods the server accepts (e.g., `publickey`, `password`).
