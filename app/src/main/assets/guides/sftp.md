# SFTP Client

## Overview
The OpenSSH SFTP client (`sftp`) browses and transfers files securely over an encrypted SSH channel. In CTF labs, it is useful when you have SSH credentials or a private key and want to inspect remote directories or download artifacts safely.

## Key Flags
- **`<host>` (Positional):** Remote SSH/SFTP server IP address or hostname.
- **`-oUser=<user>` (Username):** Login username on the remote server.
- **`-P <port>` (Port):** Remote SSH/SFTP port (default `22`).
- **`-i <key>` (Identity File):** Optional SSH private key staged ephemerally via **Pick File**.
- **`-C` (Compression):** Compresses traffic for faster transfers on slow mobile networks.
- **`-v` (Verbose):** Displays SSH handshake and authentication debug output.

## Common CTF Scenarios

### 1. Standard SFTP (Port 22)
Matches preset: **Standard SFTP (Port 22)** (`-P 22 -C`)

Connects on the default port with compression enabled.

```sh
sftp -P 22 -C 10.10.10.10
```

### 2. Verbose Auth Debug
Matches preset: **Verbose Auth Debug** (`-P 22 -v`)

Shows offered keys and authentication errors when troubleshooting access.

```sh
sftp -P 22 -v 10.10.10.10
```

## Interactive Terminal & Visual Explorer

- **Batch Mode vs Interactive Password Mode:** In Standard **File Explorer**, bounded **25 MiB SAF downloads/uploads**, **Create Directory…**, and **Delete** operations, you can authenticate with either an SSH private key (`-i`) or an optional memory-only password entered in the **Session Credentials** card. That password is staged via a confined, temporary owner-only (`0600`) sidecar file and an `SSH_ASKPASS_REQUIRE=force` helper—never placed in `argv`, Live Command Preview, or saved logs—and is deleted immediately after execution. For 2FA, `keyboard-interactive` authentication, or manual first-connect host-key verification, enable **Interactive Terminal Mode**.
- **Explorer Mode:** Browse remote directories visually and use:
  - **Save to Device…:** Bounded download (up to 25 MiB) via Android SAF.
  - **Upload File…:** Bounded upload (up to 25 MiB) via Android SAF, staged in a temporary `0600` file that is deleted immediately after transfer, supporting SSH key (`-i`) or memory-only **Session Credentials** password via `SSH_ASKPASS`.
  - **Create Directory…:** Single-level `mkdir` in the current remote directory with strict single-segment name validation, supporting `-i` or memory-only **Session Credentials** password via `SSH_ASKPASS`, refreshing the directory automatically on success.
  - **Delete:** Confirmation-gated, non-recursive removal (`rm` for files and symlinks without following targets; `rmdir` for empty directories only), refreshing the directory automatically on success.
  - **Save Log** always exports the full raw output.
- **Interactive Terminal Mode:** Opens a live `sftp>` PTY session (`ls -la`, `pwd`, `cd <dir>`, `get <file>`, `lpwd`, `exit`).

**Quick Commands:** Use the collapsible **`Quick`** button in the interactive terminal toolbar to run directory commands immediately or pre-fill templates like `cd ` and `get ` (disabled during hidden password prompts).

## Reading the Output
- **`Connected to`:** Authentication succeeded and the SFTP session is open.
- **`Permission denied`:** Verify username, password, or private key permissions with `-v`.
- **`Connection refused`:** SSH/SFTP is not listening on the selected port.
- **`Host key verification failed`:** The server key changed or is not yet trusted in `known_hosts`.
