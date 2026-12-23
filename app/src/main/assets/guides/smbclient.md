# smbclient

## Overview
`smbclient` is a command-line SMB/CIFS client for listing and inspecting Windows and Samba network shares. In CTFs, anonymous or guest SMB shares frequently expose notes, backups, or credentials.

## Key Flags
- **`-L <host>` (List Shares):** Lists available SMB shares on the target host.
- **`-N` (No Password):** Attempts an anonymous/null session without prompting for a password (conflicts with `-U`).
- **`-U <user>` (Username):** Authenticates with a specific username (conflicts with `-N`).
- **`-p <port>` (Port):** TCP port for SMB (usually `445` or `139`).

## Common CTF Scenarios

### 1. Anonymous Share List
Matches preset: **Anonymous Share List** (`-N -p 445`)

Attempts a null session on port `445` to discover readable shares.

```sh
smbclient -L 10.10.10.10 -N -p 445
```

### 2. Guest Share List
Matches preset: **Guest Share List** (`-U guest -p 445`)

Tries listing shares using the `guest` username when null sessions are blocked.

```sh
smbclient -L 10.10.10.10 -U guest -p 445
```

## Reading the Output
- **`Disk`:** A browsable file share. Non-default shares (beyond `IPC$`/`ADMIN$`) are high-value targets.
- **`NT_STATUS_ACCESS_DENIED`:** Anonymous or guest access was denied; valid credentials are needed.
- **`NT_STATUS_CONNECTION_REFUSED`:** SMB is not listening on the specified port.
