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

## Interactive Terminal & Visual Explorer

PocketSec keeps SMB credentials off the command line and offers three ways to inspect shares:

- **Ephemeral Credentials:** Any username, password, or domain is written only to an owner-only (`0600`) temporary `-A` authentication file that is deleted immediately after execution. Anonymous (`-N`) null sessions do not create an auth file.
- **Explorer Mode:** Navigate **Shares** → **`<share>`** → **`<dir>`** visually:
  - **Save to Device…:** One-tap bounded download through Android's Storage Access Framework (SAF).
  - **Upload File…:** Inside a selected share (`<share>` → `<dir>`), bounded upload (up to 25 MiB) via Android SAF, staged in a temporary `0600` file deleted immediately after transfer, using `-N` or the temporary `0600` `-A` auth file.
  - **Create Directory…:** Inside a selected share (`<share>` → `<dir>`), single-level `mkdir` with strict single-segment name validation using `-N` or the temporary `0600` `-A` auth file (unavailable at the top-level share list), refreshing the directory automatically on success.
  - **Delete:** Confirmation-gated, non-recursive removal (`del` for files; `rmdir` for empty directories only, unavailable at the top-level share list), refreshing the directory automatically on success.
- **Raw Output:** Inspect the full original `smbclient` output; **Save Log** always exports the complete raw log.
- **Interactive Terminal Mode:** Opens a live `smb: \>` PTY session directly on a target share.

### Core Interactive Session Commands
- **`ls`:** Lists files and subdirectories in the current share path.
- **`cd <dir>`:** Changes into a subdirectory (use `cd ..` to go up).
- **`pwd`:** Prints the current remote directory path.
- **`get <file>`:** Downloads a file to the current local working directory.
- **`more <file>`:** Views a short text file inline without leaving the session.
- **`exit` or `quit`:** Closes the interactive SMB session cleanly.

**Quick Commands:** Use the collapsible **`Quick`** button in the interactive terminal toolbar to run share commands immediately or pre-fill templates like `cd ` and `get ` (disabled automatically during hidden password prompts).

## Reading the Output
- **`Disk`:** A browsable file share. Non-default shares (beyond `IPC$`/`ADMIN$`) are high-value targets.
- **`NT_STATUS_ACCESS_DENIED`:** Anonymous or guest access was denied; valid credentials are needed.
- **`NT_STATUS_CONNECTION_REFUSED`:** SMB is not listening on the specified port.
