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

## Interactive Session Commands

PocketSec runs `ssh` in interactive PTY mode so you can answer prompts, type commands directly, and use terminal shortcuts:

### 1. First-Connect Host Key Verification
On the first connection to a new host, OpenSSH displays the server's key fingerprint and asks whether to continue connecting. Verify the fingerprint matches your lab target, then type `yes` and press Enter to save it to `~/.ssh/known_hosts`.

### 2. Common Post-Login Checks
Once logged into the remote shell, these quick commands orient your session:
- **`id` / `whoami`:** Confirm your current user account and group memberships.
- **`pwd` / `ls -la`:** Check the working directory and list hidden files.
- **`uname -a`:** Inspect the kernel version and system architecture.
- **`ip a`:** View network interfaces and assigned IP addresses.
- **`ss -tulpn`:** List listening TCP/UDP ports (and owning processes if permitted).

### 3. Session Control & Clean Disconnect
- **`exit` or `Ctrl+D`:** Close the remote shell cleanly.
- **`Ctrl+C`:** Interrupt the currently running remote command without exiting SSH.
- **`~.` escape sequence:** Press **Enter**, then type `~.` to forcefully disconnect a frozen or unresponsive SSH session.
- **Top-left Back / Terminate button (or Stop icon):** Immediately terminates the interactive SSH session inside PocketSec and returns to the launcher.

**Quick Commands:** Use the collapsible **`Quick`** button in the interactive terminal toolbar to run common post-login commands or pre-fill templates with one tap (disabled automatically during hidden password prompts).

## Reading the Output
- **`Permission denied`:** Authentication failed; verify username, password, or offered keys with `-v`.
- **`Connection refused`:** SSH is not listening on the selected port.
- **`Authentications that can continue`:** Shows which auth methods the server accepts (e.g., `publickey`, `password`).
