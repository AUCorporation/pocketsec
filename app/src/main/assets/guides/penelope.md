# Penelope

## Overview
Penelope (`penelope`) is a multi-session reverse shell handler written in Python 3. In authorized CTF labs, it catches incoming sessions, upgrades supported shells automatically, and lets you manage multiple sessions from a single interactive terminal.

## Key Flags
- **`-p <port>` (Listen Port):** TCP port to listen on (default `4444`). Use `1024–65535` in non-root `proot` mode.
- **`-i <ip>` (Bind Interface):** Optional local interface or IP address to bind (e.g., `0.0.0.0` or VPN IP).
- **`-S` (Single Session):** Stops listening for additional connections after the first session connects.
- **`-C` (No Auto-Attach):** Keeps incoming sessions queued instead of attaching automatically.
- **`-U` (Skip Upgrade):** Disables automatic PTY shell upgrades.
- **`-O` (OSCP-Safe Mode):** Disables automated post-connection commands for strict lab/exam rules.
- **`-a` (Show Payloads):** Prints helper payload snippets when the listener starts.

## CTF Scenarios

### 1. Standard Listener (4444)
Matches preset: **Standard Listener (4444)** (`-p 4444 -a`)

Starts a listener on port `4444` and displays helper payloads on startup.

```sh
penelope -p 4444 -a
```

### 2. OSCP-Safe Listener (4444)
Matches preset: **OSCP-Safe Listener (4444)** (`-p 4444 -O -C`)

Starts a strict listener on port `4444` without automatic upgrade commands or auto-attach.

```sh
penelope -p 4444 -O -C
```

## Mobile Detach & Safety Controls

- **`F12` (Detach) Chip:** Inside an attached shell, tap the **`F12`** control chip in the interactive terminal toolbar (sends `\x1b[24~`) to detach safely back to the Penelope prompt without killing your session.
- **Quick Commands:** Use the collapsible **`Quick`** button in the toolbar to run `sessions`, `listeners`, `help`, `exit`, or pre-fill `interact ` with one tap (disabled during hidden password prompts).
- **Security Boundary:** PocketSec exposes listener-only flags for Penelope so sessions remain controlled and explicit.

## Reading Output
- **`Listening for reverse shells`:** Penelope is bound and ready for incoming lab connections.
- **`Got reverse shell`:** A session connected; tap **`F12`** whenever you want to detach back to the main menu.
- **`Address already in use`:** Another process is already bound to that port; pick a free port.
- **`Permission denied`:** Ports below `1024` require root; use `1024–65535` in non-root mode.
