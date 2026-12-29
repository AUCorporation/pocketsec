# Netcat

## Overview
Netcat (`nc`, OpenBSD variant) is a versatile TCP/UDP networking utility often called the "Swiss Army knife" of networking. Use it to check open ports, grab service banners, test UDP endpoints, or open simple lab listeners.

## Key Flags
- **`[destination] [port]` (Positional):** Alpine uses OpenBSD `nc`, where the target host (optional bind address in Listen Mode) and the target/listen port are passed **positionally**, not with `-p`.
- **`-z` (Zero-I/O Scan):** Tests reachability of a port without sending application payload data (incompatible with `-l`).
- **`-l` (Listen Mode):** Waits for an incoming connection on the positional port. OpenBSD `nc` rejects combining `-l` with `-p` or `-z`.
- **`-p <source_port>` (Source Port, Optional):** Selects the local outgoing source port for client connections. Conflicts with `-l`, and binding source ports below `1024` requires **ROOT** privileges (use `1024–65535` in non-root proot mode).
- **`-v` (Verbose):** Reports connection results and socket errors clearly.
- **`-u` (UDP Mode):** Switches transport from TCP to UDP.
- **`-4` (Force IPv4):** Restricts lookups and connections to IPv4 only. Useful on IPv4-only mobile or cellular networks to prevent IPv6 (`AAAA`) fallback `Network unreachable` errors.
- **`-w <sec>` (Timeout):** Sets how many seconds Netcat waits for a connect or idle transfer before giving up.

## Common CTF Scenarios

### 1. TCP Port Check
Matches preset: **TCP Port Check** (`-z -v -w 3`, port `80`)

Checks whether a remote TCP port accepts connections without sending data or stalling indefinitely.

```sh
nc -z -v -w 3 scanme.nmap.org 80
```

### 2. UDP Probe
Matches preset: **UDP Probe** (`-z -v -u -w 3`, port `161`)

Sends a quick zero-I/O UDP probe with verbose reporting and a 3-second timeout.

```sh
nc -z -v -u -w 3 10.10.10.10 161
```

### 3. TCP Listener (4444)
Matches preset: **TCP Listener (4444)** (`-l -v`, positional port `4444`, clears target host)

Opens a local verbose TCP listener on port `4444` for authorized lab exercises. Do **not** pass `-p` with `-l` in OpenBSD `nc`—it takes the listen port positionally.

```sh
nc -l -v 4444
```

## Interactive Session Commands

Netcat supports **Interactive Terminal Mode** in PocketSec whenever **Zero-I/O Port Scan (`-z`)** is turned off. Turn on Interactive Terminal Mode before running to talk directly with a remote service or an incoming lab connection over a live PTY.

### 1. Sending a Raw HTTP Request
Connect to a web port (for example `80`) with `-z` disabled and `-v` enabled, then type the request lines manually followed by a **blank line** (press Enter twice at the end):

```text
GET / HTTP/1.1
Host: target

```

Replace `target` with the remote hostname or IP address. The server waits for that trailing blank line before sending back headers and body.

### 2. Interactive TCP Listener
Enable **Listen Mode (`-l`)** and set a positional port such as `4444` (leave the target host empty to bind all interfaces). Because Alpine ships OpenBSD `nc`, the listen port is passed **positionally**, never with `-p`. Once a client connects, anything you type is sent over the socket and incoming data prints live.

### 3. Clean Disconnect
- **`Ctrl+C` (`^C`):** Immediately closes the active connection or stops the listener.
- **`Ctrl+D` (`^D`):** Sends EOF on standard input to close the outgoing stream cleanly.

**Quick Commands:** Use the collapsible **`Quick`** button in the interactive terminal toolbar to send `HELP` immediately or pre-fill raw HTTP request templates like `GET / HTTP/1.1` and `Host: ` (disabled automatically during hidden password prompts).

## Reading the Output
- **`succeeded!`:** The remote TCP or UDP port accepted the probe and is reachable.
- **`Connection refused`:** The host responded, but no service is currently listening on that port.
- **`timed out`:** No reply arrived before `-w` expired; packets may be filtered or dropped by a firewall.
- **`Listening on`:** Netcat is bound and waiting for an incoming connection on the positional port.
