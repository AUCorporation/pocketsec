# Nmap

## Overview
Nmap (Network Mapper) is a network discovery and port scanning tool used to find active hosts, open ports, and running services. On Android 10+ under `proot` (fake UID 0), **Non-Root Compatibility Mode** (`--unprivileged` + `-Pn`) is enabled by default so Nmap uses standard TCP sockets instead of blocked raw route-table queries.

## Key Flags
- **`--unprivileged` (Non-Root Compatibility Mode):** Default **ON** in PocketSec. Forces standard TCP connect sockets and bypasses Android `/proc/net/route` queries under `proot`.
- **`-Pn` (Skip Host Discovery):** Default **ON**. Treats targets as online without sending ICMP/ARP ping probes that fail without root or when blocked by firewalls.
- **`-sT` (TCP Connect Scan):** Completes a full TCP handshake on each port. Works **without root** and pairs with `--unprivileged`.
- **`-n` (Disable Reverse DNS):** Skips reverse DNS lookups to make scans noticeably faster on mobile networks.
- **`-sS` / `-O` (SYN Scan / OS Detection):** Raw-packet scans that **require real root** (conflicts with `--unprivileged`).
- **`-e <iface>` (Network Interface):** Root-only interface override (e.g., `wlan0`, `tun0`) for Android policy routing.
- **`-p-` (All TCP Ports):** Scans all 65,535 TCP ports (**high resource impact**).

## Common CTF Scenarios

### 1. Quick CTF Scan
Matches preset: **Quick CTF Scan** (`--unprivileged -sT -Pn -n -sV -sC -T4`)

Best default on unrooted Android devices. Uses `--unprivileged` and `-Pn` to avoid `Failed to determine route`, disables reverse DNS (`-n`), detects service versions (`-sV`), and runs default NSE scripts (`-sC`).

```sh
nmap --unprivileged -sT -Pn -n -sV -sC -T4 10.10.10.10
```

### 2. Web Ports Only
Matches preset: **Web Ports Only** (`--unprivileged -sT -Pn -n -p 80,443,8080,8443 -T4`)

Fast check targeting common HTTP/HTTPS web ports without wasting battery on all 1,000 default ports.

```sh
nmap --unprivileged -sT -Pn -n -p 80,443,8080,8443 -T4 10.10.10.10
```

### 3. Deep Root SYN + OS Scan
Matches preset: **Deep Root SYN + OS Scan** (`-sS -O -sV -T3`)

Use **only on a rooted device** with Root Mode enabled (`--unprivileged` off). Performs raw SYN scanning with operating system fingerprinting and service version detection. Add `-e wlan0` (or `tun0` for VPN) if policy routing confuses interface selection.

```sh
nmap -sS -O -sV -T3 10.10.10.10
```

### 4. Full TCP Port Sweep
Matches preset: **Full TCP Port Sweep** (`--unprivileged -sT -Pn -p- -T4`)

Sweeps all 65,535 TCP ports in non-root compatibility mode to uncover hidden services on high ports. Follow up with `-sV -sC -p <found_ports>`.

```sh
nmap --unprivileged -sT -Pn -p- -T4 10.10.10.10
```

## Visual Explorer Mode

After a scan finishes, use the output view toggle to switch between **Explorer** (**Visual Summary**) and **Raw Output**:

- **Visual Summary:** Parses Nmap XML output into clean **Host / Port / Service** cards showing each host's status, open port numbers, protocol, service name, and detected version.
- **One-Tap Handoff (`Send to…`):** From any open port card, tap **Send to…** to pre-fill the target host and port directly in the right follow-up tool: **`ssh`**, **`nikto`**, **`ffuf`**, **`sslscan`**, **`netcat`**, or **`searchsploit`**.
- **Raw Output:** Switch back anytime to review NSE script details, timing lines, and diagnostic messages in full.

## Reading the Output
- **`Failed to determine route`:** Android 10+ SELinux blocks route-table reads under `proot` fake UID 0. Keep **Non-Root Compatibility Mode** (`--unprivileged`) enabled in proot mode, or pass `-e wlan0` in Root mode.
- **`open`:** An application is actively accepting TCP connections on this port. Prioritize these for further enumeration.
- **`closed`:** The host is reachable and replied with a reset (RST), meaning no service is currently listening on that port.
- **`filtered`:** A firewall, filter, or network obstacle dropped the probe, so Nmap cannot tell whether the port is open or closed.
- **`open|filtered`:** No response was received and Nmap cannot distinguish between an open port silently dropping probes and a filtered port.
- **`Host seems down`:** Ping discovery failed or ICMP is blocked; ensure `-Pn` is enabled.
- **`Service Info`:** Summary of OS, hostname, and software clues returned by `-sV` and `-sC`.
