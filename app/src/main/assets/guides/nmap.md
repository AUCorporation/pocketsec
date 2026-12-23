# Nmap

## Overview
Nmap (Network Mapper) is a network discovery and port scanning tool used to find active hosts, open ports, and running services. In CTF challenges and authorized lab environments, it is typically the first step to map out a target's exposed attack surface.

## Key Flags
- **`-sT` (TCP Connect Scan):** Completes a full TCP handshake on each port. Works **without root** and is the safest default on unrooted Android devices.
- **`-sS` (SYN Stealth Scan):** Sends raw SYN packets without finishing the handshake. Faster and less noisy than `-sT`, but **requires root**.
- **`-O` (OS Detection):** Fingerprints the target's operating system using raw packet probes. **Requires root**.
- **`-sV` (Service Version Detection):** Probes open ports to identify software names and version numbers. Works without root.
- **`-sC` (Default NSE Scripts):** Runs standard, safe scripts to gather extra details like HTTP titles, SSH host keys, or anonymous FTP access.
- **`-p-` (All TCP Ports):** Scans all 65,535 TCP ports instead of just the default top 1,000. **High resource impact** (slower, heavier battery and network use).

## Common CTF Scenarios

### 1. Quick Service Scan
Matches preset: **Quick Service Scan** (`-sT -sV -sC -Pn -T4`)

Best starting point on an unrooted device. Checks the top 1,000 TCP ports, skips ping checks (`-Pn`) in case ICMP is blocked, identifies running services, and runs default scripts.

```sh
nmap -sT -sV -sC -Pn -T4 10.10.10.10
```

### 2. Stealth SYN + OS Detection
Matches preset: **Stealth SYN + OS Detection** (`-sS -O -sV -T3`)

Use on a rooted device when you want faster raw-packet scanning along with an operating system guess and service versions.

```sh
nmap -sS -O -sV -T3 10.10.10.10
```

### 3. Full TCP Port Sweep
Matches preset: **Full TCP Port Sweep** (`-sT -p- -Pn -T4`)

Use when the top 1,000 ports look quiet or you suspect a custom service is running on a high port (for example, `8080`, `9001`, or `31337`). Follow up with `-sV -sC -p <found_ports>` on the ports you discover.

```sh
nmap -sT -p- -Pn -T4 10.10.10.10
```

## Reading the Output
- **`open`:** An application is actively accepting TCP connections or UDP packets on this port. Prioritize these for further enumeration.
- **`closed`:** The host is reachable and replied with a reset (RST), meaning no service is currently listening on that port.
- **`filtered`:** A firewall, filter, or network obstacle dropped the probe, so Nmap cannot tell whether the port is open or closed.
- **`open|filtered`:** Nmap received no response and cannot distinguish between an open port that silently drops probes and a filtered port (common on UDP or firewalled targets).
