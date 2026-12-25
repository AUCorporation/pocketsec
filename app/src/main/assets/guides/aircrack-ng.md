# Aircrack-ng

## Overview
Aircrack-ng (`aircrack-ng`) audits Wi-Fi security by recovering WEP keys or testing WPA/WPA2-PSK passphrases against captured handshake files. Built-in Android Wi-Fi chipsets rarely support raw monitor mode, so PocketSec's `aircrack-ng` module is built for **rootless offline `.cap` / `.pcap` auditing** and wireless CTF challenges.

Tap **Pick File** on **Capture File** to import an auto-cleaned temporary copy under `/work/.ephemeral/`. Tap **Pick File** on **Wordlist** to choose a dictionary from **Saved Wordlists** (`/work/wordlists/user/`).

## Key Flags
- **`[capture_file]` (Positional):** Path to the `.cap` or `.pcap` file containing the captured handshake or IVs.
- **`-w <path>` (Wordlist):** Dictionary file of candidate passphrases for WPA/WPA2-PSK auditing.
- **`-b <mac>` (Target BSSID):** Optional access point MAC address (`AA:BB:CC:DD:EE:FF`) to narrow multi-AP captures.
- **`-e <name>` (Target ESSID):** Optional network name (SSID) filter.
- **`-a <mode>` (Attack Mode):** `2` for WPA/WPA2-PSK dictionary audit (default), `1` for WEP statistical recovery.
- **`-p <num>` (CPU Threads):** Thread count for offline cracking (default `2`; sustained PBKDF2 hashing carries **high resource impact** on phone CPU and battery).
- **`-q` (Quiet Mode):** Hides the live progress table for cleaner logs.

## Common CTF Scenarios

### 1. WPA Wordlist Audit
Matches preset: **WPA Wordlist Audit** (`-a 2 -w common.txt -p 2`)

Tests a captured WPA/WPA2 4-way handshake against the bundled `common.txt` wordlist.

```sh
aircrack-ng -a 2 -w /usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt -p 2 /work/handshake.cap
```

### 2. WEP Offline Audit
Matches preset: **WEP Offline Audit** (`-a 1 -p 2`)

Runs statistical key recovery on a captured WEP `.cap` file from an authorized lab challenge.

```sh
aircrack-ng -a 1 -p 2 /work/wep_lab.cap
```

## Reading the Output
- **`KEY FOUND!`:** The WPA passphrase or WEP key was recovered.
- **`1 handshake`:** A usable WPA/WPA2 4-way handshake was found in the capture file.
- **`KEY NOT FOUND`:** The passphrase was not present in the chosen wordlist.
- **`No valid WPA handshakes found`:** The capture lacks a complete handshake; double-check the file or `-b` / `-e` filters.
