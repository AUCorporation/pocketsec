# Nikto

## Overview
Nikto (`nikto.pl` on Alpine Linux) is a classic web server scanner that checks for outdated software, default files, dangerous scripts, and missing security headers. Because Nikto sends many HTTP probes in sequence, it carries **high resource impact** on mobile battery and data plans—always scope scans with `-maxtime` and `-Tuning`.

## Key Flags
- **`-h <target>` (Host or URL):** Target hostname, IP address, or full URL.
- **`-p <port>` (Port):** TCP port or port list to scan (e.g., `80`, `443`, `8080`).
- **`-ssl` (Force TLS):** Connects over HTTPS/TLS even on non-standard ports. Supported via the `perl-net-ssleay` runtime package installed automatically alongside `nikto` from Alpine repositories.
- **`-maxtime <dur>` (Max Scan Time):** Stops the scan after a fixed duration (default `120s`).
- **`-nolookup` (Skip DNS Lookup):** Disables **all** DNS resolution (forward and reverse). Use this **only** when scanning a raw IP address—passing a domain name or hostname with `-nolookup` causes Nikto to abort immediately with `+ ERROR: -nolookup set, but given name`.
- **`-Tuning <set>` (Scan Tuning):** Limits checks to selected categories (`1` Interesting files, `2` Misconfig, `3` Info disclosure, `4` Injection/XSS, `b` Software ID, `123b` quick CTF mix).
- **`-nointeractive` (Non-Interactive):** Disables keystroke prompts so non-TTY PocketSec runs never block.
- **`-ask <no|auto>` (Update Prompt):** Set to `no` to prevent interactive update-submission prompts.

## Common CTF Scenarios

### 1. Quick Web Audit
Matches preset: **Quick Web Audit** (`-maxtime 120s -Tuning 123b -nointeractive -ask no`)

Runs a bounded 2-minute scan focusing on interesting files, misconfigurations, information leaks, and software banners. Works with both hostnames and raw IP addresses.

```sh
nikto.pl -h http://10.10.10.10 -maxtime 120s -Tuning 123b -nointeractive -ask no
```

### 2. HTTPS Misconfig Check
Matches preset: **HTTPS Misconfig Check** (`-p 443 -ssl -maxtime 120s -Tuning 2 -nointeractive -ask no`)

Checks an HTTPS server for security-header gaps and common misconfigurations over TLS (powered by `perl-net-ssleay`).

```sh
nikto.pl -h https://10.10.10.10 -p 443 -ssl -maxtime 120s -Tuning 2 -nointeractive -ask no
```

## Reading the Output
- **`+ Server:`:** Web server software and version header returned by the target.
- **`OSVDB-`:** Legacy reference ID from older Nikto checks—always verify findings manually before relying on them.
- **`Missing`:** Indicates an absent security header (such as `X-Frame-Options` or `X-Content-Type-Options`).
- **`ERROR:`:** Connection, DNS, or TLS handshake failure; confirm the scheme, port, and `-ssl` flag (and disable `-nolookup` if scanning a hostname).
