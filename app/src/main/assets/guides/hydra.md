# Hydra

## Overview
THC-Hydra (`hydra`) is a fast online login auditor for testing weak or default credentials against network services and web login forms. Only run Hydra against CTF labs or systems where you have explicit written permission—aggressive scans can lock accounts or overwhelm mobile networks (**high resource impact**).

Tap **Pick File** on **Username List** or **Password List** to reuse wordlists from **Saved Wordlists** (`/work/wordlists/user/`), or use the bundled lists under `/usr/share/wordlists/`.

## Key Flags
- **`-l <user>` / `-L <file>` (Username / List):** Supply a single username or a wordlist file (mutually exclusive).
- **`-p <pass>` / `-P <file>` (Password / List):** Supply a single password or a wordlist file (mutually exclusive).
- **`-s <port>` (Port Override):** Connect to a non-default TCP port for the selected service.
- **`-t <num>` (Parallel Tasks):** Concurrent login attempts (default `4`; keep low on phones to reduce battery drain and avoid lockouts).
- **`-f` (Stop on First Match):** Stops testing as soon as a valid credential pair is found.
- **`-V` (Verbose Attempts):** Prints every username/password pair as it is tested.
- **`-w <sec>` (Response Timeout):** Maximum seconds to wait per connection (default `10`).
- **`[target] [service] [form_args]` (Positional):** Host/IP, protocol name (e.g., `ssh`, `http-post-form`), and optional form arguments containing `^USER^`, `^PASS^`, and failure/success markers.

## Common CTF Scenarios

### 1. SSH Wordlist Audit
Matches preset: **SSH Wordlist Audit** (`-l labuser -P common.txt -t 4 -f -w 10`)

Audits a known lab SSH account against the bundled `common.txt` list with gentle concurrency.

```sh
hydra -l labuser -P /usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt -t 4 -f -w 10 10.10.10.10 ssh
```

### 2. HTTP POST Form Audit
Matches preset: **HTTP POST Form Audit** (`-l admin -P common.txt -t 4 -f -w 10`)

Tests a web login form by specifying the path, POST body with `^USER^`/`^PASS^`, and the failure message (`F=Invalid`).

```sh
hydra -l admin -P /usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt -t 4 -f -w 10 10.10.10.10 http-post-form "/login:user=^USER^&pass=^PASS^:F=Invalid"
```

## Reading the Output
- **`login:` / `password:`:** Hydra recovered a valid credential pair.
- **`1 valid password found`:** Scan finished successfully after finding valid access.
- **`ERROR:`:** Connection, protocol, or form-string parsing error—check the target, port, and `F=`/`S=` marker.
- **`timeout`:** Target stalled or rate-limited requests; reduce `-t` or increase `-w`.
