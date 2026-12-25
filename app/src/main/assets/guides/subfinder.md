# Subfinder

## Overview
Subfinder (`subfinder`) is a fast passive subdomain discovery tool from ProjectDiscovery. It queries public OSINT sources (certificate logs, DNS archives, and search indexes) without sending direct probe traffic to the target domain.

Tap **Pick File** on **Domain List File** (`-dL`) to import a plain-text list of domains into `/work/.ephemeral/` for batch enumeration.

## Key Flags
- **`-d <domain>` / `-dL <file>` (Domain / List):** Enumerate a single root domain or a file with one domain per line (mutually exclusive).
- **`-silent` (Silent Output):** Outputs only discovered subdomains with no banner or status text.
- **`-nc` (Disable Colors):** Removes ANSI escape codes for clean plain-text logs (enabled by default).
- **`-all` (All Passive Sources):** Queries slower built-in sources (**high resource impact**). Avoid `-all` on low-RAM devices or metered links unless default sources miss results.
- **`-recursive` (Recursive Only):** Restricts queries to sources that support recursive subdomain discovery.
- **`-timeout <sec>` (Source Timeout):** Per-source timeout in seconds (default `30`).
- **`-max-time <min>` (Max Time):** Caps total enumeration time in minutes (default `5`).
- **`-t <num>` (Concurrency):** Worker count (default `10`).

## Common CTF Scenarios

### 1. Passive Subdomain Discovery
Matches preset: **Passive Subdomain Discovery** (`-nc -timeout 30 -max-time 5 -t 10`)

Runs a quick, mobile-friendly passive scan against an authorized domain.

```sh
subfinder -d example.com -nc -timeout 30 -max-time 5 -t 10
```

### 2. Clean Silent Output
Matches preset: **Clean Silent Output** (`-silent -nc -timeout 30 -max-time 5 -t 10`)

Outputs a clean list of subdomains ready to review or copy into `nmap`, `curl`, or `ffuf`.

```sh
subfinder -d example.com -silent -nc -timeout 30 -max-time 5 -t 10
```

## Reading the Output
- **`Found`:** Summary line reporting how many unique subdomains were collected.
- **`timeout`:** An individual OSINT source was slow or rate-limited; remaining sources continue normally.
- **`No results`:** Public sources had no records for that domain (expected for offline/internal lab domains).
