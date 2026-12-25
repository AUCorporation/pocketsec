# ffuf

## Overview
ffuf (Fuzz Faster U Fool) is a fast web fuzzer written in Go. It replaces the `FUZZ` keyword in a URL with entries from a wordlist to discover hidden directories, files, and endpoints.

Tap **Pick File** on the Wordlist field to import and reuse a custom wordlist from **Saved Wordlists** (`/work/wordlists/user/`), or use the bundled lists under `/usr/share/wordlists/`.

## Key Flags
- **`-u <url>` (Target URL):** Target HTTP/HTTPS URL. Place `FUZZ` in the URL for path/query fuzzing, or in `-H` for virtual host discovery.
- **`-H <header>` (Custom HTTP Header):** Sends an extra header in `Header-Name: value` format—such as `Host: FUZZ.example.com` for VHost fuzzing or `Authorization: Bearer ...` for authenticated scans.
- **`-w <path>` (Wordlist):** Path to a wordlist inside `/usr/share/wordlists/` or `/work/`.
- **`-t <num>` (Threads):** Number of concurrent requests. Keep at `10-40` on low-RAM Android devices.
- **`-mc <codes>` (Match Codes):** Comma-separated HTTP status codes to display.
- **`-fs <size>` (Filter Size):** Hides noisy responses matching a fixed byte size (such as soft 404 pages or the default virtual host response).
- **`-recursion` (Recursive Fuzzing):** Automatically scans inside discovered directories (**high resource impact**).

## Common CTF Scenarios

### 1. Quick Directory Scan
Matches preset: **Quick Directory Scan** (`-w common.txt -t 20 -mc 200,204,301,302,307,401,403`)

Gentle 20-thread directory discovery using the bundled `dirb` `common.txt` wordlist.

```sh
ffuf -u http://10.10.10.10/FUZZ -w /usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt -t 20 -mc 200,204,301,302,307,401,403
```

### 2. 200 OK Endpoints Only
Matches preset: **200 OK Endpoints Only** (`-w common.txt -t 20 -mc 200`)

Cuts through redirects and errors to show only endpoints returning HTTP `200 OK`.

```sh
ffuf -u http://10.10.10.10/FUZZ -w /usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt -t 20 -mc 200
```

### 3. Recursive Directory Scan
Matches preset: **Recursive Directory Scan** (`-w small.txt -t 15 -recursion`)

Uses the smaller `small.txt` list to recursively explore discovered folders while staying manageable on mobile hardware.

```sh
ffuf -u http://10.10.10.10/FUZZ -w /usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/small.txt -t 15 -recursion
```

### 4. VHost Discovery
Matches preset: **VHost Discovery** (`-u https://example.com -H "Host: FUZZ.example.com" -w common.txt -t 20`)

Discovers hidden virtual hosts by fuzzing the `Host` header instead of the URL path. Run it once to note the default virtual host's `Size:` value, then re-run with `-fs <bytes>` to filter out the default response and reveal real subdomains.

```sh
ffuf -u https://example.com -H "Host: FUZZ.example.com" -w /usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt -t 20 -fs 4242
```

## Reading the Output
- **`Status: 200`:** Endpoint exists and returned content—inspect it with `curl` or a browser.
- **`Status: 301`:** Redirect, often revealing a directory or login route.
- **`Status: 403`:** Forbidden; the path exists even though access is restricted.
- **`Status: 401`:** Authentication required—often an admin panel or protected API.
- **`Size:`:** Body length in bytes. Filter repeated false positives with `-fs <bytes>`.
