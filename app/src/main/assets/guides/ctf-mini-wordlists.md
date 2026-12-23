# CTF Mini Wordlists

## Overview
`ctf-mini-wordlists` bundles the compact `dirb 2.22` wordlist collection (~3.5 MB) verified via SHA-256. It is installed into `/usr/share/wordlists/ctf-mini-wordlists/` so tools like `ffuf` and `john` work immediately on low-storage Android devices.

## Key Flags
- **`-l` (Long Listing):** Shows permissions, sizes, and modification timestamps.
- **`-h` (Human-Readable):** Displays file sizes in KB/MB alongside `-l`.
- **`-R` (Recursive):** Lists nested subdirectories such as `vulns/` and `stress/` (**high resource impact**).

## Common CTF Scenarios

### 1. Browse Installed Lists
Matches preset: **Browse Installed Lists** (`-l -h`)

Quickly checks which wordlist files are available and their sizes.

```sh
ls -l -h /usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists
```

### 2. List All Subfolders
Matches preset: **List All Subfolders** (`-R`)

Recursively lists every file across all bundled wordlist subdirectories.

```sh
ls -R /usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists
```

## Reading the Output
- **`common.txt`:** Balanced ~4,600-entry web directory list—recommended default for `ffuf`.
- **`small.txt`:** Compact ~950-entry list ideal for slow targets or recursive scans.
- **`big.txt`:** Larger ~20,000-entry list when `common.txt` does not reveal enough endpoints.
