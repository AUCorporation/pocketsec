# CTF Mini Wordlists

## Overview
`CTF Mini Wordlists` is a non-executable resource pack—not a standalone CLI tool—that bundles the compact `dirb 2.22` wordlist collection (~3.5 MB, SHA-256 verified). It is installed under `/usr/share/wordlists/ctf-mini-wordlists/` and automatically exposed in the **Saved Wordlists** drawer when you configure tools such as `ffuf` and `john`.

## Included Lists
- **`common.txt`:** Balanced ~4,600-entry directory and file list—recommended default for quick, phone-friendly scans.
- **`small.txt`:** Compact ~950-entry list suited for slow targets, high-latency links, or recursive fuzzing.
- **`big.txt`:** Larger ~20,000-entry list for deeper web enumeration when `common.txt` comes up empty.
- **`vulns/apache.txt`:** Targeted paths for common Apache misconfigurations and legacy endpoints (alongside additional lists under `vulns/` and `stress/`).

## Usage Examples
Open a supported tool in PocketSec, tap **Pick File** on its wordlist field, and choose any list from the **Saved Wordlists** drawer—no manual path typing or shell commands required.

- **Web fuzzing with `ffuf`:** Select `common.txt` (or `vulns/apache.txt` for targeted checks) to fuzz `http://10.10.10.10/FUZZ`:
  ```sh
  ffuf -u http://10.10.10.10/FUZZ -w /usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt
  ```
- **Offline hash cracking with `john`:** Select `common.txt` as the wordlist when testing lab hashes:
  ```sh
  john --wordlist=/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt /work/hashes.txt
  ```
