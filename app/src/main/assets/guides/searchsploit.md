# SearchSploit (Lite)

## Overview
SearchSploit (Lite) searches the official Exploit-DB index (`files_exploits.csv`) offline using a lightweight Python standard-library reader (`pocketsec-searchsploit`). Instead of cloning the multi-hundred-MB Exploit-DB git repository, PocketSec downloads only the pinned CSV index and `LICENSE.md` (~11 MB total), keeping storage usage small on Android devices.

## Key Flags
- **`--query <text>` (Search Query):** Matches keywords such as service names and versions discovered by `nmap -sV` (conflicts with `--edb-id`).
- **`--cve <id>` (CVE ID):** Filters entries linked to a specific CVE such as `CVE-2021-44228` (conflicts with `--edb-id`).
- **`--edb-id <num>` (Exploit-DB ID):** Looks up a single entry by numeric ID (conflicts with `--query` and `--cve`).
- **`--title-only` (Title Only):** Matches only the exploit title for fewer false positives.
- **`--platform <name>` (Platform):** Filters by target platform (`linux`, `windows`, `php`, `android`, etc.).
- **`--type <kind>` (Type):** Filters by category (`remote`, `local`, `webapps`, `dos`, `shellcode`, `papers`).
- **`--exclude <term>` (Exclude):** Hides noisy matches containing a term such as `dos`.
- **`--limit <num>` (Max Results):** Caps the number of printed results (default `30`).
- **`--www` (Show URLs):** Includes direct `https://www.exploit-db.com/exploits/<id>` links (enabled by default).

## Common CTF Scenarios

### 1. Search Service Version
Matches preset: **Search Service Version** (`--query "openssh 7" --limit 30 --www`)

Pairs directly with service banners reported by `nmap -sV` to check for known public exploits.

```sh
pocketsec-searchsploit --query "openssh 7" --limit 30 --www
```

### 2. Lookup by CVE
Matches preset: **Lookup by CVE** (`--cve CVE-2021-44228 --limit 30 --www`)

Finds Exploit-DB references tied to a specific CVE identifier.

```sh
pocketsec-searchsploit --cve CVE-2021-44228 --limit 30 --www
```

## Visual Explorer Mode

After a search completes, switch between **Explorer** (**Card View**) and **Raw Output** (**Raw Table**) using the output view toggle:

- **Card View:** Displays each matching exploit as a compact card with its title, EDB-ID, platform, type, and path so results stay readable on narrow phone screens.
- **Filter Results:** Narrow the displayed cards by keyword without re-running the search.
- **One-Tap Actions:** Tap **Copy Path** to copy the relative exploit path or **Copy EDB-ID / URL** to copy the identifier or `exploit-db.com` reference link for your notes.
- **Raw Table & Save Log:** Switch back to **Raw Output** at any time to inspect the original terminal text. **Save Log** always exports the complete raw output regardless of which view is active.

## Reading the Output
- **`exploit-db.com/exploits/`:** Direct web reference for reading the exploit details and PoC.
- **`Verified: True`:** Indicates Exploit-DB maintainers verified the entry.
- **`No matching exploits`:** Try shorter keywords (e.g., drop the patch version) or remove `--platform`/`--type` filters.
