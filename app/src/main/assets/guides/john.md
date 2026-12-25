# John the Ripper

## Overview
John the Ripper (`john`) is an offline password hash cracking tool. It tests candidate passwords from a wordlist or brute-force rules against hash files captured in authorized CTF labs.

Tap **Pick File** on Hash File to import an auto-cleaned temporary copy under `/work/.ephemeral/`. Tap **Pick File** on Wordlist to save or select a reusable wordlist from **Saved Wordlists** (`/work/wordlists/user/`).

## Key Flags
- **`--wordlist=<path>` (Wordlist):** Dictionary file of candidate passwords. John requires `=` between the flag and path (conflicts with `--incremental` and `--show`).
- **`--rules` (Wordlist Mangling Rules):** Enables John's default word mangling rules (capitalization, leetspeak, number suffixes) on the selected wordlist (**high resource impact**; requires `--wordlist` and conflicts with `--incremental` and `--show`).
- **`--incremental` (Brute-Force):** Exhaustive character-by-character cracking (**high resource impact** on phone CPU and battery; conflicts with `--wordlist`, `--rules`, and `--show`).
- **`--show` (Show Cracked):** Prints passwords already cracked and stored in John's pot file (conflicts with `--wordlist`, `--rules`, and `--incremental`; may be combined with `--format=<name>`).
- **`--format=<name>` (Hash Format):** Forces a specific hash format such as `raw-md5`, `raw-sha256`, or `bcrypt` using `=` syntax.

## Common CTF Scenarios

### 1. Quick Wordlist Crack
Matches preset: **Quick Wordlist Crack** (`--wordlist=common.txt`)

Tests a hash file against the bundled `common.txt` wordlist.

```sh
john --wordlist=/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt /work/hashes.txt
```

To try common password mutations (e.g., `Password1`, `p@ssword`), enable **Wordlist Mangling Rules** (`--rules`):

```sh
john --wordlist=/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt --rules /work/hashes.txt
```

### 2. Show Cracked Hashes
Matches preset: **Show Cracked Hashes** (`--show`)

Displays plaintext passwords already recovered for the given hash file. Combine with `--format=<name>` when the hash type needs to be specified explicitly.

```sh
john --show --format=raw-md5 /work/hashes.txt
```

### 3. Raw MD5 Wordlist
Matches preset: **Raw MD5 Wordlist** (`--format=raw-md5 --wordlist=common.txt`)

Forces `raw-md5` mode when John cannot auto-detect the hash type.

```sh
john --format=raw-md5 --wordlist=/usr/share/wordlists/ctf-mini-wordlists/dirb-2.22/wordlists/common.txt /work/hashes.txt
```

## Reading the Output
- **`password hash cracked`:** A plaintext password was recovered; re-run with `--show` to view it.
- **`No password hashes loaded`:** John could not auto-detect the hash format—set `--format=<name>` explicitly.
- **`Session completed`:** Finished testing the wordlist without crashing or pending work.
