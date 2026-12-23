# strings

## Overview
`strings` (from GNU `binutils`) scans binary files and prints sequences of readable text characters. It is one of the fastest first checks in reverse engineering and forensics CTF challenges.

Tap **Pick File** to import a binary from your device; PocketSec stages it as an auto-cleaned temporary copy under `/work/.ephemeral/`.

## Key Flags
- **`-n <len>` (Minimum Length):** Ignores character runs shorter than `<len>` (default is `4`).
- **`-a` (All Sections):** Scans the entire file instead of only initialized data segments.
- **`-t <radix>` (Print Offset):** Displays the file offset in hex (`x`), decimal (`d`), or octal (`o`).
- **`-e <enc>` (Encoding):** Selects ASCII (`s`), 16-bit little-endian (`l`), or 16-bit big-endian (`b`).

## Common CTF Scenarios

### 1. Quick ASCII Scan (min 6)
Matches preset: **Quick ASCII Scan (min 6)** (`-a -n 6`)

Filters out short random noise while scanning the entire binary.

```sh
strings -a -n 6 /work/challenge.bin
```

### 2. Strings with Hex Offsets
Matches preset: **Strings with Hex Offsets** (`-a -n 8 -t x`)

Prints hexadecimal offsets beside each string so you can locate it in a disassembler.

```sh
strings -a -n 8 -t x /work/challenge.bin
```

### 3. UTF-16LE Strings
Matches preset: **UTF-16LE Strings** (`-a -n 6 -e l`)

Extracts wide 16-bit little-endian strings frequently found in Windows executables.

```sh
strings -a -n 6 -e l /work/challenge.bin
```

## Reading the Output
- **`flag{`:** Potential plaintext flag embedded inside the binary.
- **`UPX!`:** Suggests the executable is packed with UPX and should be unpacked before deeper analysis.
- **`lib`:** Shared library names indicating what system APIs the program uses.
