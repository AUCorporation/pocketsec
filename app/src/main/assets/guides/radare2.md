# radare2

## Overview
radare2 (`r2`) is a lightweight reverse engineering framework for inspecting binaries, functions, imports, and data strings. On mobile devices, pairing `-q` (quiet) with `-c` (single command) gives fast, clean output without heavy interactive overhead.

Tap **Pick File** to import an executable from your device; PocketSec stages it as an auto-cleaned temporary copy under `/work/.ephemeral/`.

## Key Flags
- **`-A` (Auto-Analyze):** Detects functions and cross-references (**high resource impact** on large binaries; conflicts with `-n`).
- **`-n` (No Analysis):** Opens the file quickly without loading headers or analyzing code (conflicts with `-A`).
- **`-q` (Quiet Mode):** Exits cleanly after running `-c` commands.
- **`-w` (Write Mode):** Opens the file read-write for patching (always work on a copy).
- **`-c <cmd>` (Command):** Executes a single `r2` command such as `afl`, `ii`, or `iz`.

## Common CTF Scenarios

### 1. List Functions (afl)
Matches preset: **List Functions (afl)** (`-A -q -c afl`)

Runs auto-analysis and prints discovered function names and addresses.

```sh
r2 -A -q -c afl /work/challenge.elf
```

### 2. List Imports (ii)
Matches preset: **List Imports (ii)** (`-q -c ii`)

Quickly prints imported library functions without running full analysis.

```sh
r2 -q -c ii /work/challenge.elf
```

### 3. List Data Strings (iz)
Matches preset: **List Data Strings (iz)** (`-q -c iz`)

Lists readable strings from the binary's data sections.

```sh
r2 -q -c iz /work/challenge.elf
```

## Interactive Session Commands

By default, PocketSec runs `radare2` in fast batch mode using `-q -c` to print output and exit. Turn on **Interactive Terminal Mode** when you want to explore a binary step by step: PocketSec automatically bypasses `-q` while still running any `-c` startup command (such as `aaa`) before dropping you into the `[0x...]>` prompt.

### Core In-Session Commands
- **`aaa`:** Runs deep auto-analysis to discover functions, strings, and cross-references (skip on very large binaries on low-RAM devices).
- **`afl`:** Lists discovered functions with their addresses and sizes.
- **`iz`:** Prints readable strings found in the binary's data sections.
- **`iS`:** Displays ELF/binary sections, permissions, and memory offsets.
- **`s main`:** Seeks (moves the current cursor) to the `main` function.
- **`pdf`:** Disassembles the function at the current seek address.
- **`px 64`:** Prints a 64-byte hex and ASCII dump starting at the current address.
- **`q`:** Quits the interactive `r2` session cleanly.

**Quick Commands:** Use the collapsible **`Quick`** button in the interactive terminal toolbar to run common commands immediately or pre-fill templates such as `s ` (disabled automatically during hidden password prompts).

## Visual Binary Inspector (`Explorer` ↔ `Raw Output`)

Switch between **Explorer** and **Raw Output** to inspect binaries as structured cards instead of scrolling raw tables:

- **`Sections` (`iSj`):** View binary sections with virtual addresses, sizes, and permissions.
- **`Strings` (`izj`):** Browse readable data strings with their offsets and encodings.
- **`Functions` (`aflj`):** List analyzed functions and jump straight to one-tap safe, address-based disassembly (`pdf` / `pd`).

## Reading the Output
- **`sym.main`:** Entry function where most C/C++ program logic begins.
- **`strcmp`:** Imported string comparison function—often near a password or flag check.
- **`entry0`:** Low-level entry point executed before `main`.
