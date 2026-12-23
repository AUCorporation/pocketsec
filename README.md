# PocketSec

**PocketSec** (`com.aucorp.pocketsec`) is a lightweight, open-source, modular Android security and Capture The Flag (CTF) toolkit designed for cybersecurity students, CTF players, and practitioners running low-to-mid-range Android devices (3-4 GB RAM, limited storage).

Instead of shipping a monolithic multi-gigabyte image, PocketSec distributes a compact Material 3 APK and installs only the modules you need on demand into an embedded Alpine Linux 3.21 `minirootfs` runtime.

## Key Features

- **Embedded `proot` + Alpine 3.21 Runtime (No Root Required):** Runs an isolated Alpine Linux `3.21.10` `minirootfs` (~3-4 MB initial download) using Android 10+ `W^X`-compliant `proot` packaged in `jniLibs` with `useLegacyPackaging = true`.
- **Optional Root Acceleration (`su` / `chroot`):** Passively detects `su` presence without triggering root prompts at launch. When explicitly enabled by the user, unlocks raw-socket capabilities such as `nmap -sS` and `-O` with mutex-serialized `/dev` and `/proc` bind-mount cleanup.
- **Declarative Dynamic Form Engine:** Generates Material 3 parameter forms directly from JSON manifests (`schemas/module.schema.json`) with live shell-quoted CLI preview backed by `SafeCommandBuilder`:
  - `ROOT` badge: locks root-only flags in `proot` mode and prompts via Snackbar and explicit confirmation dialog if `su` is present.
  - `HIGH` badge: highlights CPU-, battery-, or network-intensive options with inline warnings and an additional Low-RAM advisory on devices with `<= 4 GB` RAM.
  - `conflicts_with`: automatically disables or clears mutually exclusive options in both directions.
- **Offline English Guides & CTF Presets:** Every tool includes a concise offline Markdown guide (`Overview`, `Key Flags`, `Common CTF Scenarios`, `Reading the Output`), one-tap **Apply to Form** presets, and structured **Output Tips**.
- **Lightweight Interactive Terminal:** App-scoped `/bin/sh` session in `/work` with a bounded 2,000-line ring buffer, 75 ms coalesced UI snapshots, command history (`Up`/`Down`), and a quick-key bar (`CTRL` with `^C`/`^D`/`^L`, `TAB`, `|`, `-`, `/`, `ESC`, arrows).
- **Saved Logs Archive & Storage Breakdown:** Exports tool and terminal outputs to app-private `.txt` / `.xml` logs, previews large files safely within a 128 KB / 1,500-line cap, shares logs strictly through a `logs/`-scoped `FileProvider`, and tracks per-module disk usage with a confirmed **Reset Alpine Environment** control.
- **Pure Material 3 (Material You) UI:** Android 12+ Dynamic Color, high-contrast fallback palettes, optional pure black (`#000000`) AMOLED dark mode, and a Material You Monochrome Adaptive Icon. Zero blur, glassmorphism, glow effects, or heavy third-party UI frameworks.

## MVP Module Catalog (15 Modules)

| Module ID | Tool | Category | Install Source | Package / Artifact | Root / Resource Notes |
| --- | --- | --- | --- | --- | --- |
| `nmap` | Nmap | Network | `alpine_apk` | `nmap`, `nmap-scripts` | Optional `ROOT` (`-sS`, `-O`), `HIGH` (`-p-`) |
| `dig` | Dig (DNS Lookup) | Network | `alpine_apk` | `bind-tools` | Non-root |
| `whois` | Whois | Network | `alpine_apk` | `whois` | Non-root |
| `netcat` | Netcat (`nc`) | Network | `alpine_apk` | `netcat-openbsd` | Non-root |
| `ssh` | OpenSSH Client | Network | `alpine_apk` | `openssh-client-default` | Non-root |
| `smbclient` | SMB Client | Network | `alpine_apk` | `samba-client` | Non-root |
| `ffuf` | ffuf | Web | `static_binary` | Official `ffuf v2.3.0` (`arm64`/`armv6`, SHA-256 verified) | `HIGH` (`-recursion`), depends on `ctf-mini-wordlists` |
| `curl` | cURL | Web | `alpine_apk` | `curl` | Non-root |
| `sqlmap` | sqlmap | Web | `python_pip` | Shared `python3`/`py3-pip` + `sqlmap` | `HIGH` (`--risk`, `--dump-all`) |
| `mariadb` | MariaDB Client | Database | `alpine_apk` | `mariadb-client` | Non-root |
| `john` | John the Ripper | Password | `alpine_apk` | `john` | `HIGH` (`--incremental`) |
| `exiftool` | ExifTool | Forensics | `alpine_apk` | `exiftool` | Non-root |
| `strings` | GNU Strings | Forensics | `alpine_apk` | `binutils` | Non-root |
| `radare2` | Radare2 (`r2`) | Forensics | `alpine_apk` | `radare2` | `HIGH` (`-A`) |
| `ctf-mini-wordlists` | CTF Mini Wordlists | Wordlist | `wordlist_pack` | Official Debian `dirb 2.22` wordlists (`tar.gz`, SHA-256 verified) | `HIGH` (`-R`) |

## Installation

### Prebuilt APKs (GitHub Releases & Obtainium)
Signed release builds are published via GitHub Releases with Obtainium-compatible assets:
- `pocketsec-vX.Y.Z-arm64.apk` (versioned APK)
- `pocketsec.apk` (stable filename for automated trackers)
- `SHA256SUMS.txt` (cryptographic digests for verifying downloads before installation)

To verify a downloaded APK locally:
```bash
sha256sum -c SHA256SUMS.txt
```

### Building from Source
Requirements:
- JDK 17
- Android SDK (API 35)
- Python 3 with `jsonschema` (`pip install jsonschema`)
- `curl`, `ar` (`binutils`), `tar`, `sha256sum`, and `patchelf`

1. Validate all 15 manifests, presets, artifact digests, and offline guides:
   ```bash
   python3 scripts/validate_catalog.py
   ```
2. Provision SHA-256 verified `proot`, `libtalloc`, and `libandroid-shmem` native binaries into `app/src/main/jniLibs/` (prebuilt `.so` files are intentionally excluded from Git):
   ```bash
   bash scripts/fetch_proot_binaries.sh all
   ```
   See [docs/PROOT_PROVISIONING.md](docs/PROOT_PROVISIONING.md) for both the verified fetch workflow and NDK source-build details.
3. Run Android lint, unit/stress/security tests, and assemble debug and R8-minified release APKs:
   ```bash
   ./gradlew lintDebug testDebugUnitTest assembleDebug assembleRelease
   ```
4. Verify embedded `proot` ELF binaries and `W^X` `extractNativeLibs=true` packaging inside the built APKs:
   ```bash
   python3 scripts/verify_apk_proot.py \
     app/build/outputs/apk/debug/app-debug.apk \
     app/build/outputs/apk/release/app-release-unsigned.apk
   ```

## Architecture & Documentation
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Layered presentation, domain, execution, and catalog architecture
- [docs/ROADMAP.md](docs/ROADMAP.md) — Phase-by-phase engineering milestones
- [docs/PROOT_PROVISIONING.md](docs/PROOT_PROVISIONING.md) — Android 10+ `W^X` `proot` native binary provisioning and verification

## Security Model & Responsible Use
PocketSec executes tool forms exclusively through `SafeCommandBuilder` argument arrays (`List<String>` / `ProcessBuilder`, never `sh -c`), verifies downloaded rootfs archives and binaries with SHA-256, isolates `FileProvider` strictly to `filesDir/logs/`, disables cloud and Android 12+ device-to-device backup extraction, and bounds terminal and log memory usage. See [SECURITY.md](SECURITY.md) for full details and vulnerability reporting instructions.

**Responsible Use:** PocketSec is intended solely for authorized security testing, educational labs, and Capture The Flag (CTF) competitions. Only scan or test networks, applications, and systems for which you have explicit permission.

## License
PocketSec is licensed under the **MIT License**. See [LICENSE](LICENSE) for the full license text.

### Third-Party Components & Trademark Notice
See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for complete third-party license notices, copyright statements, and corresponding source links:
- **Bundled Native Binaries (in APK):** `PRoot` (`libproot.so`, `libproot_loader.so`, **GPL-2.0-or-later**), `talloc` (`libtalloc.so`, **LGPL-3.0-or-later**), and `libandroid-shmem` (`libandroid-shmem.so`, **BSD-3-Clause**), provisioned via `scripts/fetch_proot_binaries.sh` and strictly allowlisted in CI by `scripts/verify_apk_proot.py`.
- **Android / Kotlin Libraries:** Jetpack/Compose, Kotlin, `kotlinx.serialization`, `kotlinx.coroutines`, and Apache Commons Compress (**Apache-2.0**).
- **Runtime-Downloaded Modules & Trademark Disclaimer:** PocketSec is an independent open-source interface. The 15 listed security tools and Alpine Linux `minirootfs` are **not bundled** inside the APK; they are downloaded at runtime directly from official upstream sources under their own open-source licenses. PocketSec is not affiliated with, endorsed by, or sponsored by any upstream tool project or trademark owner.
