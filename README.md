# PocketSec

**PocketSec** (`com.aucorp.pocketsec`) is a lightweight, open-source, modular Android security and Capture The Flag (CTF) toolkit designed for cybersecurity students, CTF players, and practitioners running low-to-mid-range Android devices (3-4 GB RAM, limited storage).

Instead of shipping a monolithic multi-gigabyte image, PocketSec distributes a compact Material 3 signed R8 ARM64 APK (~2.5 MiB) and installs only the modules you need on demand into an embedded Alpine Linux 3.21 `minirootfs` runtime.

## Key Features

- **Embedded `proot` + Alpine 3.21 Runtime (No Root Required):** Runs an isolated Alpine Linux `3.21.10` `minirootfs` (~3-4 MB initial download) using Android 10+ `W^X`-compliant Termux `proot 5.1.107.107` packaged in `jniLibs` with `useLegacyPackaging = true`.
- **Optional Root Acceleration (`su` / `chroot`):** Passively detects `su` presence without triggering root prompts at launch. When explicitly enabled by the user, unlocks raw-socket capabilities such as `nmap -sS` and `-O` with mutex-serialized `/dev` and `/proc` bind-mount cleanup.
- **Declarative Dynamic Form Engine:** Generates Material 3 parameter forms directly from JSON manifests (`schemas/module.schema.json`) with live shell-quoted CLI preview backed by `SafeCommandBuilder`:
  - `ROOT` badge: locks root-only flags in `proot` mode and prompts via Snackbar and explicit confirmation dialog if `su` is present.
  - `HIGH` badge: highlights CPU-, battery-, or network-intensive options with inline warnings and an additional Low-RAM advisory on devices with `<= 4 GB` RAM.
  - `conflicts_with`: automatically disables or clears mutually exclusive options in both directions.
  - **Inline `Nuclei` Template Chips:** When `nuclei-templates` is installed, category chips (`Technologies`, `Misconfig`, `Exposures`, `CVEs`, `SSL`, `DNS`, `Network`) appear directly below **Template Path or File (-t)** for one-tap selection; when not installed, an **Install Templates** Store shortcut is shown.
- **`LazyListScope`-Virtualized Visual Explorers & Cross-Tool Handoffs:** Parses structured output off the main thread (`Dispatchers.Default`) into readable cards for **SearchSploit**, **Nmap**, **sqlmap**, **radare2**, read-only shared **DbExplorer** (`MariaDB`, `SQLite3`, `PostgreSQL`), shared **FileExplorer** (`smbclient` and `SFTP` with bounded 25 MiB SAF downloads, 25 MiB SAF `Upload File…`, single-level `Create Directory…`, confirmation-gated non-recursive `Delete`, and optional memory-only `Session Credentials` `SSH_ASKPASS` password auth for `SFTP`), and **NucleiJsonlExplorer**.
  - **Expanded `Nmap` Port Handoffs:** `22` → `SSH`/`SFTP`, `80`/`443`/web → `Nuclei` & web tools (`nikto`, `ffuf`, `sslscan`, `netcat`, `searchsploit`), `3306` → `MariaDB`, `445`/`139` → `smbclient`, `5432` → `PostgreSQL (psql)`, `6379` → `Redis CLI`.
- **15 `INTERACTIVE`-Capable Tools & Enhanced PTY Terminal:** App-scoped `/bin/sh` session in `/work` plus 15 interactive-capable modules (`ssh`, `penelope`, `netcat`, `radare2`, `searchsploit`, `nmap`, `sqlmap`, `mariadb`, `smbclient`, `sqlite3`, `psql`, `sftp`, `redis-cli`, `socat`, `nuclei`). Features a bounded 2,000-line ring buffer, **33 ms** coalesced UI snapshots, command history (`Up`/`Down`), a quick-key bar (`CTRL` with `^C`/`^D`/`^L`, `TAB`, `|`, `-`, `/`, `ESC`, arrows), collapsible **`Quick`** command chips, and a mobile **`F12` Detach** control chip for `Penelope`.
- **Real Determinate Install Progress:** Staged byte, archive, and APK-step install progress percentages with graceful indeterminate fallback when content length is unavailable.
- **Offline English Guides & CTF Presets:** Every tool includes a concise offline Markdown guide (`Overview`, `Key Flags`, `Common CTF Scenarios`, `Reading the Output`), one-tap **Apply to Form** presets, and structured **Output Tips**.
- **Saved Logs Archive, Storage Breakdown & Responsible Use:** Exports tool and terminal outputs to app-private `.txt` / `.xml` logs, previews large files safely within a 128 KB / 1,500-line cap, shares logs strictly through a `logs/`-scoped `FileProvider`, tracks per-module disk usage with a confirmed **Reset Alpine Environment** control, and houses the centralized **Responsible & Authorized Use** card in `Logs & System`.
- **Pure Material 3 (Material You) UI:** Jetpack Compose BOM `2026.12.00` (Compose `1.13.1`, Material 3 `1.5.0`), Android 12+ Dynamic Color, high-contrast fallback palettes, optional pure black (`#000000`) AMOLED dark mode, and a Material You Monochrome Adaptive Icon. Zero blur, glassmorphism, glow effects, or heavy third-party UI frameworks.

## Module Catalog (30 Modules: 28 Executable Tools + 2 Resource Packs)

| Module ID | Tool | Category | Install Source | Package / Artifact | Root / Resource Notes |
| --- | --- | --- | --- | --- | --- |
| `nmap` | Nmap | Network | `alpine_apk` | `nmap`, `nmap-scripts` | Optional `ROOT` (`-sS`, `-O`), `HIGH` (`-p-`), `ports` explorer & expanded handoffs |
| `dig` | Dig (DNS Lookup) | Network | `alpine_apk` | `bind-tools` | Non-root |
| `whois` | Whois | Network | `alpine_apk` | `whois` | Non-root |
| `netcat` | Netcat (`nc`) | Network | `alpine_apk` | `netcat-openbsd` | Non-root (`-4` IPv4 option), `hybrid` + `Quick` |
| `ssh` | OpenSSH Client | Network | `alpine_apk` | `openssh-client-default` | Non-root, `interactive` PTY + `Quick` |
| `sftp` | SFTP Client | Network | `alpine_apk` | `openssh-client-default` | Non-root, `hybrid` + `file_explorer` + `Quick`, 25 MiB SAF download/upload, `mkdir`, confirmed `rm`/`rmdir`, optional `SSH_ASKPASS` |
| `smbclient` | SMB Client | Network | `alpine_apk` | `samba-client` | Non-root, `hybrid` + `file_explorer` + `Quick`, 25 MiB SAF download/upload, `mkdir`, confirmed `del`/`rmdir` |
| `socat` | socat | Network | `alpine_apk` | `socat` | Non-root, `hybrid` + `Quick`, `EXEC`/`SYSTEM`/`SHELL` blocked |
| `penelope` | Penelope | Network | `static_binary` | Official `penelope v0.21.0` (`penelope.py`, SHA-256 verified) + shared `python3` | Non-root, `interactive` PTY + mobile `F12` Detach + `Quick` |
| `tcpdump` | tcpdump | Network | `alpine_apk` | `tcpdump` | Rootless offline `.pcap` (`-r`), optional `ROOT` live capture (`-i`) |
| `subfinder` | Subfinder | Network | `static_binary` | Official `subfinder v2.17.0` (`arm64`/`arm`, SHA-256 verified) | Non-root, `HIGH` (`-all`) |
| `ffuf` | ffuf | Web | `static_binary` | Official `ffuf v2.3.0` (`arm64`/`armv6`, SHA-256 verified) | `HIGH` (`-recursion`), custom `-H`/VHost `FUZZ`, depends on `ctf-mini-wordlists` |
| `curl` | cURL | Web | `alpine_apk` | `curl` | Non-root |
| `sqlmap` | sqlmap | Web | `python_pip` | Shared `python3`/`py3-pip` + `sqlmap` | `HIGH` (`--risk`, `--dump-all`), `guided_db` explorer |
| `nikto` | Nikto | Web | `alpine_apk` | `nikto`, `perl-net-ssleay` (`nikto.pl`) | Non-root, module-level `HIGH` |
| `sslscan` | sslscan | Web | `alpine_apk` | `sslscan` | Non-root |
| `searchsploit` | SearchSploit (Lite) | Web | `python_dataset` | Pinned Exploit-DB `files_exploits.csv` (SHA-256 verified) + Python stdlib runner | Non-root, offline index, `cards` explorer |
| `nuclei` | Nuclei | Web | `static_binary` | Official `nuclei v3.11.1` (`arm64`/`arm`, SHA-256 verified) | Non-root, `HIGH`, `nuclei_jsonl` virtualized explorer, inline template chips |
| `nuclei-templates` | Nuclei Templates | Web | `wordlist_pack` | Official `nuclei-templates v10.5.5` (`tar.gz`, SHA-256 verified, ~46.6 MiB unpacked) | Non-executable `Resource Pack` at `/usr/share/nuclei-templates` |
| `mariadb` | MariaDB Client | Database | `alpine_apk` | `mariadb-client` | Non-root, `hybrid` + `db_explorer` + `Quick` |
| `sqlite3` | SQLite3 | Database | `alpine_apk` | `sqlite` | Non-root, `hybrid` + `db_explorer` + `Quick`, SAF `.db`/`.sqlite` |
| `psql` | PostgreSQL (`psql`) | Database | `alpine_apk` | `postgresql17-client` | Non-root, `hybrid` + `db_explorer` + `Quick`, `0600` `PGPASSFILE` |
| `redis-cli` | Redis CLI | Database | `alpine_apk` | `redis` | Non-root, `hybrid` + `Quick`, `REDISCLI_AUTH` isolation |
| `john` | John the Ripper | Password | `alpine_apk` | `john` | `HIGH` (`--incremental`, `--rules`) |
| `hydra` | Hydra | Password | `alpine_apk` | `hydra` | Non-root, module-level `HIGH` |
| `aircrack-ng` | Aircrack-ng | Password | `alpine_apk` | `aircrack-ng` | Rootless offline `.cap`/`.pcap`, module-level `HIGH` |
| `exiftool` | ExifTool | Forensics | `alpine_apk` | `exiftool` | Non-root |
| `strings` | GNU Strings | Forensics | `alpine_apk` | `binutils` | Non-root |
| `radare2` | Radare2 (`r2`) | Forensics | `alpine_apk` | `radare2` | `HIGH` (`-A`), `hybrid` + `binary_json` explorer + `Quick` |
| `ctf-mini-wordlists` | CTF Mini Wordlists | Wordlist | `wordlist_pack` | Official Debian `dirb 2.22` wordlists (`tar.gz`, SHA-256 verified) | Non-executable `Resource Pack` (Saved Wordlists drawer) |

## Installation

### Install & Auto-Update via Obtainium (Recommended)
To preserve PocketSec's strict single-permission security model (`android.permission.INTERNET` only), the app intentionally does **not** request `REQUEST_INSTALL_PACKAGES` and does not include an in-app self-updater. For safe, automatic updates directly from GitHub Releases on Android, we recommend [**Obtainium**](https://github.com/ImranR98/Obtainium).

[![Get it on Obtainium](https://img.shields.io/badge/Get_it_on-Obtainium-8A2BE2?style=for-the-badge)](https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22com.aucorp.pocketsec%22%2C%22url%22%3A%22https%3A%2F%2Fgithub.com%2FAUCorporation%2Fpocketsec%22%2C%22author%22%3A%22AUCorporation%22%2C%22name%22%3A%22PocketSec%22%2C%22additionalSettings%22%3A%22%7B%5C%22apkFilterRegEx%5C%22%3A%5C%22pocketsec-v.%2A-arm64%5C%5C%5C%5C.apk%5C%22%7D%22%7D)

Tap the badge above on an Android device with Obtainium installed to import PocketSec in one tap. The preconfigured `apkFilterRegEx` (`pocketsec-v.*-arm64\.apk`) ensures Obtainium tracks only the versioned signed arm64 release APK and never collides with `SHA256SUMS.txt` or the unversioned `pocketsec.apk` alias.

### Manual Download (GitHub Releases) & SHA-256 Verification
Signed release builds are published on [GitHub Releases](https://github.com/AUCorporation/pocketsec/releases) with:
- `pocketsec-vX.Y.Z-arm64.apk` — versioned signed release APK (~2.5 MiB)
- `pocketsec.apk` — stable filename alias
- `SHA256SUMS.txt` — SHA-256 cryptographic digests

Download both the APK and `SHA256SUMS.txt` from the release page, then verify integrity before installing:
```bash
sha256sum -c --ignore-missing SHA256SUMS.txt
```

### Building from Source
Requirements:
- JDK 17
- Android SDK (`minSdk = 26`, `targetSdk = 35`, `compileSdk = 37.2`)
- Python 3 with `jsonschema` (`pip install jsonschema`)
- `curl`, `ar` (`binutils`), `tar`, `sha256sum`, and `patchelf`

1. Validate all 30 manifests, presets, artifact digests, and offline guides:
   ```bash
   python3 scripts/validate_catalog.py
   ```
2. Provision SHA-256 verified Termux `proot 5.1.107.107`, `libtalloc`, and `libandroid-shmem` native binaries into `app/src/main/jniLibs/` (prebuilt `.so` files are intentionally excluded from Git):
   ```bash
   bash scripts/fetch_proot_binaries.sh all
   ```
   See [docs/PROOT_PROVISIONING.md](docs/PROOT_PROVISIONING.md) for both the verified fetch workflow and NDK source-build details.
3. Run Android lint, unit/stress/security tests, and assemble debug and R8-minified release APKs:
   ```bash
   ./gradlew lintDebug testDebugUnitTest assembleDebug assembleRelease
   ```
4. Verify embedded `proot` ELF binaries, merged-manifest permissions, and `W^X` `extractNativeLibs=true` packaging inside the built APKs:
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
PocketSec executes tool forms exclusively through `SafeCommandBuilder` argument arrays (`List<String>` / `ProcessBuilder`, never `sh -c`), verifies downloaded rootfs archives and binaries with SHA-256, isolates `FileProvider` strictly to `filesDir/logs/`, enforces a compiled-APK merged-manifest permission allowlist, disables cloud and Android 12+ device-to-device backup extraction, and bounds terminal and log memory usage. See [SECURITY.md](SECURITY.md) for full details and vulnerability reporting instructions.

**Responsible Use:** PocketSec is intended solely for authorized security testing, educational labs, and Capture The Flag (CTF) competitions. Only scan or test networks, applications, and systems for which you have explicit permission.

## Privacy
PocketSec collects no personal data, analytics, usage telemetry, crash reports, or tracking identifiers, and declares strictly `android.permission.INTERNET` only (with file imports and downloads/exports handled via Android SAF, and explicitly saved logs shared only on user action via a logs-scoped `FileProvider`). See [PRIVACY.md](PRIVACY.md) for the complete privacy policy and local credential handling boundaries.

## Notice of AI-Assisted Development
- **Human Direction & Ownership:** Product concept, feature scope, system architecture, security invariants, user experience direction, real-device validation, release decisions, and legal and licensing compliance are defined and owned exclusively by the human maintainer.
- **Scope of AI Assistance:** AI coding assistants and structured multi-agent workflows (governed by repository rules) are used as development accelerators for implementation drafting, refactoring, documentation, test authoring, and preliminary review within strict maintainer-defined boundaries.
- **Verification & Accountability:** AI-assisted output is never merged on trust. Every change must pass deterministic automated CI verification (static analysis, schema validation, native and unit test suites, packaging and runtime dependency integrity checks), manual review, and hardware testing before release. Full engineering and security accountability rests solely with the maintainer.

## License
PocketSec is licensed under the **MIT License**. See [LICENSE](LICENSE) for the full license text.

### Third-Party Components & Trademark Notice
See [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) for complete third-party license notices, copyright statements, and corresponding source links:
- **Bundled Native Binaries (in APK):** `PRoot` (`libproot.so`, `libproot_loader.so`, **GPL-2.0-or-later**), `talloc` (`libtalloc.so`, **LGPL-3.0-or-later**), and `libandroid-shmem` (`libandroid-shmem.so`, **BSD-3-Clause**), provisioned via `scripts/fetch_proot_binaries.sh` and strictly allowlisted in CI by `scripts/verify_apk_proot.py`.
- **Android / Kotlin Libraries:** Jetpack/Compose, Kotlin, `kotlinx.serialization`, `kotlinx.coroutines`, and Apache Commons Compress (**Apache-2.0**).
- **Runtime-Downloaded Modules & Trademark Disclaimer:** PocketSec is an independent open-source interface. The 30 listed security tools and resource packs and Alpine Linux `minirootfs` are **not bundled** inside the APK; they are downloaded at runtime directly from official upstream sources under their own open-source licenses. PocketSec is not affiliated with, endorsed by, or sponsored by any upstream tool project or trademark owner.
