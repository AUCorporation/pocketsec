# Roadmap — PocketSec

## Phase 1: Foundation, CI/CD & Reference Catalog
- Repository setup via `gh` (`AUCorporation/pocketsec`), `.gitignore`, `README.md`, and GitHub Actions (`android-ci.yml`, `release.yml`).
- Gradle Kotlin DSL project skeleton (`com.aucorp.pocketsec`, `minSdk = 26`, `targetSdk = 35`, Compose + Material 3, `useLegacyPackaging = true`, `arm64-v8a`).
- Material You Monochrome Adaptive Icon (shield + `>_`) and buildable initial `MainActivity` shell.
- `schemas/module.schema.json` + reference `nmap.json`, `index.json`, and `nmap.md` (English).
- Two-tier audit + green CI.

## Phase 2: Alpine Bootstrap & Execution Engine
- `AlpineBootstrapManager` with SHA-256 verification.
- `ProotBackend` (`jniLibs` `W^X` compliant) + optional `RootBackend`.
- `SafeCommandBuilder` + `Flow<String>` live output streaming + unit tests.
- Device RAM & ABI detection.

## Phase 3: Material 3 UI & Dynamic Form Engine
- Theme (Dynamic Color + AMOLED Dark) and 4-tab `NavigationBar`.
- Store screen with category filters, install/uninstall, and size/root badges.
- Dynamic Form Engine (`ROOT` lock + `Snackbar`, `HIGH` warning, `conflicts_with`, live CLI preview).
- Offline Guide tabs (`Run`, `Quick Guide` with "Load into Form", `Output Tips`).

## Phase 4: Full MVP Catalog, Terminal & Logs
- Remaining 11 MVP tool manifests + `ctf-mini-wordlists` + English Markdown guides.
- Lightweight `Terminal` tab with bounded ring buffer and quick-key bar.
- `Logs & System` tab (output archive, storage breakdown, root/proot toggle).

## Phase 5: Hardening & v0.1.x Maintenance Releases (`v0.1.0` – `v0.1.7`)
- Low-RAM stress testing, full security audit, and signed GitHub Releases (`v0.1.0` through `v0.1.7`) with Obtainium-compatible APKs and `SHA256SUMS.txt`.
- Open-source license compliance infrastructure (`v0.1.3`): mandatory manifest `legal` metadata across all 15 modules, offline bundled license texts (`THIRD_PARTY_LICENSES.md`, `GPL-2.0`, `LGPL-3.0`, `GPL-3.0`, `Apache-2.0`), strict `.so` allowlisting in CI, and in-app **About & Open Source Licenses** dialog.
- Real-device CLI and runtime hardening (`v0.1.4` – `v0.1.7`): OpenBSD `netcat` positional port & `required_unless` validation, ANSI/VT100 sanitizer + `TERM=dumb`, CR (`\r`) & `ffuf` in-place progress framing, John the Ripper `value_separator="="` support, non-double-counted rootfs/module storage accounting, runtime cache cleanup, wordlist-preserving Alpine reinstall with optional automatic module restoration, `module_type: "resource"` support for `ctf-mini-wordlists`, and collapsible **Saved Wordlists** pack drawers.

---

## v0.2.0 Milestone — Expanded Toolkit & Field Ergonomics (Completed)

### Cross-Cutting Tagging Policy (Enforced Across All v0.2.0 Modules)
- **`requires_root: true` (`ROOT` badge):** Does **not** block non-root devices from opening or running a tool. PocketSec's built-in root detection greys out and disables only the specific root-only parameters while keeping non-root parameters fully usable (matching `nmap`'s `-sS`/`-O` vs. `-sT` behavior).
- **`resource_impact: "high"` (`HIGH` badge):** Applied to CPU-, RAM-, or bandwidth-intensive modules and parameters so users on 3–4 GB RAM devices receive clear inline warnings and Low-RAM advisories.

### Phase A: Foundation, License Readiness, Obtainium Docs & Existing Tool Enhancements (Completed)
- License schema & CI readiness for Phase B/C licenses (`AGPL-3.0-only`, `BSD-3-Clause`, `GPL-2.0-only`, `GPL-2.0-or-later`, `GPL-3.0-or-later`, `MIT`) plus optional `legal.license_notes` for tool-specific usage notices (e.g., Nikto database terms).
- Obtainium distribution documentation and verified one-click import link in `README.md` (preserving `android.permission.INTERNET`-only policy without `REQUEST_INSTALL_PACKAGES`).
- Enhancements to 3 existing modules:
  - `netcat`: optional Force IPv4 (`-4`) toggle to avoid IPv6 fallback noise on IPv4-only mobile networks.
  - `john`: optional Wordlist Mangling Rules (`--rules`) toggle marked `resource_impact: "high"`, enforcing wordlist-mode dependency and symmetric conflicts with `--incremental` and `--show`.
  - `ffuf`: optional Custom HTTP Header (`-H`) with CRLF injection protection, VHost `FUZZ` validation across `url` or `custom_header`, and a **VHost Discovery** preset.

### Phase B: 5 New Alpine 3.21 `apk` Modules (Completed)
- **`hydra`** (`AGPL-3.0-only`, `HIGH`): fast online login cracker for authorized labs.
- **`nikto`** (`GPL-2.0-only` + custom Nikto DB usage notice in `legal.license_notes`, `HIGH`): web server vulnerability scanner.
- **`aircrack-ng`** (`GPL-2.0-or-later`, `HIGH`): offline `.cap`/`.pcap` WPA/WPA2 auditing integrated with **Saved Wordlists**.
- **`sslscan`** (`GPL-3.0-or-later`): TLS/SSL cipher suite and certificate inspector.
- **`tcpdump`** (`BSD-3-Clause`): rootless offline `.pcap` inspection plus `requires_root: true` live interface capture (`-i`), with heavy capture options marked `HIGH`.

### Phase C: 2 New SHA-256-Verified Modules (Completed)
- **`subfinder`** (`MIT`): official `v2.17.0` `linux_arm64` / `linux_arm` static binary verified via SHA-256 (`-all` marked `HIGH`).
- **`searchsploit` (lightweight)** (`GPL-2.0-or-later`): pinned Exploit-DB `files_exploits.csv` paired with PocketSec's lightweight pure Python 3 stdlib search runner.

### Phase D: Release Gate (`v0.2.0`, Completed)
- Bumped to `0.2.0` (`versionCode = 9`), completed sequential Low + High audits, green Android CI across all 22 modules, and published the signed GitHub Release.

---

## v0.2.x Maintenance Line
- Strictly focused on real-device bug fixes, runtime stability, CLI edge-case hardening, and usability refinements across the 22-module catalog (no major new tool additions in `0.2.x`).

## v0.3.0 Planned Tool Expansion (Future Batch)
- **`rustscan`:** High-speed port scanner, subject to static/musl `aarch64` ELF compatibility verification inside Alpine 3.21 `proot`, mobile-safe `--batch-size` / `RLIMIT_NOFILE` defaults, and standalone `-g` / `--scripts none` operation so it does not implicitly invoke `nmap` when `nmap` is not installed.
- **`tshark`:** Deep protocol dissection complement to lightweight `tcpdump`, marked `resource_impact: "high"`, keeping rootless offline `.pcap` / `.pcapng` analysis available in `proot` mode while keeping live interface capture root-gated.
