# Changelog

All notable changes to **PocketSec** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased (Release Candidate)

### Added
- **Foundation & CI/CD:** Gradle Kotlin DSL (`minSdk = 26`, `targetSdk = 35`, `arm64-v8a` and `armeabi-v7a`), Material You Monochrome Adaptive Icon (geometric shield + `>_`), SHA-256 verified Gradle 8.11.1 wrapper, catalog JSON schema (`schemas/module.schema.json`), automated GitHub Actions CI (`android-ci.yml`), and signed Obtainium-compatible release pipeline (`release.yml`).
- **Alpine 3.21 Bootstrap & Execution Engine:**
  - `AlpineBootstrapManager` with pinned official Alpine `3.21.10` (`aarch64` / `armv7`) HTTPS download, constant-time SHA-256 verification (`Sha256Verifier`), Zip Slip and symlink-chain safe extraction (`SafeTarExtractor`), DNS (`9.9.9.9` / `1.1.1.1`) and Alpine `main`/`community` repository setup, and confirmed environment reset.
  - `ProotExecutionBackend` (Android 10+ `W^X`-compliant execution from `nativeLibraryDir`) and opt-in `RootChrootExecutionBackend` (`su` / `chroot` with `Mutex`-serialized `/dev` and `/proc` bind-mount cleanup).
  - `SafeCommandBuilder` and `InputValidator` enforcing strict typed argument arrays (`List<String>`), zero `sh -c`, root flag locks, and bidirectional `conflicts_with` checks.
  - `ModulePackageManager`, `InstalledModulesStore`, `StorageUsageCalculator`, and passive `DeviceInspector` (RAM, ABI, and non-intrusive `su` binary detection).
- **Material 3 UI & Dynamic Form Engine:**
  - Pure Material 3 theme supporting Android 12+ Dynamic Color, high-contrast fallback palettes, and optional AMOLED pure black (`#000000`) dark mode.
  - 4-tab navigation (`My Tools`, `Store`, `Terminal`, `Logs & System`) backed by lightweight manual DI (`PocketSecApp` / `AppContainer`) and `SharedPreferencesSettingsRepository`.
  - Dynamic manifest form renderer with live shell-quoted CLI preview, `ROOT` locked switches + confirmation dialog, `HIGH` resource impact + Low-RAM advisories, and 3-tab Tool Detail screen (`Run`, `Quick Guide` with dependency-free Markdown viewer and **Apply to Form** presets, `Output Tips`).
- **Full 15-Module MVP Catalog & Offline Guides:** `nmap`, `dig`, `whois`, `netcat`, `ssh`, `smbclient`, `ffuf` (`v2.3.0` static binary), `curl`, `sqlmap`, `mariadb`, `john`, `exiftool`, `strings`, `radare2`, and `ctf-mini-wordlists` (Debian `dirb 2.22` wordlists), each with offline English guides, CTF presets, and output tips.
- **Interactive Terminal & Saved Logs Archive:** App-scoped `/bin/sh` session (`TerminalSessionManager`) with bounded 2,000-line `RingBufferLogStore`, quick-key bar (`CTRL`/`^C`/`^D`/`^L`/`TAB`/`|`/`-`/`/`/`ESC`/`↑`/`↓`), OOM-safe 128 KB / 1,500-line log archive viewer, `logs/`-scoped `FileProvider` sharing, and per-module storage breakdown.

### Hardening & Verification
- Enabled R8 code minification and resource shrinking (`isMinifyEnabled = true`, `isShrinkResources = true`) with verified `kotlinx.serialization` ProGuard rules.
- Added automated `proot` ELF binary provisioning (`scripts/fetch_proot_binaries.sh`) and APK `W^X` verification (`scripts/verify_apk_proot.py`) in CI and Release workflows.
- Added Low-RAM stress tests (50,000+ line ring buffer / terminal floods, 5 MB log truncation, concurrent mode switches) and a 15-module command/option/path injection test matrix (87 JVM unit tests total).
- Restricted Android permissions strictly to `INTERNET`, enforced HTTPS-only network security configuration, disabled cloud and Android 12+ device-to-device backup extraction, and passed two-tier security audits on every phase.
