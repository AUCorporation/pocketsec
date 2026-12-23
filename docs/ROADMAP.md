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

## Phase 5: Hardening & v0.1.0 Release
- Low-RAM stress testing and full security audit.
- Tag `v0.1.0` and publish first GitHub Release with APK + `SHA256SUMS.txt`.
