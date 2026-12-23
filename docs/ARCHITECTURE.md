# Architecture — PocketSec

## 1. Overview
`PocketSec` (`com.aucorp.pocketsec`, repository `AUCorporation/pocketsec`) is a lightweight, modular Android security and CTF toolkit built for low-RAM devices (3–4 GB RAM). Users install a single small APK (~15–25 MB) and download only the security tools they need from an in-app modular store.

## 2. Layered Design
1. **Presentation Layer (`ui/`):**
   - Pure Jetpack Compose Material 3 (Dynamic Color + AMOLED Dark).
   - Monochrome Adaptive Icon (single-line geometric shield with centered `>_` terminal prompt).
   - 4 tabs: `My Tools`, `Store`, `Terminal`, `Logs & System`.
   - Dynamic Form Engine driven by JSON manifests (`ROOT` / `HIGH` badges, `conflicts_with`, live CLI preview).
2. **Domain & Execution Layer (`core/`, `domain/`):**
   - `SafeCommandBuilder`: Builds validated argument arrays (`List<String>`).
   - `ExecutionBackend`: Interface implemented by `ProotBackend` (default, no root) and `RootBackend` (optional `su`/`chroot`).
   - `AlpineBootstrapManager`: Downloads, SHA-256 verifies, and extracts Alpine `minirootfs`.
   - `ModuleInstaller`: Installs/removes Alpine `apk` packages, static Go binaries, or shared Python 3 tools.
3. **Data & Catalog Layer (`data/`, `assets/`):**
   - Declarative JSON manifests (`app/src/main/assets/catalog/*.json`) + `index.json`.
   - Offline English Markdown guides (`app/src/main/assets/guides/*.md`).
   - Local scan log archive (`.txt` / `.xml`) and storage usage tracker.
