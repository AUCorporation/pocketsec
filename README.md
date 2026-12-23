# PocketSec

**PocketSec** (`com.aucorp.pocketsec`) is a lightweight, open-source, modular Android security and CTF toolkit designed for low-to-mid-range Android devices (3–4 GB RAM, limited storage).

Install a compact Material You (Material 3) APK and download only the security modules you need on demand—backed by an embedded Android 10+ `W^X`-compliant `proot` + Alpine Linux `minirootfs` runtime, with optional root (`su`/`chroot`) execution for advanced flags.

## Key Features (Roadmap)
- **Pure Material 3 (Material You):** Android 12+ Dynamic Color and optional pure black AMOLED dark mode—zero glassmorphism, glow, or graphical bloat.
- **Modular On-Demand Catalog:** Declarative JSON manifests (`schemas/module.schema.json`) with parameter-level `ROOT`, `HIGH` resource impact warnings, and `conflicts_with` rules.
- **Built-in Offline Guides:** Beginner-friendly English Markdown guides with one-tap CTF presets.
- **Android 10+ `W^X` Safe Execution:** Embedded `proot` packaged via `jniLibs` (`useLegacyPackaging = true`), strict argument-array execution (`List<String>` / `ProcessBuilder`, zero `sh -c`), and SHA-256 verification for downloaded toolchains.
- **Low-RAM Friendly:** Bounded terminal ring buffer and lightweight Alpine packages targeting `arm64-v8a` (with `armeabi-v7a` compatibility).

## Project Status
Currently in **Phase 1: Foundation, CI/CD & Reference Catalog**. See [docs/ROADMAP.md](docs/ROADMAP.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for details.

## Building Locally
Requirements: JDK 17 and Android SDK (API 35).

```bash
# Validate catalog manifests against schemas/module.schema.json
python3 scripts/validate_catalog.py

# Run Android lint, unit tests, and debug APK build
./gradlew lintDebug testDebugUnitTest assembleDebug
```

## Responsible Use
PocketSec is intended solely for authorized security testing, educational labs, and Capture The Flag (CTF) competitions. Only scan or test networks and systems for which you have explicit permission.

## License
Open-source project by AUCorporation.
