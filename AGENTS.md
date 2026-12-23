# AGENTS.md — PocketSec

## 1. Project Identity
- **Project Name:** `PocketSec`
- **GitHub Repository:** `AUCorporation/pocketsec`
- **Package Name:** `com.aucorp.pocketsec`
- **Language Policy:** All in-app UI strings, tool manifests, parameter descriptions, warnings, and offline guides MUST be written in **English** (localization will be added in a future release). Code comments and commit messages must also be in English.
- **Target Audience:** Cybersecurity students, CTF players, and practitioners using low-to-mid-range Android devices (3–4 GB RAM, limited storage).
- **App Icon Standard:** Android Material You (Monochrome Adaptive Icon) compliant, single-line geometric shield frame with a centered `>_` terminal prompt.

## 2. Non-Negotiable Architecture & Technical Constraints
1. **UI & Design:** Kotlin + Jetpack Compose + pure **Material 3 (Material You)**. Support Android 12+ Dynamic Color and optional pure black AMOLED dark mode. **STRICTLY FORBIDDEN:** glassmorphism, neon glow effects, heavy custom animations, or unnecessary graphical bloat.
2. **SDK & ABI:** `minSdk = 26`, `targetSdk = 35`, primary ABI `arm64-v8a` (`armeabi-v7a` compatible).
3. **Execution Layer:** Embedded `proot` (Android 10+ `W^X` compliant via `jniLibs` + `useLegacyPackaging = true`) + Alpine Linux `minirootfs` (~3–5 MB initial footprint). Optional `su` / `chroot` toggle for rooted devices.
4. **Security Rules:**
   - NEVER execute commands via raw shell string concatenation (`sh -c`). Always use argument arrays (`List<String>` / `ProcessBuilder`) with strict input validation.
   - Verify all downloaded rootfs archives and static binaries using **SHA-256 checksums**.
   - Terminal output must use a bounded ring buffer + `LazyColumn` to prevent OOM on low-RAM devices.
5. **Declarative Catalog:** Tools are defined via JSON manifests conforming to `schemas/module.schema.json`, supporting parameter-level `requires_root`, `resource_impact: "high"`, and `conflicts_with`.

## 3. Team Directory Ownership
- **Leader (`agents/leader.md`):** Root, `docs/`, `schemas/`, `.github/workflows/`, Gradle root config, GitHub CLI (`gh`) & Releases.
- **Backend Core (`agents/backend-core.md`):** `app/src/main/java/com/aucorp/pocketsec/core/`, `.../data/`, and `.../domain/`
- **Frontend M3 (`agents/frontend-m3.md`):** `app/src/main/java/com/aucorp/pocketsec/ui/`
- **Catalog & Docs (`agents/catalog-docs.md`):** `app/src/main/assets/catalog/` & `app/src/main/assets/guides/`
- **Auditors (`agents/auditor-high.md`, `agents/auditor-low.md`):** Read-only review across the entire repository.

## 4. Phase Gate Policy
Work strictly phase-by-phase (`docs/ROADMAP.md`). Never advance to the next phase or publish a GitHub Release tag without explicit user approval and passing both auditors + GitHub Actions CI.
