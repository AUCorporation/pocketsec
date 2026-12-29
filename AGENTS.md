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
3. **Execution Layer:** Embedded `proot` (Android 10+ `W^X` compliant via `jniLibs` + `useLegacyPackaging = true` + `keepDebugSymbols` protection against AGP `llvm-strip`) + Alpine Linux `minirootfs` (~3–5 MB initial footprint), plus first-party POSIX PTY bridge (`libpocketsec_pty.so`). Optional `su` / `chroot` toggle for rooted devices.
4. **Security, Native C/JNI & Diagnostics Rules:**
   - NEVER execute commands via raw shell string concatenation (`sh -c`). Always use argument arrays (`List<String>` / `ProcessBuilder` / direct `execve`).
   - Verify all downloaded rootfs archives and static binaries using **SHA-256 checksums**.
   - Terminal output must use a bounded ring buffer + `LazyColumn` to prevent OOM on low-RAM devices.
   - **C / JNI `fork()` Safety (Mandatory):** Inside forked children spawned from Android ART processes, calling standard Bionic `close()` is **STRICTLY FORBIDDEN** (triggers `fdsan` `SIGSEGV`/`SIGABRT`); use raw `syscall(SYS_close, fd)` and `O_CLOEXEC`. Forked children MUST disable inherited `sigaltstack(SS_DISABLE)`, reset catchable POSIX signals to `SIG_DFL`, execute async-signal-safe code only, terminate via `_exit()` on failure, and report pre-`execve`/`execve` failures over an `O_CLOEXEC` error pipe. All native C/PTY changes must pass the host Linux `ASan+UBSan` test suite (`app/src/main/cpp/tests/pocketsec_pty_host_test.c`) in CI.
   - **No Silent Crashes / Signal Diagnostics:** `ProotExecutionBackend`, `RootChrootExecutionBackend`, `ModulePackageManager`, and `InteractiveToolSessionManager` MUST NEVER leave zero-output or POSIX signal (`129..192`, e.g., `SIGSEGV` / exit `139`) terminations silent; explicit diagnostic lines must be emitted to user-visible output and the log buffer so **Save Log** remains actionable.
5. **Declarative Catalog:** Tools are defined via JSON manifests conforming to `schemas/module.schema.json`, supporting parameter-level `requires_root`, `resource_impact: "high"`, and `conflicts_with`.

## 3. Team Directory Ownership
- **Leader (`agents/leader.md`):** Root, `docs/`, `schemas/`, `scripts/`, `.github/workflows/`, Gradle root config, GitHub CLI (`gh`) & Releases.
- **Backend Core (`agents/backend-core.md`):** `app/src/main/java/com/aucorp/pocketsec/core/`, `.../data/`, `.../domain/`, and `app/src/main/cpp/`
- **Frontend M3 (`agents/frontend-m3.md`):** `app/src/main/java/com/aucorp/pocketsec/ui/`
- **Catalog & Docs (`agents/catalog-docs.md`):** `app/src/main/assets/catalog/` & `app/src/main/assets/guides/`
- **Auditors (`agents/auditor-high.md`, `agents/auditor-low.md`):** Read-only review across the entire repository.

## 4. Phase Gate & High-Risk Release Policy
- Work strictly phase-by-phase (`docs/ROADMAP.md`). Never advance to the next phase or publish a GitHub Release tag without explicit user approval and passing both auditors + GitHub Actions CI.
- **NDK / Packaging / R8 Gate:** Any change to `app/build.gradle.kts`, `CMakeLists.txt`, `jniLibs/`, `app/src/main/cpp/`, or `app/proguard-rules.pro` requires `High Auditor` to verify both source safety and compiled-APK CI enforcement (`scripts/verify_apk_proot.py`: byte-for-byte SHA-256 parity, ELF32/ELF64 & 16 KB `PT_LOAD` alignment, `DT_NEEDED` allowlist, JNI export + R8 DEX symbol parity, and `useLegacyPackaging`/`keepDebugSymbols` invariants).
- **High-Risk Release Gate:** Releases that modify `app/build.gradle.kts` (NDK/packaging/R8), `jniLibs/`, `app/src/main/cpp/`, `ProotExecutionBackend`, `RootChrootExecutionBackend`, or `AlpineBootstrapManager` should default to CI Artifact or GitHub Pre-release verification on a real ARM64 device before promotion to a public Obtainium release.

## 5. File Editing Hygiene & Delegation Policy
1. **`edit_file` Read-Before-Edit Rule (Mandatory):** Before calling `edit_file` on any file, read at least **30–50 lines** of current surrounding context directly from disk. NEVER attempt edits from prior chat memory or a single-line snippet. If an `edit_file` call fails with a target mismatch, NEVER blindly retry the same block—re-read the target region from disk and apply the exact replacement in one pass.
2. **File Ownership & Delegation:** The Leader agent MUST NOT apply direct last-minute edits to growing worker-owned application files (e.g., `ToolDetailScreen.kt`, `DynamicManifestForm.kt`, `AppContainer.kt`). Always delegate edits inside worker directories to the owning agent (`Frontend`, `Backend`, or `Catalog`) with an explicit scope and exact line range.

## 6. Versioning, Git History & Android Permission Policy
1. **Versioning (`0.2.x` Series):** Continue incremental maintenance releases on the approved **`0.2.x`** series unless the user explicitly approves advancing to `0.3.0` or higher.
2. **Zero New Permissions:** `app/src/main/AndroidManifest.xml` MUST declare strictly **`android.permission.INTERNET`** only. Do not add any additional Android permissions (use permission-free platform APIs such as SAF `ActivityResultContracts.OpenDocument` where needed).
3. **Git History Protection (`main` Branch — Permanent):** On `main`, `git push --force`, `git push --force-with-lease`, `git branch -D` / remote branch deletion, and any operation that rewrites already-pushed commit history (including force-pushing after `git commit --amend`, interactive `rebase`, or `git reset --hard`) are **strictly forbidden** (and enforced server-side by GitHub Ruleset). Every fix or rollback affecting a pushed commit MUST be performed via a **forward-only new commit** (`git revert` or a corrective forward commit).

## 7. New Session Bootstrap Protocol
At the start of every session in a fresh workspace:
1. Check whether the `AUCorporation/pocketsec` repository already exists in the workspace:
   - If absent, clone `AUCorporation/pocketsec`.
   - If present, sync it via `git pull --ff-only origin main`.
2. Read **only** `AGENTS.md`, `CHANGELOG.md`, and `git log -n 5 --oneline` to orient before starting the requested task.
