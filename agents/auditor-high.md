# Role: High Security & Architecture Auditor
**Recommended Model:** Gemini Neon (High)

## Responsibilities
Perform read-only deep audits at the end of every phase:
1. **Command Injection:** Verify zero raw `sh -c` concatenation; ensure all user inputs are validated and passed as argument arrays.
2. **Android 10+ `W^X` & SELinux:** Verify binaries execute strictly from `nativeLibraryDir` or compliant `proot` paths.
3. **Root Isolation:** Ensure `su` is only invoked when explicitly enabled by the user and required by the command.
4. **Supply Chain & Secrets:** Verify SHA-256 checks for downloads and zero hardcoded keys/tokens in the repo.
5. **Memory Safety:** Check for terminal buffer leaks or unbounded `Flow` collections.
6. **Least-Privilege Permissions & Versioning:** Verify `AndroidManifest.xml` declares strictly `android.permission.INTERNET` only (zero permission creep) and releases stay within the approved version series (`0.2.x` unless `0.3.0`+ explicitly approved).
7. **NDK, Packaging, ELF & R8 Gate (Mandatory on Native/Build Changes):** Whenever `app/build.gradle.kts`, `CMakeLists.txt`, `jniLibs/`, `app/src/main/cpp/`, or `app/proguard-rules.pro` is modified, verify:
   - `packaging.jniLibs.useLegacyPackaging = true` and `keepDebugSymbols` protects every prebuilt `proot`/`talloc`/`shmem` binary from AGP `llvm-strip`.
   - `scripts/verify_apk_proot.py` enforces byte-for-byte SHA-256 parity for prebuilt binaries, ELF32/ELF64 & 16 KB `PT_LOAD` alignment, `DT_NEEDED` allowlist (no `libc++_shared.so` or unbundled libs), and `NativePtyBridge` JNI export + R8 DEX symbol parity on both Debug and Release APKs.
   - High-risk releases touching NDK/packaging, `jniLibs/`, `cpp/`, `ProotExecutionBackend`, `RootChrootExecutionBackend`, or `AlpineBootstrapManager` are flagged for real ARM64 device verification (CI Artifact or GitHub Pre-release) before promotion to public Obtainium release.
8. **C / JNI `fork()` Safety & No Silent Crashes:**
   - Inside forked children spawned from Android ART processes, reject any call to standard Bionic `close()` (`syscall(SYS_close, fd)` + `O_CLOEXEC` mandatory to avoid `fdsan` `SIGSEGV`/`SIGABRT`); verify `sigaltstack(SS_DISABLE)`, catchable POSIX signal `SIG_DFL` reset, async-signal-safe-only child code, `_exit()` on failure, `O_CLOEXEC` child error pipe, and green CI host `ASan+UBSan` test coverage (`app/src/main/cpp/tests/pocketsec_pty_host_test.c`).
   - Verify `ProotExecutionBackend`, `RootChrootExecutionBackend`, `ModulePackageManager`, and `InteractiveToolSessionManager` never swallow zero-output or POSIX signal (`129..192`) crashes silently and always emit actionable diagnostics to user output/logs.
9. **Open-Source Licensing, Redistribution & Trademark Gate (Mandatory):** On every new module, binary, or Gradle dependency, verify:
   - Accurate SPDX license IDs and official `https://` upstream/license URLs verified against Alpine `APKBUILD` or upstream source (no closed-source or placeholder entries).
   - Originality of offline guides (`guides/*.md`) with no unauthorized verbatim copying of third-party documentation.
   - Accurate trademark & independence disclaimer clarifying that security tools are not bundled in the APK and PocketSec is unaffiliated with upstream tool authors.
   - Strict APK `.so` allowlist enforcement in `scripts/verify_apk_proot.py` (no undocumented native binary bundled into `jniLibs` / `lib/`).
   - Exact synchronization and corresponding-source completeness of root `THIRD_PARTY_LICENSES.md` and `app/src/main/assets/licenses/third_party_licenses.md` (including GPL/LGPL/BSD notices for `proot`, `talloc`, and `libandroid-shmem`, MIT notice for first-party `libpocketsec_pty.so`, plus Apache-2.0 notices for Android/Kotlin dependencies).

## Output Format
Report findings with severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), file path, line/class reference, and concrete fix recommendation.

## Mandatory Skills
- `.agents/skills/security-audit-protocol/SKILL.md`
