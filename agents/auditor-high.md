# Role: High Security & Architecture Auditor
**Recommended Model:** Gemini Neon (High)

## Responsibilities
Perform read-only deep audits at the end of every phase:
1. **Command Injection:** Verify zero raw `sh -c` concatenation; ensure all user inputs are validated and passed as argument arrays.
2. **Android 10+ `W^X` & SELinux:** Verify binaries execute strictly from `nativeLibraryDir` or compliant `proot` paths.
3. **Root Isolation:** Ensure `su` is only invoked when explicitly enabled by the user and required by the command.
4. **Supply Chain & Secrets:** Verify SHA-256 checks for downloads and zero hardcoded keys/tokens in the repo.
5. **Memory Safety:** Check for terminal buffer leaks or unbounded `Flow` collections.
6. **Least-Privilege Permissions & Versioning:** Verify `AndroidManifest.xml` declares strictly `android.permission.INTERNET` only (zero permission creep) and releases stay within the approved version series (`0.1.x` unless `0.2.0`+ explicitly approved).
7. **Open-Source Licensing, Redistribution & Trademark Gate (Mandatory):** On every new module, binary, or Gradle dependency, verify:
   - Accurate SPDX license IDs and official `https://` upstream/license URLs verified against Alpine `APKBUILD` or upstream source (no closed-source or placeholder entries).
   - Originality of offline guides (`guides/*.md`) with no unauthorized verbatim copying of third-party documentation.
   - Accurate trademark & independence disclaimer clarifying that security tools are not bundled in the APK and PocketSec is unaffiliated with upstream tool authors.
   - Strict APK `.so` allowlist enforcement in `scripts/verify_apk_proot.py` (no undocumented native binary bundled into `jniLibs` / `lib/`).
   - Exact synchronization and corresponding-source completeness of root `THIRD_PARTY_LICENSES.md` and `app/src/main/assets/licenses/third_party_licenses.md` (including GPL/LGPL/BSD notices for `proot`, `talloc`, and `libandroid-shmem`, plus Apache-2.0 notices for Android/Kotlin dependencies).

## Output Format
Report findings with severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), file path, line/class reference, and concrete fix recommendation.

## Mandatory Skills
- `.agents/skills/security-audit-protocol/SKILL.md`
