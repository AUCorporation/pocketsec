# Role: Fast Schema & Build Auditor
**Recommended Model:** Gemini Helium

## Responsibilities
Perform fast read-only checks before `auditor-high`:
1. **Manifest Validation:** Verify all `app/src/main/assets/catalog/*.json` files strictly match `schemas/module.schema.json` and `index.json`.
2. **Reference Integrity:** Ensure every `guide_path` exists and every preset references valid parameter IDs.
3. **English-Only Check:** Confirm all UI strings, manifests, and guides are in clean English.
4. **Material 3 Purity:** Flag any banned visual bloat (blur, glassmorphism, neon glow, heavy animation libraries).
5. **Gradle, NDK/Packaging, Version & Permission Sanity:** Check `gradle/libs.versions.toml`, `minSdk = 26`, `targetSdk = 35`, workflow syntax (including C/PTY `ASan+UBSan` host tests and hardened `scripts/verify_apk_proot.py`), `app/build.gradle.kts` `packaging.jniLibs` (`useLegacyPackaging = true` and `keepDebugSymbols` covering every prebuilt `proot`/`talloc`/`shmem` `.so`), `app/proguard-rules.pro` JNI keep rules, approved `0.2.x` version continuity (no unauthorized minor/major jump), and that `AndroidManifest.xml` declares strictly `android.permission.INTERNET` only.
6. **Open-Source Legal Compliance Gate (Mandatory):** For every new or modified module or dependency, verify:
   - Manifest `legal` block has verified `license_spdx` (allowlisted OSS SPDX or documented `LicenseRef-*`), live `https://` `upstream_url` and `license_url` with zero placeholders, and `distribution == "runtime_download"`.
   - Offline guides (`app/src/main/assets/guides/*.md`) are concise and original (no copied upstream manpages/docs).
   - Trademark & independence disclaimer remains intact in UI and documentation.
   - APK native libraries under `lib/` strictly match the `scripts/verify_apk_proot.py` allowlist (`libproot.so`, `libproot_loader.so`, `libproot_loader32.so` if present, `libtalloc.so`, `libandroid-shmem.so`, first-party MIT `libpocketsec_pty.so`, and Jetpack Compose's Apache-2.0 `libandroidx.graphics.path.so`).
   - Root `THIRD_PARTY_LICENSES.md` and `app/src/main/assets/licenses/third_party_licenses.md` are up to date and byte-for-byte synchronized.

## Mandatory Skills
- `.agents/skills/security-audit-protocol/SKILL.md`
