# Security Policy

## Security Architecture & Guarantees

PocketSec is designed with defense-in-depth for running security utilities safely on resource-constrained Android devices (`minSdk = 26`, `targetSdk = 35`, `compileSdk = 37.2`):

1. **Compiled APK Merged-Manifest Permission Gate:**
   - `app/src/main/AndroidManifest.xml` declares strictly `android.permission.INTERNET` only.
   - `scripts/verify_apk_proot.py` enforces a permanent compiled-APK merged-manifest permission allowlist (pure-Python binary AXML parser cross-checked against `aapt2 dump permissions`), permitting only `android.permission.INTERNET` and AndroidX's signature-level (`protectionLevel = 2`) package-internal `com.aucorp.pocketsec.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION`. Any leaked system permission fails CI and Release builds.

2. **Credential & Privacy Isolation:**
   - Zero `sh -c` command construction exists anywhere in the codebase. `SafeCommandBuilder` produces strictly validated `List<String>` argument arrays passed directly to `ProcessBuilder`.
   - Dedicated transient credential fields and `ECHO`-off masked PTY prompts are never placed in CLI `argv`, command previews, command history, or saved logs. `ToolDetailRetainedState` and `ToolFormValuesCodec` exclude transient secrets when preserving form state across interactive session exits or configuration changes.
   - Native `pocketsec_pty_is_echo_disabled` (`pocketsec_pty_core.c`) distinguishes canonical no-echo password prompts (`ICANON != 0 && ECHO == 0`) from raw/line-editing PTY modes, paired with a ReDoS-hardened active-line `InteractivePasswordPromptDetector` so hidden-input masking clears cleanly once normal prompts return while preserving secret suppression and `F12` gating.
   - Atomic `0600` symlink-safe temporary sidecar files (`PGPASSFILE`, `SftpBatchFileSidecar`, `SftpAskpassSidecar` with `SSH_ASKPASS_REQUIRE=force` + one-shot `0700` `/usr/local/bin/pocketsec-ssh-askpass` rejecting host-key and MFA/OTP prompts and ordering `-o BatchMode=no` before `-b`, Root `RedisAuthEnvSidecar` + `0700` helper / Proot `REDISCLI_AUTH`, MariaDB `--defaults-extra-file`, SMB `-A`) are cleaned up unconditionally via `AtomicReference` + `NonCancellable` and PTY `onSessionCleanup`.

3. **Per-Tool Injection, Transfer & Resource Confinement:**
   - `InputValidator` rejects null bytes, ISO control characters, shell metacharacters, leading-dash option injection on text/number fields, and path traversal (`..`) outside allowed directories (`/usr/share/wordlists/`, `/usr/share/nuclei-templates/`, and `/work/`).
   - `SftpPathValidator`, `SmbPathValidator`, `RemoteUploadNameResolver`, and `RemoteDirectoryNameValidator` enforce strict single-segment names (UTF-8 ≤ 255 bytes, rejecting `.`/`..`, leading `-`, `$`, separators, quotes, shell escapes, wildcards including SFTP `[` / `]` bracket globs, and control characters without silent stripping), single-level `mkdir` (no `-p`), and confirmation-gated non-recursive deletion (`rm`/`del` for files and SFTP symlinks without following targets; `rmdir` for empty directories only), while keeping `DbExplorer` (`mariadb`, `psql`, `sqlite3`) strictly read-only.
   - `RemoteUploadSidecar` enforces symlink/canonical `/tmp` confinement, atomic `0600` creation, dual 25 MiB enforcement (`OpenableColumns.SIZE` pre-check plus 16 KiB streaming byte cap aborting at 25 MiB + 1 byte), and immediate deletion on overflow, error, or coroutine cancellation.
   - `SocatCommandPolicy` enforces structured network-only address specs and unconditionally blocks `EXEC:`, `SYSTEM:`, `SHELL:`, `exec=`, `system=`, and `shell=` directives.
   - `PenelopeCommandPolicy` enforces a case-sensitive listener-only flag allowlist and gates the mobile `F12` detach sequence (`\u001B[24~`) on `isRunning && !effectiveMasked`.
   - `NucleiCommandPolicy` blocks unsafe flags (`-code`, `-headless`, `-update`, `-config`, `-turl`), forces `-duc`, `-nc`, and `-jsonl`, and caps `-c`, `-bs`, `-rl`, `-timeout`, and `-retries`.
   - `NucleiTemplateCatalog` performs symlink-safe template browsing alongside idempotent `/root/.config/nuclei/.nuclei-ignore` preparation (`StandardOpenOption.CREATE_NEW`).
   - Parameters marked `requires_root: true` are rejected whenever `ExecutionMode != ROOT`, and mutually exclusive parameters (`conflicts_with`) are enforced prior to execution.

4. **Supply-Chain, Archive & Native Code Verification:**
   - Embedded Termux `proot 5.1.107.107` binaries (`libproot.so`, `libproot_loader.so`, `libtalloc.so`, `libandroid-shmem.so`) are packaged via `jniLibs` with `useLegacyPackaging = true` (`android:extractNativeLibs="true"`) and executed exclusively from read-only `applicationInfo.nativeLibraryDir`.
   - Prebuilt native binaries are never committed to Git. CI and release builds provision pinned SHA-256 verified binaries via `scripts/fetch_proot_binaries.sh` and enforce 2 ABI × 5 ELF 16 KB `PT_LOAD` alignment, `DT_NEEDED` allowlist, and JNI/R8 symbol parity checks via `scripts/verify_apk_proot.py`.
   - Native PTY code passes the `pocketsec_pty_host_test` 7/7 `ASan+UBSan` suite in CI.
   - All runtime downloads (Alpine `3.21.10` `minirootfs`, `static_binary` tools, and `wordlist_pack` archives) enforce HTTPS across redirects (`network_security_config.xml` disables cleartext traffic), constant-time SHA-256 verification (`Sha256Verifier`), automatic deletion on checksum mismatch, and `SafeTarExtractor` single-pass `CountingInputStream` defenses (Zip Slip, symlink/hardlink confinement, 50,000-entry and 256 MiB caps).
   - Release builds verify `releaseRuntimeClasspath` build-dependency isolation and byte-for-byte `THIRD_PARTY_LICENSES.md` asset parity.

5. **Root Mode Isolation, Data Privacy & Memory Safety:**
   - Root binary detection (`DeviceInspector`) is strictly passive filesystem inspection; `su` is never invoked at app startup.
   - Enabling `ExecutionMode.ROOT` requires explicit user confirmation via `RootEnableConfirmDialog`, is unavailable when no `su` binary is present, and automatically downgrades to `PROOT` if `su` disappears. Switching `ExecutionMode` (`ROOT <-> PROOT`) terminates any active interactive session and unmounts `/dev` and `/proc` bind mounts under `Mutex` serialization.
   - Cloud backup and Android 12+ device-to-device (D2D) transfer are disabled (`allowBackup="false"`, `fullBackupContent="false"`, `res/xml/data_extraction_rules.xml`).
   - `FileProvider` (`res/xml/file_paths.xml`, `exported="false"`) grants read-only access exclusively to `filesDir/logs/` and never exposes `rootfs/` or `shared_prefs/`.
   - Terminal and tool outputs are capped at 2,000 lines (`RingBufferLogStore`) with 16 KB per-line caps and 33 ms coalesced UI snapshots; saved log previews are capped at 128 KB / 1,500 lines to prevent OOM on 3-4 GB RAM devices.

6. **Signed Release Enforcement:**
   - `.github/workflows/release.yml` requires configured repository signing secrets (`KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`) and fails fast rather than publishing unsigned APKs. Every release includes `SHA256SUMS.txt`.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.3.x` | Yes |
| `< 0.3.0` | No (upgrade to `0.3.x`) |

## Reporting a Vulnerability

If you discover a security vulnerability in PocketSec (such as command/argument injection, path traversal, archive extraction escape, `FileProvider` over-exposure, or supply-chain integrity issues):

1. **Do not open a public GitHub Issue** with exploit details before the issue is triaged.
2. Report it privately using GitHub Security Advisories on [`AUCorporation/pocketsec`](https://github.com/AUCorporation/pocketsec/security/advisories).
3. Include a clear description of the affected component, reproduction steps or proof-of-concept, and potential impact.

We aim to acknowledge security reports within 72 hours and coordinate a fix and release promptly.
