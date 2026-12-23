# Security Policy

## Security Architecture & Guarantees

PocketSec is designed with defense-in-depth for running security utilities safely on resource-constrained Android devices (`minSdk = 26`, `targetSdk = 35`):

1. **Zero Shell-String Command Construction (Form Execution):**
   - Tool forms never build or execute `sh -c` strings. `SafeCommandBuilder` produces strictly validated `List<String>` argument arrays passed directly to `ProcessBuilder`.
   - `InputValidator` rejects null bytes, ISO control characters, shell metacharacters, leading-dash option injection on text/number fields, and path traversal (`..`) outside allowed directories (`/usr/share/wordlists/` and `/work/`).
   - Parameters marked `requires_root: true` are rejected whenever `ExecutionMode != ROOT`, and mutually exclusive parameters (`conflicts_with`) are enforced prior to execution.

2. **Android 10+ `W^X` & Supply-Chain Integrity:**
   - Embedded `proot` binaries (`libproot.so`, `libproot_loader.so`, `libtalloc.so`, `libandroid-shmem.so`) are packaged via `jniLibs` with `useLegacyPackaging = true` (`android:extractNativeLibs="true"`) and executed exclusively from read-only `applicationInfo.nativeLibraryDir`.
   - Prebuilt native binaries are never committed to Git. CI and release builds provision pinned binaries via `scripts/fetch_proot_binaries.sh` with mandatory SHA-256 verification and assert ELF presence and `W^X` packaging inside the built APK via `scripts/verify_apk_proot.py`.
   - All runtime downloads (Alpine `3.21.10` `minirootfs`, `static_binary` tools, and `wordlist_pack` archives) enforce HTTPS across redirects (`network_security_config.xml` disables cleartext traffic), constant-time SHA-256 verification (`Sha256Verifier`), automatic deletion on checksum mismatch, and `SafeTarExtractor` Zip Slip / symlink-chain / tar-bomb defenses.

3. **Root Mode Isolation & Least Privilege:**
   - The app declares only `android.permission.INTERNET`.
   - Root binary detection (`DeviceInspector`) is strictly passive filesystem inspection; `su` is never invoked at app startup.
   - Enabling `ExecutionMode.ROOT` requires explicit user confirmation via `RootEnableConfirmDialog`, is unavailable when no `su` binary is present, and automatically downgrades to `PROOT` if `su` disappears.
   - Switching `ExecutionMode` (`ROOT <-> PROOT`) immediately terminates any active interactive terminal session and cleanly unmounts `/dev` and `/proc` bind mounts under `Mutex` serialization.

4. **Data Privacy, Sharing & Memory Safety:**
   - Cloud backup and Android 12+ device-to-device (D2D) transfer are disabled (`allowBackup="false"`, `fullBackupContent="false"`, `res/xml/data_extraction_rules.xml`).
   - `FileProvider` (`res/xml/file_paths.xml`, `exported="false"`) grants read-only access exclusively to `filesDir/logs/` and never exposes `rootfs/` or `shared_prefs/`.
   - Terminal and tool outputs are capped at 2,000 lines (`RingBufferLogStore`) with 16 KB per-line caps and throttled UI snapshots; saved log previews are capped at 128 KB / 1,500 lines to prevent OOM on 3-4 GB RAM devices.

5. **Signed Release Enforcement:**
   - `.github/workflows/release.yml` requires configured repository signing secrets (`KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`) and fails fast rather than publishing unsigned APKs. Every release includes `SHA256SUMS.txt`.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in PocketSec (such as command/argument injection, path traversal, archive extraction escape, `FileProvider` over-exposure, or supply-chain integrity issues):

1. **Do not open a public GitHub Issue** with exploit details before the issue is triaged.
2. Report it privately using GitHub Security Advisories on [`AUCorporation/pocketsec`](https://github.com/AUCorporation/pocketsec/security/advisories).
3. Include a clear description of the affected component, reproduction steps or proof-of-concept, and potential impact.

We aim to acknowledge security reports within 72 hours and coordinate a fix and release promptly.
