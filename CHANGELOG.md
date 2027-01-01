# Changelog

All notable changes to **PocketSec** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.1] - 2027-01-01

### Added
- **SFTP Password Authentication in Standard Explorer:** Enabled transient in-memory `Session Credentials` password support for `sftp` backed by `SftpAskpassSidecar` (`SSH_ASKPASS_REQUIRE=force`, atomic symlink-safe `0600` password sidecar, and one-shot `0700` `/usr/local/bin/pocketsec-ssh-askpass` helper responding strictly to `password`/`passphrase` prompts while rejecting host-key and MFA/OTP prompts) with `-o BatchMode=no` ordered before `-b` (preserving `-o BatchMode=yes` when no password is supplied) and keeping raw secrets out of `argv`, Live Command Preview (`SSH_ASKPASS=[redacted sftp askpass]`), and logs across both Proot and Root backends.
- **Remote File Upload, Directory Creation & Confirmed Non-Recursive Delete (SFTP & SMB):** Added symmetric 25 MiB SAF `Upload File…` (`ActivityResultContracts.OpenDocument`, atomic symlink-safe `0600` `RemoteUploadSidecar` with dual `OpenableColumns.SIZE` pre-check + 16 KiB streaming cap aborting at 25 MiB + 1 byte and cancellation-safe cleanup, strict `RemoteUploadNameResolver`, and SFTP `[` / `]` bracket-glob blocking), single-level `Create Directory…` (`mkdir` without `-p`, shared `RemoteDirectoryNameValidator` enforcing single-segment UTF-8 ≤ 255 bytes and rejecting `.`/`..`, leading `-`, `$`, traversal, glob, and control characters without silent stripping, inline Material 3 `AlertDialog` validation, `AtomicReference` + `NonCancellable` cleanup, and `"already exists"` detection), and 48dp per-card `Delete` with irreversible full-path `AlertDialog` confirmation (`rm`/`del` for files and SFTP symlinks without following targets; non-recursive `rmdir` for empty directories only), automatic directory refresh, and full active-execution/live-session locking (including breadcrumb navigation), while keeping `DbExplorer` (`mariadb`, `psql`, `sqlite3`) strictly read-only.

### Fixed
- **Real OpenSSH SFTP Listing & Hybrid Session Lifecycle Fixes:** Updated `SftpListParser` to parse real OpenSSH `sftp> ls -la` output (`?` hard-link counts, `[.+@]` ACL suffixes, double-spaced single-digit dates, ISO timestamps, spaces in filenames, and symlinks); fixed post-`Terminate & Exit` button lockups via memory-only `ToolDetailRetainedState` (excluding transient secrets via `ToolFormValuesCodec`) and `NonCancellable` PTY termination; added unified `ExplorerPausedForInteractiveSessionCard` (`Open Terminal` + `View Raw Output`) and SAF download locks across all 5 hybrid explorer tools (`sftp`, `smbclient`, `mariadb`, `psql`, `sqlite3`).
- **Interactive PTY Hidden-Input Masking Fix:** Narrowed native `pocketsec_pty_is_echo_disabled` (`pocketsec_pty_core.c`) to canonical no-echo prompts (`ICANON != 0 && ECHO == 0`) and paired it with a ReDoS-hardened active-line `InteractivePasswordPromptDetector`, eliminating stuck `Hidden input mode active` states after entering passwords in `sftp`, `ssh`, `psql`, `mariadb`, `smbclient`, `sqlite3`, `radare2`, `penelope`, and other raw/line-editing PTY sessions while preserving secret suppression, history/log exclusion, and Penelope `F12` gating.

### Changed
- Aligned `README.md` and `SECURITY.md` with `v0.3.1` SFTP/SMB file explorer transfers, directory creation, non-recursive deletion, `SSH_ASKPASS`, and PTY hardening.
- Bumped Android `versionCode` to `17` and `versionName` to `"0.3.1"`.

## [0.3.0] - 2026-12-31

### Added
- **5 Built-In Alpine v3.21 Tools (Phase 1 — `22 → 27` Modules, `13` `INTERACTIVE`-Capable Tools):**
  - **`sqlite3` (`hybrid` + `db_explorer` + `Quick`):** Added read-only `SqliteDbExplorer` (`-readonly -json`, `kotlinx.serialization.json` on `Dispatchers.Default`, `50 × 50 × 256` OOM bounds, strict double-quoted identifier escaping, SAF local database selection) reusing virtualized `dbExplorerItems`.
  - **`psql` (`hybrid` + `db_explorer` + `Quick`):** Added read-only `PostgresDbExplorer` (`-w -X`, `PGOPTIONS=-c default_transaction_read_only=on`, `Dispatchers.Default` TSV parsing, preserving `-d`) with atomic `0600` symlink-safe `PgPassFileSidecar` (`PGPASSFILE` env isolation, `[redacted pgpass file]` previews, `NonCancellable` + PTY `onSessionCleanup` deletion), reusing `dbExplorerItems`, plus `nmap` port `5432`/PostgreSQL handoff.
  - **`sftp` (`hybrid` + `file_explorer` + `Quick`):** Added `SftpFileExplorer` (`BatchMode=yes`, `SftpBatchFileSidecar` atomic `0600`, `SftpPathValidator` blocking `!` local shell escapes, wildcards, quotes, and `..` traversal, IPv6 bracketing, `250`-entry `ls -la` parsing on `Dispatchers.Default`, and bounded `25 MiB` SAF `Save to Device…` downloads via `SftpDownloadSidecar`), reusing virtualized `fileExplorerItems` (`skipShares = true` + password-auth interactive guidance), plus `nmap` port `22`/SSH → `SFTP` handoff alongside `SSH`.
  - **`redis-cli` (`hybrid` + `Quick`):** Added `RedisClientPolicy` with allowlisted `REDISCLI_AUTH` isolation (Proot env / Root `0600` `RedisAuthEnvSidecar` + `0700` helper, never `-a`/`--pass` in argv, `[redacted REDISCLI_AUTH]` previews), safe subcommand tokenization, TLS/ACL/DB-index parameters, and `nmap` port `6379`/Redis handoff.
  - **`socat` (`hybrid` + `Quick`):** Added structured `SocatCommandPolicy` (`tcp_connect`, `tcp_listen`, `tls_connect`, `udp_connect`, `tcp_forward`; TLS `verify=1` default) strictly blocking `EXEC:`, `SYSTEM:`, `SHELL:`, `exec=`, `system=`, and `shell=` directives; extended `TerminalReadinessEvaluator`, `InteractiveExecutionPolicy`, SPDX `WITH` exception validation (`blessing`, `PostgreSQL`, `GPL-2.0-only WITH OpenSSL-Exception`), offline guides, and synchronized `THIRD_PARTY_LICENSES.md` / `app/src/main/assets/licenses/third_party_licenses.md`.
- **Penelope, Nuclei & Optional `nuclei-templates` (Phase 2 — `27 → 30` Modules, `15` `INTERACTIVE`-Capable Tools):**
  - **`penelope` (`v0.21.0`, `GPL-3.0-or-later`, `interactive` PTY + `F12` Detach):** Added SHA-256-pinned `penelope.py` (pure Python 3 stdlib, zero `pip` deps) with optional `STATIC_BINARY` runtime APK dependency (`python3`) and shared-package uninstall protection in `ModulePackageManager`, strict case-sensitive listener-only `PenelopeCommandPolicy` (blocking `-s`/`--serve`, `-e`/`--exec`, `-c`/`--connect`, `-j`/`--jump`, `-dd`, `-cu`), `TerminalReadinessEvaluator` rules, allowlisted `InteractiveControlKey.F12` (`\u001B[24~`) gated on `isRunning && !effectiveMasked`, a dedicated **`F12`** mobile detach control chip + `Quick` commands in `InteractiveToolSessionScreen`, and atomic PTY terminal-exit log snapshot flushing in `InteractiveToolSessionManager`.
  - **`nuclei` (`v3.11.1`, `MIT`, `explorer_mode: "nuclei_jsonl"`, `HIGH` badge):** Added SHA-256-pinned static Go binaries (`arm64-v8a` + `armeabi-v7a`, `CGO_ENABLED=0`), `NucleiCommandPolicy` enforcing mobile-safe concurrency/rate/timeout caps (`-c 10 [1..50]`, `-bs 10 [1..50]`, `-rl 30 [1..150]`, `-timeout 5 [1..30]`, `-retries 1 [0..3]`, `-duc`, `-nc`, `-jsonl`), confined template paths (`/usr/share/nuclei-templates` or SAF `/work/*.yaml`), missing-template preset guards, and strict rejection of `-code`, `-headless`, `-update`/`-ut`, `-config`/`-rc`, `-turl`, and `-ud`; built `Dispatchers.Default` `kotlinx.serialization.json` `NucleiJsonlParser` (OOM-capped at `500` findings), virtualized `LazyListScope.nucleiJsonlExplorerItems` (`Explorer` ↔ `Raw Output` + `Save Log` + severity filters/search/copy), and `nmap` HTTP/HTTPS → `Nuclei` port handoff.
  - **`nuclei-templates` (`v10.5.5`, `MIT`, optional `resource` pack):** Added allowlisted `resource_target_dir` (`usr/share/nuclei-templates`) schema/validator and `ModulePackageManager` single-root tarball unwrap + `StorageUsageCalculator` partition tracking (zero double-counting), read-only `Overview` tab in `ResourcePackDetailScreen`, offline guides, and synchronized `THIRD_PARTY_LICENSES.md` / `app/src/main/assets/licenses/third_party_licenses.md`.
- **Nuclei Ergonomics & Clean Offline Output:**
  - Added symlink-safe O(1) `Dispatchers.IO`-cached `NucleiTemplateCatalog` category discovery, an inline Material 3 installed-template status row & `FilterChip` selector (`Technologies`, `Misconfig`, `Exposures`, `CVEs`, `SSL`, `DNS`, `Network`) + one-tap `Install Templates` Store shortcut directly below `Template Path or File (-t)` (keeping presets consistently in `Quick Guide`), and symlink-safe idempotent `NucleiRuntimeConfig` creation of `/root/.config/nuclei/.nuclei-ignore` on install and pre-run to silence cosmetic offline `-duc` missing-file `[ERR]` lines.
- **Determinate Staged Install Progress & Explicit Busy-State Isolation:**
  - Added real byte, single-pass `SafeTarExtractor` `CountingInputStream` extraction, and `ApkInstallProgressParser` (`(k/N)`) install progress tracking (`ModuleInstallProgress`, 120 ms / 1% `InstallProgressThrottler`, graceful indeterminate fallback), explicit `ModuleBusyOperationTracker` (`INSTALLING` / `UNINSTALLING`) eliminating transient end-of-install `Removing…` flicker, and per-card recomposition-isolated Material 3 `ModuleInstallProgressSection` across `StoreScreen`, `ResourcePackDetailScreen`, and `ToolDetailScreen`.

### Changed
- **Catalog Copy, Centralized Authorized Use & Maintenance:**
  - Streamlined `penelope` and `sqlmap` catalog card descriptions for uniform technical copy and added a dedicated Material 3 **Responsible & Authorized Use** card in `Logs & System`.
  - Pinned verified Termux `proot 5.1.107.107` archives (`arm64-v8a` and `armeabi-v7a`) with synchronized GPL-2.0 corresponding source links and license parity, and refreshed `README.md` and `SECURITY.md` for the 30-module `v0.3.0` release.
  - Bumped Android `versionCode` to `16` and `versionName` to `"0.3.0"`.

## [0.2.6] - 2026-12-30

### Performance
- **Compose Scroll Virtualization & Off-Main Explorer Parsing (Phase 1):**
  - Replaced the monolithic `item(key = "visual_explorer")` wrapper in `ToolDetailScreen` with direct `LazyListScope` virtualization across all 6 visual explorers (`SearchSploit`, `Nmap`, `Sqlmap`, `DbExplorer`, `FileExplorer`, and `Radare2` sections/strings/functions/disassembly), backed by collision-free `ExplorerVirtualizationKeys`, explicit `contentType`s, `@Immutable` UI filter/table-layout helpers (`computeTableColumnLayout`), memoized filtered lists, and shared horizontal disassembly scrolling.
  - Moved all 6 visual explorer parsers (`SearchSploit`, `Nmap` XML, `Sqlmap`, `MariaDB`, `smbclient`, `radare2`) explicitly off `Dispatchers.Main` onto `Dispatchers.Default` (`*Async` entry points, eliminating synchronous `SearchSploit` parsing from Compose composition) and hoisted hot-path regex/port constants.
- **I/O Isolation, Stream Coalescing & Terminal Virtualization (Phase 2):**
  - Added thread-safe in-memory caching and `Dispatchers.IO` `*Async` entry points to `CatalogRepository`, async `Dispatchers.IO` paths in `OutputArchiver` (with pre-split `LogPreviewResult.lines`) and `StorageUsageCalculator`, IO-snapshot-backed `AppContainer.isModuleInstalled()`, and zero-allocation immutable snapshot memoization (`isEmpty()`, `revision()`) in `RingBufferLogStore`.
  - Tightened terminal, interactive PTY, and standard-run output coalescing from `75 ms` to `33 ms` (~30 FPS) with serialized 64-line burst flushing while preserving instantaneous `TerminalReadinessEvaluator` / `isEchoDisabled` detection and guaranteed session-end flushes.
  - Replaced monolithic Saved Log Preview `Text` and Saved Logs list in `LogsAndSystemScreen` with line-virtualized `LazyColumn` and memoized per-module storage sorting; added burst-resilient `TerminalAutoScrollPolicy` with an overlaid bottom-end **Bottom** pill and isolated terminal recomposition across `InteractiveToolSessionScreen` and `TerminalScreen`.
- **Bottom-Navigation Tab-Switch Caching & State Preservation (Pre-Release Hardening):**
  - Added monotonic-generation, single-flight `SnapshotRefreshCoordinator` in `AppContainer` (`refreshLogsAndStorageIfNeeded`, `notifyLogsAndStorageChanged`, `refreshRuntimeStateIfNeeded`, `isRefreshingLogsAndStorage`) with explicit invalidation on installs, uninstalls, log mutations, execution mode switches, and an explicit Storage Breakdown **Refresh** button to eliminate redundant startup reconciles and unconditional full rootfs filesystem walks on `Logs & System` tab switches.
  - Hoisted top-level `LazyListState`s (`My Tools`, `Store`, `Terminal`, `Logs & System`), `Store` category chip scroll/filter state, pre-filtered `Store`/`My Tools` lists, and `rememberSaveableStateHolder` in `PocketSecAppRoot`, annotated `StoreModuleItem` with `@Immutable`, added `TabNavigationPolicy` (guarding redundant re-taps), and replaced per-row `SimpleDateFormat` allocations in `LogsAndSystemScreen` with a memoized `DateTimeFormatter` map.

### Security
- **Compiled APK Merged-Manifest Permission Gate (`scripts/verify_apk_proot.py`):**
  - Added a permanent compiled-APK merged-manifest permission allowlist gate (pure-Python binary AXML parser + `aapt2 dump permissions` cross-check) to `scripts/verify_apk_proot.py` for both Debug and Release APKs, enforcing `android.permission.INTERNET` as required, allowing only `androidx.core`'s explicitly declared signature-level package-internal `com.aucorp.pocketsec.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` (`protectionLevel = 2`) as an exception, and failing CI/Release builds on any leaked Android system permission.

### Changed
- **Code Cleanup & `compileSdk 37.2` / Compose BOM `2026.12.00` Platform Upgrade (Phase 3):**
  - Removed 6 unused legacy monolithic explorer composables superseded by `LazyListScope` virtualization and dead resources/imports (net −1,792 lines), consolidated shared Material 3 explorer primitives into `ExplorerSharedComponents.kt`, and removed the unused `form_wordlist_bundled_badge` string resource.
  - Migrated `app/build.gradle.kts` to `compileSdk` `37.2` (keeping `targetSdk = 35` and `minSdk = 26`), upgraded `androidx.core:core-ktx` (`1.15.0` → `1.20.0`) and `androidx.compose:compose-bom` (`2024.12.01` → `2026.12.00`, bringing Compose `1.13.1` and Material 3 `1.5.0`), migrated cleanly to `LocalClipboard` + `ClipEntry`, `LocalResources.current`, and Material 3 `1.5.0` trailing-`content` `ListItem` without lint suppressions, and synchronized `THIRD_PARTY_LICENSES.md` and `app/src/main/assets/licenses/third_party_licenses.md`.
- Bumped Android `versionCode` to `15` and `versionName` to `"0.2.6"`.

## [0.2.5] - 2026-12-29

### Added
- **Reusable Database & Remote File Explorers (`mariadb` & `smbclient`):**
  - Extended `schemas/module.schema.json`, `scripts/validate_catalog.py`, and `ExplorerMode` with `"db_explorer"`, `"file_explorer"`, and `"binary_json"` (permitted strictly on `module_type == "tool"`), expanding the unified Material 3 `INTERACTIVE` badge to 8 tools (`ssh`, `netcat`, `radare2`, `searchsploit`, `nmap`, `sqlmap`, `mariadb`, `smbclient`).
  - Added tool-agnostic explorer contracts (`DbExplorerState`/`DbTablePreview` capped at `50 × 50 × 256` and `RemoteFileExplorerState`/`RemoteFileEntry` capped at `250` entries / `25 MiB` downloads) designed for reuse by future database and remote-file modules.
  - Added owner-only (`0600`), symlink-safe temporary credential sidecars (`MariaDbCredentialSidecar` injecting `--defaults-extra-file` at index 1 and `SmbAuthFileSidecar` via `-A`, cleaned up unconditionally in `finally` and via `InteractiveToolSessionManager.start(onSessionCleanup = ...)`), paired with non-saveable `PasswordVisualTransformation` UI fields and `[redacted credential file]` command previews so transient session passwords never appear in CLI arguments, previews, or saved logs.
  - Upgraded `mariadb` to `"execution_mode": "hybrid"` + `"explorer_mode": "db_explorer"` with optional one-shot `-e` (`query`, bypassed in Interactive Terminal Mode), strict backtick-quoted SQL identifier validation (`MariaDbIdentifierValidator`), `--batch` TSV escape decoding (`MariaDbBatchParser`), and read-only `SHOW DATABASES` / `SHOW TABLES` / `SHOW COLUMNS` / `SELECT ... LIMIT 50` steps.
  - Upgraded `smbclient` to `"execution_mode": "hybrid"` + `"explorer_mode": "file_explorer"` with `-L` share / `ls` directory parsing (`IPC$`/`PRINT$`/`ADMIN$` special share badges), strict `SmbPathValidator` blocking `;`, `"`, `\`, `` ` ``, `$`, `..`, control chars, and `!` shell escapes in `-c` commands, and bounded 25 MiB SAF `CreateDocument` downloads (`Save to Device…`) without adding Android storage permissions.
  - Added `TerminalReadiness` rules for `mariadb` and `smbclient`, expanded `PortHandoffPlanner` (`3306`/`mysql`/`mariadb` → `mariadb`, `445`/`139`/`smb` → `smbclient`), added **Interactive Terminal & Visual Explorer** sections to `guides/mariadb.md` and `guides/smbclient.md`, and built reusable Material 3 `DbExplorerView` / `FileExplorerView` composables with connection-key isolation and `!isInstalled` locks.
- **Visual Binary Inspector (`radare2`) & Collapsible Interactive `Quick` Commands:**
  - Added read-only `Radare2BinaryExplorer` (`Radare2ExplorerCommandBuilder` + `Radare2JsonParser`, zero `sh -c`, zero `-w`, `ToolExecutionGuard.requireInstalled()` enforced) and pure Material 3 `Radare2BinaryExplorerView` (`Explorer` ↔ `Raw Output` preserving `Save Log`) with `Sections` (`iSj`), `Strings` (`izj`), and `Functions` (`aflj`) tabs, OOM caps (`200` sections, `500` strings/functions, `400` disassembly lines, `4 MiB` raw JSON cap), and strict hex-address-only (`0x[0-9a-f]+`) disassembly (`pdf` with automatic `pd 120` fallback) that never interpolates untrusted function names into `r2` `-c` commands.
  - Extended `schemas/module.schema.json`, `scripts/validate_catalog.py`, `ToolManifest`, and `CatalogRepository` with schema-validated `interactive_quick_commands` (strictly on `interactive`/`hybrid` executable tools, max 10 items, zero ASCII control chars, preserving single trailing space on `auto_send: false` templates); upgraded `radare2.json` to `"explorer_mode": "binary_json"`, populated `interactive_quick_commands` and offline guide notes across all 5 PTY-capable tools (`ssh`, `netcat`, `radare2`, `mariadb`, `smbclient`), and added a collapsed-by-default collapsible **`Quick`** command drawer to `InteractiveToolSessionScreen` strictly disabled when `!isRunning` or `effectiveMasked` (`isEchoDisabled` / manual lock) while preserving the single-layer `adjustResize` + `imePadding` IME layout chain.

### Security
- **Build Toolchain Hardening & CI Automation:**
  - Upgraded Gradle Wrapper (`8.11.1` → `9.9.4` with verified official `distributionSha256Sum`), Android Gradle Plugin (`8.7.3` → `9.5.3` with built-in Kotlin and `compilerOptions` migration while preserving `useLegacyPackaging = true`, `keepDebugSymbols`, and R8 `NativePtyBridge` rules), Kotlin (`2.0.21` → `2.5.0`), `kotlinx-serialization-json` (`1.7.3` → `1.13.0`), `kotlinx-coroutines` (`1.9.0` → `1.11.0`), Apache Commons Compress (`1.27.1` → `1.28.0`, bringing patched runtime transitive `commons-io:2.20.0` and `commons-lang3:3.18.0`), and SHA-pinned GitHub Actions (`gradle/actions/wrapper-validation` `4.4.3` → `6.5.0`, `actions/setup-python` `5.6.0` → `7.1.0`, `actions/setup-java` `4.9.1` → `6.3.0`), reducing open Dependabot alerts from 65 to 9 (0 runtime alerts) without brittle `resolutionStrategy` overrides.
  - Added a permanent CI `releaseRuntimeClasspath` isolation guard verifying that build-time-only toolchain packages (`org.bouncycastle:*`, `io.netty:*`, `gradle-core`, `jose4j`, `jdom2`, `protobuf-java`, `guava`, `httpclient`) never enter the shipped Release APK runtime classpath and that transitive Apache Commons runtime dependencies remain patched; added grouped weekly `.github/dependabot.yml` with a 7-day version-update cooldown; synchronized `THIRD_PARTY_LICENSES.md` and `app/src/main/assets/licenses/third_party_licenses.md`.

### Documentation
- **Transparency & Governance:**
  - Added permanent [PRIVACY.md](PRIVACY.md) documenting PocketSec's zero-telemetry commitment, single-permission (`INTERNET`) boundary, Android SAF imports/exports, logs-scoped `FileProvider` sharing, sandboxed transient credential handling, and user-initiated network activity.
  - Added **Privacy** and **Notice of AI-Assisted Development** sections to `README.md`, and added the permanent non-destructive `main`-branch Git history protection policy (forbidding force-pushes, branch deletion, and history rewrites; mandating forward-only commits) to `AGENTS.md`.

### Changed
- Bumped Android `versionCode` to `14` and `versionName` to `"0.2.5"`.

## [0.2.4] - 2026-12-27

### Added
- **Unified `INTERACTIVE` Badge, Hybrid PTY Mode (`netcat`, `radare2`) & Readiness-Gated `Open Terminal`:**
  - Extended `schemas/module.schema.json`, `scripts/validate_catalog.py`, and `ToolManifest` with backward-compatible `execution_mode: "hybrid"` (`standard` | `interactive` | `hybrid`) and `explorer_mode` (`none` | `cards` | `ports` | `guided_db`, permitted strictly on `module_type == "tool"`), plus derived `ToolManifest.isInteractiveCapable` driving tonal Material 3 `INTERACTIVE` badges (`FlowRow`-wrapped alongside `ROOT`/`HIGH`) across **Store**, **My Tools**, and **Tool Detail** for all 6 interactive-capable tools (`ssh`, `netcat`, `radare2`, `searchsploit`, `nmap`, `sqlmap`).
  - Added `InteractiveExecutionPolicy` and `SafeCommandBuilder` suppressed-parameter support (`buildForInteractiveMode`) for hybrid tools: `netcat` disables Interactive Terminal Mode when Zero-I/O scan (`-z`) is active and suppresses `-w` (`timeout`) in Interactive Terminal Mode so idle sessions stay open (greying out `Timeout (seconds)` with *"Disabled in Interactive Terminal Mode so idle sessions stay open"* and restoring the saved value when turned off); `radare2` preserves `-q` / `-c` batch mode by default and bypasses `-q` in Interactive Terminal Mode while keeping optional `-c` startup commands intact before dropping to `[0x...]>`.
  - Added `TerminalReadiness` (`NOT_APPLICABLE`, `CONNECTING`, `READY`, `ENDED`) and `TerminalReadinessEvaluator` in `InteractiveToolSessionManager`, enabling **Open Terminal** strictly when `isRunning && readiness == READY` (blocking premature transitions on fatal errors or unreachable hosts, supporting `ssh` prompts/`ECHO`-off, `netcat` verbose confirmations or 500 ms quiet-session stability, and `radare2` prompts/startup output, preserving **Output** and **Save Log** on exit and across Detach/Back).
  - Updated `netcat.json` and `radare2.json` to `"execution_mode": "hybrid"` and added **Interactive Session Commands** sections to `guides/netcat.md` and `guides/radare2.md`.
- **Material 3 Visual Explorers (`Explorer` ↔ `Raw Output`) for `searchsploit`, `nmap`, and `sqlmap`:**
  - **`searchsploit` (`explorer_mode: "cards"`):** Added `SearchSploitExplorerParser` (OOM-capped at 300 entries, digit-only `exploit-db.com` URL guard) and `SearchSploitExplorerView` (`Card View` ↔ `Raw Table`) with keyword/type filters, `EDB-<id>` cards, and one-tap **Copy Path** / **Copy EDB-ID / URL** actions while preserving raw table output and **Save Log**.
  - **`nmap` (`explorer_mode: "ports"`):** Added XXE-hardened `NmapXmlParser` (4 MiB size cap, `disallow-doctype-decl`/entity rejection allowing only Nmap's benign bare `<!DOCTYPE nmaprun>`), symlink-safe `NmapXmlSidecar` (`-oX` temp XML deleted unconditionally in `finally` on `Dispatchers.IO`), `PortHandoffPlanner`, and `NmapPortsExplorerView` (`Visual Summary` ↔ `Raw Output`) with Host/Port/Service cards and one-shot **Send to…** handoff (`ssh`, `nikto`, `ffuf`, `sslscan`, `netcat`, `searchsploit`) plus uninstalled-tool **Store** guidance.
  - **`sqlmap` (`explorer_mode: "guided_db"`):** Added `SqlmapGuidedValidator` (strict identifier allowlist rejecting leading `-`, whitespace, and control chars), `SqlmapGuidedExplorerParser` (`db:table` composite isolation, 50-column / 256-char cell OOM caps), `SqlmapGuidedActionBuilder` (`--batch` + bounded `--dump --start 1 --stop 20`), and `SqlmapGuidedExplorerView` (`Guided Explorer` ↔ `Raw Output`) with breadcrumbs (`Databases` › `<db>` › `<table>`), horizontally scrollable 20-row preview, and active-run concurrency/target-change locking.
  - Updated `searchsploit`, `nmap`, and `sqlmap` manifests (`explorer_mode`) and offline guides (**Visual Explorer Mode** / **Guided Explorer Mode**), backed by full JUnit parser, XXE, handoff, injection, readiness, and UI policy test suites.

### Fixed
- **Verified Package Uninstall (Ghost-Uninstall Fix) & Installed-State Store/Execution Guards:**
  - Hardened `ModulePackageManager.uninstall()` to terminate matching active PTY sessions (`InteractiveToolSessionManager.terminateIfMatching`) and active runs before removal, compute exclusive Alpine APK packages via set difference (`computeExclusiveApkPackages`) so shared packages and shared binaries (`protectedRelativePaths`) declared by other still-installed modules are never removed, invoke `apk del --no-network -- <packages>`, perform strict post-uninstall verification against both `/lib/apk/db/installed` and rootfs binary paths (throwing `PackageOperationException` and preserving `InstalledModulesStore` on any surviving package/binary), clean up confined recorded paths and unowned stray binaries safely, and refresh storage usage cleanly.
  - Added defense-in-depth `ToolExecutionGuard` (`ModuleNotInstalledException`) enforced across `InteractiveToolSessionManager.start()` and standard/`sqlmap` guided runs in `ToolDetailScreen` so uninstalled modules cannot execute even if stale binaries exist in rootfs.
  - Added `StoreCardActionPolicy` disabling **Open** / **View** (`enabled = false`) for all uninstalled tools and resource packs in **Store**, preventing duplicate uninstall clicks while busy, surfacing real uninstall error messages in Snackbar, and adding a Material 3 not-installed banner + **Go to Store** button with disabled **Run** / **Open Terminal** / guided-step actions on `ToolDetailScreen` and `ResourcePackDetailScreen`.
- **Interactive Terminal IME Layout & Runtime Maintenance:**
  - Added `android:windowSoftInputMode="adjustResize"` on `MainActivity` (keeping strictly `android.permission.INTERNET` only) and paired `WindowInsets.systemBars` with a single-layer `.consumeWindowInsets(innerPadding).imePadding()` chain (plus `SnackbarHost` `.consumeWindowInsets(WindowInsets.navigationBars).imePadding()` and `snapshotFlow` open-only auto-scroll) across `InteractiveToolSessionScreen`, `TerminalScreen`, `ToolDetailScreen`, `ResourcePackDetailScreen`, and `PocketSecAppRoot`, keeping the `TopAppBar` anchored and eliminating the keyboard-height blank gap above the soft keyboard.
  - Updated pinned Termux `proot` packages in `scripts/fetch_proot_binaries.sh` to `5.1.107.106` with verified SHA-256 digests and synchronized `docs/PROOT_PROVISIONING.md`, `THIRD_PARTY_LICENSES.md`, and `app/src/main/assets/licenses/third_party_licenses.md`.

### Changed
- Bumped Android `versionCode` to `13` and `versionName` to `"0.2.4"`.

## [0.2.3] - 2026-12-26

> **First stable release superseding `v0.2.0`:** Replaces `[BROKEN]` pre-releases `v0.2.1` and `v0.2.2` by fixing AGP `llvm-strip` corruption of bundled `proot`/`talloc` ELF binaries, and delivers working Nikto HTTPS (`perl-net-ssleay`) + `-nolookup` fixes, preset target/primary-input preservation, and the first-party POSIX PTY engine (`libpocketsec_pty.so`) with inline **Output** + **Open Terminal** interactive SSH sessions.

### Added
- **Hardened APK/ELF/JNI/R8 Gates & Native C/PTY `ASan+UBSan` Host Test Suite:**
  - Upgraded `scripts/verify_apk_proot.py` with mandatory byte-for-byte SHA-256 parity for all 8 prebuilt `proot`/`talloc`/`android-shmem` binaries (`app/src/main/jniLibs/<abi>/`), pure-Python ELF32/ELF64 structural validation (`arm64-v8a`/`armeabi-v7a` class, machine, `PT_LOAD` bounds, and 16 KB Android 15+ page alignment), `DT_NEEDED` system-library allowlist enforcement (forbidding `libc++_shared.so`, unbundled libraries, or stripped `SHT_DYNAMIC` sections on `PT_DYNAMIC` ELFs), `NativePtyBridge` `.dynsym` JNI export + R8 `classes*.dex` symbol parity, `app/proguard-rules.pro` keep-rule verification, and `app/build.gradle.kts` `useLegacyPackaging`/`keepDebugSymbols` configuration guards.
  - Refactored `app/src/main/cpp/pocketsec_pty.c` into a JNI-free POSIX core (`pocketsec_pty_core.h` / `pocketsec_pty_core.c`) with a thin JNI wrapper and added a 7-test standalone Linux host test suite (`app/src/main/cpp/tests/pocketsec_pty_host_test.c`) wired into `.github/workflows/android-ci.yml` and `.github/workflows/release.yml` under `gcc -Wall -Wextra -Werror -fsanitize=address,undefined` (covering inherited fd `SYS_close` cleanup, `SIGUSR1` `SIG_DFL` reset, `TIOCSWINSZ` clamping, `err_pipe` `EXECVE`/`CHDIR` `ENOENT` reporting, incomplete prompt round-trip, real `termios` `ECHO` toggling, `eventfd` + `poll` read and blocked-writer wakeup, and `SIGTERM` → `SIGKILL` process-group teardown).
  - Hardened `AGENTS.md`, `agents/auditor-low.md`, and `agents/auditor-high.md` with permanent NDK/Packaging/R8, C/JNI `fork()` `fdsan`-safety, zero-silent-crash diagnostics, and high-risk pre-release device verification gates; marked `v0.2.1` and `v0.2.2` as `[BROKEN]` pre-releases.

### Fixed
- **Prebuilt `proot`/`talloc` ELF Protection (`SIGSEGV` / `exit 139` Regression Fix) & PTY Concurrency Hardening:**
  - Added `packaging.jniLibs.keepDebugSymbols` protection in `app/build.gradle.kts` for `libproot.so`, `libproot_loader.so`, `libproot_loader32.so`, `libtalloc.so`, and `libandroid-shmem.so` (while keeping `useLegacyPackaging = true` and CMake compilation of `libpocketsec_pty.so`), preventing AGP's NDK `llvm-strip` from corrupting `patchelf`-rewritten ELF binaries into `SIGSEGV` (`exit 139`) crashes during `apk` module installs and interactive `ssh` sessions.
  - Made PTY master I/O non-blocking (`O_NONBLOCK`) with `eventfd` wakeup-aware `poll()` in both `pocketsec_pty_read()` and `pocketsec_pty_write()`, moved `InteractiveToolSessionManager` preemption strictly off the caller/UI thread onto `ioDispatcher`, eliminated blocking `waitpid` under `waitLock` so `SIGKILL` escalation is never starved when a child closes its PTY early, and synchronized `signalProcessGroup()` with `waitLock` to eliminate PID-reuse signaling races.
  - Updated `ProotExecutionBackend` to propagate optional `PROOT_LOADER_32` when `libproot_loader32.so` is present, and updated `ModulePackageManager.runInRootfsChecked` to format POSIX signal terminations (`129..192`, e.g., `terminated by signal 11 (SIGSEGV)`) and empty-output failures cleanly without trailing colons.

### Changed
- Supersedes `[BROKEN]` `v0.2.1` and `v0.2.2` as the first stable release after `v0.2.0` (including Nikto HTTPS `perl-net-ssleay` & `-nolookup` fixes, preset target/primary-input preservation, and the first-party POSIX PTY engine with inline **Output** + **Open Terminal** interactive SSH flow).
- Bumped Android `versionCode` to `12` and `versionName` to `"0.2.3"`.

## [0.2.2] - 2026-12-26 [BROKEN]

> **⚠️ BROKEN RELEASE:** Prebuilt `proot`/`talloc` ELF binaries in this APK were corrupted by AGP `llvm-strip`, causing immediate `exit 139` (`SIGSEGV`) on tool install and execution; do not install (remain on `v0.2.0` or upgrade to `v0.2.3+`).

### Fixed
- **POSIX PTY `SIGSEGV` (`Exited 139`) Fix & Failure Diagnostics:**
  - Resolved instant child-process crashes on Android 11+ caused by Bionic `fdsan` triggering on inherited descriptors by switching child fd cleanup in `app/src/main/cpp/pocketsec_pty.c` to raw `syscall(SYS_close, fd)`, disabling inherited `sigaltstack(SS_DISABLE)`, resetting 22 catchable POSIX signals to `SIG_DFL`, and adding a `pipe2(err_pipe, O_CLOEXEC)` child error channel reporting exact pre-`execve`/`execve` step + `errno` failures.
  - Aligned `InteractiveToolSessionManager.buildEffectiveEnvironment` 1:1 with `ProcessRunner`, fixed the `stopLocked()`/`finally` exit-code race, and logged explicit `[PocketSec]` signal (`129..192`, e.g., `SIGSEGV`/exit `139`) and silent-exit diagnostic lines into `RingBufferLogStore` so **Save Log** always remains usable.

### Changed
- **Inline Interactive Launch (`Output`) & `Open Terminal` Flow:**
  - Interactive PTY tools (`ssh`) now start inline on `ToolDetailScreen`, streaming initial connection output, errors, host-key prompts, and `password:` prompts directly into **Output** with immediate **Save Log** support.
  - Added an **Open Terminal** button alongside **Run**/**Stop** and **Save Log** to attach to the existing live PTY session in `InteractiveToolSessionScreen` with preserved history, **Detach** / **Terminate & Exit** / **Stay** back-navigation options, and active-session exit confirmation on `ToolDetailScreen` to prevent orphan processes.
- Bumped Android `versionCode` to `11` and `versionName` to `"0.2.2"`.

## [0.2.1] - 2026-12-26 [BROKEN]

> **⚠️ BROKEN RELEASE:** Prebuilt `proot`/`talloc` ELF binaries in this APK were corrupted by AGP `llvm-strip`, causing immediate `exit 139` (`SIGSEGV`) on tool install and execution; do not install (remain on `v0.2.0` or upgrade to `v0.2.3+`).

### Added
- **First-Party POSIX PTY Engine & Interactive SSH Session:**
  - Added backward-compatible `execution_mode` (`"standard"` default, `"interactive"` allowed strictly on `module_type == "tool"`) across `schemas/module.schema.json`, `scripts/validate_catalog.py`, and `ToolManifest` (`ToolExecutionMode`), enabling `"execution_mode": "interactive"` on `ssh.json` while keeping all other 21 modules on standard execution.
  - Added a zero-dependency, MIT-licensed first-party C/JNI PTY bridge (`app/src/main/cpp/pocketsec_pty.c` → `libpocketsec_pty.so`, 16 KB page-aligned for `arm64-v8a` and `armeabi-v7a`, allowlisted in `scripts/verify_apk_proot.py` and kept in `proguard-rules.pro`) using `/dev/ptmx`, `setsid`, `TIOCSCTTY`, `TIOCSWINSZ`, direct `execve` (zero `sh -c`), `eventfd`/`poll`/`ReentrantReadWriteLock` fd-reuse protection, serialized FIFO writes, `termios` `ECHO` detection, and `SIGTERM` → `SIGKILL` process-group teardown, wired into `InteractiveToolSessionManager` with `TerminalLineProcessor` live incomplete-prompt emission (`yes/no` fingerprint and `password:` prompts).
  - Updated `ProotExecutionBackend` and `RootChrootExecutionBackend` for `interactivePty = true` (`TERM=xterm`, symlink-safe writable `0700` `rootfs/root` for `~/.ssh/known_hosts`, and optional `/dev/pts` bind-mount in `ROOT` chroot mode) while keeping `TERM=dumb` + `NO_COLOR=1` for all standard tools.
  - Added dedicated Material 3 `InteractiveToolSessionScreen` launched directly from `ToolDetailScreen` **Run** (without switching to the Alpine Terminal tab), featuring a top-left Back/Terminate confirmation dialog when active, Stop/Clear/Save Log actions, quick control bar (`^C`, `^D`, `TAB`, `ESC`, `~.`, `|`, `-`, `/`, `↑`, `↓`), `imePadding()`, and automatic `ECHO`-off + manual password masking excluded from history and saved logs; added an **Interactive Session Commands** section to `guides/ssh.md`.

### Fixed
- **Nikto HTTPS & DNS Fixes:**
  - Removed `-nolookup` (`no_lookup`) from both Nikto presets (`quick_web_audit` and `https_header_misconfig`), changed its default to `false`, and updated `nikto.json` and `guides/nikto.md` to warn that `-nolookup` disables all DNS resolution and aborts domain scans (`+ ERROR: -nolookup set, but given name`).
  - Added Alpine's `perl-net-ssleay` (`Artistic-2.0`) to `nikto.json` (`packages` and `legal.license_notes`) for full HTTPS/TLS scanning, upgraded `ModulePackageManager.isModulePresentInRootfs` to verify full `manifest.packages` sets (automatically flagging legacy `v0.2.0` Nikto installs for clean one-tap upgrade) with partial-uninstall safety preserving shared `perl`/`openssl`, and added `openssl` to `StorageUsageCalculator`'s shared base list for non-double-counted accounting.
- **Preset Target Preservation:**
  - Updated `ToolFormStateReducer.onApplyPreset` so applying a preset resets option flags cleanly (aligned with `SafeCommandBuilder.buildFromPreset`) while preserving user-entered target and primary input fields (`required`, `required_unless`, `file_picker`, or `url`/`file_path`/`wordlist_path` formats) unless overridden by the preset or excluded by `conflicts_with` / `requires_root`; added explicit opposing-field clears to `searchsploit.json` and `tcpdump.json` presets.

### Changed
- Bumped Android `versionCode` to `10` and `versionName` to `"0.2.1"`.

## [0.2.0] - 2026-12-25

### Added
- **Catalog Expanded from 15 to 22 Modules (7 New Security & CTF Modules):**
  - **Subfinder (`subfinder`, SHA-256-verified static binary):** Official `projectdiscovery/subfinder v2.17.0` (`MIT`, verified `linux_arm64.zip` + `linux_arm.zip` SHA-256 digests, Zip-Slip protected extraction with `LICENSE.md` preserved under `/usr/local/share/pocketsec/licenses/subfinder/LICENSE`), lightweight non-root card with parameter-level `HIGH` warning on `-all`, and symmetric `-d`/`-dL` conflict + `required_unless` validation.
  - **SearchSploit (Lite) (`searchsploit`, SHA-256-verified `python_dataset`):** Lightweight offline Exploit-DB index (`GPL-2.0-or-later`) downloading only pinned official `files_exploits.csv` and `LICENSE.md` (commit `a4f10f5f`, SHA-256 verified) paired with PocketSec's pure Python 3 stdlib reader (`/usr/local/bin/pocketsec-searchsploit`, zero subprocess/network calls), `InputFormat.CVE_ID` validation/normalization, non-double-counted storage accounting, ghost-module reconciliation, and safe uninstall preserving shared `python3`.
  - **Hydra (`hydra`, Alpine 3.21 `apk`):** Online network logon cracker (`AGPL-3.0-only`, module-level `HIGH`, non-root) with `-l`/`-L` and `-p`/`-P` symmetric conflicts + `required_unless`, **Saved Wordlists** pickers, positional `target`/`service`/`service_args`, and strict `hydra_form` validation.
  - **Nikto (`nikto`, Alpine 3.21 `apk`):** Web server vulnerability scanner (`GPL-2.0-only`, Alpine 3.21 `nikto.pl` binary, module-level `HIGH`, non-root) with non-interactive defaults (`-nointeractive`, `-ask no`), mobile-friendly `-maxtime`, and `legal.license_notes` documenting LibWhisker (`BSD-2-Clause`) and Nikto `databases/` usage terms.
  - **Aircrack-ng (`aircrack-ng`, Alpine 3.21 `apk`):** Rootless offline `.cap`/`.pcap` WPA/WEP handshake auditing (`GPL-2.0-or-later` + OpenSSL exception note, module-level `HIGH`) with SAF capture picker, **Saved Wordlists** picker (`-w`), and strict `mac_address` BSSID validation (`-b`).
  - **sslscan (`sslscan`, Alpine 3.21 `apk`):** Lightweight non-root TLS/SSL cipher and certificate inspector (`GPL-3.0-or-later` + OpenSSL exception note) with `host_or_host_port` target validation, `--connect-timeout=<sec>` (`value_separator: "="`), `--ipv4`, `--show-certificate`, `--no-colour`, and STARTTLS options.
  - **tcpdump (`tcpdump`, Alpine 3.21 `apk`):** Hybrid packet analyzer (`BSD-3-Clause`, `requires_root_any: true`) keeping rootless SAF `.pcap` reading (`-r`) fully usable in `proot` mode while locking only live interface capture (`-i`, `-p`, `-s`, `requires_root: true`) on non-root devices, with symmetric `-r`/`-i` conflicts and single-argument positional BPF filtering.
- **Existing Tool Enhancements (`netcat`, `john`, `ffuf`):**
  - **Netcat:** Added optional Force IPv4 (`-4`, `force_ipv4`) toggle and guide notes to avoid IPv6 fallback errors on IPv4-only mobile networks.
  - **John the Ripper:** Added optional Wordlist Mangling Rules (`--rules`, `enable_rules`, marked `resource_impact: "high"`) with schema-driven `requires_params: ["wordlist"]` enforcement and symmetric `conflicts_with` against `--incremental` and `--show`.
  - **ffuf:** Added optional Custom HTTP Header (`-H`, `custom_header`, `input_format: "http_header"`) with CRLF/header-injection rejection in `InputValidator`, `FUZZ` placeholder validation across `url` or `custom_header` in `SafeCommandBuilder`, a **VHost Discovery** preset, and updated `-H`/`-fs` guide examples.
- **Schema, UI, License & Obtainium Distribution Improvements:**
  - Added optional `legal.license_notes`, `requires_params`, and module-level `resource_impact` across `schemas/module.schema.json`, `scripts/validate_catalog.py`, `ToolManifest`, `ToolDetailScreen`, `OpenSourceLicensesDialog`, and `PocketSecAppRoot` (honoring explicit module-level `resourceImpact` precedence for Store/My Tools `HIGH` badges).
  - Added an **Install & Auto-Update via Obtainium** section in `README.md` with a verified one-click import link (`apkFilterRegEx: pocketsec-v.*-arm64\.apk`), preserving PocketSec's strict single-permission (`android.permission.INTERNET` only) and zero-`sh -c` security model.
  - Expanded catalog, storage accounting, `SafeCommandBuilder`, form reducer, injection-matrix, and end-to-end `SearchSploitRunnerTest` JUnit suites across all 22 modules.

### Changed
- Bumped Android `versionCode` to `9` and `versionName` to `"0.2.0"`.

## [0.1.7] - 2026-12-25

### Added
- **Non-Executable Resource Pack Support (`module_type: "resource"`):**
  - Extended `schemas/module.schema.json`, `scripts/validate_catalog.py`, `ToolManifest`, `CatalogIndexEntry`, and `SafeCommandBuilder` with backward-compatible `module_type` (`"tool"` default, `"resource"` for non-executable data/wordlist packs), rejecting accidental CLI execution of resource packs and allowing `binary` omission with empty `parameters`/`presets`.
  - Converted `ctf-mini-wordlists` to `"module_type": "resource"`, removing the artificial `ls` launcher parameters/presets and rewriting `guides/ctf-mini-wordlists.md` for Saved Wordlists drawer usage.
  - Updated `My Tools` to show executable tools only, added `Wordlist Pack` / `Resource` badges in `Store`, and replaced the `Run` view for resource packs in `ToolDetailScreen` with a read-only 2-tab view (**Included Wordlists** + **Quick Guide**).
- **Collapsible Saved Wordlists Pack Drawers:**
  - Updated `DynamicManifestForm`'s **Saved Wordlists** picker so user-imported `Custom` wordlists always appear directly at the top with delete actions, while bundled packs appear below as collapsed-by-default Material 3 drawers showing file counts, a collapsed-selection badge, and clean elided wordlist names (`common.txt`, `vulns/apache.txt`).

### Fixed
- **Bundled Wordlist Filtering & Build Artifact Pruning:**
  - Updated `WorkspaceFileRepository` to strictly exclude documentation, license, and source/build directories/files (`docs/`, `src/`, `FAQ.txt`, `TODO.txt`, `LICENSE.txt`, `README.txt`, `Makefile*`, `*.c`, etc.) at scan time (immediately cleaning existing installs without reinstalling), detect `wordlists/` subdirectories inside packs like `dirb-2.22`, strip noisy path prefixes into clean `displayName` values, and sort root-level lists alphabetically ahead of subfolders.
  - Updated `ModulePackageManager.installWordlistPack` to prune C source and autotools build artifacts inside staging while preserving `wordlists/` and `LICENSE*`/`COPYING*` files on disk for GPL-2.0 compliance.

### Changed
- Bumped Android `versionCode` to `8` and `versionName` to `"0.1.7"`.

## [0.1.6] - 2026-12-25

### Added
- **Optional Automatic Module Restoration on Alpine Reinstall:**
  - Added `AlpineRuntimeCoordinator` (`RuntimeMaintenanceProgress`, `ReinstallOutcome`) and `startAlpineBootstrap(forceReinstall, reinstallInstalledModules)` to optionally snapshot previously installed modules before refreshing the Alpine rootfs and reinstall them sequentially with live step-by-step progress (`Reinstalling modules (x/y): <tool>`) and partial-failure reporting.
  - Added a Material 3 **Reinstall installed modules** switch in `Logs & System` (`Alpine Linux Runtime`), locking runtime actions while reinstall, module restoration, or reset is running and displaying completion/partial-failure Snackbars.

### Fixed
- **Alpine Rootfs Storage Accounting & Cache Hygiene:**
  - Fixed `StorageUsageCalculator` and `ModulePackageManager` to parse `lib/apk/db/installed` (including exclusive subpackages/dependencies), resolve chroot-confined internal symlinks (fixing `radare2` `/usr/bin/r2 -> radare2` reporting `0.0 KB`), confine recorded module paths strictly inside `rootfs/`, and measure PEP-503 Python `site-packages`/`RECORD` trees (fixing `sqlmap` reporting `0.2 KB`), partitioning `Alpine Rootfs (Base & Shared)`, `Installed Modules`, `Wordlists`, and `Saved Logs` with zero double-counting.
  - Added symlink-safe runtime cache cleanup (`cleanupRuntimeCaches`) clearing `/root/.cache/pip`, `/var/cache/apk`, `/tmp`, and `/var/tmp` after APK and pip installs/uninstalls.
- **Reinstall Ghost Modules, Duplicate Maintenance Guard & User Wordlist Preservation:**
  - Fixed `forceReinstall` state desync by immediately clearing `InstalledModulesStore` after rootfs promotion, adding `reconcileInstalledModules` on startup/refresh so stale `0.0 KB` ghost records whose binaries/packages no longer exist in `rootfs/` are purged automatically, and guarding against duplicate concurrent reinstall/reset triggers via `AtomicBoolean`.
  - Updated `AlpineBootstrapManager` to atomically preserve regular non-symlink user wordlists under `rootfs/work/wordlists/user/` across `Reinstall` while keeping `Reset Alpine Environment` cleanly wiping rootfs, tools, and wordlists (preserving saved logs).

### Changed
- Bumped Android `versionCode` to `7` and `versionName` to `"0.1.6"`.

## [0.1.5] - 2026-12-24

### Fixed
- **John the Ripper (`john`) `--flag=value` Separator & Mode Conflict Validation:**
  - Added backward-compatible `value_separator` (`" "` default, `"="` supported) to `schemas/module.schema.json`, `scripts/validate_catalog.py`, `ToolParameter` (`ValueSeparator.SPACE` / `ValueSeparator.EQUALS`), and `SafeCommandBuilder`, emitting single `"--flag=value"` argv tokens without `sh -c` and rejecting invalid `=` manifest definitions.
  - Updated `john.json` and `guides/john.md` so `--wordlist` and `--format` use `value_separator: "="`, `hash_file` uses explicit positional order (`position: 1`), and `--show` (`show_cracked`) symmetrically conflicts with attack modes (`wordlist`, `incremental`) while remaining compatible with `--format` and `hash_file`.
  - Updated `ToolFormStateReducer`'s `SAFE_SHELL_TOKEN_REGEX` so Live Command Preview renders unquoted `--flag=value` tokens 1:1 with `SafeCommandBuilder` while preserving single-quoting for tokens containing spaces or shell metacharacters.
- **In-Place Carriage-Return (`\r`) & `ffuf` Progress Stream Handling:**
  - Added shared `TerminalLineProcessor` wired into both `ProcessRunner` and `TerminalSessionManager` to distinguish standard `\r\n` (CRLF) newlines from standalone `\r` carriage-return overwrites across arbitrary read chunk boundaries, and to split delimiter-less `ffuf v2.3.0` non-TTY `STDERR` progress frames (`:: Progress: [...] ::`) so progress lines never concatenate (`:::: Progress:`) or hit `[truncated]`.
  - Added per-stream in-place transient line updates (`upsertTransient` / `finalizeTransient`) to `RingBufferLogStore`, keeping rapid progress ticks in a single `sequenceId` slot without bloating the ring buffer or saved logs and without ever overwriting or evicting interleaved `STDOUT` findings.

### Changed
- Bumped Android `versionCode` to `6` and `versionName` to `"0.1.5"`.

## [0.1.4] - 2026-12-24

### Added
- **sqlmap Resilience Options:** Added optional, backward-compatible `--random-agent` (`random_agent` toggle) and `--timeout` (`timeout` integer socket timeout) parameters to `sqlmap.json` with mobile-network and basic WAF/User-Agent guidance in `guides/sqlmap.md`.
- **ANSI / VT100 Terminal Output Sanitizer:** Added O(N) `AnsiSanitizer` (`strip` / `sanitizeLine`) wired into both `ProcessRunner` and `TerminalSessionManager` to strip raw CSI, OSC, DCS/SOS/PM/APC, charset shift, and single-char ESC sequences while suppressing phantom blank lines from escape-only control output.

### Fixed
- **Netcat (`netcat-openbsd`) Positional Port, Listen Mode & Connect Mode Validation:**
  - Added backward-compatible explicit `position` support to `schemas/module.schema.json`, `scripts/validate_catalog.py`, `ToolParameter`, and `SafeCommandBuilder` with deterministic positional ordering (`(position, declarationIndex)`) after flag arguments.
  - Fixed `netcat.json` and `guides/netcat.md` so target/listen `port` is positional (`position: 2` after `target` at `position: 1`) instead of `-p`, producing valid OpenBSD `nc` commands for Zero-I/O Port Scan (`nc -z -v -w 3 scanme.nmap.org 80`) and TCP Listener (`nc -l -v 4444`).
  - Separated `-p` into an optional `source_port` parameter (`conflicts_with: ["listen_mode"]`, `HIGH` impact + privileged `< 1024` ROOT warning) and disabled conflicting form fields in `DynamicManifestForm`.
  - Added schema-driven `required_unless` validation (`target` required unless `listen_mode` is active) across schema, validator, `SafeCommandBuilder`, `ToolFormStateReducer`, `DynamicManifestForm`, and `ToolDetailScreen` (gating Run on valid preview), plus regression tests for Connect Mode empty-target rejection and BusyBox symlink vs. OpenBSD `/usr/bin/nc` resolution.
- **Non-PTY Execution Environment:** Set `TERM=dumb` and `NO_COLOR=1` in `ProotExecutionBackend` and `RootChrootExecutionBackend` so tools like `sqlmap` do not emit alternate-screen or `curses`/`terminfo` escape sequences at the source.

### Changed
- Bumped Android `versionCode` to `5` and `versionName` to `"0.1.4"`.

## [0.1.3] - 2026-12-23

### Added
- **Mandatory Manifest `legal` Metadata Schema:** Extended `schemas/module.schema.json` and `ToolManifest` (`ModuleLegal`, `LegalDistribution.RUNTIME_DOWNLOAD`) with required `license_spdx`, `upstream_url`, `license_url`, `distribution`, and optional `attribution` fields, populated with upstream-verified metadata across all 15 MVP module manifests.
- **Automated CI Legal Compliance Gates:** Strengthened `scripts/validate_catalog.py` to enforce SPDX allowlist validation, `distribution == "runtime_download"`, HTTPS-only upstream/license URLs, and forbidden placeholder rejection; hardened `scripts/verify_apk_proot.py` with a strict APK `lib/` `.so` allowlist (including `proot`, `talloc`, `libandroid-shmem`, and Jetpack Compose's Apache-2.0 `libandroidx.graphics.path.so`) and bundled `assets/licenses/` presence verification on debug and R8 release APKs.
- **Static & Bundled Offline Third-Party Licenses (`THIRD_PARTY_LICENSES.md`):** Added root `THIRD_PARTY_LICENSES.md`, synchronized offline asset `app/src/main/assets/licenses/third_party_licenses.md`, and bundled verbatim offline texts (`GPL-2.0.txt`, `LGPL-3.0.txt`, `GPL-3.0.txt`, `Apache-2.0.txt`) in `licenses/` and `app/src/main/assets/licenses/` documenting bundled `PRoot` (`GPL-2.0-or-later`), `talloc` (`LGPL-3.0-or-later`), `libandroid-shmem` (`BSD-3-Clause` verbatim text), Android/Kotlin `Apache-2.0` dependencies, and runtime-downloaded module & trademark notices.
- **In-App About, Authorized-Use Notice & Dynamic Open Source Licenses UI:** Added an **About & Open Source Licenses** card in `Logs & System` (displaying `BuildConfig.VERSION_NAME`, MIT license, trademark & independence disclaimer, authorized-use-only notice, and an offline Material 3 dialog combining `third_party_licenses.md` via `LightweightMarkdownView`, offline full license text viewers, and a dynamic per-module license list from `CatalogRepository`) plus a concise license/runtime-download footer in `ToolDetailScreen` `Quick Guide`.
- **Unit Tests & Permanent Agent Legal Audit Rules:** Added `ThirdPartyLicensesTest` (sync, full-text verification, and path-traversal rejection), expanded `CatalogRepositoryTest` to validate `legal` metadata across all 15/15 manifests, and codified legal audit gates in `agents/catalog-docs.md`, `.agents/skills/tool-manifest-and-guides/SKILL.md`, `agents/auditor-low.md`, and `agents/auditor-high.md`.

### Changed
- Bumped Android `versionCode` to `4` and `versionName` to `"0.1.3"`.

## [0.1.2] - 2026-12-23

### Added
- **Zero-Permission Android SAF File Picker (`OpenDocument`):** Added manifest-driven `file_picker` support (`ephemeral` and `persistent_wordlist` modes) using `ActivityResultContracts.OpenDocument` without adding any new Android permissions (`INTERNET` only).
- **Safe Streaming File Importer & Auto-Cleanup:** Added `SafeFileImporter` and `WorkspaceFileRepository` with 8 KiB streaming copy, hard `50 MiB` size cap with immediate partial-file cleanup, strict filename sanitization, and `canonicalPath` confinement.
- **Ephemeral Target Policy (`exiftool`, `strings`, `radare2`, `john` hash file):** Imports target files into `/work/.ephemeral/<tool_id>/`, automatically clearing previous files for that tool on replacement and wiping all stale ephemeral files on app startup.
- **Persistent Managed Wordlists (`ffuf`, `john`):** Imports custom wordlists into `/work/wordlists/user/` with collision-safe naming, lists both bundled (`ctf-mini-wordlists`) and user-imported wordlists inline under the form field with one-tap selection and user-wordlist deletion, and includes them in `StorageUsageCalculator` and `Reset Alpine Environment`.
- **Dedicated `file_path` Validation:** Added `InputFormat.FILE_PATH` strictly confined under `/work/` with full injection-matrix and importer unit test coverage.

### Changed
- Bumped Android `versionCode` to `3` and `versionName` to `"0.1.2"`.
- Updated `exiftool`, `strings`, `radare2`, `ffuf`, and `john` manifests and offline guides with file picker metadata and usage notes.

## [0.1.1] - 2026-12-23

### Added
- **Nmap Non-Root Compatibility Mode (`--unprivileged`):** Enabled by default in `PROOT` mode to prevent Android 10+ SELinux `Failed to determine route` errors caused by `proot -0` emulated UID 0. Mutually exclusive (`conflicts_with`) with root-only raw-socket flags (`-sS`, `-O`).
- **Additional Nmap Scanning Controls:** Default-on `Skip Host Discovery` (`-Pn`), `No DNS Resolution` (`-n`), and root-only `Network Interface` (`-e`, e.g., `wlan0`) with strict `InputFormat.NETWORK_INTERFACE` validation (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$`).
- **Default Parameter Values & Proot Advisory:** Schema and `ToolFormStateReducer` now support manifest `default_value` fields and display a single-line compatibility notice if `--unprivileged` is manually disabled in `PROOT` mode.
- **Release Pipeline Hardening:** Pinned all GitHub Actions in `android-ci.yml` and `release.yml` to immutable 40-character commit SHAs and added mandatory `apksigner verify --verbose --print-certs` validation to `release.yml`.

### Changed
- Updated `nmap.json` presets (`ctf_quick_web`, `web_ports_only`, `deep_root_scan`, `full_tcp_sweep`), `output_tips` (including `Failed to determine route` guidance), and offline `guides/nmap.md`.
- Bumped Android `versionCode` to `2` and `versionName` to `"0.1.1"`.

## [0.1.0] - 2026-12-23

### Added
- **Foundation & CI/CD:** Gradle Kotlin DSL (`minSdk = 26`, `targetSdk = 35`, `arm64-v8a` and `armeabi-v7a`), Material You Monochrome Adaptive Icon (geometric shield + `>_`), SHA-256 verified Gradle 8.11.1 wrapper, catalog JSON schema (`schemas/module.schema.json`), automated GitHub Actions CI (`android-ci.yml`), and signed Obtainium-compatible release pipeline (`release.yml`).
- **Alpine 3.21 Bootstrap & Execution Engine:**
  - `AlpineBootstrapManager` with pinned official Alpine `3.21.10` (`aarch64` / `armv7`) HTTPS download, constant-time SHA-256 verification (`Sha256Verifier`), Zip Slip and symlink-chain safe extraction (`SafeTarExtractor`), DNS (`9.9.9.9` / `1.1.1.1`) and Alpine `main`/`community` repository setup, and confirmed environment reset.
  - `ProotExecutionBackend` (Android 10+ `W^X`-compliant execution from `nativeLibraryDir`) and opt-in `RootChrootExecutionBackend` (`su` / `chroot` with `Mutex`-serialized `/dev` and `/proc` bind-mount cleanup).
  - `SafeCommandBuilder` and `InputValidator` enforcing strict typed argument arrays (`List<String>`), zero `sh -c`, root flag locks, and bidirectional `conflicts_with` checks.
  - `ModulePackageManager`, `InstalledModulesStore`, `StorageUsageCalculator`, and passive `DeviceInspector` (RAM, ABI, and non-intrusive `su` binary detection).
- **Material 3 UI & Dynamic Form Engine:**
  - Pure Material 3 theme supporting Android 12+ Dynamic Color, high-contrast fallback palettes, and optional AMOLED pure black (`#000000`) dark mode.
  - 4-tab navigation (`My Tools`, `Store`, `Terminal`, `Logs & System`) backed by lightweight manual DI (`PocketSecApp` / `AppContainer`) and `SharedPreferencesSettingsRepository`.
  - Dynamic manifest form renderer with live shell-quoted CLI preview, `ROOT` locked switches + confirmation dialog, `HIGH` resource impact + Low-RAM advisories, and 3-tab Tool Detail screen (`Run`, `Quick Guide` with dependency-free Markdown viewer and **Apply to Form** presets, `Output Tips`).
- **Full 15-Module MVP Catalog & Offline Guides:** `nmap`, `dig`, `whois`, `netcat`, `ssh`, `smbclient`, `ffuf` (`v2.3.0` static binary), `curl`, `sqlmap`, `mariadb`, `john`, `exiftool`, `strings`, `radare2`, and `ctf-mini-wordlists` (Debian `dirb 2.22` wordlists), each with offline English guides, CTF presets, and output tips.
- **Interactive Terminal & Saved Logs Archive:** App-scoped `/bin/sh` session (`TerminalSessionManager`) with bounded 2,000-line `RingBufferLogStore`, quick-key bar (`CTRL`/`^C`/`^D`/`^L`/`TAB`/`|`/`-`/`/`/`ESC`/`↑`/`↓`), OOM-safe 128 KB / 1,500-line log archive viewer, `logs/`-scoped `FileProvider` sharing, and per-module storage breakdown.

### Hardening & Verification
- Enabled R8 code minification and resource shrinking (`isMinifyEnabled = true`, `isShrinkResources = true`) with verified `kotlinx.serialization` ProGuard rules.
- Added automated `proot` ELF binary provisioning (`scripts/fetch_proot_binaries.sh`) and APK `W^X` verification (`scripts/verify_apk_proot.py`) in CI and Release workflows.
- Added Low-RAM stress tests (50,000+ line ring buffer / terminal floods, 5 MB log truncation, concurrent mode switches) and a 15-module command/option/path injection test matrix (87 JVM unit tests total).
- Restricted Android permissions strictly to `INTERNET`, enforced HTTPS-only network security configuration, disabled cloud and Android 12+ device-to-device backup extraction, and passed two-tier security audits on every phase.
