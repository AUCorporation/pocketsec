# Privacy Policy

## 1. Overview & Zero-Telemetry Commitment

PocketSec (`com.aucorp.pocketsec`) collects no personal information, analytics, usage telemetry, crash reports, advertising identifiers, or device fingerprints. The application contains no third-party tracking, analytics, or advertising SDKs.

## 2. Permission Boundary

PocketSec declares strictly a single Android permission in `app/src/main/AndroidManifest.xml`:

- `android.permission.INTERNET` — used solely for user-initiated package and resource downloads and user-directed network tool execution.

The application does not request location, contacts, camera, microphone, background tracking, or broad external storage permissions. File imports and file downloads/exports occur strictly through explicit user selection via the Android Storage Access Framework (SAF), and explicitly saved logs leave the sandbox only on user action via Android's system share sheet backed by a logs-scoped `FileProvider`.

## 3. Local Data & Credential Handling

- **Sandbox Confinement:** Installed runtime environments, modules, and working files remain confined to the application's private Android sandbox. Cloud backups and device-to-device data extraction are disabled in the application manifest (`android:allowBackup="false"`, `android:fullBackupContent="false"`), and `FileProvider` sharing is scoped exclusively to explicitly saved logs.
- **Credential Isolation:** Dedicated transient credential fields and masked interactive terminal prompts (`ECHO`-off or manual mask) are never persisted in plaintext logs, command history, or command previews. Where an underlying command-line tool requires credentials from these fields, they are handled in memory or via short-lived, owner-only (`0600`) temporary files confined to the sandbox, removed upon command or session completion, and redacted from previews and saved logs. Standard CLI form parameters (such as explicit test arguments) or unmasked shell commands entered directly by the user remain visible in command previews, terminal buffers, and any output the user explicitly chooses to save.

## 4. User-Initiated Network Activity

PocketSec performs no silent background network communication. Outbound connections occur solely as a direct result of explicit user actions:

- Downloading or updating runtime components and packages from configured upstream repositories.
- Downloading optional user-selected tool binaries or resource datasets from their documented upstream sources.
- Running security or networking tools against targets explicitly specified by the user.

Outbound connections to upstream mirrors or user-specified targets are subject to the logging and privacy policies of those external networks and servers.

## 5. Auditability, Policy Updates & Contact

PocketSec is open source. Its manifest permissions, build dependencies, runtime classpath isolation, and third-party license records (`THIRD_PARTY_LICENSES.md`) are publicly auditable in this repository.

Any material change to permissions or data handling will be documented in `PRIVACY.md` and `CHANGELOG.md` prior to release. Privacy inquiries may be submitted via [GitHub Issues](https://github.com/AUCorporation/pocketsec/issues), and security or privacy-impacting vulnerabilities may be reported privately via [GitHub Security Advisories](https://github.com/AUCorporation/pocketsec/security/advisories).
