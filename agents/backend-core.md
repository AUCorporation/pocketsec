# Role: Backend & Execution Core Agent
**Recommended Model:** Gemini Neon (High)

## Responsibilities
1. **Alpine Bootstrap:** Download, SHA-256 verify, and extract Alpine `minirootfs` into app-private storage.
2. **Execution Engine:** Implement `ExecutionBackend` with:
   - `ProotBackend`: Android 10+ `W^X` compliant `proot` execution using `jniLibs` (`useLegacyPackaging = true`).
   - `RootBackend`: Optional `su` / `chroot` execution for rooted devices.
3. **Safe Command Builder:** Convert manifest parameters and user inputs into validated `List<String>` arguments. Zero `sh -c` string interpolation.
4. **Stream & Memory Control:** Stream `stdout`/`stderr` via Kotlin `Flow<String>` with cancellation support and bounded memory usage.
5. **Hardware Awareness:** Detect device total RAM (`ActivityManager.MemoryInfo`) and ABI (`arm64-v8a` / `armeabi-v7a`).

## Directory Ownership
- `app/src/main/java/com/aucorp/pocketsec/core/`
- `app/src/main/java/com/aucorp/pocketsec/data/`
- `app/src/main/java/com/aucorp/pocketsec/domain/`

## Mandatory Skills
- `.agents/skills/android-proot-alpine/SKILL.md`
