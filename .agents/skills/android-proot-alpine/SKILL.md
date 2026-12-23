---
name: android-proot-alpine
description: Embedded proot + Alpine minirootfs execution, Android 10+ W^X compliance, optional su/chroot, and safe command building.
---

# Skill: Android `proot` + Alpine Execution

## 1. Android 10+ `W^X` Compliance
- Android 10+ blocks executing binaries from writable app data directories (`filesDir`).
- Package `proot` (and `libtalloc`) as `.so` files inside `app/src/main/jniLibs/arm64-v8a/` (e.g., `libproot.so`) with `packaging { jniLibs { useLegacyPackaging = true } }` in `app/build.gradle.kts`.
- Execute `proot` from `applicationInfo.nativeLibraryDir`.

## 2. Alpine `minirootfs` Bootstrap
- Download official Alpine `minirootfs` (~3–5 MB) for the device ABI.
- Verify SHA-256 hash before extraction.
- Extract into `filesDir/rootfs` with proper symlink handling.
- Configure `/etc/resolv.conf` (e.g., `1.1.1.1`, `8.8.8.8`) for DNS resolution inside `proot`.

## 3. Execution Backends
- **`ProotBackend` (Default, No Root):** Runs commands inside `rootfs` using `libproot.so` with `-r rootfs -b /dev -b /proc -w /root`.
- **`RootBackend` (Optional):** Only active if user enables Root Mode in settings and `su` is verified. Eliminates `ptrace` overhead and enables `CAP_NET_RAW` (`nmap -sS`, `-O`).

## 4. Safe Command Construction
- NEVER use `Runtime.getRuntime().exec("sh -c " + userInput)`.
- Build `List<String>` via `SafeCommandBuilder`:
  - Static binary path from manifest.
  - Flags from validated manifest definitions.
  - User text inputs sanitized against null bytes, shell metacharacters, and path traversal (`..`).
