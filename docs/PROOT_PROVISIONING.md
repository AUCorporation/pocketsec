# Embedded `proot` Native Binary Provisioning (Android 10+ W^X)

## Why `jniLibs` + `useLegacyPackaging = true`
Android 10+ (API 29+) enforces SELinux `execute_no_trans` / `W^X` restrictions that block executing binaries stored inside writable app data directories (`filesDir`). PocketSec complies with `W^X` by:
1. Packaging `proot` and its loader/runtime libraries inside `app/src/main/jniLibs/<abi>/` named as `lib*.so`:
   - `libproot.so` (main `proot` executable)
   - `libproot_loader.so` (`proot` in-process ELF loader)
   - `libtalloc.so` (or statically linked into `libproot.so` in NDK builds)
   - `libandroid-shmem.so` (when using Termux dynamic builds)
2. Enabling `packaging { jniLibs { useLegacyPackaging = true } }` in `app/build.gradle.kts`, so Android extracts these files into `applicationInfo.nativeLibraryDir` (read-only, executable `apk_data_file` SELinux context).
3. Launching `libproot.so` directly from `applicationInfo.nativeLibraryDir` with:
   - `PROOT_TMP_DIR=<cacheDir>/proot_tmp`
   - `PROOT_LOADER=<nativeLibraryDir>/libproot_loader.so`
   - `LD_LIBRARY_PATH=<nativeLibraryDir>`

## Zero Unverified Binaries Policy
PocketSec **never commits prebuilt or unverified `.so` binaries to Git** (`app/src/main/jniLibs/**/*.so` is gitignored). Binaries are provisioned exclusively at build/release time through one of two verified pipelines:

### Strategy 1 (Recommended for Release CI): Reproducible NDK Source Build
Compile `proot` from a pinned commit of `termux/proot` with statically linked `talloc` using Android NDK r27+ (`aarch64-linux-android26-clang` for `arm64-v8a`, `armv7a-linux-androideabi26-clang` for `armeabi-v7a`):
- Eliminates Termux `DT_RUNPATH` and `libtalloc.so.2` SONAME mismatches.
- Produces self-contained `libproot.so` and `libproot_loader.so` with deterministic SHA-256 outputs logged in CI build artifacts.

### Strategy 2 (Development & Fast CI Verification): SHA-256 Pinned Termux Fetch Script
Run `scripts/fetch_proot_binaries.sh [arm64-v8a|armeabi-v7a|all]`:
- Downloads pinned official `.deb` archives (`proot 5.1.107.105`, `libtalloc 2.6.0`, `libandroid-shmem 0.7`) over HTTPS from `https://packages-cf.termux.dev/apt/termux-main/`.
- Verifies every archive against its pinned **SHA-256** digest **before** extracting; deletes downloads immediately on any mismatch.
- Maps extracted ELF files to `app/src/main/jniLibs/<abi>/libproot.so`, `libproot_loader.so`, `libtalloc.so`, and `libandroid-shmem.so`.
- Uses `patchelf` (when available) to rewrite `DT_NEEDED` `libtalloc.so.2` -> `libtalloc.so` and clear Termux `DT_RUNPATH` so Android's dynamic linker resolves all libraries cleanly from `nativeLibraryDir`.

## Runtime Verification in `ProotExecutionBackend`
Before spawning a `proot` process, `ProotExecutionBackend` verifies:
- `nativeLibraryDir/libproot.so` exists and is executable (`canExecute()`).
- `nativeLibraryDir/libproot_loader.so` exists (if referenced by `PROOT_LOADER`).
- `PROOT_TMP_DIR` (`cacheDir/proot_tmp`) exists with owner-only permissions.
If native binaries are absent (e.g., an unprovisioned debug build), `ProotExecutionBackend` fails gracefully with a clear, actionable `ProotBinaryMissingException` instead of crashing or falling back to an unsafe writable path.
