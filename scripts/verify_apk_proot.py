#!/usr/bin/env python3
"""Verify that a built PocketSec APK packages real proot ELF binaries with Android 10+ W^X compliance."""

from __future__ import annotations

import glob
import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_JNI_LIBS_DIR = ROOT_DIR / "app" / "src" / "main" / "jniLibs"

PREBUILT_PROOT_LIBS_PER_ABI = (
    "libproot.so",
    "libproot_loader.so",
    "libtalloc.so",
    "libandroid-shmem.so",
)
OPTIONAL_PREBUILT_PROOT_LIBS_PER_ABI = (
    # Optional 32-bit PRoot loader (GPL-2.0-or-later) if provisioned
    "libproot_loader32.so",
)
REQUIRED_LIBS_PER_ABI = PREBUILT_PROOT_LIBS_PER_ABI + (
    "libpocketsec_pty.so",
)
OPTIONAL_ALLOWED_LIBS_PER_ABI = OPTIONAL_PREBUILT_PROOT_LIBS_PER_ABI + (
    # AndroidX Graphics Path JNI helper (Apache-2.0, transitive dependency of Jetpack Compose UI)
    "libandroidx.graphics.path.so",
)
ALLOWED_LIBS_PER_ABI = frozenset(REQUIRED_LIBS_PER_ABI) | frozenset(OPTIONAL_ALLOWED_LIBS_PER_ABI)
REQUIRED_ABIS = ("arm64-v8a", "armeabi-v7a")
ALLOWED_ABIS = frozenset(REQUIRED_ABIS)
REQUIRED_LICENSE_ASSETS = (
    "assets/licenses/third_party_licenses.md",
    "assets/licenses/GPL-2.0.txt",
    "assets/licenses/LGPL-3.0.txt",
    "assets/licenses/GPL-3.0.txt",
    "assets/licenses/Apache-2.0.txt",
)
MIN_LICENSE_ASSET_BYTES = 100
ELF_MAGIC = b"\x7fELF"
MIN_ELF_BYTES = 4096


def find_aapt2() -> str | None:
    direct = shutil.which("aapt2")
    if direct:
        return direct
    sdk_root = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not sdk_root:
        return None
    matches = sorted(glob.glob(os.path.join(sdk_root, "build-tools", "*", "aapt2")))
    return matches[-1] if matches else None


def verify_extract_native_libs(apk_path: Path, errors: list[str]) -> None:
    aapt2 = find_aapt2()
    if not aapt2:
        print("INFO: aapt2 not found in PATH/ANDROID_HOME; relying on ZIP_DEFLATED jniLibs check.")
        return

    proc = subprocess.run(
        [aapt2, "dump", "xmltree", str(apk_path), "--file", "AndroidManifest.xml"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        errors.append(f"{apk_path.name}: aapt2 dump xmltree failed: {proc.stderr.strip()}")
        return

    # Look for android:extractNativeLibs(0x010104ea)=(type 0x12)0xffffffff (true)
    found_true = False
    for line in proc.stdout.splitlines():
        if "extractNativeLibs" in line and ("0xffffffff" in line.lower() or "true" in line.lower()):
            found_true = True
            break
    if not found_true:
        errors.append(
            f"{apk_path.name}: AndroidManifest.xml does not set android:extractNativeLibs=true (required for Android 10+ W^X)"
        )
    else:
        print(f"Verified android:extractNativeLibs=true in {apk_path.name} via aapt2.")


def verify_elf_entry(
    zf: zipfile.ZipFile,
    apk_name: str,
    entry_name: str,
    info: zipfile.ZipInfo,
    errors: list[str],
) -> None:
    if info.file_size < MIN_ELF_BYTES:
        errors.append(
            f"{apk_name}: '{entry_name}' is unexpectedly small ({info.file_size} bytes)"
        )
    if info.compress_type != zipfile.ZIP_DEFLATED:
        errors.append(
            f"{apk_name}: '{entry_name}' compress_type={info.compress_type} (expected ZIP_DEFLATED from useLegacyPackaging=true)"
        )
    with zf.open(info, "r") as handle:
        header = handle.read(4)
    if header != ELF_MAGIC:
        errors.append(
            f"{apk_name}: '{entry_name}' is not a valid ELF binary (magic={header!r})"
        )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_prebuilt_sha256_parity(
    zf: zipfile.ZipFile,
    entries: dict[str, zipfile.ZipInfo],
    apk_name: str,
    jni_libs_dir: Path,
    errors: list[str],
) -> int:
    verified_count = 0
    for abi in REQUIRED_ABIS:
        libs_to_check = list(PREBUILT_PROOT_LIBS_PER_ABI)
        for opt_lib in OPTIONAL_PREBUILT_PROOT_LIBS_PER_ABI:
            src_opt = jni_libs_dir / abi / opt_lib
            apk_opt = f"lib/{abi}/{opt_lib}"
            if src_opt.is_file() or apk_opt in entries:
                libs_to_check.append(opt_lib)

        for lib_name in libs_to_check:
            entry_name = f"lib/{abi}/{lib_name}"
            src_path = jni_libs_dir / abi / lib_name
            if not src_path.is_file():
                errors.append(
                    f"{apk_name}: missing provisioned source binary '{src_path}' required for "
                    f"byte-for-byte SHA-256 verification of '{entry_name}'"
                )
                continue
            info = entries.get(entry_name)
            if info is None:
                # Missing entry already recorded by required-lib check (or optional mismatch).
                errors.append(
                    f"{apk_name}: provisioned '{src_path}' is missing from APK entry '{entry_name}'"
                )
                continue
            src_bytes = src_path.read_bytes()
            apk_bytes = zf.read(info)
            src_sha = sha256_bytes(src_bytes)
            apk_sha = sha256_bytes(apk_bytes)
            if src_sha != apk_sha or len(src_bytes) != len(apk_bytes):
                errors.append(
                    f"{apk_name}: '{entry_name}' was modified during APK packaging (e.g. llvm-strip)! "
                    f"expected size={len(src_bytes)} sha256={src_sha}, "
                    f"actual size={len(apk_bytes)} sha256={apk_sha}"
                )
            else:
                verified_count += 1
    return verified_count


def verify_apk(apk_path: Path, jni_libs_dir: Path = DEFAULT_JNI_LIBS_DIR) -> int:
    if not apk_path.is_file():
        print(f"ERROR: APK file not found: {apk_path}", file=sys.stderr)
        return 1

    errors: list[str] = []

    with zipfile.ZipFile(apk_path, "r") as zf:
        entries = {info.filename: info for info in zf.infolist()}

        for abi in REQUIRED_ABIS:
            for lib_name in REQUIRED_LIBS_PER_ABI:
                entry_name = f"lib/{abi}/{lib_name}"
                if entry_name not in entries:
                    errors.append(f"{apk_path.name}: missing required native binary '{entry_name}'")

        # Enforce strict native-binary allowlist AND ELF/W^X validation for every file under lib/
        # (including optional allowlisted libraries such as libproot_loader32.so when present).
        discovered_libs = 0
        for entry_name, info in sorted(entries.items()):
            if not entry_name.startswith("lib/") or info.is_dir():
                continue
            discovered_libs += 1
            parts = entry_name.split("/")
            if len(parts) != 3:
                errors.append(
                    f"{apk_path.name}: unexpected path layout under lib/: '{entry_name}'"
                )
                continue
            _, abi, lib_name = parts
            if abi not in ALLOWED_ABIS:
                errors.append(
                    f"{apk_path.name}: unexpected ABI directory '{abi}' in '{entry_name}' "
                    f"(allowed ABIs: {sorted(ALLOWED_ABIS)})"
                )
                continue
            if lib_name not in ALLOWED_LIBS_PER_ABI:
                errors.append(
                    f"{apk_path.name}: unexpected native library '{entry_name}' not in documented allowlist "
                    f"{sorted(ALLOWED_LIBS_PER_ABI)}. Audit its open-source license, update "
                    f"THIRD_PARTY_LICENSES.md and app/src/main/assets/licenses/third_party_licenses.md, "
                    f"and add it to ALLOWED_LIBS_PER_ABI before bundling."
                )
                continue
            verify_elf_entry(zf, apk_path.name, entry_name, info, errors)

        # Enforce byte-for-byte SHA-256 parity between provisioned jniLibs/ and packaged APK
        # for every prebuilt proot/talloc/shmem binary so llvm-strip regressions fail CI.
        sha256_verified_count = verify_prebuilt_sha256_parity(
            zf=zf,
            entries=entries,
            apk_name=apk_path.name,
            jni_libs_dir=jni_libs_dir,
            errors=errors,
        )

        # Verify offline license notices and full verbatim texts survive packaging / R8 shrinking.
        for license_asset in REQUIRED_LICENSE_ASSETS:
            lic_info = entries.get(license_asset)
            if lic_info is None:
                errors.append(
                    f"{apk_path.name}: missing required bundled license asset '{license_asset}'"
                )
            elif lic_info.file_size < MIN_LICENSE_ASSET_BYTES:
                errors.append(
                    f"{apk_path.name}: bundled license asset '{license_asset}' is unexpectedly small ({lic_info.file_size} bytes)"
                )

    verify_extract_native_libs(apk_path, errors)

    if errors:
        print(f"APK proot W^X verification FAILED for {apk_path}:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"APK proot W^X, native allowlist, byte-for-byte SHA-256 parity & license assets verification PASSED for {apk_path.name} "
        f"({len(REQUIRED_ABIS)} ABIs x {len(REQUIRED_LIBS_PER_ABI)} required ELF binaries; "
        f"{sha256_verified_count} prebuilt proot/talloc/shmem binaries SHA-256 matched; "
        f"{discovered_libs} total lib/ entries all allowlisted; "
        f"{len(REQUIRED_LICENSE_ASSETS)}/{len(REQUIRED_LICENSE_ASSETS)} assets/licenses/ files verified)."
    )
    return 0


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(f"Usage: {argv[0]} <path-to-apk> [<path-to-apk> ...]", file=sys.stderr)
        return 2

    rc = 0
    for arg in argv[1:]:
        rc |= verify_apk(Path(arg))
    return rc


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
