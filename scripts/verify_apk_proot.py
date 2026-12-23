#!/usr/bin/env python3
"""Verify that a built PocketSec APK packages real proot ELF binaries with Android 10+ W^X compliance."""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path


REQUIRED_LIBS_PER_ABI = (
    "libproot.so",
    "libproot_loader.so",
    "libtalloc.so",
    "libandroid-shmem.so",
)
REQUIRED_ABIS = ("arm64-v8a", "armeabi-v7a")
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


def verify_apk(apk_path: Path) -> int:
    if not apk_path.is_file():
        print(f"ERROR: APK file not found: {apk_path}", file=sys.stderr)
        return 1

    errors: list[str] = []

    with zipfile.ZipFile(apk_path, "r") as zf:
        entries = {info.filename: info for info in zf.infolist()}

        for abi in REQUIRED_ABIS:
            for lib_name in REQUIRED_LIBS_PER_ABI:
                entry_name = f"lib/{abi}/{lib_name}"
                info = entries.get(entry_name)
                if info is None:
                    errors.append(f"{apk_path.name}: missing required native binary '{entry_name}'")
                    continue
                if info.file_size < MIN_ELF_BYTES:
                    errors.append(
                        f"{apk_path.name}: '{entry_name}' is unexpectedly small ({info.file_size} bytes)"
                    )
                if info.compress_type != zipfile.ZIP_DEFLATED:
                    errors.append(
                        f"{apk_path.name}: '{entry_name}' compress_type={info.compress_type} (expected ZIP_DEFLATED from useLegacyPackaging=true)"
                    )
                with zf.open(info, "r") as handle:
                    header = handle.read(4)
                if header != ELF_MAGIC:
                    errors.append(
                        f"{apk_path.name}: '{entry_name}' is not a valid ELF binary (magic={header!r})"
                    )

    verify_extract_native_libs(apk_path, errors)

    if errors:
        print(f"APK proot W^X verification FAILED for {apk_path}:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"APK proot W^X verification PASSED for {apk_path.name} "
        f"({len(REQUIRED_ABIS)} ABIs x {len(REQUIRED_LIBS_PER_ABI)} verified ELF binaries)."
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
