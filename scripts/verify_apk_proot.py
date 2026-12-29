#!/usr/bin/env python3
"""Verify PocketSec APK W^X packaging, merged manifest permissions, ELF integrity, 16 KB alignment, DT_NEEDED, JNI/R8 parity, SHA-256 parity, and license assets."""

from __future__ import annotations

import glob
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from dataclasses import dataclass
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_JNI_LIBS_DIR = ROOT_DIR / "app" / "src" / "main" / "jniLibs"
GRADLE_BUILD_FILE = ROOT_DIR / "app" / "build.gradle.kts"
PROGUARD_RULES_FILE = ROOT_DIR / "app" / "proguard-rules.pro"
NATIVE_PTY_BRIDGE_KT = (
    ROOT_DIR
    / "app"
    / "src"
    / "main"
    / "java"
    / "com"
    / "aucorp"
    / "pocketsec"
    / "core"
    / "execution"
    / "NativePtyBridge.kt"
)
JNI_CLASS_DESCRIPTOR = "Lcom/aucorp/pocketsec/core/execution/NativePtyBridge;"
JNI_SYMBOL_PREFIX = "Java_com_aucorp_pocketsec_core_execution_NativePtyBridge_"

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

# Expected (EI_CLASS, e_machine) per Android ABI
EXPECTED_ABI_ELF = {
    "arm64-v8a": (2, 183),   # ELFCLASS64, EM_AARCH64
    "armeabi-v7a": (1, 40),  # ELFCLASS32, EM_ARM
}
# Android Bionic system libraries always provided by the OS (strictly excludes libc++_shared.so)
ANDROID_SYSTEM_LIBS = frozenset({"libc.so", "libdl.so", "libm.so", "liblog.so"})
MIN_16KB_ALIGN = 0x4000

REQUIRED_LICENSE_ASSETS = (
    "assets/licenses/third_party_licenses.md",
    "assets/licenses/GPL-2.0.txt",
    "assets/licenses/LGPL-3.0.txt",
    "assets/licenses/GPL-3.0.txt",
    "assets/licenses/Apache-2.0.txt",
)
MIN_LICENSE_ASSET_BYTES = 100
ELF_MAGIC = b"\x7fELF"
DEX_MAGIC_PREFIX = b"dex\n"
MIN_ELF_BYTES = 4096

# Compiled APK merged-manifest permission allowlist policy
EXPECTED_APPLICATION_ID = "com.aucorp.pocketsec"
REQUIRED_MANIFEST_PERMISSIONS = frozenset({"android.permission.INTERNET"})
# Signature-level package-internal permission auto-injected by androidx.core for
# non-exported dynamic broadcast receiver isolation (protectionLevel="signature" == 2).
ALLOWED_INTERNAL_MANIFEST_PERMISSIONS = frozenset(
    {f"{EXPECTED_APPLICATION_ID}.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION"}
)
ALLOWED_MANIFEST_PERMISSIONS = (
    REQUIRED_MANIFEST_PERMISSIONS | ALLOWED_INTERNAL_MANIFEST_PERMISSIONS
)

# Android Binary XML (AXML) constants
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_RESOURCE_MAP_TYPE = 0x0180
AXML_UTF8_FLAG = 1 << 8
AXML_TYPE_STRING = 0x03
AXML_TYPE_FIRST_INT = 0x10
AXML_TYPE_LAST_INT = 0x1F
ANDROID_ATTR_NAME_RES_ID = 0x01010003
ANDROID_ATTR_PROTECTION_LEVEL_RES_ID = 0x01010009
PROTECTION_LEVEL_SIGNATURE = 2

PT_LOAD = 1
PT_DYNAMIC = 2
SHT_DYNAMIC = 6
SHT_DYNSYM = 11
DT_NULL = 0
DT_NEEDED = 1
STB_GLOBAL = 1
STV_DEFAULT = 0


@dataclass
class ElfMetadata:
    ei_class: int
    e_machine: int
    pt_load_aligns: list[int]
    dt_needed: list[str]
    exported_global_symbols: set[str]


@dataclass
class ManifestPermissions:
    package_name: str | None
    uses_permissions: list[str]
    uses_permissions_sdk23: list[str]
    defined_protection_levels: dict[str, int | None]


def _parse_axml_string_pool(data: bytes, chunk_off: int, chunk_size: int) -> list[str]:
    if chunk_size < 28 or chunk_off + chunk_size > len(data):
        raise ValueError("Truncated AXML string pool header")
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, chunk_off + 8
    )
    is_utf8 = bool(flags & AXML_UTF8_FLAG)
    offsets_base = chunk_off + 28
    strings_base = chunk_off + strings_start
    chunk_end = chunk_off + chunk_size
    if offsets_base + string_count * 4 > chunk_end or strings_base > chunk_end:
        raise ValueError("Out-of-bounds AXML string pool offsets")

    result: list[str] = []
    for idx in range(string_count):
        (rel_off,) = struct.unpack_from("<I", data, offsets_base + idx * 4)
        pos = strings_base + rel_off
        if pos >= chunk_end:
            raise ValueError(f"Out-of-bounds AXML string offset at index {idx}")
        if is_utf8:
            # Skip UTF-16 character length (1 or 2 bytes)
            first = data[pos]
            pos += 2 if (first & 0x80) else 1
            if pos >= chunk_end:
                raise ValueError(f"Truncated UTF-8 AXML string length at index {idx}")
            b = data[pos]
            if b & 0x80:
                if pos + 1 >= chunk_end:
                    raise ValueError(f"Truncated 2-byte UTF-8 AXML length at index {idx}")
                byte_len = ((b & 0x7F) << 8) | data[pos + 1]
                pos += 2
            else:
                byte_len = b
                pos += 1
            if pos + byte_len > chunk_end:
                raise ValueError(f"Truncated UTF-8 AXML string payload at index {idx}")
            result.append(data[pos : pos + byte_len].decode("utf-8", errors="replace"))
        else:
            if pos + 2 > chunk_end:
                raise ValueError(f"Truncated UTF-16 AXML string length at index {idx}")
            u16_len = struct.unpack_from("<H", data, pos)[0]
            if u16_len & 0x8000:
                if pos + 4 > chunk_end:
                    raise ValueError(f"Truncated 4-byte UTF-16 AXML length at index {idx}")
                u16_len = ((u16_len & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos + 2)[0]
                pos += 4
            else:
                pos += 2
            byte_len = u16_len * 2
            if pos + byte_len > chunk_end:
                raise ValueError(f"Truncated UTF-16 AXML string payload at index {idx}")
            result.append(data[pos : pos + byte_len].decode("utf-16le", errors="replace"))
    return result


def parse_binary_manifest_permissions(
    manifest_bytes: bytes,
    apk_name: str,
    errors: list[str],
) -> ManifestPermissions | None:
    if len(manifest_bytes) < 8:
        errors.append(f"{apk_name}: AndroidManifest.xml is truncated ({len(manifest_bytes)} bytes)")
        return None
    chunk_type, header_size, total_size = struct.unpack_from("<HHI", manifest_bytes, 0)
    if chunk_type != RES_XML_TYPE or header_size < 8 or total_size > len(manifest_bytes):
        errors.append(
            f"{apk_name}: AndroidManifest.xml is not valid Android Binary XML "
            f"(type={chunk_type:#x}, hdr={header_size}, total={total_size}, actual={len(manifest_bytes)})"
        )
        return None

    strings: list[str] = []
    resource_ids: list[int] = []
    package_name: str | None = None
    uses_permissions: list[str] = []
    uses_permissions_sdk23: list[str] = []
    defined_protection_levels: dict[str, int | None] = {}

    pos = header_size
    while pos + 8 <= total_size:
        ctype, chdr, csize = struct.unpack_from("<HHI", manifest_bytes, pos)
        if csize < 8 or pos + csize > total_size:
            errors.append(
                f"{apk_name}: malformed AXML chunk at offset {pos} (type={ctype:#x}, size={csize})"
            )
            return None

        if ctype == RES_STRING_POOL_TYPE:
            try:
                strings = _parse_axml_string_pool(manifest_bytes, pos, csize)
            except ValueError as exc:
                errors.append(f"{apk_name}: failed parsing AndroidManifest.xml string pool: {exc}")
                return None
        elif ctype == RES_XML_RESOURCE_MAP_TYPE:
            count = (csize - chdr) // 4
            if chdr >= 8 and pos + chdr + count * 4 <= pos + csize:
                resource_ids = list(struct.unpack_from(f"<{count}I", manifest_bytes, pos + chdr))
        elif ctype == RES_XML_START_ELEMENT_TYPE:
            if csize < 36:
                errors.append(f"{apk_name}: truncated AXML start-element chunk at offset {pos}")
                return None
            _ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                "<iiHHH", manifest_bytes, pos + 16
            )
            tag_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            attr_base = pos + 16 + attr_start
            if attr_count > 0 and (attr_size < 20 or attr_base + attr_count * attr_size > pos + csize):
                errors.append(
                    f"{apk_name}: out-of-bounds AXML attributes on <{tag_name}> at offset {pos}"
                )
                return None

            attr_name_val: str | None = None
            attr_package_val: str | None = None
            attr_prot_level: int | None = None

            for a_idx in range(attr_count):
                a_off = attr_base + a_idx * attr_size
                _a_ns, a_name_idx, a_raw_idx, _a_sz, _a_res, a_type, a_data = struct.unpack_from(
                    "<iiiHBBI", manifest_bytes, a_off
                )
                a_name = strings[a_name_idx] if 0 <= a_name_idx < len(strings) else ""
                a_res_id = resource_ids[a_name_idx] if 0 <= a_name_idx < len(resource_ids) else 0

                str_val: str | None = None
                if a_type == AXML_TYPE_STRING and 0 <= a_data < len(strings):
                    str_val = strings[a_data]
                elif 0 <= a_raw_idx < len(strings):
                    str_val = strings[a_raw_idx]

                if a_res_id == ANDROID_ATTR_NAME_RES_ID or a_name == "name":
                    attr_name_val = str_val
                elif a_name == "package":
                    attr_package_val = str_val
                elif a_res_id == ANDROID_ATTR_PROTECTION_LEVEL_RES_ID or a_name == "protectionLevel":
                    if AXML_TYPE_FIRST_INT <= a_type <= AXML_TYPE_LAST_INT:
                        attr_prot_level = a_data

            if tag_name == "manifest" and attr_package_val:
                package_name = attr_package_val
            elif tag_name == "uses-permission":
                if not attr_name_val:
                    errors.append(f"{apk_name}: <uses-permission> missing android:name attribute")
                else:
                    uses_permissions.append(attr_name_val)
            elif tag_name in ("uses-permission-sdk-23", "uses-permission-sdk-m"):
                if not attr_name_val:
                    errors.append(f"{apk_name}: <{tag_name}> missing android:name attribute")
                else:
                    uses_permissions_sdk23.append(attr_name_val)
            elif tag_name == "permission" and attr_name_val:
                defined_protection_levels[attr_name_val] = attr_prot_level

        pos += csize

    return ManifestPermissions(
        package_name=package_name,
        uses_permissions=uses_permissions,
        uses_permissions_sdk23=uses_permissions_sdk23,
        defined_protection_levels=defined_protection_levels,
    )


def _dump_permissions_via_aapt2(
    aapt2: str,
    apk_path: Path,
    errors: list[str],
) -> tuple[set[str], set[str]] | None:
    proc = subprocess.run(
        [aapt2, "dump", "permissions", str(apk_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        errors.append(f"{apk_path.name}: aapt2 dump permissions failed: {proc.stderr.strip()}")
        return None
    uses_p: set[str] = set()
    uses_p23: set[str] = set()
    for line in proc.stdout.splitlines():
        m23 = re.match(r"^\s*uses-permission-sdk-(?:23|m):\s*name='([^']+)'", line)
        if m23:
            uses_p23.add(m23.group(1))
            continue
        m = re.match(r"^\s*uses-permission:\s*name='([^']+)'", line)
        if m:
            uses_p.add(m.group(1))
    return uses_p, uses_p23


def verify_merged_manifest_permissions(
    zf: zipfile.ZipFile,
    apk_path: Path,
    errors: list[str],
) -> ManifestPermissions | None:
    apk_name = apk_path.name
    if "AndroidManifest.xml" not in zf.namelist():
        errors.append(f"{apk_name}: missing compiled AndroidManifest.xml")
        return None

    manifest_bytes = zf.read("AndroidManifest.xml")
    parsed = parse_binary_manifest_permissions(manifest_bytes, apk_name, errors)
    if parsed is None:
        return None

    before_err_count = len(errors)
    if parsed.package_name != EXPECTED_APPLICATION_ID:
        errors.append(
            f"{apk_name}: unexpected manifest package '{parsed.package_name}' "
            f"(expected '{EXPECTED_APPLICATION_ID}')"
        )

    axml_uses = set(parsed.uses_permissions)
    axml_uses23 = set(parsed.uses_permissions_sdk23)
    cross_checked = False

    aapt2 = find_aapt2()
    if aapt2:
        aapt2_res = _dump_permissions_via_aapt2(aapt2, apk_path, errors)
        if aapt2_res is not None:
            aapt2_uses, aapt2_uses23 = aapt2_res
            cross_checked = True
            if aapt2_uses != axml_uses or aapt2_uses23 != axml_uses23:
                errors.append(
                    f"{apk_name}: permission parser mismatch between AXML "
                    f"(uses={sorted(axml_uses)}, sdk23={sorted(axml_uses23)}) and aapt2 "
                    f"(uses={sorted(aapt2_uses)}, sdk23={sorted(aapt2_uses23)})"
                )

    all_requested = axml_uses | axml_uses23

    missing_required = sorted(REQUIRED_MANIFEST_PERMISSIONS - axml_uses)
    if missing_required:
        errors.append(
            f"{apk_name}: compiled AndroidManifest.xml missing required permission(s): {missing_required}"
        )

    disallowed = sorted(all_requested - ALLOWED_MANIFEST_PERMISSIONS)
    if disallowed:
        system_leaks = [p for p in disallowed if p.startswith("android.permission.")]
        extra_note = (
            f" (FORBIDDEN Android system permission leak(s): {system_leaks})"
            if system_leaks
            else ""
        )
        errors.append(
            f"{apk_name}: compiled AndroidManifest.xml declares disallowed merged permission(s): "
            f"{disallowed}{extra_note}. Allowed set: {sorted(ALLOWED_MANIFEST_PERMISSIONS)}"
        )

    # Ensure any package-internal androidx.core receiver permission is explicitly declared
    # with signature protectionLevel (omitted protectionLevel defaults to 'normal' in Android).
    for internal_perm in sorted(all_requested & ALLOWED_INTERNAL_MANIFEST_PERMISSIONS):
        prot = parsed.defined_protection_levels.get(internal_perm)
        if prot is None or (prot & 0x0F) != PROTECTION_LEVEL_SIGNATURE:
            errors.append(
                f"{apk_name}: internal permission '{internal_perm}' must be declared with "
                f"signature protectionLevel={PROTECTION_LEVEL_SIGNATURE} (got {prot})"
            )

    method_label = "AXML + aapt2 cross-checked" if cross_checked else "pure-Python AXML"
    status_verb = "Verified" if len(errors) == before_err_count else "Extracted"
    print(
        f"{status_verb} merged manifest permissions in {apk_name} ({method_label}; "
        f"package={parsed.package_name}): uses-permission={sorted(axml_uses)}, "
        f"uses-permission-sdk-23={sorted(axml_uses23)}."
    )
    return parsed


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


def parse_elf_metadata(
    data: bytes,
    apk_name: str,
    entry_name: str,
    abi: str,
    lib_name: str,
    errors: list[str],
) -> ElfMetadata | None:
    file_size = len(data)
    if file_size < 64 or data[:4] != ELF_MAGIC:
        errors.append(f"{apk_name}: '{entry_name}' is not a valid ELF binary (magic={data[:4]!r})")
        return None

    ei_class = data[4]
    ei_data = data[5]
    if ei_data != 1:
        errors.append(f"{apk_name}: '{entry_name}' has unexpected endianness ei_data={ei_data} (expected little-endian 1)")
        return None

    # Optional 32-bit PRoot compat loader is always 32-bit ARM even when packaged under lib/arm64-v8a/.
    if lib_name == "libproot_loader32.so":
        expected_class, expected_machine = EXPECTED_ABI_ELF["armeabi-v7a"]
    else:
        expected_class, expected_machine = EXPECTED_ABI_ELF[abi]
    if ei_class == 2:
        (
            _e_type,
            e_machine,
            _e_version,
            _e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            _e_shstrndx,
        ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)
        min_phentsize = 56
        min_shentsize = 64
    elif ei_class == 1:
        (
            _e_type,
            e_machine,
            _e_version,
            _e_entry,
            e_phoff,
            e_shoff,
            _e_flags,
            _e_ehsize,
            e_phentsize,
            e_phnum,
            e_shentsize,
            e_shnum,
            _e_shstrndx,
        ) = struct.unpack_from("<HHIIIIIHHHHHH", data, 16)
        min_phentsize = 32
        min_shentsize = 40
    else:
        errors.append(f"{apk_name}: '{entry_name}' has invalid ELF class {ei_class}")
        return None

    if ei_class != expected_class or e_machine != expected_machine:
        errors.append(
            f"{apk_name}: '{entry_name}' ABI mismatch: got (class={ei_class}, machine={e_machine}), "
            f"expected ({expected_class}, {expected_machine}) for {abi}"
        )
        return None

    if e_phnum == 0 or e_phentsize < min_phentsize or e_phoff + e_phnum * e_phentsize > file_size:
        errors.append(
            f"{apk_name}: '{entry_name}' has invalid/out-of-bounds ELF program header table "
            f"(phoff={e_phoff}, phnum={e_phnum}, phentsize={e_phentsize}, size={file_size})"
        )
        return None

    pt_load_aligns: list[int] = []
    has_pt_dynamic = False
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        if ei_class == 2:
            p_type, _p_flags, p_offset, _p_vaddr, _p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                "<IIQQQQQQ", data, off
            )
        else:
            p_type, p_offset, _p_vaddr, _p_paddr, p_filesz, p_memsz, _p_flags, p_align = struct.unpack_from(
                "<IIIIIIII", data, off
            )
        if p_type == PT_LOAD:
            if p_filesz > p_memsz or p_offset + p_filesz > file_size:
                errors.append(
                    f"{apk_name}: '{entry_name}' has corrupted PT_LOAD[{idx}] "
                    f"(offset={p_offset}, filesz={p_filesz}, memsz={p_memsz}, file_size={file_size})"
                )
            pt_load_aligns.append(p_align)
        elif p_type == PT_DYNAMIC:
            has_pt_dynamic = True

    if not pt_load_aligns:
        errors.append(f"{apk_name}: '{entry_name}' has zero PT_LOAD segments")
        return None

    # Enforce Android 15+ 16 KB page alignment on all 64-bit arm64-v8a libraries (excluding optional
    # 32-bit compat libproot_loader32.so) and on libpocketsec_pty.so across all ABIs.
    require_16kb = (abi == "arm64-v8a" and lib_name != "libproot_loader32.so") or lib_name == "libpocketsec_pty.so"
    if require_16kb:
        bad_aligns = [hex(a) for a in pt_load_aligns if a < MIN_16KB_ALIGN]
        if bad_aligns:
            errors.append(
                f"{apk_name}: '{entry_name}' fails 16 KB (0x4000) PT_LOAD alignment requirement: "
                f"aligns={[hex(a) for a in pt_load_aligns]}"
            )

    dt_needed: list[str] = []
    exported_global_symbols: set[str] = set()
    found_sht_dynamic = False

    if e_shnum > 0:
        if e_shentsize < min_shentsize or e_shoff + e_shnum * e_shentsize > file_size:
            errors.append(
                f"{apk_name}: '{entry_name}' has invalid/out-of-bounds ELF section header table "
                f"(shoff={e_shoff}, shnum={e_shnum}, shentsize={e_shentsize}, size={file_size})"
            )
            return None

        shdrs: list[tuple[int, ...]] = []
        for idx in range(e_shnum):
            off = e_shoff + idx * e_shentsize
            if ei_class == 2:
                shdrs.append(struct.unpack_from("<IIQQQQIIQQ", data, off))
            else:
                shdrs.append(struct.unpack_from("<IIIIIIIIII", data, off))

        for sh in shdrs:
            sh_type, sh_offset, sh_size, sh_link, sh_entsize = sh[1], sh[4], sh[5], sh[6], sh[9]
            if sh_type not in (SHT_DYNAMIC, SHT_DYNSYM):
                continue
            if sh_link >= len(shdrs):
                errors.append(f"{apk_name}: '{entry_name}' has out-of-range sh_link={sh_link}")
                continue
            str_sh = shdrs[sh_link]
            str_off, str_size = str_sh[4], str_sh[5]
            if sh_offset + sh_size > file_size or str_off + str_size > file_size:
                errors.append(f"{apk_name}: '{entry_name}' has out-of-bounds dynamic/dynsym/strtab section")
                continue
            strtab = data[str_off : str_off + str_size]

            if sh_type == SHT_DYNAMIC:
                found_sht_dynamic = True
                step = 16 if ei_class == 2 else 8
                fmt = "<qQ" if ei_class == 2 else "<iI"
                for pos in range(sh_offset, sh_offset + sh_size - step + 1, step):
                    d_tag, d_val = struct.unpack_from(fmt, data, pos)
                    if d_tag == DT_NULL:
                        break
                    if d_tag == DT_NEEDED and d_val < len(strtab):
                        end = strtab.find(b"\x00", d_val)
                        if end != -1:
                            dt_needed.append(strtab[d_val:end].decode("utf-8", errors="replace"))
            elif sh_type == SHT_DYNSYM:
                min_sym_size = 24 if ei_class == 2 else 16
                if sh_entsize < min_sym_size:
                    errors.append(f"{apk_name}: '{entry_name}' has invalid SHT_DYNSYM entsize={sh_entsize}")
                    continue
                for pos in range(sh_offset, sh_offset + sh_size - sh_entsize + 1, sh_entsize):
                    if ei_class == 2:
                        st_name, st_info, st_other, st_shndx, _st_val, _st_size = struct.unpack_from("<IBBHQQ", data, pos)
                    else:
                        st_name, _st_val, _st_size, st_info, st_other, st_shndx = struct.unpack_from("<IIIBBH", data, pos)
                    bind = st_info >> 4
                    vis = st_other & 0x3
                    if bind == STB_GLOBAL and vis == STV_DEFAULT and st_shndx != 0 and st_name < len(strtab):
                        end = strtab.find(b"\x00", st_name)
                        if end != -1:
                            exported_global_symbols.add(strtab[st_name:end].decode("utf-8", errors="replace"))

    if has_pt_dynamic and not found_sht_dynamic:
        errors.append(
            f"{apk_name}: '{entry_name}' declares PT_DYNAMIC but lacks SHT_DYNAMIC section headers "
            f"(e_shnum={e_shnum}); refusing to skip DT_NEEDED verification"
        )

    return ElfMetadata(
        ei_class=ei_class,
        e_machine=e_machine,
        pt_load_aligns=pt_load_aligns,
        dt_needed=dt_needed,
        exported_global_symbols=exported_global_symbols,
    )


def verify_elf_entry(
    zf: zipfile.ZipFile,
    apk_name: str,
    entry_name: str,
    abi: str,
    lib_name: str,
    info: zipfile.ZipInfo,
    errors: list[str],
) -> ElfMetadata | None:
    if info.file_size < MIN_ELF_BYTES:
        errors.append(
            f"{apk_name}: '{entry_name}' is unexpectedly small ({info.file_size} bytes)"
        )
    if info.compress_type != zipfile.ZIP_DEFLATED:
        errors.append(
            f"{apk_name}: '{entry_name}' compress_type={info.compress_type} (expected ZIP_DEFLATED from useLegacyPackaging=true)"
        )
    data = zf.read(info)
    return parse_elf_metadata(data, apk_name, entry_name, abi, lib_name, errors)


def verify_dt_needed_integrity(
    apk_name: str,
    elf_by_abi: dict[str, dict[str, ElfMetadata]],
    errors: list[str],
) -> None:
    for abi, libs in sorted(elf_by_abi.items()):
        packaged_names = set(libs.keys())
        for lib_name, meta in sorted(libs.items()):
            entry_name = f"lib/{abi}/{lib_name}"
            for dep in meta.dt_needed:
                if lib_name == "libpocketsec_pty.so":
                    if dep not in ANDROID_SYSTEM_LIBS:
                        errors.append(
                            f"{apk_name}: '{entry_name}' has disallowed DT_NEEDED '{dep}' "
                            f"(allowed Bionic system libs only: {sorted(ANDROID_SYSTEM_LIBS)})"
                        )
                else:
                    if dep not in ANDROID_SYSTEM_LIBS and dep not in packaged_names:
                        errors.append(
                            f"{apk_name}: '{entry_name}' depends on unbundled DT_NEEDED '{dep}' "
                            f"(not an Android system lib and missing from lib/{abi}/)"
                        )


def extract_native_pty_methods(errors: list[str]) -> list[str]:
    if not NATIVE_PTY_BRIDGE_KT.is_file():
        errors.append(f"Missing expected JNI bridge source file: {NATIVE_PTY_BRIDGE_KT}")
        return []
    src = NATIVE_PTY_BRIDGE_KT.read_text(encoding="utf-8")
    methods = re.findall(r"\bexternal\s+fun\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", src)
    if not methods:
        errors.append(f"No external fun declarations found in {NATIVE_PTY_BRIDGE_KT}")
    return methods


def extract_dex_strings(zf: zipfile.ZipFile, apk_name: str, errors: list[str]) -> set[str]:
    dex_entries = [
        info for info in zf.infolist() if re.fullmatch(r"classes\d*\.dex", info.filename)
    ]
    if not dex_entries:
        errors.append(f"{apk_name}: no classes*.dex entries found in APK")
        return set()

    strings: set[str] = set()
    for info in dex_entries:
        data = zf.read(info)
        if len(data) < 112 or not data.startswith(DEX_MAGIC_PREFIX):
            errors.append(f"{apk_name}: '{info.filename}' is not a valid DEX file")
            continue
        str_ids_size, str_ids_off = struct.unpack_from("<II", data, 56)
        if str_ids_off + str_ids_size * 4 > len(data):
            errors.append(f"{apk_name}: '{info.filename}' has out-of-bounds string_ids table")
            continue
        for idx in range(str_ids_size):
            (str_data_off,) = struct.unpack_from("<I", data, str_ids_off + idx * 4)
            pos = str_data_off
            if pos >= len(data):
                continue
            # Skip ULEB128 utf16_size prefix
            while pos < len(data) and (data[pos] & 0x80):
                pos += 1
            pos += 1
            if pos >= len(data):
                continue
            end = data.find(b"\x00", pos)
            if end != -1:
                strings.add(data[pos:end].decode("utf-8", errors="replace"))
    return strings


def verify_jni_and_r8_parity(
    zf: zipfile.ZipFile,
    apk_name: str,
    elf_by_abi: dict[str, dict[str, ElfMetadata]],
    errors: list[str],
) -> int:
    methods = extract_native_pty_methods(errors)
    if not methods:
        return 0

    # 1. Verify every declared external fun is exported as a GLOBAL/DEFAULT symbol in libpocketsec_pty.so for all ABIs.
    for abi in REQUIRED_ABIS:
        pty_meta = elf_by_abi.get(abi, {}).get("libpocketsec_pty.so")
        if pty_meta is None:
            continue
        missing_syms = [
            f"{JNI_SYMBOL_PREFIX}{m}"
            for m in methods
            if f"{JNI_SYMBOL_PREFIX}{m}" not in pty_meta.exported_global_symbols
        ]
        if missing_syms:
            errors.append(
                f"{apk_name}: lib/{abi}/libpocketsec_pty.so missing exported JNI symbol(s): {missing_syms}"
            )

    # 2. Verify proguard-rules.pro explicitly keeps NativePtyBridge and native methods.
    if not PROGUARD_RULES_FILE.is_file():
        errors.append(f"Missing ProGuard rules file: {PROGUARD_RULES_FILE}")
    else:
        pg_lines = [
            line.strip()
            for line in PROGUARD_RULES_FILE.read_text(encoding="utf-8").splitlines()
            if not line.strip().startswith("#")
        ]
        pg_text = "\n".join(pg_lines)
        if "-keep class com.aucorp.pocketsec.core.execution.NativePtyBridge" not in pg_text:
            errors.append(
                f"{PROGUARD_RULES_FILE.name}: missing '-keep class com.aucorp.pocketsec.core.execution.NativePtyBridge' rule"
            )
        if "native <methods>;" not in pg_text:
            errors.append(f"{PROGUARD_RULES_FILE.name}: missing 'native <methods>;' keep rule")

    # 3. Verify compiled DEX string tables still contain NativePtyBridge and every external fun name verbatim (catches R8 obfuscation/stripping).
    dex_strings = extract_dex_strings(zf, apk_name, errors)
    if dex_strings:
        if JNI_CLASS_DESCRIPTOR not in dex_strings:
            errors.append(
                f"{apk_name}: DEX missing '{JNI_CLASS_DESCRIPTOR}' (R8 may have obfuscated or stripped NativePtyBridge!)"
            )
        missing_dex_methods = [m for m in methods if m not in dex_strings]
        if missing_dex_methods:
            errors.append(
                f"{apk_name}: DEX missing NativePtyBridge native method name(s) {missing_dex_methods} "
                f"(R8 may have renamed or stripped JNI methods!)"
            )

    return len(methods)


def verify_gradle_packaging_config(jni_libs_dir: Path, errors: list[str]) -> None:
    if not GRADLE_BUILD_FILE.is_file():
        errors.append(f"Missing Gradle build file: {GRADLE_BUILD_FILE}")
        return

    raw = GRADLE_BUILD_FILE.read_text(encoding="utf-8")
    # Strip // line comments before checking directives
    uncommented = "\n".join(re.sub(r"//.*$", "", line) for line in raw.splitlines())

    if not re.search(r"\buseLegacyPackaging\s*=\s*true\b", uncommented):
        errors.append(
            f"{GRADLE_BUILD_FILE.name}: missing active 'useLegacyPackaging = true' under packaging.jniLibs"
        )

    keep_match = re.search(r"\bkeepDebugSymbols\s*\+=\s*setOf\s*\((.*?)\)", uncommented, flags=re.S)
    if not keep_match:
        errors.append(
            f"{GRADLE_BUILD_FILE.name}: missing 'keepDebugSymbols += setOf(...)' protection for prebuilt jniLibs"
        )
        return

    protected_patterns = set(re.findall(r'"([^"]+)"', keep_match.group(1)))

    required_protected_libs = set(PREBUILT_PROOT_LIBS_PER_ABI) | set(OPTIONAL_PREBUILT_PROOT_LIBS_PER_ABI)
    if jni_libs_dir.is_dir():
        for abi in REQUIRED_ABIS:
            abi_dir = jni_libs_dir / abi
            if abi_dir.is_dir():
                for so_file in abi_dir.glob("*.so"):
                    required_protected_libs.add(so_file.name)

    missing_protection = sorted(
        lib for lib in required_protected_libs if f"**/{lib}" not in protected_patterns
    )
    if missing_protection:
        errors.append(
            f"{GRADLE_BUILD_FILE.name}: prebuilt jniLibs missing from packaging.jniLibs.keepDebugSymbols: "
            f"{missing_protection}"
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
    verify_gradle_packaging_config(jni_libs_dir, errors)

    with zipfile.ZipFile(apk_path, "r") as zf:
        entries = {info.filename: info for info in zf.infolist()}

        for abi in REQUIRED_ABIS:
            for lib_name in REQUIRED_LIBS_PER_ABI:
                entry_name = f"lib/{abi}/{lib_name}"
                if entry_name not in entries:
                    errors.append(f"{apk_path.name}: missing required native binary '{entry_name}'")

        # Enforce strict native-binary allowlist AND ELF/W^X/16 KB/DT_NEEDED validation for every file under lib/.
        discovered_libs = 0
        elf_by_abi: dict[str, dict[str, ElfMetadata]] = {}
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
            meta = verify_elf_entry(zf, apk_path.name, entry_name, abi, lib_name, info, errors)
            if meta is not None:
                elf_by_abi.setdefault(abi, {})[lib_name] = meta

        verify_dt_needed_integrity(apk_path.name, elf_by_abi, errors)
        jni_method_count = verify_jni_and_r8_parity(zf, apk_path.name, elf_by_abi, errors)

        # Enforce byte-for-byte SHA-256 parity between provisioned jniLibs/ and packaged APK
        # for every prebuilt proot/talloc/shmem binary so llvm-strip regressions fail CI.
        sha256_verified_count = verify_prebuilt_sha256_parity(
            zf=zf,
            entries=entries,
            apk_name=apk_path.name,
            jni_libs_dir=jni_libs_dir,
            errors=errors,
        )

        # Verify compiled merged AndroidManifest.xml permission allowlist (zero system permission leaks).
        verify_merged_manifest_permissions(zf, apk_path, errors)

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
        print(f"APK verification FAILED for {apk_path}:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"APK proot W^X, merged-manifest permissions, ELF/16KB/DT_NEEDED, JNI/R8 parity, SHA-256 parity & license verification PASSED for {apk_path.name} "
        f"({len(REQUIRED_ABIS)} ABIs x {len(REQUIRED_LIBS_PER_ABI)} required ELF binaries; "
        f"{jni_method_count} NativePtyBridge JNI exports + DEX symbols verified across {len(REQUIRED_ABIS)} ABIs; "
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
