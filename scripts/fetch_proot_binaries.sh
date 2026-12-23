#!/usr/bin/env bash
# Fetch and SHA-256 verify pinned Termux proot native binaries into app/src/main/jniLibs/.
# Binaries are NEVER committed to Git; run this script locally or in release CI before packaging.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JNI_DIR="${ROOT_DIR}/app/src/main/jniLibs"
BASE_URL="https://packages-cf.termux.dev/apt/termux-main"
TARGET_ABI="${1:-arm64-v8a}"
ALLOW_UNPATCHED="${2:-}"

# Pinned official Termux package metadata (verified against packages-cf.termux.dev)
PROOT_ARM64_PATH="pool/main/p/proot/proot_5.1.107.105_aarch64.deb"
PROOT_ARM64_SHA256="da329490a50b9708d3be17357013cb3cd1c20b84c1849b51d437cb19ea2b1439"
TALLOC_ARM64_PATH="pool/main/libt/libtalloc/libtalloc_2.6.0_aarch64.deb"
TALLOC_ARM64_SHA256="9e1a28ccd53d96cf3f45ee51275f006f642cada4ee551dc38a1a96d4978d753d"
SHMEM_ARM64_PATH="pool/main/liba/libandroid-shmem/libandroid-shmem_0.7_aarch64.deb"
SHMEM_ARM64_SHA256="0da3a24d558b93c92bcf8d611e0826a99ff96e396b148e6cdf33b47c47c57ff6"

PROOT_ARM32_PATH="pool/main/p/proot/proot_5.1.107.105_arm.deb"
PROOT_ARM32_SHA256="6f09d7c90c516b1d83a4260fa7cb6735d3b80bb672b2a7a94cecb2f72382d72e"
TALLOC_ARM32_PATH="pool/main/libt/libtalloc/libtalloc_2.6.0_arm.deb"
TALLOC_ARM32_SHA256="4d158f3035a909f68ee3fe52533101b9437d3ee780382c54f5e4128ee66e96dc"
SHMEM_ARM32_PATH="pool/main/liba/libandroid-shmem/libandroid-shmem_0.7_arm.deb"
SHMEM_ARM32_SHA256="5832fd11dca9be2a288dd8fbc2b2799b289c812c7a8764f1f8234c425aa64ce5"

WORK_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

download_and_verify() {
  local rel_path="$1"
  local expected_sha="$2"
  local dest_file="$3"

  echo "Downloading ${BASE_URL}/${rel_path}..."
  curl --proto '=https' --proto-redir '=https' --tlsv1.2 --max-redirs 5 -fsSL -o "$dest_file" "${BASE_URL}/${rel_path}"

  local actual_sha
  actual_sha="$(sha256sum "$dest_file" | awk '{print $1}')"
  if [ "$actual_sha" != "$expected_sha" ]; then
    echo "ERROR: SHA-256 mismatch for ${rel_path}!" >&2
    echo "  Expected: ${expected_sha}" >&2
    echo "  Actual:   ${actual_sha}" >&2
    rm -f "$dest_file"
    exit 1
  fi
  echo "Verified SHA-256: ${actual_sha}"
}

extract_deb() {
  local deb_file="$1"
  local out_dir="$2"
  mkdir -p "$out_dir"
  local deb_tmp="${out_dir}/_ar"
  mkdir -p "$deb_tmp"
  (cd "$deb_tmp" && ar x "$deb_file")
  local data_tar
  data_tar="$(find "$deb_tmp" -maxdepth 1 -name 'data.tar.*' | head -n 1)"
  if [ -z "$data_tar" ]; then
    echo "ERROR: No data.tar.* found in ${deb_file}" >&2
    exit 1
  fi
  tar -xf "$data_tar" -C "$out_dir"
  rm -rf "$deb_tmp"
}

provision_abi() {
  local abi="$1"
  local proot_path="$2"
  local proot_sha="$3"
  local talloc_path="$4"
  local talloc_sha="$5"
  local shmem_path="$6"
  local shmem_sha="$7"

  local abi_tmp="${WORK_DIR}/${abi}"
  local out_jni="${JNI_DIR}/${abi}"
  mkdir -p "$abi_tmp" "$out_jni"

  download_and_verify "$proot_path" "$proot_sha" "${abi_tmp}/proot.deb"
  download_and_verify "$talloc_path" "$talloc_sha" "${abi_tmp}/libtalloc.deb"
  download_and_verify "$shmem_path" "$shmem_sha" "${abi_tmp}/libandroid-shmem.deb"

  extract_deb "${abi_tmp}/proot.deb" "${abi_tmp}/proot"
  extract_deb "${abi_tmp}/libtalloc.deb" "${abi_tmp}/libtalloc"
  extract_deb "${abi_tmp}/libandroid-shmem.deb" "${abi_tmp}/libandroid-shmem"

  local proot_bin loader_bin talloc_so shmem_so
  proot_bin="$(find "${abi_tmp}/proot" -type f -path '*/bin/proot' | head -n 1)"
  loader_bin="$(find "${abi_tmp}/proot" -type f -name 'loader' | head -n 1)"
  talloc_so="$(find "${abi_tmp}/libtalloc" -type f -name 'libtalloc.so.*' | head -n 1)"
  shmem_so="$(find "${abi_tmp}/libandroid-shmem" -type f -name 'libandroid-shmem.so' | head -n 1)"

  if [ -z "$proot_bin" ] || [ -z "$loader_bin" ] || [ -z "$talloc_so" ] || [ -z "$shmem_so" ]; then
    echo "ERROR: Missing expected ELF payload for ${abi}" >&2
    exit 1
  fi

  install -m 0755 "$proot_bin" "${out_jni}/libproot.so"
  install -m 0755 "$loader_bin" "${out_jni}/libproot_loader.so"
  install -m 0755 "$talloc_so" "${out_jni}/libtalloc.so"
  install -m 0755 "$shmem_so" "${out_jni}/libandroid-shmem.so"

  if command -v patchelf >/dev/null 2>&1; then
    patchelf --set-soname libtalloc.so "${out_jni}/libtalloc.so"
    patchelf --replace-needed libtalloc.so.2 libtalloc.so "${out_jni}/libproot.so"
    patchelf --remove-rpath "${out_jni}/libproot.so"
    patchelf --remove-rpath "${out_jni}/libtalloc.so"
    patchelf --remove-rpath "${out_jni}/libandroid-shmem.so"
  elif [ "$ALLOW_UNPATCHED" = "--allow-unpatched" ]; then
    echo "WARNING: patchelf not installed; skipping SONAME/RPATH rewrite (--allow-unpatched set)." >&2
  else
    echo "ERROR: patchelf is required to rewrite Termux SONAME/RPATH (pass --allow-unpatched to override)." >&2
    exit 1
  fi

  echo "Provisioned ${abi} binaries in ${out_jni}:"
  sha256sum "${out_jni}"/*.so
}

case "$TARGET_ABI" in
  arm64-v8a)
    provision_abi "arm64-v8a" \
      "$PROOT_ARM64_PATH" "$PROOT_ARM64_SHA256" \
      "$TALLOC_ARM64_PATH" "$TALLOC_ARM64_SHA256" \
      "$SHMEM_ARM64_PATH" "$SHMEM_ARM64_SHA256"
    ;;
  armeabi-v7a)
    provision_abi "armeabi-v7a" \
      "$PROOT_ARM32_PATH" "$PROOT_ARM32_SHA256" \
      "$TALLOC_ARM32_PATH" "$TALLOC_ARM32_SHA256" \
      "$SHMEM_ARM32_PATH" "$SHMEM_ARM32_SHA256"
    ;;
  all)
    provision_abi "arm64-v8a" \
      "$PROOT_ARM64_PATH" "$PROOT_ARM64_SHA256" \
      "$TALLOC_ARM64_PATH" "$TALLOC_ARM64_SHA256" \
      "$SHMEM_ARM64_PATH" "$SHMEM_ARM64_SHA256"
    provision_abi "armeabi-v7a" \
      "$PROOT_ARM32_PATH" "$PROOT_ARM32_SHA256" \
      "$TALLOC_ARM32_PATH" "$TALLOC_ARM32_SHA256" \
      "$SHMEM_ARM32_PATH" "$SHMEM_ARM32_SHA256"
    ;;
  *)
    echo "Usage: $0 [arm64-v8a|armeabi-v7a|all]" >&2
    exit 1
    ;;
esac
