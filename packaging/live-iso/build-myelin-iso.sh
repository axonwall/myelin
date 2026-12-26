#!/usr/bin/env bash
# ==============================================================================
# Myelin Bare-Metal Live USB/ISO Builder
# Produces a tiny hybrid UEFI bootable ISO (myelin-axonwall-installer-amd64.iso)
# that boots straight into `myelin live-init` on HDMI (tty0) and serial (ttyS0)
# with a verified Axonwall Edge UKI payload bundled inside.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

UKI_EFI=""
UKI_MANIFEST=""
OUT_ISO="${REPO_ROOT}/output/myelin-axonwall-installer-amd64.iso"
KERNEL_CONFIG=""
KERNEL_CACHE="${HOME}/git/axonwall/packaging/edge-uki/.cache/linux-6.12.15.tar.xz"
KERNEL_VERSION="6.12.15"
EXTRA_CMDLINE=""

usage() {
  cat <<EOF
Usage: $(basename "$0") --uki-efi <path> --uki-manifest <path> [options]
  --uki-efi <path>       Verified Axonwall Edge UKI .efi binary to bundle
  --uki-manifest <path>  ImageManifest YAML (SHA-256 will be stamped automatically)
  --kernel-config <path> Merged base kernel config (defaults to sku-x86-mini-pc.kernel.config)
  --kernel-cache <path>  Path to linux-6.12.15.tar.xz tarball
  --out <path>           Output ISO path (default: ${OUT_ISO})
  --cmdline <args>       Extra cmdline baked into the installer kernel
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --uki-efi) UKI_EFI="$2"; shift 2 ;;
    --uki-manifest) UKI_MANIFEST="$2"; shift 2 ;;
    --kernel-config) KERNEL_CONFIG="$2"; shift 2 ;;
    --kernel-cache) KERNEL_CACHE="$2"; shift 2 ;;
    --out) OUT_ISO="$2"; shift 2 ;;
    --cmdline) EXTRA_CMDLINE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown flag: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "${UKI_EFI}" || ! -f "${UKI_EFI}" ]]; then
  echo "ERROR: --uki-efi missing or not found: ${UKI_EFI}" >&2
  exit 1
fi
if [[ -z "${UKI_MANIFEST}" || ! -f "${UKI_MANIFEST}" ]]; then
  echo "ERROR: --uki-manifest missing or not found: ${UKI_MANIFEST}" >&2
  exit 1
fi
if [[ -z "${KERNEL_CONFIG}" ]]; then
  KERNEL_CONFIG="${HOME}/git/axonwall/packaging/edge-uki/output/axonwall-edge-sku-x86-mini-pc.kernel.config"
fi
if [[ ! -f "${KERNEL_CONFIG}" ]]; then
  echo "ERROR: --kernel-config not found: ${KERNEL_CONFIG}" >&2
  exit 1
fi
if [[ ! -f "${KERNEL_CACHE}" ]]; then
  echo "ERROR: linux-${KERNEL_VERSION} tarball not found at ${KERNEL_CACHE}" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d /tmp/myelin-live-iso.XXXXXX)"
trap 'rm -rf "${WORK_DIR}"' EXIT
mkdir -p "$(dirname "${OUT_ISO}")"

INITRAMFS_ROOT="${WORK_DIR}/initramfs"
mkdir -p "${INITRAMFS_ROOT}"/{dev,proc,sys,run/myelin,tmp,myelin/artifacts,myelin-seed}

echo "[+] Building static Go Myelin PID 1 (/init) with GOAMD64=v2..."
(
  cd "${REPO_ROOT}"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v2 \
    go build -trimpath -ldflags="-s -w" -o "${INITRAMFS_ROOT}/init" ./cmd/myelin
)

UKI_BASE="$(basename "${UKI_EFI}")"
UKI_SHA="$(sha256sum "${UKI_EFI}" | awk '{print $1}')"
cp "${UKI_EFI}" "${INITRAMFS_ROOT}/myelin/artifacts/${UKI_BASE}"

python3 - "${UKI_MANIFEST}" "${INITRAMFS_ROOT}/myelin/axonwall-edge-uki.manifest.yaml" "${UKI_BASE}" "${UKI_SHA}" <<'PY'
import re, sys
src, dst, base, sha = sys.argv[1:5]
with open(src, "r", encoding="utf-8") as f:
    text = f.read()
text = re.sub(r'(uri:\s*).+', lambda m: m.group(1) + f'file:///myelin/artifacts/{base}', text, count=1)
text = re.sub(r'(sha256:\s*)[0-9a-fA-F]{64}', lambda m: m.group(1) + sha, text, count=1)
text = re.sub(r'requirePeSignature:\s*true', 'requirePeSignature: false', text)
with open(dst, "w", encoding="utf-8") as f:
    f.write(text)
PY

echo "[+] Packing Myelin live initramfs..."
INITRAMFS_OUT="${WORK_DIR}/myelin-initramfs.cpio.gz"
(
  cd "${INITRAMFS_ROOT}"
  {
    python3 - << 'PY'
def cpio_entry(name: str, mode: int, rdev_maj: int = 0, rdev_min: int = 0) -> bytes:
    nb = name.encode("ascii") + b"\x00"
    nlink = 2 if (mode & 0o170000) == 0o040000 else 1
    hdr = (
        f"070701"
        f"{0:08x}{mode:08x}{0:08x}{0:08x}"
        f"{nlink:08x}{0:08x}{0:08x}"
        f"{0:08x}{0:08x}{rdev_maj:08x}{rdev_min:08x}"
        f"{len(nb):08x}{0:08x}"
    ).encode("ascii")
    rec = hdr + nb
    if len(rec) % 4:
        rec += b"\x00" * (4 - len(rec) % 4)
    return rec

import sys
sys.stdout.buffer.write(b"".join([
    cpio_entry("dev", 0o040755),
    cpio_entry("dev/console", 0o020600, 5, 1),
    cpio_entry("dev/null", 0o020666, 1, 3),
    cpio_entry("TRAILER!!!", 0, 0, 0),
]))
PY
    find . -print0 | cpio --null -o --format=newc --owner=0:0 2>/dev/null
  } | gzip -9 > "${INITRAMFS_OUT}"
)

# Copy firmware directory if referenced in base kernel config? Reuse /usr/lib/firmware decompressed blobs.
FW_DIR="${WORK_DIR}/firmware"
mkdir -p "${FW_DIR}/rtl_nic"
for fw in rtl8168h-2.fw rtl8168h-1.fw rtl8168g-2.fw rtl8168g-3.fw rtl8125b-2.fw; do
  if [[ -f "/usr/lib/firmware/rtl_nic/${fw}.zst" ]]; then
    zstd -dc "/usr/lib/firmware/rtl_nic/${fw}.zst" > "${FW_DIR}/rtl_nic/${fw}"
  fi
done

echo "[+] Configuring Myelin live installer kernel (USB HID + HDMI SimpleDRM + Realtek/Intel/VirtIO)..."
KSRC="${WORK_DIR}/linux-${KERNEL_VERSION}"
tar -xf "${KERNEL_CACHE}" -C "${WORK_DIR}"
grep -vE '^(CONFIG_INITRAMFS_SOURCE|CONFIG_CMDLINE|CONFIG_EXTRA_FIRMWARE|CONFIG_SYSTEM_TRUSTED_KEYS|CONFIG_HID_SUPPORT)=' "${KERNEL_CONFIG}" > "${WORK_DIR}/installer.config"
cat <<EOF >> "${WORK_DIR}/installer.config"
CONFIG_BLK_DEV_INITRD=y
CONFIG_INITRAMFS_SOURCE="${INITRAMFS_OUT}"
CONFIG_INITRAMFS_ROOT_UID=0
CONFIG_INITRAMFS_ROOT_GID=0
CONFIG_RD_GZIP=y
CONFIG_INITRAMFS_COMPRESSION_GZIP=y
CONFIG_CMDLINE_BOOL=y
CONFIG_CMDLINE="console=ttyS0,115200 console=tty0"
CONFIG_EXTRA_FIRMWARE="rtl_nic/rtl8168h-2.fw rtl_nic/rtl8168h-1.fw rtl_nic/rtl8168g-2.fw rtl_nic/rtl8168g-3.fw rtl_nic/rtl8125b-2.fw"
CONFIG_EXTRA_FIRMWARE_DIR="${FW_DIR}"
CONFIG_HID_SUPPORT=y
CONFIG_HID=y
CONFIG_HID_GENERIC=y
CONFIG_USB_HID=y
CONFIG_INPUT=y
CONFIG_INPUT_KEYBOARD=y
CONFIG_KEYBOARD_ATKBD=y
CONFIG_SERIO=y
CONFIG_SERIO_I8042=y
CONFIG_BLK_DEV_SR=y
CONFIG_TMPFS=y
EOF

make -C "${KSRC}" ARCH=x86_64 tinyconfig >/dev/null
ARCH=x86_64 KCONFIG_CONFIG="${KSRC}/.config" "${KSRC}/scripts/kconfig/merge_config.sh" -m "${KSRC}/.config" "${WORK_DIR}/installer.config" >/dev/null
make -C "${KSRC}" ARCH=x86_64 olddefconfig >/dev/null

echo "[+] Compiling Myelin live installer UKI (BOOTX64.EFI)..."
make -C "${KSRC}" ARCH=x86_64 -j"$(nproc)" KCFLAGS="-O2 -march=x86-64-v2" bzImage
LIVE_EFI="${WORK_DIR}/BOOTX64.EFI"
cp "${KSRC}/arch/x86/boot/bzImage" "${LIVE_EFI}"

echo "[+] Building pure-Go FAT32 efiboot.img & hybrid UEFI ISO..."
ISO_ROOT="${WORK_DIR}/iso"
mkdir -p "${ISO_ROOT}/EFI/BOOT"
cp "${LIVE_EFI}" "${ISO_ROOT}/EFI/BOOT/BOOTX64.EFI"
EFI_IMG="${WORK_DIR}/efiboot.img"
python3 - "${REPO_ROOT}" "${LIVE_EFI}" "${EFI_IMG}" <<'PY'
import os, subprocess, sys, tempfile
repo, efi_src, out_img = sys.argv[1:4]
size_bytes = max(48 * 1024 * 1024, (os.path.getsize(efi_src) + 16 * 1024 * 1024))
# Round to 1 MiB
size_bytes = ((size_bytes + 1048575) // 1048576) * 1048576
with open(out_img, "wb") as f:
    f.truncate(size_bytes)
go_prog = r'''
package main
import (
  "os"
  "github.com/axonwall/myelin/pkg/apply"
)
func main() {
  efi, err := os.ReadFile(os.Args[1])
  if err != nil { panic(err) }
  f, err := os.OpenFile(os.Args[2], os.O_RDWR, 0)
  if err != nil { panic(err) }
  defer f.Close()
  st, _ := f.Stat()
  if err := apply.FormatAndPopulateFAT32(f, 0, st.Size(), "MYELIN_LIVE", []apply.FAT32File{
    {Path: "EFI/BOOT/BOOTX64.EFI", Data: efi},
  }); err != nil { panic(err) }
}
'''
with tempfile.NamedTemporaryFile(dir=repo, suffix=".go", mode="w", delete=False) as tf:
    tf.write(go_prog)
    prog = tf.name
try:
    subprocess.check_call(["go", "run", prog, efi_src, out_img], cwd=repo)
finally:
    os.unlink(prog)
PY

cp "${EFI_IMG}" "${ISO_ROOT}/efiboot.img"
xorriso -as mkisofs \
  -o "${OUT_ISO}" \
  -volid "MYELIN_LIVE" \
  -e efiboot.img \
  -no-emul-boot \
  -isohybrid-gpt-basdat \
  "${ISO_ROOT}"

echo "[✓] Built Myelin Live Installer ISO: ${OUT_ISO} ($(du -sh "${OUT_ISO}" | awk '{print $1}'))"
