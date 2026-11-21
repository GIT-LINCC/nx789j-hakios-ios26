#!/bin/bash
set -euo pipefail
U=/root/hakios-nx789j/uefi-nx789j
E=/root/nx789j-work/UniXNU/out/feeds/mu_basecore-8f10084c
CONF=/root/hakios-nx789j/edk2-conf
CBIN=/root/hakios-nx789j/clang-bin
TARGET=${UEFI_BUILD_TARGET:-DEBUG}

mkdir -p "$CONF" "$CBIN" /root/hakios-nx789j/out
for f in target tools_def build_rule; do
	cp -f "$E/BaseTools/Conf/${f}.template" "$CONF/${f}.txt"
done

ln -sf "$(command -v clang)" "$CBIN/clang"
ln -sf "$(command -v lld-link)" "$CBIN/lld-link"
ln -sf "$(command -v llvm-lib)" "$CBIN/llvm-lib"
ln -sf "$(command -v llvm-rc)" "$CBIN/llvm-rc"

export WORKSPACE="$U"
export EDK_TOOLS_PATH="$E/BaseTools"
export CONF_PATH="$CONF"
export CLANG_BIN="$CBIN/"
export PYTHON_COMMAND=python3
export PACKAGES_PATH="$U:$U/Platforms/ZTE:$E:$U/Common/Mu:$U/Common/Mu_OEM_Sample:$U/Silicon/Qualcomm:$U/Silicon/Silicium:$U/Silicium-ACPI:$U/Silicium-ACPI/Platforms/ZTE:$U/Silicium-ACPI/Silicon/Qualcomm"
export PATH="$E/BaseTools/BinWrappers/PosixLike:$E/BaseTools/Source/C/bin:$PATH"
export SOURCE_DATE_EPOCH="$(git -C "$U" log -1 --format=%ct 2>/dev/null || echo 1762300000)"

cd "$U"
rm -rf "$U/Build/nx789jPkg/${TARGET}_CLANGPDB/FV" "$U/Build/nx789jUsbPkg/${TARGET}_CLANGPDB/FV"
echo "=== Building nx789j HakiOS pac-oneshot UEFI ($TARGET, 63-module golden set, ENABLE_SECUREBOOT=0) ==="
build -p Platforms/ZTE/nx789jPkg/nx789j.dsc -a AARCH64 -b "$TARGET" -t CLANGPDB -n 6 \
	-D FD_BASE=0xa7100000 -D FD_SIZE=0x300000 -D FD_BLOCKS=768 -D DEVICE_MODEL=nx789j \
	-D ENABLE_SECUREBOOT=0 -D MEMORY_PROTECTION=TRUE -D SHIP_MODE=FALSE \
	-D BUILDID_STRING=nx789j-hakios-stage1

FD="$U/Build/nx789jPkg/${TARGET}_CLANGPDB/FV/SILICIUM_UEFI.fd"
ls -la "$FD"
cp -f "$FD" /root/hakios-nx789j/out/SILICIUM_UEFI.fd
sha256sum "$FD"

python3 - "$U" "$TARGET" <<'PY'
import re, struct, subprocess, sys
from pathlib import Path

u = Path(sys.argv[1])
target = sys.argv[2]
base = u / f'Build/nx789jPkg/{target}_CLANGPDB'
fd = base / 'FV/SILICIUM_UEFI.fd'
assert fd.stat().st_size == 0x300000, f'Unexpected FD size: {fd.stat().st_size}'

out = subprocess.check_output(
    ['python3', str(u / 'Platforms/ZTE/nx789jPkg/Tools/extract-uefi-drivers.py'), '--image', str(fd)],
    text=True,
)
mods = set(re.findall(r'^ {4}(\S+)\s+\d+\s+bytes\s+type\s+0x[0-9a-fA-F]+', out, re.M))
print(f'pac-oneshot FV modules ({len(mods)}):', sorted(mods))
for req in ('UFSDxe', 'PmicDxeLa', 'PmicGlinkDxe', 'ClockDxe', 'QcomScmiDxe', 'TLMMDxe',
            'Nx789jKeysDxe', 'RamManagerDxe', 'SimpleFbDxe', 'BdsDxe'):
    assert req in mods, f'Missing required module: {req}'
for forb in ('HWIODxe', 'HWIODxeDriver', 'GpiDxe', 'GlinkDxe', 'GLinkDxe',
             'QcomChargerDxe', 'QcomChargerDxeLA', 'ChargerExDxe', 'UCDxe', 'UsbMsdDxe',
             'UsbfnDwc3Dxe', 'UsbDeviceDxe', 'UsbConfigDxe', 'UsbInitDxe',
             'UniXNU', 'UniXNUDxe', 'DarwinBoot', 'UniXNURamDiskDxe', 'Nx789jUsbRootDxe', 'AdvancedLogDxe',
             'PILDxe', 'PILProxyDxe', 'FeatureEnablerDxe', 'SPSSDxe'):
    assert forb not in mods, f'Unexpected module present: {forb}'

sec_dll = base / f'AARCH64/SiliciumPkg/Sec/Sec/{target}/Sec.dll'
assert sec_dll.is_file(), f'Missing {sec_dll}'
sec = sec_dll.read_bytes()
def desc(name):
    key = name.encode() + b'\x00' * (32 - len(name))
    idx = sec.find(key)
    assert idx >= 0, f'{name} missing from Sec.dll'
    return struct.unpack_from('<QQIIIII', sec, idx + 32)

top = desc('High_Resv_Top')
kern = desc('Kernel')
ramoops = desc('Ramoops')
print('Sec.dll High_Resv_Top:', tuple(hex(x) for x in top))
print('Sec.dll Kernel       :', tuple(hex(x) for x in kern))
print('Sec.dll Ramoops      :', tuple(hex(x) for x in ramoops))
assert top == (0xBEC748000, 0x0138B8000, 3, 0, 0x703C07, 0, 0), f'Bad High_Resv_Top: {top}'
assert kern[:2] == (0xA8000000, 0x10000000), f'Bad Kernel window: {kern}'
assert ramoops[:2] == (0xE4A00000, 0x00200000), f'Bad Ramoops: {ramoops}'
print('UEFI_PAC_STAGE1_VERIFIED_OK')
PY

echo "=== Building separate nx789j HakiOS USB Fastboot UEFI ($TARGET -> SILICIUM_UEFI_USB.fd) ==="
build -p Platforms/ZTE/nx789jPkg/nx789j_usb.dsc -a AARCH64 -b "$TARGET" -t CLANGPDB -n 6 \
	-D FD_BASE=0xa7100000 -D FD_SIZE=0x300000 -D FD_BLOCKS=768 -D DEVICE_MODEL=nx789j \
	-D ENABLE_SECUREBOOT=0 -D MEMORY_PROTECTION=TRUE -D SHIP_MODE=FALSE \
	-D BUILDID_STRING=nx789j-hakios-usb

FD_USB="$U/Build/nx789jUsbPkg/${TARGET}_CLANGPDB/FV/SILICIUM_UEFI.fd"
ls -la "$FD_USB"
cp -f "$FD_USB" /root/hakios-nx789j/out/SILICIUM_UEFI_USB.fd
sha256sum "$FD_USB"
python3 - "$U" "$FD_USB" <<'PY'
import re, subprocess, sys
from pathlib import Path
u = Path(sys.argv[1])
fd_usb = Path(sys.argv[2])
assert fd_usb.stat().st_size == 0x300000
out = subprocess.check_output(
    ['python3', str(u / 'Platforms/ZTE/nx789jPkg/Tools/extract-uefi-drivers.py'), '--image', str(fd_usb)],
    text=True,
)
mods = set(re.findall(r'^ {4}(\S+)\s+\d+\s+bytes\s+type\s+0x[0-9a-fA-F]+', out, re.M))
print(f'usb-fastboot FV modules ({len(mods)}):', sorted(mods))
for req in ('UsbfnDwc3Dxe', 'UsbDeviceDxe', 'UsbConfigDxe', 'UsbInitDxe', 'SimpleFbDxe', 'BdsDxe', 'Nx789jKeysDxe'):
    assert req in mods, f'USB FD missing: {req}'
for forb in ('UFSDxe', 'UsbMsdDxe', 'GpiDxe', 'GlinkDxe', 'GLinkDxe', 'QcomChargerDxe', 'QcomChargerDxeLA', 'ChargerExDxe', 'UCDxe'):
    assert forb not in mods, f'USB FD unexpected: {forb}'
print('UEFI_USB_STAGE1_VERIFIED_OK')
PY
