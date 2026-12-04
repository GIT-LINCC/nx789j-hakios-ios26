#!/usr/bin/env python3
"""Compile copied NX789J SM8750 USB CDC ACM module against xnu-12377 (arm64e) into libNx789jUsbCdc.a."""
import hashlib
import json
import os
import shutil
import struct
import subprocess
from pathlib import Path

BASE = Path('/root/hakios-nx789j')
XNU = BASE / 'xnu-12377'
MOD = BASE / 'usbcdc-src'
OUT_DIR = BASE / 'build-usbcdc'
C_RECORD = XNU / 'BUILD/obj/DEVELOPMENT_ARM64_BCM2837/osfmk/DEVELOPMENT/startup.o.json'


def sha256_path(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def build_c_cmd(cpo_path: Path, src: Path, obj: Path, includes: list[Path]) -> tuple[list[str], str]:
    raw_cpo = cpo_path.read_text()
    cpo = json.loads(raw_cpo[: raw_cpo.find('}') + 1])
    orig_args = cpo['arguments']
    cxx_only = (
        '-fapple-kext', '-fno-rtti', '-fno-exceptions', '-fno-threadsafe-statics',
        '-fcxx-modules', '-fvisibility-inlines-hidden', '-fsized-deallocation',
        '-fno-c++-static-destructors', '-fc++-static-destructors=none',
    )
    cmd = [orig_args[0]]
    skip_next = False
    for i, arg in enumerate(orig_args):
        if skip_next:
            skip_next = False
            continue
        if i == 0:
            continue
        if arg in ('-xc', '-xc++', '-w'):
            continue
        if arg in ('-x', '-o'):
            skip_next = True
            continue
        if arg == '-Xclang' and i + 1 < len(orig_args) and orig_args[i + 1].startswith('-W') and not orig_args[i + 1].startswith('-Wno-'):
            skip_next = True
            continue
        if (arg.startswith('-W') and not arg.startswith('-Wno-')) or arg == cpo['file'] or arg == cpo['output'] or arg.startswith('-fsanitize'):
            continue
        if arg in cxx_only or arg.startswith(('-std=', '-stdlib=', '--driver-mode=', '--ld-path=')):
            continue
        cmd.append(arg)
    cmd[1:1] = ['--driver-mode=gcc', '-x', 'c', '-std=gnu11', '-ffreestanding']
    for inc in includes:
        cmd.extend(['-I', str(inc)])
    cmd.extend(['-I', str(XNU / 'osfmk')])
    cmd.extend([
        '-DQUD_SOC_HEADER="soc/Sm8750.h"',
        '-DXNU_QCOM_USB_DEBUG=1',
        '-DQUD_LOADER_RETURN_REBOOT=1',
        '-mgeneral-regs-only',
        '-Wall', '-Wextra', '-Werror',
        '-Wno-unused-parameter',
        '-Wno-missing-include-dirs',
        '-Wno-missing-field-initializers',
        '-Wno-missing-designated-field-initializers',
        str(src), '-o', str(obj),
    ])
    return cmd, cpo['directory']


def audit_macho(object_path: Path) -> None:
    data = object_path.read_bytes()
    magic, cpu, subtype, kind, count, _ = struct.unpack_from('<6I', data)
    if (magic, cpu, subtype, kind) != (0xfeedfacf, 0x100000c, 0x80000002, 1):
        raise SystemExit(
            f'Unexpected Mach-O object header in {object_path.name}: '
            f'magic={magic:#x} cpu={cpu:#x} subtype={subtype} kind={kind}'
        )
    offset = 32
    deployment = None
    for _ in range(count):
        cmd, length = struct.unpack_from('<II', data, offset)
        if cmd == 0x32:
            deployment = struct.unpack_from('<II', data, offset + 8)
        offset += length
    if deployment != (2, 0x1a0000):
        raise SystemExit(f'Unexpected iOS deployment version {deployment} in {object_path.name}')


def main() -> int:
    if not C_RECORD.is_file():
        raise SystemExit(f'Missing osfmk compile record: {C_RECORD}')
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env['PATH'] = (
        f'{BASE}/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:/opt/unixnu-linux/bin:'
        + env.get('PATH', '')
    )
    env['UNIXNU_SDKROOT'] = str(BASE / 'sdk/iPhoneOS.xnu.sdk')
    env['UNIXNU_SDK_VERSION'] = '26.0'
    env['UNIXNU_PLATFORM_PATH'] = str(BASE / 'sdk/Platforms/iPhoneOS.platform')
    env['PLATFORM'] = 'iPhoneOS'
    env['LC_ALL'] = 'C'

    sources = [
        MOD / 'soc/QcomUsbPrepare.c',
        MOD / 'soc/QcomUsbQualify.c',
        MOD / 'soc/QcomUsbBypass.c',
        MOD / 'soc/QcomUsbDmaDomain.c',
        MOD / 'soc/QcomSm8750Phy.c',
        MOD / 'usb/Dwc3.c',
        MOD / 'usb/UsbHostClass.c',
        MOD / 'kernel/QcomXnuUsbDebug.c',
        MOD / 'kernel/QcomUsbScreenshot.c',
    ]
    includes = [MOD, MOD / 'include', MOD / 'soc', MOD / 'usb', MOD / 'kernel']
    for req in sources:
        if not req.is_file():
            raise SystemExit(f'Missing source: {req}')

    objs = []
    source_sha = {}
    for src in sources:
        obj = OUT_DIR / (src.stem + '.o')
        cmd, cwd = build_c_cmd(C_RECORD, src, obj, includes)
        subprocess.run(cmd, cwd=cwd, env=env, check=True)
        audit_macho(obj)
        objs.append(obj)
        source_sha[src.name] = sha256_path(src)

    archive = OUT_DIR / 'libNx789jUsbCdc.a'
    archive.unlink(missing_ok=True)
    ar_bin = next((shutil.which(n, path=env['PATH']) for n in ('llvm-ar', 'llvm-ar-18', 'ar') if shutil.which(n, path=env['PATH'])), 'ar')
    nm_bin = next((shutil.which(n, path=env['PATH']) for n in ('llvm-nm', 'llvm-nm-18', 'nm') if shutil.which(n, path=env['PATH'])), 'nm')
    subprocess.run([ar_bin, 'rcs', str(archive), *(str(o) for o in objs)], env=env, check=True)

    defined = subprocess.check_output([nm_bin, '--defined-only', str(archive)], env=env, text=True)
    req_syms = (
        '_qcom_usb_debug_init',
        '_qcom_usb_debug_boot_cpu',
        '_qcom_usb_debug_write',
        '_qcom_usb_debug_putc',
        '_qcom_usb_debug_poll',
        '_qcom_usb_debug_poll_active',
        '_qcom_usb_debug_control_start',
        '_qcom_usb_debug_panic_drain',
        '_qcom_usb_debug_register_framebuffer',
        '_qcom_usb_debug_get_status',
        '_qcom_usb_debug_wait_drained',
        '_qcom_usb_debug_stop',
        '_qcom_usb_debug_suspend_for_host',
        '_qcom_usb_debug_resume_device',
        '_qcom_usb_debug_is_suspended',
        '_qusb_hc_init',
        '_qusb_hc_set_role',
        '_qusb_hc_bind_config',
        '_qusb_uac2_set_sample_rate',
        '_qusb_uac2_pacer_next_samples',
        '_qusb_hid_decode_gamepad',
        '_qusb_msc_probe',
        '_qusb_msc_read_blocks',
    )
    for req_sym in req_syms:
        if req_sym not in defined:
            raise SystemExit(f'Missing symbol {req_sym} in {archive}')

    arch_sha = sha256_path(archive)
    (OUT_DIR / 'build-report.json').write_text(json.dumps({
        'archive': str(archive),
        'archive_sha256': arch_sha,
        'objects': [o.name for o in objs],
        'source_sha256': source_sha,
    }, indent=2) + '\n')
    print(f'USBCDC_ARCHIVE_READY sha256={arch_sha} members={len(objs)}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
