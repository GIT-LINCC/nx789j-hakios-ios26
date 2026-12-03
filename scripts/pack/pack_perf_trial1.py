#!/usr/bin/env python3
"""Offline full-stack packager for NX789J perf-trial1 rev3 (Wave-1 + Wave-2 + Wave-3 + GPU Phase G1/G2/G4 gpu3).

Runs from Windows host, driving isolated xiaoxin:/root/hakios-nx789j-sysopt/pack_perf1 over
UTF-8 LF stdin pipe (NEVER writes to /root/hakios-nx789j, -bb, or -gpu; NEVER touches COM7/ADB/device).

Inputs (all read-only):
  - xiaoxin:/root/hakios-nx789j-sysopt/build/out/mach.development.bcm2837
  - xiaoxin:/root/hakios-nx789j/out/loader-nx789j.efi (t153 verified loader)
  - xiaoxin:/root/hakios-nx789j/tmp_test/stage2_trial153_root (t153 rootfs base)
  - xiaoxin:/root/hakios-nx789j-gpu/out/{libvulkan_freedreno_gpu3.dylib, RedwoodMetal_gpu3}
  - Windows M:\\unixnu-artifacts\\nx789j-21H461\\phase5-trials\\device-backup-20261116\\vendor_boot_a.img
  - Windows L:\\hakios-artifacts\\nx789j\\stage2\\trial-153-input\\boot.img (golden boot.img)

Outputs (Windows):
  - L:\\hakios-artifacts\\nx789j\\perf\\perf-trial1\\vendor_boot.img (+ .sha256)
  - L:\\hakios-artifacts\\nx789j\\perf\\perf-trial1\\boot.img (golden copy)
  - L:\\hakios-artifacts\\nx789j\\perf\\perf-trial1\\{nx789j-stage2-dsu-payload.bin, root-perf1.apfs,
    mach.development.bcm2837, loader-nx789j.efi, payload.json, cmdline.txt, manifest.json}
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time

REPO = Path(__file__).resolve().parents[2]
UNIXNU_SCRIPTS = Path(r"H:\UniXNU\scripts")
DEFAULT_OUT_DIR = Path(r"L:\hakios-artifacts\nx789j\perf\perf-trial1")
STOCK_VENDOR_BOOT = Path(r"M:\unixnu-artifacts\nx789j-21H461\phase5-trials\device-backup-20261116\vendor_boot_a.img")
GOLDEN_BOOT_IMG = Path(r"L:\hakios-artifacts\nx789j\stage2\trial-153-input\boot.img")
GOLDEN_BOOT_SHA = "8cef96720c98a24ca4793a82536fd818033ebb7799c5707269b3fbbfb3bf2038"
EXPECTED_TURNIP_GPU3_SHA = "1dcf11225ba7bce4f6cb272dc7405519de7ed13235a146db68259c8bcf349f71"
EXPECTED_METAL_GPU3_SHA = "7c7042e258347ad2cc85d95685d44caeaa99e9b773f012faf2621bd25bc19514"
VENDOR_BOOT_BYTES = 100_663_296
LOADER_CMDLINE_MARGIN = 84
BOOT_LINE_MAX_EFFECTIVE = 1023


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def parse_xnup(blob: bytes) -> dict[str, tuple[int, str, bytes]]:
    magic, size = struct.unpack_from("<II", blob, 0)
    if magic != 0x50554E58:
        raise ValueError(f"Bad XNUP magic: {magic:#x}")
    pos = 8
    entries: dict[str, tuple[int, str, bytes]] = {}
    while pos + 24 <= 8 + size:
        raw_name, esz, _ = struct.unpack_from("<16sII", blob, pos)
        name = raw_name.split(b"\x00", 1)[0].decode("latin1")
        pos += 24
        if not name:
            break
        data = blob[pos : pos + esz]
        entries[name] = (esz, hashlib.sha256(data).hexdigest().lower(), data)
        pos += (esz + 15) & ~15
    return entries


def pull_remote_file(remote_path: str, local_path: Path) -> None:
    """Stream a single file cleanly over ssh stdout without shell quoting issues."""
    local_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = ["ssh", "xiaoxin", f"wsl -d Ubuntu-24.04 -u root -- cat {remote_path}"]
    with local_path.open("wb") as fh:
        proc = subprocess.run(cmd, stdout=fh, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed pulling {remote_path}: {proc.stderr.decode('utf-8', errors='replace')}")


def build_remote_payload(epoch_val: int) -> dict:
    remote_script = rf'''#!/usr/bin/env bash
set -euo pipefail

RO_BASE="/root/hakios-nx789j"
RO_GPU_OUT="/root/hakios-nx789j-gpu/out"
SYSOPT="/root/hakios-nx789j-sysopt"
SYNC="$SYSOPT/sync"
K_OUT="$SYSOPT/build/out/mach.development.bcm2837"
PACK="$SYSOPT/pack_perf1"
STAGE="$PACK/stage_root"
TOOLS="$PACK/tools"
RO_SENTINEL="$RO_BASE/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"

PRE_SENTINEL="$(stat -c '%Y %s' "$RO_SENTINEL")"
echo "=== [1/6] RO Sentinel (pre): $PRE_SENTINEL ==="

for req in \
  "$K_OUT" \
  "$RO_BASE/out/loader-nx789j.efi" \
  "$RO_BASE/tmp_test/stage2_trial153_root" \
  "$RO_BASE/tmp_test/trial-153-out/cmdline.txt" \
  "$RO_GPU_OUT/libvulkan_freedreno_gpu3.dylib" \
  "$RO_GPU_OUT/RedwoodMetal_gpu3" \
  "$SYNC/userland/init.c" \
  "$SYNC/scripts/pack/sysopt_rootfs_patch.py"; do
  test -e "$req" || {{ echo "MISSING: $req" >&2; exit 1; }}
done

rm -rf "$PACK"
mkdir -p "$PACK" "$TOOLS"

echo "=== [2/6] Compiling & ad-hoc signing Wave-1 arm64e static freestanding init ==="
export PATH="$RO_BASE/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:$PATH"
LIBMINI="$RO_BASE/repo/userland/userland/libmini"
INIT_CC="xnu-clang -arch arm64e -Os -static -nostdlib -ffreestanding -fno-stack-protector -fno-builtin -Wall -Wextra"
INIT_LD="-Wl,-e,_start -Wl,-pagezero_size,0x100000000"
$INIT_CC -I"$LIBMINI" -c "$LIBMINI/mini.c" -o "$PACK/mini.o"
$INIT_CC -c "$LIBMINI/start.S" -o "$PACK/start.o"
$INIT_CC -I"$LIBMINI" -Werror -Wno-unused-function -Wno-unused-parameter $INIT_LD \
  -o "$PACK/init_perf1" "$SYNC/userland/init.c" "$PACK/mini.o" "$PACK/start.o"
"$RO_BASE/host-bin/codesign" -f -s - -i init_perf1 "$PACK/init_perf1"
"$RO_BASE/host-bin/codesign" -dv "$PACK/init_perf1" 2>&1
file "$PACK/init_perf1" | grep -q "arm64e (caps: PAC00)"

echo "=== [3/6] Staging stage2_trial153_root (RO copy) + Wave-1 init + Wave-2/3 plist opt + GPU Phase G4 (gpu3) PAC00 ==="
cp -a "$RO_BASE/tmp_test/stage2_trial153_root" "$STAGE"

# 3a. Wave-1 init
install -m 0755 "$PACK/init_perf1" "$STAGE/sbin/init"

# 3b. Wave-2/3 LaunchDaemons (bluetoothd on-demand + 8GB Jetsam V53 incl. MapKit Daemon)
python3 "$SYNC/scripts/pack/sysopt_rootfs_patch.py" \
  --launch-daemons-dir "$STAGE/LaunchDaemons" \
  --bt-mode on-demand > "$PACK/sysopt_rootfs_patch_report.json"
python3 "$SYNC/scripts/pack/sysopt_rootfs_patch.py" \
  --launch-daemons-dir "$STAGE/LaunchDaemons" \
  --verify-only > /dev/null

# 3c. GPU Phase G4 (T7a/T7c-T7g + M4a/M4b) PAC00 artifacts (read-only copy from /root/hakios-nx789j-gpu/out)
TURNIP_SRC="$RO_GPU_OUT/libvulkan_freedreno_gpu3.dylib"
METAL_SRC="$RO_GPU_OUT/RedwoodMetal_gpu3"
test "$(sha256sum "$TURNIP_SRC" | awk '{{print $1}}')" = "{EXPECTED_TURNIP_GPU3_SHA}"
test "$(sha256sum "$METAL_SRC" | awk '{{print $1}}')" = "{EXPECTED_METAL_GPU3_SHA}"
file "$TURNIP_SRC" | grep -q "arm64e (caps: PAC00)"
file "$METAL_SRC" | grep -q "arm64e (caps: PAC00)"
"$RO_BASE/host-bin/codesign" -dv "$TURNIP_SRC" 2>&1
"$RO_BASE/host-bin/codesign" -dv "$METAL_SRC" 2>&1
install -m 0755 "$TURNIP_SRC" "$STAGE/lib/RedwoodMetal.bundle/libvulkan_freedreno.dylib"
install -m 0755 "$METAL_SRC" "$STAGE/lib/RedwoodMetal.bundle/RedwoodMetal"
test -L "$STAGE/share/gpu2/libvulkan_freedreno.dylib"
echo "  Overlay complete (init + bluetoothd/Jetsam V53 W3-7 + Turnip T7a/c-g & RedwoodMetal M4a/b gpu3 PAC00)"

echo "=== [4/6] Packing root-perf1.apfs + apfsck -cw + isolated apfs-tool census (built from OUR Wave-2 apfs_lib.c!) ==="
APFS_TOOLS_RO="$RO_BASE/repo/userland/tools/apfs"
APFSCK_RO="$RO_BASE/repo/userland/xnu-deps/build/apfsprogs/apfsck/apfsck"
APFS_SRC_OURS="$SYSOPT/build/xnu-12377/bsd/miscfs/apfs"

python3 "$APFS_TOOLS_RO/mkapfs.py" -z --plain fw -o "$PACK/root-perf1.apfs" "redwood=$STAGE"

# 4a. apfsck -cw clean check
"$APFSCK_RO" -cw "$PACK/root-perf1.apfs"
echo "  apfsck -cw: CLEAN"

# 4b. Compile isolated fnvsum + apfs-tool (linked against OUR Wave-2 apfs_lib.c!) with clean Linux host PATH
(
  export PATH="/usr/bin:/bin"
  /usr/bin/cc -O2 -o "$TOOLS/fnvsum" "$APFS_TOOLS_RO/fnvsum.c"
  /usr/bin/cc -std=c11 -O2 -Wall -Wextra -Wno-sign-compare -Wno-unused-parameter \
    -I"$APFS_TOOLS_RO/host-shim" -c -o "$TOOLS/apfs_deflate.o" "$APFS_SRC_OURS/apfs_deflate.c"

  mkdir -p "$TOOLS/inc/sys" "$TOOLS/inc/libkern" "$TOOLS/inc/os"
  printf '#ifndef __unused\n#define __unused __attribute__((__unused__))\n#endif\n#ifndef OS_FALLTHROUGH\n#define OS_FALLTHROUGH __attribute__((fallthrough))\n#endif\n' > "$TOOLS/inc/os/base.h"
  cp "$SYSOPT/build/xnu-12377/bsd/sys/unicode.h" "$TOOLS/inc/sys/unicode.h"
  printf '#include <stdbool.h>\n#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n' > "$TOOLS/inc/libkern/libkern.h"
  /usr/bin/cc -std=c11 -D_DEFAULT_SOURCE -DKERNEL_PRIVATE -O2 -w \
    -I"$TOOLS/inc" -I"$SYSOPT/build/xnu-12377/bsd/vfs" \
    -c -o "$TOOLS/vfs_unicode.o" "$SYSOPT/build/xnu-12377/bsd/vfs/vfs_unicode.c"

  /usr/bin/cc -std=c11 -D_DEFAULT_SOURCE -O2 -Wall -Wextra -Wno-unused-parameter \
    -I"$APFS_SRC_OURS" -I"$APFS_TOOLS_RO" -DAPFS_HOST_UNICODE -DKERNEL_PRIVATE -I"$TOOLS/inc" \
    -o "$TOOLS/apfs-tool" \
    "$APFS_TOOLS_RO/apfs-tool.c" \
    "$APFS_SRC_OURS/apfs_lib.c" "$APFS_SRC_OURS/apfs_write.c" "$APFS_SRC_OURS/apfs_store.c" "$APFS_SRC_OURS/apfs_zbitmap.c" \
    "$TOOLS/apfs_deflate.o" "$TOOLS/vfs_unicode.o" -lz -lcrypto -pthread
)

# 4c. 100% census verification (every path, kind, mode, uid, gid, size, FNV-1a content hash)
python3 - "$APFS_TOOLS_RO" "$TOOLS/apfs-tool" "$TOOLS/fnvsum" "$PACK/root-perf1.apfs" "$STAGE" <<'PYEOF'
import os, stat, subprocess, sys
apfs_tools, tool_bin, fnv_bin, img_path, stage_dir = sys.argv[1:6]
sys.path.insert(0, apfs_tools)
import mkapfs

def fnv1a(data):
    h = 0xcbf29ce484222325
    for b in data:
        h = ((h ^ b) * 0x100000001b3) & 0xffffffffffffffff
    return h

root = mkapfs.read_tree(stage_dir)
lines, files = {{}}, []
def walk(node, path):
    for name in sorted(node.children):
        c = node.children[name]
        p = path + '/' + name
        if stat.S_ISDIR(c.mode):
            lines[p] = [4, c.mode, c.uid, c.gid, 0, 0]
            walk(c, p)
        elif stat.S_ISLNK(c.mode):
            lines[p] = [10, c.mode, c.uid, c.gid, len(c.target), fnv1a(c.target)]
        else:
            lines[p] = [8, c.mode, c.uid, c.gid, os.path.getsize(c.source), None]
            files.append((p, c.source))
walk(root, '')
out = subprocess.run([fnv_bin], input='\n'.join(s for _, s in files) + '\n', capture_output=True, text=True, check=True).stdout.splitlines()
for (p, _), line in zip(files, out):
    lines[p][5] = int(line.split('\t')[0], 16)
want = {{p: '%s\t%u\t%06o\t%u\t%u\t%u\t%016x' % (p, *v) for p, v in lines.items()}}

env = dict(os.environ, APFS_TOOL_VOLUME='0')
r = subprocess.run([tool_bin, 'census', img_path], capture_output=True, text=True, env=env, check=True)
got = {{ln.split('\t')[0]: ln for ln in r.stdout.splitlines() if ln}}
missing = sorted(set(want) - set(got))
extra = sorted(set(got) - set(want))
differ = sorted(p for p in set(want) & set(got) if want[p] != got[p])
assert not missing and not extra and not differ, f"census mismatch: miss={{missing[:5]}} extra={{extra[:5]}} diff={{differ[:5]}}"
print(f"  apfs-tool census (Wave-2 0-udiv apfs_lib): {{len(got)}}/{{len(want)}} entries 100% MATCH")
PYEOF

echo "=== [5/6] Building nx789j-stage2-dsu-payload.bin (cmdline nxlog-id=perf1) ==="
python3 - "$RO_BASE/tmp_test/trial-153-out/cmdline.txt" "$PACK/cmdline.txt" "{epoch_val}" <<'PYEOF'
import re, sys
from pathlib import Path
base = Path(sys.argv[1]).read_text(encoding="utf-8").strip()
epoch = sys.argv[3]
cmd = re.sub(r"\bepoch=\d+", f"epoch={{epoch}}", base)
cmd = re.sub(r"\bnxlog-id=\S+", "nxlog-id=perf1", cmd)
assert "nxlog-id=perf1" in cmd
assert "ml_io_unmap=1" not in cmd
assert len(cmd) + {LOADER_CMDLINE_MARGIN} <= {BOOT_LINE_MAX_EFFECTIVE}, f"cmdline too long: {{len(cmd)}} + {LOADER_CMDLINE_MARGIN} > {BOOT_LINE_MAX_EFFECTIVE}"
Path(sys.argv[2]).write_text(cmd + "\n", encoding="utf-8")
print(f"  cmdline ({{len(cmd)}} B, +{LOADER_CMDLINE_MARGIN}={{len(cmd)+{LOADER_CMDLINE_MARGIN}}}/{BOOT_LINE_MAX_EFFECTIVE} B): {{cmd}}")
PYEOF

CMDLINE="$(tr -d '\r\n' < "$PACK/cmdline.txt")"
python3 "$RO_BASE/repo/base/xnuloader/mkpayload.py" \
  -o "$PACK/nx789j-stage2-dsu-payload.bin" \
  "loader.efi=$RO_BASE/out/loader-nx789j.efi" \
  "kernel=$K_OUT" \
  "ramdisk=$PACK/root-perf1.apfs" \
  --cmdline "$CMDLINE"

PAYLOAD_BYTES="$(stat -c%s "$PACK/nx789j-stage2-dsu-payload.bin")"
echo "  payload bytes: $PAYLOAD_BYTES (limit 95900000)"
test "$PAYLOAD_BYTES" -le 95900000

echo "=== [6/6] Recording remote SHA-256 manifest + RO Sentinel (post) ==="
POST_SENTINEL="$(stat -c '%Y %s' "$RO_SENTINEL")"
echo "  RO Sentinel (post): $POST_SENTINEL"
test "$PRE_SENTINEL" = "$POST_SENTINEL"

python3 - "$PACK" "$K_OUT" "$RO_BASE/out/loader-nx789j.efi" "$RO_GPU_OUT" "$PRE_SENTINEL" "$POST_SENTINEL" <<'PYEOF'
import hashlib, json, sys
from pathlib import Path

pack = Path(sys.argv[1])
k_out = Path(sys.argv[2])
loader = Path(sys.argv[3])
gpu_out = Path(sys.argv[4])

def sha(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for ch in iter(lambda: f.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest().lower()

meta = {{
    "kernel_sha": sha(k_out),
    "kernel_bytes": k_out.stat().st_size,
    "loader_sha": sha(loader),
    "loader_bytes": loader.stat().st_size,
    "init_sha": sha(pack / "init_perf1"),
    "init_bytes": (pack / "init_perf1").stat().st_size,
    "turnip_gpu3_sha": sha(gpu_out / "libvulkan_freedreno_gpu3.dylib"),
    "turnip_gpu3_bytes": (gpu_out / "libvulkan_freedreno_gpu3.dylib").stat().st_size,
    "metal_gpu3_sha": sha(gpu_out / "RedwoodMetal_gpu3"),
    "metal_gpu3_bytes": (gpu_out / "RedwoodMetal_gpu3").stat().st_size,
    "ramdisk_sha": sha(pack / "root-perf1.apfs"),
    "ramdisk_bytes": (pack / "root-perf1.apfs").stat().st_size,
    "payload_sha": sha(pack / "nx789j-stage2-dsu-payload.bin"),
    "payload_bytes": (pack / "nx789j-stage2-dsu-payload.bin").stat().st_size,
    "cmdline": (pack / "cmdline.txt").read_text(encoding="utf-8").strip(),
    "ro_sentinel_pre": sys.argv[5],
    "ro_sentinel_post": sys.argv[6],
    "sysopt_rootfs_patch": json.loads((pack / "sysopt_rootfs_patch_report.json").read_text(encoding="utf-8")),
}}
(pack / "remote_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
print("REMOTE_PERF1_PACK_OK payload_sha=" + meta["payload_sha"])
PYEOF
'''

    res = subprocess.run(
        ["ssh", "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- bash -s"],
        input=remote_script.encode("utf-8"),
    )
    if res.returncode != 0:
        raise RuntimeError(f"Remote perf-trial1 pack failed with exit {res.returncode}")

    # Pull remote_meta.json
    meta_res = subprocess.run(
        ["ssh", "xiaoxin", "wsl -d Ubuntu-24.04 -u root -- cat /root/hakios-nx789j-sysopt/pack_perf1/remote_meta.json"],
        check=True, capture_output=True, text=True,
    )
    return json.loads(meta_res.stdout)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build & pack offline full-stack perf-trial1 vendor_boot.img")
    ap.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Windows output directory")
    args = ap.parse_args(argv)

    for req in (STOCK_VENDOR_BOOT, GOLDEN_BOOT_IMG):
        if not req.is_file():
            raise FileNotFoundError(f"Missing Windows host prerequisite: {req}")

    epoch_val = int(time.time())
    rmeta = build_remote_payload(epoch_val)

    out_dir = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"=== [Windows] Streaming artifacts into {out_dir} & verifying dual-end SHA-256 ===")
    pull_map = [
        ("/root/hakios-nx789j-sysopt/pack_perf1/nx789j-stage2-dsu-payload.bin", out_dir / "nx789j-stage2-dsu-payload.bin", rmeta["payload_sha"]),
        ("/root/hakios-nx789j-sysopt/pack_perf1/root-perf1.apfs", out_dir / "root-perf1.apfs", rmeta["ramdisk_sha"]),
        ("/root/hakios-nx789j-sysopt/build/out/mach.development.bcm2837", out_dir / "mach.development.bcm2837", rmeta["kernel_sha"]),
        ("/root/hakios-nx789j/out/loader-nx789j.efi", out_dir / "loader-nx789j.efi", rmeta["loader_sha"]),
    ]
    for rpath, lpath, exp_sha in pull_map:
        pull_remote_file(rpath, lpath)
        got_sha = sha256_file(lpath)
        if got_sha != exp_sha:
            raise RuntimeError(f"Dual-end SHA-256 mismatch for {lpath.name}: local={got_sha} remote={exp_sha}")
        print(f"  [SHA256 MATCH] {lpath.name}: {lpath.stat().st_size} B  sha256={got_sha}")

    # Copy golden boot.img
    boot_dst = out_dir / "boot.img"
    shutil.copy2(GOLDEN_BOOT_IMG, boot_dst)
    boot_sha = sha256_file(boot_dst)
    if boot_sha != GOLDEN_BOOT_SHA:
        raise RuntimeError(f"Golden boot.img SHA mismatch: {boot_sha} != {GOLDEN_BOOT_SHA}")
    print(f"  [GOLDEN BOOT] boot.img: {boot_dst.stat().st_size} B  sha256={boot_sha}")

    # Pack vendor_boot.img using UniXNU vendor_boot.build()
    sys.path.insert(0, str(UNIXNU_SCRIPTS))
    from unixnu import vendor_boot  # noqa: E402

    payload_local = out_dir / "nx789j-stage2-dsu-payload.bin"
    vboot_local = out_dir / "vendor_boot.img"
    vendor_boot.build(
        STOCK_VENDOR_BOOT,
        payload_local,
        output=vboot_local,
        verify_against=True,
    )
    if vboot_local.stat().st_size != VENDOR_BOOT_BYTES:
        raise RuntimeError(f"Unexpected vendor_boot.img size: {vboot_local.stat().st_size}")

    # Strict 4-entry XNUP byte-for-byte readback from final vendor_boot.img
    vparts = vendor_boot.parse(vboot_local.read_bytes())
    assert vparts["ramdisk"] == payload_local.read_bytes(), "vendor_boot ramdisk != payload.bin"
    entries = parse_xnup(vparts["ramdisk"])
    cmdline = rmeta["cmdline"]
    assert entries["loader.efi"][1] == rmeta["loader_sha"], "XNUP loader.efi SHA mismatch"
    assert entries["kernel"][1] == rmeta["kernel_sha"], "XNUP kernel SHA mismatch"
    assert entries["ramdisk"][1] == rmeta["ramdisk_sha"], "XNUP ramdisk SHA mismatch"
    assert entries["cmdline"][2] == cmdline.encode("utf-8") + b"\x00", "XNUP cmdline byte mismatch"

    vsha = sha256_file(vboot_local)
    (out_dir / "vendor_boot.img.sha256").write_text(f"{vsha}  vendor_boot.img\n", encoding="utf-8")
    (out_dir / "cmdline.txt").write_text(cmdline + "\n", encoding="utf-8")
    (out_dir / "payload.json").write_text(json.dumps({"kernel_args": cmdline}, indent=2) + "\n", encoding="utf-8")

    git_rev = subprocess.check_output(["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True).strip()
    manifest = {
        "trial": "perf-trial1",
        "revision": "rev3",
        "purpose": (
            "Full-stack NX789J iOS 26.6.2 performance image (rev3): sys-optimizer Wave-1 (PSCI C4 idle, "
            "Oryon CPU profiles, TSENS fan coupling, NT scanout+RT prio, quiet Wi-Fi/touch, fast init) + "
            "Wave-2 (bluetoothd on-demand zero-respawn, 8GB Jetsam V53 4.5GB game + cam3ad 256MB, "
            "RO APFS 0-udiv Fletcher-64 / 4096 cache / 256KB UFS / 6-thread pool) + "
            "Wave-3 (Oryon 6+2 single-pset Prime-aware scheduler + hw.nx789j_prime_bias, RedMagic fan "
            "init/quiesce wiring, governor dark-compute snap + boost floor + telemetry fix, 120Hz adaptive "
            "fb stale-wait, dark Wi-Fi 60s scan coalesce / 32ms idle / touch 12-200ms / buttons 100ms, "
            "VM 64KiB APFS-aligned preheat, MapKit Daemon Jetsam) + "
            "gpu-tuner Phase G1-G4 (K1-K6 kernel + Turnip T7a/T7c-T7g gpu3 + AdrenoMetal M4a/M4b gpu3 PAC00)."
        ),
        "git_branch": "opt/perf-trial1",
        "git_commit": git_rev,
        "vboot_sha": vsha,
        "vboot_bytes": vboot_local.stat().st_size,
        "boot_img_sha": boot_sha,
        "kernel_sha": rmeta["kernel_sha"],
        "kernel_bytes": rmeta["kernel_bytes"],
        "loader_sha": rmeta["loader_sha"],
        "loader_bytes": rmeta["loader_bytes"],
        "init_sha": rmeta["init_sha"],
        "init_bytes": rmeta["init_bytes"],
        "turnip_gpu3_sha": rmeta["turnip_gpu3_sha"],
        "turnip_gpu3_bytes": rmeta["turnip_gpu3_bytes"],
        "metal_gpu3_sha": rmeta["metal_gpu3_sha"],
        "metal_gpu3_bytes": rmeta["metal_gpu3_bytes"],
        "ramdisk_sha": rmeta["ramdisk_sha"],
        "ramdisk_bytes": rmeta["ramdisk_bytes"],
        "payload_sha": rmeta["payload_sha"],
        "payload_bytes": rmeta["payload_bytes"],
        "payload_headroom_bytes": 95_900_000 - rmeta["payload_bytes"],
        "cmdline": cmdline,
        "cmdline_len": len(cmdline),
        "cmdline_effective_len": len(cmdline) + LOADER_CMDLINE_MARGIN,
        "ro_sentinel_pre": rmeta["ro_sentinel_pre"],
        "ro_sentinel_post": rmeta["ro_sentinel_post"],
        "xnup_readback_verified": True,
        "sysopt_rootfs_patch": rmeta["sysopt_rootfs_patch"],
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print("=== [Windows] PERF-TRIAL1 PACK & 4-ENTRY XNUP VERIFICATION PASS ===")
    print(f"  vendor_boot.img : {vboot_local.stat().st_size} B  sha256={vsha}")
    print(f"  kernel          : {rmeta['kernel_bytes']} B  sha256={rmeta['kernel_sha']}")
    print(f"  loader.efi      : {rmeta['loader_bytes']} B  sha256={rmeta['loader_sha']}")
    print(f"  root-perf1.apfs : {rmeta['ramdisk_bytes']} B  sha256={rmeta['ramdisk_sha']}")
    print(f"  cmdline         : {len(cmdline)} B (+{LOADER_CMDLINE_MARGIN}={len(cmdline)+LOADER_CMDLINE_MARGIN}/{BOOT_LINE_MAX_EFFECTIVE} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
