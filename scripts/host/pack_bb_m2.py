#!/usr/bin/env python3
"""Isolated pack pipeline for NX789J Baseband M2 cellular registration silicon trial (bb-m2).

Workflow:
  1. Checks hard isolation invariants (never touches H:\\nx789j-hakios-ios26,
     /root/hakios-nx789j writes, COM6/COM7, ADB, fastboot, or device).
  2. Rebuilds mach.development.bcm2837 via scripts/host/sync_build_bb.py from the
     rebased H:\\nx789j-hakios-bb tree (defaults to clean committed HEAD snapshot so
     parallel WIP edits in the worktree never leak into the M2 silicon image;
     --source worktree opts in to the live working tree).
  3. Builds loader-nx789j-bb-m2.efi on xiaoxin strictly inside
     /root/hakios-nx789j-bb/build/loader-m2 from loader/{loader.c,efi.h,identity.h}
     with -Wall -Wextra -Werror, verifying PE/COFF ARM64 EFI, IEEE CRC32 (>0),
     Castagnoli CRC32C (==0), FP_ARITH=0, and embedded bb_efs loader gate string.
  4. Reuses t153's root-trial153.apfs strictly READ-ONLY (SHA-256 verified), builds
     bb-m2 cmdline based on t153 with:
       nxlog-id=bbm2 bb_efs=1 mpss_probe=6 bb_dms_online=1 bb_uim_prov=1
       mpss_keep=0 mpss_probe_timeout=180
     (asserting <= 1024 B AND +75 B SM8750 loader prefix <= 1023 B AND +84 B max
     loader prefix <= 1023 B for guaranteed zero truncation!).
  5. Packs XNUP payload on xiaoxin (/root/hakios-nx789j-bb/build/pack-m2/) and local
     vendor_boot.img (100,663,296 B) + vendor_boot.img.sha256 into
     L:\\hakios-artifacts\\nx789j\\baseband\\bb-m2\\ with full readback verification
     of all 4 XNUP entries (loader.efi, kernel, ramdisk, cmdline).

NEVER flashes the device and NEVER touches COM6/COM7/ADB/fastboot.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import shlex
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
REMOTE_HOST_DEFAULT = "xiaoxin"
REMOTE_BB_ROOT = "/root/hakios-nx789j-bb/build"
REMOTE_LOADER_DIR = f"{REMOTE_BB_ROOT}/loader-m2"
REMOTE_PACK_DIR = f"{REMOTE_BB_ROOT}/pack-m2"
REMOTE_OUT_DIR = f"{REMOTE_BB_ROOT}/out"
RO_SENTINEL_KERNEL = "/root/hakios-nx789j/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"
RO_MKPAYLOAD = "/root/hakios-nx789j/repo/base/xnuloader/mkpayload.py"
RO_T153_APFS_REMOTE = "/root/hakios-nx789j/tmp_test/trial-153-out/root-trial153.apfs"

T153_DIR_DEFAULT = Path(r"L:\hakios-artifacts\nx789j\stage2\trial-153-input")
OUT_DIR_DEFAULT = Path(r"L:\hakios-artifacts\nx789j\baseband\bb-m2")
STOCK_VBOOT_DEFAULT = Path(r"M:\unixnu-artifacts\nx789j-21H461\phase5-trials\device-backup-20261116\vendor_boot_a.img")
UNIXNU_SCRIPTS = Path(r"H:\UniXNU\scripts")

# NX789J (SM8750, PLAT->uart=0) loader.c exact prefix:
#   "debug=0x8 " (10 B) + "lowdma=0xXXXXXXXX lowdma_mb=128 " (32 B)
#   + "ufs_shared_pa=0xXXXXXXXXXXXXXXXX " (33 B) = 75 B.
# Worst case if PLAT->uart != 0 ("serial=3 " +9 B): 84 B.
LOADER_CMDLINE_PREFIX_SM8750 = 75
LOADER_CMDLINE_PREFIX_MAX = 84
BOOT_LINE_LENGTH = 1024
PAYLOAD_MAX_BYTES = 95_900_000
VENDOR_BOOT_BYTES = 100_663_296

STRIP_PREFIXES = (
    "mpss_probe=",
    "mpss_keep=",
    "mpss_probe_timeout=",
    "bb_efs=",
    "bb_dms_online=",
    "bb_uim_prov=",
    "nxlog-id=",
    "epoch=",
)

# Exact compiled-in default / non-critical cosmetic tokens safely trimmed from t153's 896 B base
# cmdline so bb-m2's extra +30 B (bb_dms_online=1 bb_uim_prov=1) stays strictly <= 1023 B even
# after loader.c's 75 B SM8750 prefix (or 84 B worst-case prefix):
#   - dadawifi_staps=200 (-19 B): exact compiled-in default in hakios_dada_wifi.c:3336 (ms_val = 200)
#   - nx789j_bl=900      (-14 B): leaves UEFI panel backlight unchanged (hakios_dada_dpu.c:581)
#   - fb_threads=4       (-13 B): falls back to compiled-in default 3 (MiniIOMobileFramebuffer.cpp:189)
TRIM_REDUNDANT_DEFAULTS = (
    "dadawifi_staps=200",
    "nx789j_bl=900",
    "fb_threads=4",
)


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


def ssh_wsl_cmd(host: str, wsl_args: str) -> list[str]:
    return [
        "ssh",
        "-o", "ConnectTimeout=10",
        "-o", "BatchMode=yes",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=20",
        host,
        f"wsl -d Ubuntu-24.04 -u root -- {wsl_args}",
    ]


def run_remote_bash(host: str, script: str, stream: bool = True) -> tuple[int, str]:
    payload = script.replace("\r\n", "\n").encode("utf-8")
    cmd = ssh_wsl_cmd(host, "bash -s")
    if not stream:
        proc = subprocess.run(cmd, input=payload, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return proc.returncode, proc.stdout.decode("utf-8", errors="replace")

    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(payload)
    proc.stdin.close()
    chunks: list[str] = []
    for raw in iter(proc.stdout.readline, b""):
        line = raw.decode("utf-8", errors="replace")
        sys.stdout.write(line)
        sys.stdout.flush()
        chunks.append(line)
    return proc.wait(), "".join(chunks)


def pull_remote_file(host: str, remote_path: str, local_path: Path) -> bytes:
    proc = subprocess.run(
        ssh_wsl_cmd(host, f"cat {shlex.quote(remote_path)}"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if proc.returncode != 0 or not proc.stdout:
        err = proc.stderr.decode("utf-8", errors="replace")
        raise RuntimeError(f"Failed pulling {remote_path} from {host} (rc={proc.returncode}): {err}")
    local_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = local_path.with_suffix(local_path.suffix + ".tmp")
    tmp.write_bytes(proc.stdout)
    os.replace(tmp, local_path)
    return proc.stdout


def query_ro_sentinel(host: str) -> str:
    script = f"""set -euo pipefail
if [ -f {shlex.quote(RO_SENTINEL_KERNEL)} ]; then
  stat -c '%Y %s' {shlex.quote(RO_SENTINEL_KERNEL)}
else
  echo "ABSENT"
fi
"""
    rc, out = run_remote_bash(host, script, stream=False)
    if rc != 0:
        raise RuntimeError(f"Failed querying RO sentinel on {host}: {out}")
    return out.strip()


def assert_isolation_invariants(out_dir: Path, t153_dir: Path) -> None:
    if "nx789j-hakios-ios26" in str(REPO).lower():
        raise SystemExit(f"FATAL: Refusing to run from camera/main repo: {REPO}")
    if out_dir.resolve() == t153_dir.resolve():
        raise SystemExit(f"FATAL: Output dir must never equal read-only t153 dir: {out_dir}")
    for rp in (REMOTE_BB_ROOT, REMOTE_LOADER_DIR, REMOTE_PACK_DIR, REMOTE_OUT_DIR):
        if rp == "/root/hakios-nx789j" or rp.startswith("/root/hakios-nx789j/"):
            raise SystemExit(f"FATAL: Refusing remote path under /root/hakios-nx789j: {rp}")


def build_bb_m2_cmdline(
    base_cmdline: str,
    epoch: int,
    timeout_s: int,
    *,
    dms_online: int = 1,
    uim_prov: int = 1,
) -> str:
    if dms_online not in (0, 1):
        raise ValueError(f"bb_dms_online must be 0 or 1, got {dms_online}")
    if uim_prov not in (0, 1):
        raise ValueError(f"bb_uim_prov must be 0 or 1, got {uim_prov}")
    if timeout_s < 30 or timeout_s > 600:
        raise ValueError(f"mpss_probe_timeout must be in [30, 600], got {timeout_s}")

    tokens = [
        tok for tok in base_cmdline.strip().split()
        if not tok.startswith(STRIP_PREFIXES) and tok not in TRIM_REDUNDANT_DEFAULTS
    ]
    tokens.extend(
        [
            f"epoch={epoch}",
            "nxlog-id=bbm2",
            "bb_efs=1",
            "mpss_probe=6",
            f"bb_dms_online={dms_online}",
            f"bb_uim_prov={uim_prov}",
            "mpss_keep=0",
            f"mpss_probe_timeout={timeout_s}",
        ]
    )
    cmdline = " ".join(tokens)

    # Strict length & zero-truncation assertions against loader.c BOOT_LINE_LENGTH=1024
    if len(cmdline) > BOOT_LINE_LENGTH:
        raise ValueError(f"cmdline length {len(cmdline)} > {BOOT_LINE_LENGTH}: {cmdline}")
    if len(cmdline) + LOADER_CMDLINE_PREFIX_SM8750 > BOOT_LINE_LENGTH - 1:
        raise ValueError(
            f"cmdline ({len(cmdline)} B) + SM8750 loader prefix ({LOADER_CMDLINE_PREFIX_SM8750} B) "
            f"= {len(cmdline) + LOADER_CMDLINE_PREFIX_SM8750} > {BOOT_LINE_LENGTH - 1} (would truncate!)"
        )
    if len(cmdline) + LOADER_CMDLINE_PREFIX_MAX > BOOT_LINE_LENGTH - 1:
        raise ValueError(
            f"cmdline ({len(cmdline)} B) + max loader prefix ({LOADER_CMDLINE_PREFIX_MAX} B) "
            f"= {len(cmdline) + LOADER_CMDLINE_PREFIX_MAX} > {BOOT_LINE_LENGTH - 1} (would truncate!)"
        )

    for req in (
        "nxlog-id=bbm2",
        "bb_efs=1",
        "mpss_probe=6",
        f"bb_dms_online={dms_online}",
        f"bb_uim_prov={uim_prov}",
        "mpss_keep=0",
        f"mpss_probe_timeout={timeout_s}",
        "ufs=2",
        "ufs_write=1",
        "var_store=1",
        "var_fs=hfs",
        "adsp=1",
        "dadawifi=4",
        "cam=5",
    ):
        if req not in tokens:
            raise ValueError(f"Missing required boot-arg {req!r} in cmdline")

    for forbidden in ("mpss_probe=1", "mpss_probe=5", "nxlog-id=t153", "nxlog-id=bbm1"):
        if forbidden in tokens:
            raise ValueError(f"Residual non-M2 token {forbidden!r} found in bb-m2 cmdline")

    return cmdline


def extract_head_snapshot(dest_dir: Path) -> str:
    head_sha = subprocess.check_output(
        ["git", "-C", str(REPO), "rev-parse", "HEAD"],
        text=True,
    ).strip()
    archive_bytes = subprocess.check_output(
        [
            "git", "-C", str(REPO), "archive", "--format=tar", head_sha,
            "patches/xnu-12377",
            "loader",
            "scripts/kernel",
            "scripts/host/sync_build_bb.py",
        ],
    )
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as tf:
        tf.extractall(path=dest_dir)
    return head_sha


def stream_loader_sources(host: str, src_root: Path) -> dict[str, str]:
    loader_dir = src_root / "loader"
    req_files = ("loader.c", "efi.h", "identity.h")
    hashes: dict[str, str] = {}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=6) as tf:
        for fn in req_files:
            p = loader_dir / fn
            if not p.is_file():
                raise FileNotFoundError(f"Missing loader source: {p}")
            data = p.read_bytes().replace(b"\r\n", b"\n")
            if b"\r" in data:
                raise ValueError(f"CR byte remained in {fn}")
            hashes[fn] = hashlib.sha256(data).hexdigest().lower()
            ti = tarfile.TarInfo(name=fn)
            ti.size = len(data)
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))

    rc, out = run_remote_bash(
        host,
        f"set -euo pipefail\nrm -rf {shlex.quote(REMOTE_LOADER_DIR)}\nmkdir -p {shlex.quote(REMOTE_LOADER_DIR)}\n",
        stream=False,
    )
    if rc != 0:
        raise RuntimeError(f"Failed preparing {REMOTE_LOADER_DIR}: {out}")
    p = subprocess.run(
        ssh_wsl_cmd(host, f"tar -xzf - -C {shlex.quote(REMOTE_LOADER_DIR)}"),
        input=buf.getvalue(),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if p.returncode != 0:
        raise RuntimeError(f"Failed streaming loader sources: {p.stdout.decode('utf-8', 'replace')}")
    return hashes


def main() -> int:
    ap = argparse.ArgumentParser(description="Build & pack NX789J Baseband M2 vendor_boot.img (isolated, no flash).")
    ap.add_argument("--host", default=REMOTE_HOST_DEFAULT, help="Remote Linux builder SSH alias (default: xiaoxin)")
    ap.add_argument("--source", choices=("head", "worktree"), default="head",
                    help="Source tree for kernel + loader build (default: head = clean committed HEAD snapshot)")
    ap.add_argument("--jobs", type=int, default=8, help="Parallel make jobs for sync_build_bb.py (default: 8)")
    ap.add_argument("--clean", action="store_true", help="Pass --clean to sync_build_bb.py")
    ap.add_argument("--skip-kernel-build", action="store_true",
                    help="Reuse already-verified mach.development.bcm2837 in --out-dir & remote out/")
    ap.add_argument("--t153-dir", type=Path, default=T153_DIR_DEFAULT, help="Read-only t153 input artifact directory")
    ap.add_argument("--out-dir", type=Path, default=OUT_DIR_DEFAULT, help="Output directory for bb-m2 artifacts")
    ap.add_argument("--stock-vboot", type=Path, default=STOCK_VBOOT_DEFAULT, help="Read-only stock vendor_boot_a.img base")
    ap.add_argument("--mpss-timeout", type=int, default=180, help="mpss_probe_timeout seconds (default: 180)")
    ap.add_argument("--dms-online", type=int, choices=(0, 1), default=1, help="bb_dms_online flag (default: 1)")
    ap.add_argument("--uim-prov", type=int, choices=(0, 1), default=1, help="bb_uim_prov flag (default: 1)")
    ap.add_argument("--dry-run", action="store_true",
                    help="Validate inputs, cmdline bounds, isolation & remote tooling without building or writing artifacts")
    args = ap.parse_args()

    assert_isolation_invariants(args.out_dir, args.t153_dir)

    # Validate local read-only inputs
    t153_apfs = args.t153_dir / "root-trial153.apfs"
    t153_boot = args.t153_dir / "boot.img"
    t153_cmdline_file = args.t153_dir / "cmdline.txt"
    t153_manifest_file = args.t153_dir / "manifest.json"
    sync_script = REPO / "scripts/host/sync_build_bb.py"
    for req in (t153_apfs, t153_boot, t153_cmdline_file, t153_manifest_file, args.stock_vboot, sync_script, UNIXNU_SCRIPTS):
        if not req.exists():
            raise SystemExit(f"ERROR: Missing required read-only input: {req}")

    head_sha = subprocess.check_output(["git", "-C", str(REPO), "rev-parse", "HEAD"], text=True).strip()
    head_short = head_sha[:7]
    dirty_lines = subprocess.check_output(["git", "-C", str(REPO), "status", "--porcelain"], text=True).splitlines()

    now_epoch = int(time.time())
    base_cmdline = t153_cmdline_file.read_text(encoding="utf-8").strip()
    cmdline = build_bb_m2_cmdline(
        base_cmdline,
        now_epoch,
        args.mpss_timeout,
        dms_online=args.dms_online,
        uim_prov=args.uim_prov,
    )
    t153_apfs_sha = sha256_file(t153_apfs)
    t153_boot_sha = sha256_file(t153_boot)

    # Check if bb_dms_online support is already present in selected source tree (informational in dry-run, enforced in live pack)
    modem_c = REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_modem.c"
    has_dms_online_src = modem_c.is_file() and ("bb_dms_online" in modem_c.read_text(encoding="utf-8", errors="replace"))

    print(f"=== [pack_bb_m2] REPO={REPO} HEAD={head_short} source={args.source} ===")
    print(f"  Out dir     : {args.out_dir}")
    print(f"  Read-only   : t153={args.t153_dir} (root-trial153.apfs sha256={t153_apfs_sha[:16]})")
    print(f"  Stock vboot : {args.stock_vboot} ({args.stock_vboot.stat().st_size} B)")
    print(f"  Cmdline len : {len(cmdline)} B (+{LOADER_CMDLINE_PREFIX_SM8750} B SM8750 prefix = "
          f"{len(cmdline) + LOADER_CMDLINE_PREFIX_SM8750}/{BOOT_LINE_LENGTH - 1} B; "
          f"+{LOADER_CMDLINE_PREFIX_MAX} B max = {len(cmdline) + LOADER_CMDLINE_PREFIX_MAX}/{BOOT_LINE_LENGTH - 1} B)")
    print(f"  Cmdline tail: ... {cmdline[-145:]}")
    print(f"  bb_dms_online in modem.c: {'PRESENT' if has_dms_online_src else 'PENDING (waiting for bb-mpss commit)'}")
    if dirty_lines:
        print(f"  Worktree dirty ({len(dirty_lines)} paths); --source={args.source} "
              f"({'isolated clean HEAD snapshot' if args.source == 'head' else 'using live worktree'})")

    # Verify remote read-only tooling & sentinel on xiaoxin (zero writes in dry-run)
    check_sh = f"""set -euo pipefail
echo "REMOTE_HOST=$(hostname) CPUS=$(nproc)"
for req in /usr/bin/clang-18 /usr/bin/llvm-nm-18 /usr/bin/llvm-objdump-18 /usr/bin/llvm-readobj-18 {shlex.quote(RO_MKPAYLOAD)}; do
  test -e "$req" || {{ echo "MISSING_REMOTE_TOOL: $req" >&2; exit 1; }}
done
LLD="$(command -v lld-link-18 || echo /root/hakios-nx789j/clang-bin/lld-link)"
test -x "$LLD" || {{ echo "MISSING_REMOTE_LLD" >&2; exit 1; }}
echo "REMOTE_LLD=$LLD"
if [ -f {shlex.quote(RO_T153_APFS_REMOTE)} ]; then
  echo "REMOTE_T153_APFS_SHA=$(sha256sum {shlex.quote(RO_T153_APFS_REMOTE)} | awk '{{print $1}}')"
else
  echo "REMOTE_T153_APFS_SHA=ABSENT"
fi
"""
    rc, chk_out = run_remote_bash(args.host, check_sh, stream=False)
    if rc != 0:
        print(f"ERROR: Remote tooling preflight failed:\n{chk_out}", file=sys.stderr)
        return 1
    for ln in chk_out.strip().splitlines():
        print(f"  {ln}")

    sentinel_before = query_ro_sentinel(args.host)
    print(f"  RO sentinel before pack: {sentinel_before}")

    # Verify UniXNU vendor_boot module imports cleanly
    sys.path.insert(0, str(UNIXNU_SCRIPTS))
    from unixnu import vendor_boot  # noqa: E402

    if args.dry_run:
        print("=== [pack_bb_m2] DRY-RUN PLAN (no build, no writes, no COM7/ADB) ===")
        print(f"  1. Kernel : sync_build_bb.py --host {args.host} --jobs {args.jobs} --artifact-dir {args.out_dir}")
        print(f"  2. Loader : clang-18 + lld-link-18 -> {REMOTE_LOADER_DIR}/loader-nx789j-bb-m2.efi (with EFS LUN5 gate)")
        print(f"  3. Ramdisk: read-only copy of {t153_apfs} (sha256={t153_apfs_sha})")
        print(f"  4. Payload: {RO_MKPAYLOAD} -> {REMOTE_PACK_DIR}/nx789j-stage2-dsu-payload.bin (limit {PAYLOAD_MAX_BYTES} B)")
        print(f"  5. Image  : vendor_boot.build({args.stock_vboot}) -> {args.out_dir / 'vendor_boot.img'} ({VENDOR_BOOT_BYTES} B) + .sha256")
        print("PACK_BB_M2_DRY_RUN_OK")
        return 0

    if args.dms_online == 1 and not has_dms_online_src:
        print("ERROR: bb_dms_online=1 requested, but hakios_nx789j_modem.c does not yet implement bb_dms_online!", file=sys.stderr)
        return 2

    t0 = time.time()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="bb_m2_src_") as td:
        if args.source == "head":
            src_root = Path(td)
            snap_sha = extract_head_snapshot(src_root)
            print(f"=== [1/5] Extracted clean git HEAD snapshot ({snap_sha[:12]}) ===")
        else:
            src_root = REPO
            snap_sha = head_sha
            print(f"=== [1/5] Using live worktree ({src_root}, HEAD={snap_sha[:12]}) ===")

        if args.dms_online == 1:
            snap_modem = src_root / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_modem.c"
            if "bb_dms_online" not in snap_modem.read_text(encoding="utf-8", errors="replace"):
                print("ERROR: Selected source snapshot lacks bb_dms_online implementation!", file=sys.stderr)
                return 2

        # Step 2: Rebuild kernel via sync_build_bb.py
        if not args.skip_kernel_build:
            print("=== [2/5] Rebuilding kernel via sync_build_bb.py ===")
            kcmd = [
                sys.executable,
                str(src_root / "scripts/host/sync_build_bb.py"),
                "--host", args.host,
                "--jobs", str(max(1, args.jobs)),
                "--artifact-dir", str(args.out_dir),
            ]
            if args.clean:
                kcmd.append("--clean")
            p_k = subprocess.run(kcmd)
            if p_k.returncode != 0:
                print(f"ERROR: sync_build_bb.py failed (rc={p_k.returncode})", file=sys.stderr)
                return p_k.returncode
        else:
            print("=== [2/5] Skipping kernel rebuild (--skip-kernel-build) ===")

        local_kernel = args.out_dir / "mach.development.bcm2837"
        local_kernel_sha_file = args.out_dir / "mach.development.bcm2837.sha256"
        if not local_kernel.is_file() or not local_kernel_sha_file.is_file():
            raise SystemExit(f"ERROR: Missing built kernel or sha256 in {args.out_dir}")
        k_sha = sha256_file(local_kernel)
        exp_k_sha = local_kernel_sha_file.read_text(encoding="utf-8").strip().split()[0].lower()
        assert k_sha == exp_k_sha, f"Kernel SHA mismatch: {k_sha} != {exp_k_sha}"

        # Step 3: Build UEFI loader-nx789j-bb-m2.efi on xiaoxin from loader.c
        print("=== [3/5] Building UEFI loader-nx789j-bb-m2.efi on xiaoxin (with M0 EFS LUN5 gate) ===")
        loader_src_hashes = stream_loader_sources(args.host, src_root)

        remote_apfs_ok = f"REMOTE_T153_APFS_SHA={t153_apfs_sha}" in chk_out
        if not remote_apfs_ok:
            print(f"  Streaming read-only root-trial153.apfs ({t153_apfs.stat().st_size} B) to {REMOTE_PACK_DIR} ...")
            rc_p, out_p = run_remote_bash(
                args.host,
                f"set -euo pipefail\nmkdir -p {shlex.quote(REMOTE_PACK_DIR)}\n",
                stream=False,
            )
            assert rc_p == 0, out_p
            p_apfs = subprocess.run(
                ssh_wsl_cmd(args.host, f"dd of={shlex.quote(REMOTE_PACK_DIR + '/root-trial153.apfs')} status=none"),
                input=t153_apfs.read_bytes(),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
            )
            assert p_apfs.returncode == 0, p_apfs.stdout.decode("utf-8", "replace")

        loader_and_payload_sh = f"""set -euo pipefail
LDIR={shlex.quote(REMOTE_LOADER_DIR)}
PDIR={shlex.quote(REMOTE_PACK_DIR)}
ODIR={shlex.quote(REMOTE_OUT_DIR)}
RO_APFS={shlex.quote(RO_T153_APFS_REMOTE)}
EXP_APFS_SHA={shlex.quote(t153_apfs_sha)}
EXP_KERN_SHA={shlex.quote(k_sha)}
CMDLINE={shlex.quote(cmdline)}

mkdir -p "$PDIR"
cd "$LDIR"

LLD="$(command -v lld-link-18 || echo /root/hakios-nx789j/clang-bin/lld-link)"
test -x "$LLD"

echo "  Compiling loader.c (aarch64-unknown-windows -Wall -Wextra -Werror)..."
clang-18 --target=aarch64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \\
  -fshort-wchar -mgeneral-regs-only -O1 -Wall -Wextra -Werror -Wno-unused-parameter \\
  -DPAYLOAD_BASE=0xA8000000ULL -DPAYLOAD_MAX_SIZE=0x10000000ULL \\
  -c loader.c -o "$LDIR/loader-nx789j-bb-m2.obj"

"$LLD" /subsystem:efi_application /entry:efi_main /nodefaultlib \\
  /base:0xA1000000 /out:"$LDIR/loader-nx789j-bb-m2.efi" \\
  "$LDIR/loader-nx789j-bb-m2.obj"

echo "  Auditing loader-nx789j-bb-m2.obj/.efi symbols, CRC32, FP_ARITH=0 & EFS gate..."
for sym in nx_bio_write_blocks nx_bio_flush_blocks nx_ufshc_write4k poweroff ufs_crc32; do
  llvm-nm-18 "$LDIR/loader-nx789j-bb-m2.obj" | grep -q "[[:space:]]${{sym}}$" || {{
    echo "MISSING_LOADER_SYMBOL: $sym" >&2
    exit 1
  }}
  echo "    LOADER_SYM_OK: $sym"
done
CRC_IEEE="$(llvm-objdump-18 -d "$LDIR/loader-nx789j-bb-m2.obj" | grep -Ec '\\bcrc32[bhwx]\\b' || true)"
CRC_CAST="$(llvm-objdump-18 -d "$LDIR/loader-nx789j-bb-m2.obj" | grep -Ec '\\bcrc32c[bhwx]\\b' || true)"
FP_CNT="$(llvm-objdump-18 -d "$LDIR/loader-nx789j-bb-m2.obj" | grep -Ec $'\\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\\b' || true)"
echo "    LOADER_AUDIT: ieee_crc32=$CRC_IEEE castagnoli_crc32c=$CRC_CAST fp_arith=$FP_CNT"
test "$CRC_IEEE" -gt 0
test "$CRC_CAST" -eq 0
test "$FP_CNT" -eq 0

grep -qa "bb_efs: loader DENY\\[" "$LDIR/loader-nx789j-bb-m2.efi" || {{
  echo "MISSING_LOADER_EFS_GATE_STRING" >&2
  exit 1
}}
echo "    LOADER_EFS_GATE_OK: embedded bb_efs loader DENY gate verified"

HDR="$(llvm-readobj-18 --file-headers "$LDIR/loader-nx789j-bb-m2.efi")"
echo "$HDR" | grep -q "IMAGE_FILE_MACHINE_ARM64"
echo "$HDR" | grep -q "IMAGE_SUBSYSTEM_EFI_APPLICATION"
echo "$HDR" | grep -q "ImageBase: 0xA1000000"

L_SHA="$(sha256sum "$LDIR/loader-nx789j-bb-m2.efi" | awk '{{print $1}}')"
L_SIZE="$(stat -c%s "$LDIR/loader-nx789j-bb-m2.efi")"
echo "  LOADER_BB_M2_OK size=$L_SIZE sha256=$L_SHA"

# Stage read-only copy of t153 root APFS
if [ ! -f "$PDIR/root-trial153.apfs" ] || [ "$(sha256sum "$PDIR/root-trial153.apfs" | awk '{{print $1}}')" != "$EXP_APFS_SHA" ]; then
  cp -f "$RO_APFS" "$PDIR/root-trial153.apfs"
fi
APFS_SHA="$(sha256sum "$PDIR/root-trial153.apfs" | awk '{{print $1}}')"
test "$APFS_SHA" = "$EXP_APFS_SHA"

# Verify remote kernel matches local pulled kernel SHA-256
REM_KERN_SHA="$(sha256sum "$ODIR/mach.development.bcm2837" | awk '{{print $1}}')"
test "$REM_KERN_SHA" = "$EXP_KERN_SHA"

echo "  Packing XNUP payload (strictly inside $PDIR)..."
PAYLOAD="$PDIR/nx789j-stage2-dsu-payload.bin"
rm -f "$PAYLOAD"
python3 {shlex.quote(RO_MKPAYLOAD)} \\
  -o "$PAYLOAD" \\
  "loader.efi=$LDIR/loader-nx789j-bb-m2.efi" \\
  "kernel=$ODIR/mach.development.bcm2837" \\
  "ramdisk=$PDIR/root-trial153.apfs" \\
  --cmdline "$CMDLINE"

PSZ="$(stat -c%s "$PAYLOAD")"
PSHA="$(sha256sum "$PAYLOAD" | awk '{{print $1}}')"
echo "  PAYLOAD_BYTES=$PSZ (limit {PAYLOAD_MAX_BYTES}, headroom=$(( {PAYLOAD_MAX_BYTES} - PSZ )) B) sha256=$PSHA"
test "$PSZ" -le {PAYLOAD_MAX_BYTES}

printf '%s  loader-nx789j-bb-m2.efi\\n' "$L_SHA" > "$PDIR/loader-nx789j-bb-m2.efi.sha256"
printf '%s  nx789j-stage2-dsu-payload.bin\\n' "$PSHA" > "$PDIR/nx789j-stage2-dsu-payload.bin.sha256"
echo "XIAOXIN_BB_M2_LOADER_PAYLOAD_OK"
"""
        rc_lp, out_lp = run_remote_bash(args.host, loader_and_payload_sh, stream=True)
        if rc_lp != 0 or "XIAOXIN_BB_M2_LOADER_PAYLOAD_OK" not in out_lp:
            print(f"ERROR: Remote loader/payload pack failed (rc={rc_lp})", file=sys.stderr)
            return rc_lp if rc_lp != 0 else 1

        # Step 4: Pull loader.efi + payload.bin & verify remote == local SHA-256
        print(f"=== [4/5] Pulling loader.efi & XNUP payload to {args.out_dir} ===")
        local_loader = args.out_dir / "loader-nx789j-bb-m2.efi"
        local_loader_sha = args.out_dir / "loader-nx789j-bb-m2.efi.sha256"
        local_payload = args.out_dir / "nx789j-stage2-dsu-payload.bin"
        local_payload_sha = args.out_dir / "nx789j-stage2-dsu-payload.bin.sha256"

        pull_remote_file(args.host, f"{REMOTE_PACK_DIR}/loader-nx789j-bb-m2.efi.sha256", local_loader_sha)
        pull_remote_file(args.host, f"{REMOTE_LOADER_DIR}/loader-nx789j-bb-m2.efi", local_loader)
        exp_l_sha = local_loader_sha.read_text(encoding="utf-8").strip().split()[0].lower()
        l_sha = sha256_file(local_loader)
        assert l_sha == exp_l_sha, f"Loader SHA mismatch: local={l_sha} remote={exp_l_sha}"

        pull_remote_file(args.host, f"{REMOTE_PACK_DIR}/nx789j-stage2-dsu-payload.bin.sha256", local_payload_sha)
        pull_remote_file(args.host, f"{REMOTE_PACK_DIR}/nx789j-stage2-dsu-payload.bin", local_payload)
        exp_p_sha = local_payload_sha.read_text(encoding="utf-8").strip().split()[0].lower()
        p_sha = sha256_file(local_payload)
        assert p_sha == exp_p_sha, f"Payload SHA mismatch: local={p_sha} remote={exp_p_sha}"

        local_boot = args.out_dir / "boot.img"
        if not local_boot.is_file() or sha256_file(local_boot) != t153_boot_sha:
            shutil.copy2(t153_boot, local_boot)
        assert sha256_file(local_boot) == t153_boot_sha

        # Step 5: Pack vendor_boot.img locally & verify every embedded XNUP entry byte-for-byte
        print(f"=== [5/5] Packing & verifying vendor_boot.img -> {args.out_dir / 'vendor_boot.img'} ===")
        vboot_out = args.out_dir / "vendor_boot.img"
        vendor_boot.build(args.stock_vboot, local_payload, output=vboot_out, verify_against=True)
        assert vboot_out.stat().st_size == VENDOR_BOOT_BYTES, (
            f"Unexpected vendor_boot.img size: {vboot_out.stat().st_size} != {VENDOR_BOOT_BYTES}"
        )

        vparts = vendor_boot.parse(vboot_out.read_bytes())
        payload_bytes = local_payload.read_bytes()
        assert vparts["ramdisk"] == payload_bytes, "vendor_boot ramdisk != payload bytes"
        entries = parse_xnup(vparts["ramdisk"])
        assert entries["loader.efi"][1] == l_sha, "XNUP loader.efi SHA mismatch"
        assert entries["kernel"][1] == k_sha, "XNUP kernel SHA mismatch"
        assert entries["ramdisk"][1] == t153_apfs_sha, "XNUP ramdisk SHA mismatch"
        assert entries["cmdline"][2] == cmdline.encode("utf-8") + b"\x00", "XNUP cmdline byte mismatch"

        vboot_sha = sha256_file(vboot_out)
        (args.out_dir / "vendor_boot.img.sha256").write_text(
            f"{vboot_sha}  vendor_boot.img\n", encoding="utf-8", newline="\n"
        )
        (args.out_dir / "cmdline.txt").write_text(cmdline + "\n", encoding="utf-8", newline="\n")
        (args.out_dir / "payload.json").write_text(
            json.dumps({"kernel_args": cmdline}, indent=2) + "\n", encoding="utf-8", newline="\n"
        )

        meta = json.loads(t153_manifest_file.read_text(encoding="utf-8"))
        meta.update({
            "trial": "bb-m2-cellular-registration",
            "purpose": (
                "Baseband M2 silicon trial: M0 dual-layer UFS EFS LUN5/SlotB hardware write gate + "
                "M1 MPSS APPS services + gated DMS ONLINE (bb_dms_online=1) + one-shot UIM 0x0038 "
                "USIM activation (bb_uim_prov=1, PIN-safe) + NAS registration/RAT/PLMN/signal telemetry "
                "with ordered auto-shutdown (mpss_keep=0 mpss_probe_timeout=180) on root-trial153.apfs."
            ),
            "git_commit": snap_sha,
            "source_mode": args.source,
            "kernel_sha": k_sha,
            "kernel_bytes": local_kernel.stat().st_size,
            "loader_sha": l_sha,
            "loader_bytes": local_loader.stat().st_size,
            "loader_src_shas": loader_src_hashes,
            "ramdisk_source": str(t153_apfs),
            "ramdisk_sha": t153_apfs_sha,
            "boot_img_sha": t153_boot_sha,
            "payload_sha": p_sha,
            "payload_bytes": len(payload_bytes),
            "payload_headroom_bytes": PAYLOAD_MAX_BYTES - len(payload_bytes),
            "cmdline_len": len(cmdline),
            "cmdline_effective_sm8750_len": len(cmdline) + LOADER_CMDLINE_PREFIX_SM8750,
            "cmdline_effective_max_len": len(cmdline) + LOADER_CMDLINE_PREFIX_MAX,
            "trimmed_redundant_tokens": list(TRIM_REDUNDANT_DEFAULTS),
            "cmdline": cmdline,
            "vboot_sha": vboot_sha,
            "vboot_bytes": vboot_out.stat().st_size,
        })
        (args.out_dir / "manifest.json").write_text(
            json.dumps(meta, indent=2) + "\n", encoding="utf-8", newline="\n"
        )

    sentinel_after = query_ro_sentinel(args.host)
    print(f"  RO sentinel after pack : {sentinel_after}")
    if sentinel_before != sentinel_after:
        print("FATAL: Read-only sentinel on /root/hakios-nx789j changed during pack!", file=sys.stderr)
        return 99

    elapsed = time.time() - t0
    print(f"=== [pack_bb_m2] PACK_BB_M2_OK in {elapsed:.1f}s ===")
    print(f"  vendor_boot.img : {vboot_out} ({vboot_out.stat().st_size} B)")
    print(f"  vboot_sha256    : {vboot_sha}")
    print(f"  kernel_sha256   : {k_sha} ({local_kernel.stat().st_size} B)")
    print(f"  loader_sha256   : {l_sha} ({local_loader.stat().st_size} B)")
    print(f"  ramdisk_sha256  : {t153_apfs_sha} (reused RO root-trial153.apfs)")
    print(f"  payload_bytes   : {len(payload_bytes)} B (headroom={PAYLOAD_MAX_BYTES - len(payload_bytes)} B)")
    print(f"  cmdline_len     : {len(cmdline)} B (effective SM8750={len(cmdline) + LOADER_CMDLINE_PREFIX_SM8750}/1023 B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
