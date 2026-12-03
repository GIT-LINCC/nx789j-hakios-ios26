#!/usr/bin/env python3
"""Host sync + isolated remote XNU-12377 kernel build runner for NX789J Baseband track (M0-c).

Workflow:
  1. Streams ONLY the H:\\nx789j-hakios-bb worktree subset (patches/xnu-12377/, loader/,
     scripts/kernel/) to xiaoxin:/root/hakios-nx789j-bb/build/sync via SSH tar pipe
     (CRLF -> LF normalized, zero writes to /root/hakios-nx789j).
  2. Runs scripts/kernel/build_kernel_bb.sh inside xiaoxin Ubuntu-24.04 WSL2
     (pure LF stdin over bash -s; never runs local WSL).
  3. Verifies read-only isolation sentinel on /root/hakios-nx789j remained 100% untouched.
  4. Pulls ONLY mach.development.bcm2837 and mach.development.bcm2837.sha256 to
     L:\\hakios-artifacts\\nx789j\\baseband\\bb-m0\\ and verifies local vs remote SHA-256.

Hard safety boundaries:
  - NEVER touches H:\\nx789j-hakios-ios26 or /root/hakios-nx789j (read-only reuse only).
  - NEVER invokes local WSL, COM6/COM7, hot.py, adb, fastboot, vendor_boot packing, or flashing.
  - NEVER executes git commit or git push.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import os
import shlex
import subprocess
import sys
import tarfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
REMOTE_HOST_DEFAULT = "xiaoxin"
REMOTE_BB_ROOT = "/root/hakios-nx789j-bb/build"
REMOTE_SYNC_DIR = f"{REMOTE_BB_ROOT}/sync"
REMOTE_OUT_DIR = f"{REMOTE_BB_ROOT}/out"
RO_SENTINEL_KERNEL = "/root/hakios-nx789j/xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"
DEFAULT_ARTIFACT_DIR = Path(r"L:\hakios-artifacts\nx789j\baseband\bb-m0")

SYNC_SUBDIRS = (
    "patches/xnu-12377",
    "loader",
    "scripts/kernel",
)
SYNC_EXTRA_FILES = (
    "userland/audio_plugin.c",
)

TEXT_SUFFIXES = {
    ".c", ".cc", ".cpp", ".h", ".hpp", ".inc", ".s", ".S",
    ".sh", ".py", ".patch", ".txt", ".md", ".json", ".toml", ".def",
}
TEXT_NAMES = {"files", "Makefile", "MASTER", "MASTER.arm64.bcm2837"}
EXEC_SUFFIXES = {".sh", ".py"}


def assert_isolation_invariants() -> None:
    repo_str = str(REPO).lower()
    if "nx789j-hakios-ios26" in repo_str:
        raise SystemExit(f"FATAL: Refusing to operate from camera/main repo: {REPO}")
    if not (REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c").is_file():
        raise SystemExit(f"FATAL: Expected baseband EFS gate source missing under {REPO}")
    for rpath in (REMOTE_BB_ROOT, REMOTE_SYNC_DIR, REMOTE_OUT_DIR):
        if rpath == "/root/hakios-nx789j" or rpath.startswith("/root/hakios-nx789j/"):
            raise SystemExit(f"FATAL: Refusing remote path overlapping /root/hakios-nx789j: {rpath}")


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


def run_remote_bash(host: str, script: str, stream: bool = False, log_fh=None) -> tuple[int, str]:
    payload = script.replace("\r\n", "\n").encode("utf-8")
    cmd = ssh_wsl_cmd(host, "bash -s")
    if not stream:
        proc = subprocess.run(cmd, input=payload, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out = proc.stdout.decode("utf-8", errors="replace")
        if log_fh is not None:
            log_fh.write(out)
            log_fh.flush()
        return proc.returncode, out

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(payload)
    proc.stdin.close()

    chunks: list[str] = []
    for raw_line in iter(proc.stdout.readline, b""):
        line = raw_line.decode("utf-8", errors="replace")
        sys.stdout.write(line)
        sys.stdout.flush()
        chunks.append(line)
        if log_fh is not None:
            log_fh.write(line)
            log_fh.flush()
    rc = proc.wait()
    return rc, "".join(chunks)


def is_text_file(path: Path, data: bytes) -> bool:
    if b"\x00" in data[:4096]:
        return False
    return path.suffix in TEXT_SUFFIXES or path.name in TEXT_NAMES


def collect_changed_sources() -> list[str]:
    changed: set[str] = {
        "bsd/dev/hakios_bb_efs.c",
        "bsd/dev/hakios_nx789j_tftp.c",
        "bsd/dev/hakios_nx789j_modem.c",
        "bsd/dev/hakios_bb_qmux.c",
        "bsd/dev/hakios_ipa_v55.c",
        "bsd/dev/redwood_ufs.c",
        "bsd/dev/redwood_ufshc.c",
        "bsd/dev/redwood_speaker.c",
        "bsd/dev/hakios_dada_audio.c",
        "bsd/dev/hakios_dada_wifi.c",
        "bsd/dev/redwood_adsp.c",
        "iokit/Kernel/HakiosBaseband.cpp",
        "osfmk/minicrypto/mc_provider.c",
    }
    try:
        res = subprocess.run(
            ["git", "-C", str(REPO), "status", "--porcelain"],
            capture_output=True, text=True, check=False,
        )
        if res.returncode == 0:
            for ln in res.stdout.splitlines():
                if len(ln) < 4:
                    continue
                rel = ln[3:].strip().replace("\\", "/")
                if " -> " in rel:
                    rel = rel.split(" -> ", 1)[1]
                prefix = "patches/xnu-12377/added/"
                if rel.startswith(prefix) and (rel.endswith(".c") or rel.endswith(".cpp")):
                    changed.add(rel[len(prefix):])
    except OSError:
        pass
    return sorted(changed)


def build_sync_tarball() -> tuple[bytes, int, list[str]]:
    buf = io.BytesIO()
    count = 0
    changed_sources = collect_changed_sources()

    with tarfile.open(fileobj=buf, mode="w:gz", compresslevel=6) as tf:
        for sub in SYNC_SUBDIRS:
            root = REPO / sub
            if not root.is_dir():
                raise FileNotFoundError(f"Required worktree directory missing: {root}")
            for p in sorted(root.rglob("*")):
                if not p.is_file():
                    continue
                if "__pycache__" in p.parts or p.suffix in {".pyc", ".pyo", ".bak", ".orig"}:
                    continue
                rel = p.relative_to(REPO).as_posix()
                data = p.read_bytes()
                if is_text_file(p, data):
                    data = data.replace(b"\r\n", b"\n")
                ti = tarfile.TarInfo(name=rel)
                ti.size = len(data)
                ti.mode = 0o755 if p.suffix in EXEC_SUFFIXES else 0o644
                ti.mtime = int(p.stat().st_mtime)
                tf.addfile(ti, io.BytesIO(data))
                count += 1

        for extra_rel in SYNC_EXTRA_FILES:
            ep = REPO / extra_rel
            if not ep.is_file():
                continue
            data = ep.read_bytes()
            if is_text_file(ep, data):
                data = data.replace(b"\r\n", b"\n")
            ti = tarfile.TarInfo(name=extra_rel)
            ti.size = len(data)
            ti.mode = 0o755 if ep.suffix in EXEC_SUFFIXES else 0o644
            ti.mtime = int(ep.stat().st_mtime)
            tf.addfile(ti, io.BytesIO(data))
            count += 1

        manifest_bytes = ("\n".join(changed_sources) + "\n").encode("utf-8")
        mi = tarfile.TarInfo(name=".bb_changed_sources.txt")
        mi.size = len(manifest_bytes)
        mi.mode = 0o644
        mi.mtime = int(time.time())
        tf.addfile(mi, io.BytesIO(manifest_bytes))

    return buf.getvalue(), count, changed_sources


def query_ro_sentinel(host: str) -> str:
    script = f"""set -euo pipefail
if [ -f {shlex.quote(RO_SENTINEL_KERNEL)} ]; then
  stat -c '%Y %s' {shlex.quote(RO_SENTINEL_KERNEL)}
else
  echo "ABSENT"
fi
"""
    rc, out = run_remote_bash(host, script)
    if rc != 0:
        raise RuntimeError(f"Failed to query read-only sentinel on {host}: {out}")
    return out.strip()


def pull_remote_file(host: str, remote_path: str, local_path: Path) -> bytes:
    cmd = ssh_wsl_cmd(host, f"cat {shlex.quote(remote_path)}")
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace")
        raise RuntimeError(f"Failed pulling {remote_path} from {host} (rc={proc.returncode}): {err}")
    local_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = local_path.with_suffix(local_path.suffix + ".tmp")
    tmp.write_bytes(proc.stdout)
    os.replace(tmp, local_path)
    return proc.stdout


def main() -> int:
    ap = argparse.ArgumentParser(description="Sync H:\\nx789j-hakios-bb to xiaoxin and run isolated XNU baseband build.")
    ap.add_argument("--host", default=REMOTE_HOST_DEFAULT, help="SSH host alias for remote Linux builder (default: xiaoxin)")
    ap.add_argument("--clean", action="store_true", help="Clean /root/hakios-nx789j-bb/build/xnu-12377 before building")
    ap.add_argument("--skip-tests", action="store_true", help="Skip host verification test suites")
    ap.add_argument("--jobs", type=int, default=8, help="Parallel make jobs on xiaoxin (default: 8)")
    ap.add_argument("--artifact-dir", type=Path, default=DEFAULT_ARTIFACT_DIR, help="Local destination for mach.development.bcm2837 + sha256")
    args = ap.parse_args()

    assert_isolation_invariants()
    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    log_path = args.artifact_dir / "build_bb.log"

    t_start = time.time()
    print(f"=== [sync_build_bb] REPO={REPO} -> {args.host}:{REMOTE_BB_ROOT} ===")
    print(f"=== [sync_build_bb] ARTIFACT_DIR={args.artifact_dir} (kernel+sha256 only, no vendor_boot/flash) ===")

    # 1. Preflight & read-only sentinel check on /root/hakios-nx789j
    preflight_sh = f"""set -euo pipefail
echo "REMOTE_HOST=$(hostname) CPUS=$(nproc) FREE_MEM_MB=$(awk '/MemAvailable/{{printf "%d", $2/1024}}' /proc/meminfo)"
mkdir -p {shlex.quote(REMOTE_BB_ROOT)} {shlex.quote(REMOTE_OUT_DIR)}
rm -rf {shlex.quote(REMOTE_SYNC_DIR)}
mkdir -p {shlex.quote(REMOTE_SYNC_DIR)}
"""
    rc, out = run_remote_bash(args.host, preflight_sh)
    if rc != 0:
        print(f"ERROR: Preflight failed on {args.host}:\n{out}", file=sys.stderr)
        return 1
    print(f"  {out.strip()}")

    sentinel_before = query_ro_sentinel(args.host)
    print(f"  RO sentinel before build ({RO_SENTINEL_KERNEL}): {sentinel_before}")

    # 2. Pack & stream worktree subset into /root/hakios-nx789j-bb/build/sync
    tar_bytes, nfiles, changed_sources = build_sync_tarball()
    print(f"  Streaming {nfiles} files ({len(tar_bytes) / 1024.0:.1f} KiB tar.gz) to {args.host}:{REMOTE_SYNC_DIR} ...")
    print(f"  FP_ARITH=0 manifest ({len(changed_sources)} TUs): {', '.join(changed_sources)}")

    tar_cmd = ssh_wsl_cmd(args.host, f"tar -xzf - -C {shlex.quote(REMOTE_SYNC_DIR)}")
    p_tar = subprocess.run(tar_cmd, input=tar_bytes, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if p_tar.returncode != 0:
        print(f"ERROR: Remote tar extract failed (rc={p_tar.returncode}):\n{p_tar.stdout.decode('utf-8', errors='replace')}", file=sys.stderr)
        return 1

    # 3. Execute build_kernel_bb.sh on xiaoxin
    build_flags = [
        "--sync-dir", REMOTE_SYNC_DIR,
        "--out-dir", REMOTE_OUT_DIR,
        "--bb-root", REMOTE_BB_ROOT,
        "--jobs", str(max(1, args.jobs)),
    ]
    if args.clean:
        build_flags.append("--clean")
    if args.skip_tests:
        build_flags.append("--skip-tests")

    flag_str = " ".join(shlex.quote(x) for x in build_flags)
    build_sh = f"""set -euo pipefail
chmod +x {shlex.quote(REMOTE_SYNC_DIR)}/scripts/kernel/build_kernel_bb.sh
exec bash {shlex.quote(REMOTE_SYNC_DIR)}/scripts/kernel/build_kernel_bb.sh {flag_str}
"""
    print(f"=== [sync_build_bb] Running build_kernel_bb.sh on {args.host} (log: {log_path}) ===")
    with log_path.open("w", encoding="utf-8", newline="\n") as log_fh:
        rc, build_out = run_remote_bash(args.host, build_sh, stream=True, log_fh=log_fh)

    sentinel_after = query_ro_sentinel(args.host)
    print(f"  RO sentinel after build ({RO_SENTINEL_KERNEL}): {sentinel_after}")
    if sentinel_before != sentinel_after:
        print("FATAL: Read-only sentinel on /root/hakios-nx789j changed during build!", file=sys.stderr)
        return 99

    if rc != 0 or "BB_ALL_GATES_PASS" not in build_out:
        print(f"ERROR: Remote build/verification failed (rc={rc}). See {log_path}", file=sys.stderr)
        return rc if rc != 0 else 1

    # 4. Pull ONLY mach.development.bcm2837 and mach.development.bcm2837.sha256
    local_kernel = args.artifact_dir / "mach.development.bcm2837"
    local_sha_file = args.artifact_dir / "mach.development.bcm2837.sha256"

    print(f"=== [sync_build_bb] Pulling kernel & sha256 to {args.artifact_dir} ===")
    sha_bytes = pull_remote_file(args.host, f"{REMOTE_OUT_DIR}/mach.development.bcm2837.sha256", local_sha_file)
    remote_sha_line = sha_bytes.decode("utf-8", errors="strict").strip()
    remote_sha = remote_sha_line.split()[0].lower()
    if len(remote_sha) != 64:
        raise RuntimeError(f"Invalid remote sha256 content: {remote_sha_line!r}")

    kernel_bytes = pull_remote_file(args.host, f"{REMOTE_OUT_DIR}/mach.development.bcm2837", local_kernel)
    local_sha = hashlib.sha256(kernel_bytes).hexdigest().lower()

    if local_sha != remote_sha:
        print(f"FATAL: SHA-256 mismatch! local={local_sha} remote={remote_sha}", file=sys.stderr)
        return 2

    elapsed = time.time() - t_start
    print(f"=== [sync_build_bb] SUCCESS in {elapsed:.1f}s ===")
    print(f"  Kernel : {local_kernel} ({len(kernel_bytes)} B)")
    print(f"  SHA-256: {local_sha} (verified local == remote == {local_sha_file.name})")
    print(f"  Isolation: /root/hakios-nx789j untouched ({sentinel_after})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
