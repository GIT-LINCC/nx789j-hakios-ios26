#!/usr/bin/env python3
"""Offline NX789J CDC log symbolicator: resolves hakios: crash & userabort: backtraces against iOS 26 DSC."""
import bisect
import json
import re
import struct
import sys
from pathlib import Path

DEFAULT_DSC = Path("/root/hakios-nx789j/repo/ios26pro/23G90__iPhone18,1/dyld_shared_cache_arm64e")

CRASH_RE = re.compile(
    r"hakios: crash (\S+)\[(\d+)\] signal (\d+) pc ([0-9a-fA-F]+) lr ([0-9a-fA-F]+) "
    r"sp ([0-9a-fA-F]+) far ([0-9a-fA-F]+) esr ([0-9a-fA-F]+) slide ([0-9a-fA-F]+)"
)
ABORT_RE = re.compile(
    r"userabort: (\S+)\[(\d+)\] aborts, shared cache slide 0x([0-9a-fA-F]+); called from: ([0-9a-fA-Fx ]+)"
)


def strip_pac(addr: int) -> int:
    # ARM64e user addresses on iOS 26 fit cleanly in bits [0..35]
    return addr & 0xFFFFFFFFF


def load_dsc_images(dsc_path: Path):
    """Parse dyld_shared_cache imagesText table (offset @0x1c0/0x1c4) into sorted (start, end, path) tuples."""
    if not dsc_path.is_file():
        return []
    with dsc_path.open("rb") as f:
        hdr = f.read(512)
        ioff, icnt = struct.unpack_from("<II", hdr, 0x1C0)
        f.seek(ioff)
        entries = [struct.unpack("<QQQII", f.read(32)) for _ in range(icnt)]
        imgs = []
        for addr, mod_time, inode, path_off, pad in entries:
            f.seek(path_off)
            path = f.read(256).split(b"\x00", 1)[0].decode("utf-8", "replace")
            imgs.append((addr, path))
    imgs.sort(key=lambda x: x[0])
    keys = [x[0] for x in imgs]
    return imgs, keys


def resolve_addr(unslid: int, imgs, keys) -> str:
    if not imgs:
        return f"0x{unslid:x}"
    idx = bisect.bisect_right(keys, unslid) - 1
    if idx < 0:
        return f"0x{unslid:x} (app/jit)"
    base, path = imgs[idx]
    off = unslid - base
    if off > 0x4000000:
        return f"0x{unslid:x} (outside {Path(path).name})"
    return f"{Path(path).name}+0x{off:x} (0x{unslid:x})"


def symbolicate_log(log_path: Path, dsc_path: Path = DEFAULT_DSC) -> dict:
    loaded = load_dsc_images(dsc_path)
    imgs, keys = loaded if loaded else ([], [])
    text = log_path.read_text(encoding="utf-8", errors="replace")

    crashes = []
    aborts = []
    for line in text.splitlines():
        mc = CRASH_RE.search(line)
        if mc:
            proc, pid, sig, pc_s, lr_s, sp_s, far_s, esr_s, slide_s = mc.groups()
            slide = int(slide_s, 16)
            pc = strip_pac(int(pc_s, 16))
            lr = strip_pac(int(lr_s, 16))
            crashes.append({
                "proc": proc,
                "pid": int(pid),
                "signal": int(sig),
                "far": hex(int(far_s, 16)),
                "esr": hex(int(esr_s, 16)),
                "slide": hex(slide),
                "pc_unslid": hex(pc - slide) if pc >= slide else hex(pc),
                "pc_resolved": resolve_addr(pc - slide if pc >= slide else pc, imgs, keys),
                "lr_resolved": resolve_addr(lr - slide if lr >= slide else lr, imgs, keys),
            })
            continue
        ma = ABORT_RE.search(line)
        if ma:
            proc, pid, slide_s, addrs_s = ma.groups()
            slide = int(slide_s, 16)
            frames = []
            for tok in addrs_s.strip().split()[:12]:
                raw = strip_pac(int(tok, 16))
                unslid = raw - slide if raw >= slide else raw
                frames.append(resolve_addr(unslid, imgs, keys))
            aborts.append({
                "proc": proc,
                "pid": int(pid),
                "slide": hex(slide),
                "frames": frames,
            })

    summary = {}
    for c in crashes:
        summary[c["proc"]] = summary.get(c["proc"], 0) + 1
    return {
        "log": str(log_path),
        "crash_counts": dict(sorted(summary.items(), key=lambda kv: -kv[1])),
        "crashes": crashes,
        "aborts": aborts,
    }


def main():
    if len(sys.argv) < 2:
        print("usage: symbolicate_cdc_log.py <usb-cdc-live.log> [more logs...]", file=sys.stderr)
        sys.exit(2)
    reports = [symbolicate_log(Path(arg)) for arg in sys.argv[1:]]
    for rep in reports:
        print(f"=== {rep['log']} ===")
        print("  crash_counts:", rep["crash_counts"])
        seen_pc = set()
        for c in rep["crashes"]:
            k = (c["proc"], c["signal"], c["pc_resolved"])
            if k in seen_pc:
                continue
            seen_pc.add(k)
            print(f"  [CRASH] {c['proc']} sig={c['signal']} pc={c['pc_resolved']} lr={c['lr_resolved']} far={c['far']}")
        seen_ab = set()
        for a in rep["aborts"]:
            top = " -> ".join(a["frames"][:5])
            k = (a["proc"], top)
            if k in seen_ab:
                continue
            seen_ab.add(k)
            print(f"  [ABORT] {a['proc']}: {top}")
    out_json = Path("/tmp/symbolicated_cdc_report.json")
    out_json.write_text(json.dumps(reports, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
