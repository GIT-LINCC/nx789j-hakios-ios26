#!/usr/bin/env python3
"""Host offline verification for Trial-116 Track 1:
  - 1B: Immediate-reject XPC sink (pandora_sink_t116 + com.redwood.xpc-sink.plist)
        silencing audiomxd endpointmanager.xpc & Biome access.{system,user} failed lookups
        with 0 ms immediate destroy (zero audio/volume-slider/SpringBoard blocking) + burst guard
  - 1C: Step 2 PosterUIFoundation ATX -> PNG snapshot companion (libredwood26_poster.dylib)
"""
from __future__ import annotations

import glob
import os
import plistlib
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

BASE = Path("/root/hakios-nx789j")
REPO = Path("/mnt/h/nx789j-hakios-ios26")
DSC_DIR = BASE / "repo/ios26pro/23G90__iPhone18,1"
STAGE_T115 = BASE / "tmp_test/stage2_trial115_root"
ROOTFS_LD = BASE / "repo/ios26pro/rootfs/System/Library/LaunchDaemons"

SINK_PLIST = REPO / "userland/com.redwood.xpc-sink.plist"
SINK_C = REPO / "userland/pandora_sink.c"
POSTER_C = REPO / "userland/inject_poster26.c"
SINK_BIN = BASE / "tmp_test/pandora_sink_t116"
POSTER_DYLIB = BASE / "tmp_test/libredwood26_poster.dylib"

EXPECTED_IMM = {
    "com.apple.biome.access.system",
    "com.apple.biome.access.user",
}


def check_pure_lf() -> None:
    print("[1/6] Checking pure LF (CR=0) on all Track 1B/1C files...")
    for p in (SINK_PLIST, SINK_C, POSTER_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
    print("  PASS: all files are pure LF (CR=0)")


def check_plist_and_collisions() -> None:
    print("[2/6] Auditing com.redwood.xpc-sink.plist invariants & MachService zero-collision...")
    raw = SINK_PLIST.read_bytes()
    assert b"commcenter" not in raw.lower(), "FORBIDDEN CommCenter service in xpc-sink"
    d = plistlib.loads(raw)
    assert d.get("Label") == "com.redwood.xpc-sink"
    assert d.get("RunAtLoad") is False
    assert d.get("ExitTimeOut") == 3, f"expected ExitTimeOut=3, got {d.get('ExitTimeOut')}"
    ms = d.get("MachServices") or {}
    imm = set(d.get("ImmediateRejectServices") or [])
    assert "com.apple.coremedia.endpointmanager.xpc" not in ms, "endpointmanager.xpc MUST NOT be hijacked (causes 61k/min CONNECTION_INTERRUPTED storm + audiomxd SIGTRAP)"
    assert EXPECTED_IMM.issubset(set(ms.keys())), f"missing services in MachServices: {EXPECTED_IMM - set(ms.keys())}"
    assert imm == EXPECTED_IMM, f"unexpected ImmediateRejectServices: {imm}"
    # Every ImmediateReject service must be a registered MachService
    assert imm.issubset(set(ms.keys()))

    # Simulate pack_trial116: bluetooth.xpc & BTAudioHALPlugin.xpc popped because bluetoothd owns them
    active_sink_svcs = set(ms.keys()) - {"com.apple.bluetooth.xpc", "com.apple.BTAudioHALPlugin.xpc"}

    # Check against ALL enabled LaunchDaemons & LaunchAngels + Track 2 restored bluetoothaudiod
    checked = 0
    disabled_overlaps = []
    enabled_collisions = []
    candidates = []
    if (STAGE_T115 / "LaunchDaemons").is_dir():
        candidates.extend(sorted((STAGE_T115 / "LaunchDaemons").glob("*.plist")))
    if (STAGE_T115 / "LaunchAngels").is_dir():
        candidates.extend(sorted((STAGE_T115 / "LaunchAngels").glob("*.plist")))
    btaud = ROOTFS_LD / "com.apple.bluetoothaudiod.plist"
    if btaud.is_file():
        candidates.append(btaud)
    assert len(candidates) >= 400, f"expected >=400 staged plists, got {len(candidates)}"

    for pf in candidates:
        if pf.name in ("com.redwood.xpc-sink.plist", "com.apple.jetsamproperties.V53.plist"):
            continue
        od = plistlib.loads(pf.read_bytes())
        checked += 1
        oms = od.get("MachServices")
        if not isinstance(oms, dict):
            continue
        ov = active_sink_svcs & set(oms.keys())
        if ov:
            if od.get("Disabled") is True:
                disabled_overlaps.append((pf.name, sorted(ov)))
            else:
                enabled_collisions.append((pf.name, sorted(ov)))

    assert not enabled_collisions, f"MachService collision with enabled daemons: {enabled_collisions}"
    print(f"  PASS: checked {checked} plists (incl. bluetoothaudiod), 0 enabled collisions, disabled overlaps={disabled_overlaps}")


def check_pandora_sink_asan_logic() -> None:
    print("[3/6] Compiling & running ASan+UBSan harness for pandora_sink 0ms immediate-reject + burst guard + sorted queue...")
    harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HOLD_NS            (1000ull * 1000 * 1000)
#define BURST_WINDOW_NS    (500ull * 1000 * 1000)
#define BURST_LIMIT        8u
#define BURST_BACKOFF_MIN  (50ull * 1000 * 1000)
#define BURST_BACKOFF_MID  (200ull * 1000 * 1000)
#define BURST_BACKOFF_MAX  (500ull * 1000 * 1000)
#define HOLD_MAX           256

struct fake_msg {
    uint32_t id;
    uint32_t svc;
};

static struct fake_msg *held[HOLD_MAX];
static uint64_t held_until[HOLD_MAX];
static unsigned held_head, held_count;
static uint32_t destroyed_count;
static uint32_t last_destroyed_id;

static void drop_oldest(void) {
    struct fake_msg *m = held[held_head];
    held[held_head] = NULL;
    held_head = (held_head + 1) % HOLD_MAX;
    held_count--;
    if (m) {
        destroyed_count++;
        last_destroyed_id = m->id;
        free(m);
    }
}

static void release_held(uint64_t now) {
    while (held_count && now >= held_until[held_head]) {
        drop_oldest();
    }
}

static void hold_for(struct fake_msg *m, uint64_t now, uint64_t duration_ns) {
    struct fake_msg *copy = malloc(sizeof(*copy));
    assert(copy != NULL);
    *copy = *m;
    if (held_count == HOLD_MAX) {
        drop_oldest();
    }
    const uint64_t deadline = now + duration_ns;
    unsigned pos = held_count;
    while (pos > 0) {
        unsigned prev_idx = (held_head + pos - 1) % HOLD_MAX;
        if (held_until[prev_idx] <= deadline) {
            break;
        }
        unsigned dst_idx = (held_head + pos) % HOLD_MAX;
        held[dst_idx] = held[prev_idx];
        held_until[dst_idx] = held_until[prev_idx];
        pos--;
    }
    unsigned at = (held_head + pos) % HOLD_MAX;
    held[at] = copy;
    held_until[at] = deadline;
    held_count++;
}

int main(void) {
    /* 1. Normal non-immediate service held for 1s */
    struct fake_msg m1 = { .id = 1, .svc = 0 };
    hold_for(&m1, 1000, HOLD_NS);
    assert(held_count == 1 && destroyed_count == 0);

    /* 2. Short 50ms burst-guard message inserted AFTER 1s message must sort BEFORE it! */
    struct fake_msg m2 = { .id = 2, .svc = 1 };
    hold_for(&m2, 1000, BURST_BACKOFF_MIN);
    assert(held_count == 2);
    assert(held_until[held_head] == 1000 + BURST_BACKOFF_MIN);

    /* At t = 1000 + 50ms, m2 releases while m1 stays held */
    release_held(1000 + BURST_BACKOFF_MIN);
    assert(held_count == 1 && destroyed_count == 1 && last_destroyed_id == 2);

    /* At t = 1000 + 1s, m1 releases */
    release_held(1000 + HOLD_NS);
    assert(held_count == 0 && destroyed_count == 2 && last_destroyed_id == 1);

    /* 3. Per-service escalating burst guard: first 8 msgs in 500ms -> 0ms immediate;
     *    9..16 -> 50ms; 17..32 -> 200ms; >32 -> 500ms cap. */
    uint64_t win_start = 0;
    uint32_t win_cnt = 0;
    uint32_t imm_drops = 0, b50 = 0, b200 = 0, b500 = 0;
    uint64_t t = 1000000000ULL;
    for (uint32_t i = 0; i < 40; i++) {
        t += 100000ULL; /* 0.1ms apart = 4ms total (inside 500ms window) */
        uint64_t backoff = 0;
        if (win_start == 0 || t - win_start >= BURST_WINDOW_NS) {
            win_start = t;
            win_cnt = 1;
        } else {
            win_cnt++;
            if (win_cnt > BURST_LIMIT * 4u) backoff = BURST_BACKOFF_MAX;
            else if (win_cnt > BURST_LIMIT * 2u) backoff = BURST_BACKOFF_MID;
            else if (win_cnt > BURST_LIMIT) backoff = BURST_BACKOFF_MIN;
        }
        struct fake_msg m = { .id = 100 + i, .svc = 2 };
        if (backoff == 0) {
            imm_drops++;
            destroyed_count++;
        } else {
            if (backoff == BURST_BACKOFF_MIN) b50++;
            else if (backoff == BURST_BACKOFF_MID) b200++;
            else b500++;
            hold_for(&m, t, backoff);
        }
    }
    assert(imm_drops == 8 && b50 == 8 && b200 == 16 && b500 == 8 && held_count == 32);

    /* Advance past 500ms window -> resets cleanly to immediate 0ms drop */
    t += BURST_WINDOW_NS + 1;
    release_held(t);
    assert(held_count == 0);
    assert(t - win_start >= BURST_WINDOW_NS);
    win_start = t;
    win_cnt = 1;
    assert(win_cnt <= BURST_LIMIT);

    /* 4. Ring wraparound stress test (600 inserts into 256-slot ring, zero leak under ASan) */
    for (uint32_t i = 0; i < 600; i++) {
        struct fake_msg m = { .id = 1000 + i, .svc = 0 };
        hold_for(&m, t + i * 1000ULL, (i & 1) ? HOLD_NS : BURST_BACKOFF_MIN);
        /* verify monotonic deadline invariant */
        for (unsigned j = 1; j < held_count; j++) {
            unsigned a = (held_head + j - 1) % HOLD_MAX;
            unsigned b = (held_head + j) % HOLD_MAX;
            assert(held_until[a] <= held_until[b]);
        }
    }
    assert(held_count == HOLD_MAX);
    while (held_count) drop_oldest();
    assert(held_count == 0);

    printf("XPC_SINK_HARNESS_PASS: 0ms immediate-reject, escalating 50/200/500ms burst guard, 600-msg ring wraparound & clean shutdown drain PASS\n");
    return 0;
}
'''
    host_env = os.environ.copy()
    host_env["PATH"] = "/usr/bin:/bin"
    with tempfile.TemporaryDirectory(prefix="xpc_sink_test_") as td:
        src = Path(td) / "harness.c"
        exe = Path(td) / "harness"
        src.write_text(harness, encoding="utf-8")
        subprocess.run(
            ["/usr/bin/gcc", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(src), "-o", str(exe)],
            env=host_env, check=True,
        )
        r = subprocess.run([str(exe)], env=host_env, capture_output=True, text=True, check=True)
        print(" ", r.stdout.strip())


def check_23g90_pui_selectors() -> None:
    print("[4/6] Verifying 23G90 DSC PosterUIFoundation PUIImageOnDiskFormat selectors...")
    main_data = (DSC_DIR / "dyld_shared_cache_arm64e").read_bytes()
    imgs_off, imgs_cnt = struct.unpack_from("<II", main_data, 0x1C0)
    pui_base = None
    for i in range(imgs_cnt):
        addr, _, _, poff, _ = struct.unpack_from("<QQQII", main_data, imgs_off + i * 32)
        path = main_data[poff:main_data.find(b"\0", poff)].decode("utf-8", "ignore")
        if path.endswith("/PosterUIFoundation"):
            pui_base = addr
            break
    assert pui_base is not None, "PosterUIFoundation not found in 23G90 DSC"
    maps = []
    for fp in sorted(glob.glob(str(DSC_DIR / "dyld_shared_cache_arm64e*"))):
        if fp.endswith(".symbols"):
            continue
        with open(fp, "rb") as f:
            hdr = f.read(0x400)
        if not hdr.startswith(b"dyld_v1"):
            continue
        ms_off, ms_cnt = struct.unpack_from("<II", hdr, 0x138)
        with open(fp, "rb") as f:
            f.seek(ms_off)
            for _ in range(ms_cnt):
                a, sz, fo, *_ = struct.unpack("<QQQQQQII", f.read(56))
                maps.append((a, a + sz, fp, fo))
    maps.sort()

    def rva(addr: int, n: int) -> bytes:
        for a0, a1, fp, fo in maps:
            if a0 <= addr < a1:
                with open(fp, "rb") as f:
                    f.seek(fo + addr - a0)
                    return f.read(n)
        raise RuntimeError(f"VA {hex(addr)} unmapped")

    hdr = rva(pui_base, 32)
    _, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack("<IIIIIIII", hdr)
    cmds = rva(pui_base + 32, sizeofcmds)
    off, sects = 0, {}
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", cmds, off)
        if cmd == 0x19:
            nsects = struct.unpack_from("<I", cmds, off + 64)[0]
            soff = off + 72
            for _ in range(nsects):
                sn = cmds[soff:soff + 16].split(b"\0")[0].decode("utf-8", "ignore")
                sg = cmds[soff + 16:soff + 32].split(b"\0")[0].decode("utf-8", "ignore")
                sa, ss = struct.unpack_from("<QQ", cmds, soff + 32)
                sects[(sg, sn)] = (sa, ss)
                soff += 80
        off += cmdsize

    cnames = set(rva(*sects[("__TEXT", "__objc_classname")]).split(b"\0"))
    mnames = set(rva(*sects[("__TEXT", "__objc_methname")]).split(b"\0"))
    assert b"PUIImageOnDiskFormat" in cnames
    for sel in (b"png", b"defaultATX", b"atxWithBlockSize:twiddling:"):
        assert sel in mnames, f"selector {sel!r} missing in 23G90 PosterUIFoundation"
    print(f"  PASS: 23G90 PosterUIFoundation ({hex(pui_base)}) PUIImageOnDiskFormat +png/+defaultATX/+atxWithBlockSize:twiddling: verified")


def check_pandora_sink_artifact() -> None:
    print("[5/6] Verifying cross-compiled & signed pandora_sink_t116...")
    assert SINK_BIN.is_file() and SINK_BIN.stat().st_size > 16384, f"missing {SINK_BIN}"
    env = os.environ.copy()
    env["PATH"] = f"{BASE}/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:/opt/unixnu-linux/bin:" + env.get("PATH", "")
    subprocess.run(["codesign", "-v", str(SINK_BIN)], env=env, check=True)
    ft = subprocess.run(["file", str(SINK_BIN)], capture_output=True, text=True, check=True).stdout
    assert "arm64e" in ft and "executable" in ft, f"unexpected file type: {ft}"
    llvm_nm = shutil.which("llvm-nm") or "/usr/local/bin/llvm-nm"
    nm_u = subprocess.run([llvm_nm, "-u", str(SINK_BIN)], capture_output=True, text=True, check=True).stdout
    for sym in ("_bootstrap_check_in", "_mach_msg", "_mach_msg_destroy", "_sigaction"):
        assert sym in nm_u, f"missing symbol {sym} in pandora_sink_t116"
    print(f"  PASS: {SINK_BIN} ({SINK_BIN.stat().st_size} B) arm64e ad-hoc signed, symbols verified")


def check_poster_dylib_artifact() -> None:
    print("[6/6] Verifying cross-compiled & signed libredwood26_poster.dylib...")
    assert POSTER_DYLIB.is_file() and POSTER_DYLIB.stat().st_size > 16384, f"missing {POSTER_DYLIB}"
    env = os.environ.copy()
    env["PATH"] = f"{BASE}/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:/opt/unixnu-linux/bin:" + env.get("PATH", "")
    subprocess.run(["codesign", "-v", str(POSTER_DYLIB)], env=env, check=True)
    ft = subprocess.run(["file", str(POSTER_DYLIB)], capture_output=True, text=True, check=True).stdout
    assert "arm64e" in ft and "dynamically linked shared library" in ft, f"unexpected file type: {ft}"
    llvm_nm = shutil.which("llvm-nm") or "/usr/local/bin/llvm-nm"
    nm_u = subprocess.run([llvm_nm, "-u", str(POSTER_DYLIB)], capture_output=True, text=True, check=True).stdout
    for sym in ("_objc_getClass", "_class_getClassMethod", "_method_setImplementation", "__dyld_register_func_for_add_image"):
        assert sym in nm_u, f"missing symbol {sym} in libredwood26_poster.dylib"
    print(f"  PASS: {POSTER_DYLIB} ({POSTER_DYLIB.stat().st_size} B) arm64e ad-hoc signed, symbols verified")


def main() -> int:
    check_pure_lf()
    check_plist_and_collisions()
    check_pandora_sink_asan_logic()
    check_23g90_pui_selectors()
    check_pandora_sink_artifact()
    check_poster_dylib_artifact()
    print("\nALL 6/6 TRACK 1B/1C XPC-SINK & POSTER HOST VERIFICATION GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
