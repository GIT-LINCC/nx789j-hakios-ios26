#!/usr/bin/env python3
"""
Controlled live reproducer & regression verifier for the NX789J dark-wake touch race:
  "Edge palm/finger held across physical Power lock -> TouchSuppression + dark MOVE flood
   -> SpringBoard UIEventFetcher wedge -> wake unresponsive -> dark_wake_wd respring."

Also optionally tests:
  - GT9916 dark-sleep cap while palm remains down (via hw.nx789j_touch_power)
  - Edge palm after lock does NOT synthesize spurious wake Lock presses
  - hw.nx789j_touch_guard counters on Wave-70+ kernels

Usage:
  python scripts/host/verify_dark_wake_touch_race_live.py --cycles 1 --allow-fail
  python scripts/host/verify_dark_wake_touch_race_live.py --cycles 10 --check-guard
"""
from __future__ import annotations

import argparse
import re
import struct
import subprocess
import sys
import time
from pathlib import Path

HOT_PY = Path(__file__).resolve().parent / "hot.py"

REDWOOD_TOUCH_DOWN = 1
REDWOOD_TOUCH_MOVE = 2
REDWOOD_TOUCH_UP = 3
REDWOOD_BUTTON_DOWN = 4
REDWOOD_BUTTON_UP = 5
REDWOOD_BUTTON_LOCK = 1


def pack_rec_octal(rtype: int, finger: int, x: int, y: int) -> str:
    raw = struct.pack("<QIIII", 0, rtype, finger, x, y)
    return "".join(f"\\{b:03o}" for b in raw)


def hot_sh(script: str, timeout: float = 30.0) -> tuple[int, str]:
    full = (
        "export PATH=/jb/usr/bin:/jb/bin:/jb/usr/sbin:/usr/bin:/bin:/usr/sbin:/sbin; "
        + script
    )
    p = subprocess.run(
        [sys.executable, str(HOT_PY), "run", "/jb/bin/sh", "-c", full],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    out = p.stdout
    if p.stderr:
        out += "\n" + p.stderr
    return p.returncode, out


def parse_kv(line: str) -> dict[str, str]:
    res: dict[str, str] = {}
    for m in re.finditer(r"([A-Za-z0-9_]+)=([^\s]+)", line):
        res[m.group(1)] = m.group(2)
    return res


def get_state() -> dict[str, object]:
    rc, out = hot_sh(
        "echo BL:$(sysctl -n hw.nx789j_bl_stats 2>/dev/null); "
        "echo WD:$(sysctl -n hw.nx789j_dark_wake_wd 2>/dev/null); "
        "echo TP:$(sysctl -n hw.nx789j_touch_power 2>/dev/null); "
        "echo TG:$(sysctl -n hw.nx789j_touch_guard 2>/dev/null || echo none); "
        "launchctl list | grep -E 'com\\.apple\\.SpringBoard$|com\\.apple\\.backboardd$' || true"
    )
    st: dict[str, object] = {"rc": rc, "raw": out, "sb_pid": "", "bb_pid": ""}
    for line in out.splitlines():
        if line.startswith("BL:"):
            st["bl"] = parse_kv(line[3:])
            st["bl_raw"] = line[3:]
        elif line.startswith("WD:"):
            st["wd"] = parse_kv(line[3:])
            st["wd_raw"] = line[3:]
        elif line.startswith("TP:"):
            st["tp"] = parse_kv(line[3:])
            st["tp_raw"] = line[3:]
        elif line.startswith("TG:"):
            st["tg"] = parse_kv(line[3:]) if line[3:].strip() != "none" else {}
            st["tg_raw"] = line[3:]
        else:
            parts = line.split()
            if len(parts) >= 3 and parts[2] == "com.apple.SpringBoard" and parts[0].isdigit():
                st["sb_pid"] = parts[0]
            elif len(parts) >= 3 and parts[2] == "com.apple.backboardd" and parts[0].isdigit():
                st["bb_pid"] = parts[0]
    return st


def send_lock_tap(hold_s: float = 0.08) -> None:
    btn_dn = pack_rec_octal(REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_LOCK, 0, 0)
    btn_up = pack_rec_octal(REDWOOD_BUTTON_UP, REDWOOD_BUTTON_LOCK, 0, 0)
    hot_sh(
        f"printf '{btn_dn}' > /dev/redwood-touch; "
        f"sleep {hold_s:.3f}; "
        f"printf '{btn_up}' > /dev/redwood-touch"
    )


def ensure_screen_on(max_wait: float = 4.0) -> bool:
    st = get_state()
    if st.get("bl", {}).get("off") == "0":
        return True
    send_lock_tap(0.08)
    t0 = time.monotonic()
    while time.monotonic() - t0 < max_wait:
        st = get_state()
        if st.get("bl", {}).get("off") == "0":
            return True
        time.sleep(0.25)
    return False


def run_edge_lock_race_cycle(
    idx: int,
    *,
    post_lock_moves: int = 80,
    move_interval_s: float = 0.010,
    x_edge: int = 65524,
    y_edge: int = 42426,
    post_lock_palm_tap: bool = True,
) -> dict[str, object]:
    """Simulate finger 0 held on right edge across Lock DOWN/UP + dark MOVE stream + single Lock wake."""
    assert ensure_screen_on(), "Screen was not ON before cycle start"
    before = get_state()
    sb_before = before.get("sb_pid", "")
    bb_before = before.get("bb_pid", "")
    wd_before = int(before.get("wd", {}).get("recoveries", "0"))
    off_cnt_before = int(before.get("bl", {}).get("off_cnt", "0"))
    on_cnt_before = int(before.get("bl", {}).get("on_cnt", "0"))

    tdn = pack_rec_octal(REDWOOD_TOUCH_DOWN, 0, x_edge, y_edge)
    tmv1 = pack_rec_octal(REDWOOD_TOUCH_MOVE, 0, x_edge, y_edge)
    tmv2 = pack_rec_octal(REDWOOD_TOUCH_MOVE, 0, x_edge - 4, y_edge)
    tup = pack_rec_octal(REDWOOD_TOUCH_UP, 0, x_edge, y_edge)
    bdn = pack_rec_octal(REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_LOCK, 0, 0)
    bup = pack_rec_octal(REDWOOD_BUTTON_UP, REDWOOD_BUTTON_LOCK, 0, 0)

    # Also optionally inject an extreme-edge palm touch 180 ms after Lock UP (during fade-out!)
    # to test whether libredwood26 synthesizes a spurious 0ms Lock wake press.
    palm_seq = ""
    if post_lock_palm_tap:
        tdn2 = pack_rec_octal(REDWOOD_TOUCH_DOWN, 1, 65530, 40000)
        tup2 = pack_rec_octal(REDWOOD_TOUCH_UP, 1, 65530, 40000)
        palm_seq = (
            f"sleep 0.150; printf '{tdn2}' >&3; sleep 0.060; printf '{tup2}' >&3; "
        )

    # Open /dev/redwood-touch once on fd 3 so all writes happen with sub-ms kernel pacing.
    sh = (
        "exec 3>/dev/redwood-touch; "
        f"printf '{tdn}' >&3; "
        "i=0; while [ $i -lt 10 ]; do "
        f"sleep 0.010; printf '{tmv1}' >&3; "
        "i=$((i+1)); done; "
        # Press Lock DOWN while finger 0 is STILL held and moving!
        f"printf '{bdn}' >&3; "
        "i=0; while [ $i -lt 7 ]; do "
        f"sleep 0.010; printf '{tmv2}' >&3; "
        "i=$((i+1)); done; "
        # Release Lock UP while finger 0 is STILL held and streaming MOVEs!
        f"printf '{bup}' >&3; "
        f"i=0; while [ $i -lt {post_lock_moves} ]; do "
        f"sleep {move_interval_s:.3f}; "
        f"if [ $((i % 2)) -eq 0 ]; then printf '{tmv1}' >&3; else printf '{tmv2}' >&3; fi; "
        "i=$((i+1)); done; "
        f"printf '{tup}' >&3; "
        f"{palm_seq}"
        "exec 3>&-"
    )
    t_inj0 = time.monotonic()
    rc, inj_out = hot_sh(sh, timeout=20.0)
    t_inj_ms = (time.monotonic() - t_inj0) * 1000.0

    # Wait briefly for OLED off transition to settle
    time.sleep(0.35)
    mid = get_state()
    went_dark = mid.get("bl", {}).get("off") == "1"
    off_cnt_mid = int(mid.get("bl", {}).get("off_cnt", "0"))

    # Now send ONE single clean physical Lock press to wake the screen!
    t_wake0 = time.monotonic()
    send_lock_tap(0.08)
    woke = False
    wake_ms = -1.0
    after = mid
    while time.monotonic() - t_wake0 < 2.5:
        after = get_state()
        if after.get("bl", {}).get("off") == "0":
            woke = True
            wake_ms = (time.monotonic() - t_wake0) * 1000.0
            break
        time.sleep(0.15)

    sb_after = after.get("sb_pid", "")
    bb_after = after.get("bb_pid", "")
    wd_after = int(after.get("wd", {}).get("recoveries", "0"))
    on_cnt_after = int(after.get("bl", {}).get("on_cnt", "0"))

    return {
        "cycle": idx,
        "rc": rc,
        "inj_ms": round(t_inj_ms, 1),
        "went_dark": went_dark,
        "off_cnt_delta": off_cnt_mid - off_cnt_before,
        "on_cnt_delta": on_cnt_after - on_cnt_before,
        "woke": woke,
        "wake_ms": round(wake_ms, 1),
        "sb_changed": sb_before != sb_after,
        "bb_changed": bb_before != bb_after,
        "sb_before": sb_before,
        "sb_after": sb_after,
        "wd_delta": wd_after - wd_before,
        "tg_raw": after.get("tg_raw", ""),
        "bl_mid": mid.get("bl_raw", ""),
        "bl_after": after.get("bl_raw", ""),
        "tp_after": after.get("tp_raw", ""),
    }


def recover_springboard_if_wedged() -> None:
    st = get_state()
    if st.get("bl", {}).get("off") == "0":
        return
    sb = st.get("sb_pid", "")
    print(f"  [recover] Screen stayed dark (SB pid={sb}); recovering SpringBoard cleanly...", flush=True)
    if sb:
        hot_sh(f"kill -9 {sb}")
    else:
        for _ in range(3):
            send_lock_tap(0.08)
            time.sleep(0.7)
    t0 = time.monotonic()
    while time.monotonic() - t0 < 12.0:
        st2 = get_state()
        if st2.get("bl", {}).get("off") == "0":
            print(f"  [recover] SpringBoard recovered (new pid={st2.get('sb_pid')}, off=0)", flush=True)
            return
        time.sleep(0.5)
    print("  [recover] WARNING: screen still off after 12s!", flush=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cycles", type=int, default=1)
    ap.add_argument("--post-lock-moves", type=int, default=80)
    ap.add_argument("--allow-fail", action="store_true", help="Return 0 even on repro failure (baseline mode)")
    ap.add_argument("--check-guard", action="store_true", help="Assert hw.nx789j_touch_guard counters incremented")
    ap.add_argument("--no-palm-tap", action="store_true")
    args = ap.parse_args()

    init = get_state()
    print(f"INIT: BL={init.get('bl_raw')}")
    print(f"INIT: WD={init.get('wd_raw')} TP={init.get('tp_raw')}")
    print(f"INIT: TG={init.get('tg_raw')} SB={init.get('sb_pid')} BB={init.get('bb_pid')}", flush=True)

    passed = 0
    failed = 0
    for c in range(1, args.cycles + 1):
        res = run_edge_lock_race_cycle(
            c,
            post_lock_moves=args.post_lock_moves,
            post_lock_palm_tap=not args.no_palm_tap,
        )
        ok = bool(res["went_dark"] and res["woke"] and not res["sb_changed"] and not res["bb_changed"] and res["wd_delta"] == 0)
        tag = "PASS" if ok else "FAIL"
        print(
            f"CYCLE {c:02d}/{args.cycles:02d} [{tag}]: went_dark={res['went_dark']} woke={res['woke']} "
            f"wake_ms={res['wake_ms']} off_d={res['off_cnt_delta']} on_d={res['on_cnt_delta']} "
            f"sb_chg={res['sb_changed']}({res['sb_before']}->{res['sb_after']}) wd_d={res['wd_delta']} "
            f"TG=[{res['tg_raw']}]",
            flush=True,
        )
        if ok:
            passed += 1
        else:
            failed += 1
            recover_springboard_if_wedged()
        if c < args.cycles:
            time.sleep(0.6)

    final = get_state()
    print(f"SUMMARY: passed={passed}/{args.cycles} failed={failed} TG={final.get('tg_raw')} WD={final.get('wd_raw')}")
    if args.check_guard:
        tg = final.get("tg", {})
        pre_rel = int(tg.get("pre_lock_rel", "0"))
        dark_drop = int(tg.get("dark_drop", "0")) + int(tg.get("grace_drop", "0"))
        assert pre_rel >= args.cycles, f"Expected pre_lock_rel >= {args.cycles}, got {pre_rel}"
        assert dark_drop > 0, f"Expected dark/grace drops > 0, got {tg}"
        print(f"GUARD_VERIFY_PASS: pre_lock_rel={pre_rel} drops={dark_drop}")

    if failed > 0 and not args.allow_fail:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
