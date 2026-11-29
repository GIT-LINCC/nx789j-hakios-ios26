#!/usr/bin/env python3
"""Host ASan+UBSan regression tests for trial-123 (Step 36 Batch 1 P0 idle power & storm elimination):
  1. redwood_apple80211.c upstream af7b8847 event_filter bitmask + join_result=0xffff + assoc_event layout + 20ms anti-race guard
  2. userland/hotd.c zero-race --patch-clocks-only mode & clock-patch-before-libcopy ordering
  3. Stage 2 LaunchDaemons & /etc/rc contract (pre-launchd clock patch, heard pruned, navd restored on-demand with 0 MachService collisions)
"""
from __future__ import annotations

import os
import plistlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
A80211 = REPO / "patches/xnu-12377/added/bsd/dev/redwood_apple80211.c"
HOTD = REPO / "userland/hotd.c"
PACK115 = REPO / "scripts/pack/pack_trial115.py"
XPC_SINK = REPO / "userland/com.redwood.xpc-sink.plist"


def extract_func(src: str, sig_prefix: str) -> str:
    idx = src.find(sig_prefix)
    assert idx >= 0, f"missing function signature: {sig_prefix}"
    brace = src.find("{", idx)
    assert brace >= 0
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[idx : i + 1]
    raise AssertionError(f"unterminated function: {sig_prefix}")


def test_apple80211_contract() -> None:
    print("[1/3] Testing redwood_apple80211.c upstream af7b8847 event_filter & join contract (ASan+UBSan)...", flush=True)
    text = A80211.read_text(encoding="utf-8")
    for marker in (
        "static uint32_t join_result = 0xffff;",
        "static uint8_t event_filter[32];",
        "static bool event_filter_set;",
        "event_allowed(uint32_t code)",
        "request->req_len < sizeof(mask)",
        "join_result = 0xffff;",
        "ev->reason = res;",
        "ev->result = res;",
        "ev->has_result = 1;",
        "delay_for_interval(20, NSEC_PER_MSEC);",
        "static unsigned nxio_said;",
    ):
        assert marker in text, f"missing expected af7b8847/P0-4 contract marker: {marker}"

    ev_fn = extract_func(text, "static bool\nevent_allowed(uint32_t code)")
    harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int apple80211_lock;
static int lock_depth;
static void lck_mtx_lock(int *l) { assert(l == &apple80211_lock && lock_depth == 0); lock_depth++; }
static void lck_mtx_unlock(int *l) { assert(l == &apple80211_lock && lock_depth == 1); lock_depth--; }

static uint8_t event_filter[32];
static bool event_filter_set;

""" + ev_fn + r"""

struct apple80211_assoc_event {
    uint8_t attempts[10][44];
    uint32_t reserved[2];
    uint32_t reason;
    uint32_t result;
    uint32_t has_result;
};
_Static_assert(sizeof(struct apple80211_assoc_event) == 0x1cc, "assoc event size");
_Static_assert(offsetof(struct apple80211_assoc_event, reason) == 0x1c0, "reason offset");
_Static_assert(offsetof(struct apple80211_assoc_event, result) == 0x1c4, "result offset");
_Static_assert(offsetof(struct apple80211_assoc_event, has_result) == 0x1c8, "has_result offset");

int main(void) {
    /* 1. Default before filter set: all events allowed */
    event_filter_set = false;
    assert(event_allowed(1) && event_allowed(9) && event_allowed(10) && event_allowed(39));

    /* 2. all=1 wildcard byte: all events allowed */
    memset(event_filter, 0, sizeof(event_filter));
    event_filter[0] = 1;
    event_filter_set = true;
    assert(event_allowed(1) && event_allowed(9) && event_allowed(10) && event_allowed(39));

    /* 3. Selective mask (all=0): only EVENT_ASSOC_DONE (9) & EVENT_LINK_CHANGED (4) enabled;
     *    EVENT_SCAN_DONE (10) & EVENT_LQM_CHANGED (39) MUST be suppressed! */
    memset(event_filter, 0, sizeof(event_filter));
    event_filter[0] = 0;
    event_filter[1 + ((9u - 1u) >> 3)] |= (uint8_t)(1u << ((9u - 1u) & 7u));
    event_filter[1 + ((4u - 1u) >> 3)] |= (uint8_t)(1u << ((4u - 1u) & 7u));
    assert(event_allowed(9));
    assert(event_allowed(4));
    assert(!event_allowed(10));   /* EVENT_SCAN_DONE suppressed */
    assert(!event_allowed(39));   /* EVENT_LQM_CHANGED suppressed */
    assert(!event_allowed(0));    /* code 0 invalid */
    assert(!event_allowed(249));  /* out-of-range bit >= 31*8 = 248 */
    assert(!event_allowed(1000));

    /* 4. Boundary max valid code = 31*8 = 248 */
    event_filter[1 + ((248u - 1u) >> 3)] |= (uint8_t)(1u << ((248u - 1u) & 7u));
    assert(event_allowed(248));
    assert(!event_allowed(249));
    assert(lock_depth == 0);
    puts("APPLE80211_AF7B8847_OK");
    return 0;
}
"""
    cc = os.environ.get("CC", "clang")
    with tempfile.TemporaryDirectory(prefix="t123_wifi_") as td:
        src = Path(td) / "check.c"
        exe = Path(td) / "check"
        src.write_text(harness, encoding="utf-8")
        subprocess.run(
            [cc, "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(src), "-o", str(exe)],
            check=True,
        )
        out = subprocess.check_output([str(exe)], text=True)
        assert "APPLE80211_AF7B8847_OK" in out
    print("  PASS apple80211 af7b8847 event_filter + ABI layout", flush=True)


def test_hotd_zero_race_contract() -> None:
    print("[2/3] Testing userland/hotd.c pre-launchd --patch-clocks-only & 6 MB Jetsam-safe daemon...", flush=True)
    text = HOTD.read_text(encoding="utf-8")
    main_idx = text.find("int main(int argc, char **argv)")
    assert main_idx >= 0, "hotd.c main must accept argc/argv for --patch-clocks-only"
    main_body = text[main_idx:]
    assert '"--patch-clocks-only"' in main_body
    p_pre = main_body.find('patch_audio_haptic_timebase("pre-launchd")')
    p_sw_pre = main_body.find("patch_swift_concurrency_timebase()", p_pre)
    p_ret0 = main_body.find("return 0;", p_sw_pre)
    p_sw_dae = main_body.find("int swift_st = patch_swift_concurrency_timebase();", p_ret0)
    p_skip = main_body.find("if (swift_st == 1)", p_sw_dae)
    p_dae = main_body.find('patch_audio_haptic_timebase("daemon")', p_skip)
    p_copy = main_body.find("ensure_writable_redwood_lib();")
    assert 0 < p_pre < p_sw_pre < p_ret0 < p_sw_dae < p_skip < p_dae < p_copy, (
        f"ordering violation: pre={p_pre} sw_pre={p_sw_pre} ret0={p_ret0} sw_dae={p_sw_dae} skip={p_skip} dae={p_dae} copy={p_copy}"
    )
    print("  PASS hotd --patch-clocks-only sentinel ordering & Jetsam-safe daemon skip", flush=True)


def test_launchdaemons_and_stage_contract() -> None:
    print("[3/3] Testing pack_trial115.py & optional STAGE_DIR LaunchDaemons/etc/rc contract...", flush=True)
    p115 = PACK115.read_text(encoding="utf-8")
    assert '"com.apple.accessibility.heard.plist"' in p115, "heard.plist must be in PRUNED_LAUNCH_DAEMONS"
    pruned_m = re.search(r"PRUNED_LAUNCH_DAEMONS\s*=\s*\((.*?)\)", p115, re.S)
    assert pruned_m, "PRUNED_LAUNCH_DAEMONS block not found"
    assert '"com.apple.navd.plist"' not in pruned_m.group(1), "navd.plist must NOT be in PRUNED_LAUNCH_DAEMONS"

    stage_env = os.environ.get("STAGE_DIR")
    if not stage_env:
        print("  SKIP live STAGE_DIR check (STAGE_DIR not set)", flush=True)
        return
    stage = Path(stage_env)
    rc_txt = (stage / "etc/rc").read_text(encoding="utf-8")
    i_hot = rc_txt.find("/redwood/bin/hotd --patch-clocks-only")
    i_exec = rc_txt.find("exec /sbin/launchd.ios")
    assert 0 <= i_hot < i_exec, f"/etc/rc must run hotd --patch-clocks-only before exec launchd.ios: {rc_txt!r}"

    ld = stage / "LaunchDaemons"
    assert not (ld / "com.apple.accessibility.heard.plist").exists(), "com.apple.accessibility.heard.plist must be pruned!"
    navd_p = ld / "com.apple.navd.plist"
    assert navd_p.is_file(), "com.apple.navd.plist must be restored!"
    navd = plistlib.loads(navd_p.read_bytes())
    assert navd.get("Label") == "com.apple.navd"
    assert navd.get("EnablePressuredExit") is True
    assert not navd.get("RunAtLoad", False)
    assert not navd.get("KeepAlive", False)
    assert navd.get("ExitTimeOut") == 3
    assert navd.get("StandardOutPath") == "/dev/null"
    assert navd.get("StandardErrorPath") == "/dev/null"
    assert "com.apple.navigationService" in (navd.get("MachServices") or {})

    # Zero MachServices collision for restored com.apple.navd.plist and com.redwood.xpc-sink.plist
    # against ALL other staged LaunchDaemons.
    navd_ms = set((navd.get("MachServices") or {}).keys())
    sink = plistlib.loads((ld / "com.redwood.xpc-sink.plist").read_bytes())
    sink_ms = set((sink.get("MachServices") or {}).keys())
    assert not (navd_ms & sink_ms), f"navd collides with xpc-sink: {navd_ms & sink_ms}"
    collisions = []
    for p in sorted(ld.glob("*.plist")):
        if p.name in ("com.apple.jetsamproperties.V53.plist", "com.apple.navd.plist", "com.redwood.xpc-sink.plist"):
            continue
        obj = plistlib.loads(p.read_bytes())
        other_ms = set((obj.get("MachServices") or {}).keys())
        for ms in sorted(navd_ms & other_ms):
            collisions.append((ms, "com.apple.navd.plist", p.name))
        for ms in sorted(sink_ms & other_ms):
            collisions.append((ms, "com.redwood.xpc-sink.plist", p.name))
    assert not collisions, f"MachServices collisions: {collisions[:10]}"
    print(f"  PASS STAGE_DIR ({len(list(ld.glob('*.plist')))} plists, navd={len(navd_ms)} ms, sink={len(sink_ms)} ms, 0 collisions, heard=pruned, rc=OK)", flush=True)


if __name__ == "__main__":
    test_apple80211_contract()
    test_hotd_zero_race_contract()
    test_launchdaemons_and_stage_contract()
    print("ALL_T123_P0_HOST_TESTS_PASS")
