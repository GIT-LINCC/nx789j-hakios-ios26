#!/usr/bin/env python3
"""Wave-56 Host ASan+UBSan & Static Regression Suite:
  1. Pure LF (CR=0) & zero forbidden tokens across all Wave-56 modified files.
  2. GNSS demand PID restart detector (userland/redwood_gnssd.c: rw_gnssd_demand_pid_restarted).
  3. Cellular IPA congestion lock + timestamp + disconnect/bring-up reset (hakios_ipa_v55.c).
  4. Cellular QMUX WDS STOP_NET idempotent cleanup on NO_EFFECT (0x001A) / INVALID_HANDLE (0x0009) (hakios_bb_qmux.c).
  5. CPUMON override entitlement tightening (kern_minimac.c) + two-strike background fatal guard (cpumon-bg-fatal-w56.patch).
  6. ath12k fast-scan dwell, 11D stall removal, MAX_BSS=96 + AP protection, and nw_wifi_scan_frequencies (build_ath12k_nx789j.sh).
  7. Cooling fan atomic stall-latch reset & UI coalesced OFF->ON guard (redwood_rm_fan.c + RedwoodFanModule.m).
"""
from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

OWNED_FILES = [
    "scripts/kernel/build_ath12k_nx789j.sh",
    "patches/xnu-12377/added/bsd/sys/redwood_sta.h",
    "patches/xnu-12377/added/bsd/dev/redwood_sta.c",
    "patches/xnu-12377/added/bsd/dev/redwood_apple80211.c",
    "patches/xnu-12377/added/bsd/dev/hakios_dada_wlan.c",
    "userland/inject_location26.c",
    "userland/redwood_gnssd.c",
    "patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c",
    "patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c",
    "patches/xnu-12377/added/bsd/kern/kern_minimac.c",
    "patches/xnu-12377/cpumon-bg-fatal-w56.patch",
    "scripts/kernel/build_kernel_perf1.sh",
    "patches/xnu-12377/added/bsd/dev/redwood_torch.c",
    "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c",
    "patches/xnu-12377/added/bsd/dev/redwood_rm_fan.c",
    "userland/cc_fan/rw_fan_core.h",
    "userland/cc_fan/RedwoodFanModule.m",
    "patches/xnu-12377/added/bsd/dev/redwood_haptic.c",
    "scripts/kernel/test_sysopt_w56_switches_wifi_cpumon_host.py",
]


def find_cc() -> str:
    for c in ("/usr/bin/clang", "clang", "/usr/bin/gcc", "gcc"):
        p = shutil.which(c)
        if p:
            return p
    raise RuntimeError("No host C compiler found")


def extract_func(src: str, prefix: str) -> str:
    idx = src.index(prefix)
    brace = src.index("{", idx)
    depth = 0
    for i in range(brace, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[idx:i + 1]
    raise RuntimeError(f"Unterminated function {prefix}")


def test_static_invariants() -> None:
    forbidden = b"anni" + b"bale"
    for rel in OWNED_FILES:
        p = REPO / rel
        assert p.is_file(), f"Missing {rel}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte in {rel}"
        assert forbidden not in raw.lower(), f"Forbidden token in {rel}"

    # 1. build_ath12k_nx789j.sh stock-parity Wi-Fi upgrades
    ath_s = (REPO / "scripts/kernel/build_ath12k_nx789j.sh").read_text(encoding="utf-8")
    assert "dwell_time_active = 30" in ath_s
    assert "dwell_time_passive = 105" in ath_s
    assert "WMI_SCAN_DWELL_MODE_CONSERVATIVE" in ath_s
    assert "goto fin;" in ath_s and "ath12k_mac_11d_scan_start" in ath_s
    assert "3 * HZ" in ath_s
    assert "#define MAX_BSS 96" in ath_s
    assert "nw_wifi_scan_frequencies(" in ath_s
    assert "void nw_wifi_bss_clear(void)" in ath_s

    # 1b. Wave-56b Wi-Fi toggle/scan deadlock & fast-settle invariants
    a8_s = (REPO / "patches/xnu-12377/added/bsd/dev/redwood_apple80211.c").read_text(encoding="utf-8")
    sta_s = (REPO / "patches/xnu-12377/added/bsd/dev/redwood_sta.c").read_text(encoding="utf-8")
    wlan_s = (REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wlan.c").read_text(encoding="utf-8")
    assert "if (has_fresh) {\n\t\t\t\twhat->skip_air = true;\n\t\t\t}" in a8_s
    assert "dropped_scans = asked_scans_count;" in sta_s
    assert "wlan_post_assoc_settled(" in wlan_s
    assert "wlan_is_dhcpv4_ack(" in wlan_s
    assert "wlan_fresh_bss_count(" in wlan_s
    assert "nw_wifi_bss_clear()" in wlan_s

    # 2. IPA v5.5 congestion locking, timestamp & reset on disconnect/bring-up
    ipa_s = (REPO / "patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c").read_text(encoding="utf-8")
    assert "pdp->congested_since_ms = cong ? ipa_now_ms() : 0ULL;" in ipa_s
    assert "pdp->congested = false;\n\t\tpdp->congested_since_ms = 0ULL;" in ipa_s

    # 3. QMUX WDS STOP_NET idempotent cleanup on NO_EFFECT (0x001A) / INVALID_HANDLE (0x0009)
    qmux_s = (REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c").read_text(encoding="utf-8")
    assert "err == 0x001AU || err == 0x0009U" in qmux_s

    # 4. kern_minimac.c removes unconditional PRIV_PROC_CPUMON_OVERRIDE bypass
    mm_s = (REPO / "patches/xnu-12377/added/bsd/kern/kern_minimac.c").read_text(encoding="utf-8")
    assert "priv == PRIV_PROC_CPUMON_OVERRIDE ||" not in mm_s
    assert '"com.apple.private.kernel.override-cpumon"' in mm_s

    # 5. cpumon-bg-fatal-w56.patch & build_kernel_perf1.sh wiring
    cp_s = (REPO / "patches/xnu-12377/cpumon-bg-fatal-w56.patch").read_text(encoding="utf-8")
    bk_s = (REPO / "scripts/kernel/build_kernel_perf1.sh").read_text(encoding="utf-8")
    assert "TASK_RUSECPU_FLAGS_FATAL_CPUMON" in cp_s
    assert "TASK_FOREGROUND_APPLICATION" in cp_s
    assert "task_jetsam_realtime_audio" in cp_s
    assert "task_is_app(task)" in cp_s
    assert "cpumon-bg-fatal-w56.patch" in bk_s

    # 6. Cooling fan atomic stall-latch reset & UI coalesced OFF->ON guard
    fan_c = (REPO / "patches/xnu-12377/added/bsd/dev/redwood_rm_fan.c").read_text(encoding="utf-8")
    fan_m = (REPO / "userland/cc_fan/RedwoodFanModule.m").read_text(encoding="utf-8")
    assert "g_stall_reset_pending" in fan_c
    assert "_pendingStallReset" in fan_m

    print(f"  [1/2] Static Wave-56 invariants across {len(OWNED_FILES)} files PASS")


def test_gnssd_and_cpumon_c_asan() -> None:
    gnssd_s = (REPO / "userland/redwood_gnssd.c").read_text(encoding="utf-8")
    fn_pid = extract_func(gnssd_s, "static inline bool\nrw_gnssd_demand_pid_restarted(")

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

{fn_pid}

/* Model of cpumon-bg-fatal-w56.patch two-strike state machine */
enum role_t {{ ROLE_FG = 1, ROLE_BG = 2 }};
struct mock_task {{
    bool is_app;
    enum role_t role;
    bool rt_audio;
    uint32_t flags;
    uint8_t pct;
    uint64_t interval_s;
}};
#define F_PERTHR 0x02u
#define F_FATAL  0x08u
#define F_BGWARN 0x20u

static bool cpumon_callback_step(struct mock_task *t) {{
    bool fatal = false, bg_rearm = false;
    if (t->flags & F_FATAL) {{
        if ((t->flags & F_BGWARN) != 0u && (t->role == ROLE_FG || t->rt_audio)) {{
            t->flags &= ~F_BGWARN;
        }} else {{
            t->flags &= ~F_BGWARN;
            fatal = true;
        }}
    }} else if (t->is_app && t->role != ROLE_FG && !t->rt_audio) {{
        bg_rearm = true;
    }}
    t->flags &= ~(F_PERTHR | F_FATAL);
    if (!fatal && bg_rearm) {{
        t->pct = 75u;
        t->interval_s = 60u;
        t->flags |= F_PERTHR | F_FATAL | F_BGWARN;
    }}
    return fatal;
}}

int main(void) {{
    /* 1. rw_gnssd_demand_pid_restarted() edge cases */
    assert(!rw_gnssd_demand_pid_restarted(0u, 0u));
    assert(!rw_gnssd_demand_pid_restarted(0u, 420u));
    assert(!rw_gnssd_demand_pid_restarted(420u, 0u));
    assert(!rw_gnssd_demand_pid_restarted(420u, 420u));
    assert(rw_gnssd_demand_pid_restarted(420u, 511u));

    /* 2. Runaway background app (AlipayWallet scenario): Strike 1 re-arms 75%/60s fatal, Strike 2 kills! */
    struct mock_task alipay = {{ .is_app = true, .role = ROLE_BG, .rt_audio = false, .flags = F_PERTHR }};
    assert(!cpumon_callback_step(&alipay));
    assert(alipay.pct == 75u && alipay.interval_s == 60u);
    assert((alipay.flags & (F_PERTHR | F_FATAL | F_BGWARN)) == (F_PERTHR | F_FATAL | F_BGWARN));
    assert(cpumon_callback_step(&alipay)); /* Strike 2 -> FATAL kill! */

    /* 3. Background app returns to foreground before Strike 2 -> promoted kill cancelled! */
    struct mock_task app_fg = {{ .is_app = true, .role = ROLE_BG, .rt_audio = false, .flags = F_PERTHR }};
    assert(!cpumon_callback_step(&app_fg));
    app_fg.role = ROLE_FG;
    assert(!cpumon_callback_step(&app_fg));
    assert((app_fg.flags & F_BGWARN) == 0u);

    /* 4. Background app starts realtime audio before Strike 2 -> promoted kill cancelled! */
    struct mock_task app_aud = {{ .is_app = true, .role = ROLE_BG, .rt_audio = false, .flags = F_PERTHR }};
    assert(!cpumon_callback_step(&app_aud));
    app_aud.rt_audio = true;
    assert(!cpumon_callback_step(&app_aud));

    /* 5. Foreground game/benchmark & system daemon NEVER re-armed as fatal! */
    struct mock_task game = {{ .is_app = true, .role = ROLE_FG, .rt_audio = false, .flags = F_PERTHR }};
    assert(!cpumon_callback_step(&game) && (game.flags & F_FATAL) == 0u);
    struct mock_task daemon = {{ .is_app = false, .role = ROLE_BG, .rt_audio = false, .flags = F_PERTHR }};
    assert(!cpumon_callback_step(&daemon) && (daemon.flags & F_FATAL) == 0u);

    printf("  [2/2] Host C ASan+UBSan GNSS PID restart + CPUMON 2-strike FSM PASS\\n");
    return 0;
}}
"""
    cc = find_cc()
    with tempfile.TemporaryDirectory(prefix="w56_sw_test_") as td:
        src = Path(td) / "w56.c"
        exe = Path(td) / "w56"
        src.write_text(harness, encoding="utf-8", newline="\n")
        subprocess.run(
            [cc, "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=address,undefined", str(src), "-o", str(exe)],
            check=True,
        )
        subprocess.run([str(exe)], check=True)


def main() -> int:
    print("=== Wave-56 Wi-Fi / Switches / CPUMON Regression Verification ===")
    test_static_invariants()
    test_gnssd_and_cpumon_c_asan()
    print("=== ALL WAVE-56 SWITCHES/WIFI/CPUMON TESTS PASS ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
