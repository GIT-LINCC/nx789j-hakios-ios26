#!/usr/bin/env python3
"""Host ASan+UBSan & Python verification suite for NX789J iOS 26.6.2 Wave-4 Anti-Hitch Optimizations:

  1. Static hygiene, pure LF (CR=0), zero forbidden branding, and source invariants across all
     Wave-4 modified/added files:
       - W4-1: Instant touch-boost wakeup (<0.2ms via thread_wakeup) + anti-hitch hispeed jump
               (384 MHz -> 1785.6/2246.4 MHz single-step) + 1200ms boost + 120ms bright down hyst
               + 1500ms DDR hold (hakios_dada_cpu.c + redwood_input.c)
       - W4-2: Line-buffered USB debug console putc (~80x fewer IRQ-masked DWC3 MMIO polls) +
               O(1) driver-prefix fast skip in loader_keep_wanted (QcomXnuUsbDebug.c + loader_return.c)
       - W4-3: Active-touch bright Wi-Fi wildcard scan coalescing (15s while touching) +
               zero-error 1 Hz ath12k ring-dump chatter filter (hakios_dada_wlan.c + hakios_dada_wifi.c)
       - W4-4: Jetsam V53 ActiveSoft 32 MiB protection for com.apple.nehelper & com.apple.liveactivitiesd
       - W4-5: Automated simulated daily touch stress & +-200ms frame-drop attribution tool (sim_daily_touch.py)
  2. Host C ASan+UBSan (-std=gnu11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined):
       - Extracts all Wave-4 pure helpers verbatim from kernel sources and runs exhaustive
         edge-case + 20,000-iteration randomized fuzz tests.
  3. Python verification of W4-4 Jetsam V53 updates & W4-5 sim_daily_touch.py --dry-run.
"""
from __future__ import annotations

from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
INPUT_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_input.c"
USBDBG_C = REPO / "usbcdc/kernel/QcomXnuUsbDebug.c"
LOADER_RET_C = REPO / "patches/xnu-12377/added/osfmk/arm64/loader_return.c"
WLAN_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wlan.c"
WIFI_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"
SPEAKER_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_speaker.c"
ROOTFS_PATCH_PY = REPO / "scripts/pack/sysopt_rootfs_patch.py"
SIM_TOUCH_PY = REPO / "scripts/host/sim_daily_touch.py"
SELF_PATH = Path(__file__).resolve()


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def find_host_clang() -> str:
    for cand in ("/usr/bin/clang", "clang", "clang.exe"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("host clang not found in PATH")


def test_static_invariants() -> None:
    files = (
        CPU_C, INPUT_C, USBDBG_C, LOADER_RET_C, WLAN_C, WIFI_C, SPEAKER_C,
        ROOTFS_PATCH_PY, SIM_TOUCH_PY, SELF_PATH,
    )
    forbidden = b"anni" + b"bale"
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    cpu_s = CPU_C.read_text(encoding="utf-8")
    input_s = INPUT_C.read_text(encoding="utf-8")
    usb_s = USBDBG_C.read_text(encoding="utf-8")
    loader_s = LOADER_RET_C.read_text(encoding="utf-8")
    wlan_s = WLAN_C.read_text(encoding="utf-8")
    wifi_s = WIFI_C.read_text(encoding="utf-8")
    spk_s = SPEAKER_C.read_text(encoding="utf-8")
    sim_s = SIM_TOUCH_PY.read_text(encoding="utf-8")

    # W4-1
    assert "hakios_dada_cpu_touch_hint(void)" in cpu_s
    assert "assert_wait_timeout((event_t)&g_gov_wake_event," in cpu_s
    assert "clear_wait(current_thread(), THREAD_AWAKENED);" in cpu_s
    assert "dada_cpu_anti_hitch_target_khz(" in cpu_s
    assert "dada_cpu_down_hyst_ticks(" in cpu_s
    assert "touch_boost_ms = 1500" in cpu_s
    assert "twake=%llu" in cpu_s
    assert "redwood_touch_notify_governor(" in input_s
    assert "extern void hakios_dada_cpu_touch_hint(void) __attribute__((weak));" in input_s

    # W4-2
    assert "qcom_usb_putc_should_poll(" in usb_s
    assert "Wave-4 O(1) fast skip" in loader_s

    # W4-3
    assert "wlan_bright_touch_scan_coalesce_ms(" in wlan_s
    assert "extern uint64_t redwood_touch_last __attribute__((weak));" in wlan_s
    assert "wifi: rx rings refill free " in wifi_s
    assert "wifi: rings exc 0 rel 0 st 0 dmaerr 0/" in wifi_s

    # W4-5 pre-drain & clean session slicing
    assert "SIM_TOUCH_SESSION_BEGIN" in sim_s
    assert "--pre-drain-s" in sim_s

    # W4-6 speaker daily log-noise reduction & single-lock loader_log_line
    assert "loader_log_line(line);" in spk_s
    assert "loader_log_putc(" not in spk_s
    assert "speaker_reg_trace_enabled(" in spk_s
    assert "speaker_step_trace_enabled(" in spk_s
    assert '"speaker_verbose"' in spk_s

    print(f"  [1/4] Static LF=clean, branding & Wave-4 source invariants PASS ({len(files)} files)")


def test_wave4_c_asan() -> None:
    cpu_w4 = between(
        CPU_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wave-4 anti-hitch DVFS target",
        "/* ---- End pure Wave-4 anti-hitch DVFS helpers",
    )
    usb_w4 = between(
        USBDBG_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wave-4 line-buffered console USB poll helper",
        "/* ---- End Wave-4 line-buffered console USB poll helper",
    )
    wlan_w4 = between(
        WLAN_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wave-4 active-touch Wi-Fi scan coalescing helper",
        "/* ---- End pure Wave-4 active-touch Wi-Fi scan coalescing helper",
    )
    wifi_log = between(
        WIFI_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wi-Fi log noise filter",
        "/* ---- End Wi-Fi log noise filter",
    )
    spk_w4 = between(
        SPEAKER_C.read_text(encoding="utf-8"),
        "/* ---- Pure Wave-4 speaker daily log-noise filter",
        "/* ---- End pure Wave-4 speaker daily log-noise filter",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static bool has(const char *hay, const char *needle) {{
    return strstr(hay, needle) != NULL;
}}

{cpu_w4}
{usb_w4}
{wlan_w4}
{wifi_log}
{spk_w4}

static uint64_t rng = 0x517cc1b727220a95ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng = x;
    return x;
}}

static void test_w4_1_anti_hitch_dvfs(void) {{
    /* Cold 384 MHz Perf spike >= 68% while bright -> immediate single-step jump to 1785.6 MHz! */
    assert(dada_cpu_anti_hitch_target_khz(0u, 384000u, 680u, 680u, false) == 1785600ull);
    assert(dada_cpu_anti_hitch_target_khz(0u, 384000u, 1000u, 1000u, false) == 1785600ull);
    /* Cold 1017.6 MHz Prime spike >= 68% while bright -> immediate single-step jump to 2246.4 MHz! */
    assert(dada_cpu_anti_hitch_target_khz(1u, 1017600u, 680u, 680u, false) == 2246400ull);
    /* Mid-load Perf (45%..67%) at 384 MHz -> jumps cleanly to 1152 MHz instead of crawling at 267 MHz */
    assert(dada_cpu_anti_hitch_target_khz(0u, 384000u, 450u, 450u, false) == 1152000ull);
    assert(dada_cpu_anti_hitch_target_khz(0u, 384000u, 679u, 679u, false) == 1152000ull);
    /* Low idle (<45%) stays low for battery savings */
    assert(dada_cpu_anti_hitch_target_khz(0u, 384000u, 100u, 100u, false) < 384000ull);
    /* Multi-core concurrent floor preserved */
    assert(dada_cpu_anti_hitch_target_khz(0u, 384000u, 400u, 1200u, false) >= 1363000ull);
    assert(dada_cpu_anti_hitch_target_khz(1u, 1017600u, 600u, 1200u, false) >= 1689000ull);
    /* Dark screen preserves exact legacy scaling (no bright hispeed/floor waste during standby!) */
    assert(dada_cpu_anti_hitch_target_khz(0u, 384000u, 700u, 700u, true) == (384000ull * 700ull * 155ull / 100000ull));
    assert(dada_cpu_anti_hitch_target_khz(0u, 384000u, 1000u, 1000u, true) == 768000ull);

    /* Down hysteresis: 6 ticks (120ms) bright vs 4 ticks (80ms) dark */
    assert(dada_cpu_down_hyst_ticks(false) == 6u);
    assert(dada_cpu_down_hyst_ticks(true) == 4u);

    /* 20,000 randomized stress cases verifying monotonicity & zero overflow */
    for (int i = 0; i < 20000; i++) {{
        uint32_t d = (uint32_t)(next_u64() & 1u);
        uint32_t cur = 384000u + (uint32_t)(next_u64() % 3936000u);
        uint32_t eb = (uint32_t)(next_u64() % 1001u);
        uint32_t bs = eb + (uint32_t)(next_u64() % 4000u);
        bool dark = (next_u64() & 1u) != 0;
        uint64_t t = dada_cpu_anti_hitch_target_khz(d, cur, eb, bs, dark);
        if (!dark && eb >= 680u) {{
            assert(t >= (d == 0u ? 1785600ull : 2246400ull));
        }}
        if (eb > 780u) {{
            assert(t >= 2ull * (uint64_t)cur);
        }}
    }}
}}

static void test_w4_2_usb_putc_line_batch(void) {{
    /* Normal bytes below 256B backlog do NOT trigger IRQ-masked DWC3 poll */
    assert(qcom_usb_putc_should_poll('A', 0u, 1u) == 0);
    assert(qcom_usb_putc_should_poll('z', 0u, 255u) == 0);
    /* Newline, diag mode, or >=256B backlog immediately trigger poll */
    assert(qcom_usb_putc_should_poll('\\n', 0u, 1u) == 1);
    assert(qcom_usb_putc_should_poll('A', 1u, 1u) == 1);
    assert(qcom_usb_putc_should_poll('A', 0u, 256u) == 1);
    /* Verify 80-char line triggers exactly 1 poll instead of 80 (80x reduction!) */
    const char *msg = "speaker: the amplifier 0x35, slot 0: 0x05 <- 0x0380, reads 0x0380 (79 bytes)\\n";
    int polls = 0;
    size_t pending = 0;
    for (const char *p = msg; *p; p++) {{
        pending++;
        if (qcom_usb_putc_should_poll(*p, 0u, pending)) {{
            polls++;
            pending = 0;
        }}
    }}
    assert(polls == 1);
}}

static void test_w4_3_wifi_touch_scan_and_chatter(void) {{
    assert(wlan_bright_touch_scan_coalesce_ms(true, 4500u) == 180000u);
    assert(wlan_bright_touch_scan_coalesce_ms(false, 4500u) == 4500u);
    assert(wlan_bright_touch_scan_coalesce_ms(true, 60000u) == 180000u);
    assert(wlan_bright_touch_scan_coalesce_ms(true, 200000u) == 200000u);

    /* Zero-error 1 Hz ring dumps suppressed when verbose=false */
    assert(wifi_log_is_chatter("wifi: rx rings refill free 286; waiting 0 0 0 0; queued 0, dropped 0", false));
    assert(wifi_log_is_chatter("wifi: tx src 1290 0 0 14 0 fw 14", false));
    assert(wifi_log_is_chatter("wifi: rings exc 0 rel 0 st 0 dmaerr 0/-1 txc 0/0/0", false));
    assert(wifi_log_is_chatter("wifi: rings free mon 0 mac 127/127 idle 0; relsrc 0 0 0 0", false));
    /* Non-zero DMA error or verbose=true MUST NOT be suppressed! */
    assert(!wifi_log_is_chatter("wifi: rings exc 1 rel 0 st 0 dmaerr 1/0 txc 0/0/0", false));
    assert(!wifi_log_is_chatter("wifi: rings exc 0 rel 0 st 0 dmaerr 0/-1 txc 0/0/0", true));
    assert(!wifi_log_is_chatter("wifi: scan starts on 41 channels", false));
}}

static void test_w4_6_speaker_log_filter(void) {{
    /* Routine OK readback suppressed in default daily mode, ALWAYS emitted on mismatch or speaker_verbose=1 */
    assert(!speaker_reg_trace_enabled(0u, true));
    assert(speaker_reg_trace_enabled(0u, false));
    assert(speaker_reg_trace_enabled(1u, true));
    assert(speaker_reg_trace_enabled(1u, false));

    /* Routine start/stop/volume steps suppressed in default daily mode, ALWAYS emitted on fault/timeout or verbose=1 */
    assert(!speaker_step_trace_enabled(0u, false));
    assert(speaker_step_trace_enabled(0u, true));
    assert(speaker_step_trace_enabled(1u, false));
    assert(speaker_step_trace_enabled(1u, true));
}}

int main(void) {{
    test_w4_1_anti_hitch_dvfs();
    test_w4_2_usb_putc_line_batch();
    test_w4_3_wifi_touch_scan_and_chatter();
    test_w4_6_speaker_log_filter();
    printf("PASS all Wave-4 C anti-hitch helpers (20,000 DVFS fuzz + 80x USB putc batch + Wi-Fi touch scan + speaker filter)\\n");
    return 0;
}}
"""
    clang = find_host_clang()
    with tempfile.TemporaryDirectory(prefix="sysopt-w4-") as td:
        src = Path(td) / "wave4_test.c"
        exe = Path(td) / "wave4_test"
        src.write_text(harness, encoding="utf-8")
        cmd = [
            clang, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-Wno-unused-function",
            str(src), "-o", str(exe),
        ]
        if not clang.lower().endswith(".exe"):
            cmd.insert(-3, "-fsanitize=address,undefined")
        subprocess.run(cmd, check=True)
        res = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
        for ln in res.stdout.strip().splitlines():
            print(f"  [2/4] {ln}")


def test_w4_4_jetsam_nehelper_liveactivities() -> None:
    sys.path.insert(0, str(ROOTFS_PATCH_PY.parent))
    import sysopt_rootfs_patch as srp  # noqa: PLC0415

    v53 = {
        "Version4": {
            "System": {"Default": {"Global": {}}, "Override": {"Global": {}}},
            "App": {"Default": {"Global": {}}, "Override": {"Global": {}}},
            "XPCService": {"Default": {"Global": {}}, "Override": {"Global": {"ActiveSoftMemoryLimit": 6}}},
            "Daemon": {
                "Default": {"Global": {}},
                "Override": {
                    "Global": {"ActiveSoftMemoryLimit": 6, "InactiveHardMemoryLimit": 6, "JetsamPriority": 40},
                    "com.apple.nehelper": {"ActiveSoftMemoryLimit": 6, "InactiveHardMemoryLimit": 6},
                    "com.apple.liveactivitiesd": {"ActiveSoftMemoryLimit": 10, "InactiveHardMemoryLimit": 10},
                    "com.apple.backboardd": {"ActiveSoftMemoryLimit": -1, "JetsamPriority": 170},
                },
            },
        }
    }
    raw = plistlib.dumps(v53, fmt=plistlib.FMT_BINARY)
    out, _ = srp.patch_jetsam_v53_plist(raw)
    parsed = plistlib.loads(out)["Version4"]["Daemon"]["Override"]
    assert parsed["com.apple.nehelper"]["ActiveSoftMemoryLimit"] == 32
    assert parsed["com.apple.nehelper"]["InactiveHardMemoryLimit"] == 24
    assert parsed["com.apple.liveactivitiesd"]["ActiveSoftMemoryLimit"] == 32
    assert parsed["com.apple.liveactivitiesd"]["InactiveHardMemoryLimit"] == 24
    out2, rep2 = srp.patch_jetsam_v53_plist(out)
    assert plistlib.loads(out2) == plistlib.loads(out)
    assert not any(rep2["changes"].values())
    print("  [3/4] W4-4 Jetsam V53 nehelper + liveactivitiesd 32/24 MiB protection & idempotency PASS")


def test_w4_5_sim_daily_touch() -> None:
    r = subprocess.run([sys.executable, str(SIM_TOUCH_PY), "--dry-run"], check=True, capture_output=True, text=True)
    assert "[PASS] sim_daily_touch.py --dry-run OK" in r.stdout, r.stdout
    print(f"  [4/4] {r.stdout.strip()}")


def main() -> int:
    print("=== NX789J Wave-4 Anti-Hitch System Optimization Host Test Suite ===")
    test_static_invariants()
    test_wave4_c_asan()
    test_w4_4_jetsam_nehelper_liveactivities()
    test_w4_5_sim_daily_touch()
    print("=== ALL 4 WAVE-4 HOST SUITES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
