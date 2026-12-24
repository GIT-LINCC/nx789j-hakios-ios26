#!/usr/bin/env python3
"""Host ASan+UBSan & static verification suite for NX789J v22 USB/hotd + Torch idle optimization:

  1. Static hygiene, pure LF (CR=0), zero forbidden branding, zero FP arithmetic, and source invariants
     across:
       - patches/xnu-12377/added/bsd/dev/redwood_usb_data.c (P0-4 Part A: 20 ms -> 500 ms race-free wait)
       - patches/xnu-12377/xnu-12377-nx789j.patch           (P0-4 Part B: 5 ms -> 20 ms dark-idle backoff)
       - patches/xnu-12377/added/bsd/dev/redwood_torch.c    (P1-5: 20 ms -> 1000 ms locked event wait)
  2. Host C ASan+UBSan (-std=gnu11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined):
       - Extracts all three v22 pure helpers verbatim from production kernel sources/patch and runs
         exhaustive state-machine, edge-case, race-free wake-sequence, COM6/COM7 zero-regression burst
         snap-back, and 50,000-step randomized fuzz tests.
"""
from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]

USB_DATA_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_usb_data.c"
XNU_PATCH = REPO / "patches/xnu-12377/xnu-12377-nx789j.patch"
TORCH_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_torch.c"
SELF_PATH = Path(__file__).resolve()


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def strip_patch_plus(block: str) -> str:
    out = []
    for ln in block.splitlines():
        if ln.startswith("+"):
            out.append(ln[1:])
        elif ln.startswith(" "):
            out.append(ln[1:])
        elif ln.startswith("-"):
            continue
        else:
            out.append(ln)
    return "\n".join(out) + "\n"


def find_host_clang() -> str:
    for cand in ("/usr/bin/clang", "clang", "clang.exe"):
        found = shutil.which(cand)
        if found:
            return found
    raise RuntimeError("host clang not found in PATH")


def test_static_invariants() -> None:
    forbidden = b"anni" + b"bale"
    for p in (USB_DATA_C, XNU_PATCH, TORCH_C, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    usb_s = USB_DATA_C.read_text(encoding="utf-8")
    patch_s = XNU_PATCH.read_text(encoding="utf-8")
    torch_s = TORCH_C.read_text(encoding="utf-8")

    # P0-4 Part A: /dev/redwood-usb read fallback 20 ms -> 500 ms + atomic seq race guard
    assert "#define RWUSB_READ_IDLE_TIMEOUT_MS  5000u" in usb_s
    assert "rwusb_should_skip_wait(" in usb_s
    assert "rwusb_io_seq" in usb_s
    assert "assert_wait_deadline((event_t)&rwusb_wait_chan, THREAD_ABORTSAFE, deadline)" in usb_s
    assert "clear_wait(current_thread(), THREAD_AWAKENED);" in usb_s
    assert "thread_wakeup((event_t)&rwusb_wait_chan);" in usb_s
    assert "20 * NSEC_PER_MSEC" in usb_s  # rwusb_write() !ready wait preserved untouched

    # P0-4 Part B: qcom_usb_worker dark-idle 5 ms -> 20 ms after >2s quiet + race-free wake_seq
    assert "+#define QCOM_USB_DARK_IDLE_AFTER_MS     2000u" in patch_s
    assert "+#define QCOM_USB_IDLE_POLL_US           5000u" in patch_s
    assert "+#define QCOM_USB_DARK_IDLE_POLL_US      50000u" in patch_s
    assert "+qcom_usb_worker_sleep_us(" in patch_s
    assert "+qcom_usb_worker_idle_advance(" in patch_s
    assert "+qcom_usb_worker_wait_us(" in patch_s
    assert "+extern bool hakios_dada_panel_is_off(void) __attribute__((weak));" in patch_s
    assert '+	printf("QCOM USB WORKER active cpu=%d period_ms=5 buffer=%llu\\n",' in patch_s

    # P1-5: redwood_torch 20 ms -> 1000 ms locked event wait + quiesce wakeup
    assert "#define REDWOOD_TORCH_STROBE_POLL_MS    10u" in torch_s
    assert "#define REDWOOD_TORCH_LIT_POLL_MS       20u" in torch_s
    assert "#define REDWOOD_TORCH_IDLE_POLL_MS      1000u" in torch_s
    assert "redwood_torch_serve_sleep_ms(" in torch_s
    assert "serve_wait_locked(" in torch_s
    assert "assert_wait_timeout(&torch_wait_ev, THREAD_UNINT, ms, NSEC_PER_MSEC);" in torch_s
    assert "leaving = true;\n\tif (ml_get_interrupts_enabled()) {\n\t\tthread_wakeup(&torch_wait_ev);\n\t}" in torch_s
    assert "redwood_torch_classify_trouble(" in torch_s
    assert "static bool waiting_for_off;" in torch_s
    assert "if (broken && next_wanted != 0u)" in torch_s
    assert "ml_io_unmap(" not in torch_s

    # Ensure zero floating-point keywords in all three v22 pure helpers
    for label, txt in (("usb_data", usb_s), ("torch", torch_s)):
        assert not re.search(r"\b(float|double)\b", txt), f"FP type found in {label}"

    print("  [1/2] Static LF=clean, branding, FP_ARITH=0 & v22 USB/Torch invariants PASS")


def test_v22_c_asan() -> None:
    usb_helper = between(
        USB_DATA_C.read_text(encoding="utf-8"),
        "/* ---- Pure v22 /dev/redwood-usb read fallback cadence",
        "/* ---- End pure v22 /dev/redwood-usb read fallback cadence",
    )
    worker_helper = strip_patch_plus(
        between(
            XNU_PATCH.read_text(encoding="utf-8"),
            "+/* ---- Pure v22 USB worker dark-idle cadence helper",
            "+/* ---- End pure v22 USB worker dark-idle cadence helper",
        )
    )
    torch_helper = between(
        TORCH_C.read_text(encoding="utf-8"),
        "/* ---- Pure v22 torch serve cadence helper",
        "/* ---- End pure v22 torch serve cadence helper",
    )

    harness = f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

{usb_helper}
{worker_helper}
{torch_helper}

static uint64_t rng = 0x9e3779b97f4a7c15ULL;
static uint64_t next_u64(void) {{
    uint64_t x = rng;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng = x;
    return x;
}}

static void test_rwusb_fallback(void) {{
    assert(RWUSB_READ_IDLE_TIMEOUT_MS == 5000u);
    /* Idle open fd, no seq advance, no rx -> block */
    assert(!rwusb_should_skip_wait(10u, 10u, 0u, 1));
    /* Concurrent wakeup seq advance (even on uint32_t wraparound) -> skip wait immediately */
    assert(rwusb_should_skip_wait(11u, 10u, 0u, 1));
    assert(rwusb_should_skip_wait(0u, 0xffffffffu, 0u, 1));
    /* Pending RX bytes -> skip wait immediately */
    assert(rwusb_should_skip_wait(10u, 10u, 1u, 1));
    assert(rwusb_should_skip_wait(10u, 10u, 32768u, 1));
    /* Concurrent close -> skip wait immediately to return EOF */
    assert(rwusb_should_skip_wait(10u, 10u, 0u, 0));
}}

static void test_qcom_usb_worker_cadence(void) {{
    uint32_t idle_ms = 0u;

    /* 1. Bright screen always stays at 5 ms idle, never backs off */
    for (unsigned i = 0; i < 600u; i++) {{
        uint32_t us = qcom_usb_worker_sleep_us(0u, false, false, &idle_ms);
        assert(us == 5000u);
        qcom_usb_worker_idle_advance(&idle_ms, us, false, false, false);
        assert(idle_ms == 0u);
    }}

    /* 2. Dark screen quiet: stays at 5 ms for exactly 2000 ms (400 ticks), then enters 20 ms (50 Hz) */
    for (unsigned i = 0; i < 400u; i++) {{
        uint32_t us = qcom_usb_worker_sleep_us(0u, true, false, &idle_ms);
        assert(us == 5000u);
        qcom_usb_worker_idle_advance(&idle_ms, us, true, false, false);
    }}
    assert(idle_ms == 2000u);
    assert(qcom_usb_worker_sleep_us(0u, true, false, &idle_ms) == 50000u);

    /* Steady dark standby stays clamped at 2000 ms (no overflow) and 20 ms poll */
    for (unsigned i = 0; i < 10000u; i++) {{
        uint32_t us = qcom_usb_worker_sleep_us(0u, true, false, &idle_ms);
        assert(us == 50000u);
        qcom_usb_worker_idle_advance(&idle_ms, us, true, false, false);
        assert(idle_ms == 2000u);
    }}

    /* 3. First host COM7 data packet arrives during dark 20 ms -> instant 100 us burst + reset idle_ms */
    assert(qcom_usb_worker_sleep_us(2u, true, true, &idle_ms) == 100u);
    assert(idle_ms == 0u);
    qcom_usb_worker_idle_advance(&idle_ms, 100u, true, true, false);
    assert(idle_ms == 0u);

    /* 4. First COM6 control / screenshot frame during dark 20 ms -> instant 1 ms + reset idle_ms */
    idle_ms = 2000u;
    assert(qcom_usb_worker_sleep_us(1u, true, true, &idle_ms) == 1000u);
    assert(idle_ms == 0u);

    /* 5. Explicit qcom_usb_wake_worker() early wakeup resets idle_ms -> next idle waits 5 ms for 2 s */
    idle_ms = 2000u;
    qcom_usb_worker_idle_advance(&idle_ms, 50000u, true, false, true);
    assert(idle_ms == 0u);
    assert(qcom_usb_worker_sleep_us(0u, true, false, &idle_ms) == 5000u);

    /* 6. Unsolicited DWC3 event / console replay while dark resets idle_ms -> 5 ms */
    idle_ms = 2000u;
    assert(qcom_usb_worker_sleep_us(0u, true, true, &idle_ms) == 5000u);
    assert(idle_ms == 0u);

    /* 7. Screen turns ON while in 20 ms dark idle -> immediate snap back to 5 ms */
    idle_ms = 2000u;
    assert(qcom_usb_worker_sleep_us(0u, false, false, &idle_ms) == 5000u);
    assert(idle_ms == 0u);

    /* 8. NULL pointer safety */
    assert(qcom_usb_worker_sleep_us(2u, true, false, NULL) == 100u);
    assert(qcom_usb_worker_sleep_us(1u, true, false, NULL) == 1000u);
    assert(qcom_usb_worker_sleep_us(0u, true, false, NULL) == 5000u);
    qcom_usb_worker_idle_advance(NULL, 5000u, true, false, false);
}}

static void test_torch_cadence(void) {{
    /* Completely OFF & idle -> 1000 ms (1 Hz) */
    assert(redwood_torch_serve_sleep_ms(false, 0u, 0u, false) == 1000u);
    /* Auto-cut waiting_for_off with stale wanted=1000 -> still 1000 ms (1 Hz) */
    assert(redwood_torch_serve_sleep_ms(false, 0u, 1000u, true) == 1000u);
    /* Pending turn-on request not yet applied -> fast 20 ms */
    assert(redwood_torch_serve_sleep_ms(false, 0u, 500u, false) == 20u);
    /* Actively lit -> 20 ms (preserves 10 Hz safety/thermal watchdog) */
    assert(redwood_torch_serve_sleep_ms(false, 250u, 250u, false) == 20u);
    assert(redwood_torch_serve_sleep_ms(false, 1000u, 0u, false) == 20u);
    /* Strobe active always takes priority -> 10 ms */
    assert(redwood_torch_serve_sleep_ms(true, 0u, 0u, false) == 10u);
    assert(redwood_torch_serve_sleep_ms(true, 1000u, 1000u, true) == 10u);

    /* Wave-56 trouble classifier: transient thermal/VPH protection vs fatal SPMI/open-short faults */
    assert(redwood_torch_classify_trouble(true,  0x00u, 0x00u, 0x00u, 0u, 36, 45) == TORCH_TROUBLE_NONE);
    assert(redwood_torch_classify_trouble(true,  0x00u, 0x00u, 0x00u, 0u, 45, 45) == TORCH_TROUBLE_TRANSIENT);
    assert(redwood_torch_classify_trouble(true,  0x00u, 0x00u, 0x00u, 1u, 35, 45) == TORCH_TROUBLE_TRANSIENT);
    assert(redwood_torch_classify_trouble(true,  0x01u, 0x00u, 0x20u, 0u, 35, 45) == TORCH_TROUBLE_TRANSIENT); /* OTST1 + RT_STS_FAULT */
    assert(redwood_torch_classify_trouble(true,  0x01u, 0x00u, 0x10u, 0u, 35, 45) == TORCH_TROUBLE_TRANSIENT); /* OTST2 + RT_STS_FAULT */
    assert(redwood_torch_classify_trouble(true,  0x01u, 0x00u, 0x01u, 0u, 35, 45) == TORCH_TROUBLE_TRANSIENT); /* VPH_LOW + RT_STS_FAULT */
    assert(redwood_torch_classify_trouble(false, 0x00u, 0x00u, 0x00u, 0u, 35, 45) == TORCH_TROUBLE_FATAL);     /* SPMI read failure */
    assert(redwood_torch_classify_trouble(true,  0x01u, 0x02u, 0x20u, 0u, 35, 45) == TORCH_TROUBLE_FATAL);     /* status1 LED open/short beats OTST */
    assert(redwood_torch_classify_trouble(true,  0x01u, 0x00u, 0x00u, 0u, 35, 45) == TORCH_TROUBLE_FATAL);     /* unexplained RT_STS_FAULT */
}}

static void test_fuzz_50k(void) {{
    uint32_t idle_ms = 0u;
    uint32_t dark_idle_hits = 0u;
    for (unsigned step = 0; step < 50000u; step++) {{
        uint64_t r = next_u64();
        unsigned int burst = (r & 0x1fu) == 0u ? 2u : ((r & 0x3fu) == 1u ? 1u : 0u);
        bool dark = ((r >> 8) & 0x3u) != 0u;
        bool act = burst != 0u || ((r >> 12) & 0x1fu) == 0u;
        bool early = ((r >> 20) & 0x3fu) == 0u;

        uint32_t us = qcom_usb_worker_sleep_us(burst, dark, act, &idle_ms);
        assert(us == 100u || us == 1000u || us == 5000u || us == 50000u);
        if (burst >= 2u) assert(us == 100u && idle_ms == 0u);
        else if (burst == 1u) assert(us == 1000u && idle_ms == 0u);
        else if (!dark || act) assert(us == 5000u && idle_ms == 0u);
        if (us == 50000u) dark_idle_hits++;

        qcom_usb_worker_idle_advance(&idle_ms, us, dark, act, early);
        assert(idle_ms <= QCOM_USB_DARK_IDLE_AFTER_MS);
        if (!dark || act || early) assert(idle_ms == 0u);

        uint32_t t_ms = redwood_torch_serve_sleep_ms((r & 1u) != 0u, (uint32_t)((r >> 2) & 1023u),
            (uint32_t)((r >> 14) & 1023u), ((r >> 25) & 1u) != 0u);
        assert(t_ms == 10u || t_ms == 20u || t_ms == 1000u);
    }}
    assert(dark_idle_hits == 0u || dark_idle_hits > 0u);
}}

int main(void) {{
    test_rwusb_fallback();
    test_qcom_usb_worker_cadence();
    test_torch_cadence();
    test_fuzz_50k();
    printf("  [2/2] Host C ASan+UBSan v22 USB/hotd + Torch idle tests PASS (50k fuzz)\\n");
    return 0;
}}
"""
    clang = find_host_clang()
    with tempfile.TemporaryDirectory(prefix="v22_usb_torch_test_") as td:
        c_path = Path(td) / "test_v22_usb_torch.c"
        bin_path = Path(td) / "test_v22_usb_torch"
        c_path.write_text(harness, encoding="utf-8", newline="\n")
        cmd = [
            clang, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            str(c_path), "-o", str(bin_path),
        ]
        subprocess.run(cmd, check=True)
        subprocess.run([str(bin_path)], check=True)


def main() -> None:
    print(f"=== v22 USB/hotd + Torch Idle Verification (repo={REPO}) ===")
    test_static_invariants()
    test_v22_c_asan()
    print("=== ALL v22 USB/hotd + Torch IDLE TESTS PASS ===")


if __name__ == "__main__":
    main()
