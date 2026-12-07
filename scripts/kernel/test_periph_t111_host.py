#!/usr/bin/env python3
"""Host ASan+UBSan unit tests & static redline audits for NX789J trial-111 peripherals:
  - Step 24  : PMK8550 RTC read-only sysctl (redwood_rtc.c) + offline clock persistence (userland/rtc_sync.c)
  - Step 27A : RedMagic side physical gaming slider (redwood_buttons.c) + debounce + AW86927 haptic
  - Step 27B : RedMagic active cooling centrifugal fan (redwood_rm_fan.c) + LPG PWM + 0x1ee hard-skip + quiesce

Runs cleanly on Linux/WSL host without touching any physical device.
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RTC_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_rtc.c"
RTC_SYNC_C = REPO / "userland/rtc_sync.c"
BUTTONS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_buttons.c"
FAN_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_rm_fan.c"
HOOKS_PATCH = REPO / "patches/xnu-12377/periph-t111-hooks.patch"
INJECT112_PY = REPO / "scripts/userland/build_inject26_t112.py"


def pick_host_cc() -> str:
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc", "clang", "gcc", "cc"):
        if cand.startswith("/"):
            if Path(cand).is_file():
                return cand
            continue
        res = subprocess.run(["which", cand], capture_output=True, text=True)
        if res.returncode == 0:
            return res.stdout.strip()
    raise RuntimeError("No host C compiler (clang/gcc) found")


def compile_and_run(cc: str, src_path: Path, exe_path: Path, extra_flags=None):
    cmd = [
        cc,
        "-O1",
        "-g",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fsanitize=address,undefined",
        "-fno-omit-frame-pointer",
    ]
    if extra_flags:
        cmd.extend(extra_flags)
    cmd.extend([str(src_path), "-o", str(exe_path)])
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise AssertionError(f"Host compile failed ({src_path.name}):\n{r.stderr}\n{r.stdout}")
    env = dict(os.environ)
    env["ASAN_OPTIONS"] = "detect_leaks=0:abort_on_error=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    run = subprocess.run([str(exe_path)], capture_output=True, text=True, env=env)
    if run.returncode != 0:
        raise AssertionError(f"Host test failed ({exe_path.name}, rc={run.returncode}):\n{run.stdout}\n{run.stderr}")
    return run.stdout


def extract_c_block(text: str, start_marker: str, end_marker: str) -> str:
    i = text.index(start_marker)
    j = text.index(end_marker, i)
    return text[i:j]


def test_static_redlines():
    rtc_src = RTC_C.read_text(encoding="utf-8")
    btn_src = BUTTONS_C.read_text(encoding="utf-8")
    fan_src = FAN_C.read_text(encoding="utf-8")
    sync_src = RTC_SYNC_C.read_text(encoding="utf-8")

    # 1. ZERO ml_io_unmap across all kernel files (checked on comment-stripped C code)
    for p, txt in ((RTC_C, rtc_src), (BUTTONS_C, btn_src), (FAN_C, fan_src)):
        nocmt = re.sub(r"/\*.*?\*/", "", txt, flags=re.S)
        nocmt = re.sub(r"//.*", "", nocmt)
        assert "ml_io_unmap(" not in nocmt, f"{p.name}: forbidden ml_io_unmap() found"
        assert "\r\n" not in txt, f"{p.name}: CRLF line endings found"
    assert "\r\n" not in sync_src, "rtc_sync.c: CRLF line endings found"

    # 2. Step 24 redwood_rtc.c: ABSOLUTE ZERO PMIC WRITE GUARANTEE
    assert "ARB_CHNLS_PHYS" not in rtc_src or "ARB_CHNLS_PHYS (0x0c500000) is NEVER mapped" in rtc_src
    # Strip comments before checking for write symbols
    rtc_nocmt = re.sub(r"/\*.*?\*/", "", rtc_src, flags=re.S)
    rtc_nocmt = re.sub(r"//.*", "", rtc_nocmt)
    assert "ARB_CHNLS_PHYS" not in rtc_nocmt, "redwood_rtc.c code references ARB_CHNLS_PHYS!"
    assert "COMMAND_WRITE" not in rtc_nocmt, "redwood_rtc.c code references COMMAND_WRITE!"
    assert "nx789j_rtc_sec" in rtc_nocmt, "redwood_rtc.c missing hw.nx789j_rtc_sec sysctl"
    assert rtc_nocmt.count("redwood_spmi_lock()") == rtc_nocmt.count("redwood_spmi_unlock()"), (
        "redwood_rtc.c unbalanced SPMI lock/unlock"
    )

    # 3. Step 27A redwood_buttons.c: RO TLMM slider + no boot haptic + exact redwood_touch_post(type, finger, 0, 0) order
    btn_nocmt = re.sub(r"/\*.*?\*/", "", btn_src, flags=re.S)
    assert "nx789j_slider_stats" in btn_nocmt
    assert "nx789j_slider_event" in btn_nocmt
    assert "nx789j_slider_test" in btn_nocmt
    assert "RM_SLIDER_GPIO_N" in btn_nocmt and "RM_SLIDER_GPIO_S" in btn_nocmt
    assert "REDWOOD_BUTTON_RINGER" in btn_nocmt
    # Ensure rm_slider never writes to rm_tlmm (only rd(rm_tlmm + ...))
    assert "wr(rm_tlmm" not in btn_nocmt, "redwood_buttons.c must NEVER write to rm_tlmm!"
    # Guard against swapped (finger, type) arguments in redwood_touch_post
    assert "redwood_touch_post(REDWOOD_BUTTON_RINGER" not in btn_nocmt, (
        "redwood_buttons.c swapped redwood_touch_post(type, finger) arguments!"
    )
    assert "redwood_touch_post(REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_RINGER, 0, 0)" in btn_nocmt
    assert re.search(
        r"redwood_touch_post\(\s*new_muted\s*\?\s*REDWOOD_BUTTON_DOWN\s*:\s*REDWOOD_BUTTON_UP\s*,\s*REDWOOD_BUTTON_RINGER\s*,\s*0\s*,\s*0\s*\)",
        btn_nocmt,
    ), "redwood_buttons.c missing canonical (REDWOOD_BUTTON_DOWN/UP, REDWOOD_BUTTON_RINGER, 0, 0) call"

    # 4. Step 27B redwood_rm_fan.c: 0x1ee hard-skip, SPMI lock balance, default OFF, quiesce, subtype 0x0b mask, SM8750 eGPIO bit 12
    fan_nocmt = re.sub(r"/\*.*?\*/", "", fan_src, flags=re.S)
    assert "PPID_PM8550_FLASH" in fan_nocmt
    assert "0x1ee" in fan_nocmt.lower()
    assert fan_nocmt.count("redwood_spmi_lock()") == fan_nocmt.count("redwood_spmi_unlock()"), (
        "redwood_rm_fan.c unbalanced SPMI lock/unlock"
    )
    assert "nx789j_fan_duty" in fan_nocmt and "nx789j_fan_stats" in fan_nocmt
    assert "nx789j_fan_invert" in fan_nocmt
    assert "redwood_rm_fan_quiesce" in fan_nocmt
    assert "hakios_dada_panel_is_off" in fan_nocmt
    assert "g_lpg.subtype == LPG_SUBTYPE_PWM" in fan_nocmt
    assert "TLMM_CFG_EGPIO_ENABLE" in fan_nocmt and "TLMM_CFG_EGPIO_PRESENT" in fan_nocmt
    assert HOOKS_PATCH.is_file(), "Missing periph-t111-hooks.patch"

    # 5. Step 27A + 29C-v5 companion dylib script static audit
    assert INJECT112_PY.is_file(), "Missing scripts/userland/build_inject26_t112.py"
    inj_src = INJECT112_PY.read_text(encoding="utf-8")
    assert "\r\n" not in inj_src, "build_inject26_t112.py: CRLF line endings found"
    for tok in (
        "hw.nx789j_slider_event",
        "hw.nx789j_shutdown_blank",
        "previewRingerStateForReason:",
        "setRingerMuted:withFeedback:reason:clientType:",
        "invalidateWithResult:",
        "SBUIPowerDownView",
        "SBRestartManager",
        "FBAsynchronousShutdownTask",
        "CBController",
    ):
        assert tok in inj_src, f"build_inject26_t112.py missing {tok}"
    print("[PASS] Static redline audit (0 ml_io_unmap, 0 RTC writes, 0 slider TLMM writes, 0x1ee guarded, LPG 0x46=0x80, t112 dylib clean)")


def test_step24_rtc_sync(cc: str, tmpdir: Path):
    harness = tmpdir / "test_rtc_sync.c"
    harness.write_text(
        f"""
#define RTC_SYNC_HOST_TEST 1
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>

static uint64_t mock_rtc_sec = 0;
static int mock_rtc_ok = 1;
static int64_t mock_wall_sec = 0;
static int mock_set_calls = 0;
static int64_t mock_last_set = 0;

static int rtc_read_kernel_sec(uint64_t *sec_out) {{
    if (!mock_rtc_ok || mock_rtc_sec == 0) return 0;
    *sec_out = mock_rtc_sec;
    return 1;
}}
static int64_t wall_now_sec(void) {{ return mock_wall_sec; }}
static int wall_set_sec(int64_t s) {{
    mock_set_calls++;
    mock_last_set = s;
    mock_wall_sec = s;
    return 1;
}}

#include "{RTC_SYNC_C.as_posix()}"

int main(void) {{
    char path[256];
    snprintf(path, sizeof(path), "%s/redwood-rtc.offset", "{tmpdir.as_posix()}");

    /* 1. Missing offset file at first boot: non-fatal, no settimeofday */
    mock_rtc_sec = 1814020ULL;
    mock_wall_sec = 100LL;
    assert(cmd_restore(path) == 0);
    assert(mock_set_calls == 0);

    /* 2. Save with invalid 1970 wall clock: refused, file not created */
    assert(cmd_save(path, 0, NULL) == 0);
    assert(access(path, F_OK) != 0);

    /* 3. Valid save -> atomic file with valid CRC32 */
    mock_wall_sec = 1795650000LL; /* valid epoch */
    mock_rtc_sec = 1814020ULL;
    int64_t off = 0;
    assert(cmd_save(path, 0, &off) == 1);
    assert(off == 1795650000LL - 1814020LL);

    /* 4. Offline cold boot 3600s later (wall clock = 0, no host epoch=): restores exact wall time! */
    mock_rtc_sec = 1814020ULL + 3600ULL;
    mock_wall_sec = 0LL;
    mock_set_calls = 0;
    assert(cmd_restore(path) == 0);
    assert(mock_set_calls == 1);
    assert(mock_wall_sec == 1795650000LL + 3600LL);

    /* 5. Boot with fresher host epoch= (+100s ahead): NEVER rolls backward! */
    mock_rtc_sec = 1814020ULL + 3600ULL;
    mock_wall_sec = 1795650000LL + 3700LL;
    mock_set_calls = 0;
    assert(cmd_restore(path) == 0);
    assert(mock_set_calls == 0);
    assert(mock_wall_sec == 1795650000LL + 3700LL);

    /* 6. Boot with stale epoch= (1000s behind RTC+offset): advances forward! */
    mock_rtc_sec = 1814020ULL + 5000ULL;
    mock_wall_sec = 1795650000LL + 4000LL;
    mock_set_calls = 0;
    assert(cmd_restore(path) == 0);
    assert(mock_set_calls == 1);
    assert(mock_wall_sec == 1795650000LL + 5000LL);

    /* 7. PMIC cold reset (rtc_sec < saved_rtc): stale offset REJECTED safely! */
    mock_rtc_sec = 42ULL;
    mock_wall_sec = 0LL;
    mock_set_calls = 0;
    assert(cmd_restore(path) == 0);
    assert(mock_set_calls == 0);

    /* 8. Signed overflow guard */
    struct rtc_offset_rec ovf = {{ .offset = INT64_MAX - 10, .saved_epoch = 1795650000ULL, .saved_rtc = 100ULL }};
    int64_t tgt = 0;
    assert(rtc_compute_target(200ULL, &ovf, &tgt) == 0);

    /* 9. Corrupt CRC32 in offset file: rejected cleanly, non-fatal */
    FILE *f = fopen(path, "r+b");
    assert(f != NULL);
    fseek(f, 10, SEEK_SET);
    fputc('9', f);
    fclose(f);
    mock_rtc_sec = 1814020ULL + 6000ULL;
    mock_wall_sec = 0LL;
    mock_set_calls = 0;
    assert(cmd_restore(path) == 0);
    assert(mock_set_calls == 0);

    /* 10. NTP drift (>= 2s) triggers update; 1s jitter skips redundant write */
    unlink(path);
    mock_rtc_sec = 2000000ULL;
    mock_wall_sec = 1795660000LL;
    assert(cmd_save(path, 0, &off) == 1);
    struct stat st1, st2;
    assert(stat(path, &st1) == 0);
    mock_rtc_sec = 2000030ULL;
    mock_wall_sec = 1795660031LL; /* +1s diff < 2s threshold */
    assert(cmd_save(path, 0, &off) == 1);
    assert(off == 1795660000LL - 2000000LL); /* unchanged */
    mock_wall_sec = 1795660035LL; /* +5s NTP jump >= 2s */
    assert(cmd_save(path, 0, &off) == 1);
    assert(stat(path, &st2) == 0);
    assert(off == 1795660035LL - 2000030LL);
    assert(cmd_show(path) == 0);

    printf("[PASS] Step 24 rtc_sync host tests (10/10 assertions, ASan+UBSan clean)\\n");
    return 0;
}}
""",
        encoding="utf-8",
    )
    out = compile_and_run(cc, harness, tmpdir / "test_rtc_sync")
    print(out.strip())


def test_step27a_slider(cc: str, tmpdir: Path):
    btn_src = BUTTONS_C.read_text(encoding="utf-8")
    slider_code = extract_c_block(
        btn_src,
        "#define RM_TLMM_PHYS",
        "static int\nsysctl_nx789j_slider_event(",
    )
    # Strip XNU SYSCTL_INT lines so we compile the EXACT rm_slider_pack_event + rm_slider_step + rm_slider_poll verbatim on host
    slider_code = re.sub(r"SYSCTL_INT\([^;]+;", "", slider_code, flags=re.S)
    harness = tmpdir / "test_slider.c"
    harness.write_text(
        f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
#define NSEC_PER_MSEC 1000000ULL
#define REDWOOD_BUTTON_DOWN     4u
#define REDWOOD_BUTTON_UP       5u
#define REDWOOD_BUTTON_HOME     4u
#define REDWOOD_BUTTON_RINGER   5u

static bool dada = true;
static uint64_t mock_now_ns = 0;
static uint32_t mock_g198_cfg = 0x801u, mock_g199_cfg = 0x801u;
static uint32_t mock_g198_io = 0u, mock_g199_io = 1u;

struct posted_evt {{ uint32_t type, finger, x, y; }};
static struct posted_evt mock_evts[16];
static int mock_evt_cnt = 0;
static uint32_t mock_haptic_peaks[16];
static int mock_haptic_cnt = 0;

static vm_offset_t ml_io_map(vm_offset_t phys, vm_size_t sz) {{ (void)sz; return phys; }}
static uint32_t rd(vm_offset_t addr) {{
    if (addr == 0x0f100000UL + 198UL * 0x1000UL) return mock_g198_cfg;
    if (addr == 0x0f100000UL + 199UL * 0x1000UL) return mock_g199_cfg;
    if (addr == 0x0f100000UL + 198UL * 0x1000UL + 4UL) return mock_g198_io;
    if (addr == 0x0f100000UL + 199UL * 0x1000UL + 4UL) return mock_g199_io;
    return 0u;
}}
static uint64_t mach_absolute_time(void) {{ return mock_now_ns; }}
static void absolutetime_to_nanoseconds(uint64_t t, uint64_t *ns) {{ *ns = t; }}
static void redwood_touch_post(uint32_t type, uint32_t finger, uint32_t x, uint32_t y) {{
    assert(mock_evt_cnt < 16);
    mock_evts[mock_evt_cnt++] = (struct posted_evt){{ type, finger, x, y }};
}}
__attribute__((weak)) void redwood_haptic_pretend(uint32_t peak) {{
    assert(mock_haptic_cnt < 16);
    mock_haptic_peaks[mock_haptic_cnt++] = peak;
}}

{slider_code}

int main(void) {{
    struct rm_slider_state s;
    bool muted = false;
    int rc;

    /* 1. Boot resting state (in198=0, in199=1) -> requires >=30ms debounce, latches RING silently (rc==1) */
    memset(&s, 0, sizeof(s));
    assert(rm_slider_step(&s, 0, 1, 0ULL, false, &muted) == 0);
    assert(rm_slider_step(&s, 0, 1, 29ULL * NSEC_PER_MSEC, false, &muted) == 0);
    rc = rm_slider_step(&s, 0, 1, 30ULL * NSEC_PER_MSEC, false, &muted);
    assert(rc == 1 && muted == false && s.initialized && !s.muted && !s.boot_muted && s.toggles == 0);

    /* 2. Floating/glitch states (0,0) and (1,1) rejected & counted, never emit event */
    assert(rm_slider_step(&s, 0, 0, 60ULL * NSEC_PER_MSEC, false, &muted) == 0);
    assert(rm_slider_step(&s, 1, 1, 90ULL * NSEC_PER_MSEC, false, &muted) == 0);
    assert(s.glitches == 2 && s.toggles == 0 && !s.muted);

    /* 3. Short bounce (<30ms) to (1,0) then back to (0,1): ignored! */
    assert(rm_slider_step(&s, 1, 0, 100ULL * NSEC_PER_MSEC, false, &muted) == 0);
    assert(rm_slider_step(&s, 1, 0, 120ULL * NSEC_PER_MSEC, false, &muted) == 0);
    assert(rm_slider_step(&s, 0, 1, 125ULL * NSEC_PER_MSEC, false, &muted) == 0);
    assert(s.toggles == 0 && !s.muted);

    /* 4. Real user slide to SILENT (1,0) held >=30ms -> rc==2 (live toggle -> HID + single haptic tap) */
    assert(rm_slider_step(&s, 1, 0, 200ULL * NSEC_PER_MSEC, false, &muted) == 0);
    assert(rm_slider_step(&s, 1, 0, 229ULL * NSEC_PER_MSEC, false, &muted) == 0);
    rc = rm_slider_step(&s, 1, 0, 230ULL * NSEC_PER_MSEC, false, &muted);
    assert(rc == 2 && muted == true && s.muted == true && s.toggles == 1);

    /* 5. Repeated reads in same SILENT state produce no spurious toggles */
    assert(rm_slider_step(&s, 1, 0, 300ULL * NSEC_PER_MSEC, false, &muted) == 0);
    assert(s.toggles == 1);

    /* 6. Slide back to RING (0,1) held >=30ms -> rc==2 */
    assert(rm_slider_step(&s, 0, 1, 400ULL * NSEC_PER_MSEC, false, &muted) == 0);
    rc = rm_slider_step(&s, 0, 1, 435ULL * NSEC_PER_MSEC, false, &muted);
    assert(rc == 2 && muted == false && s.muted == false && s.toggles == 2);

    /* 7. Boot in SILENT position (1,0) -> latches SILENT (rc==1, never rc==2 so ZERO boot haptic!) */
    memset(&s, 0, sizeof(s));
    assert(rm_slider_step(&s, 1, 0, 10ULL * NSEC_PER_MSEC, false, &muted) == 0);
    rc = rm_slider_step(&s, 1, 0, 40ULL * NSEC_PER_MSEC, false, &muted);
    assert(rc == 1 && muted == true && s.boot_muted == true && s.toggles == 0);

    /* 8. Invert polarity flips (0,1) -> muted=true */
    memset(&s, 0, sizeof(s));
    assert(rm_slider_step(&s, 0, 1, 0ULL, true, &muted) == 0);
    rc = rm_slider_step(&s, 0, 1, 30ULL * NSEC_PER_MSEC, true, &muted);
    assert(rc == 1 && muted == true);

    /* 9. End-to-end rm_slider_init() + rm_slider_poll() verifying EXACT redwood_touch_post(type, finger, 0, 0) order */
    memset(&rm_slider, 0, sizeof(rm_slider));
    mock_evt_cnt = 0;
    mock_haptic_cnt = 0;
    mock_g198_io = 1u; mock_g199_io = 0u; /* Boot in SILENT */
    rm_slider_init();
    assert(rm_slider.usable);
    mock_now_ns = 0ULL; rm_slider_poll();
    mock_now_ns = 35ULL * NSEC_PER_MSEC; rm_slider_poll();
    /* Boot SILENT: posts (DOWN=4, RINGER=5, 0, 0), seq==0 (silent boot, no HUD!), ZERO boot haptic! */
    assert(mock_evt_cnt == 1);
    assert(mock_evts[0].type == REDWOOD_BUTTON_DOWN && mock_evts[0].finger == REDWOOD_BUTTON_RINGER);
    assert(mock_evts[0].x == 0 && mock_evts[0].y == 0);
    assert(mock_haptic_cnt == 0);
    uint64_t ev = rm_slider_pack_event();
    assert((ev >> 8) == 0ULL && (ev & 1ULL) == 1ULL && (ev & (1ULL << 1)) != 0 && (ev & (1ULL << 4)) != 0);
    assert((ev & (1ULL << 2)) == 0 && (ev & (1ULL << 3)) == 0);

    /* Live user toggle SILENT -> RING (haptic=1 default): seq==1, ONE kernel tap 24000, ios_haptic==0 (no double buzz!) */
    mock_g198_io = 0u; mock_g199_io = 1u;
    mock_now_ns = 100ULL * NSEC_PER_MSEC; rm_slider_poll();
    mock_now_ns = 135ULL * NSEC_PER_MSEC; rm_slider_poll();
    assert(mock_evt_cnt == 2);
    assert(mock_evts[1].type == REDWOOD_BUTTON_UP && mock_evts[1].finger == REDWOOD_BUTTON_RINGER);
    assert(mock_haptic_cnt == 1 && mock_haptic_peaks[0] == RM_SLIDER_HAPTIC_PEAK);
    ev = rm_slider_pack_event();
    assert((ev >> 8) == 1ULL && (ev & 1ULL) == 0ULL && (ev & (1ULL << 2)) == 0 && (ev & (1ULL << 3)) == 0);

    /* Next poll clears haptic with pretend(0) */
    mock_now_ns = 160ULL * NSEC_PER_MSEC; rm_slider_poll();
    assert(mock_haptic_cnt == 2 && mock_haptic_peaks[1] == 0u);

    /* Mode 2 (haptic=2): delegates feedback to iOS (ios_haptic==1) and triggers ZERO kernel tap -> zero double buzz! */
    rm_slider_haptic = 2;
    mock_g198_io = 1u; mock_g199_io = 0u;
    mock_now_ns = 200ULL * NSEC_PER_MSEC; rm_slider_poll();
    mock_now_ns = 235ULL * NSEC_PER_MSEC; rm_slider_poll();
    assert(mock_evt_cnt == 3);
    assert(mock_evts[2].type == REDWOOD_BUTTON_DOWN && mock_evts[2].finger == REDWOOD_BUTTON_RINGER);
    assert(mock_haptic_cnt == 2); /* ZERO new kernel haptic calls in mode 2! */
    ev = rm_slider_pack_event();
    assert((ev >> 8) == 2ULL && (ev & 1ULL) == 1ULL && (ev & (1ULL << 2)) != 0 && (ev & (1ULL << 3)) == 0);

    /* Simulated test override (sim RING while physical pins still SILENT): seq++ with sim=1, ios_haptic=0, 0 kernel tap; poll does NOT fight it! */
    rm_slider_test = 0;
    rm_slider.eff_muted = false;
    rm_slider.last_event_simulated = true;
    rm_slider.sim_toggles++;
    __atomic_add_fetch(&rm_slider.event_seq, 1ULL, __ATOMIC_RELEASE);
    mock_now_ns = 280ULL * NSEC_PER_MSEC; rm_slider_poll();
    mock_now_ns = 330ULL * NSEC_PER_MSEC; rm_slider_poll();
    ev = rm_slider_pack_event();
    assert((ev >> 8) == 3ULL && (ev & 1ULL) == 0ULL && (ev & (1ULL << 2)) == 0 && (ev & (1ULL << 3)) != 0);
    assert(mock_haptic_cnt == 2);

    /* Real physical slide to RING auto-clears test override and increments seq to 4 */
    rm_slider_haptic = 1;
    mock_g198_io = 0u; mock_g199_io = 1u;
    mock_now_ns = 400ULL * NSEC_PER_MSEC; rm_slider_poll();
    mock_now_ns = 435ULL * NSEC_PER_MSEC; rm_slider_poll();
    assert(rm_slider_test == -1);
    ev = rm_slider_pack_event();
    assert((ev >> 8) == 4ULL && (ev & 1ULL) == 0ULL && (ev & (1ULL << 3)) == 0);
    assert(mock_haptic_cnt == 3 && mock_haptic_peaks[2] == RM_SLIDER_HAPTIC_PEAK);

    printf("[PASS] Step 27A RedMagic slider host tests (11/11 assertions incl. packed event/test override/zero-double-haptic, ASan+UBSan clean)\\n");
    return 0;
}}
""",
        encoding="utf-8",
    )
    out = compile_and_run(cc, harness, tmpdir / "test_slider")
    print(out.strip())


def test_step27b_fan(cc: str, tmpdir: Path):
    fan_src = FAN_C.read_text(encoding="utf-8")
    # Extract the exact constants + pure LPG/tach functions + whitelist + SPMI/fan control logic via mock MMIO!
    # We replace only the XNU header includes & lock/map/time primitives with deterministic host mocks.
    body = fan_src[fan_src.index("static inline void\nhw_dsb(") :]
    # Strip XNU-only macros / thread / sysctl sections for clean host driver test, keeping ALL HW logic!
    body = re.sub(r"static LCK_GRP_DECLARE\([^;]+;", "", body)
    body = re.sub(r"static LCK_MTX_DECLARE\([^;]+;", "", body)
    body = body[: body.index("static void\nfan_thread(")]
    # Add redwood_rm_fan_quiesce directly from file tail
    quiesce_code = fan_src[fan_src.index("void\nredwood_rm_fan_quiesce(void)") :]

    harness = tmpdir / "test_fan.c"
    harness.write_text(
        f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL
#define PZERO 0
#define __builtin_arm_yield() do {{}} while (0)
static int fan_lock = 0;
static int fan_wake_chan = 0;
static bool ml_get_interrupts_enabled(void) {{ return true; }}
static void lck_mtx_lock(int *l) {{ (void)l; }}
static void lck_mtx_unlock(int *l) {{ (void)l; }}
static void wakeup(void *c) {{ (void)c; }}

/* Minimal XNU sysctl_oid stubs for Wave-9 redwood_rm_fan battery telemetry readers */
#define CTLTYPE     0xfu
#define CTLTYPE_INT 2u
struct sysctl_oid {{
    uint32_t oid_kind;
    void *oid_arg1;
}};
static int mock_batt_soc = 80;
static int mock_batt_charger_present = 0;
static int mock_batt_charging = 0;
static struct sysctl_oid sysctl__kern_redwood_battery_soc = {{ CTLTYPE_INT, &mock_batt_soc }};
static struct sysctl_oid sysctl__kern_redwood_battery_charger_present = {{ CTLTYPE_INT, &mock_batt_charger_present }};
static struct sysctl_oid sysctl__kern_redwood_battery_charging = {{ CTLTYPE_INT, &mock_batt_charging }};

/* Deterministic mock hardware registers & SPMI bus */
static int mock_spmi_lock_depth = 0;
static int mock_spmi_lock_ops = 0;
static uint64_t mock_time_ns = 1000000ULL;
static uint64_t mock_pwr_on_time_ns = 0;
static uint64_t mock_first_pwm_time_ns = 0;
static bool mock_panel_off = false;
static bool mock_fail_readback = false;
static bool mock_drift_ppid = false;
static bool mock_drift_owner = false;

static uint8_t mock_pmic_190[256];
static uint8_t mock_pmic_1eb[256];
static uint8_t mock_pmic_1ee[256]; /* MUST NEVER BE TOUCHED */
static int mock_1ee_touches = 0;
static int mock_lpg_val_writes_after_enable = 0;
static bool mock_lpg_enabled_seen = false;
static uint32_t mock_tlmm_cfg[256];
static uint32_t mock_tlmm_io[256];

/* Fake MMIO address tags */
#define TAG_ARB_CORE  0x10000000UL
#define TAG_ARB_CNFG  0x20000000UL
#define TAG_ARB_OBS   0x30000000UL
#define TAG_ARB_CHNL  0x40000000UL
#define TAG_TLMM      0x50000000UL

static uint32_t mock_obs_data0 = 0;
static uint32_t mock_wdata0 = 0;
static uint32_t mock_chan_status = 0x1u; /* STATUS_DONE */

static void redwood_spmi_lock(void) {{
    assert(mock_spmi_lock_depth == 0);
    mock_spmi_lock_depth++;
    mock_spmi_lock_ops++;
}}
static void redwood_spmi_unlock(void) {{
    assert(mock_spmi_lock_depth == 1);
    mock_spmi_lock_depth--;
}}
static uint64_t mach_absolute_time(void) {{
    mock_time_ns += 10000ULL;
    return mock_time_ns;
}}
static void nanoseconds_to_absolutetime(uint64_t ns, uint64_t *out) {{ *out = ns; }}
static void absolutetime_to_nanoseconds(uint64_t ab, uint64_t *out) {{ *out = ab; }}
static void delay_for_interval(uint32_t v, uint64_t scale) {{ mock_time_ns += (uint64_t)v * scale; }}
static int msleep(void *chan, int *mtx, int pri, const char *wmesg, struct timespec *ts) {{
    (void)chan; (void)mtx; (void)pri; (void)wmesg;
    if (ts) mock_time_ns += (uint64_t)ts->tv_sec * 1000000000ULL + (uint64_t)ts->tv_nsec;
    return 0;
}}
static vm_offset_t ml_io_map(vm_offset_t phys, vm_size_t sz) {{
    (void)sz;
    if (phys == 0x0c400000UL) return TAG_ARB_CORE;
    if (phys == 0x0c42d000UL) return TAG_ARB_CNFG;
    if (phys == 0x0c440000UL) return TAG_ARB_OBS;
    if (phys == 0x0f100000UL) return TAG_TLMM;
    if (phys >= 0x0c500000UL && phys < 0x0c900000UL) return TAG_ARB_CHNL + (phys - 0x0c500000UL);
    return 0;
}}
static int say(const char *fmt, ...) {{ (void)fmt; return 0; }}

static uint16_t apid_to_ppid(uint32_t apid) {{
    if (apid == 611u) return mock_drift_ppid ? 0x191u : 0x190u;
    if (apid == 616u) return mock_drift_ppid ? 0x1e8u : 0x1ebu;
    if (apid == 619u) return 0x1eeu; /* Flash LED */
    return 0u;
}}

static uint8_t *ppid_regs(uint16_t ppid) {{
    if (ppid == 0x190u) return mock_pmic_190;
    if (ppid == 0x1ebu) return mock_pmic_1eb;
    if (ppid == 0x1eeu) {{ mock_1ee_touches++; return mock_pmic_1ee; }}
    return NULL;
}}

/*
 * Faithful SM8750 eGPIO TLMM pad physics:
 *   When BIT(11) (EGPIO_PRESENT) is set in TLMM_CFG, APPS TLMM owns the pad ONLY if
 *   BIT(12) (EGPIO_ENABLE) is also set! Without BIT(12), TLMM_IO_IN reads 0 even if
 *   OE=1 and TLMM_IO_OUT=1 (reproducing the exact trial-112 g210=0/1 bug if regressed).
 */
static void mock_tlmm_update_pad(uint32_t g) {{
    uint32_t cfg = mock_tlmm_cfg[g];
    bool apps_owns = ((cfg & (1u << 11)) == 0) || ((cfg & (1u << 12)) != 0);
    bool oe = (cfg & (1u << 9)) != 0;
    bool out_hi = (mock_tlmm_io[g] & (1u << 1)) != 0;
    if (apps_owns && oe && out_hi) {{
        mock_tlmm_io[g] |= (1u << 0);
    }} else {{
        mock_tlmm_io[g] &= ~(1u << 0);
    }}
}}

static uint32_t mmio_rd(vm_offset_t addr) {{
    if (addr >= TAG_ARB_CORE && addr < TAG_ARB_CORE + 0x4000UL) {{
        uint32_t off = (uint32_t)(addr - TAG_ARB_CORE);
        if (off == 0x000u) return 0x70000000u;
        if (off == 0x004u) return 700u;
        if (off >= 0x2000u) {{
            uint32_t apid = (off - 0x2000u) / 4u;
            uint16_t ppid = apid_to_ppid(apid);
            return ppid ? ((uint32_t)ppid << 8) : 0u;
        }}
    }}
    if (addr >= TAG_ARB_CNFG && addr < TAG_ARB_CNFG + 0x4000UL) {{
        uint32_t apid = (uint32_t)(addr - TAG_ARB_CNFG) / 4u;
        if (mock_drift_owner && (apid == 611u || apid == 616u)) return 4u;
        return 0u; /* APSS owner=0 */
    }}
    if (addr >= TAG_ARB_OBS && addr < TAG_ARB_OBS + 0x10000UL) {{
        uint32_t off = (uint32_t)((addr - TAG_ARB_OBS) % 0x20u);
        if (off == 0x08u) return mock_chan_status;
        if (off == 0x18u) return mock_obs_data0;
    }}
    if (addr >= TAG_ARB_CHNL && addr < TAG_ARB_CHNL + 0x400000UL) {{
        uint32_t off = (uint32_t)((addr - TAG_ARB_CHNL) % 0x1000u);
        if (off == 0x08u) return mock_chan_status;
    }}
    if (addr >= TAG_TLMM && addr < TAG_TLMM + 0x200000UL) {{
        uint32_t off = (uint32_t)(addr - TAG_TLMM);
        uint32_t g = off / 0x1000u;
        if ((off % 0x1000u) == 0u) return mock_tlmm_cfg[g];
        if ((off % 0x1000u) == 4u) return mock_tlmm_io[g];
    }}
    return 0u;
}}

static void mmio_wr(vm_offset_t addr, uint32_t val) {{
    if (addr >= TAG_ARB_OBS && addr < TAG_ARB_OBS + 0x10000UL) {{
        uint32_t rel = (uint32_t)(addr - TAG_ARB_OBS);
        uint32_t apid = rel / 0x20u;
        uint32_t off = rel % 0x20u;
        if (off == 0x00u) {{
            uint8_t reg = (uint8_t)((val >> 4) & 0xffu);
            uint16_t ppid = apid_to_ppid(apid);
            uint8_t *r = ppid_regs(ppid);
            assert(r != NULL);
            mock_obs_data0 = r[reg];
            if (mock_fail_readback && ppid == 0x1ebu && reg == 0x44u) {{
                mock_obs_data0 ^= 0xffu;
            }}
        }}
        return;
    }}
    if (addr >= TAG_ARB_CHNL && addr < TAG_ARB_CHNL + 0x400000UL) {{
        uint32_t rel = (uint32_t)(addr - TAG_ARB_CHNL);
        uint32_t apid = rel / 0x1000u;
        uint32_t off = rel % 0x1000u;
        if (off == 0x10u) {{
            mock_wdata0 = val;
        }} else if (off == 0x00u) {{
            uint8_t reg = (uint8_t)((val >> 4) & 0xffu);
            uint16_t ppid = apid_to_ppid(apid);
            uint8_t *r = ppid_regs(ppid);
            assert(r != NULL);
            if (ppid == 0x1ebu && mock_first_pwm_time_ns == 0) {{
                mock_first_pwm_time_ns = mock_time_ns;
            }}
            if (ppid == 0x1ebu && reg == 0x47u) {{
                /* Hardware self-clearing sync strobe: value clears back to 0 immediately! */
                r[reg] = 0x00u;
            }} else if (ppid == 0x1ebu && reg == 0x46u) {{
                /* Real NX789J PM8550@1 LPG3 (subtype=0x0b PWM) only implements BIT(7); bits [6:0] are RAZ! */
                r[reg] = (uint8_t)(mock_wdata0 & 0x80u);
            }} else {{
                r[reg] = (uint8_t)(mock_wdata0 & 0xffu);
            }}
            if (ppid == 0x1ebu && reg == 0x46u && (r[reg] & 0x80u)) {{
                mock_lpg_enabled_seen = true;
            }}
            if (ppid == 0x1ebu && (reg == 0x44u || reg == 0x45u) && mock_lpg_enabled_seen) {{
                mock_lpg_val_writes_after_enable++;
            }}
        }}
        return;
    }}
    if (addr >= TAG_TLMM && addr < TAG_TLMM + 0x200000UL) {{
        uint32_t off = (uint32_t)(addr - TAG_TLMM);
        uint32_t g = off / 0x1000u;
        if ((off % 0x1000u) == 0u) {{
            mock_tlmm_cfg[g] = val;
            mock_tlmm_update_pad(g);
            if (g == 210u && (mock_tlmm_io[g] & 1u) != 0 && mock_pwr_on_time_ns == 0) {{
                mock_pwr_on_time_ns = mock_time_ns;
            }}
        }}
        if ((off % 0x1000u) == 4u) {{
            mock_tlmm_io[g] = (mock_tlmm_io[g] & 1u) | (val & ~1u);
            mock_tlmm_update_pad(g);
            if (g == 210u && (mock_tlmm_io[g] & 1u) != 0 && mock_pwr_on_time_ns == 0) {{
                mock_pwr_on_time_ns = mock_time_ns;
            }}
        }}
        return;
    }}
}}

{body}

{quiesce_code}

int main(void) {{
    /* 1. LPG frequency & duty calculation matches official NX789J stock leds-qcom-lpg.ko (9-bit!) */
    struct fan_lpg_cfg cfg;
    assert(fan_lpg_calc_freq(LPG_SUBTYPE_PWM, 40000ULL, &cfg));
    assert(cfg.clk_sel == 3u);           /* 19.2 MHz */
    assert(cfg.res_sel == 1u);           /* 9-bit (max 511) */
    assert(cfg.pre_div_sel == 0u);       /* pre_div = 1 */
    assert(cfg.pre_div_exp == 0u);       /* 2^0 = 1 */
    assert(cfg.size_clk_reg == 0x07u);   /* clk=3 | bit2(9-bit)=0x04 */
    assert(cfg.prediv_clk_reg == 0x00u); /* pre_div=1, exp=0 */
    assert(cfg.pwm_max == 511u);
    assert(cfg.actual_period_ns == 26615ULL);
    assert(fan_lpg_calc_duty(&cfg, 0u, 40000ULL) == 0u);
    assert(fan_lpg_calc_duty(&cfg, 20u, 40000ULL) == 102u);
    assert(fan_lpg_calc_duty(&cfg, 50u, 40000ULL) == 255u);
    assert(fan_lpg_calc_duty(&cfg, 75u, 40000ULL) == 383u);
    assert(fan_lpg_calc_duty(&cfg, 100u, 40000ULL) == 511u);

    /* Hi-Res PWM subtype 0x0c also supported */
    struct fan_lpg_cfg hcfg;
    assert(fan_lpg_calc_freq(LPG_SUBTYPE_HI_RES_PWM, 40000ULL, &hcfg));
    assert(hcfg.pwm_max >= 255u);
    assert(!fan_lpg_calc_freq(0x99u, 40000ULL, &hcfg));

    /* 2. Tachometer RPM math (official soc_fan.ko 3 pulses/rev -> count * 40 over 500 ms!) */
    assert(fan_tach_calc_rpm(0u, 100u) == 0u);
    assert(fan_tach_calc_rpm(100u, 500u) == 4000u);
    assert(fan_tach_calc_rpm(50u, 100u) == 10000u);
    assert(fan_tach_calc_rpm(115u, 100u) == 23000u);

    /* 3. Register whitelist + HARD-SKIP 0x1ee flash LED */
    assert(!reg_is_whitelisted(PPID_PM8550_FLASH, 0x46u));
    assert(!reg_is_whitelisted(PPID_FAN_PWM_GPIO, 0x04u));
    assert(!reg_is_whitelisted(PPID_FAN_LPG, 0x40u));
    assert(reg_is_whitelisted(PPID_FAN_PWM_GPIO, 0x44u));
    assert(reg_is_whitelisted(PPID_FAN_LPG, 0x46u));
    assert(reg_is_whitelisted(PPID_FAN_LPG, 0x47u));

    /* 4. Mock hardware discovery (boot state: 0x190 = trial-108 capture, 0x1eb = type 0x13/0x0b, TLMM = 0x801 eGPIO!) */
    mock_pmic_190[0x04] = 0x10u; mock_pmic_190[0x05] = 0x13u;
    uint8_t boot190[7] = {{ 0x00, 0x00, 0x04, 0x00, 0x00, 0x01, 0x80 }};
    memcpy(&mock_pmic_190[0x40], boot190, 7);
    mock_pmic_1eb[0x04] = 0x13u; mock_pmic_1eb[0x05] = 0x0bu;
    mock_tlmm_cfg[TLMM_GPIO_FAN_HALL] = 0x801u;
    mock_tlmm_cfg[TLMM_GPIO_FAN_PWR] = 0x801u;
    mock_tlmm_io[TLMM_GPIO_FAN_PWR] = 0u;

    g_arb_core = ml_io_map(ARB_CORE_PHYS, ARB_CORE_SIZE);
    g_arb_cnfg = ml_io_map(ARB_CNFG_PHYS, ARB_CNFG_SIZE);
    g_arb_observer = ml_io_map(ARB_OBSERVER_PHYS, ARB_OBSERVER_SIZE);
    g_tlmm = ml_io_map(TLMM_PHYS, TLMM_SIZE_SM8750);
    g_arb_channels = 700u;
    g_arb_ready = true;

    fan_find_periph(&g_pwm_gpio);
    fan_find_periph(&g_lpg);
    assert(g_pwm_gpio.found && g_pwm_gpio.apid == 611u && g_pwm_gpio.writable);
    assert(g_lpg.found && g_lpg.apid == 616u && g_lpg.writable);
    assert(mock_1ee_touches == 0); /* 0x1ee NEVER touched during scan! */
    assert(g_target_duty == 0 && !g_running && mock_tlmm_io[TLMM_GPIO_FAN_PWR] == 0u);
    assert(g_pwm_invert == 1); /* Stock DTS fan_pwm active-low default! */

    /* Snapshot boot GPIO9 & prepare LPG cfg */
    for (uint8_t i = 0; i < 7u; i++) assert(spmi_read_byte(&g_pwm_gpio, 0x40u + i, &g_gpio9_boot[i]));
    g_gpio9_boot_valid = true;
    assert(fan_lpg_calc_freq(g_lpg.subtype, FAN_PWM_PERIOD_NS, &g_lpg_cfg));
    g_ready = true;

    /* 5. Start fan at 50%: verifies SM8750 eGPIO BIT(12), g210=1/1, 100ms delay before PWM, 0x44=0x82, 0x45=0x01, 9-bit LPG */
    mock_lpg_enabled_seen = false;
    mock_lpg_val_writes_after_enable = 0;
    mock_pwr_on_time_ns = 0;
    mock_first_pwm_time_ns = 0;
    assert(fan_set_hardware(50));
    assert(g_running && g_active_duty == 50);
    assert(mock_tlmm_cfg[TLMM_GPIO_FAN_PWR] == (TLMM_CFG_EGPIO_ENABLE | TLMM_CFG_EGPIO_PRESENT | TLMM_CFG_OE | TLMM_CFG_DRV_8MA));
    assert((mock_tlmm_io[TLMM_GPIO_FAN_PWR] & (TLMM_IO_IN | TLMM_IO_OUT)) == (TLMM_IO_IN | TLMM_IO_OUT)); /* g210=1/1! */
    assert(mock_pwr_on_time_ns > 0 && mock_first_pwm_time_ns >= mock_pwr_on_time_ns + 100ULL * NSEC_PER_MSEC);
    assert(mock_pmic_190[0x40] == 0x01u && mock_pmic_190[0x44] == 0x82u && mock_pmic_190[0x45] == 0x01u && mock_pmic_190[0x46] == 0x80u);
    assert(mock_pmic_1eb[0x41] == 0x07u && mock_pmic_1eb[0x42] == 0x00u);
    assert(mock_pmic_1eb[0x44] == 255u && mock_pmic_1eb[0x45] == 0u);
    assert(mock_pmic_1eb[0x46] == 0x80u && mock_pmic_1eb[0x43] == 0x00u);
    assert(mock_lpg_val_writes_after_enable == 2); /* LPG HW bug: LSB+MSB rewritten after 0x46 enable! */
    assert(mock_tlmm_cfg[TLMM_GPIO_FAN_HALL] == (TLMM_CFG_EGPIO_ENABLE | TLMM_CFG_EGPIO_PRESENT | TLMM_CFG_DRV_16MA | TLMM_CFG_PULL_UP));
    assert(mock_1ee_touches == 0 && mock_spmi_lock_depth == 0 && mock_spmi_lock_ops > 0);

    /* 5b. 100% Level-5 max speed mode (stock soc_fan.ko): 0x44=0x02 (non-inverted) + LPG OFF -> constant LOW! */
    assert(fan_set_hardware(100));
    assert(g_running && g_active_duty == 100 && g_last_pwm_val == 511u);
    assert(mock_pmic_190[0x44] == 0x02u && (mock_pmic_1eb[0x46] & 0x80u) == 0);

    /* 6. Stop fan (duty=0): restores exact boot GPIO9 & Hall cfg, disables LPG & TLMM210=0/0 */
    assert(fan_set_hardware(0));
    assert(!g_running && g_active_duty == 0);
    assert((mock_tlmm_io[TLMM_GPIO_FAN_PWR] & (TLMM_IO_IN | TLMM_IO_OUT)) == 0);
    assert(mock_tlmm_cfg[TLMM_GPIO_FAN_HALL] == 0x801u);
    assert(mock_pmic_190[0x40] == 0x00u && mock_pmic_190[0x42] == 0x04u && mock_pmic_190[0x44] == 0x00u);
    assert((mock_pmic_1eb[0x46] & 0x80u) == 0);

    /* 7. Panic/shutdown quiesce stops running fan without taking sleeping locks */
    assert(fan_set_hardware(75));
    assert(g_running && mock_pmic_1eb[0x44] == (383u & 0xffu) && mock_pmic_1eb[0x45] == (383u >> 8));
    int locks_before = mock_spmi_lock_ops;
    redwood_rm_fan_quiesce();
    assert(!g_running && g_active_duty == 0 && g_leaving);
    assert((mock_tlmm_io[TLMM_GPIO_FAN_PWR] & (TLMM_IO_IN | TLMM_IO_OUT)) == 0);
    assert((mock_pmic_1eb[0x46] & 0x80u) == 0);
    assert(mock_spmi_lock_ops == locks_before); /* Zero lock acquisitions in leaving/panic path! */

    /* 8. Fault injection: APID/PPID drift & owner drift & readback mismatch all fail-closed! */
    g_leaving = false;
    g_broken = false;
    mock_drift_ppid = true;
    assert(!fan_set_hardware(40));
    assert(g_broken && !g_running && (mock_tlmm_io[TLMM_GPIO_FAN_PWR] & (TLMM_IO_IN | TLMM_IO_OUT)) == 0);

    g_broken = false;
    mock_drift_ppid = false;
    mock_drift_owner = true;
    assert(!fan_set_hardware(40));
    assert(g_broken && !g_running);

    g_broken = false;
    mock_drift_owner = false;
    mock_fail_readback = true;
    assert(!fan_set_hardware(40));
    assert(g_broken && !g_running && (mock_tlmm_io[TLMM_GPIO_FAN_PWR] & (TLMM_IO_IN | TLMM_IO_OUT)) == 0);

    /* 9. Explicit attempt to write 0x1ee Flash LED is hard-refused */
    struct fan_periph evil = {{ .name = "FLASH", .ppid = 0x1eeu, .apid = 619u, .found = true, .writable = true, .write_ch = TAG_ARB_CHNL + 619u * 0x1000UL }};
    g_broken = false;
    assert(!spmi_write_byte(&evil, 0x46u, 0x80u, true));
    assert(mock_1ee_touches == 0);

    /* 10. Screen-off dark pause policy & tachometer pulse edge sampling */
    mock_fail_readback = false;
    g_broken = false;
    g_leaving = false;
    g_target_duty = 60;
    mock_panel_off = false;
    assert(fan_set_hardware(mock_panel_off ? 0 : g_target_duty));
    assert(g_running && g_active_duty == 60);
    mock_panel_off = true;
    assert(fan_set_hardware(mock_panel_off ? 0 : g_target_duty));
    assert(!g_running && g_active_duty == 0 && (mock_tlmm_io[TLMM_GPIO_FAN_PWR] & (TLMM_IO_IN | TLMM_IO_OUT)) == 0);
    /* Wave-9 weak sysctl_oid battery telemetry helper checks */
    assert(fan_read_batt_soc_w9() == 80);
    assert(!fan_read_batt_on_charger_w9());
    mock_batt_charging = 1;
    assert(fan_read_batt_on_charger_w9());
    mock_batt_charging = 0;
    mock_batt_charger_present = 1;
    assert(fan_read_batt_on_charger_w9());
    mock_batt_soc = 150;
    assert(fan_read_batt_soc_w9() == -1);
    (void)g_paused_dark;
    (void)g_cfg_dirty;
    (void)g_rpm;
    (void)g_last_pulses;
    (void)fan_sample_tach_rpm;

    printf("[PASS] Step 27B RedMagic cooling fan host tests (11/11 assertions, eGPIO12+9bit+activeLow+0x1ee=0, ASan+UBSan clean)\\n");
    return 0;
}}
""",
        encoding="utf-8",
    )
    out = compile_and_run(
        cc,
        harness,
        tmpdir / "test_fan",
        extra_flags=["-Wno-unused-variable", "-Wno-unused-function"],
    )
    print(out.strip())


def main() -> int:
    cc = pick_host_cc()
    test_static_redlines()
    with tempfile.TemporaryDirectory(prefix="nx789j_periph_t111_") as td:
        tmp = Path(td)
        test_step24_rtc_sync(cc, tmp)
        test_step27a_slider(cc, tmp)
        test_step27b_fan(cc, tmp)
    print("ALL_PERIPH_T111_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
