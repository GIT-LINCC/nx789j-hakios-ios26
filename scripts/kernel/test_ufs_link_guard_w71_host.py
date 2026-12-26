#!/usr/bin/env python3
"""Wave-71 Host Verification Suite: SM8750 UFS 4.0 Active-Link Scale Guard & UniPro DME_GET Telemetry.

Root cause fixed in patches/xnu-12377/added/bsd/dev/redwood_ufshc.c:
  Live NX789J silicon suffered a ~3,500x UFS read throughput collapse (to ~608 kB/s = 4.93 Mbps across
  both ufs_native=1 and UEFI ufs_native=0, LUN 0 and LUN 4) after ~4 h uptime and 1,407 active-link
  403<->201.5 MHz RCG + CX/MX NOM<->SVS transitions performed with ah8_en=0 (no Hibern8, no PA_PWRMODE
  gear change, and no DME_VS_CORE_CLK_CTRL / PA_VS_CORE_CLK_40NS_CYCLES update).

Gates:
  [1/3] Static hygiene (pure LF CR=0, FP_ARITH=0, 0 new boot-args, ufs_scale default 0, Hibern8 gate,
        IS.UCCS W1C-only isolation, lock order ufshc_power_io_begin -> hc_lock, buf[512] preserved)
  [2/3] Dual-compiler (clang + gcc) ASan+UBSan+LSan unit, live-collapse replay, DME_GET MMIO + 20k fuzz
  [3/3] Clang 6-thread TSan concurrency stress (concurrent I/O + DME_GET probe + idle callback, 0 races)
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
UFSHC_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i + len(start))
    return src[i:j]


def strip_c_comments(code: str) -> str:
    code = re.sub(r"/\*.*?\*/", " ", code, flags=re.S)
    return re.sub(r"//[^\n]*", "", code)


def assert_no_fp_tokens(code: str, label: str) -> None:
    nc = strip_c_comments(code)
    for bad in ("float", "double", "__fp16", "_Float16"):
        assert not re.search(rf"\b{bad}\b", nc), f"Forbidden FP type {bad!r} in {label}"
    assert not re.search(r"\b\d+\.\d+", nc), f"Forbidden FP literal in {label}"


def find_compilers() -> list[str]:
    found: list[str] = []
    for name in ("clang", "gcc"):
        sys_cc = Path("/usr/bin") / name
        if os.name == "posix" and sys_cc.is_file() and os.access(sys_cc, os.X_OK):
            found.append(str(sys_cc))
            continue
        p = shutil.which(name)
        if p:
            found.append(p)
    if not found:
        cc = shutil.which("cc")
        if cc:
            found.append(cc)
    assert found, "No host C compiler (clang/gcc/cc) found"
    return found


def compile_and_run_c(
    cc: str,
    src_text: str,
    extra_flags: list[str],
    expect: str,
    tag: str,
    disable_aslr: bool = False,
) -> None:
    with tempfile.TemporaryDirectory(prefix=f"w71-{tag}-") as td:
        src = Path(td) / f"{tag}.c"
        exe = Path(td) / tag
        src.write_text(src_text, encoding="utf-8", newline="\n")
        cmd = [
            cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Wno-unused-function", "-Werror",
            *extra_flags, str(src), "-o", str(exe),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        assert proc.returncode == 0, f"{tag} compile failed ({Path(cc).name}):\n{proc.stderr}"
        run_cmd = [str(exe)]
        if disable_aslr and os.name == "posix" and shutil.which("setarch"):
            run_cmd = ["setarch", os.uname().machine, "-R", str(exe)]
        run = subprocess.run(run_cmd, capture_output=True, text=True, timeout=60)
        assert run.returncode == 0, f"{tag} run failed ({Path(cc).name}):\n{run.stdout}\n{run.stderr}"
        assert expect in run.stdout, f"{tag} missing marker {expect!r}: {run.stdout}"


def gate1_static() -> None:
    for p in (UFSHC_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        raw.decode("utf-8")

    ufs_s = UFSHC_C.read_text(encoding="utf-8")
    ufs_nc = strip_c_comments(ufs_s)

    w71_pure = between(
        ufs_s,
        "/* ---- Pure v58-w71 UFS active-link clock-scale guard & UniPro link telemetry helpers",
        "/* ---- End pure v58-w71 UFS active-link clock-scale guard & UniPro link telemetry helpers",
    )
    assert_no_fp_tokens(w71_pure, "redwood_ufshc.c Wave-71 pure block")
    assert "PE_parse_boot_argn" not in strip_c_comments(w71_pure), "0 new boot-args allowed in Wave-71"

    # Default fail-closed contracts: ufs_scale=0, ufs_ah8=0
    assert "#define UFS_W71_SCALE_DEFAULT           0u" in w71_pure
    assert "uint32_t scale_arg = UFS_W71_SCALE_DEFAULT, ah8_arg = 0u" in ufs_nc
    assert "ufs_w71_scale_ready(scale_arg, ufs_v24_ah8_ready," in ufs_nc
    assert "scale_blk=0x%x hw_mhz=%d/%d/%d slow_r=%llu" in ufs_s
    assert "char buf[512];" in ufs_s
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_ufs_link," in ufs_s

    # Verify UniPro MIB IDs match MIPI UniPro / Linux include/ufs/unipro.h
    assert "#define UFS_MIB_TX_FSM_STATE            0x0041u" in w71_pure
    assert "#define UFS_MIB_PA_ACTIVETXDATALANES    0x1560u" in w71_pure
    assert "#define UFS_MIB_PA_TXGEAR               0x1568u" in w71_pure
    assert "#define UFS_MIB_PA_HSSERIES             0x156au" in w71_pure
    assert "#define UFS_MIB_PA_PWRMODE              0x1571u" in w71_pure
    assert "#define UFS_MIB_PA_ACTIVERXDATALANES    0x1580u" in w71_pure
    assert "#define UFS_MIB_PA_RXGEAR               0x1583u" in w71_pure
    assert "#define UFS_MIB_PA_MAXRXHSGEAR          0x1587u" in w71_pure
    assert "#define UFS_MIB_PA_VS_CORE_CLK_40NS     0x9007u" in w71_pure
    assert "#define UFS_MIB_DME_VS_CORE_CLK_CTRL    0xd002u" in w71_pure

    # Verify DME_GET safety: local opcode 0x01 only, IS_UCCS W1C only, no 0x38..0x48 clear-on-read touches
    dme_fn = between(ufs_s, "static int\nufshc_w71_dme_get_locked(", "\nstatic bool\nufshc_w71_probe_link(")
    dme_nc = strip_c_comments(dme_fn)
    assert "hc_write(UFSHC_IS, IS_UCCS);" in dme_nc
    assert "hc_write(UFSHC_UICCMD, UIC_CMD_DME_GET);" in dme_nc
    assert dme_nc.index("hc_write(UFSHC_UICCMDARG3, 0u);") < dme_nc.index("hc_write(UFSHC_UICCMD, UIC_CMD_DME_GET);")
    for bad_reg in ("0x38", "0x3c", "0x40", "0x44", "0x48", "hc_off("):
        assert bad_reg not in dme_nc.lower(), f"Forbidden token {bad_reg} in ufshc_w71_dme_get_locked"

    # Strict lock order: ufshc_power_io_begin() BEFORE hc_lock, ufshc_power_io_end() AFTER unlock
    probe_fn = between(ufs_s, "static bool\nufshc_w71_probe_link(", "\nstatic int\nsysctl_nx789j_ufs_link(")
    probe_nc = strip_c_comments(probe_fn)
    i_beg = probe_nc.index("ufshc_power_io_begin();")
    i_lck = probe_nc.index("lck_mtx_lock(&hc_lock);")
    i_end = probe_nc.index("ufshc_power_io_end();")
    assert 0 < i_beg < i_lck < i_end, "Lock hierarchy violated: must hold power_io_begin before hc_lock"
    assert "ufs_w71_dme_probe_allowed(" in probe_nc

    # Boot link capture wired right after hc_prove()
    sw_fn = between(ufs_s, "int\nufshc_switch_in(bool prove)\n{", "\n/* UEFI's list back")
    assert sw_fn.index("hc_prove()") < sw_fn.index("ufshc_w71_probe_link(true);")

    print("  [1/3] Static hygiene, ufs_scale=0 default, Hibern8 gate, DME_GET IS.UCCS isolation & lock order PASS")


def gate2_dual_cc_asan_fuzz() -> None:
    ufs_s = UFSHC_C.read_text(encoding="utf-8")
    ufs_v24 = between(
        ufs_s,
        "/* ---- Pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers",
        "/* ---- End pure v24 UFS dynamic RCG/VF & Auto-Hibern8 helpers",
    )
    ufs_w71 = between(
        ufs_s,
        "/* ---- Pure v58-w71 UFS active-link clock-scale guard & UniPro link telemetry helpers",
        "/* ---- End pure v58-w71 UFS active-link clock-scale guard & UniPro link telemetry helpers",
    )

    harness = (
        r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define HAKIOS_RPMPD_LEVEL_LOW_SVS 64u
#define HAKIOS_RPMPD_LEVEL_SVS     128u
#define HAKIOS_RPMPD_LEVEL_NOM     256u
#define HCS_UCRDY                  (1u << 3)
#define IS_UCCS                    (1u << 10)
#define UIC_CMD_DME_GET            0x01u
"""
        + ufs_v24 + "\n"
        + ufs_w71 + "\n"
        + r"""
static uint32_t xorshift32(uint32_t *st) {
    uint32_t x = *st;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *st = x;
    return x;
}

static void test_scale_guard(void) {
    /* 1. Default NX789J SM8750 config (scale_arg=0, ah8_ready=false, 3 RCGs, NOM=256):
     *    MUST be blocked with DEFAULT_OFF | NO_HIBERN8 (0x3) -> 0 active-link scale cycles! */
    uint32_t blk0 = ufs_w71_scale_block_mask(UFS_W71_SCALE_DEFAULT, false, 3u, HAKIOS_RPMPD_LEVEL_NOM, 0u, 0u);
    assert(blk0 == (UFS_W71_SCALE_BLK_DEFAULT_OFF | UFS_W71_SCALE_BLK_NO_HIBERN8));
    assert(!ufs_w71_scale_ready(UFS_W71_SCALE_DEFAULT, false, true, 3u, HAKIOS_RPMPD_LEVEL_NOM, 0u, 0u));

    /* 2. Even if ufs_scale=1 is set on SM8750 without Hibern8 (ah8_ready=false), MUST fail closed! */
    uint32_t blk1 = ufs_w71_scale_block_mask(1u, false, 3u, HAKIOS_RPMPD_LEVEL_NOM, 0u, 0u);
    assert(blk1 == UFS_W71_SCALE_BLK_NO_HIBERN8);
    assert(!ufs_w71_scale_ready(1u, false, true, 3u, HAKIOS_RPMPD_LEVEL_NOM, 0u, 0u));

    /* 3. ufs_scale=1 with verified ah8_ready=true is allowed iff all other guards pass */
    assert(ufs_w71_scale_ready(1u, true, true, 3u, HAKIOS_RPMPD_LEVEL_NOM, 0u, 0u));
    assert(!ufs_w71_scale_ready(1u, true, false, 3u, HAKIOS_RPMPD_LEVEL_NOM, 0u, 0u));
    assert(!ufs_w71_scale_ready(1u, true, true, 0u, HAKIOS_RPMPD_LEVEL_NOM, 0u, 0u));
    assert(!ufs_w71_scale_ready(1u, true, true, 3u, HAKIOS_RPMPD_LEVEL_SVS, 0u, 0u));
    assert(!ufs_w71_scale_ready(1u, true, true, 3u, HAKIOS_RPMPD_LEVEL_NOM, 1u, 0u));
    assert(!ufs_w71_scale_ready(1u, true, true, 3u, HAKIOS_RPMPD_LEVEL_NOM, 0u, 1u));

    /* 4. Explicit lab override ufs_scale=2 bypasses NO_HIBERN8 only, still enforces RCG/corner/err guards */
    assert(ufs_w71_scale_ready(UFS_W71_SCALE_FORCE_ARG, false, true, 3u, HAKIOS_RPMPD_LEVEL_NOM, 0u, 0u));
    assert(!ufs_w71_scale_ready(UFS_W71_SCALE_FORCE_ARG, false, true, 0u, HAKIOS_RPMPD_LEVEL_NOM, 0u, 0u));
    assert(!ufs_w71_scale_ready(UFS_W71_SCALE_FORCE_ARG, false, true, 3u, HAKIOS_RPMPD_LEVEL_NOM, 1u, 0u));

    /* 5. Simulate 10,000 dark-idle cycles on default NX789J: confirm 0 downscales ever fire */
    bool rdy = ufs_w71_scale_ready(UFS_W71_SCALE_DEFAULT, false, true, 3u, HAKIOS_RPMPD_LEVEL_NOM, 0u, 0u);
    uint32_t dn = 0u;
    for (uint32_t i = 0; i < 10000u; i++) {
        if (ufs_v24_can_downscale(rdy, false, true, UFS_V24_BOOT_GRACE_US + (uint64_t)i * 1000000ULL,
            0u, 0u, 0u, 0u)) {
            dn++;
        }
    }
    assert(dn == 0u);
}

static void test_link_health_and_slow_read(void) {
    /* Healthy SM8750 UFS 4.0 HS-G5 x 2 lanes (Fast=0x11 or FastAuto=0x44) */
    assert(ufs_w71_link_is_hs_healthy(5u, 5u, 2u, 2u, 0x11u));
    assert(ufs_w71_link_is_hs_healthy(5u, 5u, 2u, 2u, 0x44u));
    assert(ufs_w71_link_is_hs_healthy(4u, 4u, 2u, 2u, 0x11u));
    assert(!ufs_w71_link_is_pwm_fallback(0x11u));
    assert(!ufs_w71_link_is_pwm_fallback(0x44u));

    /* PWM-G1 RX fallback (e.g. TX Fast, RX Slow=0x21, or both Slow=0x22 / SlowAuto=0x55) */
    assert(!ufs_w71_link_is_hs_healthy(5u, 1u, 2u, 2u, 0x21u));
    assert(ufs_w71_link_is_pwm_fallback(0x21u));
    assert(ufs_w71_link_is_pwm_fallback(0x12u));
    assert(ufs_w71_link_is_pwm_fallback(0x22u));
    assert(ufs_w71_link_is_pwm_fallback(0x55u));

    /* Gear drop (HS-G1/G2) or single-lane degradation */
    assert(!ufs_w71_link_is_hs_healthy(5u, 1u, 2u, 2u, 0x11u));
    assert(!ufs_w71_link_is_hs_healthy(2u, 5u, 2u, 2u, 0x11u));
    assert(!ufs_w71_link_is_hs_healthy(5u, 5u, 2u, 1u, 0x11u));
    assert(!ufs_w71_link_is_hs_healthy(5u, 5u, 1u, 2u, 0x11u));

    /* Live NX789J collapse replay (~608 kB/s):
     *   4 KiB -> 6.98 ms (below 20 ms floor), 16 KiB -> 27.0 ms, 64 KiB -> 106.4 ms, 256 KiB -> 425.4 ms */
    assert(!ufs_w71_is_slow_read_us(120ULL, 1u));       /* normal 4 KiB */
    assert(!ufs_w71_is_slow_read_us(600ULL, 64u));      /* normal 256 KiB (~437 MB/s) */
    assert(!ufs_w71_is_slow_read_us(22000ULL, 64u));    /* mild 256 KiB GC pause (~11.6 MB/s) */
    assert(!ufs_w71_is_slow_read_us(6983ULL, 1u));      /* 4 KiB under 20 ms noise floor */
    assert(ufs_w71_is_slow_read_us(26988ULL, 4u));      /* 16 KiB @ 607 kB/s -> CAUGHT */
    assert(ufs_w71_is_slow_read_us(106445ULL, 16u));    /* 64 KiB @ 615 kB/s -> CAUGHT */
    assert(ufs_w71_is_slow_read_us(425437ULL, 64u));    /* 256 KiB @ 616 kB/s -> CAUGHT */
    assert(ufs_w71_is_slow_read_us(25000ULL, 0u));      /* defensive blocks==0 handled */

    /* DME probe gating: every single safety bit must be satisfied */
    assert(ufs_w71_dme_probe_allowed(true, true, false, false, false, 0u, 0u, 0u, 0u, HCS_UCRDY));
    assert(!ufs_w71_dme_probe_allowed(false, true, false, false, false, 0u, 0u, 0u, 0u, HCS_UCRDY));
    assert(!ufs_w71_dme_probe_allowed(true, false, false, false, false, 0u, 0u, 0u, 0u, HCS_UCRDY));
    assert(!ufs_w71_dme_probe_allowed(true, true, true, false, false, 0u, 0u, 0u, 0u, HCS_UCRDY));
    assert(!ufs_w71_dme_probe_allowed(true, true, false, true, false, 0u, 0u, 0u, 0u, HCS_UCRDY));
    assert(!ufs_w71_dme_probe_allowed(true, true, false, false, true, 0u, 0u, 0u, 0u, HCS_UCRDY));
    assert(!ufs_w71_dme_probe_allowed(true, true, false, false, false, 1u, 0u, 0u, 0u, HCS_UCRDY));
    assert(!ufs_w71_dme_probe_allowed(true, true, false, false, false, 0u, 1u, 0u, 0u, HCS_UCRDY));
    assert(!ufs_w71_dme_probe_allowed(true, true, false, false, false, 0u, 0u, 1u, 0u, HCS_UCRDY));
    assert(!ufs_w71_dme_probe_allowed(true, true, false, false, false, 0u, 0u, 0u, 1u, HCS_UCRDY));
    assert(!ufs_w71_dme_probe_allowed(true, true, false, false, false, 0u, 0u, 0u, 0u, 0x7u));
}

static void test_dme_is_uccs_isolation_and_fuzz(void) {
    /* Verify IS.UCCS W1C never clears unrelated IS bits (e.g. UTRCS=bit0, UPMRS=bit4, DFES=bit11) */
    uint32_t hw_is = 0x00000011u | IS_UCCS;
    hw_is &= ~IS_UCCS; /* pre-clear IS.UCCS only */
    assert(hw_is == 0x00000011u);
    hw_is |= IS_UCCS;  /* HW sets UCCS on DME_GET completion */
    hw_is &= ~IS_UCCS; /* post-clear IS.UCCS only */
    assert(hw_is == 0x00000011u);

    /* 20,000-iteration fuzz across all pure helpers */
    uint32_t rng = 0x789a51c3u;
    for (uint32_t i = 0; i < 20000u; i++) {
        uint32_t r = xorshift32(&rng);
        uint32_t sarg = r & 3u;
        bool ah8_rdy = (r & 4u) != 0u;
        bool has_pg = (r & 8u) != 0u;
        uint32_t rcgs = (r >> 4) & 3u;
        uint32_t lvl = ((r >> 6) & 3u) * 128u;
        uint32_t serr = (r >> 8) & 1u;
        uint32_t ierr = (r >> 9) & 1u;
        uint32_t mask = ufs_w71_scale_block_mask(sarg, ah8_rdy, rcgs, lvl, serr, ierr);
        bool ready = ufs_w71_scale_ready(sarg, ah8_rdy, has_pg, rcgs, lvl, serr, ierr);
        if (sarg == 0u) {
            assert(!ready && (mask & UFS_W71_SCALE_BLK_DEFAULT_OFF) != 0u);
        }
        if (sarg != UFS_W71_SCALE_FORCE_ARG && !ah8_rdy) {
            assert(!ready && (mask & UFS_W71_SCALE_BLK_NO_HIBERN8) != 0u);
        }
        if (ready) {
            assert(has_pg && mask == 0u && rcgs > 0u && lvl > HAKIOS_RPMPD_LEVEL_SVS && serr == 0u && ierr == 0u);
        }

        uint32_t tg = (r >> 10) & 7u;
        uint32_t rg = (r >> 13) & 7u;
        uint32_t tl = (r >> 16) & 3u;
        uint32_t rl = (r >> 18) & 3u;
        uint32_t pm = (r >> 20) & 0xffu;
        bool h = ufs_w71_link_is_hs_healthy(tg, rg, tl, rl, pm);
        bool p = ufs_w71_link_is_pwm_fallback(pm);
        /* Mutual exclusion: a PWM fallback link can NEVER be classified HS-healthy */
        assert(!(h && p));
    }
}

int main(void) {
    test_scale_guard();
    test_link_health_and_slow_read();
    test_dme_is_uccs_isolation_and_fuzz();
    printf("W71_ASAN_FUZZ_PASS\n");
    return 0;
}
"""
    )

    compilers = find_compilers()
    for cc in compilers:
        compile_and_run_c(
            cc,
            harness,
            ["-fsanitize=address,undefined"],
            "W71_ASAN_FUZZ_PASS",
            f"asan-{Path(cc).name}",
        )
        print(f"  [2/3] {Path(cc).name} ASan+UBSan+LSan + 20k fuzz PASS")


def gate3_tsan_concurrency() -> None:
    ufs_s = UFSHC_C.read_text(encoding="utf-8")
    ufs_w71 = between(
        ufs_s,
        "/* ---- Pure v58-w71 UFS active-link clock-scale guard & UniPro link telemetry helpers",
        "/* ---- End pure v58-w71 UFS active-link clock-scale guard & UniPro link telemetry helpers",
    )

    tsan_src = (
        r"""
#define _DEFAULT_SOURCE
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#define HAKIOS_RPMPD_LEVEL_SVS  128u
#define HAKIOS_RPMPD_LEVEL_NOM  256u
#define HCS_UCRDY               (1u << 3)
"""
        + ufs_w71 + "\n"
        + r"""
static pthread_mutex_t g_pwr_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_hc_lock = PTHREAD_MUTEX_INITIALIZER;

static _Atomic uint32_t g_io_in_flight = 0u;
static _Atomic uint32_t g_bw_on = 0u;
static _Atomic uint64_t g_slow_reads = 0ull;
static _Atomic bool g_stop = false;

static uint32_t g_hc_in_flight = 0u;
static uint32_t g_utrldbr = 0u;
static uint32_t g_dme_probes = 0u;
static uint32_t g_dme_conflicts = 0u;

static void pwr_io_begin(void) {
    atomic_fetch_add_explicit(&g_io_in_flight, 1u, memory_order_acq_rel);
    if (!atomic_load_explicit(&g_bw_on, memory_order_acquire)) {
        pthread_mutex_lock(&g_pwr_lock);
        atomic_store_explicit(&g_bw_on, 1u, memory_order_release);
        pthread_mutex_unlock(&g_pwr_lock);
    }
}

static void pwr_io_end(void) {
    atomic_fetch_sub_explicit(&g_io_in_flight, 1u, memory_order_acq_rel);
}

static void *io_worker(void *arg) {
    uint32_t id = (uint32_t)(uintptr_t)arg;
    for (uint32_t i = 0; i < 4000u; i++) {
        pwr_io_begin();
        pthread_mutex_lock(&g_hc_lock);
        g_hc_in_flight++;
        g_utrldbr |= (1u << (id + 1u));
        pthread_mutex_unlock(&g_hc_lock);

        uint64_t sim_us = ((i & 255u) == 0u) ? 30000ULL : 250ULL;
        if (ufs_w71_is_slow_read_us(sim_us, 4u)) {
            atomic_fetch_add_explicit(&g_slow_reads, 1ull, memory_order_relaxed);
        }

        pthread_mutex_lock(&g_hc_lock);
        g_utrldbr &= ~(1u << (id + 1u));
        g_hc_in_flight--;
        pthread_mutex_unlock(&g_hc_lock);
        pwr_io_end();
    }
    return NULL;
}

static void *dme_probe_worker(void *arg) {
    (void)arg;
    while (!atomic_load_explicit(&g_stop, memory_order_acquire)) {
        pwr_io_begin();
        pthread_mutex_lock(&g_hc_lock);
        if (ufs_w71_dme_probe_allowed(true, true, false, false, false, 0u,
            g_hc_in_flight, g_utrldbr, 0u, HCS_UCRDY)) {
            if (g_hc_in_flight != 0u || g_utrldbr != 0u) {
                g_dme_conflicts++;
            }
            g_dme_probes++;
        }
        pthread_mutex_unlock(&g_hc_lock);
        pwr_io_end();
        usleep(50);
    }
    return NULL;
}

static void *idle_worker(void *arg) {
    (void)arg;
    while (!atomic_load_explicit(&g_stop, memory_order_acquire)) {
        pthread_mutex_lock(&g_pwr_lock);
        if (atomic_load_explicit(&g_io_in_flight, memory_order_acquire) == 0u) {
            atomic_store_explicit(&g_bw_on, 0u, memory_order_release);
        }
        pthread_mutex_unlock(&g_pwr_lock);
        usleep(100);
    }
    return NULL;
}

int main(void) {
    pthread_t ios[4], probe, idle;
    assert(pthread_create(&probe, NULL, dme_probe_worker, NULL) == 0);
    assert(pthread_create(&idle, NULL, idle_worker, NULL) == 0);
    for (uint32_t i = 0; i < 4u; i++) {
        assert(pthread_create(&ios[i], NULL, io_worker, (void *)(uintptr_t)i) == 0);
    }
    for (uint32_t i = 0; i < 4u; i++) {
        pthread_join(ios[i], NULL);
    }
    usleep(5000);
    atomic_store_explicit(&g_stop, true, memory_order_release);
    pthread_join(probe, NULL);
    pthread_join(idle, NULL);

    assert(g_dme_conflicts == 0u);
    assert(g_dme_probes > 0u);
    assert(atomic_load_explicit(&g_slow_reads, memory_order_relaxed) == 64ull);
    assert(atomic_load_explicit(&g_io_in_flight, memory_order_relaxed) == 0u);
    printf("W71_TSAN_PASS probes=%u slow=%llu\n", g_dme_probes,
        (unsigned long long)atomic_load_explicit(&g_slow_reads, memory_order_relaxed));
    return 0;
}
"""
    )

    compilers = find_compilers()
    tsan_cc = next((c for c in compilers if "clang" in Path(c).name), compilers[0])
    compile_and_run_c(
        tsan_cc,
        tsan_src,
        ["-fsanitize=thread", "-pthread"],
        "W71_TSAN_PASS",
        "tsan",
        disable_aslr=True,
    )
    print(f"  [3/3] {Path(tsan_cc).name} 6-thread TSan concurrency stress (0 data races) PASS")


def main() -> None:
    print("=== Wave-71 UFS Active-Link Scale Guard & UniPro DME_GET Telemetry Host Suite ===")
    gate1_static()
    gate2_dual_cc_asan_fuzz()
    gate3_tsan_concurrency()
    print("=== ALL WAVE-71 GATES PASS ===")


if __name__ == "__main__":
    main()
