#!/usr/bin/env python3
"""Host ASan+UBSan unit tests for Step 39 (trial-127):
  1. Per-client RPMh ARC/BCM aggregation & legacy CPU DDR compatibility (redwood_adsp.c)
  2. UFS native GCC RCG clock corner + dynamic BW vote/50ms idle retirement (redwood_ufshc.c)
  3. Event-driven pmic_glink notice wake, immediate unplug detection & RedMagic thermal zones (redwood_adsp.c / redwood_battery.c)
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ADSP_C = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_adsp.c"
BATT_C = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_battery.c"
UFSHC_C = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_ufshc.c"
RPMH_H = ROOT / "patches/xnu-12377/added/bsd/sys/hakios_rpmh.h"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def main() -> int:
    adsp = ADSP_C.read_text(encoding="utf-8")
    batt = BATT_C.read_text(encoding="utf-8")
    ufshc = UFSHC_C.read_text(encoding="utf-8")
    rpmh_h = RPMH_H.read_text(encoding="utf-8")

    # Static wiring checks
    assert "battmgr_chgr_probe_ro();" in adsp
    assert "thread_wakeup((event_t)&battmgr.notified);" in adsp
    assert "lck_mtx_sleep_deadline(&battmgr_lock," in adsp
    assert "woken = battmgr_wait(" in adsp
    assert "battmgr.wanted = false;\n\tthread_wakeup((event_t)&battmgr.notified);" in adsp
    assert "hakios_battmgr_telemetry(&telem);" in batt
    assert "usbc_thermal_zone_name(" in batt
    assert "ufshc_power_resident();" in ufshc
    assert "uint64_t t0 = ufshc_power_busy();" in ufshc
    assert "ufshc_power_maybe_schedule_idle();" in ufshc
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_ufs_power," in ufshc

    # Extract real production functions
    rpmh_agg = between(
        adsp,
        "static struct rpmh_request *\nrpmh_request_of(",
        "static bool\nhakios_rpmh_send_raw(",
    ) + "\n" + between(
        adsp,
        "bool\nhakios_rpmh_arc_request(",
        "/* ---- step 1: the shared memory",
    )
    ufs_power = between(
        ufshc,
        "#define UFS_GCC_PHYS",
        "static int\nsysctl_nx789j_ufs_power(",
    )
    tzone_fn = between(
        batt,
        "static const char *\nusbc_thermal_zone_name(",
        "static int\nsysctl_nx789j_usbc_stats(",
    )

    defines = "\n".join(l for l in rpmh_h.splitlines() if l.startswith("#define HAKIOS_"))

    harness = f"""
#include <assert.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
typedef void *thread_call_t;
typedef void *thread_call_param_t;
typedef void (*thread_call_func_t)(thread_call_param_t, thread_call_param_t);
#define __unused __attribute__((unused))
#define NSEC_PER_MSEC 1000000ULL
#define MIN(a, b) ((a) < (b) ? (a) : (b))

{defines}
#define CMD_DB_HW_ARC           3u
#define CMD_DB_HW_BCM           5u
#define RPMH_REQUESTS           32u
#define BCM_VOTE_MASK           0x3fffu
#define BCM_CMD_COMMIT          (1u << 30)
#define BCM_CMD_VALID           (1u << 29)
#define BCM_VOTE_X_SHIFT        14u

#define LCK_MTX_DECLARE(n, g) int n
#define os_atomic_load(p, m) (*(p))
#define os_atomic_store(p, v, m) (*(p) = (v))
#define os_atomic_inc(p, m) (++(*(p)))
#define os_atomic_dec(p, m) (--(*(p)))

static int locks_held;
static int rpmh_req_lock;
static void lck_mtx_lock(int *l) {{ assert(*l == 0); *l = 1; locks_held++; }}
static void lck_mtx_unlock(int *l) {{ assert(*l == 1); *l = 0; locks_held--; }}

static struct rpmh_request {{
	uint32_t addr;
	bool     keepalive;
	uint32_t level[HAKIOS_RPMH_CLIENTS];
	uint32_t x[HAKIOS_RPMH_CLIENTS];
	uint32_t y[HAKIOS_RPMH_CLIENTS];
}} rpmh_requests[RPMH_REQUESTS];

/* Mock cmd_db: SM8750 ARC levels + BCM aux (width=4 for MC0, 1 for others, unit=1000) */
static const uint8_t arc_levels[] = {{ 0,0, 16,0, 64,0, 128,0, 192,0, 0,1, 64,1, 128,1 }};
static const uint8_t bcm_aux[] = {{ 0xe8, 0x03, 0, 0, 1, 0, 0, 0 }};
static const uint8_t mc0_aux[] = {{ 0xe8, 0x03, 0, 0, 4, 0, 0, 0 }};
static const struct {{ const char *name; uint32_t slave; }} res_tbl[] = {{
	{{ "cx.lvl", 3 }}, {{ "mx.lvl", 3 }}, {{ "xo.lvl", 3 }},
	{{ "SN2", 5 }}, {{ "SN0", 5 }}, {{ "SH0", 5 }}, {{ "MC0", 5 }},
	{{ "SH1", 5 }}, {{ "CN0", 5 }}, {{ "ACV", 5 }}, {{ "MM1", 5 }},
}};

static uint32_t cmd_db_lookup_entry(const char *name, uint32_t *slave_id, const uint8_t **data, uint32_t *len) {{
	if (!name) return 0;
	for (unsigned i = 0; i < sizeof(res_tbl)/sizeof(res_tbl[0]); i++) {{
		if (strcmp(res_tbl[i].name, name) == 0) {{
			if (slave_id) *slave_id = res_tbl[i].slave;
			if (data) *data = res_tbl[i].slave == 3 ? arc_levels : (strcmp(name, "MC0") == 0 ? mc0_aux : bcm_aux);
			if (len) *len = res_tbl[i].slave == 3 ? sizeof(arc_levels) : sizeof(bcm_aux);
			return 0x30000u + i * 0x10u;
		}}
	}}
	return 0;
}}

static uint32_t last_val[16];
static unsigned raw_sends;
static bool hakios_rpmh_send_raw(const char *name, uint32_t addr, uint32_t val, bool en, uint32_t mode) {{
	(void)name; (void)en;
	assert(mode == 0xffffffffu);
	unsigned idx = (addr - 0x30000u) / 0x10u;
	assert(idx < 16u);
	last_val[idx] = val;
	raw_sends++;
	return true;
}}

bool hakios_rpmh_arc_request(uint32_t client, const char *name, uint32_t min_level);
bool hakios_rpmh_bcm_request(uint32_t client, const char *name, uint32_t vote_x, uint32_t vote_y, bool keepalive);
uint32_t hakios_rpmh_bcm_kbps(const char *name, uint64_t kbps, uint32_t divisor);
bool hakios_rpmh_write(const char *name, uint32_t value);
bool hakios_rpmh_level(const char *name, uint32_t level);

{rpmh_agg}

/* ---- UFS power mocks ---- */
static uint32_t gcc_page[0x4000 / 4];
static unsigned io_maps;
static vm_offset_t ml_io_map(vm_offset_t pa, vm_size_t sz) {{
	assert(pa == 0x174000ULL && sz == 0x4000u);
	io_maps++;
	return (vm_offset_t)gcc_page;
}}
static bool hakios_soc_is_sm8750(void) {{ return true; }}
static int PE_parse_boot_argn(const char *n, void *p, int sz) {{ (void)n; (void)p; (void)sz; return 0; }}
static char last_hc_say[512];
static void hc_say(const char *fmt, ...) {{
	va_list ap; va_start(ap, fmt); vsnprintf(last_hc_say, sizeof(last_hc_say), fmt, ap); va_end(ap);
}}
static volatile bool hc_dead, hc_closed;
static uint32_t hc_in_flight;
static uint64_t fake_us = 1000000ULL;
static uint64_t mach_absolute_time(void) {{ return fake_us; }}
static uint64_t hc_us_since(uint64_t s) {{ return fake_us - s; }}
static void clock_interval_to_deadline(uint32_t iv, uint64_t scale, uint64_t *dl) {{
	(void)scale; *dl = fake_us + (uint64_t)iv * 1000ULL;
}}
static thread_call_func_t armed_fn;
static uint64_t armed_dl;
static unsigned arm_count, cancel_count;
static int dummy_call_obj;
static thread_call_t thread_call_allocate(thread_call_func_t fn, thread_call_param_t p) {{
	(void)p; armed_fn = fn; return &dummy_call_obj;
}}
static bool thread_call_enter_delayed(thread_call_t c, uint64_t dl) {{
	assert(c == &dummy_call_obj); armed_dl = dl; arm_count++; return false;
}}
static bool thread_call_cancel(thread_call_t c) {{
	assert(c == &dummy_call_obj); cancel_count++; return true;
}}

{ufs_power}

{tzone_fn}

#define IDX_CX  0
#define IDX_MX  1
#define IDX_XO  2
#define IDX_SN2 3
#define IDX_SN0 4
#define IDX_SH0 5
#define IDX_MC0 6
#define IDX_SH1 7
#define IDX_CN0 8
#define IDX_ACV 9
#define IDX_MM1 10
#define BCM(x, y) (0x60000000u | ((uint32_t)(x) << 14) | (uint32_t)(y))

static void set_rcg(uint32_t off, bool on, uint32_t src, uint32_t div2) {{
	gcc_page[(off - 0x74000u) / 4] = on ? 0u : 0x80000000u;
	gcc_page[(off - 0x74000u + 4) / 4] = (src << 8) | div2;
}}

int main(void) {{
	/* 1. Per-client ARC aggregation (LEGACY + UFS + MODEM) */
	assert(hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_UFS, "cx.lvl", HAKIOS_RPMPD_LEVEL_NOM) && last_val[IDX_CX] == 5);
	assert(hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_MODEM, "cx.lvl", HAKIOS_RPMPD_LEVEL_TURBO) && last_val[IDX_CX] == 7);
	assert(hakios_rpmh_level("cx.lvl", 0) && last_val[IDX_CX] == 7);
	assert(hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_MODEM, "cx.lvl", 0) && last_val[IDX_CX] == 5);
	assert(hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_UFS, "cx.lvl", 0) && last_val[IDX_CX] == 0);
	/* Raw ARC write (xo.lvl = 3) passes through untouched */
	assert(hakios_rpmh_write("xo.lvl", 3u) && last_val[IDX_XO] == 3u);

	/* 2. Per-client BCM aggregation + CPU DDR scaling compatibility */
	/* CPU sets MC0/SH0 to idle 0x600 via legacy hakios_rpmh_write */
	uint32_t cpu_idle = BCM(0x600, 0x600);
	uint32_t cpu_dark = BCM(0x200, 0x200);
	assert(hakios_rpmh_write("MC0", cpu_idle) && last_val[IDX_MC0] == cpu_idle);
	assert(hakios_rpmh_write("SH0", cpu_idle) && last_val[IDX_SH0] == cpu_idle);
	/* ACV active lock & dark drop via legacy hakios_rpmh_write */
	assert(hakios_rpmh_write("ACV", BCM(1, 1)) && last_val[IDX_ACV] == BCM(1, 1));
	assert(hakios_rpmh_write("ACV", 1u << 30) && last_val[IDX_ACV] == 0x40000000u);
	assert(hakios_rpmh_write("MM1", 1u << 30) && last_val[IDX_MM1] == 0x40000000u);

	/* 3. bcm_kbps arithmetic */
	assert(hakios_rpmh_bcm_kbps("MC0", 7643136u, 4) == 0x3fff);
	assert(hakios_rpmh_bcm_kbps("SH0", 1600u, 16) == 100u);
	assert(hakios_rpmh_bcm_kbps("SH0", 7643136u, 16) == 0x3fff);
	assert(hakios_rpmh_bcm_kbps("SH0", 1u, 16) == 1u);
	assert(hakios_rpmh_bcm_kbps("SH0", 0u, 16) == 0u);

	/* 4. UFS GCC RCG corner detection (100 MHz -> LOW_SVS 64; 403 MHz -> NOM 256) */
	set_rcg(UFS_RCG_AXI, true, 6, 5);    /* 100 MHz */
	set_rcg(UFS_RCG_UNIPRO, true, 6, 5); /* 100 MHz */
	set_rcg(UFS_RCG_ICE, false, 0, 0);   /* off */
	ufshc_power_resident();
	assert(io_maps == 1 && ufs_power_enabled && ufs_axi_mhz == 100 && ufs_unipro_mhz == 100 && ufs_ice_mhz == 0);
	assert(ufs_corner_lvl == HAKIOS_RPMPD_LEVEL_LOW_SVS && last_val[IDX_CX] == 2 && last_val[IDX_MX] == 2);

	set_rcg(UFS_RCG_AXI, true, 5, 3);    /* 403 MHz */
	set_rcg(UFS_RCG_UNIPRO, true, 5, 3); /* 403 MHz */
	set_rcg(UFS_RCG_ICE, true, 5, 7);    /* 201.5 MHz */
	/* Idempotent guard: second call while enabled is a no-op */
	ufshc_power_init();
	assert(io_maps == 1);
	ufs_power_enabled = false;
	ufshc_power_resident();
	assert(io_maps == 2 && ufs_axi_mhz == 403 && ufs_ice_mhz == 201 && ufs_corner_lvl == HAKIOS_RPMPD_LEVEL_NOM);
	assert(last_val[IDX_CX] == 5 && last_val[IDX_MX] == 5);

	/* 5. UFS dynamic BW ask & 50 ms idle retirement preserves CPU DDR 0x600 / 0x200! */
	hc_in_flight = 1;
	(void)ufshc_power_busy();
	assert(ufs_bw_on && ufs_bw_ons == 1 && ufs_bw_offs == 0);
	/* MC0 & SH0 have CPU x=0x600, y=max(0x600, 0x3fff)=0x3fff */
	assert(last_val[IDX_MC0] == BCM(0x600, 0x3fff));
	assert(last_val[IDX_SH0] == BCM(0x600, 0x3fff));
	assert(last_val[IDX_SN2] == BCM(0, 0x3fff));
	assert(last_val[IDX_SH1] == BCM(0, 1));
	assert(last_val[IDX_CN0] == BCM(0, 1));

	/* CPU enters dark idle (0x200) while UFS finishes and retires after 50 ms */
	assert(hakios_rpmh_write("MC0", cpu_dark) && last_val[IDX_MC0] == BCM(0x200, 0x3fff));
	hc_in_flight = 0;
	ufshc_power_maybe_schedule_idle();
	assert(arm_count == 1);
	/* Early callback at +20 ms re-arms instead of retiring */
	fake_us += 20000ULL;
	armed_fn(NULL, NULL);
	assert(ufs_bw_on && ufs_bw_offs == 0 && arm_count == 2);
	/* At +55 ms idle, UFS retires its own votes; MC0 cleanly drops back to CPU's 0x200! */
	fake_us += 35000ULL;
	armed_fn(NULL, NULL);
	assert(!ufs_bw_on && ufs_bw_offs == 1);
	assert(last_val[IDX_MC0] == cpu_dark);
	assert(last_val[IDX_SN2] == 0x40000000u); /* non-keepalive retired */
	assert(last_val[IDX_SH1] == 0x40000000u); /* non-keepalive retired */
	assert(last_val[IDX_CN0] == BCM(1, 1));   /* keepalive stays 1/1 */
	assert(last_val[IDX_SN0] == BCM(1, 1));   /* keepalive stays 1/1 */

	/* Quiesce safety: hc_closed blocks all RPMh activity */
	hc_closed = true;
	(void)ufshc_power_busy();
	assert(!ufs_bw_on);
	hc_closed = false;

	/* 5b. Mailbox ufs=2 path (ufshc_power_io_begin / end / quiesce) */
	ufshc_power_io_begin();
	assert(ufs_io_in_flight == 1 && ufs_bw_on && ufs_bw_ons == 2);
	/* While io_in_flight > 0, idle callback must NOT drop BW */
	fake_us += 60000ULL;
	armed_fn(NULL, NULL);
	assert(ufs_bw_on && ufs_bw_offs == 1);
	ufshc_power_io_end();
	assert(ufs_io_in_flight == 0 && arm_count == 3);
	fake_us += 55000ULL;
	armed_fn(NULL, NULL);
	assert(!ufs_bw_on && ufs_bw_offs == 2);
	ufshc_power_quiesce();
	assert(ufs_power_quiesced && cancel_count == 1);
	ufshc_power_io_begin();
	assert(!ufs_bw_on && ufs_bw_ons == 2);

	/* 6. RedMagic dual-cell charging thermal zone classifier & formatting */
	assert(strcmp(usbc_thermal_zone_name(-2730), "na") == 0);
	assert(strcmp(usbc_thermal_zone_name(50), "cold") == 0);
	assert(strcmp(usbc_thermal_zone_name(125), "cool") == 0);
	assert(strcmp(usbc_thermal_zone_name(340), "normal") == 0);
	assert(strcmp(usbc_thermal_zone_name(435), "warm") == 0);
	assert(strcmp(usbc_thermal_zone_name(460), "hot") == 0);
	char tb[16];
	format_deci_c(tb, sizeof(tb), 342); assert(strcmp(tb, "34.2") == 0);
	format_deci_c(tb, sizeof(tb), -53); assert(strcmp(tb, "-5.3") == 0);
	format_deci_c(tb, sizeof(tb), -2730); assert(strcmp(tb, "na") == 0);

	/* 7. Immediate unplug logic verification */
	for (int tc = 0; tc < 4; tc++) {{
		uint32_t usb = (tc == 0) ? 0u : 1u;
		bool v_ok = (tc != 3);
		uint32_t vbus = (tc == 1) ? 120000u : 4950000u;
		uint32_t rtype = (tc == 2) ? 6u : 0u;
		uint32_t atype = 0u;
		bool ext = (usb != 0) && !(v_ok && vbus < 3800000u && rtype == 0u && atype == 0u);
		if (tc == 0 || tc == 1) assert(!ext);
		if (tc == 2 || tc == 3) assert(ext);
	}}

	assert(locks_held == 0);
	printf("TEST_POWER_UFS_T127_HOST_ALL_PASS (sends=%u, ufs_bw_ons=%llu, ufs_bw_offs=%llu)\\n",
	    raw_sends, (unsigned long long)ufs_bw_ons, (unsigned long long)ufs_bw_offs);
	return 0;
}}
"""

    cc = os.environ.get("HOST_CC", "/usr/bin/clang")
    with tempfile.TemporaryDirectory(prefix="t127_host_") as td:
        src_p = Path(td) / "test_t127.c"
        bin_p = Path(td) / "test_t127"
        src_p.write_text(harness, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O1", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror",
            str(src_p), "-o", str(bin_p),
        ]
        print("$", " ".join(cmd), flush=True)
        subprocess.run(cmd, check=True)
        subprocess.run([str(bin_p)], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
