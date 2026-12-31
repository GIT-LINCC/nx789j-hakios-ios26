#!/usr/bin/env python3
"""Wave-53 WCN7860 Wi-Fi RDDM Instant 5G Failover, Q6-SFR Telemetry & L1.1/Dark-Wake Host Suite.

Dual-compiler (clang + gcc) ASan+UBSan + TSan verification against real production code in:
  - patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c
  - patches/xnu-12377/added/bsd/dev/hakios_dada_wlan.c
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
WIFI_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"
WLAN_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wlan.c"
ATH12K_SH = REPO / "scripts/kernel/build_ath12k_nx789j.sh"
BUILD_SH = REPO / "scripts/kernel/build_kernel_perf1.sh"
SELF_PY = Path(__file__).resolve()


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    s = re.sub(r"//[^\n]*", "", s)
    return s


def discover_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for label, cands in (
        ("clang", ("/usr/bin/clang", "clang")),
        ("gcc", ("/usr/bin/gcc", "gcc")),
    ):
        for c in cands:
            p = shutil.which(c)
            if p:
                found.append((label, p))
                break
    if not found:
        raise RuntimeError("No C compiler (clang/gcc) found in PATH")
    return found


def gate1_static() -> tuple[str, str]:
    for p in (WIFI_C, WLAN_C, ATH12K_SH, BUILD_SH, SELF_PY):
        assert p.is_file(), f"missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"

    wifi_s = WIFI_C.read_text(encoding="utf-8")
    wlan_s = WLAN_C.read_text(encoding="utf-8")
    ath12k_s = ATH12K_SH.read_text(encoding="utf-8")

    wifi_w53 = strip_c_comments(
        between(
            wifi_s,
            "/* ---- Pure Wave-53 WCN7860 L1.1-safe ASPM, deferred dark-wake probe & RDDM telemetry",
            "/* ---- End pure Wave-53 WCN7860 L1.1-safe ASPM, deferred dark-wake probe & RDDM telemetry",
        )
    )
    wifi_w82 = strip_c_comments(
        between(
            wifi_s,
            "/* ---- Pure Wave-82 WCN7860 RDDM hot-reset auto-recovery helpers",
            "/* ---- End pure Wave-82 WCN7860 RDDM hot-reset auto-recovery helpers",
        )
    )
    wlan_w53 = strip_c_comments(
        between(
            wlan_s,
            "/* ---- Pure Wave-53 FW-fault / RDDM instant 5G failover helpers",
            "/* ---- End pure Wave-53 FW-fault / RDDM instant 5G failover helpers",
        )
    )
    for name, blk in (("wifi_w53", wifi_w53), ("wifi_w82", wifi_w82), ("wlan_w53", wlan_w53)):
        for tok in ("float", "double", "__int128", "__uint128_t"):
            assert tok not in blk, f"forbidden token {tok} in {name}"

    for needle in (
        "wifi_w53_allow_l12(",
        "wifi_w53_wake_probe_ready(",
        "wifi_w53_is_mhi_ee_rddm(",
        "wifi_w53_is_fw_fault_log(",
        "wifi_w53_sanitize_ascii(",
        "wifi_w82_fw_restart_healthy(",
        "wifi_w82_fallback_recovery_ready(",
        "hakios_dada_wifi_on_fw_restarted(void)",
        "hakios_dada_cpu_panel_wake",
        "hakios_dada_wlan_on_fw_fault",
        "hakios_dada_wlan_on_fw_recovered",
        "hakios_dada_wifi_is_faulted(void)",
        "hakios_dada_wifi_get_rddm_info(",
        "wifi_rddm_sfr",
        "wifi_rddm_hint",
    ):
        assert needle in wifi_s, f"missing Wave-53/82 wiring in hakios_dada_wifi.c: {needle}"

    assert "hakios_dada_wifi_on_fw_restarted" in ath12k_s, "missing Wave-82 nw_wifi_restarted() wiring in build_ath12k_nx789j.sh"

    for needle in (
        "wlan_w53_should_trigger_failover(",
        "wlan_w53_effective_sta_phase(",
        "wlan_w53_effective_stats_state(",
        "wlan_w53_format_rddm_info(",
        "hakios_dada_wlan_on_fw_fault(int reason)",
        "hakios_dada_wlan_on_fw_recovered(void)",
        "SYSCTL_PROC(_hw, OID_AUTO, nx789j_wifi_rddm_info, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED",
    ):
        assert needle in wlan_s, f"missing Wave-53 wiring in hakios_dada_wlan.c: {needle}"

    # Verify hw.nx789j_wifi_stats integer-only formatter remains untouched (zero string keys added)
    fmt_blk = between(
        wlan_s,
        "wlan_format_wifi_stats(",
        "/* ---- End pure Wave-2 TX backpressure",
    )
    assert "%s" not in fmt_blk, "string format specifier leaked into hw.nx789j_wifi_stats!"

    print("[PASS] w53_static_hygiene (pure-LF, FP_ARITH=0, Wave-53 wiring, integer-only wifi_stats preserved)")
    return wifi_s, wlan_s


def build_pure_harness(wifi_s: str, wlan_s: str) -> str:
    w53_wifi = between(
        wifi_s,
        "/* ---- Pure Wave-53 WCN7860 L1.1-safe ASPM, deferred dark-wake probe & RDDM telemetry",
        "/* ---- End pure Wave-53 WCN7860 L1.1-safe ASPM, deferred dark-wake probe & RDDM telemetry",
    )
    w82_wifi = between(
        wifi_s,
        "/* ---- Pure Wave-82 WCN7860 RDDM hot-reset auto-recovery helpers",
        "/* ---- End pure Wave-82 WCN7860 RDDM hot-reset auto-recovery helpers",
    )
    l1ss_blk = between(
        wifi_s,
        "/* ---- Pure Wi-Fi PCIe L1SS capability & timing calculator",
        "/* ---- End pure Wi-Fi PCIe L1SS capability & timing calculator",
    )
    w53_wlan = between(
        wlan_s,
        "/* ---- Pure Wave-53 FW-fault / RDDM instant 5G failover helpers",
        "/* ---- End pure Wave-53 FW-fault / RDDM instant 5G failover helpers",
    )
    return f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {{ NW_STA_OFF, NW_STA_IDLE, NW_STA_SCANNING, NW_STA_AUTH, NW_STA_ASSOC, NW_STA_KEYS, NW_STA_UP }};
enum {{ REDWOOD_STA_OFF, REDWOOD_STA_IDLE, REDWOOD_STA_SCANNING, REDWOOD_STA_JOINING, REDWOOD_STA_JOINED }};

struct hakios_dada_wifi_rddm_snap {{
	uint32_t rddm_seen;
	uint32_t fault_count;
	uint64_t rddm_at_ms;
	uint32_t last_ee;
	uint32_t last_mhist;
	uint32_t last_bhist;
	uint32_t last_err;
	uint32_t last_dbg0;
	uint32_t last_dbg1;
	uint32_t last_dbg2;
	uint32_t sfr_valid;
	char sfr[128];
	char hint[160];
}};

static bool has(const char *hay, const char *needle) {{
	size_t n = strlen(needle);
	for (; *hay; hay++) {{
		if (strncmp(hay, needle, n) == 0) return true;
	}}
	return false;
}}

{w53_wifi}
{w82_wifi}
{l1ss_blk}
{w53_wlan}

static uint64_t rng = 0x53a19c7e42b10d9fULL;
static uint64_t xnext(void) {{
	uint64_t x = rng;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	rng = x;
	return x;
}}

int main(void) {{
	/* 1. wifi_w53_allow_l12 + real wifi_calc_l1ss_regs: NX789J aspm=2 -> L1.1-only (en=0xa, l1ss_ok=true) */
	assert(wifi_w53_allow_l12(true, 0u, true) == false);
	assert(wifi_w53_allow_l12(true, 1u, true) == false);
	assert(wifi_w53_allow_l12(true, 2u, true) == false);
	assert(wifi_w53_allow_l12(true, 3u, true) == true);
	assert(wifi_w53_allow_l12(true, 3u, false) == false);
	assert(wifi_w53_allow_l12(false, 2u, true) == true);
	assert(wifi_w53_allow_l12(false, 2u, false) == false);

	struct wifi_l1ss_plan plan;
	uint32_t rp_hdr = 0x1001001eu, ep_hdr = 0x2001001eu;
	uint32_t rp_cap = 0x0028461fu, ep_cap = 0x0028461fu; /* L1.1 + L1.2 supported */
	uint32_t th = 0x40960000u;
	bool allow_nx2 = wifi_w53_allow_l12(true, 2u, true);
	assert(wifi_calc_l1ss_regs(rp_hdr, rp_cap, 0u, 0u, ep_hdr, ep_cap, 0u, 0u, th, allow_nx2, &plan) == true);
	assert(plan.en_mask == 0x0au);
	assert((plan.rp_ctl1 & 0x0fu) == 0x0au && (plan.ep_ctl1 & 0x0fu) == 0x0au);
	assert((plan.en_mask & 0x05u) == 0u); /* L1.2 bits 0 & 2 strictly OFF */

	bool allow_nx3 = wifi_w53_allow_l12(true, 3u, true);
	assert(wifi_calc_l1ss_regs(rp_hdr, rp_cap, 0u, 0u, ep_hdr, ep_cap, 0u, 0u, th, allow_nx3, &plan) == true);
	assert(plan.en_mask == 0x0fu);

	/* 2. wifi_w53_wake_probe_ready: 60 ms DDR/ACV settle gate + dark/fault/clock-skew guards */
	assert(wifi_w53_wake_probe_ready(false, false, false, 1000ULL, 900ULL) == false);
	assert(wifi_w53_wake_probe_ready(true,  true,  false, 1000ULL, 900ULL) == false);
	assert(wifi_w53_wake_probe_ready(true,  false, true,  1000ULL, 900ULL) == false);
	assert(wifi_w53_wake_probe_ready(true,  false, false, 1000ULL, 0ULL) == false);
	assert(wifi_w53_wake_probe_ready(true,  false, false, 899ULL,  900ULL) == false);
	assert(wifi_w53_wake_probe_ready(true,  false, false, 959ULL,  900ULL) == false);
	assert(wifi_w53_wake_probe_ready(true,  false, false, 960ULL,  900ULL) == true);
	assert(wifi_w53_wake_probe_ready(true,  false, false, 1500ULL, 900ULL) == true);

	/* 3. FW fault log & MHI EE detection + ASCII sanitizer */
	assert(wifi_w53_is_mhi_ee_rddm(0x2u) == false);
	assert(wifi_w53_is_mhi_ee_rddm(0x6u) == true);
	assert(wifi_w53_is_fw_fault_log(NULL) == false);
	assert(wifi_w53_is_fw_fault_log("mhi notify status reason MHI_CB_IDLE") == false);
	assert(wifi_w53_is_fw_fault_log("mhi notify status reason MHI_CB_EE_RDDM") == true);
	assert(wifi_w53_is_fw_fault_log("mhi notify status reason MHI_CB_FATAL_ERROR") == true);
	assert(wifi_w53_is_fw_fault_log("mhi notify status reason MHI_CB_SYS_ERROR") == true);

	char san[32];
	wifi_w53_sanitize_ascii(san, sizeof(san), "Q6:\\n\\t\\"assert\\"\\x01ok   ", 64);
	assert(strchr(san, '\\n') == NULL && strchr(san, '"') == NULL && strstr(san, "assert") != NULL);
	wifi_w53_sanitize_ascii(san, 1, "abc", 3);
	assert(san[0] == '\\0');
	wifi_w53_sanitize_ascii(san, sizeof(san), NULL, 5);
	assert(san[0] == '\\0');

	/* 4. WLAN failover pure helpers */
	assert(wlan_w53_should_trigger_failover(false, false) == false);
	assert(wlan_w53_should_trigger_failover(true,  false) == true);
	assert(wlan_w53_should_trigger_failover(true,  true)  == false);

	assert(wlan_w53_effective_sta_phase(NW_STA_UP, false) == REDWOOD_STA_JOINED);
	assert(wlan_w53_effective_sta_phase(NW_STA_UP, true)  == REDWOOD_STA_OFF);
	assert(wlan_w53_effective_sta_phase(NW_STA_AUTH, false) == REDWOOD_STA_JOINING);
	assert(wlan_w53_effective_sta_phase(NW_STA_AUTH, true)  == REDWOOD_STA_OFF);
	assert(wlan_w53_effective_stats_state(NW_STA_UP, false) == NW_STA_UP);
	assert(wlan_w53_effective_stats_state(NW_STA_UP, true)  == NW_STA_OFF);

	/* 4b. Wave-82 RDDM hot-reset auto-recovery pure contract */
	assert(wifi_w82_fw_restart_healthy(true,  true,  0x2u, 0x201u) == true);   /* M0 | READY */
	assert(wifi_w82_fw_restart_healthy(true,  true,  0x2u, 0x401u) == true);   /* M2 | READY */
	assert(wifi_w82_fw_restart_healthy(false, true,  0x2u, 0x401u) == false);  /* link_ready=0 */
	assert(wifi_w82_fw_restart_healthy(true,  false, 0x2u, 0x401u) == false);  /* PCIe down */
	assert(wifi_w82_fw_restart_healthy(true,  true,  0x6u, 0x401u) == false);  /* still RDDM */
	assert(wifi_w82_fw_restart_healthy(true,  true,  0x1u, 0x201u) == false);  /* SBL only */
	assert(wifi_w82_fw_restart_healthy(true,  true,  0x2u, 0x405u) == false);  /* SYSERR bit set */
	assert(wifi_w82_fw_restart_healthy(true,  true,  0x2u, 0x400u) == false);  /* READY bit clear */
	assert(wifi_w82_fw_restart_healthy(true,  true,  0x2u, 0xffffffffu) == false);

	/* Live-captured failure signature: hot_resets 1->2, scans 10->11, stage=6, ee=0x2, mhist=0x401 */
	assert(wifi_w82_fallback_recovery_ready(true,  2u, 1u, 11u, 10u, 6u, true, true, 0x2u, 0x401u) == true);
	assert(wifi_w82_fallback_recovery_ready(false, 2u, 1u, 11u, 10u, 6u, true, true, 0x2u, 0x401u) == false);
	assert(wifi_w82_fallback_recovery_ready(true,  1u, 1u, 11u, 10u, 6u, true, true, 0x2u, 0x401u) == false); /* no hot_reset */
	assert(wifi_w82_fallback_recovery_ready(true,  2u, 1u, 10u, 10u, 6u, true, true, 0x2u, 0x401u) == false); /* no scan */
	assert(wifi_w82_fallback_recovery_ready(true,  2u, 1u, 11u, 10u, 5u, true, true, 0x2u, 0x401u) == false); /* stage < 6 */
	assert(wifi_w82_fallback_recovery_ready(true,  2u, 1u, 11u, 10u, 6u, true, true, 0x6u, 0x401u) == false); /* ee still RDDM */
	assert(wifi_w82_fallback_recovery_ready(true,  0u, 0xffffffffu, 0u, 0xffffffffu, 6u, true, true, 0x2u, 0x201u) == true); /* u32 wrap */

	/* 5. 50,000-iter fuzz on formatter, sanitizer & timing/L1SS/recovery helpers */
	struct hakios_dada_wifi_rddm_snap snap;
	char fbuf[512];
	for (uint32_t i = 0; i < 50000u; i++) {{
		uint64_t r1 = xnext(), r2 = xnext();
		bool nx = (r1 & 1u) != 0u;
		uint32_t aspm = (uint32_t)((r1 >> 1) & 7u);
		bool ltr = ((r1 >> 4) & 1u) != 0u;
		bool a12 = wifi_w53_allow_l12(nx, aspm, ltr);
		if (nx && aspm < 3u) assert(!a12);
		if (!ltr) assert(!a12);

		uint64_t t0 = r1 >> 16;
		uint64_t dt = r2 & 0x1ffULL;
		bool pend = (r2 & 0x200ULL) != 0ULL;
		bool dark = (r2 & 0x400ULL) != 0ULL;
		bool flt  = (r2 & 0x800ULL) != 0ULL;
		bool rdy = wifi_w53_wake_probe_ready(pend, dark, flt, t0 + dt, t0);
		assert(rdy == (pend && !dark && !flt && t0 != 0ULL && dt >= 60ULL && (t0 + dt) >= t0));

		memset(&snap, 0, sizeof(snap));
		snap.rddm_seen = (uint32_t)(r1 & 1u);
		snap.fault_count = (uint32_t)(r1 & 0xffu);
		snap.rddm_at_ms = r2;
		snap.last_ee = (uint32_t)(r1 & 0xfu);
		snap.sfr_valid = (uint32_t)((r1 >> 8) & 1u);
		if (snap.sfr_valid) {{
			strcpy(snap.sfr, "Q6_WMI_HANG");
			strcpy(snap.hint, "hal_srng.c:412 assert");
		}}
		size_t cap = (size_t)(1u + (r1 % sizeof(fbuf)));
		size_t n = wlan_w53_format_rddm_info(fbuf, cap, flt, (uint32_t)(r2 & 31u), (i & 7u) ? &snap : NULL);
		assert(n < cap && fbuf[n] == '\\0');
	}}

	printf("[PASS] w53_pure_helpers_and_50k_fuzz (L1.1-only en=0xa + 60ms wake gate + RDDM formatter)\\n");
	return 0;
}}
"""


STUB_HEADERS = {
    "kern/clock.h": r"""#ifndef _W53_CLOCK_H_
#define _W53_CLOCK_H_
#include <stdint.h>
#define NSEC_PER_MSEC 1000000ULL
#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_SEC  1000000000ULL
extern volatile uint64_t g_now_ns;
static inline uint64_t mach_absolute_time(void) { return __atomic_load_n(&g_now_ns, __ATOMIC_ACQUIRE); }
static inline uint64_t mach_continuous_time(void) { return __atomic_load_n(&g_now_ns, __ATOMIC_ACQUIRE); }
static inline void absolutetime_to_nanoseconds(uint64_t a, uint64_t *n) { *n = a; }
static inline void delay_for_interval(uint32_t v, uint64_t s) { __atomic_fetch_add(&g_now_ns, (uint64_t)v * s, __ATOMIC_RELAXED); }
#endif
""",
    "kern/kalloc.h": "#ifndef _W53_KALLOC_H_\n#define _W53_KALLOC_H_\n#include <stdlib.h>\n#define Z_WAITOK 0\n#define Z_ZERO 1\nstatic inline void *kalloc_data(size_t n, int f) { return (f & Z_ZERO) ? calloc(1, n) : malloc(n); }\nstatic inline void kfree_data(void *p, size_t n) { (void)n; free(p); }\n#endif\n",
    "kern/locks.h": "#ifndef _W53_LOCKS_H_\n#define _W53_LOCKS_H_\n#include <pthread.h>\ntypedef int lck_grp_t;\ntypedef pthread_mutex_t lck_mtx_t;\n#define LCK_GRP_DECLARE(var, name) lck_grp_t var __attribute__((unused)) = 0\n#define LCK_MTX_DECLARE(var, grp)  lck_mtx_t var = PTHREAD_MUTEX_INITIALIZER\nstatic inline void lck_mtx_lock(lck_mtx_t *m) { pthread_mutex_lock(m); }\nstatic inline void lck_mtx_unlock(lck_mtx_t *m) { pthread_mutex_unlock(m); }\n#endif\n",
    "libkern/libkern.h": "#ifndef _W53_LIBKERN_H_\n#define _W53_LIBKERN_H_\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n#include <string.h>\n#include <stdio.h>\nstatic inline int memset_s(void *s, size_t smax, int c, size_t n) { if (!s || n > smax) return 22; memset(s, c, n); return 0; }\n#endif\n",
    "mach/mach_types.h": "#ifndef _W53_MACH_H_\n#define _W53_MACH_H_\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\ntypedef uint64_t user_addr_t;\n#define USER_ADDR_NULL 0ULL\n#ifndef __unused\n#define __unused __attribute__((unused))\n#endif\n#ifndef __printflike\n#define __printflike(a,b)\n#endif\n#endif\n",
    "pexpert/pexpert.h": "#ifndef _W53_PEXPERT_H_\n#define _W53_PEXPERT_H_\n#include <stdbool.h>\n#include <stddef.h>\nstatic inline bool PE_parse_boot_argn(const char *n, void *p, size_t s) { (void)n; (void)p; (void)s; return false; }\n#endif\n",
    "sys/errno.h": "#include <errno.h>\n#ifndef EAUTH\n#define EAUTH 80\n#endif\n",
    "sys/sysctl.h": r"""#ifndef _W53_SYSCTL_H_
#define _W53_SYSCTL_H_
#include <stddef.h>
#include <string.h>
#include <mach/mach_types.h>
struct sysctl_oid { int unused; };
struct sysctl_req { user_addr_t newptr; int new_val; char *out_buf; size_t out_cap; size_t out_len; };
#define OID_AUTO 0
#define CTLTYPE_INT 2
#define CTLTYPE_STRING 3
#define CTLFLAG_RD 4
#define CTLFLAG_RW 1
#define CTLFLAG_LOCKED 2
static inline int sysctl_handle_int(struct sysctl_oid *o, void *a1, int a2, struct sysctl_req *r) { (void)o; (void)a2; if (r->newptr != USER_ADDR_NULL) *(int *)a1 = r->new_val; return 0; }
static inline int _w53_sysctl_out(struct sysctl_req *r, const void *p, size_t l) {
	if (!r || !p) return 22;
	if (r->out_buf && r->out_cap) {
		size_t n = l < r->out_cap ? l : r->out_cap;
		memcpy(r->out_buf, p, n);
		if (n == r->out_cap) r->out_buf[r->out_cap - 1] = '\0';
		r->out_len = n;
	}
	return 0;
}
#define SYSCTL_OUT(r, p, l) _w53_sysctl_out((r), (p), (l))
#define SYSCTL_PROC(parent, nbr, name, access, ptr, arg, handler, fmt, descr) \
	int test_invoke_sysctl_##name(struct sysctl_req *req) { return handler(NULL, NULL, 0, req); }
#endif
""",
    "sys/systm.h": "#ifndef _W53_SYSTM_H_\n#define _W53_SYSTM_H_\n#include <strings.h>\n#endif\n",
    "sys/redwood_net.h": r"""#ifndef _W53_NET_H_
#define _W53_NET_H_
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define REDWOOD_NET_FRAME_MAX 1514
typedef void *mbuf_t;
struct redwood_net_link {
	const char *name;
	uint8_t address[6];
	bool wireless, up;
	bool (*transmit)(mbuf_t packet, size_t length);
	unsigned (*poll)(void);
};
extern bool redwood_net_attach(const struct redwood_net_link *link);
extern void redwood_net_link_state(bool up);
extern void redwood_net_input_queue(const uint8_t *frame, size_t length);
extern void redwood_net_input_flush(void);
#endif
""",
    "sys/kpi_mbuf.h": r"""#ifndef _STUB_KPI_MBUF_H_
#define _STUB_KPI_MBUF_H_
#include <stddef.h>
#include <string.h>
#include <sys/redwood_net.h>
static inline int mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out) {
	if (!m || !out) return 22;
	memcpy(out, ((const uint8_t *)m) + off, len);
	return 0;
}
#endif
""",
    "sys/redwood_sta.h": r"""#ifndef _W53_STA_H_
#define _W53_STA_H_
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
enum { REDWOOD_STA_OFF, REDWOOD_STA_IDLE, REDWOOD_STA_SCANNING, REDWOOD_STA_JOINING, REDWOOD_STA_JOINED };
enum { REDWOOD_STA_OPEN, REDWOOD_STA_WPA2_PSK };
#define REDWOOD_STA_CHANNEL_PASSIVE 1
#define REDWOOD_STA_CHANNEL_RADAR 2
struct redwood_sta_channel { uint16_t frequency; uint8_t flags; };
struct redwood_sta_bss { uint8_t bssid[6], ssid_length, ssid[32]; uint16_t frequency, beacon_interval, capability, elements_length; int8_t rssi; uint32_t age_ms; uint8_t elements[384]; };
struct redwood_sta_state { int phase; struct redwood_sta_bss bss; };
struct redwood_sta_scan { uint8_t ssid_length, ssid[32]; bool passive, skip_air; unsigned frequency_count; uint16_t frequencies[64]; };
struct redwood_sta_join { uint8_t bssid[6], ssid_length, ssid[32]; int security; uint8_t passphrase_length, passphrase[64], pmk[32]; };
struct redwood_sta_ops {
	uint8_t address[6];
	int (*power)(bool); int (*scan)(const struct redwood_sta_scan *);
	void (*heard)(void (*)(const struct redwood_sta_bss *, void *), void *);
	int (*join)(const struct redwood_sta_join *); int (*leave)(void);
	void (*state)(struct redwood_sta_state *);
	unsigned (*channels)(struct redwood_sta_channel *, unsigned);
	void (*clear_scan_cache)(void);
};
extern void redwood_sta_attach(const struct redwood_sta_ops *ops);
extern void redwood_sta_refresh_heard(void);
extern void redwood_sta_lost(int err);
extern bool redwood_sta_busy(void);
extern bool redwood_sta_has_urgent_work(void);
extern void redwood_sta_clear_scan_cache(void);
#endif
""",
}


WLAN_FAILOVER_HARNESS = r"""
#include <assert.h>
#include <ctype.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/errno.h>
#include "hakios_dada_wlan.c"

volatile uint64_t g_now_ns = 50000000000ULL;
static const struct redwood_net_link *g_link = NULL;
static const struct redwood_sta_ops *g_ops = NULL;
static const struct nw_wifi_events *g_ev = NULL;

static volatile int g_link_up_state = -1;
static volatile unsigned g_link_down_calls = 0;
static volatile unsigned g_sta_lost_calls = 0;
static volatile unsigned g_refresh_heard_calls = 0;
static volatile int g_sta_lost_last_err = 0;
static volatile unsigned g_tx_calls = 0;
static volatile unsigned g_scan_calls = 0;
static volatile unsigned g_conn_calls = 0;
static volatile uint32_t g_nw_state = NW_STA_IDLE;
static volatile int g_fw_fault_sim = 0;

struct nw_wifi_stats nw_wifi_stats = { .stage = 8, .bss_seen = 1 };

void redwood_tl(const char *fmt, ...) { (void)fmt; }
const uint8_t *redwood_image_file(const char *d, const char *n, uint64_t *s, int *dk) { (void)d; (void)n; (void)s; (void)dk; return NULL; }
bool redwood_wifi_radio_address(uint8_t *a) { static const uint8_t m[6] = { 0x02, 0x53, 0x78, 0x9a, 0x00, 0x01 }; memcpy(a, m, 6); return true; }
bool redwood_net_attach(const struct redwood_net_link *l) { g_link = l; return true; }
void redwood_net_link_state(bool up) {
	__atomic_store_n(&g_link_up_state, up ? 1 : 0, __ATOMIC_RELEASE);
	if (!up) __atomic_fetch_add(&g_link_down_calls, 1u, __ATOMIC_RELAXED);
}
void redwood_net_input_queue(const uint8_t *f, size_t n) { (void)f; (void)n; }
void redwood_net_input_flush(void) {}
void redwood_sta_attach(const struct redwood_sta_ops *ops) { g_ops = ops; }
void redwood_sta_refresh_heard(void) { __atomic_fetch_add(&g_refresh_heard_calls, 1u, __ATOMIC_RELAXED); }
void redwood_sta_lost(int err) {
	__atomic_store_n(&g_sta_lost_last_err, err, __ATOMIC_RELEASE);
	__atomic_fetch_add(&g_sta_lost_calls, 1u, __ATOMIC_RELAXED);
}
bool redwood_sta_busy(void) { return false; }

void nw_wifi_set_events(const struct nw_wifi_events *ev) { g_ev = ev; }
int nw_wifi_bss_count(void) { return 1; }
int nw_wifi_bss_get(int i, struct nw_bss_info *o) { (void)i; memset(o, 0, sizeof(*o)); return 0; }
int nw_wifi_scan(const uint8_t *ssid, size_t len) {
	(void)ssid; (void)len;
	__atomic_fetch_add(&g_scan_calls, 1u, __ATOMIC_RELAXED);
	if (g_ev && g_ev->scan_done) g_ev->scan_done();
	return 0;
}
int nw_wifi_connect(const uint8_t *ssid, size_t len, const uint8_t *bssid, const char *pass, size_t plen) {
	(void)ssid; (void)len; (void)bssid; (void)pass; (void)plen;
	__atomic_fetch_add(&g_conn_calls, 1u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_nw_state, NW_STA_UP, __ATOMIC_RELEASE);
	if (g_ev && g_ev->connect_done) g_ev->connect_done(NW_RES_OK);
	return 0;
}
void nw_wifi_disconnect(void) { __atomic_store_n(&g_nw_state, NW_STA_IDLE, __ATOMIC_RELEASE); }
int nw_wifi_tx(const uint8_t *eth, size_t len) {
	(void)eth; (void)len;
	__atomic_fetch_add(&g_tx_calls, 1u, __ATOMIC_RELAXED);
	return 0;
}
void nw_wifi_status_get(struct nw_wifi_status *st) {
	memset(st, 0, sizeof(*st));
	st->state = __atomic_load_n(&g_nw_state, __ATOMIC_ACQUIRE);
	st->freq_mhz = 5180u;
	st->signal_dbm = -58;
	st->bssid[0] = 0x02; st->bssid[5] = 0x53;
	st->ssid_len = 4; memcpy(st->ssid, "W53X", 4);
}
void hakios_dada_wifi_wake_tx(void) {}
int hakios_dada_wifi_verbose(void) { return 0; }
void hakios_dada_wifi_get_diag(struct hakios_dada_wifi_diag *out) {
	memset(out, 0, sizeof(*out));
	out->aspm_armed = 1u;
	out->aspm_l1ss_ok = 1u;
	out->hot_resets = 2u;
	out->rddm_seen = __atomic_load_n(&g_fw_fault_sim, __ATOMIC_ACQUIRE) ? 1u : 0u;
	out->boot_ms = 12345u;
}
bool hakios_dada_wifi_is_faulted(void) {
	return __atomic_load_n(&g_fw_fault_sim, __ATOMIC_ACQUIRE) != 0;
}
void hakios_dada_wifi_get_rddm_info(struct hakios_dada_wifi_rddm_snap *out) {
	memset(out, 0, sizeof(*out));
	if (__atomic_load_n(&g_fw_fault_sim, __ATOMIC_ACQUIRE) != 0) {
		out->rddm_seen = 1u;
		out->fault_count = 1u;
		out->rddm_at_ms = 987654ULL;
		out->last_ee = 0x6u;
		out->last_mhist = 0x204u;
		out->last_bhist = 0x100u;
		out->last_err = 0xbadu;
		out->last_dbg0 = 0x11u;
		out->last_dbg1 = 0x22u;
		out->last_dbg2 = 0x33u;
		out->sfr_valid = 1u;
		strcpy(out->sfr, "Q6-SFR:wmi_timeout_l12");
		strcpy(out->hint, "mhi_main.c:912 MHI_CB_EE_RDDM");
	}
}

static void assert_integer_only_kv(const char *s) {
	const char *p = s;
	int tokens = 0;
	while (*p) {
		while (*p == ' ') p++;
		if (!*p) break;
		const char *k0 = p;
		while (*p && *p != '=' && *p != ' ') {
			assert((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '_');
			p++;
		}
		assert(p > k0 && *p == '=');
		p++;
		if (*p == '-') p++;
		const char *v0 = p;
		while (*p && *p != ' ') {
			assert(*p >= '0' && *p <= '9');
			p++;
		}
		assert(p > v0);
		tokens++;
	}
	assert(tokens >= 50);
}

static volatile int g_stop_mt = 0;

static void *thr_fault_toggle(void *arg) {
	(void)arg;
	for (int i = 0; i < 400; i++) {
		__atomic_store_n(&g_fw_fault_sim, 1, __ATOMIC_RELEASE);
		hakios_dada_wlan_on_fw_fault(-EIO);
		__atomic_store_n(&g_fw_fault_sim, 0, __ATOMIC_RELEASE);
		hakios_dada_wlan_on_fw_recovered();
	}
	return NULL;
}

static void *thr_tx_spam(void *arg) {
	(void)arg;
	uint8_t pkt[64];
	memset(pkt, 0, sizeof(pkt));
	pkt[12] = 0x08; pkt[13] = 0x00; pkt[14] = 0x45; pkt[23] = 6;
	for (int i = 0; i < 2000 && !__atomic_load_n(&g_stop_mt, __ATOMIC_ACQUIRE); i++) {
		(void)g_link->transmit(pkt, sizeof(pkt));
	}
	return NULL;
}

static void *thr_sysctl_poll(void *arg) {
	(void)arg;
	char buf[1024];
	struct redwood_sta_state sst;
	for (int i = 0; i < 1000 && !__atomic_load_n(&g_stop_mt, __ATOMIC_ACQUIRE); i++) {
		g_ops->state(&sst);
		hakios_dada_wlan_poll();
		struct sysctl_req r1 = { .newptr = USER_ADDR_NULL, .out_buf = buf, .out_cap = sizeof(buf), .out_len = 0 };
		assert(test_invoke_sysctl_nx789j_wifi_stats(&r1) == 0);
		struct sysctl_req r2 = { .newptr = USER_ADDR_NULL, .out_buf = buf, .out_cap = sizeof(buf), .out_len = 0 };
		assert(test_invoke_sysctl_nx789j_wifi_rddm_info(&r2) == 0);
	}
	return NULL;
}

int main(void) {
	hakios_dada_wlan_early();
	hakios_dada_wlan_events();
	hakios_dada_wlan_poll();
	assert(g_link != NULL && g_ops != NULL && g_ev != NULL);

	/* 1. Healthy association & baseline sysctls */
	struct redwood_sta_join jn;
	memset(&jn, 0, sizeof(jn));
	jn.ssid_length = 4; memcpy(jn.ssid, "W53X", 4);
	assert(g_ops->join(&jn) == 0);
	assert(__atomic_load_n(&g_link_up_state, __ATOMIC_ACQUIRE) == 1);

	uint8_t pkt[64];
	memset(pkt, 0, sizeof(pkt));
	pkt[12] = 0x08; pkt[13] = 0x00; pkt[14] = 0x45; pkt[23] = 6;
	assert(g_link->transmit(pkt, sizeof(pkt)) == true);
	assert(__atomic_load_n(&g_tx_calls, __ATOMIC_ACQUIRE) == 1u);

	struct redwood_sta_state sst;
	g_ops->state(&sst);
	assert(sst.phase == REDWOOD_STA_JOINED);

	char buf[1024];
	struct sysctl_req rq = { .newptr = USER_ADDR_NULL, .out_buf = buf, .out_cap = sizeof(buf), .out_len = 0 };
	assert(test_invoke_sysctl_nx789j_wifi_stats(&rq) == 0);
	assert_integer_only_kv(buf);
	assert(strstr(buf, "state=6") != NULL && strstr(buf, "rddm=0") != NULL);

	memset(buf, 0, sizeof(buf));
	assert(test_invoke_sysctl_nx789j_wifi_rddm_info(&rq) == 0);
	assert(strstr(buf, "rddm=0 faulted=0 faults=0 failovers=0") != NULL);
	assert(strstr(buf, "sfr=none hint=none") != NULL);

	/* Read-only guard */
	struct sysctl_req wq = { .newptr = (user_addr_t)1, .out_buf = buf, .out_cap = sizeof(buf), .out_len = 0 };
	assert(test_invoke_sysctl_nx789j_wifi_rddm_info(&wq) == EPERM);

	/* 2. Simulate runtime WCN7860 RDDM while nw_sta.c is frozen at NW_STA_UP (state=6)! */
	unsigned down_before = __atomic_load_n(&g_link_down_calls, __ATOMIC_ACQUIRE);
	unsigned lost_before = __atomic_load_n(&g_sta_lost_calls, __ATOMIC_ACQUIRE);
	unsigned tx_before = __atomic_load_n(&g_tx_calls, __ATOMIC_ACQUIRE);
	unsigned scan_before = __atomic_load_n(&g_scan_calls, __ATOMIC_ACQUIRE);
	unsigned conn_before = __atomic_load_n(&g_conn_calls, __ATOMIC_ACQUIRE);

	__atomic_store_n(&g_fw_fault_sim, 1, __ATOMIC_RELEASE);
	hakios_dada_wlan_on_fw_fault(-EIO);
	/* Idempotent across repeated fault hooks and poll ticks */
	for (int k = 0; k < 5; k++) {
		hakios_dada_wlan_on_fw_fault(-EIO);
		__atomic_fetch_add(&g_now_ns, 600000000ULL, __ATOMIC_RELAXED);
		hakios_dada_wlan_poll();
	}
	assert(__atomic_load_n(&g_link_up_state, __ATOMIC_ACQUIRE) == 0);
	assert(__atomic_load_n(&g_link_down_calls, __ATOMIC_ACQUIRE) == down_before + 1u);
	assert(__atomic_load_n(&g_sta_lost_calls, __ATOMIC_ACQUIRE) == lost_before + 1u);
	assert(__atomic_load_n(&g_sta_lost_last_err, __ATOMIC_ACQUIRE) == EIO);

	/* TX, scan, join immediately fail fast (zero dead-FW queue churn / zero 15s stall) */
	assert(g_link->transmit(pkt, sizeof(pkt)) == false);
	assert(__atomic_load_n(&g_tx_calls, __ATOMIC_ACQUIRE) == tx_before);

	struct redwood_sta_scan sc;
	memset(&sc, 0, sizeof(sc));
	assert(g_ops->scan(&sc) == ENETDOWN);
	assert(__atomic_load_n(&g_scan_calls, __ATOMIC_ACQUIRE) == scan_before);
	assert(g_ops->join(&jn) == ENETDOWN);
	assert(__atomic_load_n(&g_conn_calls, __ATOMIC_ACQUIRE) == conn_before);

	/* Wave-82: nw_sta_restart() link_lost(0) during active fw-fault must NOT double-count link_loss/bmiss or re-fire sta_lost,
	 * and post-restart scan_done during active fault stays pending until recovery so wifid is woken right after unlock. */
	unsigned refresh_before = __atomic_load_n(&g_refresh_heard_calls, __ATOMIC_ACQUIRE);
	g_ev->link_lost(0);
	g_ev->scan_done();
	hakios_dada_wlan_poll();
	assert(__atomic_load_n(&g_sta_lost_calls, __ATOMIC_ACQUIRE) == lost_before + 1u);
	assert(__atomic_load_n(&g_refresh_heard_calls, __ATOMIC_ACQUIRE) == refresh_before);

	/* sta_state & wifi_stats report OFF (never stale JOINED/state=6) */
	g_ops->state(&sst);
	assert(sst.phase == REDWOOD_STA_OFF && sst.bss.ssid_length == 0);
	struct hakios_dada_wlan_link_hint lh;
	hakios_dada_wlan_get_link_hint(&lh);
	assert(lh.sta_state == NW_STA_OFF);

	memset(buf, 0, sizeof(buf));
	assert(test_invoke_sysctl_nx789j_wifi_stats(&rq) == 0);
	assert_integer_only_kv(buf);
	assert(strstr(buf, "state=0") != NULL && strstr(buf, "rddm=1") != NULL && strstr(buf, "link_loss=1") != NULL && strstr(buf, "bmiss_cnt=0") != NULL);

	/* hw.nx789j_wifi_rddm_info persists exact Q6-SFR & crash hint without PII */
	memset(buf, 0, sizeof(buf));
	assert(test_invoke_sysctl_nx789j_wifi_rddm_info(&rq) == 0);
	assert(strstr(buf, "rddm=1 faulted=1 faults=1 failovers=1 at_ms=987654") != NULL);
	assert(strstr(buf, "ee=0x6 mhist=0x204 bhist=0x100 err=0xbad dbg=0x11,0x22,0x33") != NULL);
	assert(strstr(buf, "sfr_ok=1 sfr=Q6-SFR:wmi_timeout_l12 hint=mhi_main.c:912 MHI_CB_EE_RDDM") != NULL);
	assert(strstr(buf, "W53X") == NULL);

	/* 3. Clean chip recovery clears fault latch, flushes pending post-restart scan to wifid, and re-enables join/TX */
	__atomic_store_n(&g_fw_fault_sim, 0, __ATOMIC_RELEASE);
	hakios_dada_wlan_on_fw_recovered();
	hakios_dada_wlan_poll();
	assert(__atomic_load_n(&g_refresh_heard_calls, __ATOMIC_ACQUIRE) == refresh_before + 1u);
	assert(g_ops->join(&jn) == 0);
	assert(__atomic_load_n(&g_link_up_state, __ATOMIC_ACQUIRE) == 1);
	assert(g_link->transmit(pkt, sizeof(pkt)) == true);
	memset(buf, 0, sizeof(buf));
	assert(test_invoke_sysctl_nx789j_wifi_rddm_info(&rq) == 0);
	assert(strstr(buf, "faulted=0") != NULL && strstr(buf, "failovers=1") != NULL);

	/* 4. Multi-thread TSan concurrency stress */
	__atomic_store_n(&g_stop_mt, 0, __ATOMIC_RELEASE);
	pthread_t t1, t2, t3;
	assert(pthread_create(&t1, NULL, thr_fault_toggle, NULL) == 0);
	assert(pthread_create(&t2, NULL, thr_tx_spam, NULL) == 0);
	assert(pthread_create(&t3, NULL, thr_sysctl_poll, NULL) == 0);
	pthread_join(t1, NULL);
	__atomic_store_n(&g_stop_mt, 1, __ATOMIC_RELEASE);
	pthread_join(t2, NULL);
	pthread_join(t3, NULL);

	printf("[PASS] w53_wlan_failover_and_tsan (instant-en0-down + ENETDOWN + integer-stats + Q6-SFR-sysctl + 3T-TSan)\\n");
	return 0;
}
"""


def run_cmd(cmd: list[str], env: dict[str, str], label: str, is_tsan: bool = False) -> None:
    if is_tsan and shutil.which("setarch") and sys.platform.startswith("linux"):
        cmd = ["setarch", os.uname().machine, "-R", *cmd]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"[FAIL {label}] {' '.join(cmd)}", file=sys.stderr)
        print(r.stdout, file=sys.stderr)
        print(r.stderr, file=sys.stderr)
        raise SystemExit(1)
    for ln in r.stdout.strip().splitlines():
        print(f"  [{label}] {ln}")


def main() -> int:
    print("=== Wave-53 WCN7860 RDDM 5G Failover, Q6-SFR Telemetry & L1.1/Dark-Wake Host Suite ===")
    wifi_s, wlan_s = gate1_static()
    compilers = discover_compilers()

    asan_env = os.environ.copy()
    asan_env.setdefault("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=1")
    asan_env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
    tsan_env = os.environ.copy()
    tsan_env.setdefault("TSAN_OPTIONS", "halt_on_error=1:second_deadlock_stack=1")

    with tempfile.TemporaryDirectory(prefix="w53_wifi_rddm_") as td:
        tdir = Path(td)
        inc = tdir / "inc"
        for rel, content in STUB_HEADERS.items():
            p = inc / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8", newline="\n")

        pure_c = tdir / "pure_w53.c"
        pure_c.write_text(build_pure_harness(wifi_s, wlan_s).lstrip("\n"), encoding="utf-8", newline="\n")

        wlan_c = tdir / "wlan_w53.c"
        wlan_c.write_text(WLAN_FAILOVER_HARNESS.lstrip("\n"), encoding="utf-8", newline="\n")

        for label, cc in compilers:
            pure_bin = tdir / f"pure_{label}"
            run_cmd(
                [cc, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                 "-Wno-unused-function", "-fsanitize=address,undefined",
                 str(pure_c), "-o", str(pure_bin)],
                asan_env,
                f"compile-pure-{label}",
            )
            run_cmd([str(pure_bin)], asan_env, f"run-pure-asan-{label}")

            wlan_asan = tdir / f"wlan_asan_{label}"
            run_cmd(
                [cc, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                 "-Wno-unused-function", "-fsanitize=address,undefined",
                 f"-I{inc}", f"-I{WLAN_C.parent}",
                 str(wlan_c), "-lpthread", "-o", str(wlan_asan)],
                asan_env,
                f"compile-wlan-asan-{label}",
            )
            run_cmd([str(wlan_asan)], asan_env, f"run-wlan-asan-{label}")

            wlan_tsan = tdir / f"wlan_tsan_{label}"
            run_cmd(
                [cc, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                 "-Wno-unused-function", "-fsanitize=thread",
                 f"-I{inc}", f"-I{WLAN_C.parent}",
                 str(wlan_c), "-lpthread", "-o", str(wlan_tsan)],
                tsan_env,
                f"compile-wlan-tsan-{label}",
            )
            run_cmd([str(wlan_tsan)], tsan_env, f"run-wlan-tsan-{label}", is_tsan=True)

    print("=== ALL Wave-53 Wi-Fi RDDM Failover & L1.1/Dark-Wake Host Suites PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
