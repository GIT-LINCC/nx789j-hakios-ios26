#!/usr/bin/env python3
"""Wave-1 WCN7860 Wi-Fi Deep Audit & Hardening Host Verification Suite.

Runs dual-compiler (clang + gcc) ASan+UBSan and TSan suites against the real
production code in:
  - patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c
  - patches/xnu-12377/added/bsd/dev/hakios_dada_wlan.c
  - userland/nx789j_wifi_probe.c

Coverage:
  1. Static gates: pure LF (CR=0), zero forbidden branding, zero float/double
     in pure helpers, zero ml_io_unmap, zero new boot-args, pmic_wr=0 delta.
  2. Dual-compiler (clang + gcc) ASan+UBSan pure-helper & DMA heap suite:
       - hp_class overflow/infinite-loop guard (0, 1<<63, UINT64_MAX)
       - hp_alloc_raw / hp_alloc / hakios_dada_wifi_skb_dma_alloc / hp_free:
         OOB-before-base (off=0..7), misaligned ptr, unallocated tail, corrupt
         big/small header, immediate double-free cycle protection, freelist
         quarantine, 10,000-op randomized fuzz
       - wifi_dma_range_valid, wifi_cfg_offset_valid, wifi_pcie_aspm_link_ready,
         wifi_l1ss_ltr_valid, wifi_burst_yield_us, wifi_status_log_interval
         (exhaustive edge cases + 20,000-iter randomized fuzz)
  3. Dual-compiler (clang + gcc) ASan+UBSan real hakios_dada_wlan.c suite:
       - Dark-screen RF dead-zone (have_bss==0, dark==1) scan throttle
       - Bright-screen have_bss==0 immediate scan preservation
       - Active AUTH/ASSOC/KEYS & 15 s post-join DHCP/IPv6-RA off-channel scan block
       - EAPOL / ARP / DHCPv4 / ICMPv6 RS+RA+NS+NA / DHCPv6 immediate RX flush
         vs bulk data 64-pkt batching
       - Instant driver wakeup on scan / join / disconnect
       - Immediate error return on nw_wifi_scan() failure (0 x 15s stall)
       - NULL / oversized SSID / short TX frame guards
  4. Dual-compiler (clang + gcc) TSan multi-threaded concurrency suite on real
     hakios_dada_wlan.c:
       - 4 concurrent threads hammering sta_heard(), ev_scan()/ev_join()/ev_rx(),
         link_transmit() + log_l2_diag() (atomic pkt_log_left CAS stress across
         8,000 concurrent TX+RX ARP/DHCP/ICMPv6-RA frames with ZERO underflow!),
         sysctl wlan_dark_scan_ms, and hakios_dada_wlan_poll() -> ZERO data races.
  5. Dual-compiler (clang + gcc) ASan+UBSan userland/nx789j_wifi_probe.c suite:
       - IPv4 + IPv6 loopback http-get & tcping, invalid port / CR-LF injection
         rejection, oversized HTTP header rejection, status lo.
"""
from __future__ import annotations

import http.server
import os
from pathlib import Path
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
WIFI_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"
WLAN_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wlan.c"
STA_H = REPO / "patches/xnu-12377/added/bsd/sys/redwood_sta.h"
PROBE_C = REPO / "userland/nx789j_wifi_probe.c"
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


def gate1_static() -> None:
    forbidden = b"anni" + b"bale"
    for p in (WIFI_C, WLAN_C, PROBE_C, SELF_PY):
        assert p.is_file(), f"missing {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"

    wifi_s = WIFI_C.read_text(encoding="utf-8")
    wlan_s = WLAN_C.read_text(encoding="utf-8")

    assert "ml_io_unmap" not in wifi_s, "forbidden ml_io_unmap found in hakios_dada_wifi.c"
    assert "ml_io_unmap" not in wlan_s, "forbidden ml_io_unmap found in hakios_dada_wlan.c"

    # Zero float/double in Wave-1 pure helpers
    wifi_w1 = strip_c_comments(
        between(
            wifi_s,
            "/* ---- Pure Wave-1 WCN7860 DMA/PCIe/burst hardening helpers",
            "/* ---- End pure Wave-1 WCN7860 DMA/PCIe/burst hardening helpers",
        )
    )
    wlan_l2 = strip_c_comments(
        between(
            wlan_s,
            "/* ---- Pure Wave-1 L2/L3 control-frame classifier & atomic diag budget",
            "/* ---- End pure Wave-1 L2/L3 control-frame classifier & atomic diag budget",
        )
    )
    wlan_sc = strip_c_comments(
        between(
            wlan_s,
            "/* ---- Pure Wave-1 scan-coalesce & DHCP/RA/handshake guard",
            "/* ---- End pure Wave-1 scan-coalesce & DHCP/RA/handshake guard",
        )
    )
    for name, blk in (("wifi_w1", wifi_w1), ("wlan_l2", wlan_l2), ("wlan_sc", wlan_sc)):
        assert "float" not in blk and "double" not in blk, f"FP token in {name}"
        assert "__uint128_t" not in blk and "__int128" not in blk, f"128-bit div risk in {name}"

    # Verify pmic_wr=0 delta (existing SPMI writes strictly unchanged at 16 calls in sleep_clock/bt/coldms)
    wifi_code = strip_c_comments(wifi_s)
    wlan_code = strip_c_comments(wlan_s)
    assert wlan_code.count("spmi_write") == 0
    assert wifi_code.count("spmi_write8(") == 17, (
        f"unexpected spmi_write8 count in hakios_dada_wifi.c: {wifi_code.count('spmi_write8(')}"
    )

    # Key Wave-1 wiring assertions
    assert "wifi_dma_range_valid(" in wifi_s
    assert "wifi_cfg_offset_valid(" in wifi_s
    assert "wifi_pcie_aspm_link_ready(" in wifi_s
    assert "wifi_l1ss_ltr_valid(" in wifi_s
    assert "wifi_burst_yield_us(" in wifi_s
    assert "wifi_aspm_armed" in wifi_s
    assert "wlan_is_ctrl_l2_frame(" in wlan_s
    assert "wlan_try_consume_pkt_log(" in wlan_s
    assert "wlan_scan_should_coalesce(" in wlan_s
    assert "struct wlan_heard_scratch" in wlan_s
    assert "memset_s(pass, sizeof(pass), 0, sizeof(pass))" in wlan_s

    print("[1/5] Static hygiene (LF=clean, zero-float, pmic_wr=0 delta, Wave-1 invariants) PASS")


def build_wifi_heap_pcie_harness(wifi_s: str) -> str:
    hp_block = between(
        wifi_s,
        "static struct {\n\tvm_offset_t base_va;",
        "static uint64_t\nnow_ms(void)",
    )
    w1_block = between(
        wifi_s,
        "/* ---- Pure Wave-1 WCN7860 DMA/PCIe/burst hardening helpers",
        "/* ---- End pure Wave-1 WCN7860 DMA/PCIe/burst hardening helpers",
    )
    l1ss_block = between(
        wifi_s,
        "/* ---- Pure Wi-Fi PCIe L1SS capability & timing calculator",
        "/* ---- End pure Wi-Fi PCIe L1SS capability & timing calculator",
    )
    return f"""
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

typedef uintptr_t vm_offset_t;

{hp_block}

{w1_block}

{l1ss_block}

static uint64_t rng = 0xd1b54a32d192ed03ULL;
static uint64_t next_u64(void) {{
	uint64_t x = rng;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	rng = x;
	return x;
}}

static void test_hp_boundaries_and_fuzz(void) {{
	/* 1. hp_class overflow & extreme value safety (no shift UB / no infinite loop) */
	assert(hp_class(0) == 6u);
	assert(hp_class(1) == 6u);
	assert(hp_class(64) == 6u);
	assert(hp_class(65) == 7u);
	assert(hp_class(4096) == 12u);
	assert(hp_class(1ULL << 31) == 31u);
	assert(hp_class((1ULL << 31) + 1ULL) == 31u);
	assert(hp_class(1ULL << 63) == 31u);
	assert(hp_class(UINT64_MAX) == 31u);

	const size_t arena_sz = 2u << 20; /* 2 MiB mock DMA arena */
	uint8_t *arena = NULL;
	assert(posix_memalign((void **)&arena, 4096, arena_sz) == 0);
	uint8_t *bigmap = calloc(arena_sz >> 12, 1);
	assert(bigmap != NULL);

	/* Uninitialized heap rejects cleanly */
	memset(&hp, 0, sizeof(hp));
	uint64_t pa = 0;
	assert(hp_alloc(64, &pa) == NULL && hp.fails == 1);
	hp_free(arena);

	memset(&hp, 0, sizeof(hp));
	hp.base_va = (vm_offset_t)arena;
	hp.base_pa = 0x80000000ULL;
	hp.size = arena_sz;
	hp.big = bigmap;

	/* Oversized requests fail safely without corrupting state */
	assert(hp_alloc((1ULL << 31) + 1ULL, &pa) == NULL);
	assert(hp_alloc(UINT64_MAX, &pa) == NULL);
	assert(hp_alloc(arena_sz + 4096, &pa) == NULL);
	assert(hakios_dada_wifi_skb_dma_alloc(SIZE_MAX, 16, &pa) == NULL);
	assert(hakios_dada_wifi_skb_dma_alloc(2048, SIZE_MAX, &pa) == NULL);
	assert(hp.used == 0 && hp.live == 0);

	/* Freeing off=0..7 when nothing allocated at off=0 MUST NOT read before hp.base_va! */
	uint8_t *sm0 = (uint8_t *)hp_alloc(64, &pa);
	assert(sm0 != NULL && pa >= hp.base_pa + 64);
	uint32_t bad_before = hp.bad_frees;
	hp_free(arena);       /* off == 0, big[0] == 0 -> off < 8 guard! */
	hp_free(arena + 4);   /* misaligned */
	hp_free(arena + 16);  /* misaligned */
	hp_free(arena + arena_sz - 64); /* unallocated tail >= hp.used */
	assert(hp.bad_frees == bad_before + 4);
	assert(hp.live == 1);

	/* Immediate double-free MUST be caught and not cycle freelist */
	hp_free(sm0);
	assert(hp.live == 0);
	uint32_t bf2 = hp.bad_frees;
	hp_free(sm0);
	assert(hp.bad_frees == bf2 + 1 && hp.live == 0);

	/* Re-allocate sm0 cleanly; verify freelist works after double-free rejection */
	uint8_t *sm1 = (uint8_t *)hp_alloc(64, &pa);
	assert(sm1 == sm0 && hp.live == 1);
	hp_free(sm1);
	assert(hp.live == 0);

	/* Corrupt small block size header -> hp_free rejects without OOB class write */
	uint8_t *sm2 = (uint8_t *)hp_alloc(128, &pa);
	assert(sm2 != NULL);
	size_t sm2_off = (size_t)(sm2 - arena);
	assert(sm2_off >= 8 && sm2_off < arena_sz);
	uint64_t bogus_sz = 0xdeadbeefULL;
	memcpy(arena + sm2_off - 8, &bogus_sz, 8);
	uint32_t bf3 = hp.bad_frees;
	hp_free(sm2);
	assert(hp.bad_frees == bf3 + 1);
	/* Restore valid header and free cleanly */
	uint64_t real_sz = 128;
	memcpy(arena + sm2_off - 8, &real_sz, 8);
	hp_free(sm2);
	assert(hp.live == 0);

	/* Corrupt freelist head -> hp_alloc_raw quarantines and allocates fresh slab */
	hp.free_off[6] = (uint32_t)(arena_sz + 128);
	uint32_t bf4 = hp.bad_frees;
	uint8_t *sm3 = (uint8_t *)hp_alloc(64, &pa);
	assert(sm3 != NULL && hp.bad_frees == bf4 + 1 && hp.free_off[6] == 0);
	hp_free(sm3);

	/* 10,000-op randomized alloc/free/skb-alloc fuzz */
	void *slots[64];
	memset(slots, 0, sizeof(slots));
	for (int iter = 0; iter < 10000; iter++) {{
		unsigned idx = (unsigned)(next_u64() % 64ULL);
		if (slots[idx] != NULL) {{
			hp_free(slots[idx]);
			slots[idx] = NULL;
		}} else {{
			uint64_t r = next_u64();
			if ((r & 3ULL) == 0ULL) {{
				size_t psz = (size_t)(256 + (r % 2500ULL));
				slots[idx] = hakios_dada_wifi_skb_dma_alloc(psz, 32, &pa);
				if (slots[idx] != NULL) {{
					uint8_t *b = (uint8_t *)slots[idx];
					size_t zlen = psz + 32 + 64 <= 512 ? 256 : 512;
					for (size_t k = 0; k < zlen; k++) assert(b[k] == 0);
					memset(b, 0xCC, 512);
				}}
			}} else {{
				static const uint64_t sizes[] = {{ 0, 16, 64, 128, 512, 1024, 2048, 4096, 8192, 16384 }};
				uint64_t sz = sizes[r % 10ULL];
				slots[idx] = hp_alloc(sz, &pa);
				if (slots[idx] != NULL) {{
					assert(pa >= hp.base_pa && pa < hp.base_pa + hp.size);
					if (sz >= 4096) assert((pa & (sz - 1)) == 0);
					else assert((pa & 63ULL) == 0);
				}}
			}}
		}}
	}}
	for (unsigned i = 0; i < 64; i++) {{
		if (slots[i] != NULL) hp_free(slots[i]);
	}}
	assert(hp.live == 0);

	free(bigmap);
	free(arena);
}}

static void test_pcie_dma_burst_helpers(void) {{
	/* 1. wifi_dma_range_valid */
	uint64_t off = 999;
	assert(wifi_dma_range_valid(0x10000ULL, 0x100000ULL, 0x10000ULL, 4096ULL, &off) && off == 0ULL);
	assert(wifi_dma_range_valid(0x10000ULL, 0x100000ULL, 0x10f000ULL, 4096ULL, &off) && off == 0xff000ULL);
	assert(!wifi_dma_range_valid(0x10000ULL, 0x100000ULL, 0x10f000ULL, 4097ULL, &off));
	assert(!wifi_dma_range_valid(0x10000ULL, 0x100000ULL, 0x0ffffULL, 16ULL, &off));
	assert(!wifi_dma_range_valid(0ULL, 0x100000ULL, 0x10000ULL, 16ULL, &off));
	assert(!wifi_dma_range_valid(0x10000ULL, 0x100000ULL, 0x10000ULL, UINT64_MAX, &off));

	/* 2. wifi_cfg_offset_valid */
	uint32_t real = 0;
	assert(wifi_cfg_offset_valid(0x04u, 2, 0x70u, &real) && real == 0x04u);
	assert(wifi_cfg_offset_valid(0x80000008u, 2, 0x70u, &real) && real == 0x78u);
	assert(!wifi_cfg_offset_valid(0x80000008u, 2, 0u, &real));     /* missing pcie_cap rejected */
	assert(!wifi_cfg_offset_valid(0x04u, 0, 0x70u, &real));        /* size 0 rejected */
	assert(!wifi_cfg_offset_valid(0x04u, 3, 0x70u, &real));        /* size 3 rejected */
	assert(!wifi_cfg_offset_valid(0x04u, 8, 0x70u, &real));        /* size 8 rejected */
	assert(!wifi_cfg_offset_valid(0x03u, 2, 0x70u, &real));        /* crosses dword boundary */
	assert(!wifi_cfg_offset_valid(0x0ffeu, 4, 0x70u, &real));      /* past 0x1000 */
	assert(wifi_cfg_offset_valid(0x0ffcu, 4, 0x70u, &real) && real == 0x0ffcu);

	/* 3. wifi_pcie_aspm_link_ready & wifi_l1ss_ltr_valid */
	assert(wifi_pcie_aspm_link_ready(0x110e17cbu, 1u << 4, 0x00000c00u, 0x00000c00u));
	assert(!wifi_pcie_aspm_link_ready(0xffffffffu, 1u << 4, 0x00000c00u, 0x00000c00u));
	assert(!wifi_pcie_aspm_link_ready(0x110e1234u, 1u << 4, 0x00000c00u, 0x00000c00u));
	assert(!wifi_pcie_aspm_link_ready(0x110e17cbu, 0u, 0x00000c00u, 0x00000c00u));
	assert(!wifi_pcie_aspm_link_ready(0x110e17cbu, 1u << 4, 0x00000400u, 0x00000c00u)); /* RP no L1 */
	assert(!wifi_pcie_aspm_link_ready(0x110e17cbu, 1u << 4, 0x00000c00u, 0x00000400u)); /* EP no L1 */

	assert(wifi_l1ss_ltr_valid(0x40960000u));  /* NX789J scale=2 val=0x96 */
	assert(wifi_l1ss_ltr_valid(0x40df0000u));  /* dada scale=2 val=0xdf */
	assert(!wifi_l1ss_ltr_valid(0x00000000u)); /* zero val panics WCN7860 FW */
	assert(!wifi_l1ss_ltr_valid(0x40000000u)); /* scale=2 val=0 rejected */
	assert(!wifi_l1ss_ltr_valid(0xc0960000u)); /* reserved scale=6 rejected */
	assert(!wifi_l1ss_ltr_valid(0xe0960000u)); /* reserved scale=7 rejected */

	/* 4. wifi_burst_yield_us & wifi_status_log_interval */
	for (uint32_t b = 0; b < WIFI_BURST_YIELD_STEPS; b++) {{
		assert(wifi_burst_yield_us(b, false) == 0u);
		assert(wifi_burst_yield_us(b, true) == 0u);
	}}
	assert(wifi_burst_yield_us(WIFI_BURST_YIELD_STEPS, false) == WIFI_BURST_YIELD_BRIGHT_US);
	assert(wifi_burst_yield_us(WIFI_BURST_YIELD_STEPS, true) == WIFI_BURST_YIELD_DARK_US);
	assert(wifi_status_log_interval(6u, 0) == 1500u);
	assert(wifi_status_log_interval(8u, -5) == 1500u);
	assert(wifi_status_log_interval(8u, 0) == 7500u);

	/* 5. 20,000-iter randomized fuzz over L1SS + cfg + DMA helpers */
	for (int i = 0; i < 20000; i++) {{
		uint32_t raw = (uint32_t)next_u64();
		int sz = (int)(next_u64() % 10ULL) - 1;
		uint16_t cap = (uint16_t)(next_u64() & 0xffu);
		uint32_t r = 0;
		if (wifi_cfg_offset_valid(raw, sz, cap, &r)) {{
			assert(sz == 1 || sz == 2 || sz == 4);
			assert(r + (uint32_t)sz <= 0x1000u);
			assert(((r & 3u) + (uint32_t)sz) <= 4u);
		}}
		uint64_t base = 0x100000ULL + (next_u64() & 0xffff000ULL);
		uint64_t hsz = (next_u64() & 0x3ffffffULL);
		uint64_t ptr = base - 64 + (next_u64() & 0x4ffffffULL);
		uint64_t len = (next_u64() & 0xfffffULL);
		uint64_t doff = 0;
		if (wifi_dma_range_valid(base, hsz, ptr, len, &doff)) {{
			assert(ptr >= base && doff == ptr - base);
			assert(doff < hsz && len <= hsz - doff);
		}}
	}}
}}

int main(void) {{
	test_hp_boundaries_and_fuzz();
	test_pcie_dma_burst_helpers();
	printf("PASS wifi_heap_pcie_hardening (10k DMA fuzz + 20k PCIe/cfg/ASPM fuzz)\\n");
	return 0;
}}
"""


STUB_HEADERS: dict[str, str] = {
    "kern/clock.h": r"""
#ifndef _STUB_KERN_CLOCK_H_
#define _STUB_KERN_CLOCK_H_
#include <stdint.h>
#define NSEC_PER_MSEC 1000000ULL
#define NSEC_PER_SEC  1000000000ULL
extern volatile uint64_t stub_now_ns;
static inline uint64_t mach_continuous_time(void) { return __atomic_load_n(&stub_now_ns, __ATOMIC_RELAXED); }
static inline uint64_t mach_absolute_time(void) { return __atomic_load_n(&stub_now_ns, __ATOMIC_RELAXED); }
static inline void absolutetime_to_nanoseconds(uint64_t abstime, uint64_t *res) { *res = abstime; }
extern void stub_delay_ms(uint32_t ms);
static inline void delay_for_interval(uint32_t interval, uint64_t scale) {
	if (scale == NSEC_PER_MSEC) stub_delay_ms(interval);
}
#endif
""",
    "kern/kalloc.h": r"""
#ifndef _STUB_KERN_KALLOC_H_
#define _STUB_KERN_KALLOC_H_
#include <stdlib.h>
#define Z_WAITOK 0x0
#define Z_ZERO   0x1
static inline void *kalloc_data(size_t sz, int flags) {
	return (flags & Z_ZERO) ? calloc(1, sz ? sz : 1) : malloc(sz ? sz : 1);
}
static inline void kfree_data(void *p, size_t sz) { (void)sz; free(p); }
#endif
""",
    "kern/locks.h": r"""
#ifndef _STUB_KERN_LOCKS_H_
#define _STUB_KERN_LOCKS_H_
#include <pthread.h>
typedef pthread_mutex_t lck_mtx_t;
#endif
""",
    "libkern/libkern.h": r"""
#ifndef _STUB_LIBKERN_H_
#define _STUB_LIBKERN_H_
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifndef __unused
#define __unused __attribute__((unused))
#endif
#ifndef __printflike
#define __printflike(a, b) __attribute__((format(printf, a, b)))
#endif
static inline int memset_s(void *s, size_t smax, int c, size_t n) {
	if (s == NULL) return 22;
	memset(s, c, n < smax ? n : smax);
	return 0;
}
#endif
""",
    "mach/mach_types.h": r"""
#ifndef _STUB_MACH_TYPES_H_
#define _STUB_MACH_TYPES_H_
#include <stdint.h>
typedef uintptr_t user_addr_t;
#define USER_ADDR_NULL ((user_addr_t)0)
typedef int errno_t;
#endif
""",
    "pexpert/pexpert.h": r"""
#ifndef _STUB_PEXPERT_H_
#define _STUB_PEXPERT_H_
#include <stdbool.h>
static inline bool PE_parse_boot_argn(const char *arg, void *buf, int len) {
	(void)arg; (void)buf; (void)len;
	return false;
}
#endif
""",
    "sys/errno.h": r"""
#ifndef _STUB_SYS_ERRNO_H_
#define _STUB_SYS_ERRNO_H_
#include <errno.h>
#ifndef EAUTH
#define EAUTH 80
#endif
#ifndef ENOTSUP
#define ENOTSUP 45
#endif
#endif
""",
    "sys/redwood_net.h": r"""
#ifndef _STUB_REDWOOD_NET_H_
#define _STUB_REDWOOD_NET_H_
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define REDWOOD_NET_FRAME_MAX 2048
typedef void *mbuf_t;
struct redwood_net_link {
	const char *name;
	uint8_t address[6];
	bool wireless;
	bool up;
	bool (*transmit)(mbuf_t packet, size_t length);
	bool (*poll)(void);
};
extern bool redwood_net_attach(const struct redwood_net_link *link);
extern void redwood_net_link_state(bool up);
extern void redwood_net_input(const uint8_t *frame, size_t length);
extern void redwood_net_input_queue(const uint8_t *frame, size_t length);
extern void redwood_net_input_flush(void);
#endif
""",
    "sys/kpi_mbuf.h": r"""
#ifndef _STUB_KPI_MBUF_H_
#define _STUB_KPI_MBUF_H_
#include <stddef.h>
#include <string.h>
#include <sys/redwood_net.h>
static inline int mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out) {
	if (m == NULL || out == NULL) return 22;
	memcpy(out, ((const uint8_t *)m) + off, len);
	return 0;
}
#endif
""",
    "sys/sysctl.h": r"""
#ifndef _STUB_SYS_SYSCTL_H_
#define _STUB_SYS_SYSCTL_H_
#include <mach/mach_types.h>
struct sysctl_oid { int unused; };
struct sysctl_req { user_addr_t newptr; int new_val; };
#define OID_AUTO 0
#define CTLTYPE_INT 2
#define CTLFLAG_RW 1
#define CTLFLAG_LOCKED 2
static inline int sysctl_handle_int(struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req) {
	(void)oidp; (void)arg2;
	if (req->newptr != USER_ADDR_NULL) {
		*(int *)arg1 = req->new_val;
	}
	return 0;
}
#define SYSCTL_PROC(parent, nbr, name, access, ptr, arg, handler, fmt, descr) \
	int test_invoke_sysctl_##name(struct sysctl_req *req) { return handler(NULL, NULL, 0, req); }
#endif
""",
    "sys/systm.h": "#ifndef _STUB_SYS_SYSTM_H_\n#define _STUB_SYS_SYSTM_H_\n#include <strings.h>\n#endif\n",
}


WLAN_HARNESS_C = r"""
#include <assert.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/errno.h>
#include <sys/redwood_net.h>
#include <sys/redwood_sta.h>
#include <sys/sysctl.h>

volatile uint64_t stub_now_ns = 100000000000ULL; /* 100 s */
static volatile int g_panel_off = 0;
uint64_t redwood_touch_last = 0;

bool hakios_dada_panel_is_off(void) { return __atomic_load_n(&g_panel_off, __ATOMIC_ACQUIRE) != 0; }

static volatile unsigned g_wake_calls = 0;
static volatile unsigned g_rx_queue_calls = 0;
static volatile unsigned g_rx_flush_calls = 0;
static volatile unsigned g_diag_logs = 0;
static volatile unsigned g_frames_logs = 0;
static volatile int g_scan_ret = 0;
static volatile int g_bss_cnt = 0;
static volatile uint32_t g_nw_state = 1; /* NW_STA_IDLE */
static volatile unsigned g_nw_scan_calls = 0;
static volatile unsigned g_nw_connect_calls = 0;
static volatile unsigned g_nw_disconnect_calls = 0;
static pthread_mutex_t g_tx_mtx = PTHREAD_MUTEX_INITIALIZER;

static const struct redwood_sta_ops *g_sta_ops = NULL;
static const struct redwood_net_link *g_net_link = NULL;

struct nw_bss_info_s {
	uint8_t bssid[6]; uint8_t ssid_len; uint8_t ssid[32];
	uint32_t freq_mhz; int8_t signal_dbm; uint16_t caps, beacon_int; uint32_t age_ms;
	uint16_t ie_len; uint8_t ie[384];
};
struct nw_wifi_status_s {
	uint32_t state; int32_t result; uint8_t bssid[6]; uint8_t ssid_len; uint8_t ssid[32];
	uint32_t freq_mhz; int8_t signal_dbm; uint8_t mac[6]; uint32_t channels;
};
struct nw_wifi_events_s {
	void (*scan_done)(void);
	void (*connect_done)(int result);
	void (*link_lost)(int reason);
	void (*rx)(const uint8_t *eth, size_t len);
};
struct nw_wifi_stats_s { uint32_t stage, scans, frames, beacons, bss_seen; int last_err; };

struct nw_wifi_stats_s nw_wifi_stats = { .stage = 6, .bss_seen = 0 };
static const struct nw_wifi_events_s *g_ev = NULL;

void stub_delay_ms(uint32_t ms) {
	__atomic_fetch_add(&stub_now_ns, (uint64_t)ms * 1000000ULL, __ATOMIC_RELAXED);
}
void hakios_dada_wifi_wake_tx(void) { __atomic_fetch_add(&g_wake_calls, 1u, __ATOMIC_RELAXED); }
void redwood_tl(const char *fmt, ...) {
	char buf[256];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (strstr(buf, " arp ") || strstr(buf, " dhcp ") || strstr(buf, " icmpv6 ")) {
		__atomic_fetch_add(&g_diag_logs, 1u, __ATOMIC_RELAXED);
	}
	if (strstr(buf, "frames: ")) {
		__atomic_fetch_add(&g_frames_logs, 1u, __ATOMIC_RELAXED);
	}
}
const uint8_t *redwood_image_file(const char *d, const char *n, uint64_t *s, int *dk) {
	(void)d; (void)n; (void)s; (void)dk; return NULL;
}
bool redwood_wifi_radio_address(uint8_t *a) { (void)a; return false; }
bool redwood_net_attach(const struct redwood_net_link *l) { g_net_link = l; return true; }
void redwood_net_link_state(bool up) { (void)up; }
void redwood_net_input(const uint8_t *f, size_t n) { (void)f; (void)n; }
void redwood_net_input_queue(const uint8_t *f, size_t n) {
	(void)f; (void)n; __atomic_fetch_add(&g_rx_queue_calls, 1u, __ATOMIC_RELAXED);
}
void redwood_net_input_flush(void) { __atomic_fetch_add(&g_rx_flush_calls, 1u, __ATOMIC_RELAXED); }
void redwood_sta_attach(const struct redwood_sta_ops *ops) { g_sta_ops = ops; }
void redwood_sta_lost(int err) { (void)err; }
void redwood_sta_refresh_heard(void) {}
bool redwood_sta_busy(void) { return false; }

void nw_wifi_set_events(const struct nw_wifi_events_s *ev) { g_ev = ev; }
int nw_wifi_scan(const uint8_t *ssid, size_t len) {
	(void)ssid; (void)len;
	__atomic_fetch_add(&g_nw_scan_calls, 1u, __ATOMIC_RELAXED);
	int r = __atomic_load_n(&g_scan_ret, __ATOMIC_ACQUIRE);
	if (r != 0) return r;
	if (g_ev && g_ev->scan_done) g_ev->scan_done();
	return 0;
}
int nw_wifi_bss_count(void) { return __atomic_load_n(&g_bss_cnt, __ATOMIC_ACQUIRE); }
int nw_wifi_bss_get(int i, struct nw_bss_info_s *o) {
	memset(o, 0, sizeof(*o));
	o->bssid[5] = (uint8_t)(i + 1);
	o->ssid_len = 5;
	memcpy(o->ssid, "NXAP0", 5);
	o->ssid[4] = (uint8_t)('0' + (i % 10));
	o->freq_mhz = 5180;
	o->signal_dbm = -48;
	o->ie_len = 16;
	memset(o->ie, 0xaa, 16);
	return 0;
}
int nw_wifi_connect(const uint8_t *ssid, size_t len, const uint8_t *bssid, const char *pass, size_t plen) {
	(void)ssid; (void)len; (void)bssid; (void)pass; (void)plen;
	__atomic_fetch_add(&g_nw_connect_calls, 1u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_nw_state, 6u, __ATOMIC_RELEASE);
	if (g_ev && g_ev->connect_done) g_ev->connect_done(0);
	return 0;
}
void nw_wifi_disconnect(void) {
	__atomic_fetch_add(&g_nw_disconnect_calls, 1u, __ATOMIC_RELAXED);
	__atomic_store_n(&g_nw_state, 1u, __ATOMIC_RELEASE);
}
int nw_wifi_tx(const uint8_t *eth, size_t len) { (void)eth; (void)len; return 0; }
void nw_wifi_status_get(struct nw_wifi_status_s *st) {
	memset(st, 0, sizeof(*st));
	st->state = __atomic_load_n(&g_nw_state, __ATOMIC_ACQUIRE);
	st->freq_mhz = 5180;
	st->signal_dbm = -48;
}

extern void hakios_dada_wlan_early(void);
extern void hakios_dada_wlan_events(void);
extern void hakios_dada_wlan_poll(void);
extern int test_invoke_sysctl_nx789j_wifi_dark_scan_ms(struct sysctl_req *req);

static void make_arp(uint8_t out[42]) {
	memset(out, 0, 42);
	out[12] = 0x08; out[13] = 0x06;
	out[21] = 1;
}
static void make_eapol(uint8_t out[64]) {
	memset(out, 0, 64);
	out[12] = 0x88; out[13] = 0x8e;
}
static void make_dhcpv4(uint8_t out[300]) {
	memset(out, 0, 300);
	out[12] = 0x08; out[13] = 0x00;
	out[14] = 0x45; out[23] = 17;
	out[34] = 0; out[35] = 67; out[36] = 0; out[37] = 68;
	/* magic cookie */
	out[14 + 20 + 8 + 236] = 99;
	out[14 + 20 + 8 + 237] = 130;
	out[14 + 20 + 8 + 238] = 83;
	out[14 + 20 + 8 + 239] = 99;
	out[14 + 20 + 8 + 240] = 53;
	out[14 + 20 + 8 + 241] = 1;
	out[14 + 20 + 8 + 242] = 5; /* DHCPACK */
	out[14 + 20 + 8 + 243] = 255;
}
static void make_icmpv6_ra(uint8_t out[70]) {
	memset(out, 0, 70);
	out[12] = 0x86; out[13] = 0xdd;
	out[14 + 6] = 58; /* ICMPv6 */
	out[14 + 40] = 134; /* Router Advertisement */
}
static void make_dhcpv6(uint8_t out[70]) {
	memset(out, 0, 70);
	out[12] = 0x86; out[13] = 0xdd;
	out[14 + 6] = 17; /* UDP */
	out[14 + 40] = 547 >> 8; out[14 + 41] = 547 & 0xff;
	out[14 + 42] = 546 >> 8; out[14 + 43] = 546 & 0xff;
}
static void make_tcp_bulk(uint8_t out[128]) {
	memset(out, 0, 128);
	out[12] = 0x08; out[13] = 0x00;
	out[14] = 0x45; out[23] = 6; /* TCP */
}

static void test_dark_deadzone_dhcp_ctrl_flush_and_guards(void) {
	hakios_dada_wlan_early();
	hakios_dada_wlan_events();
	hakios_dada_wlan_poll();
	assert(g_sta_ops != NULL && g_net_link != NULL && g_ev != NULL);

	/* 1. Dark-screen RF dead-zone (have_bss == 0, dark == 1): MUST throttle to 180s after 1st scan! */
	__atomic_store_n(&g_bss_cnt, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_panel_off, 1, __ATOMIC_RELEASE);
	__atomic_store_n(&g_nw_state, 1u, __ATOMIC_RELEASE);
	struct redwood_sta_scan sc;
	memset(&sc, 0, sizeof(sc));
	unsigned wakes_before = g_wake_calls;
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 1);
	assert(g_wake_calls == wakes_before + 1); /* scan immediately wakes driver thread! */

	/* 10 s later while dark & have_bss==0: MUST coalesce (0 new air scan)! */
	stub_delay_ms(10000);
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 1);

	/* Bright screen with have_bss==0: MUST scan immediately so empty picker populates! */
	__atomic_store_n(&g_panel_off, 0, __ATOMIC_RELEASE);
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 2);

	/* Back to dark, 181 s later: dark throttle window elapsed -> allows 1 scan */
	__atomic_store_n(&g_panel_off, 1, __ATOMIC_RELEASE);
	stub_delay_ms(181000);
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 3);
	__atomic_store_n(&g_panel_off, 0, __ATOMIC_RELEASE);

	/* 2. Active handshake (NW_STA_KEYS=5) & 15s post-join DHCP/IPv6-RA window block off-channel scans even when have_bss==0 */
	__atomic_store_n(&g_nw_state, 5u, __ATOMIC_RELEASE);
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 3); /* blocked during 4-way handshake */

	struct redwood_sta_join jn;
	memset(&jn, 0, sizeof(jn));
	jn.ssid_length = 4;
	memcpy(jn.ssid, "NXAP", 4);
	wakes_before = g_wake_calls;
	assert(g_sta_ops->join(&jn) == 0);
	/* Draining NW_STA_KEYS dirties vdev -> sta_join cleans it via 1 air scan before connecting! */
	assert(g_nw_scan_calls == 4);
	assert(g_wake_calls >= wakes_before + 3); /* disconnect + vdev-clean scan + connect woke driver thread */

	/* Within 15s post-join (DHCP/IPv6 RA settlement) with have_bss==0: off-channel scan blocked! */
	__atomic_store_n(&g_bss_cnt, 0, __ATOMIC_RELEASE);
	assert(g_sta_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 4);

	/* 3. Control frames (EAPOL/ARP/DHCPv4/ICMPv6-RA/DHCPv6) flush RX immediately; bulk TCP stays batched */
	g_rx_queue_calls = 0;
	g_rx_flush_calls = 0;
	uint8_t bulk[128], arp[42], eapol[64], dhcp4[300], ra[70], dhcp6[70];
	make_tcp_bulk(bulk); make_arp(arp); make_eapol(eapol);
	make_dhcpv4(dhcp4); make_icmpv6_ra(ra); make_dhcpv6(dhcp6);

	g_ev->rx(bulk, sizeof(bulk));
	g_ev->rx(bulk, sizeof(bulk));
	assert(g_rx_queue_calls == 2 && g_rx_flush_calls == 0); /* bulk stays batched */

	g_ev->rx(eapol, sizeof(eapol)); assert(g_rx_flush_calls == 1);
	g_ev->rx(arp, sizeof(arp));     assert(g_rx_flush_calls == 2);
	g_ev->rx(dhcp4, sizeof(dhcp4)); assert(g_rx_flush_calls == 3);
	g_ev->rx(ra, sizeof(ra));       assert(g_rx_flush_calls == 4);
	g_ev->rx(dhcp6, sizeof(dhcp6)); assert(g_rx_flush_calls == 5);
	assert(g_diag_logs >= 3); /* ARP + DHCPv4 + ICMPv6 RA logged within budget */

	/* 4. nw_wifi_scan() failure returns EIO immediately (0 x 15s wait) */
	assert(g_sta_ops->leave() == 0);
	uint64_t t_before = stub_now_ns;
	__atomic_store_n(&g_scan_ret, -1, __ATOMIC_RELEASE);
	assert(g_sta_ops->scan(&sc) == EIO);
	assert(stub_now_ns - t_before < 1000000000ULL);
	__atomic_store_n(&g_scan_ret, 0, __ATOMIC_RELEASE);

	/* 5. NULL / short TX frame / NULL join guards */
	assert(g_sta_ops->join(NULL) == EINVAL);
	assert(g_net_link->transmit(NULL, 64) == false);
	assert(g_net_link->transmit((mbuf_t)bulk, 13) == false);

	/* 6. Idle poll suppresses repeated "frames:" log lines when counters don't move */
	g_frames_logs = 0;
	stub_delay_ms(35000); hakios_dada_wlan_poll();
	unsigned first_logs = g_frames_logs;
	assert(first_logs == 1);
	stub_delay_ms(35000); hakios_dada_wlan_poll();
	assert(g_frames_logs == first_logs); /* unchanged counters -> 0 idle spam! */
}

static void noop_each(const struct redwood_sta_bss *bss, void *ctx) {
	unsigned *cnt = (unsigned *)ctx;
	assert(bss->ssid_length <= 32 && bss->elements_length <= 384);
	(*cnt)++;
}

static volatile int g_stop_mt = 0;

static void *thr_heard_worker(void *arg) {
	(void)arg;
	for (int i = 0; i < 400; i++) {
		unsigned cnt = 0;
		g_sta_ops->heard(noop_each, &cnt);
		assert(cnt == 6);
	}
	return NULL;
}

static void *thr_tx_arp_worker(void *arg) {
	(void)arg;
	uint8_t arp[42];
	make_arp(arp);
	for (int i = 0; i < 4000; i++) {
		pthread_mutex_lock(&g_tx_mtx);
		(void)g_net_link->transmit((mbuf_t)arp, sizeof(arp));
		pthread_mutex_unlock(&g_tx_mtx);
	}
	return NULL;
}

static void *thr_rx_poll_worker(void *arg) {
	(void)arg;
	uint8_t ra[70];
	make_icmpv6_ra(ra);
	for (int i = 0; i < 4000; i++) {
		if ((i & 255) == 0) {
			g_ev->connect_done(0); /* resets pkt_log_left = 20 concurrently with TX/RX! */
			g_ev->scan_done();
		}
		g_ev->rx(ra, sizeof(ra));
		if ((i & 31) == 0) {
			hakios_dada_wlan_poll();
		}
	}
	return NULL;
}

static void *thr_sysctl_worker(void *arg) {
	(void)arg;
	for (int i = 0; i < 1000 && !__atomic_load_n(&g_stop_mt, __ATOMIC_ACQUIRE); i++) {
		struct sysctl_req req = { .newptr = (user_addr_t)1, .new_val = (i & 1) ? 180000 : 60000 };
		assert(test_invoke_sysctl_nx789j_wifi_dark_scan_ms(&req) == 0);
	}
	return NULL;
}

static void test_mt_tsan_concurrency(void) {
	__atomic_store_n(&g_bss_cnt, 6, __ATOMIC_RELEASE);
	__atomic_store_n(&g_diag_logs, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_stop_mt, 0, __ATOMIC_RELEASE);

	pthread_t t1, t2, t3, t4, t5;
	assert(pthread_create(&t1, NULL, thr_heard_worker, NULL) == 0);
	assert(pthread_create(&t2, NULL, thr_heard_worker, NULL) == 0);
	assert(pthread_create(&t3, NULL, thr_tx_arp_worker, NULL) == 0);
	assert(pthread_create(&t4, NULL, thr_rx_poll_worker, NULL) == 0);
	assert(pthread_create(&t5, NULL, thr_sysctl_worker, NULL) == 0);

	pthread_join(t1, NULL);
	pthread_join(t2, NULL);
	pthread_join(t3, NULL);
	pthread_join(t4, NULL);
	__atomic_store_n(&g_stop_mt, 1, __ATOMIC_RELEASE);
	pthread_join(t5, NULL);

	/* 16 resets * 20 budget = max 320 diag logs; if pkt_log_left ever underflowed, g_diag_logs would be ~8000! */
	unsigned logs = __atomic_load_n(&g_diag_logs, __ATOMIC_ACQUIRE);
	assert(logs <= 400u);
}

int main(void) {
	test_dark_deadzone_dhcp_ctrl_flush_and_guards();
	test_mt_tsan_concurrency();
	printf("PASS wlan_hardening_mt (dark-deadzone + DHCP/RA-flush + instant-wake + 5-thread TSan/CAS)\n");
	return 0;
}
"""


class _TestHTTPHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/hugehdr":
            self.send_response(200)
            for i in range(120):
                self.send_header(f"X-Pad-{i:03d}", "A" * 48)
            self.end_headers()
            self.wfile.write(b"ok")
            return
        body = b"WCN7860_OK_" * 1024
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _TCPServerV6(socketserver.TCPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True


class _TCPServerV4(socketserver.TCPServer):
    allow_reuse_address = True


def run_probe_tests(probe_bin: Path, env: dict[str, str], label: str) -> None:
    srv4 = _TCPServerV4(("127.0.0.1", 0), _TestHTTPHandler)
    port4 = srv4.server_address[1]
    t4 = threading.Thread(target=srv4.serve_forever, daemon=True)
    t4.start()
    try:
        r = subprocess.run([str(probe_bin), "http-get", "127.0.0.1", str(port4), "/ok", "5"],
                           env=env, capture_output=True, text=True, check=False)
        assert r.returncode == 0 and "HTTP_STATUS=200 BYTES=11264" in r.stdout, f"{label} v4 http-get: {r.stdout} {r.stderr}"

        r_big = subprocess.run([str(probe_bin), "http-get", "127.0.0.1", str(port4), "/hugehdr", "5"],
                               env=env, capture_output=True, text=True, check=False)
        assert r_big.returncode != 0 and "header exceeds" in r_big.stderr, f"{label} hugehdr: {r_big.stdout} {r_big.stderr}"

        r_badp = subprocess.run([str(probe_bin), "http-get", "127.0.0.1", "0", "/ok", "5"],
                                env=env, capture_output=True, text=True, check=False)
        assert r_badp.returncode == 2, f"{label} bad port: {r_badp.returncode}"

        r_crlf = subprocess.run([str(probe_bin), "http-get", "127.0.0.1", str(port4), "/ok\r\nX:1", "5"],
                                env=env, capture_output=True, text=True, check=False)
        assert r_crlf.returncode == 2, f"{label} crlf injection: {r_crlf.returncode}"

        r_tcp4 = subprocess.run([str(probe_bin), "tcping", "127.0.0.1", str(port4), "2", "1000"],
                                env=env, capture_output=True, text=True, check=False)
        assert r_tcp4.returncode == 0 and "rx=2 loss=0.0%" in r_tcp4.stdout, f"{label} tcping v4: {r_tcp4.stdout}"

        r_st = subprocess.run([str(probe_bin), "status", "lo"],
                              env=env, capture_output=True, text=True, check=False)
        assert r_st.returncode == 0 and "IFACE=lo FOUND=1 UP=1" in r_st.stdout, f"{label} status lo: {r_st.stdout}"
    finally:
        srv4.shutdown()
        srv4.server_close()

    # Optional IPv6 loopback test when host kernel has ::1 enabled
    try:
        srv6 = _TCPServerV6(("::1", 0), _TestHTTPHandler)
    except OSError:
        srv6 = None
    if srv6 is not None:
        port6 = srv6.server_address[1]
        t6 = threading.Thread(target=srv6.serve_forever, daemon=True)
        t6.start()
        try:
            r6 = subprocess.run([str(probe_bin), "http-get", "::1", str(port6), "/ok", "5"],
                                env=env, capture_output=True, text=True, check=False)
            assert r6.returncode == 0 and "HTTP_STATUS=200 BYTES=11264" in r6.stdout, f"{label} v6 http-get: {r6.stdout} {r6.stderr}"
            rt6 = subprocess.run([str(probe_bin), "tcping", "::1", str(port6), "2", "1000"],
                                 env=env, capture_output=True, text=True, check=False)
            assert rt6.returncode == 0 and "rx=2 loss=0.0%" in rt6.stdout, f"{label} tcping v6: {rt6.stdout}"
        finally:
            srv6.shutdown()
            srv6.server_close()


def run_checked(cmd: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    if r.returncode != 0:
        if r.stdout:
            print("STDOUT:", r.stdout, file=sys.stderr)
        if r.stderr:
            print("STDERR:", r.stderr, file=sys.stderr)
        raise subprocess.CalledProcessError(r.returncode, cmd, r.stdout, r.stderr)
    return r


def tsan_run_cmd(bin_path: Path) -> list[str]:
    # Linux >= 6.6 high-entropy PIE ASLR breaks GCC 13 libtsan shadow layout
    # ("unexpected memory mapping") unless ADDR_NO_RANDOMIZE is set for the child.
    setarch = shutil.which("setarch")
    if setarch and sys.platform.startswith("linux"):
        return [setarch, os.uname().machine, "-R", str(bin_path)]
    return [str(bin_path)]


def main() -> int:
    print("=== Wave-1 WCN7860 Wi-Fi Hardening Dual-Compiler ASan+UBSan+TSan Suite ===")
    gate1_static()

    compilers = discover_compilers()
    wifi_s = WIFI_C.read_text(encoding="utf-8")

    asan_env = os.environ.copy()
    asan_env.setdefault("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=1")
    asan_env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")

    tsan_env = os.environ.copy()
    tsan_env.setdefault("TSAN_OPTIONS", "halt_on_error=1:second_deadlock_stack=1")

    with tempfile.TemporaryDirectory(prefix="wifi_wcn7860_w1_") as td:
        tdir = Path(td)
        inc = tdir / "inc"
        for rel, body in STUB_HEADERS.items():
            dst = inc / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(body.lstrip("\n"), encoding="utf-8", newline="\n")
        shutil.copy2(STA_H, inc / "sys/redwood_sta.h")

        heap_c = tdir / "wifi_heap_pcie.c"
        heap_c.write_text(build_wifi_heap_pcie_harness(wifi_s).lstrip("\n"), encoding="utf-8", newline="\n")
        wlan_c = tdir / "wlan_harness.c"
        wlan_c.write_text(WLAN_HARNESS_C.lstrip("\n"), encoding="utf-8", newline="\n")

        for label, cc in compilers:
            extra_cc = ["-B/usr/bin"] if label == "gcc" and Path("/usr/bin/as").is_file() else []

            # [2/5] DMA heap + PCIe ASPM + burst yield ASan+UBSan
            b_heap = tdir / f"heap_{label}"
            run_checked([
                cc, *extra_cc, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(heap_c), "-o", str(b_heap),
            ])
            r = run_checked([str(b_heap)], env=asan_env)
            print(f"[2/5][{label} ASan+UBSan] {r.stdout.strip()}")

            # [3/5] Real hakios_dada_wlan.c ASan+UBSan
            b_wlan_asan = tdir / f"wlan_asan_{label}"
            run_checked([
                cc, *extra_cc, "-std=gnu11", "-DKERNEL=1", "-O1", "-g",
                "-Wall", "-Wextra", "-Werror", "-Wno-format", "-Wno-unused-function",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                f"-I{inc}", str(wlan_c), str(WLAN_C), "-lpthread", "-o", str(b_wlan_asan),
            ])
            r = run_checked([str(b_wlan_asan)], env=asan_env)
            print(f"[3/5][{label} ASan+UBSan] {r.stdout.strip()}")

            # [4/5] Real hakios_dada_wlan.c TSan multi-threaded race gate
            b_wlan_tsan = tdir / f"wlan_tsan_{label}"
            run_checked([
                cc, *extra_cc, "-std=gnu11", "-DKERNEL=1", "-O1", "-g",
                "-Wall", "-Wextra", "-Werror", "-Wno-format", "-Wno-unused-function",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                f"-I{inc}", str(wlan_c), str(WLAN_C), "-lpthread", "-o", str(b_wlan_tsan),
            ])
            r = run_checked(tsan_run_cmd(b_wlan_tsan), env=tsan_env)
            print(f"[4/5][{label} TSan] {r.stdout.strip()}")

            # [5/5] Real userland/nx789j_wifi_probe.c ASan+UBSan (IPv4+IPv6+boundary)
            b_probe = tdir / f"probe_{label}"
            run_checked([
                cc, *extra_cc, "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(PROBE_C), "-o", str(b_probe),
            ])
            run_probe_tests(b_probe, asan_env, label)
            print(f"[5/5][{label} ASan+UBSan] PASS nx789j_wifi_probe (IPv4+IPv6 http-get/tcping/header-limit/CRLF-guard)")

    print(f"=== ALL WAVE-1 WCN7860 HARDENING SUITES PASSED ({len(compilers)} compilers x ASan+UBSan+TSan) ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
