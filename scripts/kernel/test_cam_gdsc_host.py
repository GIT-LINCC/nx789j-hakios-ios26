#!/usr/bin/env python3
"""Host ASan+LSan+UBSan + multi-threaded hardware-FSM test suite for P0 #1:
  SM8750 shared CAMCC/GCC/titan_top_gdsc/PLL0 power coordinator (hakios_dada_camera.c)
  and Spectra Titan 980 dual-ICP complete clock/PLL/RCG/GDSC teardown (nx789j_spectra_hw.c).

Extracts and compiles the REAL production C coordinator and Spectra clock blocks
directly against a cycle-accurate simulated SM8750 GCC + CAMCC + Taycan PLL0/1/2 +
RCG2 + CBCR + GDSC (titan_top, ipe0, ofe) hardware FSM that permanently wedges
titan_top_gdsc at gdscr=0x050e0000, cfg=0x00000000 if ANY child CBCR, RCG ROOT_EN,
non-XO RCG source, sub-GDSC, or PLL0/1/2 is left active when titan_top_gdsc collapses.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

C_HARNESS = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define HAKIOS_CAMCC_HOST_TEST 1
#define NX789J_SPECTRA_HOST_TEST 1
#define KERNEL 1
#include "hakios_rpmh.h"
#undef KERNEL
#include "nx789j_spectra_private.h"

/* ---- Simulated SM8750 GCC + CAMCC + CPAS Hardware FSM --------------------------------------- */

#define SIM_GCC_BASE   ((vm_offset_t)0x10000000ULL)
#define SIM_CAMCC_BASE ((vm_offset_t)0x20000000ULL)
#define SIM_CPAS_BASE  ((vm_offset_t)0x30000000ULL)
#define SIM_GCC_SIZE   0x000b0000u
#define SIM_CAMCC_SIZE 0x00020000u
#define SIM_CPAS_SIZE  0x00001000u

static pthread_mutex_t g_hw_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_camcc_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_live_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_spectra_mtx = PTHREAD_MUTEX_INITIALIZER;

struct sim_hw_state {
	uint32_t gcc[SIM_GCC_SIZE / 4u];
	uint32_t camcc[SIM_CAMCC_SIZE / 4u];
	uint32_t cpas[SIM_CPAS_SIZE / 4u];

	bool titan_wedged;          /* permanent 0x050e0000 wedge until cold reset */
	char wedge_reason[256];

	/* Fault injection knobs */
	bool fail_titan_gdsc_on;
	bool fail_pll0_lock;
	bool fail_pll1_lock;
	bool fail_pll2_lock;
	bool fail_ipe0_gdsc_on;
	bool fail_ofe_gdsc_on;
	bool fail_cbcr_enable_active;
	uint32_t fail_cbcr_off;

	/* Telemetry */
	uint32_t titan_on_count;
	uint32_t titan_off_count;
	uint32_t mm1_spectra_votes;
	uint32_t mm1_spectra_releases;
	bool     mm1_vote_active;
	uint32_t cold_camcc_faults;
	uint32_t pll_kill_under_rcg_faults;
	bool allow_expected_wedge;  /* set only during negative-proof Suite 0 */
};

static struct sim_hw_state g_hw;
struct spectra_controller g_spectra;

static const uint32_t g_all_camcc_rcgs[] = {
	/* 4 shared */
	0x11364u, 0x10100u, 0x100dcu, 0x112e8u,
	/* 4 spectra */
	0x11214u, 0x1123cu, 0x10190u, 0x1011cu,
	/* 7 live */
	0x11068u, 0x10000u, 0x10024u, 0x10044u, 0x10064u, 0x11150u, 0x1117cu,
};

static const uint32_t g_all_camcc_cbcrs[] = {
	/* 8 top/CAMNOC */
	0x113acu, 0x1139cu, 0x11360u, 0x11348u, 0x11320u, 0x11324u, 0x11300u, 0x11310u,
	/* 14 live */
	0x111a8u, 0x11168u, 0x11178u, 0x11194u, 0x111a4u, 0x10020u,
	0x10018u, 0x1001cu, 0x1003cu, 0x10040u, 0x1005cu, 0x10060u, 0x1007cu, 0x10080u,
	/* 8 ICP0/IPE */
	0x11264u, 0x1122cu, 0x101d4u, 0x101d8u, 0x101dcu, 0x101a8u, 0x101bcu, 0x101b8u,
	/* 12 ICP1/OFE */
	0x11268u, 0x11254u, 0x10118u, 0x100f4u, 0x100f8u, 0x100fcu,
	0x10134u, 0x10148u, 0x1015cu, 0x10144u, 0x10158u, 0x1016cu,
};

static const uint32_t g_all_gcc_cbcrs[] = {
	0x26004u, 0x26008u, 0x2600cu, 0x26010u, 0x26014u, 0x26024u, 0x26034u,
};

static bool
sim_is_pll_on(uint32_t base)
{
	uint32_t mode = g_hw.camcc[(base + 0x000u) >> 2];
	uint32_t op = g_hw.camcc[(base + 0x004u) >> 2];
	return ((op & 1u) != 0) || ((mode & ((1u << 0) | (1u << 2))) != 0);
}

static bool
sim_is_pll_locked(uint32_t base)
{
	uint32_t mode = g_hw.camcc[(base + 0x000u) >> 2];
	uint32_t op = g_hw.camcc[(base + 0x004u) >> 2];
	return ((op & 1u) != 0) && ((mode & (1u << 0)) != 0) && ((mode & (1u << 31)) != 0);
}

static bool
sim_is_gcc_cbcr(uint32_t off)
{
	for (size_t i = 0; i < sizeof(g_all_gcc_cbcrs) / sizeof(g_all_gcc_cbcrs[0]); i++) {
		if (g_all_gcc_cbcrs[i] == off) return true;
	}
	return off == 0xa0004u;
}

static bool
sim_is_camcc_cbcr(uint32_t off)
{
	for (size_t i = 0; i < sizeof(g_all_camcc_cbcrs) / sizeof(g_all_camcc_cbcrs[0]); i++) {
		if (g_all_camcc_cbcrs[i] == off) return true;
	}
	return false;
}

static bool
sim_is_camcc_rcg_cmd(uint32_t off)
{
	for (size_t i = 0; i < sizeof(g_all_camcc_rcgs) / sizeof(g_all_camcc_rcgs[0]); i++) {
		if (g_all_camcc_rcgs[i] == off) return true;
	}
	return false;
}

static void
sim_hw_cold_reset(void)
{
	pthread_mutex_lock(&g_hw_mtx);
	memset(&g_hw, 0, sizeof(g_hw));
	/* All CBCRs start halted (bit 31 = CLK_OFF = 1) */
	for (size_t i = 0; i < sizeof(g_all_gcc_cbcrs) / sizeof(g_all_gcc_cbcrs[0]); i++) {
		g_hw.gcc[g_all_gcc_cbcrs[i] >> 2] = (1u << 31) | 2u; /* CLK_OFF | HWCG */
	}
	g_hw.gcc[0xa0004u >> 2] = (1u << 31) | 2u;
	for (size_t i = 0; i < sizeof(g_all_camcc_cbcrs) / sizeof(g_all_camcc_cbcrs[0]); i++) {
		g_hw.camcc[g_all_camcc_cbcrs[i] >> 2] = (1u << 31) | 2u;
	}
	/* All RCGs start root-off (bit 31 = ROOT_OFF = 1, ROOT_EN = 0, CFG = 0) */
	for (size_t i = 0; i < sizeof(g_all_camcc_rcgs) / sizeof(g_all_camcc_rcgs[0]); i++) {
		g_hw.camcc[g_all_camcc_rcgs[i] >> 2] = (1u << 31);
	}
	/* All GDSCs start collapsed (SW_COLLAPSE = 1, CFG PWR_ON = 0) */
	g_hw.camcc[0x1134cu >> 2] = 0x050e0001u;
	g_hw.camcc[0x11350u >> 2] = 0x00000000u;
	g_hw.camcc[0x1017cu >> 2] = 0x00000001u;
	g_hw.camcc[0x10180u >> 2] = 0x00000000u;
	g_hw.camcc[0x100c8u >> 2] = 0x00000001u;
	g_hw.camcc[0x100ccu >> 2] = 0x00000000u;
	pthread_mutex_unlock(&g_hw_mtx);
}

static bool
sim_check_titan_collapse_safe(char *why, size_t why_sz)
{
	/* 1. Check PLL0, PLL1, PLL2 */
	const uint32_t plls[3] = { 0x0000u, 0x1000u, 0x2000u };
	for (int i = 0; i < 3; i++) {
		if (sim_is_pll_on(plls[i])) {
			snprintf(why, why_sz, "PLL%d still ON (mode=%#x op=%#x)",
			    i, g_hw.camcc[(plls[i] + 0u) >> 2], g_hw.camcc[(plls[i] + 4u) >> 2]);
			return false;
		}
	}
	/* 2. Check sub-GDSCs ipe0 & ofe */
	if ((g_hw.camcc[0x10180u >> 2] & (1u << 16)) != 0 || (g_hw.camcc[0x1017cu >> 2] & 2u) != 0) {
		snprintf(why, why_sz, "ipe0_gdsc still active (gdscr=%#x cfg=%#x)",
		    g_hw.camcc[0x1017cu >> 2], g_hw.camcc[0x10180u >> 2]);
		return false;
	}
	if ((g_hw.camcc[0x100ccu >> 2] & (1u << 16)) != 0 || (g_hw.camcc[0x100c8u >> 2] & 2u) != 0) {
		snprintf(why, why_sz, "ofe_gdsc still active (gdscr=%#x cfg=%#x)",
		    g_hw.camcc[0x100c8u >> 2], g_hw.camcc[0x100ccu >> 2]);
		return false;
	}
	/* 3. Check ALL CAMCC RCGs */
	for (size_t i = 0; i < sizeof(g_all_camcc_rcgs) / sizeof(g_all_camcc_rcgs[0]); i++) {
		uint32_t off = g_all_camcc_rcgs[i];
		uint32_t cmd = g_hw.camcc[off >> 2];
		uint32_t cfg = g_hw.camcc[(off + 4u) >> 2];
		if ((cmd & 2u) != 0 || (cfg & 0x371fu) != 0) {
			snprintf(why, why_sz, "RCG %#x still active (cmd=%#x cfg=%#x)", off, cmd, cfg);
			return false;
		}
	}
	/* 4. Check ALL CAMCC CBCRs (incl. camnoc_xo 0x11324 & camnoc_nrt_axi 0x11310!) */
	for (size_t i = 0; i < sizeof(g_all_camcc_cbcrs) / sizeof(g_all_camcc_cbcrs[0]); i++) {
		uint32_t off = g_all_camcc_cbcrs[i];
		uint32_t v = g_hw.camcc[off >> 2];
		if ((v & 1u) != 0) {
			snprintf(why, why_sz, "CAMCC CBCR %#x still enabled (val=%#x)", off, v);
			return false;
		}
	}
	return true;
}

static uint32_t
sim_mmio_rd(vm_offset_t addr)
{
	pthread_mutex_lock(&g_hw_mtx);
	uint32_t val = UINT32_MAX;
	if (addr >= SIM_GCC_BASE && addr < SIM_GCC_BASE + SIM_GCC_SIZE) {
		val = g_hw.gcc[(addr - SIM_GCC_BASE) >> 2];
	} else if (addr >= SIM_CAMCC_BASE && addr < SIM_CAMCC_BASE + SIM_CAMCC_SIZE) {
		if ((g_hw.gcc[0x26004u >> 2] & (1u << 31)) != 0) {
			g_hw.cold_camcc_faults++;
			fprintf(stderr, "FATAL: CAMCC read +%#x while gcc_camera_ahb is HALTED!\n",
			    (unsigned)(addr - SIM_CAMCC_BASE));
			pthread_mutex_unlock(&g_hw_mtx);
			abort();
		}
		val = g_hw.camcc[(addr - SIM_CAMCC_BASE) >> 2];
	} else if (addr >= SIM_CPAS_BASE && addr < SIM_CPAS_BASE + SIM_CPAS_SIZE) {
		val = g_hw.cpas[(addr - SIM_CPAS_BASE) >> 2];
	} else {
		fprintf(stderr, "FATAL: unknown MMIO rd %#llx\n", (unsigned long long)addr);
		pthread_mutex_unlock(&g_hw_mtx);
		abort();
	}
	pthread_mutex_unlock(&g_hw_mtx);
	return val;
}

static void
sim_mmio_wr(vm_offset_t addr, uint32_t v)
{
	pthread_mutex_lock(&g_hw_mtx);
	if (addr >= SIM_GCC_BASE && addr < SIM_GCC_BASE + SIM_GCC_SIZE) {
		uint32_t off = (uint32_t)(addr - SIM_GCC_BASE);
		if (sim_is_gcc_cbcr(off)) {
			if (off == 0x26004u && (v & 1u) == 0 &&
			    (g_hw.camcc[0x11350u >> 2] & (1u << 16)) != 0) {
				fprintf(stderr, "FATAL: gcc_camera_ahb disabled while titan_top_gdsc is ON!\n");
				pthread_mutex_unlock(&g_hw_mtx);
				abort();
			}
			if ((v & 1u) != 0) {
				if (g_hw.fail_cbcr_enable_active && g_hw.fail_cbcr_off == off) {
					g_hw.gcc[off >> 2] = (v & 0x7fffffffu) | (1u << 31);
				} else {
					g_hw.gcc[off >> 2] = (v & 0x7fffffffu); /* CLK_OFF=0 */
				}
			} else {
				g_hw.gcc[off >> 2] = (v & 0x7fffffffu) | (1u << 31); /* CLK_OFF=1 */
			}
		} else {
			g_hw.gcc[off >> 2] = v;
		}
	} else if (addr >= SIM_CAMCC_BASE && addr < SIM_CAMCC_BASE + SIM_CAMCC_SIZE) {
		uint32_t off = (uint32_t)(addr - SIM_CAMCC_BASE);
		if ((g_hw.gcc[0x26004u >> 2] & (1u << 31)) != 0) {
			g_hw.cold_camcc_faults++;
			fprintf(stderr, "FATAL: CAMCC write +%#x while gcc_camera_ahb is HALTED!\n", off);
			pthread_mutex_unlock(&g_hw_mtx);
			abort();
		}
		if (off == 0x1134cu) {
			/* titan_top_gdsc */
			if (g_hw.titan_wedged) {
				/* Permanently wedged at 0x050e0000, cfg=0 until cold reset */
				g_hw.camcc[0x1134cu >> 2] = 0x050e0000u;
				g_hw.camcc[0x11350u >> 2] = 0x00000000u;
			} else if ((v & 1u) == 0) {
				/* Power ON request */
				if (g_hw.fail_titan_gdsc_on) {
					g_hw.camcc[0x1134cu >> 2] = 0x050e0000u;
					g_hw.camcc[0x11350u >> 2] = 0x00000000u;
				} else {
					bool was_off = (g_hw.camcc[0x11350u >> 2] & (1u << 16)) == 0;
					g_hw.camcc[0x1134cu >> 2] = (v & ~1u) | (1u << 31);
					g_hw.camcc[0x11350u >> 2] = (1u << 16);
					if (was_off) g_hw.titan_on_count++;
				}
			} else {
				/* Collapse request */
				bool was_on = (g_hw.camcc[0x11350u >> 2] & (1u << 16)) != 0;
				char why[256] = { 0 };
				if (was_on && !sim_check_titan_collapse_safe(why, sizeof(why))) {
					g_hw.titan_wedged = true;
					snprintf(g_hw.wedge_reason, sizeof(g_hw.wedge_reason), "%s", why);
					g_hw.camcc[0x1134cu >> 2] = 0x050e0000u;
					g_hw.camcc[0x11350u >> 2] = 0x00000000u;
					if (!g_hw.allow_expected_wedge) {
						fprintf(stderr, "FATAL: titan_top_gdsc WEDGED at 0x050e0000! Cause: %s\n", why);
						pthread_mutex_unlock(&g_hw_mtx);
						abort();
					}
				} else {
					g_hw.camcc[0x1134cu >> 2] = (v & ~(1u << 31)) | 1u;
					g_hw.camcc[0x11350u >> 2] = 0x00000000u;
					if (was_on) g_hw.titan_off_count++;
				}
			}
		} else if (off == 0x1017cu || off == 0x100c8u) {
			/* Sub-GDSCs: ipe0 (0x1017c) / ofe (0x100c8) */
			uint32_t cfg_off = off + 4u;
			bool fail = (off == 0x1017cu) ? g_hw.fail_ipe0_gdsc_on : g_hw.fail_ofe_gdsc_on;
			if ((v & 1u) == 0) {
				if (fail) {
					g_hw.camcc[off >> 2] = v & ~(1u << 31);
					g_hw.camcc[cfg_off >> 2] = 0u;
				} else {
					g_hw.camcc[off >> 2] = v | (1u << 31);
					g_hw.camcc[cfg_off >> 2] = (1u << 16);
				}
			} else {
				g_hw.camcc[off >> 2] = (v & ~(1u << 31)) | 1u;
				g_hw.camcc[cfg_off >> 2] = 0u;
			}
		} else if (off == 0x0004u || off == 0x1004u || off == 0x2004u) {
			/* PLL0/1/2 OPMODE */
			uint32_t pbase = off & ~0xfffu;
			int pidx = (int)(pbase >> 12);
			g_hw.camcc[off >> 2] = v;
			if ((v & 1u) != 0) {
				bool fail = (pidx == 0) ? g_hw.fail_pll0_lock :
				            (pidx == 1) ? g_hw.fail_pll1_lock : g_hw.fail_pll2_lock;
				if (!fail && (g_hw.camcc[pbase >> 2] & (1u << 2)) != 0) {
					g_hw.camcc[pbase >> 2] |= (1u << 31); /* LOCK_DET */
				} else {
					g_hw.camcc[pbase >> 2] &= ~(1u << 31);
				}
			} else {
				/* Verify no active RCG still points to this PLL when turning off */
				for (size_t i = 0; i < sizeof(g_all_camcc_rcgs) / sizeof(g_all_camcc_rcgs[0]); i++) {
					uint32_t roff = g_all_camcc_rcgs[i];
					uint32_t rcfg = g_hw.camcc[(roff + 4u) >> 2];
					uint32_t src = (rcfg >> 8) & 0x7u;
					bool uses = (pidx == 0 && (src == 1u || src == 2u)) ||
					            (pidx == 1 && src == 4u) ||
					            (pidx == 2 && src == 5u);
					if (uses) {
						g_hw.pll_kill_under_rcg_faults++;
						if (!g_hw.allow_expected_wedge) {
							fprintf(stderr, "FATAL: PLL%d disabled while RCG %#x still sourced from it (cfg=%#x)!\n",
							    pidx, roff, rcfg);
							pthread_mutex_unlock(&g_hw_mtx);
							abort();
						}
					}
				}
				g_hw.camcc[pbase >> 2] &= ~(1u << 31);
			}
		} else if (sim_is_camcc_rcg_cmd(off)) {
			/* RCG CMD: UPDATE bit 0 self-clears; ROOT_OFF bit 31 tracks !ROOT_EN */
			uint32_t nv = v & ~1u;
			if ((nv & 2u) != 0) {
				nv &= ~(1u << 31);
			} else {
				nv |= (1u << 31);
			}
			g_hw.camcc[off >> 2] = nv;
		} else if (sim_is_camcc_cbcr(off)) {
			if ((v & 1u) != 0) {
				bool blocked = false;
				if (g_hw.fail_cbcr_enable_active && g_hw.fail_cbcr_off == off) {
					blocked = true;
				}
				if ((g_hw.camcc[0x11350u >> 2] & (1u << 16)) == 0) {
					blocked = true;
				}
				if ((off == 0x101a8u || off == 0x101bcu) && !sim_is_pll_locked(0x1000u)) {
					blocked = true;
				}
				if ((off == 0x10134u || off == 0x10148u || off == 0x1015cu) && !sim_is_pll_locked(0x2000u)) {
					blocked = true;
				}
				g_hw.camcc[off >> 2] = blocked ? ((v & 0x7fffffffu) | (1u << 31)) : (v & 0x7fffffffu);
			} else {
				g_hw.camcc[off >> 2] = (v & 0x7fffffffu) | (1u << 31);
			}
		} else {
			g_hw.camcc[off >> 2] = v;
		}
	} else if (addr >= SIM_CPAS_BASE && addr < SIM_CPAS_BASE + SIM_CPAS_SIZE) {
		g_hw.cpas[(addr - SIM_CPAS_BASE) >> 2] = v;
	} else {
		fprintf(stderr, "FATAL: unknown MMIO wr %#llx\n", (unsigned long long)addr);
		pthread_mutex_unlock(&g_hw_mtx);
		abort();
	}
	pthread_mutex_unlock(&g_hw_mtx);
}

/* Coordinator & Spectra host macros/shims */
#define CAMCC_LOCK()            pthread_mutex_lock(&g_camcc_mtx)
#define CAMCC_UNLOCK()          pthread_mutex_unlock(&g_camcc_mtx)
#define CAMCC_MAP_GCC()         SIM_GCC_BASE
#define CAMCC_MAP_CAMCC()       SIM_CAMCC_BASE
#define CAMCC_RD(a)             sim_mmio_rd(a)
#define CAMCC_WR(a, v)          sim_mmio_wr((a), (v))
#define CAMCC_US(n)             ((void)(n))
#define CAMCC_SPIN_US(n)        ((void)(n))
static void __attribute__((format(printf, 1, 2))) sim_noop_log(const char *fmt, ...) { (void)fmt; }
#define CAMCC_LOG(...)          sim_noop_log(__VA_ARGS__)

static inline uint32_t sp_r32(vm_offset_t base, uint32_t off) { return sim_mmio_rd(base + off); }
static inline void sp_w32(vm_offset_t base, uint32_t off, uint32_t v) { sim_mmio_wr(base + off, v); }
static inline void sp_sleep_us(uint32_t n) { (void)n; }
static inline void sp_spin_us(uint32_t n) { (void)n; }
static inline vm_offset_t ml_io_map(vm_offset_t pa, size_t sz) {
	(void)sz;
	if (pa == SPECTRA_CPAS_TOP_PHYS) return SIM_CPAS_BASE;
	if (pa == SPECTRA_GCC_PHYS) return SIM_GCC_BASE;
	if (pa == SPECTRA_CAMCC_PHYS) return SIM_CAMCC_BASE;
	return 0;
}

bool hakios_rpmh_arc_request(uint32_t client, const char *name, uint32_t lvl) {
	(void)client; (void)name; (void)lvl; return true;
}
uint32_t hakios_rpmh_bcm_kbps(const char *name, uint64_t kbps, uint32_t div) {
	(void)name; (void)kbps; (void)div; return 100u;
}
bool hakios_rpmh_bcm_request(uint32_t client, const char *name, uint32_t vx, uint32_t vy, bool ka) {
	(void)client; (void)ka;
	if (strcmp(name, "MM1") == 0) {
		/* SM8750 bcm_mm1 uses enable_mask=BIT(0) -> valid votes are (0, 1) on and (0, 0) off;
		 * passing bandwidth-scaled 0x3fff in vx/vy wedges the RPMh BCM VCD (commit 1776b89). */
		assert(vx == 0u && vy <= 1u);
		pthread_mutex_lock(&g_hw_mtx);
		if (vx != 0u || vy != 0u) {
			g_hw.mm1_spectra_votes++;
			g_hw.mm1_vote_active = true;
		} else {
			g_hw.mm1_spectra_releases++;
			g_hw.mm1_vote_active = false;
		}
		pthread_mutex_unlock(&g_hw_mtx);
	} else if (strcmp(name, "MM0") == 0 || strcmp(name, "MC0") == 0) {
		assert(vx <= 0x1000u && vy <= 0x1000u);
	}
	return true;
}

#undef spectra_say
#define spectra_say(...)        sim_noop_log(__VA_ARGS__)

/* Include REAL production coordinator from hakios_dada_camera.c */
#include "camcc_coordinator.inc"

/* Include REAL production Spectra core clock manager from nx789j_spectra_hw.c */
#include "spectra_clocks.inc"

/* ---- Helpers to simulate live camera (s3b_clocks_up_phy / down / quiesce) ------------------- */

static const uint32_t g_live_rcgs[4] = { 0x11068u, 0x10044u, 0x11150u, 0x1117cu };
static const uint32_t g_live_cfgs[4] = { 0x104u,   0x105u,   0x104u,   0x104u   };
static const uint32_t g_live_cbcrs[8] = {
	0x111a8u, 0x11168u, 0x11178u, 0x11194u, 0x111a4u, 0x10020u, 0x1005cu, 0x10060u
};

static bool
sim_live_camera_open(void)
{
	pthread_mutex_lock(&g_live_mtx);
	vm_offset_t gcc = 0, cc = 0;
	if (!hakios_camcc_top_get(&gcc, &cc)) {
		pthread_mutex_unlock(&g_live_mtx);
		return false;
	}
	for (int i = 0; i < 4; i++) {
		assert(camcc_rcg_set_one(cc, g_live_rcgs[i], g_live_cfgs[i], "live_rcg"));
	}
	for (int i = 0; i < 8; i++) {
		assert(camcc_cbcr_enable_one(cc, g_live_cbcrs[i], false, true, "live_cbcr"));
	}
	/* Transient NRT/SF vote around SCM static QoS update (matches s3b_clocks_up_phy) */
	bool nrt = hakios_camcc_nrt_get();
	assert(nrt);
	assert((sim_mmio_rd(cc + CAMCC_CBCR_CAMNOC_NRT_AXI) & 1u) != 0);
	hakios_camcc_nrt_put();
	pthread_mutex_unlock(&g_live_mtx);
	return true;
}

static void
sim_live_camera_close(void)
{
	pthread_mutex_lock(&g_live_mtx);
	for (int i = 7; i >= 0; i--) {
		camcc_cbcr_disable_one(SIM_CAMCC_BASE, g_live_cbcrs[i], false, false);
	}
	for (int i = 3; i >= 0; i--) {
		camcc_rcg_park_one(SIM_CAMCC_BASE, g_live_rcgs[i], false);
	}
	hakios_camcc_top_put();
	pthread_mutex_unlock(&g_live_mtx);
}

static void
sim_live_camera_quiesce(void)
{
	if ((sim_mmio_rd(SIM_GCC_BASE + CAMCC_GCC_CAM_AHB_CBCR) & (1u << 31)) == 0) {
		for (int i = 7; i >= 0; i--) {
			camcc_cbcr_disable_one(SIM_CAMCC_BASE, g_live_cbcrs[i], false, true);
		}
		for (int i = 3; i >= 0; i--) {
			camcc_rcg_park_one(SIM_CAMCC_BASE, g_live_rcgs[i], true);
		}
	}
	hakios_camcc_quiesce_release_lockless(false);
}

static void
assert_all_hw_100pct_off(const char *ctx)
{
	pthread_mutex_lock(&g_hw_mtx);
	assert(!g_hw.titan_wedged);
	assert(!g_hw.mm1_vote_active);
	assert(g_hw.cold_camcc_faults == 0u);
	assert(g_hw.pll_kill_under_rcg_faults == 0u);
	/* All 7 shared GCC camera CBCRs OFF */
	for (size_t i = 0; i < sizeof(g_all_gcc_cbcrs) / sizeof(g_all_gcc_cbcrs[0]); i++) {
		uint32_t off = g_all_gcc_cbcrs[i];
		uint32_t v = g_hw.gcc[off >> 2];
		if ((v & 1u) != 0 || (v & (1u << 31)) == 0) {
			fprintf(stderr, "FAIL [%s]: GCC CBCR %#x leaked ON (%#x)\n", ctx, off, v);
			abort();
		}
	}
	/* All 3 GDSCs collapsed */
	assert((g_hw.camcc[0x11350u >> 2] & (1u << 16)) == 0);
	assert((g_hw.camcc[0x1134cu >> 2] & 1u) != 0);
	assert((g_hw.camcc[0x10180u >> 2] & (1u << 16)) == 0);
	assert((g_hw.camcc[0x100ccu >> 2] & (1u << 16)) == 0);
	/* All 3 PLLs OFF */
	assert(!sim_is_pll_on(0x0000u));
	assert(!sim_is_pll_on(0x1000u));
	assert(!sim_is_pll_on(0x2000u));
	/* All 15 CAMCC RCGs parked to XO with ROOT_EN=0 */
	for (size_t i = 0; i < sizeof(g_all_camcc_rcgs) / sizeof(g_all_camcc_rcgs[0]); i++) {
		uint32_t off = g_all_camcc_rcgs[i];
		uint32_t cmd = g_hw.camcc[off >> 2];
		uint32_t cfg = g_hw.camcc[(off + 4u) >> 2];
		if ((cmd & 2u) != 0 || (cfg & 0x371fu) != 0) {
			fprintf(stderr, "FAIL [%s]: RCG %#x leaked (cmd=%#x cfg=%#x)\n", ctx, off, cmd, cfg);
			abort();
		}
	}
	/* All 42 CAMCC CBCRs OFF */
	for (size_t i = 0; i < sizeof(g_all_camcc_cbcrs) / sizeof(g_all_camcc_cbcrs[0]); i++) {
		uint32_t off = g_all_camcc_cbcrs[i];
		uint32_t v = g_hw.camcc[off >> 2];
		if ((v & 1u) != 0) {
			fprintf(stderr, "FAIL [%s]: CAMCC CBCR %#x leaked ON (%#x)\n", ctx, off, v);
			abort();
		}
	}
	pthread_mutex_unlock(&g_hw_mtx);

	uint32_t top_r = 99u, sp_r = 99u;
	hakios_camcc_get_refcounts(&top_r, &sp_r);
	assert(top_r == 0u && sp_r == 0u);
	assert(!g_spectra.camcc_top_held && !g_spectra.core_clocks_on[0] && !g_spectra.core_clocks_on[1]);
}

static void
reset_all_state(void)
{
	sim_hw_cold_reset();
	memset(&g_spectra, 0, sizeof(g_spectra));
	camcc_coord_gcc_va = 0;
	camcc_coord_cc_va = 0;
	camcc_cam_refs = 0;
	camcc_sp_refs = 0;
	camcc_nrt_refs = 0;
	camcc_top_hw_on = false;
	camcc_nrt_hw_on = false;
	camcc_cam_refs_atomic = 0;
	camcc_sp_refs_atomic = 0;
	camcc_nrt_refs_atomic = 0;
	camcc_top_hw_atomic = 0;
	camcc_nrt_hw_atomic = 0;
}

/* ---- Suite 0: Negative proof that FSM simulator traps the exact old t153 leak bugs ---------- */
static void
test_suite0_negative_fsm_trap(void)
{
	/* Verify leaking ANY of (PLL1, camnoc_xo 0x11324, camnoc_nrt_axi 0x11310, ICP0 RCG ROOT_EN)
	 * wedges titan_top_gdsc at 0x050e0000 and breaks subsequent reopen! */
	for (int leak_kind = 0; leak_kind < 4; leak_kind++) {
		reset_all_state();
		g_hw.allow_expected_wedge = true;
		assert(hakios_camcc_top_get(NULL, NULL));
		if (leak_kind == 0) {
			/* Simulate old t153 leaking PLL1 ON */
			assert(sp_taycan_pll_up(SIM_CAMCC_BASE, SPECTRA_CAMCC_PLL1_BASE, 0x22u, 0xa2aau, 0x400u, "PLL1", NULL));
		} else if (leak_kind == 1) {
			/* Simulate old t153 leaking camnoc_nrt_axi 0x11310 ON (not closed before GDSC collapse) */
			sim_mmio_wr(SIM_CAMCC_BASE + 0x11310u, 1u);
		} else if (leak_kind == 2) {
			/* Simulate old t153 leaking ICP0 RCG ROOT_EN=1 */
			assert(sp_rcg_set(SIM_CAMCC_BASE, SPECTRA_CAMCC_ICP0_RCGR, 0x203u, "icp0"));
		} else {
			/* Simulate old t153 leaking camnoc_xo 0x11324 ON while directly collapsing titan_top_gdsc */
			sim_mmio_wr(SIM_CAMCC_BASE + 0x11324u, 1u);
			sim_mmio_wr(SIM_CAMCC_BASE + 0x1134cu, sim_mmio_rd(SIM_CAMCC_BASE + 0x1134cu) | 1u);
			assert(g_hw.titan_wedged);
			assert(sim_mmio_rd(SIM_CAMCC_BASE + 0x1134cu) == 0x050e0000u);
			assert(sim_mmio_rd(SIM_CAMCC_BASE + 0x11350u) == 0x00000000u);
			continue;
		}
		if (leak_kind == 1) {
			/* Manually collapse without coordinator disabling 0x11310 */
			sim_mmio_wr(SIM_CAMCC_BASE + 0x1134cu, sim_mmio_rd(SIM_CAMCC_BASE + 0x1134cu) | 1u);
		} else {
			/* Coordinator top_put collapses titan_top_gdsc while leaked Spectra PLL1 / ICP0 RCG is still active */
			hakios_camcc_top_put();
		}
		assert(g_hw.titan_wedged);
		assert(g_hw.camcc[0x1134cu >> 2] == 0x050e0000u);
		assert(g_hw.camcc[0x11350u >> 2] == 0x00000000u);
		/* Next camera open MUST fail with wedged GDSC (exact live black-screen repro!) */
		if (leak_kind != 1) {
			assert(!hakios_camcc_top_get(NULL, NULL));
		}
	}
	printf("  [PASS] Suite 0: FSM simulator traps PLL1/ICP0_RCG/camnoc_xo/nrt_axi leak -> 0x050e0000 wedge\n");
}

/* ---- Suite 1: Cold-boot user flow (orig=OFF): Camera -> 1F -> 5F -> Close -> Reopen x5 ------ */
static void
test_suite1_user_cold_boot_5_rounds(void)
{
	reset_all_state();
	for (int round = 0; round < 5; round++) {
		assert(sim_live_camera_open());
		uint32_t tr = 0, sr = 0;
		hakios_camcc_get_refcounts(&tr, &sr);
		assert(tr == 1u && sr == 0u);
		assert((g_hw.camcc[0x11310u >> 2] & 1u) == 0); /* NRT already off after transient QoS */

		/* 1F photo (Spectra dual-ICP boot + shutdown) */
		pthread_mutex_lock(&g_spectra_mtx);
		assert(sp_core_clocks_up(SPECTRA_CORE_ICP0));
		assert(sp_core_clocks_up(SPECTRA_CORE_ICP1));
		hakios_camcc_get_refcounts(&tr, &sr);
		assert(tr == 2u && sr == 1u);
		assert(sim_is_pll_locked(0x1000u) && sim_is_pll_locked(0x2000u));
		assert((g_hw.camcc[0x11310u >> 2] & 1u) != 0);
		sp_core_clocks_down(SPECTRA_CORE_ICP0);
		assert(g_spectra.camcc_top_held); /* core 1 still up */
		assert(!sim_is_pll_on(0x1000u) && sim_is_pll_locked(0x2000u));
		sp_core_clocks_down(SPECTRA_CORE_ICP1);
		pthread_mutex_unlock(&g_spectra_mtx);

		/* After Spectra 1F teardown: PLL1/PLL2/NRT/SF must be OFF, Camera top still ON */
		assert(!sim_is_pll_on(0x1000u) && !sim_is_pll_on(0x2000u));
		assert((g_hw.camcc[0x11310u >> 2] & 1u) == 0);
		assert((g_hw.gcc[0x26008u >> 2] & 1u) == 0);
		assert((g_hw.gcc[0x26024u >> 2] & 1u) == 0);
		assert((g_hw.camcc[0x11350u >> 2] & (1u << 16)) != 0);
		hakios_camcc_get_refcounts(&tr, &sr);
		assert(tr == 1u && sr == 0u);

		/* 5F MFNR photo (exact IMG_0220 session) */
		pthread_mutex_lock(&g_spectra_mtx);
		assert(sp_core_clocks_up(SPECTRA_CORE_ICP0));
		assert(sp_core_clocks_up(SPECTRA_CORE_ICP1));
		sp_core_clocks_down(SPECTRA_CORE_ICP0);
		sp_core_clocks_down(SPECTRA_CORE_ICP1);
		pthread_mutex_unlock(&g_spectra_mtx);

		/* Close Camera: full clean collapse */
		sim_live_camera_close();
		assert_all_hw_100pct_off("suite1_after_close");
	}
	assert(g_hw.titan_on_count == 5u && g_hw.titan_off_count == 5u);
	printf("  [PASS] Suite 1: Cold-boot Camera->1F->5F->Close->Reopen x5 rounds (0 leaks, 0 wedge)\n");
}

/* ---- Suite 2: Reverse order (orig=ON: spectra_test FIRST -> Camera -> spectra off -> cam off) */
static void
test_suite2_reverse_order_orig_on(void)
{
	reset_all_state();
	/* 1. spectra_test boots first -> top_refs=1, sp_refs=1 */
	pthread_mutex_lock(&g_spectra_mtx);
	assert(sp_core_clocks_up(SPECTRA_CORE_ICP0));
	assert(sp_core_clocks_up(SPECTRA_CORE_ICP1));
	pthread_mutex_unlock(&g_spectra_mtx);
	assert(g_hw.titan_on_count == 1u);

	/* 2. Camera opens while titan_top_gdsc/PLL0/NRT are ALREADY ON (orig=ON!) */
	assert(sim_live_camera_open());
	uint32_t tr = 0, sr = 0;
	hakios_camcc_get_refcounts(&tr, &sr);
	assert(tr == 2u && sr == 1u);
	assert(g_hw.titan_on_count == 1u); /* zero glitch / re-toggle */
	assert((g_hw.camcc[0x11310u >> 2] & 1u) != 0); /* NRT stayed ON for Spectra despite Camera QoS nrt_put! */

	/* 3. spectra_test exits -> top stays ON for Camera, NRT/PLL1/PLL2 cleanly OFF */
	pthread_mutex_lock(&g_spectra_mtx);
	sp_core_clocks_down(SPECTRA_CORE_ICP0);
	sp_core_clocks_down(SPECTRA_CORE_ICP1);
	pthread_mutex_unlock(&g_spectra_mtx);
	assert(!sim_is_pll_on(0x1000u) && !sim_is_pll_on(0x2000u));
	assert((g_hw.camcc[0x11310u >> 2] & 1u) == 0);
	assert((g_hw.camcc[0x11350u >> 2] & (1u << 16)) != 0);

	/* 4. Camera closes -> MUST still collapse PLL0/top/titan_top_gdsc/GCC despite orig=ON! */
	sim_live_camera_close();
	assert_all_hw_100pct_off("suite2_orig_on_close");

	/* 5. Reopen both to prove zero wedge */
	assert(sim_live_camera_open());
	sim_live_camera_close();
	assert_all_hw_100pct_off("suite2_reopen");
	printf("  [PASS] Suite 2: Reverse order orig=ON (spectra_test->Camera->spectra_off->cam_off->reopen)\n");
}

/* ---- Suite 3: Camera closes mid-Spectra shot (Spectra outlives Camera) ---------------------- */
static void
test_suite3_camera_closes_mid_spectra(void)
{
	reset_all_state();
	assert(sim_live_camera_open());
	pthread_mutex_lock(&g_spectra_mtx);
	assert(sp_core_clocks_up(SPECTRA_CORE_ICP0));
	assert(sp_core_clocks_up(SPECTRA_CORE_ICP1));
	pthread_mutex_unlock(&g_spectra_mtx);

	/* User swipes Camera closed while Spectra is mid-frame */
	sim_live_camera_close();
	uint32_t tr = 0, sr = 0;
	hakios_camcc_get_refcounts(&tr, &sr);
	assert(tr == 1u && sr == 1u);
	/* Shared top, PLL0, PLL1, PLL2, NRT, ipe0/ofe MUST all remain intact! */
	assert((g_hw.camcc[0x11350u >> 2] & (1u << 16)) != 0);
	assert(sim_is_pll_locked(0x0000u) && sim_is_pll_locked(0x1000u) && sim_is_pll_locked(0x2000u));
	assert((g_hw.camcc[0x11310u >> 2] & 1u) != 0);

	/* Spectra finishes and shuts down -> collapses everything cleanly */
	pthread_mutex_lock(&g_spectra_mtx);
	sp_core_clocks_down(SPECTRA_CORE_ICP0);
	sp_core_clocks_down(SPECTRA_CORE_ICP1);
	pthread_mutex_unlock(&g_spectra_mtx);
	assert_all_hw_100pct_off("suite3_spectra_last_out");
	printf("  [PASS] Suite 3: Camera closes mid-Spectra -> Spectra finishes & collapses cleanly\n");
}

/* ---- Suite 4: Double-shutdown & refcount underflow idempotency (SError proof) --------------- */
static void
test_suite4_idempotency_and_underflow(void)
{
	reset_all_state();
	/* Calling put/down when already completely cold must NOT touch CAMCC or underflow */
	hakios_camcc_top_put();
	hakios_camcc_spectra_put();
	hakios_camcc_nrt_put();
	sp_core_clocks_down(SPECTRA_CORE_ICP0);
	sp_core_clocks_down(SPECTRA_CORE_ICP1);
	assert_all_hw_100pct_off("suite4_cold_put");

	assert(sp_core_clocks_up(SPECTRA_CORE_ICP0));
	sp_core_clocks_down(SPECTRA_CORE_ICP0);
	sp_core_clocks_down(SPECTRA_CORE_ICP0); /* redundant second shutdown on cold CAMCC! */
	sp_core_clocks_down(SPECTRA_CORE_ICP1); /* never booted core */
	assert_all_hw_100pct_off("suite4_double_shutdown");
	printf("  [PASS] Suite 4: Double-shutdown & underflow idempotency (0 cold CAMCC faults)\n");
}

/* ---- Suite 5: Fault injection & complete error rollback at every stage ---------------------- */
static void
test_suite5_fault_injection_rollback(void)
{
	/* 5a: titan_top_gdsc power-on failure */
	reset_all_state();
	g_hw.fail_titan_gdsc_on = true;
	assert(!hakios_camcc_top_get(NULL, NULL));
	g_hw.fail_titan_gdsc_on = false;
	assert_all_hw_100pct_off("suite5a_gdsc_fail");

	/* 5b: PLL0 lock failure */
	reset_all_state();
	g_hw.fail_pll0_lock = true;
	assert(!hakios_camcc_top_get(NULL, NULL));
	g_hw.fail_pll0_lock = false;
	assert_all_hw_100pct_off("suite5b_pll0_fail");

	/* 5c: NRT CBCR halt failure in spectra_get (must also roll back top!) */
	reset_all_state();
	g_hw.fail_cbcr_enable_active = true;
	g_hw.fail_cbcr_off = CAMCC_CBCR_CAMNOC_NRT_AXI;
	assert(!sp_core_clocks_up(SPECTRA_CORE_ICP0));
	g_hw.fail_cbcr_enable_active = false;
	assert_all_hw_100pct_off("suite5c_nrt_fail");

	/* 5d: PLL1 lock failure on ICP0 alone (must roll back ICP0 RCG + NRT + top!) */
	reset_all_state();
	g_hw.fail_pll1_lock = true;
	assert(!sp_core_clocks_up(SPECTRA_CORE_ICP0));
	g_hw.fail_pll1_lock = false;
	assert_all_hw_100pct_off("suite5d_pll1_fail");

	/* 5e: PLL2 / OFE GDSC failure on ICP1 while ICP0 is ALREADY up (must keep ICP0 intact!) */
	reset_all_state();
	assert(sp_core_clocks_up(SPECTRA_CORE_ICP0));
	g_hw.fail_ofe_gdsc_on = true;
	assert(!sp_core_clocks_up(SPECTRA_CORE_ICP1));
	g_hw.fail_ofe_gdsc_on = false;
	/* Core 0 still running, PLL2/OFE cleanly rolled back */
	assert(g_spectra.core_clocks_on[0] && !g_spectra.core_clocks_on[1]);
	assert(sim_is_pll_locked(0x1000u) && !sim_is_pll_on(0x2000u));
	assert((g_hw.camcc[SPECTRA_CAMCC_ICP1_RCGR >> 2] & 2u) == 0);
	assert((g_hw.camcc[SPECTRA_CAMCC_OFE_RCGR >> 2] & 2u) == 0);
	sp_core_clocks_down(SPECTRA_CORE_ICP0);
	assert_all_hw_100pct_off("suite5e_partial_core1_fail");

	/* 5f: Recovery after faults */
	assert(sim_live_camera_open());
	assert(sp_core_clocks_up(SPECTRA_CORE_ICP0));
	assert(sp_core_clocks_up(SPECTRA_CORE_ICP1));
	sp_core_clocks_down(SPECTRA_CORE_ICP0);
	sp_core_clocks_down(SPECTRA_CORE_ICP1);
	sim_live_camera_close();
	assert_all_hw_100pct_off("suite5f_recovery");
	printf("  [PASS] Suite 5: Fault injection & clean error rollback (GDSC/PLL0/NRT/PLL1/OFE/recovery)\n");
}

/* ---- Suite 6: Multi-threaded concurrent stress (nx_live_lock vs spectra_lock -> camcc_lock) - */
static void *
stress_cam_thread(void *arg)
{
	int iters = *(int *)arg;
	for (int i = 0; i < iters; i++) {
		assert(sim_live_camera_open());
		if ((i & 7) == 0) sched_yield();
		sim_live_camera_close();
	}
	return NULL;
}

static void *
stress_spectra_thread(void *arg)
{
	int iters = *(int *)arg;
	for (int i = 0; i < iters; i++) {
		pthread_mutex_lock(&g_spectra_mtx);
		assert(sp_core_clocks_up(SPECTRA_CORE_ICP0));
		assert(sp_core_clocks_up(SPECTRA_CORE_ICP1));
		if ((i & 3) == 0) sched_yield();
		sp_core_clocks_down(SPECTRA_CORE_ICP0);
		sp_core_clocks_down(SPECTRA_CORE_ICP1);
		pthread_mutex_unlock(&g_spectra_mtx);
	}
	return NULL;
}

static void
test_suite6_concurrent_pthread_stress(void)
{
	reset_all_state();
	int iters = 250;
	pthread_t t_cam, t_sp;
	assert(pthread_create(&t_cam, NULL, stress_cam_thread, &iters) == 0);
	assert(pthread_create(&t_sp, NULL, stress_spectra_thread, &iters) == 0);
	assert(pthread_join(t_cam, NULL) == 0);
	assert(pthread_join(t_sp, NULL) == 0);
	assert_all_hw_100pct_off("suite6_post_stress");
	assert(g_hw.titan_on_count == g_hw.titan_off_count && g_hw.titan_on_count >= 1u);
	assert(g_hw.mm1_spectra_votes == (uint32_t)(iters * 2));
	assert(g_hw.mm1_spectra_releases == (uint32_t)iters);
	printf("  [PASS] Suite 6: 250x2 concurrent pthread stress (0 deadlock, %u GDSC cycles, 0 leaks)\n",
	    g_hw.titan_on_count);
}

/* ---- Suite 7: Lockless quiesce matrix (all 4 active states, exact loader_return.c order) ---- */
static void
test_suite7_lockless_quiesce_matrix(void)
{
	/* 7a: Neither active -> no-op */
	reset_all_state();
	sim_live_camera_quiesce();
	sp_core_clocks_quiesce_lockless();
	assert_all_hw_100pct_off("suite7a_idle");

	/* 7b: Camera-only active -> camera quiesce collapses everything */
	reset_all_state();
	assert(sim_live_camera_open());
	sim_live_camera_quiesce();
	assert_all_hw_100pct_off("suite7b_cam_only");
	sp_core_clocks_quiesce_lockless(); /* idempotent second call */
	assert_all_hw_100pct_off("suite7b_after_sp_noop");

	/* 7c: Spectra-only active -> camera quiesce no-op, spectra quiesce collapses everything */
	reset_all_state();
	assert(sp_core_clocks_up(SPECTRA_CORE_ICP0));
	assert(sp_core_clocks_up(SPECTRA_CORE_ICP1));
	sim_live_camera_quiesce();
	/* Shared top MUST still be ON for Spectra's PAS_SHUTDOWN + quiesce! */
	assert((g_hw.camcc[0x11350u >> 2] & (1u << 16)) != 0);
	assert(sim_is_pll_locked(0x0000u) && sim_is_pll_locked(0x1000u) && sim_is_pll_locked(0x2000u));
	sp_core_clocks_quiesce_lockless();
	/* 7a..7d: lockless quiesce skips RPMh MM1 release intentionally (IRQ-off spin path) */
	pthread_mutex_lock(&g_hw_mtx);
	g_hw.mm1_vote_active = false;
	pthread_mutex_unlock(&g_hw_mtx);
	assert_all_hw_100pct_off("suite7c_spectra_only");

	/* 7d: BOTH active -> exact loader_return.c order: camera_quiesce FIRST, spectra_quiesce SECOND */
	reset_all_state();
	assert(sim_live_camera_open());
	assert(sp_core_clocks_up(SPECTRA_CORE_ICP0));
	assert(sp_core_clocks_up(SPECTRA_CORE_ICP1));
	sim_live_camera_quiesce();
	/* Live CBCRs/RCGs gated, shared top STILL ON for Spectra! */
	assert((g_hw.camcc[0x11350u >> 2] & (1u << 16)) != 0);
	assert((g_hw.camcc[0x10060u >> 2] & 1u) == 0);
	assert((g_hw.camcc[0x11068u >> 2] & 2u) == 0);
	sp_core_clocks_quiesce_lockless();
	pthread_mutex_lock(&g_hw_mtx);
	g_hw.mm1_vote_active = false;
	pthread_mutex_unlock(&g_hw_mtx);
	assert_all_hw_100pct_off("suite7d_both_active");
	printf("  [PASS] Suite 7: Lockless quiesce matrix (idle / cam-only / spectra-only / both)\n");
}

int
main(void)
{
	printf("=== NX789J SM8750 Shared CAMCC / titan_top_gdsc FSM Host Verification ===\n");
	test_suite0_negative_fsm_trap();
	test_suite1_user_cold_boot_5_rounds();
	test_suite2_reverse_order_orig_on();
	test_suite3_camera_closes_mid_spectra();
	test_suite4_idempotency_and_underflow();
	test_suite5_fault_injection_rollback();
	test_suite6_concurrent_pthread_stress();
	test_suite7_lockless_quiesce_matrix();
	printf("ALL_CAM_GDSC_HOST_TESTS_PASS\n");
	return 0;
}
'''


def extract_block(text: str, begin_marker: str, end_marker: str, label: str) -> str:
    i0 = text.index(begin_marker)
    i1 = text.index(end_marker)
    assert i1 > i0, f"bad markers for {label}"
    return text[i0 : i1 + len(end_marker)] + "\n"


def run_static_checks(repo: Path) -> None:
    files = [
        repo / "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c",
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_spectra_hw.c",
        repo / "patches/xnu-12377/added/bsd/dev/nx789j_spectra_private.h",
    ]
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"

    cam_txt = files[0].read_text(encoding="utf-8")
    sp_txt = files[1].read_text(encoding="utf-8")

    coord = extract_block(
        cam_txt,
        "/* ==== BEGIN HAKIOS_CAMCC_COORDINATOR ==== */",
        "/* ==== END HAKIOS_CAMCC_COORDINATOR ==== */",
        "coordinator",
    )
    sp_clk = extract_block(
        sp_txt,
        "/* ==== BEGIN SPECTRA_CORE_CLOCKS ==== */",
        "/* ==== END SPECTRA_CORE_CLOCKS ==== */",
        "spectra_clocks",
    )

    # Zero FP in both extracted kernel blocks
    for nm, blk in (("coordinator", coord), ("spectra_clocks", sp_clk)):
        assert re.search(r"\b(float|double)\b", blk) is None, f"FP keyword in {nm}"

    # Zero direct writes to 0x1134c outside coordinator & legacy dada prototype (< line 520)
    cam_lines = cam_txt.splitlines()
    coord_start_ln = next(i for i, l in enumerate(cam_lines) if "BEGIN HAKIOS_CAMCC_COORDINATOR" in l)
    coord_end_ln = next(i for i, l in enumerate(cam_lines) if "END HAKIOS_CAMCC_COORDINATOR" in l)
    for idx, line in enumerate(cam_lines):
        if idx < 520 or (coord_start_ln <= idx <= coord_end_ln):
            continue
        assert not re.search(r"\bwr\s*\([^;]*0x1134c", line), (
            f"uncoordinated titan_top_gdsc write in hakios_dada_camera.c:{idx + 1}: {line}"
        )

    assert "SPECTRA_CAMCC_TITAN_TOP_GDSCR" not in sp_clk, (
        "nx789j_spectra_hw.c must delegate titan_top_gdsc to shared CAMCC coordinator"
    )
    assert "sp_taycan_pll_down(g_spectra.camcc, SPECTRA_CAMCC_PLL1_BASE)" in sp_clk
    assert "sp_taycan_pll_down(g_spectra.camcc, SPECTRA_CAMCC_PLL2_BASE)" in sp_clk
    assert "sp_rcg_park(g_spectra.camcc, SPECTRA_CAMCC_IPE_NPS_RCGR" in sp_clk
    assert "sp_rcg_park(g_spectra.camcc, SPECTRA_CAMCC_ICP0_RCGR" in sp_clk
    assert "sp_rcg_park(g_spectra.camcc, SPECTRA_CAMCC_OFE_RCGR" in sp_clk
    assert "sp_rcg_park(g_spectra.camcc, SPECTRA_CAMCC_ICP1_RCGR" in sp_clk
    assert "hakios_camcc_spectra_get(" in sp_clk and "hakios_camcc_spectra_put(" in sp_clk
    assert '"mxc.lvl", HAKIOS_RPMPD_LEVEL_OFF' not in sp_txt
    assert '"mmcx.lvl", HAKIOS_RPMPD_LEVEL_OFF' not in sp_txt
    print("  [PASS] Static hygiene checks (CR=0, FP=0, zero uncoordinated 0x1134c writes, PLL1/2+RCG park wired)")


def main() -> int:
    repo = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    run_static_checks(repo)

    cam_txt = (repo / "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c").read_text(encoding="utf-8")
    sp_txt = (repo / "patches/xnu-12377/added/bsd/dev/nx789j_spectra_hw.c").read_text(encoding="utf-8")
    coord = extract_block(
        cam_txt,
        "/* ==== BEGIN HAKIOS_CAMCC_COORDINATOR ==== */",
        "/* ==== END HAKIOS_CAMCC_COORDINATOR ==== */",
        "coordinator",
    )
    sp_clk = extract_block(
        sp_txt,
        "/* ==== BEGIN SPECTRA_CORE_CLOCKS ==== */",
        "/* ==== END SPECTRA_CORE_CLOCKS ==== */",
        "spectra_clocks",
    )

    cc = os.environ.get("HOST_CC", "clang")
    with tempfile.TemporaryDirectory(prefix="cam_gdsc_host_") as td:
        tdir = Path(td)
        (tdir / "camcc_coordinator.inc").write_text(coord, encoding="utf-8")
        (tdir / "spectra_clocks.inc").write_text(sp_clk, encoding="utf-8")
        src = tdir / "test_cam_gdsc_host.c"
        exe = tdir / "test_cam_gdsc_host"
        src.write_text(C_HARNESS, encoding="utf-8")

        san = os.environ.get("HOST_SAN", "address,undefined")
        cmd = [
            cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            f"-fsanitize={san}", "-fno-omit-frame-pointer", "-pthread",
            f"-I{tdir}",
            f"-I{repo / 'patches/xnu-12377/added/bsd'}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/dev'}",
            f"-I{repo / 'patches/xnu-12377/added/bsd/sys'}",
            str(src),
            "-o", str(exe),
        ]
        subprocess.run(cmd, check=True)
        env = os.environ.copy()
        env.setdefault("ASAN_OPTIONS", "detect_leaks=1:halt_on_error=1")
        env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
        subprocess.run([str(exe)], check=True, env=env)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
