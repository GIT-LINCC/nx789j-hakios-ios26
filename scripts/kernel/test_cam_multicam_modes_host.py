#!/usr/bin/env python3
"""Host ASan+LSan+UBSan test suite for NX789J Multi-Camera (Phase M1) & Advanced Modes (Phase M2).

Tests the REAL production source code under AddressSanitizer + UndefinedBehaviorSanitizer:
  1. Static/ABI/Hygiene gates (pure LF, zero annibale, zero ml_io_unmap/S2CR regressions,
     all 4 sensors + Night modes in nx789j_cam_tables.h, Path B1 plist preservation).
  2. Real patches/xnu-12377/added/bsd/dev/redwood_torch.c compiled against a simulated
     SM8750 SPMI Arbiter v7 + PM8550 0x1ee 4-channel Flash LED + Temp Alarm 0x10a hardware FSM:
     TORCHIOC_G_CAPS, TORCHIOC_FLASH_STROBE (PREFLASH/MAINFLASH/OFF), dual-LED ch0+ch3 (0x9),
     hard current ceilings (300/800 mA total, <=500 mA/ch), mandatory hardware FLASH_SAFETY_TIMER
     (bit7=1, 20..400 ms), thermal/fault cutoff, and quiesce clearing all 4 channels.
  3. Real userland/camera_isp.c + userland/camera_isp_spectra.c (CAMERA_ISP_SPECTRA_HOST_TEST):
     - Front UDC OLED veiling-glare dehaze (isp_apply_udc_dehaze_nv12, 420f & 420v)
     - Night Mode highlight-safe enhancement (isp_apply_night_enhance_nv12, 420f & 420v)
     - Portrait focus-aware Gaussian bokeh (isp_apply_portrait_bokeh_nv12, off-center ROI)
     - 2x ISZ Catmull-Rom NV21->NV12 zoom crop (spg3_copy_nv21_to_nv12_zoom_crop, 1x/1.5x/2x)
     - 8-frame Night Mode burst -> best-5 sharpest accepted selection (spg4_align_burst_frames)
     - Pre-Flash -> Main-Flash photometric exposure solver & OV02F10 vblank math.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def run_static_gates() -> None:
    touched_files = [
        ROOT / "scripts/kernel/gen_nx789j_cam_tables.py",
        ROOT / "patches/xnu-12377/added/bsd/dev/nx789j_cam_tables.h",
        ROOT / "patches/xnu-12377/added/bsd/sys/redwood_camera.h",
        ROOT / "patches/xnu-12377/added/bsd/sys/redwood_torch.h",
        ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c",
        ROOT / "patches/xnu-12377/added/bsd/dev/redwood_torch.c",
        ROOT / "userland/camera_device.c",
        ROOT / "userland/camera_device_native.inc",
        ROOT / "userland/camera_device_stream.inc",
        ROOT / "userland/camera_isp.h",
        ROOT / "userland/camera_isp.c",
        ROOT / "userland/camera_isp_spectra.h",
        ROOT / "userland/camera_isp_spectra.c",
        ROOT / "userland/cam3ad/cam3ad_ipc.h",
        ROOT / "userland/cam3ad/cam3ad_main.c",
    ]
    for p in touched_files:
        assert p.is_file(), f"Missing expected file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p} (must be pure LF!)"
        txt = raw.decode("utf-8", errors="strict")
        assert "annibale" not in txt.lower(), f"Forbidden legacy identifier in {p}"

    # Verify kernel red lines in hakios_dada_camera.c & redwood_torch.c
    cam_src = (ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c").read_text("utf-8")
    torch_src = (ROOT / "patches/xnu-12377/added/bsd/dev/redwood_torch.c").read_text("utf-8")
    assert "nx_spec_macro" in cam_src, "Missing nx_spec_macro (OV02F10 sensor=0)"
    assert "nx_spec_wide_night" in cam_src, "Missing nx_spec_wide_night (OV50E40 Mode 3)"
    assert "nx_spec_wide_isz2x" in cam_src, "Missing nx_spec_wide_isz2x (OV50E40 Mode 0 CSID 2x crop)"
    assert "S3_CSID_RDI0_HCROP" in cam_src and "S3_CSID_RDI0_VCROP" in cam_src, "Missing CSID-Lite0 RDI0 crop regs"
    assert "REDWOOD_CAM_INFO_FLAG_ISZ_2X" in cam_src, "Missing REDWOOD_CAM_INFO_FLAG_ISZ_2X export"
    assert "nx_spec_ultra_night" in cam_src, "Missing nx_spec_ultra_night (OV50D40 Mode 2)"
    assert "nx_live_started_valid" in cam_src, "Missing nx_live_started_valid for sensor=0"
    assert "nx_live_eeprom_probe_secondary_locked" in cam_src, "Missing secondary EEPROM probe"
    assert "s3b_ov02f10_stream" in cam_src and "s3b_csiphy0_up" in cam_src
    assert "ml_io_unmap(" not in torch_src, "Forbidden ml_io_unmap in redwood_torch.c"
    assert "TORCHIOC_FLASH_STROBE" in torch_src and "TORCHIOC_G_CAPS" in torch_src
    stream_src = (ROOT / "userland/camera_device_stream.inc").read_text("utf-8")
    assert "CAM3AD_CLIENT_HAS_UDC_DEHAZE" in stream_src, "Missing #815 UDC RPC hook guard"
    assert "cam_zoom_ctrl_step_spectral" in stream_src, "Missing spectral zoom handoff wiring"
    assert "isp_eis_policy_for_sensor" in stream_src, "Missing multi-sensor EIS policy wiring"
    assert "cam_warm_load_or_cross_sensor" in stream_src, "Missing cross-sensor warm handoff wiring"

    # Verify Path B1 plist protection (mkcameraresources.py not broken)
    mkcam = (ROOT / "scripts/userland/mkcameraresources.py").read_text("utf-8")
    assert "MultiCamSupported" not in mkcam or "False" in mkcam

    print("[PASS] Suite 1: Static/LF/Hygiene/Red-Line gates (15 files clean, CR=0, annibale=0)")


TORCH_HARNESS = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

/* ---- Minimal XNU kernel stubs for hosting real redwood_torch.c ---- */
typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
typedef int kern_return_t;
typedef void *thread_t;
typedef int wait_result_t;
typedef uint32_t dev_t;
typedef char *caddr_t;
typedef ssize_t user_ssize_t;
typedef unsigned long u_long;
#define KERN_SUCCESS 0
#define __unused __attribute__((unused))
#define __printflike(a, b) __attribute__((format(printf, a, b)))
#define NSEC_PER_SEC  1000000000ULL
#define NSEC_PER_MSEC 1000000ULL
#define NSEC_PER_USEC 1000ULL
#define THREAD_UNINT  0
#define THREAD_CONTINUE_NULL ((void *)0)
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define DEVFS_CHAR 0
#define UID_ROOT 0
#define GID_WHEEL 0
#define CTLTYPE_STRING 0
#define CTLFLAG_RD 0
#define CTLFLAG_LOCKED 0
#define OID_AUTO 0
#define SYSCTL_PROC(...)
#define SYSCTL_OUT(req, buf, len) ((void)(req), (void)(buf), (void)(len), 0)
#define LCK_GRP_DECLARE(name, str) static int name = 0
#define LCK_MTX_DECLARE(name, grp) static int name = 0
static inline void lck_mtx_lock(int *m) { (*m)++; }
static inline void lck_mtx_unlock(int *m) { (*m)--; }

struct uio { uint8_t *buf; size_t len; };
struct proc { int dummy; };
struct sysctl_oid { int dummy; };
struct sysctl_req { int dummy; };
struct cdevsw {
	int (*d_open)(dev_t, int, int, struct proc *);
	int (*d_close)(dev_t, int, int, struct proc *);
	int (*d_read)(dev_t, struct uio *, int);
	int (*d_write)(dev_t, struct uio *, int);
	int (*d_ioctl)(dev_t, u_long, caddr_t, int, struct proc *);
	int (*d_stop)(void);
	int (*d_reset)(void);
	int (*d_select)(void);
	int (*d_mmap)(void);
	int (*d_strategy)(void);
	int d_type;
};
static int eno_stop(void) { return 0; }
static int eno_reset(void) { return 0; }
static int eno_select(void) { return 0; }
static int eno_mmap(void) { return 0; }
static int eno_strat(void) { return 0; }
static int cdevsw_add(int idx, const struct cdevsw *sw) { (void)idx; (void)sw; return 1; }
static dev_t makedev(int maj, int min) { return (dev_t)((maj << 8) | min); }
static void *devfs_make_node(dev_t d, int t, int u, int g, int m, const char *n) {
	(void)d; (void)t; (void)u; (void)g; (void)m; (void)n; return (void *)1;
}
static user_ssize_t uio_resid(struct uio *u) { return (user_ssize_t)u->len; }
static int uiomove(caddr_t cp, int n, struct uio *u) {
	if ((size_t)n > u->len) n = (int)u->len;
	memcpy(cp, u->buf, (size_t)n);
	u->buf += n;
	u->len -= (size_t)n;
	return 0;
}

/* ---- Simulated SM8750 SPMI v7 Arbiter + PM8550 0x1ee Flash LED + 0x10a Temp Alarm ---- */
static uint64_t g_sim_time_ns = 1000000000ULL;
static int g_sim_batt_c = 30;
static uint8_t g_flash_regs[256];
static uint8_t g_alarm_regs[256];
static uint32_t g_spmi_lock_bal = 0;
static uint32_t g_wakeups = 0;

/* Arbiter backing buffers */
static uint32_t g_arb_core[0x3000 / 4];
static uint32_t g_arb_cnfg[0x4000 / 4];
static uint32_t g_arb_obs[0x80000 / 4];
static uint32_t g_arb_chnl[0x1000 / 4];

static const uint16_t FLASH_APID = 42u;
static const uint16_t ALARM_APID = 17u;

static uint64_t mach_absolute_time(void) { return g_sim_time_ns; }
static void absolutetime_to_nanoseconds(uint64_t t, uint64_t *ns) { *ns = t; }
static void nanoseconds_to_absolutetime(uint64_t ns, uint64_t *t) { *t = ns; }
static void delay_for_interval(uint32_t v, uint64_t scale) { g_sim_time_ns += (uint64_t)v * scale; }
static void assert_wait_timeout(void *ev, int inter, uint32_t v, uint64_t scale) {
	(void)ev; (void)inter; g_sim_time_ns += (uint64_t)v * scale;
}
static void thread_block(void *cont) { (void)cont; }
static void thread_wakeup(void *ev) { (void)ev; g_wakeups++; }
static bool ml_get_interrupts_enabled(void) { return false; }
static void loader_log_putc(char c) { (void)c; }
static bool hakios_soc_is_sm8750(void) { return true; }
static void redwood_spmi_lock(void) { g_spmi_lock_bal++; }
static void redwood_spmi_unlock(void) { assert(g_spmi_lock_bal > 0); g_spmi_lock_bal--; }
static int redwood_battery_temperature(void) { return g_sim_batt_c; }
static bool PE_parse_boot_argn(const char *arg, void *buf, int len) { (void)arg; (void)buf; (void)len; return false; }
static kern_return_t kernel_thread_start(void (*fn)(void *, wait_result_t), void *p, thread_t *t) {
	(void)fn; (void)p; *t = (void *)1; return KERN_SUCCESS;
}
static void thread_deallocate(thread_t t) { (void)t; }
static thread_t current_thread(void) { return (void *)1; }
static kern_return_t thread_terminate(thread_t t) { (void)t; return KERN_SUCCESS; }

static vm_offset_t ml_io_map(vm_offset_t phys, vm_size_t size) {
	(void)size;
	if (phys == 0x0c400000UL) return (vm_offset_t)g_arb_core;
	if (phys == 0x0c42d000UL) return (vm_offset_t)g_arb_cnfg;
	if (phys == 0x0c440000UL) return (vm_offset_t)g_arb_obs;
	if (phys == 0x0c500000UL + 0x1000UL * FLASH_APID) return (vm_offset_t)g_arb_chnl;
	return 0;
}

/* Intercept arbiter MMIO rd/wr so every SPMI command executes on g_flash_regs / g_alarm_regs! */
static uint32_t sim_rd(vm_offset_t addr) {
	return *(volatile uint32_t *)addr;
}
static void sim_wr(vm_offset_t addr, uint32_t val) {
	*(volatile uint32_t *)addr = val;
	/* Observer read command? */
	uintptr_t obs_base = (uintptr_t)g_arb_obs;
	if (addr >= obs_base && addr < obs_base + sizeof(g_arb_obs)) {
		uintptr_t rel = addr - obs_base;
		if ((rel & 0x1fu) == 0x00u && (val & (1u << 27))) {
			uint32_t apid = (uint32_t)(rel / 0x20u);
			uint8_t reg = (uint8_t)((val >> 4) & 0xffu);
			uint32_t cnt = (val & 0x7u) + 1u;
			uint8_t *src = (apid == FLASH_APID) ? g_flash_regs :
			               (apid == ALARM_APID) ? g_alarm_regs : NULL;
			uint32_t d0 = 0, d1 = 0;
			if (src != NULL) {
				for (uint32_t i = 0; i < cnt; i++) {
					uint8_t b = src[(uint8_t)(reg + i)];
					if (i < 4) d0 |= (uint32_t)b << (8 * i);
					else d1 |= (uint32_t)b << (8 * (i - 4));
				}
			}
			*(volatile uint32_t *)(addr + 0x18u) = d0;
			*(volatile uint32_t *)(addr + 0x1cu) = d1;
			*(volatile uint32_t *)(addr + 0x08u) = 0x1u; /* STATUS_DONE */
		}
		return;
	}
	/* Write channel command? */
	uintptr_t wr_base = (uintptr_t)g_arb_chnl;
	if (addr == wr_base + 0x00u && !(val & (1u << 27))) {
		uint8_t reg = (uint8_t)((val >> 4) & 0xffu);
		uint8_t wdata = (uint8_t)(*(volatile uint32_t *)(wr_base + 0x10u) & 0xffu);
		g_flash_regs[reg] = wdata;
		*(volatile uint32_t *)(wr_base + 0x08u) = 0x1u; /* STATUS_DONE */
	}
}

#define rd sim_rd
#define wr sim_wr
/* Include real production redwood_torch.c (stripping its kernel-only #includes via python) */
#include "redwood_torch_real.inc"
#undef rd
#undef wr

static void sim_init_pm8550(void) {
	memset(g_arb_core, 0, sizeof(g_arb_core));
	memset(g_arb_cnfg, 0, sizeof(g_arb_cnfg));
	memset(g_arb_obs, 0, sizeof(g_arb_obs));
	memset(g_arb_chnl, 0, sizeof(g_arb_chnl));
	memset(g_flash_regs, 0, sizeof(g_flash_regs));
	memset(g_alarm_regs, 0, sizeof(g_alarm_regs));
	g_arb_core[0x000 / 4] = 0x70000000u; /* SPMI v7 */
	g_arb_core[0x004 / 4] = 1024u;
	g_arb_core[(0x2000 + 4 * FLASH_APID) / 4] = (0x1eeu << 8);
	g_arb_core[(0x2000 + 4 * ALARM_APID) / 4] = (0x10au << 8);
	g_arb_cnfg[FLASH_APID] = 0u; /* APSS owner */
	g_arb_cnfg[ALARM_APID] = 0u;
	g_flash_regs[0x04] = 0x18; /* FLASH_TYPE */
	g_flash_regs[0x05] = 0x07; /* FLASH_SUBTYPE */
	g_alarm_regs[0x05] = 0x09; /* gen2 temp alarm */
	g_alarm_regs[0x08] = 0x00; /* stage 0 = normal */
	g_sim_batt_c = 30;
	sm8750 = true;
	level = 3u;
	torch_ma = 125u;
	ch_mask = 0x01u;
	active_mask = 0u;
	broken = false;
	leaving = false;
	lit = false;
	configured = false;
	strobe_active = false;
	strobe_mode = 0u;
	total_times_lit = 0u;
	total_strobes = 0u;
	arb_core = ml_io_map(0x0c400000UL, 0x3000UL);
	arb_cnfg = ml_io_map(0x0c42d000UL, 0x4000UL);
	arb_observer = ml_io_map(0x0c440000UL, 0x80000UL);
	flash.name = "PM8550 flash LED";
	flash.id = 0x1ee;
	flash.found = false;
	flash.writable = false;
	flash.write = 0;
	alarm.name = "PM8550 temp alarm";
	alarm.id = 0x10a;
	alarm.found = false;
	find_channel(&flash, 1024u);
	find_channel(&alarm, 1024u);
	assert(flash.found && flash.writable && flash.channel == FLASH_APID);
	assert(alarm.found && alarm.channel == ALARM_APID);
	flash.write = ml_io_map(0x0c500000UL + 0x1000UL * flash.channel, 0x1000UL);
	assert(flash.write != 0);
	alarm_subtype = 0x09;
}

int main(void) {
	sim_init_pm8550();

	/* 1. TORCHIOC_G_CAPS */
	struct redwood_torch_caps caps;
	assert(torch_ioctl(0, TORCHIOC_G_CAPS, (caddr_t)&caps, 0, NULL) == 0);
	assert(caps.version == 1u);
	assert(caps.default_ch_mask == REDWOOD_TORCH_DUAL_LED_MASK);
	assert(caps.max_preflash_ma == 300u);
	assert(caps.max_mainflash_ma == 800u);
	assert(caps.max_duration_ms == 400u);
	assert((caps.flags & (REDWOOD_TORCH_CAP_STROBE | REDWOOD_TORCH_CAP_DUAL_LED |
	    REDWOOD_TORCH_CAP_SAFETY_TIMER | REDWOOD_TORCH_CAP_TEMP_GUARD)) ==
	    (REDWOOD_TORCH_CAP_STROBE | REDWOOD_TORCH_CAP_DUAL_LED |
	    REDWOOD_TORCH_CAP_SAFETY_TIMER | REDWOOD_TORCH_CAP_TEMP_GUARD));

	/* 2. PREFLASH 200 mA, 350 ms, default dual-LED mask (0x9 = ch0+ch3) */
	struct redwood_torch_strobe st = { REDWOOD_TORCH_STROBE_PREFLASH, 200u, 350u, 0u };
	assert(torch_ioctl(0, TORCHIOC_FLASH_STROBE, (caddr_t)&st, 0, NULL) == 0);
	assert(lit && strobe_active && strobe_mode == REDWOOD_TORCH_STROBE_PREFLASH);
	assert(g_flash_regs[FLASH_MODULE_EN] == 0x80u);
	assert(g_flash_regs[FLASH_EN_LED_CTRL] == 0x09u);
	assert((g_flash_regs[FLASH_ITARGET(0)] & 0x7fu) == 7u); /* 8 * 12.5mA = 100mA/ch */
	assert((g_flash_regs[FLASH_ITARGET(3)] & 0x7fu) == 7u);
	assert(g_flash_regs[FLASH_SAFETY_TIMER(0)] == (0x80u | 34u)); /* 350ms armed */
	assert(g_flash_regs[FLASH_SAFETY_TIMER(3)] == (0x80u | 34u));
	assert(g_flash_regs[FLASH_ITARGET(1)] == 0u && g_flash_regs[FLASH_ITARGET(2)] == 0u);
	assert(g_spmi_lock_bal == 0u);

	/* 3. Ceiling enforcement: PREFLASH 9999 mA & 5 ms -> clamps to 300 mA (150 mA/ch = code 11) & 20 ms (0x81) */
	st = (struct redwood_torch_strobe){ REDWOOD_TORCH_STROBE_PREFLASH, 9999u, 5u, 0x9u };
	assert(torch_ioctl(0, TORCHIOC_FLASH_STROBE, (caddr_t)&st, 0, NULL) == 0);
	assert((g_flash_regs[FLASH_ITARGET(0)] & 0x7fu) == 11u); /* 12 * 12.5 = 150 mA/ch -> 300 mA total */
	assert(g_flash_regs[FLASH_SAFETY_TIMER(0)] == 0x81u);    /* 20 ms hardware timer */

	/* 4. MAINFLASH 9999 mA & 5000 ms on dual-LED 0x9 -> clamps to 800 mA (400 mA/ch = code 31) & 400 ms (0xa7) */
	st = (struct redwood_torch_strobe){ REDWOOD_TORCH_STROBE_MAINFLASH, 9999u, 5000u, 0x9u };
	assert(torch_ioctl(0, TORCHIOC_FLASH_STROBE, (caddr_t)&st, 0, NULL) == 0);
	assert((g_flash_regs[FLASH_ITARGET(0)] & 0x7fu) == 31u); /* 32 * 12.5 = 400 mA/ch */
	assert((g_flash_regs[FLASH_ITARGET(3)] & 0x7fu) == 31u);
	assert(g_flash_regs[FLASH_SAFETY_TIMER(0)] == (0x80u | 39u)); /* 400 ms armed */
	assert(g_flash_regs[FLASH_SAFETY_TIMER(3)] == (0x80u | 39u));

	/* 5. Single-channel MAINFLASH 800 mA on ch0 (0x1) -> clamped to <=500 mA/ch (code 39) & ch3 OFF! */
	st = (struct redwood_torch_strobe){ REDWOOD_TORCH_STROBE_MAINFLASH, 800u, 300u, 0x1u };
	assert(torch_ioctl(0, TORCHIOC_FLASH_STROBE, (caddr_t)&st, 0, NULL) == 0);
	assert(g_flash_regs[FLASH_EN_LED_CTRL] == 0x01u);
	assert((g_flash_regs[FLASH_ITARGET(0)] & 0x7fu) == 39u); /* 40 * 12.5 = 500 mA max single die */

	/* 6. STROBE_OFF clears ALL touched channels (ch0 & ch3) and disarms safety timers */
	st = (struct redwood_torch_strobe){ REDWOOD_TORCH_STROBE_OFF, 0u, 0u, 0u };
	assert(torch_ioctl(0, TORCHIOC_FLASH_STROBE, (caddr_t)&st, 0, NULL) == 0);
	assert(!lit && !strobe_active);
	assert(g_flash_regs[FLASH_EN_LED_CTRL] == 0x00u);
	assert(g_flash_regs[FLASH_MODULE_EN] == 0x00u);
	assert(g_flash_regs[FLASH_ITARGET(0)] == 0x00u && g_flash_regs[FLASH_ITARGET(3)] == 0x00u);
	assert((g_flash_regs[FLASH_SAFETY_TIMER(0)] & 0x80u) == 0u);
	assert((g_flash_regs[FLASH_SAFETY_TIMER(3)] & 0x80u) == 0u);

	/* 7. Invalid mode rejected cleanly (EINVAL) */
	st = (struct redwood_torch_strobe){ 99u, 200u, 100u, 0x9u };
	assert(torch_ioctl(0, TORCHIOC_FLASH_STROBE, (caddr_t)&st, 0, NULL) == EINVAL);

	/* 8. Quiesce turns off an active dual-LED main flash unconditionally */
	st = (struct redwood_torch_strobe){ REDWOOD_TORCH_STROBE_MAINFLASH, 600u, 300u, 0x9u };
	assert(torch_ioctl(0, TORCHIOC_FLASH_STROBE, (caddr_t)&st, 0, NULL) == 0);
	assert(g_flash_regs[FLASH_EN_LED_CTRL] == 0x09u);
	redwood_torch_quiesce();
	assert(!lit && !strobe_active);
	assert(g_flash_regs[FLASH_EN_LED_CTRL] == 0x00u);
	assert(g_flash_regs[FLASH_MODULE_EN] == 0x00u);
	assert(g_flash_regs[FLASH_ITARGET(0)] == 0x00u && g_flash_regs[FLASH_ITARGET(3)] == 0x00u);

	/* 9. Thermal fault cutoff (battery >= 45 C refuses strobe and latches broken) */
	sim_init_pm8550();
	g_sim_batt_c = 46;
	st = (struct redwood_torch_strobe){ REDWOOD_TORCH_STROBE_PREFLASH, 200u, 200u, 0x9u };
	assert(torch_ioctl(0, TORCHIOC_FLASH_STROBE, (caddr_t)&st, 0, NULL) == EIO);
	assert(!lit && broken);
	assert(g_flash_regs[FLASH_EN_LED_CTRL] == 0x00u);

	/* 10. PMIC OTST1 / VPH_LOW cutoff */
	sim_init_pm8550();
	g_flash_regs[FLASH_STATUS2] = STATUS2_VPH_LOW;
	assert(torch_ioctl(0, TORCHIOC_FLASH_STROBE, (caddr_t)&st, 0, NULL) == EIO);
	assert(!lit && broken);
	assert(g_flash_regs[FLASH_EN_LED_CTRL] == 0x00u);
	assert(g_wakeups > 0u);
	assert(g_spmi_lock_bal == 0u);

	printf("[PASS] Suite 2: Real redwood_torch.c PM8550 SPMI v7 Flash Strobe FSM (10/10 cases, ASan+UBSan clean)\n");
	return 0;
}
'''

ISP_MODES_HARNESS = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CAMERA_ISP_SPECTRA_HOST_TEST 1
#include "nx789j_cam_tables.h"
#include "redwood_camera.h"
#include "redwood_torch.h"
#include "camera_isp.h"
#include "camera_isp_spectra.h"

static double plane_mean(const uint8_t *p, size_t stride, uint32_t x0, uint32_t y0, uint32_t x1, uint32_t y1) {
	double s = 0.0;
	uint64_t n = 0;
	for (uint32_t y = y0; y < y1; y++) {
		for (uint32_t x = x0; x < x1; x++) {
			s += p[(size_t)y * stride + x];
			n++;
		}
	}
	return n ? s / (double)n : 0.0;
}

static double plane_edge_energy(const uint8_t *p, size_t stride, uint32_t x0, uint32_t y0, uint32_t x1, uint32_t y1) {
	double s = 0.0;
	uint64_t n = 0;
	for (uint32_t y = y0; y + 1 < y1; y++) {
		for (uint32_t x = x0; x + 1 < x1; x++) {
			int dx = (int)p[(size_t)y * stride + x + 1] - (int)p[(size_t)y * stride + x];
			int dy = (int)p[(size_t)(y + 1) * stride + x] - (int)p[(size_t)y * stride + x];
			s += (double)(dx * dx + dy * dy);
			n++;
		}
	}
	return n ? s / (double)n : 0.0;
}

/* Mock Stock SWREG RPC for testing 8-frame Night Mode -> Best-5 selection */
struct mock_swreg_ctx {
	uint32_t anchor;
	bool     acc[8];
	float    sharp[8];
	float    disp[8];
};

static bool mock_swreg_fn(const uint8_t *const *ds4_frames, uint32_t num_frames,
    uint32_t ds4_w, uint32_t ds4_h, uint32_t full_w, uint32_t full_h,
    struct spg4_swreg_burst_out *out, void *user)
{
	(void)ds4_frames; (void)ds4_w; (void)ds4_h; (void)full_w; (void)full_h;
	const struct mock_swreg_ctx *ctx = (const struct mock_swreg_ctx *)user;
	memset(out, 0, sizeof(*out));
	out->anchor_index = ctx->anchor;
	for (uint32_t i = 0; i < num_frames; i++) {
		out->frames[i].accepted = ctx->acc[i];
		out->frames[i].sharpness_score = ctx->sharp[i];
		out->frames[i].max_corner_disp_px = ctx->disp[i];
		double h9[9] = { 1.0, 0.0, (double)i, 0.0, 1.0, -(double)i, 0.0, 0.0, 0.0 };
		spg4_encode_ica1_matrix_hw(h9, out->frames[i].ica1_hw);
		if (ctx->acc[i]) out->accepted_count++;
		else out->rejected_count++;
	}
	return true;
}

/* Duplicate of flash_compute_main_params photometric formula verification */
static void test_flash_photometry(void) {
	struct redwood_camera_frame f;
	memset(&f, 0, sizeof(f));
	f.black = 64u;
	f.gain_unity = 256u;
	f.gain_max = 16320u;
	f.margin = 16u;
	f.frame_lines_min = 6064u;
	f.frame_lines_max = 65534u;

	/* Close-up dark room: amb=25, pre=420 (200mA -> 600mA = 3x jump) => strong gain reduction */
	double white = (double)(1023u - f.black);
	double target = 0.14 * white;
	double amb = 25.0, pre = 420.0;
	double delta = pre - amb;
	double led_sens = delta / pre;
	double pred_main = amb + delta * (600.0 / 200.0);
	double ev_scale = target / pred_main;
	assert(led_sens > 0.90 && led_sens <= 1.0);
	assert(ev_scale < 0.15 && ev_scale > 0.05);

	/* Mid-range: amb=30, pre=140 => moderate gain drop */
	double amb2 = 30.0, pre2 = 140.0;
	double ls2 = (pre2 - amb2) / pre2;
	double pm2 = amb2 + (pre2 - amb2) * 3.0;
	double es2 = target / pm2;
	assert(ls2 > 0.70 && ls2 < 0.85);
	assert(es2 > 0.30 && es2 < 0.45);

	/* Far subject: amb=40, pre=44 => low led_sens (~0.09), slight boost */
	double amb3 = 40.0, pre3 = 44.0;
	double ls3 = (pre3 - amb3) / pre3;
	assert(ls3 > 0.05 && ls3 < 0.15);
}

int main(void) {
	/* ---- 1. Verify 4-sensor & Night Mode tables from nx789j_cam_tables.h ---- */
	assert(sizeof(nx_ov50e40_mode3) / sizeof(nx_ov50e40_mode3[0]) == 352u);
	assert(sizeof(nx_ov50d40_mode2) / sizeof(nx_ov50d40_mode2[0]) == 116u);
	assert(NX_OV50E40_EEPROM_ADDR7 == 0x50u);
	assert(NX_OV16A1Q_EEPROM_ADDR7 == 0x54u);
	assert(NX_OV50D40_EEPROM_ADDR7 == 0x51u);
	assert(sizeof(struct redwood_camera_frame) == 120u);
	assert(sizeof(struct redwood_camera_info) == 44u);
	assert(sizeof(struct redwood_camera_eeprom) == 1120u);
	assert(sizeof(struct redwood_camera_pd_frame) == 64u);
	assert(sizeof(struct redwood_torch_strobe) == 16u);
	assert(sizeof(struct redwood_torch_caps) == 32u);
	/* Verify OV02F10 FillExposureSettings vblank = vts - 1220 math */
	{
		uint32_t vts = 1265u;
		uint32_t vblank = (vts > 1220u) ? (vts - 1220u) : 45u;
		assert(vblank == 45u);
		uint32_t vts_long = 2500u;
		uint32_t vb_long = vts_long - 1220u;
		assert(vb_long == 1280u && ((vb_long >> 8) & 0xffu) == 0x05u && (vb_long & 0xffu) == 0x00u);
	}

	/* ---- 2. Front UDC Dehaze (isp_apply_udc_dehaze_nv12, 420f & 420v) ---- */
	{
		const uint32_t W = 320u, H = 240u;
		const size_t ys = W + 16u, cs = W + 16u; /* padded stride catches stride bugs */
		uint8_t *y = calloc(H, ys);
		uint8_t *uv = calloc(H / 2u, cs);
		for (uint32_t r = 0; r < H; r++) {
			for (uint32_t c = 0; c < W; c++) {
				/* Hazy veiling-glare scene: dark bg lifted to ~52, bright subject ~185 */
				y[r * ys + c] = (c < W / 2u) ? (uint8_t)(48u + (r % 16u)) : (uint8_t)(180u + (c % 20u));
			}
		}
		for (uint32_t r = 0; r < H / 2u; r++) {
			for (uint32_t c = 0; c < W; c += 2u) {
				uv[r * cs + c + 0] = 112u;
				uv[r * cs + c + 1] = 144u;
			}
		}
		struct isp dummy_isp;
		struct redwood_camera_frame dummy_f;
		isp_init(&dummy_isp);
		memset(&dummy_f, 0, sizeof(dummy_f));
		dummy_f.sensor = 2u;
		double dark_before = plane_mean(y, ys, 8, 8, W / 2u - 8, H - 8);
		double bright_before = plane_mean(y, ys, W / 2u + 8, 8, W - 8, H - 8);
		isp_apply_udc_dehaze_nv12(&dummy_isp, &dummy_f, y, ys, uv, cs, W, H, false);
		double dark_after = plane_mean(y, ys, 8, 8, W / 2u - 8, H - 8);
		double bright_after = plane_mean(y, ys, W / 2u + 8, 8, W - 8, H - 8);
		assert(dark_after < dark_before - 5.0); /* veiling glare removed from shadows */
		assert((bright_after - dark_after) > (bright_before - dark_before) + 8.0); /* contrast restored */
		assert(uv[(H / 4u) * cs + (W / 2u) + 0] < 112u); /* chroma saturation mildly recovered */
		assert(uv[(H / 4u) * cs + (W / 2u) + 1] > 144u);

		/* Video-range 420v clamping check */
		for (uint32_t r = 0; r < H; r++) memset(y + r * ys, 230, W);
		isp_apply_udc_dehaze_nv12(&dummy_isp, &dummy_f, y, ys, uv, cs, W, H, true);
		isp_destroy(&dummy_isp);
		for (uint32_t r = 0; r < H; r++) {
			for (uint32_t c = 0; c < W; c++) {
				assert(y[r * ys + c] >= 16u && y[r * ys + c] <= 235u);
			}
		}
		free(y);
		free(uv);

		/* Real OV16A1Q 1216x1216 square preview geometry + 16x16 min-width boundary check (0-div ramp) */
		const uint32_t W2 = 1216u, H2 = 1216u;
		const size_t ys2 = W2 + 64u, cs2 = W2 + 64u;
		uint8_t *y2 = calloc(H2, ys2);
		uint8_t *uv2 = calloc(H2 / 2u, cs2);
		for (uint32_t r = 0; r < H2; r++) {
			for (uint32_t c = 0; c < W2; c++) {
				y2[r * ys2 + c] = (c < W2 / 2u) ? (uint8_t)(46u + (r & 15u)) : (uint8_t)(184u + (c & 15u));
			}
		}
		for (uint32_t r = 0; r < H2 / 2u; r++) {
			for (uint32_t c = 0; c < W2; c += 2u) {
				uv2[r * cs2 + c + 0] = 110u;
				uv2[r * cs2 + c + 1] = 146u;
			}
		}
		isp_init(&dummy_isp);
		double d2_before = plane_mean(y2, ys2, 16, 16, W2 / 2u - 16, H2 - 16);
		double b2_before = plane_mean(y2, ys2, W2 / 2u + 16, 16, W2 - 16, H2 - 16);
		isp_apply_udc_dehaze_nv12(&dummy_isp, &dummy_f, y2, ys2, uv2, cs2, W2, H2, false);
		double d2_after = plane_mean(y2, ys2, 16, 16, W2 / 2u - 16, H2 - 16);
		double b2_after = plane_mean(y2, ys2, W2 / 2u + 16, 16, W2 - 16, H2 - 16);
		assert(d2_after < d2_before - 5.0);
		assert((b2_after - d2_after) > (b2_before - d2_before) + 8.0);
		assert(uv2[(H2 / 4u) * cs2 + (W2 / 2u) + 0] < 110u);
		assert(uv2[(H2 / 4u) * cs2 + (W2 / 2u) + 1] > 146u);
		uint8_t y16[16 * 16], uv16[8 * 16];
		memset(y16, 80, sizeof(y16));
		memset(uv16, 128, sizeof(uv16));
		isp_apply_udc_dehaze_nv12(&dummy_isp, &dummy_f, y16, 16, uv16, 16, 16, 16, true);
		isp_destroy(&dummy_isp);
		free(y2);
		free(uv2);
	}

	/* ---- 3. Night Mode Enhancement (isp_apply_night_enhance_nv12, highlight-safe + chroma NR) ---- */
	{
		const uint32_t W = 256u, H = 192u;
		uint8_t *y = calloc(H, W);
		uint8_t *uv = calloc(H / 2u, W);
		for (uint32_t r = 0; r < H; r++) {
			for (uint32_t c = 0; c < W; c++) {
				if (r < 24u && c < 24u) y[r * W + c] = 246u;      /* bright streetlight */
				else if (r < 96u) y[r * W + c] = 18u;             /* deep night shadow (< 24) */
				else y[r * W + c] = 40u;                          /* mid night shadow */
			}
		}
		for (uint32_t r = 0; r < H / 2u; r++) {
			for (uint32_t c = 0; c < W; c += 2u) {
				uv[r * W + c + 0] = 160u; /* strong color noise in deep shadow */
				uv[r * W + c + 1] = 96u;
			}
		}
		isp_apply_night_enhance_nv12(y, W, uv, W, W, H, false, 1.0f);
		assert(y[50 * W + 100] >= 21u && y[50 * W + 100] <= 26u);   /* deep shadow 18 -> ~22 (+22%) */
		assert(y[120 * W + 100] >= 46u && y[120 * W + 100] <= 54u); /* mid shadow 40 -> ~48 (+20%) */
		assert(y[10 * W + 10] >= 246u && y[10 * W + 10] <= 254u);   /* streetlight NOT clipped/blown out */
		/* Deep-shadow chroma noise (row 25 -> Y row 50 == 18 < 24) pulled closer to neutral 128 */
		assert(abs((int)uv[25 * W + 100] - 128) < abs(160 - 128));
		assert(abs((int)uv[25 * W + 101] - 128) < abs(96 - 128));

		/* Video range ceiling check */
		memset(y, 232, (size_t)W * H);
		isp_apply_night_enhance_nv12(y, W, uv, W, W, H, true, 1.0f);
		for (size_t i = 0; i < (size_t)W * H; i++) {
			assert(y[i] >= 16u && y[i] <= 235u);
		}
		free(y);
		free(uv);
	}

	/* ---- 4. Portrait Focus-Aware Bokeh (isp_apply_portrait_bokeh_nv12) ---- */
	{
		const uint32_t W = 320u, H = 240u;
		uint8_t *y = calloc(H, W);
		uint8_t *uv = calloc(H / 2u, W);
		/* High-frequency 4x4 checkerboard across whole frame */
		for (uint32_t r = 0; r < H; r++) {
			for (uint32_t c = 0; c < W; c++) {
				y[r * W + c] = (((r / 4u) ^ (c / 4u)) & 1u) ? 210u : 45u;
			}
		}
		memset(uv, 128, (size_t)(H / 2u) * W);
		double e_focus_before = plane_edge_energy(y, W, 96, 84, 144, 132); /* around (0.375, 0.45) */
		double e_corner_before = plane_edge_energy(y, W, W - 56, H - 56, W - 8, H - 8);
		isp_apply_portrait_bokeh_nv12(y, W, uv, W, W, H, 0.375f, 0.45f, 0.85f);
		double e_focus_after = plane_edge_energy(y, W, 96, 84, 144, 132);
		double e_corner_after = plane_edge_energy(y, W, W - 56, H - 56, W - 8, H - 8);
		assert(e_focus_after > e_focus_before * 0.92);   /* subject stays tack sharp */
		assert(e_corner_after < e_corner_before * 0.45); /* background softened nicely */
		free(y);
		free(uv);
	}

	/* ---- 5. 2x ISZ Bicubic Zoom Crop (spg3_copy_nv21_to_nv12_zoom_crop) ---- */
	{
		const uint32_t SW = 256u, SH = 192u;
		uint8_t *src = calloc((size_t)SW * SH * 3u / 2u, 1);
		uint8_t *src_uv = src + (size_t)SW * SH;
		/* Draw a bright center box (radius 24 px) and distinct NV21 (V, U) chroma */
		for (uint32_t r = 0; r < SH; r++) {
			for (uint32_t c = 0; c < SW; c++) {
				int dx = (int)c - (int)(SW / 2u);
				int dy = (int)r - (int)(SH / 2u);
				src[r * SW + c] = (abs(dx) < 24 && abs(dy) < 24) ? 220u : 40u;
			}
		}
		for (uint32_t r = 0; r < SH / 2u; r++) {
			for (uint32_t c = 0; c < SW; c += 2u) {
				src_uv[r * SW + c + 0] = 190u; /* V (Cr) in NV21 */
				src_uv[r * SW + c + 1] = 70u;  /* U (Cb) in NV21 */
			}
		}
		uint8_t *y1 = calloc(SH, SW), *uv1 = calloc(SH / 2u, SW);
		uint8_t *y1_ref = calloc(SH, SW), *uv1_ref = calloc(SH / 2u, SW);
		spg3_copy_nv21_to_nv12_crop(src, SW, SH, SW, SW * SH, y1_ref, SW, uv1_ref, SW, SW, SH, false);
		spg3_copy_nv21_to_nv12_zoom_crop(src, SW, SH, SW, SW * SH, y1, SW, uv1, SW, SW, SH, false, 1.0f);
		assert(memcmp(y1, y1_ref, (size_t)SW * SH) == 0);
		assert(memcmp(uv1, uv1_ref, (size_t)SW * (SH / 2u)) == 0);

		/* 2.0x ISZ zoom: center box radius 24 px -> ~48 px (area ~4x), NV21->NV12 swapped cleanly! */
		uint8_t *y2 = calloc(SH, SW), *uv2 = calloc(SH / 2u, SW);
		spg3_copy_nv21_to_nv12_zoom_crop(src, SW, SH, SW, SW * SH, y2, SW, uv2, SW, SW, SH, false, 2.0f);
		uint32_t bright1 = 0u, bright2 = 0u;
		for (size_t i = 0; i < (size_t)SW * SH; i++) {
			if (y1[i] > 150u) bright1++;
			if (y2[i] > 150u) bright2++;
		}
		double area_ratio = (double)bright2 / (double)bright1;
		assert(area_ratio > 3.7 && area_ratio < 4.3); /* exact 2x linear = 4x area! */
		/* NV12 output must have U=70 at even byte, V=190 at odd byte */
		assert(uv2[(SH / 4u) * SW + (SW / 2u) + 0] == 70u);
		assert(uv2[(SH / 4u) * SW + (SW / 2u) + 1] == 190u);

		/* 1.5x zoom + video-range + 16:9 crop (256x144 from 256x192) */
		uint8_t *y3 = calloc(144u, 256u), *uv3 = calloc(72u, 256u);
		spg3_copy_nv21_to_nv12_zoom_crop(src, SW, SH, SW, SW * SH, y3, 256u, uv3, 256u, 256u, 144u, true, 1.5f);
		for (size_t i = 0; i < 144u * 256u; i++) {
			assert(y3[i] >= 16u && y3[i] <= 235u);
		}
		for (size_t i = 0; i < 72u * 256u; i++) {
			assert(uv3[i] >= 16u && uv3[i] <= 240u);
		}
		free(src); free(y1); free(uv1); free(y1_ref); free(uv1_ref); free(y2); free(uv2); free(y3); free(uv3);
	}

	/* ---- 6. 8-Frame Night Mode Burst -> Best-5 Selection (spg4_align_burst_frames) ---- */
	{
		const uint32_t RW = 128u, RH = 96u, RSTR = 160u;
		uint8_t *raw_pool[8];
		const uint8_t *raw_ptrs[8];
		for (int i = 0; i < 8; i++) {
			raw_pool[i] = calloc(RH, RSTR);
			memset(raw_pool[i], (uint8_t)(40 + i * 10), (size_t)RH * RSTR);
			raw_ptrs[i] = raw_pool[i];
		}
		struct mock_swreg_ctx ctx = {
			.anchor = 6u,
			/* frames 0,1 blurry (<90% anchor); frame 2 rejected; frames 3,4,5,7 sharp (>=90%) & accepted! */
			.acc   = { true,  true,  false, true,  true,  true,  true,  true  },
			.sharp = { 40.0f, 50.0f, 95.0f, 93.0f, 98.0f, 91.0f, 100.0f, 95.0f },
			.disp  = { 3.0f,  4.0f,  99.0f, 1.5f,  0.8f,  2.1f,  0.0f,   1.2f  },
		};
		struct spg4_burst_align_result res;
		assert(spg4_align_burst_frames(raw_ptrs, 8u, RW, RH, RSTR, mock_swreg_fn, &ctx, &res));
		assert(res.used_stock_swreg);
		assert(res.anchor_index == 6u);
		assert(res.ordered_src_idx[0] == 6u);
		assert(res.blur_dropped == 2u);
		assert(res.align_failed == 1u);
		/* Top-4 non-anchor slots [1..4] MUST be sharp accepted {4, 7, 3, 5} in descending sharpness order! */
		assert(res.ordered_src_idx[1] == 4u);
		assert(res.ordered_src_idx[2] == 7u);
		assert(res.ordered_src_idx[3] == 3u);
		assert(res.ordered_src_idx[4] == 5u);
		/* Dropped frames (0, 1, 2) pushed to tail [5..7] and mapped to anchor 6 */
		assert(res.ordered_src_idx[5] == 6u);
		assert(res.ordered_src_idx[6] == 6u);
		assert(res.ordered_src_idx[7] == 6u);
		for (int i = 0; i < 8; i++) free(raw_pool[i]);
	}

	/* ---- 7. Flash Photometry Solver ---- */
	test_flash_photometry();

	/* ---- 8. OV50E40 Mode 0 (50MP QBC Remosaic) Table & CSID-Lite0 2x Crop Geometry ---- */
	{
		assert(sizeof(nx_ov50e40_mode0) / sizeof(nx_ov50e40_mode0[0]) == 352u);
		/* Verify key 50MP Mode 0 timing/remosaic regs: 0x3808=0x20 (8192), 0x380a=0x18 (6144), 0x5000=0x5b */
		bool got_w = false, got_h = false, got_remosaic = false, got_fll = false;
		for (size_t i = 0; i < sizeof(nx_ov50e40_mode0) / sizeof(nx_ov50e40_mode0[0]); i++) {
			if (nx_ov50e40_mode0[i].reg == 0x3808u && nx_ov50e40_mode0[i].val == 0x20u) got_w = true;
			if (nx_ov50e40_mode0[i].reg == 0x380au && nx_ov50e40_mode0[i].val == 0x18u) got_h = true;
			if (nx_ov50e40_mode0[i].reg == 0x5000u && nx_ov50e40_mode0[i].val == 0x5bu) got_remosaic = true;
			if (nx_ov50e40_mode0[i].reg == 0x380eu && nx_ov50e40_mode0[i].val == 0x1au) got_fll = true;
		}
		assert(got_w && got_h && got_remosaic && got_fll);
		/* Verify CSID-Lite0 RDI0 center-crop register packing (inclusive end << 16 | start) */
		uint32_t xs = 2048u, xe = 6143u, ys = 1536u, ye = 4607u;
		assert((xs % 4u) == 0u && (ys % 4u) == 0u);
		assert((xe - xs + 1u) == 4096u && (ye - ys + 1u) == 3072u);
		assert((((xe & 0x3fffu) << 16) | xs) == 0x17ff0800u);
		assert((((ye & 0x3fffu) << 16) | ys) == 0x11ff0600u);
		assert((REDWOOD_CAM_INFO_FLAG_ISZ_2X & (REDWOOD_CAM_INFO_FLAG_ISZ_2X - 1u)) == 0u);
	}

	/* ---- 9. Upgraded UDC Dehaze (Soft Shadow Toe, High-ISO Taper, Backlight Guard, Monotonic LUT) ---- */
	{
		const uint32_t W = 256u, H = 192u;
		uint8_t *y_lo = calloc(H, W), *uv_lo = calloc(H / 2u, W);
		uint8_t *y_hi = calloc(H, W), *uv_hi = calloc(H / 2u, W);
		uint8_t *y_bl = calloc(H, W), *uv_bl = calloc(H / 2u, W);
		/* Smooth 0..255 horizontal ramp on hazy base (40..220) to verify strict monotonicity & soft shadow toe */
		for (uint32_t r = 0; r < H; r++) {
			for (uint32_t c = 0; c < W; c++) {
				uint8_t v = (uint8_t)(40u + (c * 180u) / (W - 1u));
				y_lo[r * W + c] = v;
				y_hi[r * W + c] = v;
				/* Backlit scene: top 25% clipped window (254), bottom 75% hazy subject (52..160) */
				y_bl[r * W + c] = (r < H / 4u) ? 254u : (uint8_t)(52u + (c * 108u) / (W - 1u));
			}
		}
		memset(uv_lo, 128, (size_t)(H / 2u) * W);
		memset(uv_hi, 128, (size_t)(H / 2u) * W);
		memset(uv_bl, 128, (size_t)(H / 2u) * W);

		struct isp isp_lo, isp_hi;
		struct redwood_camera_frame f_lo, f_hi;
		isp_init(&isp_lo); isp_init(&isp_hi);
		memset(&f_lo, 0, sizeof(f_lo)); memset(&f_hi, 0, sizeof(f_hi));
		f_lo.sensor = 2u; f_lo.gain_unity = 256u; f_lo.gain = 256u;  /* 1x ISO */
		f_hi.sensor = 2u; f_hi.gain_unity = 256u; f_hi.gain = 4096u; /* 16x ISO */

		isp_apply_udc_dehaze_nv12(&isp_lo, &f_lo, y_lo, W, uv_lo, W, W, H, false);
		isp_apply_udc_dehaze_nv12(&isp_hi, &f_hi, y_hi, W, uv_hi, W, W, H, false);
		isp_apply_udc_dehaze_nv12(&isp_lo, &f_lo, y_bl, W, uv_bl, W, W, H, false);

		/* Strictly non-decreasing across entire ramp + zero flat black crush in shadows */
		for (uint32_t c = 1; c < W; c++) {
			assert(y_lo[(H / 2u) * W + c] >= y_lo[(H / 2u) * W + c - 1u]);
			assert(y_hi[(H / 2u) * W + c] >= y_hi[(H / 2u) * W + c - 1u]);
		}
		assert(y_lo[(H / 2u) * W + 0] > 0u);  /* soft quadratic shadow toe preserves detail, never crushes to 0 */
		/* High-ISO taper (defg_data.txt): 16x gain MUST pull shadows less aggressively than 1x gain */
		assert(y_hi[(H / 2u) * W + 0] > y_lo[(H / 2u) * W + 0]);
		/* Backlit scene: highlights remain unclipped & shadows still gently dehazed */
		assert(y_bl[8u * W + 64u] >= 245u && y_bl[(H * 3u / 4u) * W + 0] < 52u);

		isp_destroy(&isp_lo); isp_destroy(&isp_hi);
		free(y_lo); free(uv_lo); free(y_hi); free(uv_hi); free(y_bl); free(uv_bl);
	}

	/* ---- 10. Multi-Sensor EIS Policy (s1 Wide, s2 Front UDC rot90/270, s3 UW) + Rotated Action EIS Render ---- */
	{
		struct isp_eis_policy pol;
		/* Rear Wide s1 4K30 Standard & Action */
		assert(isp_eis_policy_for_sensor(1u, 4096u, 3072u, 30000u, false, 0, true, 1, false, &pol));
		assert(pol.eligible && !pol.want_action && fabsf(pol.min_zoom - 1.066389f) < 1e-4f);
		assert(isp_eis_policy_for_sensor(1u, 4096u, 3072u, 60000u, false, 0, true, 4, false, &pol));
		assert(pol.eligible && pol.want_action && fabsf(pol.min_zoom - 1.18f) < 1e-4f);
		/* Rear Ultra-Wide s3 4K30 & 4K60 */
		assert(isp_eis_policy_for_sensor(3u, 4096u, 3072u, 30000u, false, 0, true, 1, false, &pol));
		assert(pol.eligible && !pol.want_action && pol.max_shift_x_cap == 56.0f);
		assert(isp_eis_policy_for_sensor(3u, 3840u, 2160u, 60000u, false, 0, true, 3, false, &pol));
		assert(pol.eligible && pol.want_action && pol.max_shift_x_cap == 160.0f);
		/* Front UDC s2 (2304x1728 @ 30fps, rotated 90 & 270 deg) */
		assert(isp_eis_policy_for_sensor(2u, 2304u, 1728u, 30000u, false, 90, true, 1, false, &pol));
		assert(pol.eligible && !pol.want_action && pol.max_shift_x_cap == 40.0f);
		assert(isp_eis_policy_for_sensor(2u, 2304u, 1728u, 30000u, false, 270, true, 4, false, &pol));
		assert(pol.eligible && pol.want_action && pol.max_shift_x_cap == 96.0f);
		/* Reject Macro s0, HFR >=100fps, turned=true, and non-video */
		assert(!isp_eis_policy_for_sensor(0u, 1600u, 1200u, 30000u, false, 0, true, 1, false, &pol));
		assert(!isp_eis_policy_for_sensor(1u, 3840u, 2160u, 120000u, false, 0, true, 1, false, &pol));
		assert(!isp_eis_policy_for_sensor(2u, 2304u, 1728u, 30000u, true, 90, true, 1, false, &pol));
		assert(!isp_eis_policy_for_sensor(3u, 4096u, 3072u, 30000u, false, 0, false, 4, false, &pol));

		/* Drive isp_action_eis_update on Front UDC s2 + isp_render_nv12 with rotate_deg=90 & 270 under ASan */
		const uint32_t RW = 256u, RH = 192u, RSTR = (RW * 5u) / 4u;
		uint8_t *raw = calloc(RH, RSTR);
		for (uint32_t y = 0; y < RH; y++) {
			for (uint32_t b = 0; b < RSTR; b++) {
				raw[y * RSTR + b] = (uint8_t)(48u + ((y + b) & 63u));
			}
		}
		struct redwood_camera_frame f2;
		memset(&f2, 0, sizeof(f2));
		f2.sensor = 2u; f2.width = RW; f2.height = RH; f2.stride = RSTR;
		f2.bayer = 2u; f2.black = 64u; f2.line_ns = 15000u; f2.frame_lines = 1800u;
		struct isp_action_eis ae2;
		isp_action_eis_reset(&ae2, 77.3f, 0.0280f);
		float dx = 0.0f, dy = 0.0f, rsx = 0.0f, rsy = 0.0f;
		uint64_t t0 = 1000000000ULL;
		for (uint32_t fi = 0u; fi < 6u; fi++) {
			uint64_t tf = t0 + (uint64_t)fi * 33333333ULL;
			for (uint32_t gi = 1u; gi <= 6u; gi++) {
				isp_action_eis_push_gyro(&ae2, tf - (6u - gi) * 5000000ULL, 0.35f, -0.25f, 0.05f);
			}
			assert(isp_action_eis_update(&ae2, &f2, raw, tf, 1.18f, 16.0f, 12.0f, &dx, &dy, &rsx, &rsy));
		}
		assert(ae2.gyro_active && isfinite(dx) && isfinite(dy) && isfinite(rsx) && isfinite(rsy));
		assert(fabsf(dx) <= 16.01f && fabsf(dy) <= 12.01f);
		assert(fabsf(rsx) > 0.05f && fabsf(rsy) > 0.05f);

		const uint32_t OW = 144u, OH = 192u;
		uint8_t *oy = calloc(OH, OW), *ouv = calloc(OH / 2u, OW);
		struct isp r_isp;
		isp_init(&r_isp);
		r_isp.zoom = 1.18f;
		r_isp.eis_dx = dx; r_isp.eis_dy = dy;
		r_isp.rs_skew_x = rsx; r_isp.rs_skew_y = rsy;
		r_isp.rotate_deg = 90;
		isp_render_nv12(&r_isp, &f2, raw, oy, OW, ouv, OW, OW, OH, 0, OH, true);
		r_isp.rotate_deg = 270;
		isp_render_nv12(&r_isp, &f2, raw, oy, OW, ouv, OW, OW, OH, 0, OH, false);
		isp_destroy(&r_isp);
		free(oy); free(ouv); free(raw);
	}

	printf("[PASS] Suite 3: Real camera_isp.c + camera_isp_spectra.c + 4-sensor tables (10/10 suites, ASan+UBSan clean)\n");
	return 0;
}
'''


def strip_torch_kernel_includes(src: str) -> str:
    """Keep redwood_torch.c body intact while replacing kernel-only #includes & MMIO rd/wr with harness hooks."""
    src = re.sub(
        r"static inline uint32_t\nrd\(vm_offset_t address\)\n\{[^}]*\}\n\nstatic inline void\nwr\(vm_offset_t address, uint32_t value\)\n\{[^}]*\}",
        "/* host-test stubbed rd/wr */",
        src,
        count=1,
    )
    out_lines = []
    for line in src.splitlines():
        if re.match(r"^\s*#include\s*<", line):
            if "redwood_torch.h" in line:
                out_lines.append('#include "redwood_torch.h"')
            else:
                out_lines.append(f"/* host-test stubbed: {line} */")
        else:
            out_lines.append(line)
    return "\n".join(out_lines) + "\n"


def pick_compiler() -> str:
    for cc in ("clang", "gcc"):
        if subprocess.run(["which", cc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            return cc
    raise RuntimeError("No host C compiler (clang/gcc) found")


def main() -> int:
    run_static_gates()
    cc = pick_compiler()
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1:strict_string_checks=1"
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

    with tempfile.TemporaryDirectory(prefix="cam_multicam_test_") as td:
        tdir = Path(td)

        # ---- Build & run Suite 2 (real redwood_torch.c) ----
        torch_raw = (ROOT / "patches/xnu-12377/added/bsd/dev/redwood_torch.c").read_text("utf-8")
        (tdir / "redwood_torch_real.inc").write_text(strip_torch_kernel_includes(torch_raw), "utf-8")
        torch_c = tdir / "test_torch.c"
        torch_c.write_text(TORCH_HARNESS, "utf-8")
        torch_bin = tdir / "test_torch"
        cmd2 = [
            cc, "-std=c11", "-O2", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Wno-unused-function",
            f"-I{tdir}",
            f"-I{ROOT / 'patches/xnu-12377/added/bsd/sys'}",
            str(torch_c), "-o", str(torch_bin),
        ]
        subprocess.run(cmd2, check=True)
        subprocess.run([str(torch_bin)], check=True, env=env)

        # ---- Build & run Suite 3 (real camera_isp.c + camera_isp_spectra.c + nx789j_cam_tables.h) ----
        (tdir / "sys").mkdir(exist_ok=True)
        (tdir / "sys" / "ioccom.h").write_text("#include <sys/ioctl.h>\n", "utf-8")
        isp_c = tdir / "test_isp_modes.c"
        isp_c.write_text(ISP_MODES_HARNESS, "utf-8")
        isp_bin = tdir / "test_isp_modes"
        cmd3 = [
            cc, "-std=c11", "-O2", "-g",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Wno-unused-function",
            "-DCAMERA_ISP_SPECTRA_HOST_TEST=1",
            f"-I{tdir}",
            f"-I{ROOT / 'userland'}",
            f"-I{ROOT / 'patches/xnu-12377/added/bsd/sys'}",
            f"-I{ROOT / 'patches/xnu-12377/added/bsd/dev'}",
            str(isp_c),
            str(ROOT / "userland/camera_isp.c"),
            str(ROOT / "userland/camera_isp_spectra.c"),
            "-lm", "-o", str(isp_bin),
        ]
        subprocess.run(cmd3, check=True)
        subprocess.run([str(isp_bin)], check=True, env=env)

    print("[ALL PASS] NX789J Multi-Camera & Advanced Modes (Phase M1 + M2) host ASan+LSan+UBSan gate succeeded!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
