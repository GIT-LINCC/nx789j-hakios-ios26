#!/usr/bin/env python3
"""Host ASan+UBSan unit tests for real redwood_apple80211.c and hakios_dada_wlan.c.

Compiles the real kernel source files directly against lightweight XNU header
shims so every 23G90 IOCTL, struct _Static_assert, pre-attach channel fallback,
sleep/wake link-loss handler, and disconnect-drain state machine is verified
without mocking away production logic.
"""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[2]
APPLE80211_C = REPO_ROOT / "patches/xnu-12377/added/bsd/dev/redwood_apple80211.c"
DADA_WLAN_C = REPO_ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_wlan.c"
DADA_WIFI_C = REPO_ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"
REDWOOD_NET_C = REPO_ROOT / "patches/xnu-12377/added/bsd/dev/redwood_net.c"
REDWOOD_NET_H = REPO_ROOT / "patches/xnu-12377/added/bsd/sys/redwood_net.h"
REDWOOD_STA_C = REPO_ROOT / "patches/xnu-12377/added/bsd/dev/redwood_sta.c"
REDWOOD_STA_H = REPO_ROOT / "patches/xnu-12377/added/bsd/sys/redwood_sta.h"
WIFI_PROBE_C = REPO_ROOT / "userland/nx789j_wifi_probe.c"


STUB_HEADERS: dict[str, str] = {
    "kern/clock.h": r"""
#ifndef _STUB_KERN_CLOCK_H_
#define _STUB_KERN_CLOCK_H_
#include <stdint.h>
typedef int64_t clock_sec_t;
typedef uint32_t clock_usec_t;
#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL
#define NSEC_PER_SEC  1000000000ULL
extern uint64_t stub_now_ns;
static inline uint64_t mach_continuous_time(void) { return stub_now_ns; }
static inline uint64_t mach_absolute_time(void) { return stub_now_ns; }
static inline void absolutetime_to_nanoseconds(uint64_t abstime, uint64_t *res) { *res = abstime; }
static inline void clock_get_system_microtime(clock_sec_t *s, clock_usec_t *us) {
	*s = (clock_sec_t)(stub_now_ns / 1000000000ULL);
	*us = (clock_usec_t)((stub_now_ns % 1000000000ULL) / 1000ULL);
}
extern void stub_delay_ms(uint32_t ms);
static inline void delay_for_interval(uint32_t interval, uint64_t scale) {
	if (scale == NSEC_PER_MSEC) {
		stub_delay_ms(interval);
	}
}
#endif
""",
    "kern/kalloc.h": r"""
#ifndef _STUB_KERN_KALLOC_H_
#define _STUB_KERN_KALLOC_H_
#include <stdlib.h>
#include <string.h>
#define Z_WAITOK 0x0
#define Z_ZERO   0x1
static inline void *kalloc_data(size_t sz, int flags) {
	void *p = (flags & Z_ZERO) ? calloc(1, sz ? sz : 1) : malloc(sz ? sz : 1);
	return p;
}
static inline void kfree_data(void *p, size_t sz) {
	(void)sz;
	free(p);
}
#endif
""",
    "kern/locks.h": r"""
#ifndef _STUB_KERN_LOCKS_H_
#define _STUB_KERN_LOCKS_H_
#include <pthread.h>
typedef int lck_grp_t;
typedef pthread_mutex_t lck_mtx_t;
typedef void *event_t;
typedef int wait_result_t;
#define LCK_SLEEP_DEFAULT 0
#define THREAD_UNINT 0
#define LCK_GRP_DECLARE(var, name) lck_grp_t var __attribute__((unused)) = 0
#define LCK_MTX_DECLARE(var, grp)  lck_mtx_t var = PTHREAD_MUTEX_INITIALIZER
static inline void lck_mtx_lock(lck_mtx_t *m) { pthread_mutex_lock(m); }
static inline void lck_mtx_unlock(lck_mtx_t *m) { pthread_mutex_unlock(m); }
extern wait_result_t lck_mtx_sleep(lck_mtx_t *m, int flags, event_t ev, int intr);
#endif
""",
    "kern/sched_prim.h": r"""
#ifndef _STUB_KERN_SCHED_PRIM_H_
#define _STUB_KERN_SCHED_PRIM_H_
#include <kern/locks.h>
extern void thread_wakeup(event_t ev);
#endif
""",
    "kern/thread.h": r"""
#ifndef _STUB_KERN_THREAD_H_
#define _STUB_KERN_THREAD_H_
#include <kern/locks.h>
#include <pthread.h>
typedef pthread_t thread_t;
typedef int kern_return_t;
typedef void (*thread_continue_t)(void *, wait_result_t);
#define KERN_SUCCESS 0
extern kern_return_t kernel_thread_start(thread_continue_t fn, void *param, thread_t *out);
static inline void thread_deallocate(thread_t t) { (void)t; }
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
#ifndef __DECONST
#define __DECONST(t, v) ((t)(uintptr_t)(v))
#endif
static inline int memset_s(void *s, size_t smax, int c, size_t n) {
	if (s == NULL) return 22;
	size_t lim = n < smax ? n : smax;
	memset(s, c, lim);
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
#include <stddef.h>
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
    "sys/kern_event.h": r"""
#ifndef _STUB_SYS_KERN_EVENT_H_
#define _STUB_SYS_KERN_EVENT_H_
#include <stdint.h>
#define KEV_VENDOR_APPLE 1
#define KEV_IEEE80211_CLASS 5
struct kev_d_vectors {
	uint32_t data_length;
	void *data_ptr;
};
struct kev_msg {
	uint32_t vendor_code;
	uint32_t kev_class;
	uint32_t kev_subclass;
	uint32_t event_code;
	struct kev_d_vectors dv[5];
};
extern int kev_post_msg(struct kev_msg *msg);
#endif
""",
    "sys/kernel.h": "#ifndef _STUB_SYS_KERNEL_H_\n#define _STUB_SYS_KERNEL_H_\n#endif\n",
    "sys/sysctl.h": r"""
#ifndef _STUB_SYS_SYSCTL_H_
#define _STUB_SYS_SYSCTL_H_
#include <mach/mach_types.h>
struct sysctl_oid { int unused; };
struct sysctl_req { user_addr_t newptr; };
#define OID_AUTO 0
#define CTLTYPE_INT 2
#define CTLTYPE_STRING 3
#define CTLFLAG_RD 4
#define CTLFLAG_RW 1
#define CTLFLAG_LOCKED 2
static inline int sysctl_handle_int(struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req) {
	(void)oidp; (void)arg1; (void)arg2; (void)req;
	return 0;
}
#define SYSCTL_OUT(req, p, l) ((void)(req), (void)(p), (void)(l), 0)
#define SYSCTL_PROC(parent, nbr, name, access, ptr, arg, handler, fmt, descr) \
	static void * const _stub_sysctl_##name __attribute__((unused)) = (void *)(uintptr_t)(handler)
#endif
""",
    "sys/proc.h": r"""
#ifndef _STUB_SYS_PROC_H_
#define _STUB_SYS_PROC_H_
#include <string.h>
extern int stub_self_pid;
extern const char *stub_self_name;
static inline int proc_selfpid(void) { return stub_self_pid; }
static inline void proc_selfname(char *buf, int size) {
	strncpy(buf, stub_self_name, (size_t)(size - 1));
	buf[size - 1] = '\0';
}
#endif
""",
    "sys/redwood_input.h": r"""
#ifndef _STUB_REDWOOD_INPUT_H_
#define _STUB_REDWOOD_INPUT_H_
static inline void redwood_wifi_tell(const char *fmt, ...) { (void)fmt; }
#endif
""",
    "sys/redwood_net.h": r"""
#ifndef _STUB_REDWOOD_NET_H_
#define _STUB_REDWOOD_NET_H_
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <mach/mach_types.h>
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
extern errno_t redwood_apple80211_ioctl(unsigned long command, void *data);
#endif
""",
    "sys/kpi_mbuf.h": r"""
#ifndef _STUB_KPI_MBUF_H_
#define _STUB_KPI_MBUF_H_
#include <stddef.h>
#include <sys/redwood_net.h>
static inline int mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out) {
	(void)m; (void)off; (void)len; (void)out;
	return 0;
}
#endif
""",
    "sys/sockio.h": "#ifndef _STUB_SYS_SOCKIO_H_\n#define _STUB_SYS_SOCKIO_H_\n#endif\n",
    "sys/systm.h": r"""
#ifndef _STUB_SYS_SYSTM_H_
#define _STUB_SYS_SYSTM_H_
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <mach/mach_types.h>
typedef unsigned long u_long;
extern int stub_copyin_fail;
static inline int copyin(user_addr_t uaddr, void *kaddr, size_t len) {
	if (stub_copyin_fail) return 14;
	if (uaddr == USER_ADDR_NULL) return 14;
	memcpy(kaddr, (const void *)(uintptr_t)uaddr, len);
	return 0;
}
static inline int copyout(const void *kaddr, user_addr_t uaddr, size_t len) {
	if (uaddr == USER_ADDR_NULL) return 14;
	memcpy((void *)(uintptr_t)uaddr, kaddr, len);
	return 0;
}
#endif
""",
}


HARNESS_C = r"""
#include <assert.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/errno.h>
#include <sys/kern_event.h>

/* ---- Global stub state shared by both real kernel TUs ---- */
uint64_t stub_now_ns = 10000000000ULL;
int stub_self_pid = 42;
const char *stub_self_name = "wifid";
int stub_copyin_fail = 0;

/* Track posted kernel events */
static uint32_t g_kev_codes[64];
static uint32_t g_kev_lens[64];
static uint8_t  g_kev_payload[64][512];
static unsigned g_kev_count;

int
kev_post_msg(struct kev_msg *msg)
{
	if (g_kev_count < 64) {
		g_kev_codes[g_kev_count] = msg->event_code;
		g_kev_lens[g_kev_count] = msg->dv[1].data_length;
		if (msg->dv[1].data_length > 0 && msg->dv[1].data_ptr != NULL) {
			uint32_t cp = msg->dv[1].data_length < 512 ? msg->dv[1].data_length : 512;
			memcpy(g_kev_payload[g_kev_count], msg->dv[1].data_ptr, cp);
		}
		g_kev_count++;
	}
	return 0;
}

static void
reset_kevs(void)
{
	g_kev_count = 0;
	memset(g_kev_codes, 0, sizeof(g_kev_codes));
	memset(g_kev_lens, 0, sizeof(g_kev_lens));
	memset(g_kev_payload, 0, sizeof(g_kev_payload));
}

/* ---- Mock redwood_sta layer for redwood_apple80211.c ---- */
#include <sys/redwood_sta.h>
#include <sys/redwood_net.h>

static bool g_sta_present = false;
static bool g_sta_powered = false;
static bool g_sta_busy = false;
static struct redwood_sta_state g_sta_state;
static struct redwood_sta_channel g_sta_chans[64];
static unsigned g_sta_chan_count = 0;
static struct redwood_sta_bss g_sta_heard[8];
static unsigned g_sta_heard_count = 0;
static unsigned g_ask_leave_calls = 0;
static unsigned g_ask_scan_calls = 0;
static struct redwood_sta_scan g_last_ask_scan;
static unsigned g_ask_power_calls = 0;
static unsigned g_bss_clear_calls = 0;
static unsigned g_clear_cache_calls = 0;
static unsigned g_sta_lost_calls = 0;
static int g_sta_lost_last_err = 0;
static const struct redwood_sta_ops *g_attached_ops = NULL;
static const struct redwood_net_link *g_attached_link = NULL;
static bool g_net_link_up = false;
static unsigned g_net_link_events = 0;
static unsigned g_rx_queue_calls = 0;
static unsigned g_rx_flush_calls = 0;
static unsigned g_tx_wake_calls = 0;
static int g_ask_scan_override_err = 0;
static int g_nw_tx_ret = 0;

bool redwood_sta_present(void) { return g_sta_present; }
bool redwood_sta_powered(void) { return g_sta_present && g_sta_powered; }
bool redwood_sta_busy(void) { return g_sta_busy; }
int redwood_sta_ask_power(bool on) { g_ask_power_calls++; g_sta_powered = on; return g_sta_present ? 0 : ENXIO; }
int redwood_sta_ask_scan(const struct redwood_sta_scan *w) {
	if (w != NULL) g_last_ask_scan = *w;
	g_ask_scan_calls++;
	if (g_ask_scan_override_err != 0) return g_ask_scan_override_err;
	return g_sta_present ? 0 : ENXIO;
}
int redwood_sta_ask_join(const struct redwood_sta_join *w) { (void)w; return g_sta_present ? 0 : ENXIO; }
int redwood_sta_ask_leave(void) { g_ask_leave_calls++; return g_sta_present ? 0 : ENXIO; }
unsigned redwood_sta_heard_count(void) { return g_sta_heard_count; }
bool redwood_sta_heard(unsigned idx, struct redwood_sta_bss *bss) {
	if (idx >= g_sta_heard_count) return false;
	*bss = g_sta_heard[idx];
	return true;
}
void redwood_sta_state(struct redwood_sta_state *st) { *st = g_sta_state; }
unsigned redwood_sta_channels(struct redwood_sta_channel *out, unsigned most) {
	unsigned n = g_sta_chan_count < most ? g_sta_chan_count : most;
	if (n > 0) memcpy(out, g_sta_chans, n * sizeof(*out));
	return n;
}
void redwood_sta_attach(const struct redwood_sta_ops *ops) { g_attached_ops = ops; g_sta_present = (ops != NULL); g_sta_powered = g_sta_present; }
void redwood_sta_lost(int err) { g_sta_lost_calls++; g_sta_lost_last_err = err; }
void redwood_sta_refresh_heard(void) {}
void redwood_sta_clear_scan_cache(void) { g_clear_cache_calls++; }
bool redwood_sta_has_urgent_work(void) { return false; }
bool redwood_net_attach(const struct redwood_net_link *l) { g_attached_link = l; return true; }
void redwood_net_link_state(bool up) { g_net_link_up = up; g_net_link_events++; }
void redwood_net_input(const uint8_t *f, size_t n) { (void)f; (void)n; }
void redwood_net_input_queue(const uint8_t *f, size_t n) { (void)f; (void)n; g_rx_queue_calls++; }
void redwood_net_input_flush(void) { g_rx_flush_calls++; }
void hakios_dada_wifi_wake_tx(void) { g_tx_wake_calls++; }
void redwood_tl(const char *fmt, ...) { (void)fmt; }
const uint8_t *redwood_image_file(const char *d, const char *n, uint64_t *s, int *dk) { (void)d; (void)n; (void)s; (void)dk; return NULL; }
bool redwood_wifi_radio_address(uint8_t *a) { (void)a; return false; }

/* ---- Mock Ath12kWifi (nw_wifi_*) for hakios_dada_wlan.c ---- */
struct nw_bss_info_stub {
	uint8_t bssid[6]; uint8_t ssid_len; uint8_t ssid[32];
	uint32_t freq_mhz; int8_t signal_dbm; uint16_t caps, beacon_int; uint32_t age_ms;
	uint16_t ie_len; uint8_t ie[384];
};
struct nw_wifi_status_stub {
	uint32_t state; int32_t result; uint8_t bssid[6]; uint8_t ssid_len; uint8_t ssid[32]; uint32_t freq_mhz; int8_t signal_dbm;
	uint8_t mac[6]; uint32_t channels;
};
struct nw_wifi_events_stub {
	void (*scan_done)(void);
	void (*connect_done)(int result);
	void (*link_lost)(int reason);
	void (*rx)(const uint8_t *eth, size_t len);
};
struct nw_wifi_stats_stub { uint32_t stage, scans, frames, beacons, bss_seen; int last_err; };

struct nw_wifi_stats_stub nw_wifi_stats = { .stage = 6, .bss_seen = 2 };
static const struct nw_wifi_events_stub *g_nw_ev = NULL;
static uint32_t g_nw_state = 1; /* NW_STA_IDLE */
static unsigned g_nw_scan_calls = 0;
static unsigned g_nw_disconnect_calls = 0;
static unsigned g_nw_connect_calls = 0;
static int g_nw_drain_ticks = 0;
static bool g_nw_fire_lost_on_disconnect = false;
static bool g_nw_hang_join = false;
static bool g_hw_vdev_dirty = false;
static bool g_nw_fail_next_connect_timeout = false;

void stub_delay_ms(uint32_t ms) {
	stub_now_ns += (uint64_t)ms * 1000000ULL;
	if (g_nw_drain_ticks > 0) {
		g_nw_drain_ticks--;
		if (g_nw_drain_ticks == 0) {
			g_nw_state = 1; /* NW_STA_IDLE */
			g_hw_vdev_dirty = true; /* ath12k unassign_vif_chanctx leaves stopped vdev 0 alive */
			if (g_nw_fire_lost_on_disconnect && g_nw_ev != NULL && g_nw_ev->link_lost != NULL) {
				g_nw_ev->link_lost(3);
			}
		}
	}
}

void nw_wifi_set_events(const struct nw_wifi_events_stub *ev) { g_nw_ev = ev; }
int nw_wifi_scan(const uint8_t *ssid, size_t len) {
	(void)ssid; (void)len;
	g_nw_scan_calls++;
	g_hw_vdev_dirty = false; /* mac clean scan vdev -> WMI vdev delete id 0 */
	if (g_nw_ev != NULL && g_nw_ev->scan_done != NULL) {
		g_nw_ev->scan_done();
	}
	return 0;
}
int nw_wifi_bss_count(void) { return 2; }
void nw_wifi_bss_clear(void) { g_bss_clear_calls++; }
int nw_wifi_bss_get(int i, struct nw_bss_info_stub *out) {
	memset(out, 0, sizeof(*out));
	out->bssid[5] = (uint8_t)(i + 1);
	out->ssid_len = 4;
	memcpy(out->ssid, "Test", 4);
	out->freq_mhz = 5180;
	out->signal_dbm = -52;
	return 0;
}
int nw_wifi_connect(const uint8_t *ssid, size_t len, const uint8_t *bssid, const char *pass, size_t plen) {
	(void)ssid; (void)len; (void)bssid; (void)pass; (void)plen;
	g_nw_connect_calls++;
	if (g_nw_hang_join) {
		g_nw_state = 5; /* NW_STA_KEYS stuck */
		return 0;
	}
	/* Real WCN7860/ath12k hardware behavior: reusing a stopped dirty vdev 0 drops all Auth RX -> NW_RES_TIMEOUT! */
	if (g_hw_vdev_dirty || g_nw_fail_next_connect_timeout) {
		g_nw_fail_next_connect_timeout = false;
		g_hw_vdev_dirty = true;
		g_nw_state = 1; /* teardown() returns to IDLE with dirty stopped vdev 0 */
		if (g_nw_ev != NULL && g_nw_ev->connect_done != NULL) {
			g_nw_ev->connect_done(2); /* NW_RES_TIMEOUT */
		}
		return 0;
	}
	g_nw_state = 6; /* NW_STA_UP */
	if (g_nw_ev != NULL && g_nw_ev->connect_done != NULL) {
		g_nw_ev->connect_done(0);
	}
	return 0;
}
void nw_wifi_disconnect(void) {
	g_nw_disconnect_calls++;
	if (g_nw_state >= 3) {
		g_nw_drain_ticks = 3; /* drains after 60 ms */
	} else {
		g_nw_state = 1;
	}
}
int nw_wifi_tx(const uint8_t *eth, size_t len) { (void)eth; (void)len; return g_nw_tx_ret; }
void nw_wifi_status_get(struct nw_wifi_status_stub *st) {
	memset(st, 0, sizeof(*st));
	st->state = g_nw_state;
	st->freq_mhz = 5180;
	st->signal_dbm = -52;
}

/* Pull in the REAL production files in the same harness! */
#include "redwood_apple80211.c"

/* Include hakios_dada_wlan.c with non-conflicting static names by wrapping via a helper TU call:
 * we compile hakios_dada_wlan.c as a second translation unit and drive it via exported test hooks! */
extern void hakios_dada_wlan_early(void);
extern void hakios_dada_wlan_events(void);
extern void hakios_dada_wlan_poll(void);

static errno_t
do_ioctl(bool is_set, int32_t type, int32_t val, void *buf, uint32_t len, struct apple80211req *out_req)
{
	struct apple80211req req;
	memset(&req, 0, sizeof(req));
	strncpy(req.req_if_name, "en0", sizeof(req.req_if_name) - 1);
	req.req_type = type;
	req.req_val = val;
	req.req_len = len;
	req.req_data = (user_addr_t)(uintptr_t)buf;
	errno_t err = redwood_apple80211_ioctl(is_set ? SIOCSA80211 : SIOCGA80211, &req);
	if (out_req != NULL) {
		*out_req = req;
	}
	return err;
}

static void
test_23g90_ioctl_gaps(void)
{
	struct apple80211req out;

	/* 1. Verify official 23G90 names (no '?' for any live v10 IOCTL) */
	static const int32_t named_types[] = {
		55, 70, 96, 97, 115, 353, 397, 423, 470, 471, 473, 481,
		482, 483, 485, 487, 511, 512, 531, 552, 560, 563, 564, 571, 572, 582
	};
	for (size_t i = 0; i < sizeof(named_types) / sizeof(named_types[0]); i++) {
		const char *nm = type_name(named_types[i]);
		assert(strcmp(nm, "?") != 0);
	}
	assert(strcmp(type_name(560), "PROTOCOL_CLEANUP_COMPLETE") == 0);
	assert(strcmp(type_name(470), "DHCP_RENEWAL_DATA") == 0);
	assert(strcmp(type_name(482), "INTERFACE_SETTING") == 0);
	assert(strcmp(type_name(511), "TRIGGER_DISCONNECT") == 0);
	assert(strcmp(type_name(571), "DEVICE_ORIENTATION") == 0);
	assert(strcmp(type_name(70),  "WOW_ENABLED") == 0);
	assert(strcmp(type_name(97),  "VIRTUAL_IF_PARENT") == 0);

	/* 2. SET 560 (PROTOCOL_CLEANUP_COMPLETE) from configd: 4-byte uint32_t */
	uint32_t cleanup_val = 0x1;
	stub_self_name = "configd";
	assert(do_ioctl(true, 560, 0, &cleanup_val, sizeof(cleanup_val), NULL) == 0);
	assert(protocol_cleanup_count == 1 && protocol_cleanup_last == 1);
	cleanup_val = 0x2;
	assert(do_ioctl(true, 560, 0, &cleanup_val, sizeof(cleanup_val), NULL) == 0);
	assert(protocol_cleanup_count == 2 && protocol_cleanup_last == 2);
	/* Verify copyin fault propagates safely */
	stub_copyin_fail = 1;
	assert(do_ioctl(true, 560, 0, &cleanup_val, sizeof(cleanup_val), NULL) == 14);
	stub_copyin_fail = 0;

	/* 3. SET 470 (DHCP_RENEWAL_DATA), SET 482 (INTERFACE_SETTING), SET 571 (DEVICE_ORIENTATION) */
	stub_self_name = "wifid";
	uint8_t b1 = 1, b0 = 0;
	assert(do_ioctl(true, 470, 0, &b1, 1, NULL) == 0);
	assert(dhcp_renewal_offload == 1);
	assert(do_ioctl(true, 470, 0, &b0, 1, NULL) == 0);
	assert(dhcp_renewal_offload == 0);

	for (int k = 0; k < 12; k++) {
		uint8_t v = (uint8_t)(k & 1);
		assert(do_ioctl(true, 482, 0, &v, 1, NULL) == 0);
		assert(interface_setting == v);
	}

	uint8_t orient[8] = { 1, 0, 0, 0, 2, 0, 0, 0 };
	assert(do_ioctl(true, 571, 0, orient, sizeof(orient), NULL) == 0);

	/* 4. SET 511 (TRIGGER_DISCONNECT): boolean firmware config toggle, MUST NOT drop active link! */
	g_sta_present = true;
	g_sta_powered = true;
	g_sta_state.phase = REDWOOD_STA_JOINED;
	g_ask_leave_calls = 0;
	assert(do_ioctl(true, 511, 0, &b1, 1, NULL) == 0);
	assert(trigger_disconnect_cfg == 1);
	assert(g_ask_leave_calls == 0);
	assert(do_ioctl(true, 511, 0, &b0, 1, NULL) == 0);
	assert(trigger_disconnect_cfg == 0);
	assert(g_ask_leave_calls == 0);

	/* 5. GET 70 (WOW_ENABLED) -> 0; GET 96 (VIRTUAL_IF_ROLE) -> 0; GET 97 (VIRTUAL_IF_PARENT) -> EOPNOTSUPP */
	uint32_t val_buf = 0xdeadbeefu;
	assert(do_ioctl(false, 70, -1, &val_buf, sizeof(val_buf), &out) == 0);
	assert(out.req_val == 0 && val_buf == 0);
	val_buf = 0xdeadbeefu;
	assert(do_ioctl(false, 96, -1, &val_buf, sizeof(val_buf), &out) == 0);
	assert(out.req_val == 0 && val_buf == 0);
	char parent_if[16] = { 0 };
	assert(do_ioctl(false, 97, 0, parent_if, sizeof(parent_if), NULL) == EOPNOTSUPP);

	printf("[PASS] test_23g90_ioctl_gaps\n");
}

static void
test_preattach_channels_and_enxio_preservation(void)
{
	/* Pre-attach state: redwood_sta_channels() == 0, unjoined */
	g_sta_present = false;
	g_sta_powered = false;
	g_sta_chan_count = 0;
	memset(&g_sta_state, 0, sizeof(g_sta_state));
	g_sta_state.phase = REDWOOD_STA_OFF;

	struct apple80211_channels *ch = calloc(1, sizeof(*ch));
	struct apple80211_channels_info *ci = calloc(1, sizeof(*ci));
	assert(ch != NULL && ci != NULL);

	/* GET 254 (HW_SUPPORTED_CHANNELS), GET 27 (SUPPORTED_CHANNELS), GET 207 (CHANNELS_INFO): ZERO ENXIO! */
	assert(do_ioctl(false, 254, 0, ch, sizeof(*ch), NULL) == 0);
	assert(ch->version == 1 && ch->count == 20);
	assert(ch->channels[0].channel == 1 && (ch->channels[0].flags & CHANNEL_2GHZ) && (ch->channels[0].flags & CHANNEL_ACTIVE));
	assert(ch->channels[11].channel == 36 && (ch->channels[11].flags & CHANNEL_5GHZ) && (ch->channels[11].flags & CHANNEL_ACTIVE));
	assert(ch->channels[19].channel == 165 && (ch->channels[19].flags & CHANNEL_5GHZ));

	memset(ch, 0, sizeof(*ch));
	assert(do_ioctl(false, 27, 0, ch, sizeof(*ch), NULL) == 0);
	assert(ch->count == 20);

	assert(do_ioctl(false, 207, 0, ci, sizeof(*ci), NULL) == 0);
	assert(ci->count == 20 && ci->number[0] == 1 && ci->number[11] == 36 && ci->dfs[0] == 0);

	/* Once ath12k attaches with live regulatory channels (including DFS), driver list supersedes fallback! */
	g_sta_chan_count = 3;
	g_sta_chans[0] = (struct redwood_sta_channel){ .frequency = 2412, .flags = 0 };
	g_sta_chans[1] = (struct redwood_sta_channel){ .frequency = 5260, .flags = REDWOOD_STA_CHANNEL_PASSIVE | REDWOOD_STA_CHANNEL_RADAR };
	g_sta_chans[2] = (struct redwood_sta_channel){ .frequency = 5825, .flags = 0 };

	memset(ch, 0, sizeof(*ch));
	assert(do_ioctl(false, 254, 0, ch, sizeof(*ch), NULL) == 0);
	assert(ch->count == 3);
	assert(ch->channels[1].channel == 52 && (ch->channels[1].flags & CHANNEL_DFS) && !(ch->channels[1].flags & CHANNEL_ACTIVE));

	memset(ci, 0, sizeof(*ci));
	assert(do_ioctl(false, 207, 0, ci, sizeof(*ci), NULL) == 0);
	assert(ci->count == 3 && ci->number[1] == 52 && ci->dfs[1] == 1 && ci->passive[1] == 1);

	/* Unjoined ENXIO preservation (required by 23G90 IO80211 -> -3903) */
	uint8_t bigbuf[2272];
	static const int32_t unjoined_enxio[] = { 1, 2, 4, 8, 9, 16, 57, 103 };
	for (size_t i = 0; i < sizeof(unjoined_enxio) / sizeof(unjoined_enxio[0]); i++) {
		assert(do_ioctl(false, unjoined_enxio[i], 0, bigbuf, sizeof(bigbuf), NULL) == ENXIO);
	}

	free(ch);
	free(ci);
	printf("[PASS] test_preattach_channels_and_enxio_preservation\n");
}

static void
test_deauth_reason_and_scancache_clear(void)
{
	struct {
		uint32_t version;
		uint16_t reason;
		uint8_t address[6];
	} deauth;

	/* Joined -> DEAUTH reason = 0 */
	g_sta_present = true;
	g_sta_powered = true;
	g_sta_state.phase = REDWOOD_STA_JOINED;
	g_sta_state.bss.frequency = 5180;
	g_sta_state.bss.rssi = -54;
	g_sta_state.bss.ssid_length = 4;
	memcpy(g_sta_state.bss.ssid, "Home", 4);
	redwood_apple80211_event(REDWOOD_STA_LINK, 1);
	assert(do_ioctl(false, 29, 0, &deauth, sizeof(deauth), NULL) == 0);
	assert(deauth.reason == 0);

	/* Involuntary drop -> DEAUTH reason = 4 (inactivity/lost) and last_lqm_ns reset to 0 */
	g_sta_state.phase = REDWOOD_STA_IDLE;
	reset_kevs();
	redwood_apple80211_event(REDWOOD_STA_LINK, ECONNRESET);
	assert(last_lqm_ns == 0);
	assert(do_ioctl(false, 29, 0, &deauth, sizeof(deauth), NULL) == 0);
	assert(deauth.reason == 4);
	assert(g_kev_count >= 3 && g_kev_codes[0] == EVENT_LINK_CHANGED);
	struct apple80211_link_changed lc;
	memcpy(&lc, g_kev_payload[0], sizeof(lc));
	assert(lc.down == 1 && lc.involuntary == 1 && lc.reason == 4);

	/* Voluntary leave -> DEAUTH reason = 8 (leaving BSS) */
	redwood_apple80211_event(REDWOOD_STA_LINK, 0);
	assert(do_ioctl(false, 29, 0, &deauth, sizeof(deauth), NULL) == 0);
	assert(deauth.reason == 8);

	/* SET 90 (SCANCACHE_CLEAR) resets per-PID scan result cursor */
	g_sta_heard_count = 2;
	memset(g_sta_heard, 0, sizeof(g_sta_heard));
	g_sta_heard[0].frequency = 2412; g_sta_heard[0].rssi = -50; g_sta_heard[0].ssid_length = 3; memcpy(g_sta_heard[0].ssid, "AP0", 3);
	g_sta_heard[1].frequency = 5180; g_sta_heard[1].rssi = -60; g_sta_heard[1].ssid_length = 3; memcpy(g_sta_heard[1].ssid, "AP1", 3);
	struct apple80211_scan_result *sr = calloc(1, sizeof(*sr));
	assert(sr != NULL);
	stub_self_pid = 99;
	assert(do_ioctl(false, 11, 0, sr, sizeof(*sr), NULL) == 0);
	assert(memcmp(sr->ssid, "AP0", 3) == 0);
	/* Now clear scan cache -> cursor MUST reset back to AP0 and notify redwood_sta_clear_scan_cache()! */
	g_clear_cache_calls = 0;
	assert(do_ioctl(true, 90, 0, NULL, 0, NULL) == 0);
	assert(g_clear_cache_calls == 1);
	assert(do_ioctl(false, 11, 0, sr, sizeof(*sr), NULL) == 0);
	assert(memcmp(sr->ssid, "AP0", 3) == 0);

	/* Wave-56b: SCAN_TYPE_CACHED (3) MUST ALWAYS schedule redwood_sta_ask_scan() so _Apple80211ScanAsync
	 * never deadlocks wifid's 30 s command queue waiting for EVENT_SCAN_DONE:
	 *   - stale neighbors (>120 s) -> skip_air=false (real air scan)
	 *   - only currently connected AP fresh (neighbors stale) -> skip_air=false (real air scan)
	 *   - fresh neighbor AP (<=120 s) -> skip_air=true (async EVENT_SCAN_DONE without touching radio) */
	g_sta_state.phase = REDWOOD_STA_JOINED;
	memset(g_sta_state.bss.bssid, 0, 6);
	g_sta_state.bss.bssid[5] = 0xAA;
	g_sta_heard[0].bssid[5] = 0xAA; /* currently connected AP */
	g_sta_heard[1].bssid[5] = 0xBB; /* neighbor AP */
	g_sta_heard[0].age_ms = 130000u;
	g_sta_heard[1].age_ms = 140000u;
	g_ask_scan_calls = 0;
	{
		struct apple80211_scan_request *sc_cached = calloc(1, sizeof(*sc_cached));
		assert(sc_cached != NULL);
		sc_cached->version = 1;
		sc_cached->scan_type = 3; /* APPLE80211_SCAN_TYPE_CACHED */
		assert(do_ioctl(true, 10, 0, sc_cached, sizeof(*sc_cached), NULL) == 0);
		assert(g_ask_scan_calls == 1 && !g_last_ask_scan.skip_air);
		/* Connected AP fresh (age=0) while neighbor stale (>120 s): MUST still run air scan! */
		g_sta_heard[0].age_ms = 0u;
		assert(do_ioctl(true, 10, 0, sc_cached, sizeof(*sc_cached), NULL) == 0);
		assert(g_ask_scan_calls == 2 && !g_last_ask_scan.skip_air);
		/* Fresh neighbor AP (5 s <= 120 s): schedules skip_air=true so EVENT_SCAN_DONE fires cleanly! */
		g_sta_heard[1].age_ms = 5000u;
		assert(do_ioctl(true, 10, 0, sc_cached, sizeof(*sc_cached), NULL) == 0);
		assert(g_ask_scan_calls == 3 && g_last_ask_scan.skip_air);
		free(sc_cached);
	}
	g_sta_state.phase = REDWOOD_STA_IDLE;
	free(sr);

	printf("[PASS] test_deauth_reason_and_scancache_clear\n");
}

static void
test_dada_wlan_sleep_disconnect_reconnect(void)
{
	/* Bring up hakios_dada_wlan.c via real poll() + events() */
	hakios_dada_wlan_events();
	assert(g_nw_ev != NULL);
	hakios_dada_wlan_poll();
	assert(g_attached_ops != NULL);

	/* 1. Initial scan records last_air_scan_ms; immediate second wildcard scan coalesces (< 4.5s) */
	struct redwood_sta_scan sc;
	memset(&sc, 0, sizeof(sc));
	g_nw_state = 1; /* NW_STA_IDLE */
	g_nw_scan_calls = 0;
	assert(g_attached_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 1);
	assert(g_attached_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 1); /* coalesced within 4.5 s */

	/* 2. Join succeeds -> link up */
	struct redwood_sta_join jn;
	memset(&jn, 0, sizeof(jn));
	jn.ssid_length = 4;
	memcpy(jn.ssid, "Test", 4);
	g_nw_hang_join = false;
	assert(g_attached_ops->join(&jn) == 0);
	assert(g_nw_state == 6 && g_net_link_up);

	/* 3. Unsolicited link loss (sleep/AP drop): clears coalesce timer & notifies redwood_sta_lost */
	g_sta_lost_calls = 0;
	g_nw_state = 1;
	g_nw_ev->link_lost(7);
	assert(!g_net_link_up);
	assert(g_sta_lost_calls == 1 && g_sta_lost_last_err == ECONNRESET);
	/* Immediate reconnect scan MUST NOT be blocked by coalesce window! */
	assert(g_attached_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 2);

	/* 4. Rejoin + voluntary sta_leave() with async link_lost during drain:
	 *    drains cleanly to NW_STA_IDLE, suppresses spurious involuntary sta_lost, clears coalesce timer! */
	assert(g_attached_ops->join(&jn) == 0);
	assert(g_nw_state == 6 && g_net_link_up);
	g_sta_lost_calls = 0;
	g_nw_fire_lost_on_disconnect = true;
	assert(g_attached_ops->leave() == 0);
	g_nw_fire_lost_on_disconnect = false;
	assert(g_nw_state == 1 && !g_net_link_up);
	assert(g_sta_lost_calls == 0); /* NO spurious involuntary loss! */
	assert(g_attached_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 3);  /* fresh air scan immediately after leave! */

	/* 5. Rejoin + sta_power(false) then sta_power(true): drains to IDLE + clears BSS + fresh scan on power-on */
	assert(g_attached_ops->join(&jn) == 0);
	assert(g_nw_state == 6);
	g_sta_lost_calls = 0;
	g_bss_clear_calls = 0;
	g_nw_fire_lost_on_disconnect = true;
	assert(g_attached_ops->power(false) == 0);
	g_nw_fire_lost_on_disconnect = false;
	assert(g_nw_state == 1 && !g_net_link_up && g_sta_lost_calls == 0);
	assert(g_bss_clear_calls == 1);
	assert(g_attached_ops->power(true) == 0);
	assert(g_attached_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 4);

	/* 6. Join timeout (30 s while stuck in NW_STA_KEYS): MUST drain disconnect back to IDLE so next scan works! */
	g_nw_hang_join = true;
	assert(g_attached_ops->join(&jn) == ETIMEDOUT);
	assert(g_nw_state == 1 && !g_net_link_up); /* NOT wedged in NW_STA_KEYS! */
	g_nw_hang_join = false;
	assert(g_attached_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == 5); /* NOT permanently wedged! */

	/* 7. Exact v13 ifconfig down->up sequence: join -> leave -> DIRECT join (no intermediate scan):
	 *    sta_join() MUST auto-clean dirty stopped vdev 0 via 1 air scan strictly BEFORE nw_wifi_connect()! */
	unsigned scans_before = g_nw_scan_calls;
	assert(g_attached_ops->join(&jn) == 0);
	assert(g_nw_scan_calls == scans_before); /* clean vdev after scan -> 0 extra scan overhead! */
	assert(g_attached_ops->leave() == 0);
	assert(g_hw_vdev_dirty);
	assert(g_attached_ops->join(&jn) == 0); /* would fail ETIMEDOUT if dirty vdev wasn't cleaned! */
	assert(!g_hw_vdev_dirty && g_nw_state == 6 && g_net_link_up);
	assert(g_nw_scan_calls == scans_before + 1);

	/* 8. Direct AP switch while already connected (NW_STA_UP -> join(AP2)):
	 *    drains AP1 (dirtying vdev) AND cleans vdev via 1 air scan before connecting to AP2! */
	scans_before = g_nw_scan_calls;
	assert(g_attached_ops->join(&jn) == 0);
	assert(!g_hw_vdev_dirty && g_nw_state == 6 && g_net_link_up);
	assert(g_nw_scan_calls == scans_before + 1);

	/* 9. Failed join (NW_RES_TIMEOUT) marks vdev_dirty + clears coalesce timer -> immediate direct retry cleans vdev! */
	scans_before = g_nw_scan_calls;
	assert(g_attached_ops->leave() == 0);
	assert(g_attached_ops->scan(&sc) == 0);
	assert(g_nw_scan_calls == scans_before + 1);
	g_nw_fail_next_connect_timeout = true;
	assert(g_attached_ops->join(&jn) == ETIMEDOUT);
	assert(g_hw_vdev_dirty && !g_net_link_up);
	assert(g_attached_ops->join(&jn) == 0);
	assert(!g_hw_vdev_dirty && g_nw_state == 6 && g_net_link_up);
	assert(g_nw_scan_calls == scans_before + 2);

	printf("[PASS] test_dada_wlan_sleep_disconnect_reconnect\n");
}

static void
test_unsolicited_join_failure_suppression(void)
{
	/* Ensure modern event payload mode and known prior join_result */
	g_sta_present = true;
	g_sta_powered = true;
	g_sta_state.phase = REDWOOD_STA_IDLE;
	join_modern = true;
	join_requested = false;
	join_result = 1;

	/* 1. Unsolicited internal rejoin failure (e.g., if_down_rejoin ETIMEDOUT):
	 *    MUST NOT post EVENT_ASSOC_DONE and MUST NOT clobber join_result (prevents wifid AutoJoin backoff)! */
	reset_kevs();
	redwood_apple80211_event(REDWOOD_STA_JOIN_DONE, ETIMEDOUT);
	assert(g_kev_count == 0);
	assert(join_result == 1);

	/* 2. Unsolicited internal rejoin SUCCESS: MUST STILL post EVENT_ASSOC_DONE (result=1)! */
	reset_kevs();
	g_sta_state.phase = REDWOOD_STA_JOINED;
	redwood_apple80211_event(REDWOOD_STA_JOIN_DONE, 0);
	assert(g_kev_count == 1 && g_kev_codes[0] == EVENT_ASSOC_DONE);
	assert(join_result == 1);

	/* 3. Explicit wifid SET 20 (ASSOCIATE) failure: MUST STILL post EVENT_ASSOC_DONE (result=9) & clear join_requested! */
	struct apple80211_assoc_16 a16;
	memset(&a16, 0, sizeof(a16));
	a16.params.ssid_length = 4;
	memcpy(a16.params.ssid, "Test", 4);
	assert(do_ioctl(true, 20, 0, &a16, sizeof(a16), NULL) == 0);
	assert(join_requested == true);
	reset_kevs();
	g_sta_state.phase = REDWOOD_STA_IDLE;
	redwood_apple80211_event(REDWOOD_STA_JOIN_DONE, ETIMEDOUT);
	assert(g_kev_count == 1 && g_kev_codes[0] == EVENT_ASSOC_DONE);
	assert(join_result == 9 && join_requested == false);

	printf("[PASS] test_unsolicited_join_failure_suppression\n");
}

static void
test_v16_wlan_rx_batch_and_tx_wake(void)
{
	hakios_dada_wlan_early();
	assert(g_nw_ev != NULL && g_nw_ev->rx != NULL);
	assert(g_attached_link != NULL && g_attached_link->transmit != NULL);

	/* 1. ev_rx() queues packets via redwood_net_input_queue(); poll() flushes batch once */
	g_rx_queue_calls = 0;
	g_rx_flush_calls = 0;
	uint8_t eth[64];
	memset(eth, 0x11, sizeof(eth));
	g_nw_ev->rx(eth, sizeof(eth));
	g_nw_ev->rx(eth, sizeof(eth));
	g_nw_ev->rx(eth, sizeof(eth));
	assert(g_rx_queue_calls == 3);
	assert(g_rx_flush_calls == 0);
	hakios_dada_wlan_poll();
	assert(g_rx_flush_calls == 1);

	/* 2. link_transmit() wakes Wi-Fi driver thread immediately on nw_wifi_tx() == 0 */
	g_tx_wake_calls = 0;
	g_nw_tx_ret = 0;
	assert(g_attached_link->transmit((mbuf_t)eth, 64) == true);
	assert(g_tx_wake_calls == 1);

	/* On TX queue full/error (-2), MUST NOT trigger spurious wakeups */
	g_nw_tx_ret = -2;
	assert(g_attached_link->transmit((mbuf_t)eth, 64) == false);
	assert(g_tx_wake_calls == 1);
	g_nw_tx_ret = 0;

	printf("[PASS] test_v16_wlan_rx_batch_and_tx_wake\n");
}

static void
test_v16_enetdown_scan_rate_limit(void)
{
	g_sta_present = true;
	g_sta_powered = true;
	g_ask_scan_override_err = ENETDOWN;
	uint8_t scan_buf[256];
	memset(scan_buf, 0, sizeof(scan_buf));
	scan_buf[0] = 1; /* version = 1 */

	/* 12 consecutive ENETDOWN scan requests: all return ENETDOWN & are tracked by note() */
	unsigned prev_kind_times = 0;
	for (unsigned i = 0; i < kind_count; i++) {
		if (kinds[i].set && kinds[i].type == 10) {
			prev_kind_times = kinds[i].times;
		}
	}
	for (int i = 0; i < 12; i++) {
		assert(do_ioctl(true, 10, 0, scan_buf, sizeof(scan_buf), NULL) == ENETDOWN);
	}
	unsigned after_kind_times = 0;
	for (unsigned i = 0; i < kind_count; i++) {
		if (kinds[i].set && kinds[i].type == 10) {
			after_kind_times = kinds[i].times;
		}
	}
	assert(after_kind_times == prev_kind_times + 12);
	g_ask_scan_override_err = 0;

	printf("[PASS] test_v16_enetdown_scan_rate_limit\n");
}

static void
test_v28_rssi_bounds_autojoin_threshold(void)
{
	struct apple80211_rssi_bounds bounds;
	struct apple80211req out_req;
	uint8_t short_buf[12];

	/* Exact 23G90 IO80211 (0x25d460ddc..0x25d460e9c) + wifid (0x100061864..0x100061948) contract:
	 * case 106 (APPLE80211_IOC_RSSI_BOUNDS) MUST return 16 bytes with negative RSSI_THRESHOLD
	 * inside [RSSI_MIN, RSSI_MAX] so __WiFiDeviceManagerUnifiedAutoJoinAllowJoinCandidate
	 * (0x1000fdb88) allows real indoor 2.4/5 GHz APs (e.g. -66 dBm) instead of rejecting all APs
	 * with "Below minimum RSSI threshold" (threshold == 0 dBm). */
	memset(&bounds, 0x5a, sizeof(bounds));
	memset(&out_req, 0, sizeof(out_req));
	assert(do_ioctl(false, 106, 0, &bounds, sizeof(bounds), &out_req) == 0);
	assert(out_req.req_len == 16);
	assert(bounds.version == 1);
	assert(bounds.rssi_min == REDWOOD_APPLE80211_RSSI_MIN);
	assert(bounds.rssi_max == REDWOOD_APPLE80211_RSSI_MAX);
	assert(bounds.rssi_threshold == REDWOOD_APPLE80211_RSSI_THRESHOLD);
	assert(bounds.rssi_threshold < 0);
	assert(bounds.rssi_threshold >= bounds.rssi_min && bounds.rssi_threshold <= bounds.rssi_max);
	/* Real indoor APs (-53, -66, -78, -85 dBm) pass auto-join; noise floor (-90 dBm) stays rejected */
	assert(-53 >= bounds.rssi_threshold);
	assert(-66 >= bounds.rssi_threshold);
	assert(-78 >= bounds.rssi_threshold);
	assert(-85 >= bounds.rssi_threshold);
	assert(-90 < bounds.rssi_threshold);

	/* Short caller buffer MUST truncate cleanly via give() without overrunning req_len (ASan-checked) */
	memset(short_buf, 0, sizeof(short_buf));
	assert(do_ioctl(false, 106, 0, short_buf, sizeof(short_buf), NULL) == 0);
	int32_t short_words[3];
	memcpy(short_words, short_buf, sizeof(short_words));
	assert(short_words[0] == 1 && short_words[1] == REDWOOD_APPLE80211_RSSI_MIN &&
	    short_words[2] == REDWOOD_APPLE80211_RSSI_MAX);

	printf("[PASS] test_v28_rssi_bounds_autojoin_threshold (min=%d max=%d thresh=%d)\n",
	    bounds.rssi_min, bounds.rssi_max, bounds.rssi_threshold);
}

int
main(void)
{
	test_23g90_ioctl_gaps();
	test_preattach_channels_and_enxio_preservation();
	test_deauth_reason_and_scancache_clear();
	test_unsolicited_join_failure_suppression();
	test_dada_wlan_sleep_disconnect_reconnect();
	test_v16_wlan_rx_batch_and_tx_wake();
	test_v16_enetdown_scan_rate_limit();
	test_v28_rssi_bounds_autojoin_threshold();
	printf("ALL WIFI APPLE80211 & DADA_WLAN HOST TESTS PASSED (8/8)\n");
	return 0;
}
"""


STA_HARNESS_C = r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/errno.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <sys/redwood_sta.h>

static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
static bool g_stop_thread = false;

wait_result_t
lck_mtx_sleep(lck_mtx_t *m, int flags, event_t ev, int intr)
{
	(void)flags; (void)ev; (void)intr;
	if (g_stop_thread) {
		pthread_mutex_unlock(m);
		pthread_exit(NULL);
	}
	pthread_cond_wait(&g_cond, m);
	if (g_stop_thread) {
		pthread_mutex_unlock(m);
		pthread_exit(NULL);
	}
	return 0;
}

void
thread_wakeup(event_t ev)
{
	(void)ev;
	pthread_cond_broadcast(&g_cond);
}

struct thread_tramp {
	thread_continue_t fn;
	void *param;
};

static void *
tramp_entry(void *arg)
{
	struct thread_tramp *t = (struct thread_tramp *)arg;
	thread_continue_t fn = t->fn;
	void *param = t->param;
	free(t);
	fn(param, 0);
	return NULL;
}

static thread_t g_sta_tid;
static bool g_sta_tid_valid = false;

kern_return_t
kernel_thread_start(thread_continue_t fn, void *param, thread_t *out)
{
	struct thread_tramp *t = (struct thread_tramp *)malloc(sizeof(*t));
	assert(t != NULL);
	t->fn = fn;
	t->param = param;
	if (pthread_create(&g_sta_tid, NULL, tramp_entry, t) != 0) {
		free(t);
		return 1;
	}
	g_sta_tid_valid = true;
	*out = g_sta_tid;
	return KERN_SUCCESS;
}

void thread_set_thread_name(thread_t thread, const char *name) { (void)thread; (void)name; }
uint64_t stub_now_ns = 10000000000ULL;

/* Event log + mock station ops */
static pthread_mutex_t g_ev_mtx = PTHREAD_MUTEX_INITIALIZER;
static unsigned g_ev_power_on = 0, g_ev_power_off = 0, g_ev_link_up = 0, g_ev_link_down = 0;
static unsigned g_ev_join_ok = 0, g_ev_scan_done = 0;
static unsigned g_op_power_off = 0, g_op_power_on = 0, g_op_join = 0, g_op_leave = 0, g_op_scan = 0;
static int g_fail_next_join_err = 0;
static char g_last_join_ssid[33];
static enum redwood_sta_phase g_mock_phase = REDWOOD_STA_IDLE;

void
redwood_apple80211_event(enum redwood_sta_event ev, int status)
{
	pthread_mutex_lock(&g_ev_mtx);
	if (ev == REDWOOD_STA_POWER) {
		if (status == 1) g_ev_power_on++;
		else g_ev_power_off++;
	} else if (ev == REDWOOD_STA_LINK) {
		if (status == 1) g_ev_link_up++;
		else g_ev_link_down++;
	} else if (ev == REDWOOD_STA_JOIN_DONE && status == 0) {
		g_ev_join_ok++;
	} else if (ev == REDWOOD_STA_SCAN_DONE) {
		g_ev_scan_done++;
	}
	pthread_mutex_unlock(&g_ev_mtx);
}

static int mock_power(bool on) {
	pthread_mutex_lock(&g_ev_mtx);
	if (on) g_op_power_on++;
	else { g_op_power_off++; g_mock_phase = REDWOOD_STA_IDLE; }
	pthread_mutex_unlock(&g_ev_mtx);
	return 0;
}
static int mock_scan(const struct redwood_sta_scan *w) {
	(void)w;
	pthread_mutex_lock(&g_ev_mtx);
	g_op_scan++;
	pthread_mutex_unlock(&g_ev_mtx);
	return 0;
}
static unsigned g_mock_heard_emit = 0;
static void mock_heard(void (*each)(const struct redwood_sta_bss *, void *), void *ctx) {
	if (g_mock_heard_emit == 0 || each == NULL) return;
	struct redwood_sta_bss b;
	memset(&b, 0, sizeof(b));
	b.bssid[0] = 0x02; b.bssid[5] = 0x99;
	b.ssid_length = 8; memcpy(b.ssid, "HomeWiFi", 8);
	b.frequency = 5180; b.rssi = -52; b.age_ms = 1000u;
	each(&b, ctx);
}
static int mock_join(const struct redwood_sta_join *w) {
	pthread_mutex_lock(&g_ev_mtx);
	g_op_join++;
	if (g_fail_next_join_err != 0) {
		int err = g_fail_next_join_err;
		g_fail_next_join_err = 0;
		g_mock_phase = REDWOOD_STA_IDLE;
		pthread_mutex_unlock(&g_ev_mtx);
		return err;
	}
	memset(g_last_join_ssid, 0, sizeof(g_last_join_ssid));
	memcpy(g_last_join_ssid, w->ssid, w->ssid_length <= 32 ? w->ssid_length : 32);
	g_mock_phase = REDWOOD_STA_JOINED;
	pthread_mutex_unlock(&g_ev_mtx);
	return 0;
}
static int mock_leave(void) {
	pthread_mutex_lock(&g_ev_mtx);
	g_op_leave++;
	g_mock_phase = REDWOOD_STA_IDLE;
	pthread_mutex_unlock(&g_ev_mtx);
	return 0;
}
static void mock_state(struct redwood_sta_state *st) {
	memset(st, 0, sizeof(*st));
	pthread_mutex_lock(&g_ev_mtx);
	st->phase = g_mock_phase;
	pthread_mutex_unlock(&g_ev_mtx);
}
static unsigned mock_channels(struct redwood_sta_channel *c, unsigned m) { (void)c; (void)m; return 0; }

#include "redwood_sta.c"

static void
wait_idle(void)
{
	for (int i = 0; i < 200; i++) {
		if (!redwood_sta_busy()) {
			usleep(5000);
			if (!redwood_sta_busy()) return;
		}
		usleep(5000);
	}
	assert(!redwood_sta_busy());
}

int
main(void)
{
	static const struct redwood_sta_ops ops = {
		.power = mock_power,
		.scan = mock_scan,
		.heard = mock_heard,
		.join = mock_join,
		.leave = mock_leave,
		.state = mock_state,
		.channels = mock_channels,
		.address = { 0x02, 0xda, 0xda, 0x00, 0x00, 0x01 },
	};

	redwood_sta_attach(&ops);
	wait_idle();

	/* Case A: User joins "HomeWiFi", then BSD `ifconfig en0 down -> up` + wifid reflexive DISASSOC/POWER-off race */
	struct redwood_sta_join jn;
	memset(&jn, 0, sizeof(jn));
	jn.ssid_length = 8;
	memcpy(jn.ssid, "HomeWiFi", 8);
	jn.security = REDWOOD_STA_WPA2_PSK;
	jn.passphrase_length = 10;
	memcpy(jn.passphrase, "secret1234", 10);
	assert(redwood_sta_ask_join(&jn) == 0);
	wait_idle();
	assert(g_op_join == 1 && strcmp(g_last_join_ssid, "HomeWiFi") == 0);
	assert(g_ev_link_up == 1 && sta_joined);

	/* Case A1: `ifconfig en0 down -> up` without wifid POWER=0:
	 *   POWER MUST stay 1 (ZERO EVENT_POWER_CHANGED(0)), scan/join while down return ENETDOWN,
	 *   and `ifconfig en0 up` immediately auto-rejoins "HomeWiFi" (even after stale BSS ENOENT retry)! */
	struct redwood_sta_scan dummy_scan;
	memset(&dummy_scan, 0, sizeof(dummy_scan));
	redwood_sta_if_flags(false);
	wait_idle();
	assert(g_op_leave == 1 && g_ev_link_down == 1 && !sta_joined);
	assert(redwood_sta_powered() && g_ev_power_off == 0); /* NEVER sends EVENT_POWER_CHANGED(0)! */
	assert(if_down_suspended && if_down_rejoin);
	assert(redwood_sta_ask_scan(&dummy_scan) == ENETDOWN);
	assert(redwood_sta_ask_join(&jn) == ENETDOWN);

	/* Simulate stale BSS cache (first rejoin returns ENOENT -> automatic 1-shot scan + retry succeeds!) */
	g_fail_next_join_err = ENOENT;
	unsigned prev_scans_a1 = g_op_scan;
	unsigned prev_link_up = g_ev_link_up;
	redwood_sta_if_flags(true);
	wait_idle();
	assert(g_op_scan == prev_scans_a1 + 1);
	assert(g_op_join == 3 && strcmp(g_last_join_ssid, "HomeWiFi") == 0);
	assert(g_ev_link_up == prev_link_up + 1 && sta_joined && redwood_sta_powered());
	assert(!if_down_suspended && !if_down_rejoin);

	/* Case A2 (exact v12/v13 live scenario): `ifconfig en0 down`, then wifid reflexively sends
	 *   SET 22 (DISASSOCIATE) + SET 19 (POWER=0) in reaction to RTM_IFINFO(IFF_UP=0);
	 *   `ifconfig en0 up` MUST restore POWER=1 + post EVENT_POWER_CHANGED(1) + auto-rejoin "HomeWiFi"
	 *   (including automatic 1-shot scan + retry on transient ETIMEDOUT)! */
	redwood_sta_if_flags(false);
	wait_idle();
	assert(redwood_sta_ask_leave() == 0);
	assert(redwood_sta_ask_power(false) == 0);
	wait_idle();
	assert(!redwood_sta_powered() && if_down_suspended && if_down_wifid_powered_off && if_down_rejoin);

	g_fail_next_join_err = ETIMEDOUT;
	unsigned prev_scans_a2 = g_op_scan;
	unsigned prev_pwr_on = g_ev_power_on;
	unsigned prev_link_up2 = g_ev_link_up;
	redwood_sta_if_flags(true);
	wait_idle();
	assert(redwood_sta_powered() && g_op_power_on >= 1 && g_ev_power_on == prev_pwr_on + 1);
	assert(g_op_scan == prev_scans_a2 + 1);
	assert(g_op_join == 5 && strcmp(g_last_join_ssid, "HomeWiFi") == 0);
	assert(g_ev_link_up == prev_link_up2 + 1 && sta_joined && !if_down_suspended && !if_down_wifid_powered_off);

	/* Case B: Explicit user DISASSOCIATE while en0 is UP clears last_joined; ifconfig down->up MUST NOT rejoin, wakes scan instead */
	assert(redwood_sta_ask_leave() == 0);
	wait_idle();
	assert(!sta_joined && last_joined.ssid_length == 0);
	unsigned prev_scans = g_op_scan;
	redwood_sta_if_flags(false);
	wait_idle();
	redwood_sta_if_flags(true);
	wait_idle();
	assert(g_op_join == 5); /* did NOT rejoin forgotten network! */
	assert(g_op_scan == prev_scans + 1); /* woke wifid with fresh scan! */

	/* Case C: Explicit user POWER off (Settings switch) clears heard[], preserves skip_air heard[], & ifconfig down->up MUST keep radio OFF */
	g_mock_heard_emit = 1;
	redwood_sta_refresh_heard();
	assert(redwood_sta_heard_count() == 1u);
	{
		struct redwood_sta_bss hb;
		uint64_t saved_ns = stub_now_ns;
		assert(redwood_sta_heard(0, &hb) && hb.age_ms == 1000u);
		stub_now_ns += 5000ULL * 1000000ULL; /* +5 s -> live age_ms MUST advance to 6000 ms! */
		assert(redwood_sta_heard(0, &hb) && hb.age_ms == 6000u);
		stub_now_ns = saved_ns;
	}
	/* Wave-56b: skip_air scan MUST deliver EVENT_SCAN_DONE WITHOUT wiping existing heard[] (even when mock_heard_emit==0)! */
	g_mock_heard_emit = 0;
	{
		struct redwood_sta_scan cached_sc;
		unsigned sd_before = g_ev_scan_done;
		memset(&cached_sc, 0, sizeof(cached_sc));
		cached_sc.skip_air = true;
		assert(redwood_sta_ask_scan(&cached_sc) == 0);
		wait_idle();
		assert(g_ev_scan_done == sd_before + 1u);
		assert(redwood_sta_heard_count() == 1u);
	}
	assert(redwood_sta_ask_power(false) == 0);
	wait_idle();
	assert(!redwood_sta_powered());
	assert(redwood_sta_heard_count() == 0u); /* Wave-56: power-off clears stale heard[] cache */
	redwood_sta_if_flags(false);
	redwood_sta_if_flags(true);
	wait_idle();
	assert(!redwood_sta_powered()); /* NEVER hijacked user Wi-Fi OFF switch! */

	/* Case D: Detach cleanly scrubs last_joined and stops worker thread */
	redwood_sta_attach(NULL);
	lck_mtx_lock(&sta_lock);
	g_stop_thread = true;
	thread_wakeup((event_t)&sta_ops);
	lck_mtx_unlock(&sta_lock);
	if (g_sta_tid_valid) {
		pthread_join(g_sta_tid, NULL);
	}
	printf("[PASS] test_redwood_sta_if_flags_rejoin (5/5 cases)\n");
	return 0;
}
"""


NET_STUB_HEADERS: dict[str, str] = {
    "net/bpf.h": r"""
#ifndef _STUB_NET_BPF_H_
#define _STUB_NET_BPF_H_
#define DLT_EN10MB 1
#endif
""",
    "net/ethernet.h": r"""
#ifndef _STUB_NET_ETHERNET_H_
#define _STUB_NET_ETHERNET_H_
#define ETHER_ADDR_LEN 6
#define ETHER_HDR_LEN  14
#define ETHERMTU       1500
#define ETHERTYPE_IP   0x0800
#define ETHERTYPE_ARP  0x0806
#define ETHERTYPE_IPV6 0x86dd
#endif
""",
    "net/if.h": r"""
#ifndef _STUB_NET_IF_H_
#define _STUB_NET_IF_H_
#include <stdint.h>
#define IFNAMSIZ      16
#define IFF_UP        0x1
#define IFF_BROADCAST 0x2
#define IFF_RUNNING   0x40
#define IFF_SIMPLEX   0x800
#define IFF_MULTICAST 0x8000
#define IF_MINMTU     72
struct ifdevmtu { int ifdm_current, ifdm_min, ifdm_max; };
struct ifreq {
	char ifr_name[IFNAMSIZ];
	union { int ifr_mtu; struct ifdevmtu ifr_devmtu; };
};
struct ifmediareq { int ifm_current, ifm_mask, ifm_status, ifm_active, ifm_count; };
struct ifmediareq32 { int ifm_current, ifm_mask, ifm_status, ifm_active, ifm_count; uint32_t ifmu_ulist; };
struct ifmediareq64 { int ifm_current, ifm_mask, ifm_status, ifm_active, ifm_count; uint64_t ifmu_ulist; };
#define CAST_USER_ADDR_T(x) ((user_addr_t)(uintptr_t)(x))
#endif
""",
    "net/if_ether.h": "#ifndef _STUB_NET_IF_ETHER_H_\n#define _STUB_NET_IF_ETHER_H_\n#endif\n",
    "net/if_media.h": r"""
#ifndef _STUB_NET_IF_MEDIA_H_
#define _STUB_NET_IF_MEDIA_H_
#define IFM_ETHER     0x20
#define IFM_IEEE80211 0x80
#define IFM_AUTO      0
#define IFM_AVALID    0x1
#define IFM_ACTIVE    0x2
#endif
""",
    "net/if_types.h": "#ifndef _STUB_NET_IF_TYPES_H_\n#define _STUB_NET_IF_TYPES_H_\n#define IFT_ETHER 6\n#endif\n",
    "netinet/in.h": r"""
#ifndef _STUB_NETINET_IN_H_
#define _STUB_NETINET_IN_H_
#define IPPROTO_ICMP 1
#define IPPROTO_TCP  6
#define IPPROTO_UDP  17
#endif
""",
    "sys/sockio.h": r"""
#ifndef _STUB_SYS_SOCKIO_NET_H_
#define _STUB_SYS_SOCKIO_NET_H_
#define SIOCSIFADDR    1
#define SIOCSIFFLAGS   2
#define SIOCGIFMEDIA32 3
#define SIOCGIFMEDIA64 4
#define SIOCGIFDEVMTU  5
#define SIOCSIFMTU     6
#define SIOCADDMULTI   7
#define SIOCDELMULTI   8
#endif
""",
    "sys/kern_event.h": r"""
#ifndef _STUB_SYS_KERN_EVENT_NET_H_
#define _STUB_SYS_KERN_EVENT_NET_H_
#include <stdint.h>
#define KEV_VENDOR_APPLE 1
#define KEV_NETWORK_CLASS 1
#define KEV_DL_SUBCLASS 2
#define KEV_DL_LINK_OFF 12
#define KEV_DL_LINK_ON  13
struct kern_event_msg {
	uint32_t total_size, vendor_code, kev_class, kev_subclass, id, event_code;
};
struct net_event_data {
	uint32_t if_family, if_unit;
	char if_name[16];
};
#endif
""",
    "sys/kpi_mbuf.h": r"""
#ifndef _STUB_KPI_MBUF_NET_H_
#define _STUB_KPI_MBUF_NET_H_
#include <stddef.h>
#include <stdint.h>
#include <mach/mach_types.h>
struct stub_mbuf {
	struct stub_mbuf *nextpkt;
	void *rcvif;
	void *hdr;
	size_t data_off;
	size_t len;
	size_t pkthdr_len;
	uint8_t buf[2048];
};
typedef struct stub_mbuf *mbuf_t;
typedef void *ifnet_t;
#define MBUF_DONTWAIT 1
extern errno_t mbuf_allocpacket(int how, size_t len, unsigned int *maxchunks, mbuf_t *mbuf);
extern errno_t mbuf_copyback(mbuf_t m, size_t off, size_t len, const void *data, int how);
extern void mbuf_freem(mbuf_t m);
extern void *mbuf_data(mbuf_t m);
extern size_t mbuf_pkthdr_len(const mbuf_t m);
extern void mbuf_pkthdr_setrcvif(mbuf_t m, ifnet_t ifp);
extern void mbuf_pkthdr_setheader(mbuf_t m, void *hdr);
extern void mbuf_pkthdr_adjustlen(mbuf_t m, int amount);
extern void mbuf_setdata(mbuf_t m, void *data, size_t len);
extern void mbuf_setnextpkt(mbuf_t m, mbuf_t next);
extern mbuf_t mbuf_nextpkt(mbuf_t m);
extern errno_t mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out);
#endif
""",
    "net/kpi_interface.h": r"""
#ifndef _STUB_KPI_INTERFACE_H_
#define _STUB_KPI_INTERFACE_H_
#include <stdbool.h>
#include <stdint.h>
#include <sys/kpi_mbuf.h>
#include <sys/kern_event.h>
#define IFNET_INIT_CURRENT_VERSION 2
#define IFNET_INIT_LEGACY 1
#define IFNET_INIT_NX_NOAUTO 2
#define IFNET_FAMILY_ETHERNET 2
#define IFNET_SUBFAMILY_ANY 0
#define IFNET_SUBFAMILY_WIFI 2
struct ifnet_stat_increment_param {
	uint32_t packets_in, bytes_in, errors_in;
	uint32_t packets_out, bytes_out, errors_out;
	uint32_t collisions, dropped;
};
struct ifnet_init_eparams {
	uint32_t ver, len, flags;
	const char *uniqueid; uint32_t uniqueid_len;
	const char *name; uint32_t unit, family, subfamily, type;
	errno_t (*output)(ifnet_t, mbuf_t);
	void *demux, *add_proto, *del_proto, *check_multi, *framer_extended;
	errno_t (*ioctl)(ifnet_t, unsigned long, void *);
	const void *broadcast_addr; uint32_t broadcast_len;
};
extern const uint8_t etherbroadcastaddr[6];
extern void *ether_demux, *ether_add_proto, *ether_del_proto, *ether_check_multi, *ether_frameout_extended;
extern errno_t ifnet_allocate_extended(const struct ifnet_init_eparams *init, ifnet_t *ifp);
extern errno_t ifnet_attach(ifnet_t ifp, void *lladdr);
extern void ifnet_release(ifnet_t ifp);
extern void ifnet_set_capabilities_enabled(ifnet_t ifp, uint32_t a, uint32_t b);
extern void ifnet_set_addrlen(ifnet_t ifp, uint8_t len);
extern void ifnet_set_baudrate(ifnet_t ifp, uint64_t baud);
extern errno_t ifnet_set_mtu(ifnet_t ifp, uint32_t mtu);
extern uint32_t ifnet_mtu(ifnet_t ifp);
extern void ifnet_set_flags(ifnet_t ifp, uint16_t a, uint16_t b);
extern uint16_t ifnet_flags(ifnet_t ifp);
extern void ifnet_set_hdrlen(ifnet_t ifp, uint8_t len);
extern void ifnet_set_offload(ifnet_t ifp, uint32_t o);
extern void ifnet_set_lladdr(ifnet_t ifp, const void *addr, size_t len);
extern void bpfattach(ifnet_t ifp, uint32_t dlt, uint32_t hdrlen);
extern void bpf_tap_in(ifnet_t ifp, uint32_t dlt, mbuf_t m, void *hdr, size_t hdrlen);
extern void bpf_tap_out(ifnet_t ifp, uint32_t dlt, mbuf_t m, void *hdr, size_t hdrlen);
extern errno_t ifnet_input(ifnet_t ifp, mbuf_t head, const struct ifnet_stat_increment_param *stats);
extern void ifnet_stat_increment(ifnet_t ifp, const struct ifnet_stat_increment_param *stats);
extern void ifnet_stat_increment_out(ifnet_t ifp, uint32_t pkts, uint32_t bytes, uint32_t errs);
extern uint32_t ifnet_family(ifnet_t ifp);
extern uint32_t ifnet_unit(ifnet_t ifp);
extern const char *ifnet_name(ifnet_t ifp);
extern void ifnet_event(ifnet_t ifp, struct kern_event_msg *msg);
#endif
""",
    "libkern/libkern.h": r"""
#ifndef _STUB_LIBKERN_NET_H_
#define _STUB_LIBKERN_NET_H_
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#ifndef __unused
#define __unused __attribute__((unused))
#endif
#endif
""",
}

NET_HARNESS_C = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <kern/thread.h>
#include <net/if.h>
#include <net/kpi_interface.h>

uint64_t stub_now_ns = 1000000000ULL;
int stub_self_pid = 1;
const char *stub_self_name = "test";
int stub_copyin_fail = 0;
void stub_delay_ms(uint32_t ms) { (void)ms; }

const uint8_t etherbroadcastaddr[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
void *ether_demux = NULL, *ether_add_proto = NULL, *ether_del_proto = NULL;
void *ether_check_multi = NULL, *ether_frameout_extended = NULL;

static int g_dummy_ifp_storage = 1;
static uint64_t g_recorded_baudrate = 0;
static unsigned g_ifnet_input_calls = 0;
static unsigned g_ifnet_input_last_pkts = 0;
static unsigned g_ifnet_input_last_bytes = 0;
static unsigned g_ifnet_input_total_pkts = 0;
static unsigned g_mbuf_allocs = 0;
static unsigned g_mbuf_frees = 0;

errno_t mbuf_allocpacket(int how, size_t len, unsigned int *maxchunks, mbuf_t *mbuf) {
	(void)how; (void)maxchunks;
	if (len > 2048) return ENOBUFS;
	mbuf_t m = calloc(1, sizeof(*m));
	if (!m) return ENOMEM;
	m->len = len;
	m->pkthdr_len = len;
	*mbuf = m;
	g_mbuf_allocs++;
	return 0;
}
errno_t mbuf_copyback(mbuf_t m, size_t off, size_t len, const void *data, int how) {
	(void)how;
	if (off + len > sizeof(m->buf)) return EINVAL;
	memcpy(m->buf + off, data, len);
	return 0;
}
void mbuf_freem(mbuf_t m) { if (m) { g_mbuf_frees++; free(m); } }
void *mbuf_data(mbuf_t m) { return m->buf + m->data_off; }
size_t mbuf_pkthdr_len(const mbuf_t m) { return m->pkthdr_len; }
void mbuf_pkthdr_setrcvif(mbuf_t m, ifnet_t ifp) { m->rcvif = ifp; }
void mbuf_pkthdr_setheader(mbuf_t m, void *hdr) { m->hdr = hdr; }
void mbuf_pkthdr_adjustlen(mbuf_t m, int amount) { m->pkthdr_len = (size_t)((int)m->pkthdr_len + amount); }
void mbuf_setdata(mbuf_t m, void *data, size_t len) { m->data_off = (size_t)((uint8_t *)data - m->buf); m->len = len; }
void mbuf_setnextpkt(mbuf_t m, mbuf_t next) { m->nextpkt = next; }
mbuf_t mbuf_nextpkt(mbuf_t m) { return m->nextpkt; }
errno_t mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out) {
	memcpy(out, m->buf + m->data_off + off, len);
	return 0;
}

errno_t ifnet_allocate_extended(const struct ifnet_init_eparams *init, ifnet_t *ifp) {
	(void)init; *ifp = &g_dummy_ifp_storage; return 0;
}
errno_t ifnet_attach(ifnet_t ifp, void *lladdr) { (void)ifp; (void)lladdr; return 0; }
void ifnet_release(ifnet_t ifp) { (void)ifp; }
void ifnet_set_capabilities_enabled(ifnet_t ifp, uint32_t a, uint32_t b) { (void)ifp; (void)a; (void)b; }
void ifnet_set_addrlen(ifnet_t ifp, uint8_t len) { (void)ifp; (void)len; }
void ifnet_set_baudrate(ifnet_t ifp, uint64_t baud) { (void)ifp; g_recorded_baudrate = baud; }
errno_t ifnet_set_mtu(ifnet_t ifp, uint32_t mtu) { (void)ifp; (void)mtu; return 0; }
uint32_t ifnet_mtu(ifnet_t ifp) { (void)ifp; return 1500; }
void ifnet_set_flags(ifnet_t ifp, uint16_t a, uint16_t b) { (void)ifp; (void)a; (void)b; }
uint16_t ifnet_flags(ifnet_t ifp) { (void)ifp; return IFF_UP; }
void ifnet_set_hdrlen(ifnet_t ifp, uint8_t len) { (void)ifp; (void)len; }
void ifnet_set_offload(ifnet_t ifp, uint32_t o) { (void)ifp; (void)o; }
void ifnet_set_lladdr(ifnet_t ifp, const void *addr, size_t len) { (void)ifp; (void)addr; (void)len; }
void bpfattach(ifnet_t ifp, uint32_t dlt, uint32_t hdrlen) { (void)ifp; (void)dlt; (void)hdrlen; }
void bpf_tap_in(ifnet_t ifp, uint32_t dlt, mbuf_t m, void *hdr, size_t hdrlen) { (void)ifp; (void)dlt; (void)m; (void)hdr; (void)hdrlen; }
void bpf_tap_out(ifnet_t ifp, uint32_t dlt, mbuf_t m, void *hdr, size_t hdrlen) { (void)ifp; (void)dlt; (void)m; (void)hdr; (void)hdrlen; }
void ifnet_stat_increment(ifnet_t ifp, const struct ifnet_stat_increment_param *stats) { (void)ifp; (void)stats; }
void ifnet_stat_increment_out(ifnet_t ifp, uint32_t pkts, uint32_t bytes, uint32_t errs) { (void)ifp; (void)pkts; (void)bytes; (void)errs; }
uint32_t ifnet_family(ifnet_t ifp) { (void)ifp; return IFNET_FAMILY_ETHERNET; }
uint32_t ifnet_unit(ifnet_t ifp) { (void)ifp; return 0; }
const char *ifnet_name(ifnet_t ifp) { (void)ifp; return "en"; }
void ifnet_event(ifnet_t ifp, struct kern_event_msg *msg) { (void)ifp; (void)msg; }

errno_t ifnet_input(ifnet_t ifp, mbuf_t head, const struct ifnet_stat_increment_param *stats) {
	(void)ifp;
	g_ifnet_input_calls++;
	unsigned cnt = 0;
	while (head != NULL) {
		mbuf_t next = mbuf_nextpkt(head);
		mbuf_setnextpkt(head, NULL);
		mbuf_freem(head);
		head = next;
		cnt++;
	}
	assert(stats != NULL && stats->packets_in == cnt);
	g_ifnet_input_last_pkts = cnt;
	g_ifnet_input_last_bytes = stats->bytes_in;
	g_ifnet_input_total_pkts += cnt;
	return 0;
}

kern_return_t kernel_thread_start(thread_continue_t fn, void *param, thread_t *out) {
	(void)fn; (void)param; (void)out;
	return 1; /* skip spawning background poll thread in unit test */
}
void RedwoodWLANStart(const char *iface, const uint8_t *addr) { (void)iface; (void)addr; }
void redwood_sta_if_flags(bool up) { (void)up; }
static unsigned g_a80211_ioctl_calls = 0;
errno_t redwood_apple80211_ioctl(unsigned long cmd, void *data) {
	(void)cmd; (void)data;
	g_a80211_ioctl_calls++;
	return EOPNOTSUPP;
}
static int g_mock_wifi_verbose = 0;
void redwood_virtio_net_init(void) {}

#include "redwood_net.c"

int hakios_dada_wifi_verbose(void) { return g_mock_wifi_verbose; }

static bool dummy_tx(mbuf_t m, size_t len) { (void)m; (void)len; return true; }

int main(void) {
	static const struct redwood_net_link link = {
		.name = "ath12k-test",
		.address = { 0x02, 0xda, 0xda, 0x11, 0x22, 0x33 },
		.wireless = true,
		.up = true,
		.transmit = dummy_tx,
		.poll = NULL,
	};
	assert(redwood_net_attach(&link) == true);
	assert(g_recorded_baudrate == 866ULL * 1000 * 1000);

	/* 1. Queue 5 frames -> 0 ifnet_input calls until explicit flush */
	uint8_t frame[128];
	memset(frame, 0x42, sizeof(frame));
	for (int i = 0; i < 5; i++) {
		redwood_net_input_queue(frame, 100 + (size_t)i);
	}
	assert(g_ifnet_input_calls == 0);
	redwood_net_input_flush();
	assert(g_ifnet_input_calls == 1);
	assert(g_ifnet_input_last_pkts == 5);
	assert(g_ifnet_input_last_bytes == 100 + 101 + 102 + 103 + 104);

	/* Flushing an empty batch is a clean no-op */
	redwood_net_input_flush();
	assert(g_ifnet_input_calls == 1);

	/* 2. Queue 65 frames -> auto-flushes 64 pkts at REDWOOD_NET_RX_BATCH_MAX, leaving 1 queued */
	for (int i = 0; i < 65; i++) {
		redwood_net_input_queue(frame, 64);
	}
	assert(g_ifnet_input_calls == 2);
	assert(g_ifnet_input_last_pkts == 64);
	assert(g_ifnet_input_last_bytes == 64 * 64);

	/* 3. Link-down automatically flushes the remaining 1 queued frame (zero leak!) */
	redwood_net_link_state(false);
	assert(g_ifnet_input_calls == 3);
	assert(g_ifnet_input_last_pkts == 1);
	assert(g_ifnet_input_total_pkts == 70);
	assert(g_mbuf_allocs == 70 && g_mbuf_frees == 70);

	/* 4. Wave-10: net_ioctl wifid noise gate (!verbose -> 0 lines; verbose=1 -> restored & capped at 80) */
	stub_self_name = "wifid";
	g_mock_wifi_verbose = 0;
	for (int i = 0; i < 85; i++) {
		assert(net_ioctl(&g_dummy_ifp_storage, 0xc02869c9UL, NULL) == EOPNOTSUPP);
	}
	assert(g_a80211_ioctl_calls == 85);
	assert(net_ioctls_said == 0); /* 80 routine wifid ioctl prints eliminated under !verbose! */
	g_mock_wifi_verbose = 1;
	for (int i = 0; i < 85; i++) {
		assert(net_ioctl(&g_dummy_ifp_storage, 0xc02869c9UL, NULL) == EOPNOTSUPP);
	}
	assert(g_a80211_ioctl_calls == 170);
	assert(net_ioctls_said == 80); /* verbose=1 restores exactly 80 ioctl lines and stops! */
	assert(redwood_net_should_log_periodic_stats(false, 100, 0, 0, 0) == false);
	assert(redwood_net_should_log_periodic_stats(false, 100, 0, 1, 0) == true);
	assert(redwood_net_should_log_periodic_stats(true,  100, 0, 0, 0) == true);

	printf("[PASS] test_redwood_net_rx_batch_and_baudrate (866 Mbps, batch=5/64+linkdown, Wave-10 net_ioctl quiet gate, 0 leaks)\n");
	return 0;
}
"""


def _extract_marked_block(src: str, start_marker: str, end_marker: str) -> str:
    s = src.index(start_marker)
    e = src.index(end_marker, s)
    return src[s:e]


def build_wifi_pure_harness(wifi_c_path: Path) -> str:
    src = wifi_c_path.read_text(encoding="utf-8")
    cadence = _extract_marked_block(
        src,
        "/* ---- Pure Wi-Fi driver idle poll cadence",
        "/* ---- End Wi-Fi driver idle poll cadence",
    )
    chatter = _extract_marked_block(
        src,
        "/* ---- Pure Wi-Fi log noise filter",
        "/* ---- End Wi-Fi log noise filter",
    )
    return f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static bool has(const char *hay, const char *needle) {{
	size_t n = strlen(needle);
	for (; *hay; hay++) {{
		if (strncmp(hay, needle, n) == 0) return true;
	}}
	return false;
}}

{chatter}

{cadence}

int main(void) {{
	/* 1. Active-burst holdover (associated & bright) */
	assert(wifi_idle_sleep_us(false, 2000, 8, false, 0) == 150);
	assert(wifi_idle_sleep_us(false, 2000, 8, false, 3) == 150);
	assert(wifi_idle_sleep_us(false, 2000, 8, false, 4) == 500);
	assert(wifi_idle_sleep_us(false, 2000, 8, false, 7) == 500);
	assert(wifi_idle_sleep_us(false, 2000, 8, false, 8) == 1000);
	assert(wifi_idle_sleep_us(false, 2000, 8, false, 11) == 1000);
	assert(wifi_idle_sleep_us(false, 2000, 8, false, 12) == 2000);
	assert(wifi_idle_sleep_us(false, 2000, 8, false, 19) == 2000);
	/* Bright idle floor strictly preserved */
	assert(wifi_idle_sleep_us(false, 2000, 8, false, 20) == 8000);
	assert(wifi_idle_sleep_us(false, 2000, 8, false, 500) == 8000);
	/* v23 P0-B dark/unassociated idle contract (fast 8-step re-entry + 160 ms unjoined dark) */
	assert(wifi_idle_sleep_us(true, 2000, 6, true, 100) == 2000);
	assert(wifi_idle_sleep_us(false, 2000, 5, true, 100) == 2000);
	assert(wifi_idle_sleep_us(false, 2000, 6, false, 11) == 2000);
	assert(wifi_idle_sleep_us(false, 2000, 6, false, 12) == 8000);
	assert(wifi_idle_sleep_us(false, 2000, 6, true, 3) == 2000);
	assert(wifi_idle_sleep_us(false, 2000, 6, true, 4) == 160000);
	assert(wifi_idle_sleep_us(false, 2000, 8, true, 0) == 2000);
	assert(wifi_idle_sleep_us(false, 2000, 8, true, 4) == 16000);
	assert(wifi_idle_sleep_us(false, 2000, 8, true, 7) == 16000);
	assert(wifi_idle_sleep_us(false, 2000, 8, true, 8) == 80000);
	/* Pre-assoc / custom override respected */
	assert(wifi_idle_sleep_us(true, 1234, 8, false, 0) == 1234);
	assert(wifi_idle_sleep_us(false, 2000, 5, false, 0) == 2000);
	assert(wifi_idle_sleep_us(false, 2000, 6, false, 0) == 2000);

	/* 2. Log noise filter (superset of sysopt Wave-4 + scan/vdev chatter, preserves key events & Wave-4 assertions) */
	assert(wifi_log_is_chatter("rx ce pipe 3", false) == true);
	assert(wifi_log_is_chatter("rx ce pipe 3", true) == true);
	assert(wifi_log_is_chatter("scan event foreign channel freq 5180", false) == true);
	assert(wifi_log_is_chatter("scan event foreign channel freq 5180", true) == false);
	assert(wifi_log_is_chatter("mac clean scan vdev 0", false) == true);
	assert(wifi_log_is_chatter("mac clean scan vdev 0", true) == false);
	assert(wifi_log_is_chatter("WMI vdev delete id 0", false) == true);
	assert(wifi_log_is_chatter("wifi: rx rings refill free 1023", false) == true);
	assert(wifi_log_is_chatter("wifi: rings exc 1 rel 0 st 0 dmaerr 1/0 txc 0/0/0", false) == false);
	/* Wave-4 contract + critical events MUST NEVER be filtered! */
	assert(wifi_log_is_chatter("wifi: scan starts on 41 channels", false) == false);
	assert(wifi_log_is_chatter("wifi: RX ADDBA tid=0 ssn=12 win=64 (req=64) amsdu=1 status=0", false) == false);
	assert(wifi_log_is_chatter("wifi: RX DELBA tid=0 reason=39", false) == false);
	assert(wifi_log_is_chatter("wifi: connected", false) == false);
	assert(wifi_log_is_chatter("wifi: scan 3 finished, 14 networks", false) == false);
	assert(wifi_log_is_chatter("quiet-diag: wmi credits 0, mhi ee 2", false) == false);
	assert(wifi_log_is_chatter("stuck: wmi credits 0", false) == false);

	printf("[PASS] test_hakios_dada_wifi_cadence_and_chatter_host\\n");
	return 0;
}}
"""


def main() -> int:
    for p in (APPLE80211_C, DADA_WLAN_C, DADA_WIFI_C, REDWOOD_NET_C, REDWOOD_NET_H, REDWOOD_STA_C, REDWOOD_STA_H, WIFI_PROBE_C):
        if not p.is_file():
            print(f"ERROR: missing {p}", file=sys.stderr)
            return 1

    compiler = shutil.which("clang") or shutil.which("gcc")
    if not compiler:
        print("ERROR: clang/gcc not found in PATH", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="wifi_a80211_test_") as td:
        tdir = Path(td)
        inc = tdir / "inc"
        for rel, body in STUB_HEADERS.items():
            dst = inc / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(body.lstrip("\n"), encoding="utf-8", newline="\n")

        # Copy real redwood_sta.h into stub sys/
        shutil.copy2(REDWOOD_STA_H, inc / "sys/redwood_sta.h")

        env = os.environ.copy()
        env.setdefault("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=1")
        env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")

        # 1. Real redwood_apple80211.c + hakios_dada_wlan.c ASan+UBSan suite
        harness = tdir / "harness.c"
        harness.write_text(HARNESS_C.lstrip("\n"), encoding="utf-8", newline="\n")
        bin_path = tdir / "test_wifi_apple80211"
        cflags = [
            compiler, "-std=gnu11", "-DKERNEL=1", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wno-format", "-Wno-unused-function",
            "-Wno-gnu-zero-variadic-macro-arguments",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{inc}", f"-I{APPLE80211_C.parent}",
            str(harness), str(DADA_WLAN_C), "-lpthread", "-o", str(bin_path),
        ]
        print("Compiling suite 1:", " ".join(cflags))
        cp = subprocess.run(cflags, check=False)
        if cp.returncode != 0:
            return cp.returncode
        run = subprocess.run([str(bin_path)], env=env, check=False)
        if run.returncode != 0:
            return run.returncode

        # 2. Real redwood_sta.c BSD SIOCSIFFLAGS down/up auto-rejoin suite
        sta_harness = tdir / "sta_harness.c"
        sta_harness.write_text(STA_HARNESS_C.lstrip("\n"), encoding="utf-8", newline="\n")
        sta_bin = tdir / "test_redwood_sta"
        sta_flags = [
            compiler, "-std=gnu11", "-DKERNEL=1", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wno-format", "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{inc}", f"-I{REDWOOD_STA_C.parent}",
            str(sta_harness), "-lpthread", "-o", str(sta_bin),
        ]
        print("Compiling suite 2:", " ".join(sta_flags))
        cp2 = subprocess.run(sta_flags, check=False)
        if cp2.returncode != 0:
            return cp2.returncode
        run2 = subprocess.run([str(sta_bin)], env=env, check=False)
        if run2.returncode != 0:
            return run2.returncode

        # 3. Real userland/nx789j_wifi_probe.c ASan+UBSan loopback test
        probe_bin = tdir / "nx789j_wifi_probe"
        probe_flags = [
            compiler, "-std=gnu11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            str(WIFI_PROBE_C), "-o", str(probe_bin),
        ]
        print("Compiling suite 3:", " ".join(probe_flags))
        cp3 = subprocess.run(probe_flags, check=False)
        if cp3.returncode != 0:
            return cp3.returncode
        sys.path.insert(0, str(REPO_ROOT / "scripts/host"))
        from verify_wifi_indoor import EphemeralLanServer, parse_http_throughput_output, parse_ping_output

        with EphemeralLanServer(mb=1, bind_ip="127.0.0.1") as srv:
            r_tp = subprocess.run(
                [str(probe_bin), "http-get", "127.0.0.1", str(srv.port), "/payload.bin", "10"],
                env=env, capture_output=True, text=True, check=False,
            )
            assert r_tp.returncode == 0, f"probe http-get failed: {r_tp.stdout} {r_tp.stderr}"
            tp = parse_http_throughput_output("http://127.0.0.1/payload.bin", r_tp.returncode, r_tp.stdout, 1.0, 1.0)
            assert tp.passed and tp.bytes_transferred == 1024 * 1024, f"bad tp: {tp}"

            r_tcp = subprocess.run(
                [str(probe_bin), "tcping", "127.0.0.1", str(srv.port), "3", "1000"],
                env=env, capture_output=True, text=True, check=False,
            )
            assert r_tcp.returncode == 0, f"probe tcping failed: {r_tcp.stdout} {r_tcp.stderr}"
            pg = parse_ping_output("127.0.0.1", r_tcp.stdout)
            assert pg.passed and pg.received == 3, f"bad tcping: {pg}"

            r_st = subprocess.run(
                [str(probe_bin), "status", "lo"],
                env=env, capture_output=True, text=True, check=False,
            )
            assert r_st.returncode == 0 and "IFACE=lo FOUND=1 UP=1" in r_st.stdout, f"bad status: {r_st.stdout}"
        print(f"[PASS] test_nx789j_wifi_probe_host (http-get {tp.mbps:.1f} Mbps, tcping {pg.avg_ms:.2f} ms)")

        # 4. Real redwood_net.c RX batching & 866 Mbps baudrate suite
        net_inc = tdir / "net_inc"
        shutil.copytree(inc, net_inc)
        for rel, body in NET_STUB_HEADERS.items():
            dst = net_inc / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(body.lstrip("\n"), encoding="utf-8", newline="\n")
        shutil.copy2(REDWOOD_NET_H, net_inc / "sys/redwood_net.h")
        net_harness = tdir / "net_harness.c"
        net_harness.write_text(NET_HARNESS_C.lstrip("\n"), encoding="utf-8", newline="\n")
        net_bin = tdir / "test_redwood_net"
        net_flags = [
            compiler, "-std=gnu11", "-DKERNEL=1", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wno-format", "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{net_inc}", f"-I{REDWOOD_NET_C.parent}",
            str(net_harness), "-lpthread", "-o", str(net_bin),
        ]
        print("Compiling suite 4:", " ".join(net_flags))
        cp4 = subprocess.run(net_flags, check=False)
        if cp4.returncode != 0:
            return cp4.returncode
        run4 = subprocess.run([str(net_bin)], env=env, check=False)
        if run4.returncode != 0:
            return run4.returncode

        # 5. Real hakios_dada_wifi.c pure cadence & log-noise filter suite
        pure_c = tdir / "wifi_pure.c"
        pure_c.write_text(build_wifi_pure_harness(DADA_WIFI_C).lstrip("\n"), encoding="utf-8", newline="\n")
        pure_bin = tdir / "test_wifi_pure"
        pure_flags = [
            compiler, "-std=gnu11", "-O1", "-g",
            "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            str(pure_c), "-o", str(pure_bin),
        ]
        print("Compiling suite 5:", " ".join(pure_flags))
        cp5 = subprocess.run(pure_flags, check=False)
        if cp5.returncode != 0:
            return cp5.returncode
        run5 = subprocess.run([str(pure_bin)], env=env, check=False)
        if run5.returncode != 0:
            return run5.returncode

        print("ALL 5 WIFI HOST SUITES PASSED (10/10)")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
