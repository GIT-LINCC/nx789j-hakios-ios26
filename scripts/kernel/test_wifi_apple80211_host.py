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
REDWOOD_STA_H = REPO_ROOT / "patches/xnu-12377/added/bsd/sys/redwood_sta.h"


STUB_HEADERS: dict[str, str] = {
    "kern/clock.h": r"""
#ifndef _STUB_KERN_CLOCK_H_
#define _STUB_KERN_CLOCK_H_
#include <stdint.h>
typedef int64_t clock_sec_t;
typedef uint32_t clock_usec_t;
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
typedef int lck_grp_t;
typedef int lck_mtx_t;
#define LCK_GRP_DECLARE(var, name) lck_grp_t var = 0
#define LCK_MTX_DECLARE(var, grp)  lck_mtx_t var = 0
static inline void lck_mtx_lock(lck_mtx_t *m) { (void)m; }
static inline void lck_mtx_unlock(lck_mtx_t *m) { (void)m; }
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
#define CTLFLAG_RW 1
#define CTLFLAG_LOCKED 2
static inline int sysctl_handle_int(struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req) {
	(void)oidp; (void)arg1; (void)arg2; (void)req;
	return 0;
}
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
    "sys/redwood_input.h": "#ifndef _STUB_REDWOOD_INPUT_H_\n#define _STUB_REDWOOD_INPUT_H_\n#endif\n",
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
static unsigned g_ask_power_calls = 0;
static unsigned g_sta_lost_calls = 0;
static int g_sta_lost_last_err = 0;
static const struct redwood_sta_ops *g_attached_ops = NULL;
static bool g_net_link_up = false;
static unsigned g_net_link_events = 0;

bool redwood_sta_present(void) { return g_sta_present; }
bool redwood_sta_powered(void) { return g_sta_present && g_sta_powered; }
bool redwood_sta_busy(void) { return g_sta_busy; }
int redwood_sta_ask_power(bool on) { g_ask_power_calls++; g_sta_powered = on; return g_sta_present ? 0 : ENXIO; }
int redwood_sta_ask_scan(const struct redwood_sta_scan *w) { (void)w; g_ask_scan_calls++; return g_sta_present ? 0 : ENXIO; }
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
bool redwood_net_attach(const struct redwood_net_link *l) { (void)l; return true; }
void redwood_net_link_state(bool up) { g_net_link_up = up; g_net_link_events++; }
void redwood_net_input(const uint8_t *f, size_t n) { (void)f; (void)n; }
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

void stub_delay_ms(uint32_t ms) {
	stub_now_ns += (uint64_t)ms * 1000000ULL;
	if (g_nw_drain_ticks > 0) {
		g_nw_drain_ticks--;
		if (g_nw_drain_ticks == 0) {
			g_nw_state = 1; /* NW_STA_IDLE */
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
	if (g_nw_ev != NULL && g_nw_ev->scan_done != NULL) {
		g_nw_ev->scan_done();
	}
	return 0;
}
int nw_wifi_bss_count(void) { return 2; }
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
int nw_wifi_tx(const uint8_t *eth, size_t len) { (void)eth; (void)len; return 0; }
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
	/* Now clear scan cache -> cursor MUST reset back to AP0 instead of advancing to AP1! */
	assert(do_ioctl(true, 90, 0, NULL, 0, NULL) == 0);
	assert(do_ioctl(false, 11, 0, sr, sizeof(*sr), NULL) == 0);
	assert(memcmp(sr->ssid, "AP0", 3) == 0);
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

	/* 5. Rejoin + sta_power(false) then sta_power(true): drains to IDLE + fresh scan on power-on */
	assert(g_attached_ops->join(&jn) == 0);
	assert(g_nw_state == 6);
	g_sta_lost_calls = 0;
	g_nw_fire_lost_on_disconnect = true;
	assert(g_attached_ops->power(false) == 0);
	g_nw_fire_lost_on_disconnect = false;
	assert(g_nw_state == 1 && !g_net_link_up && g_sta_lost_calls == 0);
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

	printf("[PASS] test_dada_wlan_sleep_disconnect_reconnect\n");
}

int
main(void)
{
	test_23g90_ioctl_gaps();
	test_preattach_channels_and_enxio_preservation();
	test_deauth_reason_and_scancache_clear();
	test_dada_wlan_sleep_disconnect_reconnect();
	printf("ALL WIFI APPLE80211 & DADA_WLAN HOST TESTS PASSED (4/4)\n");
	return 0;
}
"""


def main() -> int:
    for p in (APPLE80211_C, DADA_WLAN_C, REDWOOD_STA_H):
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

        harness = tdir / "harness.c"
        harness.write_text(HARNESS_C.lstrip("\n"), encoding="utf-8", newline="\n")

        bin_path = tdir / "test_wifi_apple80211"
        cflags = [
            compiler,
            "-std=gnu11",
            "-DKERNEL=1",
            "-O1",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-format",
            "-Wno-unused-function",
            "-Wno-gnu-zero-variadic-macro-arguments",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            f"-I{inc}",
            f"-I{APPLE80211_C.parent}",
            str(harness),
            str(DADA_WLAN_C),
            "-o",
            str(bin_path),
        ]
        print("Compiling:", " ".join(cflags))
        cp = subprocess.run(cflags, check=False)
        if cp.returncode != 0:
            return cp.returncode

        env = os.environ.copy()
        env.setdefault("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=1")
        env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
        run = subprocess.run([str(bin_path)], env=env, check=False)
        return run.returncode


if __name__ == "__main__":
    raise SystemExit(main())
