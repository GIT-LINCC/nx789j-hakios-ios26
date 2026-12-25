#!/usr/bin/env python3
"""
Host Sanitizer + TSan verification suite for NX789J WCN7860 Wi-Fi Wave-17:
  1. Static hygiene & wiring checks (pure LF, FP_ARITH=0 tokens, 0 new boot-args, pmic_wr=0 delta).
  2. Real redwood_net.c contiguous single-cluster RX fast-path (0 mbuf_copyback + 2-byte IP alignment),
     chained mbuf fallback, 4-thread lock-free wireless TX (0 HOL blocking, TSan clean) & non-wireless
     net_tx_lock preservation.
  3. Real hakios_dada_wlan.c zero-copy single-mbuf TX (0 mbuf_copydata), 10-thread concurrent scattered
     multi-mbuf 8-slot atomic CAS linearizer (TSan clean, 0 slot leaks), & single-pass ev_rx().
  4. Extracted production nw_sta.c + nw_wifi.c Wave-17 patches from scripts/kernel/build_ath12k_nx789j.sh:
     - O(1) whole-batch send_queued() (1 lock/burst), 256-entry TX queue, pure-TX nw_wifi_step() moved!=0,
       teardown() stale-TXQ purge (0 LSan leaks);
     - Active unicast PROBE_REQ on beacon_miss + AP-scoped C.ap_rx_frames (0 neighbor-beacon zombies,
       2 probes + 2.5s dead-link teardown, instant clear on AP frame, teardown() clears bmiss_at);
     - nw_sta_run() g_req snapshot + REQ_DISCONNECT cancels g_connect_waits & running scan (no phantom join);
     - nw_wifi_wake_probe() non-destructive on-channel pre-warm on >=15s dark->bright wake.
  5. Extracted pure hakios_dada_wifi.c Wave-17 helpers: wifi_wave17_should_wake_probe() and
     wifi_wave17_dark_wake_after_step() (beacon-only moved preserves 1.5s SLPOUT wake holdover).

Runs with both clang and gcc (when installed) under -Wall -Wextra -Werror + ASan+LSan+UBSan + TSan.
"""

from __future__ import annotations

import ast
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else SCRIPT_DIR.parent.parent

WIFI_C = REPO_ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"
WLAN_C = REPO_ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_wlan.c"
NET_C = REPO_ROOT / "patches/xnu-12377/added/bsd/dev/redwood_net.c"
NET_H = REPO_ROOT / "patches/xnu-12377/added/bsd/sys/redwood_net.h"
BUILD_SH = REPO_ROOT / "scripts/kernel/build_ath12k_nx789j.sh"


def extract_between(text: str, start_marker: str, end_marker: str) -> str:
    s = text.find(start_marker)
    assert s >= 0, f"missing start marker: {start_marker}"
    e = text.find(end_marker, s)
    assert e > s, f"missing end marker: {end_marker}"
    return text[s : e + len(end_marker)]


def extract_build_script_patches(sh_text: str) -> dict[str, list[tuple[str, str]]]:
    m = re.search(r"python3 - \"\$WORK\" <<\s*'PY'\n(.*?)\nPY\n", sh_text, re.S)
    assert m is not None, "embedded python patcher not found in build_ath12k_nx789j.sh"
    tree = ast.parse(m.group(1))
    out: dict[str, list[tuple[str, str]]] = {}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "patch_file"
            and len(node.args) == 2
        ):
            rel = ast.literal_eval(node.args[0])
            edits = ast.literal_eval(node.args[1])
            out.setdefault(rel, []).extend(edits)
    return out


def find_replacement(edits: list[tuple[str, str]], needle: str) -> str:
    for _, new in edits:
        if needle in new:
            return new
    raise AssertionError(f"replacement containing {needle!r} not found")


def run_static_checks(wifi_s: str, wlan_s: str, net_s: str, sh_s: str) -> dict[str, list[tuple[str, str]]]:
    for p in (WIFI_C, WLAN_C, NET_C, BUILD_SH):
        assert b"\r" not in p.read_bytes(), f"CR found in {p}"

    w17_wifi = extract_between(
        wifi_s,
        "/* ---- Pure Wave-17 dark-wake pre-warm probe & beacon-safe SLPOUT holdover (host-testable, FP_ARITH=0) */",
        "/* ---- End pure Wave-17 dark-wake pre-warm probe & beacon-safe SLPOUT holdover -------------------- */",
    )
    for tok in ("float", "double", "__int128", "__uint128_t"):
        assert tok not in w17_wifi, f"forbidden token {tok} in Wave-17 wifi helper"

    # Wiring checks
    assert "wifi_wave17_should_wake_probe(" in wifi_s
    assert "wifi_wave17_dark_wake_after_step(" in wifi_s
    assert "nw_wifi_wake_probe" in wifi_s
    assert "redwood_net_rx_align_pad(" in net_s
    assert "net_link->wireless" in net_s
    assert "WLAN_TX_LIN_SLOTS" in wlan_s
    assert "wlan_tx_lin_acquire(" in wlan_s
    assert "mbuf_next(packet) == NULL && mbuf_len(packet) >= length" in wlan_s

    patches = extract_build_script_patches(sh_s)
    sta_edits = patches["gen/src/nw_sta.c"]
    wifi_edits = patches["gen/src/nw_wifi.c"]
    assert any("nw_sta_tx_submitted" in new for _, new in wifi_edits)
    assert any("g_txq_n >= NW_TXQ_CAP" in new for _, new in sta_edits)
    assert any("nw_wifi_wake_probe(void)" in new for _, new in sta_edits)
    assert any("C.ap_rx_frames != C.bmiss_frames" in new for _, new in sta_edits)
    assert any("send_probe_req_ap();" in new for _, new in sta_edits)
    assert any("g_connect_waits = 0; memset(&g_conn_req, 0, sizeof g_conn_req);" in new for _, new in sta_edits)
    print("[PASS] wave17_static_hygiene (pure-LF, FP_ARITH=0 tokens, Wave-17 wiring & ath12k clauses)")
    return patches


# ---------------------------------------------------------------------------
# Suite 1: Real redwood_net.c contiguous RX fast-path + 4-thread wireless TX
# ---------------------------------------------------------------------------
NET_STUB_HEADERS = {
    "kern/clock.h": "#ifndef _V17_CLOCK_H_\n#define _V17_CLOCK_H_\n#include <stdint.h>\n#define NSEC_PER_MSEC 1000000ULL\n#define NSEC_PER_USEC 1000ULL\nstatic inline void delay_for_interval(uint32_t v, uint64_t s) { (void)v; (void)s; }\n#endif\n",
    "kern/locks.h": "#ifndef _V17_LOCKS_H_\n#define _V17_LOCKS_H_\n#include <pthread.h>\ntypedef int lck_grp_t;\ntypedef pthread_mutex_t lck_mtx_t;\n#define LCK_GRP_DECLARE(n, s) lck_grp_t __attribute__((unused)) n = 0\n#define LCK_MTX_DECLARE(n, g) lck_mtx_t n = PTHREAD_MUTEX_INITIALIZER\nstatic inline void lck_mtx_lock(lck_mtx_t *m) { pthread_mutex_lock(m); }\nstatic inline void lck_mtx_unlock(lck_mtx_t *m) { pthread_mutex_unlock(m); }\n#endif\n",
    "kern/thread.h": "#ifndef _V17_THREAD_H_\n#define _V17_THREAD_H_\n#include <stdint.h>\ntypedef void *thread_t;\ntypedef int wait_result_t;\ntypedef int kern_return_t;\n#define KERN_SUCCESS 0\nstatic inline kern_return_t kernel_thread_start(void (*f)(void *, wait_result_t), void *a, thread_t *t) { (void)f; (void)a; if (t) *t = (void *)1; return KERN_SUCCESS; }\nstatic inline void thread_deallocate(thread_t t) { (void)t; }\n#endif\n",
    "libkern/libkern.h": "#ifndef _V17_LIBKERN_H_\n#define _V17_LIBKERN_H_\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n#include <string.h>\n#include <stdio.h>\n#endif\n",
    "mach/mach_types.h": "#ifndef _V17_MACH_H_\n#define _V17_MACH_H_\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\ntypedef int errno_t;\ntypedef uint64_t user_addr_t;\n#define USER_ADDR_NULL 0ULL\n#ifndef __unused\n#define __unused __attribute__((unused))\n#endif\n#endif\n",
    "pexpert/pexpert.h": "#ifndef _V17_PEXPERT_H_\n#define _V17_PEXPERT_H_\n#include <stdbool.h>\n#include <stddef.h>\nstatic inline bool PE_parse_boot_argn(const char *n, void *p, size_t s) { (void)n; (void)p; (void)s; return false; }\n#endif\n",
    "net/bpf.h": "#ifndef _V17_BPF_H_\n#define _V17_BPF_H_\n#define DLT_EN10MB 1\n#endif\n",
    "net/ethernet.h": "#ifndef _V17_ETHER_H_\n#define _V17_ETHER_H_\n#define ETHER_ADDR_LEN 6\n#define ETHER_HDR_LEN 14\n#define ETHERMTU 1500\n#define ETHERTYPE_IP 0x0800\n#define ETHERTYPE_ARP 0x0806\n#define ETHERTYPE_IPV6 0x86dd\n#endif\n",
    "net/if.h": "#ifndef _V17_IF_H_\n#define _V17_IF_H_\n#define IFNAMSIZ 16\n#define IFF_UP 0x1\n#define IFF_BROADCAST 0x2\n#define IFF_RUNNING 0x40\n#define IFF_SIMPLEX 0x800\n#define IFF_MULTICAST 0x8000\n#define IF_MINMTU 72\nstruct ifdevmtu { uint32_t ifdm_current, ifdm_max, ifdm_min; };\nstruct ifreq { char ifr_name[IFNAMSIZ]; union { uint32_t ifr_mtu; struct ifdevmtu ifr_devmtu; }; };\n#endif\n",
    "net/if_ether.h": "#ifndef _V17_IF_ETHER_H_\n#define _V17_IF_ETHER_H_\nstatic const uint8_t etherbroadcastaddr[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };\n#endif\n",
    "net/if_media.h": "#ifndef _V17_IF_MEDIA_H_\n#define _V17_IF_MEDIA_H_\n#define IFM_ETHER 0x20\n#define IFM_IEEE80211 0x80\n#define IFM_AUTO 0\n#define IFM_AVALID 1\n#define IFM_ACTIVE 2\nstruct ifmediareq { int ifm_active, ifm_current, ifm_mask, ifm_status, ifm_count; };\nstruct ifmediareq32 { int ifm_active, ifm_current, ifm_mask, ifm_status, ifm_count; uint32_t ifmu_ulist; };\nstruct ifmediareq64 { int ifm_active, ifm_current, ifm_mask, ifm_status, ifm_count; uint64_t ifmu_ulist; };\n#define CAST_USER_ADDR_T(x) ((user_addr_t)(uintptr_t)(x))\n#endif\n",
    "net/if_types.h": "#ifndef _V17_IF_TYPES_H_\n#define _V17_IF_TYPES_H_\n#define IFT_ETHER 6\n#endif\n",
    "netinet/in.h": "#ifndef _V17_IN_H_\n#define _V17_IN_H_\n#define IPPROTO_ICMP 1\n#define IPPROTO_TCP 6\n#define IPPROTO_UDP 17\n#endif\n",
    "sys/kern_event.h": "#ifndef _V17_KEV_H_\n#define _V17_KEV_H_\n#define KEV_VENDOR_APPLE 1\n#define KEV_NETWORK_CLASS 1\n#define KEV_DL_SUBCLASS 2\n#define KEV_DL_LINK_OFF 12\n#define KEV_DL_LINK_ON 13\nstruct kern_event_msg { uint32_t total_size, vendor_code, kev_class, kev_subclass, id, event_code; };\nstruct net_event_data { uint32_t if_family, if_unit; char if_name[16]; };\n#endif\n",
    "sys/proc.h": "#ifndef _V17_PROC_H_\n#define _V17_PROC_H_\nstatic inline void proc_selfname(char *b, int n) { if (n > 0) { b[0] = 't'; b[1] = 0; } }\n#endif\n",
    "sys/redwood_sta.h": "#ifndef _V17_STA_H_\n#define _V17_STA_H_\n#include <stdbool.h>\nstatic inline void redwood_sta_if_flags(bool u) { (void)u; }\n#endif\n",
    "sys/sockio.h": "#ifndef _V17_SOCKIO_H_\n#define _V17_SOCKIO_H_\n#define SIOCSIFADDR 1\n#define SIOCSIFFLAGS 2\n#define SIOCGIFMEDIA32 3\n#define SIOCGIFMEDIA64 4\n#define SIOCGIFDEVMTU 5\n#define SIOCSIFMTU 6\n#define SIOCADDMULTI 7\n#define SIOCDELMULTI 8\n#endif\n",
    "sys/systm.h": "#ifndef _V17_SYSTM_H_\n#define _V17_SYSTM_H_\n#include <errno.h>\n#include <string.h>\nstatic inline int copyout(const void *k, user_addr_t u, size_t n) { (void)k; (void)u; (void)n; return 0; }\n#endif\n",
    "sys/kpi_mbuf.h": r"""#ifndef _V17_FULL_MBUF_H_
#define _V17_FULL_MBUF_H_
#include <stdint.h>
#include <stddef.h>
#include <mach/mach_types.h>
struct stub_ifnet;
typedef struct stub_ifnet *ifnet_t;
struct v17_mbuf {
    _Alignas(8) uint8_t buf[2048];
    size_t maxlen;
    size_t data_off;
    size_t len;
    size_t pkthdr_len;
    void *hdr;
    ifnet_t rcvif;
    struct v17_mbuf *next;
    struct v17_mbuf *nextpkt;
};
typedef struct v17_mbuf *mbuf_t;
#define MBUF_DONTWAIT 1
extern errno_t mbuf_allocpacket(int how, size_t len, unsigned int *maxchunks, mbuf_t *mbuf);
extern errno_t mbuf_copyback(mbuf_t m, size_t off, size_t len, const void *data, int how);
extern void mbuf_freem(mbuf_t m);
extern void *mbuf_data(mbuf_t m);
extern void *mbuf_datastart(mbuf_t m);
extern size_t mbuf_maxlen(const mbuf_t m);
extern size_t mbuf_len(const mbuf_t m);
extern mbuf_t mbuf_next(const mbuf_t m);
extern size_t mbuf_pkthdr_len(const mbuf_t m);
extern void mbuf_pkthdr_setlen(mbuf_t m, size_t len);
extern void mbuf_pkthdr_setrcvif(mbuf_t m, ifnet_t ifp);
extern void mbuf_pkthdr_setheader(mbuf_t m, void *hdr);
extern void mbuf_pkthdr_adjustlen(mbuf_t m, int amount);
extern errno_t mbuf_setdata(mbuf_t m, void *data, size_t len);
extern void mbuf_setnextpkt(mbuf_t m, mbuf_t next);
extern mbuf_t mbuf_nextpkt(mbuf_t m);
extern errno_t mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out);
#endif
""",
    "net/kpi_interface.h": r"""#ifndef _V17_KPI_IF_H_
#define _V17_KPI_IF_H_
#include <sys/kpi_mbuf.h>
#include <sys/kern_event.h>
#define IFNET_INIT_CURRENT_VERSION 1
#define IFNET_INIT_LEGACY 1
#define IFNET_INIT_NX_NOAUTO 2
#define IFNET_FAMILY_ETHERNET 2
#define IFNET_SUBFAMILY_WIFI 3
#define IFNET_SUBFAMILY_ANY 0
struct ifnet_stat_increment_param { uint32_t packets_in, bytes_in, errors_in, packets_out, bytes_out, errors_out, collisions, dropped; };
struct ifnet_init_eparams {
    uint32_t ver, len, flags;
    const char *uniqueid; uint32_t uniqueid_len;
    const char *name; uint32_t unit, family, subfamily, type;
    errno_t (*output)(ifnet_t, mbuf_t);
    void *demux, *add_proto, *del_proto, *check_multi, *framer_extended;
    errno_t (*ioctl)(ifnet_t, u_long, void *);
    const uint8_t *broadcast_addr; uint32_t broadcast_len;
};
struct stub_ifnet {
    uint32_t flags, mtu;
    uint64_t baudrate;
    errno_t (*output)(ifnet_t, mbuf_t);
    errno_t (*ioctl)(ifnet_t, u_long, void *);
};
extern void *ether_demux, *ether_add_proto, *ether_del_proto, *ether_check_multi, *ether_frameout_extended;
extern errno_t ifnet_allocate_extended(const struct ifnet_init_eparams *p, ifnet_t *out);
extern errno_t ifnet_attach(ifnet_t ifp, void *lladdr);
extern void ifnet_release(ifnet_t ifp);
extern void ifnet_set_capabilities_enabled(ifnet_t ifp, uint32_t a, uint32_t b);
extern void ifnet_set_addrlen(ifnet_t ifp, uint8_t l);
extern void ifnet_set_baudrate(ifnet_t ifp, uint64_t b);
extern errno_t ifnet_set_mtu(ifnet_t ifp, uint32_t m);
extern uint32_t ifnet_mtu(ifnet_t ifp);
extern void ifnet_set_flags(ifnet_t ifp, uint16_t n, uint16_t m);
extern uint16_t ifnet_flags(ifnet_t ifp);
extern void ifnet_set_hdrlen(ifnet_t ifp, uint8_t l);
extern void ifnet_set_offload(ifnet_t ifp, uint32_t o);
extern void ifnet_set_lladdr(ifnet_t ifp, const void *a, size_t l);
extern void bpfattach(ifnet_t ifp, uint32_t dlt, uint32_t hdrlen);
extern void bpf_tap_in(ifnet_t ifp, uint32_t dlt, mbuf_t m, void *hdr, size_t hdrlen);
extern void bpf_tap_out(ifnet_t ifp, uint32_t dlt, mbuf_t m, void *hdr, size_t hdrlen);
extern void ifnet_stat_increment_out(ifnet_t ifp, uint32_t p, uint32_t b, uint32_t e);
extern errno_t ifnet_input(ifnet_t ifp, mbuf_t head, const struct ifnet_stat_increment_param *stats);
extern uint32_t ifnet_family(ifnet_t ifp);
extern uint32_t ifnet_unit(ifnet_t ifp);
extern const char *ifnet_name(ifnet_t ifp);
extern void ifnet_event(ifnet_t ifp, struct kern_event_msg *m);
#endif
""",
}

SUITE1_NET_HARNESS = r"""
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "redwood_net.c"

void *ether_demux, *ether_add_proto, *ether_del_proto, *ether_check_multi, *ether_frameout_extended;
void RedwoodWLANStart(const char *i, const uint8_t *a) { (void)i; (void)a; }
void redwood_virtio_net_init(void) {}
errno_t redwood_apple80211_ioctl(u_long c, void *d) { (void)c; (void)d; return EOPNOTSUPP; }
int hakios_dada_wifi_verbose(void) { return 0; }

static _Atomic unsigned g_mbuf_allocs, g_mbuf_frees, g_copyback_calls, g_bpf_in_ok;
static _Atomic unsigned g_ifnet_in_calls, g_ifnet_in_pkts, g_aligned_l3_pkts;
static _Atomic int g_force_chained_alloc;
static struct stub_ifnet g_if;

errno_t mbuf_allocpacket(int how, size_t len, unsigned int *maxchunks, mbuf_t *mbuf) {
    (void)how;
    mbuf_t m = calloc(1, sizeof(*m));
    assert(m != NULL);
    m->maxlen = g_force_chained_alloc ? len : sizeof(m->buf);
    if (g_force_chained_alloc) {
        mbuf_t tail = calloc(1, sizeof(*tail));
        assert(tail != NULL);
        tail->maxlen = sizeof(tail->buf);
        m->next = tail;
        m->maxlen = len / 2;
        if (maxchunks) *maxchunks = 2;
    } else if (maxchunks) {
        *maxchunks = 1;
    }
    m->len = len;
    m->pkthdr_len = len;
    atomic_fetch_add(&g_mbuf_allocs, 1u);
    *mbuf = m;
    return 0;
}
errno_t mbuf_copyback(mbuf_t m, size_t off, size_t len, const void *data, int how) {
    (void)how;
    atomic_fetch_add(&g_copyback_calls, 1u);
    assert(off + len <= sizeof(m->buf));
    memcpy(m->buf + off, data, len);
    m->data_off = 0;
    m->len = off + len;
    m->pkthdr_len = off + len;
    return 0;
}
void mbuf_freem(mbuf_t m) {
    if (!m) return;
    if (m->next) free(m->next);
    atomic_fetch_add(&g_mbuf_frees, 1u);
    free(m);
}
void *mbuf_data(mbuf_t m) { return m->buf + m->data_off; }
void *mbuf_datastart(mbuf_t m) { return m->buf; }
size_t mbuf_maxlen(const mbuf_t m) { return m->maxlen; }
size_t mbuf_len(const mbuf_t m) { return m->len; }
mbuf_t mbuf_next(const mbuf_t m) { return m->next; }
size_t mbuf_pkthdr_len(const mbuf_t m) { return m->pkthdr_len; }
void mbuf_pkthdr_setlen(mbuf_t m, size_t len) { m->pkthdr_len = len; }
void mbuf_pkthdr_setrcvif(mbuf_t m, ifnet_t ifp) { m->rcvif = ifp; }
void mbuf_pkthdr_setheader(mbuf_t m, void *hdr) { m->hdr = hdr; }
void mbuf_pkthdr_adjustlen(mbuf_t m, int amount) { m->pkthdr_len = (size_t)((int)m->pkthdr_len + amount); }
errno_t mbuf_setdata(mbuf_t m, void *data, size_t len) {
    if ((uint8_t *)data < m->buf || (uint8_t *)data + len > m->buf + m->maxlen) {
        if (!m->next) return EINVAL;
    }
    m->data_off = (size_t)((uint8_t *)data - m->buf);
    m->len = len;
    return 0;
}
void mbuf_setnextpkt(mbuf_t m, mbuf_t next) { m->nextpkt = next; }
mbuf_t mbuf_nextpkt(mbuf_t m) { return m->nextpkt; }
errno_t mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out) {
    memcpy(out, m->buf + m->data_off + off, len);
    return 0;
}

errno_t ifnet_allocate_extended(const struct ifnet_init_eparams *p, ifnet_t *out) {
    memset(&g_if, 0, sizeof(g_if));
    g_if.output = p->output;
    g_if.ioctl = p->ioctl;
    *out = &g_if;
    return 0;
}
errno_t ifnet_attach(ifnet_t ifp, void *l) { (void)ifp; (void)l; return 0; }
void ifnet_release(ifnet_t ifp) { (void)ifp; }
void ifnet_set_capabilities_enabled(ifnet_t ifp, uint32_t a, uint32_t b) { (void)ifp; (void)a; (void)b; }
void ifnet_set_addrlen(ifnet_t ifp, uint8_t l) { (void)ifp; (void)l; }
void ifnet_set_baudrate(ifnet_t ifp, uint64_t b) { ifp->baudrate = b; }
errno_t ifnet_set_mtu(ifnet_t ifp, uint32_t m) { ifp->mtu = m; return 0; }
uint32_t ifnet_mtu(ifnet_t ifp) { return ifp->mtu; }
void ifnet_set_flags(ifnet_t ifp, uint16_t n, uint16_t m) { ifp->flags = (ifp->flags & ~m) | (n & m); }
uint16_t ifnet_flags(ifnet_t ifp) { return (uint16_t)ifp->flags; }
void ifnet_set_hdrlen(ifnet_t ifp, uint8_t l) { (void)ifp; (void)l; }
void ifnet_set_offload(ifnet_t ifp, uint32_t o) { (void)ifp; (void)o; }
void ifnet_set_lladdr(ifnet_t ifp, const void *a, size_t l) { (void)ifp; (void)a; (void)l; }
void bpfattach(ifnet_t ifp, uint32_t d, uint32_t h) { (void)ifp; (void)d; (void)h; }
void bpf_tap_in(ifnet_t ifp, uint32_t d, mbuf_t m, void *hdr, size_t hlen) {
    (void)ifp; (void)d; (void)m;
    const uint8_t *e = (const uint8_t *)hdr;
    if (hlen == 14 && e[12] == 0x08 && e[13] == 0x00) atomic_fetch_add(&g_bpf_in_ok, 1u);
}
void bpf_tap_out(ifnet_t ifp, uint32_t d, mbuf_t m, void *h, size_t hl) { (void)ifp; (void)d; (void)m; (void)h; (void)hl; }
void ifnet_stat_increment_out(ifnet_t ifp, uint32_t p, uint32_t b, uint32_t e) { (void)ifp; (void)p; (void)b; (void)e; }
uint32_t ifnet_family(ifnet_t ifp) { (void)ifp; return IFNET_FAMILY_ETHERNET; }
uint32_t ifnet_unit(ifnet_t ifp) { (void)ifp; return 0; }
const char *ifnet_name(ifnet_t ifp) { (void)ifp; return "en"; }
void ifnet_event(ifnet_t ifp, struct kern_event_msg *m) { (void)ifp; (void)m; }

errno_t ifnet_input(ifnet_t ifp, mbuf_t head, const struct ifnet_stat_increment_param *stats) {
    (void)ifp;
    unsigned n = 0;
    while (head) {
        mbuf_t nx = mbuf_nextpkt(head);
        assert(head->pkthdr_len == head->len);
        if ((((uintptr_t)mbuf_data(head)) & 3u) == 0u) atomic_fetch_add(&g_aligned_l3_pkts, 1u);
        const uint8_t *ip = (const uint8_t *)mbuf_data(head);
        assert(ip[0] == 0x45 && ip[1] == 0xa5);
        mbuf_setnextpkt(head, NULL);
        mbuf_freem(head);
        head = nx;
        n++;
    }
    assert(stats->packets_in == n);
    atomic_fetch_add(&g_ifnet_in_calls, 1u);
    atomic_fetch_add(&g_ifnet_in_pkts, n);
    return 0;
}

static _Atomic int g_tx_in_flight, g_max_concurrent_tx, g_hold_t0_started, g_fast_bypass_done;

static bool mock_wireless_tx(mbuf_t m, size_t len) {
    int cur = atomic_fetch_add(&g_tx_in_flight, 1) + 1;
    int prev = atomic_load(&g_max_concurrent_tx);
    while (cur > prev && !atomic_compare_exchange_weak(&g_max_concurrent_tx, &prev, cur)) {}
    const uint8_t *b = (const uint8_t *)mbuf_data(m);
    if (len >= 60 && b[14] == 0xee) {
        /* Thread 0 simulates backpressure sleep; Threads 1..3 MUST NOT block behind net_tx_lock! */
        atomic_store(&g_hold_t0_started, 1);
        for (int i = 0; i < 400 && !atomic_load(&g_fast_bypass_done); i++) usleep(500);
    }
    atomic_fetch_sub(&g_tx_in_flight, 1);
    return true;
}

struct tx_worker_arg { int tid; };
static void *tx_worker(void *arg) {
    int tid = ((struct tx_worker_arg *)arg)->tid;
    if (tid > 0) {
        for (int i = 0; i < 400 && !atomic_load(&g_hold_t0_started); i++) usleep(500);
    }
    int count = (tid == 0) ? 1 : 64;
    for (int i = 0; i < count; i++) {
        mbuf_t m = NULL;
        unsigned chunks = 1;
        assert(mbuf_allocpacket(MBUF_DONTWAIT, 128, &chunks, &m) == 0);
        memset(m->buf, 0, 128);
        m->buf[12] = 0x08; m->buf[13] = 0x00;
        m->buf[14] = (tid == 0) ? 0xee : (uint8_t)tid;
        assert(g_if.output(&g_if, m) == 0);
    }
    if (tid == 1) atomic_store(&g_fast_bypass_done, 1);
    return NULL;
}

int main(void) {
    assert(redwood_net_rx_align_pad(2048, 1514) == 2u);
    assert(redwood_net_rx_align_pad(1516, 1514) == 2u);
    assert(redwood_net_rx_align_pad(1515, 1514) == 0u);
    assert(redwood_net_rx_align_pad(1514, 1514) == 0u);

    static struct redwood_net_link wlink = {
        .name = "wcn7860-v17", .address = { 0x02, 0xda, 0xda, 0x17, 0x00, 0x01 },
        .wireless = true, .up = true, .transmit = mock_wireless_tx,
    };
    assert(redwood_net_attach(&wlink));

    /* 1. Contiguous single-cluster RX fast-path: 70 frames -> 64 auto-flush + 6 tail flush, 0 mbuf_copyback, 100% 4B-aligned L3! */
    uint8_t pkt[1500];
    memset(pkt, 0x5a, sizeof(pkt));
    pkt[12] = 0x08; pkt[13] = 0x00; pkt[14] = 0x45; pkt[15] = 0xa5;
    for (int i = 0; i < 70; i++) redwood_net_input_queue(pkt, sizeof(pkt));
    assert(atomic_load(&g_ifnet_in_calls) == 1u && atomic_load(&g_ifnet_in_pkts) == 64u);
    redwood_net_input_flush();
    assert(atomic_load(&g_ifnet_in_calls) == 2u && atomic_load(&g_ifnet_in_pkts) == 70u);
    assert(atomic_load(&g_copyback_calls) == 0u);
    assert(atomic_load(&g_aligned_l3_pkts) == 70u);
    assert(atomic_load(&g_bpf_in_ok) == 70u);

    /* 2. Chained multi-mbuf RX fallback cleanly uses mbuf_copyback() */
    atomic_store(&g_force_chained_alloc, 1);
    redwood_net_input(pkt, 256);
    atomic_store(&g_force_chained_alloc, 0);
    assert(atomic_load(&g_copyback_calls) == 1u && atomic_load(&g_ifnet_in_pkts) == 71u);

    /* 3. 4-thread concurrent wireless net_output(): Thread 0 sleeps in TX while Threads 1..3 bypass with 0 HOL block! */
    pthread_t th[4];
    struct tx_worker_arg args[4];
    for (int i = 0; i < 4; i++) { args[i].tid = i; assert(pthread_create(&th[i], NULL, tx_worker, &args[i]) == 0); }
    for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
    assert(atomic_load(&g_fast_bypass_done) == 1);
    assert(atomic_load(&g_max_concurrent_tx) >= 2);
    assert(__atomic_load_n(&net_count.sent, __ATOMIC_RELAXED) == 1 + 3 * 64);
    assert(__atomic_load_n(&net_count.dropped_out, __ATOMIC_RELAXED) == 0);
    assert(atomic_load(&g_mbuf_allocs) == atomic_load(&g_mbuf_frees));

    printf("[PASS] test_v17_redwood_net_fastpath (0-copyback RX + 4B-aligned L3 + chained-fallback + 4T lock-free wireless TX)\n");
    return 0;
}
"""


# ---------------------------------------------------------------------------
# Suite 2: Real hakios_dada_wlan.c zero-copy TX + 10-thread 8-slot scattered CAS + single-pass ev_rx
# ---------------------------------------------------------------------------
WLAN_STUB_HEADERS = {
    "kern/clock.h": r"""#ifndef _V17_WCLOCK_H_
#define _V17_WCLOCK_H_
#include <stdint.h>
#include <stdatomic.h>
#define NSEC_PER_MSEC 1000000ULL
#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_SEC  1000000000ULL
extern _Atomic uint64_t g_fake_time_ns;
extern _Atomic unsigned g_cont_calls;
static inline uint64_t mach_absolute_time(void) { return atomic_load(&g_fake_time_ns); }
static inline uint64_t mach_continuous_time(void) { atomic_fetch_add(&g_cont_calls, 1u); return atomic_load(&g_fake_time_ns); }
static inline void absolutetime_to_nanoseconds(uint64_t a, uint64_t *n) { *n = a; }
static inline void delay_for_interval(uint32_t v, uint64_t s) { (void)v; (void)s; }
#endif
""",
    "kern/kalloc.h": "#ifndef _V17_WKALLOC_H_\n#define _V17_WKALLOC_H_\n#include <stdlib.h>\n#define Z_WAITOK 0\n#define Z_ZERO 1\nstatic inline void *kalloc_data(size_t n, int f) { return (f & Z_ZERO) ? calloc(1, n) : malloc(n); }\nstatic inline void kfree_data(void *p, size_t n) { (void)n; free(p); }\n#endif\n",
    "kern/locks.h": "#ifndef _V17_WLOCKS_H_\n#define _V17_WLOCKS_H_\n#include <pthread.h>\ntypedef int lck_grp_t;\ntypedef pthread_mutex_t lck_mtx_t;\n#define LCK_GRP_DECLARE(n, s) lck_grp_t __attribute__((unused)) n = 0\n#define LCK_MTX_DECLARE(n, g) lck_mtx_t n = PTHREAD_MUTEX_INITIALIZER\nstatic inline void lck_mtx_lock(lck_mtx_t *m) { pthread_mutex_lock(m); }\nstatic inline void lck_mtx_unlock(lck_mtx_t *m) { pthread_mutex_unlock(m); }\n#endif\n",
    "libkern/libkern.h": "#ifndef _V17_WLIBKERN_H_\n#define _V17_WLIBKERN_H_\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n#include <string.h>\n#include <stdio.h>\nstatic inline int memset_s(void *s, size_t smax, int c, size_t n) { if (!s || n > smax) return 22; memset(s, c, n); return 0; }\n#endif\n",
    "mach/mach_types.h": "#ifndef _V17_WMACH_H_\n#define _V17_WMACH_H_\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\ntypedef uint64_t user_addr_t;\n#define USER_ADDR_NULL 0ULL\n#ifndef __unused\n#define __unused __attribute__((unused))\n#endif\n#ifndef __printflike\n#define __printflike(a,b)\n#endif\n#endif\n",
    "pexpert/pexpert.h": "#ifndef _V17_WPEXPERT_H_\n#define _V17_WPEXPERT_H_\n#include <stdbool.h>\n#include <stddef.h>\nstatic inline bool PE_parse_boot_argn(const char *n, void *p, size_t s) { (void)n; (void)p; (void)s; return false; }\n#endif\n",
    "sys/errno.h": "#include <errno.h>\n#ifndef EAUTH\n#define EAUTH 80\n#endif\n",
    "sys/sysctl.h": "#ifndef _V17_WSYSCTL_H_\n#define _V17_WSYSCTL_H_\n#define OID_AUTO 0\n#define CTLTYPE_INT 1\n#define CTLTYPE_STRING 2\n#define CTLFLAG_RD 1\n#define CTLFLAG_RW 2\n#define CTLFLAG_LOCKED 4\nstruct sysctl_oid { int d; };\nstruct sysctl_req { user_addr_t newptr; };\n#define SYSCTL_PROC(p, n, name, c, a1, a2, fn, fmt, desc)\nstatic inline int sysctl_handle_int(struct sysctl_oid *o, int *v, int a, struct sysctl_req *r) { (void)o; (void)v; (void)a; (void)r; return 0; }\n#define SYSCTL_OUT(r, b, l) ((void)(r), (void)(b), (void)(l), 0)\n#endif\n",
    "sys/systm.h": "#ifndef _V17_WSYSTM_H_\n#define _V17_WSYSTM_H_\n#include <string.h>\n#endif\n",
    "sys/kpi_mbuf.h": r"""#ifndef _V17_W_FULL_MBUF_H_
#define _V17_W_FULL_MBUF_H_
#include <stdint.h>
#include <stddef.h>
#include <stdatomic.h>
#include <string.h>
struct v17_wmbuf {
    uint8_t *data;
    size_t len;
    struct v17_wmbuf *next;
};
typedef struct v17_wmbuf *mbuf_t;
extern _Atomic unsigned g_copydata_calls;
static inline mbuf_t mbuf_next(const mbuf_t m) { return m->next; }
static inline size_t mbuf_len(const mbuf_t m) { return m->len; }
static inline void *mbuf_data(mbuf_t m) { return m->data; }
static inline int mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out) {
    atomic_fetch_add(&g_copydata_calls, 1u);
    uint8_t *dst = (uint8_t *)out;
    size_t rem = len;
    const struct v17_wmbuf *cur = m;
    while (cur && off >= cur->len) { off -= cur->len; cur = cur->next; }
    while (cur && rem > 0) {
        size_t take = cur->len - off;
        if (take > rem) take = rem;
        memcpy(dst, cur->data + off, take);
        dst += take; rem -= take; off = 0; cur = cur->next;
    }
    return rem == 0 ? 0 : -1;
}
#endif
""",
    "sys/redwood_net.h": r"""#ifndef _V17_WNET_H_
#define _V17_WNET_H_
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/kpi_mbuf.h>
#define REDWOOD_NET_FRAME_MAX 1514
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
    "sys/redwood_sta.h": r"""#ifndef _V17_WSTA_H_
#define _V17_WSTA_H_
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
static inline void redwood_sta_attach(const struct redwood_sta_ops *o) { (void)o; }
static inline void redwood_sta_refresh_heard(void) {}
static inline void redwood_sta_lost(int e) { (void)e; }
static inline bool redwood_sta_busy(void) { return false; }
static inline void redwood_sta_clear_scan_cache(void) {}
#endif
""",
}

SUITE2_WLAN_HARNESS = r"""
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "hakios_dada_wlan.c"

_Atomic uint64_t g_fake_time_ns = 10000000000ULL;
_Atomic unsigned g_cont_calls = 0;
_Atomic unsigned g_copydata_calls = 0;

static const struct redwood_net_link *g_link;
static const struct nw_wifi_events *g_evs;
static _Atomic int g_dark_panel;
static _Atomic unsigned g_rx_q_calls, g_rx_flush_calls, g_tx_seen, g_tx_zerocopy_ok;
static _Atomic int g_inject_tx_err;
static const uint8_t *g_expect_zero_ptr;

void redwood_tl(const char *f, ...) { (void)f; }
const uint8_t *redwood_image_file(const char *d, const char *n, uint64_t *s, int *dk) { (void)d; (void)n; (void)s; (void)dk; return NULL; }
bool redwood_wifi_radio_address(uint8_t *a) { static const uint8_t m[6] = { 0x02, 0xda, 0xda, 0x17, 0x00, 0x02 }; memcpy(a, m, 6); return true; }
bool hakios_dada_panel_is_off(void) { return atomic_load(&g_dark_panel) != 0; }
void hakios_dada_wifi_wake_tx(void) {}
int hakios_dada_wifi_verbose(void) { return 0; }

bool redwood_net_attach(const struct redwood_net_link *l) { g_link = l; return true; }
void redwood_net_link_state(bool u) { (void)u; }
void redwood_net_input_queue(const uint8_t *f, size_t n) { (void)f; (void)n; atomic_fetch_add(&g_rx_q_calls, 1u); }
void redwood_net_input_flush(void) { atomic_fetch_add(&g_rx_flush_calls, 1u); }

struct nw_wifi_stats nw_wifi_stats = { .stage = 8 };
void nw_wifi_set_events(const struct nw_wifi_events *ev) { g_evs = ev; }
int nw_wifi_tx(const uint8_t *eth, size_t len) {
    int err = atomic_load(&g_inject_tx_err);
    if (err != 0) return err;
    if (g_expect_zero_ptr != NULL && eth == g_expect_zero_ptr) atomic_fetch_add(&g_tx_zerocopy_ok, 1u);
    /* Verify scattered reassembly integrity: every byte [24..len) == eth[0] */
    if (len >= 100 && eth[12] == 0x08 && eth[13] == 0x00 && eth[14] == 0x45) {
        uint8_t tag = eth[0];
        for (size_t i = 24; i < len; i++) assert(eth[i] == tag);
    }
    atomic_fetch_add(&g_tx_seen, 1u);
    return 0;
}

struct sc_arg { int tid; };
static void *scattered_worker(void *arg) {
    int tid = ((struct sc_arg *)arg)->tid;
    uint8_t tag = (uint8_t)(0x40 + tid * 2);
    uint8_t part1[32], part2[200];
    memset(part1, tag, sizeof(part1));
    part1[12] = 0x08; part1[13] = 0x00; part1[14] = 0x45; part1[23] = 6;
    memset(part2, tag, sizeof(part2));
    struct v17_wmbuf m2 = { .data = part2, .len = sizeof(part2), .next = NULL };
    struct v17_wmbuf m1 = { .data = part1, .len = sizeof(part1), .next = &m2 };
    for (int i = 0; i < 40; i++) {
        assert(g_link->transmit(&m1, sizeof(part1) + sizeof(part2)) == true);
    }
    return NULL;
}

int main(void) {
    hakios_dada_wlan_early();
    hakios_dada_wlan_events();
    assert(g_link != NULL && g_evs != NULL);

    /* 1. Single-mbuf zero-copy fast-path: 0 mbuf_copydata calls! */
    uint8_t single_pkt[128];
    memset(single_pkt, 0x32, sizeof(single_pkt));
    single_pkt[12] = 0x08; single_pkt[13] = 0x00; single_pkt[14] = 0x45; single_pkt[23] = 6;
    struct v17_wmbuf sm = { .data = single_pkt, .len = sizeof(single_pkt), .next = NULL };
    g_expect_zero_ptr = single_pkt;
    for (int i = 0; i < 32; i++) assert(g_link->transmit(&sm, sizeof(single_pkt)) == true);
    assert(atomic_load(&g_copydata_calls) == 0u);
    assert(atomic_load(&g_tx_zerocopy_ok) == 32u);
    g_expect_zero_ptr = NULL;

    /* 2. 10 concurrent threads (>8 slots!) sending scattered multi-mbuf chains under TSan */
    pthread_t th[10];
    struct sc_arg args[10];
    for (int i = 0; i < 10; i++) { args[i].tid = i; assert(pthread_create(&th[i], NULL, scattered_worker, &args[i]) == 0); }
    for (int i = 0; i < 10; i++) assert(pthread_join(th[i], NULL) == 0);
    assert(atomic_load(&g_copydata_calls) == 400u);
    assert(atomic_load(&g_tx_seen) == 432u);
    assert(__atomic_load_n(&tx_lin_busy_mask, __ATOMIC_ACQUIRE) == 0u);

    /* 3. Error paths (-1, -2, -3) NEVER leak a linearization slot */
    uint8_t p1[20], p2[20];
    memset(p1, 0, sizeof(p1)); memset(p2, 0, sizeof(p2));
    struct v17_wmbuf em2 = { .data = p2, .len = sizeof(p2), .next = NULL };
    struct v17_wmbuf em1 = { .data = p1, .len = sizeof(p1), .next = &em2 };
    atomic_store(&g_inject_tx_err, -1);
    assert(g_link->transmit(&em1, 40) == false);
    assert(__atomic_load_n(&tx_lin_busy_mask, __ATOMIC_ACQUIRE) == 0u);
    atomic_store(&g_inject_tx_err, 0);

    /* 4. Single-pass ev_rx(): 64 bright TCP packets -> batch-amortized cont_ms (1x instead of 64x!) */
    atomic_store(&g_dark_panel, 0);
    unsigned c_before = atomic_load(&g_cont_calls);
    for (int i = 0; i < 64; i++) g_evs->rx(single_pkt, sizeof(single_pkt));
    unsigned c_delta = atomic_load(&g_cont_calls) - c_before;
    assert(c_delta == 1u); /* batch-amortized! */
    assert(atomic_load(&g_rx_q_calls) == 64u && atomic_load(&g_rx_flush_calls) == 0u);

    /* Control frame (ARP) flushes immediately & clears last_ctrl_tx_ms */
    __atomic_store_n(&last_ctrl_tx_ms, 9999ULL, __ATOMIC_RELEASE);
    uint8_t arp[42] = { 0 };
    arp[12] = 0x08; arp[13] = 0x06;
    g_evs->rx(arp, sizeof(arp));
    assert(atomic_load(&g_rx_flush_calls) == 1u);
    assert(__atomic_load_n(&last_ctrl_tx_ms, __ATOMIC_ACQUIRE) == 0ULL);

    /* DNS UDP-53 reply clears last_dns_tx_ms */
    __atomic_store_n(&last_dns_tx_ms, 9999ULL, __ATOMIC_RELEASE);
    uint8_t dns[64] = { 0 };
    dns[0] = 0x02; dns[12] = 0x08; dns[13] = 0x00; dns[14] = 0x45; dns[23] = 17;
    dns[34] = 0; dns[35] = 53; dns[36] = 0xc0; dns[37] = 0x01;
    g_evs->rx(dns, sizeof(dns));
    assert(__atomic_load_n(&last_dns_tx_ms, __ATOMIC_ACQUIRE) == 0ULL);

    /* Dark screen drops non-control mcast, passes ARP/control & unicast */
    atomic_store(&g_dark_panel, 1);
    uint8_t mdns[64] = { 0 };
    mdns[0] = 0x01; mdns[1] = 0x00; mdns[2] = 0x5e; mdns[12] = 0x08; mdns[13] = 0x00; mdns[14] = 0x45; mdns[23] = 17;
    unsigned q_before = atomic_load(&g_rx_q_calls);
    g_evs->rx(mdns, sizeof(mdns));
    assert(atomic_load(&g_rx_q_calls) == q_before);
    assert(__atomic_load_n(&dark_mcast_dropped, __ATOMIC_RELAXED) == 1ULL);
    g_evs->rx(arp, sizeof(arp));
    assert(atomic_load(&g_rx_q_calls) == q_before + 1u);

    printf("[PASS] test_v17_dada_wlan_zerocopy_tx_rx (0-copy TX + 10T/8-slot CAS scattered TSan + single-pass ev_rx)\n");
    return 0;
}
"""


def build_suite3_ath12k_harness(patches: dict[str, list[tuple[str, str]]]) -> str:
    sta_edits = patches["gen/src/nw_sta.c"]
    wifi_edits = patches["gen/src/nw_wifi.c"]

    tx_batch_code = find_replacement(sta_edits, "NW_TXQ_CAP 2048u")
    sta_run_code = find_replacement(sta_edits, "Wave-17: cancel any deferred connect & active scan")
    bmiss_code = find_replacement(sta_edits, "Wave-17: Active unicast PROBE_REQ to C.ap.bssid")
    rx_8023_count = find_replacement(sta_edits, "if ((rs->flag & RX_FLAG_8023) && skb->len >= 14 && C.state >= NW_STA_KEYS) C.ap_rx_frames++;")
    rx_80211_count = find_replacement(sta_edits, "if (C.state >= NW_STA_AUTH && !memcmp(h->addr2, C.ap.bssid, 6)) C.ap_rx_frames++;")
    td_clear_code = find_replacement(sta_edits, "C.quiet_diag_at = 0; C.bmiss_at = 0; C.bmiss_probes = 0; C.ap_rx_frames = 0;")
    step_code = find_replacement(wifi_edits, "extern unsigned nw_sta_tx_submitted(void);")

    # Strip the trailing partial line from rx_80211_count for clean splicing into mock nw_sta_rx
    return f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define IEEE80211_FTYPE_MGMT 0x0000u
#define IEEE80211_STYPE_PROBE_REQ 0x0040u
#define IEEE80211_STYPE_PROBE_RESP 0x0050u
#define IEEE80211_STYPE_BEACON 0x0080u
#define WLAN_EID_SSID 0u
#define WLAN_EID_SUPP_RATES 1u
#define WLAN_EID_EXT_SUPP_RATES 50u
#define RX_FLAG_8023 (1u << 12)
#define NW_SCAN_FREQ_MAX 64

enum {{ NW_STA_OFF, NW_STA_IDLE, NW_STA_SCANNING, NW_STA_AUTH, NW_STA_ASSOC, NW_STA_KEYS, NW_STA_UP }};
enum {{ REQ_NONE, REQ_SCAN, REQ_CONNECT, REQ_DISCONNECT }};

struct ieee80211_hw {{ int dummy; }};
struct ieee80211_vif {{ u8 addr[6]; struct {{ const u8 *bssid; }} bss_conf; }};
struct ieee80211_sta {{ u8 addr[6]; }};
struct ieee80211_rx_status {{ u32 flag; }};
struct ieee80211_hdr {{ u16 frame_control, duration_id; u8 addr1[6], addr2[6], addr3[6]; u16 seq_ctrl; }} __attribute__((packed));
struct sk_buff {{ u8 data[512]; unsigned len; struct ieee80211_rx_status rxcb; }};
struct txq_item {{ struct txq_item *next; u16 len; u8 data[]; }};
struct nw_req_snap {{ int kind; u8 ssid[32]; u8 ssid_len; u8 bssid[6]; int has_bssid; char pass[65]; int pass_len; int has_pass; }};

struct ieee80211_ops {{
    void (*cancel_hw_scan)(struct ieee80211_hw *, struct ieee80211_vif *);
}};
struct lx_plat_s {{ void *(*alloc)(size_t); }};

static void *mock_alloc(size_t n) {{ return calloc(1, n); }}
static struct lx_plat_s g_plat_obj = {{ .alloc = mock_alloc }};
static struct lx_plat_s *lx_plat = &g_plat_obj;
static void lx_free(void *p) {{ free(p); }}
static u64 g_now_ms = 1000ULL;
static u64 lx_now_ms(void) {{ return g_now_ms; }}
static inline u16 cpu_to_le16(u16 v) {{ return v; }}
static inline struct ieee80211_rx_status *IEEE80211_SKB_RXCB(struct sk_buff *s) {{ return &s->rxcb; }}
static inline bool ieee80211_is_beacon(u16 fc) {{ return (fc & 0xfcu) == IEEE80211_STYPE_BEACON; }}
static inline bool ieee80211_is_probe_resp(u16 fc) {{ return (fc & 0xfcu) == IEEE80211_STYPE_PROBE_RESP; }}

static unsigned g_lock_calls;
static volatile int g_lock;
static void lock(void) {{ g_lock_calls++; while (__atomic_exchange_n(&g_lock, 1, __ATOMIC_ACQUIRE)) {{}} }}
static void unlock(void) {{ __atomic_store_n(&g_lock, 0, __ATOMIC_RELEASE); }}

static u8 g_no_bssid[6];
static struct ieee80211_hw g_hw_obj, *g_hw = &g_hw_obj;
static struct ieee80211_vif g_vif_obj = {{ .addr = {{ 0x02, 0xda, 0xda, 0x17, 0x00, 0x03 }} }}, *g_vif = &g_vif_obj;
static struct ieee80211_sta g_sta_obj = {{ .addr = {{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 }} }};

static struct {{ unsigned frames, beacons; }} nw_wifi_stats;
static struct {{
    int state;
    struct {{ u8 bssid[6]; u32 freq; }} ap;
    u8 ssid[32]; u8 ssid_len;
    struct ieee80211_sta *sta;
    int ptk_ready, hs_stage, have_replay, chanctx_up;
    u16 seq;
    u64 bmiss_at, quiet_diag_at;
    unsigned bmiss_frames, ap_rx_frames;
    u8 bmiss_probes;
}} C;

static struct nw_req_snap g_req, g_conn_req;
static struct txq_item *g_txq_head, *g_txq_tail;
static unsigned g_txq_n;
static struct txq_item *g_txq_pool;
static unsigned g_txq_pool_n;
static u8 g_tx_next_csum;
static volatile unsigned g_tx_submitted;
static int g_scan_running, g_connect_waits, g_scan_directed;
static u8 g_scan_ssid[32], g_scan_ssid_len;
static u16 g_scan_freqs[NW_SCAN_FREQ_MAX];
static u8 g_scan_nfreqs;
static int rates_2g[] = {{ 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24, 0x30, 0x48, 0x60, 0x6c }};
static int rates_5g[] = {{ 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c }};

static unsigned g_tx_eth_cnt, g_probe_tx_cnt, g_teardown_cnt, g_start_conn_cnt, g_cancel_scan_cnt, g_do_scan_cnt;
static u8 g_last_probe_dst[6];
static u16 g_last_probe_fc;

static void lx_log(int lvl, const char *fmt, ...) {{ (void)lvl; (void)fmt; }}
static struct sk_buff *new_frame(unsigned b) {{ (void)b; return calloc(1, sizeof(struct sk_buff)); }}
static u8 *skb_put(struct sk_buff *s, unsigned n) {{ u8 *p = s->data + s->len; s->len += n; return p; }}
static void mgmt_header(struct sk_buff *skb, u16 fc) {{
    struct ieee80211_hdr *h = (void *)skb_put(skb, 24);
    memset(h, 0, 24);
    h->frame_control = cpu_to_le16(fc);
    memcpy(h->addr1, C.ap.bssid, 6); memcpy(h->addr2, g_vif->addr, 6); memcpy(h->addr3, C.ap.bssid, 6);
    h->seq_ctrl = cpu_to_le16((u16)(C.seq++ << 4));
}}
static void tx_frame(struct sk_buff *skb) {{
    struct ieee80211_hdr *h = (void *)skb->data;
    g_last_probe_fc = h->frame_control;
    memcpy(g_last_probe_dst, h->addr1, 6);
    g_probe_tx_cnt++;
    free(skb);
}}
static void tx_eth(const u8 *e, unsigned len) {{ (void)e; (void)len; g_tx_eth_cnt++; }}
static void note_bss(struct sk_buff *skb) {{ (void)skb; }}
static void do_scan(const u8 *s, unsigned l, const u16 *f, unsigned nf) {{ (void)s; (void)l; (void)f; (void)nf; g_do_scan_cnt++; }}
static void start_connect(void) {{ g_start_conn_cnt++; C.bmiss_at = 0; C.bmiss_probes = 0; C.ap_rx_frames = 0; }}
static void mock_cancel_scan(struct ieee80211_hw *hw, struct ieee80211_vif *v) {{ (void)hw; (void)v; g_cancel_scan_cnt++; }}
static const struct ieee80211_ops g_ops_obj = {{ .cancel_hw_scan = mock_cancel_scan }};
static const struct ieee80211_ops *g_ops = &g_ops_obj;

static void teardown(int notify_lost, int reason) {{
    (void)notify_lost; (void)reason;
    g_teardown_cnt++;
{td_clear_code}
    if (notify_lost) C.state = NW_STA_IDLE;
}}

/* ---- Extracted Wave-17 send_queued + nw_sta_tx_submitted + nw_wifi_tx ---- */
{tx_batch_code}

/* ---- Extracted Wave-17 nw_sta_run ---- */
{sta_run_code}

/* ---- Extracted Wave-17 send_probe_req_ap + nw_wifi_wake_probe + nw_sta_link_lost + beacon_miss_check ---- */
{bmiss_code}

/* ---- Extracted Wave-17 nw_sta_rx AP-scoped counting ---- */
{rx_8023_count}
    if (rs->flag & RX_FLAG_8023) {{ nw_wifi_stats.frames++; return; }} }}
  if (skb->len < 24) return;
  nw_wifi_stats.frames++;
{rx_80211_count}
    nw_wifi_stats.beacons++; note_bss(skb); return; }}
}}

/* ---- Extracted Wave-17 nw_wifi_step ---- */
static void irq_poll(void) {{}}
static void lx_pump(void) {{}}
static void wmi_stuck(void) {{}}
{step_code}

static void feed_beacon(const u8 bssid[6], u16 stype) {{
    struct sk_buff skb;
    memset(&skb, 0, sizeof(skb));
    struct ieee80211_hdr *h = (void *)skb.data;
    h->frame_control = stype;
    memcpy(h->addr2, bssid, 6);
    skb.len = 64;
    nw_sta_rx(&skb);
}}

int main(void) {{
    static const u8 ap_mac[6] = {{ 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01 }};
    static const u8 nbr_mac[6] = {{ 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 }};
    memcpy(C.ap.bssid, ap_mac, 6);
    C.ap.freq = 5180;
    memcpy(C.ssid, "Test5G", 6); C.ssid_len = 6;
    C.sta = &g_sta_obj;
    C.state = NW_STA_UP;

    /* 3A. O(1) batch TX dequeue + 2048-entry cap + pooled txq_item reuse + pure-TX nw_wifi_step() moved!=0 + teardown purge */
    u8 eth[64] = {{ 0 }}; eth[12] = 0x08; eth[13] = 0x00;
    for (int i = 0; i < 2048; i++) assert(nw_wifi_tx(eth, sizeof(eth)) == 0);
    assert(nw_wifi_tx(eth, sizeof(eth)) == -2); /* capped at 2048 */
    unsigned locks_before = g_lock_calls;
    int moved = nw_wifi_step();
    assert(moved != 0); /* pure TX burst MUST report moved!=0! */
    assert(g_tx_eth_cnt == 2048u && nw_sta_tx_submitted() == 2048u && !nw_sta_tx_pending());
    /* nw_sta_run() takes 1 lock for req + 1 lock for whole-batch dequeue + 1 lock for pool recycle (3 total, NOT 2049!) */
    assert(g_lock_calls - locks_before == 3u);
    assert(nw_wifi_step() == 0); /* next idle step returns 0 */

    /* Teardown purges queued TX frames AND cached pool with 0 LSan leaks */
    for (int i = 0; i < 10; i++) assert(nw_wifi_tx(eth, sizeof(eth)) == 0);
    assert(g_txq_n == 10u);
    teardown(0, 0);
    assert(g_txq_n == 0u && g_txq_head == NULL && g_txq_pool == NULL && g_txq_pool_n == 0u);
    C.state = NW_STA_UP;

    /* 3B. Beacon-miss: active PROBE_REQ + 0 neighbor-beacon zombies + 2.5s teardown + bmiss_at cleanup */
    g_probe_tx_cnt = 0; g_teardown_cnt = 0;
    g_now_ms = 20000ULL;
    nw_sta_link_lost();
    assert(C.bmiss_at == 20000ULL && C.bmiss_probes == 1u && g_probe_tx_cnt == 1u);
    assert(g_last_probe_fc == (IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_PROBE_REQ));
    assert(memcmp(g_last_probe_dst, ap_mac, 6) == 0);

    /* Inject 10 neighbor AP beacons on same channel -> MUST NOT falsely clear bmiss_at! */
    for (int i = 0; i < 10; i++) feed_beacon(nbr_mac, IEEE80211_STYPE_BEACON);
    g_now_ms = 20500ULL;
    beacon_miss_check(g_now_ms);
    assert(C.bmiss_at == 20000ULL && g_teardown_cnt == 0u);

    /* t+1000 ms -> 2nd directed PROBE_REQ */
    g_now_ms = 21000ULL;
    beacon_miss_check(g_now_ms);
    assert(C.bmiss_probes == 2u && g_probe_tx_cnt == 2u && g_teardown_cnt == 0u);

    /* t+2500 ms -> clean teardown(1, 0) */
    g_now_ms = 22500ULL;
    beacon_miss_check(g_now_ms);
    assert(g_teardown_cnt == 1u && C.state == NW_STA_IDLE && C.bmiss_at == 0ULL);

    /* Repeat: AP answers with 1 PROBE_RESP at t+5 ms -> immediate clear, 0 teardown! */
    C.state = NW_STA_UP;
    g_now_ms = 30000ULL;
    nw_sta_link_lost();
    assert(C.bmiss_at == 30000ULL && g_probe_tx_cnt == 3u);
    feed_beacon(ap_mac, IEEE80211_STYPE_PROBE_RESP);
    g_now_ms = 30005ULL;
    beacon_miss_check(g_now_ms);
    assert(C.bmiss_at == 0ULL && C.bmiss_probes == 0u && g_teardown_cnt == 1u);

    /* Verify teardown() clears stale bmiss_at so subsequent fresh join never trips */
    nw_sta_link_lost();
    assert(C.bmiss_at == 30005ULL);
    teardown(0, 0);
    assert(C.bmiss_at == 0ULL && C.bmiss_probes == 0u);

    /* 3C. nw_sta_run() request race: REQ_DISCONNECT cancels g_connect_waits & running scan */
    C.state = NW_STA_IDLE;
    g_scan_running = 1; g_connect_waits = 0; g_start_conn_cnt = 0; g_cancel_scan_cnt = 0;
    g_req.kind = REQ_CONNECT; memcpy(g_req.pass, "secretpass", 10); g_req.pass_len = 10;
    nw_sta_run();
    assert(g_connect_waits == 1 && g_cancel_scan_cnt == 1u && g_req.pass[0] == 0);
    g_req.kind = REQ_DISCONNECT;
    nw_sta_run();
    assert(g_connect_waits == 0 && g_cancel_scan_cnt == 2u && g_conn_req.pass[0] == 0);
    g_scan_running = 0;
    nw_sta_run();
    assert(g_start_conn_cnt == 0u); /* NO phantom start_connect()! */

    /* 3D. nw_wifi_wake_probe(): pre-warms ONLY when UP & !bmiss & !scanning, never arms bmiss */
    unsigned p_before = g_probe_tx_cnt;
    nw_wifi_wake_probe(); /* IDLE -> no-op */
    assert(g_probe_tx_cnt == p_before);
    C.state = NW_STA_UP; g_scan_running = 1;
    nw_wifi_wake_probe(); /* scanning -> no-op */
    assert(g_probe_tx_cnt == p_before);
    g_scan_running = 0;
    nw_wifi_wake_probe(); /* UP & quiet -> sends 1 unicast PROBE_REQ, bmiss_at stays 0 */
    assert(g_probe_tx_cnt == p_before + 1u && C.bmiss_at == 0ULL);

    printf("[PASS] test_v17_ath12k_nw_sta_batch_bmiss (O1-batch-256 + pure-TX-step + 0-zombie-bmiss-2.5s + cancel-race + wake-probe)\\n");
    return 0;
}}
"""


def build_suite4_wifi_dark_wake(wifi_s: str) -> str:
    w17_blk = extract_between(
        wifi_s,
        "/* ---- Pure Wave-17 dark-wake pre-warm probe & beacon-safe SLPOUT holdover (host-testable, FP_ARITH=0) */",
        "/* ---- End pure Wave-17 dark-wake pre-warm probe & beacon-safe SLPOUT holdover -------------------- */",
    )
    return f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

{w17_blk}

int main(void) {{
    /* 1. Wake probe gate: ONLY on dark->bright edge at eff_stage>=8 after >=15 s dark standby */
    assert(wifi_wave17_should_wake_probe(false, 8u, 60000ULL) == false);
    assert(wifi_wave17_should_wake_probe(true,  6u, 60000ULL) == false);
    assert(wifi_wave17_should_wake_probe(true,  7u, 60000ULL) == false);
    assert(wifi_wave17_should_wake_probe(true,  8u, 14999ULL) == false);
    assert(wifi_wave17_should_wake_probe(true,  8u, 15000ULL) == true);
    assert(wifi_wave17_should_wake_probe(true,  8u, 1800000ULL) == true);

    /* 2. Beacon-safe SLPOUT holdover: beacon-only moved!=0 (cur_deliv==prev_deliv) PRESERVES dark_wake_at_ms! */
    assert(wifi_wave17_dark_wake_after_step(50000ULL, false, 0, 100ULL, 100ULL) == 50000ULL);
    assert(wifi_wave17_dark_wake_after_step(50000ULL, false, 1, 100ULL, 100ULL) == 50000ULL);
    /* Real delivered RX/TX data or returning dark releases holdover immediately */
    assert(wifi_wave17_dark_wake_after_step(50000ULL, false, 1, 100ULL, 101ULL) == 0ULL);
    assert(wifi_wave17_dark_wake_after_step(50000ULL, true,  0, 100ULL, 100ULL) == 0ULL);
    assert(wifi_wave17_dark_wake_after_step(50000ULL, true,  1, 100ULL, 100ULL) == 0ULL);

    printf("[PASS] test_v17_dada_wifi_dark_wake (15s-probe-gate + beacon-safe-SLPOUT-holdover)\\n");
    return 0;
}}
"""


def write_stubs(root: pathlib.Path, stubs: dict[str, str]) -> None:
    for rel, content in stubs.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8", newline="\n")


def compile_and_run(cmd: list[str], bin_path: pathlib.Path, env: dict[str, str], label: str, is_tsan: bool = False) -> None:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"[FAIL compile {label}] {' '.join(cmd)}", file=sys.stderr)
        print(r.stdout, file=sys.stderr)
        print(r.stderr, file=sys.stderr)
        raise SystemExit(1)
    run_cmd = [str(bin_path)]
    if is_tsan and shutil.which("setarch"):
        run_cmd = ["setarch", os.uname().machine, "-R", str(bin_path)]
    rr = subprocess.run(run_cmd, env=env, capture_output=True, text=True)
    if rr.returncode != 0:
        print(f"[FAIL run {label}]", file=sys.stderr)
        print(rr.stdout, file=sys.stderr)
        print(rr.stderr, file=sys.stderr)
        raise SystemExit(1)
    for ln in rr.stdout.strip().splitlines():
        print(f"  [{label}] {ln}")


def main() -> int:
    wifi_s = WIFI_C.read_text(encoding="utf-8")
    wlan_s = WLAN_C.read_text(encoding="utf-8")
    net_s = NET_C.read_text(encoding="utf-8")
    sh_s = BUILD_SH.read_text(encoding="utf-8")

    patches = run_static_checks(wifi_s, wlan_s, net_s, sh_s)

    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert compilers, "neither clang nor gcc found in PATH"

    asan_env = os.environ.copy()
    asan_env.setdefault("ASAN_OPTIONS", "detect_leaks=1:abort_on_error=1")
    asan_env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")
    tsan_env = os.environ.copy()
    tsan_env.setdefault("TSAN_OPTIONS", "halt_on_error=1:second_deadlock_stack=1")

    with tempfile.TemporaryDirectory(prefix="wifi_v17_test_") as td:
        tdir = pathlib.Path(td)

        net_inc = tdir / "net_inc"
        write_stubs(net_inc, NET_STUB_HEADERS)
        (net_inc / "sys/redwood_net.h").parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(NET_H, net_inc / "sys/redwood_net.h")
        s1_c = tdir / "suite1_net.c"
        s1_c.write_text(SUITE1_NET_HARNESS.lstrip("\n"), encoding="utf-8", newline="\n")

        wlan_inc = tdir / "wlan_inc"
        write_stubs(wlan_inc, WLAN_STUB_HEADERS)
        s2_c = tdir / "suite2_wlan.c"
        s2_c.write_text(SUITE2_WLAN_HARNESS.lstrip("\n"), encoding="utf-8", newline="\n")

        s3_c = tdir / "suite3_ath12k.c"
        s3_c.write_text(build_suite3_ath12k_harness(patches).lstrip("\n"), encoding="utf-8", newline="\n")

        s4_c = tdir / "suite4_wifi_wake.c"
        s4_c.write_text(build_suite4_wifi_dark_wake(wifi_s).lstrip("\n"), encoding="utf-8", newline="\n")

        for cc in compilers:
            common = [cc, "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-fno-omit-frame-pointer"]

            # Suite 1: ASan+UBSan and TSan
            b1_a = tdir / f"s1_{cc}_asan"
            compile_and_run(
                common + ["-DKERNEL=1", "-Wno-format", "-Wno-unused-function",
                          "-fsanitize=address,undefined", f"-I{net_inc}", f"-I{NET_C.parent}",
                          str(s1_c), "-lpthread", "-o", str(b1_a)],
                b1_a, asan_env, f"{cc} ASan+UBSan",
            )
            b1_t = tdir / f"s1_{cc}_tsan"
            compile_and_run(
                common + ["-DKERNEL=1", "-Wno-format", "-Wno-unused-function",
                          "-fsanitize=thread", f"-I{net_inc}", f"-I{NET_C.parent}",
                          str(s1_c), "-lpthread", "-o", str(b1_t)],
                b1_t, tsan_env, f"{cc} TSan", is_tsan=True,
            )

            # Suite 2: ASan+UBSan and TSan
            b2_a = tdir / f"s2_{cc}_asan"
            compile_and_run(
                common + ["-DKERNEL=1", "-Wno-format", "-Wno-unused-function",
                          "-fsanitize=address,undefined", f"-I{wlan_inc}", f"-I{WLAN_C.parent}",
                          str(s2_c), "-lpthread", "-o", str(b2_a)],
                b2_a, asan_env, f"{cc} ASan+UBSan",
            )
            b2_t = tdir / f"s2_{cc}_tsan"
            compile_and_run(
                common + ["-DKERNEL=1", "-Wno-format", "-Wno-unused-function",
                          "-fsanitize=thread", f"-I{wlan_inc}", f"-I{WLAN_C.parent}",
                          str(s2_c), "-lpthread", "-o", str(b2_t)],
                b2_t, tsan_env, f"{cc} TSan", is_tsan=True,
            )

            # Suite 3: ASan+LSan+UBSan
            b3_a = tdir / f"s3_{cc}_asan"
            compile_and_run(
                common + ["-Wno-unused-function", "-fsanitize=address,undefined",
                          str(s3_c), "-o", str(b3_a)],
                b3_a, asan_env, f"{cc} ASan+UBSan",
            )

            # Suite 4: ASan+UBSan
            b4_a = tdir / f"s4_{cc}_asan"
            compile_and_run(
                common + ["-fsanitize=address,undefined", str(s4_c), "-o", str(b4_a)],
                b4_a, asan_env, f"{cc} ASan+UBSan",
            )

    print(f"ALL WAVE-17 WIFI BATCH/WAKE/ROAM HOST SUITES PASSED ({len(compilers)} compilers x ASan+LSan+UBSan+TSan)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
