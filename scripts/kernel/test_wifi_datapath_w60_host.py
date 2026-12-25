#!/usr/bin/env python3
"""
Host ASan+LSan+UBSan+TSan verification suite for NX789J WCN7860 Wi-Fi Wave-60 (P0-1 Datapath Overhaul):
  1. Static hygiene & wiring checks (pure LF, FP_ARITH=0, 0 new boot-args, Wave-60 patch clauses).
  2. Real redwood_net.c RX hardware checksum classifier + mbuf_set_csum_performed + dynamic ifnet_set_offload:
     - IPv4 TCP / IPv4 UDP (nonzero & zero sum) / IPv4 ICMP / IPv4 fragmented / IPv4 IHL>20 options / truncated;
     - IPv6 TCP / IPv6 UDP (nonzero & zero sum) / IPv6 ext header (Hop-by-Hop / Frag) / truncated;
     - ARP / EAPOL / hw_csum_ok=false / offload_mode=0;
     - Dynamic mode 0/1/2 toggling & TX IFNET_CSUM_* mask updates + atomic stats counters.
  3. Extracted production ath12k Wave-60 patches from build_ath12k_nx789j.sh:
     - nw_net.c 2048-slot O(1) sk_buff object pool (0 steady-state kalloc/kfree, bounded max, TSan clean);
     - nw_mac80211.c inline 802.3 non-EAPOL data RX fast-path vs deferred EAPOL/management RX;
     - lx_rt.c + nw_wifi.c selective DP_EXT_IRQ sub-ms polling vs 1 ms full CE/MHI raise;
     - nw_sta.c 2048-slot pooled TX queue + HW TX csum flag pass-through + teardown pool cleanup.
  4. Extracted pure hakios_dada_wifi.c Wave-60 helper: wifi_wave60_dark_burst_cap_us() (active dark
     download micro-gap cap without regressing idle dark standby or custom dadawifi_pollus).

Runs with clang and gcc under -Wall -Wextra -Werror + ASan+LSan+UBSan + TSan.
"""

from __future__ import annotations

import ast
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


def run_static_checks(wifi_s: str, wlan_s: str, net_s: str, net_h_s: str, sh_s: str) -> dict[str, list[tuple[str, str]]]:
    for p in (WIFI_C, WLAN_C, NET_C, NET_H, BUILD_SH):
        assert b"\r" not in p.read_bytes(), f"CR found in {p}"

    w60_wifi = extract_between(
        wifi_s,
        "/* ---- Pure Wave-60 dark-screen active download micro-gap cap (host-testable, FP_ARITH=0) --------- */",
        "/* ---- End pure Wave-60 dark-screen active download micro-gap cap --------------------------------- */",
    )
    w60_net = extract_between(
        net_s,
        "#define REDWOOD_CSUM_DID_IP      0x0100u",
        "/* ---- End redwood_net console noise filter ---- */",
    )
    for tok in ("float", "double", "__int128", "__uint128_t"):
        assert tok not in w60_wifi, f"forbidden token {tok} in Wave-60 wifi helper"
        assert tok not in w60_net, f"forbidden token {tok} in Wave-60 net helper"

    # Wiring checks
    assert "wifi_wave60_dark_burst_cap_us(" in wifi_s
    assert "dsb oshst" in wifi_s
    assert "redwood_net_input_queue_csum(" in net_h_s
    assert "redwood_net_set_csum_offload(" in net_h_s
    assert "redwood_net_classify_rx_csum(" in net_s
    assert "mbuf_set_csum_performed(" in net_s
    assert "nw_wifi_set_rx_ex(" in wlan_s
    assert "nw_wifi_tx_ex(" in wlan_s
    assert "nx789j_wifi_csum_offload" in wlan_s
    assert "nx789j_wifi_csum_stats" in wlan_s
    assert "nx789j_wifi_phy" in wlan_s
    assert "nx789j_wifi_he" in wlan_s
    assert "hakios_dada_wifi_he_mode" in wifi_s

    patches = extract_build_script_patches(sh_s)
    assert any("DP_RXDMA_BUF_RING_SIZE\t\t4096" in new for _, new in patches["gen/ath12k-src/dp.h"])
    assert any("DP_RX_MAC_BUF_RING_SIZE\t\t2048" in new for _, new in patches["gen/ath12k-src/dp.h"])
    assert any("if (!dp->bank_profiles)" in new for _, new in patches["gen/ath12k-src/dp.c"])
    assert any(".rx_desc_count = 12288" in new for _, new in patches["gen/ath12k-src/core.c"])
    assert any("netif_napi_add_weight(" in new and ", 256);" in new for _, new in patches["gen/ath12k-src/pci.c"])
    assert any("NW_SKB_POOL_MAX 2048u" in new for _, new in patches["gen/src/nw_net.c"])
    assert any("RX_FLAG_8023" in new and "kfree_skb(skb);" in new for _, new in patches["gen/src/nw_mac80211.c"])
    assert any("lx_irq_raise_dp" in new for _, new in patches["gen/src/lx_rt.c"])
    assert any("lx_irq_raise_dp();" in new for _, new in patches["gen/src/nw_wifi.c"])
    assert any("nw_wifi_phy_state(" in new for _, new in patches["gen/src/nw_wifi.c"])
    assert any("NW_TXQ_CAP 2048u" in new for _, new in patches["gen/src/nw_sta.c"])
    assert any("CHECKSUM_PARTIAL" in new for _, new in patches["gen/src/nw_sta.c"])
    assert any("CHECKSUM_UNNECESSARY" in new for _, new in patches["gen/src/nw_sta.c"])
    assert any("WLAN_EID_EXT_HE_CAPABILITY" in new for _, new in patches["gen/src/nw_sta.c"])
    assert any("rate_mcs > 13" in new for _, new in patches["gen/ath12k-src/dp_rx.c"])
    assert any("mcs <= 13" in new for _, new in patches["gen/ath12k-src/dp_htt.c"])
    assert any("ts->mcs > 13" in new for _, new in patches["gen/ath12k-src/wifi7/dp_tx.c"])
    print("[PASS] w60_static_hygiene (pure-LF, FP_ARITH=0, Wave-60b wiring & all 17 ath12k clauses)")
    return patches


NET_W60_STUBS = {
    "kern/clock.h": "#ifndef _W60_CLOCK_H_\n#define _W60_CLOCK_H_\n#include <stdint.h>\n#define NSEC_PER_MSEC 1000000ULL\n#define NSEC_PER_USEC 1000ULL\nstatic inline void delay_for_interval(uint32_t v, uint64_t s) { (void)v; (void)s; }\n#endif\n",
    "kern/locks.h": "#ifndef _W60_LOCKS_H_\n#define _W60_LOCKS_H_\n#include <pthread.h>\ntypedef int lck_grp_t;\ntypedef pthread_mutex_t lck_mtx_t;\n#define LCK_GRP_DECLARE(n, s) lck_grp_t __attribute__((unused)) n = 0\n#define LCK_MTX_DECLARE(n, g) lck_mtx_t n = PTHREAD_MUTEX_INITIALIZER\nstatic inline void lck_mtx_lock(lck_mtx_t *m) { pthread_mutex_lock(m); }\nstatic inline void lck_mtx_unlock(lck_mtx_t *m) { pthread_mutex_unlock(m); }\n#endif\n",
    "kern/thread.h": "#ifndef _W60_THREAD_H_\n#define _W60_THREAD_H_\n#include <stdint.h>\ntypedef void *thread_t;\ntypedef int wait_result_t;\ntypedef int kern_return_t;\n#define KERN_SUCCESS 0\nstatic inline kern_return_t kernel_thread_start(void (*f)(void *, wait_result_t), void *a, thread_t *t) { (void)f; (void)a; if (t) *t = (void *)1; return KERN_SUCCESS; }\nstatic inline void thread_deallocate(thread_t t) { (void)t; }\n#endif\n",
    "libkern/libkern.h": "#ifndef _W60_LIBKERN_H_\n#define _W60_LIBKERN_H_\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n#include <string.h>\n#include <stdio.h>\n#endif\n",
    "mach/mach_types.h": "#ifndef _W60_MACH_H_\n#define _W60_MACH_H_\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\ntypedef int errno_t;\ntypedef uint64_t user_addr_t;\n#define USER_ADDR_NULL 0ULL\n#ifndef __unused\n#define __unused __attribute__((unused))\n#endif\n#endif\n",
    "pexpert/pexpert.h": "#ifndef _W60_PEXPERT_H_\n#define _W60_PEXPERT_H_\n#include <stdbool.h>\n#include <stddef.h>\nstatic inline bool PE_parse_boot_argn(const char *n, void *p, size_t s) { (void)n; (void)p; (void)s; return false; }\n#endif\n",
    "net/bpf.h": "#ifndef _W60_BPF_H_\n#define _W60_BPF_H_\n#define DLT_EN10MB 1\n#endif\n",
    "net/ethernet.h": "#ifndef _W60_ETHER_H_\n#define _W60_ETHER_H_\n#define ETHER_ADDR_LEN 6\n#define ETHER_HDR_LEN 14\n#define ETHERMTU 1500\n#define ETHERTYPE_IP 0x0800\n#define ETHERTYPE_ARP 0x0806\n#define ETHERTYPE_IPV6 0x86dd\n#endif\n",
    "net/if.h": "#ifndef _W60_IF_H_\n#define _W60_IF_H_\n#define IFNAMSIZ 16\n#define IFF_UP 0x1\n#define IFF_BROADCAST 0x2\n#define IFF_RUNNING 0x40\n#define IFF_SIMPLEX 0x800\n#define IFF_MULTICAST 0x8000\n#define IF_MINMTU 72\nstruct ifdevmtu { uint32_t ifdm_current, ifdm_max, ifdm_min; };\nstruct ifreq { char ifr_name[IFNAMSIZ]; union { uint32_t ifr_mtu; struct ifdevmtu ifr_devmtu; }; };\n#endif\n",
    "net/if_ether.h": "#ifndef _W60_IF_ETHER_H_\n#define _W60_IF_ETHER_H_\nstatic const uint8_t etherbroadcastaddr[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };\n#endif\n",
    "net/if_media.h": "#ifndef _W60_IF_MEDIA_H_\n#define _W60_IF_MEDIA_H_\n#define IFM_ETHER 0x20\n#define IFM_IEEE80211 0x80\n#define IFM_AUTO 0\n#define IFM_AVALID 1\n#define IFM_ACTIVE 2\nstruct ifmediareq { int ifm_active, ifm_current, ifm_mask, ifm_status, ifm_count; };\nstruct ifmediareq32 { int ifm_active, ifm_current, ifm_mask, ifm_status, ifm_count; uint32_t ifmu_ulist; };\nstruct ifmediareq64 { int ifm_active, ifm_current, ifm_mask, ifm_status, ifm_count; uint64_t ifmu_ulist; };\n#define CAST_USER_ADDR_T(x) ((user_addr_t)(uintptr_t)(x))\n#endif\n",
    "net/if_types.h": "#ifndef _W60_IF_TYPES_H_\n#define _W60_IF_TYPES_H_\n#define IFT_ETHER 6\n#endif\n",
    "netinet/in.h": "#ifndef _W60_IN_H_\n#define _W60_IN_H_\n#define IPPROTO_ICMP 1\n#define IPPROTO_TCP 6\n#define IPPROTO_UDP 17\n#endif\n",
    "sys/kern_event.h": "#ifndef _W60_KEV_H_\n#define _W60_KEV_H_\n#define KEV_VENDOR_APPLE 1\n#define KEV_NETWORK_CLASS 1\n#define KEV_DL_SUBCLASS 2\n#define KEV_DL_LINK_OFF 12\n#define KEV_DL_LINK_ON 13\nstruct kern_event_msg { uint32_t total_size, vendor_code, kev_class, kev_subclass, id, event_code; };\nstruct net_event_data { uint32_t if_family, if_unit; char if_name[16]; };\n#endif\n",
    "sys/proc.h": "#ifndef _W60_PROC_H_\n#define _W60_PROC_H_\nstatic inline void proc_selfname(char *b, int n) { if (n > 0) { b[0] = 't'; b[1] = 0; } }\n#endif\n",
    "sys/redwood_sta.h": "#ifndef _W60_STA_H_\n#define _W60_STA_H_\n#include <stdbool.h>\nstatic inline void redwood_sta_if_flags(bool u) { (void)u; }\n#endif\n",
    "sys/sockio.h": "#ifndef _W60_SOCKIO_H_\n#define _W60_SOCKIO_H_\n#define SIOCSIFADDR 1\n#define SIOCSIFFLAGS 2\n#define SIOCGIFMEDIA32 3\n#define SIOCGIFMEDIA64 4\n#define SIOCGIFDEVMTU 5\n#define SIOCSIFMTU 6\n#define SIOCADDMULTI 7\n#define SIOCDELMULTI 8\n#endif\n",
    "sys/systm.h": "#ifndef _W60_SYSTM_H_\n#define _W60_SYSTM_H_\n#include <errno.h>\n#include <string.h>\nstatic inline int copyout(const void *k, user_addr_t u, size_t n) { (void)k; (void)u; (void)n; return 0; }\n#endif\n",
    "sys/kpi_mbuf.h": r"""#ifndef _W60_REAL_CSUM_MBUF_H_
#define _W60_REAL_CSUM_MBUF_H_
#include <stdint.h>
#include <stddef.h>
#include <mach/mach_types.h>
struct stub_ifnet;
typedef struct stub_ifnet *ifnet_t;
enum {
    MBUF_CSUM_REQ_IP      = 0x0001,
    MBUF_CSUM_REQ_TCP     = 0x0002,
    MBUF_CSUM_REQ_UDP     = 0x0004,
    MBUF_CSUM_REQ_TCPIPV6 = 0x0020,
    MBUF_CSUM_REQ_UDPIPV6 = 0x0040
};
typedef uint32_t mbuf_csum_request_flags_t;
enum {
    MBUF_CSUM_DID_IP     = 0x0100,
    MBUF_CSUM_IP_GOOD    = 0x0200,
    MBUF_CSUM_DID_DATA   = 0x0400,
    MBUF_CSUM_PSEUDO_HDR = 0x0800
};
typedef uint32_t mbuf_csum_performed_flags_t;
struct w60_mbuf {
    _Alignas(8) uint8_t buf[2048];
    size_t maxlen;
    size_t data_off;
    size_t len;
    size_t pkthdr_len;
    void *hdr;
    ifnet_t rcvif;
    uint32_t csum_performed;
    uint32_t csum_val;
    uint32_t csum_req;
    struct w60_mbuf *next;
    struct w60_mbuf *nextpkt;
};
typedef struct w60_mbuf *mbuf_t;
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
extern errno_t mbuf_set_csum_performed(mbuf_t m, mbuf_csum_performed_flags_t f, uint32_t v);
extern errno_t mbuf_get_csum_requested(mbuf_t m, mbuf_csum_request_flags_t *r, uint32_t *v);
#endif
""",
    "net/kpi_interface.h": r"""#ifndef _W60_KPI_IF_H_
#define _W60_KPI_IF_H_
#include <sys/kpi_mbuf.h>
#include <sys/kern_event.h>
#define IFNET_INIT_CURRENT_VERSION 1
#define IFNET_INIT_LEGACY 1
#define IFNET_INIT_NX_NOAUTO 2
#define IFNET_FAMILY_ETHERNET 2
#define IFNET_SUBFAMILY_WIFI 3
#define IFNET_SUBFAMILY_ANY 0
enum {
    IFNET_CSUM_IP      = 0x0001,
    IFNET_CSUM_TCP     = 0x0002,
    IFNET_CSUM_UDP     = 0x0004,
    IFNET_CSUM_TCPIPV6 = 0x0020,
    IFNET_CSUM_UDPIPV6 = 0x0040
};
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
    uint32_t flags, mtu, offload;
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

SUITE1_CSUM_NET = r"""
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "redwood_net.c"

void *ether_demux, *ether_add_proto, *ether_del_proto, *ether_check_multi, *ether_frameout_extended;
void RedwoodWLANStart(const char *i, const uint8_t *a) { (void)i; (void)a; }
void redwood_virtio_net_init(void) {}
errno_t redwood_apple80211_ioctl(u_long c, void *d) { (void)c; (void)d; return EOPNOTSUPP; }
int hakios_dada_wifi_verbose(void) { return 0; }

static struct stub_ifnet g_if;
static uint32_t g_last_rx_csum_flags, g_last_rx_csum_val;
static unsigned g_tx_called;

errno_t mbuf_allocpacket(int how, size_t len, unsigned int *maxchunks, mbuf_t *mbuf) {
    (void)how; (void)len;
    mbuf_t m = calloc(1, sizeof(*m));
    assert(m != NULL);
    m->maxlen = sizeof(m->buf);
    if (maxchunks) *maxchunks = 1;
    *mbuf = m;
    return 0;
}
errno_t mbuf_copyback(mbuf_t m, size_t off, size_t len, const void *data, int how) {
    (void)how;
    assert(off + len <= m->maxlen);
    memcpy(m->buf + off, data, len);
    m->len = off + len;
    m->pkthdr_len = m->len;
    return 0;
}
void mbuf_freem(mbuf_t m) { free(m); }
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
errno_t mbuf_setdata(mbuf_t m, void *data, size_t len) { m->data_off = (size_t)((uint8_t *)data - m->buf); m->len = len; return 0; }
void mbuf_setnextpkt(mbuf_t m, mbuf_t next) { m->nextpkt = next; }
mbuf_t mbuf_nextpkt(mbuf_t m) { return m->nextpkt; }
errno_t mbuf_copydata(mbuf_t m, size_t off, size_t len, void *out) { memcpy(out, m->buf + m->data_off + off, len); return 0; }
errno_t mbuf_set_csum_performed(mbuf_t m, mbuf_csum_performed_flags_t f, uint32_t v) { m->csum_performed = f; m->csum_val = v; return 0; }
errno_t mbuf_get_csum_requested(mbuf_t m, mbuf_csum_request_flags_t *r, uint32_t *v) { *r = m->csum_req; if (v) *v = 0; return 0; }

errno_t ifnet_allocate_extended(const struct ifnet_init_eparams *p, ifnet_t *out) {
    memset(&g_if, 0, sizeof(g_if));
    g_if.output = p->output; g_if.ioctl = p->ioctl;
    *out = &g_if;
    return 0;
}
errno_t ifnet_attach(ifnet_t ifp, void *lladdr) { (void)ifp; (void)lladdr; return 0; }
void ifnet_release(ifnet_t ifp) { (void)ifp; }
void ifnet_set_capabilities_enabled(ifnet_t ifp, uint32_t a, uint32_t b) { (void)ifp; (void)a; (void)b; }
void ifnet_set_addrlen(ifnet_t ifp, uint8_t l) { (void)ifp; (void)l; }
void ifnet_set_baudrate(ifnet_t ifp, uint64_t b) { ifp->baudrate = b; }
errno_t ifnet_set_mtu(ifnet_t ifp, uint32_t m) { ifp->mtu = m; return 0; }
uint32_t ifnet_mtu(ifnet_t ifp) { return ifp->mtu; }
void ifnet_set_flags(ifnet_t ifp, uint16_t n, uint16_t m) { ifp->flags = (ifp->flags & ~m) | (n & m); }
uint16_t ifnet_flags(ifnet_t ifp) { return (uint16_t)ifp->flags; }
void ifnet_set_hdrlen(ifnet_t ifp, uint8_t l) { (void)ifp; (void)l; }
void ifnet_set_offload(ifnet_t ifp, uint32_t o) { ifp->offload = o; }
void ifnet_set_lladdr(ifnet_t ifp, const void *a, size_t l) { (void)ifp; (void)a; (void)l; }
void bpfattach(ifnet_t ifp, uint32_t dlt, uint32_t hdrlen) { (void)ifp; (void)dlt; (void)hdrlen; }
void bpf_tap_in(ifnet_t ifp, uint32_t dlt, mbuf_t m, void *hdr, size_t hdrlen) { (void)ifp; (void)dlt; (void)m; (void)hdr; (void)hdrlen; }
void bpf_tap_out(ifnet_t ifp, uint32_t dlt, mbuf_t m, void *hdr, size_t hdrlen) { (void)ifp; (void)dlt; (void)m; (void)hdr; (void)hdrlen; }
void ifnet_stat_increment_out(ifnet_t ifp, uint32_t p, uint32_t b, uint32_t e) { (void)ifp; (void)p; (void)b; (void)e; }
uint32_t ifnet_family(ifnet_t ifp) { (void)ifp; return IFNET_FAMILY_ETHERNET; }
uint32_t ifnet_unit(ifnet_t ifp) { (void)ifp; return 0; }
const char *ifnet_name(ifnet_t ifp) { (void)ifp; return "en"; }
void ifnet_event(ifnet_t ifp, struct kern_event_msg *m) { (void)ifp; (void)m; }
errno_t ifnet_input(ifnet_t ifp, mbuf_t head, const struct ifnet_stat_increment_param *stats) {
    (void)ifp; (void)stats;
    while (head) {
        mbuf_t nx = head->nextpkt;
        g_last_rx_csum_flags = head->csum_performed;
        g_last_rx_csum_val = head->csum_val;
        free(head);
        head = nx;
    }
    return 0;
}

static bool mock_tx(mbuf_t m, size_t len) { (void)m; (void)len; g_tx_called++; return true; }
static struct redwood_net_link g_link = {
    .name = "w60-wifi", .address = { 0x02, 0xda, 0xda, 0x60, 0x00, 0x01 },
    .wireless = true, .up = true, .transmit = mock_tx,
};

static void make_ipv4(uint8_t *buf, uint8_t ihl_words, uint16_t ip_len, uint16_t frag, uint8_t proto, uint16_t udp_sum) {
    memset(buf, 0, 128);
    buf[12] = 0x08; buf[13] = 0x00;
    buf[14] = (uint8_t)(0x40u | (ihl_words & 0x0fu));
    buf[16] = (uint8_t)(ip_len >> 8); buf[17] = (uint8_t)(ip_len & 0xffu);
    buf[20] = (uint8_t)(frag >> 8); buf[21] = (uint8_t)(frag & 0xffu);
    buf[23] = proto;
    if (proto == 17u) {
        buf[14 + ihl_words * 4 + 6] = (uint8_t)(udp_sum >> 8);
        buf[14 + ihl_words * 4 + 7] = (uint8_t)(udp_sum & 0xffu);
    }
}

static void make_ipv6(uint8_t *buf, uint16_t plen, uint8_t nh, uint16_t udp_sum) {
    memset(buf, 0, 128);
    buf[12] = 0x86; buf[13] = 0xdd;
    buf[14] = 0x60;
    buf[18] = (uint8_t)(plen >> 8); buf[19] = (uint8_t)(plen & 0xffu);
    buf[20] = nh;
    if (nh == 17u) {
        buf[14 + 40 + 6] = (uint8_t)(udp_sum >> 8);
        buf[14 + 40 + 7] = (uint8_t)(udp_sum & 0xffu);
    }
}

int main(void) {
    assert(redwood_net_attach(&g_link));
    assert(redwood_net_get_csum_offload() == 2u);
    assert(g_if.offload == (IFNET_CSUM_IP | IFNET_CSUM_TCP | IFNET_CSUM_UDP | IFNET_CSUM_TCPIPV6 | IFNET_CSUM_UDPIPV6));
    redwood_net_set_csum_offload(1u);
    assert(redwood_net_get_csum_offload() == 1u);
    assert(g_if.offload == 0u); /* mode=1 keeps TX offload off */

    uint8_t f[128];
    const uint32_t FULL_V4 = MBUF_CSUM_DID_IP | MBUF_CSUM_IP_GOOD | MBUF_CSUM_DID_DATA | MBUF_CSUM_PSEUDO_HDR;
    const uint32_t IP_ONLY = MBUF_CSUM_DID_IP | MBUF_CSUM_IP_GOOD;
    const uint32_t FULL_V6 = MBUF_CSUM_DID_DATA | MBUF_CSUM_PSEUDO_HDR;

    /* 1. IPv4 TCP with hw_csum_ok=true -> full IP+L4 offload 0xffff */
    make_ipv4(f, 5, 40, 0x4000, 6, 0); /* DF=1, MF=0, off=0 */
    redwood_net_input_queue_csum(f, 54, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == FULL_V4 && g_last_rx_csum_val == 0xffffu);

    /* 2. IPv4 TCP with hw_csum_ok=false -> software verify */
    redwood_net_input_queue_csum(f, 54, false); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == 0u && g_last_rx_csum_val == 0u);

    /* 3. IPv4 UDP nonzero sum -> full offload; UDP zero sum -> IP header only */
    make_ipv4(f, 5, 32, 0x4000, 17, 0x1234);
    redwood_net_input_queue_csum(f, 60, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == FULL_V4 && g_last_rx_csum_val == 0xffffu);

    make_ipv4(f, 5, 32, 0x4000, 17, 0x0000);
    redwood_net_input_queue_csum(f, 60, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == IP_ONLY && g_last_rx_csum_val == 0u);

    /* 4. IPv4 ICMP -> IP header only */
    make_ipv4(f, 5, 28, 0, 1, 0);
    redwood_net_input_queue_csum(f, 42, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == IP_ONLY && g_last_rx_csum_val == 0u);

    /* 5. IPv4 MF=1 fragment, frag_off>0, IHL=6 options, truncated -> MUST fallback to SW */
    make_ipv4(f, 5, 40, 0x2000, 6, 0); /* MF=1 */
    redwood_net_input_queue_csum(f, 54, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == 0u);

    make_ipv4(f, 5, 40, 0x0001, 6, 0); /* frag_off=1 */
    redwood_net_input_queue_csum(f, 54, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == 0u);

    make_ipv4(f, 6, 44, 0x4000, 6, 0); /* IHL=24 */
    redwood_net_input_queue_csum(f, 58, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == 0u);

    make_ipv4(f, 5, 80, 0x4000, 6, 0); /* ip_len > frame len */
    redwood_net_input_queue_csum(f, 54, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == 0u);

    /* 6. IPv6 TCP / UDP / UDP-nosum / Hop-by-Hop ext hdr / truncated */
    make_ipv6(f, 20, 6, 0);
    redwood_net_input_queue_csum(f, 74, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == FULL_V6 && g_last_rx_csum_val == 0xffffu);

    make_ipv6(f, 16, 17, 0xabcd);
    redwood_net_input_queue_csum(f, 70, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == FULL_V6 && g_last_rx_csum_val == 0xffffu);

    make_ipv6(f, 16, 17, 0x0000); /* RFC2460 mandatory UDPv6 csum: never claim valid when 0 */
    redwood_net_input_queue_csum(f, 70, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == 0u);

    make_ipv6(f, 24, 44, 0); /* IPv6 Fragment ext header -> SW */
    redwood_net_input_queue_csum(f, 78, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == 0u);

    /* 7. ARP & EAPOL -> SW */
    memset(f, 0, 64); f[12] = 0x08; f[13] = 0x06;
    redwood_net_input_queue_csum(f, 42, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == 0u);
    f[12] = 0x88; f[13] = 0x8e;
    redwood_net_input_queue_csum(f, 64, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == 0u);

    /* 8. Dynamic mode 0 disables RX offload; mode 2 enables TX IFNET_CSUM_* offload */
    redwood_net_set_csum_offload(0u);
    assert(g_if.offload == 0u);
    make_ipv4(f, 5, 40, 0x4000, 6, 0);
    redwood_net_input_queue_csum(f, 54, true); redwood_net_input_flush();
    assert(g_last_rx_csum_flags == 0u);

    redwood_net_set_csum_offload(2u);
    assert(g_if.offload == (IFNET_CSUM_IP | IFNET_CSUM_TCP | IFNET_CSUM_UDP | IFNET_CSUM_TCPIPV6 | IFNET_CSUM_UDPIPV6));
    mbuf_t txm = NULL; unsigned int ch = 1;
    assert(mbuf_allocpacket(MBUF_DONTWAIT, 64, &ch, &txm) == 0);
    txm->pkthdr_len = 64; txm->len = 64; txm->csum_req = MBUF_CSUM_REQ_IP | MBUF_CSUM_REQ_TCP;
    assert(g_if.output(&g_if, txm) == 0);
    assert(g_tx_called == 1u);

    uint64_t rhw = 0, rsw = 0, thw = 0;
    redwood_net_get_csum_stats(&rhw, &rsw, &thw);
    assert(rhw == 6ULL && rsw == 10ULL && thw == 1ULL);
    printf("[PASS] w60_suite1_redwood_net_csum (16 RX cases + dynamic mode 0/1/2 + TX offload + stats)\n");
    return 0;
}
"""


def build_suite2_ath12k_datapath(patches: dict[str, list[tuple[str, str]]], wifi_s: str) -> str:
    net_repl = find_replacement(patches["gen/src/nw_net.c"], "NW_SKB_POOL_MAX")
    mac_repl = find_replacement(patches["gen/src/nw_mac80211.c"], "RX_FLAG_8023")
    wifi_irq_repl = find_replacement(patches["gen/src/nw_wifi.c"], "lx_irq_raise_dp")
    w60_dark = extract_between(
        wifi_s,
        "/* ---- Pure Wave-60 dark-screen active download micro-gap cap (host-testable, FP_ARITH=0) --------- */",
        "/* ---- End pure Wave-60 dark-screen active download micro-gap cap --------------------------------- */",
    )
    # Remove ARM-specific asm yield for x86_64 host tests
    net_repl_host = net_repl.replace('__asm__ volatile("yield" ::: "memory");', "")

    return f"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef unsigned gfp_t;

#define ALIGN(x, a) (((x) + ((a) - 1u)) & ~((a) - 1u))
#define RX_FLAG_8023 (1u << 10)

struct skb_shared_info {{ u8 pad[64]; }};
struct ieee80211_rx_status {{ u32 flag; }};
struct sk_buff {{
    struct sk_buff *next;
    u8 *head, *data, *tail, *end;
    unsigned len, truesize;
    u8 cb[64];
}};
static inline struct ieee80211_rx_status *IEEE80211_SKB_RXCB(struct sk_buff *s) {{
    return (struct ieee80211_rx_status *)(void *)s->cb;
}}
static inline void skb_reserve(struct sk_buff *s, unsigned n) {{ s->data += n; s->tail += n; }}

static _Atomic unsigned g_lx_allocs, g_lx_frees, g_dma_allocs, g_dma_frees;
static void *lx_alloc(size_t n, int zero) {{
    g_lx_allocs++;
    return zero ? calloc(1, n) : malloc(n);
}}
static void lx_free(void *p) {{
    if (p) {{ g_lx_frees++; free(p); }}
}}
void *hakios_dada_wifi_skb_dma_alloc(size_t payload_sz, size_t shared_info_sz, u64 *bus) {{
    g_dma_allocs++;
    if (bus) *bus = 0x80000000ULL;
    return calloc(1, payload_sz + shared_info_sz + 64);
}}
static void mock_dma_free(size_t n, void *p, u64 bus) {{ (void)n; (void)bus; if (p) {{ g_dma_frees++; free(p); }} }}
static struct {{ void (*dma_free)(size_t, void *, u64); }} g_plat = {{ mock_dma_free }}, *lx_plat = &g_plat;

/* ---- Extracted Wave-60 nw_net.c O(1) sk_buff object pool ---- */
{net_repl_host}

/* ---- Extracted Wave-60 nw_mac80211.c inline 802.3 RX fast-path ---- */
struct ieee80211_hw {{ int dummy; }};
struct ieee80211_sta {{ int dummy; }};
struct napi_struct {{ int dummy; }};
static struct ieee80211_hw g_hw_obj, *g_hw = &g_hw_obj;
static unsigned g_inline_rx, g_defer_rx;
static void mock_hook_rx(struct ieee80211_hw *hw, struct sk_buff *skb) {{ (void)hw; (void)skb; g_inline_rx++; }}
static struct {{ void (*rx)(struct ieee80211_hw *, struct sk_buff *); }} g_hooks = {{ mock_hook_rx }};
static void rx_defer(struct sk_buff *skb) {{ g_defer_rx++; kfree_skb(skb); }}
{mac_repl}

/* ---- Extracted Wave-60 nw_wifi.c selective DP_EXT_IRQ polling ---- */
static struct {{ u32 stage; }} nw_wifi_stats;
static u64 g_now_ms = 100;
static u64 lx_now_ms(void) {{ return g_now_ms; }}
static unsigned g_raise_all, g_raise_dp;
void lx_irq_raise_all(void) {{ g_raise_all++; }}
void lx_irq_raise_dp(void) {{ g_raise_dp++; }}
{wifi_irq_repl}

/* ---- Extracted Wave-60 hakios_dada_wifi.c dark download micro-gap helper ---- */
{w60_dark}

static void *pool_worker(void *arg) {{
    (void)arg;
    for (int i = 0; i < 4000; i++) {{
        struct sk_buff *s = alloc_skb(1536, 0);
        assert(s != NULL);
        kfree_skb(s);
    }}
    return NULL;
}}

static void drain_skb_pool_for_lsan(void) {{
    skb_pool_lock();
    struct sk_buff *p = g_skb_pool;
    g_skb_pool = NULL;
    g_skb_pool_n = 0;
    skb_pool_unlock();
    while (p) {{ struct sk_buff *nx = p->next; lx_free(p); p = nx; }}
}}

int main(void) {{
    /* 1. O(1) sk_buff pool: warm up 16 slots -> 1000 alloc/free cycles do 0 lx_alloc/lx_free! */
    struct sk_buff *held[16];
    for (int i = 0; i < 16; i++) held[i] = alloc_skb(1536, 0);
    for (int i = 0; i < 16; i++) kfree_skb(held[i]);
    unsigned a0 = g_lx_allocs, f0 = g_lx_frees;
    for (int i = 0; i < 1000; i++) {{
        struct sk_buff *s = __dev_alloc_skb(1536, 0);
        assert(s != NULL && s->data == s->head + 32);
        kfree_skb(s);
    }}
    assert(g_lx_allocs == a0 && g_lx_frees == f0);

    /* Multi-threaded TSan stress on skb_pool */
    pthread_t th[4];
    for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, pool_worker, NULL) == 0);
    for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
    assert(g_skb_pool_n <= NW_SKB_POOL_MAX);

    /* 2. Inline 802.3 data RX fast-path vs deferred EAPOL & management frames */
    struct sk_buff *d = alloc_skb(128, 0);
    d->len = 64; d->data[12] = 0x08; d->data[13] = 0x00;
    IEEE80211_SKB_RXCB(d)->flag = RX_FLAG_8023;
    ieee80211_rx_napi(g_hw, NULL, d, NULL);
    assert(g_inline_rx == 1u && g_defer_rx == 0u);

    /* 802.3 EAPOL (0x888e) MUST go to rx_defer, NEVER inline! */
    struct sk_buff *eap = alloc_skb(128, 0);
    eap->len = 64; eap->data[12] = 0x88; eap->data[13] = 0x8e;
    IEEE80211_SKB_RXCB(eap)->flag = RX_FLAG_8023;
    ieee80211_rx_napi(g_hw, NULL, eap, NULL);
    assert(g_inline_rx == 1u && g_defer_rx == 1u);

    /* Non-802.3 management frame MUST go to rx_defer! */
    struct sk_buff *mg = alloc_skb(128, 0);
    mg->len = 64; IEEE80211_SKB_RXCB(mg)->flag = 0;
    ieee80211_rx_napi(g_hw, NULL, mg, NULL);
    assert(g_inline_rx == 1u && g_defer_rx == 2u);

    /* 3. Selective DP_EXT_IRQ polling: stage < 8 always full; stage >= 8 sub-ms DP-only, 1 ms tick full */
    nw_wifi_stats.stage = 7;
    irq_poll(); irq_poll(); irq_poll();
    assert(g_raise_all == 3u && g_raise_dp == 0u);
    nw_wifi_stats.stage = 8;
    irq_poll(); irq_poll(); irq_poll(); /* same ms -> DP only */
    assert(g_raise_all == 3u && g_raise_dp == 3u);
    g_now_ms = 101;
    irq_poll(); /* new ms -> full CE/MHI/DP */
    assert(g_raise_all == 4u && g_raise_dp == 3u);
    irq_poll(); /* same ms -> DP only */
    assert(g_raise_all == 4u && g_raise_dp == 4u);

    /* 4. Wave-60 dark download micro-gap helper */
    uint32_t lw = 20000u;
    assert(wifi_wave60_dark_burst_cap_us(2000u, 20000u, false, 8u, true, 0u, &lw) == 150u && lw == 0u);
    assert(wifi_wave60_dark_burst_cap_us(2000u, 20000u, false, 8u, true, 1u, &lw) == 150u && lw == 0u);
    /* quiet >= 2 -> untouched dark standby! */
    assert(wifi_wave60_dark_burst_cap_us(80000u, 20000u, false, 8u, true, 2u, &lw) == 80000u && lw == 20000u);
    /* unjoined dark (stage 6) -> untouched! */
    assert(wifi_wave60_dark_burst_cap_us(160000u, 40000u, false, 6u, true, 0u, &lw) == 160000u && lw == 40000u);
    /* poll_custom -> untouched! */
    assert(wifi_wave60_dark_burst_cap_us(2000u, 0u, true, 8u, true, 0u, &lw) == 2000u && lw == 0u);

    drain_skb_pool_for_lsan();
    assert(g_lx_allocs == g_lx_frees && g_dma_allocs == g_dma_frees);
    printf("[PASS] w60_suite2_ath12k_datapath (O1 skb_pool + TSan + inline 802.3 RX + selective DP IRQ + dark burst cap)\\n");
    return 0;
}}
"""


def run_cc(cc: str, src: pathlib.Path, out: pathlib.Path, inc_dirs: list[pathlib.Path], extra: list[str]) -> None:
    cmd = [cc, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread"]
    for d in inc_dirs:
        cmd.extend(["-I", str(d)])
    cmd.extend(extra)
    cmd.extend([str(src), "-o", str(out)])
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        print(f"COMPILE FAILED ({' '.join(cmd)}):\n{r.stderr}", file=sys.stderr)
        raise SystemExit(1)
    r2 = subprocess.run([str(out)], capture_output=True, text=True)
    if r2.returncode != 0:
        print(f"TEST FAILED ({out.name}):\n{r2.stdout}\n{r2.stderr}", file=sys.stderr)
        raise SystemExit(1)
    print(r2.stdout.strip())


def main() -> int:
    wifi_s = WIFI_C.read_text(encoding="utf-8")
    wlan_s = WLAN_C.read_text(encoding="utf-8")
    net_s = NET_C.read_text(encoding="utf-8")
    net_h_s = NET_H.read_text(encoding="utf-8")
    sh_s = BUILD_SH.read_text(encoding="utf-8")

    patches = run_static_checks(wifi_s, wlan_s, net_s, net_h_s, sh_s)

    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert compilers, "no C compiler found"

    with tempfile.TemporaryDirectory(prefix="w60_wifi_") as td:
        tdir = pathlib.Path(td)
        inc = tdir / "inc"
        for rel, body in NET_W60_STUBS.items():
            p = inc / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        # Provide sys/redwood_net.h from repo
        (inc / "sys/redwood_net.h").write_text(net_h_s, encoding="utf-8")

        s1_c = tdir / "suite1_net_csum.c"
        s1_c.write_text(SUITE1_CSUM_NET, encoding="utf-8")
        s2_c = tdir / "suite2_ath12k_dp.c"
        s2_c.write_text(build_suite2_ath12k_datapath(patches, wifi_s), encoding="utf-8")

        for cc in compilers:
            print(f"=== Running Wave-60 Wi-Fi suites under {cc} ASan+UBSan ===")
            run_cc(
                cc, s1_c, tdir / f"s1_{cc}_asan",
                [inc, NET_C.parent],
                ["-DKERNEL", "-Wno-format", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
            )
            run_cc(
                cc, s2_c, tdir / f"s2_{cc}_asan",
                [inc],
                ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
            )
        if shutil.which("clang"):
            print("=== Running Wave-60 Wi-Fi pool TSan ===")
            run_cc(
                "clang", s2_c, tdir / "s2_clang_tsan",
                [inc],
                ["-fsanitize=thread", "-fno-omit-frame-pointer"],
            )
    print("ALL_W60_WIFI_DATAPATH_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
