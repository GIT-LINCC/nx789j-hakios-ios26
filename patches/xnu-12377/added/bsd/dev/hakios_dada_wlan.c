/*
 * dada's Wi-Fi for iOS: en0 and the station boundary on top of the ath12k driver (dadawifi=4, hakios_dada_wifi.c).
 *
 * The parts iOS talks to are redwood's: en0 is made by bsd/dev/redwood_net.c, wifid finds it through the registry
 * entries of iokit/Kernel/RedwoodWLAN.cpp, its Apple80211 requests are answered in bsd/dev/redwood_apple80211.c
 * from the station boundary (sys/redwood_sta.h), whose thread is bsd/dev/redwood_sta.c. What is here is the link
 * behind en0 and the station's operations, done with the driver object's station interface (Ath12kWifi's
 * include/nw_abi.h: nw_wifi_scan, nw_wifi_connect, nw_wifi_tx, ...), whose calls only queue a request; the work, and
 * the events that tell its end, happen on the driver's thread (driver() in hakios_dada_wifi.c, nw_wifi_step()).
 *
 *   early      hakios_dada_wlan_early(), at kernel start: en0 is made now, link down, because iOS's Wi-Fi side
 *              looks for the interface and its registry entry once, when it starts, long before the chip's firmware
 *              is up (two minutes into the boot, after Bluetooth and the cold-boot calibration).
 *   address    the interface's and the radio's: boot-arg wifi_mac, else the phone's own (wlan_mac.bin in the small
 *              image's fw/, Android's /mnt/vendor/persist/wlan/wlan_mac.bin), else a made-up local one. The driver
 *              is given the same (plat_fw_get answers wlan_mac.bin with it; mk-ath12k.sh 13 makes the driver use it).
 *   events     hakios_dada_wlan_events(), before the driver starts: scan done, join done, link lost, frames in.
 *              They come on the driver's thread and must not sleep: they set a flag (the station polls it), pass a frame.
 *   station    hakios_dada_wlan_poll(), from the driver's loop: once its interface is up (stage 4) the station
 *              operations are attached, which tells iOS that the radio is on.
 */
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/kpi_mbuf.h>
#include <sys/redwood_net.h>
#include <sys/redwood_sta.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

#define say(...) redwood_tl("dwlan: " __VA_ARGS__)
extern void redwood_tl(const char *format, ...) __printflike(1, 2);
extern const uint8_t *redwood_image_file(const char *dir, const char *name, uint64_t *size, int *disk_out);
extern bool redwood_wifi_radio_address(uint8_t *address);

/* the driver object's station interface (Ath12kWifi include/nw_abi.h; by hand, plain C) -- weak, as in hakios_dada_wifi.c */
struct nw_bss_info {
	uint8_t bssid[6]; uint8_t ssid_len; uint8_t ssid[32];
	uint32_t freq_mhz; int8_t signal_dbm; uint16_t caps, beacon_int; uint32_t age_ms;
	uint16_t ie_len; uint8_t ie[384];
};
enum { NW_STA_OFF, NW_STA_IDLE, NW_STA_SCANNING, NW_STA_AUTH, NW_STA_ASSOC, NW_STA_KEYS, NW_STA_UP };
enum { NW_RES_OK = 0, NW_RES_NOT_FOUND = 1, NW_RES_TIMEOUT = 2, NW_RES_REJECTED = 3, NW_RES_BAD_KEY = 4, NW_RES_UNSUPPORTED = 5,
       NW_RES_FAILED = 6 };
struct nw_wifi_status {
	uint32_t state; int32_t result; uint8_t bssid[6]; uint8_t ssid_len; uint8_t ssid[32]; uint32_t freq_mhz; int8_t signal_dbm;
	uint8_t mac[6]; uint32_t channels;
};
struct nw_wifi_events {
	void (*scan_done)(void);
	void (*connect_done)(int result);
	void (*link_lost)(int reason);
	void (*rx)(const uint8_t *eth, size_t len);
};
struct nw_wifi_stats { uint32_t stage, scans, frames, beacons, bss_seen; int last_err; };
extern struct nw_wifi_stats nw_wifi_stats __attribute__((weak));
extern void nw_wifi_set_events(const struct nw_wifi_events *ev) __attribute__((weak));
extern int nw_wifi_scan(const uint8_t *ssid, size_t len) __attribute__((weak));
extern int nw_wifi_bss_count(void) __attribute__((weak));
extern int nw_wifi_bss_get(int i, struct nw_bss_info *out) __attribute__((weak));
extern int nw_wifi_connect(const uint8_t *ssid, size_t len, const uint8_t *bssid, const char *pass, size_t plen) __attribute__((weak));
extern void nw_wifi_disconnect(void) __attribute__((weak));
extern int nw_wifi_tx(const uint8_t *eth, size_t len) __attribute__((weak));
extern void nw_wifi_status_get(struct nw_wifi_status *st) __attribute__((weak));

extern void hakios_dada_wifi_wake_tx(void) __attribute__((weak));

static uint8_t wlan_address[6];
static bool wlan_have_address, wlan_early_done, wlan_station_up;

static inline void
wlan_wake_driver(void)
{
	if (hakios_dada_wifi_wake_tx != NULL) {
		hakios_dada_wifi_wake_tx();
	}
}

static void
ms(uint32_t n)
{
	delay_for_interval(n, NSEC_PER_MSEC);
}

/* ---- the address ---- */

static int
hexval(uint8_t c)
{
	return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* Android's wlan_mac.bin: lines "Intf0MacAddress=001122334455"; the first interface's */
static bool
address_from_file(uint8_t *a)
{
	uint64_t size = 0;
	const uint8_t *d = redwood_image_file("fw", "wlan_mac.bin", &size, NULL);
	uint64_t at = 0;
	unsigned k = 0;

	if (a == NULL || d == NULL || size == 0) {
		return false;
	}
	while (at < size && d[at] != '=') {
		at++;
	}
	if (at >= size) {
		return false;
	}
	for (at++; at < size && k < 12; at++) {
		int v = hexval(d[at]);

		if (v < 0) {
			break;
		}
		a[k / 2] = (uint8_t)((k & 1) ? (a[k / 2] << 4 | v) : v);
		k++;
	}
	return k == 12 && !(a[0] & 1) && (a[0] | a[1] | a[2] | a[3] | a[4] | a[5]) != 0;
}

/* en0's and the radio's address, the same: decided once */
bool
hakios_dada_wlan_address(uint8_t *address)
{
	if (address == NULL) {
		return false;
	}
	if (!__atomic_load_n(&wlan_have_address, __ATOMIC_ACQUIRE)) {
		uint8_t tmp[6];

		if (redwood_wifi_radio_address(tmp)) {
			say("the radio's address: given (wifi_mac)\n");
		} else if (address_from_file(tmp)) {
			say("the radio's address: the phone's own (wlan_mac.bin)\n");
		} else {
			static const uint8_t made[6] = { 0x02, 0xda, 0xda, 0x00, 0x00, 0x01 };

			memcpy(tmp, made, 6);
			say("the radio's address: none known, a local one is made (wifi_mac= gives one)\n");
		}
		memcpy(wlan_address, tmp, 6);
		__atomic_store_n(&wlan_have_address, true, __ATOMIC_RELEASE);
	}
	memcpy(address, wlan_address, 6);
	return true;
}

/* ---- Pure Wave-1 L2/L3 control-frame classifier & atomic diag budget (host-testable, FP_ARITH=0) */
static inline bool
wlan_is_ctrl_l2_frame(const uint8_t *eth, size_t len)
{
	uint16_t etype;

	if (eth == NULL || len < 14) {
		return false;
	}
	etype = (uint16_t)((uint16_t)eth[12] << 8 | eth[13]);
	if (etype == 0x888eu || etype == 0x0806u) {
		return true;    /* EAPOL 4-way/GTK handshake or ARP */
	}
	if (etype == 0x0800u && len >= 14 + 20 + 8) {
		size_t ihl = (size_t)(eth[14] & 0x0fu) * 4u;
		if (ihl >= 20u && eth[23] == 17u && len >= 14u + ihl + 8u) {
			const uint8_t *udp = eth + 14u + ihl;
			uint16_t sp = (uint16_t)((uint16_t)udp[0] << 8 | udp[1]);
			uint16_t dp = (uint16_t)((uint16_t)udp[2] << 8 | udp[3]);
			if ((sp == 68u && dp == 67u) || (sp == 67u && dp == 68u)) {
				return true;    /* DHCPv4 */
			}
		}
		return false;
	}
	if (etype == 0x86ddu && len >= 14u + 40u) {
		uint8_t nh = eth[14u + 6u];
		if (nh == 58u && len >= 14u + 40u + 4u) {
			uint8_t icmp6_type = eth[14u + 40u];
			/* ICMPv6 NDP: RS(133), RA(134), NS(135), NA(136), Redirect(137) */
			if (icmp6_type >= 133u && icmp6_type <= 137u) {
				return true;
			}
		} else if (nh == 17u && len >= 14u + 40u + 8u) {
			const uint8_t *udp = eth + 14u + 40u;
			uint16_t sp = (uint16_t)((uint16_t)udp[0] << 8 | udp[1]);
			uint16_t dp = (uint16_t)((uint16_t)udp[2] << 8 | udp[3]);
			if ((sp == 546u && dp == 547u) || (sp == 547u && dp == 546u)) {
				return true;    /* DHCPv6 */
			}
		}
	}
	return false;
}

static inline bool
wlan_try_consume_pkt_log(volatile unsigned *budget)
{
	unsigned cur = __atomic_load_n(budget, __ATOMIC_RELAXED);

	while (cur != 0u) {
		if (__atomic_compare_exchange_n(budget, &cur, cur - 1u, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
			return true;
		}
	}
	return false;
}
/* ---- End pure Wave-1 L2/L3 control-frame classifier & atomic diag budget ------------------------ */

/* ---- the link behind en0 ---- */

static uint8_t tx_frame[REDWOOD_NET_FRAME_MAX];
static uint64_t tx_frames, tx_dropped, rx_frames;
static volatile unsigned pkt_log_left;

static void
log_l2_diag(const char *dir, const uint8_t *eth, size_t len)
{
	uint16_t etype;

	if (eth == NULL || __atomic_load_n(&pkt_log_left, __ATOMIC_RELAXED) == 0u || len < 14) {
		return;
	}
	etype = (uint16_t)((uint16_t)eth[12] << 8 | eth[13]);
	if (etype == 0x0806 && len >= 42) {
		uint16_t op = (uint16_t)((uint16_t)eth[20] << 8 | eth[21]);

		if (wlan_try_consume_pkt_log(&pkt_log_left)) {
			say("%s arp op=%u %u.%u.%u.%u -> %u.%u.%u.%u\n", dir, op,
			    eth[28], eth[29], eth[30], eth[31], eth[38], eth[39], eth[40], eth[41]);
		}
	} else if (etype == 0x0800 && len >= 34 + 8 + 240 && eth[23] == 17) {
		size_t ihl = (size_t)(eth[14] & 0x0f) * 4;

		if (ihl >= 20 && len >= 14 + ihl + 8 + 240) {
			const uint8_t *udp = eth + 14 + ihl;
			uint16_t sp = (uint16_t)((uint16_t)udp[0] << 8 | udp[1]);
			uint16_t dp = (uint16_t)((uint16_t)udp[2] << 8 | udp[3]);

			if ((sp == 68 && dp == 67) || (sp == 67 && dp == 68)) {
				const uint8_t *bootp = udp + 8;
				uint32_t xid = (uint32_t)bootp[4] << 24 | (uint32_t)bootp[5] << 16 |
				    (uint32_t)bootp[6] << 8 | bootp[7];
				uint8_t msg_type = 0;

				if (len >= 14 + ihl + 8 + 243 && bootp[236] == 99 && bootp[237] == 130 &&
				    bootp[238] == 83 && bootp[239] == 99) {
					size_t opt = 240, max_opt = len - (14 + ihl + 8);

					while (opt < max_opt && bootp[opt] != 255) {
						if (bootp[opt] == 0) {
							opt++;
							continue;
						}
						if (opt + 2 > max_opt) {
							break;
						}
						size_t olen = bootp[opt + 1];
						if (olen > max_opt - (opt + 2)) {
							break;
						}
						if (bootp[opt] == 53 && olen >= 1) {
							msg_type = bootp[opt + 2];
							break;
						}
						opt += 2 + olen;
					}
				}
				if (wlan_try_consume_pkt_log(&pkt_log_left)) {
					say("%s dhcp type=%u xid=%#x yiaddr=%u.%u.%u.%u\n", dir, msg_type, xid,
					    bootp[16], bootp[17], bootp[18], bootp[19]);
				}
			}
		}
	} else if (etype == 0x86dd && len >= 14 + 40 + 4 && eth[14 + 6] == 58) {
		uint8_t icmp6_type = eth[14 + 40];
		if ((icmp6_type == 133u || icmp6_type == 134u) && wlan_try_consume_pkt_log(&pkt_log_left)) {
			say("%s icmpv6 %s (type=%u len=%zu)\n", dir, icmp6_type == 133u ? "rs" : "ra", icmp6_type, len);
		}
	}
}

static bool
link_transmit(mbuf_t packet, size_t length)
{
	if (packet == NULL || length < 14 || length > sizeof(tx_frame) || nw_wifi_tx == NULL ||
	    mbuf_copydata(packet, 0, length, tx_frame) != 0) {
		__atomic_fetch_add(&tx_dropped, 1ULL, __ATOMIC_RELAXED);
		return false;
	}
	if (nw_wifi_tx(tx_frame, length) != 0) {
		__atomic_fetch_add(&tx_dropped, 1ULL, __ATOMIC_RELAXED);
		return false;
	}
	wlan_wake_driver();
	__atomic_fetch_add(&tx_frames, 1ULL, __ATOMIC_RELAXED);
	log_l2_diag("tx", tx_frame, length);
	return true;
}

static struct redwood_net_link wlan_link = {
	.name = "the phone's radio (ath12k, peach)",
	.wireless = true,
	.up = false,
	.transmit = link_transmit,
};

/* at kernel start (hakios_dada_wifi_init with dadawifi=4): en0 is there before iOS's Wi-Fi side looks */
void
hakios_dada_wlan_early(void)
{
	if (wlan_early_done || nw_wifi_tx == NULL) {
		return;
	}
	wlan_early_done = true;
	(void)hakios_dada_wlan_address(wlan_link.address);
	say("en0 %s\n", redwood_net_attach(&wlan_link) ? "made, the radio behind it (link down until a network is joined)" :
	    "NOT MADE: there is another link behind en0");
}

/* ---- the driver's events (on its thread: no sleeping) ---- */

static volatile int ev_scan_done, ev_unsolicited_scan, ev_join_done, ev_join_result;
static volatile uint64_t last_air_scan_ms, link_up_ms;
static volatile bool vdev_dirty;
static bool disconnecting_expected;
static volatile uint32_t disconnect_count, link_loss_count;

static uint64_t
cont_ms(void)
{
	uint64_t ns = 0;

	absolutetime_to_nanoseconds(mach_continuous_time(), &ns);
	return ns / 1000000ULL;
}

static void
ev_scan(void)
{
	__atomic_store_n(&last_air_scan_ms, cont_ms(), __ATOMIC_RELEASE);
	__atomic_store_n(&vdev_dirty, false, __ATOMIC_RELEASE);
	__atomic_store_n(&ev_unsolicited_scan, 1, __ATOMIC_RELEASE);
	__atomic_store_n(&ev_scan_done, 1, __ATOMIC_RELEASE);
}

static void
ev_join(int result)
{
	__atomic_store_n(&ev_join_result, result, __ATOMIC_RELEASE);
	if (result == NW_RES_OK) {
		__atomic_store_n(&link_up_ms, cont_ms(), __ATOMIC_RELEASE);
		__atomic_store_n(&pkt_log_left, 20u, __ATOMIC_RELEASE);
		if (!redwood_sta_busy()) {
			redwood_net_link_state(true);
		}
	} else {
		__atomic_store_n(&link_up_ms, 0ULL, __ATOMIC_RELEASE);
		__atomic_store_n(&last_air_scan_ms, 0ULL, __ATOMIC_RELEASE);
		__atomic_store_n(&vdev_dirty, true, __ATOMIC_RELEASE);
		redwood_net_link_state(false);
	}
	__atomic_store_n(&ev_join_done, 1, __ATOMIC_RELEASE);
}

static void
ev_lost(int reason)
{
	__atomic_store_n(&link_up_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&last_air_scan_ms, 0ULL, __ATOMIC_RELEASE);   /* force fresh air scan on immediate reconnect after drop */
	__atomic_store_n(&vdev_dirty, true, __ATOMIC_RELEASE);
	redwood_net_link_state(false);
	if (__atomic_load_n(&disconnecting_expected, __ATOMIC_ACQUIRE)) {
		say("disconnect confirmed (%d)\n", reason);
		return;
	}
	uint32_t losses = __atomic_add_fetch(&link_loss_count, 1u, __ATOMIC_RELAXED);
	say("the network is lost (%d, losses=%u)\n", reason, losses);
	redwood_sta_lost(ECONNRESET);
}

static void
ev_rx(const uint8_t *eth, size_t len)
{
	if (eth == NULL || len < 14) {
		return;
	}
	__atomic_fetch_add(&rx_frames, 1ULL, __ATOMIC_RELAXED);
	log_l2_diag("rx", eth, len);
	redwood_net_input_queue(eth, len);
	if (wlan_is_ctrl_l2_frame(eth, len)) {
		/* Flush EAPOL/ARP/DHCPv4/ICMPv6-RA/NDP/DHCPv6 immediately so control plane never waits for batching */
		redwood_net_input_flush();
	}
}

static const struct nw_wifi_events wlan_events = { ev_scan, ev_join, ev_lost, ev_rx };

void
hakios_dada_wlan_events(void)
{
	if (nw_wifi_set_events != NULL) {
		nw_wifi_set_events(&wlan_events);
	}
}

/* ---- the station's operations (on redwood_sta.c's thread: they may wait) ---- */

/* wait for a flag an event sets, at most ms milliseconds: true when it was set */
static bool
wait_flag(volatile int *flag, uint32_t most)
{
	for (uint32_t waited = 0; __atomic_load_n(flag, __ATOMIC_ACQUIRE) == 0 && waited < most; waited += 20) {
		ms(20);
	}
	return __atomic_load_n(flag, __ATOMIC_ACQUIRE) != 0;
}

/* Drain any active/in-progress association cleanly to IDLE so subsequent scans/rejoins never stall. */
static void
sta_drain_disconnect(const char *why)
{
	struct nw_wifi_status cur;

	__atomic_store_n(&link_up_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&last_air_scan_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&vdev_dirty, true, __ATOMIC_RELEASE);
	redwood_net_link_state(false);
	if (nw_wifi_disconnect == NULL) {
		return;
	}
	__atomic_store_n(&disconnecting_expected, true, __ATOMIC_RELEASE);
	__atomic_fetch_add(&disconnect_count, 1u, __ATOMIC_RELAXED);
	nw_wifi_disconnect();
	wlan_wake_driver();
	if (nw_wifi_status_get != NULL) {
		bzero(&cur, sizeof(cur));
		for (unsigned waited = 0; waited < 1500; waited += 20) {
			nw_wifi_status_get(&cur);
			if (cur.state < NW_STA_AUTH) {
				break;
			}
			ms(20);
		}
		if (cur.state >= NW_STA_AUTH) {
			say("%s: disconnect drain timed out in state %u\n", why, cur.state);
		}
	}
	__atomic_store_n(&disconnecting_expected, false, __ATOMIC_RELEASE);
}

static int
sta_power(bool on)
{
	if (!on) {
		sta_drain_disconnect("power off");
	} else {
		__atomic_store_n(&last_air_scan_ms, 0ULL, __ATOMIC_RELEASE);   /* ensure fresh scan immediately after radio power-on */
	}
	return 0;
}

/* ---- Pure Wi-Fi scan coalescing window (host-testable, FP_ARITH=0) ------------------------------ */
static inline uint32_t
wlan_unjoined_scan_coalesce_ms(bool dark, uint32_t dark_override_ms)
{
	if (!dark) {
		return 4500u;           /* bright screen: exact legacy 4.5 s full-scan coalescing */
	}
	if (dark_override_ms == 0u) {
		return 4500u;           /* sysctl=0 restores legacy 4.5 s behavior even when dark */
	}
	if (dark_override_ms > 300000u) {
		return 300000u;
	}
	return dark_override_ms;
}
/* ---- End pure Wi-Fi scan coalescing window ------------------------------------------------------ */

/* ---- Pure Wave-4 active-touch Wi-Fi scan coalescing helper (host-testable, FP_ARITH=0) ---------- */
static inline uint32_t
wlan_bright_touch_scan_coalesce_ms(bool touch_active, uint32_t base_ms)
{
	if (touch_active && base_ms < 180000u) {
		return 180000u;         /* defer unjoined 41-ch RF scans while continuously scrolling (idle >3 s restores 4.5 s instant picker) */
	}
	return base_ms;
}
/* ---- End pure Wave-4 active-touch Wi-Fi scan coalescing helper ---------------------------------- */

static volatile uint32_t wlan_dark_scan_ms = 180000u;
static bool wlan_dark_scan_bootarg_checked;

static int
sysctl_nx789j_wifi_dark_scan_ms(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	int cur = (int)__atomic_load_n(&wlan_dark_scan_ms, __ATOMIC_ACQUIRE);
	int val = cur;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 300000) {
		return EINVAL;
	}
	__atomic_store_n(&wlan_dark_scan_ms, (uint32_t)val, __ATOMIC_RELEASE);
	if (val != cur) {
		say("wifi_dark_scan_ms: %d -> %d ms (0=legacy 4.5s)\n", cur, val);
	}
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_wifi_dark_scan_ms, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_wifi_dark_scan_ms, "I",
    "NX789J screen-off unjoined Wi-Fi wildcard scan coalesce window in ms (0..300000)");

/* ---- Pure Wave-1 scan-coalesce & DHCP/RA/handshake guard (host-testable, FP_ARITH=0) ------------ */
static inline bool
wlan_scan_should_coalesce(uint32_t state, int have_bss, bool named, bool assoc_scan, bool dark,
    uint32_t dark_override_ms, bool touch_active, bool passive_or_null, uint64_t now_ms,
    uint64_t up_ms, uint64_t last_scan_ms, uint32_t *sleep_ms_out)
{
	/* Never go off-channel while authenticating, associating, or completing 4-way handshake */
	if (state >= NW_STA_AUTH && state != NW_STA_UP) {
		if (sleep_ms_out != NULL) {
			*sleep_ms_out = 80u;
		}
		return true;
	}
	/* Protect 15 s post-association DHCPv4 + IPv6 RS/RA/DAD settlement window even if BSS cache aged out */
	if (state == NW_STA_UP && (up_ms == 0ULL || (now_ms >= up_ms && now_ms - up_ms < 15000ULL))) {
		if (sleep_ms_out != NULL) {
			*sleep_ms_out = 80u;
		}
		return true;
	}
	if (have_bss > 0) {
		if (state >= NW_STA_AUTH && !assoc_scan) {
			if (sleep_ms_out != NULL) {
				*sleep_ms_out = 60u;
			}
			return true;
		}
		if (state == NW_STA_UP && !named && last_scan_ms != 0ULL &&
		    now_ms >= last_scan_ms && now_ms - last_scan_ms < 20000ULL) {
			if (sleep_ms_out != NULL) {
				*sleep_ms_out = 80u;
			}
			return true;
		}
	}
	/*
	 * Unjoined wildcard scan coalescing:
	 *   - Bright screen with have_bss > 0: 4.5 s (or 180 s during active scrolling); have_bss == 0 scans immediately.
	 *   - Dark screen (panel off): ALWAYS honor wlan_dark_scan_ms even when have_bss == 0 so an RF dead zone
	 *     never triggers continuous 38-ch active RF scan storms during dark standby.
	 */
	if (state < NW_STA_AUTH && !named && last_scan_ms != 0ULL && (have_bss > 0 || dark)) {
		uint32_t win_ms = wlan_unjoined_scan_coalesce_ms(dark, dark_override_ms);

		if (!dark && passive_or_null) {
			win_ms = wlan_bright_touch_scan_coalesce_ms(touch_active, win_ms);
		}
		if (now_ms >= last_scan_ms && now_ms - last_scan_ms < (uint64_t)win_ms) {
			if (sleep_ms_out != NULL) {
				*sleep_ms_out = 40u;
			}
			return true;
		}
	}
	return false;
}
/* ---- End pure Wave-1 scan-coalesce & DHCP/RA/handshake guard ------------------------------------ */

static int
sta_scan(const struct redwood_sta_scan *what)
{
	static int32_t assoc_scan = -1;
	struct nw_wifi_status s;
	int have = nw_wifi_bss_count != NULL ? nw_wifi_bss_count() : 0;
	uint64_t now = cont_ms();
	uint64_t up_ms = __atomic_load_n(&link_up_ms, __ATOMIC_ACQUIRE);
	uint64_t last_scan = __atomic_load_n(&last_air_scan_ms, __ATOMIC_ACQUIRE);
	bool named = what != NULL && what->ssid_length != 0;
	bool dark = false;
	bool touch_active = false;
	uint32_t sleep_ms = 0;

	if (what != NULL && what->skip_air) {
		ms(20);
		return 0;
	}
	if (assoc_scan < 0) {
		uint32_t v = 0;

		(void)PE_parse_boot_argn("dadawifi_assocscan", &v, sizeof(v));
		assoc_scan = v != 0 ? 1 : 0;
	}
	bzero(&s, sizeof(s));
	if (nw_wifi_status_get != NULL) {
		nw_wifi_status_get(&s);
	}
	{
		extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
		extern uint64_t redwood_touch_last __attribute__((weak));

		if (!wlan_dark_scan_bootarg_checked) {
			uint32_t ov = 0u;
			wlan_dark_scan_bootarg_checked = true;
			if (PE_parse_boot_argn("wifi_dark_scan_ms", &ov, sizeof(ov)) && ov <= 300000u) {
				__atomic_store_n(&wlan_dark_scan_ms, ov, __ATOMIC_RELEASE);
			}
		}
		dark = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
		if (!dark && (what == NULL || what->passive) && &redwood_touch_last != NULL) {
			uint64_t tlast = __atomic_load_n(&redwood_touch_last, __ATOMIC_RELAXED);
			if (tlast != 0) {
				uint64_t now_abs = mach_absolute_time();
				uint64_t since_ns = 0;

				if (now_abs >= tlast) {
					absolutetime_to_nanoseconds(now_abs - tlast, &since_ns);
					touch_active = since_ns < 3000ULL * NSEC_PER_MSEC;
				}
			}
		}
	}
	/* Atomic snapshot equivalent to wlan_unjoined_scan_coalesce_ms(dark, wlan_dark_scan_ms) */
	if (wlan_scan_should_coalesce(s.state, have, named, assoc_scan != 0, dark,
	    __atomic_load_n(&wlan_dark_scan_ms, __ATOMIC_ACQUIRE), touch_active,
	    what == NULL || what->passive, now, up_ms, last_scan, &sleep_ms)) {
		ms(sleep_ms);
		return 0;
	}
	if (nw_wifi_scan == NULL) {
		return ENXIO;
	}
	__atomic_store_n(&ev_scan_done, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&ev_unsolicited_scan, 0, __ATOMIC_RELEASE);
	{
		size_t slen = named ? (what->ssid_length > 32 ? 32 : what->ssid_length) : 0;
		int rc = nw_wifi_scan(named ? what->ssid : NULL, slen);
		if (rc != 0) {
			say("scan request failed: %d\n", rc);
			return EIO;
		}
		wlan_wake_driver();
	}
	/* a scan that runs already (the driver's own first one) ends as this one would */
	if (!wait_flag(&ev_scan_done, 15000)) {
		say("a scan did not end in 15 s: what was heard so far is answered\n");
	}
	__atomic_store_n(&ev_unsolicited_scan, 0, __ATOMIC_RELEASE);
	return 0;
}

struct wlan_heard_scratch {
	struct redwood_sta_bss out;
	struct nw_bss_info raw;
};

static void
sta_heard(void (*each)(const struct redwood_sta_bss *bss, void *context), void *context)
{
	struct wlan_heard_scratch *sc;
	int n;

	if (each == NULL || nw_wifi_bss_count == NULL || nw_wifi_bss_get == NULL) {
		return;
	}
	n = nw_wifi_bss_count();
	if (n <= 0) {
		return;
	}
	/* Per-call heap scratch eliminates concurrent static-buffer race between wifi-station & wifi-driver threads */
	sc = kalloc_data(sizeof(*sc), Z_WAITOK | Z_ZERO);
	if (sc == NULL) {
		return;
	}
	for (int i = 0; i < n; i++) {
		if (nw_wifi_bss_get(i, &sc->raw) != 0) {
			continue;
		}
		bzero(&sc->out, sizeof(sc->out));
		memcpy(sc->out.bssid, sc->raw.bssid, 6);
		sc->out.ssid_length = sc->raw.ssid_len > 32 ? 32 : sc->raw.ssid_len;
		memcpy(sc->out.ssid, sc->raw.ssid, sc->out.ssid_length);
		sc->out.frequency = (uint16_t)sc->raw.freq_mhz;
		sc->out.rssi = sc->raw.signal_dbm;
		sc->out.beacon_interval = sc->raw.beacon_int;
		sc->out.capability = sc->raw.caps;
		sc->out.age_ms = sc->raw.age_ms;
		sc->out.elements_length = sc->raw.ie_len > sizeof(sc->raw.ie) ? sizeof(sc->raw.ie) : sc->raw.ie_len;
		memcpy(sc->out.elements, sc->raw.ie, sc->out.elements_length);
		each(&sc->out, context);
	}
	kfree_data(sc, sizeof(*sc));
}

static int
sta_join(const struct redwood_sta_join *what)
{
	static const uint8_t none[6];
	struct nw_wifi_status cur;
	char pass[65];
	size_t plen = 0;
	size_t slen;
	const uint8_t *bssid;

	if (what == NULL || nw_wifi_connect == NULL) {
		return what == NULL ? EINVAL : ENXIO;
	}
	slen = what->ssid_length > 32 ? 32 : what->ssid_length;
	bssid = memcmp(what->bssid, none, 6) != 0 ? what->bssid : NULL;

	/* Drain any previous association before starting a new explicit join (WifiNet.cpp: switching network / retry). */
	if (nw_wifi_status_get != NULL && nw_wifi_disconnect != NULL) {
		bzero(&cur, sizeof(cur));
		nw_wifi_status_get(&cur);
		if (cur.state >= NW_STA_AUTH) {
			say("switching network: draining previous state %u\n", cur.state);
			sta_drain_disconnect("switching network");
		}
	}

	/*
	 * ath12k_mac_op_unassign_vif_chanctx() intentionally leaves a stopped vdev 0 alive after teardown(),
	 * and reusing that stopped vdev directly without a scan drops Auth RX on WCN7860 (8x Auth timeout).
	 * One air scan runs mac clean scan vdev -> WMI vdev delete id 0 (clearing vdev_dirty in ev_scan) and
	 * refreshes g_bss[] so nw_wifi_connect() allocates a clean vdev_id 0.
	 */
	if (__atomic_load_n(&vdev_dirty, __ATOMIC_ACQUIRE) && nw_wifi_scan != NULL) {
		say("cleaning stopped vdev via air scan before join\n");
		__atomic_store_n(&ev_scan_done, 0, __ATOMIC_RELEASE);
		__atomic_store_n(&ev_unsolicited_scan, 0, __ATOMIC_RELEASE);
		if (nw_wifi_scan(slen != 0 ? what->ssid : NULL, slen) == 0) {
			wlan_wake_driver();
			if (!wait_flag(&ev_scan_done, 15000)) {
				say("pre-join vdev clean scan timed out after 15 s\n");
			}
		} else {
			say("pre-join vdev clean scan request failed\n");
		}
		__atomic_store_n(&ev_unsolicited_scan, 0, __ATOMIC_RELEASE);
	}

	bzero(pass, sizeof(pass));
	if (what->security == REDWOOD_STA_WPA2_PSK) {
		if (what->passphrase_length != 0) {
			plen = what->passphrase_length > 64 ? 64 : what->passphrase_length;
			memcpy(pass, what->passphrase, plen);
		} else {
			/* the key itself: 64 hexadecimal digits are taken as the PMK (nw_sta.c) */
			for (int i = 0; i < 32; i++) {
				snprintf(pass + 2 * i, 3, "%02x", what->pmk[i]);
			}
			plen = 64;
		}
		pass[plen] = 0;
	}
	__atomic_store_n(&ev_join_done, 0, __ATOMIC_RELEASE);
	say("join requested: ssid_len=%zu bssid=%s security=%d key_len=%zu\n", slen, bssid ? "given" : "any",
	    what->security, plen);
	if (nw_wifi_connect(what->ssid, slen, bssid, plen ? pass : NULL, plen) != 0) {
		(void)memset_s(pass, sizeof(pass), 0, sizeof(pass));
		return EIO;
	}
	(void)memset_s(pass, sizeof(pass), 0, sizeof(pass));
	wlan_wake_driver();
	if (!wait_flag(&ev_join_done, 30000)) {
		say("join timed out after 30 s: draining wedged state\n");
		sta_drain_disconnect("join timeout");
		return ETIMEDOUT;
	}
	int res = __atomic_load_n(&ev_join_result, __ATOMIC_ACQUIRE);
	say("join finished: result=%d\n", res);
	switch (res) {
	case NW_RES_OK:
		__atomic_store_n(&link_up_ms, cont_ms(), __ATOMIC_RELEASE);
		redwood_net_link_state(true);
		return 0;
	case NW_RES_NOT_FOUND:
		return ENOENT;
	case NW_RES_TIMEOUT:
		return ETIMEDOUT;
	case NW_RES_BAD_KEY:
		return EAUTH;
	case NW_RES_REJECTED:
		return ECONNREFUSED;
	case NW_RES_UNSUPPORTED:
		return ENOTSUP;
	default:
		return EIO;
	}
}

static int
sta_leave(void)
{
	sta_drain_disconnect("leave");
	return 0;
}

static void
sta_state(struct redwood_sta_state *st)
{
	struct nw_wifi_status s;

	bzero(st, sizeof(*st));
	if (nw_wifi_status_get == NULL) {
		return;
	}
	nw_wifi_status_get(&s);
	switch (s.state) {
	case NW_STA_OFF:
		st->phase = REDWOOD_STA_OFF;
		break;
	case NW_STA_IDLE:
		st->phase = REDWOOD_STA_IDLE;
		break;
	case NW_STA_SCANNING:
		st->phase = REDWOOD_STA_SCANNING;
		break;
	case NW_STA_UP:
		st->phase = REDWOOD_STA_JOINED;
		break;
	default:
		st->phase = REDWOOD_STA_JOINING;
		break;
	}
	memcpy(st->bss.bssid, s.bssid, 6);
	st->bss.ssid_length = s.ssid_len > 32 ? 32 : s.ssid_len;
	memcpy(st->bss.ssid, s.ssid, st->bss.ssid_length);
	st->bss.frequency = (uint16_t)s.freq_mhz;
	st->bss.rssi = s.signal_dbm;
	if (st->phase >= REDWOOD_STA_JOINING && nw_wifi_bss_count != NULL && nw_wifi_bss_get != NULL) {
		struct nw_bss_info b;
		int n = nw_wifi_bss_count();

		for (int i = 0; i < n; i++) {
			if (nw_wifi_bss_get(i, &b) == 0 && memcmp(b.bssid, s.bssid, 6) == 0) {
				st->bss.beacon_interval = b.beacon_int;
				st->bss.capability = b.caps;
				st->bss.age_ms = 0;
				st->bss.elements_length = b.ie_len > sizeof(b.ie) ? sizeof(b.ie) : b.ie_len;
				memcpy(st->bss.elements, b.ie, st->bss.elements_length);
				break;
			}
		}
	}
}

/* what the radio may tune to: 2.4 GHz 1-13, 5 GHz (52-64 and 100-144 passive, radar); 6 GHz is left out as the station
 * code leaves it out of its scans */
static unsigned
sta_channels(struct redwood_sta_channel *c, unsigned most)
{
	static const uint16_t five[] = { 5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320, 5500, 5520, 5540, 5560, 5580, 5600,
		                         5620, 5640, 5660, 5680, 5700, 5720, 5745, 5765, 5785, 5805, 5825 };
	unsigned n = 0;

	for (unsigned ch = 1; ch <= 13 && n < most; ch++) {
		c[n].frequency = (uint16_t)(2407 + 5 * ch);
		c[n++].flags = 0;
	}
	for (unsigned i = 0; i < sizeof(five) / sizeof(five[0]) && n < most; i++) {
		bool radar = five[i] >= 5260 && five[i] <= 5720;

		c[n].frequency = five[i];
		c[n++].flags = radar ? REDWOOD_STA_CHANNEL_PASSIVE | REDWOOD_STA_CHANNEL_RADAR : 0;
	}
	return n;
}

static struct redwood_sta_ops wlan_ops = {
	.power = sta_power,
	.scan = sta_scan,
	.heard = sta_heard,
	.join = sta_join,
	.leave = sta_leave,
	.state = sta_state,
	.channels = sta_channels,
};

/* from the driver's loop: the station is attached once the driver's initial boot scan has succeeded (stage >= 6) */
void
hakios_dada_wlan_poll(void)
{
	static uint64_t said_at, last_total = ~0ULL;
	uint64_t now = mach_absolute_time(), ns = 0;

	redwood_net_input_flush();
	if (!wlan_station_up && &nw_wifi_stats != NULL && nw_wifi_stats.stage >= 6) {
		wlan_station_up = true;
		__atomic_store_n(&ev_unsolicited_scan, 0, __ATOMIC_RELEASE);
		(void)hakios_dada_wlan_address(wlan_ops.address);
		redwood_sta_attach(&wlan_ops);
		redwood_sta_refresh_heard();
		say("the station is attached at stage %u (%d networks heard): iOS is told the radio is on\n",
		    nw_wifi_stats.stage, nw_wifi_bss_count != NULL ? nw_wifi_bss_count() : 0);
	} else if (wlan_station_up && __atomic_load_n(&ev_unsolicited_scan, __ATOMIC_ACQUIRE) != 0 && !redwood_sta_busy()) {
		__atomic_store_n(&ev_unsolicited_scan, 0, __ATOMIC_RELEASE);
		redwood_sta_refresh_heard();
	}
	if (now >= said_at) {
		absolutetime_to_nanoseconds(now - said_at, &ns);
	}
	if (wlan_station_up && ns > 30ull * NSEC_PER_SEC) {
		uint64_t txf = __atomic_load_n(&tx_frames, __ATOMIC_RELAXED);
		uint64_t txd = __atomic_load_n(&tx_dropped, __ATOMIC_RELAXED);
		uint64_t rxf = __atomic_load_n(&rx_frames, __ATOMIC_RELAXED);
		uint64_t total = txf + txd + rxf;

		said_at = now;
		if (total != last_total) {
			last_total = total;
			say("frames: %llu sent, %llu dropped, %llu received\n", txf, txd, rxf);
		}
	}
}
