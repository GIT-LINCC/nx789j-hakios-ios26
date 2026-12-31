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
extern void nw_wifi_set_rx_ex(void (*fn)(const uint8_t *eth, size_t len, uint32_t csum_flags)) __attribute__((weak));
extern int nw_wifi_scan(const uint8_t *ssid, size_t len) __attribute__((weak));
extern int nw_wifi_scan_frequencies(const uint8_t *ssid, size_t len, const uint16_t *freqs_mhz, size_t freq_count) __attribute__((weak));
extern bool redwood_sta_has_urgent_work(void) __attribute__((weak));
extern int nw_wifi_bss_count(void) __attribute__((weak));
extern void nw_wifi_bss_clear(void) __attribute__((weak));
extern int nw_wifi_bss_get(int i, struct nw_bss_info *out) __attribute__((weak));
extern int nw_wifi_connect(const uint8_t *ssid, size_t len, const uint8_t *bssid, const char *pass, size_t plen) __attribute__((weak));
extern void nw_wifi_disconnect(void) __attribute__((weak));
extern int nw_wifi_tx(const uint8_t *eth, size_t len) __attribute__((weak));
extern int nw_wifi_tx_ex(const uint8_t *eth, size_t len, uint32_t csum_flags) __attribute__((weak));
extern void nw_wifi_status_get(struct nw_wifi_status *st) __attribute__((weak));
extern void nw_wifi_phy_state(char *buf, int size) __attribute__((weak));
extern int hakios_dada_wifi_he_mode(void) __attribute__((weak));
extern void hakios_dada_wifi_set_he_mode(uint32_t mode) __attribute__((weak));
extern void redwood_net_input_queue_csum(const uint8_t *frame, size_t length, bool hw_csum_ok) __attribute__((weak));
extern void redwood_net_set_csum_offload(uint32_t mode) __attribute__((weak));
extern uint32_t redwood_net_get_csum_offload(void) __attribute__((weak));
extern void redwood_net_get_csum_stats(uint64_t *rx_hw_ok, uint64_t *rx_sw_fb, uint64_t *tx_hw_req) __attribute__((weak));

extern void hakios_dada_wifi_wake_tx(void) __attribute__((weak));

struct hakios_dada_wifi_diag {
	uint32_t aspm_armed;
	uint32_t aspm_l1ss_ok;
	uint32_t hp_live;
	uint32_t hp_peak_kib;
	uint32_t hp_fails;
	uint32_t hp_bad_frees;
	uint32_t hot_resets;
	uint32_t power_cycles;
	uint32_t burst_yields;
	uint32_t dark_wakes;
	uint32_t hs_poll_caps;
	uint32_t rddm_seen;
	uint32_t boot_ms;
	uint32_t wake_hold_caps;
};
struct hakios_dada_wifi_rddm_snap {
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
};
extern void hakios_dada_wifi_get_diag(struct hakios_dada_wifi_diag *out) __attribute__((weak));
extern bool hakios_dada_wifi_is_faulted(void) __attribute__((weak));
extern void hakios_dada_wifi_get_rddm_info(struct hakios_dada_wifi_rddm_snap *out) __attribute__((weak));
extern int hakios_dada_wifi_verbose(void) __attribute__((weak));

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
	if (etype == 0x0800u && len >= 14u + 20u) {
		size_t ihl = (size_t)(eth[14] & 0x0fu) * 4u;
		bool ip4_first_frag = ((eth[20] & 0x1fu) == 0u && eth[21] == 0u);
		if (ihl >= 20u && len >= 14u + ihl) {
			if (eth[23] == 2u) {
				return true;    /* IGMP group membership */
			}
			if (ip4_first_frag && eth[23] == 17u && len >= 14u + ihl + 8u) {
				const uint8_t *udp = eth + 14u + ihl;
				uint16_t sp = (uint16_t)((uint16_t)udp[0] << 8 | udp[1]);
				uint16_t dp = (uint16_t)((uint16_t)udp[2] << 8 | udp[3]);
				if ((sp == 68u && dp == 67u) || (sp == 67u && dp == 68u)) {
					return true;    /* DHCPv4 */
				}
			}
		}
		return false;
	}
	if (etype == 0x86ddu && len >= 14u + 40u) {
		uint8_t nh = eth[14u + 6u];
		size_t l4_off = 14u + 40u;

		if (nh == 0u && len >= l4_off + 8u) {
			/* RFC 8200 Hop-by-Hop Options (used by MLDv1/MLDv2 Router Alert) */
			size_t ext_len = ((size_t)eth[l4_off + 1u] + 1u) * 8u;
			if (ext_len <= len - l4_off) {
				nh = eth[l4_off];
				l4_off += ext_len;
			}
		}
		if (nh == 58u && len >= l4_off + 4u) {
			uint8_t icmp6_type = eth[l4_off];
			/* ICMPv6 NDP: RS(133), RA(134), NS(135), NA(136), Redirect(137); MLDv1/v2: 130, 131, 132, 143 */
			if ((icmp6_type >= 130u && icmp6_type <= 137u) || icmp6_type == 143u) {
				return true;
			}
		} else if (nh == 17u && len >= l4_off + 8u) {
			const uint8_t *udp = eth + l4_off;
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
wlan_dark_should_drop_mcast(bool dark, const uint8_t *eth, size_t len)
{
	/*
	 * Dark-screen (panel off) APF-style L2 multicast/broadcast chatter filter:
	 *   - Bright screen: 100% pass-through (AirPlay / Bonjour / mDNS / SSDP preserved).
	 *   - Unicast ((eth[0] & 1) == 0): 100% pass-through (APNs push, SSH, VoIP, TCP/UDP).
	 *   - Essential L2/L3 control frames (EAPOL, ARP, IGMP, DHCPv4/v6, ICMPv6 NDP/RA/NS/NA/MLD):
	 *     100% pass-through so IPv4/IPv6 reachability & GTK rekeying never break.
	 *   - All other multicast/broadcast chatter (mDNS 224.0.0.251/ff02::fb, SSDP 1900,
	 *     NetBIOS 137/138, LLMNR 5355, WSDD 3702, STP/LLDP, generic LAN broadcast UDP):
	 *     dropped before mbuf allocation & ifnet_input() to avoid waking DLIL/mDNSResponder/Perf cores.
	 */
	if (!dark || eth == NULL || len < 14u) {
		return false;
	}
	if ((eth[0] & 1u) == 0u) {
		return false;
	}
	return !wlan_is_ctrl_l2_frame(eth, len);
}

static inline bool
wlan_is_arp_ndp_dhcp_frame(const uint8_t *eth, size_t len)
{
	uint16_t etype;

	if (eth == NULL || len < 14u) {
		return false;
	}
	etype = (uint16_t)((uint16_t)eth[12] << 8 | eth[13]);
	if (etype == 0x0806u) {
		return true;    /* ARP */
	}
	if (etype == 0x0800u && len >= 14u + 20u) {
		size_t ihl = (size_t)(eth[14] & 0x0fu) * 4u;
		bool ip4_first_frag = ((eth[20] & 0x1fu) == 0u && eth[21] == 0u);
		if (ihl >= 20u && ip4_first_frag && eth[23] == 17u && len >= 14u + ihl + 8u) {
			const uint8_t *udp = eth + 14u + ihl;
			uint16_t sp = (uint16_t)((uint16_t)udp[0] << 8 | udp[1]);
			uint16_t dp = (uint16_t)((uint16_t)udp[2] << 8 | udp[3]);
			return (sp == 68u && dp == 67u) || (sp == 67u && dp == 68u);
		}
		return false;
	}
	if (etype == 0x86ddu && len >= 14u + 40u) {
		uint8_t nh = eth[14u + 6u];
		size_t l4_off = 14u + 40u;

		if (nh == 58u && len >= l4_off + 4u) {
			uint8_t icmp6_type = eth[l4_off];
			return icmp6_type >= 133u && icmp6_type <= 137u; /* ICMPv6 NDP: RS/RA/NS/NA/Redirect */
		}
		if (nh == 17u && len >= l4_off + 8u) {
			const uint8_t *udp = eth + l4_off;
			uint16_t sp = (uint16_t)((uint16_t)udp[0] << 8 | udp[1]);
			uint16_t dp = (uint16_t)((uint16_t)udp[2] << 8 | udp[3]);
			return (sp == 546u && dp == 547u) || (sp == 547u && dp == 546u);
		}
	}
	return false;
}

static inline bool
wlan_is_dns_udp_frame(const uint8_t *eth, size_t len)
{
	uint16_t etype;

	/* Unicast IPv4/IPv6 UDP port 53 DNS (excludes multicast/broadcast & port 5353 mDNS). */
	if (eth == NULL || len < 14u || (eth[0] & 1u) != 0u) {
		return false;
	}
	etype = (uint16_t)((uint16_t)eth[12] << 8 | eth[13]);
	if (etype == 0x0800u && len >= 14u + 20u) {
		size_t ihl = (size_t)(eth[14] & 0x0fu) * 4u;
		bool ip4_first_frag = ((eth[20] & 0x1fu) == 0u && eth[21] == 0u);
		if (ihl >= 20u && ip4_first_frag && eth[23] == 17u && len >= 14u + ihl + 8u) {
			const uint8_t *udp = eth + 14u + ihl;
			uint16_t sp = (uint16_t)((uint16_t)udp[0] << 8 | udp[1]);
			uint16_t dp = (uint16_t)((uint16_t)udp[2] << 8 | udp[3]);
			return sp == 53u || dp == 53u;
		}
		return false;
	}
	if (etype == 0x86ddu && len >= 14u + 40u + 8u && eth[14u + 6u] == 17u) {
		const uint8_t *udp = eth + 14u + 40u;
		uint16_t sp = (uint16_t)((uint16_t)udp[0] << 8 | udp[1]);
		uint16_t dp = (uint16_t)((uint16_t)udp[2] << 8 | udp[3]);
		return sp == 53u || dp == 53u;
	}
	return false;
}

/*
 * Pure Wave-9 RX reply release for bright 2 ms control/DNS holdover (host-testable, FP_ARITH=0):
 *   - bit 0 (0x1u): clear last_ctrl_tx_ms (matching ARP/NDP/DHCP/EAPOL/MLD/IGMP RX arrived, or panel entered dark)
 *   - bit 1 (0x2u): clear last_dns_tx_ms (matching unicast IPv4/IPv6 UDP-53 DNS RX arrived, or panel entered dark)
 * Eliminates 145..595 ms of wasted 500 Hz bright-screen wakeups after a 1..5 ms reply.
 */
static inline uint32_t
wlan_ctrl_tx_clear_mask_on_rx(bool dark, const uint8_t *eth, size_t len)
{
	if (dark) {
		return 3u;
	}
	if (eth == NULL || len < 14u) {
		return 0u;
	}
	if (wlan_is_ctrl_l2_frame(eth, len)) {
		return 1u;
	}
	if (wlan_is_dns_udp_frame(eth, len)) {
		return 2u;
	}
	return 0u;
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

/* ---- Pure Wave-2 TX backpressure, roam classifier & telemetry formatter (host-testable, FP_ARITH=0) */
static inline uint32_t
wlan_tx_backpressure_wait_us_ex(int rc, bool is_ctrl, bool weak_sig, uint32_t attempt)
{
	/*
	 * Wave-5/6 burst TX backpressure & transient-OOM recovery:
	 *   - Transient plat_alloc OOM (-3): control gets 2 bounded reclaim yields (<=1.5 ms);
	 *     bulk gets 1 bounded 250 us reclaim yield so transient kalloc pressure never drops bursts.
	 *   - TX queue-full backpressure (-2; nw_sta g_txq_n >= 128):
	 *     control frames get 5 progressive yields (total <= 3.95 ms);
	 *     bulk TCP/UDP frames get 4 progressive yields (total <= 1.95 ms), or 5 yields (<= 3.45 ms)
	 *     under weak signal (-75..-88 dBm) where low-MCS MAC retries extend air-time drain.
	 */
	if (rc == -3) {
		if (is_ctrl) {
			static const uint32_t oom_ctrl_us[2] = { 500u, 1000u };
			return attempt < 2u ? oom_ctrl_us[attempt] : 0u;
		}
		return attempt == 0u ? 250u : 0u;
	}
	if (rc != -2) {
		return 0u;
	}
	if (is_ctrl) {
		static const uint32_t ctrl_us[5] = { 150u, 300u, 500u, 1000u, 2000u };
		return attempt < 5u ? ctrl_us[attempt] : 0u;
	}
	if (weak_sig) {
		static const uint32_t weak_bulk_us[5] = { 150u, 300u, 500u, 1000u, 1500u };
		return attempt < 5u ? weak_bulk_us[attempt] : 0u;
	}
	static const uint32_t bulk_us[4] = { 150u, 300u, 500u, 1000u };
	return attempt < 4u ? bulk_us[attempt] : 0u;
}

static inline uint32_t
wlan_tx_backpressure_wait_us(int rc, bool is_ctrl, uint32_t attempt)
{
	return wlan_tx_backpressure_wait_us_ex(rc, is_ctrl, false, attempt);
}

/*
 * Wave-6 pure integer EWMA RSSI smoother & 3 dBm weak-signal hysteresis (FP_ARITH=0, lock-free packed uint64_t):
 *   - State layout: [15:0]=int16_t ema_q4 (RSSI * 16), [16]=weak_sig, [17]=valid, [63:24]=40-bit BSSID+freq tag.
 *   - Enters weak-signal anti-jitter zone at smoothed RSSI <= -75 dBm; exits at >= -72 dBm (zero boundary ping-pong).
 *   - Reseeds immediately on any BSSID or 2.4/5/6 GHz frequency roam so stale RSSI never leaks across bands.
 */
#define WLAN_WEAK_RSSI_ENTER_DBM   (-75)
#define WLAN_WEAK_RSSI_EXIT_DBM    (-72)

static inline uint64_t
wlan_rssi_make_tag(const uint8_t bssid[6], uint32_t freq_mhz)
{
	uint64_t b = 0ULL;

	if (bssid != NULL) {
		b = ((uint64_t)bssid[3] << 16) | ((uint64_t)bssid[4] << 8) | (uint64_t)bssid[5];
	}
	return ((b & 0xffffffULL) << 16) | (uint64_t)(freq_mhz & 0xffffu);
}

static inline bool
wlan_rssi_decode_state(uint64_t state, int32_t *smooth_out, bool *weak_out)
{
	int32_t ema_q4, smooth;

	if (((state >> 17) & 1ULL) == 0ULL) {
		return false;
	}
	ema_q4 = (int32_t)(int16_t)(state & 0xffffu);
	smooth = (ema_q4 >= 0) ? ((ema_q4 + 8) / 16) : ((ema_q4 - 8) / 16);
	if (smooth < -110) {
		smooth = -110;
	}
	if (smooth > -1) {
		smooth = -1;
	}
	if (smooth_out != NULL) {
		*smooth_out = smooth;
	}
	if (weak_out != NULL) {
		*weak_out = ((state >> 16) & 1ULL) != 0ULL;
	}
	return true;
}

static inline uint64_t
wlan_rssi_ema_update(uint64_t prev_state, int32_t raw_rssi, uint64_t tag40,
    int32_t *smooth_out, bool *weak_out)
{
	bool prev_valid = ((prev_state >> 17) & 1ULL) != 0ULL;
	bool prev_weak = ((prev_state >> 16) & 1ULL) != 0ULL;
	uint64_t prev_tag = prev_state >> 24;
	int32_t ema_q4;
	int32_t smooth;
	bool weak;

	if (raw_rssi >= 0 || raw_rssi < -110) {
		if (prev_valid) {
			ema_q4 = (int32_t)(int16_t)(prev_state & 0xffffu);
			smooth = (ema_q4 - 8) / 16;
			if (smooth < -110) {
				smooth = -110;
			}
			if (smooth > -1) {
				smooth = -1;
			}
			if (smooth_out != NULL) {
				*smooth_out = smooth;
			}
			if (weak_out != NULL) {
				*weak_out = prev_weak;
			}
			return prev_state;
		}
		if (smooth_out != NULL) {
			*smooth_out = raw_rssi;
		}
		if (weak_out != NULL) {
			*weak_out = false;
		}
		return 0ULL;
	}
	if (!prev_valid || prev_tag != (tag40 & 0xffffffffffULL)) {
		ema_q4 = raw_rssi * 16;
		prev_weak = false;
	} else {
		int32_t old_q4 = (int32_t)(int16_t)(prev_state & 0xffffu);
		int32_t sum = old_q4 * 3 + raw_rssi * 16;
		ema_q4 = (sum >= 0) ? ((sum + 2) / 4) : ((sum - 2) / 4);
	}
	smooth = (ema_q4 >= 0) ? ((ema_q4 + 8) / 16) : ((ema_q4 - 8) / 16);
	if (smooth < -110) {
		smooth = -110;
	}
	if (smooth > -1) {
		smooth = -1;
	}
	weak = prev_weak ? (smooth < WLAN_WEAK_RSSI_EXIT_DBM) : (smooth <= WLAN_WEAK_RSSI_ENTER_DBM);
	if (smooth_out != NULL) {
		*smooth_out = smooth;
	}
	if (weak_out != NULL) {
		*weak_out = weak;
	}
	return ((tag40 & 0xffffffffffULL) << 24) | (1ULL << 17) | ((weak ? 1ULL : 0ULL) << 16) |
	    (uint64_t)(uint16_t)(int16_t)ema_q4;
}

static inline void
wlan_classify_deauth_reason(int reason, bool *is_inact_out, bool *is_auth_out)
{
	bool is_inact = (reason == 4);
	bool is_auth = (reason == 2 || reason == 6 || reason == 7 || reason == 15 || reason == 16);

	if (is_inact_out != NULL) {
		*is_inact_out = is_inact;
	}
	if (is_auth_out != NULL) {
		*is_auth_out = is_auth;
	}
}

static inline uint32_t
wlan_effective_stage(uint32_t raw_stage, uint32_t sta_state)
{
	if (raw_stage < 5u || sta_state == 0u) {
		return raw_stage;
	}
	if (sta_state == NW_STA_UP) {
		return 8u;
	}
	if (sta_state >= NW_STA_AUTH && sta_state <= NW_STA_KEYS) {
		return 7u;
	}
	if (sta_state == NW_STA_SCANNING) {
		return 5u;
	}
	if (sta_state == NW_STA_IDLE && raw_stage >= 7u) {
		return 6u;
	}
	return raw_stage;
}

static inline void
wlan_classify_join_transition_ex(bool was_associated, bool prev_valid, bool same_ssid,
    bool same_bssid, bool same_freq, uint64_t now_ms, uint64_t lost_ms,
    bool *is_roam_out, bool *is_rejoin_out, bool *is_net_switch_out)
{
	bool is_roam = false;
	bool is_rejoin = false;
	bool is_net_switch = false;

	if (was_associated && prev_valid && !same_ssid) {
		is_net_switch = true;   /* explicit hotspot / SSID switch while associated */
	} else if (was_associated && same_ssid && (!same_bssid || !same_freq)) {
		is_roam = true;         /* active BSSID or 2.4/5/6 GHz band roam while associated */
	} else if (!was_associated && prev_valid && same_ssid &&
	    lost_ms != 0ULL && now_ms >= lost_ms && (now_ms - lost_ms) <= 60000ULL) {
		is_rejoin = true;       /* involuntary post-deauth / beacon-loss recovery within 60 s */
		if (!same_bssid || !same_freq) {
			is_roam = true; /* AP-steered / sibling-BSSID roam after kick */
		}
	}
	if (is_roam_out != NULL) {
		*is_roam_out = is_roam;
	}
	if (is_rejoin_out != NULL) {
		*is_rejoin_out = is_rejoin;
	}
	if (is_net_switch_out != NULL) {
		*is_net_switch_out = is_net_switch;
	}
}

static inline void
wlan_classify_join_transition(bool was_associated, bool prev_valid, bool same_ssid,
    bool same_bssid, bool same_freq, uint64_t now_ms, uint64_t lost_ms,
    bool *is_roam_out, bool *is_rejoin_out)
{
	wlan_classify_join_transition_ex(was_associated, prev_valid, same_ssid, same_bssid, same_freq,
	    now_ms, lost_ms, is_roam_out, is_rejoin_out, NULL);
}

/* Strictly zero-PII read-only snapshot rendered by sysctl hw.nx789j_wifi_stats. */
struct wlan_wifi_stats_snap {
	uint32_t stage;
	uint32_t state;
	uint32_t freq_mhz;
	int32_t rssi_dbm;
	uint32_t aspm_armed;
	uint32_t l1ss_ok;
	uint32_t hp_live;
	uint32_t hp_peak_kib;
	uint32_t hp_oom;
	uint32_t hp_bad_frees;
	uint32_t hot_resets;
	uint32_t power_cycles;
	uint32_t rddm_seen;
	uint32_t burst_yields;
	uint32_t dark_wakes;
	uint32_t hs_caps;
	uint32_t dark_scan_ms;
	uint32_t dark_scan_coal;
	uint32_t scan_coal;
	uint64_t ctrl_fast_flush;
	uint64_t rx_pkts;
	uint64_t tx_pkts;
	uint64_t tx_drop;
	uint64_t tx_ring_full;
	uint64_t tx_bp_retry;
	uint64_t tx_bp_ok;
	uint64_t tx_oom;
	uint32_t roam_cnt;
	uint32_t rejoin_cnt;
	uint32_t disc_cnt;
	uint32_t link_loss;
	uint32_t deauth_cnt;
	uint32_t bmiss_cnt;
	int32_t last_reason;
	uint32_t vdev_dirty;
	/* Wave-3 cold-boot & disconnect/join root-cause counters (strictly zero-PII). */
	uint32_t boot_ms;
	uint64_t ctrl_tx;
	uint64_t ctrl_tx_drop;
	uint32_t join_ok;
	uint32_t join_fail;
	uint32_t join_nf;
	uint32_t join_to;
	uint32_t join_key;
	uint32_t join_rej;
	uint32_t nf_retry_ok;
	uint32_t disc_to;
	uint32_t deauth_inact;
	uint32_t deauth_auth;
	/* Wave-5 dark-screen multicast chatter filter telemetry (strictly zero-PII). */
	uint64_t dark_mcast_drop;
	/* Wave-6 weak-signal anti-jitter & ARP/NDP recovery telemetry (strictly zero-PII). */
	uint32_t weak_sig;
	uint32_t weak_holds;
	uint64_t arp_ndp_rx;
	/* Wave-7 explicit hotspot/SSID switch telemetry (strictly zero-PII). */
	uint32_t net_switch;
};

static inline size_t
wlan_format_wifi_stats(char *buf, size_t cap, const struct wlan_wifi_stats_snap *s)
{
	int n;

	if (buf == NULL || cap == 0u || s == NULL) {
		return 0u;
	}
	n = snprintf(buf, cap,
	    "stage=%u state=%u freq=%u rssi=%d aspm_armed=%u l1ss=%u "
	    "hp_live=%u hp_peak_kib=%u hp_oom=%u hp_bad_frees=%u "
	    "hot_resets=%u cycles=%u rddm=%u burst_yields=%u dark_wakes=%u hs_caps=%u "
	    "dark_scan_ms=%u dark_scan_coal=%u scan_coal=%u ctrl_fast_flush=%llu "
	    "rx_pkts=%llu tx_pkts=%llu tx_drop=%llu tx_ring_full=%llu "
	    "tx_bp_retry=%llu tx_bp_ok=%llu tx_oom=%llu "
	    "roam_cnt=%u rejoin_cnt=%u disc_cnt=%u link_loss=%u "
	    "deauth_cnt=%u bmiss_cnt=%u last_reason=%d vdev_dirty=%u "
	    "boot_ms=%u ctrl_tx=%llu ctrl_tx_drop=%llu "
	    "join_ok=%u join_fail=%u join_nf=%u join_to=%u join_key=%u join_rej=%u "
	    "nf_retry_ok=%u disc_to=%u deauth_inact=%u deauth_auth=%u "
	    "dark_mcast_drop=%llu weak_sig=%u weak_holds=%u arp_ndp_rx=%llu net_switch=%u",
	    s->stage, s->state, s->freq_mhz, s->rssi_dbm, s->aspm_armed, s->l1ss_ok,
	    s->hp_live, s->hp_peak_kib, s->hp_oom, s->hp_bad_frees,
	    s->hot_resets, s->power_cycles, s->rddm_seen, s->burst_yields, s->dark_wakes, s->hs_caps,
	    s->dark_scan_ms, s->dark_scan_coal, s->scan_coal, (unsigned long long)s->ctrl_fast_flush,
	    (unsigned long long)s->rx_pkts, (unsigned long long)s->tx_pkts, (unsigned long long)s->tx_drop,
	    (unsigned long long)s->tx_ring_full, (unsigned long long)s->tx_bp_retry,
	    (unsigned long long)s->tx_bp_ok, (unsigned long long)s->tx_oom,
	    s->roam_cnt, s->rejoin_cnt, s->disc_cnt, s->link_loss,
	    s->deauth_cnt, s->bmiss_cnt, s->last_reason, s->vdev_dirty,
	    s->boot_ms, (unsigned long long)s->ctrl_tx, (unsigned long long)s->ctrl_tx_drop,
	    s->join_ok, s->join_fail, s->join_nf, s->join_to, s->join_key, s->join_rej,
	    s->nf_retry_ok, s->disc_to, s->deauth_inact, s->deauth_auth,
	    (unsigned long long)s->dark_mcast_drop, s->weak_sig, s->weak_holds,
	    (unsigned long long)s->arp_ndp_rx, s->net_switch);
	if (n < 0) {
		buf[0] = '\0';
		return 0u;
	}
	if ((size_t)n >= cap) {
		buf[cap - 1u] = '\0';
		return cap - 1u;
	}
	return (size_t)n;
}
/* ---- End pure Wave-2 TX backpressure, roam classifier & telemetry formatter --------------------- */

/* ---- Pure Wave-53 FW-fault / RDDM instant 5G failover helpers (host-testable, FP_ARITH=0) ------- */
static inline bool __attribute__((unused))
wlan_w53_should_trigger_failover(bool fw_faulted, bool already_faulted)
{
	return fw_faulted && !already_faulted;
}

static inline int
wlan_w53_effective_sta_phase(uint32_t raw_state, bool fw_faulted)
{
	if (fw_faulted) {
		return REDWOOD_STA_OFF;
	}
	switch (raw_state) {
	case NW_STA_OFF:
		return REDWOOD_STA_OFF;
	case NW_STA_IDLE:
		return REDWOOD_STA_IDLE;
	case NW_STA_SCANNING:
		return REDWOOD_STA_SCANNING;
	case NW_STA_UP:
		return REDWOOD_STA_JOINED;
	default:
		return REDWOOD_STA_JOINING;
	}
}

static inline uint32_t
wlan_w53_effective_stats_state(uint32_t raw_state, bool fw_faulted)
{
	return fw_faulted ? NW_STA_OFF : raw_state;
}

static inline size_t
wlan_w53_format_rddm_info(char *buf, size_t cap, bool fw_faulted, uint32_t failovers,
    const struct hakios_dada_wifi_rddm_snap *rd)
{
	int n;
	uint32_t rddm_seen = rd != NULL ? rd->rddm_seen : 0u;
	uint32_t faults = rd != NULL ? rd->fault_count : 0u;
	uint64_t at_ms = rd != NULL ? rd->rddm_at_ms : 0ULL;
	uint32_t ee = rd != NULL ? rd->last_ee : 0u;
	uint32_t mhist = rd != NULL ? rd->last_mhist : 0u;
	uint32_t bhist = rd != NULL ? rd->last_bhist : 0u;
	uint32_t err = rd != NULL ? rd->last_err : 0u;
	uint32_t dbg0 = rd != NULL ? rd->last_dbg0 : 0u;
	uint32_t dbg1 = rd != NULL ? rd->last_dbg1 : 0u;
	uint32_t dbg2 = rd != NULL ? rd->last_dbg2 : 0u;
	uint32_t sfr_ok = rd != NULL ? rd->sfr_valid : 0u;
	const char *sfr = (rd != NULL && rd->sfr[0] != '\0') ? rd->sfr : "none";
	const char *hint = (rd != NULL && rd->hint[0] != '\0') ? rd->hint : "none";

	if (buf == NULL || cap == 0u) {
		return 0u;
	}
	n = snprintf(buf, cap,
	    "rddm=%u faulted=%u faults=%u failovers=%u at_ms=%llu "
	    "ee=%#x mhist=%#x bhist=%#x err=%#x dbg=%#x,%#x,%#x "
	    "sfr_ok=%u sfr=%s hint=%s",
	    rddm_seen, fw_faulted ? 1u : 0u, faults, failovers, (unsigned long long)at_ms,
	    ee, mhist, bhist, err, dbg0, dbg1, dbg2, sfr_ok, sfr, hint);
	if (n < 0) {
		buf[0] = '\0';
		return 0u;
	}
	if ((size_t)n >= cap) {
		buf[cap - 1u] = '\0';
		return cap - 1u;
	}
	return (size_t)n;
}
/* ---- End pure Wave-53 FW-fault / RDDM instant 5G failover helpers ------------------------------- */

/* ---- the link behind en0 ---- */

/* Wave-17: 8-slot lock-free CAS linearizer for concurrent scattered multi-mbuf TX (0 mutexes, 0 stack bloat). */
#define WLAN_TX_LIN_SLOTS 8u
static uint8_t tx_lin_bufs[WLAN_TX_LIN_SLOTS][REDWOOD_NET_FRAME_MAX];
static volatile uint32_t tx_lin_busy_mask;
static uint64_t tx_frames, tx_dropped, rx_frames, dark_mcast_dropped, arp_ndp_rx_frames;
static uint64_t tx_ring_full, tx_bp_retries, tx_bp_recovered, tx_oom, ctrl_fast_flushes;
static uint64_t ctrl_tx_frames, ctrl_tx_dropped;
static volatile uint64_t last_ctrl_tx_ms, last_dns_tx_ms, last_traffic_ms, wlan_rssi_ema_state, wlan_rssi_sample_ms;
static volatile uint32_t rx_batch_pending, wlan_assoc_epoch, wlan_sta_state_cached;
static volatile uint32_t wlan_fw_faulted, wlan_fw_failover_count, wlan_fw_recovery_count;
static volatile unsigned pkt_log_left, arp_log_left;

static uint64_t cont_ms(void);

static int32_t
wlan_rssi_sample(const struct nw_wifi_status *st, bool *weak_out, bool allow_update)
{
	if (st == NULL || st->state != NW_STA_UP) {
		if (allow_update) {
			__atomic_store_n(&wlan_rssi_ema_state, 0ULL, __ATOMIC_RELEASE);
			__atomic_store_n(&wlan_rssi_sample_ms, 0ULL, __ATOMIC_RELEASE);
		}
		if (weak_out != NULL) {
			*weak_out = false;
		}
		return st != NULL ? (int32_t)st->signal_dbm : 0;
	}
	uint64_t tag = wlan_rssi_make_tag(st->bssid, st->freq_mhz) & 0xffffffffffULL;
	uint64_t cur = __atomic_load_n(&wlan_rssi_ema_state, __ATOMIC_ACQUIRE);
	int32_t smooth = (int32_t)st->signal_dbm;
	bool weak = false;
	bool same_tag = (((cur >> 17) & 1ULL) != 0ULL) && ((cur >> 24) == tag);

	if (!allow_update) {
		if (same_tag && wlan_rssi_decode_state(cur, &smooth, &weak)) {
			if (weak_out != NULL) {
				*weak_out = weak;
			}
			return smooth;
		}
		if (weak_out != NULL) {
			*weak_out = (smooth <= WLAN_WEAK_RSSI_ENTER_DBM && smooth >= -110);
		}
		return smooth;
	}
	uint64_t now = cont_ms();
	if (same_tag) {
		uint64_t last = __atomic_load_n(&wlan_rssi_sample_ms, __ATOMIC_ACQUIRE);
		if (last != 0ULL && now >= last && (now - last) < 200ULL) {
			if (wlan_rssi_decode_state(cur, &smooth, &weak)) {
				if (weak_out != NULL) {
					*weak_out = weak;
				}
				return smooth;
			}
		}
		if (!__atomic_compare_exchange_n(&wlan_rssi_sample_ms, &last, now, false,
		    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
			cur = __atomic_load_n(&wlan_rssi_ema_state, __ATOMIC_ACQUIRE);
			if ((((cur >> 17) & 1ULL) != 0ULL) && ((cur >> 24) == tag) &&
			    wlan_rssi_decode_state(cur, &smooth, &weak)) {
				if (weak_out != NULL) {
					*weak_out = weak;
				}
				return smooth;
			}
		}
	} else {
		__atomic_store_n(&wlan_rssi_sample_ms, now, __ATOMIC_RELEASE);
	}

	for (unsigned tries = 0u; tries < 8u; tries++) {
		uint64_t next = wlan_rssi_ema_update(cur, (int32_t)st->signal_dbm, tag, &smooth, &weak);
		if (next == cur ||
		    __atomic_compare_exchange_n(&wlan_rssi_ema_state, &cur, next, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
			break;
		}
	}
	if (weak_out != NULL) {
		*weak_out = weak;
	}
	return smooth;
}

static inline bool
wlan_rssi_is_weak_cached(void)
{
	uint64_t s = __atomic_load_n(&wlan_rssi_ema_state, __ATOMIC_ACQUIRE);
	return (((s >> 17) & 1ULL) != 0ULL) && (((s >> 16) & 1ULL) != 0ULL);
}

struct hakios_dada_wlan_link_hint {
	uint64_t delivered;
	uint64_t dark_drop;
	uint32_t weak_sig;
	uint32_t ctrl_tx_recent;
	uint32_t assoc_epoch;
	uint32_t sta_state;
};

void hakios_dada_wlan_get_activity(uint64_t *delivered_out, uint64_t *dark_drop_out);
void hakios_dada_wlan_get_link_hint(struct hakios_dada_wlan_link_hint *out);

void
hakios_dada_wlan_get_activity(uint64_t *delivered_out, uint64_t *dark_drop_out)
{
	if (delivered_out != NULL) {
		*delivered_out = __atomic_load_n(&rx_frames, __ATOMIC_RELAXED) +
		    __atomic_load_n(&tx_frames, __ATOMIC_RELAXED);
	}
	if (dark_drop_out != NULL) {
		*dark_drop_out = __atomic_load_n(&dark_mcast_dropped, __ATOMIC_RELAXED);
	}
}

void
hakios_dada_wlan_get_link_hint(struct hakios_dada_wlan_link_hint *out)
{
	uint64_t lctx, ldns;

	if (out == NULL) {
		return;
	}
	out->delivered = __atomic_load_n(&rx_frames, __ATOMIC_RELAXED) +
	    __atomic_load_n(&tx_frames, __ATOMIC_RELAXED);
	out->dark_drop = __atomic_load_n(&dark_mcast_dropped, __ATOMIC_RELAXED);
	out->weak_sig = wlan_rssi_is_weak_cached() ? 1u : 0u;
	out->ctrl_tx_recent = 0u;
	out->assoc_epoch = __atomic_load_n(&wlan_assoc_epoch, __ATOMIC_ACQUIRE);
	out->sta_state = __atomic_load_n(&wlan_sta_state_cached, __ATOMIC_ACQUIRE);
	lctx = __atomic_load_n(&last_ctrl_tx_ms, __ATOMIC_ACQUIRE);
	ldns = __atomic_load_n(&last_dns_tx_ms, __ATOMIC_ACQUIRE);
	if (lctx != 0ULL || ldns != 0ULL) {
		uint64_t now = cont_ms();
		/* 600 ms covers RFC 4861 MAX_RA_DELAY_TIME (500 ms) + DHCPv4 renew RTT; 150 ms covers bright DNS RTT. */
		if ((lctx != 0ULL && now >= lctx && (now - lctx) < 600ULL) ||
		    (ldns != 0ULL && now >= ldns && (now - ldns) < 150ULL)) {
			out->ctrl_tx_recent = 1u;
		}
	}
}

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

		if (wlan_try_consume_pkt_log(&arp_log_left) && wlan_try_consume_pkt_log(&pkt_log_left)) {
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

static int
wlan_tx_lin_acquire(void)
{
	for (unsigned spins = 0u; ; spins++) {
		uint32_t mask = __atomic_load_n(&tx_lin_busy_mask, __ATOMIC_ACQUIRE);
		for (unsigned i = 0u; i < WLAN_TX_LIN_SLOTS; i++) {
			uint32_t bit = 1u << i;
			if ((mask & bit) == 0u) {
				if (__atomic_compare_exchange_n(&tx_lin_busy_mask, &mask, mask | bit,
				    true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
					return (int)i;
				}
				break;
			}
		}
		if (spins < 64u) {
#if defined(__aarch64__) || defined(__arm64__)
			__asm__ volatile("yield" ::: "memory");
#endif
		} else {
			delay_for_interval(50u, NSEC_PER_USEC);
		}
	}
}

static inline void
wlan_tx_lin_release(int slot)
{
	if (slot >= 0 && (unsigned)slot < WLAN_TX_LIN_SLOTS) {
		__atomic_fetch_and(&tx_lin_busy_mask, ~(1u << (unsigned)slot), __ATOMIC_RELEASE);
	}
}

static bool
link_transmit(mbuf_t packet, size_t length)
{
	const uint8_t *frame_ptr = NULL;
	int lin_slot = -1;
	bool is_ctrl, is_dns, weak_sig;
	bool did_ring_bp = false;
	bool ok = false;
	uint32_t bp_attempt = 0u, oom_attempt = 0u;
	uint32_t tx_csum_flags = 0u;

	if (packet == NULL || length < 14u || length > REDWOOD_NET_FRAME_MAX ||
	    (nw_wifi_tx == NULL && nw_wifi_tx_ex == NULL) ||
	    __atomic_load_n(&wlan_fw_faulted, __ATOMIC_ACQUIRE) != 0u) {
		__atomic_fetch_add(&tx_dropped, 1ULL, __ATOMIC_RELAXED);
		return false;
	}
#if !defined(_STUB_KPI_MBUF_H_) && !defined(_V17_W_FULL_MBUF_H_)
	if (redwood_net_get_csum_offload != NULL && redwood_net_get_csum_offload() >= 2u) {
		mbuf_csum_request_flags_t csum_req = 0;
		if (mbuf_get_csum_requested(packet, &csum_req, NULL) == 0 && csum_req != 0) {
			tx_csum_flags = 1u;
		}
	}
#endif
#if !defined(_STUB_KPI_MBUF_H_)
	/* Wave-17 zero-copy contiguous single-mbuf TX fast-path (0 mbuf_copydata, 0 locks). */
	if (mbuf_next(packet) == NULL && mbuf_len(packet) >= length) {
		frame_ptr = (const uint8_t *)mbuf_data(packet);
	}
#endif
	if (frame_ptr == NULL) {
		lin_slot = wlan_tx_lin_acquire();
		if (mbuf_copydata(packet, 0, length, tx_lin_bufs[lin_slot]) != 0) {
			wlan_tx_lin_release(lin_slot);
			__atomic_fetch_add(&tx_dropped, 1ULL, __ATOMIC_RELAXED);
			return false;
		}
		frame_ptr = tx_lin_bufs[lin_slot];
	}
	is_ctrl = wlan_is_ctrl_l2_frame(frame_ptr, length);
	is_dns = !is_ctrl && wlan_is_dns_udp_frame(frame_ptr, length);
	weak_sig = wlan_rssi_is_weak_cached();
	for (;;) {
		int rc = (nw_wifi_tx_ex != NULL) ? nw_wifi_tx_ex(frame_ptr, length, tx_csum_flags) :
		    nw_wifi_tx(frame_ptr, length);

		if (rc == 0) {
			uint64_t now_tx = cont_ms();
			if (is_ctrl) {
				__atomic_store_n(&last_ctrl_tx_ms, now_tx, __ATOMIC_RELEASE);
			} else if (is_dns) {
				__atomic_store_n(&last_dns_tx_ms, now_tx, __ATOMIC_RELEASE);
			}
			wlan_wake_driver();
			if (did_ring_bp) {
				__atomic_fetch_add(&tx_bp_recovered, 1ULL, __ATOMIC_RELAXED);
			}
			__atomic_fetch_add(&tx_frames, 1ULL, __ATOMIC_RELAXED);
			__atomic_store_n(&last_traffic_ms, now_tx, __ATOMIC_RELAXED);
			if (is_ctrl) {
				__atomic_fetch_add(&ctrl_tx_frames, 1ULL, __ATOMIC_RELAXED);
			}
			if (__atomic_load_n(&pkt_log_left, __ATOMIC_RELAXED) != 0u) {
				log_l2_diag("tx", frame_ptr, length);
			}
			ok = true;
			break;
		}
		if (rc == -2) {
			uint32_t wait_us = wlan_tx_backpressure_wait_us_ex(rc, is_ctrl, weak_sig, bp_attempt);

			/* Queue is full (>=256 frames that each woke driver); avoid spurious wakeups, yield briefly to drain. */
			__atomic_fetch_add(&tx_ring_full, 1ULL, __ATOMIC_RELAXED);
			if (wait_us != 0u) {
				__atomic_fetch_add(&tx_bp_retries, 1ULL, __ATOMIC_RELAXED);
				did_ring_bp = true;
				delay_for_interval(wait_us, NSEC_PER_USEC);
				bp_attempt++;
				continue;
			}
		} else if (rc == -3) {
			uint32_t wait_us = wlan_tx_backpressure_wait_us_ex(rc, is_ctrl, weak_sig, oom_attempt);

			__atomic_fetch_add(&tx_oom, 1ULL, __ATOMIC_RELAXED);
			wlan_wake_driver();
			if (wait_us != 0u) {
				delay_for_interval(wait_us, NSEC_PER_USEC);
				oom_attempt++;
				continue;
			}
		}
		__atomic_fetch_add(&tx_dropped, 1ULL, __ATOMIC_RELAXED);
		if (is_ctrl) {
			__atomic_fetch_add(&ctrl_tx_dropped, 1ULL, __ATOMIC_RELAXED);
		}
		ok = false;
		break;
	}
	wlan_tx_lin_release(lin_slot);
	return ok;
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
static volatile uint64_t last_air_scan_ms, link_up_ms, dhcp_ack_ms, last_lost_ms;
static volatile bool vdev_dirty;
static bool disconnecting_expected;
static volatile uint32_t disconnect_count, link_loss_count, deauth_count, bmiss_loss_count;
static volatile uint32_t dark_scan_coalesced, scan_coalesced, roam_count, rejoin_count, net_switch_count;
static volatile uint32_t join_ok_count, join_fail_count, join_nf_count, join_to_count;
static volatile uint32_t join_key_count, join_rej_count, nf_retry_ok_count, disc_to_count;
static volatile uint32_t deauth_inact_count, deauth_auth_count;
static volatile int32_t last_lost_reason;
/* Station-thread-only previous association metadata for roam/rejoin detection (never exported/logged). */
static uint8_t last_joined_ssid[32], last_joined_bssid[6];
static uint8_t last_joined_ssid_len;
static uint32_t last_joined_freq;
static bool last_joined_valid;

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
	__atomic_store_n(&dhcp_ack_ms, 0ULL, __ATOMIC_RELEASE);
	if (result == NW_RES_OK && __atomic_load_n(&wlan_fw_faulted, __ATOMIC_ACQUIRE) == 0u) {
		bool verbose = hakios_dada_wifi_verbose != NULL && hakios_dada_wifi_verbose() != 0;

		__atomic_store_n(&link_up_ms, cont_ms(), __ATOMIC_RELEASE);
		__atomic_store_n(&wlan_sta_state_cached, NW_STA_UP, __ATOMIC_RELEASE);
		__atomic_store_n(&pkt_log_left, verbose ? 20u : 8u, __ATOMIC_RELEASE);
		__atomic_store_n(&arp_log_left, verbose ? 20u : 2u, __ATOMIC_RELEASE);
		if (!redwood_sta_busy()) {
			redwood_net_link_state(true);
		}
	} else {
		__atomic_store_n(&link_up_ms, 0ULL, __ATOMIC_RELEASE);
		__atomic_store_n(&last_air_scan_ms, 0ULL, __ATOMIC_RELEASE);
		__atomic_store_n(&last_ctrl_tx_ms, 0ULL, __ATOMIC_RELEASE);
		__atomic_store_n(&last_dns_tx_ms, 0ULL, __ATOMIC_RELEASE);
		__atomic_store_n(&wlan_rssi_ema_state, 0ULL, __ATOMIC_RELEASE);
		__atomic_store_n(&wlan_rssi_sample_ms, 0ULL, __ATOMIC_RELEASE);
		__atomic_store_n(&wlan_sta_state_cached, NW_STA_IDLE, __ATOMIC_RELEASE);
		__atomic_store_n(&vdev_dirty, true, __ATOMIC_RELEASE);
		redwood_net_link_state(false);
	}
	__atomic_store_n(&ev_join_done, 1, __ATOMIC_RELEASE);
}

static void wlan_air_cache_reset(void);

static void
ev_lost(int reason)
{
	if (__atomic_load_n(&wlan_fw_faulted, __ATOMIC_ACQUIRE) != 0u) {
		/* Wave-82: nw_sta_restart() emits link_lost(0) after RDDM already downed en0 & notified iOS. */
		__atomic_store_n(&wlan_sta_state_cached, NW_STA_OFF, __ATOMIC_RELEASE);
		say("link_lost(%d) suppressed while fw-fault latch active\n", reason);
		return;
	}
	__atomic_store_n(&link_up_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&dhcp_ack_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&last_air_scan_ms, 0ULL, __ATOMIC_RELEASE);
	wlan_air_cache_reset();   /* force fresh air scan on immediate reconnect after drop */
	__atomic_store_n(&last_ctrl_tx_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&last_dns_tx_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wlan_rssi_ema_state, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wlan_rssi_sample_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wlan_sta_state_cached, NW_STA_IDLE, __ATOMIC_RELEASE);
	__atomic_store_n(&vdev_dirty, true, __ATOMIC_RELEASE);
	redwood_net_link_state(false);
	wlan_wake_driver();
	if (__atomic_load_n(&disconnecting_expected, __ATOMIC_ACQUIRE)) {
		say("disconnect confirmed (%d)\n", reason);
		return;
	}
	__atomic_store_n(&last_lost_reason, (int32_t)reason, __ATOMIC_RELEASE);
	__atomic_store_n(&last_lost_ms, cont_ms(), __ATOMIC_RELEASE);
	uint32_t losses = __atomic_add_fetch(&link_loss_count, 1u, __ATOMIC_RELAXED);
	if (reason > 0) {
		bool is_inact = false, is_auth = false;

		__atomic_fetch_add(&deauth_count, 1u, __ATOMIC_RELAXED);
		wlan_classify_deauth_reason(reason, &is_inact, &is_auth);
		if (is_inact) {
			__atomic_fetch_add(&deauth_inact_count, 1u, __ATOMIC_RELAXED);
		}
		if (is_auth) {
			__atomic_fetch_add(&deauth_auth_count, 1u, __ATOMIC_RELAXED);
		}
	} else {
		__atomic_fetch_add(&bmiss_loss_count, 1u, __ATOMIC_RELAXED);
	}
	say("the network is lost (%d, losses=%u)\n", reason, losses);
	redwood_sta_lost(ECONNRESET);
}

void hakios_dada_wlan_on_fw_fault(int reason);

void
hakios_dada_wlan_on_fw_fault(int reason)
{
	if (__atomic_exchange_n(&wlan_fw_faulted, 1u, __ATOMIC_ACQ_REL) != 0u) {
		return;
	}
	uint32_t fo = __atomic_add_fetch(&wlan_fw_failover_count, 1u, __ATOMIC_RELAXED);
	int32_t code = (reason != 0) ? (int32_t)reason : (int32_t)-EIO;

	__atomic_store_n(&link_up_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&dhcp_ack_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&last_air_scan_ms, 0ULL, __ATOMIC_RELEASE);
	wlan_air_cache_reset();
	__atomic_store_n(&last_ctrl_tx_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&last_dns_tx_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wlan_rssi_ema_state, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wlan_rssi_sample_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wlan_sta_state_cached, NW_STA_OFF, __ATOMIC_RELEASE);
	__atomic_store_n(&vdev_dirty, true, __ATOMIC_RELEASE);
	__atomic_store_n(&last_lost_reason, code, __ATOMIC_RELEASE);
	__atomic_store_n(&last_lost_ms, cont_ms(), __ATOMIC_RELEASE);
	__atomic_fetch_add(&link_loss_count, 1u, __ATOMIC_RELAXED);
	redwood_net_link_state(false);
	say("firmware fault/RDDM (reason=%d, failovers=%u): en0 link downed for immediate 5G failover\n",
	    code, fo);
	redwood_sta_lost(EIO);
}

void hakios_dada_wlan_on_fw_recovered(void);

void
hakios_dada_wlan_on_fw_recovered(void)
{
	if (__atomic_exchange_n(&wlan_fw_faulted, 0u, __ATOMIC_ACQ_REL) != 0u) {
		uint32_t rec = __atomic_add_fetch(&wlan_fw_recovery_count, 1u, __ATOMIC_RELAXED);

		__atomic_store_n(&wlan_sta_state_cached, NW_STA_IDLE, __ATOMIC_RELEASE);
		__atomic_store_n(&vdev_dirty, false, __ATOMIC_RELEASE);
		__atomic_store_n(&last_air_scan_ms, 0ULL, __ATOMIC_RELEASE);
		wlan_air_cache_reset();
		say("firmware recovered (recoveries=%u): clearing RDDM fault latch\n", rec);
	}
}

static inline bool wlan_is_dhcpv4_ack(const uint8_t *eth, size_t len);

static void
ev_rx_ex(const uint8_t *eth, size_t len, uint32_t csum_flags)
{
	extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
	uint8_t hdr[96];
	size_t hdr_len;
	bool dark, is_ctrl;

	if (eth == NULL || len < 14) {
		return;
	}
	/* Wave-60: copy <=96 B L2/L3/L4 header once into L1-cached stack to avoid uncached Normal-NC byte reads. */
	hdr_len = len < sizeof(hdr) ? len : sizeof(hdr);
	memcpy(hdr, eth, hdr_len);
	/* Wave-17 single-pass L2 classification + batch-amortized timestamp: avoids 3x header re-parse & 64x cont_ms() per burst. */
	dark = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
	is_ctrl = wlan_is_ctrl_l2_frame(hdr, hdr_len);
	if (dark) {
		if (__atomic_load_n(&last_ctrl_tx_ms, __ATOMIC_RELAXED) != 0ULL) {
			__atomic_store_n(&last_ctrl_tx_ms, 0ULL, __ATOMIC_RELEASE);
		}
		if (__atomic_load_n(&last_dns_tx_ms, __ATOMIC_RELAXED) != 0ULL) {
			__atomic_store_n(&last_dns_tx_ms, 0ULL, __ATOMIC_RELEASE);
		}
		if ((hdr[0] & 1u) != 0u && !is_ctrl) {
			__atomic_fetch_add(&dark_mcast_dropped, 1ULL, __ATOMIC_RELAXED);
			return;
		}
	} else if (is_ctrl) {
		if (__atomic_load_n(&last_ctrl_tx_ms, __ATOMIC_RELAXED) != 0ULL) {
			__atomic_store_n(&last_ctrl_tx_ms, 0ULL, __ATOMIC_RELEASE);
		}
	} else if (__atomic_load_n(&last_dns_tx_ms, __ATOMIC_RELAXED) != 0ULL &&
	    wlan_is_dns_udp_frame(hdr, hdr_len)) {
		__atomic_store_n(&last_dns_tx_ms, 0ULL, __ATOMIC_RELEASE);
	}
	__atomic_fetch_add(&rx_frames, 1ULL, __ATOMIC_RELAXED);
	if (is_ctrl || __atomic_load_n(&rx_batch_pending, __ATOMIC_RELAXED) == 0u) {
		uint64_t rx_now = cont_ms();
		__atomic_store_n(&last_traffic_ms, rx_now, __ATOMIC_RELAXED);
		if (is_ctrl && __atomic_load_n(&dhcp_ack_ms, __ATOMIC_RELAXED) == 0ULL &&
		    wlan_is_dhcpv4_ack(eth, len)) {
			__atomic_store_n(&dhcp_ack_ms, rx_now, __ATOMIC_RELEASE);
		}
	}
	if (__atomic_load_n(&pkt_log_left, __ATOMIC_RELAXED) != 0u) {
		log_l2_diag("rx", eth, len);
	}
	if (redwood_net_input_queue_csum != NULL) {
		redwood_net_input_queue_csum(eth, len, (csum_flags & 1u) != 0u);
	} else {
		redwood_net_input_queue(eth, len);
	}
	if (is_ctrl) {
		/* Flush EAPOL/ARP/DHCPv4/ICMPv6-RA/NDP/DHCPv6 immediately so control plane never waits for batching */
		__atomic_fetch_add(&ctrl_fast_flushes, 1ULL, __ATOMIC_RELAXED);
		if (wlan_is_arp_ndp_dhcp_frame(hdr, hdr_len)) {
			__atomic_fetch_add(&arp_ndp_rx_frames, 1ULL, __ATOMIC_RELAXED);
		}
		__atomic_store_n(&rx_batch_pending, 0u, __ATOMIC_RELEASE);
		redwood_net_input_flush();
	} else {
		__atomic_store_n(&rx_batch_pending, 1u, __ATOMIC_RELEASE);
	}
}

static void
ev_rx(const uint8_t *eth, size_t len)
{
	ev_rx_ex(eth, len, 0u);
}

static const struct nw_wifi_events wlan_events = { ev_scan, ev_join, ev_lost, ev_rx };

void
hakios_dada_wlan_events(void)
{
	if (nw_wifi_set_events != NULL) {
		nw_wifi_set_events(&wlan_events);
	}
	if (nw_wifi_set_rx_ex != NULL) {
		nw_wifi_set_rx_ex(ev_rx_ex);
	}
}

/* ---- the station's operations (on redwood_sta.c's thread: they may wait) ---- */

/* wait for a flag an event sets, at most ms milliseconds: true when it was set (5 ms fast-poll first 200 ms for low-latency roams) */
static bool
wait_flag(volatile int *flag, uint32_t most)
{
	uint32_t waited = 0u;

	while (__atomic_load_n(flag, __ATOMIC_ACQUIRE) == 0 && waited < most) {
		uint32_t step = waited < 200u ? 5u : 20u;
		if (step > most - waited) {
			step = most - waited;
		}
		ms(step);
		waited += step;
	}
	return __atomic_load_n(flag, __ATOMIC_ACQUIRE) != 0;
}

/* Drain any active/in-progress association cleanly to IDLE so subsequent scans/rejoins never stall. */
static void
sta_drain_disconnect(const char *why, bool clear_lost)
{
	struct nw_wifi_status cur;

	__atomic_store_n(&link_up_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&dhcp_ack_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&last_air_scan_ms, 0ULL, __ATOMIC_RELEASE);
	wlan_air_cache_reset();
	__atomic_store_n(&last_dns_tx_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wlan_rssi_ema_state, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wlan_rssi_sample_ms, 0ULL, __ATOMIC_RELEASE);
	__atomic_store_n(&wlan_sta_state_cached, NW_STA_IDLE, __ATOMIC_RELEASE);
	if (clear_lost) {
		__atomic_store_n(&last_lost_ms, 0ULL, __ATOMIC_RELEASE);
	}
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
		unsigned waited = 0u, next_wake = 20u;

		bzero(&cur, sizeof(cur));
		while (waited < 1500u) {
			uint32_t step = waited < 100u ? 5u : 20u;
			nw_wifi_status_get(&cur);
			if (cur.state < NW_STA_AUTH) {
				break;
			}
			if (waited >= next_wake) {
				wlan_wake_driver();
				next_wake = waited + 80u;
			}
			ms(step);
			waited += step;
		}
		if (cur.state >= NW_STA_AUTH) {
			__atomic_fetch_add(&disc_to_count, 1u, __ATOMIC_RELAXED);
			say("%s: disconnect drain timed out in state %u\n", why, cur.state);
		}
	}
	__atomic_store_n(&disconnecting_expected, false, __ATOMIC_RELEASE);
}

static int
sta_power(bool on)
{
	if (!on) {
		sta_drain_disconnect("power off", true);
		if (nw_wifi_bss_clear != NULL) {
			nw_wifi_bss_clear();
		}
	} else {
		__atomic_store_n(&last_air_scan_ms, 0ULL, __ATOMIC_RELEASE);   /* ensure fresh scan immediately after radio power-on */
		wlan_air_cache_reset();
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

static int
sysctl_nx789j_wifi_stats(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	struct hakios_dada_wifi_diag wd;
	struct nw_wifi_status st;
	struct wlan_wifi_stats_snap snap;
	char buf[896];
	size_t len;

	if (req == NULL) {
		return EINVAL;
	}
	if (req->newptr != USER_ADDR_NULL) {
		return EPERM;
	}
	bzero(&wd, sizeof(wd));
	bzero(&st, sizeof(st));
	bzero(&snap, sizeof(snap));
	if (hakios_dada_wifi_get_diag != NULL) {
		hakios_dada_wifi_get_diag(&wd);
	}
	if (nw_wifi_status_get != NULL) {
		nw_wifi_status_get(&st);
	}
	bool weak_sig = false;
	bool faulted = (__atomic_load_n(&wlan_fw_faulted, __ATOMIC_ACQUIRE) != 0u) || (wd.rddm_seen != 0u);
	uint32_t eff_state = wlan_w53_effective_stats_state(st.state, faulted);
	uint32_t raw_stage = (&nw_wifi_stats != NULL) ? __atomic_load_n(&nw_wifi_stats.stage, __ATOMIC_RELAXED) : 0u;
	snap.stage = wlan_effective_stage(raw_stage, eff_state);
	snap.state = eff_state;
	snap.freq_mhz = st.freq_mhz;
	snap.rssi_dbm = wlan_rssi_sample(&st, &weak_sig, false);
	snap.aspm_armed = wd.aspm_armed;
	snap.l1ss_ok = wd.aspm_l1ss_ok;
	snap.hp_live = wd.hp_live;
	snap.hp_peak_kib = wd.hp_peak_kib;
	snap.hp_oom = wd.hp_fails;
	snap.hp_bad_frees = wd.hp_bad_frees;
	snap.hot_resets = wd.hot_resets;
	snap.power_cycles = wd.power_cycles;
	snap.rddm_seen = wd.rddm_seen;
	snap.burst_yields = wd.burst_yields;
	snap.dark_wakes = wd.dark_wakes;
	snap.hs_caps = wd.hs_poll_caps;
	snap.dark_scan_ms = __atomic_load_n(&wlan_dark_scan_ms, __ATOMIC_ACQUIRE);
	snap.dark_scan_coal = __atomic_load_n(&dark_scan_coalesced, __ATOMIC_RELAXED);
	snap.scan_coal = __atomic_load_n(&scan_coalesced, __ATOMIC_RELAXED);
	snap.ctrl_fast_flush = __atomic_load_n(&ctrl_fast_flushes, __ATOMIC_RELAXED);
	snap.rx_pkts = __atomic_load_n(&rx_frames, __ATOMIC_RELAXED);
	snap.tx_pkts = __atomic_load_n(&tx_frames, __ATOMIC_RELAXED);
	snap.tx_drop = __atomic_load_n(&tx_dropped, __ATOMIC_RELAXED);
	snap.tx_ring_full = __atomic_load_n(&tx_ring_full, __ATOMIC_RELAXED);
	snap.tx_bp_retry = __atomic_load_n(&tx_bp_retries, __ATOMIC_RELAXED);
	snap.tx_bp_ok = __atomic_load_n(&tx_bp_recovered, __ATOMIC_RELAXED);
	snap.tx_oom = __atomic_load_n(&tx_oom, __ATOMIC_RELAXED);
	snap.roam_cnt = __atomic_load_n(&roam_count, __ATOMIC_RELAXED);
	snap.rejoin_cnt = __atomic_load_n(&rejoin_count, __ATOMIC_RELAXED);
	snap.disc_cnt = __atomic_load_n(&disconnect_count, __ATOMIC_RELAXED);
	snap.link_loss = __atomic_load_n(&link_loss_count, __ATOMIC_RELAXED);
	snap.deauth_cnt = __atomic_load_n(&deauth_count, __ATOMIC_RELAXED);
	snap.bmiss_cnt = __atomic_load_n(&bmiss_loss_count, __ATOMIC_RELAXED);
	snap.last_reason = __atomic_load_n(&last_lost_reason, __ATOMIC_ACQUIRE);
	snap.vdev_dirty = __atomic_load_n(&vdev_dirty, __ATOMIC_ACQUIRE) ? 1u : 0u;
	snap.boot_ms = wd.boot_ms;
	snap.ctrl_tx = __atomic_load_n(&ctrl_tx_frames, __ATOMIC_RELAXED);
	snap.ctrl_tx_drop = __atomic_load_n(&ctrl_tx_dropped, __ATOMIC_RELAXED);
	snap.join_ok = __atomic_load_n(&join_ok_count, __ATOMIC_RELAXED);
	snap.join_fail = __atomic_load_n(&join_fail_count, __ATOMIC_RELAXED);
	snap.join_nf = __atomic_load_n(&join_nf_count, __ATOMIC_RELAXED);
	snap.join_to = __atomic_load_n(&join_to_count, __ATOMIC_RELAXED);
	snap.join_key = __atomic_load_n(&join_key_count, __ATOMIC_RELAXED);
	snap.join_rej = __atomic_load_n(&join_rej_count, __ATOMIC_RELAXED);
	snap.nf_retry_ok = __atomic_load_n(&nf_retry_ok_count, __ATOMIC_RELAXED);
	snap.disc_to = __atomic_load_n(&disc_to_count, __ATOMIC_RELAXED);
	snap.deauth_inact = __atomic_load_n(&deauth_inact_count, __ATOMIC_RELAXED);
	snap.deauth_auth = __atomic_load_n(&deauth_auth_count, __ATOMIC_RELAXED);
	snap.dark_mcast_drop = __atomic_load_n(&dark_mcast_dropped, __ATOMIC_RELAXED);
	snap.weak_sig = weak_sig ? 1u : 0u;
	snap.weak_holds = wd.wake_hold_caps;
	snap.arp_ndp_rx = __atomic_load_n(&arp_ndp_rx_frames, __ATOMIC_RELAXED);
	snap.net_switch = __atomic_load_n(&net_switch_count, __ATOMIC_RELAXED);
	len = wlan_format_wifi_stats(buf, sizeof(buf), &snap);
	return SYSCTL_OUT(req, buf, len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_wifi_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_wifi_stats, "A",
    "NX789J WCN7860 Wi-Fi 7 read-only non-PII DMA/ASPM/roam/backpressure telemetry");

static int
sysctl_nx789j_wifi_rddm_info(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	struct hakios_dada_wifi_rddm_snap rd;
	char buf[512];
	size_t len;

	if (req == NULL) {
		return EINVAL;
	}
	if (req->newptr != USER_ADDR_NULL) {
		return EPERM;
	}
	bzero(&rd, sizeof(rd));
	if (hakios_dada_wifi_get_rddm_info != NULL) {
		hakios_dada_wifi_get_rddm_info(&rd);
	}
	len = wlan_w53_format_rddm_info(buf, sizeof(buf),
	    __atomic_load_n(&wlan_fw_faulted, __ATOMIC_ACQUIRE) != 0u,
	    __atomic_load_n(&wlan_fw_failover_count, __ATOMIC_RELAXED), &rd);
	return SYSCTL_OUT(req, buf, len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_wifi_rddm_info, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_wifi_rddm_info, "A",
    "NX789J WCN7860 read-only non-PII RDDM/Q6-SFR & 5G failover diagnostics");

static int
sysctl_nx789j_wifi_csum_offload(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	int cur = (redwood_net_get_csum_offload != NULL) ? (int)redwood_net_get_csum_offload() : 0;
	int val = cur;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 2) {
		return EINVAL;
	}
	if (redwood_net_set_csum_offload != NULL) {
		redwood_net_set_csum_offload((uint32_t)val);
	}
	if (val != cur) {
		say("wifi_csum_offload: %d -> %d (0=off, 1=rx, 2=rx+tx)\n", cur, val);
	}
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_wifi_csum_offload, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_wifi_csum_offload, "I",
    "NX789J Wi-Fi HW checksum offload mode (0=off, 1=RX, 2=RX+TX)");

static int
sysctl_nx789j_wifi_csum_stats(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	uint64_t rx_hw = 0ULL, rx_sw = 0ULL, tx_hw = 0ULL;
	uint32_t mode = (redwood_net_get_csum_offload != NULL) ? redwood_net_get_csum_offload() : 0u;
	char buf[160];
	int n;

	if (req == NULL) {
		return EINVAL;
	}
	if (req->newptr != USER_ADDR_NULL) {
		return EPERM;
	}
	if (redwood_net_get_csum_stats != NULL) {
		redwood_net_get_csum_stats(&rx_hw, &rx_sw, &tx_hw);
	}
	n = snprintf(buf, sizeof(buf), "mode=%u rx_hw=%llu rx_sw=%llu tx_hw=%llu",
	    mode, (unsigned long long)rx_hw, (unsigned long long)rx_sw, (unsigned long long)tx_hw);
	if (n < 0) {
		buf[0] = '\0';
		n = 0;
	} else if ((size_t)n >= sizeof(buf)) {
		buf[sizeof(buf) - 1u] = '\0';
		n = (int)(sizeof(buf) - 1u);
	}
	return SYSCTL_OUT(req, buf, (size_t)n + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_wifi_csum_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_wifi_csum_stats, "A",
    "NX789J Wi-Fi HW checksum offload read-only counters");

static int
sysctl_nx789j_wifi_phy(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	char buf[256];
	size_t len;

	if (req == NULL) {
		return EINVAL;
	}
	if (req->newptr != USER_ADDR_NULL) {
		return EPERM;
	}
	buf[0] = '\0';
	if (nw_wifi_phy_state != NULL) {
		nw_wifi_phy_state(buf, (int)sizeof(buf));
	}
	if (buf[0] == '\0') {
		strlcpy(buf, "unavailable", sizeof(buf));
	}
	buf[sizeof(buf) - 1u] = '\0';
	len = strlen(buf);
	return SYSCTL_OUT(req, buf, len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_wifi_phy, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_wifi_phy, "A",
    "NX789J Wi-Fi live negotiated PHY/MCS/NSS/BW/ADDBA telemetry");

static int
sysctl_nx789j_wifi_he(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	int cur = (hakios_dada_wifi_he_mode != NULL) ? hakios_dada_wifi_he_mode() : 0;
	int val = cur;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 2) {
		return EINVAL;
	}
	if (hakios_dada_wifi_set_he_mode != NULL) {
		hakios_dada_wifi_set_he_mode((uint32_t)val);
	}
	if (val != cur) {
		say("wifi_he: %d -> %d (0=vht80, 1=he80, 2=he160; applies on next join)\n", cur, val);
	}
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_wifi_he, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_wifi_he, "I",
    "NX789J Wi-Fi 802.11ax HE mode (0=VHT80 default, 1=HE80, 2=HE160)");

/* ---- Pure Wave-1 scan-coalesce & DHCP/RA/handshake guard (host-testable, FP_ARITH=0) ------------ */
static inline bool
wlan_scan_should_coalesce(uint32_t state, int have_bss, bool named, bool assoc_scan, bool dark,
    uint32_t dark_override_ms, bool touch_active, bool passive_or_null, uint64_t now_ms,
    uint64_t up_ms, uint64_t last_scan_ms, uint32_t *sleep_ms_out)
{
	/* Never go off-channel while authenticating, associating, or completing 4-way handshake */
	if (state >= NW_STA_AUTH && state != NW_STA_UP) {
		if (sleep_ms_out != NULL) {
			*sleep_ms_out = 60u;
		}
		return true;
	}
	/* Protect 15 s post-association DHCPv4 + IPv6 RS/RA/DAD settlement window even if BSS cache aged out */
	if (state == NW_STA_UP && (up_ms == 0ULL || (now_ms >= up_ms && now_ms - up_ms < 15000ULL))) {
		if (sleep_ms_out != NULL) {
			*sleep_ms_out = 30u;
		}
		return true;
	}
	/* Wave-5: while associated in dark standby, never go off-channel unless dadawifi_assocscan allows it past dark_scan_ms. */
	if (state == NW_STA_UP && dark) {
		uint32_t win_ms = wlan_unjoined_scan_coalesce_ms(true, dark_override_ms);

		if (!assoc_scan || (last_scan_ms != 0ULL && now_ms >= last_scan_ms && now_ms - last_scan_ms < (uint64_t)win_ms)) {
			if (sleep_ms_out != NULL) {
				*sleep_ms_out = 40u;
			}
			return true;
		}
	}
	if (have_bss > 0) {
		if (state >= NW_STA_AUTH && !assoc_scan) {
			if (sleep_ms_out != NULL) {
				*sleep_ms_out = 40u;
			}
			return true;
		}
		if (state == NW_STA_UP && !named && last_scan_ms != 0ULL &&
		    now_ms >= last_scan_ms && now_ms - last_scan_ms < 20000ULL) {
			if (sleep_ms_out != NULL) {
				*sleep_ms_out = 40u;
			}
			return true;
		}
	}
	/*
	 * Unjoined scan coalescing:
	 *   - Bright screen with have_bss > 0 & !named: 4.5 s (or 180 s during active scrolling); have_bss == 0 or named scans immediately.
	 *   - Dark screen (panel off): ALWAYS honor wlan_dark_scan_ms (both wildcard and background named AutoJoin probes,
	 *     and even when have_bss == 0) so an RF dead zone never triggers continuous 38-ch active RF scan storms during dark standby.
	 */
	if (state < NW_STA_AUTH && last_scan_ms != 0ULL && (dark || (!named && have_bss > 0))) {
		uint32_t win_ms = wlan_unjoined_scan_coalesce_ms(dark, dark_override_ms);

		if (!dark && passive_or_null) {
			win_ms = wlan_bright_touch_scan_coalesce_ms(touch_active, win_ms);
		}
		if (now_ms >= last_scan_ms && now_ms - last_scan_ms < (uint64_t)win_ms) {
			if (sleep_ms_out != NULL) {
				*sleep_ms_out = 20u;
			}
			return true;
		}
	}
	return false;
}

/* Wave-6 extension: during active bright weak-signal (-75..-88 dBm) traffic, extend assoc_scan wildcard cooldown 20 s -> 45 s. */
static inline bool
wlan_scan_should_coalesce_ex(uint32_t state, int have_bss, bool named, bool assoc_scan, bool dark,
    uint32_t dark_override_ms, bool touch_active, bool passive_or_null, bool weak_active_traffic,
    uint64_t now_ms, uint64_t up_ms, uint64_t last_scan_ms, uint32_t *sleep_ms_out)
{
	if (wlan_scan_should_coalesce(state, have_bss, named, assoc_scan, dark, dark_override_ms,
	    touch_active, passive_or_null, now_ms, up_ms, last_scan_ms, sleep_ms_out)) {
		return true;
	}
	if (state == NW_STA_UP && !dark && !named && weak_active_traffic && have_bss > 0 &&
	    last_scan_ms != 0ULL && now_ms >= last_scan_ms && (now_ms - last_scan_ms) < 45000ULL) {
		if (sleep_ms_out != NULL) {
			*sleep_ms_out = 40u;
		}
		return true;
	}
	return false;
}
/* ---- End pure Wave-1 scan-coalesce & DHCP/RA/handshake guard ------------------------------------ */

/* ---- Pure Wave-56 per-channel air-scan cooldown (modeled on UniXNU WifiScanPolicy.h, FP_ARITH=0) -- */
#define WLAN_AIR_SCAN_CHANNELS 64u

struct wlan_air_scan_cache {
	uint64_t every_ms;
	uint16_t mhz[WLAN_AIR_SCAN_CHANNELS];
	uint64_t at_ms[WLAN_AIR_SCAN_CHANNELS];
};

static inline void
wlan_air_scan_reset(struct wlan_air_scan_cache *air)
{
	if (air == NULL) {
		return;
	}
	air->every_ms = 0ULL;
	for (uint32_t i = 0u; i < WLAN_AIR_SCAN_CHANNELS; i++) {
		air->mhz[i] = 0u;
		air->at_ms[i] = 0ULL;
	}
}

static inline void
wlan_air_scan_mark(struct wlan_air_scan_cache *air, const uint16_t *freqs, uint32_t count, uint64_t now_ms)
{
	if (air == NULL || now_ms == 0ULL) {
		return;
	}
	if (freqs == NULL || count == 0u) {
		air->every_ms = now_ms;
		return;
	}
	for (uint32_t i = 0u; i < count; i++) {
		uint16_t f = freqs[i];
		if (f == 0u || f >= 5925u) {
			continue;
		}
		uint32_t place = 0u;
		for (uint32_t s = 0u; s < WLAN_AIR_SCAN_CHANNELS; s++) {
			if (air->mhz[s] == f) {
				place = s;
				break;
			}
			if (air->at_ms[s] < air->at_ms[place]) {
				place = s;
			}
		}
		air->mhz[place] = f;
		air->at_ms[place] = now_ms;
	}
}

static inline bool
wlan_air_scan_ts_recent(uint64_t at_ms, uint64_t now_ms, uint64_t win_ms)
{
	return at_ms != 0ULL && now_ms >= at_ms && (now_ms - at_ms) < win_ms;
}

/* Returns true if EVERY requested 2.4/5 GHz channel (or full-band sweep when count==0) was scanned within win_ms. */
static inline bool
wlan_air_scan_all_recent(const struct wlan_air_scan_cache *air, const uint16_t *freqs, uint32_t count,
    uint64_t now_ms, uint64_t win_ms)
{
	if (air == NULL || win_ms == 0ULL) {
		return false;
	}
	if (wlan_air_scan_ts_recent(air->every_ms, now_ms, win_ms)) {
		return true;
	}
	if (freqs == NULL || count == 0u) {
		return false;
	}
	bool checked_any = false;
	for (uint32_t i = 0u; i < count; i++) {
		uint16_t f = freqs[i];
		if (f == 0u || f >= 5925u) {
			continue;
		}
		checked_any = true;
		uint32_t s = 0u;
		while (s < WLAN_AIR_SCAN_CHANNELS && air->mhz[s] != f) {
			s++;
		}
		if (s == WLAN_AIR_SCAN_CHANNELS || !wlan_air_scan_ts_recent(air->at_ms[s], now_ms, win_ms)) {
			return false;
		}
	}
	return checked_any;
}

static inline uint32_t
wlan_coalesced_pace_ms(uint32_t state, bool dark, bool named, uint32_t base_sleep_ms)
{
	/* Pace bright settled associated coalesced scans (~1500 ms, interruptible on join/power/leave) so Settings never spins 40x/min. */
	if (state == NW_STA_UP && !dark && !named) {
		return base_sleep_ms > 1500u ? base_sleep_ms : 1500u;
	}
	return base_sleep_ms;
}

static inline bool
wlan_is_dhcpv4_ack(const uint8_t *eth, size_t len)
{
	if (eth == NULL || len < 14u + 20u + 8u + 243u) {
		return false;
	}
	uint16_t etype = (uint16_t)((uint16_t)eth[12] << 8 | eth[13]);
	if (etype != 0x0800u || eth[23] != 17u) {
		return false;
	}
	bool ip4_first_frag = ((eth[20] & 0x1fu) == 0u && eth[21] == 0u);
	size_t ihl = (size_t)(eth[14] & 0x0fu) * 4u;
	if (!ip4_first_frag || ihl < 20u || len < 14u + ihl + 8u + 243u) {
		return false;
	}
	const uint8_t *udp = eth + 14u + ihl;
	uint16_t sp = (uint16_t)((uint16_t)udp[0] << 8 | udp[1]);
	uint16_t dp = (uint16_t)((uint16_t)udp[2] << 8 | udp[3]);
	if (sp != 67u || dp != 68u) {
		return false;
	}
	const uint8_t *bootp = udp + 8u;
	if (bootp[236] != 99u || bootp[237] != 130u || bootp[238] != 83u || bootp[239] != 99u) {
		return false;
	}
	size_t opt = 240u, max_opt = len - (14u + ihl + 8u);
	while (opt < max_opt && bootp[opt] != 255u) {
		if (bootp[opt] == 0u) {
			opt++;
			continue;
		}
		if (opt + 2u > max_opt) {
			break;
		}
		size_t olen = bootp[opt + 1u];
		if (olen > max_opt - (opt + 2u)) {
			break;
		}
		if (bootp[opt] == 53u && olen >= 1u) {
			return bootp[opt + 2u] == 5u;   /* RFC 2132 DHCPACK */
		}
		opt += 2u + olen;
	}
	return false;
}

static inline bool
wlan_post_assoc_settled(uint64_t now_ms, uint64_t up_ms, uint64_t ack_ms)
{
	if (up_ms == 0ULL || now_ms < up_ms) {
		return false;
	}
	if (now_ms - up_ms >= 15000ULL) {
		return true;
	}
	/* Once DHCPv4 ACK arrived for this association, 200 ms settles ARP + IPv6 RS/RA so Settings populates immediately. */
	if (ack_ms != 0ULL && ack_ms >= up_ms && now_ms >= ack_ms && (now_ms - ack_ms) >= 200ULL) {
		return true;
	}
	return false;
}

static inline bool
wlan_scan_should_coalesce_w56(uint32_t state, int have_bss, bool named, bool assoc_scan, bool dark,
    uint32_t dark_override_ms, bool touch_active, bool passive_or_null, bool weak_active_traffic,
    uint64_t now_ms, uint64_t up_ms, uint64_t ack_ms, uint64_t last_scan_ms, uint32_t *sleep_ms_out)
{
	uint64_t eff_up = up_ms;
	uint64_t eff_now = now_ms;
	uint64_t eff_last = last_scan_ms;

	if (state == NW_STA_UP && wlan_post_assoc_settled(now_ms, up_ms, ack_ms)) {
		if (eff_now <= 15000ULL) {
			eff_now += 15001ULL;
			if (eff_last != 0ULL) {
				eff_last += 15001ULL;
			}
		}
		eff_up = eff_now - 15000ULL;
	}
	return wlan_scan_should_coalesce_ex(state, have_bss, named, assoc_scan, dark, dark_override_ms,
	    touch_active, passive_or_null, weak_active_traffic, eff_now, eff_up, eff_last, sleep_ms_out);
}
/* ---- End pure Wave-56 per-channel air-scan cooldown --------------------------------------------- */

static LCK_GRP_DECLARE(wlan_air_lck_grp, "dwlan-air");
static LCK_MTX_DECLARE(wlan_air_lock, &wlan_air_lck_grp);
static struct wlan_air_scan_cache wlan_air_cache;

static void
wlan_air_cache_reset(void)
{
	lck_mtx_lock(&wlan_air_lock);
	wlan_air_scan_reset(&wlan_air_cache);
	lck_mtx_unlock(&wlan_air_lock);
}

static void
wlan_air_cache_mark(const uint16_t *freqs, uint32_t count, uint64_t now_ms)
{
	lck_mtx_lock(&wlan_air_lock);
	wlan_air_scan_mark(&wlan_air_cache, freqs, count, now_ms);
	lck_mtx_unlock(&wlan_air_lock);
}

static bool
wlan_air_cache_recent(const uint16_t *freqs, uint32_t count, uint64_t now_ms, uint64_t win_ms)
{
	bool recent;

	lck_mtx_lock(&wlan_air_lock);
	recent = wlan_air_scan_all_recent(&wlan_air_cache, freqs, count, now_ms, win_ms);
	lck_mtx_unlock(&wlan_air_lock);
	return recent;
}

static void
sta_clear_scan_cache(void)
{
	__atomic_store_n(&last_air_scan_ms, 0ULL, __ATOMIC_RELEASE);
	wlan_air_cache_reset();
}

static void
ms_interruptible(uint32_t total_ms)
{
	uint32_t done = 0u;

	while (done < total_ms) {
		if (redwood_sta_has_urgent_work != NULL && redwood_sta_has_urgent_work()) {
			break;
		}
		uint32_t step = total_ms - done;
		if (step > 40u) {
			step = 40u;
		}
		ms(step);
		done += step;
	}
}

static int
wlan_fresh_bss_count(bool joined, const uint8_t *cur_bssid)
{
	int raw_n, fresh = 0;
	uint32_t stale_limit = joined ? 120000u : 60000u;

	if (nw_wifi_bss_count == NULL) {
		return 0;
	}
	raw_n = nw_wifi_bss_count();
	if (raw_n <= 0) {
		return 0;
	}
	if (nw_wifi_bss_get == NULL) {
		return raw_n;
	}
	struct nw_bss_info *b = kalloc_data(sizeof(*b), Z_WAITOK);
	if (b == NULL) {
		return raw_n;
	}
	for (int i = 0; i < raw_n; i++) {
		if (nw_wifi_bss_get(i, b) != 0) {
			continue;
		}
		if (joined && cur_bssid != NULL && memcmp(b->bssid, cur_bssid, 6) == 0) {
			continue;
		}
		if (b->age_ms <= stale_limit) {
			fresh++;
		}
	}
	kfree_data(b, sizeof(*b));
	return fresh;
}

static int
sta_scan(const struct redwood_sta_scan *what)
{
	static int32_t assoc_scan = -1;
	struct nw_wifi_status s;
	int have = 0;
	uint64_t now = cont_ms();
	uint64_t up_ms = __atomic_load_n(&link_up_ms, __ATOMIC_ACQUIRE);
	uint64_t ack_ms = __atomic_load_n(&dhcp_ack_ms, __ATOMIC_ACQUIRE);
	uint64_t last_scan = __atomic_load_n(&last_air_scan_ms, __ATOMIC_ACQUIRE);
	bool named = what != NULL && what->ssid_length != 0;
	bool dark = false;
	bool touch_active = false;
	uint32_t sleep_ms = 0;

	if (__atomic_load_n(&wlan_fw_faulted, __ATOMIC_ACQUIRE) != 0u) {
		return ENETDOWN;
	}
	if (what != NULL && what->skip_air) {
		/* Ensure _Apple80211ScanAsync has armed asyncScanPending=1 before EVENT_SCAN_DONE posts. */
		ms(35);
		return 0;
	}
	if (assoc_scan < 0) {
		/* Wave-56: enable bright settled associated scans by default (matching real iPhone & stock Android); dadawifi_assocscan=0 opts out. */
		uint32_t v = 1;

		(void)PE_parse_boot_argn("dadawifi_assocscan", &v, sizeof(v));
		assoc_scan = v != 0 ? 1 : 0;
	}
	bzero(&s, sizeof(s));
	if (nw_wifi_status_get != NULL) {
		nw_wifi_status_get(&s);
	}
	have = wlan_fresh_bss_count(s.state >= NW_STA_AUTH, s.bssid);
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
	uint64_t lt = __atomic_load_n(&last_traffic_ms, __ATOMIC_RELAXED);
	bool weak_active = wlan_rssi_is_weak_cached() && lt != 0ULL && now >= lt && (now - lt) < 3000ULL;
	bool settled = (s.state == NW_STA_UP) && wlan_post_assoc_settled(now, up_ms, ack_ms);
	/*
	 * Wave-56b: When bright, just associated, and 0 fresh neighbor APs exist (e.g. Settings Wi-Fi
	 * hard-toggle OFF->ON where a 1-ch AutoJoin scan preceded ASSOCIATE), wait briefly (<= 800 ms,
	 * interruptible) for DHCPv4 ACK + 200 ms settle instead of coalescing & discarding Settings'
	 * initial UI scan (which otherwise puts WFScanManager to sleep for its 10 s refresh timer!).
	 */
	if (s.state == NW_STA_UP && !dark && assoc_scan != 0 && !named && have == 0 && !settled &&
	    up_ms != 0ULL && now >= up_ms && (now - up_ms) < 2000ULL) {
		uint32_t waited = 0u;
		while (waited < 800u) {
			if (__atomic_load_n(&wlan_fw_faulted, __ATOMIC_ACQUIRE) != 0u ||
			    (redwood_sta_has_urgent_work != NULL && redwood_sta_has_urgent_work())) {
				break;
			}
			now = cont_ms();
			ack_ms = __atomic_load_n(&dhcp_ack_ms, __ATOMIC_ACQUIRE);
			if (wlan_post_assoc_settled(now, up_ms, ack_ms)) {
				settled = true;
				break;
			}
			ms(25);
			waited += 25u;
		}
		now = cont_ms();
		ack_ms = __atomic_load_n(&dhcp_ack_ms, __ATOMIC_ACQUIRE);
		settled = wlan_post_assoc_settled(now, up_ms, ack_ms);
	}
	const uint16_t *req_freqs = (what != NULL && what->frequency_count > 0) ? what->frequencies : NULL;
	uint32_t req_fcnt = (req_freqs != NULL) ? what->frequency_count : 0u;
	/*
	 * Wave-56b per-channel + full-band air-scan cache gate (UniXNU WifiScanPolicy.h):
	 *   - Associated bright settled wildcard scan: coalesce ONLY if EVERY requested channel
	 *     (or full-band sweep when req_fcnt == 0) was scanned within win_ms (20 s normal, 45 s weak active).
	 *     Prevents a 1-channel connect scan from poisoning last_air_scan_ms and blocking Settings!
	 *   - Unjoined bright wildcard scan (outside active-touch scroll deferral): same guard over 4.5 s
	 *     so a 1-channel scan never blocks a subsequent full-band Settings scan.
	 */
	uint64_t eff_last_scan = last_scan;
	if (!dark && !named && have > 0) {
		if (s.state == NW_STA_UP && assoc_scan != 0 && settled) {
			uint64_t win_ms = weak_active ? 45000ULL : 20000ULL;
			if (!wlan_air_cache_recent(req_freqs, req_fcnt, now, win_ms)) {
				eff_last_scan = 0ULL;
			}
		} else if (s.state < NW_STA_AUTH && !((what == NULL || what->passive) && touch_active)) {
			if (!wlan_air_cache_recent(req_freqs, req_fcnt, now, 4500ULL)) {
				eff_last_scan = 0ULL;
			}
		}
	}
	/* Atomic snapshot equivalent to wlan_unjoined_scan_coalesce_ms(dark, wlan_dark_scan_ms) */
	if (wlan_scan_should_coalesce_w56(s.state, have, named, assoc_scan != 0, dark,
	    __atomic_load_n(&wlan_dark_scan_ms, __ATOMIC_ACQUIRE), touch_active,
	    what == NULL || what->passive, weak_active, now, up_ms, ack_ms, eff_last_scan, &sleep_ms)) {
		__atomic_fetch_add(&scan_coalesced, 1u, __ATOMIC_RELAXED);
		if (dark) {
			__atomic_fetch_add(&dark_scan_coalesced, 1u, __ATOMIC_RELAXED);
		}
		if (sleep_ms < 35u) {
			sleep_ms = 35u;
		}
		uint32_t pace_ms = (redwood_sta_has_urgent_work != NULL && have > 0) ?
		    wlan_coalesced_pace_ms(s.state, dark, named, sleep_ms) : sleep_ms;
		if (pace_ms > sleep_ms) {
			ms_interruptible(pace_ms);
		} else {
			ms(sleep_ms);
		}
		return 0;
	}
	if (nw_wifi_scan == NULL && nw_wifi_scan_frequencies == NULL) {
		return ENXIO;
	}
	__atomic_store_n(&ev_scan_done, 0, __ATOMIC_RELEASE);
	__atomic_store_n(&ev_unsolicited_scan, 0, __ATOMIC_RELEASE);
	{
		size_t slen = named ? (what->ssid_length > 32 ? 32 : what->ssid_length) : 0;
		const uint16_t *freqs = req_freqs;
		size_t fcnt = req_fcnt;
		int rc = (nw_wifi_scan_frequencies != NULL) ?
		    nw_wifi_scan_frequencies(named ? what->ssid : NULL, slen, freqs, fcnt) :
		    nw_wifi_scan(named ? what->ssid : NULL, slen);
		if (rc != 0) {
			say("scan request failed: %d\n", rc);
			return EIO;
		}
		wlan_wake_driver();
	}
	/* a scan that runs already (the driver's own first one) ends as this one would */
	if (!wait_flag(&ev_scan_done, 15000)) {
		say("a scan did not end in 15 s: what was heard so far is answered\n");
	} else if (!named) {
		wlan_air_cache_mark(req_freqs, req_fcnt, cont_ms());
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
	bool was_associated = false;
	bool did_fresh_scan = false;
	bool used_nf_retry = false;
	uint8_t prev_ssid[32], prev_bssid[6];
	uint8_t prev_ssid_len = 0;
	uint32_t prev_freq = 0;
	bool prev_valid = false;
	int res = NW_RES_FAILED;

	if (what == NULL || nw_wifi_connect == NULL) {
		return what == NULL ? EINVAL : ENXIO;
	}
	if (__atomic_load_n(&wlan_fw_faulted, __ATOMIC_ACQUIRE) != 0u) {
		__atomic_fetch_add(&join_fail_count, 1u, __ATOMIC_RELAXED);
		return ENETDOWN;
	}
	slen = what->ssid_length > 32 ? 32 : what->ssid_length;
	bssid = memcmp(what->bssid, none, 6) != 0 ? what->bssid : NULL;

	bzero(prev_ssid, sizeof(prev_ssid));
	bzero(prev_bssid, sizeof(prev_bssid));
	if (last_joined_valid) {
		prev_valid = true;
		prev_ssid_len = last_joined_ssid_len;
		memcpy(prev_ssid, last_joined_ssid, prev_ssid_len);
		memcpy(prev_bssid, last_joined_bssid, 6);
		prev_freq = last_joined_freq;
	}

	/* Drain any previous association before starting a new explicit join (WifiNet.cpp: switching network / roam / retry). */
	if (nw_wifi_status_get != NULL && nw_wifi_disconnect != NULL) {
		bzero(&cur, sizeof(cur));
		nw_wifi_status_get(&cur);
		if (cur.state == NW_STA_UP) {
			was_associated = true;
			if (cur.ssid_len > 0 && cur.ssid_len <= 32) {
				prev_valid = true;
				prev_ssid_len = cur.ssid_len;
				memcpy(prev_ssid, cur.ssid, prev_ssid_len);
				memcpy(prev_bssid, cur.bssid, 6);
				prev_freq = cur.freq_mhz;
			}
		}
		if (cur.state >= NW_STA_AUTH) {
			bool switching_ssid = was_associated && prev_valid &&
			    !(prev_ssid_len == (uint8_t)slen && (slen == 0 || memcmp(prev_ssid, what->ssid, slen) == 0));
			say("switching network: draining previous state %u\n", cur.state);
			sta_drain_disconnect("switching network", switching_ssid);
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
			did_fresh_scan = true;
			wlan_wake_driver();
			if (!wait_flag(&ev_scan_done, 15000)) {
				say("pre-join vdev clean scan timed out after 15 s\n");
			} else if (slen == 0) {
				wlan_air_cache_mark(NULL, 0u, cont_ms());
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
	for (unsigned attempt = 0u; attempt < 2u; attempt++) {
		__atomic_store_n(&ev_join_done, 0, __ATOMIC_RELEASE);
		say("join requested%s: ssid_len=%zu bssid=%s security=%d key_len=%zu\n",
		    attempt > 0u ? " (post-scan retry)" : "", slen, bssid ? "given" : "any",
		    what->security, plen);
		if (nw_wifi_connect(what->ssid, slen, bssid, plen ? pass : NULL, plen) != 0) {
			(void)memset_s(pass, sizeof(pass), 0, sizeof(pass));
			__atomic_fetch_add(&join_fail_count, 1u, __ATOMIC_RELAXED);
			return EIO;
		}
		wlan_wake_driver();
		if (!wait_flag(&ev_join_done, 30000)) {
			(void)memset_s(pass, sizeof(pass), 0, sizeof(pass));
			__atomic_fetch_add(&join_fail_count, 1u, __ATOMIC_RELAXED);
			__atomic_fetch_add(&join_to_count, 1u, __ATOMIC_RELAXED);
			say("join timed out after 30 s: draining wedged state\n");
			sta_drain_disconnect("join timeout", false);
			return ETIMEDOUT;
		}
		res = __atomic_load_n(&ev_join_result, __ATOMIC_ACQUIRE);
		if (res == NW_RES_NOT_FOUND && !did_fresh_scan && attempt == 0u && nw_wifi_scan != NULL) {
			/* Stale BSS cache after AP band-steer/channel-change/deauth: one directed air scan + retry. */
			say("join target not in BSS cache: running 1-shot directed air scan before retry\n");
			did_fresh_scan = true;
			used_nf_retry = true;
			__atomic_store_n(&ev_scan_done, 0, __ATOMIC_RELEASE);
			__atomic_store_n(&ev_unsolicited_scan, 0, __ATOMIC_RELEASE);
			if (nw_wifi_scan(slen != 0 ? what->ssid : NULL, slen) == 0) {
				wlan_wake_driver();
				if (!wait_flag(&ev_scan_done, 15000)) {
					say("post-ENOENT refresh scan timed out after 15 s\n");
				} else if (slen == 0) {
					wlan_air_cache_mark(NULL, 0u, cont_ms());
				}
				__atomic_store_n(&ev_unsolicited_scan, 0, __ATOMIC_RELEASE);
				continue;
			}
			__atomic_store_n(&ev_unsolicited_scan, 0, __ATOMIC_RELEASE);
		}
		break;
	}
	(void)memset_s(pass, sizeof(pass), 0, sizeof(pass));
	say("join finished: result=%d\n", res);
	switch (res) {
	case NW_RES_OK: {
		uint64_t now = cont_ms();
		uint8_t new_bssid[6];
		uint32_t new_freq = 0u;
		bool is_roam = false, is_rejoin = false, is_net_switch = false;

		bzero(new_bssid, sizeof(new_bssid));
		if (nw_wifi_status_get != NULL) {
			bzero(&cur, sizeof(cur));
			nw_wifi_status_get(&cur);
			memcpy(new_bssid, cur.bssid, 6);
			new_freq = cur.freq_mhz;
		}
		if (memcmp(new_bssid, none, 6) == 0 && bssid != NULL) {
			memcpy(new_bssid, bssid, 6);
		}
		{
			bool same_ssid = prev_valid && prev_ssid_len == (uint8_t)slen &&
			    (slen == 0 || memcmp(prev_ssid, what->ssid, slen) == 0);
			bool bssid_known = prev_valid && memcmp(prev_bssid, none, 6) != 0 &&
			    memcmp(new_bssid, none, 6) != 0;
			bool same_bssid = !bssid_known || (memcmp(prev_bssid, new_bssid, 6) == 0);
			bool same_freq = !(prev_valid && prev_freq != 0u && new_freq != 0u && prev_freq != new_freq);

			wlan_classify_join_transition_ex(was_associated, prev_valid, same_ssid, same_bssid, same_freq,
			    now, __atomic_load_n(&last_lost_ms, __ATOMIC_ACQUIRE), &is_roam, &is_rejoin, &is_net_switch);
			if (is_roam) {
				__atomic_fetch_add(&roam_count, 1u, __ATOMIC_RELAXED);
			}
			if (is_rejoin) {
				__atomic_fetch_add(&rejoin_count, 1u, __ATOMIC_RELAXED);
			}
			if (is_net_switch) {
				__atomic_fetch_add(&net_switch_count, 1u, __ATOMIC_RELAXED);
			}
			__atomic_store_n(&last_lost_ms, 0ULL, __ATOMIC_RELEASE);
		}
		last_joined_ssid_len = (uint8_t)slen;
		bzero(last_joined_ssid, sizeof(last_joined_ssid));
		if (slen != 0) {
			memcpy(last_joined_ssid, what->ssid, slen);
		}
		memcpy(last_joined_bssid, new_bssid, 6);
		last_joined_freq = new_freq;
		last_joined_valid = true;
		__atomic_store_n(&link_up_ms, now, __ATOMIC_RELEASE);
		__atomic_store_n(&wlan_sta_state_cached, NW_STA_UP, __ATOMIC_RELEASE);
		__atomic_fetch_add(&wlan_assoc_epoch, 1u, __ATOMIC_ACQ_REL);
		__atomic_fetch_add(&join_ok_count, 1u, __ATOMIC_RELAXED);
		if (used_nf_retry) {
			__atomic_fetch_add(&nf_retry_ok_count, 1u, __ATOMIC_RELAXED);
		}
		redwood_net_link_state(true);
		return 0;
	}
	case NW_RES_NOT_FOUND:
		__atomic_fetch_add(&join_fail_count, 1u, __ATOMIC_RELAXED);
		__atomic_fetch_add(&join_nf_count, 1u, __ATOMIC_RELAXED);
		return ENOENT;
	case NW_RES_TIMEOUT:
		__atomic_fetch_add(&join_fail_count, 1u, __ATOMIC_RELAXED);
		__atomic_fetch_add(&join_to_count, 1u, __ATOMIC_RELAXED);
		return ETIMEDOUT;
	case NW_RES_BAD_KEY:
		__atomic_fetch_add(&join_fail_count, 1u, __ATOMIC_RELAXED);
		__atomic_fetch_add(&join_key_count, 1u, __ATOMIC_RELAXED);
		return EAUTH;
	case NW_RES_REJECTED:
		__atomic_fetch_add(&join_fail_count, 1u, __ATOMIC_RELAXED);
		__atomic_fetch_add(&join_rej_count, 1u, __ATOMIC_RELAXED);
		return ECONNREFUSED;
	case NW_RES_UNSUPPORTED:
		__atomic_fetch_add(&join_fail_count, 1u, __ATOMIC_RELAXED);
		return ENOTSUP;
	default:
		__atomic_fetch_add(&join_fail_count, 1u, __ATOMIC_RELAXED);
		return EIO;
	}
}

static int
sta_leave(void)
{
	sta_drain_disconnect("leave", true);
	return 0;
}

static void
sta_state(struct redwood_sta_state *st)
{
	struct nw_wifi_status s;

	bzero(st, sizeof(*st));
	if (__atomic_load_n(&wlan_fw_faulted, __ATOMIC_ACQUIRE) != 0u) {
		st->phase = wlan_w53_effective_sta_phase(NW_STA_OFF, true);
		return;
	}
	if (nw_wifi_status_get == NULL) {
		return;
	}
	nw_wifi_status_get(&s);
	st->phase = wlan_w53_effective_sta_phase(s.state, false);
	memcpy(st->bss.bssid, s.bssid, 6);
	st->bss.ssid_length = s.ssid_len > 32 ? 32 : s.ssid_len;
	memcpy(st->bss.ssid, s.ssid, st->bss.ssid_length);
	st->bss.frequency = (uint16_t)s.freq_mhz;
	st->bss.rssi = (int8_t)wlan_rssi_sample(&s, NULL, true);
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
	.clear_scan_cache = sta_clear_scan_cache,
};

/* from the driver's loop: the station is attached once the driver's initial boot scan has succeeded (stage >= 6) */
void
hakios_dada_wlan_poll(void)
{
	static uint64_t said_at, rssi_at, last_total = ~0ULL;
	uint64_t now = mach_absolute_time(), ns = 0, rns = 0;

	if (hakios_dada_wifi_is_faulted != NULL && hakios_dada_wifi_is_faulted()) {
		hakios_dada_wlan_on_fw_fault(-EIO);
	}
	/* Wave-5: only acquire net_rx_batch_lock when non-control RX frames were queued since the last flush. */
	if (__atomic_exchange_n(&rx_batch_pending, 0u, __ATOMIC_ACQ_REL) != 0u) {
		redwood_net_input_flush();
	}
	if (wlan_station_up && nw_wifi_status_get != NULL) {
		if (now >= rssi_at) {
			absolutetime_to_nanoseconds(now - rssi_at, &rns);
		}
		if (rssi_at == 0ULL || rns >= 500ULL * NSEC_PER_MSEC) {
			struct nw_wifi_status st;

			rssi_at = now;
			bzero(&st, sizeof(st));
			if (__atomic_load_n(&wlan_fw_faulted, __ATOMIC_ACQUIRE) != 0u) {
				__atomic_store_n(&wlan_sta_state_cached, NW_STA_OFF, __ATOMIC_RELEASE);
			} else {
				nw_wifi_status_get(&st);
				__atomic_store_n(&wlan_sta_state_cached, st.state, __ATOMIC_RELEASE);
				(void)wlan_rssi_sample(&st, NULL, true);
			}
		}
	}
	if (!wlan_station_up && &nw_wifi_stats != NULL && nw_wifi_stats.stage >= 6) {
		wlan_station_up = true;
		__atomic_store_n(&ev_unsolicited_scan, 0, __ATOMIC_RELEASE);
		(void)hakios_dada_wlan_address(wlan_ops.address);
		redwood_sta_attach(&wlan_ops);
		redwood_sta_refresh_heard();
		say("the station is attached at stage %u (%d networks heard): iOS is told the radio is on\n",
		    nw_wifi_stats.stage, nw_wifi_bss_count != NULL ? nw_wifi_bss_count() : 0);
	} else if (wlan_station_up && __atomic_load_n(&wlan_fw_faulted, __ATOMIC_ACQUIRE) == 0u &&
	    __atomic_load_n(&ev_unsolicited_scan, __ATOMIC_ACQUIRE) != 0 && !redwood_sta_busy()) {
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
