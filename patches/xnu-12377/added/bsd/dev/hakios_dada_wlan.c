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

static uint8_t wlan_address[6];
static bool wlan_have_address, wlan_early_done, wlan_station_up;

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

	if (d == NULL || size == 0) {
		return false;
	}
	while (at < size && d[at] != '=') {
		at++;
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
	if (!wlan_have_address) {
		if (redwood_wifi_radio_address(wlan_address)) {
			say("the radio's address: given (wifi_mac)\n");
		} else if (address_from_file(wlan_address)) {
			say("the radio's address: the phone's own (wlan_mac.bin)\n");
		} else {
			static const uint8_t made[6] = { 0x02, 0xda, 0xda, 0x00, 0x00, 0x01 };

			memcpy(wlan_address, made, 6);
			say("the radio's address: none known, a local one is made (wifi_mac= gives one)\n");
		}
		wlan_have_address = true;
	}
	memcpy(address, wlan_address, 6);
	return true;
}

/* ---- the link behind en0 ---- */

static uint8_t tx_frame[REDWOOD_NET_FRAME_MAX];
static uint64_t tx_frames, tx_dropped, rx_frames;
static volatile unsigned pkt_log_left;

static void
log_l2_diag(const char *dir, const uint8_t *eth, size_t len)
{
	uint16_t etype;

	if (pkt_log_left == 0 || len < 14) {
		return;
	}
	etype = (uint16_t)((uint16_t)eth[12] << 8 | eth[13]);
	if (etype == 0x0806 && len >= 42) {
		uint16_t op = (uint16_t)((uint16_t)eth[20] << 8 | eth[21]);

		pkt_log_left--;
		say("%s arp op=%u %u.%u.%u.%u -> %u.%u.%u.%u\n", dir, op,
		    eth[28], eth[29], eth[30], eth[31], eth[38], eth[39], eth[40], eth[41]);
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
						if (bootp[opt] == 53 && bootp[opt + 1] >= 1 && opt + 2 < max_opt) {
							msg_type = bootp[opt + 2];
							break;
						}
						opt += 2 + bootp[opt + 1];
					}
				}
				pkt_log_left--;
				say("%s dhcp type=%u xid=%#x yiaddr=%u.%u.%u.%u\n", dir, msg_type, xid,
				    bootp[16], bootp[17], bootp[18], bootp[19]);
			}
		}
	}
}

static bool
link_transmit(mbuf_t packet, size_t length)
{
	extern void hakios_dada_wifi_wake_tx(void) __attribute__((weak));

	if (length > sizeof(tx_frame) || nw_wifi_tx == NULL || mbuf_copydata(packet, 0, length, tx_frame) != 0) {
		tx_dropped++;
		return false;
	}
	if (nw_wifi_tx(tx_frame, length) != 0) {
		tx_dropped++;
		return false;
	}
	if (hakios_dada_wifi_wake_tx != NULL) {
		hakios_dada_wifi_wake_tx();
	}
	tx_frames++;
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
	last_air_scan_ms = cont_ms();
	vdev_dirty = false;
	ev_unsolicited_scan = 1;
	ev_scan_done = 1;
}

static void
ev_join(int result)
{
	ev_join_result = result;
	if (result == NW_RES_OK) {
		link_up_ms = cont_ms();
		pkt_log_left = 20;
		if (!redwood_sta_busy()) {
			redwood_net_link_state(true);
		}
	} else {
		link_up_ms = 0;
		last_air_scan_ms = 0;
		vdev_dirty = true;
		redwood_net_link_state(false);
	}
	ev_join_done = 1;
}

static void
ev_lost(int reason)
{
	link_up_ms = 0;
	last_air_scan_ms = 0;           /* force fresh air scan on immediate reconnect after drop */
	vdev_dirty = true;
	redwood_net_link_state(false);
	if (__atomic_load_n(&disconnecting_expected, __ATOMIC_ACQUIRE)) {
		say("disconnect confirmed (%d)\n", reason);
		return;
	}
	link_loss_count++;
	say("the network is lost (%d, losses=%u)\n", reason, link_loss_count);
	redwood_sta_lost(ECONNRESET);
}

static void
ev_rx(const uint8_t *eth, size_t len)
{
	rx_frames++;
	log_l2_diag("rx", eth, len);
	redwood_net_input_queue(eth, len);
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
	for (uint32_t waited = 0; !*flag && waited < most; waited += 20) {
		ms(20);
	}
	return *flag != 0;
}

/* Drain any active/in-progress association cleanly to IDLE so subsequent scans/rejoins never stall. */
static void
sta_drain_disconnect(const char *why)
{
	struct nw_wifi_status cur;

	link_up_ms = 0;
	last_air_scan_ms = 0;
	vdev_dirty = true;
	redwood_net_link_state(false);
	if (nw_wifi_disconnect == NULL) {
		return;
	}
	__atomic_store_n(&disconnecting_expected, true, __ATOMIC_RELEASE);
	disconnect_count++;
	nw_wifi_disconnect();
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
		last_air_scan_ms = 0;   /* ensure fresh scan immediately after radio power-on */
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
	int cur = (int)wlan_dark_scan_ms;
	int val = cur;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 300000) {
		return EINVAL;
	}
	wlan_dark_scan_ms = (uint32_t)val;
	if (val != cur) {
		say("wifi_dark_scan_ms: %d -> %d ms (0=legacy 4.5s)\n", cur, val);
	}
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_wifi_dark_scan_ms, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_wifi_dark_scan_ms, "I",
    "NX789J screen-off unjoined Wi-Fi wildcard scan coalesce window in ms (0..300000)");

static int
sta_scan(const struct redwood_sta_scan *what)
{
	struct nw_wifi_status s;
	int have = nw_wifi_bss_count != NULL ? nw_wifi_bss_count() : 0;
	uint64_t now = cont_ms();
	bool named = what != NULL && what->ssid_length != 0;

	if (what != NULL && what->skip_air) {
		ms(20);
		return 0;
	}
	bzero(&s, sizeof(s));
	if (nw_wifi_status_get != NULL) {
		nw_wifi_status_get(&s);
	}
	if (have > 0) {
		static int32_t assoc_scan = -1;

		if (assoc_scan < 0) {
			uint32_t v = 0;

			(void)PE_parse_boot_argn("dadawifi_assocscan", &v, sizeof(v));
			assoc_scan = v != 0 ? 1 : 0;
		}
		/*
		 * While joining or associated on WCN7860 (peach), stay on home channel and answer from cached BSS
		 * entries unless dadawifi_assocscan=1: off-channel multi-PHY scans while arvif->is_up drop EAPOL/DHCP
		 * frames and can wedge WCN7860 TX queues (-108, dev_sol=0; kettlelinux 1422-1423).
		 */
		if (s.state >= NW_STA_AUTH && !assoc_scan) {
			ms(60);
			return 0;
		}
		if (s.state >= NW_STA_AUTH && (s.state != NW_STA_UP || now - link_up_ms < 15000)) {
			ms(80);
			return 0;
		}
		/* Settled link: reuse held scan if all bands were scanned within the last 20 s (unless probing a specific SSID). */
		if (s.state == NW_STA_UP && !named && last_air_scan_ms != 0 && now - last_air_scan_ms < 20000) {
			ms(80);
			return 0;
		}
		/*
		 * Unjoined wildcard scan coalescing: 4.5 s while screen is on (instant Wi-Fi picker updates),
		 * relaxing to wlan_dark_scan_ms (default 60 s) when the panel is off so wifid stops firing
		 * 38-channel active scans every ~8 s during dark idle. Named SSID probes always run immediately.
		 */
		if (s.state < NW_STA_AUTH && !named && last_air_scan_ms != 0) {
			extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
			extern uint64_t redwood_touch_last __attribute__((weak));
			if (!wlan_dark_scan_bootarg_checked) {
				uint32_t ov = 0u;
				wlan_dark_scan_bootarg_checked = true;
				if (PE_parse_boot_argn("wifi_dark_scan_ms", &ov, sizeof(ov)) && ov <= 300000u) {
					wlan_dark_scan_ms = ov;
				}
			}
			bool dark = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
			uint32_t win_ms = wlan_unjoined_scan_coalesce_ms(dark, wlan_dark_scan_ms);

			if (!dark && (what == NULL || what->passive) && &redwood_touch_last != NULL && redwood_touch_last != 0) {
				uint64_t now_abs = mach_absolute_time();
				uint64_t since_ns = 0;

				if (now_abs >= redwood_touch_last) {
					absolutetime_to_nanoseconds(now_abs - redwood_touch_last, &since_ns);
					win_ms = wlan_bright_touch_scan_coalesce_ms(since_ns < 3000ULL * NSEC_PER_MSEC, win_ms);
				}
			}
			if (now - last_air_scan_ms < win_ms) {
				ms(40);
				return 0;
			}
		}
	}
	ev_scan_done = 0;
	ev_unsolicited_scan = 0;
	(void)nw_wifi_scan(named ? what->ssid : NULL, named ? what->ssid_length : 0);
	/* a scan that runs already (the driver's own first one) ends as this one would */
	if (!wait_flag(&ev_scan_done, 15000)) {
		say("a scan did not end in 15 s: what was heard so far is answered\n");
	}
	ev_unsolicited_scan = 0;
	return 0;
}

static struct redwood_sta_bss heard_one;

static void
sta_heard(void (*each)(const struct redwood_sta_bss *bss, void *context), void *context)
{
	static struct nw_bss_info b;
	int n = nw_wifi_bss_count != NULL ? nw_wifi_bss_count() : 0;

	for (int i = 0; i < n; i++) {
		if (nw_wifi_bss_get(i, &b) != 0) {
			continue;
		}
		bzero(&heard_one, sizeof(heard_one));
		memcpy(heard_one.bssid, b.bssid, 6);
		heard_one.ssid_length = b.ssid_len > 32 ? 32 : b.ssid_len;
		memcpy(heard_one.ssid, b.ssid, heard_one.ssid_length);
		heard_one.frequency = (uint16_t)b.freq_mhz;
		heard_one.rssi = b.signal_dbm;
		heard_one.beacon_interval = b.beacon_int;
		heard_one.capability = b.caps;
		heard_one.age_ms = b.age_ms;
		heard_one.elements_length = b.ie_len > sizeof(b.ie) ? sizeof(b.ie) : b.ie_len;
		memcpy(heard_one.elements, b.ie, heard_one.elements_length);
		each(&heard_one, context);
	}
}

static int
sta_join(const struct redwood_sta_join *what)
{
	static const uint8_t none[6];
	struct nw_wifi_status cur;
	char pass[65];
	size_t plen = 0;
	const uint8_t *bssid = memcmp(what->bssid, none, 6) != 0 ? what->bssid : NULL;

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
	if (vdev_dirty && nw_wifi_scan != NULL) {
		say("cleaning stopped vdev via air scan before join\n");
		ev_scan_done = 0;
		ev_unsolicited_scan = 0;
		(void)nw_wifi_scan(what->ssid_length != 0 ? what->ssid : NULL, what->ssid_length);
		if (!wait_flag(&ev_scan_done, 15000)) {
			say("pre-join vdev clean scan timed out after 15 s\n");
		}
		ev_unsolicited_scan = 0;
	}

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
	ev_join_done = 0;
	say("join requested: ssid_len=%u bssid=%s security=%d key_len=%zu\n", what->ssid_length, bssid ? "given" : "any",
	    what->security, plen);
	if (nw_wifi_connect(what->ssid, what->ssid_length, bssid, plen ? pass : NULL, plen) != 0) {
		bzero(pass, sizeof(pass));
		return EIO;
	}
	bzero(pass, sizeof(pass));
	if (!wait_flag(&ev_join_done, 30000)) {
		say("join timed out after 30 s: draining wedged state\n");
		sta_drain_disconnect("join timeout");
		return ETIMEDOUT;
	}
	say("join finished: result=%d\n", ev_join_result);
	switch (ev_join_result) {
	case NW_RES_OK:
		link_up_ms = cont_ms();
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
	static uint64_t said_at;
	uint64_t now = mach_absolute_time(), ns;

	redwood_net_input_flush();
	if (!wlan_station_up && &nw_wifi_stats != NULL && nw_wifi_stats.stage >= 6) {
		wlan_station_up = true;
		ev_unsolicited_scan = 0;
		(void)hakios_dada_wlan_address(wlan_ops.address);
		redwood_sta_attach(&wlan_ops);
		redwood_sta_refresh_heard();
		say("the station is attached at stage %u (%d networks heard): iOS is told the radio is on\n",
		    nw_wifi_stats.stage, nw_wifi_bss_count != NULL ? nw_wifi_bss_count() : 0);
	} else if (wlan_station_up && ev_unsolicited_scan && !redwood_sta_busy()) {
		ev_unsolicited_scan = 0;
		redwood_sta_refresh_heard();
	}
	absolutetime_to_nanoseconds(now - said_at, &ns);
	if (wlan_station_up && ns > 30ull * NSEC_PER_SEC) {
		said_at = now;
		say("frames: %llu sent, %llu dropped, %llu received\n", tx_frames, tx_dropped, rx_frames);
	}
}
