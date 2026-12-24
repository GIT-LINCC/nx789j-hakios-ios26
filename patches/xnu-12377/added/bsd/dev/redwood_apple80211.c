/*
 * Darwin-on-redwood / hakios: Apple80211, answered in the kernel (updated for iOS 26 arm64e, 23G90).
 *
 * iOS's Wi-Fi side -- wifid, and through it Settings and the status bar -- talks to a Wi-Fi
 * driver in requests that were once ioctls and are, where the driver offers no user client,
 * ioctls still: SIOCGA80211 and SIOCSA80211 on any socket, with a struct apple80211req that
 * names the interface, a request type, a value, and a buffer in the caller's memory
 * (IO80211.framework: Apple80211Get/Set and their kin all end there). XNU hands an interface
 * ioctl it does not know to the interface, so they arrive in bsd/dev/redwood_net.c, which
 * passes them here when its link is a radio.
 *
 * iOS 26 (23G90 IO80211.framework) layouts verified directly from disassembly and aligned with
 * upstream UniXNU/UniXNU-sheng (WifiNet.cpp, WifiScan.h, WifiScanResult.h, WifiScanPolicy.h):
 *   - CARD_CAPABILITIES (12): includes bit 22 (named scans / SCAN_REQ_MULTIPLE) and bit 46
 *     (async scan-done event semaphore wait in _Apple80211Scan).
 *   - SCAN_REQ (10, 5528 B) and SCAN_REQ_MULTIPLE (86, 5352 B = 0x14e8), including scan_type 3
 *     (cached results read immediately without waiting for EVENT_SCAN_DONE).
 *   - SCAN_RESULT (11) and CURRENT_NETWORK (103): 2272 bytes (0x8e0) with 2048 B elements at 0x8c,
 *     preserved 64 B caller tag at 0x88c, and continuous-clock timestamp (ns) at 0x8d0.
 *   - ASSOCIATE (20): both 592 B (offset 0x0c, net_test) and >=656 B / 908 B (offset 0x10, iOS 26).
 *   - EVENT_ASSOC_DONE (9): 460 B (0x1cc) payload with 10x44 B AP attempts, result at 0x1c4 and
 *     has_result at 0x1c8 as read by _dispatchAsyncAssocEvent in 23G90.
 */
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <sys/errno.h>
#include <sys/kern_event.h>
#include <sys/kernel.h>
#include <sys/proc.h>
#include <sys/redwood_input.h>
#include <sys/redwood_net.h>
#include <sys/redwood_sta.h>
#include <sys/sockio.h>
#include <sys/systm.h>

extern int hakios_dada_wifi_verbose(void) __attribute__((weak));
extern bool hakios_dada_panel_is_off(void) __attribute__((weak));

#define SIOCSA80211             0x802869c8u     /* _IOW('i', 200, struct apple80211req) */
#define SIOCGA80211             0xc02869c9u     /* _IOWR('i', 201, struct apple80211req) */

struct apple80211req {
	char req_if_name[16];
	int32_t req_type;
	int32_t req_val;
	uint32_t req_len;
	user_addr_t req_data __attribute__((aligned(8)));
};

/* (as far as they have come by: the names help reading the log) */
static const char *
type_name(int32_t type)
{
	static const struct {
		int32_t type;
		const char *name;
	} names[] = {
		{ 1, "SSID" }, { 2, "AUTH_TYPE" }, { 3, "CIPHER_KEY" }, { 4, "CHANNEL" }, { 5, "POWERSAVE" }, { 6, "PROTMODE" },
		{ 7, "TXPOWER" }, { 8, "RATE" }, { 9, "BSSID" }, { 10, "SCAN_REQ" }, { 11, "SCAN_RESULT" }, { 12, "CARD_CAPABILITIES" },
		{ 13, "STATE" }, { 14, "PHY_MODE" }, { 15, "OP_MODE" }, { 16, "RSSI" }, { 17, "NOISE" }, { 18, "INT_MIT" }, { 19, "POWER" },
		{ 20, "ASSOCIATE" }, { 21, "ASSOCIATE_RESULT" }, { 22, "DISASSOCIATE" }, { 23, "STATUS_DEV_NAME" }, { 24, "IBSS_MODE" },
		{ 25, "HOST_AP_MODE" }, { 26, "AP_MODE" }, { 27, "SUPPORTED_CHANNELS" }, { 28, "LOCALE" }, { 29, "DEAUTH" },
		{ 30, "COUNTERMEASURES" }, { 32, "RATE_SET" }, { 42, "STATION_LIST" }, { 43, "DRIVER_VERSION" },
		{ 44, "HARDWARE_VERSION" }, { 46, "RSN_IE" }, { 47, "BACKGROUND_SCAN" }, { 48, "AP_IE_LIST" }, { 49, "STATS" },
		{ 50, "ASSOCIATION_STATUS" }, { 51, "COUNTRY_CODE" }, { 54, "RADIO_INFO" }, { 55, "WOW_PARAMETERS" },
		{ 57, "MCS" }, { 66, "MCS_INDEX_SET" }, { 70, "WOW_ENABLED" }, { 79, "STA_STATS" }, { 80, "ROAM_THRESH" },
		{ 85, "IE" }, { 86, "SCAN_REQ_MULTIPLE" }, { 87, "BTCOEX_MODE" }, { 90, "SCANCACHE_CLEAR" },
		{ 94, "VIRTUAL_IF_CREATE" }, { 95, "VIRTUAL_IF_DELETE" }, { 96, "VIRTUAL_IF_ROLE" },
		{ 97, "VIRTUAL_IF_PARENT" }, { 103, "CURRENT_NETWORK" }, { 106, "RSSI_BOUNDS" }, { 107, "ROAM" },
		{ 115, "POWER_DEBUG_INFO" }, { 207, "CHANNELS_INFO" }, { 254, "HW_SUPPORTED_CHANNELS" },
		{ 353, "NSS" }, { 382, "ABORT_SCAN" }, { 397, "RX_RATE" }, { 423, "COUNTRY_BAND_SUPPORT" },
		{ 470, "DHCP_RENEWAL_DATA" }, { 471, "MOVING_NETWORK" }, { 473, "MIMO_CONFIG" },
		{ 481, "HEARTBEAT" }, { 482, "INTERFACE_SETTING" }, { 483, "EXTERNAL_POWER_STATE" },
		{ 485, "APP_STATE" }, { 487, "DPS_SYMPTOMS_INPUT" }, { 511, "TRIGGER_DISCONNECT" },
		{ 512, "INFRA_ENUMERATED" }, { 531, "ROAM_PARAMS" }, { 552, "DEVICE_TYPE_IN_DHCP_ALLOW" },
		{ 560, "PROTOCOL_CLEANUP_COMPLETE" }, { 563, "CONNECTION_ID" }, { 564, "EVENT_FILTER" },
		{ 571, "DEVICE_ORIENTATION" }, { 572, "ACCESSORY_STATE" }, { 582, "REAL_TIME_3PARTY_APP" },
	};

	for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		if (names[i].type == type) {
			return names[i].name;
		}
	}
	return "?";
}

/* ---- the layouts ------------------------------------------------------------------------------------------ */

#define CHANNEL_20MHZ           0x2u
#define CHANNEL_2GHZ            0x8u
#define CHANNEL_5GHZ            0x10u
#define CHANNEL_ACTIVE          0x80u           /* the radio may send there */
#define CHANNEL_DFS             0x100u
#define CHANNEL_6GHZ            0x2000u         /* Wi-Fi 6E / 7 6 GHz band (5935..7115 MHz) */

#define SCAN_TYPE_CACHED        3u              /* IO80211 reads held results immediately without waiting for EVENT_SCAN_DONE */
#define STALE_BSS_MS            60000u          /* omit unjoined held scan entries older than 60 s */
#define STALE_BSS_JOINED_MS     120000u         /* omit joined neighbor entries older than 120 s (cur AP exempt; real air scans run every 20s) */

struct apple80211_channel {
	uint32_t version, channel, flags;
};

/* SUPPORTED_CHANNELS (27) and HW_SUPPORTED_CHANNELS (254): 4824 bytes */
struct apple80211_channels {
	uint32_t version, count;
	struct apple80211_channel channels[401];
	uint32_t unused;
};

/* CHANNELS_INFO (207): 10016 bytes; of each channel a byte in each of several rows, and a word of flags */
struct apple80211_channels_info {
	uint8_t unknown_0[12];
	uint16_t count;
	uint8_t unknown_1[800];
	uint8_t number[400], indoor[400], dfs[400], passive[400], wide_40[400], wide_80[400];
	uint8_t unknown_2[1602];
	uint32_t flags[400];
	uint8_t unknown_3[3600];
} __attribute__((packed));

/* SCAN_REQ (10): 5456 bytes (5528 bytes in iOS 26) */
struct apple80211_scan_request {
	uint32_t version, bss_type;
	uint8_t bssid[6], unused_0[2];
	uint32_t ssid_length;
	uint8_t ssid[32];
	uint32_t scan_type;                     /* 1: active, 2: passive, 3: cached */
	uint32_t phy_mode;
	uint16_t dwell_ms, unused_1;
	uint32_t rest_ms;
	uint32_t channel_count;
	struct apple80211_channel channels[400];
	uint64_t flags;
	uint32_t unused_2;
	uint32_t name_count;                    /* networks asked for by name, each in 56 bytes */
	uint8_t names[10][56];
	uint32_t short_ssid, unused_3;
};

/* SCAN_REQ_MULTIPLE (86): 5352 bytes (0x14e8 in iOS 26):
 * 0x008: ssid_count, 0x00c: 10 entries of 40 B {version, length, ssid[32]},
 * 0x19c: bssid_count, 0x1a0: bssids, 0x200: scan_type, 0x210: channel_count, 0x214: channels[400] */
#define SCAN_MULT_SSID_COUNT    0x008u
#define SCAN_MULT_SSIDS         0x00cu
#define SCAN_MULT_SSID_ENTRY    40u
#define SCAN_MULT_SSID_MAX      10u
#define SCAN_MULT_SCAN_TYPE     0x200u
#define SCAN_MULT_DWELL_MS      0x208u
#define SCAN_MULT_CHAN_COUNT    0x210u
#define SCAN_MULT_CHANNELS      0x214u
#define SCAN_MULT_MIN_LEN       0x214u
#define SCAN_MULT_COPY_MAX      (SCAN_MULT_CHANNELS + 64u * sizeof(struct apple80211_channel))

/* SCAN_RESULT (11) and CURRENT_NETWORK (103): 2272 bytes (0x8e0) in iOS 26 (1164 bytes in iOS 16.5; prefix 0..0x48c matches) */
struct apple80211_scan_result {
	uint32_t version;
	struct apple80211_channel channel;
	uint16_t noise_known;
	int16_t noise, snr, rssi;
	uint16_t beacon_interval, capability;
	uint8_t bssid[6];
	uint8_t rate_count, unused_0;
	uint32_t rates[15];                     /* Mbit/s */
	uint8_t ssid_length, ssid[32], unused_1[3];
	uint32_t age_ms;
	uint8_t flags, unused_2;
	uint16_t elements_length;
	uint8_t elements[2048];
	uint8_t caller_tag[64];                 /* 0x88c: scan UUID / tag written by _Apple80211Scan before ioctl */
	uint32_t unused_3;
	uint64_t timestamp;                     /* 0x8d0: continuous-clock timestamp (ns) when heard */
	uint8_t unused_4[8];
};

/* Common credential payload inside ASSOCIATE (20): at 0x0c in 592 B (iOS 16.5 / net_test), at 0x10 in >=656 B / 908 B (iOS 26) */
struct apple80211_assoc_params {
	uint32_t ssid_length;
	uint8_t ssid[32];
	uint8_t bssid[6], unused_1[2];
	uint32_t key_version, key_length, key_cipher;   /* cipher 10: a passphrase as typed; 6: 32-byte PMK */
	uint16_t key_flags, key_index;
	uint8_t key[64];
};

struct apple80211_assoc_16 {
	uint32_t version;
	uint16_t mode, auth_lower, auth_upper, unused_0;
	struct apple80211_assoc_params params;
	uint8_t rest[0x250 - 0x88];
};

struct apple80211_assoc_26 {
	uint32_t version;
	uint16_t mode, unused_0;
	uint32_t auth_lower, auth_upper;
	struct apple80211_assoc_params params;
};

/* EVENT_ASSOC_DONE (9) payload in iOS 26 (23G90 _dispatchAsyncAssocEvent at 0x25d486c24):
 * ten 44-byte AP attempt records (0x000..0x1b8), reserved[2], reason at 0x1c0, result at 0x1c4, has_result at 0x1c8 */
struct apple80211_assoc_event {
	uint8_t attempts[10][44];
	uint32_t reserved[2];
	uint32_t reason;
	uint32_t result;
	uint32_t has_result;
};

#define CIPHER_PMK              6
#define CIPHER_PASSPHRASE       10

/* the SSID and BSSID events' data (IO80211's WiFiDeviceClient::getLinkStatus reads both, empty means "not on a net") */
struct apple80211_ssid_changed {
	uint32_t version, ssid_length;
	uint8_t ssid[32];
};
struct apple80211_bssid_changed {
	uint32_t version;
	uint8_t bssid[6], unused[10];
};

/* the power event's data (IO80211's apple80211_power_data: the radio's new state) */
struct apple80211_power_changed {
	uint32_t version, state;
};

/* the link event's data (at least 32 bytes, or the framework drops the event) */
struct apple80211_link_changed {
	uint8_t down, unused_0[3];
	int32_t rssi;
	uint16_t snr, noise;
	uint8_t unused_1[4];
	uint8_t involuntary, unused_2[3];
	uint32_t reason, subreason;
	uint8_t unused_3[4];
};

/* EVENT_LQM_CHANGED (39) payload in iOS 26 (472 B = 0x1d8; rssi_known at +0, rssi at +4 for SBSystemStatusWifiDataProvider) */
struct apple80211_lqm_changed {
	uint8_t rssi_known, unused_0[3];
	int32_t rssi;
	uint8_t unused_1[0x1d0];
};

/* APPLE80211_IOC_RSSI_BOUNDS (106) payload (23G90 IO80211 _Apple80211GetWithIOCTL 0x25d460ddc..0x25d460e9c):
 *   +0x00 version (1), +0x04 RSSI_MIN, +0x08 RSSI_MAX, +0x0c RSSI_THRESHOLD.
 * wifid (0x100061864..0x100061948 -> 0x1001872dc -> __WiFiDeviceManagerGetAutoJoinThreshold 0x10018ea54)
 * uses RSSI_THRESHOLD verbatim as the baseline minimum auto-join RSSI floor; returning 0 dBm causes
 * __WiFiDeviceManagerUnifiedAutoJoinAllowJoinCandidate (0x1000fdb88) to reject every AP with
 * "Below minimum RSSI threshold" (bestRSSIDelta = rssi - 0). */
#define REDWOOD_APPLE80211_RSSI_MIN        (-100)
#define REDWOOD_APPLE80211_RSSI_MAX        (-10)
#define REDWOOD_APPLE80211_RSSI_THRESHOLD  (-85)

struct apple80211_rssi_bounds {
	uint32_t version;
	int32_t rssi_min;
	int32_t rssi_max;
	int32_t rssi_threshold;
};

_Static_assert(sizeof(struct apple80211_rssi_bounds) == 16 &&
    offsetof(struct apple80211_rssi_bounds, rssi_min) == 4 &&
    offsetof(struct apple80211_rssi_bounds, rssi_max) == 8 &&
    offsetof(struct apple80211_rssi_bounds, rssi_threshold) == 12,
    "APPLE80211_IOC_RSSI_BOUNDS (106) layout as 23G90 IO80211 reads it");

_Static_assert(sizeof(struct apple80211_assoc_params) == 0x7c && offsetof(struct apple80211_assoc_params, key) == 0x3c,
    "common association parameters");
_Static_assert(sizeof(struct apple80211_assoc_16) == 592 && offsetof(struct apple80211_assoc_16, params) == 0x0c,
    "the association request as iOS 16.5 / net_test has it");
_Static_assert(sizeof(struct apple80211_assoc_26) == 0x8c && offsetof(struct apple80211_assoc_26, params) == 0x10,
    "the association request prefix as iOS 26 has it");
_Static_assert(sizeof(struct apple80211_assoc_event) == 0x1cc && offsetof(struct apple80211_assoc_event, result) == 0x1c4 &&
    offsetof(struct apple80211_assoc_event, has_result) == 0x1c8,
    "the association-done event as iOS 26 (23G90) reads it");
_Static_assert(sizeof(struct apple80211_ssid_changed) == 40 && offsetof(struct apple80211_ssid_changed, ssid) == 8,
    "the SSID event as IO80211 reads it");
_Static_assert(sizeof(struct apple80211_bssid_changed) == 20 && offsetof(struct apple80211_bssid_changed, bssid) == 4,
    "the BSSID event as IO80211 reads it");
_Static_assert(sizeof(struct apple80211_power_changed) == 8 && offsetof(struct apple80211_power_changed, state) == 4,
    "the power event as IO80211 reads it");
_Static_assert(sizeof(struct apple80211_link_changed) == 32 && offsetof(struct apple80211_link_changed, reason) == 0x14,
    "the link event as IO80211 reads it");
_Static_assert(sizeof(struct apple80211_lqm_changed) == 0x1d8 && offsetof(struct apple80211_lqm_changed, rssi) == 4,
    "the LQM event as IO80211 reads it");
_Static_assert(sizeof(struct apple80211_channels) == 4824, "the channel list as IO80211 has it");
_Static_assert(sizeof(struct apple80211_channels_info) == 10016 && offsetof(struct apple80211_channels_info, number) == 0x32e &&
    offsetof(struct apple80211_channels_info, flags) == 0x12d0, "the channels' description as IO80211 has it");
_Static_assert(sizeof(struct apple80211_scan_request) == 5456 && offsetof(struct apple80211_scan_request, channels) == 0x48 &&
    offsetof(struct apple80211_scan_request, flags) == 0x1308 && offsetof(struct apple80211_scan_request, names) == 0x1318,
    "the scan request as IO80211 has it");
_Static_assert(sizeof(struct apple80211_scan_result) == 0x8e0 && offsetof(struct apple80211_scan_result, ssid_length) == 0x60 &&
    offsetof(struct apple80211_scan_result, age_ms) == 0x84 && offsetof(struct apple80211_scan_result, elements) == 0x8c &&
    offsetof(struct apple80211_scan_result, caller_tag) == 0x88c && offsetof(struct apple80211_scan_result, timestamp) == 0x8d0,
    "a scan's result as iOS 26 (23G90) has it");

/* Apple80211's events (APPLE80211_M_...) */
enum { EVENT_POWER_CHANGED = 1, EVENT_SSID_CHANGED = 2, EVENT_BSSID_CHANGED = 3, EVENT_LINK_CHANGED = 4, EVENT_ASSOC_DONE = 9,
       EVENT_SCAN_DONE = 10, EVENT_LQM_CHANGED = 39 };

static const char interface_name[16] = "en0";   /* (bsd/dev/redwood_net.c makes one interface, and that is its name) */

static LCK_GRP_DECLARE(apple80211_lock_group, "redwood-apple80211");
static LCK_MTX_DECLARE(apple80211_lock, &apple80211_lock_group);

#define RESULT_READERS_CAP 16
static struct {
	int pid;
	unsigned next;
} result_readers[RESULT_READERS_CAP];           /* per-PID SCAN_RESULT (11) cursor so wifid/locationd/Preferences never steal entries */
static unsigned result_reader_evict;
static uint64_t last_lqm_ns;

static unsigned *
result_cursor_locked(int pid)
{
	unsigned empty = RESULT_READERS_CAP;

	if (pid <= 0) {
		pid = 1;
	}
	for (unsigned i = 0; i < RESULT_READERS_CAP; i++) {
		if (result_readers[i].pid == pid) {
			return &result_readers[i].next;
		}
		if (empty == RESULT_READERS_CAP && result_readers[i].pid == 0) {
			empty = i;
		}
	}
	if (empty == RESULT_READERS_CAP) {
		empty = result_reader_evict;
		result_reader_evict = (result_reader_evict + 1) % RESULT_READERS_CAP;
	}
	result_readers[empty].pid = pid;
	result_readers[empty].next = 0;
	return &result_readers[empty].next;
}

static void
result_reset_all_locked(void)
{
	bzero(result_readers, sizeof(result_readers));
}

static void post(uint32_t code, const void *data, uint32_t length);

/* ---- Pure Wave-5 dark-screen LQM broadcast gate (host-testable, FP_ARITH=0) ---------------------- */
static inline bool
apple80211_should_post_lqm(bool force, bool dark, uint64_t now_ns, uint64_t last_ns)
{
	if (force) {
		return true;            /* Always post on link-up or explicit event filter registration */
	}
	if (dark) {
		return false;           /* Suppress 1 Hz invisible status-bar KEV broadcasts while panel is off */
	}
	return last_ns == 0ULL || (now_ns >= last_ns && now_ns - last_ns >= 1000000000ULL);
}
/* ---- End pure Wave-5 dark-screen LQM broadcast gate --------------------------------------------- */

static void
post_lqm(int32_t rssi, bool force)
{
	struct apple80211_lqm_changed *lqm;
	uint64_t now_ns = 0;
	bool dark = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
	bool should = false;

	absolutetime_to_nanoseconds(mach_continuous_time(), &now_ns);
	lck_mtx_lock(&apple80211_lock);
	if (apple80211_should_post_lqm(force, dark, now_ns, last_lqm_ns)) {
		last_lqm_ns = now_ns;
		should = true;
	}
	lck_mtx_unlock(&apple80211_lock);
	if (!should) {
		return;
	}
	lqm = kalloc_data(sizeof(*lqm), Z_WAITOK | Z_ZERO);
	if (lqm == NULL) {
		return;
	}
	lqm->rssi_known = 1;
	lqm->rssi = rssi != 0 ? rssi : -55;
	post(EVENT_LQM_CHANGED, lqm, sizeof(*lqm));
	kfree_data(lqm, sizeof(*lqm));
}

static uint32_t join_result = 0xffff;           /* of the last join asked for: 0xffff while it runs, then Apple80211's number */
static uint64_t join_requested_usec;
static bool join_requested;
static uint8_t event_filter[32];
static bool event_filter_set;
static int join_security = REDWOOD_STA_OPEN;    /* security of the last requested join, for AUTH_TYPE (2) */
static uint32_t join_auth_lower = 1;            /* auth_lower of last ASSOCIATE (1 = open system) */
static uint32_t join_auth_upper = 0;            /* auth_upper of last ASSOCIATE (8 = WPA2-PSK, 0 = open) */
static bool join_modern = true;                 /* true when the caller used iOS 26's >=656 B ASSOCIATE layout */
static uint16_t last_deauth_reason = 8;         /* IEEE 802.11 reason: 0=joined, 4=inactivity/lost, 8=leaving BSS */
static uint32_t protocol_cleanup_count;         /* SET 560 (PROTOCOL_CLEANUP_COMPLETE) counter from configd */
static uint32_t protocol_cleanup_last;
static uint8_t dhcp_renewal_offload;            /* SET 470 (DHCP_RENEWAL_DATA) 1-byte CFBoolean */
static uint8_t interface_setting;               /* SET 482 (INTERFACE_SETTING) 1-byte CFBoolean */
static uint8_t trigger_disconnect_cfg;          /* SET 511 (TRIGGER_DISCONNECT) 1-byte CFBoolean firmware threshold flag */
static uint32_t connection_id;                  /* Monotonic non-zero L2 connection epoch for GET 563 (CONNECTION_ID) */
static bool link_is_up;                         /* True while REDWOOD_STA_LINK(1) is active */

/* ---- Pure Apple80211 helpers (host-testable, FP_ARITH=0) --------------------------------------------- */

/*
 * Conservative WCN7851 regulatory-safe active non-DFS fallback channel set returned during early boot
 * before ath12k finishes cold-boot attach (redwood_sta_channels() == 0). Eliminates pre-attach ENXIO
 * bursts on HW_SUPPORTED_CHANNELS (254) and CHANNELS_INFO (207); seamlessly superseded by live driver
 * channels once redwood_sta_attach() completes.
 */
static inline unsigned
apple80211_default_channels(struct redwood_sta_channel *out, unsigned most)
{
	static const uint16_t fallback_mhz[] = {
		2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462,
		5180, 5200, 5220, 5240,
		5745, 5765, 5785, 5805, 5825,
	};
	unsigned n = 0;

	if (out == NULL) {
		return 0;
	}
	for (unsigned i = 0; i < (unsigned)(sizeof(fallback_mhz) / sizeof(fallback_mhz[0])) && n < most; i++) {
		out[n].frequency = fallback_mhz[i];
		out[n].flags = 0;
		n++;
	}
	return n;
}

static inline uint16_t
apple80211_link_deauth_reason(int link_status)
{
	if (link_status == 1) {
		return 0;                       /* associated */
	}
	if (link_status == 0) {
		return 8;                       /* IEEE 802.11 DEAUTH_LEAVING (voluntary) */
	}
	return 4;                               /* IEEE 802.11 DISASSOC_DUE_TO_INACTIVITY (involuntary loss) */
}

/* ---- End pure Apple80211 helpers --------------------------------------------------------------------- */

/* ---- channels ---------------------------------------------------------------------------------------- */

/* ---- Pure Wave-6 2.4/5/6 GHz channel & band helper (host-testable, FP_ARITH=0) ------------------ */
static inline unsigned
apple80211_channel_number(unsigned frequency)
{
	if (frequency == 2484u) {
		return 14u;
	}
	if (frequency == 5935u) {
		return 2u;              /* IEEE 802.11ax/be 6 GHz PSC ch 2 */
	}
	if (frequency >= 5955u && frequency <= 7115u) {
		return (frequency - 5950u) / 5u;
	}
	if (frequency < 4000u) {
		return frequency >= 2412u ? (frequency - 2407u) / 5u : 0u;
	}
	return frequency >= 5005u ? (frequency - 5000u) / 5u : 0u;
}

static inline uint32_t
apple80211_channel_band_flag(unsigned frequency)
{
	if (frequency >= 5925u) {
		return CHANNEL_6GHZ;
	}
	return frequency < 4000u ? CHANNEL_2GHZ : CHANNEL_5GHZ;
}
/* ---- End pure Wave-6 2.4/5/6 GHz channel & band helper ------------------------------------------ */

/* ---- Pure Wave-7 Apple80211 connection epoch helper (host-testable, FP_ARITH=0) ----------------- */
static inline uint32_t
apple80211_next_connection_id(uint32_t cur_id, int link_status)
{
	if (link_status != 1) {
		return cur_id;
	}
	uint32_t next = cur_id + 1u;
	return next == 0u ? 1u : next;  /* Never wrap back to 0 (unjoined sentinel) */
}
/* ---- End pure Wave-7 Apple80211 connection epoch helper ----------------------------------------- */

static unsigned
channel_number(unsigned frequency)
{
	return apple80211_channel_number(frequency);
}

static unsigned
channel_frequency(const struct apple80211_channel *channel)
{
	if (channel->flags & CHANNEL_6GHZ) {    /* 6 GHz: outside our 2.4/5 GHz active scan list */
		return 0;
	}
	if (channel->flags & CHANNEL_2GHZ) {
		return channel->channel == 14 ? 2484 : (channel->channel >= 1 && channel->channel <= 13 ? 2407 + 5 * channel->channel : 0);
	}
	if (channel->flags & CHANNEL_5GHZ) {
		return channel->channel >= 1 && channel->channel <= 196 ? 5000 + 5 * channel->channel : 0;
	}
	if (channel->channel == 0 || channel->channel > 196) {
		return 0;
	}
	return channel->channel <= 14 ? (channel->channel == 14 ? 2484 : 2407 + 5 * channel->channel) : 5000 + 5 * channel->channel;
}

static void
channel_fill(struct apple80211_channel *channel, unsigned frequency, unsigned flags)
{
	channel->version = 1;
	channel->channel = channel_number(frequency);
	channel->flags = CHANNEL_20MHZ | apple80211_channel_band_flag(frequency) | (flags & REDWOOD_STA_CHANNEL_PASSIVE ?
	    0 : CHANNEL_ACTIVE) | (flags & REDWOOD_STA_CHANNEL_RADAR ? CHANNEL_DFS : 0);
}

/* ---- what the caller is given back ------------------------------------------------------------------- */

/* At most as many bytes as it has room for. */
static int
give(const struct apple80211req *request, const void *data, size_t length)
{
	return request->req_data == USER_ADDR_NULL ? 0 : copyout(data, request->req_data, length < request->req_len ? length :
	       request->req_len);
}

/* Scalar getter: sets req_val; 4-byte buffers receive raw uint32_t, >=8-byte buffers receive {version=1, value} (iOS 26 STATE). */
static int
answer_value(struct apple80211req *request, uint32_t value)
{
	const uint32_t words[2] = { 1, value };

	request->req_val = (int32_t)value;
	if (request->req_len == 0 || request->req_data == USER_ADDR_NULL) {
		return 0;
	}
	if (request->req_len < sizeof(words)) {
		return give(request, &value, sizeof(value));
	}
	return give(request, words, sizeof(words));
}

/* An access point in the form a scan's result has; preserves caller_tag at 0x88c and stamps continuous time at 0x8d0. */
static int
give_network(const struct apple80211req *request, const struct redwood_sta_bss *bss, uint32_t max_age_ms)
{
	struct apple80211_scan_result *result = kalloc_data(sizeof(*result), Z_WAITOK | Z_ZERO);
	uint16_t caller_elem_room = 0;
	uint8_t saved_tag[64] = { 0 };
	unsigned room = 0;
	uint32_t eff_age_ms = bss->age_ms > max_age_ms ? max_age_ms : bss->age_ms;
	uint64_t now_ns = 0, age_ns;
	int error;

	if (result == NULL) {
		return ENOMEM;
	}
	if (request->req_len > offsetof(struct apple80211_scan_result, elements)) {
		uint32_t avail = request->req_len - (uint32_t)offsetof(struct apple80211_scan_result, elements);

		room = avail < sizeof(result->elements) ? avail : sizeof(result->elements);
	}
	if (request->req_data != USER_ADDR_NULL && request->req_len >= offsetof(struct apple80211_scan_result, elements)) {
		(void)copyin(request->req_data + offsetof(struct apple80211_scan_result, elements_length), &caller_elem_room,
		    sizeof(caller_elem_room));
		if (caller_elem_room != 0 && caller_elem_room < room) {
			room = caller_elem_room;
		}
	}
	if (request->req_data != USER_ADDR_NULL && request->req_len >= offsetof(struct apple80211_scan_result, unused_3)) {
		(void)copyin(request->req_data + offsetof(struct apple80211_scan_result, caller_tag), saved_tag, sizeof(saved_tag));
	}

	bzero(result, sizeof(*result));
	result->version = 1;
	channel_fill(&result->channel, bss->frequency, 0);
	result->noise_known = 1;
	result->noise = -95;
	result->rssi = bss->rssi;
	result->snr = bss->rssi > -95 ? (int16_t)(bss->rssi + 95) : 0;
	result->beacon_interval = bss->beacon_interval;
	result->capability = bss->capability;
	memcpy(result->bssid, bss->bssid, sizeof(result->bssid));
	result->ssid_length = bss->ssid_length > 32 ? 32 : bss->ssid_length;
	memcpy(result->ssid, bss->ssid, result->ssid_length);
	result->age_ms = eff_age_ms;
	result->elements_length = (uint16_t)(bss->elements_length <= room ? bss->elements_length : room);
	memcpy(result->elements, bss->elements, result->elements_length);
	memcpy(result->caller_tag, saved_tag, sizeof(saved_tag));
	absolutetime_to_nanoseconds(mach_continuous_time(), &now_ns);
	age_ns = (uint64_t)eff_age_ms * 1000000ULL;
	result->timestamp = now_ns > age_ns ? now_ns - age_ns : 0;

	/* the rates it says it has (elements 1 and 50: units of 500 kbit/s, the top bit marks the ones everybody must have) */
	for (unsigned at = 0; at + 2 <= bss->elements_length && at + 2 + bss->elements[at + 1] <= bss->elements_length;
	    at += 2 + bss->elements[at + 1]) {
		for (unsigned i = 0; (bss->elements[at] == 1 || bss->elements[at] == 50) && i < bss->elements[at + 1]; i++) {
			unsigned rate = (bss->elements[at + 2 + i] & 0x7f) / 2;

			if (rate != 0 && rate <= 54 && result->rate_count < 15) {
				result->rates[result->rate_count++] = rate;
			}
		}
	}
	error = give(request, result, sizeof(*result));
	kfree_data(result, sizeof(*result));
	return error;
}

/* ---- get ---------------------------------------------------------------------------------------------- */

static int
get(struct apple80211req *request)
{
	struct redwood_sta_state *state;
	int error = 0;

	switch (request->req_type) {
	case 43:
	case 44: {                              /* the driver's and the hardware's name: the text alone, in 256 bytes */
		static const char driver_name[256] = "hakios: ath12k";
		static const char hw_name[256] = "QCC2072";

		return give(request, request->req_type == 43 ? driver_name : hw_name, 256);
	}
	case 12: {
		/*
		 * What the card can do, a bit each (APPLE80211_CAP_*):
		 *   2, 3 (AES, AES-CCM), 6 (PM), 9, 10 (short slot/preamble), 14 (WPA2), 17 (WME), 19 (SGI20),
		 *   22 (named scans / SCAN_REQ_MULTIPLE -- without it IO80211 fails named scans with -3903),
		 *   46 (async scan-done event -- with it _Apple80211Scan waits on EVENT_SCAN_DONE up to 20 s).
		 */
		uint8_t bits[21] = { 0 };
		static const uint8_t has[] = { 2, 3, 6, 9, 10, 14, 17, 19, 22, 46 };

		for (unsigned i = 0; i < sizeof(has); i++) {
			bits[has[i] / 8] |= (uint8_t)(1u << (has[i] % 8));
		}
		return give(request, bits, sizeof(bits));
	}
	case 19: {                              /* the radio's power: one radio. Until the driver is up it counts as on */
		struct {
			uint32_t version, radios, state[4];
		} answer = { .version = 1, .radios = 1, .state = { !redwood_sta_present() || redwood_sta_powered() } };

		return give(request, &answer, sizeof(answer));
	}
	case 15:                                /* the mode: a station (APPLE80211_M_STA) */
		return answer_value(request, 1);
	case 5:                                 /* POWERSAVE: off */
	case 18:                                /* INT_MIT: off */
	case 55:                                /* WOW_PARAMETERS scalar query */
	case 70:                                /* WOW_ENABLED: off (host-driven wake/reconnect) */
	case 96:                                /* VIRTUAL_IF_ROLE: 0 = primary non-virtual interface */
	case 353:                               /* NSS (0x161) */
	case 397:                               /* RX_RATE (0x18d) */
	case 423:                               /* COUNTRY_BAND_SUPPORT (0x1a7) */
	case 552:                               /* DEVICE_TYPE_IN_DHCP_ALLOW (0x228) */
		return answer_value(request, 0);
	case 563: {                             /* CONNECTION_ID (0x233, 4-byte configd L2 epoch for DHCP/IPv6/DNS flush on hotspot switch) */
		uint32_t cid;

		lck_mtx_lock(&apple80211_lock);
		cid = link_is_up ? connection_id : 0u;
		lck_mtx_unlock(&apple80211_lock);
		return answer_value(request, cid);
	}
	case 97:                                /* VIRTUAL_IF_PARENT: intentionally unsupported on primary en0 */
		return EOPNOTSUPP;
	case 115: {                             /* POWER_DEBUG_INFO (2152 B = 0x868 in 23G90) */
		uint8_t *pinfo = kalloc_data(2152, Z_WAITOK | Z_ZERO);

		if (pinfo == NULL) {
			return ENOMEM;
		}
		*(uint32_t *)pinfo = 1;
		error = give(request, pinfo, 2152);
		kfree_data(pinfo, 2152);
		return error;
	}
	case 7:                                 /* TXPOWER */
		return answer_value(request, 15);
	case 28:                                /* LOCALE */
		return answer_value(request, 1);
	case 51: {                              /* COUNTRY_CODE: 3 bytes ("US\0") */
		static const char cc[3] = { 'U', 'S', 0 };

		if ((error = give(request, cc, sizeof(cc))) == 0) {
			request->req_len = sizeof(cc);
		}
		return error;
	}
	case 106: {                             /* RSSI_BOUNDS: 16 bytes (version, min, max, auto-join RSSI threshold) */
		const struct apple80211_rssi_bounds bounds = {
			.version = 1,
			.rssi_min = REDWOOD_APPLE80211_RSSI_MIN,
			.rssi_max = REDWOOD_APPLE80211_RSSI_MAX,
			.rssi_threshold = REDWOOD_APPLE80211_RSSI_THRESHOLD,
		};

		return give(request, &bounds, sizeof(bounds));
	}
	case 27:
	case 254: {                             /* the channels the radio may tune to */
		struct apple80211_channels *answer;
		struct redwood_sta_channel channels[96];
		unsigned count = redwood_sta_channels(channels, 96);

		if (count == 0) {
			count = apple80211_default_channels(channels, 96);
		}
		if (count == 0 || (answer = kalloc_data(sizeof(*answer), Z_WAITOK | Z_ZERO)) == NULL) {
			return count == 0 ? ENXIO : ENOMEM;
		}
		answer->version = 1;
		answer->count = count;
		for (unsigned i = 0; i < count; i++) {
			channel_fill(&answer->channels[i], channels[i].frequency, channels[i].flags);
		}
		error = give(request, answer, sizeof(*answer));
		kfree_data(answer, sizeof(*answer));
		return error;
	}
	case 207: {                             /* ... and more of each */
		struct apple80211_channels_info *answer;
		struct redwood_sta_channel channels[96];
		unsigned count = redwood_sta_channels(channels, 96);

		if (count == 0) {
			count = apple80211_default_channels(channels, 96);
		}
		if (count == 0 || (answer = kalloc_data(sizeof(*answer), Z_WAITOK | Z_ZERO)) == NULL) {
			return count == 0 ? ENXIO : ENOMEM;
		}
		answer->count = (uint16_t)count;
		for (unsigned i = 0; i < count; i++) {
			struct apple80211_channel channel;

			channel_fill(&channel, channels[i].frequency, channels[i].flags);
			answer->number[i] = (uint8_t)channel.channel;
			answer->dfs[i] = (channels[i].flags & REDWOOD_STA_CHANNEL_RADAR) != 0;
			answer->passive[i] = (channels[i].flags & REDWOOD_STA_CHANNEL_PASSIVE) != 0;
			answer->flags[i] = channel.flags;
		}
		error = give(request, answer, sizeof(*answer));
		kfree_data(answer, sizeof(*answer));
		return error;
	}
	case 21:                                /* how the last join went (0: not over yet) */
		lck_mtx_lock(&apple80211_lock);
		error = answer_value(request, join_result);
		lck_mtx_unlock(&apple80211_lock);
		return error;
	case 11: {                              /* what the last scan heard, one access point a request; EIO: that was all */
		static unsigned shown_results;
		struct redwood_sta_bss *bss = kalloc_data(sizeof(*bss), Z_WAITOK);
		struct redwood_sta_state *cur = kalloc_data(sizeof(*cur), Z_WAITOK | Z_ZERO);
		int pid = proc_selfpid();
		bool there = false, joined = false, is_cur_ap = false;
		uint32_t stale_limit, max_age_ms;
		unsigned index = 0;

		if (bss == NULL || cur == NULL) {
			if (bss != NULL) {
				kfree_data(bss, sizeof(*bss));
			}
			if (cur != NULL) {
				kfree_data(cur, sizeof(*cur));
			}
			return ENOMEM;
		}
		redwood_sta_state(cur);
		joined = cur->phase >= REDWOOD_STA_JOINING;
		stale_limit = joined ? STALE_BSS_JOINED_MS : STALE_BSS_MS;
		for (;;) {
			lck_mtx_lock(&apple80211_lock);
			index = (*result_cursor_locked(pid))++;
			lck_mtx_unlock(&apple80211_lock);
			there = redwood_sta_heard(index, bss);
			if (!there) {
				lck_mtx_lock(&apple80211_lock);
				*result_cursor_locked(pid) = 0;
				lck_mtx_unlock(&apple80211_lock);
				break;
			}
			is_cur_ap = joined && memcmp(bss->bssid, cur->bss.bssid, 6) == 0;
			if (bss->age_ms <= stale_limit || is_cur_ap) {
				break;
			}
		}
		if (there && hakios_dada_wifi_verbose != NULL && hakios_dada_wifi_verbose() != 0 && shown_results < 32) {
			shown_results++;
			printf("apple80211: scan result #%u: %u MHz, %d dBm, ssid_len=%u, ie_len=%u\n",
			    index, bss->frequency, (int)bss->rssi, bss->ssid_length, bss->elements_length);
		}
		max_age_ms = is_cur_ap ? 0u : (joined ? 4000u : 0xffffffffu);
		error = there ? give_network(request, bss, max_age_ms) : EIO;
		kfree_data(bss, sizeof(*bss));
		kfree_data(cur, sizeof(*cur));
		return error;
	}
	default:
		break;
	}

	/* the rest is about the network joined, and there is none unless the station says so */
	if ((state = kalloc_data(sizeof(*state), Z_WAITOK)) == NULL) {
		return ENOMEM;
	}
	redwood_sta_state(state);
	switch (request->req_type) {
	case 13: {                              /* the state: APPLE80211_S_INIT 0, _SCAN 1, _AUTH 2, _ASSOC 3, _RUN 4 */
		uint32_t st_val = state->phase == REDWOOD_STA_JOINED ? 4 : state->phase == REDWOOD_STA_JOINING ? 2 :
		    state->phase == REDWOOD_STA_SCANNING ? 1 : 0;

		error = answer_value(request, st_val);
		break;
	}
	case 14: {                              /* PHY_MODE: 12 bytes {version, supported (a/b/g/n/ac/ax), active (ac)} */
		uint32_t active = state->phase == REDWOOD_STA_JOINED ? 0x80u : 0u;
		const uint32_t phy[3] = { 1, 0x1fcu, active };

		request->req_val = (int32_t)active;
		error = give(request, phy, sizeof(phy));
		break;
	}
	case 8:                                 /* RATE (Mbit/s) */
		error = state->phase != REDWOOD_STA_JOINED ? ENXIO : answer_value(request, 54);
		break;
	case 57:                                /* MCS */
		error = state->phase != REDWOOD_STA_JOINED ? ENXIO : answer_value(request, 7);
		break;
	case 29: {                              /* DEAUTH: why the last association ended (4 = lost/inactivity, 8 = leaving BSS) */
		uint16_t reason = 0;
		struct {
			uint32_t version;
			uint16_t reason;
			uint8_t address[6];
		} deauth = { .version = 1 };

		if (state->phase != REDWOOD_STA_JOINED) {
			lck_mtx_lock(&apple80211_lock);
			reason = last_deauth_reason != 0 ? last_deauth_reason : 8;
			lck_mtx_unlock(&apple80211_lock);
		}
		deauth.reason = reason;
		error = give(request, &deauth, sizeof(deauth));
		break;
	}
	case 1:                                 /* its name; the length goes back in the request */
		if (state->phase != REDWOOD_STA_JOINED) {
			error = ENXIO;
		} else if ((error = give(request, state->bss.ssid, state->bss.ssid_length)) == 0) {
			request->req_len = state->bss.ssid_length;
		}
		break;
	case 9:                                 /* its access point's address */
		error = state->phase != REDWOOD_STA_JOINED ? ENXIO : give(request, state->bss.bssid, 6);
		break;
	case 4: {                               /* its channel */
		struct {
			uint32_t version;
			struct apple80211_channel channel;
		} answer = { .version = 1 };

		if (state->phase != REDWOOD_STA_JOINED) {
			error = ENXIO;
		} else {
			channel_fill(&answer.channel, state->bss.frequency, 0);
			error = give(request, &answer, sizeof(answer));
		}
		break;
	}
	case 16:                                /* RSSI (52 bytes) */
	case 17: {                              /* NOISE (52 bytes) */
		int32_t v = request->req_type == 16 ? state->bss.rssi : -95;
		struct {
			uint32_t version, radios, unit;
			int32_t each[4], all, each_ext[4], all_ext;
		} answer = { .version = 1, .radios = 1, .each = { v }, .all = v, .each_ext = { v }, .all_ext = v };

		error = (request->req_type == 16 && state->phase != REDWOOD_STA_JOINED) ? ENXIO :
		    give(request, &answer, sizeof(answer));
		if (error == 0 && request->req_type == 16 && state->phase == REDWOOD_STA_JOINED) {
			post_lqm(state->bss.rssi, false);
		}
		break;
	}
	case 103:                               /* CURRENT_NETWORK (2272 B in iOS 26) */
		error = state->phase != REDWOOD_STA_JOINED ? ENXIO : give_network(request, &state->bss, 0u);
		if (error == 0) {
			post_lqm(state->bss.rssi, false);
		}
		break;
	case 2: {                               /* AUTH_TYPE: lower=1 (open system), upper=8 (WPA2-PSK) or caller's auth_upper */
		uint32_t lower, upper;

		lck_mtx_lock(&apple80211_lock);
		lower = join_auth_lower != 0 ? join_auth_lower : 1u;
		upper = join_auth_upper != 0 ? join_auth_upper : (join_security == REDWOOD_STA_WPA2_PSK ? 8u : 0u);
		lck_mtx_unlock(&apple80211_lock);
		{
			struct {
				uint32_t version, lower, upper, extended;
			} answer = { .version = 1, .lower = lower, .upper = upper, .extended = 0 };

			error = state->phase != REDWOOD_STA_JOINED ? ENXIO : give(request, &answer, sizeof(answer));
		}
		break;
	}
	default:
		error = EOPNOTSUPP;
		break;
	}
	kfree_data(state, sizeof(*state));
	return error;
}

/* ---- set ---------------------------------------------------------------------------------------------- */

static uint32_t
rd_u32(const uint8_t *p)
{
	uint32_t v;

	memcpy(&v, p, 4);
	return v;
}

static uint16_t
rd_u16(const uint8_t *p)
{
	uint16_t v;

	memcpy(&v, p, 2);
	return v;
}

static void
parse_channels(const uint8_t *buf, size_t len, uint32_t count_off, uint32_t list_off,
    struct redwood_sta_scan *what, uint32_t *raw_count_out, unsigned *unknown_out)
{
	uint32_t count = 0;
	unsigned unknown = 0;

	if (len >= count_off + 4) {
		count = rd_u32(buf + count_off);
	}
	*raw_count_out = count;
	if (count > 0 && count <= 400 && len >= list_off + count * sizeof(struct apple80211_channel)) {
		for (uint32_t i = 0; i < count; i++) {
			struct apple80211_channel ch;
			unsigned freq;

			memcpy(&ch, buf + list_off + i * sizeof(ch), sizeof(ch));
			freq = channel_frequency(&ch);
			if (freq != 0) {
				if (what->frequency_count < 64) {
					what->frequencies[what->frequency_count++] = (uint16_t)freq;
				}
			} else {
				unknown++;
			}
		}
		if (what->frequency_count == 0) {
			/* Caller asked exclusively for 6 GHz / non-supported channels: complete immediately from cache. */
			what->skip_air = true;
		}
	}
	*unknown_out = unknown;
}

static int
set_scan(const struct apple80211req *request, char *said, size_t said_size)
{
	struct redwood_sta_scan *what = NULL;
	uint8_t *raw = NULL;
	size_t raw_cap = sizeof(struct apple80211_scan_request);
	size_t to_copy;
	uint32_t scan_type = 1, raw_chans = 0, name_count = 0;
	unsigned unknown = 0;
	int error = 0;

	if (request->req_data == USER_ADDR_NULL) {
		return EINVAL;
	}
	if (request->req_type == 10 && request->req_len < 0x48) {
		return EINVAL;
	}
	if (request->req_type == 86 && request->req_len < SCAN_MULT_MIN_LEN) {
		return EINVAL;
	}
	if (!redwood_sta_present()) {
		return EBUSY;                   /* (the radio is still being brought up: the framework tries again) */
	}
	to_copy = request->req_len < raw_cap ? request->req_len : raw_cap;
	raw = kalloc_data(raw_cap, Z_WAITOK | Z_ZERO);
	what = kalloc_data(sizeof(*what), Z_WAITOK | Z_ZERO);
	if (raw == NULL || what == NULL || (error = copyin(request->req_data, raw, to_copy)) != 0) {
		error = raw == NULL || what == NULL ? ENOMEM : error;
		goto out;
	}

	if (request->req_type == 10) {
		const struct apple80211_scan_request *asked = (const struct apple80211_scan_request *)raw;

		scan_type = asked->scan_type;
		what->passive = scan_type == 2;
		what->dwell_ms = asked->dwell_ms;
		name_count = to_copy >= offsetof(struct apple80211_scan_request, names) ? asked->name_count : 0;
		if (asked->ssid_length > 0 && asked->ssid_length <= sizeof(what->ssid)) {
			what->ssid_length = (uint8_t)asked->ssid_length;
			memcpy(what->ssid, asked->ssid, asked->ssid_length);
		}
		parse_channels(raw, to_copy, 0x44, 0x48, what, &raw_chans, &unknown);
	} else {
		/* SCAN_REQ_MULTIPLE (86, 5352 B in iOS 26) */
		uint32_t count = rd_u32(raw + SCAN_MULT_SSID_COUNT);
		uint32_t named = 0, wildcard = 0, first_len = 0;
		const uint8_t *first_ssid = NULL;

		if (count > SCAN_MULT_SSID_MAX) {
			error = EINVAL;
			goto out;
		}
		for (uint32_t i = 0; i < count; i++) {
			const uint8_t *entry = raw + SCAN_MULT_SSIDS + i * SCAN_MULT_SSID_ENTRY;
			uint32_t slen = rd_u32(entry + 4);

			if (slen > 32) {
				error = EINVAL;
				goto out;
			}
			if (slen == 0) {
				wildcard = 1;
				continue;
			}
			if (named == 0) {
				first_ssid = entry + 8;
				first_len = slen;
			}
			named++;
		}
		name_count = named;
		scan_type = rd_u32(raw + SCAN_MULT_SCAN_TYPE);
		what->passive = scan_type == 2;
		what->dwell_ms = rd_u16(raw + SCAN_MULT_DWELL_MS);
		if (named == 1 && !wildcard && first_ssid != NULL) {
			what->ssid_length = (uint8_t)first_len;
			memcpy(what->ssid, first_ssid, first_len);
		}
		parse_channels(raw, to_copy, SCAN_MULT_CHAN_COUNT, SCAN_MULT_CHANNELS, what, &raw_chans, &unknown);
	}

	/*
	 * scan_type == 3 (kScanTypeCached):
	 *   23G90 _Apple80211ScanAsync (used by wifid __WiFiDeviceScanAsyncQueued) ALWAYS sets
	 *   asyncScanPending=1 after ioctl(SIOCSA80211, 10) returns 0 and blocks wifid's entire
	 *   command queue on a 30 s watchdog until EVENT_SCAN_DONE arrives!
	 *   Therefore NEVER return 0 via `goto out` without scheduling redwood_sta_ask_scan():
	 *   when fresh neighbor results exist (excluding the connected AP itself so a 1-channel
	 *   connect scan never masks missing neighbors), set skip_air=true so wifi-station delivers
	 *   EVENT_SCAN_DONE asynchronously (~35 ms) without touching the radio; otherwise run a
	 *   real air scan so Settings never sees an empty/stale list.
	 */
	if (scan_type == SCAN_TYPE_CACHED && !what->skip_air) {
		unsigned n = redwood_sta_heard_count();
		if (n > 0) {
			struct redwood_sta_bss *probe = kalloc_data(sizeof(*probe), Z_WAITOK);
			struct redwood_sta_state *cur = kalloc_data(sizeof(*cur), Z_WAITOK | Z_ZERO);
			bool has_fresh = false;
			if (probe != NULL && cur != NULL) {
				redwood_sta_state(cur);
				bool joined = cur->phase >= REDWOOD_STA_JOINING;
				uint32_t stale_limit = joined ? STALE_BSS_JOINED_MS : STALE_BSS_MS;
				for (unsigned i = 0; i < n; i++) {
					if (!redwood_sta_heard(i, probe)) {
						continue;
					}
					if (joined && memcmp(probe->bssid, cur->bss.bssid, 6) == 0) {
						continue;
					}
					if (probe->age_ms <= stale_limit) {
						has_fresh = true;
						break;
					}
				}
			}
			if (probe != NULL) {
				kfree_data(probe, sizeof(*probe));
			}
			if (cur != NULL) {
				kfree_data(cur, sizeof(*cur));
			}
			if (has_fresh) {
				what->skip_air = true;
			}
		}
	}

	snprintf(said, said_size, " (scan%s: type %u, %u chans [%u unsupported], %u ms, ssid_len %u, named %u%s)",
	    request->req_type == 86 ? "_mult" : "", scan_type, raw_chans, unknown, what->dwell_ms,
	    what->ssid_length, name_count, what->skip_air ? ", skip_air" : "");

	lck_mtx_lock(&apple80211_lock);
	*result_cursor_locked(proc_selfpid()) = 0;
	lck_mtx_unlock(&apple80211_lock);
	error = redwood_sta_ask_scan(what);

out:
	if (raw != NULL) {
		kfree_data(raw, raw_cap);
	}
	if (what != NULL) {
		kfree_data(what, sizeof(*what));
	}
	return error;
}

static bool
is_hex64(const uint8_t *s)
{
	for (unsigned i = 0; i < 64; i++) {
		uint8_t c = s[i];
		bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');

		if (!ok) {
			return false;
		}
	}
	return true;
}

static int
set_join(const struct apple80211req *request, char *said, size_t said_size)
{
	struct apple80211_assoc_params params;
	struct redwood_sta_join *what = NULL;
	uint32_t auth_lower = 0, auth_upper = 0;
	bool modern = false;
	int error = 0;

	bzero(&params, sizeof(params));
	if (request->req_data == USER_ADDR_NULL) {
		return EINVAL;
	}
	if (!redwood_sta_present()) {
		return ENXIO;
	}
	if (request->req_len == sizeof(struct apple80211_assoc_16)) {
		/* iOS 16.5 / /redwood/bin/net_test (592 B, params at 0x0c) */
		struct apple80211_assoc_16 a16;

		bzero(&a16, sizeof(a16));
		if ((error = copyin(request->req_data, &a16, offsetof(struct apple80211_assoc_16, rest))) != 0) {
			return error;
		}
		auth_lower = a16.auth_lower;
		auth_upper = a16.auth_upper;
		params = a16.params;
		memset_s(&a16, sizeof(a16), 0, sizeof(a16));
		modern = false;
	} else if (request->req_len >= 656) {
		/* iOS 26 (908 B = 0x38c in 23G90) / iPadOS 27 (656 B = 0x290): 32-bit auth fields, params at 0x10 */
		struct apple80211_assoc_26 a26;

		bzero(&a26, sizeof(a26));
		if ((error = copyin(request->req_data, &a26, sizeof(a26))) != 0) {
			return error;
		}
		auth_lower = a26.auth_lower;
		auth_upper = a26.auth_upper;
		params = a26.params;
		memset_s(&a26, sizeof(a26), 0, sizeof(a26));
		modern = true;
	} else {
		return EINVAL;
	}

	what = kalloc_data(sizeof(*what), Z_WAITOK | Z_ZERO);
	if (what == NULL) {
		memset_s(&params, sizeof(params), 0, sizeof(params));
		return ENOMEM;
	}

	/* (lengths and kinds only: the name, the access point and the key stay out of the log) */
	snprintf(said, said_size, " (a join [%s %uB]: ssid_len %u, %s AP, auth %#x/%#x, key_len %u cipher %u)",
	    modern ? "ios26" : "legacy", request->req_len, params.ssid_length,
	    params.bssid[0] | params.bssid[1] | params.bssid[2] | params.bssid[3] | params.bssid[4] | params.bssid[5] ?
	    "given" : "any", auth_lower, auth_upper, params.key_length, params.key_cipher);

	if (params.ssid_length == 0 || params.ssid_length > sizeof(what->ssid)) {
		error = EINVAL;
		goto out;
	}
	what->ssid_length = (uint8_t)params.ssid_length;
	memcpy(what->ssid, params.ssid, params.ssid_length);
	memcpy(what->bssid, params.bssid, sizeof(what->bssid));
	if (params.key_length == 0 && auth_upper == 0) {
		what->security = REDWOOD_STA_OPEN;
	} else if (params.key_length == 0) {
		what->security = REDWOOD_STA_OPEN;
	} else if (params.key_cipher == CIPHER_PASSPHRASE &&
	    ((params.key_length >= 8 && params.key_length <= 63) || (params.key_length == 64 && is_hex64(params.key)))) {
		what->security = REDWOOD_STA_WPA2_PSK;
		what->passphrase_length = (uint8_t)params.key_length;
		memcpy(what->passphrase, params.key, params.key_length);
	} else if (params.key_cipher == CIPHER_PMK && params.key_length == sizeof(what->pmk)) {
		what->security = REDWOOD_STA_WPA2_PSK;
		memcpy(what->pmk, params.key, sizeof(what->pmk));
	} else {
		error = EINVAL;
		goto out;
	}
	/* Every explicit ASSOCIATE runs asynchronously on the station thread so credentials are
	 * genuinely verified and EVENT_ASSOC_DONE never races ahead of ioctl(SIOCSA80211) return. */
	{
		clock_sec_t sec = 0;
		clock_usec_t usec = 0;

		clock_get_system_microtime(&sec, &usec);
		lck_mtx_lock(&apple80211_lock);
		join_result = 0xffff;
		join_requested_usec = (uint64_t)sec * 1000000ULL + (uint64_t)usec;
		join_requested = true;
		join_security = what->security;
		join_auth_lower = auth_lower != 0 ? auth_lower : 1u;
		join_auth_upper = auth_upper != 0 ? auth_upper : (what->security == REDWOOD_STA_WPA2_PSK ? 8u : 0u);
		join_modern = modern;
		lck_mtx_unlock(&apple80211_lock);
	}
	error = redwood_sta_ask_join(what);
	if (error != 0) {
		lck_mtx_lock(&apple80211_lock);
		join_result = error == ETIMEDOUT ? 9 : error == EAUTH ? 21 : 2;
		join_requested = false;
		lck_mtx_unlock(&apple80211_lock);
	}
out:
	memset_s(&params, sizeof(params), 0, sizeof(params));
	if (what != NULL) {
		memset_s(what, sizeof(*what), 0, sizeof(*what));
		kfree_data(what, sizeof(*what));
	}
	return error;
}

static int
set(const struct apple80211req *request, char *said, size_t said_size)
{
	switch (request->req_type) {
	case 20:
		return set_join(request, said, said_size);
	case 22:                                /* DISASSOCIATE */
	case 29:                                /* DEAUTH */
		return redwood_sta_ask_leave();
	case 19: {                              /* POWER */
		struct {
			uint32_t version, radios, state[4];
		} asked;
		int error;

		if (request->req_len < sizeof(asked) || (error = copyin(request->req_data, &asked, sizeof(asked))) != 0) {
			return request->req_len < sizeof(asked) ? EINVAL : error;
		}
		snprintf(said, said_size, " (power: %s)", asked.state[0] ? "on" : "off");
		return redwood_sta_ask_power(asked.state[0] != 0);
	}
	case 10:                                /* SCAN_REQ */
	case 86:                                /* SCAN_REQ_MULTIPLE */
		return set_scan(request, said, said_size);
	case 564: {                             /* Apple80211FilterMonitoringEvent (32-byte event mask, upstream af7b8847) */
		struct redwood_sta_state *state;
		uint8_t mask[32];
		int error;

		if (request->req_len > 0) {
			if (request->req_len < sizeof(mask)) {
				return EINVAL;
			}
			error = copyin(request->req_data, mask, sizeof(mask));
			if (error != 0) {
				return error;
			}
			lck_mtx_lock(&apple80211_lock);
			memcpy(event_filter, mask, sizeof(event_filter));
			event_filter_set = true;
			lck_mtx_unlock(&apple80211_lock);
			snprintf(said, said_size, " (event filter: all=%u)", mask[0]);
		}
		state = kalloc_data(sizeof(*state), Z_WAITOK | Z_ZERO);
		if (state != NULL) {
			redwood_sta_state(state);
			if (state->phase == REDWOOD_STA_JOINED) {
				struct apple80211_ssid_changed ssid = {
					.version = 1,
					.ssid_length = state->bss.ssid_length > sizeof(ssid.ssid) ? sizeof(ssid.ssid) : state->bss.ssid_length,
				};
				struct apple80211_bssid_changed bssid = { .version = 1 };
				struct apple80211_link_changed link = {
					.down = 0,
					.rssi = state->bss.rssi,
					.snr = state->bss.rssi > -95 ? (uint16_t)(state->bss.rssi + 95) : 0,
					.noise = (uint16_t)-95,
				};

				memcpy(ssid.ssid, state->bss.ssid, ssid.ssid_length);
				memcpy(bssid.bssid, state->bss.bssid, 6);
				lck_mtx_lock(&apple80211_lock);
				if (!link_is_up) {
					link_is_up = true;
					if (connection_id == 0u) {
						connection_id = 1u;
					}
				}
				lck_mtx_unlock(&apple80211_lock);
				post(EVENT_SSID_CHANGED, &ssid, sizeof(ssid));
				post(EVENT_BSSID_CHANGED, &bssid, sizeof(bssid));
				post(EVENT_LINK_CHANGED, &link, sizeof(link));
				post_lqm(state->bss.rssi, true);
			}
			kfree_data(state, sizeof(*state));
		}
		return 0;
	}
	case 90:                                /* SCANCACHE_CLEAR: reset per-PID scan cursors & per-channel air cooldown */
		lck_mtx_lock(&apple80211_lock);
		result_reset_all_locked();
		lck_mtx_unlock(&apple80211_lock);
		redwood_sta_clear_scan_cache();
		return 0;
	case 470:                               /* DHCP_RENEWAL_DATA (1-byte CFBoolean WoW offload toggle) */
	case 482:                               /* INTERFACE_SETTING (1-byte CFBoolean state toggle) */
	case 511: {                             /* TRIGGER_DISCONNECT (1-byte CFBoolean firmware threshold config, NOT disconnect) */
		uint8_t flag = request->req_val != 0 ? 1u : 0u;
		int error;

		if (request->req_data != USER_ADDR_NULL && request->req_len >= sizeof(flag)) {
			if ((error = copyin(request->req_data, &flag, sizeof(flag))) != 0) {
				return error;
			}
			flag = flag != 0 ? 1u : 0u;
		}
		lck_mtx_lock(&apple80211_lock);
		if (request->req_type == 470) {
			dhcp_renewal_offload = flag;
		} else if (request->req_type == 482) {
			interface_setting = flag;
		} else {
			trigger_disconnect_cfg = flag;
		}
		lck_mtx_unlock(&apple80211_lock);
		snprintf(said, said_size, " (flag=%u)", flag);
		return 0;
	}
	case 560: {                             /* PROTOCOL_CLEANUP_COMPLETE (4-byte uint32_t from configd after IP teardown) */
		uint32_t val = (uint32_t)request->req_val;
		uint32_t count;
		int error;

		if (request->req_data != USER_ADDR_NULL && request->req_len >= sizeof(val)) {
			if ((error = copyin(request->req_data, &val, sizeof(val))) != 0) {
				return error;
			}
		}
		lck_mtx_lock(&apple80211_lock);
		protocol_cleanup_last = val;
		count = ++protocol_cleanup_count;
		lck_mtx_unlock(&apple80211_lock);
		snprintf(said, said_size, " (cleanup=%u #%u)", val, count);
		return 0;
	}
	case 2:                                 /* AUTH_TYPE */
	case 3:                                 /* CIPHER_KEY */
	case 5:                                 /* POWERSAVE */
	case 25:                                /* HOST_AP_MODE */
	case 28:                                /* LOCALE */
	case 51:                                /* COUNTRY_CODE */
	case 87:                                /* BTCOEX_MODE */
	case 382:                               /* ABORT_SCAN */
	case 471:                               /* MOVING_NETWORK */
	case 473:                               /* MIMO_CONFIG */
	case 481:                               /* HEARTBEAT */
	case 483:                               /* EXTERNAL_POWER_STATE */
	case 485:                               /* APP_STATE */
	case 487:                               /* DPS_SYMPTOMS_INPUT */
	case 512:                               /* INFRA_ENUMERATED */
	case 531:                               /* ROAM_PARAMS */
	case 539:
	case 542:
	case 543:
	case 544:
	case 545:
	case 546:
	case 547:
	case 548:
	case 571:                               /* DEVICE_ORIENTATION (__setDeviceOrientation) */
	case 572:                               /* ACCESSORY_STATE */
	case 582:                               /* REAL_TIME_3PARTY_APP */
		return 0;
	default:
		return EOPNOTSUPP;
	}
}

/* ---- events -------------------------------------------------------------------------------------------- */

static bool
event_allowed(uint32_t code)
{
	bool allowed = true;

	lck_mtx_lock(&apple80211_lock);
	if (event_filter_set && event_filter[0] == 0) {
		uint32_t bit = code - 1;
		allowed = code != 0 && (bit >> 3) < sizeof(event_filter) - 1 &&
		    (event_filter[1 + (bit >> 3)] & (1u << (bit & 7))) != 0;
	}
	lck_mtx_unlock(&apple80211_lock);
	return allowed;
}

static void
post(uint32_t code, const void *data, uint32_t length)
{
	struct kev_msg message = { .vendor_code = KEV_VENDOR_APPLE, .kev_class = KEV_IEEE80211_CLASS, .kev_subclass = 1,
		                   .event_code = code };
	char name[16];

	if (!event_allowed(code)) {
		return;
	}
	memcpy(name, interface_name, sizeof(name));
	message.dv[0].data_length = sizeof(name);
	message.dv[0].data_ptr = name;
	if (length != 0) {
		message.dv[1].data_length = length;
		message.dv[1].data_ptr = __DECONST(void *, data);
	}
	{
		int kev_err = kev_post_msg(&message);
		if (kev_err != 0 || code == EVENT_ASSOC_DONE) {
			printf("apple80211: post event %u (%u bytes) -> %d\n", code, length, kev_err);
		}
	}
}

/* What the station side says has happened (bsd/dev/redwood_sta.c calls this, on its thread or the station's). */
void
redwood_apple80211_event(enum redwood_sta_event event, int status)
{
	static unsigned said, scan_done_said;
	bool verbose = hakios_dada_wifi_verbose != NULL && hakios_dada_wifi_verbose() != 0;
	bool log_ev = false;

	lck_mtx_lock(&apple80211_lock);
	if (said < 200u && (event != REDWOOD_STA_SCAN_DONE || status != 0 || verbose || scan_done_said < 1u)) {
		said++;
		if (event == REDWOOD_STA_SCAN_DONE && status == 0) {
			scan_done_said++;
		}
		log_ev = true;
	}
	lck_mtx_unlock(&apple80211_lock);
	if (log_ev) {
		printf("apple80211: the station says: %s, %d\n", event == REDWOOD_STA_POWER ? "power" : event == REDWOOD_STA_SCAN_DONE ?
		    "a scan is over" : event == REDWOOD_STA_JOIN_DONE ? "a join is over" : "the link", status);
	}
	switch (event) {
	case REDWOOD_STA_POWER: {
		struct apple80211_power_changed power = { .version = 1, .state = status == 1 ? 1 : 0 };

		post(EVENT_POWER_CHANGED, &power, sizeof(power));
		break;
	}
	case REDWOOD_STA_SCAN_DONE:
		lck_mtx_lock(&apple80211_lock);
		result_reset_all_locked();
		lck_mtx_unlock(&apple80211_lock);
		post(EVENT_SCAN_DONE, NULL, 0);
		break;
	case REDWOOD_STA_JOIN_DONE: {
		uint32_t res;
		uint64_t requested_usec;
		bool modern, requested;

		lck_mtx_lock(&apple80211_lock);
		requested = join_requested;
		if (!requested && status != 0) {
			lck_mtx_unlock(&apple80211_lock);
			printf("apple80211: suppressing unsolicited join failure (%d)\n", status);
			break;
		}
		res = status == 0 ? 1 : status == EAUTH ? 21 : status == ETIMEDOUT ? 9 : 2;
		join_result = res;
		modern = join_modern;
		requested_usec = join_requested_usec;
		join_requested = false;
		lck_mtx_unlock(&apple80211_lock);

		if (requested) {
			/* IO80211 _performAssociation arms listener after set(20) returns; avoid losing instant JOIN_DONE. */
			clock_sec_t sec = 0;
			clock_usec_t usec = 0;
			uint64_t now_usec;

			clock_get_system_microtime(&sec, &usec);
			now_usec = (uint64_t)sec * 1000000ULL + (uint64_t)usec;
			if (now_usec >= requested_usec && now_usec - requested_usec < 20000ULL) {
				delay_for_interval(20, NSEC_PER_MSEC);
			}
		}

		if (modern) {
			struct apple80211_assoc_event *ev = kalloc_data(sizeof(*ev), Z_WAITOK | Z_ZERO);
			struct redwood_sta_state *st = kalloc_data(sizeof(*st), Z_WAITOK | Z_ZERO);

			if (ev != NULL) {
				if (st != NULL) {
					redwood_sta_state(st);
					memcpy(ev->attempts[0], st->bss.bssid, 6);
				}
				ev->reason = res;
				ev->result = res;
				ev->has_result = 1;
				post(EVENT_ASSOC_DONE, ev, sizeof(*ev));
				kfree_data(ev, sizeof(*ev));
			} else {
				post(EVENT_ASSOC_DONE, NULL, 0);
			}
			if (st != NULL) {
				kfree_data(st, sizeof(*st));
			}
		} else {
			post(EVENT_ASSOC_DONE, NULL, 0);
		}
		break;
	}
	case REDWOOD_STA_LINK: {
		struct apple80211_ssid_changed ssid = { .version = 1 };
		struct apple80211_bssid_changed bssid = { .version = 1 };
		struct apple80211_link_changed link = {
			.down = status != 1,
			.noise = (uint16_t)-95,
			.involuntary = status != 1 && status != 0,
			.reason = status != 1 && status != 0 ? 4 : 0,   /* (4: gone, not asked) */
		};
		struct redwood_sta_state *state = kalloc_data(sizeof(*state), Z_WAITOK | Z_ZERO);

		if (state != NULL) {
			redwood_sta_state(state);
			if (status == 1) {
				link.rssi = state->bss.rssi;
				link.snr = state->bss.rssi > -95 ? (uint16_t)(state->bss.rssi + 95) : 0;
				ssid.ssid_length = state->bss.ssid_length > sizeof(ssid.ssid) ? sizeof(ssid.ssid) : state->bss.ssid_length;
				memcpy(ssid.ssid, state->bss.ssid, ssid.ssid_length);
				memcpy(bssid.bssid, state->bss.bssid, 6);
			}
			kfree_data(state, sizeof(*state));
		}
		lck_mtx_lock(&apple80211_lock);
		last_deauth_reason = apple80211_link_deauth_reason(status);
		link_is_up = (status == 1);
		connection_id = apple80211_next_connection_id(connection_id, status);
		if (status != 1) {
			last_lqm_ns = 0;
		}
		lck_mtx_unlock(&apple80211_lock);
		if (status == 1) {
			post(EVENT_SSID_CHANGED, &ssid, sizeof(ssid));
			post(EVENT_BSSID_CHANGED, &bssid, sizeof(bssid));
			post(EVENT_LINK_CHANGED, &link, sizeof(link));
			post_lqm(link.rssi, true);
		} else {
			post(EVENT_LINK_CHANGED, &link, sizeof(link));
			post(EVENT_SSID_CHANGED, &ssid, sizeof(ssid));
			post(EVENT_BSSID_CHANGED, &bssid, sizeof(bssid));
		}
		break;
	}
	}
}

/* ---- the requests as they arrive --------------------------------------------------------------------- */

/*
 * How often each kind of request came and how it fared: said when the run ends, because the
 * lines said along the way can be lost with the middle of a long log.
 */
static struct {
	int32_t type;
	bool set;
	unsigned times, answered;
	int last_error;
} kinds[96];
static unsigned kind_count;

static void
note(const struct apple80211req *request, bool is_set, int error)
{
	unsigned i;

	lck_mtx_lock(&apple80211_lock);
	for (i = 0; i < kind_count && !(kinds[i].type == request->req_type && kinds[i].set == is_set); i++) {
	}
	if (i < sizeof(kinds) / sizeof(kinds[0])) {
		if (i == kind_count) {
			kinds[kind_count++] = (typeof(kinds[0])) { .type = request->req_type, .set = is_set };
		}
		kinds[i].times++;
		kinds[i].answered += error == 0;
		kinds[i].last_error = error != 0 ? error : kinds[i].last_error;
	}
	lck_mtx_unlock(&apple80211_lock);
}

void
redwood_apple80211_summary(void)
{
	static bool said;

	if (said) {
		return;
	}
	said = true;
	for (unsigned i = 0; i < kind_count; i++) {
		printf("apple80211: in this run: %s %d (%s) %u times, answered %u times%s", kinds[i].set ? "set" : "get", kinds[i].type,
		    type_name(kinds[i].type), kinds[i].times, kinds[i].answered, kinds[i].last_error == 0 ? "\n" : "");
		if (kinds[i].last_error != 0) {
			printf("; the last refusal: %d%s\n", kinds[i].last_error, kinds[i].last_error == EOPNOTSUPP ? " (not built)" : "");
		}
	}
}

/* ---- Pure Wave-4 Apple80211 console noise filter (host-testable, FP_ARITH=0) -------------------- */
static inline bool
apple80211_ioctl_is_state_transition(bool is_set, int32_t req_type)
{
	if (is_set) {
		return req_type == 19 || req_type == 20 || req_type == 21 || req_type == 22;
	}
	return req_type == 29;          /* DEAUTH reason readback */
}

static inline bool
apple80211_ioctl_is_scan_set(bool is_set, int32_t req_type)
{
	return is_set && (req_type == 10 || req_type == 86);
}

static inline bool
apple80211_ioctl_is_expected_unjoined_enxio(bool is_set, int32_t req_type, int error)
{
	if (is_set || error != ENXIO) {
		return false;
	}
	switch (req_type) {
	case 1:                         /* SSID */
	case 2:                         /* AUTH_TYPE */
	case 4:                         /* CHANNEL */
	case 8:                         /* RATE */
	case 9:                         /* BSSID */
	case 16:                        /* RSSI */
	case 57:                        /* MCS */
	case 103:                       /* CURRENT_NETWORK */
	case 254:                       /* HW_SUPPORTED_CHANNELS */
		return true;
	default:
		return false;
	}
}

static inline bool
apple80211_should_log_ioctl(bool is_set, int32_t req_type, int error, bool verbose,
    unsigned *said_cnt, unsigned *nxio_cnt, unsigned *ebusy_cnt, unsigned *down_cnt,
    unsigned *refused_cnt)
{
	bool transition = apple80211_ioctl_is_state_transition(is_set, req_type);
	bool scan_set = apple80211_ioctl_is_scan_set(is_set, req_type);

	if (scan_set && error == ENETDOWN) {
		if (*down_cnt >= (verbose ? 5u : 2u)) {
			return false;
		}
		(*down_cnt)++;
		return true;
	}
	if (scan_set && error == EBUSY) {
		if (*ebusy_cnt >= (verbose ? 10u : 2u)) {
			return false;
		}
		(*ebusy_cnt)++;
		return true;
	}
	if (apple80211_ioctl_is_expected_unjoined_enxio(is_set, req_type, error)) {
		if (*nxio_cnt >= (verbose ? 5u : 2u)) {
			return false;
		}
		(*nxio_cnt)++;
		return true;
	}
	if (error == EOPNOTSUPP) {
		if (!verbose && *refused_cnt >= 2u) {
			return false;
		}
		(*refused_cnt)++;
		return true;
	}
	if (error != 0) {
		return true;            /* Always log every unexpected error */
	}
	if (transition) {
		return true;            /* Always log POWER / ASSOCIATE / DISASSOCIATE / DEAUTH transitions */
	}
	if (scan_set) {
		/* Wave-5/9: cap routine successful SCAN_REQ/SCAN_REQ_MULTIPLE logs under !verbose so boot & soaks stay lean. */
		if (!verbose && *said_cnt >= 2u) {
			return false;
		}
		if (!verbose) {
			(*said_cnt)++;
		}
		return true;
	}
	if (verbose && *said_cnt < 120u) {
		(*said_cnt)++;
		return true;
	}
	return false;
}
/* ---- End pure Wave-4 Apple80211 console noise filter -------------------------------------------- */

/* An Apple80211 request for the radio's interface, from the process that is running now. */
errno_t
redwood_apple80211_ioctl(u_long command, void *data)
{
	static unsigned said;
	static unsigned scan_down_said;
	static unsigned scan_busy_said;
	static unsigned nxio_said;
	static unsigned refused_said;
	struct apple80211req *request = data;
	char who[32] = "?", what[200] = "";
	bool is_set = command == SIOCSA80211;
	bool verbose = hakios_dada_wifi_verbose != NULL && hakios_dada_wifi_verbose() != 0;
	bool should_log;
	int error;

	if (command != SIOCSA80211 && command != SIOCGA80211) {
		return EOPNOTSUPP;
	}
	proc_selfname(who, sizeof(who));
	error = is_set ? set(request, what, sizeof(what)) : get(request);
	note(request, is_set, error);
	/* Suppress per-BSS SCAN_RESULT (11) console spam (~560 lines/boot; still counted in note()). */
	if (!is_set && request->req_type == 11) {
		static unsigned scanres_said;
		bool log_sr = false;

		lck_mtx_lock(&apple80211_lock);
		if (verbose && scanres_said < 10u) {
			scanres_said++;
			log_sr = true;
		}
		lck_mtx_unlock(&apple80211_lock);
		if (!log_sr) {
			return error;
		}
	}
	lck_mtx_lock(&apple80211_lock);
	should_log = apple80211_should_log_ioctl(is_set, request->req_type, error, verbose,
	    &said, &nxio_said, &scan_busy_said, &scan_down_said, &refused_said);
	lck_mtx_unlock(&apple80211_lock);
	if (should_log) {
		printf("apple80211: %s %s %d (%s), value %d, %u bytes%s: %s", who, is_set ? "sets" : "gets", request->req_type,
		    type_name(request->req_type), request->req_val, request->req_len, what, error == 0 ? "answered\n" : error ==
		    EOPNOTSUPP ? "REFUSED\n" : "");
		if (error != 0 && error != EOPNOTSUPP) {
			printf("error %d\n", error);
		}
	}
	return error;
}
