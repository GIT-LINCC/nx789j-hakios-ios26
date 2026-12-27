/*
 * The audio DSP of the POCO X5 Pro (redwood), started, and spoken to: step 1 of sound. Every
 * address below belongs to this phone, and nothing here is touched unless a boot-arg asks for it.
 *
 * The SoC's audio (LPASS: its clocks, its I2S and SoundWire, the codec's macros) does not belong
 * to the application processor. It is the audio DSP's -- a Hexagon of its own inside LPASS,
 * Android's "adsp" -- which stays in reset until somebody loads it, exactly as the Wi-Fi's does
 * (redwood_wifi.c): the phone's own signed image, adsp.mdt and adsp.b02 to adsp.b36 from
 * /vendor/firmware_mnt/image of its Android (20 MB: in the system image under /fw, or with ADSP=1 in
 * the small one, see image_file()), goes into the 64 MB reserved for it, TrustZone is
 * asked to authenticate and start it, and from there everything is conversation through the
 * shared memory: SMP2P for "up", "given up", "stopped"; GLINK for channels; QRTR on the channel
 * "IPCRTR" for the services the DSP offers. (Reading an LPASS clock register from here ends the
 * kernel with an external abort: the DSP owns that block, and talks about it only this way.)
 * What audio needs of it later -- the audio services, the codec, the speaker's path -- is for the
 * steps after this one; this file only brings the DSP up and the link with it.
 *
 * The way is the Wi-Fi DSP's, taken over from redwood_wifi.c with the audio DSP's numbers: its
 * comments say why each thing is done so. What is different is said here:
 *   - processor 2 (not 13) in the shared memory; its SMP2P items 443 (its) and 429 (ours), its
 *     last words in item 423; GLINK's three items in our partition with it
 *   - its doorbells are IPCC client 3 (LPASS): signal 0 GLINK, signal 2 SMP2P
 *   - TrustZone knows it as image 1; its memory is 0x86700000, 64 MB (dt: qcom,lpass@3700000,
 *     reserved-memory adsp@86700000), every byte of which the image takes
 *   - the always-on processor is told of it as "adsp"
 *   - the Wi-Fi DSP may be running at the same time (wifi=1): the mailbox to the always-on
 *     processor and the lock for allocating in the shared memory are the two things both use,
 *     each behind a lock both take (redwood_wifi.c); the doorbells are only counted here, and
 *     only the audio DSP's are cleared from here
 * The code is a copy, not a shared library, for now: step 1 is not to change what the Wi-Fi does.
 *
 * Boot-arg adsp_step=N performs steps 1 to N and stops; as with wifi_step, a step says what it is
 * about to touch before it touches it, and a step that does not find what it needs ends the
 * sequence. adsp=1 is all of them, on a thread beside the system's start.
 *
 *   1  reads   the shared memory: our partition with the DSP, its items, whether it has run
 *              since the phone was started (its SMP2P item is there if so), its last words
 *   2  reads   the firmware in the small image: is it whole, does it fit the reserved memory
 *   3  writes  the always-on processor's mailbox open, unless it is (the Wi-Fi may have opened it)
 *   4  asks    TrustZone to take the image's header (image 1) and where the image will be; a
 *              DSP that a kernel before this one left running is asked to stop and shut down first
 *   5  writes  the image into the DSP's memory, and reads it back
 *   6  writes  our SMP2P item (429) into the shared memory, and our two marks of GLINK to zero
 *   7  asks    RPMh for the DSP's rails, writes "adsp: on" to the always-on processor, asks
 *              TrustZone to authenticate and start the DSP, and watches for its first words
 *              (answering in our item what SMP2P has us answer)
 *   8  reads   GLINK's queues
 *   9  writes  our side of GLINK: the versions, the channel "IPCRTR" opened both ways, our intents;
 *              from here a thread of ours listens to the DSP
 *  10  talks   QRTR on that channel: hello both ways, and the services the DSP tells of, written
 *              down for adsp_listen seconds (default 3)
 *  11  talks   APR, on the channel apr_audio_svc that the DSP opens and we answer as well: whether
 *              the audio services are up, and which there are (see step_apr())
 *
 * Once everything is up with adsp=1, the sound's path takes over (redwood_sound.c, boot-arg sound=N):
 * redwood_adsp_apr() is how it speaks to the audio services (any service, port and token; what
 * nobody waits for goes to its handler of events), and it is stopped before the DSP is.
 *
 * What is started is stopped: when the steps are over (unless adsp_keep=1, and then when the run
 * ends), and on a panic's way back to the loader. The DSP is asked first (bit 0 of our entry
 * "master-kernel"), then TrustZone shuts it down, then the always-on processor hears "adsp: off".
 * A DSP that a kernel before this one left running is found by its item and treated the same way
 * before this one is started; one that was shut down without having said it stopped is not
 * started again unless adsp_again=1 (the Wi-Fi DSP reset the phone, twice, when that was tried).
 *
 * More boot-args: adsp_new=K (steps K on have not been seen to work, and wait adsp_pause=MS after
 * each announcement, default 2200: what the loader needs to note the end of the log), adsp_wait=S
 * (how long step 7 watches for "up", default 10), adsp_keep=1, adsp_again=1, adsp_return=1 (back
 * to the loader when the steps are over).
 *
 * Nothing here writes a clock or changes a pin. One request goes to RPMh, as Linux makes it: the
 * DSP's two rails, LCX and LMX, at level 384 while it boots, given back when it says it has asked
 * for its own (see rails()).
 *
 * Addresses are from the phone's own device tree (qcom,lpass@3700000, qcom,smp2p-adsp,
 * qcom,glink/adsp, qcom,ipcc@408000, power-controller@c300000, reserved-memory), layouts from
 * Linux (see redwood_wifi.c for the files).
 */
#ifdef HAKIOS_ADSP_LINK_HOST_TEST
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#else
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <os/atomic_private.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <vm/memory_types.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/kauth.h>
#include <sys/stat.h>
#include <sys/systm.h>
#include <sys/vnode.h>
#include <sys/vnode_internal.h>
#include <vm/vm_kern.h>
#include <vm/vm_kern_xnu.h>  /* xnu-12377: KMA_* and kmem_alloc moved to the internal header */

#include "hakios_soc.h"        /* which phone is this: its addresses, from its device tree */
#include <sys/hakios_rpmh.h>
#include <sys/redwood_audio.h>
#include <sys/redwood_input.h>
#endif

/*
 * Adaptive GLINK link_thread() poll interval (us):
 *   - Sync RPC in flight (apr_sync_waiters > 0): 1 ms (zero added RPC latency)
 *   - Idle standby (idle_loops >= 50, e.g. screen-off with daudio feeder parked): 50 ms dark (20 Hz) / 10 ms bright
 *   - Screen-off audio-only playback fallback (only OP_WRITE_DONE arriving, idle_loops >= 2): 6 ms (~167 Hz vs 1000 Hz)
 *   - Active QRTR/PMIC/FastRPC/mic/bright bursts: 1 ms
 */
uint32_t redwood_adsp_link_wait_us(unsigned idle_loops, bool dark, uint32_t sync_waiters, bool only_play_done);

uint32_t
redwood_adsp_link_wait_us(unsigned idle_loops, bool dark, uint32_t sync_waiters, bool only_play_done)
{
	if (sync_waiters != 0u) {
		return 1000u;
	}
	if (idle_loops >= 50u) {
		return dark ? 50000u : 10000u;
	}
	if (dark && only_play_done && idle_loops >= 2u) {
		return 6000u;
	}
	return 1000u;
}

/*
 * Wave-21 bright audio-only ADSP link_thread() wakeup reduction (layered atop v26 without
 * altering v22/v26 contracts):
 *   - Sync RPC waiter (sync_waiters != 0) or non-playback traffic (!only_play_done): unchanged (1 ms).
 *   - Dark screen: handled by v22/v26 (6 ms playback / 50-200 ms idle).
 *   - Bright screen with ONLY 20 ms OP_WRITE_DONE arriving (idle_loops >= 2): converge 1 ms (1000 Hz)
 *     to 4 ms (250 Hz, -75% wakeups) while keeping <= 4 ms completion jitter (5x under 20 ms period;
 *     any outbound QRTR/PMIC/FastRPC/mic/control TX calls adsp_link_wake(true) for < 0.1 ms wakeup).
 */
uint32_t redwood_adsp_link_wait_us_w21(uint32_t v26_us, unsigned idle_loops, bool dark,
    uint32_t sync_waiters, bool only_play_done);

uint32_t
redwood_adsp_link_wait_us_w21(uint32_t v26_us, unsigned idle_loops, bool dark,
    uint32_t sync_waiters, bool only_play_done)
{
	if (sync_waiters != 0u || !only_play_done || dark) {
		return v26_us;
	}
	if (idle_loops >= 2u && v26_us < 4000u) {
		return 4000u;
	}
	return v26_us;
}

#define RPMH_ARC_LOG_FIRST_W21  2u

/*
 * Wave-21 RPMh serial console log filter (collaborative with sys-optimizer #208/#209):
 *   - Failures (!done) ALWAYS log ("NOT DONE").
 *   - Routine successful VRM regulator/clock writes (mode != 0xffffffffu, e.g. ldo* / smp* / clk* / bobb*)
 *     are quieted (missing cmd-db entries and TCS busy still print unconditionally).
 *   - Routine successful BCM bandwidth votes (MC0/SH0/SH1/SN0/SN2/SN4/CN0/ACV/CE0/IP0/MM0/MM1)
 *     are quieted.
 *   - Routine successful ARC level votes (*.lvl: cx.lvl/mx.lvl/mss.lvl/mmcx.lvl/mxc.lvl/xo.lvl/...)
 *     log only the first RPMH_ARC_LOG_FIRST_W21 (2) successful probes to prove RSC liveness
 *     without spamming 60-124 lines across boot, camera, and dark-idle transitions.
 */
bool redwood_adsp_rpmh_should_log_w21(bool done, uint32_t mode, const char *name, uint32_t *arc_logged);

bool
redwood_adsp_rpmh_should_log_w21(bool done, uint32_t mode, const char *name, uint32_t *arc_logged)
{
	if (!done) {
		return true;
	}
	if (mode != 0xffffffffu) {
		return false;
	}
	if (name == NULL) {
		return true;
	}
	if (strcmp(name, "MC0") == 0 || strcmp(name, "SH0") == 0 || strcmp(name, "SH1") == 0 ||
	    strcmp(name, "SN0") == 0 || strcmp(name, "SN2") == 0 || strcmp(name, "SN4") == 0 ||
	    strcmp(name, "CN0") == 0 || strcmp(name, "ACV") == 0 || strcmp(name, "CE0") == 0 ||
	    strcmp(name, "IP0") == 0 || strcmp(name, "MM0") == 0 || strcmp(name, "MM1") == 0) {
		return false;
	}
	size_t nlen = strlen(name);
	if (nlen >= 4u && strcmp(name + nlen - 4u, ".lvl") == 0) {
		if (arc_logged == NULL) {
			return false;
		}
		return __atomic_add_fetch(arc_logged, 1u, __ATOMIC_RELAXED) <= RPMH_ARC_LOG_FIRST_W21;
	}
	return true;
}

/*
 * Wave-22 ADSP COM6 serial console quiet filter (FP_ARITH=0, host-testable):
 *   - Non-quiet mode (e.g. adsp_step=N single-step bringup): 100% passthrough.
 *   - aloud (tell()) lines and non-"adsp: " prefixes (rpmh:/mpss:): 100% passthrough.
 *   - Routine "adsp: " step-by-step narration is suppressed under quiet=true (adsp=1) while
 *     unconditionally preserving "THE AUDIO DSP SAYS IT IS UP" and EVERY fault/error/timeout/
 *     crash/mismatch/shutdown-failure alert (strict fail-open on diagnostics).
 */
bool redwood_adsp_console_should_log_w22(bool quiet_mode, bool aloud, const char *line);
bool redwood_adsp_battmgr_should_log_w22(unsigned round, bool good, bool state_changed, bool quiet_mode);

static bool
adsp_str_contains_w22(const char *hay, const char *ndl)
{
	size_t nlen;

	if (hay == NULL || ndl == NULL) {
		return false;
	}
	nlen = strlen(ndl);
	if (nlen == 0u) {
		return true;
	}
	for (const char *p = hay; *p != '\0'; p++) {
		if (*p == ndl[0] && strncmp(p, ndl, nlen) == 0) {
			return true;
		}
	}
	return false;
}

bool
redwood_adsp_console_should_log_w22(bool quiet_mode, bool aloud, const char *line)
{
	if (!quiet_mode) {
		return true;
	}
	if (line == NULL || line[0] == '\0') {
		return false;
	}
	if (aloud) {
		return true;
	}
	if (strncmp(line, "adsp: ", 6u) != 0) {
		return true;
	}
	if (adsp_str_contains_w22(line, "THE AUDIO DSP SAYS IT IS UP")) {
		return true;
	}
	static const char *const fault_tokens[] = {
		"LAST WORDS", "GIVEN UP", "NO ROOM", "NO ANSWER",
		"DOES NOT", "DID NOT", "NOT A WORD", "HAS NOT SAID",
		"NOT STARTED", "NOT FOUND", "NOT OPEN", "not open",
		"no thread", "no partition", "FAILED", "FAIL",
		"ERROR", "TIMEOUT", "TIMED OUT", "STUCK",
		"WRONG", "REFUSED", "ABORT", "CRASH",
		"CORRUPT", "PANIC", "WARN", "SHUT DOWN",
		"cannot", "unable", "mismatch",
	};
	for (size_t i = 0; i < sizeof(fault_tokens) / sizeof(fault_tokens[0]); i++) {
		if (adsp_str_contains_w22(line, fault_tokens[i])) {
			return true;
		}
	}
	if (adsp_str_contains_w22(line, "differ") && !adsp_str_contains_w22(line, "0 words of eight bytes differ")) {
		return true;
	}
	return false;
}

bool
redwood_adsp_battmgr_should_log_w22(unsigned round, bool good, bool state_changed, bool quiet_mode)
{
	if (!good) {
		return true;
	}
	if (!quiet_mode) {
		return round < 3u || (round % 12u) == 0u || state_changed;
	}
	return round == 0u;
}

/*
 * Wave-62 NX789J stock PD/PPS thermal FCC, RedMagic bypass charging & charge-limit policy
 * (pure integer, FP_ARITH=0, host-testable under clang/gcc ASan+UBSan+TSan).
 *
 * Protocol facts verified against stock NX789J qti_battery_charger.ko & nx789j-stock.dts:
 *   - BATTMGR_BATTERY_SET (0x31) strict property whitelist:
 *       10 (0x0a) BATT_CHG_CTRL_LIM      : thermal FCC cap in uA
 *       24 (0x18) BATT_CHARGE_CONTROL_EN : charge SOC health cap enable (0/1)
 *       30 (0x1e) BATT_CHARGING_ENABLED  : 0 = RedMagic bypass (FCC=0, VSYS from VBUS),
 *                                          0xffffffff = normal charging restored
 *       37 (0x25) BATT_SCREEN_IS_ON      : 0 = dark, 1 = bright (syncs ADSP PPS thermal profile)
 *   - BATTMGR_CHARGE_CTRL_SET (0x48): 24 B req {owner, type, 0x48, enable, target_soc, delta_soc},
 *     16 B resp {owner, type, 0x48, result}.
 *   - Stock nx789j-stock.dts qcom,thermal-mitigation for battery_type=2 (2S 7050 mAh pack):
 *       dark[10]   = { 10000, 8000, 6000, 4000, 3000, 2000, 1500, 1000, 500, 300 } mA
 *       bright[10] = {  8000, 6000, 5000, 1000, 1000, 1000,  800,  500, 500, 300 } mA
 */
#define W62_BATT_PROP_CHG_CTRL_LIM      10u
#define W62_BATT_PROP_CHG_CTRL_LIM_MAX  11u
#define W62_BATT_PROP_CHARGE_CTRL_EN    24u
#define W62_BATT_PROP_BATTERY_TYPE      29u
#define W62_BATT_PROP_CHARGING_ENABLED  30u
#define W62_BATT_PROP_SMB139X_STATE     33u
#define W62_BATT_PROP_CHARGE_MODE       36u
#define W62_BATT_PROP_SCREEN_IS_ON      37u

#define W62_BYPASS_MODE_OFF             0u
#define W62_BYPASS_MODE_MANUAL          1u
#define W62_BYPASS_MODE_AUTO_GAME       2u

#define W62_BYPASS_RSN_NONE             0u
#define W62_BYPASS_RSN_MANUAL           1u
#define W62_BYPASS_RSN_AUTO_GAME        2u
#define W62_BYPASS_RSN_LOW_SOC          3u
#define W62_BYPASS_RSN_UNPLUGGED        4u
#define W62_BYPASS_RSN_DARK             5u
#define W62_BYPASS_RSN_LOW_PWR          6u
#define W62_BYPASS_RSN_IDLE             7u

#define W62_BYPASS_FLOOR_MIN            15u
#define W62_BYPASS_FLOOR_MAX            95u
#define W62_BYPASS_FLOOR_DEFAULT        20u
#define W62_BYPASS_HYST_SOC             2u
#define W62_BYPASS_ENTER_STREAK         2u
#define W62_BYPASS_EXIT_STREAK          3u
#define W62_LIMIT_SOC_MIN               50u
#define W62_LIMIT_SOC_MAX               100u
#define W62_LIMIT_SOC_DELTA             5u
#define W62_FCC_MIN_MA                  300u
#define W62_FCC_MAX_MA                  13000u
#define W62_FCC_DEFAULT_2S_MAX_MA       10000u

struct battmgr_chg_policy_w62 {
	uint32_t thermal_level;
	uint32_t target_fcc_ma;
	uint32_t bypass_active;
	uint32_t bypass_reason;
	uint32_t heavy_streak;
	uint32_t light_streak;
	uint32_t screen_on_want;
	uint32_t limit_en_want;
	uint32_t limit_target_soc;
	uint32_t limit_delta_soc;
	uint32_t bypass_entries;
	uint32_t bypass_exits;
};

struct battmgr_chg_inputs_w62 {
	uint32_t bypass_mode;
	uint32_t bypass_floor;
	uint32_t limit_soc;
	uint32_t thermal_ctrl_en;
	bool     usb_online;
	int64_t  usb_max_mw;
	int32_t  usb_vbus_mv;
	int32_t  usb_icl_ma;
	int32_t  soc_pct;
	bool     panel_dark;
	int32_t  raw_batt_dc;           /* 0.1 C, <= -2700 if unknown */
	int32_t  batt_health;           /* POWER_SUPPLY_HEALTH_* */
	int32_t  soc_temp_dc;           /* 0.1 C, <= -2700 if unknown */
	uint32_t gpu_busy_pct;          /* 0..100 */
	uint32_t fcc_max_ma;            /* from ADSP BATT_CHG_CTRL_LIM_MAX (0 -> default 10000) */
	uint32_t battery_type;          /* 1=single-cell, 2=NX789J 2S dual-cell (default) */
};

bool redwood_adsp_batt_prop_write_allowed_w62(uint32_t prop);
uint32_t redwood_adsp_stock_fcc_ma_w62(uint32_t battery_type, bool panel_dark, uint32_t level, uint32_t fcc_max_ma);
uint32_t redwood_adsp_eval_thermal_level_w62(uint32_t prev_level, int32_t raw_batt_dc, int32_t batt_health, bool panel_dark);
void redwood_adsp_chg_policy_step_w62(struct battmgr_chg_policy_w62 *st, const struct battmgr_chg_inputs_w62 *in);

bool
redwood_adsp_batt_prop_write_allowed_w62(uint32_t prop)
{
	return prop == W62_BATT_PROP_CHG_CTRL_LIM ||
	       prop == W62_BATT_PROP_CHARGE_CTRL_EN ||
	       prop == W62_BATT_PROP_CHARGING_ENABLED ||
	       prop == W62_BATT_PROP_SCREEN_IS_ON;
}

uint32_t
redwood_adsp_stock_fcc_ma_w62(uint32_t battery_type, bool panel_dark, uint32_t level, uint32_t fcc_max_ma)
{
	/* Stock nx789j-stock.dts qcom,thermal-mitigation (40 entries = 2 battery types x 2 screen states x 10 levels) */
	static const uint32_t fcc_2s_dark[10]   = { 10000u, 8000u, 6000u, 4000u, 3000u, 2000u, 1500u, 1000u, 500u, 300u };
	static const uint32_t fcc_2s_bright[10] = {  8000u, 6000u, 5000u, 1000u, 1000u, 1000u,  800u,  500u, 500u, 300u };
	static const uint32_t fcc_1s_dark[10]   = { 13000u, 12000u, 10000u, 8000u, 6000u, 5000u, 4000u, 2000u, 1500u, 1000u };
	static const uint32_t fcc_1s_bright[10] = { 10000u, 8000u, 6000u, 5000u, 4000u, 3000u, 2000u, 1500u, 1000u, 800u };

	if (level > 9u) {
		level = 9u;
	}
	uint32_t fcc;
	if (battery_type == 1u) {
		fcc = panel_dark ? fcc_1s_dark[level] : fcc_1s_bright[level];
	} else {
		fcc = panel_dark ? fcc_2s_dark[level] : fcc_2s_bright[level];
	}
	uint32_t ceil_ma = (fcc_max_ma >= W62_FCC_MIN_MA && fcc_max_ma <= W62_FCC_MAX_MA) ?
	    fcc_max_ma : W62_FCC_DEFAULT_2S_MAX_MA;
	if (fcc > ceil_ma) {
		fcc = ceil_ma;
	}
	if (fcc < W62_FCC_MIN_MA) {
		fcc = W62_FCC_MIN_MA;
	}
	return fcc;
}

uint32_t
redwood_adsp_eval_thermal_level_w62(uint32_t prev_level, int32_t raw_batt_dc, int32_t batt_health, bool panel_dark)
{
	/* Enter thresholds (0.1 C) for levels 1..9; L1 is 38.0 C dark / 36.0 C bright, 1.5 C clear hysteresis. */
	static const int32_t enter_dc[10] = { 0, 380, 400, 410, 420, 430, 440, 450, 460, 470 };
	static const int32_t clear_dc[10] = { 0, 365, 385, 395, 405, 415, 425, 435, 445, 455 };

	if (prev_level > 9u) {
		prev_level = 0u;
	}
	bool health_fault = (batt_health == 2 || batt_health == 4 || batt_health == 6 || batt_health == 13);
	bool temp_valid = (raw_batt_dc > -2700 && raw_batt_dc < 1500);
	int32_t l1_enter = panel_dark ? 380 : 360;
	int32_t l1_clear = panel_dark ? 365 : 345;

	uint32_t up = 0u;
	if (health_fault || (temp_valid && (raw_batt_dc >= enter_dc[9] || raw_batt_dc < 50))) {
		up = 9u;
	} else if (temp_valid) {
		for (uint32_t lv = 8u; lv >= 2u; lv--) {
			if (raw_batt_dc >= enter_dc[lv]) {
				up = lv;
				break;
			}
		}
		if (up == 0u && raw_batt_dc >= l1_enter) {
			up = 1u;
		}
	}

	uint32_t next = prev_level;
	if (up > prev_level) {
		next = up;
	} else if (up < prev_level) {
		if (!temp_valid && !health_fault) {
			next = 0u;
		} else {
			while (next > up) {
				bool ok_clear = false;
				if (next == 9u) {
					ok_clear = !health_fault && temp_valid && raw_batt_dc >= 80 && raw_batt_dc <= clear_dc[9];
				} else if (next == 1u) {
					ok_clear = raw_batt_dc <= l1_clear;
				} else {
					ok_clear = raw_batt_dc <= clear_dc[next];
				}
				if (!ok_clear) {
					break;
				}
				next--;
			}
		}
	}
	return next;
}

void
redwood_adsp_chg_policy_step_w62(struct battmgr_chg_policy_w62 *st, const struct battmgr_chg_inputs_w62 *in)
{
	if (st == NULL || in == NULL) {
		return;
	}
	uint32_t floor_pct = in->bypass_floor;
	if (floor_pct < W62_BYPASS_FLOOR_MIN) {
		floor_pct = W62_BYPASS_FLOOR_MIN;
	} else if (floor_pct > W62_BYPASS_FLOOR_MAX) {
		floor_pct = W62_BYPASS_FLOOR_MAX;
	}
	int32_t floor_enter = (int32_t)floor_pct;
	int32_t floor_exit = (floor_pct > W62_BYPASS_FLOOR_MIN) ?
	    (int32_t)(floor_pct - W62_BYPASS_HYST_SOC) : (int32_t)(W62_BYPASS_FLOOR_MIN - W62_BYPASS_HYST_SOC);
	bool prev_bypass = (st->bypass_active != 0u);
	bool next_bypass = false;
	uint32_t reason = W62_BYPASS_RSN_NONE;

	/* 1. Thermal FCC & screen_is_on sync */
	st->screen_on_want = in->panel_dark ? 0u : 1u;
	st->thermal_level = redwood_adsp_eval_thermal_level_w62(st->thermal_level,
	    in->raw_batt_dc, in->batt_health, in->panel_dark);
	st->target_fcc_ma = redwood_adsp_stock_fcc_ma_w62(in->battery_type,
	    in->panel_dark, st->thermal_level, in->fcc_max_ma);

	/* 2. Charge health SOC limit (0 or 100 = disabled; 50..99 = enabled with 5% hysteresis) */
	if (in->limit_soc >= W62_LIMIT_SOC_MIN && in->limit_soc < W62_LIMIT_SOC_MAX) {
		st->limit_en_want = 1u;
		st->limit_target_soc = in->limit_soc;
		st->limit_delta_soc = W62_LIMIT_SOC_DELTA;
	} else {
		st->limit_en_want = 0u;
		st->limit_target_soc = W62_LIMIT_SOC_MAX;
		st->limit_delta_soc = W62_LIMIT_SOC_DELTA;
	}

	/* 3. RedMagic Bypass Charging (Charge Separation) fail-closed state machine */
	if (in->bypass_mode == W62_BYPASS_MODE_OFF) {
		st->heavy_streak = 0u;
		st->light_streak = 0u;
		next_bypass = false;
		reason = W62_BYPASS_RSN_NONE;
	} else if (!in->usb_online) {
		st->heavy_streak = 0u;
		st->light_streak = 0u;
		next_bypass = false;
		reason = W62_BYPASS_RSN_UNPLUGGED;
	} else if (in->soc_pct < 0 || (!prev_bypass && in->soc_pct < floor_enter) ||
	    (prev_bypass && in->soc_pct <= floor_exit)) {
		/* Fail-closed SOC floor guard: NEVER starve battery below floor */
		st->heavy_streak = 0u;
		st->light_streak = 0u;
		next_bypass = false;
		reason = W62_BYPASS_RSN_LOW_SOC;
	} else if (in->bypass_mode == W62_BYPASS_MODE_MANUAL) {
		st->heavy_streak = 0u;
		st->light_streak = 0u;
		next_bypass = true;
		reason = W62_BYPASS_RSN_MANUAL;
	} else {
		/*
		 * W62_BYPASS_MODE_AUTO_GAME + P2-7d ④: auto-engage ONLY on >=10W/HV/1A adapter while
		 * bright & under real compute/graphics load. Pure fast-charging warmth (e.g. raw_batt>=38C
		 * with gpu_busy=5% watching video/navigating) is handled by the stock 20-tier thermal FCC
		 * curve and MUST NOT falsely trip FCC=0 bypass; likewise exit promptly once GPU cools back
		 * to idle (<15%) and SoC <= 55C without waiting for residual battery warmth to cool to 35.5C.
		 */
		bool high_pwr = (in->usb_max_mw >= 10000LL) || (in->usb_vbus_mv >= 7000) || (in->usb_icl_ma >= 1000);
		bool soc_valid = (in->soc_temp_dc > -2700 && in->soc_temp_dc < 1500);
		bool batt_valid = (in->raw_batt_dc > -2700 && in->raw_batt_dc < 1500);
		bool heavy = (in->gpu_busy_pct >= 35u) ||
		    (soc_valid && in->soc_temp_dc >= 680) ||
		    (in->gpu_busy_pct >= 20u &&
		        ((soc_valid && in->soc_temp_dc >= 620) ||
		         (batt_valid && in->raw_batt_dc >= 380)));
		bool light = (in->gpu_busy_pct < 15u) &&
		    (!soc_valid || in->soc_temp_dc <= 550);

		if (in->panel_dark) {
			/* Screen off -> immediately resume full-speed charging */
			st->heavy_streak = 0u;
			st->light_streak = 0u;
			next_bypass = false;
			reason = W62_BYPASS_RSN_DARK;
		} else if (!high_pwr) {
			/* Avoid draining battery on weak 5V/500mA PC USB port in auto mode */
			st->heavy_streak = 0u;
			st->light_streak = 0u;
			next_bypass = false;
			reason = W62_BYPASS_RSN_LOW_PWR;
		} else if (prev_bypass) {
			st->heavy_streak = W62_BYPASS_ENTER_STREAK;
			if (light) {
				if (st->light_streak < W62_BYPASS_EXIT_STREAK) {
					st->light_streak++;
				}
			} else {
				st->light_streak = 0u;
			}
			if (st->light_streak >= W62_BYPASS_EXIT_STREAK) {
				st->heavy_streak = 0u;
				next_bypass = false;
				reason = W62_BYPASS_RSN_IDLE;
			} else {
				next_bypass = true;
				reason = W62_BYPASS_RSN_AUTO_GAME;
			}
		} else {
			st->light_streak = 0u;
			if (heavy) {
				if (st->heavy_streak < W62_BYPASS_ENTER_STREAK) {
					st->heavy_streak++;
				}
			} else {
				st->heavy_streak = 0u;
			}
			if (st->heavy_streak >= W62_BYPASS_ENTER_STREAK) {
				next_bypass = true;
				reason = W62_BYPASS_RSN_AUTO_GAME;
			} else {
				next_bypass = false;
				reason = W62_BYPASS_RSN_IDLE;
			}
		}
	}

	if (next_bypass && !prev_bypass) {
		st->bypass_entries++;
	} else if (!next_bypass && prev_bypass) {
		st->bypass_exits++;
	}
	st->bypass_active = next_bypass ? 1u : 0u;
	st->bypass_reason = reason;
}

#ifndef HAKIOS_ADSP_LINK_HOST_TEST

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_unmappable(vm_offset_t phys_addr, vm_size_t size, unsigned int flags);
extern void ml_io_unmap(vm_offset_t addr, vm_size_t sz);
extern uint64_t kvtophys(vm_offset_t va);
extern void loader_return(void);
extern kern_return_t thread_terminate(thread_t thread);
extern vm_offset_t pe_arm_get_soc_base_phys(void);
extern dev_t mdevlookup(int devid);
extern int mdevgetkernelrange(dev_t dev, vm_offset_t *base, uint64_t *size);

/* What the Wi-Fi's DSP and this one both use (redwood_wifi.c). */
extern lck_mtx_t redwood_aop_mailbox_lock;
extern lck_mtx_t redwood_smem_alloc_lock;

static LCK_GRP_DECLARE(adsp_lock_group, "redwood-adsp");

#define STEPS                   11
#define REDWOOD_SOC_BASE        0x00400000ul    /* where the loader says the phone's peripherals begin */

static uint32_t last_step, pause_ms = 2200, listen_seconds = 3;
static uint32_t step;                   /* the one being performed */
static uint32_t new_from;               /* the first of the steps that have not been seen to work: they wait */
static char last_write[96] = "nothing written";
static bool leaving;                    /* on the way back to the loader after a panic: no lock is taken, nothing sleeps */

/*
 * Every line goes to the log the loader reads from another core as well (as in redwood_wifi.c);
 * with adsp=1 only the few that say how it went (tell()), the rest to the kernel's own log.
 */
extern void loader_log_putc(char c);

static LCK_MTX_DECLARE(say_lock, &adsp_lock_group);
static bool quiet;

static void
say_line(const char *line, bool aloud)
{
	if (leaving) {
		for (const char *c = line; *c != 0; c++) {
			loader_log_putc(*c);
		}
		return;
	}
	lck_mtx_lock(&say_lock);
	if (!quiet || aloud) {
		for (const char *c = line; *c != 0; c++) {
			loader_log_putc(*c);
		}
	}
	if (redwood_adsp_console_should_log_w22(quiet, aloud, line)) {
		printf("%s", line);
	}
	lck_mtx_unlock(&say_lock);
}

static int say(const char *format, ...) __printflike(1, 2);
static int tell(const char *format, ...) __printflike(1, 2);

static int
say(const char *format, ...)
{
	char line[400];
	va_list list;
	int length;

	va_start(list, format);
	length = vsnprintf(line, sizeof(line), format, list);
	va_end(list);
	say_line(line, false);
	return length;
}

static int
tell(const char *format, ...)
{
	char line[400];
	va_list list;
	int length;

	va_start(list, format);
	length = vsnprintf(line, sizeof(line), format, list);
	va_end(list);
	say_line(line, true);
	return length;
}
#define printf say

static void
sleep_us(uint32_t us)
{
	delay_for_interval(us, NSEC_PER_USEC);
}

static void
sleep_ms(uint32_t ms)
{
	delay_for_interval(ms, NSEC_PER_MSEC);
}

static uint64_t
now_us(void)
{
	uint64_t nanoseconds;

	absolutetime_to_nanoseconds(mach_absolute_time(), &nanoseconds);
	return nanoseconds / 1000;
}

/* Until every write to memory so far has been carried out. */
static void
settle(void)
{
	__asm__ volatile ("dsb sy");
}

static bool
option(const char *name)
{
	uint32_t value = 0;

	return PE_parse_boot_argn(name, &value, sizeof(value)) && value != 0;
}

/* ---- register access (as in redwood_wifi.c) ------------------------------------------------------- */

static uint32_t __attribute__((noinline))
rd(vm_offset_t address)
{
	uint32_t value;

	__asm__ volatile ("ldr %w0, [%1]" : "=r" (value) : "r" (address) : "memory");
	return value;
}

static void __attribute__((noinline))
wr(vm_offset_t address, uint32_t value)
{
	__asm__ volatile ("str %w0, [%1]" : : "r" (value), "r" (address) : "memory");
}

struct block {
	const char *name;
	uint32_t phys, size;
	vm_offset_t base;
};

static void
need(struct block *b)
{
	if (b->base == 0) {
		b->base = ml_io_map(b->phys, b->size);
	}
}

/* Time for the loader to note what has just been said, where it is not yet known to be harmless. */
static void
hold(void)
{
	if (step >= new_from && pause_ms && !leaving) {
		sleep_ms(pause_ms);
	}
}

static void
announce(const char *what)
{
	printf("adsp: step %u: %s\n", step, what);
	hold();
}

static uint32_t
get(struct block *b, const char *name, uint32_t offset)
{
	uint32_t value;

	need(b);
	value = rd(b->base + offset);
	printf("adsp: %u: %s %s (%#x) = %#x\n", step, b->name, name, b->phys + offset, value);
	return value;
}

static void
put(struct block *b, const char *name, uint32_t offset, uint32_t value)
{
	need(b);
	snprintf(last_write, sizeof(last_write), "step %u wrote %#x to %s %s at %#x", step, value, b->name, name, b->phys + offset);
	wr(b->base + offset, value);
}

/* ---- the shared memory (redwood_wifi.c, step 1) --------------------------------------------------- */

/*
 * The Xiaomi 15 (dada, SM8750) as well, with boot-arg dadaadsp=1: the same DSP and the same
 * conversation, at its own addresses (its device tree: smem_region@81d00000, aop_cmd_db_region@81c60000,
 * qcom,ipcc@406000, rsc@16500000 drv-2, remoteproc-adsp@03000000 with memory-region adspslpi_region@9ee00000
 * and q6_adsp_dtb_region@9ed80000). The one thing new is a second image: SM8750's DSP is started from
 * adsp.mdt and a companion, adsp_dtb.mdt (TrustZone's image 0x24), loaded into a memory of its own and
 * authenticated just before the DSP itself (Linux: qcom_q6v5_pas.c, dtb_pas_id).
 */
static bool dada;
static unsigned long smem_phys = 0x80900000UL;
#define SMEM_PHYS               smem_phys
#define SMEM_SIZE               0x00200000u
#define SMEM_US                 0
#define SMEM_ADSP               2               /* dt: qcom,remote-pid of qcom,smp2p-adsp and qcom,glink/adsp */
#define SMEM_GLOBAL             0xfffe
#define SMEM_CANARY             0xa5a5

struct smem_table_entry {
	uint32_t offset, size, flags;
	uint16_t host0, host1;
	uint32_t cacheline, reserved[7];
};
struct smem_table {
	uint8_t magic[4];
	uint32_t version, count, reserved[5];
};
struct smem_partition {
	uint8_t magic[4];
	uint16_t host0, host1;
	uint32_t size, free_uncached, free_cached, reserved[3];
};
struct smem_entry {
	uint16_t canary, item;
	uint32_t size;
	uint16_t padding_data, padding_header;
	uint32_t reserved;
};
struct smem_item {
	uint32_t item, offset, size;
};

/*
 * The DSP's items (dt: qcom,smem of qcom,smp2p-adsp, <443 429>: the item the DSP writes first, then
 * ours -- the Wi-Fi's <617 616> are in the same order; taken the other way round, the DSP made
 * our item its own and never said "up" --, and qcom,smem-id of qcom,lpass@3700000).
 */
#define ITEM_SMP2P_OURS         429
#define ITEM_SMP2P_THEIRS       443
#define ITEM_CRASH_REASON       423

static const volatile uint8_t *smem;

static bool
smem_peek(uint64_t offset, void *to, uint32_t size)
{
	if (smem == NULL) {
		smem = (const volatile uint8_t *)ml_io_map_unmappable(SMEM_PHYS, SMEM_SIZE, VM_WIMG_WCOMB);
	}
	if (offset + size > SMEM_SIZE) {
		return false;
	}
	for (uint32_t i = 0; i < size; i++) {
		((uint8_t *)to)[i] = smem[offset + i];
	}
	return true;
}

static void
smem_poke(uint32_t offset, uint32_t value)
{
	wr((vm_offset_t)smem + offset, value);
}

static uint32_t
smem_word(uint32_t offset)
{
	return rd((vm_offset_t)smem + offset);
}

static uint32_t
smem_partition(uint16_t one, uint16_t other, uint32_t *cacheline, uint32_t *size)
{
	struct smem_table table;
	struct smem_table_entry entry;
	struct smem_partition header;

	if (!smem_peek(SMEM_SIZE - 0x1000, &table, sizeof(table)) || memcmp(table.magic, "$TOC", 4) != 0 || table.version != 1 ||
	    table.count > 64) {
		return 0;
	}
	for (uint32_t i = 0; i < table.count; i++) {
		if (!smem_peek(SMEM_SIZE - 0x1000 + sizeof(table) + i * sizeof(entry), &entry, sizeof(entry)) || entry.offset == 0 ||
		    entry.size == 0) {
			continue;
		}
		if (!((entry.host0 == one && entry.host1 == other) || (entry.host0 == other && entry.host1 == one))) {
			continue;
		}
		if ((uint64_t)entry.offset + entry.size > SMEM_SIZE - 0x1000 || !smem_peek(entry.offset, &header, sizeof(header)) ||
		    memcmp(header.magic, "$PRT", 4) != 0 || header.size != entry.size) {
			return 0;
		}
		*cacheline = entry.cacheline;
		*size = entry.size;
		return entry.offset;
	}
	return 0;
}

static unsigned
smem_items(uint32_t partition, uint32_t cacheline, struct smem_item *found, unsigned max)
{
	struct smem_partition header;
	struct smem_entry entry;
	uint32_t at, step_back;
	unsigned count = 0;

	if (partition == 0 || !smem_peek(partition, &header, sizeof(header)) || header.free_uncached > header.size ||
	    header.free_cached > header.size) {
		return 0;
	}
	for (at = sizeof(header); at + sizeof(entry) <= header.free_uncached;) {
		if (!smem_peek(partition + at, &entry, sizeof(entry)) || entry.canary != SMEM_CANARY || entry.size > header.size) {
			break;
		}
		if (count < max) {
			found[count].item = entry.item;
			found[count].offset = partition + at + sizeof(entry) + entry.padding_header;
			found[count].size = entry.size - entry.padding_data;
		}
		count++;
		at += sizeof(entry) + entry.padding_header + entry.size;
	}
	if (cacheline == 0 || (cacheline & (cacheline - 1))) {
		return count;
	}
	step_back = ((uint32_t)sizeof(entry) + cacheline - 1) & ~(cacheline - 1);
	for (at = header.size - step_back; at > header.free_cached && at < header.size;) {
		if (!smem_peek(partition + at, &entry, sizeof(entry)) || entry.canary != SMEM_CANARY || entry.size > at) {
			break;
		}
		if (count < max) {
			found[count].item = entry.item;
			found[count].offset = partition + at - entry.size;
			found[count].size = entry.size - entry.padding_data;
		}
		count++;
		if (entry.size + step_back > at) {
			break;
		}
		at -= entry.size + step_back;
	}
	return count;
}

/* An item the DSP and we share: in the partition of the two, or else in the global one. Where it is; 0: nowhere. */
static uint32_t
smem_item(uint32_t item, uint32_t *size)
{
	static struct smem_item found[256];
	static const uint16_t hosts[2][2] = { { SMEM_US, SMEM_ADSP }, { SMEM_GLOBAL, SMEM_GLOBAL } };

	for (unsigned h = 0; h < 2; h++) {
		uint32_t cacheline = 0, partition_size = 0;
		uint32_t partition = smem_partition(hosts[h][0], hosts[h][1], &cacheline, &partition_size);
		unsigned count = smem_items(partition, cacheline, found, 256);

		for (unsigned i = 0; i < count && i < 256; i++) {
			if (found[i].item == item) {
				*size = found[i].size;
				return found[i].offset;
			}
		}
	}
	return 0;
}

static void
show_partition(void)
{
	static struct smem_item found[256];
	struct smem_partition header;
	uint32_t cacheline = 0, size = 0, partition = smem_partition(SMEM_US, SMEM_ADSP, &cacheline, &size);
	unsigned count;
	char line[320];

	if (partition == 0 || !smem_peek(partition, &header, sizeof(header))) {
		printf("adsp: %u: there is no partition for us and the audio DSP (0 and 2)\n", step);
		return;
	}
	count = smem_items(partition, cacheline, found, 256);
	printf("adsp: %u: the partition for us and the audio DSP (0 and 2): at %#lx, %#x bytes, of which %#x free; %u items\n", step,
	    SMEM_PHYS + partition, size, header.free_cached - header.free_uncached, count);
	for (unsigned i = 0; i < count && i < 256;) {
		int at = 0;

		for (unsigned n = 0; n < 12 && i < count && i < 256; n++, i++) {
			at += snprintf(line + at, sizeof(line) - (size_t)at, " %u (%u)", found[i].item, found[i].size);
		}
		printf("adsp: %u:   items (bytes):%s\n", step, line);
	}
}

/* ---- SMP2P ---------------------------------------------------------------------------------------- */

struct smp2p {
	uint32_t magic;
	uint32_t version;
	uint16_t local, remote, total, valid;
	uint32_t flags;
	struct {
		char name[16];
		uint32_t value;
	} entry[16];
};
#define SMP2P_MAGIC             0x504d5324
#define SMP2P_VERSION           1
#define SMP2P_RESTART_ACKS      1u
#define SMP2P_RESTART_DONE      (1u << 0)
#define SMP2P_RESTART_ACK       (1u << 1)
#define SMP2P_AT_VERSION        4
#define SMP2P_AT_PROCESSORS     8
#define SMP2P_AT_COUNTS         12
#define SMP2P_AT_FLAGS          16
#define SMP2P_AT_NAME(i)        (20 + 20 * (i))
#define SMP2P_AT_VALUE(i)       (36 + 20 * (i))

/* The bits of the DSP's entry "slave-kernel" (dt: the interrupts of qcom,lpass@3700000). */
#define DSP_FATAL               (1u << 0)
#define DSP_READY               (1u << 1)
#define DSP_HANDOVER            (1u << 2)
#define DSP_STOP_ACK            (1u << 3)
#define DSP_SHUTDOWN_ACK        (1u << 7)

/* Our entry (dt: the child "master-kernel" of qcom,smp2p-adsp; "qcom,force-stop" of qcom,lpass@3700000). */
#define OUR_ENTRY_STOP          "master-kernel"
#define DSP_STOP                (1u << 0)

static bool
dsp_words(struct smp2p *words)
{
	static uint32_t at;
	uint32_t size = 0;

	if (at == 0) {
		at = smem_item(ITEM_SMP2P_THEIRS, &size);
		if (at == 0 || size < sizeof(*words)) {
			at = 0;
			return false;
		}
	}
	return smem_peek(at, words, sizeof(*words)) && words->magic == SMP2P_MAGIC;
}

static int
smp2p_entry(const struct smp2p *words, const char *name)
{
	for (unsigned i = 0; i < words->valid && i < 16; i++) {
		if (strncmp(words->entry[i].name, name, sizeof(words->entry[i].name)) == 0) {
			return (int)i;
		}
	}
	return -1;
}

static uint32_t
dsp_state(const struct smp2p *words)
{
	int entry = smp2p_entry(words, "slave-kernel");

	return entry < 0 ? 0 : words->entry[entry].value;
}

static void
show_words(const char *prefix, const struct smp2p *words)
{
	char line[320];
	int at = 0;

	line[0] = 0;
	for (unsigned i = 0; i < words->valid && i < 16 && at < (int)sizeof(line) - 40; i++) {
		at += snprintf(line + at, sizeof(line) - (size_t)at, " %.16s = %#x;", words->entry[i].name, words->entry[i].value);
	}
	printf("adsp: %u: %s: SMP2P version %u, features %#x, from processor %u to %u, flags %#x, %u of %u entries:%s\n", step, prefix,
	    words->version & 0xff, words->version >> 8, words->local, words->remote, words->flags, words->valid, words->total, line);
}

static void
show_crash_reason(void)
{
	char text[81];
	uint32_t size = 0, at = smem_item(ITEM_CRASH_REASON, &size);

	if (at == 0 || size == 0) {
		printf("adsp: %u: item %u, the DSP's last words: not there\n", step, ITEM_CRASH_REASON);
		return;
	}
	bzero(text, sizeof(text));
	smem_peek(at, text, size < sizeof(text) - 1 ? size : sizeof(text) - 1);
	if (text[0] == 0) {
		printf("adsp: %u: item %u, the DSP's last words (%u bytes): none\n", step, ITEM_CRASH_REASON, size);
	} else {
		printf("adsp: %u: THE AUDIO DSP'S LAST WORDS (item %u, %u bytes): \"%s\"\n", step, ITEM_CRASH_REASON, size, text);
	}
}

/* ---- the doorbells, and the mailbox to the always-on processor (redwood_wifi.c, steps 2 and 7) ------ */

#define QMP_MAGIC               0x00
#define QMP_MAGIC_VALUE         0x4d41494c
#define QMP_VERSION             0x04
#define QMP_THEIR_LINK          0x0c
#define QMP_THEIR_LINK_ACK      0x10
#define QMP_THEIR_CHANNEL       0x14
#define QMP_THEIR_CHANNEL_ACK   0x18
#define QMP_OUR_LINK            0x24
#define QMP_OUR_LINK_ACK        0x28
#define QMP_OUR_CHANNEL         0x2c
#define QMP_OUR_CHANNEL_ACK     0x30
#define QMP_OUR_BOX_SIZE        0x34
#define QMP_OUR_BOX             0x38
#define QMP_UP                  0x0000ffffu
#define QMP_DOWN                0xffff0000u
#define QMP_MESSAGE             64

static struct block aoss = { "mailbox", 0x0c300000, 0x400 };

#define IPCC_SEND               0x0c
#define IPCC_RECEIVED           0x10
#define IPCC_ENABLE             0x14
#define IPCC_DISABLE            0x18
#define IPCC_CLEAR              0x1c
#define IPCC_NOBODY             0xffffffffu
#define IPCC_AOP                0u
#define IPCC_LPASS              3u              /* dt: mboxes of qcom,smp2p-adsp and qcom,glink/adsp */
#define IPCC_GLINK              0u
#define IPCC_SMP2P              2u

static struct block ipcc = { "ipcc", 0x00408000, 0x1000 };

static struct {
	uint32_t glink, smp2p, said;
	uint64_t since;
} doorbell;

/*
 * The audio DSP's rings, counted and cleared. Another's ring (the Wi-Fi DSP's, the always-on
 * processor's) is left for whoever listens for it: IPCC names the same one until it is cleared,
 * so the look ends there -- on the other phone, whose Wi-Fi listens on this IPCC too. On dada
 * nobody else polls it, and a ring left there would hide every ring behind it for good (with
 * dadampss=1 the modem's, client 2, are enabled, and its first stopped the audio DSP's from being
 * heard): so this is the one place that hears them all. The audio DSP's as before; the modem's
 * cleared and counted (mpss_rings; its link's thread pumps every millisecond anyway, so a ring is
 * only a hint); anyone else's cleared and said once per client.
 */
#define IPCC_MPSS               2u              /* dt: mboxes of qcom,smp2p-modem and qcom,glink/modem (dada) */
volatile int hakios_mpss_state;        /* the modem: 0 not settled yet, 1 up, -1 not (hakios_dada_wifi.c waits for it) */
static LCK_MTX_DECLARE(doorbell_lock, &adsp_lock_group);
static volatile uint32_t mpss_rings;
static uint32_t strays_said;            /* a bit per client whose ring was cleared unasked for, and said */

extern int get_preemption_level(void);

static void
doorbells(void)
{
	bool take_lock = (get_preemption_level() == 0);
	if (take_lock) {
		lck_mtx_lock(&doorbell_lock);
	}
	for (unsigned i = 0; i < 8; i++) {
		uint32_t who = rd(ipcc.base + IPCC_RECEIVED);

		if (who == IPCC_NOBODY) {
			break;
		}
		if (who >> 16 != IPCC_LPASS) {
			/*
			 * (until the modem is up, others' rings are left where they are, as before this dispatcher: clearing them
			 * from the start -- the modem's and the always-on processor's -- kept the modem from ever saying READY,
			 * w140m/w141m, where the same boot without it came up, w142m)
			 */
			if (!dada || hakios_mpss_state == 0) {
				break;
			}
			wr(ipcc.base + IPCC_CLEAR, who);
			if (who >> 16 == IPCC_MPSS) {
				mpss_rings++;
			} else if ((who >> 16) < 32 && !(strays_said & (1u << (who >> 16)))) {
				strays_said |= 1u << (who >> 16);
				printf("adsp: doorbell: client %u signal %u rang us; nobody here listens to it: cleared (said once)\n",
				    who >> 16, who & 0xffff);
			}
			continue;
		}
		wr(ipcc.base + IPCC_CLEAR, who);
		doorbell.glink += (who & 0xffff) == IPCC_GLINK;
		doorbell.smp2p += (who & 0xffff) == IPCC_SMP2P;
		if (doorbell.said < 2) {
			uint64_t now = now_us() - doorbell.since;

			doorbell.said++;
			printf("adsp: doorbell: +%llu.%03llu ms: signal %u of the audio DSP; heard and cleared\n", now / 1000, now % 1000,
			    who & 0xffff);
		}
	}
	if (take_lock) {
		lck_mtx_unlock(&doorbell_lock);
	}
}

static uint32_t our_box;                /* where in the message memory our mailbox is; 0: not open */

static bool
mailbox_wait(uint32_t offset, uint32_t value, uint32_t ms)
{
	for (uint32_t i = 0; i < ms * 10; i++) {
		if (rd(aoss.base + offset) == value) {
			return true;
		}
		sleep_us(100);
	}
	return rd(aoss.base + offset) == value;
}

static void
ring_aop(void)
{
	wr(ipcc.base + IPCC_SEND, IPCC_AOP << 16 | 0);
}

/* Linux's qmp_open(), as redwood_wifi.c does it; what is done already is found done. Under the mailbox's lock. */
static bool
mailbox_open(void)
{
	uint32_t box, size;

	need(&aoss);
	need(&ipcc);
	if (get(&aoss, "magic", QMP_MAGIC) != QMP_MAGIC_VALUE || get(&aoss, "version", QMP_VERSION) != 1) {
		printf("adsp: %u: not a mailbox this knows\n", step);
		return false;
	}
	box = get(&aoss, "our mailbox", QMP_OUR_BOX);
	size = get(&aoss, "our mailbox's size", QMP_OUR_BOX_SIZE);
	if (size < QMP_MESSAGE + 4 || box < 0x3c || box + size > aoss.size || (box & 3)) {
		printf("adsp: %u: our mailbox is not where a message fits\n", step);
		return false;
	}
	if (rd(aoss.base + QMP_OUR_LINK) == QMP_UP && rd(aoss.base + QMP_OUR_LINK_ACK) == QMP_UP &&
	    rd(aoss.base + QMP_OUR_CHANNEL) == QMP_UP && rd(aoss.base + QMP_THEIR_CHANNEL) == QMP_UP &&
	    rd(aoss.base + QMP_OUR_CHANNEL_ACK) == QMP_UP) {
		printf("adsp: %u: the mailbox is open already (the Wi-Fi's start, or a kernel before this one, opened it)\n", step);
		our_box = box;
		return true;
	}
	put(&aoss, "their link, seen by us", QMP_THEIR_LINK_ACK, rd(aoss.base + QMP_THEIR_LINK));
	put(&aoss, "our link", QMP_OUR_LINK, QMP_UP);
	ring_aop();
	if (!mailbox_wait(QMP_OUR_LINK_ACK, QMP_UP, 1000)) {
		printf("adsp: %u: THE ALWAYS-ON PROCESSOR DOES NOT ACKNOWLEDGE OUR LINK within a second; taken down again\n", step);
		put(&aoss, "our link", QMP_OUR_LINK, QMP_DOWN);
		ring_aop();
		return false;
	}
	put(&aoss, "our channel", QMP_OUR_CHANNEL, QMP_UP);
	ring_aop();
	if (!mailbox_wait(QMP_THEIR_CHANNEL, QMP_UP, 1000)) {
		printf("adsp: %u: THE ALWAYS-ON PROCESSOR DOES NOT OPEN ITS CHANNEL within a second; ours is taken down again\n", step);
		put(&aoss, "our channel", QMP_OUR_CHANNEL, QMP_DOWN);
		put(&aoss, "our link", QMP_OUR_LINK, QMP_DOWN);
		ring_aop();
		return false;
	}
	put(&aoss, "their channel, seen by us", QMP_THEIR_CHANNEL_ACK, QMP_UP);
	ring_aop();
	if (!mailbox_wait(QMP_OUR_CHANNEL_ACK, QMP_UP, 1000)) {
		printf("adsp: %u: THE ALWAYS-ON PROCESSOR DOES NOT ACKNOWLEDGE OUR CHANNEL within a second; taken down again\n", step);
		put(&aoss, "our channel", QMP_OUR_CHANNEL, QMP_DOWN);
		put(&aoss, "our link", QMP_OUR_LINK, QMP_DOWN);
		ring_aop();
		return false;
	}
	printf("adsp: %u: THE MAILBOX TO THE ALWAYS-ON PROCESSOR IS OPEN\n", step);
	our_box = box;
	return true;
}

/* A message to the always-on processor (Linux's qmp_send()), under the lock the Wi-Fi's start takes too. */
static bool
mailbox_send(const char *text)
{
	uint32_t words[QMP_MESSAGE / 4] = { 0 };
	bool sent = false;

	if (!leaving) {
		lck_mtx_lock(&redwood_aop_mailbox_lock);
	}
	if (our_box == 0 && (leaving || !mailbox_open())) {
		goto out;
	}
	strlcpy((char *)words, text, sizeof(words));
	snprintf(last_write, sizeof(last_write), "step %u sent the always-on processor a message", step);
	if (rd(aoss.base + our_box) != 0) {
		printf("adsp: %u: our mailbox still holds a message of %u bytes: not sent\n", step, rd(aoss.base + our_box));
		goto out;
	}
	for (unsigned i = 0; i < QMP_MESSAGE / 4; i++) {
		wr(aoss.base + our_box + 4 + 4 * i, words[i]);
	}
	wr(aoss.base + our_box, QMP_MESSAGE);
	(void)rd(aoss.base + our_box);
	ring_aop();
	if (!mailbox_wait(our_box, 0, 1000)) {
		printf("adsp: %u: THE ALWAYS-ON PROCESSOR DOES NOT TAKE THE MESSAGE within a second; it is taken back\n", step);
		wr(aoss.base + our_box, 0);
		goto out;
	}
	sent = true;
out:
	if (!leaving) {
		lck_mtx_unlock(&redwood_aop_mailbox_lock);
	}
	return sent;
}

/* For the rest of the kernel (hakios_dada_wifi.c: the WLAN PDC table, as cnss2 sends it): one QMP message to AOP. */
bool hakios_aop_send(const char *text);

bool
hakios_aop_send(const char *text)
{
	return mailbox_send(text);
}

/* ---- RPMh: the DSP's two rails, asked for while it boots ------------------------------------------------ */

/*
 * The audio DSP's logic and memories run from LPASS's own rails, LCX and LMX (dt: vdd_cx and
 * vdd_mx of qcom,lpass@3700000 are PM7325 L5 and L4 "level" regulators, RPMh resources lcx.lvl and
 * lmx.lvl), which the boot loader leaves at retention (16). Linux and Android ask for level 384
 * while the DSP boots, until it says it has asked for its own (bit 2, "proxy-unvote"); without it
 * the DSP rang once and left "SFR Init: wdog or kernel error suspected." in its last words.
 *
 * A request goes to RPMh through the application processor's sequencer (dt: rsc@18200000, DRV 2,
 * qcom,tcs-offset 0xd00, qcom,tcs-config: TCSs 0 and 1 are for requests made at once), as Linux's
 * rpmh-rsc.c writes one: the command's message id, address and value into a TCS that is idle, the
 * command enabled and marked to be waited for, the TCS put in "active" mode and triggered, and its
 * bit in the status of completions looked for. A rail asked for by level is asked by position in
 * the list of its levels that the boot loader's command database keeps (cmd-db.c), the first
 * position at or above the level wanted.
 */
static unsigned long cmd_db_phys = 0x80860000UL;
#define CMD_DB_PHYS             cmd_db_phys
#define CMD_DB_SIZE             0x20000UL

struct cmd_db_slave {
	uint16_t id, header_offset, data_offset, count, version, reserved[3];
};
struct cmd_db_header {
	uint32_t version;
	uint8_t magic[4];
	struct cmd_db_slave slave[8];
	uint32_t checksum, reserved;
	uint8_t data[];
};
struct cmd_db_entry {
	char id[8];
	uint32_t priority[2];
	uint32_t address;
	uint16_t length, offset;
};

static const struct cmd_db_header *cmd_db;

static struct block rsc = { "rsc", 0x18220000, 0x10000 };
#define RSC_TCS_BASE            0xd00
#define RSC_IRQ_STATUS          (RSC_TCS_BASE + 0x04)   /* a bit per TCS: done */
#define RSC_IRQ_CLEAR           (RSC_TCS_BASE + 0x08)
#define RSC_TCS(n)              (RSC_TCS_BASE + 672 * (n))
/* (dada's sequencer is a version 3 one, whose TCS registers are laid out anew: Linux's
 * rpmh_rsc_reg_offset_ver_3_0) */
#define TCS_WAIT_FOR_DONE       (dada ? 0x20 : 0x10)
#define TCS_CONTROL             (dada ? 0x24 : 0x14)
#define TCS_STATUS              (dada ? 0x28 : 0x18)    /* not zero: idle */
#define TCS_ENABLED             (dada ? 0x2c : 0x1c)
#define TCS_COMMAND(c)          (dada ? 0x34 + 24 * (c) : 0x30 + 20 * (c))     /* message id, address, value, status */
#define TCS_ACTIVE_MODE         (1u << 16)
#define TCS_TRIGGER             (1u << 24)
#define MSGID_WRITE_WAITED      (8u | 1u << 8 | 1u << 16)       /* four bytes, an answer wanted, a write */
#define RPMH_TCS                0                       /* the first of the two for requests made at once */
#define RPMH_ARC_LOG_FIRST      64u                     /* v25: successful cx.lvl/mx.lvl writes logged before going quiet */

/* The level position RPMh takes for that rail and level; -1: not found. */
static int
rail_position(const char *name, uint32_t level, uint32_t *address)
{
	char id[8] = { 0 };

	if (cmd_db == NULL) {
		const struct hakios_soc_facts *soc = hakios_soc_facts();
		if (soc != NULL && soc->cmd_db_phys != 0 && soc->rsc_phys != 0) {
			cmd_db_phys = soc->cmd_db_phys;
			if (rsc.base == 0) {
				rsc.phys = soc->rsc_phys;
			}
			if (soc->rsc_phys == 0x16520000UL || soc->adsp_memory != 0) {
				dada = true;
			}
		}
		cmd_db = (const struct cmd_db_header *)ml_io_map_unmappable(CMD_DB_PHYS, CMD_DB_SIZE, VM_WIMG_WCOMB);
	}
	if (!(cmd_db->magic[0] == 0xdb && cmd_db->magic[1] == 0x30 && cmd_db->magic[2] == 0x03 && cmd_db->magic[3] == 0x0c)) {
		printf("adsp: %u: the boot loader's command database is not there\n", step);
		return -1;
	}
	memcpy(id, name, MIN(strlen(name), sizeof(id)));  /* (8 characters, not NUL-terminated: "mmcx.lvl") */
	for (unsigned s = 0; s < 8; s++) {
		const struct cmd_db_slave *slave = &cmd_db->slave[s];
		const struct cmd_db_entry *entry = (const struct cmd_db_entry *)(cmd_db->data + slave->header_offset);

		if (slave->id == 0 || slave->count > 512) {
			continue;
		}
		for (unsigned i = 0; i < slave->count; i++) {
			const uint8_t *data;
			char levels[160];
			int at;

			if (memcmp(entry[i].id, id, sizeof(id)) != 0) {
				continue;
			}
			if ((unsigned)slave->data_offset + entry[i].offset + entry[i].length > CMD_DB_SIZE - 0x1000) {
				return -1;
			}
			data = cmd_db->data + slave->data_offset + entry[i].offset;
			at = snprintf(levels, sizeof(levels), "%s at %#x, levels:", name, entry[i].address);
			for (unsigned l = 0; l < entry[i].length / 2u && l < 16; l++) {
				unsigned value = data[2 * l] | data[2 * l + 1] << 8;

				if (l > 0 && value == 0) {
					break;
				}
				at += snprintf(levels + at, sizeof(levels) - (size_t)at, " %u", value);
			}
			for (unsigned l = 0; l < entry[i].length / 2u && l < 16; l++) {
				if ((uint32_t)(data[2 * l] | data[2 * l + 1] << 8) >= level) {
					*address = entry[i].address;
					return (int)l;
				}
			}
			printf("adsp: %u: RPMh has %s (no match for %u)\n", step, levels, level);
			return -1;
		}
	}
	printf("adsp: %u: RPMh has no \"%s\"\n", step, name);
	return -1;
}

/* The two rails at that level (Linux's proxy request), or given back (level 0). True: RPMh has said done. */
static bool
rails(uint32_t level)
{
	static const char *const names[2] = { "lcx.lvl", "lmx.lvl" };
	uint32_t addresses[2] = { 0, 0 }, values[2] = { 0, 0 }, done = 0;
	uint64_t began;

	for (unsigned r = 0; r < 2; r++) {
		int position = level == 0 ? 0 : rail_position(names[r], level, &addresses[r]);

		if (level == 0) {
			rail_position(names[r], 0, &addresses[r]);
		}
		if (position < 0 || addresses[r] == 0) {
			printf("adsp: %u: no position for %s at level %u: the rails are not asked\n", step, names[r], level);
			return false;
		}
		values[r] = (uint32_t)position;
	}
	need(&rsc);
	if (((rd(rsc.base) >> 16) & 0xff) >= 3) {
		dada = true;
	}
	/* (the boot loader leaves the trigger set after its last request, done: idle is what the status says) */
	if (rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_STATUS) == 0) {
		printf("adsp: %u: TCS %u of the sequencer is busy (status %#x, control %#x): the rails are not asked\n", step, RPMH_TCS,
		    rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_STATUS), rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL));
		return false;
	}
	snprintf(last_write, sizeof(last_write), "step %u asked RPMh for the audio DSP's rails at level %u", step, level);
	hold();
	wr(rsc.base + RSC_IRQ_CLEAR, 1u << RPMH_TCS);
	for (unsigned r = 0; r < 2; r++) {
		wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_COMMAND(r), MSGID_WRITE_WAITED);
		wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_COMMAND(r) + 4, addresses[r]);
		wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_COMMAND(r) + 8, values[r]);
	}
	wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_WAIT_FOR_DONE, 3);
	wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_ENABLED, 3);
	settle();
	wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL, rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL) & ~TCS_TRIGGER);
	wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL, rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL) | TCS_ACTIVE_MODE);
	wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL, rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL) | TCS_TRIGGER);
	began = now_us();
	while (now_us() - began < 100000) {
		done = rd(rsc.base + RSC_IRQ_STATUS) & (1u << RPMH_TCS);
		if (done) {
			break;
		}
		sleep_us(50);
	}
	if (!done) {
		printf("adsp: %u: RPMh HAS NOT SAID DONE after %llu us; the commands' status %#x %#x, the TCS's %#x\n", step,
		    now_us() - began, rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_COMMAND(0) + 12),
		    rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_COMMAND(1) + 12), rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_STATUS));
	}
	wr(rsc.base + RSC_IRQ_CLEAR, 1u << RPMH_TCS);
	wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL, rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL) & ~(TCS_TRIGGER | TCS_ACTIVE_MODE));
	wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_ENABLED, 0);
	return done != 0;
}

/*
 * For the rest of the kernel (hakios_dada_wifi.c): a regulator of the PMICs set through RPMh, as Linux's
 * rpmh-regulator does -- by its command database name ("ldof3", "smpd4"...): voltage (mV, 0: left), enable, and
 * mode (0: left; an LDO's high power mode is 7) -- in one active request on TCS 0, waited for. True: RPMh said done.
 */
bool hakios_rpmh_regulator(const char *name, uint32_t mv, bool enable, uint32_t mode);
/* A raw value to a command database resource (a BCM's vote: Linux BCM_TCS_CMD) through the same TCS. */
bool hakios_rpmh_write(const char *name, uint32_t value);

static LCK_MTX_DECLARE(rpmh_lock, &adsp_lock_group);
static LCK_MTX_DECLARE(rpmh_req_lock, &adsp_lock_group);

#define CMD_DB_HW_ARC           3u
#define CMD_DB_HW_BCM           5u
#define RPMH_REQUESTS           32u
#define BCM_VOTE_MASK           0x3fffu
#define BCM_CMD_COMMIT          (1u << 30)
#define BCM_CMD_VALID           (1u << 29)
#define BCM_VOTE_X_SHIFT        14u

static struct rpmh_request {
	uint32_t addr;                          /* 0: free */
	bool     keepalive;
	uint32_t level[HAKIOS_RPMH_CLIENTS];    /* ARC per-client requested level */
	uint32_t x[HAKIOS_RPMH_CLIENTS];        /* BCM per-client average (VOTE_X) */
	uint32_t y[HAKIOS_RPMH_CLIENTS];        /* BCM per-client peak (VOTE_Y) */
} rpmh_requests[RPMH_REQUESTS];

/* Ensure cmd_db is mapped and look up resource metadata (lock-free after first map). */
static uint32_t
cmd_db_lookup_entry(const char *name, uint32_t *slave_id_out, const uint8_t **aux_data, uint32_t *aux_len)
{
	char id[8] = { 0 };

	if (name == NULL || name[0] == '\0') {
		return 0;
	}
	if (os_atomic_load(&cmd_db, acquire) == NULL) {
		lck_mtx_lock(&rpmh_lock);
		if (cmd_db == NULL) {
			const struct hakios_soc_facts *soc = hakios_soc_facts();
			if (soc != NULL && soc->cmd_db_phys != 0 && soc->rsc_phys != 0) {
				cmd_db_phys = soc->cmd_db_phys;
				if (rsc.base == 0) {
					rsc.phys = soc->rsc_phys;
				}
				if (soc->rsc_phys == 0x16520000UL || soc->adsp_memory != 0) {
					dada = true;
				}
			}
			const struct cmd_db_header *mapped = (const struct cmd_db_header *)ml_io_map_unmappable(
			    CMD_DB_PHYS, CMD_DB_SIZE, VM_WIMG_WCOMB);
			os_atomic_store(&cmd_db, mapped, release);
		}
		lck_mtx_unlock(&rpmh_lock);
	}
	const struct cmd_db_header *db = os_atomic_load(&cmd_db, acquire);
	if (db == NULL || !(db->magic[0] == 0xdb && db->magic[1] == 0x30 && db->magic[2] == 0x03 && db->magic[3] == 0x0c)) {
		return 0;
	}
	memcpy(id, name, MIN(strlen(name), sizeof(id)));
	for (unsigned s = 0; s < 8; s++) {
		const struct cmd_db_slave *slave = &db->slave[s];
		const struct cmd_db_entry *entry = (const struct cmd_db_entry *)(db->data + slave->header_offset);

		if (slave->id == 0 || slave->count > 512) {
			continue;
		}
		for (unsigned i = 0; i < slave->count; i++) {
			if (memcmp(entry[i].id, id, sizeof(id)) == 0) {
				if (slave_id_out != NULL) {
					*slave_id_out = slave->id;
				}
				if (aux_data != NULL || aux_len != NULL) {
					if ((unsigned)slave->data_offset + entry[i].offset + entry[i].length <= CMD_DB_SIZE - 0x1000) {
						if (aux_data != NULL) {
							*aux_data = db->data + slave->data_offset + entry[i].offset;
						}
						if (aux_len != NULL) {
							*aux_len = entry[i].length;
						}
					} else {
						if (aux_data != NULL) {
							*aux_data = NULL;
						}
						if (aux_len != NULL) {
							*aux_len = 0;
						}
					}
				}
				return entry[i].address;
			}
		}
	}
	return 0;
}

static struct rpmh_request *
rpmh_request_of(uint32_t addr)
{
	struct rpmh_request *spare = NULL;

	for (unsigned i = 0; i < RPMH_REQUESTS; i++) {
		if (rpmh_requests[i].addr == addr) {
			return &rpmh_requests[i];
		}
		if (rpmh_requests[i].addr == 0 && spare == NULL) {
			spare = &rpmh_requests[i];
		}
	}
	if (spare != NULL) {
		spare->addr = addr;
	}
	return spare;
}

static bool
hakios_rpmh_send_raw(const char *name, uint32_t address, uint32_t mv, bool enable, uint32_t mode)
{
	uint32_t offsets[3], values[3], n = 0, done = 0;
	uint64_t began;

	if (mode == 0xffffffffu) {              /* (hakios_rpmh_write: one raw value at +0) */
		offsets[n] = 0; values[n++] = mv;
		goto send;
	}
	if (mv != 0) {
		offsets[n] = 0; values[n++] = mv;
	}
	if (mode != 0) {
		offsets[n] = 8; values[n++] = mode;
	}
	offsets[n] = 4; values[n++] = enable;
send:
	lck_mtx_lock(&rpmh_lock);
	need(&rsc);
	if (((rd(rsc.base) >> 16) & 0xff) >= 3) {
		dada = true;
	}
	if (rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_STATUS) == 0) {
		lck_mtx_unlock(&rpmh_lock);
		printf("rpmh: TCS %u busy: %s not set\n", RPMH_TCS, name);
		return false;
	}
	{
		uint32_t irq_enable = rd(rsc.base + RSC_TCS_BASE);

		wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL, rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL) & ~TCS_TRIGGER);
		wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL, rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL) & ~TCS_ACTIVE_MODE);
		wr(rsc.base + RSC_IRQ_CLEAR, 1u << RPMH_TCS);
		for (unsigned c = 0; c < n; c++) {
			wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_COMMAND(c), MSGID_WRITE_WAITED);
			wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_COMMAND(c) + 4, address + offsets[c]);
			wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_COMMAND(c) + 8, values[c]);
		}
		wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_WAIT_FOR_DONE, (1u << n) - 1);
		wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_ENABLED, (1u << n) - 1);
		wr(rsc.base + RSC_TCS_BASE, irq_enable | (1u << RPMH_TCS));
		settle();
		wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL, TCS_ACTIVE_MODE);
		wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL, TCS_ACTIVE_MODE | TCS_TRIGGER);
		began = now_us();
		while (now_us() - began < 100000) {
			done = rd(rsc.base + RSC_IRQ_STATUS) & (1u << RPMH_TCS);
			if (done) {
				break;
			}
			sleep_us(50);
		}
		wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL, rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL) & ~TCS_TRIGGER);
		wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL, rd(rsc.base + RSC_TCS(RPMH_TCS) + TCS_CONTROL) & ~TCS_ACTIVE_MODE);
		wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_ENABLED, 0);
		wr(rsc.base + RSC_TCS(RPMH_TCS) + TCS_WAIT_FOR_DONE, 0);
		wr(rsc.base + RSC_IRQ_CLEAR, 1u << RPMH_TCS);
		wr(rsc.base + RSC_TCS_BASE, irq_enable);
	}
	lck_mtx_unlock(&rpmh_lock);
	{
		/*
		 * v25 + Wave-21: preserve the legacy cx.lvl/mx.lvl guard while silencing routine
		 * successful BCM (ACV/SN4/CE0/IP0/MM0/MM1/...), ARC (*.lvl past RPMH_ARC_LOG_FIRST_W21),
		 * and VRM regulator echoes. Failures ("NOT DONE") always print unconditionally.
		 */
		static uint32_t rpmh_cxmx_logged;
		static uint32_t rpmh_arc_w21_logged;
		bool quiet = done && mode == 0xffffffffu &&
		    (strcmp(name, "cx.lvl") == 0 || strcmp(name, "mx.lvl") == 0) &&
		    os_atomic_inc(&rpmh_cxmx_logged, relaxed) > RPMH_ARC_LOG_FIRST;
		if (!quiet && redwood_adsp_rpmh_should_log_w21(done != 0, mode, name, &rpmh_arc_w21_logged)) {
			printf("rpmh: %s (%#x): %u mV, %s, mode %u: %s\n", name, address, mv, enable ? "on" : "off", mode,
			    done ? "done" : "NOT DONE");
		}
	}
	return done != 0;
}

bool
hakios_rpmh_regulator(const char *name, uint32_t mv, bool enable, uint32_t mode)
{
	uint32_t address = cmd_db_lookup_entry(name, NULL, NULL, NULL);

	if (address == 0) {
		printf("rpmh: no \"%s\" in the command database\n", name ? name : "(null)");
		return false;
	}
	return hakios_rpmh_send_raw(name, address, mv, enable, mode);
}

bool
hakios_rpmh_arc_request(uint32_t client, const char *name, uint32_t min_level)
{
	const uint8_t *data = NULL;
	uint32_t len = 0, addr, level = 0, selector = 0;
	struct rpmh_request *r;
	bool matched = false, ok = false;

	if (client >= HAKIOS_RPMH_CLIENTS) {
		return false;
	}
	addr = cmd_db_lookup_entry(name, NULL, &data, &len);
	if (addr == 0 || data == NULL || len < 2u) {
		return false;
	}
	lck_mtx_lock(&rpmh_req_lock);
	r = rpmh_request_of(addr);
	if (r != NULL) {
		uint32_t prev_level = r->level[client];
		r->level[client] = min_level;
		for (unsigned c = 0; c < HAKIOS_RPMH_CLIENTS; c++) {
			level = r->level[c] > level ? r->level[c] : level;
		}
		if (level == 0) {
			matched = true;
		}
		for (unsigned i = 0; level != 0 && i < len / 2u && i < 16u; i++) {
			uint32_t lv = (uint32_t)(data[2u * i] | ((uint32_t)data[2u * i + 1u] << 8));
			if (lv >= level) {
				selector = i;
				matched = true;
				break;
			}
		}
		ok = matched && hakios_rpmh_send_raw(name, addr, selector, false, 0xffffffffu);
		if (!ok) {
			r->level[client] = prev_level;
		}
	}
	lck_mtx_unlock(&rpmh_req_lock);
	return ok;
}

bool
hakios_rpmh_bcm_request(uint32_t client, const char *name, uint32_t vote_x, uint32_t vote_y, bool keepalive)
{
	uint32_t addr, x = 0, y = 0, cmd;
	struct rpmh_request *r;
	bool ok = false;

	if (client >= HAKIOS_RPMH_CLIENTS) {
		return false;
	}
	addr = cmd_db_lookup_entry(name, NULL, NULL, NULL);
	if (addr == 0) {
		return false;
	}
	lck_mtx_lock(&rpmh_req_lock);
	r = rpmh_request_of(addr);
	if (r != NULL) {
		uint32_t prev_x = r->x[client];
		uint32_t prev_y = r->y[client];
		bool prev_keepalive = r->keepalive;
		r->x[client] = vote_x > BCM_VOTE_MASK ? BCM_VOTE_MASK : vote_x;
		r->y[client] = vote_y > BCM_VOTE_MASK ? BCM_VOTE_MASK : vote_y;
		r->keepalive = r->keepalive || keepalive;
		for (unsigned c = 0; c < HAKIOS_RPMH_CLIENTS; c++) {
			x += r->x[c];
			y = r->y[c] > y ? r->y[c] : y;
		}
		x = x > BCM_VOTE_MASK ? BCM_VOTE_MASK : x;
		if (x == 0 && y == 0 && r->keepalive) {
			x = y = 1u;
		}
		cmd = BCM_CMD_COMMIT | ((x | y) != 0 ? BCM_CMD_VALID : 0u) | (x << BCM_VOTE_X_SHIFT) | y;
		ok = hakios_rpmh_send_raw(name, addr, cmd, false, 0xffffffffu);
		if (!ok) {
			r->x[client] = prev_x;
			r->y[client] = prev_y;
			r->keepalive = prev_keepalive;
		}
	}
	lck_mtx_unlock(&rpmh_req_lock);
	return ok;
}

uint32_t
hakios_rpmh_bcm_kbps(const char *name, uint64_t kbps, uint32_t divisor)
{
	const uint8_t *data = NULL;
	uint32_t len = 0, unit, width;
	uint64_t v;

	if (kbps == 0 || cmd_db_lookup_entry(name, NULL, &data, &len) == 0 || data == NULL || len < 8u) {
		return 0;
	}
	unit = (uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
	width = (uint32_t)data[4] | ((uint32_t)data[5] << 8);
	if (unit == 0) {
		return 0;
	}
	v = divisor != 0 ? kbps * width : kbps;
	v = divisor == 0 ? v : (v < divisor ? 1u : v / divisor);
	v *= 1000u;
	v = v < unit ? 1u : v / unit;
	return v > BCM_VOTE_MASK ? BCM_VOTE_MASK : (uint32_t)v;
}

bool
hakios_rpmh_write(const char *name, uint32_t value)
{
	uint32_t slave_id = 0, addr;

	addr = cmd_db_lookup_entry(name, &slave_id, NULL, NULL);
	if (addr == 0) {
		printf("rpmh: no \"%s\" in the command database\n", name ? name : "(null)");
		return false;
	}
	if (slave_id == CMD_DB_HW_BCM) {
		bool valid = (value & BCM_CMD_VALID) != 0;
		uint32_t x = valid ? ((value >> BCM_VOTE_X_SHIFT) & BCM_VOTE_MASK) : 0u;
		uint32_t y = valid ? (value & BCM_VOTE_MASK) : 0u;
		return hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_LEGACY, name, x, y, false);
	}
	return hakios_rpmh_send_raw(name, addr, value, false, 0xffffffffu);
}

/*
 * A rail by level ("cx.lvl", 256 for nominal), as Linux's rpmhpd asks for one: aggregated over
 * all APPS DRV2 clients via hakios_rpmh_arc_request().
 */
bool
hakios_rpmh_level(const char *name, uint32_t level)
{
	return hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_LEGACY, name, level);
}

/* ---- step 1: the shared memory --------------------------------------------------------------------- */

static bool
step_survey(void)
{
	struct smp2p words;
	uint32_t size = 0;

	announce("read our partition with the audio DSP in the shared memory (0x80900000), and its items");
	show_partition();
	if (dsp_words(&words)) {
		show_words("the DSP's item (443) is there: it has run since the phone was started", &words);
	} else {
		printf("adsp: %u: the DSP's SMP2P item (443) is not there: it has not run since the phone was started\n", step);
	}
	printf("adsp: %u: our SMP2P item (429): %s; GLINK's descriptor (478): %s, our queue (479): %s, the DSP's (480): %s\n", step,
	    smem_item(ITEM_SMP2P_OURS, &size) ? "there" : "not there", smem_item(478, &size) ? "there" : "NOT THERE",
	    smem_item(479, &size) ? "there" : "NOT THERE", smem_item(480, &size) ? "there" : "not there (the DSP makes it)");
	show_crash_reason();
	need(&ipcc);
	printf("adsp: %u: the doorbells say %#x\n", step, rd(ipcc.base + IPCC_RECEIVED));
	return smem_partition(SMEM_US, SMEM_ADSP, &size, &size) != 0;
}

/* ---- step 2: the firmware -------------------------------------------------------------------------- */

static uint32_t adsp_memory = 0x86700000u;    /* dt: reserved-memory adsp@86700000, memory-region of qcom,lpass@3700000 */
static uint32_t adsp_memory_size = 0x04000000u;
#define ADSP_MEMORY             adsp_memory
#define ADSP_MEMORY_SIZE        adsp_memory_size
#define DADA_DTB_MEMORY         0x9ed80000u     /* dt (dada): q6_adsp_dtb_region@9ed80000 */
#define DADA_DTB_MEMORY_SIZE    0x00080000u
#define PAS_ADSP_DTB            0x24
static bool dtb_load(void);
static bool dtb_started;     /* (dada) TrustZone was asked to start the companion, and did */
#define PAS_ADSP                1               /* dt: qcom,pas-id */


/*
 * A file of /fw on the root file system, read whole into memory of ours: the system image, where
 * userland/build.sh puts fw-audio/ when it makes that image. It is compressed there, which the file
 * system undoes and the reading of the small image's memory below does not; and it is there only
 * once the root is mounted, so only adsp=1, which waits for that on its own thread, finds it so.
 */
static const uint8_t *
root_file(const char *name, uint64_t *size)
{
	char path[64];
	vfs_context_t context = vfs_context_kernel();
	vnode_t vnode = NULLVP;
	struct vnode_attr attributes;
	uint8_t *data;
	int left = 0, error;

	if (rootvnode == NULLVP) {
		return NULL;
	}
	snprintf(path, sizeof(path), "/fw/%s", name);
	if (vnode_lookup(path, 0, &vnode, context) != 0) {
		/* (dada, DSU: the small image is /redwood once stage0dsu has made the system volume the root) */
		snprintf(path, sizeof(path), "/redwood/fw/%s", name);
		if (vnode_lookup(path, 0, &vnode, context) != 0) {
			return NULL;
		}
	}
	VATTR_INIT(&attributes);
	VATTR_WANTED(&attributes, va_data_size);
	if (vnode_getattr(vnode, &attributes, context) != 0 || attributes.va_data_size == 0 ||
	    attributes.va_data_size > ADSP_MEMORY_SIZE) {
		vnode_put(vnode);
		return NULL;
	}
	data = kalloc_data(attributes.va_data_size, Z_WAITOK);
	if (data == NULL) {
		vnode_put(vnode);
		return NULL;
	}
	error = vn_rdwr(UIO_READ, vnode, (caddr_t)data, (int)attributes.va_data_size, 0, UIO_SYSSPACE, 0,
	    vfs_context_ucred(context), &left, vfs_context_proc(context));
	vnode_put(vnode);
	if (error != 0 || left != 0) {
		printf("adsp: %u: %s: read error %d, %d bytes left\n", step, path, error, left);
		kfree_data(data, attributes.va_data_size);
		return NULL;
	}
	*size = attributes.va_data_size;
	return data;
}

static bool from_root;                  /* the image is in memory of ours (root_file()), to be given back once written */

/* For the sound (redwood_sound.c): a file of /fw on the root, read whole into memory of ours, and given back. */
const uint8_t *
redwood_adsp_fw_file(const char *name, uint64_t *size)
{
	return root_file(name, size);
}

void
redwood_adsp_fw_free(const uint8_t *data, uint64_t size)
{
	uint8_t *ours = __DECONST(uint8_t *, data);

	kfree_data(ours, size);
}

/* A file of fw/ in the small image (ADSP=1 userland/build.sh puts fw-audio/ there), else of /fw on the root (above). */
extern const uint8_t *redwood_image_file(const char *dir, const char *name, uint64_t *size, int *disk_out);
static const uint8_t *
image_file(const char *name, uint64_t *size)
{
	{
		const uint8_t *data = redwood_image_file("fw", name, size, NULL);  /* (redwood_image.c) */

		if (data != NULL) {
			return data;
		}
	}
	{
		const uint8_t *data = root_file(name, size);

		if (data != NULL) {
			from_root = true;
			return data;
		}
	}
	printf("adsp: %u: no fw/%s in the small image nor on the root: put the phone's /vendor/firmware_mnt/image/%s into "
	    "fw-audio/ and run SYSTEM=1 userland/build.sh (or ADSP=1, for the small image)\n", step, name, name);
	return NULL;
}


#define MDT_HASH(flags)         (((flags) >> 24 & 7) == 2)
#define MAX_SEGMENTS            64

struct elf_segment {
	uint32_t type, offset, vaddr, paddr, file_size, memory_size, flags, align;
};

static struct {
	const uint8_t *header;
	uint64_t header_size;
	struct {
		uint32_t at;
		uint32_t file_size, memory_size;
		const uint8_t *file;
	} segment[MAX_SEGMENTS];
	unsigned segments;
	uint32_t size;
} image;

/* The image's files given back, if they were read into memory of ours. */
static void
image_forget(void)
{
	if (!from_root) {
		return;
	}
	if (image.header != NULL) {
		void *data = (void *)(uintptr_t)image.header;

		kfree_data(data, image.header_size);
	}
	for (unsigned s = 0; s < image.segments; s++) {
		if (image.segment[s].file != NULL) {
			void *data = (void *)(uintptr_t)image.segment[s].file;

			kfree_data(data, image.segment[s].file_size);
		}
	}
	bzero(&image, sizeof(image));
	from_root = false;
}

static bool
step_firmware(void)
{
	struct elf_segment segment;
	const uint8_t *header;
	uint64_t size = 0, files = 0;
	uint32_t count, hashes = 0, lowest = ~0u, highest = 0;

	announce("find the audio DSP's image in the small image or on the root, and check it against its own header");
	image_forget();
	image.segments = 0;
	header = image_file("adsp.mdt", &size);
	if (header == NULL) {
		return false;
	}
	image.header = header;
	image.header_size = size;
	count = size >= 52 + 2 * 32 ? header[44] | header[45] << 8 : 0;
	if (memcmp(header, "\177ELF\1", 5) != 0 || count < 3 || count > MAX_SEGMENTS || 52 + 32 * count > size || size > PAGE_SIZE) {
		printf("adsp: %u: fw/adsp.mdt is not such a header (%02x %02x %02x %02x, %u segments, %llu bytes)\n", step, header[0],
		    header[1], header[2], header[3], count, size);
		goto fail;
	}
	/*
	 * A RELOCATABLE image (bit 27 of a segment's flags, QCOM_MDT_RELOCATABLE) is placed with its lowest
	 * segment at the start of the DSP's memory, wherever its addresses say: dada's starts at 0x9f300000
	 * and ends at 0xa3880000, which is the reserved 0x9ee00000..0xa3380000 moved by 5 MB (Linux:
	 * qcom_mdt_load's mem_reloc).
	 */
	uint32_t reloc = 0;

	for (uint32_t i = 0; i < count; i++) {
		memcpy(&segment, header + 52 + 32 * i, sizeof(segment));
		if (segment.type == 1 && !MDT_HASH(segment.flags) && segment.memory_size != 0) {
			if (segment.flags & (1u << 27)) {
				reloc = 1;
			}
			lowest = segment.paddr < lowest ? segment.paddr : lowest;
		}
	}
	reloc = reloc && lowest != ~0u ? lowest - ADSP_MEMORY : 0;
	if (reloc != 0) {
		printf("adsp: %u: a relocatable image: its %#x is put at %#x\n", step, lowest, ADSP_MEMORY);
	}
	lowest = ~0u;
	for (uint32_t i = 0; i < count; i++) {
		char name[16];

		memcpy(&segment, header + 52 + 32 * i, sizeof(segment));
		segment.paddr -= reloc;
		if (MDT_HASH(segment.flags)) {
			hashes = segment.file_size;
		}
		if (segment.type != 1 || MDT_HASH(segment.flags) || segment.memory_size == 0) {
			continue;
		}
		if (segment.paddr < ADSP_MEMORY || segment.file_size > segment.memory_size ||
		    (uint64_t)segment.paddr + segment.memory_size > (uint64_t)ADSP_MEMORY + ADSP_MEMORY_SIZE) {
			printf("adsp: %u: segment %u (%#x, %#x bytes) is not within the DSP's memory\n", step, i, segment.paddr,
			    segment.memory_size);
			goto fail;
		}
		image.segment[image.segments].at = segment.paddr - ADSP_MEMORY;
		image.segment[image.segments].file_size = segment.file_size;
		image.segment[image.segments].memory_size = segment.memory_size;
		image.segment[image.segments].file = NULL;
		if (segment.file_size != 0) {
			uint64_t file_size = 0;

			snprintf(name, sizeof(name), "adsp.b%02u", i);
			image.segment[image.segments].file = image_file(name, &file_size);
			if (image.segment[image.segments].file == NULL) {
				goto fail;
			}
			if (file_size != segment.file_size) {
				printf("adsp: %u: fw/%s has %llu bytes, the header says %u\n", step, name, file_size, segment.file_size);
				image.segments++;               /* (for its file to be given back) */
				goto fail;
			}
			files += file_size;
		}
		lowest = segment.paddr < lowest ? segment.paddr : lowest;
		highest = segment.paddr + segment.memory_size > highest ? segment.paddr + segment.memory_size : highest;
		image.segments++;
	}
	if (image.segments == 0 || lowest != ADSP_MEMORY || 52 + 32 * count + (uint64_t)hashes != size) {
		printf("adsp: %u: not what TrustZone takes: %u segments to load, the lowest at %#x; the header file has %llu bytes, "
		    "the header %u and the hashes %u\n", step, image.segments, lowest, size, 52 + 32 * count, hashes);
		goto fail;
	}
	image.header = header;
	image.header_size = size;
	image.size = ((highest + 0xfff) & ~0xfffu) - ADSP_MEMORY;
	printf("adsp: %u: the image is whole (%s): a header of %llu bytes (%u of hashes), %u segments, %llu bytes of files, %#x "
	    "bytes of the DSP's %#x from %#x\n", step, from_root ? "from /fw on the root" : "from the small image", size, hashes,
	    image.segments, files, image.size, ADSP_MEMORY_SIZE, ADSP_MEMORY);
	return true;
fail:
	image_forget();
	image.segments = 0;
	return false;
}

/* ---- step 3: the mailbox --------------------------------------------------------------------------- */

static bool
step_mailbox(void)
{
	bool open;

	announce("open the mailbox to the always-on processor, unless it is open: words of its message memory, and its doorbell");
	lck_mtx_lock(&redwood_aop_mailbox_lock);
	open = mailbox_open();
	lck_mtx_unlock(&redwood_aop_mailbox_lock);
	return open;
}

/* ---- TrustZone, and stopping the DSP --------------------------------------------------------------- */

#define SCM_64                  (1ull << 30)
#define SCM_SIP                 (2ull << 24)
#define SCM_CALL(service, command) ((uint64_t)(service) << 8 | (command))
#define SCM_PAS_INIT_IMAGE      SCM_CALL(2, 1)
#define SCM_PAS_MEM_SETUP       SCM_CALL(2, 2)
#define SCM_PAS_AUTH_AND_RESET  SCM_CALL(2, 5)
#define SCM_PAS_SHUTDOWN        SCM_CALL(2, 6)
#define SCM_ONE_VALUE           1
#define SCM_THREE_VALUES        3
#define SCM_VALUE_AND_BUFFER    (2 | 2 << 6)
#define SCM_INTERRUPTED         1

static LCK_MTX_DECLARE(dsp_lock, &adsp_lock_group);     /* the DSP being started or stopped */
static bool rails_asked;                /* our request for its rails stands (until it asks for its own, or is shut down) */
static bool dsp_started;
static bool stopped_by_its_word;
static uint32_t our_item;
static bool smp2p_agreed, smp2p_restart_acks, smp2p_restart_acked;

static uint64_t scm_x5;                 /* (a fifth argument, for the calls that pass more than four: assign_mem) */

static int32_t
scm(const char *what, uint64_t function, uint64_t arguments, uint64_t first, uint64_t second, uint64_t third, uint64_t *answer)
{
	struct hakios_scm_res res = { ~0ULL, 0ULL, 0ULL };

	function |= SCM_64 | SCM_SIP;
	printf("adsp: %u: about to ask TrustZone %s: smc %#llx, arguments %#llx, %#llx, %#llx\n", step, what, function, first,
	    second, third);
	snprintf(last_write, sizeof(last_write), "step %u asked TrustZone %#llx(%#llx, %#llx)", step, function, first, second);
	int32_t rc = hakios_scm_call_ex(function, arguments, first, second, third, scm_x5, leaving, &res);
	if (rc != 0) {
		printf("adsp: %u: TrustZone returns %d, answer %#llx\n", step, rc, res.a1);
	}
	*answer = res.a1;
	return rc;
}

static uint32_t
our_item_find(void)
{
	uint32_t size = 0, at = smem_item(ITEM_SMP2P_OURS, &size);

	return at != 0 && size >= sizeof(struct smp2p) ? at : 0;
}

/* What Linux does when the DSP rings for SMP2P: agree on the features once, and answer a restart. */
static void
dsp_listen(const struct smp2p *theirs)
{
	struct smp2p ours;

	if (our_item == 0 || !smem_peek(our_item, &ours, sizeof(ours)) || ours.magic != SMP2P_MAGIC) {
		return;
	}
	if (!smp2p_agreed) {
		uint32_t features = (ours.version >> 8) & (theirs->version >> 8);

		if ((theirs->version & 0xff) != (ours.version & 0xff)) {
			return;
		}
		if (features != ours.version >> 8) {
			smem_poke(our_item + SMP2P_AT_VERSION, features << 8 | (ours.version & 0xff));
		}
		smp2p_restart_acks = features & SMP2P_RESTART_ACKS;
		smp2p_agreed = true;
		printf("adsp: %u: the DSP and we agree on SMP2P: version %u, features %#x\n", step, ours.version & 0xff, features);
	}
	if (smp2p_restart_acks && ((theirs->flags & SMP2P_RESTART_DONE) != 0) != smp2p_restart_acked) {
		smp2p_restart_acked = !smp2p_restart_acked;
		printf("adsp: %u: the DSP's flags say it has restarted (%#x): answered in our flags (bit 1 = %u), and its SMP2P doorbell\n",
		    step, theirs->flags, smp2p_restart_acked);
		smem_poke(our_item + SMP2P_AT_FLAGS, (ours.flags & ~SMP2P_RESTART_ACK) | (smp2p_restart_acked ? SMP2P_RESTART_ACK : 0));
		settle();
		wr(ipcc.base + IPCC_SEND, IPCC_LPASS << 16 | IPCC_SMP2P);
	}
}

/* Linux's qcom_q6v5_request_stop(): our bit "stop", the DSP's "stop ack" waited for, our bit taken back. */
static bool
dsp_ask_to_stop(uint32_t bound_ms)
{
	struct smp2p ours, theirs;
	uint32_t at = our_item_find(), state, value_at;
	uint64_t asked, now;
	int entry = -1;

	if (at == 0 || !smem_peek(at, &ours, sizeof(ours)) || ours.magic != SMP2P_MAGIC || (ours.version & 0xff) != SMP2P_VERSION ||
	    (entry = smp2p_entry(&ours, OUR_ENTRY_STOP)) < 0) {
		printf("adsp: %u: the DSP is not asked to stop first: there is no SMP2P item of ours to ask it with\n", step);
		return false;
	}
	if (!dsp_words(&theirs) || smp2p_entry(&theirs, "slave-kernel") < 0) {
		printf("adsp: %u: the DSP is not asked to stop first: its item has no entry to answer in\n", step);
		return false;
	}
	state = dsp_state(&theirs);
	if (state & DSP_STOP_ACK) {
		printf("adsp: %u: the DSP is not asked to stop: its entry says %#x, that it has stopped when asked before\n", step, state);
		return true;
	}
	if (!(state & DSP_READY) || (state & DSP_FATAL)) {
		printf("adsp: %u: the DSP is not asked to stop first: its entry says %#x, not \"up\"\n", step, state);
		return false;
	}
	need(&ipcc);
	value_at = at + SMP2P_AT_VALUE((uint32_t)entry);
	printf("adsp: %u: about to ask the DSP to stop: bit 0 of our entry \"%s\" at %#lx, and its SMP2P doorbell\n", step,
	    OUR_ENTRY_STOP, SMEM_PHYS + value_at);
	snprintf(last_write, sizeof(last_write), "step %u asked the audio DSP to stop", step);
	smem_poke(value_at, ours.entry[entry].value | DSP_STOP);
	settle();
	wr(ipcc.base + IPCC_SEND, IPCC_LPASS << 16 | IPCC_SMP2P);
	asked = now = now_us();
	while (now - asked < bound_ms * 1000ull) {
		if (dsp_words(&theirs) && (dsp_state(&theirs) & (DSP_STOP_ACK | DSP_FATAL))) {
			break;
		}
		sleep_us(200);
		now = now_us();
	}
	state = dsp_words(&theirs) ? dsp_state(&theirs) : 0;
	printf("adsp: %u: %s after %llu.%03llu ms; its entry says %#x\n", step, state & DSP_STOP_ACK ?
	    "THE AUDIO DSP ACKNOWLEDGES THE STOP" : "THE AUDIO DSP DOES NOT ACKNOWLEDGE THE STOP", (now - asked) / 1000,
	    (now - asked) % 1000, state);
	smem_poke(value_at, ours.entry[entry].value & ~DSP_STOP);
	settle();
	wr(ipcc.base + IPCC_SEND, IPCC_LPASS << 16 | IPCC_SMP2P);
	return (state & DSP_STOP_ACK) != 0;
}

static void link_stop(void);

/* Asked to stop, then shut down by TrustZone, then the always-on processor told that the image is gone. */
static bool
dsp_shutdown(const char *why)
{
	uint64_t answer = ~0ull;
	int32_t result;

	printf("adsp: %u: %s: the audio DSP is asked to stop, then TrustZone to shut it down\n", step, why);
	if (!leaving) {
		link_stop();
	}
	stopped_by_its_word = dsp_ask_to_stop(leaving ? 2000 : 5000);
	result = scm("to shut the audio DSP down", SCM_PAS_SHUTDOWN, SCM_ONE_VALUE, PAS_ADSP, 0, 0, &answer);
	if (result != 0 || answer != 0) {
		printf("adsp: %u: TRUSTZONE DOES NOT SHUT THE AUDIO DSP DOWN: the call returns %d, its answer is %#llx\n", step, result,
		    answer);
		return false;
	}
	printf("adsp: %u: THE AUDIO DSP IS SHUT DOWN\n", step);
	if (dada) {
		/* and its companion (what it answers is only noted: it may never have been started) */
		result = scm("to shut the companion down", SCM_PAS_SHUTDOWN, SCM_ONE_VALUE, PAS_ADSP_DTB, 0, 0, &answer);
		printf("adsp: %u: the companion (image 0x24) shut down: %d, %#llx\n", step, result, answer);
		dtb_started = false;
	}
	need(&ipcc);
	wr(ipcc.base + IPCC_DISABLE, IPCC_LPASS << 16 | IPCC_SMP2P);
	doorbells();
	dsp_started = false;
	mailbox_send("{class: image, res: load_state, name: adsp, val: off}");
	if (rails_asked) {
		rails(0);
		rails_asked = false;
	}
	return true;
}

/* ---- step 4: TrustZone takes the header ------------------------------------------------------------ */

static bool
step_header(void)
{
	struct smp2p words;
	vm_offset_t page = 0;
	uint64_t answer = ~0ull;
	int32_t result;

	if (image.segments == 0) {
		return false;
	}
	if (dsp_words(&words)) {
		show_words("the DSP has left words in the shared memory", &words);
		announce("ask TrustZone to shut down an audio DSP that a kernel before this one may have left running");
		if (!dsp_shutdown("it may be running")) {
			return false;
		}
		if (!stopped_by_its_word && !option("adsp_again")) {
			printf("adsp: %u: THE AUDIO DSP IS NOT STARTED AGAIN: it was shut down without having acknowledged a stop, and "
			    "with the Wi-Fi's DSP a start after that reset the phone (adsp_again=1 to try all the same)\n", step);
			return false;
		}
	} else {
		printf("adsp: %u: the DSP has left nothing in the shared memory: it has not run since the phone was started\n", step);
	}

	if (dada) {
		announce("dada: the DSP's companion image (adsp_dtb, image 0x24) into its memory and its header to TrustZone");
		if (!dtb_load()) {
			return false;
		}
	}
	announce("hand the image's header to TrustZone to check its signature (image 1), in a page of ours");
	{
		uint64_t hdr_phys = 0, low = 0;

		if (PE_parse_boot_argn("lowdma", &low, sizeof(low)) && low != 0 && low + 0x110000ULL <= 0x100000000ULL) {
			hdr_phys = low + 0x100000ULL;
			page = ml_io_map_unmappable(hdr_phys, PAGE_SIZE, VM_WIMG_WCOMB);
			for (uint32_t off = 0; off < PAGE_SIZE; off += 8) {
				*(volatile uint64_t *)(page + off) = 0;
			}
			for (uint32_t off = 0; off < image.header_size; off += 8) {
				uint64_t w = 0;
				for (unsigned b = 0; b < 8 && off + b < image.header_size; b++) {
					w |= (uint64_t)image.header[off + b] << (8 * b);
				}
				*(volatile uint64_t *)(page + off) = w;
			}
			__builtin_arm_dsb(0xf);
		} else {
			if (kmem_alloc(kernel_map, &page, PAGE_SIZE, KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
				printf("adsp: %u: no memory\n", step);
				return false;
			}
			memcpy((void *)page, image.header, image.header_size);
			for (vm_offset_t line = page; line < page + PAGE_SIZE; line += 64) {
				__asm__ volatile ("dc civac, %0" : : "r" (line));
			}
			hdr_phys = kvtophys(page);
		}
		settle();
		result = scm("to take the audio DSP's header", SCM_PAS_INIT_IMAGE, SCM_VALUE_AND_BUFFER, PAS_ADSP, hdr_phys, 0, &answer);
	}
	if (result != 0 || answer != 0) {
		printf("adsp: %u: TRUSTZONE DOES NOT TAKE THE HEADER: the call returns %d, its answer is %#llx\n", step, result, answer);
		return false;
	}
	printf("adsp: %u: TRUSTZONE ACCEPTS THE AUDIO DSP'S SIGNATURE FROM THIS KERNEL\n", step);

	announce("tell TrustZone where the image will be");
	result = scm("where the image will be", SCM_PAS_MEM_SETUP, SCM_THREE_VALUES, PAS_ADSP, ADSP_MEMORY, image.size, &answer);
	if (result != 0 || answer != 0) {
		printf("adsp: %u: TRUSTZONE DOES NOT TAKE THE PLACE: the call returns %d, its answer is %#llx\n", step, result, answer);
		return false;
	}
	printf("adsp: %u: TrustZone takes the place: %#x bytes at %#x\n", step, image.size, ADSP_MEMORY);
	return true;
}

/* ---- step 5: the image, in the DSP's memory --------------------------------------------------------- */

static bool image_written;

static uint64_t
segment_word(unsigned s, uint32_t at)
{
	uint64_t word = 0;

	for (unsigned b = 0; b < 8 && at + b < image.segment[s].file_size; b++) {
		word |= (uint64_t)image.segment[s].file[at + b] << (8 * b);
	}
	return word;
}

static bool
step_image(void)
{
	volatile uint64_t *dsp_memory;
	uint64_t written = 0, cleared = 0, wrong = 0;

	if (image.segments == 0) {
		return false;
	}
	announce("put the image's segments into the audio DSP's memory (0x86700000, 64 MB: memory of nobody's until TrustZone "
	    "starts the DSP), with zeroes where a segment is longer than its file, and read them back");
	dsp_memory = (volatile uint64_t *)ml_io_map_unmappable(ADSP_MEMORY, ADSP_MEMORY_SIZE, VM_WIMG_WCOMB);
	snprintf(last_write, sizeof(last_write), "step %u wrote the image at %#x", step, ADSP_MEMORY);
	for (unsigned s = 0; s < image.segments; s++) {
		volatile uint64_t *to = dsp_memory + image.segment[s].at / 8;

		/* (a segment's length need not be a multiple of eight -- dada's 51 is 0x14ce7 -- and the last word is
		 * written whole, with zeroes past the end: the next segment begins on a page) */
		if (image.segment[s].at & 7) {
			printf("adsp: %u: a segment that does not begin and end at a multiple of eight bytes: not written\n", step);
			ml_io_unmap((vm_offset_t)dsp_memory, ADSP_MEMORY_SIZE);
			return false;
		}
		for (uint32_t i = 0; i < image.segment[s].memory_size; i += 8) {
			to[i / 8] = segment_word(s, i);
		}
		written += image.segment[s].file_size;
		cleared += image.segment[s].memory_size - image.segment[s].file_size;
	}
	settle();
	for (unsigned s = 0; s < image.segments; s++) {
		volatile uint64_t *from = dsp_memory + image.segment[s].at / 8;

		for (uint32_t i = 0; i < image.segment[s].memory_size; i += 8) {
			wrong += from[i / 8] != segment_word(s, i);
		}
	}
	printf("adsp: %u: %u segments, %llu bytes written and %llu cleared; read back, %llu words of eight bytes differ\n", step,
	    image.segments, written, cleared, wrong);
	settle();
	ml_io_unmap((vm_offset_t)dsp_memory, ADSP_MEMORY_SIZE);
	image_written = wrong == 0;
	image_forget();                         /* (it is in the DSP's memory now: what was read of the root, given back) */
	return image_written;
}

/* ---- dada: the DSP's companion image (adsp_dtb.mdt, TrustZone's image 0x24) -------------------------- */


/* A file of the companion, and whether it is ours to give back (read from the root) or the small image's. */
static const uint8_t *
dtb_file(const char *name, uint64_t *size, bool *ours)
{
	const uint8_t *data;

	from_root = false;
	data = image_file(name, size);
	*ours = from_root;
	from_root = false;
	return data;
}

/*
 * Into its own memory and announced to TrustZone, the way the DSP's image is (steps 4 and 5 for the one
 * image), but in one go and with nothing kept: the companion is small (three files of 512 KB at most)
 * and is authenticated in step 7, just before the DSP is.
 */
static bool
dtb_load(void)
{
	const uint8_t *header;
	uint64_t size = 0, answer = 0;
	uint32_t count, highest = 0, lowest = ~0u, reloc = 0;
	bool relocatable = false;
	vm_offset_t page = 0;
	volatile uint64_t *memory;
	struct elf_segment segment;
	bool ours = false;
	int32_t result;

	header = dtb_file("adsp_dtb.mdt", &size, &ours);
	if (header == NULL) {
		return false;
	}
	count = size >= 52 + 32 ? header[44] | header[45] << 8 : 0;
	if (memcmp(header, "\177ELF\1", 5) != 0 || count == 0 || count > 8 || 52 + 32 * count > size || size > PAGE_SIZE) {
		printf("adsp: %u: fw/adsp_dtb.mdt is not such a header\n", step);
		goto fail;
	}
	/* (relocatable, as the DSP's image is: its lowest segment at the start of its memory) */
	for (uint32_t i = 0; i < count; i++) {
		memcpy(&segment, header + 52 + 32 * i, sizeof(segment));
		if (segment.type == 1 && !MDT_HASH(segment.flags) && segment.memory_size != 0) {
			relocatable |= (segment.flags & (1u << 27)) != 0;
			lowest = MIN(lowest, segment.paddr);
		}
	}
	reloc = relocatable && lowest != ~0u ? lowest - DADA_DTB_MEMORY : 0;
	for (uint32_t i = 0; i < count; i++) {
		memcpy(&segment, header + 52 + 32 * i, sizeof(segment));
		segment.paddr -= reloc;
		if (segment.type != 1 || MDT_HASH(segment.flags) || segment.memory_size == 0) {
			continue;
		}
		if (segment.paddr < DADA_DTB_MEMORY ||
		    (uint64_t)segment.paddr + segment.memory_size > (uint64_t)DADA_DTB_MEMORY + DADA_DTB_MEMORY_SIZE) {
			printf("adsp: %u: the companion's segment %u (%#x, %#x bytes) is not within its memory\n", step, i,
			    segment.paddr, segment.memory_size);
			goto fail;
		}
		highest = MAX(highest, segment.paddr + segment.memory_size);
	}
	if (highest == 0) {
		goto fail;
	}
	{
		uint64_t dtb_hdr_phys = 0, low = 0;

		if (PE_parse_boot_argn("lowdma", &low, sizeof(low)) && low != 0 && low + 0x110000ULL <= 0x100000000ULL) {
			vm_offset_t io_page;
			dtb_hdr_phys = low + 0x104000ULL;
			io_page = ml_io_map_unmappable(dtb_hdr_phys, PAGE_SIZE, VM_WIMG_WCOMB);
			for (uint32_t off = 0; off < PAGE_SIZE; off += 8) {
				*(volatile uint64_t *)(io_page + off) = 0;
			}
			for (uint32_t off = 0; off < size; off += 8) {
				uint64_t w = 0;
				for (unsigned b = 0; b < 8 && off + b < size; b++) {
					w |= (uint64_t)header[off + b] << (8 * b);
				}
				*(volatile uint64_t *)(io_page + off) = w;
			}
			__builtin_arm_dsb(0xf);
		} else {
			if (kmem_alloc(kernel_map, &page, PAGE_SIZE, KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
				goto fail;
			}
			memcpy((void *)page, header, size);
			for (vm_offset_t line = page; line < page + PAGE_SIZE; line += 64) {
				__asm__ volatile ("dc civac, %0" : : "r" (line));
			}
			dtb_hdr_phys = kvtophys(page);
		}
		settle();
		result = scm("to take the companion's header", SCM_PAS_INIT_IMAGE, SCM_VALUE_AND_BUFFER, PAS_ADSP_DTB, dtb_hdr_phys, 0,
		    &answer);
	}
	if (result != 0 || answer != 0) {
		printf("adsp: %u: TRUSTZONE DOES NOT TAKE THE COMPANION'S HEADER: %d, %#llx\n", step, result, answer);
		goto fail;
	}
	result = scm("where the companion will be", SCM_PAS_MEM_SETUP, SCM_THREE_VALUES, PAS_ADSP_DTB, DADA_DTB_MEMORY,
	    ((highest + 0xfff) & ~0xfffu) - DADA_DTB_MEMORY, &answer);
	if (result != 0 || answer != 0) {
		printf("adsp: %u: TRUSTZONE DOES NOT TAKE THE COMPANION'S PLACE: %d, %#llx\n", step, result, answer);
		goto fail;
	}
	memory = (volatile uint64_t *)ml_io_map_unmappable(DADA_DTB_MEMORY, DADA_DTB_MEMORY_SIZE, VM_WIMG_WCOMB);
	for (uint32_t i = 0; i < count; i++) {
		const uint8_t *file = NULL;
		uint64_t file_size = 0;
		bool file_ours = false;
		char name[24];

		memcpy(&segment, header + 52 + 32 * i, sizeof(segment));
		segment.paddr -= reloc;
		if (segment.type != 1 || MDT_HASH(segment.flags) || segment.memory_size == 0) {
			continue;
		}
		if (segment.file_size != 0) {
			snprintf(name, sizeof(name), "adsp_dtb.b%02u", i);
			file = dtb_file(name, &file_size, &file_ours);
			if (file == NULL || file_size != segment.file_size) {
				printf("adsp: %u: fw/%s is missing or not %u bytes\n", step, name, segment.file_size);
				if (file != NULL && file_ours) {
					{ void *gone = (void *)(uintptr_t)file; kfree_data(gone, file_size); }
				}
				ml_io_unmap((vm_offset_t)memory, DADA_DTB_MEMORY_SIZE);
				goto fail;
			}
		}
		for (uint32_t at = 0; at < segment.memory_size; at += 8) {
			uint64_t word = 0;

			for (unsigned b = 0; b < 8 && at + b < segment.file_size; b++) {
				word |= (uint64_t)file[at + b] << (8 * b);
			}
			memory[(segment.paddr - DADA_DTB_MEMORY + at) / 8] = word;
		}
		if (file != NULL && file_ours) {
			{ void *gone = (void *)(uintptr_t)file; kfree_data(gone, file_size); }
		}
	}
	settle();
	ml_io_unmap((vm_offset_t)memory, DADA_DTB_MEMORY_SIZE);
	if (page != 0) {
		kmem_free(kernel_map, page, PAGE_SIZE);
	}
	if (ours) {
		{ void *gone = (void *)(uintptr_t)header; kfree_data(gone, size); }
	}
	printf("adsp: %u: the companion (adsp_dtb, image 0x24) is in its memory at %#x and TrustZone has its header\n", step,
	    DADA_DTB_MEMORY);
	return true;
fail:
	if (page != 0) {
		kmem_free(kernel_map, page, PAGE_SIZE);
	}
	if (ours) {
		{ void *gone = (void *)(uintptr_t)header; kfree_data(gone, size); }
	}
	return false;
}

/* ---- step 6: our SMP2P item ------------------------------------------------------------------------ */

static struct block smem_lock = { "shared memory's lock", 0x01f43000, 0x1000 };
#define LOCK_OWNER              0x000
#define LOCK_US                 1u

/*
 * Our item made in the partition, as Linux's qcom_smem_alloc_private() makes one (redwood_wifi.c: our_item_make()):
 * an SMP2P item (our_item_make_as()), or any other of so many bytes (the modem's GLINK items, at the end of the file).
 */
static bool
our_item_alloc(uint32_t partition, uint32_t item, uint32_t bytes)
{
	struct smem_partition header;
	struct smem_entry entry;
	const uint32_t item_size = (bytes + 7) & ~7u, need_bytes = sizeof(entry) + item_size;
	uint32_t owner = ~0u, at;
	bool made = false;

	lck_mtx_lock(&redwood_smem_alloc_lock);         /* (the Wi-Fi's start allocates under the same hardware lock) */
	need(&smem_lock);
	printf("adsp: %u: about to take the lock (%#x), write an entry for item %u with %u bytes behind it at the partition's mark, "
	    "move the mark by %u, and release the lock\n", step, smem_lock.phys + LOCK_OWNER, item, item_size, need_bytes);
	snprintf(last_write, sizeof(last_write), "step %u took the shared memory's lock", step);
	for (uint32_t ms = 0; ms <= 1000; ms++) {
		wr(smem_lock.base + LOCK_OWNER, LOCK_US);
		owner = rd(smem_lock.base + LOCK_OWNER);
		if (owner == LOCK_US) {
			break;
		}
		sleep_ms(1);
	}
	if (owner != LOCK_US) {
		printf("adsp: %u: THE LOCK IS HELD BY PROCESSOR %u AND STAYS SO FOR A SECOND: nothing is written\n", step, owner);
		lck_mtx_unlock(&redwood_smem_alloc_lock);
		return false;
	}
	if (!smem_peek(partition, &header, sizeof(header)) || header.free_uncached > header.free_cached ||
	    header.free_cached > header.size) {
		printf("adsp: %u: the partition's marks make no sense: nothing is written\n", step);
		goto out;
	}
	for (at = sizeof(header); at < header.free_uncached;) {
		if (!smem_peek(partition + at, &entry, sizeof(entry)) || entry.canary != SMEM_CANARY || entry.item == item ||
		    entry.size > header.size) {
			break;
		}
		at += sizeof(entry) + entry.padding_header + entry.size;
	}
	if (at != header.free_uncached) {
		printf("adsp: %u: the partition's entries do not end at its mark (+%#x, the mark is +%#x), or the item has appeared: "
		    "nothing is written\n", step, at, header.free_uncached);
		goto out;
	}
	if (at + need_bytes > header.free_cached) {
		printf("adsp: %u: no room: %u bytes wanted, %u free: nothing is written\n", step, need_bytes, header.free_cached - at);
		goto out;
	}
	smem_poke(partition + at, SMEM_CANARY | item << 16);
	smem_poke(partition + at + 4, item_size);
	smem_poke(partition + at + 8, item_size - bytes);
	smem_poke(partition + at + 12, 0);
	settle();
	smem_poke(partition + __offsetof(struct smem_partition, free_uncached), at + need_bytes);
	settle();
	made = true;
out:
	wr(smem_lock.base + LOCK_OWNER, 0);
	printf("adsp: %u: the lock is released (it reads %u)\n", step, rd(smem_lock.base + LOCK_OWNER));
	lck_mtx_unlock(&redwood_smem_alloc_lock);
	return made;
}

static bool
our_item_make_as(uint32_t partition, uint32_t item)
{
	return our_item_alloc(partition, item, (uint32_t)sizeof(struct smp2p));
}

static bool
our_item_make(uint32_t partition)
{
	return our_item_make_as(partition, ITEM_SMP2P_OURS);
}

static void glink_reset(void);

static bool
step_our_item(void)
{
	struct smem_partition header;
	struct smp2p ours;
	uint32_t cacheline = 0, size = 0, partition, name[4] = { 0 };

	announce("look for an SMP2P item of ours (429) in our partition with the audio DSP, make it if there is none, and fill it in");
	partition = smem_partition(SMEM_US, SMEM_ADSP, &cacheline, &size);
	if (partition == 0 || !smem_peek(partition, &header, sizeof(header))) {
		printf("adsp: %u: there is no such partition\n", step);
		return false;
	}
	our_item = our_item_find();
	if (our_item != 0) {
		printf("adsp: %u: item %u is there, at %#lx: a kernel before this one made it, and it is used again\n", step,
		    ITEM_SMP2P_OURS, SMEM_PHYS + our_item);
	} else {
		if (!our_item_make(partition)) {
			return false;
		}
		our_item = our_item_find();
		if (our_item == 0) {
			printf("adsp: %u: THE ITEM IS NOT FOUND where it was just made\n", step);
			return false;
		}
		printf("adsp: %u: item %u made, at %#lx\n", step, ITEM_SMP2P_OURS, SMEM_PHYS + our_item);
	}
	/* zeroes; from processor 0 to 2, room for 16 entries, "master-kernel" at zero, feature bit 0; last the version */
	snprintf(last_write, sizeof(last_write), "step %u filled in our SMP2P item", step);
	for (uint32_t at = 0; at < sizeof(ours); at += 4) {
		smem_poke(our_item + at, 0);
	}
	settle();
	smem_poke(our_item, SMP2P_MAGIC);
	smem_poke(our_item + SMP2P_AT_PROCESSORS, SMEM_US | SMEM_ADSP << 16);
	strlcpy((char *)name, OUR_ENTRY_STOP, sizeof(name));
	for (uint32_t word = 0; word < 4; word++) {
		smem_poke(our_item + SMP2P_AT_NAME(0) + 4 * word, name[word]);
	}
	smem_poke(our_item + SMP2P_AT_COUNTS, 16 | 1u << 16);
	smem_poke(our_item + SMP2P_AT_VERSION, SMP2P_RESTART_ACKS << 8);
	settle();
	smem_poke(our_item + SMP2P_AT_VERSION, SMP2P_RESTART_ACKS << 8 | SMP2P_VERSION);
	settle();
	smp2p_agreed = smp2p_restart_acks = smp2p_restart_acked = false;
	need(&ipcc);
	wr(ipcc.base + IPCC_SEND, IPCC_LPASS << 16 | IPCC_SMP2P);
	if (!smem_peek(our_item, &ours, sizeof(ours)) || ours.magic != SMP2P_MAGIC || smp2p_entry(&ours, OUR_ENTRY_STOP) < 0) {
		printf("adsp: %u: OUR ITEM DOES NOT READ BACK AS WRITTEN\n", step);
		return false;
	}
	show_words("our item reads back", &ours);
	glink_reset();
	return true;
}

/* ---- step 7: the DSP, started ---------------------------------------------------------------------- */

/*
 * Android's kernel (this phone, dmesg): the image loaded at 8.92 s, "brought out of reset" at
 * 9.10, "error ready" 40 ms later; the audio services' protection domain up at 9.39.
 * Here (runs 085341 and later): the DSP's SMP2P item appears 17 ms after TrustZone returns, with
 * a ring of its SMP2P and GLINK doorbells; at 41 ms "slave-kernel" says 6, up and asking for its
 * own power, and our request for the rails is given back; at 2.2 s it adds "sleepstate_see".
 * Asked to stop, it acknowledges within 25 ms (0x10e), and it starts again in the same session.
 */
static bool
step_start(void)
{
	struct smp2p words, last;
	uint64_t answer = ~0ull, started, now, ready_at = 0, limit;
	uint32_t state = 0, rang, changes = 0, wait_seconds = 10;
	int32_t result;
	bool have, spoke = false, handed_over = false;

	if (!image_written) {
		printf("adsp: %u: the image is not in place\n", step);
		return false;
	}
	PE_parse_boot_argn("adsp_wait", &wait_seconds, sizeof(wait_seconds));
	bzero(&last, sizeof(last));
	have = dsp_words(&last);
	announce("listen for the audio DSP's doorbells, ask RPMh for its rails, tell the always-on processor that its image is "
	    "loaded, and ask TrustZone to authenticate the image and let the DSP out of reset");
	need(&ipcc);
	for (unsigned i = 0; i < 8 && (rang = rd(ipcc.base + IPCC_RECEIVED)) != IPCC_NOBODY && rang >> 16 == IPCC_LPASS; i++) {
		put(&ipcc, "heard", IPCC_CLEAR, rang);
	}
	put(&ipcc, "listened for", IPCC_ENABLE, IPCC_LPASS << 16 | IPCC_SMP2P);
	put(&ipcc, "listened for", IPCC_ENABLE, IPCC_LPASS << 16 | IPCC_GLINK);
	bzero(&doorbell, sizeof(doorbell));
	lck_mtx_lock(&dsp_lock);
	if (!rails(384)) {
		lck_mtx_unlock(&dsp_lock);
		return false;
	}
	rails_asked = true;
	if (!mailbox_send("{class: image, res: load_state, name: adsp, val: on}")) {
		rails(0);
		rails_asked = false;
		lck_mtx_unlock(&dsp_lock);
		return false;
	}
	if (dada) {
		result = scm("to authenticate the companion and start it", SCM_PAS_AUTH_AND_RESET, SCM_ONE_VALUE, PAS_ADSP_DTB, 0,
		    0, &answer);
		printf("adsp: %u: the companion (image 0x24): %d, %#llx\n", step, result, answer);
		dtb_started = result == 0 && answer == 0;
	}
	result = scm("to authenticate the audio DSP's image and start it", SCM_PAS_AUTH_AND_RESET, SCM_ONE_VALUE, PAS_ADSP, 0, 0,
	    &answer);
	doorbell.since = started = now_us();
	image_written = false;
	if (result != 0 || answer != 0) {
		printf("adsp: %u: TRUSTZONE DOES NOT START THE AUDIO DSP: the call returns %d, its answer is %#llx\n", step, result,
		    answer);
		mailbox_send("{class: image, res: load_state, name: adsp, val: off}");
		rails(0);
		rails_asked = false;
		lck_mtx_unlock(&dsp_lock);
		return false;
	}
	dsp_started = true;
	lck_mtx_unlock(&dsp_lock);
	printf("adsp: %u: TRUSTZONE HAS AUTHENTICATED THE IMAGE AND LET THE AUDIO DSP OUT OF RESET; watching for %u s\n", step,
	    wait_seconds);
	limit = started + wait_seconds * 1000000ull;
	for (;;) {
		now = now_us();
		if (now >= limit || !dsp_started) {
			break;
		}
		doorbells();
		spoke = spoke || doorbell.glink + doorbell.smp2p != 0;
		if (dsp_words(&words) && (!have || memcmp(&words, &last, sizeof(words)) != 0)) {
			char when[64];

			snprintf(when, sizeof(when), "+%llu.%03llu ms: the DSP's item %s", (now - started) / 1000, (now - started) % 1000,
			    have ? "changes" : "APPEARS");
			if (changes++ < 40) {
				show_words(when, &words);
			}
			last = words;
			have = spoke = true;
			dsp_listen(&words);
			state = dsp_state(&words);
			if ((state & DSP_READY) && ready_at == 0) {
				ready_at = now;
				limit = now + 3000000ull;
				printf("adsp: %u: THE AUDIO DSP SAYS IT IS UP: \"slave-kernel\" says %#x, %llu.%03llu ms after TrustZone started "
				    "it\n", step, state, (now - started) / 1000, (now - started) % 1000);
			}
			if ((state & DSP_HANDOVER) && !handed_over) {
				handed_over = true;
				printf("adsp: %u: the DSP says it has asked for its own power (bit 2), %llu.%03llu ms after the start: ours is "
				    "given back\n", step, (now - started) / 1000, (now - started) % 1000);
				lck_mtx_lock(&dsp_lock);
				if (rails_asked) {
					rails(0);
					rails_asked = false;
				}
				lck_mtx_unlock(&dsp_lock);
			}
			if (state & DSP_FATAL) {
				printf("adsp: %u: THE AUDIO DSP SAYS IT HAS GIVEN UP\n", step);
				show_crash_reason();
				break;
			}
		}
		sleep_us(200);
	}
	printf("adsp: %u: the watch is over after %llu ms; its doorbells heard: GLINK %u, SMP2P %u\n", step,
	    (now_us() - started) / 1000, doorbell.glink, doorbell.smp2p);
	if (ready_at == 0 || (state & DSP_FATAL)) {
		show_partition();
		if (our_item != 0 && smem_peek(our_item, &words, sizeof(words))) {
			show_words("our item (429) now", &words);
		}
		/* (what is at the bottom of our partition, entry by entry, on bring-up failure) */
		uint32_t cacheline = 0, size = 0, partition = smem_partition(SMEM_US, SMEM_ADSP, &cacheline, &size);
		struct smem_partition header;
		struct smem_entry entry;

		if (partition != 0 && smem_peek(partition, &header, sizeof(header))) {
			printf("adsp: %u: the partition's header: hosts %u and %u, size %#x, free from the bottom at +%#x, from the top at "
			    "+%#x; the table's line size %u\n", step, header.host0, header.host1, header.size, header.free_uncached,
			    header.free_cached, cacheline);
			for (uint32_t at = sizeof(header), n = 0; at + sizeof(entry) <= header.size && n < 8; n++) {
				smem_peek(partition + at, &entry, sizeof(entry));
				printf("adsp: %u:   +%#x: canary %#x item %u size %u padding %u/%u\n", step, at, entry.canary, entry.item,
				    entry.size, entry.padding_data, entry.padding_header);
				if (entry.canary != SMEM_CANARY) {
					break;
				}
				at += sizeof(entry) + entry.padding_header + entry.size;
			}
		}
	}
	if (state & DSP_FATAL) {
		return false;
	}
	if (ready_at == 0) {
		printf("adsp: %u: %s\n", step, spoke ? "THE AUDIO DSP RUNS BUT HAS NOT SAID \"UP\"" : "NOT A WORD FROM THE AUDIO DSP");
		show_crash_reason();
	}
	return ready_at != 0;
}

/* ---- GLINK (redwood_wifi.c; items 478 to 480 of our partition with the audio DSP) ------------------- */

#define ITEM_GLINK_DESCRIPTOR   478
#define ITEM_GLINK_OUR_QUEUE    479
#define ITEM_GLINK_THEIR_QUEUE  480
#define GLINK_OUR_TAIL          0
#define GLINK_OUR_HEAD          4
#define GLINK_THEIR_TAIL        8
#define GLINK_THEIR_HEAD        12
#define GLINK_RESERVE           16

enum {
	GLINK_VERSION = 0, GLINK_VERSION_ACK = 1, GLINK_OPEN = 2, GLINK_CLOSE = 3, GLINK_OPEN_ACK = 4, GLINK_INTENT = 5,
	GLINK_DONE = 6, GLINK_INTENT_REQUEST = 7, GLINK_INTENT_REQUEST_ACK = 8, GLINK_DATA = 9, GLINK_CLOSE_ACK = 11,
	GLINK_DATA_MORE = 12, GLINK_READ_NOTIFY = 13, GLINK_DONE_REUSE = 14, GLINK_SIGNALS = 15,
};
#define GLINK_VERSION_1         1
#define GLINK_INTENT_REUSE      1u

struct glink_message {
	uint16_t command, param1;
	uint32_t param2;
};
struct glink_packet {
	struct glink_packet *next;
	uint32_t length;
	uint8_t data[];
};

/*
 * The channels we answer when the DSP opens them, each with our number for it and the intents
 * we give it when it is open both ways (how many buffers of which size the DSP may send into):
 * IPCRTR, which carries QRTR (dt: qcom,intents of qcom,adsp_qrtr), and apr_audio_svc, which
 * carries APR, the audio services' own protocol (below; Android's apr_tal_rpmsg.c asks for no
 * particular intents: what the DSP sends there is a few hundred bytes, up to a few kilobytes).
 */
enum { CHANNEL_QRTR, CHANNEL_APR, CHANNEL_PMIC, CHANNEL_FASTRPC, CHANNELS };

struct glink_channel {
	const char *name;
	uint32_t ours;                          /* our number for it */
	struct {
		uint32_t size, count;
	} intents[3];
	uint32_t theirs;                        /* the DSP's number for it; 0: it has not opened it */
	bool asked, acknowledged, open;         /* our open sent; acknowledged; both ways done and our intents told */
	bool request_answered, request_granted; /* our last request for an intent */
	struct {
		uint32_t id, size;
		bool there, in_use;
	} their_intents[64];                    /* what we may send into */
	struct {
		uint32_t size, fill;
		uint8_t *data;
	} our_intents[24];                      /* what the DSP may send into; an intent's number is its place here + 1 */
	uint32_t our_intent_count;
	struct glink_packet *first, *last;      /* received, in order */
};

/*
 * An edge: GLINK with one processor, over its own three items in the partition of the two of us
 * and its own IPCC doorbell. The audio DSP's (glink) is the first; the modem's (glink_mpss, with
 * dadampss=1, at the end of the file) the second. The functions below take the edge they speak on,
 * and each edge has its lock, held by whoever pumps or sends on it.
 */
static LCK_MTX_DECLARE(glink_lock, &adsp_lock_group);
struct glink_edge {
	const char *who, *peer;                 /* for the log: "adsp" and "DSP", "mpss" and "modem" */
	lck_mtx_t *lock;
	uint16_t host;                          /* the other processor's number in shared memory (2, 1) */
	uint32_t ipcc_client;                   /* its doorbell's client (3, 2), signal IPCC_GLINK */
	uint32_t descriptor, ours, ours_size, theirs, theirs_size;
	bool up, broken;
	uint32_t features;
	bool agreed;
	struct glink_channel channel[CHANNELS];
	uint32_t said, heard, trace;
	char others[4][33];                     /* the channels the DSP opens that nobody here speaks (for the log) */
};
static struct glink_edge glink = {
	.who = "adsp", .peer = "DSP", .lock = &glink_lock, .host = SMEM_ADSP, .ipcc_client = IPCC_LPASS,
	.channel = {
		[CHANNEL_QRTR] = { .name = "IPCRTR", .ours = 1, .intents = { { 0x800, 5 }, { 0x2000, 3 }, { 0x4400, 2 } } },
		[CHANNEL_APR] = { .name = "apr_audio_svc", .ours = 2, .intents = { { 0x200, 8 }, { 0x1000, 4 }, { 0x2000, 2 } } },
		/* the battery manager's (battmgr below): answers of a few dozen bytes, a name of 128 */
		[CHANNEL_PMIC] = { .name = "PMIC_RTR_ADSP_APPS", .ours = 3, .intents = { { 0x200, 6 }, { 0x1000, 2 }, { 0, 0 } } },
		/* FastRPC (sensorspd reverse-RPC registry loader): 16-byte invoke responses */
		[CHANNEL_FASTRPC] = { .name = "fastrpcglink-apps-dsp", .ours = 4, .intents = { { 0x100, 16 }, { 0, 0 }, { 0, 0 } } },
	},
};

static volatile bool link_wanted, link_runs;
static int link_wait_ev;
static volatile uint32_t link_kick_gen;
static volatile uint32_t link_only_play_done;
static volatile uint32_t link_idle_loops_atomic;
static volatile uint32_t apr_sync_waiters;

static void
adsp_link_wake(bool reset_play_only)
{
	if (reset_play_only) {
		__atomic_store_n(&link_only_play_done, 0u, __ATOMIC_RELEASE);
	}
	__atomic_add_fetch(&link_kick_gen, 1u, __ATOMIC_RELEASE);
	if (!leaving && link_runs) {
		thread_wakeup((event_t)&link_wait_ev);
	}
}

void redwood_adsp_panel_wake(void);
void
redwood_adsp_panel_wake(void)
{
	adsp_link_wake(false);
}

/* ---- Pure v26 ADSP deep dark link cadence & coalescing leeway (host-testable, FP_ARITH=0) ---- */
#define ADSP_DARK_IDLE_DEFAULT_MS 200u
#define ADSP_DARK_IDLE_MIN_MS     50u
#define ADSP_DARK_IDLE_MAX_MS     500u

static inline uint32_t
redwood_adsp_link_wait_us_v26(uint32_t base_us, unsigned idle_loops, bool dark,
    uint32_t sync_waiters, bool only_play_done, uint32_t deep_ms)
{
	if (dark && sync_waiters == 0u && !only_play_done && idle_loops >= 100u && base_us == 50000u) {
		uint32_t ms = deep_ms;
		if (ms < ADSP_DARK_IDLE_MIN_MS) {
			ms = ADSP_DARK_IDLE_MIN_MS;
		} else if (ms > ADSP_DARK_IDLE_MAX_MS) {
			ms = ADSP_DARK_IDLE_MAX_MS;
		}
		return ms * 1000u;
	}
	return base_us;
}

static inline uint32_t
adsp_link_dark_leeway_us(uint32_t wait_us, bool dark, bool coalesce)
{
	if (!dark || !coalesce || wait_us < 50000u) {
		return 0u;
	}
	uint32_t lw = wait_us / 4u;
	return (lw > 50000u) ? 50000u : lw;
}
/* ---- End pure v26 ADSP deep dark link cadence & coalescing leeway ---- */

static void
adsp_link_sleep_us(uint32_t wait_us, uint32_t seen_gen, uint32_t leeway_us)
{
	if (leaving) {
		delay(wait_us);
		return;
	}
	if (leeway_us != 0u) {
		uint64_t deadline = 0, leeway_abs = 0;
		clock_interval_to_deadline(wait_us, NSEC_PER_USEC, &deadline);
		nanoseconds_to_absolutetime((uint64_t)leeway_us * NSEC_PER_USEC, &leeway_abs);
		assert_wait_deadline_with_leeway((event_t)&link_wait_ev, THREAD_INTERRUPTIBLE,
		    TIMEOUT_URGENCY_SYS_BACKGROUND | TIMEOUT_URGENCY_LEEWAY, deadline, leeway_abs);
	} else {
		assert_wait_timeout((event_t)&link_wait_ev, THREAD_INTERRUPTIBLE, wait_us, NSEC_PER_USEC);
	}
	if (!link_wanted || __atomic_load_n(&link_kick_gen, __ATOMIC_ACQUIRE) != seen_gen) {
		clear_wait(current_thread(), THREAD_AWAKENED);
		return;
	}
	(void)thread_block(THREAD_CONTINUE_NULL);
}

static struct glink_channel *
glink_theirs(struct glink_edge *g, uint32_t theirs)
{
	for (unsigned c = 0; c < CHANNELS; c++) {
		if (g->channel[c].theirs != 0 && g->channel[c].theirs == theirs) {
			return &g->channel[c];
		}
	}
	return NULL;
}

static bool
glink_find(void)
{
	uint32_t size = 0;

	glink.descriptor = smem_item(ITEM_GLINK_DESCRIPTOR, &size);
	if (glink.descriptor == 0 || size != 32) {
		return false;
	}
	glink.ours = smem_item(ITEM_GLINK_OUR_QUEUE, &glink.ours_size);
	glink.theirs = smem_item(ITEM_GLINK_THEIR_QUEUE, &glink.theirs_size);
	return glink.ours != 0 && glink.theirs != 0 && glink.ours_size >= 1024 && glink.theirs_size >= 1024 &&
	       !(glink.ours_size & 7) && !(glink.theirs_size & 7);
}

static void
glink_reset(void)
{
	uint32_t size = 0, descriptor = smem_item(ITEM_GLINK_DESCRIPTOR, &size);

	if (descriptor == 0 || size != 32) {
		printf("adsp: %u: GLINK's descriptor (item %u) is not there: nothing to reset\n", step, ITEM_GLINK_DESCRIPTOR);
		return;
	}
	printf("adsp: %u: GLINK's descriptor at %#lx: our queue read to %#x and written to %#x, the DSP's read to %#x and written "
	    "to %#x\n", step, SMEM_PHYS + descriptor, smem_word(descriptor + GLINK_OUR_TAIL), smem_word(descriptor + GLINK_OUR_HEAD),
	    smem_word(descriptor + GLINK_THEIR_TAIL), smem_word(descriptor + GLINK_THEIR_HEAD));
	if (smem_word(descriptor + GLINK_OUR_HEAD) != 0 || smem_word(descriptor + GLINK_THEIR_TAIL) != 0) {
		printf("adsp: %u: about to write our two marks there (+4, +8): 0\n", step);
		smem_poke(descriptor + GLINK_OUR_HEAD, 0);
		smem_poke(descriptor + GLINK_THEIR_TAIL, 0);
		settle();
	}
}

static uint32_t
glink_waiting(struct glink_edge *g)
{
	uint32_t head = smem_word(g->descriptor + GLINK_THEIR_HEAD), tail = smem_word(g->descriptor + GLINK_THEIR_TAIL);

	if (head >= g->theirs_size || tail >= g->theirs_size) {
		return 0;
	}
	return head >= tail ? head - tail : g->theirs_size - tail + head;
}

static void
glink_peek(struct glink_edge *g, void *to, uint32_t offset, uint32_t count)
{
	uint32_t at = (smem_word(g->descriptor + GLINK_THEIR_TAIL) + offset) % g->theirs_size;

	for (uint32_t i = 0; i < count; i++) {
		((uint8_t *)to)[i] = smem[g->theirs + (at + i) % g->theirs_size];
	}
}

static void
glink_advance(struct glink_edge *g, uint32_t count)
{
	smem_poke(g->descriptor + GLINK_THEIR_TAIL, (smem_word(g->descriptor + GLINK_THEIR_TAIL) + count) % g->theirs_size);
}

static uint32_t
glink_room(struct glink_edge *g)
{
	uint32_t head = smem_word(g->descriptor + GLINK_OUR_HEAD), tail = smem_word(g->descriptor + GLINK_OUR_TAIL), room;

	if (head >= g->ours_size || tail >= g->ours_size) {
		return 0;
	}
	room = tail <= head ? g->ours_size - head + tail : tail - head;
	return room < GLINK_RESERVE ? 0 : room - GLINK_RESERVE;
}

static bool
glink_put(struct glink_edge *g, const void *first, uint32_t first_length, const void *second, uint32_t second_length)
{
	volatile uint8_t *queue = (volatile uint8_t *)(uintptr_t)smem + g->ours;
	uint32_t head = smem_word(g->descriptor + GLINK_OUR_HEAD), length = first_length + second_length;
	uint32_t padded = (length + 7) & ~7u;

	if (!g->up || glink_room(g) < padded) {
		return false;
	}
	for (uint32_t i = 0; i < padded; i++) {
		queue[(head + i) % g->ours_size] = i < first_length ? ((const uint8_t *)first)[i] :
		    i < length ? ((const uint8_t *)second)[i - first_length] : 0;
	}
	settle();
	smem_poke(g->descriptor + GLINK_OUR_HEAD, (head + padded) % g->ours_size);
	settle();
	wr(ipcc.base + IPCC_SEND, g->ipcc_client << 16 | IPCC_GLINK);
	g->said++;
	return true;
}

static const char *
glink_name(unsigned command)
{
	static const char *const names[] = {
		"version", "version-ack", "open", "close", "open-ack", "intent", "done", "intent-request", "intent-request-ack",
		"data", "10", "close-ack", "data-more", "read-notify", "done-reuse", "signals"
	};

	return command < sizeof(names) / sizeof(names[0]) ? names[command] : "?";
}

static void
glink_say(struct glink_edge *g, unsigned command, uint32_t param1, uint32_t param2, const void *more, uint32_t more_length)
{
	struct glink_message message = { .command = (uint16_t)command, .param1 = (uint16_t)param1, .param2 = param2 };
	bool sent = glink_put(g, &message, sizeof(message), more, more_length);

	if (g->trace > 0 || !sent) {
		g->trace -= g->trace > 0;
		printf("%s: glink: > %s %u %#x%s\n", g->who, glink_name(command), param1, param2, sent ? "" : ": NO ROOM IN OUR QUEUE, not sent");
	}
}

static bool
glink_offer(struct glink_edge *g, struct glink_channel *channel, uint32_t size)
{
	uint32_t words[2] = { size, channel->our_intent_count + 1 }, i = channel->our_intent_count;

	if (i >= sizeof(channel->our_intents) / sizeof(channel->our_intents[0]) || size == 0 || size > 0x10000) {
		return false;
	}
	if (channel->our_intents[i].data == NULL || channel->our_intents[i].size != size) {
		channel->our_intents[i].data = kalloc_data(size, Z_WAITOK | Z_ZERO);
	}
	if (channel->our_intents[i].data == NULL) {
		return false;
	}
	channel->our_intents[i].size = size;
	channel->our_intents[i].fill = 0;
	channel->our_intent_count++;
	glink_say(g, GLINK_INTENT, channel->ours, 1, words, sizeof(words));
	return true;
}

/* Everything the DSP has put into its queue, taken out and acted on (Linux's qcom_glink_native_rx()). With glink_lock held. */
static void
glink_pump(struct glink_edge *g)
{
	struct glink_message message;
	struct glink_channel *channel;
	uint32_t words[4];
	char name[33];

	while (g->up && !g->broken) {
		uint32_t waiting = glink_waiting(g), length = sizeof(message);

		if (waiting < sizeof(message)) {
			return;
		}
		glink_peek(g, &message, 0, sizeof(message));
		if (message.command == GLINK_OPEN) {
			length += message.param2;
		} else if (message.command == GLINK_INTENT) {
			length += 8 * message.param2;
		} else if (message.command == GLINK_DATA || message.command == GLINK_DATA_MORE) {
			if (waiting < 16) {
				return;
			}
			glink_peek(g, words, 8, 8);
			length = 16 + words[0];
		}
		length = (length + 7) & ~7u;
		if (length > g->theirs_size - 8) {
			printf("%s: glink: A MESSAGE OF %u BYTES (%s %u %#x): not believed, and nothing more is read\n", g->who, length,
			    glink_name(message.command), message.param1, message.param2);
			g->broken = true;
			return;
		}
		if (waiting < length) {
			return;
		}
		g->heard++;
		if (g->trace > 0 && message.command != GLINK_DATA && message.command != GLINK_DATA_MORE &&
		    message.command != GLINK_INTENT && message.command != GLINK_DONE_REUSE) {
			g->trace--;
			printf("%s: glink: < %s %u %#x\n", g->who, glink_name(message.command), message.param1, message.param2);
		}
		switch (message.command) {
		case GLINK_VERSION:
			if (message.param1 == GLINK_VERSION_1) {
				g->features &= message.param2;
			}
			glink_advance(g, length);
			glink_say(g, GLINK_VERSION_ACK, GLINK_VERSION_1, g->features, NULL, 0);
			break;
		case GLINK_VERSION_ACK:
			glink_advance(g, length);
			if (message.param1 == GLINK_VERSION_1 && message.param2 == g->features) {
				g->agreed = true;
			} else if (message.param1 != 0) {
				g->features &= message.param2;
				glink_say(g, GLINK_VERSION, GLINK_VERSION_1, g->features, NULL, 0);
			}
			break;
		case GLINK_OPEN:
			bzero(name, sizeof(name));
			glink_peek(g, name, sizeof(message), message.param2 < sizeof(name) - 1 ? message.param2 : sizeof(name) - 1);
			glink_advance(g, length);
			channel = NULL;
			for (unsigned c = 0; c < CHANNELS; c++) {
				if (g->channel[c].name != NULL && strcmp(name, g->channel[c].name) == 0) {
					channel = &g->channel[c];
				}
			}
			if (channel == NULL) {
				printf("%s: glink: the %s opens \"%s\" as its channel %u: left unanswered, nobody here speaks it\n", g->who,
				    g->peer, name, message.param1);
				for (unsigned i = 0; i < 4; i++) {
					if (g->others[i][0] == 0) {
						strlcpy(g->others[i], name, sizeof(g->others[i]));
						break;
					}
				}
				break;
			}
			printf("%s: glink: the %s opens \"%s\" as its channel %u: acknowledged, and opened from our side as channel %u\n",
			    g->who, g->peer, name, message.param1, channel->ours);
			channel->theirs = message.param1;
			glink_say(g, GLINK_OPEN_ACK, channel->theirs, 0, NULL, 0);
			if (!channel->asked) {
				uint32_t size = (uint32_t)strlen(channel->name) + 1;

				bzero(name, sizeof(name));
				strlcpy(name, channel->name, sizeof(name));
				glink_say(g, GLINK_OPEN, channel->ours, size, name, (size + 7) & ~7u);
				channel->asked = true;
			}
			break;
		case GLINK_OPEN_ACK:
			glink_advance(g, length);
			for (unsigned c = 0; c < CHANNELS; c++) {
				if (g->channel[c].ours != 0 && message.param1 == g->channel[c].ours) {
					g->channel[c].acknowledged = true;
				}
			}
			break;
		case GLINK_INTENT:
			channel = glink_theirs(g, message.param1);
			for (uint32_t i = 0; channel != NULL && i < message.param2; i++) {
				glink_peek(g, words, 8 + 8 * i, 8);
				for (unsigned n = 0; n < sizeof(channel->their_intents) / sizeof(channel->their_intents[0]); n++) {
					if (!channel->their_intents[n].there || channel->their_intents[n].id == words[1]) {
						channel->their_intents[n].there = true;
						channel->their_intents[n].in_use = false;
						channel->their_intents[n].size = words[0];
						channel->their_intents[n].id = words[1];
						break;
					}
				}
			}
			glink_advance(g, length);
			break;
		case GLINK_DONE:
		case GLINK_DONE_REUSE:
			channel = glink_theirs(g, message.param1);
			for (unsigned n = 0; channel != NULL && n < sizeof(channel->their_intents) / sizeof(channel->their_intents[0]); n++) {
				if (channel->their_intents[n].there && channel->their_intents[n].id == message.param2) {
					channel->their_intents[n].in_use = false;
					channel->their_intents[n].there = message.command == GLINK_DONE_REUSE;
				}
			}
			glink_advance(g, length);
			break;
		case GLINK_INTENT_REQUEST:
			glink_advance(g, length);
			if ((channel = glink_theirs(g, message.param1)) != NULL) {
				bool granted = glink_offer(g, channel, message.param2);

				glink_say(g, GLINK_INTENT_REQUEST_ACK, channel->ours, granted, NULL, 0);
			}
			break;
		case GLINK_INTENT_REQUEST_ACK:
			glink_advance(g, length);
			for (unsigned c = 0; c < CHANNELS; c++) {
				if (message.param1 == g->channel[c].theirs || message.param1 == g->channel[c].ours) {
					g->channel[c].request_answered = true;
					g->channel[c].request_granted = message.param2 != 0;
				}
			}
			break;
		case GLINK_DATA:
		case GLINK_DATA_MORE: {
			uint32_t intent = message.param2 - 1;

			channel = glink_theirs(g, message.param1);
			if (channel == NULL || intent >= channel->our_intent_count ||
			    words[0] > channel->our_intents[intent].size - channel->our_intents[intent].fill) {
				printf("%s: glink: < data of %u bytes on channel %u for intent %u: NOT OURS OR TOO MUCH, dropped\n", g->who, words[0],
				    message.param1, message.param2);
				glink_advance(g, length);
				break;
			}
			glink_peek(g, channel->our_intents[intent].data + channel->our_intents[intent].fill, 16, words[0]);
			channel->our_intents[intent].fill += words[0];
			glink_advance(g, length);
			if (words[1] == 0) {
				struct glink_packet *packet = kalloc_data(sizeof(*packet) + channel->our_intents[intent].fill, Z_WAITOK);

				if (packet != NULL) {
					packet->next = NULL;
					packet->length = channel->our_intents[intent].fill;
					memcpy(packet->data, channel->our_intents[intent].data, packet->length);
					if (channel->last != NULL) {
						channel->last->next = packet;
					} else {
						channel->first = packet;
					}
					channel->last = packet;
				}
				channel->our_intents[intent].fill = 0;
				glink_say(g, GLINK_DONE_REUSE, channel->ours, message.param2, NULL, 0);
			}
			break;
		}
		case GLINK_READ_NOTIFY:
			glink_advance(g, length);
			wr(ipcc.base + IPCC_SEND, g->ipcc_client << 16 | IPCC_GLINK);
			break;
		case GLINK_CLOSE:
			glink_advance(g, length);
			glink_say(g, GLINK_CLOSE_ACK, message.param1, 0, NULL, 0);
			if ((channel = glink_theirs(g, message.param1)) != NULL) {
				printf("%s: glink: THE %s CLOSES \"%s\"\n", g->who, g->peer, channel->name);
				channel->open = false;
				channel->theirs = 0;
			}
			break;
		case GLINK_CLOSE_ACK:
		case GLINK_SIGNALS:
			glink_advance(g, length);
			break;
		default:
			printf("%s: glink: A MESSAGE THIS DOES NOT KNOW (%u, %u, %#x): nothing more is read\n", g->who, message.command,
			    message.param1, message.param2);
			g->broken = true;
			return;
		}
		for (unsigned c = 0; c < CHANNELS; c++) {
			channel = &g->channel[c];
			if (channel->theirs != 0 && channel->acknowledged && !channel->open) {
				channel->open = true;
				printf("%s: glink: THE CHANNEL \"%s\" IS OPEN both ways (ours %u, the %s's %u); telling the %s our intents\n",
				    g->who, channel->name, channel->ours, g->peer, channel->theirs, g->peer);
				for (unsigned i = 0; i < 3; i++) {
					for (unsigned n = 0; n < channel->intents[i].count; n++) {
						glink_offer(g, channel, channel->intents[i].size);
					}
				}
			}
		}
	}
}

/* One whole message to the DSP on a channel; waits up to five seconds for an intent of the DSP's that it fits. */
static int
glink_send(struct glink_edge *g, struct glink_channel *channel, const void *data, uint32_t length)
{
	struct {
		struct glink_message message;
		uint32_t size, left;
	} header = { { GLINK_DATA, (uint16_t)channel->ours, 0 }, length, 0 };
	bool asked = false, fits;
	int found = -1;

	lck_mtx_lock(g->lock);
	if (g->up && length + sizeof(header) + 8 > g->ours_size - GLINK_RESERVE) {
		lck_mtx_unlock(g->lock);
		return EMSGSIZE;
	}
	for (unsigned waited = 0;; waited++) {
		glink_pump(g);
		if (!g->up || !channel->open || g->broken) {
			lck_mtx_unlock(g->lock);
			return ENOTCONN;
		}
		found = -1;
		fits = false;
		for (unsigned n = 0; n < sizeof(channel->their_intents) / sizeof(channel->their_intents[0]); n++) {
			if (!channel->their_intents[n].there || channel->their_intents[n].size < length) {
				continue;
			}
			fits = true;
			if (!channel->their_intents[n].in_use &&
			    (found < 0 || channel->their_intents[n].size < channel->their_intents[found].size)) {
				found = (int)n;
			}
		}
		if (found >= 0 && glink_room(g) >= ((length + sizeof(header) + 7) & ~7u)) {
			break;
		}
		if (!fits && !asked) {
			channel->request_answered = false;
			glink_say(g, GLINK_INTENT_REQUEST, channel->ours, length, NULL, 0);
			asked = true;
		}
		/* refused: asked again (the audio DSP hands out small intents first and grants a larger one later) */
		if (!fits && asked && channel->request_answered && !channel->request_granted && waited % 20 == 0) {
			asked = false;
		}
		if (waited >= 5000) {
			lck_mtx_unlock(g->lock);
			return found < 0 ? ENOBUFS : EAGAIN;
		}
		lck_mtx_unlock(g->lock);
		sleep_ms(1);
		lck_mtx_lock(g->lock);
	}
	channel->their_intents[found].in_use = true;
	header.message.param2 = channel->their_intents[found].id;
	glink_put(g, &header, sizeof(header), data, length);
	lck_mtx_unlock(g->lock);
	if (g == &glink && link_runs) {
		bool is_play_write = false;

		if (dada && channel == &glink.channel[CHANNEL_APR] && length >= 24u) {
			uint32_t gpr_op = 0;

			memcpy(&gpr_op, (const uint8_t *)data + 20, sizeof(gpr_op));
			is_play_write = (gpr_op == 0x0400100au); /* DATA_CMD_WR_SH_MEM_EP_DATA_BUFFER_V2 */
		}
		if (!is_play_write) {
			adsp_link_wake(true);
		} else if (__atomic_load_n(&link_idle_loops_atomic, __ATOMIC_ACQUIRE) >= 50u ||
		    __atomic_load_n(&apr_sync_waiters, __ATOMIC_ACQUIRE) != 0u) {
			adsp_link_wake(false);
		}
	}
	return 0;
}

/* ---- QRTR: hello, and the services the DSP tells of (redwood_wifi.c, without ports of our own yet) ---- */

#define QRTR_US                 1u
#define QRTR_CONTROL            0xfffffffeu
enum { QRTR_DATA = 1, QRTR_HELLO = 2, QRTR_BYE = 3, QRTR_NEW_SERVER = 4, QRTR_DEL_SERVER = 5, QRTR_DEL_CLIENT = 6, QRTR_RESUME_TX = 7,
       QRTR_NEW_LOOKUP = 10, QRTR_DEL_LOOKUP = 11 };

struct qrtr_header {
	uint32_t version, type, from_node, from_port, confirm, size, to_node, to_port;
};
struct qrtr_control {
	uint32_t command;
	uint32_t words[4];
};

static struct {
	uint32_t service, instance, node, port;
	bool there;
} qrtr_servers[64];
static uint32_t qrtr_peer, qrtr_in, qrtr_out, qrtr_hellos, qrtr_lookups;
static LCK_MTX_DECLARE(qrtr_srv_lock, &adsp_lock_group);
typedef void (*redwood_adsp_qrtr_rx_t)(uint32_t from_node, uint32_t from_port, uint32_t to_port,
    const uint8_t *data, uint32_t length);
static uint32_t qrtr_rx_port;
static redwood_adsp_qrtr_rx_t qrtr_rx_cb;
typedef void (*redwood_adsp_fastrpc_rx_t)(const uint8_t *data, uint32_t length);
static redwood_adsp_fastrpc_rx_t fastrpc_rx_cb;

extern bool redwood_adsp_qrtr_find(uint32_t service, uint32_t *node_out, uint32_t *port_out);
extern int  redwood_adsp_qrtr_send(uint32_t from_port, uint32_t to_node, uint32_t to_port,
    const void *data, uint32_t length);
extern int  redwood_adsp_qrtr_del_client(uint32_t local_port);
extern void redwood_adsp_qrtr_set_rx(uint32_t local_port, redwood_adsp_qrtr_rx_t cb);

extern bool redwood_adsp_fastrpc_is_open(void);
extern int  redwood_adsp_fastrpc_send(const void *data, uint32_t length);
extern void redwood_adsp_fastrpc_set_rx(redwood_adsp_fastrpc_rx_t cb);

extern void redwood_sensors_adsp_up(void) __attribute__((weak));
extern void redwood_sensors_adsp_down(void) __attribute__((weak));
extern void redwood_sensors_quiesce(void) __attribute__((weak));
extern void redwood_sensors_service_event(bool arrived, uint32_t node, uint32_t port) __attribute__((weak));

/* a datagram from our node on an edge's IPCRTR (the audio DSP's: qrtr_out_packet(); the modem's: mpss_qrtr_out()) */
static int
qrtr_send_on(struct glink_edge *g, uint32_t type, uint32_t from_port, uint32_t to_node, uint32_t to_port, const void *data,
    uint32_t length)
{
	uint32_t padded = (length + 3) & ~3u;
	struct qrtr_header *packet;
	int error;

	packet = kalloc_data(sizeof(*packet) + padded, Z_WAITOK | Z_ZERO);
	if (packet == NULL) {
		return ENOMEM;
	}
	packet->version = 1;
	packet->type = type;
	packet->from_node = QRTR_US;
	packet->from_port = from_port;
	packet->size = length;
	packet->to_node = to_node;
	packet->to_port = to_port;
	memcpy(packet + 1, data, length);
	error = glink_send(g, &g->channel[CHANNEL_QRTR], packet, (uint32_t)sizeof(*packet) + padded);
	kfree_data(packet, sizeof(*packet) + padded);
	return error;
}

static int
qrtr_out_packet(uint32_t type, uint32_t from_port, uint32_t to_node, uint32_t to_port, const void *data, uint32_t length)
{
	int error = qrtr_send_on(&glink, type, from_port, to_node, to_port, data, length);

	qrtr_out += error == 0;
	return error;
}

bool
redwood_adsp_qrtr_find(uint32_t service, uint32_t *node_out, uint32_t *port_out)
{
	bool hit = false;

	lck_mtx_lock(&qrtr_srv_lock);
	for (unsigned i = 0; i < sizeof(qrtr_servers) / sizeof(qrtr_servers[0]); i++) {
		if (qrtr_servers[i].there && qrtr_servers[i].service == service) {
			if (node_out != NULL) {
				*node_out = qrtr_servers[i].node;
			}
			if (port_out != NULL) {
				*port_out = qrtr_servers[i].port;
			}
			hit = true;
			break;
		}
	}
	lck_mtx_unlock(&qrtr_srv_lock);
	return hit;
}

int
redwood_adsp_qrtr_send(uint32_t from_port, uint32_t to_node, uint32_t to_port, const void *data, uint32_t length)
{
	if (data == NULL || length == 0 || length > 4096) {
		return EINVAL;
	}
	if (!glink.up || !glink.channel[CHANNEL_QRTR].open) {
		return ENOTCONN;
	}
	return qrtr_out_packet(QRTR_DATA, from_port, to_node, to_port, data, length);
}

int
redwood_adsp_qrtr_del_client(uint32_t local_port)
{
	struct qrtr_control del = { .command = QRTR_DEL_CLIENT, .words = { QRTR_US, local_port } };

	if (!glink.up || !glink.channel[CHANNEL_QRTR].open || qrtr_peer == 0) {
		return ENOTCONN;
	}
	return qrtr_out_packet(QRTR_DEL_CLIENT, QRTR_CONTROL, qrtr_peer, QRTR_CONTROL, &del, sizeof(del));
}

/* Lock-free atomic registration so panic quiesce can detach safely with interrupts off. */
void
redwood_adsp_qrtr_set_rx(uint32_t local_port, redwood_adsp_qrtr_rx_t cb)
{
	if (cb == NULL) {
		__atomic_store_n(&qrtr_rx_cb, (redwood_adsp_qrtr_rx_t)NULL, __ATOMIC_RELEASE);
		__atomic_store_n(&qrtr_rx_port, 0u, __ATOMIC_RELEASE);
	} else {
		__atomic_store_n(&qrtr_rx_port, local_port, __ATOMIC_RELEASE);
		__atomic_store_n(&qrtr_rx_cb, cb, __ATOMIC_RELEASE);
	}
}

bool
redwood_adsp_fastrpc_is_open(void)
{
	return glink.up && glink.channel[CHANNEL_FASTRPC].open;
}

int
redwood_adsp_fastrpc_send(const void *data, uint32_t length)
{
	if (data == NULL || length == 0 || length > 256) {
		return EINVAL;
	}
	if (!glink.up || !glink.channel[CHANNEL_FASTRPC].open) {
		return ENOTCONN;
	}
	return glink_send(&glink, &glink.channel[CHANNEL_FASTRPC], data, length);
}

void
redwood_adsp_fastrpc_set_rx(redwood_adsp_fastrpc_rx_t cb)
{
	__atomic_store_n(&fastrpc_rx_cb, cb, __ATOMIC_RELEASE);
}

static void
qrtr_control(const struct qrtr_header *header, const struct qrtr_control *control)
{
	struct qrtr_control hello = { .command = QRTR_HELLO };
	int found = -1, error;

	switch (control->command) {
	case QRTR_HELLO:
		if (qrtr_hellos++ != 0) {
			break;
		}
		error = qrtr_out_packet(QRTR_HELLO, QRTR_CONTROL, header->from_node, QRTR_CONTROL, &hello, sizeof(hello));
		printf("adsp: qrtr: HELLO FROM NODE %u; ours to it: %s\n", header->from_node, error == 0 ? "SENT" : "NOT SENT");
		break;
	case QRTR_NEW_SERVER:
		lck_mtx_lock(&qrtr_srv_lock);
		for (unsigned i = 0; i < sizeof(qrtr_servers) / sizeof(qrtr_servers[0]); i++) {
			if (qrtr_servers[i].there && qrtr_servers[i].node == control->words[2] && qrtr_servers[i].port == control->words[3]) {
				found = (int)i;
				break;
			}
			if (!qrtr_servers[i].there && found < 0) {
				found = (int)i;
			}
		}
		if (found >= 0) {
			qrtr_servers[found].there = true;
			qrtr_servers[found].service = control->words[0];
			qrtr_servers[found].instance = control->words[1];
			qrtr_servers[found].node = control->words[2];
			qrtr_servers[found].port = control->words[3];
		}
		lck_mtx_unlock(&qrtr_srv_lock);
		if (control->words[0] == 400u && redwood_sensors_service_event != NULL) {
			redwood_sensors_service_event(true, control->words[2], control->words[3]);
		}
		break;
	case QRTR_DEL_SERVER:
		printf("adsp: qrtr: service %u at node %u port %u has gone\n", control->words[0], control->words[2], control->words[3]);
		lck_mtx_lock(&qrtr_srv_lock);
		for (unsigned i = 0; i < sizeof(qrtr_servers) / sizeof(qrtr_servers[0]); i++) {
			if (qrtr_servers[i].there && qrtr_servers[i].node == control->words[2] && qrtr_servers[i].port == control->words[3]) {
				qrtr_servers[i].there = false;
			}
		}
		lck_mtx_unlock(&qrtr_srv_lock);
		if (control->words[0] == 400u && redwood_sensors_service_event != NULL) {
			redwood_sensors_service_event(false, 0, 0);
		}
		break;
	case QRTR_NEW_LOOKUP:
		/* the DSP looks for a service of ours (a protection domain's locator, say): there are none yet */
		if (qrtr_lookups++ < 16) {
			printf("adsp: qrtr: the DSP looks for service %u (%#x), instance %u: nobody here offers it\n", control->words[0],
			    control->words[0], control->words[1]);
		}
		break;
	case QRTR_BYE:
		printf("adsp: qrtr: BYE from node %u\n", header->from_node);
		lck_mtx_lock(&qrtr_srv_lock);
		bzero(qrtr_servers, sizeof(qrtr_servers));
		lck_mtx_unlock(&qrtr_srv_lock);
		if (redwood_sensors_service_event != NULL) {
			redwood_sensors_service_event(false, 0, 0);
		}
		break;
	default:
		break;
	}
}

/* a datagram's header (version 1 or 3) read into the one shape; where its payload begins; false: none to believe */
static bool
qrtr_parse(const char *who, const uint8_t *data, uint32_t length, struct qrtr_header *into, uint32_t *payload)
{
	struct qrtr_header header;
	uint32_t at;

	if (length >= sizeof(header) && data[0] == 1) {
		memcpy(&header, data, sizeof(header));
		at = sizeof(header);
	} else if (length >= 16 && data[0] == 3) {
		bzero(&header, sizeof(header));
		header.type = data[1];
		header.confirm = data[2] & 1;
		memcpy(&header.size, data + 4, 4);
		header.from_node = (uint32_t)(data[8] | data[9] << 8);
		header.from_port = (uint32_t)(data[10] | data[11] << 8);
		header.to_node = (uint32_t)(data[12] | data[13] << 8);
		header.to_port = (uint32_t)(data[14] | data[15] << 8);
		header.from_port = header.from_port == 0xfffe ? QRTR_CONTROL : header.from_port;
		header.to_port = header.to_port == 0xfffe ? QRTR_CONTROL : header.to_port;
		at = 16 + data[3];
	} else {
		printf("%s: qrtr: %u bytes that are no datagram (they begin %#x)\n", who, length, length ? data[0] : 0);
		return false;
	}
	if (header.size == 0 || at + header.size > length) {
		printf("%s: qrtr: a datagram of %u bytes in a message of %u: dropped\n", who, header.size, length);
		return false;
	}
	*into = header;
	*payload = at;
	return true;
}

static void
qrtr_input(const uint8_t *data, uint32_t length)
{
	struct qrtr_header header;
	uint32_t at;

	if (!qrtr_parse("adsp", data, length, &header, &at)) {
		return;
	}
	qrtr_in++;
	if (qrtr_peer == 0) {
		qrtr_peer = header.from_node;
	}
	if (header.type == QRTR_RESUME_TX) {
		return;
	}
	if (header.confirm) {
		struct qrtr_control resume = { .command = QRTR_RESUME_TX, .words = { header.to_node, header.to_port } };

		qrtr_out_packet(QRTR_RESUME_TX, header.to_port, header.from_node, header.from_port, &resume, sizeof(resume));
	}
	if (header.to_port == QRTR_CONTROL || header.type == QRTR_HELLO || header.type == QRTR_BYE ||
	    header.type == QRTR_NEW_SERVER || header.type == QRTR_DEL_SERVER || header.type == QRTR_NEW_LOOKUP) {
		struct qrtr_control control = { 0 };

		memcpy(&control, data + at, header.size < sizeof(control) ? header.size : sizeof(control));
		qrtr_control(&header, &control);
		return;
	}
	{
		redwood_adsp_qrtr_rx_t rx = __atomic_load_n(&qrtr_rx_cb, __ATOMIC_ACQUIRE);
		uint32_t rx_port = __atomic_load_n(&qrtr_rx_port, __ATOMIC_ACQUIRE);

		if (header.type == QRTR_DATA && rx != NULL && header.to_port == rx_port) {
			rx(header.from_node, header.from_port, header.to_port, data + at, header.size);
			return;
		}
	}
	{
		static uint32_t qrtr_unheard_said;
		if (qrtr_unheard_said++ < 2u) {
			printf("adsp: qrtr: a datagram of %u bytes from node %u port %u to our port %u: nobody here listens there\n", header.size,
			    header.from_node, header.from_port, header.to_port);
		}
	}
}

/* ---- APR: the audio services' protocol, on the channel apr_audio_svc ------------------------------------- */

/*
 * What Android's audio drivers say to the DSP's audio services (Linux: drivers/soc/qcom/apr.c,
 * include/linux/soc/qcom/apr.h; Android's q6core.c): a packet of a header of eight words -- a
 * word of kind, header length and version and the packet's length, who it is from and to (a
 * service, a domain, a port each: we are domain 5, the DSP 4), a token the answer carries back,
 * an opcode -- and what the opcode takes. The DSP's core service (3) answers whether the audio
 * services are up (AVCS_CMD_ADSP_EVENT_GET_STATE, which Android asks again and again after the DSP
 * has started, until the answer is 1) and which services it has and in which versions.
 */
#define APR_DOMAIN_ADSP                 4
#define APR_DOMAIN_APPS                 5
#define APR_SVC_ADSP_CORE               3
#define APR_MSG_TYPE_SEQ_CMD            2
#define APR_HDR_FIELD(type, bytes)      ((uint16_t)((type) << 8 | ((bytes) / 4) << 4))      /* version 0 */
#define APR_BASIC_RSP_RESULT            0x000110e8u
#define AVCS_GET_VERSIONS               0x00012905u
#define AVCS_GET_VERSIONS_RSP           0x00012906u
#define AVCS_CMD_ADSP_EVENT_GET_STATE   0x0001290cu
#define AVCS_CMDRSP_ADSP_EVENT_GET_STATE 0x0001290du

struct apr_header {
	uint16_t field, size;
	uint8_t from_service, from_domain;
	uint16_t from_port;
	uint8_t to_service, to_domain;
	uint16_t to_port;
	uint32_t token, opcode;
};

static struct {
	uint32_t opcode, token, length;
	uint32_t words[64];
	volatile bool there;
} apr_answer;
static volatile uint32_t apr_answer_seq;
static uint32_t apr_in, apr_out, apr_next_token = 1;
static bool audio_up;                   /* the core service has said that the audio services are up (step 11) */
static uint32_t apr_waited_for;         /* the token a question waits for the answer to; 0: none */
static redwood_apr_events_t apr_events; /* the sound's (redwood_sound.c): what nobody waits for */
static redwood_apr_events_t apr_events_second;  /* the microphones' (redwood_mic.c) */
static LCK_MTX_DECLARE(apr_lock, &adsp_lock_group);     /* one question at a time */

/* Event-driven race-free wait for an APR/GPR answer matching expected_token (eliminates 1 kHz sleep_ms(1) spin). */
static bool
apr_wait_for_answer(uint32_t seq_seen, uint32_t expected_token, uint32_t ms, bool drop_apr_lock)
{
	uint64_t due = 0;

	if (ms == 0u) {
		return false;
	}
	clock_interval_to_deadline(ms, NSEC_PER_MSEC, &due);
	for (;;) {
		uint32_t cur_seq = __atomic_load_n(&apr_answer_seq, __ATOMIC_ACQUIRE);

		if (cur_seq != seq_seen) {
			seq_seen = cur_seq;
			if (__atomic_load_n(&apr_answer.there, __ATOMIC_ACQUIRE) &&
			    apr_answer.token == expected_token) {
				return true;
			}
		}
		if (!glink.up || leaving || mach_absolute_time() >= due) {
			return false;
		}
		if (drop_apr_lock) {
			lck_mtx_unlock(&apr_lock);
		}
		uint64_t slice = 0;
		clock_interval_to_deadline(20u, NSEC_PER_MSEC, &slice);
		uint64_t until = (slice < due) ? slice : due;
		assert_wait_deadline((event_t)&apr_answer, THREAD_UNINT, until);
		if (__atomic_load_n(&apr_answer_seq, __ATOMIC_ACQUIRE) != seq_seen ||
		    !glink.up || leaving) {
			clear_wait(current_thread(), THREAD_AWAKENED);
		} else {
			(void)thread_block(THREAD_CONTINUE_NULL);
		}
		if (drop_apr_lock) {
			lck_mtx_lock(&apr_lock);
		}
	}
}

/* A packet from the DSP's audio services. From the link's thread. */
static void
apr_input(const uint8_t *data, uint32_t length)
{
	struct apr_header header;
	uint32_t header_length, payload;

	if (length < sizeof(header)) {
		printf("adsp: apr: %u bytes, no APR packet\n", length);
		return;
	}
	memcpy(&header, data, sizeof(header));
	header_length = ((header.field >> 4) & 0xf) * 4;
	if (header_length < sizeof(header) || header_length > length) {
		printf("adsp: apr: a header of %u bytes in a packet of %u: dropped\n", header_length, length);
		return;
	}
	payload = (header.size < length ? header.size : length) - header_length;
	apr_in++;
	if (header.token != apr_waited_for || apr_waited_for == 0) {
		redwood_apr_events_t events = apr_events;
		uint32_t words[64];

		bzero(words, sizeof(words));
		memcpy(words, data + header_length, payload < sizeof(words) ? payload : sizeof(words));
		if (events != NULL && events(header.from_service, header.from_port, header.opcode, header.token, words,
		    payload < sizeof(words) ? payload : sizeof(words))) {
			return;
		}
		events = apr_events_second;
		if (events != NULL && events(header.from_service, header.from_port, header.opcode, header.token, words,
		    payload < sizeof(words) ? payload : sizeof(words))) {
			return;
		}
	}
	if (apr_in <= 2) {
		uint32_t w[4] = { 0, 0, 0, 0 };

		memcpy(w, data + header_length, payload < sizeof(w) ? payload : sizeof(w));
		printf("adsp: apr: < from service %u of domain %u (port %u) to %u of %u (port %u): opcode %#x, token %u, %u bytes: %#x %#x "
		    "%#x %#x\n", header.from_service, header.from_domain, header.from_port, header.to_service, header.to_domain,
		    header.to_port, header.opcode, header.token, payload, w[0], w[1], w[2], w[3]);
	}
	bzero(apr_answer.words, sizeof(apr_answer.words));
	memcpy(apr_answer.words, data + header_length, payload < sizeof(apr_answer.words) ? payload : sizeof(apr_answer.words));
	apr_answer.length = payload;
	apr_answer.opcode = header.opcode;
	apr_answer.token = header.token;
	__atomic_store_n(&apr_answer.there, true, __ATOMIC_RELEASE);
	__atomic_add_fetch(&apr_answer_seq, 1u, __ATOMIC_RELEASE);
	if (!leaving) {
		thread_wakeup((event_t)&apr_answer);
	}
}

/*
 * dada: the audio services speak GPR, not APR -- AudioReach's packet router (Linux: drivers/soc/qcom/apr.c,
 * include/linux/soc/qcom/apr.h), on the channel "adsp_apps" that the DSP opens. A header of six words:
 * the version, the header's length in words and the packet's in bytes; the domains (the DSP is 2, we are 3);
 * the source and destination ports (a module instance: the APM is 1, the PRM 2); a token; the opcode. A
 * command to the APM carries a command header of four words more (an address, a handle and the payload's
 * size) before its payload (audioreach.c, __audioreach_alloc_pkt).
 */
#define GPR_DOMAIN_ADSP         2
#define GPR_DOMAIN_APPS         3
#define GPR_APM                 1
#define GPR_PRM                 2
#define APM_CMD_GET_SPF_STATE   0x01001021
#define APM_CMD_RSP_GET_SPF_STATE 0x02001007
#define GPR_BASIC_RSP_RESULT    0x02001005

static uint32_t gpr_in, gpr_out;
/* for hakios_dada_audio.c: every GPR packet that comes, from the link's thread (must not wait) */
void (*hakios_adsp_gpr_event)(uint32_t opcode, uint32_t token, const uint32_t *words, uint32_t length);

static void
gpr_input(const uint8_t *data, uint32_t length)
{
	uint32_t h[6], header_length, payload;

	if (length < sizeof(h)) {
		printf("adsp: gpr: %u bytes, no GPR packet\n", length);
		return;
	}
	memcpy(h, data, sizeof(h));
	header_length = ((h[0] >> 4) & 0xf) * 4;
	if (header_length < sizeof(h) || header_length > length) {
		printf("adsp: gpr: a header of %u bytes in a packet of %u: dropped\n", header_length, length);
		return;
	}
	payload = MIN(h[0] >> 8, length) - header_length;
	gpr_in++;
	if (gpr_in <= 2) {
		uint32_t w[4] = { 0, 0, 0, 0 };

		memcpy(w, data + header_length, MIN(payload, sizeof(w)));
		printf("adsp: gpr: < from port %#x of domain %u to port %#x: opcode %#x, token %u, %u bytes: %#x %#x %#x %#x\n",
		    h[2], (h[1] >> 8) & 0xff, h[3], h[5], h[4], payload, w[0], w[1], w[2], w[3]);
	}
	if (hakios_adsp_gpr_event != NULL) {
		uint32_t w[8] = { 0 };

		memcpy(w, data + header_length, MIN(payload, sizeof(w)));
		hakios_adsp_gpr_event(h[5], h[4], w, payload);
		if ((h[5] & 0xff000000u) == 0x05000000u) {
			return;         /* a data event (a buffer done): nobody waits for it here */
		}
	}
	bzero(apr_answer.words, sizeof(apr_answer.words));
	memcpy(apr_answer.words, data + header_length, MIN(payload, sizeof(apr_answer.words)));
	apr_answer.length = payload;
	apr_answer.opcode = h[5];
	apr_answer.token = h[4];
	__atomic_store_n(&apr_answer.there, true, __ATOMIC_RELEASE);
	__atomic_add_fetch(&apr_answer_seq, 1u, __ATOMIC_RELEASE);
	if (!leaving) {
		thread_wakeup((event_t)&apr_answer);
	}
}

/* A GPR command and its answer waited for (ms), the answer in apr_answer; with_header: an APM command header. */
static bool
gpr_ask(uint32_t port, uint32_t opcode, const void *payload, uint32_t length, bool with_header, uint32_t ms)
{
	static uint8_t packet[24 + 16 + 2048];   /* (one at a time: apr_lock) */
	uint32_t *h = (uint32_t *)packet, at = 24, token;
	bool answered = false;

	if (length > 2048 || !glink.channel[CHANNEL_APR].open) {
		return false;
	}
	lck_mtx_lock(&apr_lock);
	bzero(packet, sizeof(packet));
	if (with_header) {
		uint32_t command[4] = { 0, 0, 0, length };

		memcpy(packet + at, command, sizeof(command));
		at += sizeof(command);
	}
	if (length != 0) {
		memcpy(packet + at, payload, length);
	}
	at += length;
	token = apr_next_token++;
	h[0] = 0 | (6u << 4) | at << 8;
	h[1] = GPR_DOMAIN_ADSP | GPR_DOMAIN_APPS << 8;
	h[2] = port;
	h[3] = port;
	h[4] = token;
	h[5] = opcode;
	__atomic_store_n(&apr_answer.there, false, __ATOMIC_RELEASE);
	uint32_t seq_seen = __atomic_load_n(&apr_answer_seq, __ATOMIC_ACQUIRE);
	__atomic_add_fetch(&apr_sync_waiters, 1u, __ATOMIC_ACQ_REL);
	if (glink_send(&glink, &glink.channel[CHANNEL_APR], packet, at) == 0) {
		gpr_out++;
		answered = apr_wait_for_answer(seq_seen, token, ms, true);
	}
	__atomic_sub_fetch(&apr_sync_waiters, 1u, __ATOMIC_RELEASE);
	lck_mtx_unlock(&apr_lock);
	return answered;
}

/*
 * A whole GPR packet built by the caller (header included; its token in word 4) sent on the audio
 * DSP's channel, and the answer with the same token waited for (ms; 0: none waited for). The answer's
 * opcode and up to nwords of its payload are given back.
 */
bool hakios_adsp_gpr_raw(const void *packet, uint32_t length, uint32_t ms, uint32_t *answer_opcode, uint32_t *words,
    uint32_t nwords);

bool
hakios_adsp_gpr_raw(const void *packet, uint32_t length, uint32_t ms, uint32_t *answer_opcode, uint32_t *words,
    uint32_t nwords)
{
	uint32_t token;
	bool answered = false;

	if (!dada || !glink.up || length < 24 || !glink.channel[CHANNEL_APR].open) {
		return false;
	}
	memcpy(&token, (const uint8_t *)packet + 16, 4);
	lck_mtx_lock(&apr_lock);
	uint32_t seq_seen = 0u;
	if (ms != 0) {
		__atomic_store_n(&apr_answer.there, false, __ATOMIC_RELEASE);
		seq_seen = __atomic_load_n(&apr_answer_seq, __ATOMIC_ACQUIRE);
		__atomic_add_fetch(&apr_sync_waiters, 1u, __ATOMIC_ACQ_REL);
	}
	int error = glink_send(&glink, &glink.channel[CHANNEL_APR], packet, length);
	if (error != 0) {
		struct glink_channel *c = &glink.channel[CHANNEL_APR];

		printf("adsp: gpr: %u bytes not sent (error %d); the DSP's intents:", length, error);
		for (unsigned n = 0; n < sizeof(c->their_intents) / sizeof(c->their_intents[0]); n++) {
			if (c->their_intents[n].there) {
				printf(" %u%s", c->their_intents[n].size, c->their_intents[n].in_use ? "*" : "");
			}
		}
		printf("\n");
	}
	if (error == 0) {
		gpr_out++;
		answered = (ms == 0) ? true : apr_wait_for_answer(seq_seen, token, ms, true);
	}
	if (ms != 0) {
		__atomic_sub_fetch(&apr_sync_waiters, 1u, __ATOMIC_RELEASE);
	}
	if (answered && ms != 0) {
		if (answer_opcode != NULL) {
			*answer_opcode = apr_answer.opcode;
		}
		if (words != NULL) {
			memcpy(words, apr_answer.words, MIN(nwords, 64u) * 4);
		}
	}
	lck_mtx_unlock(&apr_lock);
	return answered;
}

/*
 * GPR for the rest of the kernel (hakios_dada_audio.c): a command to a port of the audio DSP's -- the APM's,
 * the PRM's, a graph's module -- and its answer waited for. The answer's opcode and up to `nwords` of its
 * words are given back; for a basic result (GPR_BASIC_RSP_RESULT) they are the command's opcode and the
 * status, 0 for success. False if there is no link, or no answer within ms.
 */
bool hakios_adsp_gpr(uint32_t port, uint32_t opcode, const void *payload, uint32_t length, bool with_header, uint32_t ms,
    uint32_t *answer_opcode, uint32_t *words, uint32_t nwords);

bool
hakios_adsp_gpr(uint32_t port, uint32_t opcode, const void *payload, uint32_t length, bool with_header, uint32_t ms,
    uint32_t *answer_opcode, uint32_t *words, uint32_t nwords)
{
	if (!dada || !glink.up) {
		return false;
	}
	if (!gpr_ask(port, opcode, payload, length, with_header, ms)) {
		return false;
	}
	if (answer_opcode != NULL) {
		*answer_opcode = apr_answer.opcode;
	}
	if (words != NULL) {
		memcpy(words, apr_answer.words, MIN(nwords, 64u) * 4);
	}
	return true;
}

/*
 * A command to one of the DSP's services (and its answer waited for, with ms): true when it was
 * sent and, if waited for, answered; the answer is in apr_answer and, if asked for, in *answer.
 * The port is the service's own numbering of what the command is for (ASM: session << 8 | stream).
 */
bool
redwood_adsp_apr(uint8_t service, uint16_t port, uint32_t token, uint32_t opcode, const void *payload, uint32_t length,
    uint32_t ms, struct redwood_apr_answer *answer)
{
	uint8_t packet[sizeof(struct apr_header) + 256];
	struct apr_header *header = (struct apr_header *)packet;
	bool answered = false;
	int error;

	if (length > sizeof(packet) - sizeof(*header) || !glink.channel[CHANNEL_APR].open) {
		return false;
	}
	bzero(packet, sizeof(packet));
	header->field = APR_HDR_FIELD(APR_MSG_TYPE_SEQ_CMD, sizeof(*header));
	header->size = (uint16_t)(sizeof(*header) + length);
	header->from_service = service;
	header->from_domain = APR_DOMAIN_APPS;
	header->from_port = port;
	header->to_service = service;
	header->to_domain = APR_DOMAIN_ADSP;
	header->to_port = port;
	header->opcode = opcode;
	if (length != 0) {
		memcpy(packet + sizeof(*header), payload, length);
	}
	if (ms == 0) {
		/* (sent and not waited for: what comes back is the events' handler's) */
		header->token = token;
		error = glink_send(&glink, &glink.channel[CHANNEL_APR], packet, (uint32_t)sizeof(*header) + length);
		apr_out += error == 0;
		return error == 0;
	}
	lck_mtx_lock(&apr_lock);
	if (token == 0) {
		token = apr_next_token++;
		if (apr_next_token >= 0x01000000u) {
			apr_next_token = 1;
		}
	}
	header->token = token;
	__atomic_store_n(&apr_answer.there, false, __ATOMIC_RELEASE);
	uint32_t seq_seen = __atomic_load_n(&apr_answer_seq, __ATOMIC_ACQUIRE);
	apr_waited_for = token;
	__atomic_add_fetch(&apr_sync_waiters, 1u, __ATOMIC_ACQ_REL);
	error = glink_send(&glink, &glink.channel[CHANNEL_APR], packet, (uint32_t)sizeof(*header) + length);
	if (error != 0) {
		printf("adsp: apr: > opcode %#x to service %u: NOT SENT (%d)\n", opcode, service, error);
	} else {
		apr_out++;
		answered = apr_wait_for_answer(seq_seen, token, ms, false);
		if (answered && answer != NULL) {
			answer->opcode = apr_answer.opcode;
			answer->token = apr_answer.token;
			answer->length = apr_answer.length;
			memcpy(answer->words, apr_answer.words, sizeof(answer->words));
		}
	}
	__atomic_sub_fetch(&apr_sync_waiters, 1u, __ATOMIC_RELEASE);
	apr_waited_for = 0;
	lck_mtx_unlock(&apr_lock);
	return answered;
}

void
redwood_adsp_apr_events(redwood_apr_events_t handler)
{
	apr_events = handler;
}

void
redwood_adsp_apr_events_second(redwood_apr_events_t handler)
{
	apr_events_second = handler;
}

/* A command to one of the DSP's services, and its answer waited for: true, and the answer in apr_answer, if it came. */
static bool
apr_ask(uint8_t service, uint32_t opcode, const void *payload, uint32_t length, uint32_t ms)
{
	return redwood_adsp_apr(service, 0, 0, opcode, payload, length, ms, NULL);
}

/* ---- the battery manager, on the channel PMIC_RTR_ADSP_APPS ------------------------------------------ */

/*
 * On this SoC the audio DSP also runs the battery's and the charger's management -- the fuel gauge,
 * the charging -- and the operating system only asks it how things are: Android's
 * qti_battery_charger.c, Linux's qcom_battmgr.c over pmic_glink.c, on the channel PMIC_RTR_ADSP_APPS
 * that the DSP opens. A message is a header (owner 32778, the battery manager; type 1, request and
 * answer, or 2, a notice; an opcode) and its words; a property is asked for with opcode 0x30 (the
 * battery's) or 0x32 (the USB port's), the battery's number (0), the property's number and a word
 * that a get does not use, and is answered with the property's number, its value and a result (0:
 * good). Gets only, but for one set (opcode 0x33, BC_USB_STATUS_SET) of the USB input current limit when boot-arg
 * battmgr_icl= asks for one (battmgr_input_limit()); no charge limit, no battery current, no notice asked for.
 * With adsp=1 (battmgr=0: not) it is asked every BATTMGR_SECONDS while the DSP runs, and what it says
 * goes to bsd/dev/redwood_battery.c (redwood_battery_report()), and from there to the power source
 * that iOS reads (iokit/Kernel/RedwoodBattery.cpp). battmgr=2: every property once, for the log.
 * Units: capacity in hundredths of a percent, voltage in uV, current in uA (more than 0 while the
 * battery takes charge), the temperature in hundredths of a degree, charges in uAh.
 * The properties' numbers are this phone's firmware's, read with battmgr=2 and checked against what
 * Android shows at the same moment (dumpsys battery, /sys/class/power_supply/battery): up to 9 they
 * are those of Linux's qcom_battmgr.c (sm8350), from there on one more property comes before the
 * temperature, so the temperature is 13, not 12, and the charge counter, the cycles, the designed and
 * the learnt full charge are 15 to 18.
 */
#define BATTMGR_OWNER           32778
#define BATTMGR_REQUEST         1
#define BATTMGR_NOTICE          2
#define BATTMGR_BATTERY_GET     0x30
#define BATTMGR_BATTERY_SET     0x31
#define BATTMGR_USB_GET         0x32
#define BATTMGR_CHARGE_CTRL_SET 0x48
#define BATT_STATUS             0               /* Linux's POWER_SUPPLY_STATUS_*: 1 charging, 2 discharging, 3 not charging, 4 full */
#define BATT_HEALTH             1
#define BATT_PRESENT            2
#define BATT_CAPACITY           4
#define BATT_VOLT_NOW           7
#define BATT_CURR_NOW           9
#define BATT_CHG_CTRL_LIM       10              /* stock NX789J: thermal FCC cap, uA */
#define BATT_CHG_CTRL_LIM_MAX   11              /* stock NX789J: max FCC cap, uA (10000000 for 2S) */
#define BATT_TEMP               13              /* hundredths of a degree: 3900 when Android says 39.0 */
#define BATT_CHG_COUNTER        15              /* the charge in the battery now, uAh */
#define BATT_CYCLE_COUNT        16
#define BATT_CHG_FULL_DESIGN    17              /* 5000000 uAh */
#define BATT_CHG_FULL           18              /* the full charge as the fuel gauge has learnt it, uAh */
#define BATT_CHARGE_CONTROL_EN  24              /* stock NX789J: 0/1 charge SOC cap enable */
#define BATT_BATTERY_TYPE       29              /* stock NX789J: 1=1S, 2=2S dual-cell */
#define BATT_CHARGING_ENABLED   30              /* stock NX789J: 0=bypass(FCC=0,VSYS from VBUS), 0xffffffff=normal */
#define BATT_TYPEC_CC_ORIENT    31              /* stock NX789J qti_battery_charger.ko: 0=open, 1=CC1, 2=CC2 */
#define BATT_SMB139X_STATE      33              /* stock NX789J: dual SMB1393 charge-pump active state */
#define BATT_CHARGE_MODE        36              /* stock NX789J: fast-charge mode */
#define BATT_SCREEN_IS_ON       37              /* stock NX789J: 0=dark, 1=bright for ADSP PPS thermal profile */
#define USB_ONLINE              0
#define USB_VOLT_NOW            1               /* uV */
#define USB_VOLT_MAX            2               /* uV, negotiated max adapter voltage */
#define USB_CURR_NOW            3               /* uA, what the port gives */
#define USB_CURR_MAX            4               /* uA, negotiated max adapter current */
#define USB_INPUT_CURR_LIMIT    5               /* uA, the input current limit the charger keeps to (Android: input_current_limit) */
#define USB_TYPE                6               /* Linux's POWER_SUPPLY_USB_TYPE_*: 1 here, a computer's port */
#define USB_ADAP_TYPE           7               /* stock qti_battery_charger.ko: adapter type (0..9, 0x80..0x82) */
#define USB_TEMP                10              /* USB-C connector temperature in 0.1 C */
#define USB_REAL_TYPE           11              /* real fast-charge protocol (SDP/DCP/CDP/C/PD/PD_DRP/PD_PPS/HVDCP*) */
#define USB_TYPEC_COMPLIANT     12              /* 0=legacy, 1=USB Type-C compliant */
#define USB_SCOPE               13              /* 0=unknown, 1=system/sink, 2=device/source */
#define USB_SUSPEND             14              /* stock NX789J: 0=VBUS active, 1=USB input suspended */
#define BATTMGR_USB_SET         0x33            /* qti_battery_charger.c BC_USB_STATUS_SET: write_property_id(usb, prop, value) */
#define BATTMGR_SECONDS         10
#define MCA_READ                1
#define MCA_CHG_STATUS          0x2001
#define MCA_CHG_TYPE            0x2002
#define MCA_PACK_VBAT           0x2026
#define MCA_PACK_IBAT           0x2027
#define MCA_PACK_TBAT           0x202a

struct battmgr_message {
	uint32_t owner, type, opcode;
	uint32_t words[3];                      /* asked: battery, property, value; answered: property, value, result */
};

static LCK_MTX_DECLARE(battmgr_lock, &adsp_lock_group);

/* Phase U1 PMIC GLink USBC (owner 32779) & AltMode/PAN (owner 32780) demux hooks */
#define PMIC_GLINK_OWNER_USBC           32779u
#define PMIC_GLINK_OWNER_USBC_PAN       32780u
typedef void (*redwood_adsp_pmic_rx_t)(const uint8_t *data, uint32_t length);
static redwood_adsp_pmic_rx_t pmic_usbc_rx_cb;

bool redwood_adsp_pmic_glink_is_open(void);
int  redwood_adsp_pmic_glink_send(const void *data, uint32_t length);
void redwood_adsp_pmic_glink_set_usbc_rx(redwood_adsp_pmic_rx_t cb);

bool
redwood_adsp_pmic_glink_is_open(void)
{
	return glink.up && glink.channel[CHANNEL_PMIC].open;
}

int
redwood_adsp_pmic_glink_send(const void *data, uint32_t length)
{
	if (data == NULL || length < 12u || length > 1024u) {
		return EINVAL;
	}
	if (!glink.up || !glink.channel[CHANNEL_PMIC].open) {
		return ENOTCONN;
	}
	return glink_send(&glink, &glink.channel[CHANNEL_PMIC], data, length);
}

void
redwood_adsp_pmic_glink_set_usbc_rx(redwood_adsp_pmic_rx_t cb)
{
	__atomic_store_n(&pmic_usbc_rx_cb, cb, __ATOMIC_RELEASE);
}

/*
 * Event-driven timing (aligned with upstream f4b54ce5 + v23 dark-idle optimization):
 *   - BATTMGR_IDLE_MS:      bright steady-state poll period (5 s)
 *   - BATTMGR_DARK_IDLE_MS: dark steady-state poll period (30 s; notices wake immediately)
 *   - BATTMGR_SOON_MS:      1 s follow-up after any plug/unplug/protocol/PD transition or early wake
 *   - BATTMGR_GAP_MS:       250 ms minimum gap on notice bursts (0 extra wakeups when idle)
 *   - BATTMGR_CHGR_MS:      500 ms bright / 15000 ms dark read-only SPMI PMIH010X CHGR observer check
 */
extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
extern int  hakios_dada_cpu_soc_temp_dc(void) __attribute__((weak));
extern uint32_t hakios_dada_cpu_gpu_busy_pct(void) __attribute__((weak));

#define BATTMGR_IDLE_MS         5000u
#define BATTMGR_DARK_IDLE_MS    30000u
#define BATTMGR_SOON_MS         1000u
#define BATTMGR_GAP_MS          250u
#define BATTMGR_CHGR_MS         500u
#define BATTMGR_DARK_CHGR_MS    15000u

/* ---- Pure v23 battmgr dark-idle cadence helpers (host-testable, FP_ARITH=0) ---- */
static inline uint32_t
battmgr_poll_interval_ms(bool good, bool soon, bool woken, bool panel_dark)
{
	if (good && (soon || woken)) {
		return BATTMGR_SOON_MS;
	}
	return panel_dark ? BATTMGR_DARK_IDLE_MS : BATTMGR_IDLE_MS;
}

static inline uint32_t
battmgr_chgr_slice_ms(bool panel_dark)
{
	return panel_dark ? BATTMGR_DARK_CHGR_MS : BATTMGR_CHGR_MS;
}

static inline bool
battmgr_should_full_poll(unsigned int round, bool panel_dark, bool woken, bool soon)
{
	return !panel_dark || round == 0u || woken || soon;
}
/* ---- End pure v23 battmgr dark-idle cadence helpers ---- */

#define BATTMGR_OP_NOTIFY               0x7u    /* standard QCOM PMIC GLink BATTMGR_NOTIFICATION */
#define BATTMGR_VENDOR_NOTICE_MIN_MS    30000u  /* bright-screen rate limit for vendor notices (e.g. 0x101) */

/* ---- Pure v24 battmgr vendor-notice filter helper (host-testable, FP_ARITH=0) ---- */
static inline bool
battmgr_notice_should_wake(uint32_t opcode, bool panel_dark, uint64_t now_ms,
    uint64_t last_vendor_wake_ms)
{
	if (opcode == BATTMGR_OP_NOTIFY) {
		return true;
	}
	if (panel_dark) {
		return false;
	}
	if (last_vendor_wake_ms == 0ULL) {
		return true;
	}
	return now_ms >= last_vendor_wake_ms &&
	    (now_ms - last_vendor_wake_ms) >= (uint64_t)BATTMGR_VENDOR_NOTICE_MIN_MS;
}
/* ---- End pure v24 battmgr vendor-notice filter helper ---- */

/* SM8750 SPMI Arbiter v7 read-only observer for PMIH010X CHGR (PPID 0x726, reg 0x06 CHGR_STATUS_1) */
#define BATTMGR_SPMI_CORE_PHYS  0x0c400000UL
#define BATTMGR_SPMI_CORE_SIZE  0x3000UL
#define BATTMGR_SPMI_OBS_PHYS   0x0c440000UL
#define BATTMGR_SPMI_OBS_SIZE   0x80000UL
#define BATTMGR_SPMI_CHGR_PPID  0x726u
#define BATTMGR_SPMI_CHGR_ST1   0x06u
#define BATTMGR_SPMI_CHGR_MASK  0x07u

static struct {
	volatile uint32_t answers, notices;
	uint32_t opcode, property, value, result, length, seq;
	bool wanted;
	volatile bool runs;
	bool stopping;
	/* Event-driven wake & read-only thermal/charger telemetry (protected by battmgr_lock) */
	bool notified;
	uint32_t wakes, chgr_wakes, vendor_suppressed;
	uint64_t last_vendor_wake_ms;
	uint32_t notice_op, notice_id, notice_val;
	int32_t raw_batt_deci_c;
	int32_t chgr_state;
	uint32_t event_driven;
	int32_t batt_health;
	/* Wave-62 NX789J stock charger control & bypass state (protected by battmgr_lock) */
	uint32_t ctrl_bypass_mode;      /* 0=off, 1=manual, 2=auto_game */
	uint32_t ctrl_bypass_floor;     /* 15..95 % */
	uint32_t ctrl_limit_soc;        /* 0=off, 50..100 */
	uint32_t ctrl_thermal_en;       /* 1=stock 2S 20-tier FCC + screen_is_on sync */
	bool     ctrl_dirty;
	struct hakios_chg_ctrl_telem ctrl_telem;
	/* Strictly read-only SPMI observer channel for PMIH010X CHGR (never writes) */
	bool chgr_probed, chgr_found;
	uint16_t chgr_apid;
	vm_offset_t chgr_obs_chnl;
} battmgr = {
	.raw_batt_deci_c = -2730,
	.chgr_state = -1,
	.ctrl_bypass_mode = HAKIOS_CHG_BYPASS_AUTO_GAME,
	.ctrl_bypass_floor = W62_BYPASS_FLOOR_DEFAULT,
	.ctrl_limit_soc = 0u,
	.ctrl_thermal_en = 1u,
	.ctrl_telem = {
		.bypass_mode = HAKIOS_CHG_BYPASS_AUTO_GAME,
		.bypass_floor = W62_BYPASS_FLOOR_DEFAULT,
		.thermal_ctrl_en = 1u,
		.usb_suspend = -1,
	},
};

void
hakios_chg_ctrl_telemetry(struct hakios_chg_ctrl_telem *out)
{
	if (out == NULL) {
		return;
	}
	lck_mtx_lock(&battmgr_lock);
	*out = battmgr.ctrl_telem;
	out->bypass_mode = battmgr.ctrl_bypass_mode;
	out->bypass_floor = battmgr.ctrl_bypass_floor;
	out->limit_soc = battmgr.ctrl_limit_soc;
	out->thermal_ctrl_en = battmgr.ctrl_thermal_en;
	lck_mtx_unlock(&battmgr_lock);
}

bool
hakios_chg_ctrl_bypass_active(void)
{
	return __atomic_load_n(&battmgr.ctrl_telem.bypass_active, __ATOMIC_ACQUIRE) != 0u;
}

static void
battmgr_wake_for_ctrl_locked(void)
{
	battmgr.ctrl_dirty = true;
	battmgr.notified = true;
	thread_wakeup((event_t)&battmgr.notified);
}

int
hakios_chg_ctrl_set_bypass_mode(uint32_t mode)
{
	if (mode > HAKIOS_CHG_BYPASS_AUTO_GAME) {
		return EINVAL;
	}
	lck_mtx_lock(&battmgr_lock);
	battmgr.ctrl_bypass_mode = mode;
	battmgr.ctrl_telem.bypass_mode = mode;
	battmgr_wake_for_ctrl_locked();
	lck_mtx_unlock(&battmgr_lock);
	return 0;
}

int
hakios_chg_ctrl_set_bypass_floor(uint32_t floor_pct)
{
	if (floor_pct < W62_BYPASS_FLOOR_MIN || floor_pct > W62_BYPASS_FLOOR_MAX) {
		return EINVAL;
	}
	lck_mtx_lock(&battmgr_lock);
	battmgr.ctrl_bypass_floor = floor_pct;
	battmgr.ctrl_telem.bypass_floor = floor_pct;
	battmgr_wake_for_ctrl_locked();
	lck_mtx_unlock(&battmgr_lock);
	return 0;
}

int
hakios_chg_ctrl_set_limit_soc(uint32_t limit_soc)
{
	if (limit_soc != 0u && (limit_soc < W62_LIMIT_SOC_MIN || limit_soc > W62_LIMIT_SOC_MAX)) {
		return EINVAL;
	}
	lck_mtx_lock(&battmgr_lock);
	battmgr.ctrl_limit_soc = (limit_soc == W62_LIMIT_SOC_MAX) ? 0u : limit_soc;
	battmgr.ctrl_telem.limit_soc = battmgr.ctrl_limit_soc;
	battmgr_wake_for_ctrl_locked();
	lck_mtx_unlock(&battmgr_lock);
	return 0;
}

int
hakios_chg_ctrl_set_thermal_ctrl(uint32_t en)
{
	if (en > 1u) {
		return EINVAL;
	}
	lck_mtx_lock(&battmgr_lock);
	battmgr.ctrl_thermal_en = en;
	battmgr.ctrl_telem.thermal_ctrl_en = en;
	battmgr_wake_for_ctrl_locked();
	lck_mtx_unlock(&battmgr_lock);
	return 0;
}

void
hakios_battmgr_telemetry(struct hakios_battmgr_telem *out)
{
	if (out == NULL) {
		return;
	}
	lck_mtx_lock(&battmgr_lock);
	out->raw_batt_deci_c = battmgr.raw_batt_deci_c;
	out->chgr_state = battmgr.chgr_state;
	out->notices = battmgr.notices;
	out->wakes = battmgr.wakes;
	out->chgr_wakes = battmgr.chgr_wakes;
	out->last_notice_op = battmgr.notice_op;
	out->last_notice_id = battmgr.notice_id;
	out->event_driven = battmgr.event_driven;
	out->batt_health = battmgr.batt_health;
	lck_mtx_unlock(&battmgr_lock);
}

static void
battmgr_chgr_probe_ro(void)
{
	if (battmgr.chgr_probed) {
		return;
	}
	battmgr.chgr_probed = true;
	if (!hakios_soc_is_sm8750()) {
		return;
	}
	vm_offset_t core = ml_io_map(BATTMGR_SPMI_CORE_PHYS, BATTMGR_SPMI_CORE_SIZE);
	vm_offset_t obs = ml_io_map(BATTMGR_SPMI_OBS_PHYS, BATTMGR_SPMI_OBS_SIZE);
	if (core == 0 || obs == 0) {
		return;
	}
	uint32_t ver = rd(core + 0x000);
	if ((ver & 0xf0000000u) < 0x70000000u) {
		return;
	}
	for (uint32_t n = 0; n < 1024u; n++) {
		uint32_t map = rd(core + 0x2000UL + 4UL * n);
		uint16_t ppid = (uint16_t)((map >> 8) & 0xfffu);
		if (map != 0 && ppid == BATTMGR_SPMI_CHGR_PPID) {
			battmgr.chgr_apid = (uint16_t)n;
			battmgr.chgr_obs_chnl = obs + 0x20UL * n;       /* ARB_SYSTEM = 0 */
			battmgr.chgr_found = true;
		}
	}
	if (battmgr.chgr_found) {
		say("adsp: battmgr: found PMIH010X CHGR at channel %u (ppid %#05x, read-only observer)\n",
		    battmgr.chgr_apid, BATTMGR_SPMI_CHGR_PPID);
	}
}

/* Strictly read-only 1-byte SPMI observer read of CHGR_STATUS_1 (0x06); zero PMIC writes. */
static bool
battmgr_chgr_read_status_ro(uint8_t *val_out)
{
	if (!battmgr.chgr_found || battmgr.chgr_obs_chnl == 0 || leaving) {
		return false;
	}
	vm_offset_t ch = battmgr.chgr_obs_chnl;
	bool ok = false;
	uint32_t data0 = 0;

	redwood_spmi_lock();
	uint64_t t0 = now_us();
	while (now_us() - t0 < 2000u) {
		uint32_t st = rd(ch + 0x08);
		if (st == 0 || (st & 0x0fu) != 0) {
			break;
		}
		__asm__ volatile ("yield" ::: "memory");
	}
	/* Extended register read long (1u << 27), reg 0x06, count-1 = 0 */
	wr(ch + 0x00, (1u << 27) | ((uint32_t)BATTMGR_SPMI_CHGR_ST1 << 4));
	t0 = now_us();
	uint32_t st = 0;
	while (now_us() - t0 < 2000u) {
		st = rd(ch + 0x08);
		if ((st & 0x01u) != 0) {
			break;
		}
		__asm__ volatile ("yield" ::: "memory");
	}
	if ((st & 0x0fu) == 0x01u) {
		data0 = rd(ch + 0x18);
		ok = true;
	}
	redwood_spmi_unlock();
	if (ok && val_out != NULL) {
		*val_out = (uint8_t)(data0 & 0xffu);
	}
	return ok;
}

static bool
battmgr_wait(uint32_t interval_ms)
{
	static int chgr_was = -1;
	uint64_t due = 0, gap_due = 0;

	clock_interval_to_deadline(interval_ms, NSEC_PER_MSEC, &due);
	clock_interval_to_deadline(BATTMGR_GAP_MS, NSEC_PER_MSEC, &gap_due);
	for (;;) {
		if (!battmgr.wanted || !glink.up || !glink.channel[CHANNEL_PMIC].open) {
			return false;
		}
		bool panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
		if (!panel_dark && interval_ms > BATTMGR_IDLE_MS) {
			uint64_t bright_due = 0;
			clock_interval_to_deadline(BATTMGR_IDLE_MS, NSEC_PER_MSEC, &bright_due);
			if (bright_due < due) {
				due = bright_due;
			}
		}
		uint64_t until = due;
		if (battmgr.chgr_found) {
			uint64_t slice = 0;
			clock_interval_to_deadline(battmgr_chgr_slice_ms(panel_dark), NSEC_PER_MSEC, &slice);
			if (slice < until) {
				until = slice;
			}
		}
		lck_mtx_lock(&battmgr_lock);
		if (!battmgr.notified && battmgr.wanted && glink.up && mach_absolute_time() < until) {
			(void)lck_mtx_sleep_deadline(&battmgr_lock, LCK_SLEEP_DEFAULT,
			    (event_t)&battmgr.notified, THREAD_UNINT, until);
		}
		bool notified = battmgr.notified;
		battmgr.notified = false;
		uint32_t notices = battmgr.notices;
		uint32_t nop = battmgr.notice_op;
		uint32_t nid = battmgr.notice_id;
		uint32_t wakes = notified ? ++battmgr.wakes : battmgr.wakes;
		lck_mtx_unlock(&battmgr_lock);

		if (!battmgr.wanted || !glink.up) {
			return false;
		}
		if (notified) {
			/* Debounce rapid notice bursts with at most one sleep; zero wakeups when idle. */
			uint64_t now_ab = mach_absolute_time();
			if (now_ab < gap_due && battmgr.wanted && glink.up) {
				uint64_t rem_ns = 0;
				absolutetime_to_nanoseconds(gap_due - now_ab, &rem_ns);
				uint32_t rem_ms = (uint32_t)((rem_ns + 999999ULL) / 1000000ULL);
				if (rem_ms > BATTMGR_GAP_MS) {
					rem_ms = BATTMGR_GAP_MS;
				}
				if (rem_ms > 0u) {
					sleep_ms(rem_ms);
				}
			}
			if (wakes <= 1u || (wakes % 60u) == 0u) {
				say("adsp: battmgr: DSP notice op=%#x id=%#x (notices=%u wakes=%u), sampling now\n",
				    nop, nid, notices, wakes);
			}
			return true;
		}
		uint8_t st1 = 0;
		if (battmgr_chgr_read_status_ro(&st1)) {
			int cur = (int)(st1 & BATTMGR_SPMI_CHGR_MASK);
			int prev = chgr_was;
			chgr_was = cur;
			lck_mtx_lock(&battmgr_lock);
			battmgr.chgr_state = cur;
			uint32_t cw = (prev >= 0 && cur != prev) ? ++battmgr.chgr_wakes : battmgr.chgr_wakes;
			lck_mtx_unlock(&battmgr_lock);
			if (prev >= 0 && cur != prev) {
				say("adsp: battmgr: PMIH010X CHGR state %d -> %d (chgr_wakes=%u), sampling now\n",
				    prev, cur, cw);
				return true;
			}
		}
		if (mach_absolute_time() >= due) {
			return false;
		}
	}
}

static void
battmgr_input(const uint8_t *data, uint32_t length)
{
	struct battmgr_message m;

	bzero(&m, sizeof(m));
	memcpy(&m, data, length < sizeof(m) ? length : sizeof(m));
	if (length >= 12u && (m.owner == PMIC_GLINK_OWNER_USBC || m.owner == PMIC_GLINK_OWNER_USBC_PAN)) {
		redwood_adsp_pmic_rx_t cb = __atomic_load_n(&pmic_usbc_rx_cb, __ATOMIC_ACQUIRE);
		if (cb != NULL) {
			cb(data, length);
		}
		return;
	}
	if (m.owner != BATTMGR_OWNER || length < 12) {
		printf("adsp: battmgr: < %u bytes of owner %u, type %u, opcode %#x: not the battery manager's\n", length, m.owner,
		    m.type, m.opcode);
		return;
	}
	if (m.type == BATTMGR_NOTICE) {
		bool panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
		uint64_t now_ms = now_us() / 1000ULL;
		bool do_wake;
		uint32_t n, sup;

		lck_mtx_lock(&battmgr_lock);
		n = battmgr.notices++;
		battmgr.notice_op = m.opcode;
		battmgr.notice_id = m.words[0];
		battmgr.notice_val = m.words[1];
		do_wake = battmgr_notice_should_wake(m.opcode, panel_dark, now_ms,
		    battmgr.last_vendor_wake_ms);
		if (do_wake) {
			if (m.opcode != BATTMGR_OP_NOTIFY) {
				battmgr.last_vendor_wake_ms = now_ms != 0ULL ? now_ms : 1ULL;
			}
			battmgr.notified = true;
			thread_wakeup((event_t)&battmgr.notified);
		} else {
			battmgr.vendor_suppressed++;
		}
		sup = battmgr.vendor_suppressed;
		lck_mtx_unlock(&battmgr_lock);
		if (!do_wake && (sup == 1u || sup == 20u || (sup % 200u) == 0u)) {
			tell("adsp: battmgr: < a notice, opcode %#x, %u bytes (%#x %#x %#x) [vendor throttled]\n",
			    m.opcode, length, m.words[0], m.words[1], m.words[2]);
		} else if (n < 2u) {
			say("adsp: battmgr: < a notice, opcode %#x, %u bytes (%#x %#x %#x)\n",
			    m.opcode, length, m.words[0], m.words[1], m.words[2]);
		}
		return;
	}
	{
		static unsigned said;

		if (m.words[2] != 0u) {
			uint32_t w[10] = { 0 };

			said++;
			memcpy(w, data + 12, MIN(length - 12, sizeof(w)));
			tell("adsp: battmgr: < answer: type %u opcode %#x, %u bytes: %#x %#x %#x %#x %#x %#x %#x %#x %#x %#x\n", m.type,
			    m.opcode, length, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9]);
		} else if (said < 2u) {
			uint32_t w[10] = { 0 };

			said++;
			memcpy(w, data + 12, MIN(length - 12, sizeof(w)));
			say("adsp: battmgr: < answer: type %u opcode %#x, %u bytes: %#x %#x %#x %#x %#x %#x %#x %#x %#x %#x\n", m.type,
			    m.opcode, length, w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7], w[8], w[9]);
		}
	}
	if (dada && (!hakios_soc_device() || strcmp(hakios_soc_device(), "nx789j") != 0) &&
	    m.opcode == MCA_READ && length >= 0x18 + 4) {
		/* Xiaomi's charge manager (MCA): property, result, sequence, then the data */
		lck_mtx_lock(&battmgr_lock);
		battmgr.opcode = m.opcode;
		battmgr.property = m.words[0];
		battmgr.result = m.words[1];
		battmgr.seq = m.words[2];
		memcpy(&battmgr.value, data + 0x18, 4);
		battmgr.length = length;
		os_atomic_inc(&battmgr.answers, release);
		thread_wakeup((event_t)&battmgr.answers);
		lck_mtx_unlock(&battmgr_lock);
		return;
	}
	lck_mtx_lock(&battmgr_lock);
	battmgr.opcode = m.opcode;
	battmgr.property = m.words[0];
	battmgr.value = m.words[1];
	battmgr.result = m.words[2];
	battmgr.length = length;
	os_atomic_inc(&battmgr.answers, release);
	thread_wakeup((event_t)&battmgr.answers);
	lck_mtx_unlock(&battmgr_lock);
}

/*
 * dada: the Xiaomi 15's firmware answers the battery manager's property requests with "unsupported"
 * (result 1); its charger and battery are Xiaomi's charge manager's (MCA, Android's mca_adsp_glink.ko),
 * on the same channel and owner: a read is opcode 1 with the property and a sequence number and 256
 * bytes of room (276 in all), answered in 280: property, result (0: good), sequence, data. The
 * properties are those mca_qcom_subpmic_proxy.ko asks for: 0x2001 the charge's status, 0x2002 the
 * charger's type, 0x2026 the pack's voltage, 0x2027 its current, 0x202a its temperature.
 */
static bool
mca_get(uint32_t property, uint32_t *value)
{
	static uint32_t seq;
	struct {
		uint32_t owner, type, opcode, property, seq;
		uint8_t data[256];
	} q;
	uint32_t before = os_atomic_load(&battmgr.answers, acquire);
	uint64_t due = 0;

	bzero(&q, sizeof(q));
	q.owner = BATTMGR_OWNER;
	q.type = BATTMGR_REQUEST;
	q.opcode = MCA_READ;
	q.property = property;
	q.seq = ++seq;
	if (glink_send(&glink, &glink.channel[CHANNEL_PMIC], &q, sizeof(q)) != 0) {
		return false;
	}
	clock_interval_to_deadline(1000u, NSEC_PER_MSEC, &due);
	lck_mtx_lock(&battmgr_lock);
	while (battmgr.wanted && glink.up) {
		uint32_t cur = os_atomic_load(&battmgr.answers, acquire);
		if (cur != before) {
			before = cur;
			if (battmgr.opcode == MCA_READ && battmgr.property == property && battmgr.seq == q.seq) {
				*value = battmgr.value;
				bool ok = (battmgr.result == 0);
				lck_mtx_unlock(&battmgr_lock);
				return ok;
			}
			continue;
		}
		if (mach_absolute_time() >= due) {
			break;
		}
		(void)lck_mtx_sleep_deadline(&battmgr_lock, LCK_SLEEP_DEFAULT,
		    (event_t)&battmgr.answers, THREAD_UNINT, due);
	}
	lck_mtx_unlock(&battmgr_lock);
	return false;
}

/* One property asked for and its answer waited for (event-driven, a second at most); battmgr_thread alone calls it. */
static bool
battmgr_get(uint32_t opcode, uint32_t property, uint32_t *value)
{
	struct battmgr_message q = { BATTMGR_OWNER, BATTMGR_REQUEST, opcode, { 0, property, 0 } };
	uint32_t before = os_atomic_load(&battmgr.answers, acquire);
	uint64_t due = 0;

	{
		int sent = glink_send(&glink, &glink.channel[CHANNEL_PMIC], &q, sizeof(q));
		static unsigned said;

		if (sent != 0) {
			if (said++ < 4) {
				tell("adsp: battmgr: a request for property %u of %#x could not be sent: %d\n", property, opcode, sent);
			}
			return false;
		}
	}
	clock_interval_to_deadline(1000u, NSEC_PER_MSEC, &due);
	lck_mtx_lock(&battmgr_lock);
	while (battmgr.wanted && glink.up) {
		uint32_t cur = os_atomic_load(&battmgr.answers, acquire);
		if (cur != before) {
			before = cur;
			if (battmgr.opcode != opcode || battmgr.property != property || battmgr.length < sizeof(struct battmgr_message)) {
				continue;       /* (somebody else's answer: wait on) */
			}
			if (battmgr.result != 0) {
				lck_mtx_unlock(&battmgr_lock);
				return false;
			}
			*value = battmgr.value;
			lck_mtx_unlock(&battmgr_lock);
			return true;
		}
		if (mach_absolute_time() >= due) {
			break;
		}
		(void)lck_mtx_sleep_deadline(&battmgr_lock, LCK_SLEEP_DEFAULT,
		    (event_t)&battmgr.answers, THREAD_UNINT, due);
	}
	lck_mtx_unlock(&battmgr_lock);
	return false;
}

/*
 * One property set, as qti_battery_charger.c's write_property_id() (request: battery 0, property, value; answer: the
 * property, its value and a result, 0 good) -- event-driven wait, a second at most; battmgr_thread alone calls it.
 */
static bool
battmgr_set(uint32_t opcode, uint32_t property, uint32_t value)
{
	struct battmgr_message q = { BATTMGR_OWNER, BATTMGR_REQUEST, opcode, { 0, property, value } };
	uint32_t before = os_atomic_load(&battmgr.answers, acquire);
	uint64_t due = 0;

	if (glink_send(&glink, &glink.channel[CHANNEL_PMIC], &q, sizeof(q)) != 0) {
		return false;
	}
	clock_interval_to_deadline(1000u, NSEC_PER_MSEC, &due);
	lck_mtx_lock(&battmgr_lock);
	while (battmgr.wanted && glink.up) {
		uint32_t cur = os_atomic_load(&battmgr.answers, acquire);
		if (cur != before) {
			before = cur;
			if (battmgr.opcode != opcode || battmgr.property != property || battmgr.length < sizeof(struct battmgr_message)) {
				continue;
			}
			bool ok = (battmgr.result == 0);
			lck_mtx_unlock(&battmgr_lock);
			return ok;
		}
		if (mach_absolute_time() >= due) {
			break;
		}
		(void)lck_mtx_sleep_deadline(&battmgr_lock, LCK_SLEEP_DEFAULT,
		    (event_t)&battmgr.answers, THREAD_UNINT, due);
	}
	lck_mtx_unlock(&battmgr_lock);
	return false;
}

/*
 * boot-arg battmgr_icl=MA (default 0: the firmware's own limit, untouched): the USB input current limit asked of the
 * charger, as Android's dwc3-msm does through qti_battery_charger's usb_psy_set_icl() once the gadget is configured
 * (500 mA high-speed, 900 mA SuperSpeed). Android on this phone and cable keeps 500 mA (HS link, legacy cable:
 * usb_typec_compliant 0) and charges because its whole phone needs 0.8-1.3 W; a computer's USB 3 port gives 900 mA. 100 to
 * 1500 mA. Kept to while the port is online (the firmware sets its own again at every attach); dropped back to 500 mA for
 * good if the bus falls under 4.5 V (a port that cannot give it: the charger's AICL already backs off, this stops asking).
 */
static void
battmgr_input_limit(uint32_t usb_icl, uint32_t usb_volt, bool online)
{
	static uint32_t wanted_ma = ~0u, writes, refused;
	static bool backed_off;
	uint32_t want_ua;

	if (wanted_ma == ~0u) {
		wanted_ma = 0;
		PE_parse_boot_argn("battmgr_icl", &wanted_ma, sizeof(wanted_ma));
		if (wanted_ma != 0) {
			wanted_ma = MAX(100u, MIN(wanted_ma, 1500u));
			tell("adsp: battmgr: USB input current limit to be %u mA (battmgr_icl)\n", wanted_ma);
		}
	}
	if (wanted_ma == 0 || !online || refused >= 3) {
		return;
	}
	if (!backed_off && wanted_ma > 500 && usb_volt != 0 && usb_volt < 4500000) {
		backed_off = true;
		tell("adsp: battmgr: the bus is at %u uV under %u uA: back to 500 mA for good\n", usb_volt, usb_icl);
	}
	want_ua = (backed_off ? MIN(wanted_ma, 500u) : wanted_ma) * 1000;
	if (usb_icl + 25000 >= want_ua && usb_icl <= want_ua + 25000) {
		return;
	}
	{
		bool ok = battmgr_set(BATTMGR_USB_SET, USB_INPUT_CURR_LIMIT, want_ua);
		uint32_t now = 0;

		(void)battmgr_get(BATTMGR_USB_GET, USB_INPUT_CURR_LIMIT, &now);
		if (!ok || (now + 25000 < want_ua || now > want_ua + 25000)) {
			refused++;
		}
		if (writes++ < 6 || refused >= 3) {
			tell("adsp: battmgr: USB input current limit %u -> %u uA: %s, reads %u uA%s\n", usb_icl, want_ua,
			    ok ? "answered" : "NOT ANSWERED", now, refused >= 3 ? " (not kept to: no more asking)" : "");
		}
	}
}

/*
 * Wave-62 strictly whitelisted SM8750/NX789J BATTMGR_BATTERY_SET (0x31) writer.
 * Runs exclusively on battmgr_thread; NEVER touches USB_SET, ship_mode, or SPMI.
 */
static bool
battmgr_battery_set_w62(uint32_t property, uint32_t value, bool allow_stopping)
{
	if (!hakios_soc_is_sm8750() || !redwood_adsp_batt_prop_write_allowed_w62(property)) {
		return false;
	}
	if (!glink.up || !glink.channel[CHANNEL_PMIC].open) {
		return false;
	}
	struct battmgr_message q = { BATTMGR_OWNER, BATTMGR_REQUEST, BATTMGR_BATTERY_SET, { 0u, property, value } };
	uint32_t before = os_atomic_load(&battmgr.answers, acquire);
	uint64_t due = 0;

	if (glink_send(&glink, &glink.channel[CHANNEL_PMIC], &q, sizeof(q)) != 0) {
		return false;
	}
	clock_interval_to_deadline(allow_stopping ? 300u : 1000u, NSEC_PER_MSEC, &due);
	lck_mtx_lock(&battmgr_lock);
	while ((battmgr.wanted || (allow_stopping && battmgr.stopping)) && glink.up) {
		uint32_t cur = os_atomic_load(&battmgr.answers, acquire);
		if (cur != before) {
			before = cur;
			if (battmgr.opcode != BATTMGR_BATTERY_SET || battmgr.property != property ||
			    battmgr.length < sizeof(struct battmgr_message)) {
				continue;
			}
			bool ok = (battmgr.result == 0u);
			lck_mtx_unlock(&battmgr_lock);
			return ok;
		}
		if (mach_absolute_time() >= due) {
			break;
		}
		(void)lck_mtx_sleep_deadline(&battmgr_lock, LCK_SLEEP_DEFAULT,
		    (event_t)&battmgr.answers, THREAD_UNINT, due);
	}
	lck_mtx_unlock(&battmgr_lock);
	return false;
}

/*
 * Wave-62 stock NX789J BATTMGR_CHARGE_CTRL_SET (opcode 0x48, 24 B req -> 16 B resp with ret_code in words[0]).
 */
static bool
battmgr_charge_ctrl_set_w62(uint32_t enable, uint32_t target_soc, uint32_t delta_soc)
{
	if (!hakios_soc_is_sm8750() || !glink.up || !glink.channel[CHANNEL_PMIC].open) {
		return false;
	}
	struct battmgr_message q = { BATTMGR_OWNER, BATTMGR_REQUEST, BATTMGR_CHARGE_CTRL_SET,
		{ enable ? 1u : 0u, target_soc, delta_soc } };
	uint32_t before = os_atomic_load(&battmgr.answers, acquire);
	uint64_t due = 0;

	if (glink_send(&glink, &glink.channel[CHANNEL_PMIC], &q, sizeof(q)) != 0) {
		return false;
	}
	clock_interval_to_deadline(1000u, NSEC_PER_MSEC, &due);
	lck_mtx_lock(&battmgr_lock);
	while (battmgr.wanted && glink.up) {
		uint32_t cur = os_atomic_load(&battmgr.answers, acquire);
		if (cur != before) {
			before = cur;
			if (battmgr.opcode != BATTMGR_CHARGE_CTRL_SET || battmgr.length < 16u) {
				continue;
			}
			bool ok = (battmgr.property == 0u);     /* 16 B response: words[0] is ret_code */
			lck_mtx_unlock(&battmgr_lock);
			return ok;
		}
		if (mach_absolute_time() >= due) {
			break;
		}
		(void)lck_mtx_sleep_deadline(&battmgr_lock, LCK_SLEEP_DEFAULT,
		    (event_t)&battmgr.answers, THREAD_UNINT, due);
	}
	lck_mtx_unlock(&battmgr_lock);
	return false;
}

static void
battmgr_thread(__unused void *parameter, __unused wait_result_t result)
{
	battmgr.runs = true;
	for (unsigned ms = 0; ms < 15000 && battmgr.wanted && !glink.channel[CHANNEL_PMIC].open; ms += 10) {
		sleep_ms(10);
	}
	if (!glink.channel[CHANNEL_PMIC].open) {
		tell("adsp: battmgr: the DSP has not opened PMIC_RTR_ADSP_APPS: nothing is asked\n");
		battmgr.runs = false;
		thread_terminate(current_thread());
	}
	{
		/*
		 * Notices asked for first, as Linux's qcom_battmgr does once the charger's domain is up
		 * (BATTMGR_REQUEST_NOTIFICATION, sent as a notice, four words of nothing): on dada the firmware
		 * answered no property before it.
		 */
		struct {
			uint32_t owner, type, opcode;
			uint32_t battery, power_state, low_capacity, high_capacity;
		} enable = { BATTMGR_OWNER, BATTMGR_NOTICE, 0x4, 0, 0, 0, 0 };
		int sent = glink_send(&glink, &glink.channel[CHANNEL_PMIC], &enable, sizeof(enable));

		if (sent != 0) {
			tell("adsp: battmgr: notices asked for (opcode 4) failed: %d\n", sent);
		} else {
			say("adsp: battmgr: notices asked for (opcode 4): %d\n", sent);
		}
		sleep_ms(200);
	}
	{
		/* boot-arg battmgr=2: every property once, for the log (which number is which on this phone's firmware) */
		uint32_t mode = 1;
		bool xiaomi_mca = dada && (!hakios_soc_device() || strcmp(hakios_soc_device(), "nx789j") != 0);

		PE_parse_boot_argn("battmgr", &mode, sizeof(mode));
		if (xiaomi_mca && mode == 2) {
			static const uint32_t ids[] = { 0x2001, 0x2002, 0x2026, 0x2027, 0x202a, 0x20002, 0x1, 0x3, 0x4, 0xc,
				0x2029, 0x200c, 0x2008 };

			for (unsigned i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
				uint32_t v = 0;
				bool ok = mca_get(ids[i], &v);

				tell("adsp: battmgr: MCA property %#x: %s %u (%d)\n", ids[i], ok ? "" : "NO ANSWER", v, (int)v);
			}
			mode = 1;
		}
		for (uint32_t p = 0; mode == 2 && p < 32; p++) {
			uint32_t v = 0;
			bool ok = battmgr_get(BATTMGR_BATTERY_GET, p, &v);

			tell("adsp: battmgr: battery property %u: %s %u (%d)\n", p, ok ? "" : "NO ANSWER", v, (int)v);
		}
		for (uint32_t p = 0; mode == 2 && p < 16; p++) {
			uint32_t v = 0;
			bool ok = battmgr_get(BATTMGR_USB_GET, p, &v);

			tell("adsp: battmgr: USB property %u: %s %u (%d)\n", p, ok ? "" : "NO ANSWER", v, (int)v);
		}
	}
	{
		bool xiaomi_mca = dada && (!hakios_soc_device() || strcmp(hakios_soc_device(), "nx789j") != 0);
	for (unsigned round = 0; xiaomi_mca && battmgr.wanted && glink.up && glink.channel[CHANNEL_PMIC].open; round++) {
		/*
		 * dada: what the charge manager knows -- the pack's voltage (mV), current (mA, more than 0 while it
		 * takes charge), temperature (whole degrees), the charge's status (Linux's numbers: 4 full) and the
		 * bus's voltage (uV: a charger is there above 4 V). The percentage is the fuel gauge's, a TI
		 * bq27z561 on an I2C bus of the application processor's that this kernel does not drive yet: until
		 * it does, it is read off the voltage (a Li-ion cell's resting curve, 3.4 V empty, 4.4 V full),
		 * and a status of full is 100.
		 */
		static const struct { uint32_t mv, hundredths; } curve[] = { { 3400, 0 }, { 3600, 500 }, { 3700, 1500 },
			{ 3750, 3000 }, { 3800, 4500 }, { 3850, 5500 }, { 3950, 7000 }, { 4050, 8000 }, { 4150, 8800 },
			{ 4250, 9400 }, { 4350, 9800 }, { 4400, 10000 } };
		struct redwood_battery_state b = { .size = sizeof(b) };
		uint32_t mv = 0, ma = 0, deg = 0, status = 0, bus = 0, percent = 0;
		bool gauge = false;
		bool good = mca_get(MCA_PACK_VBAT, &mv) && mca_get(MCA_PACK_IBAT, &ma) && mca_get(MCA_PACK_TBAT, &deg) &&
		    mca_get(MCA_CHG_STATUS, &status);

		(void)mca_get(0x20002, &bus);
		if (good) {
			if (mv <= curve[0].mv) {
				percent = 0;
			} else if (mv >= curve[sizeof(curve) / sizeof(curve[0]) - 1].mv) {
				percent = 10000;
			} else {
				for (unsigned i = 1; i < sizeof(curve) / sizeof(curve[0]); i++) {
					if (mv < curve[i].mv) {
						percent = curve[i - 1].hundredths + (curve[i].hundredths - curve[i - 1].hundredths) *
						    (mv - curve[i - 1].mv) / (curve[i].mv - curve[i - 1].mv);
						break;
					}
				}
			}
			if (status == 4) {
				percent = 10000;
			}
			{
				/* the fuel gauge's own figures, where it answers (boot-arg dadagauge=1) */
				extern bool hakios_dada_gauge_read(uint32_t *, uint32_t *, uint32_t *, uint32_t *, uint32_t *,
				    int32_t *);
				uint32_t soc, remaining, full, design, cycles;
				int32_t current;

				if (hakios_dada_gauge_read(&soc, &remaining, &full, &design, &cycles, &current)) {
					percent = soc * 100;
					b.charge_uah = (int32_t)remaining * 1000;
					b.full_uah = (int32_t)full * 1000;
					b.design_uah = (int32_t)design * 1000;
					b.cycles = (int32_t)cycles;
					gauge = true;
				}
			}
			b.percent_hundredths = (int32_t)percent;
			b.voltage_uv = (int32_t)mv * 1000;
			b.current_ua = (int32_t)ma * 1000;
			b.temperature_hundredths = (int32_t)deg * 100;
			{
				/*
				 * The temperature told to iOS is 35 degrees at most (boot-arg battmgr_tempcap=C, 0: as it is).
				 * iOS judges a battery's heat by an iPhone's, and the Xiaomi 15's is at 43 to 45 while it charges
				 * and runs: told so, iOS dimmed the whole display to almost black for heat (runs adsp11-15; with
				 * the cap, adsp16, it stayed bright). The log has the real figure.
				 */
				uint32_t cap = 35;

				PE_parse_boot_argn("battmgr_tempcap", &cap, sizeof(cap));
				if (cap != 0 && deg > cap) {
					b.temperature_hundredths = (int32_t)cap * 100;
				}
			}
			b.present = true;
			b.external = bus > 4000000;
			b.status = (int32_t)status;
			if (!gauge) {
				b.design_uah = 5300000;
				b.full_uah = 5300000;
				b.charge_uah = (int32_t)((uint64_t)5300000 * percent / 10000);
			}
			b.usb_voltage_uv = (int32_t)bus;
			b.usb_temp_deci_c = -2730;
			b.usb_typec_compliant = -1;
			b.usb_scope = -1;
			b.typec_cc_orient = -1;
			redwood_battery_report(&b);
		}
		if (round < 3 || round % 6 == 0 || !good) {
			tell("adsp: battmgr: %s %u mV, %d mA, %u degrees, status %u, bus %u uV: %u.%02u%% (%s)\n",
			    good ? "the charge manager says:" : "NO ANSWER to all of", mv, (int)ma, deg, status, bus, percent / 100,
			    percent % 100, gauge ? "the gauge's" : "from the voltage");
		}
		for (unsigned ms = 0; ms < BATTMGR_SECONDS * 1000 && battmgr.wanted && glink.up; ms += 50) {
			sleep_ms(50);
		}
	}
		battmgr_chgr_probe_ro();
		lck_mtx_lock(&battmgr_lock);
		battmgr.event_driven = 1u;
		lck_mtx_unlock(&battmgr_lock);
		bool woken = false, battmgr_soon = false;
		int32_t prev_ext = -1, prev_status = -1;
		uint32_t prev_real_type = 0, prev_vmax = 0, prev_cmax = 0;
		struct battmgr_chg_policy_w62 w62_pol;
		bzero(&w62_pol, sizeof(w62_pol));
		bool w62_hw_bypass_written = false, w62_hw_bypass_val = false;
		bool w62_hw_screen_written = false, w62_hw_screen_val = false;
		bool w62_hw_fcc_written = false;
		uint32_t w62_hw_fcc_ma = 0u;
		bool w62_hw_limit_written = false, w62_hw_limit_en = false;
		uint32_t w62_hw_limit_soc = 0u;
		uint32_t w62_fcc_max_ma = W62_FCC_DEFAULT_2S_MAX_MA;
		uint32_t w62_fcc_live_ma = 0u, w62_smb139x = 0u, w62_chg_mode = 0u, w62_batt_type = 2u;
		int32_t  w62_usb_susp = -1;
		uint32_t w62_wr_ok = 0u, w62_wr_err = 0u;
		bool     w62_probed_static = false;
	for (unsigned round = 0; !xiaomi_mca && battmgr.wanted && glink.up && glink.channel[CHANNEL_PMIC].open; round++) {
		struct redwood_battery_state b = { .size = sizeof(b) };
		uint32_t capacity = 0, status = 0, present = 0, volt = 0, curr = 0, temp = 0, usb = 0;
		uint32_t usb_type = 0, usb_volt = 0, usb_volt_max = 0, usb_curr = 0, usb_curr_max = 0;
		uint32_t usb_icl = 0, usb_adap_type = 0, usb_real_type = 0, charge = 0, opt_val = 0;
		int32_t usb_temp_deci_c = -2730, usb_typec_compliant = -1, usb_scope = -1, typec_cc_orient = -1;
		int32_t batt_health = 0;
		/* Standard Qualcomm SM8750 qcom_battmgr.c has no +1 Xiaomi property shift above 9: temp=12, chg=14, cyc=15, des=16, full=17. */
		uint32_t off = dada ? 1u : 0u;
		static uint32_t full, design, cycles, cached_charge;
		static uint32_t cached_usb_type, cached_usb_volt, cached_usb_volt_max, cached_usb_curr, cached_usb_curr_max;
		static uint32_t cached_usb_icl, cached_usb_adap_type, cached_usb_real_type;
		static int32_t cached_usb_temp = -2730, cached_usb_typec_compliant = -1, cached_usb_scope = -1;
		static int32_t cached_typec_cc_orient = -1, cached_batt_health = 0;
		bool ctrl_dirty = false;
		uint32_t cfg_bypass_mode, cfg_bypass_floor, cfg_limit_soc, cfg_thermal_en;
		lck_mtx_lock(&battmgr_lock);
		ctrl_dirty = battmgr.ctrl_dirty;
		battmgr.ctrl_dirty = false;
		cfg_bypass_mode = battmgr.ctrl_bypass_mode;
		cfg_bypass_floor = battmgr.ctrl_bypass_floor;
		cfg_limit_soc = battmgr.ctrl_limit_soc;
		cfg_thermal_en = battmgr.ctrl_thermal_en;
		lck_mtx_unlock(&battmgr_lock);
		bool panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
		bool full_poll = battmgr_should_full_poll(round, panel_dark, woken || ctrl_dirty, battmgr_soon);
		bool good = battmgr_get(BATTMGR_BATTERY_GET, BATT_CAPACITY, &capacity) &&
		    battmgr_get(BATTMGR_BATTERY_GET, BATT_STATUS, &status) &&
		    battmgr_get(BATTMGR_BATTERY_GET, BATT_PRESENT, &present) &&
		    battmgr_get(BATTMGR_BATTERY_GET, BATT_VOLT_NOW, &volt) &&
		    battmgr_get(BATTMGR_BATTERY_GET, BATT_CURR_NOW, &curr) &&
		    battmgr_get(BATTMGR_BATTERY_GET, BATT_TEMP - off, &temp) &&
		    battmgr_get(BATTMGR_USB_GET, USB_ONLINE, &usb);

		if (good) {
			uint32_t cap = 35;
			bool ext_now = false;
			if (!full_poll && ((usb != 0 ? 1 : 0) != prev_ext || (int32_t)status != prev_status)) {
				full_poll = true;
			}
			if (full_poll) {
				/* (what may be missing without harm, and the capacities and the cycles only now and then: they hardly change) */
				(void)battmgr_get(BATTMGR_BATTERY_GET, BATT_CHG_COUNTER - off, &charge);
				if (battmgr_get(BATTMGR_BATTERY_GET, BATT_HEALTH, &opt_val)) {
					batt_health = (int32_t)opt_val;
				}
				bool usb_volt_ok = battmgr_get(BATTMGR_USB_GET, USB_VOLT_NOW, &usb_volt);
				if (usb) {
					(void)battmgr_get(BATTMGR_USB_GET, USB_TYPE, &usb_type);
					(void)battmgr_get(BATTMGR_USB_GET, USB_VOLT_MAX, &usb_volt_max);
					(void)battmgr_get(BATTMGR_USB_GET, USB_CURR_NOW, &usb_curr);
					(void)battmgr_get(BATTMGR_USB_GET, USB_CURR_MAX, &usb_curr_max);
					(void)battmgr_get(BATTMGR_USB_GET, USB_INPUT_CURR_LIMIT, &usb_icl);
					(void)battmgr_get(BATTMGR_USB_GET, USB_ADAP_TYPE, &usb_adap_type);
					(void)battmgr_get(BATTMGR_USB_GET, USB_REAL_TYPE, &usb_real_type);
					if (battmgr_get(BATTMGR_USB_GET, USB_TYPEC_COMPLIANT, &opt_val)) {
						usb_typec_compliant = (int32_t)opt_val;
					}
					if (battmgr_get(BATTMGR_USB_GET, USB_SCOPE, &opt_val)) {
						usb_scope = (int32_t)opt_val;
					}
				}
				/* Immediate unplug detection: VBUS collapsed (<3.8 V) with no active protocol or USB_ONLINE=0 */
				ext_now = (usb != 0) && !(usb_volt_ok && usb_volt < 3800000u && usb_real_type == 0u && usb_adap_type == 0u);
				if (!ext_now) {
					usb_type = usb_volt = usb_volt_max = usb_curr = usb_curr_max = usb_icl = 0;
					usb_adap_type = usb_real_type = 0;
					if (status == 1u && (int32_t)curr < 0) {
						status = 2u;    /* POWER_SUPPLY_STATUS_DISCHARGING */
					}
				}
				/* NX789J returns USB_TEMP=0 when the connector thermistor is unpopulated; keep -2730 ("na"). */
				if (battmgr_get(BATTMGR_USB_GET, USB_TEMP, &opt_val) && (int32_t)opt_val > 0) {
					usb_temp_deci_c = (int32_t)opt_val;
				}
				if (battmgr_get(BATTMGR_BATTERY_GET, BATT_TYPEC_CC_ORIENT, &opt_val)) {
					typec_cc_orient = (int32_t)opt_val;
				}
				battmgr_input_limit(usb_icl, usb_volt, ext_now);
				if (round % 30 == 0 || full == 0) {
					(void)battmgr_get(BATTMGR_BATTERY_GET, BATT_CHG_FULL - off, &full);
					(void)battmgr_get(BATTMGR_BATTERY_GET, BATT_CHG_FULL_DESIGN - off, &design);
					(void)battmgr_get(BATTMGR_BATTERY_GET, BATT_CYCLE_COUNT - off, &cycles);
				}
				cached_charge = charge;
				cached_batt_health = batt_health;
				cached_usb_type = usb_type;
				cached_usb_volt = usb_volt;
				cached_usb_volt_max = usb_volt_max;
				cached_usb_curr = usb_curr;
				cached_usb_curr_max = usb_curr_max;
				cached_usb_icl = usb_icl;
				cached_usb_adap_type = usb_adap_type;
				cached_usb_real_type = usb_real_type;
				cached_usb_temp = usb_temp_deci_c;
				cached_usb_typec_compliant = usb_typec_compliant;
				cached_usb_scope = usb_scope;
				cached_typec_cc_orient = typec_cc_orient;
			} else {
				/* Steady dark slim poll (7 dynamic RPCs): reuse cached slow/adapter fields. */
				charge = cached_charge;
				batt_health = cached_batt_health;
				ext_now = (usb != 0);
				if (ext_now) {
					usb_type = cached_usb_type;
					usb_volt = cached_usb_volt;
					usb_volt_max = cached_usb_volt_max;
					usb_curr = cached_usb_curr;
					usb_curr_max = cached_usb_curr_max;
					usb_icl = cached_usb_icl;
					usb_adap_type = cached_usb_adap_type;
					usb_real_type = cached_usb_real_type;
					usb_typec_compliant = cached_usb_typec_compliant;
					usb_scope = cached_usb_scope;
				} else if (status == 1u && (int32_t)curr < 0) {
					status = 2u;    /* POWER_SUPPLY_STATUS_DISCHARGING */
				}
				usb_temp_deci_c = cached_usb_temp;
				typec_cc_orient = cached_typec_cc_orient;
			}
			/* Record uncapped raw battery temp (0.1 C) & read-only BATT_HEALTH telemetry */
			int32_t raw_batt_dc = ((int32_t)temp >= 0 ? ((int32_t)temp + 5) : ((int32_t)temp - 5)) / 10;
			lck_mtx_lock(&battmgr_lock);
			battmgr.raw_batt_deci_c = raw_batt_dc;
			battmgr.batt_health = batt_health;
			lck_mtx_unlock(&battmgr_lock);

			/*
			 * Wave-62 NX789J stock PD/PPS thermal FCC, screen_is_on sync, charge health cap,
			 * and RedMagic bypass charging (only on SM8750; zero writes when state unchanged).
			 */
			if (hakios_soc_is_sm8750()) {
				bool did_write = false;
				if (!w62_probed_static) {
					w62_probed_static = true;
					if (battmgr_get(BATTMGR_BATTERY_GET, BATT_CHG_CTRL_LIM_MAX, &opt_val) &&
					    opt_val >= W62_FCC_MIN_MA * 1000u && opt_val <= W62_FCC_MAX_MA * 1000u) {
						w62_fcc_max_ma = opt_val / 1000u;
					}
					if (battmgr_get(BATTMGR_BATTERY_GET, BATT_BATTERY_TYPE, &opt_val) && opt_val != 0u) {
						w62_batt_type = opt_val;
					}
					if (battmgr_get(BATTMGR_BATTERY_GET, BATT_CHARGE_MODE, &opt_val)) {
						w62_chg_mode = opt_val;
					}
				}
				if (full_poll || ctrl_dirty) {
					if (battmgr_get(BATTMGR_BATTERY_GET, BATT_CHG_CTRL_LIM, &opt_val)) {
						w62_fcc_live_ma = opt_val / 1000u;
					}
					if (battmgr_get(BATTMGR_BATTERY_GET, BATT_SMB139X_STATE, &opt_val)) {
						w62_smb139x = opt_val;
					}
					if (battmgr_get(BATTMGR_USB_GET, USB_SUSPEND, &opt_val)) {
						w62_usb_susp = (int32_t)opt_val;
					}
				}
				/* Force hardware re-sync on fresh USB attach */
				if (ext_now && prev_ext == 0) {
					w62_hw_fcc_written = false;
					w62_hw_bypass_written = false;
					w62_hw_screen_written = false;
				}
				struct battmgr_chg_inputs_w62 cin;
				bzero(&cin, sizeof(cin));
				cin.bypass_mode = cfg_bypass_mode;
				cin.bypass_floor = cfg_bypass_floor;
				cin.limit_soc = cfg_limit_soc;
				cin.thermal_ctrl_en = cfg_thermal_en;
				cin.usb_online = ext_now;
				cin.usb_max_mw = ext_now ? (((int64_t)(usb_volt_max / 1000u) * (int64_t)(usb_curr_max / 1000u)) / 1000LL) : 0LL;
				cin.usb_vbus_mv = ext_now ? (int32_t)(usb_volt / 1000u) : 0;
				cin.usb_icl_ma = ext_now ? (int32_t)(usb_icl / 1000u) : 0;
				cin.soc_pct = (int32_t)((capacity + 50u) / 100u);
				cin.panel_dark = panel_dark;
				cin.raw_batt_dc = raw_batt_dc;
				cin.batt_health = batt_health;
				cin.soc_temp_dc = (hakios_dada_cpu_soc_temp_dc != NULL) ? hakios_dada_cpu_soc_temp_dc() : -2730;
				cin.gpu_busy_pct = (hakios_dada_cpu_gpu_busy_pct != NULL) ? hakios_dada_cpu_gpu_busy_pct() : 0u;
				cin.fcc_max_ma = w62_fcc_max_ma;
				cin.battery_type = w62_batt_type;
				redwood_adsp_chg_policy_step_w62(&w62_pol, &cin);

				/* A. Sync screen_is_on (prop 37) to ADSP when changed */
				bool scr_want = (w62_pol.screen_on_want != 0u);
				if (!w62_hw_screen_written || w62_hw_screen_val != scr_want) {
					if (battmgr_battery_set_w62(BATT_SCREEN_IS_ON, scr_want ? 1u : 0u, false)) {
						w62_hw_screen_written = true;
						w62_hw_screen_val = scr_want;
						w62_wr_ok++;
						did_write = true;
					} else {
						w62_wr_err++;
					}
				}

				/* B. Apply RedMagic Bypass Charging (prop 30: 0=bypass, 0xffffffff=normal) */
				bool bypass_want = (w62_pol.bypass_active != 0u);
				if ((!w62_hw_bypass_written && bypass_want) ||
				    (w62_hw_bypass_written && w62_hw_bypass_val != bypass_want)) {
					uint32_t en_word = bypass_want ? 0u : 0xffffffffu;
					if (battmgr_battery_set_w62(BATT_CHARGING_ENABLED, en_word, false)) {
						w62_hw_bypass_written = true;
						w62_hw_bypass_val = bypass_want;
						w62_wr_ok++;
						did_write = true;
						if (!bypass_want) {
							/* Force immediate thermal FCC restore after exiting bypass */
							w62_hw_fcc_written = false;
						}
						tell("adsp: battmgr: bypass charging %s (mode=%u rsn=%u soc=%d%% vbus=%dmV icl=%dmA)\n",
						    bypass_want ? "ENGAGED" : "RELEASED",
						    cfg_bypass_mode, w62_pol.bypass_reason, cin.soc_pct,
						    cin.usb_vbus_mv, cin.usb_icl_ma);
					} else {
						w62_wr_err++;
						/* Fail-closed: reflect actual HW state if engage failed */
						w62_pol.bypass_active = (w62_hw_bypass_written && w62_hw_bypass_val) ? 1u : 0u;
					}
				} else if (w62_hw_bypass_written) {
					w62_pol.bypass_active = w62_hw_bypass_val ? 1u : 0u;
				}

				/* C. Apply stock NX789J thermal FCC cap (prop 10) ONLY while NOT in bypass */
				if (ext_now && w62_pol.bypass_active == 0u) {
					if (cfg_thermal_en != 0u) {
						if (!w62_hw_fcc_written || w62_hw_fcc_ma != w62_pol.target_fcc_ma) {
							if (battmgr_battery_set_w62(BATT_CHG_CTRL_LIM, w62_pol.target_fcc_ma * 1000u, false)) {
								w62_hw_fcc_written = true;
								w62_hw_fcc_ma = w62_pol.target_fcc_ma;
								w62_wr_ok++;
								did_write = true;
							} else {
								w62_wr_err++;
							}
						}
					} else if (w62_hw_fcc_written) {
						/* User disabled thermal_ctrl: restore stock max FCC once */
						if (battmgr_battery_set_w62(BATT_CHG_CTRL_LIM, w62_fcc_max_ma * 1000u, false)) {
							w62_hw_fcc_written = false;
							w62_hw_fcc_ma = w62_fcc_max_ma;
							w62_wr_ok++;
							did_write = true;
						} else {
							w62_wr_err++;
						}
					}
				}

				/* D. Apply optional charge health SOC limit (opcode 0x48 + prop 24) */
				bool lim_want = (w62_pol.limit_en_want != 0u);
				if ((!w62_hw_limit_written && lim_want) ||
				    (w62_hw_limit_written && (w62_hw_limit_en != lim_want ||
				    (lim_want && w62_hw_limit_soc != w62_pol.limit_target_soc)))) {
					bool ok_lim = true;
					if (lim_want) {
						ok_lim = battmgr_charge_ctrl_set_w62(1u, w62_pol.limit_target_soc, w62_pol.limit_delta_soc) &&
						    battmgr_battery_set_w62(BATT_CHARGE_CONTROL_EN, 1u, false);
					} else {
						ok_lim = battmgr_battery_set_w62(BATT_CHARGE_CONTROL_EN, 0u, false);
					}
					if (ok_lim) {
						w62_hw_limit_written = true;
						w62_hw_limit_en = lim_want;
						w62_hw_limit_soc = w62_pol.limit_target_soc;
						w62_wr_ok++;
						did_write = true;
					} else {
						w62_wr_err++;
					}
				}

				/* Read back live FCC, status & USB_SUSPEND right after any control write */
				if (did_write) {
					if (battmgr_get(BATTMGR_BATTERY_GET, BATT_CHG_CTRL_LIM, &opt_val)) {
						w62_fcc_live_ma = opt_val / 1000u;
					}
					if (battmgr_get(BATTMGR_USB_GET, USB_SUSPEND, &opt_val)) {
						w62_usb_susp = (int32_t)opt_val;
					}
					(void)battmgr_get(BATTMGR_BATTERY_GET, BATT_STATUS, &status);
				}
				lck_mtx_lock(&battmgr_lock);
				battmgr.ctrl_telem.bypass_active = w62_pol.bypass_active;
				battmgr.ctrl_telem.bypass_reason = w62_pol.bypass_reason;
				battmgr.ctrl_telem.thermal_level = w62_pol.thermal_level;
				battmgr.ctrl_telem.fcc_target_ma = w62_pol.target_fcc_ma;
				battmgr.ctrl_telem.fcc_live_ma = w62_fcc_live_ma;
				battmgr.ctrl_telem.fcc_max_ma = w62_fcc_max_ma;
				battmgr.ctrl_telem.smb139x_state = w62_smb139x;
				battmgr.ctrl_telem.charge_mode = w62_chg_mode;
				battmgr.ctrl_telem.usb_suspend = w62_usb_susp;
				battmgr.ctrl_telem.screen_is_on = w62_hw_screen_val ? 1u : 0u;
				battmgr.ctrl_telem.battery_type = w62_batt_type;
				battmgr.ctrl_telem.writes_ok = w62_wr_ok;
				battmgr.ctrl_telem.writes_err = w62_wr_err;
				battmgr.ctrl_telem.bypass_entries = w62_pol.bypass_entries;
				battmgr.ctrl_telem.bypass_exits = w62_pol.bypass_exits;
				lck_mtx_unlock(&battmgr_lock);
			}

			b.percent_hundredths = (int32_t)capacity;
			b.voltage_uv = (int32_t)volt;
			b.current_ua = (int32_t)curr;
			b.temperature_hundredths = (int32_t)temp;
			PE_parse_boot_argn("battmgr_tempcap", &cap, sizeof(cap));
			if (cap != 0 && b.temperature_hundredths > (int32_t)(cap * 100)) {
				b.temperature_hundredths = (int32_t)(cap * 100);
			}
			b.present = present != 0;
			b.external = ext_now ? 1 : 0;
			b.status = (int32_t)status;
			b.charge_uah = (int32_t)charge;
			b.full_uah = full > 0 ? (int32_t)full : (dada ? 7050000 : 0);
			b.design_uah = design > 0 ? (int32_t)design : (dada ? 7050000 : 0);
			b.cycles = (int32_t)cycles;
			b.usb_type = (int32_t)usb_type;
			b.usb_voltage_uv = (int32_t)usb_volt;
			b.usb_current_ua = (int32_t)usb_curr;
			b.usb_volt_max_uv = (int32_t)usb_volt_max;
			b.usb_curr_max_ua = (int32_t)usb_curr_max;
			b.usb_icl_ua = (int32_t)usb_icl;
			b.usb_adap_type = (int32_t)usb_adap_type;
			b.usb_real_type = (int32_t)usb_real_type;
			b.usb_temp_deci_c = usb_temp_deci_c;
			b.usb_typec_compliant = usb_typec_compliant;
			b.usb_scope = usb_scope;
			b.typec_cc_orient = typec_cc_orient;
			redwood_battery_report(&b);

			battmgr_soon = (b.external != prev_ext) || (b.status != prev_status) ||
			    (usb_real_type != prev_real_type) || (usb_volt_max != prev_vmax) ||
			    (usb_curr_max != prev_cmax);
			prev_ext = b.external;
			prev_status = b.status;
			prev_real_type = usb_real_type;
			prev_vmax = usb_volt_max;
			prev_cmax = usb_curr_max;
		} else {
			battmgr_soon = false;
		}
		if (redwood_adsp_battmgr_should_log_w22(round, good, battmgr_soon, quiet)) {
			if (quiet && good) {
				tell("adsp: battmgr: ready (cap=%u.%02u%% st=%u %dmV %dmA %d.%dC usb=%u adap=%u/%u full=%u/%u uAh cyc=%u chgr=%u)\n",
				    capacity / 100u, capacity % 100u, status, (int)volt / 1000, (int)curr / 1000,
				    (int)temp / 100, ((int)temp < 0 ? -(int)temp : (int)temp) % 100 / 10,
				    (unsigned)b.external, usb_adap_type, usb_real_type, full, design, cycles,
				    battmgr.chgr_found ? (unsigned)battmgr.chgr_apid : 0u);
			} else {
				tell("adsp: battmgr: %s capacity %u (hundredths of a percent), status %u, present %u, %d uV, %d uA, temperature %d "
				    "(hundredths of a degree), charge %u uAh, USB online %u (type %u adap %u real %u, %u/%u uV, %u/%u uA, limit %u uA, cc %d)\n",
				    good ? "the DSP says:" : "NO ANSWER to all of", capacity, status, present, (int)volt, (int)curr, (int)temp,
				    charge, (unsigned)b.external, usb_type, usb_adap_type, usb_real_type, usb_volt, usb_volt_max, usb_curr, usb_curr_max, usb_icl,
				    typec_cc_orient);
				if (round % 30 == 0 && good) {
					tell("adsp: battmgr: full charge %u uAh, as designed %u uAh, %u cycles\n", full, design, cycles);
				}
			}
		}
		panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
		woken = battmgr_wait(battmgr_poll_interval_ms(good, battmgr_soon, woken, panel_dark));
	}
		/*
		 * Wave-62 fail-closed shutdown/reboot restore: NEVER leave the phone with
		 * BATT_CHARGING_ENABLED=0 (bypass) when leaving XNU for reboot/Android/UEFI.
		 */
		if (hakios_soc_is_sm8750() && !xiaomi_mca && glink.up && glink.channel[CHANNEL_PMIC].open) {
			if (w62_hw_bypass_written && w62_hw_bypass_val) {
				bool ok_r = battmgr_battery_set_w62(BATT_CHARGING_ENABLED, 0xffffffffu, true);
				tell("adsp: battmgr: shutdown bypass restore -> %s\n", ok_r ? "OK" : "ERR");
			}
			if (w62_hw_fcc_written) {
				(void)battmgr_battery_set_w62(BATT_CHG_CTRL_LIM, w62_fcc_max_ma * 1000u, true);
			}
			lck_mtx_lock(&battmgr_lock);
			battmgr.ctrl_telem.bypass_active = 0u;
			lck_mtx_unlock(&battmgr_lock);
		}
	}
	battmgr.runs = false;
	thread_terminate(current_thread());
}

static void
battmgr_start(void)
{
	thread_t thread;

	uint32_t wanted = 1;            /* (on with adsp=1 unless battmgr=0) */

	PE_parse_boot_argn("battmgr", &wanted, sizeof(wanted));
	if (wanted == 0 || battmgr.runs) {
		return;
	}
	if (option("battery")) {
		/* (the loader's way, through Qualcomm's UEFI charger drivers: one way to the battery at a time) */
		tell("adsp: battmgr: not with battery=1: the battery is asked about the loader's way\n");
		return;
	}
	battmgr.stopping = false;
	battmgr.wanted = true;
	if (kernel_thread_start(battmgr_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}

static void
battmgr_stop(void)
{
	lck_mtx_lock(&battmgr_lock);
	battmgr.stopping = true;
	battmgr.wanted = false;
	thread_wakeup((event_t)&battmgr.notified);
	lck_mtx_unlock(&battmgr_lock);
	for (unsigned ms = 0; ms < 2000 && battmgr.runs; ms++) {
		sleep_ms(1);
	}
	lck_mtx_lock(&battmgr_lock);
	battmgr.stopping = false;
	lck_mtx_unlock(&battmgr_lock);
}

/* ---- the link's thread ----------------------------------------------------------------------------- */

static void
link_thread(__unused void *parameter, __unused wait_result_t result)
{
	struct smp2p words, last;
	struct glink_packet *packet;
	bool gave_up = false;

	extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
	unsigned idle_loops = 0;
	uint32_t loop_kick_gen = __atomic_load_n(&link_kick_gen, __ATOMIC_ACQUIRE);
	uint32_t dark_idle_ms = ADSP_DARK_IDLE_DEFAULT_MS;
	uint32_t v26_coal = 1u;

	(void)PE_parse_boot_argn("adsp_dark_idle_ms", &dark_idle_ms, sizeof(dark_idle_ms));
	(void)PE_parse_boot_argn("v26_dark_coalesce", &v26_coal, sizeof(v26_coal));
	__atomic_store_n(&link_idle_loops_atomic, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&link_only_play_done, 0u, __ATOMIC_RELEASE);
	bzero(&last, sizeof(last));
	dsp_words(&last);
	while (link_wanted) {
		bool dark = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
		bool coalesce = (v26_coal != 0u);
		uint32_t sync_w = __atomic_load_n(&apr_sync_waiters, __ATOMIC_ACQUIRE);
		bool only_play = __atomic_load_n(&link_only_play_done, __ATOMIC_ACQUIRE) != 0u;
		uint32_t base_us = redwood_adsp_link_wait_us(idle_loops, dark, sync_w, only_play);
		uint32_t wait_us = redwood_adsp_link_wait_us_v26(base_us, idle_loops, dark, sync_w, only_play, dark_idle_ms);
		wait_us = redwood_adsp_link_wait_us_w21(wait_us, idle_loops, dark, sync_w, only_play);
		uint32_t cur_kick;

		adsp_link_sleep_us(wait_us, loop_kick_gen, adsp_link_dark_leeway_us(wait_us, dark, coalesce));
		cur_kick = __atomic_load_n(&link_kick_gen, __ATOMIC_ACQUIRE);
		if (cur_kick != loop_kick_gen) {
			/* Outbound TX kicked us out of deep sleep: stay at 1 ms poll until reply arrives */
			idle_loops = 0;
			loop_kick_gen = cur_kick;
		}
		if (!link_wanted) {
			break;
		}
		uint32_t db_before = doorbell.glink + doorbell.smp2p;
		doorbells();
		bool had_activity = (doorbell.glink + doorbell.smp2p) != db_before;
		bool saw_other_pkt = false, saw_play_done_pkt = false;
		if (dsp_words(&words) && memcmp(&words, &last, sizeof(words)) != 0) {
			had_activity = true;
			saw_other_pkt = true;
			last = words;
			dsp_listen(&words);
			if ((dsp_state(&words) & DSP_FATAL) && !gave_up) {
				gave_up = true;
				printf("adsp: link: THE AUDIO DSP SAYS IT HAS GIVEN UP (\"slave-kernel\" = %#x)\n", dsp_state(&words));
				show_crash_reason();
			}
		}
		for (;;) {
			unsigned from = CHANNELS;

			lck_mtx_lock(&glink_lock);
			glink_pump(&glink);
			packet = NULL;
			for (unsigned c = 0; c < CHANNELS && packet == NULL; c++) {
				struct glink_channel *channel = &glink.channel[c];

				if ((packet = channel->first) != NULL) {
					channel->first = packet->next;
					channel->last = channel->first == NULL ? NULL : channel->last;
					from = c;
				}
			}
			lck_mtx_unlock(&glink_lock);
			if (packet == NULL) {
				break;
			}
			had_activity = true;
			if (from == CHANNEL_QRTR) {
				saw_other_pkt = true;
				qrtr_input(packet->data, packet->length);
			} else if (from == CHANNEL_PMIC) {
				saw_other_pkt = true;
				battmgr_input(packet->data, packet->length);
			} else if (from == CHANNEL_FASTRPC) {
				redwood_adsp_fastrpc_rx_t cb = __atomic_load_n(&fastrpc_rx_cb, __ATOMIC_ACQUIRE);

				saw_other_pkt = true;
				if (cb != NULL) {
					cb(packet->data, packet->length);
				}
			} else {
				if (dada) {
					uint32_t gpr_op = 0;

					if (packet->length >= 24u) {
						memcpy(&gpr_op, packet->data + 20, sizeof(gpr_op));
					}
					if (gpr_op == 0x05001004u) { /* OP_WRITE_DONE */
						saw_play_done_pkt = true;
					} else {
						saw_other_pkt = true;
					}
					gpr_input(packet->data, packet->length);
				} else {
					saw_other_pkt = true;
					apr_input(packet->data, packet->length);
				}
			}
			kfree_data(packet, sizeof(*packet) + packet->length);
		}
		if (saw_other_pkt) {
			__atomic_store_n(&link_only_play_done, 0u, __ATOMIC_RELEASE);
		} else if (saw_play_done_pkt) {
			__atomic_store_n(&link_only_play_done, 1u, __ATOMIC_RELEASE);
		}
		if (had_activity) {
			idle_loops = 0;
		} else if (idle_loops < 1000) {
			idle_loops++;
		}
		__atomic_store_n(&link_idle_loops_atomic, idle_loops, __ATOMIC_RELEASE);
	}
	link_runs = false;
	thread_terminate(current_thread());
}

static void
link_stop(void)
{
	struct glink_packet *packet;

	if (link_runs) {
		link_wanted = false;
		adsp_link_wake(true);
		for (unsigned ms = 0; ms < 2000 && link_runs; ms++) {
			sleep_ms(1);
		}
		printf("adsp: link: %s; GLINK said %u and heard %u messages, QRTR sent %u and received %u datagrams, APR %u and %u "
		    "packets; its doorbells heard: GLINK %u, SMP2P %u\n", link_runs ? "THE THREAD DOES NOT END" : "down", glink.said,
		    glink.heard, qrtr_out, qrtr_in, apr_out, apr_in, doorbell.glink, doorbell.smp2p);
	}
	lck_mtx_lock(&glink_lock);
	glink.up = false;
	for (unsigned c = 0; c < CHANNELS; c++) {
		struct glink_channel *channel = &glink.channel[c];

		channel->open = false;
		while ((packet = channel->first) != NULL) {
			channel->first = packet->next;
			kfree_data(packet, sizeof(*packet) + packet->length);
		}
		channel->last = NULL;
	}
	lck_mtx_unlock(&glink_lock);
	if (!leaving) {
		lck_mtx_lock(&qrtr_srv_lock);
		bzero(qrtr_servers, sizeof(qrtr_servers));
		lck_mtx_unlock(&qrtr_srv_lock);
	} else {
		bzero(qrtr_servers, sizeof(qrtr_servers));
	}
	qrtr_peer = 0;
}

/* ---- step 8: GLINK's queues, looked at -------------------------------------------------------------- */

static bool
step_queues(void)
{
	struct glink_message message;
	uint32_t head, tail;

	announce("find GLINK's descriptor and the two queues, and read what the audio DSP has put into its own");
	if (!glink_find()) {
		printf("adsp: %u: GLINK's items are not all there, or not of a shape this knows (descriptor %#x, ours %#x of %u bytes, "
		    "the DSP's %#x of %u)\n", step, glink.descriptor, glink.ours, glink.ours_size, glink.theirs, glink.theirs_size);
		return false;
	}
	head = smem_word(glink.descriptor + GLINK_THEIR_HEAD);
	tail = smem_word(glink.descriptor + GLINK_THEIR_TAIL);
	printf("adsp: %u: our queue: %u bytes at %#lx, written to %#x, read by the DSP to %#x; the DSP's: %u bytes at %#lx, written "
	    "to %#x, read by us to %#x\n", step, glink.ours_size, SMEM_PHYS + glink.ours, smem_word(glink.descriptor + GLINK_OUR_HEAD),
	    smem_word(glink.descriptor + GLINK_OUR_TAIL), glink.theirs_size, SMEM_PHYS + glink.theirs, head, tail);
	for (uint32_t at = 0, shown = 0; at + sizeof(message) <= head && head < glink.theirs_size && tail == 0 && shown < 8; shown++) {
		char name[33] = "";
		uint32_t length = sizeof(message);

		glink_peek(&glink, &message, at, sizeof(message));
		if (message.command == GLINK_OPEN) {
			glink_peek(&glink, name, at + 8, message.param2 < 32 ? message.param2 : 32);
			length += message.param2;
		}
		printf("adsp: %u:   in the DSP's queue at %#x: %s %u %#x %s\n", step, at, glink_name(message.command), message.param1,
		    message.param2, name);
		if (message.command != GLINK_VERSION && message.command != GLINK_OPEN) {
			break;
		}
		at += (length + 7) & ~7u;
	}
	return true;
}

/* ---- step 9: GLINK, spoken -------------------------------------------------------------------------- */

static bool
step_link(void)
{
	thread_t thread;
	uint64_t began;

	if (!dsp_started || glink.descriptor == 0) {
		return false;
	}
	announce("take up GLINK with the audio DSP: our version, then whatever its messages call for; a thread of ours listens "
	    "from here on, every millisecond");
	snprintf(last_write, sizeof(last_write), "step %u took up GLINK", step);
	lck_mtx_lock(&glink_lock);
	glink.features = GLINK_INTENT_REUSE;
	glink.agreed = glink.broken = false;
	glink.said = glink.heard = 0;
	for (unsigned c = 0; c < CHANNELS; c++) {
		struct glink_channel *channel = &glink.channel[c];

		channel->asked = channel->acknowledged = channel->open = false;
		channel->theirs = channel->our_intent_count = 0;
		bzero(channel->their_intents, sizeof(channel->their_intents));
	}
	apr_in = apr_out = 0;
	audio_up = false;
	bzero(glink.others, sizeof(glink.others));
	glink.trace = 0; /* Wave 18: suppress routine GLINK handshake/intent chatter; errors always print */
	glink.up = true;
	qrtr_hellos = qrtr_in = qrtr_out = qrtr_lookups = 0;
	doorbell.since = began = now_us();
	glink_say(&glink, GLINK_VERSION, GLINK_VERSION_1, glink.features, NULL, 0);
	lck_mtx_unlock(&glink_lock);
	link_wanted = link_runs = true;
	if (kernel_thread_start(link_thread, NULL, &thread) != KERN_SUCCESS) {
		link_wanted = link_runs = false;
		printf("adsp: %u: no thread\n", step);
		return false;
	}
	thread_deallocate(thread);
	for (unsigned ms = 0; ms < 5000 && !glink.channel[CHANNEL_QRTR].open && !glink.broken; ms++) {
		sleep_ms(1);
	}
	sleep_ms(50);
	printf("adsp: %u: %llu ms after our version: versions %s (features %#x); the channel \"IPCRTR\" is %s, \"apr_audio_svc\" %s; "
	    "the DSP also opened \"%s\" \"%s\" \"%s\" \"%s\"\n", step, (now_us() - began) / 1000, glink.agreed ? "agreed" :
	    "NOT AGREED", glink.features, glink.channel[CHANNEL_QRTR].open ? "OPEN" : "NOT OPEN",
	    glink.channel[CHANNEL_APR].open ? "OPEN" : "NOT OPEN", glink.others[0], glink.others[1], glink.others[2], glink.others[3]);
	return glink.channel[CHANNEL_QRTR].open;
}

/* ---- step 10: QRTR ---------------------------------------------------------------------------------- */

static bool
step_qrtr(void)
{
	unsigned services = 0;

	if (!glink.channel[CHANNEL_QRTR].open) {
		return false;
	}
	PE_parse_boot_argn("adsp_listen", &listen_seconds, sizeof(listen_seconds));
	announce("listen to QRTR on the channel: the DSP's hello (answered from the link's thread), and the services it tells of");
	for (unsigned ms = 0; ms < listen_seconds * 1000; ms++) {
		sleep_ms(1);
	}
	for (unsigned i = 0; i < sizeof(qrtr_servers) / sizeof(qrtr_servers[0]); i++) {
		services += qrtr_servers[i].there;
	}
	printf("adsp: %u: after %u s: %s; the DSP is node %u and has told of %u services; it looked for %u of ours; QRTR received %u "
	    "and sent %u datagrams\n", step, listen_seconds, qrtr_hellos ? "HELLO BOTH WAYS" : "NO HELLO FROM THE DSP", qrtr_peer,
	    services, qrtr_lookups, qrtr_in, qrtr_out);
	return qrtr_hellos != 0;
}

/* ---- step 11: APR ---------------------------------------------------------------------------------- */

static bool
step_apr(void)
{
	uint32_t wait_seconds = 10, asked = 0, state = 0;
	uint64_t began = now_us();

	PE_parse_boot_argn("adsp_apr_wait", &wait_seconds, sizeof(wait_seconds));
	if (dada) {
		/* dada: GPR on "adsp_apps", and the question is the APM's: is the signal processing framework up */
		announce("ask the audio DSP's APM over GPR whether its signal processing framework (SPF) is ready");
		for (unsigned ms = 0; ms < 3000 && !glink.channel[CHANNEL_APR].open; ms++) {
			sleep_ms(1);
		}
		if (!glink.channel[CHANNEL_APR].open) {
			printf("adsp: %u: the channel \"adsp_apps\" is not open: the DSP has not opened it\n", step);
			return false;
		}
		while (now_us() - began < wait_seconds * 1000000ull) {
			asked++;
			if (gpr_ask(GPR_APM, APM_CMD_GET_SPF_STATE, NULL, 0, true, 500) &&
			    apr_answer.opcode == APM_CMD_RSP_GET_SPF_STATE) {
				state = apr_answer.words[0];
				if (state == 1) {
					break;
				}
			}
			sleep_ms(200);
		}
		audio_up = state == 1;
		printf("adsp: %u: %s after %llu ms and %u questions (the last answer: opcode %#x, %u bytes, %#x)\n", step,
		    state == 1 ? "THE AUDIO DSP'S SPF IS READY" : "THE SPF DOES NOT SAY IT IS READY", (now_us() - began) / 1000,
		    asked, apr_answer.opcode, apr_answer.length, apr_answer.words[0]);
		return state == 1;
	}
	announce("ask the audio DSP's core service over APR whether the audio services are up (again and again, as Android "
	    "does), then which services it has");
	for (unsigned ms = 0; ms < 3000 && !glink.channel[CHANNEL_APR].open; ms++) {
		sleep_ms(1);
	}
	if (!glink.channel[CHANNEL_APR].open) {
		printf("adsp: %u: the channel \"apr_audio_svc\" is not open: the DSP has not opened it\n", step);
		return false;
	}
	while (now_us() - began < wait_seconds * 1000000ull) {
		asked++;
		if (apr_ask(APR_SVC_ADSP_CORE, AVCS_CMD_ADSP_EVENT_GET_STATE, NULL, 0, 500) &&
		    apr_answer.opcode == AVCS_CMDRSP_ADSP_EVENT_GET_STATE) {
			state = apr_answer.words[0];
			if (state == 1) {
				break;
			}
		}
		sleep_ms(200);
	}
	audio_up = state == 1;
	printf("adsp: %u: %s after %llu ms and %u questions (the last answer: opcode %#x, %u bytes, %#x)\n", step, state == 1 ?
	    "THE AUDIO SERVICES ARE UP" : "THE AUDIO SERVICES DO NOT SAY THEY ARE UP", (now_us() - began) / 1000, asked,
	    apr_answer.opcode, apr_answer.length, apr_answer.words[0]);
	if (apr_ask(APR_SVC_ADSP_CORE, AVCS_GET_VERSIONS, NULL, 0, 1000)) {
		char line[400];
		int at = 0;

		for (uint32_t i = 0; i < apr_answer.length / 4 && i < 64 && at < (int)sizeof(line) - 12; i++) {
			at += snprintf(line + at, sizeof(line) - (size_t)at, " %#x", apr_answer.words[i]);
		}
		printf("adsp: %u: the services and their versions (opcode %#x, %u bytes):%s\n", step, apr_answer.opcode,
		    apr_answer.length, line);
	} else {
		printf("adsp: %u: no answer to the question of the services' versions\n", step);
	}
	return state == 1;
}

/* ---- the steps, and their end ----------------------------------------------------------------------- */

static bool (*const steps[STEPS])(void) = {
	step_survey, step_firmware, step_mailbox, step_header, step_image, step_our_item, step_start, step_queues, step_link,
	step_qrtr, step_apr,
};

static bool keep;                       /* the DSP and the link stay up while the system runs (adsp_keep, adsp=1) */

static void
steps_over(uint32_t done)
{
	lck_mtx_lock(&dsp_lock);
	if (dsp_started && done == last_step && keep) {
		printf("adsp: THE AUDIO DSP STAYS ON while the system runs%s\n", link_runs ? ", and the link with it" : "");
	} else if (dsp_started) {
		dsp_shutdown("the steps are over");
	}
	lck_mtx_unlock(&dsp_lock);
}

/* When the run ends in order: a DSP that runs is shut down, for the next kernel to start again. */
void
redwood_adsp_stop(void)
{
	if (redwood_sensors_adsp_down != NULL) {
		redwood_sensors_adsp_down();
	}
	battmgr_stop();
	redwood_sound_dsp_down();               /* the amplifiers, the stream and the port first, while the DSP still listens */
	redwood_mic_dsp_down();                 /* and what the microphones' path has asked for */
	lck_mtx_lock(&dsp_lock);
	if (dsp_started) {
		unsigned services = 0;
		uint32_t node = qrtr_peer;
		bool down;

		for (unsigned i = 0; i < sizeof(qrtr_servers) / sizeof(qrtr_servers[0]); i++) {
			services += qrtr_servers[i].there;
		}
		down = dsp_shutdown("the run is about to end");
		/* (said again at the end: a long run's log keeps its beginning and its end, and the middle may be gone) */
		tell("adsp: the audio DSP is off: it had been up%s (node %u, %u services; audio services %s), it %s, and TrustZone %s\n",
		    node ? " and linked" : ", NOT LINKED", node, services, audio_up ? "up" : "NOT UP", stopped_by_its_word ?
		    "stopped when asked" : "DID NOT SAY IT HAD STOPPED", down ? "has shut it down" : "DID NOT SHUT IT DOWN");
	}
	lck_mtx_unlock(&dsp_lock);
}

/* The same on a panic's way back to the loader: one processor, interrupts off, no lock, no sleep. */
void
redwood_adsp_quiesce(void)
{
	if (redwood_sensors_quiesce != NULL) {
		redwood_sensors_quiesce();
	}
	redwood_sound_quiesce();                /* the amplifiers off, whatever the DSP's state */
	if (!dsp_started) {
		return;
	}
	leaving = true;
	new_from = ~0u;
	dsp_shutdown("the kernel is on its way back to the loader");
}

static void
run_steps(void)
{
	uint32_t done = 0;

	for (step = 1; step <= last_step; step++) {
		if (!steps[step - 1]()) {
			printf("adsp: step %u: FAILED; the steps after it are not attempted\n", step);
			break;
		}
		if (step >= new_from) {
			printf("adsp: step %u: done\n", step);
		}
		done = step;
	}
	step = done;
	new_from = STEPS + 1;
	steps_over(done);
	printf("adsp: over after step %u; %s\n", done, last_write);
}

static void
whole_thread(__unused void *parameter, __unused wait_result_t result)
{
	uint64_t began = now_us();
	unsigned services = 0;

	/* Skip rootfs/VFS wait when adsp.mdt is already available in ramdisk or UFS modem FAT16 */
	{
		uint64_t probe_sz = 0;
		if (redwood_image_file("fw", "adsp.mdt", &probe_sz, NULL) == NULL) {
			/* (the firmware may be on the root file system, which is not mounted yet when this begins: a minute at most) */
			for (unsigned waited = 0; waited < 300 && rootvnode == NULLVP; waited++) {
				sleep_ms(200);
			}
			/* (dada: the firmware is on the system volume, which is the root only once stage0 has moved to it from the
			 * small image -- so the file itself is waited for, two minutes at most) */
			for (unsigned waited = 0; dada && waited < 600; waited++) {
				vnode_t vnode = NULLVP;

				if (rootvnode != NULLVP && (vnode_lookup("/fw/adsp.mdt", 0, &vnode, vfs_context_kernel()) == 0 ||
				    vnode_lookup("/redwood/fw/adsp.mdt", 0, &vnode, vfs_context_kernel()) == 0)) {
					vnode_put(vnode);
					break;
				}
				sleep_ms(200);
			}
		}
	}
	run_steps();
	for (unsigned i = 0; i < sizeof(qrtr_servers) / sizeof(qrtr_servers[0]); i++) {
		services += qrtr_servers[i].there;
	}
	if ((step == STEPS || (dada && step == STEPS - 1)) && dsp_started) {
		/* (dada: step 11 is GPR's question; the battery needs only the link, so it starts after step 10 too) */
		tell("adsp: THE AUDIO DSP IS UP AND LINKED, its audio services up (APR), %llu ms after the kernel began on it (the "
		    "root's waited for included): node %u, %u services; it stays on\n", (now_us() - began) / 1000, qrtr_peer, services);
		redwood_sound_dsp_up();         /* (boot-arg sound=N: the speakers' path, redwood_sound.c) */
		redwood_mic_dsp_up();           /* (boot-arg mic=N: the microphones' path, redwood_mic.c) */
		battmgr_start();                /* (how the battery is, from the DSP; battmgr=0: not asked) */
		if (redwood_sensors_adsp_up != NULL) {
			redwood_sensors_adsp_up();
		}
	} else {
		tell("adsp: THE AUDIO DSP DID NOT COME UP: step %u failed (%s); see the kernel's own log for the steps\n", step + 1,
		    last_write);
	}
	thread_terminate(current_thread());
}

/* Called while the system starts (bsd/dev/redwood_input.c), after the Wi-Fi's start has been set going. */
/* ---- dadampss=1: the modem (MPSS) ---------------------------------------------------------------------
 *
 * ~/hakios-gpu2/patches/mpss-dada/spec.md: as mainline qcom_q6v5_pas.c boots sm8750's modem. Its image is the phone's own
 * (/vendor/modem_firmware/image, put into fw/ of the small image by userland/build.sh MODEM=1). The DSM regions handed to the
 * modem (assign_mem), its rails voted (cx.lvl 384, mss.lvl 320), AOP told (load_state), the companion image (PAS 0x26) and
 * the image (PAS 4) given to TrustZone, then the modem's SMP2P item (435, remote host 1) watched for READY. Then GLINK and
 * QRTR with it (mpss_link(), dadampss_link=0: not); no rmtfs yet. (Its IPCC doorbells, client 2, are heard by doorbells().)
 */
#define MPSS_PAS                4
#define MPSS_DTB_PAS            0x26
#define MPSS_MEM                0x8ba00000u
#define MPSS_MEM_SIZE           0x0f600000u
#define MPSS_DTB_MEM            0x9b000000u
#define MPSS_DTB_MEM_SIZE       0x00080000u
#define SMEM_MPSS               1
#define ITEM_SMP2P_MPSS         435
#define ITEM_MPSS_CRASH         421
#define SCM_ASSIGN_MEM          SCM_CALL(0x0c, 0x16)

static uint32_t
mpss_item(uint32_t item, uint32_t *size)
{
	static struct smem_item found[256];
	static const uint16_t hosts[2][2] = { { SMEM_US, SMEM_MPSS }, { SMEM_GLOBAL, SMEM_GLOBAL } };

	for (unsigned h = 0; h < 2; h++) {
		uint32_t cacheline = 0, partition_size = 0;
		uint32_t partition = smem_partition(hosts[h][0], hosts[h][1], &cacheline, &partition_size);
		unsigned count = partition ? smem_items(partition, cacheline, found, 256) : 0;

		for (unsigned i = 0; i < count && i < 256; i++) {
			if (found[i].item == item) {
				*size = found[i].size;
				return found[i].offset;
			}
		}
	}
	return 0;
}

/* a region of memory given to the modem (VMID 0xF MSS_MSA, read-write) from us (3 HLOS) */
static bool
mpss_assign(uint64_t address, uint64_t size)
{
	vm_offset_t page = 0;
	uint64_t answer = ~0ull, base;
	int32_t result;

	if (kmem_alloc(kernel_map, &page, PAGE_SIZE, KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
		return false;
	}
	base = kvtophys(page);
	*(uint32_t *)(page + 0) = 3;                            /* src: HLOS */
	*(uint64_t *)(page + 64) = address;                     /* struct qcom_scm_mem_map_info */
	*(uint64_t *)(page + 72) = size;
	*(uint32_t *)(page + 128) = 0xf;                        /* dest: MSS_MSA, perm RW (6) */
	*(uint32_t *)(page + 132) = 6;
	*(uint64_t *)(page + 192) = 4;                          /* the arguments past the fourth: src size, dest, dest size, 0 */
	*(uint64_t *)(page + 200) = base + 128;
	*(uint64_t *)(page + 208) = 24;
	*(uint64_t *)(page + 216) = 0;
	for (vm_offset_t line = page; line < page + PAGE_SIZE; line += 64) {
		__asm__ volatile ("dc civac, %0" : : "r" (line));
	}
	settle();
	scm_x5 = base + 192;
	result = scm("to give memory to the modem", SCM_ASSIGN_MEM, 0x1117, base + 64, 16, base, &answer);
	scm_x5 = 0;
	printf("mpss: %#llx (%#llx bytes) to the modem: %d, %#llx\n", address, size, result, answer);
	kmem_free(kernel_map, page, PAGE_SIZE);
	return result == 0;
}

/* copies into device-mapped memory (outside the kernel's RAM, mapped Device-GRE): aligned 8-byte stores only */
static void
io_copy(vm_offset_t to, const uint8_t *from, uint64_t size)
{
	uint64_t i = 0;

	for (; i + 8 <= size; i += 8) {
		uint64_t w;

		memcpy(&w, from + i, 8);
		*(volatile uint64_t *)(to + i) = w;
	}
	if (i < size) {
		uint64_t w = 0;

		memcpy(&w, from + i, size - i);
		*(volatile uint64_t *)(to + i) = w;
	}
}

static void
io_zero(vm_offset_t to, uint64_t size)
{
	for (uint64_t i = 0; i < size; i += 8) {
		*(volatile uint64_t *)(to + i) = 0;
	}
}

/* one image (modem or modem_dtb): its header to TrustZone, its place, its segments, authenticated and started */
static bool
mpss_image(const char *name, uint32_t pas, uint32_t memory, uint32_t memory_size)
{
	char file[32];
	const uint8_t *mdt;
	uint64_t mdt_size = 0, answer = ~0ull;
	uint32_t count, phoff, lowest = ~0u, highest = 0, setup;
	vm_offset_t page = 0, map;
	uint64_t header_phys;
	int32_t result;

	snprintf(file, sizeof(file), "%s.mdt", name);
	mdt = image_file(file, &mdt_size);
	if (mdt == NULL || mdt_size < 52 || mdt_size > PAGE_SIZE) {
		printf("mpss: no %s (or too big: %llu)\n", file, mdt_size);
		return false;
	}
	phoff = *(const uint32_t *)(mdt + 28);
	count = *(const uint16_t *)(mdt + 44);
	for (uint32_t i = 0; i < count; i++) {
		const struct elf_segment *g = (const struct elf_segment *)(mdt + phoff + 32 * i);

		if (g->type == 1 && !MDT_HASH(g->flags) && g->memory_size != 0) {
			lowest = MIN(lowest, g->paddr);
			highest = MAX(highest, g->paddr + g->memory_size);
		}
	}
	if (lowest == ~0u || highest - lowest > memory_size) {
		printf("mpss: %s: segments %#x..%#x do not fit %#x bytes\n", name, lowest, highest, memory_size);
		return false;
	}
	setup = ((highest - lowest) + 0xfff) & ~0xfffu;
	/*
	 * The header in memory below 4 GB (Android takes it from its CMA, alloc-ranges 0..4 GB; TrustZone refused a page of
	 * the kernel's, above, with 0xffcfffbb): the loader's lowdma, 2 MB in (the sound has the first 64 KB, the Wi-Fi 4 MB on)
	 */
	{
		uint64_t low = 0;

		if (!PE_parse_boot_argn("lowdma", &low, sizeof(low)) || low == 0) {
			printf("mpss: no lowdma= from the loader\n");
			return false;
		}
		header_phys = low + 0x200000 + (pas == MPSS_PAS ? 0 : PAGE_SIZE);
		page = ml_io_map_unmappable(header_phys, PAGE_SIZE, VM_WIMG_WCOMB);
		io_zero(page, PAGE_SIZE);
		io_copy(page, mdt, mdt_size);
		__builtin_arm_dsb(0xf);
	}
	result = scm("to take the modem's header", SCM_PAS_INIT_IMAGE, SCM_VALUE_AND_BUFFER, pas, header_phys, 0, &answer);
	printf("mpss: %s: header (PAS %#x): %d, %#llx\n", name, pas, result, answer);
	if (result != 0 || answer != 0) {
		return false;
	}
	result = scm("where the modem's image will be", SCM_PAS_MEM_SETUP, SCM_THREE_VALUES, pas, memory, setup, &answer);
	printf("mpss: %s: place %#x, %#x bytes: %d, %#llx\n", name, memory, setup, result, answer);
	if (result != 0 || answer != 0) {
		return false;
	}
	map = ml_io_map_unmappable(memory, memory_size, VM_WIMG_WCOMB);
	io_zero(map, ((highest - lowest) + 7) & ~7u);
	for (uint32_t i = 0; i < count; i++) {
		const struct elf_segment *g = (const struct elf_segment *)(mdt + phoff + 32 * i);
		const uint8_t *data;
		uint64_t size = 0;

		if (g->type != 1 || MDT_HASH(g->flags) || g->file_size == 0) {
			continue;
		}
		snprintf(file, sizeof(file), "%s.b%02u", name, i);
		data = image_file(file, &size);
		if (data == NULL || size < g->file_size) {
			printf("mpss: %s: no %s (%llu of %u bytes)\n", name, file, size, g->file_size);
			ml_io_unmap(map, memory_size);
			return false;
		}
		io_copy(map + (g->paddr - lowest), data, g->file_size);
	}
	__builtin_arm_dsb(0xf);
	ml_io_unmap(map, memory_size);
	printf("mpss: %s: %u segments written (%#x bytes)\n", name, count, highest - lowest);
	result = scm("to start the modem's image", SCM_PAS_AUTH_AND_RESET, SCM_ONE_VALUE, pas, 0, 0, &answer);
	printf("mpss: %s: authenticated and started (PAS %#x): %d, %#llx\n", name, pas, result, answer);
	return result == 0 && answer == 0;
}

/* our SMP2P item for the modem (428, partition 0/1): made and filled in as step_our_item() does for the audio DSP */
#define ITEM_SMP2P_MPSS_OURS    428
static bool
mpss_our_item(void)
{
	struct smp2p ours;
	uint32_t cacheline = 0, psize = 0, partition = smem_partition(SMEM_US, SMEM_MPSS, &cacheline, &psize), size = 0, item, name[4] = { 0 };

	if (partition == 0) {
		printf("mpss: no partition for us and the modem\n");
		return false;
	}
	item = mpss_item(ITEM_SMP2P_MPSS_OURS, &size);
	if (item == 0 && (!our_item_make_as(partition, ITEM_SMP2P_MPSS_OURS) || (item = mpss_item(ITEM_SMP2P_MPSS_OURS, &size)) == 0)) {
		printf("mpss: our SMP2P item could not be made\n");
		return false;
	}
	for (uint32_t at = 0; at < sizeof(ours); at += 4) {
		smem_poke(item + at, 0);
	}
	settle();
	smem_poke(item, SMP2P_MAGIC);
	smem_poke(item + SMP2P_AT_PROCESSORS, SMEM_US | SMEM_MPSS << 16);
	strlcpy((char *)name, OUR_ENTRY_STOP, sizeof(name));
	for (uint32_t word = 0; word < 4; word++) {
		smem_poke(item + SMP2P_AT_NAME(0) + 4 * word, name[word]);
	}
	smem_poke(item + SMP2P_AT_COUNTS, 16 | 1u << 16);
	smem_poke(item + SMP2P_AT_VERSION, SMP2P_RESTART_ACKS << 8);
	settle();
	smem_poke(item + SMP2P_AT_VERSION, SMP2P_RESTART_ACKS << 8 | SMP2P_VERSION);
	settle();
	need(&ipcc);
	if (!option("dadampss_noipcc")) {       /* the modem's doorbells to us enabled: without them it never comes up (w125m..w129m; w130m READY in 1.7 s) */
		wr(ipcc.base + IPCC_ENABLE, 2u << 16 | IPCC_SMP2P);
		wr(ipcc.base + IPCC_ENABLE, 2u << 16 | IPCC_GLINK);
	}
	wr(ipcc.base + IPCC_SEND, 2u << 16 | IPCC_SMP2P);
	printf("mpss: our SMP2P item (428) at %#lx, filled in; the modem's SMP2P doorbell rung\n", SMEM_PHYS + item);
	return true;
}

/*
 * ---- dadampss_link=1 (the default with dadampss=1): GLINK and QRTR with the modem --------------------
 *
 * The modem's edge (dt: qcom,glink/modem: qcom,remote-pid 1, transport smem, mboxes IPCC client 2 signal 0; channels
 * "IPCRTR", qcom,intents 0x800 x5, 0x2000 x3, 0x4400 x2, as the audio DSP's, and "DS", which nobody here speaks) taken
 * up as Linux's qcom_glink_smem_register() does once the modem has said READY: the descriptor (478) and our queue
 * (479, 16 KB) ours to make if they are not there (in a run both were, before the modem started), the modem's queue
 * (480) its own, waited for; our head and our read mark of its queue set to 0; then our version, and on the same
 * GLINK code as the audio DSP's (glink_pump(), glink_send()), with an edge of its own. QRTR: the modem is node 0, we
 * are node 1 (QRTR_US, as with the audio DSP). Its hello answered (and, if it says none, ours sent to everyone), and
 * every service it tells of said: that is the proof that the two of us talk. Nothing is offered to it yet.
 */
#define QRTR_NODE_BCAST         0xffffffffu
#define GLINK_FIFO_SIZE         16384           /* Linux: SZ_16K, qcom_glink_smem.c */

static LCK_MTX_DECLARE(glink_mpss_lock, &adsp_lock_group);
static struct glink_edge glink_mpss = {
	.who = "mpss", .peer = "modem", .lock = &glink_mpss_lock, .host = SMEM_MPSS, .ipcc_client = IPCC_MPSS,
	.channel = {
		[CHANNEL_QRTR] = { .name = "IPCRTR", .ours = 1, .intents = { { 0x800, 5 }, { 0x2000, 3 }, { 0x4400, 2 } } },
	},
};
static struct {
	uint32_t in, out, hellos, lookups, said, services;
	bool hello_sent;
} mpss_qrtr;
static volatile bool mpss_link_runs;

/* an item of the partition with the modem: there, or made with so many bytes; 0: neither */
static uint32_t
mpss_item_or_make(uint32_t item, uint32_t bytes, uint32_t *size, bool *made)
{
	uint32_t cacheline = 0, psize = 0, partition = smem_partition(SMEM_US, SMEM_MPSS, &cacheline, &psize), at;

	*made = false;
	if ((at = mpss_item(item, size)) != 0 || partition == 0) {
		return at;
	}
	if (!our_item_alloc(partition, item, bytes)) {
		return 0;
	}
	*made = true;
	return mpss_item(item, size);
}

static bool
mpss_glink_items(void)
{
	struct glink_edge *g = &glink_mpss;
	uint32_t size = 0, wait_ms = 10000;
	bool made = false;
	uint64_t began;

	g->descriptor = mpss_item_or_make(ITEM_GLINK_DESCRIPTOR, 32, &size, &made);
	if (g->descriptor == 0 || size != 32) {
		printf("mpss: glink: no descriptor (item %u at %#x, %u bytes)\n", ITEM_GLINK_DESCRIPTOR, g->descriptor, size);
		return false;
	}
	if (made) {
		for (uint32_t at = 0; at < 32; at += 4) {
			smem_poke(g->descriptor + at, 0);
		}
		settle();
	}
	printf("mpss: glink: descriptor (%u) at %#lx, %s\n", ITEM_GLINK_DESCRIPTOR, SMEM_PHYS + g->descriptor, made ? "made" : "there");
	g->ours = mpss_item_or_make(ITEM_GLINK_OUR_QUEUE, GLINK_FIFO_SIZE, &g->ours_size, &made);
	if (g->ours == 0 || g->ours_size < 1024 || (g->ours_size & 7)) {
		printf("mpss: glink: no queue of ours (item %u at %#x, %u bytes)\n", ITEM_GLINK_OUR_QUEUE, g->ours, g->ours_size);
		return false;
	}
	printf("mpss: glink: our queue (%u) at %#lx, %u bytes, %s\n", ITEM_GLINK_OUR_QUEUE, SMEM_PHYS + g->ours, g->ours_size,
	    made ? "made" : "there");
	/* (Linux finds the remote's queue only when it is first read from; ours is no use before it is there) */
	PE_parse_boot_argn("dadampss_link_wait", &wait_ms, sizeof(wait_ms));
	began = now_us();
	while ((g->theirs = mpss_item(ITEM_GLINK_THEIR_QUEUE, &g->theirs_size)) == 0 && now_us() - began < wait_ms * 1000ull) {
		sleep_ms(10);
	}
	if (g->theirs == 0 || g->theirs_size < 1024 || (g->theirs_size & 7)) {
		printf("mpss: glink: THE MODEM'S QUEUE (item %u) IS NOT THERE after %u ms (at %#x, %u bytes)\n", ITEM_GLINK_THEIR_QUEUE,
		    (uint32_t)((now_us() - began) / 1000), g->theirs, g->theirs_size);
		return false;
	}
	printf("mpss: glink: the modem's queue (%u) at %#lx, %u bytes, after %llu ms; marks: ours read to %#x written to %#x, "
	    "the modem's read to %#x written to %#x\n", ITEM_GLINK_THEIR_QUEUE, SMEM_PHYS + g->theirs, g->theirs_size,
	    (now_us() - began) / 1000, smem_word(g->descriptor + GLINK_OUR_TAIL), smem_word(g->descriptor + GLINK_OUR_HEAD),
	    smem_word(g->descriptor + GLINK_THEIR_TAIL), smem_word(g->descriptor + GLINK_THEIR_HEAD));
	/* Linux: "Reset the tx pipe's head and the rx pipe's tail" -- ours; the other two are the modem's */
	smem_poke(g->descriptor + GLINK_OUR_HEAD, 0);
	smem_poke(g->descriptor + GLINK_THEIR_TAIL, 0);
	settle();
	return true;
}

static int
mpss_qrtr_out(uint32_t type, uint32_t from_port, uint32_t to_node, uint32_t to_port, const void *data, uint32_t length)
{
	int error = qrtr_send_on(&glink_mpss, type, from_port, to_node, to_port, data, length);

	mpss_qrtr.out += error == 0;
	return error;
}

static void
mpss_qrtr_hello(uint32_t to_node)
{
	struct qrtr_control hello = { .command = QRTR_HELLO };
	int error = mpss_qrtr_out(QRTR_HELLO, QRTR_CONTROL, to_node, QRTR_CONTROL, &hello, sizeof(hello));

	mpss_qrtr.hello_sent = mpss_qrtr.hello_sent || error == 0;
	printf("mpss: qrtr: our HELLO to node %#x: %s (%d)\n", to_node, error == 0 ? "SENT" : "NOT SENT", error);
}

static void
mpss_qrtr_input(const uint8_t *data, uint32_t length)
{
	struct qrtr_header header;
	struct qrtr_control control = { 0 };
	uint32_t at;

	if (!qrtr_parse("mpss", data, length, &header, &at)) {
		return;
	}
	mpss_qrtr.in++;
	if (header.type == QRTR_RESUME_TX) {
		return;
	}
	if (header.confirm) {
		struct qrtr_control resume = { .command = QRTR_RESUME_TX, .words = { header.to_node, header.to_port } };

		mpss_qrtr_out(QRTR_RESUME_TX, header.to_port, header.from_node, header.from_port, &resume, sizeof(resume));
	}
	if (!(header.to_port == QRTR_CONTROL || header.type == QRTR_HELLO || header.type == QRTR_BYE ||
	    header.type == QRTR_NEW_SERVER || header.type == QRTR_DEL_SERVER || header.type == QRTR_NEW_LOOKUP ||
	    header.type == QRTR_DEL_CLIENT || header.type == QRTR_DEL_LOOKUP)) {
		if (mpss_qrtr.said++ < 16) {
			printf("mpss: qrtr: a datagram of %u bytes from node %u port %u to our port %u: nobody here listens there\n",
			    header.size, header.from_node, header.from_port, header.to_port);
		}
		return;
	}
	memcpy(&control, data + at, header.size < sizeof(control) ? header.size : sizeof(control));
	switch (control.command) {
	case QRTR_HELLO:
		printf("mpss: qrtr: HELLO FROM NODE %u (port %#x)\n", header.from_node, header.from_port);
		/* answered once (the audio DSP's is too): the modem's name server answers a hello with its services */
		if (mpss_qrtr.hellos++ == 0) {
			mpss_qrtr_hello(header.from_node);
		}
		break;
	case QRTR_NEW_SERVER:
		mpss_qrtr.services++;
		printf("mpss: qrtr: modem service %u (%#x) instance %u (version %u, instance %u) at node %u port %u\n", control.words[0],
		    control.words[0], control.words[1], control.words[1] & 0xff, control.words[1] >> 8, control.words[2],
		    control.words[3]);
		break;
	case QRTR_DEL_SERVER:
		printf("mpss: qrtr: modem service %u instance %u at node %u port %u has gone\n", control.words[0], control.words[1],
		    control.words[2], control.words[3]);
		break;
	case QRTR_NEW_LOOKUP:
		if (mpss_qrtr.lookups++ < 32) {
			printf("mpss: qrtr: the modem looks for service %u (%#x), instance %u: nobody here offers it\n", control.words[0],
			    control.words[0], control.words[1]);
		}
		break;
	case QRTR_DEL_CLIENT:
		printf("mpss: qrtr: the modem's client at node %u port %u has gone\n", control.words[0], control.words[1]);
		break;
	case QRTR_BYE:
		printf("mpss: qrtr: BYE from node %u\n", header.from_node);
		break;
	default:
		break;
	}
}

/* the modem's link: every millisecond its rings heard, its queue pumped, what came on IPCRTR acted on */
static void
mpss_link_thread(__unused void *parameter, __unused wait_result_t result)
{
	struct glink_edge *g = &glink_mpss;
	struct glink_packet *packet;
	uint64_t began = now_us(), opened_at = 0, looked = 0;
	uint32_t smp2p_at = 0, size = 0;
	bool fatal = false;

	while (mpss_link_runs) {
		sleep_us(1000);
		doorbells();
		/* its "slave-kernel", every tenth of a second: a modem that gives up says so here, and why */
		if (!fatal && now_us() - looked >= 100000) {
			struct smp2p words;
			int e;

			looked = now_us();
			if (smp2p_at == 0) {
				smp2p_at = mpss_item(ITEM_SMP2P_MPSS, &size);
			}
			if (smp2p_at != 0 && smem_peek(smp2p_at, &words, sizeof(words)) && words.magic == SMP2P_MAGIC &&
			    (e = smp2p_entry(&words, "slave-kernel")) >= 0 && (words.entry[e].value & DSP_FATAL)) {
				uint32_t csize = 0, cat = mpss_item(ITEM_MPSS_CRASH, &csize);
				char reason[160] = { 0 };

				fatal = true;
				if (cat != 0) {
					(void)smem_peek(cat, reason, MIN(csize, sizeof(reason) - 1));
				}
				printf("mpss: link: THE MODEM SAYS IT HAS GIVEN UP (\"slave-kernel\" = %#x): %s\n", words.entry[e].value,
				    reason[0] ? reason : "(no reason)");
			}
		}
		lck_mtx_lock(g->lock);
		glink_pump(g);
		{
			struct glink_channel *channel = &g->channel[CHANNEL_QRTR];

			/*
			 * The modem opens IPCRTR itself, as the audio DSP does; if it has not two seconds after the versions
			 * are agreed, it is opened from our side (Linux's qcom_glink_create_local(): the modem acknowledges
			 * and opens its end, which glink_pump() answers as any open)
			 */
			if (g->agreed && !channel->asked && channel->theirs == 0 && now_us() - began > 2000000ull) {
				char name[8] = "IPCRTR";

				printf("mpss: glink: the modem has not opened \"IPCRTR\": opened from our side as channel %u\n", channel->ours);
				glink_say(g, GLINK_OPEN, channel->ours, (uint32_t)strlen(name) + 1, name, sizeof(name));
				channel->asked = true;
			}
			if (channel->open && opened_at == 0) {
				opened_at = now_us();
			}
			packet = channel->first;
			channel->first = channel->last = NULL;
		}
		lck_mtx_unlock(g->lock);
		while (packet != NULL) {
			struct glink_packet *next = packet->next;

			mpss_qrtr_input(packet->data, packet->length);
			kfree_data(packet, sizeof(*packet) + packet->length);
			packet = next;
		}
		/* no hello from the modem a second after the channel opened: ours, to everyone (Linux's name server's say_hello()) */
		if (opened_at != 0 && !mpss_qrtr.hello_sent && mpss_qrtr.hellos == 0 && now_us() - opened_at > 1000000ull) {
			mpss_qrtr_hello(QRTR_NODE_BCAST);
			if (!mpss_qrtr.hello_sent) {
				opened_at = now_us();           /* (again in a second) */
			}
		}
	}
	thread_terminate(current_thread());
}

/* after READY: the edge, our version, the link's thread; then what came of it, said */
static void
mpss_link(void)
{
	struct glink_edge *g = &glink_mpss;
	thread_t thread;
	uint64_t began;
	uint32_t listen_s = 10;

	if (!mpss_glink_items()) {
		printf("mpss: link: NO GLINK WITH THE MODEM (its items)\n");
		return;
	}
	lck_mtx_lock(g->lock);
	g->features = GLINK_INTENT_REUSE;
	g->agreed = g->broken = false;
	g->said = g->heard = 0;
	bzero(g->others, sizeof(g->others));
	g->trace = 60;
	g->up = true;
	bzero(&mpss_qrtr, sizeof(mpss_qrtr));
	began = now_us();
	glink_say(g, GLINK_VERSION, GLINK_VERSION_1, g->features, NULL, 0);
	lck_mtx_unlock(g->lock);
	mpss_link_runs = true;
	if (kernel_thread_start(mpss_link_thread, NULL, &thread) != KERN_SUCCESS) {
		mpss_link_runs = false;
		printf("mpss: link: no thread\n");
		return;
	}
	thread_deallocate(thread);
	for (unsigned ms = 0; ms < 5000 && !g->channel[CHANNEL_QRTR].open && !g->broken; ms++) {
		sleep_ms(1);
	}
	printf("mpss: link: %llu ms after our version: versions %s (features %#x); \"IPCRTR\" is %s; the modem also opened \"%s\" "
	    "\"%s\" \"%s\" \"%s\"\n", (now_us() - began) / 1000, g->agreed ? "agreed" : "NOT AGREED", g->features,
	    g->channel[CHANNEL_QRTR].open ? "OPEN" : "NOT OPEN", g->others[0], g->others[1], g->others[2], g->others[3]);
	PE_parse_boot_argn("dadampss_listen", &listen_s, sizeof(listen_s));
	sleep_ms(listen_s * 1000);
	printf("mpss: link: after %u s more: %s; the modem told of %u services and looked for %u; GLINK said %u and heard %u "
	    "messages, QRTR sent %u and received %u datagrams; its doorbells heard: %u\n", listen_s,
	    mpss_qrtr.hellos ? "HELLO FROM THE MODEM" : (mpss_qrtr.hello_sent ? "OUR HELLO SENT, NONE FROM THE MODEM" :
	    "NO HELLO EITHER WAY"), mpss_qrtr.services, mpss_qrtr.lookups, g->said, g->heard, mpss_qrtr.out, mpss_qrtr.in,
	    mpss_rings);
	/* (the link stays up: its thread runs on, and services the modem tells of later are said as they come) */
}


static void
mpss_thread_body(void);

static void
mpss_thread(void *arg __unused, wait_result_t w __unused)
{
	mpss_thread_body();
	if (hakios_mpss_state == 0) {
		hakios_mpss_state = -1;
	}
}

static void
mpss_thread_body(void)
{
	uint32_t wait_s = 50, assign = 1, last = ~0u, at = 0, size = 0, wait_ready = 60, cx_level = 384;
	uint64_t began;

	PE_parse_boot_argn("dadampss_delay", &wait_s, sizeof(wait_s));
	PE_parse_boot_argn("dadampss_assign", &assign, sizeof(assign));
	sleep_ms(wait_s * 1000);
	printf("mpss: the modem: booting it\n");
	if (mpss_item(ITEM_SMP2P_MPSS, &size) != 0) {
		printf("mpss: its SMP2P item is already there: it ran before this kernel; not started again\n");
		return;
	}
	if (assign) {
		(void)mpss_assign(0x84a00000ull, 0x4900000ull);
		(void)mpss_assign(0x89300000ull, 0xa80000ull);
	}
	{
		/* its path to DDR (Android's rproc_ddr / crypto_ddr icc votes): MC0, SH0, ACV, as the Wi-Fi's (dadampss_icc=N) */
		uint32_t icc = 0x1000, bw, on = 1u << 30 | 1u << 29 | 1u << 14 | 1u;

		PE_parse_boot_argn("dadampss_icc", &icc, sizeof(icc));
		if (icc != 0) {
			bw = 1u << 30 | 1u << 29 | (icc & 0x3fff) << 14 | (icc & 0x3fff);
			printf("mpss: path to memory: MC0 %s, SH0 %s, ACV %s\n", hakios_rpmh_write("MC0", bw) ? "voted" : "NOT VOTED",
			    hakios_rpmh_write("SH0", bw) ? "voted" : "NOT VOTED", hakios_rpmh_write("ACV", on) ? "on" : "NOT ON");
		}
	}
	PE_parse_boot_argn("dadampss_cx", &cx_level, sizeof(cx_level));
	printf("mpss: CX at %u %s, MSS %s\n", cx_level, hakios_rpmh_level("cx.lvl", cx_level) ? "voted" : "NOT VOTED",
	    hakios_rpmh_level("mss.lvl", 320) ? "voted" : "NOT VOTED");
	{
		/*
		 * The rails and clocks the Wi-Fi's link_up() votes (RF S-rails s5f/s3g/s7i, the BB rail s4d, L3F/L2F, RF_CLK1 and
		 * LN_BB_CLK): the modem came up every time they were voted before it (the Wi-Fi thread at ~40 s, w130m/w132m/w142m)
		 * and never once the Wi-Fi waited for the modem instead (w140m..w144m). dadampss_rails=0: not.
		 */
		static const struct { const char *name; uint32_t mv, mode; } rails[] = {
			{ "ldof3", 1800, 7 }, { "ldof2", 1200, 7 }, { "smpd4", 876, 0 }, { "smpf5", 876, 0 }, { "smpg3", 1860, 0 },
			{ "smpi7", 1312, 0 }, { "clka1", 0, 0 }, { "clka3", 0, 0 },
		};
		uint32_t on = 1;

		PE_parse_boot_argn("dadampss_rails", &on, sizeof(on));
		for (unsigned i = 0; on && i < sizeof(rails) / sizeof(rails[0]); i++) {
			if (!hakios_rpmh_regulator(rails[i].name, rails[i].mv, true, rails[i].mode)) {
				printf("mpss: %s NOT VOTED\n", rails[i].name);
			}
		}
	}
	printf("mpss: AOP: %s\n", mailbox_send("{class: image, res: load_state, name: modem, val: on}") ? "told" : "NOT TOLD");
	(void)mpss_our_item();
	if ((!option("dadampss_nodtb") && !mpss_image("modem_dtb", MPSS_DTB_PAS, MPSS_DTB_MEM, MPSS_DTB_MEM_SIZE) &&
	    !option("dadampss_dtbany")) ||
	    !mpss_image("modem", MPSS_PAS, MPSS_MEM, MPSS_MEM_SIZE)) {
		printf("mpss: THE MODEM WAS NOT STARTED\n");
		return;
	}
	began = now_us();
	PE_parse_boot_argn("dadampss_wait", &wait_ready, sizeof(wait_ready));
	while (now_us() - began < (uint64_t)wait_ready * 1000000ull) {
		struct smp2p words;
		uint32_t state = 0;

		if (at == 0) {
			at = mpss_item(ITEM_SMP2P_MPSS, &size);
		}
		if (at != 0 && smem_peek(at, &words, sizeof(words)) && words.magic == SMP2P_MAGIC) {
			int e = smp2p_entry(&words, "slave-kernel");

			state = e < 0 ? 0 : words.entry[e].value;
		}
		{
			static uint32_t last_ring = ~0u;
			uint32_t ring;

			need(&ipcc);
			ring = rd(ipcc.base + IPCC_RECEIVED);
			if (ring != last_ring) {
				printf("mpss: after %llu ms: IPCC's next doorbell for us: %#x (client %u, signal %u)\n", (now_us() - began) / 1000,
				    ring, ring >> 16, ring & 0xffff);
				last_ring = ring;
			}
		}
		if (state != last) {
			printf("mpss: after %llu ms: its SMP2P item %s, state %#x%s%s%s\n", (now_us() - began) / 1000, at ? "there" : "not there",
			    state, (state & 2) ? " READY" : "", (state & 4) ? " HANDOVER" : "", (state & 1) ? " FATAL" : "");
			last = state;
		}
		if (state & 1) {
			uint32_t csize = 0, cat = mpss_item(ITEM_MPSS_CRASH, &csize);
			char reason[160] = { 0 };

			if (cat != 0) {
				(void)smem_peek(cat, reason, MIN(csize, sizeof(reason) - 1));
			}
			printf("mpss: THE MODEM FAILED: %s\n", reason[0] ? reason : "(no reason)");
			return;
		}
		if (state & 2) {
			uint32_t link = 1;

			printf("mpss: THE MODEM IS UP\n");
			hakios_mpss_state = 1;
			PE_parse_boot_argn("dadampss_link", &link, sizeof(link));
			if (link) {
				mpss_link();
			}
			return;
		}
		sleep_ms(20);
	}
	printf("mpss: no READY from the modem in %u s\n", wait_ready);
	{
		static struct smem_item found[256];
		uint32_t cacheline = 0, psize = 0, partition = smem_partition(SMEM_US, SMEM_MPSS, &cacheline, &psize);
		unsigned count = partition ? smem_items(partition, cacheline, found, 256) : 0;
		char line[400];
		int n = 0;

		for (unsigned i = 0; i < count && i < 256 && n < (int)sizeof(line) - 16; i++) {
			n += snprintf(line + n, sizeof(line) - (size_t)n, " %u(%u)", found[i].item, found[i].size);
		}
		printf("mpss: the partition for us and the modem: at %#x, %#x bytes, %u items:%s\n", partition, psize, count, line);
	}
	{
		uint32_t csize = 0, cat = mpss_item(ITEM_MPSS_CRASH, &csize);
		char reason[200] = { 0 };

		if (cat != 0) {
			(void)smem_peek(cat, reason, MIN(csize, sizeof(reason) - 1));
		}
		printf("mpss: crash reason (item 421): %s\n", cat ? (reason[0] ? reason : "(empty)") : "(no item)");
	}
}

void
redwood_adsp_init(void)
{
	uint32_t on = 0;
	thread_t thread;

	PE_parse_boot_argn("adsp_step", &last_step, sizeof(last_step));
	if (last_step == 0 && (!PE_parse_boot_argn("adsp", &on, sizeof(on)) || on != 1)) {
		return;
	}
	/*
	 * The audio DSP's addresses come from the SoC layer, which read them out of the
	 * phone's own device tree. On this phone (dodge) the DSP window is
	 * 0x5080000 bytes; on the Xiaomi 15 (dada) it is 0x4580000 -- so a hardcoded
	 * value would be wrong on one of them, and the ADSP's shared memory runs past
	 * the end of the window when it is.
	 *
	 * dadaadsp=1 still forces the dada path (for a phone whose tree says nothing).
	 */
	const struct hakios_soc_facts *soc = hakios_soc_facts();
	if (option("dadaadsp") || (soc != NULL && soc->adsp_memory != 0)) {
			dada = true;
			if (soc != NULL) {
					smem_phys = soc->smem_phys;
					cmd_db_phys = soc->cmd_db_phys;
					adsp_memory = soc->adsp_memory;
					adsp_memory_size = soc->adsp_memory_size;
					ipcc.phys = soc->ipcc_phys;
					rsc.phys = soc->rsc_phys;
			} else {
					/* no tree: the Xiaomi 15's addresses, as they always were */
					smem_phys = 0x81d00000UL;
					cmd_db_phys = 0x81c60000UL;
					adsp_memory = 0x9ee00000u;
					adsp_memory_size = 0x04580000u;
					ipcc.phys = 0x00406000;
					rsc.phys = 0x16520000;
			}
			glink.channel[CHANNEL_APR].name = "adsp_apps";     /* GPR, AudioReach's */
			printf("adsp: the SM8750's audio DSP: its addresses from the device tree (%s)\n",
				hakios_soc_device() ? hakios_soc_device() : "dada");
	} else if (pe_arm_get_soc_base_phys() != REDWOOD_SOC_BASE) {
			printf("adsp: adsp=1 and adsp_step=N are for the phone's audio DSP, and this is not the phone\n");
			return;
	}
	if (last_step == 0) {
		/* all of it, on a thread of its own, and left up (on dada not step 11: SM8750's audio services are
		 * GPR's, not APR's, and the battery manager needs only the link) */
		last_step = STEPS;
		keep = true;
		quiet = true;            /* Wave-22: quiet step narration on SM8750 too (use adsp_step=N for verbose) */
		pause_ms = 0;
		listen_seconds = 1;
		new_from = STEPS + 1;
		if (kernel_thread_start(whole_thread, NULL, &thread) != KERN_SUCCESS) {
			printf("adsp: no thread: the audio DSP is not brought up\n");
			return;
		}
		thread_deallocate(thread);
		if (dada && option("dadampss") && kernel_thread_start(mpss_thread, NULL, &thread) == KERN_SUCCESS) {
			thread_deallocate(thread);
		}
		tell("adsp: the audio DSP is being brought up beside the system's start (adsp=1)\n");
		return;
	}
	if (last_step > STEPS) {
		last_step = STEPS;
	}
	keep = option("adsp_keep");
	new_from = last_step;
	PE_parse_boot_argn("adsp_new", &new_from, sizeof(new_from));
	PE_parse_boot_argn("adsp_pause", &pause_ms, sizeof(pause_ms));
	printf("adsp: steps up to %u; those from %u on are new and wait %u ms after each announcement\n", last_step, new_from,
	    pause_ms);
	run_steps();
	if (option("adsp_return")) {
		printf("adsp: back to the loader (adsp_return)\n");
		loader_return();
	}
	printf("adsp: the system goes on starting\n");
}

#endif /* !HAKIOS_ADSP_LINK_HOST_TEST */
