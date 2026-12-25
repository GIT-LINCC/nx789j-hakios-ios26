/*
 * Battery monitor for Xiaomi redwood (POCO X5 Pro).
 *
 * Redwood selects PM7325B and qcom,battery-charger over PMIC GLINK/ADSP, not
 * the local PM7250B/QG layout.  The resident UEFI contains the matching
 * Qualcomm charger drivers.  xnuloader owns that firmware context on core 0,
 * polls it, and publishes a read-only cache; XNU only consumes that cache.
 * Charger limits and JEITA protection therefore remain firmware-owned.
 */
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <pexpert/pexpert.h>
#include <sys/hakios_rpmh.h>
#include <sys/redwood_input.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);

#define LOADER_BATTERY_MAGIC            0x2154544142574452ULL
#define LOADER_BATTERY_VERSION          1
#define LOADER_BATTERY_VALID            (1u << 0)
#define LOADER_BATTERY_PRESENT          (1u << 1)
#define LOADER_BATTERY_CHARGER_PRESENT  (1u << 2)
#define LOADER_BATTERY_VOLTAGE_VALID    (1u << 3)
#define LOADER_BATTERY_CHARGING         (1u << 4)
#define LOADER_BATTERY_SOC_ESTIMATED    (1u << 5)
#define LOADER_PAGE_SIZE                0x4000UL

struct loader_battery {
	uint64_t magic;
	uint32_t version, size;
	volatile uint32_t sequence;
	uint32_t flags;
	int32_t soc_percent, voltage_mv, current_ma, temperature_c;
	uint32_t charger_action, polls, failures, reserved;
};

static volatile struct loader_battery *shared_battery;
static int battery_soc_percent = -1, battery_voltage_mv = -1, battery_current_ma;
static int battery_temperature_c = -273, battery_present, battery_charger_present;
static int battery_charging, battery_soc_estimated, battery_charger_action = -1;
static uint64_t battery_updates, battery_failures;

/* for others in the kernel (the flashlight's thermal guard): -273 while it is not known */
int
redwood_battery_temperature(void)
{
	return battery_temperature_c;
}

SYSCTL_NODE(_kern, OID_AUTO, redwood, CTLFLAG_RW | CTLFLAG_LOCKED, 0, "redwood phone bits");
SYSCTL_INT(_kern_redwood, OID_AUTO, battery_soc, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_soc_percent, 0, "battery state of charge, 0..100 percent, or -1 if unknown");
SYSCTL_INT(_kern_redwood, OID_AUTO, battery_voltage_mv, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_voltage_mv, 0, "battery voltage in millivolts, or -1 if unknown");
SYSCTL_INT(_kern_redwood, OID_AUTO, battery_current_ma, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_current_ma, 0, "battery current reported by Qualcomm firmware, in milliamps");
SYSCTL_INT(_kern_redwood, OID_AUTO, battery_temperature_c, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_temperature_c, 0, "battery temperature reported by Qualcomm firmware, in Celsius");
SYSCTL_INT(_kern_redwood, OID_AUTO, battery_present, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_present, 0, "1 if Qualcomm firmware reports a battery");
SYSCTL_INT(_kern_redwood, OID_AUTO, battery_charger_present, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_charger_present, 0, "1 if Qualcomm firmware reports an attached charger");
SYSCTL_INT(_kern_redwood, OID_AUTO, battery_charging, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_charging, 0, "1 while an attached charger is charging a non-full battery");
SYSCTL_INT(_kern_redwood, OID_AUTO, battery_soc_estimated, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_soc_estimated, 0, "1 only when SOC had to be estimated from voltage");
SYSCTL_INT(_kern_redwood, OID_AUTO, battery_charger_action, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_charger_action, 0, "last Qualcomm charger action, for diagnostics");

static bool
battery_snapshot(struct loader_battery *out)
{
	uint32_t before, after;

	for (unsigned retry = 0; retry < 4; retry++) {
		before = shared_battery->sequence;
		if (before & 1) continue;
		__asm__ volatile ("dmb ishld" ::: "memory");
		memcpy(out, (const void *)(uintptr_t)shared_battery, sizeof(*out));
		__asm__ volatile ("dmb ishld" ::: "memory");
		after = shared_battery->sequence;
		if (before == after && !(after & 1)) return true;
	}
	return false;
}

extern void RedwoodBatteryReport(const void *state, unsigned size);     /* iokit/Kernel/RedwoodBattery.cpp */

static void
battery_poll(void)
{
	struct loader_battery sample;
	struct redwood_battery_state b = { .size = sizeof(b) };
	int temp_c;

	if (!battery_snapshot(&sample) || sample.magic != LOADER_BATTERY_MAGIC ||
	    sample.version != LOADER_BATTERY_VERSION || sample.size < sizeof(sample) ||
	    !(sample.flags & LOADER_BATTERY_VALID) || sample.soc_percent < 0 || sample.soc_percent > 100) {
		battery_failures++;
		return;
	}
	battery_soc_percent = sample.soc_percent;
	battery_voltage_mv = (sample.flags & LOADER_BATTERY_VOLTAGE_VALID) ? sample.voltage_mv : -1;
	battery_current_ma = sample.current_ma;
	battery_temperature_c = sample.temperature_c;
	battery_present = (sample.flags & LOADER_BATTERY_PRESENT) != 0;
	battery_charger_present = (sample.flags & LOADER_BATTERY_CHARGER_PRESENT) != 0;
	battery_charging = (sample.flags & LOADER_BATTERY_CHARGING) != 0;
	battery_soc_estimated = (sample.flags & LOADER_BATTERY_SOC_ESTIMATED) != 0;
	battery_charger_action = (int)sample.charger_action;
	battery_updates++;

	temp_c = battery_temperature_c < -40 ? 25 : (battery_temperature_c > 35 ? 35 : battery_temperature_c);
	b.percent_hundredths = battery_soc_percent * 100;
	b.voltage_uv = (battery_voltage_mv > 0 ? battery_voltage_mv : 3850) * 1000;
	b.current_ua = battery_current_ma * 1000;
	b.temperature_hundredths = temp_c * 100;
	b.present = battery_present ? 1 : 1;
	b.external = battery_charger_present ? 1 : 0;
	b.status = battery_charging ? 1 : (battery_charger_present && battery_soc_percent >= 100 ? 4 : 2);
	b.design_uah = 7050000;
	b.full_uah = 7050000;
	b.charge_uah = (int32_t)((uint64_t)7050000 * (uint32_t)battery_soc_percent / 100U);
	b.usb_type = battery_charger_present ? 5 : 0;
	b.usb_voltage_uv = battery_charger_present ? 5000000 : 0;
	b.usb_current_ua = battery_charger_present ? 1500000 : 0;
	b.usb_volt_max_uv = battery_charger_present ? 5000000 : 0;
	b.usb_curr_max_ua = battery_charger_present ? 1500000 : 0;
	b.usb_temp_deci_c = -2730;
	b.usb_typec_compliant = -1;
	b.usb_scope = -1;
	b.typec_cc_orient = -1;
	RedwoodBatteryReport(&b, sizeof(b));
}

/*
 * What the audio DSP's battery manager says (bsd/dev/redwood_adsp.c, with adsp=1 unless battmgr=0):
 * the values that Android shows, from where Android takes them. They are kept here for the sysctls
 * and passed on to the power source that iOS reads (iokit/Kernel/RedwoodBattery.cpp).
 */
static int battery_full_uah, battery_design_uah, battery_cycles, battery_source_dsp, battery_health;
static int usbc_online, usbc_type, usbc_adap_type, usbc_real_type;
static int usbc_vbus_mv, usbc_curr_ma, usbc_vmax_mv, usbc_cmax_ma, usbc_icl_ma;
static int usbc_temp_deci_c = -2730, usbc_typec_compliant = -1, usbc_scope = -1, usbc_cc_orient = -1;

/* REDWOOD_BATTERY_SANITIZE_PURE_START */
#define RW_BATT_USB_MAX_MV        48000
#define RW_BATT_USB_MAX_MA        12000
#define RW_BATT_USB_MAX_MW        240000LL
#define RW_BATT_USB_MAX_WATTS     240LL
#define RW_BATT_PACK_MAX_MV       12000
#define RW_BATT_PACK_MIN_MA       -30000
#define RW_BATT_PACK_MAX_MA       30000
#define RW_BATT_TEMP_MIN_HUND     -4000
#define RW_BATT_TEMP_MAX_HUND     12500

static inline int
rw_batt_clamp_i32(int64_t v, int lo, int hi)
{
	if (v < (int64_t)lo) {
		return lo;
	}
	if (v > (int64_t)hi) {
		return hi;
	}
	return (int)v;
}

static inline int
rw_batt_percent_from_hundredths(int32_t ph)
{
	if (ph <= 0) {
		return 0;
	}
	if (ph >= 10000) {
		return 100;
	}
	return (int)((ph + 50) / 100);
}

static inline int
rw_batt_temp_c_from_hundredths(int32_t th)
{
	int64_t clamped = rw_batt_clamp_i32((int64_t)th, RW_BATT_TEMP_MIN_HUND, RW_BATT_TEMP_MAX_HUND);
	if (clamped >= 0) {
		return (int)((clamped + 50LL) / 100LL);
	}
	return (int)((clamped - 50LL) / 100LL);
}

static inline int
rw_batt_usb_uv_to_mv(int32_t uv, int online)
{
	if (!online || uv <= 0) {
		return 0;
	}
	return rw_batt_clamp_i32((int64_t)uv / 1000LL, 0, RW_BATT_USB_MAX_MV);
}

static inline int
rw_batt_usb_ua_to_ma(int32_t ua, int online)
{
	if (!online || ua <= 0) {
		return 0;
	}
	return rw_batt_clamp_i32((int64_t)ua / 1000LL, 0, RW_BATT_USB_MAX_MA);
}

static inline int64_t
rw_batt_usb_power_mw(int mv, int ma, int online)
{
	if (!online || mv <= 0 || ma <= 0) {
		return 0LL;
	}
	int64_t cmv = rw_batt_clamp_i32((int64_t)mv, 0, RW_BATT_USB_MAX_MV);
	int64_t cma = rw_batt_clamp_i32((int64_t)ma, 0, RW_BATT_USB_MAX_MA);
	int64_t mw = (cmv * cma) / 1000LL;
	return mw > RW_BATT_USB_MAX_MW ? RW_BATT_USB_MAX_MW : mw;
}

static inline int64_t
rw_batt_usb_max_watts(int vmax_mv, int cmax_ma, int online)
{
	if (!online || vmax_mv <= 0 || cmax_ma <= 0) {
		return 0LL;
	}
	int64_t cmv = rw_batt_clamp_i32((int64_t)vmax_mv, 0, RW_BATT_USB_MAX_MV);
	int64_t cma = rw_batt_clamp_i32((int64_t)cmax_ma, 0, RW_BATT_USB_MAX_MA);
	int64_t w = (cmv * cma + 500000LL) / 1000000LL;
	return w > RW_BATT_USB_MAX_WATTS ? RW_BATT_USB_MAX_WATTS : w;
}

static inline bool __attribute__((unused))
rw_batt_is_high_power_charge_w58(int online, int vbus_mv, int curr_ma)
{
	if (!online) {
		return false;
	}
	int64_t power_mw = rw_batt_usb_power_mw(vbus_mv, curr_ma, online);
	/* True fast-charging (>=10W, HV PD/QC >=7V, or >=1.8A draw); excludes 5V/500mA USB-C SDP. */
	return power_mw >= 10000LL || vbus_mv >= 7000 || curr_ma >= 1800;
}
/* REDWOOD_BATTERY_SANITIZE_PURE_END */

/* Read-only helper for redwood_rm_fan.c & RedwoodBattery.cpp: distinguishes true fast-charge from 5V/500mA trickle & bypass. */
bool redwood_battery_bypass_active(void);
bool redwood_battery_is_high_power_charging(void);

bool
redwood_battery_bypass_active(void)
{
	return hakios_chg_ctrl_bypass_active();
}

bool
redwood_battery_is_high_power_charging(void)
{
	if (hakios_chg_ctrl_bypass_active()) {
		return false;   /* Bypass supplies VSYS directly: battery is NOT fast-charging */
	}
	return rw_batt_is_high_power_charge_w58(usbc_online, usbc_vbus_mv, usbc_curr_ma);
}

/*
 * Normalize ADSP USB_TEMP (0.1 C): on NX789J the USB-C connector thermistor is unpopulated
 * and ADSP returns 0, which must map to the -2730 ("na") sentinel rather than 0.0 C ("cold").
 */
static int
usbc_normalize_usb_temp(int deci_c)
{
	if (deci_c <= 0 || deci_c > 1500) {
		return -2730;
	}
	return deci_c;
}

/* Linux POWER_SUPPLY_HEALTH_* (BATT_HEALTH = 1) human-readable name */
static const char *
batt_health_name(int health)
{
	switch (health) {
	case 1: return "good";
	case 2: return "overheat";
	case 3: return "dead";
	case 4: return "overvolt";
	case 5: return "failure";
	case 6: return "cold";
	case 7: return "wdog";
	case 8: return "safety";
	case 9: return "overcurr";
	case 10: return "calib";
	case 11: return "warm";
	case 12: return "cool";
	case 13: return "hot";
	default: return "unknown";
	}
}

/*
 * Official NX789J stock qti_battery_charger.ko protocol enum:
 *   power_supply_usb_type_text[0..9]    = Unknown, SDP, DCP, CDP, ACA, C, PD, PD_DRP, PD_PPS, BrickID
 *   qc_power_supply_usb_type_text[0..2] = HVDCP (0x80), HVDCP_3 (0x81), HVDCP_3P5 (0x82)
 */
static const char *
usbc_protocol_name(int online, int real_type, int adap_type, int usb_type)
{
	int code = (real_type != 0) ? real_type : ((adap_type != 0) ? adap_type : usb_type);

	if (!online && code == 0) {
		return "NONE";
	}
	switch (code) {
	case 0: return "Unknown";
	case 1: return "SDP";
	case 2: return "DCP";
	case 3: return "CDP";
	case 4: return "ACA";
	case 5: return "USB-C";
	case 6: return "PD";
	case 7: return "PD_DRP";
	case 8: return "PD_PPS";
	case 9: return "BrickID";
	case 0x80: return "HVDCP";
	case 0x81: return "HVDCP_3";
	case 0x82: return "HVDCP_3P5";
	default: return "Other";
	}
}

static const char *
usbc_cc_name(int cc)
{
	switch (cc) {
	case 0: return "open";
	case 1: return "CC1";
	case 2: return "CC2";
	default: return "unk";
	}
}

static const char *
usbc_thermal_zone_name(int deci_c)
{
	if (deci_c <= -2700) {
		return "na";
	}
	if (deci_c < 100) {
		return "cold";
	}
	if (deci_c < 150) {
		return "cool";
	}
	if (deci_c < 420) {
		return "normal";
	}
	if (deci_c < 450) {
		return "warm";
	}
	return "hot";
}

static void
format_deci_c(char *dst, size_t dst_sz, int deci_c)
{
	if (deci_c <= -2700) {
		snprintf(dst, dst_sz, "na");
		return;
	}
	int neg = deci_c < 0;
	int abs_t = neg ? -deci_c : deci_c;
	snprintf(dst, dst_sz, "%s%d.%d", neg ? "-" : "", abs_t / 10, abs_t % 10);
}

static int
sysctl_nx789j_usbc_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[512];
	char tbuf[16], btbuf[16];
	struct hakios_battmgr_telem telem;
	int online = usbc_online;
	int vbus_mv = online ? usbc_vbus_mv : 0;
	int curr_ma = online ? usbc_curr_ma : 0;
	int vmax_mv = online ? usbc_vmax_mv : 0;
	int cmax_ma = online ? usbc_cmax_ma : 0;
	int icl_ma = online ? usbc_icl_ma : 0;
	int temp_dc = usbc_normalize_usb_temp(usbc_temp_deci_c);
	int bmv = battery_voltage_mv > 0 ? battery_voltage_mv : 0;
	int bma = battery_current_ma;
	int64_t power_mw = rw_batt_usb_power_mw(vbus_mv, curr_ma, online);
	int64_t max_w = rw_batt_usb_max_watts(vmax_mv, cmax_ma, online);
	int64_t batt_mw = ((int64_t)bmv * (int64_t)bma) / 1000LL;
	const char *proto = usbc_protocol_name(online, online ? usbc_real_type : 0,
	    online ? usbc_adap_type : 0, online ? usbc_type : 0);

	bzero(&telem, sizeof(telem));
	telem.raw_batt_deci_c = -2730;
	telem.chgr_state = -1;
	hakios_battmgr_telemetry(&telem);
	format_deci_c(tbuf, sizeof(tbuf), temp_dc);
	format_deci_c(btbuf, sizeof(btbuf), telem.raw_batt_deci_c);
	int len = snprintf(buf, sizeof(buf),
	    "online=%d protocol=%s type=%d adap=%d real=%d vbus_mv=%d curr_ma=%d power_mw=%lld "
	    "vmax_mv=%d cmax_ma=%d max_w=%lld icl_ma=%d cc=%s typec=%d scope=%d usb_c=%s "
	    "batt_mv=%d batt_ma=%d batt_mw=%lld soc=%d status=%d from_dsp=%d updates=%llu "
	    "batt_c=%s tzone=%s health=%s chgr=%d notices=%u wakes=%u chgr_wakes=%u ev=%u",
	    online, proto, usbc_type, usbc_adap_type, usbc_real_type, vbus_mv, curr_ma,
	    (long long)power_mw, vmax_mv, cmax_ma, (long long)max_w, icl_ma,
	    usbc_cc_name(usbc_cc_orient), usbc_typec_compliant, usbc_scope, tbuf,
	    bmv, bma, (long long)batt_mw, battery_soc_percent, battery_charger_action,
	    battery_source_dsp, (unsigned long long)battery_updates,
	    btbuf, usbc_thermal_zone_name(telem.raw_batt_deci_c), batt_health_name(telem.batt_health),
	    telem.chgr_state, telem.notices, telem.wakes, telem.chgr_wakes, telem.event_driven);
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_usbc_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_usbc_stats, "A", "NX789J USB-C fast-charge protocol and power telemetry (read-only)");

static const char *
chg_bypass_mode_name(uint32_t mode)
{
	switch (mode) {
	case HAKIOS_CHG_BYPASS_OFF:       return "off";
	case HAKIOS_CHG_BYPASS_MANUAL:    return "manual";
	case HAKIOS_CHG_BYPASS_AUTO_GAME: return "auto_game";
	default:                          return "unk";
	}
}

static const char *
chg_bypass_reason_name(uint32_t rsn)
{
	switch (rsn) {
	case HAKIOS_CHG_BYPASS_RSN_NONE:      return "off";
	case HAKIOS_CHG_BYPASS_RSN_MANUAL:    return "manual";
	case HAKIOS_CHG_BYPASS_RSN_AUTO_GAME: return "auto_game";
	case HAKIOS_CHG_BYPASS_RSN_LOW_SOC:   return "low_soc_guard";
	case HAKIOS_CHG_BYPASS_RSN_UNPLUGGED: return "unplugged";
	case HAKIOS_CHG_BYPASS_RSN_DARK:      return "dark_charge";
	case HAKIOS_CHG_BYPASS_RSN_LOW_PWR:   return "low_pwr_port";
	case HAKIOS_CHG_BYPASS_RSN_IDLE:      return "idle";
	default:                              return "unk";
	}
}

static int
sysctl_nx789j_chg_ctrl_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	struct hakios_chg_ctrl_telem ct;
	char buf[384];

	bzero(&ct, sizeof(ct));
	ct.usb_suspend = -1;
	hakios_chg_ctrl_telemetry(&ct);
	int len = snprintf(buf, sizeof(buf),
	    "mode=%u(%s) active=%u rsn=%s floor=%u limit_soc=%u th_ctrl=%u th_lvl=%u "
	    "fcc_target_ma=%u fcc_live_ma=%u fcc_max_ma=%u smb139x=%u chg_mode=%u "
	    "usb_susp=%d scr_on=%u batt_type=%u wr_ok=%u wr_err=%u entries=%u exits=%u",
	    ct.bypass_mode, chg_bypass_mode_name(ct.bypass_mode), ct.bypass_active,
	    chg_bypass_reason_name(ct.bypass_reason), ct.bypass_floor, ct.limit_soc,
	    ct.thermal_ctrl_en, ct.thermal_level, ct.fcc_target_ma, ct.fcc_live_ma,
	    ct.fcc_max_ma, ct.smb139x_state, ct.charge_mode, ct.usb_suspend,
	    ct.screen_is_on, ct.battery_type, ct.writes_ok, ct.writes_err,
	    ct.bypass_entries, ct.bypass_exits);
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

static int
sysctl_nx789j_chg_bypass(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	struct hakios_chg_ctrl_telem ct;
	bzero(&ct, sizeof(ct));
	hakios_chg_ctrl_telemetry(&ct);
	int val = (int)ct.bypass_mode;
	int err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > (int)HAKIOS_CHG_BYPASS_AUTO_GAME) {
		return EINVAL;
	}
	return hakios_chg_ctrl_set_bypass_mode((uint32_t)val);
}

static int
sysctl_nx789j_chg_bypass_floor(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	struct hakios_chg_ctrl_telem ct;
	bzero(&ct, sizeof(ct));
	hakios_chg_ctrl_telemetry(&ct);
	int val = (int)ct.bypass_floor;
	int err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 15 || val > 95) {
		return EINVAL;
	}
	return hakios_chg_ctrl_set_bypass_floor((uint32_t)val);
}

static int
sysctl_nx789j_chg_limit_soc(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	struct hakios_chg_ctrl_telem ct;
	bzero(&ct, sizeof(ct));
	hakios_chg_ctrl_telemetry(&ct);
	int val = (int)ct.limit_soc;
	int err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val != 0 && (val < 50 || val > 100)) {
		return EINVAL;
	}
	return hakios_chg_ctrl_set_limit_soc((uint32_t)val);
}

static int
sysctl_nx789j_chg_thermal_ctrl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	struct hakios_chg_ctrl_telem ct;
	bzero(&ct, sizeof(ct));
	hakios_chg_ctrl_telemetry(&ct);
	int val = (int)ct.thermal_ctrl_en;
	int err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	return hakios_chg_ctrl_set_thermal_ctrl((uint32_t)val);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_chg_ctrl_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_chg_ctrl_stats, "A", "NX789J stock PD/PPS FCC & RedMagic bypass charging telemetry");
SYSCTL_PROC(_hw, OID_AUTO, nx789j_chg_bypass, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_chg_bypass, "I", "NX789J RedMagic bypass charging mode (0=off, 1=manual, 2=auto_game)");
SYSCTL_PROC(_hw, OID_AUTO, nx789j_chg_bypass_floor, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_chg_bypass_floor, "I", "NX789J bypass charging minimum SOC floor (15..95 percent)");
SYSCTL_PROC(_hw, OID_AUTO, nx789j_chg_limit_soc, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_chg_limit_soc, "I", "NX789J battery health charge SOC cap (0=off, 50..100 percent)");
SYSCTL_PROC(_hw, OID_AUTO, nx789j_chg_thermal_ctrl, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_chg_thermal_ctrl, "I", "NX789J stock 2S 20-tier thermal FCC control (0=off, 1=on)");

SYSCTL_INT(_kern_redwood, OID_AUTO, battery_full_uah, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_full_uah, 0, "the battery's full charge as the fuel gauge has learnt it, in uAh (0 if unknown)");
SYSCTL_INT(_kern_redwood, OID_AUTO, battery_design_uah, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_design_uah, 0, "the battery's charge as designed, in uAh (0 if unknown)");
SYSCTL_INT(_kern_redwood, OID_AUTO, battery_cycles, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_cycles, 0, "the battery's charge cycles (0 if unknown)");
SYSCTL_INT(_kern_redwood, OID_AUTO, battery_from_dsp, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_source_dsp, 0, "1 when the values come from the audio DSP's battery manager");
SYSCTL_INT(_kern_redwood, OID_AUTO, battery_health, CTLFLAG_RD | CTLFLAG_LOCKED,
    &battery_health, 0, "battery health from ADSP (Linux POWER_SUPPLY_HEALTH_*, 0=unknown, 1=good)");

extern void RedwoodBatteryReport(const void *state, unsigned size);     /* iokit/Kernel/RedwoodBattery.cpp */
extern void redwood_usb_drd_on_battmgr(int usb_scope, int cc_orient, int usb_online) __attribute__((weak));
extern void redwood_usb_drd_on_battmgr_pd(int online, int real_type, int adap_type, int usb_type,
    int vbus_mv, int curr_ma, int vmax_mv, int cmax_ma, int icl_ma,
    int temp_dc, int cc_orient, int typec_comp) __attribute__((weak));

void
redwood_battery_report(const struct redwood_battery_state *b)
{
	struct hakios_battmgr_telem telem;
	int online;

	if (b == NULL) {
		return;
	}
	online = b->external != 0;
	battery_soc_percent = rw_batt_percent_from_hundredths(b->percent_hundredths);
	battery_voltage_mv = b->voltage_uv > 0 ?
	    rw_batt_clamp_i32((int64_t)b->voltage_uv / 1000LL, 0, RW_BATT_PACK_MAX_MV) : 0;
	battery_current_ma = rw_batt_clamp_i32((int64_t)b->current_ua / 1000LL,
	    RW_BATT_PACK_MIN_MA, RW_BATT_PACK_MAX_MA);
	battery_temperature_c = rw_batt_temp_c_from_hundredths(b->temperature_hundredths);
	battery_present = b->present != 0;
	battery_charger_present = online;
	battery_charging = online && b->status == 1;      /* POWER_SUPPLY_STATUS_CHARGING */
	battery_soc_estimated = 0;
	battery_charger_action = b->status;
	if (b->full_uah > 0) {
		battery_full_uah = b->full_uah;
	}
	if (b->design_uah > 0) {
		battery_design_uah = b->design_uah;
	}
	if (b->cycles > 0) {
		battery_cycles = b->cycles;
	}
	usbc_online = online;
	usbc_type = online && b->usb_type > 0 ? b->usb_type : 0;
	usbc_adap_type = online && b->usb_adap_type > 0 ? b->usb_adap_type : 0;
	usbc_real_type = online && b->usb_real_type > 0 ? b->usb_real_type : 0;
	usbc_vbus_mv = rw_batt_usb_uv_to_mv(b->usb_voltage_uv, online);
	usbc_curr_ma = rw_batt_usb_ua_to_ma(b->usb_current_ua, online);
	usbc_vmax_mv = rw_batt_usb_uv_to_mv(b->usb_volt_max_uv, online);
	usbc_cmax_ma = rw_batt_usb_ua_to_ma(b->usb_curr_max_ua, online);
	usbc_icl_ma = rw_batt_usb_ua_to_ma(b->usb_icl_ua, online);
	usbc_temp_deci_c = usbc_normalize_usb_temp(b->usb_temp_deci_c);
	usbc_typec_compliant = b->usb_typec_compliant;
	usbc_scope = b->usb_scope;
	usbc_cc_orient = b->typec_cc_orient;
	bzero(&telem, sizeof(telem));
	hakios_battmgr_telemetry(&telem);
	battery_health = telem.batt_health;
	battery_source_dsp = 1;
	battery_updates++;
	if (redwood_usb_drd_on_battmgr != NULL) {
		redwood_usb_drd_on_battmgr(usbc_scope, usbc_cc_orient, usbc_online);
	}
	if (redwood_usb_drd_on_battmgr_pd != NULL) {
		redwood_usb_drd_on_battmgr_pd(usbc_online, usbc_real_type, usbc_adap_type, usbc_type,
		    usbc_vbus_mv, usbc_curr_ma, usbc_vmax_mv, usbc_cmax_ma, usbc_icl_ma,
		    usbc_temp_deci_c, usbc_cc_orient, usbc_typec_compliant);
	}
	RedwoodBatteryReport(b, sizeof(*b));
}

static void
battery_thread(__unused void *parameter, __unused wait_result_t result)
{
	for (unsigned tick = 0;; tick++) {
		battery_poll();
		if (tick % 12 == 0) {
			printf("battery: SOC=%d%%%s, V=%d mV, I=%d mA, T=%d C, battery=%d charger=%d charging=%d "
			    "action=%d (%llu reads, %llu failed)\n", battery_soc_percent,
			    battery_soc_estimated ? " (voltage estimate)" : "", battery_voltage_mv,
			    battery_current_ma, battery_temperature_c, battery_present, battery_charger_present,
			    battery_charging, battery_charger_action, battery_updates, battery_failures);
		}
		delay_for_interval(5000, NSEC_PER_MSEC);
	}
}

extern bool RedwoodSMCStart(void);
extern bool RedwoodBatteryStart(void);

void
redwood_battery_init(void)
{
	uint32_t enabled = 0;
	/* Register AppleSMC + skeleton IOPMPowerSource before batteryintelligenced runs */
	if (!RedwoodSMCStart()) {
		printf("battery: AppleSMC stub failed to register\n");
	}
	if (!RedwoodBatteryStart()) {
		printf("battery: RedwoodBattery early register failed\n");
	}
	uint64_t shared_pa = 0;
	vm_offset_t page;
	thread_t thread;

	if (!PE_parse_boot_argn("battery", &enabled, sizeof(enabled)) || !enabled) return;
	if (!PE_parse_boot_argn("battery_shared_pa", &shared_pa, sizeof(shared_pa)) || shared_pa == 0) {
		printf("battery: xnuloader did not provide battery_shared_pa\n");
		return;
	}
	page = ml_io_map((vm_offset_t)(shared_pa & ~(LOADER_PAGE_SIZE - 1)), LOADER_PAGE_SIZE);
	shared_battery = (volatile struct loader_battery *)(page + (shared_pa & (LOADER_PAGE_SIZE - 1)));
	if (shared_battery->magic != LOADER_BATTERY_MAGIC || shared_battery->version != LOADER_BATTERY_VERSION ||
	    shared_battery->size < sizeof(struct loader_battery)) {
		printf("battery: bad xnuloader cache at %#llx (magic %#llx version %u size %u)\n", shared_pa,
		    shared_battery->magic, shared_battery->version, shared_battery->size);
		return;
	}
	printf("battery: Qualcomm UEFI cache at pa %#llx; polling every 5 seconds\n", shared_pa);
	if (kernel_thread_start(battery_thread, NULL, &thread) == KERN_SUCCESS) thread_deallocate(thread);
}
