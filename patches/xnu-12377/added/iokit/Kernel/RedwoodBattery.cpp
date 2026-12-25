/*
 * RedwoodBattery: the phone's battery as iOS looks for it, an IOPMPowerSource.
 *
 * powerd finds every service of the class IOPMPowerSource (it calls the first "InternalBattery-0"),
 * listens for its kIOPMMessageBatteryStatusHasChanged and then reads its properties: whether a
 * battery is installed, CurrentCapacity and MaxCapacity (without both it gives up on the battery),
 * whether a charger is connected and charging, voltage, current, cycles, the charger's details.
 * From them it makes the power sources list (IOPSCopyPowerSourcesInfo) and posts its notifications,
 * and everything else follows from that: the status bar's battery, the lock screen's "Charging",
 * the Batteries widget, Settings > Battery.
 *
 * What the values are comes from the audio DSP's battery manager (bsd/dev/redwood_adsp.c,
 * with adsp=1, unless battmgr=0), by way of bsd/dev/redwood_battery.c, which calls
 * RedwoodBatteryReport() with every reading; the first one makes the service. Nothing here asks
 * the charger anything or tells it anything.
 *
 * As on Apple's newer batteries, CurrentCapacity is the percentage that the fuel gauge shows (and
 * MaxCapacity 100); the charges in mAh are AppleRawCurrentCapacity, AppleRawMaxCapacity (what the
 * gauge has learnt a full charge to be), NominalChargeCapacity and DesignCapacity.
 */

#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/pwr_mgt/IOPM.h>
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>

/* The same as struct redwood_battery_state in bsd/sys/redwood_input.h, which is not seen from here. */
struct redwood_battery_state {
	uint32_t size;
	int32_t percent_hundredths;
	int32_t voltage_uv;
	int32_t current_ua;             /* more than 0 while the battery takes charge */
	int32_t temperature_hundredths;
	int32_t present, external, status;
	int32_t charge_uah, full_uah, design_uah, cycles;
	int32_t usb_type;
	int32_t usb_voltage_uv, usb_current_ua;
	int32_t usb_volt_max_uv;
	int32_t usb_curr_max_ua;
	int32_t usb_icl_ua;
	int32_t usb_adap_type;
	int32_t usb_real_type;
	int32_t usb_temp_deci_c;
	int32_t usb_typec_compliant;
	int32_t usb_scope;
	int32_t typec_cc_orient;
};

extern "C" void RedwoodBatteryReport(const void * state, unsigned size);
extern "C" bool RedwoodBatteryStart(void);
extern "C" bool hakios_dada_panel_is_off(void) __attribute__((weak));
extern "C" bool redwood_battery_bypass_active(void) __attribute__((weak));

/* ---- Pure v23 RedwoodBattery dark-idle notify throttle (host-testable, FP_ARITH=0) ---- */
#define REDWOOD_BATT_DARK_NOTIFY_MIN_MS     60000ULL
#define REDWOOD_BATT_DARK_TEMP_DELTA        100     /* 1.00 C in hundredths */
#define REDWOOD_BATT_DARK_VOLT_DELTA_MV     50      /* 50 mV */

struct redwood_battery_notify_state {
	bool valid;
	int percent;
	int external;
	bool charging;
	bool fully_charged;
	int32_t status;
	int32_t temp_hundredths;
	int32_t volt_mv;
	uint64_t last_notify_ms;
};

static inline bool
redwood_battery_should_notify(struct redwood_battery_notify_state * st,
    bool panel_dark, int percent, int external, bool charging, bool fully_charged,
    int32_t status, int32_t temp_hundredths, int32_t volt_mv, uint64_t now_ms)
{
	bool notify = false;

	if (st == NULL || !st->valid || !panel_dark) {
		notify = true;
	} else {
		int64_t dtemp = (int64_t)temp_hundredths - (int64_t)st->temp_hundredths;
		int64_t dvolt = (int64_t)volt_mv - (int64_t)st->volt_mv;
		if (dtemp < 0) {
			dtemp = -dtemp;
		}
		if (dvolt < 0) {
			dvolt = -dvolt;
		}
		if (percent != st->percent ||
		    external != st->external ||
		    charging != st->charging ||
		    fully_charged != st->fully_charged ||
		    status != st->status ||
		    dtemp >= (int64_t)REDWOOD_BATT_DARK_TEMP_DELTA ||
		    dvolt >= (int64_t)REDWOOD_BATT_DARK_VOLT_DELTA_MV ||
		    now_ms < st->last_notify_ms ||
		    (now_ms - st->last_notify_ms) >= REDWOOD_BATT_DARK_NOTIFY_MIN_MS) {
			notify = true;
		}
	}
	if (notify && st != NULL) {
		st->valid = true;
		st->percent = percent;
		st->external = external;
		st->charging = charging;
		st->fully_charged = fully_charged;
		st->status = status;
		st->temp_hundredths = temp_hundredths;
		st->volt_mv = volt_mv;
		st->last_notify_ms = now_ms;
	}
	return notify;
}
/* ---- End pure v23 RedwoodBattery dark-idle notify throttle ---- */

/* ---- Pure Wave 21 adapter-change dark-notify detector (host-testable, FP_ARITH=0) ---- */
struct redwood_battery_adapter_notify_state {
	bool valid;
	bool external_connected;
	bool charge_capable;
	int eff_type;
	long long rated_w;
	long long adapter_mv;
	unsigned family;
};

static inline bool
redwood_battery_adapter_changed(struct redwood_battery_adapter_notify_state * st,
    bool external_connected, bool charge_capable, int eff_type,
    long long rated_w, long long adapter_mv, unsigned family)
{
	bool changed;

	if (st == NULL) {
		return false;
	}
	changed = (!st->valid ||
	    st->external_connected != external_connected ||
	    st->charge_capable != charge_capable ||
	    st->eff_type != eff_type ||
	    st->rated_w != rated_w ||
	    st->adapter_mv != adapter_mv ||
	    st->family != family);
	st->valid = true;
	st->external_connected = external_connected;
	st->charge_capable = charge_capable;
	st->eff_type = eff_type;
	st->rated_w = rated_w;
	st->adapter_mv = adapter_mv;
	st->family = family;
	return changed;
}

static inline int
redwood_clamp_percent(int32_t percent_hundredths)
{
	if (percent_hundredths <= 0) {
		return 0;
	}
	if (percent_hundredths >= 10000) {
		return 100;
	}
	return (int) ((percent_hundredths + 50) / 100);
}
/* ---- End pure Wave 21 adapter-change dark-notify detector ---- */

class RedwoodBattery : public IOPMPowerSource
{
	OSDeclareDefaultStructors(RedwoodBattery);

public:
	void report(const struct redwood_battery_state * b);
	void placeholders(void);

private:
	void number(const char * key, long long value);
	void number64(const char * key, long long value);
	void flag(const char * key, bool value);
	void object(const char * key, OSObject * value);
	void dicts(int32_t cycles, long long chg_mv, long long chg_ma, long long vac_limit_mv, bool bypass_active);
	struct redwood_battery_notify_state notify_state;
	struct redwood_battery_adapter_notify_state adapter_notify_state;
};

OSDefineMetaClassAndStructors(RedwoodBattery, IOPMPowerSource);

static RedwoodBattery * battery;

void
RedwoodBattery::number(const char * key, long long value)
{
	const OSSymbol * symbol = OSSymbol::withCString(key);
	OSNumber * n = OSNumber::withNumber((unsigned long long) value, 32);

	if (symbol != NULL && n != NULL) {
		setPSProperty(symbol, n);
	}
	OSSafeReleaseNULL(n);
	OSSafeReleaseNULL(symbol);
}

void
RedwoodBattery::number64(const char * key, long long value)
{
	const OSSymbol * symbol = OSSymbol::withCString(key);
	OSNumber * n = OSNumber::withNumber((unsigned long long) value, 64);

	if (symbol != NULL && n != NULL) {
		setPSProperty(symbol, n);
	}
	OSSafeReleaseNULL(n);
	OSSafeReleaseNULL(symbol);
}

void
RedwoodBattery::flag(const char * key, bool value)
{
	const OSSymbol * symbol = OSSymbol::withCString(key);

	if (symbol != NULL) {
		setPSProperty(symbol, value ? kOSBooleanTrue : kOSBooleanFalse);
	}
	OSSafeReleaseNULL(symbol);
}

void
RedwoodBattery::object(const char * key, OSObject * value)
{
	const OSSymbol * symbol = OSSymbol::withCString(key);

	if (symbol != NULL && value != NULL) {
		setPSProperty(symbol, value);
	}
	OSSafeReleaseNULL(symbol);
}

static inline void
dict_set_u32(OSDictionary * d, const char * key, long long value)
{
	OSNumber * n;

	if (d == NULL || key == NULL) {
		return;
	}
	n = OSNumber::withNumber((unsigned long long) value, 32);
	if (n != NULL) {
		d->setObject(key, n);
		n->release();
	}
}

static inline void
dict_set_cstr(OSDictionary * d, const char * key, const char * text)
{
	OSString * s;

	if (d == NULL || key == NULL || text == NULL) {
		return;
	}
	s = OSString::withCString(text);
	if (s != NULL) {
		d->setObject(key, s);
		s->release();
	}
}

/*
 * What iOS calls the charger by (IOPSKeysPrivate.h's kIOPSFamilyCode*, iokit_family_err(sub_iokit_usb, n)),
 * from official NX789J qti_battery_charger.ko power_supply_usb_type_text (0..9) + qc_power_supply_usb_type_text (0x80..0x82).
 */
static unsigned
family_code(int usb_type)
{
	switch (usb_type) {
	case 1: return 0xe0004000;      /* SDP, a computer's port: kIOPSFamilyCodeUSBHost */
	case 2: case 9:                 /* DCP / BrickID */
	case 0x80: case 0x81: case 0x82: /* Qualcomm HVDCP / HVDCP_3 / HVDCP_3P5 (QC) */
		return 0xe0004004;      /* kIOPSFamilyCodeUSBChargingPortDedicated */
	case 3: return 0xe0004005;      /* CDP, a computer's charging port: kIOPSFamilyCodeUSBChargingPortDownstream */
	case 5: return 0xe0004009;      /* USB-C: kIOPSFamilyCodeUSBCTypeC */
	case 6: case 7: case 8: return 0xe000400a;      /* USB PD / PD_DRP / PD_PPS: kIOPSFamilyCodeUSBCPD */
	default: return 0xe0004007;     /* kIOPSFamilyCodeUSBUnknown */
	}
}

static const char *
adapter_protocol_name(int usb_type)
{
	switch (usb_type) {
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
	default: return "Unknown";
	}
}

static const char *
adapter_description(int usb_type)
{
	switch (usb_type) {
	case 1: return "usb host";
	case 2: return "dcp charger";
	case 3: return "cdp host";
	case 5: return "usb-c charger";
	case 6: case 7: return "pd charger";
	case 8: return "pd pps charger";
	case 0x80: case 0x81: case 0x82: return "qc charger";
	default: return "usb charger";
	}
}

void
RedwoodBattery::dicts(int32_t cycles, long long chg_mv, long long chg_ma, long long vac_limit_mv, bool bypass_active)
{
	OSDictionary * battData = OSDictionary::withCapacity(4);
	OSDictionary * lifetime = OSDictionary::withCapacity(3);
	OSDictionary * chargerData = OSDictionary::withCapacity(5);
	if (battData != NULL && lifetime != NULL && chargerData != NULL) {
		if (cycles > 0) {
			dict_set_u32(battData, "CycleCount", (long long) cycles);
		}
		battData->setObject("LifetimeData", lifetime);
		dict_set_u32(chargerData, "ChargingVoltage", chg_mv > 0 ? chg_mv : 0LL);
		dict_set_u32(chargerData, "ChargingCurrent", chg_ma > 0 ? chg_ma : 0LL);
		dict_set_u32(chargerData, "VacVoltageLimit", vac_limit_mv > 0 ? vac_limit_mv : 0LL);
		chargerData->setObject("BypassCharging", bypass_active ? kOSBooleanTrue : kOSBooleanFalse);
		object("BatteryData", battData);
		object("ChargerData", chargerData);
	}
	OSSafeReleaseNULL(battData);
	OSSafeReleaseNULL(lifetime);
	OSSafeReleaseNULL(chargerData);
}

void
RedwoodBattery::placeholders(void)
{
	dicts(0, 0LL, 0LL, 0LL, false);
}

struct redwood_adapter_rating {
	long long rep_mv;
	long long rep_ma;
	long long rated_w;
	long long rated_mw;
	long long live_mv;
	long long live_ma;
	long long live_mw;
	long long icl_ma;
	int eff_type;
	/* Wave 21 read-only USB-PD / PPS fast-charge iOS AdapterDetails bridge (FP_ARITH=0, pmic_wr=0) */
	long long rated_mv;
	long long adapter_mv;
	unsigned family;
	bool external_connected;
	bool charge_capable;
	bool is_fast_charge;
	bool is_pps;
	bool is_wireless;
};

#define REDWOOD_USB_MAX_MV               48000LL   /* USB-PD 3.1 EPR ceiling (48 V) */
#define REDWOOD_USB_MAX_MA               12000LL   /* Dual-pump PPS ceiling (12 A) */
#define REDWOOD_USB_MAX_MW               240000LL  /* USB-PD 3.1 EPR ceiling (240 W) */
#define REDWOOD_USB_MAX_WATTS            240LL     /* USB-PD 3.1 EPR ceiling (240 W) */
#define REDWOOD_BATT_MAX_MV              12000LL   /* Safe 1S/2S pack ceiling (12 V) */
#define REDWOOD_BATT_MIN_MA              -30000LL
#define REDWOOD_BATT_MAX_MA              30000LL
#define REDWOOD_BATT_MIN_TEMP_HUNDREDTHS -4000LL   /* -40.00 C */
#define REDWOOD_BATT_MAX_TEMP_HUNDREDTHS 12500LL   /* +125.00 C */
#define REDWOOD_BATT_MAX_MAH             50000LL
#define REDWOOD_BATT_MAX_CYCLES          50000LL

static inline long long
redwood_clamp_ll(long long v, long long lo, long long hi)
{
	return v < lo ? lo : (v > hi ? hi : v);
}

static void
compute_adapter_rating(const struct redwood_battery_state * b,
    struct redwood_adapter_rating * out)
{
	if (out == NULL) {
		return;
	}
	out->rep_mv = 0;
	out->rep_ma = 0;
	out->rated_w = 0;
	out->rated_mw = 0;
	out->live_mv = 0;
	out->live_ma = 0;
	out->live_mw = 0;
	out->icl_ma = 0;
	out->eff_type = 0;
	out->rated_mv = 0;
	out->adapter_mv = 0;
	out->family = 0u; /* kIOPSFamilyCodeDisconnected */
	out->external_connected = false;
	out->charge_capable = false;
	out->is_fast_charge = false;
	out->is_pps = false;
	out->is_wireless = false;

	if (b == NULL || b->external == 0) {
		return;
	}

	long long live_mv = b->usb_voltage_uv > 0 ?
	    redwood_clamp_ll((long long) b->usb_voltage_uv / 1000LL, 0LL, REDWOOD_USB_MAX_MV) : 0LL;
	long long live_ma = b->usb_current_ua > 0 ?
	    redwood_clamp_ll((long long) b->usb_current_ua / 1000LL, 0LL, REDWOOD_USB_MAX_MA) : 0LL;
	long long max_mv = b->usb_volt_max_uv > 0 ?
	    redwood_clamp_ll((long long) b->usb_volt_max_uv / 1000LL, 0LL, REDWOOD_USB_MAX_MV) : 0LL;
	long long max_ma = b->usb_curr_max_ua > 0 ?
	    redwood_clamp_ll((long long) b->usb_curr_max_ua / 1000LL, 0LL, REDWOOD_USB_MAX_MA) : 0LL;
	long long icl_ma = b->usb_icl_ua > 0 ?
	    redwood_clamp_ll((long long) b->usb_icl_ua / 1000LL, 0LL, REDWOOD_USB_MAX_MA) : 0LL;
	int real_type = b->usb_real_type > 0 ? b->usb_real_type : 0;
	int adap_type = b->usb_adap_type > 0 ? b->usb_adap_type : 0;
	int usb_type = b->usb_type > 0 ? b->usb_type : 0;
	int eff_type = real_type != 0 ? real_type :
	    (adap_type != 0 ? adap_type : usb_type);
	bool is_sdp = (usb_type == 1);
	bool is_pd = (eff_type == 6 || eff_type == 7 || eff_type == 8);
	bool is_qc = (eff_type == 0x80 || eff_type == 0x81 || eff_type == 0x82);

	/*
	 * On a PC USB-C SDP port (usb_type == 1, real_type == 5/USB-C Rp 3A, not PD),
	 * ADSP advertises max_ma = 3000 mA from the Type-C Rp resistor while enforcing
	 * USB 2.0 SDP icl_ma = 500 mA. Cap rated current/watts by icl_ma so iOS sees
	 * the real host port limit (~2.5 W / 500 mA) instead of a phantom 15 W charger.
	 */
	if (is_sdp && !is_pd && (eff_type == 0 || eff_type == 5)) {
		eff_type = 1;
	}

	long long rep_mv = live_mv > 0 ? live_mv : max_mv;
	long long rated_mv = max_mv > 0 ? max_mv : rep_mv;
	/*
	 * On Qualcomm HVDCP/QC/PPS adapters ADSP can boost live VBUS (>= +1 V above a stale
	 * 5 V USB_VOLT_MAX floor); promote rated_mv without perturbing ~20 mV jitter on 5 V PD.
	 */
	if (!is_sdp && live_mv >= rated_mv + 1000LL) {
		rated_mv = live_mv;
	}
	long long rep_ma = max_ma > 0 ? max_ma : (live_ma > 0 ? live_ma : icl_ma);
	if (is_sdp && !is_pd) {
		long long sdp_cap_ma = icl_ma > 0 ? icl_ma : 500LL;
		if (rep_ma <= 0 || rep_ma > sdp_cap_ma) {
			rep_ma = sdp_cap_ma;
		}
	}
	long long adapter_mv = ((is_pd || is_qc) && rated_mv > 0) ? rated_mv : (rep_mv > 0 ? rep_mv : rated_mv);
	long long live_mw = redwood_clamp_ll((live_mv * live_ma) / 1000LL, 0LL, REDWOOD_USB_MAX_MW);
	long long rated_mw = redwood_clamp_ll((rated_mv * rep_ma) / 1000LL, 0LL, REDWOOD_USB_MAX_MW);
	/* Round-half-down at exact .5 W: 5V x 500mA (2.5 W) -> 2 W; 9V x 2.22A (19.98 W) -> 20 W. */
	long long rated_w = (rated_mv > 0 && rep_ma > 0) ?
	    redwood_clamp_ll(((rated_mv * rep_ma) + 499999LL) / 1000000LL, 0LL, REDWOOD_USB_MAX_WATTS) : 0LL;

	out->rep_mv = rep_mv;
	out->rep_ma = rep_ma;
	out->rated_w = rated_w;
	out->rated_mw = rated_mw;
	out->live_mv = live_mv;
	out->live_ma = live_ma;
	out->live_mw = live_mw;
	out->icl_ma = icl_ma;
	out->eff_type = eff_type;
	out->rated_mv = rated_mv;
	out->adapter_mv = adapter_mv;
	out->family = family_code(eff_type);
	out->external_connected = true;
	out->charge_capable = (rated_mw > 0 || live_mw > 0 || rep_mv >= 3800LL ||
	    b->status == 1 || b->status == 4);
	out->is_pps = (eff_type == 8);
	out->is_fast_charge = (rated_w >= 15LL && (is_pd || is_qc || eff_type == 5));
	out->is_wireless = false;
}

void
RedwoodBattery::report(const struct redwood_battery_state * b)
{
	struct redwood_adapter_rating ar;
	int percent = redwood_clamp_percent(b->percent_hundredths);
	long long batt_mv = b->voltage_uv > 0 ?
	    redwood_clamp_ll((long long) b->voltage_uv / 1000LL, 0LL, REDWOOD_BATT_MAX_MV) : 0LL;
	long long current_ma = redwood_clamp_ll((long long) (b->current_ua / 1000),
	    REDWOOD_BATT_MIN_MA, REDWOOD_BATT_MAX_MA);
	long long temp_hundredths = redwood_clamp_ll((long long) b->temperature_hundredths,
	    REDWOOD_BATT_MIN_TEMP_HUNDREDTHS, REDWOOD_BATT_MAX_TEMP_HUNDREDTHS);
	int32_t clamped_cycles = b->cycles > 0 ?
	    (int32_t) redwood_clamp_ll((long long) b->cycles, 0LL, REDWOOD_BATT_MAX_CYCLES) : 0;

	compute_adapter_rating(b, &ar);
	bool bypass_active = ar.external_connected &&
	    (redwood_battery_bypass_active != NULL && redwood_battery_bypass_active());
	bool charging = ar.external_connected && !bypass_active && b->status == 1; /* POWER_SUPPLY_STATUS_CHARGING */
	bool fully_charged = ar.external_connected && (b->status == 4 || percent == 100); /* POWER_SUPPLY_STATUS_FULL */

	setBatteryInstalled(b->present != 0);
	setExternalConnected(ar.external_connected);
	setExternalChargeCapable(ar.charge_capable);
	setIsCharging(charging);
	flag("FullyCharged", fully_charged);
	flag("BypassCharging", bypass_active);
	flag("AppleRawExternalConnected", ar.external_connected);
	setCurrentCapacity((unsigned) percent);
	setMaxCapacity(100);
	setVoltage((unsigned) batt_mv);
	/* Use 64-bit OSNumber so signed discharge current (e.g. -124 mA) sign-extends cleanly on arm64e. */
	number64(kIOPMPSAmperageKey, current_ma);
	number64("InstantAmperage", current_ma);
	if (b->temperature_hundredths >= REDWOOD_BATT_MIN_TEMP_HUNDREDTHS &&
	    b->temperature_hundredths <= REDWOOD_BATT_MAX_TEMP_HUNDREDTHS) {
		number64("Temperature", (long long) b->temperature_hundredths);
	} else {
		number64("Temperature", temp_hundredths);
	}
	if (b->charge_uah > 0) {
		number("AppleRawCurrentCapacity",
		    redwood_clamp_ll((long long) b->charge_uah / 1000LL, 0LL, REDWOOD_BATT_MAX_MAH));
	}
	if (b->full_uah > 0) {
		long long full_mah = redwood_clamp_ll((long long) b->full_uah / 1000LL, 0LL, REDWOOD_BATT_MAX_MAH);
		number("AppleRawMaxCapacity", full_mah);
		number("NominalChargeCapacity", full_mah);
	}
	if (b->design_uah > 0) {
		number("DesignCapacity",
		    redwood_clamp_ll((long long) b->design_uah / 1000LL, 0LL, REDWOOD_BATT_MAX_MAH));
	}
	if (clamped_cycles > 0) {
		setCycleCount((unsigned) clamped_cycles);
	}
	dicts(clamped_cycles,
	    ar.external_connected ? ar.live_mv : 0LL,
	    ar.external_connected ? ar.live_ma : 0LL,
	    ar.external_connected ? ar.rated_mv : 0LL,
	    bypass_active);

	if (ar.external_connected) {
		OSDictionary * adapter = OSDictionary::withCapacity(16);

		if (adapter != NULL) {
			dict_set_u32(adapter, kIOPMPSAdapterDetailsWattsKey, ar.rated_w);
			dict_set_u32(adapter, "RatedMilliWatts", ar.rated_mw);
			dict_set_u32(adapter, kIOPMPSAdapterDetailsAmperageKey, ar.rep_ma);
			dict_set_u32(adapter, kIOPMPSAdapterDetailsVoltage, ar.adapter_mv);
			dict_set_u32(adapter, "Voltage", ar.adapter_mv);
			dict_set_u32(adapter, kIOPMPSAdapterDetailsFamilyKey, (long long) ar.family);
			dict_set_cstr(adapter, kIOPMPSAdapterDetailsDescriptionKey, adapter_description(ar.eff_type));
			dict_set_cstr(adapter, "Protocol", adapter_protocol_name(ar.eff_type));
			dict_set_u32(adapter, "LiveVoltage", ar.live_mv);
			dict_set_u32(adapter, "LiveCurrent", ar.live_ma);
			dict_set_u32(adapter, "LiveMilliWatts", ar.live_mw);
			if (ar.icl_ma > 0) {
				dict_set_u32(adapter, "InputCurrentLimit", ar.icl_ma);
			}
			adapter->setObject("IsWireless", kOSBooleanFalse);
			object(kIOPMPSAdapterDetailsKey, adapter);
			adapter->release();
		}
	} else {
		OSDictionary * none = OSDictionary::withCapacity(6);

		if (none != NULL) {
			dict_set_u32(none, kIOPMPSAdapterDetailsFamilyKey, 0LL); /* kIOPSFamilyCodeDisconnected */
			dict_set_u32(none, kIOPMPSAdapterDetailsWattsKey, 0LL);
			dict_set_u32(none, kIOPMPSAdapterDetailsAmperageKey, 0LL);
			dict_set_u32(none, kIOPMPSAdapterDetailsVoltage, 0LL);
			dict_set_u32(none, "Voltage", 0LL);
			none->setObject("IsWireless", kOSBooleanFalse);
			object(kIOPMPSAdapterDetailsKey, none);
			none->release();
		}
	}
	{
		AbsoluteTime now_ab;
		uint64_t now_ns = 0;
		bool panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());

		clock_get_uptime(&now_ab);
		absolutetime_to_nanoseconds(now_ab, &now_ns);
		uint64_t now_ms = now_ns / 1000000ULL;
		bool should_notify = redwood_battery_should_notify(&notify_state, panel_dark, percent,
		    ar.external_connected ? 1 : 0, charging, fully_charged, b->status,
		    (int32_t) temp_hundredths, (int32_t) batt_mv, now_ms);
		bool adapter_changed = redwood_battery_adapter_changed(&adapter_notify_state,
		    ar.external_connected, ar.charge_capable, ar.eff_type,
		    ar.rated_w, ar.adapter_mv, ar.family);
		if (should_notify || adapter_changed) {
			if (!should_notify) {
				notify_state.last_notify_ms = now_ms;
			}
			updateStatus();
		}
	}
}

static RedwoodBattery *
make_service(void)
{
	RedwoodBattery * made = OSTypeAlloc(RedwoodBattery);
	IOService * platform = IOService::getPlatform();

	if (platform == NULL || made == NULL || !made->init()) {
		OSSafeReleaseNULL(made);
		return NULL;
	}
	made->placeholders();
	if (!made->attach(platform)) {
		made->release();
		return NULL;
	}
	made->setName("RedwoodBattery");
	if (!made->start(platform)) {
		made->detach(platform);
		made->release();
		return NULL;
	}
	made->registerService();
	return made;
}

bool
RedwoodBatteryStart(void)
{
	if (battery == NULL) {
		battery = make_service();
	}
	return battery != NULL;
}

void
RedwoodBatteryReport(const void * state, unsigned size)
{
	const struct redwood_battery_state * b = (const struct redwood_battery_state *) state;

	if (state == NULL || size != sizeof(struct redwood_battery_state) || b->size != sizeof(struct redwood_battery_state)) {
		static bool said;

		if (!said) {
			said = true;
			IOLog("RedwoodBattery: the battery's state is %u bytes, not %lu: bsd/sys/redwood_input.h and this file disagree\n",
			    size, sizeof(struct redwood_battery_state));
		}
		return;
	}
	if (battery == NULL && !RedwoodBatteryStart()) {
		return;
	}
	battery->report(b);
	static bool announced;
	static int last_ext = -1, last_chg = -1;
	int cur_ext = b->external ? 1 : 0;
	int cur_chg = (b->external && b->status == 1) ? 1 : 0;
	int pct = redwood_clamp_percent(b->percent_hundredths);
	if (!announced) {
		announced = true;
		last_ext = cur_ext;
		last_chg = cur_chg;
		IOLog("RedwoodBattery: the battery's power source is up: %d%%, %s\n", pct,
		    b->external ? (b->status == 1 ? "charging" : "on a charger, not charging") : "not on a charger");
	} else if (cur_ext != last_ext || cur_chg != last_chg) {
		struct redwood_adapter_rating ar;
		compute_adapter_rating(b, &ar);
		IOLog("RedwoodBattery: power transition: external %d->%d charging %d->%d (status=%d, %d%%, %d mA, %s %lldW)\n",
		    last_ext, cur_ext, last_chg, cur_chg, b->status,
		    pct, (int) redwood_clamp_ll((long long) (b->current_ua / 1000), REDWOOD_BATT_MIN_MA, REDWOOD_BATT_MAX_MA),
		    ar.external_connected ? adapter_protocol_name(ar.eff_type) : "NONE", ar.rated_w);
		last_ext = cur_ext;
		last_chg = cur_chg;
	}
}
