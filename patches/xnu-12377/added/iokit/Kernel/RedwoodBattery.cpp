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
		int32_t dtemp = temp_hundredths - st->temp_hundredths;
		int32_t dvolt = volt_mv - st->volt_mv;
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
		    dtemp >= REDWOOD_BATT_DARK_TEMP_DELTA ||
		    dvolt >= REDWOOD_BATT_DARK_VOLT_DELTA_MV ||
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
	void dicts(int32_t cycles);
	struct redwood_battery_notify_state notify_state;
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
RedwoodBattery::dicts(int32_t cycles)
{
	OSDictionary * battData = OSDictionary::withCapacity(4);
	OSDictionary * lifetime = OSDictionary::withCapacity(3);
	OSDictionary * chargerData = OSDictionary::withCapacity(2);
	if (battData != NULL && lifetime != NULL && chargerData != NULL) {
		OSNumber * n;
		if (cycles > 0 &&
		    (n = OSNumber::withNumber((unsigned long long) cycles, 32)) != NULL) {
			battData->setObject("CycleCount", n);
			n->release();
		}
		battData->setObject("LifetimeData", lifetime);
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
	dicts(0);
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
};

static void
compute_adapter_rating(const struct redwood_battery_state * b,
    struct redwood_adapter_rating * out)
{
	long long live_mv = b->usb_voltage_uv > 0 ? (b->usb_voltage_uv / 1000) : 0;
	long long live_ma = b->usb_current_ua > 0 ? (b->usb_current_ua / 1000) : 0;
	long long max_mv = b->usb_volt_max_uv > 0 ? (b->usb_volt_max_uv / 1000) : 0;
	long long max_ma = b->usb_curr_max_ua > 0 ? (b->usb_curr_max_ua / 1000) : 0;
	long long icl_ma = b->usb_icl_ua > 0 ? (b->usb_icl_ua / 1000) : 0;
	int eff_type = b->usb_real_type != 0 ? b->usb_real_type :
	    (b->usb_adap_type != 0 ? b->usb_adap_type : b->usb_type);
	bool is_sdp = (b->usb_type == 1);
	bool is_pd = (eff_type == 6 || eff_type == 7 || eff_type == 8);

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
	long long rep_ma = max_ma > 0 ? max_ma : (live_ma > 0 ? live_ma : icl_ma);
	if (is_sdp) {
		long long sdp_cap_ma = icl_ma > 0 ? icl_ma : 500;
		if (rep_ma <= 0 || rep_ma > sdp_cap_ma) {
			rep_ma = sdp_cap_ma;
		}
	}
	long long live_mw = (live_mv * live_ma) / 1000;
	long long rated_mw = (rated_mv * rep_ma) / 1000;
	/* Round-half-down at exact .5 W: 5V x 500mA (2.5 W) -> 2 W; 9V x 2.22A (19.98 W) -> 20 W. */
	long long rated_w = (rated_mv > 0 && rep_ma > 0) ?
	    ((rated_mv * rep_ma + 499999LL) / 1000000LL) : 0;

	out->rep_mv = rep_mv;
	out->rep_ma = rep_ma;
	out->rated_w = rated_w;
	out->rated_mw = rated_mw;
	out->live_mv = live_mv;
	out->live_ma = live_ma;
	out->live_mw = live_mw;
	out->icl_ma = icl_ma;
	out->eff_type = eff_type;
}

void
RedwoodBattery::report(const struct redwood_battery_state * b)
{
	int percent = (b->percent_hundredths + 50) / 100;
	bool charging = b->external && b->status == 1;          /* POWER_SUPPLY_STATUS_CHARGING */
	long long current_ma = (long long) (b->current_ua / 1000);

	percent = percent < 0 ? 0 : percent > 100 ? 100 : percent;
	setBatteryInstalled(b->present != 0);
	setExternalConnected(b->external != 0);
	setExternalChargeCapable(b->external != 0);
	setIsCharging(charging);
	flag("FullyCharged", b->external && (b->status == 4 || percent == 100));    /* POWER_SUPPLY_STATUS_FULL */
	flag("AppleRawExternalConnected", b->external != 0);
	setCurrentCapacity((unsigned) percent);
	setMaxCapacity(100);
	setVoltage((unsigned) (b->voltage_uv / 1000));
	/* Use 64-bit OSNumber so signed discharge current (e.g. -124 mA) sign-extends cleanly on arm64e. */
	number64(kIOPMPSAmperageKey, current_ma);
	number64("InstantAmperage", current_ma);
	number64("Temperature", (long long) b->temperature_hundredths);
	if (b->charge_uah > 0) {
		number("AppleRawCurrentCapacity", b->charge_uah / 1000);
	}
	if (b->full_uah > 0) {
		number("AppleRawMaxCapacity", b->full_uah / 1000);
		number("NominalChargeCapacity", b->full_uah / 1000);
	}
	if (b->design_uah > 0) {
		number("DesignCapacity", b->design_uah / 1000);
	}
	if (b->cycles > 0) {
		setCycleCount((unsigned) b->cycles);
	}
	dicts(b->cycles);

	if (b->external) {
		OSDictionary * adapter = OSDictionary::withCapacity(14);
		struct redwood_adapter_rating ar;
		OSNumber * n;
		OSString * s;

		compute_adapter_rating(b, &ar);
		if (adapter != NULL) {
			if ((n = OSNumber::withNumber((unsigned long long) ar.rated_w, 32)) != NULL) {
				adapter->setObject(kIOPMPSAdapterDetailsWattsKey, n);
				n->release();
			}
			if ((n = OSNumber::withNumber((unsigned long long) ar.rated_mw, 32)) != NULL) {
				adapter->setObject("RatedMilliWatts", n);
				n->release();
			}
			if ((n = OSNumber::withNumber((unsigned long long) ar.rep_ma, 32)) != NULL) {
				adapter->setObject(kIOPMPSAdapterDetailsAmperageKey, n);
				n->release();
			}
			if ((n = OSNumber::withNumber((unsigned long long) ar.rep_mv, 32)) != NULL) {
				adapter->setObject(kIOPMPSAdapterDetailsVoltage, n);
				n->release();
			}
			if ((n = OSNumber::withNumber((unsigned long long) family_code(ar.eff_type), 32)) != NULL) {
				adapter->setObject(kIOPMPSAdapterDetailsFamilyKey, n);
				n->release();
			}
			if ((s = OSString::withCString(adapter_description(ar.eff_type))) != NULL) {
				adapter->setObject("Description", s);
				s->release();
			}
			if ((s = OSString::withCString(adapter_protocol_name(ar.eff_type))) != NULL) {
				adapter->setObject("Protocol", s);
				s->release();
			}
			if ((n = OSNumber::withNumber((unsigned long long) ar.live_mv, 32)) != NULL) {
				adapter->setObject("LiveVoltage", n);
				n->release();
			}
			if ((n = OSNumber::withNumber((unsigned long long) ar.live_ma, 32)) != NULL) {
				adapter->setObject("LiveCurrent", n);
				n->release();
			}
			if ((n = OSNumber::withNumber((unsigned long long) ar.live_mw, 32)) != NULL) {
				adapter->setObject("LiveMilliWatts", n);
				n->release();
			}
			if (ar.icl_ma > 0 && (n = OSNumber::withNumber((unsigned long long) ar.icl_ma, 32)) != NULL) {
				adapter->setObject("InputCurrentLimit", n);
				n->release();
			}
			adapter->setObject("IsWireless", kOSBooleanFalse);
			object(kIOPMPSAdapterDetailsKey, adapter);
			adapter->release();
		}
	} else {
		OSDictionary * none = OSDictionary::withCapacity(1);
		OSNumber * n = OSNumber::withNumber(0ULL, 32);    /* kIOPSFamilyCodeDisconnected */

		if (none != NULL && n != NULL) {
			none->setObject(kIOPMPSAdapterDetailsFamilyKey, n);
			object(kIOPMPSAdapterDetailsKey, none);
		}
		OSSafeReleaseNULL(n);
		OSSafeReleaseNULL(none);
	}
	{
		AbsoluteTime now_ab;
		uint64_t now_ns = 0;
		bool fully_charged = b->external && (b->status == 4 || percent == 100);
		int32_t volt_mv = b->voltage_uv / 1000;
		bool panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());

		clock_get_uptime(&now_ab);
		absolutetime_to_nanoseconds(now_ab, &now_ns);
		if (redwood_battery_should_notify(&notify_state, panel_dark, percent,
		    b->external ? 1 : 0, charging, fully_charged, b->status,
		    b->temperature_hundredths, volt_mv, now_ns / 1000000ULL)) {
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

	if (size != sizeof(struct redwood_battery_state) || b->size != sizeof(struct redwood_battery_state)) {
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
	if (!announced) {
		announced = true;
		last_ext = cur_ext;
		last_chg = cur_chg;
		IOLog("RedwoodBattery: the battery's power source is up: %d%%, %s\n", (b->percent_hundredths + 50) / 100,
		    b->external ? (b->status == 1 ? "charging" : "on a charger, not charging") : "not on a charger");
	} else if (cur_ext != last_ext || cur_chg != last_chg) {
		IOLog("RedwoodBattery: power transition: external %d->%d charging %d->%d (status=%d, %d%%, %d mA)\n",
		    last_ext, cur_ext, last_chg, cur_chg, b->status,
		    (b->percent_hundredths + 50) / 100, b->current_ua / 1000);
		last_ext = cur_ext;
		last_chg = cur_chg;
	}
}
