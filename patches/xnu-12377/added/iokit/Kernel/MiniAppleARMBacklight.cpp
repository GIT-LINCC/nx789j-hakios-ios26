/*
 * MiniAppleARMBacklight: stand-in for Apple's AppleARMBacklight service for NX789J iOS 26 (23G90).
 *
 * Adapted from upstream iola1999/hackios-xnu-kernel (k90-port) MiniAppleARMBacklight.cpp:
 * - Provides the exact CoreBrightness (23G90) IORegistry contract so backboardd never crashes or
 *   stalls: backlight-control=true, IODisplayParameters (brightness 0..65536 slider domain,
 *   rawBrightness 16..3515 NX789J DBV, BrightnessMilliNits 5000..400000),
 *   backlight-calibration-parameters (5/140/400 nits), 11-point backlight-marketing-table,
 *   and use-AAP/use-cabal/use-new-AAP-ramp = 0.
 * - Accepts live updates from both AppleARMBacklight::setProperties (brightness / brightness-nits /
 *   DisplayBrightness) and IOMobileFramebuffer::setProperties (IOMFBBrightnessLevel), while ignoring
 *   iBoot DisplayBrightnessNitsNVRAM seeds.
 * - Dispatches physical OLED DSI DCS 0x51 updates asynchronously via a coalesced thread_call_t so
 *   backboardd's IPC thread returns in microseconds with zero touch or animation stutter.
 * - Escape hatch: boot-arg nx789j_dyn_bl=0 disables registration cleanly.
 */
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSCollectionIterator.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>
#include <kern/clock.h>
#include <kern/startup.h>
#include <kern/thread_call.h>
#include <pexpert/pexpert.h>
#include <sys/proc.h>
#include <sys/systm.h>

#include "MiniDrivers.h"

extern "C" {
uint32_t hakios_dada_panel_get_brightness(void);
bool hakios_dada_panel_set_brightness(uint32_t dbv);
bool hakios_dada_panel_blank_dbv(void);
bool hakios_dada_panel_is_off(void);
}

#define kBLValueMin             16u
#define kBLValueMax             0xdbbu          /* NX789J stock qcom,mdss-dsi-bl-max-level (3515) */
#define kBLValueDefault         900u
#define kBLMilliNitsMin         5000u
#define kBLMilliNitsMid         140000u
#define kBLMilliNitsMax         400000u
#define kBLLogMS                150u
#define kBLApplyMinMS           16u             /* coalesce rapid slider bursts to <= 60 Hz */
#define kBLDedupUS              2000u           /* hold integer-nits DisplayBrightness 2 ms for 16.16 companion */

/*
 * Single-writer arbitration & integer-nits dedup (adapted from upstream iola1999/hackios-xnu-kernel):
 * - bl_arb=1 (default): once AppleARMBacklight receives its first positive brightness, only the service
 *   path drives the physical panel so IOMFBBrightnessLevel cannot fight it mid-drag.
 * - bl_dedup=1 (default): DisplayBrightness integer NitsPhysical/Nits arrives tens of microseconds ahead
 *   of 16.16 brightness-nits; suppress matching integer restatements and defer non-matching ones by 2 ms
 *   so the precise 16.16 value wins (eliminating up to ~9 DBV shimmer & sub-1-nit NitsPhysical=0 flashes).
 */
static TUNABLE(uint32_t, gBLArb, "bl_arb", 1);
static TUNABLE(uint32_t, gBLDedup, "bl_dedup", 1);

#define kBLQuietLogMS           1000u           /* coalesce routine steady-state ramp COM6 logs to 1 Hz */

/* 11-point 5 + 395*x^1.55 perceptual curve matching CoreBrightness 23G90 (0x1e2746810). */
static const uint32_t kBLMarketingMilliNits[] = {
	5000, 16160, 37660, 66190, 100550, 140000, 184050, 232340, 284570, 340520, 400000,
};

static inline uint64_t
fixed_nits(uint64_t millinits)
{
	return ((millinits << 16) + 500ULL) / 1000ULL;
}

static void
bl_setNumber(OSDictionary * dict, const char * key, uint64_t value)
{
	OSNumber * n = OSNumber::withNumber(value, 32);

	if (n != NULL) {
		dict->setObject(key, n);
		n->release();
	}
}

static uint32_t
millinits_to_slider16(uint32_t millinits)
{
	const unsigned n = sizeof(kBLMarketingMilliNits) / sizeof(kBLMarketingMilliNits[0]);
	const unsigned segments = n - 1;

	if (millinits <= kBLMarketingMilliNits[0]) {
		return 0;
	}
	if (millinits >= kBLMarketingMilliNits[segments]) {
		return 65536u;
	}
	for (unsigned i = 0; i < segments; i++) {
		uint32_t lo = kBLMarketingMilliNits[i];
		uint32_t hi = kBLMarketingMilliNits[i + 1];

		if (millinits <= hi && hi > lo) {
			uint64_t span = hi - lo;
			uint64_t num = ((uint64_t) i * span + (millinits - lo)) * 65536ULL;
			uint64_t den = (uint64_t) segments * span;

			return (uint32_t) ((num + den / 2) / den);
		}
	}
	return 65536u;
}

static uint64_t
dbv_to_millinits(uint64_t v)
{
	const uint64_t dbv_span = kBLValueMax - kBLValueMin;

	if (v <= kBLValueMin) {
		return kBLMilliNitsMin;
	}
	if (v >= kBLValueMax) {
		return kBLMilliNitsMax;
	}
	return kBLMilliNitsMin +
	    ((v - kBLValueMin) * (kBLMilliNitsMax - kBLMilliNitsMin) + dbv_span / 2ULL) / dbv_span;
}

static uint64_t
millinits_to_dbv(uint64_t mn)
{
	const uint64_t mn_span = kBLMilliNitsMax - kBLMilliNitsMin;

	if (mn <= kBLMilliNitsMin) {
		return kBLValueMin;
	}
	if (mn >= kBLMilliNitsMax) {
		return kBLValueMax;
	}
	return kBLValueMin +
	    ((mn - kBLMilliNitsMin) * (kBLValueMax - kBLValueMin) + mn_span / 2ULL) / mn_span;
}

class AppleARMBacklight : public IOService
{
	OSDeclareDefaultStructors(AppleARMBacklight);

public:
	virtual IOReturn setProperties(OSObject * properties) APPLE_KEXT_OVERRIDE;
	void publish(uint64_t value, uint64_t millinits);
};

OSDefineMetaClassAndStructors(AppleARMBacklight, IOService);

static struct {
	AppleARMBacklight *     service;
	IOLock *                lock;
	thread_call_t           log_call;
	thread_call_t           apply_call;
	thread_call_t           def_call;
	uint64_t                logged;
	uint64_t                last_apply;
	uint64_t                last_v;
	uint64_t                last_millinits;
	uint64_t                precise_mn;
	uint64_t                def_v;
	uint64_t                def_millinits;
	uint32_t                pending_v;
	uint32_t                applied_v;
	uint32_t                req_count;
	uint32_t                unlogged;
	bool                    apply_pending;
	bool                    blank_pending;
	bool                    service_active;
	bool                    service_off;
	bool                    precise_valid;
	bool                    def_pending;
	char                    line[320];
	char                    def_line[320];
} bl;

static OSDictionary *
bl_range(uint64_t min, uint64_t max, uint64_t value)
{
	OSDictionary * dict = OSDictionary::withCapacity(3);

	if (dict != NULL) {
		bl_setNumber(dict, "min", min);
		bl_setNumber(dict, "max", max);
		bl_setNumber(dict, "value", value);
	}
	return dict;
}

void
AppleARMBacklight::publish(uint64_t value, uint64_t millinits)
{
	OSDictionary * parameters = OSDictionary::withCapacity(3);
	uint64_t pos = millinits_to_slider16((uint32_t) millinits);
	OSDictionary * brightness = bl_range(0, 65536u, pos);
	OSDictionary * raw = bl_range(kBLValueMin, kBLValueMax, value);
	OSDictionary * nits = bl_range(kBLMilliNitsMin, kBLMilliNitsMax, millinits);

	if (parameters != NULL && brightness != NULL && raw != NULL && nits != NULL) {
		parameters->setObject("brightness", brightness);
		parameters->setObject("rawBrightness", raw);
		parameters->setObject("BrightnessMilliNits", nits);
		setProperty("IODisplayParameters", parameters);
	}
	OSSafeReleaseNULL(nits);
	OSSafeReleaseNULL(raw);
	OSSafeReleaseNULL(brightness);
	OSSafeReleaseNULL(parameters);
}

static void
publish_calibration(IOService * service)
{
	OSDictionary * calibration = OSDictionary::withCapacity(9);
	uint32_t table[sizeof(kBLMarketingMilliNits) / sizeof(kBLMarketingMilliNits[0])];
	uint32_t zero = 0;
	OSData * marketing;
	OSData * zero_data = OSData::withBytes(&zero, sizeof(zero));

	for (unsigned i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
		table[i] = (uint32_t) fixed_nits(kBLMarketingMilliNits[i]);
	}
	marketing = OSData::withBytes(table, sizeof(table));
	if (calibration != NULL) {
		bl_setNumber(calibration, "lMinPanel", fixed_nits(kBLMilliNitsMin));
		bl_setNumber(calibration, "lMidPanel", fixed_nits(kBLMilliNitsMid));
		bl_setNumber(calibration, "lMaxPanel", fixed_nits(kBLMilliNitsMax));
		bl_setNumber(calibration, "lMinProduct", fixed_nits(kBLMilliNitsMin));
		bl_setNumber(calibration, "lMidProduct", fixed_nits(kBLMilliNitsMid));
		bl_setNumber(calibration, "lMaxProduct", fixed_nits(kBLMilliNitsMax));
		bl_setNumber(calibration, "current-for-max-backlight", 0);
		bl_setNumber(calibration, "current-for-mid-backlight", 0);
		bl_setNumber(calibration, "hardware-max-current-limit", 0);
		service->setProperty("backlight-calibration-parameters", calibration);
	}
	if (marketing != NULL) {
		service->setProperty("backlight-marketing-table", marketing);
	}
	if (zero_data != NULL) {
		service->setProperty("use-AAP", zero_data);
		service->setProperty("use-cabal", zero_data);
		service->setProperty("use-new-AAP-ramp", zero_data);
	}
	OSSafeReleaseNULL(zero_data);
	OSSafeReleaseNULL(marketing);
	OSSafeReleaseNULL(calibration);
}

static size_t
list_keys(char * line, size_t size, size_t used, OSDictionary * dict)
{
	OSCollectionIterator * each = OSCollectionIterator::withCollection(dict);
	OSSymbol * key;

	while (each != NULL && used < size && (key = OSDynamicCast(OSSymbol, each->getNextObject())) != NULL) {
		OSObject * obj = dict->getObject(key);
		OSNumber * n = OSDynamicCast(OSNumber, obj);
		OSDictionary * sub = OSDynamicCast(OSDictionary, obj);

		if (n != NULL) {
			used += (size_t) snprintf(line + used, size - used, " %s=%llu", key->getCStringNoCopy(), n->unsigned64BitValue());
		} else if (sub != NULL) {
			used += (size_t) snprintf(line + used, size - used, " %s={", key->getCStringNoCopy());
			used = list_keys(line, size, used < size ? used : size, sub);
			if (used < size) {
				used += (size_t) snprintf(line + used, size - used, " }");
			}
		} else {
			used += (size_t) snprintf(line + used, size - used, " %s=?", key->getCStringNoCopy());
		}
	}
	OSSafeReleaseNULL(each);
	return used < size ? used : size;
}

static void
bl_print(uint64_t now)
{
	if (bl.unlogged > 1) {
		IOLog("MiniAppleARMBacklight: %s (last of %u)\n", bl.line, bl.unlogged);
	} else {
		IOLog("MiniAppleARMBacklight: %s\n", bl.line);
	}
	bl.logged = now;
	bl.unlogged = 0;
}

/* ---- Pure v58-w16 diagnostic backlight log timer coalescing leeway (host-testable, FP_ARITH=0) - */
static inline uint64_t __attribute__((unused))
bl_log_leeway_ns_w16(uint32_t log_ms)
{
	/* Coalesce diagnostic IOLog throttle flush (50 ms for 150 ms) without touching OLED DBV apply/dedup. */
	uint32_t lw_ms = log_ms / 3u;
	if (lw_ms < 20u) {
		lw_ms = 20u;
	}
	if (lw_ms > 100u) {
		lw_ms = 100u;
	}
	return (uint64_t)lw_ms * 1000000ULL;
}
/* ---- End pure v58-w16 diagnostic backlight log timer coalescing leeway ------------------------- */

static void
bl_log(void)
{
	uint64_t now = mach_absolute_time(), interval;
	uint32_t log_ms = (bl.req_count > 2u) ? kBLQuietLogMS : kBLLogMS;

	nanoseconds_to_absolutetime((uint64_t) log_ms * NSEC_PER_MSEC, &interval);
	bl.unlogged++;
	if (bl.logged == 0 || now - bl.logged >= interval) {
		bl_print(now);
	} else if (bl.unlogged == 1) {
		uint64_t leeway;

		nanoseconds_to_absolutetime(
		    (log_ms == kBLLogMS) ? bl_log_leeway_ns_w16(kBLLogMS) : bl_log_leeway_ns_w16(log_ms),
		    &leeway);
		thread_call_enter_delayed_with_leeway(bl.log_call, NULL, bl.logged + interval, leeway,
		    THREAD_CALL_DELAY_SYS_BACKGROUND | THREAD_CALL_DELAY_LEEWAY);
	}
}

static void
bl_log_later(thread_call_param_t, thread_call_param_t)
{
	IOLockLock(bl.lock);
	if (bl.unlogged != 0) {
		bl_print(mach_absolute_time());
	}
	IOLockUnlock(bl.lock);
}

static void
bl_apply_worker(thread_call_param_t, thread_call_param_t)
{
	uint32_t v = 0;
	bool do_blank = false;

	IOLockLock(bl.lock);
	if (!bl.apply_pending) {
		IOLockUnlock(bl.lock);
		return;
	}
	v = bl.pending_v;
	do_blank = bl.blank_pending;
	bl.apply_pending = false;
	bl.blank_pending = false;
	bl.last_apply = mach_absolute_time();
	IOLockUnlock(bl.lock);

	if (do_blank) {
		if (!hakios_dada_panel_is_off()) {
			(void) hakios_dada_panel_blank_dbv();
		}
		IOLockLock(bl.lock);
		if (!bl.apply_pending) {
			bl.applied_v = 0;
		}
		IOLockUnlock(bl.lock);
		return;
	}
	if (v != 0 && hakios_dada_panel_set_brightness(v)) {
		IOLockLock(bl.lock);
		bl.applied_v = v;
		IOLockUnlock(bl.lock);
	}
}

static void
bl_schedule_apply_locked(uint32_t v)
{
	uint64_t now = mach_absolute_time(), min_gap;

	bl.blank_pending = false;
	if (v == bl.applied_v && !bl.apply_pending) {
		return;
	}
	bl.pending_v = v;
	if (bl.apply_pending) {
		return;
	}
	bl.apply_pending = true;
	nanoseconds_to_absolutetime(kBLApplyMinMS * NSEC_PER_MSEC, &min_gap);
	if (bl.last_apply == 0 || now - bl.last_apply >= min_gap) {
		thread_call_enter(bl.apply_call);
	} else {
		thread_call_enter_delayed(bl.apply_call, bl.last_apply + min_gap);
	}
}

static void
bl_schedule_blank_locked(void)
{
	bl.pending_v = 0;
	bl.applied_v = 0;
	bl.blank_pending = true;
	bl.apply_pending = true;
	thread_call_enter(bl.apply_call);
}

static inline bool
bl_may_write(bool from_service)
{
	return from_service || gBLArb == 0 || (!bl.service_active && !bl.service_off);
}

static void
bl_def_drop_locked(void)
{
	if (bl.def_pending) {
		bl.def_pending = false;
		(void) thread_call_cancel(bl.def_call);
	}
}

static void
bl_commit_locked(uint64_t v, uint64_t millinits, bool from_service, const char * prefix)
{
	bool may = bl_may_write(from_service);

	bl.req_count++;
	bl.last_v = v;
	bl.last_millinits = millinits;
	if (from_service) {
		bl.service_active = true;
		bl.service_off = false;
	}
	if (may) {
		bl_schedule_apply_locked((uint32_t) v);
	}
	bl.service->publish(v, millinits);
	if (may) {
		size_t used = (size_t) snprintf(bl.line, sizeof(bl.line), "%s", prefix != NULL ? prefix : "");
		if (used >= sizeof(bl.line)) {
			used = sizeof(bl.line) - 1;
		}
		snprintf(bl.line + used, sizeof(bl.line) - used, "; dbv=%llu (%llu.%03llu nits) req=%u",
		    v, millinits / 1000, millinits % 1000, bl.req_count);
		bl_log();
	}
}

static void
bl_def_fire(thread_call_param_t, thread_call_param_t)
{
	IOLockLock(bl.lock);
	if (bl.def_pending) {
		uint64_t v = bl.def_v;
		uint64_t mn = bl.def_millinits;

		bl.def_pending = false;
		bl_commit_locked(v, mn, true, bl.def_line);
	}
	IOLockUnlock(bl.lock);
}

static void
bl_take(OSDictionary * dict, const char * value_key, const char * nits_key)
{
	OSNumber * nits = OSDynamicCast(OSNumber, dict->getObject(nits_key));
	OSNumber * value = value_key != NULL ? OSDynamicCast(OSNumber, dict->getObject(value_key)) : NULL;
	OSDictionary * db_dict = OSDynamicCast(OSDictionary, dict->getObject("DisplayBrightness"));
	OSNumber * db_nits = NULL;
	bool from_service = value_key != NULL;
	bool plain_nits = false;
	uint64_t v, millinits, raw_nits = 0;
	char who[24] = "?";
	char tmp_line[320];
	size_t used;

	if (from_service && nits == NULL && value == NULL && db_dict != NULL) {
		db_nits = OSDynamicCast(OSNumber, db_dict->getObject("Nits"));
		nits = OSDynamicCast(OSNumber, db_dict->getObject("NitsPhysical"));
		if (nits == NULL) {
			nits = db_nits;
		}
		plain_nits = nits != NULL;
	}

	/* Silently ignore routine metadata properties (e.g. CompensationTweak, brightness-nits-cap). */
	if (nits == NULL && value == NULL) {
		return;
	}

	proc_selfname(who, sizeof(who));
	used = (size_t) snprintf(tmp_line, sizeof(tmp_line), "%s[%d] -> %s:", who, proc_selfpid(),
	    from_service ? "backlight" : "framebuffer");
	(void) list_keys(tmp_line, sizeof(tmp_line), used < sizeof(tmp_line) ? used : sizeof(tmp_line), dict);

	if (nits != NULL) {
		uint64_t n16 = nits->unsigned64BitValue();
		int64_t s16 = (int64_t) n16;

		raw_nits = n16;
		/*
		 * Guard against sub-1-nit integer truncation in DisplayBrightness: CoreBrightness emits
		 * { NitsPhysical=0 Brightness=0 Nits=5 } during wake ramp-in or minimum slider drags.
		 * Only treat <= 0 as panel-blank when Nits is also absent or <= 0.
		 */
		if (s16 <= 0 && (!plain_nits || db_nits == NULL || (int64_t) db_nits->unsigned64BitValue() <= 0)) {
			bool may = bl_may_write(from_service);

			if (from_service) {
				bl.service_off = true;
			}
			if (may) {
				bl_def_drop_locked();
				bl.precise_valid = false;
				bl_schedule_blank_locked();
				snprintf(bl.line, sizeof(bl.line),
				    "%s; off (%lld), blanking dbv=0 (keeping wake dbv=%llu, %llu.%03llu nits)",
				    tmp_line, (long long) s16,
				    bl.last_v, bl.last_millinits / 1000, bl.last_millinits % 1000);
				bl_log();
			}
			return;
		}
		if (plain_nits) {
			millinits = (n16 < kBLMilliNitsMax / 1000 ? n16 : kBLMilliNitsMax / 1000) * 1000;
		} else {
			uint64_t max_fn = fixed_nits(kBLMilliNitsMax);
			uint64_t clamped = n16 < max_fn ? n16 : max_fn;
			millinits = (clamped * 1000ULL + 32768ULL) >> 16;
		}
		millinits = millinits < kBLMilliNitsMin ? kBLMilliNitsMin :
		    millinits > kBLMilliNitsMax ? kBLMilliNitsMax : millinits;
		v = millinits_to_dbv(millinits);
	} else {
		v = value->unsigned64BitValue();
		if (v == 0) {
			bool may = bl_may_write(from_service);

			if (from_service) {
				bl.service_off = true;
			}
			if (may) {
				bl_def_drop_locked();
				bl.precise_valid = false;
				bl_schedule_blank_locked();
				snprintf(bl.line, sizeof(bl.line),
				    "%s; off (value 0), blanking dbv=0 (keeping wake dbv=%llu, %llu.%03llu nits)",
				    tmp_line,
				    bl.last_v, bl.last_millinits / 1000, bl.last_millinits % 1000);
				bl_log();
			}
			return;
		}
		v = v < kBLValueMin ? kBLValueMin : v > kBLValueMax ? kBLValueMax : v;
		millinits = dbv_to_millinits(v);
	}

	if (!plain_nits) {
		if (nits != NULL && bl_may_write(from_service)) {
			bl.precise_mn = millinits;
			bl.precise_valid = true;
		}
		if (bl_may_write(from_service)) {
			bl_def_drop_locked();
		}
		bl_commit_locked(v, millinits, from_service, tmp_line);
		return;
	}

	if (gBLDedup != 0) {
		if (bl.precise_valid && bl.precise_mn / 1000 == raw_nits) {
			return;
		}
		uint64_t now = mach_absolute_time(), interval;

		bl.def_v = v;
		bl.def_millinits = millinits;
		memcpy(bl.def_line, tmp_line, sizeof(bl.def_line));
		bl.def_pending = true;
		nanoseconds_to_absolutetime((uint64_t) kBLDedupUS * NSEC_PER_USEC, &interval);
		(void) thread_call_cancel(bl.def_call);
		thread_call_enter_delayed(bl.def_call, now + interval);
		return;
	}

	bl_commit_locked(v, millinits, from_service, tmp_line);
}

IOReturn
AppleARMBacklight::setProperties(OSObject * properties)
{
	OSDictionary * dict = OSDynamicCast(OSDictionary, properties);

	if (dict == NULL) {
		return kIOReturnBadArgument;
	}
	IOLockLock(bl.lock);
	OSNumber * nvram_nits = OSDynamicCast(OSNumber, dict->getObject("DisplayBrightnessNitsNVRAM"));
	if (nvram_nits != NULL &&
	    dict->getObject("brightness-nits") == NULL &&
	    dict->getObject("brightness") == NULL &&
	    dict->getObject("DisplayBrightness") == NULL) {
		IOLockUnlock(bl.lock);
		return kIOReturnSuccess;
	}
	bl_take(dict, "brightness", "brightness-nits");
	IOLockUnlock(bl.lock);
	return kIOReturnSuccess;
}

IOReturn
MiniAppleARMBacklightFramebufferProperties(OSObject * properties)
{
	OSDictionary * dict = OSDynamicCast(OSDictionary, properties);

	if (dict == NULL || bl.service == NULL || OSDynamicCast(OSNumber, dict->getObject("IOMFBBrightnessLevel")) == NULL) {
		return kIOReturnUnsupported;
	}
	IOLockLock(bl.lock);
	bl_take(dict, NULL, "IOMFBBrightnessLevel");
	IOLockUnlock(bl.lock);
	return kIOReturnSuccess;
}

void
MiniAppleARMBacklightStart(IOService * provider)
{
	uint32_t enabled = 1;
	uint32_t boot_v;
	uint64_t boot_mn;
	AppleARMBacklight * backlight;

	if (PE_parse_boot_argn("nx789j_dyn_bl", &enabled, sizeof(enabled)) && enabled == 0) {
		IOLog("MiniAppleARMBacklight: disabled by nx789j_dyn_bl=0\n");
		return;
	}

	backlight = OSTypeAlloc(AppleARMBacklight);
	bl.lock = IOLockAlloc();
	bl.log_call = thread_call_allocate(bl_log_later, NULL);
	bl.apply_call = thread_call_allocate(bl_apply_worker, NULL);
	bl.def_call = thread_call_allocate(bl_def_fire, NULL);
	if (bl.lock == NULL || bl.log_call == NULL || bl.apply_call == NULL || bl.def_call == NULL ||
	    backlight == NULL || !backlight->init()) {
		OSSafeReleaseNULL(backlight);
		IOLog("MiniAppleARMBacklight: cannot create service\n");
		return;
	}

	boot_v = hakios_dada_panel_get_brightness();
	if (boot_v == 0) {
		boot_v = kBLValueDefault;
	}
	if (boot_v < kBLValueMin) {
		boot_v = kBLValueMin;
	} else if (boot_v > kBLValueMax) {
		boot_v = kBLValueMax;
	}
	boot_mn = dbv_to_millinits(boot_v);
	bl.last_v = boot_v;
	bl.applied_v = boot_v;
	bl.pending_v = boot_v;
	bl.last_millinits = boot_mn;

	backlight->setProperty("backlight-control", kOSBooleanTrue);
	backlight->publish(bl.last_v, bl.last_millinits);
	publish_calibration(backlight);
	if (!backlight->attach(provider)) {
		backlight->release();
		IOLog("MiniAppleARMBacklight: cannot attach service\n");
		return;
	}
	backlight->setName("backlight");
	if (!backlight->start(provider)) {
		backlight->detach(provider);
		backlight->release();
		return;
	}
	bl.service = backlight;
	backlight->registerService();
	IOLog("MiniAppleARMBacklight: ready dbv %u..%u (start=%u, %llu.%03llu nits), calibration %u/%u/%u nits\n",
	    kBLValueMin, kBLValueMax, boot_v, boot_mn / 1000, boot_mn % 1000,
	    kBLMilliNitsMin / 1000, kBLMilliNitsMid / 1000, kBLMilliNitsMax / 1000);
}

/*
 * Single-owner CoreBrightness arbitration helpers for optional kernel ALS coupling
 * (added at file tail to preserve 100% fuzz=0 compatibility with sensors-hook-t111.patch).
 */
extern "C" uint32_t MiniAppleARMBacklightGetManualSeq(void);
extern "C" uint32_t MiniAppleARMBacklightGetCurrentDBV(void);
extern "C" bool MiniAppleARMBacklightSetAutoMillinitsEx(uint32_t millinits, uint32_t expected_manual_seq);

extern "C" uint32_t
MiniAppleARMBacklightGetManualSeq(void)
{
	uint32_t seq;

	if (bl.lock == NULL) {
		return 0;
	}
	IOLockLock(bl.lock);
	seq = bl.req_count;
	IOLockUnlock(bl.lock);
	return seq;
}

extern "C" uint32_t
MiniAppleARMBacklightGetCurrentDBV(void)
{
	uint32_t v;

	if (bl.lock == NULL) {
		return hakios_dada_panel_get_brightness();
	}
	IOLockLock(bl.lock);
	v = bl.applied_v != 0 ? bl.applied_v : (uint32_t) bl.last_v;
	IOLockUnlock(bl.lock);
	return v;
}

/*
 * Wave-16 pure-integer auto-BL single-step slew clamp (host-testable, FP_ARITH=0):
 * Defense-in-depth against cold-boot or transient ALS brightness jumps. Limits any
 * single auto_bl commit to max(35% of cur_mn, 8 nit brighten / 5 nit dim), capped at
 * 60 nits/call, while preserving exact endpoints and 1.5 nit final snap.
 */
static inline uint64_t __attribute__((unused))
bl_auto_clamp_step_mn_w16(uint64_t cur_mn, uint64_t target_mn)
{
	uint64_t diff, step, min_step;
	bool up;

	if (target_mn < kBLMilliNitsMin) {
		target_mn = kBLMilliNitsMin;
	} else if (target_mn > kBLMilliNitsMax) {
		target_mn = kBLMilliNitsMax;
	}
	if (cur_mn < kBLMilliNitsMin || cur_mn > kBLMilliNitsMax || cur_mn == target_mn) {
		return target_mn;
	}
	up = (target_mn > cur_mn);
	diff = up ? (target_mn - cur_mn) : (cur_mn - target_mn);
	step = (cur_mn * 35ULL + 50ULL) / 100ULL;
	min_step = up ? 8000ULL : 5000ULL;
	if (step < min_step) {
		step = min_step;
	}
	if (step > 60000ULL) {
		step = 60000ULL;
	}
	if (diff <= step || diff <= 1500ULL) {
		return target_mn;
	}
	return up ? (cur_mn + step) : (cur_mn - step);
}

/*
 * Opt-in ALS auto-brightness writer that strictly refuses to fight CoreBrightness or
 * manual slider writes: if bl.req_count has advanced beyond expected_manual_seq, or a
 * CoreBrightness deferred 16.16 write / panel-off blank is active, returns false so the
 * caller latches a full-wake-cycle manual hold instead of overwriting user brightness.
 * Suppresses no-op commits (same DBV) to save DSI DCS 0x51 traffic & COM6 logs, and
 * enforces a per-call perceptual slew clamp so cold-boot ALS can never cause a jump.
 */
extern "C" bool
MiniAppleARMBacklightSetAutoMillinitsEx(uint32_t millinits, uint32_t expected_manual_seq)
{
	uint64_t mn, cur_mn, v;

	if (bl.service == NULL || bl.lock == NULL || hakios_dada_panel_is_off()) {
		return false;
	}
	IOLockLock(bl.lock);
	if ((bl.applied_v == 0 && !bl.apply_pending) || bl.service_off || bl.def_pending ||
	    bl.req_count != expected_manual_seq) {
		IOLockUnlock(bl.lock);
		return false;
	}
	cur_mn = bl.last_millinits != 0 ? bl.last_millinits : dbv_to_millinits(bl.applied_v);
	mn = bl_auto_clamp_step_mn_w16(cur_mn, millinits);
	v = millinits_to_dbv(mn);
	if ((uint32_t) v == bl.applied_v && !bl.apply_pending && mn == bl.last_millinits) {
		IOLockUnlock(bl.lock);
		return true;
	}
	bl.last_v = v;
	bl.last_millinits = mn;
	bl_schedule_apply_locked((uint32_t) v);
	bl.service->publish(v, mn);
	snprintf(bl.line, sizeof(bl.line), "auto_bl -> backlight: dbv=%llu (%llu.%03llu nits) mseq=%u",
	    v, mn / 1000, mn % 1000, bl.req_count);
	bl_log();
	IOLockUnlock(bl.lock);
	return true;
}
