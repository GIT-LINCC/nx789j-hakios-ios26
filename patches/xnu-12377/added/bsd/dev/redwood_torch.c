/*
 * The flashlight of the POCO X5 Pro (redwood, PM8350C slave 2, SPMI v5) and
 * the Nubia RedMagic 10 Pro / SM8750 (nx789j, PM8550 slave 1, SPMI v7):
 *
 *   redwood (v5)   qcom,pm8350c-flash-led at SPMI PPID 0x2ee (slave 2, 0xee00)
 *                  temp alarm at PPID 0x20a (slave 2, 0x0a00)
 *   nx789j (v7)    qcom,qti-pm8350c-flash-led under qcom,pm8550@1 at SPMI PPID 0x1ee
 *                  (nx789j-stock.dts: qcom,flash_led@ee00, torch_0..3 max 500 mA, ires 12.5 mA;
 *                   camera-flash1..4 use torch_0 as primary channel);
 *                  temp alarm at PPID 0x10a (pm8550-temp-alarm@a00);
 *                  SPMI arbiter v7 (qcom,spmi@c42d000: core 0xc400000, cnfg 0xc42d000,
 *                   chnls 0xc500000 stride 0x1000, obsrvr 0xc440000 stride 0x20,
 *                   APID map at core+0x2000+4*n, APID owner at cnfg+4*n per Linux pmic_arb_apid_owner_v7).
 *
 * Writing to a PMIC is never done blindly:
 *   - Every write passes through put(), restricted to an explicit register whitelist of this flash
 *     module only, after re-verifying the arbiter APID->PPID mapping still points at FLASH_PPID.
 *   - Every write is read back (with a 1 ms re-check on slow settle); any mismatch disables all
 *     further writes for the run.
 *   - All SPMI transfers are serialized with redwood_buttons.c via redwood_spmi_lock().
 *   - While lit, a 10 Hz watchdog monitors FLASH_INT_RT_STS, FLASH_STATUS1, FLASH_STATUS2
 *     (OTST1/OTST2/VPH_LOW), PMIC temp-alarm stage, battery temperature (< 45 C), and torch_max_s.
 *   - On reboot / shutdown / panic, redwood_torch_quiesce() turns the LED dark.
 *
 * Boot-args (nothing is touched unless torch=N is set):
 *   torch=1          Read-only probe: map arbiter, locate flash & temp-alarm channels, verify
 *                    owner/type/subtype, dump all 0x00..0xff flash registers. Writes ZERO bytes.
 *   torch=2          Hardware blink test: light channel mask at torch_ma (default 125 mA) for
 *                    torch_secs (default 2, max 10) seconds, then dark again.
 *   torch=3          iOS service mode: create /dev/redwood-torch (binary uint32_t 0..1000 or
 *                    ASCII "0".."1000"/"0.5"/"on"/"off"), driven by iOS Control Center /
 *                    AVFlashlight via cameracaptured (libredwood-torch26.dylib) or mediaserverd.
 *   torch_ma=M       Max current in mA (default 125, clamped 1..500; DTS torch_0 max is 500 mA).
 *   torch_max_s=S    Max continuous on-time in seconds (default 300, clamped 1..600).
 *   torch_mask=X     4-bit LED channel bitmask (default 0x1 = ch0/torch_0; clamped 0x1..0xf;
 *                    multi-channel splits torch_ma evenly so total current never exceeds torch_ma).
 */
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <machine/machine_routines.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/ioccom.h>
#include <sys/redwood_audio.h>
#include <sys/redwood_input.h>
#include <sys/redwood_torch.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/uio.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern kern_return_t thread_terminate(thread_t thread);
extern void loader_log_putc(char c);
extern bool hakios_soc_is_sm8750(void);

LCK_GRP_DECLARE(torch_lck_grp, "redwood_torch");
LCK_MTX_DECLARE(torch_hw_mtx, &torch_lck_grp);

static int torch_wait_ev;
static bool sm8750;
static uint32_t level;
static uint32_t torch_ma = 125;
static uint32_t ch_mask = 0x01;
static uint32_t active_mask;
static bool broken, leaving;
static uint8_t flash_type_seen, flash_subtype_seen;
static uint32_t total_times_lit;
static uint32_t total_strobes;
static uint8_t last_alarm_stage;
static bool strobe_active;
static uint32_t strobe_mode;
static uint32_t strobe_ma;
static uint32_t strobe_mask;
static uint64_t strobe_until_ms;

static int say(const char *format, ...) __printflike(1, 2);

static int
say(const char *format, ...)
{
	char line[300];
	va_list list;
	int length;

	va_start(list, format);
	length = vsnprintf(line, sizeof(line), format, list);
	va_end(list);
	for (const char *c = line; *c != 0; c++) {
		loader_log_putc(*c);
	}
	if (!leaving && ml_get_interrupts_enabled()) {
		printf("%s", line);
	}
	return length;
}

#define NOTES                   24
static char notes[NOTES][200];
static unsigned noted;

static void note(const char *format, ...) __printflike(1, 2);

static void
note(const char *format, ...)
{
	char *slot = notes[noted++ % NOTES];
	uint64_t ns;
	va_list list;
	int n;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	n = snprintf(slot, sizeof(notes[0]), "%llu.%03llu s: ", ns / NSEC_PER_SEC, ns / NSEC_PER_MSEC % 1000);
	va_start(list, format);
	vsnprintf(slot + n, sizeof(notes[0]) - (size_t)n, format, list);
	va_end(list);
	say("torch: %s\n", slot);
}

static inline uint32_t
rd(vm_offset_t address)
{
	return *(volatile uint32_t *)address;
}

static inline void
wr(vm_offset_t address, uint32_t value)
{
	*(volatile uint32_t *)address = value;
}

static void
spin_us(uint32_t us)
{
	uint64_t until;

	nanoseconds_to_absolutetime((uint64_t)us * NSEC_PER_USEC, &until);
	until += mach_absolute_time();
	while (mach_absolute_time() < until) {
	}
}

static void
wait_ms(uint32_t ms)
{
	if (leaving) {
		spin_us(ms * 1000);
	} else {
		delay_for_interval(ms, NSEC_PER_MSEC);
	}
}

/* ---- Pure v22 torch serve cadence helper (host-testable, FP_ARITH=0) ---- */
#define REDWOOD_TORCH_STROBE_POLL_MS    10u
#define REDWOOD_TORCH_LIT_POLL_MS       20u
#define REDWOOD_TORCH_IDLE_POLL_MS      1000u

static inline uint32_t
redwood_torch_serve_sleep_ms(bool strobe_on, uint32_t applied_level,
    uint32_t pending_want, bool waiting_off)
{
	uint32_t eff_want;

	if (strobe_on) {
		return REDWOOD_TORCH_STROBE_POLL_MS;
	}
	if (applied_level != 0u) {
		return REDWOOD_TORCH_LIT_POLL_MS;
	}
	eff_want = waiting_off ? 0u : pending_want;
	if (eff_want != 0u) {
		return REDWOOD_TORCH_LIT_POLL_MS;
	}
	return REDWOOD_TORCH_IDLE_POLL_MS;
}

enum redwood_torch_trouble_kind {
	TORCH_TROUBLE_NONE = 0,
	TORCH_TROUBLE_TRANSIENT = 1,
	TORCH_TROUBLE_FATAL = 2,
};

/*
 * Wave-56 pure trouble classifier (host-testable, FP_ARITH=0):
 *   - SPMI read failure or hard channel open/short (status1 != 0) or unexplained RT fault => FATAL.
 *   - Thermal/supply protection (battery >= hottest_c, PMIC alarm stage != 0, or STATUS2 OTST1/OTST2/VPH_LOW
 *     with status1 == 0) => TRANSIENT so the torch shuts off safely without permanently killing serve().
 */
static inline enum redwood_torch_trouble_kind
redwood_torch_classify_trouble(bool read_ok, uint8_t rt, uint8_t status1, uint8_t status2,
    uint8_t alarm_stage, int batt_c, int hottest_c)
{
	if (!read_ok) {
		return TORCH_TROUBLE_FATAL;
	}
	if (status1 != 0u) {
		return TORCH_TROUBLE_FATAL;
	}
	if ((status2 & (0x20u | 0x10u | 0x01u)) != 0u || alarm_stage != 0u) {
		return TORCH_TROUBLE_TRANSIENT;
	}
	if ((rt & 0x01u) != 0u) {
		return TORCH_TROUBLE_FATAL;
	}
	if (batt_c >= hottest_c) {
		return TORCH_TROUBLE_TRANSIENT;
	}
	return TORCH_TROUBLE_NONE;
}
/* ---- End pure v22 torch serve cadence helper ---- */

/* Called with torch_hw_mtx held; arms wait before releasing mutex so no wakeup is missed. */
static void
serve_wait_locked(uint32_t ms)
{
	if (leaving) {
		uint32_t cap_ms = ms > REDWOOD_TORCH_LIT_POLL_MS ? REDWOOD_TORCH_LIT_POLL_MS : ms;
		lck_mtx_unlock(&torch_hw_mtx);
		spin_us(cap_ms * 1000u);
		return;
	}
	assert_wait_timeout(&torch_wait_ev, THREAD_UNINT, ms, NSEC_PER_MSEC);
	lck_mtx_unlock(&torch_hw_mtx);
	thread_block(THREAD_CONTINUE_NULL);
}

/* ---- the PMIC arbiter (v5 on redwood, v7 on SM8750/nx789j) --------------------------------------- */

#define ARB_CORE_PHYS           (sm8750 ? 0x0c400000UL : 0x0c440000UL)
#define ARB_CORE_SIZE           (sm8750 ? 0x3000UL : 0x1100UL)
#define ARB_CNFG_PHYS           (sm8750 ? 0x0c42d000UL : 0x0c40a000UL)
#define ARB_CNFG_SIZE           (sm8750 ? 0x4000UL : 0x1000UL)
#define ARB_OBSERVER_PHYS       (sm8750 ? 0x0c440000UL : 0x0e600000UL)
#define ARB_OBSERVER_SIZE       (sm8750 ? 0x80000UL : 0x10000UL)
#define ARB_CHNLS_PHYS          (sm8750 ? 0x0c500000UL : 0x0c600000UL)
#define ARB_CHNL_STRIDE         (sm8750 ? 0x1000UL : 0x10000UL)
#define ARB_SYSTEM              0

#define ARB_VERSION             0x000
#define ARB_VERSION_5           0x50000000u
#define ARB_VERSION_7           0x70000000u
#define ARB_VERSION_8           0x80000000u
#define ARB_FEATURES            0x004
#define ARB_CHANNEL(n)          ((sm8750 ? 0x2000UL : 0x900UL) + 4UL * (n))
/* Linux drivers/spmi/spmi-pmic-arb.c: pmic_arb_apid_owner_v7 = cnfg + 4*n (v5 = cnfg + 0x700 + 4*n) */
#define ARB_OWNER(n)            ((sm8750 ? 0x0UL : 0x700UL) + 4UL * (n))
#define ARB_MAX_CHANNELS        (sm8750 ? 1024u : 512u)

#define CHANNEL_COMMAND         0x00
#define CHANNEL_STATUS          0x08
#define CHANNEL_WDATA0          0x10
#define OBSERVER_DATA0          0x18
#define OBSERVER_DATA1          0x1c
#define STATUS_DONE             0x1
#define STATUS_FAILURE          0x2
#define STATUS_DENIED           0x4
#define STATUS_DROPPED          0x8
#define COMMAND_WRITE           (0u << 27)      /* extended register write long */
#define COMMAND_READ            (1u << 27)      /* extended register read long */
#define TRANSFER_TIMEOUT_US     2000
#define DROPPED                 "the transfer was dropped"
#define NO_ANSWER               "no answer from the arbiter"

struct peripheral {
	const char *    name;
	uint16_t        id;             /* slave << 8 | peripheral */
	uint16_t        channel;
	bool            found, writable;
	vm_offset_t     write;          /* its write channel, mapped (only the flash module's) */
};
static struct peripheral flash = { .name = "the flash LED module", .id = 0x2ee };
static struct peripheral alarm = { .name = "the PMIC temperature alarm", .id = 0x20a };

static vm_offset_t arb_core, arb_cnfg, arb_observer;
static uint8_t alarm_subtype;

static void
lock(void)
{
	if (!leaving) {
		redwood_spmi_lock();
	}
}

static void
unlock(void)
{
	if (!leaving) {
		redwood_spmi_unlock();
	}
}

static const char *
wait_done(vm_offset_t channel)
{
	uint64_t start = mach_absolute_time(), interval;
	uint32_t status;

	nanoseconds_to_absolutetime(TRANSFER_TIMEOUT_US * (uint64_t)NSEC_PER_USEC, &interval);
	do {
		status = rd(channel + CHANNEL_STATUS);
	} while (!(status & STATUS_DONE) && mach_absolute_time() - start < interval);
	return !(status & STATUS_DONE) ? NO_ANSWER : (status & STATUS_DENIED) ? "the arbiter refuses" :
	       (status & STATUS_FAILURE) ? "the transfer failed" : (status & STATUS_DROPPED) ? DROPPED : NULL;
}

static void
wait_idle(vm_offset_t channel)
{
	uint64_t start = mach_absolute_time(), interval;
	uint32_t st;

	nanoseconds_to_absolutetime(TRANSFER_TIMEOUT_US * (uint64_t)NSEC_PER_USEC, &interval);
	while (mach_absolute_time() - start < interval) {
		st = rd(channel + CHANNEL_STATUS);
		if (st == 0 || (st & (STATUS_DONE | STATUS_DROPPED | STATUS_FAILURE | STATUS_DENIED))) {
			break;
		}
		spin_us(1);
	}
}

static const char *spmi_read_once(const struct peripheral *p, uint8_t reg, uint8_t *bytes, uint32_t count);

static const char *
spmi_read(const struct peripheral *p, uint8_t reg, uint8_t *bytes, uint32_t count)
{
	const char *problem = NULL;

	for (int tries = 0; tries < 10; tries++) {
		problem = spmi_read_once(p, reg, bytes, count);
		if (problem == NULL || (strcmp(problem, DROPPED) != 0 && strcmp(problem, NO_ANSWER) != 0)) {
			break;
		}
		spin_us(150);
	}
	return problem;
}

static const char *
spmi_read_once(const struct peripheral *p, uint8_t reg, uint8_t *bytes, uint32_t count)
{
	vm_offset_t channel = sm8750 ?
	    (arb_observer + 0x8000UL * ARB_SYSTEM + 0x20UL * p->channel) :
	    (arb_observer + 0x10000UL * ARB_SYSTEM + 0x80UL * p->channel);
	const char *problem;
	uint32_t data[2];

	if (!p->found) {
		return "no channel";
	}
	lock();
	wait_idle(channel);
	wr(channel + CHANNEL_COMMAND, COMMAND_READ | (uint32_t)reg << 4 | (count - 1));
	problem = wait_done(channel);
	data[0] = rd(channel + OBSERVER_DATA0);
	data[1] = count > 4 ? rd(channel + OBSERVER_DATA1) : 0;
	unlock();
	if (problem != NULL) {
		return problem;
	}
	for (uint32_t i = 0; i < count; i++) {
		bytes[i] = (uint8_t)(data[i / 4] >> (8 * (i % 4)));
	}
	return NULL;
}

/* ---- the flash LED module (qcom,qti-pm8350c-flash-led: type 0x18, subtype 0x07) ------------------- */

#define FLASH_REVISION1         0x00
#define FLASH_TYPE              0x04            /* 0x18: flash LED module */
#define FLASH_SUBTYPE           0x05            /* 0x07: 4-channel flash LED */
#define FLASH_STATUS1           0x06            /* per-channel open / short */
#define FLASH_STATUS2           0x07
#define  STATUS2_OTST1          0x20            /* over-temperature stage 1 */
#define  STATUS2_OTST2          0x10            /* over-temperature stage 2 */
#define  STATUS2_VPH_LOW        0x01            /* VPH supply droop */
#define FLASH_INT_RT_STS        0x10
#define  RT_STS_FAULT           0x01            /* open, short, or supply not ready */
#define FLASH_SAFETY_TIMER(c)   ((uint8_t)(0x3e + (c)))   /* [7] timer armed */
#define FLASH_ITARGET(c)        ((uint8_t)(0x42 + (c)))   /* [6:0] current step */
#define FLASH_MODULE_EN         0x46            /* [7] module enable */
#define FLASH_IRESOLUTION       0x49            /* [3:0] per-channel: 0 = 12.5 mA, 1 = 5 mA */
#define FLASH_STROBE_CTRL(c)    ((uint8_t)(0x4a + (c)))   /* [6:4] hw strobe sel, [2] hw strobe en */
#define FLASH_EN_LED_CTRL       0x4e            /* [3:0] per-channel enable */

#define ALARM_SUBTYPE           0x05            /* 0x08 gen1, 0x09 gen2 */
#define ALARM_STATUS            0x08            /* temp stage: [1:0] gen1 or [6:4] gen2 */

#define TORCH_MAX_MA            500             /* nx789j-stock.dts qcom,torch_0..3 max-current-ma = 0x1f4 */
#define IRES_UA                 12500           /* nx789j-stock.dts qcom,ires-ua = 0x30d4 */
#define HOTTEST_BATTERY_C       45

static const uint8_t writable_regs[] = {
	0x3e, 0x3f, 0x40, 0x41, /* SAFETY_TIMER 0..3 */
	0x42, 0x43, 0x44, 0x45, /* ITARGET 0..3 */
	FLASH_MODULE_EN,        /* 0x46 */
	FLASH_IRESOLUTION,      /* 0x49 */
	0x4a, 0x4b, 0x4c, 0x4d, /* STROBE_CTRL 0..3 */
	FLASH_EN_LED_CTRL,      /* 0x4e */
};

static void
give_up(const char *why)
{
	if (!broken) {
		broken = true;
		note("%s: no more writing to the flash module for the rest of the run", why);
	}
}

static bool
put(uint8_t reg, uint8_t value)
{
	const char *problem = NULL;
	uint8_t back = 0xff;
	uint16_t expected_ppid = sm8750 ? 0x1ee : 0x2ee;
	bool allowed = false;

	for (size_t i = 0; i < sizeof(writable_regs); i++) {
		allowed |= (writable_regs[i] == reg);
	}
	if (broken || !allowed || !flash.writable || flash.write == 0 || flash.id != expected_ppid) {
		give_up(allowed ? "a write that may not be made" : "a register that is not to be written");
		return false;
	}
	/* Re-verify the arbiter table entry still maps this channel to FLASH_PPID before every write */
	if (((rd(arb_core + ARB_CHANNEL(flash.channel)) >> 8) & 0xfff) != flash.id) {
		give_up("the arbiter's channel is no longer the flash module's");
		return false;
	}
	for (int tries = 0; tries < 10; tries++) {
		lock();
		wait_idle(flash.write);
		wr(flash.write + CHANNEL_WDATA0, value);
		wr(flash.write + CHANNEL_COMMAND, COMMAND_WRITE | (uint32_t)reg << 4);
		problem = wait_done(flash.write);
		unlock();
		if (problem == NULL || (strcmp(problem, DROPPED) != 0 && strcmp(problem, NO_ANSWER) != 0)) {
			break;
		}
		spin_us(150);
	}
	if (problem != NULL || (problem = spmi_read(&flash, reg, &back, 1)) != NULL) {
		say("torch: %#04x <- %#04x: %s\n", reg, value, problem);
		give_up("a write that failed");
		return false;
	}
	if (back != value) {
		uint8_t later = back;

		wait_ms(1);
		(void)spmi_read(&flash, reg, &later, 1);
		if (later != value) {
			say("torch: %#04x <- %#04x, read back %#04x (%#04x after 1 ms)\n", reg, value, back, later);
			give_up("a register that did not read back as written");
			return false;
		}
	}
	return true;
}

static bool
get(const struct peripheral *p, uint8_t reg, uint8_t *value)
{
	const char *problem = spmi_read(p, reg, value, 1);

	if (problem != NULL) {
		say("torch: reading %#04x of %s: %s\n", reg, p->name, problem);
		return false;
	}
	return true;
}

static bool
put_bits(uint8_t reg, uint8_t mask, uint8_t value)
{
	uint8_t now;

	if (!get(&flash, reg, &now)) {
		give_up("a read that failed");
		return false;
	}
	return (now & mask) == (value & mask) || put(reg, (uint8_t)((now & ~mask) | (value & mask)));
}

static void
find_channel(struct peripheral *p, uint32_t channels)
{
	for (uint32_t n = 0; n < channels; n++) {
		uint32_t map = rd(arb_core + ARB_CHANNEL(n)), owner;

		if (map == 0 || ((map >> 8) & 0xfff) != p->id) {
			continue;
		}
		owner = rd(arb_cnfg + ARB_OWNER(n)) & 7;
		say("torch: channel %u is %s (ppid %#x, map %#x); written by system %u%s\n", n, p->name, p->id, map, owner,
		    owner == ARB_SYSTEM ? ", which is us" : "");
		if (!p->found || owner == ARB_SYSTEM) {
			p->found = true;
			p->channel = (uint16_t)n;
			p->writable = (owner == ARB_SYSTEM);
		}
	}
	if (!p->found) {
		say("torch: no channel of the arbiter is %s (ppid %#x)\n", p->name, p->id);
	}
}

static void
show_registers(void)
{
	uint8_t r[8];
	char line[200];

	for (unsigned base = 0; base < 0x100; base += 0x20) {
		int n = snprintf(line, sizeof(line), "torch: %#04x:", base);

		for (unsigned i = 0; i < 0x20; i += 8) {
			if (spmi_read(&flash, (uint8_t)(base + i), r, 8) != NULL) {
				n += snprintf(line + n, sizeof(line) - (size_t)n, " (unreadable)");
				continue;
			}
			for (unsigned j = 0; j < 8; j++) {
				n += snprintf(line + n, sizeof(line) - (size_t)n, " %02x", r[j]);
			}
		}
		say("%s\n", line);
	}
}

static const char *
trouble_check(bool *transient_out)
{
	static char why[180];
	uint8_t rt = 0, status1 = 0, status2 = 0, alarm_status = 0, stage = 0;
	bool read_ok;
	int batt_c;
	enum redwood_torch_trouble_kind kind;

	if (transient_out != NULL) {
		*transient_out = false;
	}
	read_ok = get(&flash, FLASH_INT_RT_STS, &rt) && get(&flash, FLASH_STATUS1, &status1) &&
	    get(&flash, FLASH_STATUS2, &status2) && (!alarm.found || get(&alarm, ALARM_STATUS, &alarm_status));
	if (!read_ok) {
		return "a read of the flags that failed";
	}
	if (alarm.found) {
		stage = alarm_subtype == 0x08 ? (alarm_status & 0x03) : ((alarm_status >> 4) & 0x07);
		last_alarm_stage = stage;
	}
	batt_c = redwood_battery_temperature();
	kind = redwood_torch_classify_trouble(true, rt, status1, status2, stage, batt_c, HOTTEST_BATTERY_C);
	if (kind == TORCH_TROUBLE_NONE) {
		return NULL;
	}
	if (transient_out != NULL) {
		*transient_out = (kind == TORCH_TROUBLE_TRANSIENT);
	}
	if ((rt & RT_STS_FAULT) || status1 != 0 || (status2 & (STATUS2_OTST1 | STATUS2_OTST2 | STATUS2_VPH_LOW)) || stage != 0) {
		uint8_t more[8] = { 0 }, latched[2] = { 0 };

		(void)spmi_read(&flash, 0x06, more, 8);
		(void)spmi_read(&flash, 0x18, latched, 2);
		snprintf(why, sizeof(why), "fault rt=%#x ch=%#x temp_vph=%#x (0x06-0x0d: %02x %02x %02x %02x %02x %02x %02x %02x, "
		    "latched=%#x) pmic_temp_stage=%u", rt, status1, status2, more[0], more[1], more[2], more[3], more[4], more[5],
		    more[6], more[7], latched[0], stage);
		return why;
	}
	snprintf(why, sizeof(why), "the battery is at %d C", batt_c);
	return why;
}

static const char *
trouble(void)
{
	return trouble_check(NULL);
}

static bool configured, lit;

static unsigned
mask_popcount(uint32_t m)
{
	unsigned c = 0;

	for (unsigned i = 0; i < 4; i++) {
		if (m & (1u << i)) {
			c++;
		}
	}
	return c ? c : 1;
}

static bool
configure(void)
{
	if (configured) {
		return true;
	}
	for (unsigned ch = 0; ch < 4; ch++) {
		if (!(ch_mask & (1u << ch))) {
			continue;
		}
		if (!put_bits(FLASH_STROBE_CTRL(ch), 0x74, 0x00) ||
		    !put_bits(FLASH_SAFETY_TIMER(ch), 0x80, 0x00)) {
			return false;
		}
	}
	configured = true;
	return true;
}

static bool
light_ex(uint32_t permille, bool *transient_out)
{
	unsigned nch = mask_popcount(ch_mask);
	uint32_t total_ua = torch_ma * 1000u * permille / 1000u;
	uint32_t per_ch_ua = total_ua / nch;
	uint32_t max_code, code;
	const char *why;
	bool transient = false;

	if (transient_out != NULL) {
		*transient_out = false;
	}
	if (per_ch_ua < IRES_UA) {
		per_ch_ua = IRES_UA;
	}
	code = (per_ch_ua + IRES_UA / 2u) / IRES_UA - 1u;
	max_code = ((torch_ma * 1000u / nch) + IRES_UA / 2u) / IRES_UA;
	max_code = max_code > 0 ? max_code - 1u : 0;
	if (code > max_code) {
		code = max_code;
	}
	if (code > 0x7f) {
		code = 0x7f;
	}
	if (!lit && (why = trouble_check(&transient)) != NULL) {
		if (transient) {
			note("not lit (transient): %s", why);
			if (transient_out != NULL) {
				*transient_out = true;
			}
			return false;
		}
		note("not lit: %s", why);
		give_up("trouble before the light");
		return false;
	}
	if (!configure() || !put_bits(FLASH_IRESOLUTION, (uint8_t)ch_mask, 0x00)) {
		return false;
	}
	for (unsigned ch = 0; ch < 4; ch++) {
		if (!(ch_mask & (1u << ch))) {
			continue;
		}
		if (!put_bits(FLASH_SAFETY_TIMER(ch), 0x80, 0x00) ||
		    !put_bits(FLASH_ITARGET(ch), 0x7f, (uint8_t)code)) {
			return false;
		}
	}
	if (!lit && (!put(FLASH_MODULE_EN, 0x80) || !put_bits(FLASH_EN_LED_CTRL, 0x0f, (uint8_t)ch_mask))) {
		return false;
	}
	active_mask |= ch_mask;
	lit = true;
	return true;
}

static bool
light(uint32_t permille)
{
	return light_ex(permille, NULL);
}

static bool
strobe_on(uint32_t mode, uint32_t req_ma, uint32_t req_ms, uint32_t req_mask,
    uint32_t *out_ma, uint32_t *out_ms, uint32_t *out_mask, bool *transient_out)
{
	uint32_t mask = (req_mask & 0x0fu) != 0u ? (req_mask & 0x0fu) :
	    (sm8750 ? REDWOOD_TORCH_DUAL_LED_MASK : ch_mask);
	uint32_t max_total = (mode == REDWOOD_TORCH_STROBE_PREFLASH) ?
	    REDWOOD_TORCH_MAX_PREFLASH_MA : REDWOOD_TORCH_MAX_MAINFLASH_MA;
	uint32_t def_ma = (mode == REDWOOD_TORCH_STROBE_PREFLASH) ? 200u : 600u;
	uint32_t total_ma = req_ma > 0u ? req_ma : def_ma;
	uint32_t ms = req_ms > 0u ? req_ms : 300u;
	unsigned nch = mask_popcount(mask);
	uint32_t per_ch_ma, per_ch_ua, code, timer_code;
	const char *why;
	bool transient = false;

	if (transient_out != NULL) {
		*transient_out = false;
	}
	if (total_ma > max_total) {
		total_ma = max_total;
	}
	per_ch_ma = total_ma / nch;
	if (per_ch_ma > REDWOOD_TORCH_MAX_CH_MA) {
		per_ch_ma = REDWOOD_TORCH_MAX_CH_MA;
		total_ma = per_ch_ma * nch;
	}
	per_ch_ua = per_ch_ma * 1000u;
	if (per_ch_ua < IRES_UA) {
		per_ch_ua = IRES_UA;
	}
	code = (per_ch_ua + IRES_UA / 2u) / IRES_UA - 1u;
	if (code > 0x7fu) {
		code = 0x7fu;
	}
	if (ms < REDWOOD_TORCH_MIN_STROBE_MS) {
		ms = REDWOOD_TORCH_MIN_STROBE_MS;
	} else if (ms > REDWOOD_TORCH_MAX_STROBE_MS) {
		ms = REDWOOD_TORCH_MAX_STROBE_MS;
	}
	/* PM8550/PM8350C FLASH_SAFETY_TIMER: bit7=enable, [6:0] = (ms/10) - 1 (10 ms steps) */
	timer_code = ((ms + 9u) / 10u) - 1u;
	if (timer_code > 0x7fu) {
		timer_code = 0x7fu;
	}

	if ((why = trouble_check(&transient)) != NULL) {
		if (transient) {
			note("strobe refused (transient): %s", why);
			if (transient_out != NULL) {
				*transient_out = true;
			}
			return false;
		}
		note("strobe refused: %s", why);
		give_up("trouble before strobe");
		return false;
	}
	/* Briefly drop LED enable before reprogramming ITARGET & arming hardware safety timer */
	if (lit && !put_bits(FLASH_EN_LED_CTRL, 0x0f, 0x00)) {
		return false;
	}
	if (!put_bits(FLASH_IRESOLUTION, (uint8_t)mask, 0x00)) {
		return false;
	}
	for (unsigned ch = 0; ch < 4; ch++) {
		if (!(mask & (1u << ch))) {
			continue;
		}
		if (!put_bits(FLASH_STROBE_CTRL(ch), 0x74, 0x00) ||
		    !put_bits(FLASH_ITARGET(ch), 0x7f, (uint8_t)code) ||
		    !put(FLASH_SAFETY_TIMER(ch), (uint8_t)(0x80u | timer_code))) {
			return false;
		}
	}
	if (!put(FLASH_MODULE_EN, 0x80) ||
	    !put_bits(FLASH_EN_LED_CTRL, 0x0f, (uint8_t)mask)) {
		return false;
	}
	active_mask |= mask;
	lit = true;
	if (out_ma != NULL) {
		*out_ma = total_ma;
	}
	if (out_ms != NULL) {
		*out_ms = ms;
	}
	if (out_mask != NULL) {
		*out_mask = mask;
	}
	return true;
}

static bool
dark(void)
{
	uint32_t clear_mask = (active_mask | ch_mask) & 0x0fu;
	bool ok = put_bits(FLASH_EN_LED_CTRL, 0x0f, 0x00) && put(FLASH_MODULE_EN, 0x00);

	for (unsigned ch = 0; ok && ch < 4; ch++) {
		if (!(clear_mask & (1u << ch))) {
			continue;
		}
		ok = put_bits(FLASH_ITARGET(ch), 0x7f, 0x00) && put_bits(FLASH_SAFETY_TIMER(ch), 0x80, 0x00);
	}
	if (ok) {
		active_mask = 0u;
	}
	lit = !ok && lit;
	return ok;
}

/* ---- torch=3: /dev/redwood-torch + sysctl hw.nx789j_torch_stats ----------------------------------- */

static volatile uint32_t wanted;
static volatile uint32_t asked;
static uint32_t max_secs = 300;
static uint32_t shown;
static bool waiting_for_off;            /* protected by torch_hw_mtx */

static uint32_t
parse_torch_ascii(const char *buf, size_t len)
{
	size_t i = 0;
	uint32_t whole = 0, frac = 0, frac_div = 1;
	bool seen_digit = false, seen_dot = false;

	while (i < len && (buf[i] == ' ' || buf[i] == '\t' || buf[i] == '\n' || buf[i] == '\r')) {
		i++;
	}
	if (i + 2 <= len && (buf[i] == 'o' || buf[i] == 'O')) {
		return (buf[i + 1] == 'n' || buf[i + 1] == 'N') ? 1000u : 0u;
	}
	for (; i < len; i++) {
		char c = buf[i];
		if (c >= '0' && c <= '9') {
			seen_digit = true;
			if (!seen_dot) {
				whole = whole * 10u + (uint32_t)(c - '0');
			} else if (frac_div < 1000u) {
				frac = frac * 10u + (uint32_t)(c - '0');
				frac_div *= 10u;
			}
		} else if (c == '.' && !seen_dot) {
			seen_dot = true;
		} else {
			break;
		}
	}
	if (!seen_digit) {
		return 0;
	}
	if (seen_dot) {
		return whole >= 1 ? 1000u : (frac * 1000u) / frac_div;
	}
	if (whole == 0) {
		return 0;
	}
	if (whole <= 4) {
		return whole * 250u;
	}
	return whole > 1000u ? 1000u : whole;
}

static uint64_t
now_ms(void)
{
	uint64_t ns;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / NSEC_PER_MSEC;
}

static int
torch_write(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	user_ssize_t resid = uio_resid(uio);
	uint8_t raw[32] = { 0 };
	uint32_t next_wanted;
	int error;

	if (resid <= 0) {
		return 0;
	}
	if (resid == (user_ssize_t)sizeof(uint32_t)) {
		uint32_t value = 0;

		if ((error = uiomove((caddr_t)&value, sizeof(value), uio)) != 0) {
			return error;
		}
		if (value <= 1000u) {
			next_wanted = value;
		} else {
			memcpy(raw, &value, sizeof(value));
			next_wanted = parse_torch_ascii((const char *)raw, sizeof(value));
		}
	} else {
		if (resid > (user_ssize_t)(sizeof(raw) - 1)) {
			resid = (user_ssize_t)(sizeof(raw) - 1);
		}
		if ((error = uiomove((caddr_t)raw, (int)resid, uio)) != 0) {
			return error;
		}
		next_wanted = parse_torch_ascii((const char *)raw, (size_t)resid);
	}
	lck_mtx_lock(&torch_hw_mtx);
	if (broken && next_wanted != 0u) {
		lck_mtx_unlock(&torch_hw_mtx);
		return EIO;
	}
	wanted = next_wanted;
	if (next_wanted == 0u) {
		/* Clear waiting_for_off synchronously so rapid OFF->ON (RW_TORCH_OP_RESET_THEN_WRITE) never races serve(). */
		waiting_for_off = false;
	}
	asked++;
	lck_mtx_unlock(&torch_hw_mtx);
	thread_wakeup(&torch_wait_ev);
	return 0;
}

static int
torch_read(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	uint32_t value = shown;

	return uiomove((caddr_t)&value, (int)MIN(sizeof(value), (size_t)uio_resid(uio)), uio);
}

static int
torch_ioctl(__unused dev_t dev, u_long cmd, caddr_t data, __unused int fflag, __unused struct proc *p)
{
	switch (cmd) {
	case TORCHIOC_G_CAPS: {
		struct redwood_torch_caps *caps = (struct redwood_torch_caps *)data;
		if (caps == NULL) {
			return EINVAL;
		}
		memset(caps, 0, sizeof(*caps));
		caps->version = 1u;
		caps->flags = REDWOOD_TORCH_CAP_STROBE | REDWOOD_TORCH_CAP_SAFETY_TIMER |
		    REDWOOD_TORCH_CAP_TEMP_GUARD | (sm8750 ? REDWOOD_TORCH_CAP_DUAL_LED : 0u);
		caps->max_torch_ma = torch_ma;
		caps->max_preflash_ma = REDWOOD_TORCH_MAX_PREFLASH_MA;
		caps->max_mainflash_ma = REDWOOD_TORCH_MAX_MAINFLASH_MA;
		caps->max_duration_ms = REDWOOD_TORCH_MAX_STROBE_MS;
		caps->default_ch_mask = sm8750 ? REDWOOD_TORCH_DUAL_LED_MASK : ch_mask;
		caps->valid_ch_mask = 0x0fu;
		return 0;
	}
	case TORCHIOC_FLASH_STROBE: {
		const struct redwood_torch_strobe *req = (const struct redwood_torch_strobe *)data;
		if (req == NULL || req->mode > REDWOOD_TORCH_STROBE_MAINFLASH) {
			return EINVAL;
		}
		if (broken || !flash.writable || flash.write == 0) {
			return EIO;
		}
		int err = 0;
		lck_mtx_lock(&torch_hw_mtx);
		asked++;
		if (req->mode == REDWOOD_TORCH_STROBE_OFF) {
			wanted = 0u;
			waiting_for_off = false;
			if (strobe_active || lit) {
				if (!dark()) {
					err = EIO;
				}
			}
			strobe_active = false;
			strobe_mode = REDWOOD_TORCH_STROBE_OFF;
			strobe_ma = 0u;
			strobe_mask = 0u;
			strobe_until_ms = 0u;
			shown = 0u;
			note("strobe OFF (ioctl)");
		} else {
			uint32_t eff_ma = 0u, eff_ms = 0u, eff_mask = 0u;
			bool strobe_transient = false;
			if (strobe_on(req->mode, req->current_ma, req->duration_ms, req->ch_mask,
			    &eff_ma, &eff_ms, &eff_mask, &strobe_transient)) {
				strobe_active = true;
				strobe_mode = req->mode;
				strobe_ma = eff_ma;
				strobe_mask = eff_mask;
				strobe_until_ms = now_ms() + (uint64_t)eff_ms + 20ull;
				total_strobes++;
				total_times_lit++;
				shown = 1000u;
				note("strobe %s ON (%u mA, %u ms hw-timer, mask %#x, batt %d C)",
				    req->mode == REDWOOD_TORCH_STROBE_PREFLASH ? "PRE" : "MAIN",
				    eff_ma, eff_ms, eff_mask, redwood_battery_temperature());
			} else {
				strobe_active = false;
				strobe_mode = REDWOOD_TORCH_STROBE_OFF;
				shown = 0u;
				err = EIO;
			}
		}
		lck_mtx_unlock(&torch_hw_mtx);
		thread_wakeup(&torch_wait_ev);
		return err;
	}
	default:
		return ENOTTY;
	}
}

static int
torch_open(__unused dev_t dev, __unused int flags, __unused int type, __unused struct proc *p)
{
	return 0;
}

static const struct cdevsw torch_cdevsw = {
	.d_open = torch_open, .d_close = torch_open, .d_read = torch_read, .d_write = torch_write,
	.d_ioctl = torch_ioctl, .d_stop = eno_stop, .d_reset = eno_reset, .d_select = eno_select,
	.d_mmap = eno_mmap, .d_strategy = eno_strat, .d_type = 0
};

static int
sysctl_nx789j_torch_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char buf[260];

	snprintf(buf, sizeof(buf),
	    "mode=%u sm8750=%u found=%u apid=%u writable=%u type=0x%02x sub=0x%02x lit=%u shown=%u ma=%u mask=0x%x times=%u strobes=%u strobe_mode=%u asked=%u broken=%u alarm_st=%u",
	    level, sm8750 ? 1u : 0u, flash.found ? 1u : 0u, (unsigned)flash.channel, flash.writable ? 1u : 0u,
	    (unsigned)flash_type_seen, (unsigned)flash_subtype_seen, lit ? 1u : 0u, shown, torch_ma, ch_mask,
	    total_times_lit, total_strobes, strobe_mode, asked, broken ? 1u : 0u, (unsigned)last_alarm_stage);
	return SYSCTL_OUT(req, buf, strlen(buf) + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_torch_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_torch_stats, "A", "NX789J PM8550 flash LED / torch status");

static void
serve(void)
{
	uint32_t applied = 0, cut = 0;
	uint64_t since = 0, last_look = 0;
	int major = cdevsw_add(-1, &torch_cdevsw);

	if (major < 0 || devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "redwood-torch") == NULL) {
		say("torch: /dev/redwood-torch cannot be made\n");
		return;
	}
	lck_mtx_lock(&torch_hw_mtx);
	waiting_for_off = false;
	lck_mtx_unlock(&torch_hw_mtx);
	say("torch: ready on /dev/redwood-torch: max %u mA (mask %#x, strobe mask %#x), limit %u s\n",
	    torch_ma, ch_mask, sm8750 ? REDWOOD_TORCH_DUAL_LED_MASK : ch_mask, max_secs);
	while (!broken) {
		uint64_t now = now_ms();
		bool stop_loop = false;

		lck_mtx_lock(&torch_hw_mtx);
		if (strobe_active) {
			applied = 0u;
			if (now >= strobe_until_ms) {
				note("strobe auto-off after safety window (mode=%u, %u mA)", strobe_mode, strobe_ma);
				if (!dark()) {
					stop_loop = true;
				}
				strobe_active = false;
				strobe_mode = REDWOOD_TORCH_STROBE_OFF;
				strobe_ma = 0u;
				strobe_mask = 0u;
				strobe_until_ms = 0u;
				shown = 0u;
			} else if (now - last_look >= 50ull) {
				const char *why;
				bool transient = false;

				last_look = now;
				if ((why = trouble_check(&transient)) != NULL) {
					bool dark_ok;
					note("STROBE OFF%s: %s", transient ? " (transient)" : "", why);
					dark_ok = dark();
					strobe_active = false;
					strobe_mode = REDWOOD_TORCH_STROBE_OFF;
					strobe_ma = 0u;
					strobe_mask = 0u;
					strobe_until_ms = 0u;
					shown = 0u;
					if (!transient || !dark_ok) {
						give_up("trouble during strobe");
						stop_loop = true;
					}
				}
			}
			if (stop_loop) {
				lck_mtx_unlock(&torch_hw_mtx);
				break;
			}
			serve_wait_locked(REDWOOD_TORCH_STROBE_POLL_MS);
			continue;
		}

		uint32_t want = wanted;
		if (want == 0) {
			waiting_for_off = false;
		}
		if (waiting_for_off) {
			want = 0;
		}
		if (want != applied) {
			bool transient = false;
			if (want == 0 ? dark() : light_ex(want, &transient)) {
				if (applied == 0 && want != 0) {
					since = now;
					total_times_lit++;
				}
				if (want == 0) {
					note("off (iOS asked for 0)");
				} else {
					note("ON (iOS asked for %u/1000, max %u mA, batt %d C)", wanted, torch_ma,
					    redwood_battery_temperature());
				}
				applied = want;
				shown = want;
			} else if (want != 0 && transient) {
				/* Transient thermal/VPH refusal: stay dark until iOS toggles OFF/retries, never kill serve(). */
				waiting_for_off = true;
				applied = 0;
				shown = 0;
			} else {
				stop_loop = true;
			}
		}
		if (!stop_loop && applied != 0 && now - since >= max_secs * 1000ull) {
			cut++;
			note("on for %u s, the limit: off until iOS asks again", max_secs);
			waiting_for_off = true;
			if (!dark()) {
				stop_loop = true;
			}
			applied = 0;
			shown = 0;
		}
		if (!stop_loop && applied != 0 && now - last_look >= 100) {
			const char *why;
			bool transient = false;

			last_look = now;
			if ((why = trouble_check(&transient)) != NULL) {
				bool dark_ok;
				note("OFF%s: %s", transient ? " (transient)" : "", why);
				dark_ok = dark();
				applied = 0;
				shown = 0;
				if (!transient || !dark_ok) {
					give_up("trouble while lit");
					stop_loop = true;
				} else {
					waiting_for_off = true;
				}
			}
		}
		if (stop_loop) {
			lck_mtx_unlock(&torch_hw_mtx);
			break;
		}
		serve_wait_locked(redwood_torch_serve_sleep_ms(strobe_active, applied, wanted, waiting_for_off));
	}
	lck_mtx_lock(&torch_hw_mtx);
	if (lit) {
		(void)dark();
	}
	strobe_active = false;
	strobe_mode = REDWOOD_TORCH_STROBE_OFF;
	shown = 0;
	lck_mtx_unlock(&torch_hw_mtx);
	say("torch: service stopped (%u times lit, %u strobes, %u cut at %u s)\n",
	    total_times_lit, total_strobes, cut, max_secs);
}

static void
torch_thread(__unused void *parameter, __unused wait_result_t result)
{
	uint32_t version, channels;
	uint8_t id[2] = { 0, 0 }, revision = 0, alarm_status = 0;

	say("torch: level %u (%s): %s\n", level, sm8750 ? "SM8750 SPMI v7 / PM8550 0x1ee" : "redwood SPMI v5 / PM8350C 0x2ee",
	    level == 1 ? "read-only probe" : level == 2 ? "blink test" : "iOS /dev/redwood-torch service");
	arb_core = ml_io_map(ARB_CORE_PHYS, ARB_CORE_SIZE);
	arb_cnfg = ml_io_map(ARB_CNFG_PHYS, ARB_CNFG_SIZE);
	arb_observer = ml_io_map(ARB_OBSERVER_PHYS, ARB_OBSERVER_SIZE);
	if (arb_core == 0 || arb_cnfg == 0 || arb_observer == 0) {
		say("torch: arbiter windows cannot be mapped\n");
		goto out;
	}
	version = rd(arb_core + ARB_VERSION);
	channels = rd(arb_core + ARB_FEATURES) & 0x7ff;
	say("torch: PMIC arbiter version %#x, %u channels\n", version, channels);
	if (sm8750) {
		if (version < ARB_VERSION_7 || version >= ARB_VERSION_8) {
			say("torch: expected SPMI arbiter v7, got %#x: nothing done\n", version);
			goto out;
		}
	} else {
		if (version < ARB_VERSION_5 || version >= ARB_VERSION_7) {
			say("torch: expected SPMI arbiter v5, got %#x: nothing done\n", version);
			goto out;
		}
	}
	if (channels == 0 || channels > ARB_MAX_CHANNELS) {
		channels = ARB_MAX_CHANNELS;
	}
	find_channel(&flash, channels);
	find_channel(&alarm, channels);
	if (!flash.found || spmi_read(&flash, FLASH_TYPE, id, 2) != NULL || spmi_read(&flash, FLASH_REVISION1, &revision, 1) != NULL) {
		say("torch: the flash module cannot be read\n");
		goto out;
	}
	flash_type_seen = id[0];
	flash_subtype_seen = id[1];
	say("torch: module says type %#02x, subtype %#02x, rev %#02x%s\n", id[0], id[1], revision,
	    id[0] == 0x18 && id[1] == 0x07 ? " (qti 4-ch flash LED OK)" : " (UNEXPECTED)");
	show_registers();
	if (alarm.found && get(&alarm, ALARM_SUBTYPE, &alarm_subtype) && get(&alarm, ALARM_STATUS, &alarm_status)) {
		uint8_t stage = alarm_subtype == 0x08 ? (alarm_status & 0x03) : ((alarm_status >> 4) & 0x07);

		last_alarm_stage = stage;
		say("torch: PMIC temp alarm (subtype %#x) status %#x -> stage %u%s\n", alarm_subtype, alarm_status, stage,
		    stage == 0 ? " (ok)" : "");
	} else {
		alarm.found = false;
	}
	if (id[0] != 0x18 || id[1] != 0x07 || level < 2) {
		goto out;
	}
	if (!flash.writable) {
		say("torch: channel %u is NOT owned by system 0 (APSS): refusing to write\n", flash.channel);
		goto out;
	}
	flash.write = ml_io_map(ARB_CHNLS_PHYS + ARB_CHNL_STRIDE * flash.channel, 0x1000UL);
	if (flash.write == 0) {
		say("torch: write channel %u cannot be mapped\n", flash.channel);
		goto out;
	}
	PE_parse_boot_argn("torch_max_s", &max_secs, sizeof(max_secs));
	max_secs = max_secs < 1 ? 1 : max_secs > 600 ? 600 : max_secs;
	if (level == 2) {
		uint32_t secs = 2;
		uint64_t until;
		const char *why = NULL;

		PE_parse_boot_argn("torch_secs", &secs, sizeof(secs));
		secs = secs < 1 ? 1 : secs > 10 ? 10 : secs;
		say("torch: blink test ON at %u mA (mask %#x) for %u s\n", torch_ma, ch_mask, secs);
		if (light(1000)) {
			uint8_t rt = 0, s1 = 0, s2 = 0;

			total_times_lit++;
			wait_ms(50);
			(void)get(&flash, FLASH_INT_RT_STS, &rt);
			(void)get(&flash, FLASH_STATUS1, &s1);
			(void)get(&flash, FLASH_STATUS2, &s2);
			note("lit at %u mA; 50ms: rt=%#x (%s) s1=%#x s2=%#x", torch_ma, rt,
			    (rt & 0x10) ? "ramped" : "not-ramped", s1, s2);
			show_registers();
			for (until = now_ms() + secs * 1000ull; now_ms() < until && (why = trouble()) == NULL;) {
				wait_ms(100);
			}
			if (why != NULL) {
				note("OFF early: %s", why);
			}
			if (dark()) {
				note("off again after %u s", secs);
			}
			show_registers();
		}
	} else {
		serve();
	}
out:
	say("torch: done\n");
	thread_terminate(current_thread());
}

void
redwood_torch_init(void)
{
	thread_t thread;

	sm8750 = hakios_soc_is_sm8750();
	if (!PE_parse_boot_argn("torch", &level, sizeof(level))) {
		if (!sm8750) {
			return;
		}
		level = 3;      /* default enabled on SM8750 NX789J (override with torch=0) */
	}
	if (level == 0) {
		return;
	}
	level = level > 3 ? 3 : level;
	if (sm8750) {
		flash.name = "PM8550 flash LED";
		flash.id = 0x1ee;
		alarm.name = "PM8550 temp alarm";
		alarm.id = 0x10a;
	} else {
		flash.name = "PM8350C flash LED";
		flash.id = 0x2ee;
		alarm.name = "PM8350C temp alarm";
		alarm.id = 0x20a;
	}
	PE_parse_boot_argn("torch_ma", &torch_ma, sizeof(torch_ma));
	if (torch_ma < 1 || torch_ma > TORCH_MAX_MA) {
		torch_ma = 125;
	}
	PE_parse_boot_argn("torch_mask", &ch_mask, sizeof(ch_mask));
	ch_mask &= 0x0fu;
	if (ch_mask == 0) {
		ch_mask = 0x01;
	}
	if (kernel_thread_start(torch_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}

void
redwood_torch_quiesce(void)
{
	uint8_t module = 0xff, channels = 0xff, target = 0xff;

	if (level < 2 || flash.write == 0) {
		return;
	}
	leaving = true;
	if (ml_get_interrupts_enabled()) {
		thread_wakeup(&torch_wait_ev);
	}
	if (lit || strobe_active || active_mask != 0u) {
		broken = false;
		active_mask = 0x0fu;
		strobe_active = false;
		strobe_mode = REDWOOD_TORCH_STROBE_OFF;
		say("torch: quiesce: light %s\n", dark() ? "switched off" : "COULD NOT BE SWITCHED OFF");
	}
	say("torch: session summary (%u events, %u strobes):\n", noted, total_strobes);
	for (unsigned i = noted > NOTES ? noted - NOTES : 0; i < noted; i++) {
		say("torch:   %s\n", notes[i % NOTES]);
	}
	(void)spmi_read(&flash, FLASH_MODULE_EN, &module, 1);
	(void)spmi_read(&flash, FLASH_EN_LED_CTRL, &channels, 1);
	(void)spmi_read(&flash, FLASH_ITARGET(0), &target, 1);
	say("torch: quiesce readback: enable=%#04x channels=%#04x target0=%#04x%s\n", module, channels, target,
	    module == 0 && (channels & 0x0fu) == 0 && target == 0 ? " (dark)" : " (NOT DARK)");
}
