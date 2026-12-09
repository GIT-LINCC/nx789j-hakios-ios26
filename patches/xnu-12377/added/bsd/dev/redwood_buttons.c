/*
 * The buttons of the POCO X5 Pro (redwood) -- power, volume up, volume down -- as a source of
 * button records for /dev/redwood-touch (sys/redwood_input.h). Only with boot-arg buttons=1:
 * every address below belongs to this phone.
 *
 * None of the three is a pin of the SoC. They are inputs of two of the power management chips:
 *   power        KPDPWR_N of the power-on block ("PON") of the PMK8350
 *   volume down  RESIN_N of the same block
 *   volume up    GPIO6 of the PM7325, pulled up; the key pulls it low
 * Both chips sit on the SPMI bus (slaves 0 and 1), and the way to that bus is the SoC's "PMIC
 * arbiter": it owns the bus and gives each of the systems on the chip (this one, the modem, the
 * always-on processor, TrustZone...) a set of registers per PMIC peripheral -- a "channel" -- to
 * ask for a transfer with. Reads go through the "observer" channels, which every system has for
 * every peripheral, whoever owns it.
 *
 * THIS DRIVER ONLY READS. Nothing is written to either chip, neither a register of a PMIC nor
 * the configuration of the pin: the PMICs make the phone's supplies, and a wrong write there
 * can switch one off. The firmware reads the same keys itself (volume down and volume up choose
 * between fastboot and recovery) and has left both inputs as they are needed; the driver checks
 * that before it believes them, and where it finds something else it says so and leaves that
 * key alone. The only thing written is the command word that asks the arbiter for a read.
 *
 * What a press is: the PON's "real time status" has a bit per key, set while the key is held
 * (after the block's own debouncing); the GPIO's has the level of the pin. A thread reads the
 * two registers 60 times a second, and a key has changed when two looks in a row say so. A key
 * that reads as held before it has ever been seen released is not believed (a pin that is not
 * what it was taken for must not become a volume key held down for the whole session).
 * No interrupt is used; what one would take is said at the end of this file.
 *
 * The mapping: the phone has what the iPhone X has, whose user space runs here -- a side button
 * and two volume keys, no home button. Power is the side button (REDWOOD_BUTTON_LOCK).
 *
 * The bring-up is made in steps, each said in the log before it is made. Boot-arg
 * buttons_steps=N stops after the first N:
 *   1  map the arbiter and read its version             (the first access to that block)
 *   2  find the channels of the two peripherals         (reads of the arbiter's tables)
 *   3  ask each peripheral what it is                   (the first transfers on the bus)
 *   4  read how the keys' inputs are set up, and what they say now
 *   5  watch them                                       (the default)
 *
 * Register layouts: Linux drivers/spmi/spmi-pmic-arb.c (arbiter version 5),
 * drivers/input/misc/pm8941-pwrkey.c (the "pmk8350" kind), drivers/pinctrl/qcom/pinctrl-spmi-gpio.c,
 * and the phone's own device tree (qcom,spmi@c440000, pon_hlos@1300, gpio_keys).
 */
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <machine/machine_routines.h>
#include <pexpert/pexpert.h>
#include <sys/proc_internal.h>
#include <sys/redwood_input.h>
#include <sys/signal.h>
#include <sys/signalvar.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern bool hakios_soc_is_sm8750(void);
extern const char *hakios_soc_device(void);
extern kern_return_t thread_terminate(thread_t thread);
extern void redwood_haptic_pretend(uint32_t peak) __attribute__((weak));

static bool
buttons_is_nx789j_board(void)
{
	const char *dev = hakios_soc_device();

	return dev != NULL && strcmp(dev, "nx789j") == 0;
}

/* ---- Pure v58-w7 NX789J buttons cmdline-diet default helper (host-testable, FP_ARITH=0) ------ */
static inline void
redwood_buttons_resolve_cfg(bool has_buttons, uint32_t buttons_val,
    bool has_touchscreen, uint32_t touchscreen_val,
    bool has_dadabuttons, uint32_t dadabuttons_val,
    bool has_nxb, uint32_t nxb_val,
    bool is_nx789j, bool is_sm8750,
    uint32_t *out_enabled, bool *out_dada)
{
	uint32_t en = 0u;
	bool is_dada = false;

	if (has_buttons) {
		en = buttons_val;
	} else {
		en = (has_touchscreen && touchscreen_val != 0u) ? 1u : 0u;
	}
	if (has_dadabuttons && dadabuttons_val != 0u) {
		is_dada = true;
		en = 1u;
	}
	if (has_nxb) {
		if (nxb_val != 0u) {
			is_dada = true;
			en = 1u;
		} else {
			en = 0u;
		}
	} else if (is_nx789j && !has_buttons) {
		is_dada = true;
		en = 1u;
	}
	if (en != 0u && is_sm8750) {
		is_dada = true;
	}
	*out_enabled = en;
	*out_dada = is_dada;
}
/* ---- End pure v58-w7 NX789J buttons cmdline-diet default helper ------------------------------ */

#ifndef REDWOOD_BUTTON_RINGER
#define REDWOOD_BUTTON_RINGER   5       /* RedMagic side physical gaming slider -> iOS mute/ringer switch */
#endif

/*
 * Every line goes to the loader's log directly as well: without -v the kernel's own messages
 * reach that log only at the end of a run (with the kernel's message buffer), and "xl log"
 * during a run is to show a press when it happens.
 */
extern void loader_log_putc(char c);

static int say(const char *format, ...) __printflike(1, 2);

static int
say(const char *format, ...)
{
	char line[400];
	va_list list;

	va_start(list, format);
	vsnprintf(line, sizeof(line), format, list);
	va_end(list);
	for (const char *c = line; *c != 0; c++) {
		loader_log_putc(*c);
	}
	return printf("%s", line);
}
#define printf say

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

/* ---- the PMIC arbiter ---------------------------------------------------------------------------- */

/*
 * The Xiaomi 15 (dada, SM8750) as well, with boot-arg dadabuttons=1: the same three keys on the same
 * peripherals (its PMK8550's PON at 0x1300 of slave 0, GPIO6 of its PM8550 at 0x8d00 of slave 1: dt
 * pon_hlos@1300, gpio_keys vol_up), behind a version 7 arbiter (qcom,spmi@c42d000: core 0xc400000,
 * cnfg 0xc42d000, obsrvr 0xc440000), whose channel map is at 0x2000 of "core" and whose observer
 * channels are 0x20 apart, 0x8000 per system (Linux: pmic_arb_v7).
 */
static bool dada;
#define ARB_CORE_PHYS           (dada ? 0x0c400000UL : 0x0c440000UL)    /* "core": the version, and which peripheral each channel is */
#define ARB_CORE_SIZE           (dada ? 0x3000UL : 0x1100UL)
#define ARB_CNFG_PHYS           (dada ? 0x0c42d000UL : 0x0c40a000UL)    /* "cnfg": which system owns each channel */
#define ARB_CNFG_SIZE           (dada ? 0x4000UL : 0x1000UL)
#define ARB_OBSERVER_PHYS       (dada ? 0x0c440000UL : 0x0e600000UL)    /* "obsrvr": 0x10000 per system, 0x80 per channel in it */
#define ARB_OBSERVER_SIZE       (dada ? 0x8000UL : 0x10000UL)           /* ours is the first */
#define ARB_SYSTEM              0               /* who we are to the arbiter: the device tree's "qcom,ee" */

#define ARB_VERSION             0x000
#define ARB_VERSION_5           0x50000000u     /* what follows is version 5's; 7 moved things again */
#define ARB_VERSION_7           0x70000000u
#define ARB_FEATURES            0x004           /* [10:0] the number of channels */
#define ARB_CHANNEL(n)          ((dada ? 0x2000 : 0x900) + 4 * (n))     /* core: [19:8] slave and peripheral, [24] interrupts go to the owner */
#define ARB_CHANNEL_INTERRUPTS  (1u << 24)
#define ARB_OWNER(n)            ((dada ? 0x0 : 0x700) + 4 * (n))       /* cnfg: [2:0] the system that may write through channel n (v7=cnfg+4*n) */
#define ARB_MAX_CHANNELS        (dada ? 1024 : 512)

#define OBSERVER_COMMAND        0x00
#define OBSERVER_STATUS         0x08
#define OBSERVER_DATA0          0x18            /* the bytes read, the first in the lowest byte */
#define OBSERVER_DATA1          0x1c
#define STATUS_DONE             0x1
#define STATUS_FAILURE          0x2
#define STATUS_DENIED           0x4
#define STATUS_DROPPED          0x8
#define COMMAND_READ            (1u << 27)      /* "extended register read long"; [11:4] register, [2:0] bytes - 1 */
#define READ_TIMEOUT_US         2000            /* a read takes some tens of microseconds */

static vm_offset_t arb_core, arb_cnfg, arb_observer;

/*
 * One transfer at a time through the arbiter for this system, whoever asks (the flashlight's
 * driver, bsd/dev/redwood_torch.c, as well): with two at once the arbiter drops one ("the transfer
 * was dropped"), as Linux never lets happen (one lock for the bus).
 */
static LCK_GRP_DECLARE(spmi_lck_grp, "redwood-spmi");
static LCK_SPIN_DECLARE(spmi_lock, &spmi_lck_grp);

void
redwood_spmi_lock(void)
{
	lck_spin_lock(&spmi_lock);
}

void
redwood_spmi_unlock(void)
{
	lck_spin_unlock(&spmi_lock);
}

struct peripheral {
	const char *    name;
	uint16_t        id;             /* slave << 8 | peripheral: the high byte of its register addresses */
	uint16_t        channel;
	bool            found;
};
static struct peripheral pon = { .name = "the PMK8350's power-on block", .id = 0x013 };          /* registers 0x1300 of slave 0 */
static struct peripheral pin = { .name = "GPIO6 of the PM7325", .id = 0x18d };                   /* registers 0x8d00 of slave 1 */

/* How the reads have gone: said once a minute. */
static struct {
	uint64_t reads, failed, total_ns, longest_ns, last_ns;
} bus;

/*
 * Read `count` (1 to 8) registers of a peripheral, from register `reg` on. Returns NULL, or what
 * went wrong.
 */
static const char *
spmi_read(const struct peripheral *p, uint8_t reg, uint8_t *bytes, uint32_t count)
{
	vm_offset_t channel = dada ? arb_observer + 0x8000UL * ARB_SYSTEM + 0x20UL * p->channel :
	    arb_observer + 0x10000UL * ARB_SYSTEM + 0x80UL * p->channel;
	uint64_t start = mach_absolute_time(), now, interval, taken;
	uint32_t status, data[2];
	const char *problem = NULL;

	nanoseconds_to_absolutetime(READ_TIMEOUT_US * (uint64_t)NSEC_PER_USEC, &interval);
	redwood_spmi_lock();
	wr(channel + OBSERVER_COMMAND, COMMAND_READ | (uint32_t)reg << 4 | (count - 1));
	do {
		status = rd(channel + OBSERVER_STATUS);
		now = mach_absolute_time();
	} while (!(status & STATUS_DONE) && now - start < interval);
	data[0] = rd(channel + OBSERVER_DATA0);
	data[1] = count > 4 ? rd(channel + OBSERVER_DATA1) : 0;
	redwood_spmi_unlock();

	if (!(status & STATUS_DONE)) {
		problem = "no answer from the arbiter";
	} else if (status & STATUS_DENIED) {
		problem = "the arbiter refuses";
	} else if (status & STATUS_FAILURE) {
		problem = "the transfer failed (nobody at that address?)";
	} else if (status & STATUS_DROPPED) {
		problem = "the transfer was dropped";
	} else {
		for (uint32_t i = 0; i < count; i++) {
			bytes[i] = (uint8_t)(data[i / 4] >> (8 * (i % 4)));
		}
	}
	absolutetime_to_nanoseconds(now - start, &taken);
	bus.reads++;
	bus.total_ns += taken;
	bus.last_ns = taken;
	if (taken > bus.longest_ns) {
		bus.longest_ns = taken;
	}
	if (problem != NULL) {
		bus.failed++;
	}
	return problem;
}

/*
 * Which channel is that peripheral's. Several can be: one per system that may write to it. As
 * Linux chooses: the first, unless a later one is ours to write through.
 */
static bool buttons_verbose;

static void
find_channel(struct peripheral *p, uint32_t channels)
{
	for (uint32_t n = 0; n < channels; n++) {
		uint32_t map = rd(arb_core + ARB_CHANNEL(n)), owner;

		if (map == 0 || ((map >> 8) & 0xfff) != p->id) {
			continue;
		}
		owner = rd(arb_cnfg + ARB_OWNER(n)) & 7;
		if (buttons_verbose) {
			printf("buttons: channel %u is %s (%#x); written by system %u%s\n", n, p->name, map, owner,
			    (map & ARB_CHANNEL_INTERRUPTS) ? ", which also gets its interrupts" : "");
		}
		if (!p->found || owner == ARB_SYSTEM) {
			p->found = true;
			p->channel = (uint16_t)n;
		}
	}
	if (!p->found) {
		printf("buttons: no channel of the arbiter is %s (slave %u, peripheral %#x)\n", p->name, p->id >> 8, p->id & 0xff);
	}
}

/* ---- the two peripherals ------------------------------------------------------------------------- */

/* every peripheral of these PMICs */
#define REG_TYPE                0x04
#define REG_SUBTYPE             0x05
#define REG_RT_STATUS           0x10            /* the inputs as they are now */
#define REG_INT_SET_TYPE        0x11            /* interrupts: a bit per input in each of these */
#define REG_INT_POLARITY_HIGH   0x12
#define REG_INT_POLARITY_LOW    0x13
#define REG_INT_ENABLED         0x15
#define REG_INT_LATCHED         0x18
#define REG_INT_PENDING         0x19

/* the power-on block, of the kind that is split in two ("generation 3"): this is its half for the operating system */
#define PON_TYPE                0x01
#define PON_SUBTYPE_HLOS        0x09
#define PON_KPDPWR              0x80            /* in the status and in the interrupt registers */
#define PON_RESIN               0x40

/* a GPIO of the low or medium voltage kind */
#define GPIO_TYPE               0x10
#define GPIO_SUBTYPE_LV         0x10
#define GPIO_SUBTYPE_MV_VIN3    0x13            /* 0x10 to 0x13: one layout */
#define GPIO_LEVEL              0x01            /* in the status */
#define GPIO_REG_MODE           0x40            /* [1:0]: 0 input, 1 output, 2 both, 3 analog */
#define GPIO_REG_SUPPLY         0x41
#define GPIO_REG_PULL           0x42            /* [2:0]: 0 to 3 up (30, 1.5, 31.5 uA, 1.5 with a boost), 4 down, 5 none */
#define GPIO_REG_ENABLE         0x46            /* [7] */

#define POLL_MS                 16
#define MINUTE_TICKS            (60 * 1000 / POLL_MS)

static struct button {
	const char *    name;
	uint32_t        record;         /* REDWOOD_BUTTON_* */
	bool            usable;         /* its input is what it was taken for */
	bool            live;           /* it has been seen released */
	bool            last;           /* the look before this one */
	bool            down;           /* as reported */
	uint64_t        since;          /* when it went down */
	uint32_t        presses;
} power = { .name = "power", .record = REDWOOD_BUTTON_LOCK },
    volume_up = { .name = "volume up", .record = REDWOOD_BUTTON_VOLUME_UP },
    volume_down = { .name = "volume down", .record = REDWOOD_BUTTON_VOLUME_DOWN };

/* "12.345 s (08:13:05.918 UTC)": since boot as in the log's own stamps, and as the daemons' lines have it */
static void
now_text(char *text, size_t size, uint64_t now)
{
	clock_sec_t seconds;
	clock_usec_t micro;
	uint64_t up;

	absolutetime_to_nanoseconds(now, &up);
	clock_get_calendar_microtime(&seconds, &micro);
	snprintf(text, size, "%llu.%03llu s (%02u:%02u:%02u.%03u UTC)", up / NSEC_PER_SEC, up / NSEC_PER_MSEC % 1000,
	    (unsigned)(seconds / 3600 % 24), (unsigned)(seconds / 60 % 60), (unsigned)(seconds % 60), (unsigned)(micro / 1000));
}

/* ---- Pure v58-w35 dark power-wake-stall self-heal watchdog (host-testable, FP_ARITH=0) ------- */
/*
 * Defense-in-depth recovery when SpringBoard's UIKit UpdateScheduler wedges after a backboardd
 * respawn and auto-sleep leaves the OLED dark while physical power presses go completely ignored:
 *   - Tracks ONLY physical power presses whose press-down began while the OLED was already OFF
 *     (never triggers on lock presses or bright-screen use, and inhibited during shutdown).
 *   - A healthy SpringBoard lights the OLED within <250 ms, immediately clearing all counters.
 *   - If 3 distinct dark power presses within 30 s all fail to wake the panel (each unacked for
 *     >= 500 ms before the next press, or >= 1500 ms after release), SIGKILL SpringBoard (1st
 *     recovery) or backboardd + SpringBoard (2nd+ consecutive stall without any panel-on) so
 *     launchd respawns a clean UI session and wakes the screen without requiring a full reboot.
 *   - Enforces a 30 s anti-loop cooldown between recoveries.
 */
#define REDWOOD_DARK_WD_PRESS_MIN_NS      (20ULL * 1000000ULL)
#define REDWOOD_DARK_WD_PRESS_MAX_NS    (4500ULL * 1000000ULL)
#define REDWOOD_DARK_WD_NEXT_UNACK_NS    (500ULL * 1000000ULL)
#define REDWOOD_DARK_WD_TICK_UNACK_NS   (1500ULL * 1000000ULL)
#define REDWOOD_DARK_WD_WINDOW_NS      (30000ULL * 1000000ULL)
#define REDWOOD_DARK_WD_COOLDOWN_NS    (30000ULL * 1000000ULL)
#define REDWOOD_DARK_WD_THRESHOLD          3u

enum redwood_dark_wd_action {
	REDWOOD_DARK_WD_NONE = 0,
	REDWOOD_DARK_WD_RESPRING_SB = 1,
	REDWOOD_DARK_WD_RESPRING_BB_AND_SB = 2,
};

struct redwood_dark_wd_state {
	bool     press_started_dark;
	bool     pending_unack;
	uint64_t pending_release_ns;
	uint64_t window_start_ns;
	uint64_t last_recovery_ns;
	uint32_t unhandled_count;
	uint32_t consecutive_recoveries;
	uint32_t total_recoveries;
};

static inline void
redwood_dark_wd_reset_awake(struct redwood_dark_wd_state *st)
{
	st->press_started_dark = false;
	st->pending_unack = false;
	st->pending_release_ns = 0ULL;
	st->window_start_ns = 0ULL;
	st->unhandled_count = 0u;
	st->consecutive_recoveries = 0u;
}

static inline void
redwood_dark_wd_count_unack(struct redwood_dark_wd_state *st, uint64_t now_ns)
{
	if (st->unhandled_count == 0u ||
	    now_ns < st->window_start_ns ||
	    (now_ns - st->window_start_ns) > REDWOOD_DARK_WD_WINDOW_NS) {
		st->window_start_ns = now_ns;
		st->unhandled_count = 1u;
	} else if (st->unhandled_count < 255u) {
		st->unhandled_count++;
	}
	st->pending_unack = false;
	st->pending_release_ns = 0ULL;
}

static inline enum redwood_dark_wd_action
redwood_dark_wd_maybe_trigger(struct redwood_dark_wd_state *st, uint64_t now_ns)
{
	if (st->unhandled_count < REDWOOD_DARK_WD_THRESHOLD) {
		return REDWOOD_DARK_WD_NONE;
	}
	if (st->last_recovery_ns != 0ULL &&
	    now_ns >= st->last_recovery_ns &&
	    (now_ns - st->last_recovery_ns) < REDWOOD_DARK_WD_COOLDOWN_NS) {
		/* Still inside anti-loop cooldown: hold threshold until cooldown expires. */
		return REDWOOD_DARK_WD_NONE;
	}
	st->unhandled_count = 0u;
	st->window_start_ns = 0ULL;
	st->pending_unack = false;
	st->pending_release_ns = 0ULL;
	st->press_started_dark = false;
	st->last_recovery_ns = now_ns;
	st->consecutive_recoveries++;
	st->total_recoveries++;
	return (st->consecutive_recoveries >= 2u)
	    ? REDWOOD_DARK_WD_RESPRING_BB_AND_SB
	    : REDWOOD_DARK_WD_RESPRING_SB;
}

static inline enum redwood_dark_wd_action
redwood_dark_wd_on_power_down(struct redwood_dark_wd_state *st, bool panel_off,
    bool shutting_down, uint64_t now_ns)
{
	if (!panel_off) {
		redwood_dark_wd_reset_awake(st);
		return REDWOOD_DARK_WD_NONE;
	}
	if (shutting_down) {
		st->press_started_dark = false;
		st->pending_unack = false;
		st->unhandled_count = 0u;
		return REDWOOD_DARK_WD_NONE;
	}
	if (st->pending_unack && now_ns >= st->pending_release_ns &&
	    (now_ns - st->pending_release_ns) >= REDWOOD_DARK_WD_NEXT_UNACK_NS) {
		redwood_dark_wd_count_unack(st, now_ns);
	}
	st->press_started_dark = true;
	return redwood_dark_wd_maybe_trigger(st, now_ns);
}

static inline void
redwood_dark_wd_on_power_up(struct redwood_dark_wd_state *st, bool panel_off,
    bool shutting_down, uint64_t held_ns, uint64_t now_ns)
{
	bool started_dark = st->press_started_dark;

	st->press_started_dark = false;
	if (!panel_off) {
		redwood_dark_wd_reset_awake(st);
		return;
	}
	if (shutting_down || !started_dark) {
		return;
	}
	if (held_ns >= REDWOOD_DARK_WD_PRESS_MIN_NS && held_ns <= REDWOOD_DARK_WD_PRESS_MAX_NS) {
		st->pending_unack = true;
		st->pending_release_ns = now_ns;
	}
}

static inline enum redwood_dark_wd_action
redwood_dark_wd_tick(struct redwood_dark_wd_state *st, bool panel_off,
    bool shutting_down, uint64_t now_ns)
{
	if (!panel_off) {
		redwood_dark_wd_reset_awake(st);
		return REDWOOD_DARK_WD_NONE;
	}
	if (shutting_down) {
		st->press_started_dark = false;
		st->pending_unack = false;
		st->unhandled_count = 0u;
		return REDWOOD_DARK_WD_NONE;
	}
	if (st->pending_unack && now_ns >= st->pending_release_ns &&
	    (now_ns - st->pending_release_ns) >= REDWOOD_DARK_WD_TICK_UNACK_NS) {
		redwood_dark_wd_count_unack(st, now_ns);
	}
	return redwood_dark_wd_maybe_trigger(st, now_ns);
}
/* ---- End pure v58-w35 dark power-wake-stall self-heal watchdog ------------------------------- */

static struct redwood_dark_wd_state dark_wd;

struct dark_wd_targets {
	int sb_pid;
	int bb_pid;
	bool want_bb;
};

static int
dark_wd_find_one(proc_t p, void *arg)
{
	struct dark_wd_targets *t = (struct dark_wd_targets *)arg;
	const char *name = proc_best_name(p);

	if (name == NULL) {
		return PROC_RETURNED;
	}
	if (t->sb_pid == 0 && strcmp(name, "SpringBoard") == 0) {
		t->sb_pid = proc_pid(p);
	} else if (t->want_bb && t->bb_pid == 0 && strcmp(name, "backboardd") == 0) {
		t->bb_pid = proc_pid(p);
	}
	return PROC_RETURNED;
}

static void
dark_wd_execute_recovery(enum redwood_dark_wd_action act)
{
	struct dark_wd_targets t = { .sb_pid = 0, .bb_pid = 0, .want_bb = (act == REDWOOD_DARK_WD_RESPRING_BB_AND_SB) };

	if (act == REDWOOD_DARK_WD_NONE) {
		return;
	}
	proc_iterate(PROC_ALLPROCLIST, dark_wd_find_one, &t, NULL, NULL);
	printf("buttons: dark wake stall detected (%u unhandled dark power presses, consec=%u total=%u) -> %s (sb=%d bb=%d)\n",
	    REDWOOD_DARK_WD_THRESHOLD, dark_wd.consecutive_recoveries, dark_wd.total_recoveries,
	    t.want_bb ? "respringing backboardd+SpringBoard" : "respringing SpringBoard",
	    t.sb_pid, t.bb_pid);
	if (t.want_bb && t.bb_pid > 1) {
		proc_t bp = proc_find(t.bb_pid);
		if (bp != PROC_NULL) {
			psignal(bp, SIGKILL);
			proc_rele(bp);
		}
	}
	if (t.sb_pid > 1) {
		proc_t sp = proc_find(t.sb_pid);
		if (sp != PROC_NULL) {
			psignal(sp, SIGKILL);
			proc_rele(sp);
		}
	}
}

static int
sysctl_nx789j_dark_wake_wd(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[160];
	int len = snprintf(buf, sizeof(buf), "unhandled=%u pend=%u consec=%u recoveries=%u",
	    __atomic_load_n(&dark_wd.unhandled_count, __ATOMIC_RELAXED),
	    __atomic_load_n(&dark_wd.pending_unack, __ATOMIC_RELAXED) ? 1u : 0u,
	    __atomic_load_n(&dark_wd.consecutive_recoveries, __ATOMIC_RELAXED),
	    __atomic_load_n(&dark_wd.total_recoveries, __ATOMIC_RELAXED));

	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_dark_wake_wd,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_dark_wake_wd, "A",
    "NX789J dark power-wake-stall self-heal watchdog state");

static void
button_look(struct button *b, bool pressed)
{
	extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
	extern bool hakios_dada_panel_is_shutting_down(void) __attribute__((weak));
	uint64_t now = mach_absolute_time(), now_ns = 0, held = 0;
	bool steady = pressed == b->last;
	char when[64];

	b->last = pressed;
	if (!b->usable || !steady) {
		return;
	}
	if (!b->live) {
		if (!pressed) {
			b->live = true;
			printf("buttons: %s is released now: believed from here on\n", b->name);
		}
		return;
	}
	if (pressed == b->down) {
		return;
	}
	b->down = pressed;
	now_text(when, sizeof(when), now);
	absolutetime_to_nanoseconds(now, &now_ns);
	if (pressed) {
		b->since = now;
		b->presses++;
		printf("buttons: %s PRESSED at %s\n", b->name, when);
	} else {
		absolutetime_to_nanoseconds(now - b->since, &held);
		printf("buttons: %s released at %s, after %llu ms\n", b->name, when, held / NSEC_PER_MSEC);
	}
	redwood_touch_post(pressed ? REDWOOD_BUTTON_DOWN : REDWOOD_BUTTON_UP, b->record, 0, 0);
	if (b == &power) {
		bool panel_off = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
		bool shutting_down = hakios_dada_panel_is_shutting_down != NULL && hakios_dada_panel_is_shutting_down();

		if (pressed) {
			enum redwood_dark_wd_action act = redwood_dark_wd_on_power_down(&dark_wd,
			    panel_off, shutting_down, now_ns);
			if (act != REDWOOD_DARK_WD_NONE) {
				dark_wd_execute_recovery(act);
			}
		} else {
			redwood_dark_wd_on_power_up(&dark_wd, panel_off, shutting_down, held, now_ns);
		}
	}
}

/* One look at both peripherals. */
static void
buttons_poll(void)
{
	static unsigned said;
	const char *problem;
	uint8_t status;

	if (power.usable || volume_down.usable) {
		problem = spmi_read(&pon, REG_RT_STATUS, &status, 1);
		if (problem == NULL) {
			button_look(&power, status & PON_KPDPWR);
			button_look(&volume_down, status & PON_RESIN);
		} else if (said < 8) {
			said++;
			printf("buttons: reading %s: %s\n", pon.name, problem);
		}
	}
	if (volume_up.usable) {
		problem = spmi_read(&pin, REG_RT_STATUS, &status, 1);
		if (problem == NULL) {
			button_look(&volume_up, !(status & GPIO_LEVEL));
		} else if (said < 8) {
			said++;
			printf("buttons: reading %s: %s\n", pin.name, problem);
		}
	}
}

/* ---- Step 27A: NX789J RedMagic side physical gaming slider (TLMM gpio198/gpio199, RO) ------------ */

#define RM_TLMM_PHYS            0x0f100000UL
#define RM_TLMM_SIZE            0x102000UL
#define RM_SLIDER_GPIO_N        198u            /* 0xc6: game_sw gpion (trial-108: cfg=0x801, rest=0) */
#define RM_SLIDER_GPIO_S        199u            /* 0xc7: game_sw gpios (trial-108: cfg=0x801, rest=1) */
#define RM_TLMM_CFG(g)          ((vm_offset_t)(g) * 0x1000UL)
#define RM_TLMM_IO(g)           ((vm_offset_t)(g) * 0x1000UL + 4UL)
#define RM_TLMM_FUNC_MASK       (0xfu << 2)
#define RM_TLMM_OE_BIT          (1u << 9)
#define RM_SLIDER_DEBOUNCE_NS   (30ULL * NSEC_PER_MSEC) /* nx789j-stock.dts debounce-interval = <0x1e> */
#define RM_SLIDER_HAPTIC_PEAK   24000u          /* crisp single AW86927 tap via redwood_haptic_pretend */

struct rm_slider_state {
	bool     usable;
	bool     initialized;
	bool     muted;                 /* physical debounced mute state: 0=ring, 1=silent */
	bool     eff_muted;             /* effective logical state delivered to SpringBoard (incl. test override) */
	bool     boot_muted;
	bool     cand_valid;
	bool     cand_muted;
	bool     haptic_clear_pending;
	bool     last_event_simulated;  /* true when triggered via hw.nx789j_slider_test (silent, 0 haptic) */
	uint64_t cand_since_ns;
	uint64_t last_toggle_ns;
	uint64_t event_seq;             /* monotonic live/test toggle sequence (0 at boot -> silent boot) */
	uint32_t last_in198;
	uint32_t last_in199;
	uint32_t toggles;
	uint32_t sim_toggles;
	uint32_t glitches;
	uint32_t haptic_taps;
};

static vm_offset_t rm_tlmm;
static struct rm_slider_state rm_slider;
static int rm_slider_haptic = 1;        /* RW sysctl hw.nx789j_slider_haptic: 0=off, 1=kernel AW86927 tap, 2=iOS native feedback */
static int rm_slider_invert = 0;        /* RW sysctl hw.nx789j_slider_invert: 0=(198=1,199=0)->muted */
static int rm_slider_test = -1;         /* RW sysctl hw.nx789j_slider_test: -1=live HW, 0=sim RING, 1=sim SILENT */

SYSCTL_INT(_hw, OID_AUTO, nx789j_slider_haptic, CTLFLAG_RW | CTLFLAG_LOCKED,
    &rm_slider_haptic, 0, "RedMagic slider live toggle feedback: 0=off, 1=kernel AW86927 tap, 2=iOS native");
SYSCTL_INT(_hw, OID_AUTO, nx789j_slider_invert, CTLFLAG_RW | CTLFLAG_LOCKED,
    &rm_slider_invert, 0, "Invert RedMagic side slider mute polarity");

/*
 * Packed 64-bit slider event word consumed by SpringBoard (libredwood26_t112.dylib):
 *   bits [63:8] : monotonic event_seq (0 at boot; increments only on live physical slide or test toggle)
 *   bit  [4]    : initialized
 *   bit  [3]    : last_event_simulated (SpringBoard MUST suppress feedback when set)
 *   bit  [2]    : ios_haptic (1 iff hw.nx789j_slider_haptic == 2 and !simulated -> zero double vibration)
 *   bit  [1]    : usable
 *   bit  [0]    : eff_muted (1=SILENT, 0=RING)
 */
static uint64_t
rm_slider_pack_event(void)
{
	uint64_t seq = __atomic_load_n(&rm_slider.event_seq, __ATOMIC_ACQUIRE);
	bool eff_muted = __atomic_load_n(&rm_slider.eff_muted, __ATOMIC_RELAXED);
	bool sim = __atomic_load_n(&rm_slider.last_event_simulated, __ATOMIC_RELAXED);
	uint64_t flags = 0;

	if (eff_muted) {
		flags |= (1ULL << 0);
	}
	if (rm_slider.usable) {
		flags |= (1ULL << 1);
	}
	if (rm_slider_haptic == 2 && !sim) {
		flags |= (1ULL << 2);
	}
	if (sim) {
		flags |= (1ULL << 3);
	}
	if (rm_slider.initialized) {
		flags |= (1ULL << 4);
	}
	return (seq << 8) | flags;
}

/*
 * Pure state-machine step for the complementary dual-pin slider (gpio198/gpio199).
 * Returns:
 *   0: no committed state change
 *   1: boot initial state latched (NEVER triggers haptic; silent boot per #262)
 *   2: live user toggle committed (may trigger one crisp AW86927 tap)
 */
static int
rm_slider_step(struct rm_slider_state *s, uint32_t in198, uint32_t in199,
    uint64_t now_ns, bool invert, bool *new_muted_out)
{
	bool raw_slid, logical_muted;

	s->last_in198 = in198 & 1u;
	s->last_in199 = in199 & 1u;

	/* Complementary invariant: valid physical positions are strictly (0,1) or (1,0). */
	if ((s->last_in198 ^ s->last_in199) != 1u) {
		s->glitches++;
		s->cand_valid = false;
		return 0;
	}

	raw_slid = (s->last_in198 == 1u);
	logical_muted = invert ? !raw_slid : raw_slid;

	if (!s->cand_valid || s->cand_muted != logical_muted) {
		s->cand_valid = true;
		s->cand_muted = logical_muted;
		s->cand_since_ns = now_ns;
		return 0;
	}
	if (now_ns < s->cand_since_ns || (now_ns - s->cand_since_ns) < RM_SLIDER_DEBOUNCE_NS) {
		return 0;
	}

	if (!s->initialized) {
		s->initialized = true;
		s->muted = logical_muted;
		s->boot_muted = logical_muted;
		if (new_muted_out != NULL) {
			*new_muted_out = logical_muted;
		}
		return 1;
	}
	if (logical_muted != s->muted) {
		s->muted = logical_muted;
		s->toggles++;
		s->last_toggle_ns = now_ns;
		if (new_muted_out != NULL) {
			*new_muted_out = logical_muted;
		}
		return 2;
	}
	return 0;
}

static void
rm_slider_init(void)
{
	uint32_t cfg198, cfg199, io198, io199;

	if (!dada) {
		return;
	}
	rm_tlmm = ml_io_map(RM_TLMM_PHYS, RM_TLMM_SIZE);
	if (rm_tlmm == 0) {
		printf("buttons: slider: TLMM map failed\n");
		return;
	}
	/* Strictly read-only: verify firmware left gpio198/199 as GPIO inputs (func=0, OE=0). */
	cfg198 = rd(rm_tlmm + RM_TLMM_CFG(RM_SLIDER_GPIO_N));
	cfg199 = rd(rm_tlmm + RM_TLMM_CFG(RM_SLIDER_GPIO_S));
	io198 = rd(rm_tlmm + RM_TLMM_IO(RM_SLIDER_GPIO_N)) & 1u;
	io199 = rd(rm_tlmm + RM_TLMM_IO(RM_SLIDER_GPIO_S)) & 1u;
	if (((cfg198 & (RM_TLMM_FUNC_MASK | RM_TLMM_OE_BIT)) != 0) ||
	    ((cfg199 & (RM_TLMM_FUNC_MASK | RM_TLMM_OE_BIT)) != 0)) {
		printf("buttons: slider: gpio198(%#x)/gpio199(%#x) not GPIO inputs: left alone\n", cfg198, cfg199);
		return;
	}
	rm_slider.usable = true;
	rm_slider.last_in198 = io198;
	rm_slider.last_in199 = io199;
	printf("buttons: slider: RedMagic side switch ready (RO TLMM g198=%#x/%u g199=%#x/%u, 30ms debounce)\n",
	    cfg198, io198, cfg199, io199);
}

static void
rm_slider_poll(void)
{
	uint32_t in198, in199;
	uint64_t now_ns = 0;
	bool new_muted = false;
	int rc;

	if (!rm_slider.usable || rm_tlmm == 0) {
		return;
	}
	if (rm_slider.haptic_clear_pending) {
		rm_slider.haptic_clear_pending = false;
		if (redwood_haptic_pretend != NULL) {
			redwood_haptic_pretend(0);
		}
	}
	in198 = rd(rm_tlmm + RM_TLMM_IO(RM_SLIDER_GPIO_N)) & 1u;
	in199 = rd(rm_tlmm + RM_TLMM_IO(RM_SLIDER_GPIO_S)) & 1u;
	absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
	rc = rm_slider_step(&rm_slider, in198, in199, now_ns, rm_slider_invert != 0, &new_muted);
	if (rc == 1) {
		if (__atomic_load_n(&rm_slider_test, __ATOMIC_RELAXED) < 0) {
			__atomic_store_n(&rm_slider.eff_muted, new_muted, __ATOMIC_RELAXED);
		}
		printf("buttons: slider: boot state=%s (g198=%u g199=%u, silent boot sync)\n",
		    new_muted ? "SILENT" : "RING", in198, in199);
		/* Sync initial state to HID without any haptic vibration (#262 silent boot compliance). */
		if (new_muted) {
			redwood_touch_post(REDWOOD_BUTTON_DOWN, REDWOOD_BUTTON_RINGER, 0, 0);
		}
	} else if (rc == 2) {
		__atomic_store_n(&rm_slider_test, -1, __ATOMIC_RELAXED);
		__atomic_store_n(&rm_slider.eff_muted, new_muted, __ATOMIC_RELAXED);
		__atomic_store_n(&rm_slider.last_event_simulated, false, __ATOMIC_RELAXED);
		uint64_t seq = __atomic_add_fetch(&rm_slider.event_seq, 1ULL, __ATOMIC_RELEASE);
		printf("buttons: slider: toggled -> %s (g198=%u g199=%u, #%u seq=%llu)\n",
		    new_muted ? "SILENT" : "RING", in198, in199, rm_slider.toggles, (unsigned long long)seq);
		redwood_touch_post(new_muted ? REDWOOD_BUTTON_DOWN : REDWOOD_BUTTON_UP,
		    REDWOOD_BUTTON_RINGER, 0, 0);
		/* Mode 1 = single crisp kernel AW86927 tap; Mode 2 = iOS native feedback (never both!). */
		if (rm_slider_haptic == 1 && redwood_haptic_pretend != NULL) {
			redwood_haptic_pretend(RM_SLIDER_HAPTIC_PEAK);
			rm_slider.haptic_clear_pending = true;
			rm_slider.haptic_taps++;
		}
	}
}

static int
sysctl_nx789j_slider_event(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
	uint64_t val = rm_slider_pack_event();

	if (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off()) {
		val |= (1ULL << 5); /* v26 RW_SLIDER_FLAG_PANEL_DARK (backward-compatible reserved bit 5) */
	}
	return SYSCTL_OUT(req, &val, sizeof(val));
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_slider_event, CTLTYPE_QUAD | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_slider_event, "Q", "NX789J RedMagic slider packed event word for SpringBoard");

static int
sysctl_nx789j_slider_test(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = __atomic_load_n(&rm_slider_test, __ATOMIC_RELAXED);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < -1 || val > 1) {
		return EINVAL;
	}
	__atomic_store_n(&rm_slider_test, val, __ATOMIC_RELAXED);
	if (val < 0) {
		__atomic_store_n(&rm_slider.eff_muted, rm_slider.muted, __ATOMIC_RELAXED);
		__atomic_store_n(&rm_slider.last_event_simulated, false, __ATOMIC_RELAXED);
		printf("buttons: slider: test override cleared (hw=%s)\n",
		    rm_slider.muted ? "SILENT" : "RING");
		return 0;
	}
	/* Silent simulated toggle for automated UI verification (0 haptic, 0 speaker sound per #262). */
	bool sim_muted = (val != 0);
	__atomic_store_n(&rm_slider.eff_muted, sim_muted, __ATOMIC_RELAXED);
	__atomic_store_n(&rm_slider.last_event_simulated, true, __ATOMIC_RELAXED);
	rm_slider.sim_toggles++;
	uint64_t seq = __atomic_add_fetch(&rm_slider.event_seq, 1ULL, __ATOMIC_RELEASE);
	printf("buttons: slider: test -> %s (sim#%u seq=%llu, silent)\n",
	    sim_muted ? "SILENT" : "RING", rm_slider.sim_toggles, (unsigned long long)seq);
	redwood_touch_post(sim_muted ? REDWOOD_BUTTON_DOWN : REDWOOD_BUTTON_UP,
	    REDWOOD_BUTTON_RINGER, 0, 0);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_slider_test, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_slider_test, "I", "Simulate RedMagic slider toggle (-1=live, 0=RING, 1=SILENT; silent)");

static uint32_t g_buttons_last_poll_ms = 25u;

static int
sysctl_nx789j_slider_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[320];
	uint64_t seq = __atomic_load_n(&rm_slider.event_seq, __ATOMIC_ACQUIRE);
	uint32_t poll_ms = __atomic_load_n(&g_buttons_last_poll_ms, __ATOMIC_RELAXED);
	int len = snprintf(buf, sizeof(buf),
	    "ready=%u init=%u in198=%u in199=%u muted=%u eff_muted=%u boot_muted=%u invert=%d haptic=%d test=%d seq=%llu toggles=%u sim=%u glitches=%u taps=%u poll_ms=%u",
	    rm_slider.usable ? 1u : 0u, rm_slider.initialized ? 1u : 0u,
	    rm_slider.last_in198, rm_slider.last_in199,
	    rm_slider.muted ? 1u : 0u, rm_slider.eff_muted ? 1u : 0u, rm_slider.boot_muted ? 1u : 0u,
	    rm_slider_invert, rm_slider_haptic, rm_slider_test, (unsigned long long)seq,
	    rm_slider.toggles, rm_slider.sim_toggles, rm_slider.glitches, rm_slider.haptic_taps, poll_ms);

	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_slider_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_slider_stats, "A", "NX789J RedMagic side gaming slider stats");

/* Step 3: is each peripheral what the registers above are those of? */
static bool
identify(const struct peripheral *p, uint8_t type, uint8_t subtype_from, uint8_t subtype_to)
{
	const char *problem;
	uint8_t is[2];

	if (!p->found) {
		return false;
	}
	if (buttons_verbose) {
		printf("buttons: next: read the type of %s through channel %u (2 registers, 0x%02x04)\n", p->name, p->channel, p->id & 0xff);
	}
	problem = spmi_read(p, REG_TYPE, is, 2);
	if (problem != NULL) {
		printf("buttons: %s: %s\n", p->name, problem);
		return false;
	}
	if (buttons_verbose) {
		printf("buttons: %s says type %#x, subtype %#x (the read took %llu us)\n", p->name, is[0], is[1], bus.last_ns / 1000);
	}
	if (is[0] != type || is[1] < subtype_from || is[1] > subtype_to) {
		printf("buttons: %s type %#x subtype %#x unknown (want %#x, %#x..%#x): left alone\n",
		    p->name, is[0], is[1], type, subtype_from, subtype_to);
		return false;
	}
	return true;
}

/* Step 4 for the power-on block: nothing to check but what it says now; its interrupt setup goes to the log. */
static void
pon_inputs(void)
{
	const char *problem;
	uint8_t r[8], more[2];

	if (buttons_verbose) {
		printf("buttons: next: read the status and the interrupt setup of %s (registers 0x1310 to 0x1319)\n", pon.name);
	}
	problem = spmi_read(&pon, REG_RT_STATUS, r, 8);
	if (problem == NULL) {
		problem = spmi_read(&pon, REG_INT_LATCHED, more, 2);
	}
	if (problem != NULL) {
		printf("buttons: %s: %s\n", pon.name, problem);
		return;
	}
	if (buttons_verbose) {
		printf("buttons: power-on block: status %#x (power %s, volume down %s); interrupts: edge %#x, high %#x, low %#x, "
		    "enabled %#x, latched %#x, pending %#x\n", r[0], (r[0] & PON_KPDPWR) ? "HELD" : "released",
		    (r[0] & PON_RESIN) ? "HELD" : "released", r[REG_INT_SET_TYPE - REG_RT_STATUS], r[REG_INT_POLARITY_HIGH - REG_RT_STATUS],
		    r[REG_INT_POLARITY_LOW - REG_RT_STATUS], r[REG_INT_ENABLED - REG_RT_STATUS], more[0], more[1]);
	}
	power.usable = volume_down.usable = true;
	power.last = r[0] & PON_KPDPWR;
	volume_down.last = r[0] & PON_RESIN;
}

/* Step 4 for the pin: it is volume up only if it is an input with a pull-up, and switched on. */
static void
pin_input(void)
{
	const char *problem;
	uint8_t c[8], status = 0;
	unsigned mode, pull;

	if (buttons_verbose) {
		printf("buttons: next: read the setup and the level of %s (registers 0x8d40 to 0x8d47, 0x8d10)\n", pin.name);
	}
	problem = spmi_read(&pin, GPIO_REG_MODE, c, 8);
	if (problem == NULL) {
		problem = spmi_read(&pin, REG_RT_STATUS, &status, 1);
	}
	if (problem != NULL) {
		printf("buttons: %s: %s\n", pin.name, problem);
		return;
	}
	mode = c[0] & 3;
	pull = c[GPIO_REG_PULL - GPIO_REG_MODE] & 7;
	if (buttons_verbose) {
		printf("buttons: volume up's pin: mode %u (%s), supply %u, pull %u (%s), %s; registers 0x40.. = %02x %02x %02x %02x %02x %02x "
		    "%02x %02x; level %s\n", mode, mode == 0 ? "input" : mode == 1 ? "output" : mode == 2 ? "input and output" : "analog",
		    c[GPIO_REG_SUPPLY - GPIO_REG_MODE] & 7, pull, pull < 4 ? "up" : pull == 4 ? "down" : "none",
		    (c[GPIO_REG_ENABLE - GPIO_REG_MODE] & 0x80) ? "enabled" : "DISABLED", c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7],
		    (status & GPIO_LEVEL) ? "high (released)" : "LOW (held)");
	}
	if (mode != 0 || pull >= 4 || !(c[GPIO_REG_ENABLE - GPIO_REG_MODE] & 0x80)) {
		printf("buttons: volume up's pin is not an enabled input with a pull-up. Making it one is a write to the PMIC, "
		    "which this driver does not do: volume up is left alone\n");
		return;
	}
	volume_up.usable = true;
	volume_up.last = !(status & GPIO_LEVEL);
}

static void
say_summary(void)
{
	static uint64_t last_press_total;
	static uint64_t last_failed;
	uint64_t press_total = (uint64_t)power.presses + (uint64_t)volume_up.presses + (uint64_t)volume_down.presses;

	/* Suppress repetitive idle 0-press / 0-error COM6 lines; always log on activity or SPMI errors */
	if (press_total == last_press_total && bus.failed == last_failed) {
		return;
	}
	last_press_total = press_total;
	last_failed = bus.failed;
	printf("buttons: so far %u presses of power, %u of volume up, %u of volume down; now%s%s%s%s; %llu reads of the bus, "
	    "%llu us each (the longest %llu), %llu failed\n", power.presses, volume_up.presses, volume_down.presses,
	    power.down ? " power" : "", volume_up.down ? " volume-up" : "", volume_down.down ? " volume-down" : "",
	    (power.down || volume_up.down || volume_down.down) ? " held" : " none held", bus.reads,
	    bus.reads ? bus.total_ns / bus.reads / 1000 : 0, bus.longest_ns / 1000, bus.failed);
}

/* ---- Pure button dark-poll cadence (host-testable, FP_ARITH=0, zero PMIC writes) --------------- */
/*
 * v57 dark-screen first-press reliability fix (supersedes v23 200 ms dark idle):
 *   - button_look() requires 2 consecutive identical samples (steady = pressed == b->last).
 *   - A normal human short power-button tap lasts 50..110 ms; at v23 200 ms (+40 ms v26 leeway),
 *     most short taps occurred inside the poll gap or missed 2nd-sample confirmation (~20..40%).
 *   - Drop dark idle poll to 35 ms with 8 ms immediate 2-sample confirm and 0 ms leeway:
 *     worst-case 2-sample confirm window = 35 + 8 = 43 ms (<= 48 ms with 7 ms CL5 wakeup jitter
 *     headroom), guaranteeing 100% first-press wake on >= 50 ms taps with zero PMIC writes
 *     (< 1 permille CPU, < 1 mW, 35 ms >> 10 ms PSCI CL5 entry threshold).
 */
static inline uint32_t
redwood_buttons_poll_ms(bool panel_dark, bool active_or_pending)
{
	if (!panel_dark) {
		return 25u;
	}
	return active_or_pending ? 8u : 35u;
}
/* ---- End pure button dark-poll cadence --------------------------------------------------------- */

/* ---- Pure v26 button dark coalescing leeway helper (host-testable, FP_ARITH=0) ----------------- */
static inline uint32_t
redwood_buttons_dark_leeway_ms(uint32_t pause_ms, bool panel_dark, bool active_or_pending, bool coalesce)
{
	(void)pause_ms;
	(void)panel_dark;
	(void)active_or_pending;
	(void)coalesce;
	/* v57: zero dark coalescing leeway so 35 ms idle + 8 ms 2-sample confirm never drifts past
	 * 43 ms (<= 48 ms budget), ensuring 100% first-press wake on >= 50 ms power-button taps. */
	return 0u;
}
/* ---- End pure v26 button dark coalescing leeway helper ----------------------------------------- */

/* ---- Pure v58-w12 button bright-idle cadence & coalescing leeway (host-testable, FP_ARITH=0) --- */
/*
 * Bright-screen low-load timer wakeup convergence (0 PMIC writes, 0 new boot-args):
 *   - Dark screen (panel_dark == true): delegated verbatim to v57 dark cadence (35 ms idle /
 *     8 ms active, 0 ms leeway -> 43 ms <= 48 ms budget for >= 50 ms short power taps).
 *   - Bright screen (panel_dark == false):
 *       * active_or_pending == true (key held, first edge detected, or slider debouncing):
 *         accelerate 2nd-sample confirmation to 10 ms (0 ms leeway) vs legacy 25 ms.
 *       * active_or_pending == false (no key held, no edge pending):
 *         relax idle poll from 25 ms (40 Hz uncoalesced) to 30 ms (33.3 Hz, -16.7% wakeups)
 *         with 5 ms timer coalescing leeway when coalesce == true.
 *     Worst-case bright 2-sample confirm = 30 + 5 + 10 = 45 ms (FASTER than legacy 25 + 25 = 50 ms
 *     and strictly <= 48 ms short-tap budget), while coalescing with VSync/touch/governor timers.
 */
static inline uint32_t __attribute__((unused))
redwood_buttons_poll_ms_w12(uint32_t base_ms, bool panel_dark, bool active_or_pending)
{
	if (panel_dark) {
		return base_ms;
	}
	return active_or_pending ? 10u : 30u;
}

static inline uint32_t __attribute__((unused))
redwood_buttons_leeway_ms_w12(uint32_t pause_ms, uint32_t dark_leeway_ms,
    bool panel_dark, bool active_or_pending, bool coalesce)
{
	if (panel_dark) {
		return dark_leeway_ms;
	}
	if (!coalesce || active_or_pending || pause_ms < 30u) {
		return 0u;
	}
	return 5u;
}
/* ---- End pure v58-w12 button bright-idle cadence & coalescing leeway --------------------------- */

static int buttons_wait_ev;
static volatile uint32_t buttons_panel_wake_pending;

void redwood_buttons_panel_wake(void);
void
redwood_buttons_panel_wake(void)
{
	if (!ml_get_interrupts_enabled()) {
		return;
	}
	if (__atomic_exchange_n(&buttons_panel_wake_pending, 1u, __ATOMIC_ACQ_REL) == 0u) {
		thread_wakeup((event_t)&buttons_wait_ev);
	}
}

static void
buttons_wait_ms(uint32_t pause_ms, uint32_t leeway_ms)
{
	if (leeway_ms == 0u) {
		__atomic_store_n(&buttons_panel_wake_pending, 0u, __ATOMIC_RELEASE);
		delay_for_interval(pause_ms, NSEC_PER_MSEC);
		return;
	}
	if (__atomic_exchange_n(&buttons_panel_wake_pending, 0u, __ATOMIC_ACQ_REL) != 0u) {
		return;
	}
	uint64_t deadline = 0, leeway_abs = 0;
	clock_interval_to_deadline(pause_ms, NSEC_PER_MSEC, &deadline);
	nanoseconds_to_absolutetime((uint64_t)leeway_ms * NSEC_PER_MSEC, &leeway_abs);
	assert_wait_deadline_with_leeway((event_t)&buttons_wait_ev, THREAD_UNINT,
	    TIMEOUT_URGENCY_SYS_BACKGROUND | TIMEOUT_URGENCY_LEEWAY, deadline, leeway_abs);
	if (__atomic_load_n(&buttons_panel_wake_pending, __ATOMIC_ACQUIRE) != 0u) {
		clear_wait(current_thread(), THREAD_AWAKENED);
		__atomic_store_n(&buttons_panel_wake_pending, 0u, __ATOMIC_RELEASE);
		return;
	}
	(void)thread_block(THREAD_CONTINUE_NULL);
	__atomic_store_n(&buttons_panel_wake_pending, 0u, __ATOMIC_RELEASE);
}

static void
buttons_thread(void *parameter, __unused wait_result_t result)
{
	uint32_t steps = (uint32_t)(uintptr_t)parameter, version, channels;
	bool pon_known, pin_known;

	buttons_verbose = (steps < 5u);
	if (dada) {
		pon.name = "the PMK8550's power-on block";
		pin.name = "GPIO6 of the PM8550";
	}
	if (buttons_verbose) {
		printf("buttons: step 1: map the PMIC arbiter (%#lx, %#lx, %#lx) and read its version\n", ARB_CORE_PHYS, ARB_CNFG_PHYS,
		    ARB_OBSERVER_PHYS);
	}
	arb_core = ml_io_map(ARB_CORE_PHYS, ARB_CORE_SIZE);
	arb_cnfg = ml_io_map(ARB_CNFG_PHYS, ARB_CNFG_SIZE);
	arb_observer = ml_io_map(ARB_OBSERVER_PHYS, ARB_OBSERVER_SIZE);
	version = rd(arb_core + ARB_VERSION);
	channels = rd(arb_core + ARB_FEATURES) & 0x7ff;
	if (buttons_verbose) {
		printf("buttons: PMIC arbiter version %#x, %u channels\n", version, channels);
	}
	if (version < ARB_VERSION_5 || (version >= ARB_VERSION_7 && !dada) || (dada && version < ARB_VERSION_7)) {
		printf("buttons: this driver knows version 5 of the arbiter only: no buttons\n");
		goto out;
	}
	if (channels == 0 || channels > ARB_MAX_CHANNELS) {
		channels = ARB_MAX_CHANNELS;
	}
	if (steps < 2) {
		goto out;
	}

	if (buttons_verbose) {
		printf("buttons: step 2: look through the arbiter's table for the channels of the two peripherals\n");
	}
	find_channel(&pon, channels);
	find_channel(&pin, channels);
	if (steps < 3) {
		goto out;
	}

	if (buttons_verbose) {
		printf("buttons: step 3: the first transfers on the SPMI bus\n");
	}
	pon_known = identify(&pon, PON_TYPE, PON_SUBTYPE_HLOS, PON_SUBTYPE_HLOS);
	pin_known = identify(&pin, GPIO_TYPE, GPIO_SUBTYPE_LV, GPIO_SUBTYPE_MV_VIN3);
	if (steps < 4) {
		goto out;
	}

	if (buttons_verbose) {
		printf("buttons: step 4: how the keys' inputs are set up\n");
	}
	if (pon_known) {
		pon_inputs();
	}
	if (pin_known) {
		pin_input();
	}
	if (!power.usable && !volume_up.usable) {
		printf("buttons: nothing that can be read: no buttons\n");
		goto out;
	}
	if (power.last || volume_down.last || volume_up.last) {
		printf("buttons: a key reads as held before anything was watched:%s%s%s. It is not reported until it has been "
		    "seen released\n", power.last ? " power" : "", volume_up.last ? " volume-up" : "",
		    volume_down.last ? " volume-down" : "");
	}
	/* (a key that is released now is believed at once) */
	power.live = power.usable && !power.last;
	volume_down.live = volume_down.usable && !volume_down.last;
	volume_up.live = volume_up.usable && !volume_up.last;
	if (steps < 5) {
		goto out;
	}

	printf("buttons: ready (arb %#x %uch, pon ch%u, vol_up ch%u, watching%s%s%s)\n",
	    version, channels, pon.channel, pin.channel,
	    power.usable ? " power" : "", volume_up.usable ? " volume-up" : "",
	    volume_down.usable ? " volume-down" : "");
	rm_slider_init();
	for (unsigned tick = 1;; tick++) {
		buttons_poll();
		rm_slider_poll();
		{
			extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
			extern bool hakios_dada_panel_is_shutting_down(void) __attribute__((weak));
			uint64_t wd_now_ns = 0;
			bool wd_dark = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
			bool wd_shut = hakios_dada_panel_is_shutting_down != NULL && hakios_dada_panel_is_shutting_down();

			absolutetime_to_nanoseconds(mach_absolute_time(), &wd_now_ns);
			enum redwood_dark_wd_action wd_act = redwood_dark_wd_tick(&dark_wd, wd_dark, wd_shut, wd_now_ns);
			if (wd_act != REDWOOD_DARK_WD_NONE) {
				dark_wd_execute_recovery(wd_act);
			}
		}
		/* once early on as well: a short run is to say what the reads cost too */
		if (tick % MINUTE_TICKS == 0 || tick == 10 * 1000 / POLL_MS) {
			say_summary();
		}
		if (bus.failed >= 1000 && bus.failed * 2 > bus.reads) {
			printf("buttons: more than half of %llu reads have failed: giving up\n", bus.reads);
			break;
		}
		{
			extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
			static bool v26_btn_cfg_done;
			static uint32_t v26_coal = 1u;
			if (!v26_btn_cfg_done) {
				v26_btn_cfg_done = true;
				(void)PE_parse_boot_argn("v26_dark_coalesce", &v26_coal, sizeof(v26_coal));
			}
			bool dark = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
			bool coalesce = (v26_coal != 0u);
			bool active_or_pending =
			    power.down || volume_up.down || volume_down.down ||
			    (power.usable && power.last != power.down) ||
			    (volume_up.usable && volume_up.last != volume_up.down) ||
			    (volume_down.usable && volume_down.last != volume_down.down) ||
			    rm_slider.haptic_clear_pending ||
			    (rm_slider.usable && rm_slider.cand_valid &&
			        (!rm_slider.initialized || rm_slider.cand_muted != rm_slider.muted));
			uint32_t base_pause_ms = redwood_buttons_poll_ms(dark, active_or_pending);
			uint32_t base_leeway_ms = redwood_buttons_dark_leeway_ms(base_pause_ms, dark, active_or_pending, coalesce);
			uint32_t pause_ms = redwood_buttons_poll_ms_w12(base_pause_ms, dark, active_or_pending);
			uint32_t leeway_ms = redwood_buttons_leeway_ms_w12(pause_ms, base_leeway_ms, dark, active_or_pending, coalesce);
			__atomic_store_n(&g_buttons_last_poll_ms, pause_ms, __ATOMIC_RELAXED);
			buttons_wait_ms(pause_ms, leeway_ms);
		}
	}
out:
	if (steps < 5) {
		printf("buttons: stopping here (buttons_steps=%u)\n", steps);
	}
	thread_terminate(current_thread());
}

void
redwood_buttons_init(void)
{
	uint32_t enabled = 0, steps = 5;
	thread_t thread;

	/*
	 * On with the touch screen (the phone, somebody at it) or NX789J default unless
	 * buttons=0 / nx789jbuttons=0 says otherwise.
	 */
	{
		uint32_t buttons_val = 0, ts_val = 0, dada_val = 0, nxb_val = 0;
		bool has_buttons = PE_parse_boot_argn("buttons", &buttons_val, sizeof(buttons_val));
		bool has_ts = PE_parse_boot_argn("touchscreen", &ts_val, sizeof(ts_val));
		bool has_dada = PE_parse_boot_argn("dadabuttons", &dada_val, sizeof(dada_val));
		bool has_nxb = PE_parse_boot_argn("nx789jbuttons", &nxb_val, sizeof(nxb_val));

		redwood_buttons_resolve_cfg(has_buttons, buttons_val,
		    has_ts, ts_val, has_dada, dada_val, has_nxb, nxb_val,
		    buttons_is_nx789j_board(), hakios_soc_is_sm8750(),
		    &enabled, &dada);
	}
	if (!enabled) {
		return;
	}
	PE_parse_boot_argn("buttons_steps", &steps, sizeof(steps));
	if (steps == 0) {
		return;
	}
	if (kernel_thread_start(buttons_thread, (void *)(uintptr_t)steps, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}

/*
 * What interrupts would take, instead of looking 60 times a second:
 *
 *   - The arbiter has one interrupt line for all the PMICs' peripherals ("periph_irq": through the
 *     power domain controller's pin 1 to the interrupt controller's SPI 481). This kernel has no
 *     driver that takes a hardware interrupt other than the timer's so far; that is the first
 *     thing to add (a handler registered for one more interrupt of the GICv3 the kernel already
 *     drives, and that line unmasked and set to level, high).
 *   - Per channel, the arbiter has an enable bit ("ACC_ENABLE"), a status and a clear register
 *     (in the "chnls" region: 0x100, 0x104, 0x108 of 0x10000 per channel), and per system a
 *     summary of which channels have something. Those are writes to the arbiter, not to a PMIC.
 *   - But the peripheral must be told to raise them as well: for each key a bit in "interrupt
 *     type" (edge), "polarity high" and "polarity low" (both edges), and "enable set". Those are
 *     WRITES TO THE PMIC -- to the power-on block for power and volume down, to the GPIO for
 *     volume up -- unless the firmware has left them set; step 4 prints what it finds there.
 *     After an interrupt the peripheral's latched status is cleared by another write to it.
 *   - Only the system that owns a peripheral's channel gets its interrupts (step 2 prints the
 *     owners).
 * Looking costs two reads of some tens of microseconds each, 60 times a second (the minute's
 * summary line says what they really take), so the reason to want interrupts would not be
 * processor time; it would be a system that sleeps and is to be woken by a key, and this one
 * does not sleep.
 */
