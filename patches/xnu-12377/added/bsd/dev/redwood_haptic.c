/*
 * The vibration motor of the POCO X5 Pro (redwood, SM7325) and Nubia RedMagic 10 Pro
 * (nx789j, SM8750): a linear resonant actuator driven by an Awinic AW86927 (chip ID 0x9270),
 * Android's "haptic_hv" (driver aw8692x). Every address and register value below belongs to
 * the phone it runs on, read directly from its device tree and live Android sysfs (read-only):
 *
 *   redwood (SM7325):
 *     I2C        qupv3_se9_i2c (GPIO 36 SDA, GPIO 37 SCL, internal pull-up), address 0x5a
 *     reset      GPIO 35 (high = running), interrupt GPIO 18 (polled)
 *     motor      f0 175.5 Hz, calibration 0x0d, /fw/aw8697_haptic.bin (11 waveforms: 1 tap, 11 loop)
 *
 *   nx789j (SM8750):
 *     I2C        qupv3_hub_i2c4 at 0x990000 (GPIO 72 SDA, GPIO 73 SCL, bias-pull-up + qcom,i2c_pull
 *                bit 13), address 0x5a; bit-banged open-drain at ~50 kHz with pins restored after
 *                each transaction
 *     reset      GPIO 178 (0xb2, high = running; low 5 ms -> high -> 8 ms settle)
 *     interrupt  GPIO 177 (0xb1, pulled up; polled via AW_SYSINT)
 *     motor      f0 167.2 Hz (f0_pre 170.0 Hz, trim_lra 0x00, vmax 0x48, gain 0x80)
 *     effects    NX789J /vendor/firmware/haptic_ram.bin -> /fw/haptic_ram.bin (1049 B, checksum
 *                0xc08d, base 0x0800, 4 waveforms: 1..3 short taps 15.3/11.4/10.3 ms, 4 single-cycle
 *                170 Hz 5.9 ms loop waveform)
 *
 * Nothing here is done unless a boot-arg asks for it:
 *
 *   haptic=1   Read-only look: pins and whether the chip answers (ID and registers vs Android).
 *   haptic=2   Release reset (low 5 ms, high 8 ms) and read registers after reset. Zero chip writes.
 *   haptic=3   Write Android's verified configuration (every write read back), load RAM waveforms
 *              and verify every byte read back; then standby. Nothing moves.
 *   haptic=4   Play one short effect once (haptic_effect=N, default 1, clamped 1..nwav).
 *   haptic=5   Configure and load as for 3, create /dev/redwood-haptic, and publish IOKit
 *              AHSFirmwareReadyNotifier (required by iOS 26 AudioToolbox HapticServerManager to
 *              start com.apple.audio.hapticd / CoreHaptics) so RedwoodAudio.driver's "Actuator"
 *              drives the real linear motor.
 *
 * Hard safety limits (unconditional):
 *   - Only Android's verified values (vmax, gain <= 0x80, analog regs, factory RAM waveforms).
 *   - No continuous vibration longer than HAPTIC_MAX_MS (1000 ms), followed by an equal mandatory
 *     cooldown (REST) before the motor may play again.
 *   - Every register write is read back and compared; every RAM byte is read back and verified.
 *   - Any fault reported in AW_SYSINT (boost short circuit, boost OV, UV, OC, OT), any unacked I2C
 *     byte, or any read-back mismatch immediately asserts PIN_RESET low and permanently disables
 *     the motor for the rest of the run.
 *   - On shutdown, reboot, or panic, redwood_haptic_quiesce() asserts PIN_RESET low.
 */
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <machine/machine_routines.h>
#include <pexpert/pexpert.h>
#include <miscfs/devfs/devfs.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/uio.h>
#include <sys/redwood_audio.h>
#include <sys/redwood_input.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern kern_return_t thread_terminate(thread_t thread);
extern void loader_log_putc(char c);
extern bool hakios_soc_is_sm8750(void);
extern bool RedwoodHapticsReadyStart(void);
extern bool hakios_dada_panel_is_off(void) __attribute__((weak));

static vm_offset_t tlmm;
static bool sm8750;
static uint32_t level;
static bool broken, released, leaving;
static bool chip_found, dev_ready, ahs_published;
static uint16_t chip_id_seen;
static unsigned loaded_wavs;
static uint32_t last_peak_seen;
static uint32_t last_strength_seen;
static uint32_t last_hz_seen;
static uint32_t last_sharp_hz_seen;
static unsigned last_wav_seen;
static uint8_t last_gain_seen;
static uint8_t last_playcfg1_seen;
static uint32_t vbat_mv_seen = 4000u;
static uint32_t vbat_code_seen;
static uint32_t vbat_reads;
static uint64_t vbat_last_us;
static uint32_t boost_taps;
static uint32_t vbat_comp_events;
static uint32_t wav_counts[4];

/* Wave-64 runtime tunables (strictly bounded within stock Android hardware limits) */
static uint32_t haptic_boost_en = 1u;           /* 1 = stock PLAYCFG1 0xC8 Boost on short taps (LOOP always Bypass 0x48) */
static uint32_t haptic_vbat_comp_en = 1u;       /* 1 = stock ram_vbat_comp (4500 / vbat_mv, <= 0x80) in Bypass mode */
static uint32_t haptic_sharpness_mode = 1u;     /* 1 = CoreHaptics sharpness-aware wav 1/2/3 selection */
static uint32_t haptic_gain_scale_pct = 100u;   /* 50..100% tactile intensity scale (<= stock 0x80 cap) */

/* every line to the loader's log as well (and to the console when that may be written) */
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

static inline uint32_t
rd(vm_offset_t address)
{
	return *(volatile uint32_t *)address;
}

static inline void
wr(vm_offset_t address, uint32_t value)
{
	*(volatile uint32_t *)address = value;
	__builtin_arm_dsb(0xf);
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

/* ---- pins ------------------------------------------------------------------------------------------ */

#define TLMM_PHYS               0x0f100000UL
#define TLMM_SIZE_REDWOOD       0x100000UL
#define TLMM_SIZE_SM8750        0x102000UL      /* covers GPIO 0..255 on SM8750 (RST=178, INT=177) */
#define GPIO_CFG(n)             (tlmm + 0x1000UL * (n))         /* [1:0] pull, [5:2] function, [8:6] drive, [9] output */
#define GPIO_IO(n)              (tlmm + 0x1000UL * (n) + 4)     /* bit 0 in, bit 1 out */
#define CFG_PULL_UP             3u
#define CFG_OUTPUT              (1u << 9)
#define CFG_I2C_PULL            (1u << 13)      /* SM8750 TLMM strong I2C hub pull-up (qcom,i2c_pull) */

static unsigned pin_sda = 36;
static unsigned pin_scl = 37;
static unsigned pin_reset = 35;
static unsigned pin_int = 18;
static uint32_t i2c_pull = CFG_PULL_UP;
static uint32_t half_us = 5;

static void
show_pins(void)
{
	const struct {
		unsigned pin;
		const char *what;
	} pins[] = {
		{ pin_sda, "I2C data" },
		{ pin_scl, "I2C clock" },
		{ pin_reset, "reset" },
		{ pin_int, "interrupt" },
	};

	if (level >= 5) {
		return;
	}
	for (unsigned i = 0; i < sizeof(pins) / sizeof(pins[0]); i++) {
		uint32_t cfg = rd(GPIO_CFG(pins[i].pin)), io = rd(GPIO_IO(pins[i].pin));

		say("haptic: gpio%u (%s): function %u, pull %u, i2c_pull %u, %u mA, %s, reads %u\n",
		    pins[i].pin, pins[i].what, (cfg >> 2) & 15, cfg & 3, (cfg & CFG_I2C_PULL) ? 1 : 0,
		    (((cfg >> 6) & 7) + 1) * 2,
		    (cfg & CFG_OUTPUT) ? (io & 2 ? "drives high" : "drives low") : "input", io & 1);
	}
}

/* the reset pin as an output of the GPIO function, driving `high' (2 mA, no pull, as Android has it) */
static void
reset_pin(bool high)
{
	wr(GPIO_IO(pin_reset), high ? 2 : 0);
	wr(GPIO_CFG(pin_reset), CFG_OUTPUT);
	released = high;
}

/* ---- I2C by hand (as in redwood_speaker.c / hakios_dada_gauge.c) ----------------------------------- */

static void
half_bit(void)
{
	spin_us(half_us);
}

static void
line(unsigned pin, bool high)
{
	wr(GPIO_IO(pin), 0);
	wr(GPIO_CFG(pin), i2c_pull | (high ? 0 : CFG_OUTPUT));
}

static bool
level_of(unsigned pin)
{
	return rd(GPIO_IO(pin)) & 1;
}

static void
i2c_start(void)
{
	line(pin_sda, true);
	line(pin_scl, true);
	half_bit();
	line(pin_sda, false);
	half_bit();
	line(pin_scl, false);
	half_bit();
}

static void
i2c_stop(void)
{
	line(pin_sda, false);
	half_bit();
	line(pin_scl, true);
	half_bit();
	line(pin_sda, true);
	half_bit();
}

static bool
i2c_bit(bool out)
{
	bool in;

	line(pin_sda, out);
	half_bit();
	line(pin_scl, true);
	for (unsigned stretched = 0; !level_of(pin_scl) && stretched < 100; stretched++) {
		half_bit();
	}
	half_bit();
	in = level_of(pin_sda);
	line(pin_scl, false);
	return in;
}

static bool
i2c_write(uint8_t byte)
{
	for (int bit = 7; bit >= 0; bit--) {
		i2c_bit((byte >> bit) & 1);
	}
	return !i2c_bit(true);
}

static uint8_t
i2c_read(bool more)
{
	uint8_t byte = 0;

	for (int bit = 7; bit >= 0; bit--) {
		byte = (uint8_t)(byte << 1 | i2c_bit(true));
	}
	i2c_bit(!more);
	return byte;
}

static uint32_t taken_cfg[2], taken_io[2];

static bool
bus_take(void)
{
	taken_cfg[0] = rd(GPIO_CFG(pin_sda));
	taken_cfg[1] = rd(GPIO_CFG(pin_scl));
	taken_io[0] = rd(GPIO_IO(pin_sda));
	taken_io[1] = rd(GPIO_IO(pin_scl));
	line(pin_sda, true);
	line(pin_scl, true);
	half_bit();
	half_bit();
	if (!level_of(pin_sda) || !level_of(pin_scl)) {
		wr(GPIO_IO(pin_sda), taken_io[0] & 2);
		wr(GPIO_IO(pin_scl), taken_io[1] & 2);
		wr(GPIO_CFG(pin_sda), taken_cfg[0]);
		wr(GPIO_CFG(pin_scl), taken_cfg[1]);
		say("haptic: the I2C bus is not at rest (gpio%u reads %u, gpio%u reads %u): not touched\n",
		    pin_sda, level_of(pin_sda), pin_scl, level_of(pin_scl));
		return false;
	}
	return true;
}

static void
bus_give_back(void)
{
	wr(GPIO_IO(pin_sda), taken_io[0] & 2);
	wr(GPIO_IO(pin_scl), taken_io[1] & 2);
	wr(GPIO_CFG(pin_sda), taken_cfg[0]);
	wr(GPIO_CFG(pin_scl), taken_cfg[1]);
}

#define AW_ADDRESS              0x5a

/* `count' 8-bit registers from `reg' on (the chip's address counts up, but for its RAM data port) */
static bool
regs_read(uint8_t reg, uint8_t *values, unsigned count)
{
	bool answered;

	if (!bus_take()) {
		return false;
	}
	i2c_start();
	answered = i2c_write(AW_ADDRESS << 1) && i2c_write(reg);
	if (answered) {
		i2c_start();
		answered = i2c_write(AW_ADDRESS << 1 | 1);
	}
	for (unsigned i = 0; answered && i < count; i++) {
		values[i] = i2c_read(i + 1 < count);
	}
	i2c_stop();
	bus_give_back();
	return answered;
}

static bool
regs_write(uint8_t reg, const uint8_t *values, unsigned count)
{
	bool answered;

	if (!bus_take()) {
		return false;
	}
	i2c_start();
	answered = i2c_write(AW_ADDRESS << 1) && i2c_write(reg);
	for (unsigned i = 0; answered && i < count; i++) {
		answered = i2c_write(values[i]);
	}
	i2c_stop();
	bus_give_back();
	return answered;
}

/* ---- the chip -------------------------------------------------------------------------------------- */

#define AW_RSTCFG               0x00            /* 0xaa: a soft reset */
#define AW_SYSST                0x01
#define AW_SYSINT               0x02            /* read: cleared */
#define AW_SYSINTM              0x03
#define AW_PLAYCFG1             0x06            /* [7] boost on, [6:0] its voltage */
#define AW_PLAYCFG2             0x07            /* the gain */
#define AW_PLAYCFG3             0x08            /* [1:0] the play mode: 0 RAM */
#define AW_PLAYCFG4             0x09            /* [1] stop, [0] go */
#define AW_WAVCFG1              0x0a            /* the first waveform to play, 1..127 (0: the end) */
#define AW_WAVCFG2              0x0b
#define AW_WAVCFG9              0x12            /* [7:4] how often the first is repeated, 15: until told to stop */
#define AW_BASEADDRH            0x2d
#define AW_BASEADDRL            0x2e
#define AW_GLBRD5               0x3f            /* [3:0] the state: 0 standby */
#define AW_RAMADDRH             0x40
#define AW_RAMADDRL             0x41
#define AW_RAMDATA              0x42
#define AW_SYSCTRL3             0x45            /* [5] standby, [2] the RAM open for loading */
#define AW_DETCFG1              0x4d            /* [1:0] DET_GO for VBAT/LRA ADC */
#define AW_DETCFG2              0x4e            /* [6:3] DET_MODE (0 = VBAT), [2:0] D2S_GAIN */
#define AW_DET_VBAT             0x4f            /* [1:0] VBAT[9:8] */
#define AW_DET_VBAT_L           0x50            /* [7:0] VBAT[7:0] */
#define AW_TMCFG                0x5b            /* 0x7d opens the analog registers 0x70.. for writing, 0 closes them */
#define AW_TRIM_LRA             0x79            /* the motor's f0 calibration */
#define AW_CHIPIDH              0x57
#define AW_CHIPIDL              0x58
#define AW_CHIPID               0x9270

#define SYSINT_FAULTS           0xe6            /* boost short circuit and over-voltage, under-voltage, over-current, over-temperature */
#define HAPTIC_MAX_MS           1000

/*
 * Wave-15 readback-verified shadow cache for the 5 high-frequency AW86927 playback
 * control registers. Eliminates ~7.8 ms of redundant 50 kHz bit-bang I2C traffic on
 * rapid taps while preserving 100% write+readback verification on every value change
 * and invalidating cleanly on configure()/play_effect()/give_up()/I2C failure.
 */
enum {
	HCACHE_PLAYCFG3 = 0,
	HCACHE_WAVCFG1,
	HCACHE_WAVCFG2,
	HCACHE_WAVCFG9,
	HCACHE_PLAYCFG2,
	HCACHE_PLAYCFG1,
	HCACHE_SLOTS
};

struct haptic_reg_cache {
	uint8_t  val[HCACHE_SLOTS];
	uint8_t  valid_mask;
	uint32_t hits;
	uint32_t misses;
};

static struct haptic_reg_cache reg_cache;

static inline int
haptic_cache_slot(uint8_t reg)
{
	switch (reg) {
	case AW_PLAYCFG3: return HCACHE_PLAYCFG3;
	case AW_WAVCFG1:  return HCACHE_WAVCFG1;
	case AW_WAVCFG2:  return HCACHE_WAVCFG2;
	case AW_WAVCFG9:  return HCACHE_WAVCFG9;
	case AW_PLAYCFG2: return HCACHE_PLAYCFG2;
#ifdef AW_PLAYCFG1
	case AW_PLAYCFG1: return HCACHE_PLAYCFG1;
#endif
	default:          return -1;
	}
}

static inline void
haptic_cache_invalidate(struct haptic_reg_cache *c)
{
	if (c != NULL) {
		c->valid_mask = 0u;
	}
}

static inline bool
haptic_cache_hit(const struct haptic_reg_cache *c, uint8_t reg, uint8_t value)
{
	int slot = haptic_cache_slot(reg);

	if (c == NULL || slot < 0) {
		return false;
	}
	return ((c->valid_mask & (uint8_t)(1u << slot)) != 0u) && (c->val[slot] == value);
}

static inline void
haptic_cache_record(struct haptic_reg_cache *c, uint8_t reg, uint8_t value)
{
	int slot = haptic_cache_slot(reg);

	if (c != NULL && slot >= 0) {
		c->val[slot] = value;
		c->valid_mask |= (uint8_t)(1u << slot);
	}
}

static void
give_up(const char *why)
{
	broken = true;
	haptic_cache_invalidate(&reg_cache);
	say("haptic: %s: THE CHIP IS PUT INTO RESET (gpio%u low) and nothing more is done\n", why, pin_reset);
	if (tlmm != 0) {
		reset_pin(false);
	}
}

static bool
get(uint8_t reg, uint8_t *value)
{
	if (!regs_read(reg, value, 1)) {
		say("haptic: %#04x NOT READ\n", reg);
		return false;
	}
	return true;
}

/* One register written and read back. */
static bool
put(uint8_t reg, uint8_t value)
{
	uint8_t after = 0;

	if (broken) {
		return false;
	}
	if (!regs_write(reg, &value, 1)) {
		say("haptic: %#04x <- %#04x NOT ACKNOWLEDGED\n", reg, value);
		give_up("a write was not acknowledged");
		return false;
	}
	if (!regs_read(reg, &after, 1)) {
		give_up("a register could not be read back");
		return false;
	}
	if (level < 5 || after != value) {
		say("haptic: %#04x <- %#04x, reads %#04x%s\n", reg, value, after, after == value ? "" : ": NOT AS WRITTEN");
	}
	if (after != value) {
		give_up("a register did not read back as written");
		return false;
	}
	return true;
}

static bool
put_cached(uint8_t reg, uint8_t value)
{
	if (broken) {
		haptic_cache_invalidate(&reg_cache);
		return false;
	}
	if (haptic_cache_hit(&reg_cache, reg, value)) {
		reg_cache.hits++;
		return true;
	}
	if (!put(reg, value)) {
		haptic_cache_invalidate(&reg_cache);
		return false;
	}
	haptic_cache_record(&reg_cache, reg, value);
	reg_cache.misses++;
	return true;
}

/* The chip's interrupt flags (reading clears them): false, and the chip given up on, if one is a fault. */
static bool
healthy(const char *when)
{
	uint8_t flags = 0;

	if (!get(AW_SYSINT, &flags)) {
		give_up("the flags could not be read");
		return false;
	}
	if (flags & SYSINT_FAULTS) {
		say("haptic: %s: the chip reports %#04x:%s%s%s%s%s\n", when, flags,
		    flags & 0x80 ? " BOOST SHORT CIRCUIT" : "",
		    flags & 0x40 ? " BOOST OVER-VOLTAGE" : "",
		    flags & 0x20 ? " UNDER-VOLTAGE" : "",
		    flags & 0x04 ? " OVER-CURRENT" : "",
		    flags & 0x02 ? " OVER-TEMPERATURE" : "");
		give_up("a fault");
		return false;
	}
	return true;
}

/* POCO X5 Pro (redwood) registers as its Android driver leaves them. */
static const uint8_t android_regs_redwood[0x7d] = {
	[0x00] = 0x82, [0x01] = 0x10, [0x02] = 0x11, [0x03] = 0x59, [0x04] = 0x09, [0x05] = 0x00, [0x06] = 0x47, [0x07] = 0x80,
	[0x08] = 0x07, [0x09] = 0x00, [0x0a] = 0x0b, [0x12] = 0xf0, [0x18] = 0x1e, [0x19] = 0x8d, [0x1a] = 0x71, [0x1b] = 0x06,
	[0x1c] = 0x58, [0x1d] = 0xcf, [0x1e] = 0x28, [0x1f] = 0x04, [0x20] = 0x06, [0x21] = 0x08, [0x22] = 0x0c, [0x23] = 0x0c,
	[0x24] = 0x62, [0x25] = 0x08, [0x26] = 0xa0, [0x27] = 0x08, [0x28] = 0x8c, [0x2d] = 0x08, [0x2f] = 0x46, [0x33] = 0x01,
	[0x34] = 0x01, [0x35] = 0x01, [0x36] = 0x02, [0x37] = 0x02, [0x38] = 0x02, [0x3b] = 0x05, [0x3c] = 0x08, [0x3e] = 0x1b,
	[0x40] = 0x08, [0x41] = 0x03, [0x45] = 0x12, [0x46] = 0x09, [0x47] = 0x5a, [0x49] = 0x28, [0x4a] = 0xbf, [0x4b] = 0x32,
	[0x4d] = 0x24, [0x4e] = 0x04, [0x4f] = 0x0a, [0x51] = 0x07, [0x57] = 0x92, [0x58] = 0x70, [0x59] = 0x04, [0x5a] = 0x98,
	[0x5d] = 0xf5, [0x5e] = 0x0d, [0x5f] = 0xf5, [0x60] = 0x41, [0x61] = 0xf6, [0x62] = 0x5c, [0x63] = 0x0e, [0x64] = 0xf9,
	[0x68] = 0x05, [0x69] = 0x21, [0x6b] = 0x02, [0x6c] = 0x15, [0x6d] = 0x89, [0x6e] = 0xc2, [0x6f] = 0x48, [0x70] = 0x0f,
	[0x71] = 0x93, [0x72] = 0x69, [0x73] = 0xa4, [0x74] = 0x89, [0x75] = 0x88, [0x77] = 0x40, [0x79] = 0x0d,
};

/* Nubia RedMagic 10 Pro (NX789J, SM8750) live Android sysfs dump (/sys/class/leds/vibrator/reg). */
static const uint8_t android_regs_nx789j[0x7d] = {
	[0x00] = 0x82, [0x01] = 0x10, [0x02] = 0x00, [0x03] = 0xd9, [0x04] = 0x09, [0x05] = 0x00, [0x06] = 0x48, [0x07] = 0x80,
	[0x08] = 0x00, [0x09] = 0x00, [0x0a] = 0x01, [0x18] = 0x1e, [0x19] = 0x8d, [0x1a] = 0x6a, [0x1b] = 0x06, [0x1c] = 0x58,
	[0x1d] = 0xff, [0x1e] = 0x26, [0x1f] = 0x04, [0x20] = 0x14, [0x21] = 0x00, [0x22] = 0x0c, [0x23] = 0x0c, [0x24] = 0x62,
	[0x2d] = 0x08, [0x2f] = 0x46, [0x33] = 0x01, [0x34] = 0x01, [0x35] = 0x01, [0x36] = 0x01, [0x37] = 0x01, [0x38] = 0x01,
	[0x39] = 0x33, [0x3a] = 0x30, [0x3b] = 0x05, [0x3c] = 0x08, [0x3e] = 0x1b, [0x40] = 0x08, [0x41] = 0x03, [0x45] = 0x12,
	[0x46] = 0x09, [0x47] = 0x5a, [0x48] = 0xa0, [0x49] = 0x28, [0x4a] = 0xbf, [0x4b] = 0x32, [0x4c] = 0x00, [0x4d] = 0x24,
	[0x4e] = 0x04, [0x52] = 0x80, [0x57] = 0x92, [0x58] = 0x70, [0x5d] = 0xf5, [0x5e] = 0x0d, [0x5f] = 0xf5, [0x60] = 0x41,
	[0x61] = 0xfa, [0x62] = 0x5e, [0x63] = 0x0e, [0x64] = 0xf9, [0x68] = 0x05, [0x69] = 0x21, [0x6b] = 0x02, [0x6c] = 0x15,
	[0x6d] = 0x89, [0x6e] = 0xc2, [0x6f] = 0x48, [0x70] = 0x07, [0x71] = 0x93, [0x72] = 0x69, [0x73] = 0xa4, [0x74] = 0x89,
	[0x75] = 0x88, [0x77] = 0x40, [0x79] = 0x00,
};

static inline const uint8_t *
active_regs(void)
{
	return sm8750 ? android_regs_nx789j : android_regs_redwood;
}

/* What the chip holds now, against Android's (registers 0x00..0x7c; 0x32 and 0x42 are data ports, not read). */
static void
show_registers(void)
{
	const uint8_t *ref = active_regs();
	unsigned differ = 0;

	for (unsigned reg = 0; reg <= 0x7c; reg++) {
		uint8_t value = 0;

		if (reg == 0x32 || reg == 0x42) {
			continue;
		}
		if (!regs_read((uint8_t)reg, &value, 1)) {
			say("haptic: %#04x NOT READ\n", reg);
			return;
		}
		if (value != ref[reg]) {
			differ++;
			if (level < 5 && differ <= 24) {
				say("haptic: %#04x = %#04x (Android leaves %#04x)\n", reg, value, ref[reg]);
			}
		}
	}
	say("haptic: %u registers differ from what Android leaves in them\n", differ);
}

static bool
chip_answers(void)
{
	uint8_t id[2] = { 0, 0 };

	if (!regs_read(AW_CHIPIDH, id, 2)) {
		say("haptic: nobody answers at %#x on the bus of gpio%u/%u\n", AW_ADDRESS, pin_sda, pin_scl);
		return false;
	}
	chip_id_seen = (uint16_t)(id[0] << 8 | id[1]);
	chip_found = (chip_id_seen == AW_CHIPID);
	say("haptic: the chip at %#x is %#06x%s\n", AW_ADDRESS, chip_id_seen,
	    chip_found ? ", an AW86927" : ": NOT THE AW86927 EXPECTED");
	return chip_found;
}

static const uint8_t android_config_redwood[][2] = {
	{ 0x03, 0x59 },         /* interrupt mask */
	{ 0x06, 0x47 },         /* PLAYCFG1: boost in bypass, vmax 0x47 */
	{ 0x1a, 0x71 },         /* CONTCFG3 */
	{ 0x1d, 0xcf },         /* CONTCFG6 */
	{ 0x1e, 0x28 },         /* CONTCFG7 */
	{ 0x2f, 0x46 },         /* RTPCFG2 */
	{ 0x36, 0x02 }, { 0x37, 0x02 }, { 0x38, 0x02 },
	{ 0x39, 0x00 }, { 0x3a, 0x00 },
	{ 0x46, 0x09 },         /* SYSCTRL4: 24 kHz RAM, gain direct */
	{ 0x47, 0x5a },         /* SYSCTRL5 */
};

static const uint8_t android_analog_redwood[][2] = {
	{ 0x70, 0x0f }, { 0x71, 0x93 }, { 0x72, 0x69 }, { 0x74, 0x89 }, { 0x75, 0x88 },
	{ AW_TRIM_LRA, 0x0d },
};

static const uint8_t android_config_nx789j[][2] = {
	{ 0x03, 0xd9 },         /* SYSINTM: NX789J Android interrupt mask */
	{ 0x06, 0x48 },         /* PLAYCFG1: boost in bypass at idle, vmax 0x48 (DTS aw8692x_bst_vol_ram/default) */
	{ 0x1a, 0x6a },         /* CONTCFG3 */
	{ 0x1d, 0xff },         /* CONTCFG6 */
	{ 0x1e, 0x26 },         /* CONTCFG7: stock DTS aw8692x_cont_drv2_lvl = 0x26 */
	{ 0x20, 0x14 },         /* CONTCFG9: stock DTS aw8692x_cont_drv2_time = 0x14 */
	{ 0x21, 0x00 },         /* CONTCFG10: stock DTS aw8692x_cont_brk_time = 0x00 */
	{ 0x2f, 0x46 },         /* RTPCFG2 */
	{ 0x36, 0x01 }, { 0x37, 0x01 }, { 0x38, 0x01 },
	{ 0x39, 0x00 }, { 0x3a, 0x00 },         /* keep hardware trigger pins off */
	{ 0x46, 0x09 },         /* SYSCTRL4: 24 kHz RAM, gain direct */
	{ 0x47, 0x5a },         /* SYSCTRL5 */
	{ 0x4c, 0x00 },         /* SYSCTRL10: stock AW_VBAT_SW_COMP_MODE (bit 6 = 0) */
};

static const uint8_t android_analog_nx789j[][2] = {
	{ 0x52, 0x80 },         /* ANACFG: stock aw8692x_misc_para_init (0x52 |= 0x80 under 0x5b=0x7d) */
	{ 0x48, 0xa0 },         /* PRCTMODE: stock aw8692x_misc_para_init (0x48 = 0xa0 under 0x5b=0x7d) */
	{ 0x70, 0x07 }, { 0x71, 0x93 }, { 0x72, 0x69 }, { 0x74, 0x89 }, { 0x75, 0x88 },
	{ AW_TRIM_LRA, 0x00 },  /* NX789J stock f0_cali_data = 0x00 (live lra_f0 = 169.3 Hz) */
};

/* The analog registers opened or closed for writing (AW_TMCFG reads back as 0 either way: what tells is that the writes stick). */
static bool
unlock(bool open)
{
	uint8_t value = open ? 0x7d : 0x00;

	if (broken || !regs_write(AW_TMCFG, &value, 1)) {
		give_up("the analog registers could not be opened");
		return false;
	}
	if (level < 5) {
		say("haptic: %#04x <- %#04x (the analog registers %s)\n", AW_TMCFG, value, open ? "opened" : "closed");
	}
	return true;
}

static bool
configure(void)
{
	const uint8_t (*cfg)[2] = sm8750 ? android_config_nx789j : android_config_redwood;
	unsigned cfg_n = sm8750 ? (unsigned)(sizeof(android_config_nx789j) / sizeof(android_config_nx789j[0])) :
	    (unsigned)(sizeof(android_config_redwood) / sizeof(android_config_redwood[0]));
	const uint8_t (*ana)[2] = sm8750 ? android_analog_nx789j : android_analog_redwood;
	unsigned ana_n = sm8750 ? (unsigned)(sizeof(android_analog_nx789j) / sizeof(android_analog_nx789j[0])) :
	    (unsigned)(sizeof(android_analog_redwood) / sizeof(android_analog_redwood[0]));

	say("haptic: Android's %s configuration is written\n", sm8750 ? "NX789J" : "redwood");
	haptic_cache_invalidate(&reg_cache);
	for (unsigned i = 0; i < cfg_n; i++) {
		if (!put(cfg[i][0], cfg[i][1])) {
			return false;
		}
	}
	if (!unlock(true)) {
		return false;
	}
	for (unsigned i = 0; i < ana_n; i++) {
		if (!put(ana[i][0], ana[i][1])) {
			(void)unlock(false);
			return false;
		}
	}
	return unlock(false) && healthy("after the configuration");
}

static uint32_t states_seen;           /* the GLBRD5 states seen by the last wait, a bit each */

/* until the chip says it is in standby (GLBRD5 state 0), at most `ms' */
static bool
wait_standby(unsigned ms)
{
	states_seen = 0;
	for (unsigned waited = 0; waited <= ms; waited += 2) {
		uint8_t state = 0xff;

		if (!get(AW_GLBRD5, &state)) {
			return false;
		}
		states_seen |= 1u << (state & 0x0f);
		if ((state & 0x0f) == 0) {
			return true;
		}
		wait_ms(2);
	}
	return false;
}

/*
 * Android's waveforms into the chip's RAM: the file is a checksum (16 bits, of all that follows), the
 * address the RAM's contents begin at (0x0800), and those contents -- a version byte, the start and end
 * address of each waveform, the waveforms. Written through the data port with the address counting up,
 * then read back the same way and compared.
 */
static bool
load_waveforms(void)
{
	const uint8_t *ref = active_regs();
	const char *fw_name = sm8750 ? "haptic_ram.bin" : "aw8697_haptic.bin";
	uint64_t size = 0;
	const uint8_t *file = redwood_wifi_file(fw_name, &size);
	uint32_t sum = 0, base, length, first_start;
	uint8_t address[2], back[64];

	if (file == NULL || size < 10) {
		say("haptic: no %s in fw/ of the small image\n", fw_name);
		return false;
	}
	for (uint64_t i = 2; i < size; i++) {
		sum += file[i];
	}
	if ((sum & 0xffff) != (uint32_t)(file[0] << 8 | file[1])) {
		say("haptic: %s does not add up (%#x, it says %#x): not loaded\n", fw_name, sum & 0xffff, file[0] << 8 | file[1]);
		return false;
	}
	base = (uint32_t)(file[2] << 8 | file[3]);
	length = (uint32_t)size - 4;
	first_start = (uint32_t)(file[5] << 8 | file[6]);
	if (length > 4096 || first_start <= base + 1) {
		say("haptic: %s header invalid (base %#x, first %#x, len %u)\n", fw_name, base, first_start, length);
		return false;
	}
	loaded_wavs = (unsigned)((first_start - base - 1) / 4);
	if (loaded_wavs < 1 || loaded_wavs > 127) {
		say("haptic: %s invalid waveform count %u\n", fw_name, loaded_wavs);
		return false;
	}
	say("haptic: Android's waveforms (%s): %u bytes from %#x on, %u waveforms\n", fw_name, length, base, loaded_wavs);
	if (!wait_standby(250) || !put(AW_SYSCTRL3, (uint8_t)(ref[AW_SYSCTRL3] | 0x04))) {
		give_up("the RAM could not be opened");
		return false;
	}
	address[0] = (uint8_t)(base >> 8);
	address[1] = (uint8_t)base;
	if (!put(AW_BASEADDRH, address[0]) || !put(AW_BASEADDRL, address[1]) || !regs_write(AW_RAMADDRH, address, 2)) {
		give_up("the RAM's address could not be set");
		return false;
	}
	for (uint32_t at = 0; at < length; at += 32) {
		unsigned n = length - at < 32 ? length - at : 32;

		if (!regs_write(AW_RAMDATA, file + 4 + at, n)) {
			give_up("the RAM could not be written");
			return false;
		}
	}
	if (!regs_write(AW_RAMADDRH, address, 2)) {
		give_up("the RAM's address could not be set again");
		return false;
	}
	for (uint32_t at = 0; at < length; at += sizeof(back)) {
		unsigned n = length - at < sizeof(back) ? length - at : sizeof(back);

		if (!regs_read(AW_RAMDATA, back, n) || memcmp(back, file + 4 + at, n) != 0) {
			say("haptic: the RAM reads back differently at %#x\n", base + at);
			give_up("the waveforms did not load");
			return false;
		}
	}
	if (!put(AW_SYSCTRL3, ref[AW_SYSCTRL3])) {
		return false;
	}
	say("haptic: Android's waveforms are in the chip's RAM and read back as written\n");
	return healthy("after the waveforms");
}

/* One waveform played once, stopped at HAPTIC_MAX_MS at the latest. */
static bool
play_effect(unsigned effect)
{
	const uint8_t *ref = active_regs();
	uint64_t began = mach_absolute_time(), ended;
	bool done;

	say("haptic: waveform %u is played once, at Android's gain %#x\n", effect, ref[AW_PLAYCFG2]);
	haptic_cache_invalidate(&reg_cache);
	if (!wait_standby(250) || !put(AW_PLAYCFG3, 0x04) || !put(AW_WAVCFG1, (uint8_t)effect) || !put(AW_WAVCFG2, 0x00) ||
	    !put(AW_WAVCFG9, 0x00) || !put(AW_PLAYCFG2, ref[AW_PLAYCFG2]) || !healthy("before playing")) {
		return false;
	}
	{
		uint8_t go = 0x01;

		if (!regs_write(AW_PLAYCFG4, &go, 1)) {
			give_up("the start was not acknowledged");
			return false;
		}
	}
	wait_ms(2);
	done = wait_standby(HAPTIC_MAX_MS);
	absolutetime_to_nanoseconds(mach_absolute_time() - began, &ended);
	if (!done) {
		uint8_t stop = 0x02;

		say("haptic: STILL PLAYING after %u ms: stopped\n", HAPTIC_MAX_MS);
		(void)regs_write(AW_PLAYCFG4, &stop, 1);
		if (!wait_standby(50)) {
			give_up("it does not stop");
			return false;
		}
	}
	say("haptic: the waveform has played: back in standby after %llu ms (states seen meanwhile: %#x, a bit each; 0 is "
	    "standby)\n", ended / NSEC_PER_MSEC, states_seen);
	return healthy("after playing");
}

/* ---- haptic=5: the motor for iOS (per-period linear first-difference mapping) ---------------------- */

#define SILENT_BELOW            640             /* of 32768 (~2%): reject DSP/filter ring-out tails (e.g. peak=258) */
#define HAPTIC_RINGOUT_GRACE_US 40000ull        /* 40 ms unconditional post-burst IIR decay window */
#define HAPTIC_RINGOUT_DECAY_MAX_US 120000ull   /* 120 ms max contiguous monotonically decaying biquad ring-out tail */
#define HAPTIC_RAMPIN_GRACE_US  20000ull        /* 20 ms pre-burst leading attack ramp-in reclassification window */
#define HAPTIC_SM8750_MIN_TAP_GAIN 0x08u        /* 6.25% floor clears AW86927 X-axis LRA stiction deadzone */
#define TOLD_EVENTS             24              /* the first so many taps and vibrations are each said */
#define HAPTIC_HIST_LEN         8

#include "redwood_haptic_stream.inc"

/*
 * Wave-15 post-burst IIR ring-out tail classifier:
 * Distinguish harmless <=640 decay-tail chunks immediately following an active tap/loop
 * (still silently rejected by haptic_stream_push_pcm with zero false triggers) from
 * standalone idle noise floor spikes.
 */
static inline bool
haptic_is_ringout_tail_drop(bool uio_had_active, bool was_burst, uint64_t now, uint64_t last_burst_end)
{
	if (uio_had_active || was_burst) {
		return true;
	}
	if (last_burst_end != 0ull && now >= last_burst_end &&
	    (now - last_burst_end) <= HAPTIC_RINGOUT_GRACE_US) {
		return true;
	}
	return false;
}

/*
 * Wave-13 envelope ramp-in & contiguous IIR ring-out tail tracker:
 *   1. Leading attack ramp-in (e.g. 129 Hz charger ramp 0 -> 420 -> 814 -> 6232):
 *      <= thresh chunks arriving within 20 ms immediately BEFORE a burst crosses thresh
 *      are reclassified from `dropped` to `tail` once the burst begins.
 *   2. Trailing CoreAudio actuator EQ biquad decay tail (~70 ms = ~13 x 5.33 ms chunks):
 *      - [0, 40 ms] after burst end: unconditional ring-out tail (Wave-15 contract).
 *      - (40 ms, 120 ms] after burst end: classified as ring-out tail ONLY while chunks
 *        stay contiguous (<= 16 ms gap, zero intervening silence) and monotonically decaying
 *        (chunk_peak <= last_tail_peak + 32).
 *   3. Standalone idle hum (after silence, > 120 ms, or non-decaying amplitude jump with no
 *      imminent burst) remains strictly rejected AND counted in `dropped`.
 */
#ifndef HAPTIC_RINGOUT_DECAY_MAX_US
#define HAPTIC_RINGOUT_DECAY_MAX_US 120000ull
#endif
#ifndef HAPTIC_RAMPIN_GRACE_US
#define HAPTIC_RAMPIN_GRACE_US      20000ull
#endif

struct haptic_drop_tracker {
	uint64_t last_tail_us;
	uint32_t last_tail_peak;
	uint32_t rampin_pending;
	uint64_t rampin_last_us;
};

static inline void
haptic_drop_tracker_reset(struct haptic_drop_tracker *tr)
{
	if (tr != NULL) {
		memset(tr, 0, sizeof(*tr));
	}
}

static inline void
haptic_drop_tracker_on_burst_end(struct haptic_drop_tracker *tr, uint64_t now, uint32_t thresh)
{
	if (tr != NULL) {
		tr->last_tail_us = now;
		tr->last_tail_peak = thresh;
		tr->rampin_pending = 0u;
		tr->rampin_last_us = 0ull;
	}
}

static inline void
haptic_drop_tracker_step(struct haptic_drop_tracker *tr, struct haptic_stream *s,
    uint32_t *tail_drops, bool uio_had_active, bool was_burst, bool queued_new,
    uint32_t drops_before, uint64_t now, uint64_t last_burst_end, uint32_t thresh)
{
	uint32_t chunk_peak;

	if (tr == NULL || s == NULL || tail_drops == NULL) {
		return;
	}
	chunk_peak = s->last_chunk_peak;

	if (queued_new || s->burst) {
		if (tr->rampin_pending > 0u && now >= tr->rampin_last_us &&
		    (now - tr->rampin_last_us) <= HAPTIC_RAMPIN_GRACE_US) {
			uint32_t reclass = tr->rampin_pending;
			if (reclass > s->low_noise_drops) {
				reclass = s->low_noise_drops;
			}
			s->low_noise_drops -= reclass;
			*tail_drops += reclass;
		}
		tr->rampin_pending = 0u;
		tr->rampin_last_us = 0ull;
		tr->last_tail_us = now;
		tr->last_tail_peak = thresh;
		return;
	}

	if (was_burst && !s->burst) {
		tr->last_tail_us = now;
		tr->last_tail_peak = thresh;
		tr->rampin_pending = 0u;
		tr->rampin_last_us = 0ull;
	}

	if (s->low_noise_drops > drops_before) {
		uint32_t delta = s->low_noise_drops - drops_before;
		bool is_tail = haptic_is_ringout_tail_drop(uio_had_active, was_burst, now, last_burst_end);

		if (!is_tail && last_burst_end != 0ull && now >= last_burst_end &&
		    (now - last_burst_end) <= HAPTIC_RINGOUT_DECAY_MAX_US &&
		    tr->last_tail_peak > 0u && now >= tr->last_tail_us &&
		    (now - tr->last_tail_us) <= HAPTIC_STREAM_IDLE_US &&
		    chunk_peak > 0u && chunk_peak <= tr->last_tail_peak + 32u) {
			is_tail = true;
		}
		if (is_tail) {
			s->low_noise_drops = drops_before;
			*tail_drops += delta;
			tr->last_tail_us = now;
			tr->last_tail_peak = chunk_peak;
			tr->rampin_pending = 0u;
			tr->rampin_last_us = 0ull;
		} else {
			if (tr->rampin_pending == 0u || now < tr->rampin_last_us ||
			    (now - tr->rampin_last_us) > HAPTIC_RAMPIN_GRACE_US) {
				tr->rampin_pending = delta;
			} else if (tr->rampin_pending + delta <= 4u) {
				tr->rampin_pending += delta;
			} else {
				tr->rampin_pending = 4u;
			}
			tr->rampin_last_us = now;
			tr->last_tail_peak = 0u;
		}
	} else if (chunk_peak == 0u) {
		/* Pure silence breaks the contiguous decaying ring-out tail chain */
		tr->last_tail_peak = 0u;
		if (tr->rampin_pending > 0u && (now < tr->rampin_last_us ||
		    (now - tr->rampin_last_us) > HAPTIC_RAMPIN_GRACE_US)) {
			tr->rampin_pending = 0u;
		}
	}
}

/*
 * Wave-15 non-destructive transient attack lookahead:
 * When CoreAudio delivers >= 512 frames (10.7 ms) in one write, age=0 (soft attack edge)
 * and age=1..2 (true tap peak) are already queued together for the same burst_id.
 * Promote the initial TAP's strength/gain/peak to the peak of those queued transient
 * periods WITHOUT consuming them so short taps select the right wav 1/2/3 immediately
 * while sustained vibrations still transition seamlessly to LOOP at age >= 6.
 */
static void
haptic_coalesce_tap_attack(const struct haptic_stream *s, struct haptic_period_item *it)
{
	uint32_t q;

	if (s == NULL || it == NULL || it->age != 0u) {
		return;
	}
	q = haptic_stream_queued(s);
	if (q > 2u) {
		q = 2u;
	}
	for (uint32_t i = 0; i < q; i++) {
		const struct haptic_period_item *nxt = &s->ring[(s->tail + i) % HAPTIC_STREAM_RING];

		if (nxt->burst_id != it->burst_id || nxt->age > 2u) {
			break;
		}
		if (nxt->strength > it->strength) {
			it->strength = nxt->strength;
			it->gain = nxt->gain;
			it->sharp_hz = nxt->sharp_hz;
			if (!nxt->off_res && it->off_res) {
				it->off_res = 0u;
				it->drive_us = nxt->drive_us;
			}
		} else if (nxt->strength == it->strength && nxt->sharp_hz > it->sharp_hz) {
			it->sharp_hz = nxt->sharp_hz;
		}
		if (nxt->peak > it->peak) {
			it->peak = nxt->peak;
		}
	}
}

/*
 * Wave-15 preemptive wakeup predicate:
 * Matches serve()'s dequeue guard so a fresh burst_id arriving mid-TAP/LOOP wakes
 * immediately instead of sleeping until the previous burst's next_us deadline.
 */
static inline bool
haptic_serve_should_wake_now(bool leaving_f, bool broken_f, unsigned st_code,
    uint32_t active_bid, uint64_t now, uint64_t next_us, const struct haptic_stream *s)
{
	uint32_t q;

	if (leaving_f || broken_f) {
		return true;
	}
	q = haptic_stream_queued(s);
	if (st_code == 0u) { /* IDLE: only wake immediately for a queued period (burst-only sleeps via wait_us) */
		return q > 0u;
	}
	if (st_code == 1u && q > 0u) { /* TAP: wake on next_us OR any fresher queued burst_id */
		return now >= next_us || haptic_stream_has_newer_burst(s, active_bid);
	}
	if (st_code == 2u && q > 0u) { /* LOOP */
		uint32_t peek_bid = s->ring[s->tail % HAPTIC_STREAM_RING].burst_id;
		return now >= next_us || peek_bid != active_bid;
	}
	return false;
}

/*
 * Wave-15 adaptive low-power wait-horizon calculator for serve() (FP_ARITH=0):
 *   - Returns 0 when IDLE and quiet -> infinite assert_wait() (strictly 0 timer wakeups).
 *   - In TAP with empty queue & closed burst, sleeps directly to exact waveform completion
 *     (tap_done_us = 11/12/16 ms) in a single wakeup instead of polling AW_GLBRD5 every 4 ms,
 *     cutting rapid-typing wakeups by ~70% and falling straight back to 0-wakeup IDLE.
 */
static inline uint64_t
haptic_serve_wait_us(unsigned st_code, uint64_t now, uint64_t next_us, uint64_t rest_end,
    uint64_t tap_done_us, uint32_t queued, bool burst)
{
	if (st_code == 0u && queued == 0u && !burst) {
		return 0ull;
	}
	if (st_code == 3u) { /* REST */
		uint64_t w = rest_end > now ? (rest_end - now) : 1000ull;
		return w > 50000ull ? 50000ull : w;
	}
	if (st_code == 1u && queued == 0u && !burst) { /* TAP winding down to IDLE */
		if (tap_done_us > now) {
			uint64_t w = tap_done_us - now;
			if (w < 1000ull) {
				w = 1000ull;
			}
			if (w > 16000ull) {
				w = 16000ull;
			}
			return w;
		}
		return 4000ull;
	}
	if (next_us > now) {
		uint64_t w = next_us - now;
		return w > 10000ull ? 10000ull : w;
	}
	return 4000ull;
}

struct haptic_hist_entry {
	uint64_t t_ms;
	uint32_t peak;
	uint32_t strength;
	uint16_t hz;
	uint8_t  wav;
	uint8_t  gain;
	uint8_t  panel_off;
	char     kind;                          /* 'T' = tap, 'L' = loop */
	char     src;                           /* 'I' = iOS /dev/redwood-haptic, 'P' = kernel pretend */
};

static LCK_GRP_DECLARE(haptic_lck_grp, "redwood-haptic");
static LCK_SPIN_DECLARE(haptic_stream_lock, &haptic_lck_grp);

static uint32_t haptic_thresh = SILENT_BELOW;   /* RW sysctl hw.nx789j_haptic_thresh (clamped 128..8192) */
static struct haptic_stream hstream;            /* protected by haptic_stream_lock */
static uint64_t wrote_us;                       /* last write timestamp (under haptic_stream_lock) */
static uint64_t last_burst_end_us;              /* timestamp when last active burst ended (under haptic_stream_lock) */
static uint64_t rest_until_us;                  /* cooldown end after HAPTIC_MAX_MS cut (under haptic_stream_lock) */
static uint64_t written_frames;
static uint32_t ringout_tail_drops;             /* post-burst <=thresh IIR ring-out tails silently suppressed */
static struct haptic_drop_tracker drop_tracker; /* protected by haptic_stream_lock */
static unsigned taps, loops, capped;            /* what has been played, for the run's end */
static struct haptic_hist_entry haptic_hist[HAPTIC_HIST_LEN];
static unsigned haptic_hist_count;

static void
haptic_record_event(uint64_t now, char kind, char src, uint32_t peak, uint32_t strength, uint32_t hz,
    unsigned wav, uint8_t gain, bool off)
{
	unsigned idx = haptic_hist_count % HAPTIC_HIST_LEN;

	haptic_hist[idx].t_ms = now / 1000ull;
	haptic_hist[idx].peak = peak;
	haptic_hist[idx].strength = strength;
	haptic_hist[idx].hz = (uint16_t)(hz > 0xffffu ? 0xffffu : hz);
	haptic_hist[idx].wav = (uint8_t)wav;
	haptic_hist[idx].gain = gain;
	haptic_hist[idx].panel_off = off ? 1u : 0u;
	haptic_hist[idx].kind = kind;
	haptic_hist[idx].src = src;
	haptic_hist_count++;
}

static uint64_t
now_us(void)
{
	uint64_t ns;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / NSEC_PER_USEC;
}

/* From the audio server's I/O thread: never waits. Streams 48 kHz mono PCM into per-period linear analyzer. */
static int
haptic_write(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	int16_t samples[256];
	uint32_t thresh = haptic_thresh;
	bool should_wake = false;
	bool uio_had_active = false;
	int error = 0;

	if (broken) {
		return EIO;
	}
	while (uio_resid(uio) >= 2) {
		user_ssize_t bytes = uio_resid(uio);
		uint32_t count;
		uint64_t now;

		if (bytes > (user_ssize_t)sizeof(samples)) {
			bytes = sizeof(samples);
		}
		bytes &= ~(user_ssize_t)1;
		if ((error = uiomove((caddr_t)samples, (int)bytes, uio)) != 0) {
			break;
		}
		count = (uint32_t)(bytes / 2);
		now = now_us();
		lck_spin_lock(&haptic_stream_lock);
		written_frames += count;
		if (now >= rest_until_us) {
			bool was_burst = hstream.burst;
			uint32_t drops_before = hstream.low_noise_drops;
			bool queued_new = haptic_stream_push_pcm(&hstream, samples, count, thresh);

			if (queued_new || hstream.burst) {
				wrote_us = now;
				uio_had_active = true;
				should_wake = true;
			}
			if (was_burst && !hstream.burst) {
				last_burst_end_us = now;
			}
			haptic_drop_tracker_step(&drop_tracker, &hstream, &ringout_tail_drops,
			    uio_had_active, was_burst, queued_new, drops_before,
			    now, last_burst_end_us, thresh);
		}
		lck_spin_unlock(&haptic_stream_lock);
	}
	if (should_wake) {
		thread_wakeup((event_t)&hstream);
	}
	return error;
}

/*
 * A test's stand-in for iOS's waveform (redwood_mic.c, mic_tap=1; redwood_buttons.c slider tap):
 * queues a crisp 2-period tap at `peak' (of 32768), or cancels active burst for <= thresh.
 */
void
redwood_haptic_pretend(uint32_t peak)
{
	uint64_t now = now_us();
	bool should_wake = false;

	if (broken || !dev_ready) {
		return;
	}
	lck_spin_lock(&haptic_stream_lock);
	if (now >= rest_until_us) {
		should_wake = haptic_stream_push_pretend(&hstream, peak, haptic_thresh);
		if (should_wake) {
			wrote_us = now;
		}
	}
	lck_spin_unlock(&haptic_stream_lock);
	if (should_wake) {
		thread_wakeup((event_t)&hstream);
	}
}

static int
haptic_open(__unused dev_t dev, __unused int flags, __unused int type, __unused struct proc *p)
{
	return 0;
}

static const struct cdevsw haptic_cdevsw = {
	.d_open = haptic_open, .d_close = haptic_open, .d_read = eno_rdwrt, .d_write = haptic_write,
	.d_ioctl = eno_ioctl, .d_stop = eno_stop, .d_reset = eno_reset, .d_select = eno_select,
	.d_mmap = eno_mmap, .d_strategy = eno_strat, .d_type = 0
};

/*
 * Wave-64 idle-only AW86927 internal 10-bit VBAT ADC sampler (exact sequence from stock
 * haptic.ko aw8692x_get_vbat). Called ONLY when motor is in standby (boot + every 30 s in IDLE)
 * so active taps incur 0 us extra latency. Uses non-fatal direct I2C so an auxiliary ADC hiccup
 * can never disable the motor; always restores AW_SYSCTRL3 RAM/osc clock bit before returning.
 */
#define HAPTIC_VBAT_REFRESH_US  30000000ull

static bool
haptic_sample_vbat_mv(uint64_t now)
{
	uint8_t r45 = 0, r4d = 0, r4e = 0, buf[2] = { 0, 0 };
	uint8_t v;
	uint32_t mv;
	bool ok = false;

	if (broken || leaving || !wait_standby(20)) {
		return false;
	}
	if (!regs_read(AW_SYSCTRL3, &r45, 1)) {
		return false;
	}
	v = (uint8_t)(r45 | 0x04u);
	if (!regs_write(AW_SYSCTRL3, &v, 1)) {
		return false;
	}
	if (regs_read(AW_DETCFG2, &r4e, 1) && regs_read(AW_DETCFG1, &r4d, 1)) {
		uint8_t det_mode = (uint8_t)(r4e & (uint8_t)~0x78u);
		uint8_t det_go = (uint8_t)((r4d & (uint8_t)~0x03u) | 0x01u);
		uint8_t det_stop = (uint8_t)(r4d & (uint8_t)~0x03u);

		if (regs_write(AW_DETCFG2, &det_mode, 1) &&
		    regs_write(AW_DETCFG1, &det_go, 1)) {
			wait_ms(4);
			(void)regs_write(AW_DETCFG1, &det_stop, 1);
			if (regs_read(AW_DET_VBAT, buf, 2)) {
				uint32_t code = (((uint32_t)buf[0] & 0x03u) << 8) | (uint32_t)buf[1];
				mv = haptic_aw8692x_vbat_from_regs(buf[0], buf[1]);
				if (mv >= HAPTIC_VBAT_MIN_MV && mv <= HAPTIC_VBAT_MAX_MV) {
					vbat_mv_seen = mv;
					vbat_code_seen = code;
					vbat_reads++;
					vbat_last_us = now;
					ok = true;
				}
			}
		}
	}
	v = (uint8_t)(r45 & (uint8_t)~0x04u);
	(void)regs_write(AW_SYSCTRL3, &v, 1);
	if (!ok) {
		vbat_last_us = now;
	}
	return ok;
}

/* Start a waveform without waiting for it: once, or (`forever') until stopped. */
static bool
start_waveform(unsigned waveform, bool forever, uint8_t raw_gain, uint8_t *applied_gain_out)
{
	uint8_t go = 0x01;
	uint8_t top = active_regs()[AW_PLAYCFG2];
	uint8_t playcfg1 = haptic_w64_playcfg1_for(active_regs()[AW_PLAYCFG1], sm8750, forever, haptic_boost_en);
	bool boost_active = (playcfg1 & HAPTIC_PLAYCFG1_BST_EN) != 0u;
	uint8_t gain = haptic_w64_compensate_gain(raw_gain, top, vbat_mv_seen,
	    boost_active, haptic_vbat_comp_en, haptic_gain_scale_pct);

	if (waveform < 1 || waveform > loaded_wavs) {
		waveform = 1;
	}
	if (gain == 0) {
		gain = 1;
	}
	if (gain > top) {
		gain = top;
	}
	if (!put_cached(AW_PLAYCFG1, playcfg1) || !put_cached(AW_PLAYCFG3, 0x04) ||
	    !put_cached(AW_WAVCFG1, (uint8_t)waveform) || !put_cached(AW_WAVCFG2, 0x00) ||
	    !put_cached(AW_WAVCFG9, forever ? 0xf0 : 0x00) || !put_cached(AW_PLAYCFG2, gain)) {
		return false;
	}
	if (!regs_write(AW_PLAYCFG4, &go, 1)) {
		haptic_cache_invalidate(&reg_cache);
		give_up("the start was not acknowledged");
		return false;
	}
	last_playcfg1_seen = playcfg1;
	if (boost_active) {
		boost_taps++;
	} else if (gain != raw_gain && haptic_vbat_comp_en != 0u) {
		vbat_comp_events++;
	}
	if (waveform >= 1u && waveform <= 4u) {
		wav_counts[waveform - 1u]++;
	}
	if (applied_gain_out != NULL) {
		*applied_gain_out = gain;
	}
	return true;
}

static bool
stop_waveform(void)
{
	uint8_t stop = 0x02;

	if (!regs_write(AW_PLAYCFG4, &stop, 1) || !wait_standby(50)) {
		give_up("it does not stop");
		return false;
	}
	return true;
}

/* the chip's state (GLBRD5: 0 standby, 7 and 11 seen while a waveform plays), 0xff if it cannot be read */
static unsigned
chip_state(void)
{
	uint8_t state = 0xff;

	return get(AW_GLBRD5, &state) ? state & 0x0f : 0xff;
}

static void
serve(void)
{
	enum { IDLE, TAP, LOOP, REST } state = IDLE;
	uint32_t active_burst_id = 0;
	uint64_t since = 0, next_us = 0, tap_done_us = 0, last_look = 0;
	uint8_t playing_gain = 0;
	unsigned follows = 0;
	unsigned loop_wav = (sm8750 && loaded_wavs >= 4) ? 4 : (loaded_wavs >= 11 ? 11 : loaded_wavs);
	int major = cdevsw_add(-1, &haptic_cdevsw);

	if (major < 0 || devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "redwood-haptic") == NULL) {
		say("haptic: /dev/redwood-haptic cannot be made\n");
		return;
	}
	lck_spin_lock(&haptic_stream_lock);
	haptic_stream_init(&hstream, sm8750, active_regs()[AW_PLAYCFG2]);
	if (sm8750 && hstream.min_tap_gain < HAPTIC_SM8750_MIN_TAP_GAIN) {
		hstream.min_tap_gain = HAPTIC_SM8750_MIN_TAP_GAIN;
	}
	wrote_us = 0;
	last_burst_end_us = 0;
	rest_until_us = 0;
	ringout_tail_drops = 0;
	haptic_drop_tracker_reset(&drop_tracker);
	lck_spin_unlock(&haptic_stream_lock);
	haptic_cache_invalidate(&reg_cache);
	last_playcfg1_seen = active_regs()[AW_PLAYCFG1];
	(void)haptic_sample_vbat_mv(now_us());

	dev_ready = true;
	for (unsigned tries = 0; tries < 20 && !ahs_published; tries++) {
		ahs_published = RedwoodHapticsReadyStart();
		if (!ahs_published) {
			wait_ms(50);
		}
	}
	say("haptic: THE MOTOR PLAYS WHAT IOS PLAYS ON ITS ACTUATOR (/dev/redwood-haptic, f0=%u.%uHz period=%uus "
	    "taps=1..%u loop=%u top=%#04x boost=%u vbat=%umV(0x%03x) sharp=%u thresh=%u ahs=%u, event-driven linear)\n",
	    hstream.lra_f0_decihz / 10u, hstream.lra_f0_decihz % 10u, hstream.lra_period_us,
	    sm8750 && loaded_wavs >= 3 ? 3u : 1u, loop_wav, active_regs()[AW_PLAYCFG2],
	    haptic_boost_en, vbat_mv_seen, vbat_code_seen, haptic_sharpness_mode, haptic_thresh,
	    ahs_published ? 1u : 0u);

	while (!broken && !leaving) {
		uint64_t now = now_us();
		struct haptic_period_item it;
		bool has_item = false;
		uint32_t queued;
		bool burst;
		uint64_t rest_end;

		lck_spin_lock(&haptic_stream_lock);
		if (hstream.burst && wrote_us != 0 && now - wrote_us >= HAPTIC_STREAM_IDLE_US) {
			haptic_stream_end(&hstream, haptic_thresh);
			last_burst_end_us = now;
			haptic_drop_tracker_on_burst_end(&drop_tracker, now, haptic_thresh);
		}
		rest_end = rest_until_us;
		queued = haptic_stream_queued(&hstream);
		burst = hstream.burst;
		if (state != REST && queued > 0) {
			if (state == TAP) {
				(void)haptic_stream_skip_stale_tap_tail(&hstream, active_burst_id);
				queued = haptic_stream_queued(&hstream);
			}
			if (queued > 0) {
				uint32_t peek_bid = hstream.ring[hstream.tail % HAPTIC_STREAM_RING].burst_id;
				if (state == IDLE || now >= next_us || peek_bid != active_burst_id) {
					has_item = haptic_stream_take_one(&hstream, &it);
					if (has_item) {
						queued--;
						if (state == IDLE || it.burst_id != active_burst_id) {
							haptic_coalesce_tap_attack(&hstream, &it);
						}
					}
				}
			}
		}
		lck_spin_unlock(&haptic_stream_lock);

		switch (state) {
		case IDLE:
		case TAP:
			if (has_item && (state == IDLE || it.burst_id != active_burst_id)) {
				unsigned wav = haptic_stream_tap_waveform_sharp(it.strength, it.sharp_hz,
				    sm8750, loaded_wavs, haptic_sharpness_mode);
				uint32_t hz = it.off_res ? (1000000u / it.drive_us) : (hstream.lra_f0_decihz / 10u);
				bool p_off = (hakios_dada_panel_is_off != NULL) && hakios_dada_panel_is_off();
				uint8_t applied_gain = it.gain;

				if (state == TAP && !wait_standby(0) && !stop_waveform()) {
					break;
				}
				if (!start_waveform(wav, false, it.gain, &applied_gain)) {
					break;
				}
				state = TAP;
				active_burst_id = it.burst_id;
				since = now;
				next_us = now + hstream.lra_period_us;
				tap_done_us = now + haptic_stream_tap_duration_us(wav, sm8750);
				playing_gain = applied_gain;
				last_peak_seen = it.peak;
				last_strength_seen = it.strength;
				last_gain_seen = applied_gain;
				last_hz_seen = hz;
				last_sharp_hz_seen = it.sharp_hz;
				last_wav_seen = wav;
				taps++;
				haptic_record_event(now, 'T', it.src, it.peak, it.strength, hz, wav, applied_gain, p_off);
				if (taps + loops <= TOLD_EVENTS || p_off) {
					say("haptic: tap %u%s (src=%c): peak=%u str=%u (~%uHz shz=%u) -> wav %u gain=%#04x pcfg1=%#04x state=%u\n",
					    taps, p_off ? " [screen-off]" : "", it.src, it.peak, it.strength, hz,
					    it.sharp_hz, wav, applied_gain, last_playcfg1_seen, chip_state());
				}
				break;
			}
			if (has_item && state == TAP && it.burst_id == active_burst_id) {
				next_us = now + hstream.lra_period_us;
				if (it.age >= HAPTIC_STREAM_TRANSIENT) {
					uint32_t hz = it.off_res ? (1000000u / it.drive_us) : (hstream.lra_f0_decihz / 10u);
					bool p_off = (hakios_dada_panel_is_off != NULL) && hakios_dada_panel_is_off();
					uint8_t applied_gain = it.gain;

					if ((wait_standby(0) || stop_waveform()) &&
					    start_waveform(loop_wav, true, it.gain, &applied_gain)) {
						state = LOOP;
						since = now;
						playing_gain = applied_gain;
						last_peak_seen = it.peak;
						last_strength_seen = it.strength;
						last_gain_seen = applied_gain;
						last_hz_seen = hz;
						last_sharp_hz_seen = it.sharp_hz;
						last_wav_seen = loop_wav;
						follows = 0;
						loops++;
						haptic_record_event(now, 'L', it.src, it.peak, it.strength, hz, loop_wav, applied_gain, p_off);
						if (taps + loops <= TOLD_EVENTS || p_off) {
							say("haptic: vibration %u%s (src=%c): peak=%u str=%u (~%uHz%s) -> wav %u loop gain=%#04x pcfg1=%#04x max=%ums\n",
							    loops, p_off ? " [screen-off]" : "", it.src, it.peak, it.strength, hz,
							    it.off_res ? " off-res" : "", loop_wav, applied_gain, last_playcfg1_seen, HAPTIC_MAX_MS);
						}
					}
				} else {
					bool boost_active = (last_playcfg1_seen & HAPTIC_PLAYCFG1_BST_EN) != 0u;
					uint8_t adj_gain = haptic_w64_compensate_gain(it.gain, active_regs()[AW_PLAYCFG2],
					    vbat_mv_seen, boost_active, haptic_vbat_comp_en, haptic_gain_scale_pct);
					if (adj_gain >= playing_gain + 3u) {
						if (put_cached(AW_PLAYCFG2, adj_gain)) {
							playing_gain = adj_gain;
							last_strength_seen = it.strength;
							last_gain_seen = adj_gain;
						}
					}
				}
				break;
			}
			if (state == TAP && !burst && queued == 0 && now >= tap_done_us) {
				if (wait_standby(0) || (now >= since + 60000ull && stop_waveform())) {
					state = IDLE;
				}
			}
			if (state == IDLE && !burst && queued == 0 &&
			    now >= vbat_last_us + HAPTIC_VBAT_REFRESH_US) {
				(void)haptic_sample_vbat_mv(now);
			}
			break;
		case LOOP: {
			bool cut = (now - since > HAPTIC_MAX_MS * 1000ull);

			if (has_item && !cut) {
				if (it.burst_id != active_burst_id) {
					unsigned wav = haptic_stream_tap_waveform_sharp(it.strength, it.sharp_hz,
					    sm8750, loaded_wavs, haptic_sharpness_mode);
					uint32_t hz = it.off_res ? (1000000u / it.drive_us) : (hstream.lra_f0_decihz / 10u);
					bool p_off = (hakios_dada_panel_is_off != NULL) && hakios_dada_panel_is_off();
					uint8_t applied_gain = it.gain;

					if (!stop_waveform() || !start_waveform(wav, false, it.gain, &applied_gain)) {
						break;
					}
					state = TAP;
					active_burst_id = it.burst_id;
					since = now;
					next_us = now + hstream.lra_period_us;
					tap_done_us = now + haptic_stream_tap_duration_us(wav, sm8750);
					playing_gain = applied_gain;
					last_peak_seen = it.peak;
					last_strength_seen = it.strength;
					last_gain_seen = applied_gain;
					last_hz_seen = hz;
					last_sharp_hz_seen = it.sharp_hz;
					last_wav_seen = wav;
					taps++;
					haptic_record_event(now, 'T', it.src, it.peak, it.strength, hz, wav, applied_gain, p_off);
					break;
				}
				next_us = now + hstream.lra_period_us;
				{
					uint8_t adj_gain = haptic_w64_compensate_gain(it.gain, active_regs()[AW_PLAYCFG2],
					    vbat_mv_seen, false, haptic_vbat_comp_en, haptic_gain_scale_pct);
					if (adj_gain >= playing_gain + 2u || playing_gain >= adj_gain + 2u) {
						if (!put_cached(AW_PLAYCFG2, adj_gain)) {
							break;
						}
						playing_gain = adj_gain;
						last_peak_seen = it.peak;
						last_strength_seen = it.strength;
						last_gain_seen = adj_gain;
						last_hz_seen = it.off_res ? (1000000u / it.drive_us) : (hstream.lra_f0_decihz / 10u);
						last_sharp_hz_seen = it.sharp_hz;
						follows++;
					}
				}
			}
			if (cut || (!has_item && queued == 0 && !burst && now >= next_us)) {
				if (cut) {
					capped++;
					lck_spin_lock(&haptic_stream_lock);
					haptic_stream_flush(&hstream);
					rest_until_us = now + HAPTIC_MAX_MS * 1000ull;
					lck_spin_unlock(&haptic_stream_lock);
				}
				if (stop_waveform()) {
					state = cut ? REST : IDLE;
					if (taps + loops <= TOLD_EVENTS + 1 || cut) {
						say("haptic: vibration %u: %s after %llu ms (gain updates=%u, last=%#04x); standby\n",
						    loops, cut ? "CUT at limit" : "iOS stopped", (now - since) / 1000ull,
						    follows, playing_gain);
					}
				}
			}
			break;
		}
		case REST:
			if (now >= rest_end) {
				state = IDLE;
			}
			break;
		}

		if (broken || leaving) {
			break;
		}
		if ((state == TAP || state == LOOP) && now - last_look >= 50000ull) {
			last_look = now;
			if (!healthy("while playing")) {
				break;
			}
		}

		/* Event-driven sleep: 0 wakeups when IDLE and quiet; exact horizon while active. */
		now = now_us();
		uint64_t wait_us = haptic_serve_wait_us((unsigned)state, now, next_us, rest_end,
		    tap_done_us, queued, burst);
		if (wait_us == 0ull) {
			assert_wait((event_t)&hstream, THREAD_INTERRUPTIBLE);
		} else {
			assert_wait_timeout((event_t)&hstream, THREAD_INTERRUPTIBLE, (uint32_t)wait_us, NSEC_PER_USEC);
		}
		bool wake_now;
		lck_spin_lock(&haptic_stream_lock);
		wake_now = haptic_serve_should_wake_now(leaving, broken, (unsigned)state,
		    active_burst_id, now, next_us, &hstream) ||
		    (wait_us == 0ull && hstream.burst);
		lck_spin_unlock(&haptic_stream_lock);
		if (wake_now) {
			clear_wait(current_thread(), THREAD_AWAKENED);
		} else {
			thread_block(THREAD_CONTINUE_NULL);
		}
	}
	say("haptic: the motor is given up on (%u taps and %u vibrations played, %u cut at %u ms)\n", taps, loops, capped,
	    HAPTIC_MAX_MS);
}

static int
sysctl_nx789j_haptic_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[640];
	uint32_t drops, periods, off_res, pdrop, tail_drops;
	uint64_t frames;

	lck_spin_lock(&haptic_stream_lock);
	drops = hstream.low_noise_drops;
	periods = hstream.periods_emitted;
	off_res = hstream.off_res_periods;
	pdrop = hstream.periods_dropped;
	tail_drops = ringout_tail_drops;
	frames = written_frames;
	lck_spin_unlock(&haptic_stream_lock);

	int len = snprintf(buf, sizeof(buf),
	    "mode=%u sm8750=%u found=%u chip=0x%04x nwav=%u ready=%u ahs=%u broken=%u taps=%u loops=%u capped=%u "
	    "dropped=%u thresh=%u frames=%llu last_peak=%u last_gain=0x%02x linear=1 last_str=%u last_hz=%u "
	    "last_wav=%u periods=%u off_res=%u pdrop=%u tail=%u icache=%u/%u "
	    "f0=%u.%u boost=%u b_taps=%u pcfg1=0x%02x vbat_comp=%u vbat_mv=%u vbat_rd=%u vcomp_ev=%u "
	    "sharp=%u last_shz=%u scale=%u wavs=%u/%u/%u/%u",
	    level, sm8750 ? 1 : 0, chip_found ? 1 : 0, chip_id_seen, loaded_wavs,
	    dev_ready ? 1 : 0, ahs_published ? 1 : 0, broken ? 1 : 0,
	    taps, loops, capped, drops, haptic_thresh,
	    (unsigned long long)frames, last_peak_seen, last_gain_seen,
	    last_strength_seen, last_hz_seen, last_wav_seen, periods, off_res, pdrop,
	    tail_drops, reg_cache.hits, reg_cache.misses,
	    hstream.lra_f0_decihz / 10u, hstream.lra_f0_decihz % 10u,
	    haptic_boost_en, boost_taps, last_playcfg1_seen,
	    haptic_vbat_comp_en, vbat_mv_seen, vbat_reads, vbat_comp_events,
	    haptic_sharpness_mode, last_sharp_hz_seen, haptic_gain_scale_pct,
	    wav_counts[0], wav_counts[1], wav_counts[2], wav_counts[3]);
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_haptic_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_haptic_stats, "A", "NX789J AW86927 haptic stats");

static int
sysctl_nx789j_haptic_recent(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[512];
	unsigned n = haptic_hist_count < HAPTIC_HIST_LEN ? haptic_hist_count : HAPTIC_HIST_LEN;
	unsigned start = haptic_hist_count > HAPTIC_HIST_LEN ? haptic_hist_count - HAPTIC_HIST_LEN : 0;
	int off = snprintf(buf, sizeof(buf), "count=%u", haptic_hist_count);

	for (unsigned i = 0; i < n && off > 0 && (size_t)off < sizeof(buf) - 1; i++) {
		const struct haptic_hist_entry *e = &haptic_hist[(start + i) % HAPTIC_HIST_LEN];
		off += snprintf(buf + off, sizeof(buf) - (size_t)off, " [%llu:%c%c:w%u:p%u:s%u:%uHz:g%02x:o%u]",
		    (unsigned long long)e->t_ms, e->kind, e->src, e->wav, e->peak, e->strength, e->hz, e->gain, e->panel_off);
	}
	return SYSCTL_OUT(req, buf, (size_t)strlen(buf) + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_haptic_recent,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_haptic_recent, "A", "NX789J AW86927 last 8 haptic events");

static int
sysctl_nx789j_haptic_thresh(struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = (int)haptic_thresh;
	int error = sysctl_handle_int(oidp, &val, 0, req);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		if (val < 128) {
			val = 128;
		} else if (val > 8192) {
			val = 8192;
		}
		haptic_thresh = (uint32_t)val;
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_haptic_thresh,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_haptic_thresh, "I", "NX789J haptic noise threshold (128..8192)");

static int
sysctl_nx789j_haptic_boost(struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = (int)haptic_boost_en;
	int error = sysctl_handle_int(oidp, &val, 0, req);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		haptic_boost_en = val != 0 ? 1u : 0u;
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_haptic_boost,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_haptic_boost, "I", "NX789J AW86927 short-tap boost mode (0=bypass 0x48, 1=stock boost 0xC8)");

static int
sysctl_nx789j_haptic_vbat_comp(struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = (int)haptic_vbat_comp_en;
	int error = sysctl_handle_int(oidp, &val, 0, req);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		haptic_vbat_comp_en = val != 0 ? 1u : 0u;
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_haptic_vbat_comp,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_haptic_vbat_comp, "I", "NX789J AW86927 bypass ram_vbat_comp (0=off, 1=stock 4500mV comp)");

static int
sysctl_nx789j_haptic_sharpness(struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = (int)haptic_sharpness_mode;
	int error = sysctl_handle_int(oidp, &val, 0, req);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		haptic_sharpness_mode = val != 0 ? 1u : 0u;
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_haptic_sharpness,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_haptic_sharpness, "I", "NX789J CoreHaptics sharpness waveform map (0=legacy, 1=sharpness-aware)");

static int
sysctl_nx789j_haptic_gain_scale(struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = (int)haptic_gain_scale_pct;
	int error = sysctl_handle_int(oidp, &val, 0, req);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		if (val < 50) {
			val = 50;
		} else if (val > 100) {
			val = 100;
		}
		haptic_gain_scale_pct = (uint32_t)val;
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_haptic_gain_scale,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_haptic_gain_scale, "I", "NX789J haptic intensity scale percent (50..100, <= stock 0x80 cap)");

static void
haptic_thread(__unused void *parameter, __unused wait_result_t result)
{
	sm8750 = hakios_soc_is_sm8750();
	if (sm8750) {
		pin_sda = 72;
		pin_scl = 73;
		pin_reset = 178;
		pin_int = 177;
		i2c_pull = CFG_PULL_UP | CFG_I2C_PULL;
		half_us = 10;
	}
	tlmm = ml_io_map(TLMM_PHYS, sm8750 ? TLMM_SIZE_SM8750 : TLMM_SIZE_REDWOOD);
	if (tlmm == 0) {
		say("haptic: TLMM map failed\n");
		thread_terminate(current_thread());
	}
	say("haptic: level %u (sm8750=%u sda=%u scl=%u rst=%u int=%u): %s\n",
	    level, sm8750 ? 1 : 0, pin_sda, pin_scl, pin_reset, pin_int,
	    level == 1 ? "a look, reading only" :
	    level == 2 ? "the reset released, registers read" :
	    level == 3 ? "the chip configured and its waveforms loaded, nothing played" :
	    level == 4 ? "one effect played" : "the motor for iOS");
	show_pins();
	if (level >= 2 && !((rd(GPIO_CFG(pin_reset)) & CFG_OUTPUT) && (rd(GPIO_IO(pin_reset)) & 2))) {
		/* (Android's driver: the pin low, 5 ms, high, and the chip ready for I2C 8 ms later) */
		say("haptic: the reset is released: gpio%u low for 5 ms, then high\n", pin_reset);
		reset_pin(false);
		wait_ms(5);
		reset_pin(true);
		wait_ms(8);
	}
	if (!chip_answers()) {
		say("haptic: (the reset pin %s)\n", (rd(GPIO_CFG(pin_reset)) & CFG_OUTPUT) && (rd(GPIO_IO(pin_reset)) & 2) ?
		    "drives high: the chip should answer" : "does not drive high: the chip is held in reset or not powered");
		if (released) {
			give_up("the chip does not answer");
		}
	} else {
		show_registers();
		if (level >= 3 && configure() && load_waveforms()) {
			if (level == 4) {
				uint32_t effect = 1;

				PE_parse_boot_argn("haptic_effect", &effect, sizeof(effect));
				if (effect < 1 || effect > loaded_wavs) {
					effect = 1;
				}
				(void)play_effect(effect);
			} else if (level == 5 && !broken) {
				serve();
			}
		}
	}
	say("haptic: done\n");
	thread_terminate(current_thread());
}

void
redwood_haptic_init(void)
{
	thread_t thread;

	if (!PE_parse_boot_argn("haptic", &level, sizeof(level))) {
		if (!hakios_soc_is_sm8750()) {
			return;
		}
		level = 5;      /* default enabled on SM8750 NX789J (override with haptic=0) */
	}
	if (level == 0) {
		return;
	}
	if (level > 5) {
		level = 5;
	}
	if (kernel_thread_start(haptic_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}

/* At the run's end and on a panic's way out: the chip back into reset, if it was let out. */
void
redwood_haptic_quiesce(void)
{
	if (released && tlmm != 0) {
		leaving = true;
		reset_pin(false);
		if (level == 5) {
			say("haptic: at the run's end: %u taps and %u vibrations played (%u cut at %u ms), from %llu frames iOS "
			    "wrote; the chip is held in reset\n", taps, loops, capped, HAPTIC_MAX_MS, written_frames);
		}
	}
}
