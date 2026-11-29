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
static uint8_t last_gain_seen;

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
#define AW_TMCFG                0x5b            /* 0x7d opens the analog registers 0x70.. for writing, 0 closes them */
#define AW_TRIM_LRA             0x79            /* the motor's f0 calibration */
#define AW_CHIPIDH              0x57
#define AW_CHIPIDL              0x58
#define AW_CHIPID               0x9270

#define SYSINT_FAULTS           0xe6            /* boost short circuit and over-voltage, under-voltage, over-current, over-temperature */
#define HAPTIC_MAX_MS           1000

static void
give_up(const char *why)
{
	broken = true;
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
	if (level < 5 || !dev_ready || after != value) {
		say("haptic: %#04x <- %#04x, reads %#04x%s\n", reg, value, after, after == value ? "" : ": NOT AS WRITTEN");
	}
	if (after != value) {
		give_up("a register did not read back as written");
		return false;
	}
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
	[0x1d] = 0xff, [0x1e] = 0x50, [0x1f] = 0x04, [0x20] = 0x06, [0x22] = 0x0c, [0x23] = 0x0c, [0x24] = 0x62, [0x2d] = 0x08,
	[0x2f] = 0x46, [0x33] = 0x01, [0x34] = 0x01, [0x35] = 0x01, [0x36] = 0x01, [0x37] = 0x01, [0x38] = 0x01, [0x39] = 0x33,
	[0x3a] = 0x30, [0x3b] = 0x05, [0x3c] = 0x08, [0x3e] = 0x1b, [0x40] = 0x08, [0x41] = 0x03, [0x45] = 0x12, [0x46] = 0x09,
	[0x47] = 0x5a, [0x48] = 0xa0, [0x49] = 0x28, [0x4a] = 0xbf, [0x4b] = 0x32, [0x4c] = 0x40, [0x4d] = 0x24, [0x4e] = 0x04,
	[0x52] = 0x80, [0x57] = 0x92, [0x58] = 0x70, [0x5d] = 0xf5, [0x5e] = 0x0d, [0x5f] = 0xf5, [0x60] = 0x41, [0x61] = 0xfa,
	[0x62] = 0x5e, [0x63] = 0x0e, [0x64] = 0xf9, [0x68] = 0x05, [0x69] = 0x21, [0x6b] = 0x02, [0x6c] = 0x15, [0x6d] = 0x89,
	[0x6e] = 0xc2, [0x6f] = 0x48, [0x70] = 0x07, [0x71] = 0x93, [0x72] = 0x69, [0x73] = 0xa4, [0x74] = 0x89, [0x75] = 0x88,
	[0x77] = 0x40, [0x79] = 0x00,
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
			if (differ <= 24) {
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
	{ 0x06, 0x48 },         /* PLAYCFG1: boost in bypass, vmax 0x48 (DTS aw8692x_bst_vol_default) */
	{ 0x1a, 0x6a },         /* CONTCFG3 */
	{ 0x1d, 0xff },         /* CONTCFG6 */
	{ 0x1e, 0x50 },         /* CONTCFG7 */
	{ 0x2f, 0x46 },         /* RTPCFG2 */
	{ 0x36, 0x01 }, { 0x37, 0x01 }, { 0x38, 0x01 },
	{ 0x39, 0x00 }, { 0x3a, 0x00 },         /* keep hardware trigger pins off */
	{ 0x46, 0x09 },         /* SYSCTRL4: 24 kHz RAM, gain direct */
	{ 0x47, 0x5a },         /* SYSCTRL5 */
};

static const uint8_t android_analog_nx789j[][2] = {
	{ 0x70, 0x07 }, { 0x71, 0x93 }, { 0x72, 0x69 }, { 0x74, 0x89 }, { 0x75, 0x88 },
	{ AW_TRIM_LRA, 0x00 },  /* NX789J Android f0_cali_data = 0x00 (lra_f0 = 167.2 Hz) */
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
	say("haptic: %#04x <- %#04x (the analog registers %s)\n", AW_TMCFG, value, open ? "opened" : "closed");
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

/* ---- haptic=5: the motor for iOS ------------------------------------------------------------------- */

#define ACTIVE_US               30000           /* a write that was not silence counts for this long */
#define SILENT_BELOW            640             /* of 32768 (~2%): reject DSP/filter ring-out tails (e.g. peak=258) */
#define QUIET_GAP_US            15000           /* continuous silence needed before starting a fresh tap onset */
#define TAP_US                  60000           /* longer than this, and it is a vibration, not a tap */
#define SETTLE_US               8000            /* how long iOS's waveform is listened to before a tap: its loudness */
#define FOLLOW_US               20000           /* how often a vibration's strength follows iOS's */

#define TOLD_EVENTS             24              /* the first so many taps and vibrations are each said */
#define HAPTIC_HIST_LEN         8

struct haptic_hist_entry {
	uint64_t t_ms;
	uint32_t peak;
	uint8_t  gain;
	uint8_t  panel_off;
	char     kind;                          /* 'T' = tap, 'L' = loop */
	char     src;                           /* 'I' = iOS /dev/redwood-haptic, 'P' = kernel pretend */
};

static uint32_t haptic_thresh = SILENT_BELOW;   /* RW sysctl hw.nx789j_haptic_thresh (clamped 128..8192) */
static volatile uint64_t heard_us;              /* when the last write that was not silence came */
static volatile uint64_t quiet_us;              /* when continuous silence passed QUIET_GAP_US */
static volatile uint64_t quiet_since_us;        /* when the current quiet run began (0 = active) */
static volatile uint64_t onset_us;              /* when iOS's last waveform began: the first write not silence after a pause */
static volatile uint32_t heard_peak;            /* the largest sample of that waveform, or since the service last looked */
static volatile char heard_src = 'I';           /* source of current waveform ('I' iOS, 'P' kernel pretend) */
static uint64_t written_frames;
static unsigned taps, loops, capped;            /* what has been played, for the run's end */
static unsigned low_noise_drops;                /* writes with 0 < peak <= haptic_thresh suppressed as noise */
static struct haptic_hist_entry haptic_hist[HAPTIC_HIST_LEN];
static unsigned haptic_hist_count;

static void
haptic_record_event(uint64_t now, char kind, char src, uint32_t peak, uint8_t gain, bool off)
{
	unsigned idx = haptic_hist_count % HAPTIC_HIST_LEN;

	haptic_hist[idx].t_ms = now / 1000ull;
	haptic_hist[idx].peak = peak;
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

/* From the audio server's I/O thread: never waits. Evaluates the full write once to avoid mid-buffer zero-crossing re-onsets. */
static int
haptic_write(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	int16_t samples[256];
	uint32_t write_peak = 0;
	uint64_t write_frames = 0;
	uint32_t thresh = haptic_thresh;
	int error = 0;

	if (broken) {
		return EIO;
	}
	while (uio_resid(uio) >= 2) {
		user_ssize_t bytes = uio_resid(uio);

		if (bytes > (user_ssize_t)sizeof(samples)) {
			bytes = sizeof(samples);
		}
		bytes &= ~(user_ssize_t)1;
		if ((error = uiomove((caddr_t)samples, (int)bytes, uio)) != 0) {
			break;
		}
		for (unsigned i = 0; i < bytes / 2; i++) {
			uint32_t v = samples[i] < 0 ? (uint32_t)-(int32_t)samples[i] : (uint32_t)samples[i];

			write_peak = v > write_peak ? v : write_peak;
		}
		write_frames += (uint64_t)bytes / 2;
	}
	if (write_frames == 0) {
		return error;
	}
	written_frames += write_frames;
	{
		uint64_t now = now_us();

		if (write_peak > thresh) {
			if (heard_us == 0 || quiet_us > heard_us || now - heard_us >= ACTIVE_US) {
				onset_us = now;
				heard_peak = 0;
			}
			quiet_since_us = 0;
			heard_us = now;
			heard_src = 'I';
			if (write_peak > heard_peak) {
				heard_peak = write_peak;
			}
		} else {
			if (write_peak > 0) {
				low_noise_drops++;
			}
			if (quiet_since_us == 0) {
				quiet_since_us = now;
			}
			if (now - quiet_since_us >= QUIET_GAP_US) {
				quiet_us = now;
			}
		}
	}
	return error;
}

/*
 * A test's stand-in for iOS's waveform (redwood_mic.c, mic_tap=1; redwood_buttons.c slider tap): as if
 * a write of this loudness (of 32767) had just come, or silence for 0. The service plays it with all its
 * own limits, as it plays iOS's.
 */
void
redwood_haptic_pretend(uint32_t peak)
{
	uint64_t now = now_us();

	if (peak <= haptic_thresh) {
		quiet_since_us = now;
		quiet_us = now;
		heard_us = 0;
		return;
	}
	if (heard_us == 0 || quiet_us > heard_us || now - heard_us >= ACTIVE_US) {
		onset_us = now;
		heard_peak = 0;
	}
	quiet_since_us = 0;
	heard_us = now;
	heard_src = 'P';
	if (peak > heard_peak) {
		heard_peak = peak;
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

/* Start a waveform without waiting for it: once, or (`forever') until stopped. */
static bool
start_waveform(unsigned waveform, bool forever, uint8_t gain)
{
	uint8_t go = 0x01;

	if (waveform < 1 || waveform > loaded_wavs) {
		waveform = 1;
	}
	if (!put(AW_PLAYCFG3, 0x04) || !put(AW_WAVCFG1, (uint8_t)waveform) || !put(AW_WAVCFG2, 0x00) ||
	    !put(AW_WAVCFG9, forever ? 0xf0 : 0x00) || !put(AW_PLAYCFG2, gain)) {
		return false;
	}
	if (!regs_write(AW_PLAYCFG4, &go, 1)) {
		give_up("the start was not acknowledged");
		return false;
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

/*
 * How strong to play what iOS plays: Android's gain (0x80) from a third of full scale up,
 * scaling gently down to 5/16 (~31%) for weak micro-pulses so subtle iOS ticks do not thump.
 */
static uint8_t
gain_for(uint32_t peak)
{
	uint32_t top = active_regs()[AW_PLAYCFG2], low = top * 5 / 16, third = 32767 / 3;

	return (uint8_t)(peak >= third ? top : low + (top - low) * peak / third);
}

static void
serve(void)
{
	enum { IDLE, TAP, LOOP, REST } state = IDLE;
	uint64_t since = 0, rest_until = 0, last_look = 0, tap_onset = 0, followed = 0;
	uint8_t playing_gain = 0;
	unsigned follows = 0;                   /* how often the vibration playing now has changed strength */
	unsigned tap_wav = 1;
	unsigned loop_wav = (sm8750 && loaded_wavs >= 4) ? 4 : (loaded_wavs >= 11 ? 11 : loaded_wavs);
	int major = cdevsw_add(-1, &haptic_cdevsw);

	if (major < 0 || devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "redwood-haptic") == NULL) {
		say("haptic: /dev/redwood-haptic cannot be made\n");
		return;
	}
	dev_ready = true;
	for (unsigned tries = 0; tries < 20 && !ahs_published; tries++) {
		ahs_published = RedwoodHapticsReadyStart();
		if (!ahs_published) {
			wait_ms(50);
		}
	}
	say("haptic: THE MOTOR PLAYS WHAT IOS PLAYS ON ITS ACTUATOR (/dev/redwood-haptic, tap=%u loop=%u ahs=%u) from here on\n",
	    tap_wav, loop_wav, ahs_published ? 1 : 0);
	while (!broken) {
		uint64_t now = now_us();
		bool active = heard_us != 0 && now - heard_us < ACTIVE_US;
		uint32_t peak = heard_peak;
		uint8_t gain = gain_for(peak);

		switch (state) {
		case IDLE:
		case TAP:
			if (active && onset_us != tap_onset && now - onset_us >= SETTLE_US) {
				uint64_t began = onset_us;
				uint8_t g = gain ? gain : 1;
				char src = heard_src;
				bool p_off = (hakios_dada_panel_is_off != NULL) && hakios_dada_panel_is_off();

				if (state == TAP && !wait_standby(0) && !stop_waveform()) {
					break;
				}
				if (!start_waveform(tap_wav, false, g)) {
					break;
				}
				state = TAP;
				since = now;
				tap_onset = began;
				last_peak_seen = peak;
				last_gain_seen = g;
				taps++;
				haptic_record_event(now, 'T', src, peak, g, p_off);
				if (taps + loops <= TOLD_EVENTS || p_off) {
					wait_ms(4);
					say("haptic: tap %u%s (src=%c): iOS's waveform peaks at %u of 32768: Android's waveform %u at gain %#04x; the "
					    "chip's state %u\n", taps, p_off ? " [screen-off]" : "", src, peak, tap_wav, g, chip_state());
				}
				break;
			}
			if (state == IDLE) {
				break;
			}
			if (active && quiet_us < tap_onset && now - since > TAP_US) {
				uint8_t g = gain ? gain : 1;
				char src = heard_src;
				bool p_off = (hakios_dada_panel_is_off != NULL) && hakios_dada_panel_is_off();

				if (stop_waveform() && start_waveform(loop_wav, true, g)) {
					state = LOOP;
					since = followed = now;
					playing_gain = g;
					last_peak_seen = peak;
					last_gain_seen = g;
					follows = 0;
					loops++;
					heard_peak = 0;
					haptic_record_event(now, 'L', src, peak, g, p_off);
					if (taps + loops <= TOLD_EVENTS || p_off) {
						wait_ms(4);
						say("haptic: vibration %u%s (src=%c): iOS goes on playing (peak %u): Android's waveform %u over and over at "
						    "gain %#04x, %u ms at most; the chip's state %u\n", loops, p_off ? " [screen-off]" : "", src,
						    peak, loop_wav, g, HAPTIC_MAX_MS, chip_state());
					}
				}
			} else if (!active && now - since > TAP_US) {
				state = wait_standby(0) || stop_waveform() ? IDLE : state;
			}
			break;
		case LOOP:
			if (active && now - followed >= FOLLOW_US) {
				followed = now;
				heard_peak = 0;
				if (peak != 0 && (gain > playing_gain + 8 || gain + 8 < playing_gain)) {
					if (!put(AW_PLAYCFG2, gain)) {
						break;
					}
					playing_gain = gain;
					last_peak_seen = peak;
					last_gain_seen = gain;
					follows++;
				}
			}
			if (!active || now - since > HAPTIC_MAX_MS * 1000ull) {
				bool cut = now - since > HAPTIC_MAX_MS * 1000ull;

				if (cut) {
					capped++;
					rest_until = now + HAPTIC_MAX_MS * 1000ull;
				}
				if (stop_waveform()) {
					state = rest_until > now ? REST : IDLE;
					if (taps + loops <= TOLD_EVENTS + 1) {
						say("haptic: vibration %u: %s after %llu ms (its strength changed %u times, last to gain %#04x); "
						    "the chip is in standby\n", loops, cut ? "CUT at the limit" : "iOS stopped, and so does the motor",
						    (now - since) / 1000, follows, playing_gain);
					}
				}
			}
			break;
		case REST:
			if (now >= rest_until) {
				state = IDLE;
			}
			break;
		}
		if (state != IDLE && state != REST && now - last_look > 50000) {
			last_look = now;
			if (!healthy("while playing")) {
				break;
			}
		}
		wait_ms(4);
	}
	say("haptic: the motor is given up on (%u taps and %u vibrations played, %u cut at %u ms)\n", taps, loops, capped,
	    HAPTIC_MAX_MS);
}

static int
sysctl_nx789j_haptic_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[320];
	int len = snprintf(buf, sizeof(buf),
	    "mode=%u sm8750=%u found=%u chip=0x%04x nwav=%u ready=%u ahs=%u broken=%u taps=%u loops=%u capped=%u dropped=%u thresh=%u frames=%llu last_peak=%u last_gain=0x%02x",
	    level, sm8750 ? 1 : 0, chip_found ? 1 : 0, chip_id_seen, loaded_wavs,
	    dev_ready ? 1 : 0, ahs_published ? 1 : 0, broken ? 1 : 0,
	    taps, loops, capped, low_noise_drops, haptic_thresh,
	    (unsigned long long)written_frames, last_peak_seen, last_gain_seen);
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
		off += snprintf(buf + off, sizeof(buf) - (size_t)off, " [%llu:%c%c:p%u:g%02x:o%u]",
		    (unsigned long long)e->t_ms, e->kind, e->src, e->peak, e->gain, e->panel_off);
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
