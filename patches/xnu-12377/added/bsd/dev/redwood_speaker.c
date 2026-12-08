/*
 * The speakers of the POCO X5 Pro (redwood): their two amplifiers. Every address below belongs
 * to this phone, and nothing here is touched unless a boot-arg asks for it.
 *
 * Each speaker has an amplifier of its own, an Awinic AW88261 (chip ID 0x2113, a "smart PA"),
 * set up over I2C -- the bus of the SoC's serial engine 3, GPIO 12 data and 13 clock, on which
 * Android's device tree and its running kernel have these two and nothing else -- and fed by
 * the SoC's first TDM interface ("MI2S 0": GPIO 97 bit clock, 100 frame sync, 99 data out),
 * which the audio DSP drives (redwood_sound.c). In Android's tree the amplifier at 0x35 is
 * "sound-channel 0" and takes slot 0 of the frame (the left channel), the one at 0x34 is
 * channel 1 and takes slot 1; neither has a reset pin.
 *
 * Two uses:
 *
 *   speaker_probe=1    reads registers and nothing else: the pins, the power names (below)
 *   speaker_probe=2    ... and asks the amplifiers who they are (I2C, below)
 *
 *   redwood_speaker_prepare() and the rest (sys/redwood_audio.h), for boot-arg sound=3 of
 *   redwood_sound.c: the amplifiers set up and run exactly as Android's own driver does it
 *   (Xiaomi's redwood-s-oss kernel, techpack/audio/asoc/codecs/aw88263s_m20: aw882xx_device.c,
 *   aw882xx_init.c and aw882xx_pid_2113_reg.h; the phone runs its version 2.0.0), with the
 *   registers' values from Android's own configuration file -- /vendor/etc/aw882xx_acf.bin of
 *   the phone, which userland/build.sh puts into /fw of the system image from fw-audio/ and
 *   which is not in this repository. Its "Music" profile is what Android plays the speakers
 *   with (tinymix: aw_dev_0_prof, aw_dev_1_prof); 55 of its 57 registers read back from the
 *   idle chips under Android exactly as the file has them, and the other two as the driver
 *   leaves them (0x04 powered down and muted, 0x08 with the feedback off).
 *
 * What the driver does and this does the same way, per amplifier:
 *
 *   prepare  reads the chip ID and the four fuse registers; a soft reset (0x55aa into
 *            register 0); the profile's registers, every one but three as the file has them:
 *            0x04 keeps the power-down, amplifier power-down and mute bits as they are and
 *            sets the mute of the power stage ("ULS"), 0x08 has the feedback off, and 0x05 (the
 *            volume) is turned down to the lowest, -90 dB, right after; 0x50 gets the value the
 *            driver works out from the fuses (8192 * (1000 + icalk) / (1000 + vcalk)), which for
 *            this phone's two chips is the value Android left in them
 *   start    only while the TDM clock runs: power-down off, 2 ms, the PLL locked (status bits 0
 *            and 4); amplifier power-down off, 1 ms, the status as the driver wants it (bits 0, 4,
 *            8, 9); the feedback on; the two mutes off; the interrupts read away; the volume
 *            stays at the lowest
 *   volume   stepwise, 6 dB a step (the driver takes one every 100 us), to `below' eighths of a dB
 *            under Android's own level (the profile's 0x05, -2.1 dB, with Android's
 *            aw_dev_N_volume 0) and never above it
 *   stop     the power stage muted, the volume stepped down to the lowest, muted, the feedback
 *            off, 1 ms, amplifier power-down, power-down
 *
 * Every write is said in the log and read back; a value that does not read back as written, a
 * byte nobody acknowledges, or a fault in the status register (under-voltage, over-current of
 * the boost or the output, over-temperature, no clock, the watchdog, over-voltage) has both
 * amplifiers powered down at once (amplifier power-down and power-down, bits 1 and 0 of 0x04)
 * and nothing more done. What is not done, compared with Android: the DSP's Awinic algorithm,
 * which protects the speakers with their calibration (aw882xx_rx_switch); in its place the
 * samples go through redwood_guard.c on their way here. The driver's monitor is done
 * (redwood_speaker_monitor(), below): once a second the chips' temperature and the battery's
 * voltage, and the reduction that the file's table asks for at either.
 *
 * I2C is done by hand: a pin is either pulled low or let go (and the pull-ups raise it), at 100
 * kHz at most. For each register read or written the two pins are taken from the serial engine
 * (function qup03) as GPIOs and given back as they were found right after.
 *
 * Register layouts: the files above, and Linux's sound/soc/codecs/aw88261.c; pins:
 * drivers/pinctrl/qcom/pinctrl-yupik.c of the same kernel and the phone's own device tree.
 */
#ifndef HAKIOS_SPEAKER_HOST_TEST
#include <kern/clock.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <pexpert/pexpert.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/redwood_audio.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_wcomb(vm_offset_t phys_addr, vm_size_t size);
extern kern_return_t thread_terminate(thread_t thread);
extern void loader_log_line(const char *line);
extern bool hakios_soc_is_sm8750(void);

static vm_offset_t tlmm, cmd_db;
static bool sm8750;
static uint32_t probe_level;
static uint32_t speaker_verbose_state = 2u; /* 2: uninitialized; 0: quiet daily (default); 1: verbose reg trace */
static bool leaving;                    /* on a panic's way out: nothing sleeps, nothing is said but to the loader */
static uint16_t seen_chip_id[2];
static uint32_t stat_starts, stat_stops, stat_faults, stat_route_switches;
static int stat_temp[2], stat_vbat[2];
static uint32_t stat_dsp_periods, stat_dsp_refused, stat_dsp_last_st;
static bool stat_dsp_up, stat_amps_active;

static uint32_t
speaker_verbose_enabled(void)
{
	if (speaker_verbose_state == 2u) {
		uint32_t v = 0;

		speaker_verbose_state = (PE_parse_boot_argn("speaker_verbose", &v, sizeof(v)) && v != 0u) ? 1u : 0u;
	}
	return speaker_verbose_state;
}

/* Every line to the loader's log (and USB debug console via a single locked bulk write, safe even on panic). */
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
	loader_log_line(line);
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

/* Waits without sleeping (also with interrupts off, on a panic's way out). */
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
#define TLMM_SIZE               0x100000UL
#define TLMM_SIZE_SM8750        0x102000UL
#define GPIO_CFG(n)             (tlmm + 0x1000UL * (n))         /* [1:0] pull, [5:2] function, [8:6] drive, [9] output */
#define GPIO_IO(n)              (tlmm + 0x1000UL * (n) + 4)     /* bit 0 in, bit 1 out */
#define CFG_PULL_UP             3u
#define CFG_OUTPUT              (1u << 9)
#define CFG_I2C_PULL            (1u << 13)      /* SM8750 TLMM strong I2C hub pull-up (qcom,i2c_pull) */

static unsigned pin_sda = 12;
static unsigned pin_scl = 13;
static uint32_t i2c_pull = CFG_PULL_UP;

#define PIN_SDA                 pin_sda
#define PIN_SCL                 pin_scl

static void
speaker_hw_init(void)
{
	if (tlmm != 0) {
		return;
	}
	sm8750 = hakios_soc_is_sm8750();
	if (sm8750) {
		/* NX789J SM8750: qupv3_hub_i2c3 (i2c@98c000), GPIO70 SDA / GPIO71 SCL + qcom,i2c_pull */
		pin_sda = 70;
		pin_scl = 71;
		i2c_pull = CFG_PULL_UP | CFG_I2C_PULL;
		tlmm = ml_io_map(TLMM_PHYS, TLMM_SIZE_SM8750);
	} else {
		pin_sda = 12;
		pin_scl = 13;
		i2c_pull = CFG_PULL_UP;
		tlmm = ml_io_map(TLMM_PHYS, TLMM_SIZE);
	}
}

static const struct {
	unsigned pin;
	const char *what;
} pins_redwood[] = {
	{ 12, "I2C data" }, { 13, "I2C clock" }, { 97, "MI2S 0 bit clock" }, { 100, "MI2S 0 word select" },
	{ 98, "MI2S 0 data 0" }, { 99, "MI2S 0 data 1" }, { 102, "the amplifier 0x35's interrupt" },
	{ 45, "the amplifier 0x34's interrupt" },
};

static const struct {
	unsigned pin;
	const char *what;
} pins_sm8750[] = {
	{ 70, "I2C data (hub_i2c3)" }, { 71, "I2C clock (hub_i2c3)" },
	{ 126, "I2S0 bit clock" }, { 127, "I2S0 data 0 (TX/VI)" },
	{ 128, "I2S0 data 1 (RX/SPK)" }, { 129, "I2S0 word select" },
};

static void
show_pins(void)
{
	const unsigned count = sm8750 ? (unsigned)(sizeof(pins_sm8750) / sizeof(pins_sm8750[0])) :
	    (unsigned)(sizeof(pins_redwood) / sizeof(pins_redwood[0]));

	for (unsigned i = 0; i < count; i++) {
		unsigned pin = sm8750 ? pins_sm8750[i].pin : pins_redwood[i].pin;
		const char *what = sm8750 ? pins_sm8750[i].what : pins_redwood[i].what;
		uint32_t cfg = rd(GPIO_CFG(pin)), io = rd(GPIO_IO(pin));

		say("speaker: gpio%u (%s): raw=%#x func %u, pull %u, i2c_pull %u, %u mA, %s, reads %u\n", pin, what,
		    cfg, (cfg >> 2) & 15, cfg & 3, (cfg >> 13) & 1, (((cfg >> 6) & 7) + 1) * 2,
		    (cfg & CFG_OUTPUT) ? (io & 2 ? "drives high" : "drives low") : "input", io & 1);
	}
}

static void
show_pins_compact(void)
{
	const unsigned count = sm8750 ? (unsigned)(sizeof(pins_sm8750) / sizeof(pins_sm8750[0])) :
	    (unsigned)(sizeof(pins_redwood) / sizeof(pins_redwood[0]));
	char line[256];
	int at = snprintf(line, sizeof(line), "speaker: pins (sm8750=%u):", sm8750 ? 1u : 0u);

	if (at < 0) {
		return;
	}
	for (unsigned i = 0; i < count && (size_t)at < sizeof(line) - 24u; i++) {
		unsigned pin = sm8750 ? pins_sm8750[i].pin : pins_redwood[i].pin;
		uint32_t cfg = rd(GPIO_CFG(pin)), io = rd(GPIO_IO(pin));
		int n = snprintf(line + at, sizeof(line) - (size_t)at, " g%u=f%u/p%u/r%u",
		    pin, (cfg >> 2) & 15u, cfg & 3u, io & 1u);

		if (n > 0) {
			at += n;
		}
	}
	say("%s\n", line);
}

/* ---- I2C by hand ----------------------------------------------------------------------------------- */

static void
half_bit(void)
{
	spin_us(5);                     /* 100 kHz at most, I2C's standard mode; the bus does not mind slower */
}

/* A line is pulled low (the pin drives 0) or let go (the pin is an input and the pull-up raises it). */
static void
line(unsigned pin, bool high)
{
	wr(GPIO_IO(pin), 0);
	wr(GPIO_CFG(pin), i2c_pull | (high ? 0 : CFG_OUTPUT));
}

static bool
level(unsigned pin)
{
	return rd(GPIO_IO(pin)) & 1;
}

static void
i2c_start(void)
{
	line(PIN_SDA, true);
	line(PIN_SCL, true);
	half_bit();
	line(PIN_SDA, false);
	half_bit();
	line(PIN_SCL, false);
	half_bit();
}

static void
i2c_stop(void)
{
	line(PIN_SDA, false);
	half_bit();
	line(PIN_SCL, true);
	half_bit();
	line(PIN_SDA, true);
	half_bit();
}

/* One bit out (the other side's bit in, if we let the data line go): the clock goes up and down once. */
static bool
i2c_bit(bool out)
{
	bool in;

	line(PIN_SDA, out);
	half_bit();
	line(PIN_SCL, true);
	for (unsigned stretched = 0; !level(PIN_SCL) && stretched < 100; stretched++) {
		half_bit();             /* (a device may hold the clock low until it is ready) */
	}
	half_bit();
	in = level(PIN_SDA);
	line(PIN_SCL, false);
	return in;
}

/* Returns true if the byte was acknowledged. */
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
	i2c_bit(!more);                 /* acknowledge all but the last byte */
	return byte;
}

/*
 * The two pins taken from the serial engine for one transaction, and given back as found. False
 * if the bus is not at rest: then nothing is driven.
 */
static uint32_t taken_cfg[2], taken_io[2];

static bool
bus_take(void)
{
	taken_cfg[0] = rd(GPIO_CFG(PIN_SDA));
	taken_cfg[1] = rd(GPIO_CFG(PIN_SCL));
	taken_io[0] = rd(GPIO_IO(PIN_SDA));
	taken_io[1] = rd(GPIO_IO(PIN_SCL));
	line(PIN_SDA, true);
	line(PIN_SCL, true);
	half_bit();
	if (!level(PIN_SDA) || !level(PIN_SCL)) {
		wr(GPIO_IO(PIN_SDA), taken_io[0] & 2);
		wr(GPIO_IO(PIN_SCL), taken_io[1] & 2);
		wr(GPIO_CFG(PIN_SDA), taken_cfg[0]);
		wr(GPIO_CFG(PIN_SCL), taken_cfg[1]);
		return false;
	}
	return true;
}

static void
bus_give_back(void)
{
	wr(GPIO_IO(PIN_SDA), taken_io[0] & 2);
	wr(GPIO_IO(PIN_SCL), taken_io[1] & 2);
	wr(GPIO_CFG(PIN_SDA), taken_cfg[0]);
	wr(GPIO_CFG(PIN_SCL), taken_cfg[1]);
}

/* A 16-bit register of an Awinic amplifier, most significant byte first. Returns false if nobody answers. */
static bool
register_read(uint8_t address, uint8_t reg, uint16_t *value)
{
	bool answered;

	if (!bus_take()) {
		say("speaker: the I2C bus is not at rest (gpio%u reads %u, gpio%u reads %u): not touched\n", PIN_SDA,
		    level(PIN_SDA), PIN_SCL, level(PIN_SCL));
		return false;
	}
	i2c_start();
	answered = i2c_write((uint8_t)(address << 1)) && i2c_write(reg);
	if (answered) {
		i2c_start();
		answered = i2c_write((uint8_t)(address << 1 | 1));
	}
	if (answered) {
		*value = (uint16_t)(i2c_read(true) << 8);
		*value |= i2c_read(false);
	}
	i2c_stop();
	bus_give_back();
	return answered;
}

static bool
register_write(uint8_t address, uint8_t reg, uint16_t value)
{
	bool answered;

	if (!bus_take()) {
		say("speaker: the I2C bus is not at rest (gpio%u reads %u, gpio%u reads %u): not touched\n", PIN_SDA,
		    level(PIN_SDA), PIN_SCL, level(PIN_SCL));
		return false;
	}
	i2c_start();
	answered = i2c_write((uint8_t)(address << 1)) && i2c_write(reg) && i2c_write((uint8_t)(value >> 8)) &&
	    i2c_write((uint8_t)value);
	i2c_stop();
	bus_give_back();
	return answered;
}
#else /* HAKIOS_SPEAKER_HOST_TEST */
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static bool leaving;
static uint16_t seen_chip_id[2];
static uint32_t stat_starts, stat_stops, stat_faults, stat_route_switches;
static int stat_temp[2], stat_vbat[2];
static bool stat_amps_active;

extern bool host_i2c_read(uint8_t address, uint8_t reg, uint16_t *value);
extern bool host_i2c_write(uint8_t address, uint8_t reg, uint16_t value);
extern void host_wait_ms(uint32_t ms);

static uint32_t host_say_lines;

static int
say(const char *format, ...)
{
	(void)format;
	host_say_lines++;
	return 0;
}

static void
wait_ms(uint32_t ms)
{
	host_wait_ms(ms);
}

static void
speaker_hw_init(void)
{
}

static void
show_pins(void)
{
}

static void
show_pins_compact(void)
{
	say("speaker: pins (compact)\n");
}

static bool
register_read(uint8_t address, uint8_t reg, uint16_t *value)
{
	return host_i2c_read(address, reg, value);
}

static bool
register_write(uint8_t address, uint8_t reg, uint16_t value)
{
	return host_i2c_write(address, reg, value);
}

static uint32_t
speaker_verbose_enabled(void)
{
	return 0u;
}
#endif /* HAKIOS_SPEAKER_HOST_TEST */

/* ---- Pure Wave-4 speaker daily log-noise filter (host-testable, FP_ARITH=0) ---- */
static inline bool
speaker_reg_trace_enabled(uint32_t verbose, bool readback_match)
{
	/* Always emit register mismatches/errors; suppress routine OK readbacks unless speaker_verbose=1. */
	return !readback_match || verbose != 0u;
}

static inline bool
speaker_step_trace_enabled(uint32_t verbose, bool abnormal)
{
	/* Always emit abnormal/fault/timeout steps; suppress routine start/stop/volume steps unless speaker_verbose=1. */
	return abnormal || verbose != 0u;
}
/* ---- End pure Wave-4 speaker daily log-noise filter ---- */

/* ---- Pure Wave-19 speaker daily quiet log-policy helpers (host-testable, FP_ARITH=0) ---- */
static inline bool
speaker_monitor_row_log_enabled(uint32_t verbose, uint16_t less)
{
	/* Emit ACF monitor table rows only when speaker_verbose=1 or the row applies non-zero derating. */
	return verbose != 0u || less != 0u;
}

static inline bool
speaker_lifecycle_log_enabled(uint32_t verbose, bool first_start)
{
	/* Emit routine RUNS/POWERED-DOWN notices only on first boot bring-up or speaker_verbose=1; faults always log. */
	return verbose != 0u || first_start;
}

static inline bool
speaker_monitor_log_enabled(uint32_t verbose, bool tell, uint32_t less, uint32_t last_less)
{
	/* Always emit thermal/vbat derating transitions immediately; suppress repetitive 0.000 dB normal snapshots. */
	if (less != last_less) {
		return true;
	}
	return tell && (verbose != 0u || less != 0u);
}
/* ---- End pure Wave-19 speaker daily quiet log-policy helpers ---- */

static const char *
amplifier_name(uint16_t id)
{
	switch (id) {
	case 0x1852: return "AW88194/AW88195";
	case 0x2013: return "AW88264";
	case 0x2032: return "AW88266";
	case 0x2049: return "AW88395";
	case 0x2055: return "AW88256";
	case 0x2066: return "AW88166";
	case 0x2071: return "AW88350";
	case 0x2113: return "AW88261";
	case 0x2183: return "AW88399";
	case 0x2308: return "AW88230";
	}
	return "an amplifier this list does not know";
}

/* ---- the amplifiers, as Android's driver runs them -------------------------------------------------- */

#define AW_ID                   0x00            /* reads the chip ID; 0x55aa written resets the chip */
#define AW_ID_AW88261           0x2113
#define AW_SOFT_RESET           0x55aa
#define AW_SYSST                0x01
#define AW_SYSINT               0x02            /* read: cleared */
#define AW_SYSINTM              0x03
#define AW_SYSCTRL              0x04
#define AW_SYSCTRL2             0x05            /* [9:0] the volume, attenuation: [9:6] 6 dB steps, [5:0] eighths of a dB */
#define AW_I2SCTRL3             0x08
#define AW_VBAT                 0x21            /* [9:0] the battery's voltage as the amplifier sees it: x 6025 / 1023 mV */
#define AW_TEMP                 0x22            /* [9:0] the amplifier's temperature, degrees Celsius, two's complement */
#define AW_PVDD                 0x23            /* [9:0] its boosted supply */
#define AW_ISNDAT               0x24            /* the current and voltage sense, as last measured */
#define AW_VSNDAT               0x25
#define AW_DBGCTRL              0x14
#define AW_VSNTM1               0x50
#define AW_EFRH4                0x78
#define AW_EFRH3                0x79
#define AW_EFRL4                0x7c
#define AW_EFRL3                0x7d

#define SYSCTRL_PWDN            (1u << 0)
#define SYSCTRL_AMPPD           (1u << 1)
#define SYSCTRL_RCV_MODE        (1u << 7)       /* AW88261 hardware receiver (earpiece) protection mode */
#define SYSCTRL_HMUTE           (1u << 8)
#define SYSCTRL_ULS_HMUTE       (1u << 14)
#define I2SCTRL3_TXEN           (1u << 6)
#define DBGCTRL_EF_OR           (1u << 3)       /* the fuses' two copies are or-ed; else and-ed */
#define SYSINTM_DEFAULT         0xffff

#define SYSST_PLLS              (1u << 0)
#define SYSST_OTHS              (1u << 1)
#define SYSST_OCDS              (1u << 3)
#define SYSST_CLKS              (1u << 4)
#define SYSST_NOCLKS            (1u << 5)
#define SYSST_WDS               (1u << 6)
#define SYSST_SWS               (1u << 8)
#define SYSST_BSTS              (1u << 9)
#define SYSST_BSTOCS            (1u << 11)
#define SYSST_UVLS              (1u << 14)
#define SYSST_OVP2S             (1u << 15)
#define SYSST_PLL_CHECK         (SYSST_CLKS | SYSST_PLLS)
#define SYSST_CHECK             (SYSST_BSTS | SYSST_SWS | SYSST_CLKS | SYSST_PLLS)
#define SYSST_FAULTS            (SYSST_OVP2S | SYSST_UVLS | SYSST_BSTOCS | SYSST_WDS | SYSST_NOCLKS | SYSST_OCDS | SYSST_OTHS)

#define VOLUME_LOWEST           (90 * 8)        /* the driver's "mute volume", in eighths of a dB */
#define VOLUME_STEP             (6 * 8)
#define STATUS_TRIES            10              /* the driver's AW_DEV_SYSST_CHECK_MAX, 2 ms apart */

/* Android's configuration file ("ACF", Awinic's format; Linux: sound/soc/codecs/aw88395/aw88395_lib.c) */
#define ACF_PROFILE_MUSIC       0
#define ACF_PROFILE_RECEIVER    10              /* NX789J stock aw882xx_acf.bin: RCV_MODE=1, -13.500 dB */
#define ACF_DATA_REGISTERS      4               /* a block with a header of its own and registers in it */
#define ACF_DATA_MONITOR        10              /* the driver's "monitor": what to do when the chip is cold or the battery low */
#define MONITOR_ROWS            8
#define ACF_BLOCK_HEADER        0x3c

/* Output route modes: 0=dual speaker (Music), 1=top earpiece (Receiver profile=10), 2=external BT/USB-C (both OFF) */
#define REDWOOD_SPK_ROUTE_SPEAKER   0u
#define REDWOOD_SPK_ROUTE_RECEIVER  1u
#define REDWOOD_SPK_ROUTE_EXTERNAL  2u
#define REDWOOD_SPK_EARPIECE_IDX    1u          /* top amplifier: 0x34, dev=1, slot 1 (Right channel) */

struct amplifier_profile {
	uint16_t regs[64][2];           /* register, value */
	unsigned count;
	uint16_t sysctrl;               /* what the profile has for 0x04, 0x08 and 0x05 */
	uint16_t i2sctrl3;
	uint16_t volume_at;             /* Android's level: from the profile's 0x05, in eighths of a dB of attenuation */
	uint16_t volume_high;           /* the profile's bits 15:10 of 0x05, which the volume leaves as they are */
	bool valid;
};

struct amplifier {
	uint8_t address;
	unsigned device;                /* the file's device number for it (Android's sound-channel) */
	const char *where;
	struct amplifier_profile music_prof;    /* profile=0: stock Music stereo speaker configuration */
	struct amplifier_profile rcv_prof;      /* profile=10: stock Receiver hardware earpiece configuration */
	const struct amplifier_profile *active_prof;
	uint16_t vcalb;                 /* efuse-derived 0x50 calibration preserved across profile switches */
	uint16_t volume;                /* where it is now */
	bool prepared, started, start_logged;
	/* the monitor's tables (from the file) and what was last seen */
	struct { int16_t min, max; uint16_t less; } temp_rows[MONITOR_ROWS], vbat_rows[MONITOR_ROWS];
	unsigned temp_count, vbat_count, looks;
	int temps[3], vbats[3];
	int temp_row, vbat_row;
	uint32_t last_less;
};

static struct amplifier amplifiers[2] = {
	{ .address = 0x35, .device = 0, .where = "0x35, slot 0", .temp_row = -1, .vbat_row = -1 },
	{ .address = 0x34, .device = 1, .where = "0x34, slot 1", .temp_row = -1, .vbat_row = -1 },
};
static bool broken;                     /* something went wrong: both have been powered down, nothing more is done */
static uint32_t active_route = REDWOOD_SPK_ROUTE_SPEAKER;
static uint32_t last_below;

bool redwood_speaker_set_route(uint32_t route);
uint32_t redwood_speaker_get_route(void);
bool redwood_speaker_has_receiver_profile(void);
bool redwood_speaker_prepare(const uint8_t *acf, uint64_t size);
bool redwood_speaker_start(void);
bool redwood_speaker_volume(uint32_t below, uint32_t step_ms);
bool redwood_speaker_healthy(void);
uint32_t redwood_speaker_monitor(bool tell);
void redwood_speaker_stop(void);
void redwood_speaker_quiesce(void);

static inline bool
amp_enabled_for_route(unsigned idx, uint32_t route)
{
	if (route == REDWOOD_SPK_ROUTE_EXTERNAL) {
		return false;
	}
	if (route == REDWOOD_SPK_ROUTE_RECEIVER) {
		return idx == REDWOOD_SPK_EARPIECE_IDX;
	}
	return idx < 2u;
}

static inline const struct amplifier_profile *
amp_target_profile(const struct amplifier *a, uint32_t route)
{
	if (route == REDWOOD_SPK_ROUTE_RECEIVER) {
		return &a->rcv_prof;
	}
	return &a->music_prof;
}

static uint32_t
le32(const uint8_t *p)
{
	return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/*
 * The driver's monitor for one amplifier (Android has it on: aw_dev_N_monitor), from the file: every second it
 * reads the chip's temperature and the battery's voltage, and a table says what to do for each range of them.
 * This file's: at 7 to 100 degrees nothing; at 2 to 5 degrees 3 dB less, at -2 to 0 4.5 dB, at -50 to -5 8 dB (and
 * a lower current limit for the boost, which is not done here); from 3.85 V nothing, at 3.65 to 3.75 V and up to
 * 3.55 V a lower "vmax" for the DSP's algorithm, which does not run here. In its temperature rows a vmax goes with
 * each reduction of the volume, so the battery rows' vmax is turned into a volume reduction in the same proportion
 * (the first temperature row's: 3 dB for its vmax): 1.6 and 3.1 dB. Between the ranges the last one holds.
 *   block: checksum (of the bytes after it), version, chip name[16], ui version, the time and count of looks,
 *   switches, then for the temperatures and for the voltages each: a value, the number of rows, a row's size and
 *   the rows' offset; a row: int16 lowest, int16 highest, uint16 boost current, uint16 reduction (eighths of a
 *   dB), int32 vmax
 */
static void
acf_monitor(uint16_t device, const uint8_t *block, uint32_t length)
{
	struct amplifier *a = NULL;
	uint32_t sum = 0, temp_count, temp_size, temp_at, vbat_count, vbat_size, vbat_at;
	int64_t per_eighth = 0;

	for (unsigned i = 0; i < 2; i++) {
		if (amplifiers[i].device == device) {
			a = &amplifiers[i];
		}
	}
	if (a == NULL || length < 0x48) {
		return;
	}
	for (uint32_t i = 4; i < length; i++) {
		sum += block[i];
	}
	temp_count = le32(block + 0x2c);
	temp_size = le32(block + 0x30);
	temp_at = le32(block + 0x34);
	vbat_count = le32(block + 0x3c);
	vbat_size = le32(block + 0x40);
	vbat_at = le32(block + 0x44);
	if (sum != le32(block) || temp_size < 12 || vbat_size < 12 || temp_count > MONITOR_ROWS || vbat_count > MONITOR_ROWS ||
	    temp_at + temp_count * temp_size > length || vbat_at + vbat_count * vbat_size > length) {
		say("speaker: device %u's monitor table is not of the shape known: not used\n", device);
		return;
	}
	for (uint32_t i = 0; i < temp_count; i++) {
		const uint8_t *row = block + temp_at + i * temp_size;
		int32_t vmax = (int32_t)le32(row + 8);

		a->temp_rows[i].min = (int16_t)(row[0] | row[1] << 8);
		a->temp_rows[i].max = (int16_t)(row[2] | row[3] << 8);
		a->temp_rows[i].less = (uint16_t)(row[6] | row[7] << 8);
		if (per_eighth == 0 && a->temp_rows[i].less != 0 && vmax < 0) {
			per_eighth = -(int64_t)vmax / a->temp_rows[i].less;
		}
	}
	for (uint32_t i = 0; i < vbat_count; i++) {
		const uint8_t *row = block + vbat_at + i * vbat_size;
		int32_t vmax = (int32_t)le32(row + 8);

		a->vbat_rows[i].min = (int16_t)(row[0] | row[1] << 8);
		a->vbat_rows[i].max = (int16_t)(row[2] | row[3] << 8);
		a->vbat_rows[i].less = (uint16_t)(row[6] | row[7] << 8);
		if (vmax < 0 && per_eighth > 0) {
			a->vbat_rows[i].less += (uint16_t)((-(int64_t)vmax + per_eighth / 2) / per_eighth);
		}
	}
	a->temp_count = temp_count;
	a->vbat_count = vbat_count;
	for (uint32_t i = 0; i < temp_count; i++) {
		if (speaker_monitor_row_log_enabled(speaker_verbose_enabled(), a->temp_rows[i].less)) {
			say("speaker: the amplifier %s's monitor: at %d to %d degrees, %u.%03u dB less\n", a->where,
			    a->temp_rows[i].min, a->temp_rows[i].max, a->temp_rows[i].less / 8,
			    a->temp_rows[i].less % 8 * 125);
		}
	}
	for (uint32_t i = 0; i < vbat_count; i++) {
		if (speaker_monitor_row_log_enabled(speaker_verbose_enabled(), a->vbat_rows[i].less)) {
			say("speaker: the amplifier %s's monitor: at %d to %d mV, %u.%03u dB less\n", a->where,
			    a->vbat_rows[i].min, a->vbat_rows[i].max, a->vbat_rows[i].less / 8,
			    a->vbat_rows[i].less % 8 * 125);
		}
	}
}

static bool
acf_validate_profile(const struct amplifier *a, struct amplifier_profile *p, const char *label, bool require_rcv)
{
	bool have[3] = { false, false, false };

	p->valid = false;
	if (p->count == 0 || p->count > 64) {
		return false;
	}
	for (unsigned r = 0; r < p->count; r++) {
		uint16_t reg = p->regs[r][0], value = p->regs[r][1];

		if (reg == AW_SYSCTRL) {
			p->sysctrl = value;
			have[0] = true;
		} else if (reg == AW_I2SCTRL3) {
			p->i2sctrl3 = value;
			have[1] = true;
		} else if (reg == AW_SYSCTRL2) {
			/* the driver's aw_pid_2113_reg_val_to_db() */
			p->volume_at = (uint16_t)(((value & 0x3ff) >> 6) * VOLUME_STEP + (value & 0x3f));
			p->volume_high = value & 0xfc00;
			have[2] = true;
		} else if (reg == AW_ID || reg >= 0x70) {
			say("speaker: device %u's %s profile writes register %#x, which is not one of the configuration's\n",
			    a->device, label, reg);
			return false;
		}
	}
	if (!have[0] || !have[1] || !have[2] || p->volume_at >= VOLUME_LOWEST) {
		return false;
	}
	if (require_rcv) {
		/* Safety guard: hardware receiver profile MUST enable RCV_MODE and never exceed Music level */
		if ((p->sysctrl & SYSCTRL_RCV_MODE) == 0 ||
		    (a->music_prof.valid && p->volume_at < a->music_prof.volume_at)) {
			say("speaker: device %u's Receiver profile rejected (sysctrl=%#06x vol=%u < music %u)\n",
			    a->device, p->sysctrl, p->volume_at, a->music_prof.volume_at);
			return false;
		}
	}
	p->valid = true;
	return true;
}

/* The "Music" (profile=0) and optional "Receiver" (profile=10) profiles of every amplifier, from the file. */
static bool
acf_profiles(const uint8_t *acf, uint64_t size)
{
	uint32_t entry_size, entries, at;

	if (acf == NULL || size < 0x50 || size > 0x100000) {
		say("speaker: the configuration file is %llu bytes: not one of Awinic's\n", size);
		return false;
	}
	entry_size = le32(acf + 0x34);
	entries = le32(acf + 0x38);
	at = le32(acf + 0x3c);
	if (entries == 0 || entries > 64 || entry_size % entries != 0 || entry_size / entries < 0x30 ||
	    (uint64_t)at + entry_size > size) {
		say("speaker: the configuration file's table (%u entries, %u bytes at %#x) is not of a shape known\n", entries,
		    entry_size, at);
		return false;
	}
	for (uint32_t e = 0; e < entries; e++) {
		const uint8_t *entry = acf + at + e * (entry_size / entries);
		char name[17];
		uint16_t device = (uint16_t)(entry[20] | entry[21] << 8), profile = (uint16_t)(entry[26] | entry[27] << 8);
		uint32_t kind = le32(entry + 28), length = le32(entry + 32), offset = le32(entry + 36);
		uint32_t checksum, sum = 0, data_length, count;
		const uint8_t *block = acf + offset;
		struct amplifier *a = NULL;
		struct amplifier_profile *dst = NULL;
		bool is_rcv = (profile == ACF_PROFILE_RECEIVER);

		memcpy(name, entry + 4, 16);
		name[16] = 0;
		if (kind == ACF_DATA_MONITOR) {
			acf_monitor(device, acf + offset, (uint64_t)offset + length <= size ? length : 0);
			continue;
		}
		if (kind != ACF_DATA_REGISTERS ||
		    (profile != ACF_PROFILE_MUSIC && profile != ACF_PROFILE_RECEIVER) ||
		    strcmp(name, "aw88261") != 0) {
			continue;
		}
		for (unsigned i = 0; i < 2; i++) {
			if (amplifiers[i].device == device) {
				a = &amplifiers[i];
			}
		}
		if (a == NULL || (uint64_t)offset + length > size || length < ACF_BLOCK_HEADER + 4) {
			say("speaker: the configuration file's entry %u (device %u, profile %u) does not fit\n", e, device, profile);
			if (!is_rcv) {
				return false;
			}
			continue;
		}
		checksum = le32(block);
		data_length = le32(block + 0x10);
		count = le32(block + ACF_BLOCK_HEADER);
		if (ACF_BLOCK_HEADER + data_length > length || data_length != 4 + 4 * count || count > 64 ||
		    le32(block + 0x20) != 2 || le32(block + 0x24) != 2) {
			say("speaker: device %u's %s profile is not a list of 16-bit registers (%u bytes, %u registers)\n", device,
			    is_rcv ? "Receiver" : "Music", data_length, count);
			if (!is_rcv) {
				return false;
			}
			continue;
		}
		for (uint32_t i = 4; i < ACF_BLOCK_HEADER + data_length; i++) {
			sum += block[i];
		}
		if (sum != checksum) {
			say("speaker: device %u's %s profile does not add up (%#x, the file says %#x)\n", device,
			    is_rcv ? "Receiver" : "Music", sum, checksum);
			if (!is_rcv) {
				return false;
			}
			continue;
		}
		dst = is_rcv ? &a->rcv_prof : &a->music_prof;
		memset(dst, 0, sizeof(*dst));
		dst->count = count;
		for (uint32_t i = 0; i < count; i++) {
			const uint8_t *pair = block + ACF_BLOCK_HEADER + 4 + 4 * i;

			dst->regs[i][0] = (uint16_t)(pair[0] | pair[1] << 8);
			dst->regs[i][1] = (uint16_t)(pair[2] | pair[3] << 8);
		}
	}
	for (unsigned i = 0; i < 2; i++) {
		struct amplifier *a = &amplifiers[i];

		if (!acf_validate_profile(a, &a->music_prof, "Music", false)) {
			say("speaker: no usable Music profile for device %u (the amplifier at %#x) in the configuration file\n",
			    a->device, a->address);
			return false;
		}
		if (a->rcv_prof.count > 0 && acf_validate_profile(a, &a->rcv_prof, "Receiver", true)) {
			say("speaker: %s: Music %u regs (-%u.%03u dB) + Receiver profile (profile=10) %u regs (RCV_MODE=1, -%u.%03u dB)\n",
			    a->where, a->music_prof.count, a->music_prof.volume_at / 8, a->music_prof.volume_at % 8 * 125,
			    a->rcv_prof.count, a->rcv_prof.volume_at / 8, a->rcv_prof.volume_at % 8 * 125);
		} else {
			a->rcv_prof.valid = false;
			say("speaker: %s: Music %u regs (-%u.%03u dB)\n", a->where,
			    a->music_prof.count, a->music_prof.volume_at / 8, a->music_prof.volume_at % 8 * 125);
		}
	}
	return true;
}

/* Both powered down at once, without the driver's ceremony: a fault, or a value that did not stick. */
static void
power_down_now(const char *why)
{
	broken = true;
	stat_faults++;
	stat_amps_active = false;
	say("speaker: %s: BOTH AMPLIFIERS ARE POWERED DOWN AT ONCE (0x04: amplifier power-down and power-down set)\n", why);
	for (unsigned i = 0; i < 2; i++) {
		struct amplifier *a = &amplifiers[i];
		uint16_t value = 0, after = 0;

		if (!a->prepared && !a->started) {
			continue;
		}
		if (!register_read(a->address, AW_SYSCTRL, &value)) {
			value = a->active_prof != NULL ? a->active_prof->sysctrl : a->music_prof.sysctrl;
		}
		value |= SYSCTRL_PWDN | SYSCTRL_AMPPD | SYSCTRL_HMUTE;
		if (!register_write(a->address, AW_SYSCTRL, value) || !register_read(a->address, AW_SYSCTRL, &after)) {
			say("speaker: the amplifier %s: 0x04 <- %#06x NOT ACKNOWLEDGED\n", a->where, value);
		} else if (speaker_reg_trace_enabled(speaker_verbose_enabled(), after == value)) {
			say("speaker: the amplifier %s: 0x04 <- %#06x, reads %#06x\n", a->where, value, after);
		}
		a->started = false;
	}
}

/* One register written, said and read back; false (and both powered down) if it did not stick. */
static bool
put(struct amplifier *a, uint8_t reg, uint16_t value)
{
	uint16_t after = 0;

	if (broken) {
		return false;
	}
	if (!register_write(a->address, reg, value)) {
		say("speaker: the amplifier %s: %#04x <- %#06x NOT ACKNOWLEDGED\n", a->where, reg, value);
		power_down_now("a write was not acknowledged");
		return false;
	}
	if (!register_read(a->address, reg, &after)) {
		say("speaker: the amplifier %s: %#04x <- %#06x, NOT READ BACK\n", a->where, reg, value);
		power_down_now("a register could not be read back");
		return false;
	}
	if (speaker_reg_trace_enabled(speaker_verbose_enabled(), after == value)) {
		say("speaker: the amplifier %s: %#04x <- %#06x, reads %#06x%s\n", a->where, reg, value, after, after == value ? "" :
		    ": NOT AS WRITTEN");
	}
	if (after != value) {
		power_down_now("a register did not read back as written");
		return false;
	}
	return true;
}

static bool
get(struct amplifier *a, uint8_t reg, uint16_t *value)
{
	if (!register_read(a->address, reg, value)) {
		say("speaker: the amplifier %s: %#04x NOT READ\n", a->where, reg);
		return false;
	}
	return true;
}

/* The bits of 0x04 named in `bits' set or cleared, the rest as they read. */
static bool
sysctrl(struct amplifier *a, uint16_t bits, bool set)
{
	uint16_t value;

	if (broken || !get(a, AW_SYSCTRL, &value)) {
		return false;
	}
	return put(a, AW_SYSCTRL, set ? (value | bits) : (value & ~bits));
}

/* The volume register at `volume' eighths of a dB of attenuation (the driver's aw_pid_2113_set_volume()). */
static bool
set_volume(struct amplifier *a, uint16_t volume)
{
	const struct amplifier_profile *p = a->active_prof != NULL ? a->active_prof : &a->music_prof;
	uint16_t value;

	if (volume > VOLUME_LOWEST) {
		volume = VOLUME_LOWEST;
	}
	if (volume < p->volume_at) {
		volume = p->volume_at;  /* never louder than Android's active profile */
	}
	/* (the other bits as the profile has them and as they were written: not read first, for a quick fade) */
	value = (uint16_t)(p->volume_high | (volume / VOLUME_STEP) << 6 | volume % VOLUME_STEP);
	if (broken || !put(a, AW_SYSCTRL2, value)) {
		return false;
	}
	a->volume = volume;
	return true;
}

/* What the status register says, and whether it says a fault. */
static bool
faulty(struct amplifier *a, uint16_t *status)
{
	if (!get(a, AW_SYSST, status)) {
		return true;
	}
	return (*status & SYSST_FAULTS) != 0;
}

/* Soft-reset and load a validated ACF profile (music_prof or rcv_prof) while the amp is powered down. */
static bool
program_profile(struct amplifier *a, const struct amplifier_profile *prof, const char *label)
{
	if (broken || prof == NULL || !prof->valid) {
		return false;
	}
	if (speaker_step_trace_enabled(speaker_verbose_enabled(), false)) {
		say("speaker: the amplifier %s: soft reset (0x00 <- 0x55aa) for %s profile\n", a->where, label);
	}
	if (!register_write(a->address, AW_ID, AW_SOFT_RESET)) {
		power_down_now("the soft reset was not acknowledged");
		return false;
	}
	wait_ms(2);
	for (unsigned r = 0; r < prof->count; r++) {
		uint8_t reg = (uint8_t)prof->regs[r][0];
		uint16_t value = prof->regs[r][1], now;

		switch (reg) {
		case AW_SYSINTM:
			value = SYSINTM_DEFAULT;
			break;
		case AW_SYSCTRL:
			/* the three power and mute bits stay as they are; the power stage's mute on */
			if (!get(a, AW_SYSCTRL, &now)) {
				power_down_now("0x04 could not be read");
				return false;
			}
			value = (uint16_t)((value & ~(SYSCTRL_PWDN | SYSCTRL_AMPPD | SYSCTRL_HMUTE)) |
			    (now & (SYSCTRL_PWDN | SYSCTRL_AMPPD | SYSCTRL_HMUTE)) | SYSCTRL_ULS_HMUTE);
			break;
		case AW_I2SCTRL3:
			value &= (uint16_t)~I2SCTRL3_TXEN;
			break;
		case AW_VSNTM1:
			continue;
		}
		if (!put(a, reg, value)) {
			return false;
		}
	}
	a->active_prof = prof;
	if (!put(a, AW_VSNTM1, a->vcalb) || !set_volume(a, VOLUME_LOWEST)) {
		return false;
	}
	return true;
}

bool
redwood_speaker_prepare(const uint8_t *acf, uint64_t size)
{
	speaker_hw_init();
	broken = false;
	active_route = REDWOOD_SPK_ROUTE_SPEAKER;
	last_below = 0;
	for (unsigned i = 0; i < 2; i++) {
		struct amplifier *a = &amplifiers[i];

		memset(&a->music_prof, 0, sizeof(a->music_prof));
		memset(&a->rcv_prof, 0, sizeof(a->rcv_prof));
		a->active_prof = NULL;
		a->vcalb = 0;
		a->volume = VOLUME_LOWEST;
		a->prepared = false;
		a->started = false;
		a->start_logged = false;
		a->temp_count = 0;
		a->vbat_count = 0;
		a->looks = 0;
		a->temp_row = -1;
		a->vbat_row = -1;
		a->last_less = 0u;
	}
	if (speaker_verbose_enabled() != 0u) {
		say("speaker: the amplifiers are prepared as Android's driver prepares them; the I2C pins as found:\n");
		show_pins();
	} else {
		show_pins_compact();
	}
	if (!acf_profiles(acf, size)) {
		return false;
	}
	for (unsigned i = 0; i < 2; i++) {
		struct amplifier *a = &amplifiers[i];
		uint16_t id = 0, h4 = 0, h3 = 0, l4 = 0, l3 = 0, icalk_bits, vcalk_bits;
		int icalk, vcalk;
		uint16_t vcalb, ef_or = 0;

		if (!get(a, AW_ID, &id)) {
			say("speaker: nobody at I2C address %#x: not powered, or not there\n", a->address);
			power_down_now("an amplifier does not answer");
			return false;
		}
		seen_chip_id[i] = id;
		if (id != AW_ID_AW88261) {
			say("speaker: the amplifier %s: chip ID %#06x, %s\n", a->where, id, amplifier_name(id));
			return false;
		}
		if (!get(a, AW_EFRH4, &h4) || !get(a, AW_EFRH3, &h3) || !get(a, AW_EFRL4, &l4) || !get(a, AW_EFRL3, &l3)) {
			return false;
		}
		for (unsigned r = 0; r < a->music_prof.count; r++) {
			if (a->music_prof.regs[r][0] == AW_DBGCTRL) {
				ef_or = a->music_prof.regs[r][1] & DBGCTRL_EF_OR;
			}
		}
		/* the driver's aw_dev_get_icalk(), aw_dev_get_vcalk() and aw_dev_set_vcalb() */
		icalk_bits = ef_or ? ((h4 & 0x3ff) | (l4 & 0x3ff)) : ((h4 & 0x3ff) & (l4 & 0x3ff));
		vcalk_bits = ef_or ? ((h3 & 0x3ff) | (l3 & 0x3ff)) : ((h3 & 0x3ff) & (l3 & 0x3ff));
		icalk = 1000 + ((icalk_bits & 0x200) ? (int)icalk_bits - 0x400 : (int)icalk_bits);
		vcalk = 1000 + ((vcalk_bits & 0x200) ? (int)vcalk_bits - 0x400 : (int)vcalk_bits);
		if (vcalk <= 0 || icalk <= 0) {
			say("speaker: the amplifier %s: fuses %#x %#x %#x %#x make no sense\n", a->where, h4, h3, l4, l3);
			return false;
		}
		vcalb = (uint16_t)(8192 * icalk / vcalk);
		a->vcalb = vcalb;
		say("speaker: the amplifier %s: chip ID %#06x, %s (icalk=%d vcalk=%d vcalb=%#06x)\n", a->where,
		    id, amplifier_name(id), icalk, vcalk, vcalb);

		a->prepared = true;
		if (!program_profile(a, &a->music_prof, "Music")) {
			return false;
		}
	}
	say("speaker: BOTH AMPLIFIERS ARE CONFIGURED as Android's Music profile has them: powered down, muted, at the lowest volume\n");
	return true;
}

static bool
start_one(struct amplifier *a)
{
	uint16_t status = 0, interrupts = 0;
	unsigned tries;

	if (broken || !a->prepared || a->active_prof == NULL) {
		return false;
	}
	if (speaker_step_trace_enabled(speaker_verbose_enabled(), false)) {
		say("speaker: the amplifier %s: power-down off\n", a->where);
	}
	a->started = true;
	if (!sysctrl(a, SYSCTRL_PWDN, false)) {
		return false;
	}
	wait_ms(2);
	for (tries = 0; tries < STATUS_TRIES; tries++) {
		if (!get(a, AW_SYSST, &status)) {
			power_down_now("the status could not be read");
			return false;
		}
		if ((status & SYSST_PLL_CHECK) == SYSST_PLL_CHECK) {
			break;
		}
		wait_ms(2);
	}
	if (speaker_step_trace_enabled(speaker_verbose_enabled(), tries == STATUS_TRIES)) {
		say("speaker: the amplifier %s: status %#06x: its PLL %s\n", a->where, status, tries < STATUS_TRIES ?
		    "IS LOCKED to the bit clock" : "DOES NOT LOCK: no clock?");
	}
	if (tries == STATUS_TRIES) {
		power_down_now("an amplifier's PLL does not lock");
		return false;
	}
	if (speaker_step_trace_enabled(speaker_verbose_enabled(), false)) {
		say("speaker: the amplifier %s: amplifier power-down off\n", a->where);
	}
	if (!sysctrl(a, SYSCTRL_AMPPD, false)) {
		return false;
	}
	wait_ms(1);
	for (tries = 0; tries < STATUS_TRIES; tries++) {
		if (faulty(a, &status)) {
			break;
		}
		if ((status & SYSST_CHECK) == SYSST_CHECK) {
			break;
		}
		wait_ms(2);
	}
	{
		bool bad_st = (status & SYSST_FAULTS) != 0 || (status & SYSST_CHECK) != SYSST_CHECK;

		if (speaker_step_trace_enabled(speaker_verbose_enabled(), bad_st)) {
			say("speaker: the amplifier %s: status %#06x\n", a->where, status);
		}
		if (bad_st) {
			power_down_now((status & SYSST_FAULTS) ? "an amplifier reports a fault" : "an amplifier's status is not as "
			    "the driver wants it");
			return false;
		}
	}
	if (!put(a, AW_I2SCTRL3, a->active_prof->i2sctrl3) ||   /* the feedback on, as the profile has it */
	    !sysctrl(a, SYSCTRL_ULS_HMUTE, false) || !sysctrl(a, SYSCTRL_HMUTE, false)) {
		return false;
	}
	if (!get(a, AW_SYSINT, &interrupts) || !get(a, AW_SYSINT, &interrupts) || !put(a, AW_SYSINTM, SYSINTM_DEFAULT)) {
		power_down_now("the interrupts could not be read");
		return false;
	}
	if (faulty(a, &status)) {
		say("speaker: the amplifier %s: status %#06x\n", a->where, status);
		power_down_now("an amplifier reports a fault");
		return false;
	}
	if (speaker_lifecycle_log_enabled(speaker_verbose_enabled(), !a->start_logged)) {
		say("speaker: THE AMPLIFIER %s RUNS, unmuted at the lowest volume (status %#06x)\n", a->where, status);
		a->start_logged = true;
	}
	return true;
}

static bool
stop_one(struct amplifier *a)
{
	const struct amplifier_profile *p = a->active_prof != NULL ? a->active_prof : &a->music_prof;

	if (!a->started) {
		return true;
	}
	if (speaker_step_trace_enabled(speaker_verbose_enabled(), false)) {
		say("speaker: the amplifier %s is stopped as Android's driver stops it\n", a->where);
	}
	if (!sysctrl(a, SYSCTRL_ULS_HMUTE, true)) {
		return false;
	}
	while (a->volume < VOLUME_LOWEST) {
		if (!set_volume(a, (uint16_t)(a->volume + VOLUME_STEP > VOLUME_LOWEST ? VOLUME_LOWEST : a->volume +
		    VOLUME_STEP))) {
			return false;
		}
		wait_ms(1);
	}
	if (!sysctrl(a, SYSCTRL_HMUTE, true) || !put(a, AW_I2SCTRL3, (uint16_t)(p->i2sctrl3 & ~I2SCTRL3_TXEN))) {
		return false;
	}
	wait_ms(1);
	if (!sysctrl(a, SYSCTRL_AMPPD, true) || !sysctrl(a, SYSCTRL_PWDN, true)) {
		return false;
	}
	a->started = false;
	if (speaker_lifecycle_log_enabled(speaker_verbose_enabled(), false)) {
		say("speaker: THE AMPLIFIER %s IS POWERED DOWN\n", a->where);
	}
	return true;
}

bool
redwood_speaker_start(void)
{
	if (active_route == REDWOOD_SPK_ROUTE_EXTERNAL) {
		/* External route (BT A2DP/HFP or USB-C): keep both local AW88261 powered down */
		for (unsigned i = 0; i < 2; i++) {
			if (amplifiers[i].started && !stop_one(&amplifiers[i])) {
				return false;
			}
		}
		stat_amps_active = false;
		return !broken;
	}
	for (unsigned i = 0; i < 2; i++) {
		struct amplifier *a = &amplifiers[i];

		if (!amp_enabled_for_route(i, active_route)) {
			if (a->started && !stop_one(a)) {
				return false;
			}
			continue;
		}
		const struct amplifier_profile *want = amp_target_profile(a, active_route);
		if (broken || !a->prepared || !want->valid) {
			return false;
		}
		if (a->active_prof != want) {
			if (!program_profile(a, want, active_route == REDWOOD_SPK_ROUTE_RECEIVER ? "Receiver" : "Music")) {
				return false;
			}
		}
		if (!start_one(a)) {
			return false;
		}
	}
	stat_starts++;
	stat_amps_active = true;
	return true;
}

bool
redwood_speaker_volume(uint32_t below, uint32_t step_ms)
{
	uint16_t status;

	last_below = below;
	if (active_route == REDWOOD_SPK_ROUTE_EXTERNAL) {
		return !broken;
	}
	for (unsigned i = 0; i < 2; i++) {
		if (!amp_enabled_for_route(i, active_route)) {
			continue;
		}
		struct amplifier *a = &amplifiers[i];
		const struct amplifier_profile *p = a->active_prof;
		uint32_t target;

		if (broken || !a->started || p == NULL) {
			return false;
		}
		target = p->volume_at + below;
		if (target > VOLUME_LOWEST) {
			target = VOLUME_LOWEST;
		}
		if (speaker_step_trace_enabled(speaker_verbose_enabled(), false)) {
			say("speaker: the amplifier %s: the volume to -%u.%03u dB (Android's level less %u.%03u dB), 6 dB a step every %u ms\n",
			    a->where, target / 8, target % 8 * 125, (target - p->volume_at) / 8, (target - p->volume_at) % 8 * 125, step_ms);
		}
	}
	/* enabled amp(s) together, a step every step_ms, the status looked at after every step */
	for (;;) {
		bool moved = false;

		for (unsigned i = 0; i < 2; i++) {
			if (!amp_enabled_for_route(i, active_route)) {
				continue;
			}
			struct amplifier *a = &amplifiers[i];
			const struct amplifier_profile *p = a->active_prof;
			uint32_t target = p->volume_at + below, next;

			if (target > VOLUME_LOWEST) {
				target = VOLUME_LOWEST;
			}
			if (a->volume == target) {
				continue;
			}
			next = a->volume > target ? (a->volume - target > VOLUME_STEP ? a->volume - VOLUME_STEP : target) :
			    (target - a->volume > VOLUME_STEP ? a->volume + VOLUME_STEP : target);
			if (!set_volume(a, (uint16_t)next)) {
				return false;
			}
			/* (a slow fade looks at the status after every step, a quick one once it is over) */
			if (step_ms >= 10 && faulty(a, &status)) {
				say("speaker: the amplifier %s: status %#06x\n", a->where, status);
				power_down_now("an amplifier reports a fault");
				return false;
			}
			moved = true;
		}
		if (!moved) {
			break;
		}
		if (step_ms) {
			wait_ms(step_ms);
		}
	}
	return redwood_speaker_healthy();
}

bool
redwood_speaker_healthy(void)
{
	for (unsigned i = 0; i < 2; i++) {
		struct amplifier *a = &amplifiers[i];
		uint16_t status;

		if (broken) {
			return false;
		}
		if (!a->started) {
			continue;
		}
		if (faulty(a, &status)) {
			say("speaker: the amplifier %s: status %#06x\n", a->where, status);
			power_down_now("an amplifier reports a fault");
			return false;
		}
	}
	return true;
}

/* the row of a monitor table that a value falls in; between rows, the one before */
static int
monitor_row(const struct amplifier *a, bool temperature, int value, int before)
{
	unsigned count = temperature ? a->temp_count : a->vbat_count;

	for (unsigned i = 0; i < count; i++) {
		int min = temperature ? a->temp_rows[i].min : a->vbat_rows[i].min;
		int max = temperature ? a->temp_rows[i].max : a->vbat_rows[i].max;

		if (value >= min && value <= max) {
			return (int)i;
		}
	}
	return before;
}

/*
 * The driver's monitor, once: the temperature and the battery voltage of every amplifier that runs (the average of
 * the last three looks, as the file's count says), and the reduction their tables ask for, the larger of the two
 * amplifiers'. With `tell', what was read (also the boosted supply and the current and voltage sense, raw).
 */
uint32_t
redwood_speaker_monitor(bool tell)
{
	uint32_t wanted = 0;

	for (unsigned i = 0; i < 2; i++) {
		struct amplifier *a = &amplifiers[i];
		uint16_t vbat = 0, temp = 0, pvdd = 0, isn = 0, vsn = 0;
		int t = 0, v = 0;
		uint32_t less = 0;

		if (broken || !a->started) {
			continue;
		}
		if (!get(a, AW_VBAT, &vbat) || !get(a, AW_TEMP, &temp)) {
			continue;
		}
		a->temps[a->looks % 3] = (temp & 0x200) ? (int)(temp & 0x3ff) - 0x400 : (int)(temp & 0x3ff);
		a->vbats[a->looks % 3] = (int)(vbat & 0x3ff) * 6025 / 1023;
		a->looks++;
		for (unsigned k = 0; k < 3 && k < a->looks; k++) {
			t += a->temps[k];
			v += a->vbats[k];
		}
		t /= (int)(a->looks < 3 ? a->looks : 3);
		v /= (int)(a->looks < 3 ? a->looks : 3);
		stat_temp[i] = t;
		stat_vbat[i] = v;
		a->temp_row = monitor_row(a, true, t, a->temp_row);
		a->vbat_row = monitor_row(a, false, v, a->vbat_row);
		less = (a->temp_row >= 0 ? a->temp_rows[a->temp_row].less : 0) + (a->vbat_row >= 0 ? a->vbat_rows[a->vbat_row].less : 0);
		if (less > wanted) {
			wanted = less;
		}
		{
			bool emit = speaker_monitor_log_enabled(speaker_verbose_enabled(), tell, less, a->last_less);

			a->last_less = less;
			if (emit) {
				(void)get(a, AW_PVDD, &pvdd);
				(void)get(a, AW_ISNDAT, &isn);
				(void)get(a, AW_VSNDAT, &vsn);
				say("speaker: the amplifier %s: %d degrees, the battery %d mV (%#05x, %#05x; supply %#05x, sense %#06x %#06x): "
				    "%u.%03u dB less\n", a->where, t, v, temp, vbat, pvdd, isn, vsn, less / 8, less % 8 * 125);
			}
		}
	}
	return wanted;
}

void
redwood_speaker_stop(void)
{
	bool any = false;

	if (broken) {
		return;                 /* (already powered down) */
	}
	/*
	 * Wave-19 L/R-matched lockstep shutdown: follows Android's exact per-chip register order
	 * (ULS_HMUTE -> 6 dB/ms ramp to -90 dB -> HMUTE + TXEN off -> 1 ms -> AMPPD -> PWDN)
	 * across both running chips simultaneously, halving dual-amp stop latency (~32 ms -> ~16 ms)
	 * and eliminating 15 ms single-channel L/R imbalance during route switches.
	 */
	for (unsigned i = 0; i < 2; i++) {
		struct amplifier *a = &amplifiers[i];

		if (!a->started) {
			continue;
		}
		any = true;
		if (speaker_step_trace_enabled(speaker_verbose_enabled(), false)) {
			say("speaker: the amplifier %s is stopped as Android's driver stops it\n", a->where);
		}
		if (!sysctrl(a, SYSCTRL_ULS_HMUTE, true)) {
			return;
		}
	}
	if (any) {
		for (;;) {
			bool moved = false;

			for (unsigned i = 0; i < 2; i++) {
				struct amplifier *a = &amplifiers[i];

				if (!a->started || a->volume >= VOLUME_LOWEST) {
					continue;
				}
				uint16_t next = (uint16_t)(a->volume + VOLUME_STEP > VOLUME_LOWEST ?
				    VOLUME_LOWEST : a->volume + VOLUME_STEP);
				if (!set_volume(a, next)) {
					return;
				}
				moved = true;
			}
			if (!moved) {
				break;
			}
			wait_ms(1);
		}
		for (unsigned i = 0; i < 2; i++) {
			struct amplifier *a = &amplifiers[i];
			const struct amplifier_profile *p;

			if (!a->started) {
				continue;
			}
			p = a->active_prof != NULL ? a->active_prof : &a->music_prof;
			if (!sysctrl(a, SYSCTRL_HMUTE, true) ||
			    !put(a, AW_I2SCTRL3, (uint16_t)(p->i2sctrl3 & ~I2SCTRL3_TXEN))) {
				return;
			}
		}
		wait_ms(1);
		for (unsigned i = 0; i < 2; i++) {
			struct amplifier *a = &amplifiers[i];

			if (!a->started) {
				continue;
			}
			if (!sysctrl(a, SYSCTRL_AMPPD, true) || !sysctrl(a, SYSCTRL_PWDN, true)) {
				return;
			}
			a->started = false;
			if (speaker_lifecycle_log_enabled(speaker_verbose_enabled(), false)) {
				say("speaker: THE AMPLIFIER %s IS POWERED DOWN\n", a->where);
			}
		}
	}
	stat_stops++;
	stat_amps_active = false;
}

bool
redwood_speaker_set_route(uint32_t route)
{
	bool was_running;

	if (broken || route > REDWOOD_SPK_ROUTE_EXTERNAL) {
		return false;
	}
	if (route == active_route) {
		return true;
	}
	if (route == REDWOOD_SPK_ROUTE_RECEIVER) {
		struct amplifier *ear = &amplifiers[REDWOOD_SPK_EARPIECE_IDX];

		if (!ear->prepared || !ear->rcv_prof.valid) {
			say("speaker: Receiver route requested but profile=10 is unavailable on %s\n", ear->where);
			return false;
		}
	} else if (route == REDWOOD_SPK_ROUTE_SPEAKER) {
		if (!amplifiers[0].prepared || !amplifiers[1].prepared ||
		    !amplifiers[0].music_prof.valid || !amplifiers[1].music_prof.valid) {
			return false;
		}
	}
	was_running = amplifiers[0].started || amplifiers[1].started;
	if (was_running) {
		redwood_speaker_stop();
		if (broken) {
			return false;
		}
	}
	active_route = route;
	if (route == REDWOOD_SPK_ROUTE_EXTERNAL) {
		/* External BT A2DP/HFP or USB-C audio owns output: keep both AW88261 powered down */
		stat_route_switches++;
		say("speaker: route -> EXTERNAL (dual AW88261 muted & powered down)\n");
		return true;
	}
	if (route == REDWOOD_SPK_ROUTE_RECEIVER) {
		/* Bottom amp (0x35) stays muted/powered down; reprogram ONLY top amp (0x34) to profile=10 */
		struct amplifier *ear = &amplifiers[REDWOOD_SPK_EARPIECE_IDX];

		if (!program_profile(ear, &ear->rcv_prof, "Receiver")) {
			return false;
		}
		say("speaker: route -> RECEIVER (top %s profile=10 RCV_MODE=1 -%u.%03u dB; bottom %s OFF)\n",
		    ear->where, ear->rcv_prof.volume_at / 8, ear->rcv_prof.volume_at % 8 * 125, amplifiers[0].where);
	} else {
		/* Restore dual-amp stock Music profile (profile=0) */
		for (unsigned i = 0; i < 2; i++) {
			struct amplifier *a = &amplifiers[i];

			if (a->active_prof != &a->music_prof && !program_profile(a, &a->music_prof, "Music")) {
				return false;
			}
		}
		say("speaker: route -> SPEAKER (dual AW88261 Music profile=0)\n");
	}
	stat_route_switches++;
	if (was_running) {
		if (!redwood_speaker_start() || !redwood_speaker_volume(last_below, 1)) {
			return false;
		}
	}
	return true;
}

uint32_t
redwood_speaker_get_route(void)
{
	return active_route;
}

bool
redwood_speaker_has_receiver_profile(void)
{
	return amplifiers[REDWOOD_SPK_EARPIECE_IDX].rcv_prof.valid;
}

void
redwood_speaker_quiesce(void)
{
	bool any = false;

	for (unsigned i = 0; i < 2; i++) {
		any |= amplifiers[i].started;
	}
#ifndef HAKIOS_SPEAKER_HOST_TEST
	if (!any || tlmm == 0) {
		return;
	}
#else
	if (!any) {
		return;
	}
#endif
	leaving = true;
	power_down_now("the kernel is on its way out");
}

#ifndef HAKIOS_SPEAKER_HOST_TEST

/* ---- speaker_probe=N: a look ------------------------------------------------------------------------ */

static void
show_amplifiers(void)
{
	/* the chip ID, then registers that every chip of the family has at the same place and that reading does not change */
	static const struct {
		uint8_t reg;
		const char *name;
	} more[] = { { 0x01, "status" }, { 0x04, "system control" }, { 0x06, "I2S control" } };

	for (unsigned i = 0; i < 2; i++) {
		uint16_t id = 0, value = 0;

		if (!register_read(amplifiers[i].address, AW_ID, &id)) {
			say("speaker: nobody at I2C address %#x: not powered, or not there\n", amplifiers[i].address);
			continue;
		}
		seen_chip_id[i] = id;
		say("speaker: the amplifier %s is there: chip ID %#06x, %s\n", amplifiers[i].where, id, amplifier_name(id));
		for (unsigned r = 0; r < sizeof(more) / sizeof(more[0]); r++) {
			if (register_read(amplifiers[i].address, more[r].reg, &value)) {
				say("speaker:   register %#04x (%s) = %#06x\n", more[r].reg, more[r].name, value);
			}
		}
	}
}

/* ---- power names of the audio subsystem ------------------------------------------------------------- */

#define CMD_DB_PHYS             0x80860000UL
#define CMD_DB_SIZE             0x20000UL
#define GCC_PHYS                0x00100000UL
#define GCC_SIZE                0x60000UL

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

/* The RPMh address of a resource by its name in the command database the boot loader left; 0 = none. */
static uint32_t
rpmh_address(const char *name)
{
	const struct cmd_db_header *db = (const struct cmd_db_header *)cmd_db;
	char id[8] = { 0 };

	if (db->magic[0] != 0xdb || db->magic[1] != 0x30 || db->magic[2] != 0x03 || db->magic[3] != 0x0c) {
		return 0;
	}
	strlcpy(id, name, sizeof(id));
	for (unsigned s = 0; s < 8; s++) {
		const struct cmd_db_slave *slave = &db->slave[s];
		const struct cmd_db_entry *entry = (const struct cmd_db_entry *)(db->data + slave->header_offset);

		if (slave->id == 0 || (uint32_t)slave->header_offset >= CMD_DB_SIZE - 0x1000 || slave->count > 512) {
			continue;
		}
		for (unsigned i = 0; i < slave->count; i++) {
			if (memcmp(entry[i].id, id, sizeof(id)) == 0) {
				return entry[i].address;
			}
		}
	}
	return 0;
}

static void
show_power(void)
{
	/* the subsystem's two supplies and, for the DSP, the processor's own two and the crystal */
	static const char *const supplies[] = { "lcx.lvl", "lmx.lvl", "cx.lvl", "mx.lvl", "xo.lvl" };

	for (unsigned i = 0; i < sizeof(supplies) / sizeof(supplies[0]); i++) {
		uint32_t address = rpmh_address(supplies[i]);

		if (address) {
			say("speaker: supply \"%s\" can be asked for at RPMh address %#x\n", supplies[i], address);
		} else {
			say("speaker: no supply \"%s\" in the command database\n", supplies[i]);
		}
	}
	/*
	 * (The audio subsystem's bus clock, GCC_CFG_NOC_LPASS_CBCR, is not read: on the phone that read
	 * stops the kernel with a synchronous external abort -- the register is not the main processors'
	 * to read while the audio subsystem belongs to its DSP.)
	 */
}

static void
probe_thread(__unused void *parameter, __unused wait_result_t result)
{
	speaker_hw_init();
	say("speaker: a look at the phone's sound hardware (sm8750=%u level=%u sda=%u scl=%u; nothing is switched on)\n",
	    sm8750 ? 1u : 0u, probe_level, pin_sda, pin_scl);
	show_pins();
	if (!sm8750) {
		(void)ml_io_map(GCC_PHYS, GCC_SIZE);
		cmd_db = ml_io_map_wcomb(CMD_DB_PHYS, CMD_DB_SIZE);      /* memory, not registers: no alignment rules */
		show_power();
	}
	if (probe_level >= 2) {
		show_amplifiers();
	}
	say("speaker: done\n");
	thread_terminate(current_thread());
}

void redwood_speaker_audio_stats_set(uint32_t periods, uint32_t refused, uint32_t last_status, bool dsp_up, bool amps_on);

void
redwood_speaker_audio_stats_set(uint32_t periods, uint32_t refused, uint32_t last_status, bool dsp_up, bool amps_on)
{
	stat_dsp_periods = periods;
	stat_dsp_refused = refused;
	stat_dsp_last_st = last_status;
	stat_dsp_up = dsp_up;
	stat_amps_active = amps_on;
}

static int
sysctl_nx789j_speaker_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char buf[320];
	int n;
	size_t len;

	n = snprintf(buf, sizeof(buf),
	    "sm8750=%u probe=%u chip0=0x%04x chip1=0x%04x prep=%u/%u on=%u/%u broken=%u "
	    "vol=%u/%u temp=%d/%d vbat=%d/%d starts=%u stops=%u faults=%u "
	    "route=%u rcv_prof=%u rsw=%u "
	    "dsp_up=%u periods=%u refused=%u last_st=0x%x active=%u",
	    sm8750 ? 1u : 0u, probe_level, seen_chip_id[0], seen_chip_id[1],
	    amplifiers[0].prepared ? 1u : 0u, amplifiers[1].prepared ? 1u : 0u,
	    amplifiers[0].started ? 1u : 0u, amplifiers[1].started ? 1u : 0u,
	    broken ? 1u : 0u, amplifiers[0].volume, amplifiers[1].volume,
	    stat_temp[0], stat_temp[1], stat_vbat[0], stat_vbat[1],
	    stat_starts, stat_stops, stat_faults,
	    active_route, amplifiers[REDWOOD_SPK_EARPIECE_IDX].rcv_prof.valid ? 1u : 0u, stat_route_switches,
	    stat_dsp_up ? 1u : 0u, stat_dsp_periods, stat_dsp_refused, stat_dsp_last_st,
	    stat_amps_active ? 1u : 0u);
	len = (n < 0) ? 0 : ((size_t)n >= sizeof(buf) ? sizeof(buf) - 1 : (size_t)n);
	return SYSCTL_OUT(req, buf, len + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_speaker_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_speaker_stats, "A", "NX789J AW88261 dual speaker and AudioReach stats");

void
redwood_speaker_init(void)
{
	thread_t thread;

	if (!PE_parse_boot_argn("speaker_probe", &probe_level, sizeof(probe_level)) || probe_level == 0) {
		uint32_t da = 0;

		if (hakios_soc_is_sm8750() && PE_parse_boot_argn("dadaaudio", &da, sizeof(da)) && da == 1) {
			probe_level = 2;
		} else {
			return;
		}
	}
	if (kernel_thread_start(probe_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}
#else /* HAKIOS_SPEAKER_HOST_TEST */
struct redwood_speaker_test_state {
	bool broken;
	uint32_t active_route;
	uint32_t starts, stops, faults, route_switches;
	bool prepared[2], started[2], music_valid[2], rcv_valid[2];
	uint16_t volume[2], music_vol_at[2], rcv_vol_at[2], active_sysctrl[2], vcalb[2];
};

void redwood_speaker_test_snapshot(struct redwood_speaker_test_state *out);
uint32_t redwood_speaker_test_say_lines(void);
void redwood_speaker_test_reset_say_lines(void);
bool redwood_speaker_test_monitor_row_log(uint32_t verbose, uint16_t less);
bool redwood_speaker_test_lifecycle_log(uint32_t verbose, bool first_start);
bool redwood_speaker_test_monitor_log(uint32_t verbose, bool tell, uint32_t less, uint32_t last_less);

uint32_t
redwood_speaker_test_say_lines(void)
{
	return host_say_lines;
}

void
redwood_speaker_test_reset_say_lines(void)
{
	host_say_lines = 0u;
}

bool
redwood_speaker_test_monitor_row_log(uint32_t verbose, uint16_t less)
{
	return speaker_monitor_row_log_enabled(verbose, less);
}

bool
redwood_speaker_test_lifecycle_log(uint32_t verbose, bool first_start)
{
	return speaker_lifecycle_log_enabled(verbose, first_start);
}

bool
redwood_speaker_test_monitor_log(uint32_t verbose, bool tell, uint32_t less, uint32_t last_less)
{
	return speaker_monitor_log_enabled(verbose, tell, less, last_less);
}

void
redwood_speaker_test_snapshot(struct redwood_speaker_test_state *out)
{
	memset(out, 0, sizeof(*out));
	out->broken = broken;
	out->active_route = active_route;
	out->starts = stat_starts;
	out->stops = stat_stops;
	out->faults = stat_faults;
	out->route_switches = stat_route_switches;
	for (unsigned i = 0; i < 2; i++) {
		out->prepared[i] = amplifiers[i].prepared;
		out->started[i] = amplifiers[i].started;
		out->music_valid[i] = amplifiers[i].music_prof.valid;
		out->rcv_valid[i] = amplifiers[i].rcv_prof.valid;
		out->volume[i] = amplifiers[i].volume;
		out->music_vol_at[i] = amplifiers[i].music_prof.volume_at;
		out->rcv_vol_at[i] = amplifiers[i].rcv_prof.volume_at;
		out->active_sysctrl[i] = amplifiers[i].active_prof != NULL ? amplifiers[i].active_prof->sysctrl : 0;
		out->vcalb[i] = amplifiers[i].vcalb;
	}
}
#endif /* !HAKIOS_SPEAKER_HOST_TEST */
