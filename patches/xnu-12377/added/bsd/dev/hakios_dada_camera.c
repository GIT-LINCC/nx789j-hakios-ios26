/*
 * SM8750 camera bring-up driver:
 *
 * 1) RedMagic 10 Pro (NX789J, SM8750) Stage 1 ZERO-WRITE read-only hardware probe:
 *    Triggered by boot-arg `cam_probe=1` OR (`hakios_soc_is_sm8750()` && `dadacam=1`).
 *    Delays 40 s by default (`cam_probe_delay` / `dadacam_delay`) to stay clear of GPU/ADSP/Wi-Fi
 *    startup concurrency. Performs ZERO writes to TLMM GPIOs, GCC/MCLKCC/CAMCC clocks, RPMh rails,
 *    SMMU, or PMIC registers, and reports:
 *      - All 18 NX789J camera GPIOs (nx789j-stock.dts cam-sensor0..3: reset/custom/MCLK/CCI,
 *        including eGPIO bit 11/12 ownership and shared gpio7 aw22xxx_led nubia_ver-gpio)
 *      - GCC camera clock branches (0xa0004, 0x26004, 0x26010, 0x26014, 0x26024, 0x26034)
 *      - CAMBISTMCLKCC (0x01760000: PLL0, MCLK0/1/2/4, 0x40f8, 0x4100, 0x410c) when AHB is running
 *      - CAMCC (0x0ade0000: titan_top_gdsc 0x1134c/0x11350, PLL0, CCI0/1, CSIPHY0..3, IFE-lite)
 *        when AHB is running
 *      - RPMh cmd_db (0x81c60000) presence/levels for PM8010M (ldom1..7), CSIPHY (ldof1/ldog3/ldoi3),
 *        BOBs (bobb1/2), and domains (mmcx/mx/mxc/xo.lvl)
 *      - SPMI Arbiter v7 (0x0c400000/0x0c42d000) pure MMIO-read channel/owner scan for PM8010M
 *        (SID 0xc) & PM8010N (SID 0xd); optional read-only observer ID header (0x00..0x05,
 *        0x0c440000, zero PMIC writes) opt-in via cam_probe_spmi=1 (default 0 for 0 MMIO writes)
 *      - Apps SMMU (0x15000000) SMR/CB availability and SID 0x1c00 (msm_cam_smmu_ife) check
 *
 * 2) RedMagic 10 Pro (NX789J, SM8750) Stage 2 safe sensor power-up & Chip ID probe:
 *    Triggered by boot-arg `cam_probe=2` on SM8750 only (refused on non-SM8750).
 *    Delays 40 s by default (`cam_probe_delay` / `dadacam_delay`). Brings up `xo.lvl` (index 3) +
 *    `mmcx.lvl` (128) + GCC camera branches + `camcc titan_top_gdsc` + `CAMBISTMCLKCC` (0x40f8/
 *    0x4100/0x410c + Rivian ELU PLL0 @ 960 MHz for 24 MHz MCLK, with 19.2 MHz TCXO fallback), then:
 *      - Probes rear macro `cam-sensor3` (ov02f10_aston: ldom5 1.8V + ldom6 2.8V + MCLK0 gpio89 +
 *        reset gpio13 -> bit-bang CCI0 M0 gpio113/114, 7-bit 0x3d, 1B reg 0x02 == 0x56) and
 *        powers down in strict reverse order, restoring all GPIOs;
 *      - Probes rear main `cam-sensor0` (ov50e40_aston: ldom3 2.8V + ldom5 1.8V + ldom1 1.104V +
 *        MCLK2 gpio91 + eGPIO reset gpio3 bit11/12; leaves OIS/AF ldom7 & gpio111 untouched by
 *        default -> bit-bang CCI0 M1 gpio115/116, 7-bit 0x36, 2B reg 0x300b == 0x5045) and
 *        powers down in strict reverse order, restoring all GPIOs;
 *      - Tears down PLL0, MCLKCC ctl, titan_top_gdsc, GCC branches, and mmcx.lvl cleanly.
 *    Exports lock-free/IRQ-safe `hakios_dada_camera_quiesce()` and read-only `sysctl hw.nx789j_cam_stats`.
 *
 * 3) Legacy Xiaomi 15 (dada) OVX9100 active power-up prototype:
 *    Retained strictly behind `dadacam>=2` on `dada` only (refused on `nx789j`).
 *
 * When neither `cam_probe` nor `dadacam` is non-zero, hakios_dada_camera_init() is a silent no-op.
 */
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <machine/machine_routines.h>
#include <pexpert/pexpert.h>
#include <sys/redwood_input.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <vm/memory_types.h>

#include "hakios_soc.h"

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_unmappable(vm_offset_t phys_addr, vm_size_t size, unsigned int flags);
extern kern_return_t thread_terminate(thread_t thread);
extern void loader_log_putc(char c);
extern lck_mtx_t redwood_smmu_lock;
extern bool hakios_rpmh_regulator(const char *name, uint32_t mv, bool enable, uint32_t mode);
extern bool hakios_rpmh_level(const char *name, uint32_t level);
extern bool hakios_rpmh_write(const char *name, uint32_t value);

static void say(const char *format, ...) __printflike(1, 2);

static void
say(const char *format, ...)
{
	char line[256];
	va_list list;
	int n;

	n = snprintf(line, sizeof(line), "dcam: ");
	va_start(list, format);
	(void)vsnprintf(line + n, sizeof(line) - (size_t)n, format, list);
	va_end(list);
	for (const char *c = line; *c != '\0'; c++) {
		loader_log_putc(*c);
	}
	if (ml_get_interrupts_enabled()) {
		printf("%s", line);
	}
}

#define TLMM_PHYS               0x0f100000UL
#define MCLKCC_PHYS             0x01760000UL
#define GCC_PHYS                0x00100000UL
#define MCLK1_CMD               0x401c
#define MCLK1_CFG               0x4020
#define MCLK1_CBCR              0x4034

#define PIN_SDA                 115
#define PIN_SCL                 116
#define PIN_MCLK                90
#define PIN_RESET               6
#define PIN_VANA                127
#define SENSOR_ADDR             0x10
#define CHIP_ID_REG             0x300a
#define CHIP_ID                 0x5650

#define CFG_PULL_UP             3u
#define CFG_FUNC(f)             ((uint32_t)(f) << 2)
#define CFG_DRIVE(ma)           ((uint32_t)((ma) / 2 - 1) << 6)
#define CFG_OUTPUT              (1u << 9)

static vm_offset_t pin_page[180];
static uint32_t egpio_take = 1, skip, hwctl_off;     /* boot-args dadacam_egpio (1), dadacam_skip (1: no BOB2) */
static vm_offset_t mclkcc;

static inline uint32_t
rd(vm_offset_t a)
{
	return *(volatile uint32_t *)a;
}

static inline void
wr(vm_offset_t a, uint32_t v)
{
	*(volatile uint32_t *)a = v;
	__builtin_arm_dsb(0xf);
}

static void
us(uint32_t n)
{
	delay_for_interval(n, NSEC_PER_USEC);
}

static vm_offset_t
pin(unsigned n)
{
	if (pin_page[n] == 0) {
		pin_page[n] = ml_io_map(TLMM_PHYS + 0x1000 * n, 0x1000);
	}
	return pin_page[n];
}

/* a pin's configuration; an eGPIO pad (bit 11) also needs bit 12 for the APPS to own it */
static void
pin_cfg(unsigned n, uint32_t cfg)
{
	uint32_t now = rd(pin(n));

	if (now & (1u << 11)) {
		cfg |= 1u << 11 | (egpio_take ? 1u << 12 : (now & (1u << 12)));
	}
	wr(pin(n), cfg);
}

static void
pin_out(unsigned n, bool high)
{
	wr(pin(n) + 4, high ? 2 : 0);
	pin_cfg(n, CFG_DRIVE(2) | CFG_OUTPUT);
}

/* ---- I2C by hand: an output low or let go (pulled up) ---- */

static void
half_bit(void)
{
	us(5);
}

static void
line(unsigned n, bool high)
{
	wr(pin(n) + 4, 0);
	pin_cfg(n, CFG_PULL_UP | CFG_DRIVE(2) | (high ? 0 : CFG_OUTPUT));
}

static bool
level(unsigned n)
{
	return rd(pin(n) + 4) & 1;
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

static bool
i2c_bit(bool out)
{
	bool in;

	line(PIN_SDA, out);
	half_bit();
	line(PIN_SCL, true);
	for (unsigned stretched = 0; !level(PIN_SCL) && stretched < 100; stretched++) {
		half_bit();
	}
	half_bit();
	in = level(PIN_SDA);
	line(PIN_SCL, false);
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

/* a 16-bit register at a 16-bit address: false if nobody acknowledged (which byte is said) */
static bool
sensor_read16(uint8_t addr, uint16_t reg, uint16_t *value)
{
	const char *failed = NULL;
	uint8_t hi, lo;

	i2c_start();
	if (!i2c_write((uint8_t)(addr << 1))) {
		failed = "its address";
	} else if (!i2c_write((uint8_t)(reg >> 8)) || !i2c_write((uint8_t)reg)) {
		failed = "the register's address";
	}
	if (failed == NULL) {
		i2c_start();
		if (!i2c_write((uint8_t)(addr << 1 | 1))) {
			failed = "its address (read)";
		}
	}
	if (failed != NULL) {
		i2c_stop();
		say("0x%02x: no acknowledgement of %s\n", addr, failed);
		return false;
	}
	hi = i2c_read(true);
	lo = i2c_read(false);
	i2c_stop();
	*value = (uint16_t)(hi << 8 | lo);
	return true;
}

/* ---- the sensor's power ---- */

/* GCC's always-on branches for the camera (gcc-sm8750.c keeps them on): the MCLK controller's AHB, camera AHB and XO */
static void
gcc_camera_branches(void)
{
	static const uint32_t branches[] = { 0xa0004, 0x26004, 0x26034 };
	vm_offset_t gcc = ml_io_map(GCC_PHYS, 0x200000);

	for (unsigned i = 0; i < 3; i++) {
		uint32_t before = rd(gcc + branches[i]);

		wr(gcc + branches[i], (before | 1) & ~(hwctl_off ? 2u : 0u));     /* dadacam_hwctl=0: hardware gating off too */
		for (int t = 0; t < 100 && (rd(gcc + branches[i]) & (1u << 31)); t++) {
			us(10);
		}
		say("GCC branch %#x: %#x -> %#x\n", branches[i], before, rd(gcc + branches[i]));
	}
}

static bool
mclk(bool on)
{
	if (mclkcc == 0) {
		mclkcc = ml_io_map(MCLKCC_PHYS, 0x10000);
	}
	if (!on) {
		wr(mclkcc + MCLK1_CBCR, rd(mclkcc + MCLK1_CBCR) & ~1u);
		wr(mclkcc + MCLK1_CMD, rd(mclkcc + MCLK1_CMD) & ~2u);
		pin_out(PIN_MCLK, false);
		return true;
	}
	wr(mclkcc + 0x40f8, rd(mclkcc + 0x40f8) | 1);   /* the controller's always-on sleep clock (critical in mainline) */
	/*
	 * Two registers of the controller's that neither mainline nor our earlier dumps (0x4000..0x40ff) covered: Android has
	 * 0x4100 = 0xf and 0x410c = 0x3 while its camera runs (regmap dump, 31 Oct) -- by the look of them the MCLK outputs'
	 * enables. Here: as Android's.
	 */
	say("MCLK controller before: 0x4100 %#x 0x410c %#x\n", rd(mclkcc + 0x4100), rd(mclkcc + 0x410c));
	wr(mclkcc + 0x4100, 0xf);
	wr(mclkcc + 0x410c, 0x3);
	wr(mclkcc + MCLK1_CMD, rd(mclkcc + MCLK1_CMD) | 2);     /* the root forced on */
	wr(mclkcc + MCLK1_CFG, 0x100001);               /* the crystal, divided by 1 (bit 20 kept, as Android has it: 0x00100001) */
	wr(mclkcc + MCLK1_CMD, rd(mclkcc + MCLK1_CMD) | 1);
	for (int i = 0; i < 100 && (rd(mclkcc + MCLK1_CMD) & 1); i++) {
		us(10);
	}
	wr(mclkcc + MCLK1_CBCR, rd(mclkcc + MCLK1_CBCR) | 1);
	for (int i = 0; i < 100 && (rd(mclkcc + MCLK1_CBCR) & (1u << 31)); i++) {
		us(10);
	}
	pin_cfg(PIN_MCLK, CFG_FUNC(1) | CFG_DRIVE(2));
	{
		unsigned ones = 0;

		for (unsigned i = 0; i < 1000; i++) {
			ones += rd(pin(PIN_MCLK) + 4) & 1;
		}
		say("MCLK1 at gpio90: %u of 1000 samples high (%s)\n", ones, ones > 0 && ones < 1000 ? "it toggles" : "STILL");
	}
	{
		char line[400];
		int n = 0;

		for (uint32_t off = 0x4000; off < 0x4100 && n < (int)sizeof(line) - 20; off += 4) {
			uint32_t v = rd(mclkcc + off);

			if (v != 0) {
				n += snprintf(line + n, sizeof(line) - (size_t)n, " %x=%x", off, v);
			}
		}
		say("MCLK controller 0x4000..:%s\n", line);
		n = 0;
		for (uint32_t off = 0x0; off < 0x60 && n < (int)sizeof(line) - 20; off += 4) {
			n += snprintf(line + n, sizeof(line) - (size_t)n, " %x", rd(mclkcc + off));
		}
		say("MCLK controller PLL0 0x0..:%s; 0x5000.. %x %x %x %x\n", line, rd(mclkcc + 0x5000), rd(mclkcc + 0x5004),
		    rd(mclkcc + 0x5008), rd(mclkcc + 0x500c));
	}
	{
		/* (a test: MCLK0's branch too, from its own RCG at the crystal) */
		wr(mclkcc + 0x4000, rd(mclkcc + 0x4000) | 2);
		wr(mclkcc + 0x4004, 0x100001);
		wr(mclkcc + 0x4000, rd(mclkcc + 0x4000) | 1);
		us(100);
		wr(mclkcc + 0x4018, rd(mclkcc + 0x4018) | 1);
		us(100);
		say("MCLK0 (a test): cmd %#x cfg %#x branch %#x\n", rd(mclkcc + 0x4000), rd(mclkcc + 0x4004), rd(mclkcc + 0x4018));
	}
	say("MCLK1: cmd %#x cfg %#x branch %#x (%s); pin %#x\n", rd(mclkcc + MCLK1_CMD), rd(mclkcc + MCLK1_CFG),
	    rd(mclkcc + MCLK1_CBCR), (rd(mclkcc + MCLK1_CBCR) & (1u << 31)) ? "STILL OFF" : "running", rd(pin(PIN_MCLK)));
	return !(rd(mclkcc + MCLK1_CBCR) & (1u << 31));
}

static void
power_down(void)
{
	(void)mclk(false);
	us(1000);
	pin_out(PIN_RESET, false);
	us(1000);
	(void)hakios_rpmh_regulator("ldoi1", 0, false, 0);
	(void)hakios_rpmh_regulator("ldob10", 0, false, 0);
	pin_out(PIN_VANA, false);
	say("the wide sensor powered down\n");
}

static void
camera_thread(void *arg __unused, wait_result_t w __unused)
{
	uint32_t keep = 0;
	uint16_t id = 0;
	bool ok;

	(void)PE_parse_boot_argn("dadacam_keep", &keep, sizeof(keep));
	(void)PE_parse_boot_argn("dadacam_egpio", &egpio_take, sizeof(egpio_take));
	(void)PE_parse_boot_argn("dadacam_skip", &skip, sizeof(skip));
	(void)PE_parse_boot_argn("dadacam_hwctl_off", &hwctl_off, sizeof(hwctl_off));
	{
		uint32_t wait_s = 40;           /* after the other drivers' start (an RPMh vote at ~23 s, with the GPU's start, ended the system) */

		(void)PE_parse_boot_argn("dadacam_delay", &wait_s, sizeof(wait_s));
		delay_for_interval(wait_s * 1000, NSEC_PER_MSEC);
	}
	say("the wide sensor (OVX9100): pins as found: sda %#x/%#x scl %#x/%#x mclk %#x reset %#x/%#x vana %#x/%#x\n",
	    rd(pin(PIN_SDA)), rd(pin(PIN_SDA) + 4), rd(pin(PIN_SCL)), rd(pin(PIN_SCL) + 4), rd(pin(PIN_MCLK)), rd(pin(PIN_RESET)),
	    rd(pin(PIN_RESET) + 4), rd(pin(PIN_VANA)), rd(pin(PIN_VANA) + 4));
	pin_out(PIN_RESET, false);
	say("step: reset low (%#x/%#x)\n", rd(pin(PIN_RESET)), rd(pin(PIN_RESET) + 4));
	us(50000);
	say("step: 50 ms later, still here\n");
	ok = (skip & 1) ? true : hakios_rpmh_regulator("bobb2", 0, true, 0);
	us(2000);
	say("step: BOB2 %s\n", ok ? "on" : "NOT VOTED");
	pin_out(PIN_VANA, true);
	say("step: VANA (gpio127 %#x/%#x)\n", rd(pin(PIN_VANA)), rd(pin(PIN_VANA) + 4));
	ok = hakios_rpmh_regulator("ldob10", 1800, true, 7) && ok;
	us(1000);
	ok = hakios_rpmh_regulator("ldoi1", 1200, true, 7) && ok;
	us(1000);
	say("supplies: %s\n", ok ? "BOB2, VANA, VIO, VDIG on" : "NOT ALL VOTED");
	{
		uint32_t mmcx = 128;

		(void)PE_parse_boot_argn("dadacam_mmcx", &mmcx, sizeof(mmcx));
		say("MMCX at %u: %s\n", mmcx, hakios_rpmh_level("mmcx.lvl", mmcx) ? "voted" : "NOT VOTED");
		if (PE_parse_boot_argn("dadacam_mx", &mmcx, sizeof(mmcx)) && mmcx != 0) {
			say("MX at %u: %s\n", mmcx, hakios_rpmh_level("mx.lvl", mmcx) ? "voted" : "NOT VOTED");
		}
	}
	{
		/*
		 * The MCLK controller's crystal: Android's clock tree has it as xo_board -> xo_pad -> bi_tcxo, and bi_tcxo is an RPMh
		 * clock (clk-rpmh ARC "xo.lvl", level 3 = on) that its users vote for. Without the vote no MCLK branch ever ran.
		 */
		say("XO for the camera (xo.lvl 3): %s\n", hakios_rpmh_write("xo.lvl", 3) ? "voted" : "NOT VOTED");
	}
	gcc_camera_branches();
	{
		/*
		 * The camera's top power domain (camcc titan_top_gdsc, GDSCR 0x1134c; spec: clear bit 0, wait for CFG_GDSCR 0x11350
		 * bit 16 POWER_ON): with Android's camera running the whole camcc is up; our MCLK branches never ran without it.
		 * Boot-arg dadacam_titan=0: not.
		 */
		uint32_t titan = 1;

		(void)PE_parse_boot_argn("dadacam_titan", &titan, sizeof(titan));
		if (titan) {
			vm_offset_t camcc = ml_io_map(0x0ade0000UL, 0x20000);
			uint32_t before = rd(camcc + 0x1134c);

			wr(camcc + 0x1134c, before & ~1u);
			for (int i = 0; i < 200 && !(rd(camcc + 0x11350) & (1u << 16)); i++) {
				us(10);
			}
			say("titan_top_gdsc: %#x -> %#x, cfg %#x (%s)\n", before, rd(camcc + 0x1134c), rd(camcc + 0x11350),
			    (rd(camcc + 0x11350) & (1u << 16)) ? "ON" : "NOT ON");
		}
	}
	ok = mclk(true) && ok;
	us(1000);
	pin_out(PIN_RESET, true);
	us(5000);
	line(PIN_SDA, true);
	line(PIN_SCL, true);
	half_bit();
	say("the bus at rest: sda %u scl %u\n", level(PIN_SDA), level(PIN_SCL));
	if (sensor_read16(SENSOR_ADDR, CHIP_ID_REG, &id)) {
		say("the wide sensor's chip ID: %#06x (%s)\n", id, id == CHIP_ID ? "an OVX9100, AS EXPECTED" : "not what was expected");
	}
	/* the bus's pins back to CCI's function */
	pin_cfg(PIN_SDA, CFG_FUNC(1) | CFG_DRIVE(2));
	pin_cfg(PIN_SCL, CFG_FUNC(1) | CFG_DRIVE(2));
	if (!keep) {
		power_down();
	}
}

/* ---- NX789J (SM8750) Stage 1: ZERO-WRITE read-only hardware probe ---------------------------------- */

#define PROBE_CAMCC_PHYS                0x0ade0000UL
#define PROBE_CAMCC_SIZE                0x20000UL
#define PROBE_MCLKCC_SIZE               0x6000UL
#define PROBE_GCC_SIZE                  0xb0000UL
#define PROBE_CMD_DB_DEFAULT_PHYS       0x81c60000UL
#define PROBE_CMD_DB_SIZE               0x20000UL
#define PROBE_SMMU_DEFAULT_PHYS         0x15000000UL
#define PROBE_SMMU_SIZE                 0x1000UL

/* SM8750 SPMI PMIC Arbiter v7 (verified in redwood_torch.c & nx789j-stock.dts) */
#define PROBE_ARB_CORE_PHYS             0x0c400000UL
#define PROBE_ARB_CORE_SIZE             0x3000UL
#define PROBE_ARB_CNFG_PHYS             0x0c42d000UL
#define PROBE_ARB_CNFG_SIZE             0x4000UL
#define PROBE_ARB_OBSERVER_PHYS         0x0c440000UL
#define PROBE_ARB_OBSERVER_SIZE         0x80000UL
#define PROBE_ARB_VERSION               0x000UL
#define PROBE_ARB_FEATURES              0x004UL
#define PROBE_ARB_VERSION_7             0x70000000u
#define PROBE_ARB_VERSION_8             0x80000000u
#define PROBE_ARB_CHANNEL_V7(n)         (0x2000UL + 4UL * (n))
#define PROBE_ARB_OWNER_V7(n)           (4UL * (n))
#define PROBE_ARB_MAX_CHANNELS          1024u
#define PROBE_ARB_CMD                   0x00UL
#define PROBE_ARB_STATUS                0x08UL
#define PROBE_ARB_OBS_DATA0             0x18UL
#define PROBE_ARB_OBS_DATA1             0x1cUL
#define PROBE_ARB_ST_DONE               0x1u
#define PROBE_ARB_ST_FAILURE            0x2u
#define PROBE_ARB_ST_DENIED             0x4u
#define PROBE_ARB_ST_DROPPED            0x8u
#define PROBE_ARB_CMD_READ              (1u << 27)
#define PROBE_SPMI_TIMEOUT_US           2000u

/* Apps SMMU v500 offsets & NX789J msm_cam_smmu_ife stream ID (nx789j-stock.dts) */
#define PROBE_SMMU_SCR0                 0x000UL
#define PROBE_SMMU_IDR0                 0x020UL
#define PROBE_SMMU_IDR1                 0x024UL
#define PROBE_SMMU_SMR(n)               (0x800UL + 4UL * (n))
#define PROBE_SMMU_S2CR(n)              (0xc00UL + 4UL * (n))
#define PROBE_CAM_IFE_SID               0x1c00u
#define PROBE_CAM_HF_QTB_RANGE_MASK     0x3ffu  /* cam_hf_qtb@17d2000: 0x1c00..0x1fff */

struct probe_cmd_db_slave {
	uint16_t id, header_offset, data_offset, count, version, reserved[3];
};

struct probe_cmd_db_header {
	uint32_t version;
	uint8_t magic[4];
	struct probe_cmd_db_slave slave[8];
	uint32_t checksum, reserved;
	uint8_t data[];
};

struct probe_cmd_db_entry {
	char id[8];
	uint32_t priority[2];
	uint32_t address;
	uint16_t length, offset;
};

/* Telemetry & quiesce state for Stage 1 / Stage 2 and sysctl hw.nx789j_cam_stats */
static uint32_t cam_probe_mode;
static volatile uint32_t cam_quiescing;
static volatile uint32_t cam_state_code; /* 0=idle, 1=running, 2=done, 3=refused, 4=aborted */
static uint32_t s1_cmddb_found;
static uint32_t s1_pm8010m_cnt;
static uint32_t s1_smmu_free_smr, s1_smmu_total_smr;
static uint32_t s1_smmu_free_cb, s1_smmu_total_cb;

static volatile uint32_t s2_hw_active;
static volatile uint32_t s2_quiesced;
static vm_offset_t s2_gcc_va;
static vm_offset_t s2_mclkcc_va;
static vm_offset_t s2_camcc_va;
static bool s2_gdsc_on;
static bool s2_pll0_enabled;
static uint32_t s2_pll0_locked;
static uint32_t s2_mclk_khz;
static uint32_t s2_gdsc_ok;
static uint32_t s2_s3_mclk_ones, s2_s0_mclk_ones;
static uint32_t s2_s3_bus_idle, s2_s0_bus_idle; /* bit0=sda, bit1=scl */
static uint32_t s2_s3_id, s2_s3_ok;
static uint32_t s2_s0_id, s2_s0_ok;
static vm_offset_t s2_rst3_va, s2_rst0_va, s2_oisvdd_va;
static uint32_t s2_rst3_orig_cfg, s2_rst0_orig_cfg;
static volatile uint32_t s2_rst3_active, s2_rst0_active, s2_oisvdd_active;

static void
probe_spin_us(uint32_t usec)
{
	uint64_t delta, until;

	nanoseconds_to_absolutetime((uint64_t)usec * NSEC_PER_USEC, &delta);
	until = mach_absolute_time() + delta;
	while (mach_absolute_time() < until) {
	}
}

/* 1) Read-only dump of all 18 NX789J camera GPIOs (nx789j-stock.dts cam-sensor0..3) */
static void
probe_gpios(void)
{
	static const struct {
		unsigned gpio;
		const char *role;
	} pins[] = {
		{   2, "CAM_VANA1 (s2-uw VANA en)" },
		{   3, "CAM_RESET2 (s0-main rst)" },
		{   4, "CAM_VANA4 (s1-front VANA en)" },
		{   5, "CAM_VDIG4 (s1-front VDIG en)" },
		{   7, "CAM_RESET4 (s1-front rst; SHARED aw22xxx_led nubia_ver)" },
		{  13, "CAM_RESET0 (s3-macro rst)" },
		{  15, "CAM_RESET1 (s2-uw rst)" },
		{  89, "CAMIF_MCLK0 (s3-macro, cam_mclk f1)" },
		{  90, "CAMIF_MCLK1 (s2-uw, cam_mclk f1)" },
		{  91, "CAMIF_MCLK2 (s0-main, cam_aon_mclk2 f1)" },
		{  93, "CAMIF_MCLK4 (s1-front, cam_aon_mclk4 f1)" },
		{ 111, "CAM_OISVDD2 (s0-main OIS en; reused cci_sda3)" },
		{ 113, "CCI0_M0_SDA (s2-uw + s3-macro, f1)" },
		{ 114, "CCI0_M0_SCL (s2-uw + s3-macro, f1)" },
		{ 115, "CCI0_M1_SDA (s0-main, f1)" },
		{ 116, "CCI0_M1_SCL (s0-main, f1)" },
		{ 117, "CCI1_M0_SDA (s1-front, f1)" },
		{ 118, "CCI1_M0_SCL (s1-front, f1)" },
	};
	static const char *const pull_name[4] = { "none", "pd", "keeper", "pu" };

	say("probe[1/6]: TLMM (0x0f100000) 18 NX789J camera GPIOs (zero-write):\n");
	for (size_t i = 0; i < sizeof(pins) / sizeof(pins[0]); i++) {
		unsigned g = pins[i].gpio;
		vm_offset_t p = g < 180 ? pin(g) : 0;

		if (p == 0) {
			say("  gpio%-3u: MAP FAILED (%s)\n", g, pins[i].role);
			continue;
		}
		uint32_t cfg = rd(p);
		uint32_t io = rd(p + 4);
		unsigned pull = cfg & 3u;
		unsigned func = (cfg >> 2) & 0xfu;
		unsigned drv = (((cfg >> 6) & 7u) + 1u) * 2u;
		unsigned oe = (cfg >> 9) & 1u;
		unsigned egpio = (cfg >> 11) & 1u;
		unsigned eapps = (cfg >> 12) & 1u;

		say("  gpio%-3u cfg=%#010x io=%#x fn=%u %s %umA %s in=%u out=%u egpio=%u/%u | %s\n",
		    g, cfg, io, func, pull_name[pull], drv, oe ? "out" : "in",
		    io & 1u, (io >> 1) & 1u, egpio, eapps, pins[i].role);
	}
}

/* 2) Read-only dump of GCC camera branches; outputs mclk/cam AHB CBCRs for clock-gate guards */
static void
probe_gcc(uint32_t *mclk_ahb_out, uint32_t *cam_ahb_out)
{
	static const struct {
		uint32_t off;
		const char *name;
	} branches[] = {
		{ 0xa0004, "GCC_CAM_BIST_MCLK_AHB" },
		{ 0x26004, "GCC_CAMERA_AHB" },
		{ 0x26010, "GCC_QMIP_CAMERA_CMD_AHB" },
		{ 0x26014, "GCC_CAMERA_HF_AXI" },
		{ 0x26024, "GCC_CAMERA_SF_AXI" },
		{ 0x26034, "GCC_CAMERA_XO" },
	};
	vm_offset_t gcc = ml_io_map(GCC_PHYS, PROBE_GCC_SIZE);

	*mclk_ahb_out = (1u << 31);
	*cam_ahb_out = (1u << 31);
	if (gcc == 0) {
		say("probe[2/6]: GCC (0x00100000): MAP FAILED\n");
		return;
	}
	say("probe[2/6]: GCC (0x00100000) camera branches (zero-write):\n");
	for (size_t i = 0; i < sizeof(branches) / sizeof(branches[0]); i++) {
		uint32_t v = rd(gcc + branches[i].off);

		if (branches[i].off == 0xa0004) {
			*mclk_ahb_out = v;
		} else if (branches[i].off == 0x26004) {
			*cam_ahb_out = v;
		}
		say("  %#07x %-24s = %#010x (en=%u hwcg=%u off=%u)\n",
		    branches[i].off, branches[i].name, v,
		    v & 1u, (v >> 1) & 1u, (v >> 31) & 1u);
	}
}

/* 3) Read-only dump of CAMBISTMCLKCC (0x01760000), guarded by GCC_CAM_BIST_MCLK_AHB CLK_OFF==0 */
static void
probe_mclkcc(uint32_t gcc_mclk_ahb, bool force_cc)
{
	static const struct {
		unsigned idx;
		uint32_t rcg;
		uint32_t cbcr;
		const char *sensor;
	} mclks[] = {
		{ 0, 0x4000, 0x4018, "s3-macro gpio89" },
		{ 1, 0x401c, 0x4034, "s2-uw gpio90" },
		{ 2, 0x4038, 0x4050, "s0-main gpio91" },
		{ 4, 0x4070, 0x4088, "s1-front gpio93" },
	};

	if ((gcc_mclk_ahb & (1u << 31)) != 0 && !force_cc) {
		say("probe[3/6]: CAMBISTMCLKCC (0x01760000): skipped (GCC 0xa0004=%#x CLK_OFF=1; zero-write guard)\n",
		    gcc_mclk_ahb);
		return;
	}
	vm_offset_t cc = ml_io_map(MCLKCC_PHYS, PROBE_MCLKCC_SIZE);
	if (cc == 0) {
		say("probe[3/6]: CAMBISTMCLKCC (0x01760000): MAP FAILED\n");
		return;
	}
	say("probe[3/6]: CAMBISTMCLKCC (0x01760000) (zero-write%s):\n",
	    force_cc && (gcc_mclk_ahb & (1u << 31)) != 0 ? ", forced" : "");
	say("  PLL0 0x00..0x10: %#x %#x %#x %#x %#x\n",
	    rd(cc + 0x00), rd(cc + 0x04), rd(cc + 0x08), rd(cc + 0x0c), rd(cc + 0x10));
	say("  sleep(0x40f8)=%#x out_ctl(0x4100)=%#x out_ctl(0x410c)=%#x\n",
	    rd(cc + 0x40f8), rd(cc + 0x4100), rd(cc + 0x410c));
	for (size_t i = 0; i < sizeof(mclks) / sizeof(mclks[0]); i++) {
		uint32_t cmd = rd(cc + mclks[i].rcg);
		uint32_t cfg = rd(cc + mclks[i].rcg + 4);
		uint32_t cbcr = rd(cc + mclks[i].cbcr);

		say("  MCLK%u (%s): cmd(%#x)=%#x cfg(%#x)=%#x cbcr(%#x)=%#x (%s)\n",
		    mclks[i].idx, mclks[i].sensor,
		    mclks[i].rcg, cmd, mclks[i].rcg + 4, cfg, mclks[i].cbcr, cbcr,
		    (cbcr & (1u << 31)) ? "off" : "on");
	}
}

/* 4) Read-only dump of CAMCC (0x0ade0000), guarded by GCC_CAMERA_AHB CLK_OFF==0 */
static void
probe_camcc(uint32_t gcc_cam_ahb, bool force_cc)
{
	if ((gcc_cam_ahb & (1u << 31)) != 0 && !force_cc) {
		say("probe[4/6]: CAMCC (0x0ade0000): skipped (GCC 0x26004=%#x CLK_OFF=1; zero-write guard)\n",
		    gcc_cam_ahb);
		return;
	}
	vm_offset_t camcc = ml_io_map(PROBE_CAMCC_PHYS, PROBE_CAMCC_SIZE);
	if (camcc == 0) {
		say("probe[4/6]: CAMCC (0x0ade0000): MAP FAILED\n");
		return;
	}
	uint32_t gdscr = rd(camcc + 0x1134c);
	uint32_t cfg_gdscr = rd(camcc + 0x11350);

	say("probe[4/6]: CAMCC (0x0ade0000) (zero-write%s):\n",
	    force_cc && (gcc_cam_ahb & (1u << 31)) != 0 ? ", forced" : "");
	say("  titan_top_gdsc: gdscr(0x1134c)=%#x (sw_collapse=%u) cfg(0x11350)=%#x (pwr_on=%u)\n",
	    gdscr, gdscr & 1u, cfg_gdscr, (cfg_gdscr >> 16) & 1u);
	say("  PLL0 0x00=%#x 0x04=%#x | top_ahb(0x113ac)=%#x\n",
	    rd(camcc + 0x0000), rd(camcc + 0x0004), rd(camcc + 0x113ac));
	say("  CCI0 rcg(0x1126c)=%#x cbcr(0x11284)=%#x | CCI1 rcg(0x11288)=%#x cbcr(0x112a0)=%#x\n",
	    rd(camcc + 0x1126c), rd(camcc + 0x11284), rd(camcc + 0x11288), rd(camcc + 0x112a0));
	say("  CSIPHY0..3 cbcr: %#x %#x %#x %#x\n",
	    rd(camcc + 0x1001c), rd(camcc + 0x10040), rd(camcc + 0x10060), rd(camcc + 0x10080));
	say("  IFE_LITE rcg=%#x clk=%#x csid=%#x cphy_rx=%#x ahb=%#x\n",
	    rd(camcc + 0x11150), rd(camcc + 0x11168), rd(camcc + 0x11194),
	    rd(camcc + 0x111a4), rd(camcc + 0x111a8));
}

/* 5a) Pure RAM read of RPMh cmd_db for PM8010M / CSIPHY / BOB / domain resources */
static void
probe_cmd_db(const struct hakios_soc_facts *soc)
{
	static const char *const names[] = {
		"ldom1", "ldom2", "ldom3", "ldom4", "ldom5", "ldom6", "ldom7",
		"ldof1", "ldog3", "ldoi3",
		"bobb1", "bobb2",
		"mmcx.lvl", "mx.lvl", "mxc.lvl", "xo.lvl",
	};
	vm_offset_t phys = (soc != NULL && soc->cmd_db_phys != 0) ?
	    (vm_offset_t)soc->cmd_db_phys : PROBE_CMD_DB_DEFAULT_PHYS;
	const struct probe_cmd_db_header *db = (const struct probe_cmd_db_header *)
	    ml_io_map_unmappable(phys, PROBE_CMD_DB_SIZE, VM_WIMG_WCOMB);

	if (db == NULL) {
		say("probe[5a/6]: cmd_db (%#lx): MAP FAILED\n", (unsigned long)phys);
		return;
	}
	if (!(db->magic[0] == 0xdb && db->magic[1] == 0x30 &&
	    db->magic[2] == 0x03 && db->magic[3] == 0x0c)) {
		say("probe[5a/6]: cmd_db (%#lx): bad magic %02x %02x %02x %02x\n",
		    (unsigned long)phys, db->magic[0], db->magic[1], db->magic[2], db->magic[3]);
		return;
	}
	say("probe[5a/6]: RPMh cmd_db (%#lx, ver %#x) camera resources (zero-write):\n",
	    (unsigned long)phys, db->version);
	s1_cmddb_found = 0;
	for (size_t k = 0; k < sizeof(names) / sizeof(names[0]); k++) {
		char id[8] = { 0 };
		size_t nlen = strlen(names[k]);
		bool found = false;

		memcpy(id, names[k], nlen > sizeof(id) ? sizeof(id) : nlen);
		for (unsigned s = 0; s < 8 && !found; s++) {
			const struct probe_cmd_db_slave *sl = &db->slave[s];

			if (sl->id == 0 || sl->count > 512) {
				continue;
			}
			size_t hdr_end = sizeof(*db) + (size_t)sl->header_offset +
			    (size_t)sl->count * sizeof(struct probe_cmd_db_entry);
			if (hdr_end > PROBE_CMD_DB_SIZE) {
				continue;
			}
			const struct probe_cmd_db_entry *ent =
			    (const struct probe_cmd_db_entry *)(db->data + sl->header_offset);
			for (unsigned i = 0; i < sl->count; i++) {
				if (memcmp(ent[i].id, id, sizeof(id)) != 0) {
					continue;
				}
				found = true;
				s1_cmddb_found++;
				size_t data_off = (size_t)sl->data_offset + ent[i].offset;
				bool is_lvl = strnstr(names[k], ".lvl", nlen) != NULL;
				if (is_lvl && ent[i].length >= 2 &&
				    sizeof(*db) + data_off + ent[i].length <= PROBE_CMD_DB_SIZE) {
					const uint8_t *aux = db->data + data_off;
					char lvls[120] = "";
					int at = 0;

					for (unsigned l = 0; l < ent[i].length / 2u && l < 16 &&
					    at < (int)sizeof(lvls) - 8; l++) {
						uint16_t v = (uint16_t)(aux[2 * l] | (aux[2 * l + 1] << 8));
						if (l > 0 && v == 0) {
							break;
						}
						int w = snprintf(lvls + at, sizeof(lvls) - (size_t)at, " %u", v);
						if (w <= 0) {
							break;
						}
						at += w;
					}
					say("  %-8s addr=%#x len=%u slave=%u levels:%s\n",
					    names[k], ent[i].address, ent[i].length, sl->id, lvls);
				} else {
					say("  %-8s addr=%#x len=%u slave=%u\n",
					    names[k], ent[i].address, ent[i].length, sl->id);
				}
				break;
			}
		}
		if (!found) {
			say("  %-8s NOT FOUND in cmd_db\n", names[k]);
		}
	}
}

/* Read-only SPMI v7 observer helper: reads standard 6-byte peripheral ID header (0x00..0x05) */
static const char *
probe_spmi_v7_read_id(vm_offset_t arb_observer, uint16_t apid, uint8_t out[6])
{
	vm_offset_t ch = arb_observer + 0x20UL * apid;
	const char *err = NULL;

	for (int tries = 0; tries < 3; tries++) {
		uint64_t delta, until;
		uint32_t st = 0, d0 = 0, d1 = 0;

		nanoseconds_to_absolutetime((uint64_t)PROBE_SPMI_TIMEOUT_US * NSEC_PER_USEC, &delta);
		redwood_spmi_lock();
		until = mach_absolute_time() + delta;
		while (mach_absolute_time() < until) {
			st = rd(ch + PROBE_ARB_STATUS);
			if (st == 0 || (st & (PROBE_ARB_ST_DONE | PROBE_ARB_ST_DROPPED |
			    PROBE_ARB_ST_FAILURE | PROBE_ARB_ST_DENIED))) {
				break;
			}
			probe_spin_us(1);
		}
		wr(ch + PROBE_ARB_CMD, PROBE_ARB_CMD_READ | (0u << 4) | (6u - 1u));
		until = mach_absolute_time() + delta;
		do {
			st = rd(ch + PROBE_ARB_STATUS);
		} while (!(st & PROBE_ARB_ST_DONE) && mach_absolute_time() < until);
		d0 = rd(ch + PROBE_ARB_OBS_DATA0);
		d1 = rd(ch + PROBE_ARB_OBS_DATA1);
		redwood_spmi_unlock();

		if (!(st & PROBE_ARB_ST_DONE)) {
			err = "timeout";
		} else if (st & PROBE_ARB_ST_DENIED) {
			err = "denied";
		} else if (st & PROBE_ARB_ST_FAILURE) {
			err = "failed";
		} else if (st & PROBE_ARB_ST_DROPPED) {
			err = "dropped";
		} else {
			out[0] = (uint8_t)(d0 & 0xffu);
			out[1] = (uint8_t)((d0 >> 8) & 0xffu);
			out[2] = (uint8_t)((d0 >> 16) & 0xffu);
			out[3] = (uint8_t)((d0 >> 24) & 0xffu);
			out[4] = (uint8_t)(d1 & 0xffu);
			out[5] = (uint8_t)((d1 >> 8) & 0xffu);
			return NULL;
		}
		if (strcmp(err, "dropped") != 0 && strcmp(err, "timeout") != 0) {
			break;
		}
		probe_spin_us(150);
	}
	return err;
}

/* 5b) Read-only SPMI Arbiter v7 scan for PM8010M (SID 0xc) & PM8010N (SID 0xd); write chnls never mapped */
static void
probe_spmi_pm8010(bool do_observer)
{
	vm_offset_t core = ml_io_map(PROBE_ARB_CORE_PHYS, PROBE_ARB_CORE_SIZE);
	vm_offset_t cnfg = ml_io_map(PROBE_ARB_CNFG_PHYS, PROBE_ARB_CNFG_SIZE);
	vm_offset_t obs = 0;

	if (core == 0 || cnfg == 0) {
		say("probe[5b/6]: SPMI v7 arbiter: MAP FAILED\n");
		return;
	}
	uint32_t ver = rd(core + PROBE_ARB_VERSION);
	uint32_t channels = rd(core + PROBE_ARB_FEATURES) & 0x7ffu;

	if (ver < PROBE_ARB_VERSION_7 || ver >= PROBE_ARB_VERSION_8) {
		say("probe[5b/6]: SPMI arbiter version %#x (expected v7): skipped\n", ver);
		return;
	}
	if (channels == 0 || channels > PROBE_ARB_MAX_CHANNELS) {
		channels = PROBE_ARB_MAX_CHANNELS;
	}
	if (do_observer) {
		obs = ml_io_map(PROBE_ARB_OBSERVER_PHYS, PROBE_ARB_OBSERVER_SIZE);
	}
	say("probe[5b/6]: SPMI v7 (ver=%#x, %u chnls) PM8010M (SID 0xc) scan (observer=%s):\n",
	    ver, channels, obs != 0 ? "read-only ID header" : "off");
	unsigned pm8010m_cnt = 0, pm8010n_cnt = 0, obs_cnt = 0;

	for (uint32_t n = 0; n < channels; n++) {
		uint32_t map = rd(core + PROBE_ARB_CHANNEL_V7(n));

		if (map == 0) {
			continue;
		}
		uint32_t ppid = (map >> 8) & 0xfffu;
		uint32_t sid = (ppid >> 8) & 0xfu;

		if (sid == 0xd) {
			pm8010n_cnt++;
			continue;
		}
		if (sid != 0xc) {
			continue;
		}
		uint32_t owner = rd(cnfg + PROBE_ARB_OWNER_V7(n)) & 7u;
		pm8010m_cnt++;
		if (obs != 0 && obs_cnt < 16) {
			uint8_t id[6] = { 0 };
			const char *err = probe_spmi_v7_read_id(obs, (uint16_t)n, id);

			obs_cnt++;
			if (err == NULL) {
				say("  PM8010M apid=%-4u ppid=%#05x owner=%u type=%#04x sub=%#04x rev=%02x.%02x\n",
				    n, ppid, owner, id[4], id[5], id[1], id[0]);
			} else {
				say("  PM8010M apid=%-4u ppid=%#05x owner=%u observer: %s\n",
				    n, ppid, owner, err);
			}
		} else if (pm8010m_cnt <= 32) {
			say("  PM8010M apid=%-4u ppid=%#05x owner=%u\n", n, ppid, owner);
		}
	}
	s1_pm8010m_cnt = pm8010m_cnt;
	say("  SPMI summary: PM8010M(SID 0xc)=%u channels, PM8010N(SID 0xd)=%u channels\n",
	    pm8010m_cnt, pm8010n_cnt);
}

/* 6) Read-only Apps SMMU inspection for SID 0x1c00 (msm_cam_smmu_ife) & 0x1c00..0x1fff */
static void
probe_smmu(const struct hakios_soc_facts *soc)
{
	struct {
		uint16_t idx;
		uint32_t smr;
		uint32_t s2cr;
		bool exact_1c00;
	} hits[16];
	unsigned hit_cnt = 0;
	vm_offset_t phys = (soc != NULL && soc->apps_smmu_phys != 0) ?
	    (vm_offset_t)soc->apps_smmu_phys : PROBE_SMMU_DEFAULT_PHYS;
	vm_offset_t smmu = ml_io_map(phys, PROBE_SMMU_SIZE);

	if (smmu == 0) {
		say("probe[6/6]: Apps SMMU (%#lx): MAP FAILED\n", (unsigned long)phys);
		return;
	}
	lck_mtx_lock(&redwood_smmu_lock);
	uint32_t scr0 = rd(smmu + PROBE_SMMU_SCR0);
	uint32_t idr0 = rd(smmu + PROBE_SMMU_IDR0);
	uint32_t idr1 = rd(smmu + PROBE_SMMU_IDR1);
	uint32_t total_smr = idr0 & 0xffu;
	uint32_t total_cb = idr1 & 0xffu;
	bool cb_used[256] = { false };
	uint32_t free_smr = 0, free_cb = 0;

	if (total_smr > 256u) {
		total_smr = 256u;
	}
	if (total_cb > 256u) {
		total_cb = 256u;
	}
	for (uint32_t n = 0; n < total_smr && PROBE_SMMU_SMR(n) < 0xc00UL; n++) {
		uint32_t smr = rd(smmu + PROBE_SMMU_SMR(n));
		uint32_t s2cr = rd(smmu + PROBE_SMMU_S2CR(n));

		if ((smr >> 31) == 0) {
			free_smr++;
			continue;
		}
		if (((s2cr >> 16) & 3u) == 0) {
			cb_used[s2cr & 0xffu] = true;
		}
		uint32_t stream = smr & 0x7fffu;
		uint32_t mask = (smr >> 16) & 0x7fffu;
		bool exact = ((stream ^ PROBE_CAM_IFE_SID) & ~mask) == 0;
		bool range = ((stream ^ PROBE_CAM_IFE_SID) & ~(mask | PROBE_CAM_HF_QTB_RANGE_MASK)) == 0;
		if ((exact || range) && hit_cnt < (sizeof(hits) / sizeof(hits[0]))) {
			hits[hit_cnt].idx = (uint16_t)n;
			hits[hit_cnt].smr = smr;
			hits[hit_cnt].s2cr = s2cr;
			hits[hit_cnt].exact_1c00 = exact;
			hit_cnt++;
		}
	}
	lck_mtx_unlock(&redwood_smmu_lock);

	for (uint32_t c = 0; c < total_cb; c++) {
		if (!cb_used[c]) {
			free_cb++;
		}
	}
	s1_smmu_free_smr = free_smr;
	s1_smmu_total_smr = total_smr;
	s1_smmu_free_cb = free_cb;
	s1_smmu_total_cb = total_cb;
	say("probe[6/6]: Apps SMMU (%#lx) scr0=%#x (unmatched=%s) SMR=%u/%u free CB=%u/%u free\n",
	    (unsigned long)phys, scr0, (scr0 & (1u << 10)) ? "fault" : "bypass",
	    free_smr, total_smr, free_cb, total_cb);
	if (hit_cnt == 0) {
		say("  SID 0x1c00 (msm_cam_smmu_ife) & 0x1c00..0x1fff (cam_hf_qtb): FREE (0 matching SMRs)\n");
	} else {
		for (unsigned i = 0; i < hit_cnt; i++) {
			say("  SMR[%u]=%#x (sid=%#x mask=%#x) S2CR=%#x [%s]\n",
			    hits[i].idx, hits[i].smr,
			    hits[i].smr & 0x7fffu, (hits[i].smr >> 16) & 0x7fffu,
			    hits[i].s2cr, hits[i].exact_1c00 ? "MATCHES 0x1c00" : "overlaps 0x1c00..0x1fff");
		}
	}
}

static void
probe_sleep_s_interruptible(uint32_t wait_s)
{
	if (wait_s > 600u) {
		wait_s = 600u;
	}
	for (uint32_t i = 0; i < wait_s; i++) {
		if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0) {
			break;
		}
		delay_for_interval(1000u, NSEC_PER_MSEC);
	}
}

static void
nx789j_probe_thread(void *arg __unused, wait_result_t w __unused)
{
	uint32_t wait_s = 40;
	uint32_t force_cc = 0;
	uint32_t spmi_obs = 0; /* default 0: pure MMIO-read ARB_CORE/CNFG scan (literal 0 MMIO writes) */
	uint32_t gcc_mclk_ahb = (1u << 31), gcc_cam_ahb = (1u << 31);
	const char *dev = hakios_soc_device();
	const struct hakios_soc_facts *soc = hakios_soc_facts();

	__atomic_store_n(&cam_state_code, 1u, __ATOMIC_RELEASE);
	if (!PE_parse_boot_argn("cam_probe_delay", &wait_s, sizeof(wait_s))) {
		(void)PE_parse_boot_argn("dadacam_delay", &wait_s, sizeof(wait_s));
	}
	(void)PE_parse_boot_argn("cam_probe_force_cc", &force_cc, sizeof(force_cc));
	(void)PE_parse_boot_argn("cam_probe_spmi", &spmi_obs, sizeof(spmi_obs));
	probe_sleep_s_interruptible(wait_s);
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0) {
		__atomic_store_n(&cam_state_code, 4u, __ATOMIC_RELEASE);
		thread_terminate(current_thread());
		return;
	}
	say("=== NX789J SM8750 Camera Stage 1 ZERO-WRITE probe start (dev=%s, delay=%us) ===\n",
	    dev != NULL ? dev : "unknown", wait_s);
	probe_gpios();
	probe_gcc(&gcc_mclk_ahb, &gcc_cam_ahb);
	probe_mclkcc(gcc_mclk_ahb, force_cc != 0);
	probe_camcc(gcc_cam_ahb, force_cc != 0);
	probe_cmd_db(soc);
	probe_spmi_pm8010(spmi_obs != 0);
	probe_smmu(soc);
	__atomic_store_n(&cam_state_code, 2u, __ATOMIC_RELEASE);
	say("=== NX789J SM8750 Camera Stage 1 ZERO-WRITE probe done (0 GPIO/clk/pwr writes) ===\n");
	thread_terminate(current_thread());
}

/* ---- NX789J (SM8750) Stage 2: safe sensor power-up & Chip ID probe (cam_probe=2) ------------------- */

/*
 * Verified against Linux mainline drivers/clk/qcom/cambistmclkcc-sm8750.c & clk-alpha-pll.c
 * (CLK_ALPHA_PLL_TYPE_RIVIAN_ELU, 960.0 MHz: L=0x32, PLL0_OUT_EVEN -> 24.0 MHz via hid=10, M=1, N=4)
 * and NX789J Android _b clk_summary_cam.txt + com.zte.sensormodule.zte_{ov02f10,ov50e40}_aston.bin.
 */
#define S2_PLL_MODE                     0x00UL
#define S2_PLL_OPMODE                   0x04UL
#define S2_PLL_STATUS                   0x0cUL
#define S2_PLL_L_VAL                    0x10UL
#define S2_PLL_USER_CTL                 0x14UL
#define S2_PLL_USER_CTL_U               0x18UL
#define S2_PLL_CONFIG_CTL               0x1cUL
#define S2_PLL_CONFIG_CTL_U             0x20UL
#define S2_PLL_CONFIG_CTL_U1            0x24UL
#define S2_PLL_CONFIG_CTL_U2            0x28UL
#define S2_PLL_OUTCTRL                  (1u << 0)
#define S2_PLL_BYPASSNL                 (1u << 1)
#define S2_PLL_RESET_N                  (1u << 2)
#define S2_PLL_LOCK_DET                 (1u << 31)
#define S2_PLL_OUT_MASK                 0x7u
#define S2_PLL_OPMODE_STANDBY           0x0u
#define S2_PLL_OPMODE_RUN               0x1u

#define S2_MCLK0_RCG                    0x4000UL
#define S2_MCLK0_CBCR                   0x4018UL
#define S2_MCLK2_RCG                    0x4038UL
#define S2_MCLK2_CBCR                   0x4050UL
#define S2_RCG_CMD                      0x00UL
#define S2_RCG_CFG                      0x04UL
#define S2_RCG_M                        0x08UL
#define S2_RCG_N                        0x0cUL
#define S2_RCG_D                        0x10UL
/* F(24000000, P_PLL0_OUT_EVEN(src=3), hid_div=10 -> pre_div=19=0x13, M=1, N=4, dual-edge) */
#define S2_RCG_CFG_24MHZ                ((2u << 12) | (3u << 8) | 19u)
#define S2_RCG_M_24MHZ                  0x01u
#define S2_RCG_N_24MHZ                  0xfcu   /* ~(4 - 1) & 0xff */
#define S2_RCG_D_24MHZ                  0xfbu   /* ~4 & 0xff */
/* F(19200000, P_BI_TCXO(src=0), hid_div=1 -> pre_div=1, M=0, N=0) */
#define S2_RCG_CFG_19P2MHZ              0x00000001u

/* NX789J verified GPIO & I2C constants (nx789j-stock.dts + zte_*_aston.bin + klog_cam.txt) */
#define NX_S3_GPIO_RESET                13u     /* CAM_RESET0 (egpio=0/0) */
#define NX_S3_GPIO_MCLK                 89u     /* CAMIF_MCLK0 (cam_mclk, func 1) */
#define NX_S3_GPIO_SDA                  113u    /* CCI0_M0_SDA */
#define NX_S3_GPIO_SCL                  114u    /* CCI0_M0_SCL */
#define NX_S3_I2C_ADDR7                 0x3du   /* 8-bit 0x7a (ov02f10_aston) */
#define NX_S3_ID_REG                    0x0002u /* 1-byte addr, 1-byte data */
#define NX_S3_ID_EXPECTED               0x0056u

#define NX_S0_GPIO_RESET                3u      /* CAM_RESET2 (eGPIO 0x801 -> needs bit 11|12) */
#define NX_S0_GPIO_MCLK                 91u     /* CAMIF_MCLK2 (cam_asc_mclk2/cam_aon_mclk2, func 1) */
#define NX_S0_GPIO_OISVDD               111u    /* CAM_OISVDD2 (untouched unless cam_probe_oisvdd=1) */
#define NX_S0_GPIO_SDA                  115u    /* CCI0_M1_SDA */
#define NX_S0_GPIO_SCL                  116u    /* CCI0_M1_SCL */
#define NX_S0_I2C_ADDR7                 0x36u   /* 8-bit 0x6c (ov50e40_aston) */
#define NX_S0_ID_REG                    0x300bu /* 2-byte addr, 2-byte data */
#define NX_S0_ID_EXPECTED               0x5045u

struct s2_saved_pin {
	unsigned gpio;
	vm_offset_t va;
	uint32_t cfg;
	uint32_t io;
	bool saved;
};

struct s2_bus {
	const char *name;
	unsigned sda;
	unsigned scl;
	struct s2_saved_pin psda;
	struct s2_saved_pin pscl;
	bool taken;
};

static bool
s2_pin_save(struct s2_saved_pin *sp, unsigned gpio)
{
	sp->gpio = gpio;
	sp->saved = false;
	sp->va = gpio < 180u ? pin(gpio) : 0;
	if (sp->va == 0) {
		say("s2: gpio%u: TLMM map failed\n", gpio);
		return false;
	}
	sp->cfg = rd(sp->va);
	sp->io = rd(sp->va + 4);
	sp->saved = true;
	return true;
}

static void
s2_pin_cfg(const struct s2_saved_pin *sp, uint32_t cfg)
{
	if (!sp->saved || sp->va == 0) {
		return;
	}
	if ((sp->cfg & (1u << 11)) != 0) {
		/* eGPIO pad (e.g. gpio3=0x801): keep bit 11 and set bit 12 for APPS ownership */
		cfg |= (1u << 11) | (1u << 12);
	}
	wr(sp->va, cfg);
}

static void
s2_pin_out(const struct s2_saved_pin *sp, bool high)
{
	if (!sp->saved || sp->va == 0) {
		return;
	}
	wr(sp->va + 4, high ? 2u : 0u);
	s2_pin_cfg(sp, CFG_DRIVE(2) | CFG_OUTPUT);
}

static void
s2_pin_restore(struct s2_saved_pin *sp)
{
	if (!sp->saved || sp->va == 0) {
		return;
	}
	wr(sp->va + 4, sp->io & 2u);
	wr(sp->va, sp->cfg);
	sp->saved = false;
}

static void
s2_bus_line(const struct s2_saved_pin *sp, bool high)
{
	wr(sp->va + 4, 0u);
	s2_pin_cfg(sp, CFG_PULL_UP | CFG_DRIVE(2) | (high ? 0u : CFG_OUTPUT));
}

static bool
s2_bus_level(const struct s2_saved_pin *sp)
{
	return (rd(sp->va + 4) & 1u) != 0;
}

static void
s2_bus_start(const struct s2_bus *b)
{
	s2_bus_line(&b->psda, true);
	s2_bus_line(&b->pscl, true);
	half_bit();
	s2_bus_line(&b->psda, false);
	half_bit();
	s2_bus_line(&b->pscl, false);
	half_bit();
}

static void
s2_bus_stop(const struct s2_bus *b)
{
	s2_bus_line(&b->psda, false);
	half_bit();
	s2_bus_line(&b->pscl, true);
	half_bit();
	s2_bus_line(&b->psda, true);
	half_bit();
}

static bool
s2_bus_bit(const struct s2_bus *b, bool out)
{
	bool in;

	s2_bus_line(&b->psda, out);
	half_bit();
	s2_bus_line(&b->pscl, true);
	for (unsigned stretched = 0; !s2_bus_level(&b->pscl) && stretched < 100u; stretched++) {
		half_bit();
	}
	half_bit();
	in = s2_bus_level(&b->psda);
	s2_bus_line(&b->pscl, false);
	return in;
}

static bool
s2_bus_write_byte(const struct s2_bus *b, uint8_t byte)
{
	for (int bit = 7; bit >= 0; bit--) {
		(void)s2_bus_bit(b, ((byte >> bit) & 1u) != 0);
	}
	return !s2_bus_bit(b, true);
}

static uint8_t
s2_bus_read_byte(const struct s2_bus *b, bool more)
{
	uint8_t byte = 0;

	for (int bit = 7; bit >= 0; bit--) {
		byte = (uint8_t)((byte << 1) | (s2_bus_bit(b, true) ? 1u : 0u));
	}
	(void)s2_bus_bit(b, !more);
	return byte;
}

/* 9-clock SCL recovery from redwood_camera.c (i2c_generic_scl_recovery) when SDA is held low */
static bool
s2_bus_unwedge(const struct s2_bus *b)
{
	for (unsigned clocks = 1; clocks <= 9u; clocks++) {
		s2_bus_line(&b->pscl, false);
		half_bit();
		s2_bus_line(&b->pscl, true);
		half_bit();
		if (s2_bus_level(&b->psda)) {
			s2_bus_stop(b);
			say("s2: %s: SDA held low, recovered after %u SCL clock(s)\n", b->name, clocks);
			return true;
		}
	}
	return false;
}

static void
s2_bus_give_back(struct s2_bus *b)
{
	if (!b->taken) {
		return;
	}
	s2_pin_restore(&b->psda);
	s2_pin_restore(&b->pscl);
	b->taken = false;
}

static bool
s2_bus_take(struct s2_bus *b, uint32_t *idle_out)
{
	b->taken = false;
	if (!s2_pin_save(&b->psda, b->sda) || !s2_pin_save(&b->pscl, b->scl)) {
		s2_pin_restore(&b->psda);
		s2_pin_restore(&b->pscl);
		return false;
	}
	b->taken = true;
	s2_bus_line(&b->psda, true);
	s2_bus_line(&b->pscl, true);
	half_bit();
	bool sda_hi = s2_bus_level(&b->psda);
	bool scl_hi = s2_bus_level(&b->pscl);
	if (scl_hi && !sda_hi) {
		(void)s2_bus_unwedge(b);
		sda_hi = s2_bus_level(&b->psda);
		scl_hi = s2_bus_level(&b->pscl);
	}
	if (idle_out != NULL) {
		*idle_out = (sda_hi ? 1u : 0u) | (scl_hi ? 2u : 0u);
	}
	say("s2: %s (gpio%u/%u) at rest: sda=%u scl=%u\n", b->name, b->sda, b->scl,
	    sda_hi ? 1u : 0u, scl_hi ? 1u : 0u);
	if (!sda_hi || !scl_hi) {
		s2_bus_give_back(b);
		say("s2: %s not idle, refusing I2C transfer\n", b->name);
		return false;
	}
	return true;
}

/* Read-only sensor I2C register read (1B or 2B register address, 1B or 2B big-endian data) */
static bool
s2_i2c_read_once(const struct s2_bus *b, uint8_t addr7, uint16_t reg, unsigned addr_bytes,
    uint16_t *value, unsigned data_bytes, bool stop_between, const char **fail_stage)
{
	const char *failed = NULL;

	s2_bus_start(b);
	if (!s2_bus_write_byte(b, (uint8_t)(addr7 << 1))) {
		failed = "addr-wr";
	} else if (addr_bytes == 2u && !s2_bus_write_byte(b, (uint8_t)(reg >> 8))) {
		failed = "reg-hi";
	} else if (!s2_bus_write_byte(b, (uint8_t)(reg & 0xffu))) {
		failed = "reg-lo";
	}
	if (failed == NULL) {
		if (stop_between) {
			s2_bus_stop(b);
			half_bit();
		}
		s2_bus_start(b);
		if (!s2_bus_write_byte(b, (uint8_t)((addr7 << 1) | 1u))) {
			failed = "addr-rd";
		}
	}
	if (failed != NULL) {
		s2_bus_stop(b);
		if (fail_stage != NULL) {
			*fail_stage = failed;
		}
		return false;
	}
	if (data_bytes == 2u) {
		uint8_t hi = s2_bus_read_byte(b, true);
		uint8_t lo = s2_bus_read_byte(b, false);
		*value = (uint16_t)(((uint16_t)hi << 8) | lo);
	} else {
		*value = s2_bus_read_byte(b, false);
	}
	s2_bus_stop(b);
	return true;
}

static bool
s2_i2c_read(const struct s2_bus *b, uint8_t addr7, uint16_t reg, unsigned addr_bytes,
    uint16_t *value, unsigned data_bytes)
{
	const char *stage = NULL;

	if (s2_i2c_read_once(b, addr7, reg, addr_bytes, value, data_bytes, false, &stage)) {
		return true;
	}
	say("s2: %s addr7=%#04x reg=%#x (Sr): NACK at %s; retrying with STOP+START\n",
	    b->name, addr7, reg, stage != NULL ? stage : "unknown");
	half_bit();
	if (s2_i2c_read_once(b, addr7, reg, addr_bytes, value, data_bytes, true, &stage)) {
		return true;
	}
	say("s2: %s addr7=%#04x reg=%#x (P+S): NACK at %s\n",
	    b->name, addr7, reg, stage != NULL ? stage : "unknown");
	return false;
}

struct s2_clk_state {
	bool mmcx_voted;
	bool mxc_voted;
	uint32_t gcc_orig[3];
	uint32_t gcc_changed_mask;
	uint32_t gdsc_orig;
	bool gdsc_changed;
	uint32_t sleep_orig;
	uint32_t ctl4100_orig;
	uint32_t ctl410c_orig;
	bool mclkcc_ctl_changed;
	bool pll0_on;
	bool use_24mhz;
};

static const uint32_t s2_gcc_offs[3] = { 0xa0004u, 0x26004u, 0x26034u };

static bool
stage2_pll0_up(vm_offset_t cc)
{
	uint32_t mode0 = rd(cc + S2_PLL_MODE);
	uint32_t op0 = rd(cc + S2_PLL_OPMODE);

	say("s2: CAMBISTMCLKCC PLL0 initial: mode=%#x op=%#x st=%#x L=%#x uctl=%#x/%#x cctl=%#x/%#x/%#x/%#x\n",
	    mode0, op0, rd(cc + S2_PLL_STATUS), rd(cc + S2_PLL_L_VAL),
	    rd(cc + S2_PLL_USER_CTL), rd(cc + S2_PLL_USER_CTL_U),
	    rd(cc + S2_PLL_CONFIG_CTL), rd(cc + S2_PLL_CONFIG_CTL_U),
	    rd(cc + S2_PLL_CONFIG_CTL_U1), rd(cc + S2_PLL_CONFIG_CTL_U2));

	/* Already running and locked at L=0x32 (960 MHz)? */
	if ((op0 & S2_PLL_OPMODE_RUN) != 0 && (mode0 & (S2_PLL_OUTCTRL | S2_PLL_LOCK_DET)) ==
	    (S2_PLL_OUTCTRL | S2_PLL_LOCK_DET) && rd(cc + S2_PLL_L_VAL) == 0x32u) {
		say("s2: CAMBISTMCLKCC PLL0 already locked at 960 MHz\n");
		return true;
	}

	/* Linux cambistmclkcc-sm8750.c regs_configure + clk_rivian_evo_pll_configure */
	wr(cc + S2_PLL_USER_CTL_U, 0x00000000u);
	wr(cc + S2_PLL_CONFIG_CTL_U2, 0x00000000u);
	wr(cc + S2_PLL_CONFIG_CTL, 0x12000000u);
	wr(cc + S2_PLL_CONFIG_CTL_U, 0x00890263u);
	wr(cc + S2_PLL_CONFIG_CTL_U1, 0x1af04237u);
	wr(cc + S2_PLL_L_VAL, 0x32u); /* 50 * 19.2 MHz = 960.0 MHz */
	wr(cc + S2_PLL_OPMODE, S2_PLL_OPMODE_STANDBY);
	wr(cc + S2_PLL_MODE, (rd(cc + S2_PLL_MODE) & ~(S2_PLL_RESET_N | S2_PLL_BYPASSNL | S2_PLL_OUTCTRL)) |
	    S2_PLL_RESET_N | S2_PLL_BYPASSNL);

	/* Linux alpha_pll_lucid_5lpe_enable (ops for clk_alpha_pll_rivian_elu_ops) */
	wr(cc + S2_PLL_MODE, rd(cc + S2_PLL_MODE) | S2_PLL_RESET_N);
	wr(cc + S2_PLL_OPMODE, S2_PLL_OPMODE_RUN);
	bool locked = false;
	for (unsigned i = 0; i < 200u; i++) {
		if ((rd(cc + S2_PLL_MODE) & S2_PLL_LOCK_DET) != 0) {
			locked = true;
			break;
		}
		us(10);
	}
	if (!locked) {
		say("s2: CAMBISTMCLKCC PLL0 LOCK TIMEOUT (mode=%#x op=%#x st=%#x); putting back in standby\n",
		    rd(cc + S2_PLL_MODE), rd(cc + S2_PLL_OPMODE), rd(cc + S2_PLL_STATUS));
		wr(cc + S2_PLL_OPMODE, S2_PLL_OPMODE_STANDBY);
		return false;
	}
	wr(cc + S2_PLL_USER_CTL, rd(cc + S2_PLL_USER_CTL) | S2_PLL_OUT_MASK);
	wr(cc + S2_PLL_MODE, rd(cc + S2_PLL_MODE) | S2_PLL_OUTCTRL);
	say("s2: CAMBISTMCLKCC PLL0 locked @ 960 MHz (mode=%#x uctl=%#x L=%#x)\n",
	    rd(cc + S2_PLL_MODE), rd(cc + S2_PLL_USER_CTL), rd(cc + S2_PLL_L_VAL));
	return true;
}

static void
stage2_pll0_down(vm_offset_t cc)
{
	if (cc == 0) {
		return;
	}
	wr(cc + S2_PLL_MODE, rd(cc + S2_PLL_MODE) & ~S2_PLL_OUTCTRL);
	wr(cc + S2_PLL_USER_CTL, rd(cc + S2_PLL_USER_CTL) & ~S2_PLL_OUT_MASK);
	wr(cc + S2_PLL_OPMODE, S2_PLL_OPMODE_STANDBY);
}

static void
stage2_clocks_down(struct s2_clk_state *st)
{
	if (s2_mclkcc_va != 0) {
		wr(s2_mclkcc_va + S2_MCLK0_CBCR, rd(s2_mclkcc_va + S2_MCLK0_CBCR) & ~1u);
		wr(s2_mclkcc_va + S2_MCLK0_RCG + S2_RCG_CMD, rd(s2_mclkcc_va + S2_MCLK0_RCG + S2_RCG_CMD) & ~2u);
		wr(s2_mclkcc_va + S2_MCLK2_CBCR, rd(s2_mclkcc_va + S2_MCLK2_CBCR) & ~1u);
		wr(s2_mclkcc_va + S2_MCLK2_RCG + S2_RCG_CMD, rd(s2_mclkcc_va + S2_MCLK2_RCG + S2_RCG_CMD) & ~2u);
		if (st->pll0_on) {
			stage2_pll0_down(s2_mclkcc_va);
			st->pll0_on = false;
			s2_pll0_enabled = false;
		}
		if (st->mclkcc_ctl_changed) {
			wr(s2_mclkcc_va + 0x410c, st->ctl410c_orig);
			wr(s2_mclkcc_va + 0x4100, st->ctl4100_orig);
			wr(s2_mclkcc_va + 0x40f8, st->sleep_orig);
			st->mclkcc_ctl_changed = false;
		}
	}
	if (st->gdsc_changed && s2_camcc_va != 0) {
		wr(s2_camcc_va + 0x1134c, st->gdsc_orig | 1u);
		for (unsigned i = 0; i < 200u && (rd(s2_camcc_va + 0x11350) & (1u << 16)) != 0; i++) {
			us(10);
		}
		say("s2: titan_top_gdsc collapsed: gdscr=%#x cfg=%#x\n",
		    rd(s2_camcc_va + 0x1134c), rd(s2_camcc_va + 0x11350));
		st->gdsc_changed = false;
		s2_gdsc_on = false;
	}
	if (st->gcc_changed_mask != 0 && s2_gcc_va != 0) {
		for (int i = 2; i >= 0; i--) {
			if ((st->gcc_changed_mask & (1u << i)) != 0) {
				wr(s2_gcc_va + s2_gcc_offs[i], st->gcc_orig[i]);
			}
		}
		st->gcc_changed_mask = 0;
	}
	if (st->mxc_voted) {
		(void)hakios_rpmh_level("mxc.lvl", 0);
		st->mxc_voted = false;
	}
	if (st->mmcx_voted) {
		(void)hakios_rpmh_level("mmcx.lvl", 0);
		st->mmcx_voted = false;
	}
	say("s2: camera clocks/GDSC/MMCX restored\n");
}

static bool
stage2_clocks_up(struct s2_clk_state *st, uint32_t want_mclk_khz)
{
	uint32_t mmcx_lvl = 128u;
	uint32_t mxc_lvl = 0u;

	memset(st, 0, sizeof(*st));
	(void)PE_parse_boot_argn("cam_probe_mmcx", &mmcx_lvl, sizeof(mmcx_lvl));
	(void)PE_parse_boot_argn("cam_probe_mxc", &mxc_lvl, sizeof(mxc_lvl));

	/* 1) RPMh XO (index 3 = 128 in cmd_db) + MMCX (128 = LOW_SVS) */
	bool xo_ok = hakios_rpmh_write("xo.lvl", 3u);
	bool mmcx_ok = hakios_rpmh_level("mmcx.lvl", mmcx_lvl);
	st->mmcx_voted = mmcx_ok;
	say("s2: RPMh xo.lvl(3)=%s mmcx.lvl(%u)=%s\n",
	    xo_ok ? "ok" : "FAIL", mmcx_lvl, mmcx_ok ? "ok" : "FAIL");
	if (mxc_lvl != 0) {
		st->mxc_voted = hakios_rpmh_level("mxc.lvl", mxc_lvl);
		say("s2: RPMh mxc.lvl(%u)=%s\n", mxc_lvl, st->mxc_voted ? "ok" : "FAIL");
	}
	if (!xo_ok || !mmcx_ok) {
		goto fail;
	}

	/* 2) GCC camera AHB / MCLK AHB / XO branches */
	if (s2_gcc_va == 0) {
		s2_gcc_va = ml_io_map(GCC_PHYS, PROBE_GCC_SIZE);
	}
	if (s2_gcc_va == 0) {
		say("s2: GCC map failed\n");
		goto fail;
	}
	for (unsigned i = 0; i < 3u; i++) {
		uint32_t off = s2_gcc_offs[i];
		uint32_t before = rd(s2_gcc_va + off);
		st->gcc_orig[i] = before;
		wr(s2_gcc_va + off, before | 1u);
		st->gcc_changed_mask |= (1u << i);
		for (unsigned t = 0; t < 100u && (rd(s2_gcc_va + off) & (1u << 31)) != 0; t++) {
			us(10);
		}
		if ((rd(s2_gcc_va + off) & (1u << 31)) != 0 && (before & 2u) != 0) {
			/* Clear HWCG bit 1 if branch remained gated under hardware clock gating */
			wr(s2_gcc_va + off, (before | 1u) & ~2u);
			for (unsigned t = 0; t < 100u && (rd(s2_gcc_va + off) & (1u << 31)) != 0; t++) {
				us(10);
			}
		}
		uint32_t after = rd(s2_gcc_va + off);
		say("s2: GCC %#x: %#x -> %#x (%s)\n", off, before, after,
		    (after & (1u << 31)) == 0 ? "on" : "STILL OFF");
		if (i < 2u && (after & (1u << 31)) != 0) {
			/* Fail-fast: never touch CAMBISTMCLKCC or CAMCC if AHB branch stays off */
			say("s2: aborting before cold CAMCC/MCLKCC access\n");
			goto fail;
		}
	}

	/* 3) CAMCC titan_top_gdsc (0x0ade0000 + 0x1134c / 0x11350 bit 16 POWER_ON) */
	if (s2_camcc_va == 0) {
		s2_camcc_va = ml_io_map(PROBE_CAMCC_PHYS, PROBE_CAMCC_SIZE);
	}
	if (s2_camcc_va == 0) {
		say("s2: CAMCC map failed\n");
		goto fail;
	}
	st->gdsc_orig = rd(s2_camcc_va + 0x1134c);
	wr(s2_camcc_va + 0x1134c, st->gdsc_orig & ~1u);
	st->gdsc_changed = true;
	s2_gdsc_on = true;
	for (unsigned i = 0; i < 500u && (rd(s2_camcc_va + 0x11350) & (1u << 16)) == 0; i++) {
		us(10);
	}
	bool gdsc_ok = (rd(s2_camcc_va + 0x11350) & (1u << 16)) != 0;
	s2_gdsc_ok = gdsc_ok ? 1u : 0u;
	say("s2: titan_top_gdsc: %#x -> %#x cfg=%#x (%s)\n",
	    st->gdsc_orig, rd(s2_camcc_va + 0x1134c), rd(s2_camcc_va + 0x11350),
	    gdsc_ok ? "ON" : "NOT ON");
	if (!gdsc_ok) {
		goto fail;
	}

	/* 4) CAMBISTMCLKCC (0x01760000) sleep_clk + undocumented output enables 0x4100/0x410c */
	if (s2_mclkcc_va == 0) {
		s2_mclkcc_va = ml_io_map(MCLKCC_PHYS, PROBE_MCLKCC_SIZE);
	}
	if (s2_mclkcc_va == 0) {
		say("s2: CAMBISTMCLKCC map failed\n");
		goto fail;
	}
	st->sleep_orig = rd(s2_mclkcc_va + 0x40f8);
	st->ctl4100_orig = rd(s2_mclkcc_va + 0x4100);
	st->ctl410c_orig = rd(s2_mclkcc_va + 0x410c);
	say("s2: MCLKCC before: sleep(0x40f8)=%#x 0x4100=%#x 0x410c=%#x\n",
	    st->sleep_orig, st->ctl4100_orig, st->ctl410c_orig);
	wr(s2_mclkcc_va + 0x40f8, st->sleep_orig | 1u);
	wr(s2_mclkcc_va + 0x4100, 0xfu);
	wr(s2_mclkcc_va + 0x410c, 0x3u);
	st->mclkcc_ctl_changed = true;

	/* 5) Rivian ELU PLL0 @ 960 MHz for 24 MHz MCLK (fallback to 19.2 MHz TCXO if lock fails) */
	if (want_mclk_khz == 24000u) {
		if (stage2_pll0_up(s2_mclkcc_va)) {
			st->pll0_on = true;
			st->use_24mhz = true;
			s2_pll0_enabled = true;
			s2_pll0_locked = 1u;
			s2_mclk_khz = 24000u;
		} else {
			say("s2: falling back to 19.2 MHz BI_TCXO MCLK\n");
			st->use_24mhz = false;
			s2_pll0_locked = 0u;
			s2_mclk_khz = 19200u;
		}
	} else {
		st->use_24mhz = false;
		s2_pll0_locked = 0u;
		s2_mclk_khz = 19200u;
		say("s2: MCLK override: using 19.2 MHz BI_TCXO (bypassing PLL0)\n");
	}
	return true;

fail:
	stage2_clocks_down(st);
	return false;
}

static bool
stage2_mclk_on(unsigned idx, vm_offset_t rcg_off, vm_offset_t cbcr_off,
    const struct s2_saved_pin *mclk_pin, bool use_24mhz, uint32_t *ones_out)
{
	vm_offset_t cc = s2_mclkcc_va;

	if (cc == 0 || !mclk_pin->saved) {
		return false;
	}
	wr(cc + rcg_off + S2_RCG_CMD, rd(cc + rcg_off + S2_RCG_CMD) | 2u); /* CMD_ROOT_EN */
	if (use_24mhz) {
		wr(cc + rcg_off + S2_RCG_M, S2_RCG_M_24MHZ);
		wr(cc + rcg_off + S2_RCG_N, S2_RCG_N_24MHZ);
		wr(cc + rcg_off + S2_RCG_D, S2_RCG_D_24MHZ);
		wr(cc + rcg_off + S2_RCG_CFG, S2_RCG_CFG_24MHZ);
	} else {
		wr(cc + rcg_off + S2_RCG_M, 0u);
		wr(cc + rcg_off + S2_RCG_N, 0u);
		wr(cc + rcg_off + S2_RCG_D, 0u);
		wr(cc + rcg_off + S2_RCG_CFG, S2_RCG_CFG_19P2MHZ);
	}
	wr(cc + rcg_off + S2_RCG_CMD, rd(cc + rcg_off + S2_RCG_CMD) | 1u); /* CMD_UPDATE */
	for (unsigned i = 0; i < 100u && (rd(cc + rcg_off + S2_RCG_CMD) & 1u) != 0; i++) {
		us(10);
	}
	wr(cc + cbcr_off, rd(cc + cbcr_off) | 1u);
	for (unsigned i = 0; i < 100u && (rd(cc + cbcr_off) & (1u << 31)) != 0; i++) {
		us(10);
	}
	/* DTS cam_sensor_mclk{0,2}_active: func 1, drive 2mA, bias-disable */
	s2_pin_cfg(mclk_pin, CFG_FUNC(1) | CFG_DRIVE(2));
	us(50);

	unsigned ones = 0;
	for (unsigned i = 0; i < 1000u; i++) {
		ones += rd(mclk_pin->va + 4) & 1u;
	}
	if (ones_out != NULL) {
		*ones_out = ones;
	}
	uint32_t cbcr = rd(cc + cbcr_off);
	say("s2: MCLK%u (%s, gpio%u): cmd=%#x cfg=%#x cbcr=%#x (%s), pin_cfg=%#x, %u/1000 high (%s)\n",
	    idx, use_24mhz ? "24.0MHz" : "19.2MHz", mclk_pin->gpio,
	    rd(cc + rcg_off + S2_RCG_CMD), rd(cc + rcg_off + S2_RCG_CFG), cbcr,
	    (cbcr & (1u << 31)) == 0 ? "running" : "STILL OFF",
	    rd(mclk_pin->va), ones, (ones > 0u && ones < 1000u) ? "toggles" : "STILL");
	return (cbcr & (1u << 31)) == 0;
}

static void
stage2_mclk_off(vm_offset_t rcg_off, vm_offset_t cbcr_off, struct s2_saved_pin *mclk_pin)
{
	if (s2_mclkcc_va != 0) {
		wr(s2_mclkcc_va + cbcr_off, rd(s2_mclkcc_va + cbcr_off) & ~1u);
		wr(s2_mclkcc_va + rcg_off + S2_RCG_CMD, rd(s2_mclkcc_va + rcg_off + S2_RCG_CMD) & ~2u);
	}
	s2_pin_restore(mclk_pin);
}

/*
 * Stage 2A: Rear Macro cam-sensor3 (ov02f10_aston)
 * Truth table (com.zte.sensormodule.zte_ov02f10_aston.bin + nx789j-stock.dts):
 *   pwrup: RESET(gpio13)=0 (+3ms) -> VIO(ldom5 1800mV)=1 (+3ms) -> VANA(ldom6 2800mV)=1 (+10ms)
 *          -> RESET(gpio13)=1 (+10ms) -> MCLK0(gpio89, 24MHz)=1 (+5ms)
 *   probe: CCI0 M0 (gpio113/114), 7-bit 0x3d (8-bit 0x7a), 1B addr 0x02, 1B data == 0x56
 *   pwrdn: MCLK0=0 (+1ms) -> RESET=0 (+1ms) -> VIO(ldom5)=0 (+1ms) -> VANA(ldom6)=0 (+1ms) -> restore pins
 */
static void
stage2_probe_ov02f10(bool use_24mhz)
{
	struct s2_saved_pin p_rst = { 0 }, p_mclk = { 0 };
	struct s2_bus bus = { .name = "CCI0-M0", .sda = NX_S3_GPIO_SDA, .scl = NX_S3_GPIO_SCL };
	bool vio_on = false, vana_on = false, mclk_on = false;

	say("s2[1/2]: probing rear macro cam-sensor3 (ov02f10_aston, addr7=0x3d, reg=0x02, exp=0x56)...\n");
	if (!s2_pin_save(&p_rst, NX_S3_GPIO_RESET) || !s2_pin_save(&p_mclk, NX_S3_GPIO_MCLK)) {
		goto down;
	}
	s2_rst3_va = p_rst.va;
	s2_rst3_orig_cfg = p_rst.cfg;

	/* Step 1: RESET low (+3 ms) */
	s2_pin_out(&p_rst, false);
	__atomic_store_n(&s2_rst3_active, 1u, __ATOMIC_RELEASE);
	us(3000);

	/* Step 2: VIO ldom5 1800 mV (+3 ms) */
	vio_on = hakios_rpmh_regulator("ldom5", 1800u, true, 0u);
	if (!vio_on) {
		say("s2[1/2]: ov02f10 ldom5 (1800 mV) NOT VOTED\n");
		goto down;
	}
	us(3000);

	/* Step 3: VANA ldom6 2800 mV (+10 ms) */
	vana_on = hakios_rpmh_regulator("ldom6", 2800u, true, 0u);
	if (!vana_on) {
		say("s2[1/2]: ov02f10 ldom6 (2800 mV) NOT VOTED\n");
		goto down;
	}
	us(10000);

	/* Step 4: RESET high (+10 ms) */
	s2_pin_out(&p_rst, true);
	us(10000);

	/* Step 5: MCLK0 24 MHz (+5 ms) */
	mclk_on = stage2_mclk_on(0u, S2_MCLK0_RCG, S2_MCLK0_CBCR, &p_mclk, use_24mhz, &s2_s3_mclk_ones);
	us(5000);

	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0) {
		goto down;
	}
	if (s2_bus_take(&bus, &s2_s3_bus_idle)) {
		uint16_t id = 0, id_lo = 0;

		if (s2_i2c_read(&bus, NX_S3_I2C_ADDR7, NX_S3_ID_REG, 1u, &id, 1u)) {
			s2_s3_id = id;
			s2_s3_ok = (id == NX_S3_ID_EXPECTED) ? 1u : 0u;
			(void)s2_i2c_read(&bus, NX_S3_I2C_ADDR7, 0x0003u, 1u, &id_lo, 1u);
			say("s2[1/2]: ov02f10_aston Chip ID reg 0x02=%#04x (reg 0x03=%#04x) -> %s\n",
			    id, id_lo, s2_s3_ok ? "MATCH (OV02F10)" : "UNEXPECTED");
		} else {
			say("s2[1/2]: ov02f10_aston Chip ID read FAILED (mclk_ok=%u)\n", mclk_on ? 1u : 0u);
		}
		s2_bus_give_back(&bus);
	}

down:
	/* Strict reverse power-down matching zte_ov02f10_aston.bin pwrdn */
	stage2_mclk_off(S2_MCLK0_RCG, S2_MCLK0_CBCR, &p_mclk);
	us(1000);
	if (p_rst.saved) {
		s2_pin_out(&p_rst, false);
		us(1000);
	}
	if (vio_on) {
		(void)hakios_rpmh_regulator("ldom5", 0u, false, 0u);
		us(1000);
	}
	if (vana_on) {
		(void)hakios_rpmh_regulator("ldom6", 0u, false, 0u);
		us(1000);
	}
	s2_pin_restore(&p_rst);
	__atomic_store_n(&s2_rst3_active, 0u, __ATOMIC_RELEASE);
	say("s2[1/2]: ov02f10_aston powered down & pins restored (gpio13=%#x gpio89=%#x)\n",
	    rd(pin(NX_S3_GPIO_RESET)), rd(pin(NX_S3_GPIO_MCLK)));
}

/*
 * Stage 2B: Rear Main cam-sensor0 (ov50e40_aston)
 * Truth table (com.zte.sensormodule.zte_ov50e40_aston.bin + nx789j-stock.dts):
 *   pwrup: [optional CUSTOM_GPIO1 gpio111 ONLY if cam_probe_oisvdd=1; default 0 = untouched]
 *          RESET(gpio3, eGPIO 0x801)=0 (+1ms) -> VANA(ldom3 2800mV)=1 (+1ms)
 *          -> VIO(ldom5 1800mV)=1 (+1ms) -> VDIG(ldom1 1104mV NPM)=1 (+1ms)
 *          -> MCLK2(gpio91, 24MHz)=1 (+5ms) -> RESET(gpio3)=1 (+10ms)
 *   probe: CCI0 M1 (gpio115/116), 7-bit 0x36 (8-bit 0x6c), 2B addr 0x300b, 2B data == 0x5045
 *   pwrdn: MCLK2=0 (+2ms) -> RESET=0 (+1ms) -> VDIG(ldom1)=0 (+1ms) -> VIO(ldom5)=0 (+1ms)
 *          -> VANA(ldom3)=0 (+1ms) -> [optional gpio111=0] -> restore pins (gpio3 -> 0x801)
 */
static void
stage2_probe_ov50e40(bool use_24mhz, bool allow_oisvdd)
{
	struct s2_saved_pin p_rst = { 0 }, p_mclk = { 0 }, p_oisvdd = { 0 };
	struct s2_bus bus = { .name = "CCI0-M1", .sda = NX_S0_GPIO_SDA, .scl = NX_S0_GPIO_SCL };
	bool vana_on = false, vio_on = false, vdig_on = false, mclk_on = false, oisvdd_on = false;

	say("s2[2/2]: probing rear main cam-sensor0 (ov50e40_aston, addr7=0x36, reg=0x300b, exp=0x5045, oisvdd=%u)...\n",
	    allow_oisvdd ? 1u : 0u);
	if (!s2_pin_save(&p_rst, NX_S0_GPIO_RESET) || !s2_pin_save(&p_mclk, NX_S0_GPIO_MCLK)) {
		goto down;
	}
	s2_rst0_va = p_rst.va;
	s2_rst0_orig_cfg = p_rst.cfg;

	/* Hold RESET (eGPIO gpio3) low first, taking APPS eGPIO bit 12 ownership */
	s2_pin_out(&p_rst, false);
	__atomic_store_n(&s2_rst0_active, 1u, __ATOMIC_RELEASE);
	say("s2[2/2]: gpio3 (eGPIO reset) low: orig=%#x now=%#x io=%#x\n",
	    p_rst.cfg, rd(p_rst.va), rd(p_rst.va + 4));
	us(1000);

	/* Opt-in only (default 0): leave ldom7 & gpio111 untouched unless cam_probe_oisvdd=1 */
	if (allow_oisvdd && s2_pin_save(&p_oisvdd, NX_S0_GPIO_OISVDD)) {
		s2_oisvdd_va = p_oisvdd.va;
		s2_pin_out(&p_oisvdd, true);
		__atomic_store_n(&s2_oisvdd_active, 1u, __ATOMIC_RELEASE);
		oisvdd_on = true;
		us(1000);
	}

	/* Step 1: VANA ldom3 2800 mV (+1 ms) */
	vana_on = hakios_rpmh_regulator("ldom3", 2800u, true, 0u);
	if (!vana_on) {
		say("s2[2/2]: ov50e40 ldom3 (2800 mV) NOT VOTED\n");
		goto down;
	}
	us(1000);

	/* Step 2: VIO ldom5 1800 mV (+1 ms) */
	vio_on = hakios_rpmh_regulator("ldom5", 1800u, true, 0u);
	if (!vio_on) {
		say("s2[2/2]: ov50e40 ldom5 (1800 mV) NOT VOTED\n");
		goto down;
	}
	us(1000);

	/* Step 3: VDIG ldom1 1104 mV NPM (mode 7, per nx789j-stock.dts pmic5-ldo 454 mA) (+1 ms) */
	vdig_on = hakios_rpmh_regulator("ldom1", 1104u, true, 7u);
	if (!vdig_on) {
		say("s2[2/2]: ov50e40 ldom1 (1104 mV) NOT VOTED\n");
		goto down;
	}
	us(1000);

	/* Step 4: MCLK2 24 MHz (+5 ms) */
	mclk_on = stage2_mclk_on(2u, S2_MCLK2_RCG, S2_MCLK2_CBCR, &p_mclk, use_24mhz, &s2_s0_mclk_ones);
	us(5000);

	/* Step 5: Release RESET (gpio3) high (+10 ms) */
	s2_pin_out(&p_rst, true);
	us(10000);

	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0) {
		goto down;
	}
	if (s2_bus_take(&bus, &s2_s0_bus_idle)) {
		uint16_t id = 0, pid_hi = 0;

		if (s2_i2c_read(&bus, NX_S0_I2C_ADDR7, NX_S0_ID_REG, 2u, &id, 2u)) {
			s2_s0_id = id;
			s2_s0_ok = (id == NX_S0_ID_EXPECTED) ? 1u : 0u;
			(void)s2_i2c_read(&bus, NX_S0_I2C_ADDR7, 0x300au, 2u, &pid_hi, 1u);
			say("s2[2/2]: ov50e40_aston Chip ID reg 0x300b=%#06x (reg 0x300a=%#04x) -> %s\n",
			    id, pid_hi, s2_s0_ok ? "MATCH (OV50E40)" : "UNEXPECTED");
		} else {
			say("s2[2/2]: ov50e40_aston Chip ID read FAILED (mclk_ok=%u, oisvdd=%u)\n",
			    mclk_on ? 1u : 0u, allow_oisvdd ? 1u : 0u);
		}
		s2_bus_give_back(&bus);
	}

down:
	/* Strict reverse power-down matching zte_ov50e40_aston.bin pwrdn */
	stage2_mclk_off(S2_MCLK2_RCG, S2_MCLK2_CBCR, &p_mclk);
	us(2000);
	if (p_rst.saved) {
		s2_pin_out(&p_rst, false);
		us(1000);
	}
	if (vdig_on) {
		(void)hakios_rpmh_regulator("ldom1", 0u, false, 0u);
		us(1000);
	}
	if (vio_on) {
		(void)hakios_rpmh_regulator("ldom5", 0u, false, 0u);
		us(1000);
	}
	if (vana_on) {
		(void)hakios_rpmh_regulator("ldom3", 0u, false, 0u);
		us(1000);
	}
	if (oisvdd_on) {
		s2_pin_out(&p_oisvdd, false);
		us(1000);
		s2_pin_restore(&p_oisvdd);
		__atomic_store_n(&s2_oisvdd_active, 0u, __ATOMIC_RELEASE);
	}
	s2_pin_restore(&p_rst);
	__atomic_store_n(&s2_rst0_active, 0u, __ATOMIC_RELEASE);
	say("s2[2/2]: ov50e40_aston powered down & pins restored (gpio3=%#x gpio91=%#x)\n",
	    rd(pin(NX_S0_GPIO_RESET)), rd(pin(NX_S0_GPIO_MCLK)));
}

static void
nx789j_probe_stage2_thread(void *arg __unused, wait_result_t w __unused)
{
	uint32_t wait_s = 40;
	uint32_t want_mclk_khz = 24000u;
	uint32_t allow_oisvdd = 0u;
	struct s2_clk_state clk;
	const char *dev = hakios_soc_device();

	__atomic_store_n(&cam_state_code, 1u, __ATOMIC_RELEASE);
	if (!PE_parse_boot_argn("cam_probe_delay", &wait_s, sizeof(wait_s))) {
		(void)PE_parse_boot_argn("dadacam_delay", &wait_s, sizeof(wait_s));
	}
	(void)PE_parse_boot_argn("cam_probe_mclk", &want_mclk_khz, sizeof(want_mclk_khz));
	(void)PE_parse_boot_argn("cam_probe_oisvdd", &allow_oisvdd, sizeof(allow_oisvdd));

	probe_sleep_s_interruptible(wait_s);
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0) {
		__atomic_store_n(&cam_state_code, 4u, __ATOMIC_RELEASE);
		thread_terminate(current_thread());
		return;
	}

	say("=== NX789J SM8750 Camera Stage 2 probe start (dev=%s, delay=%us, mclk=%ukHz, oisvdd=%u) ===\n",
	    dev != NULL ? dev : "unknown", wait_s, want_mclk_khz, allow_oisvdd != 0 ? 1u : 0u);
	__atomic_store_n(&s2_hw_active, 1u, __ATOMIC_RELEASE);

	if (stage2_clocks_up(&clk, want_mclk_khz)) {
		if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) == 0) {
			stage2_probe_ov02f10(clk.use_24mhz);
		}
		if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) == 0) {
			us(10000);
			stage2_probe_ov50e40(clk.use_24mhz, allow_oisvdd != 0);
		}
		stage2_clocks_down(&clk);
	}

	__atomic_store_n(&s2_hw_active, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&cam_state_code,
	    __atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0 ? 4u : 2u, __ATOMIC_RELEASE);
	say("=== NX789J SM8750 Camera Stage 2 probe done: s3(ov02f10)=%#04x(ok=%u) s0(ov50e40)=%#06x(ok=%u) ===\n",
	    s2_s3_id, s2_s3_ok, s2_s0_id, s2_s0_ok);
	thread_terminate(current_thread());
}

/*
 * Shutdown / reboot / panic quiesce (one CPU, interrupts off, no locks, no sleeping, no RPMh):
 * complete no-op when cam_probe=0/1 or Stage 2 already powered down cleanly.
 * Hook point in osfmk/arm64/loader_return.c: declare beside hakios_dada_audio_quiesce() (L62)
 * and call right after hakios_dada_audio_quiesce() (L539).
 */
void hakios_dada_camera_quiesce(void);

void
hakios_dada_camera_quiesce(void)
{
	__atomic_store_n(&cam_quiescing, 1u, __ATOMIC_RELEASE);
	if (__atomic_load_n(&s2_hw_active, __ATOMIC_ACQUIRE) == 0) {
		return;
	}
	if (s2_mclkcc_va != 0 && s2_gcc_va != 0 &&
	    (rd(s2_gcc_va + 0xa0004u) & (1u << 31)) == 0) {
		wr(s2_mclkcc_va + S2_MCLK0_CBCR, rd(s2_mclkcc_va + S2_MCLK0_CBCR) & ~1u);
		wr(s2_mclkcc_va + S2_MCLK0_RCG + S2_RCG_CMD, rd(s2_mclkcc_va + S2_MCLK0_RCG + S2_RCG_CMD) & ~2u);
		wr(s2_mclkcc_va + S2_MCLK2_CBCR, rd(s2_mclkcc_va + S2_MCLK2_CBCR) & ~1u);
		wr(s2_mclkcc_va + S2_MCLK2_RCG + S2_RCG_CMD, rd(s2_mclkcc_va + S2_MCLK2_RCG + S2_RCG_CMD) & ~2u);
		if (s2_pll0_enabled) {
			stage2_pll0_down(s2_mclkcc_va);
			s2_pll0_enabled = false;
		}
	}
	if (__atomic_load_n(&s2_rst3_active, __ATOMIC_ACQUIRE) != 0 && s2_rst3_va != 0) {
		uint32_t cfg = CFG_DRIVE(2) | CFG_OUTPUT;
		if ((s2_rst3_orig_cfg & (1u << 11)) != 0) {
			cfg |= (1u << 11) | (1u << 12);
		}
		wr(s2_rst3_va + 4, 0u);
		wr(s2_rst3_va, cfg);
		__atomic_store_n(&s2_rst3_active, 0u, __ATOMIC_RELEASE);
	}
	if (__atomic_load_n(&s2_rst0_active, __ATOMIC_ACQUIRE) != 0 && s2_rst0_va != 0) {
		uint32_t cfg = CFG_DRIVE(2) | CFG_OUTPUT;
		if ((s2_rst0_orig_cfg & (1u << 11)) != 0) {
			cfg |= (1u << 11) | (1u << 12);
		}
		wr(s2_rst0_va + 4, 0u);
		wr(s2_rst0_va, cfg);
		__atomic_store_n(&s2_rst0_active, 0u, __ATOMIC_RELEASE);
	}
	if (__atomic_load_n(&s2_oisvdd_active, __ATOMIC_ACQUIRE) != 0 && s2_oisvdd_va != 0) {
		wr(s2_oisvdd_va + 4, 0u);
		wr(s2_oisvdd_va, CFG_DRIVE(2) | CFG_OUTPUT);
		__atomic_store_n(&s2_oisvdd_active, 0u, __ATOMIC_RELEASE);
	}
	if (s2_gdsc_on && s2_camcc_va != 0 && s2_gcc_va != 0 &&
	    (rd(s2_gcc_va + 0x26004u) & (1u << 31)) == 0) {
		wr(s2_camcc_va + 0x1134c, rd(s2_camcc_va + 0x1134c) | 1u);
		s2_gdsc_on = false;
	}
	__atomic_store_n(&s2_hw_active, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&s2_quiesced, 1u, __ATOMIC_RELEASE);
	say("quiesce: MCLK/PLL0/reset/GDSC safely gated off\n");
}

static int
sysctl_nx789j_cam_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	static const char *const state_names[] = { "idle", "running", "done", "refused", "aborted" };
	char buf[384];
	const char *dev = hakios_soc_device();
	uint32_t sc = __atomic_load_n(&cam_state_code, __ATOMIC_ACQUIRE);
	const char *st = sc < (sizeof(state_names) / sizeof(state_names[0])) ? state_names[sc] : "unknown";
	int n;
	size_t len;

	n = snprintf(buf, sizeof(buf),
	    "dev=%s mode=%u state=%s cmddb=%u/16 pm8010m=%u smmu_smr=%u/%u smmu_cb=%u/%u "
	    "gdsc=%u pll0=%u mclk_khz=%u s3_id=0x%02x s3_ok=%u s3_mclk=%u s3_bus=%u/%u "
	    "s0_id=0x%04x s0_ok=%u s0_mclk=%u s0_bus=%u/%u active=%u q=%u",
	    dev != NULL ? dev : "unknown", cam_probe_mode, st,
	    s1_cmddb_found, s1_pm8010m_cnt,
	    s1_smmu_free_smr, s1_smmu_total_smr, s1_smmu_free_cb, s1_smmu_total_cb,
	    s2_gdsc_ok, s2_pll0_locked, s2_mclk_khz,
	    s2_s3_id, s2_s3_ok, s2_s3_mclk_ones, s2_s3_bus_idle & 1u, (s2_s3_bus_idle >> 1) & 1u,
	    s2_s0_id, s2_s0_ok, s2_s0_mclk_ones, s2_s0_bus_idle & 1u, (s2_s0_bus_idle >> 1) & 1u,
	    __atomic_load_n(&s2_hw_active, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&s2_quiesced, __ATOMIC_ACQUIRE));
	len = (n < 0) ? 0 : ((size_t)n >= sizeof(buf) ? sizeof(buf) - 1 : (size_t)n);
	return SYSCTL_OUT(req, buf, len + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_cam_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_cam_stats, "A", "NX789J SM8750 camera Stage 1/2 probe stats");

void hakios_dada_camera_init(void);

void
hakios_dada_camera_init(void)
{
	uint32_t probe = 0;
	uint32_t level = 0;
	thread_t thread;

	(void)PE_parse_boot_argn("cam_probe", &probe, sizeof(probe));
	(void)PE_parse_boot_argn("dadacam", &level, sizeof(level));
	if (probe == 0 && level == 0) {
		return;
	}
	if (probe == 1u || (probe == 0u && hakios_soc_is_sm8750() && level == 1u)) {
		cam_probe_mode = 1u;
		if (kernel_thread_start(nx789j_probe_thread, NULL, &thread) == KERN_SUCCESS) {
			thread_deallocate(thread);
		}
		return;
	}
	if (probe == 2u) {
		cam_probe_mode = 2u;
		if (!hakios_soc_is_sm8750()) {
			__atomic_store_n(&cam_state_code, 3u, __ATOMIC_RELEASE);
			say("refusing cam_probe=2 on non-SM8750 device\n");
			return;
		}
		if (kernel_thread_start(nx789j_probe_stage2_thread, NULL, &thread) == KERN_SUCCESS) {
			thread_deallocate(thread);
		}
		return;
	}
	if (probe > 2u) {
		cam_probe_mode = probe;
		__atomic_store_n(&cam_state_code, 3u, __ATOMIC_RELEASE);
		say("refusing unsupported cam_probe=%u (valid: 1=zero-write, 2=stage2 chip-id)\n", probe);
		return;
	}
	/* Legacy Xiaomi 15 (dada) OVX9100 active power-up: only on dada with dadacam>=2 */
	{
		const char *dev = hakios_soc_device();

		if (dev == NULL || strcmp(dev, "dada") != 0) {
			__atomic_store_n(&cam_state_code, 3u, __ATOMIC_RELEASE);
			say("refusing legacy dada active power-up (dadacam=%u) on %s; use cam_probe=1 or cam_probe=2\n",
			    level, dev != NULL ? dev : "unknown");
			return;
		}
	}
	if (kernel_thread_start(camera_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}
