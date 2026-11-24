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
 * 2) Legacy Xiaomi 15 (dada) OVX9100 active power-up prototype:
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
		extern bool hakios_rpmh_write(const char *name, uint32_t value);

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
nx789j_probe_thread(void *arg __unused, wait_result_t w __unused)
{
	uint32_t wait_s = 40;
	uint32_t force_cc = 0;
	uint32_t spmi_obs = 0; /* default 0: pure MMIO-read ARB_CORE/CNFG scan (literal 0 MMIO writes) */
	uint32_t gcc_mclk_ahb = (1u << 31), gcc_cam_ahb = (1u << 31);
	const char *dev = hakios_soc_device();
	const struct hakios_soc_facts *soc = hakios_soc_facts();

	if (!PE_parse_boot_argn("cam_probe_delay", &wait_s, sizeof(wait_s))) {
		(void)PE_parse_boot_argn("dadacam_delay", &wait_s, sizeof(wait_s));
	}
	(void)PE_parse_boot_argn("cam_probe_force_cc", &force_cc, sizeof(force_cc));
	(void)PE_parse_boot_argn("cam_probe_spmi", &spmi_obs, sizeof(spmi_obs));
	if (wait_s > 0) {
		delay_for_interval(wait_s * 1000u, NSEC_PER_MSEC);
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
	say("=== NX789J SM8750 Camera Stage 1 ZERO-WRITE probe done (0 GPIO/clk/pwr writes) ===\n");
	thread_terminate(current_thread());
}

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
	if (probe != 0 || (hakios_soc_is_sm8750() && level == 1)) {
		if (kernel_thread_start(nx789j_probe_thread, NULL, &thread) == KERN_SUCCESS) {
			thread_deallocate(thread);
		}
		return;
	}
	/* Legacy Xiaomi 15 (dada) OVX9100 active power-up: only on dada with dadacam>=2 */
	{
		const char *dev = hakios_soc_device();

		if (dev == NULL || strcmp(dev, "dada") != 0) {
			say("refusing legacy dada active power-up (dadacam=%u) on %s; use cam_probe=1\n",
			    level, dev != NULL ? dev : "unknown");
			return;
		}
	}
	if (kernel_thread_start(camera_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}
