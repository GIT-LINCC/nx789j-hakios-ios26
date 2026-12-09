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
 *      - Tears down PLL0, MCLKCC ctl, titan_top_gdsc, and GCC camera branches cleanly
 *        (preserves shared RPMh mmcx.lvl/mxc.lvl used by MDSS/DPU/DSI0).
 *    Exports lock-free/IRQ-safe `hakios_dada_camera_quiesce()` and read-only `sysctl hw.nx789j_cam_stats`.
 *
 * 3) RedMagic 10 Pro (NX789J, SM8750) Stage 3A Titan 980 on-chip TPG colorbar loopback (`cam_probe=3`):
 *    Triggered by boot-arg `cam_probe=3` on SM8750 only (refused on non-SM8750), zero external sensor
 *    dependency. Delays 40 s by default (`cam_probe_delay` / `dadacam_delay`). Brings up RPMh (`xo.lvl`,
 *    `mmcx.lvl`, `MM1`/`MM0` BCM) + GCC camera AHB/AXI/XO + `titan_top_gdsc` + CAMCC Taycan ELU `PLL0`
 *    (1200 MHz Main / 600 MHz Even / 400 MHz Odd) + RCG2s (`slow_ahb` 80 MHz, `fast_ahb` 300 MHz,
 *    `camnoc_rt_axi` 200 MHz, `cphy_rx`/`ife_lite`/`ife_lite_csid` 400 MHz, `xo`) + CBCRs; sets up
 *    Apps SMMU (`0x15000000`) safe bypass SMR for `SID=0x1c00` under `redwood_smmu_lock`; allocates 2
 *    contiguous DMA frame slots; runs `tpg13@0ad8b000` (v1.4.0 RAW10 colorbars) -> `csid_lite0@0ad6d000`
 *    (`TPG_MUX_EN|TPG_NUM_SEL=1`) -> `vfe_lite0@0ad6e000` (RDI0 WM0 frame-mode DMA to RAM); polls
 *    `CSID_BUF_DONE_IRQ_STATUS` for >=3 frames; validates non-zero pixels, colorbar horizontal transitions,
 *    and FNV-1a hash; then stops streaming and tears down SMMU/clocks/PLL0/GDSC/MM1 in strict reverse
 *    order (preserves shared RPMh mmcx.lvl and MM0 used by MDSS/DPU/DSI0).
 *
 * 4) RedMagic 10 Pro (NX789J, SM8750) Stage 3B-1 real-sensor D-PHY capture (`cam_probe=4`):
 *    Triggered by boot-arg `cam_probe=4` on SM8750 only. Brings up rear macro OV02F10 (`cam-sensor3`,
 *    CCI0-M0 0x3d, MCLK0 24 MHz, RST GPIO13, camera-private ldom5/ldom6) + CSIPHY0@0xada9000 (v2.3.0,
 *    1-lane D-PHY, 1600x1200@30fps RAW10 DT=0x2b CFA=GBRG) + CSID-Lite0 (`CSI2_RX_CFG0=0x00132100`)
 *    + VFE-Lite0 + SMMU bypass. Runs single-boot dual verification: Phase A sensor test pattern
 *    (`0xfd=1, 0x0d=1`, >=2 frames) -> live switch to Phase B real optical scene (`0xfd=1, 0x0d=0x44`,
 *    tuned exposure/gain, >=4 frames, settled last frame). Tears down in strict reverse order
 *    (preserving shared ldog3/ldoi3/ldof1/mmcx.lvl/mxc.lvl/MM0, zero S2CR writes, zero ml_io_unmap),
 *    copies 64-byte `RWCF` header + 2,400,000-byte RAW10 scene frame into an independent `kalloc_data`
 *    buffer exposed via read-only `/dev/redwood-camera`, and immediately frees the 4.6 MiB DMA pool.
 *
 * 5) Legacy Xiaomi 15 (dada) OVX9100 active power-up prototype:
 *    Retained strictly behind `dadacam>=2` on `dada` only (refused on `nx789j`).
 *
 * When neither `cam_probe` nor `dadacam` is non-zero, hakios_dada_camera_init() is a silent no-op.
 */
#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <kern/thread_call.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <machine/machine_routines.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/redwood_camera.h>
#include <sys/redwood_input.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/uio.h>
#include <vm/memory_types.h>
#include <vm/vm_kern.h>
#include <vm/vm_kern_xnu.h>

#include "hakios_soc.h"
#include "nx789j_cam_tables.h"

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_unmappable(vm_offset_t phys_addr, vm_size_t size, unsigned int flags);
extern uint64_t kvtophys(vm_offset_t va);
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

static void
s3_spin_us(uint32_t n)
{
	uint64_t deadline;

	nanoseconds_to_absolutetime((uint64_t)n * NSEC_PER_USEC, &deadline);
	deadline += mach_absolute_time();
	while (mach_absolute_time() < deadline) {
	}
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

/* Adaptive bit-bang half-period in us: default 2 us (~200 kHz Fast-Mode with TLMM MMIO
 * overhead), automatically backing off to 3 us / 5 us on any bus NACK or readback mismatch. */
static uint32_t s2_i2c_half_bit_us = 2u;

static void
half_bit(void)
{
	uint32_t d = s2_i2c_half_bit_us;

	if (d < 1u) {
		d = 1u;
	} else if (d > 5u) {
		d = 5u;
	}
	s3_spin_us(d);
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
#define S2_MCLK1_RCG                    0x401cUL
#define S2_MCLK1_CBCR                   0x4034UL
#define S2_MCLK2_RCG                    0x4038UL
#define S2_MCLK2_CBCR                   0x4050UL
#define S2_MCLK4_RCG                    0x4070UL
#define S2_MCLK4_CBCR                   0x4088UL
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
#define NX_S0_GPIO_OISVDD               111u    /* CAM_OISVDD2 (DW9784 VCM/OIS enable) */
#define NX_S0_GPIO_SDA                  115u    /* CCI0_M1_SDA */
#define NX_S0_GPIO_SCL                  116u    /* CCI0_M1_SCL */
#define NX_S0_I2C_ADDR7                 0x36u   /* 8-bit 0x6c (ov50e40_aston) */
#define NX_S0_ID_REG                    0x300bu /* 2-byte addr, 2-byte data */
#define NX_S0_ID_EXPECTED               0x5045u

/* Front Under-Display cam-sensor1 (ov16a1q_aston, CCI1-M0, MCLK4, CSIPHY3 4-lane D-PHY) */
#define NX_S1_GPIO_RESET                7u      /* CAM_RESET4 */
#define NX_S1_GPIO_VDIG                 5u      /* CAM_VDIG4 */
#define NX_S1_GPIO_VANA                 4u      /* CAM_VANA4 */
#define NX_S1_GPIO_MCLK                 93u     /* CAMIF_MCLK4 (func 1) */
#define NX_S1_GPIO_SDA                  117u    /* CCI1_M0_SDA */
#define NX_S1_GPIO_SCL                  118u    /* CCI1_M0_SCL */
#define NX_S1_I2C_ADDR7                 0x10u   /* 8-bit 0x20 (ov16a1q_aston) */
#define NX_S1_ID_REG                    0x300bu /* 2-byte addr, 2-byte data */
#define NX_S1_ID_EXPECTED               0x1641u

/* Rear Ultra-Wide cam-sensor2 (ov50d40_aston, CCI0-M0, MCLK1, CSIPHY1 4-lane D-PHY) */
#define NX_S2_GPIO_RESET                15u     /* CAM_RESET1 */
#define NX_S2_GPIO_VANA                 2u      /* CAM_VANA1 */
#define NX_S2_GPIO_MCLK                 90u     /* CAMIF_MCLK1 (func 1) */
#define NX_S2_GPIO_SDA                  113u    /* CCI0_M0_SDA */
#define NX_S2_GPIO_SCL                  114u    /* CCI0_M0_SCL */
#define NX_S2_I2C_ADDR7                 0x22u   /* 8-bit 0x44 (ov50d40_aston) */
#define NX_S2_ID_REG                    0x300bu /* 2-byte addr, 2-byte data */
#define NX_S2_ID_EXPECTED               0x5044u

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
	if (s2_i2c_half_bit_us < 5u) {
		s2_i2c_half_bit_us = 5u;
		say("live: %s I2C rd NACK at reg=%#x (%s); backing off half_bit -> 5us\n",
		    b->name, reg, stage != NULL ? stage : "unknown");
		us(50);
		if (s2_i2c_read_once(b, addr7, reg, addr_bytes, value, data_bytes, true, &stage)) {
			return true;
		}
	}
	say("s2: %s addr7=%#04x reg=%#x (P+S): NACK at %s\n",
	    b->name, addr7, reg, stage != NULL ? stage : "unknown");
	return false;
}

/* Sequential multi-byte I2C read (16-bit BE start address, chunked <=64B, for OV50E40 EEPROM 0x50) */
static bool
s2_i2c_read_buf_once(const struct s2_bus *b, uint8_t addr7, uint16_t reg, uint8_t *out,
    uint32_t len, bool stop_between)
{
	const char *failed = NULL;

	s2_bus_start(b);
	if (!s2_bus_write_byte(b, (uint8_t)(addr7 << 1))) {
		failed = "addr-wr";
	} else if (!s2_bus_write_byte(b, (uint8_t)(reg >> 8))) {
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
		return false;
	}
	for (uint32_t i = 0u; i < len; i++) {
		out[i] = s2_bus_read_byte(b, (i + 1u) < len);
	}
	s2_bus_stop(b);
	return true;
}

static bool
s2_i2c_read_buf(const struct s2_bus *b, uint8_t addr7, uint16_t start_reg, uint8_t *out, uint32_t len)
{
	uint32_t off = 0u;

	while (off < len) {
		uint32_t chunk = (len - off) > 64u ? 64u : (len - off);
		uint16_t reg = (uint16_t)(start_reg + off);
		bool ok = s2_i2c_read_buf_once(b, addr7, reg, out + off, chunk, false);
		if (!ok) {
			half_bit();
			ok = s2_i2c_read_buf_once(b, addr7, reg, out + off, chunk, true);
		}
		if (!ok) {
			return false;
		}
		off += chunk;
	}
	return true;
}

/* Sensor I2C register write (1B or 2B register address, 1B data, adaptive backoff on NACK) */
static bool
s2_i2c_write_once(const struct s2_bus *b, uint8_t addr7, uint16_t reg, unsigned addr_bytes,
    uint8_t val, const char **fail_stage)
{
	const char *failed = NULL;

	s2_bus_start(b);
	if (!s2_bus_write_byte(b, (uint8_t)(addr7 << 1))) {
		failed = "addr-wr";
	} else if (addr_bytes == 2u && !s2_bus_write_byte(b, (uint8_t)(reg >> 8))) {
		failed = "reg-hi";
	} else if (!s2_bus_write_byte(b, (uint8_t)(reg & 0xffu))) {
		failed = "reg-lo";
	} else if (!s2_bus_write_byte(b, val)) {
		failed = "data";
	}
	s2_bus_stop(b);
	if (failed != NULL && fail_stage != NULL) {
		*fail_stage = failed;
	}
	return failed == NULL;
}

static bool
s2_i2c_write(const struct s2_bus *b, uint8_t addr7, uint16_t reg, unsigned addr_bytes, uint8_t val)
{
	const char *stage = NULL;

	if (s2_i2c_write_once(b, addr7, reg, addr_bytes, val, &stage)) {
		return true;
	}
	if (s2_i2c_half_bit_us < 3u) {
		s2_i2c_half_bit_us = 3u;
		say("live: %s I2C NACK at reg=%#x (%s); backing off half_bit -> %uus\n",
		    b->name, reg, stage != NULL ? stage : "unknown", s2_i2c_half_bit_us);
	}
	us(20);
	if (s2_i2c_write_once(b, addr7, reg, addr_bytes, val, &stage)) {
		return true;
	}
	if (s2_i2c_half_bit_us < 5u) {
		s2_i2c_half_bit_us = 5u;
		say("live: %s I2C NACK retry at reg=%#x (%s); backing off half_bit -> %uus\n",
		    b->name, reg, stage != NULL ? stage : "unknown", s2_i2c_half_bit_us);
		us(50);
		if (s2_i2c_write_once(b, addr7, reg, addr_bytes, val, &stage)) {
			return true;
		}
	}
	say("s3b: %s wr addr7=%#04x reg=%#x val=%#04x FAILED (NACK at %s)\n",
	    b->name, addr7, reg, val, stage != NULL ? stage : "unknown");
	return false;
}

/* 16-bit big-endian register address + 16-bit big-endian data I2C write (DW9784 VCM/OIS) */
static bool
s2_i2c_write16_once(const struct s2_bus *b, uint8_t addr7, uint16_t reg, uint16_t val,
    const char **fail_stage)
{
	const char *failed = NULL;

	s2_bus_start(b);
	if (!s2_bus_write_byte(b, (uint8_t)(addr7 << 1))) {
		failed = "addr-wr";
	} else if (!s2_bus_write_byte(b, (uint8_t)(reg >> 8))) {
		failed = "reg-hi";
	} else if (!s2_bus_write_byte(b, (uint8_t)(reg & 0xffu))) {
		failed = "reg-lo";
	} else if (!s2_bus_write_byte(b, (uint8_t)(val >> 8))) {
		failed = "data-hi";
	} else if (!s2_bus_write_byte(b, (uint8_t)(val & 0xffu))) {
		failed = "data-lo";
	}
	s2_bus_stop(b);
	if (failed != NULL && fail_stage != NULL) {
		*fail_stage = failed;
	}
	return failed == NULL;
}

static bool
s2_i2c_write16(const struct s2_bus *b, uint8_t addr7, uint16_t reg, uint16_t val)
{
	const char *stage = NULL;

	if (s2_i2c_write16_once(b, addr7, reg, val, &stage)) {
		return true;
	}
	if (s2_i2c_half_bit_us < 3u) {
		s2_i2c_half_bit_us = 3u;
	}
	us(20);
	if (s2_i2c_write16_once(b, addr7, reg, val, &stage)) {
		return true;
	}
	if (s2_i2c_half_bit_us < 5u) {
		s2_i2c_half_bit_us = 5u;
		us(50);
		if (s2_i2c_write16_once(b, addr7, reg, val, &stage)) {
			return true;
		}
	}
	say("live: %s wr16 addr7=%#04x reg=%#06x val=%#06x FAILED (NACK at %s)\n",
	    b->name, addr7, reg, val, stage != NULL ? stage : "unknown");
	return false;
}

/* ==== BEGIN HAKIOS_CAMCC_COORDINATOR ==== */
/*
 * Shared SM8750 CAMCC / GCC / titan_top_gdsc / PLL0 power coordinator.
 * Serializes all top-level camera power transitions between live VFE-Lite
 * (hakios_dada_camera.c) and Spectra Titan 980 dual-ICP (nx789j_spectra_hw.c).
 *
 * Strict acyclic lock hierarchy (zero deadlock):
 *   Level 1 (subsystem): nx_live_lock OR spectra_lock (never nested with each other)
 *   Level 2 (leaf):      hakios_camcc_lock (never acquires any subsystem/SMMU/RPMh lock)
 *
 * Hardware invariant (SM8750 CAMCC titan_top_gdsc 0x1134c/0x11350):
 *   Every child CBCR (incl. camnoc_xo 0x11324 & camnoc_nrt_axi 0x11310), every RCG
 *   (parked to XO with ROOT_EN=0), PLL1/PLL2, and PLL0 MUST be cleanly stopped BEFORE
 *   titan_top_gdsc SW_COLLAPSE=1 is asserted, otherwise the GDSC HW FSM wedges
 *   permanently at gdscr=0x050e0000, cfg=0x00000000 until cold reboot.
 */
#define CAMCC_GCC_CAM_AHB_CBCR          0x26004u
#define CAMCC_GCC_QMIP_NRT_AHB_CBCR     0x26008u
#define CAMCC_GCC_QMIP_RT_AHB_CBCR      0x2600cu
#define CAMCC_GCC_QMIP_CMD_AHB_CBCR     0x26010u
#define CAMCC_GCC_CAM_HF_AXI_CBCR       0x26014u
#define CAMCC_GCC_CAM_SF_AXI_CBCR       0x26024u
#define CAMCC_GCC_CAM_XO_CBCR           0x26034u

#define CAMCC_TITAN_TOP_GDSCR           0x1134cu
#define CAMCC_TITAN_TOP_CFG_GDSCR       0x11350u

#define CAMCC_PLL0_BASE                 0x0000u
#define CAMCC_PLL1_BASE                 0x1000u
#define CAMCC_PLL2_BASE                 0x2000u
#define CAMCC_TPLL_MODE                 0x000u
#define CAMCC_TPLL_OPMODE               0x004u
#define CAMCC_TPLL_STATUS               0x00cu
#define CAMCC_TPLL_L_VAL                0x010u
#define CAMCC_TPLL_ALPHA_VAL            0x014u
#define CAMCC_TPLL_USER_CTL             0x018u
#define CAMCC_TPLL_USER_CTL_U           0x01cu
#define CAMCC_TPLL_CONFIG_CTL           0x020u
#define CAMCC_TPLL_CONFIG_CTL_U         0x024u
#define CAMCC_TPLL_CONFIG_CTL_U1        0x028u
#define CAMCC_TPLL_TEST_CTL             0x02cu
#define CAMCC_TPLL_TEST_CTL_U           0x030u
#define CAMCC_TPLL_OUTCTRL              (1u << 0)
#define CAMCC_TPLL_RESET_N              (1u << 2)
#define CAMCC_TPLL_LOCK_DET             (1u << 31)
#define CAMCC_TPLL_OUT_MASK             0x07u

#define CAMCC_XO_RCGR                   0x11364u
#define CAMCC_SLOW_AHB_RCGR             0x10100u
#define CAMCC_FAST_AHB_RCGR             0x100dcu
#define CAMCC_CAMNOC_AXI_RCGR           0x112e8u

#define CAMCC_CBCR_CAM_TOP_AHB          0x113acu
#define CAMCC_CBCR_CAM_TOP_FAST_AHB     0x1139cu
#define CAMCC_CBCR_CORE_AHB             0x11360u
#define CAMCC_CBCR_QDSS_DEBUG_XO        0x11348u
#define CAMCC_CBCR_CAMNOC_DCD_XO        0x11320u
#define CAMCC_CBCR_CAMNOC_XO            0x11324u
#define CAMCC_CBCR_CAMNOC_RT_AXI        0x11300u
#define CAMCC_CBCR_CAMNOC_NRT_AXI       0x11310u

#ifndef HAKIOS_CAMCC_HOST_TEST
static LCK_GRP_DECLARE(hakios_camcc_lck_grp, "nx789j-camcc");
static LCK_MTX_DECLARE(hakios_camcc_lock, &hakios_camcc_lck_grp);
#define CAMCC_LOCK()            lck_mtx_lock(&hakios_camcc_lock)
#define CAMCC_UNLOCK()          lck_mtx_unlock(&hakios_camcc_lock)
#define CAMCC_MAP_GCC()         ml_io_map(GCC_PHYS, PROBE_GCC_SIZE)
#define CAMCC_MAP_CAMCC()       ml_io_map(PROBE_CAMCC_PHYS, PROBE_CAMCC_SIZE)
#define CAMCC_RD(a)             rd(a)
#define CAMCC_WR(a, v)          wr((a), (v))
#define CAMCC_US(n)             us(n)
#define CAMCC_SPIN_US(n)        s3_spin_us(n)
#define CAMCC_LOG(...)          say(__VA_ARGS__)
#endif

struct camcc_cbcr_entry {
	const char *name;
	uint32_t off;
	bool halt_skip;
	bool clear_hwcg;
};

struct camcc_rcg_entry {
	const char *name;
	uint32_t cmd_off;
	uint32_t cfg_val;
};

static const struct camcc_cbcr_entry camcc_shared_gcc_clks[5] = {
	{ "gcc_camera_ahb",          CAMCC_GCC_CAM_AHB_CBCR,      false, true  },
	{ "gcc_qmip_camera_rt_ahb",  CAMCC_GCC_QMIP_RT_AHB_CBCR,  false, true  },
	{ "gcc_qmip_camera_cmd_ahb", CAMCC_GCC_QMIP_CMD_AHB_CBCR, false, true  },
	{ "gcc_camera_hf_axi",       CAMCC_GCC_CAM_HF_AXI_CBCR,   true,  true  },
	{ "gcc_camera_xo",           CAMCC_GCC_CAM_XO_CBCR,       false, false },
};

static const struct camcc_rcg_entry camcc_shared_rcgs[4] = {
	{ "cam_cc_xo_src",            CAMCC_XO_RCGR,         0x000u },
	{ "cam_cc_slow_ahb_src",      CAMCC_SLOW_AHB_RCGR,   0x20eu },
	{ "cam_cc_fast_ahb_src",      CAMCC_FAST_AHB_RCGR,   0x203u },
	{ "cam_cc_camnoc_rt_axi_src", CAMCC_CAMNOC_AXI_RCGR, 0x202u },
};

static const struct camcc_cbcr_entry camcc_shared_top_clks[7] = {
	{ "cam_top_ahb",      CAMCC_CBCR_CAM_TOP_AHB,      false, true  },
	{ "cam_top_fast_ahb", CAMCC_CBCR_CAM_TOP_FAST_AHB, false, true  },
	{ "core_ahb",         CAMCC_CBCR_CORE_AHB,         true,  false },
	{ "qdss_debug_xo",    CAMCC_CBCR_QDSS_DEBUG_XO,    false, true  },
	{ "camnoc_dcd_xo",    CAMCC_CBCR_CAMNOC_DCD_XO,    false, true  },
	{ "camnoc_xo",        CAMCC_CBCR_CAMNOC_XO,        false, true  },
	{ "camnoc_rt_axi",    CAMCC_CBCR_CAMNOC_RT_AXI,    false, true  },
};

static vm_offset_t camcc_coord_gcc_va;
static vm_offset_t camcc_coord_cc_va;
static uint32_t camcc_cam_refs;         /* live / stage2 / stage3 / stage3b top refs */
static uint32_t camcc_sp_refs;          /* Spectra top refs */
static uint32_t camcc_nrt_refs;         /* Spectra + transient QoS NRT/SF refs */
static bool camcc_top_hw_on;
static bool camcc_nrt_hw_on;

/* Atomic mirrors for lockless reboot/panic quiesce & read-only sysctl */
static volatile uint32_t camcc_cam_refs_atomic;
static volatile uint32_t camcc_sp_refs_atomic;
static volatile uint32_t camcc_nrt_refs_atomic;
static volatile uint32_t camcc_top_hw_atomic;
static volatile uint32_t camcc_nrt_hw_atomic;

static inline void
camcc_wait_us(uint32_t n, bool lockless)
{
	if (lockless) {
		CAMCC_SPIN_US(n);
	} else {
		CAMCC_US(n);
	}
}

static void
camcc_sync_mirrors_locked(void)
{
	__atomic_store_n(&camcc_cam_refs_atomic, camcc_cam_refs, __ATOMIC_RELEASE);
	__atomic_store_n(&camcc_sp_refs_atomic, camcc_sp_refs, __ATOMIC_RELEASE);
	__atomic_store_n(&camcc_nrt_refs_atomic, camcc_nrt_refs, __ATOMIC_RELEASE);
	__atomic_store_n(&camcc_top_hw_atomic, camcc_top_hw_on ? 1u : 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&camcc_nrt_hw_atomic, camcc_nrt_hw_on ? 1u : 0u, __ATOMIC_RELEASE);
#ifndef HAKIOS_CAMCC_HOST_TEST
	if (camcc_coord_gcc_va != 0) {
		s2_gcc_va = camcc_coord_gcc_va;
	}
	if (camcc_coord_cc_va != 0) {
		s2_camcc_va = camcc_coord_cc_va;
	}
	if (camcc_top_hw_on) {
		s2_gdsc_ok = 1u;
	}
#endif
}

static bool
camcc_cbcr_enable_one(vm_offset_t base, uint32_t off, bool halt_skip, bool clear_hwcg, const char *name)
{
	uint32_t before = CAMCC_RD(base + off);
	if (before == UINT32_MAX) {
		CAMCC_LOG("camcc: CBCR %s(%#x) invalid read\n", name, off);
		return false;
	}
	uint32_t target = before | 1u;
	if (clear_hwcg && halt_skip) {
		target &= ~2u;
	}
	CAMCC_WR(base + off, target);
	if (halt_skip) {
		CAMCC_US(20);
		return true;
	}
	for (uint32_t t = 0; t < 400u; t++) {
		uint32_t v = CAMCC_RD(base + off);
		if ((v & (1u << 31)) == 0 || ((v >> 28) & 7u) == 2u) {
			return true;
		}
		CAMCC_US(5);
	}
	if (clear_hwcg && (before & 2u) != 0) {
		CAMCC_WR(base + off, (before | 1u) & ~2u);
		for (uint32_t t = 0; t < 400u; t++) {
			uint32_t v = CAMCC_RD(base + off);
			if ((v & (1u << 31)) == 0 || ((v >> 28) & 7u) == 2u) {
				return true;
			}
			CAMCC_US(5);
		}
	}
	CAMCC_LOG("camcc: CBCR %s(%#x) HALTED (%#x -> %#x)\n", name, off, before, CAMCC_RD(base + off));
	return false;
}

static void
camcc_cbcr_disable_one(vm_offset_t base, uint32_t off, bool halt_skip, bool lockless)
{
	if (base == 0) {
		return;
	}
	uint32_t v = CAMCC_RD(base + off);
	if (v == UINT32_MAX) {
		return;
	}
	CAMCC_WR(base + off, v & ~1u);
	if (halt_skip) {
		camcc_wait_us(20u, lockless);
		return;
	}
	for (uint32_t t = 0; t < 100u; t++) {
		if ((CAMCC_RD(base + off) & (1u << 31)) != 0) {
			return;
		}
		camcc_wait_us(5u, lockless);
	}
}

static bool
camcc_rcg_set_one(vm_offset_t cc, uint32_t cmd_off, uint32_t cfg_val, const char *name)
{
	uint32_t cmd = CAMCC_RD(cc + cmd_off);
	uint32_t orig = CAMCC_RD(cc + cmd_off + 4u);
	uint32_t next = (orig & ~0x371fu) | cfg_val;

	if ((orig & 0x371fu) == cfg_val && (cmd & 2u) != 0 && (cmd & (1u << 31)) == 0) {
		return true;
	}
	CAMCC_WR(cc + cmd_off, cmd | 2u); /* ROOT_EN */
	CAMCC_WR(cc + cmd_off + 4u, next);
	CAMCC_WR(cc + cmd_off, CAMCC_RD(cc + cmd_off) | 1u); /* UPDATE */
	for (uint32_t t = 0; t < 200u; t++) {
		if ((CAMCC_RD(cc + cmd_off) & 1u) == 0) {
			return true;
		}
		CAMCC_US(5);
	}
	CAMCC_LOG("camcc: RCG %s(%#x) update timeout (cmd=%#x cfg=%#x)\n",
	    name, cmd_off, CAMCC_RD(cc + cmd_off), CAMCC_RD(cc + cmd_off + 4u));
	return false;
}

static void
camcc_rcg_park_one(vm_offset_t cc, uint32_t cmd_off, bool lockless)
{
	if (cc == 0) {
		return;
	}
	uint32_t cmd = CAMCC_RD(cc + cmd_off);
	uint32_t cfg = CAMCC_RD(cc + cmd_off + 4u);
	if (cmd == UINT32_MAX || cfg == UINT32_MAX) {
		return;
	}
	if ((cfg & 0x371fu) != 0u) {
		if ((cmd & 2u) == 0) {
			CAMCC_WR(cc + cmd_off, cmd | 2u); /* brief ROOT_EN so UPDATE drains */
		}
		CAMCC_WR(cc + cmd_off + 4u, cfg & ~0x371fu); /* park to safe BI_TCXO (src=0, div=0) */
		CAMCC_WR(cc + cmd_off, CAMCC_RD(cc + cmd_off) | 1u); /* UPDATE */
		for (uint32_t t = 0; t < 200u; t++) {
			if ((CAMCC_RD(cc + cmd_off) & 1u) == 0) {
				break;
			}
			camcc_wait_us(5u, lockless);
		}
	}
	CAMCC_WR(cc + cmd_off, CAMCC_RD(cc + cmd_off) & ~2u); /* clear ROOT_EN */
}

static bool
camcc_pll0_up_one(vm_offset_t cc)
{
	uint32_t mode = CAMCC_RD(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_MODE);
	uint32_t op = CAMCC_RD(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_OPMODE);

	if ((op & 1u) != 0 && (mode & CAMCC_TPLL_OUTCTRL) != 0 && (mode & CAMCC_TPLL_LOCK_DET) != 0) {
		return true;
	}
	/* Linux camcc-sm8750.c cam_cc_pll0_config (1200 MHz Main / 600 Even / 400 Odd) */
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_L_VAL, 0x0044003eu);
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_ALPHA_VAL, 0x00008000u);
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_CONFIG_CTL, 0x19660387u);
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_CONFIG_CTL_U, 0x098060a0u);
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_CONFIG_CTL_U1, 0xb416cb20u);
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_USER_CTL, 0x00008400u);
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_USER_CTL_U, 0x00000002u);
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_TEST_CTL, 0u);
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_TEST_CTL_U, 0u);

	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_MODE,
	    CAMCC_RD(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_MODE) & ~CAMCC_TPLL_OUTCTRL);
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_OPMODE, 0u);
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_MODE,
	    CAMCC_RD(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_MODE) | CAMCC_TPLL_RESET_N);
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_OPMODE, 1u);

	for (uint32_t i = 0; i < 400u; i++) {
		if ((CAMCC_RD(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_MODE) & CAMCC_TPLL_LOCK_DET) != 0) {
			CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_USER_CTL,
			    CAMCC_RD(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_USER_CTL) | CAMCC_TPLL_OUT_MASK);
			CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_MODE,
			    CAMCC_RD(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_MODE) | CAMCC_TPLL_OUTCTRL);
			CAMCC_LOG("camcc: PLL0 locked @ 1200/600/400 MHz (mode=%#x uctl=%#x)\n",
			    CAMCC_RD(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_MODE),
			    CAMCC_RD(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_USER_CTL));
			return true;
		}
		CAMCC_US(10);
	}
	CAMCC_LOG("camcc: PLL0 LOCK TIMEOUT (mode=%#x op=%#x st=%#x)\n",
	    CAMCC_RD(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_MODE),
	    CAMCC_RD(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_OPMODE),
	    CAMCC_RD(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_STATUS));
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_OPMODE, 0u);
	CAMCC_WR(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_MODE,
	    CAMCC_RD(cc + CAMCC_PLL0_BASE + CAMCC_TPLL_MODE) & ~CAMCC_TPLL_RESET_N);
	return false;
}

static void
camcc_taycan_pll_down_one(vm_offset_t cc, uint32_t base)
{
	if (cc == 0) {
		return;
	}
	uint32_t mode = CAMCC_RD(cc + base + CAMCC_TPLL_MODE);
	if (mode == UINT32_MAX) {
		return;
	}
	/* Strict Taycan ELU reverse order: OUTCTRL=0 -> OUT_MASK=0 -> OPMODE=0 -> RESET_N=0 */
	CAMCC_WR(cc + base + CAMCC_TPLL_MODE, mode & ~CAMCC_TPLL_OUTCTRL);
	CAMCC_WR(cc + base + CAMCC_TPLL_USER_CTL,
	    CAMCC_RD(cc + base + CAMCC_TPLL_USER_CTL) & ~CAMCC_TPLL_OUT_MASK);
	CAMCC_WR(cc + base + CAMCC_TPLL_OPMODE, 0u);
	CAMCC_WR(cc + base + CAMCC_TPLL_MODE,
	    CAMCC_RD(cc + base + CAMCC_TPLL_MODE) & ~CAMCC_TPLL_RESET_N);
}

static bool
camcc_gdsc_on_one(vm_offset_t cc)
{
	uint32_t v = CAMCC_RD(cc + CAMCC_TITAN_TOP_GDSCR);
	uint32_t cfg = CAMCC_RD(cc + CAMCC_TITAN_TOP_CFG_GDSCR);
	if (v == UINT32_MAX || cfg == UINT32_MAX) {
		CAMCC_LOG("camcc: titan_top_gdsc bad read (%#x/%#x)\n", v, cfg);
		return false;
	}
	if ((cfg & (1u << 16)) != 0 && (v & 3u) == 0) {
		return true;
	}
	/* Clear SW_COLLAPSE (bit 0) and HW_CONTROL (bit 1) */
	CAMCC_WR(cc + CAMCC_TITAN_TOP_GDSCR, v & ~3u);
	for (uint32_t i = 0; i < 1000u; i++) {
		v = CAMCC_RD(cc + CAMCC_TITAN_TOP_GDSCR);
		cfg = CAMCC_RD(cc + CAMCC_TITAN_TOP_CFG_GDSCR);
		if (cfg != UINT32_MAX && (cfg & (1u << 16)) != 0 && (v & 1u) == 0) {
			CAMCC_LOG("camcc: titan_top_gdsc ON (gdscr=%#x cfg=%#x)\n", v, cfg);
			return true;
		}
		CAMCC_US(10);
	}
	CAMCC_LOG("camcc: titan_top_gdsc failed to power on (gdscr=%#x cfg=%#x)\n", v, cfg);
	return false;
}

static void
camcc_gdsc_collapse_one(vm_offset_t cc, bool lockless)
{
	if (cc == 0) {
		return;
	}
	uint32_t v = CAMCC_RD(cc + CAMCC_TITAN_TOP_GDSCR);
	if (v == UINT32_MAX) {
		return;
	}
	/* Clear HW_CONTROL (bit 1), assert SW_COLLAPSE (bit 0), poll CFG_GDSCR bit 16 == 0 */
	CAMCC_WR(cc + CAMCC_TITAN_TOP_GDSCR, (v & ~2u) | 1u);
	for (uint32_t i = 0; i < 500u; i++) {
		if ((CAMCC_RD(cc + CAMCC_TITAN_TOP_CFG_GDSCR) & (1u << 16)) == 0) {
			break;
		}
		camcc_wait_us(10u, lockless);
	}
	CAMCC_LOG("camcc: titan_top_gdsc collapsed (gdscr=%#x cfg=%#x)\n",
	    CAMCC_RD(cc + CAMCC_TITAN_TOP_GDSCR),
	    CAMCC_RD(cc + CAMCC_TITAN_TOP_CFG_GDSCR));
}

static bool
camcc_nrt_hw_up_locked(void)
{
	if (camcc_nrt_hw_on) {
		return true;
	}
	if (camcc_coord_gcc_va == 0 || camcc_coord_cc_va == 0 || !camcc_top_hw_on) {
		return false;
	}
	if (!camcc_cbcr_enable_one(camcc_coord_gcc_va, CAMCC_GCC_QMIP_NRT_AHB_CBCR, false, true, "gcc_qmip_nrt") ||
	    !camcc_cbcr_enable_one(camcc_coord_gcc_va, CAMCC_GCC_CAM_SF_AXI_CBCR, true, true, "gcc_sf_axi") ||
	    !camcc_cbcr_enable_one(camcc_coord_cc_va, CAMCC_CBCR_CAMNOC_NRT_AXI, false, true, "camnoc_nrt_axi")) {
		camcc_cbcr_disable_one(camcc_coord_cc_va, CAMCC_CBCR_CAMNOC_NRT_AXI, false, false);
		camcc_cbcr_disable_one(camcc_coord_gcc_va, CAMCC_GCC_CAM_SF_AXI_CBCR, true, false);
		camcc_cbcr_disable_one(camcc_coord_gcc_va, CAMCC_GCC_QMIP_NRT_AHB_CBCR, false, false);
		return false;
	}
	camcc_nrt_hw_on = true;
	return true;
}

static void
camcc_nrt_hw_down_locked(bool lockless)
{
	if (camcc_coord_cc_va != 0 && camcc_coord_gcc_va != 0 &&
	    (CAMCC_RD(camcc_coord_gcc_va + CAMCC_GCC_CAM_AHB_CBCR) & (1u << 31)) == 0) {
		camcc_cbcr_disable_one(camcc_coord_cc_va, CAMCC_CBCR_CAMNOC_NRT_AXI, false, lockless);
	}
	if (camcc_coord_gcc_va != 0) {
		camcc_cbcr_disable_one(camcc_coord_gcc_va, CAMCC_GCC_CAM_SF_AXI_CBCR, true, lockless);
		camcc_cbcr_disable_one(camcc_coord_gcc_va, CAMCC_GCC_QMIP_NRT_AHB_CBCR, false, lockless);
	}
	camcc_nrt_hw_on = false;
}

static void
camcc_top_hw_down_locked(bool lockless)
{
	vm_offset_t gcc = camcc_coord_gcc_va;
	vm_offset_t cc = camcc_coord_cc_va;

	if (cc != 0 && gcc != 0 && (CAMCC_RD(gcc + CAMCC_GCC_CAM_AHB_CBCR) & (1u << 31)) == 0) {
		/* 1. Ensure all 8 top/CAMNOC CBCRs (including camnoc_nrt_axi & camnoc_xo) are gated */
		camcc_cbcr_disable_one(cc, CAMCC_CBCR_CAMNOC_NRT_AXI, false, lockless);
		for (int i = (int)(sizeof(camcc_shared_top_clks) / sizeof(camcc_shared_top_clks[0])) - 1; i >= 0; i--) {
			camcc_cbcr_disable_one(cc, camcc_shared_top_clks[i].off,
			    camcc_shared_top_clks[i].halt_skip, lockless);
		}
		/* 2. Park all 4 shared RCGs back to XO and clear ROOT_EN */
		for (int i = (int)(sizeof(camcc_shared_rcgs) / sizeof(camcc_shared_rcgs[0])) - 1; i >= 0; i--) {
			camcc_rcg_park_one(cc, camcc_shared_rcgs[i].cmd_off, lockless);
		}
		/* 3. Power down PLL0 (and guard-check PLL1/PLL2 are off before collapsing titan_top_gdsc) */
		camcc_taycan_pll_down_one(cc, CAMCC_PLL0_BASE);
		/* 4. Collapse titan_top_gdsc and poll CFG_GDSCR bit 16 == 0 */
		camcc_gdsc_collapse_one(cc, lockless);
	}
	/* 5. Gate all 7 shared GCC camera branches in reverse order */
	if (gcc != 0) {
		camcc_cbcr_disable_one(gcc, CAMCC_GCC_CAM_XO_CBCR, false, lockless);
		camcc_cbcr_disable_one(gcc, CAMCC_GCC_CAM_SF_AXI_CBCR, true, lockless);
		camcc_cbcr_disable_one(gcc, CAMCC_GCC_CAM_HF_AXI_CBCR, true, lockless);
		camcc_cbcr_disable_one(gcc, CAMCC_GCC_QMIP_CMD_AHB_CBCR, false, lockless);
		camcc_cbcr_disable_one(gcc, CAMCC_GCC_QMIP_RT_AHB_CBCR, false, lockless);
		camcc_cbcr_disable_one(gcc, CAMCC_GCC_QMIP_NRT_AHB_CBCR, false, lockless);
		camcc_cbcr_disable_one(gcc, CAMCC_GCC_CAM_AHB_CBCR, false, lockless);
	}
	camcc_nrt_hw_on = false;
	camcc_top_hw_on = false;
}

static bool
camcc_top_hw_up_locked(void)
{
	if (camcc_top_hw_on) {
		return true;
	}
	if (camcc_coord_gcc_va == 0) {
		camcc_coord_gcc_va = CAMCC_MAP_GCC();
	}
	if (camcc_coord_cc_va == 0) {
		camcc_coord_cc_va = CAMCC_MAP_CAMCC();
	}
	if (camcc_coord_gcc_va == 0 || camcc_coord_cc_va == 0) {
		CAMCC_LOG("camcc: MMIO map failed gcc=%u camcc=%u\n",
		    (unsigned)(camcc_coord_gcc_va != 0), (unsigned)(camcc_coord_cc_va != 0));
		return false;
	}

	/* 1. Shared GCC camera branches */
	for (uint32_t i = 0; i < (uint32_t)(sizeof(camcc_shared_gcc_clks) / sizeof(camcc_shared_gcc_clks[0])); i++) {
		if (!camcc_cbcr_enable_one(camcc_coord_gcc_va, camcc_shared_gcc_clks[i].off,
		    camcc_shared_gcc_clks[i].halt_skip, camcc_shared_gcc_clks[i].clear_hwcg,
		    camcc_shared_gcc_clks[i].name)) {
			goto fail;
		}
	}
	/* 2. titan_top_gdsc */
	if (!camcc_gdsc_on_one(camcc_coord_cc_va)) {
		goto fail;
	}
	/* 3. CAMCC PLL0 (1200/600/400 MHz) */
	if (!camcc_pll0_up_one(camcc_coord_cc_va)) {
		goto fail;
	}
	/* 4. 4 shared CAMCC RCGs */
	for (uint32_t i = 0; i < (uint32_t)(sizeof(camcc_shared_rcgs) / sizeof(camcc_shared_rcgs[0])); i++) {
		if (!camcc_rcg_set_one(camcc_coord_cc_va, camcc_shared_rcgs[i].cmd_off,
		    camcc_shared_rcgs[i].cfg_val, camcc_shared_rcgs[i].name)) {
			goto fail;
		}
	}
	/* 5. 7 shared top/RT/XO CAMCC CBCRs (including camnoc_xo 0x11324) */
	for (uint32_t i = 0; i < (uint32_t)(sizeof(camcc_shared_top_clks) / sizeof(camcc_shared_top_clks[0])); i++) {
		if (!camcc_cbcr_enable_one(camcc_coord_cc_va, camcc_shared_top_clks[i].off,
		    camcc_shared_top_clks[i].halt_skip, camcc_shared_top_clks[i].clear_hwcg,
		    camcc_shared_top_clks[i].name)) {
			goto fail;
		}
	}

	camcc_top_hw_on = true;
	return true;

fail:
	camcc_top_hw_down_locked(false);
	return false;
}

bool hakios_camcc_top_get(vm_offset_t *gcc_out, vm_offset_t *camcc_out);
void hakios_camcc_top_put(void);
bool hakios_camcc_spectra_get(vm_offset_t *gcc_out, vm_offset_t *camcc_out);
void hakios_camcc_spectra_put(void);
void hakios_camcc_quiesce_release_lockless(bool is_spectra);
void hakios_camcc_get_refcounts(uint32_t *top_refs_out, uint32_t *spectra_refs_out);

bool
hakios_camcc_top_get(vm_offset_t *gcc_out, vm_offset_t *camcc_out)
{
	CAMCC_LOCK();
	if ((camcc_cam_refs + camcc_sp_refs) == 0u) {
		if (!camcc_top_hw_up_locked()) {
			camcc_sync_mirrors_locked();
			CAMCC_UNLOCK();
			return false;
		}
	}
	camcc_cam_refs++;
	camcc_sync_mirrors_locked();
	if (gcc_out != NULL) {
		*gcc_out = camcc_coord_gcc_va;
	}
	if (camcc_out != NULL) {
		*camcc_out = camcc_coord_cc_va;
	}
	CAMCC_UNLOCK();
	return true;
}

void
hakios_camcc_top_put(void)
{
	CAMCC_LOCK();
	if (camcc_cam_refs == 0u) {
		CAMCC_UNLOCK();
		return;
	}
	camcc_cam_refs--;
	if ((camcc_cam_refs + camcc_sp_refs) == 0u) {
		if (camcc_nrt_hw_on && camcc_nrt_refs == 0u) {
			camcc_nrt_hw_down_locked(false);
		}
		camcc_top_hw_down_locked(false);
	}
	camcc_sync_mirrors_locked();
	CAMCC_UNLOCK();
}

static bool
hakios_camcc_nrt_get(void)
{
	CAMCC_LOCK();
	if (!camcc_top_hw_on || (camcc_cam_refs + camcc_sp_refs) == 0u) {
		CAMCC_UNLOCK();
		return false;
	}
	if (camcc_nrt_refs == 0u) {
		if (!camcc_nrt_hw_up_locked()) {
			camcc_sync_mirrors_locked();
			CAMCC_UNLOCK();
			return false;
		}
	}
	camcc_nrt_refs++;
	camcc_sync_mirrors_locked();
	CAMCC_UNLOCK();
	return true;
}

static void
hakios_camcc_nrt_put(void)
{
	CAMCC_LOCK();
	if (camcc_nrt_refs == 0u) {
		CAMCC_UNLOCK();
		return;
	}
	camcc_nrt_refs--;
	if (camcc_nrt_refs == 0u && camcc_nrt_hw_on) {
		camcc_nrt_hw_down_locked(false);
	}
	camcc_sync_mirrors_locked();
	CAMCC_UNLOCK();
}

bool
hakios_camcc_spectra_get(vm_offset_t *gcc_out, vm_offset_t *camcc_out)
{
	CAMCC_LOCK();
	bool brought_top = false;
	if ((camcc_cam_refs + camcc_sp_refs) == 0u) {
		if (!camcc_top_hw_up_locked()) {
			camcc_sync_mirrors_locked();
			CAMCC_UNLOCK();
			return false;
		}
		brought_top = true;
	}
	if (camcc_nrt_refs == 0u) {
		if (!camcc_nrt_hw_up_locked()) {
			if (brought_top) {
				camcc_top_hw_down_locked(false);
			}
			camcc_sync_mirrors_locked();
			CAMCC_UNLOCK();
			return false;
		}
	}
	camcc_sp_refs++;
	camcc_nrt_refs++;
	camcc_sync_mirrors_locked();
	if (gcc_out != NULL) {
		*gcc_out = camcc_coord_gcc_va;
	}
	if (camcc_out != NULL) {
		*camcc_out = camcc_coord_cc_va;
	}
	CAMCC_UNLOCK();
	return true;
}

void
hakios_camcc_spectra_put(void)
{
	CAMCC_LOCK();
	if (camcc_sp_refs == 0u) {
		CAMCC_UNLOCK();
		return;
	}
	camcc_sp_refs--;
	if (camcc_nrt_refs > 0u) {
		camcc_nrt_refs--;
	}
	if (camcc_nrt_refs == 0u && camcc_nrt_hw_on) {
		camcc_nrt_hw_down_locked(false);
	}
	if ((camcc_cam_refs + camcc_sp_refs) == 0u) {
		camcc_top_hw_down_locked(false);
	}
	camcc_sync_mirrors_locked();
	CAMCC_UNLOCK();
}

void
hakios_camcc_quiesce_release_lockless(bool is_spectra)
{
	/* Lockless single-CPU IRQ-off reboot/panic path: no mutexes, spin-only waits. */
	if (is_spectra) {
		__atomic_store_n(&camcc_sp_refs_atomic, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&camcc_nrt_refs_atomic, 0u, __ATOMIC_RELEASE);
		camcc_sp_refs = 0u;
		camcc_nrt_refs = 0u;
		if (__atomic_exchange_n(&camcc_nrt_hw_atomic, 0u, __ATOMIC_ACQ_REL) != 0u) {
			camcc_nrt_hw_down_locked(true);
		}
	} else {
		__atomic_store_n(&camcc_cam_refs_atomic, 0u, __ATOMIC_RELEASE);
		camcc_cam_refs = 0u;
	}

	uint32_t rem_cam = __atomic_load_n(&camcc_cam_refs_atomic, __ATOMIC_ACQUIRE);
	uint32_t rem_sp = __atomic_load_n(&camcc_sp_refs_atomic, __ATOMIC_ACQUIRE);
	if (rem_cam == 0u && rem_sp == 0u &&
	    __atomic_exchange_n(&camcc_top_hw_atomic, 0u, __ATOMIC_ACQ_REL) != 0u) {
		camcc_top_hw_down_locked(true);
	}
}

void
hakios_camcc_get_refcounts(uint32_t *top_refs_out, uint32_t *spectra_refs_out)
{
	uint32_t c = __atomic_load_n(&camcc_cam_refs_atomic, __ATOMIC_ACQUIRE);
	uint32_t s = __atomic_load_n(&camcc_sp_refs_atomic, __ATOMIC_ACQUIRE);
	if (top_refs_out != NULL) {
		*top_refs_out = c + s;
	}
	if (spectra_refs_out != NULL) {
		*spectra_refs_out = s;
	}
}
/* ==== END HAKIOS_CAMCC_COORDINATOR ==== */

struct s2_clk_state {
	bool mmcx_voted;
	bool mxc_voted;
	bool camcc_top_held;
	uint32_t mclk_gcc_orig;
	bool mclk_gcc_changed;
	uint32_t sleep_orig;
	uint32_t ctl4100_orig;
	uint32_t ctl410c_orig;
	bool mclkcc_ctl_changed;
	bool pll0_on;
	bool use_24mhz;
};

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
	if (s2_mclkcc_va != 0 && s2_gcc_va != 0 &&
	    (rd(s2_gcc_va + 0xa0004u) & (1u << 31)) == 0) {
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
	if (st->mclk_gcc_changed && s2_gcc_va != 0) {
		wr(s2_gcc_va + 0xa0004u, st->mclk_gcc_orig);
		st->mclk_gcc_changed = false;
	}
	if (st->camcc_top_held) {
		hakios_camcc_top_put();
		st->camcc_top_held = false;
	}
	/*
	 * NEVER zero shared RPMh domains (mmcx.lvl / mxc.lvl) on teardown or error rollback:
	 * APSS has a single active-set vote per RPMh resource with no cross-driver refcount,
	 * and MDSS/DPU/DSI0 rely on MMCX staying powered (zeroing mmcx.lvl stalls DSI & freezes display).
	 */
	if (st->mxc_voted) {
		say("s2: skipping mxc.lvl=0 teardown (shared SoC domain)\n");
		st->mxc_voted = false;
	}
	if (st->mmcx_voted) {
		say("s2: skipping mmcx.lvl=0 teardown (shared with MDSS/DPU/DSI0)\n");
		st->mmcx_voted = false;
	}
	say("s2: camera clocks/GDSC restored (shared mmcx.lvl preserved)\n");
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

	/* 2) Shared GCC camera + titan_top_gdsc + CAMCC PLL0/top branches via coordinator */
	if (!hakios_camcc_top_get(&s2_gcc_va, &s2_camcc_va)) {
		say("s2: shared CAMCC top power-up failed\n");
		goto fail;
	}
	st->camcc_top_held = true;

	/* 3) Private GCC cambist_mclk_ahb (0xa0004) for MCLKCC */
	{
		uint32_t before = rd(s2_gcc_va + 0xa0004u);
		st->mclk_gcc_orig = before;
		st->mclk_gcc_changed = true;
		if (!camcc_cbcr_enable_one(s2_gcc_va, 0xa0004u, false, true, "gcc_cambist_mclk_ahb")) {
			say("s2: aborting before cold MCLKCC access\n");
			goto fail;
		}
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
 * =================================================================================================
 * Stage 3A: NX789J (SM8750, Titan 980) on-chip TPG colorbar loopback (cam_probe=3)
 *
 * Verified upstream / platform register truth sources (ZERO guessed registers):
 *   - GCC camera branches: Linux drivers/clk/qcom/gcc-sm8750.c
 *     (0x26004 AHB, 0x26008 NRT_AHB, 0x2600c RT_AHB, 0x26010 CMD_AHB,
 *      0x26014 HF_AXI [HALT_SKIP, HWCG bit 1], 0x26024 SF_AXI [HALT_SKIP], 0x26034 XO)
 *   - CAMCC (0x0ade0000): Linux drivers/clk/qcom/camcc-sm8750.c + clk-alpha-pll.c + SM8750 CAMSS v7
 *     (titan_top_gdsc 0x1134c/0x11350; Taycan ELU PLL0 @ 0x0 [1200/600/400 MHz];
 *      RCG2s xo 0x11364, slow_ahb 0x10100, fast_ahb 0x100dc, camnoc_rt_axi 0x112e8, cphy_rx 0x11068,
 *      ife_lite 0x11150, ife_lite_csid 0x1117c; CBCRs 0x113ac/0x1139c/0x11360/0x11348/0x11320/
 *      0x11300/0x11310/0x111a8/0x11168/0x11178/0x11194/0x111a4/0x10020)
 *   - RPMh BCM interconnect: Linux drivers/interconnect/qcom/sm8750.c
 *     (MM1 [enable_mask=BIT(0)] covers qnm_camnoc_hf; MM0 covers qns_mem_noc_hf shared with MDP)
 *   - Apps SMMU (0x15000000, SID=0x1c00 mask=0x00 from qcom,sm8750-camss.yaml):
 *     Safe bypass SMR -> last untranslating CB under redwood_smmu_lock (same as hakios_dada_audio.c;
 *     teardown clears SMR VALID=0 only and never writes S2CR back to 0/CB0 which traps QHEE SError)
 *   - TPG13 (qcom,cam-tpg104 @ 0x0ad8b000, HW_VERSION 0x20030000 = v2.3.0, phy-id=0):
 *     Linux upstream camss-tpg-gen1.c + SM8750 v7 [12/23] v2.3.0 TPG patch + OnePlusOSS tpg_hw_v_1_4_0.h
 *     (preserve post-reset VC0_GAIN_CFG 0x60 & VC0_THROTTLE 0xac; TPG_CTRL 0x64 = 0x30 [4 lanes, 1 VC];
 *      trigger via TPG_CTRL_CMD 0x1f4 BIT(4); HW reset via TPG_CTRL_CMD 0x1f4 BIT(0);
 *      DT0_CFG2 0x84 = RAW10(2)<<28 | 0xBE<<4 | COLOR_BARS(8))
 *   - CSID-Lite 0 (qcom,csid-lite980 @ 0x0ad6d000):
 *     SunUEFI 0004-media.patch camss-csid-980.c + OnePlusOSS SM8750 cam_ife_csid_lite980.h / lite880.h
 *     + cam_ife_csid_hw_ver2.c (CSI2_RX_CFG0 0x200: TPG_MUX_EN=BIT(27), TPG_NUM_SEL=1<<28;
 *       RDI0_CFG0 0x500, RDI0_CTRL 0x504, RDI0_CFG1 0x510; LITE_RUP_AUP_CMD 0x18 BIT(4)|BIT(20);
 *       BUF_DONE_IRQ_STATUS 0x8C BIT(1) for RDI0 on lite)
 *   - IFE-Lite 0 (qcom,vfe-lite980 @ 0x0ad6e000, BUS_REG_BASE=0x200 -> 0x0ad6e200):
 *     SunUEFI 0004-media.patch camss-vfe-gen4.c + OnePlusOSS SM8750 cam_vfe_bus_ver3.c
 *     (WM0 for RDI0: CGC_OVERRIDE 0x208, TEST_BUS_CTRL 0x328, WM0_CFG 0x700=0x10001 frame mode,
 *      IMAGE_ADDR 0x704=pa>>8, FRAME_INCR 0x708=frame_bytes>>8, IMAGE_CFG_0 0x70C=0xFFFF,
 *      IMAGE_CFG_2 0x714=0xFFFF, PACKER 0x718=0, SUBSAMPLE 0x730=0/0x734=1, MMU_PREFETCH 0x760/0x764)
 * =================================================================================================
 */

#define S3_SMMU_PHYS                    0x15000000UL
#define S3_SMMU_SIZE                    0x100000UL
#define S3_SMMU_IDR0                    0x020u
#define S3_SMMU_IDR1                    0x024u
#define S3_SMMU_SGFSR                   0x048u
#define S3_SMMU_SGFSYNR1                0x054u
#define S3_SMMU_SMR(n)                  (0x800u + 4u * (n))
#define S3_SMMU_S2CR(n)                 (0xc00u + 4u * (n))
#define S3_SMMU_CBAR(n)                 (0x1000u + 4u * (n))
#define S3_SMMU_CBA2R(n)                (0x1800u + 4u * (n))
#define S3_SMMU_SMR_VALID               (1u << 31)
#define S3_CAM_IFE_SID                  0x1c00u

/* CAMCC (0x0ade0000) Taycan ELU PLL0 offsets (Linux clk-alpha-pll.c CLK_ALPHA_PLL_TYPE_TAYCAN_ELU) */
#define S3_TPLL_MODE                    0x000u
#define S3_TPLL_OPMODE                  0x004u
#define S3_TPLL_STATE                   0x008u
#define S3_TPLL_STATUS                  0x00cu
#define S3_TPLL_L_VAL                   0x010u
#define S3_TPLL_ALPHA_VAL               0x014u
#define S3_TPLL_USER_CTL                0x018u
#define S3_TPLL_USER_CTL_U              0x01cu
#define S3_TPLL_CONFIG_CTL              0x020u
#define S3_TPLL_CONFIG_CTL_U            0x024u
#define S3_TPLL_CONFIG_CTL_U1           0x028u
#define S3_TPLL_TEST_CTL                0x02cu
#define S3_TPLL_TEST_CTL_U              0x030u
#define S3_TPLL_OUTCTRL                 (1u << 0)
#define S3_TPLL_RESET_N                 (1u << 2)
#define S3_TPLL_LOCK_DET                (1u << 31)
#define S3_TPLL_OUT_MASK                0x7u

/* Titan 980 MMIO physical bases (qcom,sm8750-camss.yaml + nx789j-stock.dts) */
#define S3_CSID_LITE0_PHYS              0x0ad6d000UL
#define S3_CSID_LITE0_SIZE              0x1000UL
#define S3_VFE_LITE0_PHYS               0x0ad6e000UL
#define S3_VFE_LITE0_SIZE               0x3000UL
#define S3_TPG13_PHYS                   0x0ad8b000UL
#define S3_TPG13_SIZE                   0x1000UL

/* TPG13 v1.4.0 registers (tpg_hw_v_1_4_0.h + tpg_hw_v_1_4.c) */
#define S3_TPG_HW_VERSION               0x000u
#define S3_TPG_HW_STATUS                0x004u
#define S3_TPG_VC0_GAIN_CFG             0x060u
#define S3_TPG_CTRL                     0x064u
#define S3_TPG_VC0_CFG0                 0x068u
#define S3_TPG_VC0_LFSR_SEED            0x06cu
#define S3_TPG_VC0_HBI_CFG              0x070u
#define S3_TPG_VC0_VBI_CFG              0x074u
#define S3_TPG_VC0_COLOR_BARS_CFG       0x078u
#define S3_TPG_VC0_DT0_CFG0             0x07cu
#define S3_TPG_VC0_DT0_CFG1             0x080u
#define S3_TPG_VC0_DT0_CFG2             0x084u
#define S3_TPG_VC0_THROTTLE             0x0acu
#define S3_TPG_TOP_IRQ_STATUS           0x1e0u
#define S3_TPG_TOP_IRQ_MASK             0x1e4u
#define S3_TPG_TOP_IRQ_CLEAR            0x1e8u
#define S3_TPG_IRQ_CMD                  0x1f0u
#define S3_TPG_CTRL_CMD                 0x1f4u
#define S3_TPG_CMD_HW_RESET             (1u << 0)
#define S3_TPG_CMD_TEST_EN              (1u << 4)
#define S3_TPG_ENCODE_RAW10             2u
#define S3_TPG_PATTERN_COLOR_BARS       8u
#define S3_TPG_USER_PAYLOAD_DEFAULT     0xbeu

/* CSID-Lite 0 v980 registers (camss-csid-980.c + cam_ife_csid_lite980.h / lite880.h) */
#define S3_CSID_HW_VERSION              0x000u
#define S3_CSID_RST_CFG                 0x00cu
#define S3_CSID_RST_CMD                 0x010u
#define S3_CSID_IRQ_CMD                 0x014u
#define S3_CSID_LITE_RUP_AUP_CMD        0x018u
#define S3_CSID_TOP_IRQ_STATUS          0x07cu
#define S3_CSID_TOP_IRQ_MASK            0x080u
#define S3_CSID_TOP_IRQ_CLEAR           0x084u
#define S3_CSID_BUF_DONE_IRQ_STATUS     0x08cu
#define S3_CSID_BUF_DONE_IRQ_MASK       0x090u
#define S3_CSID_BUF_DONE_IRQ_CLEAR      0x094u
#define S3_CSID_CSI2_RX_IRQ_STATUS      0x09cu
#define S3_CSID_CSI2_RX_IRQ_MASK        0x0a0u
#define S3_CSID_CSI2_RX_IRQ_CLEAR       0x0a4u
#define S3_CSID_RDI0_IRQ_STATUS         0x0ecu
#define S3_CSID_RDI0_IRQ_MASK           0x0f0u
#define S3_CSID_RDI0_IRQ_CLEAR          0x0f4u
#define S3_CSID_RDI1_IRQ_STATUS         0x0fcu
#define S3_CSID_RDI1_IRQ_MASK           0x100u
#define S3_CSID_RDI1_IRQ_CLEAR          0x104u
#define S3_CSID_CSI2_RX_CFG0            0x200u
#define S3_CSID_CSI2_RX_CFG1            0x204u
#define S3_CSID_CSI2_RX_SHORT_PKT0      0x218u
#define S3_CSID_CSI2_RX_LONG_PKT0       0x220u
#define S3_CSID_CSI2_RX_LANE0_MISR      0x230u
#define S3_CSID_CSI2_RX_LANE1_MISR      0x234u
#define S3_CSID_CSI2_RX_LANE2_MISR      0x238u
#define S3_CSID_CSI2_RX_LANE3_MISR      0x23cu
#define S3_CSID_CSI2_RX_TOTAL_PKTS      0x240u
#define S3_CSID_CSI2_RX_STATS_ECC       0x244u
#define S3_CSID_CSI2_RX_TOTAL_CRC_ERR   0x248u
#define S3_CSID_RDI0_CFG0               0x500u
#define S3_CSID_RDI0_CTRL               0x504u
#define S3_CSID_RDI0_CFG1               0x510u
#define S3_CSID_RDI0_ERR_RECOVERY_CFG0  0x514u
#define S3_CSID_RDI0_BYTES_PING         0x520u
#define S3_CSID_RDI0_BYTES_PONG         0x524u
#define S3_CSID_RDI0_DEBUG_CAMIF1       0x538u
#define S3_CSID_RDI0_DEBUG_CAMIF0       0x53cu
#define S3_CSID_RDI0_HCROP              0x550u /* cam_ife_csid_lite880.h: ((end & 0x3fff) << 16) | start */
#define S3_CSID_RDI0_VCROP              0x554u /* cam_ife_csid_lite880.h: ((end & 0x3fff) << 16) | start */
#define S3_CSID_RDI0_PIX_DROP_PATTERN   0x558u
#define S3_CSID_RDI0_PIX_DROP_PERIOD    0x55cu
#define S3_CSID_RDI0_LINE_DROP_PATTERN  0x560u
#define S3_CSID_RDI0_LINE_DROP_PERIOD   0x564u
#define S3_CSID_RDI1_CFG0               0x600u
#define S3_CSID_RDI1_CTRL               0x604u
#define S3_CSID_RDI1_CFG1               0x610u
#define S3_CSID_RDI1_ERR_RECOVERY_CFG0  0x614u
#define S3_CSID_RDI1_BYTES_PING         0x620u
#define S3_CSID_RDI1_BYTES_PONG         0x624u
#define S3_CSID_RDI1_DEBUG_CAMIF1       0x638u
#define S3_CSID_RDI1_DEBUG_CAMIF0       0x63cu

#define S3_CSID_TOP_RST_DONE            (1u << 0)
#define S3_CSID_TOP_RX_IRQ              (1u << 2)
#define S3_CSID_TOP_RDI0_IRQ            (1u << 8)
#define S3_CSID_TOP_RDI1_IRQ            (1u << 9)
#define S3_CSID_TOP_BUF_DONE            (1u << 13)
#define S3_CSID_BUF_DONE_RDI0           (1u << 1)
#define S3_CSID_BUF_DONE_RDI1           (1u << 2)
#define S3_CSID_LITE_RUP_RDI0           (1u << 4)
#define S3_CSID_LITE_RUP_RDI1           (1u << 5)
#define S3_CSID_LITE_AUP_RDI0           (1u << 20)
#define S3_CSID_LITE_AUP_RDI1           (1u << 21)
#define S3_CSID_RDI0_IRQ_EOF            (1u << 3)
#define S3_CSID_RDI0_IRQ_SOF            (1u << 4)
#define S3_CSID_RDI0_IRQ_OVERFLOW_REC   (1u << 19) /* cam_ife_csid_lite880.h: back-pressure/output FIFO overflow */
#define S3_CSID_RDI0_IRQ_RUP_DONE       (1u << 23)

/* SM8750 CAMNOC RT QoS for RT1 (IFE_LITE_0,1_RDI) — sun-camera.dtsi L1742 (enable-secure-qos-update)
 * + qcom_scm.h L191-194 (QCOM_SCM_SVC_CAMERA=0x18, QCOM_SCM_CAMERA_UPDATE_CAMNOC_QOS=0x0A)
 * + cpastop_v980_100.h L399-435 */
#define S3_CAMNOC_RT_PHYS               0x0ad90000UL
#define S3_CAMNOC_RT_SIZE               0x9000UL
#define S3_CAMNOC_RT1_PRIORITYLUT_LOW   0x4830u
#define S3_CAMNOC_RT1_PRIORITYLUT_HIGH  0x4834u
#define S3_CAMNOC_RT1_URGENCY_LOW       0x4838u
#define S3_CAMNOC_RT1_DANGERLUT_LOW     0x4840u
#define S3_CAMNOC_RT1_SAFELUT_LOW       0x4848u
#define S3_CAMNOC_RT1_PRIO_LOW_VAL      0x55544444u
#define S3_CAMNOC_RT1_PRIO_HIGH_VAL     0x66666665u
#define S3_CAMNOC_RT1_URGENCY_VAL       0x00001c40u
#define S3_CAMNOC_RT1_DANGER_VAL        0xffffff00u
#define S3_CAMNOC_RT1_SAFE_VAL          0x0000000fu
#define S3_BCM_MM0_LIVE_IB              0x1000u /* >=3 GB/s camnoc-axi-min-ib-bw + 120 Hz DPU coexistence */

/* Qualcomm ARM64 SMC calling convention (matches hakios_dada_gpu.c + Linux qcom_scm.h) */
#define S3_SCM_64                       (1ULL << 30)
#define S3_SCM_SIP                      (2ULL << 24)
#define S3_SCM_CALL(svc, cmd)           (((uint64_t)(svc) << 8) | (uint64_t)(cmd))
#define S3_SCM_SVC_CAMERA               0x18u
#define S3_SCM_CAM_UPDATE_QOS           0x0Au
#define S3_SCM_CAM_QOS_ARGINFO          0x83u /* QCOM_SCM_ARGS(3, VAL=0, RW=2, VAL=0) */
#define S3_SCM_INTERRUPTED              1ULL

/* IFE-Lite 0 v980 BUS WM0 registers (camss-vfe-gen4.c, base 0x0ad6e000, BUS_REG_BASE 0x200) */
#define S3_VFE_HW_VERSION               0x000u
#define S3_VFE_BUS_HW_VERSION           0x200u
#define S3_VFE_BUS_WM_CGC_OVERRIDE      0x208u
#define S3_VFE_BUS_WM_TEST_BUS_CTRL     0x328u
#define S3_VFE_BUS_WM0_CFG              0x700u
#define S3_VFE_BUS_WM0_IMAGE_ADDR       0x704u
#define S3_VFE_BUS_WM0_FRAME_INCR       0x708u
#define S3_VFE_BUS_WM0_IMAGE_CFG_0      0x70cu
#define S3_VFE_BUS_WM0_IMAGE_CFG_2      0x714u
#define S3_VFE_BUS_WM0_PACKER_CFG       0x718u
#define S3_VFE_BUS_WM0_IRQ_SUB_PERIOD   0x730u
#define S3_VFE_BUS_WM0_IRQ_SUB_PATTERN  0x734u
#define S3_VFE_BUS_WM0_MMU_PREF_CFG     0x760u
#define S3_VFE_BUS_WM0_MMU_PREF_MAX     0x764u
#define S3_VFE_BUS_WM0_CONSUMED_ADDR    0x790u
#define S3_VFE_BUS_WM0_FIFO_COUNT       0x798u
#define S3_VFE_BUS_WM1_CFG              0x800u
#define S3_VFE_BUS_WM1_IMAGE_ADDR       0x804u
#define S3_VFE_BUS_WM1_FRAME_INCR       0x808u
#define S3_VFE_BUS_WM1_IMAGE_CFG_0      0x80cu
#define S3_VFE_BUS_WM1_IMAGE_CFG_2      0x814u
#define S3_VFE_BUS_WM1_PACKER_CFG       0x818u
#define S3_VFE_BUS_WM1_IRQ_SUB_PERIOD   0x830u
#define S3_VFE_BUS_WM1_IRQ_SUB_PATTERN  0x834u
#define S3_VFE_BUS_WM1_MMU_PREF_CFG     0x860u
#define S3_VFE_BUS_WM1_MMU_PREF_MAX     0x864u
#define S3_VFE_BUS_WM1_CONSUMED_ADDR    0x890u
#define S3_VFE_BUS_WM1_FIFO_COUNT       0x898u
#define S3_VFE_WM_CFG_EN                (1u << 0)
#define S3_VFE_WM_CFG_FRAME_MODE        (1u << 16)

/* Persistent MMIO mappings & lock-free quiesce state for Stage 3A */
static vm_offset_t s3_smmu_va, s3_csid_va, s3_vfe_va, s3_tpg_va, s3_camnoc_rt_va;

static int32_t
s3_scm_call(uint64_t fn, uint64_t arginfo, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t *ans)
{
	uint64_t session = 0;

	for (int i = 0; i < 100; i++) {
		register uint64_t x0 __asm__("x0") = (i == 0) ? fn : S3_SCM_INTERRUPTED;
		register uint64_t x1 __asm__("x1") = arginfo;
		register uint64_t x2 __asm__("x2") = a0;
		register uint64_t x3 __asm__("x3") = a1;
		register uint64_t x4 __asm__("x4") = a2;
		register uint64_t x5 __asm__("x5") = 0;
		register uint64_t x6 __asm__("x6") = session;
		register uint64_t x7 __asm__("x7") = 0;

		__asm__ volatile ("smc #0"
		    : "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3),
		      "+r" (x4), "+r" (x5), "+r" (x6), "+r" (x7)
		    :
		    : "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");
		session = x6;
		if (x0 != S3_SCM_INTERRUPTED) {
			if (ans != NULL) {
				*ans = x1;
			}
			return (int32_t)x0;
		}
	}
	return -1;
}

static void
s3_camnoc_rt1_qos_up(void)
{
	uint64_t ans = ~0ULL;
	int32_t scm_r = s3_scm_call(
	    S3_SCM_64 | S3_SCM_SIP | S3_SCM_CALL(S3_SCM_SVC_CAMERA, S3_SCM_CAM_UPDATE_QOS),
	    S3_SCM_CAM_QOS_ARGINFO, 0ULL /* CAM_QOS_UPDATE_TYPE_STATIC */, 0ULL, 0ULL, &ans);

	if (s3_camnoc_rt_va == 0) {
		s3_camnoc_rt_va = ml_io_map(S3_CAMNOC_RT_PHYS, S3_CAMNOC_RT_SIZE);
	}
	if (s3_camnoc_rt_va == 0) {
		say("camnoc: SCM static QoS r=%d ans=%#llx (MMIO map failed)\n", scm_r, (unsigned long long)ans);
		return;
	}
	if (scm_r != 0) {
		/* Non-secure fallback if TZ declines */
		wr(s3_camnoc_rt_va + S3_CAMNOC_RT1_PRIORITYLUT_LOW, S3_CAMNOC_RT1_PRIO_LOW_VAL);
		wr(s3_camnoc_rt_va + S3_CAMNOC_RT1_PRIORITYLUT_HIGH, S3_CAMNOC_RT1_PRIO_HIGH_VAL);
		wr(s3_camnoc_rt_va + S3_CAMNOC_RT1_URGENCY_LOW, S3_CAMNOC_RT1_URGENCY_VAL);
		wr(s3_camnoc_rt_va + S3_CAMNOC_RT1_DANGERLUT_LOW, S3_CAMNOC_RT1_DANGER_VAL);
		wr(s3_camnoc_rt_va + S3_CAMNOC_RT1_SAFELUT_LOW, S3_CAMNOC_RT1_SAFE_VAL);
	}
	say("camnoc: SCM static QoS r=%d ans=%#llx -> RT1 prio=%#x/%#x urg=%#x danger=%#x safe=%#x\n",
	    scm_r, (unsigned long long)ans,
	    rd(s3_camnoc_rt_va + S3_CAMNOC_RT1_PRIORITYLUT_LOW),
	    rd(s3_camnoc_rt_va + S3_CAMNOC_RT1_PRIORITYLUT_HIGH),
	    rd(s3_camnoc_rt_va + S3_CAMNOC_RT1_URGENCY_LOW),
	    rd(s3_camnoc_rt_va + S3_CAMNOC_RT1_DANGERLUT_LOW),
	    rd(s3_camnoc_rt_va + S3_CAMNOC_RT1_SAFELUT_LOW));
}
static uint32_t s3_hw_active;           /* atomic: 1 while Stage 3A clocks/blocks active */
static uint32_t s3_streaming;           /* atomic: 1 while TPG/CSID/VFE enabled */
static uint32_t s3_smmu_active;         /* atomic: 1 when we installed a new SID 0x1c00 SMR */
static uint32_t s3_smmu_slot = ~0u;

/* Stage 3A sysctl telemetry */
static uint32_t s3a_tpgver, s3a_csidver, s3a_vfever;
static uint32_t s3a_frames, s3a_nz_pct, s3a_bars, s3a_fnv;
static uint32_t s3a_smmu_fault, s3a_ok, s3a_err;

struct s3_rcg_desc {
	const char *name;
	uint32_t cmd_off;
	uint32_t cfg_val;
	uint32_t orig_cfg;
	bool changed;
};

struct s3_cbcr_desc {
	const char *name;
	uint32_t off;
	bool halt_skip;
	bool clear_hwcg;
	uint32_t orig;
	bool changed;
};

struct s3_clk_state {
	bool mmcx_voted;
	bool mm1_voted;
	bool camcc_top_held;
	struct s3_rcg_desc rcgs[3];
	struct s3_cbcr_desc camcc[6];
};

static void
s3_cache_civac(vm_offset_t addr, vm_size_t len)
{
	vm_offset_t p = addr & ~(vm_offset_t)63;
	vm_offset_t end = addr + len;

	for (; p < end; p += 64) {
		__asm__ volatile ("dc civac, %0" : : "r" (p) : "memory");
	}
	__asm__ volatile ("dsb sy" : : : "memory");
}

static void
s3_clocks_down(struct s3_clk_state *st)
{
	if (s2_camcc_va != 0 && s2_gcc_va != 0 &&
	    (rd(s2_gcc_va + 0x26004u) & (1u << 31)) == 0) {
		for (int i = (int)(sizeof(st->camcc) / sizeof(st->camcc[0])) - 1; i >= 0; i--) {
			if (st->camcc[i].changed) {
				camcc_cbcr_disable_one(s2_camcc_va, st->camcc[i].off, st->camcc[i].halt_skip, false);
				st->camcc[i].changed = false;
			}
		}
		for (int i = (int)(sizeof(st->rcgs) / sizeof(st->rcgs[0])) - 1; i >= 0; i--) {
			if (st->rcgs[i].changed) {
				camcc_rcg_park_one(s2_camcc_va, st->rcgs[i].cmd_off, false);
				st->rcgs[i].changed = false;
			}
		}
	}
	if (st->camcc_top_held) {
		hakios_camcc_top_put();
		st->camcc_top_held = false;
	}
	/*
	 * Release camera/video-only MM1 BCM (`qnm_camnoc_*`/`qns_mem_noc_sf` in Linux sm8750.c).
	 * NEVER zero shared MM0 (`qns_mem_noc_hf`), MC0/SH0, or mmcx.lvl: MDSS/DPU/DSI0 depend on MMCX + MM0.
	 */
	if (st->mm1_voted) {
		(void)hakios_rpmh_write("MM1", 1u << 30); /* commit=1, valid=0 */
		st->mm1_voted = false;
	}
	if (st->mmcx_voted) {
		say("s3a: skipping mmcx.lvl=0 teardown (shared with MDSS/DPU/DSI0)\n");
		st->mmcx_voted = false;
	}
	say("s3a: clocks/PLL0/GDSC/MM1 restored (shared mmcx.lvl/MM0 preserved)\n");
}

static bool
s3_clocks_up(struct s3_clk_state *st)
{
	/* Stage 3A private IFE-Lite/CPHY RCGs (shared top RCGs/PLL0/GDSC/GCC owned by coordinator) */
	static const struct s3_rcg_desc rcg_init[3] = {
		{ "cam_cc_cphy_rx_src (480M)",       0x11068u, 0x104u, 0u, false }, /* PLL0_MAIN(1200) / 2.5 (SVS) */
		{ "cam_cc_ife_lite_src (480M)",      0x11150u, 0x104u, 0u, false }, /* PLL0_MAIN(1200) / 2.5 (SVS) */
		{ "cam_cc_ife_lite_csid_src (480M)", 0x1117cu, 0x104u, 0u, false }, /* PLL0_MAIN(1200) / 2.5 (SVS) */
	};
	static const struct s3_cbcr_desc camcc_init[6] = {
		{ "ife_lite_ahb",       0x111a8u, false, true,  0u, false },
		{ "ife_lite",           0x11168u, false, true,  0u, false },
		{ "camnoc_rt_ife_lite", 0x11178u, false, true,  0u, false },
		{ "ife_lite_csid",      0x11194u, false, true,  0u, false },
		{ "ife_lite_cphy_rx",   0x111a4u, false, true,  0u, false },
		{ "csid_csiphy_rx",     0x10020u, false, true,  0u, false },
	};
	uint32_t mmcx_lvl = 128u;       /* SVS: covers 400/480 MHz per nx789j-stock.dts */
	uint32_t vote_bcm = 1u;

	memset(st, 0, sizeof(*st));
	memcpy(st->rcgs, rcg_init, sizeof(rcg_init));
	memcpy(st->camcc, camcc_init, sizeof(camcc_init));
	(void)PE_parse_boot_argn("cam_probe_mmcx", &mmcx_lvl, sizeof(mmcx_lvl));
	(void)PE_parse_boot_argn("cam_probe_bcm", &vote_bcm, sizeof(vote_bcm));

	/* 1) RPMh XO + MMCX + MMSS NOC BCMs */
	bool xo_ok = hakios_rpmh_write("xo.lvl", 3u);
	bool mmcx_ok = hakios_rpmh_level("mmcx.lvl", mmcx_lvl);
	st->mmcx_voted = mmcx_ok;
	say("s3a: RPMh xo.lvl(3)=%s mmcx.lvl(%u)=%s\n",
	    xo_ok ? "ok" : "FAIL", mmcx_lvl, mmcx_ok ? "ok" : "FAIL");
	if (!xo_ok || !mmcx_ok) {
		s3a_err = 1u;
		goto fail;
	}
	if (vote_bcm != 0) {
		uint32_t mm1_on = (1u << 30) | (1u << 29) | (1u << 14) | 1u;
		uint32_t mm0_bw = (1u << 30) | (1u << 29) | (S3_BCM_MM0_LIVE_IB << 14) | S3_BCM_MM0_LIVE_IB;
		bool mm1_ok = hakios_rpmh_write("MM1", mm1_on);
		bool mm0_ok = hakios_rpmh_write("MM0", mm0_bw);
		st->mm1_voted = mm1_ok;
		say("s3a: RPMh BCM MM1(%#x)=%s MM0(%#x)=%s\n",
		    mm1_on, mm1_ok ? "ok" : "skip", mm0_bw, mm0_ok ? "ok" : "skip");
	}

	/* 2) Shared GCC camera + titan_top_gdsc + PLL0 + top/CAMNOC RCGs/CBCRs via coordinator */
	if (!hakios_camcc_top_get(&s2_gcc_va, &s2_camcc_va)) {
		s3a_err = 5u;
		goto fail;
	}
	st->camcc_top_held = true;

	/* 3) Configure Stage 3A private IFE-Lite/CPHY RCG2s */
	for (unsigned i = 0; i < sizeof(st->rcgs) / sizeof(st->rcgs[0]); i++) {
		st->rcgs[i].changed = true;
		if (!camcc_rcg_set_one(s2_camcc_va, st->rcgs[i].cmd_off, st->rcgs[i].cfg_val, st->rcgs[i].name)) {
			s3a_err = 7u;
			goto fail;
		}
	}

	/* 4) Enable Stage 3A private CAMCC CBCR branches */
	unsigned on_cnt = 0;
	for (unsigned i = 0; i < sizeof(st->camcc) / sizeof(st->camcc[0]); i++) {
		st->camcc[i].changed = true;
		if (!camcc_cbcr_enable_one(s2_camcc_va, st->camcc[i].off, st->camcc[i].halt_skip,
		    st->camcc[i].clear_hwcg, st->camcc[i].name)) {
			s3a_err = 8u;
			goto fail;
		}
		on_cnt++;
	}
	say("s3a: CAMCC clocks ON (shared top + 3 private RCGs, %u/6 private CBCRs running)\n", on_cnt);
	return true;

fail:
	s3_clocks_down(st);
	return false;
}

static bool
s3_smmu_bypass_up(bool *existed_out, uint32_t *pre_sgfsr_out)
{
	*existed_out = false;
	*pre_sgfsr_out = 0u;

	if (s3_smmu_va == 0) {
		s3_smmu_va = ml_io_map(S3_SMMU_PHYS, S3_SMMU_SIZE);
	}
	if (s3_smmu_va == 0) {
		say("s3a: SMMU map failed\n");
		return false;
	}

	lck_mtx_lock(&redwood_smmu_lock);
	uint32_t idr0 = rd(s3_smmu_va + S3_SMMU_IDR0);
	uint32_t idr1 = rd(s3_smmu_va + S3_SMMU_IDR1);
	uint32_t count = idr0 & 0xffu;
	uint32_t banks = idr1 & 0xffu;
	uint32_t pages = 1u << (((idr1 >> 28) & 7u) + 1u);

	if (count > 128u) {
		count = 128u;
	}
	if ((idr1 >> 31) != 0 || banks < 2u || pages > 128u ||
	    (uint64_t)(pages + banks) * 0x1000ULL > S3_SMMU_SIZE) {
		lck_mtx_unlock(&redwood_smmu_lock);
		say("s3a: unsupported SMMU geometry (idr0=%#x idr1=%#x)\n", idr0, idr1);
		return false;
	}

	uint32_t bank = banks - 1u;
	uint32_t cb_off = (pages + bank) * 0x1000u;
	uint32_t slot = ~0u;
	bool have = false;

	*pre_sgfsr_out = rd(s3_smmu_va + S3_SMMU_SGFSR);
	for (uint32_t i = 0; i < count; i++) {
		uint32_t smr = rd(s3_smmu_va + S3_SMMU_SMR(i));
		if ((smr & S3_SMMU_SMR_VALID) == 0) {
			if (slot == ~0u) {
				slot = i;
			}
			continue;
		}
		uint32_t s2cr = rd(s3_smmu_va + S3_SMMU_S2CR(i));
		uint32_t mask = (smr >> 16) & 0x7fffu;
		if ((((smr ^ S3_CAM_IFE_SID) & 0x7fffu) & ~mask) == 0) {
			if (((s2cr >> 16) & 3u) == 0 && (s2cr & 0xffu) == bank) {
				have = true;
				slot = i;
				break;
			}
			lck_mtx_unlock(&redwood_smmu_lock);
			say("s3a: SMMU SID %#x already claimed by SMR[%u]=%#x S2CR=%#x; refusing\n",
			    S3_CAM_IFE_SID, i, smr, s2cr);
			return false;
		}
	}

	if ((rd(s3_smmu_va + cb_off) & 1u) != 0) {
		lck_mtx_unlock(&redwood_smmu_lock);
		say("s3a: SMMU last CB[%u] is translating (SCTLR=%#x); refusing\n",
		    bank, rd(s3_smmu_va + cb_off));
		return false;
	}
	if (rd(s3_smmu_va + cb_off) != 0 ||
	    rd(s3_smmu_va + S3_SMMU_CBAR(bank)) != 0x10000u ||
	    rd(s3_smmu_va + S3_SMMU_CBA2R(bank)) != 1u) {
		wr(s3_smmu_va + cb_off, 0u);
		wr(s3_smmu_va + S3_SMMU_CBA2R(bank), 1u);
		wr(s3_smmu_va + S3_SMMU_CBAR(bank), 0x10000u);
	}
	if (rd(s3_smmu_va + cb_off) != 0 ||
	    rd(s3_smmu_va + S3_SMMU_CBA2R(bank)) != 1u ||
	    rd(s3_smmu_va + S3_SMMU_CBAR(bank)) != 0x10000u) {
		lck_mtx_unlock(&redwood_smmu_lock);
		say("s3a: SMMU bypass CB[%u] failed readback\n", bank);
		return false;
	}

	if (slot == ~0u) {
		lck_mtx_unlock(&redwood_smmu_lock);
		say("s3a: SMMU has no free SMR slot\n");
		return false;
	}
	uint32_t old_smr = 0u, old_s2cr = 0u;
	if (!have) {
		s3_smmu_slot = slot;
		old_smr = rd(s3_smmu_va + S3_SMMU_SMR(slot));
		old_s2cr = rd(s3_smmu_va + S3_SMMU_S2CR(slot));
		wr(s3_smmu_va + S3_SMMU_S2CR(slot), bank);
		if (rd(s3_smmu_va + S3_SMMU_S2CR(slot)) != bank) {
			/* Never write S2CR back to 0 (CB0 is QHEE/GPU-protected on SM8750) */
			s3_smmu_slot = ~0u;
			lck_mtx_unlock(&redwood_smmu_lock);
			say("s3a: SMMU S2CR[%u] write did not stick\n", slot);
			return false;
		}
		wr(s3_smmu_va + S3_SMMU_SMR(slot), S3_SMMU_SMR_VALID | S3_CAM_IFE_SID);
		if (rd(s3_smmu_va + S3_SMMU_SMR(slot)) != (S3_SMMU_SMR_VALID | S3_CAM_IFE_SID)) {
			wr(s3_smmu_va + S3_SMMU_SMR(slot), 0u);
			(void)rd(s3_smmu_va + S3_SMMU_SMR(slot));
			s3_smmu_slot = ~0u;
			lck_mtx_unlock(&redwood_smmu_lock);
			say("s3a: SMMU SMR[%u] write did not stick\n", slot);
			return false;
		}
		__atomic_store_n(&s3_smmu_active, 1u, __ATOMIC_RELEASE);
	}
	*existed_out = have;
	lck_mtx_unlock(&redwood_smmu_lock);
	say("s3a: SMMU SID %#x -> bypass SMR[%u] CB[%u]%s (old=%#x/%#x pre_sgfsr=%#x)\n",
	    S3_CAM_IFE_SID, slot, bank, have ? " (reused)" : "", old_smr, old_s2cr, *pre_sgfsr_out);
	return true;
}

static void
s3_smmu_bypass_down(bool existed)
{
	if (existed || s3_smmu_va == 0) {
		return;
	}
	lck_mtx_lock(&redwood_smmu_lock);
	if (__atomic_load_n(&s3_smmu_active, __ATOMIC_ACQUIRE) != 0 && s3_smmu_slot != ~0u) {
		uint32_t slot = s3_smmu_slot;
		/*
		 * Clear SMR[slot] VALID=0 ONLY; leave S2CR[slot] on our unprotected bypass CB[82].
		 * On SM8750 QHEE, writing S2CR[slot]=0 (TYPE=0, CBNDX=0) traps protected CB0 and
		 * raises a synchronous IMPDEF SError (trial-102 crash at _s3_smmu_bypass_down+0x7c).
		 */
		wr(s3_smmu_va + S3_SMMU_SMR(slot), 0u);
		uint32_t rb = rd(s3_smmu_va + S3_SMMU_SMR(slot));
		__atomic_store_n(&s3_smmu_active, 0u, __ATOMIC_RELEASE);
		s3_smmu_slot = ~0u;
		say("s3a: SMMU SMR[%u] cleared (rb=%#x; S2CR left on bypass CB)\n", slot, rb);
	}
	lck_mtx_unlock(&redwood_smmu_lock);
}

static void
s3_pipeline_stop(void)
{
	if (__atomic_load_n(&s3_streaming, __ATOMIC_ACQUIRE) == 0) {
		return;
	}
	/* 1) Stop & reset TPG13 v2.3.0 (camss-tpg-gen1.c tpg_reset: HW_RESET via TPG_CTRL_CMD) */
	if (s3_tpg_va != 0) {
		wr(s3_tpg_va + S3_TPG_TOP_IRQ_MASK, 0u);
		wr(s3_tpg_va + S3_TPG_TOP_IRQ_CLEAR, 0x3u);
		wr(s3_tpg_va + S3_TPG_IRQ_CMD, 1u);
		wr(s3_tpg_va + S3_TPG_CTRL_CMD, S3_TPG_CMD_HW_RESET);
	}
	/* 2) Stop CSID-Lite 0 RDI0/RDI1 & RX */
	if (s3_csid_va != 0) {
		wr(s3_csid_va + S3_CSID_RDI0_CTRL, 0u);
		wr(s3_csid_va + S3_CSID_RDI0_CFG0, rd(s3_csid_va + S3_CSID_RDI0_CFG0) & ~(1u << 31));
		wr(s3_csid_va + S3_CSID_RDI1_CTRL, 0u);
		wr(s3_csid_va + S3_CSID_RDI1_CFG0, rd(s3_csid_va + S3_CSID_RDI1_CFG0) & ~(1u << 31));
		wr(s3_csid_va + S3_CSID_CSI2_RX_CFG0, 0u);
		wr(s3_csid_va + S3_CSID_TOP_IRQ_MASK, 0u);
		wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_MASK, 0u);
		wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_MASK, 0u);
		wr(s3_csid_va + S3_CSID_RDI0_IRQ_MASK, 0u);
		wr(s3_csid_va + S3_CSID_RDI1_IRQ_MASK, 0u);
	}
	/* 3) Stop IFE-Lite 0 WM0/WM1 (vfe_wm_stop) */
	if (s3_vfe_va != 0) {
		wr(s3_vfe_va + S3_VFE_BUS_WM0_CFG, 0u);
		wr(s3_vfe_va + S3_VFE_BUS_WM1_CFG, 0u);
	}
	__atomic_store_n(&s3_streaming, 0u, __ATOMIC_RELEASE);
	/* Allow any in-flight AXI write burst to drain cleanly before tearing down SMMU/clocks */
	us(2000);
}

static void
s3_validate_frame(const uint8_t *buf, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t frame_bytes, uint32_t frames_done, uint32_t smmu_fault)
{
	uint32_t nz = 0u, changed = 0u;
	uint32_t fnv = 2166136261u;

	for (uint32_t i = 0; i < frame_bytes; i++) {
		uint8_t b = buf[i];
		if (b != 0u) {
			nz++;
		}
		if (b != 0x5au) {
			changed++;
		}
		fnv ^= (uint32_t)b;
		fnv *= 16777619u;
	}

	uint32_t nz_pct = frame_bytes != 0 ? (uint32_t)(((uint64_t)nz * 100ULL) / frame_bytes) : 0u;
	uint32_t chg_pct = frame_bytes != 0 ? (uint32_t)(((uint64_t)changed * 100ULL) / frame_bytes) : 0u;

	/* Unpack 2 consecutive middle Bayer rows (R-G + G-B) into 8 horizontal colorbar segments */
	uint32_t bar_avg[8] = { 0 };
	uint32_t seg_w = width / 8u;
	uint32_t y0 = (height / 2u) & ~1u;

	if (seg_w >= 4u && y0 + 1u < height) {
		for (unsigned s = 0; s < 8u; s++) {
			uint64_t sum = 0;
			uint32_t cnt = 0;
			uint32_t x0 = s * seg_w;
			uint32_t x1 = x0 + seg_w;

			for (uint32_t r = 0; r < 2u; r++) {
				const uint8_t *row = buf + (size_t)(y0 + r) * stride;
				for (uint32_t x = (x0 & ~3u); x + 3u < x1; x += 4u) {
					uint32_t off = (x / 4u) * 5u;
					uint8_t lsb = row[off + 4u];
					uint32_t p0 = ((uint32_t)row[off + 0u] << 2) | (lsb & 3u);
					uint32_t p1 = ((uint32_t)row[off + 1u] << 2) | ((lsb >> 2) & 3u);
					uint32_t p2 = ((uint32_t)row[off + 2u] << 2) | ((lsb >> 4) & 3u);
					uint32_t p3 = ((uint32_t)row[off + 3u] << 2) | ((lsb >> 6) & 3u);
					sum += p0 + p1 + p2 + p3;
					cnt += 4u;
				}
			}
			bar_avg[s] = cnt != 0 ? (uint32_t)(sum / cnt) : 0u;
		}
	}

	/* Count distinct colorbar intensity buckets (tolerance 24 in 10-bit 0..1023) & edges */
	uint32_t uniq_vals[8] = { 0 };
	uint32_t uniq_cnt = 0u, edges = 0u;
	for (unsigned s = 0; s < 8u; s++) {
		bool found = false;
		for (unsigned u = 0; u < uniq_cnt; u++) {
			uint32_t d = bar_avg[s] > uniq_vals[u] ? (bar_avg[s] - uniq_vals[u]) : (uniq_vals[u] - bar_avg[s]);
			if (d < 24u) {
				found = true;
				break;
			}
		}
		if (!found && uniq_cnt < 8u) {
			uniq_vals[uniq_cnt++] = bar_avg[s];
		}
		if (s > 0u) {
			uint32_t d = bar_avg[s] > bar_avg[s - 1u] ? (bar_avg[s] - bar_avg[s - 1u]) : (bar_avg[s - 1u] - bar_avg[s]);
			if (d >= 24u) {
				edges++;
			}
		}
	}

	s3a_frames = frames_done;
	s3a_nz_pct = nz_pct;
	s3a_bars = uniq_cnt;
	s3a_fnv = fnv;
	s3a_smmu_fault = smmu_fault;
	s3a_ok = (frames_done >= 3u && chg_pct >= 90u && nz_pct >= 20u && uniq_cnt >= 3u && smmu_fault == 0u) ? 1u : 0u;

	say("s3a: frame bytes=%u nz=%u(%u%%) chg=%u(%u%%) fnv=0x%08x bars=%u edges=%u ok=%u\n",
	    frame_bytes, nz, nz_pct, changed, chg_pct, fnv, uniq_cnt, edges, s3a_ok);
	say("s3a: bar_avg[0..7]=%u,%u,%u,%u,%u,%u,%u,%u\n",
	    bar_avg[0], bar_avg[1], bar_avg[2], bar_avg[3],
	    bar_avg[4], bar_avg[5], bar_avg[6], bar_avg[7]);
	say("s3a: head16: %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x\n",
	    buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
	    buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15]);
}

static void
nx789j_probe_stage3_thread(void *arg __unused, wait_result_t w __unused)
{
	uint32_t wait_s = 40u;
	uint32_t width = 640u, height = 480u, target_frames = 4u;
	struct s3_clk_state clk;
	vm_offset_t dma_va = 0;
	vm_size_t dma_bytes = 0;
	bool smmu_existed = false;
	bool smmu_ready = false;
	bool clks_ready = false;
	uint32_t pre_sgfsr = 0u;
	uint32_t post_sgfsr = 0u, post_sgfsynr1 = 0u;
	uint32_t frames_done = 0u, last_slot = 0u;
	const char *dev = hakios_soc_device();

	__atomic_store_n(&cam_state_code, 1u, __ATOMIC_RELEASE);
	if (!PE_parse_boot_argn("cam_probe_delay", &wait_s, sizeof(wait_s))) {
		(void)PE_parse_boot_argn("dadacam_delay", &wait_s, sizeof(wait_s));
	}
	(void)PE_parse_boot_argn("cam_probe_tpg_w", &width, sizeof(width));
	(void)PE_parse_boot_argn("cam_probe_tpg_h", &height, sizeof(height));
	(void)PE_parse_boot_argn("cam_probe_tpg_frames", &target_frames, sizeof(target_frames));
	if (width < 64u || width > 4096u || (width & 15u) != 0) {
		width = 640u;
	}
	if (height < 64u || height > 3072u || (height & 1u) != 0) {
		height = 480u;
	}
	if (target_frames < 3u || target_frames > 16u) {
		target_frames = 4u;
	}

	probe_sleep_s_interruptible(wait_s);
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0) {
		__atomic_store_n(&cam_state_code, 4u, __ATOMIC_RELEASE);
		thread_terminate(current_thread());
		return;
	}

	uint32_t stride = ((width * 10u / 8u) + 15u) & ~15u;
	uint32_t frame_bytes = stride * height;
	uint32_t slot_stride = (frame_bytes + 4095u) & ~4095u;
	dma_bytes = round_page((vm_size_t)slot_stride * 2u);

	say("=== NX789J SM8750 Camera Stage 3A TPG loopback start (dev=%s, delay=%us, %ux%u RAW10 stride=%u frame=%uB target=%u) ===\n",
	    dev != NULL ? dev : "unknown", wait_s, width, height, stride, frame_bytes, target_frames);

	/* 1) Allocate 2 contiguous DMA frame slots (256B-aligned PA for VFE IMAGE_ADDR >> 8) */
	if (kmem_alloc_contig(kernel_map, &dma_va, dma_bytes, PAGE_MASK, 0, 0,
	    KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
		say("s3a: kmem_alloc_contig(%zu B) FAILED\n", (size_t)dma_bytes);
		s3a_err = 9u;
		goto out;
	}
	uint64_t pa0 = kvtophys(dma_va);
	uint64_t pa1 = kvtophys(dma_va + slot_stride);
	if (pa0 == 0 || pa1 == 0 || (pa0 & 0xffULL) != 0 || (pa1 & 0xffULL) != 0 ||
	    (pa0 >> 40) != 0 || (pa1 >> 40) != 0) {
		say("s3a: invalid DMA PA pa0=%#llx pa1=%#llx\n",
		    (unsigned long long)pa0, (unsigned long long)pa1);
		s3a_err = 10u;
		goto out;
	}
	memset((void *)dma_va, 0x5a, dma_bytes);
	s3_cache_civac(dma_va, dma_bytes);
	say("s3a: DMA buffers ready: va=%#llx pa0=%#llx pa1=%#llx (%zu KiB, poisoned 0x5a)\n",
	    (unsigned long long)dma_va, (unsigned long long)pa0, (unsigned long long)pa1,
	    (size_t)(dma_bytes >> 10));

	/* 2) Bring up RPMh + GCC + titan_top_gdsc + CAMCC PLL0 + RCG2s + CBCRs */
	__atomic_store_n(&s3_hw_active, 1u, __ATOMIC_RELEASE);
	if (!s3_clocks_up(&clk)) {
		goto out;
	}
	clks_ready = true;
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0) {
		goto out;
	}

	/* 3) Configure Apps SMMU SID=0x1c00 safe bypass under redwood_smmu_lock */
	if (!s3_smmu_bypass_up(&smmu_existed, &pre_sgfsr)) {
		s3a_err = 11u;
		goto out;
	}
	smmu_ready = true;

	/* 4) Map Titan 980 TPG13 / CSID-Lite0 / IFE-Lite0 MMIO (persistent, zero ml_io_unmap) */
	if (s3_csid_va == 0) {
		s3_csid_va = ml_io_map(S3_CSID_LITE0_PHYS, S3_CSID_LITE0_SIZE);
	}
	if (s3_vfe_va == 0) {
		s3_vfe_va = ml_io_map(S3_VFE_LITE0_PHYS, S3_VFE_LITE0_SIZE);
	}
	if (s3_tpg_va == 0) {
		s3_tpg_va = ml_io_map(S3_TPG13_PHYS, S3_TPG13_SIZE);
	}
	if (s3_csid_va == 0 || s3_vfe_va == 0 || s3_tpg_va == 0) {
		say("s3a: MMIO map failed (csid=%#llx vfe=%#llx tpg=%#llx)\n",
		    (unsigned long long)s3_csid_va, (unsigned long long)s3_vfe_va,
		    (unsigned long long)s3_tpg_va);
		s3a_err = 12u;
		goto out;
	}

	/* 5) Read HW_VERSION fingerprints first, then reset TPG13 v2.3.0 (camss-tpg.c + v2.3.0 patch) */
	s3a_tpgver = rd(s3_tpg_va + S3_TPG_HW_VERSION);
	s3a_csidver = rd(s3_csid_va + S3_CSID_HW_VERSION);
	s3a_vfever = rd(s3_vfe_va + S3_VFE_HW_VERSION);
	uint32_t vfe_busver = rd(s3_vfe_va + S3_VFE_BUS_HW_VERSION);
	say("s3a: HW_VERSION tpg13=%#x csid_lite0=%#x vfe_lite0=%#x vfe_bus=%#x\n",
	    s3a_tpgver, s3a_csidver, s3a_vfever, vfe_busver);

	wr(s3_tpg_va + S3_TPG_TOP_IRQ_MASK, 0u);
	wr(s3_tpg_va + S3_TPG_TOP_IRQ_CLEAR, 0x3u);
	wr(s3_tpg_va + S3_TPG_IRQ_CMD, 1u);
	wr(s3_tpg_va + S3_TPG_CTRL_CMD, S3_TPG_CMD_HW_RESET);
	us(100);
	say("s3a: TPG13 post-reset defaults: gain=%#x ctrl=%#x throttle=%#x cmd=%#x\n",
	    rd(s3_tpg_va + S3_TPG_VC0_GAIN_CFG), rd(s3_tpg_va + S3_TPG_CTRL),
	    rd(s3_tpg_va + S3_TPG_VC0_THROTTLE), rd(s3_tpg_va + S3_TPG_CTRL_CMD));

	/* 6) Reset CSID-Lite 0 (camss-csid-980.c:csid_reset) */
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);
	wr(s3_csid_va + S3_CSID_TOP_IRQ_MASK, S3_CSID_TOP_RST_DONE | S3_CSID_TOP_BUF_DONE | S3_CSID_TOP_RDI0_IRQ | S3_CSID_TOP_RX_IRQ);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_MASK, S3_CSID_BUF_DONE_RDI0);
	wr(s3_csid_va + S3_CSID_RST_CFG, (1u << 4) | 1u);       /* complete CSID, immediate */
	wr(s3_csid_va + S3_CSID_RST_CMD, (1u << 0) | (1u << 2));/* HW_RST | IRQ_RST */
	bool rst_ok = false;
	for (unsigned i = 0; i < 1000u; i++) {
		if ((rd(s3_csid_va + S3_CSID_TOP_IRQ_STATUS) & S3_CSID_TOP_RST_DONE) != 0) {
			rst_ok = true;
			break;
		}
		us(100);
	}
	if (!rst_ok) {
		say("s3a: CSID-Lite 0 reset TIMEOUT (top_irq=%#x)\n",
		    rd(s3_csid_va + S3_CSID_TOP_IRQ_STATUS));
		s3a_err = 13u;
		goto out;
	}
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, S3_CSID_TOP_RST_DONE);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);
	say("s3a: CSID-Lite 0 reset done\n");

	/* 7) Configure IFE-Lite 0 WM0 (camss-vfe-980.c: vfe_wm_start + vfe_wm_update) */
	wr(s3_vfe_va + S3_VFE_BUS_WM_CGC_OVERRIDE, 0x07ffffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM_TEST_BUS_CTRL, 0u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_ADDR, (uint32_t)(pa0 >> 8));
	wr(s3_vfe_va + S3_VFE_BUS_WM0_FRAME_INCR, frame_bytes >> 8);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_CFG_0, 0xffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_CFG_2, 0xffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_PACKER_CFG, 0u);          /* MIPI packed RAW10 */
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IRQ_SUB_PERIOD, 0u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IRQ_SUB_PATTERN, 1u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_MMU_PREF_CFG, 1u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_MMU_PREF_MAX, 0xffffffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_CFG, S3_VFE_WM_CFG_EN | S3_VFE_WM_CFG_FRAME_MODE);

	/*
	 * 8) Configure CSID-Lite 0 RX + RDI0 (camss-csid-980.c + v7 [12/23] TPG mux patch):
	 *    CSI2_RX_CFG0: 4 lanes (3), lane_cfg=0x3210<<4, D-PHY (0<<24),
	 *                  TPG_MUX_EN (1<<27), TPG_NUM_SEL=1 (1<<28 for TPG0/tpg13 phy-id=0)
	 */
	uint32_t rx_cfg0 = 3u | (0x3210u << 4) | (1u << 27) | (1u << 28);
	wr(s3_csid_va + S3_CSID_CSI2_RX_CFG0, rx_cfg0);
	wr(s3_csid_va + S3_CSID_CSI2_RX_CFG1, 1u | (1u << 6));  /* ECC_CORRECTION_EN | MISR_EN */

	uint32_t rdi0_cfg0 = (1u << 5) | (1u << 6) | (1u << 8) | /* RETIME_BS | TS_EN | TS_STB_SEL */
	    (0xfu << 12) | (0x2bu << 16) | (0u << 22) | (0u << 27); /* PAYLOAD_ONLY | RAW10 | VC0 | DT_ID0 */
	wr(s3_csid_va + S3_CSID_RDI0_CFG0, rdi0_cfg0);
	wr(s3_csid_va + S3_CSID_RDI0_CFG1, 1u << 15);           /* PACKING_FORMAT_MIPI */
	wr(s3_csid_va + S3_CSID_RDI0_CTRL, 0u);
	wr(s3_csid_va + S3_CSID_RDI0_CFG0, rdi0_cfg0 | (1u << 31)); /* RDI_CFG0_EN */

	/* Re-affirm & enable diagnostic status latching in CSID (polled, no GIC IRQ handler registered) */
	wr(s3_csid_va + S3_CSID_TOP_IRQ_MASK, S3_CSID_TOP_RST_DONE | S3_CSID_TOP_BUF_DONE | S3_CSID_TOP_RDI0_IRQ | S3_CSID_TOP_RX_IRQ);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_MASK, S3_CSID_BUF_DONE_RDI0);
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_MASK, 0x0fffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_MASK, 0x3fffffffu);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);

	/* Latch initial RDI0 config + slot 0 DMA address (RUP + AUP) before START_CMD */
	wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD, S3_CSID_LITE_RUP_RDI0 | S3_CSID_LITE_AUP_RDI0);
	wr(s3_csid_va + S3_CSID_RDI0_CTRL, 1u);                 /* START_CMD */

	/*
	 * 9) Configure & start TPG13 v2.3.0 (0x20030000) strictly matching upstream Linux
	 *    camss-tpg-gen1.c + SM8750 v7 [12/23] v2.3.0 TPG patch:
	 *    - Preserve silicon post-reset VC0_GAIN_CFG (0x60) & VC0_THROTTLE (0xac);
	 *      clobbering 0xac=0 stalled TPG right after DL0..3 SOT in trial-102 (rx_irq=0xf0, pkts=0).
	 *    - VBI=1024 (< 12-bit 4095, ~3.3 ms VBI @ 400 MHz -> >30x poll margin at 100 us).
	 *    - TPG_CTRL (0x64) = 0x30 (4 lanes, 1 VC, D-PHY), then TPG_CTRL_CMD (0x1f4) = BIT(4).
	 */
	uint32_t hbi = (width * 10u * 545u + (8u * 4u * 100u - 1u)) / (8u * 4u * 100u);
	uint32_t vbi = 1024u;
	(void)PE_parse_boot_argn("cam_probe_tpg_vbi", &vbi, sizeof(vbi));
	if (vbi < 48u || vbi > 4095u) {
		vbi = 1024u;
	}
	wr(s3_tpg_va + S3_TPG_VC0_CFG0, 0u);                    /* continuous frames, 1 DT, VC 0 */
	wr(s3_tpg_va + S3_TPG_VC0_LFSR_SEED, 0x12345678u);
	wr(s3_tpg_va + S3_TPG_VC0_HBI_CFG, hbi);
	wr(s3_tpg_va + S3_TPG_VC0_VBI_CFG, vbi);
	wr(s3_tpg_va + S3_TPG_VC0_COLOR_BARS_CFG, 0u);          /* static 8-bar RGGB colorbars */
	wr(s3_tpg_va + S3_TPG_VC0_DT0_CFG0, ((width & 0xffffu) << 16) | (height & 0xffffu));
	wr(s3_tpg_va + S3_TPG_VC0_DT0_CFG1, 0x2bu);             /* MIPI RAW10 DT */
	wr(s3_tpg_va + S3_TPG_VC0_DT0_CFG2,
	    (S3_TPG_ENCODE_RAW10 << 28) | (S3_TPG_USER_PAYLOAD_DEFAULT << 4) | S3_TPG_PATTERN_COLOR_BARS);
	wr(s3_tpg_va + S3_TPG_TOP_IRQ_MASK, 0x3u);
	wr(s3_tpg_va + S3_TPG_CTRL, (3u << 4));                 /* 1 VC, 4 lanes, D-PHY (upstream v2.3.0) */
	__atomic_store_n(&s3_streaming, 1u, __ATOMIC_RELEASE);
	wr(s3_tpg_va + S3_TPG_CTRL_CMD, S3_TPG_CMD_TEST_EN);    /* BIT(4): start TPG v2.3.0 */

	/* 10) Poll CSID_BUF_DONE_IRQ_STATUS for >= 3 frames (2000 ms strict timeout, 100 us step) */
	uint32_t cur_slot = 0u;
	uint32_t sof_cnt = 0u, eof_cnt = 0u, rup_cnt = 0u;
	uint32_t last_top = 0u, last_rx = 0u, last_rdi = 0u;

	for (unsigned step = 0; step < 20000u; step++) {
		if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0) {
			break;
		}
		uint32_t buf_irq = rd(s3_csid_va + S3_CSID_BUF_DONE_IRQ_STATUS);
		uint32_t top_irq = rd(s3_csid_va + S3_CSID_TOP_IRQ_STATUS);
		uint32_t rdi_irq = rd(s3_csid_va + S3_CSID_RDI0_IRQ_STATUS);
		uint32_t rx_irq = rd(s3_csid_va + S3_CSID_CSI2_RX_IRQ_STATUS);

		if (top_irq != 0u) {
			last_top |= top_irq;
		}
		if (rx_irq != 0u) {
			last_rx |= rx_irq;
		}
		if (rdi_irq != 0u) {
			last_rdi |= rdi_irq;
			if ((rdi_irq & S3_CSID_RDI0_IRQ_SOF) != 0u) {
				sof_cnt++;
			}
			if ((rdi_irq & S3_CSID_RDI0_IRQ_EOF) != 0u) {
				eof_cnt++;
			}
			if ((rdi_irq & S3_CSID_RDI0_IRQ_RUP_DONE) != 0u) {
				rup_cnt++;
			}
		}

		if ((buf_irq & S3_CSID_BUF_DONE_RDI0) != 0u) {
			wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, buf_irq);
			if (top_irq != 0u) {
				wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, top_irq);
			}
			if (rdi_irq != 0u) {
				wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, rdi_irq);
			}
			if (rx_irq != 0u) {
				wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, rx_irq);
			}
			wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);

			frames_done++;
			last_slot = cur_slot;
			if (frames_done >= target_frames) {
				/* Stop TPG immediately inside VBI so next frame cannot overwrite last_slot */
				wr(s3_tpg_va + S3_TPG_CTRL_CMD, S3_TPG_CMD_HW_RESET);
				break;
			}
			cur_slot ^= 1u;
			uint64_t next_pa = (cur_slot == 0u) ? pa0 : pa1;
			wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_ADDR, (uint32_t)(next_pa >> 8));
			wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD, S3_CSID_LITE_AUP_RDI0);
		} else if (rdi_irq != 0u || rx_irq != 0u || top_irq != 0u) {
			if (top_irq != 0u) {
				wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, top_irq);
			}
			if (rdi_irq != 0u) {
				wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, rdi_irq);
			}
			if (rx_irq != 0u) {
				wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, rx_irq);
			}
			wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);
		}
		us(100);
	}

	/* Snapshot hardware diagnostics before stopping clocks */
	uint32_t tpg_st = rd(s3_tpg_va + S3_TPG_HW_STATUS);
	uint32_t tpg_irq = rd(s3_tpg_va + S3_TPG_TOP_IRQ_STATUS);
	uint32_t rx_pkts = rd(s3_csid_va + S3_CSID_CSI2_RX_TOTAL_PKTS);
	uint32_t rx_ecc = rd(s3_csid_va + S3_CSID_CSI2_RX_STATS_ECC);
	uint32_t rx_crc = rd(s3_csid_va + S3_CSID_CSI2_RX_TOTAL_CRC_ERR);
	uint32_t rx_sp0 = rd(s3_csid_va + S3_CSID_CSI2_RX_SHORT_PKT0);
	uint32_t rx_lp0 = rd(s3_csid_va + S3_CSID_CSI2_RX_LONG_PKT0);
	uint32_t misr0 = rd(s3_csid_va + S3_CSID_CSI2_RX_LANE0_MISR);
	uint32_t misr1 = rd(s3_csid_va + S3_CSID_CSI2_RX_LANE1_MISR);
	uint32_t camif0 = rd(s3_csid_va + S3_CSID_RDI0_DEBUG_CAMIF0);
	uint32_t camif1 = rd(s3_csid_va + S3_CSID_RDI0_DEBUG_CAMIF1);
	uint32_t b_ping = rd(s3_csid_va + S3_CSID_RDI0_BYTES_PING);
	uint32_t b_pong = rd(s3_csid_va + S3_CSID_RDI0_BYTES_PONG);

	/* 11) Cleanly stop pipeline, check SMMU faults, restore SMMU/clocks */
	s3_pipeline_stop();
	post_sgfsr = rd(s3_smmu_va + S3_SMMU_SGFSR);
	post_sgfsynr1 = rd(s3_smmu_va + S3_SMMU_SGFSYNR1);
	uint32_t cam_smmu_fault = (post_sgfsr != 0u && post_sgfsr != pre_sgfsr &&
	    (post_sgfsynr1 & 0x7fffu) == S3_CAM_IFE_SID) ? post_sgfsr : 0u;

	say("s3a: capture done: frames=%u/%u slot=%u sof=%u eof=%u rup=%u pkts=%u ecc=%#x crc=%u bytes=%u/%u\n",
	    frames_done, target_frames, last_slot, sof_cnt, eof_cnt, rup_cnt,
	    rx_pkts, rx_ecc, rx_crc, b_ping, b_pong);
	say("s3a: diag: tpg_st=%#x tpg_irq=%#x top_irq=%#x rx_irq=%#x rdi_irq=%#x sgfsr=%#x(synr1=%#x)\n",
	    tpg_st, tpg_irq, last_top, last_rx, last_rdi, post_sgfsr, post_sgfsynr1);
	say("s3a: rx_dbg: sp0=%#x lp0=%#x misr0=%#x misr1=%#x camif=%#x/%#x\n",
	    rx_sp0, rx_lp0, misr0, misr1, camif0, camif1);

	s3_smmu_bypass_down(smmu_existed);
	smmu_ready = false;
	s3_clocks_down(&clk);
	clks_ready = false;
	__atomic_store_n(&s3_hw_active, 0u, __ATOMIC_RELEASE);

	/* 12) Invalidate CPU cache & validate captured RAW10 colorbar frame */
	if (frames_done > 0u) {
		vm_offset_t frame_va = dma_va + (vm_offset_t)last_slot * slot_stride;
		s3_cache_civac(frame_va, frame_bytes);
		s3_validate_frame((const uint8_t *)frame_va, width, height, stride,
		    frame_bytes, frames_done, cam_smmu_fault);
	} else {
		s3a_frames = 0u;
		s3a_smmu_fault = cam_smmu_fault;
		s3a_ok = 0u;
		if (s3a_err == 0u) {
			s3a_err = 14u;
		}
		say("s3a: NO FRAMES received within 2000 ms timeout\n");
	}

out:
	if (__atomic_load_n(&s3_streaming, __ATOMIC_ACQUIRE) != 0) {
		s3_pipeline_stop();
	}
	if (smmu_ready) {
		s3_smmu_bypass_down(smmu_existed);
	}
	if (clks_ready) {
		s3_clocks_down(&clk);
	}
	__atomic_store_n(&s3_hw_active, 0u, __ATOMIC_RELEASE);
	if (dma_va != 0) {
		kmem_free(kernel_map, dma_va, dma_bytes);
	}
	__atomic_store_n(&cam_state_code,
	    __atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0 ? 4u : 2u, __ATOMIC_RELEASE);
	say("=== NX789J SM8750 Camera Stage 3A probe done: ok=%u frames=%u nz=%u%% bars=%u fnv=0x%08x err=%u ===\n",
	    s3a_ok, s3a_frames, s3a_nz_pct, s3a_bars, s3a_fnv, s3a_err);
	thread_terminate(current_thread());
}

/*
 * ============================================================================
 * Stage 3B-1 (`cam_probe=4`): RedMagic 10 Pro (NX789J, SM8750) Real-Sensor Capture
 *   Sensor : OV02F10_ASTON (`cam-sensor3`, Rear Macro, CCI0-M0 0x3d, MCLK0 24 MHz,
 *            RST GPIO13, camera-private PM8010M ldom5 1.8V + ldom6 2.8V)
 *   PHY    : CSIPHY0 @ 0x0ada9000 (size 0x2000, qcom,csiphy-v2.3.0, 1-lane D-PHY,
 *            laneAssign=0x3210, 1600x1200@30fps RAW10 DT=0x2b CFA=GBRG, 660 Mbps)
 *   ISP    : CSID-Lite 0 (`CSI2_RX_CFG0=0x00132100`) -> VFE-Lite 0 RDI0 WM0 -> SMMU bypass -> DDR
 *   Export : Read-only `/dev/redwood-camera` (64B `RWCF` header + 2,400,000B RAW10 scene frame)
 *
 * Shared-rail guardrails (audited against nx789j-stock.dts & Linux sm8750.c):
 *   - NEVER disable shared CSIPHY rails `ldog3` (UFS/USB/MDSS/DP), `ldoi3` (UFS/MDSS),
 *     `ldof1` (UFS/USB/Wi-Fi), or shared `mmcx.lvl` / `mxc.lvl` / `MM0`.
 *   - NEVER write `S3_SMMU_S2CR` on teardown/rollback (clear SMR VALID=0 only).
 *   - ZERO `ml_io_unmap` calls; free the 4.6 MiB contiguous DMA pool immediately after export copy.
 * ============================================================================
 */

#define S3B_CSIPHY0_PHYS                0x0ada9000UL
#define S3B_CSIPHY1_PHYS                0x0adab000UL
#define S3B_CSIPHY3_PHYS                0x0adaf000UL
#define S3B_CSIPHY0_SIZE                0x2000UL
#define S3B_CSIPHY_CMN_CTRL0            0x1000UL
#define S3B_CSIPHY_CMN_CTRL5            0x1014UL /* LANE_ENABLE: BIT0|BIT7=0x81 for 1-lane D-PHY */
#define S3B_CSIPHY_CMN_CTRL6            0x1018UL /* COMMON_PWRDN_B / SHOW_REV_ID */
#define S3B_CSIPHY_CMN_CTRL7            0x101cUL
#define S3B_CSIPHY_CMN_CTRL33           0x1084UL
#define S3B_CSIPHY_CMN_CTRL35           0x108cUL
#define S3B_CSIPHY_CMN_STATUS0          0x10b0UL
#define S3B_CSIPHY_CMN_STATUS12         0x10e0UL
#define S3B_CSIPHY_REFGEN_STATUS        0x1184UL /* BIT(7) = REFGEN ready */
#define S3B_CSIPHY_2PH_STATUS0          0x00c0UL

#define S3B_OV02F10_WIDTH               1600u
#define S3B_OV02F10_HEIGHT              1200u
#define S3B_OV02F10_STRIDE              2000u    /* 1600 * 10 / 8 (16B aligned) */
#define S3B_OV02F10_FRAME_BYTES         2400000u /* 2000 * 1200 (256B aligned) */
#define S3B_OV02F10_CFA_GBRG            3u       /* Header cfa=3 (GBRG) */

/* CSID-Lite 0 external CSIPHY0 1-lane D-PHY: LANES=0, LANE_CFG=0x3210<<4, PHY_SEL=1<<20, D-PHY=0<<24 */
#define S3B_CSID_RX_CFG0_CSIPHY0_1LN    (0u | (0x3210u << 4) | (1u << 20))
/* CSID-Lite 0 external CSIPHY1 4-lane D-PHY: LANES=3, LANE_CFG=0x3210<<4, PHY_SEL=2<<20, D-PHY=0<<24 */
#define S3B_CSID_RX_CFG0_CSIPHY1_4LN    (3u | (0x3210u << 4) | (2u << 20))
/* CSID-Lite 0 external CSIPHY3 4-lane D-PHY: LANES=3, LANE_CFG=0x3210<<4, PHY_SEL=4<<20, D-PHY=0<<24 */
#define S3B_CSID_RX_CFG0_CSIPHY3_4LN    (3u | (0x3210u << 4) | (4u << 20))

enum s3b_phy_param_type {
	S3B_PHY_DEF = 0,
	S3B_PHY_SETTLE = 1,
	S3B_PHY_SKEW = 2,
	S3B_PHY_SETTLE_HI = 3,
};

struct s3b_reg8 {
	uint8_t reg;
	uint8_t val;
	uint16_t delay_us;
};

struct s3b_phy_reg {
	uint16_t off;
	uint8_t val;
	uint16_t delay_us;
	uint8_t type;
};

/* Verbatim 147-entry OV02F10 init table from com.zte.sensormodule.zte_ov02f10_aston.bin (sid=140) */
static const struct s3b_reg8 s3b_ov02f10_init[147] = {
	{ 0xfcu, 0x01u, 5000u }, { 0xfdu, 0x00u, 0u }, { 0x24u, 0x02u, 0u }, { 0x25u, 0x13u, 0u },
	{ 0x26u, 0x01u, 0u }, { 0x29u, 0x03u, 0u }, { 0x2au, 0x34u, 0u }, { 0x27u, 0x00u, 0u },
	{ 0x28u, 0x00u, 0u }, { 0x4fu, 0x06u, 0u }, { 0x50u, 0x40u, 0u }, { 0x51u, 0x04u, 0u },
	{ 0x52u, 0xb0u, 0u }, { 0x5bu, 0x08u, 0u }, { 0x74u, 0x01u, 0u }, { 0x33u, 0x00u, 0u },
	{ 0x35u, 0x03u, 0u }, { 0x4au, 0x0au, 0u }, { 0x46u, 0x02u, 0u }, { 0x3au, 0x05u, 0u },
	{ 0x3bu, 0x02u, 0u }, { 0x3cu, 0x01u, 0u }, { 0x3eu, 0x01u, 0u }, { 0xfdu, 0x01u, 0u },
	{ 0x30u, 0x01u, 0u }, { 0x31u, 0x07u, 0u }, { 0x32u, 0x04u, 0u }, { 0x33u, 0x02u, 0u },
	{ 0x34u, 0x05u, 0u }, { 0x35u, 0x60u, 0u }, { 0x36u, 0x01u, 0u }, { 0x37u, 0x07u, 0u },
	{ 0x38u, 0x01u, 0u }, { 0x39u, 0x01u, 0u }, { 0x3au, 0x01u, 0u }, { 0x3bu, 0x01u, 0u },
	{ 0x3cu, 0x01u, 0u }, { 0x3du, 0x01u, 0u }, { 0x3eu, 0x01u, 0u }, { 0x3fu, 0x00u, 0u },
	{ 0x40u, 0x01u, 0u }, { 0x41u, 0x01u, 0u }, { 0x42u, 0x0eu, 0u }, { 0x43u, 0x1au, 0u },
	{ 0x44u, 0x01u, 0u }, { 0x45u, 0x73u, 0u }, { 0x46u, 0x73u, 0u }, { 0x47u, 0x73u, 0u },
	{ 0x48u, 0x73u, 0u }, { 0x49u, 0x01u, 0u }, { 0x4au, 0x75u, 0u }, { 0x4bu, 0x75u, 0u },
	{ 0x4cu, 0x75u, 0u }, { 0x4du, 0x75u, 0u }, { 0x4eu, 0x05u, 0u }, { 0x4fu, 0x04u, 0u },
	{ 0x50u, 0x01u, 0u }, { 0x51u, 0x01u, 0u }, { 0x52u, 0x0au, 0u }, { 0x53u, 0x01u, 0u },
	{ 0x54u, 0x10u, 0u }, { 0x55u, 0x04u, 0u }, { 0x19u, 0x25u, 0u }, { 0x1bu, 0x0bu, 0u },
	{ 0x1cu, 0x09u, 0u }, { 0x56u, 0x86u, 0u }, { 0x57u, 0x0cu, 0u }, { 0x58u, 0x28u, 0u },
	{ 0x59u, 0x17u, 0u }, { 0x5au, 0x0cu, 0u }, { 0x5bu, 0x8cu, 0u }, { 0x5cu, 0x02u, 0u },
	{ 0x5du, 0x0au, 0u }, { 0x5eu, 0x01u, 0u }, { 0x5fu, 0x04u, 0u }, { 0x60u, 0x01u, 0u },
	{ 0x61u, 0x04u, 0u }, { 0x62u, 0x04u, 0u }, { 0x63u, 0x03u, 0u }, { 0x64u, 0x01u, 0u },
	{ 0x65u, 0x00u, 0u }, { 0x66u, 0x2au, 0u }, { 0x16u, 0x00u, 0u }, { 0x17u, 0x42u, 0u },
	{ 0x6eu, 0x01u, 0u }, { 0x98u, 0x00u, 0u }, { 0x0du, 0x44u, 0u }, { 0x6fu, 0x22u, 0u },
	{ 0x68u, 0x90u, 0u }, { 0x69u, 0xedu, 0u }, { 0x6au, 0x0fu, 0u }, { 0x6bu, 0x00u, 0u },
	{ 0x7cu, 0x05u, 0u }, { 0x7du, 0x05u, 0u }, { 0x7eu, 0x05u, 0u }, { 0x7fu, 0x05u, 0u },
	{ 0x83u, 0x14u, 0u }, { 0x84u, 0x14u, 0u }, { 0x85u, 0x14u, 0u }, { 0x86u, 0x14u, 0u },
	{ 0x89u, 0x18u, 0u }, { 0x8au, 0x18u, 0u }, { 0x8bu, 0x1bu, 0u }, { 0x8cu, 0x1cu, 0u },
	{ 0x8du, 0x1eu, 0u }, { 0x88u, 0x0fu, 0u }, { 0x94u, 0x02u, 0u }, { 0x98u, 0xd1u, 0u },
	{ 0xfdu, 0x01u, 0u }, { 0x14u, 0x00u, 0u }, { 0x15u, 0x38u, 0u }, { 0x02u, 0x00u, 0u },
	{ 0x03u, 0x70u, 0u }, { 0x04u, 0x00u, 0u }, { 0x05u, 0x10u, 0u }, { 0x06u, 0x03u, 0u },
	{ 0x07u, 0x20u, 0u }, { 0x08u, 0x04u, 0u }, { 0x09u, 0xb0u, 0u }, { 0xfdu, 0x01u, 0u },
	{ 0x18u, 0x00u, 0u }, { 0x0eu, 0x00u, 0u }, { 0x0fu, 0x05u, 0u }, { 0x21u, 0x00u, 0u },
	{ 0x22u, 0xf8u, 0u }, { 0x20u, 0x03u, 0u }, { 0x23u, 0x04u, 0u }, { 0xfdu, 0x03u, 0u },
	{ 0xaeu, 0x0du, 0u }, { 0x88u, 0x7bu, 0u }, { 0x89u, 0x7cu, 0u }, { 0xb4u, 0x05u, 0u },
	{ 0x81u, 0x00u, 0u }, { 0x8cu, 0x40u, 0u }, { 0x8eu, 0x40u, 0u }, { 0x90u, 0x40u, 0u },
	{ 0x92u, 0x40u, 0u }, { 0x97u, 0x60u, 0u }, { 0x98u, 0x60u, 0u }, { 0x99u, 0x60u, 0u },
	{ 0x9au, 0x60u, 0u }, { 0xbdu, 0x02u, 0u }, { 0x9bu, 0x40u, 0u }, { 0xacu, 0x40u, 0u },
	{ 0xafu, 0x08u, 0u }, { 0xb0u, 0x00u, 0u }, { 0xfeu, 0x02u, 0u },
};

/* Verbatim SM8750 CSIPHY v2.3.0 2PH D-PHY table (OnePlusOSS cam_csiphy_2_3_0_hwreg.h / Linux v7) */
static const struct s3b_phy_reg s3b_csiphy_2ph_230[103] = {
	{ 0x0E94u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0EA0u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0E90u, 0x0Fu, 0x00u, S3B_PHY_DEF },
	{ 0x0E98u, 0x08u, 0x00u, S3B_PHY_DEF }, { 0x0E94u, 0x07u, 0xd1u, S3B_PHY_DEF }, { 0x0094u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x00A0u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0090u, 0x0Fu, 0x00u, S3B_PHY_DEF }, { 0x0098u, 0x08u, 0x00u, S3B_PHY_DEF },
	{ 0x0094u, 0x07u, 0xd1u, S3B_PHY_DEF }, { 0x0494u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x04A0u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x0490u, 0x0Fu, 0x00u, S3B_PHY_DEF }, { 0x0498u, 0x08u, 0x00u, S3B_PHY_DEF }, { 0x0494u, 0x07u, 0xd1u, S3B_PHY_DEF },
	{ 0x0894u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x08A0u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0890u, 0x0Fu, 0x00u, S3B_PHY_DEF },
	{ 0x0898u, 0x08u, 0x00u, S3B_PHY_DEF }, { 0x0894u, 0x07u, 0xd1u, S3B_PHY_DEF }, { 0x0C94u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x0CA0u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0C90u, 0x0Fu, 0x00u, S3B_PHY_DEF }, { 0x0C98u, 0x08u, 0x00u, S3B_PHY_DEF },
	{ 0x0C94u, 0x07u, 0xd1u, S3B_PHY_DEF }, { 0x0E30u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0E28u, 0x04u, 0x00u, S3B_PHY_DEF },
	{ 0x0E00u, 0x80u, 0x00u, S3B_PHY_DEF }, { 0x0E0Cu, 0xFFu, 0x00u, S3B_PHY_DEF }, { 0x0E38u, 0x1Fu, 0x00u, S3B_PHY_DEF },
	{ 0x0E2Cu, 0x01u, 0x00u, S3B_PHY_DEF }, { 0x0E34u, 0x0Fu, 0x00u, S3B_PHY_DEF }, { 0x0E1Cu, 0x0Au, 0x00u, S3B_PHY_DEF },
	{ 0x0E14u, 0x60u, 0x00u, S3B_PHY_DEF }, { 0x0E3Cu, 0xB8u, 0x00u, S3B_PHY_DEF }, { 0x0E04u, 0x0Cu, 0x00u, S3B_PHY_DEF },
	{ 0x0E20u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0E08u, 0x19u, 0x00u, S3B_PHY_SETTLE }, { 0x0E10u, 0x52u, 0x00u, S3B_PHY_DEF },
	{ 0x0030u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0000u, 0x8Cu, 0x00u, S3B_PHY_DEF }, { 0x0038u, 0xFEu, 0x00u, S3B_PHY_DEF },
	{ 0x002Cu, 0x01u, 0x00u, S3B_PHY_DEF }, { 0x0034u, 0x0Fu, 0x00u, S3B_PHY_DEF }, { 0x001Cu, 0x0Au, 0x00u, S3B_PHY_DEF },
	{ 0x0014u, 0x60u, 0x00u, S3B_PHY_DEF }, { 0x003Cu, 0xB8u, 0x00u, S3B_PHY_DEF }, { 0x0004u, 0x0Cu, 0x00u, S3B_PHY_DEF },
	{ 0x0020u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0008u, 0x19u, 0x00u, S3B_PHY_SETTLE }, { 0x0010u, 0x52u, 0x00u, S3B_PHY_DEF },
	{ 0x0430u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0400u, 0x8Cu, 0x00u, S3B_PHY_DEF }, { 0x0438u, 0xFEu, 0x00u, S3B_PHY_DEF },
	{ 0x042Cu, 0x01u, 0x00u, S3B_PHY_DEF }, { 0x0434u, 0x0Fu, 0x00u, S3B_PHY_DEF }, { 0x041Cu, 0x0Au, 0x00u, S3B_PHY_DEF },
	{ 0x0414u, 0x60u, 0x00u, S3B_PHY_DEF }, { 0x043Cu, 0xB8u, 0x00u, S3B_PHY_DEF }, { 0x0404u, 0x0Cu, 0x00u, S3B_PHY_DEF },
	{ 0x0420u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0408u, 0x19u, 0x00u, S3B_PHY_SETTLE }, { 0x0410u, 0x52u, 0x00u, S3B_PHY_DEF },
	{ 0x0830u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0800u, 0x8Cu, 0x00u, S3B_PHY_DEF }, { 0x0838u, 0xFEu, 0x00u, S3B_PHY_DEF },
	{ 0x082Cu, 0x01u, 0x00u, S3B_PHY_DEF }, { 0x0834u, 0x0Fu, 0x00u, S3B_PHY_DEF }, { 0x081Cu, 0x0Au, 0x00u, S3B_PHY_DEF },
	{ 0x0814u, 0x60u, 0x00u, S3B_PHY_DEF }, { 0x083Cu, 0xB8u, 0x00u, S3B_PHY_DEF }, { 0x0804u, 0x0Cu, 0x00u, S3B_PHY_DEF },
	{ 0x0820u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0808u, 0x19u, 0x00u, S3B_PHY_SETTLE }, { 0x0810u, 0x52u, 0x00u, S3B_PHY_DEF },
	{ 0x0C30u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0C00u, 0x8Cu, 0x00u, S3B_PHY_DEF }, { 0x0C38u, 0xFEu, 0x00u, S3B_PHY_DEF },
	{ 0x0C2Cu, 0x01u, 0x00u, S3B_PHY_DEF }, { 0x0C34u, 0x0Fu, 0x00u, S3B_PHY_DEF }, { 0x0C1Cu, 0x0Au, 0x00u, S3B_PHY_DEF },
	{ 0x0C14u, 0x60u, 0x00u, S3B_PHY_DEF }, { 0x0C3Cu, 0xB8u, 0x00u, S3B_PHY_DEF }, { 0x0C04u, 0x0Cu, 0x00u, S3B_PHY_DEF },
	{ 0x0C20u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0C08u, 0x19u, 0x00u, S3B_PHY_SETTLE }, { 0x0C10u, 0x52u, 0x00u, S3B_PHY_DEF },
	{ 0x0094u, 0xD7u, 0x00u, S3B_PHY_SKEW }, { 0x005Cu, 0x00u, 0x00u, S3B_PHY_SKEW }, { 0x0060u, 0xFDu, 0x00u, S3B_PHY_SKEW },
	{ 0x0064u, 0x7Fu, 0x00u, S3B_PHY_SKEW }, { 0x0494u, 0xD7u, 0x00u, S3B_PHY_SKEW }, { 0x045Cu, 0x00u, 0x00u, S3B_PHY_SKEW },
	{ 0x0460u, 0xFDu, 0x00u, S3B_PHY_SKEW }, { 0x0464u, 0x7Fu, 0x00u, S3B_PHY_SKEW }, { 0x0894u, 0xD7u, 0x00u, S3B_PHY_SKEW },
	{ 0x085Cu, 0x00u, 0x00u, S3B_PHY_SKEW }, { 0x0860u, 0xFDu, 0x00u, S3B_PHY_SKEW }, { 0x0864u, 0x7Fu, 0x00u, S3B_PHY_SKEW },
	{ 0x0C94u, 0xD7u, 0x00u, S3B_PHY_SKEW }, { 0x0C5Cu, 0x00u, 0x00u, S3B_PHY_SKEW }, { 0x0C60u, 0xFDu, 0x00u, S3B_PHY_SKEW },
	{ 0x0C64u, 0x7Fu, 0x00u, S3B_PHY_SKEW },
};

static const struct s3b_phy_reg s3b_csiphy_irq_230[11] = {
	{ 0x102cu, 0xffu, 0u, S3B_PHY_DEF }, { 0x1030u, 0xffu, 0u, S3B_PHY_DEF },
	{ 0x1034u, 0xfbu, 0u, S3B_PHY_DEF }, { 0x1038u, 0xffu, 0u, S3B_PHY_DEF },
	{ 0x103cu, 0x7fu, 0u, S3B_PHY_DEF }, { 0x1040u, 0xffu, 0u, S3B_PHY_DEF },
	{ 0x1044u, 0xffu, 0u, S3B_PHY_DEF }, { 0x1048u, 0xefu, 0u, S3B_PHY_DEF },
	{ 0x104cu, 0xffu, 0u, S3B_PHY_DEF }, { 0x1050u, 0xffu, 0u, S3B_PHY_DEF },
	{ 0x1054u, 0xffu, 100u, S3B_PHY_DEF },
};

/* Persistent MMIO, telemetry & quiesce state for Stage 3B-1 */
static vm_offset_t s3b_csiphy0_va;
static volatile uint32_t s3b_hw_active;
static volatile uint32_t s3b_csiphy0_active;
static uint32_t s3b_ok;
static uint32_t s3b_pat_frames;
static uint32_t s3b_scene_frames;
static uint32_t s3b_fnv;
static uint32_t s3b_err;
static uint32_t s3b_csiphy_ver;

/* 64-byte little-endian export header for /dev/redwood-camera */
struct nx_cam_export_hdr {
	char magic[4];        /* 0x00: 'R','W','C','F' */
	uint32_t version;     /* 0x04: 1 */
	uint32_t width;       /* 0x08: 1600 */
	uint32_t height;      /* 0x0c: 1200 */
	uint32_t stride;      /* 0x10: 2000 */
	uint32_t format;      /* 0x14: 0x2b (MIPI RAW10) */
	uint32_t cfa;         /* 0x18: 3 (GBRG) */
	uint32_t frame_bytes; /* 0x1c: 2400000 */
	uint32_t fnv;         /* 0x20: FNV-1a of RAW10 payload */
	uint32_t pat_ok;      /* 0x24: Phase A status */
	uint32_t scene_ok;    /* 0x28: Phase B status */
	uint32_t min_px;      /* 0x2c: 10-bit min pixel */
	uint32_t max_px;      /* 0x30: 10-bit max pixel */
	uint32_t mean_x100;   /* 0x34: mean * 100 */
	uint32_t std_x100;    /* 0x38: stddev * 100 */
	uint32_t reserved;    /* 0x3c: 0 */
};
_Static_assert(sizeof(struct nx_cam_export_hdr) == 64u, "nx_cam_export_hdr must be 64 bytes");

static LCK_GRP_DECLARE(nx_camdev_lck_grp, "nx789j-camera");
static LCK_MTX_DECLARE(nx_camdev_lock, &nx_camdev_lck_grp);
static uint8_t *nx_export_buf;
static size_t nx_export_len;
static volatile uint32_t nx_export_ready;
static bool nx_camdev_made;

static int
nx_camdev_open(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	if (__atomic_load_n(&nx_export_ready, __ATOMIC_ACQUIRE) == 0u) {
		return ENXIO;
	}
	return 0;
}

static int
nx_camdev_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	return 0;
}

static int
nx_camdev_read(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	if (__atomic_load_n(&nx_export_ready, __ATOMIC_ACQUIRE) == 0u) {
		return ENXIO;
	}
	off_t off_s = uio_offset(uio);
	if (off_s < 0) {
		return EINVAL;
	}
	uint64_t off = (uint64_t)off_s;

	lck_mtx_lock(&nx_camdev_lock);
	uint8_t *buf = nx_export_buf;
	size_t total = nx_export_len;
	if (buf == NULL || total == 0 || __atomic_load_n(&nx_export_ready, __ATOMIC_ACQUIRE) == 0u) {
		lck_mtx_unlock(&nx_camdev_lock);
		return ENXIO;
	}
	if (off >= (uint64_t)total) {
		lck_mtx_unlock(&nx_camdev_lock);
		return 0; /* EOF */
	}
	user_ssize_t resid_s = uio_resid(uio);
	if (resid_s <= 0) {
		lck_mtx_unlock(&nx_camdev_lock);
		return 0;
	}
	uint64_t avail = (uint64_t)total - off;
	uint64_t want = (uint64_t)resid_s;
	uint64_t n = want < avail ? want : avail;
	if (n > (uint64_t)INT_MAX) {
		n = (uint64_t)INT_MAX;
	}
	/* buf is immutable once published and never freed while kernel is alive */
	lck_mtx_unlock(&nx_camdev_lock);

	return uiomove((caddr_t)(buf + (size_t)off), (int)n, uio);
}

static const struct cdevsw nx_camdev_cdevsw = {
	.d_open = nx_camdev_open,
	.d_close = nx_camdev_close,
	.d_read = nx_camdev_read,
	.d_write = eno_rdwrt,
	.d_ioctl = eno_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_select = eno_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0,
};

static bool
nx_camdev_publish(const struct nx_cam_export_hdr *hdr, const uint8_t *raw_payload, size_t payload_bytes)
{
	size_t total = sizeof(*hdr) + payload_bytes;
	uint8_t *copy = (uint8_t *)kalloc_data((vm_size_t)total, Z_WAITOK);
	if (copy == NULL) {
		say("s3b: kalloc_data(%zu B) for /dev/redwood-camera FAILED\n", total);
		return false;
	}
	memcpy(copy, hdr, sizeof(*hdr));
	memcpy(copy + sizeof(*hdr), raw_payload, payload_bytes);

	lck_mtx_lock(&nx_camdev_lock);
	uint8_t *old_buf = nx_export_buf;
	size_t old_len = nx_export_len;
	nx_export_buf = copy;
	nx_export_len = total;
	__atomic_store_n(&nx_export_ready, 1u, __ATOMIC_RELEASE);
	bool need_node = !nx_camdev_made;
	if (need_node) {
		nx_camdev_made = true;
	}
	lck_mtx_unlock(&nx_camdev_lock);

	if (old_buf != NULL && old_len != 0) {
		kfree_data(old_buf, (vm_size_t)old_len);
	}
	if (need_node) {
		int major = cdevsw_add(-1, &nx_camdev_cdevsw);
		if (major < 0 ||
		    devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666,
		    "redwood-camera") == NULL) {
			say("s3b: /dev/redwood-camera registration FAILED (major=%d)\n", major);
			return false;
		}
		say("s3b: /dev/redwood-camera ready (major=%d, %zu B = 64B RWCF + %zuB RAW10)\n",
		    major, total, payload_bytes);
	}
	return true;
}

struct s3b_clk_state {
	uint32_t phy_idx;
	bool mmcx_voted;
	bool mm1_voted;
	bool camcc_top_held;
	uint32_t mclk_gcc_orig;
	bool mclk_gcc_changed;
	bool mclkcc_ctl_changed;
	uint32_t sleep_orig;
	uint32_t ctl4100_orig;
	uint32_t ctl410c_orig;
	bool mclk_pll0_on;
	bool use_24mhz;
	struct s3_rcg_desc rcgs[4];
	struct s3_cbcr_desc camcc[8];
};

static struct s3b_clk_state s3b_clk_ctx;

static void
s3b_phy_mclk_offs(uint32_t phy_idx, uint32_t *rcg_out, uint32_t *cbcr_out)
{
	switch (phy_idx) {
	case 1u:
		*rcg_out = S2_MCLK1_RCG;
		*cbcr_out = S2_MCLK1_CBCR;
		break;
	case 2u:
		*rcg_out = S2_MCLK2_RCG;
		*cbcr_out = S2_MCLK2_CBCR;
		break;
	case 3u:
		*rcg_out = S2_MCLK4_RCG;
		*cbcr_out = S2_MCLK4_CBCR;
		break;
	default:
		*rcg_out = S2_MCLK0_RCG;
		*cbcr_out = S2_MCLK0_CBCR;
		break;
	}
}

static void
s3b_clocks_down(struct s3b_clk_state *st)
{
	if (s2_mclkcc_va != 0 && s2_gcc_va != 0 &&
	    (rd(s2_gcc_va + 0xa0004u) & (1u << 31)) == 0) {
		uint32_t mclk_rcg = S2_MCLK0_RCG;
		uint32_t mclk_cbcr = S2_MCLK0_CBCR;
		s3b_phy_mclk_offs(st->phy_idx, &mclk_rcg, &mclk_cbcr);
		wr(s2_mclkcc_va + mclk_cbcr, rd(s2_mclkcc_va + mclk_cbcr) & ~1u);
		wr(s2_mclkcc_va + mclk_rcg + S2_RCG_CMD, rd(s2_mclkcc_va + mclk_rcg + S2_RCG_CMD) & ~2u);
		if (st->mclk_pll0_on) {
			stage2_pll0_down(s2_mclkcc_va);
			st->mclk_pll0_on = false;
			s2_pll0_enabled = false;
		}
		if (st->mclkcc_ctl_changed) {
			wr(s2_mclkcc_va + 0x410c, st->ctl410c_orig);
			wr(s2_mclkcc_va + 0x4100, st->ctl4100_orig);
			wr(s2_mclkcc_va + 0x40f8, st->sleep_orig);
			st->mclkcc_ctl_changed = false;
		}
	}
	if (st->mclk_gcc_changed && s2_gcc_va != 0) {
		wr(s2_gcc_va + 0xa0004u, st->mclk_gcc_orig);
		st->mclk_gcc_changed = false;
	}
	/* Disable live-private CAMCC CBCRs and park live-private RCGs BEFORE releasing shared top ref */
	if (s2_camcc_va != 0 && s2_gcc_va != 0 &&
	    (rd(s2_gcc_va + 0x26004u) & (1u << 31)) == 0) {
		for (int i = (int)(sizeof(st->camcc) / sizeof(st->camcc[0])) - 1; i >= 0; i--) {
			if (st->camcc[i].changed) {
				camcc_cbcr_disable_one(s2_camcc_va, st->camcc[i].off, st->camcc[i].halt_skip, false);
				st->camcc[i].changed = false;
			}
		}
		for (int i = (int)(sizeof(st->rcgs) / sizeof(st->rcgs[0])) - 1; i >= 0; i--) {
			if (st->rcgs[i].changed) {
				camcc_rcg_park_one(s2_camcc_va, st->rcgs[i].cmd_off, false);
				st->rcgs[i].changed = false;
			}
		}
	}
	if (st->camcc_top_held) {
		hakios_camcc_top_put();
		st->camcc_top_held = false;
	}
	/*
	 * Release camera/video-only MM1 BCM only (CLIENT_LEGACY; does not affect CLIENT_SPECTRA).
	 * NEVER zero shared MM0, mmcx.lvl, mxc.lvl, or CSIPHY rails ldog3/ldoi3/ldof1.
	 */
	if (st->mm1_voted) {
		(void)hakios_rpmh_write("MM1", 1u << 30);
		st->mm1_voted = false;
	}
	if (st->mmcx_voted) {
		say("s3b: skipping mmcx.lvl=0 teardown (shared with MDSS/DPU/DSI0; ldog3/ldof1/ldoi3/MM0 untouched)\n");
		st->mmcx_voted = false;
	}
	say("s3b: clocks/PLLs/GDSC/MM1 restored (shared rails preserved)\n");
}

static bool
s3b_clocks_up_phy(struct s3b_clk_state *st, uint32_t phy_idx)
{
	/* Live-private RCGs & CBCRs; shared GCC/titan_top_gdsc/PLL0/common RCGs/top CBCRs owned by coordinator */
	static const struct s3_rcg_desc rcg_init[4] = {
		{ "cam_cc_cphy_rx_src (480M)",        0x11068u, 0x104u, 0u, false }, /* PLL0_MAIN(1200) / 2.5 (SVS) */
		{ "cam_cc_csi0phytimer_src (400M)",   0x10000u, 0x105u, 0u, false }, /* PLL0_MAIN(1200) / 3 */
		{ "cam_cc_ife_lite_src (480M)",       0x11150u, 0x104u, 0u, false }, /* PLL0_MAIN(1200) / 2.5 (SVS) */
		{ "cam_cc_ife_lite_csid_src (480M)",  0x1117cu, 0x104u, 0u, false }, /* PLL0_MAIN(1200) / 2.5 (SVS) */
	};
	static const struct s3_cbcr_desc camcc_init[8] = {
		{ "ife_lite_ahb",       0x111a8u, false, true,  0u, false },
		{ "ife_lite",           0x11168u, false, true,  0u, false },
		{ "camnoc_rt_ife_lite", 0x11178u, false, true,  0u, false },
		{ "ife_lite_csid",      0x11194u, false, true,  0u, false },
		{ "ife_lite_cphy_rx",   0x111a4u, false, true,  0u, false },
		{ "csid_csiphy_rx",     0x10020u, false, true,  0u, false },
		{ "csi0phytimer",       0x10018u, false, true,  0u, false },
		{ "csiphy0",            0x1001cu, false, true,  0u, false },
	};
	uint32_t mmcx_lvl = 128u;
	uint32_t vote_bcm = 1u;

	memset(st, 0, sizeof(*st));
	st->phy_idx = phy_idx;
	memcpy(st->rcgs, rcg_init, sizeof(rcg_init));
	memcpy(st->camcc, camcc_init, sizeof(camcc_init));
	if (phy_idx == 1u) {
		/* SM8750 camcc-sm8750.c verbatim CSIPHY1 clocks (400 MHz PLL0_MAIN / 3 = 0x105) */
		st->rcgs[1] = (struct s3_rcg_desc){ "cam_cc_csi1phytimer_src (400M)", 0x10024u, 0x105u, 0u, false };
		st->camcc[6] = (struct s3_cbcr_desc){ "csi1phytimer", 0x1003cu, false, true, 0u, false };
		st->camcc[7] = (struct s3_cbcr_desc){ "csiphy1", 0x10040u, false, true, 0u, false };
	} else if (phy_idx == 2u) {
		/* SM8750 camcc-sm8750.c verbatim CSIPHY2 clocks (400 MHz PLL0_MAIN / 3 = 0x105) */
		st->rcgs[1] = (struct s3_rcg_desc){ "cam_cc_csi2phytimer_src (400M)", 0x10044u, 0x105u, 0u, false };
		st->camcc[6] = (struct s3_cbcr_desc){ "csi2phytimer", 0x1005cu, false, true, 0u, false };
		st->camcc[7] = (struct s3_cbcr_desc){ "csiphy2", 0x10060u, false, true, 0u, false };
	} else if (phy_idx == 3u) {
		/* SM8750 camcc-sm8750.c verbatim CSIPHY3 clocks (400 MHz PLL0_MAIN / 3 = 0x105) */
		st->rcgs[1] = (struct s3_rcg_desc){ "cam_cc_csi3phytimer_src (400M)", 0x10064u, 0x105u, 0u, false };
		st->camcc[6] = (struct s3_cbcr_desc){ "csi3phytimer", 0x1007cu, false, true, 0u, false };
		st->camcc[7] = (struct s3_cbcr_desc){ "csiphy3", 0x10080u, false, true, 0u, false };
	}
	(void)PE_parse_boot_argn("cam_probe_mmcx", &mmcx_lvl, sizeof(mmcx_lvl));
	(void)PE_parse_boot_argn("cam_probe_bcm", &vote_bcm, sizeof(vote_bcm));

	/* 1) RPMh XO + MMCX + MMSS NOC BCMs */
	bool xo_ok = hakios_rpmh_write("xo.lvl", 3u);
	bool mmcx_ok = hakios_rpmh_level("mmcx.lvl", mmcx_lvl);
	st->mmcx_voted = mmcx_ok;
	say("s3b: RPMh xo.lvl(3)=%s mmcx.lvl(%u)=%s\n",
	    xo_ok ? "ok" : "FAIL", mmcx_lvl, mmcx_ok ? "ok" : "FAIL");
	if (!xo_ok || !mmcx_ok) {
		s3b_err = 1u;
		goto fail;
	}
	if (vote_bcm != 0) {
		uint32_t mm1_on = (1u << 30) | (1u << 29) | (1u << 14) | 1u;
		uint32_t mm0_bw = (1u << 30) | (1u << 29) | (S3_BCM_MM0_LIVE_IB << 14) | S3_BCM_MM0_LIVE_IB;
		bool mm1_ok = hakios_rpmh_write("MM1", mm1_on);
		bool mm0_ok = hakios_rpmh_write("MM0", mm0_bw);
		st->mm1_voted = mm1_ok;
		say("s3b: RPMh BCM MM1(%#x)=%s MM0(%#x)=%s\n",
		    mm1_on, mm1_ok ? "ok" : "FAIL", mm0_bw, mm0_ok ? "ok" : "FAIL");
	}

	/* 2) Shared GCC camera + titan_top_gdsc + CAMCC PLL0 + common top/CAMNOC RCGs/CBCRs */
	if (!hakios_camcc_top_get(&s2_gcc_va, &s2_camcc_va)) {
		s3b_err = 5u;
		goto fail;
	}
	st->camcc_top_held = true;

	/* 3) Private GCC cambist_mclk_ahb (0xa0004) + CAMBISTMCLKCC Rivian ELU PLL0 @ 960 MHz */
	st->mclk_gcc_orig = rd(s2_gcc_va + 0xa0004u);
	st->mclk_gcc_changed = true;
	if (!camcc_cbcr_enable_one(s2_gcc_va, 0xa0004u, false, true, "gcc_cambist_mclk_ahb")) {
		say("s3b: aborting on cold GCC gcc_cambist_mclk_ahb (0xa0004)\n");
		s3b_err = 3u;
		goto fail;
	}
	if (s2_mclkcc_va == 0) {
		s2_mclkcc_va = ml_io_map(MCLKCC_PHYS, PROBE_MCLKCC_SIZE);
	}
	if (s2_mclkcc_va == 0) {
		say("s3b: CAMBISTMCLKCC map failed\n");
		s3b_err = 6u;
		goto fail;
	}
	st->sleep_orig = rd(s2_mclkcc_va + 0x40f8);
	st->ctl4100_orig = rd(s2_mclkcc_va + 0x4100);
	st->ctl410c_orig = rd(s2_mclkcc_va + 0x410c);
	wr(s2_mclkcc_va + 0x40f8, st->sleep_orig | 1u);
	wr(s2_mclkcc_va + 0x4100, st->ctl4100_orig | 0xfu);
	wr(s2_mclkcc_va + 0x410c, st->ctl410c_orig | 0x3u);
	st->mclkcc_ctl_changed = true;
	us(50);

	if (stage2_pll0_up(s2_mclkcc_va)) {
		st->mclk_pll0_on = true;
		st->use_24mhz = true;
		s2_pll0_enabled = true;
		s2_pll0_locked = 1u;
		s2_mclk_khz = 24000u;
	} else {
		st->use_24mhz = false;
		s2_mclk_khz = 19200u;
		say("s3b: MCLKCC PLL0 failed; falling back to 19.2 MHz TCXO\n");
	}

	/* 4) Live-private 4 RCG2s + 8 CBCRs (incl. CSIPHY{0..3} & IFE-Lite0) */
	for (unsigned i = 0; i < (sizeof(st->rcgs) / sizeof(st->rcgs[0])); i++) {
		st->rcgs[i].changed = true;
		if (!camcc_rcg_set_one(s2_camcc_va, st->rcgs[i].cmd_off, st->rcgs[i].cfg_val, st->rcgs[i].name)) {
			s3b_err = 8u;
			goto fail;
		}
	}
	for (unsigned i = 0; i < (sizeof(st->camcc) / sizeof(st->camcc[0])); i++) {
		st->camcc[i].changed = true;
		if (!camcc_cbcr_enable_one(s2_camcc_va, st->camcc[i].off, st->camcc[i].halt_skip,
		    st->camcc[i].clear_hwcg, st->camcc[i].name)) {
			s3b_err = 9u;
			goto fail;
		}
	}
	/* Transient NRT/SF ref around TrustZone CAM_QOS_UPDATE_TYPE_STATIC so TZ NRT QoS writes succeed cleanly */
	{
		bool nrt_held = hakios_camcc_nrt_get();
		s3_camnoc_rt1_qos_up();
		if (nrt_held) {
			hakios_camcc_nrt_put();
		}
	}
	say("s3b: CAMCC clocks ON (shared top + 4 private RCGs + 8/8 CBCRs incl. csi%uphytimer/csiphy%u, CAMNOC RT1 QoS)\n",
	    phy_idx, phy_idx);
	return true;

fail:
	s3b_clocks_down(st);
	return false;
}

static bool
s3b_clocks_up(struct s3b_clk_state *st)
{
	return s3b_clocks_up_phy(st, 0u);
}

static bool
s3b_csiphy0_up(uint32_t settle_cnt)
{
	if (s3b_csiphy0_va == 0) {
		s3b_csiphy0_va = ml_io_map(S3B_CSIPHY0_PHYS, S3B_CSIPHY0_SIZE);
	}
	if (s3b_csiphy0_va == 0) {
		say("s3b: CSIPHY0 MMIO map failed\n");
		return false;
	}

	/* 1) Enter CSIPHY reset (cam_csiphy_reset: 0x1000=0x01, 1us) */
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL0, 0x01u);
	us(10);

	/* 2) Poll REFGEN_STATUS (0x1184) BIT(7) == 1 (500us step, 10ms timeout) */
	uint32_t refgen = 0u;
	bool refgen_ok = false;
	for (unsigned t = 0; t < 20u; t++) {
		refgen = rd(s3b_csiphy0_va + S3B_CSIPHY_REFGEN_STATUS);
		if ((refgen & (1u << 7)) != 0u) {
			refgen_ok = true;
			break;
		}
		us(500);
	}
	if (!refgen_ok) {
		say("s3b: CSIPHY0 REFGEN_STATUS (0x1184) TIMEOUT: val=%#x (shared ldog3/ldof1?)\n", refgen);
		return false;
	}

	/* 3) Read CSIPHY0 HW revision via SHOW_REV_ID (CTRL6 BIT(1) -> STATUS12..15) */
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL6, 0x02u);
	s3b_csiphy_ver = (rd(s3b_csiphy0_va + S3B_CSIPHY_CMN_STATUS12) & 0xffu) |
	    ((rd(s3b_csiphy0_va + S3B_CSIPHY_CMN_STATUS12 + 4u) & 0xffu) << 8) |
	    ((rd(s3b_csiphy0_va + S3B_CSIPHY_CMN_STATUS12 + 8u) & 0xffu) << 16) |
	    ((rd(s3b_csiphy0_va + S3B_CSIPHY_CMN_STATUS12 + 12u) & 0xffu) << 24);
	say("s3b: CSIPHY0 refgen=%#x hw_ver=%#08x settle_cnt=%u (lane_en=0x81)\n",
	    refgen, s3b_csiphy_ver, settle_cnt);

	/* 4) Lane enable: 1-lane D-PHY (LN0 BIT(0) | CLK BIT(7) = 0x81) */
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL5, 0x81u);

	/* 5) Common registers (2PH D-PHY, cam_csiphy_2_3_0_hwreg.h L31-37) */
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL33, 0x00u);
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL35, 0x00u);
	us(10);
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL7, 0x7au);
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL6, 0x01u);

	/* 6) 2PH v2.3.0 lane table (skip S3B_PHY_SKEW per Linux camss/phy so 0x0094=0x07 stays intact) */
	for (unsigned i = 0; i < (sizeof(s3b_csiphy_2ph_230) / sizeof(s3b_csiphy_2ph_230[0])); i++) {
		const struct s3b_phy_reg *r = &s3b_csiphy_2ph_230[i];
		uint32_t v;
		if (r->type == S3B_PHY_SKEW) {
			continue;
		}
		v = (r->type == S3B_PHY_SETTLE) ? (settle_cnt & 0xffu) : (uint32_t)r->val;
		wr(s3b_csiphy0_va + (vm_offset_t)r->off, v);
		if (r->delay_us > 0u) {
			us(r->delay_us);
		}
	}

	/* 7) IRQ masks (cam_csiphy_2_3_0_hwreg.h L49-61) */
	for (unsigned i = 0; i < (sizeof(s3b_csiphy_irq_230) / sizeof(s3b_csiphy_irq_230[0])); i++) {
		wr(s3b_csiphy0_va + (vm_offset_t)s3b_csiphy_irq_230[i].off, s3b_csiphy_irq_230[i].val);
		if (s3b_csiphy_irq_230[i].delay_us > 0u) {
			us(s3b_csiphy_irq_230[i].delay_us);
		}
	}

	/* 8) Release from reset (2PH mission mode: 0x1000 = 0x02, cam_csiphy_2_3_0_hwreg.h L44) */
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL0, 0x02u);
	us(100);
	__atomic_store_n(&s3b_csiphy0_active, 1u, __ATOMIC_RELEASE);
	return true;
}

static void
s3b_csiphy0_down(void)
{
	if (__atomic_load_n(&s3b_csiphy0_active, __ATOMIC_ACQUIRE) == 0u || s3b_csiphy0_va == 0) {
		return;
	}
	/* Reverse of cam_csiphy_core.c CAM_STOP_PHYDEV: common=0 -> lane_en=0 -> reset=1 */
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL33, 0x00u);
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL35, 0x00u);
	us(10);
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL7, 0x00u);
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL6, 0x00u);
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL5, 0x00u);
	wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL0, 0x01u);
	us(10);
	__atomic_store_n(&s3b_csiphy0_active, 0u, __ATOMIC_RELEASE);
}

static uint64_t
s3b_isqrt64(uint64_t x)
{
	uint64_t res = 0u;
	uint64_t bit = 1ULL << 62;

	while (bit > x) {
		bit >>= 2;
	}
	while (bit != 0u) {
		if (x >= res + bit) {
			x -= res + bit;
			res = (res >> 1) + bit;
		} else {
			res >>= 1;
		}
		bit >>= 2;
	}
	return res;
}

struct s3b_frame_stats {
	uint32_t min_px;
	uint32_t max_px;
	uint32_t mean_x100;
	uint32_t std_x100;
	uint32_t nz_pct;
	uint32_t chg_bytes;
	uint32_t fnv;
	uint32_t bars;
	uint32_t edges;
	uint32_t bar_avg[8];
};

static void
s3b_analyze_raw10(const uint8_t *buf, uint32_t width, uint32_t height, uint32_t stride,
    uint32_t frame_bytes, struct s3b_frame_stats *out)
{
	uint32_t nz = 0u, chg = 0u, fnv = 2166136261u;
	uint32_t min_px = 1023u, max_px = 0u;
	uint64_t sum = 0u, sum_sq = 0u, n_px = 0u;

	memset(out, 0, sizeof(*out));
	for (uint32_t i = 0; i < frame_bytes; i++) {
		uint8_t b = buf[i];
		if (b != 0u) {
			nz++;
		}
		if (b != 0x5au) {
			chg++;
		}
		fnv ^= (uint32_t)b;
		fnv *= 16777619u;
	}

	uint32_t groups = width / 4u;
	uint64_t zone_sum[8] = { 0 };
	uint32_t zone_cnt[8] = { 0 };
	uint32_t zone_w = width / 8u;
	uint32_t mid_y0 = height / 4u;
	uint32_t mid_y1 = (height * 3u) / 4u;

	for (uint32_t y = 0; y < height; y++) {
		const uint8_t *row = buf + (size_t)y * stride;
		bool in_mid = (y >= mid_y0 && y < mid_y1 && (y & 7u) == 0u);
		for (uint32_t g = 0; g < groups; g++) {
			const uint8_t *p = row + g * 5u;
			uint8_t lsb = p[4];
			uint32_t px[4];
			px[0] = ((uint32_t)p[0] << 2) | (lsb & 3u);
			px[1] = ((uint32_t)p[1] << 2) | ((lsb >> 2) & 3u);
			px[2] = ((uint32_t)p[2] << 2) | ((lsb >> 4) & 3u);
			px[3] = ((uint32_t)p[3] << 2) | ((lsb >> 6) & 3u);
			for (unsigned k = 0; k < 4u; k++) {
				uint32_t v = px[k];
				if (v < min_px) {
					min_px = v;
				}
				if (v > max_px) {
					max_px = v;
				}
				sum += (uint64_t)v;
				sum_sq += (uint64_t)v * (uint64_t)v;
				n_px++;
				if (in_mid && zone_w > 0u) {
					uint32_t x = g * 4u + k;
					uint32_t z = x / zone_w;
					if (z < 8u) {
						zone_sum[z] += (uint64_t)v;
						zone_cnt[z]++;
					}
				}
			}
		}
	}

	uint32_t mean_x100 = n_px > 0u ? (uint32_t)((sum * 100ULL) / n_px) : 0u;
	uint64_t ex2_x10000 = n_px > 0u ? ((sum_sq * 10000ULL) / n_px) : 0u;
	uint64_t mean_sq = (uint64_t)mean_x100 * (uint64_t)mean_x100;
	uint64_t var_x10000 = ex2_x10000 > mean_sq ? (ex2_x10000 - mean_sq) : 0ULL;

	uint32_t edges = 0u, distinct = 0u;
	uint32_t seen[8] = { 0 };
	for (unsigned z = 0; z < 8u; z++) {
		out->bar_avg[z] = zone_cnt[z] > 0u ? (uint32_t)(zone_sum[z] / zone_cnt[z]) : 0u;
		if (z > 0u) {
			int32_t diff = (int32_t)out->bar_avg[z] - (int32_t)out->bar_avg[z - 1u];
			if (diff < 0) {
				diff = -diff;
			}
			if (diff >= 40) {
				edges++;
			}
		}
		bool dup = false;
		for (unsigned j = 0; j < distinct; j++) {
			int32_t diff = (int32_t)out->bar_avg[z] - (int32_t)seen[j];
			if (diff < 0) {
				diff = -diff;
			}
			if (diff < 32) {
				dup = true;
				break;
			}
		}
		if (!dup && distinct < 8u) {
			seen[distinct++] = out->bar_avg[z];
		}
	}

	out->min_px = n_px > 0u ? min_px : 0u;
	out->max_px = max_px;
	out->mean_x100 = mean_x100;
	out->std_x100 = (uint32_t)s3b_isqrt64(var_x10000);
	out->nz_pct = frame_bytes > 0u ? (uint32_t)(((uint64_t)nz * 100ULL) / frame_bytes) : 0u;
	out->chg_bytes = chg;
	out->fnv = fnv;
	out->bars = distinct;
	out->edges = edges;
}

static uint32_t
s3b_capture_frames_ex(uint64_t pa0, uint64_t pa1, uint32_t target, uint32_t timeout_ms,
    uint32_t *cur_slot_io, uint32_t *last_slot_out, uint32_t *sof_out, uint32_t *eof_out,
    uint32_t *rup_out, uint32_t *top_out, uint32_t *rx_out, uint32_t *rdi_out, bool allow_rearm)
{
	uint32_t done = 0u;
	uint32_t cur = *cur_slot_io;
	uint32_t last = cur;
	uint32_t sof = 0u, eof = 0u, rup = 0u;
	uint32_t acc_top = 0u, acc_rx = 0u, acc_rdi = 0u;
	bool rearmed = false;
	unsigned max_steps = timeout_ms * 2u; /* 500 us step */

	for (unsigned step = 0; step < max_steps; step++) {
		if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
			break;
		}
		uint32_t buf_irq = rd(s3_csid_va + S3_CSID_BUF_DONE_IRQ_STATUS);
		uint32_t top_irq = rd(s3_csid_va + S3_CSID_TOP_IRQ_STATUS);
		uint32_t rdi_irq = rd(s3_csid_va + S3_CSID_RDI0_IRQ_STATUS);
		uint32_t rx_irq = rd(s3_csid_va + S3_CSID_CSI2_RX_IRQ_STATUS);

		acc_top |= top_irq;
		acc_rx |= rx_irq;
		if (rdi_irq != 0u) {
			acc_rdi |= rdi_irq;
			if ((rdi_irq & S3_CSID_RDI0_IRQ_SOF) != 0u) {
				sof++;
			}
			if ((rdi_irq & S3_CSID_RDI0_IRQ_EOF) != 0u) {
				eof++;
			}
			if ((rdi_irq & S3_CSID_RDI0_IRQ_RUP_DONE) != 0u) {
				rup++;
			}
		}

		if ((buf_irq & S3_CSID_BUF_DONE_RDI0) != 0u) {
			wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, buf_irq);
			if (top_irq != 0u) {
				wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, top_irq);
			}
			if (rdi_irq != 0u) {
				wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, rdi_irq);
			}
			if (rx_irq != 0u) {
				wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, rx_irq);
			}
			wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);

			done++;
			last = cur;
			/* Always redirect WM0 to the OTHER slot immediately so a trailing frame never tears `last` */
			cur ^= 1u;
			uint64_t next_pa = (cur == 0u) ? pa0 : pa1;
			wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_ADDR, (uint32_t)(next_pa >> 8));
			wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD, S3_CSID_LITE_AUP_RDI0);
			if (done >= target) {
				break;
			}
		} else if (rdi_irq != 0u || rx_irq != 0u || top_irq != 0u) {
			if (top_irq != 0u) {
				wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, top_irq);
			}
			if (rdi_irq != 0u) {
				wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, rdi_irq);
			}
			if (rx_irq != 0u) {
				wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, rx_irq);
			}
			wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);
			if (allow_rearm && !rearmed && done == 0u && sof >= 2u) {
				uint64_t cur_pa = (cur == 0u) ? pa0 : pa1;
				wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_ADDR, (uint32_t)(cur_pa >> 8));
				wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD, S3_CSID_LITE_AUP_RDI0);
				rearmed = true;
				say("s3b2: safety AUP_RDI0 re-arm at sof=%u eof=%u rup=%u\n", sof, eof, rup);
			}
		}
		us(500);
	}

	*cur_slot_io = cur;
	*last_slot_out = last;
	*sof_out = sof;
	*eof_out = eof;
	*rup_out = rup;
	*top_out = acc_top;
	*rx_out = acc_rx;
	*rdi_out = acc_rdi;
	return done;
}

static uint32_t
s3b_capture_frames(uint64_t pa0, uint64_t pa1, uint32_t target, uint32_t timeout_ms,
    uint32_t *cur_slot_io, uint32_t *last_slot_out, uint32_t *sof_out, uint32_t *eof_out,
    uint32_t *rup_out, uint32_t *top_out, uint32_t *rx_out, uint32_t *rdi_out)
{
	return s3b_capture_frames_ex(pa0, pa1, target, timeout_ms, cur_slot_io, last_slot_out,
	    sof_out, eof_out, rup_out, top_out, rx_out, rdi_out, false);
}

static bool
s3b_ov02f10_stream(const struct s2_bus *bus, bool on)
{
	return s2_i2c_write(bus, NX_S3_I2C_ADDR7, 0xfdu, 1u, 0x03u) &&
	    s2_i2c_write(bus, NX_S3_I2C_ADDR7, 0xc2u, 1u, on ? 0x01u : 0x00u);
}

static bool
s3b_ov02f10_set_pattern(const struct s2_bus *bus, uint8_t pat_reg, uint8_t pat_val)
{
	/* Match zte_ov02f10_aston.bin testPattern (sid=877: 0xfd=1, 0x0d=1) + 0xfe=2 latch */
	return s2_i2c_write(bus, NX_S3_I2C_ADDR7, 0xfdu, 1u, 0x01u) &&
	    s2_i2c_write(bus, NX_S3_I2C_ADDR7, pat_reg, 1u, pat_val) &&
	    s2_i2c_write(bus, NX_S3_I2C_ADDR7, 0xfeu, 1u, 0x02u);
}

static bool
s3b_ov02f10_set_scene(const struct s2_bus *bus, uint32_t exp_lines, uint32_t gain)
{
	/*
	 * Restore factory initSettings[86] (P1 0x0d=0x44: bit0=0 disables test pattern while
	 * preserving factory bits[6,2]) and apply FillExposureSettings (com.zte.sensor.ov02f10_aston.so):
	 *   0xfd=1, 0x0d=0x44, 0x0e/0x0f=exp, 0x22=gain(0x10..0xf8), 0x9b=0x40(1x dgain), 0xfe=0x02, 0xfd=0
	 */
	if (exp_lines < 8u) {
		exp_lines = 8u;
	}
	if (exp_lines > 1236u) {
		exp_lines = 1236u;
	}
	if (gain < 0x10u) {
		gain = 0x10u;
	}
	if (gain > 0xf8u) {
		gain = 0xf8u;
	}
	return s2_i2c_write(bus, NX_S3_I2C_ADDR7, 0xfdu, 1u, 0x01u) &&
	    s2_i2c_write(bus, NX_S3_I2C_ADDR7, 0x0du, 1u, 0x44u) &&
	    s2_i2c_write(bus, NX_S3_I2C_ADDR7, 0x0eu, 1u, (uint8_t)(exp_lines >> 8)) &&
	    s2_i2c_write(bus, NX_S3_I2C_ADDR7, 0x0fu, 1u, (uint8_t)(exp_lines & 0xffu)) &&
	    s2_i2c_write(bus, NX_S3_I2C_ADDR7, 0x22u, 1u, (uint8_t)gain) &&
	    s2_i2c_write(bus, NX_S3_I2C_ADDR7, 0x9bu, 1u, 0x40u) &&
	    s2_i2c_write(bus, NX_S3_I2C_ADDR7, 0xfeu, 1u, 0x02u) &&
	    s2_i2c_write(bus, NX_S3_I2C_ADDR7, 0xfdu, 1u, 0x00u);
}

static void
nx789j_probe_stage3b_thread(__unused void *arg, __unused wait_result_t wr_unused)
{
	uint32_t wait_s = 40u;
	uint32_t settle_cnt = 30u;  /* SM8750 400 MHz timer: (85 + 6*1.515ns)/2.5ns - 6..10 = 27..31 */
	uint32_t exp_lines = 640u;  /* ~16.7 ms @ 30 fps (half-frame, avoids pitch-black 5-line default) */
	uint32_t gain = 0x40u;      /* 4.0x analog gain (0x10 = 1x, 0xf8 = 15.5x) */
	uint32_t pat_reg = 0x0du;
	uint32_t pat_val = 0x01u;
	const char *dev = hakios_soc_device();

	vm_offset_t dma_va = 0;
	vm_size_t dma_bytes = 0;
	bool clks_ready = false, smmu_ready = false, smmu_existed = false;
	bool vio_on = false, vana_on = false, mclk_on = false, sensor_streaming = false;
	struct s2_saved_pin p_rst = { 0 }, p_mclk = { 0 };
	struct s2_bus bus = { .name = "CCI0-M0", .sda = NX_S3_GPIO_SDA, .scl = NX_S3_GPIO_SCL };
	uint32_t pre_sgfsr = 0u, post_sgfsr = 0u, post_sgfsynr1 = 0u;
	uint32_t pat_ok = 0u, scene_ok = 0u;
	uint32_t scene_slot = 0u;
	bool have_scene = false;
	struct s3b_frame_stats pat_st = { 0 }, scene_st = { 0 };

	__atomic_store_n(&cam_state_code, 1u, __ATOMIC_RELEASE);
	if (!PE_parse_boot_argn("cam_probe_delay", &wait_s, sizeof(wait_s))) {
		(void)PE_parse_boot_argn("dadacam_delay", &wait_s, sizeof(wait_s));
	}
	if (wait_s > 120u) {
		wait_s = 120u;
	}
	(void)PE_parse_boot_argn("cam_probe_settle", &settle_cnt, sizeof(settle_cnt));
	if (settle_cnt < 10u || settle_cnt > 120u) {
		settle_cnt = 30u;
	}
	(void)PE_parse_boot_argn("cam_probe_exp", &exp_lines, sizeof(exp_lines));
	(void)PE_parse_boot_argn("cam_probe_gain", &gain, sizeof(gain));
	(void)PE_parse_boot_argn("cam_probe_pat_reg", &pat_reg, sizeof(pat_reg));
	(void)PE_parse_boot_argn("cam_probe_pat_val", &pat_val, sizeof(pat_val));

	probe_sleep_s_interruptible(wait_s);
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
		__atomic_store_n(&cam_state_code, 4u, __ATOMIC_RELEASE);
		thread_terminate(current_thread());
		return;
	}

	uint32_t slot_stride = (S3B_OV02F10_FRAME_BYTES + 4095u) & ~4095u;
	dma_bytes = round_page((vm_size_t)slot_stride * 2u);

	say("=== NX789J SM8750 Camera Stage 3B-1 OV02F10 start (dev=%s, delay=%us, 1600x1200 RAW10, settle=%u, exp=%u, gain=%#x) ===\n",
	    dev != NULL ? dev : "unknown", wait_s, settle_cnt, exp_lines, gain);

	/* 1) Allocate dual ping-pong contiguous DMA pool (freed immediately after export copy) */
	if (kmem_alloc_contig(kernel_map, &dma_va, dma_bytes, PAGE_MASK, 0, 0,
	    KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
		say("s3b: kmem_alloc_contig(%zu B) FAILED\n", (size_t)dma_bytes);
		s3b_err = 10u;
		goto out;
	}
	uint64_t pa0 = kvtophys(dma_va);
	uint64_t pa1 = kvtophys(dma_va + slot_stride);
	if (pa0 == 0 || pa1 == 0 || (pa0 & 0xffULL) != 0 || (pa1 & 0xffULL) != 0 ||
	    (pa0 >> 40) != 0 || (pa1 >> 40) != 0) {
		say("s3b: invalid DMA PA pa0=%#llx pa1=%#llx\n",
		    (unsigned long long)pa0, (unsigned long long)pa1);
		s3b_err = 11u;
		goto out;
	}
	memset((void *)dma_va, 0x5a, dma_bytes);
	s3_cache_civac(dma_va, dma_bytes);
	say("s3b: DMA pool ready: pa0=%#llx pa1=%#llx (%zu KiB, poisoned 0x5a)\n",
	    (unsigned long long)pa0, (unsigned long long)pa1, (size_t)(dma_bytes >> 10));

	/* 2) Bring up combined CAMBISTMCLKCC + CAMCC (incl. CSIPHY0) clocks */
	__atomic_store_n(&s3b_hw_active, 1u, __ATOMIC_RELEASE);
	if (!s3b_clocks_up(&s3b_clk_ctx)) {
		goto out;
	}
	clks_ready = true;
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
		goto out;
	}

	/* 3) Power up rear macro OV02F10 (strict zte_ov02f10_aston.bin pwrup sequence) */
	if (!s2_pin_save(&p_rst, NX_S3_GPIO_RESET) || !s2_pin_save(&p_mclk, NX_S3_GPIO_MCLK)) {
		s3b_err = 12u;
		goto out;
	}
	s2_rst3_va = p_rst.va;
	s2_rst3_orig_cfg = p_rst.cfg;

	s2_pin_out(&p_rst, false);
	__atomic_store_n(&s2_rst3_active, 1u, __ATOMIC_RELEASE);
	us(3000);
	vio_on = hakios_rpmh_regulator("ldom5", 1800u, true, 0u);
	if (!vio_on) {
		say("s3b: ov02f10 ldom5 (1800 mV) NOT VOTED\n");
		s3b_err = 13u;
		goto out;
	}
	us(3000);
	vana_on = hakios_rpmh_regulator("ldom6", 2800u, true, 0u);
	if (!vana_on) {
		say("s3b: ov02f10 ldom6 (2800 mV) NOT VOTED\n");
		s3b_err = 14u;
		goto out;
	}
	us(10000);
	s2_pin_out(&p_rst, true);
	us(10000);
	mclk_on = stage2_mclk_on(0u, S2_MCLK0_RCG, S2_MCLK0_CBCR, &p_mclk,
	    s3b_clk_ctx.use_24mhz, &s2_s3_mclk_ones);
	us(5000);

	/* 4) Verify OV02F10 Chip ID (0x02 == 0x56), then program 147 init + mode0 (keep streamOff / LP-11) */
	if (!s2_bus_take(&bus, &s2_s3_bus_idle)) {
		s3b_err = 15u;
		goto out;
	}
	uint16_t cid = 0u;
	if (!s2_i2c_read(&bus, NX_S3_I2C_ADDR7, NX_S3_ID_REG, 1u, &cid, 1u) || cid != NX_S3_ID_EXPECTED) {
		say("s3b: OV02F10 Chip ID mismatch/fail: got=%#04x exp=0x56 (mclk_ok=%u)\n",
		    cid, mclk_on ? 1u : 0u);
		s3b_err = 16u;
		goto out;
	}
	s2_s3_id = cid;
	s2_s3_ok = 1u;
	for (unsigned i = 0; i < (sizeof(s3b_ov02f10_init) / sizeof(s3b_ov02f10_init[0])); i++) {
		if (!s2_i2c_write(&bus, NX_S3_I2C_ADDR7, s3b_ov02f10_init[i].reg, 1u, s3b_ov02f10_init[i].val)) {
			say("s3b: OV02F10 init write failed at idx=%u\n", i);
			s3b_err = 17u;
			goto out;
		}
		if (s3b_ov02f10_init[i].delay_us > 0u) {
			us(s3b_ov02f10_init[i].delay_us);
		}
	}
	/* mode0 (sid=48: 0xfb=0x01) + ensure streamOff (0xfd=3, 0xc2=0) so MIPI stays in LP-11 */
	if (!s2_i2c_write(&bus, NX_S3_I2C_ADDR7, 0xfbu, 1u, 0x01u) || !s3b_ov02f10_stream(&bus, false)) {
		s3b_err = 18u;
		goto out;
	}
	say("s3b: OV02F10 id=0x%02x init(147)+mode0 OK, held in streamOff (LP-11)\n", cid);

	/* 5) Configure SMMU SID=0x1c00 bypass + map CSID-Lite0 / VFE-Lite0 */
	if (!s3_smmu_bypass_up(&smmu_existed, &pre_sgfsr)) {
		s3b_err = 19u;
		goto out;
	}
	smmu_ready = true;

	if (s3_csid_va == 0) {
		s3_csid_va = ml_io_map(S3_CSID_LITE0_PHYS, S3_CSID_LITE0_SIZE);
	}
	if (s3_vfe_va == 0) {
		s3_vfe_va = ml_io_map(S3_VFE_LITE0_PHYS, S3_VFE_LITE0_SIZE);
	}
	if (s3_csid_va == 0 || s3_vfe_va == 0) {
		s3b_err = 20u;
		goto out;
	}
	s3a_csidver = rd(s3_csid_va + S3_CSID_HW_VERSION);
	s3a_vfever = rd(s3_vfe_va + S3_VFE_HW_VERSION);

	/* 6) Reset CSID-Lite 0 */
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);
	wr(s3_csid_va + S3_CSID_TOP_IRQ_MASK, S3_CSID_TOP_RST_DONE | S3_CSID_TOP_BUF_DONE | S3_CSID_TOP_RDI0_IRQ | S3_CSID_TOP_RX_IRQ);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_MASK, S3_CSID_BUF_DONE_RDI0);
	wr(s3_csid_va + S3_CSID_RST_CFG, (1u << 4) | 1u);
	wr(s3_csid_va + S3_CSID_RST_CMD, (1u << 0) | (1u << 2));
	bool rst_ok = false;
	for (unsigned i = 0; i < 1000u; i++) {
		if ((rd(s3_csid_va + S3_CSID_TOP_IRQ_STATUS) & S3_CSID_TOP_RST_DONE) != 0u) {
			rst_ok = true;
			break;
		}
		us(100);
	}
	if (!rst_ok) {
		say("s3b: CSID-Lite 0 reset TIMEOUT\n");
		s3b_err = 21u;
		goto out;
	}
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, S3_CSID_TOP_RST_DONE);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);

	/* 7) Configure VFE-Lite 0 WM0 (1600x1200 RAW10 = 2,400,000 B) + CSID-Lite 0 external CSIPHY0 */
	wr(s3_vfe_va + S3_VFE_BUS_WM_CGC_OVERRIDE, 0x07ffffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM_TEST_BUS_CTRL, 0u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_ADDR, (uint32_t)(pa0 >> 8));
	wr(s3_vfe_va + S3_VFE_BUS_WM0_FRAME_INCR, S3B_OV02F10_FRAME_BYTES >> 8);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_CFG_0, 0xffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_CFG_2, 0xffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_PACKER_CFG, 0u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IRQ_SUB_PERIOD, 0u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IRQ_SUB_PATTERN, 1u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_MMU_PREF_CFG, 1u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_MMU_PREF_MAX, 0xffffffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_CFG, S3_VFE_WM_CFG_EN | S3_VFE_WM_CFG_FRAME_MODE);

	wr(s3_csid_va + S3_CSID_CSI2_RX_CFG0, S3B_CSID_RX_CFG0_CSIPHY0_1LN);
	wr(s3_csid_va + S3_CSID_CSI2_RX_CFG1, 1u | (1u << 6)); /* ECC_CORRECTION_EN | MISR_EN */

	uint32_t rdi0_cfg0 = (1u << 5) | (1u << 6) | (1u << 8) |
	    (0xfu << 12) | (0x2bu << 16) | (0u << 22) | (0u << 27);
	wr(s3_csid_va + S3_CSID_RDI0_CFG0, rdi0_cfg0);
	wr(s3_csid_va + S3_CSID_RDI0_CFG1, 1u << 15);
	wr(s3_csid_va + S3_CSID_RDI0_CTRL, 0u);
	wr(s3_csid_va + S3_CSID_RDI0_CFG0, rdi0_cfg0 | (1u << 31));

	wr(s3_csid_va + S3_CSID_TOP_IRQ_MASK, S3_CSID_TOP_RST_DONE | S3_CSID_TOP_BUF_DONE | S3_CSID_TOP_RDI0_IRQ | S3_CSID_TOP_RX_IRQ);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_MASK, S3_CSID_BUF_DONE_RDI0);
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_MASK, 0x0fffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_MASK, 0x3fffffffu);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);

	wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD, S3_CSID_LITE_RUP_RDI0 | S3_CSID_LITE_AUP_RDI0);
	wr(s3_csid_va + S3_CSID_RDI0_CTRL, 1u);
	__atomic_store_n(&s3_streaming, 1u, __ATOMIC_RELEASE);

	/* 8) Bring up CSIPHY0 (1-lane D-PHY v2.3.0) while sensor sits cleanly in LP-11 */
	if (!s3b_csiphy0_up(settle_cnt)) {
		s3b_err = 22u;
		goto out;
	}

	/* 9) Phase A: OV02F10 test pattern (0xfd=1, 0x0d=1 -> streamOn -> capture >=2 frames -> streamOff) */
	uint32_t cur_slot = 0u, pat_slot = 0u;
	uint32_t sof = 0u, eof = 0u, rup = 0u, top_i = 0u, rx_i = 0u, rdi_i = 0u;
	if (!s3b_ov02f10_set_pattern(&bus, (uint8_t)pat_reg, (uint8_t)pat_val) ||
	    !s3b_ov02f10_stream(&bus, true)) {
		s3b_err = 23u;
		goto out;
	}
	sensor_streaming = true;

	s3b_pat_frames = s3b_capture_frames(pa0, pa1, 2u, 2000u, &cur_slot, &pat_slot,
	    &sof, &eof, &rup, &top_i, &rx_i, &rdi_i);
	(void)s3b_ov02f10_stream(&bus, false);
	sensor_streaming = false;
	/* Wait >1 frame (40 ms) so any in-flight MIPI frame finishes cleanly before touching DMA pool */
	us(40000);

	uint32_t pat_pkts = rd(s3_csid_va + S3_CSID_CSI2_RX_TOTAL_PKTS);
	uint32_t pat_ecc = rd(s3_csid_va + S3_CSID_CSI2_RX_STATS_ECC);
	uint32_t pat_crc = rd(s3_csid_va + S3_CSID_CSI2_RX_TOTAL_CRC_ERR);
	uint32_t pat_misr0 = rd(s3_csid_va + S3_CSID_CSI2_RX_LANE0_MISR);
	uint32_t pat_phy0 = rd(s3b_csiphy0_va + S3B_CSIPHY_2PH_STATUS0);
	uint32_t pat_sgfsr = rd(s3_smmu_va + S3_SMMU_SGFSR);
	uint32_t pat_sf = (pat_sgfsr != 0u && pat_sgfsr != pre_sgfsr) ? pat_sgfsr : 0u;

	say("s3b[pat]: frames=%u/2 slot=%u sof=%u eof=%u rup=%u pkts=%u ecc=%u crc=%u rx_irq=%#x rdi_irq=%#x misr0=%#x phy0=%#x sf=%#x\n",
	    s3b_pat_frames, pat_slot, sof, eof, rup, pat_pkts, pat_ecc, pat_crc,
	    rx_i, rdi_i, pat_misr0, pat_phy0, pat_sf);

	if (s3b_pat_frames >= 2u) {
		vm_offset_t pva = dma_va + (vm_offset_t)pat_slot * slot_stride;
		s3_cache_civac(pva, S3B_OV02F10_FRAME_BYTES);
		s3b_analyze_raw10((const uint8_t *)pva, S3B_OV02F10_WIDTH, S3B_OV02F10_HEIGHT,
		    S3B_OV02F10_STRIDE, S3B_OV02F10_FRAME_BYTES, &pat_st);
		pat_ok = (pat_ecc == 0u && pat_crc == 0u && pat_sf == 0u &&
		    pat_st.nz_pct > 0u && pat_st.chg_bytes >= (S3B_OV02F10_FRAME_BYTES * 9u) / 10u) ? 1u : 0u;
		say("s3b[pat]: px min=%u max=%u mean=%u.%02u std=%u.%02u nz=%u%% chg=%u bars=%u edges=%u fnv=0x%08x ok=%u\n",
		    pat_st.min_px, pat_st.max_px, pat_st.mean_x100 / 100u, pat_st.mean_x100 % 100u,
		    pat_st.std_x100 / 100u, pat_st.std_x100 % 100u, pat_st.nz_pct, pat_st.chg_bytes,
		    pat_st.bars, pat_st.edges, pat_st.fnv, pat_ok);
		say("s3b[pat]: bar_avg[0..7]=%u,%u,%u,%u,%u,%u,%u,%u\n",
		    pat_st.bar_avg[0], pat_st.bar_avg[1], pat_st.bar_avg[2], pat_st.bar_avg[3],
		    pat_st.bar_avg[4], pat_st.bar_avg[5], pat_st.bar_avg[6], pat_st.bar_avg[7]);
	} else {
		say("s3b[pat]: NO FRAMES (phy_cmn0=%#x camif=%#x/%#x)\n",
		    rd(s3b_csiphy0_va + S3B_CSIPHY_CMN_STATUS0),
		    rd(s3_csid_va + S3_CSID_RDI0_DEBUG_CAMIF0),
		    rd(s3_csid_va + S3_CSID_RDI0_DEBUG_CAMIF1));
	}

	/* 10) Phase B: Re-poison DMA pool, switch in-place to real optical scene (exp/gain), capture >=4 frames */
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
		goto out;
	}
	memset((void *)dma_va, 0x5a, dma_bytes);
	s3_cache_civac(dma_va, dma_bytes);

	cur_slot = 0u;
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_ADDR, (uint32_t)(pa0 >> 8));
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);
	wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD, S3_CSID_LITE_AUP_RDI0);

	if (!s3b_ov02f10_set_scene(&bus, exp_lines, gain) ||
	    !s3b_ov02f10_stream(&bus, true)) {
		s3b_err = 24u;
		goto out;
	}
	sensor_streaming = true;

	/* Capture 4 frames (frames 1..3 settle shadow exposure latch; frame 4 kept as final scene) */
	s3b_scene_frames = s3b_capture_frames(pa0, pa1, 4u, 2500u, &cur_slot, &scene_slot,
	    &sof, &eof, &rup, &top_i, &rx_i, &rdi_i);
	(void)s3b_ov02f10_stream(&bus, false);
	sensor_streaming = false;
	us(40000);

	uint32_t sc_pkts = rd(s3_csid_va + S3_CSID_CSI2_RX_TOTAL_PKTS);
	uint32_t sc_ecc = rd(s3_csid_va + S3_CSID_CSI2_RX_STATS_ECC);
	uint32_t sc_crc = rd(s3_csid_va + S3_CSID_CSI2_RX_TOTAL_CRC_ERR);
	uint32_t sc_misr0 = rd(s3_csid_va + S3_CSID_CSI2_RX_LANE0_MISR);
	uint32_t sc_phy0 = rd(s3b_csiphy0_va + S3B_CSIPHY_2PH_STATUS0);

	/* 11) Strict reverse teardown BEFORE analyzing/publishing so hardware & rails are idle */
	s3_pipeline_stop();
	s3b_csiphy0_down();

	post_sgfsr = rd(s3_smmu_va + S3_SMMU_SGFSR);
	post_sgfsynr1 = rd(s3_smmu_va + S3_SMMU_SGFSYNR1);
	uint32_t cam_smmu_fault = (post_sgfsr != 0u && post_sgfsr != pre_sgfsr &&
	    (post_sgfsynr1 & 0x7fffu) == S3_CAM_IFE_SID) ? post_sgfsr : 0u;
	s3a_smmu_fault = cam_smmu_fault;

	s3_smmu_bypass_down(smmu_existed);
	smmu_ready = false;

	s2_bus_give_back(&bus);
	stage2_mclk_off(S2_MCLK0_RCG, S2_MCLK0_CBCR, &p_mclk);
	mclk_on = false;
	us(1000);
	if (p_rst.saved) {
		s2_pin_out(&p_rst, false);
		us(1000);
	}
	if (vio_on) {
		(void)hakios_rpmh_regulator("ldom5", 0u, false, 0u);
		vio_on = false;
		us(1000);
	}
	if (vana_on) {
		(void)hakios_rpmh_regulator("ldom6", 0u, false, 0u);
		vana_on = false;
		us(1000);
	}
	s2_pin_restore(&p_rst);
	__atomic_store_n(&s2_rst3_active, 0u, __ATOMIC_RELEASE);

	s3b_clocks_down(&s3b_clk_ctx);
	clks_ready = false;
	__atomic_store_n(&s3b_hw_active, 0u, __ATOMIC_RELEASE);

	say("s3b[scene]: frames=%u/4 slot=%u sof=%u eof=%u rup=%u pkts=%u ecc=%u crc=%u rx_irq=%#x rdi_irq=%#x misr0=%#x phy0=%#x sgfsr=%#x(synr1=%#x)\n",
	    s3b_scene_frames, scene_slot, sof, eof, rup, sc_pkts, sc_ecc, sc_crc,
	    rx_i, rdi_i, sc_misr0, sc_phy0, cam_smmu_fault, post_sgfsynr1);

	/* 12) Validate settled scene frame, export to /dev/redwood-camera, immediately free DMA pool */
	if (s3b_scene_frames >= 3u) {
		vm_offset_t sva = dma_va + (vm_offset_t)scene_slot * slot_stride;
		s3_cache_civac(sva, S3B_OV02F10_FRAME_BYTES);
		s3b_analyze_raw10((const uint8_t *)sva, S3B_OV02F10_WIDTH, S3B_OV02F10_HEIGHT,
		    S3B_OV02F10_STRIDE, S3B_OV02F10_FRAME_BYTES, &scene_st);
		s3b_fnv = scene_st.fnv;
		scene_ok = (sc_ecc == 0u && sc_crc == 0u && cam_smmu_fault == 0u &&
		    scene_st.nz_pct > 0u && scene_st.chg_bytes >= (S3B_OV02F10_FRAME_BYTES * 9u) / 10u) ? 1u : 0u;
		have_scene = true;

		say("s3b[scene]: px min=%u max=%u mean=%u.%02u std=%u.%02u nz=%u%% chg=%u/%u fnv=0x%08x ok=%u\n",
		    scene_st.min_px, scene_st.max_px, scene_st.mean_x100 / 100u, scene_st.mean_x100 % 100u,
		    scene_st.std_x100 / 100u, scene_st.std_x100 % 100u, scene_st.nz_pct,
		    scene_st.chg_bytes, S3B_OV02F10_FRAME_BYTES, scene_st.fnv, scene_ok);

		struct nx_cam_export_hdr hdr = {
			.magic = { 'R', 'W', 'C', 'F' },
			.version = 1u,
			.width = S3B_OV02F10_WIDTH,
			.height = S3B_OV02F10_HEIGHT,
			.stride = S3B_OV02F10_STRIDE,
			.format = 0x2bu,
			.cfa = S3B_OV02F10_CFA_GBRG,
			.frame_bytes = S3B_OV02F10_FRAME_BYTES,
			.fnv = scene_st.fnv,
			.pat_ok = pat_ok,
			.scene_ok = scene_ok,
			.min_px = scene_st.min_px,
			.max_px = scene_st.max_px,
			.mean_x100 = scene_st.mean_x100,
			.std_x100 = scene_st.std_x100,
			.reserved = 0u,
		};
		if (!nx_camdev_publish(&hdr, (const uint8_t *)sva, S3B_OV02F10_FRAME_BYTES)) {
			s3b_err = 25u;
		}
	} else {
		s3b_err = 26u;
		say("s3b[scene]: insufficient frames (%u/4)\n", s3b_scene_frames);
	}

	s3b_ok = (pat_ok != 0u && scene_ok != 0u && have_scene && s3b_err == 0u) ? 1u : 0u;

out:
	if (sensor_streaming && bus.taken) {
		(void)s3b_ov02f10_stream(&bus, false);
		sensor_streaming = false;
		us(20000);
	}
	if (__atomic_load_n(&s3_streaming, __ATOMIC_ACQUIRE) != 0u) {
		s3_pipeline_stop();
	}
	if (__atomic_load_n(&s3b_csiphy0_active, __ATOMIC_ACQUIRE) != 0u) {
		s3b_csiphy0_down();
	}
	if (smmu_ready) {
		s3_smmu_bypass_down(smmu_existed);
	}
	if (bus.taken) {
		s2_bus_give_back(&bus);
	}
	if (mclk_on) {
		stage2_mclk_off(S2_MCLK0_RCG, S2_MCLK0_CBCR, &p_mclk);
		us(1000);
	} else if (p_mclk.saved) {
		s2_pin_restore(&p_mclk);
	}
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
	if (p_rst.saved) {
		s2_pin_restore(&p_rst);
	}
	__atomic_store_n(&s2_rst3_active, 0u, __ATOMIC_RELEASE);
	if (clks_ready) {
		s3b_clocks_down(&s3b_clk_ctx);
	}
	__atomic_store_n(&s3b_hw_active, 0u, __ATOMIC_RELEASE);
	if (dma_va != 0) {
		kmem_free(kernel_map, dma_va, dma_bytes);
		dma_va = 0;
		say("s3b: DMA pool freed (%zu KiB, dma_held=0)\n", (size_t)(dma_bytes >> 10));
	}
	__atomic_store_n(&cam_state_code,
	    __atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u ? 4u : 2u, __ATOMIC_RELEASE);
	say("=== NX789J SM8750 Camera Stage 3B-1 done: ok=%u pat=%u(ok=%u) scene=%u(ok=%u) fnv=0x%08x err=%u ===\n",
	    s3b_ok, s3b_pat_frames, pat_ok, s3b_scene_frames, scene_ok, s3b_fnv, s3b_err);
	thread_terminate(current_thread());
}

/*
 * ============================================================================
 * Stage 3B-2 (`cam_probe=5`): RedMagic 10 Pro (NX789J, SM8750) Rear 50MP Main Camera
 *   Sensor : OV50E40_ASTON (`cam-sensor0`, Rear Main, CCI0-M1 0x36, MCLK2 24 MHz GPIO91,
 *            RST GPIO3 eGPIO, camera-private PM8010M ldom3 2.8V + ldom5 1.8V + ldom1 1.104V NPM;
 *            NEVER touches OIS ldom7 / GPIO111)
 *   PHY    : CSIPHY2 @ 0x0adad000 (size 0x2000, qcom,csiphy-v2.3.0, 3-trio C-PHY,
 *            lane_en=0x2A, datarate_230_2p8Gsps[36] + csiphy_3ph_v2_3_0_reg[72],
 *            mode 8: 1280x720 RAW10 DT=0x2b stride=1600, 1,152,000 B/frame, VTS extended to ~30 fps)
 *   ISP    : CSID-Lite 0 (`CSI2_RX_CFG0=0x01332102`) -> VFE-Lite 0 RDI0 WM0 -> SMMU bypass -> DDR
 *   Export : Read-only `/dev/redwood-camera` (64B `RWCF` header + 1,152,000B RAW10 scene frame)
 *
 * Shared-rail & silicon guardrails:
 *   - NEVER disable shared rails `ldog3 / ldoi3 / ldof1 / mmcx.lvl / mxc.lvl / MM0`.
 *   - NEVER write `S3_SMMU_S2CR` on teardown/rollback/quiesce (clear SMR VALID=0 only).
 *   - ZERO `ml_io_unmap` calls; free the 2.20 MiB DMA pool immediately after export copy.
 *   - Bring up CSIPHY2 BEFORE arming CSID-Lite 0 / VFE-Lite 0 so Phase A latches RUP+AUP cleanly.
 * ============================================================================
 */

#define S3B2_CSIPHY2_PHYS               0x0adad000UL
#define S3B2_CSIPHY2_SIZE               0x2000UL
#define S3B2_CSIPHY_3PH_TRIO0_STATUS    0x0358UL
#define S3B2_CSIPHY_3PH_TRIO1_STATUS    0x0758UL
#define S3B2_CSIPHY_3PH_TRIO2_STATUS    0x0b58UL

#define S3B2_OV50E40_WIDTH              1280u
#define S3B2_OV50E40_HEIGHT             720u
#define S3B2_OV50E40_STRIDE             1600u    /* 1280 * 10 / 8 (16B aligned) */
#define S3B2_OV50E40_FRAME_BYTES        1152000u /* 1600 * 720 (256B aligned: 0x119400) */
/* RWCF.cfa enum: 0=MONO, 1=RGGB, 2=GRBG, 3=GBRG (cam4 OV02F10), 4=BGGR (cam5 OV50E40, bin mw[6]=4) */
#define S3B2_OV50E40_CFA_BGGR           4u

/* CSID-Lite 0 external CSIPHY2 3-trio C-PHY: LANES=2, LANE_CFG=0x3210<<4, PHY_SEL=3<<20, C-PHY=1<<24 */
#define S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO (2u | (0x3210u << 4) | (3u << 20) | (1u << 24))

struct s3b2_reg16 {
	uint16_t reg;
	uint8_t val;
	uint8_t pad;
};

/* Verbatim 823-entry OV50E40 init table from com.zte.sensormodule.zte_ov50e40_aston.bin (sid=18187) */
static const struct s3b2_reg16 s3b2_ov50e40_init[823] = {
	{ 0x0103u, 0x01u, 0u }, { 0x0102u, 0x01u, 0u }, { 0x0304u, 0x03u, 0u }, { 0x0305u, 0x6bu, 0u }, { 0x0306u, 0x03u, 0u }, { 0x0307u, 0x00u, 0u },
	{ 0x0323u, 0x12u, 0u }, { 0x0324u, 0x01u, 0u }, { 0x0325u, 0xf4u, 0u }, { 0x0326u, 0xd4u, 0u }, { 0x0327u, 0x0bu, 0u }, { 0x0343u, 0x00u, 0u },
	{ 0x0345u, 0x20u, 0u }, { 0x034au, 0x07u, 0u }, { 0x300du, 0x11u, 0u }, { 0x300eu, 0x11u, 0u }, { 0x3012u, 0x31u, 0u }, { 0x3025u, 0x03u, 0u },
	{ 0x3027u, 0x2cu, 0u }, { 0x3107u, 0xc9u, 0u }, { 0x3201u, 0x02u, 0u }, { 0x3202u, 0x20u, 0u }, { 0x3203u, 0x40u, 0u }, { 0x3400u, 0x04u, 0u },
	{ 0x340eu, 0x40u, 0u }, { 0x3421u, 0x01u, 0u }, { 0x3424u, 0x00u, 0u }, { 0x3425u, 0x00u, 0u }, { 0x3426u, 0x00u, 0u }, { 0x3427u, 0xa0u, 0u },
	{ 0x3428u, 0x10u, 0u }, { 0x3429u, 0x05u, 0u }, { 0x342au, 0x00u, 0u }, { 0x342bu, 0x00u, 0u }, { 0x3504u, 0x0cu, 0u }, { 0x3506u, 0x58u, 0u },
	{ 0x3508u, 0x01u, 0u }, { 0x3509u, 0x00u, 0u }, { 0x350du, 0x01u, 0u }, { 0x350eu, 0x00u, 0u }, { 0x350fu, 0x00u, 0u }, { 0x3544u, 0x0cu, 0u },
	{ 0x3546u, 0x38u, 0u }, { 0x3548u, 0x0fu, 0u }, { 0x3549u, 0xffu, 0u }, { 0x3584u, 0x0cu, 0u }, { 0x3586u, 0x38u, 0u }, { 0x3508u, 0x0fu, 0u },
	{ 0x3509u, 0xffu, 0u }, { 0x3600u, 0x07u, 0u }, { 0x3601u, 0x38u, 0u }, { 0x3604u, 0x38u, 0u }, { 0x3605u, 0x38u, 0u }, { 0x3608u, 0xf0u, 0u },
	{ 0x3609u, 0x46u, 0u }, { 0x360au, 0xbfu, 0u }, { 0x360cu, 0x50u, 0u }, { 0x360eu, 0x07u, 0u }, { 0x3616u, 0x58u, 0u }, { 0x3619u, 0x44u, 0u },
	{ 0x361au, 0x56u, 0u }, { 0x361bu, 0x40u, 0u }, { 0x361cu, 0x08u, 0u }, { 0x361du, 0x0cu, 0u }, { 0x361eu, 0x16u, 0u }, { 0x3622u, 0xb9u, 0u },
	{ 0x3623u, 0x83u, 0u }, { 0x3625u, 0x84u, 0u }, { 0x3626u, 0xc2u, 0u }, { 0x363bu, 0x14u, 0u }, { 0x363cu, 0xbau, 0u }, { 0x3642u, 0x97u, 0u },
	{ 0x3643u, 0x01u, 0u }, { 0x3645u, 0x14u, 0u }, { 0x3647u, 0xc1u, 0u }, { 0x3648u, 0x8eu, 0u }, { 0x364du, 0x0fu, 0u }, { 0x3680u, 0x00u, 0u },
	{ 0x3682u, 0x80u, 0u }, { 0x3683u, 0x00u, 0u }, { 0x3684u, 0x00u, 0u }, { 0x3688u, 0x03u, 0u }, { 0x369au, 0x00u, 0u }, { 0x36a5u, 0x08u, 0u },
	{ 0x36d0u, 0x00u, 0u }, { 0x3700u, 0x1au, 0u }, { 0x3701u, 0x13u, 0u }, { 0x3702u, 0x2cu, 0u }, { 0x3703u, 0x31u, 0u }, { 0x3704u, 0x03u, 0u },
	{ 0x3706u, 0x20u, 0u }, { 0x3707u, 0x04u, 0u }, { 0x3708u, 0x25u, 0u }, { 0x3709u, 0x9du, 0u }, { 0x370bu, 0x3eu, 0u }, { 0x370cu, 0x04u, 0u },
	{ 0x3712u, 0x51u, 0u }, { 0x3714u, 0x74u, 0u }, { 0x3715u, 0x00u, 0u }, { 0x3724u, 0x28u, 0u }, { 0x372au, 0x00u, 0u }, { 0x372bu, 0x00u, 0u },
	{ 0x372eu, 0x1au, 0u }, { 0x372fu, 0x13u, 0u }, { 0x3734u, 0x1au, 0u }, { 0x3740u, 0x20u, 0u }, { 0x3741u, 0x80u, 0u }, { 0x3743u, 0xe0u, 0u },
	{ 0x374fu, 0x50u, 0u }, { 0x3754u, 0x2cu, 0u }, { 0x3755u, 0x70u, 0u }, { 0x3756u, 0x00u, 0u }, { 0x3757u, 0x30u, 0u }, { 0x3758u, 0x00u, 0u },
	{ 0x3759u, 0x50u, 0u }, { 0x375eu, 0x00u, 0u }, { 0x375fu, 0x02u, 0u }, { 0x3763u, 0x08u, 0u }, { 0x3767u, 0x28u, 0u }, { 0x376cu, 0x00u, 0u },
	{ 0x3780u, 0x4cu, 0u }, { 0x3781u, 0x00u, 0u }, { 0x3782u, 0x01u, 0u }, { 0x3785u, 0x01u, 0u }, { 0x3786u, 0x01u, 0u }, { 0x3789u, 0x01u, 0u },
	{ 0x378au, 0x01u, 0u }, { 0x378du, 0x01u, 0u }, { 0x378eu, 0x01u, 0u }, { 0x3791u, 0x20u, 0u }, { 0x3793u, 0x1cu, 0u }, { 0x3795u, 0x1cu, 0u },
	{ 0x3797u, 0x3eu, 0u }, { 0x3799u, 0x3cu, 0u }, { 0x379bu, 0x3cu, 0u }, { 0x379fu, 0x01u, 0u }, { 0x37a0u, 0x70u, 0u }, { 0x37cbu, 0x03u, 0u },
	{ 0x37d0u, 0x00u, 0u }, { 0x37d1u, 0x00u, 0u }, { 0x37dbu, 0x0fu, 0u }, { 0x37dcu, 0x19u, 0u }, { 0x37e3u, 0x30u, 0u }, { 0x37f8u, 0x25u, 0u },
	{ 0x3800u, 0x00u, 0u }, { 0x3801u, 0x00u, 0u }, { 0x3802u, 0x00u, 0u }, { 0x3803u, 0x00u, 0u }, { 0x3804u, 0x20u, 0u }, { 0x3805u, 0x1fu, 0u },
	{ 0x3806u, 0x18u, 0u }, { 0x3807u, 0x1fu, 0u }, { 0x3808u, 0x20u, 0u }, { 0x3809u, 0x00u, 0u }, { 0x380au, 0x18u, 0u }, { 0x380bu, 0x00u, 0u },
	{ 0x380cu, 0x01u, 0u }, { 0x380du, 0x90u, 0u }, { 0x380eu, 0x18u, 0u }, { 0x380fu, 0x6cu, 0u }, { 0x3810u, 0x00u, 0u }, { 0x3811u, 0x0fu, 0u },
	{ 0x3812u, 0x00u, 0u }, { 0x3813u, 0x10u, 0u }, { 0x3814u, 0x11u, 0u }, { 0x3815u, 0x11u, 0u }, { 0x3820u, 0x44u, 0u }, { 0x3821u, 0x00u, 0u },
	{ 0x3822u, 0x00u, 0u }, { 0x3823u, 0x04u, 0u }, { 0x3828u, 0x14u, 0u }, { 0x382au, 0x80u, 0u }, { 0x382eu, 0x71u, 0u }, { 0x3830u, 0x1cu, 0u },
	{ 0x3831u, 0x00u, 0u }, { 0x3837u, 0x1cu, 0u }, { 0x383fu, 0x08u, 0u }, { 0x384cu, 0x01u, 0u }, { 0x384du, 0x90u, 0u }, { 0x3858u, 0x00u, 0u },
	{ 0x3888u, 0x00u, 0u }, { 0x3889u, 0x10u, 0u }, { 0x388au, 0x00u, 0u }, { 0x388bu, 0x10u, 0u }, { 0x388cu, 0x20u, 0u }, { 0x388du, 0x00u, 0u },
	{ 0x388eu, 0x18u, 0u }, { 0x388fu, 0x00u, 0u }, { 0x3896u, 0x00u, 0u }, { 0x3900u, 0x40u, 0u }, { 0x3903u, 0x01u, 0u }, { 0x3904u, 0xf7u, 0u },
	{ 0x3905u, 0xd4u, 0u }, { 0x3906u, 0x00u, 0u }, { 0x3907u, 0x00u, 0u }, { 0x3917u, 0x00u, 0u }, { 0x3918u, 0x00u, 0u }, { 0x391cu, 0xbau, 0u },
	{ 0x3924u, 0xaau, 0u }, { 0x3939u, 0xc0u, 0u }, { 0x393au, 0xffu, 0u }, { 0x393bu, 0xc0u, 0u }, { 0x394eu, 0x01u, 0u }, { 0x394fu, 0x01u, 0u },
	{ 0x3981u, 0x01u, 0u }, { 0x3982u, 0x20u, 0u }, { 0x398au, 0x01u, 0u }, { 0x398bu, 0x80u, 0u }, { 0x3992u, 0x03u, 0u }, { 0x3993u, 0x01u, 0u },
	{ 0x399du, 0x07u, 0u }, { 0x399eu, 0x01u, 0u }, { 0x39ecu, 0x06u, 0u }, { 0x39edu, 0x04u, 0u }, { 0x39fbu, 0x1au, 0u }, { 0x39fcu, 0x1au, 0u },
	{ 0x39fdu, 0x1au, 0u }, { 0x39feu, 0x1au, 0u }, { 0x3a0du, 0x00u, 0u }, { 0x3a13u, 0x00u, 0u }, { 0x3a14u, 0x04u, 0u }, { 0x3a15u, 0x01u, 0u },
	{ 0x3a16u, 0x02u, 0u }, { 0x3a17u, 0x00u, 0u }, { 0x3a1du, 0x1au, 0u }, { 0x3a1eu, 0x1au, 0u }, { 0x3a21u, 0x1au, 0u }, { 0x3a22u, 0x1au, 0u },
	{ 0x3a2au, 0x01u, 0u }, { 0x3a2eu, 0x01u, 0u }, { 0x3a2fu, 0x01u, 0u }, { 0x3a30u, 0x01u, 0u }, { 0x3a31u, 0x01u, 0u }, { 0x3a32u, 0x01u, 0u },
	{ 0x3a34u, 0x01u, 0u }, { 0x3a35u, 0x01u, 0u }, { 0x3a36u, 0x01u, 0u }, { 0x3a37u, 0x01u, 0u }, { 0x3a40u, 0x01u, 0u }, { 0x3a42u, 0x01u, 0u },
	{ 0x3a43u, 0x01u, 0u }, { 0x3a44u, 0x01u, 0u }, { 0x3a45u, 0x01u, 0u }, { 0x3a46u, 0x01u, 0u }, { 0x3a48u, 0x01u, 0u }, { 0x3a49u, 0x01u, 0u },
	{ 0x3a4au, 0x01u, 0u }, { 0x3a4bu, 0x01u, 0u }, { 0x3a5eu, 0x50u, 0u }, { 0x3a68u, 0x07u, 0u }, { 0x3a69u, 0x34u, 0u }, { 0x3a78u, 0x03u, 0u },
	{ 0x3a79u, 0x03u, 0u }, { 0x3a7cu, 0x04u, 0u }, { 0x3a7du, 0x04u, 0u }, { 0x3ab1u, 0x5bu, 0u }, { 0x3ab6u, 0x1au, 0u }, { 0x3ab7u, 0x1au, 0u },
	{ 0x3ab8u, 0x1au, 0u }, { 0x3ab9u, 0x1au, 0u }, { 0x3aedu, 0x3au, 0u }, { 0x3af1u, 0x3fu, 0u }, { 0x3afdu, 0x04u, 0u }, { 0x3afeu, 0x09u, 0u },
	{ 0x3affu, 0x04u, 0u }, { 0x3b00u, 0x09u, 0u }, { 0x3b01u, 0x00u, 0u }, { 0x3b02u, 0x00u, 0u }, { 0x3b03u, 0x07u, 0u }, { 0x3b04u, 0x07u, 0u },
	{ 0x3b05u, 0x07u, 0u }, { 0x3b08u, 0x07u, 0u }, { 0x3b14u, 0x02u, 0u }, { 0x3b15u, 0x07u, 0u }, { 0x3b19u, 0x07u, 0u }, { 0x3b1au, 0x07u, 0u },
	{ 0x3b1du, 0x00u, 0u }, { 0x3b22u, 0x07u, 0u }, { 0x3b25u, 0x07u, 0u }, { 0x3b2bu, 0x00u, 0u }, { 0x3b2cu, 0x00u, 0u }, { 0x3b2du, 0x04u, 0u },
	{ 0x3b32u, 0x07u, 0u }, { 0x3b33u, 0x07u, 0u }, { 0x3b34u, 0x07u, 0u }, { 0x3b38u, 0x07u, 0u }, { 0x3b39u, 0x07u, 0u }, { 0x3b3au, 0x07u, 0u },
	{ 0x3b3bu, 0x07u, 0u }, { 0x3b3cu, 0x00u, 0u }, { 0x3b3du, 0x00u, 0u }, { 0x3b41u, 0x07u, 0u }, { 0x3b42u, 0x07u, 0u }, { 0x3b43u, 0x07u, 0u },
	{ 0x3b44u, 0x07u, 0u }, { 0x3b45u, 0x00u, 0u }, { 0x3b49u, 0x00u, 0u }, { 0x3b56u, 0x11u, 0u }, { 0x3b57u, 0x11u, 0u }, { 0x3b58u, 0x11u, 0u },
	{ 0x3b59u, 0x11u, 0u }, { 0x3b5au, 0x11u, 0u }, { 0x3b5bu, 0x11u, 0u }, { 0x3b5cu, 0x11u, 0u }, { 0x3b5du, 0x11u, 0u }, { 0x3b82u, 0x11u, 0u },
	{ 0x3ba0u, 0x07u, 0u }, { 0x3ba1u, 0x11u, 0u }, { 0x3ba2u, 0x07u, 0u }, { 0x3ba3u, 0x0eu, 0u }, { 0x3ba4u, 0x77u, 0u }, { 0x3ba5u, 0x77u, 0u },
	{ 0x3ba6u, 0x77u, 0u }, { 0x3ba7u, 0x77u, 0u }, { 0x3baau, 0x38u, 0u }, { 0x3babu, 0x2cu, 0u }, { 0x3bacu, 0x77u, 0u }, { 0x3bafu, 0x58u, 0u },
	{ 0x3bbau, 0x58u, 0u }, { 0x3bcau, 0x1au, 0u }, { 0x3bebu, 0x00u, 0u }, { 0x3bf2u, 0x33u, 0u }, { 0x3bfau, 0x00u, 0u }, { 0x3bffu, 0x08u, 0u },
	{ 0x3d8cu, 0x9bu, 0u }, { 0x3d8du, 0xa0u, 0u }, { 0x4008u, 0x00u, 0u }, { 0x4009u, 0x02u, 0u }, { 0x4010u, 0x28u, 0u }, { 0x4012u, 0xfcu, 0u },
	{ 0x4015u, 0x00u, 0u }, { 0x4016u, 0x1fu, 0u }, { 0x4017u, 0x00u, 0u }, { 0x4018u, 0x0fu, 0u }, { 0x401bu, 0x04u, 0u }, { 0x401eu, 0x01u, 0u },
	{ 0x401fu, 0x30u, 0u }, { 0x4030u, 0x00u, 0u }, { 0x4031u, 0x00u, 0u }, { 0x4032u, 0x00u, 0u }, { 0x4033u, 0x00u, 0u }, { 0x4034u, 0x00u, 0u },
	{ 0x4035u, 0x00u, 0u }, { 0x4036u, 0x00u, 0u }, { 0x4037u, 0x00u, 0u }, { 0x4038u, 0x00u, 0u }, { 0x4039u, 0x00u, 0u }, { 0x403au, 0x00u, 0u },
	{ 0x403bu, 0x00u, 0u }, { 0x403cu, 0x00u, 0u }, { 0x403du, 0x00u, 0u }, { 0x403eu, 0x00u, 0u }, { 0x403fu, 0x00u, 0u }, { 0x4040u, 0x00u, 0u },
	{ 0x4041u, 0x80u, 0u }, { 0x4042u, 0x0fu, 0u }, { 0x4043u, 0x80u, 0u }, { 0x4044u, 0x00u, 0u }, { 0x4045u, 0x90u, 0u }, { 0x4046u, 0x0fu, 0u },
	{ 0x4047u, 0x70u, 0u }, { 0x40c4u, 0x07u, 0u }, { 0x40c5u, 0xffu, 0u }, { 0x40c6u, 0x07u, 0u }, { 0x40c7u, 0xffu, 0u }, { 0x4288u, 0x07u, 0u },
	{ 0x4505u, 0x0cu, 0u }, { 0x4506u, 0x01u, 0u }, { 0x4509u, 0x05u, 0u }, { 0x450cu, 0x00u, 0u }, { 0x450du, 0x30u, 0u }, { 0x450eu, 0x00u, 0u },
	{ 0x4510u, 0x03u, 0u }, { 0x4511u, 0x08u, 0u }, { 0x4512u, 0x05u, 0u }, { 0x4513u, 0x05u, 0u }, { 0x4514u, 0xafu, 0u }, { 0x4515u, 0xafu, 0u },
	{ 0x4516u, 0x05u, 0u }, { 0x4517u, 0x05u, 0u }, { 0x4518u, 0xafu, 0u }, { 0x4519u, 0xafu, 0u }, { 0x451au, 0x11u, 0u }, { 0x451bu, 0xbbu, 0u },
	{ 0x451cu, 0x11u, 0u }, { 0x451du, 0xbbu, 0u }, { 0x451eu, 0x11u, 0u }, { 0x451fu, 0xbbu, 0u }, { 0x4520u, 0x11u, 0u }, { 0x4521u, 0xbbu, 0u },
	{ 0x4542u, 0x00u, 0u }, { 0x4549u, 0x00u, 0u }, { 0x45c0u, 0x80u, 0u }, { 0x45c1u, 0x00u, 0u }, { 0x45c2u, 0x02u, 0u }, { 0x45c3u, 0x00u, 0u },
	{ 0x45c4u, 0x13u, 0u }, { 0x45c5u, 0x00u, 0u }, { 0x45c6u, 0x00u, 0u }, { 0x45c7u, 0x00u, 0u }, { 0x45c8u, 0x00u, 0u }, { 0x45c9u, 0x00u, 0u },
	{ 0x45cau, 0x00u, 0u }, { 0x45cbu, 0x00u, 0u }, { 0x45ccu, 0x00u, 0u }, { 0x45cdu, 0x07u, 0u }, { 0x45ceu, 0x13u, 0u }, { 0x45cfu, 0x13u, 0u },
	{ 0x45d0u, 0x13u, 0u }, { 0x45d3u, 0x00u, 0u }, { 0x45d4u, 0x00u, 0u }, { 0x45d5u, 0x00u, 0u }, { 0x45d6u, 0x00u, 0u }, { 0x45d7u, 0x00u, 0u },
	{ 0x45d8u, 0x00u, 0u }, { 0x45d9u, 0x00u, 0u }, { 0x45dau, 0x00u, 0u }, { 0x45ddu, 0x00u, 0u }, { 0x45d2u, 0x00u, 0u }, { 0x45deu, 0x00u, 0u },
	{ 0x45dfu, 0x00u, 0u }, { 0x45e0u, 0x00u, 0u }, { 0x45e1u, 0x00u, 0u }, { 0x45e2u, 0x00u, 0u }, { 0x45e3u, 0x00u, 0u }, { 0x45e4u, 0x00u, 0u },
	{ 0x45e5u, 0x00u, 0u }, { 0x4602u, 0x00u, 0u }, { 0x4603u, 0x11u, 0u }, { 0x460bu, 0x07u, 0u }, { 0x4640u, 0x02u, 0u }, { 0x4641u, 0x00u, 0u },
	{ 0x4643u, 0x08u, 0u }, { 0x4644u, 0xe0u, 0u }, { 0x4647u, 0x02u, 0u }, { 0x464cu, 0x01u, 0u }, { 0x4680u, 0x11u, 0u }, { 0x4684u, 0x2bu, 0u },
	{ 0x4685u, 0x17u, 0u }, { 0x468eu, 0x30u, 0u }, { 0x4690u, 0x00u, 0u }, { 0x4802u, 0x02u, 0u }, { 0x4813u, 0x10u, 0u }, { 0x481bu, 0x14u, 0u },
	{ 0x481fu, 0x26u, 0u }, { 0x4825u, 0x40u, 0u }, { 0x4836u, 0x32u, 0u }, { 0x4837u, 0x04u, 0u }, { 0x4850u, 0x42u, 0u }, { 0x4851u, 0xaau, 0u },
	{ 0x4853u, 0x10u, 0u }, { 0x4854u, 0x05u, 0u }, { 0x4855u, 0x1cu, 0u }, { 0x4860u, 0x01u, 0u }, { 0x4862u, 0x30u, 0u }, { 0x4883u, 0x24u, 0u },
	{ 0x4888u, 0x80u, 0u }, { 0x4908u, 0x00u, 0u }, { 0x4909u, 0x02u, 0u }, { 0x4910u, 0x28u, 0u }, { 0x4915u, 0x00u, 0u }, { 0x4916u, 0x1fu, 0u },
	{ 0x4917u, 0x00u, 0u }, { 0x4918u, 0x0fu, 0u }, { 0x491bu, 0x04u, 0u }, { 0x491eu, 0x01u, 0u }, { 0x491fu, 0x30u, 0u }, { 0x4930u, 0x00u, 0u },
	{ 0x4931u, 0x00u, 0u }, { 0x4932u, 0x00u, 0u }, { 0x4933u, 0x00u, 0u }, { 0x4934u, 0x00u, 0u }, { 0x4935u, 0x00u, 0u }, { 0x4936u, 0x00u, 0u },
	{ 0x4937u, 0x00u, 0u }, { 0x4938u, 0x00u, 0u }, { 0x4939u, 0x00u, 0u }, { 0x493au, 0x00u, 0u }, { 0x493bu, 0x00u, 0u }, { 0x493cu, 0x00u, 0u },
	{ 0x493du, 0x00u, 0u }, { 0x493eu, 0x00u, 0u }, { 0x493fu, 0x00u, 0u }, { 0x4940u, 0x00u, 0u }, { 0x4941u, 0x80u, 0u }, { 0x4942u, 0x0fu, 0u },
	{ 0x4943u, 0x80u, 0u }, { 0x4944u, 0x00u, 0u }, { 0x4945u, 0x90u, 0u }, { 0x4946u, 0x0fu, 0u }, { 0x4947u, 0x70u, 0u }, { 0x4a08u, 0x00u, 0u },
	{ 0x4a09u, 0x02u, 0u }, { 0x4a15u, 0x00u, 0u }, { 0x4a16u, 0x1fu, 0u }, { 0x4a17u, 0x00u, 0u }, { 0x4a18u, 0x0fu, 0u }, { 0x4a1bu, 0x04u, 0u },
	{ 0x4a1eu, 0x01u, 0u }, { 0x4a1fu, 0x30u, 0u }, { 0x4d00u, 0x04u, 0u }, { 0x4d01u, 0x9au, 0u }, { 0x4d02u, 0xbbu, 0u }, { 0x4d03u, 0x33u, 0u },
	{ 0x4d04u, 0x61u, 0u }, { 0x4d05u, 0x9bu, 0u }, { 0x5000u, 0x5bu, 0u }, { 0x5001u, 0x28u, 0u }, { 0x5002u, 0x00u, 0u }, { 0x5004u, 0x02u, 0u },
	{ 0x5060u, 0x10u, 0u }, { 0x50c1u, 0x00u, 0u }, { 0x5110u, 0x90u, 0u }, { 0x5111u, 0x10u, 0u }, { 0x5112u, 0x9bu, 0u }, { 0x5113u, 0x27u, 0u },
	{ 0x5155u, 0x08u, 0u }, { 0x5156u, 0x0cu, 0u }, { 0x5157u, 0x0cu, 0u }, { 0x5159u, 0x08u, 0u }, { 0x515au, 0x0cu, 0u }, { 0x515bu, 0x0cu, 0u },
	{ 0x5180u, 0xc1u, 0u }, { 0x518au, 0x00u, 0u }, { 0x53c1u, 0x00u, 0u }, { 0x5455u, 0x08u, 0u }, { 0x5456u, 0x0cu, 0u }, { 0x5457u, 0x0cu, 0u },
	{ 0x5459u, 0x08u, 0u }, { 0x545au, 0x0cu, 0u }, { 0x545bu, 0x0cu, 0u }, { 0x5480u, 0xc1u, 0u }, { 0x548au, 0x00u, 0u }, { 0x56c1u, 0x00u, 0u },
	{ 0x5755u, 0x08u, 0u }, { 0x5756u, 0x0cu, 0u }, { 0x5757u, 0x0cu, 0u }, { 0x5759u, 0x08u, 0u }, { 0x575au, 0x0cu, 0u }, { 0x575bu, 0x0cu, 0u },
	{ 0x5780u, 0xc1u, 0u }, { 0x578au, 0x00u, 0u }, { 0x5853u, 0xffu, 0u }, { 0x5854u, 0xffu, 0u }, { 0x5855u, 0xffu, 0u }, { 0x5856u, 0xffu, 0u },
	{ 0x5857u, 0xffu, 0u }, { 0x5858u, 0xffu, 0u }, { 0x587bu, 0x40u, 0u }, { 0x58a7u, 0x11u, 0u }, { 0x58c0u, 0x3fu, 0u }, { 0x58fdu, 0x0au, 0u },
	{ 0x5925u, 0x00u, 0u }, { 0x5926u, 0x00u, 0u }, { 0x5927u, 0x00u, 0u }, { 0x5928u, 0x00u, 0u }, { 0x5929u, 0x00u, 0u }, { 0x592cu, 0x06u, 0u },
	{ 0x592du, 0x00u, 0u }, { 0x592eu, 0x03u, 0u }, { 0x59c2u, 0x00u, 0u }, { 0x59c3u, 0xceu, 0u }, { 0x59c4u, 0x01u, 0u }, { 0x59c5u, 0x20u, 0u },
	{ 0x59c6u, 0x01u, 0u }, { 0x59c7u, 0x91u, 0u }, { 0x59c8u, 0x02u, 0u }, { 0x59c9u, 0x2fu, 0u }, { 0x59cau, 0x03u, 0u }, { 0x59cbu, 0x0au, 0u },
	{ 0x59ccu, 0x04u, 0u }, { 0x59cdu, 0x3du, 0u }, { 0x59ceu, 0x05u, 0u }, { 0x59cfu, 0xe8u, 0u }, { 0x59d0u, 0x08u, 0u }, { 0x59d1u, 0x3cu, 0u },
	{ 0x59d2u, 0x0bu, 0u }, { 0x59d3u, 0x7au, 0u }, { 0x59d4u, 0x0fu, 0u }, { 0x59d5u, 0xffu, 0u }, { 0x59d6u, 0x0fu, 0u }, { 0x59d7u, 0xffu, 0u },
	{ 0x59d8u, 0x0fu, 0u }, { 0x59d9u, 0xffu, 0u }, { 0x59dau, 0x0fu, 0u }, { 0x59dbu, 0xffu, 0u }, { 0x59efu, 0x5fu, 0u }, { 0x6924u, 0x00u, 0u },
	{ 0x6925u, 0x00u, 0u }, { 0x6926u, 0x00u, 0u }, { 0x6942u, 0x00u, 0u }, { 0x6943u, 0x00u, 0u }, { 0x6944u, 0x00u, 0u }, { 0x694bu, 0x00u, 0u },
	{ 0x6a20u, 0x03u, 0u }, { 0x6a21u, 0x02u, 0u }, { 0x6a22u, 0x00u, 0u }, { 0x6a53u, 0xffu, 0u }, { 0x6a54u, 0xffu, 0u }, { 0x6a55u, 0xffu, 0u },
	{ 0x6a56u, 0xffu, 0u }, { 0x6a57u, 0xffu, 0u }, { 0x6a58u, 0xffu, 0u }, { 0x6a7bu, 0x40u, 0u }, { 0x6aa7u, 0x11u, 0u }, { 0x6ac0u, 0x3fu, 0u },
	{ 0x6afdu, 0x0au, 0u }, { 0x6b25u, 0x00u, 0u }, { 0x6b26u, 0x00u, 0u }, { 0x6b27u, 0x00u, 0u }, { 0x6b28u, 0x00u, 0u }, { 0x6b29u, 0x00u, 0u },
	{ 0x6b2cu, 0x06u, 0u }, { 0x6b2du, 0x00u, 0u }, { 0x6b2eu, 0x03u, 0u }, { 0x6bc2u, 0x00u, 0u }, { 0x6bc3u, 0xceu, 0u }, { 0x6bc4u, 0x01u, 0u },
	{ 0x6bc5u, 0x20u, 0u }, { 0x6bc6u, 0x01u, 0u }, { 0x6bc7u, 0x91u, 0u }, { 0x6bc8u, 0x02u, 0u }, { 0x6bc9u, 0x2fu, 0u }, { 0x6bcau, 0x03u, 0u },
	{ 0x6bcbu, 0x0au, 0u }, { 0x6bccu, 0x04u, 0u }, { 0x6bcdu, 0x3du, 0u }, { 0x6bceu, 0x05u, 0u }, { 0x6bcfu, 0xe8u, 0u }, { 0x6bd0u, 0x08u, 0u },
	{ 0x6bd1u, 0x3cu, 0u }, { 0x6bd2u, 0x0bu, 0u }, { 0x6bd3u, 0x7au, 0u }, { 0x6bd4u, 0x0fu, 0u }, { 0x6bd5u, 0xffu, 0u }, { 0x6bd6u, 0x0fu, 0u },
	{ 0x6bd7u, 0xffu, 0u }, { 0x6bd8u, 0x0fu, 0u }, { 0x6bd9u, 0xffu, 0u }, { 0x6bdau, 0x0fu, 0u }, { 0x6bdbu, 0xffu, 0u }, { 0x6befu, 0x5fu, 0u },
	{ 0xc200u, 0x00u, 0u }, { 0xc210u, 0x00u, 0u }, { 0xc211u, 0x00u, 0u }, { 0xc212u, 0x00u, 0u }, { 0xc213u, 0x00u, 0u }, { 0xc231u, 0x00u, 0u },
	{ 0xc232u, 0x01u, 0u }, { 0xc233u, 0x8fu, 0u }, { 0xc240u, 0x00u, 0u }, { 0xc241u, 0x00u, 0u }, { 0xc242u, 0x00u, 0u }, { 0xc243u, 0x00u, 0u },
	{ 0xc245u, 0x00u, 0u }, { 0xc246u, 0x01u, 0u }, { 0xc247u, 0x8fu, 0u }, { 0xc250u, 0x00u, 0u }, { 0xc251u, 0x00u, 0u }, { 0xc252u, 0x00u, 0u },
	{ 0xc253u, 0x00u, 0u }, { 0xc258u, 0x00u, 0u }, { 0xc259u, 0x00u, 0u }, { 0xc25au, 0x00u, 0u }, { 0xc25bu, 0x00u, 0u }, { 0xc264u, 0x00u, 0u },
	{ 0xc265u, 0x00u, 0u }, { 0xc266u, 0x00u, 0u }, { 0xc267u, 0x00u, 0u }, { 0xc26cu, 0x00u, 0u }, { 0xc26du, 0x00u, 0u }, { 0xc26eu, 0x00u, 0u },
	{ 0xc26fu, 0x00u, 0u }, { 0xc40du, 0x04u, 0u }, { 0xc40fu, 0x07u, 0u }, { 0xc415u, 0x01u, 0u }, { 0xc44au, 0x01u, 0u }, { 0xc44cu, 0x01u, 0u },
	{ 0xc44eu, 0x03u, 0u }, { 0xc44fu, 0x03u, 0u }, { 0xc450u, 0x04u, 0u }, { 0xc451u, 0x04u, 0u }, { 0xc45eu, 0x13u, 0u }, { 0xc46du, 0x55u, 0u },
	{ 0xc47fu, 0x06u, 0u }, { 0xc480u, 0x03u, 0u }, { 0xc48du, 0x80u, 0u }, { 0xc48cu, 0xc0u, 0u }, { 0xc48fu, 0x3fu, 0u }, { 0xc491u, 0x00u, 0u },
	{ 0xc49cu, 0x08u, 0u }, { 0xc49eu, 0x20u, 0u }, { 0xc49fu, 0x20u, 0u }, { 0xc4a2u, 0x3eu, 0u }, { 0xc4a3u, 0x3eu, 0u }, { 0xc4a6u, 0x1au, 0u },
	{ 0xc4a7u, 0x1au, 0u }, { 0xc4aeu, 0x00u, 0u }, { 0xc4afu, 0x00u, 0u }, { 0xc4b0u, 0x00u, 0u }, { 0xc4b1u, 0x00u, 0u }, { 0xc4b2u, 0x00u, 0u },
	{ 0xc4c1u, 0x00u, 0u }, { 0xc4c2u, 0x07u, 0u }, { 0xc4c3u, 0x07u, 0u }, { 0xc4c4u, 0x07u, 0u }, { 0xc4c6u, 0x2au, 0u }, { 0xc4c7u, 0x2au, 0u },
	{ 0xc4c8u, 0x35u, 0u }, { 0xc4c9u, 0x35u, 0u }, { 0xc4cau, 0x35u, 0u }, { 0xc4cbu, 0x35u, 0u }, { 0xc4ccu, 0xffu, 0u }, { 0xc4cdu, 0x0fu, 0u },
	{ 0xc4ceu, 0x03u, 0u }, { 0xc4cfu, 0x01u, 0u }, { 0xc4d0u, 0x00u, 0u }, { 0xc4d1u, 0x00u, 0u }, { 0xc4d2u, 0x0cu, 0u }, { 0xc4d3u, 0x0cu, 0u },
	{ 0xc4d4u, 0x0cu, 0u }, { 0xc4d5u, 0x0cu, 0u }, { 0xc4e0u, 0x07u, 0u }, { 0xc4e1u, 0x07u, 0u }, { 0xc4e2u, 0x07u, 0u }, { 0xc4e3u, 0x11u, 0u },
	{ 0xc4e9u, 0x11u, 0u }, { 0xc4edu, 0x07u, 0u }, { 0xc4eeu, 0x07u, 0u }, { 0xc4efu, 0xeeu, 0u }, { 0xc4f0u, 0xeeu, 0u }, { 0xc4f1u, 0x0eu, 0u },
	{ 0xc4fau, 0x07u, 0u }, { 0xc4fbu, 0x07u, 0u }, { 0xc4fdu, 0x80u, 0u }, { 0xc4fcu, 0x80u, 0u }, { 0xc4feu, 0x07u, 0u }, { 0xc4ffu, 0x07u, 0u },
	{ 0xc50bu, 0x77u, 0u }, { 0xc50eu, 0x58u, 0u }, { 0xc50fu, 0x58u, 0u }, { 0xc510u, 0x30u, 0u }, { 0xc511u, 0x1au, 0u }, { 0xc512u, 0x09u, 0u },
	{ 0xc513u, 0x58u, 0u }, { 0xc514u, 0x58u, 0u }, { 0xc515u, 0x30u, 0u }, { 0xc516u, 0x1cu, 0u }, { 0xc517u, 0x0cu, 0u }, { 0xc518u, 0x38u, 0u },
	{ 0xc519u, 0x38u, 0u }, { 0xc51au, 0x38u, 0u }, { 0xc51bu, 0x38u, 0u }, { 0xc51cu, 0x38u, 0u }, { 0xc51du, 0x2cu, 0u }, { 0xc51eu, 0x2cu, 0u },
	{ 0xc51fu, 0x2cu, 0u }, { 0xc520u, 0x2cu, 0u }, { 0xc521u, 0x2cu, 0u }, { 0xc526u, 0x0eu, 0u }, { 0xc527u, 0x0eu, 0u }, { 0xc528u, 0x0eu, 0u },
	{ 0xc529u, 0x0eu, 0u }, { 0xc52au, 0x0eu, 0u }, { 0xc52bu, 0x0eu, 0u }, { 0xc52cu, 0x0eu, 0u }, { 0xc52du, 0x0eu, 0u }, { 0xc52eu, 0x0eu, 0u },
	{ 0xc52fu, 0x0eu, 0u }, { 0xc530u, 0x0eu, 0u }, { 0xc531u, 0x0eu, 0u }, { 0xc532u, 0x0eu, 0u }, { 0xc533u, 0x0eu, 0u }, { 0xc534u, 0x0eu, 0u },
	{ 0xc535u, 0x0eu, 0u }, { 0xc57bu, 0xffu, 0u }, { 0xc583u, 0x18u, 0u }, { 0xc584u, 0x08u, 0u }, { 0xc58bu, 0x18u, 0u }, { 0xc58cu, 0x08u, 0u },
	{ 0xc58fu, 0x2cu, 0u }, { 0xc590u, 0x2cu, 0u }, { 0xc591u, 0x2cu, 0u }, { 0xc592u, 0x2cu, 0u }, { 0xc593u, 0x2cu, 0u }, { 0xc594u, 0x10u, 0u },
	{ 0xc597u, 0x2cu, 0u }, { 0xc598u, 0x2cu, 0u }, { 0xc599u, 0x2cu, 0u }, { 0xc59au, 0x2cu, 0u }, { 0xc59bu, 0x2cu, 0u }, { 0xc59cu, 0x10u, 0u },
	{ 0xc5c3u, 0x00u, 0u }, { 0xc5c4u, 0x00u, 0u }, { 0xc5c5u, 0x00u, 0u }, { 0xc5c6u, 0x00u, 0u }, { 0xc5c7u, 0x00u, 0u }, { 0xc5c8u, 0x00u, 0u },
	{ 0xc5c9u, 0x48u, 0u }, { 0xc5cau, 0x48u, 0u }, { 0xc5cbu, 0x40u, 0u }, { 0xc5ccu, 0x40u, 0u }, { 0xc5cdu, 0x40u, 0u }, { 0xc5ceu, 0x40u, 0u },
	{ 0xc5e8u, 0x00u, 0u }, { 0xc5feu, 0x04u, 0u }, { 0xc5ffu, 0x06u, 0u }, { 0xc624u, 0x00u, 0u }, { 0x3519u, 0x00u, 0u }, { 0x351au, 0xd9u, 0u },
	{ 0x351bu, 0xe0u, 0u }, { 0x3559u, 0x00u, 0u }, { 0x355au, 0xd9u, 0u }, { 0x355bu, 0xe0u, 0u }, { 0x3599u, 0x00u, 0u }, { 0x359au, 0xd9u, 0u },
	{ 0x359bu, 0xe0u, 0u }, { 0x5060u, 0x0du, 0u }, { 0x5061u, 0x9eu, 0u }, { 0x0304u, 0x02u, 0u }, { 0x0305u, 0xc0u, 0u }, { 0x4837u, 0x04u, 0u },
	{ 0x4800u, 0x64u, 0u },
};

/* Verbatim 352-entry OV50E40 mode 8 (1280x720 RAW10 3-trio C-PHY) table from zte_ov50e40_aston.bin (sid=14488) */
static const struct s3b2_reg16 s3b2_ov50e40_mode8[352] = {
	{ 0x0100u, 0x00u, 0u }, { 0x0304u, 0x02u, 0u }, { 0x0305u, 0x9eu, 0u }, { 0x4837u, 0x05u, 0u }, { 0x0324u, 0x02u, 0u }, { 0x0325u, 0x08u, 0u },
	{ 0x0326u, 0xd3u, 0u }, { 0x0327u, 0x05u, 0u }, { 0x3506u, 0xf9u, 0u }, { 0x350eu, 0x1cu, 0u }, { 0x350fu, 0x40u, 0u }, { 0x3546u, 0xf9u, 0u },
	{ 0x354eu, 0x1cu, 0u }, { 0x354fu, 0x40u, 0u }, { 0x3586u, 0xf9u, 0u }, { 0x358eu, 0x1cu, 0u }, { 0x358fu, 0x40u, 0u }, { 0x3600u, 0xc7u, 0u },
	{ 0x3608u, 0xf3u, 0u }, { 0x360au, 0xfbu, 0u }, { 0x3616u, 0x18u, 0u }, { 0x361au, 0x56u, 0u }, { 0x361cu, 0x00u, 0u }, { 0x361eu, 0x14u, 0u },
	{ 0x363bu, 0xc2u, 0u }, { 0x363cu, 0xcbu, 0u }, { 0x3645u, 0x10u, 0u }, { 0x3680u, 0x00u, 0u }, { 0x3682u, 0x80u, 0u }, { 0x3684u, 0x00u, 0u },
	{ 0x3688u, 0x03u, 0u }, { 0x369au, 0x00u, 0u }, { 0x3706u, 0x25u, 0u }, { 0x3707u, 0x04u, 0u }, { 0x3709u, 0x80u, 0u }, { 0x370bu, 0x4au, 0u },
	{ 0x370cu, 0x04u, 0u }, { 0x3712u, 0x50u, 0u }, { 0x3714u, 0x63u, 0u }, { 0x3715u, 0x00u, 0u }, { 0x372au, 0x00u, 0u }, { 0x372bu, 0x00u, 0u },
	{ 0x374fu, 0x50u, 0u }, { 0x3755u, 0x80u, 0u }, { 0x3756u, 0x00u, 0u }, { 0x3757u, 0x30u, 0u }, { 0x3758u, 0x00u, 0u }, { 0x3759u, 0x50u, 0u },
	{ 0x375eu, 0x00u, 0u }, { 0x375fu, 0x02u, 0u }, { 0x3763u, 0x08u, 0u }, { 0x3780u, 0x4fu, 0u }, { 0x3781u, 0x00u, 0u }, { 0x3782u, 0x01u, 0u },
	{ 0x3785u, 0x01u, 0u }, { 0x3786u, 0x01u, 0u }, { 0x3789u, 0x01u, 0u }, { 0x378au, 0x01u, 0u }, { 0x378du, 0x01u, 0u }, { 0x378eu, 0x01u, 0u },
	{ 0x3791u, 0x25u, 0u }, { 0x3793u, 0x1cu, 0u }, { 0x3795u, 0x1cu, 0u }, { 0x3797u, 0x4au, 0u }, { 0x3799u, 0x3cu, 0u }, { 0x379bu, 0x3cu, 0u },
	{ 0x37a0u, 0xa8u, 0u }, { 0x37d0u, 0x66u, 0u }, { 0x37e3u, 0x30u, 0u }, { 0x3800u, 0x06u, 0u }, { 0x3801u, 0x00u, 0u }, { 0x3802u, 0x06u, 0u },
	{ 0x3803u, 0x60u, 0u }, { 0x3804u, 0x1au, 0u }, { 0x3805u, 0x1fu, 0u }, { 0x3806u, 0x11u, 0u }, { 0x3807u, 0xbfu, 0u }, { 0x3808u, 0x05u, 0u },
	{ 0x3809u, 0x00u, 0u }, { 0x380au, 0x02u, 0u }, { 0x380bu, 0xd0u, 0u }, { 0x380cu, 0x00u, 0u }, { 0x380du, 0xedu, 0u }, { 0x380eu, 0x05u, 0u },
	{ 0x380fu, 0x70u, 0u }, { 0x3811u, 0x03u, 0u }, { 0x3813u, 0x04u, 0u }, { 0x3815u, 0x31u, 0u }, { 0x3820u, 0x47u, 0u }, { 0x3821u, 0x11u, 0u },
	{ 0x3822u, 0x10u, 0u }, { 0x3823u, 0x04u, 0u }, { 0x3828u, 0x03u, 0u }, { 0x3830u, 0x05u, 0u }, { 0x3831u, 0x00u, 0u }, { 0x3837u, 0x05u, 0u },
	{ 0x383fu, 0x08u, 0u }, { 0x384cu, 0x00u, 0u }, { 0x384du, 0xedu, 0u }, { 0x3889u, 0x04u, 0u }, { 0x388bu, 0x04u, 0u }, { 0x388cu, 0x05u, 0u },
	{ 0x388du, 0x00u, 0u }, { 0x388eu, 0x02u, 0u }, { 0x388fu, 0xd0u, 0u }, { 0x3896u, 0x00u, 0u }, { 0x3917u, 0x00u, 0u }, { 0x3981u, 0x01u, 0u },
	{ 0x3982u, 0x20u, 0u }, { 0x398bu, 0x80u, 0u }, { 0x39ecu, 0x04u, 0u }, { 0x39edu, 0x04u, 0u }, { 0x3a0du, 0x05u, 0u }, { 0x3a13u, 0x05u, 0u },
	{ 0x3a14u, 0x05u, 0u }, { 0x3a15u, 0x01u, 0u }, { 0x3a16u, 0x00u, 0u }, { 0x3a17u, 0x00u, 0u }, { 0x3a2au, 0x01u, 0u }, { 0x3a2eu, 0x01u, 0u },
	{ 0x3a2fu, 0x01u, 0u }, { 0x3a30u, 0x01u, 0u }, { 0x3a31u, 0x01u, 0u }, { 0x3a32u, 0x01u, 0u }, { 0x3a34u, 0x01u, 0u }, { 0x3a35u, 0x01u, 0u },
	{ 0x3a36u, 0x01u, 0u }, { 0x3a37u, 0x01u, 0u }, { 0x3a40u, 0x01u, 0u }, { 0x3a42u, 0x01u, 0u }, { 0x3a43u, 0x01u, 0u }, { 0x3a44u, 0x01u, 0u },
	{ 0x3a45u, 0x01u, 0u }, { 0x3a46u, 0x01u, 0u }, { 0x3a48u, 0x01u, 0u }, { 0x3a49u, 0x01u, 0u }, { 0x3a4au, 0x01u, 0u }, { 0x3a4bu, 0x01u, 0u },
	{ 0x3a5eu, 0x50u, 0u }, { 0x3aedu, 0x3au, 0u }, { 0x3af1u, 0x3fu, 0u }, { 0x3afdu, 0x04u, 0u }, { 0x3afeu, 0x09u, 0u }, { 0x3affu, 0x04u, 0u },
	{ 0x3b00u, 0x09u, 0u }, { 0x3b01u, 0x00u, 0u }, { 0x3b02u, 0x00u, 0u }, { 0x3b03u, 0x14u, 0u }, { 0x3b04u, 0x19u, 0u }, { 0x3b05u, 0x1du, 0u },
	{ 0x3b08u, 0x1fu, 0u }, { 0x3b14u, 0x02u, 0u }, { 0x3b15u, 0x2bu, 0u }, { 0x3b19u, 0x2bu, 0u }, { 0x3b1au, 0x2cu, 0u }, { 0x3b1du, 0x00u, 0u },
	{ 0x3b22u, 0x2cu, 0u }, { 0x3b25u, 0x28u, 0u }, { 0x3b2bu, 0x00u, 0u }, { 0x3b2cu, 0x00u, 0u }, { 0x3b2du, 0x04u, 0u }, { 0x3b32u, 0x29u, 0u },
	{ 0x3b33u, 0x2au, 0u }, { 0x3b34u, 0x2au, 0u }, { 0x3b38u, 0x22u, 0u }, { 0x3b39u, 0x25u, 0u }, { 0x3b3au, 0x26u, 0u }, { 0x3b3bu, 0x27u, 0u },
	{ 0x3b41u, 0x14u, 0u }, { 0x3b42u, 0x14u, 0u }, { 0x3b43u, 0x14u, 0u }, { 0x3b44u, 0x14u, 0u }, { 0x3b45u, 0x00u, 0u }, { 0x3b49u, 0x00u, 0u },
	{ 0x3b56u, 0x12u, 0u }, { 0x3b57u, 0x12u, 0u }, { 0x3b58u, 0x12u, 0u }, { 0x3b59u, 0x12u, 0u }, { 0x3b5au, 0x1du, 0u }, { 0x3b5bu, 0x1du, 0u },
	{ 0x3b5cu, 0x1du, 0u }, { 0x3b5du, 0x1du, 0u }, { 0x3b82u, 0x1du, 0u }, { 0x3ba0u, 0x25u, 0u }, { 0x3ba1u, 0x12u, 0u }, { 0x3ba2u, 0x26u, 0u },
	{ 0x3babu, 0x2cu, 0u }, { 0x3bafu, 0x58u, 0u }, { 0x3bf2u, 0x33u, 0u }, { 0x3bfau, 0x00u, 0u }, { 0x3bffu, 0x08u, 0u }, { 0x4010u, 0x28u, 0u },
	{ 0x4012u, 0x8cu, 0u }, { 0x4016u, 0x07u, 0u }, { 0x4018u, 0x03u, 0u }, { 0x401eu, 0x01u, 0u }, { 0x401fu, 0x20u, 0u }, { 0x40c4u, 0x07u, 0u },
	{ 0x40c5u, 0xffu, 0u }, { 0x40c6u, 0x07u, 0u }, { 0x40c7u, 0xffu, 0u }, { 0x4288u, 0x07u, 0u }, { 0x4505u, 0x0cu, 0u }, { 0x4506u, 0x01u, 0u },
	{ 0x4509u, 0x05u, 0u }, { 0x450cu, 0x00u, 0u }, { 0x450du, 0x30u, 0u }, { 0x4510u, 0x00u, 0u }, { 0x4511u, 0x00u, 0u }, { 0x4512u, 0x00u, 0u },
	{ 0x4513u, 0x00u, 0u }, { 0x4514u, 0x00u, 0u }, { 0x4515u, 0x00u, 0u }, { 0x4516u, 0x00u, 0u }, { 0x4517u, 0x00u, 0u }, { 0x4518u, 0x00u, 0u },
	{ 0x4519u, 0x00u, 0u }, { 0x451au, 0x00u, 0u }, { 0x451bu, 0x00u, 0u }, { 0x451cu, 0x00u, 0u }, { 0x451du, 0x00u, 0u }, { 0x451eu, 0x00u, 0u },
	{ 0x451fu, 0x00u, 0u }, { 0x4520u, 0x00u, 0u }, { 0x4521u, 0x00u, 0u }, { 0x4542u, 0x00u, 0u }, { 0x45c0u, 0x80u, 0u }, { 0x45c1u, 0x00u, 0u },
	{ 0x45c2u, 0x02u, 0u }, { 0x45c3u, 0x00u, 0u }, { 0x45c4u, 0x13u, 0u }, { 0x45c5u, 0x00u, 0u }, { 0x45c6u, 0x04u, 0u }, { 0x45ddu, 0x00u, 0u },
	{ 0x4602u, 0x00u, 0u }, { 0x4603u, 0x11u, 0u }, { 0x460bu, 0x07u, 0u }, { 0x4640u, 0x01u, 0u }, { 0x4641u, 0x00u, 0u }, { 0x4643u, 0x08u, 0u },
	{ 0x4680u, 0x11u, 0u }, { 0x468eu, 0x30u, 0u }, { 0x4916u, 0x07u, 0u }, { 0x4918u, 0x03u, 0u }, { 0x491eu, 0x01u, 0u }, { 0x491fu, 0x20u, 0u },
	{ 0x4a16u, 0x07u, 0u }, { 0x4a18u, 0x03u, 0u }, { 0x4a1eu, 0x01u, 0u }, { 0x4a1fu, 0x20u, 0u }, { 0x5000u, 0xabu, 0u }, { 0x5001u, 0xcau, 0u },
	{ 0x5002u, 0x00u, 0u }, { 0xc200u, 0xaau, 0u }, { 0xc210u, 0x1fu, 0u }, { 0xc211u, 0x20u, 0u }, { 0xc231u, 0x02u, 0u }, { 0xc232u, 0x01u, 0u },
	{ 0xc233u, 0xd8u, 0u }, { 0xc245u, 0x02u, 0u }, { 0xc246u, 0x01u, 0u }, { 0xc247u, 0xd8u, 0u }, { 0xc40fu, 0x07u, 0u }, { 0xc46du, 0x55u, 0u },
	{ 0xc48fu, 0x3fu, 0u }, { 0xc49cu, 0x08u, 0u }, { 0xc49eu, 0x25u, 0u }, { 0xc49fu, 0x25u, 0u }, { 0xc4a2u, 0x4au, 0u }, { 0xc4a3u, 0x4au, 0u },
	{ 0xc4aeu, 0x00u, 0u }, { 0xc4afu, 0x00u, 0u }, { 0xc4b0u, 0x00u, 0u }, { 0xc4b1u, 0x00u, 0u }, { 0xc4b2u, 0x00u, 0u }, { 0xc4c2u, 0x07u, 0u },
	{ 0xc4c3u, 0x07u, 0u }, { 0xc4c4u, 0x07u, 0u }, { 0xc4c6u, 0x2cu, 0u }, { 0xc4c7u, 0x2cu, 0u }, { 0xc4c8u, 0x2cu, 0u }, { 0xc4c9u, 0x2cu, 0u },
	{ 0xc4cau, 0x2cu, 0u }, { 0xc4cbu, 0x2cu, 0u }, { 0xc4ceu, 0x03u, 0u }, { 0xc4cfu, 0x01u, 0u }, { 0xc4d0u, 0x02u, 0u }, { 0xc4d1u, 0x00u, 0u },
	{ 0xc4e0u, 0x07u, 0u }, { 0xc4e1u, 0x07u, 0u }, { 0xc4e2u, 0x07u, 0u }, { 0xc4e3u, 0x1du, 0u }, { 0xc4e9u, 0x12u, 0u }, { 0xc4edu, 0x07u, 0u },
	{ 0xc4eeu, 0x07u, 0u }, { 0xc4fau, 0x07u, 0u }, { 0xc4fbu, 0x07u, 0u }, { 0xc4feu, 0x21u, 0u }, { 0xc4ffu, 0x23u, 0u }, { 0xc50fu, 0x58u, 0u },
	{ 0xc51bu, 0x38u, 0u }, { 0xc51cu, 0x38u, 0u }, { 0xc51du, 0x2cu, 0u }, { 0xc51eu, 0x2cu, 0u }, { 0xc51fu, 0x2cu, 0u }, { 0xc520u, 0x2cu, 0u },
	{ 0xc521u, 0x2cu, 0u }, { 0xc526u, 0x0eu, 0u }, { 0xc527u, 0x0eu, 0u }, { 0xc528u, 0x0eu, 0u }, { 0xc529u, 0x0eu, 0u }, { 0xc52au, 0x0eu, 0u },
	{ 0xc52bu, 0x0eu, 0u }, { 0xc52cu, 0x0eu, 0u }, { 0xc52du, 0x0eu, 0u }, { 0xc52eu, 0x0eu, 0u }, { 0xc52fu, 0x0eu, 0u }, { 0xc530u, 0x0eu, 0u },
	{ 0xc531u, 0x0eu, 0u }, { 0xc533u, 0x0eu, 0u }, { 0xc534u, 0x0eu, 0u }, { 0xc535u, 0x0eu, 0u }, { 0xc5c3u, 0x48u, 0u }, { 0xc5c4u, 0x48u, 0u },
	{ 0xc5c5u, 0x48u, 0u }, { 0xc5c6u, 0x48u, 0u }, { 0xc5c7u, 0x48u, 0u }, { 0xc5c8u, 0x48u, 0u }, { 0xc5c9u, 0x48u, 0u }, { 0xc5cau, 0x48u, 0u },
	{ 0xc5cbu, 0x48u, 0u }, { 0xc5ccu, 0x48u, 0u }, { 0xc5cdu, 0x48u, 0u }, { 0xc5ceu, 0x48u, 0u }, { 0xc5feu, 0x04u, 0u }, { 0xc5ffu, 0x04u, 0u },
	{ 0x3046u, 0x01u, 0u }, { 0x380cu, 0x00u, 0u }, { 0x380du, 0xd6u, 0u }, { 0x380eu, 0x02u, 0u }, { 0x380fu, 0xf6u, 0u }, { 0x384cu, 0x00u, 0u },
	{ 0x384du, 0xd6u, 0u }, { 0xc232u, 0x01u, 0u }, { 0xc233u, 0xaau, 0u }, { 0xc246u, 0x01u, 0u }, { 0xc247u, 0xaau, 0u }, { 0x3501u, 0x02u, 0u },
	{ 0x3502u, 0x06u, 0u }, { 0x3508u, 0x01u, 0u }, { 0x3509u, 0x00u, 0u }, { 0x3724u, 0x59u, 0u },
};

/* Verbatim SM8750 CSIPHY v2.3.0 datarate_230_2p8Gsps[36] (6.384 Gbps >= 6.127 Gbps, OnePlusOSS cam_csiphy_2_3_0_hwreg.h) */
static const struct s3b_phy_reg s3b2_csiphy_drate_2p8g[36] = {
	{ 0x0268u, 0xF1u, 0x00u, S3B_PHY_DEF }, { 0x026Cu, 0x1Du, 0x00u, S3B_PHY_DEF }, { 0x0270u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x0274u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0278u, 0x12u, 0x00u, S3B_PHY_DEF }, { 0x0288u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x028Cu, 0x75u, 0x00u, S3B_PHY_DEF }, { 0x0290u, 0x02u, 0x00u, S3B_PHY_DEF }, { 0x0668u, 0xF1u, 0x00u, S3B_PHY_DEF },
	{ 0x066Cu, 0x1Du, 0x00u, S3B_PHY_DEF }, { 0x0670u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0674u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x0678u, 0x12u, 0x00u, S3B_PHY_DEF }, { 0x0688u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x068Cu, 0x75u, 0x00u, S3B_PHY_DEF },
	{ 0x0690u, 0x02u, 0x00u, S3B_PHY_DEF }, { 0x0A68u, 0xF1u, 0x00u, S3B_PHY_DEF }, { 0x0A6Cu, 0x1Du, 0x00u, S3B_PHY_DEF },
	{ 0x0A70u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0A74u, 0x00u, 0x0au, S3B_PHY_DEF }, { 0x0A78u, 0x12u, 0x00u, S3B_PHY_DEF },
	{ 0x0A88u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0A8Cu, 0x75u, 0x00u, S3B_PHY_DEF }, { 0x0A90u, 0x02u, 0x00u, S3B_PHY_DEF },
	{ 0x020Cu, 0x21u, 0x00u, S3B_PHY_SETTLE }, { 0x0208u, 0x00u, 0x00u, S3B_PHY_SETTLE_HI }, { 0x0210u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x0214u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x060Cu, 0x21u, 0x00u, S3B_PHY_SETTLE }, { 0x0608u, 0x00u, 0x00u, S3B_PHY_SETTLE_HI },
	{ 0x0610u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0614u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0A0Cu, 0x21u, 0x00u, S3B_PHY_SETTLE },
	{ 0x0A08u, 0x00u, 0x00u, S3B_PHY_SETTLE_HI }, { 0x0A10u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0A14u, 0x00u, 0x00u, S3B_PHY_DEF },
};

/* Verbatim SM8750 CSIPHY v2.3.0 3PH C-PHY table csiphy_3ph_v2_3_0_reg[72] (OnePlusOSS cam_csiphy_2_3_0_hwreg.h) */
static const struct s3b_phy_reg s3b2_csiphy_3ph_230[72] = {
	{ 0x0294u, 0x0Du, 0x00u, S3B_PHY_DEF }, { 0x02F4u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x02F8u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x02FCu, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x02F0u, 0xEFu, 0xd3u, S3B_PHY_DEF }, { 0x0694u, 0x0Du, 0x00u, S3B_PHY_DEF },
	{ 0x06F4u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x06F8u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x06FCu, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x06F0u, 0xEFu, 0xd3u, S3B_PHY_DEF }, { 0x0A94u, 0x0Du, 0x00u, S3B_PHY_DEF }, { 0x0AF4u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x0AF8u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0AFCu, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0AF0u, 0xEFu, 0xd3u, S3B_PHY_DEF },
	{ 0x0204u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x02E4u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x02E8u, 0x7Fu, 0x00u, S3B_PHY_DEF },
	{ 0x02ECu, 0x7Fu, 0x00u, S3B_PHY_DEF }, { 0x0218u, 0x3Eu, 0x00u, S3B_PHY_DEF }, { 0x021Cu, 0x41u, 0x00u, S3B_PHY_DEF },
	{ 0x0220u, 0x41u, 0x00u, S3B_PHY_DEF }, { 0x0224u, 0x7Fu, 0x00u, S3B_PHY_DEF }, { 0x0228u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x022Cu, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0264u, 0x01u, 0x00u, S3B_PHY_DEF }, { 0x0244u, 0xB2u, 0x00u, S3B_PHY_DEF },
	{ 0x0310u, 0x35u, 0x00u, S3B_PHY_DEF }, { 0x02BCu, 0xD0u, 0x00u, S3B_PHY_DEF }, { 0x0254u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x0240u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0260u, 0xA8u, 0x00u, S3B_PHY_DEF }, { 0x0284u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x0290u, 0x02u, 0x00u, S3B_PHY_DEF }, { 0x0604u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x06E4u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x06E8u, 0x7Fu, 0x00u, S3B_PHY_DEF }, { 0x06ECu, 0x7Fu, 0x00u, S3B_PHY_DEF }, { 0x0618u, 0x3Eu, 0x00u, S3B_PHY_DEF },
	{ 0x061Cu, 0x41u, 0x00u, S3B_PHY_DEF }, { 0x0620u, 0x41u, 0x00u, S3B_PHY_DEF }, { 0x0624u, 0x7Fu, 0x00u, S3B_PHY_DEF },
	{ 0x0628u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x062Cu, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0664u, 0x01u, 0x00u, S3B_PHY_DEF },
	{ 0x0644u, 0xB2u, 0x00u, S3B_PHY_DEF }, { 0x0710u, 0x35u, 0x00u, S3B_PHY_DEF }, { 0x06BCu, 0xD0u, 0x00u, S3B_PHY_DEF },
	{ 0x0654u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0640u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0660u, 0xA8u, 0x00u, S3B_PHY_DEF },
	{ 0x0684u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0690u, 0x02u, 0x00u, S3B_PHY_DEF }, { 0x0A04u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x0AE4u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0AE8u, 0x7Fu, 0x00u, S3B_PHY_DEF }, { 0x0AECu, 0x7Fu, 0x00u, S3B_PHY_DEF },
	{ 0x0A18u, 0x3Eu, 0x00u, S3B_PHY_DEF }, { 0x0A1Cu, 0x41u, 0x00u, S3B_PHY_DEF }, { 0x0A20u, 0x41u, 0x00u, S3B_PHY_DEF },
	{ 0x0A24u, 0x7Fu, 0x00u, S3B_PHY_DEF }, { 0x0A28u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0A2Cu, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x0A64u, 0x01u, 0x00u, S3B_PHY_DEF }, { 0x0A44u, 0xB2u, 0x00u, S3B_PHY_DEF }, { 0x0B10u, 0x35u, 0x00u, S3B_PHY_DEF },
	{ 0x0ABCu, 0xD0u, 0x00u, S3B_PHY_DEF }, { 0x0A54u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0A40u, 0x00u, 0x00u, S3B_PHY_DEF },
	{ 0x0A60u, 0xA8u, 0x00u, S3B_PHY_DEF }, { 0x0A84u, 0x00u, 0x00u, S3B_PHY_DEF }, { 0x0A90u, 0x02u, 0x00u, S3B_PHY_DEF },
};

/* Persistent MMIO & quiesce state for Stage 3B-2 */
static vm_offset_t s3b2_csiphy2_va;
static volatile uint32_t s3b2_hw_active;
static volatile uint32_t s3b2_csiphy2_active;

static bool
s3b2_csiphy2_up(uint32_t settle_cnt)
{
	if (s3b2_csiphy2_va == 0) {
		s3b2_csiphy2_va = ml_io_map(S3B2_CSIPHY2_PHYS, S3B2_CSIPHY2_SIZE);
	}
	if (s3b2_csiphy2_va == 0) {
		say("s3b2: CSIPHY2 MMIO map failed\n");
		return false;
	}

	/* 1) Enter CSIPHY2 reset (cam_csiphy_reset: 0x1000=0x01, 10us) */
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL0, 0x01u);
	us(10);

	/* 2) Poll REFGEN_STATUS (0x1184) BIT(7) == 1 (500us step, 10ms timeout) */
	uint32_t refgen = 0u;
	bool refgen_ok = false;
	for (unsigned t = 0; t < 20u; t++) {
		refgen = rd(s3b2_csiphy2_va + S3B_CSIPHY_REFGEN_STATUS);
		if ((refgen & (1u << 7)) != 0u) {
			refgen_ok = true;
			break;
		}
		us(500);
	}
	if (!refgen_ok) {
		say("s3b2: CSIPHY2 REFGEN_STATUS (0x1184) TIMEOUT: val=%#x\n", refgen);
		return false;
	}

	/* 3) Read CSIPHY2 HW revision via SHOW_REV_ID (CTRL6 BIT(1) -> STATUS12..15) */
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL6, 0x02u);
	s3b_csiphy_ver = (rd(s3b2_csiphy2_va + S3B_CSIPHY_CMN_STATUS12) & 0xffu) |
	    ((rd(s3b2_csiphy2_va + S3B_CSIPHY_CMN_STATUS12 + 4u) & 0xffu) << 8) |
	    ((rd(s3b2_csiphy2_va + S3B_CSIPHY_CMN_STATUS12 + 8u) & 0xffu) << 16) |
	    ((rd(s3b2_csiphy2_va + S3B_CSIPHY_CMN_STATUS12 + 12u) & 0xffu) << 24);

	/* 4) Lane enable: 3-trio C-PHY (BIT(1)|BIT(3)|BIT(5) = 0x2A) */
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL5, 0x2au);

	/* 5) Common registers (3PH C-PHY, cam_csiphy_2_3_0_hwreg.h L31-37: 0x108C = 0x0E) */
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL33, 0x00u);
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL35, 0x0eu);
	us(10);
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL7, 0x7au);
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL6, 0x01u);

	/* 6) C-PHY datarate_230_2p8Gsps[36] (cam_csiphy_core.c L1888: runs before csiphy_3ph_reg) */
	for (unsigned i = 0; i < (sizeof(s3b2_csiphy_drate_2p8g) / sizeof(s3b2_csiphy_drate_2p8g[0])); i++) {
		const struct s3b_phy_reg *r = &s3b2_csiphy_drate_2p8g[i];
		uint32_t v;
		if (r->type == S3B_PHY_SETTLE) {
			v = settle_cnt & 0xffu;
		} else if (r->type == S3B_PHY_SETTLE_HI) {
			v = (settle_cnt >> 8) & 0xffu;
		} else {
			v = (uint32_t)r->val;
		}
		wr(s3b2_csiphy2_va + (vm_offset_t)r->off, v);
		if (r->delay_us > 0u) {
			us(r->delay_us);
		}
	}

	/* 7) 3PH C-PHY lane table csiphy_3ph_v2_3_0_reg[72] (incl. 211us delays at 0x02F0/0x06F0/0x0AF0) */
	for (unsigned i = 0; i < (sizeof(s3b2_csiphy_3ph_230) / sizeof(s3b2_csiphy_3ph_230[0])); i++) {
		const struct s3b_phy_reg *r = &s3b2_csiphy_3ph_230[i];
		wr(s3b2_csiphy2_va + (vm_offset_t)r->off, (uint32_t)r->val);
		if (r->delay_us > 0u) {
			us(r->delay_us);
		}
	}

	/* 8) IRQ masks (cam_csiphy_2_3_0_hwreg.h L49-61) */
	for (unsigned i = 0; i < (sizeof(s3b_csiphy_irq_230) / sizeof(s3b_csiphy_irq_230[0])); i++) {
		wr(s3b2_csiphy2_va + (vm_offset_t)s3b_csiphy_irq_230[i].off, s3b_csiphy_irq_230[i].val);
		if (s3b_csiphy_irq_230[i].delay_us > 0u) {
			us(s3b_csiphy_irq_230[i].delay_us);
		}
	}

	/* 9) Exit reset into 3PH C-PHY mission mode: 0x1000 = 0x0E, delay 0xBE8 = 3048 us */
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL0, 0x0eu);
	us(3048);
	__atomic_store_n(&s3b2_csiphy2_active, 1u, __ATOMIC_RELEASE);

	/* 10) Log C-PHY trio status (cam_csiphy_core.c L3201-3221: & 0x1F normal == 0 or 8) */
	uint32_t t0 = rd(s3b2_csiphy2_va + S3B2_CSIPHY_3PH_TRIO0_STATUS) & 0x1fu;
	uint32_t t1 = rd(s3b2_csiphy2_va + S3B2_CSIPHY_3PH_TRIO1_STATUS) & 0x1fu;
	uint32_t t2 = rd(s3b2_csiphy2_va + S3B2_CSIPHY_3PH_TRIO2_STATUS) & 0x1fu;
	say("s3b2: CSIPHY2 3PH refgen=%#x hw_ver=%#08x settle=%u lane_en=0x2a trios=%#x/%#x/%#x\n",
	    refgen, s3b_csiphy_ver, settle_cnt, t0, t1, t2);
	return true;
}

static void
s3b2_csiphy2_down(void)
{
	if (__atomic_load_n(&s3b2_csiphy2_active, __ATOMIC_ACQUIRE) == 0u || s3b2_csiphy2_va == 0) {
		return;
	}
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL33, 0x00u);
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL35, 0x00u);
	us(10);
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL7, 0x00u);
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL6, 0x00u);
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL5, 0x00u);
	wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL0, 0x01u);
	us(10);
	__atomic_store_n(&s3b2_csiphy2_active, 0u, __ATOMIC_RELEASE);
}

static bool
s3b2_ov50e40_stream(const struct s2_bus *bus, bool on)
{
	return s2_i2c_write(bus, NX_S0_I2C_ADDR7, 0x0100u, 2u, on ? 0x01u : 0x00u);
}

static bool
s3b2_ov50e40_set_timing_exp(const struct s2_bus *bus, uint32_t vts, uint32_t exp_lines, uint32_t gain)
{
	/*
	 * Matches disassembled FillExposureSettings in com.zte.sensor.ov50e40_aston.so (0x6950..0x6b90):
	 *   - 0x3506 = (gain >= 0x400) ? 0xfb : 0xf9
	 *   - 0x3840 / 0x380e / 0x380f = 24-bit VTS (mode 8 default 0x02f6 @ 480.85fps -> 0x2f60 @ ~30.05fps)
	 *   - 0x3500 / 0x3501 / 0x3502 = 24-bit exposure lines
	 *   - 0x3508 / 0x3509 = 16-bit analog gain (0x0100 = 1.0x, low bit masked by 0xfe)
	 *   - 0x350a / 0x350b / 0x350c = digital gain 1.0x (0x01, 0x00, 0x00)
	 * Called while sensor is in streamOff (0x0100=0) so writes apply directly on frame 1.
	 */
	if (vts < 758u) {
		vts = 758u;
	}
	if (vts > 65534u) {
		vts = 65534u;
	}
	vts &= ~1u;
	if (exp_lines < 8u) {
		exp_lines = 8u;
	}
	if (exp_lines > vts - 16u) {
		exp_lines = vts - 16u;
	}
	if (gain < 0x0100u) {
		gain = 0x0100u;
	}
	if (gain > 0x3fc0u) {
		gain = 0x3fc0u;
	}
	gain &= ~1u;

	uint8_t r3506 = (gain >= 0x0400u) ? 0xfbu : 0xf9u;
	return s2_i2c_write(bus, NX_S0_I2C_ADDR7, 0x3506u, 2u, r3506) &&
	    s2_i2c_write(bus, NX_S0_I2C_ADDR7, 0x3840u, 2u, (uint8_t)((vts >> 16) & 0xffu)) &&
	    s2_i2c_write(bus, NX_S0_I2C_ADDR7, 0x380eu, 2u, (uint8_t)((vts >> 8) & 0xffu)) &&
	    s2_i2c_write(bus, NX_S0_I2C_ADDR7, 0x380fu, 2u, (uint8_t)(vts & 0xffu)) &&
	    s2_i2c_write(bus, NX_S0_I2C_ADDR7, 0x3500u, 2u, (uint8_t)((exp_lines >> 16) & 0xffu)) &&
	    s2_i2c_write(bus, NX_S0_I2C_ADDR7, 0x3501u, 2u, (uint8_t)((exp_lines >> 8) & 0xffu)) &&
	    s2_i2c_write(bus, NX_S0_I2C_ADDR7, 0x3502u, 2u, (uint8_t)(exp_lines & 0xffu)) &&
	    s2_i2c_write(bus, NX_S0_I2C_ADDR7, 0x3508u, 2u, (uint8_t)((gain >> 8) & 0xffu)) &&
	    s2_i2c_write(bus, NX_S0_I2C_ADDR7, 0x3509u, 2u, (uint8_t)(gain & 0xfeu)) &&
	    s2_i2c_write(bus, NX_S0_I2C_ADDR7, 0x350au, 2u, 0x01u) &&
	    s2_i2c_write(bus, NX_S0_I2C_ADDR7, 0x350bu, 2u, 0x00u) &&
	    s2_i2c_write(bus, NX_S0_I2C_ADDR7, 0x350cu, 2u, 0x00u);
}

static bool
s3b2_ov50e40_set_pattern(const struct s2_bus *bus, uint16_t pat_reg, uint8_t pat_val)
{
	/* zte_ov50e40_aston.bin testPattern (sid=22304): reg=0x5081 (0x00=OFF, 0x80=8-bar colorbar) */
	return s2_i2c_write(bus, NX_S0_I2C_ADDR7, pat_reg, 2u, pat_val);
}

static void
s3b2_log_bayer_quads(const uint8_t *buf, uint32_t width, uint32_t height, uint32_t stride)
{
	uint32_t y0 = (height / 4u) & ~1u;
	uint32_t y1 = ((height * 3u) / 4u) & ~1u;
	uint32_t g0 = width / 16u;
	uint32_t g1 = (width * 3u) / 16u;
	uint64_t sum[4] = { 0, 0, 0, 0 };
	uint64_t d0011 = 0u, d0110 = 0u, cnt = 0u;

	for (uint32_t y = y0; y + 1u < y1; y += 2u) {
		const uint8_t *r0 = buf + (size_t)y * stride;
		const uint8_t *r1 = buf + (size_t)(y + 1u) * stride;
		for (uint32_t g = g0; g < g1; g++) {
			const uint8_t *p0 = r0 + g * 5u;
			const uint8_t *p1 = r1 + g * 5u;
			uint32_t a0[4] = {
				((uint32_t)p0[0] << 2) | (p0[4] & 3u),
				((uint32_t)p0[1] << 2) | ((p0[4] >> 2) & 3u),
				((uint32_t)p0[2] << 2) | ((p0[4] >> 4) & 3u),
				((uint32_t)p0[3] << 2) | ((p0[4] >> 6) & 3u),
			};
			uint32_t a1[4] = {
				((uint32_t)p1[0] << 2) | (p1[4] & 3u),
				((uint32_t)p1[1] << 2) | ((p1[4] >> 2) & 3u),
				((uint32_t)p1[2] << 2) | ((p1[4] >> 4) & 3u),
				((uint32_t)p1[3] << 2) | ((p1[4] >> 6) & 3u),
			};
			for (unsigned k = 0; k < 4u; k += 2u) {
				uint32_t v00 = a0[k], v01 = a0[k + 1u];
				uint32_t v10 = a1[k], v11 = a1[k + 1u];
				sum[0] += v00;
				sum[1] += v01;
				sum[2] += v10;
				sum[3] += v11;
				d0011 += (v00 >= v11) ? (v00 - v11) : (v11 - v00);
				d0110 += (v01 >= v10) ? (v01 - v10) : (v10 - v01);
				cnt++;
			}
		}
	}
	if (cnt == 0u) {
		return;
	}
	uint32_t q00 = (uint32_t)((sum[0] * 100ULL) / cnt);
	uint32_t q01 = (uint32_t)((sum[1] * 100ULL) / cnt);
	uint32_t q10 = (uint32_t)((sum[2] * 100ULL) / cnt);
	uint32_t q11 = (uint32_t)((sum[3] * 100ULL) / cnt);
	uint32_t m0011 = (uint32_t)((d0011 * 100ULL) / cnt);
	uint32_t m0110 = (uint32_t)((d0110 * 100ULL) / cnt);
	say("s3b2[scene]: bayer2x2 q00=%u.%02u q01=%u.%02u q10=%u.%02u q11=%u.%02u mad0011=%u.%02u mad0110=%u.%02u green=%s\n",
	    q00 / 100u, q00 % 100u, q01 / 100u, q01 % 100u, q10 / 100u, q10 % 100u, q11 / 100u, q11 % 100u,
	    m0011 / 100u, m0011 % 100u, m0110 / 100u, m0110 % 100u,
	    m0110 <= m0011 ? "01/10(RGGB/BGGR)" : "00/11(GRBG/GBRG)");
}

static void
nx789j_probe_stage3b2_thread(__unused void *arg, __unused wait_result_t wr_unused)
{
	uint32_t wait_s = 40u;
	uint32_t settle_cnt = 28u;   /* bin settle=14 @ 200MHz -> 28 (0x1c) @ 400MHz csi2phytimer */
	uint32_t vts = 0x2f60u;      /* 12128 lines (~30.05 fps vs factory 758 @ 480.85 fps) */
	uint32_t exp_lines = 0x1800u;/* 6144 lines (~16.86 ms indoor exposure) */
	uint32_t gain = 0x0300u;     /* 3.0x analog gain (0x0100 = 1.0x) */
	uint32_t pat_reg = 0x5081u;
	uint32_t pat_val = 0x80u;    /* OV50E40 standard 8-bar colorbar */
	const char *dev = hakios_soc_device();

	vm_offset_t dma_va = 0;
	vm_size_t dma_bytes = 0;
	bool clks_ready = false, smmu_ready = false, smmu_existed = false;
	bool vana_on = false, vio_on = false, vdig_on = false, mclk_on = false, sensor_streaming = false;
	struct s2_saved_pin p_rst = { 0 }, p_mclk = { 0 };
	struct s2_bus bus = { .name = "CCI0-M1", .sda = NX_S0_GPIO_SDA, .scl = NX_S0_GPIO_SCL };
	uint32_t pre_sgfsr = 0u, post_sgfsr = 0u, post_sgfsynr1 = 0u;
	uint32_t pat_ok = 0u, scene_ok = 0u;
	uint32_t scene_slot = 0u;
	bool have_scene = false;
	struct s3b_frame_stats pat_st = { 0 }, scene_st = { 0 };

	__atomic_store_n(&cam_state_code, 1u, __ATOMIC_RELEASE);
	s3b_ok = 0u;
	s3b_pat_frames = 0u;
	s3b_scene_frames = 0u;
	s3b_fnv = 0u;
	s3b_err = 0u;

	if (!PE_parse_boot_argn("cam_probe_delay", &wait_s, sizeof(wait_s))) {
		(void)PE_parse_boot_argn("dadacam_delay", &wait_s, sizeof(wait_s));
	}
	if (wait_s > 120u) {
		wait_s = 120u;
	}
	(void)PE_parse_boot_argn("cam_probe_settle", &settle_cnt, sizeof(settle_cnt));
	if (settle_cnt < 10u || settle_cnt > 120u) {
		settle_cnt = 28u;
	}
	(void)PE_parse_boot_argn("cam_probe_vts", &vts, sizeof(vts));
	(void)PE_parse_boot_argn("cam_probe_exp", &exp_lines, sizeof(exp_lines));
	(void)PE_parse_boot_argn("cam_probe_gain", &gain, sizeof(gain));
	(void)PE_parse_boot_argn("cam_probe_pat_reg", &pat_reg, sizeof(pat_reg));
	(void)PE_parse_boot_argn("cam_probe_pat_val", &pat_val, sizeof(pat_val));

	probe_sleep_s_interruptible(wait_s);
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
		__atomic_store_n(&cam_state_code, 4u, __ATOMIC_RELEASE);
		thread_terminate(current_thread());
		return;
	}

	uint32_t slot_stride = (S3B2_OV50E40_FRAME_BYTES + 4095u) & ~4095u;
	dma_bytes = round_page((vm_size_t)slot_stride * 2u);

	say("=== NX789J SM8750 Camera Stage 3B-2 OV50E40 start (dev=%s, delay=%us, 1280x720 3-trio C-PHY RAW10, settle=%u, vts=%u, exp=%u, gain=%#x) ===\n",
	    dev != NULL ? dev : "unknown", wait_s, settle_cnt, vts, exp_lines, gain);

	/* 1) Allocate dual ping-pong contiguous DMA pool (freed immediately after export copy) */
	if (kmem_alloc_contig(kernel_map, &dma_va, dma_bytes, PAGE_MASK, 0, 0,
	    KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
		say("s3b2: kmem_alloc_contig(%zu B) FAILED\n", (size_t)dma_bytes);
		s3b_err = 10u;
		goto out;
	}
	uint64_t pa0 = kvtophys(dma_va);
	uint64_t pa1 = kvtophys(dma_va + slot_stride);
	if (pa0 == 0 || pa1 == 0 || (pa0 & 0xffULL) != 0 || (pa1 & 0xffULL) != 0 ||
	    (pa0 >> 40) != 0 || (pa1 >> 40) != 0) {
		say("s3b2: invalid DMA PA pa0=%#llx pa1=%#llx\n",
		    (unsigned long long)pa0, (unsigned long long)pa1);
		s3b_err = 11u;
		goto out;
	}
	memset((void *)dma_va, 0x5a, dma_bytes);
	s3_cache_civac(dma_va, dma_bytes);
	say("s3b2: DMA pool ready: pa0=%#llx pa1=%#llx (%zu KiB, poisoned 0x5a)\n",
	    (unsigned long long)pa0, (unsigned long long)pa1, (size_t)(dma_bytes >> 10));

	/* 2) Bring up combined CAMBISTMCLKCC + CAMCC (incl. csi2phytimer/csiphy2) clocks */
	__atomic_store_n(&s3b2_hw_active, 1u, __ATOMIC_RELEASE);
	if (!s3b_clocks_up_phy(&s3b_clk_ctx, 2u)) {
		goto out;
	}
	clks_ready = true;
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
		goto out;
	}

	/* 3) Power up rear main OV50E40 (strict zte_ov50e40_aston.bin pwrup; NEVER touch OIS ldom7/gpio111) */
	if (!s2_pin_save(&p_rst, NX_S0_GPIO_RESET) || !s2_pin_save(&p_mclk, NX_S0_GPIO_MCLK)) {
		s3b_err = 12u;
		goto out;
	}
	s2_rst0_va = p_rst.va;
	s2_rst0_orig_cfg = p_rst.cfg;

	s2_pin_out(&p_rst, false);
	__atomic_store_n(&s2_rst0_active, 1u, __ATOMIC_RELEASE);
	us(1000);
	vana_on = hakios_rpmh_regulator("ldom3", 2800u, true, 0u);
	if (!vana_on) {
		say("s3b2: ov50e40 ldom3 (2800 mV) NOT VOTED\n");
		s3b_err = 13u;
		goto out;
	}
	us(1000);
	vio_on = hakios_rpmh_regulator("ldom5", 1800u, true, 0u);
	if (!vio_on) {
		say("s3b2: ov50e40 ldom5 (1800 mV) NOT VOTED\n");
		s3b_err = 14u;
		goto out;
	}
	us(1000);
	vdig_on = hakios_rpmh_regulator("ldom1", 1104u, true, 7u);
	if (!vdig_on) {
		say("s3b2: ov50e40 ldom1 (1104 mV NPM) NOT VOTED\n");
		s3b_err = 15u;
		goto out;
	}
	us(1000);
	mclk_on = stage2_mclk_on(2u, S2_MCLK2_RCG, S2_MCLK2_CBCR, &p_mclk,
	    s3b_clk_ctx.use_24mhz, &s2_s0_mclk_ones);
	us(5000);
	s2_pin_out(&p_rst, true);
	us(10000);

	/* 4) Verify OV50E40 Chip ID (0x300b == 0x5045), program init[823] + mode8[352], hold streamOff (LP-11) */
	if (!s2_bus_take(&bus, &s2_s0_bus_idle)) {
		s3b_err = 16u;
		goto out;
	}
	uint16_t cid = 0u;
	if (!s2_i2c_read(&bus, NX_S0_I2C_ADDR7, NX_S0_ID_REG, 2u, &cid, 2u) || cid != NX_S0_ID_EXPECTED) {
		say("s3b2: OV50E40 Chip ID mismatch/fail: got=%#06x exp=0x5045 (mclk_ok=%u)\n",
		    cid, mclk_on ? 1u : 0u);
		s3b_err = 17u;
		goto out;
	}
	s2_s0_id = cid;
	s2_s0_ok = 1u;
	for (unsigned i = 0; i < (sizeof(s3b2_ov50e40_init) / sizeof(s3b2_ov50e40_init[0])); i++) {
		if (!s2_i2c_write(&bus, NX_S0_I2C_ADDR7, s3b2_ov50e40_init[i].reg, 2u, s3b2_ov50e40_init[i].val)) {
			say("s3b2: OV50E40 init write failed at idx=%u reg=%#06x\n", i, s3b2_ov50e40_init[i].reg);
			s3b_err = 18u;
			goto out;
		}
		if (i == 0u && s3b2_ov50e40_init[i].reg == 0x0103u && s3b2_ov50e40_init[i].val == 0x01u) {
			us(5000); /* Mandatory soft-reset recovery before subsequent I2C writes */
		}
	}
	for (unsigned i = 0; i < (sizeof(s3b2_ov50e40_mode8) / sizeof(s3b2_ov50e40_mode8[0])); i++) {
		if (!s2_i2c_write(&bus, NX_S0_I2C_ADDR7, s3b2_ov50e40_mode8[i].reg, 2u, s3b2_ov50e40_mode8[i].val)) {
			say("s3b2: OV50E40 mode8 write failed at idx=%u reg=%#06x\n", i, s3b2_ov50e40_mode8[i].reg);
			s3b_err = 19u;
			goto out;
		}
	}
	if (!s3b2_ov50e40_set_timing_exp(&bus, vts, exp_lines, gain) ||
	    !s3b2_ov50e40_stream(&bus, false)) {
		s3b_err = 20u;
		goto out;
	}
	say("s3b2: OV50E40 id=0x%04x init(823)+mode8(352) OK (vts=%u ~30fps, exp=%u, gain=%#x), held in LP-11\n",
	    cid, vts, exp_lines, gain);

	/* 5) Configure SMMU SID=0x1c00 bypass + map CSID-Lite 0 / VFE-Lite 0 */
	if (!s3_smmu_bypass_up(&smmu_existed, &pre_sgfsr)) {
		s3b_err = 21u;
		goto out;
	}
	smmu_ready = true;

	if (s3_csid_va == 0) {
		s3_csid_va = ml_io_map(S3_CSID_LITE0_PHYS, S3_CSID_LITE0_SIZE);
	}
	if (s3_vfe_va == 0) {
		s3_vfe_va = ml_io_map(S3_VFE_LITE0_PHYS, S3_VFE_LITE0_SIZE);
	}
	if (s3_csid_va == 0 || s3_vfe_va == 0) {
		s3b_err = 22u;
		goto out;
	}
	s3a_csidver = rd(s3_csid_va + S3_CSID_HW_VERSION);
	s3a_vfever = rd(s3_vfe_va + S3_VFE_HW_VERSION);

	/* 6) Bring up CSIPHY2 (3-trio C-PHY v2.3.0) FIRST while OV50E40 sits cleanly in LP-11 */
	if (!s3b2_csiphy2_up(settle_cnt)) {
		s3b_err = 23u;
		goto out;
	}

	/* 7) Reset CSID-Lite 0 AFTER CSIPHY2 is stable (eliminates cam4 Phase A initial RUP/AUP race) */
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);
	wr(s3_csid_va + S3_CSID_TOP_IRQ_MASK, S3_CSID_TOP_RST_DONE | S3_CSID_TOP_BUF_DONE | S3_CSID_TOP_RDI0_IRQ | S3_CSID_TOP_RX_IRQ);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_MASK, S3_CSID_BUF_DONE_RDI0);
	wr(s3_csid_va + S3_CSID_RST_CFG, (1u << 4) | 1u);
	wr(s3_csid_va + S3_CSID_RST_CMD, (1u << 0) | (1u << 2));
	bool rst_ok = false;
	for (unsigned i = 0; i < 1000u; i++) {
		if ((rd(s3_csid_va + S3_CSID_TOP_IRQ_STATUS) & S3_CSID_TOP_RST_DONE) != 0u) {
			rst_ok = true;
			break;
		}
		us(100);
	}
	if (!rst_ok) {
		say("s3b2: CSID-Lite 0 reset TIMEOUT\n");
		s3b_err = 24u;
		goto out;
	}
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, S3_CSID_TOP_RST_DONE);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);

	/* 8) Configure VFE-Lite 0 WM0 (1280x720 RAW10 = 1,152,000 B) + CSID-Lite 0 external CSIPHY2 C-PHY */
	wr(s3_vfe_va + S3_VFE_BUS_WM_CGC_OVERRIDE, 0x07ffffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM_TEST_BUS_CTRL, 0u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_ADDR, (uint32_t)(pa0 >> 8));
	wr(s3_vfe_va + S3_VFE_BUS_WM0_FRAME_INCR, S3B2_OV50E40_FRAME_BYTES >> 8);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_CFG_0, 0xffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_CFG_2, 0xffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_PACKER_CFG, 0u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IRQ_SUB_PERIOD, 0u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IRQ_SUB_PATTERN, 1u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_MMU_PREF_CFG, 1u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_MMU_PREF_MAX, 0xffffffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_CFG, S3_VFE_WM_CFG_EN | S3_VFE_WM_CFG_FRAME_MODE);

	wr(s3_csid_va + S3_CSID_CSI2_RX_CFG0, S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO);
	wr(s3_csid_va + S3_CSID_CSI2_RX_CFG1, 1u | (1u << 6)); /* ECC_CORRECTION_EN | MISR_EN */

	uint32_t rdi0_cfg0 = (1u << 5) | (1u << 6) | (1u << 8) |
	    (0xfu << 12) | (0x2bu << 16) | (0u << 22) | (0u << 27);
	wr(s3_csid_va + S3_CSID_RDI0_CFG0, rdi0_cfg0);
	wr(s3_csid_va + S3_CSID_RDI0_CFG1, 1u << 15);
	wr(s3_csid_va + S3_CSID_RDI0_CTRL, 0u);
	wr(s3_csid_va + S3_CSID_RDI0_CFG0, rdi0_cfg0 | (1u << 31));

	wr(s3_csid_va + S3_CSID_TOP_IRQ_MASK, S3_CSID_TOP_RST_DONE | S3_CSID_TOP_BUF_DONE | S3_CSID_TOP_RDI0_IRQ | S3_CSID_TOP_RX_IRQ);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_MASK, S3_CSID_BUF_DONE_RDI0);
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_MASK, 0x0fffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_MASK, 0x3fffffffu);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);

	wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD, S3_CSID_LITE_RUP_RDI0 | S3_CSID_LITE_AUP_RDI0);
	wr(s3_csid_va + S3_CSID_RDI0_CTRL, 1u);
	__atomic_store_n(&s3_streaming, 1u, __ATOMIC_RELEASE);

	/* 9) Phase A: OV50E40 on-chip colorbar (0x5081=0x80 -> streamOn -> capture >=2 frames -> streamOff) */
	uint32_t cur_slot = 0u, pat_slot = 0u;
	uint32_t sof = 0u, eof = 0u, rup = 0u, top_i = 0u, rx_i = 0u, rdi_i = 0u;
	if (!s3b2_ov50e40_set_pattern(&bus, (uint16_t)pat_reg, (uint8_t)pat_val) ||
	    !s3b2_ov50e40_stream(&bus, true)) {
		s3b_err = 25u;
		goto out;
	}
	sensor_streaming = true;

	s3b_pat_frames = s3b_capture_frames_ex(pa0, pa1, 2u, 2000u, &cur_slot, &pat_slot,
	    &sof, &eof, &rup, &top_i, &rx_i, &rdi_i, true);
	(void)s3b2_ov50e40_stream(&bus, false);
	sensor_streaming = false;
	us(45000); /* >1 frame @ 30fps so any in-flight MIPI frame drains cleanly */

	uint32_t pat_pkts = rd(s3_csid_va + S3_CSID_CSI2_RX_TOTAL_PKTS);
	uint32_t pat_ecc = rd(s3_csid_va + S3_CSID_CSI2_RX_STATS_ECC);
	uint32_t pat_crc = rd(s3_csid_va + S3_CSID_CSI2_RX_TOTAL_CRC_ERR);
	uint32_t pat_misr0 = rd(s3_csid_va + S3_CSID_CSI2_RX_LANE0_MISR);
	uint32_t pat_t0 = rd(s3b2_csiphy2_va + S3B2_CSIPHY_3PH_TRIO0_STATUS) & 0x1fu;
	uint32_t pat_t1 = rd(s3b2_csiphy2_va + S3B2_CSIPHY_3PH_TRIO1_STATUS) & 0x1fu;
	uint32_t pat_t2 = rd(s3b2_csiphy2_va + S3B2_CSIPHY_3PH_TRIO2_STATUS) & 0x1fu;
	uint32_t pat_sgfsr = rd(s3_smmu_va + S3_SMMU_SGFSR);
	uint32_t pat_sf = (pat_sgfsr != 0u && pat_sgfsr != pre_sgfsr) ? pat_sgfsr : 0u;

	say("s3b2[pat]: frames=%u/2 slot=%u sof=%u eof=%u rup=%u pkts=%u ecc=%u crc=%u rx_irq=%#x rdi_irq=%#x misr0=%#x trios=%#x/%#x/%#x sf=%#x\n",
	    s3b_pat_frames, pat_slot, sof, eof, rup, pat_pkts, pat_ecc, pat_crc,
	    rx_i, rdi_i, pat_misr0, pat_t0, pat_t1, pat_t2, pat_sf);

	if (s3b_pat_frames >= 2u) {
		vm_offset_t pva = dma_va + (vm_offset_t)pat_slot * slot_stride;
		s3_cache_civac(pva, S3B2_OV50E40_FRAME_BYTES);
		s3b_analyze_raw10((const uint8_t *)pva, S3B2_OV50E40_WIDTH, S3B2_OV50E40_HEIGHT,
		    S3B2_OV50E40_STRIDE, S3B2_OV50E40_FRAME_BYTES, &pat_st);
		pat_ok = (pat_ecc == 0u && pat_crc == 0u && pat_sf == 0u &&
		    pat_st.nz_pct > 0u && pat_st.chg_bytes >= (S3B2_OV50E40_FRAME_BYTES * 9u) / 10u) ? 1u : 0u;
		say("s3b2[pat]: px min=%u max=%u mean=%u.%02u std=%u.%02u nz=%u%% chg=%u bars=%u edges=%u fnv=0x%08x ok=%u\n",
		    pat_st.min_px, pat_st.max_px, pat_st.mean_x100 / 100u, pat_st.mean_x100 % 100u,
		    pat_st.std_x100 / 100u, pat_st.std_x100 % 100u, pat_st.nz_pct, pat_st.chg_bytes,
		    pat_st.bars, pat_st.edges, pat_st.fnv, pat_ok);
		say("s3b2[pat]: bar_avg[0..7]=%u,%u,%u,%u,%u,%u,%u,%u\n",
		    pat_st.bar_avg[0], pat_st.bar_avg[1], pat_st.bar_avg[2], pat_st.bar_avg[3],
		    pat_st.bar_avg[4], pat_st.bar_avg[5], pat_st.bar_avg[6], pat_st.bar_avg[7]);
	} else {
		say("s3b2[pat]: NO FRAMES (phy_cmn0=%#x camif=%#x/%#x)\n",
		    rd(s3b2_csiphy2_va + S3B_CSIPHY_CMN_STATUS0),
		    rd(s3_csid_va + S3_CSID_RDI0_DEBUG_CAMIF0),
		    rd(s3_csid_va + S3_CSID_RDI0_DEBUG_CAMIF1));
	}

	/* 10) Phase B: Re-poison DMA pool, disable colorbar (0x5081=0x00), capture >=4 real optical scene frames */
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
		goto out;
	}
	memset((void *)dma_va, 0x5a, dma_bytes);
	s3_cache_civac(dma_va, dma_bytes);

	cur_slot = 0u;
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_ADDR, (uint32_t)(pa0 >> 8));
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);
	wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD, S3_CSID_LITE_AUP_RDI0);

	if (!s3b2_ov50e40_set_pattern(&bus, (uint16_t)pat_reg, 0x00u) ||
	    !s3b2_ov50e40_set_timing_exp(&bus, vts, exp_lines, gain) ||
	    !s3b2_ov50e40_stream(&bus, true)) {
		s3b_err = 26u;
		goto out;
	}
	sensor_streaming = true;

	s3b_scene_frames = s3b_capture_frames_ex(pa0, pa1, 4u, 2500u, &cur_slot, &scene_slot,
	    &sof, &eof, &rup, &top_i, &rx_i, &rdi_i, true);
	(void)s3b2_ov50e40_stream(&bus, false);
	sensor_streaming = false;
	us(45000);

	uint32_t sc_pkts = rd(s3_csid_va + S3_CSID_CSI2_RX_TOTAL_PKTS);
	uint32_t sc_ecc = rd(s3_csid_va + S3_CSID_CSI2_RX_STATS_ECC);
	uint32_t sc_crc = rd(s3_csid_va + S3_CSID_CSI2_RX_TOTAL_CRC_ERR);
	uint32_t sc_misr0 = rd(s3_csid_va + S3_CSID_CSI2_RX_LANE0_MISR);
	uint32_t sc_t0 = rd(s3b2_csiphy2_va + S3B2_CSIPHY_3PH_TRIO0_STATUS) & 0x1fu;
	uint32_t sc_t1 = rd(s3b2_csiphy2_va + S3B2_CSIPHY_3PH_TRIO1_STATUS) & 0x1fu;
	uint32_t sc_t2 = rd(s3b2_csiphy2_va + S3B2_CSIPHY_3PH_TRIO2_STATUS) & 0x1fu;

	/* 11) Strict reverse teardown BEFORE analyzing/publishing so hardware & rails are idle */
	s3_pipeline_stop();
	s3b2_csiphy2_down();

	post_sgfsr = rd(s3_smmu_va + S3_SMMU_SGFSR);
	post_sgfsynr1 = rd(s3_smmu_va + S3_SMMU_SGFSYNR1);
	uint32_t cam_smmu_fault = (post_sgfsr != 0u && post_sgfsr != pre_sgfsr &&
	    (post_sgfsynr1 & 0x7fffu) == S3_CAM_IFE_SID) ? post_sgfsr : 0u;
	s3a_smmu_fault = cam_smmu_fault;

	s3_smmu_bypass_down(smmu_existed);
	smmu_ready = false;

	s2_bus_give_back(&bus);
	stage2_mclk_off(S2_MCLK2_RCG, S2_MCLK2_CBCR, &p_mclk);
	mclk_on = false;
	us(2000);
	if (p_rst.saved) {
		s2_pin_out(&p_rst, false);
		us(1000);
	}
	if (vdig_on) {
		(void)hakios_rpmh_regulator("ldom1", 0u, false, 0u);
		vdig_on = false;
		us(1000);
	}
	if (vio_on) {
		(void)hakios_rpmh_regulator("ldom5", 0u, false, 0u);
		vio_on = false;
		us(1000);
	}
	if (vana_on) {
		(void)hakios_rpmh_regulator("ldom3", 0u, false, 0u);
		vana_on = false;
		us(1000);
	}
	s2_pin_restore(&p_rst);
	__atomic_store_n(&s2_rst0_active, 0u, __ATOMIC_RELEASE);

	s3b_clocks_down(&s3b_clk_ctx);
	clks_ready = false;
	__atomic_store_n(&s3b2_hw_active, 0u, __ATOMIC_RELEASE);

	say("s3b2[scene]: frames=%u/4 slot=%u sof=%u eof=%u rup=%u pkts=%u ecc=%u crc=%u rx_irq=%#x rdi_irq=%#x misr0=%#x trios=%#x/%#x/%#x sgfsr=%#x(synr1=%#x)\n",
	    s3b_scene_frames, scene_slot, sof, eof, rup, sc_pkts, sc_ecc, sc_crc,
	    rx_i, rdi_i, sc_misr0, sc_t0, sc_t1, sc_t2, cam_smmu_fault, post_sgfsynr1);

	/* 12) Validate settled scene frame, export to /dev/redwood-camera, immediately free DMA pool */
	if (s3b_scene_frames >= 3u) {
		vm_offset_t sva = dma_va + (vm_offset_t)scene_slot * slot_stride;
		s3_cache_civac(sva, S3B2_OV50E40_FRAME_BYTES);
		s3b_analyze_raw10((const uint8_t *)sva, S3B2_OV50E40_WIDTH, S3B2_OV50E40_HEIGHT,
		    S3B2_OV50E40_STRIDE, S3B2_OV50E40_FRAME_BYTES, &scene_st);
		s3b2_log_bayer_quads((const uint8_t *)sva, S3B2_OV50E40_WIDTH, S3B2_OV50E40_HEIGHT,
		    S3B2_OV50E40_STRIDE);
		s3b_fnv = scene_st.fnv;
		scene_ok = (sc_ecc == 0u && sc_crc == 0u && cam_smmu_fault == 0u &&
		    scene_st.nz_pct > 0u && scene_st.chg_bytes >= (S3B2_OV50E40_FRAME_BYTES * 9u) / 10u) ? 1u : 0u;
		have_scene = true;

		say("s3b2[scene]: px min=%u max=%u mean=%u.%02u std=%u.%02u nz=%u%% chg=%u/%u fnv=0x%08x ok=%u\n",
		    scene_st.min_px, scene_st.max_px, scene_st.mean_x100 / 100u, scene_st.mean_x100 % 100u,
		    scene_st.std_x100 / 100u, scene_st.std_x100 % 100u, scene_st.nz_pct,
		    scene_st.chg_bytes, S3B2_OV50E40_FRAME_BYTES, scene_st.fnv, scene_ok);

		struct nx_cam_export_hdr hdr = {
			.magic = { 'R', 'W', 'C', 'F' },
			.version = 1u,
			.width = S3B2_OV50E40_WIDTH,
			.height = S3B2_OV50E40_HEIGHT,
			.stride = S3B2_OV50E40_STRIDE,
			.format = 0x2bu,
			.cfa = S3B2_OV50E40_CFA_BGGR,
			.frame_bytes = S3B2_OV50E40_FRAME_BYTES,
			.fnv = scene_st.fnv,
			.pat_ok = pat_ok,
			.scene_ok = scene_ok,
			.min_px = scene_st.min_px,
			.max_px = scene_st.max_px,
			.mean_x100 = scene_st.mean_x100,
			.std_x100 = scene_st.std_x100,
			.reserved = 0u,
		};
		if (!nx_camdev_publish(&hdr, (const uint8_t *)sva, S3B2_OV50E40_FRAME_BYTES)) {
			s3b_err = 27u;
		}
	} else {
		s3b_err = 28u;
		say("s3b2[scene]: insufficient frames (%u/4)\n", s3b_scene_frames);
	}

	s3b_ok = (pat_ok != 0u && scene_ok != 0u && have_scene && s3b_err == 0u) ? 1u : 0u;

out:
	if (sensor_streaming && bus.taken) {
		(void)s3b2_ov50e40_stream(&bus, false);
		sensor_streaming = false;
		us(20000);
	}
	if (__atomic_load_n(&s3_streaming, __ATOMIC_ACQUIRE) != 0u) {
		s3_pipeline_stop();
	}
	if (__atomic_load_n(&s3b2_csiphy2_active, __ATOMIC_ACQUIRE) != 0u) {
		s3b2_csiphy2_down();
	}
	if (smmu_ready) {
		s3_smmu_bypass_down(smmu_existed);
	}
	if (bus.taken) {
		s2_bus_give_back(&bus);
	}
	if (mclk_on) {
		stage2_mclk_off(S2_MCLK2_RCG, S2_MCLK2_CBCR, &p_mclk);
		us(2000);
	} else if (p_mclk.saved) {
		s2_pin_restore(&p_mclk);
	}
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
	if (p_rst.saved) {
		s2_pin_restore(&p_rst);
	}
	__atomic_store_n(&s2_rst0_active, 0u, __ATOMIC_RELEASE);
	if (clks_ready) {
		s3b_clocks_down(&s3b_clk_ctx);
	}
	__atomic_store_n(&s3b2_hw_active, 0u, __ATOMIC_RELEASE);
	if (dma_va != 0) {
		kmem_free(kernel_map, dma_va, dma_bytes);
		dma_va = 0;
		say("s3b2: DMA pool freed (%zu KiB, dma_held=0)\n", (size_t)(dma_bytes >> 10));
	}
	__atomic_store_n(&cam_state_code,
	    __atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u ? 4u : 2u, __ATOMIC_RELEASE);
	say("=== NX789J SM8750 Camera Stage 3B-2 done: ok=%u pat=%u(ok=%u) scene=%u(ok=%u) fnv=0x%08x err=%u ===\n",
	    s3b_ok, s3b_pat_frames, pat_ok, s3b_scene_frames, scene_ok, s3b_fnv, s3b_err);
	thread_terminate(current_thread());
}

/*
 * ============================================================================
 * Stage 4 (`cam=5`, no `cam_probe`): RedMagic 10 Pro (NX789J, SM8750) Live
 * Multi-Sensor On-Demand Streaming Camera Driver for iOS 26 (`cameracaptured`)
 *   Device   : /dev/redwood-camera (ABI contract in <sys/redwood_camera.h>)
 *   Sensor 1 : Rear Wide OV50E40_ASTON (CCI0-M1 0x36, MCLK2 24 MHz GPIO91,
 *              eGPIO RST GPIO3, ldom3 2.8V / ldom5 1.8V / ldom1 1.104V NPM,
 *              CSIPHY2 @ 0x0adad000 3-trio C-PHY, mode 7 1920x1080@30fps BGGR
 *              93.8% full FOV; optional cam_wide_720p=1 fallback to mode 8)
 *              + DW9784 VCM Autofocus & OIS Centering (CCI0-M1 0x72, GPIO111,
 *              ldom7 2.96V NPM, soft-landing <=32 code/step; cam_af=0 kill-switch)
 *   Sensor 2 : Front Under-Display OV16A1Q_ASTON (CCI1-M0 0x10, MCLK4 24 MHz GPIO93,
 *              GPIO5 VDIG4 / GPIO4 VANA4 / ldom5 1.8V / GPIO7 RST,
 *              CSIPHY3 @ 0x0adaf000 4-lane D-PHY, mode 1 2304x1728@30fps GBRG)
 *   Sensor 3 : Rear Ultra-Wide OV50D40_ASTON (CCI0-M0 0x22, MCLK1 24 MHz GPIO90,
 *              GPIO2 VANA1 / ldom2 1.056V NPM / ldom5 1.8V / GPIO15 RST,
 *              CSIPHY1 @ 0x0adab000 4-lane D-PHY deskew=1, mode 1 3840x2160@30fps BGGR)
 *
 * Lifecycle & Guardrails:
 *   - Boot (`cam=5`): registers `/dev/redwood-camera` ONLY (ZERO HW power-up,
 *     ZERO MMIO writes, ZERO DMA allocation -> `active=0 dma_held=0`).
 *   - `open()`, `REDWOOD_CAMERA_SENSOR`, `CAMIOC_G_INFO`, 120B header-only `read()`:
 *     ZERO HW power-up.
 *   - First `CAMIOC_CAPTURE` (or full-frame `read()`): lazily powers up active sensor.
 *   - `close()`, `CAMIOC_STOP`, sensor switch, capture error/timeout, OR 3 s watchdog:
 *     soft-parks DW9784 VCM, strict reverse teardown + `kmem_free` DMA (`active=0 dma_held=0`).
 *   - Shared rails (`ldog3/ldoi3/ldof1/mmcx.lvl/mxc.lvl/MM0`) NEVER disabled/zeroed;
 *     SMMU teardown clears SMR VALID=0 ONLY (ZERO S2CR writes); ZERO `ml_io_unmap`.
 *   - ZERO floating-point instructions (FP_ARITH=0).
 * ============================================================================
 */

#define NX_LIVE_IDLE_TIMEOUT_MS         3000u

struct nx_live_sensor_spec {
	uint32_t        sensor;
	const char      *name;
	uint32_t        width;
	uint32_t        height;
	uint32_t        stride;
	uint32_t        frame_bytes;
	uint32_t        bayer;          /* 0=RGGB, 1=GRBG, 2=GBRG, 3=BGGR */
	uint32_t        black;
	uint32_t        line_ns;
	uint32_t        gain_unity;
	uint32_t        gain_max;
	uint32_t        fll_min;
	uint32_t        fll_max;
	uint32_t        margin;
	uint32_t        fps_milli;
	uint32_t        init_vts;
	uint32_t        init_exp;
	uint32_t        init_gain;
	uint32_t        phy_idx;        /* 1=CSIPHY1, 2=CSIPHY2, 3=CSIPHY3 */
	bool            is_cphy;
	uint8_t         lane_en;        /* 0x2a (3-trio C-PHY), 0xd5 (4-lane D-PHY) */
	bool            enable_skew;    /* >1.5 Gbps D-PHY deskew calibration */
	uint32_t        settle_default;
	uint32_t        rx_cfg0;
	uint32_t        mclk_idx;       /* 1, 2, or 4 */
	uint32_t        mclk_rcg;
	uint32_t        mclk_cbcr;
	uint32_t        gpio_mclk;
	uint32_t        gpio_rst;
	const char      *bus_name;
	uint32_t        gpio_sda;
	uint32_t        gpio_scl;
	uint8_t         addr7;
	uint16_t        id_reg;
	uint16_t        id_expected;
	uint32_t        tbl_id;         /* sensor mode table selector (0/1/2/3/4/7/8 for OV50E40; 0/1/2 for OV50D40) */
	uint32_t        vbi_vcm_steps;  /* max DW9784 soft-steps per VBI so slewing fits inside frame VBI */
	uint32_t        pd_width;       /* optional CSID RDI1 2PD stream width (0 = no hardware PDAF) */
	uint32_t        pd_height;
	uint32_t        pd_stride;
	uint32_t        pd_bytes;
	bool            csid_crop_en;   /* CSID-Lite 0 RDI0 hardware H/V crop (decode_fmt=RAW10 + MIPI pack) */
	uint16_t        crop_x_start;   /* Inclusive start pixel (4-pixel aligned for Bayer + MIPI RAW10) */
	uint16_t        crop_x_end;     /* Inclusive end pixel (output width = end - start + 1) */
	uint16_t        crop_y_start;   /* Inclusive start line (2-line aligned for Bayer phase) */
	uint16_t        crop_y_end;     /* Inclusive end line (output height = end - start + 1) */
	uint32_t        sensor_height;  /* Active sensor readout lines before CSID V-crop (0 => height) */
	uint32_t        exp_frame_delay;/* exposure shadow latency in frames (2 for OV 0x3208=0xA0 delayed launch, 1 for OV02F10) */
};

static const struct nx_live_sensor_spec nx_spec_macro = {
	.sensor = 0u, .name = "OV02F10",
	.width = S3B_OV02F10_WIDTH, .height = S3B_OV02F10_HEIGHT,
	.stride = S3B_OV02F10_STRIDE, .frame_bytes = S3B_OV02F10_FRAME_BYTES,
	.bayer = 2u, .black = 64u, .line_ns = 26063u, /* stock mode 0: 1600x1200@30.07fps GBRG */
	.gain_unity = 0x10u, .gain_max = 0xf8u,
	.fll_min = 1276u, .fll_max = 26880u, .margin = 4u, .fps_milli = 30070u,
	.init_vts = 1276u, .init_exp = 640u, .init_gain = 0x40u,
	.phy_idx = 0u, .is_cphy = false, .lane_en = 0x81u, .enable_skew = false,
	.settle_default = 30u, .rx_cfg0 = S3B_CSID_RX_CFG0_CSIPHY0_1LN,
	.mclk_idx = 0u, .mclk_rcg = S2_MCLK0_RCG, .mclk_cbcr = S2_MCLK0_CBCR,
	.gpio_mclk = NX_S3_GPIO_MCLK, .gpio_rst = NX_S3_GPIO_RESET,
	.bus_name = "CCI0-M0", .gpio_sda = NX_S3_GPIO_SDA, .gpio_scl = NX_S3_GPIO_SCL,
	.addr7 = NX_S3_I2C_ADDR7, .id_reg = NX_S3_ID_REG, .id_expected = NX_S3_ID_EXPECTED,
	.tbl_id = 0u, .vbi_vcm_steps = 0u, .exp_frame_delay = 1u,
};

static const struct nx_live_sensor_spec nx_spec_wide_12mp = {
	.sensor = 1u, .name = "OV50E40",
	.width = 4096u, .height = 3072u, .stride = 5120u, .frame_bytes = 15728640u,
	.bayer = 0u, .black = 64u, .line_ns = 5333u, /* stock mode 1: 4096x3072@30.00fps 100% 4:3 FOV RGGB */
	.gain_unity = 256u, .gain_max = 16320u,
	.fll_min = 6250u, .fll_max = 65534u, .margin = 16u, .fps_milli = 30000u,
	.init_vts = 6250u, .init_exp = 3125u, .init_gain = 768u,
	.phy_idx = 2u, .is_cphy = true, .lane_en = 0x2au, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO,
	.mclk_idx = 2u, .mclk_rcg = S2_MCLK2_RCG, .mclk_cbcr = S2_MCLK2_CBCR,
	.gpio_mclk = NX_S0_GPIO_MCLK, .gpio_rst = NX_S0_GPIO_RESET,
	.bus_name = "CCI0-M1", .gpio_sda = NX_S0_GPIO_SDA, .gpio_scl = NX_S0_GPIO_SCL,
	.addr7 = NX_S0_I2C_ADDR7, .id_reg = NX_S0_ID_REG, .id_expected = NX_S0_ID_EXPECTED,
	.tbl_id = 1u, .vbi_vcm_steps = 8u, .exp_frame_delay = 2u,
	.pd_width = 4096u, .pd_height = 768u, .pd_stride = 5120u, .pd_bytes = 3932160u,
};

static const struct nx_live_sensor_spec nx_spec_wide_isz2x = {
	.sensor = 1u, .name = "OV50E40-ISZ2x-M0",
	/* Stock Mode 0 (8192x6144@20fps 50MP on-chip QBC Remosaic, same 1931 MHz 3-trio C-PHY)
	 * + CSID-Lite 0 RDI0 hardware center crop [2048..6143] x [1536..4607] -> true 12.5MP 1x1 2x zoom! */
	.width = 4096u, .height = 3072u, .stride = 5120u, .frame_bytes = 15728640u,
	.bayer = 0u, .black = 64u, .line_ns = 7334u, /* llp=550, vt_pclk=74.998MHz, fll=6818 -> 20.00fps */
	.gain_unity = 256u, .gain_max = 16320u,
	.fll_min = 6818u, .fll_max = 65534u, .margin = 16u, .fps_milli = 20000u,
	.init_vts = 6818u, .init_exp = 3408u, .init_gain = 768u,
	.phy_idx = 2u, .is_cphy = true, .lane_en = 0x2au, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO,
	.mclk_idx = 2u, .mclk_rcg = S2_MCLK2_RCG, .mclk_cbcr = S2_MCLK2_CBCR,
	.gpio_mclk = NX_S0_GPIO_MCLK, .gpio_rst = NX_S0_GPIO_RESET,
	.bus_name = "CCI0-M1", .gpio_sda = NX_S0_GPIO_SDA, .gpio_scl = NX_S0_GPIO_SCL,
	.addr7 = NX_S0_I2C_ADDR7, .id_reg = NX_S0_ID_REG, .id_expected = NX_S0_ID_EXPECTED,
	.tbl_id = 0u, .vbi_vcm_steps = 8u, .exp_frame_delay = 2u,
	.pd_width = 0u, .pd_height = 0u, .pd_stride = 0u, .pd_bytes = 0u,
	.csid_crop_en = true,
	.crop_x_start = 2048u, .crop_x_end = 6143u,
	.crop_y_start = 1536u, .crop_y_end = 4607u,
	.sensor_height = 6144u,
};

static const struct nx_live_sensor_spec nx_spec_wide_night = {
	.sensor = 1u, .name = "OV50E40-Night",
	.width = 4096u, .height = 3072u, .stride = 5120u, .frame_bytes = 15728640u,
	.bayer = 0u, .black = 64u, .line_ns = 22007u, /* stock mode 3: 4096x3072@10.00fps LongExp up to 1.44s RGGB */
	.gain_unity = 256u, .gain_max = 16320u,
	.fll_min = 4544u, .fll_max = 65534u, .margin = 16u, .fps_milli = 10000u,
	.init_vts = 4544u, .init_exp = 4500u, .init_gain = 1024u,
	.phy_idx = 2u, .is_cphy = true, .lane_en = 0x2au, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO,
	.mclk_idx = 2u, .mclk_rcg = S2_MCLK2_RCG, .mclk_cbcr = S2_MCLK2_CBCR,
	.gpio_mclk = NX_S0_GPIO_MCLK, .gpio_rst = NX_S0_GPIO_RESET,
	.bus_name = "CCI0-M1", .gpio_sda = NX_S0_GPIO_SDA, .gpio_scl = NX_S0_GPIO_SCL,
	.addr7 = NX_S0_I2C_ADDR7, .id_reg = NX_S0_ID_REG, .id_expected = NX_S0_ID_EXPECTED,
	.tbl_id = 3u, .vbi_vcm_steps = 8u, .exp_frame_delay = 2u,
	.pd_width = 0u, .pd_height = 0u, .pd_stride = 0u, .pd_bytes = 0u,
};

static const struct nx_live_sensor_spec nx_spec_wide_4k60 = {
	.sensor = 1u, .name = "OV50E40-4K60-2PD",
	.width = 4096u, .height = 3072u, .stride = 5120u, .frame_bytes = 15728640u,
	.bayer = 0u, .black = 64u, .line_ns = 5328u, /* stock mode 2: 4096x3072@60.00fps + 4096x768 2PD PDAF + EIS margin */
	.gain_unity = 256u, .gain_max = 16320u,
	.fll_min = 3128u, .fll_max = 65534u, .margin = 16u, .fps_milli = 60000u,
	.init_vts = 3128u, .init_exp = 1564u, .init_gain = 768u,
	.phy_idx = 2u, .is_cphy = true, .lane_en = 0x2au, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO,
	.mclk_idx = 2u, .mclk_rcg = S2_MCLK2_RCG, .mclk_cbcr = S2_MCLK2_CBCR,
	.gpio_mclk = NX_S0_GPIO_MCLK, .gpio_rst = NX_S0_GPIO_RESET,
	.bus_name = "CCI0-M1", .gpio_sda = NX_S0_GPIO_SDA, .gpio_scl = NX_S0_GPIO_SCL,
	.addr7 = NX_S0_I2C_ADDR7, .id_reg = NX_S0_ID_REG, .id_expected = NX_S0_ID_EXPECTED,
	.tbl_id = 2u, .vbi_vcm_steps = 4u, .exp_frame_delay = 2u,
	.pd_width = 4096u, .pd_height = 768u, .pd_stride = 5120u, .pd_bytes = 3932160u,
};

static const struct nx_live_sensor_spec nx_spec_wide_4k60_no2pd = {
	.sensor = 1u, .name = "OV50E40-4K60-M4",
	.width = 3840u, .height = 2160u, .stride = 4800u, .frame_bytes = 10368000u,
	.bayer = 0u, .black = 64u, .line_ns = 3160u, /* fallback mode 4: 3840x2160@60.00fps (no 2PD) */
	.gain_unity = 256u, .gain_max = 16320u,
	.fll_min = 5274u, .fll_max = 65534u, .margin = 16u, .fps_milli = 60000u,
	.init_vts = 5274u, .init_exp = 2636u, .init_gain = 768u,
	.phy_idx = 2u, .is_cphy = true, .lane_en = 0x2au, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO,
	.mclk_idx = 2u, .mclk_rcg = S2_MCLK2_RCG, .mclk_cbcr = S2_MCLK2_CBCR,
	.gpio_mclk = NX_S0_GPIO_MCLK, .gpio_rst = NX_S0_GPIO_RESET,
	.bus_name = "CCI0-M1", .gpio_sda = NX_S0_GPIO_SDA, .gpio_scl = NX_S0_GPIO_SCL,
	.addr7 = NX_S0_I2C_ADDR7, .id_reg = NX_S0_ID_REG, .id_expected = NX_S0_ID_EXPECTED,
	.tbl_id = 4u, .vbi_vcm_steps = 4u, .exp_frame_delay = 2u,
};

static const struct nx_live_sensor_spec nx_spec_wide_1080p60 = {
	.sensor = 1u, .name = "OV50E40-1080p60-2PD",
	.width = 4096u, .height = 3072u, .stride = 5120u, .frame_bytes = 15728640u,
	.bayer = 0u, .black = 64u, .line_ns = 5328u, /* stock mode 2: 4096x3072@60.00fps + 2PD PDAF + 2x2 supersampled 1080p60 */
	.gain_unity = 256u, .gain_max = 16320u,
	.fll_min = 3128u, .fll_max = 65534u, .margin = 16u, .fps_milli = 60000u,
	.init_vts = 3128u, .init_exp = 1564u, .init_gain = 768u,
	.phy_idx = 2u, .is_cphy = true, .lane_en = 0x2au, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO,
	.mclk_idx = 2u, .mclk_rcg = S2_MCLK2_RCG, .mclk_cbcr = S2_MCLK2_CBCR,
	.gpio_mclk = NX_S0_GPIO_MCLK, .gpio_rst = NX_S0_GPIO_RESET,
	.bus_name = "CCI0-M1", .gpio_sda = NX_S0_GPIO_SDA, .gpio_scl = NX_S0_GPIO_SCL,
	.addr7 = NX_S0_I2C_ADDR7, .id_reg = NX_S0_ID_REG, .id_expected = NX_S0_ID_EXPECTED,
	.tbl_id = 2u, .vbi_vcm_steps = 4u, .exp_frame_delay = 2u,
	.pd_width = 4096u, .pd_height = 768u, .pd_stride = 5120u, .pd_bytes = 3932160u,
};

static const struct nx_live_sensor_spec nx_spec_wide_1080p120 = {
	.sensor = 1u, .name = "OV50E40-1080p120-M4",
	.width = 3840u, .height = 2160u, .stride = 4800u, .frame_bytes = 10368000u,
	.bayer = 0u, .black = 64u, .line_ns = 3160u, /* stock mode 4 native 3840x2160@120.05fps -> 1:1 1920x1080 crisp Slo-Mo */
	.gain_unity = 256u, .gain_max = 16320u,
	.fll_min = 2636u, .fll_max = 65534u, .margin = 16u, .fps_milli = 120050u,
	.init_vts = 2636u, .init_exp = 1318u, .init_gain = 768u,
	.phy_idx = 2u, .is_cphy = true, .lane_en = 0x2au, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO,
	.mclk_idx = 2u, .mclk_rcg = S2_MCLK2_RCG, .mclk_cbcr = S2_MCLK2_CBCR,
	.gpio_mclk = NX_S0_GPIO_MCLK, .gpio_rst = NX_S0_GPIO_RESET,
	.bus_name = "CCI0-M1", .gpio_sda = NX_S0_GPIO_SDA, .gpio_scl = NX_S0_GPIO_SCL,
	.addr7 = NX_S0_I2C_ADDR7, .id_reg = NX_S0_ID_REG, .id_expected = NX_S0_ID_EXPECTED,
	.tbl_id = 4u, .vbi_vcm_steps = 2u, .exp_frame_delay = 2u,
};

static const struct nx_live_sensor_spec nx_spec_wide_1080p240 = {
	.sensor = 1u, .name = "OV50E40-1080p240-M7",
	.width = 1920u, .height = 1080u, .stride = 2400u, .frame_bytes = 2592000u,
	.bayer = 0u, .black = 64u, .line_ns = 3161u, /* stock mode 7 native 1920x1080@240.00fps true Slo-Mo */
	.gain_unity = 256u, .gain_max = 16320u,
	.fll_min = 1318u, .fll_max = 65534u, .margin = 16u, .fps_milli = 240000u,
	.init_vts = 1318u, .init_exp = 640u, .init_gain = 768u,
	.phy_idx = 2u, .is_cphy = true, .lane_en = 0x2au, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO,
	.mclk_idx = 2u, .mclk_rcg = S2_MCLK2_RCG, .mclk_cbcr = S2_MCLK2_CBCR,
	.gpio_mclk = NX_S0_GPIO_MCLK, .gpio_rst = NX_S0_GPIO_RESET,
	.bus_name = "CCI0-M1", .gpio_sda = NX_S0_GPIO_SDA, .gpio_scl = NX_S0_GPIO_SCL,
	.addr7 = NX_S0_I2C_ADDR7, .id_reg = NX_S0_ID_REG, .id_expected = NX_S0_ID_EXPECTED,
	.tbl_id = 7u, .vbi_vcm_steps = 1u, .exp_frame_delay = 2u,
};

static const struct nx_live_sensor_spec nx_spec_wide_720p240 = {
	.sensor = 1u, .name = "OV50E40-720p240-M8",
	.width = S3B2_OV50E40_WIDTH, .height = S3B2_OV50E40_HEIGHT,
	.stride = S3B2_OV50E40_STRIDE, .frame_bytes = S3B2_OV50E40_FRAME_BYTES,
	.bayer = 0u, .black = 64u, .line_ns = 2744u, /* stock mode 8: 1280x720@240.425fps (fll=1516, 480fps capable) */
	.gain_unity = 256u, .gain_max = 16320u,
	.fll_min = 1516u, .fll_max = 65534u, .margin = 16u, .fps_milli = 240425u,
	.init_vts = 1516u, .init_exp = 750u, .init_gain = 768u,
	.phy_idx = 2u, .is_cphy = true, .lane_en = 0x2au, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO,
	.mclk_idx = 2u, .mclk_rcg = S2_MCLK2_RCG, .mclk_cbcr = S2_MCLK2_CBCR,
	.gpio_mclk = NX_S0_GPIO_MCLK, .gpio_rst = NX_S0_GPIO_RESET,
	.bus_name = "CCI0-M1", .gpio_sda = NX_S0_GPIO_SDA, .gpio_scl = NX_S0_GPIO_SCL,
	.addr7 = NX_S0_I2C_ADDR7, .id_reg = NX_S0_ID_REG, .id_expected = NX_S0_ID_EXPECTED,
	.tbl_id = 8u, .vbi_vcm_steps = 1u, .exp_frame_delay = 2u,
};

/* Optional boot-arg cam_hfr_sub=1 fallback: stock mode 7 (1920x1080 4x4 V-subsampled) */
static const struct nx_live_sensor_spec nx_spec_wide_1080p60_sub = {
	.sensor = 1u, .name = "OV50E40-1080p60-M7",
	.width = 1920u, .height = 1080u, .stride = 2400u, .frame_bytes = 2592000u,
	.bayer = 0u, .black = 64u, .line_ns = 3161u,
	.gain_unity = 256u, .gain_max = 16320u,
	.fll_min = 5272u, .fll_max = 65534u, .margin = 16u, .fps_milli = 60008u,
	.init_vts = 5272u, .init_exp = 2636u, .init_gain = 768u,
	.phy_idx = 2u, .is_cphy = true, .lane_en = 0x2au, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO,
	.mclk_idx = 2u, .mclk_rcg = S2_MCLK2_RCG, .mclk_cbcr = S2_MCLK2_CBCR,
	.gpio_mclk = NX_S0_GPIO_MCLK, .gpio_rst = NX_S0_GPIO_RESET,
	.bus_name = "CCI0-M1", .gpio_sda = NX_S0_GPIO_SDA, .gpio_scl = NX_S0_GPIO_SCL,
	.addr7 = NX_S0_I2C_ADDR7, .id_reg = NX_S0_ID_REG, .id_expected = NX_S0_ID_EXPECTED,
	.tbl_id = 7u, .vbi_vcm_steps = 6u, .exp_frame_delay = 2u,
};

static const struct nx_live_sensor_spec nx_spec_wide_1080p120_sub = {
	.sensor = 1u, .name = "OV50E40-1080p120-M7",
	.width = 1920u, .height = 1080u, .stride = 2400u, .frame_bytes = 2592000u,
	.bayer = 0u, .black = 64u, .line_ns = 3161u,
	.gain_unity = 256u, .gain_max = 16320u,
	.fll_min = 2636u, .fll_max = 65534u, .margin = 16u, .fps_milli = 120015u,
	.init_vts = 2636u, .init_exp = 1318u, .init_gain = 768u,
	.phy_idx = 2u, .is_cphy = true, .lane_en = 0x2au, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO,
	.mclk_idx = 2u, .mclk_rcg = S2_MCLK2_RCG, .mclk_cbcr = S2_MCLK2_CBCR,
	.gpio_mclk = NX_S0_GPIO_MCLK, .gpio_rst = NX_S0_GPIO_RESET,
	.bus_name = "CCI0-M1", .gpio_sda = NX_S0_GPIO_SDA, .gpio_scl = NX_S0_GPIO_SCL,
	.addr7 = NX_S0_I2C_ADDR7, .id_reg = NX_S0_ID_REG, .id_expected = NX_S0_ID_EXPECTED,
	.tbl_id = 7u, .vbi_vcm_steps = 2u, .exp_frame_delay = 2u,
};

static const struct nx_live_sensor_spec nx_spec_wide_1080p = {
	.sensor = 1u, .name = "OV50E40-1080p",
	.width = 1920u, .height = 1080u, .stride = 2400u, .frame_bytes = 2592000u,
	.bayer = 0u, .black = 64u, .line_ns = 3161u, /* stock dumpsys Camera 0: RGGB */
	.gain_unity = 256u, .gain_max = 16320u,
	.fll_min = 10544u, .fll_max = 65534u, .margin = 16u, .fps_milli = 30004u,
	.init_vts = 10544u, .init_exp = 5272u, .init_gain = 768u,
	.phy_idx = 2u, .is_cphy = true, .lane_en = 0x2au, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO,
	.mclk_idx = 2u, .mclk_rcg = S2_MCLK2_RCG, .mclk_cbcr = S2_MCLK2_CBCR,
	.gpio_mclk = NX_S0_GPIO_MCLK, .gpio_rst = NX_S0_GPIO_RESET,
	.bus_name = "CCI0-M1", .gpio_sda = NX_S0_GPIO_SDA, .gpio_scl = NX_S0_GPIO_SCL,
	.addr7 = NX_S0_I2C_ADDR7, .id_reg = NX_S0_ID_REG, .id_expected = NX_S0_ID_EXPECTED,
	.tbl_id = 7u, .vbi_vcm_steps = 8u, .exp_frame_delay = 2u,
};

static const struct nx_live_sensor_spec nx_spec_wide_720p = {
	.sensor = 1u, .name = "OV50E40-720p",
	.width = S3B2_OV50E40_WIDTH, .height = S3B2_OV50E40_HEIGHT,
	.stride = S3B2_OV50E40_STRIDE, .frame_bytes = S3B2_OV50E40_FRAME_BYTES,
	.bayer = 0u, .black = 64u, .line_ns = 2744u, /* stock dumpsys Camera 0: RGGB */
	.gain_unity = 256u, .gain_max = 16320u,
	.fll_min = 12128u, .fll_max = 65534u, .margin = 16u, .fps_milli = 30050u,
	.init_vts = 12128u, .init_exp = 6144u, .init_gain = 768u,
	.phy_idx = 2u, .is_cphy = true, .lane_en = 0x2au, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B2_CSID_RX_CFG0_CSIPHY2_3TRIO,
	.mclk_idx = 2u, .mclk_rcg = S2_MCLK2_RCG, .mclk_cbcr = S2_MCLK2_CBCR,
	.gpio_mclk = NX_S0_GPIO_MCLK, .gpio_rst = NX_S0_GPIO_RESET,
	.bus_name = "CCI0-M1", .gpio_sda = NX_S0_GPIO_SDA, .gpio_scl = NX_S0_GPIO_SCL,
	.addr7 = NX_S0_I2C_ADDR7, .id_reg = NX_S0_ID_REG, .id_expected = NX_S0_ID_EXPECTED,
	.tbl_id = 8u, .vbi_vcm_steps = 8u, .exp_frame_delay = 2u,
};

static const struct nx_live_sensor_spec nx_spec_front = {
	.sensor = 2u, .name = "OV16A1Q",
	.width = 2304u, .height = 1728u, .stride = 2880u, .frame_bytes = 4976640u,
	.bayer = 3u, .black = 64u, .line_ns = 8503u, /* stock dumpsys Camera 1 + live probe: BGGR */
	.gain_unity = 256u, .gain_max = 3968u,
	.fll_min = 3920u, .fll_max = 32766u, .margin = 8u, .fps_milli = 30000u,
	.init_vts = 3920u, .init_exp = 1960u, .init_gain = 768u,
	.phy_idx = 3u, .is_cphy = false, .lane_en = 0xd5u, .enable_skew = false,
	.settle_default = 28u, .rx_cfg0 = S3B_CSID_RX_CFG0_CSIPHY3_4LN,
	.mclk_idx = 4u, .mclk_rcg = S2_MCLK4_RCG, .mclk_cbcr = S2_MCLK4_CBCR,
	.gpio_mclk = NX_S1_GPIO_MCLK, .gpio_rst = NX_S1_GPIO_RESET,
	.bus_name = "CCI1-M0", .gpio_sda = NX_S1_GPIO_SDA, .gpio_scl = NX_S1_GPIO_SCL,
	.addr7 = NX_S1_I2C_ADDR7, .id_reg = NX_S1_ID_REG, .id_expected = NX_S1_ID_EXPECTED,
	.tbl_id = 1u, .vbi_vcm_steps = 0u, .exp_frame_delay = 2u,
};

static const struct nx_live_sensor_spec nx_spec_ultra_12mp = {
	.sensor = 3u, .name = "OV50D40",
	.width = 4096u, .height = 3072u, .stride = 5120u, .frame_bytes = 15728640u,
	.bayer = 0u, .black = 64u, .line_ns = 8500u, /* stock mode 0: 4096x3072@30.01fps 100% 4:3 FOV RGGB */
	.gain_unity = 256u, .gain_max = 3968u,
	.fll_min = 3920u, .fll_max = 65534u, .margin = 16u, .fps_milli = 30010u,
	.init_vts = 3920u, .init_exp = 1960u, .init_gain = 768u,
	.phy_idx = 1u, .is_cphy = false, .lane_en = 0xd5u, .enable_skew = true,
	.settle_default = 28u, .rx_cfg0 = S3B_CSID_RX_CFG0_CSIPHY1_4LN,
	.mclk_idx = 1u, .mclk_rcg = S2_MCLK1_RCG, .mclk_cbcr = S2_MCLK1_CBCR,
	.gpio_mclk = NX_S2_GPIO_MCLK, .gpio_rst = NX_S2_GPIO_RESET,
	.bus_name = "CCI0-M0", .gpio_sda = NX_S2_GPIO_SDA, .gpio_scl = NX_S2_GPIO_SCL,
	.addr7 = NX_S2_I2C_ADDR7, .id_reg = NX_S2_ID_REG, .id_expected = NX_S2_ID_EXPECTED,
	.tbl_id = 0u, .vbi_vcm_steps = 0u, .exp_frame_delay = 2u,
};

static const struct nx_live_sensor_spec nx_spec_ultra_4k60 = {
	.sensor = 3u, .name = "OV50D40-4K60",
	.width = 3840u, .height = 2160u, .stride = 4800u, .frame_bytes = 10368000u,
	.bayer = 0u, .black = 64u, .line_ns = 6498u, /* stock mode 1: 3840x2160@60.02fps RGGB */
	.gain_unity = 256u, .gain_max = 3968u,
	.fll_min = 2564u, .fll_max = 65534u, .margin = 16u, .fps_milli = 60024u,
	.init_vts = 2564u, .init_exp = 1280u, .init_gain = 768u,
	.phy_idx = 1u, .is_cphy = false, .lane_en = 0xd5u, .enable_skew = true,
	.settle_default = 28u, .rx_cfg0 = S3B_CSID_RX_CFG0_CSIPHY1_4LN,
	.mclk_idx = 1u, .mclk_rcg = S2_MCLK1_RCG, .mclk_cbcr = S2_MCLK1_CBCR,
	.gpio_mclk = NX_S2_GPIO_MCLK, .gpio_rst = NX_S2_GPIO_RESET,
	.bus_name = "CCI0-M0", .gpio_sda = NX_S2_GPIO_SDA, .gpio_scl = NX_S2_GPIO_SCL,
	.addr7 = NX_S2_I2C_ADDR7, .id_reg = NX_S2_ID_REG, .id_expected = NX_S2_ID_EXPECTED,
	.tbl_id = 1u, .vbi_vcm_steps = 0u, .exp_frame_delay = 2u,
};

static const struct nx_live_sensor_spec nx_spec_ultra = {
	.sensor = 3u, .name = "OV50D40-4K16x9",
	.width = 3840u, .height = 2160u, .stride = 4800u, .frame_bytes = 10368000u,
	.bayer = 0u, .black = 64u, .line_ns = 6498u, /* stock dumpsys Camera 2: RGGB */
	.gain_unity = 256u, .gain_max = 3968u,
	.fll_min = 5128u, .fll_max = 65534u, .margin = 16u, .fps_milli = 30012u,
	.init_vts = 5128u, .init_exp = 2564u, .init_gain = 768u,
	.phy_idx = 1u, .is_cphy = false, .lane_en = 0xd5u, .enable_skew = true,
	.settle_default = 28u, .rx_cfg0 = S3B_CSID_RX_CFG0_CSIPHY1_4LN,
	.mclk_idx = 1u, .mclk_rcg = S2_MCLK1_RCG, .mclk_cbcr = S2_MCLK1_CBCR,
	.gpio_mclk = NX_S2_GPIO_MCLK, .gpio_rst = NX_S2_GPIO_RESET,
	.bus_name = "CCI0-M0", .gpio_sda = NX_S2_GPIO_SDA, .gpio_scl = NX_S2_GPIO_SCL,
	.addr7 = NX_S2_I2C_ADDR7, .id_reg = NX_S2_ID_REG, .id_expected = NX_S2_ID_EXPECTED,
	.tbl_id = 1u, .vbi_vcm_steps = 0u, .exp_frame_delay = 2u,
};

static const struct nx_live_sensor_spec nx_spec_ultra_night = {
	.sensor = 3u, .name = "OV50D40-Night",
	.width = 4000u, .height = 3000u, .stride = 5000u, .frame_bytes = 15000000u,
	.bayer = 0u, .black = 64u, .line_ns = 42517u, /* stock mode 2: 4000x3000@6.00fps LongExp up to 2.79s RGGB */
	.gain_unity = 256u, .gain_max = 3968u,
	.fll_min = 3920u, .fll_max = 65534u, .margin = 16u, .fps_milli = 6000u,
	.init_vts = 3920u, .init_exp = 3880u, .init_gain = 1024u,
	.phy_idx = 1u, .is_cphy = false, .lane_en = 0xd5u, .enable_skew = true,
	.settle_default = 28u, .rx_cfg0 = S3B_CSID_RX_CFG0_CSIPHY1_4LN,
	.mclk_idx = 1u, .mclk_rcg = S2_MCLK1_RCG, .mclk_cbcr = S2_MCLK1_CBCR,
	.gpio_mclk = NX_S2_GPIO_MCLK, .gpio_rst = NX_S2_GPIO_RESET,
	.bus_name = "CCI0-M0", .gpio_sda = NX_S2_GPIO_SDA, .gpio_scl = NX_S2_GPIO_SCL,
	.addr7 = NX_S2_I2C_ADDR7, .id_reg = NX_S2_ID_REG, .id_expected = NX_S2_ID_EXPECTED,
	.tbl_id = 2u, .vbi_vcm_steps = 0u, .exp_frame_delay = 2u,
};

static LCK_MTX_DECLARE(nx_live_lock, &nx_camdev_lck_grp);
static LCK_MTX_DECLARE(nx_live_exp_lock, &nx_camdev_lck_grp);
static thread_call_t nx_live_wdog;

static uint32_t nx_live_mode;
static uint32_t nx_live_wide_720p;
static uint32_t nx_live_wide_1080p;
static uint32_t nx_live_hfr_sub;
static uint32_t nx_live_60fps_no2pd;
static uint32_t nx_live_uw_4k16x9;
static uint32_t nx_live_af_enable = 1u;
static uint32_t nx_live_ois_enable = 1u;
static uint32_t nx_live_pdaf_enable = 1u;
static uint32_t nx_live_skew_uw = 1u;
static uint32_t nx_live_active_sensor = 1u;
static uint32_t nx_live_active_mode;    /* 0=default 30fps, 6/10=Night LongExp, 60=1080p60/UW4K60, 4060=4K60, 120=1080p120, 240=1080p240 */
static uint32_t nx_live_started_sensor;
static uint32_t nx_live_started_mode;
static bool nx_live_started_valid;
static uint32_t nx_live_switch_cnt;

static volatile uint32_t nx_live_hw_active;
static volatile uint32_t nx_live_dma_held;
static volatile uint32_t nx_live_stop_req;
static vm_offset_t nx_live_csiphy1_va;
static vm_offset_t nx_live_csiphy3_va;
static volatile uint32_t nx_live_csiphy1_active;
static volatile uint32_t nx_live_csiphy3_active;

/* Quiesce-safe TLMM tracking for Front (OV16A1Q) and Ultra-Wide (OV50D40) GPIOs */
static vm_offset_t nx_q_rst1_va, nx_q_vdig1_va, nx_q_vana1_va;
static uint32_t nx_q_rst1_orig, nx_q_vdig1_orig, nx_q_vana1_orig;
static volatile uint32_t nx_q_rst1_act, nx_q_vdig1_act, nx_q_vana1_act;
static vm_offset_t nx_q_rst2_va, nx_q_vana2_va;
static uint32_t nx_q_rst2_orig, nx_q_vana2_orig;
static volatile uint32_t nx_q_rst2_act, nx_q_vana2_act;

static bool nx_live_opened;
static bool nx_live_streaming;
static bool nx_live_frame_ready;
static bool nx_live_clks_ready;
static bool nx_live_smmu_ready;
static bool nx_live_smmu_existed;
static bool nx_live_vana_on;
static bool nx_live_vio_on;
static bool nx_live_vdig_on;
static bool nx_live_vaf_on;
static bool nx_live_oisvdd_on;
static bool nx_live_mclk_on;
static bool nx_live_sensor_streaming;
static bool nx_live_vcm_ok;
static uint32_t nx_live_vcm_pos = NX_DW9784_INIT_CODE;
static uint32_t nx_live_vcm_steps;
static bool nx_live_eeprom_probed;
static uint32_t nx_live_af_inf;
static uint32_t nx_live_af_macro;
static uint32_t nx_live_af_init = NX_DW9784_HYPERFOCAL_CODE;
static uint16_t nx_live_ois_cal[4];
static bool nx_live_ois_cal_valid;
static uint32_t nx_live_active_focus = REDWOOD_CAMERA_NO_FOCUS;
static uint32_t nx_live_staged_focus = REDWOOD_CAMERA_NO_FOCUS;
static bool nx_live_staged_focus_valid;

static struct s2_saved_pin nx_live_p_rst;
static struct s2_saved_pin nx_live_p_mclk;
static struct s2_saved_pin nx_live_p_oisvdd;
static struct s2_saved_pin nx_live_p_vdig;
static struct s2_saved_pin nx_live_p_vana;
static struct s2_bus nx_live_bus;

/* Boot-reserved 3-slot contiguous DMA pool (prevents ENOMEM after physical RAM fragmentation
 * and provides 3 strictly disjoint slots: held_slot / active_slot / queued_slot for 0-us SOF handoff). */
#define NX_LIVE_MAX_SLOTS       3u

struct nx_live_slot_q {
	uint32_t num_slots;                 /* 3 (preferred) or 2 (fallback) */
	uint32_t pa_hi[NX_LIVE_MAX_SLOTS];  /* (uint32_t)(pa[i] >> 8) */
	int8_t   active_slot;               /* slot currently being DMA'd by HW, or -1 if idle */
	int8_t   queued_slot;               /* slot sitting in WMx pending FIFO (fifo>=1), or -1 */
	int8_t   held_slot;                 /* slot pinned for CPU civac/uiomove/copyout, or -1 */
	uint8_t  next_rr;                   /* round-robin cursor (0..num_slots-1) */
};

struct nx_slot_done_res {
	bool     ok;                        /* true = valid frame in fin_slot; false = genuine HW fault */
	uint8_t  err_code;                  /* 0 if ok; 31=smmu_bad, 32=unknown_addr, 34=fifo_overflow */
	int8_t   fin_slot;                  /* completed slot index (0..num_slots-1) */
	int8_t   arm_slot;                  /* if >= 0, caller must immediately arm pa[arm_slot] (hw_fifo==0) */
	bool     resynced;                  /* true if queue resynced after slow-CPU multi-frame skip */
};

static vm_offset_t nx_live_pool_va[NX_LIVE_MAX_SLOTS];
static vm_size_t nx_live_pool_slot_bytes;
static uint64_t nx_live_pool_pa[NX_LIVE_MAX_SLOTS];
static uint32_t nx_live_pool_count;
static bool nx_live_pool_ready;

static vm_offset_t nx_live_slot_va[NX_LIVE_MAX_SLOTS];
static vm_size_t nx_live_slot_alloc_bytes;
static uint32_t nx_live_slot_stride;
static uint64_t nx_live_pa[NX_LIVE_MAX_SLOTS];
static uint32_t nx_live_slot_count;
static struct nx_live_slot_q nx_live_q;
static uint32_t nx_live_ready_slot;
static uint32_t nx_live_pre_sgfsr;
static uint32_t nx_live_reset_status;
static uint64_t nx_live_seq;
static uint64_t nx_live_total_frames;
static uint64_t nx_live_session_frames;
static uint64_t nx_live_sensor_frames[4];
static uint32_t nx_live_err;
static uint32_t nx_live_rearms;
static uint32_t nx_live_ovf_rec;
static uint32_t nx_live_wdog_trips;
static uint64_t nx_live_last_activity;

/* Exposure pipeline shadow tracking (pure-integer N+delay FIFO aligned to sensor silicon) */
/* REDWOOD_EXP_PIPE_BEGIN */
#define NX_LIVE_EXP_PIPE_MAX_DELAY 2u

struct nx_live_exp_entry {
	uint32_t vts;
	uint32_t exp;
	uint32_t gain;
	bool     valid;
};

struct nx_live_exp_pipe {
	uint32_t                 delay;      /* 1 (OV02F10) or 2 (OV50E40/OV50D40/OV16A1Q 0x3208=0xA0) */
	struct nx_live_exp_entry active;     /* exposure currently stamped on BUF_DONE frames */
	struct nx_live_exp_entry slot[NX_LIVE_EXP_PIPE_MAX_DELAY];
	/* FIFO stages toward active:
	 *   slot[0] promotes into active at end of current frame (so next frame sees it).
	 *   slot[1] shifts into slot[0] at end of current frame (when delay == 2).
	 * Staging during Frame K writes slot[delay - 1]:
	 *   delay==1 -> slot[0] -> end of K promotes to active -> Frame K+1 stamped with new exp.
	 *   delay==2 -> slot[1] -> end of K shifts to slot[0] -> Frame K+1 stamped with old exp ->
	 *               end of K+1 promotes to active -> Frame K+2 stamped with new exp.
	 */
	uint32_t                 writes;     /* cumulative staged exposure writes (telemetry) */
	uint32_t                 promotions; /* cumulative staged -> active promotions (telemetry) */
};

static inline uint32_t
nx_exp_pipe_clamp_delay(uint32_t delay)
{
	if (delay < 1u) {
		return 1u;
	}
	if (delay > NX_LIVE_EXP_PIPE_MAX_DELAY) {
		return NX_LIVE_EXP_PIPE_MAX_DELAY;
	}
	return delay;
}

static inline void
nx_exp_pipe_reset(struct nx_live_exp_pipe *p, uint32_t delay,
    uint32_t init_vts, uint32_t init_exp, uint32_t init_gain)
{
	if (p == NULL) {
		return;
	}
	p->delay = nx_exp_pipe_clamp_delay(delay);
	p->active.vts = init_vts;
	p->active.exp = init_exp;
	p->active.gain = init_gain;
	p->active.valid = true;
	for (uint32_t i = 0u; i < NX_LIVE_EXP_PIPE_MAX_DELAY; i++) {
		p->slot[i].vts = init_vts;
		p->slot[i].exp = init_exp;
		p->slot[i].gain = init_gain;
		p->slot[i].valid = false;
	}
}

static inline void
nx_exp_pipe_clear_pending(struct nx_live_exp_pipe *p)
{
	if (p == NULL) {
		return;
	}
	for (uint32_t i = 0u; i < NX_LIVE_EXP_PIPE_MAX_DELAY; i++) {
		p->slot[i].valid = false;
	}
}

static inline void
nx_exp_pipe_stage(struct nx_live_exp_pipe *p,
    uint32_t vts, uint32_t exp, uint32_t gain)
{
	if (p == NULL) {
		return;
	}
	uint32_t idx = nx_exp_pipe_clamp_delay(p->delay) - 1u;
	p->slot[idx].vts = vts;
	p->slot[idx].exp = exp;
	p->slot[idx].gain = gain;
	p->slot[idx].valid = true;
	p->writes++;
}

static inline bool
nx_exp_pipe_advance(struct nx_live_exp_pipe *p)
{
	if (p == NULL) {
		return false;
	}
	bool promoted = false;
	if (p->slot[0].valid) {
		p->active = p->slot[0];
		p->active.valid = true;
		p->promotions++;
		promoted = true;
	}
	for (uint32_t i = 0u; i + 1u < NX_LIVE_EXP_PIPE_MAX_DELAY; i++) {
		p->slot[i] = p->slot[i + 1u];
	}
	p->slot[NX_LIVE_EXP_PIPE_MAX_DELAY - 1u].valid = false;
	return promoted;
}

static inline __attribute__((unused)) uint32_t
nx_exp_pipe_pending_count(const struct nx_live_exp_pipe *p)
{
	if (p == NULL) {
		return 0u;
	}
	uint32_t n = 0u;
	for (uint32_t i = 0u; i < NX_LIVE_EXP_PIPE_MAX_DELAY; i++) {
		if (p->slot[i].valid) {
			n++;
		}
	}
	return n;
}

static inline uint32_t
nx_exp_pipe_max_vts(const struct nx_live_exp_pipe *p, uint32_t written_vts, uint32_t fallback_vts)
{
	uint32_t v = (p != NULL && p->active.vts != 0u) ? p->active.vts : fallback_vts;
	if (p != NULL) {
		for (uint32_t i = 0u; i < NX_LIVE_EXP_PIPE_MAX_DELAY; i++) {
			if (p->slot[i].valid && p->slot[i].vts > v) {
				v = p->slot[i].vts;
			}
		}
	}
	if (written_vts > v) {
		v = written_vts;
	}
	return (v != 0u) ? v : fallback_vts;
}
/* REDWOOD_EXP_PIPE_END */

/* DW9784 OIS closed-loop state machine & safety watchdog (pure-integer, host-testable) */
/* REDWOOD_OIS_FSM_BEGIN */
/*
 * Live closed-loop telemetry states reported as `ois_mode=` in hw.nx789j_cam_stats:
 *   0 = OFF / idle / center-hold / fault-degraded (safe fallback)
 *   1 = STILL active closed-loop (0x7011 == 0x0000 verified)
 *   2 = MOVIE active closed-loop (0x7011 == 0x0000 verified)
 *   3 = ON active closed-loop    (0x7011 == 0x0000 verified)
 * Note: userland write(REDWOOD_CAMERA_OIS_MODE) ABI stays REDWOOD_CAM_OIS_STILL=0..ON=3.
 */
#define NX_OIS_STAT_OFF             0u
#define NX_OIS_STAT_STILL           1u
#define NX_OIS_STAT_MOVIE           2u
#define NX_OIS_STAT_ON              3u

#define NX_OIS_FAULT_THRESH          3u     /* consecutive faults before safe center-hold degrade */
#define NX_OIS_WDOG_PERIOD_FRAMES    30u    /* periodic 0x7011 readback interval (~1s @ 30fps) */
#define NX_OIS_WDOG_MIN_VBI_US       1200u  /* skip periodic probe during short HFR VBI (<1.2ms) */
#define NX_OIS_MAX_PLAN_OPS          4u
#define NX_OIS_MAX_RECOV_PER_SESSION 3u     /* max watchdog smooth re-lock attempts per session */
#define NX_OIS_RECOV_COOLDOWN_FRAMES 60u    /* ~2s anti-oscillation cooldown between recoveries */
#define NX_OIS_WDOG_MAX_BURST_DEFER  4u     /* max consecutive burst-busy VBI deferrals (zero starvation) */

#define NX_OIS_WDOG_ACT_NONE         0u     /* healthy or strike-1 fast re-probe next frame */
#define NX_OIS_WDOG_ACT_RECOVER      1u     /* strike-2 within budget: bounded smooth EnableOIS re-lock */
#define NX_OIS_WDOG_ACT_DEGRADE      2u     /* strike-3 or budget exhausted: safe center-hold degrade */

struct nx_ois_reg_op {
	uint16_t reg;
	uint16_t val;
	uint32_t delay_us;
};

struct nx_ois_plan {
	uint32_t             nops;
	struct nx_ois_reg_op ops[NX_OIS_MAX_PLAN_OPS];
	uint16_t             verify_reg0;   /* primary readback reg (0x7011), 0 = skip */
	uint16_t             verify_exp0;   /* expected readback value */
	uint32_t             target_stat;   /* NX_OIS_STAT_* on success */
	uint32_t             target_abi;    /* REDWOOD_CAM_OIS_* on success */
	bool                 is_noop;       /* true if already in target state */
};

struct nx_ois_fsm {
	uint32_t enable;            /* runtime enable (cam_ois boot-arg + hw.nx789j_cam_ois sysctl) */
	uint32_t live_stat;         /* NX_OIS_STAT_* (0..3), reported as ois_mode= in cam_stats */
	uint32_t abi_mode;          /* last applied REDWOOD_CAM_OIS_* */
	uint32_t desired_abi;       /* requested REDWOOD_CAM_OIS_* (restored when sysctl re-enables) */
	uint32_t last_active_stat;  /* last verified active NX_OIS_STAT_* (persists across stop) */
	uint32_t consec_err;        /* consecutive I2C/readback faults */
	uint32_t total_err;         /* cumulative OIS fault count (ois_err=) */
	uint32_t fault_latched;     /* 1 = watchdog tripped -> center-hold until re-init/sysctl=1 */
	uint32_t cal_applied;       /* 1 = OTP 0x108A..0x1090 written */
	uint32_t last_rb;           /* last 0x7011 readback value (0xffff on NACK) */
	uint32_t submode_rb;        /* last observational 0x7013 readback (0xffff if unread/NACK) */
	uint32_t session_recov;     /* smooth watchdog recoveries used in current stream session */
	uint32_t recov_attempts;    /* cumulative watchdog smooth recovery attempts */
	uint32_t recov_ok;          /* cumulative successful watchdog smooth recoveries */
	uint32_t servo_off_cnt;     /* cumulative clean factory ServoOff+Standby exits (0mA coil) */
	uint64_t ok_checks;         /* cumulative verified enable/switch/watchdog checks (ois_ok=) */
	uint64_t wdog_next_frame;   /* next session_frames tick for periodic watchdog readback */
	uint64_t recov_cooldown_frame; /* earliest session_frames eligible for next recovery */
	uint32_t wdog_burst_defer;  /* consecutive healthy watchdog deferrals during shutter/VCM bursts */
	uint32_t wdog_defer_total;  /* cumulative burst-busy watchdog deferrals (ois_dfr=) */
	uint32_t wdog_retries;      /* cumulative transient 1-read retries recovered clean (ois_rty=) */
	uint32_t sessions_probed;   /* cumulative s1 DW9784 power-up probes (0 = on-demand unprobed) */
	uint32_t vcm_init_sync;     /* last s1 0xD013 hyperfocal init readback exact match (0/1) */
	uint32_t mode_switches;     /* cumulative runtime STILL<->MOVIE<->ON<->CENTER transitions */
	uint32_t thermal_defers;    /* cumulative bounded rapid-switch coil settle deferrals */
	uint64_t last_switch_frame; /* session_frames of most recent runtime mode transition */
};

#define NX_OIS_SWITCH_MIN_GAP_FRAMES 3u /* >=3-frame coil/DSP settle between rapid STILL<->MOVIE toggles */

static inline uint32_t
nx_ois_abi_to_stat(uint32_t abi_mode)
{
	switch (abi_mode) {
	case REDWOOD_CAM_OIS_STILL:
		return NX_OIS_STAT_STILL;
	case REDWOOD_CAM_OIS_MOVIE:
		return NX_OIS_STAT_MOVIE;
	case REDWOOD_CAM_OIS_ON:
		return NX_OIS_STAT_ON;
	default:
		return NX_OIS_STAT_OFF;
	}
}

static inline void
nx_ois_fsm_init(struct nx_ois_fsm *f, uint32_t enable)
{
	if (f == NULL) {
		return;
	}
	__atomic_store_n(&f->enable, (enable != 0u) ? 1u : 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->live_stat, NX_OIS_STAT_OFF, __ATOMIC_RELAXED);
	f->abi_mode = REDWOOD_CAM_OIS_CENTER;
	f->desired_abi = REDWOOD_CAM_OIS_STILL;
	__atomic_store_n(&f->last_active_stat, NX_OIS_STAT_OFF, __ATOMIC_RELAXED);
	f->consec_err = 0u;
	__atomic_store_n(&f->total_err, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->fault_latched, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->cal_applied, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->last_rb, 0xffffu, __ATOMIC_RELAXED);
	__atomic_store_n(&f->submode_rb, 0xffffu, __ATOMIC_RELAXED);
	f->session_recov = 0u;
	__atomic_store_n(&f->recov_attempts, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->recov_ok, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->servo_off_cnt, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->ok_checks, 0ULL, __ATOMIC_RELAXED);
	f->wdog_next_frame = 0u;
	f->recov_cooldown_frame = 0u;
	f->wdog_burst_defer = 0u;
	__atomic_store_n(&f->wdog_defer_total, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->wdog_retries, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->sessions_probed, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->vcm_init_sync, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->mode_switches, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->thermal_defers, 0u, __ATOMIC_RELAXED);
	f->last_switch_frame = 0ULL;
}

static inline void
nx_ois_fsm_on_stream_start(struct nx_ois_fsm *f, uint32_t enable)
{
	if (f == NULL) {
		return;
	}
	__atomic_store_n(&f->enable, (enable != 0u) ? 1u : 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->live_stat, NX_OIS_STAT_OFF, __ATOMIC_RELAXED);
	f->abi_mode = REDWOOD_CAM_OIS_CENTER;
	f->consec_err = 0u;
	f->session_recov = 0u;
	__atomic_store_n(&f->fault_latched, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->cal_applied, 0u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->last_rb, 0xffffu, __ATOMIC_RELAXED);
	__atomic_store_n(&f->submode_rb, 0xffffu, __ATOMIC_RELAXED);
	f->wdog_next_frame = NX_OIS_WDOG_PERIOD_FRAMES;
	f->recov_cooldown_frame = 0u;
	f->wdog_burst_defer = 0u;
	f->last_switch_frame = 0ULL;
}

static inline void
nx_ois_fsm_record_probe(struct nx_ois_fsm *f)
{
	if (f != NULL) {
		(void)__atomic_add_fetch(&f->sessions_probed, 1u, __ATOMIC_RELAXED);
	}
}

static inline void
nx_ois_fsm_set_vcm_init_sync(struct nx_ois_fsm *f, bool synced)
{
	if (f != NULL) {
		__atomic_store_n(&f->vcm_init_sync, synced ? 1u : 0u, __ATOMIC_RELAXED);
	}
}

static inline const char *
nx_ois_fsm_state_label(const struct nx_ois_fsm *f)
{
	if (f == NULL) {
		return "unprobed";
	}
	if (__atomic_load_n(&f->live_stat, __ATOMIC_RELAXED) != NX_OIS_STAT_OFF) {
		return "active";
	}
	if (__atomic_load_n(&f->fault_latched, __ATOMIC_RELAXED) != 0u) {
		return "fault";
	}
	if (__atomic_load_n(&f->enable, __ATOMIC_RELAXED) == 0u) {
		return "disabled";
	}
	if (__atomic_load_n(&f->sessions_probed, __ATOMIC_RELAXED) == 0u) {
		return "unprobed";
	}
	return "standby";
}

static inline void
nx_ois_fsm_on_stream_stop(struct nx_ois_fsm *f)
{
	if (f == NULL) {
		return;
	}
	__atomic_store_n(&f->live_stat, NX_OIS_STAT_OFF, __ATOMIC_RELAXED);
	f->abi_mode = REDWOOD_CAM_OIS_CENTER;
	f->consec_err = 0u;
	f->wdog_next_frame = 0u;
	f->recov_cooldown_frame = 0u;
	f->wdog_burst_defer = 0u;
	f->last_switch_frame = 0ULL;
}

/* Wave 20: Pure-integer sensor contract helpers & DW9784 rapid-switch / short-VBI guards */
static inline uint32_t
nx_cam_sensor_exp_delay_expected(uint32_t sensor)
{
	/* Stock sensormodule calibration: OV02F10 (s0) = N+1, OV50E40 (s1)/OV16A1Q (s2)/OV50D40 (s3) = N+2 */
	return (sensor == 0u) ? 1u : 2u;
}

static inline bool
nx_cam_sensor_supports_ois(uint32_t sensor)
{
	return sensor == 1u;
}

/* Prevent rapid back-to-back STILL<->MOVIE I2C/coil thrashing during sustained switching;
 * safety CENTER / sysctl=0 disable ALWAYS bypasses cooldown immediately. */
static inline bool
nx_ois_fsm_should_defer_runtime_switch(struct nx_ois_fsm *f, uint32_t req_abi, uint64_t session_frames)
{
	if (f == NULL || req_abi > REDWOOD_CAM_OIS_ON || req_abi == REDWOOD_CAM_OIS_CENTER) {
		return false;
	}
	if (__atomic_load_n(&f->enable, __ATOMIC_RELAXED) == 0u ||
	    __atomic_load_n(&f->fault_latched, __ATOMIC_RELAXED) != 0u) {
		return false;
	}
	uint32_t cur_stat = __atomic_load_n(&f->live_stat, __ATOMIC_RELAXED);
	uint32_t want_stat = nx_ois_abi_to_stat(req_abi);
	if (cur_stat == NX_OIS_STAT_OFF || want_stat == cur_stat) {
		return false;
	}
	if (f->last_switch_frame != 0ULL &&
	    session_frames < (f->last_switch_frame + NX_OIS_SWITCH_MIN_GAP_FRAMES)) {
		(void)__atomic_add_fetch(&f->thermal_defers, 1u, __ATOMIC_RELAXED);
		return true;
	}
	return false;
}

/* Cap VCM focus I2C steps when an OIS mode switch already consumed short HFR VBI (<1200 us,
 * e.g. OV50E40 4K60 2PD 298 us VBI) so OIS + VCM never combine to overrun next SOF. */
static inline uint32_t
nx_ois_fsm_short_vbi_focus_budget(bool ois_applied_in_vbi, uint32_t vbi_us, uint32_t base_budget)
{
	if (ois_applied_in_vbi && vbi_us < NX_OIS_WDOG_MIN_VBI_US) {
		return 0u;
	}
	return base_budget;
}

static inline void
nx_ois_fsm_set_enable(struct nx_ois_fsm *f, uint32_t enable)
{
	if (f == NULL) {
		return;
	}
	uint32_t en = (enable != 0u) ? 1u : 0u;
	__atomic_store_n(&f->enable, en, __ATOMIC_RELAXED);
	if (en != 0u) {
		/* Runtime re-enable clears latched watchdog fault & recovery budget for clean recovery */
		__atomic_store_n(&f->fault_latched, 0u, __ATOMIC_RELAXED);
		f->consec_err = 0u;
		f->session_recov = 0u;
		f->recov_cooldown_frame = 0u;
		f->wdog_burst_defer = 0u;
	}
}

/* Absorb pre-queued hw.nx789j_cam_ois / REDWOOD_CAMERA_OIS_MODE requests during s1 cold init
 * so DW9784 enters target MOVIE/STILL/ON/CENTER directly without a redundant STILL->MOVIE kick. */
static inline uint32_t
nx_ois_fsm_resolve_init_abi(struct nx_ois_fsm *f, bool has_sys, uint32_t sys_en,
    bool has_req, uint32_t req_abi)
{
	if (f == NULL) {
		return REDWOOD_CAM_OIS_STILL;
	}
	if (has_sys) {
		nx_ois_fsm_set_enable(f, sys_en);
	}
	if (has_req && req_abi <= REDWOOD_CAM_OIS_ON) {
		if (req_abi != REDWOOD_CAM_OIS_CENTER) {
			f->desired_abi = req_abi;
		}
		return req_abi;
	}
	uint32_t init_abi = f->desired_abi;
	if (init_abi > REDWOOD_CAM_OIS_ON || init_abi == REDWOOD_CAM_OIS_CENTER) {
		init_abi = REDWOOD_CAM_OIS_STILL;
	}
	return init_abi;
}

/* Evaluate DW9784 0xD013 post-walk readback without corrupting logical VCM position when
 * hardware ACKed every soft-step write but 0xD013 readback mirrors power-on park_rb (0x0190). */
static inline void
nx_dw9784_eval_init_readback(uint16_t park_rb, uint16_t init_rb, uint32_t init_target,
    bool walk_ok, bool rb_ok, uint32_t *pos_out, bool *synced_out)
{
	uint32_t clamped_target = (init_target <= NX_DW9784_MAX_CODE) ? init_target : NX_DW9784_MAX_CODE;
	uint32_t actual_dac = ((uint32_t)init_rb >> NX_DW9784_DATA_SHIFT) & NX_DW9784_MAX_CODE;
	bool synced = false;
	uint32_t pos = NX_DW9784_INIT_CODE;

	if (rb_ok && actual_dac == clamped_target) {
		synced = true;
		pos = actual_dac;
	} else if (walk_ok && rb_ok && init_rb == park_rb) {
		/* All 0xD013 writes ACKed, readback statically reflects initial park_rb (0x0190):
		 * keep logical position at commanded hyperfocal target while honestly reporting sync=0. */
		synced = false;
		pos = clamped_target;
	} else if (rb_ok) {
		synced = false;
		pos = actual_dac;
	} else {
		synced = false;
		pos = walk_ok ? clamped_target : NX_DW9784_INIT_CODE;
	}
	if (pos_out != NULL) {
		*pos_out = pos;
	}
	if (synced_out != NULL) {
		*synced_out = synced;
	}
}

static inline bool
nx_ois_fsm_plan_transition(const struct nx_ois_fsm *f, uint32_t req_abi,
    bool force_enable_seq, struct nx_ois_plan *plan)
{
	if (f == NULL || plan == NULL || req_abi > REDWOOD_CAM_OIS_ON) {
		return false;
	}
	plan->nops = 0u;
	plan->verify_reg0 = 0u;
	plan->verify_exp0 = 0u;
	plan->target_stat = NX_OIS_STAT_OFF;
	plan->target_abi = REDWOOD_CAM_OIS_CENTER;
	plan->is_noop = false;

	uint32_t flt = __atomic_load_n(&f->fault_latched, __ATOMIC_RELAXED);
	uint32_t cur_stat = __atomic_load_n(&f->live_stat, __ATOMIC_RELAXED);
	uint32_t en = __atomic_load_n(&f->enable, __ATOMIC_RELAXED);
	uint32_t eff = (en == 0u || flt != 0u) ? REDWOOD_CAM_OIS_CENTER : req_abi;

	if (eff == REDWOOD_CAM_OIS_CENTER) {
		plan->ops[0].reg = NX_DW9784_REG_OIS_MODE;
		plan->ops[0].val = 0x0001u;
		plan->ops[0].delay_us = 1000u;
		plan->ops[1].reg = NX_DW9784_REG_OIS_CENTER;
		plan->ops[1].val = NX_DW9784_OIS_CENTER_HOLD;
		plan->ops[1].delay_us = 1000u;
		plan->nops = 2u;
		plan->verify_reg0 = NX_DW9784_REG_OIS_CENTER;
		plan->verify_exp0 = NX_DW9784_OIS_CENTER_HOLD;
		plan->target_stat = NX_OIS_STAT_OFF;
		plan->target_abi = REDWOOD_CAM_OIS_CENTER;
	} else if (eff == REDWOOD_CAM_OIS_ON) {
		plan->ops[0].reg = NX_DW9784_REG_OIS_MODE;
		plan->ops[0].val = 0x0001u;
		plan->ops[0].delay_us = 1000u;
		plan->ops[1].reg = NX_DW9784_REG_OIS_CENTER;
		plan->ops[1].val = NX_DW9784_OIS_ON;
		plan->ops[1].delay_us = 1000u;
		plan->nops = 2u;
		plan->verify_reg0 = NX_DW9784_REG_OIS_CENTER;
		plan->verify_exp0 = NX_DW9784_OIS_ON;
		plan->target_stat = NX_OIS_STAT_ON;
		plan->target_abi = REDWOOD_CAM_OIS_ON;
	} else {
		/* STILL or MOVIE: MUST re-issue EnableOIS (0x7012=1, 0x7011=0) whenever leaving CENTER/OFF */
		uint32_t n = 0u;
		if (force_enable_seq || cur_stat == NX_OIS_STAT_OFF) {
			plan->ops[n].reg = NX_DW9784_REG_OIS_MODE;
			plan->ops[n].val = 0x0001u;
			plan->ops[n].delay_us = 1000u;
			n++;
			plan->ops[n].reg = NX_DW9784_REG_OIS_CENTER;
			plan->ops[n].val = NX_DW9784_OIS_ON;
			plan->ops[n].delay_us = 1000u;
			n++;
		}
		plan->ops[n].reg = NX_DW9784_REG_OIS_SUBMODE;
		plan->ops[n].val = (eff == REDWOOD_CAM_OIS_MOVIE) ?
		    NX_DW9784_OIS_MOVIE : NX_DW9784_OIS_STILL;
		plan->ops[n].delay_us = 1000u;
		n++;
		plan->ops[n].reg = NX_DW9784_REG_OIS_COMMIT;
		plan->ops[n].val = NX_DW9784_OIS_COMMIT_VAL;
		plan->ops[n].delay_us = 1000u;
		n++;
		plan->nops = n;
		plan->verify_reg0 = NX_DW9784_REG_OIS_CENTER;
		plan->verify_exp0 = NX_DW9784_OIS_ON;
		plan->target_stat = nx_ois_abi_to_stat(eff);
		plan->target_abi = eff;
	}

	if (!force_enable_seq && cur_stat == plan->target_stat && f->abi_mode == plan->target_abi) {
		plan->is_noop = true;
	}
	return true;
}

static inline bool
nx_ois_fsm_on_transition_result(struct nx_ois_fsm *f, const struct nx_ois_plan *plan,
    bool writes_ok, bool rb_ok, uint16_t rb_val, bool latch_immediately, uint64_t session_frames)
{
	if (f == NULL || plan == NULL) {
		return false;
	}
	__atomic_store_n(&f->last_rb, rb_ok ? (uint32_t)rb_val : 0xffffu, __ATOMIC_RELAXED);
	bool ok = writes_ok && (plan->verify_reg0 == 0u || (rb_ok && rb_val == plan->verify_exp0));
	if (ok) {
		__atomic_store_n(&f->live_stat, plan->target_stat, __ATOMIC_RELAXED);
		f->abi_mode = plan->target_abi;
		f->consec_err = 0u;
		if (!latch_immediately) {
			(void)__atomic_add_fetch(&f->mode_switches, 1u, __ATOMIC_RELAXED);
			f->last_switch_frame = (session_frames > 0ULL) ? session_frames : 1ULL;
		}
		if (plan->target_stat != NX_OIS_STAT_OFF) {
			__atomic_store_n(&f->last_active_stat, plan->target_stat, __ATOMIC_RELAXED);
			(void)__atomic_add_fetch(&f->ok_checks, 1ULL, __ATOMIC_RELAXED);
			f->wdog_next_frame = session_frames + NX_OIS_WDOG_PERIOD_FRAMES;
		}
		return false;
	}
	(void)__atomic_add_fetch(&f->total_err, 1u, __ATOMIC_RELAXED);
	f->consec_err++;
	if (latch_immediately || f->consec_err >= NX_OIS_FAULT_THRESH) {
		__atomic_store_n(&f->fault_latched, 1u, __ATOMIC_RELAXED);
		__atomic_store_n(&f->live_stat, NX_OIS_STAT_OFF, __ATOMIC_RELAXED);
		f->abi_mode = REDWOOD_CAM_OIS_CENTER;
		return true;
	}
	return false;
}

static inline bool
nx_ois_fsm_wdog_due(const struct nx_ois_fsm *f, uint64_t session_frames, uint32_t vbi_us)
{
	if (f == NULL) {
		return false;
	}
	return (__atomic_load_n(&f->enable, __ATOMIC_RELAXED) != 0u &&
	    __atomic_load_n(&f->fault_latched, __ATOMIC_RELAXED) == 0u &&
	    __atomic_load_n(&f->live_stat, __ATOMIC_RELAXED) != NX_OIS_STAT_OFF &&
	    vbi_us >= NX_OIS_WDOG_MIN_VBI_US && session_frames >= f->wdog_next_frame);
}

/* Burst-aware watchdog gate: defers ONLY healthy periodic probes (consec_err == 0) up to
 * NX_OIS_WDOG_MAX_BURST_DEFER (4) frames while HDR-bracket exposure or VCM AF I2C writes
 * are active in the same VBI, avoiding CCI0-M1 contention without ever starving strike
 * re-probes or long AF sweeps. */
static inline bool
nx_ois_fsm_wdog_due_burst(struct nx_ois_fsm *f, uint64_t session_frames, uint32_t vbi_us,
    bool burst_i2c_busy)
{
	if (!nx_ois_fsm_wdog_due(f, session_frames, vbi_us)) {
		return false;
	}
	if (burst_i2c_busy && f->consec_err == 0u && f->wdog_burst_defer < NX_OIS_WDOG_MAX_BURST_DEFER) {
		f->wdog_burst_defer++;
		(void)__atomic_add_fetch(&f->wdog_defer_total, 1u, __ATOMIC_RELAXED);
		return false;
	}
	f->wdog_burst_defer = 0u;
	return true;
}

static inline void
nx_ois_fsm_record_wdog_retry(struct nx_ois_fsm *f)
{
	if (f != NULL) {
		(void)__atomic_add_fetch(&f->wdog_retries, 1u, __ATOMIC_RELAXED);
	}
}

static inline uint32_t
nx_ois_fsm_on_wdog_sample_ex(struct nx_ois_fsm *f, bool rb_ok, uint16_t rb_val,
    bool sub_ok, uint16_t sub_val, uint64_t session_frames)
{
	if (f == NULL) {
		return NX_OIS_WDOG_ACT_NONE;
	}
	f->wdog_burst_defer = 0u;
	__atomic_store_n(&f->last_rb, rb_ok ? (uint32_t)rb_val : 0xffffu, __ATOMIC_RELAXED);
	if (sub_ok) {
		__atomic_store_n(&f->submode_rb, (uint32_t)sub_val, __ATOMIC_RELAXED);
	}
	if (rb_ok && rb_val == NX_DW9784_OIS_ON) {
		f->consec_err = 0u;
		(void)__atomic_add_fetch(&f->ok_checks, 1ULL, __ATOMIC_RELAXED);
		f->wdog_next_frame = session_frames + NX_OIS_WDOG_PERIOD_FRAMES;
		return NX_OIS_WDOG_ACT_NONE;
	}
	(void)__atomic_add_fetch(&f->total_err, 1u, __ATOMIC_RELAXED);
	f->consec_err++;
	if (f->consec_err >= NX_OIS_FAULT_THRESH) {
		__atomic_store_n(&f->fault_latched, 1u, __ATOMIC_RELAXED);
		__atomic_store_n(&f->live_stat, NX_OIS_STAT_OFF, __ATOMIC_RELAXED);
		f->abi_mode = REDWOOD_CAM_OIS_CENTER;
		return NX_OIS_WDOG_ACT_DEGRADE;
	}
	f->wdog_next_frame = session_frames + 1u;
	if (f->consec_err == 2u &&
	    f->session_recov < NX_OIS_MAX_RECOV_PER_SESSION &&
	    session_frames >= f->recov_cooldown_frame) {
		return NX_OIS_WDOG_ACT_RECOVER;
	}
	return NX_OIS_WDOG_ACT_NONE;
}

static inline __attribute__((unused)) bool
nx_ois_fsm_on_wdog_sample(struct nx_ois_fsm *f, bool rb_ok, uint16_t rb_val, uint64_t session_frames)
{
	return nx_ois_fsm_on_wdog_sample_ex(f, rb_ok, rb_val, false, 0xffffu, session_frames) ==
	    NX_OIS_WDOG_ACT_DEGRADE;
}

/* Record bounded smooth re-lock outcome triggered by NX_OIS_WDOG_ACT_RECOVER.
 * Returns true if recovery failed and caller MUST issue safe center-hold degrade. */
static inline bool
nx_ois_fsm_on_recovery_result(struct nx_ois_fsm *f, const struct nx_ois_plan *plan,
    bool writes_ok, bool rb_ok, uint16_t rb_val, uint64_t session_frames)
{
	if (f == NULL || plan == NULL) {
		return false;
	}
	f->session_recov++;
	(void)__atomic_add_fetch(&f->recov_attempts, 1u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->last_rb, rb_ok ? (uint32_t)rb_val : 0xffffu, __ATOMIC_RELAXED);
	bool ok = writes_ok && (plan->verify_reg0 == 0u || (rb_ok && rb_val == plan->verify_exp0));
	if (ok && plan->target_stat != NX_OIS_STAT_OFF) {
		__atomic_store_n(&f->live_stat, plan->target_stat, __ATOMIC_RELAXED);
		f->abi_mode = plan->target_abi;
		f->consec_err = 0u;
		__atomic_store_n(&f->last_active_stat, plan->target_stat, __ATOMIC_RELAXED);
		(void)__atomic_add_fetch(&f->recov_ok, 1u, __ATOMIC_RELAXED);
		(void)__atomic_add_fetch(&f->ok_checks, 1ULL, __ATOMIC_RELAXED);
		f->recov_cooldown_frame = session_frames + NX_OIS_RECOV_COOLDOWN_FRAMES;
		f->wdog_next_frame = session_frames + NX_OIS_WDOG_PERIOD_FRAMES;
		return false;
	}
	(void)__atomic_add_fetch(&f->total_err, 1u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->fault_latched, 1u, __ATOMIC_RELAXED);
	__atomic_store_n(&f->live_stat, NX_OIS_STAT_OFF, __ATOMIC_RELAXED);
	f->abi_mode = REDWOOD_CAM_OIS_CENTER;
	return true;
}

/* Plan factory post-VCM-park DisableOIS/ServoOff (0x7012=1, 0x7011=0x0002, verified in
 * com.zte.sensormodule.zte_ov50e40_aston.bin OISDriver) + DSP standby (0xD002=0x0000)
 * for 0 mA residual coil current before cutting ldom7 / GPIO111. */
static inline bool
nx_ois_fsm_plan_servo_off(struct nx_ois_plan *plan)
{
	if (plan == NULL) {
		return false;
	}
	plan->ops[0].reg = NX_DW9784_REG_OIS_MODE;
	plan->ops[0].val = 0x0001u;
	plan->ops[0].delay_us = 1000u;
	plan->ops[1].reg = NX_DW9784_REG_OIS_CENTER;
	plan->ops[1].val = NX_DW9784_OIS_SERVO_OFF;
	plan->ops[1].delay_us = 1000u;
	plan->ops[2].reg = NX_DW9784_REG_PWR_DN;
	plan->ops[2].val = 0x0000u;
	plan->ops[2].delay_us = 1000u;
	plan->nops = 3u;
	plan->verify_reg0 = 0u;
	plan->verify_exp0 = 0u;
	plan->target_stat = NX_OIS_STAT_OFF;
	plan->target_abi = REDWOOD_CAM_OIS_CENTER;
	plan->is_noop = false;
	return true;
}

static inline void
nx_ois_fsm_on_servo_off(struct nx_ois_fsm *f, bool ok)
{
	if (f == NULL) {
		return;
	}
	if (ok) {
		(void)__atomic_add_fetch(&f->servo_off_cnt, 1u, __ATOMIC_RELAXED);
	}
	nx_ois_fsm_on_stream_stop(f);
}
/* REDWOOD_OIS_FSM_END */

static struct nx_ois_fsm nx_live_ois_fsm = {
	.enable = 1u,
	.live_stat = NX_OIS_STAT_OFF,
	.abi_mode = REDWOOD_CAM_OIS_CENTER,
	.desired_abi = REDWOOD_CAM_OIS_STILL,
	.last_rb = 0xffffu,
	.submode_rb = 0xffffu,
};

static struct nx_live_exp_pipe nx_live_exp_pipe = {
	.delay = 2u,
	.active = { .vts = 6250u, .exp = 3125u, .gain = 768u, .valid = true },
};
static uint32_t nx_live_written_vts = 6250u;
static uint32_t nx_live_written_exp = 3125u;
static uint32_t nx_live_written_gain = 768u;

/* Protected by nx_live_exp_lock */
static uint32_t nx_live_req_vts = 10544u;
static uint32_t nx_live_req_exp = 5272u;
static uint32_t nx_live_req_gain = 768u;
static bool nx_live_req_pending;
static uint32_t nx_live_req_focus = NX_DW9784_INIT_CODE;
static bool nx_live_req_focus_pending;
static uint32_t nx_live_req_ois_mode = REDWOOD_CAM_OIS_STILL;
static bool nx_live_req_ois_pending;
static uint32_t nx_live_ois_sysctl_val = 1u;
static bool nx_live_ois_sysctl_pending;

static struct redwood_camera_capture nx_live_cap;
static struct redwood_camera_frame nx_live_hdr;
static struct redwood_camera_eeprom nx_live_eeprom;
static struct redwood_camera_eeprom_lsc nx_live_eeprom_lsc;
static struct redwood_camera_eeprom nx_live_eeprom_by_sensor[4];
static bool nx_live_eeprom_probed_sensor[4];
static uint8_t nx_live_eep_tmp[1024];

/* Parallel CSID-Lite 0 RDI1 (VC=1, DT=0x2B) + VFE-Lite 0 WM1 hardware 2PD PDAF 3-slot ring */
static vm_offset_t nx_live_pd_pool_va[NX_LIVE_MAX_SLOTS];
static vm_size_t nx_live_pd_pool_slot_bytes;
static uint64_t nx_live_pd_pool_pa[NX_LIVE_MAX_SLOTS];
static uint32_t nx_live_pd_pool_count;
static bool nx_live_pd_pool_ready;

static vm_offset_t nx_live_pd_slot_va[NX_LIVE_MAX_SLOTS];
static vm_size_t nx_live_pd_slot_alloc_bytes;
static uint32_t nx_live_pd_slot_stride;
static uint64_t nx_live_pd_pa[NX_LIVE_MAX_SLOTS];
static uint32_t nx_live_pd_slot_count;
static struct nx_live_slot_q nx_live_pd_q;
static bool nx_live_pd_active;
static bool nx_live_pd_frame_ready;
static bool nx_live_pd_need_civac;
static uint32_t nx_live_pd_ready_slot;
static uint64_t nx_live_pd_seq;
static uint64_t nx_live_pd_total_frames;
static uint64_t nx_live_pd_session_frames;
static uint64_t nx_live_pd_done_time;
static uint64_t nx_live_pd_rdi0_seq;
static uint32_t nx_live_pd_focus = REDWOOD_CAMERA_NO_FOCUS;
static uint32_t nx_live_pd_flags;
static uint32_t nx_live_pd_err;
static uint32_t nx_live_pd_sof;
static uint32_t nx_live_pd_last_rearm_sof;
static uint32_t __unused nx_live_pd_rearms;

static uint32_t
nx_live_norm_mode(uint32_t sensor, uint32_t raw_mode)
{
	if (raw_mode == ~0u || raw_mode == 0u || raw_mode == 30u) {
		return 0u;
	}
	if (sensor == 1u) {
		if (raw_mode == 720240u) {
			return 720240u;
		}
		if (raw_mode == 200u) {
			return 200u;
		}
		if (raw_mode == 10u) {
			return 10u;
		}
		if (raw_mode == 240u) {
			return 240u;
		}
		if (raw_mode == 120u) {
			return 120u;
		}
		if (raw_mode == 4060u) {
			return 4060u;
		}
		if (raw_mode == 60u) {
			return 60u;
		}
		return 0u;
	}
	if (sensor == 3u) {
		if (raw_mode == 6u) {
			return 6u;
		}
		return (raw_mode == 60u || raw_mode == 4060u) ? 60u : 0u;
	}
	return 0u;
}

static const struct nx_live_sensor_spec *
nx_live_spec_for_mode(uint32_t sensor, uint32_t mode)
{
	uint32_t m = nx_live_norm_mode(sensor, mode);
	switch (sensor) {
	case 0u:
		return &nx_spec_macro;
	case 2u:
		return &nx_spec_front;
	case 3u:
		if (m == 6u) {
			return &nx_spec_ultra_night;
		}
		if (m == 60u) {
			return &nx_spec_ultra_4k60;
		}
		return (nx_live_uw_4k16x9 != 0u) ? &nx_spec_ultra : &nx_spec_ultra_12mp;
	default:
		if (m == 720240u) {
			return &nx_spec_wide_720p240;
		}
		if (m == 200u) {
			return &nx_spec_wide_isz2x;
		}
		if (m == 10u) {
			return &nx_spec_wide_night;
		}
		if (m == 240u) {
			return &nx_spec_wide_1080p240;
		}
		if (m == 120u) {
			return (nx_live_hfr_sub != 0u) ? &nx_spec_wide_1080p120_sub : &nx_spec_wide_1080p120;
		}
		if (m == 4060u) {
			return (nx_live_60fps_no2pd != 0u) ? &nx_spec_wide_4k60_no2pd : &nx_spec_wide_4k60;
		}
		if (m == 60u) {
			if (nx_live_hfr_sub != 0u) {
				return &nx_spec_wide_1080p60_sub;
			}
			return (nx_live_60fps_no2pd != 0u) ? &nx_spec_wide_4k60_no2pd : &nx_spec_wide_1080p60;
		}
		if (nx_live_wide_720p != 0u) {
			return &nx_spec_wide_720p;
		}
		if (nx_live_wide_1080p != 0u) {
			return &nx_spec_wide_1080p;
		}
		return &nx_spec_wide_12mp;
	}
}

static const struct nx_live_sensor_spec *
nx_live_spec_for(uint32_t sensor)
{
	uint32_t m = (sensor == nx_live_active_sensor) ? nx_live_active_mode : 0u;
	return nx_live_spec_for_mode(sensor, m);
}

static void
nx_live_reset_sensor_defaults_locked(const struct nx_live_sensor_spec *sp, bool keep_ois_desired)
{
	uint32_t exp_delay = sp->exp_frame_delay ? sp->exp_frame_delay : nx_cam_sensor_exp_delay_expected(sp->sensor);
	bool has_ois = nx_cam_sensor_supports_ois(sp->sensor);
	nx_exp_pipe_reset(&nx_live_exp_pipe, exp_delay,
	    sp->init_vts, sp->init_exp, sp->init_gain);
	nx_live_written_vts = sp->init_vts;
	nx_live_written_exp = sp->init_exp;
	nx_live_written_gain = sp->init_gain;
	nx_live_vcm_ok = false;
	nx_live_vcm_pos = NX_DW9784_INIT_CODE;
	nx_ois_fsm_on_stream_stop(&nx_live_ois_fsm);
	if (!keep_ois_desired || !has_ois || nx_live_ois_fsm.desired_abi > REDWOOD_CAM_OIS_ON) {
		nx_live_ois_fsm.desired_abi = REDWOOD_CAM_OIS_STILL;
	}
	nx_live_active_focus = (has_ois && nx_live_af_enable != 0u) ?
	    NX_DW9784_INIT_CODE : REDWOOD_CAMERA_NO_FOCUS;
	nx_live_staged_focus = nx_live_active_focus;
	nx_live_staged_focus_valid = false;
	lck_mtx_lock(&nx_live_exp_lock);
	nx_live_req_vts = sp->init_vts;
	nx_live_req_exp = sp->init_exp;
	nx_live_req_gain = sp->init_gain;
	nx_live_req_pending = false;
	nx_live_req_focus = NX_DW9784_INIT_CODE;
	nx_live_req_focus_pending = false;
	if (!keep_ois_desired || !has_ois) {
		nx_live_req_ois_mode = REDWOOD_CAM_OIS_STILL;
		nx_live_req_ois_pending = false;
	}
	lck_mtx_unlock(&nx_live_exp_lock);
}

static void
nx_live_clamp_exp(const struct nx_live_sensor_spec *sp, uint32_t lines, uint32_t gain,
    uint32_t frame_lines, uint32_t *vts_out, uint32_t *exp_out, uint32_t *gain_out)
{
	uint32_t exp = lines;
	uint32_t vts = frame_lines;
	uint32_t g = gain;

	if (exp < 8u) {
		exp = 8u;
	}
	if (exp > sp->fll_max - sp->margin) {
		exp = sp->fll_max - sp->margin;
	}
	if (vts == 0u) {
		vts = exp + sp->margin;
	}
	if (vts < sp->fll_min) {
		vts = sp->fll_min;
	}
	if (vts > sp->fll_max) {
		vts = sp->fll_max;
	}
	vts &= ~1u;
	if (exp > vts - sp->margin) {
		exp = vts - sp->margin;
	}
	if (sp->sensor == 1u && sp->tbl_id == 0u) {
		/* Stock com.zte.sensor.ov50e40_aston.so CalculateExposure (0x61c8..0x627c):
		 * Mode 0 (50MP QBC Remosaic) requires 4-line aligned exposure >= 8 lines. */
		exp &= ~3u;
		if (exp < 8u) {
			exp = 8u;
		}
	} else if (sp->sensor == 2u) {
		exp &= ~1u;
		if (exp < 8u) {
			exp = 8u;
		}
	}
	if (g < sp->gain_unity) {
		g = sp->gain_unity;
	}
	if (g > sp->gain_max) {
		g = sp->gain_max;
	}
	if (sp->sensor == 1u || sp->sensor == 3u) {
		g &= ~1u;
	}
	*vts_out = vts;
	*exp_out = exp;
	*gain_out = g;
}

static bool
nx_live_sensor_stream(const struct nx_live_sensor_spec *sp, const struct s2_bus *bus, bool on)
{
	if (sp->sensor == 0u) {
		return s3b_ov02f10_stream(bus, on);
	}
	return s2_i2c_write(bus, sp->addr7, 0x0100u, 2u, on ? 0x01u : 0x00u);
}

static bool
nx_live_sensor_apply_exp(const struct nx_live_sensor_spec *sp, const struct s2_bus *bus,
    uint32_t vts, uint32_t exp_lines, uint32_t gain, bool grouphold)
{
	if (sp->sensor == 0u) {
		/* OV02F10: binary-verified com.zte.sensor.ov02f10_aston.so FillExposureSettings (vblank = vts - 1220) */
		uint32_t vblank = (vts > 1220u) ? (vts - 1220u) : 0u;
		if (vblank > 0xffffu) {
			vblank = 0xffffu;
		}
		(void)grouphold;
		return s2_i2c_write(bus, sp->addr7, 0xfdu, 1u, 0x01u) &&
		    s2_i2c_write(bus, sp->addr7, 0x22u, 1u, (uint8_t)gain) &&
		    s2_i2c_write(bus, sp->addr7, 0x14u, 1u, (uint8_t)((vblank >> 8) & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x15u, 1u, (uint8_t)(vblank & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x0eu, 1u, (uint8_t)((exp_lines >> 8) & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x0fu, 1u, (uint8_t)(exp_lines & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x9bu, 1u, 0x40u) &&
		    s2_i2c_write(bus, sp->addr7, 0xfeu, 1u, 0x02u) &&
		    s2_i2c_write(bus, sp->addr7, 0xfdu, 1u, 0x00u);
	}
	if (sp->sensor == 1u) {
		/* OV50E40: verified com.zte.sensor.ov50e40_aston.so FillExposureSettings (0x6948..0x69a0):
		 * 0x3506 is ONLY programmed for binned modes (resolutionIndex != 0); Mode 0 (50MP QBC)
		 * keeps its init register 0x3506=0x58 and skips 0x3506 during exposure updates! */
		uint8_t r3506 = (gain >= 0x0400u) ? 0xfbu : 0xf9u;
		bool ok = true;
		if (grouphold) {
			ok = s2_i2c_write(bus, sp->addr7, 0x3208u, 2u, 0x00u);
		}
		if (sp->tbl_id != 0u) {
			ok = ok && s2_i2c_write(bus, sp->addr7, 0x3506u, 2u, r3506);
		}
		ok = ok &&
		    s2_i2c_write(bus, sp->addr7, 0x3840u, 2u, (uint8_t)((vts >> 16) & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x380eu, 2u, (uint8_t)((vts >> 8) & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x380fu, 2u, (uint8_t)(vts & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x3500u, 2u, (uint8_t)((exp_lines >> 16) & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x3501u, 2u, (uint8_t)((exp_lines >> 8) & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x3502u, 2u, (uint8_t)(exp_lines & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x3508u, 2u, (uint8_t)((gain >> 8) & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x3509u, 2u, (uint8_t)(gain & 0xfeu));
		if (!grouphold) {
			ok = ok &&
			    s2_i2c_write(bus, sp->addr7, 0x350au, 2u, 0x01u) &&
			    s2_i2c_write(bus, sp->addr7, 0x350bu, 2u, 0x00u) &&
			    s2_i2c_write(bus, sp->addr7, 0x350cu, 2u, 0x00u);
		} else {
			ok = ok &&
			    s2_i2c_write(bus, sp->addr7, 0x3208u, 2u, 0x10u) &&
			    s2_i2c_write(bus, sp->addr7, 0x3208u, 2u, 0xa0u);
		}
		return ok;
	}
	if (sp->sensor == 2u) {
		/* OV16A1Q: verified com.zte.sensor.ov16a1q_aston.so FillExposureSettings */
		bool ok = true;
		if (grouphold) {
			ok = s2_i2c_write(bus, sp->addr7, 0x3208u, 2u, 0x00u);
		}
		ok = ok &&
		    s2_i2c_write(bus, sp->addr7, 0x380eu, 2u, (uint8_t)((vts >> 8) & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x380fu, 2u, (uint8_t)(vts & 0xfeu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x3500u, 2u, (uint8_t)((exp_lines >> 16) & 0x7fu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x3501u, 2u, (uint8_t)((exp_lines >> 8) & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x3502u, 2u, (uint8_t)(exp_lines & 0xfeu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x3508u, 2u, (uint8_t)((gain >> 8) & 0xffu)) &&
		    s2_i2c_write(bus, sp->addr7, 0x3509u, 2u, (uint8_t)(gain & 0xffu));
		if (!grouphold) {
			ok = ok &&
			    s2_i2c_write(bus, sp->addr7, 0x350au, 2u, 0x01u) &&
			    s2_i2c_write(bus, sp->addr7, 0x350bu, 2u, 0x00u) &&
			    s2_i2c_write(bus, sp->addr7, 0x350cu, 2u, 0x00u);
		} else {
			ok = ok &&
			    s2_i2c_write(bus, sp->addr7, 0x3208u, 2u, 0x10u) &&
			    s2_i2c_write(bus, sp->addr7, 0x3208u, 2u, 0xa0u);
		}
		return ok;
	}
	/* OV50D40: verified com.zte.sensor.ov50d40_aston.so — modes 0..2 shift VTS & exp << 1 */
	uint32_t vts2 = vts << 1;
	uint32_t exp2 = exp_lines << 1;
	bool ok = true;
	if (grouphold) {
		ok = s2_i2c_write(bus, sp->addr7, 0x3208u, 2u, 0x00u);
	}
	ok = ok &&
	    s2_i2c_write(bus, sp->addr7, 0x3840u, 2u, (uint8_t)((vts2 >> 16) & 0xffu)) &&
	    s2_i2c_write(bus, sp->addr7, 0x380eu, 2u, (uint8_t)((vts2 >> 8) & 0xffu)) &&
	    s2_i2c_write(bus, sp->addr7, 0x380fu, 2u, (uint8_t)(vts2 & 0xffu)) &&
	    s2_i2c_write(bus, sp->addr7, 0x3500u, 2u, (uint8_t)((exp2 >> 16) & 0xffu)) &&
	    s2_i2c_write(bus, sp->addr7, 0x3501u, 2u, (uint8_t)((exp2 >> 8) & 0xffu)) &&
	    s2_i2c_write(bus, sp->addr7, 0x3502u, 2u, (uint8_t)(exp2 & 0xffu)) &&
	    s2_i2c_write(bus, sp->addr7, 0x3508u, 2u, (uint8_t)((gain >> 8) & 0xffu)) &&
	    s2_i2c_write(bus, sp->addr7, 0x3509u, 2u, (uint8_t)(gain & 0xfeu));
	if (!grouphold) {
		ok = ok &&
		    s2_i2c_write(bus, sp->addr7, 0x350au, 2u, 0x01u) &&
		    s2_i2c_write(bus, sp->addr7, 0x350bu, 2u, 0x00u) &&
		    s2_i2c_write(bus, sp->addr7, 0x350cu, 2u, 0x00u);
	} else {
		ok = ok &&
		    s2_i2c_write(bus, sp->addr7, 0x3208u, 2u, 0x10u) &&
		    s2_i2c_write(bus, sp->addr7, 0x3208u, 2u, 0xa0u);
	}
	return ok;
}

/* Pick a reliable R/W timing register (prefer 0x380c..0x380f HTS/VTS) to read back after table write. */
static bool
nx_reg16_pick_verify_probe(const struct nx_cam_reg16 *tbl, unsigned count,
    uint16_t *reg_out, uint8_t *val_out)
{
	int best = -1;

	for (unsigned i = 1u; i < count; i++) {
		uint16_t r = tbl[i].reg;
		uint8_t v = tbl[i].val;

		if (r >= 0x380cu && r <= 0x380fu && v != 0u && v != 0xffu) {
			best = (int)i;
		}
	}
	if (best < 0) {
		for (unsigned i = 1u; i < count; i++) {
			uint16_t r = tbl[i].reg;
			uint8_t v = tbl[i].val;

			if (r >= 0x3800u && r <= 0x381fu && v != 0u && v != 0xffu) {
				best = (int)i;
			}
		}
	}
	if (best < 0) {
		return false;
	}
	*reg_out = tbl[best].reg;
	*val_out = tbl[best].val;
	return true;
}

static bool
nx_live_write_reg16_table(const struct s2_bus *bus, uint8_t addr7,
    const struct nx_cam_reg16 *tbl, unsigned count, const char *tag)
{
	uint16_t probe_reg = 0u;
	uint8_t probe_val = 0u;
	bool has_probe = nx_reg16_pick_verify_probe(tbl, count, &probe_reg, &probe_val);

	for (unsigned attempt = 0u; attempt < 2u; attempt++) {
		for (unsigned i = 0u; i < count; i++) {
			if ((i & 63u) == 0u &&
			    (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u ||
			     __atomic_load_n(&nx_live_stop_req, __ATOMIC_ACQUIRE) != 0u)) {
				return false;
			}
			if (!s2_i2c_write(bus, addr7, tbl[i].reg, 2u, tbl[i].val)) {
				say("live: %s write failed at idx=%u reg=%#06x\n", tag, i, tbl[i].reg);
				return false;
			}
			if (i == 0u && tbl[i].reg == 0x0103u && tbl[i].val == 0x01u) {
				us(5000);
			} else if ((i & 127u) == 127u) {
				us(500);
			}
		}
		if (attempt == 0u && has_probe && s2_i2c_half_bit_us < 5u) {
			uint16_t rb = 0u;
			bool ok_rb = s2_i2c_read(bus, addr7, probe_reg, 2u, &rb, 1u);

			if (!ok_rb || (uint8_t)rb != probe_val) {
				say("live: %s verify reg=%#06x got=%#04x want=%#04x (ok=%u); backing off half_bit -> 5us and replaying\n",
				    tag, probe_reg, (unsigned)(rb & 0xffu), (unsigned)probe_val, ok_rb ? 1u : 0u);
				s2_i2c_half_bit_us = 5u;
				continue;
			}
			say("live: %s reg16 done (%u single regs, verify %#06x=%#04x OK, half_bit=%uus)\n",
			    tag, count, probe_reg, (unsigned)probe_val, s2_i2c_half_bit_us);
			return true;
		}
		say("live: %s reg16 done (%u single regs, half_bit=%uus)\n",
		    tag, count, s2_i2c_half_bit_us);
		return true;
	}
	return false;
}

/* ---- DW9784 VCM Autofocus + OIS Centering (Rear Wide OV50E40 on CCI0-M1 0x72) ---- */

#define NX_DW9784_MAX_VBI_STEPS         8u      /* Keep live VBI focus slew <= ~8.5 ms (< 16.95 ms 12.5MP VBI) */

/*
 * DW9784 hardware AF register 0xD013 is 11-bit (0..2047) while stock actuatorDriver
 * (SID 0x5760, dataShift=1) and OV50E40 OTP / PDLib use 10-bit logical DAC (0..1023).
 * Keep all kernel state & userland ABI in 10-bit logical DAC and shift exclusively at 0xD013 I/O.
 */
static inline uint16_t
nx_dw9784_dac_to_reg(uint32_t dac)
{
	if (dac > NX_DW9784_MAX_CODE) {
		dac = NX_DW9784_MAX_CODE;
	}
	return (uint16_t)(dac << NX_DW9784_DATA_SHIFT);
}

static inline uint32_t
nx_dw9784_reg_to_dac(uint16_t reg)
{
	return ((uint32_t)reg >> NX_DW9784_DATA_SHIFT) & NX_DW9784_MAX_CODE;
}

static bool
nx_live_vcm_walk_budget_locked(uint32_t target, uint32_t max_steps)
{
	if (!nx_live_vcm_ok || !nx_live_bus.taken) {
		return false;
	}
	if (target > NX_DW9784_MAX_CODE) {
		target = NX_DW9784_MAX_CODE;
	}
	uint32_t cur = nx_live_vcm_pos;
	if (cur == target) {
		return true;
	}
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
		return false;
	}
	/*
	 * Live VBI focus moves (max_steps != 0): DW9784 runs in closed-loop DSP active mode
	 * (zte_ov50e40_aston.bin actuatorDriver), which servos smooth mechanical slewing internally
	 * on a single 0xD013 write (~100 us). One-shot VBI write eliminates multi-step/multi-frame
	 * transit lag that caused coarse AF sweeps to sample half-settled frames.
	 * Power-up init & teardown park (max_steps == 0) retain gentle soft-step ramping.
	 */
	if (max_steps != 0u) {
		if (!s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_VCM_DAC,
		    nx_dw9784_dac_to_reg(target))) {
			return false;
		}
		nx_live_vcm_pos = target;
		nx_live_vcm_steps++;
		return true;
	}
	while (cur != target) {
		if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
			return false;
		}
		if (target > cur) {
			uint32_t diff = target - cur;
			cur += (diff > NX_DW9784_SOFT_STEP) ? NX_DW9784_SOFT_STEP : diff;
		} else {
			uint32_t diff = cur - target;
			cur -= (diff > NX_DW9784_SOFT_STEP) ? NX_DW9784_SOFT_STEP : diff;
		}
		if (!s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_VCM_DAC,
		    nx_dw9784_dac_to_reg(cur))) {
			return false;
		}
		nx_live_vcm_pos = cur;
		nx_live_vcm_steps++;
		if (cur != target) {
			us(NX_DW9784_STEP_US);
		}
	}
	return true;
}

static bool
nx_live_vcm_walk_locked(uint32_t target)
{
	return nx_live_vcm_walk_budget_locked(target, 0u);
}

static inline uint16_t
nx_eep_u16_le(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[1] << 8) | p[0]);
}

static inline uint16_t
nx_eep_u16_be(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static bool
nx_eep_csum_match(const uint8_t *data, uint32_t len, uint8_t expected)
{
	uint32_t sum = 0u;

	for (uint32_t i = 0u; i < len; i++) {
		sum += data[i];
	}
	return ((sum & 0xffu) == expected) || (((sum % 255u) + 1u) == expected);
}

/* REDWOOD_CAM_W22_EEP_LSC_BEGIN */
/*
 * OV50E40 factory 17x13 LSC EEPROM map (binary-verified from com.zte.eeprom.ov50e40_aston.so .data 0xc070
 * + libeepromutil.so sub_module_checksum_eeprom + camx_full.log L5367):
 *   0x0024       : valid flag (0x01)
 *   0x0025..0x070C : 1768 B verbatim 17x13x4 u16 LSC mesh payload
 *   0x070D       : 8-bit checksum (sum(0x0025..0x070C) & 0xFF)
 * Strictly pure integer (FP_ARITH=0, 0 ___udivti3); raw 1768 B passed through verbatim to userland OFEHWLLSC502.
 */
#define NX_OV50E40_EEPROM_LSC_FLAG      0x0024u
#define NX_OV50E40_EEPROM_LSC_DATA      0x0025u
#define NX_OV50E40_EEPROM_LSC_CSUM      0x070Du

static void
nx_eep_lsc_populate(struct redwood_camera_eeprom_lsc *out, uint32_t sensor_id,
    uint8_t flag, const uint8_t *raw_1768, uint8_t csum_stored)
{
	if (out == NULL) {
		return;
	}
	out->sensor_id   = sensor_id;
	out->probed      = 1u;
	out->valid       = 0u;
	out->csum_ok     = 0u;
	out->flag        = flag;
	out->csum_stored = csum_stored;
	out->csum_calc   = 0u;
	out->pad0        = 0u;
	out->reserved    = 0u;
	if (raw_1768 == NULL) {
		memset(out->raw, 0, sizeof(out->raw));
		return;
	}
	if (raw_1768 != out->raw) {
		memcpy(out->raw, raw_1768, REDWOOD_CAM_EEP_LSC_RAW_BYTES);
	}
	uint32_t sum = 0u;
	bool all_zero = true;
	bool all_ff = true;
	for (uint32_t i = 0u; i < REDWOOD_CAM_EEP_LSC_RAW_BYTES; i++) {
		uint8_t b = out->raw[i];
		sum += b;
		if (b != 0x00u) {
			all_zero = false;
		}
		if (b != 0xffu) {
			all_ff = false;
		}
	}
	out->csum_calc = (uint8_t)(sum & 0xffu);
	if (flag == 0x01u && !all_zero && !all_ff) {
		out->valid = 1u;
	}
	if (out->valid != 0u &&
	    ((out->csum_calc == csum_stored) ||
	     ((uint8_t)((sum % 255u) + 1u) == csum_stored))) {
		out->csum_ok = 1u;
	}
}
/* REDWOOD_CAM_W22_EEP_LSC_END */

static void
nx_live_eeprom_probe_locked(void)
{
	if (nx_live_eeprom_probed) {
		return;
	}
	memset(&nx_live_eeprom, 0, sizeof(nx_live_eeprom));
	memset(&nx_live_eeprom_lsc, 0, sizeof(nx_live_eeprom_lsc));
	memset(nx_live_ois_cal, 0, sizeof(nx_live_ois_cal));
	nx_live_ois_cal_valid = false;

	/* 1) Module (0x0000..0x000A), AWB (0x000B..0x0018), AF (0x0019..0x0023) per com.zte.eeprom.ov50e40_aston.so
	 * Bounded 1x retry on transient I2C NACK; do NOT latch nx_live_eeprom_probed on failure so a
	 * subsequent stream open can re-probe cleanly instead of permanently locking eep=0x0/0x0. */
	uint8_t *head = nx_live_eeprom.raw_head;
	bool head_ok = s2_i2c_read_buf(&nx_live_bus, NX_OV50E40_EEPROM_ADDR7, 0x0000u, head, 40u);
	if (!head_ok) {
		us(2000);
		head_ok = s2_i2c_read_buf(&nx_live_bus, NX_OV50E40_EEPROM_ADDR7, 0x0000u, head, 40u);
	}
	if (!head_ok) {
		say("live: OV50E40 EEPROM (0x50) head read NACK after retry; deferring probe (using hyperfocal init=%u)\n",
		    nx_live_af_init);
		return;
	}
	nx_live_eeprom_probed = true;
	nx_live_eeprom.probed = 1u;

	if (head[0x00] == 0x01u) {
		nx_live_eeprom.valid_mask |= REDWOOD_CAM_EEP_MODULE;
		if (nx_eep_csum_match(&head[0x01], 9u, head[0x0a])) {
			nx_live_eeprom.csum_mask |= REDWOOD_CAM_EEP_MODULE;
		}
	}
	if (head[0x0b] == 0x01u) {
		nx_live_eeprom.valid_mask |= REDWOOD_CAM_EEP_AWB;
		if (nx_eep_csum_match(&head[0x0c], 12u, head[0x18])) {
			nx_live_eeprom.csum_mask |= REDWOOD_CAM_EEP_AWB;
		}
		/* Auto-pick endianness: typical OV50E40 10-bit normalized R/G & B/G ratios sit in 200..2048 */
		uint16_t rg_le = nx_eep_u16_le(&head[0x0c]), bg_le = nx_eep_u16_le(&head[0x0e]);
		uint16_t rg_be = nx_eep_u16_be(&head[0x0c]), bg_be = nx_eep_u16_be(&head[0x0e]);
		bool awb_be = !(rg_le >= 100u && rg_le <= 4096u && bg_le >= 100u && bg_le <= 4096u) &&
		    (rg_be >= 100u && rg_be <= 4096u && bg_be >= 100u && bg_be <= 4096u);
		nx_live_eeprom.awb_rg        = awb_be ? rg_be : rg_le;
		nx_live_eeprom.awb_bg        = awb_be ? bg_be : bg_le;
		nx_live_eeprom.awb_gbgr      = awb_be ? nx_eep_u16_be(&head[0x10]) : nx_eep_u16_le(&head[0x10]);
		nx_live_eeprom.awb_gold_rg   = awb_be ? nx_eep_u16_be(&head[0x12]) : nx_eep_u16_le(&head[0x12]);
		nx_live_eeprom.awb_gold_bg   = awb_be ? nx_eep_u16_be(&head[0x14]) : nx_eep_u16_le(&head[0x14]);
		nx_live_eeprom.awb_gold_gbgr = awb_be ? nx_eep_u16_be(&head[0x16]) : nx_eep_u16_le(&head[0x16]);
	}

	for (unsigned k = 0u; k < 4u; k++) {
		nx_live_eeprom.af_raw[k] = nx_eep_u16_le(&head[0x1au + k * 2u]);
	}
	if (head[0x19] == 0x01u) {
		nx_live_eeprom.valid_mask |= REDWOOD_CAM_EEP_AF;
		if (nx_eep_csum_match(&head[0x1a], 9u, head[0x23])) {
			nx_live_eeprom.csum_mask |= REDWOOD_CAM_EEP_AF;
		}
	}
	/* Extract factory Infinity / Macro 10-bit logical DAC from 0x001A and 0x001C (auto-detect LE vs BE) */
	uint16_t a_le = nx_eep_u16_le(&head[0x1a]), b_le = nx_eep_u16_le(&head[0x1c]);
	uint16_t a_be = nx_eep_u16_be(&head[0x1a]), b_be = nx_eep_u16_be(&head[0x1c]);
	uint32_t lo = (a_le < b_le) ? a_le : b_le;
	uint32_t hi = (a_le < b_le) ? b_le : a_le;
	bool af_be = false;
	if (!(lo >= 150u && hi <= 950u && (hi - lo) >= 80u)) {
		uint32_t lo_be = (a_be < b_be) ? a_be : b_be;
		uint32_t hi_be = (a_be < b_be) ? b_be : a_be;
		if (lo_be >= 150u && hi_be <= 950u && (hi_be - lo_be) >= 80u) {
			lo = lo_be;
			hi = hi_be;
			af_be = true;
		}
	}
	if (lo >= 150u && hi <= 950u && (hi - lo) >= 80u) {
		nx_live_af_inf = lo;
		nx_live_af_macro = hi;
		nx_live_eeprom.af_inf = (uint16_t)lo;
		nx_live_eeprom.af_macro = (uint16_t)hi;
		uint16_t mid = af_be ? nx_eep_u16_be(&head[0x1e]) : nx_eep_u16_le(&head[0x1e]);
		if (mid >= lo && mid <= hi) {
			nx_live_eeprom.af_mid = mid;
		}
		/* Hyperfocal start: ~1/6 travel from infinity toward macro (e.g. 369/649 -> 415) */
		nx_live_af_init = lo + (hi - lo) / 6u;
	}

	/* 1b) Factory 17x13 LSC (flag=0x0024 already in head[0x24], data=0x0025..0x070C 1768 B, csum=0x070D).
	 * Read once inside the existing single power-up window (zero extra PMIC writes, zero FP). */
	{
		uint8_t lsc_flag = head[NX_OV50E40_EEPROM_LSC_FLAG];
		uint8_t lsc_csum = 0u;
		bool lsc_ok = s2_i2c_read_buf(&nx_live_bus, NX_OV50E40_EEPROM_ADDR7,
		    NX_OV50E40_EEPROM_LSC_DATA, nx_live_eeprom_lsc.raw, REDWOOD_CAM_EEP_LSC_RAW_BYTES) &&
		    s2_i2c_read_buf(&nx_live_bus, NX_OV50E40_EEPROM_ADDR7,
		        NX_OV50E40_EEPROM_LSC_CSUM, &lsc_csum, 1u);
		nx_eep_lsc_populate(&nx_live_eeprom_lsc, 1u, lsc_flag,
		    lsc_ok ? nx_live_eeprom_lsc.raw : NULL, lsc_csum);
	}

	/* 2) PDAF 2D GainMap (17x13 L+R @ 0x0715/0x08CF) + DCC (8x6 @ 0x0A8F) */
	if (s2_i2c_read_buf(&nx_live_bus, NX_OV50E40_EEPROM_ADDR7, NX_OV50E40_EEPROM_PD_BASE,
	    nx_live_eep_tmp, 994u)) {
		memcpy(nx_live_eeprom.raw_pd_hdr, &nx_live_eep_tmp[0], 16u);
		memcpy(nx_live_eeprom.raw_dcc_hdr, &nx_live_eep_tmp[0x0a88u - NX_OV50E40_EEPROM_PD_BASE], 16u);

		/* Offsets relative to 0x070E: 0x070F=+1, 0x0711=+3, 0x0713=+5, 0x0715=+7, 0x08CF=+0x1C1 */
		uint16_t w_le = nx_eep_u16_le(&nx_live_eep_tmp[3]), h_le = nx_eep_u16_le(&nx_live_eep_tmp[5]);
		uint16_t w_be = nx_eep_u16_be(&nx_live_eep_tmp[3]), h_be = nx_eep_u16_be(&nx_live_eep_tmp[5]);
		bool pd_be = !(w_le == REDWOOD_CAM_PD_GM_W && h_le == REDWOOD_CAM_PD_GM_H) &&
		    (w_be == REDWOOD_CAM_PD_GM_W && h_be == REDWOOD_CAM_PD_GM_H);
		nx_live_eeprom.pd_version = pd_be ? nx_eep_u16_be(&nx_live_eep_tmp[1]) : nx_eep_u16_le(&nx_live_eep_tmp[1]);
		nx_live_eeprom.pd_gm_w    = pd_be ? w_be : w_le;
		nx_live_eeprom.pd_gm_h    = pd_be ? h_be : h_le;
		if (nx_live_eeprom.pd_gm_w == REDWOOD_CAM_PD_GM_W &&
		    nx_live_eeprom.pd_gm_h == REDWOOD_CAM_PD_GM_H) {
			nx_live_eeprom.valid_mask |= REDWOOD_CAM_EEP_PDAF_GM;
			const uint8_t *lp = &nx_live_eep_tmp[0x0715u - NX_OV50E40_EEPROM_PD_BASE];
			const uint8_t *rp = &nx_live_eep_tmp[0x08cfu - NX_OV50E40_EEPROM_PD_BASE];
			for (unsigned i = 0u; i < REDWOOD_CAM_PD_GM_N; i++) {
				nx_live_eeprom.pd_gm_left[i]  = pd_be ? nx_eep_u16_be(&lp[i * 2u]) : nx_eep_u16_le(&lp[i * 2u]);
				nx_live_eeprom.pd_gm_right[i] = pd_be ? nx_eep_u16_be(&rp[i * 2u]) : nx_eep_u16_le(&rp[i * 2u]);
			}
		}

		/* DCC relative to 0x070E: 0x0A89=+0x37B, 0x0A8B=+0x37D, 0x0A8D=+0x37F, 0x0A8F=+0x381 */
		uint32_t dbase = NX_OV50E40_EEPROM_DCC_BASE - NX_OV50E40_EEPROM_PD_BASE;
		uint16_t dw_le = nx_eep_u16_le(&nx_live_eep_tmp[dbase + 2u]);
		uint16_t dh_le = nx_eep_u16_le(&nx_live_eep_tmp[dbase + 4u]);
		uint16_t dw_be = nx_eep_u16_be(&nx_live_eep_tmp[dbase + 2u]);
		uint16_t dh_be = nx_eep_u16_be(&nx_live_eep_tmp[dbase + 4u]);
		bool dcc_be = !(dw_le == REDWOOD_CAM_PD_DCC_W && dh_le == REDWOOD_CAM_PD_DCC_H) &&
		    (dw_be == REDWOOD_CAM_PD_DCC_W && dh_be == REDWOOD_CAM_PD_DCC_H);
		nx_live_eeprom.pd_dcc_q = dcc_be ? nx_eep_u16_be(&nx_live_eep_tmp[dbase + 0u]) :
		    nx_eep_u16_le(&nx_live_eep_tmp[dbase + 0u]);
		nx_live_eeprom.pd_dcc_w = dcc_be ? dw_be : dw_le;
		nx_live_eeprom.pd_dcc_h = dcc_be ? dh_be : dh_le;
		const uint8_t *dp = &nx_live_eep_tmp[dbase + 6u];
		bool dcc_nz = false;
		for (unsigned i = 0u; i < REDWOOD_CAM_PD_DCC_N; i++) {
			uint16_t v = dcc_be ? nx_eep_u16_be(&dp[i * 2u]) : nx_eep_u16_le(&dp[i * 2u]);
			nx_live_eeprom.pd_dcc[i] = (int16_t)v;
			if (v != 0u && v != 0xffffu) {
				dcc_nz = true;
			}
		}
		if (dcc_nz && ((nx_live_eeprom.pd_dcc_w == REDWOOD_CAM_PD_DCC_W &&
		    nx_live_eeprom.pd_dcc_h == REDWOOD_CAM_PD_DCC_H) ||
		    nx_live_eeprom.pd_dcc_q == REDWOOD_CAM_PD_DCC_W)) {
			nx_live_eeprom.valid_mask |= REDWOOD_CAM_EEP_PDAF_DCC;
		}
	}

	/* 3) OIS calibration flag, 4xBE16 OTP words (0x105E..0x1065) & checksum (0x105D..0x1102) */
	if (s2_i2c_read_buf(&nx_live_bus, NX_OV50E40_EEPROM_ADDR7, NX_OV50E40_EEPROM_OIS_FLAG,
	    nx_live_eep_tmp, 166u)) {
		if (nx_live_eep_tmp[0] == 0x01u) {
			nx_live_eeprom.valid_mask |= REDWOOD_CAM_EEP_OIS;
			if (nx_eep_csum_match(&nx_live_eep_tmp[1], 164u, nx_live_eep_tmp[165])) {
				nx_live_eeprom.csum_mask |= REDWOOD_CAM_EEP_OIS;
			}
			/*
			 * Factory EEPROMDriverData (SID 0x57ac) & FormatOISData (dataFormat=0):
			 * 0x105E..0x1065 = 4xBE16 OIS OTP calibration words -> DW9784 0x108A/8C/8E/90.
			 */
			bool all_zero = true;
			bool all_ffff = true;
			for (unsigned k = 0u; k < 4u; k++) {
				uint16_t w = nx_eep_u16_be(&nx_live_eep_tmp[1u + k * 2u]);
				nx_live_ois_cal[k] = w;
				if (w != 0x0000u) {
					all_zero = false;
				}
				if (w != 0xffffu) {
					all_ffff = false;
				}
			}
			nx_live_ois_cal_valid = (!all_zero && !all_ffff);
		}
	}

	nx_live_eeprom_by_sensor[1] = nx_live_eeprom;
	nx_live_eeprom_probed_sensor[1] = true;

	say("live: OV50E40 EEPROM (0x50) valid=%#x csum=%#x af=%u/%u(init=%u,raw=%04x/%04x/%04x) "
	    "awb=%u/%u(g=%u/%u) gm=%ux%u dcc=%ux%u(q=%u,c=%d/%d) ois_cal=%u(%04x/%04x/%04x/%04x) "
	    "lsc=%u/%u(f=%#x,cs=%#x/%#x)\n",
	    nx_live_eeprom.valid_mask, nx_live_eeprom.csum_mask,
	    nx_live_af_inf, nx_live_af_macro, nx_live_af_init,
	    nx_live_eeprom.af_raw[0], nx_live_eeprom.af_raw[1], nx_live_eeprom.af_raw[2],
	    nx_live_eeprom.awb_rg, nx_live_eeprom.awb_bg,
	    nx_live_eeprom.awb_gold_rg, nx_live_eeprom.awb_gold_bg,
	    nx_live_eeprom.pd_gm_w, nx_live_eeprom.pd_gm_h,
	    nx_live_eeprom.pd_dcc_w, nx_live_eeprom.pd_dcc_h, nx_live_eeprom.pd_dcc_q,
	    (int)nx_live_eeprom.pd_dcc[20], (int)nx_live_eeprom.pd_dcc[27],
	    nx_live_ois_cal_valid ? 1u : 0u,
	    nx_live_ois_cal[0], nx_live_ois_cal[1], nx_live_ois_cal[2], nx_live_ois_cal[3],
	    nx_live_eeprom_lsc.valid, nx_live_eeprom_lsc.csum_ok,
	    nx_live_eeprom_lsc.flag, nx_live_eeprom_lsc.csum_stored, nx_live_eeprom_lsc.csum_calc);
}

/*
 * Probe secondary camera EEPROM OTP (Module + AWB) once per boot while CCI bus & ldom5 are active:
 *   - Sensor 2 (Front UDC OV16A1Q, CCI1-M0, 0x54): mod 0x00..0x08 (7B), AWB 0x0c..0x19 (12B)
 *   - Sensor 3 (Rear UW OV50D40, CCI0-M0, 0x51): mod 0x00..0x0a (9B), AWB 0x0b..0x18 (12B)
 * Layouts binary-verified from com.zte.eeprom.{ov16a1q,ov50d40}_aston.so.
 */
static void
nx_live_eeprom_probe_secondary_locked(uint32_t sensor)
{
	if ((sensor != 2u && sensor != 3u) || nx_live_eeprom_probed_sensor[sensor] || !nx_live_bus.taken) {
		return;
	}
	struct redwood_camera_eeprom *eep = &nx_live_eeprom_by_sensor[sensor];
	memset(eep, 0, sizeof(*eep));

	const uint8_t addr7 = (sensor == 2u) ? NX_OV16A1Q_EEPROM_ADDR7 : NX_OV50D40_EEPROM_ADDR7;
	const uint32_t mod_flag = (sensor == 2u) ? NX_OV16A1Q_EEPROM_MOD_FLAG : NX_OV50D40_EEPROM_MOD_FLAG;
	const uint32_t mod_len = (sensor == 2u) ? 7u : 9u;
	const uint32_t awb_flag = (sensor == 2u) ? NX_OV16A1Q_EEPROM_AWB_FLAG : NX_OV50D40_EEPROM_AWB_FLAG;
	const char *tag = (sensor == 2u) ? "OV16A1Q" : "OV50D40";

	uint8_t *head = eep->raw_head;
	bool head_ok = s2_i2c_read_buf(&nx_live_bus, addr7, 0x0000u, head, 40u);
	if (!head_ok) {
		us(2000);
		head_ok = s2_i2c_read_buf(&nx_live_bus, addr7, 0x0000u, head, 40u);
	}
	if (!head_ok) {
		say("live: %s EEPROM (%#02x) head read NACK after retry; deferring probe\n", tag, addr7);
		return;
	}
	nx_live_eeprom_probed_sensor[sensor] = true;
	eep->probed = 1u;
	if (head[mod_flag] == 0x01u) {
		eep->valid_mask |= REDWOOD_CAM_EEP_MODULE;
		if (nx_eep_csum_match(&head[mod_flag + 1u], mod_len, head[mod_flag + 1u + mod_len])) {
			eep->csum_mask |= REDWOOD_CAM_EEP_MODULE;
		}
	}
	if (head[awb_flag] == 0x01u) {
		const uint8_t *ap = &head[awb_flag + 1u];
		eep->valid_mask |= REDWOOD_CAM_EEP_AWB;
		if (nx_eep_csum_match(ap, 12u, head[awb_flag + 13u])) {
			eep->csum_mask |= REDWOOD_CAM_EEP_AWB;
		}
		uint16_t rg_le = nx_eep_u16_le(&ap[0]), bg_le = nx_eep_u16_le(&ap[2]);
		uint16_t rg_be = nx_eep_u16_be(&ap[0]), bg_be = nx_eep_u16_be(&ap[2]);
		bool awb_be = !(rg_le >= 100u && rg_le <= 4096u && bg_le >= 100u && bg_le <= 4096u) &&
		    (rg_be >= 100u && rg_be <= 4096u && bg_be >= 100u && bg_be <= 4096u);
		eep->awb_rg        = awb_be ? rg_be : rg_le;
		eep->awb_bg        = awb_be ? bg_be : bg_le;
		eep->awb_gbgr      = awb_be ? nx_eep_u16_be(&ap[4])  : nx_eep_u16_le(&ap[4]);
		eep->awb_gold_rg   = awb_be ? nx_eep_u16_be(&ap[6])  : nx_eep_u16_le(&ap[6]);
		eep->awb_gold_bg   = awb_be ? nx_eep_u16_be(&ap[8])  : nx_eep_u16_le(&ap[8]);
		eep->awb_gold_gbgr = awb_be ? nx_eep_u16_be(&ap[10]) : nx_eep_u16_le(&ap[10]);
	}
	say("live: %s EEPROM (%#02x) valid=%#x csum=%#x awb=%u/%u(g=%u/%u)\n",
	    tag, addr7, eep->valid_mask, eep->csum_mask,
	    eep->awb_rg, eep->awb_bg, eep->awb_gold_rg, eep->awb_gold_bg);
}

static const char *
nx_ois_stat_name(uint32_t st)
{
	switch (st) {
	case NX_OIS_STAT_STILL:
		return "still";
	case NX_OIS_STAT_MOVIE:
		return "movie";
	case NX_OIS_STAT_ON:
		return "on";
	default:
		return "center";
	}
}

/* Best-effort safe center-hold (0x7012=1, 0x7011=1); NEVER touches VCM rails or PMIC */
static void
nx_live_ois_center_safe_locked(void)
{
	if (!nx_live_bus.taken) {
		return;
	}
	(void)s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_OIS_MODE, 0x0001u);
	us(1000);
	(void)s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_OIS_CENTER,
	    NX_DW9784_OIS_CENTER_HOLD);
	us(1000);
}

/* Execute a planned DW9784 OIS register sequence + 0x7011 hardware readback verification */
static bool
nx_live_ois_exec_plan_locked(const struct nx_ois_plan *plan, bool is_init)
{
	bool writes_ok = true;
	bool rb_ok = false;
	uint16_t rb_val = 0xffffu;

	for (uint32_t i = 0u; i < plan->nops; i++) {
		if (!s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7,
		    plan->ops[i].reg, plan->ops[i].val)) {
			writes_ok = false;
			break;
		}
		if (plan->ops[i].delay_us > 0u) {
			us(plan->ops[i].delay_us);
		}
	}
	if (is_init) {
		/* Phase N4: wait >=10 ms after OIS Still commit (0x7014=0x8000) so DW9784 DSP
		 * finishes mode switch before readback & 0xD013 VCM DAC writes. */
		us(10000);
	}
	if (writes_ok && plan->verify_reg0 != 0u) {
		rb_ok = s2_i2c_read(&nx_live_bus, NX_DW9784_ADDR7, plan->verify_reg0, 2u, &rb_val, 2u);
		if (!rb_ok || rb_val != plan->verify_exp0) {
			/* Allow one 2 ms DSP settle retry before declaring readback fault */
			us(2000);
			rb_ok = s2_i2c_read(&nx_live_bus, NX_DW9784_ADDR7, plan->verify_reg0, 2u, &rb_val, 2u);
		}
	}
	bool need_degrade = nx_ois_fsm_on_transition_result(&nx_live_ois_fsm, plan,
	    writes_ok, rb_ok, rb_val, is_init, nx_live_session_frames);
	if (need_degrade) {
		nx_live_ois_center_safe_locked();
		say("live: DW9784 OIS fault (wr=%u rb_ok=%u rb=%#06x exp=%#06x err=%u); safely degraded to center-hold (ois_mode=0, VCM AF preserved)\n",
		    writes_ok ? 1u : 0u, rb_ok ? 1u : 0u, rb_val, plan->verify_exp0,
		    nx_live_ois_fsm.total_err);
		return false;
	}
	return writes_ok && (plan->verify_reg0 == 0u || (rb_ok && rb_val == plan->verify_exp0));
}

static void
nx_live_vcm_init_locked(void)
{
	uint16_t rb = 0u;
	bool ois_cal_ok = false;

	nx_live_vcm_ok = false;
	nx_live_active_focus = REDWOOD_CAMERA_NO_FOCUS;
	nx_live_staged_focus = REDWOOD_CAMERA_NO_FOCUS;
	nx_live_staged_focus_valid = false;
	nx_ois_fsm_on_stream_start(&nx_live_ois_fsm,
	    __atomic_load_n(&nx_live_ois_enable, __ATOMIC_ACQUIRE));
	if (nx_live_af_enable == 0u || !nx_live_vaf_on || !nx_live_oisvdd_on || !nx_live_bus.taken) {
		return;
	}
	nx_ois_fsm_record_probe(&nx_live_ois_fsm);
	/* Consume any pre-queued hw.nx789j_cam_ois / REDWOOD_CAMERA_OIS_MODE before bringing up OIS
	 * so DW9784 locks directly into MOVIE/STILL/ON/CENTER on Frame 1 without a redundant STILL->MOVIE kick. */
	bool pre_has_sys = false, pre_has_req = false;
	uint32_t pre_sys_en = 1u, pre_req_abi = REDWOOD_CAM_OIS_STILL;
	lck_mtx_lock(&nx_live_exp_lock);
	if (nx_live_ois_sysctl_pending) {
		pre_sys_en = nx_live_ois_sysctl_val;
		nx_live_ois_sysctl_pending = false;
		pre_has_sys = true;
	}
	if (nx_live_req_ois_pending) {
		pre_req_abi = nx_live_req_ois_mode;
		nx_live_req_ois_pending = false;
		pre_has_req = true;
	}
	lck_mtx_unlock(&nx_live_exp_lock);
	uint32_t resolved_init_abi = nx_ois_fsm_resolve_init_abi(&nx_live_ois_fsm,
	    pre_has_sys, pre_sys_en, pre_has_req, pre_req_abi);
	/*
	 * Factory zte_ov50e40_aston.bin actuatorDriver (SID 0x5760) + OISDriver (SID 0x5761) +
	 * EEPROMDriverData (SID 0x57ac) exact bring-up sequence:
	 *   1) DSP wake + unlock + gyro cfg (0xD002 -> 0xD001 -> 0xEBF1 -> 0x71E4)
	 *   2) One-shot OV50E40 EEPROM probe -> load OIS OTP calibration (0x105E -> 0x108A..0x1090)
	 *   3) CenteringOn (0x7012=1, 0x7011=1)
	 *   4) Decoupled OIS closed-loop enable + 0x7011 readback verify (OIS fault NEVER breaks VCM AF)
	 *   5) VCM DAC init (0xD013 = logical_dac << 1) + readback + soft-walk to OTP hyperfocal
	 */
	bool ok = s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_PWR_DN, 0x0001u);
	if (ok) {
		us(4000);
		ok = s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_DSP_EN, 0x0001u);
	}
	if (ok) {
		us(25000);
		ok = s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_UNLOCK, 0x56FAu);
	}
	if (ok) {
		us(1000);
		ok = s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_OIS_GYRO_CFG,
		    NX_DW9784_OIS_GYRO_VAL);
	}
	if (ok) {
		us(1000);
		/* Probe EEPROM once before OIS calibration/enable so OTP AF + OIS cal words are ready */
		nx_live_eeprom_probe_locked();
		if (nx_live_ois_cal_valid) {
			static const uint16_t cal_regs[4] = {
				NX_DW9784_OIS_CAL_REG0,
				NX_DW9784_OIS_CAL_REG1,
				NX_DW9784_OIS_CAL_REG2,
				NX_DW9784_OIS_CAL_REG3,
			};
			bool cal_wr = false;
			for (unsigned attempt = 0u; attempt < 2u; attempt++) {
				bool pass_ok = true;
				for (unsigned k = 0u; k < 4u; k++) {
					if (!s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7,
					    cal_regs[k], nx_live_ois_cal[k])) {
						pass_ok = false;
						break;
					}
				}
				if (pass_ok) {
					cal_wr = true;
					break;
				}
				us(1000);
			}
			if (cal_wr) {
				ois_cal_ok = true;
				__atomic_store_n(&nx_live_ois_fsm.cal_applied, 1u, __ATOMIC_RELAXED);
				us(1000);
			} else {
				say("live: DW9784 OIS OTP cal write (0x108A..0x1090) NACK after retry; continuing\n");
			}
		}

		/* Steps 3-4: Decoupled OIS bring-up (errors degrade safely to center-hold, NEVER kill VCM AF) */
		bool center_ok = s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_OIS_MODE, 0x0001u);
		if (center_ok) {
			us(1000);
			center_ok = s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_OIS_CENTER,
			    NX_DW9784_OIS_CENTER_HOLD);
		}
		if (__atomic_load_n(&nx_live_ois_fsm.enable, __ATOMIC_RELAXED) != 0u) {
			if (!center_ok) {
				(void)__atomic_add_fetch(&nx_live_ois_fsm.total_err, 1u, __ATOMIC_RELAXED);
				nx_live_ois_fsm.consec_err++;
				__atomic_store_n(&nx_live_ois_fsm.fault_latched, 1u, __ATOMIC_RELAXED);
				__atomic_store_n(&nx_live_ois_fsm.live_stat, NX_OIS_STAT_OFF, __ATOMIC_RELAXED);
				__atomic_store_n(&nx_live_ois_fsm.last_rb, 0xffffu, __ATOMIC_RELAXED);
				us(10000);
				say("live: DW9784 OIS pre-center NACK; degraded to ois_mode=0 (VCM AF preserved)\n");
			} else if (resolved_init_abi == REDWOOD_CAM_OIS_CENTER) {
				/* Already placed in CenteringOn (0x7012=1, 0x7011=1) above; settle 10 ms + readback */
				us(10000);
				uint16_t ois_rb = 0xffffu;
				if (s2_i2c_read(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_OIS_CENTER, 2u, &ois_rb, 2u)) {
					__atomic_store_n(&nx_live_ois_fsm.last_rb, (uint32_t)ois_rb, __ATOMIC_RELAXED);
				}
			} else {
				us(1000);
				struct nx_ois_plan init_plan;
				if (nx_ois_fsm_plan_transition(&nx_live_ois_fsm, resolved_init_abi, true, &init_plan)) {
					(void)nx_live_ois_exec_plan_locked(&init_plan, true);
				} else {
					us(10000);
				}
			}
		} else {
			us(10000);
			uint16_t ois_rb = 0xffffu;
			if (s2_i2c_read(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_OIS_CENTER, 2u, &ois_rb, 2u)) {
				__atomic_store_n(&nx_live_ois_fsm.last_rb, (uint32_t)ois_rb, __ATOMIC_RELAXED);
			}
		}

		/* Step 5: Re-issue stock actuatorDriver unlock (0xEBF1=0x56FA +1ms, SID 0x5761) after
		 * OIS submode commit (0x7014=0x8000), then initialize VCM DAC (0xD013 = logical_dac << 1). */
		(void)s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_UNLOCK, 0x56FAu);
		us(1000);
		ok = s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_VCM_DAC,
		    nx_dw9784_dac_to_reg(NX_DW9784_INIT_CODE));
	}
	if (ok) {
		us(2000);
		ok = s2_i2c_read(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_VCM_DAC, 2u, &rb, 2u);
	}
	if (!ok) {
		nx_ois_fsm_on_stream_stop(&nx_live_ois_fsm);
		nx_ois_fsm_set_vcm_init_sync(&nx_live_ois_fsm, false);
		say("live: DW9784 VCM (0x72) NACK/unavailable; continuing video with fixed focus\n");
		/* Safely power down unused VCM rails without failing video bring-up */
		if (nx_live_vaf_on) {
			(void)hakios_rpmh_regulator("ldom7", 0u, false, 0u);
			nx_live_vaf_on = false;
			us(1000);
		}
		if (nx_live_oisvdd_on && nx_live_p_oisvdd.saved) {
			s2_pin_out(&nx_live_p_oisvdd, false);
			s2_pin_restore(&nx_live_p_oisvdd);
			nx_live_oisvdd_on = false;
			__atomic_store_n(&s2_oisvdd_active, 0u, __ATOMIC_RELEASE);
		}
		return;
	}
	nx_live_vcm_ok = true;
	nx_live_vcm_pos = nx_dw9784_reg_to_dac(rb);
	/* Soft-step walk (<=32 logical DAC = 64 hw codes < 400 stepBound) to OTP hyperfocal DAC,
	 * then verify 0xD013 readback (with 1 bounded unlock+write retry on mismatch). */
	uint32_t init_target = (nx_live_af_init <= NX_DW9784_MAX_CODE) ? nx_live_af_init : NX_DW9784_HYPERFOCAL_CODE;
	uint16_t init_rb = rb;
	bool walk_ok = nx_live_vcm_walk_locked(init_target);
	bool init_rb_ok = false;
	if (walk_ok) {
		us(5000);
		init_rb_ok = s2_i2c_read(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_VCM_DAC, 2u, &init_rb, 2u);
		if (!init_rb_ok || nx_dw9784_reg_to_dac(init_rb) != init_target) {
			(void)s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_UNLOCK, 0x56FAu);
			us(1000);
			if (s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_VCM_DAC,
			    nx_dw9784_dac_to_reg(init_target))) {
				us(5000);
				init_rb_ok = s2_i2c_read(&nx_live_bus, NX_DW9784_ADDR7,
				    NX_DW9784_REG_VCM_DAC, 2u, &init_rb, 2u);
			}
		}
	}
	bool init_synced = false;
	nx_dw9784_eval_init_readback(rb, init_rb, init_target, walk_ok, init_rb_ok,
	    &nx_live_vcm_pos, &init_synced);
	nx_ois_fsm_set_vcm_init_sync(&nx_live_ois_fsm, init_synced);
	nx_live_active_focus = nx_live_vcm_pos;
	nx_live_staged_focus = nx_live_vcm_pos;
	nx_live_staged_focus_valid = false;
	say("live: DW9784 VCM+OIS ready (0x72, park_rb=%#06x(dac=%u), init_rb=%#06x(dac=%u/%u sync=%u), ois=%s(mode=%u rb=%#06x err=%u), ois_cal=%u, soft-step<=%u)\n",
	    rb, nx_dw9784_reg_to_dac(rb), init_rb, nx_live_vcm_pos, init_target,
	    init_synced ? 1u : 0u,
	    nx_ois_stat_name(nx_live_ois_fsm.live_stat), nx_live_ois_fsm.live_stat,
	    nx_live_ois_fsm.last_rb, nx_live_ois_fsm.total_err,
	    ois_cal_ok ? 1u : 0u, NX_DW9784_SOFT_STEP);
}

/*
 * Live VBI switch of DW9784 OIS operating mode using exact stock OISDriver sequences
 * (com.zte.sensormodule.zte_ov50e40_aston.bin OISDriver +102/+110/+126/+134):
 *   STILL  (0): [0x7012=1, 0x7011=0 if leaving OFF] + 0x7013=0x8000 (+1ms), 0x7014=0x8000 (+1ms)
 *   MOVIE  (1): [0x7012=1, 0x7011=0 if leaving OFF] + 0x7013=0x8001 (+1ms), 0x7014=0x8000 (+1ms)
 *   CENTER (2): 0x7012=0x0001 (+1ms), 0x7011=0x0001 (+1ms)
 *   ON     (3): 0x7012=0x0001 (+1ms), 0x7011=0x0000 (+1ms)
 */
static bool
nx_live_vcm_apply_ois_mode_locked(uint32_t mode)
{
	struct nx_ois_plan plan;

	if (mode > REDWOOD_CAM_OIS_ON) {
		return false;
	}
	if (mode != REDWOOD_CAM_OIS_CENTER) {
		nx_live_ois_fsm.desired_abi = mode;
	}
	if (!nx_live_vcm_ok || !nx_live_bus.taken) {
		return true;
	}
	if (!nx_ois_fsm_plan_transition(&nx_live_ois_fsm, mode, false, &plan)) {
		return false;
	}
	if (plan.is_noop) {
		return true;
	}
	bool ok = nx_live_ois_exec_plan_locked(&plan, false);
	if (ok) {
		say("live: DW9784 OIS mode switched -> %u (%s, ois_mode=%u rb=%#06x)\n",
		    plan.target_abi, nx_ois_stat_name(plan.target_stat),
		    nx_live_ois_fsm.live_stat, nx_live_ois_fsm.last_rb);
	}
	return ok;
}

/* Periodic VBI safety watchdog: verifies 0x7011==0x0000 (plus observational 0x7013 readback).
 * Strike 1 filters 1-frame I2C noise; Strike 2 executes bounded smooth EnableOIS re-lock
 * (max 3/session, 60-frame cooldown); Strike 3 or failed recovery degrades safely to center-hold. */
static void
nx_live_ois_wdog_service_locked(uint32_t vbi_us, bool burst_i2c_busy)
{
	if (!nx_live_vcm_ok || !nx_live_bus.taken ||
	    !nx_ois_fsm_wdog_due_burst(&nx_live_ois_fsm, nx_live_session_frames, vbi_us, burst_i2c_busy)) {
		return;
	}
	uint16_t rb_val = 0xffffu;
	bool rb_ok = s2_i2c_read(&nx_live_bus, NX_DW9784_ADDR7,
	    NX_DW9784_REG_OIS_CENTER, 2u, &rb_val, 2u);
	if ((!rb_ok || rb_val != NX_DW9784_OIS_ON) &&
	    vbi_us >= (NX_OIS_WDOG_MIN_VBI_US + 500u)) {
		/* Bounded 1x 500 us transient I2C glitch retry (prevents false ois_err during bursts) */
		us(500);
		uint16_t rb_retry = 0xffffu;
		bool rb_retry_ok = s2_i2c_read(&nx_live_bus, NX_DW9784_ADDR7,
		    NX_DW9784_REG_OIS_CENTER, 2u, &rb_retry, 2u);
		if (rb_retry_ok && rb_retry == NX_DW9784_OIS_ON) {
			rb_ok = true;
			rb_val = rb_retry;
			nx_ois_fsm_record_wdog_retry(&nx_live_ois_fsm);
		}
	}
	uint16_t sub_val = 0xffffu;
	bool sub_ok = false;
	uint32_t cur_stat = __atomic_load_n(&nx_live_ois_fsm.live_stat, __ATOMIC_RELAXED);
	if (rb_ok && rb_val == NX_DW9784_OIS_ON &&
	    (cur_stat == NX_OIS_STAT_STILL || cur_stat == NX_OIS_STAT_MOVIE)) {
		sub_ok = s2_i2c_read(&nx_live_bus, NX_DW9784_ADDR7,
		    NX_DW9784_REG_OIS_SUBMODE, 2u, &sub_val, 2u);
	}
	uint32_t act = nx_ois_fsm_on_wdog_sample_ex(&nx_live_ois_fsm,
	    rb_ok, rb_val, sub_ok, sub_val, nx_live_session_frames);
	if (act == NX_OIS_WDOG_ACT_RECOVER) {
		uint32_t rec_abi = nx_live_ois_fsm.desired_abi;
		if (rec_abi > REDWOOD_CAM_OIS_ON || rec_abi == REDWOOD_CAM_OIS_CENTER) {
			rec_abi = REDWOOD_CAM_OIS_STILL;
		}
		struct nx_ois_plan rec_plan;
		if (nx_ois_fsm_plan_transition(&nx_live_ois_fsm, rec_abi, true, &rec_plan)) {
			bool wr_ok = true;
			for (uint32_t i = 0u; i < rec_plan.nops; i++) {
				if (!s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7,
				    rec_plan.ops[i].reg, rec_plan.ops[i].val)) {
					wr_ok = false;
					break;
				}
				if (rec_plan.ops[i].delay_us > 0u) {
					us(rec_plan.ops[i].delay_us);
				}
			}
			uint16_t rrb = 0xffffu;
			bool rrb_ok = false;
			if (wr_ok && rec_plan.verify_reg0 != 0u) {
				us(2000);
				rrb_ok = s2_i2c_read(&nx_live_bus, NX_DW9784_ADDR7,
				    rec_plan.verify_reg0, 2u, &rrb, 2u);
				if (!rrb_ok || rrb != rec_plan.verify_exp0) {
					us(2000);
					uint16_t rrb2 = 0xffffu;
					bool rrb2_ok = s2_i2c_read(&nx_live_bus, NX_DW9784_ADDR7,
					    rec_plan.verify_reg0, 2u, &rrb2, 2u);
					if (rrb2_ok && rrb2 == rec_plan.verify_exp0) {
						rrb_ok = true;
						rrb = rrb2;
						nx_ois_fsm_record_wdog_retry(&nx_live_ois_fsm);
					}
				}
			}
			bool need_degrade = nx_ois_fsm_on_recovery_result(&nx_live_ois_fsm, &rec_plan,
			    wr_ok, rrb_ok, rrb, nx_live_session_frames);
			if (need_degrade) {
				nx_live_ois_center_safe_locked();
				say("live: DW9784 OIS watchdog self-recovery FAILED (wr=%u rb_ok=%u rb=%#06x rec=%u/%u err=%u); safely degraded to center-hold (ois_mode=0, VCM AF preserved)\n",
				    wr_ok ? 1u : 0u, rrb_ok ? 1u : 0u, rrb,
				    __atomic_load_n(&nx_live_ois_fsm.recov_ok, __ATOMIC_RELAXED),
				    __atomic_load_n(&nx_live_ois_fsm.recov_attempts, __ATOMIC_RELAXED),
				    __atomic_load_n(&nx_live_ois_fsm.total_err, __ATOMIC_RELAXED));
			} else {
				say("live: DW9784 OIS watchdog self-recovery OK -> %s (rb=%#06x rec=%u/%u)\n",
				    nx_ois_stat_name(rec_plan.target_stat), rrb,
				    __atomic_load_n(&nx_live_ois_fsm.recov_ok, __ATOMIC_RELAXED),
				    __atomic_load_n(&nx_live_ois_fsm.recov_attempts, __ATOMIC_RELAXED));
			}
		}
	} else if (act == NX_OIS_WDOG_ACT_DEGRADE) {
		nx_live_ois_center_safe_locked();
		say("live: DW9784 OIS watchdog tripped (rb_ok=%u rb=%#06x rec=%u/%u err=%u); safely degraded to center-hold (ois_mode=0, VCM AF preserved)\n",
		    rb_ok ? 1u : 0u, rb_val,
		    __atomic_load_n(&nx_live_ois_fsm.recov_ok, __ATOMIC_RELAXED),
		    __atomic_load_n(&nx_live_ois_fsm.recov_attempts, __ATOMIC_RELAXED),
		    __atomic_load_n(&nx_live_ois_fsm.total_err, __ATOMIC_RELAXED));
	}
}

/* ---- Unified SM8750 CSIPHY1 / CSIPHY2 / CSIPHY3 Bring-Up & Teardown ---- */

static bool
nx_live_csiphy_ensure_refgen(vm_offset_t base, uint32_t phy_idx, uint32_t *refgen_out)
{
	uint32_t refgen = 0u;

	for (unsigned t = 0; t < 20u; t++) {
		refgen = rd(base + S3B_CSIPHY_REFGEN_STATUS);
		if ((refgen & (1u << 7)) != 0u) {
			*refgen_out = refgen;
			return true;
		}
		us(500);
	}
	/*
	 * Fallback: one-way HPM vote on shared CSIPHY analog rails (NEVER disabled on teardown
	 * because ldog3/ldof1/ldoi3 are shared with UFS/USB/MDSS/Wi-Fi).
	 */
	const char *v0p88 = (phy_idx == 2u) ? "ldoi3" : "ldof1";
	say("live: CSIPHY%u REFGEN pending (%#x); voting shared ldog3(1200)+%s(880) ON (one-way)\n",
	    phy_idx, refgen, v0p88);
	(void)hakios_rpmh_regulator("ldog3", 1200u, true, 7u);
	(void)hakios_rpmh_regulator(v0p88, 880u, true, 7u);
	us(1000);
	wr(base + S3B_CSIPHY_CMN_CTRL0, 0x01u);
	us(10);
	for (unsigned t = 0; t < 20u; t++) {
		refgen = rd(base + S3B_CSIPHY_REFGEN_STATUS);
		if ((refgen & (1u << 7)) != 0u) {
			*refgen_out = refgen;
			return true;
		}
		us(500);
	}
	*refgen_out = refgen;
	return false;
}

static bool
nx_live_csiphy_up(const struct nx_live_sensor_spec *sp, uint32_t settle_cnt)
{
	if (sp->phy_idx == 0u && !sp->is_cphy) {
		if (s3b_csiphy0_va == 0) {
			s3b_csiphy0_va = ml_io_map(S3B_CSIPHY0_PHYS, S3B_CSIPHY0_SIZE);
		}
		if (s3b_csiphy0_va != 0) {
			uint32_t rg = 0u;
			wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL0, 0x01u);
			us(10);
			(void)nx_live_csiphy_ensure_refgen(s3b_csiphy0_va, 0u, &rg);
		}
		return s3b_csiphy0_up(settle_cnt);
	}
	if (sp->phy_idx == 2u && sp->is_cphy) {
		if (s3b2_csiphy2_va == 0) {
			s3b2_csiphy2_va = ml_io_map(S3B2_CSIPHY2_PHYS, S3B2_CSIPHY2_SIZE);
		}
		if (s3b2_csiphy2_va != 0) {
			uint32_t rg = 0u;
			wr(s3b2_csiphy2_va + S3B_CSIPHY_CMN_CTRL0, 0x01u);
			us(10);
			(void)nx_live_csiphy_ensure_refgen(s3b2_csiphy2_va, 2u, &rg);
		}
		return s3b2_csiphy2_up(settle_cnt);
	}

	vm_offset_t *va_slot = NULL;
	volatile uint32_t *act_slot = NULL;
	vm_offset_t phys = 0;
	if (sp->phy_idx == 1u) {
		va_slot = &nx_live_csiphy1_va;
		act_slot = &nx_live_csiphy1_active;
		phys = S3B_CSIPHY1_PHYS;
	} else if (sp->phy_idx == 3u) {
		va_slot = &nx_live_csiphy3_va;
		act_slot = &nx_live_csiphy3_active;
		phys = S3B_CSIPHY3_PHYS;
	} else {
		return false;
	}
	if (*va_slot == 0) {
		*va_slot = ml_io_map(phys, S3B_CSIPHY0_SIZE);
	}
	vm_offset_t base = *va_slot;
	if (base == 0) {
		say("live: CSIPHY%u MMIO map failed\n", sp->phy_idx);
		return false;
	}

	wr(base + S3B_CSIPHY_CMN_CTRL5, 0x00u);
	wr(base + S3B_CSIPHY_CMN_CTRL0, 0x01u);
	us(10);

	uint32_t refgen = 0u;
	if (!nx_live_csiphy_ensure_refgen(base, sp->phy_idx, &refgen)) {
		say("live: CSIPHY%u REFGEN_STATUS TIMEOUT (val=%#x)\n", sp->phy_idx, refgen);
		return false;
	}

	wr(base + S3B_CSIPHY_CMN_CTRL6, 0x02u);
	uint32_t hw_ver = (rd(base + S3B_CSIPHY_CMN_STATUS12) & 0xffu) |
	    ((rd(base + S3B_CSIPHY_CMN_STATUS12 + 4u) & 0xffu) << 8) |
	    ((rd(base + S3B_CSIPHY_CMN_STATUS12 + 8u) & 0xffu) << 16) |
	    ((rd(base + S3B_CSIPHY_CMN_STATUS12 + 12u) & 0xffu) << 24);
	s3b_csiphy_ver = hw_ver;

	bool use_skew = sp->enable_skew && (sp->sensor != 3u || nx_live_skew_uw != 0u);
	wr(base + S3B_CSIPHY_CMN_CTRL5, sp->lane_en);
	wr(base + S3B_CSIPHY_CMN_CTRL33, 0x00u);
	wr(base + S3B_CSIPHY_CMN_CTRL35, 0x00u);
	us(10);
	wr(base + S3B_CSIPHY_CMN_CTRL7, 0x7au);
	wr(base + S3B_CSIPHY_CMN_CTRL6, 0x01u);

	for (unsigned i = 0; i < (sizeof(s3b_csiphy_2ph_230) / sizeof(s3b_csiphy_2ph_230[0])); i++) {
		const struct s3b_phy_reg *r = &s3b_csiphy_2ph_230[i];
		uint32_t v;
		if (r->type == S3B_PHY_SKEW && !use_skew) {
			continue;
		}
		v = (r->type == S3B_PHY_SETTLE) ? (settle_cnt & 0xffu) : (uint32_t)r->val;
		wr(base + (vm_offset_t)r->off, v);
		if (r->delay_us > 0u) {
			us(r->delay_us);
		}
	}
	for (unsigned i = 0; i < (sizeof(s3b_csiphy_irq_230) / sizeof(s3b_csiphy_irq_230[0])); i++) {
		wr(base + (vm_offset_t)s3b_csiphy_irq_230[i].off, s3b_csiphy_irq_230[i].val);
		if (s3b_csiphy_irq_230[i].delay_us > 0u) {
			us(s3b_csiphy_irq_230[i].delay_us);
		}
	}
	wr(base + S3B_CSIPHY_CMN_CTRL0, 0x02u);
	us(100);
	__atomic_store_n(act_slot, 1u, __ATOMIC_RELEASE);
	say("live: CSIPHY%u 2PH 4-lane refgen=%#x hw_ver=%#08x settle=%u lane_en=%#x skew=%u\n",
	    sp->phy_idx, refgen, hw_ver, settle_cnt, sp->lane_en, use_skew ? 1u : 0u);
	return true;
}

static void
nx_live_csiphy_down(uint32_t phy_idx)
{
	if (phy_idx == 0u) {
		s3b_csiphy0_down();
		return;
	}
	if (phy_idx == 2u) {
		s3b2_csiphy2_down();
		return;
	}
	vm_offset_t base = (phy_idx == 1u) ? nx_live_csiphy1_va :
	    ((phy_idx == 3u) ? nx_live_csiphy3_va : 0);
	volatile uint32_t *act_slot = (phy_idx == 1u) ? &nx_live_csiphy1_active :
	    ((phy_idx == 3u) ? &nx_live_csiphy3_active : NULL);
	if (act_slot == NULL || __atomic_load_n(act_slot, __ATOMIC_ACQUIRE) == 0u || base == 0) {
		return;
	}
	wr(base + S3B_CSIPHY_CMN_CTRL33, 0x00u);
	wr(base + S3B_CSIPHY_CMN_CTRL35, 0x00u);
	us(10);
	wr(base + S3B_CSIPHY_CMN_CTRL7, 0x00u);
	wr(base + S3B_CSIPHY_CMN_CTRL6, 0x00u);
	wr(base + S3B_CSIPHY_CMN_CTRL5, 0x00u);
	wr(base + S3B_CSIPHY_CMN_CTRL0, 0x01u);
	us(10);
	__atomic_store_n(act_slot, 0u, __ATOMIC_RELEASE);
}

static void
nx_live_fill_hdr(const struct nx_live_sensor_spec *sp, struct redwood_camera_frame *hdr,
    uint64_t seq, uint64_t done_time, uint32_t vts, uint32_t exp_lines, uint32_t gain, uint32_t focus)
{
	memset(hdr, 0, sizeof(*hdr));
	memcpy(hdr->magic, REDWOOD_CAMERA_MAGIC, sizeof(hdr->magic));
	hdr->header_bytes = (uint32_t)sizeof(*hdr);
	hdr->width = sp->width;
	hdr->height = sp->height;
	hdr->stride = sp->stride;
	hdr->format = 1u;
	hdr->bayer = sp->bayer;
	hdr->black = sp->black;
	hdr->sequence = seq;
	hdr->time = done_time;
	hdr->exposure_lines = exp_lines;
	hdr->line_ns = sp->line_ns;
	hdr->gain = gain;
	hdr->gain_unity = sp->gain_unity;
	hdr->gain_max = sp->gain_max;
	hdr->frame_lines = vts;
	hdr->frame_lines_min = sp->fll_min;
	hdr->frame_lines_max = sp->fll_max;
	hdr->margin = sp->margin;
	hdr->sensor = sp->sensor;
	hdr->focus = focus;
}

static uint32_t
nx_live_idle_timeout_ms_locked(void)
{
	const struct nx_live_sensor_spec *sp = nx_live_spec_for(nx_live_active_sensor);
	uint32_t cur_vts = nx_exp_pipe_max_vts(&nx_live_exp_pipe, nx_live_written_vts, sp->init_vts);
	uint32_t frame_ms = (uint32_t)(((uint64_t)cur_vts * (uint64_t)sp->line_ns) / 1000000ULL);
	uint32_t timeout_ms = NX_LIVE_IDLE_TIMEOUT_MS;

	if (frame_ms * 3u > timeout_ms) {
		timeout_ms = frame_ms * 3u;
	}
	if (timeout_ms > 8000u) {
		timeout_ms = 8000u;
	}
	return timeout_ms;
}

static void
nx_live_arm_watchdog_locked(void)
{
	uint64_t deadline = 0;
	uint32_t timeout_ms = nx_live_idle_timeout_ms_locked();

	nx_live_last_activity = mach_absolute_time();
	if (nx_live_wdog != NULL) {
		clock_interval_to_deadline(timeout_ms, NSEC_PER_MSEC, &deadline);
		(void)thread_call_enter_delayed(nx_live_wdog, deadline);
	}
}

/*
 * Pure-integer 3-slot / 2-deep SM8750 IFE-Lite v980 WM0/WM1 hardware FIFO queue state machine.
 *
 * Invariants:
 *   1. WMx_IMAGE_ADDR + RUP|AUP is pushed ONLY when WMx_FIFO_COUNT == 0 (or once on reset),
 *      keeping hardware pending FIFO depth strictly in {0, 1} (1 active DMA + 1 pending in HW).
 *   2. At every instant, {held_slot, active_slot, queued_slot} are pairwise disjoint:
 *      hardware never overwrites the slot CPU is civac/uiomove/copyout'ing.
 *   3. At 60fps mode 4060 (VBI = 298 us), the next slot is pre-armed during active readout
 *      (16.37 ms window, 55x wider than VBI), so hardware pops it at SOF in 0 us without
 *      requiring CPU intervention inside the 298 us VBI.
 *   4. At BUF_DONE, hw_fifo == 0 or hw_fifo == 1 are both valid and healthy; only genuine
 *      hardware faults (SMMU fault, unknown CONSUMED_ADDR, or hw_fifo > 1) return EIO.
 */
static void
nx_slot_q_init(struct nx_live_slot_q *q, uint32_t num_slots, const uint64_t *pa_arr)
{
	if (num_slots < 2u) {
		num_slots = 2u;
	}
	if (num_slots > NX_LIVE_MAX_SLOTS) {
		num_slots = NX_LIVE_MAX_SLOTS;
	}
	memset(q, 0, sizeof(*q));
	q->num_slots = num_slots;
	for (uint32_t i = 0u; i < num_slots; i++) {
		q->pa_hi[i] = (uint32_t)(pa_arr[i] >> 8);
	}
	q->active_slot = -1;
	q->queued_slot = 0; /* Caller arms pa_arr[0] into WMx pending FIFO right after reset */
	q->held_slot = -1;
	q->next_rr = (uint8_t)(1u % num_slots);
}

static int8_t
nx_slot_q_find_slot(const struct nx_live_slot_q *q, uint32_t consumed_hi)
{
	for (uint32_t i = 0u; i < q->num_slots && i < NX_LIVE_MAX_SLOTS; i++) {
		if (q->pa_hi[i] == consumed_hi) {
			return (int8_t)i;
		}
	}
	return -1;
}

static int8_t
nx_slot_q_pick_free(const struct nx_live_slot_q *q, int8_t avoid_slot)
{
	uint32_t n = q->num_slots;
	if (n < 2u || n > NX_LIVE_MAX_SLOTS) {
		return -1;
	}
	for (uint32_t k = 0u; k < n; k++) {
		int8_t cand = (int8_t)(((uint32_t)q->next_rr + k) % n);
		if (cand != q->active_slot && cand != q->queued_slot &&
		    cand != q->held_slot && cand != avoid_slot) {
			return cand;
		}
	}
	return -1;
}

static int8_t
nx_slot_q_try_prearm(struct nx_live_slot_q *q, uint32_t hw_fifo, bool buf_done_pending)
{
	if (buf_done_pending || hw_fifo != 0u || q->num_slots < 2u) {
		return -1;
	}
	int8_t avoid = -1;
	if (q->queued_slot >= 0) {
		/* SOF popped queued_slot from WMx pending FIFO into the active DMA engine */
		avoid = q->active_slot;
		q->active_slot = q->queued_slot;
		q->queued_slot = -1;
	}
	int8_t next = nx_slot_q_pick_free(q, (q->num_slots >= 3u) ? avoid : -1);
	if (next < 0) {
		return -1;
	}
	q->queued_slot = next;
	q->next_rr = (uint8_t)(((uint32_t)next + 1u) % q->num_slots);
	return next;
}

static void
nx_slot_q_release_held(struct nx_live_slot_q *q)
{
	q->held_slot = -1;
}

static void
nx_slot_q_on_buf_done(struct nx_live_slot_q *q, uint32_t consumed_hi, uint32_t hw_fifo,
    bool smmu_bad, struct nx_slot_done_res *out)
{
	memset(out, 0, sizeof(*out));
	out->fin_slot = -1;
	out->arm_slot = -1;

	if (smmu_bad) {
		out->err_code = 31u;
		return;
	}
	int8_t fin = nx_slot_q_find_slot(q, consumed_hi);
	if (fin < 0) {
		out->err_code = 32u;
		return;
	}
	if (hw_fifo > 1u) {
		out->err_code = 34u;
		return;
	}

	out->ok = true;
	out->fin_slot = fin;
	q->held_slot = fin;

	if (fin == q->active_slot) {
		if (q->queued_slot >= 0) {
			if (hw_fifo == 1u) {
				/* Steady state: queued_slot is pre-armed in WMx FIFO for next SOF */
				q->active_slot = -1;
			} else {
				/* Next SOF already popped queued_slot into active DMA during VBI */
				q->active_slot = q->queued_slot;
				q->queued_slot = -1;
			}
		} else {
			q->active_slot = -1;
		}
	} else if (fin == q->queued_slot) {
		/* Cold-start Frame 1 (active_slot == -1) or slow-CPU multi-frame skip */
		if (q->active_slot >= 0 || hw_fifo != 0u) {
			out->resynced = true;
		}
		q->active_slot = -1;
		q->queued_slot = -1;
	} else {
		/* Valid disjoint slot (e.g. pre-arm shifted active/queued right as EOF asserted BUF_DONE) */
		out->resynced = true;
		if (hw_fifo == 0u && q->queued_slot >= 0) {
			q->active_slot = q->queued_slot;
			q->queued_slot = -1;
		}
	}

	if (hw_fifo == 0u && q->queued_slot < 0) {
		int8_t next = nx_slot_q_pick_free(q, -1);
		if (next >= 0) {
			q->queued_slot = next;
			q->next_rr = (uint8_t)(((uint32_t)next + 1u) % q->num_slots);
			out->arm_slot = next;
		}
	}
}

static inline void
nx_live_arm_slot(uint64_t pa)
{
	boolean_t istate = ml_set_interrupts_enabled(FALSE);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_ADDR, (uint32_t)(pa >> 8));
	wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD,
	    S3_CSID_LITE_RUP_RDI0 | S3_CSID_LITE_AUP_RDI0);
	ml_set_interrupts_enabled(istate);
}

static inline void
nx_live_arm_pd_slot(uint64_t pa)
{
	boolean_t istate = ml_set_interrupts_enabled(FALSE);
	wr(s3_vfe_va + S3_VFE_BUS_WM1_IMAGE_ADDR, (uint32_t)(pa >> 8));
	wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD,
	    S3_CSID_LITE_RUP_RDI1 | S3_CSID_LITE_AUP_RDI1);
	ml_set_interrupts_enabled(istate);
}

static void
nx_live_prearm_rdi0_locked(void)
{
	if (!nx_live_streaming || s3_csid_va == 0 || s3_vfe_va == 0 || nx_live_q.num_slots < 2u) {
		return;
	}
	boolean_t istate = ml_set_interrupts_enabled(FALSE);
	bool buf_done = (rd(s3_csid_va + S3_CSID_BUF_DONE_IRQ_STATUS) & S3_CSID_BUF_DONE_RDI0) != 0u;
	uint32_t fifo_now = buf_done ? 1u : rd(s3_vfe_va + S3_VFE_BUS_WM0_FIFO_COUNT);
	int8_t slot = nx_slot_q_try_prearm(&nx_live_q, fifo_now, buf_done);
	if (slot >= 0) {
		wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_ADDR, (uint32_t)(nx_live_pa[slot] >> 8));
		wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD,
		    S3_CSID_LITE_RUP_RDI0 | S3_CSID_LITE_AUP_RDI0);
	}
	ml_set_interrupts_enabled(istate);
}

static void
nx_live_prearm_pd_locked(void)
{
	if (!nx_live_streaming || !nx_live_pd_active || s3_csid_va == 0 || s3_vfe_va == 0 ||
	    nx_live_pd_q.num_slots < 2u) {
		return;
	}
	boolean_t istate = ml_set_interrupts_enabled(FALSE);
	bool buf_done = (rd(s3_csid_va + S3_CSID_BUF_DONE_IRQ_STATUS) & S3_CSID_BUF_DONE_RDI1) != 0u;
	uint32_t fifo_now = buf_done ? 1u : rd(s3_vfe_va + S3_VFE_BUS_WM1_FIFO_COUNT);
	int8_t slot = nx_slot_q_try_prearm(&nx_live_pd_q, fifo_now, buf_done);
	if (slot >= 0) {
		wr(s3_vfe_va + S3_VFE_BUS_WM1_IMAGE_ADDR, (uint32_t)(nx_live_pd_pa[slot] >> 8));
		wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD,
		    S3_CSID_LITE_RUP_RDI1 | S3_CSID_LITE_AUP_RDI1);
	}
	ml_set_interrupts_enabled(istate);
}

static void
nx_live_pd_service_locked(const struct nx_live_sensor_spec *sp, uint32_t buf_irq, uint32_t rdi1_irq,
    uint64_t paired_rdi0_seq)
{
	if (!nx_live_pd_active || sp->pd_bytes == 0u) {
		return;
	}
	if ((rdi1_irq & S3_CSID_RDI0_IRQ_SOF) != 0u) {
		nx_live_pd_sof++;
	}
	if ((buf_irq & S3_CSID_BUF_DONE_RDI1) != 0u) {
		uint64_t done_time = mach_absolute_time();
		uint32_t consumed = rd(s3_vfe_va + S3_VFE_BUS_WM1_CONSUMED_ADDR);
		uint32_t fifo = rd(s3_vfe_va + S3_VFE_BUS_WM1_FIFO_COUNT);

		wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, S3_CSID_BUF_DONE_RDI1);
		if (rdi1_irq != 0u) {
			wr(s3_csid_va + S3_CSID_RDI1_IRQ_CLEAR, rdi1_irq);
		}
		wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);

		struct nx_slot_done_res pd_res;
		nx_slot_q_on_buf_done(&nx_live_pd_q, consumed, fifo, false, &pd_res);
		if (pd_res.ok) {
			uint32_t fin = (uint32_t)pd_res.fin_slot;
			if (pd_res.arm_slot >= 0) {
				nx_live_arm_pd_slot(nx_live_pd_pa[pd_res.arm_slot]);
			}
			nx_live_pd_ready_slot = fin;
			nx_live_pd_frame_ready = true;
			nx_live_pd_need_civac = true;
			nx_live_pd_seq++;
			nx_live_pd_total_frames++;
			nx_live_pd_session_frames++;
			nx_live_pd_done_time = done_time;
			nx_live_pd_rdi0_seq = paired_rdi0_seq;
			nx_live_pd_focus = nx_live_vcm_ok ? nx_live_active_focus : REDWOOD_CAMERA_NO_FOCUS;
			nx_live_pd_flags = REDWOOD_CAM_PD_FLAG_VALID | REDWOOD_CAM_PD_FLAG_ADDR_MATCH |
			    REDWOOD_CAM_PD_FLAG_SYNCED;
			nx_live_pd_last_rearm_sof = nx_live_pd_sof;
			if (nx_live_pd_session_frames == 1u) {
				uint32_t bp = rd(s3_csid_va + S3_CSID_RDI1_BYTES_PING);
				uint32_t bg = rd(s3_csid_va + S3_CSID_RDI1_BYTES_PONG);
				say("live: %s RDI1 2PD first frame ready (seq=%llu %ux%u pa=%#llx consumed=%#x fifo=%u slots=%u bping=%u bpong=%u)\n",
				    sp->name, (unsigned long long)nx_live_pd_seq, sp->pd_width, sp->pd_height,
				    (unsigned long long)nx_live_pd_pa[fin], consumed, fifo, nx_live_pd_q.num_slots, bp, bg);
			}
		} else {
			nx_live_pd_err++;
			if (nx_live_pd_err <= 8u || (nx_live_pd_err % 50u) == 0u) {
				say("live: %s RDI1 2PD err #%u (consumed=%#x fifo=%u err=%u rdi1=%#x)\n",
				    sp->name, nx_live_pd_err, consumed, fifo, pd_res.err_code, rdi1_irq);
			}
			if (fifo == 0u) {
				nx_live_prearm_pd_locked();
			}
		}
		return;
	}
	if (rdi1_irq != 0u) {
		wr(s3_csid_va + S3_CSID_RDI1_IRQ_CLEAR, rdi1_irq);
		wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);
		nx_live_prearm_pd_locked();
		if ((rdi1_irq & S3_CSID_RDI0_IRQ_EOF) != 0u &&
		    nx_live_pd_sof >= 3u && (nx_live_pd_sof - nx_live_pd_last_rearm_sof) >= 3u) {
			uint32_t fifo_now = rd(s3_vfe_va + S3_VFE_BUS_WM1_FIFO_COUNT);
			if ((rd(s3_csid_va + S3_CSID_BUF_DONE_IRQ_STATUS) & S3_CSID_BUF_DONE_RDI1) == 0u &&
			    (rd(s3_csid_va + S3_CSID_RDI1_IRQ_STATUS) & S3_CSID_RDI0_IRQ_SOF) == 0u) {
				if (fifo_now == 0u) {
					nx_live_prearm_pd_locked();
				} else {
					wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD,
					    S3_CSID_LITE_RUP_RDI1 | S3_CSID_LITE_AUP_RDI1);
				}
				nx_live_pd_last_rearm_sof = nx_live_pd_sof;
				nx_live_pd_rearms++;
			}
		}
	}
}

static void
nx_live_stop_locked(const char *reason)
{
	uint32_t sid = nx_live_started_valid ? nx_live_started_sensor : nx_live_active_sensor;
	const struct nx_live_sensor_spec *sp = nx_live_started_valid
	    ? nx_live_spec_for_mode(nx_live_started_sensor, nx_live_started_mode)
	    : nx_live_spec_for(nx_live_active_sensor);
	bool had_hw = nx_live_streaming || nx_live_clks_ready || nx_live_smmu_ready ||
	    nx_live_vana_on || nx_live_vio_on || nx_live_vdig_on || nx_live_vaf_on ||
	    nx_live_oisvdd_on || nx_live_mclk_on || nx_live_bus.taken ||
	    nx_live_p_rst.saved || nx_live_p_mclk.saved || nx_live_p_oisvdd.saved ||
	    nx_live_p_vdig.saved || nx_live_p_vana.saved ||
	    nx_live_slot_va[0] != 0 || nx_live_slot_va[1] != 0 || nx_live_slot_va[2] != 0 ||
	    __atomic_load_n(&nx_live_hw_active, __ATOMIC_ACQUIRE) != 0u ||
	    __atomic_load_n(&s3b2_hw_active, __ATOMIC_ACQUIRE) != 0u;

	if (nx_live_wdog != NULL) {
		(void)thread_call_cancel(nx_live_wdog);
	}
	nx_live_frame_ready = false;
	nx_live_pd_frame_ready = false;
	nx_live_pd_active = false;
	nx_live_pd_need_civac = false;
	nx_live_streaming = false;
	nx_exp_pipe_clear_pending(&nx_live_exp_pipe);
	if (!had_hw) {
		return;
	}

	/* 1) Stop sensor MIPI stream & wait for active frame drain */
	if (nx_live_sensor_streaming && nx_live_bus.taken) {
		(void)nx_live_sensor_stream(sp, &nx_live_bus, false);
		nx_live_sensor_streaming = false;
		uint32_t drain_vts = nx_exp_pipe_max_vts(&nx_live_exp_pipe, nx_live_written_vts, sp->init_vts);
		uint32_t drain_us = (uint32_t)(((uint64_t)drain_vts * sp->line_ns) / 1000ULL) + 10000u;
		if (drain_us < 45000u) {
			drain_us = 45000u;
		}
		if (drain_us > 200000u) {
			drain_us = 200000u;
		}
		us(drain_us);
	}
	/* 2) CenteringOn -> soft-park VCM to stock rest DAC 133 -> factory ServoOff (0x7011=0x0002) +
	 *    Standby (0xD002=0x0000) BEFORE cutting ldom7 / GPIO111 (0 mA residual coil current). */
	if (nx_live_vcm_ok && nx_live_bus.taken) {
		(void)s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_OIS_MODE, 0x0001u);
		us(1000);
		(void)s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7, NX_DW9784_REG_OIS_CENTER,
		    NX_DW9784_OIS_CENTER_HOLD);
		us(1000);
		(void)nx_live_vcm_walk_locked(NX_DW9784_PARK_CODE);
		us(2000);
		struct nx_ois_plan so_plan;
		bool so_ok = nx_ois_fsm_plan_servo_off(&so_plan);
		if (so_ok) {
			for (uint32_t i = 0u; i < so_plan.nops; i++) {
				if (!s2_i2c_write16(&nx_live_bus, NX_DW9784_ADDR7,
				    so_plan.ops[i].reg, so_plan.ops[i].val)) {
					so_ok = false;
					break;
				}
				if (so_plan.ops[i].delay_us > 0u) {
					us(so_plan.ops[i].delay_us);
				}
			}
		}
		nx_ois_fsm_on_servo_off(&nx_live_ois_fsm, so_ok);
	} else {
		nx_ois_fsm_on_stream_stop(&nx_live_ois_fsm);
	}
	nx_live_vcm_ok = false;

	/* 3) Stop ISP pipeline, CSIPHY, and SMMU SMR (clear VALID=0 ONLY; zero S2CR writes) */
	if (__atomic_load_n(&s3_streaming, __ATOMIC_ACQUIRE) != 0u) {
		s3_pipeline_stop();
	}
	nx_live_csiphy_down(sp->phy_idx);
	if (nx_live_smmu_ready) {
		if (s3_smmu_va != 0) {
			uint32_t sgfsr = rd(s3_smmu_va + S3_SMMU_SGFSR);
			uint32_t synr1 = rd(s3_smmu_va + S3_SMMU_SGFSYNR1);
			if (sgfsr != 0u && sgfsr != nx_live_pre_sgfsr &&
			    (synr1 & 0x7fffu) == S3_CAM_IFE_SID) {
				s3a_smmu_fault = sgfsr;
				say("live: SMMU fault detected during stop: sgfsr=%#x synr1=%#x\n", sgfsr, synr1);
			}
		}
		s3_smmu_bypass_down(nx_live_smmu_existed);
		nx_live_smmu_ready = false;
		nx_live_smmu_existed = false;
	}
	if (nx_live_bus.taken) {
		s2_bus_give_back(&nx_live_bus);
	}

	/* 4) Per-sensor strict reverse power-down */
	if (nx_live_mclk_on) {
		stage2_mclk_off(sp->mclk_rcg, sp->mclk_cbcr, &nx_live_p_mclk);
		nx_live_mclk_on = false;
		us(2000);
	} else if (nx_live_p_mclk.saved) {
		s2_pin_restore(&nx_live_p_mclk);
	}
	if (nx_live_p_rst.saved) {
		s2_pin_out(&nx_live_p_rst, false);
		us(1000);
	}

	if (sid == 0u) {
		if (nx_live_vio_on) {
			(void)hakios_rpmh_regulator("ldom5", 0u, false, 0u);
			nx_live_vio_on = false;
			us(1000);
		}
		if (nx_live_vana_on) {
			(void)hakios_rpmh_regulator("ldom6", 0u, false, 0u);
			nx_live_vana_on = false;
			us(1000);
		}
		if (nx_live_p_rst.saved) {
			s2_pin_restore(&nx_live_p_rst);
		}
		__atomic_store_n(&s2_rst3_active, 0u, __ATOMIC_RELEASE);
	} else if (sid == 1u) {
		if (nx_live_vdig_on) {
			(void)hakios_rpmh_regulator("ldom1", 0u, false, 0u);
			nx_live_vdig_on = false;
			us(1000);
		}
		if (nx_live_vio_on) {
			(void)hakios_rpmh_regulator("ldom5", 0u, false, 0u);
			nx_live_vio_on = false;
			us(1000);
		}
		if (nx_live_vana_on) {
			(void)hakios_rpmh_regulator("ldom3", 0u, false, 0u);
			nx_live_vana_on = false;
			us(1000);
		}
		if (nx_live_vaf_on) {
			(void)hakios_rpmh_regulator("ldom7", 0u, false, 0u);
			nx_live_vaf_on = false;
			us(2000);
		}
		if (nx_live_oisvdd_on || nx_live_p_oisvdd.saved) {
			if (nx_live_p_oisvdd.saved) {
				s2_pin_out(&nx_live_p_oisvdd, false);
				us(1000);
				s2_pin_restore(&nx_live_p_oisvdd);
			}
			nx_live_oisvdd_on = false;
			__atomic_store_n(&s2_oisvdd_active, 0u, __ATOMIC_RELEASE);
		}
		if (nx_live_p_rst.saved) {
			s2_pin_restore(&nx_live_p_rst);
		}
		__atomic_store_n(&s2_rst0_active, 0u, __ATOMIC_RELEASE);
	} else if (sid == 2u) {
		if (nx_live_vio_on) {
			(void)hakios_rpmh_regulator("ldom5", 0u, false, 0u);
			nx_live_vio_on = false;
			us(1000);
		}
		if (nx_live_vana_on || nx_live_p_vana.saved) {
			if (nx_live_p_vana.saved) {
				s2_pin_out(&nx_live_p_vana, false);
				us(1000);
				s2_pin_restore(&nx_live_p_vana);
			}
			nx_live_vana_on = false;
			__atomic_store_n(&nx_q_vana1_act, 0u, __ATOMIC_RELEASE);
		}
		if (nx_live_vdig_on || nx_live_p_vdig.saved) {
			if (nx_live_p_vdig.saved) {
				s2_pin_out(&nx_live_p_vdig, false);
				us(1000);
				s2_pin_restore(&nx_live_p_vdig);
			}
			nx_live_vdig_on = false;
			__atomic_store_n(&nx_q_vdig1_act, 0u, __ATOMIC_RELEASE);
		}
		if (nx_live_p_rst.saved) {
			s2_pin_restore(&nx_live_p_rst);
		}
		__atomic_store_n(&nx_q_rst1_act, 0u, __ATOMIC_RELEASE);
	} else if (sid == 3u) {
		if (nx_live_vio_on) {
			(void)hakios_rpmh_regulator("ldom5", 0u, false, 0u);
			nx_live_vio_on = false;
			us(1000);
		}
		if (nx_live_vdig_on) {
			(void)hakios_rpmh_regulator("ldom2", 0u, false, 0u);
			nx_live_vdig_on = false;
			us(1000);
		}
		if (nx_live_vana_on || nx_live_p_vana.saved) {
			if (nx_live_p_vana.saved) {
				s2_pin_out(&nx_live_p_vana, false);
				us(1000);
				s2_pin_restore(&nx_live_p_vana);
			}
			nx_live_vana_on = false;
			__atomic_store_n(&nx_q_vana2_act, 0u, __ATOMIC_RELEASE);
		}
		if (nx_live_p_rst.saved) {
			s2_pin_restore(&nx_live_p_rst);
		}
		__atomic_store_n(&nx_q_rst2_act, 0u, __ATOMIC_RELEASE);
	}

	if (nx_live_clks_ready) {
		s3b_clocks_down(&s3b_clk_ctx);
		nx_live_clks_ready = false;
	}
	nx_live_started_sensor = 0u;
	nx_live_started_mode = 0u;
	nx_live_started_valid = false;
	__atomic_store_n(&s3b2_hw_active, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&nx_live_hw_active, 0u, __ATOMIC_RELEASE);
	if (nx_live_slot_alloc_bytes != 0) {
		for (unsigned i = 0u; i < NX_LIVE_MAX_SLOTS; i++) {
			if (nx_live_slot_va[i] != 0) {
				kmem_free(kernel_map, nx_live_slot_va[i], nx_live_slot_alloc_bytes);
			}
		}
	}
	for (unsigned i = 0u; i < NX_LIVE_MAX_SLOTS; i++) {
		nx_live_slot_va[i] = 0;
		nx_live_pa[i] = 0;
	}
	nx_live_slot_alloc_bytes = 0;
	nx_live_slot_count = 0u;
	memset(&nx_live_q, 0, sizeof(nx_live_q));
	if (nx_live_pd_slot_alloc_bytes != 0) {
		for (unsigned i = 0u; i < NX_LIVE_MAX_SLOTS; i++) {
			if (nx_live_pd_slot_va[i] != 0) {
				kmem_free(kernel_map, nx_live_pd_slot_va[i], nx_live_pd_slot_alloc_bytes);
			}
		}
	}
	for (unsigned i = 0u; i < NX_LIVE_MAX_SLOTS; i++) {
		nx_live_pd_slot_va[i] = 0;
		nx_live_pd_pa[i] = 0;
	}
	nx_live_pd_slot_alloc_bytes = 0;
	nx_live_pd_slot_count = 0u;
	memset(&nx_live_pd_q, 0, sizeof(nx_live_pd_q));
	__atomic_store_n(&nx_live_dma_held, 0u, __ATOMIC_RELEASE);
	say("live: %s powered down (%s, session_frames=%llu, active=0 dma_held=0)\n",
	    sp->name, reason != NULL ? reason : "stop", (unsigned long long)nx_live_session_frames);
}

static void
nx_live_watchdog_cb(__unused thread_call_param_t p0, __unused thread_call_param_t p1)
{
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
		return;
	}
	lck_mtx_lock(&nx_live_lock);
	if (!nx_live_streaming) {
		lck_mtx_unlock(&nx_live_lock);
		return;
	}
	uint64_t now = mach_absolute_time();
	uint64_t elapsed_ns = 0;
	if (now > nx_live_last_activity) {
		absolutetime_to_nanoseconds(now - nx_live_last_activity, &elapsed_ns);
	}
	uint64_t limit_ns = (uint64_t)nx_live_idle_timeout_ms_locked() * NSEC_PER_MSEC;
	if (elapsed_ns + 100ULL * NSEC_PER_MSEC < limit_ns) {
		uint64_t rem_ms = (limit_ns - elapsed_ns) / NSEC_PER_MSEC + 1ULL;
		uint64_t deadline = 0;
		clock_interval_to_deadline((uint32_t)rem_ms, NSEC_PER_MSEC, &deadline);
		if (nx_live_wdog != NULL) {
			(void)thread_call_enter_delayed(nx_live_wdog, deadline);
		}
		lck_mtx_unlock(&nx_live_lock);
		return;
	}
	nx_live_wdog_trips++;
	say("live: 3s idle watchdog fired (%llu ms idle) -> automatic power-down\n",
	    (unsigned long long)(elapsed_ns / NSEC_PER_MSEC));
	nx_live_stop_locked("watchdog-3s");
	lck_mtx_unlock(&nx_live_lock);
}

static bool
nx_live_isp_arm_locked(const struct nx_live_sensor_spec *sp, uint64_t slot_pa, uint32_t *init_fifo_out)
{
	/* Reset CSID-Lite 0 cleanly while sensor is in LP-11 */
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_RDI1_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);
	wr(s3_csid_va + S3_CSID_TOP_IRQ_MASK,
	    S3_CSID_TOP_RST_DONE | S3_CSID_TOP_BUF_DONE | S3_CSID_TOP_RDI0_IRQ | S3_CSID_TOP_RX_IRQ |
	    (nx_live_pd_active ? S3_CSID_TOP_RDI1_IRQ : 0u));
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_MASK,
	    S3_CSID_BUF_DONE_RDI0 | (nx_live_pd_active ? S3_CSID_BUF_DONE_RDI1 : 0u));
	wr(s3_csid_va + S3_CSID_RST_CFG, (1u << 4) | 1u);
	wr(s3_csid_va + S3_CSID_RST_CMD, (1u << 0) | (1u << 2));
	bool rst_ok = false;
	for (unsigned i = 0; i < 1000u; i++) {
		uint32_t st = rd(s3_csid_va + S3_CSID_TOP_IRQ_STATUS);
		if ((st & S3_CSID_TOP_RST_DONE) != 0u) {
			nx_live_reset_status = st;
			rst_ok = true;
			break;
		}
		us(100);
	}
	if (!rst_ok) {
		return false;
	}
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, S3_CSID_TOP_RST_DONE);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);

	/* Arm VFE-Lite 0 WM0 (+ WM1 for parallel 2PD RDI1) + CSID-Lite 0 external CSIPHY */
	wr(s3_vfe_va + S3_VFE_BUS_WM_CGC_OVERRIDE, 0x07ffffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM_TEST_BUS_CTRL, 0u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_FRAME_INCR, sp->frame_bytes >> 8);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_CFG_0, 0xffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_CFG_2, 0xffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_PACKER_CFG, 0u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IRQ_SUB_PERIOD, 0u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_IRQ_SUB_PATTERN, 1u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_MMU_PREF_CFG, 1u);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_MMU_PREF_MAX, 0xffffffffu);
	wr(s3_vfe_va + S3_VFE_BUS_WM0_CFG, S3_VFE_WM_CFG_EN | S3_VFE_WM_CFG_FRAME_MODE);

	if (nx_live_pd_active && sp->pd_bytes != 0u) {
		wr(s3_vfe_va + S3_VFE_BUS_WM1_FRAME_INCR, sp->pd_bytes >> 8);
		wr(s3_vfe_va + S3_VFE_BUS_WM1_IMAGE_CFG_0, 0xffffu);
		wr(s3_vfe_va + S3_VFE_BUS_WM1_IMAGE_CFG_2, 0xffffu);
		wr(s3_vfe_va + S3_VFE_BUS_WM1_PACKER_CFG, 0u);
		wr(s3_vfe_va + S3_VFE_BUS_WM1_IRQ_SUB_PERIOD, 0u);
		wr(s3_vfe_va + S3_VFE_BUS_WM1_IRQ_SUB_PATTERN, 1u);
		wr(s3_vfe_va + S3_VFE_BUS_WM1_MMU_PREF_CFG, 1u);
		wr(s3_vfe_va + S3_VFE_BUS_WM1_MMU_PREF_MAX, 0xffffffffu);
		wr(s3_vfe_va + S3_VFE_BUS_WM1_CFG, S3_VFE_WM_CFG_EN | S3_VFE_WM_CFG_FRAME_MODE);
	}

	wr(s3_csid_va + S3_CSID_CSI2_RX_CFG0, sp->rx_cfg0);
	wr(s3_csid_va + S3_CSID_CSI2_RX_CFG1, 1u | (1u << 6)); /* ECC_CORRECTION_EN | MISR_EN */

	uint32_t rdi0_decode = sp->csid_crop_en ? 0x2u : 0xfu; /* 0x2=MIPI RAW10 pixel decode for crop; 0xf=payload-only */
	uint32_t rdi0_cfg0 = (1u << 5) | (1u << 6) | (1u << 8) |
	    (rdi0_decode << 12) | (0x2bu << 16) | (0u << 22) | (0u << 27);
	uint32_t rdi0_cfg1 = (1u << 15);
	if (sp->csid_crop_en) {
		rdi0_cfg1 |= (1u << 8) | (1u << 7); /* RDI_CFG1_CROP_V_EN | RDI_CFG1_CROP_H_EN (MIPI RAW10 pack) */
	}
	wr(s3_csid_va + S3_CSID_RDI0_CFG0, rdi0_cfg0);
	wr(s3_csid_va + S3_CSID_RDI0_CFG1, rdi0_cfg1);
	if (sp->csid_crop_en) {
		uint32_t hcrop = (((uint32_t)sp->crop_x_end & 0x3fffu) << 16) |
		    ((uint32_t)sp->crop_x_start & 0xffffu);
		uint32_t vcrop = (((uint32_t)sp->crop_y_end & 0x3fffu) << 16) |
		    ((uint32_t)sp->crop_y_start & 0xffffu);
		wr(s3_csid_va + S3_CSID_RDI0_HCROP, hcrop);
		wr(s3_csid_va + S3_CSID_RDI0_VCROP, vcrop);
		wr(s3_csid_va + S3_CSID_RDI0_PIX_DROP_PATTERN, 0u);
		wr(s3_csid_va + S3_CSID_RDI0_PIX_DROP_PERIOD, 1u);
		wr(s3_csid_va + S3_CSID_RDI0_LINE_DROP_PATTERN, 0u);
		wr(s3_csid_va + S3_CSID_RDI0_LINE_DROP_PERIOD, 1u);
	}
	wr(s3_csid_va + S3_CSID_RDI0_ERR_RECOVERY_CFG0, 9u);
	wr(s3_csid_va + S3_CSID_RDI0_CTRL, 0u);
	wr(s3_csid_va + S3_CSID_RDI0_CFG0, rdi0_cfg0 | (1u << 31));

	if (nx_live_pd_active && sp->pd_bytes != 0u) {
		/* Stock OV50E40 Mode 1 Stream 1: VC=1, DT=0x2B (RAW10 4096x768 2PD), DT_ID=1, payload-only */
		uint32_t rdi1_cfg0 = (1u << 5) | (1u << 6) | (1u << 8) |
		    (0xfu << 12) | (0x2bu << 16) | (1u << 22) | (1u << 27);
		wr(s3_csid_va + S3_CSID_RDI1_CFG0, rdi1_cfg0);
		wr(s3_csid_va + S3_CSID_RDI1_CFG1, 1u << 15);
		wr(s3_csid_va + S3_CSID_RDI1_ERR_RECOVERY_CFG0, 9u);
		wr(s3_csid_va + S3_CSID_RDI1_CTRL, 0u);
		wr(s3_csid_va + S3_CSID_RDI1_CFG0, rdi1_cfg0 | (1u << 31));
	}

	wr(s3_csid_va + S3_CSID_TOP_IRQ_MASK,
	    S3_CSID_TOP_RST_DONE | S3_CSID_TOP_BUF_DONE | S3_CSID_TOP_RDI0_IRQ | S3_CSID_TOP_RX_IRQ |
	    (nx_live_pd_active ? S3_CSID_TOP_RDI1_IRQ : 0u));
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_MASK,
	    S3_CSID_BUF_DONE_RDI0 | (nx_live_pd_active ? S3_CSID_BUF_DONE_RDI1 : 0u));
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_MASK, 0x0fffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_MASK, 0x3fffffffu);
	wr(s3_csid_va + S3_CSID_RDI1_IRQ_MASK, nx_live_pd_active ? 0x3fffffffu : 0u);
	wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_RDI1_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, 0xffffffffu);
	wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);

	nx_slot_q_init(&nx_live_q, nx_live_slot_count, nx_live_pa);
	if (nx_live_pd_active && sp->pd_bytes != 0u) {
		nx_slot_q_init(&nx_live_pd_q, nx_live_pd_slot_count, nx_live_pd_pa);
		uint64_t pd_pa = nx_live_pd_pa[0];
		boolean_t istate = ml_set_interrupts_enabled(FALSE);
		wr(s3_vfe_va + S3_VFE_BUS_WM0_IMAGE_ADDR, (uint32_t)(slot_pa >> 8));
		wr(s3_vfe_va + S3_VFE_BUS_WM1_IMAGE_ADDR, (uint32_t)(pd_pa >> 8));
		wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD,
		    S3_CSID_LITE_RUP_RDI0 | S3_CSID_LITE_AUP_RDI0 |
		    S3_CSID_LITE_RUP_RDI1 | S3_CSID_LITE_AUP_RDI1);
		ml_set_interrupts_enabled(istate);
	} else {
		nx_live_arm_slot(slot_pa);
	}
	uint32_t fifo = rd(s3_vfe_va + S3_VFE_BUS_WM0_FIFO_COUNT);
	if (init_fifo_out != NULL) {
		*init_fifo_out = fifo;
	}
	wr(s3_csid_va + S3_CSID_RDI0_CTRL, 1u);
	if (nx_live_pd_active && sp->pd_bytes != 0u) {
		wr(s3_csid_va + S3_CSID_RDI1_CTRL, 1u);
	}
	__atomic_store_n(&s3_streaming, 1u, __ATOMIC_RELEASE);
	return true;
}

static bool
nx_live_soft_recover_locked(const struct nx_live_sensor_spec *sp, uint32_t readout_us)
{
	if (!nx_live_bus.taken || s3_csid_va == 0 || s3_vfe_va == 0) {
		return false;
	}
	if (!nx_live_sensor_stream(sp, &nx_live_bus, false)) {
		return false;
	}
	nx_live_sensor_streaming = false;
	us(readout_us + 4000u);
	s3_pipeline_stop();
	nx_live_pd_sof = 0u;
	nx_live_pd_last_rearm_sof = 0u;
	uint32_t fifo = 0u;
	if (!nx_live_isp_arm_locked(sp, nx_live_pa[0], &fifo)) {
		return false;
	}
	if (!nx_live_sensor_stream(sp, &nx_live_bus, true)) {
		return false;
	}
	nx_live_sensor_streaming = true;
	/* Sensor stream OFF->ON latches previously written exposure registers on frame 1 of restart */
	nx_exp_pipe_reset(&nx_live_exp_pipe, sp->exp_frame_delay,
	    nx_live_written_vts, nx_live_written_exp, nx_live_written_gain);
	nx_live_ovf_rec++;
	if (nx_live_ovf_rec <= 8u || (nx_live_ovf_rec % 20u) == 0u) {
		say("live: %s soft CSID/VFE overflow recovery #%u OK (fifo=%u, zero sensor reboot)\n",
		    sp->name, nx_live_ovf_rec, fifo);
	}
	return true;
}

static int
nx_live_start_locked(void)
{
	const struct nx_live_sensor_spec *sp = nx_live_spec_for(nx_live_active_sensor);
	uint32_t settle_cnt = sp->settle_default;
	uint32_t init_vts = sp->init_vts;
	uint32_t init_exp = sp->init_exp;
	uint32_t init_gain = sp->init_gain;
	bool want_focus = false;
	uint32_t init_focus = nx_live_af_init;
	int err = EIO;

	if (nx_live_streaming) {
		return 0;
	}
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u ||
	    __atomic_load_n(&nx_live_stop_req, __ATOMIC_ACQUIRE) != 0u) {
		return EINTR;
	}

	(void)PE_parse_boot_argn("cam_probe_settle", &settle_cnt, sizeof(settle_cnt));
	if (settle_cnt < 10u || settle_cnt > 120u) {
		settle_cnt = sp->settle_default;
	}

	lck_mtx_lock(&nx_live_exp_lock);
	if (nx_live_req_pending) {
		nx_live_clamp_exp(sp, nx_live_req_exp, nx_live_req_gain, nx_live_req_vts,
		    &init_vts, &init_exp, &init_gain);
		nx_live_req_pending = false;
	}
	if (nx_live_req_focus_pending && sp->sensor == 1u) {
		init_focus = nx_live_req_focus;
		want_focus = true;
		nx_live_req_focus_pending = false;
	}
	lck_mtx_unlock(&nx_live_exp_lock);

	nx_live_err = 0u;
	nx_live_session_frames = 0u;
	nx_live_started_sensor = sp->sensor;
	nx_live_started_mode = nx_live_active_mode;
	nx_live_started_valid = true;
	nx_live_slot_stride = (sp->frame_bytes + 4095u) & ~4095u;
	vm_size_t slot_alloc = round_page((vm_size_t)nx_live_slot_stride);

	/* 1) Borrow boot-reserved 3-slot contiguous DMA pool (or allocate up to 3 independent slots, 2-slot fallback). */
	for (unsigned i = 0u; i < NX_LIVE_MAX_SLOTS; i++) {
		nx_live_slot_va[i] = 0;
		nx_live_pa[i] = 0;
	}
	nx_live_slot_count = 0u;
	if (nx_live_pool_ready && nx_live_pool_count >= 2u && slot_alloc <= nx_live_pool_slot_bytes) {
		nx_live_slot_count = nx_live_pool_count;
		nx_live_slot_alloc_bytes = 0;
		for (unsigned i = 0u; i < nx_live_slot_count; i++) {
			nx_live_slot_va[i] = nx_live_pool_va[i];
			nx_live_pa[i] = nx_live_pool_pa[i];
			bzero((void *)nx_live_slot_va[i], nx_live_slot_stride);
		}
	} else {
		nx_live_slot_alloc_bytes = slot_alloc;
		for (unsigned i = 0u; i < NX_LIVE_MAX_SLOTS; i++) {
			if (kmem_alloc_contig(kernel_map, &nx_live_slot_va[i], slot_alloc, PAGE_MASK, 0, 0,
			    KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
				if (i >= 2u) {
					say("live: %s 3rd DMA slot alloc failed (%zu B); falling back to 2-slot ring\n",
					    sp->name, (size_t)slot_alloc);
					break;
				}
				say("live: %s kmem_alloc_contig slot%u(%zu B) FAILED\n",
				    sp->name, i, (size_t)slot_alloc);
				nx_live_err = 10u;
				err = ENOMEM;
				goto fail;
			}
			nx_live_pa[i] = kvtophys(nx_live_slot_va[i]);
			nx_live_slot_count = i + 1u;
		}
	}
	__atomic_store_n(&nx_live_dma_held, 1u, __ATOMIC_RELEASE);
	for (unsigned i = 0u; i < nx_live_slot_count; i++) {
		if (nx_live_pa[i] == 0 || (nx_live_pa[i] & 0xffULL) != 0 || (nx_live_pa[i] >> 40) != 0) {
			say("live: %s invalid DMA PA slot%u=%#llx\n",
			    sp->name, i, (unsigned long long)nx_live_pa[i]);
			nx_live_err = 11u;
			goto fail;
		}
		s3_cache_civac(nx_live_slot_va[i], nx_live_slot_stride);
	}

	/* 1b) Optional parallel RDI1 2PD 3-slot DMA ring (4096x768 RAW10 = 3.75 MiB x 3, 2-slot fallback) */
	nx_live_pd_active = false;
	nx_live_pd_frame_ready = false;
	nx_live_pd_need_civac = false;
	nx_live_pd_ready_slot = 0u;
	nx_live_pd_slot_count = 0u;
	nx_live_pd_session_frames = 0u;
	nx_live_pd_sof = 0u;
	nx_live_pd_last_rearm_sof = 0u;
	nx_live_pd_flags = 0u;
	if (nx_live_pdaf_enable != 0u && sp->pd_bytes != 0u) {
		nx_live_pd_slot_stride = (sp->pd_bytes + 4095u) & ~4095u;
		vm_size_t pd_alloc = round_page((vm_size_t)nx_live_pd_slot_stride);
		bool pd_ok = false;
		for (unsigned i = 0u; i < NX_LIVE_MAX_SLOTS; i++) {
			nx_live_pd_slot_va[i] = 0;
			nx_live_pd_pa[i] = 0;
		}
		if (nx_live_pd_pool_ready && nx_live_pd_pool_count >= 2u && pd_alloc <= nx_live_pd_pool_slot_bytes) {
			nx_live_pd_slot_count = nx_live_pd_pool_count;
			nx_live_pd_slot_alloc_bytes = 0;
			for (unsigned i = 0u; i < nx_live_pd_slot_count; i++) {
				nx_live_pd_slot_va[i] = nx_live_pd_pool_va[i];
				nx_live_pd_pa[i] = nx_live_pd_pool_pa[i];
				bzero((void *)nx_live_pd_slot_va[i], nx_live_pd_slot_stride);
			}
			pd_ok = true;
		} else {
			nx_live_pd_slot_alloc_bytes = pd_alloc;
			for (unsigned i = 0u; i < NX_LIVE_MAX_SLOTS; i++) {
				if (kmem_alloc_contig(kernel_map, &nx_live_pd_slot_va[i], pd_alloc, PAGE_MASK, 0, 0,
				    KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
					break;
				}
				nx_live_pd_pa[i] = kvtophys(nx_live_pd_slot_va[i]);
				nx_live_pd_slot_count = i + 1u;
			}
			pd_ok = (nx_live_pd_slot_count >= 2u);
			if (!pd_ok) {
				for (unsigned i = 0u; i < NX_LIVE_MAX_SLOTS; i++) {
					if (nx_live_pd_slot_va[i] != 0) {
						kmem_free(kernel_map, nx_live_pd_slot_va[i], pd_alloc);
						nx_live_pd_slot_va[i] = 0;
						nx_live_pd_pa[i] = 0;
					}
				}
				nx_live_pd_slot_alloc_bytes = 0;
				nx_live_pd_slot_count = 0u;
			}
		}
		if (pd_ok) {
			for (unsigned i = 0u; i < nx_live_pd_slot_count; i++) {
				if (nx_live_pd_pa[i] == 0 || (nx_live_pd_pa[i] & 0xffULL) != 0 ||
				    (nx_live_pd_pa[i] >> 40) != 0) {
					pd_ok = false;
					break;
				}
			}
		}
		if (pd_ok) {
			for (unsigned i = 0u; i < nx_live_pd_slot_count; i++) {
				s3_cache_civac(nx_live_pd_slot_va[i], nx_live_pd_slot_stride);
			}
			nx_live_pd_active = true;
		} else {
			say("live: %s RDI1 2PD DMA unavailable; continuing RDI0-only\n", sp->name);
		}
	}

	/* 2) Clocks & power domains for active CSIPHY + CSID-Lite 0 + VFE-Lite 0 */
	__atomic_store_n(&nx_live_hw_active, 1u, __ATOMIC_RELEASE);
	if (sp->sensor == 1u) {
		__atomic_store_n(&s3b2_hw_active, 1u, __ATOMIC_RELEASE);
	}
	if (!s3b_clocks_up_phy(&s3b_clk_ctx, sp->phy_idx)) {
		nx_live_err = 12u;
		goto fail;
	}
	nx_live_clks_ready = true;

	/* 3) Per-sensor factory power-up sequence */
	memset(&nx_live_p_rst, 0, sizeof(nx_live_p_rst));
	memset(&nx_live_p_mclk, 0, sizeof(nx_live_p_mclk));
	memset(&nx_live_p_oisvdd, 0, sizeof(nx_live_p_oisvdd));
	memset(&nx_live_p_vdig, 0, sizeof(nx_live_p_vdig));
	memset(&nx_live_p_vana, 0, sizeof(nx_live_p_vana));

	if (!s2_pin_save(&nx_live_p_rst, sp->gpio_rst) ||
	    !s2_pin_save(&nx_live_p_mclk, sp->gpio_mclk)) {
		nx_live_err = 13u;
		goto fail;
	}

	uint32_t mclk_ones = 0u;
	if (sp->sensor == 0u) {
		/* Rear Macro OV02F10 (strict zte_ov02f10_aston.bin): RST=0 -> ldom5 1.8V -> ldom6 2.8V -> RST=1 -> MCLK0 */
		s2_rst3_va = nx_live_p_rst.va;
		s2_rst3_orig_cfg = nx_live_p_rst.cfg;
		s2_pin_out(&nx_live_p_rst, false);
		__atomic_store_n(&s2_rst3_active, 1u, __ATOMIC_RELEASE);
		us(3000);
		nx_live_vio_on = hakios_rpmh_regulator("ldom5", 1800u, true, 0u);
		if (!nx_live_vio_on) {
			nx_live_err = 15u;
			goto fail;
		}
		us(3000);
		nx_live_vana_on = hakios_rpmh_regulator("ldom6", 2800u, true, 0u);
		if (!nx_live_vana_on) {
			nx_live_err = 14u;
			goto fail;
		}
		us(10000);
		s2_pin_out(&nx_live_p_rst, true);
		us(10000);
		nx_live_mclk_on = stage2_mclk_on(sp->mclk_idx, sp->mclk_rcg, sp->mclk_cbcr,
		    &nx_live_p_mclk, s3b_clk_ctx.use_24mhz, &s2_s3_mclk_ones);
		us(5000);
	} else if (sp->sensor == 1u) {
		s2_rst0_va = nx_live_p_rst.va;
		s2_rst0_orig_cfg = nx_live_p_rst.cfg;
		s2_pin_out(&nx_live_p_rst, false);
		__atomic_store_n(&s2_rst0_active, 1u, __ATOMIC_RELEASE);
		us(1000);

		if (nx_live_af_enable != 0u) {
			if (s2_pin_save(&nx_live_p_oisvdd, NX_S0_GPIO_OISVDD)) {
				s2_oisvdd_va = nx_live_p_oisvdd.va;
				s2_pin_out(&nx_live_p_oisvdd, true);
				nx_live_oisvdd_on = true;
				__atomic_store_n(&s2_oisvdd_active, 1u, __ATOMIC_RELEASE);
				us(2000);
				nx_live_vaf_on = hakios_rpmh_regulator("ldom7", 2960u, true, 7u);
				if (nx_live_vaf_on) {
					us(5000);
				} else {
					say("live: DW9784 ldom7 (2960 mV) not voted; continuing without VCM\n");
				}
			}
		}

		nx_live_vana_on = hakios_rpmh_regulator("ldom3", 2800u, true, 0u);
		if (!nx_live_vana_on) {
			nx_live_err = 14u;
			goto fail;
		}
		us(1000);
		nx_live_vio_on = hakios_rpmh_regulator("ldom5", 1800u, true, 0u);
		if (!nx_live_vio_on) {
			nx_live_err = 15u;
			goto fail;
		}
		us(1000);
		nx_live_vdig_on = hakios_rpmh_regulator("ldom1", 1104u, true, 7u);
		if (!nx_live_vdig_on) {
			nx_live_err = 16u;
			goto fail;
		}
		us(1000);
		nx_live_mclk_on = stage2_mclk_on(sp->mclk_idx, sp->mclk_rcg, sp->mclk_cbcr,
		    &nx_live_p_mclk, s3b_clk_ctx.use_24mhz, &s2_s0_mclk_ones);
		us(5000);
		s2_pin_out(&nx_live_p_rst, true);
		us(10000);
	} else if (sp->sensor == 2u) {
		/* Front OV16A1Q: GPIO5 VDIG4=1 -> GPIO4 VANA4=1 -> ldom5 1.8V -> RST GPIO7=1 (+5ms) -> MCLK4 (+2ms) */
		if (!s2_pin_save(&nx_live_p_vdig, NX_S1_GPIO_VDIG) ||
		    !s2_pin_save(&nx_live_p_vana, NX_S1_GPIO_VANA)) {
			nx_live_err = 13u;
			goto fail;
		}
		nx_q_rst1_va = nx_live_p_rst.va;
		nx_q_rst1_orig = nx_live_p_rst.cfg;
		nx_q_vdig1_va = nx_live_p_vdig.va;
		nx_q_vdig1_orig = nx_live_p_vdig.cfg;
		nx_q_vana1_va = nx_live_p_vana.va;
		nx_q_vana1_orig = nx_live_p_vana.cfg;

		s2_pin_out(&nx_live_p_rst, false);
		__atomic_store_n(&nx_q_rst1_act, 1u, __ATOMIC_RELEASE);
		us(1000);
		s2_pin_out(&nx_live_p_vdig, true);
		nx_live_vdig_on = true;
		__atomic_store_n(&nx_q_vdig1_act, 1u, __ATOMIC_RELEASE);
		us(1000);
		s2_pin_out(&nx_live_p_vana, true);
		nx_live_vana_on = true;
		__atomic_store_n(&nx_q_vana1_act, 1u, __ATOMIC_RELEASE);
		us(1000);
		nx_live_vio_on = hakios_rpmh_regulator("ldom5", 1800u, true, 0u);
		if (!nx_live_vio_on) {
			nx_live_err = 15u;
			goto fail;
		}
		us(1000);
		s2_pin_out(&nx_live_p_rst, true);
		us(5000);
		nx_live_mclk_on = stage2_mclk_on(sp->mclk_idx, sp->mclk_rcg, sp->mclk_cbcr,
		    &nx_live_p_mclk, s3b_clk_ctx.use_24mhz, &mclk_ones);
		us(2000);
	} else {
		/* Rear Ultra-Wide OV50D40: GPIO2 VANA1=1 -> ldom2 1.056V NPM -> ldom5 1.8V -> MCLK1 (+5ms) -> RST GPIO15=1 (+8ms) */
		if (!s2_pin_save(&nx_live_p_vana, NX_S2_GPIO_VANA)) {
			nx_live_err = 13u;
			goto fail;
		}
		nx_q_rst2_va = nx_live_p_rst.va;
		nx_q_rst2_orig = nx_live_p_rst.cfg;
		nx_q_vana2_va = nx_live_p_vana.va;
		nx_q_vana2_orig = nx_live_p_vana.cfg;

		s2_pin_out(&nx_live_p_rst, false);
		__atomic_store_n(&nx_q_rst2_act, 1u, __ATOMIC_RELEASE);
		us(1000);
		s2_pin_out(&nx_live_p_vana, true);
		nx_live_vana_on = true;
		__atomic_store_n(&nx_q_vana2_act, 1u, __ATOMIC_RELEASE);
		us(1000);
		nx_live_vdig_on = hakios_rpmh_regulator("ldom2", 1056u, true, 7u);
		if (!nx_live_vdig_on) {
			nx_live_err = 16u;
			goto fail;
		}
		us(1000);
		nx_live_vio_on = hakios_rpmh_regulator("ldom5", 1800u, true, 0u);
		if (!nx_live_vio_on) {
			nx_live_err = 15u;
			goto fail;
		}
		us(1000);
		nx_live_mclk_on = stage2_mclk_on(sp->mclk_idx, sp->mclk_rcg, sp->mclk_cbcr,
		    &nx_live_p_mclk, s3b_clk_ctx.use_24mhz, &mclk_ones);
		us(5000);
		s2_pin_out(&nx_live_p_rst, true);
		us(8000);
	}

	/* 4) Acquire CCI I2C bus, verify Chip ID, program sensor tables, hold LP-11 */
	memset(&nx_live_bus, 0, sizeof(nx_live_bus));
	nx_live_bus.name = sp->bus_name;
	nx_live_bus.sda = sp->gpio_sda;
	nx_live_bus.scl = sp->gpio_scl;
	uint32_t bus_idle = 0u;
	if (!s2_bus_take(&nx_live_bus, &bus_idle)) {
		nx_live_err = 17u;
		goto fail;
	}
	if (sp->sensor == 1u) {
		s2_s0_bus_idle = bus_idle;
	}

	uint16_t cid = 0u;
	uint32_t id_addr_bytes = (sp->sensor == 0u) ? 1u : 2u;
	uint32_t id_data_bytes = (sp->sensor == 0u) ? 1u : 2u;
	if (!s2_i2c_read(&nx_live_bus, sp->addr7, sp->id_reg, id_addr_bytes, &cid, id_data_bytes) ||
	    cid != sp->id_expected) {
		say("live: %s Chip ID mismatch: got=%#06x exp=%#06x\n",
		    sp->name, cid, sp->id_expected);
		nx_live_err = 18u;
		goto fail;
	}
	if (sp->sensor == 0u) {
		s2_s3_id = cid;
		s2_s3_ok = 1u;
		for (unsigned i = 0u; i < (sizeof(s3b_ov02f10_init) / sizeof(s3b_ov02f10_init[0])); i++) {
			if (!s2_i2c_write(&nx_live_bus, sp->addr7, s3b_ov02f10_init[i].reg, 1u, s3b_ov02f10_init[i].val)) {
				say("live: ov02f10_init write failed at idx=%u\n", i);
				nx_live_err = 19u;
				goto fail;
			}
			if (s3b_ov02f10_init[i].delay_us > 0u) {
				us(s3b_ov02f10_init[i].delay_us);
			}
		}
		/* Mode 0 (0xfb=0x01) + ensure test pattern off (P1 0x0d=0x44, latch 0xfe=2) */
		if (!s2_i2c_write(&nx_live_bus, sp->addr7, 0xfbu, 1u, 0x01u) ||
		    !s2_i2c_write(&nx_live_bus, sp->addr7, 0xfdu, 1u, 0x01u) ||
		    !s2_i2c_write(&nx_live_bus, sp->addr7, 0x0du, 1u, 0x44u) ||
		    !s2_i2c_write(&nx_live_bus, sp->addr7, 0xfeu, 1u, 0x02u) ||
		    !s2_i2c_write(&nx_live_bus, sp->addr7, 0xfdu, 1u, 0x00u)) {
			nx_live_err = 20u;
			goto fail;
		}
	} else if (sp->sensor == 1u) {
		s2_s0_id = cid;
		s2_s0_ok = 1u;
		if (!nx_live_write_reg16_table(&nx_live_bus, sp->addr7,
		    (const struct nx_cam_reg16 *)(const void *)s3b2_ov50e40_init,
		    (unsigned)(sizeof(s3b2_ov50e40_init) / sizeof(s3b2_ov50e40_init[0])), "ov50e40_init")) {
			nx_live_err = 19u;
			goto fail;
		}
		if (sp->tbl_id == 8u) {
			if (!nx_live_write_reg16_table(&nx_live_bus, sp->addr7,
			    (const struct nx_cam_reg16 *)(const void *)s3b2_ov50e40_mode8,
			    (unsigned)(sizeof(s3b2_ov50e40_mode8) / sizeof(s3b2_ov50e40_mode8[0])), "ov50e40_mode8")) {
				nx_live_err = 20u;
				goto fail;
			}
		} else if (sp->tbl_id == 7u) {
			if (!nx_live_write_reg16_table(&nx_live_bus, sp->addr7,
			    nx_ov50e40_mode7, (unsigned)(sizeof(nx_ov50e40_mode7) / sizeof(nx_ov50e40_mode7[0])),
			    "ov50e40_mode7")) {
				nx_live_err = 20u;
				goto fail;
			}
		} else if (sp->tbl_id == 4u) {
			if (!nx_live_write_reg16_table(&nx_live_bus, sp->addr7,
			    nx_ov50e40_mode4, (unsigned)(sizeof(nx_ov50e40_mode4) / sizeof(nx_ov50e40_mode4[0])),
			    "ov50e40_mode4")) {
				nx_live_err = 20u;
				goto fail;
			}
		} else if (sp->tbl_id == 2u) {
			if (!nx_live_write_reg16_table(&nx_live_bus, sp->addr7,
			    nx_ov50e40_mode2, (unsigned)(sizeof(nx_ov50e40_mode2) / sizeof(nx_ov50e40_mode2[0])),
			    "ov50e40_mode2")) {
				nx_live_err = 20u;
				goto fail;
			}
		} else if (sp->tbl_id == 0u) {
			if (!nx_live_write_reg16_table(&nx_live_bus, sp->addr7,
			    nx_ov50e40_mode0, (unsigned)(sizeof(nx_ov50e40_mode0) / sizeof(nx_ov50e40_mode0[0])),
			    "ov50e40_mode0")) {
				nx_live_err = 20u;
				goto fail;
			}
		} else if (sp->tbl_id == 3u) {
			if (!nx_live_write_reg16_table(&nx_live_bus, sp->addr7,
			    nx_ov50e40_mode3, (unsigned)(sizeof(nx_ov50e40_mode3) / sizeof(nx_ov50e40_mode3[0])),
			    "ov50e40_mode3")) {
				nx_live_err = 20u;
				goto fail;
			}
		} else {
			if (!nx_live_write_reg16_table(&nx_live_bus, sp->addr7,
			    nx_ov50e40_mode1, (unsigned)(sizeof(nx_ov50e40_mode1) / sizeof(nx_ov50e40_mode1[0])),
			    "ov50e40_mode1")) {
				nx_live_err = 20u;
				goto fail;
			}
		}
		if (!s3b2_ov50e40_set_pattern(&nx_live_bus, 0x5081u, 0x00u)) {
			nx_live_err = 21u;
			goto fail;
		}
	} else if (sp->sensor == 2u) {
		/* Self-contained mode1[650] starts with 0x0103=0x01 soft reset (skips redundant init[554]) */
		if (!nx_live_write_reg16_table(&nx_live_bus, sp->addr7,
		    nx_ov16a1q_mode1, (unsigned)(sizeof(nx_ov16a1q_mode1) / sizeof(nx_ov16a1q_mode1[0])),
		    "ov16a1q_mode1")) {
			nx_live_err = 20u;
			goto fail;
		}
		nx_live_eeprom_probe_secondary_locked(2u);
	} else {
		const struct nx_cam_reg16 *uw_tbl = (sp->tbl_id == 2u) ? nx_ov50d40_mode2 :
		    ((sp->tbl_id == 1u) ? nx_ov50d40_mode1 : nx_ov50d40_mode0);
		unsigned uw_cnt = (sp->tbl_id == 2u) ?
		    (unsigned)(sizeof(nx_ov50d40_mode2) / sizeof(nx_ov50d40_mode2[0])) :
		    ((sp->tbl_id == 1u) ?
		    (unsigned)(sizeof(nx_ov50d40_mode1) / sizeof(nx_ov50d40_mode1[0])) :
		    (unsigned)(sizeof(nx_ov50d40_mode0) / sizeof(nx_ov50d40_mode0[0])));
		const char *uw_tag = (sp->tbl_id == 2u) ? "ov50d40_mode2" :
		    ((sp->tbl_id == 1u) ? "ov50d40_mode1" : "ov50d40_mode0");
		if (!nx_live_write_reg16_table(&nx_live_bus, sp->addr7,
		    nx_ov50d40_init, (unsigned)(sizeof(nx_ov50d40_init) / sizeof(nx_ov50d40_init[0])),
		    "ov50d40_init") ||
		    !nx_live_write_reg16_table(&nx_live_bus, sp->addr7, uw_tbl, uw_cnt, uw_tag)) {
			nx_live_err = 20u;
			goto fail;
		}
		nx_live_eeprom_probe_secondary_locked(3u);
	}

	if (!nx_live_sensor_apply_exp(sp, &nx_live_bus, init_vts, init_exp, init_gain, false) ||
	    !nx_live_sensor_stream(sp, &nx_live_bus, false)) {
		nx_live_err = 21u;
		goto fail;
	}
	nx_exp_pipe_reset(&nx_live_exp_pipe, sp->exp_frame_delay, init_vts, init_exp, init_gain);
	nx_live_written_vts = init_vts;
	nx_live_written_exp = init_exp;
	nx_live_written_gain = init_gain;

	/* Initialize DW9784 VCM+OIS on Rear Wide (graceful NO_FOCUS fallback on NACK) */
	if (sp->sensor == 1u) {
		nx_live_vcm_init_locked();
		if (nx_live_vcm_ok && want_focus) {
			if (nx_live_vcm_walk_locked(init_focus)) {
				nx_live_active_focus = nx_live_staged_focus = nx_live_vcm_pos;
			}
		}
	} else {
		nx_live_vcm_ok = false;
		nx_live_active_focus = REDWOOD_CAMERA_NO_FOCUS;
		nx_live_staged_focus = REDWOOD_CAMERA_NO_FOCUS;
		nx_live_staged_focus_valid = false;
	}

	/* 5) SMMU SID=0x1c00 bypass + CSID-Lite 0 / VFE-Lite 0 MMIO */
	if (!s3_smmu_bypass_up(&nx_live_smmu_existed, &nx_live_pre_sgfsr)) {
		nx_live_err = 22u;
		goto fail;
	}
	nx_live_smmu_ready = true;

	if (s3_csid_va == 0) {
		s3_csid_va = ml_io_map(S3_CSID_LITE0_PHYS, S3_CSID_LITE0_SIZE);
	}
	if (s3_vfe_va == 0) {
		s3_vfe_va = ml_io_map(S3_VFE_LITE0_PHYS, S3_VFE_LITE0_SIZE);
	}
	if (s3_csid_va == 0 || s3_vfe_va == 0) {
		nx_live_err = 23u;
		goto fail;
	}
	s3a_csidver = rd(s3_csid_va + S3_CSID_HW_VERSION);
	s3a_vfever = rd(s3_vfe_va + S3_VFE_HW_VERSION);

	/* 6) Bring up active CSIPHY while sensor sits in LP-11 */
	if (!nx_live_csiphy_up(sp, settle_cnt)) {
		nx_live_err = 24u;
		goto fail;
	}

	/* 7-8) Reset CSID-Lite 0 + arm VFE-Lite 0 WM0 AFTER CSIPHY is stable */
	uint32_t init_fifo = 0u;
	if (!nx_live_isp_arm_locked(sp, nx_live_pa[0], &init_fifo)) {
		say("live: %s CSID-Lite 0 reset TIMEOUT\n", sp->name);
		nx_live_err = 25u;
		goto fail;
	}

	/* 9) Start sensor MIPI stream */
	if (!nx_live_sensor_stream(sp, &nx_live_bus, true)) {
		nx_live_err = 26u;
		goto fail;
	}
	nx_live_sensor_streaming = true;
	nx_live_ready_slot = 0u;
	nx_live_frame_ready = false;
	nx_live_streaming = true;
	nx_live_arm_watchdog_locked();
	say("live: %s (sensor=%u) started (%ux%u bayer=%u phy=%u settle=%u vts=%u exp=%u gain=%#x af=%u pd=%u init_fifo=%u slots=%u/%u pa=%#llx/%#llx/%#llx)\n",
	    sp->name, sp->sensor, sp->width, sp->height, sp->bayer, sp->phy_idx, settle_cnt,
	    init_vts, init_exp, init_gain, nx_live_vcm_ok ? 1u : 0u, nx_live_pd_active ? 1u : 0u, init_fifo,
	    nx_live_slot_count, nx_live_pd_active ? nx_live_pd_slot_count : 0u,
	    (unsigned long long)nx_live_pa[0], (unsigned long long)nx_live_pa[1],
	    (unsigned long long)nx_live_pa[2]);
	return 0;

fail:
	nx_live_stop_locked("start-fail");
	return err;
}

/*
 * Pure-integer VBI timing solver for all sensor modes (incl. OV50E40 mode 2 4096x3072@60.00fps + 2PD
 * where active readout is 16.367 ms and VBI is only 298 us = 56 lines * 5.328 us).
 * Guarantees EOF drain wait & SOF-fallback readout padding NEVER cross the next frame's SOF
 * (preventing cross-SOF FIFO double-push -> fifo=1 EIO) and caps synchronous VCM I2C steps during
 * short VBI (<1 ms) so 60fps streaming never misses BUF_DONE.
 */
static void
nx_live_compute_vbi_timing(uint32_t cur_vts, uint32_t height, uint32_t line_ns, uint32_t fps_milli,
    uint32_t sp_vbi_vcm_steps, uint32_t *vbi_us_out, uint32_t *eof_wait_us_out, uint32_t *eof_step_us_out,
    uint32_t *readout_us_out, uint32_t *poll_us_out, uint32_t *vcm_budget_out)
{
	uint32_t vbi_lines = (cur_vts > height) ? (cur_vts - height) : 0u;
	uint32_t vbi_us = (uint32_t)(((uint64_t)vbi_lines * (uint64_t)line_ns) / 1000ULL);
	uint32_t eof_wait_us = vbi_us / 2u;
	if (eof_wait_us < 50u) {
		eof_wait_us = 50u;
	}
	if (eof_wait_us > 3000u) {
		eof_wait_us = 3000u;
	}
	uint32_t eof_step_us = (eof_wait_us < 400u) ? 25u : 100u;
	uint32_t readout_pad_us = vbi_us / 3u;
	if (readout_pad_us < 40u) {
		readout_pad_us = 40u;
	}
	if (readout_pad_us > 1000u) {
		readout_pad_us = 1000u;
	}
	uint32_t readout_us = (uint32_t)(((uint64_t)height * (uint64_t)line_ns) / 1000ULL) + readout_pad_us;
	if (readout_us < 2500u) {
		readout_us = 2500u;
	}
	uint32_t max_readout_us = (height > 4096u) ? 55000u : 25000u;
	if (readout_us > max_readout_us) {
		readout_us = max_readout_us;
	}
	uint32_t poll_us = (vbi_us < 800u || fps_milli >= 200000u) ? 50u :
	    (fps_milli >= 100000u ? 80u : (fps_milli >= 60000u ? 150u : 500u));
	uint32_t vcm_budget = (vbi_us < 1000u) ? 1u :
	    (sp_vbi_vcm_steps ? sp_vbi_vcm_steps : NX_DW9784_MAX_VBI_STEPS);

	if (vbi_us_out != NULL) *vbi_us_out = vbi_us;
	if (eof_wait_us_out != NULL) *eof_wait_us_out = eof_wait_us;
	if (eof_step_us_out != NULL) *eof_step_us_out = eof_step_us;
	if (readout_us_out != NULL) *readout_us_out = readout_us;
	if (poll_us_out != NULL) *poll_us_out = poll_us;
	if (vcm_budget_out != NULL) *vcm_budget_out = vcm_budget;
}

/*
 * Stock com.zte.sensor.ov50e40_aston.so FLL anti-tearing & even-line exposure guard for dynamic
 * 60fps (vts=3128) <-> 30fps (vts=6250) transitions:
 *   - Even-aligns exposure >= 4 lines.
 *   - Ensures programmed VTS stays >= max(written_exp, req_exp) + 4 lines so dropping VTS from
 *     30fps back to 60fps never truncates the still-integrating previous frame; returns the target
 *     VTS in *defer_vts_out so the caller automatically finishes stepping down on the very next frame.
 */
static void
nx_live_guard_ov50e40_exp_vts(uint32_t written_exp, uint32_t fll_max,
    uint32_t *req_vts_io, uint32_t *req_exp_io, uint32_t *defer_vts_out)
{
	uint32_t exp = (*req_exp_io) & ~1u;
	if (exp < 4u) {
		exp = 4u;
	}
	uint32_t vts = (*req_vts_io) & ~1u;
	uint32_t max_exp = (written_exp > exp) ? written_exp : exp;
	uint32_t min_vts = (max_exp + 5u) & ~1u;
	if (min_vts > fll_max) {
		min_vts = fll_max & ~1u;
	}
	uint32_t defer = 0u;
	if (vts < min_vts) {
		defer = vts;
		vts = min_vts;
	}
	*req_exp_io = exp;
	*req_vts_io = vts;
	if (defer_vts_out != NULL) {
		*defer_vts_out = defer;
	}
}

/*
 * Mode-aware OV50E40 FLL/exposure guard (preserves 5-arg nx_live_guard_ov50e40_exp_vts ABI):
 *   - Mode 0 (tbl_id == 0, 50MP QBC Remosaic 2x ISZ): 4-line aligned exposure >= 8 lines and
 *     respects margin (16 lines) per Stock com.zte.sensor.ov50e40_aston.so CalculateExposure.
 *   - All binned modes (tbl_id != 0): delegates directly to nx_live_guard_ov50e40_exp_vts().
 */
static void
nx_live_guard_ov50e40_exp_vts_mode(uint32_t written_exp, uint32_t fll_max, uint32_t tbl_id,
    uint32_t margin, uint32_t *req_vts_io, uint32_t *req_exp_io, uint32_t *defer_vts_out)
{
	if (tbl_id != 0u) {
		nx_live_guard_ov50e40_exp_vts(written_exp, fll_max, req_vts_io, req_exp_io, defer_vts_out);
		return;
	}
	uint32_t exp = (*req_exp_io) & ~3u;
	if (exp < 8u) {
		exp = 8u;
	}
	uint32_t vts = (*req_vts_io) & ~1u;
	uint32_t max_exp = (written_exp > exp) ? written_exp : exp;
	uint32_t m = (margin >= 4u) ? margin : 16u;
	uint32_t min_vts = (max_exp + m + 1u) & ~1u;
	if (min_vts > fll_max) {
		min_vts = fll_max & ~1u;
	}
	uint32_t defer = 0u;
	if (vts < min_vts) {
		defer = vts;
		vts = min_vts;
	}
	*req_exp_io = exp;
	*req_vts_io = vts;
	if (defer_vts_out != NULL) {
		*defer_vts_out = defer;
	}
}

static void
nx_live_capture_one_locked(void)
{
	const struct nx_live_sensor_spec *sp = nx_live_spec_for(nx_live_active_sensor);
	uint64_t prev_seq = nx_live_seq;

	memset(&nx_live_cap, 0, sizeof(nx_live_cap));
	nx_live_cap.state = REDWOOD_CAM_CAPTURE_RUNNING;
	nx_live_cap.width = sp->width;
	nx_live_cap.height = sp->height;
	nx_live_cap.stride = sp->stride;
	nx_live_cap.bytes = sp->frame_bytes;
	nx_live_cap.sequence = prev_seq;

	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u ||
	    __atomic_load_n(&nx_live_stop_req, __ATOMIC_ACQUIRE) != 0u) {
		nx_live_cap.state = REDWOOD_CAM_CAPTURE_FAILED;
		nx_live_cap.error = EINTR;
		return;
	}

	if (!nx_live_streaming) {
		int rc = nx_live_start_locked();
		if (rc != 0) {
			nx_live_cap.state = REDWOOD_CAM_CAPTURE_FAILED;
			nx_live_cap.error = (uint32_t)rc;
			return;
		}
		/* Honor any runtime hw.nx789j_cam_ois sysctl or REDWOOD_CAMERA_OIS_MODE queued before frame 1 */
		bool have_ois0 = false, have_ois_sys0 = false;
		uint32_t req_ois0 = REDWOOD_CAM_OIS_STILL, sys_ois0 = 1u;
		lck_mtx_lock(&nx_live_exp_lock);
		if (nx_live_ois_sysctl_pending) {
			sys_ois0 = nx_live_ois_sysctl_val;
			nx_live_ois_sysctl_pending = false;
			have_ois_sys0 = true;
		}
		if (nx_live_req_ois_pending) {
			req_ois0 = nx_live_req_ois_mode;
			nx_live_req_ois_pending = false;
			have_ois0 = true;
		}
		lck_mtx_unlock(&nx_live_exp_lock);
		if (have_ois_sys0 && sp->sensor == 1u) {
			nx_ois_fsm_set_enable(&nx_live_ois_fsm, sys_ois0);
			(void)nx_live_vcm_apply_ois_mode_locked(
			    sys_ois0 ? nx_live_ois_fsm.desired_abi : REDWOOD_CAM_OIS_CENTER);
		}
		if (have_ois0 && sp->sensor == 1u) {
			(void)nx_live_vcm_apply_ois_mode_locked(req_ois0);
		}
	} else {
		/* Any previous held frame is being replaced by this capture: release it & pre-arm WM0/WM1
		 * BEFORE spending ~0.5-1.5ms on I2C so hardware always has a pending address for next SOF. */
		nx_slot_q_release_held(&nx_live_q);
		nx_live_prearm_rdi0_locked();
		if (nx_live_pd_active) {
			nx_live_prearm_pd_locked();
		}

		/* Apply queued AE, VCM focus, and DW9784 OIS mode/sysctl updates inside VBI */
		bool have_req = false, have_focus = false, have_ois = false, have_ois_sys = false;
		uint32_t req_vts = 0u, req_exp = 0u, req_gain = 0u, req_focus = 0u;
		uint32_t req_ois = REDWOOD_CAM_OIS_STILL, sys_ois = 1u;

		lck_mtx_lock(&nx_live_exp_lock);
		if (nx_live_req_pending) {
			req_vts = nx_live_req_vts;
			req_exp = nx_live_req_exp;
			req_gain = nx_live_req_gain;
			nx_live_req_pending = false;
			have_req = true;
		}
		if (nx_live_req_focus_pending) {
			req_focus = nx_live_req_focus;
			nx_live_req_focus_pending = false;
			have_focus = true;
		}
		if (nx_live_ois_sysctl_pending) {
			sys_ois = nx_live_ois_sysctl_val;
			nx_live_ois_sysctl_pending = false;
			have_ois_sys = true;
		}
		if (nx_live_req_ois_pending) {
			req_ois = nx_live_req_ois_mode;
			nx_live_req_ois_pending = false;
			have_ois = true;
		}
		lck_mtx_unlock(&nx_live_exp_lock);

		bool exp_written_vbi = false;
		if (have_req &&
		    (req_vts != nx_live_written_vts || req_exp != nx_live_written_exp ||
		     req_gain != nx_live_written_gain)) {
			uint32_t defer_vts = 0u;
			if (sp->sensor == 1u) {
				nx_live_guard_ov50e40_exp_vts_mode(nx_live_written_exp, sp->fll_max,
				    sp->tbl_id, sp->margin, &req_vts, &req_exp, &defer_vts);
			}
			if (!nx_live_sensor_apply_exp(sp, &nx_live_bus, req_vts, req_exp, req_gain, true)) {
				say("live: %s group-hold exposure I2C FAILED (vts=%u exp=%u gain=%#x)\n",
				    sp->name, req_vts, req_exp, req_gain);
				nx_live_err = 30u;
				nx_live_stop_locked("exp-i2c-fail");
				nx_live_cap.state = REDWOOD_CAM_CAPTURE_FAILED;
				nx_live_cap.error = EIO;
				return;
			}
			nx_live_written_vts = req_vts;
			nx_live_written_exp = req_exp;
			nx_live_written_gain = req_gain;
			exp_written_vbi = true;
			nx_exp_pipe_stage(&nx_live_exp_pipe, req_vts, req_exp, req_gain);
			if (defer_vts != 0u && defer_vts != req_vts) {
				lck_mtx_lock(&nx_live_exp_lock);
				if (!nx_live_req_pending) {
					nx_live_req_vts = defer_vts;
					nx_live_req_exp = req_exp;
					nx_live_req_gain = req_gain;
					nx_live_req_pending = true;
				}
				lck_mtx_unlock(&nx_live_exp_lock);
			}
		}
		uint32_t cur_vts_vbi = nx_live_exp_pipe.active.vts ? nx_live_exp_pipe.active.vts : sp->init_vts;
		uint32_t active_h_vbi = sp->sensor_height ? sp->sensor_height : sp->height;
		uint32_t vbi_us_cur = 0u;
		uint32_t vbi_budget = sp->vbi_vcm_steps ? sp->vbi_vcm_steps : NX_DW9784_MAX_VBI_STEPS;
		nx_live_compute_vbi_timing(cur_vts_vbi, active_h_vbi, sp->line_ns, sp->fps_milli,
		    sp->vbi_vcm_steps, &vbi_us_cur, NULL, NULL, NULL, NULL, &vbi_budget);

		bool ois_applied_vbi = false;
		if (have_ois_sys && sp->sensor == 1u) {
			nx_ois_fsm_set_enable(&nx_live_ois_fsm, sys_ois);
			(void)nx_live_vcm_apply_ois_mode_locked(
			    sys_ois ? nx_live_ois_fsm.desired_abi : REDWOOD_CAM_OIS_CENTER);
			ois_applied_vbi = true;
		}
		if (have_ois && sp->sensor == 1u) {
			if (nx_ois_fsm_should_defer_runtime_switch(&nx_live_ois_fsm, req_ois, nx_live_session_frames)) {
				/* Re-queue deferred STILL<->MOVIE transition for next settled VBI frame */
				lck_mtx_lock(&nx_live_exp_lock);
				if (!nx_live_req_ois_pending) {
					nx_live_req_ois_mode = req_ois;
					nx_live_req_ois_pending = true;
				}
				lck_mtx_unlock(&nx_live_exp_lock);
			} else {
				(void)nx_live_vcm_apply_ois_mode_locked(req_ois);
				ois_applied_vbi = true;
			}
		}
		if (sp->sensor == 1u && nx_live_vcm_ok && !ois_applied_vbi && !have_ois && !have_ois_sys) {
			const bool burst_i2c_busy = exp_written_vbi || (have_focus && req_focus != nx_live_vcm_pos);
			nx_live_ois_wdog_service_locked(vbi_us_cur, burst_i2c_busy);
		}
		if (have_focus && nx_live_vcm_ok && req_focus != nx_live_vcm_pos) {
			uint32_t eff_vbi_budget = nx_ois_fsm_short_vbi_focus_budget(
			    ois_applied_vbi, vbi_us_cur, vbi_budget);
			if (eff_vbi_budget == 0u) {
				/* Defer VCM walk to next frame when OIS switch already used short HFR VBI */
				lck_mtx_lock(&nx_live_exp_lock);
				if (!nx_live_req_focus_pending) {
					nx_live_req_focus = req_focus;
					nx_live_req_focus_pending = true;
				}
				lck_mtx_unlock(&nx_live_exp_lock);
			} else if (nx_live_vcm_walk_budget_locked(req_focus, eff_vbi_budget)) {
				nx_live_staged_focus = nx_live_vcm_pos;
				nx_live_staged_focus_valid = true;
				if (nx_live_vcm_pos != req_focus) {
					lck_mtx_lock(&nx_live_exp_lock);
					if (!nx_live_req_focus_pending) {
						nx_live_req_focus = req_focus;
						nx_live_req_focus_pending = true;
					}
					lck_mtx_unlock(&nx_live_exp_lock);
				}
			} else {
				say("live: DW9784 focus move to %u failed (video kept alive)\n", req_focus);
			}
		}
	}

	uint32_t sof = 0u, last_rearm_sof = 0u, rearm_cnt = 0u;
	uint32_t acc_top = 0u, acc_rx = 0u, acc_rdi = 0u;
	uint32_t soft_rec_cnt = 0u;
	uint32_t cur_vts = nx_live_exp_pipe.active.vts ? nx_live_exp_pipe.active.vts : sp->init_vts;
	uint32_t timeout_vts = nx_exp_pipe_max_vts(&nx_live_exp_pipe, nx_live_written_vts, sp->init_vts);
	uint32_t active_h = sp->sensor_height ? sp->sensor_height : sp->height;
	uint32_t eof_wait_us = 0u, eof_step_us = 100u, readout_us = 0u, poll_us = 500u;
	nx_live_compute_vbi_timing(cur_vts, active_h, sp->line_ns, sp->fps_milli, sp->vbi_vcm_steps,
	    NULL, &eof_wait_us, &eof_step_us, &readout_us, &poll_us, NULL);
	uint64_t deadline = 0;
	int err = ETIMEDOUT;
	uint32_t frame_ms = (uint32_t)(((uint64_t)timeout_vts * (uint64_t)sp->line_ns) / 1000000ULL);
	uint32_t cap_timeout_ms = frame_ms * 2u + 500u;
	if (cap_timeout_ms < 1200u) {
		cap_timeout_ms = 1200u;
	}
	if (cap_timeout_ms > 4000u) {
		cap_timeout_ms = 4000u;
	}
	if (cap_timeout_ms > 1200u) {
		nx_live_arm_watchdog_locked();
	}

	clock_interval_to_deadline(cap_timeout_ms, NSEC_PER_MSEC, &deadline);
	while (mach_absolute_time() < deadline) {
		if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u ||
		    __atomic_load_n(&nx_live_stop_req, __ATOMIC_ACQUIRE) != 0u) {
			err = EINTR;
			break;
		}
		uint32_t buf_irq = rd(s3_csid_va + S3_CSID_BUF_DONE_IRQ_STATUS);
		uint32_t top_irq = rd(s3_csid_va + S3_CSID_TOP_IRQ_STATUS);
		uint32_t rdi_irq = rd(s3_csid_va + S3_CSID_RDI0_IRQ_STATUS);
		uint32_t rdi1_irq = nx_live_pd_active ? rd(s3_csid_va + S3_CSID_RDI1_IRQ_STATUS) : 0u;
		uint32_t rx_irq = rd(s3_csid_va + S3_CSID_CSI2_RX_IRQ_STATUS);

		if (buf_irq == UINT32_MAX || top_irq == UINT32_MAX) {
			err = EIO;
			break;
		}
		acc_top |= top_irq;
		acc_rx |= rx_irq;
		if (rdi_irq != 0u) {
			acc_rdi |= rdi_irq;
			if ((rdi_irq & S3_CSID_RDI0_IRQ_SOF) != 0u) {
				sof++;
			}
		}

		if ((buf_irq & S3_CSID_BUF_DONE_RDI0) != 0u) {
			uint64_t done_time = mach_absolute_time();
			uint32_t consumed = rd(s3_vfe_va + S3_VFE_BUS_WM0_CONSUMED_ADDR);
			uint32_t fifo = rd(s3_vfe_va + S3_VFE_BUS_WM0_FIFO_COUNT);
			uint32_t wm_cfg = rd(s3_vfe_va + S3_VFE_BUS_WM0_CFG);

			/* Clear ONLY RDI0 BUF_DONE bit so any concurrent RDI1 2PD completion is preserved */
			wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_CLEAR, S3_CSID_BUF_DONE_RDI0);
			if (top_irq != 0u) {
				wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, top_irq);
			}
			if (rdi_irq != 0u) {
				wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, rdi_irq);
			}
			if (rx_irq != 0u) {
				wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, rx_irq);
			}
			wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);

			uint32_t sgfsr = (s3_smmu_va != 0) ? rd(s3_smmu_va + S3_SMMU_SGFSR) : 0u;
			uint32_t synr1 = (s3_smmu_va != 0) ? rd(s3_smmu_va + S3_SMMU_SGFSYNR1) : 0u;
			bool smmu_bad = (sgfsr != 0u && sgfsr != nx_live_pre_sgfsr &&
			    (synr1 & 0x7fffu) == S3_CAM_IFE_SID);

			struct nx_slot_done_res done_res;
			nx_slot_q_on_buf_done(&nx_live_q, consumed, fifo, smmu_bad, &done_res);
			uint32_t finished = done_res.ok ? (uint32_t)done_res.fin_slot : 0u;

			nx_live_cap.buf_done = buf_irq;
			nx_live_cap.top_irq = acc_top;
			nx_live_cap.rx_irq = acc_rx;
			nx_live_cap.path_irq = acc_rdi;
			nx_live_cap.consumed_addr = consumed;
			nx_live_cap.fifo_count = fifo;
			nx_live_cap.reset_status = nx_live_reset_status;
			nx_live_cap.wm_cfg = wm_cfg;
			nx_live_cap.dma_address = nx_live_pa[finished];
			nx_live_cap.flags = REDWOOD_CAM_CAPTURE_BUF_DONE;

			if (!done_res.ok) {
				say("live: %s frame error (consumed=%#x fifo=%u err=%u slots=%u pa0=%#x pa1=%#x pa2=%#x sgfsr=%#x synr1=%#x)\n",
				    sp->name, consumed, fifo, done_res.err_code, nx_live_q.num_slots,
				    nx_live_q.pa_hi[0], nx_live_q.pa_hi[1], nx_live_q.pa_hi[2], sgfsr, synr1);
				nx_live_err = done_res.err_code;
				err = EIO;
				break;
			}
			nx_live_cap.flags |= REDWOOD_CAM_CAPTURE_ADDR_MATCH;

			/* If next SOF already popped queued_slot (fifo==0), arm the disjoint 3rd slot immediately;
			 * otherwise queued_slot is already waiting in WM0 FIFO (fifo==1) for 0-us SOF handoff. */
			if (done_res.arm_slot >= 0) {
				nx_live_arm_slot(nx_live_pa[done_res.arm_slot]);
			}

			vm_offset_t fin_va = nx_live_slot_va[finished];
			s3_cache_civac(fin_va, sp->frame_bytes);

			nx_live_seq++;
			nx_live_total_frames++;
			nx_live_session_frames++;
			if (sp->sensor < 4u) {
				nx_live_sensor_frames[sp->sensor]++;
			}
			/* Service concurrent or freshly-finished RDI1 2PD frame paired with this RDI0 seq */
			if (nx_live_pd_active) {
				uint32_t buf_pd = buf_irq | rd(s3_csid_va + S3_CSID_BUF_DONE_IRQ_STATUS);
				uint32_t r1_pd = rdi1_irq | rd(s3_csid_va + S3_CSID_RDI1_IRQ_STATUS);
				nx_live_pd_service_locked(sp, buf_pd, r1_pd, nx_live_seq);
				nx_live_prearm_pd_locked();
			}
			nx_live_cap.state = REDWOOD_CAM_CAPTURE_STREAMING;
			nx_live_cap.error = 0u;
			nx_live_cap.sequence = nx_live_seq;
			nx_live_cap.time = done_time;
			uint32_t frame_focus = nx_live_vcm_ok ? nx_live_active_focus : REDWOOD_CAMERA_NO_FOCUS;
			nx_live_fill_hdr(sp, &nx_live_hdr, nx_live_seq, done_time,
			    nx_live_exp_pipe.active.vts, nx_live_exp_pipe.active.exp,
			    nx_live_exp_pipe.active.gain, frame_focus);

			/* Advance per-sensor N+delay exposure shadow pipeline (2F for OV 0x3208=0xA0, 1F for OV02F10)
			 * and 1-frame DW9784 VCM focus shadow for the next frame. */
			(void)nx_exp_pipe_advance(&nx_live_exp_pipe);
			if (nx_live_staged_focus_valid) {
				nx_live_active_focus = nx_live_staged_focus;
				nx_live_staged_focus_valid = false;
			}

			nx_live_ready_slot = finished;
			nx_live_frame_ready = true;
			nx_live_arm_watchdog_locked();
			if (nx_live_session_frames == 1u) {
				say("live: %s first frame ready (seq=%llu %ux%u pa=%#llx consumed=%#x fifo=%u slots=%u exp=%u gain=%#x vts=%u focus=%#x)\n",
				    sp->name, (unsigned long long)nx_live_seq, sp->width, sp->height,
				    (unsigned long long)nx_live_pa[finished], consumed, fifo, nx_live_q.num_slots,
				    nx_live_hdr.exposure_lines, nx_live_hdr.gain, nx_live_hdr.frame_lines,
				    nx_live_hdr.focus);
			}
			return;
		}
		/* Pre-arm WM0/WM1 as soon as SOF pops the pending slot into active DMA (16.37 ms window!) */
		nx_live_prearm_rdi0_locked();
		if (nx_live_pd_active) {
			if ((buf_irq & S3_CSID_BUF_DONE_RDI1) != 0u || rdi1_irq != 0u) {
				nx_live_pd_service_locked(sp, buf_irq, rdi1_irq, prev_seq + 1u);
			}
			nx_live_prearm_pd_locked();
		}
		if (rdi_irq != 0u || rx_irq != 0u || top_irq != 0u) {
			if (top_irq != 0u) {
				wr(s3_csid_va + S3_CSID_TOP_IRQ_CLEAR, top_irq);
			}
			if (rdi_irq != 0u) {
				wr(s3_csid_va + S3_CSID_RDI0_IRQ_CLEAR, rdi_irq);
			}
			if (rx_irq != 0u) {
				wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_CLEAR, rx_irq);
			}
			wr(s3_csid_va + S3_CSID_IRQ_CMD, 1u);

			if ((rdi_irq & S3_CSID_RDI0_IRQ_OVERFLOW_REC) != 0u && soft_rec_cnt < 3u) {
				s3_spin_us(300u);
				if ((rd(s3_csid_va + S3_CSID_BUF_DONE_IRQ_STATUS) & S3_CSID_BUF_DONE_RDI0) != 0u) {
					continue;
				}
				soft_rec_cnt++;
				if (nx_live_soft_recover_locked(sp, readout_us)) {
					sof = 0u;
					last_rearm_sof = 0u;
					rearm_cnt = 0u;
					continue;
				}
			}

			/* Only intervene if >= 3 consecutive SOFs pass without BUF_DONE (genuinely stuck RUP
			 * latch): NEVER double-push active_slot when fifo >= 1; strobe RUP|AUP only. */
			if (rearm_cnt < 4u && sof >= 2u && (sof - last_rearm_sof) >= 3u &&
			    (rdi_irq & S3_CSID_RDI0_IRQ_EOF) != 0u) {
				bool buf_done_late = false;
				bool sof_crossed = false;
				unsigned wait_steps = eof_wait_us / eof_step_us;
				for (unsigned w = 0u; w < wait_steps; w++) {
					s3_spin_us(eof_step_us);
					if ((rd(s3_csid_va + S3_CSID_BUF_DONE_IRQ_STATUS) &
					    S3_CSID_BUF_DONE_RDI0) != 0u) {
						buf_done_late = true;
						break;
					}
					if ((rd(s3_csid_va + S3_CSID_RDI0_IRQ_STATUS) &
					    S3_CSID_RDI0_IRQ_SOF) != 0u) {
						sof_crossed = true;
						break;
					}
				}
				if (buf_done_late || sof_crossed) {
					continue;
				}
				uint32_t fifo_now = rd(s3_vfe_va + S3_VFE_BUS_WM0_FIFO_COUNT);
				if ((rd(s3_csid_va + S3_CSID_RDI0_IRQ_STATUS) & S3_CSID_RDI0_IRQ_SOF) != 0u) {
					continue;
				}
				if (fifo_now == 0u) {
					nx_live_prearm_rdi0_locked();
					last_rearm_sof = sof;
					rearm_cnt++;
					nx_live_rearms++;
					if (nx_live_rearms <= 5u || (nx_live_rearms % 50u) == 0u) {
						say("live: %s VBI pre-arm recovery #%u (seq=%llu sof=%u fifo=0)\n",
						    sp->name, nx_live_rearms, (unsigned long long)prev_seq, sof);
					}
				} else {
					wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD,
					    S3_CSID_LITE_RUP_RDI0 | S3_CSID_LITE_AUP_RDI0);
					last_rearm_sof = sof;
					rearm_cnt++;
					nx_live_rearms++;
					if (nx_live_rearms <= 5u || (nx_live_rearms % 50u) == 0u) {
						say("live: %s VBI RUP|AUP-only strobe #%u (seq=%llu sof=%u fifo=%u)\n",
						    sp->name, nx_live_rearms, (unsigned long long)prev_seq, sof, fifo_now);
					}
				}
			} else if (rearm_cnt < 4u && (sof - last_rearm_sof) >= 3u) {
				us(readout_us);
				uint32_t buf_now = rd(s3_csid_va + S3_CSID_BUF_DONE_IRQ_STATUS);
				if ((buf_now & S3_CSID_BUF_DONE_RDI0) != 0u ||
				    (rd(s3_csid_va + S3_CSID_RDI0_IRQ_STATUS) & S3_CSID_RDI0_IRQ_SOF) != 0u) {
					continue;
				}
				uint32_t fifo_now = rd(s3_vfe_va + S3_VFE_BUS_WM0_FIFO_COUNT);
				if (fifo_now == 0u) {
					nx_live_prearm_rdi0_locked();
				} else {
					wr(s3_csid_va + S3_CSID_LITE_RUP_AUP_CMD,
					    S3_CSID_LITE_RUP_RDI0 | S3_CSID_LITE_AUP_RDI0);
				}
				last_rearm_sof = sof;
				rearm_cnt++;
				nx_live_rearms++;
				if (nx_live_rearms <= 5u || (nx_live_rearms % 50u) == 0u) {
					say("live: %s SOF-fallback RUP|AUP recovery #%u (seq=%llu sof=%u fifo=%u)\n",
					    sp->name, nx_live_rearms, (unsigned long long)prev_seq, sof, fifo_now);
				}
			}
		}
		us(poll_us);
	}

	nx_live_cap.top_irq = acc_top;
	nx_live_cap.rx_irq = acc_rx;
	nx_live_cap.path_irq = acc_rdi;
	nx_live_cap.state = REDWOOD_CAM_CAPTURE_FAILED;
	nx_live_cap.error = (uint32_t)err;
	if (err == ETIMEDOUT) {
		nx_live_err = 33u;
		uint32_t pkts = rd(s3_csid_va + S3_CSID_CSI2_RX_TOTAL_PKTS);
		uint32_t ecc = rd(s3_csid_va + S3_CSID_CSI2_RX_STATS_ECC);
		uint32_t crc = rd(s3_csid_va + S3_CSID_CSI2_RX_TOTAL_CRC_ERR);
		say("live: %s capture TIMEOUT (seq=%llu sof=%u rearm=%u fifo=%u pkts=%u ecc=%u crc=%u rx=%#x rdi=%#x camif=%#x/%#x)\n",
		    sp->name, (unsigned long long)prev_seq, sof, rearm_cnt,
		    rd(s3_vfe_va + S3_VFE_BUS_WM0_FIFO_COUNT), pkts, ecc, crc, acc_rx, acc_rdi,
		    rd(s3_csid_va + S3_CSID_RDI0_DEBUG_CAMIF0),
		    rd(s3_csid_va + S3_CSID_RDI0_DEBUG_CAMIF1));
	}
	nx_live_stop_locked(err == EINTR ? "aborted" : "capture-err");
}

static int
nx_live_open(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
		return EIO;
	}
	lck_mtx_lock(&nx_live_lock);
	if (nx_live_opened) {
		lck_mtx_unlock(&nx_live_lock);
		return EBUSY;
	}
	nx_live_opened = true;
	nx_live_active_sensor = 1u;
	nx_live_active_mode = 0u;
	nx_live_reset_sensor_defaults_locked(nx_live_spec_for(1u), false);
	__atomic_store_n(&nx_live_stop_req, 0u, __ATOMIC_RELEASE);
	lck_mtx_unlock(&nx_live_lock);
	/* Lightweight open: ZERO hardware power-up, ZERO DMA allocation */
	return 0;
}

static int
nx_live_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	__atomic_store_n(&nx_live_stop_req, 1u, __ATOMIC_RELEASE);
	lck_mtx_lock(&nx_live_lock);
	nx_live_stop_locked("close");
	nx_live_opened = false;
	nx_live_seq = 0u;
	nx_live_active_sensor = 1u;
	nx_live_active_mode = 0u;
	nx_live_reset_sensor_defaults_locked(nx_live_spec_for(1u), false);
	memset(&nx_live_cap, 0, sizeof(nx_live_cap));
	__atomic_store_n(&nx_live_stop_req, 0u, __ATOMIC_RELEASE);
	lck_mtx_unlock(&nx_live_lock);
	return 0;
}

static int
nx_live_ioctl(__unused dev_t dev, u_long cmd, caddr_t data, __unused int fflag, __unused struct proc *p)
{
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
		return EIO;
	}
	switch (cmd) {
	case CAMIOC_G_INFO: {
		struct redwood_camera_info *info = (struct redwood_camera_info *)data;
		if (info == NULL) {
			return EINVAL;
		}
		lck_mtx_lock(&nx_live_lock);
		const struct nx_live_sensor_spec *sp = nx_live_spec_for(nx_live_active_sensor);
		memset(info, 0, sizeof(*info));
		info->flags = REDWOOD_CAM_INFO_FLAG_SMMU_BYPASS |
		    REDWOOD_CAM_INFO_FLAG_WIDE_DETECTED |
		    REDWOOD_CAM_INFO_FLAG_FRONT_DETECTED |
		    REDWOOD_CAM_INFO_FLAG_HW_DMA_VERIFIED |
		    REDWOOD_CAM_INFO_FLAG_NATIVE_PROFILE |
		    REDWOOD_CAM_INFO_FLAG_BUILTIN_WIDE |
		    REDWOOD_CAM_INFO_FLAG_ULTRA_DETECTED |
		    REDWOOD_CAM_INFO_FLAG_MACRO_DETECTED |
		    REDWOOD_CAM_INFO_FLAG_LONG_EXP |
		    (nx_live_af_enable != 0u ? REDWOOD_CAM_INFO_FLAG_AF_VCM : 0u) |
		    ((nx_live_pdaf_enable != 0u && sp->pd_bytes != 0u) ? REDWOOD_CAM_INFO_FLAG_PDAF_2PD : 0u) |
		    (sp->csid_crop_en ? REDWOOD_CAM_INFO_FLAG_ISZ_2X : 0u);
		info->wide_chip_id = NX_S0_ID_EXPECTED;
		info->front_chip_id = NX_S1_ID_EXPECTED;
		info->wide_slave = NX_S0_I2C_ADDR7;
		info->front_slave = NX_S1_I2C_ADDR7;
		info->active_sensor = (uint8_t)sp->sensor;
		info->smmu_slot = (__atomic_load_n(&s3_smmu_active, __ATOMIC_ACQUIRE) != 0u &&
		    s3_smmu_slot < 0xffu) ? (uint8_t)s3_smmu_slot : 0xffu;
		info->csid_hw_ver = (s3a_csidver != 0u) ? s3a_csidver : 0x30000004u;
		info->ife_hw_ver = (s3a_vfever != 0u) ? s3a_vfever : 0x20050000u;
		info->width = sp->width;
		info->height = sp->height;
		info->stride = sp->stride;
		info->bayer = sp->bayer;
		info->fps_milli = sp->fps_milli;
		info->black = sp->black;
		lck_mtx_unlock(&nx_live_lock);
		return 0;
	}
	case CAMIOC_CAPTURE:
		if (data == NULL) {
			return EINVAL;
		}
		lck_mtx_lock(&nx_live_lock);
		nx_live_capture_one_locked();
		memcpy(data, &nx_live_cap, sizeof(nx_live_cap));
		lck_mtx_unlock(&nx_live_lock);
		return 0;
	case CAMIOC_STOP:
		__atomic_store_n(&nx_live_stop_req, 1u, __ATOMIC_RELEASE);
		lck_mtx_lock(&nx_live_lock);
		nx_live_stop_locked("ioctl-stop");
		nx_live_frame_ready = false;
		nx_live_reset_sensor_defaults_locked(nx_live_spec_for(nx_live_active_sensor), true);
		__atomic_store_n(&nx_live_stop_req, 0u, __ATOMIC_RELEASE);
		lck_mtx_unlock(&nx_live_lock);
		return 0;
	case CAMIOC_G_EEPROM:
		if (data == NULL) {
			return EINVAL;
		}
		lck_mtx_lock(&nx_live_lock);
		{
			uint32_t eep_sid = (nx_live_active_sensor < 4u) ? nx_live_active_sensor : 1u;
			const struct redwood_camera_eeprom *eep_src = (eep_sid == 1u) ?
			    &nx_live_eeprom : &nx_live_eeprom_by_sensor[eep_sid];
			memcpy(data, eep_src, sizeof(*eep_src));
		}
		lck_mtx_unlock(&nx_live_lock);
		return 0;
	case CAMIOC_G_EEPROM_LSC: {
		struct redwood_camera_eeprom_lsc *req = (struct redwood_camera_eeprom_lsc *)data;
		if (req == NULL) {
			return EINVAL;
		}
		uint32_t req_sid = req->sensor_id;
		if (req_sid > 3u) {
			return EINVAL;
		}
		lck_mtx_lock(&nx_live_lock);
		if (req_sid == 0u || req_sid == 1u) {
			memcpy(req, &nx_live_eeprom_lsc, sizeof(*req));
			req->sensor_id = req_sid;
		} else {
			memset(req, 0, sizeof(*req));
			req->sensor_id = req_sid;
		}
		lck_mtx_unlock(&nx_live_lock);
		return 0;
	}
	case CAMIOC_G_PD_FRAME: {
		struct redwood_camera_pd_frame *req = (struct redwood_camera_pd_frame *)data;
		if (req == NULL) {
			return EINVAL;
		}
		uint64_t ubuf = req->user_buf;
		uint32_t cap_bytes = req->buf_bytes;
		int err = 0;

		lck_mtx_lock(&nx_live_lock);
		const struct nx_live_sensor_spec *sp = nx_live_spec_for(nx_live_active_sensor);
		req->copied_bytes = 0u;
		req->width = sp->pd_width;
		req->height = sp->pd_height;
		req->stride = sp->pd_stride;
		req->format = sp->pd_bytes != 0u ? 1u : 0u;
		req->sequence = nx_live_pd_seq;
		req->time = nx_live_pd_done_time;
		req->focus = nx_live_pd_focus;
		req->flags = nx_live_pd_frame_ready ? nx_live_pd_flags : 0u;
		req->rdi0_sequence = nx_live_pd_rdi0_seq;
		if (ubuf != 0ULL) {
			if (!nx_live_pd_active || !nx_live_pd_frame_ready || sp->pd_bytes == 0u ||
			    nx_live_pd_ready_slot >= nx_live_pd_slot_count ||
			    nx_live_pd_slot_va[nx_live_pd_ready_slot] == 0) {
				err = EAGAIN;
			} else if (cap_bytes < sp->pd_bytes) {
				err = EINVAL;
			} else {
				vm_offset_t pd_va = nx_live_pd_slot_va[nx_live_pd_ready_slot];
				if (nx_live_pd_need_civac) {
					s3_cache_civac(pd_va, sp->pd_bytes);
					nx_live_pd_need_civac = false;
				}
				err = copyout((const void *)pd_va, (user_addr_t)ubuf, (size_t)sp->pd_bytes);
				if (err == 0) {
					req->copied_bytes = sp->pd_bytes;
					nx_slot_q_release_held(&nx_live_pd_q);
					nx_live_prearm_pd_locked();
				}
			}
		}
		lck_mtx_unlock(&nx_live_lock);
		return err;
	}
	default:
		return ENOTTY;
	}
}

static int
nx_live_read(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
		return EIO;
	}
	user_ssize_t resid = uio_resid(uio);
	if (resid < (user_ssize_t)sizeof(struct redwood_camera_frame)) {
		return EINVAL;
	}

	/* 120-byte header-only geometry probe: ZERO hardware power-up */
	if (resid == (user_ssize_t)sizeof(struct redwood_camera_frame)) {
		struct redwood_camera_frame hdr;
		lck_mtx_lock(&nx_live_lock);
		const struct nx_live_sensor_spec *sp = nx_live_spec_for(nx_live_active_sensor);
		if (nx_live_frame_ready) {
			hdr = nx_live_hdr;
		} else {
			uint32_t focus = (sp->sensor == 1u && nx_live_af_enable != 0u) ?
			    nx_live_active_focus : REDWOOD_CAMERA_NO_FOCUS;
			nx_live_fill_hdr(sp, &hdr, 0u, 0u,
			    nx_live_exp_pipe.active.vts, nx_live_exp_pipe.active.exp,
			    nx_live_exp_pipe.active.gain, focus);
		}
		lck_mtx_unlock(&nx_live_lock);
		return uiomove((caddr_t)&hdr, (int)sizeof(hdr), uio);
	}

	lck_mtx_lock(&nx_live_lock);
	const struct nx_live_sensor_spec *sp = nx_live_spec_for(nx_live_active_sensor);
	if (resid < (user_ssize_t)(sizeof(struct redwood_camera_frame) + sp->frame_bytes)) {
		lck_mtx_unlock(&nx_live_lock);
		return EINVAL;
	}
	if (!nx_live_frame_ready) {
		nx_live_capture_one_locked();
		if (!REDWOOD_CAM_CAPTURE_HAS_FRAME(&nx_live_cap) || !nx_live_frame_ready) {
			int err = (int)(nx_live_cap.error != 0u ? nx_live_cap.error : EIO);
			lck_mtx_unlock(&nx_live_lock);
			return err;
		}
	}
	if (nx_live_ready_slot >= nx_live_slot_count || nx_live_slot_va[nx_live_ready_slot] == 0) {
		nx_live_frame_ready = false;
		nx_slot_q_release_held(&nx_live_q);
		lck_mtx_unlock(&nx_live_lock);
		return EIO;
	}

	nx_live_arm_watchdog_locked();
	vm_offset_t src = nx_live_slot_va[nx_live_ready_slot];
	int err = uiomove((caddr_t)&nx_live_hdr, (int)sizeof(nx_live_hdr), uio);
	if (err == 0) {
		err = uiomove((caddr_t)src, (int)sp->frame_bytes, uio);
	}
	nx_live_frame_ready = false;
	nx_slot_q_release_held(&nx_live_q);
	if (nx_live_streaming) {
		/* SOF typically popped queued_slot during civac+uiomove (~3.5ms); pre-arm the next
		 * disjoint slot right now so HW has 12+ ms margin before the next 298 us VBI! */
		nx_live_prearm_rdi0_locked();
		if (nx_live_pd_active) {
			nx_live_prearm_pd_locked();
		}
		nx_live_arm_watchdog_locked();
	}
	lck_mtx_unlock(&nx_live_lock);
	return err;
}

static int
nx_live_write(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	struct redwood_camera_command cmd;
	int err;

	if (__atomic_load_n(&cam_quiescing, __ATOMIC_ACQUIRE) != 0u) {
		return EIO;
	}
	if (uio_resid(uio) < (user_ssize_t)sizeof(cmd)) {
		return EINVAL;
	}
	err = uiomove((caddr_t)&cmd, (int)sizeof(cmd), uio);
	if (err != 0) {
		return err;
	}

	switch (cmd.command) {
	case REDWOOD_CAMERA_EXPOSURE: {
		uint32_t vts = 0u, exp = 0u, gain = 0u;
		lck_mtx_lock(&nx_live_lock);
		const struct nx_live_sensor_spec *sp = nx_live_spec_for(nx_live_active_sensor);
		nx_live_clamp_exp(sp, cmd.a, cmd.b, cmd.c, &vts, &exp, &gain);
		lck_mtx_lock(&nx_live_exp_lock);
		nx_live_req_vts = vts;
		nx_live_req_exp = exp;
		nx_live_req_gain = gain;
		nx_live_req_pending = true;
		lck_mtx_unlock(&nx_live_exp_lock);
		lck_mtx_unlock(&nx_live_lock);
		return 0;
	}
	case REDWOOD_CAMERA_SENSOR: {
		if (cmd.a > 3u) {
			return ENOTSUP;
		}
		uint32_t want_mode = nx_live_norm_mode(cmd.a, cmd.b);
		lck_mtx_lock(&nx_live_lock);
		if (nx_live_active_sensor != cmd.a || nx_live_active_mode != want_mode) {
			bool same_sensor = (nx_live_active_sensor == cmd.a);
			if (nx_live_streaming) {
				nx_live_stop_locked(same_sensor ? "mode-switch" : "sensor-switch");
			}
			nx_live_active_sensor = cmd.a;
			nx_live_active_mode = want_mode;
			nx_live_seq = 0u;
			nx_live_frame_ready = false;
			(void)__atomic_add_fetch(&nx_live_switch_cnt, 1u, __ATOMIC_RELAXED);
			nx_live_reset_sensor_defaults_locked(nx_live_spec_for(cmd.a), same_sensor);
		} else if (!nx_live_streaming) {
			/* Re-selecting the same sensor/mode while idle MUST flush any stale pending
			 * exposure/focus/pipe state from an earlier stopped session while keeping desired_abi. */
			nx_live_seq = 0u;
			nx_live_frame_ready = false;
			nx_live_reset_sensor_defaults_locked(nx_live_spec_for(cmd.a), true);
		}
		lck_mtx_unlock(&nx_live_lock);
		return 0;
	}
	case REDWOOD_CAMERA_FOCUS: {
		lck_mtx_lock(&nx_live_lock);
		if (nx_live_active_sensor != 1u || nx_live_af_enable == 0u ||
		    (nx_live_streaming && !nx_live_vcm_ok)) {
			lck_mtx_unlock(&nx_live_lock);
			return ENOTSUP;
		}
		uint32_t pos = cmd.a > NX_DW9784_MAX_CODE ? NX_DW9784_MAX_CODE : cmd.a;
		lck_mtx_lock(&nx_live_exp_lock);
		nx_live_req_focus = pos;
		nx_live_req_focus_pending = true;
		lck_mtx_unlock(&nx_live_exp_lock);
		lck_mtx_unlock(&nx_live_lock);
		return 0;
	}
	case REDWOOD_CAMERA_KEEP: {
		uint8_t sink[256];
		uint64_t left = cmd.bytes;
		while (left > 0u && uio_resid(uio) > 0) {
			uint64_t chunk = left < sizeof(sink) ? left : sizeof(sink);
			user_ssize_t rem = uio_resid(uio);
			if (chunk > (uint64_t)rem) {
				chunk = (uint64_t)rem;
			}
			err = uiomove((caddr_t)sink, (int)chunk, uio);
			if (err != 0) {
				return err;
			}
			left -= chunk;
		}
		return 0;
	}
	case REDWOOD_CAMERA_OIS_MODE: {
		if (cmd.a > REDWOOD_CAM_OIS_ON) {
			return EINVAL;
		}
		lck_mtx_lock(&nx_live_lock);
		if (!nx_cam_sensor_supports_ois(nx_live_active_sensor) ||
		    __atomic_load_n(&nx_live_ois_enable, __ATOMIC_ACQUIRE) == 0u ||
		    (nx_live_streaming && !nx_live_vcm_ok)) {
			lck_mtx_unlock(&nx_live_lock);
			return ENOTSUP;
		}
		if (cmd.a != REDWOOD_CAM_OIS_CENTER) {
			nx_live_ois_fsm.desired_abi = cmd.a;
		}
		lck_mtx_lock(&nx_live_exp_lock);
		nx_live_req_ois_mode = cmd.a;
		nx_live_req_ois_pending = true;
		lck_mtx_unlock(&nx_live_exp_lock);
		lck_mtx_unlock(&nx_live_lock);
		return 0;
	}
	case REDWOOD_CAMERA_PROFILE:
		return ENOTSUP;
	default:
		return EINVAL;
	}
}

static const struct cdevsw nx_live_cdevsw = {
	.d_open = nx_live_open,
	.d_close = nx_live_close,
	.d_read = nx_live_read,
	.d_write = nx_live_write,
	.d_ioctl = nx_live_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_select = eno_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0,
};

static void
nx_live_register(void)
{
	(void)PE_parse_boot_argn("cam_wide_720p", &nx_live_wide_720p, sizeof(nx_live_wide_720p));
	(void)PE_parse_boot_argn("cam_wide_1080p", &nx_live_wide_1080p, sizeof(nx_live_wide_1080p));
	(void)PE_parse_boot_argn("cam_hfr_sub", &nx_live_hfr_sub, sizeof(nx_live_hfr_sub));
	(void)PE_parse_boot_argn("cam_60fps_no2pd", &nx_live_60fps_no2pd, sizeof(nx_live_60fps_no2pd));
	(void)PE_parse_boot_argn("cam_uw_4k16x9", &nx_live_uw_4k16x9, sizeof(nx_live_uw_4k16x9));
	(void)PE_parse_boot_argn("cam_af", &nx_live_af_enable, sizeof(nx_live_af_enable));
	(void)PE_parse_boot_argn("cam_ois", &nx_live_ois_enable, sizeof(nx_live_ois_enable));
	nx_live_ois_enable = (nx_live_ois_enable != 0u) ? 1u : 0u;
	nx_ois_fsm_init(&nx_live_ois_fsm, nx_live_ois_enable);
	nx_live_ois_sysctl_val = nx_live_ois_enable;
	(void)PE_parse_boot_argn("cam_pdaf", &nx_live_pdaf_enable, sizeof(nx_live_pdaf_enable));
	(void)PE_parse_boot_argn("cam_skew_uw", &nx_live_skew_uw, sizeof(nx_live_skew_uw));
	nx_live_reset_sensor_defaults_locked(nx_live_spec_for(1u), false);
	nx_live_wdog = thread_call_allocate(nx_live_watchdog_cb, NULL);
	int major = cdevsw_add(-1, &nx_live_cdevsw);
	if (major < 0 ||
	    devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666,
	    "redwood-camera") == NULL) {
		say("live: /dev/redwood-camera registration FAILED (major=%d)\n", major);
		return;
	}
	nx_live_mode = 1u;
	/* Pre-reserve 3 independent contiguous DMA frame slots (fits 4096x3072 RAW10 = 15.00 MiB each,
	 * graceful fallback to 2 slots) while early boot RAM is unfragmented (0 bytes from lowdma);
	 * zero camera hardware/MMIO touched (active=0 dma_held=0). */
	uint32_t max_fb = nx_spec_wide_12mp.frame_bytes;
	if (nx_spec_ultra_12mp.frame_bytes > max_fb) {
		max_fb = nx_spec_ultra_12mp.frame_bytes;
	}
	vm_size_t pool_sz = round_page((vm_size_t)((max_fb + 4095u) & ~4095u));
	uint32_t pool_got = 0u;
	for (unsigned i = 0u; i < NX_LIVE_MAX_SLOTS; i++) {
		if (kmem_alloc_contig(kernel_map, &nx_live_pool_va[i], pool_sz, PAGE_MASK, 0, 0,
		    KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
			break;
		}
		nx_live_pool_pa[i] = kvtophys(nx_live_pool_va[i]);
		if (nx_live_pool_pa[i] == 0 || (nx_live_pool_pa[i] & 0xffULL) != 0 ||
		    (nx_live_pool_pa[i] >> 40) != 0) {
			kmem_free(kernel_map, nx_live_pool_va[i], pool_sz);
			nx_live_pool_va[i] = 0;
			nx_live_pool_pa[i] = 0;
			break;
		}
		pool_got = i + 1u;
	}
	if (pool_got >= 2u) {
		nx_live_pool_slot_bytes = pool_sz;
		nx_live_pool_count = pool_got;
		nx_live_pool_ready = true;
		say("live: reserved %u-slot contiguous DMA pool (%ux%zu KiB, pa0=%#llx pa1=%#llx pa2=%#llx, active=0 dma_held=0)\n",
		    pool_got, pool_got, (size_t)(pool_sz >> 10),
		    (unsigned long long)nx_live_pool_pa[0], (unsigned long long)nx_live_pool_pa[1],
		    (unsigned long long)nx_live_pool_pa[2]);
	} else {
		for (unsigned i = 0u; i < NX_LIVE_MAX_SLOTS; i++) {
			if (nx_live_pool_va[i] != 0) {
				kmem_free(kernel_map, nx_live_pool_va[i], pool_sz);
				nx_live_pool_va[i] = 0;
				nx_live_pool_pa[i] = 0;
			}
		}
		nx_live_pool_count = 0u;
		say("live: boot DMA pool reserve skipped (will allocate per-stream)\n");
	}
	if (nx_live_pdaf_enable != 0u && nx_spec_wide_12mp.pd_bytes != 0u) {
		vm_size_t pd_pool_sz = round_page((vm_size_t)((nx_spec_wide_12mp.pd_bytes + 4095u) & ~4095u));
		uint32_t pd_pool_got = 0u;
		for (unsigned i = 0u; i < NX_LIVE_MAX_SLOTS; i++) {
			if (kmem_alloc_contig(kernel_map, &nx_live_pd_pool_va[i], pd_pool_sz, PAGE_MASK, 0, 0,
			    KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
				break;
			}
			nx_live_pd_pool_pa[i] = kvtophys(nx_live_pd_pool_va[i]);
			if (nx_live_pd_pool_pa[i] == 0 || (nx_live_pd_pool_pa[i] & 0xffULL) != 0 ||
			    (nx_live_pd_pool_pa[i] >> 40) != 0) {
				kmem_free(kernel_map, nx_live_pd_pool_va[i], pd_pool_sz);
				nx_live_pd_pool_va[i] = 0;
				nx_live_pd_pool_pa[i] = 0;
				break;
			}
			pd_pool_got = i + 1u;
		}
		if (pd_pool_got >= 2u) {
			nx_live_pd_pool_slot_bytes = pd_pool_sz;
			nx_live_pd_pool_count = pd_pool_got;
			nx_live_pd_pool_ready = true;
			say("live: reserved %u-slot RDI1 2PD DMA pool (%ux%zu KiB, pa0=%#llx pa1=%#llx pa2=%#llx)\n",
			    pd_pool_got, pd_pool_got, (size_t)(pd_pool_sz >> 10),
			    (unsigned long long)nx_live_pd_pool_pa[0], (unsigned long long)nx_live_pd_pool_pa[1],
			    (unsigned long long)nx_live_pd_pool_pa[2]);
		} else {
			for (unsigned i = 0u; i < NX_LIVE_MAX_SLOTS; i++) {
				if (nx_live_pd_pool_va[i] != 0) {
					kmem_free(kernel_map, nx_live_pd_pool_va[i], pd_pool_sz);
					nx_live_pd_pool_va[i] = 0;
					nx_live_pd_pool_pa[i] = 0;
				}
			}
			nx_live_pd_pool_count = 0u;
			say("live: boot RDI1 2PD DMA pool reserve skipped (will allocate per-stream)\n");
		}
	}
	const struct nx_live_sensor_spec *wsp = nx_live_spec_for(1u);
	const struct nx_live_sensor_spec *usp = nx_live_spec_for(3u);
	say("live: /dev/redwood-camera ready (major=%d, 4-sensor on-demand: s0=OV02F10 1600x1200 s1=%s %ux%u+DW9784(af=%u,ois=%u) s2=OV16A1Q 2304x1728 s3=%s %ux%u, active=0 dma_held=0)\n",
	    major, wsp->name, wsp->width, wsp->height, nx_live_af_enable ? 1u : 0u,
	    nx_live_ois_enable ? 1u : 0u, usp->name, usp->width, usp->height);
}

static inline void
nx_quiesce_pin_low(vm_offset_t va, uint32_t orig_cfg, volatile uint32_t *flag)
{
	if (__atomic_load_n(flag, __ATOMIC_ACQUIRE) != 0u && va != 0) {
		uint32_t cfg = CFG_DRIVE(2) | CFG_OUTPUT;
		if ((orig_cfg & (1u << 11)) != 0u) {
			cfg |= (1u << 11) | (1u << 12);
		}
		wr(va + 4, 0u);
		wr(va, cfg);
		__atomic_store_n(flag, 0u, __ATOMIC_RELEASE);
	}
}

static inline void
nx_quiesce_csiphy(vm_offset_t va, volatile uint32_t *flag, bool camcc_hot, uint32_t cbcr_off)
{
	if (__atomic_load_n(flag, __ATOMIC_ACQUIRE) != 0u && va != 0 && camcc_hot &&
	    (rd(s2_camcc_va + 0x11350u) & (1u << 16)) != 0 &&
	    (rd(s2_camcc_va + cbcr_off) & (1u << 31)) == 0) {
		wr(va + S3B_CSIPHY_CMN_CTRL33, 0u);
		wr(va + S3B_CSIPHY_CMN_CTRL35, 0u);
		wr(va + S3B_CSIPHY_CMN_CTRL7, 0u);
		wr(va + S3B_CSIPHY_CMN_CTRL6, 0u);
		wr(va + S3B_CSIPHY_CMN_CTRL5, 0u);
		wr(va + S3B_CSIPHY_CMN_CTRL0, 0x01u);
		__atomic_store_n(flag, 0u, __ATOMIC_RELEASE);
	}
}

bool hakios_dada_camera_streaming(void);

bool
hakios_dada_camera_streaming(void)
{
	return __atomic_load_n(&nx_live_hw_active, __ATOMIC_ACQUIRE) != 0u;
}

/*
 * Shutdown / reboot / panic quiesce (one CPU, interrupts off, no locks, no sleeping, no RPMh):
 * complete no-op when idle or already powered down cleanly.
 */
void hakios_dada_camera_quiesce(void);

void
hakios_dada_camera_quiesce(void)
{
	__atomic_store_n(&cam_quiescing, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&nx_live_stop_req, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&nx_export_ready, 0u, __ATOMIC_RELEASE);
	uint32_t s2_act = __atomic_load_n(&s2_hw_active, __ATOMIC_ACQUIRE);
	uint32_t s3_act = __atomic_load_n(&s3_hw_active, __ATOMIC_ACQUIRE);
	uint32_t s3b_act = __atomic_load_n(&s3b_hw_active, __ATOMIC_ACQUIRE);
	uint32_t s3b2_act = __atomic_load_n(&s3b2_hw_active, __ATOMIC_ACQUIRE);
	uint32_t live_act = __atomic_load_n(&nx_live_hw_active, __ATOMIC_ACQUIRE);
	uint32_t cam_refs_act = __atomic_load_n(&camcc_cam_refs_atomic, __ATOMIC_ACQUIRE);
	if (s2_act == 0u && s3_act == 0u && s3b_act == 0u && s3b2_act == 0u &&
	    live_act == 0u && cam_refs_act == 0u) {
		return;
	}
	if (s2_act != 0u) {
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
		if (s2_gcc_va != 0) {
			camcc_cbcr_disable_one(s2_gcc_va, 0xa0004u, false, true);
		}
		nx_quiesce_pin_low(s2_rst3_va, s2_rst3_orig_cfg, &s2_rst3_active);
		nx_quiesce_pin_low(s2_rst0_va, s2_rst0_orig_cfg, &s2_rst0_active);
		nx_quiesce_pin_low(s2_oisvdd_va, 0u, &s2_oisvdd_active);
		hakios_camcc_quiesce_release_lockless(false);
		__atomic_store_n(&s2_hw_active, 0u, __ATOMIC_RELEASE);
	}
	if (s3_act != 0u || s3b_act != 0u || s3b2_act != 0u || live_act != 0u || cam_refs_act != 0u) {
		bool camcc_hot = (s2_camcc_va != 0 && s2_gcc_va != 0 &&
		    (rd(s2_gcc_va + 0x26004u) & (1u << 31)) == 0);
		if (__atomic_load_n(&s3_streaming, __ATOMIC_ACQUIRE) != 0 && camcc_hot &&
		    (rd(s2_camcc_va + 0x11350u) & (1u << 16)) != 0 &&
		    (rd(s2_camcc_va + 0x113acu) & (1u << 31)) == 0 &&
		    (rd(s2_camcc_va + 0x111a8u) & (1u << 31)) == 0) {
			if (s3_tpg_va != 0 && (rd(s2_camcc_va + 0x10020u) & (1u << 31)) == 0) {
				wr(s3_tpg_va + S3_TPG_CTRL_CMD, S3_TPG_CMD_HW_RESET);
			}
			if (s3_csid_va != 0 && (rd(s2_camcc_va + 0x11194u) & (1u << 31)) == 0) {
				wr(s3_csid_va + S3_CSID_RDI0_CTRL, 0u);
				wr(s3_csid_va + S3_CSID_RDI0_CFG0, rd(s3_csid_va + S3_CSID_RDI0_CFG0) & ~(1u << 31));
				wr(s3_csid_va + S3_CSID_RDI1_CTRL, 0u);
				wr(s3_csid_va + S3_CSID_RDI1_CFG0, rd(s3_csid_va + S3_CSID_RDI1_CFG0) & ~(1u << 31));
				wr(s3_csid_va + S3_CSID_CSI2_RX_CFG0, 0u);
			}
			if (s3_vfe_va != 0 && (rd(s2_camcc_va + 0x11168u) & (1u << 31)) == 0) {
				wr(s3_vfe_va + S3_VFE_BUS_WM0_CFG, 0u);
				wr(s3_vfe_va + S3_VFE_BUS_WM1_CFG, 0u);
			}
			__atomic_store_n(&s3_streaming, 0u, __ATOMIC_RELEASE);
			s3_spin_us(100);
		}
		nx_quiesce_csiphy(s3b_csiphy0_va, &s3b_csiphy0_active, camcc_hot, 0x1001cu);
		nx_quiesce_csiphy(nx_live_csiphy1_va, &nx_live_csiphy1_active, camcc_hot, 0x10040u);
		nx_quiesce_csiphy(s3b2_csiphy2_va, &s3b2_csiphy2_active, camcc_hot, 0x10060u);
		nx_quiesce_csiphy(nx_live_csiphy3_va, &nx_live_csiphy3_active, camcc_hot, 0x10080u);
		if (__atomic_load_n(&s3_smmu_active, __ATOMIC_ACQUIRE) != 0 &&
		    s3_smmu_va != 0 && s3_smmu_slot != ~0u) {
			/* Clear SMR VALID=0 ONLY; never write S2CR back to 0 (QHEE/CB0 SError on SM8750) */
			wr(s3_smmu_va + S3_SMMU_SMR(s3_smmu_slot), 0u);
			(void)rd(s3_smmu_va + S3_SMMU_SMR(s3_smmu_slot));
			__atomic_store_n(&s3_smmu_active, 0u, __ATOMIC_RELEASE);
			s3_smmu_slot = ~0u;
		}
		if (s2_mclkcc_va != 0 && s2_gcc_va != 0 &&
		    (rd(s2_gcc_va + 0xa0004u) & (1u << 31)) == 0) {
			wr(s2_mclkcc_va + S2_MCLK0_CBCR, rd(s2_mclkcc_va + S2_MCLK0_CBCR) & ~1u);
			wr(s2_mclkcc_va + S2_MCLK0_RCG + S2_RCG_CMD, rd(s2_mclkcc_va + S2_MCLK0_RCG + S2_RCG_CMD) & ~2u);
			wr(s2_mclkcc_va + S2_MCLK1_CBCR, rd(s2_mclkcc_va + S2_MCLK1_CBCR) & ~1u);
			wr(s2_mclkcc_va + S2_MCLK1_RCG + S2_RCG_CMD, rd(s2_mclkcc_va + S2_MCLK1_RCG + S2_RCG_CMD) & ~2u);
			wr(s2_mclkcc_va + S2_MCLK2_CBCR, rd(s2_mclkcc_va + S2_MCLK2_CBCR) & ~1u);
			wr(s2_mclkcc_va + S2_MCLK2_RCG + S2_RCG_CMD, rd(s2_mclkcc_va + S2_MCLK2_RCG + S2_RCG_CMD) & ~2u);
			wr(s2_mclkcc_va + S2_MCLK4_CBCR, rd(s2_mclkcc_va + S2_MCLK4_CBCR) & ~1u);
			wr(s2_mclkcc_va + S2_MCLK4_RCG + S2_RCG_CMD, rd(s2_mclkcc_va + S2_MCLK4_RCG + S2_RCG_CMD) & ~2u);
			if (s2_pll0_enabled) {
				stage2_pll0_down(s2_mclkcc_va);
				s2_pll0_enabled = false;
			}
		}
		if (s2_gcc_va != 0) {
			camcc_cbcr_disable_one(s2_gcc_va, 0xa0004u, false, true);
		}
		nx_quiesce_pin_low(s2_rst3_va, s2_rst3_orig_cfg, &s2_rst3_active);
		nx_quiesce_pin_low(s2_rst0_va, s2_rst0_orig_cfg, &s2_rst0_active);
		nx_quiesce_pin_low(s2_oisvdd_va, 0u, &s2_oisvdd_active);
		nx_quiesce_pin_low(nx_q_rst1_va, nx_q_rst1_orig, &nx_q_rst1_act);
		nx_quiesce_pin_low(nx_q_vana1_va, nx_q_vana1_orig, &nx_q_vana1_act);
		nx_quiesce_pin_low(nx_q_vdig1_va, nx_q_vdig1_orig, &nx_q_vdig1_act);
		nx_quiesce_pin_low(nx_q_rst2_va, nx_q_rst2_orig, &nx_q_rst2_act);
		nx_quiesce_pin_low(nx_q_vana2_va, nx_q_vana2_orig, &nx_q_vana2_act);
		if (camcc_hot) {
			/* Gate all live-private CAMCC CBCRs & park live-private RCGs before releasing shared top */
			static const uint32_t live_cbcrs[] = {
				0x10080u, 0x1007cu, 0x10060u, 0x1005cu,
				0x10040u, 0x1003cu, 0x1001cu, 0x10018u,
				0x10020u, 0x111a4u, 0x11194u, 0x11178u,
				0x11168u, 0x111a8u,
			};
			static const uint32_t live_rcgs[] = {
				0x1117cu, 0x11150u, 0x10064u, 0x10044u,
				0x10024u, 0x10000u, 0x11068u,
			};
			for (uint32_t i = 0; i < (uint32_t)(sizeof(live_cbcrs) / sizeof(live_cbcrs[0])); i++) {
				camcc_cbcr_disable_one(s2_camcc_va, live_cbcrs[i], false, true);
			}
			for (uint32_t i = 0; i < (uint32_t)(sizeof(live_rcgs) / sizeof(live_rcgs[0])); i++) {
				camcc_rcg_park_one(s2_camcc_va, live_rcgs[i], true);
			}
		}
		/* Collapse shared top/PLL0/titan_top_gdsc/GCC ONLY if Spectra is not active */
		hakios_camcc_quiesce_release_lockless(false);
		__atomic_store_n(&s3_hw_active, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&s3b_hw_active, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&s3b2_hw_active, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&nx_live_hw_active, 0u, __ATOMIC_RELEASE);
	}
	__atomic_store_n(&s2_quiesced, 1u, __ATOMIC_RELEASE);
	say("quiesce: camera blocks/CSIPHY0..3/MCLK0..4/GPIOs/SMMU/GDSC safely gated off\n");
}

static int
sysctl_nx789j_cam_ois(struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = __atomic_load_n(&nx_live_ois_enable, __ATOMIC_ACQUIRE) ? 1 : 0;
	int err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	uint32_t en = (val != 0) ? 1u : 0u;
	lck_mtx_lock(&nx_live_exp_lock);
	__atomic_store_n(&nx_live_ois_enable, en, __ATOMIC_RELEASE);
	nx_live_ois_sysctl_val = en;
	nx_live_ois_sysctl_pending = true;
	lck_mtx_unlock(&nx_live_exp_lock);
	say("live: sysctl hw.nx789j_cam_ois -> %u\n", en);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_cam_ois,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_cam_ois, "I", "NX789J DW9784 OIS closed-loop enable (0=center-hold, 1=enabled)");

static int
sysctl_nx789j_cam_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	static const char *const state_names[] = { "idle", "running", "done", "refused", "aborted" };
	char buf[1280];
	const char *dev = hakios_soc_device();
	uint32_t sc = __atomic_load_n(&cam_state_code, __ATOMIC_ACQUIRE);
	const char *st = sc < (sizeof(state_names) / sizeof(state_names[0])) ? state_names[sc] : "unknown";
	int n;
	size_t len;

	uint32_t camcc_top_r = 0u, camcc_sp_r = 0u;
	hakios_camcc_get_refcounts(&camcc_top_r, &camcc_sp_r);
	n = snprintf(buf, sizeof(buf),
	    "dev=%s mode=%u state=%s cmddb=%u/16 pm8010m=%u smmu_smr=%u/%u smmu_cb=%u/%u "
	    "gdsc=%u pll0=%u mclk_khz=%u s3_id=0x%02x s3_ok=%u s3_mclk=%u s3_bus=%u/%u "
	    "s0_id=0x%04x s0_ok=%u s0_mclk=%u s0_bus=%u/%u "
	    "s3a_tpg=0x%x s3a_csid=0x%x s3a_vfe=0x%x s3a_frames=%u s3a_nz=%u s3a_bars=%u "
	    "s3a_fnv=0x%08x s3a_sf=0x%x s3a_ok=%u s3a_err=%u "
	    "s3b_ok=%u s3b_pat_frames=%u s3b_scene_frames=%u s3b_fnv=0x%08x s3b_err=%u "
	    "live=%u live_on=%u live_sensor=%u live_frames=%llu s0=%llu s1=%llu s2=%llu s3=%llu "
	    "vcm_ok=%u vcm_pos=%u vcm_steps=%u ois_mode=%u af_cal=%u/%u/%u pd_en=%u pd_frames=%llu pd_err=%u eep=0x%x/0x%x "
	    "live_err=%u live_rearm=%u live_ovf=%u live_wdog=%u dma_held=%u "
	    "active=%u camcc=%u/%u q=%u exp_delay=%u exp_w=%u exp_p=%u "
	    "ois_en=%u ois_err=%u ois_fault=%u ois_ok=%llu ois_cal=%u ois_last=%u ois_rb=0x%04x ois_rec=%u/%u ois_srvoff=%u ois_rty=%u ois_dfr=%u ois_probe=%u ois_st=%s vcm_sync=%u ois_sw=%u/%u cam_sw=%u",
	    dev != NULL ? dev : "unknown", cam_probe_mode, st,
	    s1_cmddb_found, s1_pm8010m_cnt,
	    s1_smmu_free_smr, s1_smmu_total_smr, s1_smmu_free_cb, s1_smmu_total_cb,
	    s2_gdsc_ok, s2_pll0_locked, s2_mclk_khz,
	    s2_s3_id, s2_s3_ok, s2_s3_mclk_ones, s2_s3_bus_idle & 1u, (s2_s3_bus_idle >> 1) & 1u,
	    s2_s0_id, s2_s0_ok, s2_s0_mclk_ones, s2_s0_bus_idle & 1u, (s2_s0_bus_idle >> 1) & 1u,
	    s3a_tpgver, s3a_csidver, s3a_vfever, s3a_frames, s3a_nz_pct, s3a_bars,
	    s3a_fnv, s3a_smmu_fault, s3a_ok, s3a_err,
	    s3b_ok, s3b_pat_frames, s3b_scene_frames, s3b_fnv, s3b_err,
	    nx_live_mode, nx_live_streaming ? 1u : 0u, nx_live_active_sensor,
	    (unsigned long long)nx_live_total_frames,
	    (unsigned long long)nx_live_sensor_frames[0],
	    (unsigned long long)nx_live_sensor_frames[1],
	    (unsigned long long)nx_live_sensor_frames[2],
	    (unsigned long long)nx_live_sensor_frames[3],
	    nx_live_vcm_ok ? 1u : 0u, nx_live_vcm_pos, nx_live_vcm_steps,
	    __atomic_load_n(&nx_live_ois_fsm.live_stat, __ATOMIC_RELAXED),
	    nx_live_af_inf, nx_live_af_macro, nx_live_af_init,
	    nx_live_pdaf_enable ? 1u : 0u, (unsigned long long)nx_live_pd_total_frames, nx_live_pd_err,
	    nx_live_eeprom.valid_mask, nx_live_eeprom.csum_mask,
	    nx_live_err, nx_live_rearms, nx_live_ovf_rec, nx_live_wdog_trips, __atomic_load_n(&nx_live_dma_held, __ATOMIC_ACQUIRE),
	    (__atomic_load_n(&s2_hw_active, __ATOMIC_ACQUIRE) |
	     __atomic_load_n(&s3_hw_active, __ATOMIC_ACQUIRE) |
	     __atomic_load_n(&s3b_hw_active, __ATOMIC_ACQUIRE) |
	     __atomic_load_n(&s3b2_hw_active, __ATOMIC_ACQUIRE) |
	     __atomic_load_n(&nx_live_hw_active, __ATOMIC_ACQUIRE)),
	    camcc_top_r, camcc_sp_r,
	    __atomic_load_n(&s2_quiesced, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&nx_live_exp_pipe.delay, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_exp_pipe.writes, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_exp_pipe.promotions, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_ois_enable, __ATOMIC_RELAXED) ? 1u : 0u,
	    __atomic_load_n(&nx_live_ois_fsm.total_err, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_ois_fsm.fault_latched, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&nx_live_ois_fsm.ok_checks, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_ois_fsm.cal_applied, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_ois_fsm.last_active_stat, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_ois_fsm.last_rb, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_ois_fsm.recov_ok, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_ois_fsm.recov_attempts, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_ois_fsm.servo_off_cnt, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_ois_fsm.wdog_retries, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_ois_fsm.wdog_defer_total, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_ois_fsm.sessions_probed, __ATOMIC_RELAXED),
	    nx_ois_fsm_state_label(&nx_live_ois_fsm),
	    __atomic_load_n(&nx_live_ois_fsm.vcm_init_sync, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_ois_fsm.mode_switches, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_ois_fsm.thermal_defers, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_live_switch_cnt, __ATOMIC_RELAXED));
	len = (n < 0) ? 0 : ((size_t)n >= sizeof(buf) ? sizeof(buf) - 1 : (size_t)n);
	return SYSCTL_OUT(req, buf, len + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_cam_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_cam_stats, "A", "NX789J SM8750 camera Stage 1/2/3A/3B/4 stats");

void hakios_dada_camera_init(void);

void
hakios_dada_camera_init(void)
{
	uint32_t probe = 0;
	uint32_t level = 0;
	uint32_t cam_lvl = 0;
	thread_t thread;

	(void)PE_parse_boot_argn("cam_probe", &probe, sizeof(probe));
	(void)PE_parse_boot_argn("dadacam", &level, sizeof(level));
	(void)PE_parse_boot_argn("cam", &cam_lvl, sizeof(cam_lvl));
	if (probe == 0u && hakios_soc_is_sm8750() && cam_lvl >= 5u) {
		/*
		 * Stage 4 on-demand live streaming (`cam=5`, no `cam_probe`):
		 * registers /dev/redwood-camera ONLY; zero hardware power-up,
		 * zero MMIO writes, zero DMA allocation at boot (active=0 dma_held=0).
		 */
		nx_live_register();
		return;
	}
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
	if (probe == 3u) {
		cam_probe_mode = 3u;
		if (!hakios_soc_is_sm8750()) {
			__atomic_store_n(&cam_state_code, 3u, __ATOMIC_RELEASE);
			say("refusing cam_probe=3 on non-SM8750 device\n");
			return;
		}
		if (kernel_thread_start(nx789j_probe_stage3_thread, NULL, &thread) == KERN_SUCCESS) {
			thread_deallocate(thread);
		}
		return;
	}
	if (probe == 4u) {
		cam_probe_mode = 4u;
		if (!hakios_soc_is_sm8750()) {
			__atomic_store_n(&cam_state_code, 3u, __ATOMIC_RELEASE);
			say("refusing cam_probe=4 on non-SM8750 device\n");
			return;
		}
		if (kernel_thread_start(nx789j_probe_stage3b_thread, NULL, &thread) == KERN_SUCCESS) {
			thread_deallocate(thread);
		}
		return;
	}
	if (probe == 5u) {
		cam_probe_mode = 5u;
		if (!hakios_soc_is_sm8750()) {
			__atomic_store_n(&cam_state_code, 3u, __ATOMIC_RELEASE);
			say("refusing cam_probe=5 on non-SM8750 device\n");
			return;
		}
		if (kernel_thread_start(nx789j_probe_stage3b2_thread, NULL, &thread) == KERN_SUCCESS) {
			thread_deallocate(thread);
		}
		return;
	}
	if (probe > 5u) {
		cam_probe_mode = probe;
		__atomic_store_n(&cam_state_code, 3u, __ATOMIC_RELEASE);
		say("refusing unsupported cam_probe=%u (valid: 1=zero-write, 2=stage2 chip-id, 3=stage3a tpg, 4=stage3b ov02f10, 5=stage3b2 ov50e40)\n", probe);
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
