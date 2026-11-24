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
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <machine/machine_routines.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <sys/conf.h>
#include <sys/redwood_input.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/uio.h>
#include <vm/memory_types.h>
#include <vm/vm_kern.h>
#include <vm/vm_kern_xnu.h>

#include "hakios_soc.h"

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

/* Sensor I2C register write (1B or 2B register address, 1B data, 1 retry on NACK) */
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
	us(20);
	if (s2_i2c_write_once(b, addr7, reg, addr_bytes, val, &stage)) {
		return true;
	}
	say("s3b: %s wr addr7=%#04x reg=%#x val=%#04x FAILED (NACK at %s)\n",
	    b->name, addr7, reg, val, stage != NULL ? stage : "unknown");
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
#define S3_CSID_RDI0_BYTES_PING         0x520u
#define S3_CSID_RDI0_BYTES_PONG         0x524u
#define S3_CSID_RDI0_DEBUG_CAMIF1       0x538u
#define S3_CSID_RDI0_DEBUG_CAMIF0       0x53cu

#define S3_CSID_TOP_RST_DONE            (1u << 0)
#define S3_CSID_TOP_RX_IRQ              (1u << 2)
#define S3_CSID_TOP_RDI0_IRQ            (1u << 8)
#define S3_CSID_TOP_BUF_DONE            (1u << 13)
#define S3_CSID_BUF_DONE_RDI0           (1u << 1)
#define S3_CSID_LITE_RUP_RDI0           (1u << 4)
#define S3_CSID_LITE_AUP_RDI0           (1u << 20)
#define S3_CSID_RDI0_IRQ_EOF            (1u << 3)
#define S3_CSID_RDI0_IRQ_SOF            (1u << 4)
#define S3_CSID_RDI0_IRQ_RUP_DONE       (1u << 23)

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
#define S3_VFE_WM_CFG_EN                (1u << 0)
#define S3_VFE_WM_CFG_FRAME_MODE        (1u << 16)

/* Persistent MMIO mappings & lock-free quiesce state for Stage 3A */
static vm_offset_t s3_smmu_va, s3_csid_va, s3_vfe_va, s3_tpg_va;
static uint32_t s3_hw_active;           /* atomic: 1 while Stage 3A clocks/blocks active */
static uint32_t s3_streaming;           /* atomic: 1 while TPG/CSID/VFE enabled */
static uint32_t s3_smmu_active;         /* atomic: 1 when we installed a new SID 0x1c00 SMR */
static uint32_t s3_smmu_slot = ~0u;
static bool s3_camcc_pll0_on;
static bool s3_gdsc_on;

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
	bool gdsc_changed;
	uint32_t gdsc_orig;
	bool pll0_started;
	struct s3_cbcr_desc gcc[7];
	struct s3_rcg_desc rcgs[7];
	struct s3_cbcr_desc camcc[13];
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
s3_spin_us(uint32_t n)
{
	uint64_t deadline;

	nanoseconds_to_absolutetime((uint64_t)n * NSEC_PER_USEC, &deadline);
	deadline += mach_absolute_time();
	while (mach_absolute_time() < deadline) {
	}
}

static bool
s3_camcc_pll0_up(vm_offset_t cc, bool *started_out)
{
	uint32_t mode = rd(cc + S3_TPLL_MODE);
	uint32_t op = rd(cc + S3_TPLL_OPMODE);

	*started_out = false;
	if ((op & 1u) != 0 && (mode & S3_TPLL_OUTCTRL) != 0 && (mode & S3_TPLL_LOCK_DET) != 0) {
		say("s3a: CAMCC PLL0 already locked (mode=%#x uctl=%#x)\n",
		    mode, rd(cc + S3_TPLL_USER_CTL));
		return true;
	}

	/* Linux camcc-sm8750.c cam_cc_pll0_config + clk_lucid_evo_pll_configure */
	wr(cc + S3_TPLL_L_VAL, 0x0044003eu);    /* L=0x3e (62) | TRION_PLL_CAL_VAL(0x44)<<16 */
	wr(cc + S3_TPLL_ALPHA_VAL, 0x00008000u);/* +0.5 -> 62.5 * 19.2 MHz = 1200.0 MHz */
	wr(cc + S3_TPLL_CONFIG_CTL, 0x19660387u);
	wr(cc + S3_TPLL_CONFIG_CTL_U, 0x098060a0u);
	wr(cc + S3_TPLL_CONFIG_CTL_U1, 0xb416cb20u);
	wr(cc + S3_TPLL_USER_CTL, 0x00008400u); /* post_div_even=/2 (600M), post_div_odd=/3 (400M) */
	wr(cc + S3_TPLL_USER_CTL_U, 0x00000002u);
	wr(cc + S3_TPLL_TEST_CTL, 0u);
	wr(cc + S3_TPLL_TEST_CTL_U, 0u);

	wr(cc + S3_TPLL_MODE, rd(cc + S3_TPLL_MODE) & ~S3_TPLL_OUTCTRL);
	wr(cc + S3_TPLL_OPMODE, 0u);            /* PLL_STANDBY */
	wr(cc + S3_TPLL_MODE, rd(cc + S3_TPLL_MODE) | S3_TPLL_RESET_N);

	/* Linux alpha_pll_lucid_evo_enable */
	wr(cc + S3_TPLL_OPMODE, 1u);            /* PLL_RUN */
	bool locked = false;
	for (unsigned i = 0; i < 200u; i++) {
		if ((rd(cc + S3_TPLL_MODE) & S3_TPLL_LOCK_DET) != 0) {
			locked = true;
			break;
		}
		us(10);
	}
	if (!locked) {
		say("s3a: CAMCC PLL0 LOCK TIMEOUT (mode=%#x op=%#x st=%#x)\n",
		    rd(cc + S3_TPLL_MODE), rd(cc + S3_TPLL_OPMODE), rd(cc + S3_TPLL_STATUS));
		wr(cc + S3_TPLL_OPMODE, 0u);
		wr(cc + S3_TPLL_MODE, rd(cc + S3_TPLL_MODE) & ~S3_TPLL_RESET_N);
		return false;
	}
	wr(cc + S3_TPLL_USER_CTL, rd(cc + S3_TPLL_USER_CTL) | S3_TPLL_OUT_MASK);
	wr(cc + S3_TPLL_MODE, rd(cc + S3_TPLL_MODE) | S3_TPLL_OUTCTRL);
	*started_out = true;
	s3_camcc_pll0_on = true;
	say("s3a: CAMCC PLL0 locked @ 1200/600/400 MHz (mode=%#x uctl=%#x L=%#x)\n",
	    rd(cc + S3_TPLL_MODE), rd(cc + S3_TPLL_USER_CTL), rd(cc + S3_TPLL_L_VAL));
	return true;
}

static void
s3_camcc_pll0_down(vm_offset_t cc)
{
	if (cc == 0) {
		return;
	}
	wr(cc + S3_TPLL_MODE, rd(cc + S3_TPLL_MODE) & ~S3_TPLL_OUTCTRL);
	wr(cc + S3_TPLL_USER_CTL, rd(cc + S3_TPLL_USER_CTL) & ~S3_TPLL_OUT_MASK);
	wr(cc + S3_TPLL_OPMODE, 0u);
	wr(cc + S3_TPLL_MODE, rd(cc + S3_TPLL_MODE) & ~S3_TPLL_RESET_N);
}

static void
s3_clocks_down(struct s3_clk_state *st)
{
	if (s2_camcc_va != 0 && s2_gcc_va != 0 &&
	    (rd(s2_gcc_va + 0x26004u) & (1u << 31)) == 0) {
		for (int i = (int)(sizeof(st->camcc) / sizeof(st->camcc[0])) - 1; i >= 0; i--) {
			if (st->camcc[i].changed) {
				wr(s2_camcc_va + st->camcc[i].off, st->camcc[i].orig);
				st->camcc[i].changed = false;
			}
		}
		for (int i = (int)(sizeof(st->rcgs) / sizeof(st->rcgs[0])) - 1; i >= 0; i--) {
			if (st->rcgs[i].changed) {
				uint32_t cmd = st->rcgs[i].cmd_off;
				wr(s2_camcc_va + cmd + 4u, st->rcgs[i].orig_cfg);
				wr(s2_camcc_va + cmd, rd(s2_camcc_va + cmd) | 1u);
				for (unsigned t = 0; t < 100u && (rd(s2_camcc_va + cmd) & 1u) != 0; t++) {
					us(10);
				}
				wr(s2_camcc_va + cmd, rd(s2_camcc_va + cmd) & ~2u);
				st->rcgs[i].changed = false;
			}
		}
		if (st->pll0_started) {
			s3_camcc_pll0_down(s2_camcc_va);
			st->pll0_started = false;
			s3_camcc_pll0_on = false;
		}
		if (st->gdsc_changed) {
			wr(s2_camcc_va + 0x1134cu, st->gdsc_orig | 1u);
			for (unsigned i = 0; i < 200u && (rd(s2_camcc_va + 0x11350u) & (1u << 16)) != 0; i++) {
				us(10);
			}
			say("s3a: titan_top_gdsc collapsed: gdscr=%#x cfg=%#x\n",
			    rd(s2_camcc_va + 0x1134cu), rd(s2_camcc_va + 0x11350u));
			st->gdsc_changed = false;
			s3_gdsc_on = false;
		}
	}
	if (s2_gcc_va != 0) {
		for (int i = (int)(sizeof(st->gcc) / sizeof(st->gcc[0])) - 1; i >= 0; i--) {
			if (st->gcc[i].changed) {
				wr(s2_gcc_va + st->gcc[i].off, st->gcc[i].orig);
				st->gcc[i].changed = false;
			}
		}
	}
	/*
	 * Release camera/video-only MM1 BCM (`qnm_camnoc_*`/`qns_mem_noc_sf` in Linux sm8750.c).
	 * NEVER zero shared MM0 (`qns_mem_noc_hf`), MC0/SH0, or mmcx.lvl: APSS has a single active-set
	 * RPMh vote with no cross-driver refcount, and MDSS/DPU/DSI0 depend on MMCX + MM0 staying on.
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
	static const struct s3_cbcr_desc gcc_init[7] = {
		{ "gcc_camera_ahb",          0x26004u, false, true,  0u, false },
		{ "gcc_qmip_camera_nrt_ahb", 0x26008u, false, true,  0u, false },
		{ "gcc_qmip_camera_rt_ahb",  0x2600cu, false, true,  0u, false },
		{ "gcc_qmip_camera_cmd_ahb", 0x26010u, false, true,  0u, false },
		{ "gcc_camera_hf_axi",       0x26014u, true,  true,  0u, false },
		{ "gcc_camera_sf_axi",       0x26024u, true,  true,  0u, false },
		{ "gcc_camera_xo",           0x26034u, false, false, 0u, false },
	};
	/* RCG2 CFG = (src << 8) | hid_div (Linux camcc-sm8750.c) */
	static const struct s3_rcg_desc rcg_init[7] = {
		{ "cam_cc_xo_src (19.2M)",           0x11364u, 0x000u, 0u, false }, /* BI_TCXO_AO / 1 */
		{ "cam_cc_slow_ahb_src (80M)",       0x10100u, 0x20eu, 0u, false }, /* PLL0_EVEN(600) / 7.5 */
		{ "cam_cc_fast_ahb_src (300M)",      0x100dcu, 0x203u, 0u, false }, /* PLL0_EVEN(600) / 2 */
		{ "cam_cc_camnoc_rt_axi_src (200M)", 0x112e8u, 0x205u, 0u, false }, /* PLL0_EVEN(600) / 3 */
		{ "cam_cc_cphy_rx_src (400M)",       0x11068u, 0x105u, 0u, false }, /* PLL0_MAIN(1200) / 3 */
		{ "cam_cc_ife_lite_src (400M)",      0x11150u, 0x105u, 0u, false }, /* PLL0_MAIN(1200) / 3 */
		{ "cam_cc_ife_lite_csid_src (400M)", 0x1117cu, 0x105u, 0u, false }, /* PLL0_MAIN(1200) / 3 */
	};
	static const struct s3_cbcr_desc camcc_init[13] = {
		{ "cam_top_ahb",        0x113acu, false, true,  0u, false },
		{ "cam_top_fast_ahb",   0x1139cu, false, true,  0u, false }, /* SM8750 pm_clks cpas_fast_ahb */
		{ "core_ahb",           0x11360u, true,  false, 0u, false }, /* BRANCH_HALT_DELAY */
		{ "qdss_debug_xo",      0x11348u, false, true,  0u, false },
		{ "camnoc_dcd_xo",      0x11320u, false, true,  0u, false },
		{ "camnoc_rt_axi",      0x11300u, false, true,  0u, false },
		{ "camnoc_nrt_axi",     0x11310u, false, true,  0u, false }, /* hwcg_bit=1 */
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
	memcpy(st->gcc, gcc_init, sizeof(gcc_init));
	memcpy(st->rcgs, rcg_init, sizeof(rcg_init));
	memcpy(st->camcc, camcc_init, sizeof(camcc_init));
	(void)PE_parse_boot_argn("cam_probe_mmcx", &mmcx_lvl, sizeof(mmcx_lvl));
	(void)PE_parse_boot_argn("cam_probe_bcm", &vote_bcm, sizeof(vote_bcm));

	/* 1) RPMh XO + MMCX + MMSS NOC BCMs (MM1 on/off for qnm_camnoc_hf; MM0 modest floor) */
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
		uint32_t mm0_bw = (1u << 30) | (1u << 29) | (0x200u << 14) | 0x200u;
		bool mm1_ok = hakios_rpmh_write("MM1", mm1_on);
		bool mm0_ok = hakios_rpmh_write("MM0", mm0_bw);
		st->mm1_voted = mm1_ok;
		say("s3a: RPMh BCM MM1(%#x)=%s MM0(%#x)=%s\n",
		    mm1_on, mm1_ok ? "ok" : "skip", mm0_bw, mm0_ok ? "ok" : "skip");
	}

	/* 2) GCC camera AHB / AXI / XO branches */
	if (s2_gcc_va == 0) {
		s2_gcc_va = ml_io_map(GCC_PHYS, PROBE_GCC_SIZE);
	}
	if (s2_gcc_va == 0) {
		s3a_err = 2u;
		goto fail;
	}
	for (unsigned i = 0; i < sizeof(st->gcc) / sizeof(st->gcc[0]); i++) {
		struct s3_cbcr_desc *b = &st->gcc[i];
		uint32_t before = rd(s2_gcc_va + b->off);
		uint32_t target = before | 1u;

		b->orig = before;
		if (b->clear_hwcg && b->halt_skip) {
			/* Keep HF/SF AXI un-gated while DMA runs */
			target &= ~2u;
		}
		wr(s2_gcc_va + b->off, target);
		b->changed = true;
		if (!b->halt_skip) {
			for (unsigned t = 0; t < 100u && (rd(s2_gcc_va + b->off) & (1u << 31)) != 0; t++) {
				us(10);
			}
			if ((rd(s2_gcc_va + b->off) & (1u << 31)) != 0 && b->clear_hwcg && (before & 2u) != 0) {
				wr(s2_gcc_va + b->off, (before | 1u) & ~2u);
				for (unsigned t = 0; t < 100u && (rd(s2_gcc_va + b->off) & (1u << 31)) != 0; t++) {
					us(10);
				}
			}
		}
		uint32_t after = rd(s2_gcc_va + b->off);
		say("s3a: GCC %s(%#x): %#x -> %#x\n", b->name, b->off, before, after);
		if (i == 0u && (after & (1u << 31)) != 0) {
			say("s3a: gcc_camera_ahb stayed OFF; aborting before cold CAMCC access\n");
			s3a_err = 3u;
			goto fail;
		}
	}

	/* 3) CAMCC titan_top_gdsc (0x0ade0000 + 0x1134c / 0x11350 bit 16 POWER_ON) */
	if (s2_camcc_va == 0) {
		s2_camcc_va = ml_io_map(PROBE_CAMCC_PHYS, PROBE_CAMCC_SIZE);
	}
	if (s2_camcc_va == 0) {
		s3a_err = 4u;
		goto fail;
	}
	st->gdsc_orig = rd(s2_camcc_va + 0x1134cu);
	wr(s2_camcc_va + 0x1134cu, st->gdsc_orig & ~1u);
	st->gdsc_changed = true;
	s3_gdsc_on = true;
	for (unsigned i = 0; i < 500u && (rd(s2_camcc_va + 0x11350u) & (1u << 16)) == 0; i++) {
		us(10);
	}
	if ((rd(s2_camcc_va + 0x11350u) & (1u << 16)) == 0) {
		say("s3a: titan_top_gdsc failed to power on (gdscr=%#x cfg=%#x)\n",
		    rd(s2_camcc_va + 0x1134cu), rd(s2_camcc_va + 0x11350u));
		s3a_err = 5u;
		goto fail;
	}
	say("s3a: titan_top_gdsc ON (gdscr=%#x cfg=%#x)\n",
	    rd(s2_camcc_va + 0x1134cu), rd(s2_camcc_va + 0x11350u));

	/* 4) CAMCC Taycan ELU PLL0 @ 1200 MHz (Even 600 MHz, Odd 400 MHz) */
	if (!s3_camcc_pll0_up(s2_camcc_va, &st->pll0_started)) {
		s3a_err = 6u;
		goto fail;
	}

	/* 5) Configure CAMCC RCG2s */
	for (unsigned i = 0; i < sizeof(st->rcgs) / sizeof(st->rcgs[0]); i++) {
		struct s3_rcg_desc *r = &st->rcgs[i];
		uint32_t cfg_off = r->cmd_off + 4u;
		uint32_t orig = rd(s2_camcc_va + cfg_off);
		uint32_t next = (orig & ~0x371fu) | r->cfg_val;

		r->orig_cfg = orig;
		wr(s2_camcc_va + r->cmd_off, rd(s2_camcc_va + r->cmd_off) | 2u); /* ROOT_EN */
		wr(s2_camcc_va + cfg_off, next);
		r->changed = true;
		wr(s2_camcc_va + r->cmd_off, rd(s2_camcc_va + r->cmd_off) | 1u); /* UPDATE */
		bool done = false;
		for (unsigned t = 0; t < 100u; t++) {
			if ((rd(s2_camcc_va + r->cmd_off) & 1u) == 0) {
				done = true;
				break;
			}
			us(10);
		}
		if (!done) {
			say("s3a: RCG %s (%#x) UPDATE TIMEOUT (cmd=%#x cfg=%#x)\n",
			    r->name, r->cmd_off, rd(s2_camcc_va + r->cmd_off), rd(s2_camcc_va + cfg_off));
			s3a_err = 7u;
			goto fail;
		}
	}

	/* 6) Enable CAMCC CBCR branches */
	unsigned on_cnt = 0;
	for (unsigned i = 0; i < sizeof(st->camcc) / sizeof(st->camcc[0]); i++) {
		struct s3_cbcr_desc *b = &st->camcc[i];
		uint32_t before = rd(s2_camcc_va + b->off);

		b->orig = before;
		wr(s2_camcc_va + b->off, before | 1u);
		b->changed = true;
		if (b->halt_skip) {
			us(50);
			on_cnt++;
			continue;
		}
		for (unsigned t = 0; t < 100u && (rd(s2_camcc_va + b->off) & (1u << 31)) != 0; t++) {
			us(10);
		}
		if ((rd(s2_camcc_va + b->off) & (1u << 31)) != 0 && b->clear_hwcg && (before & 2u) != 0) {
			wr(s2_camcc_va + b->off, (before | 1u) & ~2u);
			for (unsigned t = 0; t < 100u && (rd(s2_camcc_va + b->off) & (1u << 31)) != 0; t++) {
				us(10);
			}
		}
		uint32_t after = rd(s2_camcc_va + b->off);
		if ((after & (1u << 31)) != 0) {
			say("s3a: CAMCC %s(%#x) STILL OFF (%#x -> %#x)\n", b->name, b->off, before, after);
			s3a_err = 8u;
			goto fail;
		}
		on_cnt++;
	}
	say("s3a: CAMCC clocks ON (7 RCGs, %u/13 CBCRs running)\n", on_cnt);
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
	/* 2) Stop CSID-Lite 0 RDI0 & RX */
	if (s3_csid_va != 0) {
		wr(s3_csid_va + S3_CSID_RDI0_CTRL, 0u);
		wr(s3_csid_va + S3_CSID_RDI0_CFG0, rd(s3_csid_va + S3_CSID_RDI0_CFG0) & ~(1u << 31));
		wr(s3_csid_va + S3_CSID_CSI2_RX_CFG0, 0u);
		wr(s3_csid_va + S3_CSID_TOP_IRQ_MASK, 0u);
		wr(s3_csid_va + S3_CSID_BUF_DONE_IRQ_MASK, 0u);
		wr(s3_csid_va + S3_CSID_CSI2_RX_IRQ_MASK, 0u);
		wr(s3_csid_va + S3_CSID_RDI0_IRQ_MASK, 0u);
	}
	/* 3) Stop IFE-Lite 0 WM0 (vfe_wm_stop) */
	if (s3_vfe_va != 0) {
		wr(s3_vfe_va + S3_VFE_BUS_WM0_CFG, 0u);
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

enum s3b_phy_param_type {
	S3B_PHY_DEF = 0,
	S3B_PHY_SETTLE = 1,
	S3B_PHY_SKEW = 2,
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
	bool mmcx_voted;
	bool mm1_voted;
	bool gdsc_changed;
	uint32_t gdsc_orig;
	bool camcc_pll0_started;
	bool mclkcc_ctl_changed;
	uint32_t sleep_orig;
	uint32_t ctl4100_orig;
	uint32_t ctl410c_orig;
	bool mclk_pll0_on;
	bool use_24mhz;
	struct s3_cbcr_desc gcc[8];
	struct s3_rcg_desc rcgs[8];
	struct s3_cbcr_desc camcc[15];
};

static struct s3b_clk_state s3b_clk_ctx;

static void
s3b_clocks_down(struct s3b_clk_state *st)
{
	if (s2_mclkcc_va != 0 && s2_gcc_va != 0 &&
	    (rd(s2_gcc_va + 0xa0004u) & (1u << 31)) == 0) {
		wr(s2_mclkcc_va + S2_MCLK0_CBCR, rd(s2_mclkcc_va + S2_MCLK0_CBCR) & ~1u);
		wr(s2_mclkcc_va + S2_MCLK0_RCG + S2_RCG_CMD, rd(s2_mclkcc_va + S2_MCLK0_RCG + S2_RCG_CMD) & ~2u);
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
	if (s2_camcc_va != 0 && s2_gcc_va != 0 &&
	    (rd(s2_gcc_va + 0x26004u) & (1u << 31)) == 0) {
		for (int i = (int)(sizeof(st->camcc) / sizeof(st->camcc[0])) - 1; i >= 0; i--) {
			if (st->camcc[i].changed) {
				wr(s2_camcc_va + st->camcc[i].off, st->camcc[i].orig);
				st->camcc[i].changed = false;
			}
		}
		for (int i = (int)(sizeof(st->rcgs) / sizeof(st->rcgs[0])) - 1; i >= 0; i--) {
			if (st->rcgs[i].changed) {
				uint32_t cmd = st->rcgs[i].cmd_off;
				wr(s2_camcc_va + cmd + 4u, st->rcgs[i].orig_cfg);
				wr(s2_camcc_va + cmd, rd(s2_camcc_va + cmd) | 1u);
				for (unsigned t = 0; t < 100u && (rd(s2_camcc_va + cmd) & 1u) != 0; t++) {
					us(10);
				}
				wr(s2_camcc_va + cmd, rd(s2_camcc_va + cmd) & ~2u);
				st->rcgs[i].changed = false;
			}
		}
		if (st->camcc_pll0_started) {
			s3_camcc_pll0_down(s2_camcc_va);
			st->camcc_pll0_started = false;
			s3_camcc_pll0_on = false;
		}
		if (st->gdsc_changed) {
			wr(s2_camcc_va + 0x1134cu, st->gdsc_orig | 1u);
			for (unsigned i = 0; i < 200u && (rd(s2_camcc_va + 0x11350u) & (1u << 16)) != 0; i++) {
				us(10);
			}
			say("s3b: titan_top_gdsc collapsed: gdscr=%#x cfg=%#x\n",
			    rd(s2_camcc_va + 0x1134cu), rd(s2_camcc_va + 0x11350u));
			st->gdsc_changed = false;
			s3_gdsc_on = false;
		}
	}
	if (s2_gcc_va != 0) {
		for (int i = (int)(sizeof(st->gcc) / sizeof(st->gcc[0])) - 1; i >= 0; i--) {
			if (st->gcc[i].changed) {
				wr(s2_gcc_va + st->gcc[i].off, st->gcc[i].orig);
				st->gcc[i].changed = false;
			}
		}
	}
	/*
	 * Release camera/video-only MM1 BCM only.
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
s3b_cbcr_enable(vm_offset_t base, struct s3_cbcr_desc *b, const char *log_prefix)
{
	uint32_t before = rd(base + b->off);
	uint32_t target = before | 1u;

	b->orig = before;
	if (b->clear_hwcg && b->halt_skip) {
		target &= ~2u;
	}
	wr(base + b->off, target);
	b->changed = true;
	if (b->halt_skip) {
		us(50);
		if (log_prefix != NULL) {
			say("%s %s(%#x): %#x -> %#x\n", log_prefix, b->name, b->off, before, rd(base + b->off));
		}
		return true;
	}
	for (unsigned t = 0; t < 100u && (rd(base + b->off) & (1u << 31)) != 0; t++) {
		us(10);
	}
	if ((rd(base + b->off) & (1u << 31)) != 0 && b->clear_hwcg && (before & 2u) != 0) {
		wr(base + b->off, (before | 1u) & ~2u);
		for (unsigned t = 0; t < 100u && (rd(base + b->off) & (1u << 31)) != 0; t++) {
			us(10);
		}
	}
	uint32_t after = rd(base + b->off);
	if (log_prefix != NULL) {
		say("%s %s(%#x): %#x -> %#x\n", log_prefix, b->name, b->off, before, after);
	}
	return (after & (1u << 31)) == 0;
}

static bool
s3b_rcg2_set(vm_offset_t base, struct s3_rcg_desc *r)
{
	uint32_t cfg_off = r->cmd_off + 4u;
	uint32_t orig = rd(base + cfg_off);
	uint32_t next = (orig & ~0x371fu) | r->cfg_val;

	r->orig_cfg = orig;
	wr(base + r->cmd_off, rd(base + r->cmd_off) | 2u); /* ROOT_EN */
	wr(base + cfg_off, next);
	r->changed = true;
	wr(base + r->cmd_off, rd(base + r->cmd_off) | 1u); /* UPDATE */
	for (unsigned t = 0; t < 100u; t++) {
		if ((rd(base + r->cmd_off) & 1u) == 0) {
			return true;
		}
		us(10);
	}
	return false;
}

static bool
s3b_clocks_up(struct s3b_clk_state *st)
{
	static const struct s3_cbcr_desc gcc_init[8] = {
		{ "gcc_camera_ahb",          0x26004u, false, true,  0u, false },
		{ "gcc_qmip_camera_nrt_ahb", 0x26008u, false, true,  0u, false },
		{ "gcc_qmip_camera_rt_ahb",  0x2600cu, false, true,  0u, false },
		{ "gcc_qmip_camera_cmd_ahb", 0x26010u, false, true,  0u, false },
		{ "gcc_camera_hf_axi",       0x26014u, true,  true,  0u, false },
		{ "gcc_camera_sf_axi",       0x26024u, true,  true,  0u, false },
		{ "gcc_camera_xo",           0x26034u, false, false, 0u, false },
		{ "gcc_cambist_mclk_ahb",    0xa0004u, false, true,  0u, false },
	};
	static const struct s3_rcg_desc rcg_init[8] = {
		{ "cam_cc_xo_src (19.2M)",            0x11364u, 0x000u, 0u, false },
		{ "cam_cc_slow_ahb_src (80M)",        0x10100u, 0x20eu, 0u, false },
		{ "cam_cc_fast_ahb_src (300M)",       0x100dcu, 0x203u, 0u, false },
		{ "cam_cc_camnoc_rt_axi_src (200M)",  0x112e8u, 0x205u, 0u, false },
		{ "cam_cc_cphy_rx_src (400M)",        0x11068u, 0x105u, 0u, false },
		{ "cam_cc_csi0phytimer_src (400M)",   0x10000u, 0x105u, 0u, false }, /* PLL0_MAIN(1200) / 3 */
		{ "cam_cc_ife_lite_src (400M)",       0x11150u, 0x105u, 0u, false },
		{ "cam_cc_ife_lite_csid_src (400M)",  0x1117cu, 0x105u, 0u, false },
	};
	static const struct s3_cbcr_desc camcc_init[15] = {
		{ "cam_top_ahb",        0x113acu, false, true,  0u, false },
		{ "cam_top_fast_ahb",   0x1139cu, false, true,  0u, false },
		{ "core_ahb",           0x11360u, true,  false, 0u, false },
		{ "qdss_debug_xo",      0x11348u, false, true,  0u, false },
		{ "camnoc_dcd_xo",      0x11320u, false, true,  0u, false },
		{ "camnoc_rt_axi",      0x11300u, false, true,  0u, false },
		{ "camnoc_nrt_axi",     0x11310u, false, true,  0u, false },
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
	memcpy(st->gcc, gcc_init, sizeof(gcc_init));
	memcpy(st->rcgs, rcg_init, sizeof(rcg_init));
	memcpy(st->camcc, camcc_init, sizeof(camcc_init));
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
		uint32_t mm0_bw = (1u << 30) | (1u << 29) | (0x200u << 14) | 0x200u;
		bool mm1_ok = hakios_rpmh_write("MM1", mm1_on);
		bool mm0_ok = hakios_rpmh_write("MM0", mm0_bw);
		st->mm1_voted = mm1_ok;
		say("s3b: RPMh BCM MM1(%#x)=%s MM0(%#x)=%s\n",
		    mm1_on, mm1_ok ? "ok" : "FAIL", mm0_bw, mm0_ok ? "ok" : "FAIL");
	}

	/* 2) GCC camera + cambist_mclk AHB/AXI/XO branches */
	if (s2_gcc_va == 0) {
		s2_gcc_va = ml_io_map(GCC_PHYS, PROBE_GCC_SIZE);
	}
	if (s2_gcc_va == 0) {
		say("s3b: GCC map failed\n");
		s3b_err = 2u;
		goto fail;
	}
	for (unsigned i = 0; i < (sizeof(st->gcc) / sizeof(st->gcc[0])); i++) {
		if (!s3b_cbcr_enable(s2_gcc_va, &st->gcc[i], "s3b: GCC")) {
			say("s3b: aborting on cold GCC %s (%#x)\n", st->gcc[i].name, st->gcc[i].off);
			s3b_err = 3u;
			goto fail;
		}
	}

	/* 3) CAMCC titan_top_gdsc */
	if (s2_camcc_va == 0) {
		s2_camcc_va = ml_io_map(PROBE_CAMCC_PHYS, PROBE_CAMCC_SIZE);
	}
	if (s2_camcc_va == 0) {
		say("s3b: CAMCC map failed\n");
		s3b_err = 4u;
		goto fail;
	}
	st->gdsc_orig = rd(s2_camcc_va + 0x1134cu);
	wr(s2_camcc_va + 0x1134cu, st->gdsc_orig & ~1u);
	st->gdsc_changed = true;
	s3_gdsc_on = true;
	for (unsigned i = 0; i < 200u && (rd(s2_camcc_va + 0x11350u) & (1u << 16)) == 0; i++) {
		us(10);
	}
	bool gdsc_ok = (rd(s2_camcc_va + 0x11350u) & (1u << 16)) != 0;
	s2_gdsc_ok = gdsc_ok ? 1u : 0u;
	if (!gdsc_ok) {
		say("s3b: titan_top_gdsc failed to power on (gdscr=%#x cfg=%#x)\n",
		    rd(s2_camcc_va + 0x1134cu), rd(s2_camcc_va + 0x11350u));
		s3b_err = 5u;
		goto fail;
	}
	say("s3b: titan_top_gdsc ON (gdscr=%#x cfg=%#x)\n",
	    rd(s2_camcc_va + 0x1134cu), rd(s2_camcc_va + 0x11350u));

	/* 4) CAMBISTMCLKCC (0x01760000) + Rivian ELU PLL0 @ 960 MHz for 24 MHz MCLK0 */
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
	wr(s2_mclkcc_va + 0x4100, st->ctl4100_orig | 1u);
	wr(s2_mclkcc_va + 0x410c, st->ctl410c_orig | 1u);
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

	/* 5) CAMCC Taycan ELU PLL0 (1200/600/400 MHz) + 8 RCG2s + 15 CBCRs (incl. CSIPHY0) */
	if (!s3_camcc_pll0_up(s2_camcc_va, &st->camcc_pll0_started)) {
		s3b_err = 7u;
		goto fail;
	}
	for (unsigned i = 0; i < (sizeof(st->rcgs) / sizeof(st->rcgs[0])); i++) {
		if (!s3b_rcg2_set(s2_camcc_va, &st->rcgs[i])) {
			say("s3b: RCG2 %s (%#x) UPDATE TIMEOUT\n", st->rcgs[i].name, st->rcgs[i].cmd_off);
			s3b_err = 8u;
			goto fail;
		}
	}
	for (unsigned i = 0; i < (sizeof(st->camcc) / sizeof(st->camcc[0])); i++) {
		if (!s3b_cbcr_enable(s2_camcc_va, &st->camcc[i], NULL)) {
			say("s3b: CAMCC CBCR %s (%#x) HALTED (val=%#x)\n",
			    st->camcc[i].name, st->camcc[i].off, rd(s2_camcc_va + st->camcc[i].off));
			s3b_err = 9u;
			goto fail;
		}
	}
	say("s3b: CAMCC clocks ON (8 RCGs, 15/15 CBCRs incl. csi0phytimer/csiphy0)\n");
	return true;

fail:
	s3b_clocks_down(st);
	return false;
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
s3b_capture_frames(uint64_t pa0, uint64_t pa1, uint32_t target, uint32_t timeout_ms,
    uint32_t *cur_slot_io, uint32_t *last_slot_out, uint32_t *sof_out, uint32_t *eof_out,
    uint32_t *rup_out, uint32_t *top_out, uint32_t *rx_out, uint32_t *rdi_out)
{
	uint32_t done = 0u;
	uint32_t cur = *cur_slot_io;
	uint32_t last = cur;
	uint32_t sof = 0u, eof = 0u, rup = 0u;
	uint32_t acc_top = 0u, acc_rx = 0u, acc_rdi = 0u;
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
 * Shutdown / reboot / panic quiesce (one CPU, interrupts off, no locks, no sleeping, no RPMh):
 * complete no-op when cam_probe=0/1 or Stage 2/3A/3B already powered down cleanly.
 * Hook point in osfmk/arm64/loader_return.c: declare beside hakios_dada_audio_quiesce() (L62)
 * and call right after hakios_dada_audio_quiesce() (L539).
 */
void hakios_dada_camera_quiesce(void);

void
hakios_dada_camera_quiesce(void)
{
	__atomic_store_n(&cam_quiescing, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&nx_export_ready, 0u, __ATOMIC_RELEASE);
	uint32_t s2_act = __atomic_load_n(&s2_hw_active, __ATOMIC_ACQUIRE);
	uint32_t s3_act = __atomic_load_n(&s3_hw_active, __ATOMIC_ACQUIRE);
	uint32_t s3b_act = __atomic_load_n(&s3b_hw_active, __ATOMIC_ACQUIRE);
	if (s2_act == 0u && s3_act == 0u && s3b_act == 0u) {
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
	}
	if (s3_act != 0u || s3b_act != 0u) {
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
				wr(s3_csid_va + S3_CSID_CSI2_RX_CFG0, 0u);
			}
			if (s3_vfe_va != 0 && (rd(s2_camcc_va + 0x11168u) & (1u << 31)) == 0) {
				wr(s3_vfe_va + S3_VFE_BUS_WM0_CFG, 0u);
			}
			__atomic_store_n(&s3_streaming, 0u, __ATOMIC_RELEASE);
			s3_spin_us(100);
		}
		if (__atomic_load_n(&s3b_csiphy0_active, __ATOMIC_ACQUIRE) != 0u &&
		    s3b_csiphy0_va != 0 && camcc_hot &&
		    (rd(s2_camcc_va + 0x11350u) & (1u << 16)) != 0 &&
		    (rd(s2_camcc_va + 0x1001cu) & (1u << 31)) == 0) {
			wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL33, 0u);
			wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL35, 0u);
			wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL7, 0u);
			wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL6, 0u);
			wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL5, 0u);
			wr(s3b_csiphy0_va + S3B_CSIPHY_CMN_CTRL0, 0x01u);
			__atomic_store_n(&s3b_csiphy0_active, 0u, __ATOMIC_RELEASE);
		}
		if (__atomic_load_n(&s3_smmu_active, __ATOMIC_ACQUIRE) != 0 &&
		    s3_smmu_va != 0 && s3_smmu_slot != ~0u) {
			/* Clear SMR VALID=0 ONLY; never write S2CR back to 0 (QHEE/CB0 SError on SM8750) */
			wr(s3_smmu_va + S3_SMMU_SMR(s3_smmu_slot), 0u);
			(void)rd(s3_smmu_va + S3_SMMU_SMR(s3_smmu_slot));
			__atomic_store_n(&s3_smmu_active, 0u, __ATOMIC_RELEASE);
			s3_smmu_slot = ~0u;
		}
		if (s3b_act != 0u) {
			if (s2_mclkcc_va != 0 && s2_gcc_va != 0 &&
			    (rd(s2_gcc_va + 0xa0004u) & (1u << 31)) == 0) {
				wr(s2_mclkcc_va + S2_MCLK0_CBCR, rd(s2_mclkcc_va + S2_MCLK0_CBCR) & ~1u);
				wr(s2_mclkcc_va + S2_MCLK0_RCG + S2_RCG_CMD, rd(s2_mclkcc_va + S2_MCLK0_RCG + S2_RCG_CMD) & ~2u);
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
		}
		if (camcc_hot) {
			if (s3_camcc_pll0_on) {
				s3_camcc_pll0_down(s2_camcc_va);
				s3_camcc_pll0_on = false;
			}
			if (s3_gdsc_on) {
				wr(s2_camcc_va + 0x1134cu, rd(s2_camcc_va + 0x1134cu) | 1u);
				s3_gdsc_on = false;
			}
		}
		__atomic_store_n(&s3_hw_active, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&s3b_hw_active, 0u, __ATOMIC_RELEASE);
	}
	__atomic_store_n(&s2_quiesced, 1u, __ATOMIC_RELEASE);
	say("quiesce: camera blocks/CSIPHY/PLL/reset/SMMU/GDSC safely gated off\n");
}

static int
sysctl_nx789j_cam_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	static const char *const state_names[] = { "idle", "running", "done", "refused", "aborted" };
	char buf[640];
	const char *dev = hakios_soc_device();
	uint32_t sc = __atomic_load_n(&cam_state_code, __ATOMIC_ACQUIRE);
	const char *st = sc < (sizeof(state_names) / sizeof(state_names[0])) ? state_names[sc] : "unknown";
	int n;
	size_t len;

	n = snprintf(buf, sizeof(buf),
	    "dev=%s mode=%u state=%s cmddb=%u/16 pm8010m=%u smmu_smr=%u/%u smmu_cb=%u/%u "
	    "gdsc=%u pll0=%u mclk_khz=%u s3_id=0x%02x s3_ok=%u s3_mclk=%u s3_bus=%u/%u "
	    "s0_id=0x%04x s0_ok=%u s0_mclk=%u s0_bus=%u/%u "
	    "s3a_tpg=0x%x s3a_csid=0x%x s3a_vfe=0x%x s3a_frames=%u s3a_nz=%u s3a_bars=%u "
	    "s3a_fnv=0x%08x s3a_sf=0x%x s3a_ok=%u s3a_err=%u "
	    "s3b_ok=%u s3b_pat_frames=%u s3b_scene_frames=%u s3b_fnv=0x%08x s3b_err=%u "
	    "active=%u q=%u",
	    dev != NULL ? dev : "unknown", cam_probe_mode, st,
	    s1_cmddb_found, s1_pm8010m_cnt,
	    s1_smmu_free_smr, s1_smmu_total_smr, s1_smmu_free_cb, s1_smmu_total_cb,
	    s2_gdsc_ok, s2_pll0_locked, s2_mclk_khz,
	    s2_s3_id, s2_s3_ok, s2_s3_mclk_ones, s2_s3_bus_idle & 1u, (s2_s3_bus_idle >> 1) & 1u,
	    s2_s0_id, s2_s0_ok, s2_s0_mclk_ones, s2_s0_bus_idle & 1u, (s2_s0_bus_idle >> 1) & 1u,
	    s3a_tpgver, s3a_csidver, s3a_vfever, s3a_frames, s3a_nz_pct, s3a_bars,
	    s3a_fnv, s3a_smmu_fault, s3a_ok, s3a_err,
	    s3b_ok, s3b_pat_frames, s3b_scene_frames, s3b_fnv, s3b_err,
	    (__atomic_load_n(&s2_hw_active, __ATOMIC_ACQUIRE) |
	     __atomic_load_n(&s3_hw_active, __ATOMIC_ACQUIRE) |
	     __atomic_load_n(&s3b_hw_active, __ATOMIC_ACQUIRE)),
	    __atomic_load_n(&s2_quiesced, __ATOMIC_ACQUIRE));
	len = (n < 0) ? 0 : ((size_t)n >= sizeof(buf) ? sizeof(buf) - 1 : (size_t)n);
	return SYSCTL_OUT(req, buf, len + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_cam_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_cam_stats, "A", "NX789J SM8750 camera Stage 1/2/3A/3B probe stats");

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
	if (probe > 4u) {
		cam_probe_mode = probe;
		__atomic_store_n(&cam_state_code, 3u, __ATOMIC_RELEASE);
		say("refusing unsupported cam_probe=%u (valid: 1=zero-write, 2=stage2 chip-id, 3=stage3a tpg, 4=stage3b ov02f10)\n", probe);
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
