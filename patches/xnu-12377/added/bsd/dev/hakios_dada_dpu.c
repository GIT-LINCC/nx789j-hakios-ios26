/*
 * The Xiaomi 15's (dada) display controller showing iOS's frames from buffers of its own, flipped, instead of the
 * CPU scaling every frame into the boot loader's panel memory (MiniIOMobileFramebuffer.cpp drawLayer: 1206x2622
 * filtered onto 1200x2670 in device memory, 9-10 ms a frame on three processors).
 *
 * Data A Live's way for the Xiaomi 17 Pro (pandora_dpu.c, patches 0215/0217) is the display reading iOS's surfaces
 * where they are, through page tables of its own in the display stream's SMMU bank. Here the same bank (2, apps SMMU,
 * stream 0x800) faults at the first fetch whatever the tables (runs scan6-scan11: kernel memory or the loader's
 * memory below 4 GB, 32- or 48-bit input, walks cached or not): the hypervisor lets the display reach the
 * continuous-splash region alone (DT splash_region 0xfc800000, 43 MiB; smmu_sde_iommu_region_partition), so the bank
 * stays the loader's, untranslating, and the display reads physical addresses in that region only.
 *
 * So: the boot framebuffer is the region's first 12.8 MB, and two buffers of a whole iOS frame follow it. A frame is
 * copied unscaled into the buffer not on screen -- one plain copy of its rows, no filtering -- and the source pipes are
 * pointed at it; the display does the rest: 3 columns cut off each side, 24 rows of border above and below. The
 * flush is latched at the panel's next refresh, so nothing tears.
 *
 * SM8750's MDSS (DT mdss_mdp@ae00000) has a DPU 12.0. Offsets are mainline Linux's (drivers/gpu/drm/msm/disp/dpu1:
 * catalog/dpu_12_0_sm8750.h, dpu_hw_sspp.c, dpu_hw_ctl.c), which count from the "mdp" block at MDSS + 0x1000, and
 * agree with the phone's DT (qcom,sde-sspp-off 0x5000.., qcom,sde-ctl-off 0x16000..). What the loader left (run
 * scan5): CTL0 drives INTF1 (DSI0, command mode refreshing itself), VIG0 and VIG1 each fetch 600 of the panel's 1200
 * columns of the framebuffer at 0xfc800000 (rows of 4800 bytes), source split over LM0 and LM1.
 *
 * Boot-args: dadascan=1 (dada-ios.sh): a look at the display controller (logged, "ddpu:") and the flipped buffers;
 * dadascan=2, the look alone; dadascan=3, the clocks alone.
 */
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/startup.h>
#include <kern/thread.h>
#include <kern/thread_call.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/kauth.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

#include "hakios_soc.h"         /* which phone is this (the panel commands below are nx789j's) */
#include "redwood_fb.h"

static bool
dpu_is_nx789j_board(void)
{
	const char *dev = hakios_soc_device();

	return dev != NULL && strcmp(dev, "nx789j") == 0;
}

/* ---- Pure v58-w7 NX789J DPU cmdline-diet default helpers (host-testable, FP_ARITH=0) --------- */
static inline uint32_t
dpu_nx_panel_hz(bool has_arg, uint32_t arg_val, bool is_nx789j)
{
	return has_arg ? arg_val : (is_nx789j ? 120u : 0u);
}

static inline uint32_t
dpu_nx_boot_bl(bool has_arg, uint32_t arg_val, bool is_nx789j)
{
	return has_arg ? arg_val : (is_nx789j ? 900u : 0u);
}

static inline uint32_t
dpu_nx_scan_mode(bool has_arg, uint32_t arg_val, bool is_nx789j)
{
	return has_arg ? arg_val : (is_nx789j ? 1u : 0u);
}
/* ---- End pure v58-w7 NX789J DPU cmdline-diet default helpers --------------------------------- */
#define say(...) redwood_tl("ddpu: " __VA_ARGS__)
extern void redwood_tl(const char *format, ...) __printflike(1, 2);
extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_wcomb(vm_offset_t phys_addr, vm_size_t size);
extern boolean_t pmap_valid_address(uint64_t pa);
extern void IOSleep(unsigned int milliseconds);

#define MDSS_PHYS               0x0ae00000UL
#define MDSS_SIZE               0x94000UL
#define MDP                     0x1000u
#define CTL(n)                  (MDP + 0x15000u + 0x1000u * (n))
#define CTL_LAYER(n)            (4u * (n))
#define CTL_TOP                 0x014
#define CTL_FLUSH               0x018
#define CTL_START               0x01c
#define CTL_INTF_ACTIVE         0x0f4
#define CTL_FETCH_PIPE_ACTIVE   0x0fc
#define CTL_FLUSH_CTL           (1u << 17)
#define LM(n)                   (MDP + 0x44000u + 0x1000u * (n))
#define INTF(n)                 (MDP + 0x34000u + 0x1000u * (n))
#define INTF_FRAME_COUNT            0x0ac
#define INTF_TEAR_TEAR_CHECK_EN     0x284
#define INTF_TEAR_SYNC_CONFIG_VSYNC 0x288
#define INTF_TEAR_SYNC_CONFIG_HEIGHT 0x28c
#define INTF_TEAR_SYNC_WRCOUNT      0x290
#define INTF_TEAR_VSYNC_INIT_VAL    0x294
#define INTF_TEAR_INT_COUNT_VAL     0x298
#define INTF_TEAR_SYNC_THRESH       0x29c
#define INTF_TEAR_START_POS         0x2a0
#define INTF_TEAR_OUT_LINE_COUNT    0x2ac
#define INTF_TEAR_LINE_COUNT        0x2b0
#define INTF_TEAR_AUTOREFRESH_CONFIG 0x2b4

#define DSI0_PHYS                   0x0ae94000UL
#define DSI0_SIZE                   0x1000UL
#define SSPP_SRC_SIZE           0x00
#define SSPP_SRC_XY             0x08
#define SSPP_OUT_SIZE           0x0c
#define SSPP_OUT_XY             0x10
#define SSPP_SRC0_ADDR          0x14
#define SSPP_YSTRIDE0           0x24
#define SSPP_SRC_FORMAT         0x30
#define SSPP_UNPACK             0x34
#define SSPP_OP_MODE            0x38
#define SSPP_FETCH_CONFIG       0x48

#define SPLASH_PHYS             0xfc800000UL    /* DT splash_region: what the display may read */
#define SPLASH_SIZE             0x2b00000UL
#define BUFFERS_COPY            2               /* legacy CPU copy scanout always uses slots 0..1 */
#define BUFFERS                 3               /* max zero-copy slots: [0xfd500000, 0xfe200000, 0xfc800000] */
#define PIPES                   10u

static const struct {
	const char *name;
	uint32_t base;
	uint32_t flush;
} sspp[PIPES] = {
	{ "vig0", 0x4000, 1u << 0 }, { "vig1", 0x6000, 1u << 1 }, { "vig2", 0x8000, 1u << 2 }, { "vig3", 0xa000, 1u << 18 },
	{ "dma0", 0x24000, 1u << 11 }, { "dma1", 0x26000, 1u << 12 }, { "dma2", 0x28000, 1u << 24 },
	{ "dma3", 0x2a000, 1u << 25 }, { "dma4", 0x2c000, 1u << 13 }, { "dma5", 0x2e000, 1u << 14 },
};
static const uint32_t saved_regs[] = { SSPP_SRC_SIZE, SSPP_SRC_XY, SSPP_OUT_SIZE, SSPP_OUT_XY, SSPP_SRC0_ADDR, SSPP_YSTRIDE0 };
#define SAVED (sizeof(saved_regs) / sizeof(saved_regs[0]))

static struct {
	bool ready, on_panel, need_start;
	bool boot_fb_free;              /* true only after >=1 flip off boot_fb has been latched by DPU TE */
	vm_offset_t mdss;
	uint32_t ctl, pipes, flush;
	uint32_t saved[PIPES][SAVED];
	uint32_t panel_w, panel_h;
	uint32_t boot_fb_pa;            /* boot framebuffer physical address (0xfc800000) */
	uint32_t buffer_pa[BUFFERS], buffer_bytes;
	uint8_t *buffer[BUFFERS];
	uint32_t zc_slots;              /* active zero-copy slot count (2 or 3) */
	int shown;                      /* the buffer on screen, -1: the boot framebuffer */
	uint32_t stride, w, h;          /* ... and the picture in it */
	uint64_t shows, waits_long, zc_shows;
	uint32_t zc_claimed;            /* bitmask of zc_slots currently backing live zero-copy IOSurfaces */
	bool splash_nc_armed;           /* true once pmap.c hakios_splash_nc_lo/hi maps buffer_pa[] as Normal-NC */
	bool zc_nc_warned;
	bool pending;                   /* a flip kicked and not yet seen taken (dadascan_async) */
	uint32_t saved_vsync, saved_ar;
	bool tear_modified;
} sc;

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

static inline uint32_t
dpu(uint32_t off)
{
	return rd(sc.mdss + off);
}

/* ---- the display block's clocks ------------------------------------------------------------------------------------- */

/*
 * The boot loader leaves the display scanning out but its register clocks may be off: a read of the display
 * controller then never completes and the board resets (runs scan1, scan2: gone 14 s into the boot, no log). So
 * first the clocks its registers need, as Linux's drivers/clk/qcom/dispcc-sm8750.c and gcc-sm8750.c name them:
 * GCC_DISP_AHB_CLK (the clock controller's own registers), then in DISPCC the MDSS power domain must be on and the
 * AHB, MDP and vsync branches are turned on if they are not. False: leave the display controller alone.
 */
#define GCC_DISP_AHB_CBCR       0x127004UL
#define DISPCC_PHYS             0x0af00000UL
#define DISPCC_SIZE             0x10000UL
#define MDSS_GDSCR              0x9000
#define MDSS_INT2_GDSCR         0xb000  /* upstream Linux dispcc-sm8750.c: mdss_int2_gdsc (0xa000 block) */
#define CBCR_OFF                (1u << 31)

static bool
branch_on(vm_offset_t cbcr, const char *name, bool needed, bool verbose)
{
	uint32_t was = rd(cbcr), now;
	bool ok;

	if (!(was & 1)) {
		wr(cbcr, was | 1);
	}
	for (int i = 0; i < 200 && (rd(cbcr) & CBCR_OFF); i++) {
		delay(5);
	}
	now = rd(cbcr);
	/* (under hardware control, bit 1, a branch reads off while nothing asks for it: it is on when something does) */
	ok = !(now & CBCR_OFF) || (now & 2);
	if (verbose || (needed && !ok)) {
		say("%s %08x -> %08x\n", name, was, now);
	}
	return ok;
}

static bool
clocks(bool verbose)
{
	static const struct {
		uint32_t off;
		const char *name;
		bool needed;
		bool int2_domain;
	} branches[] = {
		{ 0x80b0, "disp_cc_mdss_ahb_clk", true, false },
		{ 0xc004, "disp_cc_mdss_non_gdsc_ahb_clk", false, false },
		{ 0xa028, "disp_cc_mdss_ahb1_clk", false, true },
		{ 0x8010, "disp_cc_mdss_mdp_clk", true, false },
		{ 0x8030, "disp_cc_mdss_vsync_clk", false, false },
	};
	vm_offset_t gcc = ml_io_map(GCC_DISP_AHB_CBCR & ~0xfffUL, 0x1000), dispcc;
	uint32_t gdsc, int2_gdsc;
	bool int2_on;

	if (gcc == 0 || !branch_on(gcc + (GCC_DISP_AHB_CBCR & 0xfff), "gcc_disp_ahb_clk", true, verbose)) {
		return false;
	}
	dispcc = ml_io_map(DISPCC_PHYS, DISPCC_SIZE);
	if (dispcc == 0) {
		return false;
	}
	gdsc = rd(dispcc + MDSS_GDSCR);
	if (verbose || !(gdsc >> 31)) {
		say("mdss_gdsc %08x (%s)\n", gdsc, (gdsc >> 31) ? "on" : "off");
	}
	if (!(gdsc >> 31)) {
		return false;
	}
	int2_gdsc = rd(dispcc + MDSS_INT2_GDSCR);
	int2_on = (int2_gdsc >> 31) != 0u;
	if (verbose) {
		say("mdss_int2_gdsc %08x (%s)\n", int2_gdsc, int2_on ? "on" : "off");
	}
	for (unsigned i = 0; i < sizeof(branches) / sizeof(branches[0]); i++) {
		/* Secondary MDSS_INT2 domain (0xa000, disp_cc_mdss_ahb1_clk) stays halted while MDSS_INT2_GDSC is off */
		if (branches[i].int2_domain && !int2_on) {
			continue;
		}
		if (!branch_on(dispcc + branches[i].off, branches[i].name, branches[i].needed, verbose) && branches[i].needed) {
			return false;
		}
	}
	return true;
}

/* ---- a look at what the boot loader left running ------------------------------------------------------------------ */

static void
look(uint64_t fb)
{
	say("MDSS %08x, DPU %08x; the boot framebuffer at %#llx\n", dpu(0), dpu(MDP), fb);
	for (unsigned n = 0; n < 6; n++) {
		uint32_t c = CTL(n), intf = dpu(c + CTL_INTF_ACTIVE), fetch = dpu(c + CTL_FETCH_PIPE_ACTIVE);

		if (intf == 0 && fetch == 0 && dpu(c + CTL_LAYER(0)) == 0) {
			continue;
		}
		say("ctl%u: layers %08x %08x %08x %08x top %08x flush %08x start %08x intf %08x fetch %08x\n", n,
		    dpu(c + CTL_LAYER(0)), dpu(c + CTL_LAYER(1)), dpu(c + CTL_LAYER(2)), dpu(c + CTL_LAYER(3)), dpu(c + CTL_TOP),
		    dpu(c + CTL_FLUSH), dpu(c + CTL_START), intf, fetch);
	}
	for (unsigned p = 0; p < PIPES; p++) {
		uint32_t b = MDP + sspp[p].base;

		if (dpu(b + SSPP_SRC0_ADDR) == 0 && dpu(b + SSPP_SRC_SIZE) == 0) {
			continue;
		}
		say("%s: src %08x at %08x, out %08x at %08x, addr %08x stride %08x format %08x unpack %08x op %08x fetch %08x\n",
		    sspp[p].name, dpu(b + SSPP_SRC_SIZE), dpu(b + SSPP_SRC_XY), dpu(b + SSPP_OUT_SIZE), dpu(b + SSPP_OUT_XY),
		    dpu(b + SSPP_SRC0_ADDR), dpu(b + SSPP_YSTRIDE0), dpu(b + SSPP_SRC_FORMAT), dpu(b + SSPP_UNPACK),
		    dpu(b + SSPP_OP_MODE), dpu(b + SSPP_FETCH_CONFIG));
	}
	for (unsigned n = 0; n < 4; n++) {
		uint32_t m = LM(n);

		if (dpu(m + 0x0) == 0 && dpu(m + 0x4) == 0) {
			continue;
		}
		say("lm%u: op %08x out %08x border %08x %08x\n", n, dpu(m + 0x0), dpu(m + 0x4), dpu(m + 0x8), dpu(m + 0xc));
	}
	for (unsigned n = 1; n <= 2; n++) {
		uint32_t i = INTF(n);

		uint32_t frame = dpu(i + 0xac), line = dpu(i + 0xb0);

		IOSleep(20);
		say("intf%u: timing engine %08x config %08x frame %u line %u; again in 20 ms: frame %u\n", n, dpu(i + 0x0),
		    dpu(i + 0x4), frame, line, dpu(i + 0xac));
	}
}

/* ---- frames -------------------------------------------------------------------------------------------------------- */

/*
 * Until CTL has taken the last flush (its bits clear at the frame that latches them), LIMIT_US at most.
 * Boot-arg dadascan_poll_us=N (default 200 us; 1000 restores legacy IOSleep(1)):
 * avoids 1.0-1.8 ms IOSleep(1) timer-coalescing overshoot past the 120 Hz TE latch while still
 * sleeping cleanly without busy-spinning a core for the whole refresh.
 */
static TUNABLE(uint32_t, scan_poll_us, "dadascan_poll_us", 200);

static inline uint32_t
dada_dpu_flush_poll_us(uint32_t waited_us, uint32_t base_us)
{
	if (base_us == 0u || base_us >= 1000u) {
		return 1000u;
	}
	uint32_t step = base_us < 50u ? 50u : base_us;
	if (waited_us < 4000u) {
		return step;
	}
	if (waited_us < 12000u) {
		uint32_t mid = step * 2u;
		return mid > 500u ? 500u : mid;
	}
	return 1000u;
}

static bool
flush_taken(uint32_t limit_us)
{
	for (uint32_t i = 0; i < 4; i++) {
		if ((dpu(CTL(sc.ctl) + CTL_FLUSH) & sc.flush) == 0) {
			return true;
		}
		delay(50);
	}
	for (uint32_t waited = 200; waited < limit_us; ) {
		uint32_t step = dada_dpu_flush_poll_us(waited, scan_poll_us);
		if (step >= 1000u) {
			IOSleep(1);
		} else {
			delay_for_interval(step, NSEC_PER_USEC);
		}
		waited += step;
		if ((dpu(CTL(sc.ctl) + CTL_FLUSH) & sc.flush) == 0) {
			return true;
		}
	}
	return (dpu(CTL(sc.ctl) + CTL_FLUSH) & sc.flush) == 0;
}

static void
kick(void)
{
	__builtin_arm_dsb(0xf);
	wr(sc.mdss + CTL(sc.ctl) + CTL_FLUSH, sc.flush);
	if (sc.need_start) {
		wr(sc.mdss + CTL(sc.ctl) + CTL_START, 1);
	}
}

static void
pipes_to_panel(void)
{
	for (unsigned p = 0; p < PIPES; p++) {
		if (sc.pipes & (1u << p)) {
			for (unsigned r = 0; r < SAVED; r++) {
				wr(sc.mdss + MDP + sspp[p].base + saved_regs[r], sc.saved[p][r]);
			}
		}
	}
	kick();
	__atomic_store_n(&sc.on_panel, true, __ATOMIC_RELEASE);
}

static uint32_t
intf1_measure_100ms(void)
{
	uint32_t f0 = dpu(INTF(1) + INTF_FRAME_COUNT);

	IOSleep(100);
	return dpu(INTF(1) + INTF_FRAME_COUNT) - f0;
}

/*
 * One DCS write through the DSI controller's command DMA fed from the test-pattern FIFO (Qualcomm's
 * dsi_ctrl_hw_cmn_kickoff_fifo_command): words in Linux's msm_dsi dsi_cmd_dma_add() layout -- header bytes
 * {WC/data0, WC hi/data1, DT, flags: 0x80 last, 0x40 long} then the payload, padded with 0xff.
 * N = 1: a DCS short write without parameter (DT 0x05, the stock panel's "05 01 .. 01 28"); N = 2 or 3: a DCS long
 * write (DT 0x39, as the stock panel's "39 01 .. 03 51 hi lo").
 */
static int
nx789j_dsi_send_dcs(vm_offset_t dsi, const uint8_t *bytes, unsigned count)
{
	const uint32_t enable_mask = 0xa222aa02u;
	uint32_t dma, dma1, length, enables;
	unsigned n;

	if (count == 0 || count > 3) {
		return -22;
	}
	if ((rd(dsi + 0x04) & 1u) == 0 || rd(dsi + 0x15c) != 0) {
		return -19;
	}
	for (n = 0; n < 2000 && (rd(dsi + 0x08) & 6u) != 0; n++) {
		delay(10);
	}
	if (n == 2000) {
		return -16;
	}
	dma = rd(dsi + 0x3c);
	dma1 = rd(dsi + 0x390);
	length = rd(dsi + 0x4c);
	enables = rd(dsi + 0x110) & enable_mask;
	wr(dsi + 0x110, enables | 1u);
	wr(dsi + 0x15c, 0x30006u);
	if (count == 1) {
		wr(dsi + 0x17c, 0x80050000u | (uint32_t)bytes[0]);
		wr(dsi + 0x17c, 0u);    /* SM8750 DSI v2.9 64-bit TPG FIFO takes words in pairs */
	} else {
		uint32_t payload = 0xffffffffu;

		for (unsigned k = 0; k < count; k++) {
			payload &= ~(0xffu << (8 * k));
			payload |= (uint32_t)bytes[k] << (8 * k);
		}
		wr(dsi + 0x17c, 0xc0390000u | count);
		wr(dsi + 0x17c, payload);
	}
	wr(dsi + 0x3c, (dma & ~0xc0000000u) | 0x14000000u);
	wr(dsi + 0x390, dma1 & ~2u);
	wr(dsi + 0x4c, count == 1 ? 4u : 8u);
	wr(dsi + 0x90, 1u);
	for (n = 0; n < 5000 && (rd(dsi + 0x110) & 1u) == 0; n++) {
		delay(10);
	}
	wr(dsi + 0x110, enables | 1u);
	wr(dsi + 0x15c, 0u);
	wr(dsi + 0x1ec, 1u);
	delay(1);
	wr(dsi + 0x1ec, 0u);
	wr(dsi + 0x3c, dma);
	wr(dsi + 0x390, dma1);
	wr(dsi + 0x4c, length);
	return n == 5000 ? -110 : 0;
}

static int
nx789j_dsi_send_dcs2(vm_offset_t dsi, uint8_t reg, uint8_t val)
{
	const uint8_t b[2] = { reg, val };

	return nx789j_dsi_send_dcs(dsi, b, 2);
}

/*
 * DCS short read (0x0A GET_POWER_MODE etc.): Set Maximum Return Packet Size (DT 0x37, 2 bytes),
 * then DCS Read No Parameter with BTA (DT 0x06, bit 29). Paired 64-bit TPG FIFO writes required.
 * Returns 1- or 2-byte response (>= 0), or negative errno on error/timeout.
 */
static int
nx789j_dsi_read_dcs(vm_offset_t dsi, uint8_t cmd)
{
	const uint32_t enable_mask = 0xa222aa02u;
	uint32_t dma, dma1, length, enables, d0, to, type;
	unsigned n;

	if ((rd(dsi + 0x04) & 1u) == 0 || rd(dsi + 0x15c) != 0) {
		return -19;
	}
	for (n = 0; n < 2000 && (rd(dsi + 0x08) & 6u) != 0; n++) {
		delay(10);
	}
	if (n == 2000) {
		return -16;
	}
	dma = rd(dsi + 0x3c);
	dma1 = rd(dsi + 0x390);
	length = rd(dsi + 0x4c);
	enables = rd(dsi + 0x110) & enable_mask;

	/* 1. Set Maximum Return Packet Size = 2 (DT 0x37) */
	wr(dsi + 0x110, enables | 1u);
	wr(dsi + 0x15c, 0x30006u);
	wr(dsi + 0x17c, 0x80370002u);
	wr(dsi + 0x17c, 0u);
	wr(dsi + 0x3c, (dma & ~0xc0000000u) | 0x14000000u);
	wr(dsi + 0x390, dma1 & ~2u);
	wr(dsi + 0x4c, 4u);
	wr(dsi + 0x90, 1u);
	for (n = 0; n < 5000 && (rd(dsi + 0x110) & 1u) == 0; n++) {
		delay(10);
	}
	wr(dsi + 0x110, enables | 1u);
	wr(dsi + 0x15c, 0u);
	wr(dsi + 0x1ec, 1u);
	delay(1);
	wr(dsi + 0x1ec, 0u);
	if (n == 5000) {
		wr(dsi + 0x3c, dma);
		wr(dsi + 0x390, dma1);
		wr(dsi + 0x4c, length);
		return -110;
	}

	/* 2. DCS Read No Parameter (DT 0x06) + BTA (bit 29) */
	wr(dsi + 0x110, enables | 1u);
	wr(dsi + 0x15c, 0x30006u);
	wr(dsi + 0x17c, 0xa0060000u | (uint32_t)cmd);
	wr(dsi + 0x17c, 0u);
	wr(dsi + 0x3c, (dma & ~0xc0000000u) | 0x14000000u);
	wr(dsi + 0x390, dma1 & ~2u);
	wr(dsi + 0x4c, 4u);
	wr(dsi + 0x90, 1u);
	for (n = 0; n < 5000 && (rd(dsi + 0x110) & 1u) == 0; n++) {
		delay(10);
	}
	delay(200);
	d0 = rd(dsi + 0x6c);
	to = rd(dsi + 0xc0);
	wr(dsi + 0x110, enables | 1u);
	wr(dsi + 0x15c, 0u);
	wr(dsi + 0x1ec, 1u);
	delay(1);
	wr(dsi + 0x1ec, 0u);
	wr(dsi + 0x3c, dma);
	wr(dsi + 0x390, dma1);
	wr(dsi + 0x4c, length);
	if (n == 5000 || (to & 0x110u) != 0) {
		return -110;
	}
	type = d0 >> 24;
	if (type == 0x21u) {
		return (int)((d0 >> 16) & 0xffu);
	}
	if (type == 0x22u) {
		return (int)((d0 >> 8) & 0xffffu);
	}
	return -5;
}

static const uint8_t nx789j_60hz_cmds[72][2] = {
	{0xfe,0x00}, {0x2f,0x07}, {0xfe,0x5a}, {0x4a,0x1a}, {0x4b,0x00}, {0x52,0x00}, {0x53,0x08}, {0x55,0x00},
	{0x5e,0x00}, {0x60,0x04}, {0x61,0x04}, {0x66,0x00}, {0x69,0x00}, {0x6e,0x00}, {0x70,0x00}, {0x76,0x00},
	{0x78,0x00}, {0x7e,0x00}, {0x86,0x00}, {0x91,0x10}, {0x92,0x00}, {0x93,0x10}, {0x94,0x06}, {0x98,0x00},
	{0x99,0x00}, {0x9b,0x00}, {0x9c,0x00}, {0xa2,0x00}, {0xa7,0x00}, {0xaa,0x00}, {0xab,0x00}, {0xb0,0x00},
	{0xb3,0x00}, {0xb8,0x00}, {0xba,0x00}, {0xc0,0x00}, {0xc8,0x00}, {0xd0,0x00}, {0xdb,0x30}, {0xdc,0x3d},
	{0xdd,0x20}, {0xde,0x00}, {0xe2,0x30}, {0xe3,0x30}, {0xe4,0x20}, {0xe5,0x00}, {0xe6,0x00}, {0xea,0x10},
	{0xeb,0x1a}, {0xf0,0x00}, {0xf3,0x0d}, {0xf4,0x02}, {0xf9,0x00}, {0xfe,0x5b}, {0x01,0x0d}, {0x02,0x0a},
	{0x07,0x00}, {0x09,0x06}, {0x0f,0x00}, {0x11,0x06}, {0x19,0x00}, {0x36,0x00}, {0x37,0x00}, {0x3f,0x00},
	{0x45,0xf9}, {0x46,0x00}, {0x47,0x00}, {0x4d,0xf9}, {0x55,0xfb}, {0x56,0xff}, {0x5e,0xfc}, {0xfe,0x00}
};

static const uint8_t nx789j_90hz_cmds[64][2] = {
	{0xfe,0x00}, {0x2f,0x06}, {0xfe,0x5a}, {0x4a,0x00}, {0x4b,0x00}, {0x52,0x00}, {0x53,0x00}, {0x55,0x00},
	{0x60,0x00}, {0x61,0x00}, {0x66,0x00}, {0x6e,0x00}, {0x70,0x00}, {0x76,0x00}, {0x7e,0x00}, {0x86,0x00},
	{0x91,0x12}, {0x92,0x0a}, {0x93,0x00}, {0x94,0x00}, {0x98,0x10}, {0x99,0x06}, {0x9b,0x00}, {0x9c,0x00},
	{0xab,0x00}, {0xb0,0x00}, {0xb8,0x00}, {0xba,0x00}, {0xc0,0x00}, {0xc8,0x00}, {0xd0,0x00}, {0xdb,0x66},
	{0xdc,0x5a}, {0xdd,0x26}, {0xde,0x00}, {0xe2,0x55}, {0xe3,0x2e}, {0xe4,0x36}, {0xe5,0x00}, {0xe6,0x00},
	{0xea,0x20}, {0xeb,0x14}, {0xf3,0x15}, {0xf4,0x12}, {0xf9,0x00}, {0xfe,0x5b}, {0x01,0x12}, {0x02,0x12},
	{0x07,0x00}, {0x09,0x08}, {0x0f,0x00}, {0x11,0x0a}, {0x19,0x06}, {0x36,0x10}, {0x37,0x00}, {0x3f,0x00},
	{0x45,0xfe}, {0x46,0x00}, {0x47,0x00}, {0x4d,0xfa}, {0x55,0x00}, {0x56,0x00}, {0x5e,0x00}, {0xfe,0x00}
};

static const uint8_t nx789j_120hz_cmds[72][2] = {
	{0xfe,0x00}, {0x2f,0x05}, {0xfe,0x5a}, {0x4a,0x1a}, {0x4b,0x00}, {0x52,0x06}, {0x53,0x08}, {0x55,0x00},
	{0x5e,0x00}, {0x60,0x00}, {0x61,0x00}, {0x66,0x00}, {0x69,0x00}, {0x6e,0x00}, {0x70,0x00}, {0x76,0x00},
	{0x78,0x00}, {0x7e,0x00}, {0x86,0x00}, {0x91,0x12}, {0x92,0x0a}, {0x93,0x10}, {0x94,0x06}, {0x98,0x10},
	{0x99,0x00}, {0x9b,0x06}, {0x9c,0x00}, {0xa2,0x00}, {0xa7,0x00}, {0xaa,0x00}, {0xab,0x00}, {0xb0,0x00},
	{0xb3,0x00}, {0xb8,0x00}, {0xba,0x00}, {0xc0,0x00}, {0xc8,0x00}, {0xd0,0x00}, {0xdb,0x66}, {0xdc,0x5a},
	{0xdd,0x40}, {0xde,0x30}, {0xe2,0x55}, {0xe3,0x3c}, {0xe4,0x36}, {0xe5,0x10}, {0xe6,0x00}, {0xea,0x20},
	{0xeb,0x1e}, {0xf0,0x00}, {0xf3,0x15}, {0xf4,0x16}, {0xf9,0x00}, {0xfe,0x5b}, {0x01,0x12}, {0x02,0x12},
	{0x07,0x00}, {0x09,0x0d}, {0x0f,0x00}, {0x11,0x0a}, {0x19,0x06}, {0x36,0x10}, {0x37,0x00}, {0x3f,0x00},
	{0x45,0xfe}, {0x46,0x00}, {0x47,0x00}, {0x4d,0xfa}, {0x55,0x00}, {0x56,0x00}, {0x5e,0x00}, {0xfe,0x00}
};

#ifdef KERNEL
static uint32_t dpu_ar_base_reg;
static volatile uint32_t dpu_ar_cur_div = 1u;
static volatile uint32_t dpu_panel_active_hz = 60u;
#endif

static void
nx789j_configure_refresh(void)
{
	uint32_t i = INTF(1);
	uint32_t vs = dpu(i + INTF_TEAR_SYNC_CONFIG_VSYNC);
	uint32_t ar = dpu(i + INTF_TEAR_AUTOREFRESH_CONFIG);
	uint32_t ar_1x = ar;
	uint32_t panel_hz = 0;
	uint32_t d0;

	d0 = intf1_measure_100ms();
	sc.saved_vsync = vs;
	sc.saved_ar = ar;
	if ((ar & 0x80000000u) && (ar & 0xffffu) > 1u) {
		ar_1x = (ar & ~0xffffu) | 1u;
		wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, ar_1x);
		sc.tear_modified = true;
		(void)intf1_measure_100ms();
	}
#ifdef KERNEL
	if ((ar_1x & 0x80000000u) != 0u) {
		dpu_ar_base_reg = (ar_1x & ~0xffffu) | 1u;
	}
	dpu_ar_cur_div = 1u;
	dpu_panel_active_hz = 60u;
#endif
	{
		bool has_hz = PE_parse_boot_argn("nx789j_panel_hz", &panel_hz, sizeof(panel_hz));
		panel_hz = dpu_nx_panel_hz(has_hz, panel_hz, dpu_is_nx789j_board());
	}
	if (panel_hz == 120u) {
		vm_offset_t dsi = ml_io_map(DSI0_PHYS, DSI0_SIZE);
		uint32_t vs_cur, cnt, vs_new, d2;

		if (dsi == 0) {
			say("dsi0 map failed\n");
			return;
		}
		if ((rd(dsi + 0x04) & 1u) == 0 || rd(dsi + 0x15c) != 0) {
			say("dsi0 not ready for DCS switch (ctrl=%08x tpg=%08x)\n", rd(dsi + 0x04), rd(dsi + 0x15c));
			return;
		}
		if (ar_1x & 0x80000000u) {
			wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, ar_1x & ~0x80000000u);
		}
		for (unsigned w = 0; w < 4000 && (rd(dsi + 0x08) & 6u) != 0; w++) {
			delay(10);
		}
		for (unsigned k = 0; k < sizeof(nx789j_120hz_cmds) / sizeof(nx789j_120hz_cmds[0]); k++) {
			int rc = nx789j_dsi_send_dcs2(dsi, nx789j_120hz_cmds[k][0], nx789j_120hz_cmds[k][1]);
			delay(20);
			if (rc != 0) {
				say("nx789j 120Hz DCS failed at idx=%u (%02x %02x): rc=%d\n",
				    k, nx789j_120hz_cmds[k][0], nx789j_120hz_cmds[k][1], rc);
				wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, ar_1x);
				return;
			}
		}
		vs_cur = dpu(i + INTF_TEAR_SYNC_CONFIG_VSYNC);
		cnt = vs_cur & 0x7ffffu;
		vs_new = vs_cur;
		if (cnt >= 80u && cnt <= 200u) {
			vs_new = (vs_cur & ~0x7ffffu) | (cnt / 2u);
			wr(sc.mdss + i + INTF_TEAR_SYNC_CONFIG_VSYNC, vs_new);
			sc.tear_modified = true;
		}
		wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, ar_1x);
		d2 = intf1_measure_100ms();
		say("intf1 rate after 120Hz switch: +%u frames in 100 ms (~%u Hz, before ~%u Hz, vsync %08x -> %08x, ar %08x)\n",
		    d2, d2 * 10u, d0 * 10u, vs_cur, vs_new, ar_1x);
		if (d2 == 0) {
			uint32_t d3;

			say("WARNING 120Hz switch stalled INTF1, reverting to 60Hz\n");
			if (ar_1x & 0x80000000u) {
				wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, ar_1x & ~0x80000000u);
			}
			(void)nx789j_dsi_send_dcs2(dsi, 0xfe, 0x00);
			delay(20);
			(void)nx789j_dsi_send_dcs2(dsi, 0x2f, 0x07);
			delay(20);
			wr(sc.mdss + i + INTF_TEAR_SYNC_CONFIG_VSYNC, sc.saved_vsync);
			wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, ar_1x);
			d3 = intf1_measure_100ms();
			say("intf1 rate after 60Hz revert: +%u frames in 100 ms (~%u Hz)\n", d3, d3 * 10u);
		}
#ifdef KERNEL
		else {
			dpu_panel_active_hz = 120u;
		}
#endif
	}
}

/* ---- the panel's own power and brightness (nx789j) ---------------------------------------------------------------- */

/*
 * Nothing here ever told the panel anything but the 120 Hz switch: it stayed lit at whatever brightness the boot loader
 * left (no DCS 0x51), and when iOS turned the display off (backboardd: IOMobileFramebuffer selector 12, 0 on lock, 1 on
 * wake) the panel kept emitting -- the OLED is the largest single consumer of an idle phone (Android, same cable: screen
 * off 0.82 W, on at 43 % 1.33 W; iOS trial-77 idle 3.9 W).
 *
 *   nx789j_bl=DBV   (0: leave the loader's) the panel's brightness (DCS 0x51, two bytes, high first: the stock panel's
 *                   qcom,mdss-dsi-bl-inverted-dbv, "39 01 .. 03 51 hi lo"), set once the display is ours and again at
 *                   each wake; at most 0xdbb, the stock panel's qcom,mdss-dsi-bl-max-level (Android 43 % ~ 0x5ec).
 *   fb_power=0      iOS's display power requests ignored, as before (1: DCS 0x28 display off / 0x29 on; default 2:
 *                   stock BOE NT37801 deep sleep 0x28 + 0x10 SLPIN on screen-off, 0x11 SLPOUT + 0x35/0x53 + 0x29 on
 *                   wake with automatic 120 Hz TE verification so DDIC DC/DC booster & ELVDD/ELVSS power down).
 *
 * The commands go as the 120 Hz switch's do: INTF1's autorefresh paused for the transfer (well under a millisecond),
 * page 0 (fe 00) first.
 */
/* ---- Pure Wave-65 display parity helpers (host-testable, FP_ARITH=0) --------------------------- */
#define NX789J_BL_EYE_MIN               4u      /* RM692H5 true low-night eye-care floor (stock min=1) */
#define NX789J_BL_LOW_KNEE              96u     /* smooth dark-tail remap [16..96]->[4..96], >=96 identity */
#define NX789J_BL_HBM_MAX               0x0fe0u /* stock BF237_RM692H5 zte,mdss-dsi-hbm-on-commands (4064) */
#define NX789J_BL_HBM_THERM_HOLD        3700u   /* OLED burn-in endurance ceiling after 10 min continuous HBM */
#define NX789J_HBM_ENTER_LUX_M          15000000u /* 15,000 lux direct sunlight entry */
#define NX789J_HBM_EXIT_LUX_M           10000000u /* 10,000 lux exit hysteresis */
#define NX789J_HBM_ENTER_DWELL_MS       2000ULL
#define NX789J_HBM_EXIT_DWELL_MS        3000ULL
#define NX789J_HBM_SUSTAIN_MAX_MS       600000ULL /* 10 min max peak overdrive before gentle step-down */
#define NX789J_HBM_USER_ENTER_DBV       2400u   /* only auto-HBM when user/ALS already near bright range */
#define NX789J_HBM_USER_EXIT_DBV        2200u   /* respect manual dim-down outdoors */
#define NX789J_HBM_BATT_TRIP_DC         420     /* 42.0 C battery hard thermal trip */
#define NX789J_HBM_BATT_REL_DC          395     /* 39.5 C battery thermal release */
#define NX789J_HBM_SOC_TRIP_DC          650     /* 65.0 C SoC hard thermal trip */
#define NX789J_HBM_SOC_REL_DC           580     /* 58.0 C SoC thermal release */

static inline uint32_t
dpu_w65_idle_ar_div(uint32_t idle_drop_en, uint32_t base_hz, uint64_t period_ns, uint64_t base_ns,
    bool panel_off_now, bool shutting_down)
{
	uint64_t ratio;

	if (idle_drop_en == 0u || panel_off_now || shutting_down || base_ns == 0ULL || period_ns <= base_ns) {
		return 1u;
	}
	if (base_hz < 60u) {
		return 1u;
	}
	ratio = (period_ns + base_ns / 2ULL) / base_ns;
	if (base_hz >= 110u) {
		/* 120 Hz native -> 60 Hz (div=2) -> 30 Hz (div=4) */
		if (ratio >= 4ULL) {
			return 4u;
		}
		if (ratio >= 2ULL) {
			return 2u;
		}
		return 1u;
	}
	if (base_hz >= 85u) {
		/* 90 Hz native -> 45 Hz (div=2) -> 30 Hz (div=3) */
		if (ratio >= 3ULL) {
			return 3u;
		}
		if (ratio >= 2ULL) {
			return 2u;
		}
		return 1u;
	}
	/* 60 Hz native -> 30 Hz (div=2) */
	return ratio >= 2ULL ? 2u : 1u;
}

/*
 * Wave-65b self-driving DPU idle refresh cadence (independent of backboardd VSync registration
 * and resilient to 1-20 Hz overlays such as FPSMeter / widgets / blinking cursors):
 *   - Touch (< 2 s) or sustained high-rate motion (>= 40 FPS, dt <= 25 ms): div=1 (120 Hz).
 *   - Sustained 22-40 FPS video/media (25 < dt <= 46 ms) untouched >= 2 s:  div=2 (60 Hz).
 *   - Static (0 FPS) or low-rate overlay (< 22 FPS) untouched 2..5 s:       div=2 (60 Hz).
 *   - Static or low-rate overlay untouched >= 5 s:                          max_div (30 Hz).
 */
#define DPU_W65_FAST_GAP_MS             25ULL   /* >= 40 FPS = active 60/120 Hz game/scroll/UI */
#define DPU_W65_MOD_GAP_MS              46ULL   /* 22..40 FPS = 24/30 FPS video */
#define DPU_W65_STREAK_MIN              3u      /* >= 3 consecutive fast/mod frames to promote */
#define DPU_W65_IDLE_STEP1_MS           2000ULL /* 120 -> 60 Hz after 2 s */
#define DPU_W65_IDLE_STEP2_MS           5000ULL /* 60  -> 30 Hz after 5 s */

static inline uint32_t
dpu_w65_max_idle_div(uint32_t base_hz)
{
	if (base_hz >= 110u) {
		return 4u;      /* 120 -> 30 Hz */
	}
	if (base_hz >= 85u) {
		return 3u;      /* 90 -> 30 Hz */
	}
	if (base_hz >= 55u) {
		return 2u;      /* 60 -> 30 Hz */
	}
	return 1u;
}

static inline uint32_t
dpu_w65_self_idle_div(uint32_t idle_drop_en, uint32_t base_hz, uint64_t idle_active_ms,
    uint64_t idle_mod_ms, uint64_t idle_touch_ms, bool panel_off_now, bool shutting_down)
{
	uint32_t max_div = dpu_w65_max_idle_div(base_hz);

	if (idle_drop_en == 0u || panel_off_now || shutting_down || max_div <= 1u) {
		return 1u;
	}
	if (idle_touch_ms < DPU_W65_IDLE_STEP1_MS || idle_active_ms < DPU_W65_IDLE_STEP1_MS) {
		return 1u;
	}
	if (idle_mod_ms < DPU_W65_IDLE_STEP1_MS) {
		return max_div >= 2u ? 2u : 1u;
	}
	if (idle_touch_ms < DPU_W65_IDLE_STEP2_MS || idle_active_ms < DPU_W65_IDLE_STEP2_MS) {
		return max_div >= 2u ? 2u : 1u;
	}
	return max_div;
}

struct dpu_w65_flip_tracker {
	uint64_t last_flip_ms;
	uint64_t last_active_ms;
	uint64_t last_mod_ms;
	uint32_t fast_streak;
	uint32_t mod_streak;
};

/* Classify a frame flip by cadence; returns 2=promote 120Hz, 1=promote 60Hz, 0=overlay/static (no snap). */
static inline uint32_t
dpu_w65_track_flip(struct dpu_w65_flip_tracker *tr, uint64_t now_ms)
{
	uint64_t dt_ms;

	if (tr == NULL) {
		return 0u;
	}
	if (tr->last_flip_ms == 0ULL || now_ms < tr->last_flip_ms) {
		tr->last_flip_ms = now_ms;
		tr->last_active_ms = now_ms;
		tr->fast_streak = 0u;
		tr->mod_streak = 0u;
		return 2u;
	}
	dt_ms = now_ms - tr->last_flip_ms;
	tr->last_flip_ms = now_ms;
	if (dt_ms <= DPU_W65_FAST_GAP_MS) {
		if (tr->fast_streak < 255u) {
			tr->fast_streak++;
		}
		tr->mod_streak = 0u;
		if (tr->fast_streak >= DPU_W65_STREAK_MIN) {
			tr->last_active_ms = now_ms;
			return 2u;
		}
		return 0u;
	}
	tr->fast_streak = 0u;
	if (dt_ms <= DPU_W65_MOD_GAP_MS) {
		if (tr->mod_streak < 255u) {
			tr->mod_streak++;
		}
		if (tr->mod_streak >= DPU_W65_STREAK_MIN) {
			tr->last_mod_ms = now_ms;
			return 1u;
		}
		return 0u;
	}
	tr->mod_streak = 0u;
	return 0u;
}

static inline uint32_t
dpu_w65_low_floor_dbv(uint32_t logical_dbv, bool low_floor_en)
{
	if (logical_dbv == 0u) {
		return 0u;
	}
	if (!low_floor_en) {
		return logical_dbv < 16u ? 16u : (logical_dbv > 0xdbbu ? 0xdbbu : logical_dbv);
	}
	if (logical_dbv <= 16u) {
		return logical_dbv < NX789J_BL_EYE_MIN ? NX789J_BL_EYE_MIN :
		    (logical_dbv == 16u ? NX789J_BL_EYE_MIN : logical_dbv);
	}
	if (logical_dbv >= NX789J_BL_LOW_KNEE) {
		return logical_dbv > 0xdbbu ? 0xdbbu : logical_dbv;
	}
	/* Strictly monotone linear remap [16..96] -> [4..96], exact continuity at 96 */
	return NX789J_BL_EYE_MIN +
	    ((logical_dbv - 16u) * (NX789J_BL_LOW_KNEE - NX789J_BL_EYE_MIN) + 40u) / 80u;
}

static inline uint8_t
dpu_w65_dim_cmd_byte(bool dim_en, bool hbm_active)
{
	/* Stock BF237_RM692H5: 0x53=0x28 smooth DDIC ramp in normal range; 0x20 instant in HBM/off. */
	return (dim_en && !hbm_active) ? 0x28u : 0x20u;
}

static inline uint8_t
dpu_w65_acl_cmd_byte(uint32_t acl_level)
{
	/* Exact stock BF237_RM692H5 DTS: 0=off(0x10), 1=low(0x13), 2=mid(0x12), 3=high(0x11). */
	switch (acl_level) {
	case 1u:
		return 0x13u;
	case 2u:
		return 0x12u;
	case 3u:
		return 0x11u;
	default:
		return 0x10u;
	}
}

static inline uint32_t
dpu_w65_vsync_cnt_for_hz(uint32_t saved_60hz_vsync, uint32_t target_hz)
{
	uint32_t cnt = saved_60hz_vsync & 0x7ffffu;
	uint32_t new_cnt = cnt;

	if (cnt < 60u || cnt > 240u) {
		return saved_60hz_vsync;
	}
	if (target_hz == 120u) {
		new_cnt = cnt / 2u;
	} else if (target_hz == 90u) {
		new_cnt = (cnt * 2u + 1u) / 3u;
	} else {
		new_cnt = cnt;
	}
	return (saved_60hz_vsync & ~0x7ffffu) | (new_cnt & 0x7ffffu);
}

struct dpu_w65_hbm_state {
	bool     active;
	bool     therm_capped;
	uint32_t boost_dbv;
	uint64_t enter_since_ms;
	uint64_t exit_since_ms;
	uint64_t active_since_ms;
	uint32_t enter_cnt;
	uint32_t exit_cnt;
	uint32_t therm_cap_cnt;
};

static inline uint32_t
dpu_w65_hbm_lux_to_dbv(uint32_t lux_milli)
{
	if (lux_milli <= NX789J_HBM_ENTER_LUX_M) {
		return 3620u;
	}
	if (lux_milli >= 50000000u) {
		return NX789J_BL_HBM_MAX;
	}
	if (lux_milli <= 30000000u) {
		uint64_t pos = (uint64_t)(lux_milli - NX789J_HBM_ENTER_LUX_M);
		return (uint32_t)(3620ULL + (pos * 220ULL + 7500000ULL) / 15000000ULL);
	}
	{
		uint64_t pos = (uint64_t)(lux_milli - 30000000u);
		return (uint32_t)(3840ULL + (pos * (uint64_t)(NX789J_BL_HBM_MAX - 3840u) + 10000000ULL) / 20000000ULL);
	}
}

static inline uint32_t
dpu_w65_hbm_eval(struct dpu_w65_hbm_state *st, uint32_t mode, uint32_t lux_milli, uint32_t user_dbv,
    int32_t batt_dc, int32_t soc_dc, bool panel_off_now, uint64_t now_ms)
{
	bool batt_valid = (batt_dc > -1000);
	bool soc_valid = (soc_dc > -1000);
	bool hot = (batt_valid && batt_dc >= NX789J_HBM_BATT_TRIP_DC) ||
	    (soc_valid && soc_dc >= NX789J_HBM_SOC_TRIP_DC);
	bool cooled = (!batt_valid || batt_dc <= NX789J_HBM_BATT_REL_DC) &&
	    (!soc_valid || soc_dc <= NX789J_HBM_SOC_REL_DC);

	if (st == NULL) {
		return 0u;
	}
	if (hot) {
		if (!st->therm_capped) {
			st->therm_capped = true;
			st->therm_cap_cnt++;
		}
	} else if (st->therm_capped && cooled) {
		st->therm_capped = false;
	}

	if (panel_off_now || mode == 0u || st->therm_capped) {
		if (st->active) {
			st->active = false;
			st->exit_cnt++;
		}
		st->boost_dbv = 0u;
		st->enter_since_ms = 0ULL;
		st->exit_since_ms = 0ULL;
		st->active_since_ms = 0ULL;
		return 0u;
	}

	if (mode == 1u) {
		/* Manual force HBM (thermal-guarded & 10-min OLED endurance capped) */
		uint32_t target = NX789J_BL_HBM_MAX;
		if (!st->active) {
			st->active = true;
			st->active_since_ms = now_ms;
			st->enter_cnt++;
		}
		st->enter_since_ms = 0ULL;
		st->exit_since_ms = 0ULL;
		if (now_ms >= st->active_since_ms &&
		    (now_ms - st->active_since_ms) >= NX789J_HBM_SUSTAIN_MAX_MS &&
		    target > NX789J_BL_HBM_THERM_HOLD) {
			target = NX789J_BL_HBM_THERM_HOLD;
		}
		st->boost_dbv = target;
		return target;
	}

	/* mode >= 2: Auto outdoor sunlight HBM with dwell & hysteresis */
	if (user_dbv < NX789J_HBM_USER_EXIT_DBV) {
		if (st->active) {
			st->active = false;
			st->exit_cnt++;
		}
		st->boost_dbv = 0u;
		st->enter_since_ms = 0ULL;
		st->exit_since_ms = 0ULL;
		st->active_since_ms = 0ULL;
		return 0u;
	}

	if (!st->active) {
		st->exit_since_ms = 0ULL;
		if (lux_milli >= NX789J_HBM_ENTER_LUX_M && user_dbv >= NX789J_HBM_USER_ENTER_DBV) {
			if (st->enter_since_ms == 0ULL) {
				st->enter_since_ms = now_ms;
			} else if (now_ms >= st->enter_since_ms &&
			    (now_ms - st->enter_since_ms) >= NX789J_HBM_ENTER_DWELL_MS) {
				st->active = true;
				st->active_since_ms = now_ms;
				st->enter_since_ms = 0ULL;
				st->enter_cnt++;
			}
		} else {
			st->enter_since_ms = 0ULL;
		}
		if (!st->active) {
			st->boost_dbv = 0u;
			return 0u;
		}
	} else {
		if (lux_milli < NX789J_HBM_EXIT_LUX_M) {
			if (st->exit_since_ms == 0ULL) {
				st->exit_since_ms = now_ms;
			} else if (now_ms >= st->exit_since_ms &&
			    (now_ms - st->exit_since_ms) >= NX789J_HBM_EXIT_DWELL_MS) {
				st->active = false;
				st->exit_since_ms = 0ULL;
				st->active_since_ms = 0ULL;
				st->boost_dbv = 0u;
				st->exit_cnt++;
				return 0u;
			}
		} else {
			st->exit_since_ms = 0ULL;
		}
	}

	{
		uint32_t target = dpu_w65_hbm_lux_to_dbv(lux_milli);
		if (now_ms >= st->active_since_ms &&
		    (now_ms - st->active_since_ms) >= NX789J_HBM_SUSTAIN_MAX_MS &&
		    target > NX789J_BL_HBM_THERM_HOLD) {
			target = NX789J_BL_HBM_THERM_HOLD;
		}
		st->boost_dbv = target;
		return target;
	}
}
/* ---- End pure Wave-65 display parity helpers --------------------------------------------------- */

static LCK_GRP_DECLARE(panel_group, "dada panel");
static LCK_MTX_DECLARE(panel_lock, &panel_group);
#ifdef KERNEL
static LCK_SPIN_DECLARE(dpu_ar_lock, &panel_group);
static volatile uint32_t dpu_ar_hw_paused = 0u;
static volatile uint32_t dpu_idle_drop_cfg = 1u;
static uint64_t dpu_idle_d60_cnt, dpu_idle_d30_cnt, dpu_idle_snap_cnt;
static volatile uint32_t panel_dim_cfg = 1u;
static volatile uint32_t panel_acl_cfg = 0u;
static volatile uint32_t panel_low_floor_cfg = 1u;
static volatile uint32_t panel_hbm_cfg = 2u;
static volatile uint32_t panel_hbm_active_flag = 0u;
static uint8_t panel_dim_applied = 0x20u;
static uint8_t panel_acl_applied = 0x10u;
static uint32_t panel_phys_dbv_applied = 0u;
static struct dpu_w65_hbm_state panel_hbm_st;
static volatile uint32_t panel_als_lux_milli = 0u;
static volatile uint64_t panel_als_now_ms = 0u;
static thread_call_t panel_hbm_call;
static thread_call_t dpu_idle_ar_call;
static volatile uint32_t dpu_idle_ar_armed = 0u;
static struct dpu_w65_flip_tracker dpu_flip_tr;
static uint64_t panel_hbm_last_eval_ms = 0ULL;
static uint64_t dpu_w65_now_ms(void);
static void panel_hbm_eval_cb(thread_call_param_t p0, thread_call_param_t p1);
static void dpu_w65_idle_ar_cb(thread_call_param_t p0, thread_call_param_t p1);
static void dpu_w65_arm_idle_timer(uint32_t delay_ms);
static void dpu_w65_note_flip_fast(void);
static int panel_send_reg_vblank_locked(uint8_t reg, uint8_t val);
static void panel_sync_dim_acl_locked(bool force);
static bool dpu_w65_snap_ar_1x_fast(void);
#endif
static vm_offset_t panel_dsi;
static uint32_t panel_bl;               /* the DBV asked for (nx789j_bl / CoreBrightness), 0: never set */
static bool panel_off, panel_ours, panel_in_sleep;
static bool panel_read_disabled, panel_bl_blanked;
static volatile uint32_t panel_shutting_down;
static volatile uint32_t panel_shutdown_blanked;
static uint8_t *panel_boot_fb;
static uint32_t panel_boot_row_bytes;
static int panel_last_pwr_mode = -1;
static uint32_t panel_saved_ar;
static uint32_t panel_bl_ok, panel_bl_err, panel_bl_skip, panel_bl_vbsync;
static uint32_t panel_off_cnt, panel_on_cnt, panel_blank_cnt;
static TUNABLE(uint32_t, panel_power_on, "fb_power", 2);
static TUNABLE(uint32_t, v26_dark_coalesce, "v26_dark_coalesce", 1);
#ifdef KERNEL
static TUNABLE(uint32_t, panel_wake_async_verify, "fb_wake_async_verify", 1);
static thread_call_t panel_verify_call;
static volatile uint32_t panel_wake_gen;
static uint32_t panel_verify_gen, panel_verify_f0;
static uint64_t panel_verify_t0_abs;
static bool panel_want_120hz;
static uint32_t panel_verify_ok_cnt, panel_verify_rec_cnt, panel_verify_skip_cnt;
static void panel_verify_120hz_cb(thread_call_param_t p0, thread_call_param_t p1);
#endif

#define NX789J_BL_MIN           16u
#define NX789J_BL_MAX           0xdbbu

struct panel_dcs_cmd {
	uint8_t  len;
	uint8_t  b[3];
	uint16_t wait_ms;
};

static inline void
panel_wait_ms(uint16_t ms, bool allow_sleep)
{
	if (ms == 0) {
		delay(20);
	} else if (allow_sleep) {
		IOSleep(ms);
	} else {
		delay((uint32_t)ms * 1000u);
	}
}

static void
panel_resume_ar_locked(void)
{
	uint32_t i = INTF(1);

#ifdef KERNEL
	lck_spin_lock(&dpu_ar_lock);
	if ((panel_saved_ar & 0x80000000u) != 0u) {
		panel_saved_ar = (panel_saved_ar & ~0xffffu) | 1u;
		if (dpu_ar_base_reg == 0u) {
			dpu_ar_base_reg = panel_saved_ar;
		}
	}
	if (sc.mdss != 0 && (panel_saved_ar & 0x80000000u) != 0u) {
		wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, panel_saved_ar);
	}
	__atomic_store_n(&dpu_ar_cur_div, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&dpu_ar_hw_paused, 0u, __ATOMIC_RELEASE);
	lck_spin_unlock(&dpu_ar_lock);
#else
	if (sc.mdss != 0 && (panel_saved_ar & 0x80000000u) != 0) {
		wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, panel_saved_ar);
	}
#endif
}

/*
 * Run COUNT DCS commands with per-command millisecond delays (BOE NT37801 DTS timing).
 * Pauses INTF1 autorefresh around the transfer; if keep_paused is true, leaves AR paused.
 * If allow_sleep is false (interrupt-disabled shutdown path), uses delay() instead of IOSleep().
 */
static int
panel_dcs_run(const struct panel_dcs_cmd *cmds, unsigned count, bool keep_paused, bool allow_sleep)
{
	uint32_t i = INTF(1), ar;
	int rc = 0;

	if (sc.mdss == 0) {
		return -19;
	}
	if (panel_dsi == 0) {
		panel_dsi = ml_io_map(DSI0_PHYS, DSI0_SIZE);
		if (panel_dsi == 0) {
			return -12;
		}
	}
#ifdef KERNEL
	{
		bool ar_locked = allow_sleep ? (lck_spin_lock(&dpu_ar_lock), true) : lck_spin_try_lock(&dpu_ar_lock);
		__atomic_store_n(&dpu_ar_hw_paused, 1u, __ATOMIC_RELEASE);
		ar = dpu(i + INTF_TEAR_AUTOREFRESH_CONFIG);
		if (ar & 0x80000000u) {
			uint32_t ar_1x = (ar & ~0xffffu) | 1u;
			panel_saved_ar = ar_1x;
			if (dpu_ar_base_reg == 0u) {
				dpu_ar_base_reg = ar_1x;
			}
			wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, ar & ~0x80000000u);
		}
		if (ar_locked) {
			lck_spin_unlock(&dpu_ar_lock);
		}
	}
#else
	ar = dpu(i + INTF_TEAR_AUTOREFRESH_CONFIG);
	if (ar & 0x80000000u) {
		panel_saved_ar = ar;
		wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, ar & ~0x80000000u);
	}
#endif
	for (unsigned w = 0; w < 4000 && (rd(panel_dsi + 0x08) & 6u) != 0; w++) {
		delay(10);
	}
	for (unsigned k = 0; k < count && rc == 0; k++) {
		rc = nx789j_dsi_send_dcs(panel_dsi, cmds[k].b, cmds[k].len);
		if (rc == 0) {
			panel_wait_ms(cmds[k].wait_ms, allow_sleep);
		}
	}
	if (!keep_paused) {
#ifdef KERNEL
		bool ar_locked = allow_sleep ? (lck_spin_lock(&dpu_ar_lock), true) : lck_spin_try_lock(&dpu_ar_lock);
		uint32_t restore = (ar & 0x80000000u) ? ((ar & ~0xffffu) | 1u) :
		    ((panel_saved_ar & 0x80000000u) ? ((panel_saved_ar & ~0xffffu) | 1u) : 0u);
		if (restore & 0x80000000u) {
			wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, restore);
		}
		__atomic_store_n(&dpu_ar_cur_div, 1u, __ATOMIC_RELEASE);
		__atomic_store_n(&dpu_ar_hw_paused, 0u, __ATOMIC_RELEASE);
		if (ar_locked) {
			lck_spin_unlock(&dpu_ar_lock);
		}
#else
		uint32_t restore = (ar & 0x80000000u) ? ar : panel_saved_ar;
		if (restore & 0x80000000u) {
			wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, restore);
		}
#endif
	}
	return rc;
}

/* Called with panel_lock held and INTF1 AR paused. Degrades silently on read error/timeout. */
static void
panel_read_power_mode_locked(const char *tag)
{
	int pm;

	if (panel_read_disabled || panel_dsi == 0) {
		return;
	}
	pm = nx789j_dsi_read_dcs(panel_dsi, 0x0au);
	if (pm < 0) {
		if (!panel_in_sleep) {
			panel_read_disabled = true;
			say("panel: DCS 0x0A readback (%s) unavailable (rc=%d), disabling further reads\n", tag, pm);
		} else {
			say("panel: DCS 0x0A readback (%s) skipped in SLPIN (rc=%d)\n", tag, pm);
		}
		return;
	}
	uint8_t b0 = (pm > 0xff) ? (uint8_t)((unsigned)pm >> 8) : (uint8_t)pm;
	panel_last_pwr_mode = (int)b0;
	say("panel: DCS 0x0A (%s) = 0x%02x (raw=0x%x DISON=%u SLPOUT=%u)\n", tag, (unsigned)b0, (unsigned)pm,
	    ((unsigned)b0 >> 2) & 1u, ((unsigned)b0 >> 4) & 1u);
}

/*
 * Live OLED brightness write (page 0 + DCS 0x51 hi lo).
 *
 * When the panel is on, NEVER pause INTF1 autorefresh: toggling INTF_TEAR_AUTOREFRESH_CONFIG bit 31
 * at slider-drag rates drops panel TE pulses, stalls CTL_FLUSH / hakios_dada_scanout_buffer for full
 * 8.33 ms refreshes, and collides with BOE NT37801 DSC command-mode framing (partial-band flicker).
 * Instead, synchronize to the falling edge of DSI_STATUS bit 2 (MDP_BUSY: active ~6.235 ms of each
 * 8.333 ms 120 Hz frame) so our ~70 us LP DCS pair lands at the start of the fresh ~2.1 ms VBlank gap.
 */
static int
panel_brightness_locked(uint32_t dbv)
{
	const struct panel_dcs_cmd cmds[2] = {
		{ 2, { 0xfe, 0x00, 0x00 }, 0 },
		{ 3, { 0x51, (uint8_t)(dbv >> 8), (uint8_t)dbv }, 0 },
	};
	int rc = 0;

	if (sc.mdss == 0) {
		return -19;
	}
	if (panel_dsi == 0) {
		panel_dsi = ml_io_map(DSI0_PHYS, DSI0_SIZE);
		if (panel_dsi == 0) {
			return -12;
		}
	}
	if (panel_off) {
		return panel_dcs_run(cmds, 2, true, true);
	}
	if ((dpu(INTF(1) + INTF_TEAR_AUTOREFRESH_CONFIG) & 0x80000000u) != 0) {
		bool saw_mdp = (rd(panel_dsi + 0x08) & 4u) != 0;

		if (!saw_mdp) {
			/* Currently idle (possibly near end of VBlank right before TE): wait up to 3 ms for next transfer. */
			for (unsigned w = 0; w < 150 && (rd(panel_dsi + 0x08) & 4u) == 0; w++) {
				delay(20);
			}
			saw_mdp = (rd(panel_dsi + 0x08) & 4u) != 0;
		}
		if (saw_mdp) {
			/* Wait for active MDP transfer (+ any DMA) to clear -> start of fresh ~2.1 ms VBlank window. */
			for (unsigned w = 0; w < 240 && (rd(panel_dsi + 0x08) & 6u) != 0; w++) {
				delay(50);
			}
			if ((rd(panel_dsi + 0x08) & 6u) == 0) {
				panel_bl_vbsync++;
			}
		}
	}
	for (unsigned k = 0; k < 2 && rc == 0; k++) {
		rc = nx789j_dsi_send_dcs(panel_dsi, cmds[k].b, cmds[k].len);
		if (rc == 0 && k == 0) {
			delay(5);
		}
	}
	return rc;
}

/* once the display is ours (hakios_dada_scanout_init): the brightness asked for */
static void
panel_init(void)
{
	uint32_t dbv = 0;

	panel_ours = hakios_soc_device() != NULL && strcmp(hakios_soc_device(), "nx789j") == 0;
	if (!panel_ours) {
		return;
	}
	{
		bool has_bl = PE_parse_boot_argn("nx789j_bl", &dbv, sizeof(dbv));
		dbv = dpu_nx_boot_bl(has_bl, dbv, panel_ours);
	}
	if (dbv != 0) {
		int rc;

		panel_bl = MIN(dbv, NX789J_BL_MAX);
		lck_mtx_lock(&panel_lock);
#ifdef KERNEL
		{
			uint32_t phys = dpu_w65_low_floor_dbv(panel_bl, panel_low_floor_cfg != 0u);
			rc = panel_brightness_locked(phys);
			if (rc == 0) {
				panel_phys_dbv_applied = phys;
				panel_bl_blanked = false;
			}
			panel_sync_dim_acl_locked(true);
		}
#else
		rc = panel_brightness_locked(panel_bl);
		if (rc == 0) {
			panel_bl_blanked = false;
		}
#endif
		lck_mtx_unlock(&panel_lock);
		say("panel: brightness DBV %u (%#x) of %#x (nx789j_bl): %d\n", panel_bl, panel_bl, NX789J_BL_MAX, rc);
	}
#ifdef KERNEL
	{
		uint32_t hz = 0;
		bool has_hz = PE_parse_boot_argn("nx789j_panel_hz", &hz, sizeof(hz));
		if (dpu_nx_panel_hz(has_hz, hz, panel_ours) == 120u) {
			panel_want_120hz = true;
		}
		if (panel_verify_call == NULL) {
			panel_verify_call = thread_call_allocate(&panel_verify_120hz_cb, NULL);
		}
		if (panel_hbm_call == NULL) {
			panel_hbm_call = thread_call_allocate(&panel_hbm_eval_cb, NULL);
		}
		if (dpu_idle_ar_call == NULL) {
			dpu_idle_ar_call = thread_call_allocate(&dpu_w65_idle_ar_cb, NULL);
		}
		dpu_w65_arm_idle_timer(DPU_W65_IDLE_STEP1_MS);
	}
#endif
	say("panel: display power requests from iOS %s (fb_power=%u)\n", panel_power_on ? "followed" : "ignored", panel_power_on);
}

/*
 * iOS's display power (MiniIOMobileFramebuffer, selector 12: in[0] 0 off, else on). True when the panel was told (or
 * already was so).
 */
void hakios_dada_panel_register_fb(uint8_t *fb, uint32_t row_bytes);
void
hakios_dada_panel_register_fb(uint8_t *fb, uint32_t row_bytes)
{
	panel_boot_fb = fb;
	panel_boot_row_bytes = row_bytes;
}

bool hakios_dada_panel_is_shutting_down(void);
bool
hakios_dada_panel_is_shutting_down(void)
{
	return __atomic_load_n(&panel_shutting_down, __ATOMIC_ACQUIRE) != 0u;
}

bool hakios_dada_panel_is_off(void);
bool
hakios_dada_panel_is_off(void)
{
	return panel_off || hakios_dada_panel_is_shutting_down();
}

/* Drive panel DBV to 0x0000 (true black) without overwriting panel_bl so wake restores user brightness. */
bool hakios_dada_panel_blank_dbv(void);
bool
hakios_dada_panel_blank_dbv(void)
{
	int rc;

	if (hakios_dada_panel_is_shutting_down()) {
		return true;
	}
	if (!sc.ready || !panel_ours) {
		return false;
	}
	lck_mtx_lock(&panel_lock);
	if (panel_off || hakios_dada_panel_is_shutting_down()) {
		lck_mtx_unlock(&panel_lock);
		return true;
	}
	rc = panel_brightness_locked(0u);
	if (rc == 0) {
		panel_bl_blanked = true;
		panel_blank_cnt++;
	}
	lck_mtx_unlock(&panel_lock);
	return rc == 0;
}

static void
panel_verify_120hz_locked(void)
{
	uint32_t panel_hz = panel_ours ? 120u : 0u, d, i = INTF(1), ar;

	(void)PE_parse_boot_argn("nx789j_panel_hz", &panel_hz, sizeof(panel_hz));
	if (panel_hz != 120u || panel_dsi == 0) {
		return;
	}
	d = intf1_measure_100ms();
	if (d >= 9u) {
		return;
	}
	say("panel: post-wake refresh dropped (+%u frames/100ms), re-sending 120Hz DCS sequence\n", d);
	ar = dpu(i + INTF_TEAR_AUTOREFRESH_CONFIG);
	if (ar & 0x80000000u) {
		wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, ar & ~0x80000000u);
	}
	for (unsigned w = 0; w < 4000 && (rd(panel_dsi + 0x08) & 6u) != 0; w++) {
		delay(10);
	}
	for (unsigned k = 0; k < sizeof(nx789j_120hz_cmds) / sizeof(nx789j_120hz_cmds[0]); k++) {
		if (nx789j_dsi_send_dcs2(panel_dsi, nx789j_120hz_cmds[k][0], nx789j_120hz_cmds[k][1]) != 0) {
			break;
		}
		delay(20);
	}
	if (ar & 0x80000000u) {
		wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, ar);
	}
	d = intf1_measure_100ms();
	say("panel: post-wake 120Hz recovery: +%u frames in 100 ms (~%u Hz)\n", d, d * 10u);
}

/* ---- Pure v57 async 120Hz wake-verify & rate helpers (host-testable, FP_ARITH=0) ---- */
static inline bool
dada_dpu_verify_120hz_should_run(bool panel_off_now, bool shutting_down, bool dsi_ready,
    uint32_t cur_gen, uint32_t expected_gen)
{
	return !panel_off_now && !shutting_down && dsi_ready && expected_gen != 0u && cur_gen == expected_gen;
}

static inline bool
dada_dpu_verify_120hz_rate_ok(uint32_t delta_frames, uint64_t elapsed_ms)
{
	if (elapsed_ms < 40u) {
		return true;
	}
	if (elapsed_ms > 2000u) {
		elapsed_ms = 2000u;
	}
	return (uint64_t)delta_frames * 100u >= 9u * elapsed_ms;
}
/* ---- End pure v57 async 120Hz wake-verify & rate helpers ---------------------------- */

#ifdef KERNEL
static void
panel_verify_120hz_cb(thread_call_param_t p0 __unused, thread_call_param_t p1)
{
	uint32_t expected_gen = (uint32_t)(uintptr_t)p1;
	uint32_t cur_gen, f1, d, i = INTF(1), ar;
	uint64_t now, elapsed_ns = 0, elapsed_ms;

	lck_mtx_lock(&panel_lock);
	cur_gen = __atomic_load_n(&panel_wake_gen, __ATOMIC_ACQUIRE);
	if (!dada_dpu_verify_120hz_should_run(panel_off, hakios_dada_panel_is_shutting_down(),
	    panel_dsi != 0 && sc.mdss != 0, cur_gen, expected_gen) ||
	    panel_verify_gen != expected_gen) {
		panel_verify_skip_cnt++;
		lck_mtx_unlock(&panel_lock);
		return;
	}
	now = mach_absolute_time();
	f1 = dpu(i + INTF_FRAME_COUNT);
	d = f1 - panel_verify_f0;
	if (now > panel_verify_t0_abs) {
		absolutetime_to_nanoseconds(now - panel_verify_t0_abs, &elapsed_ns);
	}
	elapsed_ms = elapsed_ns / NSEC_PER_MSEC;
	if (dpu_panel_active_hz != 120u || dada_dpu_verify_120hz_rate_ok(d, elapsed_ms)) {
		panel_verify_ok_cnt++;
		panel_sync_dim_acl_locked(true);
		lck_mtx_unlock(&panel_lock);
		return;
	}
	panel_verify_rec_cnt++;
	say("panel: post-wake async refresh dropped (+%u frames/%llu ms), re-sending 120Hz DCS sequence\n",
	    d, (unsigned long long)elapsed_ms);
	ar = dpu(i + INTF_TEAR_AUTOREFRESH_CONFIG);
	lck_spin_lock(&dpu_ar_lock);
	__atomic_store_n(&dpu_ar_hw_paused, 1u, __ATOMIC_RELEASE);
	if (ar & 0x80000000u) {
		wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, ar & ~0x80000000u);
	}
	lck_spin_unlock(&dpu_ar_lock);
	for (unsigned w = 0; w < 4000 && (rd(panel_dsi + 0x08) & 6u) != 0; w++) {
		delay(10);
	}
	for (unsigned k = 0; k < sizeof(nx789j_120hz_cmds) / sizeof(nx789j_120hz_cmds[0]); k++) {
		if (hakios_dada_panel_is_shutting_down()) {
			break;
		}
		if (nx789j_dsi_send_dcs2(panel_dsi, nx789j_120hz_cmds[k][0], nx789j_120hz_cmds[k][1]) != 0) {
			break;
		}
		delay(20);
	}
	if (!hakios_dada_panel_is_shutting_down() && (ar & 0x80000000u)) {
		lck_spin_lock(&dpu_ar_lock);
		wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, (ar & ~0xffffu) | 1u);
		__atomic_store_n(&dpu_ar_cur_div, 1u, __ATOMIC_RELEASE);
		__atomic_store_n(&dpu_ar_hw_paused, 0u, __ATOMIC_RELEASE);
		lck_spin_unlock(&dpu_ar_lock);
		panel_sync_dim_acl_locked(true);
	}
	lck_mtx_unlock(&panel_lock);
	if (!hakios_dada_panel_is_shutting_down()) {
		uint32_t d2 = intf1_measure_100ms();
		say("panel: post-wake async 120Hz recovery: +%u frames in 100 ms (~%u Hz)\n", d2, d2 * 10u);
	}
}

static bool
panel_verify_async_arm_locked(uint32_t *gen_out)
{
	if (panel_wake_async_verify == 0u || panel_verify_call == NULL) {
		return false;
	}
	if (!panel_want_120hz || panel_dsi == 0 || sc.mdss == 0) {
		*gen_out = 0u;
		return true;
	}
	uint32_t gen = __atomic_add_fetch(&panel_wake_gen, 1u, __ATOMIC_ACQ_REL);
	if (gen == 0u) {
		gen = __atomic_add_fetch(&panel_wake_gen, 1u, __ATOMIC_ACQ_REL);
	}
	panel_verify_gen = gen;
	panel_verify_f0 = dpu(INTF(1) + INTF_FRAME_COUNT);
	panel_verify_t0_abs = mach_absolute_time();
	*gen_out = gen;
	return true;
}

static void
panel_verify_120hz_schedule_async(uint32_t gen)
{
	uint64_t deadline = 0;

	if (gen == 0u || panel_verify_call == NULL) {
		return;
	}
	clock_interval_to_deadline(100, NSEC_PER_MSEC, &deadline);
	(void)thread_call_enter1_delayed(panel_verify_call, (thread_call_param_t)(uintptr_t)gen, deadline);
}
#endif

bool hakios_dada_panel_power(bool on);
bool
hakios_dada_panel_power(bool on)
{
	/* Stock BOE NT37801 DTS off timing: fe 00 (20ms) -> 51 00 00 (1ms) -> 28 (16ms) [+ 10 (120ms) if fb_power>=2] */
	static const struct panel_dcs_cmd off_cmds[3] = {
		{ 2, { 0xfe, 0x00, 0x00 }, 20 },
		{ 3, { 0x51, 0x00, 0x00 }, 1 },
		{ 1, { 0x28, 0x00, 0x00 }, 16 },
	};
	static const struct panel_dcs_cmd slpin_cmd[1] = {
		{ 1, { 0x10, 0x00, 0x00 }, 120 },
	};
	static const struct panel_dcs_cmd slpout_cmds[4] = {
		{ 2, { 0xfe, 0x00, 0x00 }, 1 },
		{ 1, { 0x11, 0x00, 0x00 }, 100 },
		{ 2, { 0x35, 0x00, 0x00 }, 0 },   /* stock BOE NT37801 DTS [114]: re-arm TE output */
		{ 2, { 0x53, 0x20, 0x00 }, 0 },   /* stock BOE NT37801 DTS [115]: re-arm BCTRL for DBV 0x51 */
	};
	static const struct panel_dcs_cmd on_cmds[2] = {
		{ 2, { 0xfe, 0x00, 0x00 }, 1 },
		{ 1, { 0x29, 0x00, 0x00 }, 20 },
	};
	int rc = 0;
#ifdef KERNEL
	bool schedule_async_verify = false;
	uint32_t async_verify_gen = 0u;
#endif

	if (hakios_dada_panel_is_shutting_down()) {
		/* Irreversible shutdown latch: permanently refuse display-on re-lighting. */
		return !on;
	}
	if (!sc.ready || !panel_ours || panel_power_on == 0) {
		return false;
	}
	if (on && panel_off) {
		__attribute__((weak)) extern void hakios_nx789j_touch_panel_pre_wake(void);
		if (hakios_nx789j_touch_panel_pre_wake != NULL) {
			hakios_nx789j_touch_panel_pre_wake();
		}
	}
	lck_mtx_lock(&panel_lock);
	if (hakios_dada_panel_is_shutting_down()) {
		lck_mtx_unlock(&panel_lock);
		return !on;
	}
	if (panel_off == !on) {
		lck_mtx_unlock(&panel_lock);
		return true;
	}
	if (!on) {
		/* Pause INTF1 120 Hz autorefresh while screen is dark: eliminates DPU DRAM DMA & DSI HS bursts */
		rc = panel_dcs_run(off_cmds, 3, true, true);
		if (rc == 0) {
			if (panel_power_on >= 2u) {
				int slp_rc = panel_dcs_run(slpin_cmd, 1, true, true);
				if (slp_rc == 0) {
					panel_in_sleep = true;
				} else {
					say("panel: slpin after display-off failed (%d); keeping panel_off=true\n", slp_rc);
				}
			}
			panel_off = true;
			panel_off_cnt++;
#ifdef KERNEL
			(void)__atomic_add_fetch(&panel_wake_gen, 1u, __ATOMIC_ACQ_REL);
			if (panel_hbm_st.active) {
				panel_hbm_st.active = false;
				panel_hbm_st.exit_cnt++;
			}
			panel_hbm_st.boost_dbv = 0u;
			panel_hbm_st.enter_since_ms = 0ULL;
			panel_hbm_st.exit_since_ms = 0ULL;
			panel_hbm_st.active_since_ms = 0ULL;
			__atomic_store_n(&panel_hbm_active_flag, 0u, __ATOMIC_RELEASE);
			if (dpu_idle_ar_call != NULL) {
				(void)thread_call_cancel(dpu_idle_ar_call);
			}
			__atomic_store_n(&dpu_idle_ar_armed, 0u, __ATOMIC_RELEASE);
			panel_dim_applied = 0x20u;
			panel_phys_dbv_applied = 0u;
#endif
			/* Read back DCS 0x0A on every screen-off to confirm DISON=0 (never reuse stale wake cache). */
			panel_read_power_mode_locked("off");
		}
	} else {
		bool woke_from_sleep = panel_in_sleep;
		uint32_t dbv = panel_bl != 0 ? panel_bl : 900u;
#ifdef KERNEL
		uint32_t wake_phys = dpu_w65_low_floor_dbv(dbv, panel_low_floor_cfg != 0u);
#else
		uint32_t wake_phys = dbv;
#endif
		const struct panel_dcs_cmd bcmds[2] = {
			{ 2, { 0xfe, 0x00, 0x00 }, 0 },
			{ 3, { 0x51, (uint8_t)(wake_phys >> 8), (uint8_t)wake_phys }, 0 },
		};

		if (panel_in_sleep) {
			rc = panel_dcs_run(slpout_cmds, 4, true, true);
			if (rc == 0) {
				panel_in_sleep = false;
			}
		}
		if (rc == 0) {
			rc = panel_dcs_run(on_cmds, 2, true, true);
		}
		if (rc != 0) {
			/* Never leave the panel dark: retry SLPOUT first if still in sleep, then 0x29 short/long fallback. */
			static const struct panel_dcs_cmd on_long[1] = {
				{ 2, { 0x29, 0x00, 0x00 }, 20 },
			};
			if (panel_in_sleep) {
				if (panel_dcs_run(slpout_cmds, 4, true, true) == 0) {
					panel_in_sleep = false;
				}
			}
			rc = panel_dcs_run(on_cmds, 2, true, true);
			if (rc != 0) {
				rc = panel_dcs_run(on_long, 1, true, true);
			}
		}
		(void)panel_dcs_run(bcmds, 2, true, true);
		panel_bl_blanked = false;
#ifdef KERNEL
		panel_phys_dbv_applied = wake_phys;
		panel_dim_applied = 0x20u;
		if (!woke_from_sleep) {
			/* Re-arm ACL/dim when waking from shallow display-off (non-SLPIN). */
			uint8_t want_acl = dpu_w65_acl_cmd_byte(panel_acl_cfg);
			uint8_t want_dim = dpu_w65_dim_cmd_byte(panel_dim_cfg != 0u, false);
			const struct panel_dcs_cmd pcmds[3] = {
				{ 2, { 0xfe, 0x00, 0x00 }, 0 },
				{ 2, { 0x55, want_acl, 0x00 }, 0 },
				{ 2, { 0x53, want_dim, 0x00 }, 0 },
			};
			if (panel_dcs_run(pcmds, 3, true, true) == 0) {
				panel_acl_applied = want_acl;
				panel_dim_applied = want_dim;
			}
		}
#endif
		if (panel_on_cnt == 0u || (woke_from_sleep && panel_on_cnt <= 2u)) {
			panel_read_power_mode_locked("on");
		}
		panel_resume_ar_locked();
		panel_off = false;
		panel_on_cnt++;
#ifdef KERNEL
		dpu_flip_tr.last_active_ms = dpu_w65_now_ms();
		dpu_w65_arm_idle_timer(DPU_W65_IDLE_STEP1_MS);
#endif
		if (woke_from_sleep) {
#ifdef KERNEL
			if (panel_verify_async_arm_locked(&async_verify_gen)) {
				schedule_async_verify = true;
			} else
#endif
			{
				panel_verify_120hz_locked();
			}
		}
	}
	bool cur_dark = panel_off;
	lck_mtx_unlock(&panel_lock);
	{
		extern void hakios_cpu_idle_set_panel_dark(bool dark) __attribute__((weak));
		extern void redwood_input_set_panel_dark(bool dark) __attribute__((weak));
		extern void redwood_sensors_panel_wake(void) __attribute__((weak));
		if (hakios_cpu_idle_set_panel_dark != NULL) {
			hakios_cpu_idle_set_panel_dark(cur_dark);
		}
		if (redwood_input_set_panel_dark != NULL) {
			redwood_input_set_panel_dark(cur_dark);
		}
		if (redwood_sensors_panel_wake != NULL) {
			redwood_sensors_panel_wake();
		}
#ifdef KERNEL
		{
			extern kern_return_t timer_set_user_idle_level(int ilevel) __attribute__((weak));
			if (timer_set_user_idle_level != NULL) {
				(void)timer_set_user_idle_level((cur_dark && v26_dark_coalesce != 0u) ? 128 : 0);
			}
		}
#endif
		if (!cur_dark) {
			extern void hakios_dada_cpu_panel_wake(void) __attribute__((weak));
			extern void hakios_nx789j_touch_panel_wake(void) __attribute__((weak));
			extern void hakios_fb_panel_wake(void) __attribute__((weak));
			extern void hakios_dada_wifi_wake_tx(void) __attribute__((weak));
			if (hakios_dada_cpu_panel_wake != NULL) {
				hakios_dada_cpu_panel_wake();
			}
			if (hakios_nx789j_touch_panel_wake != NULL) {
				hakios_nx789j_touch_panel_wake();
			}
			if (hakios_fb_panel_wake != NULL) {
				hakios_fb_panel_wake();
			}
			if (hakios_dada_wifi_wake_tx != NULL) {
				hakios_dada_wifi_wake_tx();
			}
#ifdef KERNEL
			{
				extern void redwood_bt_panel_wake(void) __attribute__((weak));
				extern void redwood_adsp_panel_wake(void) __attribute__((weak));
				extern void mpss_m1_panel_wake(void) __attribute__((weak));
				extern void redwood_buttons_panel_wake(void) __attribute__((weak));
				extern void redwood_rm_fan_panel_wake(void) __attribute__((weak));
				if (redwood_bt_panel_wake != NULL) {
					redwood_bt_panel_wake();
				}
				if (redwood_adsp_panel_wake != NULL) {
					redwood_adsp_panel_wake();
				}
				if (mpss_m1_panel_wake != NULL) {
					mpss_m1_panel_wake();
				}
				if (redwood_buttons_panel_wake != NULL) {
					redwood_buttons_panel_wake();
				}
				if (redwood_rm_fan_panel_wake != NULL) {
					redwood_rm_fan_panel_wake();
				}
				if (schedule_async_verify) {
					panel_verify_120hz_schedule_async(async_verify_gen);
				}
			}
#endif
		}
	}
	say("panel: display %s (fb_power=%u, mode0A=%d): %d\n", on ? "on" : "off", panel_power_on, panel_last_pwr_mode, rc);
	return rc == 0;
}

/*
 * Irreversible orderly shutdown true-black latch:
 *   1. Permanently latches panel_shutting_down=1 so no concurrent display-on / brightness / SwapEnd /
 *      scanout_end can ever re-light the OLED or paint status-bar pixels.
 *   2. Drives 0xfe 00 (1ms) -> 0x51 00 00 (1ms) -> 0x28 (16ms) with INTF1 AR paused (~18 ms to DISON=0),
 *      reads back DCS 0x0A to confirm DISON=0, zeroes boot fb & sc.buffer[0/1] using aligned 32-bit stores
 *      (device memory forbids bzero / DC ZVA), then sends 0x10 (SLPIN: 20 ms when allow_sleep=true so
 *      SpringBoard slider completes in <50 ms while 120+ ms naturally elapses before PSCI_SYSTEM_OFF;
 *      120 ms busy delay when allow_sleep=false at terminal poweroff).
 *   3. Idempotent: subsequent calls after the first latch return in 0 ms.
 */
void hakios_dada_panel_shutdown_blank(uint8_t *fb, uint32_t row_bytes, bool allow_sleep);
void
hakios_dada_panel_shutdown_blank(uint8_t *fb, uint32_t row_bytes, bool allow_sleep)
{
	static const struct panel_dcs_cmd dark_cmds[3] = {
		{ 2, { 0xfe, 0x00, 0x00 }, 1 },
		{ 3, { 0x51, 0x00, 0x00 }, 1 },
		{ 1, { 0x28, 0x00, 0x00 }, 16 },
	};
	const struct panel_dcs_cmd slpin_cmd[1] = {
		{ 1, { 0x10, 0x00, 0x00 }, allow_sleep ? 20 : 120 },
	};
	bool locked = false;
	int rc = 0;

	__atomic_store_n(&panel_shutting_down, 1u, __ATOMIC_RELEASE);
#ifdef KERNEL
	(void)__atomic_add_fetch(&panel_wake_gen, 1u, __ATOMIC_ACQ_REL);
#endif
	if (__atomic_exchange_n(&panel_shutdown_blanked, 1u, __ATOMIC_ACQ_REL) != 0u) {
		return;
	}
	if (allow_sleep) {
		lck_mtx_lock(&panel_lock);
		locked = true;
	} else {
		locked = lck_mtx_try_lock(&panel_lock);
	}
	if (fb == NULL) {
		fb = panel_boot_fb;
		row_bytes = panel_boot_row_bytes;
	}
	if (sc.mdss != 0 && panel_ours) {
		rc = panel_dcs_run(dark_cmds, 3, true, allow_sleep);
		panel_off = true;
		panel_read_power_mode_locked("shutdown");
	}
	if (fb != NULL && sc.panel_w != 0 && sc.panel_h != 0 && row_bytes >= sc.panel_w * 4u) {
		for (uint32_t y = 0; y < sc.panel_h; y++) {
			volatile uint32_t *row = (volatile uint32_t *)(fb + (size_t)y * row_bytes);
			for (uint32_t x = 0; x < sc.panel_w; x++) {
				row[x] = 0;
			}
		}
	}
	for (unsigned b = 0; b < BUFFERS; b++) {
		if (sc.buffer[b] != NULL && sc.buffer_bytes >= 4u) {
			volatile uint32_t *p = (volatile uint32_t *)sc.buffer[b];
			uint32_t words = sc.buffer_bytes / 4u;
			for (uint32_t w = 0; w < words; w++) {
				p[w] = 0;
			}
		}
	}
	__builtin_arm_dsb(0xf);
	if (sc.mdss != 0 && panel_ours) {
		int rc2 = panel_dcs_run(slpin_cmd, 1, true, allow_sleep);
		if (rc == 0) {
			rc = rc2;
		}
		panel_in_sleep = true;
		panel_off_cnt++;
	}
	if (locked) {
		lck_mtx_unlock(&panel_lock);
	}
	say("panel: orderly shutdown blank (0x51=0+0x28+0x10, AR paused, mode0A=%d, sleep=%u): %d\n",
	    panel_last_pwr_mode, allow_sleep ? 1u : 0u, rc);
}

void hakios_dada_panel_poweroff(uint8_t *fb, uint32_t row_bytes);
void
hakios_dada_panel_poweroff(uint8_t *fb, uint32_t row_bytes)
{
	hakios_dada_panel_shutdown_blank(fb, row_bytes, false);
}

uint32_t hakios_dada_panel_get_brightness(void);
uint32_t
hakios_dada_panel_get_brightness(void)
{
	return panel_bl;
}

bool hakios_dada_panel_set_brightness(uint32_t dbv);
bool
hakios_dada_panel_set_brightness(uint32_t dbv)
{
	int rc = 0;

	if (hakios_dada_panel_is_shutting_down()) {
		return false;
	}
	if (!sc.ready || !panel_ours) {
		return false;
	}
	if (dbv == 0) {
		/* Panel blanking is owned by hakios_dada_panel_blank_dbv() / panel_power(false); preserve panel_bl for wake. */
		return hakios_dada_panel_blank_dbv();
	}
	if (dbv < NX789J_BL_MIN) {
		dbv = NX789J_BL_MIN;
	} else if (dbv > NX789J_BL_MAX) {
		dbv = NX789J_BL_MAX;
	}
	lck_mtx_lock(&panel_lock);
	if (panel_off || hakios_dada_panel_is_shutting_down()) {
		/*
		 * Ignore backboardd's late fade-out / pre-wake brightness updates while off so wake restores
		 * user brightness, and return false so MiniAppleARMBacklight never poisons bl.applied_v.
		 */
		lck_mtx_unlock(&panel_lock);
		return false;
	}
	if (panel_bl == dbv && !panel_bl_blanked) {
		panel_bl_skip++;
		lck_mtx_unlock(&panel_lock);
		return true;
	}
	panel_bl = dbv;
#ifdef KERNEL
	{
		uint32_t phys_dbv = dpu_w65_low_floor_dbv(dbv, panel_low_floor_cfg != 0u);
		bool hbm_drop = false;

		(void)dpu_w65_snap_ar_1x_fast();
		if (panel_hbm_st.active) {
			if (panel_hbm_cfg == 2u && dbv < NX789J_HBM_USER_EXIT_DBV) {
				panel_hbm_st.active = false;
				panel_hbm_st.boost_dbv = 0u;
				panel_hbm_st.enter_since_ms = 0ULL;
				panel_hbm_st.exit_since_ms = 0ULL;
				panel_hbm_st.active_since_ms = 0ULL;
				panel_hbm_st.exit_cnt++;
				__atomic_store_n(&panel_hbm_active_flag, 0u, __ATOMIC_RELEASE);
				hbm_drop = true;
			} else if (panel_hbm_st.boost_dbv > NX789J_BL_MAX) {
				phys_dbv = panel_hbm_st.boost_dbv;
			}
		}
		rc = panel_brightness_locked(phys_dbv);
		if (rc == 0) {
			panel_phys_dbv_applied = phys_dbv;
			panel_bl_blanked = false;
			panel_bl_ok++;
			if (hbm_drop) {
				panel_sync_dim_acl_locked(false);
			}
		} else {
			panel_bl_err++;
		}
	}
#else
	rc = panel_brightness_locked(dbv);
	if (rc == 0) {
		panel_bl_blanked = false;
		panel_bl_ok++;
	} else {
		panel_bl_err++;
	}
#endif
	lck_mtx_unlock(&panel_lock);
	return rc == 0;
}

static int
sysctl_nx789j_bl_stats SYSCTL_HANDLER_ARGS
{
	#pragma unused(oidp, arg1, arg2)
	char buf[256];

	snprintf(buf, sizeof(buf),
	    "dbv=%u max=%u min=%u ok=%u err=%u skip=%u vbsync=%u off=%u ours=%u fb_power=%u off_cnt=%u on_cnt=%u blk=%u mode0a=%d shut=%u v57v=%u/%u/%u",
	    panel_bl, NX789J_BL_MAX, NX789J_BL_MIN, panel_bl_ok, panel_bl_err, panel_bl_skip, panel_bl_vbsync,
	    panel_off ? 1u : 0u, panel_ours ? 1u : 0u, panel_power_on,
	    panel_off_cnt, panel_on_cnt, panel_blank_cnt, panel_last_pwr_mode,
	    hakios_dada_panel_is_shutting_down() ? 1u : 0u,
#ifdef KERNEL
	    panel_verify_ok_cnt, panel_verify_rec_cnt, panel_verify_skip_cnt
#else
	    0u, 0u, 0u
#endif
	);
	return SYSCTL_OUT(req, buf, strlen(buf) + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_bl_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_bl_stats, "A", "NX789J OLED panel DCS brightness state and counters");

static int
sysctl_nx789j_bl_set SYSCTL_HANDLER_ARGS
{
	#pragma unused(oidp, arg1, arg2)
	int val = (int)panel_bl;
	int error = sysctl_handle_int(oidp, &val, 0, req);

	if (error == 0 && req->newptr != USER_ADDR_NULL && val > 0) {
		(void)hakios_dada_panel_set_brightness((uint32_t)val);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_bl_dbv, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_bl_set, "I", "NX789J OLED panel live DCS 0x51 DBV (16..3515)");

static int
sysctl_nx789j_panel_power SYSCTL_HANDLER_ARGS
{
	#pragma unused(oidp, arg1, arg2)
	int val = panel_off ? 0 : 1;
	int error = sysctl_handle_int(oidp, &val, 0, req);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		if (val != 0 && val != 1) {
			return EINVAL;
		}
		(void)hakios_dada_panel_power(val != 0);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_panel_power, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_panel_power, "I", "NX789J OLED panel power (0=off, 1=on)");

static int
sysctl_nx789j_shutdown_blank SYSCTL_HANDLER_ARGS
{
	#pragma unused(oidp, arg1, arg2)
	int val = hakios_dada_panel_is_shutting_down() ? 1 : 0;
	int error = sysctl_handle_int(oidp, &val, 0, req);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		char pname[32] = "";
		bool is_root = (suser(kauth_cred_get(), NULL) == 0);

		proc_selfname(pname, sizeof(pname));
		if (!is_root && strcmp(pname, "SpringBoard") != 0) {
			return EPERM;
		}
		if (val != 1) {
			return EINVAL;
		}
		hakios_dada_panel_shutdown_blank(NULL, 0, true);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_shutdown_blank, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_ANYBODY | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_shutdown_blank, "I", "NX789J irreversible OLED shutdown blank latch (1=latch, root/SpringBoard only)");

#ifdef KERNEL
/* ---- Wave-65 runtime display parity engines (idle AR divider, DIM/ACL, HBM, live Hz) ---------- */

static uint64_t
dpu_w65_now_ms(void)
{
	uint64_t ns = 0;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / NSEC_PER_MSEC;
}

static bool
dpu_w65_snap_ar_1x_fast(void)
{
	bool snapped = false;

	if (__atomic_load_n(&dpu_ar_cur_div, __ATOMIC_ACQUIRE) <= 1u) {
		return false;
	}
	lck_spin_lock(&dpu_ar_lock);
	if (__atomic_load_n(&dpu_ar_cur_div, __ATOMIC_RELAXED) > 1u &&
	    __atomic_load_n(&dpu_ar_hw_paused, __ATOMIC_ACQUIRE) == 0u &&
	    !panel_off && !hakios_dada_panel_is_shutting_down() &&
	    sc.mdss != 0 && (dpu_ar_base_reg & 0x80000000u) != 0u) {
		wr(sc.mdss + INTF(1) + INTF_TEAR_AUTOREFRESH_CONFIG, dpu_ar_base_reg);
		__atomic_store_n(&dpu_ar_cur_div, 1u, __ATOMIC_RELEASE);
		dpu_idle_snap_cnt++;
		snapped = true;
	}
	lck_spin_unlock(&dpu_ar_lock);
	return snapped;
}

static void
dpu_w65_arm_idle_timer(uint32_t delay_ms)
{
	uint64_t deadline = 0;

	if (dpu_idle_ar_call == NULL || panel_off || hakios_dada_panel_is_shutting_down() ||
	    __atomic_load_n(&dpu_idle_drop_cfg, __ATOMIC_RELAXED) == 0u) {
		return;
	}
	if (__atomic_exchange_n(&dpu_idle_ar_armed, 1u, __ATOMIC_ACQ_REL) != 0u) {
		return;
	}
	if (delay_ms < 250u) {
		delay_ms = 250u;
	}
	clock_interval_to_deadline(delay_ms, NSEC_PER_MSEC, &deadline);
	(void)thread_call_enter_delayed(dpu_idle_ar_call, deadline);
}

static void
dpu_w65_apply_ar_div(uint32_t target)
{
	if (__atomic_load_n(&dpu_ar_cur_div, __ATOMIC_ACQUIRE) == target) {
		return;
	}
	lck_spin_lock(&dpu_ar_lock);
	if (__atomic_load_n(&dpu_ar_hw_paused, __ATOMIC_ACQUIRE) == 0u &&
	    !panel_off && !hakios_dada_panel_is_shutting_down() &&
	    sc.mdss != 0 && (dpu_ar_base_reg & 0x80000000u) != 0u) {
		uint32_t cur = __atomic_load_n(&dpu_ar_cur_div, __ATOMIC_RELAXED);
		if (cur != target) {
			wr(sc.mdss + INTF(1) + INTF_TEAR_AUTOREFRESH_CONFIG, (dpu_ar_base_reg & ~0xffffu) | target);
			__atomic_store_n(&dpu_ar_cur_div, target, __ATOMIC_RELEASE);
			if (target == 1u) {
				dpu_idle_snap_cnt++;
			} else if (target == 2u) {
				dpu_idle_d60_cnt++;
			} else {
				dpu_idle_d30_cnt++;
			}
		}
	}
	lck_spin_unlock(&dpu_ar_lock);
}

static void
dpu_w65_idle_ar_cb(thread_call_param_t p0 __unused, thread_call_param_t p1 __unused)
{
	extern uint64_t redwood_touch_last __attribute__((weak));
	uint64_t now_abs = mach_absolute_time(), now_ms = dpu_w65_now_ms();
	uint64_t idle_touch_ms = 60000ULL;
	uint64_t last_act_ms, last_mod_ms, idle_act_ms, idle_mod_ms;
	uint32_t hz, max_div, target;

	__atomic_store_n(&dpu_idle_ar_armed, 0u, __ATOMIC_RELEASE);
	if (!sc.ready || panel_off || hakios_dada_panel_is_shutting_down()) {
		return;
	}
	if (&redwood_touch_last != NULL) {
		uint64_t lt = __atomic_load_n(&redwood_touch_last, __ATOMIC_RELAXED);
		if (lt != 0ULL && now_abs >= lt) {
			uint64_t dt_ns = 0;
			absolutetime_to_nanoseconds(now_abs - lt, &dt_ns);
			idle_touch_ms = dt_ns / NSEC_PER_MSEC;
		}
	}
	lck_spin_lock(&dpu_ar_lock);
	last_act_ms = dpu_flip_tr.last_active_ms;
	last_mod_ms = dpu_flip_tr.last_mod_ms;
	lck_spin_unlock(&dpu_ar_lock);

	idle_act_ms = (last_act_ms != 0ULL && now_ms >= last_act_ms) ? (now_ms - last_act_ms) : 60000ULL;
	idle_mod_ms = (last_mod_ms != 0ULL && now_ms >= last_mod_ms) ? (now_ms - last_mod_ms) : 60000ULL;
	hz = __atomic_load_n(&dpu_panel_active_hz, __ATOMIC_ACQUIRE);
	max_div = dpu_w65_max_idle_div(hz);
	target = dpu_w65_self_idle_div(__atomic_load_n(&dpu_idle_drop_cfg, __ATOMIC_RELAXED),
	    hz, idle_act_ms, idle_mod_ms, idle_touch_ms, panel_off, hakios_dada_panel_is_shutting_down());
	dpu_w65_apply_ar_div(target);

	/* Re-arm ONLY until deep idle (max_div) is reached -> 0 periodic wakeups on static screen! */
	if (__atomic_load_n(&dpu_idle_drop_cfg, __ATOMIC_RELAXED) != 0u && target < max_div) {
		uint64_t recent = idle_touch_ms < idle_act_ms ? idle_touch_ms : idle_act_ms;
		uint32_t next_ms;
		if (target == 1u) {
			next_ms = (recent < DPU_W65_IDLE_STEP1_MS) ?
			    (uint32_t)(DPU_W65_IDLE_STEP1_MS - recent + 50ULL) : 500u;
		} else {
			next_ms = (recent < DPU_W65_IDLE_STEP2_MS) ?
			    (uint32_t)(DPU_W65_IDLE_STEP2_MS - recent + 50ULL) : 500u;
		}
		dpu_w65_arm_idle_timer(next_ms);
	}
}

static void
dpu_w65_note_flip_fast(void)
{
	uint64_t now_ms = dpu_w65_now_ms();
	uint32_t promo;

	lck_spin_lock(&dpu_ar_lock);
	promo = dpu_w65_track_flip(&dpu_flip_tr, now_ms);
	lck_spin_unlock(&dpu_ar_lock);
	if (promo >= 2u) {
		(void)dpu_w65_snap_ar_1x_fast();
		dpu_w65_arm_idle_timer(DPU_W65_IDLE_STEP1_MS);
	} else if (promo == 1u) {
		if (__atomic_load_n(&dpu_ar_cur_div, __ATOMIC_ACQUIRE) > 2u) {
			dpu_w65_apply_ar_div(2u);
		}
		dpu_w65_arm_idle_timer(DPU_W65_IDLE_STEP1_MS);
	} else if (__atomic_load_n(&dpu_ar_cur_div, __ATOMIC_ACQUIRE) <
	    dpu_w65_max_idle_div(__atomic_load_n(&dpu_panel_active_hz, __ATOMIC_ACQUIRE))) {
		dpu_w65_arm_idle_timer(DPU_W65_IDLE_STEP1_MS);
	}
}

void hakios_dada_dpu_snap_active_ar(void);
void
hakios_dada_dpu_snap_active_ar(void)
{
	uint64_t now_ms = dpu_w65_now_ms();

	lck_spin_lock(&dpu_ar_lock);
	dpu_flip_tr.last_active_ms = now_ms;
	lck_spin_unlock(&dpu_ar_lock);
	(void)dpu_w65_snap_ar_1x_fast();
	dpu_w65_arm_idle_timer(DPU_W65_IDLE_STEP1_MS);
}

void hakios_dada_dpu_set_idle_cadence(uint64_t period_ns, uint64_t base_ns);
void
hakios_dada_dpu_set_idle_cadence(uint64_t period_ns, uint64_t base_ns)
{
	uint32_t target = dpu_w65_idle_ar_div(__atomic_load_n(&dpu_idle_drop_cfg, __ATOMIC_RELAXED),
	    __atomic_load_n(&dpu_panel_active_hz, __ATOMIC_ACQUIRE), period_ns, base_ns,
	    panel_off, hakios_dada_panel_is_shutting_down());

	if (target > 1u) {
		dpu_w65_apply_ar_div(target);
	} else if (__atomic_load_n(&dpu_ar_cur_div, __ATOMIC_ACQUIRE) <
	    dpu_w65_max_idle_div(__atomic_load_n(&dpu_panel_active_hz, __ATOMIC_ACQUIRE))) {
		dpu_w65_arm_idle_timer(DPU_W65_IDLE_STEP1_MS);
	}
}

/* VBlank-synced page-0 + 2-byte DCS write without pausing INTF1 autorefresh (caller holds panel_lock). */
static int
panel_send_reg_vblank_locked(uint8_t reg, uint8_t val)
{
	const uint8_t p0[2] = { 0xfe, 0x00 };
	const uint8_t kv[2] = { reg, val };
	int rc;

	if (sc.mdss == 0) {
		return -19;
	}
	if (panel_dsi == 0) {
		panel_dsi = ml_io_map(DSI0_PHYS, DSI0_SIZE);
		if (panel_dsi == 0) {
			return -12;
		}
	}
	if (panel_off || hakios_dada_panel_is_shutting_down()) {
		return -19;
	}
	(void)dpu_w65_snap_ar_1x_fast();
	if ((dpu(INTF(1) + INTF_TEAR_AUTOREFRESH_CONFIG) & 0x80000000u) != 0u) {
		bool saw_mdp = (rd(panel_dsi + 0x08) & 4u) != 0u;

		if (!saw_mdp) {
			for (unsigned w = 0; w < 150 && (rd(panel_dsi + 0x08) & 4u) == 0u; w++) {
				delay(20);
			}
			saw_mdp = (rd(panel_dsi + 0x08) & 4u) != 0u;
		}
		if (saw_mdp) {
			for (unsigned w = 0; w < 240 && (rd(panel_dsi + 0x08) & 6u) != 0u; w++) {
				delay(50);
			}
		}
	}
	rc = nx789j_dsi_send_dcs(panel_dsi, p0, 2);
	if (rc == 0) {
		delay(5);
		rc = nx789j_dsi_send_dcs(panel_dsi, kv, 2);
	}
	return rc;
}

static void
panel_sync_dim_acl_locked(bool force)
{
	uint8_t want_dim, want_acl;

	if (!sc.ready || !panel_ours || panel_off || hakios_dada_panel_is_shutting_down()) {
		return;
	}
	want_dim = dpu_w65_dim_cmd_byte(__atomic_load_n(&panel_dim_cfg, __ATOMIC_RELAXED) != 0u, panel_hbm_st.active);
	want_acl = dpu_w65_acl_cmd_byte(__atomic_load_n(&panel_acl_cfg, __ATOMIC_RELAXED));
	if (force || panel_dim_applied != want_dim) {
		if (panel_send_reg_vblank_locked(0x53u, want_dim) == 0) {
			panel_dim_applied = want_dim;
		}
	}
	if (force || panel_acl_applied != want_acl) {
		if (panel_send_reg_vblank_locked(0x55u, want_acl) == 0) {
			panel_acl_applied = want_acl;
		}
	}
}

static void
panel_hbm_eval_locked(uint32_t lux_milli, uint64_t now_ms)
{
	extern int redwood_battery_temperature(void) __attribute__((weak));
	extern int hakios_dada_cpu_soc_temp_dc(void) __attribute__((weak));
	int32_t batt_dc = -2730, soc_dc = -2730;
	bool was_active = panel_hbm_st.active;
	uint32_t prev_boost = panel_hbm_st.boost_dbv;
	uint32_t new_boost;

	if (!sc.ready || !panel_ours || panel_off || hakios_dada_panel_is_shutting_down()) {
		return;
	}
	if (redwood_battery_temperature != NULL) {
		batt_dc = (int32_t)redwood_battery_temperature();
	}
	if (hakios_dada_cpu_soc_temp_dc != NULL) {
		soc_dc = (int32_t)hakios_dada_cpu_soc_temp_dc();
	}
	new_boost = dpu_w65_hbm_eval(&panel_hbm_st,
	    __atomic_load_n(&panel_hbm_cfg, __ATOMIC_RELAXED),
	    lux_milli, panel_bl, batt_dc, soc_dc, panel_off, now_ms);
	__atomic_store_n(&panel_hbm_active_flag, panel_hbm_st.active ? 1u : 0u, __ATOMIC_RELEASE);

	if (new_boost > NX789J_BL_MAX) {
		/* Entering or updating outdoor HBM: ensure instant 0x53=0x20 first, then drive DBV up to 0x0fe0 */
		if (panel_dim_applied != 0x20u) {
			if (panel_send_reg_vblank_locked(0x53u, 0x20u) == 0) {
				panel_dim_applied = 0x20u;
			}
		}
		if (!was_active || new_boost != prev_boost || panel_phys_dbv_applied != new_boost) {
			(void)dpu_w65_snap_ar_1x_fast();
			if (panel_brightness_locked(new_boost) == 0) {
				panel_phys_dbv_applied = new_boost;
				panel_bl_blanked = false;
				panel_bl_ok++;
			} else {
				panel_bl_err++;
			}
		}
	} else if (was_active) {
		/* Exiting HBM: restore user physical DBV & re-arm DDIC smooth dimming */
		uint32_t restore = panel_bl != 0u ?
		    dpu_w65_low_floor_dbv(panel_bl, __atomic_load_n(&panel_low_floor_cfg, __ATOMIC_RELAXED) != 0u) : 900u;
		(void)dpu_w65_snap_ar_1x_fast();
		if (panel_brightness_locked(restore) == 0) {
			panel_phys_dbv_applied = restore;
			panel_bl_blanked = false;
			panel_bl_ok++;
		} else {
			panel_bl_err++;
		}
		panel_sync_dim_acl_locked(false);
	}
}

static void
panel_hbm_eval_cb(thread_call_param_t p0 __unused, thread_call_param_t p1 __unused)
{
	uint32_t lux = __atomic_load_n(&panel_als_lux_milli, __ATOMIC_ACQUIRE);
	uint64_t ms = __atomic_load_n(&panel_als_now_ms, __ATOMIC_ACQUIRE);

	if (ms == 0ULL) {
		ms = dpu_w65_now_ms();
	}
	lck_mtx_lock(&panel_lock);
	panel_hbm_eval_locked(lux, ms);
	lck_mtx_unlock(&panel_lock);
}

void hakios_dada_panel_als_lux_hint(uint32_t lux_milli, uint64_t now_ms);
void
hakios_dada_panel_als_lux_hint(uint32_t lux_milli, uint64_t now_ms)
{
	__atomic_store_n(&panel_als_lux_milli, lux_milli, __ATOMIC_RELAXED);
	__atomic_store_n(&panel_als_now_ms, now_ms, __ATOMIC_RELEASE);

	if (!sc.ready || !panel_ours || panel_off || hakios_dada_panel_is_shutting_down() || panel_hbm_call == NULL) {
		return;
	}
	/* Zero idle wakeups indoors: only schedule HBM evaluation when lux is near HBM range or HBM is active/forced. */
	uint32_t mode = __atomic_load_n(&panel_hbm_cfg, __ATOMIC_RELAXED);
	if (mode == 0u) {
		return;
	}
	if (mode >= 2u && __atomic_load_n(&panel_hbm_active_flag, __ATOMIC_ACQUIRE) == 0u &&
	    lux_milli < NX789J_HBM_EXIT_LUX_M) {
		return;
	}
	if (now_ms >= panel_hbm_last_eval_ms && (now_ms - panel_hbm_last_eval_ms) < 250ULL) {
		return;
	}
	panel_hbm_last_eval_ms = now_ms;
	(void)thread_call_enter(panel_hbm_call);
}

static int
panel_switch_hz_locked(uint32_t target_hz)
{
	extern void hakios_fb_set_active_hz(uint32_t hz) __attribute__((weak));
	const uint8_t (*cmds)[2] = NULL;
	unsigned ncmds = 0;
	uint32_t i = INTF(1), vs_new, d_meas;
	int rc = 0;

	if (!sc.ready || !panel_ours || panel_off || hakios_dada_panel_is_shutting_down()) {
		return ENXIO;
	}
	if (target_hz == 60u) {
		cmds = nx789j_60hz_cmds;
		ncmds = (unsigned)(sizeof(nx789j_60hz_cmds) / sizeof(nx789j_60hz_cmds[0]));
	} else if (target_hz == 90u) {
		cmds = nx789j_90hz_cmds;
		ncmds = (unsigned)(sizeof(nx789j_90hz_cmds) / sizeof(nx789j_90hz_cmds[0]));
	} else if (target_hz == 120u) {
		cmds = nx789j_120hz_cmds;
		ncmds = (unsigned)(sizeof(nx789j_120hz_cmds) / sizeof(nx789j_120hz_cmds[0]));
	} else {
		return EINVAL;
	}
	if (dpu_panel_active_hz == target_hz) {
		return 0;
	}
	if (panel_dsi == 0) {
		panel_dsi = ml_io_map(DSI0_PHYS, DSI0_SIZE);
		if (panel_dsi == 0) {
			return ENOMEM;
		}
	}
	lck_spin_lock(&dpu_ar_lock);
	__atomic_store_n(&dpu_ar_hw_paused, 1u, __ATOMIC_RELEASE);
	if (dpu_ar_base_reg & 0x80000000u) {
		wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, dpu_ar_base_reg & ~0x80000000u);
	}
	lck_spin_unlock(&dpu_ar_lock);

	for (unsigned w = 0; w < 4000 && (rd(panel_dsi + 0x08) & 6u) != 0u; w++) {
		delay(10);
	}
	for (unsigned k = 0; k < ncmds; k++) {
		rc = nx789j_dsi_send_dcs2(panel_dsi, cmds[k][0], cmds[k][1]);
		delay(20);
		if (rc != 0) {
			break;
		}
	}
	vs_new = dpu_w65_vsync_cnt_for_hz(sc.saved_vsync, target_hz);
	if (rc == 0) {
		wr(sc.mdss + i + INTF_TEAR_SYNC_CONFIG_VSYNC, vs_new);
		sc.tear_modified = true;
	}
	lck_spin_lock(&dpu_ar_lock);
	if (dpu_ar_base_reg & 0x80000000u) {
		wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, dpu_ar_base_reg);
	}
	__atomic_store_n(&dpu_ar_cur_div, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&dpu_ar_hw_paused, 0u, __ATOMIC_RELEASE);
	lck_spin_unlock(&dpu_ar_lock);

	if (rc != 0) {
		return EIO;
	}
	d_meas = intf1_measure_100ms();
	if (d_meas == 0u) {
		say("panel: live %u Hz switch stalled INTF1, reverting to 60 Hz\n", target_hz);
		lck_spin_lock(&dpu_ar_lock);
		__atomic_store_n(&dpu_ar_hw_paused, 1u, __ATOMIC_RELEASE);
		if (dpu_ar_base_reg & 0x80000000u) {
			wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, dpu_ar_base_reg & ~0x80000000u);
		}
		lck_spin_unlock(&dpu_ar_lock);
		for (unsigned k = 0; k < sizeof(nx789j_60hz_cmds) / sizeof(nx789j_60hz_cmds[0]); k++) {
			(void)nx789j_dsi_send_dcs2(panel_dsi, nx789j_60hz_cmds[k][0], nx789j_60hz_cmds[k][1]);
			delay(20);
		}
		wr(sc.mdss + i + INTF_TEAR_SYNC_CONFIG_VSYNC, sc.saved_vsync);
		lck_spin_lock(&dpu_ar_lock);
		if (dpu_ar_base_reg & 0x80000000u) {
			wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, dpu_ar_base_reg);
		}
		__atomic_store_n(&dpu_ar_cur_div, 1u, __ATOMIC_RELEASE);
		__atomic_store_n(&dpu_ar_hw_paused, 0u, __ATOMIC_RELEASE);
		lck_spin_unlock(&dpu_ar_lock);
		dpu_panel_active_hz = 60u;
		panel_want_120hz = false;
		if (hakios_fb_set_active_hz != NULL) {
			hakios_fb_set_active_hz(60u);
		}
		return EIO;
	}
	dpu_panel_active_hz = target_hz;
	panel_want_120hz = (target_hz == 120u);
	if (hakios_fb_set_active_hz != NULL) {
		hakios_fb_set_active_hz(target_hz);
	}
	say("panel: live refresh switched to %u Hz (+%u frames/100ms, vsync=%08x)\n", target_hz, d_meas, vs_new);
	return 0;
}

static int
sysctl_nx789j_dpu_idle_drop SYSCTL_HANDLER_ARGS
{
	#pragma unused(oidp, arg1, arg2)
	int val = (int)__atomic_load_n(&dpu_idle_drop_cfg, __ATOMIC_RELAXED);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err == 0 && req->newptr != USER_ADDR_NULL) {
		if (val != 0 && val != 1) {
			return EINVAL;
		}
		__atomic_store_n(&dpu_idle_drop_cfg, (uint32_t)val, __ATOMIC_RELEASE);
		if (val == 0) {
			(void)dpu_w65_snap_ar_1x_fast();
		} else {
			dpu_w65_arm_idle_timer(500u);
		}
	}
	return err;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_dpu_idle_drop, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_dpu_idle_drop, "I", "NX789J command-mode DPU static autorefresh drop (0=off, 1=120/60/30Hz)");

static int
sysctl_nx789j_panel_dim SYSCTL_HANDLER_ARGS
{
	#pragma unused(oidp, arg1, arg2)
	int val = (int)__atomic_load_n(&panel_dim_cfg, __ATOMIC_RELAXED);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err == 0 && req->newptr != USER_ADDR_NULL) {
		if (val != 0 && val != 1) {
			return EINVAL;
		}
		__atomic_store_n(&panel_dim_cfg, (uint32_t)val, __ATOMIC_RELEASE);
		lck_mtx_lock(&panel_lock);
		panel_sync_dim_acl_locked(false);
		lck_mtx_unlock(&panel_lock);
	}
	return err;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_panel_dim, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_panel_dim, "I", "NX789J RM692H5 hardware DDIC smooth dimming (0=off 0x20, 1=on 0x28)");

static int
sysctl_nx789j_panel_acl SYSCTL_HANDLER_ARGS
{
	#pragma unused(oidp, arg1, arg2)
	int val = (int)__atomic_load_n(&panel_acl_cfg, __ATOMIC_RELAXED);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err == 0 && req->newptr != USER_ADDR_NULL) {
		if (val < 0 || val > 3) {
			return EINVAL;
		}
		__atomic_store_n(&panel_acl_cfg, (uint32_t)val, __ATOMIC_RELEASE);
		lck_mtx_lock(&panel_lock);
		panel_sync_dim_acl_locked(false);
		lck_mtx_unlock(&panel_lock);
	}
	return err;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_panel_acl, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_panel_acl, "I", "NX789J RM692H5 OLED ACL level (0=off 0x10, 1=low 0x13, 2=mid 0x12, 3=high 0x11)");

static int
sysctl_nx789j_panel_low_floor SYSCTL_HANDLER_ARGS
{
	#pragma unused(oidp, arg1, arg2)
	int val = (int)__atomic_load_n(&panel_low_floor_cfg, __ATOMIC_RELAXED);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err == 0 && req->newptr != USER_ADDR_NULL) {
		if (val != 0 && val != 1) {
			return EINVAL;
		}
		__atomic_store_n(&panel_low_floor_cfg, (uint32_t)val, __ATOMIC_RELEASE);
		lck_mtx_lock(&panel_lock);
		if (!panel_off && panel_bl != 0u && !panel_hbm_st.active) {
			uint32_t phys = dpu_w65_low_floor_dbv(panel_bl, val != 0);
			if (phys != panel_phys_dbv_applied) {
				(void)dpu_w65_snap_ar_1x_fast();
				if (panel_brightness_locked(phys) == 0) {
					panel_phys_dbv_applied = phys;
					panel_bl_ok++;
				}
			}
		}
		lck_mtx_unlock(&panel_lock);
	}
	return err;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_panel_low_floor, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_panel_low_floor, "I", "NX789J low-night eye-care DBV floor (0=legacy 16, 1=smooth 4..96)");

static int
sysctl_nx789j_panel_hbm SYSCTL_HANDLER_ARGS
{
	#pragma unused(oidp, arg1, arg2)
	int val = (int)__atomic_load_n(&panel_hbm_cfg, __ATOMIC_RELAXED);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err == 0 && req->newptr != USER_ADDR_NULL) {
		if (val < 0 || val > 2) {
			return EINVAL;
		}
		__atomic_store_n(&panel_hbm_cfg, (uint32_t)val, __ATOMIC_RELEASE);
		lck_mtx_lock(&panel_lock);
		panel_hbm_eval_locked(__atomic_load_n(&panel_als_lux_milli, __ATOMIC_RELAXED), dpu_w65_now_ms());
		lck_mtx_unlock(&panel_lock);
	}
	return err;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_panel_hbm, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_panel_hbm, "I", "NX789J outdoor HBM overdrive 0xdbb..0x0fe0 (0=off, 1=force, 2=auto_als)");

static int
sysctl_nx789j_panel_hz SYSCTL_HANDLER_ARGS
{
	#pragma unused(oidp, arg1, arg2)
	int val = (int)dpu_panel_active_hz;
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err == 0 && req->newptr != USER_ADDR_NULL) {
		if (val != 60 && val != 90 && val != 120) {
			return EINVAL;
		}
		lck_mtx_lock(&panel_lock);
		err = panel_switch_hz_locked((uint32_t)val);
		lck_mtx_unlock(&panel_lock);
	}
	return err;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_panel_hz, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_panel_hz, "I", "NX789J live panel refresh rate (60, 90, or 120 Hz)");

static int
sysctl_nx789j_disp_w65_stats SYSCTL_HANDLER_ARGS
{
	#pragma unused(oidp, arg1, arg2)
	char buf[384];
	uint32_t ar_live = (sc.mdss != 0) ? dpu(INTF(1) + INTF_TEAR_AUTOREFRESH_CONFIG) : 0u;
	uint32_t fc_live = (sc.mdss != 0) ? dpu(INTF(1) + INTF_FRAME_COUNT) : 0u;

	snprintf(buf, sizeof(buf),
	    "hz=%u ar_div=%u ar=0x%08x idle_drop=%u d60=%llu d30=%llu snap=%llu "
	    "dim=%u(0x%02x) acl=%u(0x%02x) low_fl=%u dbv=%u phys=%u "
	    "hbm=%u act=%u hbm_dbv=%u hbm_max=%u hbm_en=%u/%u thcap=%u/%u lux=%u intf1_fc=%u",
	    dpu_panel_active_hz,
	    __atomic_load_n(&dpu_ar_cur_div, __ATOMIC_RELAXED),
	    ar_live,
	    __atomic_load_n(&dpu_idle_drop_cfg, __ATOMIC_RELAXED),
	    (unsigned long long)dpu_idle_d60_cnt,
	    (unsigned long long)dpu_idle_d30_cnt,
	    (unsigned long long)dpu_idle_snap_cnt,
	    __atomic_load_n(&panel_dim_cfg, __ATOMIC_RELAXED), (unsigned)panel_dim_applied,
	    __atomic_load_n(&panel_acl_cfg, __ATOMIC_RELAXED), (unsigned)panel_acl_applied,
	    __atomic_load_n(&panel_low_floor_cfg, __ATOMIC_RELAXED),
	    panel_bl, panel_phys_dbv_applied,
	    __atomic_load_n(&panel_hbm_cfg, __ATOMIC_RELAXED),
	    panel_hbm_st.active ? 1u : 0u,
	    panel_hbm_st.boost_dbv, NX789J_BL_HBM_MAX,
	    panel_hbm_st.enter_cnt, panel_hbm_st.exit_cnt,
	    panel_hbm_st.therm_capped ? 1u : 0u, panel_hbm_st.therm_cap_cnt,
	    __atomic_load_n(&panel_als_lux_milli, __ATOMIC_RELAXED) / 1000u,
	    fc_live);
	return SYSCTL_OUT(req, buf, strlen(buf) + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_disp_w65_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_disp_w65_stats, "A", "NX789J Wave-65 display parity telemetry (AR drop, DIM, ACL, HBM, live Hz)");
#endif

int hakios_dada_scanout_init(uint64_t fb, uint32_t panel_w, uint32_t panel_h, uint32_t row_bytes, uint32_t frame_bytes);
int
hakios_dada_scanout_init(uint64_t fb, uint32_t panel_w, uint32_t panel_h, uint32_t row_bytes, uint32_t frame_bytes)
{
	uint32_t mode = 0, at;

	{
		bool has_mode = PE_parse_boot_argn("dadascan", &mode, sizeof(mode));
		mode = dpu_nx_scan_mode(has_mode, mode, dpu_is_nx789j_board());
	}
	if (mode == 0) {
		return -1;
	}
	if (!clocks(mode == 3u)) {
		say("the display controller's clocks are not on: it is left alone, the CPU copies frames\n");
		return -1;
	}
	if (mode == 3) {                /* the clocks alone */
		return -1;
	}
	sc.mdss = ml_io_map(MDSS_PHYS, MDSS_SIZE);
	if (sc.mdss == 0) {
		say("the display controller not mapped\n");
		return -1;
	}
	if (mode == 2) {
		look(fb);
		return -1;
	}
	say("MDSS %08x, DPU %08x; fb=%#llx (clks ok)\n", dpu(0), dpu(MDP), fb);
	nx789j_configure_refresh();
	/* the pipes that read the boot framebuffer, and the CTL that drives the panel's interface */
	for (unsigned p = 0; p < PIPES; p++) {
		uint32_t b = MDP + sspp[p].base, a = dpu(b + SSPP_SRC0_ADDR);

		if (a != 0 && dpu(b + SSPP_SRC_SIZE) != 0 && a >= fb && a < fb + (uint64_t)row_bytes * panel_h) {
			sc.pipes |= 1u << p;
			sc.flush |= sspp[p].flush;
			for (unsigned r = 0; r < SAVED; r++) {
				sc.saved[p][r] = dpu(b + saved_regs[r]);
			}
		}
	}
	if (sc.pipes == 0) {
		say("no pipe reads the boot framebuffer at %#llx: the CPU copies frames\n", fb);
		return -1;
	}
	sc.ctl = ~0u;
	for (unsigned n = 0; n < 6 && sc.ctl == ~0u; n++) {
		if (dpu(CTL(n) + CTL_INTF_ACTIVE) & 0x6) {      /* INTF1 or INTF2: DSI */
			sc.ctl = n;
		}
	}
	if (sc.ctl == ~0u) {
		say("no CTL drives a DSI interface\n");
		return -1;
	}
	sc.flush |= CTL_FLUSH_CTL;
	sc.panel_w = panel_w;
	sc.panel_h = panel_h;

	/*
	 * Buffers in DT splash_region (0xfc800000..0xff300000, 43 MiB), 1 MiB aligned, outside XNU DRAM:
	 *   - Slot 0: 0xfd500000 (13 MiB)  - always primary swapchain slot 0
	 *   - Slot 1: 0xfe200000 (13 MiB)  - always swapchain slot 1
	 *   - Slot 2: 0xfc800000 (13 MiB)  - reclaimed boot FB slot (when dadascan_zc_slots=3, default 3),
	 *     strictly ineligible until DPU has flipped off boot_fb (sc.on_panel == false) and leaving
	 *     the top 4 MiB (0xfef00000..0xff300000) untouched for the GPU splash_zc probe at 0xff2ff000.
	 */
	sc.boot_fb_pa = (uint32_t)fb;
	sc.buffer_bytes = (frame_bytes + 0xfffff) & ~0xfffffu;
	at = (uint32_t)((fb + (uint64_t)row_bytes * panel_h + 0xfffff) & ~0xfffffull);
	if (fb < SPLASH_PHYS || at + BUFFERS_COPY * sc.buffer_bytes > SPLASH_PHYS + SPLASH_SIZE) {
		say("no room in the splash region for %u buffers of %u bytes after the framebuffer at %#llx\n", BUFFERS_COPY,
		    sc.buffer_bytes, fb);
		return -1;
	}
	for (unsigned i = 0; i < BUFFERS_COPY; i++) {
		sc.buffer_pa[i] = at + i * sc.buffer_bytes;
		for (uint32_t off = 0; off < sc.buffer_bytes; off += 0x100000) {
			if (pmap_valid_address(sc.buffer_pa[i] + off)) {
				say("%#x is the kernel's memory: no buffers there\n", sc.buffer_pa[i] + off);
				return -1;
			}
		}
	}
	sc.zc_slots = BUFFERS_COPY;
	{
		uint32_t zc_slots_req = 3u;

		(void)PE_parse_boot_argn("dadascan_zc_slots", &zc_slots_req, sizeof(zc_slots_req));
		if (zc_slots_req >= 3u && fb == SPLASH_PHYS && (uint32_t)fb + sc.buffer_bytes <= at) {
			bool fb_dram_conflict = false;
			for (uint32_t off = 0; off < sc.buffer_bytes; off += 0x100000) {
				if (pmap_valid_address((uint32_t)fb + off)) {
					fb_dram_conflict = true;
					break;
				}
			}
			if (!fb_dram_conflict) {
				sc.buffer_pa[2] = (uint32_t)fb;
				sc.zc_slots = 3u;
			}
		}
	}
	/*
	 * Arm pmap Normal non-cacheable range for splash_region scanout buffers BEFORE ml_io_map_wcomb()
	 * and userland backboardd createMappingInTask(kIOMapWriteCombineCache): without this, XNU
	 * wimg_to_pte(VM_WIMG_WCOMB) maps non-DRAM addresses as Device-GRE where DC ZVA / unaligned
	 * accesses fault (kernel panic in bzero or SIGBUS in backboardd).
	 *
	 * Guardrail #2 (0xfc800000 attribute safety): PE_state.video.v_baseaddr mapped 0xfc800000 as
	 * Device-GRE at early boot (also non-cacheable -> zero D-cache lines). Video console stops before
	 * sc.on_panel becomes false, slot 2 is never claimed while sc.on_panel == true, and DSB SY strictly
	 * separates any fallback transition back to boot_fb.
	 */
	{
		extern uint64_t hakios_splash_nc_lo __attribute__((weak));
		extern uint64_t hakios_splash_nc_hi __attribute__((weak));
		if (&hakios_splash_nc_lo != NULL && &hakios_splash_nc_hi != NULL) {
			hakios_splash_nc_lo = (uint64_t)(sc.zc_slots >= 3u ? sc.buffer_pa[2] : sc.buffer_pa[0]);
			hakios_splash_nc_hi = (uint64_t)sc.buffer_pa[BUFFERS_COPY - 1] + (uint64_t)sc.buffer_bytes;
			sc.splash_nc_armed = true;
		}
	}
	for (unsigned i = 0; i < sc.zc_slots; i++) {
		sc.buffer[i] = (uint8_t *)ml_io_map_wcomb(sc.buffer_pa[i], sc.buffer_bytes);
		if (sc.buffer[i] == NULL) {
			if (i >= BUFFERS_COPY) {
				/* Gracefully degrade to 2 slots if slot 2 mapping fails. */
				sc.buffer_pa[2] = 0;
				sc.zc_slots = BUFFERS_COPY;
				break;
			}
			say("buffer %u not mapped\n", i);
			return -1;
		}
	}
	/* does a flush alone get taken (video mode, or command mode refreshing itself), or does each frame need a start? */
	kick();
	if (!flush_taken(50000)) {
		sc.need_start = true;
		kick();
		if (!flush_taken(50000)) {
			say("CTL does not take a flush (flush %08x): the CPU copies frames\n", dpu(CTL(sc.ctl) + CTL_FLUSH));
			return -1;
		}
	}
	if (sc.zc_slots >= 3u) {
		say("ctl%u drives pipes %#x (flush %#x%s); buffers of %u bytes at %#x, %#x and slot2 %#x (3-slot ZC ready)\n",
		    sc.ctl, sc.pipes, sc.flush, sc.need_start ? ", a start each" : "", sc.buffer_bytes,
		    sc.buffer_pa[0], sc.buffer_pa[1], sc.buffer_pa[2]);
	} else {
		say("ctl%u drives pipes %#x (flush %#x%s); buffers of %u bytes at %#x and %#x\n", sc.ctl, sc.pipes, sc.flush,
		    sc.need_start ? ", a start each" : "", sc.buffer_bytes, sc.buffer_pa[0], sc.buffer_pa[1]);
	}
	sc.shown = -1;
	sc.on_panel = true;
	sc.ready = true;
	panel_init();
	return 0;
}

/* The buffer to copy the next frame into (the one not on screen), BYTES at most; NULL: none. */
uint8_t *hakios_dada_scanout_buffer(uint32_t bytes);
bool hakios_dada_scanout_pending(void);

bool
hakios_dada_scanout_pending(void)
{
	return sc.ready && __atomic_load_n(&sc.pending, __ATOMIC_ACQUIRE);
}

uint8_t *
hakios_dada_scanout_buffer(uint32_t bytes)
{
	if (hakios_dada_panel_is_shutting_down() || !sc.ready || bytes > sc.buffer_bytes) {
		return NULL;
	}
	int next = sc.shown == 0 ? 1 : 0;
	/* Never copy-overwrite a splash slot currently backing a live zero-copy IOSurface. */
	if ((__atomic_load_n(&sc.zc_claimed, __ATOMIC_ACQUIRE) & (1u << (uint32_t)next)) != 0u) {
		return NULL;
	}
	/* the buffer given is the one the flip before last left: the last flip must be taken before it is written again */
	if (__atomic_load_n(&sc.pending, __ATOMIC_ACQUIRE)) {
		if (panel_off) {
			/* INTF1 autorefresh is paused while panel is off: do not overwrite the live buffer or spin 40 ms */
			return NULL;
		}
		if (!flush_taken(40000)) {
			sc.waits_long++;
			return NULL;
		}
		__atomic_store_n(&sc.pending, false, __ATOMIC_RELEASE);
	}
	return sc.buffer[next];
}

/*
 * Opt-in SM8750 DPU Zero-Copy Scanout (boot-arg dadascan_zc=1, default 0 until silicon probe passes):
 * backboardd's two full-screen BGRA swapchain surfaces are backed directly by sc.buffer_pa[0..1] inside
 * DT splash_region (0xfc800000..0xff300000) so the GPU renders straight into DPU scanout memory with
 * ZERO CPU copy and ZERO D-cache clean/invalidate.
 */
static TUNABLE(uint32_t, scan_async, "dadascan_async", 1);
static TUNABLE(uint32_t, scan_zc_cfg, "dadascan_zc", 0);

static inline bool
dada_dpu_zc_geom_ok(uint32_t width, uint32_t height, uint32_t panel_w, uint32_t panel_h,
    uint32_t mapped_bytes, uint32_t buffer_bytes)
{
	if (panel_w == 0u || panel_h == 0u || buffer_bytes == 0u) {
		return false;
	}
	if (width < panel_w || width > panel_w + 64u) {
		return false;
	}
	if (height + 64u < panel_h || height > panel_h + 64u) {
		return false;
	}
	return mapped_bytes != 0u && mapped_bytes <= buffer_bytes;
}

bool hakios_dada_scanout_zc_eligible(uint32_t width, uint32_t height, uint32_t mapped_bytes);
bool
hakios_dada_scanout_zc_eligible(uint32_t width, uint32_t height, uint32_t mapped_bytes)
{
	extern bool hakios_dada_gpu_splash_zc_ready(void) __attribute__((weak));

	if (scan_zc_cfg == 0u || !sc.ready) {
		return false;
	}
	if (!sc.splash_nc_armed) {
		if (!sc.zc_nc_warned) {
			sc.zc_nc_warned = true;
			say("splash_zc refused: pmap Normal-NC range not linked (prevents Device-GRE DC ZVA/SIGBUS)\n");
		}
		return false;
	}
	if (hakios_dada_gpu_splash_zc_ready == NULL || !hakios_dada_gpu_splash_zc_ready()) {
		return false;
	}
	return dada_dpu_zc_geom_ok(width, height, sc.panel_w, sc.panel_h, mapped_bytes, sc.buffer_bytes);
}

/* ---- Pure 3-slot zero-copy slot selector (host-testable, FP_ARITH=0) ---------------------------- */
static inline int
dada_dpu_zc_select_slot(uint32_t claimed_mask, uint32_t zc_slots, bool on_panel)
{
	uint32_t limit = zc_slots > BUFFERS ? (uint32_t)BUFFERS : zc_slots;

	/*
	 * Guardrail #1: fixed slot order [0:0xfd500000, 1:0xfe200000, 2:0xfc800000].
	 * Never claim slot 2 (reclaimed boot_fb) while DPU is still scanning out boot_fb (on_panel == true).
	 */
	if (on_panel && limit > BUFFERS_COPY) {
		limit = BUFFERS_COPY;
	}
	for (uint32_t i = 0u; i < limit; i++) {
		if ((claimed_mask & (1u << i)) == 0u) {
			return (int)i;
		}
	}
	return -1;
}
/* ---- End pure 3-slot zero-copy slot selector ---------------------------------------------------- */

int hakios_dada_scanout_claim_slot(uint32_t mapped_bytes, uint64_t *pa_out, uint8_t **kva_out, uint32_t *cap_out);
int
hakios_dada_scanout_claim_slot(uint32_t mapped_bytes, uint64_t *pa_out, uint8_t **kva_out, uint32_t *cap_out)
{
	if (scan_zc_cfg == 0u || !sc.ready || mapped_bytes == 0u || mapped_bytes > sc.buffer_bytes) {
		return -1;
	}
	uint32_t cur = __atomic_load_n(&sc.zc_claimed, __ATOMIC_RELAXED);
	for (;;) {
		bool boot_fb_busy = __atomic_load_n(&sc.on_panel, __ATOMIC_ACQUIRE) ||
		    !__atomic_load_n(&sc.boot_fb_free, __ATOMIC_ACQUIRE);
		int found = dada_dpu_zc_select_slot(cur, sc.zc_slots, boot_fb_busy);
		if (found < 0 || sc.buffer[found] == NULL) {
			return -1;
		}
		uint32_t next = cur | (1u << (uint32_t)found);
		if (__atomic_compare_exchange_n(&sc.zc_claimed, &cur, next, true, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
			if (pa_out != NULL) {
				*pa_out = (uint64_t)sc.buffer_pa[found];
			}
			if (kva_out != NULL) {
				*kva_out = sc.buffer[found];
			}
			if (cap_out != NULL) {
				*cap_out = sc.buffer_bytes;
			}
			return found;
		}
	}
}

void hakios_dada_scanout_release_slot(int slot);
void
hakios_dada_scanout_release_slot(int slot)
{
	if (slot < 0 || (uint32_t)slot >= sc.zc_slots) {
		return;
	}
	__atomic_fetch_and(&sc.zc_claimed, ~(1u << (uint32_t)slot), __ATOMIC_RELEASE);
}

uint32_t hakios_dada_scanout_zc_slot_count(void);
uint32_t
hakios_dada_scanout_zc_slot_count(void)
{
	return sc.ready ? sc.zc_slots : 0u;
}

bool hakios_dada_scanout_wait_latch(uint32_t limit_us);
bool
hakios_dada_scanout_wait_latch(uint32_t limit_us)
{
	if (!sc.ready) {
		return true;
	}
	if (!__atomic_load_n(&sc.pending, __ATOMIC_ACQUIRE)) {
		return true;
	}
	if (hakios_dada_panel_is_shutting_down() || panel_off) {
		return false;
	}
#ifdef KERNEL
	{
		uint32_t div = __atomic_load_n(&dpu_ar_cur_div, __ATOMIC_ACQUIRE);
		if (div > 1u && limit_us < div * 12000u) {
			limit_us = div * 12000u;
		}
	}
#endif
	if (flush_taken(limit_us)) {
		__atomic_store_n(&sc.pending, false, __ATOMIC_RELEASE);
		if (!__atomic_load_n(&sc.on_panel, __ATOMIC_ACQUIRE)) {
			__atomic_store_n(&sc.boot_fb_free, true, __ATOMIC_RELEASE);
		}
		return true;
	}
	return false;
}

bool hakios_dada_scanout_present_slot(int slot, uint32_t stride, uint32_t w, uint32_t h);
bool
hakios_dada_scanout_present_slot(int slot, uint32_t stride, uint32_t w, uint32_t h)
{
	int32_t cx = ((int32_t)w - (int32_t)sc.panel_w) / 2;
	uint32_t sy = h > sc.panel_h ? (h - sc.panel_h) / 2 : 0, rows = MIN(h, sc.panel_h);
	uint32_t dy = h < sc.panel_h ? (sc.panel_h - h) / 2 : 0;

	if (hakios_dada_panel_is_shutting_down() || !sc.ready || slot < 0 || (uint32_t)slot >= sc.zc_slots ||
	    sc.buffer[slot] == NULL || cx < 0) {
		return false;
	}
#ifdef KERNEL
	dpu_w65_note_flip_fast();
	uint32_t cur_div = __atomic_load_n(&dpu_ar_cur_div, __ATOMIC_ACQUIRE);
	uint32_t latch_lim = (cur_div > 1u) ? (cur_div * 12000u) : 20000u;
	if (latch_lim < 20000u) {
		latch_lim = 20000u;
	}
#else
	uint32_t latch_lim = 20000u;
#endif
	if (__atomic_load_n(&sc.pending, __ATOMIC_ACQUIRE)) {
		if (panel_off || !flush_taken(latch_lim)) {
			sc.waits_long++;
			return false;
		}
		__atomic_store_n(&sc.pending, false, __ATOMIC_RELEASE);
		if (!__atomic_load_n(&sc.on_panel, __ATOMIC_ACQUIRE)) {
			__atomic_store_n(&sc.boot_fb_free, true, __ATOMIC_RELEASE);
		}
	} else if (!flush_taken(latch_lim)) {
		return false;
	}
	__builtin_arm_dsb(0xf);
	for (unsigned p = 0; p < PIPES; p++) {
		vm_offset_t b = sc.mdss + MDP + sspp[p].base;
		uint32_t sx, sw, ox, oy;

		if (!(sc.pipes & (1u << p))) {
			continue;
		}
		sx = (sc.saved[p][1] & 0xffff) + (uint32_t)cx;
		sw = sc.saved[p][0] & 0xffff;
		ox = sc.saved[p][3] & 0xffff;
		oy = (sc.saved[p][3] >> 16) + dy;
		wr(b + SSPP_SRC0_ADDR, sc.buffer_pa[slot]);
		wr(b + SSPP_YSTRIDE0, stride & 0xffff);
		wr(b + SSPP_SRC_SIZE, rows << 16 | sw);
		wr(b + SSPP_SRC_XY, sy << 16 | sx);
		wr(b + SSPP_OUT_SIZE, rows << 16 | sw);
		wr(b + SSPP_OUT_XY, oy << 16 | ox);
	}
	kick();
	sc.stride = stride;
	sc.w = w;
	sc.h = h;
	__atomic_store_n(&sc.on_panel, false, __ATOMIC_RELEASE);
	__atomic_store_n(&sc.shown, slot, __ATOMIC_RELEASE);
	(void)__atomic_add_fetch(&sc.shows, 1u, __ATOMIC_RELEASE);
	sc.zc_shows++;
	if (scan_async) {
		__atomic_store_n(&sc.pending, true, __ATOMIC_RELEASE);
	} else if (!flush_taken(40000)) {
		sc.waits_long++;
	} else {
		__atomic_store_n(&sc.boot_fb_free, true, __ATOMIC_RELEASE);
	}
	if (sc.shows % 1024 == 1) {
		say("%llu frames flipped (%llu zero-copy, %llu not taken within 40 ms)\n", sc.shows, sc.zc_shows, sc.waits_long);
	}
	return true;
}

/*
 * Show the W x H picture (rows of STRIDE bytes) just copied into the buffer hakios_dada_scanout_buffer gave: each
 * pipe keeps its place on the panel and reads the same columns of the picture, which is centred on the panel unscaled.
 * Returns once the frame is taken (the buffer before is no longer read); false if it was not within 40 ms.
 */
bool hakios_dada_scanout_show(uint32_t stride, uint32_t w, uint32_t h);
bool
hakios_dada_scanout_show(uint32_t stride, uint32_t w, uint32_t h)
{
	int32_t cx = ((int32_t)w - (int32_t)sc.panel_w) / 2;
	uint32_t sy = h > sc.panel_h ? (h - sc.panel_h) / 2 : 0, rows = MIN(h, sc.panel_h);
	uint32_t dy = h < sc.panel_h ? (sc.panel_h - h) / 2 : 0;
	int next = sc.shown == 0 ? 1 : 0;

	if (hakios_dada_panel_is_shutting_down() || !sc.ready || cx < 0) {
		return false;
	}
#ifdef KERNEL
	dpu_w65_note_flip_fast();
	{
		uint32_t cur_div = __atomic_load_n(&dpu_ar_cur_div, __ATOMIC_ACQUIRE);
		uint32_t lim = (cur_div > 1u) ? (cur_div * 12000u) : 20000u;
		if (!flush_taken(lim < 20000u ? 20000u : lim)) {
			return false;
		}
	}
#else
	if (!flush_taken(20000)) {
		return false;
	}
#endif
	__builtin_arm_dsb(0xf);         /* (the copy's writes out of the write buffers before the display reads them) */
	for (unsigned p = 0; p < PIPES; p++) {
		vm_offset_t b = sc.mdss + MDP + sspp[p].base;
		uint32_t sx, sw, ox, oy;

		if (!(sc.pipes & (1u << p))) {
			continue;
		}
		sx = (sc.saved[p][1] & 0xffff) + (uint32_t)cx;
		sw = sc.saved[p][0] & 0xffff;
		ox = sc.saved[p][3] & 0xffff;
		oy = (sc.saved[p][3] >> 16) + dy;
		wr(b + SSPP_SRC0_ADDR, sc.buffer_pa[next]);
		wr(b + SSPP_YSTRIDE0, stride & 0xffff);
		wr(b + SSPP_SRC_SIZE, rows << 16 | sw);
		wr(b + SSPP_SRC_XY, sy << 16 | sx);
		wr(b + SSPP_OUT_SIZE, rows << 16 | sw);
		wr(b + SSPP_OUT_XY, oy << 16 | ox);
	}
	kick();
	sc.stride = stride;
	sc.w = w;
	sc.h = h;
	__atomic_store_n(&sc.on_panel, false, __ATOMIC_RELEASE);
	__atomic_store_n(&sc.shown, next, __ATOMIC_RELEASE);
	(void)__atomic_add_fetch(&sc.shows, 1u, __ATOMIC_RELEASE);
	/*
	 * dadascan_async=1 (the default): back at once, and the flip is seen taken only before the buffer it leaves is written
	 * again (hakios_dada_scanout_buffer). Waiting here for the next refresh to take it cost some 4 ms of every frame, on the
	 * window server's swap (dada g2k40s: 7.5-9 ms a frame in the display's driver, 10-30 frames a second).
	 */
	if (scan_async) {
		__atomic_store_n(&sc.pending, true, __ATOMIC_RELEASE);
	} else if (!flush_taken(40000)) {
		sc.waits_long++;
	} else {
		__atomic_store_n(&sc.boot_fb_free, true, __ATOMIC_RELEASE);
	}
	if (sc.shows % 1024 == 1) {
		say("%llu frames flipped (%llu not taken within 40 ms)\n", sc.shows, sc.waits_long);
	}
	return true;
}

/* The boot framebuffer again, as the loader set the pipes up (for the CPU's own drawing). */
void hakios_dada_scanout_panel(void);
void
hakios_dada_scanout_panel(void)
{
	if (hakios_dada_panel_is_shutting_down()) {
		return;
	}
#ifdef KERNEL
	(void)dpu_w65_snap_ar_1x_fast();
#endif
	if (sc.ready && !__atomic_load_n(&sc.on_panel, __ATOMIC_ACQUIRE) && flush_taken(40000)) {
		__atomic_store_n(&sc.boot_fb_free, false, __ATOMIC_RELEASE);
		__builtin_arm_dsb(0xf);
		pipes_to_panel();
		__atomic_store_n(&sc.shown, -1, __ATOMIC_RELEASE);
		if (flush_taken(40000)) {
			__atomic_store_n(&sc.pending, false, __ATOMIC_RELEASE);
		}
	}
}

/*
 * The run is about to end (redwood_adreno_stop): the picture on screen copied into the boot framebuffer as the pipes
 * show it, and the pipes on the framebuffer again -- for the loader's screenshot, and the next kernel finds the display
 * as the loader left it. FB: the framebuffer as the kernel maps it (device memory: aligned 32-bit stores only).
 */
void hakios_dada_scanout_end(uint8_t *fb, uint32_t row_bytes);
bool hakios_dada_scanout_active(const volatile uint8_t **pixels, uint32_t *width, uint32_t *height, uint32_t *stride);
bool
hakios_dada_scanout_active(const volatile uint8_t **pixels, uint32_t *width, uint32_t *height, uint32_t *stride)
{
	int shown = __atomic_load_n(&sc.shown, __ATOMIC_ACQUIRE);

	if (!sc.ready || __atomic_load_n(&sc.on_panel, __ATOMIC_ACQUIRE) ||
	    shown < 0 || (uint32_t)shown >= sc.zc_slots || sc.buffer[shown] == NULL ||
	    sc.w == 0 || sc.h == 0 || sc.stride < sc.w * 4u) {
		return false;
	}
	*pixels = sc.buffer[shown];
	*width = sc.w;
	*height = sc.h;
	*stride = sc.stride;
	return true;
}

void
hakios_dada_scanout_end(uint8_t *fb, uint32_t row_bytes)
{
	if (hakios_dada_panel_is_shutting_down()) {
		return;
	}
#ifdef KERNEL
	__atomic_store_n(&dpu_ar_hw_paused, 1u, __ATOMIC_RELEASE);
#endif
	if (panel_off) {
		(void)hakios_dada_panel_power(true);    /* (the loader's menu and the next kernel need a lit panel) */
	}
	if (!sc.ready || __atomic_load_n(&sc.on_panel, __ATOMIC_ACQUIRE) || sc.shown < 0) {
		if (sc.mdss != 0 && sc.tear_modified) {
			uint32_t i = INTF(1);
			wr(sc.mdss + i + INTF_TEAR_SYNC_CONFIG_VSYNC, sc.saved_vsync);
			wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, sc.saved_ar);
			sc.tear_modified = false;
		}
		return;
	}
	__atomic_store_n(&sc.boot_fb_free, false, __ATOMIC_RELEASE);
	{
		bool accepted = !__atomic_load_n(&sc.pending, __ATOMIC_ACQUIRE) || flush_taken(40000);

		if (accepted) {
			__atomic_store_n(&sc.pending, false, __ATOMIC_RELEASE);
			__builtin_arm_dsb(0xf);
			/* Guardrail #2: if slot 2 (0xfc800000) IS boot_fb, skip self-aliasing copy onto fb. */
			if (sc.buffer_pa[sc.shown] != sc.boot_fb_pa) {
				int32_t cx = ((int32_t)sc.w - (int32_t)sc.panel_w) / 2;
				uint32_t rows = MIN(sc.h, sc.panel_h), dy = sc.h < sc.panel_h ? (sc.panel_h - sc.h) / 2 : 0;
				uint32_t sy = sc.h > sc.panel_h ? (sc.h - sc.panel_h) / 2 : 0;

				for (uint32_t y = 0; y < sc.panel_h; y++) {
					volatile uint32_t *to = (volatile uint32_t *)(fb + (size_t)y * row_bytes);
					const uint32_t *from = (const uint32_t *)(sc.buffer[sc.shown] + (size_t)(y - dy + sy) * sc.stride) + cx;

					for (uint32_t x = 0; x < sc.panel_w; x++) {
						to[x] = (y >= dy && y < dy + rows) ? from[x] : 0;
					}
				}
				__builtin_arm_dsb(0xf);
			}
		} else {
			say("the run ends: last scanout flip still pending, leaving boot framebuffer intact\n");
		}
	}
	/* Always request boot framebuffer pipes back at handoff even if the previous flip timed out. */
	if (!__atomic_load_n(&sc.on_panel, __ATOMIC_ACQUIRE)) {
		pipes_to_panel();
		__atomic_store_n(&sc.shown, -1, __ATOMIC_RELEASE);
		if (flush_taken(40000)) {
			__atomic_store_n(&sc.pending, false, __ATOMIC_RELEASE);
		} else {
			say("the run ends: boot framebuffer flush still pending at handoff\n");
		}
	}
	if (sc.tear_modified) {
		uint32_t i = INTF(1);
		wr(sc.mdss + i + INTF_TEAR_SYNC_CONFIG_VSYNC, sc.saved_vsync);
		wr(sc.mdss + i + INTF_TEAR_AUTOREFRESH_CONFIG, sc.saved_ar);
		sc.tear_modified = false;
	}
	say("the run ends: the picture is in the framebuffer again, the pipes on it (%llu frames flipped)\n", sc.shows);
}

/* ---- Read-only /dev/redwood-fb live scanout capture device (FP_ARITH=0, 0 HW writes) -------- */
static LCK_GRP_DECLARE(rwfb_lck_grp, "redwood-fb");
static LCK_MTX_DECLARE(rwfb_lock, &rwfb_lck_grp);
static uint8_t rwfb_row_buf[RWFB_MAX_DIM * 3u];
static bool rwfb_dev_registered;

static uint64_t
rwfb_now_ns(void)
{
	uint64_t ns = 0;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns;
}

static int
rwfb_open(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	return 0;
}

static int
rwfb_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	return 0;
}

static int
rwfb_ioctl(__unused dev_t dev, u_long cmd, caddr_t data, __unused int fflag, __unused struct proc *p)
{
	if (hakios_dada_panel_is_shutting_down()) {
		return ENXIO;
	}
	if (cmd == RWFB_IOC_INFO) {
		struct redwood_fb_info *info = (struct redwood_fb_info *)data;
		const volatile uint8_t *spx = NULL;
		uint32_t sw = 0, sh = 0, sstride = 0;
		bool act = hakios_dada_scanout_active(&spx, &sw, &sh, &sstride);

		bzero(info, sizeof(*info));
		info->active = act ? 1u : 0u;
		info->width = act ? sw : 0u;
		info->height = act ? sh : 0u;
		info->stride = act ? sstride : 0u;
		info->panel_off = panel_off ? 1u : 0u;
		info->fb_seq = __atomic_load_n(&sc.shows, __ATOMIC_ACQUIRE);
		info->timestamp_ns = rwfb_now_ns();
		return 0;
	}
	if (cmd == RWFB_IOC_CAPTURE) {
		struct redwood_fb_frame_req *req = (struct redwood_fb_frame_req *)data;
		const volatile uint8_t *spx = NULL;
		uint32_t sw = 0, sh = 0, sstride = 0;
		uint32_t out_w = 0, out_h = 0, out_bytes = 0;
		uint64_t seq, now_ns;
		int err = 0;

		if (!sc.ready) {
			return ENODEV;
		}
		if (panel_off) {
			return EAGAIN;
		}
		seq = __atomic_load_n(&sc.shows, __ATOMIC_ACQUIRE);
		now_ns = rwfb_now_ns();
		if ((req->flags & RWFB_FLAG_ONLY_IF_NEWER) != 0u && seq == req->last_seq) {
			req->fb_seq = seq;
			req->timestamp_ns = now_ns;
			return EAGAIN;
		}
		if (!hakios_dada_scanout_active(&spx, &sw, &sh, &sstride)) {
			return EAGAIN;
		}
		if (req->format != RWFB_FMT_RGB24 || req->dst_addr == 0ull ||
		    !redwood_fb_compute_geom(sw, sh, req->scale, &out_w, &out_h, &out_bytes)) {
			return EINVAL;
		}
		if (req->dst_cap < out_bytes) {
			return ENOBUFS;
		}
		uint32_t scale = req->scale;
		uint32_t row_bytes = out_w * 3u;
		bool aligned32 = ((((uintptr_t)spx) & 3u) == 0u) && ((sstride & 3u) == 0u);

		lck_mtx_lock(&rwfb_lock);
		for (uint32_t y = 0; y < out_h; y++) {
			uint32_t sy = y * scale;
			if (aligned32) {
				const volatile uint32_t *row32 = (const volatile uint32_t *)(spx + (size_t)sy * sstride);
				for (uint32_t x = 0; x < out_w; x++) {
					uint32_t v = row32[x * scale];
					size_t at = (size_t)x * 3u;
					rwfb_row_buf[at]      = (uint8_t)(v >> 16);
					rwfb_row_buf[at + 1u] = (uint8_t)(v >> 8);
					rwfb_row_buf[at + 2u] = (uint8_t)v;
				}
			} else {
				const volatile uint8_t *row = spx + (size_t)sy * sstride;
				for (uint32_t x = 0; x < out_w; x++) {
					size_t sx = (size_t)x * scale * 4u;
					size_t at = (size_t)x * 3u;
					rwfb_row_buf[at]      = row[sx + 2u];
					rwfb_row_buf[at + 1u] = row[sx + 1u];
					rwfb_row_buf[at + 2u] = row[sx];
				}
			}
			err = copyout(rwfb_row_buf, (user_addr_t)(req->dst_addr + (uint64_t)y * (uint64_t)row_bytes), row_bytes);
			if (err != 0) {
				break;
			}
		}
		lck_mtx_unlock(&rwfb_lock);
		if (err != 0) {
			return err;
		}
		req->out_width = out_w;
		req->out_height = out_h;
		req->out_bytes = out_bytes;
		req->fb_seq = seq;
		req->timestamp_ns = now_ns;
		return 0;
	}
	return ENOTTY;
}

static const struct cdevsw rwfb_cdevsw = {
	.d_open = rwfb_open, .d_close = rwfb_close, .d_read = eno_rdwrt, .d_write = eno_rdwrt,
	.d_ioctl = rwfb_ioctl, .d_stop = eno_stop, .d_reset = eno_reset, .d_select = eno_select,
	.d_mmap = eno_mmap, .d_strategy = eno_strat, .d_type = 0
};

void hakios_dada_fb_dev_init(void);
void
hakios_dada_fb_dev_init(void)
{
	int major;

	if (rwfb_dev_registered) {
		return;
	}
	major = cdevsw_add(-1, &rwfb_cdevsw);
	if (major < 0 || devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0600, "redwood-fb") == NULL) {
		say("redwood-fb: cannot create /dev/redwood-fb\n");
		return;
	}
	rwfb_dev_registered = true;
	say("redwood-fb: registered /dev/redwood-fb (major=%d, read-only scanout capture)\n", major);
}
