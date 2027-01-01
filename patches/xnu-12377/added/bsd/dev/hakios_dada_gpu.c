/*
 * The GPU of the Xiaomi 15 (dada, SM8750): an Adreno 830 (chip id 0x44050001, "gen8"), brought up the
 * way Linux's msm driver brings up its a8xx GPUs (drivers/gpu/drm/msm/adreno/a8xx_gpu.c, a6xx_gmu.c,
 * a6xx_hfi.c), which is the only public description of this generation. Only with boot-arg dadagpu=N,
 * which runs phases 1..N and stops at the first that fails; each says what it is about to touch
 * ("dgpu: " lines in the loader's log), so that a phase that hangs the bus is the last line there:
 *   1  power: GCC's votes and clocks, the CX power switch, the GPU's PLL (the GMU's clock comes from
 *      it), the clocks of the GMU, its bus and the SMMU; the GMU's crystal counter seen counting
 *   2  the GMU's memory: page tables of ours and a context of the GPU's SMMU for the GMU's stream (5);
 *      the GMU's firmware (fw/gen80000_gmu.bin) into its own memories and into ours
 *   3  the GMU started (a6xx_gmu_fw_start for a8xx), its message queues started ("HFI")
 *   4  the GMU's tables (speeds and supply levels, bus votes), "start", and the request for the 3D
 *      core's power ("OOB GPU"); the 3D core's first registers read
 * Everything is undone again before the system goes on.
 *
 * Register offsets are the database's (Linux's registers/adreno/*.xml), turned into
 * hakios_gen8_regs.h by tools/gen8-regs.py: 32-bit words from the GPU's base, 0x3d00000, the GMU's
 * included (Linux: GMU_BYTE_OFFSET subtracts the GMU's distance from the GPU). Addresses and levels
 * are dada's own device tree (logs/dada.dts), clocks Linux's gcc-sm8750.c and gpucc-sm8750.c.
 */
#include <kern/clock.h>
#include <kern/thread.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/redwood_input.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <vm/vm_kern.h>
#include <vm/vm_kern_xnu.h>

#include "hakios_soc.h"

#include "hakios_gen8_regs.h"

extern void redwood_tl(const char *format, ...) __printflike(1, 2);
extern uint32_t gpu_log;
extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_wcomb(vm_offset_t phys_addr, vm_size_t size);
extern uint64_t kvtophys(vm_offset_t va);
extern boolean_t pmap_valid_address(uint64_t pa);
extern const uint8_t *redwood_image_file(const char *dir, const char *name, uint64_t *size, int *disk_out);
extern kern_return_t kernel_thread_start_priority(thread_continue_t continuation, void *parameter, integer_t priority,
    thread_t *new_thread);

#define say(...) redwood_tl("dgpu: " __VA_ARGS__)

static uint32_t phase;                  /* the one being performed */

/* ---- registers ------------------------------------------------------------------------------------ */

/*
 * One plain load or store a register: some of what is touched (the SMMU's global registers) may be
 * the hypervisor's imitation, which copes only with the simplest instruction forms.
 */
static uint32_t __attribute__((noinline))
rd(vm_offset_t address)
{
	uint32_t value;

	__asm__ volatile ("ldr %w0, [%1]" : "=r" (value) : "r" (address) : "memory");
	return value;
}

static void __attribute__((noinline))
wr(vm_offset_t address, uint32_t value)
{
	__asm__ volatile ("str %w0, [%1]" : : "r" (value), "r" (address) : "memory");
}

static void
sleep_us(uint32_t us)
{
	delay_for_interval(us, NSEC_PER_USEC);
}

static void
sleep_ms(uint32_t ms)
{
	delay_for_interval(ms, NSEC_PER_MSEC);
}

/* A moment for the loader, which follows our log from another core, to note what was just said. */
static void
hold(void)
{
	sleep_ms(30);
}

#define GCC_PHYS                0x00100000UL
#define GCC_SIZE                0x80000UL
#define GCC_APCS_CLK_VOTE       0x52000         /* bit 15 GPLL0 to the GPU, bit 16 its divided tap */
#define GCC_GPU_CFG_AHB_CBCR    0x71004
#define GCC_GPU_GEMNOC_GFX_CBCR 0x71010
#define GCC_DDRSS_GPU_AXI_CBCR  0x71150

#define GPUCC_PHYS              0x03d90000UL
#define GPUCC_SIZE              0xa000UL
#define PLL0                    0x0000          /* taycan_elu layout (clk-alpha-pll.c) */
#define PLL_MODE                0x00
#define PLL_OPMODE              0x04
#define PLL_L                   0x10
#define PLL_ALPHA               0x14
#define PLL_USER_CTL            0x18
#define PLL_USER_CTL_U          0x1c
#define PLL_CONFIG_CTL          0x20
#define PLL_CONFIG_CTL_U        0x24
#define PLL_CONFIG_CTL_U1       0x28
#define PLL_TEST_CTL            0x2c
#define PLL_TEST_CTL_U          0x30
#define PLL_OUTCTRL             (1u << 0)
#define PLL_RESET_N             (1u << 2)
#define PLL_LOCK_DET            (1u << 31)
#define CX_GDSCR                0x9080
#define GMU_RCGR                0x9318          /* gpu_cc_gmu_clk_src: +0 command, +4 source and divider */
#define HUB_RCGR                0x93ec          /* gpu_cc_hub_clk_src */
#define RCG_UPDATE              (1u << 0)
#define RCG_CFG_MASK            0x71fu          /* [4:0] 2*divider-1, [10:8] source */
#define CBCR_ENABLE             (1u << 0)
#define CBCR_OFF                (1u << 31)
#define GDSC_SW_COLLAPSE        (1u << 0)
#define GDSC_RETAIN_FF_ENABLE   (1u << 11)
#define GDSC_POWER_ON           (1u << 31)

#define GPU_PHYS                0x03d00000UL
#define GPU_SIZE                0xa0000UL       /* the 3D core, the GMU, its RPMh channel, the GX clock controller, cx_misc */
#define RSCC_OFFSET             0x50000UL       /* a6xx_gmu.c: on a8xx the RSCC is the GPU's base + 0x50000 */
#define CX_MISC_OFFSET          0x9e000UL
#define GX_GDSCR_OFFSET         0x68024UL       /* gxclkctl (0x3d64000) + 0x4024 */

#define SMMU_PHYS               0x03da0000UL
#define SMMU_SIZE               0x40000UL

#define CMD_DB_PHYS             0x81c60000UL    /* dt: aop_cmd_db_region */
#define CMD_DB_SIZE             0x20000UL

/* Wave-81: SM8750 LLCC v6 (nx789j-stock.dts cache-controller@24800000, Linux llcc-qcom.c)
 * NOTE: 0x41000..0x4208c (ATTR/WRS) are QHEE XPU-locked after UEFI exit on retail NX789J;
 * XBL pre-programs slice attributes, so XNU ONLY reads HW_INFO/STATUS0 and toggles ACT_CTRL/STATUS/CLEAR. */
#define LLCC0_PHYS              0x24800000UL
#define LLCC_BCAST_OR_PHYS      0x26800000UL
#define LLCC_BCAST_AND_PHYS     0x26c00000UL
#define LLCC_MAP_SIZE           0x80000UL       /* covers 0..0x3f008 ACT/STATUS/CLEAR and 0x64000..0x6400c HW_INFO/STATUS0 */
#define LLCC_V6_HW_INFO_OFF     0x64000UL
#define LLCC_V6_STATUS0_OFF     0x6400cUL
#define LLCC_ACT_CTRL_OFF(sid)  ((uint64_t)(sid) * 0x1000UL)
#define LLCC_STATUS_OFF(sid)    (4UL + (uint64_t)(sid) * 0x1000UL)
#define LLCC_ACT_CLEAR_OFF(sid) (8UL + (uint64_t)(sid) * 0x1000UL)
#define LLCC_GPU_SCID           9u              /* sun_data: LLCC_GPU (5632 KiB, bonus_ways=0xffffffff) */
#define LLCC_GPUHTW_SCID        11u             /* sun_data: LLCC_GPUHTW (512 KiB, bonus_ways=0xffffffff) */

static vm_offset_t gcc, gpucc, gpu, smmu;
static vm_offset_t llcc0, llcc_bcast_or, llcc_bcast_and;

static uint32_t
G(uint32_t reg)                         /* a register of the GPU block, by its word number */
{
	return rd(gpu + 4UL * reg);
}

static void
Gw(uint32_t reg, uint32_t value)
{
	wr(gpu + 4UL * reg, value);
}

static uint32_t
R(uint32_t reg)                         /* the GMU's RPMh channel */
{
	return rd(gpu + RSCC_OFFSET + 4UL * reg);
}

static uint32_t
X(uint32_t reg)                         /* cx_misc */
{
	return rd(gpu + CX_MISC_OFFSET + 4UL * reg);
}

static bool
wait_bits(vm_offset_t address, uint32_t mask, uint32_t value, uint32_t ms)
{
	for (uint32_t i = 0; i < ms * 10; i++) {
		if ((rd(address) & mask) == value) {
			return true;
		}
		sleep_us(100);
	}
	return (rd(address) & mask) == value;
}

static bool
clock_on(vm_offset_t cbcr, const char *name, bool must)
{
	wr(cbcr, rd(cbcr) | CBCR_ENABLE);
	if (wait_bits(cbcr, CBCR_OFF, 0, 2)) {
		return true;
	}
	say("%u: %s stays off (%08x)%s\n", phase, name, rd(cbcr), must ? "" : ", not relied on");
	return !must;
}

static bool
rcg_set(uint32_t rcgr, uint32_t cfg, const char *name)
{
	uint32_t was = rd(gpucc + rcgr + 4);

	wr(gpucc + rcgr + 4, (was & ~RCG_CFG_MASK) | cfg);
	wr(gpucc + rcgr, rd(gpucc + rcgr) | RCG_UPDATE);
	if (!wait_bits(gpucc + rcgr, RCG_UPDATE, 0, 5)) {
		say("%u: %s does not take its source (cmd %08x cfg %08x)\n", phase, name, rd(gpucc + rcgr), rd(gpucc + rcgr + 4));
		return false;
	}
	return true;
}

static bool
cx_on(void)
{
	return (rd(gpucc + CX_GDSCR) & GDSC_POWER_ON) != 0;
}

/* ---- phase 1: power and clocks ---------------------------------------------------------------------- */

static bool cx_off_done, gmu_runs, gmu_space_on, core_powered;

/*
 * The GPU's PLL as Linux configures and enables a Taycan ELU PLL (clk_lucid_evo_pll_configure,
 * alpha_pll_lucid_evo_enable) with gpucc-sm8750.c's values: 0x34 + 0x1555/65536 times 19.2 MHz,
 * about 998 MHz; its "even" output, half that, is what the GMU's clock takes for 500 MHz.
 */
static bool
pll0_on(void)
{
	vm_offset_t p = gpucc + PLL0;

	if ((rd(p + PLL_OPMODE) & 1) && (rd(p + PLL_MODE) & PLL_OUTCTRL)) {
		say("%u: PLL0 runs already (mode %08x)\n", phase, rd(p + PLL_MODE));
		return true;
	}
	wr(p + PLL_L, 0x34 | 0x44u << 16);
	wr(p + PLL_ALPHA, 0x1555);
	wr(p + PLL_CONFIG_CTL, 0x19660387);
	wr(p + PLL_CONFIG_CTL_U, 0x098060a0);
	wr(p + PLL_CONFIG_CTL_U1, 0xb416cb20);
	wr(p + PLL_USER_CTL, 0x00000400);
	wr(p + PLL_USER_CTL_U, 0x00000002);
	wr(p + PLL_TEST_CTL, 0);
	wr(p + PLL_TEST_CTL_U, 0);
	wr(p + PLL_MODE, rd(p + PLL_MODE) & ~PLL_OUTCTRL);
	wr(p + PLL_OPMODE, 0);                  /* standby */
	wr(p + PLL_MODE, rd(p + PLL_MODE) | PLL_RESET_N);
	wr(p + PLL_OPMODE, 1);                  /* run */
	if (!wait_bits(p + PLL_MODE, PLL_LOCK_DET, PLL_LOCK_DET, 10)) {
		say("%u: PLL0 does not lock (mode %08x)\n", phase, rd(p + PLL_MODE));
		return false;
	}
	wr(p + PLL_USER_CTL, rd(p + PLL_USER_CTL) | 7);         /* main, even, odd outputs */
	wr(p + PLL_MODE, rd(p + PLL_MODE) | PLL_OUTCTRL);
	say("%u: PLL0 locked: mode %08x L %08x user %08x\n", phase, rd(p + PLL_MODE), rd(p + PLL_L), rd(p + PLL_USER_CTL));
	return true;
}

static bool
phase_power(void)
{
	uint32_t before, after;
	uint64_t t0, nanos;

	/*
	 * boot-arg dadagpu_skip=MASK, for finding what of this phase upsets the Wi-Fi chip's PCIe link (runs drv*, 28
	 * October): 1 GCC's votes and clocks, 2 the CX power switch, 4 PLL0, 8 the GMU and hub clock sources, 16 gpucc's
	 * clocks. A skipped step reports done; later phases are not for a skipped one.
	 */
	uint32_t skip = 0;

	(void)PE_parse_boot_argn("dadagpu_skip", &skip, sizeof(skip));
	if (skip != 0) {
		say("1: skipping %#x of this phase\n", skip);
	}
	if (gpu_log != 0) {
		say("1: GCC: GPLL0 votes, the GPU's bus clocks\n");
	}
	hold();
	/* (gpu_cfg_ahb reads "off", 0x88000003, under hardware control, and gpucc answers all the same: not checked) */
	if (!(skip & 1)) {
		wr(gcc + GCC_APCS_CLK_VOTE, rd(gcc + GCC_APCS_CLK_VOTE) | 1u << 15 | 1u << 16);
		clock_on(gcc + GCC_GPU_GEMNOC_GFX_CBCR, "gcc gpu_gemnoc_gfx", false);
		clock_on(gcc + GCC_DDRSS_GPU_AXI_CBCR, "gcc ddrss_gpu_axi", false);
	}

	if (gpu_log != 0) {
		say("1: CX power switch (%08x)\n", rd(gpucc + CX_GDSCR));
	}
	hold();
	if (skip & 2) {
		return true;
	}
	if (!cx_on()) {
		wr(gpucc + CX_GDSCR, (rd(gpucc + CX_GDSCR) | GDSC_RETAIN_FF_ENABLE) & ~GDSC_SW_COLLAPSE);
		wait_bits(gpucc + CX_GDSCR, GDSC_POWER_ON, GDSC_POWER_ON, 10);
	}
	if (!cx_on()) {
		say("1: CX does not come on (%08x)\n", rd(gpucc + CX_GDSCR));
		return false;
	}
	cx_off_done = false;
	if (rd(gpu + GX_GDSCR_OFFSET) & GDSC_POWER_ON) {
		say("1: THE 3D CORE HAS POWER ALREADY (gx %08x): an earlier kernel left it; not starting over it\n",
		    rd(gpu + GX_GDSCR_OFFSET));
		return false;
	}

	if (gpu_log != 0) {
		say("1: PLL0 (for the GMU's 500 MHz)\n");
	}
	hold();
	if (skip & 4) {
		return true;
	}
	if (!pll0_on()) {
		return false;
	}
	if (gpu_log != 0) {
		say("1: GMU clock from PLL0's even tap, hub clock 200 MHz from GPLL0\n");
	}
	hold();
	if (skip & 8) {
		return true;
	}
	if (!rcg_set(GMU_RCGR, 2u << 8 | 1, "gmu_clk_src") || !rcg_set(HUB_RCGR, 5u << 8 | 5, "hub_clk_src")) {
		return false;
	}
	if (gpu_log != 0) {
		say("1: gpucc clocks on\n");
	}
	hold();
	if (skip & 16) {
		return true;
	}
	if (!clock_on(gpucc + 0x90bc, "ahb", false) || !clock_on(gpucc + 0x90e4, "cxo", true) ||
	    !clock_on(gpucc + 0x93e8, "hub_aon", true) || !clock_on(gpucc + 0x90e8, "hub_cx_int", true) ||
	    !clock_on(gpucc + 0x90d4, "cx_gmu", true) || !clock_on(gpucc + 0x90f4, "memnoc_gfx", false) ||
	    !clock_on(gpucc + 0x7000, "smmu vote", false)) {
		return false;
	}
	t0 = mach_absolute_time();
	before = G(G8_GMU_ALWAYS_ON_COUNTER_L);
	sleep_ms(10);
	after = G(G8_GMU_ALWAYS_ON_COUNTER_L);
	absolutetime_to_nanoseconds(mach_absolute_time() - t0, &nanos);
	say("1: GMU crystal counter: %u Hz; sysreset %08x, fw version word %08x\n",
	    nanos ? (uint32_t)((uint64_t)(after - before) * NSEC_PER_SEC / nanos) : 0, G(G8_GMU_CM3_SYSRESET),
	    G(G8_GMU_CORE_FW_VERSION));
	return true;
}

/* ---- memory the GPU block reaches through its SMMU ---------------------------------------------------- */

/*
 * As in redwood_adreno.c (where this was found out on the Adreno 642L): three levels of 4K pages,
 * 39 bits of address, one SMMU context per address space, a stream table entry sending a stream
 * through it. dada's device tree: streams 0 (the 3D core), 1 (its LPAC), 2 (secure), 5 (the GMU),
 * all with mask 0.
 */
#define PTE_TABLE               3ull
#define PTE_PAGE                3ull
#define PTE_UNPRIVILEGED        (1ull << 6)
#define PTE_READ_ONLY           (1ull << 7)
#define PTE_ATTR_CACHE          (1ull << 2)     /* MAIR0[1] = 0xff: Normal Inner/Outer WB-RWA (Linux ARM_LPAE_MAIR_ATTR_IDX_CACHE) */
#define PTE_ATTR_OUTER_CACHE    (3ull << 2)     /* MAIR0[3] = 0xf4: Normal Inner NC, Outer WB-RWA (Linux ARM_LPAE_MAIR_ATTR_IDX_INC_OCACHE / QCOM LLCC) */
#define PTE_SHARED              (2ull << 8)
#define PTE_INNER_SHARED        (3ull << 8)     /* SH = 0b11: Inner Shareable (Linux ARM_LPAE_PTE_SH_IS) */
#define PTE_ACCESSED            (1ull << 10)
#define PTE_NOT_GLOBAL          (1ull << 11)
#define PTE_ADDRESS             0x0000fffffffff000ull
#define PTE_GMU                 (PTE_SHARED | PTE_ACCESSED | PTE_NOT_GLOBAL)
#define PTE_CORE                (PTE_GMU | PTE_UNPRIVILEGED)
#define PTE_CORE_COHERENT       (PTE_ATTR_CACHE | PTE_INNER_SHARED | PTE_ACCESSED | PTE_NOT_GLOBAL | PTE_UNPRIVILEGED)
#define PTE_CORE_LLCC           (PTE_ATTR_OUTER_CACHE | PTE_SHARED | PTE_ACCESSED | PTE_NOT_GLOBAL | PTE_UNPRIVILEGED)

/* Pure-integer Wave-54 SMMU PTE & boot-time hardware IO-coherency verifier (host-testable, FP_ARITH=0). */
static inline uint64_t
dada_gpu_pte_for_attrs_w54(bool read_only, bool coherent, bool iocoher_ready)
{
	uint64_t base = (coherent && iocoher_ready) ? PTE_CORE_COHERENT : PTE_CORE;
	return base | (read_only ? PTE_READ_ONLY : 0ull);
}

static inline uint64_t
dada_gpu_pte_for_attrs_v81(bool read_only, bool coherent, bool iocoher_ready, bool llcc_pte_en, bool llcc_ready)
{
	uint64_t base;

	if (coherent && iocoher_ready) {
		base = PTE_CORE_COHERENT;
	} else if (llcc_pte_en && llcc_ready) {
		base = PTE_CORE_LLCC;
	} else {
		base = PTE_CORE;
	}
	return base | (read_only ? PTE_READ_ONLY : 0ull);
}

static inline bool
dada_gpu_iocoher_verify_words_w54(uint32_t c2g_got, uint32_t c2g_exp, uint32_t g2c_got, uint32_t g2c_exp,
    bool smmu_faulted)
{
	return !smmu_faulted && c2g_got == c2g_exp && g2c_got == g2c_exp;
}

#define SMMU_SMR(n)             (0x800 + 4 * (n))
#define SMMU_S2CR(n)            (0xc00 + 4 * (n))
#define SMMU_CBAR(n)            (4 * (n))               /* in the second page */
#define SMMU_CBA2R(n)           (0x800 + 4 * (n))       /* in the second page */
#define SMMU_S2CR_FAULT         (2u << 16)
#define SMMU_SMR_VALID          (1u << 31)
#define SMMU_CBAR_STAGE_1       (1u << 16 | 3u << 8 | 0xfu << 12)
#define SMMU_CB_SCTLR           0x00
#define SMMU_CB_TCR2            0x10
#define SMMU_CB_TTBR0           0x20
#define SMMU_CB_TTBR1           0x28
#define SMMU_CB_TCR             0x30
#define SMMU_CB_MAIR0           0x38
#define SMMU_CB_MAIR1           0x3c
#define SMMU_CB_FSR             0x58
#define SMMU_CB_FAR             0x60
#define SMMU_CB_FSYNR0          0x68
#define SMMU_CB_TLBIASID        0x610
#define SMMU_CB_TLBSYNC         0x7f0
#define SMMU_CB_TLBSTATUS       0x7f4
#define SMMU_SCTLR_ON           (1u << 0 | 1u << 1 | 1u << 2 | 1u << 5 | 1u << 12)
#define SMMU_TCR_39_BITS        (25u | 1u << 8 | 1u << 10 | 3u << 12 | 1u << 23)
#define SMMU_TCR2               (1u | 1u << 4 | 7u << 15)
#define SMMU_MAIR0              0xf404ff44
#define SMMU_FSR_ALL            0xc00001fe

static const uint32_t smmu_page = 0x1000, smmu_pages = 32;      /* idr1 0x40000015: 4K pages, 32 before the contexts */

static void
to_memory(vm_offset_t start, vm_size_t size)
{
	for (vm_offset_t line = start & ~(vm_offset_t)63; line < start + size; line += 64) {
		__asm__ volatile ("dc civac, %0" : : "r" (line));
	}
	__asm__ volatile ("dsb sy");
}

/* Clean+invalidate without trailing DSB for batched multi-BO submission flushes; caller ends with to_memory(0, 0). */
static void
to_memory_range(vm_offset_t start, vm_size_t size)
{
	if (size == 0) {
		return;
	}
	for (vm_offset_t line = start & ~(vm_offset_t)63; line < start + size; line += 64) {
		__asm__ volatile ("dc civac, %0" : : "r" (line));
	}
}

/* Clean-only cache push without trailing DSB for batched ringbuffer spans; caller finishes with dsb sy. */
static void
to_memory_clean_range(vm_offset_t start, vm_size_t size)
{
	if (size == 0) {
		return;
	}
	for (vm_offset_t line = start & ~(vm_offset_t)63; line < start + size; line += 64) {
		__asm__ volatile ("dc cvac, %0" : : "r" (line));
	}
}

/* Compute up to 2 circular byte spans [out_off[i], out_len[i]] for ringbuffer words [start_word, end_word). */
static uint32_t
dada_ring_flush_spans(uint32_t start_word, uint32_t end_word, uint32_t ring_words,
    uint32_t out_off[2], uint32_t out_len[2])
{
	if (ring_words == 0) {
		return 0;
	}
	start_word %= ring_words;
	end_word %= ring_words;
	if (start_word == end_word) {
		out_off[0] = 0;
		out_len[0] = ring_words * 4u;
		return 1;
	}
	if (end_word > start_word) {
		out_off[0] = start_word * 4u;
		out_len[0] = (end_word - start_word) * 4u;
		return 1;
	}
	uint32_t spans = 0;
	out_off[spans] = start_word * 4u;
	out_len[spans] = (ring_words - start_word) * 4u;
	spans++;
	if (end_word > 0) {
		out_off[spans] = 0;
		out_len[spans] = end_word * 4u;
		spans++;
	}
	return spans;
}

/*
 * The tables of a GPU address space (4 KB granule, 39 bits, three levels). 8192 tables: the last level's map 2 MB each, so the
 * space reaches 16 GB (DADA_ADDRESSES_SIZE; it was 2048 tables and 3.5 GB, one space for every client, which the system's
 * Metal clients filled: posters and widgets were refused buffers of 4 MB). A table is found from the address an entry holds
 * by a hash (it was a walk of every table, twice for each 4 KB page mapped), and only the tables written since the last commit
 * are pushed out of the cache to the SMMU (it was every table, up to 8 MB, after each buffer mapped or unmapped).
 */
#define SPACE_TABLES            8192
#define SPACE_HASH              16384           /* a power of two, twice SPACE_TABLES */

struct gpu_space {
	const char *name;
	uint32_t context, control, table_count;
	uint64_t *root;
	struct {
		uint64_t phys;
		uint64_t *table;
	} tables[SPACE_TABLES];
	uint16_t hash[SPACE_HASH];              /* by physical page: the table's index + 1, 0 none */
	uint16_t dirty[SPACE_TABLES];           /* the indexes written since the last commit */
	uint32_t dirty_count;
	uint8_t is_dirty[SPACE_TABLES];
};

static void
space_dirty(struct gpu_space *space, uint32_t index)
{
	if (!space->is_dirty[index]) {
		space->is_dirty[index] = 1;
		space->dirty[space->dirty_count++] = (uint16_t)index;
	}
}

/* the index of the table at `phys`, or -1 */
static int
space_find(struct gpu_space *space, uint64_t phys)
{
	for (uint32_t i = (uint32_t)(phys >> 12) & (SPACE_HASH - 1), n = 0; n < SPACE_HASH; i = (i + 1) & (SPACE_HASH - 1), n++) {
		uint32_t at = space->hash[i];

		if (at == 0) {
			return -1;
		}
		if (space->tables[at - 1].phys == phys) {
			return (int)(at - 1);
		}
	}
	return -1;
}

/* a new zeroed table, -1 if none is left */
static int
space_new_table(struct gpu_space *space)
{
	static vm_offset_t spare;
	static unsigned spare_left;
	uint64_t *table;
	uint32_t index;

	if (space->table_count == SPACE_TABLES) {
		return -1;
	}
	if (spare_left == 0) {
		if (kmem_alloc(kernel_map, &spare, PAGE_SIZE, KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) !=
		    KERN_SUCCESS) {
			return -1;
		}
		spare_left = PAGE_SIZE / 4096;
	}
	table = (uint64_t *)(spare + PAGE_SIZE - 4096 * spare_left--);
	index = space->table_count++;
	space->tables[index].phys = kvtophys((vm_offset_t)table);
	space->tables[index].table = table;
	for (uint32_t i = (uint32_t)(space->tables[index].phys >> 12) & (SPACE_HASH - 1);; i = (i + 1) & (SPACE_HASH - 1)) {
		if (space->hash[i] == 0) {
			space->hash[i] = (uint16_t)(index + 1);
			break;
		}
	}
	space_dirty(space, index);
	return (int)index;
}

/* the table `entry` of table `parent` points to, made if there is none; -1 if none can be */
static int
space_next(struct gpu_space *space, uint32_t parent, uint64_t *entry)
{
	int index;

	if (*entry & 1) {
		return space_find(space, *entry & PTE_ADDRESS);
	}
	index = space_new_table(space);
	if (index >= 0) {
		*entry = space->tables[index].phys | PTE_TABLE;
		space_dirty(space, parent);
	}
	return index;
}

/* the last-level table for `address` (made if `make`), its index in *at; NULL if there is none */
static uint64_t *
space_leaf(struct gpu_space *space, uint64_t address, bool make, uint32_t *at)
{
	int level2, level3;

	if (address >> 39) {
		return NULL;
	}
	if (space->root == NULL) {
		if (!make || space_new_table(space) != 0) {     /* the root is table 0 (space_on reads tables[0]) */
			return NULL;
		}
		space->root = space->tables[0].table;
	}
	if (!make && !(space->root[address >> 30 & 0x1ff] & 1)) {
		return NULL;
	}
	level2 = space_next(space, 0, &space->root[address >> 30 & 0x1ff]);
	if (level2 < 0 || (!make && !(space->tables[level2].table[address >> 21 & 0x1ff] & 1))) {
		return NULL;
	}
	level3 = space_next(space, (uint32_t)level2, &space->tables[level2].table[address >> 21 & 0x1ff]);
	if (level3 < 0) {
		return NULL;
	}
	*at = (uint32_t)level3;
	return space->tables[level3].table;
}

static bool
space_map(struct gpu_space *space, uint64_t address, uint64_t phys, uint64_t attributes)
{
	uint32_t at;
	uint64_t *level3 = space_leaf(space, address, true, &at);

	if (level3 == NULL) {
		return false;
	}
	level3[address >> 12 & 0x1ff] = phys | attributes | PTE_PAGE;
	space_dirty(space, at);
	return true;
}

static void
space_commit(struct gpu_space *space)
{
	if (space->dirty_count == 0) {
		return;
	}
	/* SMMU page-table walker only reads PTEs: clean-only (dc cvac) with a single trailing dsb sy
	 * keeps active L3 tables warm in CPU L1/L2 and avoids N redundant full-system barriers. */
	for (uint32_t i = 0; i < space->dirty_count; i++) {
		vm_offset_t start = (vm_offset_t)space->tables[space->dirty[i]].table;
		for (vm_offset_t line = start & ~(vm_offset_t)63; line < start + 4096; line += 64) {
			__asm__ volatile ("dc cvac, %0" : : "r" (line));
		}
		space->is_dirty[space->dirty[i]] = 0;
	}
	__asm__ volatile ("dsb sy");
	space->dirty_count = 0;
}

struct gpu_block {
	uint64_t address;               /* the GPU's */
	uint32_t size;
	vm_offset_t memory;             /* ours */
};

static bool
block_new(struct gpu_space *space, struct gpu_block *block, uint64_t address, uint32_t size, uint64_t attributes)
{
	block->address = address;
	block->size = (size + 4095) & ~4095u;
	if (kmem_alloc(kernel_map, &block->memory, round_page(block->size), KMA_KOBJECT | KMA_ZERO | KMA_DATA,
	    VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
		say("%u: no memory for %#x bytes\n", phase, block->size);
		return false;
	}
	for (uint32_t offset = 0; offset < block->size; offset += 4096) {
		if (!space_map(space, address + offset, kvtophys(block->memory + offset), attributes)) {
			say("%u: no page table for %#llx\n", phase, address + offset);
			return false;
		}
	}
	to_memory(block->memory, block->size);
	return true;
}

/* A view without this processor's cache, for memory both sides write a word at a time: blocks in one piece. */
static vm_offset_t
block_uncached(const struct gpu_block *block)
{
	uint64_t phys = kvtophys(block->memory);

	for (uint32_t offset = 0; offset < block->size; offset += 4096) {
		if (kvtophys(block->memory + offset) != phys + offset) {
			return 0;
		}
	}
	return ml_io_map_wcomb(phys, block->size);
}

static uint32_t
smmu_context(const struct gpu_space *space)
{
	return (smmu_pages + space->context) * smmu_page;
}

static bool
space_faulted(const struct gpu_space *space)
{
	uint32_t context = smmu_context(space), status = rd(smmu + context + SMMU_CB_FSR);

	if ((status & SMMU_FSR_ALL) == 0) {
		return false;
	}
	say("%u: THE SMMU REFUSED %s: fsr %08x far %08x%08x fsynr0 %08x\n", phase, space->name, status,
	    rd(smmu + context + SMMU_CB_FAR + 4), rd(smmu + context + SMMU_CB_FAR), rd(smmu + context + SMMU_CB_FSYNR0));
	return true;
}

static bool
space_on(struct gpu_space *space, uint32_t match, uint32_t stream)
{
	uint32_t context = smmu_context(space);
	uint64_t root = space->tables[0].phys | (uint64_t)space->context << 48;
	uint32_t smr = SMMU_SMR_VALID | stream;

	space_commit(space);
	wr(smmu + context + SMMU_CB_SCTLR, 0);
	wr(smmu + smmu_page + SMMU_CBA2R(space->context), 1);           /* 64-bit */
	wr(smmu + smmu_page + SMMU_CBAR(space->context), SMMU_CBAR_STAGE_1);
	wr(smmu + context + SMMU_CB_TCR2, SMMU_TCR2);
	wr(smmu + context + SMMU_CB_TCR, SMMU_TCR_39_BITS);
	wr(smmu + context + SMMU_CB_TTBR0, (uint32_t)root);
	wr(smmu + context + SMMU_CB_TTBR0 + 4, (uint32_t)(root >> 32));
	wr(smmu + context + SMMU_CB_TTBR1, 0);
	wr(smmu + context + SMMU_CB_TTBR1 + 4, 0);
	wr(smmu + context + SMMU_CB_MAIR0, SMMU_MAIR0);
	wr(smmu + context + SMMU_CB_MAIR1, 0);
	wr(smmu + context + SMMU_CB_FSR, SMMU_FSR_ALL);
	wr(smmu + context + SMMU_CB_TLBIASID, space->context);
	wr(smmu + context + SMMU_CB_TLBSYNC, 1);
	if (!wait_bits(smmu + context + SMMU_CB_TLBSTATUS, 1, 0, 100)) {
		say("%u: the SMMU does not finish a TLB sync\n", phase);
		return false;
	}
	wr(smmu + context + SMMU_CB_SCTLR, SMMU_SCTLR_ON | space->control);
	wr(smmu + SMMU_S2CR(match), space->context);
	wr(smmu + SMMU_SMR(match), smr);
	if (rd(smmu + SMMU_SMR(match)) != smr || (rd(smmu + SMMU_S2CR(match)) & 0x300ff) != space->context ||
	    !(rd(smmu + context + SMMU_CB_SCTLR) & 1) || rd(smmu + context + SMMU_CB_TTBR0) != (uint32_t)root) {
		say("%u: the SMMU did not take it: smr %08x s2cr %08x cbar %08x sctlr %08x ttbr0 %08x\n", phase,
		    rd(smmu + SMMU_SMR(match)), rd(smmu + SMMU_S2CR(match)), rd(smmu + smmu_page + SMMU_CBAR(space->context)),
		    rd(smmu + context + SMMU_CB_SCTLR), rd(smmu + context + SMMU_CB_TTBR0));
		return false;
	}
	if (gpu_log != 0) {
		say("%u: stream %u goes through context %u (%s), %u tables\n", phase, stream, space->context, space->name,
		    space->table_count);
	}
	return true;
}

static void
space_off(struct gpu_space *space, uint32_t match)
{
	wr(smmu + SMMU_SMR(match), 0);
	wr(smmu + SMMU_S2CR(match), SMMU_S2CR_FAULT);
	wr(smmu + smmu_context(space) + SMMU_CB_SCTLR, 0);
}

/* ---- phase 2: the GMU's memory and firmware ----------------------------------------------------------- */

/*
 * Linux's a6xx_gmu_memory_probe for a8xx: "dummy" 16K at 0x60000000 (the firmware asks for its two
 * pages there), "debug" 28K at 0x60400000, the instruction cache 16M - 16K at 0x4000 (the firmware's
 * code blocks and the memory it asks for at 0x100000, 0x200000, 0x300000 lie in it), and a log and
 * the message table wherever: here after the dummy.
 */
#define GMU_STREAM              5
#define GMU_MATCH               1
#define GMU_ITCM_ADDRESS        0x00000000u
#define GMU_DTCM_ADDRESS        0x10004000u
#define GMU_TCM_SIZE            0x4000u
#define GMU_ICACHE_ADDRESS      0x00004000u
#define GMU_ICACHE_SIZE         (0x1000000u - 0x4000u)
#define GMU_DUMMY_ADDRESS       0x60000000u
#define GMU_DUMMY_SIZE          0x4000u
#define GMU_LOG_ADDRESS         0x60004000u
#define GMU_LOG_SIZE            0x4000u
#define GMU_HFI_ADDRESS         0x60008000u
#define GMU_HFI_SIZE            0x4000u
#define GMU_DEBUG_ADDRESS       0x60400000u
#define GMU_DEBUG_SIZE          0x7000u

static struct gpu_space gmu_space = { .name = "the GMU", .context = 1 };
static struct gpu_block gmu_icache, gmu_dummy, gmu_log, gmu_hfi, gmu_debug;
static const uint8_t *gmu_firmware;
static uint64_t gmu_firmware_size;

struct fw_block {
	uint32_t address, size, type, value;
};

static const uint8_t *
image_file(const char *name, uint64_t *size)
{
	const uint8_t *data = redwood_image_file("fw", name, size, NULL);

	if (data == NULL) {
		say("%u: no fw/%s in the small image (fw-gpu-dada/ and userland/build.sh)\n", phase, name);
	}
	return data;
}

static bool
in_block(const struct gpu_block *b, uint32_t address, uint32_t size)
{
	return address >= b->address && address + size <= b->address + b->size;
}

static bool
phase_gmu_firmware(void)
{
	struct gpu_block *blocks[] = { &gmu_icache, &gmu_dummy, &gmu_debug };
	uint32_t wrong = 0, words = 0, in_memory = 0;

	if (!cx_on()) {
		return false;
	}
	gmu_firmware = image_file("gen80000_gmu.bin", &gmu_firmware_size);
	if (gmu_firmware == NULL) {
		return false;
	}
	if (gpu_log != 0) {
		say("2: memory for the GMU, its page tables\n");
	}
	if (!block_new(&gmu_space, &gmu_icache, GMU_ICACHE_ADDRESS, GMU_ICACHE_SIZE, PTE_GMU) ||
	    !block_new(&gmu_space, &gmu_dummy, GMU_DUMMY_ADDRESS, GMU_DUMMY_SIZE, PTE_GMU) ||
	    !block_new(&gmu_space, &gmu_log, GMU_LOG_ADDRESS, GMU_LOG_SIZE, PTE_GMU) ||
	    !block_new(&gmu_space, &gmu_hfi, GMU_HFI_ADDRESS, GMU_HFI_SIZE, PTE_GMU) ||
	    !block_new(&gmu_space, &gmu_debug, GMU_DEBUG_ADDRESS, GMU_DEBUG_SIZE, PTE_GMU)) {
		return false;
	}

	if (gpu_log != 0) {
		say("2: the GMU's processor held in reset; its firmware, %llu bytes, into its memories\n", gmu_firmware_size);
	}
	hold();
	Gw(G8_GMU_CM3_SYSRESET, 1);
	for (int pass = 0; pass < 2; pass++) {
		for (uint64_t at = 0; at + sizeof(struct fw_block) <= gmu_firmware_size;) {
			struct fw_block block;
			const uint8_t *data = gmu_firmware + at + sizeof(block);

			memcpy(&block, gmu_firmware + at, sizeof(block));
			at += sizeof(block) + block.size;
			if (at > gmu_firmware_size) {
				say("2: the file ends inside a block\n");
				return false;
			}
			if (block.size == 0) {
				continue;
			}
			if (block.address - GMU_ITCM_ADDRESS < GMU_TCM_SIZE || block.address - GMU_DTCM_ADDRESS < GMU_TCM_SIZE) {
				uint32_t reg = block.address < GMU_DTCM_ADDRESS ?
				    G8_GMU_CM3_ITCM_START + (block.address - GMU_ITCM_ADDRESS) / 4 :
				    G8_GMU_CM3_DTCM_START + (block.address - GMU_DTCM_ADDRESS) / 4;

				for (uint32_t offset = 0; offset + 4 <= block.size; offset += 4) {
					uint32_t word;

					memcpy(&word, data + offset, 4);
					if (pass == 0) {
						Gw(reg + offset / 4, word);
						words++;
					} else if (G(reg + offset / 4) != word) {
						wrong++;
					}
				}
				continue;
			}
			if (pass == 1) {
				continue;
			}
			for (unsigned i = 0; i <= sizeof(blocks) / sizeof(blocks[0]); i++) {
				if (i == sizeof(blocks) / sizeof(blocks[0])) {
					say("2: a block for %#x (%#x bytes) has no memory\n", block.address, block.size);
					return false;
				}
				if (in_block(blocks[i], block.address, block.size)) {
					memcpy((void *)(blocks[i]->memory + (block.address - blocks[i]->address)), data, block.size);
					in_memory += block.size;
					break;
				}
			}
		}
	}
	to_memory(gmu_icache.memory, gmu_icache.size);
	to_memory(gmu_dummy.memory, gmu_dummy.size);
	to_memory(gmu_debug.memory, gmu_debug.size);
	if (gpu_log != 0 || wrong != 0) {
		say("2: %u words through the GMU's registers (%u read back wrong), %u bytes in memory; version word %08x\n", words,
		    wrong, in_memory, G(G8_GMU_CORE_FW_VERSION));
	}
	if (wrong) {
		return false;
	}

	say("2: SMMU context %u for the GMU's stream %u (the first SMMU writes)\n", gmu_space.context, GMU_STREAM);
	hold();
	gmu_space_on = true;
	return space_on(&gmu_space, GMU_MATCH, GMU_STREAM) && !space_faulted(&gmu_space);
}

/* ---- phase 3: the GMU started, its message queues ----------------------------------------------------- */

struct hfi_queue_header {
	uint32_t status, iova, type, size, msg_size, dropped, rx_watermark, tx_watermark, rx_request, tx_request, read_index,
	    write_index;
};
struct hfi_table_header {
	uint32_t version, size, qhdr0_offset, qhdr_size, num_queues, active_queues;
};
#define HFI_QUEUES              3
#define HFI_QUEUE_WORDS         1024

static volatile uint8_t *hfi;           /* the uncached view of the HFI block */

static volatile struct hfi_queue_header *
hfi_header(unsigned n)
{
	return (volatile struct hfi_queue_header *)(hfi + sizeof(struct hfi_table_header)) + n;
}

static volatile uint32_t *
hfi_data(unsigned n)
{
	return (volatile uint32_t *)(hfi + 4096 * (n + 1));
}

#define SCM_64                  (1ull << 30)
#define SCM_SIP                 (2ull << 24)
#define SCM_CALL(service, command) ((uint64_t)(service) << 8 | (command))
#define SCM_INTERRUPTED         1

static int32_t
scm(uint64_t function, uint64_t arguments, uint64_t first, uint64_t second, uint64_t third, uint64_t *answer)
{
	struct hakios_scm_res res = { ~0ULL, 0ULL, 0ULL };
	int32_t rc = hakios_scm_call_ex(function, arguments, first, second, third, 0ULL, false, &res);

	*answer = res.a1;
	return rc;
}

static void
gmu_log_tail(void)
{
	const volatile uint32_t *log = (const volatile uint32_t *)gmu_log.memory;
	uint32_t next = G(G8_GMU_GENERAL_9) & 0xffff;

	to_memory(gmu_log.memory, gmu_log.size);
	say("%u: GMU: init %08x hfi %08x g2h %08x ao %08x pwr %08x rpmh %08x log at %u\n", phase,
	    G(G8_GMU_CM3_FW_INIT_RESULT), G(G8_GMU_HFI_CTRL_STATUS), G(G8_GMU_GMU2HOST_INTR_INFO),
	    G(G8_GMU_AO_HOST_INTERRUPT_STATUS), G(G8_GMU_PWR_CLK_STATUS), G(G8_GPU_GMU_CX_GMU_RPMH_POWER_STATE), next);
	for (uint32_t i = next > 16 ? next - 16 : 0; i < next && i + 2 <= GMU_LOG_SIZE / 16; i += 2) {
		say("%u:   log %x %x %x %x | %x %x %x %x\n", phase, log[4 * i], log[4 * i + 1], log[4 * i + 2], log[4 * i + 3],
		    log[4 * i + 4], log[4 * i + 5], log[4 * i + 6], log[4 * i + 7]);
	}
	space_faulted(&gmu_space);
}

static bool
phase_gmu_start(void)
{
	uint32_t version, mask, started, result = 0;
	uint64_t answer = ~0ull;
	int32_t r;
	volatile struct hfi_table_header *table;

	if (!gmu_space_on) {
		return false;
	}
	hfi = (volatile uint8_t *)block_uncached(&gmu_hfi);
	if (hfi == NULL) {
		say("3: the HFI block is not in one piece\n");
		return false;
	}
	table = (volatile struct hfi_table_header *)hfi;
	table->version = 0;
	table->size = sizeof(struct hfi_table_header) + HFI_QUEUES * sizeof(struct hfi_queue_header);
	table->qhdr0_offset = sizeof(struct hfi_table_header) / 4;
	table->qhdr_size = sizeof(struct hfi_queue_header) / 4;
	table->num_queues = table->active_queues = HFI_QUEUES;
	for (unsigned i = 0; i < HFI_QUEUES; i++) {
		volatile struct hfi_queue_header *h = hfi_header(i);

		h->iova = GMU_HFI_ADDRESS + 4096 * (i + 1);
		h->type = 10u << 8 | i;
		h->status = 1;
		h->size = HFI_QUEUE_WORDS;
		h->msg_size = h->dropped = 0;
		h->rx_watermark = h->tx_watermark = h->rx_request = 1;
		h->tx_request = 0;
		h->read_index = h->write_index = 0;
	}
	__asm__ volatile ("dsb sy");

	/* a6xx_gmu_secure_init: TrustZone sets the GPU's software fuses (a750 and a8xx) */
	if (gpu_log != 0) {
		say("3: TrustZone: gpu_init_regs (always-on, tsense)\n");
	}
	hold();
	r = scm(SCM_64 | SCM_SIP | SCM_CALL(0x28, 1), 1, 1u << 0 | 1u << 3, 0, 0, &answer);
	if (gpu_log != 0 || r != 0) {
		say("3: TrustZone returns %d (%#llx); sw fuse value %08x\n", r, answer, X(G8_CX_MISC_CX_MISC_SW_FUSE_VALUE));
	}

	if (gpu_log != 0) {
		say("3: the GMU's registers before its start (a6xx_gmu_fw_start, a8xx)\n");
	}
	hold();
	Gw(G8_GMU_AO_HOST_INTERRUPT_CLR, 0xffffffff);
	Gw(G8_GMU_AO_HOST_INTERRUPT_MASK, 0xffffffff);
	Gw(G8_GMU_GMU2HOST_INTR_CLR, 0xffffffff);
	Gw(G8_GMU_GMU2HOST_INTR_MASK, 0xffffffff);
	Gw(G8_GPU_GMU_CX_GMU_CX_FALNEXT_INTF, 1);
	Gw(G8_GPU_GMU_CX_GMU_CX_FAL_INTF, 1);
	if (R(G8_GPU_RSCC_RSC_STATUS0_DRV0) & (1u << 16)) {     /* its RPMh channel asleep: wake it (a6xx_rpmh_start) */
		Gw(G8_GMU_RSCC_CONTROL_REQ, 2);
		wait_bits(gpu + 4UL * G8_GMU_RSCC_CONTROL_ACK, 2, 2, 10);
		wait_bits(gpu + RSCC_OFFSET + 4UL * G8_RSCC_SEQ_BUSY_DRV0, ~0u, 0, 10);
		Gw(G8_GMU_RSCC_CONTROL_REQ, 0);
	}
	if (gpu_log != 0) {
		say("3: rscc status0 %08x seq busy %08x\n", R(G8_GPU_RSCC_RSC_STATUS0_DRV0), R(G8_RSCC_SEQ_BUSY_DRV0));
	}
	Gw(G8_GMU_CM3_FW_INIT_RESULT, 0);
	Gw(G8_GMU_CM3_BOOT_CONFIG, 2);
	Gw(G8_GMU_HFI_QTBL_ADDR, GMU_HFI_ADDRESS);
	Gw(G8_GMU_HFI_QTBL_INFO, 1);
	Gw(G8_GMU_AHB_FENCE_RANGE_0, 1u << 31 | 0x32u << 18 | 0x8c0);
	Gw(G8_GMU_CM3_CFG, 0x4052);
	Gw(G8_GMU_GENERAL_10, 0x8000100);       /* a830's gmu_chipid */
	Gw(G8_GMU_GENERAL_8, (GMU_LOG_ADDRESS & 0xfffff000u) | (GMU_LOG_SIZE / 4096 - 1));
	for (unsigned i = 0; i < 4; i++) {
		Gw(G8_GBIF_QSB_SIDE0 + i, 0x00071e20);
	}
	Gw(G8_GBIF_CX_CONFIG, 0x20023000);
	Gw(G8_GMU_MRC_GBIF_QOS_CTRL, 0x33);
	Gw(G8_GMU_SYS_BUS_CONFIG, 1);
	Gw(G8_GMU_ICACHE_CONFIG, 1);
	Gw(G8_GMU_DCACHE_CONFIG, 1);

	version = G(G8_GMU_CORE_FW_VERSION);
	if (version <= 0x20010004) {
		mask = 0xffffffff;
		started = 0xbabeface;
	} else {
		mask = 0x1ff;
		started = 0x100;
	}
	if (gpu_log != 0) {
		say("3: the GMU's processor out of reset (firmware %08x)\n", version);
	}
	hold();
	Gw(G8_GMU_CM3_SYSRESET, 1);
	Gw(G8_GMU_GENERAL_9, 0);
	gmu_runs = true;
	Gw(G8_GMU_CM3_SYSRESET, 0);
	for (int i = 0; i < 1000 && (result & mask) != started; i++) {
		sleep_us(100);
		result = G(G8_GMU_CM3_FW_INIT_RESULT);
	}
	if ((result & mask) != started) {
		say("3: the GMU's firmware does not come up (init result %08x)\n", result);
		gmu_log_tail();
		return false;
	}
	say("3: THE GMU'S FIRMWARE RUNS (init result %08x)\n", result);

	Gw(G8_GMU_HFI_CTRL_INIT, 1);
	if (!wait_bits(gpu + 4UL * G8_GMU_HFI_CTRL_STATUS, 1, 1, 1000)) {
		say("3: the GMU does not start its message queues\n");
		gmu_log_tail();
		return false;
	}
	say("3: THE GMU'S MESSAGE QUEUES ARE UP (hfi status %08x)\n", G(G8_GMU_HFI_CTRL_STATUS));
	return !space_faulted(&gmu_space);
}

/* ---- phase 4: the GMU's tables, and the 3D core's power ----------------------------------------------- */

#define HFI_MSG_BW_TABLE        3
#define HFI_MSG_START           10
#define HFI_MSG_FEATURE_CTRL    11
#define HFI_FEATURE_IFPC        9
#define HFI_MSG_CORE_FW_START   14
#define HFI_MSG_TABLE           15
#define HFI_MSG_GX_BW_PERF_VOTE 30
#define HFI_MSG_PREPARE_SLUMBER 33
#define HFI_F2H_ERROR           100
#define HFI_TABLE_GPU_PERF      1

static TUNABLE(uint32_t, gpu_hwcg_on, "dadagpu_hwcg", 1);
static TUNABLE(uint32_t, gpu_ifpc_on, "dadagpu_ifpc", 1);
static TUNABLE(uint32_t, gpu_active_floor_cfg, "dadagpu_active_floor", 7);     /* idx 7 = 607 MHz / bus 6 during >=1.5ms bursts; 0=off */
static TUNABLE(uint32_t, gpu_active_hold_ms, "dadagpu_active_hold_ms", 400);   /* hold window (ms) after slow GPU submit */
static TUNABLE(uint32_t, gpu_active_hot_dc, "dadagpu_floor_hot_dc", 810);      /* thermal cutoff in 0.1 C (default 81.0 C < dadahot 85 C) */
static TUNABLE(uint32_t, gpu_splash_zc_cfg, "dadascan_zc", 0);                 /* opt-in zero-copy DPU splash scanout probe (0=off until verified) */
/* Pure-integer Wave-80 SM8750 LLCC v6 & A8XX GBIF_SCACHE helpers (host-testable, FP_ARITH=0). */
static inline bool
dada_gpu_llcc_v6_valid(uint32_t hw_info, uint32_t status0, uint32_t *num_banks_out)
{
	if (hw_info < 0x06000000u || hw_info == 0xffffffffu) {
		return false;
	}
	uint32_t banks = (status0 >> 28) & 0xfu;
	if (banks < 1u || banks > 8u) {
		return false;
	}
	if (num_banks_out != NULL) {
		*num_banks_out = banks;
	}
	return true;
}

static inline uint32_t
dada_gpu_llcc_v6_attr2(uint32_t cache_mode, bool fixed_size, uint32_t priority)
{
	return (cache_mode & 0x3u) | (fixed_size ? (1u << 8) : 0u) | ((priority & 0x7u) << 12);
}

static inline uint32_t
dada_gpu_llcc_v6_attr3_lines(uint32_t max_cap_kb, uint32_t num_banks)
{
	if (num_banks == 0u) {
		return 0u;
	}
	return ((max_cap_kb * 1024u) / num_banks) >> 6;
}

static inline uint32_t
dada_gpu_gbif_scache_cntl1_a8xx(uint32_t gpu_scid)
{
	uint32_t s = gpu_scid & 0x3fu;
	return (s << 24) | (s << 18) | (s << 12) | (s << 6) | s;
}

static inline uint32_t
dada_gpu_gbif_scache_cntl0_a8xx(uint32_t gpu_scid)
{
	uint32_t s = gpu_scid & 0x3fu;
	return (s << 22) | (s << 16) | (s << 10) | (1u << 8);
}

static inline bool
dada_gpu_llcc_slice_is_programmed(uint32_t attr1_bonus_ways, uint32_t attr3_max_cap)
{
	return attr1_bonus_ways != 0u || attr3_max_cap != 0u;
}

static inline uint32_t
dada_gpu_llcc_pte_attr_idx_v81(bool coherent, bool iocoher_ready, bool llcc_pte_en, bool llcc_ready)
{
	if (coherent && iocoher_ready) {
		return 1u;      /* MAIR0[1] = 0xff (Inner/Outer WB-RWA) */
	}
	if (llcc_pte_en && llcc_ready) {
		return 3u;      /* MAIR0[3] = 0xf4 (Inner NC, Outer WB-RWA / QCOM LLCC) */
	}
	return 0u;              /* MAIR0[0] = 0x44 (Inner/Outer NC) */
}
/* ---- End pure v80 SM8750 LLCC v6 & A8XX GBIF_SCACHE helpers ---- */

static TUNABLE(uint32_t, gpu_iocoher_arg, "dadagpu_iocoher", 1);               /* Wave-54: hardware IO-coherency probe & MSM_BO_CACHED_COHERENT (0=WC only) */
static TUNABLE(uint32_t, gpu_llcc_arg, "dadagpu_llcc", 1);                     /* Wave-81: XPU-safe SM8750 LLCC v6 (1=on, 0=off; never touches 0x41000 ATTR) */
static TUNABLE(uint32_t, gpu_llcc_pte_arg, "dadagpu_llcc_pte", 0);             /* Wave-81: opt-in MAIR0[3]=0xf4 Outer-WBWA PTE for non-coherent BOs (runtime A/B) */
static bool gpu_iocoher_ok;                                                    /* verified true ONLY after boot-time bidirectional CPU<->GPU snoop self-test */
static bool gpu_llcc_ready;                                                    /* true when SM8750 LLCC v6 + SCID 9/11 are verified & armed */
static volatile uint32_t gpu_llcc_en;                                          /* runtime sysctl hw.nx789j_gpu_llcc (0=off, 1=on) */
static volatile uint32_t gpu_llcc_pte_en;                                      /* runtime sysctl hw.nx789j_gpu_llcc_pte (0=off, 1=MAIR0[3]=0xf4 for user BOs) */
static volatile uint32_t gpu_llcc_active;                                      /* 1 while LLCC_GPU / GBIF_SCACHE_CNTL0/1 is currently active */
static volatile uint32_t gpu_llcc_slices_on;                                   /* 1 if ACT_CTRL slices 9/11 were activated by us */
static volatile uint64_t gpu_llcc_activations;                                 /* telemetry: LLCC_GPU activate transitions */
static bool gpu_ifpc_ready, gpu_slumbering, gpu_idle_bw, gpu_splash_zc_ok;
static volatile uint32_t gpu_submit_inflight, gpu_hfi_inflight;
static volatile uint64_t gpu_slumber_entries, gpu_slumber_wakes;
static uint64_t gpu_dark_wake_suppressed, gpu_spike_filtered;
static uint64_t gpu_last_submit_ns, gpu_last_wake_ns, gpu_slumber_deferred;
static uint64_t gpu_last_r0_submit_ns, gpu_r1_wait_start_ns;
static uint32_t gpu_last_switch_us;
static uint64_t gpu_r1_switch_deferred, gpu_total_preempt_faults;
static uint64_t gpu_vm_reclaim_until_ns;
static uint32_t gpu_cur_speed = 1;
static uint32_t gpu_cur_bus;                    /* actual GMU RPMh DDR bus level voted (0 when idle_bw=1) */
static uint32_t gpu_slumber_entry_bus;          /* GMU DDR bus level captured at OOB_GPU clear (0=clean) */
static uint64_t gpu_slumber_bw_blocked;         /* slumber entries aborted because DDR BW was non-zero */
static uint64_t gpu_preempt_log_windows;        /* active 10 s preemption windows (COM6 log rate-limit) */
static uint32_t gpu_min_idx, gpu_max_idx, gpu_lock_idx, gpu_boot_cap_idx, gpu_therm_cap_idx;

static uint32_t gpu_last_requested_speed = 9;
static uint64_t gpu_last_mid_ns, gpu_last_heavy_ns, gpu_last_burst_ns, gpu_r1_active_since_ns;
static uint64_t gpu_last_slow_ring_ns[2];       /* Wave-58: per-ring last >=1.5ms submit timestamp (ns) */
static uint64_t gpu_last_r1_submit_ns, gpu_last_r1_launch_ns;
static lck_grp_t *gpu_speed_grp;
static lck_mtx_t *gpu_speed_lock;

static uint32_t hfi_seqnum;

/* everything waiting in a queue of the GMU's; true if the answer to `seqnum` was among it */
static bool
hfi_receive(unsigned which, uint32_t seqnum, uint32_t *error)
{
	volatile struct hfi_queue_header *h = hfi_header(which);
	volatile uint32_t *data = hfi_data(which);
	bool answered = false;

	while (h->read_index != h->write_index) {
		uint32_t message[8] = { 0 }, at = h->read_index % HFI_QUEUE_WORDS, words = data[at] >> 8 & 0xff;

		for (uint32_t i = 0; i < words; i++) {
			if (i < 8) {
				message[i] = data[at];
			}
			at = (at + 1) % HFI_QUEUE_WORDS;
		}
		h->read_index = (at + 3) / 4 * 4 % HFI_QUEUE_WORDS;
		if ((message[0] >> 16 & 0xf) == 1 && (message[1] >> 20) == seqnum) {
			*error = message[2];
			answered = true;
		} else if ((message[0] & 0xff) == HFI_F2H_ERROR) {
			say("%u: THE GMU REPORTS AN ERROR: %08x %08x %08x %08x\n", phase, message[1], message[2], message[3],
			    message[4]);
		} else {
			say("%u: the GMU says (queue %u, %u words): %08x %08x %08x %08x\n", phase, which, words, message[0],
			    message[1], message[2], message[3]);
		}
		if (words == 0) {
			break;
		}
	}
	return answered;
}

static bool hfi_quiet;                  /* the governor's speed votes, many a second: not each said */

static bool
hfi_send_timeout(const char *what, uint32_t id, uint32_t *message, uint32_t words, int max_polls)
{
	volatile struct hfi_queue_header *h = hfi_header(0);
	volatile uint32_t *data = hfi_data(0);
	uint32_t at = h->write_index % HFI_QUEUE_WORDS, seqnum = ++hfi_seqnum % 0xfff, error = 0;
	bool answered = false;

	message[0] = seqnum << 20 | words << 8 | id;
	if (!hfi_quiet && gpu_log != 0) {
		say("%u: to the GMU: %s (message %u, %u words)\n", phase, what, id, words);
	}
	for (uint32_t i = 0; i < (words + 3) / 4 * 4; i++) {
		data[at] = i < words ? message[i] : 0xfafafafa;
		at = (at + 1) % HFI_QUEUE_WORDS;
	}
	__asm__ volatile ("dsb sy");
	h->write_index = at;
	__asm__ volatile ("dsb sy");
	Gw(G8_GMU_HOST2GMU_INTR_SET, 1);
	for (int i = 0; i < max_polls && !answered; i++) {
		sleep_us(100);
		if (G(G8_GMU_GMU2HOST_INTR_INFO) & 1) {
			Gw(G8_GMU_GMU2HOST_INTR_CLR, 1);
			answered = hfi_receive(1, seqnum, &error);
		}
	}
	hfi_receive(2, ~0u, &error);
	if (!answered || error != 0) {
		say("%u: the GMU %s (%#x) to %s\n", phase, answered ? "says no" : "does not answer", error, what);
		gmu_log_tail();
		return false;
	}
	return true;
}

static bool
hfi_send(const char *what, uint32_t id, uint32_t *message, uint32_t words)
{
	return hfi_send_timeout(what, id, message, words, 10000);
}

/* dt: aop_cmd_db_region: the boot loader's list of what RPMh can switch (drivers/soc/qcom/cmd-db.c) */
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

static const struct cmd_db_header *cmd_db;

/*
 * cmd_db_read_addr and cmd_db_read_aux_data in one: the resource's address (0 if cmd-db lacks it), and where its
 * auxiliary data lies and how long it is (rsc_offset: the slave's data_offset plus the entry's offset). For a rail
 * (gfx.lvl and the like) that data is its list of levels; for a bus clock manager (SH0, MC0, ACV) it is
 * struct bcm_db {le32 unit, le16 width, u8 vcd, u8 reserved}, which a6xx_gmu_rpmh_bw_votes_init turns into votes.
 */
static uint32_t
rpmh_entry(const char *name, const uint8_t **aux, unsigned *aux_length)
{
	char id[8] = { 0 };

	*aux = NULL;
	*aux_length = 0;
	if (cmd_db == NULL) {
		cmd_db = (const struct cmd_db_header *)ml_io_map_wcomb(CMD_DB_PHYS, CMD_DB_SIZE);
	}
	if (cmd_db->magic[0] != 0xdb || cmd_db->magic[1] != 0x30 || cmd_db->magic[2] != 0x03 || cmd_db->magic[3] != 0x0c) {
		return 0;
	}
	strlcpy(id, name, sizeof(id));
	for (unsigned s = 0; s < 8; s++) {
		const struct cmd_db_slave *slave = &cmd_db->slave[s];
		const struct cmd_db_entry *entry = (const struct cmd_db_entry *)(cmd_db->data + slave->header_offset);

		if (slave->id == 0 || slave->count > 512) {
			continue;
		}
		for (unsigned i = 0; i < slave->count; i++) {
			if (memcmp(entry[i].id, id, sizeof(id)) != 0) {
				continue;
			}
			*aux = cmd_db->data + slave->data_offset + entry[i].offset;
			*aux_length = entry[i].length;
			return entry[i].address;
		}
	}
	return 0;
}

static uint32_t
rpmh_resource(const char *name, uint16_t *levels, unsigned *level_count)
{
	const uint8_t *data;
	unsigned length;
	uint32_t address = rpmh_entry(name, &data, &length);

	if (level_count != NULL) {
		*level_count = 0;
	}
	for (unsigned l = 0; address != 0 && levels != NULL && l < length / 2u && l < 16; l++) {
		levels[l] = (uint16_t)(data[2 * l] | data[2 * l + 1] << 8);
		if (l > 0 && levels[l] == 0) {
			break;
		}
		*level_count = l + 1;
	}
	return address;
}

/* a6xx_gmu_rpmh_arc_index: the first level at least `level` (or the highest) */
static unsigned
arc_index(const uint16_t *list, unsigned count, uint32_t level)
{
	for (unsigned i = 0; i < count; i++) {
		if (list[i] >= level) {
			return i;
		}
	}
	return count ? count - 1 : 0;
}

/* a6xx_gmu_rpmh_arc_votes_init: the rail's level, its index, and the index of the secondary rail's level */
static uint32_t
arc_vote(uint32_t level, const uint16_t *pri, unsigned pri_count, const uint16_t *sec, unsigned sec_count)
{
	unsigned p = arc_index(pri, pri_count, level), s = arc_index(sec, sec_count, pri[p]);

	return (uint32_t)pri[p] << 16 | s << 8 | p;
}

/*
 * dada's speeds of its 3D core: all of dt qcom,gpu-pwrlevels-0 (speed bin 0xbe, the lowest bin: every bin has
 * these, the faster ones add 967 MHz and up), 160 to 900 MHz with their RPMh levels and their qcom,bus-freq (an
 * index in qcom,bus-table-ddr, below: the memory bandwidth KGSL asks for along with that speed); and the GMU's (dt
 * qcom,gmu-freq-table: 500 MHz at 64, 650 MHz at 128), plus "off". (Until 27 October only the four lowest were
 * in the table and the GPU ran at 160 MHz: every submission took 2 ms of GPU and the home screen crawled.)
 *
 * Room for 16: a6xx_hfi_msg_perf_table's gx_votes[16], and KGSL's own limit of 16 pwrlevels (a8xx_hfi_send_perf_table
 * builds its message to fit, but the GMU firmware is KGSL's). A faster bin's levels are appended by gpu_speeds_choose,
 * so the list stays in ascending order and every index the governor (hakios_dada_cpu.c) knows keeps its speed.
 */
struct gpu_speed {
	uint32_t hz, level, bus;
};
#define GPU_SPEEDS_MAX          16
static struct gpu_speed gpu_speeds[GPU_SPEEDS_MAX] = { { 0, 0, 0 }, { 160000000, 0x32, 2 }, { 222000000, 0x34, 2 },
	                                               { 342000000, 0x38, 3 }, { 389000000, 0x3c, 4 }, { 443000000, 0x40, 4 },
	                                               { 525000000, 0x50, 4 }, { 607000000, 0x80, 6 }, { 660000000, 0x90, 6 },
	                                               { 734000000, 0xc0, 8 }, { 832000000, 0xe0, 10 }, { 900000000, 0x100, 11 } };
#define GPU_SPEEDS_BASE         12              /* bin 0xbe's eleven and "off" */
static uint32_t gpu_speed_count = GPU_SPEEDS_BASE;
#define GPU_SPEEDS              gpu_speed_count
/* the speed the 3D core runs at: boot-arg dadagpu_speed=N, an index in gpu_speeds (default 9: 734 MHz) */
static TUNABLE(uint32_t, gpu_speed_index, "dadagpu_speed", 9);
static const struct {
	uint32_t hz, level;
} gmu_speeds[] = { { 0, 0 }, { 500000000, 0x40 }, { 650000000, 0x80 } };
#define GMU_SPEEDS              (sizeof(gmu_speeds) / sizeof(gmu_speeds[0]))

/*
 * The speed bin: dt nvmem-cells "speed_bin" -> qfprom@221c8000's gpu_speed_bin@138 (reg <0x138 2>, bits <0 9>), which
 * adreno_read_speedbin reads and the catalog's ADRENO_SPEEDBINS for chip 0x44050001 knows as 190 (0xbe), 221 (0xdd),
 * 232 (0xe8), 242 and 252; this device tree has pwrlevels for the first three only. The faster bins' extra levels
 * (qcom,gpu-pwrlevels-1, bin 0xdd: to 1050 MHz; -2, bin 0xe8: to 1100 MHz) all vote the top DDR level, and in both
 * bins 900 MHz votes bus level 10 where bin 0xbe has 11. (Bin 0xe8 also lacks 160 MHz; it stays here, so the
 * governor's indexes keep their speeds.) Boot-arg dadagpu_bin=1 appends them when the fuse says so; the default 0 only
 * says what the fuse would allow. dadagpu_fuse=0 does not even read it.
 */
#define QFPROM_PHYS             0x221c8000UL    /* dt qfprom@221c8000, read-only: the fuses' corrected copy */
#define QFPROM_SIZE             0x1000UL
#define GPU_SPEED_BIN_FUSE      0x138UL
static const struct {
	uint32_t fuse, max_mhz, extra, bus_900;
	struct gpu_speed speed[3];
} gpu_bins[] = {
	{ 0xbe, 900, 0, 11, { { 0, 0, 0 } } },
	{ 0xdd, 1050, 2, 10, { { 967000000, 0x140, 11 }, { 1050000000, 0x1a0, 11 } } },
	{ 0xe8, 1100, 3, 10, { { 967000000, 0x140, 11 }, { 1050000000, 0x1a0, 11 }, { 1100000000, 0x1c0, 11 } } },
};
static TUNABLE(uint32_t, gpu_bin_on, "dadagpu_bin", 0xe8);
/*
 * (default 0 since 29 October: reading qfprom stopped the whole SoC some 28 s into boot -- the hypervisor's, as for the
 * display and the Wi-Fi's stream -- g2k36b/g2k46. The bin is given instead: dadagpu_bin=0xe8, what Android's kgsl
 * reports for this phone -- gpu_available_frequencies to 1100 MHz.)
 */
static TUNABLE(uint32_t, gpu_fuse_on, "dadagpu_fuse", 0);

/*
 * Reads the fuse and, with dadagpu_bin=1, grows gpu_speeds by the bin's faster levels. Called from
 * hakios_dada_gpu_init and from hakios_dada_gpu_speeds (the governor may ask first: hakios_dada_cpu_init starts it
 * just before the GPU's init): it writes the same values each time, so two at once do no harm.
 */
static void
gpu_speeds_choose(void)
{
	static vm_offset_t qfprom;
	static bool told;
	uint16_t gfx[16];
	unsigned gfx_n = 0, b = 0, count = GPU_SPEEDS_BASE;
	uint32_t fuse;

	if (gpu_bin_on > 1) {
		fuse = gpu_bin_on & 0x1ff;      /* dadagpu_bin=BIN: that bin, the fuse not read */
	} else if (!gpu_fuse_on) {
		if (!told) {
			say("speed bin: the fuse not read (dadagpu_fuse=0): bin 0xbe's levels, to 900 MHz\n");
		}
		told = true;
		return;
	}
	if (gpu_bin_on <= 1) {
		if (qfprom == 0) {
			qfprom = ml_io_map(QFPROM_PHYS, QFPROM_SIZE);
		}
		/* qfprom_reg_read: byte by byte; nvmem's bits <0 9>: the low nine bits of the little-endian pair */
		fuse = (*(volatile uint8_t *)(qfprom + GPU_SPEED_BIN_FUSE) |
		    (uint32_t)*(volatile uint8_t *)(qfprom + GPU_SPEED_BIN_FUSE + 1) << 8) & 0x1ff;
	}
	while (b < sizeof(gpu_bins) / sizeof(gpu_bins[0]) && gpu_bins[b].fuse != fuse) {
		b++;
	}
	if (b == sizeof(gpu_bins) / sizeof(gpu_bins[0])) {
		if (!told) {
			say("speed bin: the fuse says %#x (%u), not a bin of the device tree's: bin 0xbe's levels, to 900 MHz\n",
			    fuse, fuse);
		}
		told = true;
		return;
	}
	if (gpu_bin_on && gpu_bins[b].extra != 0) {
		/* a6xx_gmu_rpmh_arc_votes_init gives up on a level gfx.lvl lacks; here such a level is left out */
		(void)rpmh_resource("gfx.lvl", gfx, &gfx_n);
		for (unsigned i = 0; i < gpu_bins[b].extra && count < GPU_SPEEDS_MAX; i++) {
			if (gfx_n == 0 || gpu_bins[b].speed[i].level > gfx[gfx_n - 1]) {
				if (!told) {
					say("speed bin: RPMh's gfx rail lacks level %#x: %u MHz left out\n", gpu_bins[b].speed[i].level,
					    gpu_bins[b].speed[i].hz / 1000000);
				}
				break;
			}
			gpu_speeds[count++] = gpu_bins[b].speed[i];
		}
		if (count > GPU_SPEEDS_BASE) {
			gpu_speeds[GPU_SPEEDS_BASE - 1].bus = gpu_bins[b].bus_900;
		}
		gpu_speed_count = count;
	}
	if (!told) {
		say("speed bin: the fuse says %#x: bin %#x allows %u MHz; %s, to %u MHz (%u speeds)\n", fuse, gpu_bins[b].fuse,
		    gpu_bins[b].max_mhz, count > GPU_SPEEDS_BASE ? "its levels used (dadagpu_bin=1)" :
		    gpu_bins[b].extra != 0 ? "bin 0xbe's levels used (dadagpu_bin=0)" : "its levels used",
		    gpu_speeds[count - 1].hz / 1000000, count);
	}
	told = true;
}

/*
 * The GMU's bus table (struct a6xx_hfi_msg_bw_table, the same for gen8 in KGSL's hfi_bwtable_cmd): header,
 * bw_level_num, cnoc_cmds_num, ddr_cmds_num, cnoc_wait_bitmask, ddr_wait_bitmask, cnoc_cmds_addrs[6],
 * cnoc_cmds_data[2][6], ddr_cmds_addrs[8], ddr_cmds_data[16][8]: 160 words.
 */
#define BW_LEVELS_MAX           16
#define BW_CNOC_ADDRS           6
#define BW_CNOC_DATA            12              /* [level][cmd] at 12 + 6 level + cmd */
#define BW_DDR_ADDRS            24
#define BW_DDR_DATA             32              /* [level][cmd] at 32 + 8 level + cmd */
#define BW_WORDS                (BW_DDR_DATA + 8 * BW_LEVELS_MAX)
/* include/soc/qcom/tcs.h: commit (30), valid (29), vote x (27:14), vote y (13:0) */
#define BCM_TCS_CMD(commit, valid, x, y) \
	((uint32_t)(commit) << 30 | (uint32_t)(valid) << 29 | ((uint32_t)(x) & 0x3fff) << 14 | ((uint32_t)(y) & 0x3fff))

/* dt qcom,bus-table-ddr: the memory bandwidths a pwrlevel's qcom,bus-freq points at, in KB/s; 0 is "off" */
static const uint32_t ddr_kbps[] = { 0, 781250, 2136718, 5285156, 6074218, 6671875, 8171875, 10687500, 12449218,
	                             14398437, 16500000, 18597656 };
_Static_assert(sizeof(ddr_kbps) / sizeof(ddr_kbps[0]) <= BW_LEVELS_MAX, "the GMU's bus table has 16 levels");

/*
 * a8xx_catalog.c, chip 0x44050001: the bus clock managers the GMU votes on for the 3D core's memory traffic. SH0 (the
 * shared hub) and MC0 (the memory controller) by bandwidth over their bus width; ACV a fixed vote, with its perfmode
 * bit from 10687500 KB/s (bus level 7) up.
 */
static const struct {
	const char *name;
	uint32_t buswidth;
	bool fixed;
	uint32_t perfmode, perfmode_kbps;
} gpu_bcms[] = { { "SH0", 16, false, 0, 0 }, { "MC0", 4, false, 0, 0 }, { "ACV", 0, true, 1u << 2, 10687500 } };
#define GPU_BCMS                (sizeof(gpu_bcms) / sizeof(gpu_bcms[0]))

/* boot-arg dadagpu_bw=0: the single "off" level of before, so the GMU never votes memory bandwidth (A/B) */
static TUNABLE(uint32_t, gpu_bw_on, "dadagpu_bw", 1);
static uint32_t bus_levels = 1;                 /* the levels the GMU's bus table has; 1: every bw index is 0 */

/* the bw index a GX_BW_PERF_VOTE carries with gpu_speeds[speed]: its pwrlevel's qcom,bus-freq, if the table has it */
static uint32_t
gpu_bus_index(uint32_t speed)
{
	return speed < GPU_SPEEDS && gpu_speeds[speed].bus < bus_levels ? gpu_speeds[speed].bus : 0;
}

/*
 * a6xx_hfi_send_bw_table's message: a6xx_gmu_rpmh_bw_votes_init's votes for each of qcom,bus-table-ddr's levels, laid
 * out by a6xx_generate_bw_table. Each BCM's vote is the bandwidth times cmd-db's width for it over the catalog's bus
 * width, in bytes a second over cmd-db's unit; x and y alike on a7xx and a8xx; commit on the last BCM of each virtual
 * clock domain; "off" (bandwidth 0) valid nowhere. CN0, the configuration bus, as before: off, or on with 1.
 * Without the BCMs' data in cmd-db, or with dadagpu_bw=0, the single "off" level of before (a740_build_bw_table).
 */
static bool
bus_table_fill(uint32_t *bw)
{
	const uint8_t *aux[GPU_BCMS];
	unsigned aux_length[GPU_BCMS], levels = gpu_bw_on ? sizeof(ddr_kbps) / sizeof(ddr_kbps[0]) : 1;
	uint32_t unit[GPU_BCMS] = { 0 }, width[GPU_BCMS] = { 0 }, vcd[GPU_BCMS] = { 0 };

	bzero(bw, BW_WORDS * 4);
	bw[2] = 1;                              /* cnoc commands */
	bw[3] = GPU_BCMS;                       /* ddr commands */
	bw[4] = 1;                              /* cnoc wait mask: CN0 commits */
	bw[BW_CNOC_ADDRS] = rpmh_resource("CN0", NULL, NULL);
	bw[BW_CNOC_DATA] = BCM_TCS_CMD(1, 0, 0, 0);
	bw[BW_CNOC_DATA + 6] = BCM_TCS_CMD(1, 1, 0, 1);
	for (unsigned j = 0; j < GPU_BCMS; j++) {
		bw[BW_DDR_ADDRS + j] = rpmh_entry(gpu_bcms[j].name, &aux[j], &aux_length[j]);
		if (bw[BW_DDR_ADDRS + j] != 0 && aux_length[j] >= 8) {
			unit[j] = aux[j][0] | aux[j][1] << 8 | aux[j][2] << 16 | (uint32_t)aux[j][3] << 24;
			width[j] = aux[j][4] | aux[j][5] << 8;
			vcd[j] = aux[j][6];
		}
		if (aux_length[j] < 8 || (!gpu_bcms[j].fixed && unit[j] == 0)) {
			levels = 1;
		}
	}
	if (gpu_log != 0 || !bw[BW_CNOC_ADDRS] || !bw[BW_DDR_ADDRS] || !bw[BW_DDR_ADDRS + 1] || !bw[BW_DDR_ADDRS + 2]) {
		say("4: bus: CN0 %#x SH0 %#x MC0 %#x ACV %#x; cmd-db unit/width/vcd: SH0 %u/%u/%u MC0 %u/%u/%u ACV %u/%u/%u\n",
		    bw[BW_CNOC_ADDRS], bw[BW_DDR_ADDRS], bw[BW_DDR_ADDRS + 1], bw[BW_DDR_ADDRS + 2], unit[0], width[0], vcd[0],
		    unit[1], width[1], vcd[1], unit[2], width[2], vcd[2]);
	}
	if (!bw[BW_CNOC_ADDRS] || !bw[BW_DDR_ADDRS] || !bw[BW_DDR_ADDRS + 1] || !bw[BW_DDR_ADDRS + 2]) {
		return false;
	}

	if (levels == 1) {
		bw[1] = 1;
		bw[5] = 7;                      /* ddr wait mask */
		for (unsigned j = 0; j < GPU_BCMS; j++) {
			bw[BW_DDR_DATA + j] = BCM_TCS_CMD(1, 0, 0, 0);
		}
		bus_levels = 1;
		say("4: bus table: the one \"off\" level (%s)\n", gpu_bw_on ? "cmd-db lacks the BCMs' data" : "dadagpu_bw=0");
		return true;
	}

	for (unsigned i = 0; i < levels; i++) {
		uint32_t *data = &bw[BW_DDR_DATA + 8 * i];

		for (unsigned j = 0; j < GPU_BCMS; j++) {
			bool commit = j == GPU_BCMS - 1 || vcd[j] != vcd[j + 1];
			uint64_t peak;
			uint32_t vote;

			if (ddr_kbps[i] == 0) {
				data[j] = BCM_TCS_CMD(commit, 0, 0, 0);
			} else if (gpu_bcms[j].fixed) {
				/* a7xx and a8xx vote perfmode only from perfmode_bw up (a6xx on every valid level) */
				data[j] = BCM_TCS_CMD(commit, 1, 0,
				    gpu_bcms[j].perfmode_kbps && ddr_kbps[i] >= gpu_bcms[j].perfmode_kbps ? gpu_bcms[j].perfmode : 0);
			} else {
				peak = (uint64_t)ddr_kbps[i] * width[j] / gpu_bcms[j].buswidth;
				peak = peak * 1000 / unit[j];   /* KB/s to bytes a second, then to the BCM's unit */
				vote = (uint32_t)(peak < 1 ? 1 : peak > 0x3fff ? 0x3fff : peak);
				data[j] = BCM_TCS_CMD(commit, 1, vote, vote);
			}
		}
		if (gpu_log != 0) {
			say("4: bus level %2u: %8u KB/s: SH0 %08x MC0 %08x ACV %08x\n", i, ddr_kbps[i], data[0], data[1], data[2]);
		}
	}
	/* a6xx_generate_bw_table: wait for each BCM whose "off" command commits */
	bw[5] = 0;
	for (unsigned j = 0; j < GPU_BCMS; j++) {
		if (bw[BW_DDR_DATA + j] & BCM_TCS_CMD(1, 0, 0, 0)) {
			bw[5] |= 1u << j;
		}
	}
	bw[1] = levels;
	bus_levels = levels;
	if (gpu_log != 0) {
		say("4: bus table: %u levels, ddr wait mask %#x\n", levels, bw[5]);
	}
	return true;
}

static bool
phase_core_power(void)
{
	static uint32_t perf[3 + 2 + 3 * GPU_SPEEDS_MAX + 2 + 2 * GMU_SPEEDS];
	static uint32_t bw[BW_WORDS];
	uint32_t empty[2] = { 0, 0 }, vote[4] = { 0 }, granted = 0, at = 0;
	uint16_t gfx[16], mx[16], cx[16], gmxc[16];
	unsigned gfx_n, mx_n, cx_n, gmxc_n;

	if (!gmu_runs) {
		return false;
	}
	if (!rpmh_resource("gfx.lvl", gfx, &gfx_n) || !rpmh_resource("mx.lvl", mx, &mx_n) ||
	    !rpmh_resource("cx.lvl", cx, &cx_n)) {
		say("4: RPMh's list lacks a rail\n");
		return false;
	}
	if (!rpmh_resource("gmxc.lvl", gmxc, &gmxc_n)) {
		memcpy(gmxc, mx, sizeof(mx));
		gmxc_n = mx_n;
	}
	if (gpu_log != 0) {
		say("4: rails: gfx %u levels (top %u), mx %u, cx %u, gmxc %u\n", gfx_n, gfx_n ? gfx[gfx_n - 1] : 0, mx_n, cx_n, gmxc_n);
	}

	/* a8xx_hfi_send_perf_table: a "table" message of type GPU_PERF with two entries */
	perf[at++] = 0;                         /* header */
	perf[at++] = 0;                         /* version */
	perf[at++] = HFI_TABLE_GPU_PERF;
	perf[at++] = GPU_SPEEDS;
	perf[at++] = 3;
	for (unsigned i = 0; i < GPU_SPEEDS; i++) {
		perf[at++] = arc_vote(gpu_speeds[i].level, gfx, gfx_n, gmxc, gmxc_n);
		perf[at++] = i == 0 ? 0xffffffff : (0x3fffu << 14 | arc_index(mx, mx_n, gpu_speeds[i].level) << 8 | 0xff);
		perf[at++] = gpu_speeds[i].hz / 1000;
	}
	perf[at++] = GMU_SPEEDS;
	perf[at++] = 2;
	for (unsigned i = 0; i < GMU_SPEEDS; i++) {
		perf[at++] = arc_vote(gmu_speeds[i].level, cx, cx_n, mx, mx_n);
		perf[at++] = gmu_speeds[i].hz / 1000;
	}
	if (gpu_log != 0) {
		say("4: votes: gpu %08x %08x %08x, gmu %08x %08x\n", perf[5], perf[8], perf[11], perf[5 + 3 * GPU_SPEEDS + 2],
		    perf[5 + 3 * GPU_SPEEDS + 4]);
	}

	/*
	 * The bus table: one level per entry of qcom,bus-table-ddr, SH0, MC0, ACV for memory, CN0 for the
	 * configuration bus (bus_table_fill). Until 29 October it had the single "off" level, as Linux sends where it
	 * has no bandwidth list (a6xx_build_bw_table), so the 3D core never asked for memory bandwidth: only the static
	 * boot vote (dadaddr, hakios_dada_cpu.c) kept DDR up.
	 */
	if (!bus_table_fill(bw)) {
		return false;
	}

	if (!hfi_send("the table of speeds", HFI_MSG_TABLE, perf, at) ||
	    !hfi_send("the table of bus votes", HFI_MSG_BW_TABLE, bw, BW_WORDS)) {
		return false;
	}
	if (gpu_ifpc_on) {
		uint32_t ifpc_msg[4] = { 0, HFI_FEATURE_IFPC, 1, 0x1680 };
		if (hfi_send("enable IFPC", HFI_MSG_FEATURE_CTRL, ifpc_msg, 4)) {
			gpu_ifpc_ready = true;
			say("4: GMU IFPC feature enabled (hyst 0x1680)\n");
		} else {
			gpu_ifpc_ready = false;
			say("4: GMU IFPC feature ctrl failed, continuing without IFPC\n");
		}
	}
	if (!hfi_send("core firmware start", HFI_MSG_CORE_FW_START, empty, 2) ||
	    !hfi_send("start", HFI_MSG_START, empty, 1)) {
		return false;
	}
	say("4: THE GMU HAS ITS TABLES\n");
	/*
	 * a6xx_gmu_set_initial_freq -> a6xx_hfi_set_freq: blocking, the speed chosen (dadagpu_speed), and the bus level of
	 * its pwrlevel (dev_pm_opp_get_bw's index in the bus table; plain, no AB vote: that is a750-family only).
	 */
	/*
	 * {header, ack_type, freq index, bw index} (a6xx_hfi_gx_bw_perf_vote_cmd; unixnu-sheng's GpuPowerProbe {1, perf, bw}). Until 29
	 * October this sent {header, index, 1, 0}: ack_type the index and freq 1, so the core ran at 160 MHz whatever was said here and
	 * every submission of the home screen took some 24 ms of GPU.
	 */
	vote[1] = 1;                            /* blocking */
	vote[2] = gpu_speed_index >= 1 && gpu_speed_index < GPU_SPEEDS ? gpu_speed_index : 1;
	vote[3] = gpu_bus_index(vote[2]);
	say("4: the 3D core at %u MHz (speed %u), bus level %u (%u KB/s)\n", gpu_speeds[vote[2]].hz / 1000000, vote[2],
	    vote[3], ddr_kbps[vote[3]]);
	if (!hfi_send("the speed wanted", HFI_MSG_GX_BW_PERF_VOTE, vote, 4)) {
		return false;
	}
	gpu_cur_speed = vote[2];
	__atomic_store_n(&gpu_cur_bus, vote[3], __ATOMIC_RELEASE);
	gpu_last_requested_speed = vote[2];

	if (gpu_log != 0) {
		say("4: asking the GMU for the 3D core (OOB GPU set)\n");
	}
	hold();
	core_powered = true;
	Gw(G8_GMU_HOST2GMU_INTR_SET, 1u << 30);
	for (int i = 0; i < 10000 && !(granted & 1u << 31); i++) {
		sleep_us(100);
		granted = G(G8_GMU_GMU2HOST_INTR_INFO);
	}
	Gw(G8_GMU_GMU2HOST_INTR_CLR, 1u << 31);
	if (gpu_log != 0 || !(granted & 1u << 31)) {
		say("4: g2h %08x, gx gdsc %08x, pwr clk %08x, rpmh state %08x\n", granted, rd(gpu + GX_GDSCR_OFFSET),
		    G(G8_GMU_PWR_CLK_STATUS), G(G8_GPU_GMU_CX_GMU_RPMH_POWER_STATE));
	}
	if (!(granted & 1u << 31)) {
		say("4: the GMU does not grant the 3D core\n");
		gmu_log_tail();
		return false;
	}
	if (gpu_log != 0) {
		say("4: the 3D core: rbbm status %08x int %08x, cp rb base %08x\n", G(G8_RBBM_STATUS), G(G8_RBBM_INT_0_STATUS),
		    G(G8_CP_RB_BASE));
		say("4: THE 3D CORE HAS POWER AND ANSWERS\n");
	}
	return !space_faulted(&gmu_space);
}

static void gpu_block_stop(void);

/* ---- phase 5: the 3D core's memory, microcode, registers; its command processor started ---------------- */

/*
 * a8xx_gpu.c hw_init, in its order, for one ring and without preemption, protection or clock gating
 * (those come when the system draws). The core's addresses below GPU_ADDRESSES_START are constants of
 * ours, as in redwood_adreno.c; GMEM is at 64 MB in every address space (UCHE_*_GC_GMEM_RANGE_MIN), so
 * nothing of ours goes between 0x4000000 and 0x4c00000.
 */
#define CORE_STREAM             0
#define CORE_MATCH              0
#define CORE_LPAC_STREAM        1
#define CORE_LPAC_MATCH         2
#define CORE_RING_ADDRESS       0x01000000u
#define CORE_RING_SIZE          0x8000u
#define CORE_SQE_ADDRESS        0x01100000u
#define CORE_AQE_ADDRESS        0x01200000u
#define CORE_SCRATCH_ADDRESS    0x01300000u     /* +0 rptr shadow, +0x40 the BV pipe's, +0x100 fences, +0x1000 tests */
#define CORE_SCRATCH_SIZE       0x4000u
#define CORE_PWRUP_ADDRESS      0x01400000u
#define CORE_PWRUP_SIZE         0x4000u
#define CORE_IOCOHER_ADDRESS    0x01500000u     /* Wave-54: 4 KiB cached-coherent self-test page (PTE_CORE_COHERENT) */
#define CORE_IOCOHER_SIZE       0x1000u
#define GMEM_RANGE_MIN          0x4000000ull
#define UCHE_TRAP_BASE          0x1fffffffff000ull
#define RING_WORDS              (CORE_RING_SIZE / 4)
#define RINGS                   2
#define RING_NC_MAX_PAGES       (CORE_RING_SIZE / 4096u)

#define PIPE_NONE               0
#define PIPE_BR                 1
#define PIPE_BV                 2
#define PIPE_LPAC               3
#define PIPE_DDE_BV             7
#define B(p)                    (1u << (p))

/* pm4 opcodes (adreno_pm4.xml) */
#define CP_NOP                  0x10
#define CP_THREAD_CONTROL       0x17
#define CP_WAIT_FOR_IDLE        0x26
#define CP_MEM_WRITE            0x3d
#define CP_ME_INIT              0x48
#define CP_SET_SECURE_MODE      0x66
#define CP_MEM_TO_MEM           0x73

static struct gpu_space core_space = { .name = "the 3D core", .context = 0, .control = 1u << 8 /* serve after fault */ };
static struct gpu_block core_ring, core_sqe, core_aqe, core_scratch, core_pwrup, core_iocoher;
static vm_offset_t core_scratch_nc;             /* Normal-NC alias for zero-dc-civac fence/rptr/timestamp reads */
static uint64_t ring_partial_flushes;           /* telemetry: partial ringbuffer flushes */
static bool core_space_on, core_runs, zap_loaded;
static uint32_t ring_at;
/*
 * Where ring() writes: ring 0 (core_ring, ring_at), which is the only ring there is unless boot-arg dadagpu_preempt
 * makes a second (core_ring1, ring1_at) for submissions that may be preempted; ring_select() points these at it for
 * the length of one submission.
 */
static struct gpu_block core_ring1;
static uint32_t ring1_at;
static struct gpu_block *ring_block = &core_ring;
static uint32_t *ring_pos = &ring_at;
/* Wave 17: Normal-NC (Write-Combined) ringbuffer alias eliminates 1:1 per-submit dc cvac + dsb sy. */
static vm_offset_t ring_nc_flat[RINGS];
static vm_offset_t ring_nc_pages[RINGS][RING_NC_MAX_PAGES];
static uint32_t ring_nc_page_shift;
static bool ring_nc_ready[RINGS];
static uint32_t ring_cur_idx;
static volatile uint32_t *ring_write_ptr;       /* fast flat pointer set by ring_select(); NULL -> ring_write_slow */
static uint64_t ring_nc_submits;

/* a830_nonctxt_regs (a8xx_catalog.c): register, value, the pipes whose aperture it is written through */
static const struct {
	uint32_t reg, value, pipes;
} nonctxt[] = {
	{ G8_CP_SMMU_STREAM_ID_LPAC, 0x00000101, B(PIPE_NONE) },
	{ G8_GRAS_DBG_ECO_CNTL, 0x00000800, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_AUTO_VERTEX_STRIDE, 0x00000001, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_VIS_STREAM_CNTL, 0x10010000, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_CONTEXT_SWITCH_STABILIZE_CNTL_1, 0x00000002, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_CHICKEN_BITS_1, 0x00000003, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_CHICKEN_BITS_2, 0x00000200, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_CHICKEN_BITS_3, 0x00400000, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_CHICKEN_BITS_4, 0x00500050, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_UCHE_GBIF_GX_CONFIG, 0x010240e0, B(PIPE_NONE) },
	{ G8_RBBM_GBIF_CLIENT_QOS_CNTL, 0x22122212, B(PIPE_NONE) },
	{ G8_RB_CCU_CNTL, 0x00000068, B(PIPE_BR) },
	{ G8_RB_CCU_DBG_ECO_CNTL, 0x00002200, B(PIPE_BR) },
	{ G8_RB_RESOLVE_PREFETCH_CNTL, 0x00000007, B(PIPE_BR) },
	{ G8_RB_CMP_DBG_ECO_CNTL, 0x00004000, B(PIPE_BR) },
	{ G8_RBBM_NC_MODE_CNTL, 0x00000001, B(PIPE_NONE) },
	{ G8_RBBM_SLICE_NC_MODE_CNTL, 0x00000001, B(PIPE_NONE) },
	{ G8_RBBM_WAIT_IDLE_CLOCKS_CNTL, 0x00000030, B(PIPE_NONE) },
	{ G8_RBBM_WAIT_IDLE_CLOCKS_CNTL2, 0x00000030, B(PIPE_NONE) },
	{ G8_RBBM_CGC_P2S_CNTL, 0x00000040, B(PIPE_NONE) },
	{ G8_SP_PERFCTR_SHADER_MASK, 0x0000003f, B(PIPE_NONE) },
	{ G8_SP_CHICKEN_BITS_1, 1u << 26 | 1u << 30, B(PIPE_NONE) },
	{ G8_SP_CHICKEN_BITS_2, 1u << 22 | 1u << 23, B(PIPE_NONE) },
	{ G8_SP_CHICKEN_BITS_3, 0x00300000, B(PIPE_NONE) },
	{ G8_SP_HLSQ_TIMEOUT_THRESHOLD_DP, 0x00000080, B(PIPE_NONE) },
	{ G8_TPL1_DBG_ECO_CNTL, 0x10000000, B(PIPE_NONE) },
	{ G8_TPL1_DBG_ECO_CNTL1, 0x04000724, B(PIPE_NONE) },
	{ G8_UCHE_MODE_CNTL, 0x00080000, B(PIPE_NONE) },
	{ G8_UCHE_CCHE_MODE_CNTL, 0x00001000, B(PIPE_NONE) },
	{ G8_UCHE_CCHE_CACHE_WAYS, 0x00000800, B(PIPE_NONE) },
	{ G8_UCHE_HW_DBG_CNTL, 1u << 8, B(PIPE_NONE) },
	{ G8_UCHE_VARB_IDLE_TIMEOUT, 0x00000020, B(PIPE_NONE) },
	{ G8_VFD_DBG_ECO_CNTL, 0x00008000, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_VFD_CB_BV_THRESHOLD, 0x00500050, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_VFD_CB_BR_THRESHOLD, 0x00600060, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_VFD_CB_BUSY_REQ_CNT, 0x00200020, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_VFD_CB_LP_REQ_CNT, 0x00100020, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_VPC_FLATSHADE_MODE_CNTL, 0x00000001, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_VSC_KMD_DBG_ECO_CNTL, 1u << 11, B(PIPE_NONE) },
};
#define GMEM_PROTECT            0x0c000000u     /* RB_GC_GMEM_PROTECT, written once out of secure mode */

static void
aperture(uint32_t pipe)
{
	Gw(G8_CP_APERTURE_CNTL_HOST, pipe << 12);
}

static void
Gw64(uint32_t reg, uint64_t value)
{
	Gw(reg, (uint32_t)value);
	Gw(reg + 1, (uint32_t)(value >> 32));
}

static uint32_t
odd_parity(uint32_t v)
{
	return 0x9669 >> (0xf & (v ^ v >> 4 ^ v >> 8 ^ v >> 12 ^ v >> 16 ^ v >> 20 ^ v >> 24 ^ v >> 28)) & 1;
}

static bool dada_ring_nc_page_coords(uint32_t word_pos, uint32_t ring_words, uint32_t page_shift,
    uint32_t max_pages, uint32_t *out_page, uint32_t *out_byte_in_page);

static void __attribute__((noinline))
ring_write_slow(uint32_t pos, uint32_t word)
{
	if (ring_nc_ready[ring_cur_idx]) {
		uint32_t pg = 0u, in_pg = 0u;

		if (dada_ring_nc_page_coords(pos, RING_WORDS, ring_nc_page_shift,
		    RING_NC_MAX_PAGES, &pg, &in_pg)) {
			*(volatile uint32_t *)(ring_nc_pages[ring_cur_idx][pg] + in_pg) = word;
			return;
		}
	}
	((volatile uint32_t *)ring_block->memory)[pos] = word;
}

static void
ring(uint32_t word)
{
	uint32_t pos = *ring_pos;

	if (__builtin_expect(ring_write_ptr != NULL, 1)) {
		ring_write_ptr[pos] = word;
	} else {
		ring_write_slow(pos, word);
	}
	*ring_pos = (pos + 1u) & (RING_WORDS - 1u);
}

static void
ring_command(uint32_t opcode, uint32_t words)
{
	ring(7u << 28 | words | odd_parity(words) << 15 | opcode << 16 | odd_parity(opcode) << 23);
}

/* what is in the ring to the core, and wait until it has read all of it and rests (a8xx_flush, a8xx_idle) */
static bool
ring_run(const char *what)
{
	uint32_t rptr = ~0u, status = ~0u;

	to_memory(core_ring.memory, core_ring.size);
	if (gpu_log != 0) {
		say("%u: the 3D core is to %s (ring up to %u)\n", phase, what, ring_at);
	}
	hold();
	Gw(G8_CP_RB_WPTR, ring_at);
	for (int i = 0; i < 20000; i++) {
		sleep_us(100);
		rptr = G(G8_CP_RB_RPTR);
		status = G(G8_RBBM_STATUS);
		if (rptr == ring_at && !(status & ~1u)) {
			break;
		}
	}
	if (rptr == ring_at && !(status & ~1u) && !space_faulted(&core_space)) {
		if (gpu_log != 0) {
			say("%u: done (rptr %u, status %08x)\n", phase, rptr, status);
		}
		return true;
	}
	aperture(PIPE_BR);
	say("%u: the 3D core does not get through: rptr %u of %u, status %08x, int %08x; BR: hw fault %08x int %08x "
	    "prot %08x sqe %08x\n", phase, rptr, ring_at, status, G(G8_RBBM_INT_0_STATUS), G(G8_CP_HW_FAULT_STATUS_PIPE),
	    G(G8_CP_INTERRUPT_STATUS_PIPE), G(G8_CP_PROTECT_STATUS_PIPE), G(G8_CP_SQE_STATUS_PIPE));
	aperture(PIPE_BV);
	say("%u:   BV: hw fault %08x int %08x prot %08x sqe %08x; global int %08x\n", phase, G(G8_CP_HW_FAULT_STATUS_PIPE),
	    G(G8_CP_INTERRUPT_STATUS_PIPE), G(G8_CP_PROTECT_STATUS_PIPE), G(G8_CP_SQE_STATUS_PIPE),
	    G(G8_CP_INTERRUPT_STATUS_GLOBAL));
	aperture(PIPE_NONE);
	space_faulted(&core_space);
	return false;
}

static bool
gpu_llcc_slice_op(uint32_t sid, bool activate)
{
	if (llcc_bcast_or == 0 || llcc_bcast_and == 0 || sid >= 64u) {
		return false;
	}
	uint32_t st_now = rd(llcc_bcast_or + LLCC_STATUS_OFF(sid));
	if (activate && (st_now & 1u) != 0u && (st_now & 2u) == 0u) {
		return true;
	}
	if (!activate && (st_now & 2u) != 0u && (st_now & 1u) == 0u) {
		return true;
	}
	uint32_t opcode = activate ? (1u << 1) : (2u << 1);
	uint32_t wait_clear_bit = activate ? 2u : 1u;
	wr(llcc_bcast_or + LLCC_ACT_CTRL_OFF(sid), opcode | 1u);
	wr(llcc_bcast_or + LLCC_ACT_CTRL_OFF(sid), opcode);

	bool done = false;
	for (int i = 0; i < 200; i++) {
		if ((rd(llcc_bcast_and + LLCC_STATUS_OFF(sid)) & (1u << 4)) != 0u) {
			done = true;
			break;
		}
		sleep_us(5);
	}
	if (!done) {
		return false;
	}
	done = false;
	for (int i = 0; i < 200; i++) {
		if ((rd(llcc_bcast_or + LLCC_STATUS_OFF(sid)) & wait_clear_bit) == 0u) {
			done = true;
			break;
		}
		sleep_us(5);
	}
	wr(llcc_bcast_or + LLCC_ACT_CLEAR_OFF(sid), 1u);
	return done;
}

static void
gpu_llcc_set_active_locked(bool on)
{
	uint32_t en = __atomic_load_n(&gpu_llcc_en, __ATOMIC_ACQUIRE);
	if (on) {
		if (!gpu_llcc_ready || en == 0u) {
			return;
		}
		if (gpu_llcc_slice_op(LLCC_GPU_SCID, true)) {
			(void)gpu_llcc_slice_op(LLCC_GPUHTW_SCID, true);
			__atomic_store_n(&gpu_llcc_slices_on, 1u, __ATOMIC_RELEASE);
			Gw(G8_GBIF_SCACHE_CNTL1, dada_gpu_gbif_scache_cntl1_a8xx(LLCC_GPU_SCID));
			Gw(G8_GBIF_SCACHE_CNTL0, dada_gpu_gbif_scache_cntl0_a8xx(LLCC_GPU_SCID));
			__atomic_store_n(&gpu_llcc_active, 1u, __ATOMIC_RELEASE);
			__atomic_add_fetch(&gpu_llcc_activations, 1ull, __ATOMIC_RELAXED);
		}
	} else {
		if (__atomic_load_n(&gpu_llcc_active, __ATOMIC_ACQUIRE) == 0u) {
			return;
		}
		Gw(G8_GBIF_SCACHE_CNTL0, 0u);
		Gw(G8_GBIF_SCACHE_CNTL1, 0u);
		(void)G(G8_GBIF_SCACHE_CNTL0);
		if (__atomic_load_n(&gpu_llcc_slices_on, __ATOMIC_ACQUIRE) != 0u) {
			(void)gpu_llcc_slice_op(LLCC_GPU_SCID, false);
			(void)gpu_llcc_slice_op(LLCC_GPUHTW_SCID, false);
			__atomic_store_n(&gpu_llcc_slices_on, 0u, __ATOMIC_RELEASE);
		}
		__atomic_store_n(&gpu_llcc_active, 0u, __ATOMIC_RELEASE);
	}
}

static bool
gpu_llcc_enable_locked(bool enable)
{
	if (!enable) {
		gpu_llcc_set_active_locked(false);
		__atomic_store_n(&gpu_llcc_en, 0u, __ATOMIC_RELEASE);
		return true;
	}
	if (llcc0 == 0) {
		llcc0 = ml_io_map(LLCC0_PHYS, LLCC_MAP_SIZE);
	}
	if (llcc_bcast_or == 0) {
		llcc_bcast_or = ml_io_map(LLCC_BCAST_OR_PHYS, LLCC_MAP_SIZE);
		llcc_bcast_and = ml_io_map(LLCC_BCAST_AND_PHYS, LLCC_MAP_SIZE);
	}
	if (llcc0 == 0 || llcc_bcast_or == 0 || llcc_bcast_and == 0) {
		say("llcc: MMIO map failed\n");
		return false;
	}
	if (!gpu_llcc_ready) {
		uint32_t hw_info = rd(llcc_bcast_or + LLCC_V6_HW_INFO_OFF);
		uint32_t status0 = rd(llcc0 + LLCC_V6_STATUS0_OFF);
		uint32_t num_banks = 0u;
		bool ok_v6 = dada_gpu_llcc_v6_valid(hw_info, status0, &num_banks);
		say("llcc: SM8750 v6 probe ok=%u info=%08x st0=%08x banks=%u\n",
		    ok_v6 ? 1u : 0u, hw_info, status0, num_banks);
		if (!ok_v6) {
			return false;
		}
		gpu_llcc_ready = true;
	}
	uint32_t st9_pre = rd(llcc_bcast_or + LLCC_STATUS_OFF(LLCC_GPU_SCID));
	uint32_t st11_pre = rd(llcc_bcast_or + LLCC_STATUS_OFF(LLCC_GPUHTW_SCID));
	bool s9_ok = gpu_llcc_slice_op(LLCC_GPU_SCID, true);
	bool s11_ok = gpu_llcc_slice_op(LLCC_GPUHTW_SCID, true);
	if (!s9_ok) {
		say("llcc: slice 9 activate TIMEOUT (pre=%08x now=%08x)\n",
		    st9_pre, rd(llcc_bcast_or + LLCC_STATUS_OFF(LLCC_GPU_SCID)));
		return false;
	}
	Gw(G8_GBIF_SCACHE_CNTL1, dada_gpu_gbif_scache_cntl1_a8xx(LLCC_GPU_SCID));
	Gw(G8_GBIF_SCACHE_CNTL0, dada_gpu_gbif_scache_cntl0_a8xx(LLCC_GPU_SCID));
	uint32_t c0 = G(G8_GBIF_SCACHE_CNTL0);
	uint32_t c1 = G(G8_GBIF_SCACHE_CNTL1);
	__atomic_store_n(&gpu_llcc_en, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&gpu_llcc_slices_on, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&gpu_llcc_active, 1u, __ATOMIC_RELEASE);
	__atomic_add_fetch(&gpu_llcc_activations, 1ull, __ATOMIC_RELAXED);
	say("llcc: ACTIVE s9=%08x->%08x s11=%08x(ok=%u) gbif=%08x/%08x pte=%u\n",
	    st9_pre, rd(llcc_bcast_or + LLCC_STATUS_OFF(LLCC_GPU_SCID)),
	    st11_pre, s11_ok ? 1u : 0u, c0, c1,
	    __atomic_load_n(&gpu_llcc_pte_en, __ATOMIC_RELAXED));
	return true;
}

static void
gpu_llcc_boot_init(void)
{
	gpu_llcc_ready = false;
	__atomic_store_n(&gpu_llcc_active, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&gpu_llcc_slices_on, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&gpu_llcc_pte_en, gpu_llcc_pte_arg != 0u ? 1u : 0u, __ATOMIC_RELEASE);
	if (gpu_llcc_arg == 0u) {
		__atomic_store_n(&gpu_llcc_en, 0u, __ATOMIC_RELEASE);
		say("6: GPU LLCC disabled (dadagpu_llcc=0)\n");
		return;
	}
	(void)gpu_llcc_enable_locked(true);
}

static bool
phase_core_start(void)
{
	const uint8_t *sqe, *aqe;
	uint64_t sqe_size = 0, aqe_size = 0;

	if (!core_powered) {
		return false;
	}
	sqe = image_file("gen80000_sqe.fw", &sqe_size);
	aqe = image_file("gen80000_aqe.fw", &aqe_size);
	if (sqe == NULL || aqe == NULL || sqe_size < 8 || aqe_size < 8) {
		return false;
	}
	if (gpu_log != 0) {
		say("5: the 3D core's memory: ring, SQE (%llu), AQE (%llu), scratch, power-up list\n", sqe_size, aqe_size);
	}
	if (!block_new(&core_space, &core_ring, CORE_RING_ADDRESS, CORE_RING_SIZE, PTE_CORE) ||
	    !block_new(&core_space, &core_sqe, CORE_SQE_ADDRESS, (uint32_t)sqe_size - 4, PTE_CORE | PTE_READ_ONLY) ||
	    !block_new(&core_space, &core_aqe, CORE_AQE_ADDRESS, (uint32_t)aqe_size - 4, PTE_CORE | PTE_READ_ONLY) ||
	    !block_new(&core_space, &core_scratch, CORE_SCRATCH_ADDRESS, CORE_SCRATCH_SIZE, PTE_CORE) ||
	    !block_new(&core_space, &core_pwrup, CORE_PWRUP_ADDRESS, CORE_PWRUP_SIZE, PTE_CORE)) {
		return false;
	}
	core_scratch_nc = block_uncached(&core_scratch);
	memcpy((void *)core_sqe.memory, sqe + 4, sqe_size - 4);         /* adreno_fw_create_bo: past the first word */
	memcpy((void *)core_aqe.memory, aqe + 4, aqe_size - 4);
	to_memory(core_sqe.memory, core_sqe.size);
	to_memory(core_aqe.memory, core_aqe.size);

	say("5: SMMU context 0 for the core's streams 0 and 1\n");
	hold();
	core_space_on = true;
	if (!space_on(&core_space, CORE_MATCH, CORE_STREAM)) {
		return false;
	}
	wr(smmu + SMMU_S2CR(CORE_LPAC_MATCH), core_space.context);
	wr(smmu + SMMU_SMR(CORE_LPAC_MATCH), SMMU_SMR_VALID | CORE_LPAC_STREAM);

	if (gpu_log != 0) {
		say("5: the core's registers (a8xx hw_init)\n");
	}
	hold();
	aperture(PIPE_NONE);
	Gw(G8_GBIF_HALT, 0);
	(void)G(G8_GBIF_HALT);
	Gw(G8_RBBM_GBIF_HALT, 0);
	(void)G(G8_RBBM_GBIF_HALT);
	Gw(G8_RBBM_SECVID_TSB_CNTL, 0);
	Gw64(G8_RBBM_SECVID_TSB_TRUSTED_BASE, 0);
	Gw(G8_RBBM_SECVID_TSB_TRUSTED_SIZE, 0);
	Gw(G8_RBBM_PERFCTR_GPU_BUSY_MASKED, 0xffffffff);
	Gw64(G8_UCHE_CCHE_GC_GMEM_RANGE_MIN, GMEM_RANGE_MIN);
	Gw64(G8_SP_HLSQ_GC_GMEM_RANGE_MIN, GMEM_RANGE_MIN);
	Gw64(G8_UCHE_TRAP_BASE, UCHE_TRAP_BASE);
	Gw64(G8_UCHE_WRITE_THRU_BASE, UCHE_TRAP_BASE);
	Gw64(G8_UCHE_CCHE_TRAP_BASE, UCHE_TRAP_BASE);
	Gw64(G8_UCHE_CCHE_WRITE_THRU_BASE, UCHE_TRAP_BASE);
	Gw(G8_RBBM_PERFCTR_CNTL, 1);
	Gw(G8_RBBM_SLICE_PERFCTR_CNTL, 1);
	Gw(G8_CP_PERFCTR_CP_SEL(0), 1);
	Gw(G8_UCHE_CLIENT_PF, 1u << 7 | 1);
	for (uint32_t pipe = PIPE_NONE; pipe <= PIPE_DDE_BV; pipe++) {
		if (pipe == PIPE_LPAC) {
			continue;
		}
		aperture(pipe);
		for (unsigned i = 0; i < sizeof(nonctxt) / sizeof(nonctxt[0]); i++) {
			if (nonctxt[i].pipes & B(pipe)) {
				Gw(nonctxt[i].reg, nonctxt[i].value);
			}
		}
	}
	aperture(PIPE_NONE);

	Gw(G8_RBBM_INTERFACE_HANG_INT_CNTL, 1u << 30 | 0xcfffff);
	Gw(G8_RBBM_SLICE_INTERFACE_HANG_INT_CNTL, 1u << 30);
	/* a8xx_set_ubwc_config for sm8750 (UBWC 5.0, highest bank bit 16: hbb 3, swizzling on, version tag 4) */
	aperture(PIPE_BV);
	Gw(G8_GRAS_NC_MODE_CNTL, 3u << 5);
	aperture(PIPE_BR);
	Gw(G8_GRAS_NC_MODE_CNTL, 3u << 5);
	Gw(G8_RB_CCU_NC_MODE_CNTL, 3u << 1);
	Gw(G8_RB_CMP_NC_MODE_CNTL, 4u << 15 | 1u << 2 | 1u << 1);
	aperture(PIPE_NONE);
	Gw(G8_SP_NC_MODE_CNTL, 2u << 4 | 3u << 1);
	Gw(G8_TPL1_NC_MODE_CNTL, 3u << 1);
	aperture(PIPE_BR);
	Gw(G8_RB_CONTEXT_SWITCH_GMEM_SAVE_RESTORE_ENABLE, 1);
	for (uint32_t pipe = PIPE_BR; pipe <= PIPE_DDE_BV; pipe++) {
		if (pipe == PIPE_LPAC) {
			continue;
		}
		aperture(pipe);
		/* icache, rb fetch, rb privileged, rptr writeback; BR also the crash dumper's reads and writes */
		Gw(G8_CP_APRIV_CNTL_PIPE, pipe == PIPE_BR ? 0x6f : 0x0f);
	}
	aperture(PIPE_NONE);
	Gw64(G8_CP_SQE_INSTR_BASE, CORE_SQE_ADDRESS);
	Gw64(G8_CP_AQE_INSTR_BASE_0, CORE_AQE_ADDRESS);
	Gw64(G8_CP_RB_BASE, CORE_RING_ADDRESS);
	Gw(G8_CP_RB_CNTL, 12u | 2u << 8);       /* MSM_GPU_RB_CNTL_DEFAULT: 2^12 quad words, blocks of 32 bytes */
	Gw64(G8_CP_RB_RPTR_ADDR, CORE_SCRATCH_ADDRESS);
	Gw64(G8_CP_RB_RPTR_ADDR_BV, CORE_SCRATCH_ADDRESS + 0x40);
	if (gpu_log != 0) {
		say("5: sqe base %08x rb base %08x cntl %08x status %08x\n", G(G8_CP_SQE_INSTR_BASE), G(G8_CP_RB_BASE),
		    G(G8_CP_RB_CNTL), G(G8_RBBM_STATUS));
	}

	if (gpu_hwcg_on) {
		/* Linux upstream a8xx_set_hwcg(gpu, true) for Adreno 830 (0x44050001) */
		Gw(G8_RBBM_CGC_0_PC, 0x00000702);
		Gw(G8_GPU_GMU_AO_GMU_CGC_MODE_CNTL, 0);
		Gw(G8_GPU_GMU_AO_GMU_CGC_DELAY_CNTL, 0x110111);
		Gw(G8_GPU_GMU_AO_GMU_CGC_HYST_CNTL, 0x55555);
		Gw(G8_RBBM_CLOCK_CNTL_GLOBAL, 1);
		Gw(G8_RBBM_CGC_GLOBAL_LOAD_CMD, 1);
		Gw(G8_RBBM_CGC_P2S_TRIG_CMD, 1);
		for (int t = 0; t < 100 && !(G(G8_RBBM_CGC_P2S_STATUS) & 1u); t++) {
			sleep_us(1);
		}
		Gw(G8_RBBM_CLOCK_CNTL_GLOBAL, 0);
		say("5: Adreno 830 HWCG enabled (p2s %08x)\n", G(G8_RBBM_CGC_P2S_STATUS));
	}
	if (gpu_log != 0) {
		say("5: the command processor started\n");
	}
	hold();
	core_runs = true;
	Gw(G8_CP_SQE_CNTL, 1);
	sleep_ms(20);
	if (gpu_log != 0) {
		say("5: alive after it: status %08x int %08x rptr %u\n", G(G8_RBBM_STATUS), G(G8_RBBM_INT_0_STATUS), G(G8_CP_RB_RPTR));
	}
	if (space_faulted(&core_space)) {
		return false;
	}

	/* a8xx_cp_init */
	ring_at = 0;
	ring_command(CP_THREAD_CONTROL, 1);
	ring(1u << 27);                         /* no concurrent binning */
	ring_command(CP_ME_INIT, 7);
	ring(1u << 0 | 1u << 1 | 1u << 3 | 1u << 6 | 1u << 8);
	ring(0x00000003);
	ring(0x20000000);
	ring(0x00000002);
	ring(CORE_PWRUP_ADDRESS);
	ring(0);
	ring(1u << 31);
	if (!ring_run("initialize (CP_ME_INIT)")) {
		return false;
	}
	if (gpu_log != 0) {
		say("5: THE 3D CORE TAKES COMMANDS\n");
	}
	return true;
}

/* ---- phase 6: the zap shader; out of secure mode; a word written on command ----------------------------- */

/*
 * adreno_zap_shader_load -> qcom_mdt_load for the one-file image gen80000_zap.mbn (an ELF of three
 * program headers: the headers themselves, one relocatable segment of 0x3b4 bytes, the hash
 * segment): TrustZone gets the ELF header and the hashes (PAS 13, "init image"), the place (dt:
 * gpu_microcode_region 0x9b09a000, 8K) and the segment there, and is asked to authenticate it.
 * Whatever a kernel before this one left there is given up first, as in redwood_adreno.c.
 */
#define ZAP_MEMORY              0x9b09a000ull
#define ZAP_MEMORY_SIZE         0x2000u
#define PAS_GPU                 13
#define SCM_ONE_VALUE           1
#define SCM_VALUE_AND_BUFFER    (2 | 2 << 6)
#define SCM_THREE_VALUES        3

static bool
zap_load(void)
{
	const uint8_t *image;
	uint64_t size = 0, answer = ~0ull, metadata_phys;
	uint32_t phoff, phnum, header_size = 0, hash_offset = 0, hash_size = 0, seg_offset = 0, seg_size = 0;
	vm_offset_t page = 0;
	volatile uint8_t *memory;
	int32_t r;

	image = image_file("gen80000_zap.mbn", &size);
	if (image == NULL || size < 52 || memcmp(image, "\177ELF\1", 5) != 0) {
		return false;
	}
	memcpy(&phoff, image + 28, 4);
	phnum = image[44] | image[45] << 8;
	for (uint32_t i = 0; i < phnum && phoff + 32 * (i + 1) <= size; i++) {
		uint32_t ph[8];

		memcpy(ph, image + phoff + 32 * i, sizeof(ph));      /* type offset vaddr paddr filesz memsz flags align */
		if (i == 0) {
			header_size = ph[4];
		} else if ((ph[6] & (7u << 24)) == (2u << 24)) {
			hash_offset = ph[1];
			hash_size = ph[4];
		} else if (ph[0] == 1 && ph[5] != 0) {
			seg_offset = ph[1];
			seg_size = ph[4];
		}
	}
	if (gpu_log != 0) {
		say("6: zap: header %#x, hashes %#x at %#x, segment %#x at %#x\n", header_size, hash_size, hash_offset, seg_size,
		    seg_offset);
	}
	if (header_size == 0 || hash_size == 0 || seg_size == 0 || header_size + hash_size > PAGE_SIZE ||
	    seg_size > ZAP_MEMORY_SIZE || hash_offset + hash_size > size || seg_offset + seg_size > size) {
		return false;
	}
	if (kmem_alloc(kernel_map, &page, PAGE_SIZE, KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
		return false;
	}
	memcpy((void *)page, image, header_size);
	memcpy((void *)(page + header_size), image + hash_offset, hash_size);
	to_memory(page, PAGE_SIZE);
	metadata_phys = kvtophys(page);

	if (gpu_log != 0) {
		say("6: TrustZone: give up an earlier zap shader\n");
	}
	hold();
	r = scm(SCM_64 | SCM_SIP | SCM_CALL(2, 6), SCM_ONE_VALUE, PAS_GPU, 0, 0, &answer);
	if (gpu_log != 0) {
		say("6: shutdown: %d (%#llx)\n", r, answer);
		say("6: TrustZone: the zap shader's signature\n");
	}
	hold();
	r = scm(SCM_64 | SCM_SIP | SCM_CALL(2, 1), SCM_VALUE_AND_BUFFER, PAS_GPU, metadata_phys, 0, &answer);
	if (gpu_log != 0 || r != 0 || answer != 0) {
		say("6: init image: %d (%#llx)\n", r, answer);
	}
	if (r != 0 || answer != 0) {
		return false;
	}
	r = scm(SCM_64 | SCM_SIP | SCM_CALL(2, 2), SCM_THREE_VALUES, PAS_GPU, ZAP_MEMORY, 0x1000, &answer);
	if (gpu_log != 0 || r != 0 || answer != 0) {
		say("6: mem setup: %d (%#llx)\n", r, answer);
	}
	if (r != 0 || answer != 0) {
		return false;
	}
	memory = (volatile uint8_t *)ml_io_map_wcomb(ZAP_MEMORY, ZAP_MEMORY_SIZE);
	for (uint32_t i = 0; i < 0x1000; i++) {
		memory[i] = i < seg_size ? image[seg_offset + i] : 0;
	}
	__asm__ volatile ("dsb sy");
	if (gpu_log != 0) {
		say("6: TrustZone: authenticate and run it\n");
	}
	hold();
	r = scm(SCM_64 | SCM_SIP | SCM_CALL(2, 5), SCM_ONE_VALUE, PAS_GPU, 0, 0, &answer);
	if (gpu_log != 0 || r != 0 || answer != 0) {
		say("6: auth and reset: %d (%#llx)\n", r, answer);
	}
	if (r != 0 || answer != 0) {
		return false;
	}
	zap_loaded = true;
	if (gpu_log != 0) {
		say("6: TRUSTZONE RUNS THE ZAP SHADER\n");
	}
	return true;
}

static bool
phase_core_commands(void)
{
	volatile uint32_t *test = (volatile uint32_t *)(core_scratch.memory + 0x1000);

	if (!core_runs || !zap_load()) {
		return false;
	}
	ring_command(CP_SET_SECURE_MODE, 1);
	ring(0);
	if (!ring_run("leave secure mode")) {
		return false;
	}
	aperture(PIPE_BR);
	Gw(G8_RB_GC_GMEM_PROTECT, GMEM_PROTECT);
	aperture(PIPE_NONE);

	*test = 0;
	to_memory(core_scratch.memory + 0x1000, 64);
	ring_command(CP_MEM_WRITE, 3);
	ring(CORE_SCRATCH_ADDRESS + 0x1000);
	ring(0);
	ring(0x600dc0de);
	ring_command(CP_WAIT_FOR_IDLE, 0);
	if (!ring_run("write a word to memory")) {
		return false;
	}
	to_memory(core_scratch.memory + 0x1000, 64);
	say("6: the word reads %08x: %s\n", *test, *test == 0x600dc0de ? "THE 3D CORE WRITES OUR MEMORY ON COMMAND" :
	    "not what it was told");
	if (*test != 0x600dc0de) {
		return false;
	}

	/* Wave-54: Bidirectional hardware IO-coherency self-test on three distinct 64B cache lines.
	 * Maps one ordinary cached (WB-RWA Inner Shareable) page into SMMU with PTE_CORE_COHERENT
	 * (MAIR0[1]=0xff WB-RWA | SH=3 Inner Shareable):
	 *   - Line 0 (+0x00): DRAM holds 0x11111111; CPU writes 0xA55A1234 WITHOUT dc cvac -> GPU CP_MEM_TO_MEM copies to Line 1.
	 *   - Line 1 (+0x40): Pre-warmed in CPU L1 as 0x22222222; CPU reads WITHOUT dc ivac -> must observe 0xA55A1234 (proves CPU->GPU & GPU->CPU snoop).
	 *   - Line 2 (+0x80): Pre-warmed in CPU L1 as 0x33333333; GPU CP_MEM_WRITE writes 0xC0DE7E57; CPU reads WITHOUT dc ivac -> must observe 0xC0DE7E57.
	 * Only if BOTH directions pass with zero SMMU fault is MSM_BO_CACHED_COHERENT advertised to userspace. */
	gpu_iocoher_ok = false;
	if (gpu_iocoher_arg != 0) {
		bool mapped_ok = true;
		if (core_iocoher.memory == 0) {
			mapped_ok = block_new(&core_space, &core_iocoher, CORE_IOCOHER_ADDRESS, CORE_IOCOHER_SIZE, PTE_CORE_COHERENT);
		} else {
			mapped_ok = space_map(&core_space, CORE_IOCOHER_ADDRESS, kvtophys(core_iocoher.memory), PTE_CORE_COHERENT);
		}
		if (mapped_ok) {
			uint32_t context = smmu_context(&core_space);
			space_commit(&core_space);
			wr(smmu + context + SMMU_CB_TLBIASID, core_space.context);
			wr(smmu + context + SMMU_CB_TLBSYNC, 1);
			for (int i = 0; i < 1000 && (rd(smmu + context + SMMU_CB_TLBSTATUS) & 1); i++) {
			}

			volatile uint32_t *w = (volatile uint32_t *)core_iocoher.memory;
			const uint32_t kC2gExp = 0xa55a1234u;
			const uint32_t kG2cExp = 0xc0de7e57u;

			/* Seed stale sentinels into DRAM so any missing hardware snoop reads stale DRAM/cache values. */
			w[0] = 0x11111111u;
			w[16] = 0x22222222u;
			w[32] = 0x33333333u;
			to_memory(core_iocoher.memory, 256);

			/* Warm lines 1 & 2 into CPU L1 D-cache, then dirty line 0 in CPU L1 ONLY (no dc cvac/civac). */
			uint32_t warm1 = w[16];
			uint32_t warm2 = w[32];
			(void)warm1;
			(void)warm2;
			w[0] = kC2gExp;
			__asm__ volatile ("dmb ish" ::: "memory");

			ring_command(CP_MEM_TO_MEM, 5);
			ring(0);
			ring(CORE_IOCOHER_ADDRESS + 0x40u);
			ring(0);
			ring(CORE_IOCOHER_ADDRESS + 0x00u);
			ring(0);
			ring_command(CP_MEM_WRITE, 3);
			ring(CORE_IOCOHER_ADDRESS + 0x80u);
			ring(0);
			ring(kG2cExp);
			ring_command(CP_WAIT_FOR_IDLE, 0);

			bool ran = ring_run("verify hardware IO-coherency");
			__asm__ volatile ("dmb ish" ::: "memory");
			uint32_t c2g_got = w[16];
			uint32_t g2c_got = w[32];
			bool faulted = !ran || space_faulted(&core_space);
			gpu_iocoher_ok = dada_gpu_iocoher_verify_words_w54(c2g_got, kC2gExp, g2c_got, kG2cExp, faulted);
			say("6: hardware IO-coherency self-test: %s (c2g=%08x/%08x g2c=%08x/%08x fault=%u)\n",
			    gpu_iocoher_ok ? "PASS (cached-coherent enabled)" : "FAIL (WC fallback)",
			    c2g_got, kC2gExp, g2c_got, kG2cExp, faulted ? 1u : 0u);
		} else {
			say("6: hardware IO-coherency self-test: SKIP (map failed, WC fallback)\n");
		}
	}
	gpu_llcc_boot_init();
	return true;
}

/* ---- the GPU kept on, for the system to draw with ------------------------------------------------------ */

/*
 * boot-arg dadagpu_keep=1 (with dadagpu=6): the phases' work is not undone. The 3D core stays
 * powered (the OOB request of phase 4 is never taken back) and the service RedwoodGPU
 * (iokit/Kernel/RedwoodGPU.cpp) hands it to programs through the interface of Linux's msm driver,
 * as it does the redwood's Adreno: redwood_adreno.c's redwood_gpu_* functions come here when
 * hakios_dada_gpu_ready() says so. One address space for every client (context 0), addresses
 * handed out from DADA_ADDRESSES_START by a first-fit list, as redwood_adreno.c explains at length.
 */
#define DADA_ADDRESSES_START    0x20000000ull
#define DADA_ADDRESSES_SIZE     0x3e0000000ull   /* 15.5 GB: 3.5 GB ran out with every poster up (g2k14, "no addresses left", the wallpaper black); the render server's growth that froze g2k2 and g2k3 with 16 GB is gone (g2k9 on: stable) */
#define DADA_GRANULE            0x10000ull
#define FENCE_AT                0x100           /* in the scratch block: the ring's fence */
#define BV_FENCE_AT             0x108           /* ... and the BV pipe's */
#define TIMES_AT                0x400           /* ... when each of the last TIMES submissions began and ended */
#define TIMES                   64
#define CP_REG_TO_MEM           0x3e
#define CP_INDIRECT_BUFFER      0x3f
#define CP_EVENT_WRITE7         0x46
#define CP_SET_MARKER           0x65
#define CP_WAIT_TIMESTAMP       0x14
#define CCU_INVALIDATE_DEPTH    0x18
#define CCU_INVALIDATE_COLOR    0x19
#define CACHE_CLEAN             0x31
#define THREAD_BR               1
#define THREAD_BV               2
#define THREAD_BOTH             3
#define SYNC_THREADS            (1u << 31)

extern void RedwoodGPUStart(void);

static bool kept;
static uint32_t fence;                  /* the number of the last submission */

/*
 * Boot-arg dadagpu_preempt=1 (or 2, below): two rings and hardware preemption between them, as Linux's a8xx_preempt.c
 * (March 2026, for the A840; the A830's catalog entry carries ADRENO_QUIRK_PREEMPTION too). With one ring, the
 * wallpaper's 40-55 ms submissions and the widgets' sat in front of backboardd's frames, and the frames stuttered.
 * Ring 0 is backboardd's (RedwoodGPU.cpp says which, through dada_gpu_next_ring()), ring 1 everybody else's; when
 * ring 0 is given work while the core is on ring 1, the core is told to switch (CP_CONTEXT_SWITCH_CNTL), and once
 * ring 0 has nothing left it is switched back. Linux learns that a switch is over from the CP_SW interrupt and that a
 * ring has emptied from CACHE_FLUSH_TS; there are no interrupts here, so a thread of ours looks (preempt_poll()).
 *
 * A submission's number (a "ticket", what RedwoodGPU hands programs as the fence) stays one increasing 32-bit count
 * over both rings, and its lowest bit is its ring: ring 0's are even, ring 1's odd, so a ticket says by itself which
 * ring's fence word answers for it, and each ring's fence word -- written with the ticket -- only ever grows. Two
 * tickets of different rings say nothing about each other's order of completion: whoever waits for "everything"
 * waits for each ring's last (dada_gpu_last_on()).
 *
 * With 0 (the default) none of this is touched: one ring, the same packets as before.
 */
#define RPTR_AT(r)              (0x80u * (r))           /* in the scratch block: ring r's rptr shadow, +0x40 the BV's */
#define RING_FENCE_AT(r)        (FENCE_AT + 0x10u * (r)) /* ... its fence (ring 0's is FENCE_AT), +8 the BV pipe's */
#define RING_TIMES_AT(r)        (TIMES_AT + 0x400u * (r)) /* ... its TIMES start and end stamps */
/* (default 1 since 29 October: g2k44/g2k45/g2k46 ran with it, no fault, smoother by the user; dadagpu_preempt=0: one ring) */
static TUNABLE(uint32_t, gpu_preempt_arg, "dadagpu_preempt", 1);
static bool preempt_on;                 /* two rings in use: everything below is gated on it */
static bool preempt_halted;             /* the GPU is being given back: the poll thread leaves the core alone */
static uint32_t last_ticket[RINGS];     /* each ring's last submission (Linux: a6xx_gpu->last_seqno[]) */
static uint32_t submit_ring;            /* the ring of the next dada_gpu_submit(); back to 0 after each */
static struct gpu_block *const ring_blocks[RINGS] = { &core_ring, &core_ring1 };
static uint32_t *const ring_ats[RINGS] = { &ring_at, &ring1_at };
static uint32_t timed, timed_count, timed_by[7];
static uint64_t timed_ticks;
static uint64_t busy_ticks;             /* all the core has worked, never reset (the governor's) */
static struct {
	uint64_t start, size;
} va_free[1024];
static unsigned va_free_count, va_holes_most;
static uint64_t va_used, va_lost;
static uint32_t va_live, va_refused;

bool
hakios_dada_gpu_ready(void)
{
	return kept;
}

static void
ring_register(uint32_t reg, uint32_t value)
{
	ring(4u << 28 | 1 | odd_parity(1) << 7 | reg << 8 | odd_parity(reg) << 27);
	ring(value);
}

static void
ring_thread(uint32_t what)
{
	ring_command(CP_THREAD_CONTROL, 1);
	ring(what);
}

bool dada_gpu_iocoher_ready(void);
bool
dada_gpu_iocoher_ready(void)
{
	return kept && gpu_iocoher_arg != 0 && gpu_iocoher_ok;
}

bool
dada_gpu_parameter(uint32_t which, uint64_t *value)
{
	switch (which) {
	case 0x01:                              /* GPU_ID: none, the chip id says it */
	case 0x06:                              /* GMEM_BASE */
	case 0x08:                              /* PP_PGTABLE */
	case 0x09:                              /* FAULTS */
	case 0x0a:                              /* SUSPENDS */
	case 0x11:                              /* RAYTRACING: not offered yet */
	case 0x15:                              /* HAS_PRR */
	case 0x17:                              /* AQE: not used */
		*value = 0;
		return true;
	case 0x18:                              /* Wave-54 DADA_CACHED_COHERENT: verified hardware IO-coherency */
		*value = dada_gpu_iocoher_ready() ? 1ull : 0ull;
		return true;
	case 0x02:                              /* GMEM_SIZE: 12 MB over the three slices */
		*value = 12 * 1024 * 1024;
		return true;
	case 0x03:                              /* CHIP_ID */
		*value = 0x44050001;
		return true;
	case 0x04:                              /* MAX_FREQ */
		*value = gpu_speeds[GPU_SPEEDS - 1].hz;
		return true;
	case 0x05:                              /* TIMESTAMP */
		*value = mach_absolute_time();
		return true;
	case 0x07:                              /* PRIORITIES */
		*value = 1;
		return true;
	case 0x10:                              /* HIGHEST_BANK_BIT (ubwc_config.c: sm8750, UBWC 5.0) */
		*value = 16;
		return true;
	case 0x12:                              /* UBWC_SWIZZLE: levels 2 and 3 */
		*value = 6;
		return true;
	case 0x13:                              /* MACROTILE_MODE */
		*value = 1;
		return true;
	case 0x14:                              /* UCHE_TRAP_BASE */
		*value = UCHE_TRAP_BASE;
		return true;
	default:
		return false;
	}
}

static uint64_t
va_span(uint64_t size)
{
	return (size + (DADA_GRANULE - 1)) & ~(DADA_GRANULE - 1);
}

uint64_t
dada_gpu_address(uint64_t size)
{
	size = va_span(size);
	for (unsigned i = 0; i < va_free_count; i++) {
		if (va_free[i].size >= size) {
			uint64_t address = va_free[i].start;

			va_free[i].start += size;
			va_free[i].size -= size;
			if (va_free[i].size == 0) {
				memmove(&va_free[i], &va_free[i + 1], (--va_free_count - i) * sizeof(va_free[0]));
			}
			va_used += size;
			va_live++;
			return address;
		}
	}
	va_refused++;
	return 0;
}

void
dada_gpu_address_free(uint64_t address, uint64_t size)
{
	unsigned at;

	size = va_span(size);
	va_used -= size;
	va_live--;
	for (at = 0; at < va_free_count && va_free[at].start < address; at++) {
	}
	if (at > 0 && va_free[at - 1].start + va_free[at - 1].size == address) {
		va_free[at - 1].size += size;
		if (at < va_free_count && address + size == va_free[at].start) {
			va_free[at - 1].size += va_free[at].size;
			memmove(&va_free[at], &va_free[at + 1], (--va_free_count - at) * sizeof(va_free[0]));
		}
	} else if (at < va_free_count && address + size == va_free[at].start) {
		va_free[at].start = address;
		va_free[at].size += size;
	} else if (va_free_count < sizeof(va_free) / sizeof(va_free[0])) {
		memmove(&va_free[at + 1], &va_free[at], (va_free_count++ - at) * sizeof(va_free[0]));
		va_free[at].start = address;
		va_free[at].size = size;
	} else {
		va_lost += size;
	}
	if (va_free_count > va_holes_most) {
		va_holes_most = va_free_count;
	}
}

void
dada_gpu_space(uint64_t *used, uint32_t *live, uint64_t *largest, unsigned *holes, unsigned *most, uint64_t *lost,
    uint32_t *refused)
{
	*largest = 0;
	for (unsigned i = 0; i < va_free_count; i++) {
		if (va_free[i].size > *largest) {
			*largest = va_free[i].size;
		}
	}
	*used = va_used;
	*live = va_live;
	*holes = va_free_count;
	*most = va_holes_most;
	*lost = va_lost;
	*refused = va_refused;
}

bool dada_gpu_map_ex(uint64_t address, uint64_t phys, bool read_only, bool coherent);
bool
dada_gpu_map_ex(uint64_t address, uint64_t phys, bool read_only, bool coherent)
{
	bool llcc_pte = __atomic_load_n(&gpu_llcc_pte_en, __ATOMIC_ACQUIRE) != 0u;
	bool llcc_ok = gpu_llcc_ready && __atomic_load_n(&gpu_llcc_en, __ATOMIC_ACQUIRE) != 0u;
	return space_map(&core_space, address, phys,
	    dada_gpu_pte_for_attrs_v81(read_only, coherent, dada_gpu_iocoher_ready(), llcc_pte, llcc_ok));
}

bool
dada_gpu_map(uint64_t address, uint64_t phys, bool read_only)
{
	return dada_gpu_map_ex(address, phys, read_only, false);
}

/* Batch-map a contiguous physical span [phys, phys+size) at [address, address+size): 1 L3 lookup per 2 MiB. */
bool dada_gpu_map_range_ex(uint64_t address, uint64_t phys, uint64_t size, bool read_only, bool coherent);
bool
dada_gpu_map_range_ex(uint64_t address, uint64_t phys, uint64_t size, bool read_only, bool coherent)
{
	if (size == 0 || ((address | phys | size) & 4095ull) != 0) {
		return false;
	}
	bool llcc_pte = __atomic_load_n(&gpu_llcc_pte_en, __ATOMIC_ACQUIRE) != 0u;
	bool llcc_ok = gpu_llcc_ready && __atomic_load_n(&gpu_llcc_en, __ATOMIC_ACQUIRE) != 0u;
	uint64_t attr = dada_gpu_pte_for_attrs_v81(read_only, coherent, dada_gpu_iocoher_ready(),
	    llcc_pte, llcc_ok) | PTE_PAGE;
	uint64_t off = 0;

	while (off < size) {
		uint64_t cur_va = address + off;
		uint32_t idx = (uint32_t)((cur_va >> 12) & 0x1ffu);
		uint32_t run = 512u - idx;
		uint64_t rem_pages = (size - off) >> 12;

		if ((uint64_t)run > rem_pages) {
			run = (uint32_t)rem_pages;
		}
		uint32_t at = 0;
		uint64_t *level3 = space_leaf(&core_space, cur_va, true, &at);
		if (level3 == NULL) {
			return false;
		}
		uint64_t cur_pa = phys + off;
		for (uint32_t k = 0; k < run; k++) {
			level3[idx + k] = (cur_pa + ((uint64_t)k << 12)) | attr;
		}
		space_dirty(&core_space, at);
		off += (uint64_t)run << 12;
	}
	return true;
}

bool dada_gpu_map_range(uint64_t address, uint64_t phys, uint64_t size, bool read_only);
bool
dada_gpu_map_range(uint64_t address, uint64_t phys, uint64_t size, bool read_only)
{
	return dada_gpu_map_range_ex(address, phys, size, read_only, false);
}

void
dada_gpu_mapped(void)
{
	space_commit(&core_space);
}

/* Clear PTEs for [address, address+size) without flushing SMMU TLB yet (pair with dada_gpu_tlb_flush). */
void dada_gpu_unmap_deferred(uint64_t address, uint64_t size);
void
dada_gpu_unmap_deferred(uint64_t address, uint64_t size)
{
	uint64_t off = 0;

	while (off < size) {
		uint64_t cur_va = address + off;
		uint32_t idx = (uint32_t)((cur_va >> 12) & 0x1ffu);
		uint32_t run = 512u - idx;
		uint64_t rem_pages = (size - off + 4095ull) >> 12;

		if ((uint64_t)run > rem_pages) {
			run = (uint32_t)rem_pages;
		}
		uint32_t at = 0;
		uint64_t *level3 = space_leaf(&core_space, cur_va, false, &at);
		if (level3 != NULL) {
			for (uint32_t k = 0; k < run; k++) {
				level3[idx + k] = 0;
			}
			space_dirty(&core_space, at);
		}
		off += (uint64_t)run << 12;
	}
}

void dada_gpu_tlb_flush(void);
void
dada_gpu_tlb_flush(void)
{
	uint32_t context = smmu_context(&core_space);

	space_commit(&core_space);
	wr(smmu + context + SMMU_CB_TLBIASID, core_space.context);
	wr(smmu + context + SMMU_CB_TLBSYNC, 1);
	for (int i = 0; i < 1000 && (rd(smmu + context + SMMU_CB_TLBSTATUS) & 1); i++) {
	}
}

void
dada_gpu_unmap(uint64_t address, uint64_t size)
{
	dada_gpu_unmap_deferred(address, size);
	dada_gpu_tlb_flush();
}

void dada_gpu_to_memory_range(void *start, uint64_t size);
void
dada_gpu_to_memory_range(void *start, uint64_t size)
{
	to_memory_range((vm_offset_t)start, size);
}

void
dada_gpu_to_memory(void *start, uint64_t size)
{
	to_memory((vm_offset_t)start, size);
}

static inline uint32_t
scratch_read32(uint32_t at)
{
	if (core_scratch_nc != 0) {
		__asm__ volatile ("dmb ld" ::: "memory");
		return *(volatile uint32_t *)(core_scratch_nc + at);
	}
	volatile uint32_t *word = (volatile uint32_t *)(core_scratch.memory + at);
	to_memory((vm_offset_t)word, 4);
	return *word;
}

bool
dada_gpu_done(uint32_t which)
{
	uint32_t at = FENCE_AT;

	if (preempt_on) {
		/* the ticket's own ring's fence (its lowest bit); 0 names no submission and is done */
		if (which == 0) {
			return true;
		}
		at = RING_FENCE_AT(which & 1);
	}
	return (int32_t)(scratch_read32(at) - which) >= 0;
}

uint32_t
dada_gpu_last(void)
{
	return fence;
}

/*
 * With two rings, the last submission says nothing about the other ring's: who waits for all the GPU was given
 * (RedwoodGPU.cpp's clientClose, a CPU_PREP of no buffer) waits for both of these. With one ring, ring 0's is the last.
 */
uint32_t dada_gpu_last_on(uint32_t ring);
uint32_t
dada_gpu_last_on(uint32_t ring)
{
	if (!preempt_on) {
		return ring == 0 ? fence : 0;
	}
	return last_ticket[ring & 1];
}

uint32_t dada_gpu_completed_on(uint32_t ring);
uint32_t
dada_gpu_completed_on(uint32_t ring)
{
	if (!preempt_on) {
		return scratch_read32(FENCE_AT);
	}
	return scratch_read32(RING_FENCE_AT(ring & 1u));
}

/* whether there are two rings (boot-arg dadagpu_preempt, and it came up) */
bool dada_gpu_rings(void);
bool
dada_gpu_rings(void)
{
	return preempt_on;
}

/* the ring the next dada_gpu_submit() goes to: 0 backboardd's, 1 everybody else's (RedwoodGPU.cpp, under its lock) */
void dada_gpu_next_ring(uint32_t ring);
void
dada_gpu_next_ring(uint32_t ring)
{
	submit_ring = ring & 1;
}

/* the core writes down the always-on counter (19.2 MHz) at one end of a submission */
static void
ring_time(uint32_t which, uint32_t end)
{
	ring_command(CP_REG_TO_MEM, 3);
	ring(G8_CP_ALWAYS_ON_COUNTER | 2u << 18 | 1u << 30);   /* two words, a 64-bit register */
	ring(CORE_SCRATCH_ADDRESS + TIMES_AT + 16 * (which % TIMES) + 8 * end);
	ring(0);
}

/*
 * Whose submissions the core worked on: the submitting process of each fence's slot, and each process's ticks since the last report
 * (dada_gpu_worked_by: the render server's own GPU time a frame, which the totals mix with the posters' and widgets', g2k30).
 */
extern int proc_selfpid(void);
static int32_t times_pid[TIMES];
/*
 * With two rings each has its own TIMES slots (RING_TIMES_AT), by its own count of submissions, and remembers which
 * ticket and process each slot is: a ring's tickets are not consecutive. A ring 1 submission that was preempted is
 * timed from its start to its end, ring 0's work in between included.
 */
static uint32_t ring_count[RINGS], ring_timed[RINGS], slot_ticket[RINGS][TIMES];
static int32_t slot_pid[RINGS][TIMES];
static uint64_t slot_preempt_gen[RINGS][TIMES];
static uint64_t slot_r0_ticks[RINGS][TIMES];
static uint64_t gpu_r0_ticks;
static uint64_t gpu_total_submits[RINGS], gpu_total_preempts, gpu_preempt_wakes;

static inline bool
gpu_panel_is_dark(void)
{
	extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
	return hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
}

/* Pure-integer submission duration filter & active-floor classifier (host-testable, FP_ARITH=0):
 * - Rejects >2000 ms (38,400,000 ticks @ 19.2 MHz; raised from 500 ms in v77 so 500..1500 ms heavy
 *   compute passes like Fluid Simulation keep full busy_us / DDR 0x3fff / 1100 MHz DVFS while still
 *   rejecting multi-second corrupted/cross-slumber spans).
 * - Filters preempted Ring-1 wall-time spans (which include Ring-0 foreground work in between) from double-counting
 *   busy_ticks and falsely spiking active floor to 607/734 MHz while preserving 100% Ring-0 120 Hz/3D responsiveness.
 * - Suppresses active-floor stamping during dark screen so wakeups never inherit stale high-frequency spikes.
 * Returns active-floor tier: 0 = none, 1 = mid (>=1.5 ms), 2 = heavy (>=3.0 ms). */
static inline uint32_t
dada_gpu_classify_submit_ticks(uint64_t ticks, uint32_t ring_idx, bool preempted, bool panel_dark,
    uint64_t *busy_ticks_out)
{
	if (ticks == 0ull || ticks > 38400000ull) {
		if (busy_ticks_out != NULL) {
			*busy_ticks_out = 0ull;
		}
		return 0u;
	}
	if (ring_idx != 0u && preempted) {
		if (busy_ticks_out != NULL) {
			*busy_ticks_out = 0ull;
		}
		return 0u;
	}
	if (busy_ticks_out != NULL) {
		*busy_ticks_out = ticks;
	}
	if (panel_dark) {
		return 0u;
	}
	if (ticks >= 57600ull) {
		return 2u;
	}
	if (ticks >= 28800ull) {
		return 1u;
	}
	return 0u;
}

/* Pure-integer net-work classifier for preempted Ring-1 submissions (v68, host-testable, FP_ARITH=0):
 * - Subtracts the exact Ring-0 ticks completed during the Ring-1 submission's lifetime (`r0_delta_ticks`),
 *   recovering genuine Ring-1 GPU busy_ticks without double-counting Ring-0 work or falsely spiking on
 *   short Ring-1 submits queued behind a heavy Ring-0 frame.
 * - Eliminates the periodic 1100 -> 614/342 MHz DVFS sawtooth under 120 Hz Ring-0 preemption (e.g.
 *   Stereo Matching / 3D / foreground compute) while keeping dark-screen floor_tier == 0 (0 standby tax). */
static inline uint32_t
dada_gpu_r1_preempt_net_ticks(uint64_t wall_ticks, uint64_t r0_delta_ticks, uint32_t ring_idx,
    bool preempted, bool panel_dark, uint64_t *busy_ticks_out)
{
	if (busy_ticks_out != NULL) {
		*busy_ticks_out = 0ull;
	}
	if (ring_idx == 0u || !preempted || wall_ticks == 0ull || wall_ticks > 38400000ull) {
		return 0u;
	}
	uint64_t net = (wall_ticks > r0_delta_ticks) ? (wall_ticks - r0_delta_ticks) : 0ull;
	if (busy_ticks_out != NULL) {
		*busy_ticks_out = net;
	}
	if (panel_dark || net == 0ull) {
		return 0u;
	}
	if (net >= 288000ull) {
		return 3u;
	}
	if (net >= 57600ull) {
		return 2u;
	}
	if (net >= 28800ull) {
		return 1u;
	}
	return 0u;
}

/* Pure-integer in-flight GPU submission elapsed-ticks helper (v68, host-testable, FP_ARITH=0):
 * - Eliminates 20 ms governor blindness during long (>=20 ms) single GPU submissions where t0
 *   has been stamped by CP_REG_TO_MEM but t1/fence has not retired yet.
 * - Subtracts any Ring-0 work completed since submission (`r0_delta_ticks`) on Ring-1 so
 *   preempted in-flight spans never double-count Ring-0 work, and caps spans at <=500 ms. */
static inline uint64_t
dada_gpu_inflight_ticks(uint64_t t0, uint64_t t1, uint64_t hw_now, uint32_t ring_idx,
    uint64_t r0_delta_ticks)
{
	if (t0 == 0ull || t1 != 0ull || hw_now <= t0) {
		return 0ull;
	}
	uint64_t dt = hw_now - t0;
	if (dt > 38400000ull) {
		return 0ull;
	}
	if (ring_idx != 0u) {
		return (dt > r0_delta_ticks) ? (dt - r0_delta_ticks) : 0ull;
	}
	return dt;
}

static inline uint64_t
gpu_read_always_on_64(void)
{
	uint32_t hi1 = G(G8_GMU_ALWAYS_ON_COUNTER_H);
	uint32_t lo = G(G8_GMU_ALWAYS_ON_COUNTER_L);
	uint32_t hi2 = G(G8_GMU_ALWAYS_ON_COUNTER_H);

	if (hi1 != hi2) {
		lo = G(G8_GMU_ALWAYS_ON_COUNTER_L);
		hi1 = hi2;
	}
	return ((uint64_t)hi1 << 32) | (uint64_t)lo;
}

/* Pure-integer heavy Ring-1 preempted compute floor helper (host-testable, FP_ARITH=0):
 * - Keeps busy_ticks == 0 (never double-counts Ring-0 work in between) and returns 0 during dark
 *   screen, short Ring-1 spans (< 20 ms = 384,000 ticks @ 19.2 MHz, i.e., <= 2.4 VSync frames), or
 *   > 500 ms (9,600,000 ticks) corrupted/cross-slumber spans.
 * - Unblocks genuine sustained foreground Ring-1 compute bursts (e.g. ImageIO HDR GainMap / CoreImage
 *   >= 20 ms mid / >= 40 ms heavy) from staying trapped at 342 MHz when preempted by 120 Hz Ring-0. */
static inline uint32_t
dada_gpu_r1_preempt_floor_tier(uint64_t ticks, uint32_t ring_idx, bool preempted, bool panel_dark)
{
	if (panel_dark || ring_idx == 0u || !preempted) {
		return 0u;
	}
	if (ticks < 384000ull || ticks > 38400000ull) {
		return 0u;
	}
	if (ticks >= 768000ull) {
		return 2u;
	}
	return 1u;
}

/* Pure-integer bright-screen heavy compute/render burst floor helper (host-testable, FP_ARITH=0):
 * - Normal 120 Hz UI frames (0.5..3.5 ms) and SpringBoard blurs (3..8 ms) stay below 15 ms and NEVER
 *   trigger this tier (zero everyday UI power tax).
 * - Genuine long synchronous bright-screen bursts (>= 15 ms = 288,000 ticks @ 19.2 MHz, <= 500 ms
 *   spike guard, e.g. ImageIO HDR GainMap convert_gainmap 30..70 ms) unlock full top OPP (1100 MHz /
 *   bus 11, thermal-gated < 81.0 C) instead of stalling at 734 MHz because CPU/GPU alternation holds
 *   EMA busy around 30%. Dark screen ALWAYS returns 0 (zero standby impact). */
static inline uint32_t
dada_gpu_compute_burst_floor_tier(uint64_t ticks, bool panel_dark)
{
	if (panel_dark || ticks < 288000ull || ticks > 38400000ull) {
		return 0u;
	}
	return 3u;
}

/* Pure-integer mid-flight Ring-1 burst detector (host-testable, FP_ARITH=0):
 * escalates the very first heavy bright-screen Ring-1 compute submission to top OPP after >= 12 ms
 * in-flight (<= 500 ms cap) rather than waiting for a 60..105 ms low-clock Pass #1 to finish first. */
static inline bool
dada_gpu_r1_inflight_burst_active(uint64_t now_ns, uint64_t r1_since_ns, bool panel_dark)
{
	if (panel_dark || r1_since_ns == 0ull || now_ns < r1_since_ns) {
		return false;
	}
	uint64_t elapsed = now_ns - r1_since_ns;
	return elapsed >= 12000000ull && elapsed <= 2000000000ull;
}

/* Pure-integer hardware-gated Ring-1 in-flight burst detector (v71, host-testable, FP_ARITH=0):
 * requires Ring-1 to actually have an unretired submission executing on the hardware (r1_hw_busy).
 * Fixes the power/thermal bug where continuous lightweight 0.46 ms Ring-1 video/UI frames (Bilibili/
 * WeChat/Safari) left a stale gpu_r1_active_since_ns across preempt_thread's 50 ms timer wakes,
 * permanently pinning Adreno 830 at 1100 MHz / bus 11 (18.6 GB/s) at 6% GPU load. */
static inline bool
dada_gpu_r1_inflight_burst_active_v71(uint64_t now_ns, uint64_t r1_since_ns, bool r1_hw_busy,
    bool panel_dark)
{
	if (!r1_hw_busy) {
		return false;
	}
	return dada_gpu_r1_inflight_burst_active(now_ns, r1_since_ns, panel_dark);
}

/* Pure-integer cold Ring-1 burst wake & preempt_thread watch helpers (w23e, host-testable, FP_ARITH=0):
 *   - Wakes preempt_poller once when a cold Ring-1 submission arms gpu_r1_active_since_ns while cur_sp < top
 *     (rate-limited by coalesce_ns; dark screen & Ring-0 UI always return false -> 0 idle power tax).
 *   - Caps preempt_thread idle sleep to 12 ms ONLY while Ring-1 is actively running at cur_sp < top so a
 *     genuine >= 12 ms compute pass (e.g. ImageIO HDR GainMap) jumps from 342 -> 1100 MHz mid-flight,
 *     while < 12 ms light Ring-1 draws finish cleanly at 342 MHz without spurious OPP spikes. */
#define DADA_GPU_R1_BURST_MS_W23E       12u     /* matches dada_gpu_r1_inflight_burst_active 12 ms threshold */

static inline bool
dada_gpu_r1_cold_wake_needed_w23e(uint32_t ring_idx, bool panel_dark, bool r1_armed_now,
    uint32_t active_floor_cfg, uint32_t cur_sp, uint32_t boot_cap_idx, uint32_t lock_sp,
    uint32_t speed_count, uint64_t sub_ns, uint64_t last_floor_wake_ns, uint64_t coalesce_ns)
{
	if (panel_dark || ring_idx != 1u || !r1_armed_now || active_floor_cfg == 0u ||
	    lock_sp != 0u || speed_count <= 1u) {
		return false;
	}
	uint32_t top = speed_count - 1u;
	if (boot_cap_idx >= 1u && boot_cap_idx < top) {
		top = boot_cap_idx;
	}
	if (cur_sp >= top) {
		return false;
	}
	if (last_floor_wake_ns != 0ull && sub_ns >= last_floor_wake_ns &&
	    (sub_ns - last_floor_wake_ns) < coalesce_ns) {
		return false;
	}
	return true;
}

static inline uint32_t
dada_gpu_preempt_r1_watch_ms_w23e(uint32_t base_idle_wait_ms, bool panel_dark, bool r1_busy,
    uint64_t r1_since_ns, uint32_t active_floor_cfg, uint32_t cur_sp, uint32_t boot_cap_idx,
    uint32_t lock_sp, uint32_t speed_count)
{
	if (panel_dark || !r1_busy || r1_since_ns == 0ull || active_floor_cfg == 0u ||
	    lock_sp != 0u || speed_count <= 1u) {
		return base_idle_wait_ms;
	}
	uint32_t top = speed_count - 1u;
	if (boot_cap_idx >= 1u && boot_cap_idx < top) {
		top = boot_cap_idx;
	}
	if (cur_sp >= top) {
		return base_idle_wait_ms;
	}
	return (base_idle_wait_ms > DADA_GPU_R1_BURST_MS_W23E) ? DADA_GPU_R1_BURST_MS_W23E : base_idle_wait_ms;
}

/* Pure-integer bright-screen Ring-1 cold-launch boost gate (v70, host-testable, FP_ARITH=0):
 * - Eliminates cold-start 160/342/734 MHz autotuner & first-frame lag when a foreground Ring-1
 *   compute/3D workload launches after >= 250 ms Ring-1 idle (e.g. Geekbench 5 sub-test probes or
 *   opening an app/view after reading), snapping to top OPP BEFORE ringing Ring-1 WPTR.
 * - Strictly inactive during continuous 60/120 Hz UI scrolling or video playback (dt < 250 ms),
 *   Ring-0 compositor submits, dark screen (panel_dark=true -> 0 standby tax), locked clocks, or
 *   when cur_sp is already at top. */
#define DADA_GPU_R1_LAUNCH_IDLE_NS_V70  250000000ull    /* >=250 ms Ring-1 idle gap = genuine new launch */
#define DADA_GPU_R1_LAUNCH_HOLD_NS_V70  200000000ull    /* 200 ms launch floor (>140 ms w54 bridge arm, fast decay) */

static inline bool
dada_gpu_r1_cold_launch_needed_v70(uint32_t ring_idx, bool panel_dark, uint64_t sub_ns,
    uint64_t prev_r1_submit_ns, uint32_t active_floor_cfg, uint32_t cur_sp,
    uint32_t boot_cap_idx, uint32_t lock_sp, uint32_t speed_count)
{
	if (panel_dark || ring_idx != 1u || active_floor_cfg == 0u || lock_sp != 0u || speed_count <= 1u) {
		return false;
	}
	uint32_t top = speed_count - 1u;
	if (boot_cap_idx >= 1u && boot_cap_idx < top) {
		top = boot_cap_idx;
	}
	if (cur_sp >= top) {
		return false;
	}
	if (prev_r1_submit_ns == 0ull) {
		return true;
	}
	if (sub_ns < prev_r1_submit_ns) {
		return false;
	}
	return (sub_ns - prev_r1_submit_ns) >= DADA_GPU_R1_LAUNCH_IDLE_NS_V70;
}
static struct {
	int32_t pid;
	uint32_t count;
	uint64_t ticks;
} pid_times[8];

static void
pid_add(int32_t pid, uint64_t ticks)
{
	unsigned i, least = 0;

	for (i = 0; i < 8 && pid_times[i].pid != pid; i++) {
		if (pid_times[i].ticks < pid_times[least].ticks) {
			least = i;
		}
	}
	if (i == 8) {
		i = least;              /* the least busy gives way */
		pid_times[i].pid = pid;
		pid_times[i].ticks = 0;
		pid_times[i].count = 0;
	}
	pid_times[i].ticks += ticks;
	pid_times[i].count++;
}

void dada_gpu_worked_by(char *out, size_t size);
void
dada_gpu_worked_by(char *out, size_t size)
{
	size_t at = 0;

	out[0] = 0;
	for (unsigned i = 0; i < 8 && at < size; i++) {
		if (pid_times[i].count != 0) {
			int n = snprintf(out + at, size - at, " pid %d %llu ms/%u", pid_times[i].pid,
			    pid_times[i].ticks * 10 / 192 / 1000, pid_times[i].count);

			at += n > 0 ? (size_t) n : 0;
		}
	}
	bzero(pid_times, sizeof(pid_times));
}

/* Pure-integer low-FPS / floating-overlay active-floor filter (v58, host-testable, FP_ARITH=0):
 * - Prevents light untouched <=30 FPS menus/videos or ANY third-party 1-30 Hz floating overlay
 *   (e.g. RE4 static 30 FPS menu with 4.8 ms Ring-1 + 3.0 ms Ring-0 submits every 33.3 ms = ~22% GPU)
 *   from permanently overriding the governor's 342 MHz with 734 MHz / bus 8 (12.45 GB/s + ACV).
 * - Preserves 100% of:
 *     * Touch/scroll gestures (touch_recent=true -> full active_floor);
 *     * 60-120 Hz UI/Liquid Glass/games & back-to-back Geekbench submits (slow_gap_ns < 22 ms);
 *     * Heavy single draws (>= 6.0 ms Ring-0, >= 10.5 ms Ring-1, >= 15 ms tier-3 burst, or >= 30% duty). */
#define DADA_GPU_LOW_FPS_GAP_NS_W58     22000000ull     /* >=22 ms between slow submits (<=45 Hz) */
#define DADA_GPU_R0_HEAVY_TICKS_W58     115200ull       /* >=6.0 ms @ 19.2 MHz on Ring-0 always escalates */
#define DADA_GPU_R1_HEAVY_TICKS_W58     201600ull       /* >=10.5 ms @ 19.2 MHz on Ring-1 always escalates (stops 389<->734 sawtooth on 30 FPS menus) */
#define DADA_GPU_TOUCH_RECENT_NS_W58    1500000000ull   /* 1.5 s post-touch interactive window */

static inline uint32_t
dada_gpu_submit_floor_tier_w58(uint32_t raw_tier, uint32_t ring_idx, uint64_t eff_ticks,
    uint64_t slow_gap_ns, bool touch_recent)
{
	if (raw_tier == 0u || raw_tier >= 3u || touch_recent) {
		return raw_tier;
	}
	/* Continuous 60-120 Hz rendering or back-to-back compute submits (<22 ms apart): keep full floor. */
	if (slow_gap_ns < DADA_GPU_LOW_FPS_GAP_NS_W58) {
		return raw_tier;
	}
	uint64_t heavy_ticks = (ring_idx == 0u) ? DADA_GPU_R0_HEAVY_TICKS_W58 : DADA_GPU_R1_HEAVY_TICKS_W58;
	if (eff_ticks >= heavy_ticks) {
		return raw_tier;
	}
	/* Also keep floor if this single submit consumes >= 30% of the inter-submit frame interval:
	 * eff_ns / slow_gap_ns >= 3/10  <=>  eff_ticks * 10000 / 192 >= slow_gap_ns * 3 / 10
	 * Avoid overflow: eff_us = eff_ticks * 10 / 192; gap_us = slow_gap_ns / 1000; eff_us * 10 >= gap_us * 3. */
	uint64_t eff_us = (eff_ticks * 10ull) / 192ull;
	uint64_t gap_us = slow_gap_ns / 1000ull;
	if (gap_us > 0ull && eff_us * 10ull >= gap_us * 3ull) {
		return raw_tier;
	}
	return 0u;
}

static void
time_taken(uint64_t ticks, uint32_t which, int32_t pid, uint32_t ring_idx, bool preempted,
    uint64_t r0_delta_ticks)
{
	static const uint32_t under[6] = { 1920, 4800, 9600, 19200, 38400, 76800 };
	unsigned by = 0;
	uint64_t eff_ticks = 0ull;
	bool panel_dark = gpu_panel_is_dark();
	uint32_t floor_tier = dada_gpu_classify_submit_ticks(ticks, ring_idx, preempted, panel_dark, &eff_ticks);
	if (ring_idx != 0u && preempted) {
		uint32_t net_floor = dada_gpu_r1_preempt_net_ticks(ticks, r0_delta_ticks, ring_idx,
		    preempted, panel_dark, &eff_ticks);
		if (net_floor > floor_tier) {
			floor_tier = net_floor;
		}
	}
	uint32_t r1_floor = dada_gpu_r1_preempt_floor_tier(ticks, ring_idx, preempted, panel_dark);
	uint32_t burst_floor = dada_gpu_compute_burst_floor_tier(eff_ticks, panel_dark);
	if (r1_floor > floor_tier) {
		floor_tier = r1_floor;
	}
	if (burst_floor > floor_tier) {
		floor_tier = burst_floor;
	}

	if (gpu_log) {
		redwood_tl("tl: q %u took %llu\n", which, ticks * 10 / 192);
	}
	while (by < 6 && ticks >= under[by]) {
		by++;
	}
	timed_by[by]++;
	timed_ticks += ticks;
	if (eff_ticks != 0ull) {
		busy_ticks += eff_ticks;
		if (ring_idx == 0u) {
			__atomic_add_fetch(&gpu_r0_ticks, eff_ticks, __ATOMIC_RELEASE);
		}
	} else if (ticks != 0ull) {
		__atomic_add_fetch(&gpu_spike_filtered, 1ull, __ATOMIC_RELAXED);
	}
	timed_count++;
	pid_add(pid, ticks);
	/* Stamp slow-submission clocks (>=1.5 ms = 28800 ticks, >=3.0 ms = 57600 ticks @ 19.2 MHz)
	 * while filtering light untouched <=30 FPS / floating-overlay submits (Wave-58). */
	if (floor_tier >= 1u) {
		extern uint64_t redwood_touch_last;
		uint64_t now_abs = mach_absolute_time();
		uint64_t now_ns = 0;
		uint32_t ridx = (ring_idx < RINGS) ? ring_idx : 0u;
		uint64_t prev_slow_ns = __atomic_load_n(&gpu_last_slow_ring_ns[ridx], __ATOMIC_RELAXED);
		uint64_t slow_gap_ns = UINT64_MAX;
		bool touch_recent = false;

		absolutetime_to_nanoseconds(now_abs, &now_ns);
		if (prev_slow_ns != 0ull && now_ns >= prev_slow_ns) {
			slow_gap_ns = now_ns - prev_slow_ns;
		}
		__atomic_store_n(&gpu_last_slow_ring_ns[ridx], now_ns, __ATOMIC_RELEASE);
		{
			uint64_t lt = __atomic_load_n(&redwood_touch_last, __ATOMIC_RELAXED);
			if (lt != 0ull && now_abs >= lt) {
				uint64_t t_ns = 0;
				absolutetime_to_nanoseconds(now_abs - lt, &t_ns);
				touch_recent = (t_ns < DADA_GPU_TOUCH_RECENT_NS_W58);
			}
		}
		floor_tier = dada_gpu_submit_floor_tier_w58(floor_tier, ring_idx, eff_ticks,
		    slow_gap_ns, touch_recent);
		if (floor_tier >= 1u) {
			__atomic_store_n(&gpu_last_mid_ns, now_ns, __ATOMIC_RELEASE);
			if (floor_tier >= 2u) {
				__atomic_store_n(&gpu_last_heavy_ns, now_ns, __ATOMIC_RELEASE);
			}
			if (floor_tier >= 3u) {
				__atomic_store_n(&gpu_last_burst_ns, now_ns, __ATOMIC_RELEASE);
			}
		}
	}
}

static uint32_t times_seq;                      /* even/odd seqlock around busy_ticks + ring_timed/timed */
static uint64_t busy_us_hwm;                    /* monotonic high-water mark returned by hakios_dada_gpu_busy_us() */

static void
times_add_rings(void)
{
	vm_offset_t base = core_scratch_nc != 0 ? core_scratch_nc : core_scratch.memory;
	uint64_t cur_preempts = __atomic_load_n(&gpu_total_preempts, __ATOMIC_RELAXED);

	if (core_scratch_nc != 0) {
		__asm__ volatile ("dmb ld" ::: "memory");
	} else {
		to_memory(core_scratch.memory, 4096);
	}
	uint32_t seq = __atomic_load_n(&times_seq, __ATOMIC_RELAXED);
	__atomic_store_n(&times_seq, seq + 1u, __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_RELEASE);
	for (uint32_t r = 0; r < RINGS; r++) {
		volatile uint64_t *times = (volatile uint64_t *)(base + RING_TIMES_AT(r));
		uint32_t done = *(volatile uint32_t *)(base + RING_FENCE_AT(r));

		if (ring_count[r] - ring_timed[r] > TIMES) {
			ring_timed[r] = ring_count[r] - TIMES;
		}
		while (ring_timed[r] != ring_count[r]) {
			uint32_t slot = ring_timed[r] % TIMES;

			if ((int32_t)(done - slot_ticket[r][slot]) < 0) {
				break;
			}
			ring_timed[r]++;
			if (times[2 * slot + 1] > times[2 * slot]) {
				bool preempted = (__atomic_load_n(&slot_preempt_gen[r][slot], __ATOMIC_RELAXED) != cur_preempts);
				uint64_t r0_delta = 0ull;
				if (r != 0u && preempted) {
					uint64_t r0_now = __atomic_load_n(&gpu_r0_ticks, __ATOMIC_RELAXED);
					uint64_t r0_snap = __atomic_load_n(&slot_r0_ticks[r][slot], __ATOMIC_RELAXED);
					r0_delta = (r0_now > r0_snap) ? (r0_now - r0_snap) : 0ull;
				}
				time_taken(times[2 * slot + 1] - times[2 * slot], slot_ticket[r][slot], slot_pid[r][slot],
				    r, preempted, r0_delta);
			}
		}
	}
	__atomic_store_n(&times_seq, seq + 2u, __ATOMIC_RELEASE);
}

static void
times_add(void)
{
	vm_offset_t base = core_scratch_nc != 0 ? core_scratch_nc : core_scratch.memory;
	volatile uint64_t *times = (volatile uint64_t *)(base + TIMES_AT);
	uint32_t done;

	if (preempt_on) {
		times_add_rings();
		return;
	}
	if (core_scratch_nc != 0) {
		__asm__ volatile ("dmb ld" ::: "memory");
	} else {
		to_memory(core_scratch.memory, 4096);
	}
	done = *(volatile uint32_t *)(base + FENCE_AT);
	uint32_t seq = __atomic_load_n(&times_seq, __ATOMIC_RELAXED);
	__atomic_store_n(&times_seq, seq + 1u, __ATOMIC_RELAXED);
	__atomic_thread_fence(__ATOMIC_RELEASE);
	if (done - timed > TIMES) {
		timed = done - TIMES;
	}
	while (timed != done) {
		uint32_t slot = ++timed % TIMES;

		if (timed != 0 && times[2 * slot + 1] > times[2 * slot]) {
			static const uint32_t under[6] = { 1920, 4800, 9600, 19200, 38400, 76800 };
			uint64_t ticks = times[2 * slot + 1] - times[2 * slot];
			unsigned by = 0;

			if (gpu_log) {
				redwood_tl("tl: q %u took %llu\n", timed, ticks * 10 / 192);
			}
			while (by < 6 && ticks >= under[by]) {
				by++;
			}
			timed_by[by]++;
			timed_ticks += ticks;
			busy_ticks += ticks;
			timed_count++;
			pid_add(times_pid[slot], ticks);
		}
	}
	__atomic_store_n(&times_seq, seq + 2u, __ATOMIC_RELEASE);
}

void
dada_gpu_worked(uint64_t *microseconds, uint32_t *submissions, uint32_t by[7])
{
	times_add();
	*microseconds = timed_ticks * 10 / 192;
	*submissions = timed_count;
	memcpy(by, timed_by, sizeof(timed_by));
	bzero(timed_by, sizeof(timed_by));
	timed_ticks = 0;
	timed_count = 0;
}

/* ---- two rings and preemption (boot-arg dadagpu_preempt; see `preempt_on`) ------------------------------ */

/*
 * The memory of it, in the core's address space below DADA_ADDRESSES_START and away from GMEM's 64 MB: ring 1 next to
 * the others, a page of SMMU information a ring, the postamble, and each ring's preemption record, which the command
 * processor saves the ring's state into when it switches away and restores it from when it switches back. Its size is
 * the A830's catalog entry's (a8xx_catalog.c: preempt_record_size = 13536K); Linux maps the records, the SMMU
 * information and the postamble privileged (MSM_BO_MAP_PRIV: the SMMU lets only the CP's own accesses at them, which
 * CP_APRIV_CNTL makes privileged), and so do we (PTE_GMU: our attributes without "unprivileged").
 */
#define CORE_RING1_ADDRESS      0x01500000u     /* as big as ring 0 (CORE_RING_SIZE) */
#define CORE_SMMU_INFO_ADDRESS  0x01600000u     /* + 0x1000 a ring */
#define CORE_POSTAMBLE_ADDRESS  0x01700000u
#define CORE_RECORD_ADDRESS(r)  (0x08000000u + 0x01000000u * (r))
#define PREEMPT_RECORD_SIZE     (13536u * 1024)
#define CP_REG_RMW              0x21
#define CP_WAIT_REG_MEM         0x3c
#define CP_SET_AMBLE            0x55
#define CP_SET_PSEUDO_REG       0x56
#define CP_SET_PROTECTED_MODE   0x5f
#define CP_CONTEXT_SWITCH_YIELD 0x6b
#define PSEUDO_SMMU_INFO        0
#define PSEUDO_NON_SECURE_SAVE_ADDR 1
#define PSEUDO_NON_PRIV_SAVE_ADDR 3
#define PSEUDO_COUNTER          4
#define KMD_AMBLE_TYPE          3
#define MARKER_IFPC_OFF         0x101
#define MARKER_IFPC_ON          0x100
#define MARKER_IB1LIST_START    0x00d
#define MARKER_IB1LIST_END      0x00e
#define SWITCH_STOP             (1u << 0)       /* CP_CONTEXT_SWITCH_CNTL (a6xx_cp_context_switch_cntl) */
#define SWITCH_LEVEL(l)         ((l) << 6)
#define SWITCH_USES_GMEM        (1u << 8)
#define SWITCH_SKIP_SAVE_RESTORE (1u << 9)
#define PREEMPT_RECORD_MAGIC    0xae399d6eu     /* A6XX_PREEMPT_RECORD_MAGIC */
#define SMMU_INFO_MAGIC         0x241350d5u     /* GEN7_CP_SMMU_INFO_MAGIC */
#define PREEMPT_WATCHDOG_S      10              /* Linux's preempt_timer */
#define PREEMPT_POLL_US         250

/* a6xx_gpu.h: struct a6xx_preempt_record and struct a7xx_cp_smmu_info */
struct preempt_record {
	uint32_t magic, info, errno_, data, cntl, rptr, wptr, pad;
	uint64_t rptr_addr, rbase, counter, bv_rptr_addr;
};
struct cp_smmu_info {
	uint32_t magic, pad;
	uint64_t ttbr0;
	uint32_t asid, context_idr, context_bank;
};

/* enum a6xx_preempt_state */
enum { PREEMPT_NONE, PREEMPT_START, PREEMPT_FINISH, PREEMPT_TRIGGERED, PREEMPT_FAULTED, PREEMPT_PENDING };

static TUNABLE(uint32_t, gpu_preempt_ib, "dadagpu_preempt_ib", 1);
static TUNABLE(uint32_t, gpu_preempt_post, "dadagpu_preempt_post", 1);  /* 0: the postamble a NOP (preempt_disable_postamble) */
static TUNABLE(uint32_t, gpu_preempt_spin_us, "dadagpu_preempt_spin_us", 40);  /* bounded initial spin for CP switch (0..80 us) */
static TUNABLE(uint32_t, gpu_preempt_poll_us, "dadagpu_preempt_poll_us", 50);  /* base progressive poll (25..250 us; 250=legacy) */
static struct gpu_block core_record[RINGS], core_smmu_info, core_postamble;
static vm_offset_t core_record_nc[RINGS];       /* Normal-NC page-0 alias: avoids 64B RFO clobbering GPU-saved rptr */
static uint32_t postamble_words;
static uint32_t preempt_state, cur_ring, next_ring;
static bool preempt_spun;
static bool restore_wptr[RINGS];
static uint64_t preempt_began;                  /* when the switch in flight was asked for (absolute time) */
static lck_grp_t *preempt_group;
static lck_mtx_t *preempt_lock;                 /* around all of the above and the rings; RedwoodGPU's lock may be held */
static int preempt_poller;                      /* the poll thread's event */
static struct {
	uint64_t since, switching, longest;     /* absolute time */
	uint32_t triggered, completed, faulted, submitted[RINGS], full[RINGS];
} preempt_stat;

static void
ring_select(uint32_t r)
{
	ring_cur_idx = r < RINGS ? r : 0u;
	ring_block = ring_blocks[ring_cur_idx];
	ring_pos = ring_ats[ring_cur_idx];
	if (ring_nc_ready[ring_cur_idx]) {
		ring_write_ptr = (volatile uint32_t *)ring_nc_flat[ring_cur_idx];
	} else {
		ring_write_ptr = (volatile uint32_t *)ring_block->memory;
	}
}

static uint32_t
scratch_word(uint32_t at)
{
	return scratch_read32(at);
}

static bool
preempt_in_flight(void)
{
	return !(preempt_state == PREEMPT_NONE || preempt_state == PREEMPT_FINISH);         /* a6xx_in_preempt */
}

/*
 * get_rptr: a8xx has APRIV, so the CP keeps each ring's rptr shadow up to date (RPTR_ADDR, saved and restored with
 * the ring), and Linux reads only that. The current ring's own register is read instead while no switch is in flight:
 * one ring had only ever been read so here, and a shadow that did not keep up would fill the ring.
 */
static uint32_t
ring_rptr(uint32_t r)
{
	if (r == cur_ring && !preempt_in_flight()) {
		return G(G8_CP_RB_RPTR);
	}
	return scratch_word(RPTR_AT(r));
}

/*
 * Nothing in the ring that matters: all of it read, or (Linux: for the current ring only) its last fence back -- what
 * may follow that is the end of a submission (a marker, the yield), read when the ring next runs. For the other ring
 * too here: it cannot cost a switch to a ring whose shadow is behind.
 */
static bool
ring_idle(uint32_t r)
{
	return *ring_ats[r] == ring_rptr(r) || scratch_word(RING_FENCE_AT(r)) == last_ticket[r];
}

/* a6xx_preempt.h get_next_ring: the first ring by priority with something in it */
static int
preempt_next_ring(void)
{
	for (uint32_t r = 0; r < RINGS; r++) {
		if (!ring_idle(r)) {
			return (int)r;
		}
	}
	return -1;
}

/* a6xx_preempt.h update_wptr: the ring's wptr to the core, if a submission came while it could not be */
static void
preempt_update_wptr(uint32_t r)
{
	if (restore_wptr[r]) {
		Gw(G8_CP_RB_WPTR, *ring_ats[r]);
		restore_wptr[r] = false;
	}
}

/* a8xx_preempt_keepalive_vote: the GMU keeps the core on until the switch is over (IFPC is off here; as Linux anyway) */
static void
preempt_keepalive(bool on)
{
	Gw(G8_GMU_PWR_COL_PREEMPT_KEEPALIVE, on ? 1 : 0);
}

static inline uint64_t
gpu_now_ns(void)
{
	uint64_t ns = 0;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns;
}

#define DADA_SLUMBER_COOLDOWN_BRIGHT_NS  250000000ull   /* 250 ms post-submit / post-wake guard on bright screen */
#define DADA_SLUMBER_COOLDOWN_DARK_NS     50000000ull   /* 50 ms guard on dark screen (fast overnight power collapse) */
#define DADA_PREEMPT_SPIN_R0_MAX_US      120u           /* bounded Ring-0 spin catches ~55-110 us A830 GMEM switches */
#define DADA_PREEMPT_SPIN_R0_DEF_US       80u           /* initial Ring-0 adaptive spin before first completion */
#define DADA_PREEMPT_SPIN_R1_MAX_US       40u           /* conservative Ring-1 spin cap (background apps) */
#define DADA_R0_COALESCE_NS           350000ull         /* 350 us Ring-0 burst coalescing before switching down to R1 */
#define DADA_R1_MAX_DEFER_NS         1500000ull         /* 1500 us strict anti-starvation ceiling for Ring-1 */

#define DADA_RECLAIM_LVL_ACTIVE            0u
#define DADA_RECLAIM_LVL_SOFT              1u
#define DADA_RECLAIM_LVL_DEEP              2u
#define DADA_RECLAIM_CAP_ACTIVE_MB       192u           /* bright-screen wired zpool cap (0-hitch 120 Hz / 3D) */
#define DADA_RECLAIM_CAP_SOFT_MB          64u           /* dark-screen soft trim cap (>=15 s slumber, 2x32 MiB warm) */
#define DADA_RECLAIM_CAP_STRAY_MB         32u           /* dark-screen stray-submit transient cap (never bounces to 192 MiB) */
#define DADA_RECLAIM_CAP_DEEP_MB           0u           /* dark-screen deep trim cap (>=120 s slumber, full 192 MiB reclaim) */
#define DADA_RECLAIM_SOFT_DELAY_NS     15000000000ull   /* 15 s continuous dark+slumber before soft trim */
#define DADA_RECLAIM_DEEP_DELAY_NS    120000000000ull   /* 120 s continuous dark+slumber before deep trim */
#define DADA_RECLAIM_VM_COOLDOWN_NS    30000000000ull   /* 30 s refill suppression after VM pressure drain */

struct dada_gpu_reclaim_state {
	uint64_t dark_idle_since_ns;
	uint64_t vm_cooldown_until_ns;
	uint32_t level;
	uint32_t target_cap_mb;
};

/* Pure-integer IFPC slumber cooldown hysteresis (host-testable, FP_ARITH=0):
 * eliminates ~150 ms enter->wake thrashing observed in v58-wave17 COM6 logs by requiring a quiet
 * post-submit / post-wake window (250 ms bright, 50 ms dark) before releasing OOB_GPU. */
static inline bool
dada_gpu_slumber_cooldown_ok(uint64_t now_ns, uint64_t last_submit_ns, uint64_t last_wake_ns,
    bool panel_dark)
{
	uint64_t min_ns = panel_dark ? DADA_SLUMBER_COOLDOWN_DARK_NS : DADA_SLUMBER_COOLDOWN_BRIGHT_NS;

	if (last_submit_ns != 0ull && (now_ns < last_submit_ns || (now_ns - last_submit_ns) < min_ns)) {
		return false;
	}
	if (last_wake_ns != 0ull && (now_ns < last_wake_ns || (now_ns - last_wake_ns) < min_ns)) {
		return false;
	}
	return true;
}

/* Pure-integer adaptive preemption spin budget (host-testable, FP_ARITH=0):
 * catches typical 55-110 us Adreno 830 GMEM context switches on Ring-0 (backboardd 120 Hz) in
 * zero timer sleeps (eliminating the 116-198 us tail jitter observed in v58-wave17 COM6 logs),
 * while keeping Ring-1 conservative (<=40 us) and preserving cfg_spin_us==0 as kill-switch. */
static inline uint32_t
dada_gpu_preempt_spin_budget_us(uint32_t cfg_spin_us, uint32_t target_ring, uint32_t prev_switch_us)
{
	if (cfg_spin_us == 0u) {
		return 0u;
	}
	if (target_ring != 0u) {
		return cfg_spin_us > DADA_PREEMPT_SPIN_R1_MAX_US ? DADA_PREEMPT_SPIN_R1_MAX_US : cfg_spin_us;
	}
	uint32_t floor_us = cfg_spin_us > DADA_PREEMPT_SPIN_R0_MAX_US ? DADA_PREEMPT_SPIN_R0_MAX_US : cfg_spin_us;
	uint32_t target;

	if (prev_switch_us == 0u) {
		target = DADA_PREEMPT_SPIN_R0_DEF_US;
	} else if (prev_switch_us >= DADA_PREEMPT_SPIN_R0_MAX_US) {
		target = DADA_PREEMPT_SPIN_R0_MAX_US;
	} else {
		target = prev_switch_us + 15u;
	}
	if (target < floor_us) {
		target = floor_us;
	}
	if (target > DADA_PREEMPT_SPIN_R0_MAX_US) {
		target = DADA_PREEMPT_SPIN_R0_MAX_US;
	}
	return target;
}

/* Pure-integer Ring-0 -> Ring-1 preemption coalescing holdoff (host-testable, FP_ARITH=0):
 * holds Ring-0 ownership up to 350 us after Ring-0's latest submit to absorb closely spaced
 * backboardd CBs without 2x168 us context-switch ping-pong, while enforcing a strict 1500 us
 * anti-starvation ceiling for Ring-1 and bypassing deferral whenever Ring-1 is >50% full. */
static inline bool
dada_gpu_should_defer_r1_switch(uint32_t cur_ring_idx, uint32_t target_ring, uint64_t now_ns,
    uint64_t last_r0_submit_ns, uint64_t r1_wait_start_ns, bool r1_near_full)
{
	if (cur_ring_idx != 0u || target_ring != 1u || r1_near_full) {
		return false;
	}
	if (last_r0_submit_ns == 0ull || now_ns < last_r0_submit_ns) {
		return false;
	}
	if ((now_ns - last_r0_submit_ns) >= DADA_R0_COALESCE_NS) {
		return false;
	}
	if (r1_wait_start_ns != 0ull && now_ns >= r1_wait_start_ns &&
	    (now_ns - r1_wait_start_ns) >= DADA_R1_MAX_DEFER_NS) {
		return false;
	}
	return true;
}

/* Pure-integer 3-stage dark-screen reclaim hysteresis state machine (host-testable, FP_ARITH=0):
 * - Bright screen (!panel_dark): restores ACTIVE (192 MiB) immediately unless 30 s VM-pressure
 *   cooldown is active (holds 0 MiB to stop refill thrash).
 * - Dark screen + slumbering: 0..15 s grace prevents lock-check thrash; >=15 s enters SOFT (64 MiB);
 *   >=120 s enters DEEP (0 MiB, full 192 MiB overnight reclaim).
 * - Stray dark-screen submit after trim: resets dark-idle clock but stays capped at <=32 MiB
 *   (monotonically non-increasing on subsequent slumber) so dark background jobs never bounce to 192 MiB. */
static inline uint32_t
dada_gpu_dark_reclaim_step(struct dada_gpu_reclaim_state *st, uint64_t now_ns, bool panel_dark,
    bool slumbering, bool submit_event, uint64_t *target_cap_mb_out)
{
	if (st == NULL) {
		if (target_cap_mb_out != NULL) {
			*target_cap_mb_out = DADA_RECLAIM_CAP_ACTIVE_MB;
		}
		return DADA_RECLAIM_LVL_ACTIVE;
	}
	bool vm_cooling = (st->vm_cooldown_until_ns != 0ull && now_ns < st->vm_cooldown_until_ns);

	if (!panel_dark) {
		st->dark_idle_since_ns = 0ull;
		st->level = DADA_RECLAIM_LVL_ACTIVE;
		st->target_cap_mb = vm_cooling ? DADA_RECLAIM_CAP_DEEP_MB : DADA_RECLAIM_CAP_ACTIVE_MB;
	} else if (submit_event || !slumbering) {
		st->dark_idle_since_ns = 0ull;
		if (st->level == DADA_RECLAIM_LVL_ACTIVE) {
			st->target_cap_mb = vm_cooling ? DADA_RECLAIM_CAP_DEEP_MB : DADA_RECLAIM_CAP_ACTIVE_MB;
		} else {
			st->level = DADA_RECLAIM_LVL_SOFT;
			st->target_cap_mb = vm_cooling ? DADA_RECLAIM_CAP_DEEP_MB : DADA_RECLAIM_CAP_STRAY_MB;
		}
	} else {
		if (st->dark_idle_since_ns == 0ull || now_ns < st->dark_idle_since_ns) {
			st->dark_idle_since_ns = now_ns;
		}
		uint64_t idle_ns = now_ns - st->dark_idle_since_ns;
		if (idle_ns >= DADA_RECLAIM_DEEP_DELAY_NS) {
			st->level = DADA_RECLAIM_LVL_DEEP;
			st->target_cap_mb = DADA_RECLAIM_CAP_DEEP_MB;
		} else if (idle_ns >= DADA_RECLAIM_SOFT_DELAY_NS) {
			uint32_t soft_cap = vm_cooling ? DADA_RECLAIM_CAP_DEEP_MB : DADA_RECLAIM_CAP_SOFT_MB;
			uint32_t prev_cap = st->target_cap_mb;
			if (st->level == DADA_RECLAIM_LVL_SOFT && prev_cap != 0u && prev_cap < soft_cap) {
				soft_cap = prev_cap;
			}
			st->level = DADA_RECLAIM_LVL_SOFT;
			st->target_cap_mb = soft_cap;
		} else {
			if (vm_cooling || st->level == DADA_RECLAIM_LVL_DEEP) {
				st->target_cap_mb = DADA_RECLAIM_CAP_DEEP_MB;
			} else if (st->level == DADA_RECLAIM_LVL_SOFT) {
				if (st->target_cap_mb == 0u || st->target_cap_mb > DADA_RECLAIM_CAP_SOFT_MB) {
					st->target_cap_mb = DADA_RECLAIM_CAP_SOFT_MB;
				}
			} else {
				st->level = DADA_RECLAIM_LVL_ACTIVE;
				st->target_cap_mb = DADA_RECLAIM_CAP_ACTIVE_MB;
			}
		}
	}
	if (target_cap_mb_out != NULL) {
		*target_cap_mb_out = (uint64_t)st->target_cap_mb;
	}
	return st->level;
}

enum {
	DADA_POLLER_RUNNING = 0u,
	DADA_POLLER_POLLING = 1u,
	DADA_POLLER_R1_WATCH = 2u,
	DADA_POLLER_IDLE_SLEEP = 3u,
};
#define DADA_PREEMPT_IDLE_CATCH_COLD_US  165u   /* initial idle-ring inline catch budget (covers ~115-160 us A830 switches) */
#define DADA_PREEMPT_IDLE_CATCH_MAX_US   190u   /* hard cap on idle-ring inline completion (bounds lock hold <= 190 us) */
#define DADA_PREEMPT_IDLE_MISS_LIMIT     4u     /* auto-backoff after 4 consecutive misses until a <=190 us switch resets */
#define DADA_POLLER_R0_URGENT_REM_NS     180000ull /* wake POLLING poller for urgent R0 switch only if >180 us remaining */
#define DADA_POLLER_POLL_SANITY_NS      1000000ull /* fail-safe wake if POLLING deadline ever exceeds 1 ms */

/* Pure-integer idle-ring inline preemption completion budget (w23, host-testable, FP_ARITH=0):
 * breaks the v58-wave22 feedback lockout (in_pre=0, pre_wakes=23.97% under CoolMarket HDR) where
 * busy-ring switch durations (>110 us) permanently disabled inline completion even when switching
 * away from an ALREADY-IDLE ring (where other_busy==false after completion -> 0 pre_wakes, 0 IPIs).
 * Strictly inactive on dark screen, cfg_spin_us < 20 (kill-switch/tiny-cap), busy outgoing rings,
 * already-awake/polling poller, prev_idle_switch_us > 190 us, or >=4 consecutive misses. */
static inline uint32_t
dada_gpu_inline_idle_switch_spin_us_w23(uint32_t base_spin_us, uint32_t pstate,
    bool idle_switch_triggered, uint32_t cfg_spin_us, uint32_t prev_idle_switch_us,
    bool panel_dark, uint32_t poller_state, uint32_t miss_streak)
{
	if (panel_dark || cfg_spin_us == 0u || pstate != PREEMPT_TRIGGERED) {
		return 0u;
	}
	if (!idle_switch_triggered || cfg_spin_us < 20u || miss_streak >= DADA_PREEMPT_IDLE_MISS_LIMIT) {
		return base_spin_us;
	}
	if (poller_state == DADA_POLLER_RUNNING || poller_state == DADA_POLLER_POLLING) {
		return base_spin_us;
	}
	if (prev_idle_switch_us > DADA_PREEMPT_IDLE_CATCH_MAX_US) {
		return base_spin_us;
	}
	uint32_t want = (prev_idle_switch_us == 0u) ? DADA_PREEMPT_IDLE_CATCH_COLD_US : (prev_idle_switch_us + 25u);
	if (want > DADA_PREEMPT_IDLE_CATCH_MAX_US) {
		want = DADA_PREEMPT_IDLE_CATCH_MAX_US;
	}
	return want > base_spin_us ? want : base_spin_us;
}

/* Pure-integer preempt_thread state-aware wakeup filter (w23, host-testable, FP_ARITH=0):
 * eliminates redundant cross-core thread_wakeup(&preempt_poller) storms when preempt_thread is
 * already RUNNING, already actively POLLING (<=250 us), or already armed within the 12 ms
 * v58-wave23e cold Ring-1 burst watch window, while preserving 100% of urgent Ring-0 switches,
 * floor boosts (via out_floor_recheck handoff), and cold Ring-1 12 ms mid-flight boosts. */
static inline bool
dada_gpu_poller_wake_filter_w23(bool emit_wake, uint32_t poller_state, uint64_t poller_deadline_ns,
    uint64_t sub_ns, uint32_t pstate, uint32_t next_r, bool other_busy, bool floor_boost_want,
    bool r1_cold_only, bool *out_floor_recheck)
{
	if (out_floor_recheck != NULL) {
		*out_floor_recheck = false;
	}
	if (!emit_wake) {
		return false;
	}
	if (poller_state == DADA_POLLER_RUNNING) {
		if (floor_boost_want && out_floor_recheck != NULL) {
			*out_floor_recheck = true;
		}
		return false;
	}
	if (poller_state == DADA_POLLER_POLLING) {
		uint64_t rem_ns = (poller_deadline_ns > sub_ns) ? (poller_deadline_ns - sub_ns) : 0ull;
		if (rem_ns > DADA_POLLER_POLL_SANITY_NS) {
			return true;
		}
		if (pstate == PREEMPT_TRIGGERED && next_r == 0u && rem_ns > DADA_POLLER_R0_URGENT_REM_NS) {
			return true;
		}
		if (floor_boost_want && out_floor_recheck != NULL) {
			*out_floor_recheck = true;
		}
		return false;
	}
	if (poller_state == DADA_POLLER_R1_WATCH) {
		if (r1_cold_only && pstate != PREEMPT_TRIGGERED && !other_busy && !floor_boost_want) {
			return false;
		}
		return true;
	}
	/* DADA_POLLER_IDLE_SLEEP (or unknown conservative fallback) */
	if (r1_cold_only && pstate != PREEMPT_TRIGGERED && !other_busy && !floor_boost_want) {
		if (poller_deadline_ns > sub_ns &&
		    (poller_deadline_ns - sub_ns) <= (uint64_t)DADA_GPU_R1_BURST_MS_W23E * 1000000ull) {
			return false;
		}
	}
	return true;
}

static uint32_t gpu_poller_state = DADA_POLLER_RUNNING; /* preempt_thread sleep state (under preempt_lock) */
static uint64_t gpu_poller_deadline_ns;         /* preempt_thread armed wakeup deadline in ns (under preempt_lock) */
static bool gpu_floor_recheck_pending;          /* atomic handoff when submit suppresses a floor wake while poller runs */
static uint32_t gpu_last_idle_switch_us;        /* last completed idle-ring CP switch duration in us */
static uint32_t gpu_inline_miss_streak;         /* consecutive idle-ring inline catch misses (under preempt_lock) */

static struct dada_gpu_reclaim_state gpu_reclaim_st = {
	0ull, 0ull, DADA_RECLAIM_LVL_ACTIVE, DADA_RECLAIM_CAP_ACTIVE_MB
};
static uint64_t gpu_reclaim_dark_since_pub;
static uint32_t gpu_reclaim_lvl_pub = DADA_RECLAIM_LVL_ACTIVE;
static uint32_t gpu_reclaim_cap_pub = DADA_RECLAIM_CAP_ACTIVE_MB;
static uint64_t gpu_inline_preempts;            /* telemetry: Ring-0 switches completed inline in submit_rings() */
static uint64_t gpu_smooth_steps;               /* telemetry: bright-screen 2-OPP stepped ramp-down transitions */
static uint64_t gpu_wake_coalesced;             /* telemetry: redundant preempt_thread wakes suppressed in submit_rings() */
static uint64_t gpu_last_preempt_wake_ns;       /* last timestamp submit_rings() woke preempt_poller (under preempt_lock) */
static uint64_t gpu_last_floor_wake_ns;         /* last timestamp submit_rings() woke preempt_poller for boost/decay */

static void
gpu_reclaim_update_locked(uint64_t now_ns, bool panel_dark, bool slumbering, bool submit_event)
{
	gpu_reclaim_st.vm_cooldown_until_ns = __atomic_load_n(&gpu_vm_reclaim_until_ns, __ATOMIC_ACQUIRE);
	(void)dada_gpu_dark_reclaim_step(&gpu_reclaim_st, now_ns, panel_dark, slumbering, submit_event, NULL);
	__atomic_store_n(&gpu_reclaim_dark_since_pub, gpu_reclaim_st.dark_idle_since_ns, __ATOMIC_RELEASE);
	__atomic_store_n(&gpu_reclaim_lvl_pub, gpu_reclaim_st.level, __ATOMIC_RELEASE);
	__atomic_store_n(&gpu_reclaim_cap_pub, gpu_reclaim_st.target_cap_mb, __ATOMIC_RELEASE);
}

/* Lock-free query for dark-screen reclaim level (0=ACTIVE/192M, 1=SOFT/64M or 32M stray, 2=DEEP/0M)
 * evaluated live against current elapsed dark-slumber time without waking preempt_thread. */
uint32_t hakios_dada_gpu_dark_reclaim_level(uint64_t *target_cap_mb_out);
uint32_t
hakios_dada_gpu_dark_reclaim_level(uint64_t *target_cap_mb_out)
{
	struct dada_gpu_reclaim_state snap;

	snap.dark_idle_since_ns = __atomic_load_n(&gpu_reclaim_dark_since_pub, __ATOMIC_ACQUIRE);
	snap.vm_cooldown_until_ns = __atomic_load_n(&gpu_vm_reclaim_until_ns, __ATOMIC_ACQUIRE);
	snap.level = __atomic_load_n(&gpu_reclaim_lvl_pub, __ATOMIC_ACQUIRE);
	snap.target_cap_mb = __atomic_load_n(&gpu_reclaim_cap_pub, __ATOMIC_ACQUIRE);
	return dada_gpu_dark_reclaim_step(&snap, gpu_now_ns(), gpu_panel_is_dark(),
	    __atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE), false, target_cap_mb_out);
}

/* Notify GPU reclaim hysteresis of a VM-pressure drain: suppresses pool refill for 30 s. */
void hakios_dada_gpu_note_vm_reclaim(void);
void
hakios_dada_gpu_note_vm_reclaim(void)
{
	uint64_t until = gpu_now_ns() + DADA_RECLAIM_VM_COOLDOWN_NS;

	__atomic_store_n(&gpu_vm_reclaim_until_ns, until, __ATOMIC_RELEASE);
	__atomic_store_n(&gpu_reclaim_cap_pub, DADA_RECLAIM_CAP_DEEP_MB, __ATOMIC_RELEASE);
}

/* Pure-integer GMU DDR bus telemetry resolver (host-testable, FP_ARITH=0):
 * reports the actual GMU RPMh DDR bus level voted (0 KB/s when idle_bw=1) instead of blindly
 * mapping cur_speed's nominal bus level, and exposes the bus level frozen at slumber entry
 * (slumber_bus_out: 0 when clean, non-zero if a slumber DDR vote leak ever occurred). */
static inline uint32_t
dada_gpu_effective_bus_level(uint32_t cur_bus, uint32_t speed_bus, bool idle_bw, bool slumbering,
    uint32_t slumber_entry_bus, uint32_t bus_level_count, uint32_t *slumber_bus_out)
{
	uint32_t eff_bus;

	if (bus_level_count <= 1u) {
		eff_bus = 0u;
	} else if (idle_bw) {
		eff_bus = cur_bus < bus_level_count ? cur_bus : 0u;
	} else if (cur_bus < bus_level_count) {
		eff_bus = cur_bus;
	} else {
		eff_bus = speed_bus < bus_level_count ? speed_bus : 0u;
	}
	if (slumber_bus_out != NULL) {
		if (slumbering) {
			uint32_t sb = slumber_entry_bus < bus_level_count ? slumber_entry_bus : eff_bus;
			*slumber_bus_out = sb;
		} else {
			*slumber_bus_out = 0u;
		}
	}
	return eff_bus;
}

/* Pure-integer COM6 preemption summary rate-limiter (host-testable, FP_ARITH=0):
 * logs the 1st active 10 s window (satisfying boot/live telemetry verifiers), ANY abnormal
 * window (faulted > 0, ring waited-for-room > 0, or longest switch >= 500 us), or every
 * 6th active window (60 s heartbeat) under quiet default, cutting routine COM6 chatter -83%. */
static inline bool
dada_gpu_should_log_preempt_window(uint64_t active_window_num, uint32_t faulted,
    uint32_t full_total, uint64_t longest_us, bool verbose_log)
{
	if (verbose_log || faulted != 0u || full_total != 0u || longest_us >= 500ull) {
		return true;
	}
	if (active_window_num <= 1ull) {
		return true;
	}
	return (active_window_num % 6ull) == 0ull;
}

#define DADA_PREEMPT_INLINE_R0_MAX_US    35u            /* bounded inline R0 switch catch avoids cross-core thread_wakeup jitter */

/* Pure-integer inline Ring-0 preemption spin budget (host-testable, FP_ARITH=0):
 * enables a bounded <=35 us inline completion check in submit_rings() ONLY for bright-screen urgent
 * Ring-0 compositor submits preempting Ring-1; Ring-1 submits, dark-screen, or cfg_spin_us==0 always return 0. */
static inline uint32_t
dada_gpu_inline_preempt_spin_us(uint32_t submit_ring_idx, uint32_t pstate, uint32_t cur_r,
    uint32_t next_r, uint32_t cfg_spin_us, bool panel_dark)
{
	if (submit_ring_idx != 0u || pstate != PREEMPT_TRIGGERED || cur_r != 1u || next_r != 0u ||
	    panel_dark || cfg_spin_us == 0u) {
		return 0u;
	}
	return cfg_spin_us > DADA_PREEMPT_INLINE_R0_MAX_US ? DADA_PREEMPT_INLINE_R0_MAX_US : cfg_spin_us;
}

#define DADA_PREEMPT_INLINE_HEAVY_US     110u           /* heavy GMEM CP switches (137-167 us on A830) skip inline spin */
#define DADA_PREEMPT_INLINE_ADAPT_MAX_US 90u            /* cap adaptive inline spin for fast/light CP switches (<=90 us) */

/* Pure-integer adaptive inline Ring-0 preemption spin budget (host-testable, FP_ARITH=0):
 * uses real-silicon gpu_last_switch_us (v58-wave21 measured 137-167 us A830 GMEM CP switches):
 * - prev_switch_us > 110 us: returns 0 immediately (zero wasted 35 us spin under preempt_lock;
 *   hands off at once to priority-86 preempt_thread).
 * - 1..90 us (fast light switch): adapts up to min(prev_switch_us + 10, 90, cfg_spin_us) to catch
 *   fast switches inline without cross-core wakeup jitter.
 * - 0 (cold/unknown) or 91..110 us: bounded probe min(cfg_spin_us, 35 us). */
static inline uint32_t
dada_gpu_inline_preempt_spin_us_ex(uint32_t submit_ring_idx, uint32_t pstate, uint32_t cur_r,
    uint32_t next_r, uint32_t cfg_spin_us, uint32_t prev_switch_us, bool panel_dark)
{
	uint32_t base = dada_gpu_inline_preempt_spin_us(submit_ring_idx, pstate, cur_r, next_r,
	    cfg_spin_us, panel_dark);
	if (base == 0u || prev_switch_us > DADA_PREEMPT_INLINE_HEAVY_US) {
		return 0u;
	}
	if (prev_switch_us >= 1u && prev_switch_us <= DADA_PREEMPT_INLINE_ADAPT_MAX_US) {
		uint32_t want = prev_switch_us + 10u;
		if (want > DADA_PREEMPT_INLINE_ADAPT_MAX_US) {
			want = DADA_PREEMPT_INLINE_ADAPT_MAX_US;
		}
		return want > cfg_spin_us ? cfg_spin_us : want;
	}
	return base;
}

/* Complete an in-flight CP context switch once SWITCH_STOP clears (preempt_lock held); returns switch duration in us. */
static uint32_t
preempt_complete_locked(uint64_t now)
{
	uint64_t ns = 0;

	absolutetime_to_nanoseconds(now - preempt_began, &ns);
	cur_ring = next_ring;
	if (cur_ring == 1u) {
		gpu_r1_wait_start_ns = 0ull;
	}
	preempt_state = PREEMPT_FINISH;
	preempt_update_wptr(cur_ring);
	preempt_state = PREEMPT_NONE;
	preempt_keepalive(false);
	preempt_stat.completed++;
	__atomic_add_fetch(&gpu_total_preempts, 1ull, __ATOMIC_RELAXED);
	uint64_t sw_us64 = ns / 1000ull;
	uint32_t sw_us = sw_us64 > 1000000ull ? 1000000u : (uint32_t)sw_us64;
	preempt_stat.switching += now - preempt_began;
	if (now - preempt_began > preempt_stat.longest) {
		preempt_stat.longest = now - preempt_began;
	}
	if (gpu_log) {
		redwood_tl("tl: P %u in %llu\n", cur_ring, ns / 1000);
	}
	return sw_us;
}

#define DADA_WAKE_OTHER_COALESCE_NS      500000ull   /* 500 us dedup for back-to-back other-ring wakeups */
#define DADA_WAKE_FLOOR_UP_COALESCE_NS 20000000ull   /* 20 ms matches preempt_thread's active-floor check cadence */
#define DADA_WAKE_DECAY_COALESCE_NS   100000000ull   /* 100 ms fallback decay wake (preempt_thread polls every 50 ms) */

/* Pure-integer wake coalescing & exact-tier active-floor wake filter (host-testable, FP_ARITH=0):
 * resolves v58-wave18 live pre_wakes=1633/4393 (37.17% > 25%) storm caused by waking preempt_thread
 * on every submit during the 400 ms active-floor hold window or mid-tier (OPP 7) submits when cur==7,
 * while preserving 0-delay wakeup for in-flight preemption, pending other-ring switches, and genuine boosts. */
static inline bool
dada_gpu_should_emit_preempt_wake(bool need_wake, uint32_t pstate, bool other_ring_busy,
    bool mid_hit, bool heavy_hit, bool panel_dark, uint32_t cur_speed, uint32_t last_req_speed,
    uint32_t active_floor_cfg, uint32_t boot_cap_idx, uint32_t min_idx, uint32_t lock_idx,
    uint64_t now_ns, uint64_t last_mid_ns, uint64_t last_heavy_ns, uint32_t hold_ms,
    uint64_t last_wake_ns, uint64_t last_floor_wake_ns)
{
	if (!need_wake) {
		return false;
	}
	if (pstate == PREEMPT_TRIGGERED) {
		return true;
	}
	if (other_ring_busy) {
		return (last_wake_ns == 0ull || now_ns < last_wake_ns ||
		    (now_ns - last_wake_ns) >= DADA_WAKE_OTHER_COALESCE_NS);
	}
	if (!panel_dark && (mid_hit || heavy_hit) && active_floor_cfg != 0u && lock_idx == 0u) {
		uint32_t want = active_floor_cfg;
		if (heavy_hit) {
			uint32_t heavy = active_floor_cfg + 2u;
			if (heavy < 9u) {
				heavy = 9u;
			}
			if (heavy > 10u) {
				heavy = 10u;
			}
			want = heavy;
		}
		if (boot_cap_idx >= 1u && want > boot_cap_idx) {
			want = boot_cap_idx;
		}
		if (cur_speed < want) {
			return (last_floor_wake_ns == 0ull || now_ns < last_floor_wake_ns ||
			    (now_ns - last_floor_wake_ns) >= DADA_WAKE_FLOOR_UP_COALESCE_NS);
		}
	}
	if (cur_speed > last_req_speed && min_idx == 0u && lock_idx == 0u) {
		uint32_t clamped_hold = hold_ms < 50u ? 50u : (hold_ms > 2000u ? 2000u : hold_ms);
		uint64_t hold_ns = (uint64_t)clamped_hold * 1000000ull;
		bool hold_live = !panel_dark && (
		    (last_heavy_ns != 0ull && now_ns >= last_heavy_ns && (now_ns - last_heavy_ns) < hold_ns) ||
		    (last_mid_ns != 0ull && now_ns >= last_mid_ns && (now_ns - last_mid_ns) < hold_ns));
		if (hold_live) {
			return false;
		}
		return (last_floor_wake_ns == 0ull || now_ns < last_floor_wake_ns ||
		    (now_ns - last_floor_wake_ns) >= DADA_WAKE_DECAY_COALESCE_NS);
	}
	return false;
}

/*
 * a8xx_preempt_trigger, with the lock held: if a ring other than the current one should run (ring 0 has work, or the
 * current ring has nothing left and the other has), its record gets its wptr, the core the record's and the SMMU
 * information's addresses, and CP_CONTEXT_SWITCH_CNTL the request (level 1, GMEM used, save/restore skipped: Linux's
 * a6xx_preempt_init defaults). The SMMU information: we have one address space and never switch tables, and the CP
 * here has no aperture onto the SMMU's registers set up for it (Linux's arm-smmu-qcom does that through TrustZone),
 * so with dadagpu_preempt=1 the core is told 0 -- "no table switch", which a8xx_preempt_hw_init writes too; with
 * dadagpu_preempt=2 it is told the record's address, as Linux does every time.
 */
static void
preempt_trigger(void)
{
	int ring;
	uint32_t r;

	if (preempt_state != PREEMPT_NONE) {
		return;                         /* one is in flight: preempt_poll() asks again once it is over */
	}
	preempt_state = PREEMPT_START;
	ring = preempt_next_ring();
	if (ring < 0 || (uint32_t)ring == cur_ring) {
		if (ring_idle(1u)) {
			gpu_r1_wait_start_ns = 0ull;
		}
		preempt_state = PREEMPT_FINISH;
		preempt_update_wptr(cur_ring);
		preempt_state = PREEMPT_NONE;
		return;
	}
	r = (uint32_t)ring;
	if (cur_ring == 0u && r == 1u) {
		uint64_t trig_ns = gpu_now_ns();
		if (gpu_r1_wait_start_ns == 0ull) {
			gpu_r1_wait_start_ns = trig_ns;
		}
		uint32_t r1_rptr = ring_rptr(1u) % RING_WORDS;
		uint32_t r1_used = (*ring_ats[1] + RING_WORDS - r1_rptr) % RING_WORDS;
		if (dada_gpu_should_defer_r1_switch(cur_ring, r, trig_ns,
		    __atomic_load_n(&gpu_last_r0_submit_ns, __ATOMIC_ACQUIRE),
		    gpu_r1_wait_start_ns, r1_used >= (RING_WORDS / 2u))) {
			__atomic_add_fetch(&gpu_r1_switch_deferred, 1ull, __ATOMIC_RELAXED);
			preempt_state = PREEMPT_FINISH;
			preempt_update_wptr(cur_ring);
			preempt_state = PREEMPT_NONE;
			return;
		}
		gpu_r1_wait_start_ns = 0ull;
	}
	if (core_record_nc[r] != 0) {
		volatile struct preempt_record *record = (volatile struct preempt_record *)core_record_nc[r];

		record->wptr = *ring_ats[r];
		__asm__ volatile ("dsb st" ::: "memory");
	} else {
		struct preempt_record *record = (struct preempt_record *)core_record[r].memory;

		record->wptr = *ring_ats[r];
		to_memory((vm_offset_t)record, sizeof(*record));
	}
	/* the core takes this wptr with the record; a later submission sets restore_wptr again */
	restore_wptr[r] = false;
	preempt_keepalive(true);
	Gw64(G8_CP_CONTEXT_SWITCH_SMMU_INFO, gpu_preempt_arg == 2 ? CORE_SMMU_INFO_ADDRESS + 0x1000u * r : 0);
	Gw64(G8_CP_CONTEXT_SWITCH_PRIV_NON_SECURE_RESTORE_ADDR, CORE_RECORD_ADDRESS(r));
	next_ring = r;
	preempt_began = mach_absolute_time();
	preempt_spun = false;
	preempt_stat.triggered++;
	preempt_state = PREEMPT_TRIGGERED;
	__asm__ volatile ("dsb sy");
	Gw(G8_CP_CONTEXT_SWITCH_CNTL, SWITCH_LEVEL(1u) | SWITCH_USES_GMEM | SWITCH_SKIP_SAVE_RESTORE | SWITCH_STOP);
	(void)G(G8_CP_CONTEXT_SWITCH_CNTL);     /* (arrived before the poll thread, on another core, reads it back) */
}

extern void dada_gpu_report(const char *why);

/*
 * a8xx_preempt_irq without the interrupt, and the a8xx_irq's CACHE_FLUSH_TS -> a8xx_preempt_trigger: with the lock
 * held, every PREEMPT_POLL_US while a switch is in flight or a ring other than the current one has work. Linux takes
 * the CP_SW interrupt as "the switch is over" and a STOP bit still set then as a failure; here the STOP bit going
 * back to 0 is "over", and one still set after PREEMPT_WATCHDOG_S seconds the failure that Linux's preempt timer
 * catches: then nothing is switched or written to WPTR again, the waits for fences run out, and RedwoodGPU does what
 * it does with a core that has stopped (redwood_gpu_report, and dada_gpu_recover(), which has nothing to offer: no
 * reset of the core is written for dada yet; one that is must set both rings up again, as phase_core_start and
 * preempt_setup do). True: look again soon.
 */
static void
gpu_oob_wake_locked(void)
{
	if (!__atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE)) {
		return;
	}
	uint32_t granted = 0;
	uint64_t spin_t0 = mach_absolute_time(), spin_limit = 0;
	nanoseconds_to_absolutetime(50ULL * NSEC_PER_USEC, &spin_limit);
	Gw(G8_GMU_HOST2GMU_INTR_SET, 1u << 30);
	/* Fast sub-50us poll catches typical 20-50us IFPC wake without a timer quantum hitch. */
	while (!(granted & (1u << 31))) {
		granted = G(G8_GMU_GMU2HOST_INTR_INFO);
		if ((granted & (1u << 31)) || (mach_absolute_time() - spin_t0) >= spin_limit) {
			break;
		}
		__builtin_arm_yield();
	}
	for (int i = 0; i < 500 && !(granted & (1u << 31)); i++) {
		sleep_us(50);
		granted = G(G8_GMU_GMU2HOST_INTR_INFO);
	}
	Gw(G8_GMU_GMU2HOST_INTR_CLR, 1u << 31);
	if ((granted & (1u << 31)) != 0u) {
		gpu_llcc_set_active_locked(true);
	}
	__atomic_store_n(&gpu_slumber_entry_bus, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&gpu_slumbering, false, __ATOMIC_RELEASE);
	{
		uint64_t wake_ns = gpu_now_ns();
		__atomic_store_n(&gpu_last_wake_ns, wake_ns, __ATOMIC_RELEASE);
		gpu_reclaim_update_locked(wake_ns, gpu_panel_is_dark(), false, false);
	}
	uint64_t wakes = __atomic_add_fetch(&gpu_slumber_wakes, 1ull, __ATOMIC_RELAXED);
	if (!(granted & (1u << 31))) {
		say("IFPC wake #%llu TIMEOUT (g2h %08x gx %08x)\n", (unsigned long long)wakes, granted,
		    rd(gpu + GX_GDSCR_OFFSET));
	} else if (wakes == 1ull || (wakes <= 8ull && gpu_log != 0)) {
		say("IFPC wake #%llu (g2h %08x gx %08x)\n", (unsigned long long)wakes, granted,
		    rd(gpu + GX_GDSCR_OFFSET));
	}
}

/* Pure-integer progressive poll curve for preemption thread (host-testable, FP_ARITH=0). */
static inline uint32_t
dada_gpu_preempt_poll_interval_us(bool in_flight, uint32_t streak, uint32_t base_us)
{
	uint32_t base = (base_us >= 25u && base_us <= PREEMPT_POLL_US) ? base_us : PREEMPT_POLL_US;

	if (base >= PREEMPT_POLL_US) {
		return PREEMPT_POLL_US;
	}
	if (in_flight) {
		if (streak < 2u) {
			return base;
		}
		if (streak < 5u) {
			uint32_t mid = base * 2u;
			return mid > 150u ? 150u : mid;
		}
		return PREEMPT_POLL_US;
	}
	if (streak < 4u) {
		uint32_t idle_poll = base * 2u;
		return idle_poll > 100u ? 100u : idle_poll;
	}
	return PREEMPT_POLL_US;
}

/* Pure-integer ringbuffer Normal-NC page-table coordinate helper (host-testable, FP_ARITH=0). */
static inline bool
dada_ring_nc_page_coords(uint32_t word_pos, uint32_t ring_words, uint32_t page_shift,
    uint32_t max_pages, uint32_t *out_page, uint32_t *out_byte_in_page)
{
	if (ring_words == 0u || word_pos >= ring_words || page_shift < 12u || page_shift > 16u ||
	    out_page == NULL || out_byte_in_page == NULL) {
		return false;
	}
	uint32_t page_bytes = 1u << page_shift;
	uint32_t byte_off = word_pos << 2;
	uint32_t pg = byte_off >> page_shift;
	if (pg >= max_pages) {
		return false;
	}
	*out_page = pg;
	*out_byte_in_page = byte_off & (page_bytes - 1u);
	return true;
}

/* Pure-integer selective wakeup predicate for priority-86 preempt_thread (host-testable, FP_ARITH=0):
 * suppresses >95% redundant kernel thread wakeups on steady-state fast Ring 0 frames while keeping
 * zero-delay wakeup for in-flight preemption, pending other-ring work, or active-floor boost/decay. */
static inline bool
dada_gpu_need_preempt_wake(uint32_t pstate, bool other_ring_busy, bool slow_submit_seen,
    uint32_t cur_speed, uint32_t last_req_speed, uint32_t active_floor_cfg,
    uint32_t min_idx, uint32_t lock_idx)
{
	if (pstate == PREEMPT_TRIGGERED || other_ring_busy) {
		return true;
	}
	if (slow_submit_seen && active_floor_cfg != 0u && lock_idx == 0u) {
		uint32_t heavy_target = active_floor_cfg + 2u;
		if (heavy_target < 9u) {
			heavy_target = 9u;
		}
		if (heavy_target > 10u) {
			heavy_target = 10u;
		}
		if (cur_speed < heavy_target) {
			return true;
		}
	}
	if (cur_speed > last_req_speed && min_idx == 0u && lock_idx == 0u) {
		return true;
	}
	return false;
}

/* Pure-integer idle wait timeout for priority-86 preempt_thread (host-testable, FP_ARITH=0):
 * - 50 ms while bright-screen active floor is held elevated (prevents 10 s sticky boost).
 * - 600,000 ms (10 min) during dark-screen / IFPC slumber with zero pending stats, cutting
 *   8-hour overnight priority-86 timer wakeups from 2,880 to 48 (-98.3%) with 0 us wake delay
 *   (submit_rings() explicitly wakes &preempt_poller whenever work arrives).
 * - 10,000 ms otherwise (bright-screen idle / periodic 10 s stats flush). */
static inline uint32_t
dada_gpu_preempt_idle_wait_ms(bool active_floor_held, bool slumbering, bool panel_dark,
    bool has_unreported_stats)
{
	if (active_floor_held) {
		return 50u;
	}
	if ((slumbering || panel_dark) && !has_unreported_stats) {
		return 600000u;
	}
	return 10000u;
}

/* Pure-integer speed selection when waking from idle_bw (host-testable, FP_ARITH=0):
 * caps dark-screen stray-submit wakes at OPP 1 (195 MHz / bus 1) so background dark-screen
 * submits never restore stale bright-screen 734-1100 MHz spikes; bright-screen wakes restore
 * last_req immediately for zero-hitch 120 Hz / 3D resume. */
static inline uint32_t
dada_gpu_idle_bw_wake_speed(uint32_t last_req, uint32_t cur_sp, bool panel_dark, uint32_t speed_count)
{
	if (speed_count <= 1u) {
		return 0u;
	}
	if (panel_dark) {
		return 1u;
	}
	if (last_req >= 1u && last_req < speed_count) {
		return last_req;
	}
	if (cur_sp >= 1u && cur_sp < speed_count) {
		return cur_sp;
	}
	return 1u;
}

static bool
preempt_poll(bool *completed_out)
{
	if (completed_out != NULL) {
		*completed_out = false;
	}
	if (!preempt_on || __atomic_load_n(&preempt_halted, __ATOMIC_ACQUIRE) ||
	    __atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE)) {
		return false;
	}
	if (preempt_state == PREEMPT_TRIGGERED) {
		uint64_t now = mach_absolute_time(), ns;
		uint32_t cntl = G(G8_CP_CONTEXT_SWITCH_CNTL);

		/* First poll after trigger: adaptive spin (Ring-0 up to 120 us, Ring-1 <=40 us) catches typical
		 * 55-110 us A830 GMEM CP switches without sleeping a full timer quantum, cutting tail jitter. */
		uint32_t spin_us = dada_gpu_preempt_spin_budget_us(gpu_preempt_spin_us, next_ring,
		    __atomic_load_n(&gpu_last_switch_us, __ATOMIC_RELAXED));
		if ((cntl & SWITCH_STOP) != 0 && !preempt_spun && spin_us != 0u) {
			uint64_t spin_limit = 0;

			preempt_spun = true;
			nanoseconds_to_absolutetime((uint64_t)spin_us * NSEC_PER_USEC, &spin_limit);
			while ((cntl & SWITCH_STOP) != 0 &&
			    !__atomic_load_n(&preempt_halted, __ATOMIC_ACQUIRE) &&
			    !__atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE)) {
				if (mach_absolute_time() - now >= spin_limit) {
					break;
				}
				__builtin_arm_yield();
				cntl = G(G8_CP_CONTEXT_SWITCH_CNTL);
			}
			now = mach_absolute_time();
		}
		absolutetime_to_nanoseconds(now - preempt_began, &ns);
		if (cntl & SWITCH_STOP) {
			if (ns < PREEMPT_WATCHDOG_S * NSEC_PER_SEC) {
				return true;
			}
			preempt_state = PREEMPT_FAULTED;
			preempt_stat.faulted++;
			__atomic_add_fetch(&gpu_total_preempt_faults, 1ull, __ATOMIC_RELAXED);
			say("gpu: PREEMPTION FAULTED: the switch from ring %u to ring %u is not over after %u s (cntl %08x, level "
			    "status %08x, int %08x); no more switches\n", cur_ring, next_ring, PREEMPT_WATCHDOG_S, cntl,
			    G(G8_CP_CONTEXT_SWITCH_LEVEL_STATUS), G(G8_RBBM_INT_0_STATUS));
			dada_gpu_report("preemption timed out");
			return false;
		}
		{
			uint32_t sw_us = preempt_complete_locked(now);
			__atomic_store_n(&gpu_last_switch_us, sw_us, __ATOMIC_RELAXED);
			if (sw_us <= DADA_PREEMPT_IDLE_CATCH_MAX_US) {
				gpu_inline_miss_streak = 0u;
				if (ring_idle(cur_ring ^ 1u)) {
					__atomic_store_n(&gpu_last_idle_switch_us, sw_us, __ATOMIC_RELAXED);
				}
			}
		}
		if (completed_out != NULL) {
			*completed_out = true;
		}
	}
	if (preempt_state != PREEMPT_NONE) {
		return false;                   /* (faulted) */
	}
	/* "retrigger preemption to avoid a deadlock", and the switch back once the current ring has nothing left */
	preempt_trigger();
	if (preempt_state == PREEMPT_TRIGGERED) {
		return true;
	}
	if (ring_idle(1u)) {
		__atomic_store_n(&gpu_r1_active_since_ns, 0ull, __ATOMIC_RELEASE);
	}
	for (uint32_t r = 0; r < RINGS; r++) {
		if (r != cur_ring && !ring_idle(r)) {
			return true;
		}
	}
	return false;
}

static void
preempt_say(void)
{
	uint64_t ns, longest, win;

	absolutetime_to_nanoseconds(preempt_stat.completed ? preempt_stat.switching / preempt_stat.completed : 0, &ns);
	absolutetime_to_nanoseconds(preempt_stat.longest, &longest);
	win = ++gpu_preempt_log_windows;
	if (!dada_gpu_should_log_preempt_window(win, preempt_stat.faulted,
	    preempt_stat.full[0] + preempt_stat.full[1], longest / 1000ull, gpu_log != 0)) {
		return;
	}
	say("gpu: preemption, 10 s: %u triggered, %u completed, %u faulted; a switch took %llu us on average, %llu at most; "
	    "submissions %u to ring 0, %u to ring 1 (%u, %u waited for room); now on ring %u%s\n", preempt_stat.triggered,
	    preempt_stat.completed, preempt_stat.faulted, ns / 1000, longest / 1000, preempt_stat.submitted[0],
	    preempt_stat.submitted[1], preempt_stat.full[0], preempt_stat.full[1], cur_ring,
	    preempt_state == PREEMPT_FAULTED ? " (FAULTED: no more switches)" : "");
}

static uint32_t gpu_current_active_floor(void);

/* Apply the same ceiling to burst wakeups and automatic floors. A zero
 * bound means unrestricted. Explicit min/lock policy is applied later. */
static inline uint32_t
gpu_auto_cap_idx(void)
{
	uint32_t top = GPU_SPEEDS > 1u ? GPU_SPEEDS - 1u : 1u;
	uint32_t cap = __atomic_load_n(&gpu_therm_cap_idx, __ATOMIC_ACQUIRE);
	uint32_t limit = __atomic_load_n(&gpu_max_idx, __ATOMIC_ACQUIRE);
	if (gpu_boot_cap_idx && gpu_boot_cap_idx < top) {
		top = gpu_boot_cap_idx;
	}
	if (cap && cap < top) {
		top = cap;
	}
	return limit && limit < top ? limit : top;
}
static bool gpu_apply_effective_speed(uint32_t requested);
static bool gpu_apply_effective_speed_ex(uint32_t requested, bool wake_idle_bw);

/* Lock-free hardware Ring-1 busy probe via Normal-NC fence scratch word (safe outside preempt_lock). */
static inline bool
gpu_r1_hw_busy(void)
{
	if (!preempt_on || !kept || !core_powered || !gmu_runs ||
	    __atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE)) {
		return false;
	}
	uint32_t last_r1 = __atomic_load_n(&last_ticket[1], __ATOMIC_ACQUIRE);
	if (last_r1 == 0u) {
		return false;
	}
	uint32_t done_r1 = scratch_read32(RING_FENCE_AT(1));
	return (int32_t)(done_r1 - last_r1) < 0;
}

static void
preempt_thread(__unused void *parameter, __unused wait_result_t result)
{
	uint32_t poll_streak = 0;
	uint64_t last_floor_chk = 0;

	for (;;) {
		uint64_t now, now_ns = 0, ns, deadline;
		bool again, completed = false, active_floor_held = false;
		bool floor_recheck_now = __atomic_exchange_n(&gpu_floor_recheck_pending, false, __ATOMIC_ACQ_REL);

		/* Rate-limited (>=20 ms) active-render floor check strictly OUTSIDE preempt_lock and BEFORE
		 * assert_wait_*() so HFI vote/mutex never nests under preempt_lock or clobbers thread wait state. */
		if (kept && core_powered && gmu_runs &&
		    !__atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE) &&
		    !__atomic_load_n(&gpu_idle_bw, __ATOMIC_ACQUIRE)) {
			uint64_t chk_now = mach_absolute_time(), chk_ns = 0, chk_now_ns = 0;
			uint32_t req = __atomic_load_n(&gpu_last_requested_speed, __ATOMIC_ACQUIRE);
			uint32_t cur = __atomic_load_n(&gpu_cur_speed, __ATOMIC_ACQUIRE);
			uint32_t min_i = __atomic_load_n(&gpu_min_idx, __ATOMIC_ACQUIRE);
			uint32_t lock_i = __atomic_load_n(&gpu_lock_idx, __ATOMIC_ACQUIRE);
			uint32_t top_sp = gpu_auto_cap_idx();
			absolutetime_to_nanoseconds(chk_now, &chk_now_ns);
			bool r1_hw_now = gpu_r1_hw_busy();
			bool r1_burst_due = (!gpu_panel_is_dark() && gpu_active_floor_cfg != 0u &&
			    lock_i == 0u && cur < top_sp &&
			    dada_gpu_r1_inflight_burst_active_v71(chk_now_ns,
			        __atomic_load_n(&gpu_r1_active_since_ns, __ATOMIC_ACQUIRE), r1_hw_now, false));

			absolutetime_to_nanoseconds(chk_now - last_floor_chk, &chk_ns);
			if (last_floor_chk == 0 || chk_ns >= 20u * NSEC_PER_MSEC || r1_burst_due || floor_recheck_now) {
				last_floor_chk = chk_now;
				uint32_t fl = gpu_current_active_floor();
				if ((fl > cur) || (cur > req && fl < cur && min_i == 0 && lock_i == 0)) {
					bool burst_up = (fl > cur && fl >= top_sp && !gpu_panel_is_dark());
					(void)gpu_apply_effective_speed_ex(req, false);
					cur = __atomic_load_n(&gpu_cur_speed, __ATOMIC_ACQUIRE);
					if (burst_up) {
						extern void hakios_dada_cpu_gpu_burst_hint(void) __attribute__((weak));
						if (hakios_dada_cpu_gpu_burst_hint != NULL) {
							hakios_dada_cpu_gpu_burst_hint();
						}
					}
				}
				if (cur > req && min_i == 0u && lock_i == 0u) {
					active_floor_held = true;
				}
			} else if (cur > req && min_i == 0u && lock_i == 0u) {
				active_floor_held = true;
			}
		}
		lck_mtx_lock(preempt_lock);
		gpu_poller_state = DADA_POLLER_RUNNING;
		gpu_poller_deadline_ns = 0ull;
		again = preempt_poll(&completed);
		now = mach_absolute_time();
		absolutetime_to_nanoseconds(now, &now_ns);
		gpu_reclaim_update_locked(now_ns, gpu_panel_is_dark(),
		    __atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE), false);
		absolutetime_to_nanoseconds(now - preempt_stat.since, &ns);
		if (ns >= 10 * NSEC_PER_SEC) {
			if (preempt_stat.submitted[0] + preempt_stat.submitted[1] != 0 || preempt_stat.faulted != 0) {
				preempt_say();
			}
			bzero(&preempt_stat, sizeof(preempt_stat));
			preempt_stat.since = now;
		}
		if (!again && __atomic_load_n(&gpu_floor_recheck_pending, __ATOMIC_ACQUIRE)) {
			lck_mtx_unlock(preempt_lock);
			continue;
		}
		if (again) {
			uint32_t poll_us;

			if (completed) {
				poll_streak = 0;
			}
			poll_us = dada_gpu_preempt_poll_interval_us(preempt_state == PREEMPT_TRIGGERED, poll_streak,
			    gpu_preempt_poll_us);
			if (poll_streak < 16u) {
				poll_streak++;
			}
			gpu_poller_state = DADA_POLLER_POLLING;
			gpu_poller_deadline_ns = now_ns + (uint64_t)poll_us * NSEC_PER_USEC;
			nanoseconds_to_absolutetime((uint64_t)poll_us * NSEC_PER_USEC, &deadline);
			assert_wait_deadline_with_leeway((event_t)&preempt_poller, THREAD_UNINT, TIMEOUT_URGENCY_SYS_CRITICAL,
			    now + deadline, 0);
		} else {
			bool has_stats = (preempt_stat.submitted[0] + preempt_stat.submitted[1] != 0u) ||
			    (preempt_stat.faulted != 0u);
			bool p_dark = gpu_panel_is_dark();
			uint32_t idle_wait_ms = dada_gpu_preempt_idle_wait_ms(active_floor_held,
			    __atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE), p_dark, has_stats);
			idle_wait_ms = dada_gpu_preempt_r1_watch_ms_w23e(idle_wait_ms, p_dark, !ring_idle(1u),
			    __atomic_load_n(&gpu_r1_active_since_ns, __ATOMIC_RELAXED), gpu_active_floor_cfg,
			    __atomic_load_n(&gpu_cur_speed, __ATOMIC_RELAXED), gpu_auto_cap_idx(),
			    __atomic_load_n(&gpu_lock_idx, __ATOMIC_RELAXED), GPU_SPEEDS);

			poll_streak = 0;
			gpu_poller_state = (idle_wait_ms <= DADA_GPU_R1_BURST_MS_W23E) ?
			    DADA_POLLER_R1_WATCH : DADA_POLLER_IDLE_SLEEP;
			gpu_poller_deadline_ns = now_ns + (uint64_t)idle_wait_ms * NSEC_PER_MSEC;
			assert_wait_timeout((event_t)&preempt_poller, THREAD_UNINT, idle_wait_ms, NSEC_PER_MSEC);
		}
		lck_mtx_unlock(preempt_lock);
		thread_block(THREAD_CONTINUE_NULL);
	}
}

/* a6xx_emit_set_pseudo_reg: where the CP saves this ring's state when it is switched away from, and the postamble */
static void
ring_pseudo_regs(uint32_t r)
{
	ring_command(CP_SET_PSEUDO_REG, 12);
	ring(PSEUDO_SMMU_INFO);                 /* "don't save SMMU, we write the record from the kernel instead" */
	ring(0);
	ring(0);
	ring(PSEUDO_NON_SECURE_SAVE_ADDR);      /* privileged and non secure buffer save */
	ring(CORE_RECORD_ADDRESS(r));
	ring(0);
	ring(PSEUDO_NON_PRIV_SAVE_ADDR);        /* user context buffer save, unused by the firmware */
	ring(0);
	ring(0);
	ring(PSEUDO_COUNTER);                   /* 0: off */
	ring(0);
	ring(0);
	ring_command(CP_SET_AMBLE, 3);          /* the postamble, run when switched away from (KMD_AMBLE_TYPE) */
	ring(CORE_POSTAMBLE_ADDRESS);
	ring(0);
	ring(postamble_words | KMD_AMBLE_TYPE << 20);
}

/* a6xx_flush_yield: "yield the floor on command completion" (no address to write, no interrupt) */
static void
ring_yield(uint32_t data)
{
	ring_command(CP_CONTEXT_SWITCH_YIELD, 4);
	ring(0);
	ring(0);
	ring(data);
	ring(0);
}

/* Enable Normal-NC (Write-Combined) mapping for ring r after boot ring_run() finishes. */
static bool
ring_enable_nc(uint32_t r)
{
	if (r >= RINGS) {
		return false;
	}
	if (__atomic_load_n(&ring_nc_ready[r], __ATOMIC_ACQUIRE)) {
		return true;
	}
	const struct gpu_block *blk = ring_blocks[r];
	if (blk == NULL || blk->memory == 0 || blk->size != CORE_RING_SIZE) {
		return false;
	}
	uint32_t psize = (uint32_t)PAGE_SIZE;
	if (psize < 4096u || psize > CORE_RING_SIZE || (psize & (psize - 1u)) != 0u ||
	    (CORE_RING_SIZE & (psize - 1u)) != 0u) {
		return false;
	}
	uint32_t npages = CORE_RING_SIZE / psize;
	if (npages == 0u || npages > RING_NC_MAX_PAGES) {
		return false;
	}
	uint32_t shift = 12u;
	while ((1u << shift) < psize && shift < 16u) {
		shift++;
	}
	if ((1u << shift) != psize) {
		return false;
	}
	/* Clean+invalidate WB alias BEFORE enabling Normal-NC so zero stale/dirty WB lines remain. */
	to_memory(blk->memory, blk->size);
	vm_offset_t flat = block_uncached(blk);
	if (flat != 0) {
		ring_nc_flat[r] = flat;
		for (uint32_t p = 0; p < npages; p++) {
			ring_nc_pages[r][p] = flat + (vm_offset_t)p * psize;
		}
	} else {
		for (uint32_t p = 0; p < npages; p++) {
			uint64_t pa = kvtophys(blk->memory + (vm_offset_t)p * psize);
			if (pa == 0) {
				return false;
			}
			vm_offset_t va = ml_io_map_wcomb(pa, psize);
			if (va == 0) {
				return false;
			}
			ring_nc_pages[r][p] = va;
		}
		ring_nc_flat[r] = 0;
	}
	ring_nc_page_shift = shift;
	__atomic_store_n(&ring_nc_ready[r], true, __ATOMIC_RELEASE);
	if (ring_cur_idx == r) {
		ring_write_ptr = (volatile uint32_t *)ring_nc_flat[r];
	}
	return true;
}

/* Flush only the ringbuffer range [start_word, end_word) written for this submission (supports wrap-around).
 * On Normal-NC rings, WC stores bypass CPU caches and only need a single Full-System store barrier (dsb st). */
static void
ring_flush_block_range(uint32_t r, const struct gpu_block *blk, uint32_t start_word, uint32_t end_word)
{
	if (r < RINGS && __atomic_load_n(&ring_nc_ready[r], __ATOMIC_ACQUIRE)) {
		__asm__ volatile ("dsb st" ::: "memory");
		__atomic_add_fetch(&ring_nc_submits, 1ull, __ATOMIC_RELAXED);
		return;
	}
	uint32_t off[2], len[2];
	uint32_t spans = dada_ring_flush_spans(start_word, end_word, RING_WORDS, off, len);

	for (uint32_t i = 0; i < spans; i++) {
		to_memory_clean_range(blk->memory + off[i], len[i]);
	}
	if (spans != 0u) {
		__asm__ volatile ("dsb sy" ::: "memory");
	}
	__atomic_add_fetch(&ring_partial_flushes, 1ull, __ATOMIC_RELAXED);
}

/* the ring's new wptr to the core if it is the current ring and no switch is in flight (a6xx_flush), else for later */
static void
ring_flush(uint32_t r, uint32_t start_word)
{
	ring_flush_block_range(r, ring_blocks[r], start_word, *ring_ats[r]);
	if (!preempt_in_flight() && cur_ring == r) {
		Gw(G8_CP_RB_WPTR, *ring_ats[r]);
	} else {
		restore_wptr[r] = true;
	}
}

/*
 * a8xx_patch_pwrup_reglist (and the A830's three lists, a8xx_catalog.c): the registers the command processor writes
 * back after power collapse and preemption, with their values now. ME_INIT was told where this list is (bit 8, "the
 * register init list with the spinlock") and found it empty, which is all it has been without preemption.
 */
static const uint32_t pwrup_ifpc[] = {
	G8_RBBM_NC_MODE_CNTL, G8_RBBM_SLICE_INTERFACE_HANG_INT_CNTL, G8_RBBM_SLICE_NC_MODE_CNTL, G8_SP_NC_MODE_CNTL,
	G8_SP_HLSQ_LPAC_GMEM_RANGE_MIN, G8_SP_HLSQ_LPAC_GMEM_RANGE_MIN + 1, G8_SP_CHICKEN_BITS_1, G8_SP_CHICKEN_BITS_2,
	G8_SP_CHICKEN_BITS_3, G8_SP_PERFCTR_SHADER_MASK, G8_SP_HLSQ_DBG_ECO_CNTL, G8_CP_INTERRUPT_STATUS_MASK_GLOBAL,
	G8_RBBM_PERFCTR_CNTL,
};
static const uint32_t pwrup_preemption[] = {
	G8_UCHE_MODE_CNTL, G8_UCHE_VARB_IDLE_TIMEOUT, G8_UCHE_GBIF_GX_CONFIG, G8_UCHE_CACHE_WAYS, G8_UCHE_CCHE_MODE_CNTL,
	G8_UCHE_CCHE_CACHE_WAYS, G8_UCHE_CCHE_GC_GMEM_RANGE_MIN, G8_UCHE_CCHE_GC_GMEM_RANGE_MIN + 1,
	G8_UCHE_CCHE_LPAC_GMEM_RANGE_MIN, G8_UCHE_CCHE_LPAC_GMEM_RANGE_MIN + 1, G8_UCHE_CCHE_TRAP_BASE,
	G8_UCHE_CCHE_TRAP_BASE + 1, G8_UCHE_CCHE_WRITE_THRU_BASE, G8_UCHE_CCHE_WRITE_THRU_BASE + 1, G8_UCHE_HW_DBG_CNTL,
	G8_UCHE_WRITE_THRU_BASE, G8_UCHE_WRITE_THRU_BASE + 1, G8_UCHE_TRAP_BASE, G8_UCHE_TRAP_BASE + 1, G8_UCHE_CLIENT_PF,
	G8_VSC_KMD_DBG_ECO_CNTL, G8_RB_CMP_NC_MODE_CNTL, G8_SP_HLSQ_TIMEOUT_THRESHOLD_DP, G8_SP_HLSQ_GC_GMEM_RANGE_MIN,
	G8_SP_HLSQ_GC_GMEM_RANGE_MIN + 1, G8_SP_READ_SEL, G8_TPL1_NC_MODE_CNTL, G8_TPL1_DBG_ECO_CNTL, G8_TPL1_DBG_ECO_CNTL1,
};
#define PIPE_AQE0               4
#define PIPE_AQE1               5
#define PIPE_DDE_BR             6
#define ALL_PIPES               (B(PIPE_BR) | B(PIPE_BV) | B(PIPE_LPAC) | B(PIPE_AQE0) | B(PIPE_AQE1) | B(PIPE_DDE_BR) | \
	                         B(PIPE_DDE_BV))
static const struct {
	uint32_t reg, pipes;
} pwrup_dynamic[] = {
	{ G8_CP_HW_FAULT_STATUS_MASK_PIPE, ALL_PIPES },
	{ G8_CP_INTERRUPT_STATUS_MASK_PIPE, ALL_PIPES },
	{ G8_CP_PROTECT_CNTL_PIPE, B(PIPE_BR) | B(PIPE_BV) | B(PIPE_LPAC) },
	{ G8_CP_PROTECT_PIPE(15), B(PIPE_BR) | B(PIPE_BV) | B(PIPE_LPAC) },
	{ G8_GRAS_TSEFE_DBG_ECO_CNTL, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_GRAS_NC_MODE_CNTL, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_GRAS_DBG_ECO_CNTL, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_RB_CCU_CNTL, B(PIPE_BR) },
	{ G8_RB_CCU_DBG_ECO_CNTL, B(PIPE_BR) },
	{ G8_RB_CCU_NC_MODE_CNTL, B(PIPE_BR) },
	{ G8_RB_CMP_NC_MODE_CNTL, B(PIPE_BR) },
	{ G8_RB_RESOLVE_PREFETCH_CNTL, B(PIPE_BR) },
	{ G8_RB_CMP_DBG_ECO_CNTL, B(PIPE_BR) },
	{ G8_RB_GC_GMEM_PROTECT, B(PIPE_BR) },
	{ G8_RB_CONTEXT_SWITCH_GMEM_SAVE_RESTORE_ENABLE, B(PIPE_BR) },
	{ G8_VPC_FLATSHADE_MODE_CNTL, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_CHICKEN_BITS_1, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_CHICKEN_BITS_2, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_CHICKEN_BITS_3, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_CHICKEN_BITS_4, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_AUTO_VERTEX_STRIDE, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_VIS_STREAM_CNTL, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_PC_CONTEXT_SWITCH_STABILIZE_CNTL_1, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_VFD_CB_BV_THRESHOLD, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_VFD_CB_BR_THRESHOLD, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_VFD_CB_BUSY_REQ_CNT, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_VFD_CB_LP_REQ_CNT, B(PIPE_BR) | B(PIPE_BV) },
	{ G8_VFD_DBG_ECO_CNTL, B(PIPE_BR) | B(PIPE_BV) },
};

static void
preempt_pwrup_list(uint32_t *ifpc, uint32_t *preemption, uint32_t *dynamic)
{
	volatile uint32_t *lock = (volatile uint32_t *)core_pwrup.memory;      /* struct cpu_gpu_lock */
	volatile uint32_t *dest = lock + 4;                                    /* its regs[] */

	aperture(PIPE_NONE);
	lock[0] = lock[1] = lock[2] = 0;                                        /* gpu_req, cpu_req, turn */
	*ifpc = sizeof(pwrup_ifpc) / sizeof(pwrup_ifpc[0]) + G8_CP_PROTECT_GLOBAL_LEN;
	for (unsigned i = 0; i < sizeof(pwrup_ifpc) / sizeof(pwrup_ifpc[0]); i++) {
		*dest++ = pwrup_ifpc[i];
		*dest++ = G(pwrup_ifpc[i]);
	}
	for (unsigned i = 0; i < G8_CP_PROTECT_GLOBAL_LEN; i++) {
		*dest++ = G8_CP_PROTECT_GLOBAL(i);
		*dest++ = G(G8_CP_PROTECT_GLOBAL(i));
	}
	*preemption = sizeof(pwrup_preemption) / sizeof(pwrup_preemption[0]) + 20;
	for (unsigned i = 0; i < sizeof(pwrup_preemption) / sizeof(pwrup_preemption[0]); i++) {
		*dest++ = pwrup_preemption[i];
		*dest++ = G(pwrup_preemption[i]);
	}
	for (unsigned i = 0; i < 20; i++) {
		*dest++ = G8_TPL1_BICUBIC_WEIGHTS_TABLE(i);
		*dest++ = G(G8_TPL1_BICUBIC_WEIGHTS_TABLE(i));
	}
	/* (aperture, register, value) for each pipe the register is in; read through slice 0's aperture */
	*dynamic = 0;
	for (uint32_t pipe = PIPE_BR; pipe <= PIPE_DDE_BV; pipe++) {
		for (unsigned i = 0; i < sizeof(pwrup_dynamic) / sizeof(pwrup_dynamic[0]); i++) {
			if (!(pwrup_dynamic[i].pipes & B(pipe))) {
				continue;
			}
			aperture(pipe);
			*dest++ = pipe << 12;
			*dest++ = pwrup_dynamic[i].reg;
			*dest++ = G(pwrup_dynamic[i].reg);
			(*dynamic)++;
		}
	}
	aperture(PIPE_NONE);
	lock[3] = *ifpc | *preemption << 8 | *dynamic << 16;                    /* ifpc_list_len, preemption_list_len, dynamic_list_len */
	to_memory(core_pwrup.memory, core_pwrup.size);
}

/*
 * a6xx_preempt_init + preempt_init_ring, a8xx_preempt_hw_init, the power-up list, and a8xx_preempt_start (the last
 * step of a8xx hw_init, on ring 0: protection off, the pseudo registers, a yield), once the core takes commands and is
 * out of secure mode. Anything failing before the core is told of the second ring leaves one ring, as before
 * (Linux: "preemption init failed, disabling preemption").
 */
static void
preempt_setup(void)
{
	struct cp_smmu_info *info;
	volatile uint32_t *postamble;
	uint32_t ifpc, preemption, dynamic, count = 0;
	thread_t thread;

	if (gpu_log != 0) {
		say("preemption (dadagpu_preempt=%u): ring 1 at %#x, records at %#x and %#x (%u KB each, privileged), SMMU "
		    "information at %#x (%s), postamble at %#x%s; IB1LIST markers %s\n", gpu_preempt_arg, CORE_RING1_ADDRESS,
		    CORE_RECORD_ADDRESS(0), CORE_RECORD_ADDRESS(1), PREEMPT_RECORD_SIZE / 1024, CORE_SMMU_INFO_ADDRESS,
		    gpu_preempt_arg == 2 ? "given to the core at each switch" : "not given: no table switch", CORE_POSTAMBLE_ADDRESS,
		    gpu_preempt_post ? "" : " (a NOP: dadagpu_preempt_post=0)",
		    gpu_preempt_ib ? "on" : "off (dadagpu_preempt_ib=0: switches between submissions only)");
	}
	if (!block_new(&core_space, &core_ring1, CORE_RING1_ADDRESS, CORE_RING_SIZE, PTE_CORE) ||
	    !block_new(&core_space, &core_smmu_info, CORE_SMMU_INFO_ADDRESS, 0x1000u * RINGS, PTE_GMU | PTE_READ_ONLY) ||
	    !block_new(&core_space, &core_postamble, CORE_POSTAMBLE_ADDRESS, 0x1000u, PTE_GMU | PTE_READ_ONLY) ||
	    !block_new(&core_space, &core_record[0], CORE_RECORD_ADDRESS(0), PREEMPT_RECORD_SIZE, PTE_GMU) ||
	    !block_new(&core_space, &core_record[1], CORE_RECORD_ADDRESS(1), PREEMPT_RECORD_SIZE, PTE_GMU)) {
		say("preemption: no memory for it: one ring, as before\n");
		return;
	}
	space_commit(&core_space);
	preempt_group = lck_grp_alloc_init("dada gpu preemption", LCK_GRP_ATTR_NULL);
	preempt_lock = lck_mtx_alloc_init(preempt_group, LCK_ATTR_NULL);

	for (uint32_t r = 0; r < RINGS; r++) {
		struct preempt_record *record = (struct preempt_record *)core_record[r].memory;

		info = (struct cp_smmu_info *)(core_smmu_info.memory + 0x1000u * r);
		info->magic = SMMU_INFO_MAGIC;
		info->ttbr0 = core_space.tables[0].phys;        /* the one address space's tables */
		info->asid = 0xdecafbad;                        /* (Linux's) */
		info->context_idr = 0;
		record->magic = PREEMPT_RECORD_MAGIC;
		record->info = 0;
		record->data = 0;
		record->rptr = 0;
		record->wptr = 0;
		record->cntl = 12u | 2u << 8;                   /* MSM_GPU_RB_CNTL_DEFAULT, as CP_RB_CNTL */
		record->rbase = r == 0 ? CORE_RING_ADDRESS : CORE_RING1_ADDRESS;
		record->counter = 0;
		record->rptr_addr = CORE_SCRATCH_ADDRESS + RPTR_AT(r);
		record->bv_rptr_addr = CORE_SCRATCH_ADDRESS + RPTR_AT(r) + 0x40;
		to_memory(core_record[r].memory, 4096);
	}
	to_memory(core_smmu_info.memory, core_smmu_info.size);

	/* preempt_prepare_postamble (a8xx): the performance counters' SRAM cleared, and waited for */
	postamble = (volatile uint32_t *)core_postamble.memory;
	postamble[count++] = 7u << 28 | 3 | odd_parity(3) << 15 | CP_REG_RMW << 16 | odd_parity(CP_REG_RMW) << 23;
	postamble[count++] = G8_RBBM_PERFCTR_SRAM_INIT_CMD;
	postamble[count++] = 0;
	postamble[count++] = 1;
	postamble[count++] = 7u << 28 | 6 | odd_parity(6) << 15 | CP_WAIT_REG_MEM << 16 | odd_parity(CP_WAIT_REG_MEM) << 23;
	postamble[count++] = 3;                                 /* WRITE_EQ, of a register */
	postamble[count++] = G8_RBBM_PERFCTR_SRAM_INIT_STATUS;
	postamble[count++] = 0;
	postamble[count++] = 1;                                 /* ref */
	postamble[count++] = 1;                                 /* mask */
	postamble[count++] = 0;                                 /* delay loop cycles */
	postamble_words = count;
	if (!gpu_preempt_post) {
		/* preempt_disable_postamble (Linux: while sysprof is on): "a NOP that covers the whole buffer" */
		postamble[0] = 7u << 28 | (count - 1) | odd_parity(count - 1) << 15 | CP_NOP << 16 | odd_parity(CP_NOP) << 23;
	}
	to_memory(core_postamble.memory, core_postamble.size);

	/* a8xx_preempt_hw_init: each record from the ring as it stands, "no table switch", GMEM save/restore, ring 0 current */
	for (uint32_t r = 0; r < RINGS; r++) {
		struct preempt_record *record = (struct preempt_record *)core_record[r].memory;

		record->wptr = 0;
		record->rptr = 0;
		record->rptr_addr = CORE_SCRATCH_ADDRESS + RPTR_AT(r);
		record->info = 0;
		record->data = 0;
		record->rbase = r == 0 ? CORE_RING_ADDRESS : CORE_RING1_ADDRESS;
		to_memory(core_record[r].memory, PAGE_SIZE);
		uint64_t rec_pa = kvtophys(core_record[r].memory);
		core_record_nc[r] = rec_pa != 0 ? ml_io_map_wcomb(rec_pa, PAGE_SIZE) : 0;
	}
	Gw64(G8_CP_CONTEXT_SWITCH_SMMU_INFO, 0);
	aperture(PIPE_BR);
	Gw(G8_RB_CONTEXT_SWITCH_GMEM_SAVE_RESTORE_ENABLE, 1);
	aperture(PIPE_NONE);
	preempt_state = PREEMPT_NONE;
	cur_ring = 0;
	ring1_at = 0;

	preempt_pwrup_list(&ifpc, &preemption, &dynamic);
	if (gpu_log != 0) {
		say("preemption: power-up list: %u IFPC registers, %u preemption registers, %u (pipe, register) pairs\n", ifpc,
		    preemption, dynamic);
	}

	/* a8xx_preempt_start, on ring 0 */
	ring_select(0);
	ring_command(CP_SET_PROTECTED_MODE, 1);
	ring(0);
	ring_pseudo_regs(0);
	ring_yield(0);
	if (!ring_run("take the second ring (a8xx_preempt_start)")) {
		say("preemption: the core did not get through a8xx_preempt_start: one ring, as before (it may be stuck)\n");
		return;
	}
	preempt_stat.since = mach_absolute_time();
	/* Elevate preemption poller to priority 86 (above display presenter 85, below touch 92). */
	if (kernel_thread_start_priority(preempt_thread, NULL, 86, &thread) != KERN_SUCCESS) {
		say("preemption: no thread to look after it: one ring, as before\n");
		return;
	}
	thread_set_thread_name(thread, "dada gpu preempt");
	thread_deallocate(thread);
	preempt_on = true;
	say("TWO RINGS, PREEMPTION ON: ring 0 for backboardd, ring 1 for everybody else (on ring %u; ring 0 rptr %u, its "
	    "shadow %u, wptr %u; ring 1's shadow %u)\n", cur_ring, G(G8_CP_RB_RPTR), scratch_word(RPTR_AT(0)), ring_at,
	    scratch_word(RPTR_AT(1)));
}

/*
 * a7xx_submit with preemption (gpu->nr_rings > 1), to ring `submit_ring`: as dada_gpu_submit below, and also the pseudo
 * registers, the IB1LIST markers around the command buffers (where the core may switch away in the middle of a
 * submission: Linux emits them for a queue with MSM_SUBMITQUEUE_ALLOW_PREEMPT; boot-arg dadagpu_preempt_ib=0 leaves them
 * out, and then the core switches only between submissions), each ring's own fence and timestamps, and a yield at the
 * end; then a8xx_preempt_trigger.
 */
static uint32_t
submit_rings(const uint64_t *addresses, const uint32_t *words, uint32_t count)
{
	uint32_t r = submit_ring, wanted = 96 + 4 * count, room = 0, ticket, slot;

	submit_ring = 0;
	__atomic_add_fetch(&gpu_submit_inflight, 1u, __ATOMIC_SEQ_CST);
	/* Wake GX IFPC slumber BEFORE restoring HFI perf/bus vote so GMU/GX order matches governor wake. */
	if (__atomic_load_n(&gpu_slumbering, __ATOMIC_SEQ_CST)) {
		lck_mtx_lock(preempt_lock);
		if (__atomic_load_n(&gpu_slumbering, __ATOMIC_SEQ_CST)) {
			gpu_oob_wake_locked();
		}
		lck_mtx_unlock(preempt_lock);
	}
	bool r1_launch_now = false;
	if (r == 1u) {
		uint64_t pre_ns = gpu_now_ns();
		uint64_t prev_r1_ns = __atomic_exchange_n(&gpu_last_r1_submit_ns, pre_ns, __ATOMIC_ACQ_REL);
		if (dada_gpu_r1_cold_launch_needed_v70(r, gpu_panel_is_dark(), pre_ns, prev_r1_ns,
		    gpu_active_floor_cfg, __atomic_load_n(&gpu_cur_speed, __ATOMIC_ACQUIRE),
		    gpu_auto_cap_idx(), __atomic_load_n(&gpu_lock_idx, __ATOMIC_ACQUIRE), GPU_SPEEDS)) {
			__atomic_store_n(&gpu_last_r1_launch_ns, pre_ns, __ATOMIC_RELEASE);
			r1_launch_now = true;
		}
	}
	if (__atomic_load_n(&gpu_idle_bw, __ATOMIC_SEQ_CST)) {
		extern bool hakios_dada_gpu_set_idle_bw(bool idle);
		(void)hakios_dada_gpu_set_idle_bw(false);
	}
	if (r1_launch_now && kept && core_powered && gmu_runs &&
	    !__atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE) &&
	    !__atomic_load_n(&gpu_idle_bw, __ATOMIC_ACQUIRE)) {
		uint32_t cur_now = __atomic_load_n(&gpu_cur_speed, __ATOMIC_ACQUIRE);
		uint32_t top_sp = gpu_auto_cap_idx();
		if (cur_now < top_sp) {
			(void)gpu_apply_effective_speed_ex(
			    __atomic_load_n(&gpu_last_requested_speed, __ATOMIC_ACQUIRE), false);
		}
	}
	lck_mtx_lock(preempt_lock);
	if (__atomic_load_n(&gpu_slumbering, __ATOMIC_SEQ_CST)) {
		gpu_oob_wake_locked();
	}
	for (int i = 0; i < 20000; i++) {
		room = (ring_rptr(r) + RING_WORDS - *ring_ats[r] - 1) % RING_WORDS;
		if (room >= wanted) {
			break;
		}
		if (i == 0) {
			preempt_stat.full[r]++;
		}
		/* (a ring that is not the current one empties only once the poll thread has switched to it) */
		lck_mtx_unlock(preempt_lock);
		thread_wakeup((event_t)&preempt_poller);
		sleep_us(100);
		lck_mtx_lock(preempt_lock);
	}
	if (room < wanted) {
		lck_mtx_unlock(preempt_lock);
		__atomic_sub_fetch(&gpu_submit_inflight, 1u, __ATOMIC_SEQ_CST);
		return 0;
	}
	uint64_t prev_mid_ns = __atomic_load_n(&gpu_last_mid_ns, __ATOMIC_RELAXED);
	uint64_t prev_heavy_ns = __atomic_load_n(&gpu_last_heavy_ns, __ATOMIC_RELAXED);
	uint64_t prev_burst_ns = __atomic_load_n(&gpu_last_burst_ns, __ATOMIC_RELAXED);
	times_add();
	uint64_t cur_mid_ns = __atomic_load_n(&gpu_last_mid_ns, __ATOMIC_RELAXED);
	uint64_t cur_heavy_ns = __atomic_load_n(&gpu_last_heavy_ns, __ATOMIC_RELAXED);
	uint64_t cur_burst_ns = __atomic_load_n(&gpu_last_burst_ns, __ATOMIC_RELAXED);
	bool mid_hit = (cur_mid_ns != prev_mid_ns);
	bool heavy_hit = (cur_heavy_ns != prev_heavy_ns);
	bool burst_hit = (cur_burst_ns != prev_burst_ns);
	bool slow_seen = mid_hit || heavy_hit || burst_hit;
	ticket = fence + 1;
	if ((ticket & 1) != r) {
		ticket++;
	}
	if (ticket == 0) {
		ticket = 2;                     /* (ring 0's after 0xffffffff: 0 names no submission) */
	}
	bool r1_idle_before = (r == 1u) && ring_idle(1u);
	fence = ticket;
	__atomic_store_n(&last_ticket[r], ticket, __ATOMIC_RELEASE);
	{
		uint32_t cur_rc = ring_count[r];
		slot = cur_rc % TIMES;
		slot_ticket[r][slot] = ticket;
		slot_pid[r][slot] = proc_selfpid();
		if (core_scratch_nc != 0) {
			volatile uint64_t *slot_ts = (volatile uint64_t *)(core_scratch_nc + RING_TIMES_AT(r));
			slot_ts[2 * slot] = 0ull;
			slot_ts[2 * slot + 1] = 0ull;
			__asm__ volatile ("dmb st" ::: "memory");
		}
		__atomic_store_n(&slot_preempt_gen[r][slot],
		    __atomic_load_n(&gpu_total_preempts, __ATOMIC_RELAXED), __ATOMIC_RELAXED);
		__atomic_store_n(&slot_r0_ticks[r][slot],
		    __atomic_load_n(&gpu_r0_ticks, __ATOMIC_RELAXED), __ATOMIC_RELAXED);
		/* Publish ring_count AFTER slot_ticket, slot_ts, slot_preempt_gen & slot_r0_ticks so lock-free busy_us reader never observes stale metadata. */
		__atomic_store_n(&ring_count[r], cur_rc + 1u, __ATOMIC_RELEASE);
	}
	preempt_stat.submitted[r]++;
	__atomic_add_fetch(&gpu_total_submits[r], 1ull, __ATOMIC_RELAXED);

	uint32_t start_pos = *ring_ats[r];
	ring_select(r);
	ring_thread(SYNC_THREADS | THREAD_BR);
	ring_pseudo_regs(r);
	ring_command(CP_REG_TO_MEM, 3);
	ring(G8_CP_ALWAYS_ON_COUNTER | 2u << 18 | 1u << 30);
	ring(CORE_SCRATCH_ADDRESS + RING_TIMES_AT(r) + 16 * slot);
	ring(0);
	ring_thread(THREAD_BOTH);
	ring_command(CP_SET_MARKER, 1);
	ring(MARKER_IFPC_OFF);
	if (gpu_preempt_ib) {
		ring_command(CP_SET_MARKER, 1);
		ring(MARKER_IB1LIST_START);
	}
	for (uint32_t i = 0; i < count; i++) {
		ring_command(CP_INDIRECT_BUFFER, 3);
		ring((uint32_t)addresses[i]);
		ring((uint32_t)(addresses[i] >> 32));
		ring(words[i]);
	}
	if (gpu_preempt_ib) {
		ring_command(CP_SET_MARKER, 1);
		ring(MARKER_IB1LIST_END);
	}
	ring_register(G8_CP_SCRATCH_GLOBAL(2), ticket);
	ring_thread(THREAD_BR);
	ring_command(CP_EVENT_WRITE7, 1);
	ring(CCU_INVALIDATE_DEPTH);
	ring_command(CP_EVENT_WRITE7, 1);
	ring(CCU_INVALIDATE_COLOR);
	ring_thread(THREAD_BV);
	ring_command(CP_EVENT_WRITE7, 4);
	ring(CACHE_CLEAN | 1u << 27);
	ring(CORE_SCRATCH_ADDRESS + RING_FENCE_AT(r) + 8);
	ring(0);
	ring(ticket);
	ring_thread(THREAD_BR);
	ring_command(CP_WAIT_TIMESTAMP, 4);
	ring(0);
	ring(CORE_SCRATCH_ADDRESS + RING_FENCE_AT(r) + 8);
	ring(0);
	ring(ticket);
	ring_command(CP_REG_TO_MEM, 3);
	ring(G8_CP_ALWAYS_ON_COUNTER | 2u << 18 | 1u << 30);
	ring(CORE_SCRATCH_ADDRESS + RING_TIMES_AT(r) + 16 * slot + 8);
	ring(0);
	ring_command(CP_EVENT_WRITE7, 4);
	ring(CACHE_CLEAN | 1u << 27);
	ring(CORE_SCRATCH_ADDRESS + RING_FENCE_AT(r));
	ring(0);
	ring(ticket);
	ring_thread(THREAD_BOTH);
	ring_command(CP_SET_MARKER, 1);
	ring(MARKER_IFPC_ON);
	ring_yield(1);
	ring_select(0);
	ring_flush(r, start_pos);
	bool panel_dark = gpu_panel_is_dark();
	uint64_t sub_ns = gpu_now_ns();
	bool r1_armed_now = false;
	{
		__atomic_store_n(&gpu_last_submit_ns, sub_ns, __ATOMIC_RELEASE);
		if (r == 0u) {
			__atomic_store_n(&gpu_last_r0_submit_ns, sub_ns, __ATOMIC_RELEASE);
		} else {
			if (cur_ring == 0u && gpu_r1_wait_start_ns == 0ull) {
				gpu_r1_wait_start_ns = sub_ns;
			}
			if (r1_idle_before) {
				uint64_t prev_since = __atomic_exchange_n(&gpu_r1_active_since_ns, sub_ns, __ATOMIC_ACQ_REL);
				r1_armed_now = (prev_since == 0ull);
			} else if (__atomic_load_n(&gpu_r1_active_since_ns, __ATOMIC_RELAXED) == 0ull) {
				__atomic_store_n(&gpu_r1_active_since_ns, sub_ns, __ATOMIC_RELEASE);
				r1_armed_now = true;
			}
		}
		gpu_reclaim_update_locked(sub_ns, panel_dark, false, true);
	}
	bool pre_idle_switch = (preempt_state == PREEMPT_NONE) && ring_idle(cur_ring);
	preempt_trigger();
	{
		uint32_t prev_sw = __atomic_load_n(&gpu_last_switch_us, __ATOMIC_RELAXED);
		uint32_t base_spin = dada_gpu_inline_preempt_spin_us_ex(r, preempt_state, cur_ring, next_ring,
		    gpu_preempt_spin_us, prev_sw, panel_dark);
		uint32_t prev_idle_sw = __atomic_load_n(&gpu_last_idle_switch_us, __ATOMIC_RELAXED);
		uint32_t inline_spin = dada_gpu_inline_idle_switch_spin_us_w23(base_spin, preempt_state,
		    pre_idle_switch, gpu_preempt_spin_us, prev_idle_sw, panel_dark, gpu_poller_state,
		    gpu_inline_miss_streak);
		if (inline_spin != 0u) {
			uint64_t t0 = mach_absolute_time(), lim = 0;
			uint32_t cntl = G(G8_CP_CONTEXT_SWITCH_CNTL);

			nanoseconds_to_absolutetime((uint64_t)inline_spin * NSEC_PER_USEC, &lim);
			while ((cntl & SWITCH_STOP) != 0u &&
			    !__atomic_load_n(&preempt_halted, __ATOMIC_ACQUIRE) &&
			    !__atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE)) {
				if (mach_absolute_time() - t0 >= lim) {
					break;
				}
				__builtin_arm_yield();
				cntl = G(G8_CP_CONTEXT_SWITCH_CNTL);
			}
			if ((cntl & SWITCH_STOP) == 0u) {
				uint32_t sw_us = preempt_complete_locked(mach_absolute_time());
				__atomic_store_n(&gpu_last_switch_us, sw_us, __ATOMIC_RELAXED);
				if (pre_idle_switch) {
					__atomic_store_n(&gpu_last_idle_switch_us, sw_us, __ATOMIC_RELAXED);
				}
				gpu_inline_miss_streak = 0u;
				__atomic_add_fetch(&gpu_inline_preempts, 1ull, __ATOMIC_RELAXED);
			} else if (pre_idle_switch && gpu_inline_miss_streak < 8u) {
				gpu_inline_miss_streak++;
			}
		}
	}
	bool other_busy = !ring_idle(cur_ring ^ 1u);
	uint32_t cur_sp = __atomic_load_n(&gpu_cur_speed, __ATOMIC_RELAXED);
	uint32_t req_sp = __atomic_load_n(&gpu_last_requested_speed, __ATOMIC_RELAXED);
	uint32_t min_sp = __atomic_load_n(&gpu_min_idx, __ATOMIC_RELAXED);
	uint32_t lock_sp = __atomic_load_n(&gpu_lock_idx, __ATOMIC_RELAXED);
	uint32_t auto_cap = gpu_auto_cap_idx();
	bool need_wake = dada_gpu_need_preempt_wake(preempt_state, other_busy, slow_seen && !panel_dark,
	    cur_sp, req_sp, gpu_active_floor_cfg, min_sp, lock_sp);
	bool emit_wake = dada_gpu_should_emit_preempt_wake(need_wake, preempt_state, other_busy,
	    mid_hit, heavy_hit, panel_dark, cur_sp, req_sp, gpu_active_floor_cfg, auto_cap,
	    min_sp, lock_sp, sub_ns, cur_mid_ns, cur_heavy_ns, gpu_active_hold_ms,
	    gpu_last_preempt_wake_ns, gpu_last_floor_wake_ns);
	if (!emit_wake && !panel_dark && burst_hit && gpu_active_floor_cfg != 0u && lock_sp == 0u) {
		if (cur_sp < auto_cap && (gpu_last_floor_wake_ns == 0ull || sub_ns < gpu_last_floor_wake_ns ||
		    (sub_ns - gpu_last_floor_wake_ns) >= DADA_WAKE_FLOOR_UP_COALESCE_NS)) {
			emit_wake = true;
		}
	}
	bool r1_cold_only = false;
	if (!emit_wake && dada_gpu_r1_cold_wake_needed_w23e(r, panel_dark, r1_armed_now,
	    gpu_active_floor_cfg, cur_sp, auto_cap, lock_sp, GPU_SPEEDS, sub_ns,
	    gpu_last_floor_wake_ns, DADA_WAKE_FLOOR_UP_COALESCE_NS)) {
		emit_wake = true;
		r1_cold_only = true;
	}
	bool raw_emit_wake = emit_wake;
	bool floor_due = (gpu_last_floor_wake_ns == 0ull || sub_ns < gpu_last_floor_wake_ns ||
	    (sub_ns - gpu_last_floor_wake_ns) >= DADA_WAKE_FLOOR_UP_COALESCE_NS);
	bool floor_boost_want = (raw_emit_wake && !r1_cold_only && !panel_dark && floor_due &&
	    gpu_active_floor_cfg != 0u && lock_sp == 0u &&
	    (mid_hit || heavy_hit || burst_hit || (cur_sp > req_sp && min_sp == 0u)));
	bool floor_recheck = false;
	emit_wake = dada_gpu_poller_wake_filter_w23(emit_wake, gpu_poller_state, gpu_poller_deadline_ns,
	    sub_ns, preempt_state, next_ring, other_busy, floor_boost_want, r1_cold_only, &floor_recheck);
	if (floor_recheck) {
		gpu_last_floor_wake_ns = sub_ns;
		__atomic_store_n(&gpu_floor_recheck_pending, true, __ATOMIC_RELEASE);
	}
	if (emit_wake) {
		gpu_last_preempt_wake_ns = sub_ns;
		if (preempt_state != PREEMPT_TRIGGERED && !other_busy) {
			gpu_last_floor_wake_ns = sub_ns;
		}
		gpu_poller_state = DADA_POLLER_RUNNING;
		gpu_poller_deadline_ns = 0ull;
	} else if (need_wake) {
		__atomic_add_fetch(&gpu_wake_coalesced, 1ull, __ATOMIC_RELAXED);
	} else if (raw_emit_wake) {
		__atomic_add_fetch(&gpu_wake_coalesced, 1ull, __ATOMIC_RELAXED);
	}
	if (slow_seen && panel_dark && !emit_wake) {
		__atomic_add_fetch(&gpu_dark_wake_suppressed, 1ull, __ATOMIC_RELAXED);
	}
	lck_mtx_unlock(preempt_lock);
	__atomic_sub_fetch(&gpu_submit_inflight, 1u, __ATOMIC_SEQ_CST);
	if (emit_wake) {
		__atomic_add_fetch(&gpu_preempt_wakes, 1ull, __ATOMIC_RELAXED);
		thread_wakeup((event_t)&preempt_poller);
	}
	if (!panel_dark && (burst_hit || r1_launch_now || (r == 1u && count >= 4u))) {
		extern void hakios_dada_cpu_gpu_burst_hint(void) __attribute__((weak));
		if (hakios_dada_cpu_gpu_burst_hint != NULL) {
			hakios_dada_cpu_gpu_burst_hint();
		}
	}
	return ticket;
}

/* Linux's a7xx_submit (which a8xx uses), for one ring and the one address space */
uint32_t
dada_gpu_submit(const uint64_t *addresses, const uint32_t *words, uint32_t count)
{
	uint32_t wanted = 64 + 4 * count, room = 0;

	if (preempt_on) {
		return submit_rings(addresses, words, count);
	}
	__atomic_add_fetch(&gpu_submit_inflight, 1u, __ATOMIC_SEQ_CST);
	if (__atomic_load_n(&gpu_idle_bw, __ATOMIC_SEQ_CST)) {
		extern bool hakios_dada_gpu_set_idle_bw(bool idle);
		(void)hakios_dada_gpu_set_idle_bw(false);
	}
	for (int i = 0; i < 20000; i++) {
		room = (G(G8_CP_RB_RPTR) + RING_WORDS - ring_at - 1) % RING_WORDS;
		if (room >= wanted) {
			break;
		}
		sleep_us(100);
	}
	if (room < wanted) {
		__atomic_sub_fetch(&gpu_submit_inflight, 1u, __ATOMIC_SEQ_CST);
		return 0;
	}
	times_add();
	if (++fence == 0) {
		fence = 1;
	}
	__atomic_add_fetch(&gpu_total_submits[0], 1ull, __ATOMIC_RELAXED);
	ring_select(0);
	uint32_t start_pos = ring_at;
	ring_thread(SYNC_THREADS | THREAD_BR);
	times_pid[fence % TIMES] = proc_selfpid();
	ring_time(fence, 0);
	ring_thread(THREAD_BOTH);
	ring_command(CP_SET_MARKER, 1);
	ring(0x101);                            /* IFPC off */
	for (uint32_t i = 0; i < count; i++) {
		ring_command(CP_INDIRECT_BUFFER, 3);
		ring((uint32_t)addresses[i]);
		ring((uint32_t)(addresses[i] >> 32));
		ring(words[i]);
	}
	ring_register(G8_CP_SCRATCH_GLOBAL(2), fence);
	ring_thread(THREAD_BR);
	ring_command(CP_EVENT_WRITE7, 1);
	ring(CCU_INVALIDATE_DEPTH);
	ring_command(CP_EVENT_WRITE7, 1);
	ring(CCU_INVALIDATE_COLOR);
	ring_thread(THREAD_BV);
	ring_command(CP_EVENT_WRITE7, 4);
	ring(CACHE_CLEAN | 1u << 27);
	ring(CORE_SCRATCH_ADDRESS + BV_FENCE_AT);
	ring(0);
	ring(fence);
	ring_thread(THREAD_BR);
	ring_command(CP_WAIT_TIMESTAMP, 4);
	ring(0);
	ring(CORE_SCRATCH_ADDRESS + BV_FENCE_AT);
	ring(0);
	ring(fence);
	ring_time(fence, 1);
	ring_command(CP_EVENT_WRITE7, 4);
	ring(CACHE_CLEAN | 1u << 27);
	ring(CORE_SCRATCH_ADDRESS + FENCE_AT);
	ring(0);
	ring(fence);
	ring_thread(THREAD_BOTH);
	ring_command(CP_SET_MARKER, 1);
	ring(0x100);                            /* IFPC on (the GMU has it off anyway) */
	ring_flush_block_range(0u, &core_ring, start_pos, ring_at);
	Gw(G8_CP_RB_WPTR, ring_at);
	{
		uint64_t sub_ns = gpu_now_ns();
		__atomic_store_n(&gpu_last_submit_ns, sub_ns, __ATOMIC_RELEASE);
		gpu_reclaim_update_locked(sub_ns, gpu_panel_is_dark(), false, true);
	}
	__atomic_sub_fetch(&gpu_submit_inflight, 1u, __ATOMIC_SEQ_CST);
	return fence;
}

void
dada_gpu_report(const char *why)
{
	uint32_t context = smmu_context(&core_space);

	say("gpu: %s: submission %u is the last, done %u (bv %u); rptr %u wptr %u; status %08x int %08x\n", why, fence,
	    scratch_word(FENCE_AT), scratch_word(BV_FENCE_AT),
	    G(G8_CP_RB_RPTR), ring_at, G(G8_RBBM_STATUS), G(G8_RBBM_INT_0_STATUS));
	aperture(PIPE_BR);
	say("gpu:   BR: fault %08x int %08x prot %08x ib1 %08x%08x rem %u\n", G(G8_CP_HW_FAULT_STATUS_PIPE),
	    G(G8_CP_INTERRUPT_STATUS_PIPE), G(G8_CP_PROTECT_STATUS_PIPE), G(G8_CP_IB1_BASE + 1), G(G8_CP_IB1_BASE),
	    G(G8_CP_IB1_REM_SIZE));
	aperture(PIPE_BV);
	say("gpu:   BV: fault %08x int %08x prot %08x ib1 %08x%08x rem %u\n", G(G8_CP_HW_FAULT_STATUS_PIPE),
	    G(G8_CP_INTERRUPT_STATUS_PIPE), G(G8_CP_PROTECT_STATUS_PIPE), G(G8_CP_IB1_BASE + 1), G(G8_CP_IB1_BASE),
	    G(G8_CP_IB1_REM_SIZE));
	aperture(PIPE_NONE);
	if (preempt_on) {
		say("gpu:   rings: on %u, switch state %u (to %u), cntl %08x level %08x; ring 0 wptr %u shadow %u fence %u of %u; "
		    "ring 1 wptr %u shadow %u fence %u of %u\n", cur_ring, preempt_state, next_ring,
		    G(G8_CP_CONTEXT_SWITCH_CNTL), G(G8_CP_CONTEXT_SWITCH_LEVEL_STATUS), ring_at, scratch_word(RPTR_AT(0)),
		    scratch_word(RING_FENCE_AT(0)), last_ticket[0], ring1_at, scratch_word(RPTR_AT(1)),
		    scratch_word(RING_FENCE_AT(1)), last_ticket[1]);
	}
	if (space_faulted(&core_space)) {
		wr(smmu + context + SMMU_CB_FSR, SMMU_FSR_ALL);
	}
}

bool
dada_gpu_recover(void)
{
	return false;
}

static bool
all_done(void)
{
	if (preempt_on) {
		return dada_gpu_done(last_ticket[0]) && dada_gpu_done(last_ticket[1]);
	}
	return dada_gpu_done(fence);
}

static void gpu_block_stop_for(bool poweroff);
void dada_gpu_stop_for(bool poweroff);
void dada_gpu_stop(void);

void
dada_gpu_stop_for(bool poweroff)
{
	if (kept) {
		if (preempt_on && preempt_lock != NULL) {
			lck_mtx_lock(preempt_lock);
			gpu_oob_wake_locked();
			lck_mtx_unlock(preempt_lock);
		}
		uint32_t waited = 0;

		kept = false;
		/* (with two rings, each ring's last: the last of all says nothing of the other ring's) */
		while (!all_done() && waited < 5000) {
			sleep_us(100);
			waited++;
		}
		if (preempt_on) {
			lck_mtx_lock(preempt_lock);
			__atomic_store_n(&preempt_halted, true, __ATOMIC_RELEASE);  /* (the poll thread touches nothing from here on) */
			lck_mtx_unlock(preempt_lock);
		}
		say("the run is about to end: the GPU is given back (%s)\n", all_done() ? "idle" : "STILL AT WORK");
		gpu_block_stop_for(poweroff);
	}
}

void
dada_gpu_stop(void)
{
	dada_gpu_stop_for(false);
}

/* ---- the way back --------------------------------------------------------------------------------- */

/* nothing of the GPU block may outlive the kernel that started it: its SMMU context points into our memory */
static void
gpu_block_stop_for(bool poweroff)
{
	if (core_runs) {
		Gw(G8_CP_SQE_CNTL, 0);
		Gw(G8_GBIF_HALT, 1);
		core_runs = false;
	}
	if (core_powered && gmu_runs) {
		uint32_t empty[2] = { 0, 0 };

		gpu_llcc_set_active_locked(false);
		Gw(G8_GMU_HOST2GMU_INTR_SET, 1u << 31);         /* OOB GPU clear */
		sleep_ms(5);
		/* Poweroff bounds HFI prepare-slumber to 30 ms before CM3 reset + CX collapse; reboot keeps full 1000 ms. */
		hfi_send_timeout("prepare slumber", HFI_MSG_PREPARE_SLUMBER, empty, 2, poweroff ? 300 : 10000);
		core_powered = false;
	}
	if (gmu_runs) {
		Gw(G8_GMU_CM3_SYSRESET, 1);
		gmu_runs = false;
		if (!(R(G8_GPU_RSCC_RSC_STATUS0_DRV0) & (1u << 16))) {
			Gw(G8_GMU_RSCC_CONTROL_REQ, 1);
			wait_bits(gpu + RSCC_OFFSET + 4UL * G8_GPU_RSCC_RSC_STATUS0_DRV0, 1u << 16, 1u << 16, 10);
			Gw(G8_GMU_RSCC_CONTROL_REQ, 0);
		}
	}
	if (gmu_space_on) {
		space_off(&gmu_space, GMU_MATCH);
		gmu_space_on = false;
	}
	if (core_space_on) {
		wr(smmu + SMMU_SMR(CORE_LPAC_MATCH), 0);
		wr(smmu + SMMU_S2CR(CORE_LPAC_MATCH), SMMU_S2CR_FAULT);
		space_off(&core_space, CORE_MATCH);
		core_space_on = false;
	}
	if (zap_loaded) {
		uint64_t answer = 0;

		say("stop: the zap shader given up: %d\n", scm(SCM_64 | SCM_SIP | SCM_CALL(2, 6), SCM_ONE_VALUE, PAS_GPU, 0, 0,
		    &answer));
		zap_loaded = false;
	}
	if (rd(gpu + GX_GDSCR_OFFSET) & GDSC_POWER_ON) {
		say("stop: the 3D core keeps its power (gx %08x)\n", rd(gpu + GX_GDSCR_OFFSET));
	}
	if (cx_on() && !cx_off_done) {
		wr(gpucc + CX_GDSCR, rd(gpucc + CX_GDSCR) | GDSC_SW_COLLAPSE);
		cx_off_done = true;
	}
	say("stop: the GPU block given back (cx %08x)\n", rd(gpucc + CX_GDSCR));
}

static void
gpu_block_stop(void)
{
	gpu_block_stop_for(false);
}

/* on the way back to the loader, with no time for asking: the GMU out of our memory */
void
hakios_dada_gpu_quiesce(void)
{
	if (gpu == 0) {
		return;
	}
	__atomic_store_n(&preempt_halted, true, __ATOMIC_RELEASE); /* (the preemption poll thread: hands off) */
	if (gmu_runs) {
		wr(gpu + 4UL * G8_GMU_CM3_SYSRESET, 1);
		gmu_runs = false;
	}
	if (gmu_space_on) {
		wr(smmu + smmu_context(&gmu_space) + SMMU_CB_SCTLR, 0);
		gmu_space_on = false;
	}
	if (core_runs) {
		wr(gpu + 4UL * G8_CP_SQE_CNTL, 0);
		core_runs = false;
	}
	if (core_space_on) {
		wr(smmu + smmu_context(&core_space) + SMMU_CB_SCTLR, 0);
		core_space_on = false;
	}
}

void
hakios_dada_gpu_init(void)
{
	static bool (*const phases[])(void) = { phase_power, phase_gmu_firmware, phase_gmu_start, phase_core_power,
		phase_core_start, phase_core_commands };
	static const char *const names[] = { "power", "GMU firmware", "GMU start", "3D core power", "3D core start",
		"3D core commands" };
	uint32_t last = 0, keep;

	if (!PE_parse_boot_argn("dadagpu", &last, sizeof(last)) || last == 0) {
		return;
	}
	gcc = ml_io_map(GCC_PHYS, GCC_SIZE);
	gpucc = ml_io_map(GPUCC_PHYS, GPUCC_SIZE);
	gpu = ml_io_map(GPU_PHYS, GPU_SIZE);
	smmu = ml_io_map(SMMU_PHYS, SMMU_SIZE);
	gpu_speeds_choose();
	if (gpu_speed_lock == NULL) {
		gpu_speed_grp = lck_grp_alloc_init("dada gpu speed", LCK_GRP_ATTR_NULL);
		gpu_speed_lock = lck_mtx_alloc_init(gpu_speed_grp, LCK_ATTR_NULL);
	}
	{
		uint32_t cap_mhz = 660;

		if (PE_parse_boot_argn("dadagpu_mhz", &cap_mhz, sizeof(cap_mhz)) && cap_mhz != 0) {
			uint32_t idx = 1;
			for (uint32_t i = 1; i < GPU_SPEEDS; i++) {
				if (gpu_speeds[i].hz / 1000000u <= cap_mhz) {
					idx = i;
				}
			}
			gpu_boot_cap_idx = idx;
		}
	}
	say("Adreno 830: phases 1..%u\n", last);
	for (phase = 1; phase <= last && phase <= sizeof(phases) / sizeof(phases[0]); phase++) {
		if (!phases[phase - 1]()) {
			say("phase %u (%s) FAILED\n", phase, names[phase - 1]);
			break;
		}
		if (gpu_log != 0) {
			say("phase %u (%s) done\n", phase, names[phase - 1]);
		}
	}
	keep = 1;
	PE_parse_boot_argn("dadagpu_keep", &keep, sizeof(keep));
	if (keep && phase > sizeof(phases) / sizeof(phases[0]) && core_runs) {
		va_free[0].start = DADA_ADDRESSES_START;
		va_free[0].size = DADA_ADDRESSES_SIZE;
		va_free_count = 1;
		bzero((void *)core_scratch.memory, 4096);
		to_memory(core_scratch.memory, 4096);
		kept = true;
		if (gpu_preempt_arg != 0) {
			preempt_setup();
		}
		if (preempt_on && preempt_lock != NULL) {
			lck_mtx_lock(preempt_lock);
			(void)ring_enable_nc(0u);
			(void)ring_enable_nc(1u);
			lck_mtx_unlock(preempt_lock);
		} else {
			(void)ring_enable_nc(0u);
		}
		say("ring_nc=%u/%u rec_nc=%u/%u (scratch_nc=%u)\n",
		    ring_nc_ready[0] ? 1u : 0u, preempt_on ? (ring_nc_ready[1] ? 1u : 0u) : 0u,
		    preempt_on && core_record_nc[0] != 0 ? 1u : 0u,
		    preempt_on && core_record_nc[1] != 0 ? 1u : 0u,
		    core_scratch_nc != 0 ? 1u : 0u);
		{
			/* the submission path once, with a command buffer of ours: a word written, the fence back */
			volatile uint32_t *ib = (volatile uint32_t *)(core_scratch.memory + 0x2000);
			volatile uint32_t *word = (volatile uint32_t *)(core_scratch.memory + 0x1004);
			uint64_t address = CORE_SCRATCH_ADDRESS + 0x2000;
			uint32_t words = 4, f;

			*word = 0;
			ib[0] = 7u << 28 | 3 | odd_parity(3) << 15 | CP_MEM_WRITE << 16 | odd_parity(CP_MEM_WRITE) << 23;
			ib[1] = CORE_SCRATCH_ADDRESS + 0x1004;
			ib[2] = 0;
			ib[3] = 0x1b0c0de1;
			to_memory(core_scratch.memory, CORE_SCRATCH_SIZE);
			f = dada_gpu_submit(&address, &words, 1);
			for (int i = 0; i < 10000 && !dada_gpu_done(f); i++) {
				sleep_us(100);
			}
			to_memory(core_scratch.memory + 0x1000, 64);
			if (gpu_log != 0 || !dada_gpu_done(f) || *word != 0x1b0c0de1) {
				say("submission %u: %s, the word %08x (%s)\n", f, dada_gpu_done(f) ? "done" : "NOT DONE", *word,
				    *word == 0x1b0c0de1 ? "AN INDIRECT BUFFER RAN" : "not written");
			}
			if (!dada_gpu_done(f)) {
				dada_gpu_report("the first submission");
			}
		}
		if (gpu_splash_zc_cfg != 0) {
			/*
			 * Boot-time 1-word non-destructive silicon self-test for SM8750 DPU Zero-Copy Scanout:
			 * probe the last 4 KiB page of the 4 MiB spare tail inside DT splash_region (0xfc800000..0xff300000).
			 * core_space has HUPCF=1 (serve after fault), so a QHEE rejection cannot stall the GPU.
			 */
			const uint64_t probe_pa = 0xff2ff000ULL;
			const uint32_t sentinel_pre = 0xdeadbeefu;
			const uint32_t sentinel_ok = 0x5a0c0de9u;
			vm_offset_t probe_va = 0;
			uint64_t probe_iova = 0;

			if (!pmap_valid_address(probe_pa)) {
				probe_va = ml_io_map_wcomb(probe_pa, 4096);
				probe_iova = dada_gpu_address(4096);
			}
			if (probe_va != 0 && probe_iova != 0 && dada_gpu_map_range(probe_iova, probe_pa, 4096, false)) {
				uint32_t context = smmu_context(&core_space);
				volatile uint32_t *target = (volatile uint32_t *)probe_va;
				volatile uint32_t *ib = (volatile uint32_t *)(core_scratch.memory + 0x2040);
				uint64_t ib_iova = CORE_SCRATCH_ADDRESS + 0x2040;
				uint32_t words = 4, f;

				dada_gpu_tlb_flush();
				wr(smmu + context + SMMU_CB_FSR, SMMU_FSR_ALL);
				*target = sentinel_pre;
				__asm__ volatile ("dsb sy" ::: "memory");
				ib[0] = 7u << 28 | 3 | odd_parity(3) << 15 | CP_MEM_WRITE << 16 | odd_parity(CP_MEM_WRITE) << 23;
				ib[1] = (uint32_t)probe_iova;
				ib[2] = (uint32_t)(probe_iova >> 32);
				ib[3] = sentinel_ok;
				to_memory(core_scratch.memory + 0x2040, 64);
				f = dada_gpu_submit(&ib_iova, &words, 1);
				for (int i = 0; i < 2000 && !dada_gpu_done(f); i++) {
					sleep_us(100);
				}
				__asm__ volatile ("dsb sy" ::: "memory");
				bool done = dada_gpu_done(f);
				bool faulted = space_faulted(&core_space);
				uint32_t got = *target;
				if (faulted) {
					wr(smmu + context + SMMU_CB_FSR, SMMU_FSR_ALL);
				}
				dada_gpu_unmap(probe_iova, 4096);
				dada_gpu_address_free(probe_iova, 4096);
				gpu_splash_zc_ok = done && !faulted && got == sentinel_ok;
				say("splash_zc probe %s (pa=%#llx done=%d fault=%d word=%08x)\n",
				    gpu_splash_zc_ok ? "PASS" : "FAIL -> copy scanout fallback",
				    probe_pa, done ? 1 : 0, faulted ? 1 : 0, got);
			} else {
				if (probe_iova != 0) {
					dada_gpu_address_free(probe_iova, 4096);
				}
				say("splash_zc probe SKIP (pa=%#llx va=%#lx iova=%#llx)\n", probe_pa, probe_va, probe_iova);
			}
		}
		say("THE GPU STAYS ON for the system to draw with: the service RedwoodGPU\n");
		RedwoodGPUStart();
		if (gpu_log != 0) {
			say("done\n");
		}
		return;
	}
	gpu_block_stop();
	if (gpu_log != 0) {
		say("done\n");
	}
}

/*
 * For the governor (hakios_dada_cpu.c): how long the 3D core has worked in all, in microseconds (each submission's
 * own start and end stamps, as the 5 s lines count them; brought up to date at every submission), the speeds there are,
 * and a new speed for it: a6xx_hfi_set_freq's message to the GMU (GX_BW_PERF_VOTE), which Linux sends whenever
 * devfreq picks another level. The GMU moves the clock and its supply itself.
 */
/*
 * Lock-free monotonic GPU busy counter for the 20 ms governor (hakios_dada_cpu.c):
 * folds both already-retired busy_ticks AND any newly completed NC-scratch ring timestamps not
 * yet consumed by times_add(), eliminating 20-100 ms DVFS blindness after UI animation bursts.
 */
uint64_t hakios_dada_gpu_busy_us(void);
uint64_t
hakios_dada_gpu_busy_us(void)
{
	uint64_t total_ticks = __atomic_load_n(&busy_ticks, __ATOMIC_ACQUIRE);

	if (core_scratch_nc != 0 && kept && !__atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE)) {
		uint64_t cur_preempts = __atomic_load_n(&gpu_total_preempts, __ATOMIC_RELAXED);
		for (int attempt = 0; attempt < 4; attempt++) {
			uint32_t seq1 = __atomic_load_n(&times_seq, __ATOMIC_ACQUIRE);
			if (seq1 & 1u) {
				__builtin_arm_yield();
				continue;
			}
			uint64_t base_ticks = __atomic_load_n(&busy_ticks, __ATOMIC_RELAXED);
			uint64_t base_r0 = __atomic_load_n(&gpu_r0_ticks, __ATOMIC_RELAXED);
			uint64_t extra = 0;
			uint64_t extra_r0 = 0;

			__asm__ volatile ("dmb ld" ::: "memory");
			if (preempt_on) {
				uint64_t hw_now_cached = 0ull;
				uint64_t max_inflight = 0ull;
				for (uint32_t r = 0; r < RINGS; r++) {
					uint32_t rc = __atomic_load_n(&ring_count[r], __ATOMIC_ACQUIRE);
					uint32_t rt = __atomic_load_n(&ring_timed[r], __ATOMIC_RELAXED);
					uint32_t done = *(volatile uint32_t *)(core_scratch_nc + RING_FENCE_AT(r));
					volatile uint64_t *times = (volatile uint64_t *)(core_scratch_nc + RING_TIMES_AT(r));

					if (rc - rt > TIMES) {
						rt = rc - TIMES;
					}
					for (uint32_t n = 0; n < TIMES && rt != rc; n++, rt++) {
						uint32_t s = rt % TIMES;
						uint32_t tkt = __atomic_load_n(&slot_ticket[r][s], __ATOMIC_RELAXED);

						if ((int32_t)(done - tkt) < 0) {
							uint64_t t0 = times[2 * s];
							uint64_t t1 = times[2 * s + 1];
							if (t0 != 0ull && t1 == 0ull && core_powered && gmu_runs) {
								if (hw_now_cached == 0ull) {
									hw_now_cached = gpu_read_always_on_64();
								}
								uint64_t r0_delta = 0ull;
								if (r != 0u) {
									uint64_t r0_snap = __atomic_load_n(&slot_r0_ticks[r][s], __ATOMIC_RELAXED);
									uint64_t r0_now = base_r0 + extra_r0;
									r0_delta = (r0_now > r0_snap) ? (r0_now - r0_snap) : 0ull;
								}
								uint64_t cur_in = dada_gpu_inflight_ticks(t0, t1, hw_now_cached, r, r0_delta);
								if (cur_in > max_inflight) {
									max_inflight = cur_in;
								}
							}
							break;
						}
						uint64_t t0 = times[2 * s];
						uint64_t t1 = times[2 * s + 1];
						if (t1 > t0) {
							uint64_t eff = 0ull;
							bool pmt = (__atomic_load_n(&slot_preempt_gen[r][s], __ATOMIC_RELAXED) != cur_preempts);
							(void)dada_gpu_classify_submit_ticks(t1 - t0, r, pmt, false, &eff);
							if (r != 0u && pmt) {
								uint64_t r0_snap = __atomic_load_n(&slot_r0_ticks[r][s], __ATOMIC_RELAXED);
								uint64_t r0_now = base_r0 + extra_r0;
								uint64_t r0_delta = (r0_now > r0_snap) ? (r0_now - r0_snap) : 0ull;
								(void)dada_gpu_r1_preempt_net_ticks(t1 - t0, r0_delta, r, pmt, false, &eff);
							}
							extra += eff;
							if (r == 0u) {
								extra_r0 += eff;
							}
						}
					}
				}
				extra += max_inflight;
			} else {
				uint32_t t_snap = __atomic_load_n(&timed, __ATOMIC_RELAXED);
				uint32_t done = *(volatile uint32_t *)(core_scratch_nc + FENCE_AT);
				volatile uint64_t *times = (volatile uint64_t *)(core_scratch_nc + TIMES_AT);

				if (done - t_snap > TIMES) {
					t_snap = done - TIMES;
				}
				for (uint32_t n = 0; n < TIMES && t_snap != done; n++) {
					uint32_t cur = ++t_snap;
					uint32_t s = cur % TIMES;
					uint64_t t0 = times[2 * s];
					uint64_t t1 = times[2 * s + 1];

					if (cur != 0 && t1 > t0) {
						uint64_t eff = 0ull;
						(void)dada_gpu_classify_submit_ticks(t1 - t0, 0u, false, false, &eff);
						extra += eff;
					}
				}
			}
			__atomic_thread_fence(__ATOMIC_ACQUIRE);
			uint32_t seq2 = __atomic_load_n(&times_seq, __ATOMIC_RELAXED);
			if (seq1 == seq2) {
				total_ticks = base_ticks + extra;
				break;
			}
		}
	}
	uint64_t us = total_ticks * 10ull / 192ull;
	uint64_t prev = __atomic_load_n(&busy_us_hwm, __ATOMIC_RELAXED);
	for (;;) {
		if (us <= prev) {
			return prev;
		}
		if (__atomic_compare_exchange_n(&busy_us_hwm, &prev, us, true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
			return us;
		}
	}
}

uint32_t hakios_dada_gpu_speeds(uint32_t *mhz, uint32_t max);
uint32_t
hakios_dada_gpu_speeds(uint32_t *mhz, uint32_t max)
{
	gpu_speeds_choose();
	for (uint32_t i = 0; i < GPU_SPEEDS && i < max; i++) {
		mhz[i] = gpu_speeds[i].hz / 1000000;
	}
	return GPU_SPEEDS;
}

/* Pure-integer dynamic active-render GPU floor with tunable thermal cutoff (host-testable, FP_ARITH=0):
 * holds >=607 MHz (bus 6) for >=1.5 ms bursts and >=734 MHz (bus 8 + ACV) for >=3.0 ms bursts
 * while bright-screen & below hot_dc (default 81.0 C, clamped 60.0..84.0 C, safely below dadahot=85.0 C). */
static inline uint32_t
dada_gpu_active_floor_index_hot(uint32_t active_floor_cfg, bool panel_dark_or_idle, int32_t soc_temp_dc,
    int32_t hot_dc, uint64_t now_ns, uint64_t last_mid_ns, uint64_t last_heavy_ns, uint32_t hold_ms,
    uint32_t boot_cap_idx, uint32_t speed_count)
{
	if (active_floor_cfg == 0u || panel_dark_or_idle || speed_count <= 1u) {
		return 0u;
	}
	int32_t cutoff = hot_dc < 600 ? 600 : (hot_dc > 840 ? 840 : hot_dc);
	if (soc_temp_dc >= cutoff) {
		return 0u;
	}
	uint32_t clamped_hold = hold_ms < 50u ? 50u : (hold_ms > 2000u ? 2000u : hold_ms);
	uint64_t hold_ns = (uint64_t)clamped_hold * 1000000ull;
	uint32_t top = speed_count - 1u;
	if (boot_cap_idx >= 1u && boot_cap_idx < top) {
		top = boot_cap_idx;
	}
	uint32_t floor = active_floor_cfg < top ? active_floor_cfg : top;
	if (last_heavy_ns != 0u && now_ns >= last_heavy_ns && (now_ns - last_heavy_ns) < hold_ns) {
		uint32_t heavy = floor + 2u;
		if (heavy < 9u) {
			heavy = 9u;
		}
		if (heavy > 10u) {
			heavy = 10u;
		}
		return heavy < top ? heavy : top;
	}
	if (last_mid_ns != 0u && now_ns >= last_mid_ns && (now_ns - last_mid_ns) < hold_ns) {
		return floor;
	}
	return 0u;
}

/* Legacy 9-argument entry preserved verbatim for G8 host regression suite compatibility (73.0 C cutoff). */
static inline uint32_t
dada_gpu_active_floor_index(uint32_t active_floor_cfg, bool panel_dark_or_idle, int32_t soc_temp_dc,
    uint64_t now_ns, uint64_t last_mid_ns, uint64_t last_heavy_ns, uint32_t hold_ms,
    uint32_t boot_cap_idx, uint32_t speed_count)
{
	if (active_floor_cfg == 0u || panel_dark_or_idle || speed_count <= 1u) {
		return 0u;
	}
	if (soc_temp_dc >= 730) {
		return 0u;
	}
	uint32_t clamped_hold = hold_ms < 50u ? 50u : (hold_ms > 2000u ? 2000u : hold_ms);
	uint64_t hold_ns = (uint64_t)clamped_hold * 1000000ull;
	uint32_t top = speed_count - 1u;
	if (boot_cap_idx >= 1u && boot_cap_idx < top) {
		top = boot_cap_idx;
	}
	uint32_t floor = active_floor_cfg < top ? active_floor_cfg : top;
	if (last_heavy_ns != 0u && now_ns >= last_heavy_ns && (now_ns - last_heavy_ns) < hold_ns) {
		uint32_t heavy = floor + 2u;
		if (heavy < 9u) {
			heavy = 9u;
		}
		if (heavy > 10u) {
			heavy = 10u;
		}
		return heavy < top ? heavy : top;
	}
	if (last_mid_ns != 0u && now_ns >= last_mid_ns && (now_ns - last_mid_ns) < hold_ns) {
		return floor;
	}
	return 0u;
}

bool hakios_dada_gpu_splash_zc_ready(void);
bool
hakios_dada_gpu_splash_zc_ready(void)
{
	return kept && gpu_splash_zc_ok;
}

/* Pure-integer dynamic active-render GPU floor with burst tier (host-testable, FP_ARITH=0):
 * extends dada_gpu_active_floor_index_hot with a bright-screen thermal-safe top-OPP burst tier
 * (1100 MHz / bus 11, clamped by boot_cap_idx and disabled at soc_temp_dc >= cutoff or panel_dark). */
static inline uint32_t
dada_gpu_active_floor_index_burst(uint32_t active_floor_cfg, bool panel_dark_or_idle, int32_t soc_temp_dc,
    int32_t hot_dc, uint64_t now_ns, uint64_t last_mid_ns, uint64_t last_heavy_ns, uint64_t last_burst_ns,
    uint64_t r1_since_ns, uint32_t hold_ms, uint32_t boot_cap_idx, uint32_t speed_count)
{
	if (active_floor_cfg == 0u || panel_dark_or_idle || speed_count <= 1u) {
		return 0u;
	}
	int32_t cutoff = hot_dc < 600 ? 600 : (hot_dc > 840 ? 840 : hot_dc);
	if (soc_temp_dc >= cutoff) {
		return 0u;
	}
	uint32_t clamped_hold = hold_ms < 50u ? 50u : (hold_ms > 2000u ? 2000u : hold_ms);
	uint64_t hold_ns = (uint64_t)clamped_hold * 1000000ull;
	uint32_t top = speed_count - 1u;
	if (boot_cap_idx >= 1u && boot_cap_idx < top) {
		top = boot_cap_idx;
	}
	bool burst_held = (last_burst_ns != 0ull && now_ns >= last_burst_ns && (now_ns - last_burst_ns) < hold_ns);
	bool burst_inflight = dada_gpu_r1_inflight_burst_active(now_ns, r1_since_ns, panel_dark_or_idle);
	if (burst_held || burst_inflight) {
		return top;
	}
	return dada_gpu_active_floor_index_hot(active_floor_cfg, panel_dark_or_idle, soc_temp_dc, hot_dc,
	    now_ns, last_mid_ns, last_heavy_ns, hold_ms, boot_cap_idx, speed_count);
}

/* Pure-integer v70 active-render GPU floor (wraps dada_gpu_active_floor_index_burst, FP_ARITH=0):
 * adds thermal-gated 200 ms bright-screen Ring-1 cold-launch top-OPP hold (strictly 0 on dark/idle
 * or soc_temp_dc >= cutoff, clamped to boot_cap_idx) so first-probe autotuners & app cold-starts
 * execute at full uniform frequency while preserving 100% legacy burst/mid/heavy behavior. */
static inline uint32_t
dada_gpu_active_floor_index_v70(uint32_t active_floor_cfg, bool panel_dark_or_idle, int32_t soc_temp_dc,
    int32_t hot_dc, uint64_t now_ns, uint64_t last_mid_ns, uint64_t last_heavy_ns, uint64_t last_burst_ns,
    uint64_t last_r1_launch_ns, uint64_t r1_since_ns, uint32_t hold_ms, uint32_t boot_cap_idx,
    uint32_t speed_count)
{
	if (active_floor_cfg == 0u || panel_dark_or_idle || speed_count <= 1u) {
		return 0u;
	}
	int32_t cutoff = hot_dc < 600 ? 600 : (hot_dc > 840 ? 840 : hot_dc);
	if (soc_temp_dc >= cutoff) {
		return 0u;
	}
	if (last_r1_launch_ns != 0ull && now_ns >= last_r1_launch_ns &&
	    (now_ns - last_r1_launch_ns) < DADA_GPU_R1_LAUNCH_HOLD_NS_V70) {
		uint32_t top = speed_count - 1u;
		if (boot_cap_idx >= 1u && boot_cap_idx < top) {
			top = boot_cap_idx;
		}
		return top;
	}
	return dada_gpu_active_floor_index_burst(active_floor_cfg, panel_dark_or_idle, soc_temp_dc, hot_dc,
	    now_ns, last_mid_ns, last_heavy_ns, last_burst_ns, r1_since_ns, hold_ms, boot_cap_idx,
	    speed_count);
}

/* Pure-integer v78 thermal-aligned active-render GPU floor & cap coordination (host-testable, FP_ARITH=0):
 * - Coordinates with hakios_dada_cpu.c via gpu_temp_dc & therm_cap_idx so active_floor NEVER
 *   overrides a lowered thermal gpu_cap (eliminating the 660 <-> 1100 MHz bang-bang sawtooth).
 * - When v78_en is true (default hw.nx789j_gpu_therm_v78=1), aligns the default 81.0 C floor
 *   cutoff to 88.0 C (clamped 60.0..90.0 C, safely below 92.0 C passive hot & 110.0 C Stock DT)
 *   and monitors MAX(soc_temp_dc, gpu_temp_dc) instead of soc_temp_dc alone.
 * - Preserves 100% legacy v70 behavior when v78_en==false or panel_dark_or_idle==true. */
static inline int32_t
dada_gpu_active_hot_cutoff_v78(int32_t hot_dc, bool v78_en)
{
	int32_t eff = (v78_en && hot_dc == 810) ? 880 : hot_dc;
	int32_t hi = v78_en ? 900 : 840;
	if (eff < 600) {
		return 600;
	}
	return eff > hi ? hi : eff;
}

static inline uint32_t
dada_gpu_effective_min_v78(uint32_t user_min_idx, uint32_t active_floor, uint32_t therm_cap_idx)
{
	uint32_t bounded_floor = active_floor;
	if (therm_cap_idx >= 1u && bounded_floor > therm_cap_idx) {
		bounded_floor = therm_cap_idx;
	}
	return user_min_idx > bounded_floor ? user_min_idx : bounded_floor;
}

static inline uint32_t
dada_gpu_active_floor_index_v78(uint32_t active_floor_cfg, bool panel_dark_or_idle,
    int32_t soc_temp_dc, int32_t gpu_temp_dc, int32_t hot_dc, bool v78_en,
    uint64_t now_ns, uint64_t last_mid_ns, uint64_t last_heavy_ns, uint64_t last_burst_ns,
    uint64_t last_r1_launch_ns, uint64_t r1_since_ns, uint32_t hold_ms,
    uint32_t boot_cap_idx, uint32_t therm_cap_idx, uint32_t speed_count)
{
	if (!v78_en) {
		uint32_t leg = dada_gpu_active_floor_index_v70(active_floor_cfg, panel_dark_or_idle,
		    soc_temp_dc, hot_dc, now_ns, last_mid_ns, last_heavy_ns, last_burst_ns,
		    last_r1_launch_ns, r1_since_ns, hold_ms, boot_cap_idx, speed_count);
		if (therm_cap_idx >= 1u && leg > therm_cap_idx) {
			return therm_cap_idx;
		}
		return leg;
	}
	if (active_floor_cfg == 0u || panel_dark_or_idle || speed_count <= 1u) {
		return 0u;
	}
	bool valid_s = (soc_temp_dc > -2000 && soc_temp_dc < 1500);
	bool valid_g = (gpu_temp_dc > -2000 && gpu_temp_dc < 1500);
	int32_t eff_temp = valid_s ? soc_temp_dc : -2730;
	if (valid_g && (!valid_s || gpu_temp_dc > eff_temp)) {
		eff_temp = gpu_temp_dc;
	}
	int32_t cutoff = dada_gpu_active_hot_cutoff_v78(hot_dc, true);
	if (eff_temp >= cutoff) {
		return 0u;
	}
	uint32_t top = speed_count - 1u;
	if (boot_cap_idx >= 1u && boot_cap_idx < top) {
		top = boot_cap_idx;
	}
	if (therm_cap_idx >= 1u && therm_cap_idx < top) {
		top = therm_cap_idx;
	}
	uint32_t clamped_hold = hold_ms < 50u ? 50u : (hold_ms > 2000u ? 2000u : hold_ms);
	uint64_t hold_ns = (uint64_t)clamped_hold * 1000000ull;
	if (last_r1_launch_ns != 0ull && now_ns >= last_r1_launch_ns &&
	    (now_ns - last_r1_launch_ns) < DADA_GPU_R1_LAUNCH_HOLD_NS_V70) {
		return top;
	}
	bool burst_held = (last_burst_ns != 0ull && now_ns >= last_burst_ns && (now_ns - last_burst_ns) < hold_ns);
	bool burst_inflight = dada_gpu_r1_inflight_burst_active(now_ns, r1_since_ns, panel_dark_or_idle);
	if (burst_held || burst_inflight) {
		return top;
	}
	uint32_t floor = active_floor_cfg < top ? active_floor_cfg : top;
	if (last_heavy_ns != 0u && now_ns >= last_heavy_ns && (now_ns - last_heavy_ns) < hold_ns) {
		uint32_t heavy = floor + 2u;
		if (heavy < 9u) {
			heavy = 9u;
		}
		if (heavy > 10u) {
			heavy = 10u;
		}
		return heavy < top ? heavy : top;
	}
	if (last_mid_ns != 0u && now_ns >= last_mid_ns && (now_ns - last_mid_ns) < hold_ns) {
		return floor;
	}
	return 0u;
}

static uint32_t
gpu_current_active_floor(void)
{
	extern int hakios_dada_cpu_soc_temp_dc(void) __attribute__((weak));
	extern int hakios_dada_cpu_gpu_temp_dc(void) __attribute__((weak));
	extern bool hakios_dada_cpu_gpu_therm_v78_enabled(void) __attribute__((weak));
	bool dark_or_idle = __atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE) ||
	    __atomic_load_n(&gpu_idle_bw, __ATOMIC_ACQUIRE) ||
	    gpu_panel_is_dark();
	int32_t temp_dc = (hakios_dada_cpu_soc_temp_dc != NULL) ? (int32_t)hakios_dada_cpu_soc_temp_dc() : -2730;
	int32_t gpu_dc = (hakios_dada_cpu_gpu_temp_dc != NULL) ? (int32_t)hakios_dada_cpu_gpu_temp_dc() : -2730;
	bool v78_en = (hakios_dada_cpu_gpu_therm_v78_enabled != NULL) ? hakios_dada_cpu_gpu_therm_v78_enabled() : true;
	uint32_t therm_cap = gpu_auto_cap_idx();
	uint64_t now_ns = 0;

	absolutetime_to_nanoseconds(mach_absolute_time(), &now_ns);
	uint64_t r1_since_eff = gpu_r1_hw_busy()
	    ? __atomic_load_n(&gpu_r1_active_since_ns, __ATOMIC_ACQUIRE) : 0ull;
	return dada_gpu_active_floor_index_v78(gpu_active_floor_cfg, dark_or_idle, temp_dc, gpu_dc,
	    (int32_t)gpu_active_hot_dc, v78_en, now_ns,
	    __atomic_load_n(&gpu_last_mid_ns, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&gpu_last_heavy_ns, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&gpu_last_burst_ns, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&gpu_last_r1_launch_ns, __ATOMIC_ACQUIRE),
	    r1_since_eff,
	    gpu_active_hold_ms, gpu_boot_cap_idx, therm_cap, GPU_SPEEDS);
}

/* Pure-integer helper: convert requested MHz (0 = disabled) to highest OPP index <= mhz (min 1). */
static uint32_t
dada_gpu_mhz_to_index(uint32_t mhz, const uint32_t *table_hz, uint32_t count)
{
	if (mhz == 0 || count <= 1 || table_hz == NULL) {
		return 0;
	}
	uint32_t best = 1;
	for (uint32_t i = 1; i < count; i++) {
		if (table_hz[i] / 1000000u <= mhz) {
			best = i;
		}
	}
	return best;
}

/* Pure-integer helper: clamp requested GPU OPP index against optional runtime min/max/lock bounds. */
static uint32_t
dada_gpu_clamp_speed_index(uint32_t requested, uint32_t min_idx, uint32_t max_idx,
    uint32_t lock_idx, uint32_t speed_count)
{
	if (speed_count <= 1) {
		return 0;
	}
	uint32_t top = speed_count - 1;
	if (lock_idx >= 1 && lock_idx <= top) {
		return lock_idx;
	}
	uint32_t eff = requested < 1 ? 1 : (requested > top ? top : requested);
	uint32_t lo = (min_idx >= 1 && min_idx <= top) ? min_idx : 1;
	uint32_t hi = (max_idx >= 1 && max_idx <= top) ? max_idx : top;
	if (hi < lo) {
		hi = lo;
	}
	if (eff < lo) {
		eff = lo;
	}
	if (eff > hi) {
		eff = hi;
	}
	return eff;
}

static bool
gpu_apply_effective_speed(uint32_t requested)
{
	return gpu_apply_effective_speed_ex(requested, true);
}

/* Pure-integer smooth GPU frequency ramp-down filter (host-testable, FP_ARITH=0):
 * - Ramp-UP: immediate (0-delay boost for 120 Hz / 3D bursts).
 * - Dark/idle_bw, explicit lock_idx, or thermal/user max_idx cap reduction: immediate drop (0 power/thermal penalty).
 * - Bright-screen normal decay: caps single step-down to <= 2 OPP levels per tick, eliminating sudden
 *   734 MHz -> 342 MHz cliff drops between brief interactive scroll pauses. */
static inline uint32_t
dada_gpu_smooth_target_speed(uint32_t target_idx, uint32_t cur_idx, uint32_t max_idx,
    uint32_t lock_idx, bool panel_dark_or_idle, uint32_t speed_count)
{
	if (speed_count <= 1u) {
		return 0u;
	}
	uint32_t top = speed_count - 1u;
	uint32_t tgt = target_idx < 1u ? 1u : (target_idx > top ? top : target_idx);
	if (cur_idx < 1u || cur_idx > top || tgt >= cur_idx) {
		return tgt;
	}
	if (panel_dark_or_idle || lock_idx != 0u || (max_idx >= 1u && cur_idx > max_idx)) {
		return tgt;
	}
	uint32_t step_floor = cur_idx > 2u ? (cur_idx - 2u) : 1u;
	return tgt < step_floor ? step_floor : tgt;
}

static bool
gpu_apply_effective_speed_ex(uint32_t requested, bool wake_idle_bw)
{
	uint32_t active_floor = gpu_current_active_floor();
	uint32_t min_i = __atomic_load_n(&gpu_min_idx, __ATOMIC_ACQUIRE);
	uint32_t max_i = __atomic_load_n(&gpu_max_idx, __ATOMIC_ACQUIRE);
	uint32_t lock_i = __atomic_load_n(&gpu_lock_idx, __ATOMIC_ACQUIRE);
	uint32_t eff_min = dada_gpu_effective_min_v78(min_i, active_floor, gpu_auto_cap_idx());
	uint32_t eff = dada_gpu_clamp_speed_index(requested, eff_min, max_i, lock_i, GPU_SPEEDS);

	if (eff == 0 || !core_powered || !gmu_runs) {
		return false;
	}
	if (gpu_speed_lock == NULL) {
		gpu_speed_grp = lck_grp_alloc_init("dada gpu speed", LCK_GRP_ATTR_NULL);
		gpu_speed_lock = lck_mtx_alloc_init(gpu_speed_grp, LCK_ATTR_NULL);
	}
	lck_mtx_lock(gpu_speed_lock);
	/* Never send HFI perf/bus votes while GX IFPC slumbering; callers must wake slumber first. */
	if (__atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE)) {
		lck_mtx_unlock(gpu_speed_lock);
		return false;
	}
	if (!wake_idle_bw && (__atomic_load_n(&gpu_idle_bw, __ATOMIC_ACQUIRE) ||
	    __atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE))) {
		lck_mtx_unlock(gpu_speed_lock);
		return false;
	}
	uint32_t cur = __atomic_load_n(&gpu_cur_speed, __ATOMIC_RELAXED);
	bool dark_or_idle = gpu_panel_is_dark() || __atomic_load_n(&gpu_idle_bw, __ATOMIC_ACQUIRE);
	uint32_t smooth_eff = dada_gpu_smooth_target_speed(eff, cur, max_i, lock_i, dark_or_idle, GPU_SPEEDS);
	uint32_t target_bus = gpu_bus_index(smooth_eff);
	uint32_t cur_b = __atomic_load_n(&gpu_cur_bus, __ATOMIC_RELAXED);
	if (smooth_eff == cur && cur_b == target_bus && !__atomic_load_n(&gpu_idle_bw, __ATOMIC_ACQUIRE)) {
		lck_mtx_unlock(gpu_speed_lock);
		return true;
	}
	/* Dekker-paired with OOB_GPU clear: guarantees HFI perf/bus vote never overlaps slumber entry. */
	__atomic_add_fetch(&gpu_hfi_inflight, 1u, __ATOMIC_SEQ_CST);
	if (__atomic_load_n(&gpu_slumbering, __ATOMIC_SEQ_CST)) {
		__atomic_sub_fetch(&gpu_hfi_inflight, 1u, __ATOMIC_SEQ_CST);
		lck_mtx_unlock(gpu_speed_lock);
		return false;
	}
	uint32_t vote[4] = { 0, 1, smooth_eff, target_bus };
	hfi_quiet = true;
	bool ok = hfi_send("a speed", HFI_MSG_GX_BW_PERF_VOTE, vote, 4);
	hfi_quiet = false;
	if (ok) {
		if (smooth_eff != eff) {
			__atomic_add_fetch(&gpu_smooth_steps, 1ull, __ATOMIC_RELAXED);
		}
		__atomic_store_n(&gpu_cur_speed, smooth_eff, __ATOMIC_RELEASE);
		__atomic_store_n(&gpu_cur_bus, target_bus, __ATOMIC_RELEASE);
		__atomic_store_n(&gpu_idle_bw, false, __ATOMIC_RELEASE);
	}
	__atomic_sub_fetch(&gpu_hfi_inflight, 1u, __ATOMIC_SEQ_CST);
	lck_mtx_unlock(gpu_speed_lock);
	return ok;
}

bool hakios_dada_gpu_set_speed(uint32_t index);
bool
hakios_dada_gpu_set_speed(uint32_t index)
{
	if (index < 1 || index >= GPU_SPEEDS) {
		return false;
	}
	__atomic_store_n(&gpu_last_requested_speed, index, __ATOMIC_RELEASE);
	return gpu_apply_effective_speed(index);
}

void hakios_dada_gpu_set_thermal_cap(uint32_t cap_idx);
void
hakios_dada_gpu_set_thermal_cap(uint32_t cap_idx)
{
	uint32_t v = (cap_idx >= 1u && cap_idx < GPU_SPEEDS) ? cap_idx : 0u;
	__atomic_store_n(&gpu_therm_cap_idx, v, __ATOMIC_RELEASE);
}

static uint32_t
gpu_speed_mhz_at(uint32_t idx)
{
	return (idx >= 1 && idx < GPU_SPEEDS) ? (gpu_speeds[idx].hz / 1000000u) : 0u;
}

static int
sysctl_nx789j_gpu_bound(__unused struct sysctl_oid *oidp, void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	uint32_t *slot = (uint32_t *)arg1;
	int val = (int)gpu_speed_mhz_at(*slot);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 2000) {
		return EINVAL;
	}
	gpu_speeds_choose();
	uint32_t hz_tbl[GPU_SPEEDS_MAX];
	for (uint32_t i = 0; i < GPU_SPEEDS && i < GPU_SPEEDS_MAX; i++) {
		hz_tbl[i] = gpu_speeds[i].hz;
	}
	__atomic_store_n(slot, dada_gpu_mhz_to_index((uint32_t)val, hz_tbl, GPU_SPEEDS), __ATOMIC_RELEASE);
	if (kept && core_powered && gmu_runs &&
	    !__atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE) &&
	    !__atomic_load_n(&gpu_idle_bw, __ATOMIC_ACQUIRE)) {
		(void)gpu_apply_effective_speed_ex(__atomic_load_n(&gpu_last_requested_speed, __ATOMIC_ACQUIRE), false);
	}
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_min_mhz, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    &gpu_min_idx, 0, sysctl_nx789j_gpu_bound, "I", "NX789J Adreno 830 runtime min GPU frequency MHz (0=governor)");

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_max_mhz, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    &gpu_max_idx, 0, sysctl_nx789j_gpu_bound, "I", "NX789J Adreno 830 runtime max GPU frequency MHz (0=governor)");

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_lock_mhz, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    &gpu_lock_idx, 0, sysctl_nx789j_gpu_bound, "I", "NX789J Adreno 830 runtime locked GPU frequency MHz (0=unlocked)");

static int
sysctl_nx789j_gpu_llcc(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = (int)__atomic_load_n(&gpu_llcc_en, __ATOMIC_ACQUIRE);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	if (!kept || !core_powered || !gmu_runs) {
		return ENXIO;
	}
	if (preempt_on && preempt_lock != NULL) {
		lck_mtx_lock(preempt_lock);
	}
	if (__atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE)) {
		gpu_oob_wake_locked();
	}
	for (int i = 0; i < 500 && !all_done(); i++) {
		sleep_us(100);
	}
	bool ok = gpu_llcc_enable_locked(val != 0);
	if (preempt_on && preempt_lock != NULL) {
		lck_mtx_unlock(preempt_lock);
	}
	return ok ? 0 : EIO;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_llcc, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_gpu_llcc, "I", "NX789J SM8750 GPU LLCC v6 runtime toggle (0=off, 1=on)");

static int
sysctl_nx789j_gpu_llcc_pte(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = (int)__atomic_load_n(&gpu_llcc_pte_en, __ATOMIC_ACQUIRE);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 1) {
		return EINVAL;
	}
	__atomic_store_n(&gpu_llcc_pte_en, (uint32_t)val, __ATOMIC_RELEASE);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_llcc_pte, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_gpu_llcc_pte, "I", "NX789J GPU SMMU Outer-WBWA (MAIR0[3]=0xf4) PTE for non-coherent BOs (0=off, 1=on)");

static int
sysctl_nx789j_gpu_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[704];
	uint32_t cur_sp = __atomic_load_n(&gpu_cur_speed, __ATOMIC_ACQUIRE);
	uint32_t idx = cur_sp < GPU_SPEEDS ? cur_sp : 0;
	bool is_slumb = __atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE);
	bool is_idle_bw = __atomic_load_n(&gpu_idle_bw, __ATOMIC_ACQUIRE);
	uint32_t ddr_cnt = (uint32_t)(sizeof(ddr_kbps) / sizeof(ddr_kbps[0]));
	uint32_t slumb_bus = 0u;
	uint32_t bus = dada_gpu_effective_bus_level(
	    __atomic_load_n(&gpu_cur_bus, __ATOMIC_ACQUIRE),
	    gpu_bus_index(idx), is_idle_bw, is_slumb,
	    __atomic_load_n(&gpu_slumber_entry_bus, __ATOMIC_ACQUIRE),
	    bus_levels < ddr_cnt ? bus_levels : ddr_cnt, &slumb_bus);
	uint32_t bus_kbps = bus < ddr_cnt ? ddr_kbps[bus] : 0u;
	uint32_t slumber_bus_kbps = slumb_bus < ddr_cnt ? ddr_kbps[slumb_bus] : 0u;
	uint32_t ring_nc_ok = (__atomic_load_n(&ring_nc_ready[0], __ATOMIC_ACQUIRE) &&
	    (!preempt_on || __atomic_load_n(&ring_nc_ready[1], __ATOMIC_ACQUIRE))) ? 1u : 0u;
	uint32_t rec_nc_ok = (preempt_on && core_record_nc[0] != 0 && core_record_nc[1] != 0) ? 1u : 0u;
	uint64_t rclm_cap_mb = DADA_RECLAIM_CAP_ACTIVE_MB;
	uint32_t rclm_lvl = hakios_dada_gpu_dark_reclaim_level(&rclm_cap_mb);
	int len = snprintf(buf, sizeof(buf),
	    "ready=%u cur_mhz=%u idx=%u/%u max_mhz=%u bus=%u bus_kbps=%u busy_us=%llu "
	    "submits_r0=%llu submits_r1=%llu preempts=%llu scratch_nc=%u ring_flushes=%llu "
	    "min_mhz=%u max_cap_mhz=%u lock_mhz=%u slumber=%u idle_bw=%u floor_hot_dc=%u splash_zc=%u "
	    "slumb_e=%llu slumb_w=%llu ring_nc=%u rec_nc=%u nc_sub=%llu pre_wakes=%llu dk_sup=%llu spk_flt=%llu "
	    "sl_def=%llu r1_def=%llu rclm=%u/%u pre_flt=%llu slumber_bus_kbps=%u sl_bw_blk=%llu in_pre=%llu sm_step=%llu wk_coal=%llu iocoher=%u llcc=%u/%u llcc_pte=%u",
	    kept ? 1u : 0u, gpu_speed_mhz_at(idx), idx, GPU_SPEEDS > 0 ? GPU_SPEEDS - 1u : 0u,
	    GPU_SPEEDS > 1 ? gpu_speeds[GPU_SPEEDS - 1u].hz / 1000000u : 0u,
	    bus, bus_kbps, (unsigned long long)hakios_dada_gpu_busy_us(),
	    (unsigned long long)__atomic_load_n(&gpu_total_submits[0], __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gpu_total_submits[1], __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gpu_total_preempts, __ATOMIC_RELAXED),
	    core_scratch_nc != 0 ? 1u : 0u,
	    (unsigned long long)__atomic_load_n(&ring_partial_flushes, __ATOMIC_RELAXED),
	    gpu_speed_mhz_at(__atomic_load_n(&gpu_min_idx, __ATOMIC_ACQUIRE)),
	    gpu_speed_mhz_at(__atomic_load_n(&gpu_max_idx, __ATOMIC_ACQUIRE)),
	    gpu_speed_mhz_at(__atomic_load_n(&gpu_lock_idx, __ATOMIC_ACQUIRE)),
	    is_slumb ? 1u : 0u,
	    is_idle_bw ? 1u : 0u,
	    gpu_active_hot_dc, gpu_splash_zc_ok ? 1u : 0u,
	    (unsigned long long)__atomic_load_n(&gpu_slumber_entries, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gpu_slumber_wakes, __ATOMIC_RELAXED),
	    ring_nc_ok, rec_nc_ok,
	    (unsigned long long)__atomic_load_n(&ring_nc_submits, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gpu_preempt_wakes, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gpu_dark_wake_suppressed, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gpu_spike_filtered, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gpu_slumber_deferred, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gpu_r1_switch_deferred, __ATOMIC_RELAXED),
	    rclm_lvl, (uint32_t)rclm_cap_mb,
	    (unsigned long long)__atomic_load_n(&gpu_total_preempt_faults, __ATOMIC_RELAXED),
	    slumber_bus_kbps,
	    (unsigned long long)__atomic_load_n(&gpu_slumber_bw_blocked, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gpu_inline_preempts, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gpu_smooth_steps, __ATOMIC_RELAXED),
	    (unsigned long long)__atomic_load_n(&gpu_wake_coalesced, __ATOMIC_RELAXED),
	    dada_gpu_iocoher_ready() ? 1u : 0u,
	    __atomic_load_n(&gpu_llcc_en, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&gpu_llcc_active, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&gpu_llcc_pte_en, __ATOMIC_ACQUIRE));

	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gpu_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_gpu_stats, "A", "NX789J Adreno 830 live clock, bus, submission and tuning telemetry");

uint64_t hakios_dada_gpu_total_submits(void);
uint64_t
hakios_dada_gpu_total_submits(void)
{
	return __atomic_load_n(&gpu_total_submits[0], __ATOMIC_RELAXED) +
	       __atomic_load_n(&gpu_total_submits[1], __ATOMIC_RELAXED);
}

bool hakios_dada_gpu_is_slumbering(void);
bool
hakios_dada_gpu_is_slumbering(void)
{
	return __atomic_load_n(&gpu_slumbering, __ATOMIC_ACQUIRE);
}

bool hakios_dada_gpu_is_idle_bw(void);
bool
hakios_dada_gpu_is_idle_bw(void)
{
	return __atomic_load_n(&gpu_idle_bw, __ATOMIC_ACQUIRE);
}

/* Drop/restore GMU RPMh DDR/LLCC/ACV bandwidth vote (bw=0 = 0 KB/s, Dekker race-free under gpu_speed_lock) */
bool hakios_dada_gpu_set_idle_bw(bool idle);
bool
hakios_dada_gpu_set_idle_bw(bool idle)
{
	if (!core_powered || !gmu_runs) {
		return false;
	}
	if (idle) {
		if (gpu_speed_lock == NULL) {
			gpu_speed_grp = lck_grp_alloc_init("dada gpu speed", LCK_GRP_ATTR_NULL);
			gpu_speed_lock = lck_mtx_alloc_init(gpu_speed_grp, LCK_ATTR_NULL);
		}
		lck_mtx_lock(gpu_speed_lock);
		if (__atomic_load_n(&gpu_slumbering, __ATOMIC_SEQ_CST)) {
			bool zero_bw = __atomic_load_n(&gpu_idle_bw, __ATOMIC_ACQUIRE) &&
			    __atomic_load_n(&gpu_cur_bus, __ATOMIC_ACQUIRE) == 0u;
			lck_mtx_unlock(gpu_speed_lock);
			return zero_bw;
		}
		if (__atomic_load_n(&gpu_idle_bw, __ATOMIC_SEQ_CST) &&
		    __atomic_load_n(&gpu_cur_bus, __ATOMIC_ACQUIRE) == 0u) {
			lck_mtx_unlock(gpu_speed_lock);
			return true;
		}
		if (__atomic_load_n(&gpu_submit_inflight, __ATOMIC_SEQ_CST) != 0u || !all_done()) {
			lck_mtx_unlock(gpu_speed_lock);
			return false;
		}
		/* Dekker protocol: publish gpu_hfi_inflight & gpu_idle_bw=true BEFORE re-checking
		 * slumber/inflight & sending HFI so neither a concurrent submit nor OOB_GPU clear
		 * can overlap this GX_BW_PERF_VOTE(bw=0) transaction. */
		__atomic_add_fetch(&gpu_hfi_inflight, 1u, __ATOMIC_SEQ_CST);
		__atomic_store_n(&gpu_idle_bw, true, __ATOMIC_SEQ_CST);
		if (__atomic_load_n(&gpu_slumbering, __ATOMIC_SEQ_CST) ||
		    __atomic_load_n(&gpu_submit_inflight, __ATOMIC_SEQ_CST) != 0u || !all_done()) {
			__atomic_store_n(&gpu_idle_bw, false, __ATOMIC_RELEASE);
			__atomic_sub_fetch(&gpu_hfi_inflight, 1u, __ATOMIC_SEQ_CST);
			lck_mtx_unlock(gpu_speed_lock);
			return false;
		}
		uint32_t vote[4] = { 0, 1, 1, 0 };
		hfi_quiet = true;
		bool ok = hfi_send("a speed", HFI_MSG_GX_BW_PERF_VOTE, vote, 4);
		hfi_quiet = false;
		if (ok) {
			__atomic_store_n(&gpu_cur_speed, 1u, __ATOMIC_RELEASE);
			__atomic_store_n(&gpu_cur_bus, 0u, __ATOMIC_RELEASE);
		} else {
			__atomic_store_n(&gpu_idle_bw, false, __ATOMIC_RELEASE);
		}
		__atomic_sub_fetch(&gpu_hfi_inflight, 1u, __ATOMIC_SEQ_CST);
		lck_mtx_unlock(gpu_speed_lock);
		return ok;
	}
	if (!__atomic_load_n(&gpu_idle_bw, __ATOMIC_SEQ_CST)) {
		return true;
	}
	uint32_t last_req = __atomic_load_n(&gpu_last_requested_speed, __ATOMIC_ACQUIRE);
	uint32_t cur_sp = __atomic_load_n(&gpu_cur_speed, __ATOMIC_ACQUIRE);
	bool panel_dark = gpu_panel_is_dark();
	uint32_t req = dada_gpu_idle_bw_wake_speed(last_req, cur_sp, panel_dark, GPU_SPEEDS);
	if (panel_dark && last_req > 1u) {
		__atomic_add_fetch(&gpu_dark_wake_suppressed, 1ull, __ATOMIC_RELAXED);
	}
	return gpu_apply_effective_speed(req);
}

/* IFPC GX power collapse (dadagpu_ifpc=1): release OOB_GPU when idle (dark or bright true-idle); re-acquire on wake/submit */
bool hakios_dada_gpu_set_slumber(bool sleep);
bool
hakios_dada_gpu_set_slumber(bool sleep)
{
	if (!gpu_ifpc_ready || !kept || !core_runs || !gmu_runs || !preempt_on || preempt_lock == NULL) {
		return false;
	}
	if (sleep) {
		uint64_t pre_ns = gpu_now_ns();
		bool pre_dark = gpu_panel_is_dark();

		/* Enforce 0 KB/s GMU DDR vote STRICTLY OUTSIDE preempt_lock (zero lock nesting with
		 * gpu_speed_lock) before releasing OOB_GPU: closes both set_idle_bw(true) failure
		 * fallthroughs and bright-idle retry paths that skipped set_idle_bw(true). */
		if (!__atomic_load_n(&gpu_slumbering, __ATOMIC_SEQ_CST)) {
			if (!dada_gpu_slumber_cooldown_ok(pre_ns,
			    __atomic_load_n(&gpu_last_submit_ns, __ATOMIC_ACQUIRE),
			    __atomic_load_n(&gpu_last_wake_ns, __ATOMIC_ACQUIRE), pre_dark)) {
				__atomic_add_fetch(&gpu_slumber_deferred, 1ull, __ATOMIC_RELAXED);
				return false;
			}
			if (!__atomic_load_n(&gpu_idle_bw, __ATOMIC_SEQ_CST) ||
			    __atomic_load_n(&gpu_cur_bus, __ATOMIC_ACQUIRE) != 0u) {
				if (!hakios_dada_gpu_set_idle_bw(true)) {
					__atomic_add_fetch(&gpu_slumber_bw_blocked, 1ull, __ATOMIC_RELAXED);
					return false;
				}
			}
		}
	}
	lck_mtx_lock(preempt_lock);
	if (sleep) {
		uint64_t now_ns = gpu_now_ns();
		bool dark = gpu_panel_is_dark();

		if (__atomic_load_n(&gpu_slumbering, __ATOMIC_SEQ_CST)) {
			gpu_reclaim_update_locked(now_ns, dark, true, false);
			lck_mtx_unlock(preempt_lock);
			return true;
		}
		if (!dada_gpu_slumber_cooldown_ok(now_ns,
		    __atomic_load_n(&gpu_last_submit_ns, __ATOMIC_ACQUIRE),
		    __atomic_load_n(&gpu_last_wake_ns, __ATOMIC_ACQUIRE), dark)) {
			__atomic_add_fetch(&gpu_slumber_deferred, 1ull, __ATOMIC_RELAXED);
			lck_mtx_unlock(preempt_lock);
			return false;
		}
		if (__atomic_load_n(&gpu_submit_inflight, __ATOMIC_SEQ_CST) != 0u ||
		    __atomic_load_n(&gpu_hfi_inflight, __ATOMIC_SEQ_CST) != 0u ||
		    !__atomic_load_n(&gpu_idle_bw, __ATOMIC_SEQ_CST) ||
		    __atomic_load_n(&gpu_cur_bus, __ATOMIC_ACQUIRE) != 0u ||
		    !all_done() || preempt_state != PREEMPT_NONE ||
		    G(G8_CP_RB_RPTR) != *ring_ats[cur_ring]) {
			if (!__atomic_load_n(&gpu_idle_bw, __ATOMIC_ACQUIRE) ||
			    __atomic_load_n(&gpu_cur_bus, __ATOMIC_ACQUIRE) != 0u) {
				__atomic_add_fetch(&gpu_slumber_bw_blocked, 1ull, __ATOMIC_RELAXED);
			}
			lck_mtx_unlock(preempt_lock);
			return false;
		}
		/* Dekker protocol: publish gpu_slumbering=true BEFORE re-checking inflight, 0 KB/s DDR & CP drain
		 * so a concurrent submit or HFI speed vote either aborts us before OOB clear or backs off. */
		__atomic_store_n(&gpu_slumbering, true, __ATOMIC_SEQ_CST);
		if (__atomic_load_n(&gpu_submit_inflight, __ATOMIC_SEQ_CST) != 0u ||
		    __atomic_load_n(&gpu_hfi_inflight, __ATOMIC_SEQ_CST) != 0u ||
		    !__atomic_load_n(&gpu_idle_bw, __ATOMIC_SEQ_CST) ||
		    __atomic_load_n(&gpu_cur_bus, __ATOMIC_ACQUIRE) != 0u ||
		    !all_done() || preempt_state != PREEMPT_NONE ||
		    G(G8_CP_RB_RPTR) != *ring_ats[cur_ring]) {
			__atomic_store_n(&gpu_slumbering, false, __ATOMIC_RELEASE);
			lck_mtx_unlock(preempt_lock);
			return false;
		}
		__atomic_store_n(&gpu_slumber_entry_bus,
		    __atomic_load_n(&gpu_cur_bus, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
		gpu_llcc_set_active_locked(false);
		Gw(G8_GMU_HOST2GMU_INTR_SET, 1u << 31);   /* OOB GPU clear -> GMU collapses GX via IFPC */
		__atomic_store_n(&gpu_last_mid_ns, 0ull, __ATOMIC_RELEASE);
		__atomic_store_n(&gpu_last_heavy_ns, 0ull, __ATOMIC_RELEASE);
		__atomic_store_n(&gpu_last_slow_ring_ns[0], 0ull, __ATOMIC_RELEASE);
		__atomic_store_n(&gpu_last_slow_ring_ns[1], 0ull, __ATOMIC_RELEASE);
		__atomic_store_n(&gpu_last_burst_ns, 0ull, __ATOMIC_RELEASE);
		__atomic_store_n(&gpu_last_r1_launch_ns, 0ull, __ATOMIC_RELEASE);
		__atomic_store_n(&gpu_r1_active_since_ns, 0ull, __ATOMIC_RELEASE);
		uint64_t entries = __atomic_add_fetch(&gpu_slumber_entries, 1ull, __ATOMIC_RELAXED);
		gpu_reclaim_update_locked(now_ns, dark, true, false);
		lck_mtx_unlock(preempt_lock);
		if (entries <= 4ull) {
			if (entries == 1ull || gpu_log != 0) {
				sleep_ms(15);
				say("IFPC slumber entered #%llu (gx %08x)\n", (unsigned long long)entries,
				    rd(gpu + GX_GDSCR_OFFSET));
			}
		}
		return true;
	} else {
		gpu_oob_wake_locked();
		lck_mtx_unlock(preempt_lock);
		return true;
	}
}
