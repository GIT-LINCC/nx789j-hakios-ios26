/*
 * hakios_nx789j_modem.c -- NX789J (SM8750) MPSS L1 survey, L2 probe & L3a RAM-only pd-mapper/rmtfs
 *
 * Triggered ONLY when boot-arg mpss_probe=N is passed (default 0: zero overhead, no thread).
 * Delays 45 seconds by default (overridable via mpss_probe_delay=S, clamped <= 600 s) so early
 * GPU/ADSP/Wi-Fi bring-up settles first:
 *
 *   mpss_probe=1 (L1, 100% ZERO hardware writes, verified 5/5 PASS in trial-100):
 *     1. Reserved carveout overlap audit (0x84A00000..0x9B09A000 vs XNU RAM/fb/lowdma/payload/ADSP).
 *     2. LUN 4 modem_b/modem_a FAT16 read-only inventory + 256 KiB streaming MDT/segment audit.
 *     3. Read-only aop_cmd_db_region (0x81C60000) lookup (19 rails/levels/BCMs).
 *     4. Read-only SMEM (0x81D00000) APPS<->MPSS (0<->1) partition & SMP2P/GLINK/crash check.
 *     5. Read-only APPS SMMU (0x15000000) GR0 SMR/S2CR & IPA v5.5 4-SID headroom check.
 *
 *   mpss_probe=2 (L2-A, controlled PAS signature & 256 KiB streaming preflight, Q6 stays in reset):
 *     - Runs L1 memory/FAT16 pre-checks, verifies <4 GiB lowdma staging window, then performs
 *       PAS_INIT_IMAGE + PAS_MEM_SETUP + 256 KiB streaming segment load for modem_dtb (PAS 0x26)
 *       and modem (PAS 4) WITHOUT calling PAS_AUTH_AND_RESET or reassigning DSM memory.
 *     - Cleanly releases TrustZone PAS contexts via PAS_SHUTDOWN(4) and PAS_SHUTDOWN(0x26).
 *     - Zero Q6 execution, zero RMTFS/watchdog risk, zero Wi-Fi/ADSP interference.
 *
 *   mpss_probe=3 (L2-B, controlled short-lived MPSS boot + GLINK/QRTR + read-only DMS/UIM query):
 *     - Assigns DSM1/DSM2 to VMID 0xF (mpss_assign=0 skips), votes MPSS RPMh rails/BCMs/clocks,
 *       notifies AOP, prepares SMP2P(428) + IPCC client 2, streams & authenticates modem_dtb
 *       (PAS 0x26) then modem (PAS 4), hands IPCC client 2 draining to redwood_adsp.c once READY,
 *       runs self-contained GLINK("IPCRTR") + QRTR + read-only QMI DMS (0x21/22/23/2D) & UIM
 *       (0x47/2F) queries (no IMEI dump, no ICCID dump, no mode changes), and ALWAYS executes
 *       ordered SSCTL/SMP2P stop + decrypt-polled PAS_SHUTDOWN within strict hard timeout
 *       (default 15 s, mpss_probe_timeout=3..30).
 *
 *   mpss_probe=4 (L3a, L2-B + in-memory read-only pd-mapper & RAM-only rmtfs -> DMS/UIM unlock):
 *     - Shares a 16 KiB-aligned 4 MiB <4 GiB rmtfs_mem slice at top of lowdma with MSS_MSA
 *       (HLOS+MSS_MSA RW before boot; restored to HLOS-only after clean PAS_SHUTDOWN).
 *     - Advertises in-memory pd-mapper (QRTR svc=64 v1.1, backed by NX789J modemr.jsn table)
 *       and RAM-only rmtfs (QRTR svc=14 v1.0, ephemeral RAM shadow only, ZERO LUN 5 / EFS disk
 *       access) over QRTR right after HELLO so MPSS launches user-PD DMS (svc=2) & UIM (svc=11).
 *     - Issues strictly read-only DMS (0x21/22/23/2D) & UIM (0x47/2F) queries (no IMEI, no ICCID
 *       plaintext, no operating-mode changes) and auto-shuts down cleanly within hard timeout
 *       (default 20 s, mpss_probe_timeout=3..30).
 *
 * ABSOLUTE SAFETY BOUNDARIES:
 *   - ZERO access to UFS LUN 5 (/dev/block/sdf: modemst1, modemst2, fsg, fsc, ztecfg) or any
 *     EFS/NV partition; UFS reads are restricted to read-only LUN 4 modem_b/modem_a.
 *   - ZERO persistent storage writes; mpss_probe=1 retains 0 hardware register writes.
 *   - NEVER reads destructive IPCC_RECEIVED (0x406010) directly; coordinates with redwood_adsp.c
 *     via hakios_mpss_state so ADSP speaker audio is never stalled.
 *   - NEVER unvotes rails shared with Wi-Fi / ADSP / GPU on shutdown.
 */

#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <pexpert/arm64/boot.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <vm/memory_types.h>

#include "hakios_soc.h"

extern vm_offset_t ml_io_map_unmappable(vm_offset_t phys_addr, vm_size_t size, unsigned int flags);
extern void ml_io_unmap(vm_offset_t addr, vm_size_t sz);
extern kern_return_t thread_terminate(thread_t thread);
extern void loader_log_putc(char c);
extern lck_mtx_t redwood_smmu_lock;
extern lck_mtx_t redwood_smem_alloc_lock;
extern volatile int hakios_mpss_state;

/* Shared thread-safe RPMh & AOP helpers exported by bsd/dev/redwood_adsp.c */
extern bool hakios_rpmh_regulator(const char *name, uint32_t mv, bool enable, uint32_t mode);
extern bool hakios_rpmh_write(const char *name, uint32_t value);
extern bool hakios_rpmh_level(const char *name, uint32_t level);
extern bool hakios_aop_send(const char *text);

/* Streaming read-only FAT16 API from bsd/dev/redwood_image.c */
extern int redwood_modem_fat_info(char *part_out, size_t part_cap, uint32_t *bps_out, uint32_t *csz_out, uint32_t *entries_out);
extern int redwood_modem_fat_iter(int (*cb)(const char *name, uint32_t size, bool is_dir, void *ctx), void *ctx);
extern int redwood_modem_fat_open(const char *name, void **handle_out, uint64_t *size_out);
extern int redwood_modem_fat_read(void *handle, uint64_t offset, void *buf, size_t len, size_t *got_out);
extern void redwood_modem_fat_close(void *handle);

void hakios_nx789j_modem_init(void);
void hakios_nx789j_modem_quiesce(void);

/* ---- Verified NX789J (SM8750) hardware constants (nx789j-stock.dts & modem_dtb.b01) ---- */

#define MPSS_L1_DEFAULT_DELAY_S     45U
#define MPSS_L1_STREAM_CHUNK        (256U << 10)        /* 256 KiB bounce buffer */
#define MPSS_L1_MDT_MAX_BYTES       (16U << 10)         /* XNU PAGE_SIZE (16 KiB) */

/* Carveout regions (0x84A00000 .. 0x9B09A000, all no-map in nx789j-stock.dts) */
#define MPSS_DSM1_BASE              0x84A00000ULL
#define MPSS_DSM1_SIZE              0x04900000ULL       /* 73.0 MiB */
#define MPSS_DSM2_BASE              0x89300000ULL
#define MPSS_DSM2_SIZE              0x00A80000ULL       /* 10.5 MiB */
#define MPSS_REGION_BASE            0x8BA00000ULL
#define MPSS_REGION_SIZE            0x0F600000ULL       /* 246.0 MiB (PAS 4) */
#define MPSS_DTB_BASE               0x9B000000ULL
#define MPSS_DTB_SIZE               0x00080000ULL       /* 512 KiB (PAS 0x26) */
#define MPSS_IPA_FW_BASE            0x9B080000ULL
#define MPSS_IPA_FW_SIZE            0x00010000ULL       /* 64 KiB */
#define MPSS_IPA_GSI_BASE           0x9B090000ULL
#define MPSS_IPA_GSI_SIZE           0x0000A000ULL       /* 40 KiB */
#define MPSS_ENVELOPE_BASE          0x84A00000ULL
#define MPSS_ENVELOPE_END           0x9B09A000ULL

/* Known NX789J fixed regions for conflict check */
#define NX_ADSP_DTB_BASE            0x9ED80000ULL
#define NX_ADSP_DTB_SIZE            0x00080000ULL
#define NX_PAYLOAD_BASE             0xA8000000ULL
#define NX_PAYLOAD_SIZE             0x10000000ULL       /* 256 MiB */
#define NX_RAMOOPS_BASE             0xE4A00000ULL
#define NX_RAMOOPS_SIZE             0x00200000ULL       /* 2 MiB */
#define NX_SPLASH_BASE              0xFC800000ULL
#define NX_SPLASH_SIZE              0x02B00000ULL       /* 43 MiB */

/* SMEM / SMP2P / GLINK identifiers (nx789j-stock.dts remoteproc-mss & smp2p-modem) */
#define SMEM_HOST_APPS              0U
#define SMEM_HOST_MPSS              1U
#define SMEM_HOST_GLOBAL            0xFFFEU
#define SMEM_CANARY                 0xA5A5U
#define ITEM_MPSS_CRASH             421U
#define ITEM_SMP2P_MPSS_OUT         428U
#define ITEM_SMP2P_MPSS_IN          435U
#define ITEM_GLINK_DESC             478U
#define ITEM_GLINK_TX               479U
#define ITEM_GLINK_RX               480U
#define SMP2P_MAGIC                 0x504D5324U

/* cmd_db constants */
#define CMD_DB_SIZE                 0x20000UL

/* APPS SMMU (QSMMU-v500 @ 0x15000000, 1 MiB) read-only GR0/GR1 offsets */
#define APPS_SMMU_SIZE              0x100000UL
#define SMMU_SCR0                   0x000U
#define SMMU_IDR0                   0x020U
#define SMMU_IDR1                   0x024U
#define SMMU_IDR2                   0x028U
#define SMMU_SMR(n)                 (0x800U + 4U * (n))
#define SMMU_S2CR(n)                (0xC00U + 4U * (n))
#define SMMU_CBAR(n)                (0x1000U + 4U * (n))
#define SMMU_CBA2R(n)               (0x1800U + 4U * (n))
#define SMMU_SMR_VALID              (1U << 31)

/* ---- Read-only logging & sysctl summary ---- */

static LCK_GRP_DECLARE(modem_l1_lck_grp, "nx789j-mpss-l1");
static LCK_MTX_DECLARE(modem_l1_lock, &modem_l1_lck_grp);

struct mpss_l1_summary {
	char     state[16];
	char     part[16];
	uint32_t mem_conflicts;
	uint32_t fat_total_files;
	uint32_t modem_files;
	uint64_t modem_bytes;
	uint32_t dtb_files;
	uint64_t dtb_bytes;
	uint32_t ipa_files;
	uint64_t ipa_bytes;
	uint32_t mdt_segs_ok;
	uint32_t mdt_segs_fail;
	uint64_t stream_bytes;
	uint64_t stream_fnv;
	uint32_t stream_ms;
	uint32_t cmddb_found;
	uint32_t cmddb_total;
	bool     cx_384_ok;
	bool     mss_320_ok;
	bool     smem_part_ok;
	uint32_t smem_items;
	uint32_t smp2p_in_present;
	uint32_t smp2p_out_present;
	int32_t  smp2p_slave_val;
	uint32_t smmu_smr_used;
	uint32_t smmu_smr_total;
	uint32_t smmu_cb_ref;
	uint32_t smmu_cb_total;
	uint32_t smmu_ipa_conflicts;
};

static struct mpss_l1_summary l1_stats = {
	.state = "idle",
	.part = "none",
	.smp2p_slave_val = -1,
};

static int
say(const char *fmt, ...) __printflike(1, 2);

static int
say(const char *fmt, ...)
{
	char line[384];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	for (const char *c = line; *c != '\0'; c++) {
		loader_log_putc(*c);
	}
	printf("%s", line);
	return n;
}

static uint64_t
now_ms(void)
{
	uint64_t ns = 0;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / 1000000ULL;
}

static uint32_t __attribute__((noinline))
rd32(vm_offset_t addr)
{
	uint32_t v;

	__asm__ volatile ("ldr %w0, [%1]" : "=r" (v) : "r" (addr) : "memory");
	return v;
}

/*
 * 16 KiB page-aligned unmappable I/O window helper.
 * XNU's ml_io_map_unmappable() internally rounds non-page-aligned physical ranges to
 * PAGE_SIZE (16 KiB) and adds (phys & PAGE_MASK) to the returned VA, whereas ml_io_unmap()
 * forwards (addr, sz) verbatim to pmap_remove/kmem_free. Always align base_pa down and
 * alloc_sz up here so ml_io_unmap() always receives the exact mapped page-aligned extent.
 */
struct mpss_iomap {
	vm_offset_t raw_va;
	vm_offset_t va;
	vm_size_t   alloc_sz;
};

static bool
mpss_iomap_open(struct mpss_iomap *m, uint64_t phys_addr, vm_size_t size, unsigned int flags)
{
	uint64_t off = phys_addr & (uint64_t)PAGE_MASK;
	uint64_t base_pa = phys_addr & ~(uint64_t)PAGE_MASK;
	uint64_t span = (uint64_t)size + off;
	vm_size_t alloc_sz;
	vm_offset_t raw;

	memset(m, 0, sizeof(*m));
	if (size == 0 || span < (uint64_t)size || span > UINT64_MAX - (uint64_t)PAGE_MASK) {
		return false;
	}
	alloc_sz = (vm_size_t)((span + (uint64_t)PAGE_MASK) & ~(uint64_t)PAGE_MASK);
	raw = ml_io_map_unmappable((vm_offset_t)base_pa, alloc_sz, flags);
	if (raw == 0) {
		return false;
	}
	m->raw_va = raw;
	m->va = raw + (vm_offset_t)off;
	m->alloc_sz = alloc_sz;
	return true;
}

static void
mpss_iomap_close(struct mpss_iomap *m)
{
	if (m->raw_va != 0 && m->alloc_sz != 0) {
		ml_io_unmap(m->raw_va, m->alloc_sz);
	}
	m->raw_va = 0;
	m->va = 0;
	m->alloc_sz = 0;
}

static int
sysctl_nx789j_mpss_l1_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char buf[384];
	struct mpss_l1_summary snap;

	lck_mtx_lock(&modem_l1_lock);
	snap = l1_stats;
	lck_mtx_unlock(&modem_l1_lock);

	snprintf(buf, sizeof(buf),
	    "state=%s part=%s mem_conflicts=%u fw_modem=%u/%lluB fw_dtb=%u/%lluB fw_ipa=%u/%lluB "
	    "stream_segs=%u/%u stream_bytes=%llu stream_ms=%u fnv=0x%llx "
	    "cmddb=%u/%u(cx384=%u,mss320=%u) smem=%u(items=%u,in=%u,out=%u,slave=%d) "
	    "smmu_smr=%u/%u smmu_cb_ref=%u/%u ipa_sid_conflicts=%u",
	    snap.state, snap.part, snap.mem_conflicts,
	    snap.modem_files, (unsigned long long)snap.modem_bytes,
	    snap.dtb_files, (unsigned long long)snap.dtb_bytes,
	    snap.ipa_files, (unsigned long long)snap.ipa_bytes,
	    snap.mdt_segs_ok, snap.mdt_segs_fail,
	    (unsigned long long)snap.stream_bytes, snap.stream_ms,
	    (unsigned long long)snap.stream_fnv,
	    snap.cmddb_found, snap.cmddb_total, snap.cx_384_ok ? 1U : 0U, snap.mss_320_ok ? 1U : 0U,
	    snap.smem_part_ok ? 1U : 0U, snap.smem_items,
	    snap.smp2p_in_present, snap.smp2p_out_present, snap.smp2p_slave_val,
	    snap.smmu_smr_used, snap.smmu_smr_total,
	    snap.smmu_cb_ref, snap.smmu_cb_total, snap.smmu_ipa_conflicts);
	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_mpss_l1_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_mpss_l1_stats, "A", "NX789J SM8750 MPSS L1 read-only survey summary");

/* ---- Step 1: Reserved memory vs live system RAM layout check ---- */

struct phys_range {
	const char *name;
	uint64_t    base;
	uint64_t    size;
};

static bool
ranges_overlap(uint64_t a_base, uint64_t a_size, uint64_t b_base, uint64_t b_size)
{
	uint64_t a_end, b_end;

	if (a_size == 0 || b_size == 0) {
		return false;
	}
	a_end = (a_base > UINT64_MAX - a_size) ? UINT64_MAX : a_base + a_size;
	b_end = (b_base > UINT64_MAX - b_size) ? UINT64_MAX : b_base + b_size;
	return a_base < b_end && b_base < a_end;
}

static void
step1_check_memory_layout(const struct hakios_soc_facts *soc)
{
	static const struct phys_range mpss_regions[] = {
		{ "dsm_partition_1",    MPSS_DSM1_BASE,    MPSS_DSM1_SIZE },
		{ "dsm_partition_2",    MPSS_DSM2_BASE,    MPSS_DSM2_SIZE },
		{ "mpss_region",        MPSS_REGION_BASE,  MPSS_REGION_SIZE },
		{ "q6_mpss_dtb_region", MPSS_DTB_BASE,     MPSS_DTB_SIZE },
		{ "ipa_fw_region",      MPSS_IPA_FW_BASE,  MPSS_IPA_FW_SIZE },
		{ "ipa_gsi_region",     MPSS_IPA_GSI_BASE, MPSS_IPA_GSI_SIZE },
	};
	struct phys_range sys_regions[10];
	unsigned nsys = 0;
	uint32_t conflicts = 0;
	uint64_t lowdma = 0;
	uint32_t lowdma_mb = 128;

	say("mpss-l1: [1/5] checking MPSS reserved carveouts (0x%llx..0x%llx) against live system RAM\n",
	    MPSS_ENVELOPE_BASE, MPSS_ENVELOPE_END);

	if (PE_state.bootArgs != NULL) {
		const boot_args *ba = (const boot_args *)PE_state.bootArgs;
		uint64_t ram_sz = ba->memSizeActual > ba->memSize ? ba->memSizeActual : ba->memSize;
		uint64_t fb_sz = (uint64_t)ba->Video.v_rowBytes * (uint64_t)ba->Video.v_height;

		sys_regions[nsys++] = (struct phys_range){ "xnu_ram", ba->physBase, ram_sz };
		say("mpss-l1:   live xnu_ram: physBase=0x%llx memSize=0x%llx actual=0x%llx topKData=0x%llx\n",
		    (unsigned long long)ba->physBase, (unsigned long long)ba->memSize,
		    (unsigned long long)ba->memSizeActual, (unsigned long long)ba->topOfKernelData);
		if (ba->Video.v_baseAddr != 0 && fb_sz != 0) {
			sys_regions[nsys++] = (struct phys_range){ "boot_fb", (uint64_t)ba->Video.v_baseAddr, fb_sz };
			say("mpss-l1:   live boot_fb: 0x%llx size=0x%llx\n",
			    (unsigned long long)ba->Video.v_baseAddr, (unsigned long long)fb_sz);
		}
	} else {
		say("mpss-l1:   WARNING: PE_state.bootArgs is NULL\n");
	}

	if (PE_parse_boot_argn("lowdma", &lowdma, sizeof(lowdma)) && lowdma != 0) {
		(void)PE_parse_boot_argn("lowdma_mb", &lowdma_mb, sizeof(lowdma_mb));
		if (lowdma_mb == 0 || lowdma_mb > 1024) {
			lowdma_mb = 128;
		}
		sys_regions[nsys++] = (struct phys_range){ "lowdma", lowdma, (uint64_t)lowdma_mb << 20 };
		say("mpss-l1:   live lowdma: 0x%llx (%u MiB)\n", lowdma, lowdma_mb);
	} else {
		say("mpss-l1:   live lowdma: not present in boot-args\n");
	}

	sys_regions[nsys++] = (struct phys_range){ "payload_nx789j", NX_PAYLOAD_BASE, NX_PAYLOAD_SIZE };
	sys_regions[nsys++] = (struct phys_range){ "q6_adsp_dtb", NX_ADSP_DTB_BASE, NX_ADSP_DTB_SIZE };
	sys_regions[nsys++] = (struct phys_range){
		"adspslpi_region",
		(soc != NULL && soc->adsp_memory != 0) ? soc->adsp_memory : 0x9EE00000ULL,
		(soc != NULL && soc->adsp_memory_size != 0) ? soc->adsp_memory_size : 0x03A80000ULL
	};
	sys_regions[nsys++] = (struct phys_range){ "ramoops", NX_RAMOOPS_BASE, NX_RAMOOPS_SIZE };
	sys_regions[nsys++] = (struct phys_range){ "splash_region", NX_SPLASH_BASE, NX_SPLASH_SIZE };

	for (unsigned i = 0; i < sizeof(mpss_regions) / sizeof(mpss_regions[0]); i++) {
		for (unsigned j = 0; j < nsys; j++) {
			if (ranges_overlap(mpss_regions[i].base, mpss_regions[i].size,
			    sys_regions[j].base, sys_regions[j].size)) {
				conflicts++;
				say("mpss-l1:   CONFLICT: %s [0x%llx..0x%llx) overlaps %s [0x%llx..0x%llx)\n",
				    mpss_regions[i].name, mpss_regions[i].base, mpss_regions[i].base + mpss_regions[i].size,
				    sys_regions[j].name, sys_regions[j].base, sys_regions[j].base + sys_regions[j].size);
			}
		}
	}
	/* Also verify the overall 0x84A00000..0x9B09A000 envelope against live XNU RAM and lowdma */
	for (unsigned j = 0; j < nsys; j++) {
		if (ranges_overlap(MPSS_ENVELOPE_BASE, MPSS_ENVELOPE_END - MPSS_ENVELOPE_BASE,
		    sys_regions[j].base, sys_regions[j].size)) {
			conflicts++;
			say("mpss-l1:   CONFLICT: mpss_envelope [0x%llx..0x%llx) overlaps %s [0x%llx..0x%llx)\n",
			    MPSS_ENVELOPE_BASE, MPSS_ENVELOPE_END,
			    sys_regions[j].name, sys_regions[j].base, sys_regions[j].base + sys_regions[j].size);
		}
	}

	lck_mtx_lock(&modem_l1_lock);
	l1_stats.mem_conflicts = conflicts;
	lck_mtx_unlock(&modem_l1_lock);
	say("mpss-l1: [1/5] memory layout check: %s (%u conflicts)\n", conflicts == 0 ? "PASS" : "FAIL", conflicts);
}

/* ---- Step 2: UFS modem_b FAT16 inventory + 256 KiB streaming MDT/segment audit ---- */

struct fat_scan_ctx {
	uint32_t total_files;
	uint32_t total_dirs;
	uint32_t modem_files;
	uint64_t modem_bytes;
	uint32_t modem_max_bytes;
	char     modem_max_name[40];
	uint32_t dtb_files;
	uint64_t dtb_bytes;
	uint32_t ipa_files;
	uint64_t ipa_bytes;
	uint32_t modemr_bytes;
	bool     have_modem_mdt;
	bool     have_dtb_mdt;
};

static bool
has_prefix_ci(const char *s, const char *pfx)
{
	while (*pfx != '\0') {
		char a = *s++;
		char b = *pfx++;
		if (a >= 'A' && a <= 'Z') {
			a = (char)(a + ('a' - 'A'));
		}
		if (b >= 'A' && b <= 'Z') {
			b = (char)(b + ('a' - 'A'));
		}
		if (a != b) {
			return false;
		}
	}
	return true;
}

static bool
eq_ci(const char *a, const char *b)
{
	while (*a != '\0' && *b != '\0') {
		char ca = (*a >= 'A' && *a <= 'Z') ? (char)(*a + ('a' - 'A')) : *a;
		char cb = (*b >= 'A' && *b <= 'Z') ? (char)(*b + ('a' - 'A')) : *b;
		if (ca != cb) {
			return false;
		}
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static int
fat_scan_cb(const char *name, uint32_t size, bool is_dir, void *arg)
{
	struct fat_scan_ctx *ctx = arg;

	if (is_dir) {
		ctx->total_dirs++;
		return 0;
	}
	ctx->total_files++;
	if (has_prefix_ci(name, "modem.")) {
		ctx->modem_files++;
		ctx->modem_bytes += size;
		if (size > ctx->modem_max_bytes) {
			ctx->modem_max_bytes = size;
			strlcpy(ctx->modem_max_name, name, sizeof(ctx->modem_max_name));
		}
		if (eq_ci(name, "modem.mdt")) {
			ctx->have_modem_mdt = true;
		}
	} else if (has_prefix_ci(name, "modem_dtb.")) {
		ctx->dtb_files++;
		ctx->dtb_bytes += size;
		if (eq_ci(name, "modem_dtb.mdt")) {
			ctx->have_dtb_mdt = true;
		}
	} else if (has_prefix_ci(name, "ipa_fws.") || has_prefix_ci(name, "fw_ipa_gsi")) {
		ctx->ipa_files++;
		ctx->ipa_bytes += size;
	} else if (eq_ci(name, "modemr.jsn")) {
		ctx->modemr_bytes = size;
	}
	return 0;
}

/* ELF32 program header layout (same as Qualcomm MDT) */
struct mdt_phdr32 {
	uint32_t p_type;
	uint32_t p_offset;
	uint32_t p_vaddr;
	uint32_t p_paddr;
	uint32_t p_filesz;
	uint32_t p_memsz;
	uint32_t p_flags;
	uint32_t p_align;
};

#define MDT_PT_LOAD             1U
#define MDT_IS_HASH(flags)      ((((flags) >> 24) & 7U) == 2U)
#define MDT_IS_RELOC(flags)     (((flags) & 0x08000000U) != 0U)

static uint64_t
fnv1a_update(uint64_t h, const uint8_t *buf, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		h ^= buf[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static void
verify_mdt_stream(const char *base_name, uint64_t region_base, uint64_t region_size,
    uint8_t *bounce, uint32_t *ok_out, uint32_t *fail_out, uint64_t *bytes_out, uint64_t *fnv_io)
{
	char fname[48];
	void *hdl = NULL;
	uint64_t fsize = 0;
	size_t got = 0;
	uint8_t *mdt = NULL;
	uint32_t phoff, phentsize, phnum, load_cnt = 0;
	uint64_t lowest = UINT64_MAX, highest = 0;
	int hash_idx = -1;
	bool reloc = false;
	int err;

	snprintf(fname, sizeof(fname), "%s.mdt", base_name);
	err = redwood_modem_fat_open(fname, &hdl, &fsize);
	if (err != 0) {
		say("mpss-l1:   %s: open failed (err=%d)\n", fname, err);
		(*fail_out)++;
		return;
	}
	if (fsize < 52 || fsize > MPSS_L1_MDT_MAX_BYTES) {
		say("mpss-l1:   %s: unexpected size %llu B (limit %u B)\n",
		    fname, (unsigned long long)fsize, MPSS_L1_MDT_MAX_BYTES);
		redwood_modem_fat_close(hdl);
		(*fail_out)++;
		return;
	}
	mdt = kalloc_data((vm_size_t)fsize, Z_WAITOK);
	if (mdt == NULL) {
		redwood_modem_fat_close(hdl);
		(*fail_out)++;
		return;
	}
	err = redwood_modem_fat_read(hdl, 0, mdt, (size_t)fsize, &got);
	redwood_modem_fat_close(hdl);
	if (err != 0 || got != (size_t)fsize) {
		say("mpss-l1:   %s: read failed (err=%d got=%zu/%llu)\n",
		    fname, err, got, (unsigned long long)fsize);
		kfree_data(mdt, (vm_size_t)fsize);
		(*fail_out)++;
		return;
	}
	*fnv_io = fnv1a_update(*fnv_io, mdt, got);
	*bytes_out += got;

	if (mdt[0] != 0x7f || mdt[1] != 'E' || mdt[2] != 'L' || mdt[3] != 'F' || mdt[4] != 1) {
		say("mpss-l1:   %s: not ELF32 (magic %02x %02x %02x %02x class=%u)\n",
		    fname, mdt[0], mdt[1], mdt[2], mdt[3], mdt[4]);
		kfree_data(mdt, (vm_size_t)fsize);
		(*fail_out)++;
		return;
	}
	memcpy(&phoff, mdt + 28, sizeof(phoff));
	phentsize = (uint32_t)mdt[42] | ((uint32_t)mdt[43] << 8);
	phnum = (uint32_t)mdt[44] | ((uint32_t)mdt[45] << 8);
	if (phentsize != sizeof(struct mdt_phdr32) || phnum == 0 || phnum > 128 ||
	    (uint64_t)phoff + (uint64_t)phnum * phentsize > fsize) {
		say("mpss-l1:   %s: malformed phdr table (phoff=%u entsz=%u num=%u size=%llu)\n",
		    fname, phoff, phentsize, phnum, (unsigned long long)fsize);
		kfree_data(mdt, (vm_size_t)fsize);
		(*fail_out)++;
		return;
	}

	for (uint32_t i = 0; i < phnum; i++) {
		struct mdt_phdr32 ph;

		memcpy(&ph, mdt + phoff + i * sizeof(ph), sizeof(ph));
		if (MDT_IS_RELOC(ph.p_flags)) {
			reloc = true;
		}
		if (MDT_IS_HASH(ph.p_flags)) {
			hash_idx = (int)i;
			continue;
		}
		if (ph.p_type == MDT_PT_LOAD && ph.p_memsz != 0) {
			uint64_t seg_start = (uint64_t)ph.p_paddr;
			uint64_t seg_end = seg_start + (uint64_t)ph.p_memsz;
			load_cnt++;
			if (seg_start < lowest) {
				lowest = seg_start;
			}
			if (seg_end > highest) {
				highest = seg_end;
			}
		}
	}
	uint64_t span = (lowest != UINT64_MAX && highest >= lowest) ? (highest - lowest) : 0;
	bool fits = (span > 0 && span <= region_size);
	say("mpss-l1:   %s: %llu B ELF32 phnum=%u load=%u hash=%d reloc=%u span=0x%llx..0x%llx (0x%llx / 0x%llx @ 0x%llx: %s)\n",
	    fname, (unsigned long long)fsize, phnum, load_cnt, hash_idx, reloc ? 1U : 0U,
	    (unsigned long long)lowest, (unsigned long long)highest, (unsigned long long)span,
	    (unsigned long long)region_size, (unsigned long long)region_base, fits ? "FITS" : "OVERFLOW");
	if (!fits) {
		(*fail_out)++;
	}

	/* Stream-verify every non-empty PT_LOAD segment file using the 256 KiB bounce buffer */
	for (uint32_t i = 0; i < phnum; i++) {
		struct mdt_phdr32 ph;
		void *shdl = NULL;
		uint64_t ssize = 0, pos = 0;

		memcpy(&ph, mdt + phoff + i * sizeof(ph), sizeof(ph));
		if (ph.p_type != MDT_PT_LOAD || MDT_IS_HASH(ph.p_flags) || ph.p_filesz == 0) {
			continue;
		}
		snprintf(fname, sizeof(fname), "%s.b%02u", base_name, i);
		err = redwood_modem_fat_open(fname, &shdl, &ssize);
		if (err != 0 || ssize < ph.p_filesz) {
			say("mpss-l1:   FAIL segment %s: open err=%d size=%llu need=%u\n",
			    fname, err, (unsigned long long)ssize, ph.p_filesz);
			if (shdl != NULL) {
				redwood_modem_fat_close(shdl);
			}
			(*fail_out)++;
			continue;
		}
		bool seg_ok = true;
		while (pos < ph.p_filesz) {
			size_t chunk = (size_t)(ph.p_filesz - pos);
			size_t sgot = 0;

			if (chunk > MPSS_L1_STREAM_CHUNK) {
				chunk = MPSS_L1_STREAM_CHUNK;
			}
			err = redwood_modem_fat_read(shdl, pos, bounce, chunk, &sgot);
			if (err != 0 || sgot != chunk) {
				say("mpss-l1:   FAIL segment %s @ 0x%llx: read err=%d got=%zu/%zu\n",
				    fname, (unsigned long long)pos, err, sgot, chunk);
				seg_ok = false;
				break;
			}
			*fnv_io = fnv1a_update(*fnv_io, bounce, sgot);
			pos += sgot;
			*bytes_out += sgot;
		}
		redwood_modem_fat_close(shdl);
		if (seg_ok) {
			(*ok_out)++;
		} else {
			(*fail_out)++;
		}
	}

	kfree_data(mdt, (vm_size_t)fsize);
}

static void
step2_scan_modem_firmware(void)
{
	char part[16] = { 0 };
	uint32_t bps = 0, csz = 0, entries = 0;
	struct fat_scan_ctx scan;
	uint32_t ok_segs = 0, fail_segs = 0;
	uint64_t total_stream_bytes = 0, fnv = 14695981039346656037ULL;
	uint64_t t0, elapsed_ms;
	uint8_t *bounce = NULL;
	int err;

	say("mpss-l1: [2/5] scanning LUN 4 read-only FAT16 firmware partition (256 KiB streaming)\n");
	err = redwood_modem_fat_info(part, sizeof(part), &bps, &csz, &entries);
	if (err != 0) {
		say("mpss-l1: [2/5] FAT16 modem firmware source unavailable (err=%d)\n", err);
		return;
	}
	/* Safety guard: strictly allow only LUN 4 modem_b / modem_a */
	if (strcmp(part, "modem_b") != 0 && strcmp(part, "modem_a") != 0) {
		say("mpss-l1: [2/5] REFUSING unexpected partition \"%s\"\n", part);
		return;
	}
	say("mpss-l1:   FAT16 source=/dev/rufs_%s (ro) bps=%u csz=%u entries=%u\n", part, bps, csz, entries);

	memset(&scan, 0, sizeof(scan));
	err = redwood_modem_fat_iter(fat_scan_cb, &scan);
	if (err != 0) {
		say("mpss-l1:   FAT16 /image directory iteration failed (err=%d)\n", err);
		return;
	}
	say("mpss-l1:   /image inventory: %u files (%u dirs) | modem.*=%u (%llu B, max=%s %u B) | "
	    "modem_dtb.*=%u (%llu B) | ipa*=%u (%llu B) | modemr.jsn=%u B\n",
	    scan.total_files, scan.total_dirs,
	    scan.modem_files, (unsigned long long)scan.modem_bytes, scan.modem_max_name, scan.modem_max_bytes,
	    scan.dtb_files, (unsigned long long)scan.dtb_bytes,
	    scan.ipa_files, (unsigned long long)scan.ipa_bytes, scan.modemr_bytes);

	bounce = kalloc_data(MPSS_L1_STREAM_CHUNK, Z_WAITOK);
	if (bounce == NULL) {
		say("mpss-l1:   failed to allocate 256 KiB streaming bounce buffer\n");
		return;
	}
	t0 = now_ms();
	verify_mdt_stream("modem_dtb", MPSS_DTB_BASE, MPSS_DTB_SIZE, bounce, &ok_segs, &fail_segs, &total_stream_bytes, &fnv);
	verify_mdt_stream("modem", MPSS_REGION_BASE, MPSS_REGION_SIZE, bounce, &ok_segs, &fail_segs, &total_stream_bytes, &fnv);
	elapsed_ms = now_ms() - t0;
	kfree_data(bounce, MPSS_L1_STREAM_CHUNK);

	lck_mtx_lock(&modem_l1_lock);
	strlcpy(l1_stats.part, part, sizeof(l1_stats.part));
	l1_stats.fat_total_files = scan.total_files;
	l1_stats.modem_files = scan.modem_files;
	l1_stats.modem_bytes = scan.modem_bytes;
	l1_stats.dtb_files = scan.dtb_files;
	l1_stats.dtb_bytes = scan.dtb_bytes;
	l1_stats.ipa_files = scan.ipa_files;
	l1_stats.ipa_bytes = scan.ipa_bytes;
	l1_stats.mdt_segs_ok = ok_segs;
	l1_stats.mdt_segs_fail = fail_segs;
	l1_stats.stream_bytes = total_stream_bytes;
	l1_stats.stream_fnv = fnv;
	l1_stats.stream_ms = (uint32_t)elapsed_ms;
	lck_mtx_unlock(&modem_l1_lock);

	say("mpss-l1: [2/5] streaming health check: %s (ok=%u fail=%u, %llu bytes in %llu ms, fnv1a=0x%llx, heap retained=0 B)\n",
	    (fail_segs == 0 && ok_segs > 0) ? "PASS" : "FAIL",
	    ok_segs, fail_segs, (unsigned long long)total_stream_bytes,
	    (unsigned long long)elapsed_ms, (unsigned long long)fnv);
}

/* ---- Step 3: Read-only aop_cmd_db_region lookup ---- */

struct mpss_cmd_db_slave {
	uint16_t id, header_offset, data_offset, count, version, reserved[3];
};
struct mpss_cmd_db_header {
	uint32_t version;
	uint8_t  magic[4];
	struct mpss_cmd_db_slave slave[8];
	uint32_t checksum, reserved;
	uint8_t  data[];
};
struct mpss_cmd_db_entry {
	char     id[8];
	uint32_t priority[2];
	uint32_t address;
	uint16_t length, offset;
};

static bool
cmddb_lookup_ro(const struct mpss_cmd_db_header *db, const char *name, uint32_t want_arc_level, bool *arc_ok)
{
	char id[8] = { 0 };

	memcpy(id, name, MIN(strlen(name), sizeof(id)));
	for (unsigned s = 0; s < 8; s++) {
		const struct mpss_cmd_db_slave *sl = &db->slave[s];
		const struct mpss_cmd_db_entry *ent;

		if (sl->id == 0 || sl->count == 0 || sl->count > 512) {
			continue;
		}
		if ((size_t)sl->header_offset + (size_t)sl->count * sizeof(*ent) > CMD_DB_SIZE - sizeof(*db)) {
			continue;
		}
		ent = (const struct mpss_cmd_db_entry *)(db->data + sl->header_offset);
		for (unsigned i = 0; i < sl->count; i++) {
			if (memcmp(ent[i].id, id, sizeof(id)) != 0) {
				continue;
			}
			if (want_arc_level != 0 && ent[i].length >= 2 &&
			    (size_t)sl->data_offset + ent[i].offset + ent[i].length <= CMD_DB_SIZE - sizeof(*db)) {
				const uint8_t *aux = db->data + sl->data_offset + ent[i].offset;
				char lvls[128];
				int at = 0;
				bool found_lvl = false;

				lvls[0] = '\0';
				for (unsigned l = 0; l < ent[i].length / 2U && l < 16U; l++) {
					uint32_t v = (uint32_t)aux[2 * l] | ((uint32_t)aux[2 * l + 1] << 8);
					if (l > 0 && v == 0) {
						break;
					}
					if (v >= want_arc_level) {
						found_lvl = true;
					}
					if (at < (int)sizeof(lvls) - 10) {
						at += snprintf(lvls + at, sizeof(lvls) - (size_t)at, " %u", v);
					}
				}
				if (arc_ok != NULL) {
					*arc_ok = found_lvl;
				}
				say("mpss-l1:   cmd_db %-8s slave=%u addr=0x%06x levels:%s (want>=%u: %s)\n",
				    name, sl->id, ent[i].address, lvls, want_arc_level, found_lvl ? "OK" : "LOW");
			} else {
				say("mpss-l1:   cmd_db %-8s slave=%u addr=0x%06x aux_len=%u\n",
				    name, sl->id, ent[i].address, ent[i].length);
			}
			return true;
		}
	}
	say("mpss-l1:   cmd_db %-8s NOT FOUND\n", name);
	return false;
}

static void
step3_check_cmd_db(const struct hakios_soc_facts *soc)
{
	static const struct {
		const char *name;
		uint32_t    want_arc;
	} queries[] = {
		{ "cx.lvl",  384 },     /* remoteproc-mss cx-uV-uA = 0x180 */
		{ "mss.lvl", 320 },     /* remoteproc-mss mx-uV-uA = 0x140 */
		{ "mx.lvl",  1 },
		{ "mxc.lvl", 1 },
		{ "MC0",     0 },       /* rproc_ddr / crypto_ddr BCMs */
		{ "SH0",     0 },
		{ "ACV",     0 },
		{ "ldof2",   0 },       /* RF / shared rails (read-only presence check) */
		{ "ldof3",   0 },
		{ "smpd4",   0 },
		{ "smpf5",   0 },
		{ "smpg3",   0 },
		{ "smpi7",   0 },
		{ "ldok6",   0 },
		{ "clka1",   0 },
		{ "clka3",   0 },
		{ "ldob6",   0 },       /* 1.8V-3.0V candidate UIM LDOs */
		{ "ldob7",   0 },
		{ "ldob8",   0 },
	};
	uint64_t pa = (soc != NULL && soc->cmd_db_phys != 0) ? soc->cmd_db_phys : 0x81C60000ULL;
	struct mpss_iomap db_map;
	const struct mpss_cmd_db_header *db;
	uint32_t found = 0;
	bool cx_ok = false, mss_ok = false;

	say("mpss-l1: [3/5] read-only cmd_db lookup @ 0x%llx (%lu KiB)\n", pa, CMD_DB_SIZE >> 10);
	if (!mpss_iomap_open(&db_map, pa, CMD_DB_SIZE, VM_WIMG_WCOMB)) {
		say("mpss-l1: [3/5] mpss_iomap_open(cmd_db) failed\n");
		return;
	}
	db = (const struct mpss_cmd_db_header *)db_map.va;
	if (!(db->magic[0] == 0xDB && db->magic[1] == 0x30 && db->magic[2] == 0x03 && db->magic[3] == 0x0C)) {
		say("mpss-l1: [3/5] invalid cmd_db magic %02x %02x %02x %02x\n",
		    db->magic[0], db->magic[1], db->magic[2], db->magic[3]);
		mpss_iomap_close(&db_map);
		return;
	}

	for (unsigned i = 0; i < sizeof(queries) / sizeof(queries[0]); i++) {
		bool *flag = NULL;
		if (strcmp(queries[i].name, "cx.lvl") == 0) {
			flag = &cx_ok;
		} else if (strcmp(queries[i].name, "mss.lvl") == 0) {
			flag = &mss_ok;
		}
		if (cmddb_lookup_ro(db, queries[i].name, queries[i].want_arc, flag)) {
			found++;
		}
	}
	mpss_iomap_close(&db_map);

	lck_mtx_lock(&modem_l1_lock);
	l1_stats.cmddb_found = found;
	l1_stats.cmddb_total = (uint32_t)(sizeof(queries) / sizeof(queries[0]));
	l1_stats.cx_384_ok = cx_ok;
	l1_stats.mss_320_ok = mss_ok;
	lck_mtx_unlock(&modem_l1_lock);
	say("mpss-l1: [3/5] cmd_db check: found %u/%lu (cx>=384:%u mss>=320:%u)\n",
	    found, (unsigned long)(sizeof(queries) / sizeof(queries[0])),
	    cx_ok ? 1U : 0U, mss_ok ? 1U : 0U);
}

/* ---- Step 4: Read-only SMEM & SMP2P inspection (zero writes, no TCSR lock, no IPCC read) ---- */

struct mpss_smem_toc_entry {
	uint32_t offset, size, flags;
	uint16_t host0, host1;
	uint32_t cacheline, reserved[7];
};
struct mpss_smem_toc {
	uint8_t  magic[4];
	uint32_t version, count, reserved[5];
};
struct mpss_smem_part_hdr {
	uint8_t  magic[4];
	uint16_t host0, host1;
	uint32_t size, free_uncached, free_cached, reserved[3];
};
struct mpss_smem_entry_hdr {
	uint16_t canary, item;
	uint32_t size;
	uint16_t padding_data, padding_header;
	uint32_t reserved;
};
struct mpss_smem_item {
	uint32_t item, offset, size;
};
struct mpss_smp2p_item {
	uint32_t magic;
	uint32_t version;
	uint16_t local, remote, total, valid;
	uint32_t flags;
	struct {
		char     name[16];
		uint32_t value;
	} entry[16];
};

static bool
smem_peek_ro(const volatile uint8_t *base, uint32_t smem_sz, uint32_t off, void *dst, uint32_t len)
{
	if (off > smem_sz || len > smem_sz - off) {
		return false;
	}
	for (uint32_t i = 0; i < len; i++) {
		((uint8_t *)dst)[i] = base[off + i];
	}
	return true;
}

static uint32_t
smem_find_partition_ro(const volatile uint8_t *base, uint32_t smem_sz,
    uint16_t h0, uint16_t h1, uint32_t *cacheline_out, uint32_t *size_out)
{
	struct mpss_smem_toc toc;
	struct mpss_smem_toc_entry ent;
	struct mpss_smem_part_hdr hdr;

	if (smem_sz < 0x2000 ||
	    !smem_peek_ro(base, smem_sz, smem_sz - 0x1000, &toc, sizeof(toc)) ||
	    memcmp(toc.magic, "$TOC", 4) != 0 || toc.version != 1 || toc.count > 64) {
		return 0;
	}
	for (uint32_t i = 0; i < toc.count; i++) {
		if (!smem_peek_ro(base, smem_sz, smem_sz - 0x1000 + (uint32_t)sizeof(toc) + i * (uint32_t)sizeof(ent),
		    &ent, sizeof(ent)) || ent.offset == 0 || ent.size == 0) {
			continue;
		}
		if (!((ent.host0 == h0 && ent.host1 == h1) || (ent.host0 == h1 && ent.host1 == h0))) {
			continue;
		}
		if (ent.offset > smem_sz - 0x1000 || ent.size > smem_sz - 0x1000 - ent.offset ||
		    !smem_peek_ro(base, smem_sz, ent.offset, &hdr, sizeof(hdr)) ||
		    memcmp(hdr.magic, "$PRT", 4) != 0 || hdr.size != ent.size) {
			return 0;
		}
		if (cacheline_out != NULL) {
			*cacheline_out = ent.cacheline;
		}
		if (size_out != NULL) {
			*size_out = ent.size;
		}
		return ent.offset;
	}
	return 0;
}

static unsigned
smem_scan_items_ro(const volatile uint8_t *base, uint32_t smem_sz,
    uint32_t part_off, uint32_t cacheline, struct mpss_smem_item *out, unsigned max,
    uint32_t *free_bytes_out)
{
	struct mpss_smem_part_hdr hdr;
	struct mpss_smem_entry_hdr ent;
	uint32_t at, step_back;
	unsigned count = 0;

	if (part_off == 0 || !smem_peek_ro(base, smem_sz, part_off, &hdr, sizeof(hdr)) ||
	    hdr.free_uncached > hdr.size || hdr.free_cached > hdr.size) {
		return 0;
	}
	if (free_bytes_out != NULL) {
		*free_bytes_out = (hdr.free_cached >= hdr.free_uncached) ? (hdr.free_cached - hdr.free_uncached) : 0;
	}
	for (at = sizeof(hdr); at + sizeof(ent) <= hdr.free_uncached;) {
		if (!smem_peek_ro(base, smem_sz, part_off + at, &ent, sizeof(ent)) ||
		    ent.canary != SMEM_CANARY || ent.size > hdr.size || ent.padding_data > ent.size) {
			break;
		}
		if (count < max) {
			out[count].item = ent.item;
			out[count].offset = part_off + at + (uint32_t)sizeof(ent) + ent.padding_header;
			out[count].size = ent.size - ent.padding_data;
		}
		count++;
		uint32_t adv = (uint32_t)sizeof(ent) + ent.padding_header + ent.size;
		if (adv == 0 || adv > hdr.size - at) {
			break;
		}
		at += adv;
	}
	if (cacheline == 0 || (cacheline & (cacheline - 1)) != 0) {
		return count;
	}
	step_back = ((uint32_t)sizeof(ent) + cacheline - 1U) & ~(cacheline - 1U);
	for (at = hdr.size - step_back; at > hdr.free_cached && at < hdr.size;) {
		if (!smem_peek_ro(base, smem_sz, part_off + at, &ent, sizeof(ent)) ||
		    ent.canary != SMEM_CANARY || ent.size > at || ent.padding_data > ent.size) {
			break;
		}
		if (count < max) {
			out[count].item = ent.item;
			out[count].offset = part_off + at - ent.size;
			out[count].size = ent.size - ent.padding_data;
		}
		count++;
		if (ent.size + step_back > at) {
			break;
		}
		at -= ent.size + step_back;
	}
	return count;
}

static const struct mpss_smem_item *
find_item_in_list(const struct mpss_smem_item *items, unsigned count, uint32_t id)
{
	for (unsigned i = 0; i < count; i++) {
		if (items[i].item == id) {
			return &items[i];
		}
	}
	return NULL;
}

static void
dump_smp2p_ro(const char *label, const volatile uint8_t *base, uint32_t smem_sz,
    const struct mpss_smem_item *it, int32_t *slave_val_out)
{
	struct mpss_smp2p_item w;
	char line[256];
	int at = 0;

	if (it == NULL) {
		say("mpss-l1:   SMP2P %s: not present\n", label);
		return;
	}
	if (it->size < sizeof(w) || !smem_peek_ro(base, smem_sz, it->offset, &w, sizeof(w))) {
		say("mpss-l1:   SMP2P %s: item %u present (%u B, too small)\n", label, it->item, it->size);
		return;
	}
	if (w.magic != SMP2P_MAGIC) {
		say("mpss-l1:   SMP2P %s: item %u present (%u B, uninitialized magic 0x%x)\n",
		    label, it->item, it->size, w.magic);
		return;
	}
	line[0] = '\0';
	for (unsigned i = 0; i < w.valid && i < 16U; i++) {
		if (slave_val_out != NULL && strncmp(w.entry[i].name, "slave-kernel", 16) == 0) {
			*slave_val_out = (int32_t)w.entry[i].value;
		}
		if (at < (int)sizeof(line) - 32) {
			at += snprintf(line + at, sizeof(line) - (size_t)at, " %.16s=0x%x;",
			    w.entry[i].name, w.entry[i].value);
		}
	}
	say("mpss-l1:   SMP2P %s (item %u): v%u feat=0x%x %u->%u valid=%u/%u:%s\n",
	    label, it->item, w.version & 0xff, w.version >> 8, w.local, w.remote, w.valid, w.total, line);
}

static void
step4_check_smem_smp2p(const struct hakios_soc_facts *soc)
{
	uint64_t pa = (soc != NULL && soc->smem_phys != 0) ? soc->smem_phys : 0x81D00000ULL;
	uint32_t sz = (soc != NULL && soc->smem_size != 0) ? (uint32_t)soc->smem_size : 0x200000U;
	struct mpss_iomap smem_map;
	const volatile uint8_t *base;
	uint32_t cl = 0, psz = 0, free_b = 0, p_mpss, p_glob;
	struct mpss_smem_item *items = NULL;
	unsigned cnt = 0;
	const struct mpss_smem_item *it_in, *it_out, *it_desc, *it_tx, *it_rx, *it_crash;
	int32_t slave_val = -1;

	say("mpss-l1: [4/5] read-only SMEM/SMP2P inspection @ 0x%llx (%u KiB) [zero writes, IPCC untouched]\n",
	    pa, sz >> 10);
	if (!mpss_iomap_open(&smem_map, pa, sz, VM_WIMG_WCOMB)) {
		say("mpss-l1: [4/5] mpss_iomap_open(smem) failed\n");
		return;
	}
	base = (const volatile uint8_t *)smem_map.va;
	items = kalloc_data(128 * sizeof(*items), Z_WAITOK | Z_ZERO);
	if (items == NULL) {
		mpss_iomap_close(&smem_map);
		return;
	}

	p_mpss = smem_find_partition_ro(base, sz, SMEM_HOST_APPS, SMEM_HOST_MPSS, &cl, &psz);
	if (p_mpss == 0) {
		say("mpss-l1:   APPS<->MPSS (0<->1) SMEM partition: NOT FOUND\n");
	} else {
		char list[256];
		int at = 0;

		cnt = smem_scan_items_ro(base, sz, p_mpss, cl, items, 128, &free_b);
		list[0] = '\0';
		for (unsigned i = 0; i < cnt && i < 128 && at < (int)sizeof(list) - 18; i++) {
			at += snprintf(list + at, sizeof(list) - (size_t)at, " %u(%u)", items[i].item, items[i].size);
		}
		say("mpss-l1:   APPS<->MPSS partition @ 0x%llx (size=0x%x free=0x%x cl=%u items=%u):%s\n",
		    pa + p_mpss, psz, free_b, cl, cnt, list);

		it_in = find_item_in_list(items, MIN(cnt, 128U), ITEM_SMP2P_MPSS_IN);
		it_out = find_item_in_list(items, MIN(cnt, 128U), ITEM_SMP2P_MPSS_OUT);
		it_desc = find_item_in_list(items, MIN(cnt, 128U), ITEM_GLINK_DESC);
		it_tx = find_item_in_list(items, MIN(cnt, 128U), ITEM_GLINK_TX);
		it_rx = find_item_in_list(items, MIN(cnt, 128U), ITEM_GLINK_RX);
		it_crash = find_item_in_list(items, MIN(cnt, 128U), ITEM_MPSS_CRASH);

		dump_smp2p_ro("in(435)", base, sz, it_in, &slave_val);
		dump_smp2p_ro("out(428)", base, sz, it_out, NULL);
		say("mpss-l1:   GLINK items: desc(478)=%s(%uB) tx(479)=%s(%uB) rx(480)=%s(%uB)\n",
		    it_desc ? "yes" : "no", it_desc ? it_desc->size : 0U,
		    it_tx ? "yes" : "no", it_tx ? it_tx->size : 0U,
		    it_rx ? "yes" : "no", it_rx ? it_rx->size : 0U);

		if (it_crash == NULL) {
			uint32_t gcl = 0, gsz = 0;
			p_glob = smem_find_partition_ro(base, sz, SMEM_HOST_GLOBAL, SMEM_HOST_GLOBAL, &gcl, &gsz);
			if (p_glob != 0) {
				unsigned gcnt = smem_scan_items_ro(base, sz, p_glob, gcl, items, 128, NULL);
				it_crash = find_item_in_list(items, MIN(gcnt, 128U), ITEM_MPSS_CRASH);
			}
		}
		if (it_crash != NULL && it_crash->size > 0) {
			char reason[128];
			uint32_t take = MIN(it_crash->size, (uint32_t)(sizeof(reason) - 1));
			memset(reason, 0, sizeof(reason));
			(void)smem_peek_ro(base, sz, it_crash->offset, reason, take);
			for (uint32_t i = 0; i < take && reason[i] != '\0'; i++) {
				if ((unsigned char)reason[i] < 0x20 || (unsigned char)reason[i] >= 0x7f) {
					reason[i] = '.';
				}
			}
			say("mpss-l1:   crash item(421): present (%u B) \"%s\"\n", it_crash->size, reason);
		} else {
			say("mpss-l1:   crash item(421): not present (clean)\n");
		}

		lck_mtx_lock(&modem_l1_lock);
		l1_stats.smem_part_ok = true;
		l1_stats.smem_items = cnt;
		l1_stats.smp2p_in_present = it_in != NULL ? 1U : 0U;
		l1_stats.smp2p_out_present = it_out != NULL ? 1U : 0U;
		l1_stats.smp2p_slave_val = slave_val;
		lck_mtx_unlock(&modem_l1_lock);
	}

	kfree_data(items, 128 * sizeof(*items));
	mpss_iomap_close(&smem_map);
}

/* ---- Step 5: Read-only APPS SMMU GR0 SMR/S2CR & CB headroom check ---- */

static void
step5_check_apps_smmu(const struct hakios_soc_facts *soc)
{
	static const struct {
		const char *name;
		uint16_t    sid;
	} ipa_sids[] = {
		{ "ipa_smmu_ap",   0x4a0 },
		{ "ipa_smmu_wlan", 0x4a1 },
		{ "ipa_smmu_uc",   0x4a2 },
		{ "ipa_smmu_11ad", 0x4a4 },
	};
	uint64_t pa = (soc != NULL && soc->apps_smmu_phys != 0) ? soc->apps_smmu_phys : 0x15000000ULL;
	struct mpss_iomap smmu_map;
	vm_offset_t smmu;
	uint32_t scr0, idr0, idr1, idr2, smrs, banks, page, pages;
	uint32_t smr_used = 0, cb_ref_cnt = 0, ipa_conflicts = 0;
	uint64_t cb_ref_bits[4] = { 0, 0, 0, 0 };

	say("mpss-l1: [5/5] read-only APPS SMMU GR0 audit @ 0x%llx\n", pa);
	if (!mpss_iomap_open(&smmu_map, pa, APPS_SMMU_SIZE, VM_WIMG_IO)) {
		say("mpss-l1: [5/5] mpss_iomap_open(apps_smmu) failed\n");
		return;
	}
	smmu = smmu_map.va;

	lck_mtx_lock(&redwood_smmu_lock);
	scr0 = rd32(smmu + SMMU_SCR0);
	idr0 = rd32(smmu + SMMU_IDR0);
	idr1 = rd32(smmu + SMMU_IDR1);
	idr2 = rd32(smmu + SMMU_IDR2);
	smrs = idr0 & 0xFFU;
	banks = idr1 & 0xFFU;
	page = (idr1 >> 31) ? 0x10000U : 0x1000U;
	pages = 1U << (((idr1 >> 28) & 7U) + 1U);

	/* Only read GR0 SMR/S2CR within SMMUv2 128-slot window (0x800..0x9fc / 0xc00..0xdfc), matching hakios_dada_wifi.c */
	uint32_t smr_cnt = MIN(smrs, 128U);
	uint32_t bank_cnt = MIN(banks, 128U);
	uint32_t ipa_hit_smr[4] = { 0, 0, 0, 0 };
	uint32_t ipa_hit_s2cr[4] = { 0, 0, 0, 0 };
	int32_t  ipa_hit_idx[4] = { -1, -1, -1, -1 };
	for (uint32_t n = 0; n < smr_cnt; n++) {
		uint32_t smr = rd32(smmu + SMMU_SMR(n));
		uint32_t s2cr;

		if ((smr & SMMU_SMR_VALID) == 0) {
			continue;
		}
		smr_used++;
		s2cr = rd32(smmu + SMMU_S2CR(n));
		if (((s2cr >> 16) & 3U) == 0U) {
			uint32_t cbndx = s2cr & 0xFFU;
			if (cbndx < 128U) {
				cb_ref_bits[cbndx >> 6] |= (1ULL << (cbndx & 63U));
			}
		}
		uint32_t mask = (smr >> 16) & 0x7FFFU;
		for (unsigned k = 0; k < sizeof(ipa_sids) / sizeof(ipa_sids[0]); k++) {
			if (((smr ^ ipa_sids[k].sid) & 0x7FFFU & ~mask) == 0) {
				ipa_conflicts++;
				if (ipa_hit_idx[k] < 0) {
					ipa_hit_idx[k] = (int32_t)n;
					ipa_hit_smr[k] = smr;
					ipa_hit_s2cr[k] = s2cr;
				}
			}
		}
	}

	bool have_last_cb = false;
	uint32_t last_cb = 0, cbar = 0, cba2r = 0, sctlr = 0;
	/* Also inspect last CB (shared bypass bank used by audio/wifi, verified HLOS-readable on SM8750) */
	if (banks >= 2 && banks <= 128U && pages <= 128U && (idr1 >> 31) == 0 &&
	    ((uint64_t)(pages + banks) * page) <= APPS_SMMU_SIZE) {
		last_cb = banks - 1U;
		uint32_t last_cb_off = (pages + last_cb) * page;
		cbar = rd32(smmu + SMMU_CBAR(last_cb));
		cba2r = rd32(smmu + SMMU_CBA2R(last_cb));
		sctlr = rd32(smmu + last_cb_off);
		have_last_cb = true;
	}
	lck_mtx_unlock(&redwood_smmu_lock);

	say("mpss-l1:   SMMU sCR0=0x%x IDR0=0x%x (%u SMRs) IDR1=0x%x (%u CBs, cb_base=0x%x, pg=0x%x) IDR2=0x%x\n",
	    scr0, idr0, smrs, idr1, banks, pages * page, page, idr2);
	for (unsigned k = 0; k < sizeof(ipa_sids) / sizeof(ipa_sids[0]); k++) {
		if (ipa_hit_idx[k] >= 0) {
			say("mpss-l1:   IPA SID match: %s (0x%x) hits SMR[%d]=0x%x -> S2CR=0x%x\n",
			    ipa_sids[k].name, ipa_sids[k].sid, ipa_hit_idx[k], ipa_hit_smr[k], ipa_hit_s2cr[k]);
		}
	}
	for (uint32_t b = 0; b < bank_cnt; b++) {
		if ((cb_ref_bits[b >> 6] & (1ULL << (b & 63U))) != 0) {
			cb_ref_cnt++;
		}
	}
	if (have_last_cb) {
		say("mpss-l1:   shared last CB[%u]: CBAR=0x%x CBA2R=0x%x SCTLR=0x%x\n",
		    last_cb, cbar, cba2r, sctlr);
	}

	mpss_iomap_close(&smmu_map);

	lck_mtx_lock(&modem_l1_lock);
	l1_stats.smmu_smr_used = smr_used;
	l1_stats.smmu_smr_total = smr_cnt;
	l1_stats.smmu_cb_ref = cb_ref_cnt;
	l1_stats.smmu_cb_total = bank_cnt;
	l1_stats.smmu_ipa_conflicts = ipa_conflicts;
	lck_mtx_unlock(&modem_l1_lock);

	say("mpss-l1: [5/5] SMMU headroom: SMR free=%u/%u (IDR0=%u), CB unreferenced=%u/%u (IDR1=%u), IPA v5.5 4-SID conflicts=%u\n",
	    smr_cnt >= smr_used ? smr_cnt - smr_used : 0U, smr_cnt, smrs,
	    bank_cnt >= cb_ref_cnt ? bank_cnt - cb_ref_cnt : 0U, bank_cnt, banks, ipa_conflicts);
}

/* ==========================================================================================
 * Step 20 (Phase 4) L2 controlled MPSS probe (mpss_probe=2 preflight, mpss_probe=3 boot/QMI)
 *
 * Strictly unreachable when mpss_probe == 0 or mpss_probe == 1 (L1 remains 0 hardware writes).
 * ========================================================================================== */

#define MPSS_PAS_CORE               4U
#define MPSS_PAS_DTB                0x26U
#define MPSS_PAS_ACTIVE_CORE        (1U << 0)
#define MPSS_PAS_ACTIVE_DTB         (1U << 1)

/* TrustZone SCM calling convention (verified against redwood_adsp.c:1445-1498 & 4277) */
#define SCM_64                      (1ULL << 30)
#define SCM_SIP                     (2ULL << 24)
#define SCM_CALL(svc, cmd)          ((((uint64_t)(svc)) << 8) | (uint64_t)(cmd))
#define SCM_PAS_INIT_IMAGE          SCM_CALL(2, 1)
#define SCM_PAS_MEM_SETUP           SCM_CALL(2, 2)
#define SCM_PAS_AUTH_AND_RESET      SCM_CALL(2, 5)
#define SCM_PAS_SHUTDOWN            SCM_CALL(2, 6)
#define SCM_ASSIGN_MEM              SCM_CALL(0x0c, 0x16)
#define SCM_ONE_VALUE               1ULL
#define SCM_THREE_VALUES            3ULL
#define SCM_VALUE_AND_BUFFER        (2ULL | (2ULL << 6))
#define SCM_ASSIGN_ARGS             0x1117ULL
#define SCM_INTERRUPTED             1ULL

/* lowdma <4 GiB staging slots (16 KiB aligned inside [lowdma+2 MiB .. lowdma+4 MiB]) */
#define MPSS_LOWDMA_STAGE_OFF       0x200000ULL
#define MPSS_STAGE_MDT_OFF          0x0000ULL
#define MPSS_STAGE_DTB_MDT_OFF      0x4000ULL
#define MPSS_STAGE_ASSIGN_OFF       0x8000ULL
#define MPSS_STAGE_SPAN             0xC000ULL
#define MPSS_LOWDMA_MIN_MB          4U
#define MPSS_L3A_LOWDMA_MIN_MB      16U

/* L3a RAM-Only rmtfs shared DMA window (matches nx789j-stock.dts qcom,rmtfs_sharedmem@0 = 4 MiB) */
#define MPSS_RMTFS_MEM_SIZE         0x400000ULL         /* 4 MiB <4 GiB at top of lowdma */
#define MPSS_RMTFS_TOP_GUARD        0x10000ULL          /* 64 KiB guard below top of lowdma */
#define MPSS_RMTFS_SECTOR_SIZE      512U
#define MPSS_RMTFS_MAX_SECTORS      (MPSS_RMTFS_MEM_SIZE / MPSS_RMTFS_SECTOR_SIZE)
#define MPSS_RMTFS_MAX_VFILES       8U
#define MPSS_RMTFS_MAX_SHADOW_FILES 2U                  /* cap ephemeral write RAM <= 8 MiB */

/* TrustZone VMIDs & permissions for SCM_ASSIGN_MEM */
#define MPSS_VMID_HLOS              3U
#define MPSS_VMID_MSS_MSA           0xFU
#define MPSS_PERM_RW                6U

/* PAS decrypt_shutdown retry constants (Linux mainline drivers/remoteproc/qcom_q6v5_pas.c) */
#define MPSS_PAS_DECRYPT_DELAY_MS   100U
#define MPSS_PAS_DECRYPT_MAX_RETRY  50U

/* TCSR hwlock #3 (nx789j-stock.dts: syscon@1f40000 + 3 * 0x1000) & IPCC (0x406000) */
#define NX_TCSR_SMEM_LOCK_PHYS      0x01F43000ULL
#define NX_TCSR_LOCK_SIZE           0x1000UL
#define NX_TCSR_LOCK_OWNER_APPS     1U
#define NX_IPCC_DEFAULT_PHYS        0x00406000ULL
#define NX_IPCC_SIZE                0x1000UL
#define IPCC_REG_SEND               0x0CU
#define IPCC_REG_ENABLE             0x14U
#define IPCC_REG_DISABLE            0x18U
#define IPCC_CLIENT_MPSS            2U
#define IPCC_SIG_GLINK              0U
#define IPCC_SIG_SMP2P              2U

/* SMP2P wire layout (redwood_adsp.c:507-528; nx789j-stock.dts:10756 bit 7 = shutdown-ack) */
#define SMP2P_VER_1                 1U
#define SMP2P_FEAT_RESTART_ACKS     1U
#define SMP2P_FLAG_RESTART_DONE     (1U << 0)
#define SMP2P_FLAG_RESTART_ACK      (1U << 1)
#define SMP2P_OFF_VERSION           4U
#define SMP2P_OFF_PROCS             8U
#define SMP2P_OFF_COUNTS            12U
#define SMP2P_OFF_FLAGS             16U
#define SMP2P_OFF_NAME(i)           (20U + 20U * (i))
#define SMP2P_OFF_VALUE(i)          (36U + 20U * (i))
#define SMP2P_BIT_FATAL             (1U << 0)
#define SMP2P_BIT_READY             (1U << 1)
#define SMP2P_BIT_HANDOVER          (1U << 2)
#define SMP2P_BIT_STOP_ACK          (1U << 3)
#define SMP2P_BIT_SHUTDOWN_ACK      (1U << 7)
#define SMP2P_BIT_STOP_REQ          (1U << 0)

/* GLINK SMEM wire layout (redwood_adsp.c:2241-2266) */
#define GLINK_OFF_OUR_TAIL          0U
#define GLINK_OFF_OUR_HEAD          4U
#define GLINK_OFF_THEIR_TAIL        8U
#define GLINK_OFF_THEIR_HEAD        12U
#define GLINK_FIFO_RESERVE          16U
#define GLINK_FIFO_DEFAULT_SIZE     16384U
#define GLINK_VER_1                 1U
#define GLINK_FEAT_INTENT_REUSE     1U

enum {
	GL_CMD_VERSION            = 0,
	GL_CMD_VERSION_ACK        = 1,
	GL_CMD_OPEN               = 2,
	GL_CMD_CLOSE              = 3,
	GL_CMD_OPEN_ACK           = 4,
	GL_CMD_INTENT             = 5,
	GL_CMD_DONE               = 6,
	GL_CMD_INTENT_REQ         = 7,
	GL_CMD_INTENT_REQ_ACK     = 8,
	GL_CMD_DATA               = 9,
	GL_CMD_CLOSE_ACK          = 11,
	GL_CMD_DATA_MORE          = 12,
	GL_CMD_READ_NOTIFY        = 13,
	GL_CMD_DONE_REUSE         = 14,
	GL_CMD_SIGNALS            = 15,
};

/* QRTR wire layout (Node 1 = APPS, Node 0 = MPSS) */
#define QRTR_NODE_APPS              1U
#define QRTR_NODE_BCAST             0xFFFFFFFFU
#define QRTR_PORT_CTRL              0xFFFFFFFEU
#define QRTR_LOCAL_PORT_DMS         0x4001U
#define QRTR_LOCAL_PORT_UIM         0x4002U
#define QRTR_LOCAL_PORT_SSCTL       0x4003U
#define QRTR_LOCAL_PORT_PDMAP       0x4010U
#define QRTR_LOCAL_PORT_RMTFS       0x4011U

enum {
	QRTR_PKT_DATA             = 1,
	QRTR_PKT_HELLO            = 2,
	QRTR_PKT_BYE              = 3,
	QRTR_PKT_NEW_SERVER       = 4,
	QRTR_PKT_DEL_SERVER       = 5,
	QRTR_PKT_DEL_CLIENT       = 6,
	QRTR_PKT_RESUME_TX        = 7,
	QRTR_PKT_NEW_LOOKUP       = 10,
	QRTR_PKT_DEL_LOOKUP       = 11,
};

/* QMI service & message IDs (verified against linux-msm/{pd-mapper,rmtfs}, qcom_sysmon.c & libqmi) */
#define QMI_SVC_DMS                 2U
#define QMI_SVC_NAS                 3U
#define QMI_SVC_UIM                 11U
#define QMI_SVC_RMTFS               14U
#define QMI_SVC_EFS                 21U
#define QMI_SVC_SSCTL               43U
#define QMI_SVC_IPA                 49U
#define QMI_SVC_DHMS                52U
#define QMI_SVC_PD_MAPPER           64U     /* servreg_locator (APPS hosts v1.1 = 0x101) */
#define QMI_SVC_SERVREG             66U     /* servreg_notif (MPSS hosts v1.180) */

#define QMI_PDMAP_INST_WORD         0x00000101U /* version=1, instance=1 (qrtr_lookup.txt:113 & pd-mapper) */
#define QMI_RMTFS_INST_WORD         0x00000001U /* version=1, instance=0 (qrtr_lookup.txt:114 & rmtfs) */
#define QMI_SSCTL_MPSS_INST         0x12U       /* sm8750_mpss_resource.ssctl_id = 18 */

#define QMI_FLAG_REQ                0x00U
#define QMI_FLAG_RESP               0x02U
#define QMI_FLAG_IND                0x04U

#define QMI_DMS_GET_MFR             0x0021U
#define QMI_DMS_GET_MODEL           0x0022U
#define QMI_DMS_GET_REV             0x0023U
#define QMI_DMS_GET_OP_MODE         0x002DU
#define QMI_UIM_GET_CARD_STATUS     0x002FU
#define QMI_UIM_GET_SLOTS_STATUS    0x0047U
#define QMI_SSCTL_SHUTDOWN_REQ      0x0021U
#define QMI_SSCTL_SHUTDOWN_IND      0x0021U

#define QMI_PDMAP_IND_REG           0x0020U
#define QMI_PDMAP_GET_DOMAIN_LIST   0x0021U
#define QMI_PDMAP_PFR               0x0024U

#define QMI_RMTFS_OPEN              0x0001U
#define QMI_RMTFS_CLOSE             0x0002U
#define QMI_RMTFS_RW_IOVEC          0x0003U
#define QMI_RMTFS_ALLOC_BUFF        0x0004U
#define QMI_RMTFS_GET_DEV_ERROR     0x0005U

#define MPSS_L2_DEFAULT_TIMEOUT_S   15U
#define MPSS_L3A_DEFAULT_TIMEOUT_S  20U
#define MPSS_L2_MIN_TIMEOUT_S       3U
#define MPSS_L2_MAX_TIMEOUT_S       30U
#define MPSS_L2_READY_WAIT_MS       10000U
#define MPSS_SSCTL_WAIT_MS          3000U

/* Atomic active PAS mask used by lockless hakios_nx789j_modem_quiesce() */
static volatile uint32_t mpss_pas_active_mask;
static uint32_t mpss_probe_mode;

struct mpss_l2_summary {
	uint32_t mode;
	char     state[24];
	int32_t  assign_rc[2];
	int32_t  rmtfs_assign_rc;
	int32_t  rmtfs_unassign_rc;
	int32_t  dtb_init_rc;
	int32_t  dtb_setup_rc;
	int32_t  dtb_auth_rc;
	int32_t  modem_init_rc;
	int32_t  modem_setup_rc;
	int32_t  modem_auth_rc;
	uint32_t load_ms;
	int32_t  ready_ms;
	bool     smp2p_fatal;
	bool     glink_open;
	uint32_t qrtr_hellos;
	uint32_t qrtr_svcs;
	uint32_t qrtr_lookups;
	bool     rmtfs_looked;
	bool     pdmapper_looked;
	bool     dhms_looked;
	uint32_t pd_reqs;
	uint32_t pd_hits;
	uint32_t rmtfs_opens;
	uint32_t rmtfs_allocs;
	uint32_t rmtfs_rd_ops;
	uint32_t rmtfs_wr_ops;
	uint64_t rmtfs_rd_bytes;
	uint64_t rmtfs_wr_bytes;
	bool     dms_found;
	bool     uim_found;
	bool     nas_found;
	uint32_t dms_ok_mask;           /* bits: 0=mfr, 1=model, 2=rev, 3=opmode */
	int32_t  dms_op_mode;
	char     dms_mfr[32];
	char     dms_model[32];
	char     dms_rev[64];
	uint32_t uim_ok_mask;           /* bits: 0=slots, 1=card_status */
	char     uim_slots[64];
	char     uim_cards[64];
	bool     ssctl_acked;
	uint32_t shutdown_retries;
	int32_t  shutdown_core_rc;
	int32_t  shutdown_dtb_rc;
	char     crash_reason[96];
};

static struct mpss_l2_summary l2_stats = {
	.state = "idle",
	.ready_ms = -1,
	.dms_op_mode = -1,
};

static int
sysctl_nx789j_mpss_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char buf[768];
	struct mpss_l2_summary s;

	lck_mtx_lock(&modem_l1_lock);
	s = l2_stats;
	lck_mtx_unlock(&modem_l1_lock);

	snprintf(buf, sizeof(buf),
	    "mode=%u state=%s assign=%d/%d rmtmem=%d/%d dtb=%d/%d/%d modem=%d/%d/%d load_ms=%u "
	    "ready_ms=%d fatal=%u glink=%u qrtr(h=%u,s=%u,l=%u) "
	    "pd(req=%u,hit=%u) rmtfs(o=%u,a=%u,r=%u/%lluB,w=%u/%lluB) "
	    "dms(f=%u,ok=0x%x,op=%d,mfr=%s,mdl=%s,rev=%s) uim(f=%u,ok=0x%x,slots=%s,cards=%s) "
	    "shut=%d/%d(ss=%u,rt=%u) crash=%s",
	    s.mode, s.state, s.assign_rc[0], s.assign_rc[1], s.rmtfs_assign_rc, s.rmtfs_unassign_rc,
	    s.dtb_init_rc, s.dtb_setup_rc, s.dtb_auth_rc,
	    s.modem_init_rc, s.modem_setup_rc, s.modem_auth_rc, s.load_ms,
	    s.ready_ms, s.smp2p_fatal ? 1U : 0U, s.glink_open ? 1U : 0U,
	    s.qrtr_hellos, s.qrtr_svcs, s.qrtr_lookups,
	    s.pd_reqs, s.pd_hits,
	    s.rmtfs_opens, s.rmtfs_allocs,
	    s.rmtfs_rd_ops, (unsigned long long)s.rmtfs_rd_bytes,
	    s.rmtfs_wr_ops, (unsigned long long)s.rmtfs_wr_bytes,
	    s.dms_found ? 1U : 0U, s.dms_ok_mask, s.dms_op_mode,
	    s.dms_mfr[0] ? s.dms_mfr : "none", s.dms_model[0] ? s.dms_model : "none",
	    s.dms_rev[0] ? s.dms_rev : "none",
	    s.uim_found ? 1U : 0U, s.uim_ok_mask,
	    s.uim_slots[0] ? s.uim_slots : "none", s.uim_cards[0] ? s.uim_cards : "none",
	    s.shutdown_core_rc, s.shutdown_dtb_rc, s.ssctl_acked ? 1U : 0U, s.shutdown_retries,
	    s.crash_reason[0] ? s.crash_reason : "clean");
	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_mpss_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_mpss_stats, "A", "NX789J SM8750 MPSS L2/L3a controlled probe summary");

/* ---- L2 low-level MMIO, WCOMB & TrustZone SCM primitives (never called in mpss_probe=1) ---- */

static void __attribute__((noinline))
wr32(vm_offset_t addr, uint32_t v)
{
	__asm__ volatile ("str %w0, [%1]" : : "r" (v), "r" (addr) : "memory");
}

static void
dsb_sy(void)
{
	__asm__ volatile ("dsb sy" : : : "memory");
}

static void
sleep_ms(uint32_t ms)
{
	if (ms > 0) {
		delay_for_interval(ms, NSEC_PER_MSEC);
	}
}

static void
io_zero_wcomb(vm_offset_t dst, size_t len)
{
	size_t i = 0;

	while (i < len && ((dst + i) & 7U) != 0) {
		*(volatile uint8_t *)(dst + i) = 0;
		i++;
	}
	for (; i + 8 <= len; i += 8) {
		*(volatile uint64_t *)(dst + i) = 0;
	}
	for (; i < len; i++) {
		*(volatile uint8_t *)(dst + i) = 0;
	}
}

static void
io_copy_wcomb(vm_offset_t dst, const uint8_t *src, size_t len)
{
	size_t i = 0;

	while (i < len && ((dst + i) & 7U) != 0) {
		*(volatile uint8_t *)(dst + i) = src[i];
		i++;
	}
	for (; i + 8 <= len; i += 8) {
		uint64_t w;
		memcpy(&w, src + i, 8);
		*(volatile uint64_t *)(dst + i) = w;
	}
	for (; i < len; i++) {
		*(volatile uint8_t *)(dst + i) = src[i];
	}
}

/* Aligned volatile read from WCOMB/Device-GRE memory outside XNU RAM (never use raw libc memcpy) */
static void
io_read_wcomb(uint8_t *dst, vm_offset_t src, size_t len)
{
	size_t i = 0;

	while (i < len && ((src + i) & 7U) != 0) {
		dst[i] = *(const volatile uint8_t *)(src + i);
		i++;
	}
	for (; i + 8 <= len; i += 8) {
		uint64_t w = *(const volatile uint64_t *)(src + i);
		memcpy(dst + i, &w, 8);
	}
	for (; i < len; i++) {
		dst[i] = *(const volatile uint8_t *)(src + i);
	}
}

static int32_t
scm_raw(uint64_t func, uint64_t arginfo, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t x5_val, uint64_t *ans_out)
{
	uint64_t fn = func | SCM_64 | SCM_SIP;
	uint64_t session = 0;

	for (int i = 0; i < 100; i++) {
		register uint64_t x0 __asm__("x0") = (i == 0) ? fn : SCM_INTERRUPTED;
		register uint64_t x1 __asm__("x1") = arginfo;
		register uint64_t x2 __asm__("x2") = a0;
		register uint64_t x3 __asm__("x3") = a1;
		register uint64_t x4 __asm__("x4") = a2;
		register uint64_t x5 __asm__("x5") = x5_val;
		register uint64_t x6 __asm__("x6") = session;
		register uint64_t x7 __asm__("x7") = 0;

		__asm__ volatile ("smc #0"
		    : "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3), "+r" (x4), "+r" (x5), "+r" (x6), "+r" (x7)
		    :
		    : "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");
		session = x6;
		if (x0 != SCM_INTERRUPTED) {
			if (ans_out != NULL) {
				*ans_out = x1;
			}
			return (int32_t)x0;
		}
	}
	if (ans_out != NULL) {
		*ans_out = ~0ULL;
	}
	return -1;
}

/* Lockless, sleep-free quiesce entry point for loader_return.c panic/reboot path.
 * Strict no-op when mpss_probe=0/1 or after normal L2 shutdown. */
void
hakios_nx789j_modem_quiesce(void)
{
	uint32_t active = __atomic_exchange_n(&mpss_pas_active_mask, 0U, __ATOMIC_ACQ_REL);
	uint64_t ans = 0;

	if (active == 0U) {
		return;
	}
	if ((active & MPSS_PAS_ACTIVE_CORE) != 0U) {
		(void)scm_raw(SCM_PAS_SHUTDOWN, SCM_ONE_VALUE, MPSS_PAS_CORE, 0, 0, 0, &ans);
	}
	if ((active & MPSS_PAS_ACTIVE_DTB) != 0U) {
		(void)scm_raw(SCM_PAS_SHUTDOWN, SCM_ONE_VALUE, MPSS_PAS_DTB, 0, 0, 0, &ans);
	}
}

/* ---- L2/L3a memory VMID assignment (<4 GiB WCOMB staging page) ---- */

static int32_t
mpss_assign_mem_ex(uint64_t stage_base, uint64_t phys_addr, uint64_t size,
    const uint32_t *src_vmids, uint32_t n_src,
    const uint32_t *dst_vmids, const uint32_t *dst_perms, uint32_t n_dst,
    const char *label)
{
	uint64_t stage_pa = stage_base + MPSS_STAGE_ASSIGN_OFF;
	struct mpss_iomap map;
	uint64_t ans = ~0ULL;
	uint8_t buf[256];
	uint64_t u64;
	int32_t rc, eff;

	if (n_src == 0 || n_src > 2U || n_dst == 0 || n_dst > 2U) {
		return -EINVAL;
	}
	if (!mpss_iomap_open(&map, stage_pa, PAGE_SIZE, VM_WIMG_WCOMB)) {
		say("mpss-l2:   assign_mem[%s](0x%llx, 0x%llx): lowdma map failed\n",
		    label, (unsigned long long)phys_addr, (unsigned long long)size);
		return -1;
	}
	memset(buf, 0, sizeof(buf));
	for (uint32_t i = 0; i < n_src; i++) {
		memcpy(buf + 4U * i, &src_vmids[i], 4);
	}
	memcpy(buf + 64, &phys_addr, 8);
	memcpy(buf + 72, &size, 8);
	for (uint32_t i = 0; i < n_dst; i++) {
		memcpy(buf + 128U + 24U * i, &dst_vmids[i], 4);
		memcpy(buf + 132U + 24U * i, &dst_perms[i], 4);
	}
	u64 = 4ULL * n_src;             /* src_sz */
	memcpy(buf + 192, &u64, 8);
	u64 = stage_pa + 128ULL;        /* dest vmperm array PA */
	memcpy(buf + 200, &u64, 8);
	u64 = 24ULL * n_dst;            /* n_dst * sizeof(qcom_scm_memprot_vmperm) */
	memcpy(buf + 208, &u64, 8);
	u64 = 0ULL;                     /* spare */
	memcpy(buf + 216, &u64, 8);

	io_zero_wcomb(map.va, PAGE_SIZE);
	io_copy_wcomb(map.va, buf, sizeof(buf));
	dsb_sy();
	rc = scm_raw(SCM_ASSIGN_MEM, SCM_ASSIGN_ARGS, stage_pa + 64ULL, 16ULL, stage_pa, stage_pa + 192ULL, &ans);
	mpss_iomap_close(&map);
	eff = (rc == 0 && ans == 0) ? 0 : (rc != 0 ? rc : (int32_t)ans);
	say("mpss-l2:   assign_mem[%s] 0x%llx (+0x%llx): rc=%d ans=0x%llx\n",
	    label, (unsigned long long)phys_addr, (unsigned long long)size, rc, (unsigned long long)ans);
	return eff;
}

static int32_t
mpss_assign_mem(uint64_t stage_base, uint64_t phys_addr, uint64_t size)
{
	static const uint32_t src[1] = { MPSS_VMID_HLOS };
	static const uint32_t dst[1] = { MPSS_VMID_MSS_MSA };
	static const uint32_t perm[1] = { MPSS_PERM_RW };

	return mpss_assign_mem_ex(stage_base, phys_addr, size, src, 1U, dst, perm, 1U, "dsm->mss");
}

/* ---- L2 256 KiB streaming PAS loader (modem_dtb PAS 0x26 & modem PAS 4) ---- */

static bool
mpss_pas_load_stream(const char *base_name, uint32_t pas_id, uint32_t active_bit,
    uint64_t region_base, uint64_t region_size, uint64_t hdr_phys, uint8_t *bounce,
    bool do_auth, int32_t *init_rc_out, int32_t *setup_rc_out, int32_t *auth_rc_out)
{
	char fname[48];
	void *hdl = NULL;
	uint64_t fsize = 0, lowest = UINT64_MAX, highest = 0, span, setup, ans = ~0ULL;
	size_t got = 0;
	uint8_t *mdt = NULL;
	uint32_t phoff, phentsize, phnum, segs_written = 0;
	uint64_t bytes_written = 0;
	struct mpss_iomap hdr_map, mem_map;
	int32_t rc;
	int err;

	*init_rc_out = -1;
	*setup_rc_out = -1;
	*auth_rc_out = do_auth ? -1 : 0;

	snprintf(fname, sizeof(fname), "%s.mdt", base_name);
	err = redwood_modem_fat_open(fname, &hdl, &fsize);
	if (err != 0 || fsize < 52 || fsize > MPSS_L1_MDT_MAX_BYTES) {
		say("mpss-l2:   %s: open/size invalid (err=%d size=%llu)\n", fname, err, (unsigned long long)fsize);
		if (hdl != NULL) {
			redwood_modem_fat_close(hdl);
		}
		return false;
	}
	mdt = kalloc_data((vm_size_t)fsize, Z_WAITOK);
	if (mdt == NULL) {
		redwood_modem_fat_close(hdl);
		return false;
	}
	err = redwood_modem_fat_read(hdl, 0, mdt, (size_t)fsize, &got);
	redwood_modem_fat_close(hdl);
	if (err != 0 || got != (size_t)fsize ||
	    mdt[0] != 0x7f || mdt[1] != 'E' || mdt[2] != 'L' || mdt[3] != 'F' || mdt[4] != 1) {
		say("mpss-l2:   %s: read/ELF32 failed (err=%d got=%zu/%llu)\n", fname, err, got, (unsigned long long)fsize);
		kfree_data(mdt, (vm_size_t)fsize);
		return false;
	}
	memcpy(&phoff, mdt + 28, sizeof(phoff));
	phentsize = (uint32_t)mdt[42] | ((uint32_t)mdt[43] << 8);
	phnum = (uint32_t)mdt[44] | ((uint32_t)mdt[45] << 8);
	if (phentsize != sizeof(struct mdt_phdr32) || phnum == 0 || phnum > 128 ||
	    (uint64_t)phoff + (uint64_t)phnum * phentsize > fsize) {
		say("mpss-l2:   %s: malformed phdr table\n", fname);
		kfree_data(mdt, (vm_size_t)fsize);
		return false;
	}

	for (uint32_t i = 0; i < phnum; i++) {
		struct mdt_phdr32 ph;
		memcpy(&ph, mdt + phoff + i * sizeof(ph), sizeof(ph));
		if (ph.p_type == MDT_PT_LOAD && !MDT_IS_HASH(ph.p_flags) && ph.p_memsz != 0) {
			uint64_t s = (uint64_t)ph.p_paddr;
			uint64_t e = s + (uint64_t)ph.p_memsz;
			if (s < lowest) {
				lowest = s;
			}
			if (e > highest) {
				highest = e;
			}
		}
	}
	span = (lowest != UINT64_MAX && highest >= lowest) ? (highest - lowest) : 0;
	setup = (span + 0xFFFULL) & ~0xFFFULL;
	if (span == 0 || setup > region_size) {
		say("mpss-l2:   %s: span 0x%llx exceeds carveout 0x%llx\n",
		    base_name, (unsigned long long)span, (unsigned long long)region_size);
		kfree_data(mdt, (vm_size_t)fsize);
		return false;
	}

	/* Stage MDT metadata into <4 GiB 16 KiB-aligned lowdma WCOMB page and invoke PAS_INIT_IMAGE */
	if (!mpss_iomap_open(&hdr_map, hdr_phys, PAGE_SIZE, VM_WIMG_WCOMB)) {
		say("mpss-l2:   %s: failed to map lowdma header @ 0x%llx\n", base_name, (unsigned long long)hdr_phys);
		kfree_data(mdt, (vm_size_t)fsize);
		return false;
	}
	io_zero_wcomb(hdr_map.va, PAGE_SIZE);
	io_copy_wcomb(hdr_map.va, mdt, (size_t)fsize);
	dsb_sy();
	rc = scm_raw(SCM_PAS_INIT_IMAGE, SCM_VALUE_AND_BUFFER, pas_id, hdr_phys, 0, 0, &ans);
	mpss_iomap_close(&hdr_map);
	*init_rc_out = (rc == 0 && ans == 0) ? 0 : (rc != 0 ? rc : (int32_t)ans);
	say("mpss-l2:   %s (PAS 0x%x): PAS_INIT_IMAGE(hdr=0x%llx) rc=%d ans=0x%llx\n",
	    base_name, pas_id, (unsigned long long)hdr_phys, rc, (unsigned long long)ans);
	if (rc != 0 || ans != 0) {
		kfree_data(mdt, (vm_size_t)fsize);
		return false;
	}
	__atomic_or_fetch(&mpss_pas_active_mask, active_bit, __ATOMIC_RELEASE);

	/* Invoke PAS_MEM_SETUP for the verified no-map carveout */
	ans = ~0ULL;
	rc = scm_raw(SCM_PAS_MEM_SETUP, SCM_THREE_VALUES, pas_id, region_base, setup, 0, &ans);
	*setup_rc_out = (rc == 0 && ans == 0) ? 0 : (rc != 0 ? rc : (int32_t)ans);
	say("mpss-l2:   %s (PAS 0x%x): PAS_MEM_SETUP(0x%llx, 0x%llx) rc=%d ans=0x%llx\n",
	    base_name, pas_id, (unsigned long long)region_base, (unsigned long long)setup,
	    rc, (unsigned long long)ans);
	if (rc != 0 || ans != 0) {
		kfree_data(mdt, (vm_size_t)fsize);
		return false;
	}

	/* Map carveout WCOMB, zero span, and stream all PT_LOAD .bNN segments in 256 KiB chunks */
	if (!mpss_iomap_open(&mem_map, region_base, (vm_size_t)region_size, VM_WIMG_WCOMB)) {
		say("mpss-l2:   %s: failed to map carveout 0x%llx (+0x%llx)\n",
		    base_name, (unsigned long long)region_base, (unsigned long long)region_size);
		kfree_data(mdt, (vm_size_t)fsize);
		return false;
	}
	io_zero_wcomb(mem_map.va, (size_t)setup);
	for (uint32_t i = 0; i < phnum; i++) {
		struct mdt_phdr32 ph;
		void *shdl = NULL;
		uint64_t ssize = 0, pos = 0, seg_off;

		memcpy(&ph, mdt + phoff + i * sizeof(ph), sizeof(ph));
		if (ph.p_type != MDT_PT_LOAD || MDT_IS_HASH(ph.p_flags) || ph.p_filesz == 0) {
			continue;
		}
		seg_off = (uint64_t)ph.p_paddr - lowest;
		if (seg_off > setup || (uint64_t)ph.p_filesz > setup - seg_off) {
			say("mpss-l2:   %s: segment %u out of bounds (off=0x%llx len=0x%x setup=0x%llx)\n",
			    base_name, i, (unsigned long long)seg_off, ph.p_filesz, (unsigned long long)setup);
			mpss_iomap_close(&mem_map);
			kfree_data(mdt, (vm_size_t)fsize);
			return false;
		}
		snprintf(fname, sizeof(fname), "%s.b%02u", base_name, i);
		err = redwood_modem_fat_open(fname, &shdl, &ssize);
		if (err != 0 || ssize < ph.p_filesz) {
			say("mpss-l2:   %s: segment %s open failed (err=%d size=%llu need=%u)\n",
			    base_name, fname, err, (unsigned long long)ssize, ph.p_filesz);
			if (shdl != NULL) {
				redwood_modem_fat_close(shdl);
			}
			mpss_iomap_close(&mem_map);
			kfree_data(mdt, (vm_size_t)fsize);
			return false;
		}
		while (pos < ph.p_filesz) {
			size_t chunk = (size_t)(ph.p_filesz - pos);
			size_t sgot = 0;

			if (chunk > MPSS_L1_STREAM_CHUNK) {
				chunk = MPSS_L1_STREAM_CHUNK;
			}
			err = redwood_modem_fat_read(shdl, pos, bounce, chunk, &sgot);
			if (err != 0 || sgot != chunk) {
				say("mpss-l2:   %s: segment %s read failed @ 0x%llx (err=%d got=%zu/%zu)\n",
				    base_name, fname, (unsigned long long)pos, err, sgot, chunk);
				redwood_modem_fat_close(shdl);
				mpss_iomap_close(&mem_map);
				kfree_data(mdt, (vm_size_t)fsize);
				return false;
			}
			io_copy_wcomb(mem_map.va + (vm_offset_t)(seg_off + pos), bounce, sgot);
			pos += sgot;
			bytes_written += sgot;
		}
		redwood_modem_fat_close(shdl);
		segs_written++;
	}
	dsb_sy();
	mpss_iomap_close(&mem_map);
	kfree_data(mdt, (vm_size_t)fsize);
	say("mpss-l2:   %s (PAS 0x%x): streamed %u segments (%llu B into 0x%llx, span=0x%llx, heap retained=0 B)\n",
	    base_name, pas_id, segs_written, (unsigned long long)bytes_written,
	    (unsigned long long)region_base, (unsigned long long)setup);

	if (!do_auth) {
		return true;
	}

	ans = ~0ULL;
	rc = scm_raw(SCM_PAS_AUTH_AND_RESET, SCM_ONE_VALUE, pas_id, 0, 0, 0, &ans);
	*auth_rc_out = (rc == 0 && ans == 0) ? 0 : (rc != 0 ? rc : (int32_t)ans);
	say("mpss-l2:   %s (PAS 0x%x): PAS_AUTH_AND_RESET rc=%d ans=0x%llx\n",
	    base_name, pas_id, rc, (unsigned long long)ans);
	return rc == 0 && ans == 0;
}

/*
 * Invoke SCM_PAS_SHUTDOWN. On SM8450..SM8750 MPSS (Linux mainline qcom_q6v5_pas.c
 * sm8750_mpss_resource.decrypt_shutdown = true), TrustZone can return vendor busy/decrypt
 * status 0xFFCFFFB8 (-3145800, mapped to -EINVAL in Linux qcom_scm_remap_error) on initial
 * shutdown calls until decryption/secure teardown settles; poll every 100 ms up to 50 times
 * (matching Linux qcom_pas_shutdown_poll_decrypt()).
 */
static int32_t
mpss_pas_shutdown_one(const char *label, uint32_t pas_id, uint32_t active_bit,
    bool poll_decrypt, uint32_t *retries_out)
{
	uint64_t ans = ~0ULL;
	int32_t rc, eff, first_eff;
	uint32_t retries = 0;

	if (retries_out != NULL) {
		*retries_out = 0;
	}
	if ((__atomic_fetch_and(&mpss_pas_active_mask, ~active_bit, __ATOMIC_ACQ_REL) & active_bit) == 0U) {
		return 0;
	}
	rc = scm_raw(SCM_PAS_SHUTDOWN, SCM_ONE_VALUE, pas_id, 0, 0, 0, &ans);
	eff = (rc == 0 && ans == 0) ? 0 : (rc != 0 ? rc : (int32_t)ans);
	first_eff = eff;
	if (eff != 0 && poll_decrypt) {
		uint64_t t0 = now_ms();
		say("mpss-l2:   %s (PAS 0x%x): initial PAS_SHUTDOWN rc=%d (0x%x) ans=0x%llx -> polling decrypt_shutdown (up to %ux%ums)\n",
		    label, pas_id, rc, (uint32_t)rc, (unsigned long long)ans,
		    MPSS_PAS_DECRYPT_MAX_RETRY, MPSS_PAS_DECRYPT_DELAY_MS);
		while (eff != 0 && retries < MPSS_PAS_DECRYPT_MAX_RETRY) {
			sleep_ms(MPSS_PAS_DECRYPT_DELAY_MS);
			retries++;
			ans = ~0ULL;
			rc = scm_raw(SCM_PAS_SHUTDOWN, SCM_ONE_VALUE, pas_id, 0, 0, 0, &ans);
			eff = (rc == 0 && ans == 0) ? 0 : (rc != 0 ? rc : (int32_t)ans);
		}
		if (retries_out != NULL) {
			*retries_out = retries;
		}
		say("mpss-l2:   %s (PAS 0x%x): PAS_SHUTDOWN final rc=%d ans=0x%llx (first=%d, retries=%u, %llu ms)\n",
		    label, pas_id, rc, (unsigned long long)ans, first_eff, retries,
		    (unsigned long long)(now_ms() - t0));
		return eff;
	}
	say("mpss-l2:   %s (PAS 0x%x): PAS_SHUTDOWN rc=%d ans=0x%llx\n",
	    label, pas_id, rc, (unsigned long long)ans);
	return eff;
}

/* ---- L2-B SMEM write/alloc, SMP2P, self-contained GLINK SMEM, QRTR & read-only QMI DMS/UIM ---- */

static uint32_t
smem_rd32(const volatile uint8_t *base, uint32_t smem_sz, uint32_t off)
{
	uint32_t v = 0;

	if (off + 4U <= smem_sz) {
		v = *(const volatile uint32_t *)(const volatile void *)(base + off);
	}
	return v;
}

static void
smem_wr32(volatile uint8_t *base, uint32_t smem_sz, uint32_t off, uint32_t v)
{
	if (off + 4U <= smem_sz) {
		*(volatile uint32_t *)(volatile void *)(base + off) = v;
	}
}

static uint32_t
mpss_smem_find_item(const volatile uint8_t *base, uint32_t smem_sz, uint32_t item_id, uint32_t *size_out)
{
	static const uint16_t pairs[2][2] = {
		{ SMEM_HOST_APPS, SMEM_HOST_MPSS },
		{ SMEM_HOST_GLOBAL, SMEM_HOST_GLOBAL },
	};
	struct mpss_smem_item *list;
	uint32_t found_off = 0;

	list = kalloc_data(128 * sizeof(*list), Z_WAITOK | Z_ZERO);
	if (list == NULL) {
		return 0;
	}
	for (unsigned p = 0; p < 2 && found_off == 0; p++) {
		uint32_t cl = 0, psz = 0;
		uint32_t part = smem_find_partition_ro(base, smem_sz, pairs[p][0], pairs[p][1], &cl, &psz);
		if (part == 0) {
			continue;
		}
		unsigned cnt = smem_scan_items_ro(base, smem_sz, part, cl, list, 128, NULL);
		const struct mpss_smem_item *it = find_item_in_list(list, MIN(cnt, 128U), item_id);
		if (it != NULL) {
			found_off = it->offset;
			if (size_out != NULL) {
				*size_out = it->size;
			}
		}
	}
	kfree_data(list, 128 * sizeof(*list));
	return found_off;
}

static bool
mpss_smem_alloc_item(volatile uint8_t *smem_va, uint32_t smem_sz, vm_offset_t tcsr_va,
    uint32_t part_off, uint32_t item_id, uint32_t bytes)
{
	struct mpss_smem_part_hdr hdr;
	struct mpss_smem_entry_hdr ent;
	uint32_t item_sz = (bytes + 7U) & ~7U;
	uint32_t need_bytes = (uint32_t)sizeof(ent) + item_sz;
	uint32_t owner = ~0U, at;
	bool ok = false;

	lck_mtx_lock(&redwood_smem_alloc_lock);
	for (uint32_t ms = 0; ms <= 1000U; ms++) {
		wr32(tcsr_va, NX_TCSR_LOCK_OWNER_APPS);
		owner = rd32(tcsr_va);
		if (owner == NX_TCSR_LOCK_OWNER_APPS) {
			break;
		}
		sleep_ms(1);
	}
	if (owner != NX_TCSR_LOCK_OWNER_APPS) {
		say("mpss-l2:   TCSR SMEM lock timeout (owner=%u)\n", owner);
		lck_mtx_unlock(&redwood_smem_alloc_lock);
		return false;
	}
	if (!smem_peek_ro(smem_va, smem_sz, part_off, &hdr, sizeof(hdr)) ||
	    hdr.free_uncached > hdr.free_cached || hdr.free_cached > hdr.size) {
		goto out;
	}
	for (at = sizeof(hdr); at < hdr.free_uncached;) {
		if (!smem_peek_ro(smem_va, smem_sz, part_off + at, &ent, sizeof(ent)) ||
		    ent.canary != SMEM_CANARY || ent.item == item_id || ent.size > hdr.size) {
			break;
		}
		at += (uint32_t)sizeof(ent) + ent.padding_header + ent.size;
	}
	if (at != hdr.free_uncached || at + need_bytes > hdr.free_cached) {
		goto out;
	}
	smem_wr32(smem_va, smem_sz, part_off + at + 0U, SMEM_CANARY | (item_id << 16));
	smem_wr32(smem_va, smem_sz, part_off + at + 4U, item_sz);
	smem_wr32(smem_va, smem_sz, part_off + at + 8U, item_sz - bytes);
	smem_wr32(smem_va, smem_sz, part_off + at + 12U, 0U);
	dsb_sy();
	smem_wr32(smem_va, smem_sz, part_off + (uint32_t)__offsetof(struct mpss_smem_part_hdr, free_uncached),
	    at + need_bytes);
	dsb_sy();
	ok = true;
out:
	wr32(tcsr_va, 0U);
	lck_mtx_unlock(&redwood_smem_alloc_lock);
	return ok;
}

static uint32_t
mpss_smp2p_setup_out(volatile uint8_t *smem_va, uint32_t smem_sz, vm_offset_t tcsr_va, vm_offset_t ipcc_va)
{
	uint32_t cl = 0, psz = 0, sz = 0;
	uint32_t part = smem_find_partition_ro(smem_va, smem_sz, SMEM_HOST_APPS, SMEM_HOST_MPSS, &cl, &psz);
	uint32_t off;
	uint32_t name[4] = { 0 };

	if (part == 0) {
		say("mpss-l2:   APPS<->MPSS SMEM partition not found\n");
		return 0;
	}
	off = mpss_smem_find_item(smem_va, smem_sz, ITEM_SMP2P_MPSS_OUT, &sz);
	if (off == 0) {
		if (!mpss_smem_alloc_item(smem_va, smem_sz, tcsr_va, part, ITEM_SMP2P_MPSS_OUT,
		    (uint32_t)sizeof(struct mpss_smp2p_item))) {
			say("mpss-l2:   failed to allocate SMP2P item 428\n");
			return 0;
		}
		off = mpss_smem_find_item(smem_va, smem_sz, ITEM_SMP2P_MPSS_OUT, &sz);
		if (off == 0 || sz < sizeof(struct mpss_smp2p_item)) {
			return 0;
		}
	}
	for (uint32_t a = 0; a < (uint32_t)sizeof(struct mpss_smp2p_item); a += 4U) {
		smem_wr32(smem_va, smem_sz, off + a, 0U);
	}
	dsb_sy();
	smem_wr32(smem_va, smem_sz, off + 0U, SMP2P_MAGIC);
	smem_wr32(smem_va, smem_sz, off + SMP2P_OFF_PROCS, SMEM_HOST_APPS | (SMEM_HOST_MPSS << 16));
	strlcpy((char *)name, "master-kernel", sizeof(name));
	for (uint32_t w = 0; w < 4U; w++) {
		smem_wr32(smem_va, smem_sz, off + SMP2P_OFF_NAME(0) + 4U * w, name[w]);
	}
	smem_wr32(smem_va, smem_sz, off + SMP2P_OFF_COUNTS, 16U | (1U << 16));
	smem_wr32(smem_va, smem_sz, off + SMP2P_OFF_VERSION, SMP2P_FEAT_RESTART_ACKS << 8);
	dsb_sy();
	smem_wr32(smem_va, smem_sz, off + SMP2P_OFF_VERSION, (SMP2P_FEAT_RESTART_ACKS << 8) | SMP2P_VER_1);
	dsb_sy();

	/* Enable MPSS (client 2) SMP2P & GLINK doorbells and send initial SMP2P ring */
	wr32(ipcc_va + IPCC_REG_ENABLE, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_SMP2P);
	wr32(ipcc_va + IPCC_REG_ENABLE, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_GLINK);
	wr32(ipcc_va + IPCC_REG_SEND, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_SMP2P);
	say("mpss-l2:   SMP2P out(428) ready @ +0x%x; IPCC client 2 (SMP2P/GLINK) enabled\n", off);
	return off;
}

static int
smp2p_find_entry(const struct mpss_smp2p_item *w, const char *name)
{
	for (unsigned i = 0; i < w->valid && i < 16U; i++) {
		if (strncmp(w->entry[i].name, name, sizeof(w->entry[i].name)) == 0) {
			return (int)i;
		}
	}
	return -1;
}

static void
mpss_smp2p_handle_ack(volatile uint8_t *smem_va, uint32_t smem_sz, vm_offset_t ipcc_va,
    uint32_t out_off, const struct mpss_smp2p_item *in_w, bool *agreed, bool *restart_acks, bool *acked)
{
	struct mpss_smp2p_item ours;

	if (out_off == 0 || !smem_peek_ro(smem_va, smem_sz, out_off, &ours, sizeof(ours)) ||
	    ours.magic != SMP2P_MAGIC) {
		return;
	}
	if (!*agreed) {
		uint32_t feat = (ours.version >> 8) & (in_w->version >> 8);
		if ((in_w->version & 0xFFU) != (ours.version & 0xFFU)) {
			return;
		}
		if (feat != (ours.version >> 8)) {
			smem_wr32(smem_va, smem_sz, out_off + SMP2P_OFF_VERSION, (feat << 8) | (ours.version & 0xFFU));
		}
		*restart_acks = (feat & SMP2P_FEAT_RESTART_ACKS) != 0U;
		*agreed = true;
	}
	if (*restart_acks && ((in_w->flags & SMP2P_FLAG_RESTART_DONE) != 0U) != *acked) {
		*acked = !*acked;
		uint32_t nf = (ours.flags & ~SMP2P_FLAG_RESTART_ACK) | (*acked ? SMP2P_FLAG_RESTART_ACK : 0U);
		smem_wr32(smem_va, smem_sz, out_off + SMP2P_OFF_FLAGS, nf);
		dsb_sy();
		wr32(ipcc_va + IPCC_REG_SEND, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_SMP2P);
	}
}

static void
mpss_read_crash_reason(const volatile uint8_t *smem_va, uint32_t smem_sz, char *out, size_t cap)
{
	uint32_t csz = 0, coff;

	out[0] = '\0';
	coff = mpss_smem_find_item(smem_va, smem_sz, ITEM_MPSS_CRASH, &csz);
	if (coff == 0 || csz == 0) {
		return;
	}
	uint32_t take = MIN(csz, (uint32_t)(cap - 1U));
	memset(out, 0, cap);
	(void)smem_peek_ro(smem_va, smem_sz, coff, out, take);
	for (uint32_t i = 0; i < take && out[i] != '\0'; i++) {
		if ((unsigned char)out[i] < 0x20 || (unsigned char)out[i] >= 0x7F) {
			out[i] = '.';
		}
	}
}

/* ---- Self-contained single-channel ("IPCRTR") GLINK SMEM + QRTR + QMI DMS/UIM client ---- */

struct mpss_gl_msg {
	uint16_t cmd;
	uint16_t p1;
	uint32_t p2;
};

struct mpss_gl_pkt {
	struct mpss_gl_pkt *next;
	uint32_t len;
	uint8_t  data[];
};

struct mpss_gl_ctx {
	volatile uint8_t *smem;
	uint32_t smem_sz;
	vm_offset_t ipcc;
	uint32_t desc;
	uint32_t tx_off, tx_sz;
	uint32_t rx_off, rx_sz;
	uint32_t features;
	bool     up, broken, agreed;
	uint32_t our_cid, their_cid;
	bool     asked, acked, open;
	bool     req_answered, req_granted;
	struct {
		uint32_t id, size;
		bool     there, in_use;
	} their_intents[64];
	struct {
		uint32_t size, fill;
		uint8_t *data;
	} our_intents[20];
	uint32_t our_intent_cnt;
	struct mpss_gl_pkt *rx_head, *rx_tail;
	uint32_t tx_cnt, rx_cnt;
};

struct mpss_qrtr_hdr {
	uint32_t version, type, src_node, src_port, confirm, size, dst_node, dst_port;
};

struct mpss_qrtr_ctrl {
	uint32_t cmd;
	uint32_t w[4];
};

struct mpss_rmtfs_vfile {
	bool     open;
	char     path[40];
	uint8_t *ram;                   /* ephemeral RAM shadow allocated lazily on write; ZERO disk */
	uint32_t ram_sz;
};

struct mpss_qmi_sess {
	bool     l3a_servers;           /* true only in mode=4 (L3a): serve pd-mapper & RAM-only rmtfs */
	bool     servers_announced;
	uint32_t hellos;
	bool     hello_sent;
	uint32_t svcs;
	uint32_t lookups;
	bool     rmtfs_looked, pdmapper_looked, dhms_looked;
	bool     ssctl_found, ssctl_resp_rx, ssctl_ind_rx;
	uint32_t ssctl_node, ssctl_port;
	bool     dms_found, uim_found, nas_found;
	uint32_t dms_node, dms_port;
	uint32_t uim_node, uim_port;
	bool     dms_sent, uim_sent;
	bool     dms_retried, uim_retried;
	uint64_t dms_sent_ms, uim_sent_ms;
	uint32_t dms_ok_mask;
	int32_t  dms_op_mode;
	char     dms_mfr[32];
	char     dms_model[32];
	char     dms_rev[64];
	uint32_t uim_ok_mask;
	char     uim_slots[64];
	char     uim_cards[64];
	/* L3a in-memory pd-mapper & RAM-only rmtfs state */
	uint32_t pd_reqs, pd_hits;
	uint64_t rmtfs_pa;
	vm_offset_t rmtfs_va;
	uint32_t rmtfs_sz;
	struct mpss_rmtfs_vfile vfiles[MPSS_RMTFS_MAX_VFILES];
	uint32_t shadow_cnt;
	uint32_t rmtfs_opens, rmtfs_allocs, rmtfs_rd_ops, rmtfs_wr_ops, rmtfs_errs;
	uint64_t rmtfs_rd_bytes, rmtfs_wr_bytes;
	uint32_t rmtfs_iovec_logged;
};

static uint32_t
gl_rx_waiting(const struct mpss_gl_ctx *g)
{
	uint32_t head = smem_rd32(g->smem, g->smem_sz, g->desc + GLINK_OFF_THEIR_HEAD);
	uint32_t tail = smem_rd32(g->smem, g->smem_sz, g->desc + GLINK_OFF_THEIR_TAIL);

	if (head >= g->rx_sz || tail >= g->rx_sz) {
		return 0;
	}
	return head >= tail ? (head - tail) : (g->rx_sz - tail + head);
}

static void
gl_rx_peek(const struct mpss_gl_ctx *g, void *dst, uint32_t off, uint32_t len)
{
	uint32_t tail = smem_rd32(g->smem, g->smem_sz, g->desc + GLINK_OFF_THEIR_TAIL);
	uint32_t at = (tail + off) % g->rx_sz;

	for (uint32_t i = 0; i < len; i++) {
		((uint8_t *)dst)[i] = g->smem[g->rx_off + ((at + i) % g->rx_sz)];
	}
}

static void
gl_rx_advance(struct mpss_gl_ctx *g, uint32_t len)
{
	uint32_t tail = smem_rd32(g->smem, g->smem_sz, g->desc + GLINK_OFF_THEIR_TAIL);

	smem_wr32(g->smem, g->smem_sz, g->desc + GLINK_OFF_THEIR_TAIL, (tail + len) % g->rx_sz);
}

static uint32_t
gl_tx_room(const struct mpss_gl_ctx *g)
{
	uint32_t head = smem_rd32(g->smem, g->smem_sz, g->desc + GLINK_OFF_OUR_HEAD);
	uint32_t tail = smem_rd32(g->smem, g->smem_sz, g->desc + GLINK_OFF_OUR_TAIL);
	uint32_t room;

	if (head >= g->tx_sz || tail >= g->tx_sz) {
		return 0;
	}
	room = (tail <= head) ? (g->tx_sz - head + tail) : (tail - head);
	return room < GLINK_FIFO_RESERVE ? 0 : (room - GLINK_FIFO_RESERVE);
}

static bool
gl_tx_put(struct mpss_gl_ctx *g, const void *h, uint32_t hlen, const void *b, uint32_t blen)
{
	uint32_t head = smem_rd32(g->smem, g->smem_sz, g->desc + GLINK_OFF_OUR_HEAD);
	uint32_t total = hlen + blen;
	uint32_t padded = (total + 7U) & ~7U;

	if (!g->up || gl_tx_room(g) < padded) {
		return false;
	}
	for (uint32_t i = 0; i < padded; i++) {
		uint8_t byte = (i < hlen) ? ((const uint8_t *)h)[i] :
		    ((i < total) ? ((const uint8_t *)b)[i - hlen] : 0U);
		g->smem[g->tx_off + ((head + i) % g->tx_sz)] = byte;
	}
	dsb_sy();
	smem_wr32(g->smem, g->smem_sz, g->desc + GLINK_OFF_OUR_HEAD, (head + padded) % g->tx_sz);
	dsb_sy();
	wr32(g->ipcc + IPCC_REG_SEND, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_GLINK);
	g->tx_cnt++;
	return true;
}

static void
gl_say(struct mpss_gl_ctx *g, uint16_t cmd, uint16_t p1, uint32_t p2, const void *more, uint32_t more_len)
{
	struct mpss_gl_msg m = { .cmd = cmd, .p1 = p1, .p2 = p2 };

	(void)gl_tx_put(g, &m, sizeof(m), more, more_len);
}

static bool
gl_offer_intent(struct mpss_gl_ctx *g, uint32_t size)
{
	uint32_t idx = g->our_intent_cnt;
	uint32_t words[2] = { size, idx + 1U };

	if (idx >= sizeof(g->our_intents) / sizeof(g->our_intents[0]) || size == 0 || size > 0x10000U) {
		return false;
	}
	g->our_intents[idx].data = kalloc_data(size, Z_WAITOK | Z_ZERO);
	if (g->our_intents[idx].data == NULL) {
		return false;
	}
	g->our_intents[idx].size = size;
	g->our_intents[idx].fill = 0;
	g->our_intent_cnt++;
	gl_say(g, GL_CMD_INTENT, (uint16_t)g->our_cid, 1U, words, sizeof(words));
	return true;
}

static void
gl_pump(struct mpss_gl_ctx *g)
{
	struct mpss_gl_msg m;
	uint32_t words[4];
	char name[33];

	while (g->up && !g->broken) {
		uint32_t waiting = gl_rx_waiting(g);
		uint32_t length = sizeof(m);

		if (waiting < sizeof(m)) {
			return;
		}
		gl_rx_peek(g, &m, 0, sizeof(m));
		if (m.cmd == GL_CMD_OPEN) {
			length += m.p2;
		} else if (m.cmd == GL_CMD_INTENT) {
			length += 8U * m.p2;
		} else if (m.cmd == GL_CMD_DATA || m.cmd == GL_CMD_DATA_MORE) {
			if (waiting < 16U) {
				return;
			}
			gl_rx_peek(g, words, 8U, 8U);
			length = 16U + words[0];
		}
		length = (length + 7U) & ~7U;
		if (length > g->rx_sz - 8U) {
			say("mpss-l2:   glink: oversized msg %u B (cmd=%u)\n", length, m.cmd);
			g->broken = true;
			return;
		}
		if (waiting < length) {
			return;
		}
		g->rx_cnt++;
		switch (m.cmd) {
		case GL_CMD_VERSION:
			if (m.p1 == GLINK_VER_1) {
				g->features &= m.p2;
			}
			gl_rx_advance(g, length);
			gl_say(g, GL_CMD_VERSION_ACK, GLINK_VER_1, g->features, NULL, 0);
			break;
		case GL_CMD_VERSION_ACK:
			gl_rx_advance(g, length);
			if (m.p1 == GLINK_VER_1 && m.p2 == g->features) {
				g->agreed = true;
			} else if (m.p1 != 0) {
				g->features &= m.p2;
				gl_say(g, GL_CMD_VERSION, GLINK_VER_1, g->features, NULL, 0);
			}
			break;
		case GL_CMD_OPEN:
			memset(name, 0, sizeof(name));
			gl_rx_peek(g, name, sizeof(m), MIN(m.p2, (uint32_t)(sizeof(name) - 1U)));
			gl_rx_advance(g, length);
			if (strcmp(name, "IPCRTR") == 0) {
				g->their_cid = m.p1;
				gl_say(g, GL_CMD_OPEN_ACK, (uint16_t)g->their_cid, 0, NULL, 0);
				if (!g->asked) {
					char ch[8] = "IPCRTR";
					gl_say(g, GL_CMD_OPEN, (uint16_t)g->our_cid, 7U, ch, sizeof(ch));
					g->asked = true;
				}
			}
			break;
		case GL_CMD_OPEN_ACK:
			gl_rx_advance(g, length);
			if (m.p1 == g->our_cid) {
				g->acked = true;
			}
			break;
		case GL_CMD_INTENT:
			if (m.p1 == g->their_cid) {
				for (uint32_t i = 0; i < m.p2; i++) {
					gl_rx_peek(g, words, 8U + 8U * i, 8U);
					for (unsigned n = 0; n < 64U; n++) {
						if (!g->their_intents[n].there || g->their_intents[n].id == words[1]) {
							g->their_intents[n].there = true;
							g->their_intents[n].in_use = false;
							g->their_intents[n].size = words[0];
							g->their_intents[n].id = words[1];
							break;
						}
					}
				}
			}
			gl_rx_advance(g, length);
			break;
		case GL_CMD_DONE:
		case GL_CMD_DONE_REUSE:
			if (m.p1 == g->their_cid) {
				for (unsigned n = 0; n < 64U; n++) {
					if (g->their_intents[n].there && g->their_intents[n].id == m.p2) {
						g->their_intents[n].in_use = false;
						g->their_intents[n].there = (m.cmd == GL_CMD_DONE_REUSE);
					}
				}
			}
			gl_rx_advance(g, length);
			break;
		case GL_CMD_INTENT_REQ:
			gl_rx_advance(g, length);
			if (m.p1 == g->their_cid) {
				bool ok = gl_offer_intent(g, m.p2);
				gl_say(g, GL_CMD_INTENT_REQ_ACK, (uint16_t)g->our_cid, ok ? 1U : 0U, NULL, 0);
			}
			break;
		case GL_CMD_INTENT_REQ_ACK:
			gl_rx_advance(g, length);
			if (m.p1 == g->their_cid || m.p1 == g->our_cid) {
				g->req_answered = true;
				g->req_granted = (m.p2 != 0U);
			}
			break;
		case GL_CMD_DATA:
		case GL_CMD_DATA_MORE: {
			uint32_t iid = m.p2 - 1U;
			if (m.p1 != g->their_cid || m.p2 == 0 || iid >= g->our_intent_cnt ||
			    words[0] > g->our_intents[iid].size - g->our_intents[iid].fill) {
				gl_rx_advance(g, length);
				break;
			}
			gl_rx_peek(g, g->our_intents[iid].data + g->our_intents[iid].fill, 16U, words[0]);
			g->our_intents[iid].fill += words[0];
			gl_rx_advance(g, length);
			if (words[1] == 0U) {
				struct mpss_gl_pkt *pkt = kalloc_data(sizeof(*pkt) + g->our_intents[iid].fill, Z_WAITOK);
				if (pkt != NULL) {
					pkt->next = NULL;
					pkt->len = g->our_intents[iid].fill;
					memcpy(pkt->data, g->our_intents[iid].data, pkt->len);
					if (g->rx_tail != NULL) {
						g->rx_tail->next = pkt;
					} else {
						g->rx_head = pkt;
					}
					g->rx_tail = pkt;
				}
				g->our_intents[iid].fill = 0;
				gl_say(g, GL_CMD_DONE_REUSE, (uint16_t)g->our_cid, m.p2, NULL, 0);
			}
			break;
		}
		case GL_CMD_READ_NOTIFY:
			gl_rx_advance(g, length);
			wr32(g->ipcc + IPCC_REG_SEND, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_GLINK);
			break;
		case GL_CMD_CLOSE:
			gl_rx_advance(g, length);
			gl_say(g, GL_CMD_CLOSE_ACK, m.p1, 0, NULL, 0);
			if (m.p1 == g->their_cid) {
				g->open = false;
				g->their_cid = 0;
			}
			break;
		case GL_CMD_CLOSE_ACK:
		case GL_CMD_SIGNALS:
			gl_rx_advance(g, length);
			break;
		default:
			say("mpss-l2:   glink: unknown cmd %u\n", m.cmd);
			g->broken = true;
			return;
		}
		if (g->their_cid != 0 && g->acked && !g->open) {
			static const struct { uint32_t sz, cnt; } init_intents[3] = {
				{ 0x800U, 5U }, { 0x2000U, 3U }, { 0x4400U, 2U },
			};
			g->open = true;
			say("mpss-l2:   glink: IPCRTR open (ours=%u theirs=%u)\n", g->our_cid, g->their_cid);
			for (unsigned k = 0; k < 3U; k++) {
				for (unsigned n = 0; n < init_intents[k].cnt; n++) {
					(void)gl_offer_intent(g, init_intents[k].sz);
				}
			}
		}
	}
}

static int
gl_send_data(struct mpss_gl_ctx *g, const void *data, uint32_t len)
{
	struct {
		struct mpss_gl_msg m;
		uint32_t size, left;
	} hdr = { { GL_CMD_DATA, (uint16_t)g->our_cid, 0 }, len, 0 };
	bool asked = false;

	if (!g->up || !g->open || g->broken || len + sizeof(hdr) + 8U > g->tx_sz - GLINK_FIFO_RESERVE) {
		return ENOTCONN;
	}
	for (unsigned w = 0; w < 1000U; w++) {
		int best = -1;
		bool fits = false;

		gl_pump(g);
		if (!g->up || !g->open || g->broken) {
			return ENOTCONN;
		}
		for (unsigned n = 0; n < 64U; n++) {
			if (!g->their_intents[n].there || g->their_intents[n].size < len) {
				continue;
			}
			fits = true;
			if (!g->their_intents[n].in_use &&
			    (best < 0 || g->their_intents[n].size < g->their_intents[best].size)) {
				best = (int)n;
			}
		}
		if (best >= 0 && gl_tx_room(g) >= ((len + (uint32_t)sizeof(hdr) + 7U) & ~7U)) {
			g->their_intents[best].in_use = true;
			hdr.m.p2 = g->their_intents[best].id;
			return gl_tx_put(g, &hdr, sizeof(hdr), data, len) ? 0 : EAGAIN;
		}
		if (!fits && !asked) {
			g->req_answered = false;
			gl_say(g, GL_CMD_INTENT_REQ, (uint16_t)g->our_cid, len, NULL, 0);
			asked = true;
		}
		if (!fits && asked && g->req_answered && !g->req_granted && (w % 20U) == 0U) {
			asked = false;
		}
		sleep_ms(1);
	}
	return EAGAIN;
}

static void
gl_cleanup(struct mpss_gl_ctx *g)
{
	g->up = false;
	for (uint32_t i = 0; i < g->our_intent_cnt; i++) {
		if (g->our_intents[i].data != NULL) {
			kfree_data(g->our_intents[i].data, g->our_intents[i].size);
			g->our_intents[i].data = NULL;
		}
	}
	g->our_intent_cnt = 0;
	while (g->rx_head != NULL) {
		struct mpss_gl_pkt *p = g->rx_head;
		g->rx_head = p->next;
		kfree_data(p, sizeof(*p) + p->len);
	}
	g->rx_tail = NULL;
}

static int
qrtr_send(struct mpss_gl_ctx *g, uint32_t type, uint32_t src_port, uint32_t dst_node, uint32_t dst_port,
    const void *payload, uint32_t len)
{
	uint32_t padded = (len + 3U) & ~3U;
	uint8_t *buf;
	struct mpss_qrtr_hdr h;
	int err;

	buf = kalloc_data(sizeof(h) + padded, Z_WAITOK | Z_ZERO);
	if (buf == NULL) {
		return ENOMEM;
	}
	memset(&h, 0, sizeof(h));
	h.version = 1U;
	h.type = type;
	h.src_node = QRTR_NODE_APPS;
	h.src_port = src_port;
	h.size = len;
	h.dst_node = dst_node;
	h.dst_port = dst_port;
	memcpy(buf, &h, sizeof(h));
	if (len > 0 && payload != NULL) {
		memcpy(buf + sizeof(h), payload, len);
	}
	err = gl_send_data(g, buf, (uint32_t)sizeof(h) + padded);
	kfree_data(buf, sizeof(h) + padded);
	return err;
}

static void
qmi_send_empty_req(struct mpss_gl_ctx *g, uint32_t src_port, uint32_t dst_node, uint32_t dst_port,
    uint16_t txn, uint16_t msg_id)
{
	uint8_t qmi[7];

	qmi[0] = QMI_FLAG_REQ;
	qmi[1] = (uint8_t)(txn & 0xFFU);
	qmi[2] = (uint8_t)(txn >> 8);
	qmi[3] = (uint8_t)(msg_id & 0xFFU);
	qmi[4] = (uint8_t)(msg_id >> 8);
	qmi[5] = 0U;
	qmi[6] = 0U;
	(void)qrtr_send(g, QRTR_PKT_DATA, src_port, dst_node, dst_port, qmi, sizeof(qmi));
}

static bool
qmi_find_tlv(const uint8_t *tlvs, uint32_t tlv_len, uint8_t want_type, const uint8_t **val_out, uint16_t *len_out)
{
	uint32_t off = 0;

	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = (uint16_t)tlvs[off + 1U] | ((uint16_t)tlvs[off + 2U] << 8);
		if (off + 3U + l > tlv_len) {
			break;
		}
		if (t == want_type) {
			*val_out = tlvs + off + 3U;
			*len_out = l;
			return true;
		}
		off += 3U + l;
	}
	return false;
}

static void
sanitize_str(char *dst, size_t cap, const uint8_t *src, size_t len)
{
	size_t n = MIN(len, cap - 1U);

	for (size_t i = 0; i < n; i++) {
		uint8_t c = src[i];
		dst[i] = (c >= 0x20 && c < 0x7F && c != ' ') ? (char)c : ((c == ' ') ? '_' : '.');
	}
	dst[n] = '\0';
}

static void
qmi_handle_dms_resp(struct mpss_qmi_sess *q, uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len)
{
	const uint8_t *v = NULL;
	uint16_t vl = 0;
	uint16_t res = 0, err = 0;

	if (qmi_find_tlv(tlvs, tlv_len, 0x02U, &v, &vl) && vl >= 4U) {
		res = (uint16_t)v[0] | ((uint16_t)v[1] << 8);
		err = (uint16_t)v[2] | ((uint16_t)v[3] << 8);
	}
	if (res != 0U) {
		say("mpss-l2:   QMI DMS 0x%04x error: res=%u err=%u\n", msg_id, res, err);
		return;
	}
	if (!qmi_find_tlv(tlvs, tlv_len, 0x01U, &v, &vl)) {
		return;
	}
	switch (msg_id) {
	case QMI_DMS_GET_MFR:
		sanitize_str(q->dms_mfr, sizeof(q->dms_mfr), v, vl);
		q->dms_ok_mask |= (1U << 0);
		say("mpss-l2:   QMI DMS MFR: %s\n", q->dms_mfr);
		break;
	case QMI_DMS_GET_MODEL:
		sanitize_str(q->dms_model, sizeof(q->dms_model), v, vl);
		q->dms_ok_mask |= (1U << 1);
		say("mpss-l2:   QMI DMS MODEL: %s\n", q->dms_model);
		break;
	case QMI_DMS_GET_REV:
		sanitize_str(q->dms_rev, sizeof(q->dms_rev), v, vl);
		q->dms_ok_mask |= (1U << 2);
		say("mpss-l2:   QMI DMS REV: %s\n", q->dms_rev);
		break;
	case QMI_DMS_GET_OP_MODE:
		if (vl >= 1U) {
			q->dms_op_mode = (int32_t)v[0];
			q->dms_ok_mask |= (1U << 3);
			say("mpss-l2:   QMI DMS OP_MODE: %d\n", q->dms_op_mode);
		}
		break;
	default:
		break;
	}
}

static void
qmi_handle_uim_resp(struct mpss_qmi_sess *q, uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len)
{
	const uint8_t *v = NULL;
	uint16_t vl = 0;
	uint16_t res = 0, err = 0;

	if (qmi_find_tlv(tlvs, tlv_len, 0x02U, &v, &vl) && vl >= 4U) {
		res = (uint16_t)v[0] | ((uint16_t)v[1] << 8);
		err = (uint16_t)v[2] | ((uint16_t)v[3] << 8);
	}
	if (res != 0U) {
		say("mpss-l2:   QMI UIM 0x%04x error: res=%u err=%u\n", msg_id, res, err);
		return;
	}
	if (!qmi_find_tlv(tlvs, tlv_len, 0x10U, &v, &vl)) {
		return;
	}
	if (msg_id == QMI_UIM_GET_SLOTS_STATUS && vl >= 1U) {
		/* TLV 0x10: uint8 nslots, then { uint32 card_st, uint32 slot_st, uint8 logical, uint8 iccid_len, iccid[] } */
		uint8_t nslots = v[0];
		uint32_t off = 1U;
		int at = 0;
		q->uim_slots[0] = '\0';
		for (uint8_t s = 0; s < nslots && s < 4U && off + 10U <= vl; s++) {
			uint32_t card_st, slot_st;
			uint8_t lslot, iccid_len;
			memcpy(&card_st, v + off, 4);
			memcpy(&slot_st, v + off + 4U, 4);
			lslot = v[off + 8U];
			iccid_len = v[off + 9U];
			off += 10U;
			if (off + iccid_len > vl) {
				break;
			}
			off += iccid_len;
			if (at < (int)sizeof(q->uim_slots) - 20) {
				int w = snprintf(q->uim_slots + at, sizeof(q->uim_slots) - (size_t)at,
				    "%sS%u:c%u/s%u/l%u/i%u", s ? "," : "", s + 1U, card_st, slot_st, lslot, iccid_len);
				if (w > 0) {
					at += MIN(w, (int)sizeof(q->uim_slots) - at - 1);
				}
			}
		}
		q->uim_ok_mask |= (1U << 0);
		say("mpss-l2:   QMI UIM SLOTS(%u): %s\n", nslots, q->uim_slots[0] ? q->uim_slots : "empty");
	} else if (msg_id == QMI_UIM_GET_CARD_STATUS && vl >= 9U) {
		/* TLV 0x10: 8B indices, uint8 ncards, then per-card { 5B header, uint8 napps, apps[] } */
		uint8_t ncards = v[8];
		uint32_t off = 9U;
		int at = 0;
		q->uim_cards[0] = '\0';
		for (uint8_t c = 0; c < ncards && c < 4U && off + 6U <= vl; c++) {
			uint8_t cstate = v[off + 0U];
			uint8_t cerr = v[off + 4U];
			uint8_t napps = v[off + 5U];
			uint8_t app0_type = 0, app0_st = 0;
			off += 6U;
			for (uint8_t a = 0; a < napps && off + 7U <= vl; a++) {
				if (a == 0) {
					app0_type = v[off + 0U];
					app0_st = v[off + 1U];
				}
				uint8_t aid_len = v[off + 6U];
				uint32_t step = 7U + aid_len + 7U;
				if (off + step > vl) {
					off = vl;
					break;
				}
				off += step;
			}
			if (at < (int)sizeof(q->uim_cards) - 22) {
				int w = snprintf(q->uim_cards + at, sizeof(q->uim_cards) - (size_t)at,
				    "%sC%u:st%u/e%u/a%u(%u:%u)", c ? "," : "", c + 1U, cstate, cerr, napps, app0_type, app0_st);
				if (w > 0) {
					at += MIN(w, (int)sizeof(q->uim_cards) - at - 1);
				}
			}
		}
		q->uim_ok_mask |= (1U << 1);
		say("mpss-l2:   QMI UIM CARDS(%u): %s\n", ncards, q->uim_cards[0] ? q->uim_cards : "empty");
	}
}

/* ---- L3a in-memory read-only pd-mapper (svc=64) & RAM-Only rmtfs (svc=14) ---- */

static bool
qmi_tlv_put(uint8_t *buf, uint32_t cap, uint32_t *pos, uint8_t type, const void *val, uint16_t len)
{
	if (*pos > cap || (uint32_t)len + 3U > cap - *pos) {
		return false;
	}
	buf[*pos + 0U] = type;
	buf[*pos + 1U] = (uint8_t)(len & 0xFFU);
	buf[*pos + 2U] = (uint8_t)(len >> 8);
	if (len > 0U && val != NULL) {
		memcpy(buf + *pos + 3U, val, len);
	}
	*pos += 3U + (uint32_t)len;
	return true;
}

static void
qmi_send_resp(struct mpss_gl_ctx *g, uint32_t src_port, uint32_t dst_node, uint32_t dst_port,
    uint16_t txn, uint16_t msg_id, uint8_t *pkt, uint32_t total_len)
{
	uint16_t body_len;

	if (total_len < 7U || total_len > 0xFFFFU + 7U) {
		return;
	}
	body_len = (uint16_t)(total_len - 7U);
	pkt[0] = QMI_FLAG_RESP;
	pkt[1] = (uint8_t)(txn & 0xFFU);
	pkt[2] = (uint8_t)(txn >> 8);
	pkt[3] = (uint8_t)(msg_id & 0xFFU);
	pkt[4] = (uint8_t)(msg_id >> 8);
	pkt[5] = (uint8_t)(body_len & 0xFFU);
	pkt[6] = (uint8_t)(body_len >> 8);
	(void)qrtr_send(g, QRTR_PKT_DATA, src_port, dst_node, dst_port, pkt, total_len);
}

/* Exact NX789J modemr.jsn protection-domain map (verified in Android _b dump & LUN4 modem_b FAT16) */
struct mpss_pd_entry {
	const char *service;
	const char *domain;
	uint32_t    instance_id;
	uint8_t     service_data_valid;
	uint32_t    service_data;
};

static const struct mpss_pd_entry nx789j_pd_table[] = {
	{ "tms/servreg",     "msm/modem/root_pd", 180U, 0U, 0U },
	{ "gps/gps_service", "msm/modem/root_pd", 180U, 0U, 0U },
};

/*
 * Encode QMI servreg_loc GET_DOMAIN_LIST_RESP (msg 0x0021) matching linux-msm/pd-mapper &
 * linux-msm/qrtr/lib/qmi.c wire format:
 *   TLV 0x02: qmi_result { u16 result, u16 error }
 *   TLV 0x10: u16 total_domains
 *   TLV 0x11: u16 db_revision (=1)
 *   TLV 0x12 (if count > 0): u8 count + count * { u8 name_len, char name[name_len],
 *                             u32 instance_id, u8 service_data_valid, u32 service_data }
 */
static bool
pdmap_encode_domain_list_resp(const char *svc_name, uint32_t offset, uint8_t *out, uint32_t cap,
    uint32_t *out_len, uint16_t *matched_out)
{
	uint32_t pos = 7U;
	uint16_t res[2] = { 0U, 0U };
	uint16_t total = 0U, db_rev = 1U;
	uint8_t list_buf[192];
	uint32_t lp = 1U;
	uint8_t count = 0U;

	if (cap < 32U || svc_name == NULL || out == NULL || out_len == NULL) {
		return false;
	}
	for (unsigned i = 0; i < sizeof(nx789j_pd_table) / sizeof(nx789j_pd_table[0]); i++) {
		if (strcmp(nx789j_pd_table[i].service, svc_name) == 0) {
			if ((uint32_t)total >= offset) {
				size_t dlen = strlen(nx789j_pd_table[i].domain);
				if (dlen <= 255U && lp + 10U + dlen <= sizeof(list_buf) && count < 255U) {
					list_buf[lp++] = (uint8_t)dlen;
					memcpy(list_buf + lp, nx789j_pd_table[i].domain, dlen);
					lp += (uint32_t)dlen;
					memcpy(list_buf + lp, &nx789j_pd_table[i].instance_id, 4);
					lp += 4U;
					list_buf[lp++] = nx789j_pd_table[i].service_data_valid;
					memcpy(list_buf + lp, &nx789j_pd_table[i].service_data, 4);
					lp += 4U;
					count++;
				}
			}
			total++;
		}
	}
	if (!qmi_tlv_put(out, cap, &pos, 0x02U, res, sizeof(res)) ||
	    !qmi_tlv_put(out, cap, &pos, 0x10U, &total, sizeof(total)) ||
	    !qmi_tlv_put(out, cap, &pos, 0x11U, &db_rev, sizeof(db_rev))) {
		return false;
	}
	if (count > 0U) {
		list_buf[0] = count;
		if (!qmi_tlv_put(out, cap, &pos, 0x12U, list_buf, (uint16_t)lp)) {
			return false;
		}
	}
	*out_len = pos;
	if (matched_out != NULL) {
		*matched_out = total;
	}
	return true;
}

static void
qmi_handle_pdmap_req(struct mpss_gl_ctx *g, struct mpss_qmi_sess *q, uint32_t src_node, uint32_t src_port,
    uint16_t txn, uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len)
{
	uint8_t out[256];
	uint32_t pos = 7U;
	uint16_t res[2] = { 0U, 0U };
	const uint8_t *v = NULL;
	uint16_t vl = 0U;

	q->pd_reqs++;
	if (msg_id == QMI_PDMAP_GET_DOMAIN_LIST) {
		char svc_name[64];
		uint32_t offset = 0U;
		uint16_t matched = 0U;
		uint32_t out_len = 0U;

		if (!qmi_find_tlv(tlvs, tlv_len, 0x01U, &v, &vl) || vl == 0U || vl >= sizeof(svc_name)) {
			res[0] = 1U;
			res[1] = 2U; /* QMI_ERR_MALFORMED_MSG */
			if (qmi_tlv_put(out, sizeof(out), &pos, 0x02U, res, sizeof(res))) {
				qmi_send_resp(g, QRTR_LOCAL_PORT_PDMAP, src_node, src_port, txn, msg_id, out, pos);
			}
			return;
		}
		memcpy(svc_name, v, vl);
		svc_name[vl] = '\0';
		if (qmi_find_tlv(tlvs, tlv_len, 0x10U, &v, &vl) && vl >= 4U) {
			memcpy(&offset, v, 4);
		}
		if (pdmap_encode_domain_list_resp(svc_name, offset, out, sizeof(out), &out_len, &matched)) {
			if (matched > 0U) {
				q->pd_hits++;
			}
			qmi_send_resp(g, QRTR_LOCAL_PORT_PDMAP, src_node, src_port, txn, msg_id, out, out_len);
			if (q->pd_reqs <= 16U) {
				char clean[48];
				sanitize_str(clean, sizeof(clean), (const uint8_t *)svc_name, strlen(svc_name));
				say("mpss-l3a:  pd-mapper GET_DOMAIN_LIST(\"%s\", off=%u) -> %u match(es)\n",
				    clean, offset, matched);
			}
		}
		return;
	}
	if (msg_id == QMI_PDMAP_IND_REG) {
		if (qmi_tlv_put(out, sizeof(out), &pos, 0x02U, res, sizeof(res))) {
			qmi_send_resp(g, QRTR_LOCAL_PORT_PDMAP, src_node, src_port, txn, msg_id, out, pos);
		}
		return;
	}
	if (msg_id == QMI_PDMAP_PFR) {
		char svc_s[48] = { 0 }, rsn_s[64] = { 0 };
		if (qmi_find_tlv(tlvs, tlv_len, 0x01U, &v, &vl)) {
			sanitize_str(svc_s, sizeof(svc_s), v, vl);
		}
		if (qmi_find_tlv(tlvs, tlv_len, 0x02U, &v, &vl)) {
			sanitize_str(rsn_s, sizeof(rsn_s), v, vl);
		}
		say("mpss-l3a:  pd-mapper PFR svc=\"%s\" reason=\"%s\"\n", svc_s, rsn_s);
		if (qmi_tlv_put(out, sizeof(out), &pos, 0x02U, res, sizeof(res))) {
			qmi_send_resp(g, QRTR_LOCAL_PORT_PDMAP, src_node, src_port, txn, msg_id, out, pos);
		}
		return;
	}
	res[0] = 1U;
	res[1] = 1U; /* QMI_ERR_INTERNAL */
	say("mpss-l3a:  pd-mapper unknown msg_id=0x%04x\n", msg_id);
	if (qmi_tlv_put(out, sizeof(out), &pos, 0x02U, res, sizeof(res))) {
		qmi_send_resp(g, QRTR_LOCAL_PORT_PDMAP, src_node, src_port, txn, msg_id, out, pos);
	}
}

/* Strict RAM-Only RMTFS path allowlist (NEVER touches UFS LUN 5 / modemst1/2/fsg/fsc) */
static bool
rmtfs_is_allowed_path(const char *path)
{
	static const char *const allowed[] = {
		"/boot/modem_fs1",
		"/boot/modem_fs2",
		"/boot/modem_fsc",
		"/boot/modem_fsg",
		"/boot/modem_study",
		"/boot/modem_tunning",
		"/boot/modem_tng",
	};

	for (unsigned i = 0; i < sizeof(allowed) / sizeof(allowed[0]); i++) {
		if (strcmp(path, allowed[i]) == 0) {
			return true;
		}
	}
	return false;
}

/* Resolve MPSS iovec phys_offset (supports both absolute 32-bit PA inside rmtfs_mem and relative offset) */
static bool
rmtfs_resolve_phys_off(uint64_t rmtfs_pa, uint32_t rmtfs_sz, uint32_t phys_offset, uint64_t bytes, uint64_t *off_out)
{
	uint64_t off;

	if (rmtfs_sz == 0U || bytes == 0ULL || bytes > (uint64_t)rmtfs_sz) {
		return false;
	}
	if ((uint64_t)phys_offset >= rmtfs_pa && (uint64_t)phys_offset < rmtfs_pa + (uint64_t)rmtfs_sz) {
		off = (uint64_t)phys_offset - rmtfs_pa;
	} else if ((uint64_t)phys_offset < (uint64_t)rmtfs_sz) {
		off = (uint64_t)phys_offset;
	} else {
		return false;
	}
	if (off > (uint64_t)rmtfs_sz - bytes) {
		return false;
	}
	*off_out = off;
	return true;
}

static void
rmtfs_cleanup(struct mpss_qmi_sess *q)
{
	for (unsigned i = 0; i < MPSS_RMTFS_MAX_VFILES; i++) {
		if (q->vfiles[i].ram != NULL) {
			kfree_data(q->vfiles[i].ram, q->vfiles[i].ram_sz);
			q->vfiles[i].ram = NULL;
			q->vfiles[i].ram_sz = 0U;
		}
		q->vfiles[i].open = false;
		q->vfiles[i].path[0] = '\0';
	}
	q->shadow_cnt = 0U;
}

static void
qmi_handle_rmtfs_req(struct mpss_gl_ctx *g, struct mpss_qmi_sess *q, uint32_t src_node, uint32_t src_port,
    uint16_t txn, uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len)
{
	uint8_t out[64];
	uint32_t pos = 7U;
	uint16_t res[2] = { 0U, 0U };
	const uint8_t *v = NULL;
	uint16_t vl = 0U;

	if (msg_id == QMI_RMTFS_OPEN) {
		char path[40];
		int slot = -1;

		if (!qmi_find_tlv(tlvs, tlv_len, 0x01U, &v, &vl) || vl == 0U || vl >= sizeof(path)) {
			res[0] = 1U;
			res[1] = 2U;
			q->rmtfs_errs++;
		} else {
			memcpy(path, v, vl);
			path[vl] = '\0';
			if (!rmtfs_is_allowed_path(path)) {
				char clean[40];
				sanitize_str(clean, sizeof(clean), (const uint8_t *)path, vl);
				say("mpss-l3a:  rmtfs[RAM-ONLY]: OPEN rejected unknown path \"%s\"\n", clean);
				res[0] = 1U;
				res[1] = 1U;
				q->rmtfs_errs++;
			} else {
				for (unsigned i = 0; i < MPSS_RMTFS_MAX_VFILES; i++) {
					if (q->vfiles[i].open && strcmp(q->vfiles[i].path, path) == 0) {
						slot = (int)i;
						break;
					}
				}
				if (slot < 0) {
					for (unsigned i = 0; i < MPSS_RMTFS_MAX_VFILES; i++) {
						if (!q->vfiles[i].open) {
							slot = (int)i;
							q->vfiles[i].open = true;
							strlcpy(q->vfiles[i].path, path, sizeof(q->vfiles[i].path));
							break;
						}
					}
				}
				if (slot < 0) {
					res[0] = 1U;
					res[1] = 1U;
					q->rmtfs_errs++;
				} else {
					q->rmtfs_opens++;
					say("mpss-l3a:  rmtfs[RAM-ONLY]: OPEN \"%s\" -> caller=%d (zero LUN5/disk)\n",
					    path, slot + 1);
				}
			}
		}
		(void)qmi_tlv_put(out, sizeof(out), &pos, 0x02U, res, sizeof(res));
		if (res[0] == 0U && slot >= 0) {
			uint32_t cid = (uint32_t)(slot + 1);
			(void)qmi_tlv_put(out, sizeof(out), &pos, 0x10U, &cid, sizeof(cid));
		}
		qmi_send_resp(g, QRTR_LOCAL_PORT_RMTFS, src_node, src_port, txn, msg_id, out, pos);
		return;
	}
	if (msg_id == QMI_RMTFS_CLOSE) {
		uint32_t cid = 0U;
		if (qmi_find_tlv(tlvs, tlv_len, 0x01U, &v, &vl) && vl >= 4U) {
			memcpy(&cid, v, 4);
		}
		if (cid >= 1U && cid <= MPSS_RMTFS_MAX_VFILES && q->vfiles[cid - 1U].open) {
			struct mpss_rmtfs_vfile *vf = &q->vfiles[cid - 1U];
			say("mpss-l3a:  rmtfs[RAM-ONLY]: CLOSE caller=%u (\"%s\")\n", cid, vf->path);
			if (vf->ram != NULL) {
				kfree_data(vf->ram, vf->ram_sz);
				vf->ram = NULL;
				vf->ram_sz = 0U;
				if (q->shadow_cnt > 0U) {
					q->shadow_cnt--;
				}
			}
			vf->open = false;
			vf->path[0] = '\0';
		} else {
			res[0] = 1U;
			res[1] = 1U;
			q->rmtfs_errs++;
		}
		(void)qmi_tlv_put(out, sizeof(out), &pos, 0x02U, res, sizeof(res));
		qmi_send_resp(g, QRTR_LOCAL_PORT_RMTFS, src_node, src_port, txn, msg_id, out, pos);
		return;
	}
	if (msg_id == QMI_RMTFS_ALLOC_BUFF) {
		uint32_t cid = 0U, bsz = 0U;
		if (qmi_find_tlv(tlvs, tlv_len, 0x01U, &v, &vl) && vl >= 4U) {
			memcpy(&cid, v, 4);
		}
		if (!qmi_find_tlv(tlvs, tlv_len, 0x02U, &v, &vl) || vl < 4U) {
			res[0] = 1U;
			res[1] = 2U;
			q->rmtfs_errs++;
		} else {
			memcpy(&bsz, v, 4);
			if (q->rmtfs_pa == 0 || q->rmtfs_va == 0 || bsz == 0U || bsz > q->rmtfs_sz) {
				say("mpss-l3a:  rmtfs[RAM-ONLY]: ALLOC_BUFF refused (caller=%u size=%u cap=%u)\n",
				    cid, bsz, q->rmtfs_sz);
				res[0] = 1U;
				res[1] = 1U;
				q->rmtfs_errs++;
			} else {
				q->rmtfs_allocs++;
				say("mpss-l3a:  rmtfs[RAM-ONLY]: ALLOC_BUFF caller=%u size=%u -> pa=0x%llx\n",
				    cid, bsz, (unsigned long long)q->rmtfs_pa);
			}
		}
		(void)qmi_tlv_put(out, sizeof(out), &pos, 0x02U, res, sizeof(res));
		if (res[0] == 0U) {
			uint64_t pa = q->rmtfs_pa;
			(void)qmi_tlv_put(out, sizeof(out), &pos, 0x10U, &pa, sizeof(pa));
		}
		qmi_send_resp(g, QRTR_LOCAL_PORT_RMTFS, src_node, src_port, txn, msg_id, out, pos);
		return;
	}
	if (msg_id == QMI_RMTFS_RW_IOVEC) {
		uint32_t cid = 0U;
		uint8_t direction = 0U;
		const uint8_t *iv = NULL;
		uint16_t ivl = 0U;

		if (qmi_find_tlv(tlvs, tlv_len, 0x01U, &v, &vl) && vl >= 4U) {
			memcpy(&cid, v, 4);
		}
		if (qmi_find_tlv(tlvs, tlv_len, 0x02U, &v, &vl) && vl >= 1U) {
			direction = v[0];
		}
		struct mpss_rmtfs_vfile *vf = (cid >= 1U && cid <= MPSS_RMTFS_MAX_VFILES &&
		    q->vfiles[cid - 1U].open) ? &q->vfiles[cid - 1U] : NULL;
		if (vf == NULL || q->rmtfs_va == 0 ||
		    !qmi_find_tlv(tlvs, tlv_len, 0x03U, &iv, &ivl) || ivl < 1U ||
		    1U + (uint32_t)iv[0] * 12U > (uint32_t)ivl) {
			res[0] = 1U;
			res[1] = 2U;
			q->rmtfs_errs++;
		} else {
			uint8_t count = iv[0];
			uint32_t first_sec = 0U, first_phys = 0U;
			uint64_t total_bytes = 0ULL;

			for (uint8_t e = 0U; e < count && res[0] == 0U; e++) {
				uint32_t ent[3];
				uint64_t bytes, buf_off = 0ULL, file_off;

				memcpy(ent, iv + 1U + 12U * (uint32_t)e, 12);
				if (e == 0U) {
					first_sec = ent[0];
					first_phys = ent[1];
				}
				if (ent[2] == 0U) {
					continue;
				}
				if (ent[2] > MPSS_RMTFS_MAX_SECTORS) {
					res[0] = 1U;
					res[1] = 1U;
					q->rmtfs_errs++;
					break;
				}
				bytes = (uint64_t)ent[2] * MPSS_RMTFS_SECTOR_SIZE;
				if (!rmtfs_resolve_phys_off(q->rmtfs_pa, q->rmtfs_sz, ent[1], bytes, &buf_off)) {
					say("mpss-l3a:  rmtfs[RAM-ONLY]: iovec OOB phys=0x%x bytes=%llu (base=0x%llx sz=%u)\n",
					    ent[1], (unsigned long long)bytes,
					    (unsigned long long)q->rmtfs_pa, q->rmtfs_sz);
					res[0] = 1U;
					res[1] = 1U;
					q->rmtfs_errs++;
					break;
				}
				file_off = (uint64_t)ent[0] * MPSS_RMTFS_SECTOR_SIZE;
				if (direction == 0U) {
					/* READ: ephemeral RAM shadow (or all-zero blank EFS) -> shared WCOMB buffer */
					if (vf->ram != NULL && file_off < (uint64_t)vf->ram_sz) {
						uint64_t avail = MIN(bytes, (uint64_t)vf->ram_sz - file_off);
						io_copy_wcomb(q->rmtfs_va + (vm_offset_t)buf_off,
						    vf->ram + file_off, (size_t)avail);
						if (avail < bytes) {
							io_zero_wcomb(q->rmtfs_va + (vm_offset_t)(buf_off + avail),
							    (size_t)(bytes - avail));
						}
					} else {
						io_zero_wcomb(q->rmtfs_va + (vm_offset_t)buf_off, (size_t)bytes);
					}
					q->rmtfs_rd_bytes += bytes;
				} else {
					/* WRITE: strictly ephemeral RAM shadow ONLY (ZERO UFS/LUN5 writes, discarded on exit) */
					if (vf->ram == NULL && q->shadow_cnt < MPSS_RMTFS_MAX_SHADOW_FILES) {
						vf->ram = kalloc_data((vm_size_t)MPSS_RMTFS_MEM_SIZE, Z_WAITOK | Z_ZERO);
						if (vf->ram != NULL) {
							vf->ram_sz = (uint32_t)MPSS_RMTFS_MEM_SIZE;
							q->shadow_cnt++;
						}
					}
					if (vf->ram != NULL && file_off < (uint64_t)vf->ram_sz) {
						uint64_t take = MIN(bytes, (uint64_t)vf->ram_sz - file_off);
						io_read_wcomb(vf->ram + file_off,
						    q->rmtfs_va + (vm_offset_t)buf_off, (size_t)take);
					}
					q->rmtfs_wr_bytes += bytes;
				}
				total_bytes += bytes;
			}
			dsb_sy();
			if (res[0] == 0U) {
				if (direction == 0U) {
					q->rmtfs_rd_ops++;
				} else {
					q->rmtfs_wr_ops++;
				}
			}
			if (q->rmtfs_iovec_logged < 16U) {
				q->rmtfs_iovec_logged++;
				say("mpss-l3a:  rmtfs[RAM-ONLY]: %s \"%s\" (ents=%u sec=%u phys=0x%x bytes=%llu rc=%u)\n",
				    direction == 0U ? "READ" : "WRITE(RAM-discard)", vf->path, count,
				    first_sec, first_phys, (unsigned long long)total_bytes, res[0]);
			}
		}
		(void)qmi_tlv_put(out, sizeof(out), &pos, 0x02U, res, sizeof(res));
		qmi_send_resp(g, QRTR_LOCAL_PORT_RMTFS, src_node, src_port, txn, msg_id, out, pos);
		return;
	}
	if (msg_id == QMI_RMTFS_GET_DEV_ERROR) {
		uint8_t status = 0U;
		(void)qmi_tlv_put(out, sizeof(out), &pos, 0x02U, res, sizeof(res));
		(void)qmi_tlv_put(out, sizeof(out), &pos, 0x10U, &status, sizeof(status));
		qmi_send_resp(g, QRTR_LOCAL_PORT_RMTFS, src_node, src_port, txn, msg_id, out, pos);
		return;
	}
	res[0] = 1U;
	res[1] = 1U;
	q->rmtfs_errs++;
	say("mpss-l3a:  rmtfs[RAM-ONLY]: unknown msg_id=0x%04x\n", msg_id);
	(void)qmi_tlv_put(out, sizeof(out), &pos, 0x02U, res, sizeof(res));
	qmi_send_resp(g, QRTR_LOCAL_PORT_RMTFS, src_node, src_port, txn, msg_id, out, pos);
}

static void
qrtr_announce_l3a_servers(struct mpss_gl_ctx *g, struct mpss_qmi_sess *q, uint32_t dst_node, bool force)
{
	if (!q->l3a_servers || (!force && q->servers_announced)) {
		return;
	}
	struct mpss_qrtr_ctrl pd = {
		.cmd = QRTR_PKT_NEW_SERVER,
		.w = { QMI_SVC_PD_MAPPER, QMI_PDMAP_INST_WORD, QRTR_NODE_APPS, QRTR_LOCAL_PORT_PDMAP },
	};
	struct mpss_qrtr_ctrl rfs = {
		.cmd = QRTR_PKT_NEW_SERVER,
		.w = { QMI_SVC_RMTFS, QMI_RMTFS_INST_WORD, QRTR_NODE_APPS, QRTR_LOCAL_PORT_RMTFS },
	};
	int e1 = qrtr_send(g, QRTR_PKT_NEW_SERVER, QRTR_PORT_CTRL, dst_node, QRTR_PORT_CTRL, &pd, sizeof(pd));
	int e2 = qrtr_send(g, QRTR_PKT_NEW_SERVER, QRTR_PORT_CTRL, dst_node, QRTR_PORT_CTRL, &rfs, sizeof(rfs));

	if (e1 == 0 && e2 == 0) {
		q->servers_announced = true;
	}
	say("mpss-l3a:  QRTR NEW_SERVER announced -> node %u: pd-mapper(svc=64 v1.1 port=0x%x rc=%d), "
	    "rmtfs(svc=14 v1.0 port=0x%x rc=%d, RAM-only)\n",
	    dst_node, QRTR_LOCAL_PORT_PDMAP, e1, QRTR_LOCAL_PORT_RMTFS, e2);
}

static void
qrtr_handle_pkt(struct mpss_gl_ctx *g, struct mpss_qmi_sess *q, const uint8_t *data, uint32_t len)
{
	struct mpss_qrtr_hdr h;

	if (len < sizeof(h)) {
		return;
	}
	memcpy(&h, data, sizeof(h));
	if (h.version != 1U || h.size > len - (uint32_t)sizeof(h)) {
		return;
	}
	if (h.type == QRTR_PKT_RESUME_TX) {
		return;
	}
	if (h.confirm != 0U) {
		uint32_t local_node = (h.dst_node == QRTR_NODE_BCAST) ? QRTR_NODE_APPS : h.dst_node;
		struct mpss_qrtr_ctrl res = { .cmd = QRTR_PKT_RESUME_TX, .w = { local_node, h.dst_port, 0, 0 } };
		(void)qrtr_send(g, QRTR_PKT_RESUME_TX, h.dst_port, h.src_node, h.src_port, &res, sizeof(res));
	}
	const uint8_t *body = data + sizeof(h);
	if (h.type == QRTR_PKT_DATA && h.dst_port != QRTR_PORT_CTRL) {
		if (h.size >= 7U) {
			uint8_t flags = body[0];
			uint16_t txn = (uint16_t)body[1] | ((uint16_t)body[2] << 8);
			uint16_t msg_id = (uint16_t)body[3] | ((uint16_t)body[4] << 8);
			uint16_t tlv_len = (uint16_t)body[5] | ((uint16_t)body[6] << 8);

			if ((uint32_t)tlv_len <= h.size - 7U) {
				if (h.dst_port == QRTR_LOCAL_PORT_DMS && flags == QMI_FLAG_RESP) {
					qmi_handle_dms_resp(q, msg_id, body + 7U, tlv_len);
				} else if (h.dst_port == QRTR_LOCAL_PORT_UIM && flags == QMI_FLAG_RESP) {
					qmi_handle_uim_resp(q, msg_id, body + 7U, tlv_len);
				} else if (h.dst_port == QRTR_LOCAL_PORT_SSCTL && msg_id == QMI_SSCTL_SHUTDOWN_REQ) {
					if (flags == QMI_FLAG_RESP) {
						q->ssctl_resp_rx = true;
					} else if (flags == QMI_FLAG_IND) {
						q->ssctl_ind_rx = true;
					}
				} else if (q->l3a_servers && h.dst_port == QRTR_LOCAL_PORT_PDMAP && flags == QMI_FLAG_REQ) {
					qmi_handle_pdmap_req(g, q, h.src_node, h.src_port, txn, msg_id, body + 7U, tlv_len);
				} else if (q->l3a_servers && h.dst_port == QRTR_LOCAL_PORT_RMTFS && flags == QMI_FLAG_REQ) {
					qmi_handle_rmtfs_req(g, q, h.src_node, h.src_port, txn, msg_id, body + 7U, tlv_len);
				}
			}
		}
		return;
	}
	struct mpss_qrtr_ctrl ctrl;
	memset(&ctrl, 0, sizeof(ctrl));
	memcpy(&ctrl, body, MIN(h.size, (uint32_t)sizeof(ctrl)));
	switch (ctrl.cmd) {
	case QRTR_PKT_HELLO:
		say("mpss-l2:   QRTR HELLO from node %u\n", h.src_node);
		if (q->hellos++ == 0U) {
			struct mpss_qrtr_ctrl hi = { .cmd = QRTR_PKT_HELLO };
			if (qrtr_send(g, QRTR_PKT_HELLO, QRTR_PORT_CTRL, h.src_node, QRTR_PORT_CTRL, &hi, sizeof(hi)) == 0) {
				q->hello_sent = true;
			}
		}
		qrtr_announce_l3a_servers(g, q, h.src_node, true);
		break;
	case QRTR_PKT_NEW_SERVER: {
		uint32_t svc = ctrl.w[0], inst = ctrl.w[1], node = ctrl.w[2], port = ctrl.w[3];
		uint32_t ver = inst & 0xFFU, idx = inst >> 8;
		q->svcs++;
		if (q->svcs <= 28U || svc == QMI_SVC_DMS || svc == QMI_SVC_UIM || svc == QMI_SVC_NAS ||
		    svc == QMI_SVC_EFS || svc == QMI_SVC_IPA || svc == QMI_SVC_SERVREG || svc == QMI_SVC_SSCTL) {
			say("mpss-l2:   QRTR NEW_SERVER svc=%u v%u.%u @ node %u port %u\n",
			    svc, ver, idx, node, port);
		}
		if (svc == QMI_SVC_DMS && !q->dms_found) {
			q->dms_found = true;
			q->dms_node = node;
			q->dms_port = port;
		} else if (svc == QMI_SVC_UIM && !q->uim_found) {
			q->uim_found = true;
			q->uim_node = node;
			q->uim_port = port;
		} else if (svc == QMI_SVC_SSCTL && !q->ssctl_found &&
		    ((ver == 2U && idx == QMI_SSCTL_MPSS_INST) || (ver == 1U && idx == 0U))) {
			q->ssctl_found = true;
			q->ssctl_node = node;
			q->ssctl_port = port;
		} else if (svc == QMI_SVC_NAS) {
			q->nas_found = true;
		}
		break;
	}
	case QRTR_PKT_NEW_LOOKUP: {
		uint32_t svc = ctrl.w[0], inst = ctrl.w[1];
		q->lookups++;
		if (svc == QMI_SVC_RMTFS) {
			q->rmtfs_looked = true;
		} else if (svc == QMI_SVC_PD_MAPPER) {
			q->pdmapper_looked = true;
		} else if (svc == QMI_SVC_DHMS) {
			q->dhms_looked = true;
		}
		if (q->lookups <= 20U || svc == QMI_SVC_RMTFS || svc == QMI_SVC_PD_MAPPER || svc == QMI_SVC_DHMS) {
			say("mpss-l2:   QRTR NEW_LOOKUP svc=%u inst=%u\n", svc, inst);
		}
		break;
	}
	case QRTR_PKT_BYE:
		say("mpss-l2:   QRTR BYE from node %u\n", h.src_node);
		break;
	default:
		break;
	}
}

/* ---- L2-A (mode=2), L2-B (mode=3) & L3a (mode=4) orchestrator ---- */

struct mpss_probe_ctx {
	struct mpss_qmi_sess qmi;
	struct mpss_gl_ctx   gl;
};

static __attribute__((noinline)) void
mpss_l2_run(const struct hakios_soc_facts *soc, uint32_t mode)
{
	uint64_t lowdma = 0, stage_base = 0, rmtfs_pa = 0;
	uint32_t lowdma_mb = 128U;
	uint32_t timeout_s = (mode == 4U) ? MPSS_L3A_DEFAULT_TIMEOUT_S : MPSS_L2_DEFAULT_TIMEOUT_S;
	uint32_t assign_en = 1U, rails_en = 1U, allow_again = 0U, dadawifi = 0U;
	char part[16] = { 0 };
	uint32_t bps = 0, csz = 0, entries = 0;
	uint8_t *bounce = NULL;
	uint64_t t_load0 = 0;
	uint32_t load_ms = 0, dadampss = 0, shut_retries = 0;
	int32_t dtb_init = -1, dtb_setup = -1, dtb_auth = 0;
	int32_t mod_init = -1, mod_setup = -1, mod_auth = 0;
	int32_t shut_core = 0, shut_dtb = 0;
	int32_t assign_rc[2] = { 0, 0 };
	int32_t rmtfs_assign_rc = 0, rmtfs_unassign_rc = 0;
	bool dtb_loaded = false, mod_loaded = false, rmtfs_assigned = false;
	bool aop_on = false, mss_voted = false, ipcc_enabled = false, ssctl_acked = false;
	struct mpss_iomap smem_map = { 0 }, tcsr_map = { 0 }, ipcc_map = { 0 }, rmtfs_map = { 0 };
	vm_offset_t smem_va = 0, tcsr_va = 0, ipcc_va = 0;
	uint32_t smem_sz = (soc != NULL && soc->smem_size != 0) ? (uint32_t)soc->smem_size : 0x200000U;
	uint64_t smem_pa = (soc != NULL && soc->smem_phys != 0) ? soc->smem_phys : 0x81D00000ULL;
	uint64_t ipcc_pa = (soc != NULL && soc->ipcc_phys != 0) ? soc->ipcc_phys : NX_IPCC_DEFAULT_PHYS;
	struct mpss_probe_ctx *ctx = NULL;
	int32_t ready_ms = -1;
	bool fatal = false;
	char crash_buf[96] = { 0 };

	(void)PE_parse_boot_argn("mpss_probe_timeout", &timeout_s, sizeof(timeout_s));
	if (timeout_s < MPSS_L2_MIN_TIMEOUT_S) {
		timeout_s = MPSS_L2_MIN_TIMEOUT_S;
	}
	if (timeout_s > MPSS_L2_MAX_TIMEOUT_S) {
		timeout_s = MPSS_L2_MAX_TIMEOUT_S;
	}
	(void)PE_parse_boot_argn("mpss_assign", &assign_en, sizeof(assign_en));
	(void)PE_parse_boot_argn("mpss_rails", &rails_en, sizeof(rails_en));
	(void)PE_parse_boot_argn("mpss_probe_again", &allow_again, sizeof(allow_again));
	(void)PE_parse_boot_argn("dadawifi", &dadawifi, sizeof(dadawifi));

	say("mpss-l2: === START %s CONTROLLED MPSS PROBE (mode=%u, timeout=%us, zero LUN5/EFS) ===\n",
	    mode == 2U ? "L2-A (PAS PREFLIGHT, Q6 IN RESET)" :
	    (mode == 3U ? "L2-B (PAS BOOT + GLINK/QRTR + QMI DMS/UIM)" :
	    "L3a (PAS BOOT + IN-MEM PD-MAPPER + RAM-ONLY RMTFS + DMS/UIM)"),
	    mode, timeout_s);

	if (PE_parse_boot_argn("dadampss", &dadampss, sizeof(dadampss)) && dadampss != 0U) {
		say("mpss-l2: ABORT: conflicting dadampss=%u is active\n", dadampss);
		lck_mtx_lock(&modem_l1_lock);
		strlcpy(l2_stats.state, "dadampss_conflict", sizeof(l2_stats.state));
		lck_mtx_unlock(&modem_l1_lock);
		return;
	}

	/* Mandatory safety pre-check #1: reserved carveout zero overlap */
	step1_check_memory_layout(soc);
	if (l1_stats.mem_conflicts != 0U) {
		say("mpss-l2: ABORT: memory layout conflicts (%u)\n", l1_stats.mem_conflicts);
		lck_mtx_lock(&modem_l1_lock);
		strlcpy(l2_stats.state, "mem_conflict", sizeof(l2_stats.state));
		lck_mtx_unlock(&modem_l1_lock);
		return;
	}

	/* Mandatory safety pre-check #2: lowdma <4 GiB staging window */
	if (!PE_parse_boot_argn("lowdma", &lowdma, sizeof(lowdma)) || lowdma == 0 ||
	    lowdma >= 0x100000000ULL) {
		say("mpss-l2: ABORT: invalid/missing <4 GiB lowdma=0x%llx\n", (unsigned long long)lowdma);
		lck_mtx_lock(&modem_l1_lock);
		strlcpy(l2_stats.state, "no_lowdma", sizeof(l2_stats.state));
		lck_mtx_unlock(&modem_l1_lock);
		return;
	}
	(void)PE_parse_boot_argn("lowdma_mb", &lowdma_mb, sizeof(lowdma_mb));
	{
		uint32_t min_mb = (mode == 4U) ? (dadawifi != 0U ? 64U : MPSS_L3A_LOWDMA_MIN_MB) : MPSS_LOWDMA_MIN_MB;
		if (lowdma_mb < min_mb || lowdma_mb > 1024U) {
			say("mpss-l2: ABORT: lowdma_mb=%u insufficient for mode=%u (need >=%u MiB)\n",
			    lowdma_mb, mode, min_mb);
			lck_mtx_lock(&modem_l1_lock);
			strlcpy(l2_stats.state, "lowdma_small", sizeof(l2_stats.state));
			lck_mtx_unlock(&modem_l1_lock);
			return;
		}
	}
	/* Align staging base UP to 16 KiB PAGE_SIZE within [lowdma+2 MiB .. lowdma+4 MiB] */
	stage_base = (lowdma + MPSS_LOWDMA_STAGE_OFF + (uint64_t)PAGE_MASK) & ~(uint64_t)PAGE_MASK;
	if (stage_base + MPSS_STAGE_SPAN > lowdma + ((uint64_t)lowdma_mb << 20) ||
	    stage_base + MPSS_STAGE_SPAN >= 0x100000000ULL) {
		say("mpss-l2: ABORT: aligned stage_base=0x%llx exceeds <4 GiB lowdma window\n",
		    (unsigned long long)stage_base);
		lck_mtx_lock(&modem_l1_lock);
		strlcpy(l2_stats.state, "stage_oob", sizeof(l2_stats.state));
		lck_mtx_unlock(&modem_l1_lock);
		return;
	}
	if (mode == 4U) {
		uint64_t lowdma_end = lowdma + ((uint64_t)lowdma_mb << 20);
		if (lowdma_end > 0x100000000ULL || lowdma_end <= lowdma + (4ULL << 20) + MPSS_RMTFS_MEM_SIZE + MPSS_RMTFS_TOP_GUARD) {
			say("mpss-l3a: ABORT: cannot carve 4 MiB <4 GiB rmtfs_mem from lowdma=0x%llx (%u MiB)\n",
			    (unsigned long long)lowdma, lowdma_mb);
			lck_mtx_lock(&modem_l1_lock);
			strlcpy(l2_stats.state, "rmtfs_mem_oob", sizeof(l2_stats.state));
			lck_mtx_unlock(&modem_l1_lock);
			return;
		}
		rmtfs_pa = (lowdma_end - MPSS_RMTFS_MEM_SIZE - MPSS_RMTFS_TOP_GUARD) & ~(uint64_t)PAGE_MASK;
		if (rmtfs_pa < lowdma + (4ULL << 20) ||
		    ranges_overlap(stage_base, MPSS_STAGE_SPAN, rmtfs_pa, MPSS_RMTFS_MEM_SIZE) ||
		    rmtfs_pa + MPSS_RMTFS_MEM_SIZE >= 0x100000000ULL) {
			say("mpss-l3a: ABORT: rmtfs_pa=0x%llx invalid or overlaps staging\n", (unsigned long long)rmtfs_pa);
			lck_mtx_lock(&modem_l1_lock);
			strlcpy(l2_stats.state, "rmtfs_mem_oob", sizeof(l2_stats.state));
			lck_mtx_unlock(&modem_l1_lock);
			return;
		}
	}

	/* Mandatory safety pre-check #3: LUN 4 modem_b / modem_a read-only FAT16 source */
	if (redwood_modem_fat_info(part, sizeof(part), &bps, &csz, &entries) != 0 ||
	    (strcmp(part, "modem_b") != 0 && strcmp(part, "modem_a") != 0)) {
		say("mpss-l2: ABORT: LUN 4 modem_b/modem_a FAT16 unavailable (part=\"%s\")\n", part);
		lck_mtx_lock(&modem_l1_lock);
		strlcpy(l2_stats.state, "no_fat16", sizeof(l2_stats.state));
		lck_mtx_unlock(&modem_l1_lock);
		return;
	}
	say("mpss-l2:   prechecks OK: lowdma=0x%llx (%u MiB, stage=0x%llx, rmtfs_mem=0x%llx), fw=/dev/rufs_%s (ro)\n",
	    (unsigned long long)lowdma, lowdma_mb, (unsigned long long)stage_base,
	    (unsigned long long)rmtfs_pa, part);

	/* Map SMEM WCOMB via 16 KiB-aligned helper to check whether MPSS already ran */
	if (!mpss_iomap_open(&smem_map, smem_pa, smem_sz, VM_WIMG_WCOMB)) {
		say("mpss-l2: ABORT: mpss_iomap_open(smem) failed\n");
		return;
	}
	smem_va = smem_map.va;
	{
		uint32_t prev_sz = 0;
		uint32_t prev_in = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz,
		    ITEM_SMP2P_MPSS_IN, &prev_sz);
		if (prev_in != 0 && allow_again == 0U) {
			say("mpss-l2: ABORT: SMP2P item 435 already exists (+0x%x); refusing cold-unsafe restart (set mpss_probe_again=1 to override)\n",
			    prev_in);
			mpss_iomap_close(&smem_map);
			lck_mtx_lock(&modem_l1_lock);
			strlcpy(l2_stats.state, "already_ran", sizeof(l2_stats.state));
			lck_mtx_unlock(&modem_l1_lock);
			return;
		}
	}

	bounce = kalloc_data(MPSS_L1_STREAM_CHUNK, Z_WAITOK);
	if (bounce == NULL) {
		mpss_iomap_close(&smem_map);
		return;
	}

	/* ---- Mode 2 (L2-A): PAS_INIT_IMAGE + PAS_MEM_SETUP + 256 KiB streaming load ONLY (no AUTH_AND_RESET) ---- */
	if (mode == 2U) {
		t_load0 = now_ms();
		dtb_loaded = mpss_pas_load_stream("modem_dtb", MPSS_PAS_DTB, MPSS_PAS_ACTIVE_DTB,
		    MPSS_DTB_BASE, MPSS_DTB_SIZE, stage_base + MPSS_STAGE_DTB_MDT_OFF, bounce, false,
		    &dtb_init, &dtb_setup, &dtb_auth);
		if (dtb_loaded) {
			mod_loaded = mpss_pas_load_stream("modem", MPSS_PAS_CORE, MPSS_PAS_ACTIVE_CORE,
			    MPSS_REGION_BASE, MPSS_REGION_SIZE, stage_base + MPSS_STAGE_MDT_OFF, bounce, false,
			    &mod_init, &mod_setup, &mod_auth);
		}
		load_ms = (uint32_t)(now_ms() - t_load0);
		kfree_data(bounce, MPSS_L1_STREAM_CHUNK);
		bounce = NULL;

		/* Release TrustZone PAS contexts cleanly while keeping Q6 in reset */
		if ((__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & MPSS_PAS_ACTIVE_CORE) != 0U) {
			shut_core = mpss_pas_shutdown_one("modem", MPSS_PAS_CORE, MPSS_PAS_ACTIVE_CORE, false, NULL);
		}
		if ((__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & MPSS_PAS_ACTIVE_DTB) != 0U) {
			shut_dtb = mpss_pas_shutdown_one("modem_dtb", MPSS_PAS_DTB, MPSS_PAS_ACTIVE_DTB, false, NULL);
		}
		mpss_iomap_close(&smem_map);

		const char *st = (dtb_loaded && mod_loaded) ? "l2a_pass" : "l2a_fail";
		lck_mtx_lock(&modem_l1_lock);
		l2_stats.mode = mode;
		strlcpy(l2_stats.state, st, sizeof(l2_stats.state));
		l2_stats.dtb_init_rc = dtb_init;
		l2_stats.dtb_setup_rc = dtb_setup;
		l2_stats.dtb_auth_rc = 0;
		l2_stats.modem_init_rc = mod_init;
		l2_stats.modem_setup_rc = mod_setup;
		l2_stats.modem_auth_rc = 0;
		l2_stats.load_ms = load_ms;
		l2_stats.shutdown_core_rc = shut_core;
		l2_stats.shutdown_dtb_rc = shut_dtb;
		lck_mtx_unlock(&modem_l1_lock);
		say("mpss-l2: === END L2-A PREFLIGHT (state=%s, load=%u ms, Q6 stayed in reset) ===\n", st, load_ms);
		return;
	}

	/* ---- Mode 3 (L2-B) & Mode 4 (L3a): Controlled MPSS boot + GLINK/QRTR + QMI + clean shutdown ---- */
	ctx = kalloc_data(sizeof(*ctx), Z_WAITOK | Z_ZERO);
	if (ctx == NULL) {
		say("mpss-l2: ABORT: failed to allocate probe context (%zu B)\n", sizeof(*ctx));
		goto shutdown_out;
	}
	ctx->qmi.dms_op_mode = -1;
	ctx->qmi.l3a_servers = (mode == 4U);

	if (!mpss_iomap_open(&tcsr_map, NX_TCSR_SMEM_LOCK_PHYS, NX_TCSR_LOCK_SIZE, VM_WIMG_IO) ||
	    !mpss_iomap_open(&ipcc_map, ipcc_pa, NX_IPCC_SIZE, VM_WIMG_IO)) {
		say("mpss-l2: ABORT: failed to map TCSR/IPCC\n");
		goto shutdown_out;
	}
	tcsr_va = tcsr_map.va;
	ipcc_va = ipcc_map.va;

	/* 1. Assign DSM1 & DSM2 regions to MSS_MSA (VMID 0xF); in L3a also share 4 MiB rmtfs_mem (HLOS+MSS_MSA RW) */
	if (assign_en != 0U) {
		assign_rc[0] = mpss_assign_mem(stage_base, MPSS_DSM1_BASE, MPSS_DSM1_SIZE);
		assign_rc[1] = mpss_assign_mem(stage_base, MPSS_DSM2_BASE, MPSS_DSM2_SIZE);
	}
	if (mode == 4U) {
		static const uint32_t src_hlos[1] = { MPSS_VMID_HLOS };
		static const uint32_t dst_shared[2] = { MPSS_VMID_HLOS, MPSS_VMID_MSS_MSA };
		static const uint32_t perm_rw[2] = { MPSS_PERM_RW, MPSS_PERM_RW };

		if (!mpss_iomap_open(&rmtfs_map, rmtfs_pa, (vm_size_t)MPSS_RMTFS_MEM_SIZE, VM_WIMG_WCOMB)) {
			say("mpss-l3a: ABORT: failed to map 4 MiB rmtfs_mem @ 0x%llx\n", (unsigned long long)rmtfs_pa);
			goto shutdown_out;
		}
		io_zero_wcomb(rmtfs_map.va, (size_t)MPSS_RMTFS_MEM_SIZE);
		dsb_sy();
		rmtfs_assign_rc = mpss_assign_mem_ex(stage_base, rmtfs_pa, MPSS_RMTFS_MEM_SIZE,
		    src_hlos, 1U, dst_shared, perm_rw, 2U, "rmtfs->hlos+mss");
		if (rmtfs_assign_rc != 0) {
			say("mpss-l3a: ABORT: rmtfs_mem assign_mem failed (rc=%d)\n", rmtfs_assign_rc);
			goto shutdown_out;
		}
		rmtfs_assigned = true;
		ctx->qmi.rmtfs_pa = rmtfs_pa;
		ctx->qmi.rmtfs_va = rmtfs_map.va;
		ctx->qmi.rmtfs_sz = (uint32_t)MPSS_RMTFS_MEM_SIZE;
	}

	/* 2. RPMh DDR/Crypto ICC + CX/MSS ARC + shared RF/clock rails (never unvoted if shared!) */
	{
		uint32_t bw = (1U << 30) | (1U << 29) | (0x1000U << 14) | 0x1000U;
		uint32_t acv_on = (1U << 30) | (1U << 29) | (1U << 14) | 1U;
		bool mc0 = hakios_rpmh_write("MC0", bw);
		bool sh0 = hakios_rpmh_write("SH0", bw);
		bool acv = hakios_rpmh_write("ACV", acv_on);
		bool cx = hakios_rpmh_level("cx.lvl", 384U);
		bool mss = hakios_rpmh_level("mss.lvl", 320U);
		mss_voted = mss;
		say("mpss-l2:   RPMh votes: MC0=%u SH0=%u ACV=%u cx384=%u mss320=%u\n",
		    mc0 ? 1U : 0U, sh0 ? 1U : 0U, acv ? 1U : 0U, cx ? 1U : 0U, mss ? 1U : 0U);
	}
	if (rails_en != 0U) {
		static const struct { const char *name; uint32_t mv, mode; } rf_rails[] = {
			{ "ldof3", 1800, 7 }, { "ldof2", 1200, 7 }, { "smpd4", 876, 0 },
			{ "smpf5", 876, 0 },  { "smpg3", 1860, 0 }, { "smpi7", 1312, 0 },
			{ "clka1", 0, 0 },    { "clka3", 0, 0 },
		};
		uint32_t ok_rails = 0;
		for (unsigned i = 0; i < sizeof(rf_rails) / sizeof(rf_rails[0]); i++) {
			if (hakios_rpmh_regulator(rf_rails[i].name, rf_rails[i].mv, true, rf_rails[i].mode)) {
				ok_rails++;
			}
		}
		say("mpss-l2:   shared RF/clock rails voted: %u/%lu\n",
		    ok_rails, (unsigned long)(sizeof(rf_rails) / sizeof(rf_rails[0])));
	}

	/* 3. Notify AOP load_state=on */
	aop_on = hakios_aop_send("{class: image, res: load_state, name: modem, val: on}");
	say("mpss-l2:   AOP load_state=on: %s\n", aop_on ? "OK" : "FAIL");

	/* 4. Prepare SMP2P out(428) and enable IPCC client 2 (keep hakios_mpss_state=0 until READY) */
	uint32_t smp2p_out_off = mpss_smp2p_setup_out((volatile uint8_t *)smem_va, smem_sz, tcsr_va, ipcc_va);
	if (smp2p_out_off == 0) {
		goto shutdown_out;
	}
	ipcc_enabled = true;

	/* 5. Stream & authenticate modem_dtb (PAS 0x26) then modem (PAS 4) */
	t_load0 = now_ms();
	dtb_loaded = mpss_pas_load_stream("modem_dtb", MPSS_PAS_DTB, MPSS_PAS_ACTIVE_DTB,
	    MPSS_DTB_BASE, MPSS_DTB_SIZE, stage_base + MPSS_STAGE_DTB_MDT_OFF, bounce, true,
	    &dtb_init, &dtb_setup, &dtb_auth);
	if (dtb_loaded) {
		mod_loaded = mpss_pas_load_stream("modem", MPSS_PAS_CORE, MPSS_PAS_ACTIVE_CORE,
		    MPSS_REGION_BASE, MPSS_REGION_SIZE, stage_base + MPSS_STAGE_MDT_OFF, bounce, true,
		    &mod_init, &mod_setup, &mod_auth);
	}
	load_ms = (uint32_t)(now_ms() - t_load0);
	kfree_data(bounce, MPSS_L1_STREAM_CHUNK);
	bounce = NULL;

	if (!dtb_loaded || !mod_loaded) {
		say("mpss-l2:   PAS boot failed (dtb=%u modem=%u), jumping to shutdown\n",
		    dtb_loaded ? 1U : 0U, mod_loaded ? 1U : 0U);
		goto shutdown_out;
	}

	/* 6. Poll SMP2P in(435) for READY or FATAL without touching destructive IPCC_RECEIVED */
	uint64_t t_boot = now_ms();
	uint32_t smp2p_in_off = 0, smp2p_in_sz = 0, last_state = ~0U;
	bool smp2p_agreed = false, smp2p_racks = false, smp2p_acked = false;

	while (now_ms() - t_boot < MPSS_L2_READY_WAIT_MS) {
		struct mpss_smp2p_item in_w;
		uint32_t cur_state = 0;

		if (smp2p_in_off == 0) {
			smp2p_in_off = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz,
			    ITEM_SMP2P_MPSS_IN, &smp2p_in_sz);
		}
		if (smp2p_in_off != 0 && smp2p_in_sz >= sizeof(in_w) &&
		    smem_peek_ro((const volatile uint8_t *)smem_va, smem_sz, smp2p_in_off, &in_w, sizeof(in_w)) &&
		    in_w.magic == SMP2P_MAGIC) {
			mpss_smp2p_handle_ack((volatile uint8_t *)smem_va, smem_sz, ipcc_va, smp2p_out_off,
			    &in_w, &smp2p_agreed, &smp2p_racks, &smp2p_acked);
			int e = smp2p_find_entry(&in_w, "slave-kernel");
			cur_state = (e >= 0) ? in_w.entry[e].value : 0U;
		}
		if (cur_state != last_state) {
			say("mpss-l2:   +%llu ms SMP2P slave-kernel=0x%x%s%s%s\n",
			    (unsigned long long)(now_ms() - t_boot), cur_state,
			    (cur_state & SMP2P_BIT_READY) ? " READY" : "",
			    (cur_state & SMP2P_BIT_HANDOVER) ? " HANDOVER" : "",
			    (cur_state & SMP2P_BIT_FATAL) ? " FATAL" : "");
			last_state = cur_state;
		}
		if ((cur_state & SMP2P_BIT_FATAL) != 0U) {
			fatal = true;
			mpss_read_crash_reason((const volatile uint8_t *)smem_va, smem_sz, crash_buf, sizeof(crash_buf));
			say("mpss-l2:   MPSS FATAL during boot: \"%s\"\n", crash_buf[0] ? crash_buf : "(empty)");
			goto shutdown_out;
		}
		if ((cur_state & SMP2P_BIT_READY) != 0U) {
			ready_ms = (int32_t)(now_ms() - t_boot);
			/* Hand IPCC client 2 draining to redwood_adsp.c doorbells() immediately! */
			hakios_mpss_state = 1;
			say("mpss-l2:   MPSS READY in %d ms (hakios_mpss_state=1 handed to ADSP IPCC drainer)\n", ready_ms);
			break;
		}
		sleep_ms(10);
	}
	if (ready_ms < 0) {
		mpss_read_crash_reason((const volatile uint8_t *)smem_va, smem_sz, crash_buf, sizeof(crash_buf));
		say("mpss-l2:   MPSS READY timeout after %u ms (crash=\"%s\")\n",
		    MPSS_L2_READY_WAIT_MS, crash_buf[0] ? crash_buf : "(none)");
		goto shutdown_out;
	}

	/* 7. Establish self-contained GLINK ("IPCRTR") + QRTR + L3a pd-mapper/rmtfs + read-only DMS/UIM */
	{
		uint32_t cl = 0, psz = 0;
		uint32_t part_off = smem_find_partition_ro((const volatile uint8_t *)smem_va, smem_sz,
		    SMEM_HOST_APPS, SMEM_HOST_MPSS, &cl, &psz);
		uint32_t desc_sz = 0, tx_sz = 0, rx_sz = 0;
		uint32_t desc = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz, ITEM_GLINK_DESC, &desc_sz);
		uint32_t tx = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz, ITEM_GLINK_TX, &tx_sz);

		if (desc == 0 && part_off != 0 &&
		    mpss_smem_alloc_item((volatile uint8_t *)smem_va, smem_sz, tcsr_va, part_off, ITEM_GLINK_DESC, 32U)) {
			desc = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz, ITEM_GLINK_DESC, &desc_sz);
			if (desc != 0) {
				for (uint32_t a = 0; a < 32U; a += 4U) {
					smem_wr32((volatile uint8_t *)smem_va, smem_sz, desc + a, 0U);
				}
			}
		}
		if (tx == 0 && part_off != 0 &&
		    mpss_smem_alloc_item((volatile uint8_t *)smem_va, smem_sz, tcsr_va, part_off, ITEM_GLINK_TX, GLINK_FIFO_DEFAULT_SIZE)) {
			tx = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz, ITEM_GLINK_TX, &tx_sz);
		}
		uint64_t t_rx0 = now_ms();
		uint32_t rx = 0;
		while (now_ms() - t_rx0 < 5000ULL) {
			rx = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz, ITEM_GLINK_RX, &rx_sz);
			if (rx != 0 && rx_sz >= 1024U) {
				break;
			}
			sleep_ms(10);
		}
		if (desc == 0 || desc_sz != 32U || tx == 0 || tx_sz < 1024U || rx == 0 || rx_sz < 1024U) {
			say("mpss-l2:   GLINK items incomplete (desc=%u/%u tx=%u/%u rx=%u/%u)\n",
			    desc, desc_sz, tx, tx_sz, rx, rx_sz);
			goto shutdown_out;
		}
		smem_wr32((volatile uint8_t *)smem_va, smem_sz, desc + GLINK_OFF_OUR_HEAD, 0U);
		smem_wr32((volatile uint8_t *)smem_va, smem_sz, desc + GLINK_OFF_THEIR_TAIL, 0U);
		dsb_sy();

		struct mpss_gl_ctx *glp = &ctx->gl;
		struct mpss_qmi_sess *qmip = &ctx->qmi;

		glp->smem = (volatile uint8_t *)smem_va;
		glp->smem_sz = smem_sz;
		glp->ipcc = ipcc_va;
		glp->desc = desc;
		glp->tx_off = tx;
		glp->tx_sz = tx_sz;
		glp->rx_off = rx;
		glp->rx_sz = rx_sz;
		glp->features = GLINK_FEAT_INTENT_REUSE;
		glp->our_cid = 1U;
		glp->up = true;
		gl_say(glp, GL_CMD_VERSION, GLINK_VER_1, glp->features, NULL, 0);

		uint64_t t_sess = now_ms(), t_open = 0, t_last_smp2p = t_sess, t_done = 0;
		uint64_t hard_deadline = t_sess + (uint64_t)timeout_s * 1000ULL;

		while (now_ms() < hard_deadline && !glp->broken) {
			uint64_t now = now_ms();

			gl_pump(glp);
			if (glp->agreed && !glp->asked && glp->their_cid == 0 && now - t_sess > 2000ULL) {
				char ch[8] = "IPCRTR";
				gl_say(glp, GL_CMD_OPEN, (uint16_t)glp->our_cid, 7U, ch, sizeof(ch));
				glp->asked = true;
			}
			if (glp->open && t_open == 0) {
				t_open = now;
			}
			while (glp->rx_head != NULL) {
				struct mpss_gl_pkt *pkt = glp->rx_head;
				glp->rx_head = pkt->next;
				if (glp->rx_head == NULL) {
					glp->rx_tail = NULL;
				}
				qrtr_handle_pkt(glp, qmip, pkt->data, pkt->len);
				kfree_data(pkt, sizeof(*pkt) + pkt->len);
			}
			if (t_open != 0 && !qmip->hello_sent && qmip->hellos == 0 && now - t_open > 1000ULL) {
				struct mpss_qrtr_ctrl hi = { .cmd = QRTR_PKT_HELLO };
				if (qrtr_send(glp, QRTR_PKT_HELLO, QRTR_PORT_CTRL, QRTR_NODE_BCAST, QRTR_PORT_CTRL, &hi, sizeof(hi)) == 0) {
					qmip->hello_sent = true;
					say("mpss-l2:   QRTR broadcast HELLO sent\n");
				}
				qrtr_announce_l3a_servers(glp, qmip, QRTR_NODE_BCAST, false);
			}
			/* Trigger strictly read-only DMS queries as soon as DMS (svc=2) appears */
			if (qmip->dms_found && !qmip->dms_sent) {
				qmip->dms_sent = true;
				qmip->dms_sent_ms = now;
				say("mpss-l2:   sending read-only QMI DMS queries (0x21/22/23/2D) -> %u:%u\n",
				    qmip->dms_node, qmip->dms_port);
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port, 1U, QMI_DMS_GET_MFR);
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port, 2U, QMI_DMS_GET_MODEL);
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port, 3U, QMI_DMS_GET_REV);
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port, 4U, QMI_DMS_GET_OP_MODE);
			} else if (qmip->dms_found && qmip->dms_sent && qmip->dms_ok_mask == 0U && !qmip->dms_retried &&
			    now - qmip->dms_sent_ms >= 3000ULL) {
				qmip->dms_retried = true;
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port, 5U, QMI_DMS_GET_MFR);
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port, 6U, QMI_DMS_GET_MODEL);
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port, 7U, QMI_DMS_GET_REV);
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port, 8U, QMI_DMS_GET_OP_MODE);
			}
			/* Trigger strictly read-only UIM queries as soon as UIM (svc=11) appears */
			if (qmip->uim_found && !qmip->uim_sent) {
				qmip->uim_sent = true;
				qmip->uim_sent_ms = now;
				say("mpss-l2:   sending read-only QMI UIM queries (0x47/2F) -> %u:%u\n",
				    qmip->uim_node, qmip->uim_port);
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_UIM, qmip->uim_node, qmip->uim_port, 10U, QMI_UIM_GET_SLOTS_STATUS);
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_UIM, qmip->uim_node, qmip->uim_port, 11U, QMI_UIM_GET_CARD_STATUS);
			} else if (qmip->uim_found && qmip->uim_sent && qmip->uim_ok_mask == 0U && !qmip->uim_retried &&
			    now - qmip->uim_sent_ms >= 3000ULL) {
				qmip->uim_retried = true;
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_UIM, qmip->uim_node, qmip->uim_port, 12U, QMI_UIM_GET_SLOTS_STATUS);
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_UIM, qmip->uim_node, qmip->uim_port, 13U, QMI_UIM_GET_CARD_STATUS);
			}
			/* Early exit 500 ms after both DMS and UIM responses arrive */
			if (qmip->dms_ok_mask == 0xFU && qmip->uim_ok_mask == 0x3U) {
				if (t_done == 0) {
					t_done = now;
				} else if (now - t_done >= 500ULL) {
					break;
				}
			}
			/* Watch SMP2P for FATAL every 100 ms */
			if (now - t_last_smp2p >= 100ULL) {
				struct mpss_smp2p_item in_w;
				t_last_smp2p = now;
				if (smp2p_in_off != 0 &&
				    smem_peek_ro((const volatile uint8_t *)smem_va, smem_sz, smp2p_in_off, &in_w, sizeof(in_w)) &&
				    in_w.magic == SMP2P_MAGIC) {
					int e = smp2p_find_entry(&in_w, "slave-kernel");
					if (e >= 0 && (in_w.entry[e].value & SMP2P_BIT_FATAL) != 0U) {
						fatal = true;
						mpss_read_crash_reason((const volatile uint8_t *)smem_va, smem_sz,
						    crash_buf, sizeof(crash_buf));
						say("mpss-l2:   MPSS FATAL during QRTR (+%llu ms): \"%s\"\n",
						    (unsigned long long)(now - t_sess),
						    crash_buf[0] ? crash_buf : "(empty)");
						break;
					}
				}
			}
			sleep_ms(2);
		}
		say("mpss-l2:   QRTR/QMI session ended (%llu ms): glink=%u(tx=%u rx=%u) svcs=%u "
		    "pd(req=%u hit=%u) rmtfs(open=%u alloc=%u rd=%u/%lluB wr=%u/%lluB err=%u) dms=0x%x uim=0x%x\n",
		    (unsigned long long)(now_ms() - t_sess), glp->open ? 1U : 0U, glp->tx_cnt, glp->rx_cnt,
		    qmip->svcs, qmip->pd_reqs, qmip->pd_hits,
		    qmip->rmtfs_opens, qmip->rmtfs_allocs,
		    qmip->rmtfs_rd_ops, (unsigned long long)qmip->rmtfs_rd_bytes,
		    qmip->rmtfs_wr_ops, (unsigned long long)qmip->rmtfs_wr_bytes,
		    qmip->rmtfs_errs, qmip->dms_ok_mask, qmip->uim_ok_mask);

		/*
		 * 8a. Graceful SSCTL QMI shutdown BEFORE closing GLINK (Linux qcom_sysmon.c):
		 *     Send QMI_SSCTL_SHUTDOWN_REQ (0x0021) to svc=43 v2.18, wait for SMP2P
		 *     shutdown-ack (bit 7) or SSCTL_SHUTDOWN_READY_IND. Avoids APPS force stop.
		 */
		if (ready_ms >= 0 && !fatal && glp->open && !glp->broken && qmip->ssctl_found) {
			uint64_t t_ss = now_ms();
			bool got_shut_ack = false;

			qmip->ssctl_resp_rx = false;
			qmip->ssctl_ind_rx = false;
			qmi_send_empty_req(glp, QRTR_LOCAL_PORT_SSCTL, qmip->ssctl_node, qmip->ssctl_port,
			    20U, QMI_SSCTL_SHUTDOWN_REQ);
			while (now_ms() - t_ss < MPSS_SSCTL_WAIT_MS && !glp->broken) {
				struct mpss_smp2p_item in_w;
				gl_pump(glp);
				while (glp->rx_head != NULL) {
					struct mpss_gl_pkt *pkt = glp->rx_head;
					glp->rx_head = pkt->next;
					if (glp->rx_head == NULL) {
						glp->rx_tail = NULL;
					}
					qrtr_handle_pkt(glp, qmip, pkt->data, pkt->len);
					kfree_data(pkt, sizeof(*pkt) + pkt->len);
				}
				if (smp2p_in_off != 0 &&
				    smem_peek_ro((const volatile uint8_t *)smem_va, smem_sz, smp2p_in_off, &in_w, sizeof(in_w)) &&
				    in_w.magic == SMP2P_MAGIC) {
					int e = smp2p_find_entry(&in_w, "slave-kernel");
					if (e >= 0) {
						uint32_t sv = in_w.entry[e].value;
						if ((sv & SMP2P_BIT_SHUTDOWN_ACK) != 0U) {
							got_shut_ack = true;
							break;
						}
						if ((sv & SMP2P_BIT_FATAL) != 0U) {
							fatal = true;
							break;
						}
					}
				}
				if (qmip->ssctl_ind_rx) {
					break;
				}
				sleep_ms(5);
			}
			ssctl_acked = got_shut_ack || qmip->ssctl_ind_rx;
			say("mpss-l2:   SSCTL graceful shutdown: %s (resp=%u ind=%u shut_ack=%u, %llu ms)\n",
			    ssctl_acked ? "ACK" : "timeout", qmip->ssctl_resp_rx ? 1U : 0U,
			    qmip->ssctl_ind_rx ? 1U : 0U, got_shut_ack ? 1U : 0U,
			    (unsigned long long)(now_ms() - t_ss));
			if (ssctl_acked) {
				sleep_ms(50);
			}
		}
		gl_cleanup(glp);
	}

	/* 8b. Fallback SMP2P stop request when SSCTL did not ack (Linux qcom_q6v5_request_stop) */
	if (ready_ms >= 0 && !fatal && !ssctl_acked && smp2p_out_off != 0) {
		uint32_t val_off = smp2p_out_off + SMP2P_OFF_VALUE(0);
		uint32_t prev_v = smem_rd32((const volatile uint8_t *)smem_va, smem_sz, val_off);
		smem_wr32((volatile uint8_t *)smem_va, smem_sz, val_off, prev_v | SMP2P_BIT_STOP_REQ);
		dsb_sy();
		wr32(ipcc_va + IPCC_REG_SEND, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_SMP2P);
		uint64_t t_stop = now_ms();
		bool stop_acked = false;
		uint32_t ack_val = 0U;
		while (now_ms() - t_stop < 1500ULL) {
			struct mpss_smp2p_item in_w;
			if (smp2p_in_off != 0 &&
			    smem_peek_ro((const volatile uint8_t *)smem_va, smem_sz, smp2p_in_off, &in_w, sizeof(in_w)) &&
			    in_w.magic == SMP2P_MAGIC) {
				int e = smp2p_find_entry(&in_w, "slave-kernel");
				if (e >= 0 && (in_w.entry[e].value & (SMP2P_BIT_STOP_ACK | SMP2P_BIT_SHUTDOWN_ACK)) != 0U) {
					ack_val = in_w.entry[e].value;
					stop_acked = true;
					break;
				}
			}
			sleep_ms(10);
		}
		smem_wr32((volatile uint8_t *)smem_va, smem_sz, val_off, prev_v & ~SMP2P_BIT_STOP_REQ);
		dsb_sy();
		wr32(ipcc_va + IPCC_REG_SEND, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_SMP2P);
		say("mpss-l2:   SMP2P fallback stop: %s (val=0x%x, %llu ms)\n",
		    stop_acked ? "ACK" : "timeout", ack_val, (unsigned long long)(now_ms() - t_stop));
	}

shutdown_out:
	if (bounce != NULL) {
		kfree_data(bounce, MPSS_L1_STREAM_CHUNK);
	}
	if (ctx != NULL) {
		gl_cleanup(&ctx->gl);
		rmtfs_cleanup(&ctx->qmi);
	}
	if ((__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & MPSS_PAS_ACTIVE_CORE) != 0U) {
		shut_core = mpss_pas_shutdown_one("modem", MPSS_PAS_CORE, MPSS_PAS_ACTIVE_CORE,
		    mod_loaded, &shut_retries);
	}
	if ((__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & MPSS_PAS_ACTIVE_DTB) != 0U) {
		shut_dtb = mpss_pas_shutdown_one("modem_dtb", MPSS_PAS_DTB, MPSS_PAS_ACTIVE_DTB,
		    false, NULL);
	}
	if (aop_on) {
		bool aop_off = hakios_aop_send("{class: image, res: load_state, name: modem, val: off}");
		say("mpss-l2:   AOP load_state=off: %s\n", aop_off ? "OK" : "FAIL");
	}
	if (ipcc_enabled && ipcc_va != 0) {
		wr32(ipcc_va + IPCC_REG_DISABLE, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_SMP2P);
		wr32(ipcc_va + IPCC_REG_DISABLE, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_GLINK);
		/* Let redwood_adsp.c doorbells() drain any last client-2 doorbell so ADSP is never blocked */
		hakios_mpss_state = 1;
		sleep_ms(50);
		hakios_mpss_state = -1;
	}
	/* Only release MPSS-exclusive mss.lvl; NEVER unvote rails shared with Wi-Fi / ADSP / GPU! */
	if (mss_voted) {
		(void)hakios_rpmh_level("mss.lvl", 0U);
	}
	/* Cleanly zero (when MPSS stopped), unmap & restore HLOS-only ownership of L3a rmtfs_mem */
	if (rmtfs_map.raw_va != 0) {
		if (shut_core == 0 || !mod_loaded) {
			io_zero_wcomb(rmtfs_map.va, (size_t)MPSS_RMTFS_MEM_SIZE);
			dsb_sy();
		}
		mpss_iomap_close(&rmtfs_map);
	}
	if (rmtfs_assigned && shut_core == 0) {
		static const uint32_t src_shared[2] = { MPSS_VMID_HLOS, MPSS_VMID_MSS_MSA };
		static const uint32_t dst_hlos[1] = { MPSS_VMID_HLOS };
		static const uint32_t perm_rw[1] = { MPSS_PERM_RW };
		rmtfs_unassign_rc = mpss_assign_mem_ex(stage_base, rmtfs_pa, MPSS_RMTFS_MEM_SIZE,
		    src_shared, 2U, dst_hlos, perm_rw, 1U, "rmtfs->hlos");
	}
	mpss_iomap_close(&ipcc_map);
	mpss_iomap_close(&tcsr_map);
	if (smem_va != 0 && crash_buf[0] == '\0') {
		mpss_read_crash_reason((const volatile uint8_t *)smem_va, smem_sz, crash_buf, sizeof(crash_buf));
	}
	mpss_iomap_close(&smem_map);

	bool gl_was_open = (ctx != NULL) && ctx->gl.open;
	uint32_t dms_mask = (ctx != NULL) ? ctx->qmi.dms_ok_mask : 0U;
	uint32_t uim_mask = (ctx != NULL) ? ctx->qmi.uim_ok_mask : 0U;
	const char *st;
	if (mode == 4U) {
		st = (dms_mask != 0U || uim_mask != 0U) ? "l3a_qmi_ok" :
		    (fatal ? "l3a_fatal" :
		    ((ctx != NULL && (ctx->qmi.rmtfs_rd_ops > 0U || ctx->qmi.pd_reqs > 0U)) ? "l3a_rmtfs_ok" :
		    (gl_was_open ? "l3a_qrtr_ok" : (ready_ms >= 0 ? "l3a_ready" : "l3a_fail"))));
	} else {
		st = (dms_mask != 0U || uim_mask != 0U) ? "l2b_qmi_ok" :
		    (gl_was_open ? "l2b_qrtr_ok" : (ready_ms >= 0 ? "l2b_ready" : (fatal ? "l2b_fatal" : "l2b_fail")));
	}

	lck_mtx_lock(&modem_l1_lock);
	l2_stats.mode = mode;
	strlcpy(l2_stats.state, st, sizeof(l2_stats.state));
	l2_stats.assign_rc[0] = assign_rc[0];
	l2_stats.assign_rc[1] = assign_rc[1];
	l2_stats.rmtfs_assign_rc = rmtfs_assign_rc;
	l2_stats.rmtfs_unassign_rc = rmtfs_unassign_rc;
	l2_stats.dtb_init_rc = dtb_init;
	l2_stats.dtb_setup_rc = dtb_setup;
	l2_stats.dtb_auth_rc = dtb_auth;
	l2_stats.modem_init_rc = mod_init;
	l2_stats.modem_setup_rc = mod_setup;
	l2_stats.modem_auth_rc = mod_auth;
	l2_stats.load_ms = load_ms;
	l2_stats.ready_ms = ready_ms;
	l2_stats.smp2p_fatal = fatal;
	l2_stats.glink_open = gl_was_open;
	if (ctx != NULL) {
		const struct mpss_qmi_sess *q = &ctx->qmi;
		l2_stats.qrtr_hellos = q->hellos;
		l2_stats.qrtr_svcs = q->svcs;
		l2_stats.qrtr_lookups = q->lookups;
		l2_stats.rmtfs_looked = q->rmtfs_looked;
		l2_stats.pdmapper_looked = q->pdmapper_looked;
		l2_stats.dhms_looked = q->dhms_looked;
		l2_stats.pd_reqs = q->pd_reqs;
		l2_stats.pd_hits = q->pd_hits;
		l2_stats.rmtfs_opens = q->rmtfs_opens;
		l2_stats.rmtfs_allocs = q->rmtfs_allocs;
		l2_stats.rmtfs_rd_ops = q->rmtfs_rd_ops;
		l2_stats.rmtfs_wr_ops = q->rmtfs_wr_ops;
		l2_stats.rmtfs_rd_bytes = q->rmtfs_rd_bytes;
		l2_stats.rmtfs_wr_bytes = q->rmtfs_wr_bytes;
		l2_stats.dms_found = q->dms_found;
		l2_stats.uim_found = q->uim_found;
		l2_stats.nas_found = q->nas_found;
		l2_stats.dms_ok_mask = q->dms_ok_mask;
		l2_stats.dms_op_mode = q->dms_op_mode;
		strlcpy(l2_stats.dms_mfr, q->dms_mfr, sizeof(l2_stats.dms_mfr));
		strlcpy(l2_stats.dms_model, q->dms_model, sizeof(l2_stats.dms_model));
		strlcpy(l2_stats.dms_rev, q->dms_rev, sizeof(l2_stats.dms_rev));
		l2_stats.uim_ok_mask = q->uim_ok_mask;
		strlcpy(l2_stats.uim_slots, q->uim_slots, sizeof(l2_stats.uim_slots));
		strlcpy(l2_stats.uim_cards, q->uim_cards, sizeof(l2_stats.uim_cards));
	}
	l2_stats.ssctl_acked = ssctl_acked;
	l2_stats.shutdown_retries = shut_retries;
	l2_stats.shutdown_core_rc = shut_core;
	l2_stats.shutdown_dtb_rc = shut_dtb;
	strlcpy(l2_stats.crash_reason, crash_buf, sizeof(l2_stats.crash_reason));
	lck_mtx_unlock(&modem_l1_lock);

	if (ctx != NULL) {
		kfree_data(ctx, sizeof(*ctx));
	}
	say("mpss-l2: === END %s CONTROLLED PROBE (state=%s, shut=%d/%d, ssctl=%u, retries=%u, heap retained=0 B, shared rails untouched) ===\n",
	    mode == 4U ? "L3a" : "L2-B", st, shut_core, shut_dtb,
	    ssctl_acked ? 1U : 0U, shut_retries);
}

/* ---- Background survey / probe thread ---- */

static void
mpss_l1_thread(__unused void *param, __unused wait_result_t w)
{
	uint32_t delay_s = MPSS_L1_DEFAULT_DELAY_S;
	uint32_t mode = mpss_probe_mode;
	const struct hakios_soc_facts *soc = hakios_soc_facts();
	const char *dev = hakios_soc_device();

	(void)PE_parse_boot_argn("mpss_probe_delay", &delay_s, sizeof(delay_s));
	if (delay_s > 600U) {
		delay_s = 600U;
	}
	lck_mtx_lock(&modem_l1_lock);
	strlcpy(l1_stats.state, "waiting", sizeof(l1_stats.state));
	l2_stats.mode = mode;
	strlcpy(l2_stats.state, "waiting", sizeof(l2_stats.state));
	lck_mtx_unlock(&modem_l1_lock);

	say("mpss-l1: scheduled MPSS probe mode=%u for %s in %u s (zero LUN5/EFS access%s)\n",
	    mode, dev != NULL ? dev : "sm8750", delay_s,
	    mode == 1U ? ", 100% zero hw writes" : "");
	if (delay_s > 0) {
		delay_for_interval(delay_s * 1000U, NSEC_PER_MSEC);
	}

	if (mode == 1U) {
		lck_mtx_lock(&modem_l1_lock);
		strlcpy(l1_stats.state, "running", sizeof(l1_stats.state));
		lck_mtx_unlock(&modem_l1_lock);

		say("mpss-l1: === START L1 READ-ONLY MPSS SURVEY (SM8750 %s) ===\n", dev != NULL ? dev : "nx789j");
		step1_check_memory_layout(soc);
		step2_scan_modem_firmware();
		step3_check_cmd_db(soc);
		step4_check_smem_smp2p(soc);
		step5_check_apps_smmu(soc);

		const char *final_state;
		lck_mtx_lock(&modem_l1_lock);
		final_state = (l1_stats.mem_conflicts == 0 && l1_stats.mdt_segs_fail == 0 && l1_stats.mdt_segs_ok > 0) ? "done" : "error";
		strlcpy(l1_stats.state, final_state, sizeof(l1_stats.state));
		strlcpy(l2_stats.state, "l1_only", sizeof(l2_stats.state));
		lck_mtx_unlock(&modem_l1_lock);

		say("mpss-l1: === END L1 READ-ONLY MPSS SURVEY (state=%s) ===\n", final_state);
	} else {
		lck_mtx_lock(&modem_l1_lock);
		strlcpy(l2_stats.state, "running", sizeof(l2_stats.state));
		lck_mtx_unlock(&modem_l1_lock);
		mpss_l2_run(soc, mode);
	}
	thread_terminate(current_thread());
}

void
hakios_nx789j_modem_init(void)
{
	uint32_t mode = 0;
	thread_t thread = THREAD_NULL;

	if (!PE_parse_boot_argn("mpss_probe", &mode, sizeof(mode)) || mode == 0) {
		return;
	}
	if (mode > 4U) {
		say("mpss-l1: refusing mpss_probe=%u (allowed: 1=L1 ro, 2=L2-A PAS preflight, 3=L2-B boot+QMI, 4=L3a pd-mapper+RAM-rmtfs+DMS/UIM)\n", mode);
		return;
	}
	if (!hakios_soc_is_sm8750()) {
		say("mpss-l1: skipping on non-SM8750 platform (%s)\n",
		    hakios_soc_device() != NULL ? hakios_soc_device() : "unknown");
		return;
	}
	mpss_probe_mode = mode;
	if (kernel_thread_start(mpss_l1_thread, NULL, &thread) != KERN_SUCCESS) {
		say("mpss-l1: failed to start MPSS probe thread\n");
		return;
	}
	thread_deallocate(thread);
}
