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

#ifndef HAKIOS_MODEM_M1_HOST_TEST

#include <kern/clock.h>
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <machine/machine_routines.h>
#include <pexpert/arm64/boot.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <vm/memory_types.h>

#include "hakios_soc.h"
#include "redwood_gps.h"

extern vm_offset_t ml_io_map_unmappable(vm_offset_t phys_addr, vm_size_t size, unsigned int flags);
extern void ml_io_unmap(vm_offset_t addr, vm_size_t sz);
extern kern_return_t thread_terminate(thread_t thread);
extern void loader_log_putc(char c);
extern lck_mtx_t redwood_smmu_lock;
extern lck_mtx_t redwood_smem_alloc_lock;
extern volatile int hakios_mpss_state;
extern bool hakios_dada_panel_is_off(void) __attribute__((weak));

/* Shared thread-safe RPMh, AOP & ADSP QRTR helpers exported by bsd/dev/redwood_adsp.c */
extern bool hakios_rpmh_regulator(const char *name, uint32_t mv, bool enable, uint32_t mode);
extern bool hakios_rpmh_write(const char *name, uint32_t value);
extern bool hakios_rpmh_level(const char *name, uint32_t level);
extern bool hakios_aop_send(const char *text);
extern bool redwood_adsp_qrtr_find(uint32_t service, uint32_t *node_out, uint32_t *port_out);
extern int  redwood_adsp_qrtr_send(uint32_t from_port, uint32_t to_node, uint32_t to_port,
    const void *data, uint32_t length);
extern int  redwood_adsp_qrtr_del_client(uint32_t local_port);

/* Streaming read-only FAT16 API from bsd/dev/redwood_image.c */
extern int redwood_modem_fat_info(char *part_out, size_t part_cap, uint32_t *bps_out, uint32_t *csz_out, uint32_t *entries_out);
extern int redwood_modem_fat_iter(int (*cb)(const char *name, uint32_t size, bool is_dir, void *ctx), void *ctx);
extern int redwood_modem_fat_open(const char *name, void **handle_out, uint64_t *size_out);
extern int redwood_modem_fat_read(void *handle, uint64_t offset, void *buf, size_t len, size_t *got_out);
extern void redwood_modem_fat_close(void *handle);

void hakios_nx789j_modem_init(void);
void hakios_nx789j_modem_quiesce(void);

#include <sys/hakios_rpmh.h>
#include <sys/hakios_nx789j_tftp.h>
#include <sys/hakios_bb_bridge.h>
#include <sys/hakios_ipa_v55.h>

typedef void (*hakios_bb_pdp_cb_fn)(void *ctx, uint8_t mux_id, uint8_t ip_ver, bool up, uint32_t mtu);
extern void hakios_bb_qmux_set_default_pdp_cb(hakios_bb_pdp_cb_fn cb, void *ctx);

#if defined(__has_include) && __has_include(<sys/hakios_bb_efs.h>)
#include <sys/hakios_bb_efs.h>
#else
/* Contract matching bsd/sys/hakios_bb_efs.h (M0 EFS hardware safety gate) */
enum hakios_efs_part {
	HAKIOS_EFS_FS1,
	HAKIOS_EFS_FS2,
	HAKIOS_EFS_FSG,
	HAKIOS_EFS_FSC,
	HAKIOS_EFS_COUNT
};
#define HAKIOS_EFS_MAX_IOVEC    255U
struct hakios_efs_const_iovec {
	uint64_t    off;
	const void *buf;
	size_t      len;
};
extern int      hakios_bb_efs_load(void);
extern bool     hakios_bb_efs_ready(void);
extern uint64_t hakios_bb_efs_size(enum hakios_efs_part p);
extern int      hakios_bb_efs_read(enum hakios_efs_part p, uint64_t off, void *buf, size_t len);
extern int      hakios_bb_efs_write(enum hakios_efs_part p, uint64_t off, const void *buf, size_t len);
extern int      hakios_bb_efs_write_iovec(enum hakios_efs_part p,
    const struct hakios_efs_const_iovec *iov, size_t niov);
extern int      hakios_bb_efs_verify(void);
extern int      hakios_bb_efs_reset_shadow(uint32_t part_mask);
extern void     hakios_bb_efs_set_fsg_readonly(bool ro);
#endif

static volatile uint32_t mpss_m1_stop_req;
static int32_t mpss_m1_verify_efs(const char *when);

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
static LCK_MTX_DECLARE(m1_gps_tx_lock, &modem_l1_lck_grp);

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
#define MPSS_PAS_IPA                15U
#define MPSS_PAS_DTB                0x26U
#define MPSS_PAS_ACTIVE_CORE        (1U << 0)
#define MPSS_PAS_ACTIVE_DTB         (1U << 1)
#define MPSS_PAS_ACTIVE_IPA         (1U << 2)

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
#define MPSS_STAGE_IPA_MDT_OFF      0xC000ULL
#define MPSS_STAGE_SPAN             0x10000ULL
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
#define QRTR_LOCAL_PORT_IPA         0x4016U
#define QRTR_LOCAL_PORT_ADSP_SSCTL  0x4100U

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
#define QMI_IPA_AP_INST_WORD        0x00000101U /* version=1, instance=1 (AP IPA QMI server, svc=49) */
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
#define QMI_SSCTL_SUBSYS_EVENT_REQ  0x0023U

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
	char     crash_reason[256];
};

static struct mpss_l2_summary l2_stats = {
	.state = "idle",
	.ready_ms = -1,
	.dms_op_mode = -1,
};

static int
sysctl_nx789j_mpss_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char buf[1024];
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
scm_raw_ex(uint64_t func, uint64_t arginfo, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t x5_val, bool atomic, uint64_t *ans_out)
{
	struct hakios_scm_res res = { ~0ULL, 0ULL, 0ULL };
	int32_t rc = hakios_scm_call_ex(func | SCM_64 | SCM_SIP, arginfo, a0, a1, a2, x5_val, atomic, &res);

	if (ans_out != NULL) {
		*ans_out = res.a1;
	}
	return rc;
}

static int32_t
scm_raw(uint64_t func, uint64_t arginfo, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t x5_val, uint64_t *ans_out)
{
	return scm_raw_ex(func, arginfo, a0, a1, a2, x5_val, false, ans_out);
}

/* Lockless, sleep-free quiesce entry point for loader_return.c panic/reboot path.
 * Strict no-op when mpss_probe=0/1 or after normal L2 shutdown. */
void
hakios_nx789j_modem_quiesce(void)
{
	uint32_t active = __atomic_exchange_n(&mpss_pas_active_mask, 0U, __ATOMIC_ACQ_REL);
	uint64_t ans = 0;

	redwood_gps_quiesce();

	if (active == 0U) {
		return;
	}
	if ((active & MPSS_PAS_ACTIVE_CORE) != 0U) {
		(void)scm_raw_ex(SCM_PAS_SHUTDOWN, SCM_ONE_VALUE, MPSS_PAS_CORE, 0, 0, 0, true, &ans);
	}
	if ((active & MPSS_PAS_ACTIVE_DTB) != 0U) {
		(void)scm_raw_ex(SCM_PAS_SHUTDOWN, SCM_ONE_VALUE, MPSS_PAS_DTB, 0, 0, 0, true, &ans);
	}
	if ((active & MPSS_PAS_ACTIVE_IPA) != 0U) {
		(void)scm_raw_ex(SCM_PAS_SHUTDOWN, SCM_ONE_VALUE, MPSS_PAS_IPA, 0, 0, 0, true, &ans);
	}
	if (mpss_probe_mode >= 5U) {
		/* Strictly lockless/UFS-free here: loader_return() calls us after redwood_ufs_quiesce(). */
		__atomic_store_n(&mpss_m1_stop_req, 1U, __ATOMIC_RELEASE);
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
	if (eff != 0) {
		say("mpss-l2:   assign_mem[%s] 0x%llx (+0x%llx): rc=%d ans=0x%llx\n",
		    label, (unsigned long long)phys_addr, (unsigned long long)size, rc, (unsigned long long)ans);
	}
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

/*
 * Stock SM8750 qcom_q6v5_pas.ko (qcom,sun-modem-pas: decrypt_shutdown=1,
 * region_assign_idx=3, count=2, exclusive vmid=0xF MSS_MSA):
 * DSM1 (0x84A00000, 73 MiB) and DSM2 (0x89300000, 10.5 MiB) MUST be assigned
 * HLOS->MSS_MSA on EVERY boot (boot #0 and boot #1+) and unassigned
 * MSS_MSA->HLOS on EVERY stop after PAS_SHUTDOWN(4/0x26) + AOP load_state=off.
 */
static __attribute__((noinline)) bool
mpss_dsm_assign_to_mss(uint64_t stage_base)
{
	static const uint32_t src[1] = { MPSS_VMID_HLOS };
	static const uint32_t dst[1] = { MPSS_VMID_MSS_MSA };
	static const uint32_t perm[1] = { MPSS_PERM_RW };
	int32_t rc1 = mpss_assign_mem_ex(stage_base, MPSS_DSM1_BASE, MPSS_DSM1_SIZE,
	    src, 1U, dst, perm, 1U, "dsm1->mss");
	if (rc1 != 0) {
		return false;
	}
	int32_t rc2 = mpss_assign_mem_ex(stage_base, MPSS_DSM2_BASE, MPSS_DSM2_SIZE,
	    src, 1U, dst, perm, 1U, "dsm2->mss");
	if (rc2 != 0) {
		static const uint32_t rb_src[1] = { MPSS_VMID_MSS_MSA };
		static const uint32_t rb_dst[1] = { MPSS_VMID_HLOS };
		(void)mpss_assign_mem_ex(stage_base, MPSS_DSM1_BASE, MPSS_DSM1_SIZE,
		    rb_src, 1U, rb_dst, perm, 1U, "dsm1-rb->hlos");
		return false;
	}
	return true;
}

static __attribute__((noinline)) bool
mpss_dsm_unassign_to_hlos(uint64_t stage_base, bool zero_mem)
{
	static const uint32_t src[1] = { MPSS_VMID_MSS_MSA };
	static const uint32_t dst[1] = { MPSS_VMID_HLOS };
	static const uint32_t perm[1] = { MPSS_PERM_RW };
	static const struct {
		const char *label;
		uint64_t base;
		uint64_t size;
	} k_dsm[2] = {
		{ "dsm1->hlos", MPSS_DSM1_BASE, MPSS_DSM1_SIZE },
		{ "dsm2->hlos", MPSS_DSM2_BASE, MPSS_DSM2_SIZE },
	};
	int32_t rcs[2] = { -1, -1 };
	uint32_t zeroed = 0U;

	for (uint32_t i = 0U; i < 2U; i++) {
		rcs[i] = mpss_assign_mem_ex(stage_base, k_dsm[i].base, k_dsm[i].size,
		    src, 1U, dst, perm, 1U, k_dsm[i].label);
		if (rcs[i] == 0 && zero_mem) {
			struct mpss_iomap map;
			if (mpss_iomap_open(&map, k_dsm[i].base, (vm_size_t)k_dsm[i].size, VM_WIMG_WCOMB)) {
				io_zero_wcomb(map.va, (size_t)k_dsm[i].size);
				dsb_sy();
				mpss_iomap_close(&map);
				zeroed++;
			}
		}
	}
	say("mpss-m1:   DSM1/DSM2 unassign->hlos rc=%d/%d zeroed=%u/2\n", rcs[0], rcs[1], zeroed);
	return (rcs[0] == 0 && rcs[1] == 0);
}

/* ---- L2 256 KiB streaming PAS loader (modem_dtb PAS 0x26 & modem PAS 4) ---- */

static bool
mpss_pas_load_stream_ex(const char *base_name, uint32_t pas_id, uint32_t active_bit,
    uint64_t region_base, uint64_t region_size, uint64_t hdr_phys, uint8_t *bounce,
    bool do_auth, int32_t *init_rc_out, int32_t *setup_rc_out, int32_t *auth_rc_out,
    uint64_t *setup_sz_out)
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

	/* Zero the full carveout while 100% HLOS-owned (before PAS_MEM_SETUP) so no trailing SSR pages survive */
	if (!mpss_iomap_open(&mem_map, region_base, (vm_size_t)region_size, VM_WIMG_WCOMB)) {
		say("mpss-l2:   %s: failed to map carveout 0x%llx (+0x%llx) for pre-zero\n",
		    base_name, (unsigned long long)region_base, (unsigned long long)region_size);
		kfree_data(mdt, (vm_size_t)fsize);
		return false;
	}
	io_zero_wcomb(mem_map.va, (size_t)region_size);
	dsb_sy();
	mpss_iomap_close(&mem_map);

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
	if (rc != 0 || ans != 0) {
		say("mpss-l2:   %s (PAS 0x%x): PAS_INIT_IMAGE(hdr=0x%llx) rc=%d ans=0x%llx\n",
		    base_name, pas_id, (unsigned long long)hdr_phys, rc, (unsigned long long)ans);
		kfree_data(mdt, (vm_size_t)fsize);
		return false;
	}
	__atomic_or_fetch(&mpss_pas_active_mask, active_bit, __ATOMIC_RELEASE);

	/* Invoke PAS_MEM_SETUP for the verified no-map carveout */
	ans = ~0ULL;
	rc = scm_raw(SCM_PAS_MEM_SETUP, SCM_THREE_VALUES, pas_id, region_base, setup, 0, &ans);
	*setup_rc_out = (rc == 0 && ans == 0) ? 0 : (rc != 0 ? rc : (int32_t)ans);
	if (rc != 0 || ans != 0) {
		say("mpss-l2:   %s (PAS 0x%x): PAS_MEM_SETUP(0x%llx, 0x%llx) rc=%d ans=0x%llx\n",
		    base_name, pas_id, (unsigned long long)region_base, (unsigned long long)setup,
		    rc, (unsigned long long)ans);
		kfree_data(mdt, (vm_size_t)fsize);
		return false;
	}

	/* Map carveout WCOMB and stream all PT_LOAD .bNN segments in 256 KiB chunks (full carveout already zeroed) */
	if (!mpss_iomap_open(&mem_map, region_base, (vm_size_t)region_size, VM_WIMG_WCOMB)) {
		say("mpss-l2:   %s: failed to map carveout 0x%llx (+0x%llx)\n",
		    base_name, (unsigned long long)region_base, (unsigned long long)region_size);
		kfree_data(mdt, (vm_size_t)fsize);
		return false;
	}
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
	(void)segs_written;
	(void)bytes_written;
	if (setup_sz_out != NULL) {
		*setup_sz_out = setup;
	}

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

static bool
mpss_pas_load_stream(const char *base_name, uint32_t pas_id, uint32_t active_bit,
    uint64_t region_base, uint64_t region_size, uint64_t hdr_phys, uint8_t *bounce,
    bool do_auth, int32_t *init_rc_out, int32_t *setup_rc_out, int32_t *auth_rc_out)
{
	return mpss_pas_load_stream_ex(base_name, pas_id, active_bit, region_base, region_size,
	    hdr_phys, bounce, do_auth, init_rc_out, setup_rc_out, auth_rc_out, NULL);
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
	if ((__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & active_bit) == 0U) {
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
		if (eff == 0) {
			__atomic_fetch_and(&mpss_pas_active_mask, ~active_bit, __ATOMIC_RELEASE);
		}
		say("mpss-l2:   %s (PAS 0x%x): PAS_SHUTDOWN final rc=%d ans=0x%llx (first=%d, retries=%u, %llu ms%s)\n",
		    label, pas_id, rc, (unsigned long long)ans, first_eff, retries,
		    (unsigned long long)(now_ms() - t0),
		    eff == 0 ? "" : ", active_bit HELD to protect carveout/DSM");
		return eff;
	}
	if (eff == 0) {
		__atomic_fetch_and(&mpss_pas_active_mask, ~active_bit, __ATOMIC_RELEASE);
	}
	say("mpss-l2:   %s (PAS 0x%x): PAS_SHUTDOWN rc=%d ans=0x%llx%s\n",
	    label, pas_id, rc, (unsigned long long)ans,
	    eff == 0 ? "" : " (FAILED: active_bit HELD)");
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
mpss_smp2p_setup_out_ex(volatile uint8_t *smem_va, uint32_t smem_sz, vm_offset_t tcsr_va,
    vm_offset_t ipcc_va, bool with_ipa)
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
	if (with_ipa) {
		uint32_t ipa_name[4] = { 0 };
		strlcpy((char *)ipa_name, "ipa", sizeof(ipa_name));
		for (uint32_t w = 0; w < 4U; w++) {
			smem_wr32(smem_va, smem_sz, off + SMP2P_OFF_NAME(1) + 4U * w, ipa_name[w]);
		}
	}
	smem_wr32(smem_va, smem_sz, off + SMP2P_OFF_COUNTS, 16U | ((with_ipa ? 2U : 1U) << 16));
	smem_wr32(smem_va, smem_sz, off + SMP2P_OFF_VERSION, SMP2P_FEAT_RESTART_ACKS << 8);
	dsb_sy();
	smem_wr32(smem_va, smem_sz, off + SMP2P_OFF_VERSION, (SMP2P_FEAT_RESTART_ACKS << 8) | SMP2P_VER_1);
	dsb_sy();

	/* Enable MPSS (client 2) SMP2P & GLINK doorbells and send initial SMP2P ring */
	wr32(ipcc_va + IPCC_REG_ENABLE, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_SMP2P);
	wr32(ipcc_va + IPCC_REG_ENABLE, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_GLINK);
	wr32(ipcc_va + IPCC_REG_SEND, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_SMP2P);
	return off;
}

static uint32_t
mpss_smp2p_setup_out(volatile uint8_t *smem_va, uint32_t smem_sz, vm_offset_t tcsr_va, vm_offset_t ipcc_va)
{
	return mpss_smp2p_setup_out_ex(smem_va, smem_sz, tcsr_va, ipcc_va, false);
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
		uint64_t in_use_ms;
	} their_intents[64];
	struct {
		uint32_t size, fill;
		uint64_t frag_start_ms;
		uint8_t *data;
	} our_intents[20];
	uint32_t our_intent_cnt;
	struct mpss_gl_pkt *rx_head, *rx_tail;
	uint32_t rx_qlen;
	uint32_t rx_qdrop_cnt;
	uint32_t partial_reap_cnt;
	uint32_t ch_reconnects;
	uint32_t smem_corrupt_cnt;
	uint32_t tx_cnt, rx_cnt;
	uint64_t last_intent_req_ms;
	uint32_t last_intent_req_sz;
	uint32_t intent_req_streak;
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

	dsb_sy();
	if (g->rx_sz == 0U || head >= g->rx_sz || tail >= g->rx_sz) {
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

	/* Ensure all FIFO payload loads complete before publishing updated THEIR_TAIL to MPSS */
	dsb_sy();
	smem_wr32(g->smem, g->smem_sz, g->desc + GLINK_OFF_THEIR_TAIL, (tail + len) % g->rx_sz);
	dsb_sy();
}

static uint32_t
gl_tx_room(const struct mpss_gl_ctx *g)
{
	uint32_t head = smem_rd32(g->smem, g->smem_sz, g->desc + GLINK_OFF_OUR_HEAD);
	uint32_t tail = smem_rd32(g->smem, g->smem_sz, g->desc + GLINK_OFF_OUR_TAIL);
	uint32_t room;

	dsb_sy();
	if (g->tx_sz == 0U || head >= g->tx_sz || tail >= g->tx_sz) {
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

#define MPSS_GL_RX_QLEN_MAX         128U

static void
gl_reset_channel_buffers(struct mpss_gl_ctx *g)
{
	for (uint32_t i = 0; i < g->our_intent_cnt; i++) {
		if (g->our_intents[i].data != NULL) {
			kfree_data(g->our_intents[i].data, g->our_intents[i].size);
			g->our_intents[i].data = NULL;
		}
		g->our_intents[i].size = 0U;
		g->our_intents[i].fill = 0U;
		g->our_intents[i].frag_start_ms = 0ULL;
	}
	g->our_intent_cnt = 0U;
	memset(g->their_intents, 0, sizeof(g->their_intents));
	while (g->rx_head != NULL) {
		struct mpss_gl_pkt *p = g->rx_head;
		g->rx_head = p->next;
		kfree_data(p, sizeof(*p) + p->len);
	}
	g->rx_tail = NULL;
	g->rx_qlen = 0U;
	g->req_answered = false;
	g->req_granted = false;
	g->last_intent_req_ms = 0ULL;
	g->last_intent_req_sz = 0U;
	g->intent_req_streak = 0U;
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
	g->our_intents[idx].frag_start_ms = 0ULL;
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
		uint32_t rx_head = smem_rd32(g->smem, g->smem_sz, g->desc + GLINK_OFF_THEIR_HEAD);
		uint32_t rx_tail = smem_rd32(g->smem, g->smem_sz, g->desc + GLINK_OFF_THEIR_TAIL);
		uint32_t tx_head = smem_rd32(g->smem, g->smem_sz, g->desc + GLINK_OFF_OUR_HEAD);
		uint32_t tx_tail = smem_rd32(g->smem, g->smem_sz, g->desc + GLINK_OFF_OUR_TAIL);
		if (g->rx_sz == 0U || g->tx_sz == 0U ||
		    rx_head >= g->rx_sz || rx_tail >= g->rx_sz ||
		    tx_head >= g->tx_sz || tx_tail >= g->tx_sz) {
			g->smem_corrupt_cnt++;
			say("mpss-l2:   glink: SMEM FIFO ptr corrupt (rx=%u/%u/%u tx=%u/%u/%u) -> broken\n",
			    rx_head, rx_tail, g->rx_sz, tx_head, tx_tail, g->tx_sz);
			g->broken = true;
			return;
		}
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
							g->their_intents[n].in_use_ms = 0ULL;
							g->their_intents[n].size = words[0];
							g->their_intents[n].id = words[1];
							break;
						}
					}
				}
				g->intent_req_streak = 0U;
			}
			gl_rx_advance(g, length);
			break;
		case GL_CMD_DONE:
		case GL_CMD_DONE_REUSE:
			if (m.p1 == g->their_cid) {
				for (unsigned n = 0; n < 64U; n++) {
					if (g->their_intents[n].there && g->their_intents[n].id == m.p2) {
						g->their_intents[n].in_use = false;
						g->their_intents[n].in_use_ms = 0ULL;
						g->their_intents[n].there = (m.cmd == GL_CMD_DONE_REUSE);
					}
				}
				g->intent_req_streak = 0U;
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
			    g->our_intents[iid].data == NULL) {
				gl_rx_advance(g, length);
				break;
			}
			if (words[0] > g->our_intents[iid].size - g->our_intents[iid].fill) {
				/* Discard overflowed/desynced fragment & recycle intent so remote never leaks it */
				gl_rx_advance(g, length);
				g->our_intents[iid].fill = 0U;
				g->our_intents[iid].frag_start_ms = 0ULL;
				g->partial_reap_cnt++;
				gl_say(g, GL_CMD_DONE_REUSE, (uint16_t)g->our_cid, m.p2, NULL, 0);
				break;
			}
			if (g->our_intents[iid].fill == 0U && words[1] != 0U) {
				g->our_intents[iid].frag_start_ms = now_ms();
			}
			gl_rx_peek(g, g->our_intents[iid].data + g->our_intents[iid].fill, 16U, words[0]);
			g->our_intents[iid].fill += words[0];
			gl_rx_advance(g, length);
			if (words[1] == 0U) {
				if (g->rx_qlen < MPSS_GL_RX_QLEN_MAX) {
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
						g->rx_qlen++;
					} else {
						g->rx_qdrop_cnt++;
					}
				} else {
					g->rx_qdrop_cnt++;
				}
				g->our_intents[iid].fill = 0U;
				g->our_intents[iid].frag_start_ms = 0ULL;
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
				/* Upstream Linux qcom_glink_native.c: cleanly reclaim channel intents & RX queue on CLOSE */
				gl_reset_channel_buffers(g);
				g->open = false;
				g->asked = false;
				g->acked = false;
				g->their_cid = 0;
				g->ch_reconnects++;
				say("mpss-l2:   glink: peer CLOSE cid=%u -> reclaimed intents/rxq (reconn=%u)\n",
				    m.p1, g->ch_reconnects);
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
			say("mpss-l2:   glink: IPCRTR open (ours=%u theirs=%u reconn=%u)\n",
			    g->our_cid, g->their_cid, g->ch_reconnects);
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
			g->their_intents[best].in_use_ms = now_ms();
			hdr.m.p2 = g->their_intents[best].id;
			if (!gl_tx_put(g, &hdr, sizeof(hdr), data, len)) {
				g->their_intents[best].in_use = false;
				g->their_intents[best].in_use_ms = 0ULL;
				return EAGAIN;
			}
			g->intent_req_streak = 0U;
			return 0;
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
	g->open = false;
	gl_reset_channel_buffers(g);
}

static inline struct mpss_gl_pkt *
gl_rx_pop(struct mpss_gl_ctx *g)
{
	struct mpss_gl_pkt *pkt = g->rx_head;

	if (pkt == NULL) {
		return NULL;
	}
	g->rx_head = pkt->next;
	if (g->rx_head == NULL) {
		g->rx_tail = NULL;
	}
	if (g->rx_qlen > 0U) {
		g->rx_qlen--;
	}
	return pkt;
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
	if (msg_id == QMI_UIM_GET_SLOTS_STATUS) {
		if (!qmi_find_tlv(tlvs, tlv_len, 0x10U, &v, &vl) || vl < 1U) {
			return;
		}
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
	} else if (msg_id == QMI_UIM_GET_CARD_STATUS) {
		/* Support both Extended Card Status TLV 0x13 (SM8750/23G90) and Legacy TLV 0x10 */
		bool ext = false;
		uint32_t off = 0U;
		uint8_t ncards = 0U;
		if (qmi_find_tlv(tlvs, tlv_len, 0x13U, &v, &vl) && vl >= 3U) {
			uint8_t ngw = v[0];
			off = 1U + 2U * (uint32_t)ngw;
			if (ngw <= 5U && off < vl) {
				uint8_t n1x = v[off++];
				off += 2U * (uint32_t)n1x;
				if (n1x <= 5U && off < vl) {
					ncards = v[off++];
					ext = true;
				}
			}
		}
		if (!ext) {
			if (!qmi_find_tlv(tlvs, tlv_len, 0x10U, &v, &vl) || vl < 9U) {
				return;
			}
			ncards = v[8];
			off = 9U;
		}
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
		say("mpss-l2:   QMI UIM CARDS(%u%s): %s\n", ncards, ext ? ",ext" : "",
		    q->uim_cards[0] ? q->uim_cards : "empty");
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
	static char crash_buf[256];
	crash_buf[0] = '\0';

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
			for (struct mpss_gl_pkt *pkt = gl_rx_pop(glp); pkt != NULL; pkt = gl_rx_pop(glp)) {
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
				for (struct mpss_gl_pkt *pkt = gl_rx_pop(glp); pkt != NULL; pkt = gl_rx_pop(glp)) {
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
		redwood_gps_unbind_transport();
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

#endif /* !HAKIOS_MODEM_M1_HOST_TEST */

/* ==========================================================================================
 * M1 RESIDENT MODE (mpss_probe=5): PURE-LOGIC QMI SERVICES (KERNEL + HOST ASan/UBSan TEST)
 *
 * Services implemented here (clean-room, zero LUN 5 writes, zero IMEI/ICCID plaintext logs):
 *   1. DHMS / memshare  (QRTR svc 52, v1 inst 1, wire 0x00000101):
 *        MEM_ALLOC_GENERIC (0x22) / FREE_GENERIC (0x23) / QUERY_SIZE (0x24),
 *        bounded <4 GiB lowdma arena + stock NX789J DTS client table + TZ hyp_assign.
 *   2. RMTFS (QRTR svc 14, v1 inst 0, wire 0x00000001) M1 EFS-shadow adapter:
 *        routes /boot/modem_{fs1,fs2,fsg,fsc} through hakios_bb_efs_{ready,size,read,write}
 *        (RAM shadow only, zero LUN 5 writes), falling back to ephemeral zero RAM if not ready.
 *   3. SSREQ (QRTR svc 53, v1 inst 16, wire 0x00001001):
 *        minimal non-blocking handler; 0x20/0x21 -> NOT_SERVED (no phone reboot);
 *        0x22 (PERIPHERAL_RESTART) -> SERVED + triggers bounded SSR.
 *   4. SERVREG_NOTIF client (QRTR svc 66, v1 inst 180):
 *        registers listener for "msm/modem/root_pd" (0x20) and ACKs STATE_UPDATED_IND (0x22->0x23).
 *   5. DMS read-only OP_MODE decoder (0x002D):
 *        decodes op_mode + optional offline_reason / hw_restricted; NEVER sends SET_OPERATING_MODE.
 * ========================================================================================== */

#ifdef HAKIOS_MODEM_M1_HOST_TEST
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef PAGE_SIZE
#define PAGE_SIZE                   16384U
#endif
#ifndef PAGE_MASK
#define PAGE_MASK                   (PAGE_SIZE - 1U)
#endif

#define MPSS_LOWDMA_STAGE_OFF       0x200000ULL
#define MPSS_STAGE_SPAN             0xC000ULL
#define MPSS_RMTFS_MEM_SIZE         0x400000ULL
#define MPSS_RMTFS_TOP_GUARD        0x10000ULL
#define MPSS_RMTFS_SECTOR_SIZE      512U
#define MPSS_RMTFS_MAX_SECTORS      (MPSS_RMTFS_MEM_SIZE / MPSS_RMTFS_SECTOR_SIZE)
#define MPSS_RMTFS_MAX_VFILES       8U
#define MPSS_RMTFS_MAX_SHADOW_FILES 2U

#define QMI_FLAG_REQ                0x00U
#define QMI_FLAG_RESP               0x02U
#define QMI_FLAG_IND                0x04U

#define QMI_SVC_RMTFS               14U
#define QMI_SVC_DHMS                52U
#define QMI_SVC_SERVREG             66U

#define QMI_RMTFS_OPEN              0x0001U
#define QMI_RMTFS_CLOSE             0x0002U
#define QMI_RMTFS_RW_IOVEC          0x0003U
#define QMI_RMTFS_ALLOC_BUFF        0x0004U
#define QMI_RMTFS_GET_DEV_ERROR     0x0005U

#define QRTR_LOCAL_PORT_RMTFS       0x4011U

#if defined(__has_include) && __has_include(<sys/hakios_bb_efs.h>)
#include <sys/hakios_bb_efs.h>
#else
enum hakios_efs_part {
	HAKIOS_EFS_FS1,
	HAKIOS_EFS_FS2,
	HAKIOS_EFS_FSG,
	HAKIOS_EFS_FSC,
	HAKIOS_EFS_COUNT
};
#define HAKIOS_EFS_MAX_IOVEC    255U
struct hakios_efs_const_iovec {
	uint64_t    off;
	const void *buf;
	size_t      len;
};
extern int      hakios_bb_efs_load(void);
extern bool     hakios_bb_efs_ready(void);
extern uint64_t hakios_bb_efs_size(enum hakios_efs_part p);
extern int      hakios_bb_efs_read(enum hakios_efs_part p, uint64_t off, void *buf, size_t len);
extern int      hakios_bb_efs_write(enum hakios_efs_part p, uint64_t off, const void *buf, size_t len);
extern int      hakios_bb_efs_write_iovec(enum hakios_efs_part p,
    const struct hakios_efs_const_iovec *iov, size_t niov);
extern int      hakios_bb_efs_verify(void);
extern int      hakios_bb_efs_reset_shadow(uint32_t part_mask);
extern void     hakios_bb_efs_set_fsg_readonly(bool ro);
#endif
#endif /* HAKIOS_MODEM_M1_HOST_TEST */

/* M1 QRTR service IDs, wire instance words, local ports & QMI message IDs */
#define QMI_SVC_SSREQ               53U
#define QMI_SVC_TFTP                4096U

#define QMI_DHMS_INST_WORD          0x00000101U /* v1, inst=1 (memshare) */
#define QMI_SSREQ_INST_WORD         0x00001001U /* v1, inst=16 (SSREQ) */
#define QMI_SERVREG_MPSS_INST       180U        /* v1.180 (MPSS servreg_notif) */

#define QRTR_LOCAL_PORT_DHMS        0x4012U
#define QRTR_LOCAL_PORT_SSREQ       0x4013U
#define QRTR_LOCAL_PORT_SERVREG     0x4014U
#define QRTR_LOCAL_PORT_TFTP_BASE   0x4020U     /* 16 ports: 0x4020..0x402F (raw inst 1..16) */
#define QRTR_LOCAL_PORT_TFTP_COUNT  16U

#define QMI_DHMS_ALLOC_GENERIC      0x0022U
#define QMI_DHMS_FREE_GENERIC       0x0023U
#define QMI_DHMS_QUERY_SIZE         0x0024U

#define QMI_SSREQ_SYSTEM_SHUTDOWN   0x0020U
#define QMI_SSREQ_SYSTEM_RESTART    0x0021U
#define QMI_SSREQ_PERIPHERAL_RESTART 0x0022U
#define QMI_SSREQ_STATUS_SERVED     0U
#define QMI_SSREQ_STATUS_NOT_SERVED 1U

#define QMI_SERVREG_REGISTER_REQ    0x0020U
#define QMI_SERVREG_STATE_IND       0x0022U
#define QMI_SERVREG_SET_ACK_REQ     0x0023U
#define QMI_SERVREG_STATE_DOWN      0x0FFFFFFFU
#define QMI_SERVREG_STATE_UP        0x1FFFFFFFU
#define QMI_SERVREG_STATE_UNINIT    0x7FFFFFFFU

#define MPSS_M1_DHMS_MAX_SLABS      12U
#define MPSS_M1_DHMS_MAX_ARENA      (28ULL << 20)
#define MPSS_M1_DHMS_MAX_ALIGN      (4U << 20)
#define MPSS_M1_RMTFS_BOUNCE_SZ     (64U << 10)
#define MPSS_M1_DEFAULT_KEEP        1U
#define MPSS_M1_DEFAULT_TIMEOUT_S   60U
#define MPSS_M1_MIN_TIMEOUT_S       5U
#define MPSS_M1_MAX_TIMEOUT_S       3600U
#define MPSS_M1_DEFAULT_SSR_MAX     3U
#define MPSS_M1_DEFAULT_DMS_POLL_S  5U
#define NX_TCSR_LOCK_OWNER_MPSS     2U          /* SMEM_HOST_MPSS (1) + 1 */

static inline uint32_t
m1_min_u32(uint32_t a, uint32_t b)
{
	return a < b ? a : b;
}

static inline uint64_t
m1_min_u64(uint64_t a, uint64_t b)
{
	return a < b ? a : b;
}

static void *
m1_alloc_zero(size_t sz)
{
	if (sz == 0U) {
		return NULL;
	}
#ifdef HAKIOS_MODEM_M1_HOST_TEST
	return calloc(1U, sz);
#else
	return kalloc_data((vm_size_t)sz, Z_WAITOK | Z_ZERO);
#endif
}

static void
m1_free(void *ptr, size_t sz)
{
	if (ptr == NULL) {
		return;
	}
#ifdef HAKIOS_MODEM_M1_HOST_TEST
	(void)sz;
	free(ptr);
#else
	kfree_data(ptr, (vm_size_t)sz);
#endif
}

static void
m1_strlcpy(char *dst, const char *src, size_t cap)
{
	if (dst == NULL || cap == 0U) {
		return;
	}
	if (src == NULL) {
		dst[0] = '\0';
		return;
	}
#ifdef HAKIOS_MODEM_M1_HOST_TEST
	size_t n = strlen(src);
	if (n >= cap) {
		n = cap - 1U;
	}
	memcpy(dst, src, n);
	dst[n] = '\0';
#else
	strlcpy(dst, src, cap);
#endif
}

static void
m1_sanitize_str(char *dst, size_t cap, const uint8_t *src, size_t len)
{
	if (dst == NULL || cap == 0U) {
		return;
	}
	size_t n = len < (cap - 1U) ? len : (cap - 1U);
	for (size_t i = 0; i < n; i++) {
		uint8_t c = src[i];
		dst[i] = (c >= 0x20U && c < 0x7FU && c != ' ') ? (char)c : ((c == ' ') ? '_' : '.');
	}
	dst[n] = '\0';
}

static bool
m1_tlv_find(const uint8_t *tlvs, uint32_t tlv_len, uint8_t want, const uint8_t **val_out, uint16_t *len_out)
{
	uint32_t off = 0U;

	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = (uint16_t)tlvs[off + 1U] | ((uint16_t)tlvs[off + 2U] << 8);
		if (off + 3U + (uint32_t)l > tlv_len) {
			break;
		}
		if (t == want) {
			*val_out = tlvs + off + 3U;
			*len_out = l;
			return true;
		}
		off += 3U + (uint32_t)l;
	}
	return false;
}

static bool
m1_tlv_put(uint8_t *buf, uint32_t cap, uint32_t *pos, uint8_t type, const void *val, uint16_t len)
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

static bool
m1_tlv_put_result(uint8_t *buf, uint32_t cap, uint32_t *pos, uint16_t result, uint16_t error)
{
	uint8_t v[4] = {
		(uint8_t)(result & 0xFFU), (uint8_t)(result >> 8),
		(uint8_t)(error & 0xFFU),  (uint8_t)(error >> 8),
	};
	return m1_tlv_put(buf, cap, pos, 0x02U, v, sizeof(v));
}

static bool
m1_tlv_put_u32(uint8_t *buf, uint32_t cap, uint32_t *pos, uint8_t type, uint32_t val)
{
	uint8_t v[4] = {
		(uint8_t)(val & 0xFFU),
		(uint8_t)((val >> 8) & 0xFFU),
		(uint8_t)((val >> 16) & 0xFFU),
		(uint8_t)(val >> 24),
	};
	return m1_tlv_put(buf, cap, pos, type, v, sizeof(v));
}

typedef int (*mpss_m1_qmi_tx_fn)(void *ctx, uint32_t local_port, uint32_t dst_node,
    uint32_t dst_port, const uint8_t *pkt, uint32_t len);
typedef void (*mpss_m1_log_fn)(void *ctx, const char *line);

static int
m1_send_qmi(mpss_m1_qmi_tx_fn tx_fn, void *tx_ctx, uint32_t local_port, uint32_t dst_node,
    uint32_t dst_port, uint8_t flags, uint16_t txn, uint16_t msg_id, uint8_t *pkt, uint32_t total_len)
{
	uint16_t body_len;

	if (tx_fn == NULL || pkt == NULL || total_len < 7U || total_len > 0xFFFFU + 7U) {
		return EINVAL;
	}
	body_len = (uint16_t)(total_len - 7U);
	pkt[0] = flags;
	pkt[1] = (uint8_t)(txn & 0xFFU);
	pkt[2] = (uint8_t)(txn >> 8);
	pkt[3] = (uint8_t)(msg_id & 0xFFU);
	pkt[4] = (uint8_t)(msg_id >> 8);
	pkt[5] = (uint8_t)(body_len & 0xFFU);
	pkt[6] = (uint8_t)(body_len >> 8);
	return tx_fn(tx_ctx, local_port, dst_node, dst_port, pkt, total_len);
}

static void
m1_log_line(mpss_m1_log_fn log_fn, void *log_ctx, const char *line)
{
	if (log_fn != NULL && line != NULL) {
		log_fn(log_ctx, line);
	}
}

static bool
m1_ranges_overlap(uint64_t a_base, uint64_t a_len, uint64_t b_base, uint64_t b_len)
{
	if (a_len == 0ULL || b_len == 0ULL) {
		return false;
	}
	if (a_base > UINT64_MAX - a_len || b_base > UINT64_MAX - b_len) {
		return true;
	}
	return a_base < (b_base + b_len) && b_base < (a_base + a_len);
}

/* ---- 1. M1 DHMS / memshare (QRTR svc 52, v1 inst 1) ---- */

struct mpss_m1_dhms_client_cfg {
	uint32_t cid;
	uint32_t dts_size;
	bool     exclusive; /* true = MSS_MSA only; false = HLOS + MSS_MSA shared */
};

/* Stock NX789J DTS qcom,memshare client table (nx789j-stock.dts L7545-7600) */
static const struct mpss_m1_dhms_client_cfg nx789j_dhms_clients[] = {
	{ .cid = 0U, .dts_size = 0x00000000U, .exclusive = true  },
	{ .cid = 1U, .dts_size = 0x00500000U, .exclusive = true  }, /* 5 MiB exclusive */
	{ .cid = 2U, .dts_size = 0x00000000U, .exclusive = true  },
	{ .cid = 5U, .dts_size = 0x01000000U, .exclusive = false }, /* 16 MiB shared */
	{ .cid = 6U, .dts_size = 0x00400000U, .exclusive = false }, /* 4 MiB shared */
	{ .cid = 7U, .dts_size = 0x00100000U, .exclusive = false }, /* 1 MiB shared */
	{ .cid = 8U, .dts_size = 0x00100000U, .exclusive = false }, /* 1 MiB shared */
};

struct mpss_m1_dhms_ops {
	void             *ctx;
	mpss_m1_qmi_tx_fn tx;
	mpss_m1_log_fn    log;
	int               (*zero_slab)(void *ctx, uint64_t pa, uint64_t size);
	int32_t           (*assign_slab)(void *ctx, uint64_t pa, uint64_t size, bool exclusive, bool to_mpss);
};

struct mpss_m1_dhms_slab {
	bool     active;
	uint32_t cid;
	uint32_t proc_id;
	uint32_t seq_id;
	bool     exclusive;
	uint64_t pa;
	uint32_t size;
};

struct mpss_m1_dhms {
	struct mpss_m1_dhms_ops  ops;
	uint64_t                 arena_pa;
	uint64_t                 arena_sz;
	struct mpss_m1_dhms_slab slabs[MPSS_M1_DHMS_MAX_SLABS];
	uint32_t                 active_slabs;
	uint64_t                 used_bytes;
	uint32_t                 query_cnt;
	uint32_t                 alloc_cnt;
	uint32_t                 free_cnt;
	uint32_t                 err_cnt;
	uint32_t                 unassign_ok;
	uint32_t                 unassign_fail;
};

/*
 * Carve a safe <4 GiB memshare arena strictly below rmtfs_pa and strictly above
 * Wi-Fi / ADSP / Camera / Staging allocations inside [lowdma, lowdma + lowdma_mb MiB).
 */
static bool
mpss_m1_memshare_carve_arena(uint64_t lowdma, uint32_t lowdma_mb, uint32_t dadawifi,
    uint64_t stage_base, uint64_t rmtfs_pa, uint64_t *arena_pa_out, uint64_t *arena_sz_out)
{
	uint64_t lowdma_end, safe_floor, top, avail, size, base;

	if (arena_pa_out == NULL || arena_sz_out == NULL) {
		return false;
	}
	*arena_pa_out = 0ULL;
	*arena_sz_out = 0ULL;

	if (lowdma == 0ULL || lowdma_mb < 16U || lowdma_mb > 1024U) {
		return false;
	}
	lowdma_end = lowdma + ((uint64_t)lowdma_mb << 20);
	if (lowdma_end <= lowdma || lowdma_end > 0x100000000ULL) {
		return false;
	}
	if (rmtfs_pa < lowdma || rmtfs_pa + MPSS_RMTFS_MEM_SIZE > lowdma_end) {
		return false;
	}
	if (dadawifi != 0U) {
		/* Leave Wi-Fi ath12k 92 MiB ([+4..+96 MiB)) when lowdma >= 120 MiB, else [+4..+80 MiB). */
		if (lowdma_mb >= 120U) {
			safe_floor = lowdma + (96ULL << 20);
		} else if (lowdma_mb >= 96U) {
			safe_floor = lowdma + (80ULL << 20);
		} else {
			return false;
		}
	} else {
		safe_floor = lowdma + (4ULL << 20);
	}
	safe_floor = (safe_floor + (uint64_t)PAGE_MASK) & ~(uint64_t)PAGE_MASK;
	top = rmtfs_pa & ~(uint64_t)PAGE_MASK;
	if (top <= safe_floor) {
		return false;
	}
	avail = top - safe_floor;
	size = m1_min_u64(avail, MPSS_M1_DHMS_MAX_ARENA) & ~(uint64_t)PAGE_MASK;
	if (size < (1ULL << 20)) {
		return false;
	}
	base = (top - size) & ~(uint64_t)PAGE_MASK;
	if (base < safe_floor || base + size > top || base + size > 0x100000000ULL) {
		return false;
	}
	if (m1_ranges_overlap(base, size, stage_base, MPSS_STAGE_SPAN) ||
	    m1_ranges_overlap(base, size, rmtfs_pa, MPSS_RMTFS_MEM_SIZE)) {
		return false;
	}
	*arena_pa_out = base;
	*arena_sz_out = size;
	return true;
}

static const struct mpss_m1_dhms_client_cfg *
mpss_m1_dhms_lookup_client(uint32_t cid)
{
	for (unsigned i = 0U; i < sizeof(nx789j_dhms_clients) / sizeof(nx789j_dhms_clients[0]); i++) {
		if (nx789j_dhms_clients[i].cid == cid) {
			return &nx789j_dhms_clients[i];
		}
	}
	return NULL;
}

static void
mpss_m1_dhms_init(struct mpss_m1_dhms *d, const struct mpss_m1_dhms_ops *ops,
    uint64_t arena_pa, uint64_t arena_sz)
{
	memset(d, 0, sizeof(*d));
	if (ops != NULL) {
		d->ops = *ops;
	}
	d->arena_pa = arena_pa;
	d->arena_sz = arena_sz;
}

static uint32_t
mpss_m1_dhms_decode_align(uint32_t al_enum)
{
	uint32_t align = PAGE_SIZE;

	/* Qualcomm dhms_mem_block_align_enum_v01: 0=2B, ..., 11=4KiB, 13=16KiB, ..., 21=4MiB */
	if (al_enum <= 21U) {
		uint64_t a = 1ULL << (al_enum + 1U);
		if (a > (uint64_t)align) {
			align = (uint32_t)a;
		}
	} else if (al_enum >= PAGE_SIZE && al_enum <= MPSS_M1_DHMS_MAX_ALIGN &&
	    (al_enum & (al_enum - 1U)) == 0U) {
		align = al_enum;
	}
	if (align < PAGE_SIZE) {
		align = PAGE_SIZE;
	}
	if (align > MPSS_M1_DHMS_MAX_ALIGN) {
		align = MPSS_M1_DHMS_MAX_ALIGN;
	}
	return align;
}

static bool
mpss_m1_dhms_find_space(const struct mpss_m1_dhms *d, uint32_t sz, uint32_t align, uint64_t *pa_out)
{
	uint64_t end;

	if (d == NULL || pa_out == NULL || d->arena_pa == 0ULL || d->arena_sz == 0ULL ||
	    sz == 0U || (uint64_t)sz > d->arena_sz || d->arena_pa > UINT64_MAX - d->arena_sz) {
		return false;
	}
	end = d->arena_pa + d->arena_sz;

	for (unsigned pass = 0U; pass < 2U; pass++) {
		uint64_t a = (pass == 0U) ? (uint64_t)align : (uint64_t)PAGE_SIZE;
		uint64_t cand;

		if (a == 0ULL || (a & (a - 1ULL)) != 0ULL) {
			a = (uint64_t)PAGE_SIZE;
		}
		if (pass == 1U && align == PAGE_SIZE) {
			break;
		}
		if (d->arena_pa > UINT64_MAX - (a - 1ULL)) {
			continue;
		}
		cand = (d->arena_pa + a - 1ULL) & ~(a - 1ULL);
		for (unsigned iter = 0U; iter <= MPSS_M1_DHMS_MAX_SLABS; iter++) {
			bool hit = false;
			uint64_t next_cand = cand;

			if (cand < d->arena_pa || cand > end || (uint64_t)sz > end - cand) {
				break;
			}
			for (unsigned i = 0U; i < MPSS_M1_DHMS_MAX_SLABS; i++) {
				const struct mpss_m1_dhms_slab *s = &d->slabs[i];
				if (!s->active) {
					continue;
				}
				if (m1_ranges_overlap(cand, (uint64_t)sz, s->pa, (uint64_t)s->size)) {
					if (s->pa > UINT64_MAX - (uint64_t)s->size) {
						return false;
					}
					uint64_t slab_end = s->pa + (uint64_t)s->size;
					if (slab_end > UINT64_MAX - (a - 1ULL)) {
						return false;
					}
					uint64_t after = (slab_end + a - 1ULL) & ~(a - 1ULL);
					if (after <= cand) {
						return false;
					}
					if (!hit || after > next_cand) {
						next_cand = after;
					}
					hit = true;
				}
			}
			if (!hit) {
				*pa_out = cand;
				return true;
			}
			cand = next_cand;
		}
	}
	return false;
}

static void
mpss_m1_dhms_handle_req(struct mpss_m1_dhms *d, uint32_t src_node, uint32_t src_port,
    uint16_t txn, uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len)
{
	uint8_t out[128];
	uint32_t pos = 7U;
	const uint8_t *v = NULL;
	uint16_t vl = 0U;
	char lbuf[160];

	if (d == NULL) {
		return;
	}
	if (msg_id == QMI_DHMS_QUERY_SIZE) {
		uint32_t cid = 0U;
		const struct mpss_m1_dhms_client_cfg *cfg;

		d->query_cnt++;
		if (!m1_tlv_find(tlvs, tlv_len, 0x01U, &v, &vl) || vl < 4U) {
			d->err_cnt++;
			(void)m1_tlv_put_result(out, sizeof(out), &pos, 1U, 2U);
			(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
			    QMI_FLAG_RESP, txn, msg_id, out, pos);
			return;
		}
		memcpy(&cid, v, 4U);
		cfg = mpss_m1_dhms_lookup_client(cid);
		if (cfg == NULL) {
			d->err_cnt++;
			snprintf(lbuf, sizeof(lbuf), "mpss-m1:   dhms QUERY_SIZE unknown cid=%u -> err\n", cid);
			m1_log_line(d->ops.log, d->ops.ctx, lbuf);
			(void)m1_tlv_put_result(out, sizeof(out), &pos, 1U, 3U);
		} else {
			uint32_t qsz = cfg->dts_size;
			if ((uint64_t)qsz > d->arena_sz) {
				qsz = (uint32_t)(d->arena_sz & ~(uint64_t)PAGE_MASK);
			}
			snprintf(lbuf, sizeof(lbuf), "mpss-m1:   dhms QUERY_SIZE cid=%u -> 0x%x (dts=0x%x, %s)\n",
			    cid, qsz, cfg->dts_size, cfg->exclusive ? "exclusive" : "shared");
			m1_log_line(d->ops.log, d->ops.ctx, lbuf);
			(void)m1_tlv_put_result(out, sizeof(out), &pos, 0U, 0U);
			(void)m1_tlv_put_u32(out, sizeof(out), &pos, 0x10U, qsz);
		}
		(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
		    QMI_FLAG_RESP, txn, msg_id, out, pos);
		return;
	}

	if (msg_id == QMI_DHMS_ALLOC_GENERIC) {
		const uint8_t *v1 = NULL, *v2 = NULL, *v3 = NULL, *v4 = NULL, *v11 = NULL;
		uint16_t l1 = 0U, l2 = 0U, l3 = 0U, l4 = 0U, l11 = 0U;
		uint32_t num_bytes = 0U, cid = 0U, proc_id = 0U, seq_id = 0U, align = PAGE_SIZE;
		const struct mpss_m1_dhms_client_cfg *cfg;
		struct mpss_m1_dhms_slab *existing = NULL;
		struct mpss_m1_dhms_slab *slot = NULL;

		if (!m1_tlv_find(tlvs, tlv_len, 0x01U, &v1, &l1) || l1 < 4U ||
		    !m1_tlv_find(tlvs, tlv_len, 0x02U, &v2, &l2) || l2 < 4U ||
		    !m1_tlv_find(tlvs, tlv_len, 0x04U, &v4, &l4) || l4 < 4U) {
			d->err_cnt++;
			(void)m1_tlv_put_result(out, sizeof(out), &pos, 1U, 2U);
			(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
			    QMI_FLAG_RESP, txn, msg_id, out, pos);
			return;
		}
		memcpy(&num_bytes, v1, 4U);
		memcpy(&cid, v2, 4U);
		memcpy(&seq_id, v4, 4U);
		if (m1_tlv_find(tlvs, tlv_len, 0x03U, &v3, &l3) && l3 >= 4U) {
			memcpy(&proc_id, v3, 4U);
		}
		if (m1_tlv_find(tlvs, tlv_len, 0x11U, &v11, &l11) && l11 >= 4U) {
			uint32_t al = 0U;
			memcpy(&al, v11, 4U);
			align = mpss_m1_dhms_decode_align(al);
		}
		cfg = mpss_m1_dhms_lookup_client(cid);
		if (cfg == NULL) {
			d->err_cnt++;
			snprintf(lbuf, sizeof(lbuf), "mpss-m1:   dhms ALLOC rejected unknown cid=%u bytes=0x%x\n",
			    cid, num_bytes);
			m1_log_line(d->ops.log, d->ops.ctx, lbuf);
			(void)m1_tlv_put_result(out, sizeof(out), &pos, 1U, 3U);
			(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
			    QMI_FLAG_RESP, txn, msg_id, out, pos);
			return;
		}
		if (num_bytes == 0U) {
			(void)m1_tlv_put_result(out, sizeof(out), &pos, 0U, 0U);
			(void)m1_tlv_put_u32(out, sizeof(out), &pos, 0x10U, seq_id);
			(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
			    QMI_FLAG_RESP, txn, msg_id, out, pos);
			return;
		}
		if ((uint64_t)num_bytes > MPSS_M1_DHMS_MAX_ARENA) {
			d->err_cnt++;
			(void)m1_tlv_put_result(out, sizeof(out), &pos, 1U, 3U);
			(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
			    QMI_FLAG_RESP, txn, msg_id, out, pos);
			return;
		}

		/* Idempotent reuse if this (cid, proc_id) already holds an assigned slab */
		for (unsigned i = 0U; i < MPSS_M1_DHMS_MAX_SLABS; i++) {
			if (d->slabs[i].active && d->slabs[i].cid == cid && d->slabs[i].proc_id == proc_id) {
				existing = &d->slabs[i];
				break;
			}
		}
		if (existing != NULL) {
			if (num_bytes > existing->size) {
				d->err_cnt++;
				(void)m1_tlv_put_result(out, sizeof(out), &pos, 1U, 3U);
				(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
				    QMI_FLAG_RESP, txn, msg_id, out, pos);
				return;
			}
			slot = existing;
		} else {
			uint64_t want = (uint64_t)num_bytes;
			uint64_t pa = 0ULL;
			uint32_t alloc_sz;

			if ((uint64_t)cfg->dts_size > want && (uint64_t)cfg->dts_size <= d->arena_sz) {
				want = (uint64_t)cfg->dts_size;
			}
			if (want > UINT32_MAX - (uint64_t)PAGE_MASK) {
				d->err_cnt++;
				(void)m1_tlv_put_result(out, sizeof(out), &pos, 1U, 3U);
				(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
				    QMI_FLAG_RESP, txn, msg_id, out, pos);
				return;
			}
			alloc_sz = (uint32_t)((want + (uint64_t)PAGE_MASK) & ~(uint64_t)PAGE_MASK);

			for (unsigned i = 0U; i < MPSS_M1_DHMS_MAX_SLABS; i++) {
				if (!d->slabs[i].active) {
					slot = &d->slabs[i];
					break;
				}
			}
			if (slot == NULL || !mpss_m1_dhms_find_space(d, alloc_sz, align, &pa)) {
				d->err_cnt++;
				snprintf(lbuf, sizeof(lbuf),
				    "mpss-m1:   dhms ALLOC OOM cid=%u req=0x%x alloc=0x%x align=0x%x (used=0x%llx/0x%llx)\n",
				    cid, num_bytes, alloc_sz, align,
				    (unsigned long long)d->used_bytes, (unsigned long long)d->arena_sz);
				m1_log_line(d->ops.log, d->ops.ctx, lbuf);
				(void)m1_tlv_put_result(out, sizeof(out), &pos, 1U, 3U);
				(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
				    QMI_FLAG_RESP, txn, msg_id, out, pos);
				return;
			}
			if (d->ops.zero_slab != NULL && d->ops.zero_slab(d->ops.ctx, pa, (uint64_t)alloc_sz) != 0) {
				d->err_cnt++;
				(void)m1_tlv_put_result(out, sizeof(out), &pos, 1U, 1U);
				(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
				    QMI_FLAG_RESP, txn, msg_id, out, pos);
				return;
			}
			if (d->ops.assign_slab != NULL) {
				int32_t arc = d->ops.assign_slab(d->ops.ctx, pa, (uint64_t)alloc_sz,
				    cfg->exclusive, true);
				if (arc != 0) {
					d->err_cnt++;
					snprintf(lbuf, sizeof(lbuf),
					    "mpss-m1:   dhms ALLOC hyp_assign failed cid=%u pa=0x%llx sz=0x%x rc=%d\n",
					    cid, (unsigned long long)pa, alloc_sz, arc);
					m1_log_line(d->ops.log, d->ops.ctx, lbuf);
					(void)m1_tlv_put_result(out, sizeof(out), &pos, 1U, 1U);
					(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
					    QMI_FLAG_RESP, txn, msg_id, out, pos);
					return;
				}
			}
			slot->active = true;
			slot->cid = cid;
			slot->proc_id = proc_id;
			slot->seq_id = seq_id;
			slot->exclusive = cfg->exclusive;
			slot->pa = pa;
			slot->size = alloc_sz;
			d->active_slabs++;
			d->used_bytes += (uint64_t)alloc_sz;
			d->alloc_cnt++;
			snprintf(lbuf, sizeof(lbuf),
			    "mpss-m1:   dhms ALLOC cid=%u proc=%u seq=%u -> pa=0x%llx sz=0x%x (%s, used=%llu/%llu KiB)\n",
			    cid, proc_id, seq_id, (unsigned long long)pa, alloc_sz,
			    cfg->exclusive ? "exclusive" : "shared",
			    (unsigned long long)(d->used_bytes >> 10), (unsigned long long)(d->arena_sz >> 10));
			m1_log_line(d->ops.log, d->ops.ctx, lbuf);
		}

		{
			uint8_t info[13];
			info[0] = 1U; /* dhms_mem_alloc_addr_info_len = 1 */
			memcpy(info + 1U, &slot->pa, 8U);
			memcpy(info + 9U, &slot->size, 4U);
			(void)m1_tlv_put_result(out, sizeof(out), &pos, 0U, 0U);
			(void)m1_tlv_put_u32(out, sizeof(out), &pos, 0x10U, seq_id);
			(void)m1_tlv_put(out, sizeof(out), &pos, 0x11U, info, sizeof(info));
			(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
			    QMI_FLAG_RESP, txn, msg_id, out, pos);
		}
		return;
	}

	if (msg_id == QMI_DHMS_FREE_GENERIC) {
		uint32_t cid = 0U, proc_id = 0U;
		const uint8_t *v1 = NULL;
		uint16_t l1 = 0U;

		d->free_cnt++;
		if (m1_tlv_find(tlvs, tlv_len, 0x10U, &v, &vl) && vl >= 4U) {
			memcpy(&cid, v, 4U);
		}
		if (m1_tlv_find(tlvs, tlv_len, 0x11U, &v, &vl) && vl >= 4U) {
			memcpy(&proc_id, v, 4U);
		}
		/*
		 * While MPSS is running, keep the slab's TrustZone VMID intact for idempotent
		 * re-allocation by the same client_id; all slabs are cleanly returned to HLOS
		 * via mpss_m1_dhms_release_all() once MPSS is stopped/restarted.
		 */
		if (m1_tlv_find(tlvs, tlv_len, 0x01U, &v1, &l1) && l1 >= 13U && v1[0] >= 1U) {
			uint64_t fpa = 0ULL;
			uint32_t fsz = 0U;
			memcpy(&fpa, v1 + 1U, 8U);
			memcpy(&fsz, v1 + 9U, 4U);
			snprintf(lbuf, sizeof(lbuf),
			    "mpss-m1:   dhms FREE cid=%u proc=%u pa=0x%llx sz=0x%x (retained until stop/SSR)\n",
			    cid, proc_id, (unsigned long long)fpa, fsz);
		} else {
			snprintf(lbuf, sizeof(lbuf),
			    "mpss-m1:   dhms FREE cid=%u proc=%u (retained until stop/SSR)\n",
			    cid, proc_id);
		}
		m1_log_line(d->ops.log, d->ops.ctx, lbuf);
		(void)m1_tlv_put_result(out, sizeof(out), &pos, 0U, 0U);
		(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
		    QMI_FLAG_RESP, txn, msg_id, out, pos);
		return;
	}

	d->err_cnt++;
	(void)m1_tlv_put_result(out, sizeof(out), &pos, 1U, 1U);
	(void)m1_send_qmi(d->ops.tx, d->ops.ctx, QRTR_LOCAL_PORT_DHMS, src_node, src_port,
	    QMI_FLAG_RESP, txn, msg_id, out, pos);
}

/*
 * Return all allocated DHMS slabs back to HLOS-only ownership.
 * Safety gate: refuses to call hyp_assign back to HLOS while MPSS is still running!
 */
static uint32_t
mpss_m1_dhms_release_all(struct mpss_m1_dhms *d, bool mpss_stopped)
{
	uint32_t released = 0U;
	char lbuf[160];

	if (!mpss_stopped) {
		if (d->active_slabs > 0U) {
			snprintf(lbuf, sizeof(lbuf),
			    "mpss-m1:   dhms release skipped (%u slabs): MPSS not stopped\n",
			    d->active_slabs);
			m1_log_line(d->ops.log, d->ops.ctx, lbuf);
		}
		return 0U;
	}
	for (unsigned i = 0U; i < MPSS_M1_DHMS_MAX_SLABS; i++) {
		struct mpss_m1_dhms_slab *s = &d->slabs[i];
		int32_t rc = 0;

		if (!s->active) {
			continue;
		}
		if (d->ops.assign_slab != NULL) {
			rc = d->ops.assign_slab(d->ops.ctx, s->pa, (uint64_t)s->size, s->exclusive, false);
		}
		if (rc == 0) {
			if (d->ops.zero_slab != NULL) {
				(void)d->ops.zero_slab(d->ops.ctx, s->pa, (uint64_t)s->size);
			}
			d->unassign_ok++;
			released++;
		} else {
			d->unassign_fail++;
			snprintf(lbuf, sizeof(lbuf),
			    "mpss-m1:   dhms release->hlos FAILED cid=%u pa=0x%llx sz=0x%x rc=%d\n",
			    s->cid, (unsigned long long)s->pa, s->size, rc);
			m1_log_line(d->ops.log, d->ops.ctx, lbuf);
		}
		if (d->used_bytes >= (uint64_t)s->size) {
			d->used_bytes -= (uint64_t)s->size;
		} else {
			d->used_bytes = 0ULL;
		}
		if (d->active_slabs > 0U) {
			d->active_slabs--;
		}
		memset(s, 0, sizeof(*s));
	}
	return released;
}

/* ---- 2. M1 RMTFS (QRTR svc 14) with hakios_bb_efs RAM-shadow integration ---- */

struct mpss_m1_rmtfs_ops {
	void             *ctx;
	mpss_m1_qmi_tx_fn tx;
	mpss_m1_log_fn    log;
	/* Copy bytes between host RAM and shared rmtfs_mem (offset relative to rmtfs_pa) */
	void              (*write_shared)(void *ctx, uint64_t off, const uint8_t *src, size_t len);
	void              (*zero_shared)(void *ctx, uint64_t off, size_t len);
	void              (*read_shared)(void *ctx, uint8_t *dst, uint64_t off, size_t len);
	void              (*barrier)(void *ctx);
};

struct mpss_m1_rmtfs_vfile {
	bool                 open;
	bool                 use_efs;
	enum hakios_efs_part efs_part;
	uint32_t             owner_node;
	uint32_t             owner_port;
	char                 path[40];
	uint8_t             *ram;       /* fallback ephemeral RAM if !hakios_bb_efs_ready() or aux path */
	uint32_t             ram_sz;
};

#define MPSS_RMTFS_BATCH_IOVEC_CAP  32U

struct mpss_m1_rmtfs {
	struct mpss_m1_rmtfs_ops      ops;
	uint64_t                      rmtfs_pa;
	uint32_t                      rmtfs_sz;
	uint8_t                      *bounce;
	uint32_t                      bounce_sz;
	struct mpss_m1_rmtfs_vfile    vfiles[MPSS_RMTFS_MAX_VFILES];
	struct hakios_efs_const_iovec wr_iov[MPSS_RMTFS_BATCH_IOVEC_CAP];
	uint32_t                      shadow_cnt;
	uint32_t                      open_active;
	uint32_t                      opens;
	uint32_t                      closes;
	uint32_t                      reconnects;
	uint32_t                      peer_reaps;
	uint32_t                      tx_errs;
	uint32_t                      allocs;
	uint32_t                      rd_ops;
	uint32_t                      wr_ops;
	uint32_t                      errs;
	uint32_t                      efs_iovec_batches;
	uint32_t                      fsg_ro_rejects;
	uint32_t                      efs_rollbacks;
	uint32_t                      efs_rollback_errs;
	uint64_t                      rd_bytes;
	uint64_t                      wr_bytes;
	uint32_t                      iovec_logged;
};

static inline void
m1_secure_zero(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;

	if (p == NULL) {
		return;
	}
	for (size_t i = 0U; i < len; i++) {
		p[i] = 0U;
	}
}

static bool
m1_rmtfs_resolve_phys(uint64_t rmtfs_pa, uint32_t rmtfs_sz, uint32_t phys_off, uint64_t bytes, uint64_t *off_out)
{
	uint64_t off;

	if (rmtfs_sz == 0U || bytes == 0ULL || bytes > (uint64_t)rmtfs_sz) {
		return false;
	}
	if ((uint64_t)phys_off >= rmtfs_pa && (uint64_t)phys_off < rmtfs_pa + (uint64_t)rmtfs_sz) {
		off = (uint64_t)phys_off - rmtfs_pa;
	} else if ((uint64_t)phys_off < (uint64_t)rmtfs_sz) {
		off = (uint64_t)phys_off;
	} else {
		return false;
	}
	if (off > (uint64_t)rmtfs_sz - bytes) {
		return false;
	}
	*off_out = off;
	return true;
}

static bool
m1_rmtfs_match_path(const char *path, bool *is_efs_out, enum hakios_efs_part *part_out)
{
	static const struct {
		const char          *req_path;
		const char          *short_name;
		const char          *ufs_name;
		enum hakios_efs_part part;
	} efs_map[4] = {
		{ "/boot/modem_fs1", "modem_fs1", "modemst1", HAKIOS_EFS_FS1 },
		{ "/boot/modem_fs2", "modem_fs2", "modemst2", HAKIOS_EFS_FS2 },
		{ "/boot/modem_fsg", "modem_fsg", "fsg",      HAKIOS_EFS_FSG },
		{ "/boot/modem_fsc", "modem_fsc", "fsc",      HAKIOS_EFS_FSC },
	};
	static const char *const aux_ephemeral[] = {
		"/boot/modem_study",
		"/boot/modem_tunning",
		"/boot/modem_tng",
	};

	if (path == NULL) {
		return false;
	}
	for (unsigned i = 0U; i < 4U; i++) {
		if (strcmp(path, efs_map[i].req_path) == 0 ||
		    strcmp(path, efs_map[i].short_name) == 0 ||
		    strcmp(path, efs_map[i].ufs_name) == 0) {
			*is_efs_out = true;
			*part_out = efs_map[i].part;
			return true;
		}
	}
	for (unsigned i = 0U; i < sizeof(aux_ephemeral) / sizeof(aux_ephemeral[0]); i++) {
		if (strcmp(path, aux_ephemeral[i]) == 0) {
			*is_efs_out = false;
			*part_out = HAKIOS_EFS_COUNT;
			return true;
		}
	}
	return false;
}

static void
mpss_m1_rmtfs_init(struct mpss_m1_rmtfs *r, const struct mpss_m1_rmtfs_ops *ops,
    uint64_t rmtfs_pa, uint32_t rmtfs_sz, uint8_t *bounce, uint32_t bounce_sz)
{
	memset(r, 0, sizeof(*r));
	if (ops != NULL) {
		r->ops = *ops;
	}
	r->rmtfs_pa = rmtfs_pa;
	r->rmtfs_sz = rmtfs_sz;
	r->bounce = bounce;
	r->bounce_sz = bounce_sz;
}

/* Reset open caller handles on boot/SSR; on SSR optionally roll back dirty EFS RAM shadows cleanly */
static void
mpss_m1_rmtfs_reset_handles(struct mpss_m1_rmtfs *r, bool rollback_efs)
{
	if (r == NULL) {
		return;
	}
	for (unsigned i = 0U; i < MPSS_RMTFS_MAX_VFILES; i++) {
		r->vfiles[i].open = false;
		r->vfiles[i].owner_node = 0U;
		r->vfiles[i].owner_port = 0U;
	}
	r->open_active = 0U;
	if (rollback_efs && hakios_bb_efs_ready()) {
		char lbuf[128];
		int rrc = hakios_bb_efs_reset_shadow(0U);
		if (rrc == 0) {
			r->efs_rollbacks++;
		} else {
			r->efs_rollback_errs++;
			r->errs++;
		}
		snprintf(lbuf, sizeof(lbuf),
		    "mpss-m1:   rmtfs SSR EFS shadow rollback rc=%d (rb=%u err=%u, ZERO LUN5 writes)\n",
		    rrc, r->efs_rollbacks, r->efs_rollback_errs);
		m1_log_line(r->ops.log, r->ops.ctx, lbuf);
	}
}

/*
 * Reclaim orphaned RMTFS handles ONLY on whole-node QRTR BYE (is_bye == true), without
 * discarding RAM/EFS shadows (zero LUN 5 writes).
 *
 * Match upstream Linux rmtfs: Qualcomm MPSS fs_rmts_pm opens /boot/modem_fs{1,2,g,c} from
 * short-lived ephemeral QRTR ports (e.g. 0:8, 0:9), immediately closes those ports
 * (emitting QRTR_PKT_DEL_CLIENT), and then issues ALLOC_BUFF / RW_IOVEC from different
 * QRTR ports using caller_id. Per-port DEL_CLIENT (is_bye == false) MUST NEVER reclaim
 * open caller handles.
 */
static inline uint32_t
mpss_m1_rmtfs_on_peer_gone(struct mpss_m1_rmtfs *r, uint32_t node, uint32_t port, bool is_bye)
{
	uint32_t reaped = 0U;

	(void)port;
	if (r == NULL || !is_bye) {
		return 0U;
	}
	for (unsigned i = 0U; i < MPSS_RMTFS_MAX_VFILES; i++) {
		struct mpss_m1_rmtfs_vfile *vf = &r->vfiles[i];
		if (!vf->open) {
			continue;
		}
		if (vf->owner_node != node) {
			continue;
		}
		vf->open = false;
		vf->owner_node = 0U;
		vf->owner_port = 0U;
		if (r->open_active > 0U) {
			r->open_active--;
		}
		reaped++;
	}
	r->peer_reaps += reaped;
	if (reaped > 0U) {
		r->reconnects++;
	}
	return reaped;
}

static void
mpss_m1_rmtfs_cleanup(struct mpss_m1_rmtfs *r)
{
	for (unsigned i = 0U; i < MPSS_RMTFS_MAX_VFILES; i++) {
		if (r->vfiles[i].ram != NULL) {
			m1_free(r->vfiles[i].ram, r->vfiles[i].ram_sz);
			r->vfiles[i].ram = NULL;
			r->vfiles[i].ram_sz = 0U;
		}
		r->vfiles[i].open = false;
		r->vfiles[i].use_efs = false;
		r->vfiles[i].owner_node = 0U;
		r->vfiles[i].owner_port = 0U;
		r->vfiles[i].path[0] = '\0';
	}
	r->shadow_cnt = 0U;
	r->open_active = 0U;
}

/* Atomic all-or-nothing EFS RAM-shadow batch write via hakios_bb_efs_write_iovec() (ZERO LUN 5 writes) */
static void
m1_rmtfs_efs_write_batch(struct mpss_m1_rmtfs *r, const struct mpss_m1_rmtfs_vfile *vf,
    const uint8_t *iv, uint8_t count, uint16_t res[2], uint32_t *first_sec_out,
    uint32_t *first_phys_out, uint64_t *total_bytes_out)
{
	uint64_t psz = hakios_bb_efs_size(vf->efs_part);
	uint64_t total_bytes = 0ULL;
	uint32_t niov = 0U;
	char lbuf[176];

	/* Pass 1: validate EVERY iovec entry before touching a single byte of EFS RAM shadow */
	for (uint8_t e = 0U; e < count; e++) {
		uint32_t ent[3];
		uint64_t bytes, buf_off = 0ULL, file_off;

		memcpy(ent, iv + 1U + 12U * (uint32_t)e, 12U);
		if (e == 0U) {
			*first_sec_out = ent[0];
			*first_phys_out = ent[1];
		}
		if (ent[2] == 0U) {
			continue;
		}
		if (ent[2] > MPSS_RMTFS_MAX_SECTORS) {
			res[0] = 1U;
			res[1] = 1U;
			r->errs++;
			return;
		}
		bytes = (uint64_t)ent[2] * MPSS_RMTFS_SECTOR_SIZE;
		if (!m1_rmtfs_resolve_phys(r->rmtfs_pa, r->rmtfs_sz, ent[1], bytes, &buf_off)) {
			snprintf(lbuf, sizeof(lbuf),
			    "mpss-m1:   rmtfs iovec OOB phys=0x%x bytes=%llu (base=0x%llx sz=%u)\n",
			    ent[1], (unsigned long long)bytes,
			    (unsigned long long)r->rmtfs_pa, r->rmtfs_sz);
			m1_log_line(r->ops.log, r->ops.ctx, lbuf);
			res[0] = 1U;
			res[1] = 1U;
			r->errs++;
			return;
		}
		file_off = (uint64_t)ent[0] * MPSS_RMTFS_SECTOR_SIZE;
		if (file_off > psz || bytes > psz - file_off) {
			snprintf(lbuf, sizeof(lbuf),
			    "mpss-m1:   rmtfs EFS write OOB \"%s\" off=0x%llx len=%llu > psz=0x%llx\n",
			    vf->path, (unsigned long long)file_off,
			    (unsigned long long)bytes, (unsigned long long)psz);
			m1_log_line(r->ops.log, r->ops.ctx, lbuf);
			res[0] = 1U;
			res[1] = 1U;
			r->errs++;
			return;
		}
		if (total_bytes > (uint64_t)r->rmtfs_sz - bytes) {
			res[0] = 1U;
			res[1] = 1U;
			r->errs++;
			return;
		}
		total_bytes += bytes;
		niov++;
	}

	*total_bytes_out = total_bytes;
	if (niov == 0U || total_bytes == 0ULL) {
		return;
	}

	/* Pass 2: gather WCOMB payload into contiguous staging buffer and commit atomically */
	bool dyn_iov = (niov > MPSS_RMTFS_BATCH_IOVEC_CAP);
	bool dyn_stage = (total_bytes > (uint64_t)r->bounce_sz);
	struct hakios_efs_const_iovec *iovs = dyn_iov
	    ? (struct hakios_efs_const_iovec *)m1_alloc_zero((size_t)niov * sizeof(*iovs))
	    : r->wr_iov;
	uint8_t *stage = dyn_stage
	    ? (uint8_t *)m1_alloc_zero((size_t)total_bytes)
	    : r->bounce;

	if (iovs == NULL || stage == NULL) {
		if (dyn_stage && stage != NULL) {
			m1_free(stage, (size_t)total_bytes);
		}
		if (dyn_iov && iovs != NULL) {
			m1_free(iovs, (size_t)niov * sizeof(*iovs));
		}
		res[0] = 1U;
		res[1] = 1U;
		r->errs++;
		return;
	}

	uint64_t stage_off = 0ULL;
	uint32_t k = 0U;
	for (uint8_t e = 0U; e < count; e++) {
		uint32_t ent[3];
		uint64_t bytes, buf_off = 0ULL, file_off;

		memcpy(ent, iv + 1U + 12U * (uint32_t)e, 12U);
		if (ent[2] == 0U) {
			continue;
		}
		bytes = (uint64_t)ent[2] * MPSS_RMTFS_SECTOR_SIZE;
		(void)m1_rmtfs_resolve_phys(r->rmtfs_pa, r->rmtfs_sz, ent[1], bytes, &buf_off);
		file_off = (uint64_t)ent[0] * MPSS_RMTFS_SECTOR_SIZE;
		r->ops.read_shared(r->ops.ctx, stage + stage_off, buf_off, (size_t)bytes);
		iovs[k].off = file_off;
		iovs[k].buf = stage + stage_off;
		iovs[k].len = (size_t)bytes;
		stage_off += bytes;
		k++;
	}

	int wrc = hakios_bb_efs_write_iovec(vf->efs_part, iovs, (size_t)k);
	m1_secure_zero(stage, (size_t)total_bytes);
	if (dyn_stage) {
		m1_free(stage, (size_t)total_bytes);
	}
	if (dyn_iov) {
		m1_free(iovs, (size_t)niov * sizeof(*iovs));
	}
	if (wrc != 0) {
		if (wrc == EROFS) {
			r->fsg_ro_rejects++;
			snprintf(lbuf, sizeof(lbuf),
			    "mpss-m1:   rmtfs EFS write refused (fsg read-only): \"%s\" ents=%u bytes=%llu\n",
			    vf->path, count, (unsigned long long)total_bytes);
			m1_log_line(r->ops.log, r->ops.ctx, lbuf);
		}
		res[0] = 1U;
		res[1] = 1U;
		r->errs++;
		return;
	}
	r->efs_iovec_batches++;
	r->wr_bytes += total_bytes;
}

static void
mpss_m1_rmtfs_handle_req(struct mpss_m1_rmtfs *r, uint32_t src_node, uint32_t src_port,
    uint16_t txn, uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len)
{
	uint8_t out[64];
	uint32_t pos = 7U;
	uint16_t res[2] = { 0U, 0U };
	const uint8_t *v = NULL;
	uint16_t vl = 0U;
	char lbuf[176];

	if (msg_id == QMI_RMTFS_OPEN) {
		char path[40];
		int slot = -1;
		bool is_efs = false;
		enum hakios_efs_part efs_part = HAKIOS_EFS_COUNT;

		if (!m1_tlv_find(tlvs, tlv_len, 0x01U, &v, &vl) || vl == 0U || vl >= sizeof(path)) {
			res[0] = 1U;
			res[1] = 2U;
			r->errs++;
		} else {
			memcpy(path, v, vl);
			path[vl] = '\0';
			if (!m1_rmtfs_match_path(path, &is_efs, &efs_part)) {
				char clean[40];
				m1_sanitize_str(clean, sizeof(clean), (const uint8_t *)path, vl);
				snprintf(lbuf, sizeof(lbuf),
				    "mpss-m1:   rmtfs OPEN rejected unknown/blocked path \"%s\"\n", clean);
				m1_log_line(r->ops.log, r->ops.ctx, lbuf);
				res[0] = 1U;
				res[1] = 1U;
				r->errs++;
			} else {
				/* Reuse existing slot with matching path or canonical EFS partition (keeps fallback RAM across SSR & prevents alias exhaustion) */
				for (unsigned i = 0U; i < MPSS_RMTFS_MAX_VFILES; i++) {
					if (r->vfiles[i].path[0] != '\0' &&
					    (strcmp(r->vfiles[i].path, path) == 0 ||
					     (is_efs && r->vfiles[i].efs_part == efs_part && efs_part < HAKIOS_EFS_COUNT))) {
						slot = (int)i;
						break;
					}
				}
				if (slot < 0) {
					for (unsigned i = 0U; i < MPSS_RMTFS_MAX_VFILES; i++) {
						if (!r->vfiles[i].open && r->vfiles[i].path[0] == '\0') {
							slot = (int)i;
							break;
						}
					}
				}
				if (slot < 0) {
					for (unsigned i = 0U; i < MPSS_RMTFS_MAX_VFILES; i++) {
						if (!r->vfiles[i].open) {
							if (r->vfiles[i].ram != NULL) {
								m1_free(r->vfiles[i].ram, r->vfiles[i].ram_sz);
								r->vfiles[i].ram = NULL;
								r->vfiles[i].ram_sz = 0U;
								if (r->shadow_cnt > 0U) {
									r->shadow_cnt--;
								}
							}
							slot = (int)i;
							break;
						}
					}
				}
				if (slot < 0) {
					res[0] = 1U;
					res[1] = 1U;
					r->errs++;
				} else {
					bool was_open = r->vfiles[slot].open;
					bool use_efs = is_efs && hakios_bb_efs_ready();
					r->vfiles[slot].open = true;
					r->vfiles[slot].use_efs = use_efs;
					r->vfiles[slot].efs_part = efs_part;
					r->vfiles[slot].owner_node = src_node;
					r->vfiles[slot].owner_port = src_port;
					m1_strlcpy(r->vfiles[slot].path, path, sizeof(r->vfiles[slot].path));
					r->opens++;
					if (was_open) {
						r->reconnects++;
					} else {
						r->open_active++;
					}
					snprintf(lbuf, sizeof(lbuf),
					    "mpss-m1:   rmtfs OPEN \"%s\" -> caller=%d (%s, sz=%llu B, reconn=%u, zero LUN5 writes)\n",
					    path, slot + 1, use_efs ? "EFS-RAM-shadow" : "ephemeral-zero-RAM",
					    (unsigned long long)(use_efs ? hakios_bb_efs_size(efs_part) : 0ULL),
					    was_open ? 1U : 0U);
					m1_log_line(r->ops.log, r->ops.ctx, lbuf);
				}
			}
		}
		(void)m1_tlv_put_result(out, sizeof(out), &pos, res[0], res[1]);
		if (res[0] == 0U && slot >= 0) {
			(void)m1_tlv_put_u32(out, sizeof(out), &pos, 0x10U, (uint32_t)(slot + 1));
		}
		if (m1_send_qmi(r->ops.tx, r->ops.ctx, QRTR_LOCAL_PORT_RMTFS, src_node, src_port,
		    QMI_FLAG_RESP, txn, msg_id, out, pos) != 0) {
			r->tx_errs++;
		}
		return;
	}

	if (msg_id == QMI_RMTFS_CLOSE) {
		uint32_t cid = 0U;
		if (m1_tlv_find(tlvs, tlv_len, 0x01U, &v, &vl) && vl >= 4U) {
			memcpy(&cid, v, 4U);
		}
		if (cid >= 1U && cid <= MPSS_RMTFS_MAX_VFILES && r->vfiles[cid - 1U].open) {
			struct mpss_m1_rmtfs_vfile *vf = &r->vfiles[cid - 1U];
			r->closes++;
			vf->open = false;
			vf->owner_node = 0U;
			vf->owner_port = 0U;
			if (r->open_active > 0U) {
				r->open_active--;
			}
			snprintf(lbuf, sizeof(lbuf), "mpss-m1:   rmtfs CLOSE caller=%u (\"%s\")\n", cid, vf->path);
			m1_log_line(r->ops.log, r->ops.ctx, lbuf);
		} else {
			res[0] = 1U;
			res[1] = 1U;
			r->errs++;
		}
		(void)m1_tlv_put_result(out, sizeof(out), &pos, res[0], res[1]);
		if (m1_send_qmi(r->ops.tx, r->ops.ctx, QRTR_LOCAL_PORT_RMTFS, src_node, src_port,
		    QMI_FLAG_RESP, txn, msg_id, out, pos) != 0) {
			r->tx_errs++;
		}
		return;
	}

	if (msg_id == QMI_RMTFS_ALLOC_BUFF) {
		uint32_t cid = 0U, bsz = 0U;
		if (m1_tlv_find(tlvs, tlv_len, 0x01U, &v, &vl) && vl >= 4U) {
			memcpy(&cid, v, 4U);
		}
		if (!m1_tlv_find(tlvs, tlv_len, 0x02U, &v, &vl) || vl < 4U) {
			res[0] = 1U;
			res[1] = 2U;
			r->errs++;
		} else {
			memcpy(&bsz, v, 4U);
			if (r->rmtfs_pa == 0ULL || bsz == 0U || bsz > r->rmtfs_sz) {
				snprintf(lbuf, sizeof(lbuf),
				    "mpss-m1:   rmtfs ALLOC_BUFF refused caller=%u sz=%u cap=%u\n",
				    cid, bsz, r->rmtfs_sz);
				m1_log_line(r->ops.log, r->ops.ctx, lbuf);
				res[0] = 1U;
				res[1] = 1U;
				r->errs++;
			} else {
				r->allocs++;
			}
		}
		(void)m1_tlv_put_result(out, sizeof(out), &pos, res[0], res[1]);
		if (res[0] == 0U) {
			uint64_t pa = r->rmtfs_pa;
			(void)m1_tlv_put(out, sizeof(out), &pos, 0x10U, &pa, sizeof(pa));
		}
		if (m1_send_qmi(r->ops.tx, r->ops.ctx, QRTR_LOCAL_PORT_RMTFS, src_node, src_port,
		    QMI_FLAG_RESP, txn, msg_id, out, pos) != 0) {
			r->tx_errs++;
		}
		return;
	}

	if (msg_id == QMI_RMTFS_RW_IOVEC) {
		uint32_t cid = 0U;
		uint8_t direction = 0U;
		const uint8_t *iv = NULL;
		uint16_t ivl = 0U;
		struct mpss_m1_rmtfs_vfile *vf;

		if (m1_tlv_find(tlvs, tlv_len, 0x01U, &v, &vl) && vl >= 4U) {
			memcpy(&cid, v, 4U);
		}
		if (m1_tlv_find(tlvs, tlv_len, 0x02U, &v, &vl) && vl >= 1U) {
			direction = v[0];
		}
		vf = (cid >= 1U && cid <= MPSS_RMTFS_MAX_VFILES && r->vfiles[cid - 1U].open)
		    ? &r->vfiles[cid - 1U] : NULL;
		if (vf == NULL || r->bounce == NULL || r->bounce_sz == 0U ||
		    r->ops.write_shared == NULL || r->ops.zero_shared == NULL || r->ops.read_shared == NULL ||
		    !m1_tlv_find(tlvs, tlv_len, 0x03U, &iv, &ivl) || ivl < 1U ||
		    1U + (uint32_t)iv[0] * 12U > (uint32_t)ivl) {
			res[0] = 1U;
			res[1] = 2U;
			r->errs++;
		} else {
			uint8_t count = iv[0];
			uint32_t first_sec = 0U, first_phys = 0U;
			uint64_t total_bytes = 0ULL;
			uint64_t batch_rd_bytes = 0ULL, batch_wr_bytes = 0ULL;

			if (direction != 0U && vf->use_efs && hakios_bb_efs_ready()) {
				m1_rmtfs_efs_write_batch(r, vf, iv, count, res,
				    &first_sec, &first_phys, &total_bytes);
			} else for (uint8_t e = 0U; e < count && res[0] == 0U; e++) {
				uint32_t ent[3];
				uint64_t bytes, buf_off = 0ULL, file_off;

				memcpy(ent, iv + 1U + 12U * (uint32_t)e, 12U);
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
					r->errs++;
					break;
				}
				bytes = (uint64_t)ent[2] * MPSS_RMTFS_SECTOR_SIZE;
				if (!m1_rmtfs_resolve_phys(r->rmtfs_pa, r->rmtfs_sz, ent[1], bytes, &buf_off)) {
					snprintf(lbuf, sizeof(lbuf),
					    "mpss-m1:   rmtfs iovec OOB phys=0x%x bytes=%llu (base=0x%llx sz=%u)\n",
					    ent[1], (unsigned long long)bytes,
					    (unsigned long long)r->rmtfs_pa, r->rmtfs_sz);
					m1_log_line(r->ops.log, r->ops.ctx, lbuf);
					res[0] = 1U;
					res[1] = 1U;
					r->errs++;
					break;
				}
				file_off = (uint64_t)ent[0] * MPSS_RMTFS_SECTOR_SIZE;
				if (file_off > UINT64_MAX - bytes) {
					res[0] = 1U;
					res[1] = 1U;
					r->errs++;
					break;
				}

				if (vf->use_efs && hakios_bb_efs_ready()) {
					uint64_t psz = hakios_bb_efs_size(vf->efs_part);
					uint64_t done = 0ULL;

					/* READ: hakios_bb_efs RAM shadow -> shared rmtfs_mem */
					while (done < bytes) {
						uint64_t cur_off = file_off + done;
						uint64_t rem = bytes - done;
						if (cur_off >= psz) {
							r->ops.zero_shared(r->ops.ctx, buf_off + done, (size_t)rem);
							done += rem;
							break;
						}
						uint64_t take = m1_min_u64(rem, psz - cur_off);
						take = m1_min_u64(take, (uint64_t)r->bounce_sz);
						if (hakios_bb_efs_read(vf->efs_part, cur_off, r->bounce, (size_t)take) != 0) {
							res[0] = 1U;
							res[1] = 1U;
							r->errs++;
							break;
						}
						r->ops.write_shared(r->ops.ctx, buf_off + done, r->bounce, (size_t)take);
						done += take;
					}
					if (res[0] == 0U) {
						batch_rd_bytes += bytes;
					}
				} else {
					/* Fallback: ephemeral zero-initialized RAM only (zero UFS access) */
					if (direction == 0U) {
						if (vf->ram != NULL && file_off < (uint64_t)vf->ram_sz) {
							uint64_t avail = m1_min_u64(bytes, (uint64_t)vf->ram_sz - file_off);
							r->ops.write_shared(r->ops.ctx, buf_off, vf->ram + file_off, (size_t)avail);
							if (avail < bytes) {
								r->ops.zero_shared(r->ops.ctx, buf_off + avail, (size_t)(bytes - avail));
							}
						} else {
							r->ops.zero_shared(r->ops.ctx, buf_off, (size_t)bytes);
						}
						batch_rd_bytes += bytes;
					} else {
						if (vf->ram == NULL && r->shadow_cnt < MPSS_RMTFS_MAX_SHADOW_FILES) {
							vf->ram = m1_alloc_zero((size_t)MPSS_RMTFS_MEM_SIZE);
							if (vf->ram != NULL) {
								vf->ram_sz = (uint32_t)MPSS_RMTFS_MEM_SIZE;
								r->shadow_cnt++;
							}
						}
						if (vf->ram != NULL && file_off < (uint64_t)vf->ram_sz) {
							uint64_t take = m1_min_u64(bytes, (uint64_t)vf->ram_sz - file_off);
							r->ops.read_shared(r->ops.ctx, vf->ram + file_off, buf_off, (size_t)take);
						}
						batch_wr_bytes += bytes;
					}
				}
				total_bytes += bytes;
			}
			if (r->ops.barrier != NULL) {
				r->ops.barrier(r->ops.ctx);
			}
			if (res[0] == 0U) {
				if (direction == 0U) {
					r->rd_ops++;
					r->rd_bytes += batch_rd_bytes;
				} else {
					r->wr_ops++;
					r->wr_bytes += batch_wr_bytes;
				}
			}
			if (res[0] != 0U ||
			    (direction != 0U && r->iovec_logged < 2U)) {
				r->iovec_logged++;
				snprintf(lbuf, sizeof(lbuf),
				    "mpss-m1:   rmtfs[%s]: %s \"%s\" (ents=%u sec=%u phys=0x%x bytes=%llu rc=%u)\n",
				    vf->use_efs ? "EFS-RAM" : "ZERO-RAM",
				    direction == 0U ? "READ" : "WRITE(RAM-only)",
				    vf->path, count, first_sec, first_phys,
				    (unsigned long long)total_bytes, res[0]);
				m1_log_line(r->ops.log, r->ops.ctx, lbuf);
			}
		}
		(void)m1_tlv_put_result(out, sizeof(out), &pos, res[0], res[1]);
		if (m1_send_qmi(r->ops.tx, r->ops.ctx, QRTR_LOCAL_PORT_RMTFS, src_node, src_port,
		    QMI_FLAG_RESP, txn, msg_id, out, pos) != 0) {
			r->tx_errs++;
		}
		return;
	}

	if (msg_id == QMI_RMTFS_GET_DEV_ERROR) {
		uint8_t status = 0U;
		(void)m1_tlv_put_result(out, sizeof(out), &pos, 0U, 0U);
		(void)m1_tlv_put(out, sizeof(out), &pos, 0x10U, &status, sizeof(status));
		if (m1_send_qmi(r->ops.tx, r->ops.ctx, QRTR_LOCAL_PORT_RMTFS, src_node, src_port,
		    QMI_FLAG_RESP, txn, msg_id, out, pos) != 0) {
			r->tx_errs++;
		}
		return;
	}

	r->errs++;
	(void)m1_tlv_put_result(out, sizeof(out), &pos, 1U, 1U);
	if (m1_send_qmi(r->ops.tx, r->ops.ctx, QRTR_LOCAL_PORT_RMTFS, src_node, src_port,
	    QMI_FLAG_RESP, txn, msg_id, out, pos) != 0) {
		r->tx_errs++;
	}
}

/* ---- 3. M1 SSREQ server (QRTR svc 53, v1 inst 16) ---- */

struct mpss_m1_ssreq {
	mpss_m1_qmi_tx_fn tx;
	mpss_m1_log_fn    log;
	void             *ctx;
	uint32_t          rx_cnt;
	uint32_t          sys_denied_cnt;
	uint32_t          periph_restart_cnt;
	bool              periph_restart_req;
	uint32_t          last_client_id;
	uint32_t          last_reason;
	uint16_t          ind_txn;
	uint64_t          rx_elapsed_ms;
};

static void
mpss_m1_ssreq_init(struct mpss_m1_ssreq *s, mpss_m1_qmi_tx_fn tx, mpss_m1_log_fn log, void *ctx)
{
	memset(s, 0, sizeof(*s));
	s->tx = tx;
	s->log = log;
	s->ctx = ctx;
}

static void
mpss_m1_ssreq_handle_req(struct mpss_m1_ssreq *s, uint32_t src_node, uint32_t src_port,
    uint16_t txn, uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len)
{
	uint8_t out[64];
	uint32_t pos = 7U;
	const uint8_t *v = NULL;
	uint16_t vl = 0U;
	uint32_t ss_cid = 0U, res_code = 0U;
	uint32_t ind_status = QMI_SSREQ_STATUS_NOT_SERVED;
	bool has_res_tlv = false;
	char hexbuf[52];
	char lbuf[256];

	if (s == NULL) {
		return;
	}
	s->rx_cnt++;
	if (m1_tlv_find(tlvs, tlv_len, 0x01U, &v, &vl) && vl >= 4U) {
		memcpy(&ss_cid, v, 4U);
	}
	if (m1_tlv_find(tlvs, tlv_len, 0x10U, &v, &vl) && vl >= 4U) {
		memcpy(&res_code, v, 4U);
		has_res_tlv = true;
	}
	s->last_client_id = ss_cid;
	s->last_reason = res_code;

	/* Bounded zero-PII hex dump of small numeric SSREQ TLVs (<=24 B) */
	{
		static const char k_hex[] = "0123456789abcdef";
		uint32_t hlim = (tlvs != NULL) ? ((tlv_len < 24U) ? tlv_len : 24U) : 0U;
		uint32_t hpos = 0U;
		for (uint32_t hi = 0U; hi < hlim && hpos + 2U < (uint32_t)sizeof(hexbuf); hi++) {
			hexbuf[hpos++] = k_hex[tlvs[hi] >> 4];
			hexbuf[hpos++] = k_hex[tlvs[hi] & 0x0FU];
		}
		hexbuf[hpos] = '\0';
	}

	if (msg_id == QMI_SSREQ_SYSTEM_SHUTDOWN || msg_id == QMI_SSREQ_SYSTEM_RESTART) {
		s->sys_denied_cnt++;
		ind_status = QMI_SSREQ_STATUS_NOT_SERVED;
		snprintf(lbuf, sizeof(lbuf),
		    "mpss-m1:   ssreq %s (src=%u:%u cid=%u reason=0x%x has_res=%u tlv=%u hex=%s) -> NOT_SERVED (host reboot refused)\n",
		    msg_id == QMI_SSREQ_SYSTEM_SHUTDOWN ? "SYSTEM_SHUTDOWN" : "SYSTEM_RESTART",
		    src_node, src_port, ss_cid, res_code, has_res_tlv ? 1U : 0U, tlv_len,
		    hexbuf[0] != '\0' ? hexbuf : "-");
		m1_log_line(s->log, s->ctx, lbuf);
	} else if (msg_id == QMI_SSREQ_PERIPHERAL_RESTART) {
		s->periph_restart_cnt++;
		s->periph_restart_req = true;
		ind_status = QMI_SSREQ_STATUS_SERVED;
		snprintf(lbuf, sizeof(lbuf),
		    "mpss-m1:   ssreq PERIPHERAL_RESTART (+%llu ms, src=%u:%u cid=%u reason=0x%x has_res=%u tlv=%u hex=%s) -> SERVED (queuing bounded SSR)\n",
		    (unsigned long long)s->rx_elapsed_ms, src_node, src_port, ss_cid, res_code,
		    has_res_tlv ? 1U : 0U, tlv_len, hexbuf[0] != '\0' ? hexbuf : "-");
		m1_log_line(s->log, s->ctx, lbuf);
	} else {
		(void)m1_tlv_put_result(out, sizeof(out), &pos, 1U, 1U);
		(void)m1_send_qmi(s->tx, s->ctx, QRTR_LOCAL_PORT_SSREQ, src_node, src_port,
		    QMI_FLAG_RESP, txn, msg_id, out, pos);
		return;
	}

	/* 1. Immediate RESP acknowledging receipt */
	(void)m1_tlv_put_result(out, sizeof(out), &pos, 0U, 0U);
	(void)m1_send_qmi(s->tx, s->ctx, QRTR_LOCAL_PORT_SSREQ, src_node, src_port,
	    QMI_FLAG_RESP, txn, msg_id, out, pos);

	/* 2. Immediate IND carrying SERVED / NOT_SERVED status so MPSS never blocks */
	pos = 7U;
	(void)m1_tlv_put_u32(out, sizeof(out), &pos, 0x01U, ind_status);
	(void)m1_send_qmi(s->tx, s->ctx, QRTR_LOCAL_PORT_SSREQ, src_node, src_port,
	    QMI_FLAG_IND, ++s->ind_txn, msg_id, out, pos);
}

/* ---- 4. M1 SERVREG_NOTIF client (QRTR svc 66, v1 inst 180) ---- */

struct mpss_m1_servreg {
	mpss_m1_qmi_tx_fn tx;
	mpss_m1_log_fn    log;
	void             *ctx;
	bool              found;
	bool              reg_sent;
	bool              registered;
	uint32_t          node;
	uint32_t          port;
	uint16_t          txn;
	uint32_t          pd_state;
	uint32_t          ind_cnt;
	uint32_t          ack_cnt;
};

static void
mpss_m1_servreg_init(struct mpss_m1_servreg *sr, mpss_m1_qmi_tx_fn tx, mpss_m1_log_fn log, void *ctx)
{
	memset(sr, 0, sizeof(*sr));
	sr->tx = tx;
	sr->log = log;
	sr->ctx = ctx;
	sr->pd_state = QMI_SERVREG_STATE_UNINIT;
}

static int
mpss_m1_servreg_register(struct mpss_m1_servreg *sr, const char *service_path)
{
	uint8_t out[96];
	uint32_t pos = 7U;
	uint8_t enable = 1U;
	size_t plen;

	if (!sr->found || service_path == NULL) {
		return ENOENT;
	}
	plen = strlen(service_path);
	if (plen == 0U || plen > 64U) {
		return EINVAL;
	}
	if (!m1_tlv_put(out, sizeof(out), &pos, 0x01U, &enable, 1U) ||
	    !m1_tlv_put(out, sizeof(out), &pos, 0x02U, service_path, (uint16_t)plen)) {
		return ENOBUFS;
	}
	sr->reg_sent = true;
	return m1_send_qmi(sr->tx, sr->ctx, QRTR_LOCAL_PORT_SERVREG, sr->node, sr->port,
	    QMI_FLAG_REQ, ++sr->txn, QMI_SERVREG_REGISTER_REQ, out, pos);
}

static void
mpss_m1_servreg_handle_rx(struct mpss_m1_servreg *sr, uint32_t src_node, uint32_t src_port,
    uint8_t flags, uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len)
{
	const uint8_t *v = NULL;
	uint16_t vl = 0U;
	char lbuf[160];

	if (sr == NULL) {
		return;
	}
	if (flags == QMI_FLAG_RESP && msg_id == QMI_SERVREG_REGISTER_REQ) {
		/* Fail-closed: require an explicit QMI result TLV (0x02, >=4B) with res==0 before marking registered */
		uint16_t res = 1U, err = 2U;
		if (m1_tlv_find(tlvs, tlv_len, 0x02U, &v, &vl) && vl >= 4U) {
			res = (uint16_t)v[0] | ((uint16_t)v[1] << 8);
			err = (uint16_t)v[2] | ((uint16_t)v[3] << 8);
		}
		if (res == 0U) {
			sr->registered = true;
			if (m1_tlv_find(tlvs, tlv_len, 0x10U, &v, &vl) && vl >= 4U) {
				memcpy(&sr->pd_state, v, 4U);
			}
		} else {
			snprintf(lbuf, sizeof(lbuf),
			    "mpss-m1:   servreg_notif REGISTER error res=%u err=%u\n", res, err);
			m1_log_line(sr->log, sr->ctx, lbuf);
		}
		return;
	}

	if (flags == QMI_FLAG_IND && msg_id == QMI_SERVREG_STATE_IND) {
		uint32_t st = QMI_SERVREG_STATE_UNINIT;
		const uint8_t *path_v = NULL;
		uint16_t path_l = 0U;
		uint16_t ind_txn = 0U;
		char clean[65] = { 0 };
		uint8_t ack[96];
		uint32_t pos = 7U;

		sr->ind_cnt++;
		if (m1_tlv_find(tlvs, tlv_len, 0x01U, &v, &vl) && vl >= 4U) {
			memcpy(&st, v, 4U);
			sr->pd_state = st;
		}
		if (m1_tlv_find(tlvs, tlv_len, 0x02U, &path_v, &path_l) && path_l > 0U) {
			m1_sanitize_str(clean, sizeof(clean), path_v, path_l);
		}
		if (m1_tlv_find(tlvs, tlv_len, 0x03U, &v, &vl) && vl >= 2U) {
			ind_txn = (uint16_t)v[0] | ((uint16_t)v[1] << 8);
		}
		/* Immediately ACK STATE_UPDATED_IND so MPSS PD notification never stalls */
		if (path_v != NULL && path_l > 0U && path_l <= 64U) {
			uint8_t txn_le[2] = { (uint8_t)(ind_txn & 0xFFU), (uint8_t)(ind_txn >> 8) };
			if (m1_tlv_put(ack, sizeof(ack), &pos, 0x01U, path_v, path_l) &&
			    m1_tlv_put(ack, sizeof(ack), &pos, 0x02U, txn_le, sizeof(txn_le))) {
				if (m1_send_qmi(sr->tx, sr->ctx, QRTR_LOCAL_PORT_SERVREG, src_node, src_port,
				    QMI_FLAG_REQ, ++sr->txn, QMI_SERVREG_SET_ACK_REQ, ack, pos) == 0) {
					sr->ack_cnt++;
				}
			}
		}
		snprintf(lbuf, sizeof(lbuf),
		    "mpss-m1:   servreg_notif IND path=\"%s\" state=0x%x txn=%u -> ACK#%u\n",
		    clean[0] ? clean : "?", st, ind_txn, sr->ack_cnt);
		m1_log_line(sr->log, sr->ctx, lbuf);
	}
}

/* ---- 5. DMS read-only OP_MODE decoder (0x002D; zero IMEI/ICCID, zero SET_OPERATING_MODE) ---- */

struct mpss_m1_dms_op_info {
	bool     ok;
	uint16_t qmi_res;
	uint16_t qmi_err;
	int32_t  op_mode;
	bool     has_offline_reason;
	uint16_t offline_reason;
	bool     has_hw_restricted;
	uint8_t  hw_restricted;
};

static const char *
mpss_m1_dms_op_name(int32_t op)
{
	switch (op) {
	case 0: return "ONLINE";
	case 1: return "LOW_POWER";
	case 2: return "FTM";
	case 3: return "OFFLINE";
	case 4: return "RESETTING";
	case 5: return "SHUTTING_DOWN";
	case 6: return "PERSISTENT_LPM";
	case 7: return "MODE_ONLY_LPM";
	default: return "UNKNOWN";
	}
}

static bool
mpss_m1_dms_parse_op_mode(const uint8_t *tlvs, uint32_t tlv_len, struct mpss_m1_dms_op_info *out)
{
	const uint8_t *v = NULL;
	uint16_t vl = 0U;

	if (out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	out->op_mode = -1;
	/* Fail-closed: QMI RESP must carry a valid 4-byte result TLV (0x02) with qmi_res==0 */
	if (!m1_tlv_find(tlvs, tlv_len, 0x02U, &v, &vl) || vl < 4U) {
		out->qmi_res = 1U;
		out->qmi_err = 2U;
		return false;
	}
	out->qmi_res = (uint16_t)v[0] | ((uint16_t)v[1] << 8);
	out->qmi_err = (uint16_t)v[2] | ((uint16_t)v[3] << 8);
	if (out->qmi_res != 0U) {
		return false;
	}
	if (!m1_tlv_find(tlvs, tlv_len, 0x01U, &v, &vl) || vl < 1U) {
		return false;
	}
	out->op_mode = (int32_t)v[0];
	out->ok = true;
	if (m1_tlv_find(tlvs, tlv_len, 0x10U, &v, &vl) && vl >= 2U) {
		out->has_offline_reason = true;
		out->offline_reason = (uint16_t)v[0] | ((uint16_t)v[1] << 8);
	}
	if (m1_tlv_find(tlvs, tlv_len, 0x11U, &v, &vl) && vl >= 1U) {
		out->has_hw_restricted = true;
		out->hw_restricted = v[0];
	}
	return true;
}

/* ---- P0-3 Screen-Off Resident Idle Backoff Cadence (pure-logic, host-testable, FP_ARITH=0) ---- */

#define MPSS_M1_DARK_IDLE_STREAK    50U
#define MPSS_M1_SLEEP_BUSY_MS       1U
#define MPSS_M1_SLEEP_IDLE_MS       5U
#define MPSS_M1_SLEEP_DARK_MS       30U
#define MPSS_M1_SLEEP_DARK_IRQ_MS   80U
#define MPSS_M1_SMP2P_IPA_MS        10ULL
#define MPSS_M1_SMP2P_DARK_MS       80ULL
#define MPSS_M1_SMP2P_NOIPA_MS      100ULL

struct mpss_m1_idle_state {
	uint32_t dark_idle_streak;
	bool     dark_backoff;
};

static inline void
mpss_m1_idle_reset(struct mpss_m1_idle_state *st)
{
	if (st != NULL) {
		st->dark_idle_streak = 0U;
		st->dark_backoff = false;
	}
}

/*
 * Decide resident event-loop sleep duration (1/5/30 ms) and SMP2P poll interval (10/80/100 ms):
 *   - Enters 30 ms (33 Hz) idle sleep & 80 ms SMP2P poll ONLY after >= 50 consecutive
 *     fully idle rounds while the panel is off and initial bring-up/smoke are settled.
 *   - Any GLINK/QMI/IPA/GPS activity, pending TFTP, queued GLINK RX bytes, external TX
 *     wakeup, or screen-on immediately resets dark_idle_streak=0 and restores low latency.
 */
static inline uint32_t
mpss_m1_idle_step(struct mpss_m1_idle_state *st, bool panel_dark, bool allow_dark,
    bool did_work, bool tftp_pending, uint32_t gl_rx_bytes, uint32_t gl_msg_min,
    bool woken, bool ipa_hw_started, uint64_t *smp2p_interval_ms_out)
{
	bool busy = did_work || tftp_pending || (gl_rx_bytes >= gl_msg_min);
	uint32_t wait_ms;

	if (st == NULL) {
		if (smp2p_interval_ms_out != NULL) {
			*smp2p_interval_ms_out = ipa_hw_started ? MPSS_M1_SMP2P_IPA_MS : MPSS_M1_SMP2P_NOIPA_MS;
		}
		return busy ? MPSS_M1_SLEEP_BUSY_MS : MPSS_M1_SLEEP_IDLE_MS;
	}

	if (!panel_dark || !allow_dark || busy || gl_rx_bytes != 0U || woken) {
		st->dark_idle_streak = 0U;
		st->dark_backoff = false;
		wait_ms = busy ? MPSS_M1_SLEEP_BUSY_MS : MPSS_M1_SLEEP_IDLE_MS;
	} else {
		if (st->dark_idle_streak < MPSS_M1_DARK_IDLE_STREAK) {
			st->dark_idle_streak++;
		}
		st->dark_backoff = (st->dark_idle_streak >= MPSS_M1_DARK_IDLE_STREAK);
		wait_ms = st->dark_backoff ? MPSS_M1_SLEEP_DARK_MS : MPSS_M1_SLEEP_IDLE_MS;
	}

	if (smp2p_interval_ms_out != NULL) {
		if (!ipa_hw_started) {
			*smp2p_interval_ms_out = MPSS_M1_SMP2P_NOIPA_MS;
		} else if (st->dark_backoff) {
			*smp2p_interval_ms_out = MPSS_M1_SMP2P_DARK_MS;
		} else {
			*smp2p_interval_ms_out = MPSS_M1_SMP2P_IPA_MS;
		}
	}
	return wait_ms;
}

/*
 * When hardware GSI SPI 432 (INTID 464) is armed before sleeping in screen-off dark_backoff,
 * relax fallback poll timeout from 30 ms -> 80 ms (matching SMP2P dark cadence) while incoming
 * IPA RX packets still wake mpss_m1_run in <1 ms via hard IRQ.
 */
static inline uint32_t
mpss_m1_idle_wait_with_irq(uint32_t base_wait_ms, bool dark_backoff, bool gsi_irq_armed)
{
	if (dark_backoff && gsi_irq_armed && base_wait_ms == MPSS_M1_SLEEP_DARK_MS) {
		return MPSS_M1_SLEEP_DARK_IRQ_MS;
	}
	return base_wait_ms;
}

/* ---- Wave 25: Automatic bb=0/bb=1 EFS LUN 5 read-only SHA-256 verification scheduler (pure-logic) ---- */

#define MPSS_EFS_VERIFY_BB_POST_WRITE_MS    2000ULL
#define MPSS_EFS_VERIFY_BB_FALLBACK_MS      8000ULL
#define MPSS_EFS_VERIFY_SOAK_COOLDOWN_MS    300000ULL

enum mpss_efs_verify_reason {
	MPSS_EFS_VERIFY_NONE            = 0,
	MPSS_EFS_VERIFY_POST_ONLINE     = 1,
	MPSS_EFS_VERIFY_POST_WRITE_SOAK = 2,
};

struct mpss_efs_verify_sched {
	bool     online_seen;
	bool     post_online_done;
	uint64_t online_seen_ms;
	uint64_t last_verify_ms;
	uint32_t last_verified_wr_ops;
	uint32_t last_verified_dirty_mask;
	uint32_t runs_ok;
	uint32_t runs_err;
};

static inline void
mpss_efs_verify_sched_reset(struct mpss_efs_verify_sched *s)
{
	if (s != NULL) {
		memset(s, 0, sizeof(*s));
	}
}

/*
 * Decide when to run read-only physical LUN 5 SHA-256 verification (ZERO LUN 5 writes):
 *   - Runs for BOTH bb=0 (M2 standalone) and bb=1 (CommCenter virtual baseband bridge),
 *     fixing the live bug where bb=1 yielded QMI before post-online verify and left
 *     kern.hakios_bb_efs verify_ok=0 / hw.nx789j_mpss_m1 efs(rdy=1,vrc=-1).
 *   - Never triggers while panel_dark is true or smoke test is active (zero dark wakeups).
 *   - In bb=1 mode, defers post-online verify by 2 s once rmtfs writes / dirty_mask appear
 *     (or 8 s fallback) so the +4.8 s boot critical path stays untouched.
 *   - After post-online verify, re-verifies on new RAM shadow writes with a 5-min cooldown.
 */
static inline enum mpss_efs_verify_reason
mpss_efs_verify_should_run(struct mpss_efs_verify_sched *s, bool efs_ready,
    bool bb_bridge_active, bool dms_online, bool panel_dark, bool smoke_idle,
    uint32_t rmtfs_wr_ops, uint32_t efs_dirty_mask, uint64_t cur_ms)
{
	if (s == NULL || !efs_ready || !dms_online || panel_dark || !smoke_idle) {
		return MPSS_EFS_VERIFY_NONE;
	}
	if (!s->online_seen) {
		s->online_seen = true;
		s->online_seen_ms = cur_ms;
	}
	if (!s->post_online_done) {
		if (!bb_bridge_active) {
			return MPSS_EFS_VERIFY_POST_ONLINE;
		}
		uint64_t el = (cur_ms >= s->online_seen_ms) ? (cur_ms - s->online_seen_ms) : 0ULL;
		if (((rmtfs_wr_ops > 0U || efs_dirty_mask != 0U) &&
		     el >= MPSS_EFS_VERIFY_BB_POST_WRITE_MS) ||
		    el >= MPSS_EFS_VERIFY_BB_FALLBACK_MS) {
			return MPSS_EFS_VERIFY_POST_ONLINE;
		}
		return MPSS_EFS_VERIFY_NONE;
	}
	bool dirty_delta = (rmtfs_wr_ops != s->last_verified_wr_ops) ||
	    (efs_dirty_mask != s->last_verified_dirty_mask);
	if (dirty_delta && cur_ms >= s->last_verify_ms &&
	    (cur_ms - s->last_verify_ms) >= MPSS_EFS_VERIFY_SOAK_COOLDOWN_MS) {
		return MPSS_EFS_VERIFY_POST_WRITE_SOAK;
	}
	return MPSS_EFS_VERIFY_NONE;
}

static inline void
mpss_efs_verify_record(struct mpss_efs_verify_sched *s, enum mpss_efs_verify_reason reason,
    int32_t rc, uint32_t rmtfs_wr_ops, uint32_t efs_dirty_mask, uint64_t cur_ms)
{
	if (s == NULL) {
		return;
	}
	if (reason == MPSS_EFS_VERIFY_POST_ONLINE) {
		s->post_online_done = true;
	}
	s->last_verify_ms = cur_ms;
	s->last_verified_wr_ops = rmtfs_wr_ops;
	s->last_verified_dirty_mask = efs_dirty_mask;
	if (rc == 0) {
		s->runs_ok++;
	} else {
		s->runs_err++;
	}
}

/* ---- v23 IPA RPMh Clock Vote Fix (IP0/CN0) & Screen-Off Idle BCM Downscaling (pure-logic) ---- */

#define MPSS_IPA_PM_IDLE_HOLD_MS    2000ULL
#define MPSS_IPA_CN0_ENABLE_VOTE    1U      /* SM8750 bcm_cn0.enable_mask = BIT(0) */
#define MPSS_IPA_IP0_FALLBACK_VOTE  120U    /* 120 MHz @ 1 MHz/step */
#define MPSS_IPA_BCM_VOTE_MAX       0x3FFFU /* 14-bit BCM_TCS_CMD_VOTE_MASK */

/*
 * Convert an RPMh BCM clock frequency (Hz) to the kbps argument expected by hakios_rpmh_bcm_kbps().
 * Upstream Linux drivers/clk/qcom/clk-rpmh.c scales cmd_db aux.unit (kHz) by 1000 to Hz:
 *   vote = rate_hz / (aux_unit_khz * 1000) = ((rate_hz / 1,000,000) * 1000) / aux_unit_khz
 * Passing (rate_hz / 1000) previously multiplied by 1000 again and overflowed IP0 to 16383 (MAX TURBO).
 */
static inline uint64_t
mpss_ipa_clk_bcm_kbps_arg(uint64_t rate_hz)
{
	if (rate_hz == 0ULL) {
		return 0ULL;
	}
	uint64_t mhz = rate_hz / 1000000ULL;
	return (mhz == 0ULL) ? 1ULL : mhz;
}

static inline uint32_t
mpss_ipa_clk_bcm_vote(uint64_t rate_hz, uint32_t cmd_db_unit_khz)
{
	if (rate_hz == 0ULL || cmd_db_unit_khz == 0U) {
		return 0U;
	}
	uint64_t unit_hz = (uint64_t)cmd_db_unit_khz * 1000ULL;
	uint64_t v = rate_hz / unit_hz;
	if (v == 0ULL) {
		v = 1ULL;
	}
	return (v > MPSS_IPA_BCM_VOTE_MAX) ? MPSS_IPA_BCM_VOTE_MAX : (uint32_t)v;
}

enum mpss_ipa_pm_action {
	MPSS_IPA_PM_NOOP = 0,
	MPSS_IPA_PM_ENTER_DARK_IDLE = 1,
	MPSS_IPA_PM_EXIT_DARK_IDLE = 2,
};

struct mpss_ipa_pm_state {
	bool     dark_idle;
	uint64_t last_activity_ms;
	uint32_t enter_cnt;
	uint32_t exit_cnt;
};

static inline void
mpss_ipa_pm_reset(struct mpss_ipa_pm_state *pm, uint64_t now)
{
	if (pm != NULL) {
		pm->dark_idle = false;
		pm->last_activity_ms = now;
	}
}

/*
 * Safe screen-off IPA interconnect (SN0/SH0/MC0) power-management state machine:
 *   - Enters DARK_IDLE (drops SN0/SH0/MC0 on HAKIOS_RPMH_CLIENT_IPA only; IP0 & CN0 remain ON)
 *     after >= 2000 ms of continuous dark_backoff idle with zero IPA/GLINK/QMI/smoke activity.
 *   - Immediately exits DARK_IDLE upon screen-on, any IPA TX/RX/GSI-IRQ/GLINK wakeup, or teardown.
 */
static inline enum mpss_ipa_pm_action
mpss_ipa_pm_eval(struct mpss_ipa_pm_state *pm, bool pm_enabled, bool ipa_hw_started,
    bool panel_dark, bool allow_dark, bool dark_backoff, bool had_activity, uint64_t now)
{
	if (pm == NULL) {
		return MPSS_IPA_PM_NOOP;
	}
	if (!pm_enabled || !ipa_hw_started) {
		if (pm->dark_idle) {
			return MPSS_IPA_PM_EXIT_DARK_IDLE;
		}
		return MPSS_IPA_PM_NOOP;
	}
	if (!panel_dark || !allow_dark || !dark_backoff || had_activity) {
		pm->last_activity_ms = now;
		if (pm->dark_idle) {
			return MPSS_IPA_PM_EXIT_DARK_IDLE;
		}
		return MPSS_IPA_PM_NOOP;
	}
	if (pm->last_activity_ms == 0ULL) {
		pm->last_activity_ms = now;
		return MPSS_IPA_PM_NOOP;
	}
	if (!pm->dark_idle && now >= pm->last_activity_ms &&
	    (now - pm->last_activity_ms) >= MPSS_IPA_PM_IDLE_HOLD_MS) {
		return MPSS_IPA_PM_ENTER_DARK_IDLE;
	}
	return MPSS_IPA_PM_NOOP;
}

/* ---- Wave 6: Upstream-First MPSS Proxy Vote Drop, CE0 Lifecycle & Bounded SSR Policy (pure-logic) ---- */

#define MPSS_PROXY_CX                   (1U << 0)
#define MPSS_PROXY_MSS                  (1U << 1)
#define MPSS_PROXY_MC0                  (1U << 2)
#define MPSS_PROXY_SH0                  (1U << 3)
#define MPSS_PROXY_CE0                  (1U << 4)
#define MPSS_PROXY_ALL                  (MPSS_PROXY_CX | MPSS_PROXY_MSS | MPSS_PROXY_MC0 | MPSS_PROXY_SH0 | MPSS_PROXY_CE0)
#define MPSS_PROXY_BOOT_KBPS            1600000ULL /* Upstream SM8750 rproc_ddr / crypto_ddr boot bandwidth */
#define MPSS_PROXY_BW_FALLBACK_VOTE     0x1000U
#define MPSS_PROXY_DROP_RETRY_MS        250ULL
#define MPSS_PROXY_HANDOVER_FALLBACK_MS 10000ULL   /* Matches upstream Linux Q6V5_HANDOVER_TIMEOUT (10 s) */
#define MPSS_SMP2P_MASK_FATAL           (1U << 0)
#define MPSS_SMP2P_MASK_READY           (1U << 1)
#define MPSS_SMP2P_MASK_HANDOVER        (1U << 2)

static inline uint32_t
mpss_proxy_bcm_vote_or_fallback(uint32_t kbps_vote)
{
	if (kbps_vote == 0U) {
		return MPSS_PROXY_BW_FALLBACK_VOTE;
	}
	return (kbps_vote > MPSS_IPA_BCM_VOTE_MAX) ? MPSS_IPA_BCM_VOTE_MAX : kbps_vote;
}

/*
 * Clear ONLY proxy bits whose RPMh unvote call succeeded, preserving failed bits in *held_mask
 * so the resident loop / teardown retries them instead of leaking CX TURBO / MSS NOM_L1 / CE0.
 */
static inline void
mpss_proxy_apply_drop_result(uint32_t *held_mask, uint32_t req_bits, uint32_t ok_bits,
    uint32_t *dropped_out, uint32_t *failed_out)
{
	uint32_t cur = (held_mask != NULL) ? (*held_mask & MPSS_PROXY_ALL) : 0U;
	uint32_t attempted = cur & req_bits;
	uint32_t dropped = attempted & ok_bits;
	uint32_t failed = attempted & ~ok_bits;

	if (held_mask != NULL) {
		*held_mask = cur & ~dropped;
	}
	if (dropped_out != NULL) {
		*dropped_out = dropped;
	}
	if (failed_out != NULL) {
		*failed_out = failed;
	}
}

enum mpss_proxy_action {
	MPSS_PROXY_ACT_NONE = 0,
	MPSS_PROXY_ACT_DROP_CE0_POST_AUTH = 1,
	MPSS_PROXY_ACT_DROP_ALL_HANDOVER = 2,
	MPSS_PROXY_ACT_DROP_ALL_FALLBACK = 3,
};

struct mpss_proxy_tracker {
	uint32_t held_mask;
	bool     handover_seen;
	bool     fallback_dropped;
	uint64_t ready_ms_ts;
	uint64_t last_drop_try_ms;
	uint32_t drop_retries;
	uint32_t drop_failures;
	uint32_t ce0_shutdown_brackets;
};

static inline void
mpss_proxy_tracker_begin_attempt(struct mpss_proxy_tracker *st)
{
	if (st == NULL) {
		return;
	}
	st->handover_seen = false;
	st->fallback_dropped = false;
	st->ready_ms_ts = 0ULL;
	st->last_drop_try_ms = 0ULL;
}

/*
 * Upstream Linux qcom_q6v5_pas.c / qcom_q6v5.c handover proxy release state machine:
 *   1. Never treat HANDOVER as valid if FATAL is also set (crash path owns teardown drop).
 *   2. Once (smp2p_val & (HANDOVER | FATAL)) == HANDOVER, drop all held proxy votes immediately,
 *      retrying any transient RPMh-busy residual bits every >= 250 ms until held_mask == 0.
 *   3. Once READY is observed without HANDOVER yet, drop crypto_ddr (CE0) immediately since TZ
 *      PAS authentication is already complete.
 *   4. Safety fallback: if READY && GLINK open && !FATAL for >= 10 s without HANDOVER bit,
 *      drop remaining proxy votes so CX/MSS/MC0/SH0 cannot remain permanently pinned.
 */
static inline enum mpss_proxy_action
mpss_proxy_handover_eval(struct mpss_proxy_tracker *st, uint32_t smp2p_val,
    bool ready_seen, bool glink_open, uint64_t now)
{
	if (st == NULL || (st->held_mask & MPSS_PROXY_ALL) == 0U) {
		return MPSS_PROXY_ACT_NONE;
	}
	if ((smp2p_val & MPSS_SMP2P_MASK_FATAL) != 0U) {
		return MPSS_PROXY_ACT_NONE;
	}
	bool ho_now = ((smp2p_val & (MPSS_SMP2P_MASK_HANDOVER | MPSS_SMP2P_MASK_FATAL)) ==
	    MPSS_SMP2P_MASK_HANDOVER);
	if (ho_now || st->handover_seen) {
		if (!st->handover_seen) {
			st->handover_seen = true;
			st->last_drop_try_ms = now;
			return MPSS_PROXY_ACT_DROP_ALL_HANDOVER;
		}
		if (st->last_drop_try_ms == 0ULL ||
		    (now >= st->last_drop_try_ms && (now - st->last_drop_try_ms) >= MPSS_PROXY_DROP_RETRY_MS)) {
			st->last_drop_try_ms = now;
			st->drop_retries++;
			return MPSS_PROXY_ACT_DROP_ALL_HANDOVER;
		}
		return MPSS_PROXY_ACT_NONE;
	}
	if (!ready_seen) {
		return MPSS_PROXY_ACT_NONE;
	}
	if (st->ready_ms_ts == 0ULL) {
		st->ready_ms_ts = now;
	}
	if (glink_open && now >= st->ready_ms_ts &&
	    (now - st->ready_ms_ts) >= MPSS_PROXY_HANDOVER_FALLBACK_MS) {
		if (!st->fallback_dropped) {
			st->fallback_dropped = true;
			st->last_drop_try_ms = now;
			return MPSS_PROXY_ACT_DROP_ALL_FALLBACK;
		}
		if (st->last_drop_try_ms == 0ULL ||
		    (now >= st->last_drop_try_ms && (now - st->last_drop_try_ms) >= MPSS_PROXY_DROP_RETRY_MS)) {
			st->last_drop_try_ms = now;
			st->drop_retries++;
			return MPSS_PROXY_ACT_DROP_ALL_FALLBACK;
		}
		return MPSS_PROXY_ACT_NONE;
	}
	if ((st->held_mask & MPSS_PROXY_CE0) != 0U) {
		if (st->last_drop_try_ms == 0ULL ||
		    (now >= st->last_drop_try_ms && (now - st->last_drop_try_ms) >= MPSS_PROXY_DROP_RETRY_MS)) {
			st->last_drop_try_ms = now;
			return MPSS_PROXY_ACT_DROP_CE0_POST_AUTH;
		}
	}
	return MPSS_PROXY_ACT_NONE;
}

#ifndef MPSS_PAS_ACTIVE_CORE
#define MPSS_PAS_ACTIVE_CORE            (1U << 0)
#define MPSS_PAS_ACTIVE_DTB             (1U << 1)
#define MPSS_PAS_ACTIVE_IPA             (1U << 2)
#endif

static inline __attribute__((unused)) uint32_t
mpss_pas_active_mask_after_shutdown(uint32_t cur_mask, uint32_t active_bit, int32_t shutdown_eff)
{
	return (shutdown_eff == 0) ? (cur_mask & ~active_bit) : cur_mask;
}

/*
 * Upstream Linux qcom_q6v5.c stop boundary:
 *   - Hardware FATAL: never send SSCTL or SMP2P STOP_REQ to a crashed Q6.
 *   - Orderly shutdown OR host-side GLINK-broken fault with FATAL clear: try bounded SMP2P STOP_REQ
 *     before PAS_SHUTDOWN so Q6 can flush cleanly when still responsive.
 */
static inline bool
mpss_ssr_should_try_smp2p_stop(int32_t ready_ms, bool fatal, bool crashed,
    bool glink_broken, bool ssctl_acked)
{
	if (ready_ms < 0 || fatal || ssctl_acked) {
		return false;
	}
	return (!crashed) || glink_broken;
}

#define MPSS_SSR_HEALTHY_UPTIME_MS      300000ULL /* 5 min healthy resident uptime resets burst window */
#define MPSS_SSR_TOTAL_CAP              16U       /* Absolute per-boot restart safety ceiling */
#define MPSS_SSR_BACKOFF_0_MS           500U
#define MPSS_SSR_BACKOFF_1_MS           1500U
#define MPSS_SSR_BACKOFF_MAX_MS         3000U

enum mpss_ssr_deny_reason {
	MPSS_SSR_ALLOW = 0,
	MPSS_SSR_DENY_STOP_REQ = 1,
	MPSS_SSR_DENY_NOT_READY = 2,
	MPSS_SSR_DENY_SHUTDOWN_FAIL = 3,
	MPSS_SSR_DENY_PAS_STILL_ACTIVE = 4,
	MPSS_SSR_DENY_DSM_UNASSIGN_FAIL = 5,
	MPSS_SSR_DENY_WINDOW_EXHAUSTED = 6,
	MPSS_SSR_DENY_TOTAL_CAP = 7,
};

struct mpss_ssr_tracker {
	uint32_t                  total_crashes;
	uint32_t                  ssreq_restarts;
	uint32_t                  total_restarts;
	uint32_t                  window_restarts;
	uint32_t                  healthy_resets;
	uint32_t                  last_backoff_ms;
	enum mpss_ssr_deny_reason last_deny;
};

static inline const char *
mpss_ssr_deny_name(enum mpss_ssr_deny_reason r)
{
	switch (r) {
	case MPSS_SSR_ALLOW:                  return "restarting";
	case MPSS_SSR_DENY_STOP_REQ:          return "halted(stop_req)";
	case MPSS_SSR_DENY_NOT_READY:         return "halted(not_ready)";
	case MPSS_SSR_DENY_SHUTDOWN_FAIL:     return "halted(pas_shutdown_err)";
	case MPSS_SSR_DENY_PAS_STILL_ACTIVE:  return "halted(pas_active)";
	case MPSS_SSR_DENY_DSM_UNASSIGN_FAIL: return "halted(dsm_unassign_err)";
	case MPSS_SSR_DENY_WINDOW_EXHAUSTED:  return "halted(window_limit)";
	case MPSS_SSR_DENY_TOTAL_CAP:         return "halted(total_cap)";
	default:                              return "halted";
	}
}

static inline void
mpss_ssr_tracker_reset(struct mpss_ssr_tracker *st)
{
	if (st != NULL) {
		memset(st, 0, sizeof(*st));
	}
}

static inline bool
mpss_ssr_policy_eval(struct mpss_ssr_tracker *st, bool crashed, bool fatal, bool ssreq_restart,
    int32_t ready_ms, uint64_t session_uptime_ms, int32_t shut_core, int32_t shut_dtb,
    bool pas_core_or_dtb_active, bool dsm_unassigned_ok, bool stop_req, uint32_t ssr_max,
    uint32_t *backoff_ms_out, enum mpss_ssr_deny_reason *deny_out)
{
	bool ssreq_only = ssreq_restart && !crashed && !fatal;
	enum mpss_ssr_deny_reason deny = MPSS_SSR_ALLOW;
	uint32_t backoff = 0U;

	if (st == NULL) {
		if (backoff_ms_out != NULL) *backoff_ms_out = 0U;
		if (deny_out != NULL) *deny_out = MPSS_SSR_DENY_STOP_REQ;
		return false;
	}
	if (ssreq_only) {
		st->ssreq_restarts++;
	} else {
		st->total_crashes++;
	}
	if (ready_ms >= 0 && session_uptime_ms >= MPSS_SSR_HEALTHY_UPTIME_MS &&
	    st->window_restarts > 0U) {
		st->window_restarts = 0U;
		st->healthy_resets++;
	}

	if (stop_req) {
		deny = MPSS_SSR_DENY_STOP_REQ;
	} else if (ready_ms < 0) {
		deny = MPSS_SSR_DENY_NOT_READY;
	} else if (shut_core != 0 || shut_dtb != 0) {
		deny = MPSS_SSR_DENY_SHUTDOWN_FAIL;
	} else if (pas_core_or_dtb_active) {
		deny = MPSS_SSR_DENY_PAS_STILL_ACTIVE;
	} else if (!dsm_unassigned_ok) {
		deny = MPSS_SSR_DENY_DSM_UNASSIGN_FAIL;
	} else if (st->window_restarts >= ssr_max) {
		deny = MPSS_SSR_DENY_WINDOW_EXHAUSTED;
	} else if (st->total_restarts >= MPSS_SSR_TOTAL_CAP) {
		deny = MPSS_SSR_DENY_TOTAL_CAP;
	}

	st->last_deny = deny;
	if (deny != MPSS_SSR_ALLOW) {
		st->last_backoff_ms = 0U;
		if (backoff_ms_out != NULL) *backoff_ms_out = 0U;
		if (deny_out != NULL) *deny_out = deny;
		return false;
	}

	if (ssreq_only || st->window_restarts == 0U) {
		backoff = MPSS_SSR_BACKOFF_0_MS;
	} else if (st->window_restarts == 1U) {
		backoff = MPSS_SSR_BACKOFF_1_MS;
	} else {
		backoff = MPSS_SSR_BACKOFF_MAX_MS;
	}
	st->window_restarts++;
	st->total_restarts++;
	st->last_backoff_ms = backoff;
	if (backoff_ms_out != NULL) *backoff_ms_out = backoff;
	if (deny_out != NULL) *deny_out = MPSS_SSR_ALLOW;
	return true;
}

/* ---- Wave 7: Dark-Screen Long-Soak SMEM/GLINK Zero-Leak & TFTP Reconnect Guard (pure-logic) ---- */

#define MPSS_GL_PARTIAL_TMO_MS          10000ULL  /* Reclaim abandoned GL_CMD_DATA_MORE fragments after 10 s */
#define MPSS_GL_TX_INTENT_STALE_MS      30000ULL  /* Flag unreturned remote TX intent after 30 s */
#define MPSS_GL_IREQ_MIN_NOFIT_MS       20ULL
#define MPSS_GL_IREQ_MIN_FITS_MS        50ULL
#define MPSS_GL_IREQ_MAX_MS             1000ULL

#define MPSS_TFTP_STUCK_FLUSH_MS        16000ULL  /* Flush stuck TFTP pending sessions (> 15 s RFC timeout) */
#define MPSS_TFTP_BO_0_MS               5U
#define MPSS_TFTP_BO_1_MS               20U
#define MPSS_TFTP_BO_2_MS               50U
#define MPSS_TFTP_BO_3_MS               150U
#define MPSS_TFTP_BO_MAX_MS             400U

static inline __attribute__((unused)) bool
mpss_gl_fifo_indices_valid(uint32_t head, uint32_t tail, uint32_t sz)
{
	return sz != 0U && head < sz && tail < sz;
}

/* Bounded exponential backoff for GL_CMD_INTENT_REQ so dark/congested periods never flood IPCC */
static inline uint64_t
mpss_gl_intent_req_backoff_ms(uint32_t streak, bool fits)
{
	static const uint16_t k_no_fit[5] = { 20U, 50U, 150U, 400U, 1000U };
	static const uint16_t k_fits[5]   = { 50U, 150U, 400U, 800U, 1000U };
	uint32_t idx = (streak > 4U) ? 4U : streak;
	return (uint64_t)(fits ? k_fits[idx] : k_no_fit[idx]);
}

static inline bool
mpss_gl_intent_req_should_send(uint64_t last_req_ms, uint32_t last_req_sz,
    uint32_t *streak_io, bool fits, uint32_t req_len, uint64_t now)
{
	uint32_t st = (streak_io != NULL) ? *streak_io : 0U;
	uint64_t gap = mpss_gl_intent_req_backoff_ms(st, fits);
	bool larger_unfit = (!fits && req_len > last_req_sz);
	bool due = (last_req_ms == 0ULL) ||
	    (now >= last_req_ms && (now - last_req_ms) >= gap);

	if (!due && !larger_unfit) {
		return false;
	}
	if (streak_io != NULL) {
		if (larger_unfit) {
			*streak_io = 1U;
		} else if (*streak_io < 8U) {
			(*streak_io)++;
		}
	}
	return true;
}

static inline bool
mpss_gl_partial_intent_is_stale(uint32_t fill, uint64_t frag_start_ms, uint64_t now)
{
	return fill > 0U && frag_start_ms != 0ULL && now >= frag_start_ms &&
	    (now - frag_start_ms) >= MPSS_GL_PARTIAL_TMO_MS;
}

static inline bool
mpss_gl_tx_intent_is_stale(bool there, bool in_use, uint64_t in_use_ms, uint64_t now)
{
	return there && in_use && in_use_ms != 0ULL && now >= in_use_ms &&
	    (now - in_use_ms) >= MPSS_GL_TX_INTENT_STALE_MS;
}

/* ---- Wave 11: Dark->Wake Burst GLINK TX Intent Starvation Self-Recovery (pure-logic) ---- */

#define MPSS_GL_TX_STARVE_MS            150ULL    /* Continuous EAGAIN >= 150 ms breaks TX intent starvation */
#define MPSS_GL_TX_WAKE_BOOST_MS        2000ULL   /* 2 s low-latency INTENT_REQ cap after dark->wake exit */
#define MPSS_GL_TX_WAKE_CAP_MS          50ULL     /* Max INTENT_REQ gap during wake-burst or starvation recovery */

struct mpss_gl_tx_starve_guard {
	uint64_t starve_since_ms;
	uint64_t last_wake_boost_ms;
	uint32_t eagain_burst;
	uint32_t wake_boosts;
	uint32_t starve_recoveries;
	uint32_t stale_tx_evictions;
};

static inline void
mpss_gl_tx_starve_reset(struct mpss_gl_tx_starve_guard *sg)
{
	if (sg != NULL) {
		memset(sg, 0, sizeof(*sg));
	}
}

/* Reset transient per-session timers across SSR while preserving monotonic lifetime counters */
static inline void
mpss_gl_tx_starve_reset_session(struct mpss_gl_tx_starve_guard *sg)
{
	if (sg != NULL) {
		sg->starve_since_ms = 0ULL;
		sg->last_wake_boost_ms = 0ULL;
		sg->eagain_burst = 0U;
	}
}

static inline void
mpss_gl_tx_starve_on_wake(struct mpss_gl_tx_starve_guard *sg, uint32_t *intent_req_streak_io, uint64_t now)
{
	if (intent_req_streak_io != NULL) {
		*intent_req_streak_io = 0U;
	}
	if (sg != NULL) {
		sg->last_wake_boost_ms = (now == 0ULL) ? 1ULL : now;
		sg->starve_since_ms = 0ULL;
		sg->eagain_burst = 0U;
		sg->wake_boosts++;
	}
}

static inline void
mpss_gl_tx_starve_on_tx_ok(struct mpss_gl_tx_starve_guard *sg)
{
	if (sg != NULL) {
		sg->starve_since_ms = 0ULL;
		sg->eagain_burst = 0U;
	}
}

static inline bool
mpss_gl_tx_starve_in_wake_boost(const struct mpss_gl_tx_starve_guard *sg, uint64_t now)
{
	return sg != NULL && sg->last_wake_boost_ms != 0ULL &&
	    now >= sg->last_wake_boost_ms &&
	    (now - sg->last_wake_boost_ms) < MPSS_GL_TX_WAKE_BOOST_MS;
}

static inline bool
mpss_gl_tx_starve_on_eagain(struct mpss_gl_tx_starve_guard *sg, uint64_t last_req_ms,
    uint32_t last_req_sz, uint32_t *streak_io, bool fits, uint32_t req_len, uint64_t now)
{
	bool in_boost = mpss_gl_tx_starve_in_wake_boost(sg, now);

	if (sg != NULL) {
		if (sg->starve_since_ms == 0ULL) {
			sg->starve_since_ms = (now == 0ULL) ? 1ULL : now;
		}
		if (sg->eagain_burst < UINT32_MAX) {
			sg->eagain_burst++;
		}
		if (now >= sg->starve_since_ms &&
		    (now - sg->starve_since_ms) >= MPSS_GL_TX_STARVE_MS) {
			bool gap_ok = (last_req_ms == 0ULL) ||
			    (now >= last_req_ms && (now - last_req_ms) >= MPSS_GL_TX_WAKE_CAP_MS);
			if (gap_ok) {
				if (streak_io != NULL) {
					*streak_io = 0U;
				}
				sg->starve_since_ms = (now == 0ULL) ? 1ULL : now;
				sg->eagain_burst = 0U;
				sg->starve_recoveries++;
				return true;
			}
		}
	}

	if (in_boost) {
		bool larger_unfit = (!fits && req_len > last_req_sz);
		uint64_t gap = mpss_gl_intent_req_backoff_ms(
		    (streak_io != NULL) ? *streak_io : 0U, fits);
		if (gap > MPSS_GL_TX_WAKE_CAP_MS) {
			gap = MPSS_GL_TX_WAKE_CAP_MS;
		}
		bool due = (last_req_ms == 0ULL) ||
		    (now >= last_req_ms && (now - last_req_ms) >= gap);
		if (!due && !larger_unfit) {
			return false;
		}
		if (streak_io != NULL) {
			if (larger_unfit) {
				*streak_io = 1U;
			} else if (*streak_io < 2U) {
				(*streak_io)++;
			}
		}
		return true;
	}

	return mpss_gl_intent_req_should_send(last_req_ms, last_req_sz, streak_io, fits, req_len, now);
}

static inline bool
mpss_gl_tx_stale_should_evict(bool there, bool in_use, uint64_t in_use_ms, uint64_t now)
{
	return mpss_gl_tx_intent_is_stale(there, in_use, in_use_ms, now);
}

enum mpss_tftp_guard_action {
	MPSS_TFTP_G_IDLE = 0,
	MPSS_TFTP_G_POLL = 1,
	MPSS_TFTP_G_DEFER = 2,
	MPSS_TFTP_G_FLUSH_RESET = 3,
};

struct mpss_tftp_guard {
	uint64_t last_progress_sig;
	uint64_t stall_since_ms;
	uint64_t next_poll_ms;
	uint32_t eagain_streak;
	uint32_t backoff_ms;
	uint32_t stalled_resets;
	uint32_t peer_resets;
};

static inline void
mpss_tftp_guard_reset_backoff(struct mpss_tftp_guard *g)
{
	if (g == NULL) {
		return;
	}
	g->stall_since_ms = 0ULL;
	g->next_poll_ms = 0ULL;
	g->eagain_streak = 0U;
	g->backoff_ms = 0U;
}

static inline void
mpss_tftp_guard_init(struct mpss_tftp_guard *g)
{
	if (g != NULL) {
		memset(g, 0, sizeof(*g));
	}
}

static inline uint32_t
mpss_tftp_guard_backoff_for_streak(uint32_t streak)
{
	static const uint16_t k_bo[5] = {
		MPSS_TFTP_BO_0_MS, MPSS_TFTP_BO_1_MS, MPSS_TFTP_BO_2_MS,
		MPSS_TFTP_BO_3_MS, MPSS_TFTP_BO_MAX_MS,
	};
	uint32_t idx = (streak > 4U) ? 4U : streak;
	return (uint32_t)k_bo[idx];
}

static inline enum mpss_tftp_guard_action
mpss_tftp_guard_before_poll(struct mpss_tftp_guard *g, bool has_pending, bool glink_open, uint64_t now)
{
	if (g == NULL) {
		return has_pending ? MPSS_TFTP_G_POLL : MPSS_TFTP_G_IDLE;
	}
	if (!has_pending) {
		mpss_tftp_guard_reset_backoff(g);
		return MPSS_TFTP_G_IDLE;
	}
	if (!glink_open) {
		g->stalled_resets++;
		mpss_tftp_guard_reset_backoff(g);
		return MPSS_TFTP_G_FLUSH_RESET;
	}
	if (g->stall_since_ms != 0ULL && now >= g->stall_since_ms &&
	    (now - g->stall_since_ms) >= MPSS_TFTP_STUCK_FLUSH_MS) {
		g->stalled_resets++;
		mpss_tftp_guard_reset_backoff(g);
		return MPSS_TFTP_G_FLUSH_RESET;
	}
	if (g->next_poll_ms != 0ULL && now < g->next_poll_ms) {
		return MPSS_TFTP_G_DEFER;
	}
	return MPSS_TFTP_G_POLL;
}

static inline bool
mpss_tftp_guard_after_poll(struct mpss_tftp_guard *g, bool still_pending,
    uint64_t progress_sig, uint64_t now)
{
	if (g == NULL) {
		return still_pending;
	}
	if (!still_pending) {
		g->last_progress_sig = progress_sig;
		mpss_tftp_guard_reset_backoff(g);
		return false;
	}
	if (progress_sig != g->last_progress_sig) {
		g->last_progress_sig = progress_sig;
		mpss_tftp_guard_reset_backoff(g);
		return true; /* Active forward progress -> stay responsive */
	}
	/* No progress (GLINK EAGAIN / stalled remote): apply bounded exponential backoff */
	if (g->stall_since_ms == 0ULL) {
		g->stall_since_ms = now;
	}
	g->backoff_ms = mpss_tftp_guard_backoff_for_streak(g->eagain_streak);
	if (g->eagain_streak < 8U) {
		g->eagain_streak++;
	}
	g->next_poll_ms = now + (uint64_t)g->backoff_ms;
	return false; /* Deferred: do NOT block dark-screen idle backoff with 1 ms busy spin */
}

static inline bool
mpss_tftp_peer_owns_all_active(uint32_t total_active, uint32_t matched_active)
{
	return total_active > 0U && matched_active == total_active;
}

/*
 * Wave 22: Bounded serial-log filter for mpss-tftp callbacks (pure C, zero heap alloc,
 * kernel + host-testable). Preserves 100% of real TFTP faults/rejections/timeouts/non-9
 * client errors and any unrecognized line (fail-open), while rate-limiting repetitive
 * routine RRQ/WRQ/UNLINK transfers, benign optional-file not-found probes, and Qualcomm
 * ELF-header probe abort "client error 9" chatter. Full exact counters remain in
 * hw.nx789j_mpss_stats tftp(...) and heartbeat telemetry.
 */
struct mpss_tftp_log_filter {
	uint32_t routine_logged;
	uint32_t err9_logged;
	uint32_t notfound_logged;
	uint32_t suppressed;
	uint32_t notfound_total;
	uint32_t err9_total;
};

static inline void
mpss_tftp_log_filter_reset(struct mpss_tftp_log_filter *f)
{
	if (f == NULL) {
		return;
	}
	f->routine_logged = 0U;
	f->err9_logged = 0U;
	f->notfound_logged = 0U;
	f->suppressed = 0U;
	f->notfound_total = 0U;
	f->err9_total = 0U;
}

static inline bool
mpss_str_contains_bounded(const char *hay, const char *needle)
{
	if (hay == NULL || needle == NULL || needle[0] == '\0') {
		return false;
	}
	for (uint32_t i = 0U; i < 512U && hay[i] != '\0'; i++) {
		uint32_t j = 0U;
		while (j < 64U && needle[j] != '\0' && hay[i + j] == needle[j]) {
			j++;
		}
		if (needle[j] == '\0') {
			return true;
		}
	}
	return false;
}

static inline bool
mpss_tftp_log_should_emit(struct mpss_tftp_log_filter *f, const char *line)
{
	if (line == NULL) {
		return false;
	}
	if (f == NULL) {
		return true;
	}
	/* Always emit real errors, rejections, drops, and timeouts */
	if (mpss_str_contains_bounded(line, "pending_errs full") ||
	    mpss_str_contains_bounded(line, "send failed") ||
	    mpss_str_contains_bounded(line, "rejected") ||
	    mpss_str_contains_bounded(line, "session timeout") ||
	    mpss_str_contains_bounded(line, "unserved path")) {
		return true;
	}
	/* Client errors: always emit non-9 errors; rate-limit benign ELF probe abort err 9 */
	if (mpss_str_contains_bounded(line, "client error ")) {
		if (!mpss_str_contains_bounded(line, "client error 9 ")) {
			return true;
		}
		f->err9_total++;
		if (f->err9_logged < 1U) {
			f->err9_logged++;
			return true;
		}
		f->suppressed++;
		return false;
	}
	/* Benign optional-file probes (rf_static / mcfg.tmp / mbn_hw.dig) */
	if (mpss_str_contains_bounded(line, "-> not found")) {
		f->notfound_total++;
		if (f->notfound_logged < 1U) {
			f->notfound_logged++;
			return true;
		}
		f->suppressed++;
		return false;
	}
	/* Routine RRQ / WRQ / WRQ done / UNLINK success chatter */
	if (mpss_str_contains_bounded(line, "mpss-tftp: RRQ \"") ||
	    mpss_str_contains_bounded(line, "mpss-tftp: WRQ \"") ||
	    mpss_str_contains_bounded(line, "mpss-tftp: WRQ done \"") ||
	    mpss_str_contains_bounded(line, "mpss-tftp: UNLINK \"")) {
		if (f->routine_logged < 2U) {
			f->routine_logged++;
			return true;
		}
		f->suppressed++;
		return false;
	}
	/* Fail-open for any future/unclassified diagnostic line */
	return true;
}

/* ==========================================================================================
 * M2 SIM/UIM READINESS + NAS NETWORK DIAGNOSTICS (mpss_probe=6, PURE-LOGIC KERNEL + HOST TEST)
 *
 * Strictly read-only by default (bb_uim_prov=0):
 *   - UIM: decodes BOTH legacy (TLV 0x10) and extended (TLV 0x13/0x12) GET_CARD_STATUS /
 *          STATUS_CHANGE_IND, slot validity & sim_busy, GW provisioning indices, effective PIN1.
 *   - Provisioning gate: ONLY sends ONE UIM_CHANGE_PROVISIONING_SESSION (0x0038) when
 *          bb_uim_prov=1 AND slot 1 has PRESENT USIM in DETECTED state with unassigned GW primary
 *          index (0xFFFF) and PIN1 not ENABLED_NOT_VERIFIED / BLOCKED / PERM_BLOCKED. Never
 *          retries on failure; never sends PIN verification requests.
 *   - NAS: registers SERVING_SYSTEM / SYS_INFO / SIG_INFO indications (0x0003), parses reg/CS/PS/
 *          RAT (NR5G-SA / NR5G-NSA / LTE / UMTS / GSM) / PLMN (MCC-MNC) / LTE RSRP+RSRQ+SNR &
 *          NR5G SS-RSRP+RSRQ+SNR in pure integer arithmetic (FP_ARITH=0).
 *   - Privacy: NEVER logs AID, IMSI, ICCID, or subscriber MSISDN; NEVER sends SET_OPERATING_MODE.
 * ========================================================================================== */

#if !defined(HAKIOS_MODEM_M1_HOST_TEST) || defined(HAKIOS_MODEM_M2_HOST_TEST)

#define QRTR_LOCAL_PORT_NAS             0x4015U

/* QMI UIM (svc 11) M2 message & enum constants (libqmi qmi-service-uim.json) */
#define QMI_UIM_EVENT_REG               46U /* 0x002E: QMI_UIM_EVENT_REGISTRATION (UIM svc 11) */
#define QMI_UIM_STATUS_CHANGE_IND       0x0032U
#define QMI_UIM_CHANGE_PROV_SESS        0x0038U
#define QMI_UIM_EVENT_MASK_M2           0x00000011U /* bit0=CARD_STATUS | bit4=SLOT_STATUS */
#define QMI_UIM_SESS_TYPE_GW_PRI        0x00U
#define QMI_UIM_SESS_TYPE_GW_SEC        0x02U
#define MPSS_M2_UIM_MAX_SLOTS           2U

#define QMI_UIM_CARD_ABSENT             0U
#define QMI_UIM_CARD_PRESENT            1U
#define QMI_UIM_CARD_ERROR              2U

#define QMI_UIM_APP_UNKNOWN             0U
#define QMI_UIM_APP_SIM                 1U
#define QMI_UIM_APP_USIM                2U

#define QMI_UIM_APP_ST_UNKNOWN          0U
#define QMI_UIM_APP_ST_DETECTED         1U
#define QMI_UIM_APP_ST_PIN1_REQ         2U
#define QMI_UIM_APP_ST_PUK1_REQ         3U
#define QMI_UIM_APP_ST_PERSO            4U
#define QMI_UIM_APP_ST_BLOCKED          5U
#define QMI_UIM_APP_ST_ILLEGAL          6U
#define QMI_UIM_APP_ST_READY            7U

#define QMI_UIM_PIN_UNKNOWN             0U
#define QMI_UIM_PIN_NOT_VERIFIED        1U
#define QMI_UIM_PIN_VERIFIED            2U
#define QMI_UIM_PIN_DISABLED            3U
#define QMI_UIM_PIN_BLOCKED             4U
#define QMI_UIM_PIN_PERM_BLOCKED        5U

/* QMI NAS (svc 3) M2 message & enum constants (libqmi qmi-service-nas.json) */
#define QMI_NAS_IND_REGISTER            0x0003U
#define QMI_NAS_GET_SERVING_SYSTEM      0x0024U
#define QMI_NAS_SERVING_SYSTEM_IND      0x0024U
#define QMI_NAS_GET_SYS_INFO            0x004DU
#define QMI_NAS_SYS_INFO_IND            0x004EU
#define QMI_NAS_GET_SIG_INFO            0x004FU
#define QMI_NAS_SIG_INFO_IND            0x0051U

#define QMI_NAS_RAT_NONE                0x00U
#define QMI_NAS_RAT_GSM                 0x04U
#define QMI_NAS_RAT_UMTS                0x05U
#define QMI_NAS_RAT_LTE                 0x08U
#define QMI_NAS_RAT_TDSCDMA             0x0BU
#define QMI_NAS_RAT_NR5G                0x0CU

#define QMI_NAS_SRV_NO_SVC              0U
#define QMI_NAS_SRV_LIMITED             1U
#define QMI_NAS_SRV_AVAILABLE           2U

#define MPSS_M2_DEFAULT_NAS_POLL_S      5U
#define MPSS_M2_SIG_UNAVAIL             ((int16_t)-32768)

/* Strictly gated DMS operating-mode control (mode==6 && !bb_bridge && bb_dms_online==1 && efs_ready ONLY) */
#define QMI_DMS_SET_OP_MODE             46U /* 0x002E: QMI_DMS_SET_OPERATING_MODE */
#define QMI_DMS_OP_ONLINE               0U
#define QMI_DMS_OP_LPM                  1U
#define QMI_DMS_OP_PERSIST_LPM          5U

enum mpss_m2_dms_online_decision {
	M2_DMS_ON_ALLOW = 0,
	M2_DMS_ON_DENY_DISABLED,
	M2_DMS_ON_DENY_WRONG_MODE,
	M2_DMS_ON_DENY_BB_BRIDGE,
	M2_DMS_ON_DENY_NO_EFS,
	M2_DMS_ON_DENY_ALREADY_ATTEMPTED,
	M2_DMS_ON_DENY_WRONG_OP_MODE,
};

enum mpss_m2_prov_decision {
	M2_PROV_ALLOW = 0,
	M2_PROV_DENY_DISABLED,
	M2_PROV_DENY_ALREADY_ATTEMPTED,
	M2_PROV_DENY_NO_STATUS,
	M2_PROV_DENY_SLOT_INVALID,
	M2_PROV_DENY_SLOT_BUSY,
	M2_PROV_DENY_NO_CARD,
	M2_PROV_DENY_ALREADY_ASSIGNED,
	M2_PROV_DENY_NO_USIM,
	M2_PROV_DENY_NOT_DETECTED,
	M2_PROV_DENY_PIN_REQUIRED,
	M2_PROV_DENY_PIN_BLOCKED,
	M2_PROV_DENY_BAD_AID,
};

struct mpss_m2_uim_app_info {
	bool    present;
	uint8_t slot_idx;       /* 0-based */
	uint8_t app_idx;        /* 0-based */
	uint8_t app_type;
	uint8_t app_state;
	uint8_t perso_state;
	uint8_t pin1_state;
	uint8_t upin_state;
	uint8_t upin_replaces;
	uint8_t effective_pin;
	uint8_t aid_len;
	uint8_t aid[32];        /* internal only for 0x0038 REQ; NEVER logged */
};

struct mpss_m2_uim_card_status {
	bool     valid;
	bool     is_extended;
	uint8_t  num_cards;
	uint8_t  n_gw_roles;
	uint8_t  n_1x_roles;
	uint16_t idx_gw_pri;    /* 0xFFFF = unassigned; else (slot<<8)|app */
	uint16_t idx_gw_sec;
	uint16_t idx_1x_pri;
	uint16_t idx_1x_sec;
	int8_t   slot0_validity; /* -1=absent, 0=unknown, 1=valid, -2=malformed */
	int8_t   slot0_busy;     /* -1=absent, 0=not-busy, 1=busy, -2=malformed */
	uint8_t  slot0_card_state;
	uint8_t  slot0_upin_state;
	uint8_t  slot0_err_code;
	uint8_t  slot0_num_apps;
	struct mpss_m2_uim_app_info gw_pri_app;
	struct mpss_m2_uim_app_info gw_sec_app;
	struct mpss_m2_uim_app_info slot0_first_usim;
	int8_t   slot1_validity; /* -1=absent, 0=unknown, 1=valid, -2=malformed */
	int8_t   slot1_busy;     /* -1=absent, 0=not-busy, 1=busy, -2=malformed */
	uint8_t  slot1_card_state;
	uint8_t  slot1_upin_state;
	uint8_t  slot1_err_code;
	uint8_t  slot1_num_apps;
	struct mpss_m2_uim_app_info slot1_first_usim;
	bool     pin_stop_flag;
};

struct mpss_m2_uim_state {
	bool     active;
	bool     prov_enabled;          /* true when bb_uim_prov=1, or bb=1 unless bb_uim_prov=0 */
	bool     event_reg_sent;
	bool     event_reg_ok;
	bool     prov_attempted;        /* slot-0 attempted latch (re-armed on physical hot-swap) */
	bool     prov_resp_rx;
	int32_t  prov_res;
	int32_t  prov_err;
	uint16_t prov_txn;
	uint16_t prov_txn_seq;
	bool     slot_prov_attempted[MPSS_M2_UIM_MAX_SLOTS];
	bool     slot_prov_in_flight[MPSS_M2_UIM_MAX_SLOTS];
	bool     slot_was_ready[MPSS_M2_UIM_MAX_SLOTS];
	uint8_t  prov_in_flight_slot;   /* 0xFF = none; else 0 or 1 */
	uint32_t hotswap_rearm_cnt;
	uint32_t prov_ok_cnt;
	uint32_t prov_err_cnt;
	enum mpss_m2_prov_decision last_prov_decision;
	uint32_t status_rx_cnt;
	uint32_t ind_rx_cnt;
	struct mpss_m2_uim_card_status card;
};

struct mpss_m2_nas_state {
	bool     active;
	bool     found;
	uint32_t node;
	uint32_t port;
	bool     ind_reg_sent;
	bool     ind_reg_ok;
	uint16_t next_txn;
	uint16_t serving_txn;
	uint16_t sys_info_txn;
	uint16_t sig_info_txn;
	/* Serving system (0x0024) */
	bool     serving_ok;
	uint8_t  reg_state;             /* 0=not_reg, 1=reg, 2=searching, 3=denied, 4=unknown */
	uint8_t  cs_attach;             /* 0=unknown, 1=attached, 2=detached */
	uint8_t  ps_attach;             /* 0=unknown, 1=attached, 2=detached */
	uint8_t  sel_net;
	uint8_t  serving_rat;           /* QMI_NAS_RAT_* */
	uint16_t mcc;
	uint16_t mnc;
	bool     plmn_valid;
	bool     mnc_pcs_3digit;
	char     plmn_str[12];          /* e.g. "460-00" or "310-410" */
	char     oper_name[32];         /* sanitized network name (never IMSI/MSISDN) */
	/* System Info (0x004D / 0x004E) */
	bool     sys_info_ok;
	uint8_t  gsm_srv;
	uint8_t  wcdma_srv;
	uint8_t  lte_srv;
	uint8_t  nr5g_srv;
	uint8_t  sys_domain;            /* 0=none, 1=CS, 2=PS, 3=CS_PS, 4=camped */
	bool     eutra_nr5g_avail;      /* ENDC / 5G-NSA available on LTE anchor */
	bool     dcnr_restricted;
	/* Signal Info (0x004F / 0x0051) — pure integer dBm / dB / 0.1 dB */
	bool     sig_info_ok;
	bool     lte_sig_valid;
	int8_t   lte_rssi;
	int8_t   lte_rsrq;
	int16_t  lte_rsrp;
	int16_t  lte_snr_deci;          /* 0.1 dB units */
	bool     nr_sig_valid;
	int16_t  nr_ss_rsrp;
	int16_t  nr_ss_rsrq;
	int16_t  nr_ss_snr_deci;        /* 0.1 dB units */
	uint32_t serving_rx_cnt;
	uint32_t sys_info_rx_cnt;
	uint32_t sig_info_rx_cnt;
	uint8_t  err_log_cnt;
};

/* Wave 7: zero-PII machine-parseable idle-power, DSDS SUB 1, SSR & leak self-check snapshot */
struct mpss_m2_selfcheck {
	bool     valid;
	bool     glink_open;
	bool     glink_broken;
	bool     dark_backoff;
	bool     ipa_dark_idle;
	bool     handover_seen;
	bool     proxy_fallback;
	uint8_t  ims_quiesce_en;
	uint8_t  sub1_phase;
	int8_t   sub1_ims_before;
	int8_t   sub1_ims_after;
	uint8_t  sub1_skipped;
	uint32_t proxy_held_mask;
	uint32_t proxy_drop_retries;
	uint32_t ce0_brackets;
	uint32_t ssr_crashes;
	uint32_t ssr_total_restarts;
	uint32_t ssr_healthy_resets;
	uint32_t gl_rx_qlen;
	uint32_t gl_partial_cnt;
	uint32_t gl_stale_tx_cnt;
	uint32_t gl_reaps_reconn;
	uint32_t rmtfs_open;
	uint32_t rmtfs_reaps;
	uint32_t tftp_active;
	uint32_t tftp_pend_err;
	uint32_t tftp_stall_resets;
	/* Wave 12: read-only EFS guard & GLINK burst-starvation telemetry */
	bool     efs_fsg_ro;
	uint32_t efs_rollbacks;
	uint32_t efs_rb_err;
	uint32_t efs_fsg_ro_rejects;
	uint32_t gl_starve_recov;
	uint32_t gl_stale_evict;
};

static inline uint32_t
mpss_m2_selfcheck_leak_count(const struct mpss_m2_selfcheck *h)
{
	if (h == NULL) {
		return 0U;
	}
	return h->gl_rx_qlen + h->gl_partial_cnt + h->gl_stale_tx_cnt + h->tftp_pend_err;
}

static inline bool
mpss_m2_selfcheck_is_ok(const struct mpss_m2_selfcheck *h)
{
	if (h == NULL || !h->valid) {
		return false;
	}
	if (!h->glink_open || h->glink_broken) {
		return false;
	}
	if (h->proxy_held_mask != 0U) {
		return false;
	}
	if (h->efs_rb_err != 0U) {
		return false;
	}
	/* MPSS_IMS_P_DONE == 10 */
	if (h->ims_quiesce_en != 0U && h->sub1_phase != 10U) {
		return false;
	}
	return mpss_m2_selfcheck_leak_count(h) == 0U;
}

static inline const char *
mpss_m2_sub1_phase_short(const struct mpss_m2_selfcheck *h)
{
	if (h == NULL || !h->valid) {
		return "na";
	}
	switch (h->sub1_phase) {
	case 0U:  return "bind";
	case 1U:  return "pre";
	case 2U:  return "imsa_b";
	case 3U:  return "imsa_r";
	case 4U:  return "imsa_s";
	case 5U:  return "set";
	case 6U:  return "settle";
	case 7U:  return "post";
	case 8U:  return "imsa_pr";
	case 9U:  return "imsa_ps";
	case 10U: return "done";
	case 11U: return "fail";
	default:  return "unk";
	}
}

struct mpss_pdc_snap {
	bool    valid;
	uint8_t phase;
	uint8_t retries;
	uint8_t fallback_mask;
	int8_t  b_sel[2];
	int8_t  b_flex[2];
	int8_t  b_ref[2];
	int8_t  a_sel[2];
	int8_t  a_flex[2];
	int8_t  a_ref[2];
};

static inline const char *
mpss_pdc_phase_short(uint8_t p)
{
	switch (p) {
	case 0U: return "idle";
	case 1U: return "pre";
	case 2U: return "set";
	case 3U: return "post";
	case 4U: return "done";
	case 5U: return "fail";
	default: return "unk";
	}
}

struct mpss_m2_state {
	bool                             active;
	bool                             bb_bridge_active;
	bool                             dms_online_enabled;
	bool                             dms_online_attempted;
	bool                             dms_online_resp_rx;
	bool                             dms_lpm_sent;
	int32_t                          dms_online_rc;
	enum mpss_m2_dms_online_decision dms_online_dec;
	struct mpss_m2_uim_state         uim;
	struct mpss_m2_nas_state         nas;
	struct mpss_m2_selfcheck         health;
	struct mpss_pdc_snap             pdc;
};

static const char *
mpss_m2_dms_online_dec_name(enum mpss_m2_dms_online_decision d)
{
	switch (d) {
	case M2_DMS_ON_ALLOW:                  return "allow";
	case M2_DMS_ON_DENY_DISABLED:          return "disabled";
	case M2_DMS_ON_DENY_WRONG_MODE:        return "wrong_mode";
	case M2_DMS_ON_DENY_BB_BRIDGE:         return "bb_bridge";
	case M2_DMS_ON_DENY_NO_EFS:            return "no_efs";
	case M2_DMS_ON_DENY_ALREADY_ATTEMPTED: return "attempted";
	case M2_DMS_ON_DENY_WRONG_OP_MODE:     return "wrong_op";
	default:                               return "unknown";
	}
}

static enum mpss_m2_dms_online_decision
mpss_m2_dms_online_eval(uint32_t probe_mode, bool bb_bridge_active, bool dms_online_en,
    bool efs_ready, bool already_attempted, int32_t cur_op_mode)
{
	if (probe_mode != 6U) {
		return M2_DMS_ON_DENY_WRONG_MODE;
	}
	if (bb_bridge_active) {
		return M2_DMS_ON_DENY_BB_BRIDGE;
	}
	if (!dms_online_en) {
		return M2_DMS_ON_DENY_DISABLED;
	}
	if (!efs_ready) {
		return M2_DMS_ON_DENY_NO_EFS;
	}
	if (already_attempted) {
		return M2_DMS_ON_DENY_ALREADY_ATTEMPTED;
	}
	if (cur_op_mode != (int32_t)QMI_DMS_OP_PERSIST_LPM &&
	    cur_op_mode != (int32_t)QMI_DMS_OP_LPM) {
		return M2_DMS_ON_DENY_WRONG_OP_MODE;
	}
	return M2_DMS_ON_ALLOW;
}

static bool
mpss_m2_dms_encode_set_op_mode(uint8_t op_mode, uint8_t *out, uint32_t cap, uint32_t *out_len)
{
	uint32_t pos = 7U;

	if (out == NULL || out_len == NULL || cap < 11U) {
		return false;
	}
	if (!m1_tlv_put(out, cap, &pos, 0x01U, &op_mode, 1U)) {
		return false;
	}
	*out_len = pos;
	return true;
}

static bool
mpss_m2_bb_should_yield_qmi(bool bb_bridge_active)
{
	return bb_bridge_active;
}

static bool
mpss_m2_bb_should_forward_server(bool bb_bridge_active, uint32_t node)
{
	/* Forward ONLY MPSS node 0 services to QMUX bridge (never ADSP node 5 SSCTL!) */
	return bb_bridge_active && (node == 0U);
}

/* Pure-logic M4 IPA v5.5 integration guards (tested under ASan+UBSan in test_mpss_m2_host.py) */
static bool
mpss_m4_ipa_is_mpss_qmi_server(bool ipa_en, uint32_t svc, uint32_t inst, uint32_t node)
{
	return ipa_en && svc == 49U && node == 0U && ((inst >> 8) == 2U);
}

static bool
mpss_m4_ipa_pas_region_valid(uint64_t region_pa, uint32_t max_size)
{
	return region_pa == 0x9B090000ULL && max_size >= 0x1000U && max_size <= 0xA000U;
}

static void
mpss_m4_ipa_smp2p_eval(bool seen, uint32_t prev_val, uint32_t cur_val, bool ready_fired,
    bool *fire_clk_qry, bool *clk_asserted, bool *fire_ready)
{
	*fire_clk_qry = false;
	*clk_asserted = (cur_val & (1U << 0)) != 0U;
	*fire_ready = false;
	if (!seen) {
		if ((cur_val & (1U << 0)) != 0U) {
			*fire_clk_qry = true;
		}
	} else if (((cur_val ^ prev_val) & (1U << 0)) != 0U) {
		*fire_clk_qry = true;
	}
	if ((cur_val & (1U << 1)) != 0U && !ready_fired) {
		*fire_ready = true;
	}
}

static bool
mpss_m4_ipa_pdp_effective_up(uint32_t desired_mask, uint32_t blocked_mask, uint32_t pdp_idx)
{
	if (pdp_idx >= 4U) {
		return false;
	}
	return (((desired_mask & ~blocked_mask) & (1U << pdp_idx)) != 0U);
}

static const char *
mpss_m2_pin_name(uint8_t pin)
{
	switch (pin) {
	case QMI_UIM_PIN_NOT_VERIFIED: return "unverified";
	case QMI_UIM_PIN_VERIFIED:     return "verified";
	case QMI_UIM_PIN_DISABLED:     return "disabled";
	case QMI_UIM_PIN_BLOCKED:      return "blocked";
	case QMI_UIM_PIN_PERM_BLOCKED: return "perm_blocked";
	default:                       return "unknown";
	}
}

static const char *
mpss_m2_prov_decision_name(enum mpss_m2_prov_decision d)
{
	switch (d) {
	case M2_PROV_ALLOW:                  return "allow";
	case M2_PROV_DENY_DISABLED:          return "disabled";
	case M2_PROV_DENY_ALREADY_ATTEMPTED: return "attempted";
	case M2_PROV_DENY_NO_STATUS:         return "no_status";
	case M2_PROV_DENY_SLOT_INVALID:      return "slot_invalid";
	case M2_PROV_DENY_SLOT_BUSY:         return "slot_busy";
	case M2_PROV_DENY_NO_CARD:           return "no_card";
	case M2_PROV_DENY_ALREADY_ASSIGNED:  return "assigned";
	case M2_PROV_DENY_NO_USIM:           return "no_usim";
	case M2_PROV_DENY_NOT_DETECTED:      return "not_detected";
	case M2_PROV_DENY_PIN_REQUIRED:      return "pin_req_stop";
	case M2_PROV_DENY_PIN_BLOCKED:       return "pin_blk_stop";
	case M2_PROV_DENY_BAD_AID:           return "bad_aid";
	default:                             return "unknown";
	}
}

static const char *
mpss_m2_reg_name(uint8_t reg)
{
	switch (reg) {
	case 0U: return "not_reg";
	case 1U: return "registered";
	case 2U: return "searching";
	case 3U: return "denied";
	default: return "unknown";
	}
}

static const char *
mpss_m2_nas_rat_str(const struct mpss_m2_nas_state *n)
{
	if (n == NULL) {
		return "NONE";
	}
	if ((n->sys_info_ok && n->nr5g_srv == QMI_NAS_SRV_AVAILABLE) ||
	    (n->serving_ok && n->serving_rat == QMI_NAS_RAT_NR5G)) {
		return "NR5G-SA";
	}
	bool on_lte = (n->sys_info_ok && n->lte_srv == QMI_NAS_SRV_AVAILABLE) ||
	    (n->serving_ok && n->serving_rat == QMI_NAS_RAT_LTE);
	if (on_lte) {
		if ((n->sys_info_ok && n->eutra_nr5g_avail && !n->dcnr_restricted) ||
		    (n->sig_info_ok && n->nr_sig_valid)) {
			return "NR5G-NSA";
		}
		return "LTE";
	}
	if (n->serving_ok) {
		if (n->serving_rat == QMI_NAS_RAT_UMTS || n->serving_rat == QMI_NAS_RAT_TDSCDMA) {
			return "UMTS";
		}
		if (n->serving_rat == QMI_NAS_RAT_GSM) {
			return "GSM";
		}
	}
	if (n->sys_info_ok) {
		if (n->wcdma_srv == QMI_NAS_SRV_AVAILABLE) {
			return "UMTS";
		}
		if (n->gsm_srv == QMI_NAS_SRV_AVAILABLE) {
			return "GSM";
		}
	}
	return "NONE";
}

/* Validate strict TLV stream framing and optionally check QMI Result TLV 0x02 == {0,0} */
static bool
m2_validate_tlv_stream(const uint8_t *tlvs, uint32_t tlv_len, bool require_ok_res,
    uint16_t *res_out, uint16_t *err_out)
{
	uint32_t off = 0U;
	bool saw_res = false;
	uint16_t res = 0U, err = 0U;

	if (res_out != NULL) {
		*res_out = 0U;
	}
	if (err_out != NULL) {
		*err_out = 0U;
	}
	if (tlvs == NULL && tlv_len > 0U) {
		return false;
	}
	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = (uint16_t)tlvs[off + 1U] | ((uint16_t)tlvs[off + 2U] << 8);
		if ((uint32_t)l > tlv_len - off - 3U) {
			return false;
		}
		if (t == 0x02U && require_ok_res) {
			if (saw_res || l != 4U) {
				return false;
			}
			saw_res = true;
			res = (uint16_t)tlvs[off + 3U] | ((uint16_t)tlvs[off + 4U] << 8);
			err = (uint16_t)tlvs[off + 5U] | ((uint16_t)tlvs[off + 6U] << 8);
		}
		off += 3U + (uint32_t)l;
	}
	if (off != tlv_len) {
		return false;
	}
	if (res_out != NULL) {
		*res_out = res;
	}
	if (err_out != NULL) {
		*err_out = err;
	}
	if (require_ok_res && (!saw_res || res != 0U)) {
		return false;
	}
	return true;
}

static uint16_t
m2_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

/* ---- M2-1. QMI UIM legacy & extended GET_CARD_STATUS / STATUS_CHANGE_IND parser ---- */

struct m2_uim_layout {
	const uint8_t *cards;
	uint16_t       cards_len;
	uint8_t        num_cards;
	uint8_t        n_gw;
	uint8_t        n_1x;
	uint16_t       gw_pri;
	uint16_t       gw_sec;
	uint16_t       x1_pri;
	uint16_t       x1_sec;
};

static bool
m2_uim_parse_layout(const uint8_t *v, uint16_t len, bool extended, struct m2_uim_layout *out)
{
	uint32_t off = 0U;
	struct m2_uim_layout l;

	memset(&l, 0, sizeof(l));
	l.gw_pri = 0xFFFFU;
	l.gw_sec = 0xFFFFU;
	l.x1_pri = 0xFFFFU;
	l.x1_sec = 0xFFFFU;

	if (v == NULL || len < (extended ? 3U : 9U)) {
		return false;
	}
	if (extended) {
		l.n_gw = v[off++];
		if (l.n_gw > 5U || 2U * (uint32_t)l.n_gw >= (uint32_t)len - off) {
			return false;
		}
		if (l.n_gw >= 1U) {
			l.gw_pri = m2_le16(v + off);
		}
		if (l.n_gw >= 2U) {
			l.gw_sec = m2_le16(v + off + 2U);
		}
		off += 2U * (uint32_t)l.n_gw;

		l.n_1x = v[off++];
		if (l.n_1x > 5U || 2U * (uint32_t)l.n_1x >= (uint32_t)len - off) {
			return false;
		}
		if (l.n_1x >= 1U) {
			l.x1_pri = m2_le16(v + off);
		}
		if (l.n_1x >= 2U) {
			l.x1_sec = m2_le16(v + off + 2U);
		}
		off += 2U * (uint32_t)l.n_1x;
	} else {
		l.n_gw = 2U;
		l.n_1x = 2U;
		l.gw_pri = m2_le16(v + 0U);
		l.x1_pri = m2_le16(v + 2U);
		l.gw_sec = m2_le16(v + 4U);
		l.x1_sec = m2_le16(v + 6U);
		off = 8U;
	}

	l.num_cards = v[off++];
	if (l.num_cards > (extended ? 5U : 2U)) {
		return false;
	}
	l.cards = v + off;
	l.cards_len = (uint16_t)(len - off);

	/* Strict walk over every card and application record to verify exact length */
	for (uint8_t s = 0U; s < l.num_cards; s++) {
		if ((uint32_t)len - off < 6U) {
			return false;
		}
		uint8_t apps = v[off + 5U];
		if (apps > (extended ? 20U : 8U)) {
			return false;
		}
		off += 6U;
		for (uint8_t a = 0U; a < apps; a++) {
			if ((uint32_t)len - off < 14U) {
				return false;
			}
			uint8_t aid_len = v[off + 6U];
			if (aid_len > 32U || (uint32_t)len - off < 14U + (uint32_t)aid_len) {
				return false;
			}
			off += 14U + (uint32_t)aid_len;
		}
	}
	if (off != (uint32_t)len) {
		return false;
	}
	*out = l;
	return true;
}

static bool
mpss_m2_uim_resolve_prov_enabled(bool m2_en, bool bb_bridge, bool arg_set, uint32_t arg_val)
{
	if (!m2_en && !bb_bridge) {
		return false;
	}
	if (arg_set) {
		return arg_val != 0U;
	}
	/* Standalone M2 (bb=0) stays strictly read-only; active CommCenter bridge (bb=1)
	 * defaults ON because 23G90 CommCenter never sends standard UIM 0x0038 on hot-swap. */
	return bb_bridge;
}

static int8_t
m2_uim_parse_slot_flag(const uint8_t *v, uint16_t len, uint8_t max_slots, uint8_t slot_idx)
{
	if (v == NULL) {
		return -1; /* TLV absent */
	}
	if (len < 1U || v[0] > max_slots || (uint32_t)len != 1U + (uint32_t)v[0]) {
		return -2; /* malformed */
	}
	for (uint8_t i = 0U; i < v[0]; i++) {
		if (v[1U + i] > 1U) {
			return -2; /* out-of-range flag */
		}
	}
	if (slot_idx >= v[0]) {
		return -1; /* slot absent in array */
	}
	return (int8_t)v[1U + slot_idx];
}

static int8_t
m2_uim_parse_slot0_flag(const uint8_t *v, uint16_t len, uint8_t max_slots)
{
	return m2_uim_parse_slot_flag(v, len, max_slots, 0U);
}

static uint8_t
m2_uim_effective_pin(uint8_t pin1, uint8_t upin, uint8_t upin_replaces)
{
	if (upin_replaces == 0U) {
		return pin1;
	}
	if (upin_replaces == 1U) {
		return upin;
	}
	return QMI_UIM_PIN_UNKNOWN;
}

static bool
mpss_m2_uim_parse_card_status(const uint8_t *tlvs, uint32_t tlv_len, bool is_ind,
    struct mpss_m2_uim_card_status *out)
{
	const uint8_t *leg_v = NULL, *ext_v = NULL, *val_v = NULL, *busy_v = NULL;
	uint16_t leg_l = 0U, ext_l = 0U, val_l = 0U, busy_l = 0U;
	struct m2_uim_layout leg, ext;
	const struct m2_uim_layout *use;
	bool leg_ok = false, ext_ok = false;

	memset(out, 0, sizeof(*out));
	out->idx_gw_pri = 0xFFFFU;
	out->idx_gw_sec = 0xFFFFU;
	out->idx_1x_pri = 0xFFFFU;
	out->idx_1x_sec = 0xFFFFU;
	out->slot0_validity = -1;
	out->slot0_busy = -1;
	out->slot1_validity = -1;
	out->slot1_busy = -1;

	if (!m2_validate_tlv_stream(tlvs, tlv_len, !is_ind, NULL, NULL)) {
		return false;
	}

	/* Check duplicate card status / aux TLVs in known range */
	{
		uint32_t off = 0U;
		uint8_t seen = 0U;
		while (off + 3U <= tlv_len) {
			uint8_t t = tlvs[off];
			uint16_t l = m2_le16(tlvs + off + 1U);
			if (t >= 0x10U && t <= 0x15U) {
				uint8_t bit = (uint8_t)(1U << (t - 0x10U));
				if ((seen & bit) != 0U) {
					return false;
				}
				seen |= bit;
			}
			off += 3U + (uint32_t)l;
		}
	}

	(void)m1_tlv_find(tlvs, tlv_len, 0x10U, &leg_v, &leg_l);
	/* Legacy Qualcomm UIM IDL shifts optional TLV IDs by 1 between RESP (0x2F) and IND (0x32) */
	(void)m1_tlv_find(tlvs, tlv_len, is_ind ? 0x12U : 0x13U, &ext_v, &ext_l);
	(void)m1_tlv_find(tlvs, tlv_len, is_ind ? 0x11U : 0x12U, &val_v, &val_l);
	if (!is_ind) {
		(void)m1_tlv_find(tlvs, tlv_len, 0x15U, &busy_v, &busy_l);
	}

	if (leg_v != NULL) {
		leg_ok = m2_uim_parse_layout(leg_v, leg_l, false, &leg);
		if (!leg_ok) {
			return false;
		}
	}
	if (ext_v != NULL) {
		ext_ok = m2_uim_parse_layout(ext_v, ext_l, true, &ext);
		if (!ext_ok) {
			return false;
		}
	}
	if (!leg_ok && !ext_ok) {
		return false;
	}
	/* If both legacy and extended TLVs are present, verify exact agreement */
	if (leg_ok && ext_ok) {
		if (leg.gw_pri != ext.gw_pri || leg.gw_sec != ext.gw_sec ||
		    leg.x1_pri != ext.x1_pri || leg.x1_sec != ext.x1_sec ||
		    leg.num_cards > ext.num_cards || leg.cards_len > ext.cards_len ||
		    memcmp(leg.cards, ext.cards, leg.cards_len) != 0) {
			return false;
		}
	}

	use = ext_ok ? &ext : &leg;
	out->valid = true;
	out->is_extended = ext_ok;
	out->num_cards = use->num_cards;
	out->n_gw_roles = use->n_gw;
	out->n_1x_roles = use->n_1x;
	out->idx_gw_pri = use->gw_pri;
	out->idx_gw_sec = use->gw_sec;
	out->idx_1x_pri = use->x1_pri;
	out->idx_1x_sec = use->x1_sec;
	out->slot0_validity = m2_uim_parse_slot0_flag(val_v, val_l, ext_ok ? 5U : 5U);
	out->slot0_busy = m2_uim_parse_slot0_flag(busy_v, busy_l, 5U);
	out->slot1_validity = m2_uim_parse_slot_flag(val_v, val_l, 5U, 1U);
	out->slot1_busy = m2_uim_parse_slot_flag(busy_v, busy_l, 5U, 1U);

	/* Extract slot 0 & slot 1 summaries, GW primary/secondary apps, and first USIM per slot */
	uint32_t off = 0U;
	for (uint8_t s = 0U; s < use->num_cards; s++) {
		uint8_t c_state = use->cards[off + 0U];
		uint8_t upin = use->cards[off + 1U];
		uint8_t c_err = use->cards[off + 4U];
		uint8_t n_apps = use->cards[off + 5U];
		off += 6U;

		if (s == 0U) {
			out->slot0_card_state = c_state;
			out->slot0_upin_state = upin;
			out->slot0_err_code = c_err;
			out->slot0_num_apps = n_apps;
		} else if (s == 1U) {
			out->slot1_card_state = c_state;
			out->slot1_upin_state = upin;
			out->slot1_err_code = c_err;
			out->slot1_num_apps = n_apps;
		}
		for (uint8_t a = 0U; a < n_apps; a++) {
			uint8_t a_type = use->cards[off + 0U];
			uint8_t a_state = use->cards[off + 1U];
			uint8_t perso = use->cards[off + 2U];
			uint8_t aid_len = use->cards[off + 6U];
			uint8_t upin_rep = use->cards[off + 7U + aid_len];
			uint8_t pin1 = use->cards[off + 8U + aid_len];
			uint8_t eff_pin = m2_uim_effective_pin(pin1, upin, upin_rep);
			uint16_t idx = (uint16_t)(((uint16_t)s << 8) | a);

			struct mpss_m2_uim_app_info ai;
			memset(&ai, 0, sizeof(ai));
			ai.present = true;
			ai.slot_idx = s;
			ai.app_idx = a;
			ai.app_type = a_type;
			ai.app_state = a_state;
			ai.perso_state = perso;
			ai.pin1_state = pin1;
			ai.upin_state = upin;
			ai.upin_replaces = upin_rep;
			ai.effective_pin = eff_pin;
			ai.aid_len = aid_len;
			if (aid_len > 0U && aid_len <= sizeof(ai.aid)) {
				memcpy(ai.aid, use->cards + off + 7U, aid_len);
			}

			if (idx == use->gw_pri) {
				out->gw_pri_app = ai;
			}
			if (idx == use->gw_sec) {
				out->gw_sec_app = ai;
			}
			if (s == 0U && a_type == QMI_UIM_APP_USIM && !out->slot0_first_usim.present) {
				out->slot0_first_usim = ai;
			} else if (s == 1U && a_type == QMI_UIM_APP_USIM && !out->slot1_first_usim.present) {
				out->slot1_first_usim = ai;
			}
			if (s < MPSS_M2_UIM_MAX_SLOTS &&
			    (a_type == QMI_UIM_APP_USIM || idx == use->gw_pri || idx == use->gw_sec)) {
				if (eff_pin == QMI_UIM_PIN_NOT_VERIFIED ||
				    eff_pin == QMI_UIM_PIN_BLOCKED ||
				    eff_pin == QMI_UIM_PIN_PERM_BLOCKED ||
				    a_state == QMI_UIM_APP_ST_PIN1_REQ ||
				    a_state == QMI_UIM_APP_ST_PUK1_REQ ||
				    a_state == QMI_UIM_APP_ST_BLOCKED) {
					out->pin_stop_flag = true;
				}
			}
			off += 14U + (uint32_t)aid_len;
		}
	}
	return true;
}

static bool
mpss_m2_uim_slot_assigned_gw(const struct mpss_m2_uim_card_status *c, uint8_t slot_idx)
{
	if (c == NULL || slot_idx >= MPSS_M2_UIM_MAX_SLOTS) {
		return false;
	}
	if (slot_idx == 0U) {
		if (c->idx_gw_pri != 0xFFFFU) {
			return true;
		}
		return (c->idx_gw_sec != 0xFFFFU && ((c->idx_gw_sec >> 8) == 0U));
	}
	if (c->idx_gw_sec != 0xFFFFU) {
		return true;
	}
	return (c->idx_gw_pri != 0xFFFFU && ((c->idx_gw_pri >> 8) == 1U));
}

static bool
mpss_m2_uim_aid_is_valid(const uint8_t *aid, uint8_t aid_len)
{
	if (aid == NULL || aid_len == 0U || aid_len > 32U) {
		return false;
	}
	for (uint8_t i = 0U; i < aid_len; i++) {
		if (aid[i] != 0U) {
			return true;
		}
	}
	return false;
}

/*
 * Update UIM card status & re-arm per-slot provisioning on physical SIM hot-swap:
 *   - Re-arms slot s when slot s transitions to ABSENT/ERROR, OR when a previously READY/assigned
 *     slot drops back to PRESENT+DETECTED with unassigned GW index (handles coalesced ABSENT IND).
 *   - NEVER re-arms a slot that remained DETECTED after a failed 0x0038 or PIN-locked stop.
 */
static void
mpss_m2_uim_note_card_status(struct mpss_m2_uim_state *u, const struct mpss_m2_uim_card_status *parsed)
{
	if (u == NULL || parsed == NULL) {
		return;
	}
	u->card = *parsed;
	if (!parsed->valid) {
		return;
	}
	for (uint8_t s = 0U; s < MPSS_M2_UIM_MAX_SLOTS; s++) {
		uint8_t c_state = (s == 0U) ? parsed->slot0_card_state : parsed->slot1_card_state;
		const struct mpss_m2_uim_app_info *usim = (s == 0U) ?
		    &parsed->slot0_first_usim : &parsed->slot1_first_usim;
		const struct mpss_m2_uim_app_info *gw = (s == 0U) ?
		    &parsed->gw_pri_app : &parsed->gw_sec_app;
		bool present = (s < parsed->num_cards) && (c_state == QMI_UIM_CARD_PRESENT);
		bool assigned = mpss_m2_uim_slot_assigned_gw(parsed, s);
		bool is_ready = present && (assigned ||
		    (gw->present && gw->app_state == QMI_UIM_APP_ST_READY) ||
		    (usim->present && usim->app_state == QMI_UIM_APP_ST_READY));

		if (!present) {
			if (u->slot_prov_attempted[s] || u->slot_prov_in_flight[s] ||
			    (s == 0U && u->prov_attempted) || u->slot_was_ready[s]) {
				u->slot_prov_attempted[s] = false;
				u->slot_prov_in_flight[s] = false;
				if (s == 0U) {
					u->prov_attempted = false;
				}
				if (u->prov_in_flight_slot == s) {
					u->prov_in_flight_slot = 0xFFU;
					u->prov_txn = 0U;
				}
				u->hotswap_rearm_cnt++;
			}
			u->slot_was_ready[s] = false;
		} else if (is_ready) {
			u->slot_was_ready[s] = true;
		} else if (!assigned && usim->present && usim->app_state == QMI_UIM_APP_ST_DETECTED &&
		    u->slot_was_ready[s]) {
			u->slot_prov_attempted[s] = false;
			u->slot_prov_in_flight[s] = false;
			if (s == 0U) {
				u->prov_attempted = false;
			}
			if (u->prov_in_flight_slot == s) {
				u->prov_in_flight_slot = 0xFFU;
				u->prov_txn = 0U;
			}
			u->slot_was_ready[s] = false;
			u->hotswap_rearm_cnt++;
		}
	}
}

/*
 * Strict per-slot provisioning policy gate for UIM_CHANGE_PROVISIONING_SESSION (0x0038).
 * ONLY returns M2_PROV_ALLOW when EVERY safety prerequisite holds; never retries on failure
 * within the same insertion cycle, never sends PIN.
 */
static enum mpss_m2_prov_decision
mpss_m2_uim_eval_prov_slot(const struct mpss_m2_uim_state *u, uint8_t slot_idx)
{
	if (u == NULL || slot_idx >= MPSS_M2_UIM_MAX_SLOTS) {
		return M2_PROV_DENY_NO_STATUS;
	}
	const struct mpss_m2_uim_card_status *c = &u->card;
	const struct mpss_m2_uim_app_info *usim = (slot_idx == 0U) ?
	    &c->slot0_first_usim : &c->slot1_first_usim;
	int8_t validity = (slot_idx == 0U) ? c->slot0_validity : c->slot1_validity;
	int8_t busy = (slot_idx == 0U) ? c->slot0_busy : c->slot1_busy;
	uint8_t card_state = (slot_idx == 0U) ? c->slot0_card_state : c->slot1_card_state;
	uint8_t err_code = (slot_idx == 0U) ? c->slot0_err_code : c->slot1_err_code;

	if (!u->prov_enabled) {
		return M2_PROV_DENY_DISABLED;
	}
	if ((slot_idx == 0U && u->prov_attempted) ||
	    u->slot_prov_attempted[slot_idx] || u->slot_prov_in_flight[slot_idx]) {
		return M2_PROV_DENY_ALREADY_ATTEMPTED;
	}
	if (!c->valid || c->num_cards <= slot_idx) {
		return M2_PROV_DENY_NO_STATUS;
	}
	if (validity == 0 || validity < -1) {
		return M2_PROV_DENY_SLOT_INVALID;
	}
	if (busy == 1 || busy < -1) {
		return M2_PROV_DENY_SLOT_BUSY;
	}
	if (card_state != QMI_UIM_CARD_PRESENT || err_code != 0U) {
		return M2_PROV_DENY_NO_CARD;
	}
	if (mpss_m2_uim_slot_assigned_gw(c, slot_idx)) {
		return M2_PROV_DENY_ALREADY_ASSIGNED;
	}
	if (!usim->present || usim->app_type != QMI_UIM_APP_USIM) {
		return M2_PROV_DENY_NO_USIM;
	}
	/* PIN stop checks take priority even if app_state reflects PIN1_REQ/PUK1_REQ/BLOCKED */
	if (usim->effective_pin == QMI_UIM_PIN_NOT_VERIFIED ||
	    usim->app_state == QMI_UIM_APP_ST_PIN1_REQ) {
		return M2_PROV_DENY_PIN_REQUIRED;
	}
	if (usim->effective_pin == QMI_UIM_PIN_BLOCKED ||
	    usim->effective_pin == QMI_UIM_PIN_PERM_BLOCKED ||
	    usim->app_state == QMI_UIM_APP_ST_PUK1_REQ ||
	    usim->app_state == QMI_UIM_APP_ST_BLOCKED) {
		return M2_PROV_DENY_PIN_BLOCKED;
	}
	if (usim->app_state != QMI_UIM_APP_ST_DETECTED) {
		return M2_PROV_DENY_NOT_DETECTED;
	}
	if (!mpss_m2_uim_aid_is_valid(usim->aid, usim->aid_len)) {
		return M2_PROV_DENY_BAD_AID;
	}
	return M2_PROV_ALLOW;
}

static __attribute__((unused)) enum mpss_m2_prov_decision
mpss_m2_uim_eval_prov(const struct mpss_m2_uim_state *u)
{
	return mpss_m2_uim_eval_prov_slot(u, 0U);
}

static bool
mpss_m2_uim_encode_event_reg(uint32_t mask, uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;

	if (out == NULL || len_out == NULL || cap < 16U) {
		return false;
	}
	if (!m1_tlv_put_u32(out, cap, &pos, 0x01U, mask)) {
		return false;
	}
	*len_out = pos;
	return true;
}

/*
 * Encode QMI_UIM_CHANGE_PROVISIONING_SESSION (0x0038) REQ:
 *   TLV 0x01: Session Change { u8 session_type = 0x00 (GW Primary) or 0x02 (GW Secondary), u8 activate = 1 }
 *   TLV 0x10: Application Information { u8 slot (1-based: 1 or 2), u8 aid_len, u8 aid[aid_len] }
 */
static bool
mpss_m2_uim_encode_change_prov_sess(uint8_t sess_type, uint8_t slot_1based, const uint8_t *aid,
    uint8_t aid_len, uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;
	uint8_t sess[2] = { sess_type, 1U };
	uint8_t app_info[34];

	if (out == NULL || len_out == NULL || aid == NULL ||
	    (sess_type != QMI_UIM_SESS_TYPE_GW_PRI && sess_type != QMI_UIM_SESS_TYPE_GW_SEC) ||
	    slot_1based == 0U || slot_1based > MPSS_M2_UIM_MAX_SLOTS ||
	    !mpss_m2_uim_aid_is_valid(aid, aid_len) || cap < 48U) {
		return false;
	}
	app_info[0] = slot_1based;
	app_info[1] = aid_len;
	memcpy(app_info + 2U, aid, aid_len);
	if (!m1_tlv_put(out, cap, &pos, 0x01U, sess, (uint16_t)sizeof(sess)) ||
	    !m1_tlv_put(out, cap, &pos, 0x10U, app_info, (uint16_t)(2U + aid_len))) {
		return false;
	}
	*len_out = pos;
	return true;
}

static __attribute__((unused)) bool
mpss_m2_uim_encode_change_prov(uint8_t slot_1based, const uint8_t *aid, uint8_t aid_len,
    uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	return mpss_m2_uim_encode_change_prov_sess(QMI_UIM_SESS_TYPE_GW_PRI,
	    slot_1based, aid, aid_len, out, cap, len_out);
}

/* ---- M2-2. QMI NAS indication registration & TLV parsers ---- */

static bool
mpss_m2_nas_encode_ind_reg(uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;
	uint8_t on = 1U;

	if (out == NULL || len_out == NULL || cap < 24U) {
		return false;
	}
	/* Official libqmi qmi-service-nas.json 0x0003: 0x13=Serving System, 0x18=Sys Info, 0x19=Sig Info */
	if (!m1_tlv_put(out, cap, &pos, 0x13U, &on, 1U) ||
	    !m1_tlv_put(out, cap, &pos, 0x18U, &on, 1U) ||
	    !m1_tlv_put(out, cap, &pos, 0x19U, &on, 1U)) {
		return false;
	}
	*len_out = pos;
	return true;
}

static uint8_t
m2_nas_rat_rank(uint8_t rat)
{
	switch (rat) {
	case QMI_NAS_RAT_NR5G:    return 5U;
	case QMI_NAS_RAT_LTE:     return 4U;
	case QMI_NAS_RAT_UMTS:    return 3U;
	case QMI_NAS_RAT_TDSCDMA: return 2U;
	case QMI_NAS_RAT_GSM:     return 1U;
	default:                  return 0U;
	}
}

static void
m2_nas_format_plmn(char *dst, size_t cap, uint16_t mcc, uint16_t mnc, bool pcs_3digit)
{
	if (mcc == 0U || mcc > 999U || mnc > 999U) {
		m1_strlcpy(dst, "none", cap);
		return;
	}
	if (pcs_3digit || mnc >= 100U) {
		snprintf(dst, cap, "%03u-%03u", (unsigned)mcc, (unsigned)mnc);
	} else {
		snprintf(dst, cap, "%03u-%02u", (unsigned)mcc, (unsigned)mnc);
	}
}

/*
 * Parse QMI_NAS_GET_SERVING_SYSTEM RESP & SERVING_SYSTEM_IND (0x0024):
 *   TLV 0x01: [0]=reg_state, [1]=cs_attach, [2]=ps_attach, [3]=sel_net,
 *             [4]=radio_if_count, [5..5+count-1]=radio_if[] (EXACT offset, no off-by-one!)
 *   TLV 0x12: [0..1]=mcc, [2..3]=mnc, [4]=desc_len, [5..]=description
 *   TLV 0x27: [0..1]=mcc, [2..3]=mnc, [4]=includes_pcs_digit
 */
static bool
mpss_m2_nas_parse_serving(const uint8_t *tlvs, uint32_t tlv_len, bool is_ind,
    struct mpss_m2_nas_state *st)
{
	const uint8_t *v = NULL;
	uint16_t vl = 0U;
	uint8_t best_rat = QMI_NAS_RAT_NONE;
	uint8_t best_rank = 0U;

	if (st == NULL || !m2_validate_tlv_stream(tlvs, tlv_len, !is_ind, NULL, NULL)) {
		return false;
	}
	/* Reject duplicate TLV 0x01 */
	{
		uint32_t off = 0U;
		uint32_t cnt01 = 0U;
		while (off + 3U <= tlv_len) {
			uint8_t t = tlvs[off];
			uint16_t l = m2_le16(tlvs + off + 1U);
			if (t == 0x01U) {
				cnt01++;
			}
			off += 3U + (uint32_t)l;
		}
		if (cnt01 != 1U) {
			return false;
		}
	}

	if (!m1_tlv_find(tlvs, tlv_len, 0x01U, &v, &vl)) {
		return false;
	}
	/* Exact length check: 4 scalar bytes + 1 count byte + count RAT bytes */
	if (vl < 5U || (uint32_t)vl != 5U + (uint32_t)v[4]) {
		return false;
	}
	st->reg_state = v[0];
	st->cs_attach = v[1];
	st->ps_attach = v[2];
	st->sel_net = v[3];
	for (uint8_t i = 0U; i < v[4]; i++) {
		uint8_t r = v[5U + i];
		uint8_t rk = m2_nas_rat_rank(r);
		if (rk > best_rank) {
			best_rank = rk;
			best_rat = r;
		}
	}
	st->serving_rat = best_rat;
	st->serving_ok = true;
	st->serving_rx_cnt++;

	if (m1_tlv_find(tlvs, tlv_len, 0x27U, &v, &vl) && vl >= 5U) {
		st->mnc_pcs_3digit = (v[4] != 0U);
	}
	if (m1_tlv_find(tlvs, tlv_len, 0x12U, &v, &vl) && vl >= 5U) {
		uint16_t mcc = m2_le16(v + 0U);
		uint16_t mnc = m2_le16(v + 2U);
		uint8_t dlen = v[4];
		if (mcc > 0U && mcc <= 999U && mnc <= 999U) {
			st->mcc = mcc;
			st->mnc = mnc;
			st->plmn_valid = true;
			m2_nas_format_plmn(st->plmn_str, sizeof(st->plmn_str), mcc, mnc, st->mnc_pcs_3digit);
		}
		if (dlen > 0U && 5U + (uint32_t)dlen <= (uint32_t)vl) {
			m1_sanitize_str(st->oper_name, sizeof(st->oper_name), v + 5U, dlen);
		}
	}
	return true;
}

static bool
m2_parse_ascii_mcc_mnc(const uint8_t mcc_b[3], const uint8_t mnc_b[3],
    uint16_t *mcc_out, uint16_t *mnc_out, bool *pcs3_out)
{
	uint16_t mcc = 0U, mnc = 0U;
	bool pcs3 = false;

	for (unsigned i = 0U; i < 3U; i++) {
		if (mcc_b[i] < '0' || mcc_b[i] > '9') {
			return false;
		}
		mcc = (uint16_t)(mcc * 10U + (uint16_t)(mcc_b[i] - '0'));
	}
	for (unsigned i = 0U; i < 2U; i++) {
		if (mnc_b[i] < '0' || mnc_b[i] > '9') {
			return false;
		}
		mnc = (uint16_t)(mnc * 10U + (uint16_t)(mnc_b[i] - '0'));
	}
	if (mnc_b[2] >= '0' && mnc_b[2] <= '9') {
		mnc = (uint16_t)(mnc * 10U + (uint16_t)(mnc_b[2] - '0'));
		pcs3 = true;
	} else if (mnc_b[2] != 0xFFU && mnc_b[2] != 0U && mnc_b[2] != ' ') {
		return false;
	}
	*mcc_out = mcc;
	*mnc_out = mnc;
	*pcs3_out = pcs3;
	return mcc > 0U;
}

/* Parse common 3GPP System Info v2 prefix (GSM 0x17, WCDMA 0x18, LTE 0x19, NR5G 0x4B/0x4D) */
static void
m2_nas_apply_sysinfo_block(const uint8_t *v, uint16_t vl, bool prefer_plmn, struct mpss_m2_nas_state *st)
{
	if (v == NULL || vl < 2U) {
		return;
	}
	if (v[0] != 0U) {
		st->sys_domain = v[1];
	}
	/* [19]=net_id_valid, [20..22]=MCC ASCII[3], [23..25]=MNC ASCII[3] */
	if (vl >= 26U && v[19] != 0U && (prefer_plmn || !st->plmn_valid)) {
		uint16_t mcc = 0U, mnc = 0U;
		bool pcs3 = false;
		if (m2_parse_ascii_mcc_mnc(v + 20U, v + 23U, &mcc, &mnc, &pcs3)) {
			st->mcc = mcc;
			st->mnc = mnc;
			st->mnc_pcs_3digit = pcs3;
			st->plmn_valid = true;
			m2_nas_format_plmn(st->plmn_str, sizeof(st->plmn_str), mcc, mnc, pcs3);
		}
	}
}

static bool
mpss_m2_nas_parse_sys_info(const uint8_t *tlvs, uint32_t tlv_len, bool is_ind,
    struct mpss_m2_nas_state *st)
{
	const uint8_t *v = NULL;
	uint16_t vl = 0U;
	bool saw_any = false;
	uint8_t nr_srv_tlv = is_ind ? 0x4CU : 0x4AU;
	uint8_t nr_sys_tlv = is_ind ? 0x4DU : 0x4BU;
	uint8_t endc_tlv   = is_ind ? 0x50U : 0x4EU;
	uint8_t dcnr_tlv   = is_ind ? 0x51U : 0x4FU;

	if (st == NULL || !m2_validate_tlv_stream(tlvs, tlv_len, !is_ind, NULL, NULL)) {
		return false;
	}
	if (m1_tlv_find(tlvs, tlv_len, 0x12U, &v, &vl) && vl >= 1U) {
		st->gsm_srv = v[0];
		saw_any = true;
	}
	if (m1_tlv_find(tlvs, tlv_len, 0x13U, &v, &vl) && vl >= 1U) {
		st->wcdma_srv = v[0];
		saw_any = true;
	}
	if (m1_tlv_find(tlvs, tlv_len, 0x14U, &v, &vl) && vl >= 1U) {
		st->lte_srv = v[0];
		saw_any = true;
	}
	if (m1_tlv_find(tlvs, tlv_len, nr_srv_tlv, &v, &vl) && vl >= 1U) {
		st->nr5g_srv = v[0];
		saw_any = true;
	}
	if (m1_tlv_find(tlvs, tlv_len, 0x17U, &v, &vl) && vl >= 2U) {
		m2_nas_apply_sysinfo_block(v, vl, false, st);
		saw_any = true;
	}
	if (m1_tlv_find(tlvs, tlv_len, 0x18U, &v, &vl) && vl >= 2U) {
		m2_nas_apply_sysinfo_block(v, vl, false, st);
		saw_any = true;
	}
	if (m1_tlv_find(tlvs, tlv_len, 0x19U, &v, &vl) && vl >= 2U) {
		m2_nas_apply_sysinfo_block(v, vl, st->lte_srv == QMI_NAS_SRV_AVAILABLE, st);
		saw_any = true;
	}
	if (m1_tlv_find(tlvs, tlv_len, nr_sys_tlv, &v, &vl) && vl >= 2U) {
		m2_nas_apply_sysinfo_block(v, vl, st->nr5g_srv == QMI_NAS_SRV_AVAILABLE, st);
		saw_any = true;
	}
	if (m1_tlv_find(tlvs, tlv_len, endc_tlv, &v, &vl) && vl >= 1U) {
		st->eutra_nr5g_avail = (v[0] != 0U);
		saw_any = true;
	}
	if (m1_tlv_find(tlvs, tlv_len, dcnr_tlv, &v, &vl) && vl >= 1U) {
		st->dcnr_restricted = (v[0] != 0U);
		saw_any = true;
	}
	if (!saw_any) {
		return false;
	}
	st->sys_info_ok = true;
	st->sys_info_rx_cnt++;
	return true;
}

/*
 * Parse QMI_NAS_GET_SIG_INFO (0x004F) / SIG_INFO_IND (0x0051) in pure integers (FP_ARITH=0):
 *   TLV 0x14 (LTE, 6 B): int8 rssi, int8 rsrq, int16 rsrp (dBm), int16 snr (0.1 dB)
 *   TLV 0x17 (5G NR, 4..6 B): int16 ss_rsrp (dBm), int16 ss_snr (0.1 dB), [optional int16 ss_rsrq]
 *   TLV 0x18 (5G NR Extended, 2 B): int16 ss_rsrq (dB)
 */
static bool
mpss_m2_nas_parse_sig_info(const uint8_t *tlvs, uint32_t tlv_len, bool is_ind,
    struct mpss_m2_nas_state *st)
{
	const uint8_t *v = NULL;
	uint16_t vl = 0U;
	bool saw_any = false;

	if (st == NULL || !m2_validate_tlv_stream(tlvs, tlv_len, !is_ind, NULL, NULL)) {
		return false;
	}
	/* LTE TLV 0x14 */
	if (m1_tlv_find(tlvs, tlv_len, 0x14U, &v, &vl) && vl >= 6U) {
		int8_t rssi = (int8_t)v[0];
		int8_t rsrq = (int8_t)v[1];
		int16_t rsrp = (int16_t)m2_le16(v + 2U);
		int16_t snr = (int16_t)m2_le16(v + 4U);
		if (rsrp >= -140 && rsrp <= -40) {
			st->lte_sig_valid = true;
			st->lte_rssi = rssi;
			st->lte_rsrq = rsrq;
			st->lte_rsrp = rsrp;
			st->lte_snr_deci = (snr >= -200 && snr <= 400) ? snr : MPSS_M2_SIG_UNAVAIL;
			saw_any = true;
		}
	}
	/* 5G NR TLV 0x17 (+ optional TLV 0x18 for SS-RSRQ) */
	if (m1_tlv_find(tlvs, tlv_len, 0x17U, &v, &vl) && vl >= 4U) {
		int16_t rsrp = (int16_t)m2_le16(v + 0U);
		int16_t snr = (int16_t)m2_le16(v + 2U);
		int16_t rsrq = MPSS_M2_SIG_UNAVAIL;
		if (vl >= 6U) {
			rsrq = (int16_t)m2_le16(v + 4U);
		}
		const uint8_t *v18 = NULL;
		uint16_t l18 = 0U;
		if (m1_tlv_find(tlvs, tlv_len, 0x18U, &v18, &l18) && l18 >= 2U) {
			rsrq = (int16_t)m2_le16(v18);
		}
		if (rsrp >= -156 && rsrp <= -31) {
			st->nr_sig_valid = true;
			st->nr_ss_rsrp = rsrp;
			st->nr_ss_snr_deci = (snr >= -230 && snr <= 400) ? snr : MPSS_M2_SIG_UNAVAIL;
			st->nr_ss_rsrq = (rsrq >= -43 && rsrq <= 20) ? rsrq : MPSS_M2_SIG_UNAVAIL;
			saw_any = true;
		}
	}
	if (!saw_any) {
		return false;
	}
	st->sig_info_ok = true;
	st->sig_info_rx_cnt++;
	return true;
}

static void
m2_fmt_deci_db(char *dst, size_t cap, int16_t deci)
{
	if (deci == MPSS_M2_SIG_UNAVAIL) {
		m1_strlcpy(dst, "na", cap);
		return;
	}
	int32_t v = (int32_t)deci;
	bool neg = v < 0;
	uint32_t mag = (uint32_t)(neg ? -v : v);
	snprintf(dst, cap, "%s%u.%u", neg ? "-" : "", mag / 10U, mag % 10U);
}

/* Format privacy-safe, pure-integer sysctl hw.nx789j_mpss_m2 summary (ZERO IMSI/ICCID/AID/FP) */
static void
mpss_m2_format_summary(const struct mpss_m2_state *m2, char *buf, size_t cap)
{
	const struct mpss_m2_uim_state *u = &m2->uim;
	const struct mpss_m2_uim_card_status *c = &u->card;
	const struct mpss_m2_nas_state *n = &m2->nas;
	const struct mpss_m2_uim_app_info *rep_app = c->gw_pri_app.present ? &c->gw_pri_app : &c->slot0_first_usim;
	char lte_snr[16], nr_snr[16], lte_s[40], nr_s[40];

	if (n->lte_sig_valid) {
		m2_fmt_deci_db(lte_snr, sizeof(lte_snr), n->lte_snr_deci);
		snprintf(lte_s, sizeof(lte_s), "%d/%d/%s", (int)n->lte_rsrp, (int)n->lte_rsrq, lte_snr);
	} else {
		m1_strlcpy(lte_s, "na", sizeof(lte_s));
	}
	if (n->nr_sig_valid) {
		m2_fmt_deci_db(nr_snr, sizeof(nr_snr), n->nr_ss_snr_deci);
		if (n->nr_ss_rsrq != MPSS_M2_SIG_UNAVAIL) {
			snprintf(nr_s, sizeof(nr_s), "%d/%d/%s", (int)n->nr_ss_rsrp, (int)n->nr_ss_rsrq, nr_snr);
		} else {
			snprintf(nr_s, sizeof(nr_s), "%d/na/%s", (int)n->nr_ss_rsrp, nr_snr);
		}
	} else {
		m1_strlcpy(nr_s, "na", sizeof(nr_s));
	}

	const struct mpss_m2_selfcheck *h = &m2->health;
	const struct mpss_pdc_snap *p = &m2->pdc;
	uint32_t leak_cnt = mpss_m2_selfcheck_leak_count(h);
	uint32_t chk_ok = mpss_m2_selfcheck_is_ok(h) ? 1U : 0U;
	char pdc_s[72];

	if (p->valid) {
		snprintf(pdc_s, sizeof(pdc_s),
		    "st=%s,s0=%d/%d/%d->%d/%d/%d,s1=%d/%d/%d->%d/%d/%d,fb=0x%x,r=%u",
		    mpss_pdc_phase_short(p->phase),
		    (int)p->b_sel[0], (int)p->b_flex[0], (int)p->b_ref[0],
		    (int)p->a_sel[0], (int)p->a_flex[0], (int)p->a_ref[0],
		    (int)p->b_sel[1], (int)p->b_flex[1], (int)p->b_ref[1],
		    (int)p->a_sel[1], (int)p->a_flex[1], (int)p->a_ref[1],
		    (unsigned)p->fallback_mask, (unsigned)p->retries);
	} else {
		m1_strlcpy(pdc_s, "st=off", sizeof(pdc_s));
	}

	snprintf(buf, cap,
	    "active=%u prov_en=%u dms_on=%u/%u/%d bb=%u "
	    "uim(ok=%u,fmt=%s,cards=%u,st=%u,err=%u,val=%d,busy=%d,gw=0x%04x/0x%04x,usim=%u,app_st=%u,pin=%s,prov=%s,att=%u,rc=%d/%d,ind=%u) "
	    "nas(ok=%u,reg=%u/%s,cs=%u,ps=%u,rat=%s,plmn=%s,oper=%s,srv=g%u/w%u/l%u/n%u,dom=%u,endc=%u/%u,lte=%s,nr=%s,rx=%u/%u/%u) "
	    "chk(ok=%u,proxy=0x%x/ho%u/fb%u/r%u/ce0=%u,sub1=%s/%d->%d/sk%u,ssr=%u/%u/hr%u,dark=%u/ipm%u,leak=%u/glq%u/glf%u/glt%u/glr%u/rmt%u/%u/tftp%u/%u/%u) "
	    "guard(efs_fsg_ro=%u,efs_rollbacks=%u,efs_rb_err=%u,efs_fsg_ro_rejects=%u,gl_starve_recov=%u,gl_stale_evict=%u) "
	    "hs(re=%u,ok=%u,er=%u) pdc(%s)",
	    m2->active ? 1U : 0U, u->prov_enabled ? 1U : 0U,
	    m2->dms_online_enabled ? 1U : 0U, m2->dms_online_attempted ? 1U : 0U, m2->dms_online_rc,
	    m2->bb_bridge_active ? 1U : 0U,
	    c->valid ? 1U : 0U, c->valid ? (c->is_extended ? "ext" : "leg") : "none",
	    c->num_cards, c->slot0_card_state, c->slot0_err_code,
	    (int)c->slot0_validity, (int)c->slot0_busy,
	    c->idx_gw_pri, c->idx_gw_sec,
	    c->slot0_first_usim.present ? 1U : 0U,
	    rep_app->present ? rep_app->app_state : 0U,
	    rep_app->present ? mpss_m2_pin_name(rep_app->effective_pin) : "none",
	    mpss_m2_prov_decision_name(u->last_prov_decision),
	    u->prov_attempted ? 1U : 0U, u->prov_res, u->prov_err, u->ind_rx_cnt,
	    (n->serving_ok || n->sys_info_ok || n->sig_info_ok) ? 1U : 0U,
	    n->reg_state, n->serving_ok ? mpss_m2_reg_name(n->reg_state) : "none",
	    n->cs_attach, n->ps_attach, mpss_m2_nas_rat_str(n),
	    n->plmn_valid ? n->plmn_str : "none",
	    n->oper_name[0] ? n->oper_name : "none",
	    n->gsm_srv, n->wcdma_srv, n->lte_srv, n->nr5g_srv, n->sys_domain,
	    n->eutra_nr5g_avail ? 1U : 0U, n->dcnr_restricted ? 1U : 0U,
	    lte_s, nr_s, n->serving_rx_cnt, n->sys_info_rx_cnt, n->sig_info_rx_cnt,
	    chk_ok, h->proxy_held_mask, h->handover_seen ? 1U : 0U, h->proxy_fallback ? 1U : 0U,
	    h->proxy_drop_retries, h->ce0_brackets,
	    mpss_m2_sub1_phase_short(h), (int)h->sub1_ims_before, (int)h->sub1_ims_after,
	    (unsigned)h->sub1_skipped,
	    h->ssr_crashes, h->ssr_total_restarts, h->ssr_healthy_resets,
	    h->dark_backoff ? 1U : 0U, h->ipa_dark_idle ? 1U : 0U,
	    leak_cnt, h->gl_rx_qlen, h->gl_partial_cnt, h->gl_stale_tx_cnt, h->gl_reaps_reconn,
	    h->rmtfs_open, h->rmtfs_reaps, h->tftp_active, h->tftp_pend_err, h->tftp_stall_resets,
	    h->efs_fsg_ro ? 1U : 0U, h->efs_rollbacks, h->efs_rb_err,
	    h->efs_fsg_ro_rejects, h->gl_starve_recov, h->gl_stale_evict,
	    u->hotswap_rearm_cnt, u->prov_ok_cnt, u->prov_err_cnt, pdc_s);
}

/* ---- M4 DPM/WDA/WDS QMAP sync, standalone cellular smoke & M3 readiness pure-logic helpers ---- */

#define QMI_SVC_WDS_M4                 1U
#define QMI_SVC_WDA_M4                 26U     /* 0x1A */
#define QMI_SVC_DPM_M4                 47U     /* 0x2F Data Port Mapper */
#define QRTR_LOCAL_PORT_WDA            0x4017U
#define QRTR_LOCAL_PORT_WDS            0x4018U
#define QRTR_LOCAL_PORT_DPM            0x4019U

#define QMI_DPM_OPEN_PORT              0x0020U
#define QMI_DPM_CLOSE_PORT             0x0021U
#define QMI_DPM_ERR_NO_EFFECT          0x001AU /* 26 */

#define QMI_WDA_SET_DATA_FORMAT        0x0020U
#define QMI_WDA_GET_DATA_FORMAT        0x0021U
#define QMI_WDA_LINK_RAW_IP            2U
#define QMI_WDA_AGG_QMAP_V1            5U
#define QMI_WDA_AGG_QMAP_V4            8U
#define QMI_WDA_AGG_QMAP_V5            9U

#define QMI_WDS_START_NETWORK          0x0020U
#define QMI_WDS_STOP_NETWORK           0x0021U
#define QMI_WDS_PKT_STATUS_IND         0x0022U
#define QMI_WDS_GET_CUR_SETTINGS       0x002DU
#define QMI_WDS_SET_IP_FAMILY          0x004DU
#define QMI_WDS_BIND_MUX_DATA_PORT     0x00A2U
#define QMI_WDS_ERR_NO_EFFECT          0x001AU
#define QMI_WDS_REQ_SETTINGS_V4        0x0000A310U /* DNS | IP | GW | MTU | IP_FAMILY */

#define QMI_IPA_EP_EMBEDDED_M4         4U
#define QMI_IPA_IFACE_DEFAULT_M4       1U
#define QMI_IPA_EP_AP_MODEM_TX_M4      2U      /* IPA_CLIENT_APPS_WAN_PROD -> DPM consumer_pipe_num */
#define QMI_IPA_EP_AP_MODEM_RX_M4      24U     /* IPA_CLIENT_APPS_WAN_CONS -> DPM producer_pipe_num */

#define MPSS_L1_DEFAULT_DELAY_S_VAL    45U
#define MPSS_L1_BB_DEFAULT_DELAY_S     8U
#define MPSS_BB_READY_STABLE_MS        500ULL
#define MPSS_BB_READY_IPA_WAIT_MS      4000ULL
#define MPSS_BB_READY_FALLBACK_MS      8000ULL

static uint32_t
mpss_l1_default_delay_s(uint32_t mode, bool bb_bridge_enabled)
{
	return (bb_bridge_enabled && mode >= 5U) ? MPSS_L1_BB_DEFAULT_DELAY_S : MPSS_L1_DEFAULT_DELAY_S_VAL;
}

struct mpss_bb_ready_gate {
	bool     published;
	bool     core_seen;
	bool     stable_seen;
	uint64_t core_first_ms;
	uint64_t stable_since_ms;
};

static bool
mpss_bb_ready_eval(struct mpss_bb_ready_gate *gate, bool bb_bridge_active,
    bool core_qmi_ok, bool min_qmi_ok, bool ipa_enabled, bool ipa_dpm_ok,
    uint64_t t_ready_ms, uint64_t now)
{
	if (gate == NULL || !bb_bridge_active || gate->published) {
		return false;
	}
	if (core_qmi_ok) {
		if (!gate->core_seen) {
			gate->core_seen = true;
			gate->core_first_ms = now;
		}
		bool ipa_wait_expired = (now >= gate->core_first_ms) &&
		    ((now - gate->core_first_ms) >= MPSS_BB_READY_IPA_WAIT_MS);
		if (!ipa_enabled || ipa_dpm_ok || ipa_wait_expired) {
			if (!gate->stable_seen) {
				gate->stable_seen = true;
				gate->stable_since_ms = now;
			}
			if (now >= gate->stable_since_ms &&
			    (now - gate->stable_since_ms) >= MPSS_BB_READY_STABLE_MS) {
				gate->published = true;
				return true;
			}
		}
	}
	if (min_qmi_ok && now >= t_ready_ms &&
	    (now - t_ready_ms) >= MPSS_BB_READY_FALLBACK_MS) {
		gate->published = true;
		return true;
	}
	return false;
}

#define MPSS_BB_SSR_ONLINE_TMO_MS      1000ULL

enum mpss_bb_ssr_online_action {
	MPSS_SSR_ONLINE_SKIP = 0,
	MPSS_SSR_ONLINE_SEND,
	MPSS_SSR_ONLINE_WAIT,
	MPSS_SSR_ONLINE_TIMEOUT,
};

/*
 * Pure-logic gate for SSR boot #1+ DMS=5 -> DMS=0 (ONLINE) auto-recovery when bb=1:
 *   - Strictly disabled on boot #0 (ssr_restarts == 0), !efs_ready, or !want_online
 *     (preserves Airplane Mode / LPM if CommCenter last commanded DMS != 0).
 *   - Fires one-shot once core QMI (+ IPA/DPM if bb_ipa=1) are online, before modem_ready=1.
 *   - Bounded 1000 ms timeout guarantees modem_ready=1 can never deadlock.
 */
static enum mpss_bb_ssr_online_action
mpss_bb_ssr_dms_online_eval(bool bb_bridge_active, uint32_t ssr_restarts,
    bool dms_found, bool core_ok, bool ipa_enabled, bool ipa_dpm_ok,
    bool efs_ready, bool want_online, bool sent, bool done,
    uint64_t sent_ms, uint64_t now)
{
	if (!bb_bridge_active || ssr_restarts == 0U || !efs_ready || !want_online || done) {
		return MPSS_SSR_ONLINE_SKIP;
	}
	if (!sent) {
		if (dms_found && core_ok && (!ipa_enabled || ipa_dpm_ok)) {
			return MPSS_SSR_ONLINE_SEND;
		}
		return MPSS_SSR_ONLINE_SKIP;
	}
	if (now >= sent_ms && (now - sent_ms) >= MPSS_BB_SSR_ONLINE_TMO_MS) {
		return MPSS_SSR_ONLINE_TIMEOUT;
	}
	return MPSS_SSR_ONLINE_WAIT;
}

enum mpss_ipa_smoke_state {
	MPSS_SMOKE_IDLE = 0,
	MPSS_SMOKE_WAIT_IPA,
	MPSS_SMOKE_WAIT_NET,
	MPSS_SMOKE_WDA_GET_SENT,
	MPSS_SMOKE_WDA_SENT,
	MPSS_SMOKE_BIND_SENT,
	MPSS_SMOKE_IPFAM_SENT,
	MPSS_SMOKE_START_SENT,
	MPSS_SMOKE_GETSET_SENT,
	MPSS_SMOKE_UP,
	MPSS_SMOKE_STOPPING,
	MPSS_SMOKE_ERR,
};

struct mpss_m4_wda_fmt {
	bool     valid;
	uint8_t  qos_fmt;
	uint32_t llp;
	uint32_t ul_agg;
	uint32_t dl_agg;
	uint32_t dl_max_dgram;
	uint32_t dl_max_size;
	uint32_t ul_max_dgram;
	uint32_t ul_max_size;
	uint32_t dl_min_pad;
	uint8_t  flow_ctrl;
};

struct mpss_ipa_smoke_info {
	enum mpss_ipa_smoke_state state;
	uint32_t req_flag;
	int32_t  rc;
	uint32_t qmap_ver;
	uint32_t v4_ip;
	uint32_t v4_mask;
	uint32_t v4_gw;
	uint32_t v4_dns1;
	uint32_t v4_dns2;
	uint32_t mtu;
	uint32_t pkt_handle;
	bool     dpm_found;
	bool     dpm_opened;
	bool     wda_found;
	bool     wds_found;
	uint8_t  ps_attach;
	int32_t  dms_op;
};

static uint32_t
m4_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void
m4_wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)((v >> 8) & 0xFFU);
	p[2] = (uint8_t)((v >> 16) & 0xFFU);
	p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static bool
mpss_m4_wda_agg_to_qmap(uint32_t ul_proto, uint32_t dl_proto, uint32_t *qmap_ver_out)
{
	uint32_t p = (dl_proto != 0U) ? dl_proto : ul_proto;
	uint32_t v = 0U;

	if (p == QMI_WDA_AGG_QMAP_V5) {
		v = 5U;
	} else if (p == QMI_WDA_AGG_QMAP_V4) {
		v = 4U;
	} else if (p == QMI_WDA_AGG_QMAP_V1) {
		v = 1U;
	} else if (ul_proto == QMI_WDA_AGG_QMAP_V5) {
		v = 5U;
	} else if (ul_proto == QMI_WDA_AGG_QMAP_V4) {
		v = 4U;
	} else if (ul_proto == QMI_WDA_AGG_QMAP_V1) {
		v = 1U;
	} else {
		return false;
	}
	if (qmap_ver_out != NULL) {
		*qmap_ver_out = v;
	}
	return true;
}

/* QMI SSCTL v2 subsystem SSR event values (service 43 = 0x2b, msg 0x0023) */
enum {
	MPSS_SSCTL_EVT_BEFORE_POWERUP  = 0U,
	MPSS_SSCTL_EVT_AFTER_POWERUP   = 1U,
	MPSS_SSCTL_EVT_BEFORE_SHUTDOWN = 2U,
	MPSS_SSCTL_EVT_AFTER_SHUTDOWN  = 3U,
};

enum {
	MPSS_SSCTL_DRIVEN_FORCED   = 0U,
	MPSS_SSCTL_DRIVEN_GRACEFUL = 1U,
};

static bool
mpss_m1_encode_ssctl_subsys_event(uint16_t txn_id, const char *subsys_name,
    uint32_t event, bool forced, uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint8_t name_tlv[16];
	uint8_t u32_buf[4];
	uint32_t pos = 7U;
	size_t nlen;

	if (subsys_name == NULL || out == NULL || len_out == NULL || event > MPSS_SSCTL_EVT_AFTER_SHUTDOWN) {
		return false;
	}
	nlen = strlen(subsys_name);
	if (nlen == 0U || nlen > 15U || cap < 7U + 3U + 1U + (uint32_t)nlen + 14U) {
		return false;
	}
	/* TLV 0x01: 1-byte length prefix + subsystem ASCII name */
	name_tlv[0] = (uint8_t)nlen;
	memcpy(name_tlv + 1U, subsys_name, nlen);
	if (!m1_tlv_put(out, cap, &pos, 0x01U, name_tlv, (uint16_t)(1U + nlen))) {
		return false;
	}
	/* TLV 0x02: 4-byte LE subsystem SSR event enum */
	m4_wr_le32(u32_buf, event);
	if (!m1_tlv_put(out, cap, &pos, 0x02U, u32_buf, 4U)) {
		return false;
	}
	/* TLV 0x10: optional 4-byte LE evt_driven enum (0=FORCED, 1=GRACEFUL) */
	m4_wr_le32(u32_buf, forced ? MPSS_SSCTL_DRIVEN_FORCED : MPSS_SSCTL_DRIVEN_GRACEFUL);
	if (!m1_tlv_put(out, cap, &pos, 0x10U, u32_buf, 4U)) {
		return false;
	}
	/* Complete 7-byte QMI header */
	out[0] = 0x00U; /* QMI_FLAG_REQ */
	out[1] = (uint8_t)(txn_id & 0xFFU);
	out[2] = (uint8_t)((txn_id >> 8) & 0xFFU);
	out[3] = 0x23U; /* QMI_SSCTL_SUBSYS_EVENT_REQ = 0x0023 */
	out[4] = 0x00U;
	out[5] = (uint8_t)((pos - 7U) & 0xFFU);
	out[6] = (uint8_t)(((pos - 7U) >> 8) & 0xFFU);
	*len_out = pos;
	return true;
}

static bool
mpss_m4_dpm_encode_open_port(uint32_t ep_type, uint32_t iface_id, uint32_t rx_ep, uint32_t tx_ep,
    uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;
	uint8_t hw_port[17];

	if (out == NULL || len_out == NULL || cap < 27U) {
		return false;
	}
	/* TLV 0x11: Hardware Data Ports = {u8 count=1, u32 ep_type, u32 iface_id, u32 rx_ep, u32 tx_ep} */
	hw_port[0] = 1U;
	m4_wr_le32(hw_port + 1U, ep_type);
	m4_wr_le32(hw_port + 5U, iface_id);
	m4_wr_le32(hw_port + 9U, rx_ep);
	m4_wr_le32(hw_port + 13U, tx_ep);
	if (!m1_tlv_put(out, cap, &pos, 0x11U, hw_port, (uint16_t)sizeof(hw_port))) {
		return false;
	}
	*len_out = pos;
	return true;
}

static bool
mpss_m4_dpm_parse_open_rsp(const uint8_t *tlvs, uint32_t tlv_len,
    uint16_t *res_out, uint16_t *err_out)
{
	uint16_t res = 1U, err = 0U;
	uint32_t off = 0U;
	bool saw_res = false;

	if (!m2_validate_tlv_stream(tlvs, tlv_len, false, NULL, NULL)) {
		if (res_out != NULL) *res_out = 1U;
		if (err_out != NULL) *err_out = 1U;
		return false;
	}
	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = m2_le16(tlvs + off + 1U);
		if (t == 0x02U && l == 4U) {
			saw_res = true;
			res = m2_le16(tlvs + off + 3U);
			err = m2_le16(tlvs + off + 5U);
		}
		off += 3U + (uint32_t)l;
	}
	if (res_out != NULL) *res_out = res;
	if (err_out != NULL) *err_out = err;
	return saw_res && (res == 0U || (res == 1U && err == QMI_DPM_ERR_NO_EFFECT));
}

static bool
mpss_m4_wda_encode_get_format(uint32_t ep_type, uint32_t iface_id,
    uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;
	uint8_t ep8[8];

	if (out == NULL || len_out == NULL || cap < 18U) {
		return false;
	}
	m4_wr_le32(ep8 + 0U, ep_type);
	m4_wr_le32(ep8 + 4U, iface_id);
	if (!m1_tlv_put(out, cap, &pos, 0x10U, ep8, 8U)) {
		return false;
	}
	*len_out = pos;
	return true;
}

static bool
mpss_m4_wda_encode_set_format(uint32_t agg_proto, uint32_t dl_max_size,
    uint32_t ep_type, uint32_t iface_id, uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;
	uint8_t u4[4], ep8[8];

	if (out == NULL || len_out == NULL || cap < 80U) {
		return false;
	}
	/* Omit TLV 0x10 (QoS Format) per ModemManager/libqmi to avoid firmware err=70 */
	m4_wr_le32(u4, QMI_WDA_LINK_RAW_IP);
	if (!m1_tlv_put(out, cap, &pos, 0x11U, u4, 4U)) {
		return false;
	}
	m4_wr_le32(u4, agg_proto);
	if (!m1_tlv_put(out, cap, &pos, 0x12U, u4, 4U) ||
	    !m1_tlv_put(out, cap, &pos, 0x13U, u4, 4U)) {
		return false;
	}
	m4_wr_le32(u4, 32U);
	if (!m1_tlv_put(out, cap, &pos, 0x15U, u4, 4U)) {
		return false;
	}
	m4_wr_le32(u4, dl_max_size);
	if (!m1_tlv_put(out, cap, &pos, 0x16U, u4, 4U)) {
		return false;
	}
	m4_wr_le32(ep8 + 0U, ep_type);
	m4_wr_le32(ep8 + 4U, iface_id);
	if (!m1_tlv_put(out, cap, &pos, 0x17U, ep8, 8U)) {
		return false;
	}
	/* Preserve bounded UL aggregation (1 datagram, 2048 B) so MPSS never inflates ul_max_size to 64512 */
	m4_wr_le32(u4, 1U);
	if (!m1_tlv_put(out, cap, &pos, 0x1BU, u4, 4U)) {
		return false;
	}
	m4_wr_le32(u4, 2048U);
	if (!m1_tlv_put(out, cap, &pos, 0x1CU, u4, 4U)) {
		return false;
	}
	*len_out = pos;
	return true;
}

static bool
mpss_m4_wda_parse_format_rsp(const uint8_t *tlvs, uint32_t tlv_len,
    uint16_t *res_out, uint16_t *err_out, struct mpss_m4_wda_fmt *fmt_out)
{
	uint16_t res = 1U, err = 0U;
	struct mpss_m4_wda_fmt fmt;
	uint32_t off = 0U;

	memset(&fmt, 0, sizeof(fmt));
	if (fmt_out != NULL) {
		memset(fmt_out, 0, sizeof(*fmt_out));
	}
	if (!m2_validate_tlv_stream(tlvs, tlv_len, true, &res, &err)) {
		if (res_out != NULL) *res_out = res;
		if (err_out != NULL) *err_out = err;
		return false;
	}
	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = m2_le16(tlvs + off + 1U);
		if (t == 0x10U && l >= 1U) {
			fmt.qos_fmt = tlvs[off + 3U];
		} else if (t == 0x11U && l >= 4U) {
			fmt.llp = m4_le32(tlvs + off + 3U);
		} else if (t == 0x12U && l >= 4U) {
			fmt.ul_agg = m4_le32(tlvs + off + 3U);
		} else if (t == 0x13U && l >= 4U) {
			fmt.dl_agg = m4_le32(tlvs + off + 3U);
		} else if (t == 0x15U && l >= 4U) {
			fmt.dl_max_dgram = m4_le32(tlvs + off + 3U);
		} else if (t == 0x16U && l >= 4U) {
			fmt.dl_max_size = m4_le32(tlvs + off + 3U);
		} else if (t == 0x17U && l >= 4U) {
			fmt.ul_max_dgram = m4_le32(tlvs + off + 3U);
		} else if (t == 0x18U && l >= 4U) {
			fmt.ul_max_size = m4_le32(tlvs + off + 3U);
		} else if (t == 0x1AU && l >= 4U) {
			fmt.dl_min_pad = m4_le32(tlvs + off + 3U);
		} else if (t == 0x1BU && l >= 1U) {
			fmt.flow_ctrl = tlvs[off + 3U];
		}
		off += 3U + (uint32_t)l;
	}
	fmt.valid = true;
	if (res_out != NULL) *res_out = res;
	if (err_out != NULL) *err_out = err;
	if (fmt_out != NULL) *fmt_out = fmt;
	return true;
}

static bool
mpss_m4_wda_fmt_usable(const struct mpss_m4_wda_fmt *f, uint32_t max_rx_buf,
    uint32_t *qmap_ver_out)
{
	uint32_t qv = 0U;

	if (f == NULL || !f->valid || f->llp != QMI_WDA_LINK_RAW_IP) {
		return false;
	}
	/*
	 * SM8750 Embedded IPA (ep=4:1) reports TLV 0x16=63 (KB-unit HW cap; actual DL aggregation is
	 * strictly bounded to 6 KB <= max_rx_buf by AP ENDP_INIT_AGGR(EP 24)). Adopt valid Raw-IP+QMAP
	 * when dl_max_size is either the Embedded KB cap (1..64) or a byte size in [1500, max_rx_buf].
	 */
	bool dl_sz_ok = (f->dl_max_size >= 1U && f->dl_max_size <= 64U) ||
	    (f->dl_max_size >= 1500U && f->dl_max_size <= max_rx_buf);
	if (f->ul_agg != f->dl_agg || !dl_sz_ok) {
		return false;
	}
	if (!mpss_m4_wda_agg_to_qmap(f->ul_agg, f->dl_agg, &qv)) {
		return false;
	}
	if (qmap_ver_out != NULL) {
		*qmap_ver_out = qv;
	}
	return true;
}

static bool
mpss_m4_smoke_timed_out(uint64_t now, uint64_t state_ms, uint64_t limit_ms)
{
	return (now >= state_ms) && ((now - state_ms) >= limit_ms);
}

enum mpss_m4_net_action {
	MPSS_NET_WAIT = 0,
	MPSS_NET_PROCEED_ATTACHED,
	MPSS_NET_PROCEED_DMS_FALLBACK,
	MPSS_NET_TIMEOUT,
};

/*
 * Pure-logic WAIT_NET progression gate for standalone IPA smoke:
 *   1. Immediate proceed when NAS reports ps_attach==1 or reg_state==1 (registered);
 *   2. 15 s fallback when DMS is already ONLINE (0) — prevents deadlock when CommCenter
 *      already drove DMS ONLINE and/or saturated MPSS QMI_NAS client slots;
 *   3. 45 s hard timeout when neither attached nor DMS ONLINE.
 */
static enum mpss_m4_net_action
mpss_m4_smoke_net_eval(bool serving_ok, uint8_t reg_state, uint8_t ps_attach,
    int32_t dms_op, uint64_t elapsed_ms)
{
	if (serving_ok && (ps_attach == 1U || reg_state == 1U)) {
		return MPSS_NET_PROCEED_ATTACHED;
	}
	if (elapsed_ms >= 15000ULL && dms_op == (int32_t)QMI_DMS_OP_ONLINE) {
		return MPSS_NET_PROCEED_DMS_FALLBACK;
	}
	if (elapsed_ms >= 45000ULL) {
		return MPSS_NET_TIMEOUT;
	}
	return MPSS_NET_WAIT;
}

/*
 * Choose target WDA aggregation protocol for WDA_SET_DATA_FORMAT when WDA_GET_DATA_FORMAT
 * could not be adopted directly (e.g. dl_max_size > 8192 or unconfigured):
 *   - First attempt: preserve CommCenter's already-negotiated Raw-IP QMAP protocol
 *     (9=QMAPv5, 8=QMAPv4, or 5=QMAPv1) while clamping dl_max_size=8192; if none yet,
 *     prefer QMAPv1 (5).
 *   - Fallback attempt: toggle between QMAPv5 (9) and QMAPv1 (5).
 */
static uint32_t
mpss_m4_wda_choose_set_agg(const struct mpss_m4_wda_fmt *get_fmt, bool is_fallback)
{
	uint32_t pref = QMI_WDA_AGG_QMAP_V1;

	if (get_fmt != NULL && get_fmt->valid && get_fmt->llp == QMI_WDA_LINK_RAW_IP &&
	    get_fmt->ul_agg == get_fmt->dl_agg &&
	    mpss_m4_wda_agg_to_qmap(get_fmt->ul_agg, get_fmt->dl_agg, NULL)) {
		pref = get_fmt->ul_agg;
	}
	if (!is_fallback) {
		return pref;
	}
	return (pref == QMI_WDA_AGG_QMAP_V5) ? QMI_WDA_AGG_QMAP_V1 : QMI_WDA_AGG_QMAP_V5;
}

#if defined(HAKIOS_MODEM_M2_HOST_TEST)
static bool
mpss_m4_wda_parse_set_format_rsp(const uint8_t *tlvs, uint32_t tlv_len,
    uint16_t *res_out, uint16_t *err_out, uint32_t *ul_proto_out, uint32_t *dl_proto_out)
{
	struct mpss_m4_wda_fmt fmt;
	bool ok = mpss_m4_wda_parse_format_rsp(tlvs, tlv_len, res_out, err_out, &fmt);

	if (ul_proto_out != NULL) {
		*ul_proto_out = ok ? fmt.ul_agg : 0U;
	}
	if (dl_proto_out != NULL) {
		*dl_proto_out = ok ? fmt.dl_agg : 0U;
	}
	return ok;
}
#endif

static bool
mpss_m4_wds_encode_bind_mux(uint32_t ep_type, uint32_t iface_id, uint8_t mux_id,
    uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;
	uint8_t ep8[8];

	if (out == NULL || len_out == NULL || cap < 24U) {
		return false;
	}
	m4_wr_le32(ep8 + 0U, ep_type);
	m4_wr_le32(ep8 + 4U, iface_id);
	if (!m1_tlv_put(out, cap, &pos, 0x10U, ep8, 8U) ||
	    !m1_tlv_put(out, cap, &pos, 0x11U, &mux_id, 1U)) {
		return false;
	}
	*len_out = pos;
	return true;
}

static bool
mpss_m4_wds_encode_set_ip_family(uint8_t ip_fam, uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;

	if (out == NULL || len_out == NULL || cap < 12U) {
		return false;
	}
	if (!m1_tlv_put(out, cap, &pos, 0x01U, &ip_fam, 1U)) {
		return false;
	}
	*len_out = pos;
	return true;
}

static bool
mpss_m4_wds_encode_start_net(uint8_t ip_fam, uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;

	if (out == NULL || len_out == NULL || cap < 12U) {
		return false;
	}
	if (!m1_tlv_put(out, cap, &pos, 0x19U, &ip_fam, 1U)) {
		return false;
	}
	*len_out = pos;
	return true;
}

static bool
mpss_m4_wds_encode_stop_net(uint32_t pkt_handle, uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;
	uint8_t u4[4];

	if (out == NULL || len_out == NULL || cap < 16U) {
		return false;
	}
	m4_wr_le32(u4, pkt_handle);
	if (!m1_tlv_put(out, cap, &pos, 0x01U, u4, 4U)) {
		return false;
	}
	*len_out = pos;
	return true;
}

static bool
mpss_m4_wds_encode_get_settings(uint32_t req_mask, uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;
	uint8_t u4[4];

	if (out == NULL || len_out == NULL || cap < 16U) {
		return false;
	}
	m4_wr_le32(u4, req_mask);
	if (!m1_tlv_put(out, cap, &pos, 0x10U, u4, 4U)) {
		return false;
	}
	*len_out = pos;
	return true;
}

static bool
mpss_m4_wds_parse_start_rsp_ex(const uint8_t *tlvs, uint32_t tlv_len,
    uint16_t *res_out, uint16_t *err_out, uint32_t *pkt_handle_out,
    uint16_t *call_end_out, uint16_t *verb_type_out, uint16_t *verb_reason_out)
{
	uint16_t res = 1U, err = 0U;
	uint32_t hdl = 0U;
	uint16_t cer = 0U, vtype = 0U, vreason = 0U;
	uint32_t off = 0U;

	if (pkt_handle_out != NULL) *pkt_handle_out = 0U;
	if (call_end_out != NULL) *call_end_out = 0U;
	if (verb_type_out != NULL) *verb_type_out = 0U;
	if (verb_reason_out != NULL) *verb_reason_out = 0U;
	if (!m2_validate_tlv_stream(tlvs, tlv_len, false, NULL, NULL)) {
		if (res_out != NULL) *res_out = 1U;
		if (err_out != NULL) *err_out = 1U;
		return false;
	}
	bool saw_res = false;
	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = m2_le16(tlvs + off + 1U);
		if (t == 0x02U && l == 4U) {
			saw_res = true;
			res = m2_le16(tlvs + off + 3U);
			err = m2_le16(tlvs + off + 5U);
		} else if (t == 0x01U && l >= 4U) {
			hdl = m4_le32(tlvs + off + 3U);
		} else if (t == 0x10U && l >= 2U) {
			cer = m2_le16(tlvs + off + 3U);
		} else if (t == 0x11U && l >= 4U) {
			vtype = m2_le16(tlvs + off + 3U);
			vreason = m2_le16(tlvs + off + 5U);
		}
		off += 3U + (uint32_t)l;
	}
	if (res_out != NULL) *res_out = res;
	if (err_out != NULL) *err_out = err;
	if (pkt_handle_out != NULL) *pkt_handle_out = hdl;
	if (call_end_out != NULL) *call_end_out = cer;
	if (verb_type_out != NULL) *verb_type_out = vtype;
	if (verb_reason_out != NULL) *verb_reason_out = vreason;
	return saw_res && (res == 0U || (res == 1U && err == QMI_WDS_ERR_NO_EFFECT));
}

#if defined(HAKIOS_MODEM_M2_HOST_TEST)
static bool
mpss_m4_wds_parse_start_rsp(const uint8_t *tlvs, uint32_t tlv_len,
    uint16_t *res_out, uint16_t *err_out, uint32_t *pkt_handle_out)
{
	return mpss_m4_wds_parse_start_rsp_ex(tlvs, tlv_len, res_out, err_out,
	    pkt_handle_out, NULL, NULL, NULL);
}
#endif

static bool
mpss_m4_wds_parse_current_settings(const uint8_t *tlvs, uint32_t tlv_len,
    struct mpss_ipa_smoke_info *out, uint16_t *res_out, uint16_t *err_out)
{
	uint16_t res = 1U, err = 0U;
	uint32_t off = 0U;

	if (out == NULL) {
		return false;
	}
	if (!m2_validate_tlv_stream(tlvs, tlv_len, true, &res, &err)) {
		if (res_out != NULL) *res_out = res;
		if (err_out != NULL) *err_out = err;
		return false;
	}
	out->v4_ip = 0U;
	out->v4_mask = 0U;
	out->v4_gw = 0U;
	out->v4_dns1 = 0U;
	out->v4_dns2 = 0U;
	out->mtu = 1500U;
	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = m2_le16(tlvs + off + 1U);
		if (l >= 4U) {
			uint32_t v = m4_le32(tlvs + off + 3U);
			if (t == 0x1EU) {
				out->v4_ip = v;
			} else if (t == 0x20U) {
				out->v4_gw = v;
			} else if (t == 0x21U) {
				out->v4_mask = v;
			} else if (t == 0x15U) {
				out->v4_dns1 = v;
			} else if (t == 0x16U) {
				out->v4_dns2 = v;
			} else if (t == 0x29U && v >= 576U && v <= 2048U) {
				out->mtu = v;
			}
		}
		off += 3U + (uint32_t)l;
	}
	if (res_out != NULL) *res_out = res;
	if (err_out != NULL) *err_out = err;
	return true;
}

static const char *
mpss_m4_smoke_state_name(enum mpss_ipa_smoke_state st)
{
	switch (st) {
	case MPSS_SMOKE_IDLE:         return "idle";
	case MPSS_SMOKE_WAIT_IPA:     return "wait_ipa";
	case MPSS_SMOKE_WAIT_NET:     return "wait_net";
	case MPSS_SMOKE_WDA_GET_SENT: return "wda_get_sent";
	case MPSS_SMOKE_WDA_SENT:     return "wda_sent";
	case MPSS_SMOKE_BIND_SENT:    return "bind_sent";
	case MPSS_SMOKE_IPFAM_SENT:   return "ipfam_sent";
	case MPSS_SMOKE_START_SENT:   return "start_sent";
	case MPSS_SMOKE_GETSET_SENT:  return "getset_sent";
	case MPSS_SMOKE_UP:           return "up";
	case MPSS_SMOKE_STOPPING:     return "stopping";
	case MPSS_SMOKE_ERR:          return "err";
	default:                      return "unknown";
	}
}

static void
mpss_m4_smoke_format_status(const struct mpss_ipa_smoke_info *s, char *buf, size_t cap)
{
	if (s == NULL || buf == NULL || cap == 0U) {
		return;
	}
	snprintf(buf, cap,
	    "state=%s req=%u rc=%d qmap=v%u "
	    "v4=%u.%u.%u.%u mask=%u.%u.%u.%u gw=%u.%u.%u.%u "
	    "dns1=%u.%u.%u.%u dns2=%u.%u.%u.%u mtu=%u pkt_handle=0x%x "
	    "dpm=%u/%u wda=%u wds=%u ps=%u dms=%d",
	    mpss_m4_smoke_state_name(s->state), s->req_flag, s->rc, s->qmap_ver,
	    (s->v4_ip >> 24) & 0xFFU, (s->v4_ip >> 16) & 0xFFU,
	    (s->v4_ip >> 8) & 0xFFU, s->v4_ip & 0xFFU,
	    (s->v4_mask >> 24) & 0xFFU, (s->v4_mask >> 16) & 0xFFU,
	    (s->v4_mask >> 8) & 0xFFU, s->v4_mask & 0xFFU,
	    (s->v4_gw >> 24) & 0xFFU, (s->v4_gw >> 16) & 0xFFU,
	    (s->v4_gw >> 8) & 0xFFU, s->v4_gw & 0xFFU,
	    (s->v4_dns1 >> 24) & 0xFFU, (s->v4_dns1 >> 16) & 0xFFU,
	    (s->v4_dns1 >> 8) & 0xFFU, s->v4_dns1 & 0xFFU,
	    (s->v4_dns2 >> 24) & 0xFFU, (s->v4_dns2 >> 16) & 0xFFU,
	    (s->v4_dns2 >> 8) & 0xFFU, s->v4_dns2 & 0xFFU,
	    s->mtu, s->pkt_handle,
	    s->dpm_found ? 1U : 0U, s->dpm_opened ? 1U : 0U,
	    s->wda_found ? 1U : 0U, s->wds_found ? 1U : 0U,
	    (unsigned)s->ps_attach, s->dms_op);
}

/* ---- P0-2 Tier 1: Zero-EFS Modem IMS Quiesce (QMI IMSS svc=18 + QMI IMSA svc=33) ---- */

#define QMI_SVC_IMSS                   18U     /* 0x12 IMS Settings (ver=1, inst=0) */
#define QMI_SVC_IMSA                   33U     /* 0x21 IMS Application (ver=1, inst=0) */
#define QRTR_LOCAL_PORT_IMSS           0x401AU
#define QRTR_LOCAL_PORT_IMSA           0x401BU

#define QMI_IMSS_SET_SVC_ENABLE        0x008FU
#define QMI_IMSS_GET_SVC_ENABLE        0x0090U /* TLV +1 shift vs 0x008F/0x0091: 0x11=volte, 0x19=ims_en */
#define QMI_IMSS_SVC_ENABLE_IND        0x0091U
#define QMI_IMSS_BIND_SUB              0x0098U /* TLV 0x01 u32 sub_type (0=PRIMARY) */

#define QMI_IMSA_GET_REG_STATUS        0x0020U
#define QMI_IMSA_GET_SVC_STATUS        0x0021U
#define QMI_IMSA_BIND_SUB              0x0033U /* TLV 0x10 u32 sub_type (0=PRIMARY) */

#define QMI_IMS_SUB_PRIMARY            0U
#define QMI_IMS_SUB_SECONDARY          1U
#define QMI_IMS_ERR_INVALID_ARG        0x0010U /* 16 */
#define QMI_IMS_ERR_INVALID_TLV        0x0011U /* 17 */
#define QMI_IMS_ERR_NO_EFFECT          0x001AU /* 26 */
#define QMI_IMS_ERR_INVALID_ID         0x0029U /* 41 */
#define QMI_IMS_ERR_NOT_SUPPORTED      0x005EU /* 94 */
#define MPSS_IMS_STEP_TMO_MS           2000ULL
#define MPSS_IMS_RETRY_BACKOFF_MS      1000ULL
#define MPSS_IMS_POST_SETTLE_MS        500ULL
#define MPSS_IMS_MAX_RETRIES           5U
#define MPSS_IMS_SUB1_MAX_RETRIES      1U

struct mpss_imss_svc_info {
	bool     valid;
	uint16_t res;
	uint16_t err;
	int32_t  settings_err; /* -1 if TLV 0x10 absent, else u32_le (1 = IMS_NOT_READY) */
	int8_t   volte;        /* -1 absent, else 0/1 */
	int8_t   vt;           /* -1 absent, else 0/1 */
	int8_t   wfc;          /* -1 absent, else 0/1 */
	int8_t   ims_en;       /* -1 absent, else 0/1 (Get TLV 0x19 / Ind TLV 0x18) */
	int8_t   ut;           /* -1 absent, else 0/1 */
	int8_t   sms;          /* -1 absent, else 0/1 */
	int8_t   ussd;         /* -1 absent, else 0/1 */
};

struct mpss_imsa_status {
	bool     reg_valid;
	uint16_t reg_res;
	uint16_t reg_err;
	int32_t  reg_state;    /* -1 absent, 0=NOT_REG, 1=REGING, 2=REG, 3=LIMITED */
	int32_t  reg_tech;     /* -1 absent, 0=WLAN, 1=WWAN, 2=IWLAN */
	uint16_t reg_err_code; /* TLV 0x11 u16_le */
	bool     svc_valid;
	uint16_t svc_res;
	uint16_t svc_err;
	int32_t  sms_st;       /* -1 absent, 0=UNAVAIL, 1=LIMITED, 2=AVAIL */
	int32_t  voice_st;     /* -1 absent, 0=UNAVAIL, 1=LIMITED, 2=AVAIL */
	int32_t  vt_st;        /* -1 absent, 0=UNAVAIL, 1=LIMITED, 2=AVAIL */
	int32_t  sms_tech;     /* -1 absent, 0=WLAN, 1=WWAN, 2=IWLAN */
	int32_t  voice_tech;   /* -1 absent, 0=WLAN, 1=WWAN, 2=IWLAN */
	int32_t  vt_tech;      /* -1 absent, 0=WLAN, 1=WWAN, 2=IWLAN */
};

enum mpss_ims_phase {
	MPSS_IMS_P_IMSS_BIND = 0,
	MPSS_IMS_P_IMSS_PRE_GET,
	MPSS_IMS_P_IMSA_BIND,
	MPSS_IMS_P_IMSA_PRE_REG,
	MPSS_IMS_P_IMSA_PRE_SVC,
	MPSS_IMS_P_IMSS_SET,
	MPSS_IMS_P_POST_SETTLE,
	MPSS_IMS_P_IMSS_POST_GET,
	MPSS_IMS_P_IMSA_POST_REG,
	MPSS_IMS_P_IMSA_POST_SVC,
	MPSS_IMS_P_DONE,
	MPSS_IMS_P_FAILED,
};

enum mpss_ims_action {
	MPSS_IMS_ACT_NONE = 0,
	MPSS_IMS_ACT_IMSS_BIND,
	MPSS_IMS_ACT_IMSS_PRE_GET,
	MPSS_IMS_ACT_IMSA_BIND,
	MPSS_IMS_ACT_IMSA_PRE_REG,
	MPSS_IMS_ACT_IMSA_PRE_SVC,
	MPSS_IMS_ACT_IMSS_SET,
	MPSS_IMS_ACT_IMSS_POST_GET,
	MPSS_IMS_ACT_IMSA_POST_REG,
	MPSS_IMS_ACT_IMSA_POST_SVC,
	MPSS_IMS_ACT_TIMEOUT_RETRY,
	MPSS_IMS_ACT_DONE_SKIPPED,
	MPSS_IMS_ACT_DONE_OK,
	MPSS_IMS_ACT_GIVE_UP,
};

struct mpss_ims_quiesce {
	enum mpss_ims_phase       phase;
	uint32_t                  sub_type;       /* 0=PRIMARY (SUB 0), 1=SECONDARY (SUB 1) */
	bool                      skip_imsa;      /* true on SUB 1: skip read-only IMSA telemetry */
	bool                      skipped_unavail;/* true on SUB 1 when secondary sub is absent/unsupported */
	uint8_t                   max_retries;    /* 0 -> MPSS_IMS_MAX_RETRIES */
	bool                      inflight;
	bool                      imss_bound;
	bool                      imsa_bound;
	bool                      set_needed;
	bool                      set_done;
	bool                      sms_tlv_fallback;/* true after MPSS rejects 0x008F TLV 0x1A -> 2-TLV fallback */
	uint8_t                   retries;
	uint16_t                  pending_txn;
	uint16_t                  next_txn;
	uint64_t                  step_sent_ms;
	uint64_t                  next_try_ms;
	uint32_t                  ind_cnt;
	struct mpss_imss_svc_info imss_before;
	struct mpss_imss_svc_info imss_after;
	struct mpss_imsa_status   imsa_before;
	struct mpss_imsa_status   imsa_after;
};

static const char *
mpss_ims_phase_name(enum mpss_ims_phase p)
{
	switch (p) {
	case MPSS_IMS_P_IMSS_BIND:     return "imss_bind";
	case MPSS_IMS_P_IMSS_PRE_GET:  return "imss_pre_get";
	case MPSS_IMS_P_IMSA_BIND:     return "imsa_bind";
	case MPSS_IMS_P_IMSA_PRE_REG:  return "imsa_pre_reg";
	case MPSS_IMS_P_IMSA_PRE_SVC:  return "imsa_pre_svc";
	case MPSS_IMS_P_IMSS_SET:      return "imss_set";
	case MPSS_IMS_P_POST_SETTLE:   return "post_settle";
	case MPSS_IMS_P_IMSS_POST_GET: return "imss_post_get";
	case MPSS_IMS_P_IMSA_POST_REG: return "imsa_post_reg";
	case MPSS_IMS_P_IMSA_POST_SVC: return "imsa_post_svc";
	case MPSS_IMS_P_DONE:          return "done";
	case MPSS_IMS_P_FAILED:        return "failed";
	default:                       return "unknown";
	}
}

static void
mpss_imss_svc_info_init(struct mpss_imss_svc_info *info)
{
	if (info == NULL) {
		return;
	}
	memset(info, 0, sizeof(*info));
	info->res = 1U;
	info->settings_err = -1;
	info->volte = -1;
	info->vt = -1;
	info->wfc = -1;
	info->ims_en = -1;
	info->ut = -1;
	info->sms = -1;
	info->ussd = -1;
}

static void
mpss_imsa_status_init(struct mpss_imsa_status *st)
{
	if (st == NULL) {
		return;
	}
	memset(st, 0, sizeof(*st));
	st->reg_res = 1U;
	st->reg_state = -1;
	st->reg_tech = -1;
	st->svc_res = 1U;
	st->sms_st = -1;
	st->voice_st = -1;
	st->vt_st = -1;
	st->sms_tech = -1;
	st->voice_tech = -1;
	st->vt_tech = -1;
}

static void
mpss_ims_quiesce_reset_sub(struct mpss_ims_quiesce *st, uint32_t sub_type)
{
	if (st == NULL) {
		return;
	}
	memset(st, 0, sizeof(*st));
	st->phase = MPSS_IMS_P_IMSS_BIND;
	st->sub_type = sub_type;
	if (sub_type != QMI_IMS_SUB_PRIMARY) {
		st->skip_imsa = true;
		st->max_retries = MPSS_IMS_SUB1_MAX_RETRIES;
	} else {
		st->max_retries = MPSS_IMS_MAX_RETRIES;
	}
	mpss_imss_svc_info_init(&st->imss_before);
	mpss_imss_svc_info_init(&st->imss_after);
	mpss_imsa_status_init(&st->imsa_before);
	mpss_imsa_status_init(&st->imsa_after);
}

static void
mpss_ims_quiesce_reset(struct mpss_ims_quiesce *st)
{
	mpss_ims_quiesce_reset_sub(st, QMI_IMS_SUB_PRIMARY);
}

static void
mpss_ims_quiesce_mark_disabled(struct mpss_ims_quiesce *st)
{
	if (st == NULL) {
		return;
	}
	st->phase = MPSS_IMS_P_DONE;
	st->skipped_unavail = true;
}

static inline uint8_t
mpss_ims_retry_limit(const struct mpss_ims_quiesce *st)
{
	if (st == NULL || st->max_retries == 0U) {
		return MPSS_IMS_MAX_RETRIES;
	}
	return st->max_retries;
}

static inline bool
mpss_ims_sub1_should_start(const struct mpss_ims_quiesce *sub0)
{
	if (sub0 == NULL) {
		return false;
	}
	return sub0->phase == MPSS_IMS_P_DONE || sub0->phase == MPSS_IMS_P_FAILED;
}

/*
 * Wave 21: Overlap Modem IMS quiesce (IMSS 18 + IMSA 33) with the 500 ms M3 modem_ready
 * settle window once core QMI services + IMSS + IMSA have arrived (and SSR DMS ONLINE restore
 * is not holding). Completes SUB 0 + SUB 1 quiesce (~524 ms earlier) before CommCenter enters
 * DMS ONLINE, eliminating the boot race between Modem ims_task and AP libIPTelephony/WMS.
 */
static inline bool
mpss_ims_should_step(bool ims_quiesce_en, bool glink_open, bool glink_broken,
    bool bb_bridge_active, bool ready_published, bool core_seen, bool imss_found,
    bool imsa_found, bool ssr_online_hold)
{
	if (!ims_quiesce_en || !glink_open || glink_broken || !bb_bridge_active || ssr_online_hold) {
		return false;
	}
	return ready_published || (core_seen && imss_found && imsa_found);
}

static inline bool
mpss_ims_is_nonfatal_sub1_bind_err(uint16_t res, uint16_t err)
{
	if (res == 0U) {
		return false;
	}
	return err == QMI_IMS_ERR_INVALID_ID || err == QMI_IMS_ERR_NOT_SUPPORTED ||
	    err == QMI_IMS_ERR_INVALID_ARG;
}

static bool
mpss_ims_encode_imss_bind(uint32_t sub_type, uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;
	uint8_t u4[4];

	if (out == NULL || len_out == NULL || cap < 14U) {
		return false;
	}
	m4_wr_le32(u4, sub_type);
	if (!m1_tlv_put(out, cap, &pos, 0x01U, u4, 4U)) {
		return false;
	}
	*len_out = pos;
	return true;
}

static bool
mpss_ims_encode_imss_set_disable_keep_volte_ex(bool disable_sms, uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;
	uint8_t volte_on = 1U;
	uint8_t ims_off = 0U;
	uint8_t sms_off = 0U;
	uint32_t need = disable_sms ? 19U : 15U;

	if (out == NULL || len_out == NULL || cap < need) {
		return false;
	}
	/*
	 * Explicitly keep TLV 0x10 (VoLTE) = 1 so carrier_policy.xml never drops to CS_ONLY,
	 * set TLV 0x18 (IMS Service Enabled) = 0 to deregister Modem ims_task and remove
	 * qpdplnet DL IPA filters so AP CommCenter / libIPTelephony owns pdp_ip1 SIP/RTP,
	 * and when disable_sms is true also set TLV 0x1A (IMS SMS Service Enable) = 0 so
	 * SM8750 MPSS WMS stops rejecting 3GPP NAS WMS 0x0020.
	 */
	if (!m1_tlv_put(out, cap, &pos, 0x10U, &volte_on, 1U) ||
	    !m1_tlv_put(out, cap, &pos, 0x18U, &ims_off, 1U)) {
		return false;
	}
	if (disable_sms && !m1_tlv_put(out, cap, &pos, 0x1AU, &sms_off, 1U)) {
		return false;
	}
	*len_out = pos;
	return true;
}

static inline bool __attribute__((unused))
mpss_ims_encode_imss_set_disable_keep_volte(uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	return mpss_ims_encode_imss_set_disable_keep_volte_ex(false, out, cap, len_out);
}

static bool
mpss_ims_encode_imsa_bind(uint32_t sub_type, uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;
	uint8_t u4[4];

	if (out == NULL || len_out == NULL || cap < 14U) {
		return false;
	}
	m4_wr_le32(u4, sub_type);
	if (!m1_tlv_put(out, cap, &pos, 0x10U, u4, 4U)) {
		return false;
	}
	*len_out = pos;
	return true;
}

static bool
mpss_ims_parse_imss_result(const uint8_t *tlvs, uint32_t tlv_len,
    uint16_t *res_out, uint16_t *err_out, int32_t *settings_err_out)
{
	uint16_t res = 1U, err = 0U;
	int32_t serr = -1;
	uint32_t off = 0U;
	bool saw_res = false;

	if (res_out != NULL) *res_out = 1U;
	if (err_out != NULL) *err_out = 0U;
	if (settings_err_out != NULL) *settings_err_out = -1;
	if (!m2_validate_tlv_stream(tlvs, tlv_len, false, NULL, NULL)) {
		return false;
	}
	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = m2_le16(tlvs + off + 1U);
		if (t == 0x02U && l == 4U) {
			saw_res = true;
			res = m2_le16(tlvs + off + 3U);
			err = m2_le16(tlvs + off + 5U);
		} else if (t == 0x10U && l >= 4U) {
			serr = (int32_t)m4_le32(tlvs + off + 3U);
		}
		off += 3U + (uint32_t)l;
	}
	if (res_out != NULL) *res_out = res;
	if (err_out != NULL) *err_out = err;
	if (settings_err_out != NULL) *settings_err_out = serr;
	return saw_res;
}

static bool
mpss_ims_parse_imss_get_rsp(const uint8_t *tlvs, uint32_t tlv_len, struct mpss_imss_svc_info *out)
{
	uint32_t off = 0U;
	bool saw_res = false;

	if (out == NULL) {
		return false;
	}
	mpss_imss_svc_info_init(out);
	if (!m2_validate_tlv_stream(tlvs, tlv_len, false, NULL, NULL)) {
		return false;
	}
	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = m2_le16(tlvs + off + 1U);
		if (t == 0x02U && l == 4U) {
			saw_res = true;
			out->res = m2_le16(tlvs + off + 3U);
			out->err = m2_le16(tlvs + off + 5U);
		} else if (t == 0x10U && l >= 4U) {
			out->settings_err = (int32_t)m4_le32(tlvs + off + 3U);
		} else if (l >= 1U) {
			int8_t b = (int8_t)(tlvs[off + 3U] != 0U ? 1 : 0);
			if (t == 0x11U) {
				out->volte = b;
			} else if (t == 0x12U) {
				out->vt = b;
			} else if (t == 0x15U) {
				out->wfc = b;
			} else if (t == 0x19U) {
				out->ims_en = b;
			} else if (t == 0x1AU) {
				out->ut = b;
			} else if (t == 0x1BU) {
				out->sms = b;
			} else if (t == 0x1DU) {
				out->ussd = b;
			}
		}
		off += 3U + (uint32_t)l;
	}
	out->valid = saw_res && (out->res == 0U) && (out->settings_err <= 0);
	return saw_res;
}

static bool
mpss_ims_parse_imss_ind(const uint8_t *tlvs, uint32_t tlv_len, struct mpss_imss_svc_info *out)
{
	uint32_t off = 0U;

	if (out == NULL) {
		return false;
	}
	mpss_imss_svc_info_init(out);
	if (!m2_validate_tlv_stream(tlvs, tlv_len, false, NULL, NULL)) {
		return false;
	}
	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = m2_le16(tlvs + off + 1U);
		if (l >= 1U) {
			int8_t b = (int8_t)(tlvs[off + 3U] != 0U ? 1 : 0);
			if (t == 0x10U) {
				out->volte = b;
			} else if (t == 0x18U) {
				out->ims_en = b;
			}
		}
		off += 3U + (uint32_t)l;
	}
	out->res = 0U;
	out->err = 0U;
	out->valid = true;
	return true;
}

static bool
mpss_ims_parse_imsa_reg_rsp(const uint8_t *tlvs, uint32_t tlv_len, struct mpss_imsa_status *out)
{
	uint32_t off = 0U;
	bool saw_res = false;
	bool has_new_reg = false;

	if (out == NULL) {
		return false;
	}
	out->reg_valid = false;
	out->reg_res = 1U;
	out->reg_err = 0U;
	out->reg_state = -1;
	out->reg_tech = -1;
	out->reg_err_code = 0U;
	if (!m2_validate_tlv_stream(tlvs, tlv_len, false, NULL, NULL)) {
		return false;
	}
	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = m2_le16(tlvs + off + 1U);
		if (t == 0x02U && l == 4U) {
			saw_res = true;
			out->reg_res = m2_le16(tlvs + off + 3U);
			out->reg_err = m2_le16(tlvs + off + 5U);
		} else if (t == 0x10U && l >= 1U && !has_new_reg) {
			out->reg_state = (int32_t)tlvs[off + 3U];
		} else if (t == 0x11U && l >= 2U) {
			out->reg_err_code = m2_le16(tlvs + off + 3U);
		} else if (t == 0x12U && l >= 4U) {
			has_new_reg = true;
			out->reg_state = (int32_t)m4_le32(tlvs + off + 3U);
		} else if (t == 0x14U && l >= 4U) {
			out->reg_tech = (int32_t)m4_le32(tlvs + off + 3U);
		}
		/* TLV 0x13 (registration error string) is deliberately never stored or logged (zero-PII). */
		off += 3U + (uint32_t)l;
	}
	out->reg_valid = saw_res && (out->reg_res == 0U);
	return saw_res;
}

static bool
mpss_ims_parse_imsa_svc_rsp(const uint8_t *tlvs, uint32_t tlv_len, struct mpss_imsa_status *out)
{
	uint32_t off = 0U;
	bool saw_res = false;

	if (out == NULL) {
		return false;
	}
	out->svc_valid = false;
	out->svc_res = 1U;
	out->svc_err = 0U;
	out->sms_st = -1;
	out->voice_st = -1;
	out->vt_st = -1;
	out->sms_tech = -1;
	out->voice_tech = -1;
	out->vt_tech = -1;
	if (!m2_validate_tlv_stream(tlvs, tlv_len, false, NULL, NULL)) {
		return false;
	}
	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = m2_le16(tlvs + off + 1U);
		if (t == 0x02U && l == 4U) {
			saw_res = true;
			out->svc_res = m2_le16(tlvs + off + 3U);
			out->svc_err = m2_le16(tlvs + off + 5U);
		} else if (l >= 4U) {
			int32_t v = (int32_t)m4_le32(tlvs + off + 3U);
			if (t == 0x10U) {
				out->sms_st = v;
			} else if (t == 0x11U) {
				out->voice_st = v;
			} else if (t == 0x12U) {
				out->vt_st = v;
			} else if (t == 0x13U) {
				out->sms_tech = v;
			} else if (t == 0x14U) {
				out->voice_tech = v;
			} else if (t == 0x15U) {
				out->vt_tech = v;
			}
		}
		off += 3U + (uint32_t)l;
	}
	out->svc_valid = saw_res && (out->svc_res == 0U);
	return saw_res;
}

static bool
mpss_ims_phase_is_imsa(enum mpss_ims_phase p)
{
	return p == MPSS_IMS_P_IMSA_BIND || p == MPSS_IMS_P_IMSA_PRE_REG ||
	    p == MPSS_IMS_P_IMSA_PRE_SVC || p == MPSS_IMS_P_IMSA_POST_REG ||
	    p == MPSS_IMS_P_IMSA_POST_SVC;
}

static enum mpss_ims_action
mpss_ims_issue_step(struct mpss_ims_quiesce *st, enum mpss_ims_action act, uint64_t now)
{
	st->inflight = true;
	st->step_sent_ms = now;
	st->pending_txn = (uint16_t)(0x5100U + (++st->next_txn & 0x00FFU));
	return act;
}

static enum mpss_ims_action
mpss_ims_quiesce_eval(struct mpss_ims_quiesce *st, bool enabled, bool imss_found,
    bool imsa_found, uint64_t now)
{
	if (st == NULL || !enabled || st->phase == MPSS_IMS_P_DONE || st->phase == MPSS_IMS_P_FAILED) {
		return MPSS_IMS_ACT_NONE;
	}
	if (st->inflight) {
		if (now >= st->step_sent_ms && (now - st->step_sent_ms) >= MPSS_IMS_STEP_TMO_MS) {
			st->inflight = false;
			st->pending_txn = 0U;
			if (mpss_ims_phase_is_imsa(st->phase)) {
				/* Never let read-only IMSA telemetry timeout block IMSS 0x008F disable. */
				if (st->phase == MPSS_IMS_P_IMSA_POST_REG || st->phase == MPSS_IMS_P_IMSA_POST_SVC) {
					st->phase = MPSS_IMS_P_DONE;
					return MPSS_IMS_ACT_DONE_OK;
				}
				if (!st->set_needed) {
					st->phase = MPSS_IMS_P_DONE;
					return MPSS_IMS_ACT_DONE_SKIPPED;
				}
				st->phase = MPSS_IMS_P_IMSS_SET;
				st->next_try_ms = now;
				return MPSS_IMS_ACT_NONE;
			}
			if (st->retries < mpss_ims_retry_limit(st)) {
				st->retries++;
				st->next_try_ms = now + MPSS_IMS_RETRY_BACKOFF_MS;
				return MPSS_IMS_ACT_TIMEOUT_RETRY;
			}
			if (st->sub_type != QMI_IMS_SUB_PRIMARY) {
				st->skipped_unavail = true;
				st->phase = MPSS_IMS_P_DONE;
				return MPSS_IMS_ACT_DONE_SKIPPED;
			}
			st->phase = MPSS_IMS_P_FAILED;
			return MPSS_IMS_ACT_GIVE_UP;
		}
		return MPSS_IMS_ACT_NONE;
	}
	if (now < st->next_try_ms) {
		return MPSS_IMS_ACT_NONE;
	}
	if (st->phase == MPSS_IMS_P_POST_SETTLE) {
		st->phase = MPSS_IMS_P_IMSS_POST_GET;
	}
	switch (st->phase) {
	case MPSS_IMS_P_IMSS_BIND:
		return imss_found ? mpss_ims_issue_step(st, MPSS_IMS_ACT_IMSS_BIND, now) : MPSS_IMS_ACT_NONE;
	case MPSS_IMS_P_IMSS_PRE_GET:
		return imss_found ? mpss_ims_issue_step(st, MPSS_IMS_ACT_IMSS_PRE_GET, now) : MPSS_IMS_ACT_NONE;
	case MPSS_IMS_P_IMSA_BIND:
		if (!st->skip_imsa && imsa_found) {
			return mpss_ims_issue_step(st, MPSS_IMS_ACT_IMSA_BIND, now);
		}
		if (!st->set_needed) {
			st->phase = MPSS_IMS_P_DONE;
			return MPSS_IMS_ACT_DONE_SKIPPED;
		}
		st->phase = MPSS_IMS_P_IMSS_SET;
		return imss_found ? mpss_ims_issue_step(st, MPSS_IMS_ACT_IMSS_SET, now) : MPSS_IMS_ACT_NONE;
	case MPSS_IMS_P_IMSA_PRE_REG:
		if (!st->skip_imsa && imsa_found && st->imsa_bound) {
			return mpss_ims_issue_step(st, MPSS_IMS_ACT_IMSA_PRE_REG, now);
		}
		if (!st->set_needed) {
			st->phase = MPSS_IMS_P_DONE;
			return MPSS_IMS_ACT_DONE_SKIPPED;
		}
		st->phase = MPSS_IMS_P_IMSS_SET;
		return imss_found ? mpss_ims_issue_step(st, MPSS_IMS_ACT_IMSS_SET, now) : MPSS_IMS_ACT_NONE;
	case MPSS_IMS_P_IMSA_PRE_SVC:
		if (!st->skip_imsa && imsa_found && st->imsa_bound) {
			return mpss_ims_issue_step(st, MPSS_IMS_ACT_IMSA_PRE_SVC, now);
		}
		if (!st->set_needed) {
			st->phase = MPSS_IMS_P_DONE;
			return MPSS_IMS_ACT_DONE_SKIPPED;
		}
		st->phase = MPSS_IMS_P_IMSS_SET;
		return imss_found ? mpss_ims_issue_step(st, MPSS_IMS_ACT_IMSS_SET, now) : MPSS_IMS_ACT_NONE;
	case MPSS_IMS_P_IMSS_SET:
		if (!st->set_needed) {
			st->phase = MPSS_IMS_P_DONE;
			return MPSS_IMS_ACT_DONE_SKIPPED;
		}
		return imss_found ? mpss_ims_issue_step(st, MPSS_IMS_ACT_IMSS_SET, now) : MPSS_IMS_ACT_NONE;
	case MPSS_IMS_P_IMSS_POST_GET:
		if (!imss_found) {
			st->phase = MPSS_IMS_P_DONE;
			return MPSS_IMS_ACT_DONE_OK;
		}
		return mpss_ims_issue_step(st, MPSS_IMS_ACT_IMSS_POST_GET, now);
	case MPSS_IMS_P_IMSA_POST_REG:
		if (!st->skip_imsa && imsa_found && st->imsa_bound) {
			return mpss_ims_issue_step(st, MPSS_IMS_ACT_IMSA_POST_REG, now);
		}
		st->phase = MPSS_IMS_P_DONE;
		return MPSS_IMS_ACT_DONE_OK;
	case MPSS_IMS_P_IMSA_POST_SVC:
		if (!st->skip_imsa && imsa_found && st->imsa_bound) {
			return mpss_ims_issue_step(st, MPSS_IMS_ACT_IMSA_POST_SVC, now);
		}
		st->phase = MPSS_IMS_P_DONE;
		return MPSS_IMS_ACT_DONE_OK;
	default:
		return MPSS_IMS_ACT_NONE;
	}
}

static void
mpss_ims_quiesce_on_tx_err(struct mpss_ims_quiesce *st, uint64_t now)
{
	if (st == NULL) {
		return;
	}
	st->inflight = false;
	st->pending_txn = 0U;
	if (mpss_ims_phase_is_imsa(st->phase)) {
		if (st->phase == MPSS_IMS_P_IMSA_POST_REG || st->phase == MPSS_IMS_P_IMSA_POST_SVC) {
			st->phase = MPSS_IMS_P_DONE;
		} else {
			st->phase = st->set_needed ? MPSS_IMS_P_IMSS_SET : MPSS_IMS_P_DONE;
		}
		st->next_try_ms = now;
		return;
	}
	if (st->retries < mpss_ims_retry_limit(st)) {
		st->retries++;
		st->next_try_ms = now + MPSS_IMS_RETRY_BACKOFF_MS;
	} else if (st->sub_type != QMI_IMS_SUB_PRIMARY) {
		st->skipped_unavail = true;
		st->phase = MPSS_IMS_P_DONE;
	} else {
		st->phase = MPSS_IMS_P_FAILED;
	}
}

static bool
mpss_ims_quiesce_on_rsp(struct mpss_ims_quiesce *st, bool is_imsa, uint16_t txn, uint16_t msg_id,
    const uint8_t *tlvs, uint32_t tlv_len, uint64_t now,
    bool *parsed_ok_out, uint16_t *qmi_res_out, uint16_t *qmi_err_out, int32_t *serr_out)
{
	bool parsed = false;
	uint16_t res = 1U, err = 0U;
	int32_t serr = -1;

	if (parsed_ok_out != NULL) *parsed_ok_out = false;
	if (qmi_res_out != NULL) *qmi_res_out = 1U;
	if (qmi_err_out != NULL) *qmi_err_out = 0U;
	if (serr_out != NULL) *serr_out = -1;
	if (st == NULL || !st->inflight || txn != st->pending_txn) {
		return false;
	}

	switch (st->phase) {
	case MPSS_IMS_P_IMSS_BIND:
		if (is_imsa || msg_id != QMI_IMSS_BIND_SUB) {
			return false;
		}
		st->inflight = false;
		st->pending_txn = 0U;
		parsed = mpss_ims_parse_imss_result(tlvs, tlv_len, &res, &err, &serr);
		if (parsed && ((res == 0U && serr <= 0) || (res == 1U && err == QMI_IMS_ERR_NO_EFFECT))) {
			st->imss_bound = true;
			st->phase = MPSS_IMS_P_IMSS_PRE_GET;
		} else if (st->sub_type != QMI_IMS_SUB_PRIMARY &&
		    parsed && mpss_ims_is_nonfatal_sub1_bind_err(res, err)) {
			st->skipped_unavail = true;
			st->phase = MPSS_IMS_P_DONE;
		} else if (st->retries < mpss_ims_retry_limit(st)) {
			st->retries++;
			st->next_try_ms = now + MPSS_IMS_RETRY_BACKOFF_MS;
		} else if (st->sub_type != QMI_IMS_SUB_PRIMARY) {
			st->skipped_unavail = true;
			st->phase = MPSS_IMS_P_DONE;
		} else {
			st->phase = MPSS_IMS_P_FAILED;
		}
		break;
	case MPSS_IMS_P_IMSS_PRE_GET: {
		if (is_imsa || msg_id != QMI_IMSS_GET_SVC_ENABLE) {
			return false;
		}
		st->inflight = false;
		st->pending_txn = 0U;
		struct mpss_imss_svc_info info;
		parsed = mpss_ims_parse_imss_get_rsp(tlvs, tlv_len, &info);
		res = info.res;
		err = info.err;
		serr = info.settings_err;
		st->imss_before = info;
		if (parsed && info.valid) {
			st->set_needed = (info.ims_en != 0 || info.sms > 0);
			if (!st->set_needed) {
				st->imss_after = info;
			}
			if (st->skip_imsa) {
				st->phase = st->set_needed ? MPSS_IMS_P_IMSS_SET : MPSS_IMS_P_DONE;
			} else {
				st->phase = MPSS_IMS_P_IMSA_BIND;
			}
		} else if (st->sub_type != QMI_IMS_SUB_PRIMARY &&
		    parsed && mpss_ims_is_nonfatal_sub1_bind_err(res, err)) {
			st->skipped_unavail = true;
			st->phase = MPSS_IMS_P_DONE;
		} else if (st->retries < mpss_ims_retry_limit(st)) {
			st->retries++;
			st->next_try_ms = now + MPSS_IMS_RETRY_BACKOFF_MS;
		} else if (st->sub_type != QMI_IMS_SUB_PRIMARY) {
			st->skipped_unavail = true;
			st->phase = MPSS_IMS_P_DONE;
		} else {
			st->phase = MPSS_IMS_P_FAILED;
		}
		break;
	}
	case MPSS_IMS_P_IMSA_BIND:
		if (!is_imsa || msg_id != QMI_IMSA_BIND_SUB) {
			return false;
		}
		st->inflight = false;
		st->pending_txn = 0U;
		parsed = mpss_ims_parse_imss_result(tlvs, tlv_len, &res, &err, &serr);
		if (parsed && (res == 0U || (res == 1U && err == QMI_IMS_ERR_NO_EFFECT))) {
			st->imsa_bound = true;
			st->phase = MPSS_IMS_P_IMSA_PRE_REG;
		} else {
			st->phase = st->set_needed ? MPSS_IMS_P_IMSS_SET : MPSS_IMS_P_DONE;
		}
		break;
	case MPSS_IMS_P_IMSA_PRE_REG:
		if (!is_imsa || msg_id != QMI_IMSA_GET_REG_STATUS) {
			return false;
		}
		st->inflight = false;
		st->pending_txn = 0U;
		parsed = mpss_ims_parse_imsa_reg_rsp(tlvs, tlv_len, &st->imsa_before);
		res = st->imsa_before.reg_res;
		err = st->imsa_before.reg_err;
		st->phase = MPSS_IMS_P_IMSA_PRE_SVC;
		break;
	case MPSS_IMS_P_IMSA_PRE_SVC:
		if (!is_imsa || msg_id != QMI_IMSA_GET_SVC_STATUS) {
			return false;
		}
		st->inflight = false;
		st->pending_txn = 0U;
		parsed = mpss_ims_parse_imsa_svc_rsp(tlvs, tlv_len, &st->imsa_before);
		res = st->imsa_before.svc_res;
		err = st->imsa_before.svc_err;
		if (!st->set_needed) {
			st->imsa_after = st->imsa_before;
		}
		st->phase = st->set_needed ? MPSS_IMS_P_IMSS_SET : MPSS_IMS_P_DONE;
		break;
	case MPSS_IMS_P_IMSS_SET:
		if (is_imsa || msg_id != QMI_IMSS_SET_SVC_ENABLE) {
			return false;
		}
		st->inflight = false;
		st->pending_txn = 0U;
		parsed = mpss_ims_parse_imss_result(tlvs, tlv_len, &res, &err, &serr);
		if (parsed && res == 0U && serr <= 0) {
			st->set_done = true;
			st->phase = MPSS_IMS_P_POST_SETTLE;
			st->next_try_ms = now + MPSS_IMS_POST_SETTLE_MS;
		} else if (!st->sms_tlv_fallback && parsed && res != 0U &&
		    (err == QMI_IMS_ERR_INVALID_ARG || err == QMI_IMS_ERR_INVALID_TLV ||
		     err == QMI_IMS_ERR_NOT_SUPPORTED) &&
		    st->retries < mpss_ims_retry_limit(st)) {
			/* Fallback immediately to 2-TLV {volte=1, ims_en=0} if MPSS rejects TLV 0x1A */
			st->sms_tlv_fallback = true;
			st->retries++;
			st->next_try_ms = now;
		} else if (st->retries < mpss_ims_retry_limit(st)) {
			st->retries++;
			st->next_try_ms = now + MPSS_IMS_RETRY_BACKOFF_MS;
		} else if (st->sub_type != QMI_IMS_SUB_PRIMARY) {
			st->skipped_unavail = true;
			st->phase = MPSS_IMS_P_DONE;
		} else {
			st->phase = MPSS_IMS_P_FAILED;
		}
		break;
	case MPSS_IMS_P_IMSS_POST_GET: {
		if (is_imsa || msg_id != QMI_IMSS_GET_SVC_ENABLE) {
			return false;
		}
		st->inflight = false;
		st->pending_txn = 0U;
		struct mpss_imss_svc_info info;
		parsed = mpss_ims_parse_imss_get_rsp(tlvs, tlv_len, &info);
		res = info.res;
		err = info.err;
		serr = info.settings_err;
		st->imss_after = info;
		if (parsed && info.valid) {
			st->phase = (!st->skip_imsa && st->imsa_bound) ? MPSS_IMS_P_IMSA_POST_REG : MPSS_IMS_P_DONE;
		} else if (st->retries < mpss_ims_retry_limit(st)) {
			st->retries++;
			st->next_try_ms = now + MPSS_IMS_RETRY_BACKOFF_MS;
		} else {
			st->phase = (!st->skip_imsa && st->imsa_bound) ? MPSS_IMS_P_IMSA_POST_REG : MPSS_IMS_P_DONE;
		}
		break;
	}
	case MPSS_IMS_P_IMSA_POST_REG:
		if (!is_imsa || msg_id != QMI_IMSA_GET_REG_STATUS) {
			return false;
		}
		st->inflight = false;
		st->pending_txn = 0U;
		parsed = mpss_ims_parse_imsa_reg_rsp(tlvs, tlv_len, &st->imsa_after);
		res = st->imsa_after.reg_res;
		err = st->imsa_after.reg_err;
		st->phase = MPSS_IMS_P_IMSA_POST_SVC;
		break;
	case MPSS_IMS_P_IMSA_POST_SVC:
		if (!is_imsa || msg_id != QMI_IMSA_GET_SVC_STATUS) {
			return false;
		}
		st->inflight = false;
		st->pending_txn = 0U;
		parsed = mpss_ims_parse_imsa_svc_rsp(tlvs, tlv_len, &st->imsa_after);
		res = st->imsa_after.svc_res;
		err = st->imsa_after.svc_err;
		st->phase = MPSS_IMS_P_DONE;
		break;
	default:
		return false;
	}
	if (parsed_ok_out != NULL) *parsed_ok_out = parsed;
	if (qmi_res_out != NULL) *qmi_res_out = res;
	if (qmi_err_out != NULL) *qmi_err_out = err;
	if (serr_out != NULL) *serr_out = serr;
	return true;
}

/* ---- Wave 20: Zero-TX Passive DMS/UIM Observer for bb=1 (CommCenter owns QMI) ----
 * In bb=1 mode mpss_m2_bb_should_yield_qmi(true) suppresses active kernel DMS/UIM polling so
 * we never collide with CommCenter, yet CommCenter's own QRTR traffic (DMS 0x0021/0x0022/0x0023/
 * 0x002D/0x002E/0x0001 and UIM 0x002F/0x0032/0x0047/0x0048) flows directly through
 * mpss_m1_qrtr_handle(). Passively tapping those frames populates hw.nx789j_mpss_stats and
 * hw.nx789j_mpss_m2 with zero extra QMI TX and zero PII (never reads/logs ICCID, AID, or IMSI).
 */
#ifndef QMI_DMS_EVENT_REPORT_IND
#define QMI_DMS_EVENT_REPORT_IND        0x0001U
#endif
#ifndef QMI_DMS_GET_MFR
#define QMI_DMS_GET_MFR                 0x0021U
#endif
#ifndef QMI_DMS_GET_MODEL
#define QMI_DMS_GET_MODEL               0x0022U
#endif
#ifndef QMI_DMS_GET_REV
#define QMI_DMS_GET_REV                 0x0023U
#endif
#ifndef QMI_DMS_GET_OP_MODE
#define QMI_DMS_GET_OP_MODE             0x002DU
#endif
#ifndef QMI_UIM_GET_CARD_STATUS
#define QMI_UIM_GET_CARD_STATUS         0x002FU
#endif
#ifndef QMI_UIM_GET_SLOTS_STATUS
#define QMI_UIM_GET_SLOTS_STATUS        0x0047U
#endif
#ifndef QMI_UIM_SLOT_STATUS_IND
#define QMI_UIM_SLOT_STATUS_IND         0x0048U
#endif

#define MPSS_BB_PASSIVE_CHG_DMS_ID      (1U << 0)
#define MPSS_BB_PASSIVE_CHG_DMS_OP      (1U << 1)
#define MPSS_BB_PASSIVE_CHG_UIM_SLOTS   (1U << 2)
#define MPSS_BB_PASSIVE_CHG_UIM_CARDS   (1U << 3)

struct mpss_bb_passive_set_op_tx {
	bool     valid;
	uint16_t txn;
	uint8_t  op_mode;
};

struct mpss_bb_passive_obs {
	uint32_t dms_ok_mask;
	int32_t  dms_op_mode;
	bool     dms_has_offline_reason;
	uint16_t dms_offline_reason;
	bool     dms_has_hw_restricted;
	uint8_t  dms_hw_restricted;
	char     dms_mfr[48];
	char     dms_model[48];
	char     dms_rev[64];
	uint32_t uim_ok_mask;
	char     uim_slots[96];
	char     uim_cards[96];
	bool     uim_card_valid;
	struct mpss_m2_uim_card_status uim_card;
	uint32_t dms_rx_obs;
	uint32_t uim_rx_obs;
	struct mpss_bb_passive_set_op_tx set_op_tx[4];
	uint8_t  set_op_tx_next;
};

static void
m2_passive_sanitize_str(char *dst, size_t cap, const uint8_t *src, size_t len)
{
	if (dst == NULL || cap == 0U) {
		return;
	}
	size_t n = (src != NULL && len < cap - 1U) ? len : (src != NULL ? cap - 1U : 0U);
	for (size_t i = 0U; i < n; i++) {
		uint8_t c = src[i];
		dst[i] = (c >= 0x20U && c < 0x7FU && c != ' ') ? (char)c : ((c == ' ') ? '_' : '.');
	}
	dst[n] = '\0';
}

static void
mpss_m2_bb_passive_init(struct mpss_bb_passive_obs *obs)
{
	if (obs == NULL) {
		return;
	}
	memset(obs, 0, sizeof(*obs));
	obs->dms_op_mode = -1;
	obs->uim_card.idx_gw_pri = 0xFFFFU;
	obs->uim_card.idx_gw_sec = 0xFFFFU;
	obs->uim_card.idx_1x_pri = 0xFFFFU;
	obs->uim_card.idx_1x_sec = 0xFFFFU;
	obs->uim_card.slot0_validity = -1;
	obs->uim_card.slot0_busy = -1;
	obs->uim_card.slot1_validity = -1;
	obs->uim_card.slot1_busy = -1;
}

static void
mpss_m2_bb_passive_observe_tx(struct mpss_bb_passive_obs *obs, bool is_dms,
    const uint8_t *sdu, uint32_t len)
{
	if (obs == NULL || !is_dms || sdu == NULL || len < 7U) {
		return;
	}
	uint8_t flags = sdu[0];
	uint16_t txn = m2_le16(sdu + 1U);
	uint16_t msg_id = m2_le16(sdu + 3U);
	uint16_t tlv_len = m2_le16(sdu + 5U);
	if (flags != QMI_FLAG_REQ || msg_id != QMI_DMS_SET_OP_MODE ||
	    (uint32_t)tlv_len > len - 7U) {
		return;
	}
	const uint8_t *v = NULL;
	uint16_t vl = 0U;
	if (!m1_tlv_find(sdu + 7U, tlv_len, 0x01U, &v, &vl) || vl < 1U || v[0] > 7U) {
		return;
	}
	uint8_t idx = (uint8_t)(obs->set_op_tx_next & 3U);
	obs->set_op_tx[idx].valid = true;
	obs->set_op_tx[idx].txn = txn;
	obs->set_op_tx[idx].op_mode = v[0];
	obs->set_op_tx_next = (uint8_t)((idx + 1U) & 3U);
}

static bool
m2_passive_format_uim_slots(const uint8_t *v, uint16_t vl, char *out, size_t cap)
{
	if (v == NULL || vl < 1U || out == NULL || cap < 8U) {
		return false;
	}
	uint8_t nslots = v[0];
	uint32_t off = 1U;
	int at = 0;
	if (nslots > 8U) {
		return false;
	}
	/* First pass: strict framing validation (never reads ICCID content) */
	uint32_t check = 1U;
	for (uint8_t s = 0U; s < nslots; s++) {
		if (check + 10U > (uint32_t)vl) {
			return false;
		}
		uint8_t iccid_len = v[check + 9U];
		check += 10U;
		if (check + (uint32_t)iccid_len > (uint32_t)vl) {
			return false;
		}
		check += (uint32_t)iccid_len;
	}
	if (check != (uint32_t)vl) {
		return false;
	}
	out[0] = '\0';
	for (uint8_t s = 0U; s < nslots && s < 4U; s++) {
		uint32_t card_st = m4_le32(v + off);
		uint32_t slot_st = m4_le32(v + off + 4U);
		uint8_t lslot = v[off + 8U];
		uint8_t iccid_len = v[off + 9U];
		off += 10U + (uint32_t)iccid_len;
		if (at < (int)cap - 20) {
			int w = snprintf(out + at, cap - (size_t)at,
			    "%sS%u:c%u/s%u/l%u/i%u", s ? "," : "", s + 1U, card_st, slot_st, lslot, iccid_len);
			if (w > 0) {
				int rem = (int)cap - at - 1;
				at += (w < rem) ? w : rem;
			}
		}
	}
	return true;
}

static bool
m2_passive_format_uim_cards(const struct m2_uim_layout *lay, char *out, size_t cap)
{
	if (lay == NULL || out == NULL || cap < 8U) {
		return false;
	}
	uint32_t off = 0U;
	int at = 0;
	out[0] = '\0';
	for (uint8_t c = 0U; c < lay->num_cards && c < 4U && off + 6U <= lay->cards_len; c++) {
		uint8_t cstate = lay->cards[off + 0U];
		uint8_t cerr = lay->cards[off + 4U];
		uint8_t napps = lay->cards[off + 5U];
		uint8_t app0_type = 0U, app0_st = 0U;
		off += 6U;
		for (uint8_t a = 0U; a < napps && off + 14U <= lay->cards_len; a++) {
			if (a == 0U) {
				app0_type = lay->cards[off + 0U];
				app0_st = lay->cards[off + 1U];
			}
			uint8_t aid_len = lay->cards[off + 6U];
			uint32_t step = 14U + (uint32_t)aid_len;
			if (off + step > lay->cards_len) {
				off = lay->cards_len;
				break;
			}
			off += step;
		}
		if (at < (int)cap - 22) {
			int w = snprintf(out + at, cap - (size_t)at,
			    "%sC%u:st%u/e%u/a%u(%u:%u)", c ? "," : "", c + 1U, cstate, cerr, napps, app0_type, app0_st);
			if (w > 0) {
				int rem = (int)cap - at - 1;
				at += (w < rem) ? w : rem;
			}
		}
	}
	return true;
}

static bool
mpss_m2_bb_passive_observe_rx(struct mpss_bb_passive_obs *obs, bool is_dms, bool is_uim,
    const uint8_t *sdu, uint32_t len, uint32_t *changed_mask_out)
{
	uint32_t chg = 0U;

	if (changed_mask_out != NULL) {
		*changed_mask_out = 0U;
	}
	if (obs == NULL || (!is_dms && !is_uim) || sdu == NULL || len < 7U) {
		return false;
	}
	uint8_t flags = sdu[0];
	uint16_t txn = m2_le16(sdu + 1U);
	uint16_t msg_id = m2_le16(sdu + 3U);
	uint16_t tlv_len = m2_le16(sdu + 5U);
	if ((uint32_t)tlv_len > len - 7U) {
		return false;
	}
	const uint8_t *tlvs = sdu + 7U;
	const uint8_t *v = NULL;
	uint16_t vl = 0U;

	if (is_dms) {
		if (flags == QMI_FLAG_RESP) {
			if (msg_id == QMI_DMS_GET_OP_MODE) {
				struct mpss_m1_dms_op_info info;
				if (!mpss_m1_dms_parse_op_mode(tlvs, tlv_len, &info)) {
					return false;
				}
				obs->dms_op_mode = info.op_mode;
				obs->dms_ok_mask |= (1U << 3);
				if (info.has_offline_reason) {
					obs->dms_has_offline_reason = true;
					obs->dms_offline_reason = info.offline_reason;
				}
				if (info.has_hw_restricted) {
					obs->dms_has_hw_restricted = true;
					obs->dms_hw_restricted = info.hw_restricted;
				}
				obs->dms_rx_obs++;
				chg |= MPSS_BB_PASSIVE_CHG_DMS_OP;
			} else if (msg_id == QMI_DMS_SET_OP_MODE) {
				if (!m2_validate_tlv_stream(tlvs, tlv_len, true, NULL, NULL)) {
					return false;
				}
				for (uint32_t i = 0U; i < 4U; i++) {
					if (obs->set_op_tx[i].valid && obs->set_op_tx[i].txn == txn) {
						obs->dms_op_mode = (int32_t)obs->set_op_tx[i].op_mode;
						obs->dms_ok_mask |= (1U << 3);
						obs->set_op_tx[i].valid = false;
						obs->dms_rx_obs++;
						chg |= MPSS_BB_PASSIVE_CHG_DMS_OP;
						break;
					}
				}
			} else if (msg_id == QMI_DMS_GET_MFR || msg_id == QMI_DMS_GET_MODEL || msg_id == QMI_DMS_GET_REV) {
				if (!m2_validate_tlv_stream(tlvs, tlv_len, true, NULL, NULL) ||
				    !m1_tlv_find(tlvs, tlv_len, 0x01U, &v, &vl) || vl == 0U) {
					return false;
				}
				if (msg_id == QMI_DMS_GET_MFR) {
					m2_passive_sanitize_str(obs->dms_mfr, sizeof(obs->dms_mfr), v, vl);
					obs->dms_ok_mask |= (1U << 0);
				} else if (msg_id == QMI_DMS_GET_MODEL) {
					m2_passive_sanitize_str(obs->dms_model, sizeof(obs->dms_model), v, vl);
					obs->dms_ok_mask |= (1U << 1);
				} else {
					m2_passive_sanitize_str(obs->dms_rev, sizeof(obs->dms_rev), v, vl);
					obs->dms_ok_mask |= (1U << 2);
				}
				obs->dms_rx_obs++;
				chg |= MPSS_BB_PASSIVE_CHG_DMS_ID;
			}
		} else if (flags == QMI_FLAG_IND && msg_id == QMI_DMS_EVENT_REPORT_IND) {
			if (!m2_validate_tlv_stream(tlvs, tlv_len, false, NULL, NULL) ||
			    !m1_tlv_find(tlvs, tlv_len, 0x14U, &v, &vl) || vl < 1U || v[0] > 7U) {
				return false;
			}
			obs->dms_op_mode = (int32_t)v[0];
			obs->dms_ok_mask |= (1U << 3);
			obs->dms_rx_obs++;
			chg |= MPSS_BB_PASSIVE_CHG_DMS_OP;
		}
	} else if (is_uim) {
		if ((msg_id == QMI_UIM_GET_SLOTS_STATUS && flags == QMI_FLAG_RESP) ||
		    (msg_id == QMI_UIM_SLOT_STATUS_IND && flags == QMI_FLAG_IND)) {
			bool is_ind = (msg_id == QMI_UIM_SLOT_STATUS_IND);
			if (!m2_validate_tlv_stream(tlvs, tlv_len, !is_ind, NULL, NULL) ||
			    !m1_tlv_find(tlvs, tlv_len, 0x10U, &v, &vl)) {
				return false;
			}
			char sbuf[sizeof(obs->uim_slots)];
			if (!m2_passive_format_uim_slots(v, vl, sbuf, sizeof(sbuf))) {
				return false;
			}
			memcpy(obs->uim_slots, sbuf, sizeof(obs->uim_slots));
			obs->uim_ok_mask |= (1U << 0);
			obs->uim_rx_obs++;
			chg |= MPSS_BB_PASSIVE_CHG_UIM_SLOTS;
		} else if ((msg_id == QMI_UIM_GET_CARD_STATUS && flags == QMI_FLAG_RESP) ||
		    (msg_id == QMI_UIM_STATUS_CHANGE_IND && flags == QMI_FLAG_IND)) {
			bool is_ind = (msg_id == QMI_UIM_STATUS_CHANGE_IND);
			struct mpss_m2_uim_card_status parsed;
			if (!mpss_m2_uim_parse_card_status(tlvs, tlv_len, is_ind, &parsed)) {
				return false;
			}
			/* Zero AIDs immediately: passive observer is strictly zero-PII */
			memset(parsed.gw_pri_app.aid, 0, sizeof(parsed.gw_pri_app.aid));
			memset(parsed.gw_sec_app.aid, 0, sizeof(parsed.gw_sec_app.aid));
			memset(parsed.slot0_first_usim.aid, 0, sizeof(parsed.slot0_first_usim.aid));
			memset(parsed.slot1_first_usim.aid, 0, sizeof(parsed.slot1_first_usim.aid));

			struct m2_uim_layout lay;
			bool got_lay = false;
			if (m1_tlv_find(tlvs, tlv_len, is_ind ? 0x12U : 0x13U, &v, &vl)) {
				got_lay = m2_uim_parse_layout(v, vl, true, &lay);
			}
			if (!got_lay && m1_tlv_find(tlvs, tlv_len, 0x10U, &v, &vl)) {
				got_lay = m2_uim_parse_layout(v, vl, false, &lay);
			}
			if (got_lay) {
				char cbuf[sizeof(obs->uim_cards)];
				if (m2_passive_format_uim_cards(&lay, cbuf, sizeof(cbuf))) {
					memcpy(obs->uim_cards, cbuf, sizeof(obs->uim_cards));
				}
			}
			obs->uim_card = parsed;
			obs->uim_card_valid = true;
			obs->uim_ok_mask |= (1U << 1);
			obs->uim_rx_obs++;
			chg |= MPSS_BB_PASSIVE_CHG_UIM_CARDS;
		}
	}

	if (changed_mask_out != NULL) {
		*changed_mask_out = chg;
	}
	return chg != 0U;
}

/* ---- Wave-104: Zero-LUN5 Runtime QMI_PDC Guard (svc=36 / 0x24, disable MCFG hot-swap SSR) ---- */

#define QMI_SVC_PDC                    36U     /* 0x24 Persistent Device Configuration (ver=1, inst=0) */
#define QRTR_LOCAL_PORT_PDC            0x401CU

#define QMI_PDC_GET_FEATURE            0x002DU
#define QMI_PDC_SET_FEATURE            0x002EU

#define QMI_PDC_ERR_NONE               0x0000U
#define QMI_PDC_ERR_INTERNAL           0x0003U
#define QMI_PDC_ERR_INVALID_ARG        0x0010U
#define QMI_PDC_ERR_INVALID_TLV        0x0011U
#define QMI_PDC_ERR_NO_EFFECT          0x001AU
#define QMI_PDC_ERR_INVALID_ID         0x0029U
#define QMI_PDC_ERR_NOT_SUPPORTED      0x005EU

#define QMI_PDC_SEL_DISABLED           0U
#define QMI_PDC_REFRESH_DISABLED       0U
#define MPSS_PDC_MAX_SLOTS             2U
#define MPSS_PDC_STEP_TMO_MS           2500ULL
#define MPSS_PDC_RETRY_BACKOFF_MS      1000ULL
#define MPSS_PDC_MAX_RETRIES           3U

struct mpss_pdc_feat {
	bool     valid;
	bool     has_token;
	uint16_t err;
	uint32_t ind_token;
	int32_t  sel;   /* -1 absent, 0=DISABLED, 1=IIN, 2=IMSI, 3=HYBRID */
	int32_t  car;   /* -1 absent, carrier enum (telemetry only; NEVER written back) */
	int8_t   flex;  /* -1 absent, 0=DISABLED, 1=ENABLED */
	int32_t  ref;   /* -1 absent, 0=DISABLED, 1=ENABLED */
};

enum mpss_pdc_phase {
	MPSS_PDC_P_IDLE = 0,
	MPSS_PDC_P_PRE_GET,
	MPSS_PDC_P_SET,
	MPSS_PDC_P_POST_GET,
	MPSS_PDC_P_DONE,
	MPSS_PDC_P_FAILED,
};

enum mpss_pdc_action {
	MPSS_PDC_ACT_NONE = 0,
	MPSS_PDC_ACT_PRE_GET,
	MPSS_PDC_ACT_SET,
	MPSS_PDC_ACT_POST_GET,
	MPSS_PDC_ACT_TIMEOUT_RETRY,
	MPSS_PDC_ACT_DONE_OK,
	MPSS_PDC_ACT_GIVE_UP,
};

struct mpss_pdc_guard {
	enum mpss_pdc_phase  phase;
	uint8_t              slot_idx;
	bool                 inflight;
	bool                 resp_rx;
	bool                 set_needed[MPSS_PDC_MAX_SLOTS];
	bool                 set_done[MPSS_PDC_MAX_SLOTS];
	bool                 slot_skipped[MPSS_PDC_MAX_SLOTS];
	bool                 refresh_fallback[MPSS_PDC_MAX_SLOTS];
	uint8_t              retries;
	uint16_t             pending_txn;
	uint16_t             next_txn;
	uint32_t             pending_tok;
	uint32_t             next_tok;
	uint64_t             step_sent_ms;
	uint64_t             next_try_ms;
	struct mpss_pdc_feat before[MPSS_PDC_MAX_SLOTS];
	struct mpss_pdc_feat after[MPSS_PDC_MAX_SLOTS];
};

static void
mpss_pdc_feat_init(struct mpss_pdc_feat *f)
{
	if (f == NULL) {
		return;
	}
	memset(f, 0, sizeof(*f));
	f->err = 0xFFFFU;
	f->sel = -1;
	f->car = -1;
	f->flex = -1;
	f->ref = -1;
}

static void
mpss_pdc_guard_reset(struct mpss_pdc_guard *st)
{
	if (st == NULL) {
		return;
	}
	memset(st, 0, sizeof(*st));
	st->phase = MPSS_PDC_P_PRE_GET;
	st->slot_idx = 0U;
	for (uint8_t s = 0U; s < MPSS_PDC_MAX_SLOTS; s++) {
		mpss_pdc_feat_init(&st->before[s]);
		mpss_pdc_feat_init(&st->after[s]);
	}
}

static inline bool
mpss_pdc_should_step(bool pdc_guard_en, bool glink_open, bool glink_broken,
    bool bb_bridge_active, bool ready_published, bool dms_online, bool ims_settled,
    bool pdc_found, bool ssr_online_hold)
{
	/*
	 * Strictly gated to bb=1 (never runs in bb=0 standalone read-only mode) AND
	 * deferred until modem_ready=1, DMS ONLINE, and cold-boot IMS quiesce have
	 * completed so factory TFTP MBN loading and VoLTE/IMSS setup are never disturbed.
	 */
	if (!pdc_guard_en || !glink_open || glink_broken || !bb_bridge_active ||
	    !ready_published || !dms_online || !ims_settled || !pdc_found || ssr_online_hold) {
		return false;
	}
	return true;
}

static inline bool
mpss_pdc_feat_needs_set(const struct mpss_pdc_feat *f)
{
	if (f == NULL || !f->valid || f->err != QMI_PDC_ERR_NONE) {
		return false;
	}
	/* Only disable flex_mapping (0x13) and refresh_mode (0x14); NEVER disable selection_mode (0x11) */
	return (f->flex > 0) || (f->ref > 0);
}

static inline bool
mpss_pdc_is_nonfatal_slot1_err(uint16_t err)
{
	return err == QMI_PDC_ERR_INVALID_ARG || err == QMI_PDC_ERR_NOT_SUPPORTED ||
	    err == QMI_PDC_ERR_INVALID_ID;
}

static inline bool
mpss_pdc_is_refresh_fallback_err(uint16_t err)
{
	return err == QMI_PDC_ERR_INVALID_ARG || err == QMI_PDC_ERR_INVALID_TLV ||
	    err == QMI_PDC_ERR_NOT_SUPPORTED || err == QMI_PDC_ERR_INTERNAL;
}

static bool
mpss_pdc_encode_get_feature(uint32_t slot_id, uint32_t ind_token,
    uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;
	uint8_t u4[4];

	if (out == NULL || len_out == NULL || cap < 21U || slot_id >= MPSS_PDC_MAX_SLOTS) {
		return false;
	}
	m4_wr_le32(u4, slot_id);
	if (!m1_tlv_put(out, cap, &pos, 0x01U, u4, 4U)) {
		return false;
	}
	m4_wr_le32(u4, ind_token);
	if (!m1_tlv_put(out, cap, &pos, 0x10U, u4, 4U)) {
		return false;
	}
	*len_out = pos;
	return true;
}

static bool
mpss_pdc_encode_set_feature_disable(uint32_t slot_id, uint32_t ind_token, bool disable_refresh,
    uint8_t *out, uint32_t cap, uint32_t *len_out)
{
	uint32_t pos = 7U;
	uint8_t u4[4];
	uint8_t flex_off = 0U;
	uint32_t need = disable_refresh ? 32U : 25U;

	if (out == NULL || len_out == NULL || cap < need || slot_id >= MPSS_PDC_MAX_SLOTS) {
		return false;
	}
	/*
	 * Disable ONLY flex-mapping (0x13=0) and slot refresh (0x14=0) in volatile RAM EFS
	 * (ZERO physical LUN 5 writes).
	 * CRITICAL (real-silicon & qdsp6m.qdb mcfg_setting.c:L1239 + mcfg_utils.c:L1987 verified):
	 *   NX789J factory NV carries carrier=0 (OPEN_MARKET); sending selection_mode=0 (TLV 0x11)
	 *   or carrier=0 (TLV 0x12) hits "selection disable with openmkt selection, remove remote mbns",
	 *   which deactivates active CN VoLTE/hVoLTE MBNs (breaking IMSS err=54, pdp_ip1 & SUB 1).
	 *   Omitting BOTH TLV 0x11 and TLV 0x12 preserves 100% of factory carrier MBNs while routing
	 *   hot-swap through mcfg_stm_mcentric.c:L780/L1024 ("flex mapping/refresh disabled, send continue").
	 */
	m4_wr_le32(u4, slot_id);
	if (!m1_tlv_put(out, cap, &pos, 0x01U, u4, 4U)) {
		return false;
	}
	m4_wr_le32(u4, ind_token);
	if (!m1_tlv_put(out, cap, &pos, 0x10U, u4, 4U)) {
		return false;
	}
	if (!m1_tlv_put(out, cap, &pos, 0x13U, &flex_off, 1U)) {
		return false;
	}
	if (disable_refresh) {
		m4_wr_le32(u4, QMI_PDC_REFRESH_DISABLED);
		if (!m1_tlv_put(out, cap, &pos, 0x14U, u4, 4U)) {
			return false;
		}
	}
	*len_out = pos;
	return true;
}

static bool
mpss_pdc_parse_get_feature_ind(const uint8_t *tlvs, uint32_t tlv_len, struct mpss_pdc_feat *out)
{
	uint32_t off = 0U;
	bool saw_err = false;

	if (out == NULL) {
		return false;
	}
	mpss_pdc_feat_init(out);
	if (!m2_validate_tlv_stream(tlvs, tlv_len, false, NULL, NULL)) {
		return false;
	}
	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = m2_le16(tlvs + off + 1U);
		if (t == 0x01U && (l == 2U || l == 4U)) {
			saw_err = true;
			out->err = (l == 2U) ? m2_le16(tlvs + off + 3U) :
			    (uint16_t)(m4_le32(tlvs + off + 3U) & 0xFFFFU);
		} else if (t == 0x10U && l == 4U) {
			out->has_token = true;
			out->ind_token = m4_le32(tlvs + off + 3U);
		} else if (t == 0x11U && l == 4U) {
			out->sel = (int32_t)m4_le32(tlvs + off + 3U);
		} else if (t == 0x12U && l == 4U) {
			out->car = (int32_t)m4_le32(tlvs + off + 3U);
		} else if (t == 0x13U && l == 1U) {
			out->flex = (int8_t)(tlvs[off + 3U] != 0U ? 1 : 0);
		} else if (t == 0x14U && l == 4U) {
			out->ref = (int32_t)m4_le32(tlvs + off + 3U);
		}
		off += 3U + (uint32_t)l;
	}
	out->valid = saw_err;
	return saw_err;
}

static bool
mpss_pdc_parse_set_feature_ind(const uint8_t *tlvs, uint32_t tlv_len,
    uint16_t *err_out, bool *has_tok_out, uint32_t *tok_out)
{
	uint32_t off = 0U;
	bool saw_err = false;
	uint16_t err = 0xFFFFU;
	bool has_tok = false;
	uint32_t tok = 0U;

	if (err_out != NULL) *err_out = 0xFFFFU;
	if (has_tok_out != NULL) *has_tok_out = false;
	if (tok_out != NULL) *tok_out = 0U;
	if (!m2_validate_tlv_stream(tlvs, tlv_len, false, NULL, NULL)) {
		return false;
	}
	while (off + 3U <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = m2_le16(tlvs + off + 1U);
		if (t == 0x01U && (l == 2U || l == 4U)) {
			saw_err = true;
			err = (l == 2U) ? m2_le16(tlvs + off + 3U) :
			    (uint16_t)(m4_le32(tlvs + off + 3U) & 0xFFFFU);
		} else if (t == 0x10U && l == 4U) {
			has_tok = true;
			tok = m4_le32(tlvs + off + 3U);
		}
		off += 3U + (uint32_t)l;
	}
	if (err_out != NULL) *err_out = err;
	if (has_tok_out != NULL) *has_tok_out = has_tok;
	if (tok_out != NULL) *tok_out = tok;
	return saw_err;
}

static void
mpss_pdc_advance_slot(struct mpss_pdc_guard *st)
{
	st->inflight = false;
	st->resp_rx = false;
	st->pending_txn = 0U;
	st->pending_tok = 0U;
	if (st->slot_idx + 1U < MPSS_PDC_MAX_SLOTS) {
		st->slot_idx++;
		st->phase = MPSS_PDC_P_PRE_GET;
	} else {
		st->phase = MPSS_PDC_P_DONE;
	}
}

static enum mpss_pdc_action
mpss_pdc_issue_step(struct mpss_pdc_guard *st, enum mpss_pdc_action act, uint64_t now)
{
	st->inflight = true;
	st->resp_rx = false;
	st->step_sent_ms = now;
	st->pending_txn = (uint16_t)(0x5400U + (++st->next_txn & 0x00FFU));
	st->pending_tok = 0x50440000U | (++st->next_tok & 0xFFFFU);
	return act;
}

static enum mpss_pdc_action
mpss_pdc_guard_eval(struct mpss_pdc_guard *st, bool enabled, bool pdc_found, uint64_t now)
{
	if (st == NULL || !enabled || st->phase == MPSS_PDC_P_IDLE ||
	    st->phase == MPSS_PDC_P_DONE || st->phase == MPSS_PDC_P_FAILED) {
		return MPSS_PDC_ACT_NONE;
	}
	if (st->inflight) {
		if (now >= st->step_sent_ms && (now - st->step_sent_ms) >= MPSS_PDC_STEP_TMO_MS) {
			st->inflight = false;
			st->resp_rx = false;
			st->pending_txn = 0U;
			st->pending_tok = 0U;
			if (st->phase == MPSS_PDC_P_POST_GET) {
				/* SET already succeeded; never let telemetry readback fail the guard */
				mpss_pdc_advance_slot(st);
				return (st->phase == MPSS_PDC_P_DONE) ? MPSS_PDC_ACT_DONE_OK : MPSS_PDC_ACT_NONE;
			}
			if (st->retries < MPSS_PDC_MAX_RETRIES) {
				st->retries++;
				st->next_try_ms = now + MPSS_PDC_RETRY_BACKOFF_MS;
				return MPSS_PDC_ACT_TIMEOUT_RETRY;
			}
			if (st->slot_idx > 0U && st->phase == MPSS_PDC_P_PRE_GET) {
				st->slot_skipped[st->slot_idx] = true;
				st->phase = MPSS_PDC_P_DONE;
				return MPSS_PDC_ACT_DONE_OK;
			}
			st->phase = MPSS_PDC_P_FAILED;
			return MPSS_PDC_ACT_GIVE_UP;
		}
		return MPSS_PDC_ACT_NONE;
	}
	if (!pdc_found || now < st->next_try_ms) {
		return MPSS_PDC_ACT_NONE;
	}
	switch (st->phase) {
	case MPSS_PDC_P_PRE_GET:
		return mpss_pdc_issue_step(st, MPSS_PDC_ACT_PRE_GET, now);
	case MPSS_PDC_P_SET:
		return mpss_pdc_issue_step(st, MPSS_PDC_ACT_SET, now);
	case MPSS_PDC_P_POST_GET:
		return mpss_pdc_issue_step(st, MPSS_PDC_ACT_POST_GET, now);
	default:
		return MPSS_PDC_ACT_NONE;
	}
}

static void
mpss_pdc_guard_on_tx_err(struct mpss_pdc_guard *st, uint64_t now)
{
	if (st == NULL) {
		return;
	}
	st->inflight = false;
	st->resp_rx = false;
	st->pending_txn = 0U;
	st->pending_tok = 0U;
	if (st->phase == MPSS_PDC_P_POST_GET) {
		mpss_pdc_advance_slot(st);
		st->next_try_ms = now;
		return;
	}
	if (st->retries < MPSS_PDC_MAX_RETRIES) {
		st->retries++;
		st->next_try_ms = now + MPSS_PDC_RETRY_BACKOFF_MS;
	} else if (st->slot_idx > 0U && st->phase == MPSS_PDC_P_PRE_GET) {
		st->slot_skipped[st->slot_idx] = true;
		st->phase = MPSS_PDC_P_DONE;
	} else {
		st->phase = MPSS_PDC_P_FAILED;
	}
}

static bool
mpss_pdc_guard_on_rsp(struct mpss_pdc_guard *st, uint16_t txn, uint16_t msg_id,
    const uint8_t *tlvs, uint32_t tlv_len, uint64_t now,
    uint16_t *res_out, uint16_t *err_out)
{
	uint16_t res = 1U, err = 0U;
	uint16_t expect_msg = 0U;

	if (res_out != NULL) *res_out = 1U;
	if (err_out != NULL) *err_out = 0U;
	if (st == NULL || !st->inflight || txn != st->pending_txn) {
		return false;
	}
	if (st->phase == MPSS_PDC_P_PRE_GET || st->phase == MPSS_PDC_P_POST_GET) {
		expect_msg = QMI_PDC_GET_FEATURE;
	} else if (st->phase == MPSS_PDC_P_SET) {
		expect_msg = QMI_PDC_SET_FEATURE;
	} else {
		return false;
	}
	if (msg_id != expect_msg) {
		return false;
	}
	bool ok = m2_validate_tlv_stream(tlvs, tlv_len, true, &res, &err);
	if (res_out != NULL) *res_out = res;
	if (err_out != NULL) *err_out = err;

	if (ok && res == 0U) {
		st->resp_rx = true;
		return true;
	}

	/* RESP returned error: no async IND will follow */
	uint8_t s = st->slot_idx;
	st->inflight = false;
	st->resp_rx = false;
	st->pending_txn = 0U;
	st->pending_tok = 0U;
	if (st->phase == MPSS_PDC_P_SET && s < MPSS_PDC_MAX_SLOTS &&
	    !st->refresh_fallback[s] && mpss_pdc_is_refresh_fallback_err(err)) {
		st->refresh_fallback[s] = true;
		st->next_try_ms = now;
		return true;
	}
	if (st->phase == MPSS_PDC_P_PRE_GET && s > 0U && mpss_pdc_is_nonfatal_slot1_err(err)) {
		st->slot_skipped[s] = true;
		st->phase = MPSS_PDC_P_DONE;
		return true;
	}
	if (st->phase == MPSS_PDC_P_POST_GET) {
		mpss_pdc_advance_slot(st);
		return true;
	}
	if (st->retries < MPSS_PDC_MAX_RETRIES) {
		st->retries++;
		st->next_try_ms = now + MPSS_PDC_RETRY_BACKOFF_MS;
	} else {
		st->phase = MPSS_PDC_P_FAILED;
	}
	return true;
}

static bool
mpss_pdc_guard_on_ind(struct mpss_pdc_guard *st, uint16_t msg_id,
    const uint8_t *tlvs, uint32_t tlv_len, uint64_t now,
    uint8_t *slot_out, uint16_t *err_out, bool *slot_finished_out)
{
	if (slot_out != NULL) *slot_out = 0U;
	if (err_out != NULL) *err_out = 0xFFFFU;
	if (slot_finished_out != NULL) *slot_finished_out = false;
	if (st == NULL || !st->inflight || st->slot_idx >= MPSS_PDC_MAX_SLOTS) {
		return false;
	}
	uint8_t s = st->slot_idx;

	if ((st->phase == MPSS_PDC_P_PRE_GET || st->phase == MPSS_PDC_P_POST_GET) &&
	    msg_id == QMI_PDC_GET_FEATURE) {
		struct mpss_pdc_feat f;
		if (!mpss_pdc_parse_get_feature_ind(tlvs, tlv_len, &f)) {
			return false;
		}
		if (f.has_token && st->pending_tok != 0U && f.ind_token != st->pending_tok) {
			return false;
		}
		if (slot_out != NULL) *slot_out = s;
		if (err_out != NULL) *err_out = f.err;
		st->inflight = false;
		st->resp_rx = false;
		st->pending_txn = 0U;
		st->pending_tok = 0U;
		if (st->phase == MPSS_PDC_P_PRE_GET) {
			st->before[s] = f;
			if (f.err == QMI_PDC_ERR_NONE) {
				if (mpss_pdc_feat_needs_set(&f)) {
					st->set_needed[s] = true;
					st->phase = MPSS_PDC_P_SET;
				} else {
					st->set_needed[s] = false;
					st->after[s] = f;
					if (slot_finished_out != NULL) *slot_finished_out = true;
					mpss_pdc_advance_slot(st);
				}
			} else if (s > 0U && mpss_pdc_is_nonfatal_slot1_err(f.err)) {
				st->slot_skipped[s] = true;
				if (slot_finished_out != NULL) *slot_finished_out = true;
				st->phase = MPSS_PDC_P_DONE;
			} else if (st->retries < MPSS_PDC_MAX_RETRIES) {
				st->retries++;
				st->next_try_ms = now + MPSS_PDC_RETRY_BACKOFF_MS;
			} else {
				st->phase = MPSS_PDC_P_FAILED;
			}
		} else {
			st->after[s] = f;
			if (slot_finished_out != NULL) *slot_finished_out = true;
			mpss_pdc_advance_slot(st);
		}
		return true;
	}

	if (st->phase == MPSS_PDC_P_SET && msg_id == QMI_PDC_SET_FEATURE) {
		uint16_t err = 0xFFFFU;
		bool has_tok = false;
		uint32_t tok = 0U;
		if (!mpss_pdc_parse_set_feature_ind(tlvs, tlv_len, &err, &has_tok, &tok)) {
			return false;
		}
		if (has_tok && st->pending_tok != 0U && tok != st->pending_tok) {
			return false;
		}
		if (slot_out != NULL) *slot_out = s;
		if (err_out != NULL) *err_out = err;
		st->inflight = false;
		st->resp_rx = false;
		st->pending_txn = 0U;
		st->pending_tok = 0U;
		if (err == QMI_PDC_ERR_NONE || err == QMI_PDC_ERR_NO_EFFECT) {
			st->set_done[s] = true;
			st->phase = MPSS_PDC_P_POST_GET;
		} else if (!st->refresh_fallback[s] && mpss_pdc_is_refresh_fallback_err(err)) {
			/* Fallback to 1-TLV (flex_mapping=0 only) if refresh_mode=0 is rejected */
			st->refresh_fallback[s] = true;
			if (st->before[s].flex <= 0) {
				st->after[s] = st->before[s];
				if (slot_finished_out != NULL) *slot_finished_out = true;
				mpss_pdc_advance_slot(st);
			} else {
				st->next_try_ms = now;
			}
		} else if (st->retries < MPSS_PDC_MAX_RETRIES) {
			st->retries++;
			st->next_try_ms = now + MPSS_PDC_RETRY_BACKOFF_MS;
		} else {
			st->phase = MPSS_PDC_P_FAILED;
		}
		return true;
	}
	return false;
}

static inline int8_t
mpss_pdc_clamp_i8(int32_t v)
{
	if (v < -1) {
		return -1;
	}
	if (v > 127) {
		return 127;
	}
	return (int8_t)v;
}

static void
mpss_pdc_fill_snap(const struct mpss_pdc_guard *st, bool active, struct mpss_pdc_snap *snap)
{
	if (snap == NULL) {
		return;
	}
	memset(snap, 0, sizeof(*snap));
	for (uint8_t s = 0U; s < MPSS_PDC_MAX_SLOTS; s++) {
		snap->b_sel[s] = -1;
		snap->b_flex[s] = -1;
		snap->b_ref[s] = -1;
		snap->a_sel[s] = -1;
		snap->a_flex[s] = -1;
		snap->a_ref[s] = -1;
	}
	if (st == NULL || !active) {
		snap->valid = false;
		snap->phase = (uint8_t)MPSS_PDC_P_IDLE;
		return;
	}
	snap->valid = true;
	snap->phase = (uint8_t)st->phase;
	snap->retries = st->retries;
	snap->fallback_mask = (uint8_t)((st->refresh_fallback[0] ? 1U : 0U) |
	    (st->refresh_fallback[1] ? 2U : 0U));
	for (uint8_t s = 0U; s < MPSS_PDC_MAX_SLOTS; s++) {
		if (st->before[s].valid) {
			snap->b_sel[s] = mpss_pdc_clamp_i8(st->before[s].sel);
			snap->b_flex[s] = st->before[s].flex;
			snap->b_ref[s] = mpss_pdc_clamp_i8(st->before[s].ref);
		}
		if (st->after[s].valid) {
			snap->a_sel[s] = mpss_pdc_clamp_i8(st->after[s].sel);
			snap->a_flex[s] = st->after[s].flex;
			snap->a_ref[s] = mpss_pdc_clamp_i8(st->after[s].ref);
		}
	}
}

#endif /* !HAKIOS_MODEM_M1_HOST_TEST || HAKIOS_MODEM_M2_HOST_TEST */

/* ==========================================================================================
 * M1/M2 KERNEL-ONLY RESIDENT ORCHESTRATOR (mpss_probe=5 / mpss_probe=6)
 * ========================================================================================== */

#ifndef HAKIOS_MODEM_M1_HOST_TEST

struct mpss_m1_summary {
	char     state[24];
	uint32_t keep;
	uint32_t ssr_max;
	uint32_t ssr_crashes;
	uint32_t ssr_restarts;
	uint32_t ssr_total_restarts;
	uint32_t ssr_healthy_resets;
	uint64_t boot_ms;
	uint64_t up_ms;
	bool     efs_ready;
	int32_t  efs_verify_rc;
	uint64_t efs_verify_ok;
	uint32_t tftp_notfound;
	uint32_t proxy_held_mask;
	bool     handover_seen;
	bool     proxy_fallback;
	uint32_t proxy_drop_retries;
	uint32_t proxy_ce0_brackets;
	int32_t  dms_op_mode;
	uint32_t dms_transitions;
	uint32_t dms_polls;
	uint16_t dms_offline_reason;
	uint8_t  dms_hw_restricted;
	struct hakios_tftp_stats tftp;
	uint64_t dhms_arena_sz;
	uint64_t dhms_used;
	uint32_t dhms_slabs;
	uint32_t dhms_queries;
	uint32_t dhms_allocs;
	uint32_t dhms_frees;
	uint32_t rmtfs_opens;
	uint32_t rmtfs_allocs;
	uint32_t rmtfs_rd_ops;
	uint32_t rmtfs_wr_ops;
	uint32_t rmtfs_errs;
	uint64_t rmtfs_rd_bytes;
	uint64_t rmtfs_wr_bytes;
	uint32_t ssreq_rx;
	uint32_t ssreq_periph;
	bool     servreg_reg;
	uint32_t servreg_ind;
	uint32_t servreg_ack;
	uint32_t servreg_state;
	uint8_t  ims_phase;
	int8_t   ims_en_before;
	int8_t   ims_en_after;
	int8_t   ims_volte_before;
	int8_t   ims_volte_after;
	int32_t  ims_reg_before;
	int32_t  ims_reg_after;
	uint8_t  ims_retries;
	uint8_t  sub1_ims_phase;
	int8_t   sub1_ims_en_before;
	int8_t   sub1_ims_en_after;
	uint8_t  sub1_ims_skipped;
	/* Wave 12: read-only EFS guard & GLINK burst-starvation telemetry */
	bool     efs_fsg_ro;
	uint32_t efs_rollbacks;
	uint32_t efs_rb_err;
	uint32_t efs_fsg_ro_rejects;
	uint32_t gl_starve_recov;
	uint32_t gl_stale_evict;
	char     crash_reason[256];
};

static struct mpss_m1_summary m1_stats = {
	.state = "idle",
	.efs_verify_rc = -1,
	.dms_op_mode = -1,
	.servreg_state = QMI_SERVREG_STATE_UNINIT,
	.ims_en_before = -1,
	.ims_en_after = -1,
	.ims_volte_before = -1,
	.ims_volte_after = -1,
	.ims_reg_before = -1,
	.ims_reg_after = -1,
	.sub1_ims_en_before = -1,
	.sub1_ims_en_after = -1,
};

static int32_t
mpss_m1_verify_efs(const char *when)
{
	int32_t rc = 0;

	if (!hakios_bb_efs_ready()) {
		say("mpss-m1:   EFS LUN5 verify (%s): skipped (EFS shadow not loaded)\n",
		    when != NULL ? when : "check");
		lck_mtx_lock(&modem_l1_lock);
		m1_stats.efs_verify_rc = -ENOENT;
		lck_mtx_unlock(&modem_l1_lock);
		return -ENOENT;
	}
	rc = (int32_t)hakios_bb_efs_verify();
	struct hakios_efs_status es;
	hakios_bb_efs_get_status(&es);
	lck_mtx_lock(&modem_l1_lock);
	m1_stats.efs_verify_rc = rc;
	m1_stats.efs_verify_ok = es.verify_ok;
	lck_mtx_unlock(&modem_l1_lock);
	/* Keep routine clean soak re-verifies silent on COM6; always log post-online/shutdown/sysctl or any mismatch */
	if (rc != 0 || when == NULL || strcmp(when, "post-write") != 0) {
		say("mpss-m1:   EFS LUN5 verify (%s): %s (rc=%d)\n",
		    when != NULL ? when : "check", rc == 0 ? "CLEAN (0 disk bytes modified)" : "MISMATCH!", rc);
	}
	return rc;
}

static int
sysctl_nx789j_mpss_m1(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[1024];
	struct mpss_m1_summary s;
	uint64_t up_s = 0ULL;

	lck_mtx_lock(&modem_l1_lock);
	s = m1_stats;
	lck_mtx_unlock(&modem_l1_lock);

	/* Wave 26: refresh live read-only EFS verify_ok count (O(1) status snapshot, zero UFS I/O) */
	if (s.efs_ready && hakios_bb_efs_ready()) {
		struct hakios_efs_status es;
		hakios_bb_efs_get_status(&es);
		s.efs_verify_ok = es.verify_ok;
	}

	if (s.boot_ms != 0ULL) {
		uint64_t end_ms = (s.up_ms != 0ULL) ? s.up_ms : now_ms();
		if (end_ms >= s.boot_ms) {
			up_s = (end_ms - s.boot_ms) / 1000ULL;
		}
	}
	snprintf(buf, sizeof(buf),
	    "state=%s keep=%u up_s=%llu ssr(c=%u,r=%u/%u,tot=%u,hr=%u) efs(rdy=%u,vrc=%d,vok=%llu) proxy(held=0x%x,ho=%u,fb=%u,dr=%u,ce0b=%u) "
	    "dms(op=%d/%s,tr=%u,p=%u,off=0x%x,hwr=%u) "
	    "tftp(rrq=%u/%u,wrq=%u/%u,err=%u,rej=%u,req=%u,tx=%lluB,rx=%lluB,nf=%u) "
	    "dhms(u=%llu/%lluK,s=%u,q=%u,a=%u,f=%u) "
	    "rmtfs(o=%u,a=%u,r=%u/%lluB,w=%u/%lluB,e=%u) "
	    "ssreq(rx=%u,pr=%u) servreg(reg=%u,i=%u,a=%u,st=0x%x) "
	    "ims(st=%s,en=%d->%d,v=%d->%d,reg=%d->%d,r=%u) "
	    "sub1(st=%s,en=%d->%d,sk=%u) "
	    "guard(efs_fsg_ro=%u,efs_rollbacks=%u,efs_rb_err=%u,efs_fsg_ro_rejects=%u,gl_starve_recov=%u,gl_stale_evict=%u) "
	    "crash=%s",
	    s.state, s.keep, (unsigned long long)up_s,
	    s.ssr_crashes, s.ssr_restarts, s.ssr_max, s.ssr_total_restarts, s.ssr_healthy_resets,
	    s.efs_ready ? 1U : 0U, s.efs_verify_rc, (unsigned long long)s.efs_verify_ok,
	    s.proxy_held_mask, s.handover_seen ? 1U : 0U, s.proxy_fallback ? 1U : 0U,
	    s.proxy_drop_retries, s.proxy_ce0_brackets,
	    s.dms_op_mode, mpss_m1_dms_op_name(s.dms_op_mode), s.dms_transitions, s.dms_polls,
	    s.dms_offline_reason, s.dms_hw_restricted,
	    s.tftp.rrq_cnt, s.tftp.rrq_done, s.tftp.wrq_cnt, s.tftp.wrq_done,
	    s.tftp.err_tx_cnt, s.tftp.rejected_path_cnt, s.tftp.requeue_cnt,
	    (unsigned long long)s.tftp.data_tx_bytes, (unsigned long long)s.tftp.data_rx_bytes,
	    s.tftp_notfound,
	    (unsigned long long)(s.dhms_used >> 10), (unsigned long long)(s.dhms_arena_sz >> 10),
	    s.dhms_slabs, s.dhms_queries, s.dhms_allocs, s.dhms_frees,
	    s.rmtfs_opens, s.rmtfs_allocs,
	    s.rmtfs_rd_ops, (unsigned long long)s.rmtfs_rd_bytes,
	    s.rmtfs_wr_ops, (unsigned long long)s.rmtfs_wr_bytes, s.rmtfs_errs,
	    s.ssreq_rx, s.ssreq_periph,
	    s.servreg_reg ? 1U : 0U, s.servreg_ind, s.servreg_ack, s.servreg_state,
	    mpss_ims_phase_name((enum mpss_ims_phase)s.ims_phase),
	    (int)s.ims_en_before, (int)s.ims_en_after,
	    (int)s.ims_volte_before, (int)s.ims_volte_after,
	    s.ims_reg_before, s.ims_reg_after, (unsigned)s.ims_retries,
	    mpss_ims_phase_name((enum mpss_ims_phase)s.sub1_ims_phase),
	    (int)s.sub1_ims_en_before, (int)s.sub1_ims_en_after, (unsigned)s.sub1_ims_skipped,
	    s.efs_fsg_ro ? 1U : 0U, s.efs_rollbacks, s.efs_rb_err,
	    s.efs_fsg_ro_rejects, s.gl_starve_recov, s.gl_stale_evict,
	    s.crash_reason[0] ? s.crash_reason : "clean");
	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_mpss_m1, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_mpss_m1, "A", "NX789J SM8750 MPSS M1 resident mode status summary");

/* Static BSS race-free wakeup channel for mpss_m1_run (100% immune to teardown UAF). */
static volatile uint32_t mpss_m1_wake_pending;
static int mpss_m1_wake_event;

static void
mpss_m1_wake(void)
{
	__atomic_store_n(&mpss_m1_wake_pending, 1U, __ATOMIC_RELEASE);
	if (ml_get_interrupts_enabled()) {
		thread_wakeup((event_t)&mpss_m1_wake_event);
	}
}

/* Hard-IRQ safe wakeup (GICv3 SPI handlers run with interrupts disabled; thread_wakeup is IRQ-safe). */
static void
mpss_m1_wake_irq(void)
{
	__atomic_store_n(&mpss_m1_wake_pending, 1U, __ATOMIC_RELEASE);
	thread_wakeup((event_t)&mpss_m1_wake_event);
}

static void
m1_wake_cb(__unused void *opaque)
{
	mpss_m1_wake();
}

static void
m1_gsi_irq_wake_cb(__unused void *opaque)
{
	mpss_m1_wake_irq();
}

void mpss_m1_panel_wake(void);
void
mpss_m1_panel_wake(void)
{
	mpss_m1_wake();
}

/* ---- Pure v26 MPSS dark GSI-IRQ fallback cadence & coalescing leeway (host-testable, FP_ARITH=0) ---- */
#define MPSS_M1_V26_DARK_IRQ_DEFAULT_MS 250U
#define MPSS_M1_V26_DARK_IRQ_MAX_MS     500U

static inline uint32_t
mpss_m1_idle_wait_v26(uint32_t irq_wait_ms, bool dark_backoff, bool gsi_irq_armed, uint32_t dark_irq_ms)
{
	if (dark_backoff && gsi_irq_armed && irq_wait_ms == MPSS_M1_SLEEP_DARK_IRQ_MS) {
		uint32_t ms = dark_irq_ms;
		if (ms < MPSS_M1_SLEEP_DARK_IRQ_MS) {
			ms = MPSS_M1_SLEEP_DARK_IRQ_MS;
		} else if (ms > MPSS_M1_V26_DARK_IRQ_MAX_MS) {
			ms = MPSS_M1_V26_DARK_IRQ_MAX_MS;
		}
		return ms;
	}
	return irq_wait_ms;
}

static inline uint32_t
mpss_m1_dark_leeway_ms(uint32_t wait_ms, bool dark_backoff, bool coalesce)
{
	if (!dark_backoff || !coalesce || wait_ms < MPSS_M1_SLEEP_DARK_MS) {
		return 0U;
	}
	uint32_t lw = wait_ms / 4U;
	return (lw > 60U) ? 60U : lw;
}
/* ---- End pure v26 MPSS dark GSI-IRQ fallback cadence & coalescing leeway ---- */

static bool
mpss_m1_wait_ms_leeway(uint32_t ms, uint32_t leeway_ms)
{
	uint64_t deadline = 0ULL;

	if (ms == 0U) {
		return __atomic_exchange_n(&mpss_m1_wake_pending, 0U, __ATOMIC_ACQ_REL) != 0U;
	}
	if (__atomic_load_n(&mpss_m1_stop_req, __ATOMIC_ACQUIRE) != 0U) {
		return true;
	}
	if (!ml_get_interrupts_enabled()) {
		sleep_ms(ms);
		return false;
	}
	if (__atomic_exchange_n(&mpss_m1_wake_pending, 0U, __ATOMIC_ACQ_REL) != 0U) {
		return true;
	}
	clock_interval_to_deadline(ms, NSEC_PER_MSEC, &deadline);
	if (leeway_ms != 0U) {
		uint64_t leeway_abs = 0ULL;
		nanoseconds_to_absolutetime((uint64_t)leeway_ms * NSEC_PER_MSEC, &leeway_abs);
		assert_wait_deadline_with_leeway((event_t)&mpss_m1_wake_event, THREAD_UNINT,
		    TIMEOUT_URGENCY_SYS_BACKGROUND | TIMEOUT_URGENCY_LEEWAY, deadline, leeway_abs);
	} else {
		assert_wait_deadline((event_t)&mpss_m1_wake_event, THREAD_UNINT, deadline);
	}
	if (__atomic_load_n(&mpss_m1_stop_req, __ATOMIC_ACQUIRE) != 0U ||
	    __atomic_exchange_n(&mpss_m1_wake_pending, 0U, __ATOMIC_ACQ_REL) != 0U) {
		clear_wait(current_thread(), THREAD_AWAKENED);
		return true;
	}
	wait_result_t wr = thread_block(THREAD_CONTINUE_NULL);
	return (__atomic_exchange_n(&mpss_m1_wake_pending, 0U, __ATOMIC_ACQ_REL) != 0U) ||
	    (wr == THREAD_AWAKENED);
}

static bool __attribute__((unused))
mpss_m1_wait_ms(uint32_t ms)
{
	return mpss_m1_wait_ms_leeway(ms, 0U);
}

static int
sysctl_nx789j_mpss_stop(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = (int)__atomic_load_n(&mpss_m1_stop_req, __ATOMIC_ACQUIRE);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err == 0 && req->newptr != USER_ADDR_NULL && val != 0) {
		__atomic_store_n(&mpss_m1_stop_req, 1U, __ATOMIC_RELEASE);
		mpss_m1_wake();
		say("mpss-m1:   orderly shutdown requested via sysctl hw.nx789j_mpss_stop=1\n");
	}
	return err;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_mpss_stop, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_mpss_stop, "I", "Request orderly shutdown of NX789J MPSS M1 resident mode");

static int
sysctl_nx789j_mpss_verify_efs(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int rc = (int)mpss_m1_verify_efs("sysctl");
	return sysctl_handle_int(oidp, &rc, 0, req);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_mpss_verify_efs, CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_mpss_verify_efs, "I", "Verify LUN 5 EFS SHA-256 unchanged (0=CLEAN)");

static struct mpss_m2_state m2_stats;

static int
sysctl_nx789j_mpss_m2(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[896];
	struct mpss_m2_state s;

	lck_mtx_lock(&modem_l1_lock);
	s = m2_stats;
	lck_mtx_unlock(&modem_l1_lock);

	/* Privacy hygiene: zero internal AID bytes on stack copy before formatting */
	memset(s.uim.card.gw_pri_app.aid, 0, sizeof(s.uim.card.gw_pri_app.aid));
	memset(s.uim.card.gw_sec_app.aid, 0, sizeof(s.uim.card.gw_sec_app.aid));
	memset(s.uim.card.slot0_first_usim.aid, 0, sizeof(s.uim.card.slot0_first_usim.aid));
	memset(s.uim.card.slot1_first_usim.aid, 0, sizeof(s.uim.card.slot1_first_usim.aid));
	mpss_m2_format_summary(&s, buf, sizeof(buf));
	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_mpss_m2, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_mpss_m2, "A", "NX789J SM8750 MPSS M2 SIM/UIM & NAS read-only diagnostics");

static volatile uint32_t mpss_ipa_smoke_req = 0U;
static struct mpss_ipa_smoke_info m4_smoke_stats = {
	.state = MPSS_SMOKE_IDLE,
	.dms_op = -1,
};

static int
sysctl_nx789j_ipa_smoke(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val = (int)__atomic_load_n(&mpss_ipa_smoke_req, __ATOMIC_ACQUIRE);
	int err = sysctl_handle_int(oidp, &val, 0, req);

	if (err == 0 && req->newptr != USER_ADDR_NULL) {
		uint32_t nv = (val != 0) ? 1U : 0U;
		__atomic_store_n(&mpss_ipa_smoke_req, nv, __ATOMIC_RELEASE);
		mpss_m1_wake();
		say("mpss-ipa:  smoke trigger -> %u via sysctl hw.nx789j_ipa_smoke\n", nv);
	}
	return err;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_ipa_smoke, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_ipa_smoke, "I", "Trigger standalone SM8750 IPA/WDA/WDS cellular data smoke (0=off,1=on)");

static int
sysctl_nx789j_ipa_smoke_status(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[384];
	struct mpss_ipa_smoke_info s;

	lck_mtx_lock(&modem_l1_lock);
	s = m4_smoke_stats;
	lck_mtx_unlock(&modem_l1_lock);
	s.req_flag = __atomic_load_n(&mpss_ipa_smoke_req, __ATOMIC_ACQUIRE);
	mpss_m4_smoke_format_status(&s, buf, sizeof(buf));
	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_ipa_smoke_status, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_ipa_smoke_status, "A", "NX789J standalone IPA/WDA/WDS cellular data smoke status (zero PII)");

/* Heap-allocated M1/M2 runtime state (keeps every kernel stack frame well under 2 KiB) */
#define MPSS_M1_GPS_TX_CAP  8U
#define MPSS_M1_GPS_TX_MAX  1120U

struct mpss_m1_gps_tx_slot {
	uint32_t src_port;
	uint32_t dst_node;
	uint32_t dst_port;
	uint32_t len;
	uint8_t  data[MPSS_M1_GPS_TX_MAX];
};

struct mpss_m1_ctx {
	struct mpss_gl_ctx       gl;
	struct mpss_qmi_sess     qmi;
	struct hakios_fat16_vol  fat;
	struct hakios_tftp_server tftp;
	struct mpss_m1_dhms      dhms;
	struct mpss_m1_rmtfs     rmtfs;
	struct mpss_m1_ssreq     ssreq;
	struct mpss_m1_servreg   servreg;
	struct mpss_m2_state     m2;
	struct mpss_bb_passive_obs bb_passive;
	uint32_t                 probe_mode;
	bool                     m2_enabled;
	bool                     efs_ready;
	bool                     bb_bridge_active;
	bool                     bb_tx_activity;
	bool                     ipa_enabled;
	bool                     ipa_hw_started;
	bool                     ipa_pm_enabled;
	struct mpss_ipa_pm_state ipa_pm;
	uint32_t                 ipa_bcm_ip0;
	uint32_t                 ipa_bcm_cn0;
	uint32_t                 ipa_bcm_sn_x;
	uint32_t                 ipa_bcm_sn_y;
	uint32_t                 ipa_bcm_sh_x;
	uint32_t                 ipa_bcm_sh_y;
	uint32_t                 ipa_bcm_mc_x;
	uint32_t                 ipa_bcm_mc_y;
	bool                     ipa_mpss_found;
	uint32_t                 ipa_mpss_node;
	uint32_t                 ipa_mpss_port;
	bool                     dpm_found;
	uint32_t                 dpm_node;
	uint32_t                 dpm_port;
	bool                     dpm_open_sent;
	bool                     dpm_opened;
	uint64_t                 dpm_open_sent_ms;
	uint32_t                 dpm_open_retries;
	bool                     wda_found;
	uint32_t                 wda_node;
	uint32_t                 wda_port;
	bool                     wds_found;
	uint32_t                 wds_node;
	uint32_t                 wds_port;
	bool                     ims_quiesce_en;
	bool                     imss_found;
	uint32_t                 imss_node;
	uint32_t                 imss_port;
	bool                     imsa_found;
	uint32_t                 imsa_node;
	uint32_t                 imsa_port;
	struct mpss_ims_quiesce  ims;
	struct mpss_ims_quiesce  ims_sub1;
	bool                     pdc_guard_en;
	bool                     pdc_found;
	uint32_t                 pdc_node;
	uint32_t                 pdc_port;
	struct mpss_pdc_guard    pdc;
	struct mpss_proxy_tracker proxy_tr;
	struct mpss_ssr_tracker  ssr_tr;
	struct mpss_tftp_guard   tftp_guard;
	struct mpss_tftp_log_filter tftp_log_flt;
	uint32_t                 tftp_nf_prev;
	uint32_t                 last_wda_qmap_ver;
	struct mpss_gl_tx_starve_guard gl_starve;
	struct mpss_efs_verify_sched efs_verify_sched;
	bool                     efs_fsg_ro_locked;
	bool                     last_dark_backoff;
	uint32_t                 gl_partial_active;
	uint32_t                 gl_stale_tx_active;
	struct mpss_ipa_smoke_info smoke;
	struct mpss_m4_wda_fmt   smoke_wda_get_fmt;
	struct mpss_bb_ready_gate bb_ready_gate;
	bool                     bb_ssr_online_sent;
	bool                     bb_ssr_online_done;
	uint64_t                 bb_ssr_online_sent_ms;
	uint64_t                 smoke_state_ms;
	uint64_t                 smoke_net_poll_ms;
	uint16_t                 smoke_txn;
	uint32_t                 smoke_wda_req_agg;
	bool                     smoke_wda_fallback;
	bool                     smoke_pdp_owned;
	bool                     ipa_smp2p_in_seen;
	uint32_t                 ipa_smp2p_in_val;
	bool                     ipa_smp2p_ready_fired;
	vm_offset_t              smem_va;
	uint32_t                 smem_sz;
	vm_offset_t              ipcc_va;
	uint32_t                 smp2p_out_off;
	uint32_t                 ipa_applied_v4;
	uint32_t                 ipa_applied_v6;
	uint32_t                 ipa_applied_mtu[HAKIOS_IPA_PDP_MAX];
	bool                     m2_prov_attempted_ever;
	bool                     m2_dms_online_attempted_ever;
	bool                     m2_dms_online_sent_this_boot;
	bool                     m2_dms_lpm_resp_rx;
	bool                     uim_ready_nas_refreshed;
	uint64_t                 nas_last_poll_ms;
	uint64_t                 stage_base;
	vm_offset_t              rmtfs_va;
	uint32_t                 rmtfs_sz;
	uint16_t                 dms_poll_txn;
	uint64_t                 dms_last_poll_ms;
	uint32_t                 dms_transitions;
	uint32_t                 dms_polls;
	uint16_t                 dms_offline_reason;
	uint8_t                  dms_hw_restricted;
	bool                     uim_post_online_sent;
	bool                     gps_bound;
	uint32_t                 gps_tx_head;
	uint32_t                 gps_tx_tail;
	struct mpss_m1_gps_tx_slot gps_tx_q[MPSS_M1_GPS_TX_CAP];
	struct mpss_m1_gps_tx_slot gps_tx_scratch;
	uint8_t                  qrtr_tx_buf[8256];
	uint8_t                  rmtfs_bounce[MPSS_M1_RMTFS_BOUNCE_SZ];
};

/* Non-blocking GLINK TX for M1: returns EAGAIN when remote intents or TX FIFO are busy */
static int
gl_send_data_try(struct mpss_gl_ctx *g, struct mpss_gl_tx_starve_guard *sg,
    const void *data, uint32_t len, uint64_t now)
{
	struct {
		struct mpss_gl_msg m;
		uint32_t size, left;
	} hdr = { { GL_CMD_DATA, (uint16_t)g->our_cid, 0U }, len, 0U };
	uint32_t padded;
	int best = -1;
	bool fits = false;

	if (!g->up || !g->open || g->broken) {
		return ENOTCONN;
	}
	if (len + (uint32_t)sizeof(hdr) + 8U > g->tx_sz - GLINK_FIFO_RESERVE) {
		return EMSGSIZE;
	}
	padded = (len + (uint32_t)sizeof(hdr) + 7U) & ~7U;
	if (gl_tx_room(g) < padded) {
		return EAGAIN;
	}
	for (unsigned n = 0U; n < 64U; n++) {
		if (!g->their_intents[n].there || g->their_intents[n].size < len) {
			continue;
		}
		fits = true;
		if (!g->their_intents[n].in_use &&
		    (best < 0 || g->their_intents[n].size < g->their_intents[best].size)) {
			best = (int)n;
		}
	}
	if (best >= 0) {
		g->their_intents[best].in_use = true;
		g->their_intents[best].in_use_ms = now;
		hdr.m.p2 = g->their_intents[best].id;
		if (!gl_tx_put(g, &hdr, (uint32_t)sizeof(hdr), data, len)) {
			g->their_intents[best].in_use = false;
			g->their_intents[best].in_use_ms = 0ULL;
			return EAGAIN;
		}
		g->intent_req_streak = 0U;
		mpss_gl_tx_starve_on_tx_ok(sg);
		return 0;
	}
	/* Bounded exponential backoff + Wave 11 dark->wake burst starvation self-recovery */
	uint32_t prev_recov = (sg != NULL) ? sg->starve_recoveries : 0U;
	if (mpss_gl_tx_starve_on_eagain(sg, g->last_intent_req_ms, g->last_intent_req_sz,
	    &g->intent_req_streak, fits, len, now)) {
		g->req_answered = false;
		gl_say(g, GL_CMD_INTENT_REQ, (uint16_t)g->our_cid, len, NULL, 0U);
		g->last_intent_req_ms = now;
		g->last_intent_req_sz = len;
		if (sg != NULL && sg->starve_recoveries > prev_recov && sg->starve_recoveries <= 16U) {
			say("mpss-m1:   GLINK TX intent starvation recovered (recov=%u len=%u)\n",
			    sg->starve_recoveries, len);
		}
	}
	return EAGAIN;
}

/* Reclaim abandoned GL_CMD_DATA_MORE fragments (>10 s) & safely evict stale remote TX intents (>30 s) */
static void
gl_reap_stale_intents(struct mpss_gl_ctx *g, struct mpss_gl_tx_starve_guard *sg, uint64_t now,
    uint32_t *partial_active_out, uint32_t *stale_tx_out)
{
	uint32_t partial_active = 0U;
	uint32_t stale_tx = 0U;

	if (g == NULL || !g->up || !g->open || g->broken) {
		if (partial_active_out != NULL) *partial_active_out = 0U;
		if (stale_tx_out != NULL) *stale_tx_out = 0U;
		return;
	}
	for (uint32_t i = 0U; i < g->our_intent_cnt; i++) {
		if (g->our_intents[i].fill == 0U) {
			continue;
		}
		if (mpss_gl_partial_intent_is_stale(g->our_intents[i].fill,
		    g->our_intents[i].frag_start_ms, now)) {
			g->our_intents[i].fill = 0U;
			g->our_intents[i].frag_start_ms = 0ULL;
			g->partial_reap_cnt++;
			gl_say(g, GL_CMD_DONE_REUSE, (uint16_t)g->our_cid, i + 1U, NULL, 0U);
		} else {
			partial_active++;
		}
	}
	for (unsigned n = 0U; n < 64U; n++) {
		if (mpss_gl_tx_stale_should_evict(g->their_intents[n].there,
		    g->their_intents[n].in_use, g->their_intents[n].in_use_ms, now)) {
			/* Safely retire unreturned remote slot (never reuse live ID) so fresh INTENT_REQ recovers */
			g->their_intents[n].there = false;
			g->their_intents[n].in_use = false;
			g->their_intents[n].in_use_ms = 0ULL;
			g->intent_req_streak = 0U;
			if (sg != NULL) {
				sg->stale_tx_evictions++;
				if (sg->stale_tx_evictions <= 16U) {
					say("mpss-m1:   GLINK stale remote TX intent evicted (evict=%u)\n",
					    sg->stale_tx_evictions);
				}
			}
			stale_tx++;
		}
	}
	if (partial_active_out != NULL) *partial_active_out = partial_active;
	if (stale_tx_out != NULL) *stale_tx_out = stale_tx;
}

static void
m1_tftp_count_state(const struct hakios_tftp_server *srv, uint32_t *active_out,
    uint32_t *pend_err_out, uint32_t match_node, uint32_t match_port, uint32_t *match_out)
{
	uint32_t act = 0U, perr = 0U, mat = 0U;

	if (srv != NULL) {
		for (unsigned i = 0U; i < HAKIOS_TFTP_MAX_SESSIONS; i++) {
			if (srv->sessions[i].active) {
				act++;
				if (srv->sessions[i].node == match_node &&
				    srv->sessions[i].port == match_port) {
					mat++;
				}
			}
		}
		for (unsigned i = 0U; i < HAKIOS_TFTP_PENDING_ERRS; i++) {
			if (srv->pending_errs[i].used) {
				perr++;
			}
		}
	}
	if (active_out != NULL) *active_out = act;
	if (pend_err_out != NULL) *pend_err_out = perr;
	if (match_out != NULL) *match_out = mat;
}

static uint64_t
m1_tftp_progress_sig(const struct hakios_tftp_server *srv)
{
	if (srv == NULL) {
		return 0ULL;
	}
	return (uint64_t)srv->stats.rrq_done + (uint64_t)srv->stats.wrq_done +
	    (uint64_t)srv->stats.data_tx_blocks + (uint64_t)srv->stats.data_rx_blocks +
	    (uint64_t)srv->stats.err_tx_cnt + (uint64_t)srv->stats.err_rx_cnt;
}

static int
qrtr_send_try(struct mpss_m1_ctx *ctx, uint32_t type, uint32_t src_port,
    uint32_t dst_node, uint32_t dst_port, const void *payload, uint32_t len)
{
	uint32_t padded = (len + 3U) & ~3U;
	struct mpss_qrtr_hdr h;

	if (sizeof(h) + padded > sizeof(ctx->qrtr_tx_buf)) {
		return EMSGSIZE;
	}
	memset(&h, 0, sizeof(h));
	h.version = 1U;
	h.type = type;
	h.src_node = QRTR_NODE_APPS;
	h.src_port = src_port;
	h.size = len;
	h.dst_node = dst_node;
	h.dst_port = dst_port;
	memcpy(ctx->qrtr_tx_buf, &h, sizeof(h));
	if (len > 0U && payload != NULL) {
		memcpy(ctx->qrtr_tx_buf + sizeof(h), payload, len);
	}
	if (padded > len) {
		memset(ctx->qrtr_tx_buf + sizeof(h) + len, 0, padded - len);
	}
	return gl_send_data_try(&ctx->gl, &ctx->gl_starve, ctx->qrtr_tx_buf, (uint32_t)sizeof(h) + padded, now_ms());
}

/* Callbacks bridging M1 pure-logic services to kernel GLINK / WCOMB / TZ */

static int
m1_cb_qmi_tx(void *arg, uint32_t local_port, uint32_t dst_node, uint32_t dst_port,
    const uint8_t *pkt, uint32_t len)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)arg;
	int err = qrtr_send_try(ctx, QRTR_PKT_DATA, local_port, dst_node, dst_port, pkt, len);

	if (err == EAGAIN) {
		/* QMI control replies are small; fall back to bounded blocking send so control RPCs aren't dropped */
		err = qrtr_send(&ctx->gl, QRTR_PKT_DATA, local_port, dst_node, dst_port, pkt, len);
	}
	return err;
}

static int
m1_cb_tftp_tx(void *arg, uint32_t local_port, uint32_t dst_node, uint32_t dst_port,
    const uint8_t *pkt, uint32_t len)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)arg;
	/* Strictly non-blocking: EAGAIN triggers hakios_tftp_poll() queue & retry without stalling GLINK */
	return qrtr_send_try(ctx, QRTR_PKT_DATA, local_port, dst_node, dst_port, pkt, len);
}

static uint64_t
m1_cb_now_ms(__unused void *arg)
{
	return now_ms();
}

static void
m1_cb_log(__unused void *arg, const char *line)
{
	if (line != NULL) {
		say("%s", line);
	}
}

static void
m1_cb_tftp_log(void *arg, const char *line)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)arg;
	if (line == NULL) {
		return;
	}
	if (ctx == NULL || mpss_tftp_log_should_emit(&ctx->tftp_log_flt, line)) {
		say("%s", line);
	}
}

static int
m1_cb_tftp_ro_read(void *arg, const char *rel_path, uint32_t max_bytes,
    uint8_t **buf_out, uint32_t *size_out, uint32_t *alloc_sz_out)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)arg;
	return hakios_tftp_modem_fat_ro_read(&ctx->fat, rel_path, max_bytes, buf_out, size_out, alloc_sz_out);
}

static int
m1_cb_dhms_zero(void *arg, uint64_t pa, uint64_t size)
{
	struct mpss_iomap map = { 0 };
	(void)arg;
	if (!mpss_iomap_open(&map, pa, (vm_size_t)size, VM_WIMG_WCOMB)) {
		return ENOMEM;
	}
	io_zero_wcomb(map.va, (size_t)size);
	dsb_sy();
	mpss_iomap_close(&map);
	return 0;
}

static int32_t
m1_cb_dhms_assign(void *arg, uint64_t pa, uint64_t size, bool exclusive, bool to_mpss)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)arg;
	static const uint32_t vm_hlos[1] = { MPSS_VMID_HLOS };
	static const uint32_t vm_mss[1] = { MPSS_VMID_MSS_MSA };
	static const uint32_t vm_shared[2] = { MPSS_VMID_HLOS, MPSS_VMID_MSS_MSA };
	static const uint32_t perm1[1] = { MPSS_PERM_RW };
	static const uint32_t perm2[2] = { MPSS_PERM_RW, MPSS_PERM_RW };

	if (to_mpss) {
		if (exclusive) {
			return mpss_assign_mem_ex(ctx->stage_base, pa, size,
			    vm_hlos, 1U, vm_mss, perm1, 1U, "dhms->mss");
		}
		return mpss_assign_mem_ex(ctx->stage_base, pa, size,
		    vm_hlos, 1U, vm_shared, perm2, 2U, "dhms->hlos+mss");
	}
	if (exclusive) {
		return mpss_assign_mem_ex(ctx->stage_base, pa, size,
		    vm_mss, 1U, vm_hlos, perm1, 1U, "dhms-excl->hlos");
	}
	return mpss_assign_mem_ex(ctx->stage_base, pa, size,
	    vm_shared, 2U, vm_hlos, perm1, 1U, "dhms-shr->hlos");
}

static void
m1_cb_rmtfs_wr_shared(void *arg, uint64_t off, const uint8_t *src, size_t len)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)arg;
	io_copy_wcomb(ctx->rmtfs_va + (vm_offset_t)off, src, len);
}

static void
m1_cb_rmtfs_zero_shared(void *arg, uint64_t off, size_t len)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)arg;
	io_zero_wcomb(ctx->rmtfs_va + (vm_offset_t)off, len);
}

static void
m1_cb_rmtfs_rd_shared(void *arg, uint8_t *dst, uint64_t off, size_t len)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)arg;
	io_read_wcomb(dst, ctx->rmtfs_va + (vm_offset_t)off, len);
}

static void
m1_cb_rmtfs_barrier(__unused void *arg)
{
	dsb_sy();
}

/* Per-client RPMh proxy vote helpers (drops ONLY HAKIOS_RPMH_CLIENT_MODEM; shared rails untouched) */
static uint32_t
mpss_m1_vote_proxy(void)
{
	uint32_t held = 0U;
	uint32_t acv_on = (1U << 30) | (1U << 29) | (1U << 14) | 1U;
	/* Re-assert ACV on every boot (dgpu bus level 0 can overwrite shared ACV OFF) */
	bool acv_ok = hakios_rpmh_write("ACV", acv_on);
	uint32_t mc_bw = mpss_proxy_bcm_vote_or_fallback(hakios_rpmh_bcm_kbps("MC0", MPSS_PROXY_BOOT_KBPS, 0U));
	uint32_t sh_bw = mpss_proxy_bcm_vote_or_fallback(hakios_rpmh_bcm_kbps("SH0", MPSS_PROXY_BOOT_KBPS, 0U));
	uint32_t ce_bw = mpss_proxy_bcm_vote_or_fallback(hakios_rpmh_bcm_kbps("CE0", MPSS_PROXY_BOOT_KBPS, 0U));

	if (hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_MODEM, "cx.lvl", HAKIOS_RPMPD_LEVEL_TURBO)) {
		held |= MPSS_PROXY_CX;
	}
	if (hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_MODEM, "mss.lvl", HAKIOS_RPMPD_LEVEL_NOM_L1)) {
		held |= MPSS_PROXY_MSS;
	}
	if (hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_MODEM, "MC0", mc_bw, mc_bw, true)) {
		held |= MPSS_PROXY_MC0;
	}
	if (hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_MODEM, "SH0", sh_bw, sh_bw, true)) {
		held |= MPSS_PROXY_SH0;
	}
	if (hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_MODEM, "CE0", ce_bw, ce_bw, false)) {
		held |= MPSS_PROXY_CE0;
	}
	say("mpss-m1:   per-client RPMh proxy voted (MODEM slot): held=0x%x (cx=%u mss=%u MC0=%u(%u) SH0=%u(%u) CE0=%u(%u) ACV=%u)\n",
	    held, (held & MPSS_PROXY_CX) ? 1U : 0U, (held & MPSS_PROXY_MSS) ? 1U : 0U,
	    (held & MPSS_PROXY_MC0) ? 1U : 0U, mc_bw, (held & MPSS_PROXY_SH0) ? 1U : 0U, sh_bw,
	    (held & MPSS_PROXY_CE0) ? 1U : 0U, ce_bw, acv_ok ? 1U : 0U);
	return held;
}

static bool
mpss_m1_drop_proxy_bits(uint32_t *held_mask, uint32_t drop_bits, const char *reason, uint32_t *fail_cnt_out)
{
	if (held_mask == NULL) {
		return true;
	}
	uint32_t prev = *held_mask & MPSS_PROXY_ALL;
	uint32_t req = prev & drop_bits;
	uint32_t ok_bits = 0U, dropped = 0U, failed = 0U;

	if (req == 0U) {
		return (*held_mask & MPSS_PROXY_ALL) == 0U;
	}
	if ((req & MPSS_PROXY_CE0) != 0U &&
	    hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_MODEM, "CE0", 0U, 0U, false)) {
		ok_bits |= MPSS_PROXY_CE0;
	}
	if ((req & MPSS_PROXY_SH0) != 0U &&
	    hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_MODEM, "SH0", 0U, 0U, true)) {
		ok_bits |= MPSS_PROXY_SH0;
	}
	if ((req & MPSS_PROXY_MC0) != 0U &&
	    hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_MODEM, "MC0", 0U, 0U, true)) {
		ok_bits |= MPSS_PROXY_MC0;
	}
	if ((req & MPSS_PROXY_MSS) != 0U &&
	    hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_MODEM, "mss.lvl", HAKIOS_RPMPD_LEVEL_OFF)) {
		ok_bits |= MPSS_PROXY_MSS;
	}
	if ((req & MPSS_PROXY_CX) != 0U &&
	    hakios_rpmh_arc_request(HAKIOS_RPMH_CLIENT_MODEM, "cx.lvl", HAKIOS_RPMPD_LEVEL_OFF)) {
		ok_bits |= MPSS_PROXY_CX;
	}
	mpss_proxy_apply_drop_result(held_mask, req, ok_bits, &dropped, &failed);
	if (failed != 0U && fail_cnt_out != NULL) {
		(*fail_cnt_out)++;
	}
	say("mpss-m1:   per-client RPMh proxy drop (%s, prev=0x%x dropped=0x%x rem=0x%x%s)\n",
	    reason != NULL ? reason : "stop", prev, dropped, *held_mask,
	    failed != 0U ? ", retry-pending" : "; shared Wi-Fi/ADSP/GPU rails preserved");
	return (*held_mask & req) == 0U;
}

static void
mpss_m1_drop_proxy(uint32_t *held_mask, const char *reason)
{
	if (held_mask == NULL || *held_mask == 0U) {
		return;
	}
	(void)mpss_m1_drop_proxy_bits(held_mask, *held_mask, reason, NULL);
}

/* Upstream Linux qcom_q6v5_pas.c (sm8750 decrypt_shutdown=true): bracket PAS_SHUTDOWN with crypto_ddr (CE0) */
static bool
mpss_m1_ce0_bracket(bool enable, uint32_t *held_mask)
{
	if (held_mask == NULL) {
		return false;
	}
	if (enable) {
		if ((*held_mask & MPSS_PROXY_CE0) != 0U) {
			return false;
		}
		uint32_t ce_bw = mpss_proxy_bcm_vote_or_fallback(hakios_rpmh_bcm_kbps("CE0", MPSS_PROXY_BOOT_KBPS, 0U));
		if (hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_MODEM, "CE0", ce_bw, ce_bw, false)) {
			*held_mask |= MPSS_PROXY_CE0;
			return true;
		}
		return false;
	}
	if ((*held_mask & MPSS_PROXY_CE0) != 0U) {
		(void)mpss_m1_drop_proxy_bits(held_mask, MPSS_PROXY_CE0, "post-pas-shutdown", NULL);
	}
	return true;
}

/* Announce all M1 APPS-side QRTR servers: pd-mapper(64), rmtfs(14), dhms(52), ssreq(53), tftp(4096 x 16) */
static void
mpss_m1_announce_servers(struct mpss_m1_ctx *ctx, uint32_t dst_node, bool force)
{
	struct mpss_gl_ctx *g = &ctx->gl;
	struct mpss_qmi_sess *q = &ctx->qmi;
	static const struct {
		uint32_t svc;
		uint32_t inst_word;
		uint32_t port;
	} core_svcs[4] = {
		{ QMI_SVC_PD_MAPPER, QMI_PDMAP_INST_WORD, QRTR_LOCAL_PORT_PDMAP },
		{ QMI_SVC_RMTFS,     QMI_RMTFS_INST_WORD, QRTR_LOCAL_PORT_RMTFS },
		{ QMI_SVC_DHMS,      QMI_DHMS_INST_WORD,  QRTR_LOCAL_PORT_DHMS  },
		{ QMI_SVC_SSREQ,     QMI_SSREQ_INST_WORD, QRTR_LOCAL_PORT_SSREQ },
	};
	uint32_t core_ok = 0U, tftp_ok = 0U, ipa_ok = 0U;

	if (!force && q->servers_announced) {
		return;
	}
	for (unsigned i = 0U; i < 4U; i++) {
		struct mpss_qrtr_ctrl ns = {
			.cmd = QRTR_PKT_NEW_SERVER,
			.w = { core_svcs[i].svc, core_svcs[i].inst_word, QRTR_NODE_APPS, core_svcs[i].port },
		};
		if (qrtr_send(g, QRTR_PKT_NEW_SERVER, QRTR_PORT_CTRL, dst_node, QRTR_PORT_CTRL,
		    &ns, (uint32_t)sizeof(ns)) == 0) {
			core_ok++;
		}
	}
	/* Stock NX789J qrtr_lookup.txt publishes TFTP svc=4096 with raw ctrl.w[1] = 1..16 */
	for (uint32_t idx = 0U; idx < QRTR_LOCAL_PORT_TFTP_COUNT; idx++) {
		struct mpss_qrtr_ctrl ns = {
			.cmd = QRTR_PKT_NEW_SERVER,
			.w = { QMI_SVC_TFTP, idx + 1U, QRTR_NODE_APPS, QRTR_LOCAL_PORT_TFTP_BASE + idx },
		};
		if (qrtr_send(g, QRTR_PKT_NEW_SERVER, QRTR_PORT_CTRL, dst_node, QRTR_PORT_CTRL,
		    &ns, (uint32_t)sizeof(ns)) == 0) {
			tftp_ok++;
		}
	}
	/* When bb_ipa=1, also advertise AP IPA QMI server (svc=49, ver=1, inst=1) @ local port 0x4016 */
	if (ctx->ipa_enabled) {
		struct mpss_qrtr_ctrl ns = {
			.cmd = QRTR_PKT_NEW_SERVER,
			.w = { QMI_SVC_IPA, QMI_IPA_AP_INST_WORD, QRTR_NODE_APPS, QRTR_LOCAL_PORT_IPA },
		};
		if (qrtr_send(g, QRTR_PKT_NEW_SERVER, QRTR_PORT_CTRL, dst_node, QRTR_PORT_CTRL,
		    &ns, (uint32_t)sizeof(ns)) == 0) {
			ipa_ok = 1U;
		}
	}
	if (core_ok == 4U && tftp_ok == QRTR_LOCAL_PORT_TFTP_COUNT && (!ctx->ipa_enabled || ipa_ok == 1U)) {
		q->servers_announced = true;
	}
	say("mpss-m1:   QRTR NEW_SERVER -> node %u: core=%u/4 (pd64/rmtfs14/dhms52/ssreq53), tftp4096=%u/16%s\n",
	    dst_node, core_ok, tftp_ok,
	    ctx->ipa_enabled ? (ipa_ok ? ", ipa49=1/1" : ", ipa49=0/1") : "");
}

static void mpss_m2_nas_send_queries(struct mpss_m1_ctx *ctx);

static int
m1_bb_qrtr_tx(void *opaque, uint32_t local_port, uint32_t dst_node, uint32_t dst_port,
    const void *sdu, uint32_t len)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)opaque;
	if (ctx == NULL || !ctx->gl.open || ctx->gl.broken) {
		return EIO;
	}
	if (ctx->qmi.dms_found && dst_node == ctx->qmi.dms_node && dst_port == ctx->qmi.dms_port) {
		mpss_m2_bb_passive_observe_tx(&ctx->bb_passive, true, (const uint8_t *)sdu, len);
	}
	ctx->bb_tx_activity = true;
	return qrtr_send_try(ctx, QRTR_PKT_DATA, local_port, dst_node, dst_port, sdu, len);
}

/* Thread-safe GNSS QMI_LOC TX queue: ioctl callers enqueue under m1_gps_tx_lock,
 * while mpss_m1_run drains solely on the MPSS thread so GLINK/qrtr_tx_buf stay single-owner. */
static int
m1_gps_tx_cb(void *opaque, uint32_t src_port, uint32_t dst_node, uint32_t dst_port,
    const uint8_t *qmi_pkt, uint32_t len)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)opaque;
	uint32_t next_tail;

	if (ctx == NULL || qmi_pkt == NULL || len == 0U) {
		return EINVAL;
	}
	if (len > MPSS_M1_GPS_TX_MAX) {
		return EMSGSIZE;
	}
	lck_mtx_lock(&m1_gps_tx_lock);
	if (!ctx->gps_bound) {
		lck_mtx_unlock(&m1_gps_tx_lock);
		return EIO;
	}
	next_tail = (ctx->gps_tx_tail + 1U) % MPSS_M1_GPS_TX_CAP;
	if (next_tail == ctx->gps_tx_head) {
		lck_mtx_unlock(&m1_gps_tx_lock);
		return EAGAIN;
	}
	ctx->gps_tx_q[ctx->gps_tx_tail].src_port = src_port;
	ctx->gps_tx_q[ctx->gps_tx_tail].dst_node = dst_node;
	ctx->gps_tx_q[ctx->gps_tx_tail].dst_port = dst_port;
	ctx->gps_tx_q[ctx->gps_tx_tail].len = len;
	memcpy(ctx->gps_tx_q[ctx->gps_tx_tail].data, qmi_pkt, len);
	ctx->gps_tx_tail = next_tail;
	lck_mtx_unlock(&m1_gps_tx_lock);
	mpss_m1_wake();
	return 0;
}

static bool
m1_gps_tx_drain(struct mpss_m1_ctx *ctx)
{
	bool sent_any = false;

	while (ctx != NULL && ctx->gl.open && !ctx->gl.broken) {
		int rc;

		lck_mtx_lock(&m1_gps_tx_lock);
		if (ctx->gps_tx_head == ctx->gps_tx_tail) {
			lck_mtx_unlock(&m1_gps_tx_lock);
			break;
		}
		ctx->gps_tx_scratch = ctx->gps_tx_q[ctx->gps_tx_head];
		lck_mtx_unlock(&m1_gps_tx_lock);

		rc = qrtr_send_try(ctx, QRTR_PKT_DATA,
		    ctx->gps_tx_scratch.src_port,
		    ctx->gps_tx_scratch.dst_node,
		    ctx->gps_tx_scratch.dst_port,
		    ctx->gps_tx_scratch.data,
		    ctx->gps_tx_scratch.len);
		if (rc == EAGAIN) {
			break;
		}
		lck_mtx_lock(&m1_gps_tx_lock);
		if (ctx->gps_tx_head != ctx->gps_tx_tail) {
			ctx->gps_tx_head = (ctx->gps_tx_head + 1U) % MPSS_M1_GPS_TX_CAP;
		}
		lck_mtx_unlock(&m1_gps_tx_lock);
		sent_any = true;
	}
	return sent_any;
}

static void
m1_gps_tx_reset(struct mpss_m1_ctx *ctx)
{
	if (ctx == NULL) {
		return;
	}
	lck_mtx_lock(&m1_gps_tx_lock);
	ctx->gps_bound = false;
	ctx->gps_tx_head = 0U;
	ctx->gps_tx_tail = 0U;
	lck_mtx_unlock(&m1_gps_tx_lock);
}

static int
m1_bb_qrtr_del_client(void *opaque, uint32_t local_port)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)opaque;
	if (ctx == NULL || !ctx->gl.open || ctx->gl.broken) {
		return EIO;
	}
	ctx->bb_tx_activity = true;
	struct mpss_qrtr_ctrl dc = {
		.cmd = QRTR_PKT_DEL_CLIENT,
		.w = { QRTR_NODE_APPS, local_port, 0U, 0U },
	};
	return qrtr_send_try(ctx, QRTR_PKT_DEL_CLIENT, QRTR_PORT_CTRL, 0U, QRTR_PORT_CTRL,
	    &dc, (uint32_t)sizeof(dc));
}

/*
 * Static BSS atomic (never heap ctx) so cross-thread UIM 0x006e callback from
 * AppleBasebandPCIUserClient::handleWrite is 100% immune to UAF during teardown.
 */
static volatile uint32_t mpss_bb_uim_prov_req = 0U;

static void
m1_bb_uim_prov_cb(__unused void *opaque, __unused uint8_t slot, __unused uint8_t session_type)
{
	__atomic_store_n(&mpss_bb_uim_prov_req, 1U, __ATOMIC_RELEASE);
	mpss_m1_wake();
}

/* ---- M4 IPA v5.5 platform ops & WDS/WDA <-> pdp_ip0..3 lockless bridge (bb_ipa=1 only) ---- */

typedef void (*hakios_bb_qmap_cb_fn)(void *ctx, uint32_t ul_proto, uint32_t dl_proto);
extern void hakios_bb_qmux_set_default_qmap_cb(hakios_bb_qmap_cb_fn cb, void *ctx);

static volatile uint32_t mpss_ipa_pdp_want_v4 = 0U;
static volatile uint32_t mpss_ipa_pdp_want_v6 = 0U;
static volatile uint32_t mpss_ipa_pdp_want_mtu[HAKIOS_IPA_PDP_MAX];
static volatile uint32_t mpss_ipa_want_qmap_ver = 0U;

static void
m1_ipa_qmap_cb(__unused void *opaque, uint32_t ul_proto, uint32_t dl_proto)
{
	uint32_t qv = 0U;

	if (mpss_m4_wda_agg_to_qmap(ul_proto, dl_proto, &qv)) {
		__atomic_store_n(&mpss_ipa_want_qmap_ver, qv, __ATOMIC_RELEASE);
		mpss_m1_wake();
	}
}

extern void hakios_ipa_clear_irq_coalesce(void);

static void
m1_ipa_ipv6_dad_cb(__unused void *opaque, uint8_t mux_id, const uint8_t target_ipv6[16])
{
	hakios_bb_bridge_notify_ipv6_dad(mux_id, target_ipv6);
}

static void
m1_ipa_pdp_cb(__unused void *opaque, uint8_t mux_id, uint8_t ip_ver, bool up, uint32_t mtu)
{
	if (mux_id < HAKIOS_IPA_MUX_MIN || mux_id > HAKIOS_IPA_MUX_MAX) {
		return;
	}
	uint32_t idx = (uint32_t)(mux_id - 1U);
	uint32_t bit = 1U << idx;
	if (ip_ver == 4U) {
		if (up) {
			__atomic_or_fetch(&mpss_ipa_pdp_want_v4, bit, __ATOMIC_RELEASE);
		} else {
			__atomic_and_fetch(&mpss_ipa_pdp_want_v4, ~bit, __ATOMIC_RELEASE);
		}
	} else if (ip_ver == 6U) {
		if (up) {
			__atomic_or_fetch(&mpss_ipa_pdp_want_v6, bit, __ATOMIC_RELEASE);
		} else {
			__atomic_and_fetch(&mpss_ipa_pdp_want_v6, ~bit, __ATOMIC_RELEASE);
		}
	}
	if (up && mtu >= HAKIOS_IPA_MIN_MTU && mtu <= HAKIOS_IPA_MAX_MTU) {
		__atomic_store_n(&mpss_ipa_pdp_want_mtu[idx], mtu, __ATOMIC_RELEASE);
	} else if (!up) {
		uint32_t v4 = __atomic_load_n(&mpss_ipa_pdp_want_v4, __ATOMIC_ACQUIRE);
		uint32_t v6 = __atomic_load_n(&mpss_ipa_pdp_want_v6, __ATOMIC_ACQUIRE);
		if (((v4 | v6) & bit) == 0U) {
			__atomic_store_n(&mpss_ipa_pdp_want_mtu[idx], 0U, __ATOMIC_RELEASE);
		}
	}
	mpss_m1_wake();
}

static void
m1_ipa_sync_pdp_state(struct mpss_m1_ctx *ctx)
{
	uint32_t want_qmap = __atomic_exchange_n(&mpss_ipa_want_qmap_ver, 0U, __ATOMIC_ACQ_REL);
	if (want_qmap == 1U || want_qmap == 4U || want_qmap == 5U) {
		int qrc = hakios_ipa_set_qmap_mode((enum hakios_qmap_mode)want_qmap, false, false);
		if (qrc == 0) {
			ctx->last_wda_qmap_ver = want_qmap;
		} else {
			say("mpss-ipa:  WDA QMAP sync -> v%u (rc=%d)\n", want_qmap, qrc);
		}
	}
	uint32_t blocked = 0U;
	if (ctx->bb_bridge_active) {
		for (uint32_t i = 0U; i < HAKIOS_IPA_PDP_MAX; i++) {
			if (hakios_bb_bridge_pdp_is_blocked(i) && !(i == 0U && ctx->smoke_pdp_owned)) {
				blocked |= (1U << i);
			}
		}
	}
	uint32_t want_v4 = __atomic_load_n(&mpss_ipa_pdp_want_v4, __ATOMIC_ACQUIRE);
	uint32_t want_v6 = __atomic_load_n(&mpss_ipa_pdp_want_v6, __ATOMIC_ACQUIRE);

	for (uint32_t i = 0U; i < HAKIOS_IPA_PDP_MAX; i++) {
		uint8_t mux_id = (uint8_t)(i + 1U);
		uint32_t bit = 1U << i;
		uint32_t want_mtu = __atomic_load_n(&mpss_ipa_pdp_want_mtu[i], __ATOMIC_ACQUIRE);
		bool eff_v4 = mpss_m4_ipa_pdp_effective_up(want_v4, blocked, i);
		bool eff_v6 = mpss_m4_ipa_pdp_effective_up(want_v6, blocked, i);
		bool cur_v4 = (ctx->ipa_applied_v4 & bit) != 0U;
		bool cur_v6 = (ctx->ipa_applied_v6 & bit) != 0U;
		bool mtu_chg = (want_mtu >= HAKIOS_IPA_MIN_MTU && want_mtu <= HAKIOS_IPA_MAX_MTU &&
		    want_mtu != ctx->ipa_applied_mtu[i]);

		if (eff_v4 != cur_v4 || (eff_v4 && mtu_chg)) {
			uint32_t apply_mtu = eff_v4 ? want_mtu : 0U;
			if (hakios_ipa_set_pdp_family_state(mux_id, 4U, eff_v4, apply_mtu) == 0) {
				if (eff_v4) {
					ctx->ipa_applied_v4 |= bit;
					if (apply_mtu != 0U) {
						ctx->ipa_applied_mtu[i] = apply_mtu;
					}
				} else {
					ctx->ipa_applied_v4 &= ~bit;
					if (!eff_v6) {
						ctx->ipa_applied_mtu[i] = 0U;
					}
				}
				say("mpss-ipa:  pdp_ip%u (mux=%u) IPv4 -> %s (mtu=%u blk=%u)\n",
				    i, mux_id, eff_v4 ? "UP" : "DOWN", apply_mtu, (blocked & bit) ? 1U : 0U);
			}
		}
		if (eff_v6 != cur_v6 || (eff_v6 && mtu_chg && ctx->ipa_applied_mtu[i] != want_mtu)) {
			uint32_t apply_mtu = eff_v6 ? want_mtu : 0U;
			if (hakios_ipa_set_pdp_family_state(mux_id, 6U, eff_v6, apply_mtu) == 0) {
				if (eff_v6) {
					ctx->ipa_applied_v6 |= bit;
					if (apply_mtu != 0U) {
						ctx->ipa_applied_mtu[i] = apply_mtu;
					}
				} else {
					ctx->ipa_applied_v6 &= ~bit;
					if (!eff_v4) {
						ctx->ipa_applied_mtu[i] = 0U;
					}
				}
				say("mpss-ipa:  pdp_ip%u (mux=%u) IPv6 -> %s (mtu=%u blk=%u)\n",
				    i, mux_id, eff_v6 ? "UP" : "DOWN", apply_mtu, (blocked & bit) ? 1U : 0U);
			}
		}
	}
}

static void
m1_ipa_clear_pdp_state(struct mpss_m1_ctx *ctx)
{
	__atomic_store_n(&mpss_ipa_pdp_want_v4, 0U, __ATOMIC_RELEASE);
	__atomic_store_n(&mpss_ipa_pdp_want_v6, 0U, __ATOMIC_RELEASE);
	for (uint32_t i = 0U; i < HAKIOS_IPA_PDP_MAX; i++) {
		__atomic_store_n(&mpss_ipa_pdp_want_mtu[i], 0U, __ATOMIC_RELEASE);
		uint32_t bit = 1U << i;
		if ((ctx->ipa_applied_v4 & bit) != 0U) {
			(void)hakios_ipa_set_pdp_family_state((uint8_t)(i + 1U), 4U, false, 0U);
			ctx->ipa_applied_v4 &= ~bit;
		}
		if ((ctx->ipa_applied_v6 & bit) != 0U) {
			(void)hakios_ipa_set_pdp_family_state((uint8_t)(i + 1U), 6U, false, 0U);
			ctx->ipa_applied_v6 &= ~bit;
		}
		ctx->ipa_applied_mtu[i] = 0U;
	}
}

static void
m1_ipa_rpmh_set_dark_idle(struct mpss_m1_ctx *ctx, bool dark_idle)
{
	if (ctx == NULL || !ctx->ipa_hw_started) {
		return;
	}
	if (dark_idle == ctx->ipa_pm.dark_idle) {
		return;
	}
	/*
	 * Thread-context ONLY (never under IPA locks or hard-IRQ):
	 *   - Dark idle drops ONLY SN0/SH0/MC0 on HAKIOS_RPMH_CLIENT_IPA (matching stock DTS qcom,svs2).
	 *   - IP0 (SVS2 120 MHz) and CN0 (enable_mask=1) remain permanently active while IPA HW is up
	 *     so MMIO/GSI IRQ/MPSS clock-query paths never fault or stall.
	 */
	if (dark_idle) {
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "MC0", 0U, 0U, false);
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "SH0", 0U, 0U, false);
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "SN0", 0U, 0U, false);
		ctx->ipa_pm.dark_idle = true;
		ctx->ipa_pm.enter_cnt++;
		if (ctx->ipa_pm.enter_cnt <= 4U) {
			say("mpss-ipa:  RPMh PM -> dark_idle #%u (SN0/SH0/MC0=0/0, keep IP0=0/%u CN0=0/%u)\n",
			    ctx->ipa_pm.enter_cnt, ctx->ipa_bcm_ip0, ctx->ipa_bcm_cn0);
		}
	} else {
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "SN0",
		    ctx->ipa_bcm_sn_x, ctx->ipa_bcm_sn_y, false);
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "SH0",
		    ctx->ipa_bcm_sh_x, ctx->ipa_bcm_sh_y, false);
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "MC0",
		    ctx->ipa_bcm_mc_x, ctx->ipa_bcm_mc_y, false);
		ctx->ipa_pm.dark_idle = false;
		ctx->ipa_pm.exit_cnt++;
		if (ctx->ipa_pm.exit_cnt <= 4U) {
			say("mpss-ipa:  RPMh PM -> active #%u (SN0=%u/%u SH0=%u/%u MC0=%u/%u)\n",
			    ctx->ipa_pm.exit_cnt,
			    ctx->ipa_bcm_sn_x, ctx->ipa_bcm_sn_y,
			    ctx->ipa_bcm_sh_x, ctx->ipa_bcm_sh_y,
			    ctx->ipa_bcm_mc_x, ctx->ipa_bcm_mc_y);
		}
	}
}

static int
m1_ipa_rpmh_vote(void *opaque, bool enable)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)opaque;

	if (!enable) {
		/* Drop ONLY HAKIOS_RPMH_CLIENT_IPA (5u); Wi-Fi/ADSP/GPU/Modem slots untouched */
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "MC0", 0U, 0U, false);
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "SH0", 0U, 0U, false);
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "SN0", 0U, 0U, false);
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "CN0", 0U, 0U, false);
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "IP0", 0U, 0U, false);
		if (ctx != NULL) {
			ctx->ipa_pm.dark_idle = false;
		}
		say("mpss-ipa:  RPMh BCM dropped (IPA client slot %u; other clients preserved)\n",
		    HAKIOS_RPMH_CLIENT_IPA);
		return 0;
	}

	/*
	 * Upstream Linux drivers/clk/qcom/clk-rpmh.c (IP0) & drivers/interconnect/qcom/sm8750.c (CN0):
	 *   - IP0 cmd_db aux.unit is in kHz -> unit_hz = aux.unit * 1000, vote_x = 0, vote_y = rate_hz / unit_hz.
	 *     Passing mpss_ipa_clk_bcm_kbps_arg(120 MHz) = 120 yields 120 (SVS2) instead of 16383 (MAX TURBO).
	 *   - CN0 is an enable_mask=BIT(0) BCM -> vote_x = 0, vote_y = 1 (matches redwood_ufshc.c).
	 */
	uint32_t ip0 = hakios_rpmh_bcm_kbps("IP0", mpss_ipa_clk_bcm_kbps_arg(HAKIOS_IPA_CORE_CLK_HZ), 0U);
	uint32_t cn0 = MPSS_IPA_CN0_ENABLE_VOTE;
	uint32_t sn_x = hakios_rpmh_bcm_kbps("SN0", HAKIOS_IPA_BW_MEM_AVG_KBPS, 0U);
	uint32_t sn_y = hakios_rpmh_bcm_kbps("SN0", HAKIOS_IPA_BW_MEM_PEAK_KBPS, 0U);
	uint32_t sh_x = hakios_rpmh_bcm_kbps("SH0", HAKIOS_IPA_BW_MEM_AVG_KBPS, 0U);
	uint32_t sh_y = hakios_rpmh_bcm_kbps("SH0", HAKIOS_IPA_BW_MEM_PEAK_KBPS, 0U);
	uint32_t mc_x = hakios_rpmh_bcm_kbps("MC0", HAKIOS_IPA_BW_MEM_AVG_KBPS, 0U);
	uint32_t mc_y = hakios_rpmh_bcm_kbps("MC0", HAKIOS_IPA_BW_MEM_PEAK_KBPS, 0U);
	if (ip0 == 0U) ip0 = mpss_ipa_clk_bcm_vote(HAKIOS_IPA_CORE_CLK_HZ, 1000U);
	if (sn_x == 0U) sn_x = 0x200U;
	if (sn_y == 0U) sn_y = 0x400U;
	if (sh_x == 0U) sh_x = 0x200U;
	if (sh_y == 0U) sh_y = 0x400U;
	if (mc_x == 0U) mc_x = 0x200U;
	if (mc_y == 0U) mc_y = 0x400U;

	bool ok_ip0 = hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "IP0", 0U, ip0, false);
	bool ok_cn0 = hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "CN0", 0U, cn0, false);
	bool ok_sn0 = hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "SN0", sn_x, sn_y, false);
	bool ok_sh0 = hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "SH0", sh_x, sh_y, false);
	bool ok_mc0 = hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "MC0", mc_x, mc_y, false);
	if (!ok_ip0 || !ok_cn0 || !ok_sn0 || !ok_sh0 || !ok_mc0) {
		say("mpss-ipa:  RPMh BCM voted (slot=%u): IP0=%u(0/%u) CN0=%u(0/%u) SN0=%u(%u/%u) SH0=%u(%u/%u) MC0=%u(%u/%u)\n",
		    HAKIOS_RPMH_CLIENT_IPA,
		    ok_ip0 ? 1U : 0U, ip0, ok_cn0 ? 1U : 0U, cn0,
		    ok_sn0 ? 1U : 0U, sn_x, sn_y, ok_sh0 ? 1U : 0U, sh_x, sh_y,
		    ok_mc0 ? 1U : 0U, mc_x, mc_y);
	}
	if (!ok_ip0 || !ok_cn0) {
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "MC0", 0U, 0U, false);
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "SH0", 0U, 0U, false);
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "SN0", 0U, 0U, false);
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "CN0", 0U, 0U, false);
		(void)hakios_rpmh_bcm_request(HAKIOS_RPMH_CLIENT_IPA, "IP0", 0U, 0U, false);
		return EIO;
	}
	if (ctx != NULL) {
		ctx->ipa_bcm_ip0 = ip0;
		ctx->ipa_bcm_cn0 = cn0;
		ctx->ipa_bcm_sn_x = sn_x;
		ctx->ipa_bcm_sn_y = sn_y;
		ctx->ipa_bcm_sh_x = sh_x;
		ctx->ipa_bcm_sh_y = sh_y;
		ctx->ipa_bcm_mc_x = mc_x;
		ctx->ipa_bcm_mc_y = mc_y;
		mpss_ipa_pm_reset(&ctx->ipa_pm, now_ms());
	}
	return 0;
}

static int
m1_ipa_pas_load(void *opaque, uint64_t region_pa, uint32_t max_size, uint32_t *loaded_size)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)opaque;
	if (ctx == NULL || loaded_size == NULL || !mpss_m4_ipa_pas_region_valid(region_pa, max_size)) {
		return EINVAL;
	}
	*loaded_size = 0U;
	uint8_t *bounce = kalloc_data(MPSS_L1_STREAM_CHUNK, Z_WAITOK);
	if (bounce == NULL) {
		return ENOMEM;
	}
	int32_t init_rc = -1, setup_rc = -1, auth_rc = -1;
	uint64_t setup_sz = 0ULL;
	bool ok = mpss_pas_load_stream_ex("ipa_fws", MPSS_PAS_IPA, MPSS_PAS_ACTIVE_IPA,
	    region_pa, (uint64_t)max_size, ctx->stage_base + MPSS_STAGE_IPA_MDT_OFF,
	    bounce, true, &init_rc, &setup_rc, &auth_rc, &setup_sz);
	kfree_data(bounce, MPSS_L1_STREAM_CHUNK);
	if (!ok || setup_sz == 0ULL || setup_sz > (uint64_t)max_size) {
		if ((__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & MPSS_PAS_ACTIVE_IPA) != 0U) {
			(void)mpss_pas_shutdown_one("ipa_fws", MPSS_PAS_IPA, MPSS_PAS_ACTIVE_IPA, false, NULL);
		}
		return EIO;
	}
	*loaded_size = (uint32_t)setup_sz;
	return 0;
}

static int
m1_ipa_pas_shutdown(__unused void *opaque)
{
	int32_t rc = mpss_pas_shutdown_one("ipa_fws", MPSS_PAS_IPA, MPSS_PAS_ACTIVE_IPA, false, NULL);
	return (rc == 0) ? 0 : EIO;
}

static void
m1_ipa_smp2p_set_clk(void *opaque, bool valid, bool enabled)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)opaque;
	if (ctx == NULL || ctx->smem_va == 0 || ctx->ipcc_va == 0 || ctx->smp2p_out_off == 0U) {
		return;
	}
	uint32_t val = (valid ? (1U << 0) : 0U) | (enabled ? (1U << 1) : 0U);
	smem_wr32((volatile uint8_t *)ctx->smem_va, ctx->smem_sz,
	    ctx->smp2p_out_off + SMP2P_OFF_VALUE(1), val);
	dsb_sy();
	wr32(ctx->ipcc_va + IPCC_REG_SEND, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_SMP2P);
}

static int
m1_ipa_qmi_send(void *opaque, uint32_t dst_node, uint32_t dst_port,
    uint8_t ctrl_flag, uint16_t txn_id, uint16_t msg_id,
    const uint8_t *tlv_payload, size_t tlv_len)
{
	struct mpss_m1_ctx *ctx = (struct mpss_m1_ctx *)opaque;
	uint8_t pkt[512];

	if (ctx == NULL || !ctx->gl.open || ctx->gl.broken) {
		return EIO;
	}
	if (tlv_len > sizeof(pkt) - 7U || (tlv_len > 0U && tlv_payload == NULL)) {
		return EMSGSIZE;
	}
	if (tlv_len > 0U) {
		memcpy(pkt + 7U, tlv_payload, tlv_len);
	}
	return m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_IPA, dst_node, dst_port,
	    ctrl_flag, txn_id, msg_id, pkt, (uint32_t)(7U + tlv_len));
}

static void
m1_ipa_log(__unused void *opaque, const char *msg)
{
	if (msg != NULL) {
		say("mpss-ipa:  %s\n", msg);
	}
}

static void
mpss_m1_ipa_check_smp2p_in(struct mpss_m1_ctx *ctx, const struct mpss_smp2p_item *in_w)
{
	if (!ctx->ipa_hw_started) {
		return;
	}
	int ie = smp2p_find_entry(in_w, "ipa");
	if (ie < 0) {
		return;
	}
	uint32_t cur = in_w->entry[ie].value;
	if (ctx->ipa_smp2p_in_seen && cur == ctx->ipa_smp2p_in_val) {
		return;
	}
	bool fire_clk = false, clk_asserted = false, fire_ready = false;
	mpss_m4_ipa_smp2p_eval(ctx->ipa_smp2p_in_seen, ctx->ipa_smp2p_in_val, cur,
	    ctx->ipa_smp2p_ready_fired, &fire_clk, &clk_asserted, &fire_ready);
	ctx->ipa_smp2p_in_seen = true;
	ctx->ipa_smp2p_in_val = cur;
	if (cur != 0U || fire_clk || fire_ready) {
		say("mpss-ipa:  SMP2P ipa in=0x%x (clk_qry=%u ready=%u)\n",
		    cur, clk_asserted ? 1U : 0U, (cur & (1U << 1)) ? 1U : 0U);
	}
	if (fire_clk) {
		hakios_ipa_on_smp2p_clock_query(clk_asserted);
	}
	if (fire_ready) {
		ctx->ipa_smp2p_ready_fired = true;
		hakios_ipa_on_smp2p_ready();
	}
}

static void
mpss_m2_dms_maybe_online(struct mpss_m1_ctx *ctx)
{
	struct mpss_qmi_sess *q = &ctx->qmi;
	struct mpss_m2_state *m2 = &ctx->m2;
	enum mpss_m2_dms_online_decision dec;
	uint8_t pkt[16];
	uint32_t plen = 0U;

	if (!q->dms_found) {
		return;
	}
	dec = mpss_m2_dms_online_eval(ctx->probe_mode, ctx->bb_bridge_active,
	    m2->dms_online_enabled, ctx->efs_ready && hakios_bb_efs_ready(),
	    m2->dms_online_attempted, q->dms_op_mode);
	if (dec != m2->dms_online_dec) {
		m2->dms_online_dec = dec;
		if (m2->dms_online_enabled && dec != M2_DMS_ON_ALLOW) {
			say("mpss-m2:   DMS online gate=%s (op_mode=%d efs=%u)\n",
			    mpss_m2_dms_online_dec_name(dec), q->dms_op_mode,
			    (ctx->efs_ready && hakios_bb_efs_ready()) ? 1U : 0U);
		}
	}
	if (dec != M2_DMS_ON_ALLOW) {
		return;
	}
	if (!mpss_m2_dms_encode_set_op_mode(QMI_DMS_OP_ONLINE, pkt, (uint32_t)sizeof(pkt), &plen)) {
		return;
	}
	/* One-shot (persisted across SSR): NEVER retry on failure! */
	m2->dms_online_attempted = true;
	ctx->m2_dms_online_attempted_ever = true;
	ctx->m2_dms_online_sent_this_boot = true;
	int err = m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_DMS, q->dms_node, q->dms_port,
	    QMI_FLAG_REQ, 0x2200U, QMI_DMS_SET_OP_MODE, pkt, plen);
	if (err != 0) {
		m2->dms_online_rc = -err;
	}
	say("mpss-m2:   DMS SET_OPERATING_MODE(ONLINE) sent (prev_op=%d, efs_ram=1, one-shot) tx_rc=%d\n",
	    q->dms_op_mode, err);
}

static void
mpss_m1_handle_dms_resp(struct mpss_m1_ctx *ctx, uint16_t txn, uint16_t msg_id,
    const uint8_t *tlvs, uint32_t tlv_len, uint64_t t_boot)
{
	struct mpss_qmi_sess *q = &ctx->qmi;

	if (msg_id == QMI_DMS_SET_OP_MODE) {
		uint16_t res = 0U, err = 0U;
		(void)m2_validate_tlv_stream(tlvs, tlv_len, true, &res, &err);
		if (txn == 0x2200U) {
			ctx->m2.dms_online_resp_rx = true;
			ctx->m2.dms_online_rc = (res == 0U) ? 0 : (int32_t)(err != 0U ? err : res);
			say("mpss-m2:   DMS SET_OPERATING_MODE(ONLINE) resp: res=%u err=%u%s\n",
			    res, err, res != 0U ? " (failed, NOT retrying)" : " (OK -> refreshing DMS/UIM/NAS)");
			qmi_send_empty_req(&ctx->gl, QRTR_LOCAL_PORT_DMS, q->dms_node, q->dms_port,
			    0x2202U, QMI_DMS_GET_OP_MODE);
			if (q->uim_found) {
				qmi_send_empty_req(&ctx->gl, QRTR_LOCAL_PORT_UIM, q->uim_node, q->uim_port,
				    0x2203U, QMI_UIM_GET_CARD_STATUS);
			}
			if (ctx->m2_enabled && ctx->m2.nas.found) {
				mpss_m2_nas_send_queries(ctx);
			}
		} else if (txn == 0x2201U) {
			ctx->m2_dms_lpm_resp_rx = true;
			say("mpss-m2:   DMS SET_OPERATING_MODE(LPM pre-shutdown) resp: res=%u err=%u\n",
			    res, err);
		} else if (txn == 0x2204U) {
			ctx->bb_ssr_online_done = true;
			say("mpss-m1:   SSR DMS ONLINE restore resp: res=%u err=%u\n", res, err);
			qmi_send_empty_req(&ctx->gl, QRTR_LOCAL_PORT_DMS, q->dms_node, q->dms_port,
			    0x2205U, QMI_DMS_GET_OP_MODE);
		}
		return;
	}
	if (msg_id == QMI_DMS_GET_OP_MODE) {
		struct mpss_m1_dms_op_info info;
		if (!mpss_m1_dms_parse_op_mode(tlvs, tlv_len, &info)) {
			say("mpss-m1:   QMI DMS OP_MODE error: res=%u err=%u\n", info.qmi_res, info.qmi_err);
			return;
		}
		int32_t prev = q->dms_op_mode;
		q->dms_op_mode = info.op_mode;
		q->dms_ok_mask |= (1U << 3);
		redwood_gps_on_dms_op_mode(q->dms_op_mode);
		ctx->dms_polls++;
		if (info.has_offline_reason) {
			ctx->dms_offline_reason = info.offline_reason;
		}
		if (info.has_hw_restricted) {
			ctx->dms_hw_restricted = info.hw_restricted;
		}
		if (prev != info.op_mode) {
			ctx->dms_transitions++;
			say("mpss-m1:   DMS op_mode transition %d(%s) -> %d(%s) (+%llu ms, off_rsn=0x%x, hw_res=%u)\n",
			    prev, mpss_m1_dms_op_name(prev),
			    info.op_mode, mpss_m1_dms_op_name(info.op_mode),
			    (unsigned long long)(now_ms() - t_boot),
			    ctx->dms_offline_reason, ctx->dms_hw_restricted);
		}
		mpss_m2_dms_maybe_online(ctx);
		return;
	}
	/* Reuse existing strictly read-only MFR/MODEL/REV parser (0x21/22/23) */
	qmi_handle_dms_resp(q, msg_id, tlvs, tlv_len);
}

static void
mpss_m2_uim_maybe_provision(struct mpss_m1_ctx *ctx)
{
	struct mpss_m2_uim_state *u = &ctx->m2.uim;
	struct mpss_qmi_sess *q = &ctx->qmi;
	uint8_t pkt[64];
	uint32_t plen = 0U;

	if ((!ctx->m2_enabled && !ctx->bb_bridge_active) || !q->uim_found) {
		return;
	}
	if (u->prov_in_flight_slot < MPSS_M2_UIM_MAX_SLOTS) {
		return;
	}
	for (uint8_t s = 0U; s < MPSS_M2_UIM_MAX_SLOTS; s++) {
		enum mpss_m2_prov_decision dec = mpss_m2_uim_eval_prov_slot(u, s);
		if (s == 0U || dec == M2_PROV_ALLOW ||
		    dec == M2_PROV_DENY_PIN_REQUIRED || dec == M2_PROV_DENY_PIN_BLOCKED) {
			if (dec != u->last_prov_decision) {
				u->last_prov_decision = dec;
				if (dec == M2_PROV_DENY_PIN_REQUIRED || dec == M2_PROV_DENY_PIN_BLOCKED) {
					say("mpss-m2:   UIM slot=%u provisioning STOPPED (%s; NEVER sending PIN)\n",
					    (unsigned)(s + 1U), mpss_m2_prov_decision_name(dec));
				} else if (u->prov_enabled && dec != M2_PROV_ALLOW && s == 0U) {
					say("mpss-m2:   UIM provisioning gate=%s\n",
					    mpss_m2_prov_decision_name(dec));
				}
			}
		}
		if (dec != M2_PROV_ALLOW) {
			continue;
		}
		const struct mpss_m2_uim_app_info *usim = (s == 0U) ?
		    &u->card.slot0_first_usim : &u->card.slot1_first_usim;
		uint8_t sess_type = (s == 0U) ? QMI_UIM_SESS_TYPE_GW_PRI : QMI_UIM_SESS_TYPE_GW_SEC;
		uint8_t slot_1based = (uint8_t)(s + 1U);
		if (!mpss_m2_uim_encode_change_prov_sess(sess_type, slot_1based,
		    usim->aid, usim->aid_len, pkt, (uint32_t)sizeof(pkt), &plen)) {
			u->last_prov_decision = M2_PROV_DENY_BAD_AID;
			continue;
		}
		/* One-shot per insertion cycle: mark attempted BEFORE sending so failure never loops */
		u->slot_prov_attempted[s] = true;
		u->slot_prov_in_flight[s] = true;
		u->prov_in_flight_slot = s;
		if (s == 0U) {
			u->prov_attempted = true;
			ctx->m2_prov_attempted_ever = true;
		}
		u->prov_txn_seq++;
		u->prov_txn = (uint16_t)(0x2180U | (u->prov_txn_seq & 0x007FU));
		int err = m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_UIM, q->uim_node, q->uim_port,
		    QMI_FLAG_REQ, u->prov_txn, QMI_UIM_CHANGE_PROV_SESS, pkt, plen);
		say("mpss-m2:   UIM CHANGE_PROVISIONING_SESSION (sess=0x%02x -> slot=%u app=%u, aid_len=%u) sent rc=%d (rearm=%u)\n",
		    (unsigned)sess_type, (unsigned)slot_1based, usim->app_idx, usim->aid_len,
		    err, u->hotswap_rearm_cnt);
		if (err != 0) {
			u->slot_prov_in_flight[s] = false;
			u->prov_in_flight_slot = 0xFFU;
			u->prov_err_cnt++;
			continue;
		}
		return;
	}
}

static void
mpss_m2_uim_handle_rx(struct mpss_m1_ctx *ctx, uint32_t src_node, uint32_t src_port,
    uint8_t flags, uint16_t txn, uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len)
{
	struct mpss_qmi_sess *q = &ctx->qmi;
	struct mpss_m2_uim_state *u = &ctx->m2.uim;

	if (!q->uim_found || src_node != q->uim_node || src_port != q->uim_port) {
		return;
	}
	if (msg_id == QMI_UIM_EVENT_REG && flags == QMI_FLAG_RESP) {
		uint16_t res = 0U, err = 0U;
		bool ok = m2_validate_tlv_stream(tlvs, tlv_len, true, &res, &err);
		u->event_reg_ok = ok;
		say("mpss-m2:   UIM EVENT_REG (mask=0x%x): %s (res=%u err=%u)\n",
		    QMI_UIM_EVENT_MASK_M2, ok ? "OK" : "ERR", res, err);
		return;
	}
	if (msg_id == QMI_UIM_CHANGE_PROV_SESS && flags == QMI_FLAG_RESP) {
		uint16_t res = 0U, err = 0U;
		if (u->prov_txn == 0U || txn != u->prov_txn) {
			return;
		}
		(void)m2_validate_tlv_stream(tlvs, tlv_len, true, &res, &err);
		uint8_t done_slot = u->prov_in_flight_slot;
		if (done_slot < MPSS_M2_UIM_MAX_SLOTS) {
			u->slot_prov_in_flight[done_slot] = false;
		}
		u->prov_in_flight_slot = 0xFFU;
		u->prov_resp_rx = true;
		u->prov_res = (int32_t)res;
		u->prov_err = (int32_t)err;
		if (res == 0U || err == 0x001AU) {
			u->prov_ok_cnt++;
		} else {
			u->prov_err_cnt++;
		}
		say("mpss-m2:   UIM CHANGE_PROVISIONING_SESSION slot=%u resp: res=%u err=%u%s\n",
		    (done_slot < MPSS_M2_UIM_MAX_SLOTS) ? (unsigned)(done_slot + 1U) : 0U,
		    res, err,
		    (res == 0U || err == 0x001AU) ? " (OK -> refreshing card status)" : " (failed, NOT retrying)");
		if (res == 0U || err == 0x001AU) {
			qmi_send_empty_req(&ctx->gl, QRTR_LOCAL_PORT_UIM, q->uim_node, q->uim_port,
			    0x2101U, QMI_UIM_GET_CARD_STATUS);
		} else {
			mpss_m2_uim_maybe_provision(ctx);
		}
		return;
	}
	if (msg_id == QMI_UIM_GET_CARD_STATUS || msg_id == QMI_UIM_STATUS_CHANGE_IND) {
		bool is_ind = (msg_id == QMI_UIM_STATUS_CHANGE_IND);
		if (flags != (is_ind ? QMI_FLAG_IND : QMI_FLAG_RESP)) {
			return;
		}
		if (!is_ind) {
			qmi_handle_uim_resp(q, msg_id, tlvs, tlv_len);
		}
		struct mpss_m2_uim_card_status parsed;
		if (!mpss_m2_uim_parse_card_status(tlvs, tlv_len, is_ind, &parsed)) {
			say("mpss-m2:   UIM %s (0x%04x) malformed/error (len=%u)\n",
			    is_ind ? "STATUS_CHANGE_IND" : "GET_CARD_STATUS", msg_id, tlv_len);
			return;
		}
		mpss_m2_uim_note_card_status(u, &parsed);
		u->status_rx_cnt++;
		if (is_ind) {
			u->ind_rx_cnt++;
		}
		const struct mpss_m2_uim_app_info *ra = parsed.gw_pri_app.present ?
		    &parsed.gw_pri_app : &parsed.slot0_first_usim;
		const struct mpss_m2_uim_app_info *ra2 = parsed.gw_sec_app.present ?
		    &parsed.gw_sec_app : &parsed.slot1_first_usim;
		say("mpss-m2:   UIM %s fmt=%s cards=%u s0(card=%u err=%u val=%d busy=%d apps=%u) s1(card=%u err=%u st=%u) gw=0x%04x/0x%04x app(usim=%u st=%u pin=%s) rearm=%u\n",
		    is_ind ? "IND" : "CARD", parsed.is_extended ? "ext" : "leg",
		    parsed.num_cards, parsed.slot0_card_state, parsed.slot0_err_code,
		    (int)parsed.slot0_validity, (int)parsed.slot0_busy, parsed.slot0_num_apps,
		    parsed.slot1_card_state, parsed.slot1_err_code,
		    ra2->present ? ra2->app_state : 0U,
		    parsed.idx_gw_pri, parsed.idx_gw_sec,
		    parsed.slot0_first_usim.present ? 1U : 0U,
		    ra->present ? ra->app_state : 0U,
		    ra->present ? mpss_m2_pin_name(ra->effective_pin) : "none",
		    u->hotswap_rearm_cnt);
		mpss_m2_uim_maybe_provision(ctx);
		return;
	}
	if (flags == QMI_FLAG_RESP) {
		qmi_handle_uim_resp(q, msg_id, tlvs, tlv_len);
	}
}

static void
mpss_m2_nas_send_queries(struct mpss_m1_ctx *ctx)
{
	struct mpss_m2_nas_state *n = &ctx->m2.nas;

	if (!ctx->m2_enabled || !n->found) {
		return;
	}
	n->serving_txn = (uint16_t)(0x3000U + (++n->next_txn & 0x0FFFU));
	qmi_send_empty_req(&ctx->gl, QRTR_LOCAL_PORT_NAS, n->node, n->port,
	    n->serving_txn, QMI_NAS_GET_SERVING_SYSTEM);
	n->sys_info_txn = (uint16_t)(0x3000U + (++n->next_txn & 0x0FFFU));
	qmi_send_empty_req(&ctx->gl, QRTR_LOCAL_PORT_NAS, n->node, n->port,
	    n->sys_info_txn, QMI_NAS_GET_SYS_INFO);
	n->sig_info_txn = (uint16_t)(0x3000U + (++n->next_txn & 0x0FFFU));
	qmi_send_empty_req(&ctx->gl, QRTR_LOCAL_PORT_NAS, n->node, n->port,
	    n->sig_info_txn, QMI_NAS_GET_SIG_INFO);
}

static void
mpss_m2_nas_handle_rx(struct mpss_m1_ctx *ctx, uint32_t src_node, uint32_t src_port,
    uint8_t flags, uint16_t txn, uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len)
{
	struct mpss_m2_nas_state *n = &ctx->m2.nas;

	if (!ctx->m2_enabled || !n->found || src_node != n->node || src_port != n->port) {
		return;
	}
	if (msg_id == QMI_NAS_IND_REGISTER && flags == QMI_FLAG_RESP) {
		uint16_t res = 0U, err = 0U;
		n->ind_reg_ok = m2_validate_tlv_stream(tlvs, tlv_len, true, &res, &err);
		say("mpss-m2:   NAS IND_REGISTER (serving/sys/sig): %s (res=%u err=%u)\n",
		    n->ind_reg_ok ? "OK" : "ERR", res, err);
		return;
	}
	if (msg_id == QMI_NAS_GET_SERVING_SYSTEM) {
		bool is_ind = (flags == QMI_FLAG_IND);
		if (!is_ind) {
			if (flags != QMI_FLAG_RESP || n->serving_txn == 0U || txn != n->serving_txn) {
				return;
			}
			n->serving_txn = 0U;
		}
		uint8_t prev_reg = n->reg_state, prev_rat = n->serving_rat;
		uint8_t prev_cs = n->cs_attach, prev_ps = n->ps_attach;
		bool prev_ok = n->serving_ok;
		if (!mpss_m2_nas_parse_serving(tlvs, tlv_len, is_ind, n)) {
			if (!is_ind && n->err_log_cnt < 5U) {
				uint16_t res = 0U, err = 0U;
				(void)m2_validate_tlv_stream(tlvs, tlv_len, true, &res, &err);
				n->err_log_cnt++;
				say("mpss-m2:   NAS SERVING RESP err/parse-fail (res=%u err=%u len=%u)\n",
				    (unsigned)res, (unsigned)err, tlv_len);
			}
			return;
		}
		if (is_ind) {
			n->serving_txn = 0U; /* valid IND supersedes older query */
		}
		if (!prev_ok || prev_reg != n->reg_state || prev_rat != n->serving_rat ||
		    prev_cs != n->cs_attach || prev_ps != n->ps_attach) {
			say("mpss-m2:   NAS SERVING(%s): reg=%u(%s) cs=%u ps=%u rat=%s plmn=%s oper=%s\n",
			    is_ind ? "IND" : "RESP", n->reg_state, mpss_m2_reg_name(n->reg_state),
			    n->cs_attach, n->ps_attach, mpss_m2_nas_rat_str(n),
			    n->plmn_valid ? n->plmn_str : "none",
			    n->oper_name[0] ? n->oper_name : "none");
		}
		return;
	}
	if (msg_id == QMI_NAS_GET_SYS_INFO || msg_id == QMI_NAS_SYS_INFO_IND) {
		bool is_ind = (msg_id == QMI_NAS_SYS_INFO_IND);
		if (flags != (is_ind ? QMI_FLAG_IND : QMI_FLAG_RESP)) {
			return;
		}
		if (!is_ind) {
			if (n->sys_info_txn == 0U || txn != n->sys_info_txn) {
				return;
			}
			n->sys_info_txn = 0U;
		}
		uint8_t pl = n->lte_srv, pn = n->nr5g_srv;
		bool pe = n->eutra_nr5g_avail, pok = n->sys_info_ok;
		if (!mpss_m2_nas_parse_sys_info(tlvs, tlv_len, is_ind, n)) {
			if (!is_ind && n->err_log_cnt < 5U) {
				uint16_t res = 0U, err = 0U;
				(void)m2_validate_tlv_stream(tlvs, tlv_len, true, &res, &err);
				n->err_log_cnt++;
				say("mpss-m2:   NAS SYS_INFO RESP err/parse-fail (res=%u err=%u len=%u)\n",
				    (unsigned)res, (unsigned)err, tlv_len);
			}
			return;
		}
		if (is_ind) {
			n->sys_info_txn = 0U;
		}
		if (!pok || pl != n->lte_srv || pn != n->nr5g_srv || pe != n->eutra_nr5g_avail) {
			say("mpss-m2:   NAS SYS_INFO(%s): rat=%s srv(g=%u w=%u lte=%u nr=%u) dom=%u endc=%u/%u plmn=%s\n",
			    is_ind ? "IND" : "RESP", mpss_m2_nas_rat_str(n),
			    n->gsm_srv, n->wcdma_srv, n->lte_srv, n->nr5g_srv, n->sys_domain,
			    n->eutra_nr5g_avail ? 1U : 0U, n->dcnr_restricted ? 1U : 0U,
			    n->plmn_valid ? n->plmn_str : "none");
		}
		return;
	}
	if (msg_id == QMI_NAS_GET_SIG_INFO || msg_id == QMI_NAS_SIG_INFO_IND) {
		bool is_ind = (msg_id == QMI_NAS_SIG_INFO_IND);
		if (flags != (is_ind ? QMI_FLAG_IND : QMI_FLAG_RESP)) {
			return;
		}
		if (!is_ind) {
			if (n->sig_info_txn == 0U || txn != n->sig_info_txn) {
				return;
			}
			n->sig_info_txn = 0U;
		}
		bool had = n->sig_info_ok;
		if (!mpss_m2_nas_parse_sig_info(tlvs, tlv_len, is_ind, n)) {
			return;
		}
		if (!had || n->sig_info_rx_cnt <= 3U || (n->sig_info_rx_cnt % 6U) == 0U) {
			char lsnr[16], nsnr[16];
			m2_fmt_deci_db(lsnr, sizeof(lsnr), n->lte_sig_valid ? n->lte_snr_deci : MPSS_M2_SIG_UNAVAIL);
			m2_fmt_deci_db(nsnr, sizeof(nsnr), n->nr_sig_valid ? n->nr_ss_snr_deci : MPSS_M2_SIG_UNAVAIL);
			say("mpss-m2:   NAS SIG_INFO(%s): lte(v=%u rsrp=%d rsrq=%d snr=%sdB) nr(v=%u ss_rsrp=%d snr=%sdB)\n",
			    is_ind ? "IND" : "RESP",
			    n->lte_sig_valid ? 1U : 0U, (int)n->lte_rsrp, (int)n->lte_rsrq, lsnr,
			    n->nr_sig_valid ? 1U : 0U, (int)n->nr_ss_rsrp, nsnr);
		}
	}
}

/* ---- M4 Standalone 4G/5G Data Smoke State Machine (hw.nx789j_ipa_smoke, zero boot-args) ---- */

static bool
mpss_m4_ipa_is_data_ready(const struct mpss_m1_ctx *ctx)
{
	struct hakios_ipa_stats ist;

	if (ctx == NULL || !ctx->ipa_hw_started) {
		return false;
	}
	hakios_ipa_get_stats(&ist);
	return ist.state == (uint32_t)HAKIOS_IPA_STATE_DATA_READY;
}

static void
mpss_m4_smoke_sync_stats(struct mpss_m1_ctx *ctx)
{
	if (ctx == NULL) {
		return;
	}
	ctx->smoke.req_flag = __atomic_load_n(&mpss_ipa_smoke_req, __ATOMIC_ACQUIRE);
	ctx->smoke.dpm_found = ctx->dpm_found;
	ctx->smoke.dpm_opened = ctx->dpm_opened;
	ctx->smoke.wda_found = ctx->wda_found;
	ctx->smoke.wds_found = ctx->wds_found;
	ctx->smoke.ps_attach = ctx->m2.nas.serving_ok ? ctx->m2.nas.ps_attach : 0U;
	ctx->smoke.dms_op = ctx->qmi.dms_op_mode;
	lck_mtx_lock(&modem_l1_lock);
	m4_smoke_stats = ctx->smoke;
	lck_mtx_unlock(&modem_l1_lock);
}

static uint16_t
mpss_m4_smoke_next_txn(struct mpss_m1_ctx *ctx)
{
	ctx->smoke_txn++;
	if (ctx->smoke_txn == 0U) {
		ctx->smoke_txn = 1U;
	}
	return (uint16_t)(0x4000U | (ctx->smoke_txn & 0x0FFFU));
}

static void
mpss_m4_dpm_step(struct mpss_m1_ctx *ctx, uint64_t now)
{
	uint8_t pkt[40];
	uint32_t plen = 0U;

	if (ctx == NULL || !ctx->gl.open || ctx->gl.broken ||
	    !mpss_m4_ipa_is_data_ready(ctx) || !ctx->dpm_found || ctx->dpm_opened) {
		return;
	}
	if (ctx->dpm_open_sent) {
		if (now < ctx->dpm_open_sent_ms || (now - ctx->dpm_open_sent_ms) < 3000ULL ||
		    ctx->dpm_open_retries >= 2U) {
			return;
		}
		ctx->dpm_open_retries++;
	}
	if (!mpss_m4_dpm_encode_open_port(QMI_IPA_EP_EMBEDDED_M4, QMI_IPA_IFACE_DEFAULT_M4,
	    HAKIOS_IPA_EP_AP_MODEM_TX, HAKIOS_IPA_EP_AP_MODEM_RX,
	    pkt, (uint32_t)sizeof(pkt), &plen)) {
		return;
	}
	uint16_t txn = mpss_m4_smoke_next_txn(ctx);
	int rc = m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_DPM, ctx->dpm_node, ctx->dpm_port,
	    QMI_FLAG_REQ, txn, QMI_DPM_OPEN_PORT, pkt, plen);
	ctx->dpm_open_sent = true;
	ctx->dpm_open_sent_ms = now;
	if (rc != 0) {
		say("mpss-ipa:  TX DPM_OPEN_PORT (ep=%u:%u rx_ep=%u tx_ep=%u) -> %u:%u (rc=%d)\n",
		    QMI_IPA_EP_EMBEDDED_M4, QMI_IPA_IFACE_DEFAULT_M4,
		    (unsigned)HAKIOS_IPA_EP_AP_MODEM_TX, (unsigned)HAKIOS_IPA_EP_AP_MODEM_RX,
		    ctx->dpm_node, ctx->dpm_port, rc);
	}
}

static void
mpss_m4_dpm_handle_rx(struct mpss_m1_ctx *ctx, uint8_t flags,
    uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len)
{
	if (ctx == NULL || flags != QMI_FLAG_RESP) {
		return;
	}
	if (msg_id == QMI_DPM_OPEN_PORT) {
		uint16_t res = 1U, err = 0U;
		bool ok = mpss_m4_dpm_parse_open_rsp(tlvs, tlv_len, &res, &err);
		if (ok) {
			ctx->dpm_opened = true;
			ctx->dpm_open_sent = false;
		}
		if (!ok || res != 0U || err != 0U) {
			say("mpss-ipa:  RX DPM_OPEN_PORT rsp: ok=%u res=%u err=%u (dpm_opened=%u)\n",
			    ok ? 1U : 0U, (unsigned)res, (unsigned)err, ctx->dpm_opened ? 1U : 0U);
		}
		mpss_m4_smoke_sync_stats(ctx);
	}
}

static void
mpss_m4_smoke_fail(struct mpss_m1_ctx *ctx, int32_t rc, const char *why)
{
	ctx->smoke.state = MPSS_SMOKE_ERR;
	ctx->smoke.rc = rc;
	say("mpss-ipa:  smoke FAIL (%s, rc=%d)\n", why, rc);
	mpss_m4_smoke_sync_stats(ctx);
}

static void
mpss_m4_smoke_send_wda_get(struct mpss_m1_ctx *ctx, uint64_t now)
{
	uint8_t pkt[32];
	uint32_t plen = 0U;

	memset(&ctx->smoke_wda_get_fmt, 0, sizeof(ctx->smoke_wda_get_fmt));
	if (!mpss_m4_wda_encode_get_format(QMI_IPA_EP_EMBEDDED_M4, QMI_IPA_IFACE_DEFAULT_M4,
	    pkt, (uint32_t)sizeof(pkt), &plen)) {
		mpss_m4_smoke_fail(ctx, -EINVAL, "wda_get_encode");
		return;
	}
	uint16_t txn = mpss_m4_smoke_next_txn(ctx);
	int rc = m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_WDA, ctx->wda_node, ctx->wda_port,
	    QMI_FLAG_REQ, txn, QMI_WDA_GET_DATA_FORMAT, pkt, plen);
	if (rc != 0) {
		mpss_m4_smoke_fail(ctx, -rc, "wda_get_tx");
		return;
	}
	ctx->smoke.state = MPSS_SMOKE_WDA_GET_SENT;
	ctx->smoke_state_ms = now;
	say("mpss-ipa:  smoke TX WDA_GET_DATA_FORMAT (ep=%u:%u) -> %u:%u\n",
	    QMI_IPA_EP_EMBEDDED_M4, QMI_IPA_IFACE_DEFAULT_M4, ctx->wda_node, ctx->wda_port);
	mpss_m4_smoke_sync_stats(ctx);
}

static void
mpss_m4_smoke_send_wda(struct mpss_m1_ctx *ctx, uint32_t agg_proto, uint64_t now)
{
	uint8_t pkt[96];
	uint32_t plen = 0U;

	if (!mpss_m4_wda_encode_set_format(agg_proto, HAKIOS_IPA_RX_BUF_SIZE,
	    QMI_IPA_EP_EMBEDDED_M4, QMI_IPA_IFACE_DEFAULT_M4, pkt, (uint32_t)sizeof(pkt), &plen)) {
		mpss_m4_smoke_fail(ctx, -EINVAL, "wda_encode");
		return;
	}
	uint16_t txn = mpss_m4_smoke_next_txn(ctx);
	int rc = m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_WDA, ctx->wda_node, ctx->wda_port,
	    QMI_FLAG_REQ, txn, QMI_WDA_SET_DATA_FORMAT, pkt, plen);
	if (rc != 0) {
		mpss_m4_smoke_fail(ctx, -rc, "wda_tx");
		return;
	}
	ctx->smoke.state = MPSS_SMOKE_WDA_SENT;
	ctx->smoke_state_ms = now;
	say("mpss-ipa:  smoke TX WDA_SET_DATA_FORMAT (agg=%u dl_max=%u ep=%u:%u) -> %u:%u\n",
	    agg_proto, (unsigned)HAKIOS_IPA_RX_BUF_SIZE,
	    QMI_IPA_EP_EMBEDDED_M4, QMI_IPA_IFACE_DEFAULT_M4, ctx->wda_node, ctx->wda_port);
	mpss_m4_smoke_sync_stats(ctx);
}

static void
mpss_m4_smoke_proceed_wds_bind(struct mpss_m1_ctx *ctx, uint32_t qv, uint64_t now)
{
	uint8_t pkt[40];
	uint32_t plen = 0U;

	ctx->smoke.qmap_ver = qv;
	(void)hakios_ipa_set_qmap_mode((enum hakios_qmap_mode)qv, false, false);
	if (!mpss_m4_wds_encode_bind_mux(QMI_IPA_EP_EMBEDDED_M4, QMI_IPA_IFACE_DEFAULT_M4,
	    1U, pkt, (uint32_t)sizeof(pkt), &plen)) {
		mpss_m4_smoke_fail(ctx, -EINVAL, "bind_encode");
		return;
	}
	uint16_t txn = mpss_m4_smoke_next_txn(ctx);
	int rc = m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_WDS, ctx->wds_node, ctx->wds_port,
	    QMI_FLAG_REQ, txn, QMI_WDS_BIND_MUX_DATA_PORT, pkt, plen);
	if (rc != 0) {
		mpss_m4_smoke_fail(ctx, -rc, "bind_tx");
		return;
	}
	ctx->smoke.state = MPSS_SMOKE_BIND_SENT;
	ctx->smoke_state_ms = now;
	say("mpss-ipa:  smoke TX WDS_BIND_MUX_DATA_PORT (ep=%u:%u mux=1 qmap=v%u)\n",
	    QMI_IPA_EP_EMBEDDED_M4, QMI_IPA_IFACE_DEFAULT_M4, qv);
	mpss_m4_smoke_sync_stats(ctx);
}

static void
mpss_m4_smoke_stop(struct mpss_m1_ctx *ctx, bool send_wds_stop, bool clear_req)
{
	if (ctx == NULL) {
		return;
	}
	if (send_wds_stop && ctx->smoke.pkt_handle != 0U &&
	    ctx->wds_found && ctx->gl.open && !ctx->gl.broken) {
		uint8_t pkt[32];
		uint32_t plen = 0U;
		if (mpss_m4_wds_encode_stop_net(ctx->smoke.pkt_handle, pkt, (uint32_t)sizeof(pkt), &plen)) {
			uint16_t txn = mpss_m4_smoke_next_txn(ctx);
			int rc = m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_WDS,
			    ctx->wds_node, ctx->wds_port, QMI_FLAG_REQ, txn,
			    QMI_WDS_STOP_NETWORK, pkt, plen);
			say("mpss-ipa:  smoke TX WDS_STOP_NETWORK (hdl=0x%x rc=%d)\n",
			    ctx->smoke.pkt_handle, rc);
		}
	}
	if (ctx->smoke_pdp_owned) {
		ctx->smoke_pdp_owned = false;
		m1_ipa_pdp_cb(NULL, 1U, 4U, false, 0U);
		if (ctx->ipa_hw_started) {
			m1_ipa_sync_pdp_state(ctx);
		}
	}
	if (clear_req) {
		__atomic_store_n(&mpss_ipa_smoke_req, 0U, __ATOMIC_RELEASE);
	}
	memset(&ctx->smoke, 0, sizeof(ctx->smoke));
	memset(&ctx->smoke_wda_get_fmt, 0, sizeof(ctx->smoke_wda_get_fmt));
	ctx->smoke.state = MPSS_SMOKE_IDLE;
	ctx->smoke.dms_op = ctx->qmi.dms_op_mode;
	ctx->smoke_wda_req_agg = 0U;
	ctx->smoke_wda_fallback = false;
	mpss_m4_smoke_sync_stats(ctx);
}

static void
mpss_m4_wda_format_tlvs(const uint8_t *tlvs, uint32_t tlv_len, char *out, size_t cap)
{
	size_t pos = 0U;
	uint32_t off = 0U;

	if (out == NULL || cap == 0U) {
		return;
	}
	out[0] = '\0';
	while (tlvs != NULL && off + 3U <= tlv_len && pos + 20U < cap) {
		uint8_t t = tlvs[off];
		uint16_t l = m2_le16(tlvs + off + 1U);
		if (off + 3U + (uint32_t)l > tlv_len) {
			break;
		}
		uint32_t v = 0U;
		if (l == 1U) {
			v = tlvs[off + 3U];
		} else if (l == 2U) {
			v = m2_le16(tlvs + off + 3U);
		} else if (l >= 4U) {
			v = m4_le32(tlvs + off + 3U);
		}
		int n = snprintf(out + pos, cap - pos, "%s%02x:%u=0x%x",
		    (pos > 0U) ? " " : "", (unsigned)t, (unsigned)l, v);
		if (n <= 0 || (size_t)n >= cap - pos) {
			break;
		}
		pos += (size_t)n;
		off += 3U + (uint32_t)l;
	}
}

static void
mpss_m4_smoke_handle_wda_rx(struct mpss_m1_ctx *ctx, uint8_t flags,
    uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len, uint64_t now)
{
	if (flags != QMI_FLAG_RESP) {
		return;
	}
	if (msg_id == QMI_WDA_GET_DATA_FORMAT && ctx->smoke.state == MPSS_SMOKE_WDA_GET_SENT) {
		uint16_t res = 1U, err = 0U;
		struct mpss_m4_wda_fmt fmt;
		char tbuf[192];
		bool ok = mpss_m4_wda_parse_format_rsp(tlvs, tlv_len, &res, &err, &fmt);
		ctx->smoke_wda_get_fmt = fmt;
		mpss_m4_wda_format_tlvs(tlvs, tlv_len, tbuf, sizeof(tbuf));
		say("mpss-ipa:  smoke RX WDA_GET_DATA_FORMAT rsp: ok=%u res=%u err=%u llp=%u ul=%u dl=%u dl_max=%u/%u ul_max=%u/%u pad=%u fc=%u tlvs=[%s]\n",
		    ok ? 1U : 0U, (unsigned)res, (unsigned)err,
		    fmt.llp, fmt.ul_agg, fmt.dl_agg,
		    fmt.dl_max_dgram, fmt.dl_max_size, fmt.ul_max_dgram, fmt.ul_max_size,
		    fmt.dl_min_pad, (unsigned)fmt.flow_ctrl, tbuf);
		uint32_t qv = 0U;
		if (ok && mpss_m4_wda_fmt_usable(&fmt, HAKIOS_IPA_RX_BUF_SIZE, &qv)) {
			say("mpss-ipa:  smoke adopting active WDA format (Raw-IP qmap=v%u dl_max=%u)\n",
			    qv, fmt.dl_max_size);
			mpss_m4_smoke_proceed_wds_bind(ctx, qv, now);
			return;
		}
		/* Preserve CommCenter's negotiated QMAP version (e.g. v5) while clamping dl_max_size=8192 */
		uint32_t target_agg = mpss_m4_wda_choose_set_agg(&ctx->smoke_wda_get_fmt, false);
		ctx->smoke_wda_req_agg = target_agg;
		ctx->smoke_wda_fallback = false;
		mpss_m4_smoke_send_wda(ctx, target_agg, now);
		return;
	}
	if (msg_id != QMI_WDA_SET_DATA_FORMAT || ctx->smoke.state != MPSS_SMOKE_WDA_SENT) {
		return;
	}
	uint16_t res = 1U, err = 0U;
	struct mpss_m4_wda_fmt fmt;
	char tbuf[192];
	bool ok = mpss_m4_wda_parse_format_rsp(tlvs, tlv_len, &res, &err, &fmt);
	mpss_m4_wda_format_tlvs(tlvs, tlv_len, tbuf, sizeof(tbuf));
	say("mpss-ipa:  smoke RX WDA_SET_DATA_FORMAT rsp: ok=%u res=%u err=%u llp=%u ul=%u dl=%u dl_max=%u/%u tlvs=[%s]\n",
	    ok ? 1U : 0U, (unsigned)res, (unsigned)err,
	    fmt.llp, fmt.ul_agg, fmt.dl_agg, fmt.dl_max_dgram, fmt.dl_max_size, tbuf);
	if (!ok) {
		if (!ctx->smoke_wda_fallback) {
			uint32_t fb_agg = mpss_m4_wda_choose_set_agg(&ctx->smoke_wda_get_fmt, true);
			ctx->smoke_wda_fallback = true;
			ctx->smoke_wda_req_agg = fb_agg;
			mpss_m4_smoke_send_wda(ctx, fb_agg, now);
			return;
		}
		uint32_t qv_get = 0U;
		if (mpss_m4_wda_fmt_usable(&ctx->smoke_wda_get_fmt, HAKIOS_IPA_RX_BUF_SIZE, &qv_get)) {
			say("mpss-ipa:  smoke WDA_SET failed (err=%u) -> falling back to WDA_GET (qmap=v%u dl_max=%u)\n",
			    (unsigned)err, qv_get, ctx->smoke_wda_get_fmt.dl_max_size);
			mpss_m4_smoke_proceed_wds_bind(ctx, qv_get, now);
			return;
		}
		mpss_m4_smoke_fail(ctx, (int32_t)(err != 0U ? err : res), "wda_rsp");
		return;
	}
	uint32_t qv = 1U;
	(void)mpss_m4_wda_agg_to_qmap(ctx->smoke_wda_req_agg, ctx->smoke_wda_req_agg, &qv);
	(void)mpss_m4_wda_agg_to_qmap(fmt.ul_agg, fmt.dl_agg, &qv);
	mpss_m4_smoke_proceed_wds_bind(ctx, qv, now);
}

static void
mpss_m4_smoke_handle_wds_rx(struct mpss_m1_ctx *ctx, uint8_t flags,
    uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len, uint64_t now)
{
	if (flags == QMI_FLAG_IND && msg_id == QMI_WDS_PKT_STATUS_IND) {
		if (ctx->smoke.state == MPSS_SMOKE_UP && tlv_len >= 4U &&
		    tlvs[0] == 0x01U && m2_le16(tlvs + 1U) >= 1U && tlvs[3] == 1U) {
			say("mpss-ipa:  smoke WDS PKT_STATUS DISCONNECTED -> down pdp_ip0\n");
			if (ctx->smoke_pdp_owned) {
				ctx->smoke_pdp_owned = false;
				m1_ipa_pdp_cb(NULL, 1U, 4U, false, 0U);
				m1_ipa_sync_pdp_state(ctx);
			}
			mpss_m4_smoke_fail(ctx, -ENETDOWN, "wds_disconnected");
		}
		return;
	}
	if (flags != QMI_FLAG_RESP) {
		return;
	}
	uint16_t res = 1U, err = 0U;
	uint8_t pkt[32];
	uint32_t plen = 0U;

	if (msg_id == QMI_WDS_BIND_MUX_DATA_PORT && ctx->smoke.state == MPSS_SMOKE_BIND_SENT) {
		bool ok = m2_validate_tlv_stream(tlvs, tlv_len, true, &res, &err);
		say("mpss-ipa:  smoke RX WDS_BIND_MUX rsp: ok=%u res=%u err=%u\n",
		    ok ? 1U : 0U, (unsigned)res, (unsigned)err);
		if (!ok) {
			mpss_m4_smoke_fail(ctx, (int32_t)(err != 0U ? err : res), "bind_rsp");
			return;
		}
		if (!mpss_m4_wds_encode_set_ip_family(4U, pkt, (uint32_t)sizeof(pkt), &plen)) {
			mpss_m4_smoke_fail(ctx, -EINVAL, "ipfam_encode");
			return;
		}
		int rc = m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_WDS, ctx->wds_node, ctx->wds_port,
		    QMI_FLAG_REQ, mpss_m4_smoke_next_txn(ctx), QMI_WDS_SET_IP_FAMILY, pkt, plen);
		if (rc != 0) {
			mpss_m4_smoke_fail(ctx, -rc, "ipfam_tx");
			return;
		}
		ctx->smoke.state = MPSS_SMOKE_IPFAM_SENT;
		ctx->smoke_state_ms = now;
		mpss_m4_smoke_sync_stats(ctx);
		return;
	}

	if (msg_id == QMI_WDS_SET_IP_FAMILY && ctx->smoke.state == MPSS_SMOKE_IPFAM_SENT) {
		bool ok = m2_validate_tlv_stream(tlvs, tlv_len, true, &res, &err);
		say("mpss-ipa:  smoke RX WDS_SET_IP_FAMILY(4) rsp: ok=%u res=%u err=%u\n",
		    ok ? 1U : 0U, (unsigned)res, (unsigned)err);
		if (!ok) {
			mpss_m4_smoke_fail(ctx, (int32_t)(err != 0U ? err : res), "ipfam_rsp");
			return;
		}
		if (!mpss_m4_wds_encode_start_net(4U, pkt, (uint32_t)sizeof(pkt), &plen)) {
			mpss_m4_smoke_fail(ctx, -EINVAL, "start_encode");
			return;
		}
		int rc = m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_WDS, ctx->wds_node, ctx->wds_port,
		    QMI_FLAG_REQ, mpss_m4_smoke_next_txn(ctx), QMI_WDS_START_NETWORK, pkt, plen);
		if (rc != 0) {
			mpss_m4_smoke_fail(ctx, -rc, "start_tx");
			return;
		}
		ctx->smoke.state = MPSS_SMOKE_START_SENT;
		ctx->smoke_state_ms = now;
		say("mpss-ipa:  smoke TX WDS_START_NETWORK_INTERFACE (IPv4 default PDN)\n");
		mpss_m4_smoke_sync_stats(ctx);
		return;
	}

	if (msg_id == QMI_WDS_START_NETWORK && ctx->smoke.state == MPSS_SMOKE_START_SENT) {
		uint32_t hdl = 0U;
		uint16_t cer = 0U, vtype = 0U, vreason = 0U;
		bool ok = mpss_m4_wds_parse_start_rsp_ex(tlvs, tlv_len, &res, &err, &hdl,
		    &cer, &vtype, &vreason);
		say("mpss-ipa:  smoke RX WDS_START_NETWORK rsp: ok=%u res=%u err=%u hdl=0x%x cer=%u vcer=%u:%u\n",
		    ok ? 1U : 0U, (unsigned)res, (unsigned)err, hdl,
		    (unsigned)cer, (unsigned)vtype, (unsigned)vreason);
		if (!ok) {
			mpss_m4_smoke_fail(ctx, (int32_t)(err != 0U ? err : res), "start_rsp");
			return;
		}
		ctx->smoke.pkt_handle = hdl;
		if (!mpss_m4_wds_encode_get_settings(QMI_WDS_REQ_SETTINGS_V4, pkt, (uint32_t)sizeof(pkt), &plen)) {
			mpss_m4_smoke_fail(ctx, -EINVAL, "getset_encode");
			return;
		}
		int rc = m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_WDS, ctx->wds_node, ctx->wds_port,
		    QMI_FLAG_REQ, mpss_m4_smoke_next_txn(ctx), QMI_WDS_GET_CUR_SETTINGS, pkt, plen);
		if (rc != 0) {
			mpss_m4_smoke_fail(ctx, -rc, "getset_tx");
			return;
		}
		ctx->smoke.state = MPSS_SMOKE_GETSET_SENT;
		ctx->smoke_state_ms = now;
		say("mpss-ipa:  smoke TX WDS_GET_CUR_SETTINGS (hdl=0x%x rc=%d)\n", hdl, rc);
		mpss_m4_smoke_sync_stats(ctx);
		return;
	}

	if (msg_id == QMI_WDS_GET_CUR_SETTINGS && ctx->smoke.state == MPSS_SMOKE_GETSET_SENT) {
		bool ok = mpss_m4_wds_parse_current_settings(tlvs, tlv_len, &ctx->smoke, &res, &err);
		if (!ok) {
			mpss_m4_smoke_fail(ctx, (int32_t)(err != 0U ? err : res), "getset_rsp");
			return;
		}
		uint32_t mtu = (ctx->smoke.mtu >= HAKIOS_IPA_MIN_MTU && ctx->smoke.mtu <= HAKIOS_IPA_MAX_MTU) ?
		    ctx->smoke.mtu : HAKIOS_IPA_DEFAULT_MTU;
		ctx->smoke.mtu = mtu;
		ctx->smoke.rc = 0;
		ctx->smoke.state = MPSS_SMOKE_UP;
		ctx->smoke_pdp_owned = true;
		m1_ipa_pdp_cb(NULL, 1U, 4U, true, mtu);
		m1_ipa_sync_pdp_state(ctx);
		mpss_m4_smoke_sync_stats(ctx);
		{
			char sbuf[384];
			mpss_m4_smoke_format_status(&ctx->smoke, sbuf, sizeof(sbuf));
			say("mpss-ipa:  smoke UP -> %s\n", sbuf);
		}
	}
}

static void
mpss_m4_smoke_step(struct mpss_m1_ctx *ctx, uint64_t now)
{
	uint32_t req = __atomic_load_n(&mpss_ipa_smoke_req, __ATOMIC_ACQUIRE);

	if (req == 0U) {
		if (ctx->smoke.state != MPSS_SMOKE_IDLE) {
			mpss_m4_smoke_stop(ctx, true, false);
		}
		return;
	}
	if (!ctx->gl.open || ctx->gl.broken) {
		return;
	}
	if (ctx->smoke.state == MPSS_SMOKE_UP || ctx->smoke.state == MPSS_SMOKE_ERR) {
		return;
	}
	if (ctx->smoke.state == MPSS_SMOKE_IDLE) {
		memset(&ctx->smoke, 0, sizeof(ctx->smoke));
		ctx->smoke.state = MPSS_SMOKE_WAIT_IPA;
		ctx->smoke.dms_op = ctx->qmi.dms_op_mode;
		ctx->smoke_state_ms = now;
		ctx->smoke_net_poll_ms = 0ULL;
		ctx->smoke_wda_req_agg = 0U;
		ctx->smoke_wda_fallback = false;
		say("mpss-ipa:  smoke START requested (waiting IPA DATA_READY + WDA/WDS)\n");
		mpss_m4_smoke_sync_stats(ctx);
	}

	if (ctx->smoke.state == MPSS_SMOKE_WAIT_IPA) {
		if (mpss_m4_ipa_is_data_ready(ctx) && ctx->dpm_opened &&
		    ctx->wda_found && ctx->wds_found) {
			ctx->smoke.state = MPSS_SMOKE_WAIT_NET;
			ctx->smoke_state_ms = now;
			ctx->smoke_net_poll_ms = 0ULL;
			ctx->m2_enabled = true;
			say("mpss-ipa:  smoke IPA DATA_READY + DPM open + WDA/WDS online -> checking DMS/UIM/NAS\n");
			mpss_m4_smoke_sync_stats(ctx);
		} else {
			if (mpss_m4_smoke_timed_out(now, ctx->smoke_state_ms, 30000ULL)) {
				mpss_m4_smoke_fail(ctx, -ETIMEDOUT, "wait_ipa");
			}
			return;
		}
	}

	if (ctx->smoke.state == MPSS_SMOKE_WAIT_NET) {
		uint64_t elapsed = (now >= ctx->smoke_state_ms) ? (now - ctx->smoke_state_ms) : 0ULL;
		enum mpss_m4_net_action net_act = mpss_m4_smoke_net_eval(
		    ctx->m2.nas.serving_ok, ctx->m2.nas.reg_state, ctx->m2.nas.ps_attach,
		    ctx->qmi.dms_op_mode, elapsed);
		if (net_act == MPSS_NET_PROCEED_ATTACHED) {
			say("mpss-ipa:  smoke NET ready (reg=%u cs=%u ps=%u rat=%s plmn=%s dms=%d) -> WDA_GET\n",
			    ctx->m2.nas.reg_state, ctx->m2.nas.cs_attach, ctx->m2.nas.ps_attach,
			    mpss_m2_nas_rat_str(&ctx->m2.nas),
			    ctx->m2.nas.plmn_valid ? ctx->m2.nas.plmn_str : "none",
			    ctx->qmi.dms_op_mode);
			mpss_m4_smoke_send_wda_get(ctx, now);
			return;
		}
		if (net_act == MPSS_NET_PROCEED_DMS_FALLBACK) {
			say("mpss-ipa:  smoke WAIT_NET 15s fallback (dms=0 ONLINE, nas_ok=%u reg=%u cs=%u ps=%u rat=%s plmn=%s) -> WDA_GET\n",
			    ctx->m2.nas.serving_ok ? 1U : 0U, ctx->m2.nas.reg_state,
			    ctx->m2.nas.cs_attach, ctx->m2.nas.ps_attach,
			    mpss_m2_nas_rat_str(&ctx->m2.nas),
			    ctx->m2.nas.plmn_valid ? ctx->m2.nas.plmn_str : "none");
			mpss_m4_smoke_send_wda_get(ctx, now);
			return;
		}
		if (net_act == MPSS_NET_TIMEOUT) {
			mpss_m4_smoke_fail(ctx, -ETIMEDOUT, "wait_ps_attach");
			return;
		}
		if (ctx->smoke_net_poll_ms == 0ULL ||
		    (now >= ctx->smoke_net_poll_ms && now - ctx->smoke_net_poll_ms >= 3000ULL)) {
			ctx->smoke_net_poll_ms = now;
			ctx->m2_enabled = true;
			struct mpss_qmi_sess *q = &ctx->qmi;
			if (q->dms_found) {
				if (q->dms_op_mode < 0) {
					qmi_send_empty_req(&ctx->gl, QRTR_LOCAL_PORT_DMS,
					    q->dms_node, q->dms_port, 0x4101U, QMI_DMS_GET_OP_MODE);
				} else if ((q->dms_op_mode == (int32_t)QMI_DMS_OP_PERSIST_LPM ||
				    q->dms_op_mode == (int32_t)QMI_DMS_OP_LPM) &&
				    !ctx->m2.dms_online_attempted) {
					if (!(ctx->efs_ready && hakios_bb_efs_ready())) {
						mpss_m4_smoke_fail(ctx, -EACCES, "no_efs_for_online");
						return;
					}
					uint8_t opkt[16];
					uint32_t olen = 0U;
					if (mpss_m2_dms_encode_set_op_mode(QMI_DMS_OP_ONLINE,
					    opkt, (uint32_t)sizeof(opkt), &olen)) {
						ctx->m2.dms_online_attempted = true;
						ctx->m2_dms_online_attempted_ever = true;
						ctx->m2_dms_online_sent_this_boot = true;
						int orc = m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_DMS,
						    q->dms_node, q->dms_port, QMI_FLAG_REQ, 0x2200U,
						    QMI_DMS_SET_OP_MODE, opkt, olen);
						say("mpss-ipa:  smoke DMS SET_OP_MODE(ONLINE) sent (prev=%d rc=%d)\n",
						    q->dms_op_mode, orc);
					}
				} else {
					qmi_send_empty_req(&ctx->gl, QRTR_LOCAL_PORT_DMS,
					    q->dms_node, q->dms_port, 0x4102U, QMI_DMS_GET_OP_MODE);
				}
			}
			if (q->uim_found) {
				if (!ctx->m2.uim.card.valid) {
					qmi_send_empty_req(&ctx->gl, QRTR_LOCAL_PORT_UIM,
					    q->uim_node, q->uim_port, 0x4103U, QMI_UIM_GET_CARD_STATUS);
				} else if (!ctx->m2.uim.prov_attempted) {
					ctx->m2.uim.prov_enabled = true;
					mpss_m2_uim_maybe_provision(ctx);
				}
			}
			if (ctx->m2.nas.found) {
				if (!ctx->m2.nas.ind_reg_sent) {
					uint8_t npkt[32];
					uint32_t nlen = 0U;
					ctx->m2.nas.ind_reg_sent = true;
					if (mpss_m2_nas_encode_ind_reg(npkt, (uint32_t)sizeof(npkt), &nlen)) {
						int nrc = m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_NAS,
						    ctx->m2.nas.node, ctx->m2.nas.port, QMI_FLAG_REQ,
						    0x3000U, QMI_NAS_IND_REGISTER, npkt, nlen);
						say("mpss-ipa:  smoke TX NAS_IND_REGISTER (0x0003) -> %u:%u (rc=%d)\n",
						    ctx->m2.nas.node, ctx->m2.nas.port, nrc);
					}
				}
				mpss_m2_nas_send_queries(ctx);
				say("mpss-ipa:  smoke WAIT_NET: dms=%d nas(ok=%u reg=%u cs=%u ps=%u rat=%s plmn=%s rx=%u/%u/%u)\n",
				    q->dms_op_mode, ctx->m2.nas.serving_ok ? 1U : 0U,
				    ctx->m2.nas.reg_state, ctx->m2.nas.cs_attach, ctx->m2.nas.ps_attach,
				    mpss_m2_nas_rat_str(&ctx->m2.nas),
				    ctx->m2.nas.plmn_valid ? ctx->m2.nas.plmn_str : "none",
				    ctx->m2.nas.serving_rx_cnt, ctx->m2.nas.sys_info_rx_cnt,
				    ctx->m2.nas.sig_info_rx_cnt);
			}
			mpss_m4_smoke_sync_stats(ctx);
		}
		return;
	}

	/* In-flight WDA/WDS QMI transaction timeout guard (unsigned-underflow safe!) */
	if (mpss_m4_smoke_timed_out(now, ctx->smoke_state_ms, 15000ULL)) {
		mpss_m4_smoke_fail(ctx, -ETIMEDOUT, mpss_m4_smoke_state_name(ctx->smoke.state));
	}
}

/* ---- P0-2 Tier 1: Zero-EFS Modem IMS Quiesce runtime driver (IMSS svc=18 + IMSA svc=33, SUB 0 -> SUB 1) ---- */

static void
mpss_ims_log_done(const struct mpss_ims_quiesce *st, const char *reason)
{
	if (st->sub_type != QMI_IMS_SUB_PRIMARY) {
		say("mpss-ims[sub%u]: done (%s: ims_en %d->%d volte %d->%d skipped=%u retries=%u)\n",
		    st->sub_type, reason != NULL ? reason : "ok",
		    (int)st->imss_before.ims_en, (int)st->imss_after.ims_en,
		    (int)st->imss_before.volte, (int)st->imss_after.volte,
		    st->skipped_unavail ? 1U : 0U, (unsigned)st->retries);
		return;
	}
	say("mpss-ims:  done (%s: ims_en %d->%d volte %d->%d reg %d->%d retries=%u)\n",
	    reason != NULL ? reason : "ok",
	    (int)st->imss_before.ims_en, (int)st->imss_after.ims_en,
	    (int)st->imss_before.volte, (int)st->imss_after.volte,
	    st->imsa_before.reg_state, st->imsa_after.reg_state,
	    (unsigned)st->retries);
}

static void
mpss_ims_quiesce_step_one(struct mpss_m1_ctx *ctx, struct mpss_ims_quiesce *st, uint64_t now)
{
	uint8_t pkt[24];
	uint32_t plen = 7U;
	uint32_t lport = QRTR_LOCAL_PORT_IMSS;
	uint32_t dnode = ctx->imss_node;
	uint32_t dport = ctx->imss_port;
	uint16_t msg_id = 0U;
	enum mpss_ims_phase prev_phase = st->phase;
	enum mpss_ims_action act = mpss_ims_quiesce_eval(st, ctx->ims_quiesce_en,
	    ctx->imss_found, ctx->imsa_found, now);

	if (act == MPSS_IMS_ACT_NONE) {
		return;
	}
	if (act == MPSS_IMS_ACT_TIMEOUT_RETRY) {
		say("mpss-ims%s:  step=%s timeout -> retry #%u in %llu ms\n",
		    st->sub_type == QMI_IMS_SUB_PRIMARY ? "" : "[sub1]",
		    mpss_ims_phase_name(prev_phase), (unsigned)st->retries,
		    (unsigned long long)MPSS_IMS_RETRY_BACKOFF_MS);
		return;
	}
	if (act == MPSS_IMS_ACT_DONE_SKIPPED) {
		mpss_ims_log_done(st, st->skipped_unavail ? "sub_unavail" : "already_disabled");
		return;
	}
	if (act == MPSS_IMS_ACT_DONE_OK) {
		mpss_ims_log_done(st, "quiesced");
		return;
	}
	if (act == MPSS_IMS_ACT_GIVE_UP) {
		say("mpss-ims%s:  give_up at step=%s after %u retries (non-fatal)\n",
		    st->sub_type == QMI_IMS_SUB_PRIMARY ? "" : "[sub1]",
		    mpss_ims_phase_name(prev_phase), (unsigned)st->retries);
		return;
	}

	memset(pkt, 0, sizeof(pkt));
	switch (act) {
	case MPSS_IMS_ACT_IMSS_BIND:
		msg_id = QMI_IMSS_BIND_SUB;
		if (!mpss_ims_encode_imss_bind(st->sub_type, pkt, (uint32_t)sizeof(pkt), &plen)) {
			mpss_ims_quiesce_on_tx_err(st, now);
			return;
		}
		break;
	case MPSS_IMS_ACT_IMSS_PRE_GET:
	case MPSS_IMS_ACT_IMSS_POST_GET:
		msg_id = QMI_IMSS_GET_SVC_ENABLE;
		plen = 7U;
		break;
	case MPSS_IMS_ACT_IMSS_SET:
		msg_id = QMI_IMSS_SET_SVC_ENABLE;
		if (!mpss_ims_encode_imss_set_disable_keep_volte_ex(!st->sms_tlv_fallback,
		    pkt, (uint32_t)sizeof(pkt), &plen)) {
			mpss_ims_quiesce_on_tx_err(st, now);
			return;
		}
		break;
	case MPSS_IMS_ACT_IMSA_BIND:
		lport = QRTR_LOCAL_PORT_IMSA;
		dnode = ctx->imsa_node;
		dport = ctx->imsa_port;
		msg_id = QMI_IMSA_BIND_SUB;
		if (!mpss_ims_encode_imsa_bind(st->sub_type, pkt, (uint32_t)sizeof(pkt), &plen)) {
			mpss_ims_quiesce_on_tx_err(st, now);
			return;
		}
		break;
	case MPSS_IMS_ACT_IMSA_PRE_REG:
	case MPSS_IMS_ACT_IMSA_POST_REG:
		lport = QRTR_LOCAL_PORT_IMSA;
		dnode = ctx->imsa_node;
		dport = ctx->imsa_port;
		msg_id = QMI_IMSA_GET_REG_STATUS;
		plen = 7U;
		break;
	case MPSS_IMS_ACT_IMSA_PRE_SVC:
	case MPSS_IMS_ACT_IMSA_POST_SVC:
		lport = QRTR_LOCAL_PORT_IMSA;
		dnode = ctx->imsa_node;
		dport = ctx->imsa_port;
		msg_id = QMI_IMSA_GET_SVC_STATUS;
		plen = 7U;
		break;
	default:
		return;
	}

	int rc = m1_send_qmi(m1_cb_qmi_tx, ctx, lport, dnode, dport, QMI_FLAG_REQ,
	    st->pending_txn, msg_id, pkt, plen);
	if (rc != 0) {
		say("mpss-ims%s:  tx err step=%s msg=0x%04x rc=%d\n",
		    st->sub_type == QMI_IMS_SUB_PRIMARY ? "" : "[sub1]",
		    mpss_ims_phase_name(st->phase), (unsigned)msg_id, rc);
		mpss_ims_quiesce_on_tx_err(st, now);
	}
}

static void
mpss_ims_quiesce_step(struct mpss_m1_ctx *ctx, uint64_t now)
{
	if (!mpss_ims_sub1_should_start(&ctx->ims)) {
		mpss_ims_quiesce_step_one(ctx, &ctx->ims, now);
		return;
	}
	/* Sequential SUB 1 (SECONDARY) quiesce shares QRTR_LOCAL_PORT_IMSS with zero extra client slot */
	mpss_ims_quiesce_step_one(ctx, &ctx->ims_sub1, now);
}

static void
mpss_ims_handle_rx(struct mpss_m1_ctx *ctx, bool is_imsa, uint32_t src_node, uint32_t src_port,
    uint8_t flags, uint16_t txn, uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len, uint64_t now)
{
	struct mpss_ims_quiesce *st = ctx->ims_sub1.inflight ? &ctx->ims_sub1 : &ctx->ims;
	const char *sub_tag = (st->sub_type == QMI_IMS_SUB_PRIMARY) ? "" : "[sub1]";

	if (!is_imsa) {
		if (!ctx->imss_found || src_node != ctx->imss_node || src_port != ctx->imss_port) {
			return;
		}
		if (flags == QMI_FLAG_IND && msg_id == QMI_IMSS_SVC_ENABLE_IND) {
			struct mpss_imss_svc_info ind;
			if (mpss_ims_parse_imss_ind(tlvs, tlv_len, &ind)) {
				st->ind_cnt++;
				if (st->ind_cnt <= 8U) {
					say("mpss-ims%s:  imss ind(0x0091 #%u) volte=%d ims_en=%d\n",
					    sub_tag, st->ind_cnt, (int)ind.volte, (int)ind.ims_en);
				}
			}
			return;
		}
	} else {
		if (!ctx->imsa_found || src_node != ctx->imsa_node || src_port != ctx->imsa_port) {
			return;
		}
	}
	if (flags != QMI_FLAG_RESP) {
		return;
	}

	enum mpss_ims_phase prev_phase = st->phase;
	bool sent_sms_off = !st->sms_tlv_fallback;
	bool parsed = false;
	uint16_t res = 1U, err = 0U;
	int32_t serr = -1;
	if (!mpss_ims_quiesce_on_rsp(st, is_imsa, txn, msg_id, tlvs, tlv_len, now,
	    &parsed, &res, &err, &serr)) {
		return;
	}

	/*
	 * Wave 22: Suppress routine OK intermediate IMS quiesce step chatter; mpss_ims_log_done()
	 * reports the full before->after summary (required by verify_mpss_live.py). Always emit
	 * any non-zero error, skip-unavail, or TLV fallback step for full failure forensics.
	 */
	switch (prev_phase) {
	case MPSS_IMS_P_IMSS_BIND:
		if (!st->imss_bound || res != 0U || err != 0U) {
			say("mpss-ims%s:  imss bind(sub=%u) %s (res=%u err=%u serr=%d)\n",
			    sub_tag, st->sub_type,
			    st->imss_bound ? "OK" : (st->skipped_unavail ? "SKIP" : "ERR"),
			    (unsigned)res, (unsigned)err, serr);
		}
		break;
	case MPSS_IMS_P_IMSS_PRE_GET:
		if (st->imss_before.res != 0U || st->imss_before.err != 0U) {
			say("mpss-ims%s:  imss get(before) res=%u err=%u serr=%d volte=%d ims_en=%d vt=%d wfc=%d sms=%d\n",
			    sub_tag, (unsigned)st->imss_before.res, (unsigned)st->imss_before.err,
			    st->imss_before.settings_err, (int)st->imss_before.volte,
			    (int)st->imss_before.ims_en, (int)st->imss_before.vt,
			    (int)st->imss_before.wfc, (int)st->imss_before.sms);
		}
		break;
	case MPSS_IMS_P_IMSA_BIND:
		if (!st->imsa_bound || res != 0U || err != 0U) {
			say("mpss-ims%s:  imsa bind(sub=%u) %s (res=%u err=%u)\n",
			    sub_tag, st->sub_type, st->imsa_bound ? "OK" : "SKIP", (unsigned)res, (unsigned)err);
		}
		break;
	case MPSS_IMS_P_IMSA_PRE_SVC:
		if (st->imsa_before.reg_err_code != 0U) {
			say("mpss-ims%s:  imsa(before) reg=%d tech=%d errc=%u svc(v=%d/t=%d sms=%d/t=%d vt=%d)\n",
			    sub_tag, st->imsa_before.reg_state, st->imsa_before.reg_tech,
			    (unsigned)st->imsa_before.reg_err_code,
			    st->imsa_before.voice_st, st->imsa_before.voice_tech,
			    st->imsa_before.sms_st, st->imsa_before.sms_tech,
			    st->imsa_before.vt_st);
		}
		break;
	case MPSS_IMS_P_IMSS_SET:
		if (!st->set_done || res != 0U || err != 0U || (sent_sms_off && st->sms_tlv_fallback)) {
			say("mpss-ims%s:  imss set(0x008F volte=1 ims_en=0%s) %s (res=%u err=%u serr=%d%s)\n",
			    sub_tag, sent_sms_off ? " sms=0" : "",
			    st->set_done ? "OK" : "ERR", (unsigned)res, (unsigned)err, serr,
			    (sent_sms_off && st->sms_tlv_fallback) ? " -> fallback_2tlv" : "");
		}
		break;
	case MPSS_IMS_P_IMSS_POST_GET:
		if (st->imss_after.res != 0U || st->imss_after.err != 0U) {
			say("mpss-ims%s:  imss get(after) res=%u err=%u serr=%d volte=%d ims_en=%d vt=%d wfc=%d sms=%d\n",
			    sub_tag, (unsigned)st->imss_after.res, (unsigned)st->imss_after.err,
			    st->imss_after.settings_err, (int)st->imss_after.volte,
			    (int)st->imss_after.ims_en, (int)st->imss_after.vt,
			    (int)st->imss_after.wfc, (int)st->imss_after.sms);
		}
		break;
	case MPSS_IMS_P_IMSA_POST_SVC:
		if (st->imsa_after.reg_err_code != 0U) {
			say("mpss-ims%s:  imsa(after) reg=%d tech=%d errc=%u svc(v=%d/t=%d sms=%d/t=%d vt=%d)\n",
			    sub_tag, st->imsa_after.reg_state, st->imsa_after.reg_tech,
			    (unsigned)st->imsa_after.reg_err_code,
			    st->imsa_after.voice_st, st->imsa_after.voice_tech,
			    st->imsa_after.sms_st, st->imsa_after.sms_tech,
			    st->imsa_after.vt_st);
		}
		break;
	default:
		(void)parsed;
		break;
	}

	if (prev_phase != MPSS_IMS_P_DONE && st->phase == MPSS_IMS_P_DONE) {
		mpss_ims_log_done(st, st->set_done ? "quiesced" :
		    (st->skipped_unavail ? "sub_unavail" : "already_disabled"));
	} else if (prev_phase != MPSS_IMS_P_FAILED && st->phase == MPSS_IMS_P_FAILED) {
		say("mpss-ims%s:  give_up at step=%s after %u retries (non-fatal)\n",
		    sub_tag, mpss_ims_phase_name(prev_phase), (unsigned)st->retries);
	}
}

/* ---- Wave-104: Zero-LUN5 Runtime QMI_PDC Guard runtime driver (svc=36, Slot 0 -> Slot 1) ---- */

static void
mpss_pdc_log_slot_done(const struct mpss_pdc_guard *st, uint8_t s)
{
	const struct mpss_pdc_feat *b = &st->before[s];
	const struct mpss_pdc_feat *a = &st->after[s];

	if (st->slot_skipped[s]) {
		say("mpss-pdc:  slot=%u skipped (unavail err=0x%x)\n", (unsigned)s, (unsigned)b->err);
		return;
	}
	say("mpss-pdc:  slot=%u %s: sel %d->%d flex %d->%d ref %d->%d car=%d fb=%u\n",
	    (unsigned)s, st->set_done[s] ? "guarded" : "already_off",
	    b->sel, a->sel, (int)b->flex, (int)a->flex, b->ref, a->ref,
	    b->car, st->refresh_fallback[s] ? 1U : 0U);
}

static void
mpss_pdc_guard_step(struct mpss_m1_ctx *ctx, uint64_t now)
{
	struct mpss_pdc_guard *st = &ctx->pdc;
	uint8_t pkt[48];
	uint32_t plen = 0U;
	uint16_t msg_id = 0U;
	enum mpss_pdc_phase prev_phase = st->phase;
	uint8_t prev_slot = st->slot_idx;
	enum mpss_pdc_action act = mpss_pdc_guard_eval(st, ctx->pdc_guard_en, ctx->pdc_found, now);

	if (act == MPSS_PDC_ACT_NONE) {
		return;
	}
	if (act == MPSS_PDC_ACT_TIMEOUT_RETRY) {
		say("mpss-pdc:  slot=%u step=%s timeout -> retry #%u in %llu ms\n",
		    (unsigned)prev_slot, mpss_pdc_phase_short((uint8_t)prev_phase),
		    (unsigned)st->retries, (unsigned long long)MPSS_PDC_RETRY_BACKOFF_MS);
		return;
	}
	if (act == MPSS_PDC_ACT_DONE_OK) {
		if (prev_slot < MPSS_PDC_MAX_SLOTS) {
			mpss_pdc_log_slot_done(st, prev_slot);
		}
		return;
	}
	if (act == MPSS_PDC_ACT_GIVE_UP) {
		say("mpss-pdc:  give_up slot=%u step=%s after %u retries (non-fatal)\n",
		    (unsigned)prev_slot, mpss_pdc_phase_short((uint8_t)prev_phase),
		    (unsigned)st->retries);
		return;
	}

	memset(pkt, 0, sizeof(pkt));
	switch (act) {
	case MPSS_PDC_ACT_PRE_GET:
	case MPSS_PDC_ACT_POST_GET:
		msg_id = QMI_PDC_GET_FEATURE;
		if (!mpss_pdc_encode_get_feature((uint32_t)st->slot_idx, st->pending_tok,
		    pkt, (uint32_t)sizeof(pkt), &plen)) {
			mpss_pdc_guard_on_tx_err(st, now);
			return;
		}
		break;
	case MPSS_PDC_ACT_SET:
		msg_id = QMI_PDC_SET_FEATURE;
		if (!mpss_pdc_encode_set_feature_disable((uint32_t)st->slot_idx, st->pending_tok,
		    !st->refresh_fallback[st->slot_idx], pkt, (uint32_t)sizeof(pkt), &plen)) {
			mpss_pdc_guard_on_tx_err(st, now);
			return;
		}
		break;
	default:
		return;
	}

	int rc = m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_PDC, ctx->pdc_node, ctx->pdc_port,
	    QMI_FLAG_REQ, st->pending_txn, msg_id, pkt, plen);
	if (rc != 0) {
		say("mpss-pdc:  tx err slot=%u step=%s msg=0x%04x rc=%d\n",
		    (unsigned)st->slot_idx, mpss_pdc_phase_short((uint8_t)st->phase),
		    (unsigned)msg_id, rc);
		mpss_pdc_guard_on_tx_err(st, now);
	}
}

static void
mpss_pdc_handle_rx(struct mpss_m1_ctx *ctx, uint32_t src_node, uint32_t src_port,
    uint8_t flags, uint16_t txn, uint16_t msg_id, const uint8_t *tlvs, uint32_t tlv_len, uint64_t now)
{
	struct mpss_pdc_guard *st = &ctx->pdc;

	if (!ctx->pdc_found || src_node != ctx->pdc_node || src_port != ctx->pdc_port) {
		return;
	}
	if (flags == QMI_FLAG_RESP) {
		enum mpss_pdc_phase prev_phase = st->phase;
		uint8_t prev_slot = st->slot_idx;
		bool prev_fb = (prev_slot < MPSS_PDC_MAX_SLOTS) ? st->refresh_fallback[prev_slot] : false;
		uint16_t res = 1U, err = 0U;
		if (!mpss_pdc_guard_on_rsp(st, txn, msg_id, tlvs, tlv_len, now, &res, &err)) {
			return;
		}
		if (res != 0U) {
			say("mpss-pdc:  slot=%u rsp msg=0x%04x res=%u err=0x%x%s\n",
			    (unsigned)prev_slot, (unsigned)msg_id, (unsigned)res, (unsigned)err,
			    (!prev_fb && prev_slot < MPSS_PDC_MAX_SLOTS && st->refresh_fallback[prev_slot]) ?
			    " -> fallback_2tlv" : "");
			if (prev_phase != MPSS_PDC_P_FAILED && st->phase == MPSS_PDC_P_FAILED) {
				say("mpss-pdc:  give_up slot=%u after %u retries (non-fatal)\n",
				    (unsigned)prev_slot, (unsigned)st->retries);
			}
		}
		return;
	}
	if (flags == QMI_FLAG_IND) {
		if (msg_id != QMI_PDC_GET_FEATURE && msg_id != QMI_PDC_SET_FEATURE) {
			static const char k_phx[] = "0123456789abcdef";
			char phex[52];
			uint32_t hlim = (tlvs != NULL) ? ((tlv_len < 24U) ? tlv_len : 24U) : 0U;
			uint32_t hp = 0U;
			for (uint32_t hi = 0U; hi < hlim && hp + 2U < sizeof(phex); hi++) {
				phex[hp++] = k_phx[tlvs[hi] >> 4];
				phex[hp++] = k_phx[tlvs[hi] & 0x0FU];
			}
			phex[hp] = '\0';
			say("mpss-pdc:  unsolicited IND msg=0x%04x len=%u hex=%s\n",
			    (unsigned)msg_id, (unsigned)tlv_len, phex[0] ? phex : "-");
			return;
		}
		enum mpss_pdc_phase prev_phase = st->phase;
		uint8_t slot = 0U;
		uint16_t err = 0xFFFFU;
		bool slot_done = false;
		bool prev_fb = (st->slot_idx < MPSS_PDC_MAX_SLOTS) ? st->refresh_fallback[st->slot_idx] : false;
		if (!mpss_pdc_guard_on_ind(st, msg_id, tlvs, tlv_len, now, &slot, &err, &slot_done)) {
			return;
		}
		if (err != QMI_PDC_ERR_NONE && err != QMI_PDC_ERR_NO_EFFECT) {
			say("mpss-pdc:  slot=%u ind msg=0x%04x step=%s err=0x%x%s\n",
			    (unsigned)slot, (unsigned)msg_id, mpss_pdc_phase_short((uint8_t)prev_phase),
			    (unsigned)err,
			    (!prev_fb && slot < MPSS_PDC_MAX_SLOTS && st->refresh_fallback[slot]) ?
			    " -> fallback_2tlv" : "");
		}
		if (slot_done && slot < MPSS_PDC_MAX_SLOTS) {
			mpss_pdc_log_slot_done(st, slot);
		}
		if (prev_phase != MPSS_PDC_P_FAILED && st->phase == MPSS_PDC_P_FAILED) {
			say("mpss-pdc:  give_up slot=%u after %u retries (non-fatal)\n",
			    (unsigned)slot, (unsigned)st->retries);
		}
	}
}

static void
mpss_m1_bb_passive_tap_rx(struct mpss_m1_ctx *ctx, uint32_t src_node, uint32_t src_port,
    const uint8_t *body, uint32_t len, uint64_t t_boot)
{
	struct mpss_qmi_sess *q = &ctx->qmi;
	struct mpss_bb_passive_obs *obs = &ctx->bb_passive;
	bool is_dms = (q->dms_found && src_node == q->dms_node && src_port == q->dms_port);
	bool is_uim = (q->uim_found && src_node == q->uim_node && src_port == q->uim_port);
	uint32_t chg = 0U;

	if ((!is_dms && !is_uim) ||
	    !mpss_m2_bb_passive_observe_rx(obs, is_dms, is_uim, body, len, &chg)) {
		return;
	}
	if ((chg & MPSS_BB_PASSIVE_CHG_DMS_ID) != 0U) {
		uint32_t prev_mask = q->dms_ok_mask;
		q->dms_ok_mask |= obs->dms_ok_mask;
		if (obs->dms_mfr[0] != '\0') {
			strlcpy(q->dms_mfr, obs->dms_mfr, sizeof(q->dms_mfr));
		}
		if (obs->dms_model[0] != '\0') {
			strlcpy(q->dms_model, obs->dms_model, sizeof(q->dms_model));
		}
		if (obs->dms_rev[0] != '\0') {
			strlcpy(q->dms_rev, obs->dms_rev, sizeof(q->dms_rev));
		}
		if ((prev_mask & 0x7U) != (q->dms_ok_mask & 0x7U)) {
			say("mpss-m1:   passive DMS id observed: ok=0x%x mfr=%s model=%s rev=%s\n",
			    q->dms_ok_mask,
			    q->dms_mfr[0] ? q->dms_mfr : "none",
			    q->dms_model[0] ? q->dms_model : "none",
			    q->dms_rev[0] ? q->dms_rev : "none");
		}
	}
	if ((chg & MPSS_BB_PASSIVE_CHG_DMS_OP) != 0U) {
		int32_t prev_op = q->dms_op_mode;
		q->dms_op_mode = obs->dms_op_mode;
		q->dms_ok_mask |= (1U << 3);
		if (obs->dms_has_offline_reason) {
			ctx->dms_offline_reason = obs->dms_offline_reason;
		}
		if (obs->dms_has_hw_restricted) {
			ctx->dms_hw_restricted = obs->dms_hw_restricted;
		}
		redwood_gps_on_dms_op_mode(q->dms_op_mode);
		if (prev_op != q->dms_op_mode) {
			uint8_t dflags = (len >= 1U) ? body[0] : 0U;
			uint16_t dmsg = (len >= 5U) ? m2_le16(body + 3U) : 0U;
			ctx->dms_transitions++;
			if (q->dms_op_mode == 0 || prev_op == 0) {
				say("mpss-m1:   passive DMS op_mode %d(%s) -> %d(%s) (+%llu ms, f=%u msg=0x%04x)\n",
				    prev_op, mpss_m1_dms_op_name(prev_op),
				    q->dms_op_mode, mpss_m1_dms_op_name(q->dms_op_mode),
				    (unsigned long long)(now_ms() - t_boot),
				    (unsigned)dflags, (unsigned)dmsg);
			}
		}
	}
	if ((chg & MPSS_BB_PASSIVE_CHG_UIM_SLOTS) != 0U) {
		q->uim_ok_mask |= (1U << 0);
		strlcpy(q->uim_slots, obs->uim_slots, sizeof(q->uim_slots));
	}
	if ((chg & MPSS_BB_PASSIVE_CHG_UIM_CARDS) != 0U) {
		q->uim_ok_mask |= (1U << 1);
		if (obs->uim_cards[0] != '\0') {
			strlcpy(q->uim_cards, obs->uim_cards, sizeof(q->uim_cards));
		}
		if (ctx->m2.uim.active && obs->uim_card_valid) {
			/*
			 * Re-parse the live SDU directly into ctx->m2.uim.card so real USIM AIDs
			 * are retained in private kernel RAM for 0x0038 hot-swap provisioning while
			 * obs->uim_card and exported m2_stats remain strictly zero-AID/zero-PII.
			 */
			struct mpss_m2_uim_card_status live_card;
			bool have_live = false;
			if (len >= 7U) {
				uint16_t msg_id = m2_le16(body + 3U);
				uint16_t tlv_len = m2_le16(body + 5U);
				bool is_ind = (msg_id == QMI_UIM_STATUS_CHANGE_IND && body[0] == QMI_FLAG_IND);
				if ((uint32_t)tlv_len <= len - 7U &&
				    mpss_m2_uim_parse_card_status(body + 7U, tlv_len, is_ind, &live_card)) {
					have_live = true;
				}
			}
			const struct mpss_m2_uim_card_status *use_card = have_live ? &live_card : &obs->uim_card;
			struct mpss_m2_uim_state *u = &ctx->m2.uim;
			uint8_t prev_s0 = u->card.slot0_card_state, prev_s1 = u->card.slot1_card_state;
			uint16_t prev_g0 = u->card.idx_gw_pri, prev_g1 = u->card.idx_gw_sec;
			uint8_t prev_a0 = u->card.slot0_first_usim.app_state;
			uint8_t prev_a1 = u->card.slot1_first_usim.app_state;
			uint32_t prev_re = u->hotswap_rearm_cnt;
			mpss_m2_uim_note_card_status(u, use_card);
			u->status_rx_cnt++;
			if (len >= 1U && body[0] == QMI_FLAG_IND) {
				u->ind_rx_cnt++;
			}
			if (prev_s0 != use_card->slot0_card_state || prev_s1 != use_card->slot1_card_state ||
			    prev_g0 != use_card->idx_gw_pri || prev_g1 != use_card->idx_gw_sec ||
			    prev_a0 != use_card->slot0_first_usim.app_state ||
			    prev_a1 != use_card->slot1_first_usim.app_state ||
			    prev_re != u->hotswap_rearm_cnt) {
				say("mpss-m2:   UIM passive %s cards=%u s0=%u/a%u s1=%u/a%u gw=0x%04x/0x%04x rearm=%u\n",
				    (len >= 1U && body[0] == QMI_FLAG_IND) ? "IND" : "CARD",
				    use_card->num_cards,
				    use_card->slot0_card_state, use_card->slot0_first_usim.app_state,
				    use_card->slot1_card_state, use_card->slot1_first_usim.app_state,
				    use_card->idx_gw_pri, use_card->idx_gw_sec,
				    u->hotswap_rearm_cnt);
			}
			mpss_m2_uim_maybe_provision(ctx);
		}
	}
}

static void
mpss_m1_qrtr_handle(struct mpss_m1_ctx *ctx, const uint8_t *data, uint32_t len, uint64_t t_boot)
{
	struct mpss_gl_ctx *g = &ctx->gl;
	struct mpss_qmi_sess *q = &ctx->qmi;
	struct mpss_qrtr_hdr h;

	if (len < (uint32_t)sizeof(h)) {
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
		struct mpss_qrtr_ctrl res = { .cmd = QRTR_PKT_RESUME_TX, .w = { local_node, h.dst_port, 0U, 0U } };
		(void)qrtr_send_try(ctx, QRTR_PKT_RESUME_TX, h.dst_port, h.src_node, h.src_port,
		    &res, (uint32_t)sizeof(res));
	}

	const uint8_t *body = data + sizeof(h);
	if (h.type == QRTR_PKT_DATA && h.dst_port != QRTR_PORT_CTRL) {
		/* M3 virtual baseband bridge QMUX client ports [0x4100, 0x4100 + MAX_CLIENTS) */
		if (ctx->bb_bridge_active &&
		    h.dst_port >= HAKIOS_BB_QRTR_PORT_BASE &&
		    h.dst_port < HAKIOS_BB_QRTR_PORT_BASE + HAKIOS_BB_MAX_CLIENTS) {
			mpss_m1_bb_passive_tap_rx(ctx, h.src_node, h.src_port, body, h.size, t_boot);
			(void)hakios_bb_bridge_qrtr_rx(h.dst_port, h.src_node, h.src_port, body, h.size);
			return;
		}
		/* TFTP svc 4096 uses raw RFC 1350 datagrams (NOT QMI 7-byte framing!) */
		if (h.dst_port >= QRTR_LOCAL_PORT_TFTP_BASE &&
		    h.dst_port < QRTR_LOCAL_PORT_TFTP_BASE + QRTR_LOCAL_PORT_TFTP_COUNT) {
			hakios_tftp_rx(&ctx->tftp, h.dst_port, h.src_node, h.src_port, body, h.size);
			return;
		}
		if (h.size < 7U) {
			return;
		}
		uint8_t flags = body[0];
		uint16_t txn = (uint16_t)body[1] | ((uint16_t)body[2] << 8);
		uint16_t msg_id = (uint16_t)body[3] | ((uint16_t)body[4] << 8);
		uint16_t tlv_len = (uint16_t)body[5] | ((uint16_t)body[6] << 8);
		if ((uint32_t)tlv_len > h.size - 7U) {
			return;
		}
		const uint8_t *tlvs = body + 7U;
		if (h.dst_port == QRTR_LOCAL_PORT_DMS && flags == QMI_FLAG_RESP) {
			mpss_m1_handle_dms_resp(ctx, txn, msg_id, tlvs, tlv_len, t_boot);
		} else if (h.dst_port == QRTR_LOCAL_PORT_UIM) {
			if (ctx->m2_enabled || ctx->bb_bridge_active) {
				mpss_m2_uim_handle_rx(ctx, h.src_node, h.src_port, flags, txn, msg_id, tlvs, tlv_len);
			} else if (flags == QMI_FLAG_RESP) {
				qmi_handle_uim_resp(q, msg_id, tlvs, tlv_len);
			}
		} else if (h.dst_port == QRTR_LOCAL_PORT_NAS && ctx->m2_enabled) {
			mpss_m2_nas_handle_rx(ctx, h.src_node, h.src_port, flags, txn, msg_id, tlvs, tlv_len);
		} else if (h.dst_port == QRTR_LOCAL_PORT_SSCTL && msg_id == QMI_SSCTL_SHUTDOWN_REQ) {
			if (flags == QMI_FLAG_RESP) {
				q->ssctl_resp_rx = true;
			} else if (flags == QMI_FLAG_IND) {
				q->ssctl_ind_rx = true;
			}
		} else if (h.dst_port == QRTR_LOCAL_PORT_PDMAP && flags == QMI_FLAG_REQ) {
			qmi_handle_pdmap_req(g, q, h.src_node, h.src_port, txn, msg_id, tlvs, tlv_len);
		} else if (h.dst_port == QRTR_LOCAL_PORT_RMTFS && flags == QMI_FLAG_REQ) {
			mpss_m1_rmtfs_handle_req(&ctx->rmtfs, h.src_node, h.src_port, txn, msg_id, tlvs, tlv_len);
		} else if (h.dst_port == QRTR_LOCAL_PORT_DHMS && flags == QMI_FLAG_REQ) {
			mpss_m1_dhms_handle_req(&ctx->dhms, h.src_node, h.src_port, txn, msg_id, tlvs, tlv_len);
		} else if (h.dst_port == QRTR_LOCAL_PORT_SSREQ && flags == QMI_FLAG_REQ) {
			uint64_t now_ss = now_ms();
			ctx->ssreq.rx_elapsed_ms = (now_ss >= t_boot) ? (now_ss - t_boot) : 0ULL;
			mpss_m1_ssreq_handle_req(&ctx->ssreq, h.src_node, h.src_port, txn, msg_id, tlvs, tlv_len);
		} else if (h.dst_port == QRTR_LOCAL_PORT_SERVREG) {
			mpss_m1_servreg_handle_rx(&ctx->servreg, h.src_node, h.src_port, flags, msg_id, tlvs, tlv_len);
		} else if (h.dst_port == QRTR_LOCAL_PORT_IPA && ctx->ipa_hw_started) {
			(void)hakios_ipa_on_qmi_msg(h.src_node, h.src_port, body, h.size);
		} else if (h.dst_port == QRTR_LOCAL_PORT_DPM) {
			mpss_m4_dpm_handle_rx(ctx, flags, msg_id, tlvs, tlv_len);
		} else if (h.dst_port == QRTR_LOCAL_PORT_WDA) {
			mpss_m4_smoke_handle_wda_rx(ctx, flags, msg_id, tlvs, tlv_len, now_ms());
		} else if (h.dst_port == QRTR_LOCAL_PORT_WDS) {
			mpss_m4_smoke_handle_wds_rx(ctx, flags, msg_id, tlvs, tlv_len, now_ms());
		} else if (h.dst_port == RW_GPS_QRTR_LOCAL_PORT) {
			redwood_gps_on_qmi_rx(h.src_node, h.src_port, body, h.size, now_ms());
		} else if (h.dst_port == QRTR_LOCAL_PORT_IMSS) {
			mpss_ims_handle_rx(ctx, false, h.src_node, h.src_port, flags, txn, msg_id, tlvs, tlv_len, now_ms());
		} else if (h.dst_port == QRTR_LOCAL_PORT_IMSA) {
			mpss_ims_handle_rx(ctx, true, h.src_node, h.src_port, flags, txn, msg_id, tlvs, tlv_len, now_ms());
		} else if (h.dst_port == QRTR_LOCAL_PORT_PDC) {
			mpss_pdc_handle_rx(ctx, h.src_node, h.src_port, flags, txn, msg_id, tlvs, tlv_len, now_ms());
		}
		return;
	}

	struct mpss_qrtr_ctrl ctrl;
	memset(&ctrl, 0, sizeof(ctrl));
	memcpy(&ctrl, body, m1_min_u32(h.size, (uint32_t)sizeof(ctrl)));
	switch (ctrl.cmd) {
	case QRTR_PKT_HELLO:
		if (q->hellos++ == 0U) {
			struct mpss_qrtr_ctrl hi = { .cmd = QRTR_PKT_HELLO };
			if (qrtr_send(g, QRTR_PKT_HELLO, QRTR_PORT_CTRL, h.src_node, QRTR_PORT_CTRL,
			    &hi, (uint32_t)sizeof(hi)) == 0) {
				q->hello_sent = true;
			}
		}
		mpss_m1_announce_servers(ctx, h.src_node, true);
		break;
	case QRTR_PKT_NEW_SERVER: {
		uint32_t svc = ctrl.w[0], inst = ctrl.w[1], node = ctrl.w[2], port = ctrl.w[3];
		uint32_t ver = inst & 0xFFU, idx = inst >> 8;
		q->svcs++;
		/* Wave 22: Per-service QRTR NEW_SERVER spam omitted; core/tftp/ipa summary + M3 ready report readiness. */
		redwood_gps_on_qrtr_server(svc, inst, node, port);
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
		} else if (svc == QMI_SVC_SERVREG && !ctx->servreg.found &&
		    (idx == QMI_SERVREG_MPSS_INST || idx == 0U)) {
			ctx->servreg.found = true;
			ctx->servreg.node = node;
			ctx->servreg.port = port;
		} else if (svc == QMI_SVC_NAS) {
			q->nas_found = true;
			if (!ctx->m2.nas.found || (node == 0U && ctx->m2.nas.node != 0U)) {
				ctx->m2.nas.found = true;
				ctx->m2.nas.node = node;
				ctx->m2.nas.port = port;
			}
		} else if (svc == QMI_SVC_DPM_M4 && node == 0U && !ctx->dpm_found) {
			ctx->dpm_found = true;
			ctx->dpm_node = node;
			ctx->dpm_port = port;
			mpss_m4_smoke_sync_stats(ctx);
		} else if (svc == QMI_SVC_WDA_M4 && node == 0U && !ctx->wda_found) {
			ctx->wda_found = true;
			ctx->wda_node = node;
			ctx->wda_port = port;
			mpss_m4_smoke_sync_stats(ctx);
		} else if (svc == QMI_SVC_WDS_M4 && node == 0U && !ctx->wds_found) {
			ctx->wds_found = true;
			ctx->wds_node = node;
			ctx->wds_port = port;
			mpss_m4_smoke_sync_stats(ctx);
		} else if (svc == QMI_SVC_IMSS && node == 0U && !ctx->imss_found) {
			ctx->imss_found = true;
			ctx->imss_node = node;
			ctx->imss_port = port;
		} else if (svc == QMI_SVC_IMSA && node == 0U && !ctx->imsa_found) {
			ctx->imsa_found = true;
			ctx->imsa_node = node;
			ctx->imsa_port = port;
		} else if (svc == QMI_SVC_PDC && node == 0U && !ctx->pdc_found) {
			ctx->pdc_found = true;
			ctx->pdc_node = node;
			ctx->pdc_port = port;
		}
		if (mpss_m4_ipa_is_mpss_qmi_server(ctx->ipa_hw_started, svc, inst, node)) {
			ctx->ipa_mpss_found = true;
			ctx->ipa_mpss_node = node;
			ctx->ipa_mpss_port = port;
			hakios_ipa_on_mpss_qmi_server(node, port, true);
		}
		if (mpss_m2_bb_should_forward_server(ctx->bb_bridge_active, node)) {
			hakios_bb_bridge_server_new(svc, inst, node, port);
		}
		break;
	}
	case QRTR_PKT_DEL_SERVER: {
		uint32_t svc = ctrl.w[0], node = ctrl.w[2], port = ctrl.w[3];
		if (ctx->ipa_hw_started && svc == QMI_SVC_IPA && ctx->ipa_mpss_found &&
		    node == ctx->ipa_mpss_node && port == ctx->ipa_mpss_port) {
			ctx->ipa_mpss_found = false;
			say("mpss-ipa:  MPSS QMI IPA server offline (%u:%u)\n", node, port);
			hakios_ipa_on_mpss_qmi_server(node, port, false);
		}
		if (svc == QMI_SVC_DPM_M4 && ctx->dpm_found && node == ctx->dpm_node && port == ctx->dpm_port) {
			ctx->dpm_found = false;
			ctx->dpm_open_sent = false;
			ctx->dpm_opened = false;
			mpss_m4_smoke_sync_stats(ctx);
		}
		if (svc == QMI_SVC_WDA_M4 && ctx->wda_found && node == ctx->wda_node && port == ctx->wda_port) {
			ctx->wda_found = false;
			mpss_m4_smoke_sync_stats(ctx);
		}
		if (svc == QMI_SVC_WDS_M4 && ctx->wds_found && node == ctx->wds_node && port == ctx->wds_port) {
			ctx->wds_found = false;
			mpss_m4_smoke_sync_stats(ctx);
		}
		if (svc == QMI_SVC_IMSS && ctx->imss_found && node == ctx->imss_node && port == ctx->imss_port) {
			ctx->imss_found = false;
		}
		if (svc == QMI_SVC_IMSA && ctx->imsa_found && node == ctx->imsa_node && port == ctx->imsa_port) {
			ctx->imsa_found = false;
		}
		if (svc == QMI_SVC_PDC && ctx->pdc_found && node == ctx->pdc_node && port == ctx->pdc_port) {
			ctx->pdc_found = false;
		}
		if (mpss_m2_bb_should_forward_server(ctx->bb_bridge_active, node)) {
			hakios_bb_bridge_server_del(svc, node, port);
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
		if (q->lookups <= 24U || svc == QMI_SVC_RMTFS || svc == QMI_SVC_PD_MAPPER ||
		    svc == QMI_SVC_DHMS || svc == QMI_SVC_SSREQ || svc == QMI_SVC_TFTP) {
			say("mpss-m1:   QRTR NEW_LOOKUP svc=%u inst=0x%x\n", svc, inst);
		}
		break;
	}
	case QRTR_PKT_DEL_CLIENT: {
		uint32_t cnode = ctrl.w[0], cport = ctrl.w[1];
		/*
		 * Do NOT reclaim RMTFS caller handles on per-port DEL_CLIENT: MPSS fs_rmts_pm
		 * closes its ephemeral OPEN port immediately after receiving caller_id and reuses
		 * caller_id from other QRTR ports for ALLOC_BUFF / RW_IOVEC. RMTFS handles are
		 * only released on explicit QMI_RMTFS_CLOSE, whole-node QRTR_PKT_BYE, or SSR.
		 */
		uint32_t tftp_act = 0U, tftp_perr = 0U, tftp_mat = 0U;
		m1_tftp_count_state(&ctx->tftp, &tftp_act, &tftp_perr, cnode, cport, &tftp_mat);
		if (mpss_tftp_peer_owns_all_active(tftp_act, tftp_mat)) {
			hakios_tftp_reset_sessions(&ctx->tftp);
			mpss_tftp_guard_reset_backoff(&ctx->tftp_guard);
			ctx->tftp_guard.peer_resets++;
			say("mpss-m1:   QRTR DEL_CLIENT %u:%u -> flushed %u orphaned TFTP session(s)\n",
			    cnode, cport, tftp_mat);
		}
		break;
	}
	case QRTR_PKT_BYE: {
		uint32_t bnode = h.src_node;
		uint32_t reaped = mpss_m1_rmtfs_on_peer_gone(&ctx->rmtfs, bnode, 0U, true);
		uint32_t tftp_act = 0U, tftp_perr = 0U;
		m1_tftp_count_state(&ctx->tftp, &tftp_act, &tftp_perr, 0U, 0U, NULL);
		if (bnode == 0U && (tftp_act > 0U || tftp_perr > 0U)) {
			hakios_tftp_reset_sessions(&ctx->tftp);
			mpss_tftp_guard_reset_backoff(&ctx->tftp_guard);
			ctx->tftp_guard.peer_resets++;
		}
		if (bnode == 0U) {
			q->hello_sent = false;
		}
		say("mpss-m1:   QRTR BYE from node %u (rmtfs_reaped=%u tftp_flushed=%u/%u)\n",
		    bnode, reaped, (bnode == 0U) ? tftp_act : 0U, (bnode == 0U) ? tftp_perr : 0U);
		break;
	}
	default:
		break;
	}
}

static void
mpss_m1_sync_stats(const struct mpss_m1_ctx *ctx, const char *state, uint32_t keep, uint32_t ssr_max,
    uint32_t ssr_crashes, uint32_t ssr_restarts, uint64_t boot_ms, uint64_t up_ms,
    bool efs_ready, uint32_t proxy_held, bool handover_seen, int32_t ready_ms, bool fatal,
    const char *crash_buf)
{
	lck_mtx_lock(&modem_l1_lock);
	strlcpy(m1_stats.state, state, sizeof(m1_stats.state));
	m1_stats.keep = keep;
	m1_stats.ssr_max = ssr_max;
	m1_stats.ssr_crashes = ssr_crashes;
	m1_stats.ssr_restarts = ssr_restarts;
	m1_stats.boot_ms = boot_ms;
	m1_stats.up_ms = up_ms;
	m1_stats.efs_ready = efs_ready;
	m1_stats.proxy_held_mask = proxy_held;
	m1_stats.handover_seen = handover_seen;
	if (ctx != NULL) {
		m1_stats.dms_op_mode = ctx->qmi.dms_op_mode;
		m1_stats.dms_transitions = ctx->dms_transitions;
		m1_stats.dms_polls = ctx->dms_polls;
		m1_stats.dms_offline_reason = ctx->dms_offline_reason;
		m1_stats.dms_hw_restricted = ctx->dms_hw_restricted;
		m1_stats.tftp = ctx->tftp.stats;
		m1_stats.tftp_notfound = ctx->tftp_nf_prev + ctx->tftp_log_flt.notfound_total;
		if (efs_ready && hakios_bb_efs_ready()) {
			struct hakios_efs_status es;
			hakios_bb_efs_get_status(&es);
			m1_stats.efs_verify_ok = es.verify_ok;
		}
		m1_stats.dhms_arena_sz = ctx->dhms.arena_sz;
		m1_stats.dhms_used = ctx->dhms.used_bytes;
		m1_stats.dhms_slabs = ctx->dhms.active_slabs;
		m1_stats.dhms_queries = ctx->dhms.query_cnt;
		m1_stats.dhms_allocs = ctx->dhms.alloc_cnt;
		m1_stats.dhms_frees = ctx->dhms.free_cnt;
		m1_stats.rmtfs_opens = ctx->rmtfs.opens;
		m1_stats.rmtfs_allocs = ctx->rmtfs.allocs;
		m1_stats.rmtfs_rd_ops = ctx->rmtfs.rd_ops;
		m1_stats.rmtfs_wr_ops = ctx->rmtfs.wr_ops;
		m1_stats.rmtfs_errs = ctx->rmtfs.errs;
		m1_stats.rmtfs_rd_bytes = ctx->rmtfs.rd_bytes;
		m1_stats.rmtfs_wr_bytes = ctx->rmtfs.wr_bytes;
		m1_stats.ssreq_rx = ctx->ssreq.rx_cnt;
		m1_stats.ssreq_periph = ctx->ssreq.periph_restart_cnt;
		m1_stats.servreg_reg = ctx->servreg.registered;
		m1_stats.servreg_ind = ctx->servreg.ind_cnt;
		m1_stats.servreg_ack = ctx->servreg.ack_cnt;
		m1_stats.servreg_state = ctx->servreg.pd_state;
		m1_stats.ims_phase = (uint8_t)ctx->ims.phase;
		m1_stats.ims_en_before = ctx->ims.imss_before.ims_en;
		m1_stats.ims_en_after = ctx->ims.imss_after.ims_en;
		m1_stats.ims_volte_before = ctx->ims.imss_before.volte;
		m1_stats.ims_volte_after = ctx->ims.imss_after.volte;
		m1_stats.ims_reg_before = ctx->ims.imsa_before.reg_state;
		m1_stats.ims_reg_after = ctx->ims.imsa_after.reg_state;
		m1_stats.ims_retries = ctx->ims.retries;
		m1_stats.sub1_ims_phase = (uint8_t)ctx->ims_sub1.phase;
		m1_stats.sub1_ims_en_before = ctx->ims_sub1.imss_before.ims_en;
		m1_stats.sub1_ims_en_after = ctx->ims_sub1.imss_after.ims_en;
		m1_stats.sub1_ims_skipped = ctx->ims_sub1.skipped_unavail ? 1U : 0U;
		m1_stats.ssr_total_restarts = ctx->ssr_tr.total_restarts;
		m1_stats.ssr_healthy_resets = ctx->ssr_tr.healthy_resets;
		m1_stats.proxy_fallback = ctx->proxy_tr.fallback_dropped;
		m1_stats.proxy_drop_retries = ctx->proxy_tr.drop_retries;
		m1_stats.proxy_ce0_brackets = ctx->proxy_tr.ce0_shutdown_brackets;
		m1_stats.efs_fsg_ro = ctx->efs_fsg_ro_locked;
		m1_stats.efs_rollbacks = ctx->rmtfs.efs_rollbacks;
		m1_stats.efs_rb_err = ctx->rmtfs.efs_rollback_errs;
		m1_stats.efs_fsg_ro_rejects = ctx->rmtfs.fsg_ro_rejects;
		m1_stats.gl_starve_recov = ctx->gl_starve.starve_recoveries;
		m1_stats.gl_stale_evict = ctx->gl_starve.stale_tx_evictions;

		/* Populate Wave 7-12 zero-PII idle-power, DSDS SUB 1, SSR, leak & EFS/GLINK guard snapshot */
		struct mpss_m2_selfcheck hsnap;
		uint32_t tftp_act = 0U, tftp_perr = 0U;
		memset(&hsnap, 0, sizeof(hsnap));
		m1_tftp_count_state(&ctx->tftp, &tftp_act, &tftp_perr, 0U, 0U, NULL);
		hsnap.valid = true;
		hsnap.glink_open = ctx->gl.open;
		hsnap.glink_broken = ctx->gl.broken;
		hsnap.dark_backoff = ctx->last_dark_backoff;
		hsnap.ipa_dark_idle = ctx->ipa_pm.dark_idle;
		hsnap.handover_seen = handover_seen;
		hsnap.proxy_fallback = ctx->proxy_tr.fallback_dropped;
		hsnap.ims_quiesce_en = ctx->ims_quiesce_en ? 1U : 0U;
		hsnap.sub1_phase = (uint8_t)ctx->ims_sub1.phase;
		hsnap.sub1_ims_before = ctx->ims_sub1.imss_before.ims_en;
		hsnap.sub1_ims_after = ctx->ims_sub1.imss_after.ims_en;
		hsnap.sub1_skipped = ctx->ims_sub1.skipped_unavail ? 1U : 0U;
		hsnap.proxy_held_mask = proxy_held;
		hsnap.proxy_drop_retries = ctx->proxy_tr.drop_retries;
		hsnap.ce0_brackets = ctx->proxy_tr.ce0_shutdown_brackets;
		hsnap.ssr_crashes = ssr_crashes;
		hsnap.ssr_total_restarts = ctx->ssr_tr.total_restarts;
		hsnap.ssr_healthy_resets = ctx->ssr_tr.healthy_resets;
		hsnap.gl_rx_qlen = ctx->gl.rx_qlen;
		hsnap.gl_partial_cnt = ctx->gl_partial_active;
		hsnap.gl_stale_tx_cnt = ctx->gl_stale_tx_active;
		hsnap.gl_reaps_reconn = ctx->gl.partial_reap_cnt + ctx->gl.ch_reconnects;
		hsnap.rmtfs_open = ctx->rmtfs.open_active;
		hsnap.rmtfs_reaps = ctx->rmtfs.peer_reaps + ctx->rmtfs.reconnects;
		hsnap.tftp_active = tftp_act;
		hsnap.tftp_pend_err = tftp_perr;
		hsnap.tftp_stall_resets = ctx->tftp_guard.stalled_resets + ctx->tftp_guard.peer_resets;
		hsnap.efs_fsg_ro = ctx->efs_fsg_ro_locked;
		hsnap.efs_rollbacks = ctx->rmtfs.efs_rollbacks;
		hsnap.efs_rb_err = ctx->rmtfs.efs_rollback_errs;
		hsnap.efs_fsg_ro_rejects = ctx->rmtfs.fsg_ro_rejects;
		hsnap.gl_starve_recov = ctx->gl_starve.starve_recoveries;
		hsnap.gl_stale_evict = ctx->gl_starve.stale_tx_evictions;

		/* Mirror key counters into hw.nx789j_mpss_stats and hw.nx789j_mpss_m2 */
		l2_stats.mode = ctx->m2_enabled ? 6U : 5U;
		if (ctx->m2_enabled || ctx->bb_bridge_active) {
			m2_stats = ctx->m2;
			mpss_pdc_fill_snap(&ctx->pdc, ctx->pdc_guard_en, &m2_stats.pdc);
			memset(m2_stats.uim.card.gw_pri_app.aid, 0, sizeof(m2_stats.uim.card.gw_pri_app.aid));
			memset(m2_stats.uim.card.gw_sec_app.aid, 0, sizeof(m2_stats.uim.card.gw_sec_app.aid));
			memset(m2_stats.uim.card.slot0_first_usim.aid, 0, sizeof(m2_stats.uim.card.slot0_first_usim.aid));
			memset(m2_stats.uim.card.slot1_first_usim.aid, 0, sizeof(m2_stats.uim.card.slot1_first_usim.aid));
		}
		m2_stats.health = hsnap;
		strlcpy(l2_stats.state, state, sizeof(l2_stats.state));
		l2_stats.ready_ms = ready_ms;
		l2_stats.smp2p_fatal = fatal;
		l2_stats.glink_open = ctx->gl.open;
		l2_stats.qrtr_hellos = ctx->qmi.hellos;
		l2_stats.qrtr_svcs = ctx->qmi.svcs;
		l2_stats.qrtr_lookups = ctx->qmi.lookups;
		l2_stats.pd_reqs = ctx->qmi.pd_reqs;
		l2_stats.pd_hits = ctx->qmi.pd_hits;
		l2_stats.rmtfs_opens = ctx->rmtfs.opens;
		l2_stats.rmtfs_allocs = ctx->rmtfs.allocs;
		l2_stats.rmtfs_rd_ops = ctx->rmtfs.rd_ops;
		l2_stats.rmtfs_wr_ops = ctx->rmtfs.wr_ops;
		l2_stats.rmtfs_rd_bytes = ctx->rmtfs.rd_bytes;
		l2_stats.rmtfs_wr_bytes = ctx->rmtfs.wr_bytes;
		l2_stats.dms_found = ctx->qmi.dms_found;
		l2_stats.uim_found = ctx->qmi.uim_found;
		l2_stats.nas_found = ctx->qmi.nas_found;
		l2_stats.dms_ok_mask = ctx->qmi.dms_ok_mask;
		l2_stats.dms_op_mode = ctx->qmi.dms_op_mode;
		strlcpy(l2_stats.dms_mfr, ctx->qmi.dms_mfr, sizeof(l2_stats.dms_mfr));
		strlcpy(l2_stats.dms_model, ctx->qmi.dms_model, sizeof(l2_stats.dms_model));
		strlcpy(l2_stats.dms_rev, ctx->qmi.dms_rev, sizeof(l2_stats.dms_rev));
		l2_stats.uim_ok_mask = ctx->qmi.uim_ok_mask;
		strlcpy(l2_stats.uim_slots, ctx->qmi.uim_slots, sizeof(l2_stats.uim_slots));
		strlcpy(l2_stats.uim_cards, ctx->qmi.uim_cards, sizeof(l2_stats.uim_cards));
	}
	if (crash_buf != NULL) {
		strlcpy(m1_stats.crash_reason, crash_buf, sizeof(m1_stats.crash_reason));
		strlcpy(l2_stats.crash_reason, crash_buf, sizeof(l2_stats.crash_reason));
	}
	lck_mtx_unlock(&modem_l1_lock);
}

/* Notify ADSP QMI SSCTL v2 (service 43) of MPSS lifecycle transitions so ADSP tears down
 * its peer MPSS<->ADSP GLINK channels cleanly before MPSS SSR reboot (avoids glink_channel_migration assert). */
static __attribute__((noinline)) void
mpss_m1_notify_adsp_ssr(uint32_t event, bool forced, uint32_t wait_ms, bool *used_out)
{
	static uint16_t adsp_ssctl_txn;
	static const char *const k_evt_names[4] = {
		"BEFORE_POWERUP", "AFTER_POWERUP", "BEFORE_SHUTDOWN", "AFTER_SHUTDOWN"
	};
	uint32_t node = 0U, port = 0U;
	uint8_t pkt[40];
	uint32_t len = 0U;

	if (event > MPSS_SSCTL_EVT_AFTER_SHUTDOWN) {
		return;
	}
	if (!redwood_adsp_qrtr_find(QMI_SVC_SSCTL, &node, &port)) {
		return;
	}
	uint16_t txn = ++adsp_ssctl_txn;
	if (txn == 0U) {
		txn = ++adsp_ssctl_txn;
	}
	if (!mpss_m1_encode_ssctl_subsys_event(txn, "modem", event, forced,
	    pkt, (uint32_t)sizeof(pkt), &len)) {
		return;
	}
	int rc = redwood_adsp_qrtr_send(QRTR_LOCAL_PORT_ADSP_SSCTL, node, port, pkt, len);
	if (used_out != NULL) {
		*used_out = true;
	}
	if (rc != 0) {
		say("mpss-m1:   ADSP SSCTL notify modem %s (driven=%s -> %u:%u len=%u rc=%d)\n",
		    k_evt_names[event], forced ? "FORCED" : "GRACEFUL", node, port, len, rc);
	}
	if (rc == 0 && wait_ms > 0U) {
		sleep_ms(wait_ms);
	}
}

static __attribute__((noinline)) void
mpss_m1_run(const struct hakios_soc_facts *soc, uint32_t mode)
{
	uint64_t lowdma = 0ULL, stage_base = 0ULL, rmtfs_pa = 0ULL;
	uint64_t memshare_pa = 0ULL, memshare_sz = 0ULL;
	uint32_t lowdma_mb = 128U;
	uint32_t keep = MPSS_M1_DEFAULT_KEEP;
	uint32_t timeout_s = MPSS_M1_DEFAULT_TIMEOUT_S;
	uint32_t ssr_max = MPSS_M1_DEFAULT_SSR_MAX;
	uint32_t dms_poll_s = MPSS_M1_DEFAULT_DMS_POLL_S;
	uint32_t nas_poll_s = MPSS_M2_DEFAULT_NAS_POLL_S;
	uint32_t uim_prov = 0U;
	bool uim_prov_set = false;
	uint32_t dms_online = 0U;
	uint32_t bb_ipa_arg = 0U;
	uint32_t bb_ipa_pm = 1U;
	/*
	 * Wave-105c: Default bb_ims_quiesce=0 (keep bb_ims_quiesce=1 opt-in via boot-arg).
	 * On SM8750 (MPSS.DE.7.0), Modem ims_task runs in HYBRID DCM mode (requires Android
	 * QMI_IMS_DCM imsdatadaemon), so it never brings up a competing pdp_ip1 PDN or installs
	 * qpdplnet port-5060 DL filters on iOS. Conversely, sending IMSS 0x008F (ims_en=0)
	 * causes CU/CMCC carrier_policy.xml <volte_enabled/> to evaluate false, locking
	 * PolicyMan voice_domain_pref=0 (CS_ONLY, mandatory=true) and cmsds_nr5g VONR=0,
	 * triggering a 15-29s 5G NR SA -> LTE CM 1110 / LIMITED_REGIONAL service drop.
	 */
	uint32_t bb_ims_quiesce = 0U;
	uint32_t bb_pdc_guard = 1U;
	uint32_t assign_en = 1U, rails_en = 1U, allow_again = 0U, dadawifi = 0U, dadampss = 0U;
	bool m2_en = (mode == 6U);
	bool bb_bridge = hakios_bb_bridge_enabled();
	bool ipa_en = false;
	uint32_t smem_sz = (soc != NULL && soc->smem_size != 0) ? (uint32_t)soc->smem_size : 0x200000U;
	uint64_t smem_pa = (soc != NULL && soc->smem_phys != 0) ? soc->smem_phys : 0x81D00000ULL;
	uint64_t ipcc_pa = (soc != NULL && soc->ipcc_phys != 0) ? soc->ipcc_phys : NX_IPCC_DEFAULT_PHYS;
	struct mpss_iomap smem_map = { 0 }, tcsr_map = { 0 }, ipcc_map = { 0 }, rmtfs_map = { 0 };
	vm_offset_t smem_va = 0, tcsr_va = 0, ipcc_va = 0;
	struct mpss_m1_ctx *ctx = NULL;
	char part[16] = { 0 };
	static char crash_buf[256];
	crash_buf[0] = '\0';
	bool efs_ready = false, rmtfs_assigned = false, rails_voted = false, dsm_assigned = false;
	bool adsp_ssctl_used = false;
	uint32_t smp2p_out_off = 0U;
	bool smp2p_agreed = false, smp2p_racks = false, smp2p_acked = false;
	uint64_t t_m1_start = now_ms();
	int32_t last_ready_ms = -1;
	bool last_fatal = false;

	__atomic_store_n(&mpss_m1_stop_req, 0U, __ATOMIC_RELEASE);

	(void)PE_parse_boot_argn("mpss_keep", &keep, sizeof(keep));
	(void)PE_parse_boot_argn("mpss_probe_timeout", &timeout_s, sizeof(timeout_s));
	if (timeout_s < MPSS_M1_MIN_TIMEOUT_S) {
		timeout_s = MPSS_M1_MIN_TIMEOUT_S;
	}
	if (timeout_s > MPSS_M1_MAX_TIMEOUT_S) {
		timeout_s = MPSS_M1_MAX_TIMEOUT_S;
	}
	(void)PE_parse_boot_argn("mpss_ssr_max", &ssr_max, sizeof(ssr_max));
	if (ssr_max > 10U) {
		ssr_max = 10U;
	}
	(void)PE_parse_boot_argn("mpss_dms_poll_s", &dms_poll_s, sizeof(dms_poll_s));
	if (dms_poll_s < 1U) {
		dms_poll_s = 1U;
	}
	if (dms_poll_s > 60U) {
		dms_poll_s = 60U;
	}
	(void)PE_parse_boot_argn("mpss_assign", &assign_en, sizeof(assign_en));
	(void)PE_parse_boot_argn("mpss_rails", &rails_en, sizeof(rails_en));
	(void)PE_parse_boot_argn("mpss_probe_again", &allow_again, sizeof(allow_again));
	(void)PE_parse_boot_argn("dadawifi", &dadawifi, sizeof(dadawifi));
	if (m2_en) {
		(void)PE_parse_boot_argn("bb_dms_online", &dms_online, sizeof(dms_online));
		(void)PE_parse_boot_argn("mpss_nas_poll_s", &nas_poll_s, sizeof(nas_poll_s));
		if (nas_poll_s < 2U) {
			nas_poll_s = 2U;
		}
		if (nas_poll_s > 60U) {
			nas_poll_s = 60U;
		}
	}
	if (m2_en || bb_bridge) {
		uim_prov_set = PE_parse_boot_argn("bb_uim_prov", &uim_prov, sizeof(uim_prov));
	}
	bool uim_prov_eff = mpss_m2_uim_resolve_prov_enabled(m2_en, bb_bridge, uim_prov_set, uim_prov);
	(void)PE_parse_boot_argn("bb_ipa", &bb_ipa_arg, sizeof(bb_ipa_arg));
	ipa_en = (bb_ipa_arg != 0U);
	(void)PE_parse_boot_argn("bb_ipa_pm", &bb_ipa_pm, sizeof(bb_ipa_pm));
	(void)PE_parse_boot_argn("bb_ims_quiesce", &bb_ims_quiesce, sizeof(bb_ims_quiesce));
	(void)PE_parse_boot_argn("bb_pdc_guard", &bb_pdc_guard, sizeof(bb_pdc_guard));

	say("mpss-m1: === START %s MPSS MODE (mode=%u, keep=%u, timeout=%us, ssr_max=%u, dms_poll=%us, bb_uim_prov=%u, bb_dms_online=%u, bb=%u, bb_ipa=%u, bb_ims_q=%u, bb_pdc_g=%u, ZERO LUN5 writes) ===\n",
	    m2_en ? "M1+M2 RESIDENT+UIM/NAS" : "M1 RESIDENT",
	    mode, keep, keep ? 0U : timeout_s, ssr_max, dms_poll_s,
	    uim_prov_eff ? 1U : 0U,
	    (m2_en && !bb_bridge) ? (dms_online ? 1U : 0U) : 0U,
	    bb_bridge ? 1U : 0U, ipa_en ? 1U : 0U,
	    (bb_bridge && bb_ims_quiesce != 0U) ? 1U : 0U,
	    (bb_bridge && bb_pdc_guard != 0U) ? 1U : 0U);

	if (PE_parse_boot_argn("dadampss", &dadampss, sizeof(dadampss)) && dadampss != 0U) {
		say("mpss-m1: ABORT: conflicting dadampss=%u is active\n", dadampss);
		mpss_m1_sync_stats(NULL, "dadampss_conflict", keep, ssr_max, 0U, 0U, t_m1_start, now_ms(), false, 0U, false, -1, false, "");
		return;
	}

	step1_check_memory_layout(soc);
	if (l1_stats.mem_conflicts != 0U) {
		say("mpss-m1: ABORT: memory layout conflicts (%u)\n", l1_stats.mem_conflicts);
		mpss_m1_sync_stats(NULL, "mem_conflict", keep, ssr_max, 0U, 0U, t_m1_start, now_ms(), false, 0U, false, -1, false, "");
		return;
	}

	if (!PE_parse_boot_argn("lowdma", &lowdma, sizeof(lowdma)) || lowdma == 0ULL || lowdma >= 0x100000000ULL) {
		say("mpss-m1: ABORT: invalid/missing <4 GiB lowdma=0x%llx\n", (unsigned long long)lowdma);
		mpss_m1_sync_stats(NULL, "no_lowdma", keep, ssr_max, 0U, 0U, t_m1_start, now_ms(), false, 0U, false, -1, false, "");
		return;
	}
	(void)PE_parse_boot_argn("lowdma_mb", &lowdma_mb, sizeof(lowdma_mb));
	{
		uint32_t min_mb = (dadawifi != 0U) ? 96U : 32U;
		if (lowdma_mb < min_mb || lowdma_mb > 1024U) {
			say("mpss-m1: ABORT: lowdma_mb=%u insufficient for M1 (dadawifi=%u, need >=%u MiB)\n",
			    lowdma_mb, dadawifi, min_mb);
			mpss_m1_sync_stats(NULL, "lowdma_small", keep, ssr_max, 0U, 0U, t_m1_start, now_ms(), false, 0U, false, -1, false, "");
			return;
		}
	}
	stage_base = (lowdma + MPSS_LOWDMA_STAGE_OFF + (uint64_t)PAGE_MASK) & ~(uint64_t)PAGE_MASK;
	{
		uint64_t lowdma_end = lowdma + ((uint64_t)lowdma_mb << 20);
		if (lowdma_end > 0x100000000ULL ||
		    stage_base + MPSS_STAGE_SPAN > lowdma_end ||
		    lowdma_end <= lowdma + (4ULL << 20) + MPSS_RMTFS_MEM_SIZE + MPSS_RMTFS_TOP_GUARD) {
			say("mpss-m1: ABORT: cannot carve rmtfs_mem from lowdma=0x%llx (%u MiB)\n",
			    (unsigned long long)lowdma, lowdma_mb);
			mpss_m1_sync_stats(NULL, "rmtfs_mem_oob", keep, ssr_max, 0U, 0U, t_m1_start, now_ms(), false, 0U, false, -1, false, "");
			return;
		}
		rmtfs_pa = (lowdma_end - MPSS_RMTFS_MEM_SIZE - MPSS_RMTFS_TOP_GUARD) & ~(uint64_t)PAGE_MASK;
		if (rmtfs_pa < lowdma + (4ULL << 20) ||
		    m1_ranges_overlap(stage_base, MPSS_STAGE_SPAN, rmtfs_pa, MPSS_RMTFS_MEM_SIZE) ||
		    rmtfs_pa + MPSS_RMTFS_MEM_SIZE >= 0x100000000ULL) {
			say("mpss-m1: ABORT: rmtfs_pa=0x%llx invalid or overlaps staging\n", (unsigned long long)rmtfs_pa);
			mpss_m1_sync_stats(NULL, "rmtfs_mem_oob", keep, ssr_max, 0U, 0U, t_m1_start, now_ms(), false, 0U, false, -1, false, "");
			return;
		}
	}
	if (!mpss_m1_memshare_carve_arena(lowdma, lowdma_mb, dadawifi, stage_base, rmtfs_pa,
	    &memshare_pa, &memshare_sz)) {
		say("mpss-m1: ABORT: cannot carve memshare arena (lowdma=0x%llx %u MiB dadawifi=%u rmtfs=0x%llx)\n",
		    (unsigned long long)lowdma, lowdma_mb, dadawifi, (unsigned long long)rmtfs_pa);
		mpss_m1_sync_stats(NULL, "memshare_oob", keep, ssr_max, 0U, 0U, t_m1_start, now_ms(), false, 0U, false, -1, false, "");
		return;
	}

	ctx = kalloc_data(sizeof(*ctx), Z_WAITOK | Z_ZERO);
	if (ctx == NULL) {
		say("mpss-m1: ABORT: failed to allocate M1 context (%zu B)\n", sizeof(*ctx));
		mpss_m1_sync_stats(NULL, "oom", keep, ssr_max, 0U, 0U, t_m1_start, now_ms(), false, 0U, false, -1, false, "");
		return;
	}
	ctx->stage_base = stage_base;
	ctx->qmi.dms_op_mode = -1;
	mpss_m2_bb_passive_init(&ctx->bb_passive);
	ctx->probe_mode = mode;
	ctx->m2_enabled = m2_en;
	ctx->bb_bridge_active = bb_bridge;
	ctx->ipa_enabled = ipa_en;
	ctx->ipa_pm_enabled = (ipa_en && bb_ipa_pm != 0U);
	ctx->ims_quiesce_en = (bb_bridge && bb_ims_quiesce != 0U);
	ctx->pdc_guard_en = (bb_bridge && bb_pdc_guard != 0U);

	/* Initialize LUN 4 modem_b/modem_a read-only FAT16 reader (subdirectories + VFAT LFN) */
	if (hakios_tftp_modem_fat_init(&ctx->fat, part, sizeof(part)) != 0 ||
	    (strcmp(part, "modem_b") != 0 && strcmp(part, "modem_a") != 0)) {
		say("mpss-m1: ABORT: LUN 4 modem_b/modem_a FAT16 unavailable (part=\"%s\")\n", part);
		mpss_m1_sync_stats(ctx, "no_fat16", keep, ssr_max, 0U, 0U, t_m1_start, now_ms(), false, 0U, false, -1, false, "");
		kfree_data(ctx, sizeof(*ctx));
		return;
	}

	/* Load M0 EFS read-only RAM shadow (if available; gracefully falls back to all-zero ephemeral RAM) */
	{
		int efs_rc = hakios_bb_efs_load();
		efs_ready = hakios_bb_efs_ready();
		ctx->efs_ready = efs_ready;
		say("mpss-m1:   EFS gate load rc=%d ready=%u (fs1=%llu fs2=%llu fsg=%llu fsc=%llu; ZERO LUN5 writes)\n",
		    efs_rc, efs_ready ? 1U : 0U,
		    (unsigned long long)(efs_ready ? hakios_bb_efs_size(HAKIOS_EFS_FS1) : 0ULL),
		    (unsigned long long)(efs_ready ? hakios_bb_efs_size(HAKIOS_EFS_FS2) : 0ULL),
		    (unsigned long long)(efs_ready ? hakios_bb_efs_size(HAKIOS_EFS_FSG) : 0ULL),
		    (unsigned long long)(efs_ready ? hakios_bb_efs_size(HAKIOS_EFS_FSC) : 0ULL));
	}

	if (!mpss_iomap_open(&smem_map, smem_pa, smem_sz, VM_WIMG_WCOMB) ||
	    !mpss_iomap_open(&tcsr_map, NX_TCSR_SMEM_LOCK_PHYS, NX_TCSR_LOCK_SIZE, VM_WIMG_IO) ||
	    !mpss_iomap_open(&ipcc_map, ipcc_pa, NX_IPCC_SIZE, VM_WIMG_IO)) {
		say("mpss-m1: ABORT: failed to map SMEM/TCSR/IPCC\n");
		goto final_cleanup;
	}
	smem_va = smem_map.va;
	tcsr_va = tcsr_map.va;
	ipcc_va = ipcc_map.va;
	ctx->smem_va = smem_va;
	ctx->smem_sz = smem_sz;
	ctx->ipcc_va = ipcc_va;

	/* Initial cold-boot guard: do not clobber a previously running MPSS unless mpss_probe_again=1 */
	{
		uint32_t prev_sz = 0U;
		uint32_t prev_in = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz,
		    ITEM_SMP2P_MPSS_IN, &prev_sz);
		if (prev_in != 0U && allow_again == 0U) {
			say("mpss-m1: ABORT: SMP2P item 435 already exists (+0x%x); set mpss_probe_again=1 to override\n",
			    prev_in);
			mpss_m1_sync_stats(ctx, "already_ran", keep, ssr_max, 0U, 0U, t_m1_start, now_ms(), efs_ready, 0U, false, -1, false, "");
			goto final_cleanup;
		}
	}

	/* Map & share 4 MiB rmtfs_mem (HLOS + MSS_MSA RW) once across the M1 lifecycle */
	if (!mpss_iomap_open(&rmtfs_map, rmtfs_pa, (vm_size_t)MPSS_RMTFS_MEM_SIZE, VM_WIMG_WCOMB)) {
		say("mpss-m1: ABORT: failed to map 4 MiB rmtfs_mem @ 0x%llx\n", (unsigned long long)rmtfs_pa);
		goto final_cleanup;
	}
	io_zero_wcomb(rmtfs_map.va, (size_t)MPSS_RMTFS_MEM_SIZE);
	dsb_sy();
	{
		static const uint32_t src_hlos[1] = { MPSS_VMID_HLOS };
		static const uint32_t dst_shared[2] = { MPSS_VMID_HLOS, MPSS_VMID_MSS_MSA };
		static const uint32_t perm_rw[2] = { MPSS_PERM_RW, MPSS_PERM_RW };
		int32_t rrc = mpss_assign_mem_ex(stage_base, rmtfs_pa, MPSS_RMTFS_MEM_SIZE,
		    src_hlos, 1U, dst_shared, perm_rw, 2U, "m1-rmtfs->hlos+mss");
		if (rrc != 0) {
			say("mpss-m1: ABORT: rmtfs_mem assign_mem failed (rc=%d)\n", rrc);
			goto final_cleanup;
		}
		rmtfs_assigned = true;
		ctx->rmtfs_va = rmtfs_map.va;
		ctx->rmtfs_sz = (uint32_t)MPSS_RMTFS_MEM_SIZE;
	}

	/* Initialize all M1 APPS-side services */
	{
		struct hakios_tftp_ops tops = {
			.ctx = ctx,
			.send = m1_cb_tftp_tx,
			.ro_read = m1_cb_tftp_ro_read,
			.now_ms = m1_cb_now_ms,
			.log = m1_cb_tftp_log,
		};
		struct mpss_m1_dhms_ops dops = {
			.ctx = ctx,
			.tx = m1_cb_qmi_tx,
			.log = m1_cb_log,
			.zero_slab = m1_cb_dhms_zero,
			.assign_slab = m1_cb_dhms_assign,
		};
		struct mpss_m1_rmtfs_ops rops = {
			.ctx = ctx,
			.tx = m1_cb_qmi_tx,
			.log = m1_cb_log,
			.write_shared = m1_cb_rmtfs_wr_shared,
			.zero_shared = m1_cb_rmtfs_zero_shared,
			.read_shared = m1_cb_rmtfs_rd_shared,
			.barrier = m1_cb_rmtfs_barrier,
		};
		hakios_tftp_init(&ctx->tftp, &tops);
		mpss_m1_dhms_init(&ctx->dhms, &dops, memshare_pa, memshare_sz);
		mpss_m1_rmtfs_init(&ctx->rmtfs, &rops, rmtfs_pa, (uint32_t)MPSS_RMTFS_MEM_SIZE,
		    ctx->rmtfs_bounce, (uint32_t)sizeof(ctx->rmtfs_bounce));
		mpss_m1_ssreq_init(&ctx->ssreq, m1_cb_qmi_tx, m1_cb_log, ctx);
		mpss_m1_servreg_init(&ctx->servreg, m1_cb_qmi_tx, m1_cb_log, ctx);
		mpss_ssr_tracker_reset(&ctx->ssr_tr);
		mpss_gl_tx_starve_reset(&ctx->gl_starve);
	}
	if (bb_bridge) {
		(void)hakios_bb_bridge_start();
		hakios_bb_bridge_bind_transport(m1_bb_qrtr_tx, m1_bb_qrtr_del_client, ctx);
		hakios_bb_bridge_set_uim_prov_cb(m1_bb_uim_prov_cb, NULL);
		hakios_bb_bridge_set_tx_wake_cb(m1_wake_cb, NULL);
		if (ipa_en) {
			hakios_bb_qmux_set_default_pdp_cb(m1_ipa_pdp_cb, NULL);
			hakios_bb_qmux_set_default_qmap_cb(m1_ipa_qmap_cb, NULL);
			hakios_ipa_set_ipv6_dad_cb(m1_ipa_ipv6_dad_cb, NULL);
		}
	}
	if (ipa_en) {
		hakios_ipa_set_tx_wake_cb(m1_wake_cb, NULL);
		hakios_ipa_set_rx_irq_wake_cb(m1_gsi_irq_wake_cb, NULL);
	}

	/* Vote shared RF/clock rails once (shared rails NEVER unvoted; DSM1/DSM2 are cycled per-boot below) */
	if (!rails_voted) {
		uint32_t acv_on = (1U << 30) | (1U << 29) | (1U << 14) | 1U;
		(void)hakios_rpmh_write("ACV", acv_on);
		if (rails_en != 0U) {
			static const struct { const char *name; uint32_t mv, mode; } rf_rails[] = {
				{ "ldof3", 1800, 7 }, { "ldof2", 1200, 7 }, { "smpd4", 876, 0 },
				{ "smpf5", 876, 0 },  { "smpg3", 1860, 0 }, { "smpi7", 1312, 0 },
				{ "clka1", 0, 0 },    { "clka3", 0, 0 },
			};
			uint32_t ok_rails = 0U;
			for (unsigned i = 0U; i < sizeof(rf_rails) / sizeof(rf_rails[0]); i++) {
				if (hakios_rpmh_regulator(rf_rails[i].name, rf_rails[i].mv, true, rf_rails[i].mode)) {
					ok_rails++;
				}
			}
			if (ok_rails != (uint32_t)(sizeof(rf_rails) / sizeof(rf_rails[0]))) {
				say("mpss-m1:   shared RF/clock rails voted: %u/%lu (kept across lifecycle)\n",
				    ok_rails, (unsigned long)(sizeof(rf_rails) / sizeof(rf_rails[0])));
			}
		}
		rails_voted = true;
	}

	/* ---- Bounded SSR boot / resident / recovery loop ---- */
	for (uint32_t attempt = 0U; ; attempt++) {
		uint8_t *bounce = NULL;
		int32_t dtb_init = -1, dtb_setup = -1, dtb_auth = 0;
		int32_t mod_init = -1, mod_setup = -1, mod_auth = 0;
		int32_t shut_core = 0, shut_dtb = 0, ready_ms = -1;
		uint32_t shut_retries = 0U, smp2p_in_off = 0U, smp2p_in_sz = 0U;
		bool dtb_loaded = false, mod_loaded = false, aop_on = false;
		bool fatal = false, crashed = false, ssreq_restart = false, ssctl_acked = false;
		bool wait_restart_toggle = false, prev_rdone = false, wait_ipa_stale = false;
		uint32_t prev_ipa_val = 0U;
		uint64_t t_boot = 0ULL, t_sess_start = 0ULL;

		if (__atomic_load_n(&mpss_m1_stop_req, __ATOMIC_ACQUIRE) != 0U) {
			break;
		}
		crash_buf[0] = '\0';
		mpss_proxy_tracker_begin_attempt(&ctx->proxy_tr);
		io_zero_wcomb(rmtfs_map.va, (size_t)MPSS_RMTFS_MEM_SIZE);
		dsb_sy();

		/* Reset per-boot QRTR/QMI/TFTP/RMTFS/SSREQ/Servreg/M2 sessions */
		memset(&ctx->gl, 0, sizeof(ctx->gl));
		memset(&ctx->qmi, 0, sizeof(ctx->qmi));
		ctx->qmi.dms_op_mode = -1;
		mpss_m2_bb_passive_init(&ctx->bb_passive);
		mpss_efs_verify_sched_reset(&ctx->efs_verify_sched);
		ctx->dms_last_poll_ms = 0ULL;
		ctx->uim_post_online_sent = false;
		ctx->uim_ready_nas_refreshed = false;
		ctx->nas_last_poll_ms = 0ULL;
		memset(&ctx->m2, 0, sizeof(ctx->m2));
		ctx->m2.active = m2_en;
		ctx->m2.bb_bridge_active = bb_bridge;
		ctx->m2.dms_online_enabled = (m2_en && !bb_bridge && dms_online != 0U);
		ctx->m2.dms_online_attempted = ctx->m2_dms_online_attempted_ever;
		ctx->m2.dms_online_resp_rx = false;
		ctx->m2.dms_lpm_sent = false;
		ctx->m2.dms_online_rc = -1;
		ctx->m2.dms_online_dec = ctx->m2.dms_online_enabled ?
		    (ctx->m2.dms_online_attempted ? M2_DMS_ON_DENY_ALREADY_ATTEMPTED : M2_DMS_ON_DENY_WRONG_OP_MODE) :
		    (bb_bridge ? M2_DMS_ON_DENY_BB_BRIDGE : M2_DMS_ON_DENY_DISABLED);
		ctx->m2_dms_online_sent_this_boot = false;
		ctx->m2_dms_lpm_resp_rx = false;
		__atomic_store_n(&mpss_bb_uim_prov_req, 0U, __ATOMIC_RELEASE);
		ctx->m2.uim.active = (m2_en || bb_bridge);
		ctx->m2.uim.prov_enabled = uim_prov_eff;
		ctx->m2.uim.prov_attempted = bb_bridge ? false : ctx->m2_prov_attempted_ever;
		ctx->m2.uim.prov_in_flight_slot = 0xFFU;
		ctx->m2.uim.prov_res = -1;
		ctx->m2.uim.prov_err = -1;
		ctx->m2.uim.last_prov_decision = ctx->m2.uim.prov_enabled ? M2_PROV_DENY_NO_STATUS : M2_PROV_DENY_DISABLED;
		ctx->m2.uim.card.idx_gw_pri = 0xFFFFU;
		ctx->m2.uim.card.idx_gw_sec = 0xFFFFU;
		ctx->m2.uim.card.idx_1x_pri = 0xFFFFU;
		ctx->m2.uim.card.idx_1x_sec = 0xFFFFU;
		ctx->m2.uim.card.slot0_validity = -1;
		ctx->m2.uim.card.slot0_busy = -1;
		ctx->m2.uim.card.slot1_validity = -1;
		ctx->m2.uim.card.slot1_busy = -1;
		ctx->m2.nas.active = m2_en;
		ctx->m2.nas.lte_rsrp = MPSS_M2_SIG_UNAVAIL;
		ctx->m2.nas.lte_snr_deci = MPSS_M2_SIG_UNAVAIL;
		ctx->m2.nas.nr_ss_rsrp = MPSS_M2_SIG_UNAVAIL;
		ctx->m2.nas.nr_ss_rsrq = MPSS_M2_SIG_UNAVAIL;
		ctx->m2.nas.nr_ss_snr_deci = MPSS_M2_SIG_UNAVAIL;
		ctx->ssreq.periph_restart_req = false;
		ctx->ipa_mpss_found = false;
		ctx->dpm_found = false;
		ctx->dpm_open_sent = false;
		ctx->dpm_opened = false;
		ctx->dpm_open_sent_ms = 0ULL;
		ctx->dpm_open_retries = 0U;
		ctx->wda_found = false;
		ctx->wds_found = false;
		ctx->imss_found = false;
		ctx->imsa_found = false;
		ctx->pdc_found = false;
		mpss_ims_quiesce_reset(&ctx->ims);
		mpss_ims_quiesce_reset_sub(&ctx->ims_sub1, QMI_IMS_SUB_SECONDARY);
		mpss_pdc_guard_reset(&ctx->pdc);
		memset(&ctx->smoke_wda_get_fmt, 0, sizeof(ctx->smoke_wda_get_fmt));
		memset(&ctx->bb_ready_gate, 0, sizeof(ctx->bb_ready_gate));
		ctx->bb_ssr_online_sent = false;
		ctx->bb_ssr_online_done = false;
		ctx->bb_ssr_online_sent_ms = 0ULL;
		ctx->ipa_smp2p_in_seen = false;
		ctx->ipa_smp2p_in_val = 0U;
		ctx->ipa_smp2p_ready_fired = false;
		mpss_m1_servreg_init(&ctx->servreg, m1_cb_qmi_tx, m1_cb_log, ctx);
		mpss_m1_rmtfs_reset_handles(&ctx->rmtfs, false);
		mpss_gl_tx_starve_reset_session(&ctx->gl_starve);
		hakios_tftp_reset_sessions(&ctx->tftp);
		ctx->tftp_nf_prev += ctx->tftp_log_flt.notfound_total;
		mpss_tftp_log_filter_reset(&ctx->tftp_log_flt);
		ctx->last_wda_qmap_ver = 0U;

		/* Record previous SMP2P RESTART_DONE polarity before restart so stale FATAL/READY bits are ignored */
		if (attempt > 0U) {
			struct mpss_smp2p_item prev_w;
			smp2p_in_off = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz,
			    ITEM_SMP2P_MPSS_IN, &smp2p_in_sz);
			if (smp2p_in_off != 0U && smp2p_in_sz >= sizeof(prev_w) &&
			    smem_peek_ro((const volatile uint8_t *)smem_va, smem_sz, smp2p_in_off, &prev_w, sizeof(prev_w)) &&
			    prev_w.magic == SMP2P_MAGIC) {
				prev_rdone = (prev_w.flags & SMP2P_FLAG_RESTART_DONE) != 0U;
				wait_restart_toggle = true;
				int pie = smp2p_find_entry(&prev_w, "ipa");
				if (pie >= 0) {
					prev_ipa_val = prev_w.entry[pie].value;
					if (prev_ipa_val != 0U) {
						wait_ipa_stale = true;
					}
				}
			}
		}

		/* Vote MPSS's own per-client RPMh proxy votes + AOP load_state=on (OR preserves any prior residual bit) */
		ctx->proxy_tr.held_mask |= mpss_m1_vote_proxy();
		aop_on = hakios_aop_send("{class: image, res: load_state, name: modem, val: on}");
		if (!aop_on || attempt > 0U) {
			say("mpss-m1:   boot #%u: AOP load_state=on=%s\n", attempt, aop_on ? "OK" : "FAIL");
		}

		/* Stock qcom_q6v5_pas.ko adsp_start(): assign exclusive DSM1/DSM2 (HLOS -> MSS_MSA) on EVERY boot */
		if (assign_en != 0U && !dsm_assigned) {
			dsm_assigned = mpss_dsm_assign_to_mss(stage_base);
			if (!dsm_assigned) {
				say("mpss-m1:   boot #%u DSM1/DSM2 assign->mss failed -> aborting attempt\n", attempt);
				goto attempt_teardown;
			}
		}

		/* Prepare SMP2P out(428) on cold boot; re-enable IPCC client 2 on every boot (no premature SEND) */
		hakios_mpss_state = 0;
		if (smp2p_out_off == 0U) {
			smp2p_out_off = mpss_smp2p_setup_out_ex((volatile uint8_t *)smem_va, smem_sz,
			    tcsr_va, ipcc_va, ipa_en);
			if (smp2p_out_off == 0U) {
				goto attempt_teardown;
			}
			ctx->smp2p_out_off = smp2p_out_off;
		} else {
			wr32(ipcc_va + IPCC_REG_ENABLE, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_SMP2P);
			wr32(ipcc_va + IPCC_REG_ENABLE, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_GLINK);
		}

		/*
		 * IPA BEFORE_POWERUP (strictly gated on bb_ipa=1):
		 * Bring up IPA v5.5 / GSI v5.5 / SMMU / PAS 15 and advertise SMP2P "ipa"
		 * clock-valid+enabled BEFORE PAS_AUTH_AND_RESET(modem).
		 */
		if (ipa_en && !ctx->ipa_hw_started) {
			struct hakios_ipa_ops ipa_ops;
			memset(&ipa_ops, 0, sizeof(ipa_ops));
			ipa_ops.rpmh_vote = m1_ipa_rpmh_vote;
			ipa_ops.pas_load_ipa_fws = m1_ipa_pas_load;
			ipa_ops.pas_shutdown_ipa_fws = m1_ipa_pas_shutdown;
			ipa_ops.smp2p_set_clk = m1_ipa_smp2p_set_clk;
			ipa_ops.qmi_send = m1_ipa_qmi_send;
			ipa_ops.log_fn = m1_ipa_log;
			int irc = hakios_ipa_init(&ipa_ops, ctx);
			if (irc == 0) {
				uint32_t q6_smem_sz = 0U;
				uint32_t q6_smem_off = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz,
				    HAKIOS_IPA_Q6_SMEM_ITEM, &q6_smem_sz);
				if (q6_smem_off == 0U) {
					uint32_t cl = 0U, psz = 0U;
					uint32_t part_off = smem_find_partition_ro((const volatile uint8_t *)smem_va,
					    smem_sz, SMEM_HOST_APPS, SMEM_HOST_MPSS, &cl, &psz);
					if (part_off != 0U && mpss_smem_alloc_item((volatile uint8_t *)smem_va,
					    smem_sz, tcsr_va, part_off, HAKIOS_IPA_Q6_SMEM_ITEM,
					    HAKIOS_IPA_Q6_SMEM_SIZE)) {
						q6_smem_off = mpss_smem_find_item((const volatile uint8_t *)smem_va,
						    smem_sz, HAKIOS_IPA_Q6_SMEM_ITEM, &q6_smem_sz);
						if (q6_smem_off != 0U && q6_smem_off + q6_smem_sz <= smem_sz) {
							for (uint32_t a = 0U; a + 4U <= q6_smem_sz; a += 4U) {
								smem_wr32((volatile uint8_t *)smem_va, smem_sz,
								    q6_smem_off + a, 0U);
							}
							dsb_sy();
						}
					}
				}
				if (q6_smem_off != 0U && q6_smem_sz >= HAKIOS_IPA_Q6_PERIPH_STATS_SIZE &&
				    q6_smem_off + q6_smem_sz <= smem_sz) {
					int src = hakios_ipa_set_q6_smem(
					    (void *)((uintptr_t)smem_va + (uintptr_t)q6_smem_off),
					    smem_pa + (uint64_t)q6_smem_off, q6_smem_sz);
					if (src != 0) {
						say("mpss-ipa:  Q6 SMEM item %u ready (off=0x%x pa=0x%llx sz=0x%x rc=%d)\n",
						    HAKIOS_IPA_Q6_SMEM_ITEM, q6_smem_off,
						    (unsigned long long)(smem_pa + (uint64_t)q6_smem_off),
						    q6_smem_sz, src);
					}
				} else {
					say("mpss-ipa:  Q6 SMEM item %u alloc/lookup unavailable (off=0x%x sz=0x%x)\n",
					    HAKIOS_IPA_Q6_SMEM_ITEM, q6_smem_off, q6_smem_sz);
				}
				irc = hakios_ipa_hw_start();
			}
			if (irc == 0) {
				ctx->ipa_hw_started = true;
			} else {
				say("mpss-ipa:  IPA v5.5 HW start failed rc=%d (continuing MPSS boot without IPA)\n", irc);
			}
		} else if (ipa_en && ctx->ipa_hw_started && attempt > 0U) {
			hakios_ipa_ssr_before_powerup();
		}

		/* Reset existing GLINK SMEM descriptor before boot #1+ PAS_AUTH_AND_RESET (no stale OUR_HEAD!) */
		if (attempt > 0U) {
			uint32_t gdesc_sz = 0U;
			uint32_t gdesc_off = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz,
			    ITEM_GLINK_DESC, &gdesc_sz);
			if (gdesc_off != 0U && gdesc_sz >= 32U) {
				for (uint32_t a = 0U; a < 32U; a += 4U) {
					smem_wr32((volatile uint8_t *)smem_va, smem_sz, gdesc_off + a, 0U);
				}
				dsb_sy();
				say("mpss-m1:   boot #%u pre-boot GLINK desc zeroed (off=0x%x)\n", attempt, gdesc_off);
			}
		}

		/* Notify ADSP (if online) before MPSS power-up (stock qcom_sysmon.ko uses evt_driven=FORCED(0)) */
		mpss_m1_notify_adsp_ssr(MPSS_SSCTL_EVT_BEFORE_POWERUP, true, 100U, &adsp_ssctl_used);

		/* Stream & authenticate modem_dtb (PAS 0x26) then modem (PAS 4) */
		bounce = kalloc_data(MPSS_L1_STREAM_CHUNK, Z_WAITOK);
		if (bounce == NULL) {
			goto attempt_teardown;
		}
		dtb_loaded = mpss_pas_load_stream("modem_dtb", MPSS_PAS_DTB, MPSS_PAS_ACTIVE_DTB,
		    MPSS_DTB_BASE, MPSS_DTB_SIZE, stage_base + MPSS_STAGE_DTB_MDT_OFF, bounce, true,
		    &dtb_init, &dtb_setup, &dtb_auth);
		if (dtb_loaded) {
			mod_loaded = mpss_pas_load_stream("modem", MPSS_PAS_CORE, MPSS_PAS_ACTIVE_CORE,
			    MPSS_REGION_BASE, MPSS_REGION_SIZE, stage_base + MPSS_STAGE_MDT_OFF, bounce, true,
			    &mod_init, &mod_setup, &mod_auth);
		}
		kfree_data(bounce, MPSS_L1_STREAM_CHUNK);
		bounce = NULL;

		if (!dtb_loaded || !mod_loaded) {
			say("mpss-m1:   boot #%u PAS load/auth failed (dtb=%u/%d modem=%u/%d)\n",
			    attempt, dtb_loaded ? 1U : 0U, dtb_auth, mod_loaded ? 1U : 0U, mod_auth);
			goto attempt_teardown;
		}

		/* Wait for SMP2P READY (ignoring stale bits until RESTART_DONE toggles on SSR restarts) */
		t_boot = now_ms();
		uint32_t last_state = ~0U;
		uint64_t next_wait_log_ms = 1000ULL;
		if (wait_restart_toggle) {
			say("mpss-m1:   boot #%u waiting for SMP2P RESTART_DONE flip (prev=%u ipa_stale=%u prev_ipa=0x%x)\n",
			    attempt, prev_rdone ? 1U : 0U, wait_ipa_stale ? 1U : 0U, prev_ipa_val);
		}
		while (now_ms() - t_boot < MPSS_L2_READY_WAIT_MS &&
		    __atomic_load_n(&mpss_m1_stop_req, __ATOMIC_ACQUIRE) == 0U) {
			struct mpss_smp2p_item in_w;
			uint32_t cur_state = 0U;

			if (smp2p_in_off == 0U) {
				smp2p_in_off = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz,
				    ITEM_SMP2P_MPSS_IN, &smp2p_in_sz);
			}
			if (smp2p_in_off != 0U && smp2p_in_sz >= sizeof(in_w) &&
			    smem_peek_ro((const volatile uint8_t *)smem_va, smem_sz, smp2p_in_off, &in_w, sizeof(in_w)) &&
			    in_w.magic == SMP2P_MAGIC) {
				bool cur_rdone = (in_w.flags & SMP2P_FLAG_RESTART_DONE) != 0U;
				mpss_smp2p_handle_ack((volatile uint8_t *)smem_va, smem_sz, ipcc_va, smp2p_out_off,
				    &in_w, &smp2p_agreed, &smp2p_racks, &smp2p_acked);
				if (wait_restart_toggle && wait_ipa_stale) {
					int ie = smp2p_find_entry(&in_w, "ipa");
					if (ie >= 0 && in_w.entry[ie].value != prev_ipa_val) {
						wait_ipa_stale = false;
					}
				}
				if (!wait_restart_toggle || !wait_ipa_stale) {
					mpss_m1_ipa_check_smp2p_in(ctx, &in_w);
				}
				if (wait_restart_toggle) {
					if (cur_rdone == prev_rdone) {
						uint64_t el = now_ms() - t_boot;
						if (el >= next_wait_log_ms) {
							int se = smp2p_find_entry(&in_w, "slave-kernel");
							int ie = smp2p_find_entry(&in_w, "ipa");
							say("mpss-m1:   +%llu ms waiting SMP2P RESTART_DONE flip (rdone=%u slave=0x%x ipa=0x%x)\n",
							    (unsigned long long)el, cur_rdone ? 1U : 0U,
							    se >= 0 ? in_w.entry[se].value : 0U,
							    ie >= 0 ? in_w.entry[ie].value : 0U);
							next_wait_log_ms += 1000ULL;
						}
						sleep_ms(10);
						continue;
					}
					int se = smp2p_find_entry(&in_w, "slave-kernel");
					int ie = smp2p_find_entry(&in_w, "ipa");
					say("mpss-m1:   +%llu ms SMP2P RESTART_DONE flipped (%u -> %u; slave=0x%x ipa=0x%x)\n",
					    (unsigned long long)(now_ms() - t_boot),
					    prev_rdone ? 1U : 0U, cur_rdone ? 1U : 0U,
					    se >= 0 ? in_w.entry[se].value : 0U,
					    ie >= 0 ? in_w.entry[ie].value : 0U);
					wait_restart_toggle = false;
					if (wait_ipa_stale) {
						wait_ipa_stale = false;
						mpss_m1_ipa_check_smp2p_in(ctx, &in_w);
					}
				}
				int e = smp2p_find_entry(&in_w, "slave-kernel");
				cur_state = (e >= 0) ? in_w.entry[e].value : 0U;
			}
			if (cur_state != last_state) {
				if ((cur_state & SMP2P_BIT_FATAL) != 0U || attempt > 0U) {
					say("mpss-m1:   +%llu ms SMP2P slave-kernel=0x%x%s%s%s\n",
					    (unsigned long long)(now_ms() - t_boot), cur_state,
					    (cur_state & SMP2P_BIT_READY) ? " READY" : "",
					    (cur_state & SMP2P_BIT_HANDOVER) ? " HANDOVER" : "",
					    (cur_state & SMP2P_BIT_FATAL) ? " FATAL" : "");
				}
				last_state = cur_state;
			}
			if ((cur_state & SMP2P_BIT_FATAL) != 0U) {
				fatal = true;
				mpss_read_crash_reason((const volatile uint8_t *)smem_va, smem_sz, crash_buf, sizeof(crash_buf));
				say("mpss-m1:   MPSS FATAL during boot #%u: \"%s\"\n",
				    attempt, crash_buf[0] ? crash_buf : "(empty)");
				if (ctx->ipa_hw_started) {
					hakios_ipa_dump_fault_regs("boot_fatal");
				}
				goto attempt_teardown;
			}
			if ((cur_state & SMP2P_BIT_READY) != 0U) {
				uint64_t t_rdy = now_ms();
				ready_ms = (int32_t)(t_rdy - t_boot);
				last_ready_ms = ready_ms;
				/* Immediately hand IPCC client 2 draining to redwood_adsp.c doorbells() */
				hakios_mpss_state = 1;
				say("mpss-m1:   boot #%u MPSS READY in %d ms (hakios_mpss_state=1)\n", attempt, ready_ms);
				if (efs_ready && hakios_bb_efs_ready() && !ctx->efs_fsg_ro_locked) {
					hakios_bb_efs_set_fsg_readonly(true);
					ctx->efs_fsg_ro_locked = true;
					say("mpss-m1:   EFS golden fsg locked read-only post-boot (ZERO LUN5 writes)\n");
				}
				mpss_m1_notify_adsp_ssr(MPSS_SSCTL_EVT_AFTER_POWERUP, true, 50U, &adsp_ssctl_used);
				enum mpss_proxy_action pact = mpss_proxy_handover_eval(&ctx->proxy_tr,
				    cur_state, true, false, t_rdy);
				if (pact == MPSS_PROXY_ACT_DROP_ALL_HANDOVER) {
					(void)mpss_m1_drop_proxy_bits(&ctx->proxy_tr.held_mask,
					    MPSS_PROXY_ALL, "handover", &ctx->proxy_tr.drop_failures);
				} else if (pact == MPSS_PROXY_ACT_DROP_CE0_POST_AUTH) {
					(void)mpss_m1_drop_proxy_bits(&ctx->proxy_tr.held_mask,
					    MPSS_PROXY_CE0, "post-auth-ce0", &ctx->proxy_tr.drop_failures);
				}
				break;
			}
			sleep_ms(10);
		}
		if (ready_ms < 0) {
			mpss_read_crash_reason((const volatile uint8_t *)smem_va, smem_sz, crash_buf, sizeof(crash_buf));
			say("mpss-m1:   boot #%u MPSS READY timeout (crash=\"%s\")\n",
			    attempt, crash_buf[0] ? crash_buf : "(none)");
			if (ctx->ipa_hw_started) {
				hakios_ipa_dump_fault_regs("ready_timeout");
			}
			goto attempt_teardown;
		}

		/* Establish GLINK ("IPCRTR") channel */
		{
			uint32_t cl = 0U, psz = 0U, desc_sz = 0U, tx_sz = 0U, rx_sz = 0U;
			uint32_t part_off = smem_find_partition_ro((const volatile uint8_t *)smem_va, smem_sz,
			    SMEM_HOST_APPS, SMEM_HOST_MPSS, &cl, &psz);
			uint32_t desc = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz, ITEM_GLINK_DESC, &desc_sz);
			uint32_t tx = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz, ITEM_GLINK_TX, &tx_sz);
			uint32_t rx = 0U;

			if (desc == 0U && part_off != 0U &&
			    mpss_smem_alloc_item((volatile uint8_t *)smem_va, smem_sz, tcsr_va, part_off, ITEM_GLINK_DESC, 32U)) {
				desc = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz, ITEM_GLINK_DESC, &desc_sz);
				if (desc != 0U) {
					for (uint32_t a = 0U; a < 32U; a += 4U) {
						smem_wr32((volatile uint8_t *)smem_va, smem_sz, desc + a, 0U);
					}
				}
			}
			if (tx == 0U && part_off != 0U &&
			    mpss_smem_alloc_item((volatile uint8_t *)smem_va, smem_sz, tcsr_va, part_off, ITEM_GLINK_TX, GLINK_FIFO_DEFAULT_SIZE)) {
				tx = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz, ITEM_GLINK_TX, &tx_sz);
			}
			uint64_t t_rx0 = now_ms();
			while (now_ms() - t_rx0 < 5000ULL && __atomic_load_n(&mpss_m1_stop_req, __ATOMIC_ACQUIRE) == 0U) {
				rx = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz, ITEM_GLINK_RX, &rx_sz);
				if (rx != 0U && rx_sz >= 1024U) {
					break;
				}
				sleep_ms(10);
			}
			if (desc == 0U || desc_sz != 32U || tx == 0U || tx_sz < 1024U || rx == 0U || rx_sz < 1024U) {
				say("mpss-m1:   GLINK items incomplete (desc=%u/%u tx=%u/%u rx=%u/%u)\n",
				    desc, desc_sz, tx, tx_sz, rx, rx_sz);
				crashed = true;
				goto attempt_teardown;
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
			gl_say(glp, GL_CMD_VERSION, GLINK_VER_1, glp->features, NULL, 0U);

			/* ---- Resident service event loop (no 15/20 s hard timeout when mpss_keep=1) ---- */
			uint64_t t_sess = now_ms(), t_open = 0ULL;
			t_sess_start = t_sess;
			uint64_t t_last_smp2p = t_sess, t_last_hb = t_sess, t_last_sync = t_sess;
			uint64_t bounded_deadline = (keep == 0U) ? (t_sess + (uint64_t)timeout_s * 1000ULL) : 0ULL;
			struct mpss_m1_idle_state idle_st;
			mpss_m1_idle_reset(&idle_st);
			uint64_t smp2p_int_ms = ctx->ipa_hw_started ? MPSS_M1_SMP2P_IPA_MS : MPSS_M1_SMP2P_NOIPA_MS;
			bool prev_woken = false;
			bool irq_fired_prev = false;
			uint32_t ipa_arm_retries = 0U;
			uint32_t ipa_tx_prev = ctx->ipa_hw_started ? hakios_ipa_get_tx_pkts() : 0U;
			mpss_ipa_pm_reset(&ctx->ipa_pm, t_sess);
			mpss_tftp_guard_init(&ctx->tftp_guard);
			ctx->last_dark_backoff = false;
			ctx->gl_partial_active = 0U;
			ctx->gl_stale_tx_active = 0U;
			uint32_t gl_reconn_seen = 0U;
			__atomic_store_n(&mpss_m1_wake_pending, 0U, __ATOMIC_RELEASE);

			mpss_m1_sync_stats(ctx, "running", keep, ssr_max, ctx->ssr_tr.total_crashes,
			    ctx->ssr_tr.window_restarts, t_m1_start, 0ULL, efs_ready,
			    ctx->proxy_tr.held_mask, ctx->proxy_tr.handover_seen, ready_ms, false, "");

			while (__atomic_load_n(&mpss_m1_stop_req, __ATOMIC_ACQUIRE) == 0U && !glp->broken) {
				uint64_t now = now_ms();
				bool did_work = false;
				bool panel_dark = (hakios_dada_panel_is_off != NULL) && hakios_dada_panel_is_off();

				if (keep == 0U && now >= bounded_deadline) {
					say("mpss-m1:   bounded run complete (%u s, mpss_keep=0) -> orderly shutdown\n", timeout_s);
					break;
				}
				gl_pump(glp);
				if (glp->ch_reconnects != gl_reconn_seen) {
					gl_reconn_seen = glp->ch_reconnects;
					t_open = 0ULL;
					qmip->hello_sent = false;
					qmip->hellos = 0U;
					hakios_tftp_reset_sessions(&ctx->tftp);
					mpss_tftp_guard_reset_backoff(&ctx->tftp_guard);
					ctx->tftp_guard.peer_resets++;
					(void)mpss_m1_rmtfs_on_peer_gone(&ctx->rmtfs, 0U, 0U, true);
				}
				if (glp->agreed && !glp->asked && glp->their_cid == 0U && now - t_sess > 2000ULL) {
					char ch[8] = "IPCRTR";
					gl_say(glp, GL_CMD_OPEN, (uint16_t)glp->our_cid, 7U, ch, sizeof(ch));
					glp->asked = true;
				}
				if (glp->open && t_open == 0ULL) {
					t_open = now;
					lck_mtx_lock(&m1_gps_tx_lock);
					ctx->gps_tx_head = 0U;
					ctx->gps_tx_tail = 0U;
					ctx->gps_bound = true;
					lck_mtx_unlock(&m1_gps_tx_lock);
					redwood_gps_bind_transport(m1_gps_tx_cb, ctx);
				}
				for (struct mpss_gl_pkt *pkt = gl_rx_pop(glp); pkt != NULL; pkt = gl_rx_pop(glp)) {
					mpss_m1_qrtr_handle(ctx, pkt->data, pkt->len, t_boot);
					kfree_data(pkt, sizeof(*pkt) + pkt->len);
					did_work = true;
				}
				if (t_open != 0ULL && !qmip->hello_sent && qmip->hellos == 0U && now - t_open > 1000ULL) {
					struct mpss_qrtr_ctrl hi = { .cmd = QRTR_PKT_HELLO };
					if (qrtr_send(glp, QRTR_PKT_HELLO, QRTR_PORT_CTRL, QRTR_NODE_BCAST, QRTR_PORT_CTRL,
					    &hi, (uint32_t)sizeof(hi)) == 0) {
						qmip->hello_sent = true;
						say("mpss-m1:   QRTR broadcast HELLO sent\n");
					}
					mpss_m1_announce_servers(ctx, QRTR_NODE_BCAST, false);
				}

				/* Bounded TFTP retry guard: exponential backoff on GLINK EAGAIN + 16 s stuck-session flush */
				bool tftp_pending = false;
				{
					bool has_pend = hakios_tftp_has_pending(&ctx->tftp);
					enum mpss_tftp_guard_action tact = mpss_tftp_guard_before_poll(
					    &ctx->tftp_guard, has_pend, glp->open && !glp->broken, now);
					if (tact == MPSS_TFTP_G_FLUSH_RESET) {
						hakios_tftp_reset_sessions(&ctx->tftp);
						say("mpss-m1:   tftp guard flushed stuck pending sessions (stalled=%u)\n",
						    ctx->tftp_guard.stalled_resets);
					} else if (tact == MPSS_TFTP_G_POLL) {
						bool still_p = hakios_tftp_poll(&ctx->tftp);
						tftp_pending = mpss_tftp_guard_after_poll(&ctx->tftp_guard,
						    still_p, m1_tftp_progress_sig(&ctx->tftp), now);
					}
				}

				/* M3 virtual baseband bridge TX drain + UIM 0x006e -> safe M2 0x0038 hook */
				if (ctx->bb_bridge_active && glp->open && !glp->broken) {
					ctx->bb_tx_activity = false;
					hakios_bb_bridge_poll();
					if (ctx->bb_tx_activity) {
						did_work = true;
					}
					if (__atomic_exchange_n(&mpss_bb_uim_prov_req, 0U, __ATOMIC_ACQ_REL) != 0U &&
					    ctx->m2.uim.prov_enabled) {
						did_work = true;
						if (ctx->m2.uim.card.valid) {
							mpss_m2_uim_maybe_provision(ctx);
						}
						if (ctx->m2.uim.prov_in_flight_slot >= MPSS_M2_UIM_MAX_SLOTS &&
						    qmip->uim_found) {
							qmi_send_empty_req(glp, QRTR_LOCAL_PORT_UIM,
							    qmip->uim_node, qmip->uim_port,
							    0x2102U, QMI_UIM_GET_CARD_STATUS);
						}
					}
				}

				/* GNSS QMI_LOC (svc=16) coexistence on shared MPSS QRTR transport */
				if (glp->open && !glp->broken) {
					redwood_gps_poll_stage1(now);
					if (m1_gps_tx_drain(ctx)) {
						did_work = true;
					}
				}

				/* M4 IPA v5.5 data plane poll + DPM open + WDS/WDA pdp_ip0..3 sync + standalone smoke (bb_ipa=1) */
				if (ctx->ipa_hw_started) {
					uint32_t tx_now = hakios_ipa_get_tx_pkts();
					if (tx_now != ipa_tx_prev) {
						ipa_tx_prev = tx_now;
						did_work = true;
					}
					if (ctx->ipa_pm.dark_idle &&
					    (!panel_dark || prev_woken || irq_fired_prev || did_work)) {
						m1_ipa_rpmh_set_dark_idle(ctx, false);
					}
					/* Wave 20: apply freshly-observed WDA QMAP & WDS pdp_ip0..3 UP BEFORE
					 * draining IPA RX so initial bearer-up downlink packets are never dropped. */
					m1_ipa_sync_pdp_state(ctx);
					uint32_t ipa_ev = hakios_ipa_poll();
					hakios_ipa_gsi_irq_note_poll(irq_fired_prev, ipa_ev);
					irq_fired_prev = false;
					if (ipa_ev > 0U) {
						did_work = true;
						if (ctx->ipa_pm.dark_idle) {
							m1_ipa_rpmh_set_dark_idle(ctx, false);
						}
					}
					now = now_ms();
					mpss_m4_dpm_step(ctx, now);
					mpss_m4_smoke_step(ctx, now);
					m1_ipa_sync_pdp_state(ctx);
				}

				/* M3 virtual baseband readiness handshake: release CommCenter once core QMI (+IPA/DPM) settled */
				bool ssr_online_hold = false;
				if (ctx->bb_bridge_active && !ctx->bb_ready_gate.published) {
					bool core_ok = qmip->dms_found && qmip->nas_found && qmip->uim_found &&
					    ctx->wds_found && ctx->wda_found;
					bool min_ok = qmip->dms_found && qmip->uim_found;
					bool ipa_dpm_ok = mpss_m4_ipa_is_data_ready(ctx) && ctx->dpm_opened;

					if (ctx->ssr_tr.total_restarts > 0U) {
						bool efs_ok = ctx->efs_ready && hakios_bb_efs_ready();
						bool want_online = hakios_bb_bridge_want_online_after_ssr();
						enum mpss_bb_ssr_online_action sact = mpss_bb_ssr_dms_online_eval(
						    true, ctx->ssr_tr.total_restarts, qmip->dms_found, core_ok,
						    ctx->ipa_enabled, ipa_dpm_ok, efs_ok, want_online,
						    ctx->bb_ssr_online_sent, ctx->bb_ssr_online_done,
						    ctx->bb_ssr_online_sent_ms, now);
						if (sact == MPSS_SSR_ONLINE_SEND) {
							uint8_t opkt[16];
							uint32_t olen = 0U;
							ctx->bb_ssr_online_sent = true;
							ctx->bb_ssr_online_sent_ms = now;
							if (mpss_m2_dms_encode_set_op_mode(QMI_DMS_OP_ONLINE,
							    opkt, (uint32_t)sizeof(opkt), &olen)) {
								int orc = m1_send_qmi(m1_cb_qmi_tx, ctx,
								    QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port,
								    QMI_FLAG_REQ, 0x2204U, QMI_DMS_SET_OP_MODE,
								    opkt, olen);
								say("mpss-m1:   SSR boot #%u DMS SET_OP_MODE(ONLINE) restore sent (efs_ram=1, rc=%d)\n",
								    attempt, orc);
								if (orc == 0) {
									ssr_online_hold = true;
								} else {
									ctx->bb_ssr_online_done = true;
								}
							} else {
								ctx->bb_ssr_online_done = true;
							}
						} else if (sact == MPSS_SSR_ONLINE_WAIT) {
							ssr_online_hold = true;
						} else if (sact == MPSS_SSR_ONLINE_TIMEOUT) {
							ctx->bb_ssr_online_done = true;
							say("mpss-m1:   SSR boot #%u DMS ONLINE restore timeout (>=%llu ms) -> releasing modem_ready=1\n",
							    attempt, (unsigned long long)MPSS_BB_SSR_ONLINE_TMO_MS);
						}
					}
					if (!ssr_online_hold && mpss_bb_ready_eval(&ctx->bb_ready_gate, true, core_ok, min_ok,
					    ctx->ipa_enabled, ipa_dpm_ok, t_sess, now)) {
						hakios_bb_bridge_set_modem_ready(true);
						say("mpss-m1:   M3 baseband bridge -> modem_ready=1 (+%llu ms, dms=%u nas=%u uim=%u wds=%u wda=%u dpm=%u ipa_rdy=%u)\n",
						    (unsigned long long)(now >= t_sess ? (now - t_sess) : 0ULL),
						    qmip->dms_found ? 1U : 0U, qmip->nas_found ? 1U : 0U,
						    qmip->uim_found ? 1U : 0U, ctx->wds_found ? 1U : 0U,
						    ctx->wda_found ? 1U : 0U, ctx->dpm_opened ? 1U : 0U,
						    mpss_m4_ipa_is_data_ready(ctx) ? 1U : 0U);
					}
				}

				/* P0-2 Tier 1: zero-EFS Modem IMS quiesce (IMSS 18 + IMSA 33; opt-in via bb_ims_quiesce=1, zero LUN 5 writes) */
				if (!ctx->ims_quiesce_en && ctx->bb_bridge_active &&
				    ctx->bb_ready_gate.published &&
				    ctx->ims.phase != MPSS_IMS_P_DONE) {
					mpss_ims_quiesce_mark_disabled(&ctx->ims);
					mpss_ims_quiesce_mark_disabled(&ctx->ims_sub1);
					mpss_ims_log_done(&ctx->ims, "disabled_by_cfg");
					mpss_ims_log_done(&ctx->ims_sub1, "disabled_by_cfg");
				} else if (mpss_ims_should_step(ctx->ims_quiesce_en, glp->open, glp->broken,
				    ctx->bb_bridge_active, ctx->bb_ready_gate.published,
				    ctx->bb_ready_gate.core_seen, ctx->imss_found, ctx->imsa_found,
				    ssr_online_hold)) {
					mpss_ims_quiesce_step(ctx, now);
				}

				/* Wave-104: zero-LUN5 runtime QMI_PDC guard (disable MCFG flex/refresh after cold-boot IMS settles) */
				{
					bool ims_settled = !ctx->ims_quiesce_en ||
					    (!ctx->ims.inflight && !ctx->ims_sub1.inflight &&
					     mpss_ims_sub1_should_start(&ctx->ims) &&
					     mpss_ims_sub1_should_start(&ctx->ims_sub1));
					if (mpss_pdc_should_step(ctx->pdc_guard_en, glp->open, glp->broken,
					    ctx->bb_bridge_active, ctx->bb_ready_gate.published,
					    qmip->dms_op_mode == 0, ims_settled,
					    ctx->pdc_found, ssr_online_hold)) {
						mpss_pdc_guard_step(ctx, now);
					}
				}

				/* Register SERVREG_NOTIF listener once MPSS svc=66 is discovered */
				if (ctx->servreg.found && !ctx->servreg.reg_sent) {
					(void)mpss_m1_servreg_register(&ctx->servreg, "msm/modem/root_pd");
				}

				/* When bb=1, yield DMS/UIM/NAS polling to CommCenter while keeping APPS services online */
				if (!mpss_m2_bb_should_yield_qmi(ctx->bb_bridge_active)) {
					/* Read-only DMS queries (initial MFR/MODEL/REV/OP_MODE + periodic OP_MODE poll) */
					if (qmip->dms_found && !qmip->dms_sent) {
						qmip->dms_sent = true;
						qmip->dms_sent_ms = now;
						ctx->dms_last_poll_ms = now;
						say("mpss-m1:   sending read-only QMI DMS queries (0x21/22/23/2D) -> %u:%u\n",
						    qmip->dms_node, qmip->dms_port);
						qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port, 1U, QMI_DMS_GET_MFR);
						qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port, 2U, QMI_DMS_GET_MODEL);
						qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port, 3U, QMI_DMS_GET_REV);
						qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port, 4U, QMI_DMS_GET_OP_MODE);
					} else if (qmip->dms_found && qmip->dms_sent &&
					    now - ctx->dms_last_poll_ms >= (uint64_t)dms_poll_s * 1000ULL) {
						ctx->dms_last_poll_ms = now;
						uint16_t ptxn = (uint16_t)(100U + (++ctx->dms_poll_txn & 0x0FFFU));
						qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port,
						    ptxn, QMI_DMS_GET_OP_MODE);
					}

					/* Read-only UIM queries on discovery, plus M2 EVENT_REG & post-ONLINE refresh */
					if (qmip->uim_found && !qmip->uim_sent) {
						qmip->uim_sent = true;
						qmip->uim_sent_ms = now;
						if (ctx->m2_enabled && !ctx->m2.uim.event_reg_sent) {
							uint8_t epkt[32];
							uint32_t elen = 0U;
							ctx->m2.uim.event_reg_sent = true;
							if (mpss_m2_uim_encode_event_reg(QMI_UIM_EVENT_MASK_M2,
							    epkt, (uint32_t)sizeof(epkt), &elen)) {
								(void)m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_UIM,
								    qmip->uim_node, qmip->uim_port, QMI_FLAG_REQ,
								    0x2001U, QMI_UIM_EVENT_REG, epkt, elen);
							}
						}
						qmi_send_empty_req(glp, QRTR_LOCAL_PORT_UIM, qmip->uim_node, qmip->uim_port, 10U, QMI_UIM_GET_SLOTS_STATUS);
						qmi_send_empty_req(glp, QRTR_LOCAL_PORT_UIM, qmip->uim_node, qmip->uim_port, 11U, QMI_UIM_GET_CARD_STATUS);
					} else if (qmip->uim_found && qmip->dms_op_mode == 0 && !ctx->uim_post_online_sent) {
						ctx->uim_post_online_sent = true;
						qmi_send_empty_req(glp, QRTR_LOCAL_PORT_UIM, qmip->uim_node, qmip->uim_port, 14U, QMI_UIM_GET_SLOTS_STATUS);
						qmi_send_empty_req(glp, QRTR_LOCAL_PORT_UIM, qmip->uim_node, qmip->uim_port, 15U, QMI_UIM_GET_CARD_STATUS);
						if (ctx->m2_enabled && ctx->m2.nas.found) {
							ctx->nas_last_poll_ms = now;
							mpss_m2_nas_send_queries(ctx);
						}
					}

					/* M2 read-only NAS indication registration & periodic diagnostic queries (mode=6 only) */
					if (ctx->m2_enabled && ctx->m2.nas.found) {
						if (!ctx->m2.nas.ind_reg_sent) {
							uint8_t npkt[32];
							uint32_t nlen = 0U;
							ctx->m2.nas.ind_reg_sent = true;
							ctx->nas_last_poll_ms = now;
							if (mpss_m2_nas_encode_ind_reg(npkt, (uint32_t)sizeof(npkt), &nlen)) {
								(void)m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_NAS,
								    ctx->m2.nas.node, ctx->m2.nas.port, QMI_FLAG_REQ,
								    0x3000U, QMI_NAS_IND_REGISTER, npkt, nlen);
							}
							mpss_m2_nas_send_queries(ctx);
						} else {
							bool uim_ready = ctx->m2.uim.card.valid &&
							    ((ctx->m2.uim.card.gw_pri_app.present &&
							      ctx->m2.uim.card.gw_pri_app.app_state == QMI_UIM_APP_ST_READY) ||
							     (ctx->m2.uim.card.slot0_first_usim.present &&
							      ctx->m2.uim.card.slot0_first_usim.app_state == QMI_UIM_APP_ST_READY));
							if (uim_ready && !ctx->uim_ready_nas_refreshed) {
								ctx->uim_ready_nas_refreshed = true;
								ctx->nas_last_poll_ms = now;
								say("mpss-m2:   UIM app READY -> refreshing NAS serving/sys/sig\n");
								mpss_m2_nas_send_queries(ctx);
							} else if (now - ctx->nas_last_poll_ms >= (uint64_t)nas_poll_s * 1000ULL) {
								ctx->nas_last_poll_ms = now;
								mpss_m2_nas_send_queries(ctx);
							}
						}
					}
				}

				/* Wave 25: Automatic read-only LUN 5 SHA-256 verification for BOTH bb=0 and bb=1 (ZERO LUN 5 writes) */
				if (efs_ready && !did_work && !tftp_pending && gl_rx_waiting(glp) == 0U) {
					uint32_t dirty_m = hakios_bb_efs_dirty_mask();
					enum mpss_efs_verify_reason ev_r = mpss_efs_verify_should_run(
					    &ctx->efs_verify_sched, efs_ready, ctx->bb_bridge_active,
					    qmip->dms_op_mode == 0, panel_dark, ctx->smoke.state == MPSS_SMOKE_IDLE,
					    ctx->rmtfs.wr_ops, dirty_m, now);
					if (ev_r != MPSS_EFS_VERIFY_NONE) {
						int32_t ev_rc = (ev_r == MPSS_EFS_VERIFY_POST_ONLINE) ?
						    mpss_m1_verify_efs("post-online") :
						    mpss_m1_verify_efs("post-write");
						mpss_efs_verify_record(&ctx->efs_verify_sched, ev_r, ev_rc,
						    ctx->rmtfs.wr_ops, dirty_m, now);
					}
				}

				/* SSREQ peripheral restart request -> graceful SSCTL + SSR recovery (NOT a crash!) */
				if (ctx->ssreq.periph_restart_req) {
					say("mpss-m1:   honoring SSREQ PERIPHERAL_RESTART -> graceful SSCTL + SSR teardown\n");
					if (ctx->bb_bridge_active) {
						hakios_bb_bridge_dump_recent_qmi("ssreq");
					}
					ssreq_restart = true;
					break;
				}

				/* Poll SMP2P (10 ms with IPA, relaxed to 80 ms during screen-off idle, else 100 ms) */
				if (!panel_dark && idle_st.dark_backoff) {
					mpss_m1_idle_reset(&idle_st);
					mpss_gl_tx_starve_on_wake(&ctx->gl_starve, &glp->intent_req_streak, now);
					smp2p_int_ms = ctx->ipa_hw_started ? MPSS_M1_SMP2P_IPA_MS : MPSS_M1_SMP2P_NOIPA_MS;
				}
				uint64_t eff_smp2p_ms = !ctx->ipa_hw_started ? MPSS_M1_SMP2P_NOIPA_MS : smp2p_int_ms;
				if (now - t_last_smp2p >= eff_smp2p_ms) {
					struct mpss_smp2p_item in_w;
					t_last_smp2p = now;
					if (smp2p_in_off != 0U &&
					    smem_peek_ro((const volatile uint8_t *)smem_va, smem_sz, smp2p_in_off, &in_w, sizeof(in_w)) &&
					    in_w.magic == SMP2P_MAGIC) {
						mpss_smp2p_handle_ack((volatile uint8_t *)smem_va, smem_sz, ipcc_va,
						    smp2p_out_off, &in_w, &smp2p_agreed, &smp2p_racks, &smp2p_acked);
						mpss_m1_ipa_check_smp2p_in(ctx, &in_w);
						int e = smp2p_find_entry(&in_w, "slave-kernel");
						if (e >= 0) {
							uint32_t sv = in_w.entry[e].value;
							if ((sv & SMP2P_BIT_FATAL) != 0U) {
								fatal = true;
								crashed = true;
								mpss_read_crash_reason((const volatile uint8_t *)smem_va, smem_sz,
								    crash_buf, sizeof(crash_buf));
								say("mpss-m1:   MPSS FATAL during resident run (+%llu ms): \"%s\"\n",
								    (unsigned long long)(now - t_sess),
								    crash_buf[0] ? crash_buf : "(empty)");
								if (ctx->bb_bridge_active) {
									hakios_bb_bridge_dump_recent_qmi("fatal");
								}
								if (ctx->ipa_hw_started) {
									hakios_ipa_dump_fault_regs("resident_fatal");
								}
								break;
							}
							if (ctx->proxy_tr.held_mask != 0U) {
								enum mpss_proxy_action pact = mpss_proxy_handover_eval(
								    &ctx->proxy_tr, sv, true, glp->open, now);
								if (pact == MPSS_PROXY_ACT_DROP_ALL_HANDOVER) {
									(void)mpss_m1_drop_proxy_bits(&ctx->proxy_tr.held_mask,
									    MPSS_PROXY_ALL, "handover", &ctx->proxy_tr.drop_failures);
								} else if (pact == MPSS_PROXY_ACT_DROP_CE0_POST_AUTH) {
									(void)mpss_m1_drop_proxy_bits(&ctx->proxy_tr.held_mask,
									    MPSS_PROXY_CE0, "post-auth-ce0", &ctx->proxy_tr.drop_failures);
								} else if (pact == MPSS_PROXY_ACT_DROP_ALL_FALLBACK) {
									(void)mpss_m1_drop_proxy_bits(&ctx->proxy_tr.held_mask,
									    MPSS_PROXY_ALL, "handover-timeout-fallback",
									    &ctx->proxy_tr.drop_failures);
								}
							}
						}
					}
				}

				/* Sync live sysctl every 1 s (+ reap abandoned GLINK fragments); print concise heartbeat every 300 s */
				if (now - t_last_sync >= 1000ULL) {
					t_last_sync = now;
					gl_reap_stale_intents(glp, &ctx->gl_starve, now, &ctx->gl_partial_active, &ctx->gl_stale_tx_active);
					ctx->last_dark_backoff = idle_st.dark_backoff;
					mpss_m1_sync_stats(ctx, "running", keep, ssr_max, ctx->ssr_tr.total_crashes,
					    ctx->ssr_tr.window_restarts, t_m1_start, 0ULL, efs_ready,
					    ctx->proxy_tr.held_mask, ctx->proxy_tr.handover_seen, ready_ms, fatal, crash_buf);
				}
				if (now - t_last_hb >= 300000ULL) {
					t_last_hb = now;
					say("mpss-m1:   heartbeat +%llus: op_mode=%d(%s) tftp(rrq=%u/%u wrq=%u/%u req=%u) dhms(slabs=%u used=%lluK) rmtfs(r=%u w=%u) servreg(st=0x%x ack=%u)\n",
					    (unsigned long long)((now - t_m1_start) / 1000ULL),
					    qmip->dms_op_mode, mpss_m1_dms_op_name(qmip->dms_op_mode),
					    ctx->tftp.stats.rrq_cnt, ctx->tftp.stats.rrq_done,
					    ctx->tftp.stats.wrq_cnt, ctx->tftp.stats.wrq_done,
					    ctx->tftp.stats.requeue_cnt,
					    ctx->dhms.active_slabs, (unsigned long long)(ctx->dhms.used_bytes >> 10),
					    ctx->rmtfs.rd_ops, ctx->rmtfs.wr_ops,
					    ctx->servreg.pd_state, ctx->servreg.ack_cnt);
				}

				bool allow_dark = (!ctx->bb_bridge_active || ctx->bb_ready_gate.published) &&
				    (!ctx->ipa_hw_started || ctx->dpm_opened) &&
				    (ctx->smoke.state == MPSS_SMOKE_IDLE);
				uint32_t base_wait_ms = mpss_m1_idle_step(&idle_st, panel_dark, allow_dark,
				    did_work, tftp_pending, gl_rx_waiting(glp),
				    (uint32_t)sizeof(struct mpss_gl_msg), prev_woken,
				    ctx->ipa_hw_started, &smp2p_int_ms);
				if (ctx->ipa_hw_started) {
					bool any_act = did_work || tftp_pending ||
					    (gl_rx_waiting(glp) != 0U) || prev_woken;
					enum mpss_ipa_pm_action pm_act = mpss_ipa_pm_eval(&ctx->ipa_pm,
					    ctx->ipa_pm_enabled, true, panel_dark, allow_dark,
					    idle_st.dark_backoff, any_act, now);
					if (pm_act == MPSS_IPA_PM_ENTER_DARK_IDLE) {
						m1_ipa_rpmh_set_dark_idle(ctx, true);
					} else if (pm_act == MPSS_IPA_PM_EXIT_DARK_IDLE) {
						m1_ipa_rpmh_set_dark_idle(ctx, false);
					}
				}
				bool ipa_irq_armed = false;
				if (ctx->ipa_hw_started && !did_work && !tftp_pending && base_wait_ms >= 2U) {
					if (panel_dark) {
						hakios_ipa_clear_irq_coalesce();
					}
					if (hakios_ipa_gsi_irq_is_ready()) {
						ipa_irq_armed = hakios_ipa_gsi_irq_arm();
						if (!ipa_irq_armed && ipa_arm_retries < 2U) {
							ipa_arm_retries++;
							prev_woken = false;
							continue;
						}
					}
				}
				ipa_arm_retries = 0U;
				{
					static bool v26_mpss_cfg_done;
					static uint32_t v26_dark_irq_ms = MPSS_M1_V26_DARK_IRQ_DEFAULT_MS;
					static uint32_t v26_coal = 1U;
					if (!v26_mpss_cfg_done) {
						v26_mpss_cfg_done = true;
						(void)PE_parse_boot_argn("mpss_dark_irq_ms", &v26_dark_irq_ms, sizeof(v26_dark_irq_ms));
						(void)PE_parse_boot_argn("v26_dark_coalesce", &v26_coal, sizeof(v26_coal));
					}
					bool coalesce = (v26_coal != 0U);
					uint32_t irq_wait_ms = mpss_m1_idle_wait_with_irq(base_wait_ms,
					    idle_st.dark_backoff, ipa_irq_armed);
					uint32_t wait_ms = mpss_m1_idle_wait_v26(irq_wait_ms,
					    idle_st.dark_backoff, ipa_irq_armed, v26_dark_irq_ms);
					prev_woken = mpss_m1_wait_ms_leeway(wait_ms,
					    mpss_m1_dark_leeway_ms(wait_ms, idle_st.dark_backoff, coalesce));
				}
				if (ipa_irq_armed) {
					irq_fired_prev = hakios_ipa_gsi_irq_disarm();
				}
			}

			if (glp->broken && !crashed) {
				crashed = true;
				mpss_read_crash_reason((const volatile uint8_t *)smem_va, smem_sz, crash_buf, sizeof(crash_buf));
				say("mpss-m1:   GLINK broken -> triggering SSR teardown (crash=\"%s\")\n",
				    crash_buf[0] ? crash_buf : "(none)");
				if (ctx->ipa_hw_started) {
					hakios_ipa_dump_fault_regs("glink_broken");
				}
			}

			/* Cleanly stop active standalone IPA smoke PDN & close DPM port before closing GLINK */
			if (ctx->smoke.state != MPSS_SMOKE_IDLE) {
				mpss_m4_smoke_stop(ctx, ready_ms >= 0 && !fatal && !crashed, false);
			}
			if (ready_ms >= 0 && !fatal && !crashed && glp->open && !glp->broken &&
			    ctx->dpm_opened && ctx->dpm_found) {
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_DPM, ctx->dpm_node, ctx->dpm_port,
				    mpss_m4_smoke_next_txn(ctx), QMI_DPM_CLOSE_PORT);
				ctx->dpm_opened = false;
				say("mpss-ipa:  TX DPM_CLOSE_PORT -> %u:%u\n", ctx->dpm_node, ctx->dpm_port);
			}
			/* Best-effort LPM (<=1 s) before SSCTL when ONLINE was triggered this boot */
			if (ready_ms >= 0 && !fatal && !crashed && glp->open && !glp->broken &&
			    ctx->m2_dms_online_sent_this_boot && !ctx->bb_bridge_active && qmip->dms_found) {
				uint8_t lpm_pkt[16];
				uint32_t lpm_len = 0U;
				if (mpss_m2_dms_encode_set_op_mode(QMI_DMS_OP_LPM, lpm_pkt, (uint32_t)sizeof(lpm_pkt), &lpm_len)) {
					uint64_t t_lpm = now_ms();
					ctx->m2_dms_lpm_resp_rx = false;
					ctx->m2.dms_lpm_sent = true;
					(void)m1_send_qmi(m1_cb_qmi_tx, ctx, QRTR_LOCAL_PORT_DMS, qmip->dms_node, qmip->dms_port,
					    QMI_FLAG_REQ, 0x2201U, QMI_DMS_SET_OP_MODE, lpm_pkt, lpm_len);
					say("mpss-m2:   DMS SET_OPERATING_MODE(LPM) pre-shutdown sent (wait <=1000ms)\n");
					while (now_ms() - t_lpm < 1000ULL && !glp->broken && !ctx->m2_dms_lpm_resp_rx) {
						gl_pump(glp);
						for (struct mpss_gl_pkt *pkt = gl_rx_pop(glp); pkt != NULL; pkt = gl_rx_pop(glp)) {
							mpss_m1_qrtr_handle(ctx, pkt->data, pkt->len, t_boot);
							kfree_data(pkt, sizeof(*pkt) + pkt->len);
						}
						sleep_ms(5);
					}
					say("mpss-m2:   DMS pre-shutdown LPM: %s (+%llu ms)\n",
					    ctx->m2_dms_lpm_resp_rx ? "ACK" : "timeout",
					    (unsigned long long)(now_ms() - t_lpm));
				}
			}

			/* Graceful SSCTL shutdown when stopping cleanly (skip on crash!) */
			if (ready_ms >= 0 && !fatal && !crashed && glp->open && !glp->broken && qmip->ssctl_found) {
				uint64_t t_ss = now_ms();
				bool got_shut_ack = false;

				qmip->ssctl_resp_rx = false;
				qmip->ssctl_ind_rx = false;
				qmi_send_empty_req(glp, QRTR_LOCAL_PORT_SSCTL, qmip->ssctl_node, qmip->ssctl_port,
				    20U, QMI_SSCTL_SHUTDOWN_REQ);
				while (now_ms() - t_ss < MPSS_SSCTL_WAIT_MS && !glp->broken) {
					struct mpss_smp2p_item in_w;
					gl_pump(glp);
					for (struct mpss_gl_pkt *pkt = gl_rx_pop(glp); pkt != NULL; pkt = gl_rx_pop(glp)) {
						mpss_m1_qrtr_handle(ctx, pkt->data, pkt->len, t_boot);
						kfree_data(pkt, sizeof(*pkt) + pkt->len);
					}
					if (smp2p_in_off != 0U &&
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
				say("mpss-m1:   SSCTL graceful shutdown: %s (resp=%u ind=%u shut_ack=%u)\n",
				    ssctl_acked ? "ACK" : "timeout",
				    qmip->ssctl_resp_rx ? 1U : 0U, qmip->ssctl_ind_rx ? 1U : 0U,
				    got_shut_ack ? 1U : 0U);
				if (ssctl_acked) {
					sleep_ms(50);
				}
			}
			gl_cleanup(glp);
		}

		/* Fallback SMP2P stop when orderly shutdown or host-side GLINK fault occurred without FATAL */
		if (mpss_ssr_should_try_smp2p_stop(ready_ms, fatal, crashed, ctx->gl.broken, ssctl_acked) &&
		    smp2p_out_off != 0U) {
			uint32_t val_off = smp2p_out_off + SMP2P_OFF_VALUE(0);
			uint32_t prev_v = smem_rd32((const volatile uint8_t *)smem_va, smem_sz, val_off);
			smem_wr32((volatile uint8_t *)smem_va, smem_sz, val_off, prev_v | SMP2P_BIT_STOP_REQ);
			dsb_sy();
			wr32(ipcc_va + IPCC_REG_SEND, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_SMP2P);
			uint64_t t_stop = now_ms();
			while (now_ms() - t_stop < 1500ULL) {
				struct mpss_smp2p_item in_w;
				if (smp2p_in_off != 0U &&
				    smem_peek_ro((const volatile uint8_t *)smem_va, smem_sz, smp2p_in_off, &in_w, sizeof(in_w)) &&
				    in_w.magic == SMP2P_MAGIC) {
					int e = smp2p_find_entry(&in_w, "slave-kernel");
					if (e >= 0) {
						uint32_t sv = in_w.entry[e].value;
						if ((sv & SMP2P_BIT_FATAL) != 0U) {
							fatal = true;
							break;
						}
						if ((sv & (SMP2P_BIT_STOP_ACK | SMP2P_BIT_SHUTDOWN_ACK)) != 0U) {
							break;
						}
					}
				}
				sleep_ms(10);
			}
			smem_wr32((volatile uint8_t *)smem_va, smem_sz, val_off, prev_v & ~SMP2P_BIT_STOP_REQ);
			dsb_sy();
			wr32(ipcc_va + IPCC_REG_SEND, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_SMP2P);
		}

attempt_teardown:
		last_fatal = fatal;
		ctx->dpm_found = false;
		ctx->dpm_open_sent = false;
		ctx->dpm_opened = false;
		ctx->dpm_open_retries = 0U;
		ctx->wda_found = false;
		ctx->wds_found = false;
		mpss_m4_smoke_stop(ctx, false, true);
		if (ctx->bb_bridge_active && ctx->bb_ready_gate.published) {
			hakios_bb_bridge_set_modem_ready(false);
		}
		memset(&ctx->bb_ready_gate, 0, sizeof(ctx->bb_ready_gate));
		ctx->bb_ssr_online_sent = false;
		ctx->bb_ssr_online_done = false;
		ctx->bb_ssr_online_sent_ms = 0ULL;
		if (ctx->ipa_hw_started) {
			if (ctx->ipa_pm.dark_idle) {
				m1_ipa_rpmh_set_dark_idle(ctx, false);
			}
			m1_ipa_clear_pdp_state(ctx);
			ctx->ipa_mpss_found = false;
			/* SSR-safe partial quiesce: halts WAN channels & resets IPA QMI handshake */
			hakios_ipa_on_mpss_qmi_server(0U, 0U, false);
		}
		redwood_gps_unbind_transport();
		m1_gps_tx_reset(ctx);
		gl_cleanup(&ctx->gl);
		mpss_gl_tx_starve_reset_session(&ctx->gl_starve);
		hakios_tftp_reset_sessions(&ctx->tftp);
		ctx->tftp_nf_prev += ctx->tftp_log_flt.notfound_total;
		mpss_tftp_log_filter_reset(&ctx->tftp_log_flt);
		ctx->last_wda_qmap_ver = 0U;
		mpss_m1_rmtfs_reset_handles(&ctx->rmtfs, crashed || fatal || ssreq_restart);

		if (mod_loaded) {
			mpss_m1_notify_adsp_ssr(MPSS_SSCTL_EVT_BEFORE_SHUTDOWN, true, 150U, &adsp_ssctl_used);
		}
		bool ce0_bracketed = false;
		if ((__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & MPSS_PAS_ACTIVE_CORE) != 0U) {
			if (mod_loaded && mpss_m1_ce0_bracket(true, &ctx->proxy_tr.held_mask)) {
				ce0_bracketed = true;
				ctx->proxy_tr.ce0_shutdown_brackets++;
			}
			shut_core = mpss_pas_shutdown_one("modem", MPSS_PAS_CORE, MPSS_PAS_ACTIVE_CORE,
			    mod_loaded, &shut_retries);
		}
		if ((__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & MPSS_PAS_ACTIVE_DTB) != 0U) {
			shut_dtb = mpss_pas_shutdown_one("modem_dtb", MPSS_PAS_DTB, MPSS_PAS_ACTIVE_DTB,
			    false, NULL);
		}
		if (ce0_bracketed) {
			(void)mpss_m1_ce0_bracket(false, &ctx->proxy_tr.held_mask);
		}
		bool pas_core_dtb_clear = ((__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) &
		    (MPSS_PAS_ACTIVE_CORE | MPSS_PAS_ACTIVE_DTB)) == 0U);
		if (shut_core == 0 &&
		    (__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & MPSS_PAS_ACTIVE_CORE) == 0U) {
			/* Zero GLINK SMEM descriptor while MPSS is 100% stopped so next boot starts clean */
			uint32_t gdesc_sz = 0U;
			uint32_t gdesc_off = mpss_smem_find_item((const volatile uint8_t *)smem_va, smem_sz,
			    ITEM_GLINK_DESC, &gdesc_sz);
			if (gdesc_off != 0U && gdesc_sz >= 32U) {
				for (uint32_t a = 0U; a < 32U; a += 4U) {
					smem_wr32((volatile uint8_t *)smem_va, smem_sz, gdesc_off + a, 0U);
				}
				dsb_sy();
			}
			/* IPA SSR AFTER_SHUTDOWN: zero the 4 Modem SRAM slices (Q6 SMEM 497 kept intact) */
			if (ctx->ipa_hw_started) {
				int prc = hakios_ipa_ssr_post_shutdown();
				say("mpss-ipa:  IPA v5.5 SSR AFTER_SHUTDOWN rc=%d\n", prc);
			}
		}
		if (mod_loaded) {
			mpss_m1_notify_adsp_ssr(MPSS_SSCTL_EVT_AFTER_SHUTDOWN, true, 150U, &adsp_ssctl_used);
		}
		if (aop_on) {
			(void)hakios_aop_send("{class: image, res: load_state, name: modem, val: off}");
		}
		/* Stock qcom_q6v5_pas.ko adsp_stop(): unassign & zero exclusive DSM1/DSM2 (MSS_MSA -> HLOS) */
		bool dsm_unassigned_ok = true;
		if (dsm_assigned && shut_core == 0 && shut_dtb == 0 && pas_core_dtb_clear) {
			dsm_unassigned_ok = mpss_dsm_unassign_to_hlos(stage_base, true);
			if (dsm_unassigned_ok) {
				dsm_assigned = false;
			}
		}
		mpss_m1_drop_proxy(&ctx->proxy_tr.held_mask, (crashed || fatal) ? "crash-teardown" : "shutdown");

		/* Disable IPCC client 2 signals and let redwood_adsp.c drain any final doorbell */
		wr32(ipcc_va + IPCC_REG_DISABLE, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_SMP2P);
		wr32(ipcc_va + IPCC_REG_DISABLE, (IPCC_CLIENT_MPSS << 16) | IPCC_SIG_GLINK);
		hakios_mpss_state = 1;
		sleep_ms(30);
		hakios_mpss_state = -1;

		/* Bust TCSR SMEM hwspinlock #3 ONLY after MPSS is stopped if crashed MPSS still held it */
		if (shut_core == 0 &&
		    (__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & MPSS_PAS_ACTIVE_CORE) == 0U &&
		    tcsr_va != 0) {
			lck_mtx_lock(&redwood_smem_alloc_lock);
			uint32_t owner = rd32(tcsr_va);
			if (owner == NX_TCSR_LOCK_OWNER_MPSS) {
				wr32(tcsr_va, 0U);
				dsb_sy();
				say("mpss-m1:   busted stuck TCSR SMEM hwlock held by MPSS (owner=%u -> 0)\n", owner);
			}
			lck_mtx_unlock(&redwood_smem_alloc_lock);
		}

		/* Return all DHMS memshare slabs to HLOS ONLY once MPSS PAS core is 100% stopped */
		if ((__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & MPSS_PAS_ACTIVE_CORE) == 0U) {
			uint32_t rel = mpss_m1_dhms_release_all(&ctx->dhms, true);
			if (rel > 0U) {
				say("mpss-m1:   dhms returned %u slab(s) to HLOS\n", rel);
			}
		}

		if (crashed || fatal || ssreq_restart) {
			if (ctx->bb_bridge_active) {
				hakios_bb_bridge_ssr_notify();
			}
			uint64_t t_td = now_ms();
			uint64_t sess_uptime_ms = (t_sess_start != 0ULL && t_td >= t_sess_start) ?
			    (t_td - t_sess_start) : 0ULL;
			uint32_t backoff_ms = 0U;
			enum mpss_ssr_deny_reason deny_reason = MPSS_SSR_ALLOW;
			bool stop_req = (__atomic_load_n(&mpss_m1_stop_req, __ATOMIC_ACQUIRE) != 0U);
			bool can_restart = mpss_ssr_policy_eval(&ctx->ssr_tr, crashed, fatal, ssreq_restart,
			    ready_ms, sess_uptime_ms, shut_core, shut_dtb, !pas_core_dtb_clear,
			    dsm_unassigned_ok, stop_req, ssr_max, &backoff_ms, &deny_reason);
			say("mpss-m1:   SSR %s #%u handled (ready_ms=%d up_s=%llu ssctl=%u shut=%d/%d win=%u/%u tot=%u hr=%u backoff=%ums -> %s)\n",
			    (ssreq_restart && !crashed && !fatal) ? "ssreq" : "crash",
			    (ssreq_restart && !crashed && !fatal) ? ctx->ssr_tr.ssreq_restarts : ctx->ssr_tr.total_crashes,
			    ready_ms, (unsigned long long)(sess_uptime_ms / 1000ULL),
			    ssctl_acked ? 1U : 0U, shut_core, shut_dtb,
			    ctx->ssr_tr.window_restarts, ssr_max, ctx->ssr_tr.total_restarts,
			    ctx->ssr_tr.healthy_resets, backoff_ms, mpss_ssr_deny_name(deny_reason));
			if (can_restart) {
				mpss_m1_sync_stats(ctx, "ssr_restarting", keep, ssr_max, ctx->ssr_tr.total_crashes,
				    ctx->ssr_tr.window_restarts, t_m1_start, 0ULL, efs_ready,
				    ctx->proxy_tr.held_mask, false, ready_ms, fatal, crash_buf);
				(void)mpss_m1_wait_ms_leeway(backoff_ms, 0U);
				continue;
			}
		}
		break;
	}

final_cleanup:
	if (ctx != NULL && ctx->proxy_tr.held_mask != 0U) {
		mpss_m1_drop_proxy(&ctx->proxy_tr.held_mask, "final-cleanup");
	}
	redwood_gps_unbind_transport();
	if (ctx != NULL) {
		m1_gps_tx_reset(ctx);
	}
	if (adsp_ssctl_used) {
		(void)redwood_adsp_qrtr_del_client(QRTR_LOCAL_PORT_ADSP_SSCTL);
		adsp_ssctl_used = false;
	}
	if (ctx != NULL && ctx->bb_bridge_active) {
		if (ctx->bb_ready_gate.published) {
			hakios_bb_bridge_set_modem_ready(false);
			ctx->bb_ready_gate.published = false;
		}
		hakios_bb_bridge_bind_transport(NULL, NULL, NULL);
		hakios_bb_bridge_set_uim_prov_cb(NULL, NULL);
		hakios_bb_bridge_set_tx_wake_cb(NULL, NULL);
		if (ctx->ipa_enabled) {
			hakios_bb_qmux_set_default_pdp_cb(NULL, NULL);
			hakios_bb_qmux_set_default_qmap_cb(NULL, NULL);
			hakios_ipa_set_ipv6_dad_cb(NULL, NULL);
		}
	}
	if (ctx != NULL && ctx->ipa_enabled) {
		hakios_ipa_set_tx_wake_cb(NULL, NULL);
		hakios_ipa_set_rx_irq_wake_cb(NULL, NULL);
	}
	if (ctx != NULL && ctx->ipa_hw_started) {
		m1_ipa_clear_pdp_state(ctx);
		(void)hakios_ipa_quiesce(true);
		ctx->ipa_hw_started = false;
	}
	if ((__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & MPSS_PAS_ACTIVE_IPA) != 0U) {
		(void)mpss_pas_shutdown_one("ipa_fws", MPSS_PAS_IPA, MPSS_PAS_ACTIVE_IPA, false, NULL);
	}
	if (ctx != NULL) {
		hakios_tftp_fini(&ctx->tftp);
		hakios_fat16_fini(&ctx->fat);
		mpss_m1_rmtfs_cleanup(&ctx->rmtfs);
	}
	if (rmtfs_map.raw_va != 0) {
		if ((__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & MPSS_PAS_ACTIVE_CORE) == 0U) {
			io_zero_wcomb(rmtfs_map.va, (size_t)MPSS_RMTFS_MEM_SIZE);
			dsb_sy();
		}
		mpss_iomap_close(&rmtfs_map);
	}
	if (dsm_assigned &&
	    (__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) &
	        (MPSS_PAS_ACTIVE_CORE | MPSS_PAS_ACTIVE_DTB)) == 0U) {
		(void)mpss_dsm_unassign_to_hlos(stage_base, true);
		dsm_assigned = false;
	}
	if (rmtfs_assigned &&
	    (__atomic_load_n(&mpss_pas_active_mask, __ATOMIC_ACQUIRE) & MPSS_PAS_ACTIVE_CORE) == 0U) {
		static const uint32_t src_shared[2] = { MPSS_VMID_HLOS, MPSS_VMID_MSS_MSA };
		static const uint32_t dst_hlos[1] = { MPSS_VMID_HLOS };
		static const uint32_t perm_rw[1] = { MPSS_PERM_RW };
		(void)mpss_assign_mem_ex(stage_base, rmtfs_pa, MPSS_RMTFS_MEM_SIZE,
		    src_shared, 2U, dst_hlos, perm_rw, 1U, "m1-rmtfs->hlos");
	}
	mpss_iomap_close(&ipcc_map);
	mpss_iomap_close(&tcsr_map);
	mpss_iomap_close(&smem_map);

	(void)mpss_m1_verify_efs("shutdown");
	bool ssr_exhausted = (ctx != NULL) &&
	    (ctx->ssr_tr.last_deny == MPSS_SSR_DENY_WINDOW_EXHAUSTED ||
	     ctx->ssr_tr.last_deny == MPSS_SSR_DENY_TOTAL_CAP);
	const char *final_st = ((last_fatal || (ctx != NULL && ctx->ssr_tr.total_crashes > 0U)) && ssr_exhausted) ?
	    "ssr_exhausted" :
	    ((ctx != NULL && ctx->qmi.dms_op_mode == 0) ? "m1_online_stopped" : "m1_stopped");
	mpss_m1_sync_stats(ctx, final_st, keep, ssr_max,
	    ctx != NULL ? ctx->ssr_tr.total_crashes : 0U,
	    ctx != NULL ? ctx->ssr_tr.window_restarts : 0U,
	    t_m1_start, now_ms(), efs_ready,
	    ctx != NULL ? ctx->proxy_tr.held_mask : 0U,
	    ctx != NULL ? ctx->proxy_tr.handover_seen : false,
	    last_ready_ms, last_fatal, crash_buf);

	if (ctx != NULL) {
		kfree_data(ctx, sizeof(*ctx));
	}
	say("mpss-m1: === END M1 RESIDENT MPSS MODE (state=%s, efs_verify_rc=%d, shared rails untouched) ===\n",
	    final_st, m1_stats.efs_verify_rc);
}

/* ---- Background survey / probe thread ---- */

static void
mpss_l1_thread(__unused void *param, __unused wait_result_t w)
{
	uint32_t mode = mpss_probe_mode;
	uint32_t delay_s = mpss_l1_default_delay_s(mode, hakios_bb_bridge_enabled());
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
	if (mode == 5U || mode == 6U) {
		strlcpy(m1_stats.state, "waiting", sizeof(m1_stats.state));
	}
	lck_mtx_unlock(&modem_l1_lock);

	say("mpss-l1: scheduled MPSS probe mode=%u for %s in %u s (%s)\n",
	    mode, dev != NULL ? dev : "sm8750", delay_s,
	    mode == 1U ? "zero LUN5/EFS access, 100% zero hw writes" :
	    (mode == 6U ? "M1+M2 resident+UIM/NAS diag, zero LUN5 writes" :
	    (mode == 5U ? "M1 resident, zero LUN5 writes" : "zero LUN5/EFS access")));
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
	} else if (mode == 5U || mode == 6U) {
		lck_mtx_lock(&modem_l1_lock);
		strlcpy(l2_stats.state, mode == 6U ? "m2_running" : "m1_running", sizeof(l2_stats.state));
		strlcpy(m1_stats.state, "starting", sizeof(m1_stats.state));
		lck_mtx_unlock(&modem_l1_lock);
		mpss_m1_run(soc, mode);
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
	redwood_gps_init();
	/* Publish M3 virtual baseband services & /baseband DT node synchronously BEFORE PID 1 (launchd) */
	__unused bool bb_started = (hakios_soc_is_sm8750() && hakios_bb_bridge_enabled()) ?
	    hakios_bb_bridge_start() : false;
	uint32_t mode = 0;
	thread_t thread = THREAD_NULL;

	if (!PE_parse_boot_argn("mpss_probe", &mode, sizeof(mode)) || mode == 0) {
		return;
	}
	if (mode > 6U) {
		say("mpss-l1: refusing mpss_probe=%u (allowed: 1=L1 ro, 2=L2-A PAS preflight, 3=L2-B boot+QMI, 4=L3a pd-mapper+RAM-rmtfs+DMS/UIM, 5=M1 resident+TFTP+DHMS+EFS-RAM+SSR, 6=M1+M2 UIM/NAS diag)\n", mode);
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

#endif /* !HAKIOS_MODEM_M1_HOST_TEST */
