/*
 * hakios_nx789j_modem.c -- Phase 2 L1 strict read-only MPSS survey for NX789J (SM8750)
 *
 * Triggered ONLY when boot-arg mpss_probe=1 is passed (default 0: zero overhead, no thread).
 * Delays 45 seconds by default (overridable via mpss_probe_delay=S) to stay clear of early
 * GPU/ADSP/Wi-Fi boot traffic, then performs five strictly read-only checks:
 *
 *   1. Reserved memory layout verification: checks NX789J MPSS/DSM/DTB/IPA carveouts
 *      (0x84A00000..0x9B09A000, verified against nx789j-stock.dts and modem_dtb.b01)
 *      for zero overlap against live XNU physBase/memSize, framebuffer, lowdma, payload,
 *      ADSP, ramoops and splash regions.
 *   2. UFS LUN 4 modem_b/modem_a FAT16 read-only inventory + 256 KiB chunked streaming
 *      integrity verification of modem_dtb.mdt/modem.mdt and all PT_LOAD .bNN segments
 *      (via redwood_modem_fat_* without touching kept[128] or retaining 70.7 MiB in heap).
 *   3. Read-only aop_cmd_db_region (0x81C60000) lookup of cx.lvl / mss.lvl / mx.lvl /
 *      mxc.lvl, MC0 / SH0 / ACV, shared RF/clock rails, and candidate UIM LDOs.
 *   4. Read-only SMEM (0x81D00000) APPS<->MPSS (0<->1) partition & SMP2P (435/428) /
 *      GLINK (478/479/480) / crash reason (421) inspection.
 *   5. Read-only APPS SMMU (0x15000000) GR0 SMR/S2CR & free context-bank headroom audit,
 *      including conflict checks for IPA v5.5 Stream IDs (0x4a0/0x4a1/0x4a2/0x4a4).
 *
 * ABSOLUTE SAFETY BOUNDARIES:
 *   - ZERO hardware register writes (no wr(), no SCM/PAS calls, no RPMh votes, no AOSS
 *     QMP writes, no SMEM writes, no TCSR mutex locks, and NO read of destructive
 *     IPCC_RECEIVED register so ADSP doorbells are never disturbed).
 *   - ZERO access to UFS LUN 5 (/dev/block/sdf: modemst1, modemst2, fsg, fsc, ztecfg) or
 *     any EFS/NV partition; UFS reads are restricted to read-only LUN 4 modem_b/modem_a.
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

/* Streaming read-only FAT16 API from bsd/dev/redwood_image.c */
extern int redwood_modem_fat_info(char *part_out, size_t part_cap, uint32_t *bps_out, uint32_t *csz_out, uint32_t *entries_out);
extern int redwood_modem_fat_iter(int (*cb)(const char *name, uint32_t size, bool is_dir, void *ctx), void *ctx);
extern int redwood_modem_fat_open(const char *name, void **handle_out, uint64_t *size_out);
extern int redwood_modem_fat_read(void *handle, uint64_t offset, void *buf, size_t len, size_t *got_out);
extern void redwood_modem_fat_close(void *handle);

void hakios_nx789j_modem_init(void);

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
	vm_offset_t va;
	const struct mpss_cmd_db_header *db;
	uint32_t found = 0;
	bool cx_ok = false, mss_ok = false;

	say("mpss-l1: [3/5] read-only cmd_db lookup @ 0x%llx (%lu KiB)\n", pa, CMD_DB_SIZE >> 10);
	va = ml_io_map_unmappable((vm_offset_t)pa, CMD_DB_SIZE, VM_WIMG_WCOMB);
	if (va == 0) {
		say("mpss-l1: [3/5] ml_io_map_unmappable(cmd_db) failed\n");
		return;
	}
	db = (const struct mpss_cmd_db_header *)va;
	if (!(db->magic[0] == 0xDB && db->magic[1] == 0x30 && db->magic[2] == 0x03 && db->magic[3] == 0x0C)) {
		say("mpss-l1: [3/5] invalid cmd_db magic %02x %02x %02x %02x\n",
		    db->magic[0], db->magic[1], db->magic[2], db->magic[3]);
		ml_io_unmap(va, CMD_DB_SIZE);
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
	ml_io_unmap(va, CMD_DB_SIZE);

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
	vm_offset_t va;
	const volatile uint8_t *base;
	uint32_t cl = 0, psz = 0, free_b = 0, p_mpss, p_glob;
	struct mpss_smem_item *items = NULL;
	unsigned cnt = 0;
	const struct mpss_smem_item *it_in, *it_out, *it_desc, *it_tx, *it_rx, *it_crash;
	int32_t slave_val = -1;

	say("mpss-l1: [4/5] read-only SMEM/SMP2P inspection @ 0x%llx (%u KiB) [zero writes, IPCC untouched]\n",
	    pa, sz >> 10);
	va = ml_io_map_unmappable((vm_offset_t)pa, sz, VM_WIMG_WCOMB);
	if (va == 0) {
		say("mpss-l1: [4/5] ml_io_map_unmappable(smem) failed\n");
		return;
	}
	base = (const volatile uint8_t *)va;
	items = kalloc_data(128 * sizeof(*items), Z_WAITOK | Z_ZERO);
	if (items == NULL) {
		ml_io_unmap(va, sz);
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
	ml_io_unmap(va, sz);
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
	vm_offset_t smmu;
	uint32_t scr0, idr0, idr1, idr2, smrs, banks, page, pages;
	uint32_t smr_used = 0, cb_ref_cnt = 0, ipa_conflicts = 0;
	uint64_t cb_ref_bits[4] = { 0, 0, 0, 0 };

	say("mpss-l1: [5/5] read-only APPS SMMU GR0 audit @ 0x%llx\n", pa);
	smmu = ml_io_map_unmappable((vm_offset_t)pa, APPS_SMMU_SIZE, VM_WIMG_IO);
	if (smmu == 0) {
		say("mpss-l1: [5/5] ml_io_map_unmappable(apps_smmu) failed\n");
		return;
	}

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

	ml_io_unmap(smmu, APPS_SMMU_SIZE);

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

/* ---- Background survey thread ---- */

static void
mpss_l1_thread(__unused void *param, __unused wait_result_t w)
{
	uint32_t delay_s = MPSS_L1_DEFAULT_DELAY_S;
	const struct hakios_soc_facts *soc = hakios_soc_facts();
	const char *dev = hakios_soc_device();

	(void)PE_parse_boot_argn("mpss_probe_delay", &delay_s, sizeof(delay_s));
	if (delay_s > 600U) {
		delay_s = 600U;
	}
	lck_mtx_lock(&modem_l1_lock);
	strlcpy(l1_stats.state, "waiting", sizeof(l1_stats.state));
	lck_mtx_unlock(&modem_l1_lock);

	say("mpss-l1: scheduled strict read-only MPSS survey for %s in %u s (zero writes, zero LUN5/EFS access)\n",
	    dev != NULL ? dev : "sm8750", delay_s);
	if (delay_s > 0) {
		delay_for_interval(delay_s * 1000U, NSEC_PER_MSEC);
	}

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
	lck_mtx_unlock(&modem_l1_lock);

	say("mpss-l1: === END L1 READ-ONLY MPSS SURVEY (state=%s) ===\n", final_state);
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
	if (mode != 1) {
		say("mpss-l1: refusing mpss_probe=%u (Phase 2 allows strict read-only mpss_probe=1 only)\n", mode);
		return;
	}
	if (!hakios_soc_is_sm8750()) {
		say("mpss-l1: skipping on non-SM8750 platform (%s)\n",
		    hakios_soc_device() != NULL ? hakios_soc_device() : "unknown");
		return;
	}
	if (kernel_thread_start(mpss_l1_thread, NULL, &thread) != KERN_SUCCESS) {
		say("mpss-l1: failed to start L1 survey thread\n");
		return;
	}
	thread_deallocate(thread);
}
