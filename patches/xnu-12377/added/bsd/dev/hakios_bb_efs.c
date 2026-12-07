/*
 * hakios_bb_efs.c -- NX789J (SM8750) Baseband M0 EFS Hardware Safety Gate & RAM Shadow
 *
 * 1. Hardware Write Gate (ALWAYS ARMED, independent of bb_efs boot-arg):
 *    Refuses every write-class / destructive operation (WRITE, UNMAP/DISCARD, FORMAT,
 *    WRITE BUFFER, FLUSH, unknown ops) targeting:
 *      - Entire UFS LUN 5 (sdf: modemst1, modemst2, fsg, fsc, ztecfg, ALIGN_TO_128K_2)
 *        matched by LUN index, UEFI unit index, GPT name, and GPT Type GUID.
 *      - UFS LUN 4 modem_a / modem_b (by GPT name, Type GUID, or LUN 4 LBA overlap).
 *      - All Slot B (*_b) partitions across all LUNs (name suffix "_b", apdpb, LUN 2 sdc,
 *        LUN 4 Slot B LBA span, and known Slot B Type GUIDs).
 *      - Destructive operations (UNMAP/DISCARD, FORMAT, WRITE BUFFER) globally.
 *      - Non-LUN0 writes (only LUN 0 darwin / unixnu may proceed to their own whitelists).
 *    Returns EPERM, increments kern.hakios_bb_efs.denied, and logs one concise line.
 *
 * 2. LUN 5 Read-Only Snapshot + RAM Shadow (gated on boot-arg bb_efs=0/1, default 0):
 *    - When bb_efs=0 (default): zero LUN 5 I/O, zero RAM allocation, zero overhead.
 *    - When bb_efs=1: parses LUN 5 GPT (CRC32 verified), cross-checks partition geometry
 *      against NX789J partition-table.md, reads ONLY modemst1/modemst2/fsg/fsc into
 *      kernel RAM shadows, records pure-integer SHA-256 digests, and NEVER reads ztecfg.
 *    - hakios_bb_efs_write() mutates ONLY the RAM shadow (never touches UFS).
 *    - hakios_bb_efs_verify() re-reads LUN 5 directly and compares SHA-256 against boot
 *      digests (0 = unchanged, -1 = mismatch or read/GPT error; caller decides panic).
 *    - Privacy: NEVER logs EFS plaintext bytes.
 */

#ifdef HAKIOS_BB_EFS_HOST_TEST
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hakios_bb_efs.h"
#else
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <os/atomic_private.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/hakios_bb_efs.h>
#endif

/* ---- Platform abstraction (XNU kernel vs host ASan+UBSan tests) ---- */

#ifdef HAKIOS_BB_EFS_HOST_TEST

#ifdef HAKIOS_BB_EFS_HOST_PTHREAD
#include <pthread.h>
static pthread_mutex_t g_test_efs_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_test_log_mtx = PTHREAD_MUTEX_INITIALIZER;
#endif

static uint64_t g_test_log_lines;
static char g_test_last_log[256];

static void __attribute__((format(printf, 1, 2)))
efs_test_log(const char *fmt, ...)
{
	va_list ap;

#ifdef HAKIOS_BB_EFS_HOST_PTHREAD
	pthread_mutex_lock(&g_test_log_mtx);
#endif
	va_start(ap, fmt);
	(void)vsnprintf(g_test_last_log, sizeof(g_test_last_log), fmt, ap);
	va_end(ap);
	g_test_log_lines++;
#ifdef HAKIOS_BB_EFS_HOST_PTHREAD
	pthread_mutex_unlock(&g_test_log_mtx);
#endif
}

#define EFS_LOG(fmt, ...)           efs_test_log(fmt, ##__VA_ARGS__)
#define EFS_ATOMIC_INC(p)           __atomic_add_fetch((p), 1ULL, __ATOMIC_RELAXED)
#define EFS_ATOMIC_LOAD_U32(p)      __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define EFS_ATOMIC_STORE_U32(p, v)  __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define EFS_ATOMIC_LOAD_U64(p)      __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define EFS_ATOMIC_LOAD_BOOL(p)     __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define EFS_ATOMIC_STORE_BOOL(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define EFS_ALLOC(sz)           malloc((size_t)(sz))
#define EFS_FREE(ptr, sz)       do { (void)(sz); free(ptr); } while (0)
#ifdef HAKIOS_BB_EFS_HOST_PTHREAD
#define EFS_LOCK()              pthread_mutex_lock(&g_test_efs_mtx)
#define EFS_UNLOCK()            pthread_mutex_unlock(&g_test_efs_mtx)
#else
#define EFS_LOCK()              do {} while (0)
#define EFS_UNLOCK()            do {} while (0)
#endif

static hakios_bb_efs_lun_read_fn g_test_reader;
static void *g_test_reader_ctx;
static bool g_test_enabled = true;

static int
efs_read_lun5(uint64_t offset, void *buf, uint64_t len)
{
	if (g_test_reader == NULL) {
		return ENXIO;
	}
	return g_test_reader(5u, offset, buf, len, g_test_reader_ctx);
}

static bool
efs_boot_arg_enabled(void)
{
	return g_test_enabled;
}

#else /* KERNEL */

#define EFS_LOG(fmt, ...)           printf(fmt, ##__VA_ARGS__)
#define EFS_ATOMIC_INC(p)           os_atomic_inc((p), relaxed)
#define EFS_ATOMIC_LOAD_U32(p)      os_atomic_load((p), acquire)
#define EFS_ATOMIC_STORE_U32(p, v)  os_atomic_store((p), (v), release)
#define EFS_ATOMIC_LOAD_U64(p)      os_atomic_load((p), acquire)
#define EFS_ATOMIC_LOAD_BOOL(p)     os_atomic_load((p), acquire)
#define EFS_ATOMIC_STORE_BOOL(p, v) os_atomic_store((p), (v), release)
#define EFS_ALLOC(sz)           kalloc_data((vm_size_t)(sz), Z_WAITOK)
#define EFS_FREE(ptr, sz)       kfree_data((ptr), (vm_size_t)(sz))

static LCK_GRP_DECLARE(g_efs_lck_grp, "hakios-bb-efs");
static LCK_MTX_DECLARE(g_efs_lock, &g_efs_lck_grp);

#define EFS_LOCK()              lck_mtx_lock(&g_efs_lock)
#define EFS_UNLOCK()            lck_mtx_unlock(&g_efs_lock)

static int
efs_read_lun5(uint64_t offset, void *buf, uint64_t len)
{
	return redwood_ufs_read_lun(5u, offset, buf, len);
}

static bool
efs_boot_arg_enabled(void)
{
	uint32_t val = 0u;

	(void)PE_parse_boot_argn("bb_efs", &val, sizeof(val));
	return val != 0u;
}

#endif /* HAKIOS_BB_EFS_HOST_TEST */

/* ---- Constants, GPT Geometry (NX789J partition-table.md) & GUID tables ---- */

#define EFS_SECTOR_BYTES        4096ULL
#define EFS_GPT_ENTRY_BYTES     128U
#define EFS_GPT_MAX_ENTRIES     256U
#define EFS_GPT_MAX_EBLOCKS     ((EFS_GPT_MAX_ENTRIES * EFS_GPT_ENTRY_BYTES + 4095U) / 4096U)
#define EFS_LUN5_MAX_BLOCKS     262144ULL  /* 1 GiB sanity ceiling (real LUN5 is 32 MiB = 8192 blks) */
#define EFS_PART_MAX_BYTES      (16ULL << 20) /* 16 MiB per-partition sanity ceiling */
#define EFS_IO_CHUNK_BYTES      (64U << 10)   /* 64 KiB streaming buffer (heap, not stack) */
#define EFS_DENY_LOG_BURST      64ULL

/* NX789J LUN 4 (sde) modem & Slot B LBA spans from partition-table.md */
#define NX_LUN4_MODEM_A_FIRST   4870ULL
#define NX_LUN4_MODEM_A_LAST    94469ULL
#define NX_LUN4_MODEM_B_FIRST   357184ULL
#define NX_LUN4_MODEM_B_LAST    446783ULL
#define NX_LUN4_SLOT_B_FIRST    352320ULL  /* uefi_b .. splash_b */
#define NX_LUN4_SLOT_B_LAST     696953ULL

#define EFS_GUID_BYTES(a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
	{ \
		(uint8_t)((a) & 0xffu), (uint8_t)(((a) >> 8) & 0xffu), \
		(uint8_t)(((a) >> 16) & 0xffu), (uint8_t)(((a) >> 24) & 0xffu), \
		(uint8_t)((b) & 0xffu), (uint8_t)(((b) >> 8) & 0xffu), \
		(uint8_t)((c) & 0xffu), (uint8_t)(((c) >> 8) & 0xffu), \
		(d0), (d1), (d2), (d3), (d4), (d5), (d6), (d7) \
	}

/* Verified NX789J LUN 5 (sdf) GPT Type GUIDs (from gpt_sdf.bin) */
static const uint8_t g_efs_type_guids[][16] = {
	/* modemst1: ebbeadaf-22c9-e33b-8f5d-0e81686a68cb */
	EFS_GUID_BYTES(0xebbeadafu, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu),
	/* modemst2: 0a288b1f-22c9-e33b-8f5d-0e81686a68cb */
	EFS_GUID_BYTES(0x0a288b1fu, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu),
	/* fsg:      638ff8e2-22c9-e33b-8f5d-0e81686a68cb */
	EFS_GUID_BYTES(0x638ff8e2u, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu),
	/* fsc:      57b90a16-22c9-e33b-8f5d-0e81686a68cb */
	EFS_GUID_BYTES(0x57b90a16u, 0x22c9u, 0xe33bu, 0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu),
	/* ztecfg:   d0271ee3-60f5-571f-b92a-9d9c6b00907c */
	EFS_GUID_BYTES(0xd0271ee3u, 0x60f5u, 0x571fu, 0xb9u, 0x2au, 0x9du, 0x9cu, 0x6bu, 0x00u, 0x90u, 0x7cu),
	/* ALIGN_TO_128K_2: 6891a3b7-0ccc-4705-bb53-2673cac193bd */
	EFS_GUID_BYTES(0x6891a3b7u, 0x0cccu, 0x4705u, 0xbbu, 0x53u, 0x26u, 0x73u, 0xcau, 0xc1u, 0x93u, 0xbdu),
};

/* Verified NX789J LUN 4 modem Type GUIDs (from gpt_sde.bin) */
static const uint8_t g_modem_type_guids[][16] = {
	/* modem_a (inactive QCOM A/B firmware): 77036cd4-03d5-42bb-8ed1-37e5a88baa34 */
	EFS_GUID_BYTES(0x77036cd4u, 0x03d5u, 0x42bbu, 0x8eu, 0xd1u, 0x37u, 0xe5u, 0xa8u, 0x8bu, 0xaau, 0x34u),
	/* modem_b (FAT16 Basic Data on LUN 4): ebd0a0a2-b9e5-4433-87c0-68b6b72699c7 */
	EFS_GUID_BYTES(0xebd0a0a2u, 0xb9e5u, 0x4433u, 0x87u, 0xc0u, 0x68u, 0xb6u, 0xb7u, 0x26u, 0x99u, 0xc7u),
};

/* Verified NX789J Slot B Type GUIDs (from gpt_head.bin, gpt_sdc.bin, gpt_sde.bin) */
static const uint8_t g_slot_b_type_guids[][16] = {
	/* vbmeta_system_b */
	EFS_GUID_BYTES(0x1344859du, 0x3a6au, 0x4c14u, 0xa3u, 0x16u, 0x9eu, 0x69u, 0x6bu, 0x3au, 0x54u, 0x00u),
	/* uefi_b */
	EFS_GUID_BYTES(0x400ffdcdu, 0x22e0u, 0x47e7u, 0x9au, 0x23u, 0xf1u, 0x6eu, 0xd9u, 0x38u, 0x23u, 0x88u),
	/* boot_b */
	EFS_GUID_BYTES(0x20117f86u, 0xe985u, 0x4357u, 0xb9u, 0xeeu, 0x37u, 0x4bu, 0xc1u, 0xd8u, 0x48u, 0x7du),
	/* vendor_boot_b */
	EFS_GUID_BYTES(0x6d286a7fu, 0x9f1eu, 0x46b3u, 0xacu, 0xf4u, 0x96u, 0xa0u, 0x59u, 0x1fu, 0xe6u, 0x6fu),
	/* dtbo_b */
	EFS_GUID_BYTES(0x24d0d418u, 0xd31du, 0x4d8du, 0xacu, 0x2cu, 0x4du, 0x43u, 0x05u, 0x18u, 0x84u, 0x50u),
	/* abl_b */
	EFS_GUID_BYTES(0xbd6928a1u, 0x4ce0u, 0xa038u, 0x4fu, 0x3au, 0x14u, 0x95u, 0xe3u, 0xedu, 0xdfu, 0xfbu),
	/* dsp_b */
	EFS_GUID_BYTES(0x7efe5010u, 0x2a1au, 0x4a1au, 0xb8u, 0xbcu, 0x99u, 0x02u, 0x57u, 0x81u, 0x35u, 0x12u),
	/* bluetooth_b */
	EFS_GUID_BYTES(0x6cb747f1u, 0xc2efu, 0x4092u, 0xadu, 0xd0u, 0xcau, 0x39u, 0xf7u, 0x9cu, 0x7au, 0xf4u),
	/* tz_b */
	EFS_GUID_BYTES(0xa053aa7fu, 0x40b8u, 0x4b1cu, 0xbau, 0x08u, 0x2fu, 0x68u, 0xacu, 0x71u, 0xa4u, 0xf4u),
	/* hyp_b */
	EFS_GUID_BYTES(0xe1a6a689u, 0x0c8du, 0x4cc6u, 0xb4u, 0xe8u, 0x55u, 0xa4u, 0x32u, 0x0fu, 0xbdu, 0x8au),
	/* vbmeta_b */
	EFS_GUID_BYTES(0x4b7a15d6u, 0x322cu, 0x42acu, 0x81u, 0x10u, 0x88u, 0xb7u, 0xdau, 0x0cu, 0x5du, 0x77u),
	/* init_boot_a/b */
	EFS_GUID_BYTES(0xe5b0f3f7u, 0x6606u, 0x43dau, 0xbcu, 0xe1u, 0x84u, 0xdcu, 0x0au, 0x23u, 0x9du, 0xddu),
	/* recovery_b */
	EFS_GUID_BYTES(0xd504d6dbu, 0xfa92u, 0x4853u, 0xb5u, 0x9eu, 0xc7u, 0xf2u, 0x92u, 0xe2u, 0xeau, 0x19u),
	/* xbl_a/b */
	EFS_GUID_BYTES(0xdea0ba2cu, 0xcbddu, 0x4805u, 0xb4u, 0xf9u, 0xf4u, 0x28u, 0x25u, 0x1cu, 0x3eu, 0x98u),
	/* xbl_config_a/b */
	EFS_GUID_BYTES(0x5a325ae4u, 0x4276u, 0xb66du, 0x0au, 0xddu, 0x34u, 0x94u, 0xdfu, 0x27u, 0x70u, 0x6au),
};

/* Reference LUN 5 partition table from H:\unixnu-work\analysis\partition-table.md */
struct efs_part_spec {
	const char *name;
	uint64_t    expected_first_lba;
	uint64_t    expected_last_lba;
	uint64_t    expected_sectors;
	uint8_t     type_guid[16];
};

static const struct efs_part_spec g_efs_part_specs[HAKIOS_EFS_COUNT] = {
	[HAKIOS_EFS_FS1] = {
		.name = "modemst1",
		.expected_first_lba = 32ULL,
		.expected_last_lba = 1055ULL,
		.expected_sectors = 1024ULL,
		.type_guid = EFS_GUID_BYTES(0xebbeadafu, 0x22c9u, 0xe33bu,
		    0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu),
	},
	[HAKIOS_EFS_FS2] = {
		.name = "modemst2",
		.expected_first_lba = 1056ULL,
		.expected_last_lba = 2079ULL,
		.expected_sectors = 1024ULL,
		.type_guid = EFS_GUID_BYTES(0x0a288b1fu, 0x22c9u, 0xe33bu,
		    0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu),
	},
	[HAKIOS_EFS_FSG] = {
		.name = "fsg",
		.expected_first_lba = 2080ULL,
		.expected_last_lba = 3103ULL,
		.expected_sectors = 1024ULL,
		.type_guid = EFS_GUID_BYTES(0x638ff8e2u, 0x22c9u, 0xe33bu,
		    0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu),
	},
	[HAKIOS_EFS_FSC] = {
		.name = "fsc",
		.expected_first_lba = 3104ULL,
		.expected_last_lba = 3135ULL,
		.expected_sectors = 32ULL,
		.type_guid = EFS_GUID_BYTES(0x57b90a16u, 0x22c9u, 0xe33bu,
		    0x8fu, 0x5du, 0x0eu, 0x81u, 0x68u, 0x6au, 0x68u, 0xcbu),
	},
};

static const uint8_t g_ztecfg_type_guid[16] =
    EFS_GUID_BYTES(0xd0271ee3u, 0x60f5u, 0x571fu, 0xb9u, 0x2au, 0x9du, 0x9cu, 0x6bu, 0x00u, 0x90u, 0x7cu);

/* ---- Runtime state & sysctls ---- */

struct efs_shadow_part {
	uint64_t first_lba;
	uint64_t last_lba;
	uint64_t size;
	uint8_t *ram;
	uint8_t  boot_sha256[32];
	bool     dirty;
	uint32_t reset_count;
	uint64_t read_ops;
	uint64_t write_ops;
	uint64_t dirty_bytes;
};

static struct efs_shadow_part g_efs_parts[HAKIOS_EFS_COUNT];
static volatile bool g_efs_ready;
static uint32_t g_efs_enabled_u32;
static uint32_t g_efs_ready_u32;
static uint32_t g_efs_epoch;
static uint32_t g_efs_dirty_mask;
static uint32_t g_efs_tamper_latched;
static uint32_t g_efs_fsg_ro;
static uint64_t g_efs_denied;
static uint64_t g_efs_verify_ok;
static uint64_t g_efs_verify_fail;
static uint64_t g_efs_rollbacks;
static uint64_t g_efs_rollback_errs;
static uint64_t g_efs_iovec_rejected;
static uint64_t g_efs_fsg_ro_blocked;
static uint64_t g_efs_shadow_reads;
static uint64_t g_efs_shadow_writes;

/* Volatile byte scrubber: prevents EFS/NV plaintext from persisting in freed heap buffers (FP_ARITH=0). */
static void
efs_secure_zero(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;

	if (p == NULL) {
		return;
	}
	for (size_t i = 0u; i < len; i++) {
		p[i] = 0u;
	}
}

static uint32_t
efs_recompute_dirty_mask_locked(void)
{
	uint32_t mask = 0u;

	for (unsigned p = 0u; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
		if (g_efs_parts[p].dirty) {
			mask |= (1u << p);
		}
	}
	EFS_ATOMIC_STORE_U32(&g_efs_dirty_mask, mask);
	return mask;
}

#ifndef HAKIOS_BB_EFS_HOST_TEST
static int
sysctl_hakios_bb_efs_status SYSCTL_HANDLER_ARGS
{
	char out[320];
	size_t len = hakios_bb_efs_format_status(out, sizeof(out));

	(void)oidp;
	(void)arg1;
	(void)arg2;
	return SYSCTL_OUT(req, out, len + 1u);
}

SYSCTL_NODE(_kern, OID_AUTO, hakios_bb_efs, CTLFLAG_RD | CTLFLAG_LOCKED, 0,
    "NX789J baseband EFS hardware safety gate and RAM shadow");
SYSCTL_QUAD(_kern_hakios_bb_efs, OID_AUTO, denied, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_denied, "Total write-class UFS requests denied by EFS hardware safety gate");
SYSCTL_UINT(_kern_hakios_bb_efs, OID_AUTO, enabled, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_enabled_u32, 0, "1 when boot-arg bb_efs=1 enabled LUN 5 EFS RAM shadow");
SYSCTL_UINT(_kern_hakios_bb_efs, OID_AUTO, ready, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_ready_u32, 0, "1 when LUN 5 EFS RAM shadow snapshot is loaded and ready");
SYSCTL_UINT(_kern_hakios_bb_efs, OID_AUTO, epoch, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_epoch, 0, "EFS RAM shadow isolation epoch (incremented on each clean rollback)");
SYSCTL_UINT(_kern_hakios_bb_efs, OID_AUTO, dirty_mask, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_dirty_mask, 0, "Bitmask of EFS RAM shadows modified since boot or last rollback");
SYSCTL_UINT(_kern_hakios_bb_efs, OID_AUTO, tamper_latched, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_tamper_latched, 0, "Sticky 1 if physical LUN 5 GPT or SHA-256 mismatch was ever observed");
SYSCTL_QUAD(_kern_hakios_bb_efs, OID_AUTO, verify_ok, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_verify_ok, "Successful LUN 5 SHA-256 verification checks");
SYSCTL_QUAD(_kern_hakios_bb_efs, OID_AUTO, verify_fail, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_verify_fail, "Failed LUN 5 SHA-256 verification checks");
SYSCTL_QUAD(_kern_hakios_bb_efs, OID_AUTO, rollbacks, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_rollbacks, "Clean RO LUN 5 shadow rollbacks completed for SSR/crash isolation");
SYSCTL_QUAD(_kern_hakios_bb_efs, OID_AUTO, rollback_errs, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_rollback_errs, "Failed EFS shadow rollback attempts");
SYSCTL_QUAD(_kern_hakios_bb_efs, OID_AUTO, iovec_rejected, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_iovec_rejected, "Atomic multi-iovec EFS requests rejected before mutating shadow");
SYSCTL_QUAD(_kern_hakios_bb_efs, OID_AUTO, fsg_ro_blocked, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_fsg_ro_blocked, "Writes to golden FSG RAM shadow refused while fsg_ro guard is active");
SYSCTL_QUAD(_kern_hakios_bb_efs, OID_AUTO, shadow_reads, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_shadow_reads, "Read calls served from EFS RAM shadow");
SYSCTL_QUAD(_kern_hakios_bb_efs, OID_AUTO, shadow_writes, CTLFLAG_RD | CTLFLAG_LOCKED,
    &g_efs_shadow_writes, "Write calls absorbed in EFS RAM shadow (never flushed to UFS)");
SYSCTL_PROC(_kern_hakios_bb_efs, OID_AUTO, status,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_hakios_bb_efs_status, "A",
    "Zero-PII summary of EFS hardware gate, RAM shadow isolation, and verify counters");
#endif

/* ---- Pure-integer SHA-256 (FIPS 180-4, zero floating point) ---- */

static const uint32_t g_sha256_k[64] = {
	0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
	0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
	0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
	0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
	0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
	0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
	0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
	0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
	0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
	0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
	0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
	0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
	0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
	0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
	0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
	0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static inline uint32_t
sha256_rotr32(uint32_t x, unsigned n)
{
	return (x >> n) | (x << (32u - n));
}

static void
sha256_transform(struct hakios_sha256_ctx *ctx, const uint8_t block[64])
{
	uint32_t w[64];
	uint32_t a, b, c, d, e, f, g, h;

	for (unsigned i = 0; i < 16u; i++) {
		w[i] = ((uint32_t)block[4u * i] << 24) |
		    ((uint32_t)block[4u * i + 1u] << 16) |
		    ((uint32_t)block[4u * i + 2u] << 8) |
		    (uint32_t)block[4u * i + 3u];
	}
	for (unsigned i = 16u; i < 64u; i++) {
		uint32_t s0 = sha256_rotr32(w[i - 15u], 7u) ^ sha256_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
		uint32_t s1 = sha256_rotr32(w[i - 2u], 17u) ^ sha256_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
		w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
	}

	a = ctx->state[0];
	b = ctx->state[1];
	c = ctx->state[2];
	d = ctx->state[3];
	e = ctx->state[4];
	f = ctx->state[5];
	g = ctx->state[6];
	h = ctx->state[7];

	for (unsigned i = 0; i < 64u; i++) {
		uint32_t s1 = sha256_rotr32(e, 6u) ^ sha256_rotr32(e, 11u) ^ sha256_rotr32(e, 25u);
		uint32_t ch = (e & f) ^ ((~e) & g);
		uint32_t t1 = h + s1 + ch + g_sha256_k[i] + w[i];
		uint32_t s0 = sha256_rotr32(a, 2u) ^ sha256_rotr32(a, 13u) ^ sha256_rotr32(a, 22u);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = s0 + maj;

		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}

	ctx->state[0] += a;
	ctx->state[1] += b;
	ctx->state[2] += c;
	ctx->state[3] += d;
	ctx->state[4] += e;
	ctx->state[5] += f;
	ctx->state[6] += g;
	ctx->state[7] += h;
}

void
hakios_sha256_init(struct hakios_sha256_ctx *ctx)
{
	ctx->state[0] = 0x6a09e667u;
	ctx->state[1] = 0xbb67ae85u;
	ctx->state[2] = 0x3c6ef372u;
	ctx->state[3] = 0xa54ff53au;
	ctx->state[4] = 0x510e527fu;
	ctx->state[5] = 0x9b05688cu;
	ctx->state[6] = 0x1f83d9abu;
	ctx->state[7] = 0x5be0cd19u;
	ctx->bitlen = 0ULL;
	ctx->buflen = 0u;
}

void
hakios_sha256_update(struct hakios_sha256_ctx *ctx, const uint8_t *data, size_t len)
{
	size_t off = 0;

	if (len == 0 || data == NULL) {
		return;
	}
	ctx->bitlen += (uint64_t)len * 8ULL;

	if (ctx->buflen > 0u) {
		size_t need = 64u - ctx->buflen;
		size_t take = len < need ? len : need;

		memcpy(ctx->buf + ctx->buflen, data, take);
		ctx->buflen += (uint32_t)take;
		off += take;
		if (ctx->buflen == 64u) {
			sha256_transform(ctx, ctx->buf);
			ctx->buflen = 0u;
		}
	}
	while (len - off >= 64u) {
		sha256_transform(ctx, data + off);
		off += 64u;
	}
	if (off < len) {
		size_t rem = len - off;
		memcpy(ctx->buf, data + off, rem);
		ctx->buflen = (uint32_t)rem;
	}
}

void
hakios_sha256_final(struct hakios_sha256_ctx *ctx, uint8_t out[32])
{
	uint64_t bits = ctx->bitlen;

	ctx->buf[ctx->buflen++] = 0x80u;
	if (ctx->buflen > 56u) {
		memset(ctx->buf + ctx->buflen, 0, 64u - ctx->buflen);
		sha256_transform(ctx, ctx->buf);
		ctx->buflen = 0u;
	}
	memset(ctx->buf + ctx->buflen, 0, 56u - ctx->buflen);
	for (unsigned i = 0; i < 8u; i++) {
		ctx->buf[56u + i] = (uint8_t)(bits >> (56u - 8u * i));
	}
	sha256_transform(ctx, ctx->buf);

	for (unsigned i = 0; i < 8u; i++) {
		out[4u * i]      = (uint8_t)(ctx->state[i] >> 24);
		out[4u * i + 1u] = (uint8_t)(ctx->state[i] >> 16);
		out[4u * i + 2u] = (uint8_t)(ctx->state[i] >> 8);
		out[4u * i + 3u] = (uint8_t)(ctx->state[i]);
	}
	ctx->buflen = 0u;
}

/* ---- Pure-integer IEEE 802.3 CRC32 & LE helpers for GPT validation ---- */

static uint32_t
efs_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t
efs_le64(const uint8_t *p)
{
	return (uint64_t)efs_le32(p) | ((uint64_t)efs_le32(p + 4) << 32);
}

static uint32_t
efs_gpt_crc32(const uint8_t *data, size_t bytes, bool zero_hdr_crc)
{
	uint32_t crc = 0xffffffffu;

	for (size_t i = 0; i < bytes; i++) {
		uint8_t b = (zero_hdr_crc && i >= 16u && i < 20u) ? 0u : data[i];

		crc ^= b;
		for (unsigned bit = 0; bit < 8u; bit++) {
			crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
		}
	}
	return ~crc;
}

static bool
efs_gpt_entry_used(const uint8_t *e)
{
	uint8_t acc = 0;

	for (unsigned i = 0; i < 16u; i++) {
		acc |= e[i];
	}
	return acc != 0u;
}

static bool
efs_gpt_name_eq_ascii(const uint8_t *utf16, const char *ascii)
{
	for (unsigned c = 0; c < 36u; c++) {
		uint8_t want = (uint8_t)ascii[c];

		if (utf16[2u * c] != want || utf16[2u * c + 1u] != 0u) {
			return false;
		}
		if (want == 0u) {
			return true;
		}
	}
	return false;
}

/* ---- Unified UFS Write Gate (Pure Policy Logic) ---- */

static inline char
efs_tolower(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static bool
efs_strcasecmp_eq(const char *a, const char *b)
{
	if (a == NULL || b == NULL) {
		return false;
	}
	while (*a != '\0' && *b != '\0') {
		if (efs_tolower(*a) != efs_tolower(*b)) {
			return false;
		}
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static bool
efs_strncasecmp_prefix(const char *s, const char *prefix)
{
	if (s == NULL || prefix == NULL) {
		return false;
	}
	while (*prefix != '\0') {
		if (efs_tolower(*s) != efs_tolower(*prefix)) {
			return false;
		}
		s++;
		prefix++;
	}
	return true;
}

static bool
efs_name_ends_slot_b(const char *name)
{
	size_t n;

	if (name == NULL) {
		return false;
	}
	n = strlen(name);
	return n >= 2u && name[n - 2u] == '_' && efs_tolower(name[n - 1u]) == 'b';
}

static bool
efs_guid_in_table(const uint8_t *guid, const uint8_t table[][16], size_t count)
{
	if (guid == NULL) {
		return false;
	}
	for (size_t i = 0; i < count; i++) {
		if (memcmp(guid, table[i], 16u) == 0) {
			return true;
		}
	}
	return false;
}

static bool
efs_lba_span_overlaps(uint64_t base, uint64_t lba, uint64_t count, uint64_t first, uint64_t last)
{
	uint64_t req_first, req_last;

	if (base > UINT64_MAX - lba) {
		return true; /* overflow: fail closed */
	}
	req_first = base + lba;
	if (count == 0ULL) {
		return req_first >= first && req_first <= last;
	}
	if (req_first > UINT64_MAX - (count - 1ULL)) {
		return true; /* overflow: fail closed */
	}
	req_last = req_first + (count - 1ULL);
	return req_first <= last && req_last >= first;
}

const char *
hakios_bb_efs_deny_str(enum hakios_efs_deny_reason reason)
{
	switch (reason) {
	case HAKIOS_EFS_ALLOW:               return "ALLOW";
	case HAKIOS_EFS_DENY_LUN5:           return "LUN5_PROTECTED";
	case HAKIOS_EFS_DENY_EFS_NAME:       return "LUN5_EFS_GPT_NAME";
	case HAKIOS_EFS_DENY_EFS_GUID:       return "LUN5_EFS_GPT_GUID";
	case HAKIOS_EFS_DENY_MODEM:          return "LUN4_MODEM_PROTECTED";
	case HAKIOS_EFS_DENY_SLOT_B:         return "SLOT_B_PROTECTED";
	case HAKIOS_EFS_DENY_DESTRUCTIVE_OP: return "DESTRUCTIVE_OP_FORBIDDEN";
	case HAKIOS_EFS_DENY_NON_LUN0:       return "NON_LUN0_WRITE_FORBIDDEN";
	case HAKIOS_EFS_DENY_UNKNOWN_TARGET: return "UNKNOWN_TARGET_FORBIDDEN";
	default:                             return "UNKNOWN_DENY";
	}
}

const char *
hakios_bb_efs_op_str(enum hakios_bb_efs_op op)
{
	switch (op) {
	case HAKIOS_UFS_OP_READ:         return "READ";
	case HAKIOS_UFS_OP_WRITE:        return "WRITE";
	case HAKIOS_UFS_OP_UNMAP:        return "UNMAP/DISCARD";
	case HAKIOS_UFS_OP_FORMAT:       return "FORMAT";
	case HAKIOS_UFS_OP_WRITE_BUFFER: return "WRITE_BUFFER";
	case HAKIOS_UFS_OP_FLUSH:        return "FLUSH";
	default:                         return "UNKNOWN_OP";
	}
}

bool
hakios_bb_efs_scsi_op_is_write(uint8_t cdb0)
{
	switch (cdb0) {
	case 0x00u: /* TEST UNIT READY */
	case 0x03u: /* REQUEST SENSE */
	case 0x12u: /* INQUIRY */
	case 0x25u: /* READ CAPACITY(10) */
	case 0x28u: /* READ(10) */
	case 0x88u: /* READ(16) */
	case 0x9eu: /* SERVICE ACTION IN(16) (READ CAPACITY 16) */
		return false;
	default:
		/* Fail-closed: WRITE(6/10/12/16), UNMAP 0x42, FORMAT 0x04, WRITE BUFFER 0x3B,
		 * SYNCHRONIZE CACHE 0x35/0x91, MODE SELECT 0x15/0x55, WRITE SAME 0x41/0x93,
		 * SANITIZE 0x48, SECURITY PROTOCOL OUT 0xB5, and any unknown opcode. */
		return true;
	}
}

enum hakios_efs_deny_reason
hakios_bb_efs_scsi_gate_eval(uint8_t lun, uint32_t direction, const uint8_t *cdb, unsigned cdb_len)
{
	uint8_t op;

	if (cdb == NULL || cdb_len == 0u) {
		return HAKIOS_EFS_DENY_DESTRUCTIVE_OP;
	}
	op = cdb[0];

	/* Allow START STOP UNIT (0x1B) strictly on well-known device LUN 0xD0 with no data (power wake). */
	if (op == 0x1bu && lun == 0xd0u && direction == 0u) {
		return HAKIOS_EFS_ALLOW;
	}
	/* Read-only SCSI opcodes with non-write data direction are allowed.
	 * SERVICE ACTION IN(16) (0x9E) is read-only ONLY for READ CAPACITY(16) (SA=0x10). */
	if (!hakios_bb_efs_scsi_op_is_write(op) && direction != 1u) {
		if (op != 0x9eu || (cdb_len >= 2u && (cdb[1] & 0x1fu) == 0x10u)) {
			return HAKIOS_EFS_ALLOW;
		}
	}

	/* Write / destructive / host-to-device SCSI command: apply strict LUN & opcode rules. */
	if (lun == 5u) {
		return HAKIOS_EFS_DENY_LUN5;
	}
	if (lun == 2u) {
		return HAKIOS_EFS_DENY_SLOT_B;
	}
	if (lun == 4u) {
		if ((op == 0x2au || op == 0x2eu) && cdb_len >= 10u) {
			uint64_t lba = ((uint64_t)cdb[2] << 24) | ((uint64_t)cdb[3] << 16) |
			    ((uint64_t)cdb[4] << 8) | (uint64_t)cdb[5];
			uint64_t cnt = ((uint64_t)cdb[7] << 8) | (uint64_t)cdb[8];

			if (efs_lba_span_overlaps(0ULL, lba, cnt, NX_LUN4_MODEM_A_FIRST, NX_LUN4_MODEM_A_LAST) ||
			    efs_lba_span_overlaps(0ULL, lba, cnt, NX_LUN4_MODEM_B_FIRST, NX_LUN4_MODEM_B_LAST)) {
				return HAKIOS_EFS_DENY_MODEM;
			}
			if (efs_lba_span_overlaps(0ULL, lba, cnt, NX_LUN4_SLOT_B_FIRST, NX_LUN4_SLOT_B_LAST)) {
				return HAKIOS_EFS_DENY_SLOT_B;
			}
		}
		return HAKIOS_EFS_DENY_NON_LUN0;
	}
	/* Only WRITE(10) (0x2A, dir=1) and SYNCHRONIZE CACHE(10) (0x35, dir=0) may proceed on LUN 0. */
	if (op == 0x04u || op == 0x3bu || op == 0x42u || op == 0x48u ||
	    op == 0x41u || op == 0x93u || op == 0x8au || op == 0xaau ||
	    op == 0x0au || op == 0x2eu || op == 0x8eu || op == 0xaeu ||
	    op == 0x15u || op == 0x55u || op == 0xb5u ||
	    (op != 0x2au && op != 0x35u)) {
		return HAKIOS_EFS_DENY_DESTRUCTIVE_OP;
	}
	if (lun != 0u) {
		return HAKIOS_EFS_DENY_NON_LUN0;
	}
	return HAKIOS_EFS_ALLOW;
}

enum hakios_efs_deny_reason
hakios_bb_efs_gate_eval(const struct hakios_efs_gate_target *target, enum hakios_bb_efs_op op)
{
	const char *name;

	/* Pure reads are never blocked by the write gate. */
	if (op == HAKIOS_UFS_OP_READ) {
		return HAKIOS_EFS_ALLOW;
	}
	/* Null target on a write-class op: fail closed. */
	if (target == NULL) {
		return HAKIOS_EFS_DENY_DESTRUCTIVE_OP;
	}
	name = target->name;

	/* Rule 1: Entire LUN 5 (sdf / unit5) unconditionally denied for ALL write-class ops. */
	if (target->lun == 5u || target->unit == 5u ||
	    efs_strcasecmp_eq(name, "unit5") || efs_strcasecmp_eq(name, "sdf")) {
		return HAKIOS_EFS_DENY_LUN5;
	}

	/* Rule 2: LUN 5 EFS GPT partition names and rmtfs aliases (even if LUN/unit is unknown). */
	if (name != NULL && (
	    efs_strncasecmp_prefix(name, "modemst") ||
	    efs_strncasecmp_prefix(name, "modem_fs") ||
	    efs_strcasecmp_eq(name, "fsg") ||
	    efs_strcasecmp_eq(name, "fsg_a") ||
	    efs_strcasecmp_eq(name, "fsc") ||
	    efs_strcasecmp_eq(name, "fsc_a") ||
	    efs_strcasecmp_eq(name, "ztecfg") ||
	    efs_strcasecmp_eq(name, "ALIGN_TO_128K_2"))) {
		return HAKIOS_EFS_DENY_EFS_NAME;
	}

	/* Rule 3: LUN 5 EFS GPT Type GUIDs (even if renamed). */
	if (efs_guid_in_table(target->type_guid, g_efs_type_guids,
	    sizeof(g_efs_type_guids) / sizeof(g_efs_type_guids[0]))) {
		return HAKIOS_EFS_DENY_EFS_GUID;
	}

	/* Rule 4: LUN 4 modem_a / modem_b (by name, GUID, or LUN 4 LBA overlap). */
	if (name != NULL && (
	    efs_strcasecmp_eq(name, "modem_a") ||
	    efs_strcasecmp_eq(name, "modem_b") ||
	    efs_strcasecmp_eq(name, "modem"))) {
		return HAKIOS_EFS_DENY_MODEM;
	}
	if (efs_guid_in_table(target->type_guid, g_modem_type_guids,
	    sizeof(g_modem_type_guids) / sizeof(g_modem_type_guids[0]))) {
		return HAKIOS_EFS_DENY_MODEM;
	}
	if ((target->lun == 4u || target->unit == 4u ||
	    efs_strcasecmp_eq(name, "unit4") || efs_strcasecmp_eq(name, "sde")) &&
	    (efs_lba_span_overlaps(target->start_lba, target->lba, target->count,
	        NX_LUN4_MODEM_A_FIRST, NX_LUN4_MODEM_A_LAST) ||
	     efs_lba_span_overlaps(target->start_lba, target->lba, target->count,
	        NX_LUN4_MODEM_B_FIRST, NX_LUN4_MODEM_B_LAST))) {
		return HAKIOS_EFS_DENY_MODEM;
	}

	/* Rule 5: All Slot B (*_b) partitions across all LUNs (name, LUN 2 sdc, LUN 4 span, GUID). */
	if (efs_name_ends_slot_b(name) ||
	    efs_strcasecmp_eq(name, "apdpb") ||
	    efs_strcasecmp_eq(name, "unit2") ||
	    efs_strcasecmp_eq(name, "sdc") ||
	    target->lun == 2u || target->unit == 2u) {
		return HAKIOS_EFS_DENY_SLOT_B;
	}
	if (efs_guid_in_table(target->type_guid, g_slot_b_type_guids,
	    sizeof(g_slot_b_type_guids) / sizeof(g_slot_b_type_guids[0]))) {
		return HAKIOS_EFS_DENY_SLOT_B;
	}
	if ((target->lun == 4u || target->unit == 4u ||
	    efs_strcasecmp_eq(name, "unit4") || efs_strcasecmp_eq(name, "sde")) &&
	    efs_lba_span_overlaps(target->start_lba, target->lba, target->count,
	        NX_LUN4_SLOT_B_FIRST, NX_LUN4_SLOT_B_LAST)) {
		return HAKIOS_EFS_DENY_SLOT_B;
	}

	/* Rule 6: Destructive / non-block-write operations are forbidden globally. */
	if (op != HAKIOS_UFS_OP_WRITE && op != HAKIOS_UFS_OP_FLUSH) {
		return HAKIOS_EFS_DENY_DESTRUCTIVE_OP;
	}

	/* Rule 6b (D1-1): Fail-closed on unknown LUN/unit unless partition name is explicitly whitelisted. */
	if (target->lun == 0xffu && target->unit == 0xffffu &&
	    !(name != NULL &&
	      (efs_strcasecmp_eq(name, "userdata") || efs_strcasecmp_eq(name, "var")))) {
		return HAKIOS_EFS_DENY_UNKNOWN_TARGET;
	}

	/* Rule 7: Non-LUN0 writes (LUN 1 xbl_a, LUN 3 cdt/ddr, LUN 4 firmware, well-known LUNs). */
	if ((target->lun != 0xffu && target->lun != 0u) ||
	    (target->unit != 0xffffu && target->unit != 0u)) {
		return HAKIOS_EFS_DENY_NON_LUN0;
	}

	/* Allowed to proceed to existing darwin / unixnu strict whitelists. */
	return HAKIOS_EFS_ALLOW;
}

int
hakios_bb_efs_gate_check(const struct hakios_efs_gate_target *target,
    enum hakios_bb_efs_op op, const char *caller)
{
	enum hakios_efs_deny_reason reason = hakios_bb_efs_gate_eval(target, op);
	uint64_t count;

	if (reason == HAKIOS_EFS_ALLOW) {
		return 0;
	}
	count = EFS_ATOMIC_INC(&g_efs_denied);
	if (count <= EFS_DENY_LOG_BURST || (count & (count - 1ULL)) == 0ULL) {
		const char *pname = (target != NULL && target->name != NULL && target->name[0] != '\0')
		    ? target->name : "(unnamed)";
		uint8_t lun = target != NULL ? target->lun : 0xffu;
		uint16_t unit = target != NULL ? target->unit : 0xffffu;
		uint64_t lba = target != NULL ? target->lba : 0ULL;
		uint64_t blks = target != NULL ? target->count : 0ULL;

		EFS_LOG("bb_efs: DENY[%s] caller=%s op=%s lun=%u unit=%u part=%s lba=%llu cnt=%llu denied=%llu\n",
		    hakios_bb_efs_deny_str(reason), caller != NULL ? caller : "unknown",
		    hakios_bb_efs_op_str(op), (unsigned)lun, (unsigned)unit, pname,
		    (unsigned long long)lba, (unsigned long long)blks, (unsigned long long)count);
	}
	return EPERM;
}

uint64_t
hakios_bb_efs_denied_count(void)
{
	return EFS_ATOMIC_LOAD_U64(&g_efs_denied);
}

/* ---- LUN 5 GPT Parser & Geometry Cross-Check (strictly read-only, never reads ztecfg) ---- */

struct efs_gpt_geom {
	uint64_t first_lba[HAKIOS_EFS_COUNT];
	uint64_t last_lba[HAKIOS_EFS_COUNT];
	uint64_t size_bytes[HAKIOS_EFS_COUNT];
	bool     found[HAKIOS_EFS_COUNT];
	bool     ztecfg_found;
	uint64_t ztecfg_first;
	uint64_t ztecfg_last;
};

static bool
efs_ranges_disjoint(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1)
{
	return a1 < b0 || b1 < a0;
}

static int
efs_parse_lun5_gpt(struct efs_gpt_geom *out)
{
	uint8_t *hdr = NULL;
	uint8_t *entries = NULL;
	size_t entries_bytes = 0;
	uint32_t hdr_bytes, entry_count, entry_size, entries_crc, entry_blocks;
	uint64_t my_lba, backup_lba, first_usable, last_usable, entries_lba;
	int err;

	memset(out, 0, sizeof(*out));
	hdr = (uint8_t *)EFS_ALLOC(EFS_SECTOR_BYTES);
	if (hdr == NULL) {
		return ENOMEM;
	}

	/* Read LUN 5 primary GPT header at LBA 1 (byte offset 4096). */
	err = efs_read_lun5(EFS_SECTOR_BYTES, hdr, EFS_SECTOR_BYTES);
	if (err != 0) {
		EFS_LOG("bb_efs: LUN5 GPT header read failed (%d)\n", err);
		EFS_FREE(hdr, EFS_SECTOR_BYTES);
		return EIO;
	}
	if (efs_le32(hdr) != 0x20494645u || efs_le32(hdr + 4) != 0x54524150u) {
		EFS_LOG("bb_efs: LUN5 invalid GPT signature\n");
		EFS_FREE(hdr, EFS_SECTOR_BYTES);
		return EINVAL;
	}
	hdr_bytes = efs_le32(hdr + 12);
	my_lba = efs_le64(hdr + 24);
	backup_lba = efs_le64(hdr + 32);
	first_usable = efs_le64(hdr + 40);
	last_usable = efs_le64(hdr + 48);
	entries_lba = efs_le64(hdr + 72);
	entry_count = efs_le32(hdr + 80);
	entry_size = efs_le32(hdr + 84);
	entries_crc = efs_le32(hdr + 88);

	if (efs_le32(hdr + 8) != 0x00010000u || hdr_bytes < 92u || hdr_bytes > (uint32_t)EFS_SECTOR_BYTES ||
	    efs_le32(hdr + 20) != 0u || my_lba != 1ULL || entry_size != EFS_GPT_ENTRY_BYTES ||
	    efs_gpt_crc32(hdr, hdr_bytes, true) != efs_le32(hdr + 16)) {
		EFS_LOG("bb_efs: LUN5 GPT header revision/CRC check failed\n");
		EFS_FREE(hdr, EFS_SECTOR_BYTES);
		return EINVAL;
	}
	if (entries_lba < 2ULL || entries_lba > 64ULL || entry_count < (uint32_t)HAKIOS_EFS_COUNT ||
	    entry_count > EFS_GPT_MAX_ENTRIES) {
		EFS_LOG("bb_efs: LUN5 unsupported GPT entry geometry (elba=%llu cnt=%u)\n",
		    (unsigned long long)entries_lba, entry_count);
		EFS_FREE(hdr, EFS_SECTOR_BYTES);
		return EINVAL;
	}
	entry_blocks = (entry_count * EFS_GPT_ENTRY_BYTES + (uint32_t)EFS_SECTOR_BYTES - 1u) /
	    (uint32_t)EFS_SECTOR_BYTES;
	if (entry_blocks == 0u || entry_blocks > EFS_GPT_MAX_EBLOCKS ||
	    first_usable < entries_lba + (uint64_t)entry_blocks ||
	    last_usable < first_usable || backup_lba <= last_usable ||
	    backup_lba >= EFS_LUN5_MAX_BLOCKS) {
		EFS_LOG("bb_efs: LUN5 invalid GPT usable LBA bounds\n");
		EFS_FREE(hdr, EFS_SECTOR_BYTES);
		return EINVAL;
	}
	EFS_FREE(hdr, EFS_SECTOR_BYTES);
	hdr = NULL;

	entries_bytes = (size_t)entry_blocks * (size_t)EFS_SECTOR_BYTES;
	entries = (uint8_t *)EFS_ALLOC(entries_bytes);
	if (entries == NULL) {
		return ENOMEM;
	}
	err = efs_read_lun5(entries_lba * EFS_SECTOR_BYTES, entries, (uint64_t)entries_bytes);
	if (err != 0) {
		EFS_LOG("bb_efs: LUN5 GPT entries read failed (%d)\n", err);
		EFS_FREE(entries, entries_bytes);
		return EIO;
	}
	if (efs_gpt_crc32(entries, (size_t)entry_count * EFS_GPT_ENTRY_BYTES, false) != entries_crc) {
		EFS_LOG("bb_efs: LUN5 GPT entries CRC mismatch\n");
		EFS_FREE(entries, entries_bytes);
		return EINVAL;
	}

	for (uint32_t i = 0; i < entry_count; i++) {
		const uint8_t *e = entries + (size_t)i * EFS_GPT_ENTRY_BYTES;
		uint64_t ef, el, sectors, bytes;

		if (!efs_gpt_entry_used(e)) {
			continue;
		}
		ef = efs_le64(e + 32);
		el = efs_le64(e + 40);
		if (ef < first_usable || el < ef || el > last_usable) {
			EFS_LOG("bb_efs: LUN5 GPT entry %u out of usable bounds\n", i);
			EFS_FREE(entries, entries_bytes);
			return EINVAL;
		}

		/* Track ztecfg bounds ONLY for non-overlap verification; NEVER read its data LBAs. */
		if (efs_gpt_name_eq_ascii(e + 56, "ztecfg") ||
		    memcmp(e + 0, g_ztecfg_type_guid, 16u) == 0) {
			out->ztecfg_found = true;
			out->ztecfg_first = ef;
			out->ztecfg_last = el;
			continue;
		}

		for (unsigned p = 0; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
			if (!efs_gpt_name_eq_ascii(e + 56, g_efs_part_specs[p].name)) {
				continue;
			}
			if (out->found[p]) {
				EFS_LOG("bb_efs: duplicate LUN5 GPT entry for %s\n", g_efs_part_specs[p].name);
				EFS_FREE(entries, entries_bytes);
				return EINVAL;
			}
			if (memcmp(e + 0, g_efs_part_specs[p].type_guid, 16u) != 0) {
				EFS_LOG("bb_efs: LUN5 GPT Type GUID mismatch for %s\n", g_efs_part_specs[p].name);
				EFS_FREE(entries, entries_bytes);
				return EINVAL;
			}
			sectors = (el - ef) + 1ULL;
			if (sectors == 0ULL || sectors > EFS_PART_MAX_BYTES / EFS_SECTOR_BYTES) {
				EFS_LOG("bb_efs: LUN5 GPT size out of bounds for %s\n", g_efs_part_specs[p].name);
				EFS_FREE(entries, entries_bytes);
				return EINVAL;
			}
			/* Cross-check geometry against verified NX789J partition-table.md. */
			if (ef != g_efs_part_specs[p].expected_first_lba ||
			    el != g_efs_part_specs[p].expected_last_lba ||
			    sectors != g_efs_part_specs[p].expected_sectors) {
				EFS_LOG("bb_efs: LUN5 GPT geometry mismatch for %s (got %llu..%llu, want %llu..%llu)\n",
				    g_efs_part_specs[p].name,
				    (unsigned long long)ef, (unsigned long long)el,
				    (unsigned long long)g_efs_part_specs[p].expected_first_lba,
				    (unsigned long long)g_efs_part_specs[p].expected_last_lba);
				EFS_FREE(entries, entries_bytes);
				return EINVAL;
			}
			bytes = sectors * EFS_SECTOR_BYTES;
			out->first_lba[p] = ef;
			out->last_lba[p] = el;
			out->size_bytes[p] = bytes;
			out->found[p] = true;
			break;
		}
	}

	EFS_FREE(entries, entries_bytes);

	for (unsigned p = 0; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
		if (!out->found[p]) {
			EFS_LOG("bb_efs: missing LUN5 GPT partition %s\n", g_efs_part_specs[p].name);
			return ENOENT;
		}
		if (out->ztecfg_found &&
		    !efs_ranges_disjoint(out->first_lba[p], out->last_lba[p],
		        out->ztecfg_first, out->ztecfg_last)) {
			EFS_LOG("bb_efs: LUN5 partition %s overlaps ztecfg\n", g_efs_part_specs[p].name);
			return EINVAL;
		}
		for (unsigned q = p + 1u; q < (unsigned)HAKIOS_EFS_COUNT; q++) {
			if (out->found[q] &&
			    !efs_ranges_disjoint(out->first_lba[p], out->last_lba[p],
			        out->first_lba[q], out->last_lba[q])) {
				EFS_LOG("bb_efs: LUN5 partitions %s and %s overlap\n",
				    g_efs_part_specs[p].name, g_efs_part_specs[q].name);
				return EINVAL;
			}
		}
	}
	return 0;
}

/* ---- Public EFS Snapshot + RAM Shadow API ---- */

void
hakios_bb_efs_init(void)
{
	if (!efs_boot_arg_enabled()) {
		g_efs_enabled_u32 = 0u;
		return; /* Default bb_efs=0: zero LUN 5 I/O, zero RAM, zero overhead */
	}
	g_efs_enabled_u32 = 1u;
	(void)hakios_bb_efs_load();
}

int
hakios_bb_efs_load(void)
{
	struct efs_gpt_geom geom;
	struct efs_shadow_part staged[HAKIOS_EFS_COUNT];
	int err;

	if (!efs_boot_arg_enabled()) {
		g_efs_enabled_u32 = 0u;
		return ENODEV;
	}
	g_efs_enabled_u32 = 1u;

	EFS_LOCK();
	if (EFS_ATOMIC_LOAD_BOOL(&g_efs_ready)) {
		EFS_UNLOCK();
		return 0; /* Idempotent: keep existing RAM shadow & boot SHA-256 intact */
	}

	memset(staged, 0, sizeof(staged));
	err = efs_parse_lun5_gpt(&geom);
	if (err != 0) {
		EFS_UNLOCK();
		return err;
	}

	for (unsigned p = 0; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
		struct hakios_sha256_ctx sha;
		uint64_t base_off = geom.first_lba[p] * EFS_SECTOR_BYTES;
		uint64_t total = geom.size_bytes[p];
		uint64_t done = 0ULL;
		uint8_t *buf;

		buf = (uint8_t *)EFS_ALLOC(total);
		if (buf == NULL) {
			err = ENOMEM;
			goto fail;
		}
		staged[p].first_lba = geom.first_lba[p];
		staged[p].last_lba = geom.last_lba[p];
		staged[p].size = total;
		staged[p].ram = buf;

		hakios_sha256_init(&sha);
		while (done < total) {
			uint64_t take = total - done;
			if (take > (uint64_t)EFS_IO_CHUNK_BYTES) {
				take = (uint64_t)EFS_IO_CHUNK_BYTES;
			}
			err = efs_read_lun5(base_off + done, buf + done, take);
			if (err != 0) {
				EFS_LOG("bb_efs: LUN5 read failed on %s (%d)\n",
				    g_efs_part_specs[p].name, err);
				goto fail;
			}
			hakios_sha256_update(&sha, buf + done, (size_t)take);
			done += take;
		}
		hakios_sha256_final(&sha, staged[p].boot_sha256);
	}

	for (unsigned p = 0; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
		g_efs_parts[p] = staged[p];
	}
	EFS_ATOMIC_STORE_U32(&g_efs_dirty_mask, 0u);
	g_efs_ready_u32 = 1u;
	EFS_ATOMIC_STORE_BOOL(&g_efs_ready, true);
	EFS_UNLOCK();

	EFS_LOG("bb_efs: LUN5 RO snapshot ready (4 parts, %llu KiB RAM shadow, ztecfg untouched, sha256 recorded)\n",
	    (unsigned long long)((g_efs_parts[0].size + g_efs_parts[1].size +
	        g_efs_parts[2].size + g_efs_parts[3].size) >> 10));
	return 0;

fail:
	for (unsigned p = 0; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
		if (staged[p].ram != NULL) {
			efs_secure_zero(staged[p].ram, (size_t)staged[p].size);
			EFS_FREE(staged[p].ram, staged[p].size);
			staged[p].ram = NULL;
			staged[p].size = 0ULL;
		}
	}
	EFS_UNLOCK();
	return err;
}

bool
hakios_bb_efs_ready(void)
{
	return EFS_ATOMIC_LOAD_BOOL(&g_efs_ready);
}

uint64_t
hakios_bb_efs_size(enum hakios_efs_part p)
{
	if (!hakios_bb_efs_ready() || (unsigned)p >= (unsigned)HAKIOS_EFS_COUNT) {
		return 0ULL;
	}
	return g_efs_parts[p].size;
}

int
hakios_bb_efs_read(enum hakios_efs_part p, uint64_t off, void *buf, size_t len)
{
	uint64_t sz;

	if ((unsigned)p >= (unsigned)HAKIOS_EFS_COUNT) {
		return EINVAL;
	}
	if (!hakios_bb_efs_ready()) {
		return ENXIO;
	}
	sz = g_efs_parts[p].size;
	if (off > sz || (uint64_t)len > sz - off) {
		return EINVAL;
	}
	if (len == 0u) {
		return 0;
	}
	if (buf == NULL) {
		return EINVAL;
	}

	EFS_LOCK();
	if (!EFS_ATOMIC_LOAD_BOOL(&g_efs_ready) || g_efs_parts[p].ram == NULL ||
	    off > g_efs_parts[p].size || (uint64_t)len > g_efs_parts[p].size - off) {
		EFS_UNLOCK();
		return ENXIO;
	}
	memcpy(buf, g_efs_parts[p].ram + off, len);
	g_efs_parts[p].read_ops++;
	EFS_ATOMIC_INC(&g_efs_shadow_reads);
	EFS_UNLOCK();
	return 0;
}

int
hakios_bb_efs_write(enum hakios_efs_part p, uint64_t off, const void *buf, size_t len)
{
	uint64_t sz;

	if ((unsigned)p >= (unsigned)HAKIOS_EFS_COUNT) {
		return EINVAL;
	}
	if (!hakios_bb_efs_ready()) {
		return ENXIO;
	}
	if (p == HAKIOS_EFS_FSG && EFS_ATOMIC_LOAD_U32(&g_efs_fsg_ro) != 0u) {
		EFS_ATOMIC_INC(&g_efs_fsg_ro_blocked);
		return EROFS;
	}
	sz = g_efs_parts[p].size;
	if (off > sz || (uint64_t)len > sz - off) {
		return EINVAL;
	}
	if (len == 0u) {
		return 0;
	}
	if (buf == NULL) {
		return EINVAL;
	}

	/* Strictly RAM shadow only -- NEVER writes to UFS / LUN 5. */
	EFS_LOCK();
	if (!EFS_ATOMIC_LOAD_BOOL(&g_efs_ready) || g_efs_parts[p].ram == NULL ||
	    off > g_efs_parts[p].size || (uint64_t)len > g_efs_parts[p].size - off) {
		EFS_UNLOCK();
		return ENXIO;
	}
	if (p == HAKIOS_EFS_FSG && EFS_ATOMIC_LOAD_U32(&g_efs_fsg_ro) != 0u) {
		EFS_UNLOCK();
		EFS_ATOMIC_INC(&g_efs_fsg_ro_blocked);
		return EROFS;
	}
	memcpy(g_efs_parts[p].ram + off, buf, len);
	g_efs_parts[p].dirty = true;
	g_efs_parts[p].write_ops++;
	g_efs_parts[p].dirty_bytes += (uint64_t)len;
	(void)efs_recompute_dirty_mask_locked();
	EFS_ATOMIC_INC(&g_efs_shadow_writes);
	EFS_UNLOCK();
	return 0;
}

int
hakios_bb_efs_read_iovec(enum hakios_efs_part p, const struct hakios_efs_iovec *iov, size_t niov)
{
	uint64_t sz;

	if ((unsigned)p >= (unsigned)HAKIOS_EFS_COUNT || niov > (size_t)HAKIOS_EFS_MAX_IOVEC) {
		EFS_ATOMIC_INC(&g_efs_iovec_rejected);
		return EINVAL;
	}
	if (!hakios_bb_efs_ready()) {
		EFS_ATOMIC_INC(&g_efs_iovec_rejected);
		return ENXIO;
	}
	if (niov == 0u) {
		return 0;
	}
	if (iov == NULL) {
		EFS_ATOMIC_INC(&g_efs_iovec_rejected);
		return EINVAL;
	}

	EFS_LOCK();
	if (!EFS_ATOMIC_LOAD_BOOL(&g_efs_ready) || g_efs_parts[p].ram == NULL) {
		EFS_UNLOCK();
		EFS_ATOMIC_INC(&g_efs_iovec_rejected);
		return ENXIO;
	}
	sz = g_efs_parts[p].size;
	/* Pass 1: validate every iovec entry before touching any caller buffer. */
	for (size_t i = 0u; i < niov; i++) {
		if (iov[i].off > sz || (uint64_t)iov[i].len > sz - iov[i].off ||
		    (iov[i].len > 0u && iov[i].buf == NULL)) {
			EFS_UNLOCK();
			EFS_ATOMIC_INC(&g_efs_iovec_rejected);
			return EINVAL;
		}
	}
	/* Pass 2: atomic scatter read under a single EFS_LOCK hold. */
	for (size_t i = 0u; i < niov; i++) {
		if (iov[i].len > 0u) {
			memcpy(iov[i].buf, g_efs_parts[p].ram + iov[i].off, iov[i].len);
			g_efs_parts[p].read_ops++;
			EFS_ATOMIC_INC(&g_efs_shadow_reads);
		}
	}
	EFS_UNLOCK();
	return 0;
}

int
hakios_bb_efs_write_iovec(enum hakios_efs_part p, const struct hakios_efs_const_iovec *iov, size_t niov)
{
	uint64_t sz;
	bool wrote_any = false;

	if ((unsigned)p >= (unsigned)HAKIOS_EFS_COUNT || niov > (size_t)HAKIOS_EFS_MAX_IOVEC) {
		EFS_ATOMIC_INC(&g_efs_iovec_rejected);
		return EINVAL;
	}
	if (!hakios_bb_efs_ready()) {
		EFS_ATOMIC_INC(&g_efs_iovec_rejected);
		return ENXIO;
	}
	if (p == HAKIOS_EFS_FSG && EFS_ATOMIC_LOAD_U32(&g_efs_fsg_ro) != 0u) {
		EFS_ATOMIC_INC(&g_efs_fsg_ro_blocked);
		EFS_ATOMIC_INC(&g_efs_iovec_rejected);
		return EROFS;
	}
	if (niov == 0u) {
		return 0;
	}
	if (iov == NULL) {
		EFS_ATOMIC_INC(&g_efs_iovec_rejected);
		return EINVAL;
	}

	/* Strictly RAM shadow only, all-or-nothing under EFS_LOCK (zero torn writes). */
	EFS_LOCK();
	if (!EFS_ATOMIC_LOAD_BOOL(&g_efs_ready) || g_efs_parts[p].ram == NULL) {
		EFS_UNLOCK();
		EFS_ATOMIC_INC(&g_efs_iovec_rejected);
		return ENXIO;
	}
	if (p == HAKIOS_EFS_FSG && EFS_ATOMIC_LOAD_U32(&g_efs_fsg_ro) != 0u) {
		EFS_UNLOCK();
		EFS_ATOMIC_INC(&g_efs_fsg_ro_blocked);
		EFS_ATOMIC_INC(&g_efs_iovec_rejected);
		return EROFS;
	}
	sz = g_efs_parts[p].size;
	/* Pass 1: validate EVERY entry before mutating a single byte. */
	for (size_t i = 0u; i < niov; i++) {
		if (iov[i].off > sz || (uint64_t)iov[i].len > sz - iov[i].off ||
		    (iov[i].len > 0u && iov[i].buf == NULL)) {
			EFS_UNLOCK();
			EFS_ATOMIC_INC(&g_efs_iovec_rejected);
			return EINVAL;
		}
	}
	/* Pass 2: commit entire batch atomically into RAM shadow. */
	for (size_t i = 0u; i < niov; i++) {
		if (iov[i].len > 0u) {
			memcpy(g_efs_parts[p].ram + iov[i].off, iov[i].buf, iov[i].len);
			g_efs_parts[p].dirty = true;
			g_efs_parts[p].write_ops++;
			g_efs_parts[p].dirty_bytes += (uint64_t)iov[i].len;
			EFS_ATOMIC_INC(&g_efs_shadow_writes);
			wrote_any = true;
		}
	}
	if (wrote_any) {
		(void)efs_recompute_dirty_mask_locked();
	}
	EFS_UNLOCK();
	return 0;
}

int
hakios_bb_efs_verify(void)
{
	struct efs_gpt_geom geom;
	uint64_t snap_first[HAKIOS_EFS_COUNT];
	uint64_t snap_last[HAKIOS_EFS_COUNT];
	uint64_t snap_size[HAKIOS_EFS_COUNT];
	uint8_t  snap_sha[HAKIOS_EFS_COUNT][32];
	uint8_t *scratch = NULL;
	bool mismatch = false;
	int err;

	EFS_LOCK();
	if (!EFS_ATOMIC_LOAD_BOOL(&g_efs_ready)) {
		EFS_UNLOCK();
		EFS_ATOMIC_INC(&g_efs_verify_fail);
		EFS_LOG("bb_efs: verify failed (snapshot not ready)\n");
		return -1;
	}
	for (unsigned p = 0; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
		snap_first[p] = g_efs_parts[p].first_lba;
		snap_last[p] = g_efs_parts[p].last_lba;
		snap_size[p] = g_efs_parts[p].size;
		memcpy(snap_sha[p], g_efs_parts[p].boot_sha256, 32u);
	}
	EFS_UNLOCK();

	/* Re-validate LUN 5 GPT before re-hashing (catches GPT tampering too). */
	err = efs_parse_lun5_gpt(&geom);
	if (err != 0) {
		if (err != ENOMEM && err != EIO) {
			EFS_ATOMIC_STORE_U32(&g_efs_tamper_latched, 1u);
		}
		EFS_ATOMIC_INC(&g_efs_verify_fail);
		EFS_LOG("bb_efs: verify FAILED (LUN5 GPT check err=%d)\n", err);
		return -1;
	}

	scratch = (uint8_t *)EFS_ALLOC(EFS_IO_CHUNK_BYTES);
	if (scratch == NULL) {
		EFS_ATOMIC_INC(&g_efs_verify_fail);
		EFS_LOG("bb_efs: verify FAILED (ENOMEM)\n");
		return -1;
	}

	for (unsigned p = 0; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
		struct hakios_sha256_ctx sha;
		uint8_t cur_sha[32];
		uint64_t base_off, total, done = 0ULL;

		if (geom.first_lba[p] != snap_first[p] ||
		    geom.last_lba[p] != snap_last[p] ||
		    geom.size_bytes[p] != snap_size[p]) {
			EFS_LOG("bb_efs: VERIFY GEOMETRY CHANGED on %s\n", g_efs_part_specs[p].name);
			mismatch = true;
			continue;
		}
		base_off = snap_first[p] * EFS_SECTOR_BYTES;
		total = snap_size[p];
		hakios_sha256_init(&sha);
		while (done < total) {
			uint64_t take = total - done;
			if (take > (uint64_t)EFS_IO_CHUNK_BYTES) {
				take = (uint64_t)EFS_IO_CHUNK_BYTES;
			}
			err = efs_read_lun5(base_off + done, scratch, take);
			if (err != 0) {
				efs_secure_zero(scratch, EFS_IO_CHUNK_BYTES);
				EFS_FREE(scratch, EFS_IO_CHUNK_BYTES);
				EFS_ATOMIC_INC(&g_efs_verify_fail);
				EFS_LOG("bb_efs: verify FAILED (LUN5 read err=%d on %s)\n",
				    err, g_efs_part_specs[p].name);
				return -1;
			}
			hakios_sha256_update(&sha, scratch, (size_t)take);
			done += take;
		}
		hakios_sha256_final(&sha, cur_sha);
		if (memcmp(cur_sha, snap_sha[p], 32u) != 0) {
			/* Never print EFS plaintext bytes. */
			EFS_LOG("bb_efs: VERIFY SHA-256 MISMATCH on %s (lba %llu..%llu, %llu bytes)\n",
			    g_efs_part_specs[p].name,
			    (unsigned long long)snap_first[p],
			    (unsigned long long)snap_last[p],
			    (unsigned long long)snap_size[p]);
			mismatch = true;
		}
	}

	efs_secure_zero(scratch, EFS_IO_CHUNK_BYTES);
	EFS_FREE(scratch, EFS_IO_CHUNK_BYTES);
	if (mismatch) {
		EFS_ATOMIC_STORE_U32(&g_efs_tamper_latched, 1u);
		EFS_ATOMIC_INC(&g_efs_verify_fail);
		return -1;
	}
	EFS_ATOMIC_INC(&g_efs_verify_ok);
	return 0;
}

/*
 * SSR / crash-isolation rollback: restore dirty or specified EFS RAM shadows cleanly from
 * read-only LUN 5 after re-verifying GPT + SHA-256 against boot digests (never touches ztecfg;
 * swaps atomically under EFS_LOCK and scrubs all replaced/failed heap buffers outside EFS_LOCK).
 */
int
hakios_bb_efs_reset_shadow(uint32_t part_mask)
{
	struct efs_gpt_geom geom;
	uint64_t snap_first[HAKIOS_EFS_COUNT];
	uint64_t snap_last[HAKIOS_EFS_COUNT];
	uint64_t snap_size[HAKIOS_EFS_COUNT];
	uint8_t  snap_sha[HAKIOS_EFS_COUNT][32];
	uint8_t *staged[HAKIOS_EFS_COUNT];
	uint8_t *old_ram[HAKIOS_EFS_COUNT];
	uint64_t old_sz[HAKIOS_EFS_COUNT];
	uint32_t want_mask;
	uint32_t new_epoch = 0u;
	int err = 0;

	memset(staged, 0, sizeof(staged));
	memset(old_ram, 0, sizeof(old_ram));
	memset(old_sz, 0, sizeof(old_sz));

	EFS_LOCK();
	if (!EFS_ATOMIC_LOAD_BOOL(&g_efs_ready)) {
		EFS_UNLOCK();
		EFS_ATOMIC_INC(&g_efs_rollback_errs);
		return ENXIO;
	}
	want_mask = (part_mask == 0u)
	    ? efs_recompute_dirty_mask_locked()
	    : (part_mask & HAKIOS_EFS_PART_MASK_ALL);
	if (want_mask == 0u) {
		/* Already clean: advance epoch & record rollback with ZERO LUN 5 I/O. */
		new_epoch = EFS_ATOMIC_LOAD_U32(&g_efs_epoch) + 1u;
		EFS_ATOMIC_STORE_U32(&g_efs_epoch, new_epoch);
		EFS_ATOMIC_INC(&g_efs_rollbacks);
		EFS_UNLOCK();
		return 0;
	}
	for (unsigned p = 0u; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
		snap_first[p] = g_efs_parts[p].first_lba;
		snap_last[p] = g_efs_parts[p].last_lba;
		snap_size[p] = g_efs_parts[p].size;
		memcpy(snap_sha[p], g_efs_parts[p].boot_sha256, 32u);
	}
	EFS_UNLOCK();

	err = efs_parse_lun5_gpt(&geom);
	if (err != 0) {
		if (err != ENOMEM && err != EIO) {
			EFS_ATOMIC_STORE_U32(&g_efs_tamper_latched, 1u);
		}
		EFS_ATOMIC_INC(&g_efs_rollback_errs);
		EFS_LOG("bb_efs: rollback FAILED (LUN5 GPT check err=%d)\n", err);
		return (err == ENOMEM || err == EIO) ? err : -1;
	}

	for (unsigned p = 0u; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
		struct hakios_sha256_ctx sha;
		uint8_t cur_sha[32];
		uint64_t base_off, total, done = 0ULL;
		uint8_t *buf;

		if ((want_mask & (1u << p)) == 0u) {
			continue;
		}
		if (geom.first_lba[p] != snap_first[p] ||
		    geom.last_lba[p] != snap_last[p] ||
		    geom.size_bytes[p] != snap_size[p]) {
			EFS_ATOMIC_STORE_U32(&g_efs_tamper_latched, 1u);
			EFS_LOG("bb_efs: rollback GEOMETRY MISMATCH on %s\n", g_efs_part_specs[p].name);
			err = -1;
			goto fail;
		}
		total = snap_size[p];
		buf = (uint8_t *)EFS_ALLOC(total);
		if (buf == NULL) {
			err = ENOMEM;
			goto fail;
		}
		staged[p] = buf;
		base_off = snap_first[p] * EFS_SECTOR_BYTES;
		hakios_sha256_init(&sha);
		while (done < total) {
			uint64_t take = total - done;
			if (take > (uint64_t)EFS_IO_CHUNK_BYTES) {
				take = (uint64_t)EFS_IO_CHUNK_BYTES;
			}
			err = efs_read_lun5(base_off + done, buf + done, take);
			if (err != 0) {
				EFS_LOG("bb_efs: rollback LUN5 read failed on %s (%d)\n",
				    g_efs_part_specs[p].name, err);
				goto fail;
			}
			hakios_sha256_update(&sha, buf + done, (size_t)take);
			done += take;
		}
		hakios_sha256_final(&sha, cur_sha);
		if (memcmp(cur_sha, snap_sha[p], 32u) != 0) {
			EFS_ATOMIC_STORE_U32(&g_efs_tamper_latched, 1u);
			EFS_LOG("bb_efs: rollback SHA-256 MISMATCH on %s (aborting swap)\n",
			    g_efs_part_specs[p].name);
			err = -1;
			goto fail;
		}
	}

	EFS_LOCK();
	if (!EFS_ATOMIC_LOAD_BOOL(&g_efs_ready)) {
		EFS_UNLOCK();
		err = ENXIO;
		goto fail;
	}
	for (unsigned p = 0u; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
		if (staged[p] != NULL) {
			old_ram[p] = g_efs_parts[p].ram;
			old_sz[p] = g_efs_parts[p].size;
			g_efs_parts[p].ram = staged[p];
			staged[p] = NULL;
			g_efs_parts[p].dirty = false;
			g_efs_parts[p].dirty_bytes = 0ULL;
			g_efs_parts[p].reset_count++;
		}
	}
	(void)efs_recompute_dirty_mask_locked();
	new_epoch = EFS_ATOMIC_LOAD_U32(&g_efs_epoch) + 1u;
	EFS_ATOMIC_STORE_U32(&g_efs_epoch, new_epoch);
	EFS_ATOMIC_INC(&g_efs_rollbacks);
	EFS_UNLOCK();

	for (unsigned p = 0u; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
		if (old_ram[p] != NULL) {
			efs_secure_zero(old_ram[p], (size_t)old_sz[p]);
			EFS_FREE(old_ram[p], old_sz[p]);
		}
	}
	EFS_LOG("bb_efs: shadow rollback mask=0x%x epoch=%u (RO LUN5 SHA-256 verified, ztecfg untouched)\n",
	    (unsigned)want_mask, (unsigned)new_epoch);
	return 0;

fail:
	for (unsigned p = 0u; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
		if (staged[p] != NULL) {
			efs_secure_zero(staged[p], (size_t)snap_size[p]);
			EFS_FREE(staged[p], snap_size[p]);
			staged[p] = NULL;
		}
	}
	EFS_ATOMIC_INC(&g_efs_rollback_errs);
	return err;
}

void
hakios_bb_efs_set_fsg_readonly(bool ro)
{
	EFS_LOCK();
	EFS_ATOMIC_STORE_U32(&g_efs_fsg_ro, ro ? 1u : 0u);
	EFS_UNLOCK();
}

bool
hakios_bb_efs_is_fsg_readonly(void)
{
	return EFS_ATOMIC_LOAD_U32(&g_efs_fsg_ro) != 0u;
}

bool
hakios_bb_efs_tamper_latched(void)
{
	return EFS_ATOMIC_LOAD_U32(&g_efs_tamper_latched) != 0u;
}

uint32_t
hakios_bb_efs_dirty_mask(void)
{
	return EFS_ATOMIC_LOAD_U32(&g_efs_dirty_mask);
}

uint32_t
hakios_bb_efs_epoch(void)
{
	return EFS_ATOMIC_LOAD_U32(&g_efs_epoch);
}

void
hakios_bb_efs_get_status(struct hakios_efs_status *out)
{
	if (out == NULL) {
		return;
	}
	EFS_LOCK();
	out->enabled = g_efs_enabled_u32;
	out->ready = EFS_ATOMIC_LOAD_BOOL(&g_efs_ready) ? 1u : 0u;
	out->epoch = EFS_ATOMIC_LOAD_U32(&g_efs_epoch);
	out->dirty_mask = efs_recompute_dirty_mask_locked();
	out->tamper_latched = EFS_ATOMIC_LOAD_U32(&g_efs_tamper_latched);
	out->fsg_readonly = EFS_ATOMIC_LOAD_U32(&g_efs_fsg_ro);
	out->denied = EFS_ATOMIC_LOAD_U64(&g_efs_denied);
	out->verify_ok = EFS_ATOMIC_LOAD_U64(&g_efs_verify_ok);
	out->verify_fail = EFS_ATOMIC_LOAD_U64(&g_efs_verify_fail);
	out->rollbacks = EFS_ATOMIC_LOAD_U64(&g_efs_rollbacks);
	out->rollback_errs = EFS_ATOMIC_LOAD_U64(&g_efs_rollback_errs);
	out->iovec_rejected = EFS_ATOMIC_LOAD_U64(&g_efs_iovec_rejected);
	out->fsg_ro_blocked = EFS_ATOMIC_LOAD_U64(&g_efs_fsg_ro_blocked);
	out->shadow_reads = EFS_ATOMIC_LOAD_U64(&g_efs_shadow_reads);
	out->shadow_writes = EFS_ATOMIC_LOAD_U64(&g_efs_shadow_writes);
	EFS_UNLOCK();
}

size_t
hakios_bb_efs_format_status(char *out, size_t cap)
{
	struct hakios_efs_status st;
	int n;

	if (out == NULL || cap == 0u) {
		return 0u;
	}
	hakios_bb_efs_get_status(&st);
	n = snprintf(out, cap,
	    "en=%u rdy=%u epoch=%u dirty=0x%x tamper=%u fsg_ro=%u "
	    "denied=%llu v_ok=%llu v_fail=%llu rb=%llu/%llu "
	    "iov_rej=%llu fsg_blk=%llu rd=%llu wr=%llu",
	    (unsigned)st.enabled, (unsigned)st.ready,
	    (unsigned)st.epoch, (unsigned)st.dirty_mask,
	    (unsigned)st.tamper_latched, (unsigned)st.fsg_readonly,
	    (unsigned long long)st.denied,
	    (unsigned long long)st.verify_ok, (unsigned long long)st.verify_fail,
	    (unsigned long long)st.rollbacks, (unsigned long long)st.rollback_errs,
	    (unsigned long long)st.iovec_rejected, (unsigned long long)st.fsg_ro_blocked,
	    (unsigned long long)st.shadow_reads, (unsigned long long)st.shadow_writes);
	if (n < 0) {
		out[0] = '\0';
		return 0u;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

#ifdef HAKIOS_BB_EFS_HOST_TEST
void
hakios_bb_efs_test_reset(hakios_bb_efs_lun_read_fn reader, void *ctx, bool enabled)
{
	for (unsigned p = 0; p < (unsigned)HAKIOS_EFS_COUNT; p++) {
		if (g_efs_parts[p].ram != NULL) {
			efs_secure_zero(g_efs_parts[p].ram, (size_t)g_efs_parts[p].size);
			free(g_efs_parts[p].ram);
		}
	}
	memset(g_efs_parts, 0, sizeof(g_efs_parts));
	g_efs_ready = false;
	g_efs_ready_u32 = 0u;
	g_efs_enabled_u32 = enabled ? 1u : 0u;
	g_efs_epoch = 0u;
	g_efs_dirty_mask = 0u;
	g_efs_tamper_latched = 0u;
	g_efs_fsg_ro = 0u;
	g_efs_denied = 0ULL;
	g_efs_verify_ok = 0ULL;
	g_efs_verify_fail = 0ULL;
	g_efs_rollbacks = 0ULL;
	g_efs_rollback_errs = 0ULL;
	g_efs_iovec_rejected = 0ULL;
	g_efs_fsg_ro_blocked = 0ULL;
	g_efs_shadow_reads = 0ULL;
	g_efs_shadow_writes = 0ULL;
	g_test_reader = reader;
	g_test_reader_ctx = ctx;
	g_test_enabled = enabled;
}

void
hakios_bb_efs_test_set_enabled(bool enabled)
{
	g_test_enabled = enabled;
}
#endif
