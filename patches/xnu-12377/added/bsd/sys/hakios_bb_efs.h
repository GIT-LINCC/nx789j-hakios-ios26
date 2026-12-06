/*
 * hakios_bb_efs.h -- NX789J (SM8750) Baseband M0 EFS Hardware Safety Gate & RAM Shadow
 *
 * Dual-layer defense-in-depth against any write/destructive UFS operation targeting:
 *   - UFS LUN 5 (sdf): modemst1, modemst2, fsg, fsc, ztecfg, ALIGN_TO_128K_2 (IMEI & RF cal)
 *   - UFS LUN 4 (sde): modem_a, modem_b (modem firmware)
 *   - Slot B (*_b partitions across all LUNs, LUN 2 sdc xbl_b/apdpb)
 *   - Destructive SCSI/block ops: UNMAP/DISCARD, FORMAT, WRITE BUFFER, unknown opcodes
 *
 * Also provides read-only LUN 5 EFS snapshot + RAM shadow (boot-arg bb_efs=0/1, default 0)
 * with pure-integer SHA-256 verification for rmtfs consumers (bb-mpss).
 */
#ifndef _SYS_HAKIOS_BB_EFS_H_
#define _SYS_HAKIOS_BB_EFS_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---- Public EFS RAM shadow interface (consumed by bb-mpss rmtfs) ---- */

enum hakios_efs_part {
	HAKIOS_EFS_FS1,
	HAKIOS_EFS_FS2,
	HAKIOS_EFS_FSG,
	HAKIOS_EFS_FSC,
	HAKIOS_EFS_COUNT
};

#define HAKIOS_EFS_MAX_IOVEC    255u
#define HAKIOS_EFS_PART_MASK_ALL ((1u << HAKIOS_EFS_COUNT) - 1u)

struct hakios_efs_iovec {
	uint64_t off;
	void    *buf;
	size_t   len;
};

struct hakios_efs_const_iovec {
	uint64_t    off;
	const void *buf;
	size_t      len;
};

struct hakios_efs_status {
	uint32_t enabled;
	uint32_t ready;
	uint32_t epoch;
	uint32_t dirty_mask;
	uint32_t tamper_latched;
	uint32_t fsg_readonly;
	uint64_t denied;
	uint64_t verify_ok;
	uint64_t verify_fail;
	uint64_t rollbacks;
	uint64_t rollback_errs;
	uint64_t iovec_rejected;
	uint64_t fsg_ro_blocked;
	uint64_t shadow_reads;
	uint64_t shadow_writes;
};

int      hakios_bb_efs_load(void);
bool     hakios_bb_efs_ready(void);
uint64_t hakios_bb_efs_size(enum hakios_efs_part p);
int      hakios_bb_efs_read(enum hakios_efs_part p, uint64_t off, void *buf, size_t len);
int      hakios_bb_efs_write(enum hakios_efs_part p, uint64_t off, const void *buf, size_t len);
int      hakios_bb_efs_read_iovec(enum hakios_efs_part p, const struct hakios_efs_iovec *iov, size_t niov);
int      hakios_bb_efs_write_iovec(enum hakios_efs_part p, const struct hakios_efs_const_iovec *iov, size_t niov);
int      hakios_bb_efs_verify(void);
int      hakios_bb_efs_reset_shadow(uint32_t part_mask);
void     hakios_bb_efs_set_fsg_readonly(bool ro);
bool     hakios_bb_efs_is_fsg_readonly(void);
bool     hakios_bb_efs_tamper_latched(void);
uint32_t hakios_bb_efs_dirty_mask(void);
uint32_t hakios_bb_efs_epoch(void);
void     hakios_bb_efs_get_status(struct hakios_efs_status *out);
size_t   hakios_bb_efs_format_status(char *out, size_t cap);

/* ---- Unified UFS write-gate policy interface (kernel + host tests) ---- */

enum hakios_bb_efs_op {
	HAKIOS_UFS_OP_READ         = 0u,
	HAKIOS_UFS_OP_WRITE        = 1u,
	HAKIOS_UFS_OP_UNMAP        = 2u,
	HAKIOS_UFS_OP_FORMAT       = 3u,
	HAKIOS_UFS_OP_WRITE_BUFFER = 4u,
	HAKIOS_UFS_OP_FLUSH        = 5u,
};

enum hakios_efs_deny_reason {
	HAKIOS_EFS_ALLOW               = 0,
	HAKIOS_EFS_DENY_LUN5           = 1,
	HAKIOS_EFS_DENY_EFS_NAME       = 2,
	HAKIOS_EFS_DENY_EFS_GUID       = 3,
	HAKIOS_EFS_DENY_MODEM          = 4,
	HAKIOS_EFS_DENY_SLOT_B         = 5,
	HAKIOS_EFS_DENY_DESTRUCTIVE_OP = 6,
	HAKIOS_EFS_DENY_NON_LUN0       = 7,
	HAKIOS_EFS_DENY_UNKNOWN_TARGET = 8,
};

struct hakios_efs_gate_target {
	uint8_t        lun;         /* UFS LUN (0..7), or 0xff if unknown */
	uint16_t       unit;        /* UEFI unit index, or 0xffff if unknown */
	const char    *name;        /* GPT partition name or "unitN" (may be NULL) */
	const uint8_t *type_guid;   /* 16-byte raw LE GPT type GUID (may be NULL) */
	const uint8_t *unique_guid; /* 16-byte raw LE GPT unique GUID (may be NULL) */
	uint64_t       start_lba;   /* Partition start LBA on LUN (0 if whole unit/unknown) */
	uint64_t       lba;         /* Request LBA (partition-relative or LUN-absolute for unit) */
	uint64_t       count;       /* Request block count */
};

/* Pure stateless gate evaluators */
enum hakios_efs_deny_reason hakios_bb_efs_gate_eval(
    const struct hakios_efs_gate_target *target, enum hakios_bb_efs_op op);
enum hakios_efs_deny_reason hakios_bb_efs_scsi_gate_eval(
    uint8_t lun, uint32_t direction, const uint8_t *cdb, unsigned cdb_len);
bool hakios_bb_efs_scsi_op_is_write(uint8_t cdb0);
const char *hakios_bb_efs_deny_str(enum hakios_efs_deny_reason reason);
const char *hakios_bb_efs_op_str(enum hakios_bb_efs_op op);

/* Stateful gate enforcement: counts, logs 1 line, returns EPERM on deny (0 on allow) */
int hakios_bb_efs_gate_check(const struct hakios_efs_gate_target *target,
    enum hakios_bb_efs_op op, const char *caller);
uint64_t hakios_bb_efs_denied_count(void);

/* Boot initialization hook (called from redwood_ufs_init; boot-arg bb_efs=0/1, default 0) */
void hakios_bb_efs_init(void);

/* Pure-integer SHA-256 (FP_ARITH=0) */
struct hakios_sha256_ctx {
	uint32_t state[8];
	uint64_t bitlen;
	uint8_t  buf[64];
	uint32_t buflen;
};

void hakios_sha256_init(struct hakios_sha256_ctx *ctx);
void hakios_sha256_update(struct hakios_sha256_ctx *ctx, const uint8_t *data, size_t len);
void hakios_sha256_final(struct hakios_sha256_ctx *ctx, uint8_t out[32]);

#ifdef KERNEL
/* Read-only raw LUN reader exported by bsd/dev/redwood_ufs.c */
extern int redwood_ufs_read_lun(uint8_t lun, uint64_t offset, void *buf, uint64_t len);
#endif

#ifdef HAKIOS_BB_EFS_HOST_TEST
typedef int (*hakios_bb_efs_lun_read_fn)(uint8_t lun, uint64_t offset, void *buf, uint64_t len, void *ctx);
void hakios_bb_efs_test_reset(hakios_bb_efs_lun_read_fn reader, void *ctx, bool enabled);
void hakios_bb_efs_test_set_enabled(bool enabled);
#endif

#endif /* _SYS_HAKIOS_BB_EFS_H_ */
