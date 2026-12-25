// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * redwood_fp_f2.h -- NX789J (SM8750) Goodix GF95xx ("Delmar" optical 9x) Phase F2 client
 * scaffold & clean-room QSEECom/SMCINVOKE TA wire-protocol adapter.
 *
 * All hardware & protocol constants verified directly from stock NX789J Slot B binaries
 * (L:\hakios-artifacts\nx789j\bio\slotb_goodix_libs\):
 *   - fingerprint.gf95xx.default.so (35,712 B):
 *       * HMI id = "fingerprint.gf95xx", author = "Goodix"
 *       * sendCustomizedCommand(dev, cmd, extras):
 *           cmd = 10 (0x0a): extras=1 (gated by auth_down==1) -> dealFingerPressDown()
 *                            extras=0 -> dealFingerPressUp()
 *           cmd = 30 (0x1e): extras=(uint8_t)ready -> updateUiReadyStatus(uint8_t) (HBM sync)
 *       * fingerprintNotify: 528 B (0x210) fingerprint_msg_t, 69 B (0x45) hw_auth_token_t,
 *           type=1013 (0x3f5) GF_FINGERPRINT_BIG_DATA telemetry
 *   - libgf_hal.so (565,080 B) + libQSEEComAPI.so (85,168 B) + libminkdescriptor.so (85,512 B):
 *       * Transport stack: libgf_hal -> libQSEEComAPI ("QSEECOMPAT", qcom,qseecom / qcom,qseecom-ta
 *         DMA-BUF heaps) -> libminkdescriptor -> /dev/smcinvoke -> goodixfp.mdt (13.95 MiB)
 *       * initCustomizedParams: TA name "goodixfp", Keymaster TA "keymaster64",
 *         firmware path "/vendor/firmware_mnt/image", shared cmd buf 4096 B (0x1000)
 *       * CaEntry::sendCommand: 64 B (0x40) QSEECom_send_modified_cmd wrapper + ION/DMA-BUF fd
 *       * gf_cmd_header_t (32 B): +0x00 reset_flag, +0x04 target_id (1000 = CORE),
 *         +0x08 cmd_id, +0x0c gf_error result; payload starts at +0x20:
 *           cmd_id=0x01 AUTHENTICATE (56 B), 0x03 ENROLL (112 B, 69 B HAT @ +0x25),
 *           0x05 GET_AUTH_ID (40 B), 0x06 REMOVE (124 B), 0x07 ENUMERATE (116 B),
 *           0x0e GEN_CHALLENGE (40 B), 0x0f REVOKE_CHALLENGE (40 B), 0x10 INVAL_AUTH_ID (40 B)
 *       * Stock Linux /dev/goodix_fp ioctl codes ('g' = 0x67):
 *           0x6702 RESET, 0x6703 ENABLE_IRQ, 0x6704 DISABLE_IRQ,
 *           0x40046705 ENABLE_SPI_CLK, 0x6706 DISABLE_SPI_CLK,
 *           0x6707 ENABLE_POWER, 0x6708 DISABLE_POWER
 *
 * ABSOLUTE SECURITY & SAFETY BOUNDARIES:
 *   - DISABLED BY DEFAULT AT BOOT (enabled == false until explicit opt-in).
 *   - NEVER bypasses or spoofs TouchID SEP, Apple Pay, Keychain kSecAccessControlBiometry*,
 *     App Store purchases, or TrustZone/Keymaster HMAC verification.
 *   - Enforces iOS-isolated template storage prefix ("/private/var/hakios/goodix/");
 *     UNCONDITIONALLY REJECTS stock Android "/data/vendor/goodix/" to guarantee zero Android write.
 *   - Enforces Phase F1 AC_TZ SPI boundary (never directly touches TZ SPI MMIO 0x88c000) and
 *     1500 ms OLED HBM anti-burn-in cutoff.
 */
#ifndef _USERLAND_REDWOOD_FP_F2_H_
#define _USERLAND_REDWOOD_FP_F2_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../patches/xnu-12377/added/bsd/dev/redwood_fingerprint.h"
#include "redwood_bio_hal.h"

/* ---- Verified GF95xx HAL & QSEECom/SMCINVOKE constants ---- */

#define RW_GF95_MODULE_ID               "fingerprint.gf95xx"
#define RW_GF95_TA_NAME                 "goodixfp"
#define RW_GF95_KEYMASTER_TA_NAME       "keymaster64"
#define RW_GF95_TA_FW_DIR               "/vendor/firmware_mnt/image"
#define RW_GF95_QSEECOM_SBUF_SIZE       4096u           /* QSEECom_start_app sbuf_len = 0x1000 */
#define RW_GF95_QSEECOM_MOD_CMD_LEN     64u             /* CaEntry::sendCommand 0x40 wrapper */

/* Isolated iOS storage root (stock Android "/data/vendor/goodix/" is FORBIDDEN) */
#define RW_GF95_IOS_STORE_ROOT          "/private/var/hakios/goodix/"
#define RW_GF95_STOCK_FORBIDDEN_ROOT    "/data/vendor/goodix/"

/* Stock /dev/goodix_fp Linux ioctl codes verified from libgf_hal.so goodix::Device */
#define RW_GF95_LIN_IOC_RESET           0x00006702u
#define RW_GF95_LIN_IOC_ENABLE_IRQ      0x00006703u
#define RW_GF95_LIN_IOC_DISABLE_IRQ     0x00006704u
#define RW_GF95_LIN_IOC_ENABLE_SPI_CLK  0x40046705u
#define RW_GF95_LIN_IOC_DISABLE_SPI_CLK 0x00006706u
#define RW_GF95_LIN_IOC_ENABLE_POWER    0x00006707u
#define RW_GF95_LIN_IOC_DISABLE_POWER   0x00006708u

/* Verified sendCustomizedCommand(dev, cmd, extras) IDs (fingerprint.gf95xx.default.so @ 0x41e8) */
#define RW_GF95_CMD_FINGER_PRESS        10u             /* 0x0a: extras 1=Down (auth_down), 0=Up */
#define RW_GF95_CMD_SET_HBM_STATUS      30u             /* 0x1e: extras (u8) UI/HBM ready */

/* Verified libgf_hal.so HalContext::invokeCommand TA multi-target & cmd_id table */
#define RW_GF95_TA_TARGET_CORE          1000u           /* 0x3e8: FingerprintCore */
#define RW_GF95_TA_TARGET_ALGO          1001u           /* 0x3e9: DelmarAlgo */
#define RW_GF95_TA_TARGET_SENSOR        1002u           /* 0x3ea: DelmarSensor */
#define RW_GF95_TA_HDR_SIZE             32u             /* 0x20 */

/* TARGET_CORE (1000) commands */
#define RW_GF95_TA_CMD_SET_ACTIVE_GROUP 0x00u           /* 292 B (0x124): +0x20 gid, +0x24 path[256] */
#define RW_GF95_TA_CMD_AUTHENTICATE     0x01u           /* 56 B (0x38) */
#define RW_GF95_TA_CMD_ENROLL           0x03u           /* 112 B (0x70), 69 B HAT @ +0x25 */
#define RW_GF95_TA_CMD_GET_AUTH_ID      0x05u           /* 40 B (0x28) */
#define RW_GF95_TA_CMD_REMOVE           0x06u           /* 124 B (0x7c) */
#define RW_GF95_TA_CMD_ENUMERATE        0x07u           /* 116 B (0x74) */
#define RW_GF95_TA_CMD_CANCEL           0x08u           /* 32 B (0x20), header-only (0x3e228) */
#define RW_GF95_TA_CMD_GEN_CHALLENGE    0x0eu           /* 40 B (0x28) */
#define RW_GF95_TA_CMD_REVOKE_CHALLENGE 0x0fu           /* 40 B (0x28) */
#define RW_GF95_TA_CMD_INVAL_AUTH_ID    0x10u           /* 40 B (0x28) */

/* TARGET_ALGO (1001, DelmarAlgo) commands verified from libgf_hal.so */
#define RW_GF95_TA_CMD_ALGO_INIT        0x00u           /* 48 B (0x30) @ 0x77e88 / 0x78d68 */
#define RW_GF95_TA_CMD_ALGO_ENROLL_IMG  0x01u           /* 184 B (0xb8) @ 0x780c4 */
#define RW_GF95_TA_CMD_ALGO_AUTH_IMG    0x02u           /* 240 B (0xf0) @ 0x786a4 / 0x78c54 */

/* TARGET_SENSOR (1002, DelmarSensor) commands verified from libgf_hal.so */
#define RW_GF95_TA_CMD_SENSOR_INIT      0x02u           /* 32 B (0x20) @ 0x7c990 */
#define RW_GF95_TA_CMD_SENSOR_CAPTURE   0x03u           /* 96 B (0x60) @ 0x7d608 */
#define RW_GF95_TA_CMD_SENSOR_READ_IMG  0x65u           /* 88 B (0x58) @ 0x7d934 */

#define RW_GF95_TA_LEN_SET_ACTIVE_GROUP 292u
#define RW_GF95_TA_LEN_AUTHENTICATE     56u
#define RW_GF95_TA_LEN_ENROLL           112u
#define RW_GF95_TA_LEN_CHALLENGE        40u
#define RW_GF95_TA_LEN_AUTH_ID          40u
#define RW_GF95_TA_LEN_REMOVE           124u
#define RW_GF95_TA_LEN_ENUMERATE        116u
#define RW_GF95_TA_LEN_CANCEL           32u
#define RW_GF95_TA_LEN_ALGO_INIT        48u
#define RW_GF95_TA_LEN_ALGO_ENROLL_IMG  184u
#define RW_GF95_TA_LEN_ALGO_AUTH_IMG    240u
#define RW_GF95_TA_LEN_SENSOR_INIT      32u
#define RW_GF95_TA_LEN_SENSOR_CAPTURE   96u
#define RW_GF95_TA_LEN_SENSOR_READ_IMG  88u
#define RW_GF95_TA_ENROLL_HAT_OFFSET    0x25u           /* verified libgf_hal.so @ 0x3d578 */

/* Verified SM8750 libQSEEComAPI.so + libminkdescriptor.so Mink/QSEECOMPAT transport ABI */
#define RW_GF95_SMCINVOKE_DEV           "/dev/smcinvoke"
#define RW_GF95_SMCINVOKE_IOC_INVOKE    0xc0189801u     /* SMCINVOKE_IOCTL_INVOKE_REQ */
#define RW_GF95_SMCINVOKE_IOC_SERVER    0xc0109803u     /* SMCINVOKE_IOCTL_SERVER_REQ */
#define RW_GF95_QSEECOMPAT_LOADER_UID   0x7Au           /* CQSEEComCompatAppLoader_UID = 122 */
#define RW_GF95_QSEECOMPAT_OP_LOAD_APP  0u              /* counts=0x1101 (1 BI, 0 BO, 1 OI, 1 OO) */
#define RW_GF95_QSEECOMPAT_OP_MOD_CMD   0u              /* IQSEEComCompat counts=0x0424 */
#define RW_GF95_QSEECOMPAT_OP_QUERY_ARC 2u              /* counts=0x1011 -> arch=2 (64-bit) */
#define RW_GF95_QSEECOMPAT_OP_SHUTDOWN  2u              /* counts=0x0000 */
#define RW_GF95_QSEECOMPAT_COUNTS_LOAD  0x1101u
#define RW_GF95_QSEECOMPAT_COUNTS_ARCH  0x1011u
#define RW_GF95_QSEECOMPAT_COUNTS_MCMD  0x0424u
#define RW_GF95_QTEE_DMA_MAX_PHYS       0xFFFFFFFFULL   /* QTEE SHM Bridge requires <4 GiB CMA */

/* Verified 24-byte libminkdescriptor.so smcinvoke_arg ABI */
struct rw_gf95_smcinvoke_arg {
	uint64_t addr_or_fd;
	uint64_t size_or_flags;
	uint64_t reserved;
};
_Static_assert(sizeof(struct rw_gf95_smcinvoke_arg) == 24u, "smcinvoke_arg ABI must be 24 B");

/* Verified callback message types (fingerprint.gf95xx.default.so @ 0x4020) */
#define RW_GF95_MSG_SIZE                528u            /* 0x210 */
#define RW_GF95_HAT_SIZE                69u             /* 0x45 */
#define RW_GF95_BIGDATA_SIZE            116u            /* 0x74 */
#define RW_GF95_MAX_TEMPLATES           5u
#define RW_GF95_ENROLL_TIMEOUT_S        60u

enum rw_gf95_msg_type {
	RW_GF95_MSG_ERROR               = 1,
	RW_GF95_MSG_ACQUIRED            = 2,
	RW_GF95_MSG_ENROLLING           = 3,
	RW_GF95_MSG_REMOVED             = 4,
	RW_GF95_MSG_AUTHENTICATED       = 5,
	RW_GF95_MSG_ENUMERATED          = 6,
	RW_GF95_MSG_CHALLENGE_GENERATED = 7,
	RW_GF95_MSG_CHALLENGE_REVOKED   = 8,
	RW_GF95_MSG_AUTH_ID_RETRIEVED   = 9,
	RW_GF95_MSG_AUTH_ID_INVALIDATED = 10,
	RW_GF95_MSG_BIG_DATA            = 1013,         /* 0x3f5 */
};

/* Android hw_auth_token_t wire layout (exact 69 bytes packed, big-endian fields per AOSP) */
typedef struct __attribute__((packed)) rw_gf95_hw_auth_token {
	uint8_t  version;                               /* must be 0 */
	uint64_t challenge;                             /* matches active generateChallenge */
	uint64_t user_id;
	uint64_t authenticator_id;
	uint32_t authenticator_type;                    /* big-endian HW_AUTH_PASSWORD=1 / FP=2 */
	uint64_t timestamp;
	uint8_t  hmac[32];                              /* HMAC-SHA256 from keymaster64/gatekeeper */
} rw_gf95_hat_t;
_Static_assert(sizeof(rw_gf95_hat_t) == RW_GF95_HAT_SIZE, "hw_auth_token_t must be 69 bytes");

/* Verified 32-byte Goodix TA command header (libgf_hal.so HalContext::invokeCommand) */
struct rw_gf95_ta_cmd_header {
	uint8_t  reset_flag;                            /* +0x00: cleared before TX, checked on RX */
	uint8_t  reserved0[3];
	uint32_t target_id;                             /* +0x04: RW_GF95_TA_TARGET_CORE (1000) */
	uint32_t cmd_id;                                /* +0x08: RW_GF95_TA_CMD_* */
	uint32_t result;                                /* +0x0c: gf_error (0 = GF_SUCCESS) */
	uint8_t  reserved1[16];                         /* +0x10..0x1f */
};
_Static_assert(sizeof(struct rw_gf95_ta_cmd_header) == RW_GF95_TA_HDR_SIZE, "TA cmd header must be 32 B");

/* Verified 528-byte callback envelope (fingerprint.gf95xx.default.so @ 0x4020) */
struct rw_gf95_msg {
	uint32_t type;                                  /* enum rw_gf95_msg_type */
	uint32_t reserved0;
	union {
		struct {
			uint32_t fid;
			uint32_t samples_remaining;
		} enroll;
		struct {
			uint32_t fid;
			rw_gf95_hat_t hat;
		} authenticated;
		struct {
			uint32_t fids[RW_GF95_MAX_TEMPLATES];
		} templates;
		uint64_t value_u64;                     /* challenge / authenticator_id */
		uint8_t  raw[RW_GF95_MSG_SIZE - 8u];
	} u;
};
_Static_assert(sizeof(struct rw_gf95_msg) == RW_GF95_MSG_SIZE, "gf95xx msg ABI must be 528 B");

/* Phase F2 status codes (negative error codes aligned with rw_bio_status) */
enum rw_fp_f2_status {
	RW_FP_F2_OK                     = 0,
	RW_FP_F2_ERR_INVALID_ARG        = -1,
	RW_FP_F2_ERR_SEP_REQUIRED       = RW_BIO_ERR_SEP_REQUIRED,      /* -2: hard Apple Pay/SEP block */
	RW_FP_F2_ERR_TA_UNAVAILABLE     = RW_BIO_ERR_TZ_TA_UNAVAILABLE, /* -3: backend/TA not loaded */
	RW_FP_F2_ERR_DISABLED           = -10,          /* boot-default OFF until explicitly enabled */
	RW_FP_F2_ERR_PATH_FORBIDDEN     = -11,          /* rejected Android /data/ or traversal path */
	RW_FP_F2_ERR_HAT_INVALID        = -12,          /* enroll HAT missing/zero/wrong challenge */
	RW_FP_F2_ERR_KEYMASTER_REQ      = -13,          /* keymaster64 HMAC provisioning not ready */
	RW_FP_F2_ERR_TA_FAILED          = -14,          /* TA returned non-zero gf_error */
	RW_FP_F2_ERR_CAPACITY           = -15,          /* > 5 enrolled templates */
	RW_FP_F2_ERR_QTEE_NOT_READY     = -16,          /* live probe-qtee has not confirmed SMCINVOKE+SHM_BRIDGE */
	RW_FP_F2_ERR_DMA_UNSAFE         = -17,          /* >=4 GiB, unaligned, overflow, or overlapping DMA */
	RW_FP_F2_ERR_BUFFER_TOO_SMALL   = -18,          /* SHM buffer cannot hold marshaled MINK packet */
	RW_FP_F2_ERR_CB_LOOP_LIMIT      = -19,          /* QTEE INBOUND_REQ callback hops exceeded cap */
	RW_FP_F2_ERR_POOL_EXHAUSTED     = -20,          /* low-4GiB DMA slab pool has no free slot */
	RW_FP_F2_ERR_NO_MATCH           = RW_BIO_ERR_NO_MATCH,
};

/*
 * Wave 7: Upstream Linux qcom_tzmem / qcom_scm SHM_BRIDGE + smcinvoke MINK wire ABI
 * (drivers/firmware/qcom/qcom_tzmem.c, qcom_scm.c, drivers/soc/qcom/smcinvoke.c).
 * STRICTLY GATED OFF AT BOOT until live `redwood_bio_ctl probe-qtee` confirms both
 * SMCINVOKE (0x32000600) and SHM_BRIDGE (0x02000C1E) availability on SM8750 QTEE.
 */
#define RW_GF95_QCOM_PAGE_SIZE          4096u
#define RW_GF95_QCOM_SHM_MAX_BYTES      (16u * 1024u * 1024u) /* 16 MiB cap (covers 13.95 MiB TA + sbuf) */
#define RW_GF95_QCOM_SCM_PERM_EXEC      0x1u
#define RW_GF95_QCOM_SCM_PERM_WRITE     0x2u
#define RW_GF95_QCOM_SCM_PERM_READ      0x4u
#define RW_GF95_QCOM_SCM_PERM_RW        (RW_GF95_QCOM_SCM_PERM_READ | RW_GF95_QCOM_SCM_PERM_WRITE)
#define RW_GF95_QCOM_SCM_VMID_HLOS      0x3u
#define RW_GF95_QCOM_SHM_NUM_VM_SHIFT   9u              /* upstream QCOM_SHM_BRIDGE_NUM_VM_SHIFT */
#define RW_GF95_QCOM_SHM_MAX_VMS        4u
#define RW_GF95_QCOM_SMC64_SHM_ENABLE   0x42000C1Cu
#define RW_GF95_QCOM_SMC64_SHM_DELETE   0x42000C1Du
#define RW_GF95_QCOM_SMC64_SHM_CREATE   0x42000C1Eu
#define RW_GF95_QCOM_SCM_ARGS_SHM_NEW   0x00000004u     /* QCOM_SCM_ARGS(4, VAL, VAL, VAL, VAL) */
#define RW_GF95_QCOM_SCM_ARGS_SHM_DEL   0x00000001u     /* QCOM_SCM_ARGS(1, VAL) */
#define RW_GF95_QCOM_SCM_ARGS_SMCINVOKE 0x00000224u     /* QCOM_SCM_ARGS(4, RW, VAL, RW, VAL) */
#define RW_GF95_SMCINVOKE_ARG_ALIGN     8u              /* SMCINVOKE_ARGS_ALIGN_SIZE */
#define RW_GF95_SMCINVOKE_MAX_ARGS      16u
#define RW_GF95_SMCINVOKE_ROOT_OBJ      0u
#define RW_GF95_SMCINVOKE_RESULT_OK     0
#define RW_GF95_SMCINVOKE_RESULT_INB    3               /* SMCINVOKE_RESULT_INBOUND_REQ_NEEDED */
#define RW_GF95_QSEECOMPAT_COUNTS_OPEN  0x1001u         /* IClientEnv_OP_open: 1 BI, 0 BO, 0 OI, 1 OO */

/* Upstream drivers/soc/qcom/smcinvoke.c wire structs */
struct rw_gf95_smcinvoke_msg_hdr {
	uint32_t tzhandle;
	uint32_t op;
	uint32_t counts;
};
_Static_assert(sizeof(struct rw_gf95_smcinvoke_msg_hdr) == 12u, "smcinvoke_msg_hdr must be 12 B");

struct rw_gf95_smcinvoke_buf_hdr {
	uint32_t offset;
	uint32_t size;
};
_Static_assert(sizeof(struct rw_gf95_smcinvoke_buf_hdr) == 8u, "smcinvoke_buf_hdr must be 8 B");

union rw_gf95_smcinvoke_tz_arg {
	struct rw_gf95_smcinvoke_buf_hdr b;
	uint32_t                         tzhandle;
	uint64_t                         raw;
};
_Static_assert(sizeof(union rw_gf95_smcinvoke_tz_arg) == 8u, "smcinvoke_tz_arg must be 8 B");

/* Boot-default OFF runtime gate armed ONLY after live probe-qtee confirms QTEE capabilities */
struct rw_fp_f2_qtee_gate {
	bool     initialized;
	bool     explicit_opt_in;
	bool     probed;
	bool     smcinvoke_avail;
	bool     shm_bridge_avail;
	bool     armed;                                 /* true ONLY when opt-in + probed + both avail */
	uint64_t dma_max_phys;                          /* strictly <= 0xFFFFFFFFULL (<4 GiB) */
};

/* Pre-encoded low-4GiB contiguous DMA & SHM_BRIDGE create/delete SCM descriptor */
struct rw_gf95_shm_bridge_desc {
	uint64_t phys_addr;
	uint32_t size_bytes;
	uint32_t ns_perm;
	uint32_t s_perm;
	uint32_t num_ns_vms;
	uint16_t ns_vmids[RW_GF95_QCOM_SHM_MAX_VMS];
	uint32_t create_smc_id;                         /* 0x42000C1E */
	uint32_t create_arginfo;                        /* 0x00000004 */
	uint64_t pfn_and_ns_perm;                       /* phys_addr | ns_perm */
	uint64_t ipfn_and_s_perm;                       /* phys_addr | s_perm */
	uint64_t size_and_flags;                        /* size_bytes | (num_ns_vms << 9) */
	uint64_t ns_vmids_packed;                       /* 16-bit packed VMIDs */
	uint32_t delete_smc_id;                         /* 0x42000C1D */
	uint32_t delete_arginfo;                        /* 0x00000001 */
	uint64_t bridge_handle;                         /* non-zero once activated by QTEE */
	bool     active;
};

struct rw_gf95_smcinvoke_buf_slice {
	const void *ptr;
	uint32_t    len;
};

struct rw_gf95_smcinvoke_out_slice {
	void    *ptr;
	uint32_t cap;
	uint32_t actual_len;
};

/* Ready-to-dispatch SMCINVOKE_TZ_CMD (0x32000600) SCM call descriptor */
struct rw_gf95_smcinvoke_invoke_desc {
	uint32_t smc_id;                                /* 0x32000600 */
	uint32_t arginfo;                               /* 0x00000224 */
	uint64_t args[4];                               /* [0]=in_pa [1]=in_len [2]=out_pa [3]=out_len */
	uint64_t in_bridge_handle;
	uint64_t out_bridge_handle;
	uint32_t tzhandle;
	uint32_t op;
	uint32_t counts;
	uint32_t in_msg_bytes;
	uint32_t out_msg_bytes;
};

enum rw_fp_f2_transport_kind {
	RW_FP_F2_TRANS_NONE             = 0,            /* boot default */
	RW_FP_F2_TRANS_SMCINVOKE_QSEE   = 1,            /* /dev/smcinvoke + QSEECOMPAT (SM8750 real) */
	RW_FP_F2_TRANS_MOCK             = 2,            /* host ASan+UBSan deterministic mock TA */
};

/*
 * Pluggable low-level TEE transport ops (QSEECom-over-SMCINVOKE / Mock TA).
 * Mirrors libgf_hal.so goodix::CaEntry + goodix::Device SPI clock gating + keymaster64 HMAC.
 */
struct rw_fp_f2_tee_ops {
	enum rw_fp_f2_transport_kind kind;
	int  (*start_ta)(void *ctx, const char *fw_dir, const char *ta_name, uint32_t sbuf_len);
	int  (*shutdown_ta)(void *ctx);
	int  (*provision_keymaster_hmac)(void *ctx, const char *km_ta_name);
	int  (*control_spi_clock)(void *ctx, bool enable);
	int  (*send_cmd)(void *ctx, void *cmd_buf, uint32_t cmd_len);
	int  (*set_ui_ready)(void *ctx, uint8_t ready);
	int  (*finger_press)(void *ctx, bool down);
};

typedef void (*rw_fp_f2_notify_cb)(void *ctx, const struct rw_gf95_msg *msg);

struct rw_fp_f2_client {
	bool                        initialized;
	bool                        enabled;            /* STRICTLY false at boot! */
	bool                        ta_loaded;
	bool                        keymaster_hmac_ready;
	bool                        spi_tz_exclusive;   /* ALWAYS true on NX789J */
	bool                        auth_down;          /* mirrors fingerprint.gf95xx @ 0xc440 */
	bool                        auth_to_enroll;     /* mirrors fingerprint.gf95xx @ 0xc444 */
	bool                        hbm_ui_ready;
	bool                        finger_down_sent;
	uint32_t                    active_gid;
	char                        store_path[128];
	uint64_t                    active_challenge;
	uint64_t                    authenticator_id;
	uint32_t                    last_matched_fid;
	uint32_t                    last_confidence;
	bool                        last_match_valid;

	/* Counters for auditability & tests */
	uint32_t                    sep_denied_count;
	uint32_t                    cmd_sent_count;
	uint32_t                    spi_clk_enable_count;
	uint32_t                    spi_clk_disable_count;
	uint32_t                    ta_reset_flag_count;
	uint32_t                    ui_ready_on_count;
	uint32_t                    ui_ready_off_count;
	uint32_t                    finger_down_count;
	uint32_t                    finger_up_count;
	uint32_t                    bigdata_ignored_count;
	uint32_t                    enroll_hat_rejected_count;
	uint32_t                    delmar_capture_count;
	uint32_t                    delmar_auth_count;
	uint32_t                    delmar_enroll_img_count;
	uint32_t                    ta_cancel_sent_count;
	bool                        delmar_initialized;

	const struct rw_fp_f2_tee_ops *tee_ops;
	void                       *tee_ctx;
	rw_fp_f2_notify_cb          notify_cb;
	void                       *notify_ctx;
};

/* ---- Public Phase F2 client API ---- */

void rw_fp_f2_wipe(void *ptr, size_t len);
bool rw_fp_f2_validate_dma_phys(uint64_t phys_addr, uint32_t len);
uint32_t rw_fp_f2_pack_smcinvoke_counts(uint8_t n_bi, uint8_t n_bo, uint8_t n_oi, uint8_t n_oo);

void rw_fp_f2_init(struct rw_fp_f2_client *c, rw_fp_f2_notify_cb cb, void *cb_ctx);
void rw_fp_f2_attach_tee(struct rw_fp_f2_client *c, const struct rw_fp_f2_tee_ops *ops, void *ctx);

bool rw_fp_f2_validate_store_path(const char *path);
bool rw_fp_f2_validate_hat(const rw_gf95_hat_t *hat, uint64_t expected_challenge);

int  rw_fp_f2_set_enabled(struct rw_fp_f2_client *c, bool enable, const char *store_path_opt);
int  rw_fp_f2_set_active_group(struct rw_fp_f2_client *c, uint32_t gid, const char *store_path);
int  rw_fp_f2_delmar_init(struct rw_fp_f2_client *c, uint32_t gid);
int  rw_fp_f2_capture_and_auth_delmar(struct rw_fp_f2_client *c, uint16_t x_px, uint16_t y_px,
    uint16_t major_px, uint32_t *out_matched_fid);
int  rw_fp_f2_capture_and_enroll_delmar(struct rw_fp_f2_client *c, uint16_t x_px, uint16_t y_px,
    uint16_t major_px, uint32_t enroll_step, uint32_t *out_samples_rem);
int  rw_fp_f2_generate_challenge(struct rw_fp_f2_client *c, uint64_t *out_challenge);
int  rw_fp_f2_revoke_challenge(struct rw_fp_f2_client *c, uint64_t challenge);
int  rw_fp_f2_get_authenticator_id(struct rw_fp_f2_client *c, uint64_t *out_auth_id);
int  rw_fp_f2_invalidate_authenticator_id(struct rw_fp_f2_client *c, uint64_t *out_new_id);
int  rw_fp_f2_enumerate(struct rw_fp_f2_client *c, uint32_t out_fids[RW_GF95_MAX_TEMPLATES],
    uint32_t *out_count);
int  rw_fp_f2_remove(struct rw_fp_f2_client *c, uint32_t fid);

int  rw_fp_f2_start_enroll(struct rw_fp_f2_client *c, enum rw_bio_purpose purpose,
    const rw_gf95_hat_t *hat, uint32_t gid);
int  rw_fp_f2_start_authenticate(struct rw_fp_f2_client *c, enum rw_bio_purpose purpose,
    uint64_t operation_id, uint32_t gid);
int  rw_fp_f2_cancel(struct rw_fp_f2_client *c);

/* Exact mirror of fingerprint.gf95xx.default.so sendCustomizedCommand(dev, cmd, extras) */
int  rw_fp_f2_send_customized_cmd(struct rw_fp_f2_client *c, uint32_t cmd, int32_t extras);

/* Bridge Phase F1 /dev/redwood-fp events (HBM/UFP/timeout) into GF95xx customized commands */
int  rw_fp_f2_on_fp_event(struct rw_fp_f2_client *c, const struct redwood_fp_event *ev);

/* Inbound TA notification router (handles type=5 AUTHENTICATED + type=1013 BIG_DATA) */
int  rw_fp_f2_on_ta_notify(struct rw_fp_f2_client *c, const struct rw_gf95_msg *msg);

/* Returns rw_bio_qsee_ops adapter so Phase F2 plugs directly into redwood_bio_hal */
struct rw_bio_qsee_ops rw_fp_f2_make_qsee_ops(void);

size_t rw_fp_f2_format_status(const struct rw_fp_f2_client *c, char *buf, size_t cap);

/* ---- Wave 7: Low-4GiB SHM_BRIDGE & SMCINVOKE descriptor builder API (boot-default OFF) ---- */

void rw_fp_f2_qtee_gate_init(struct rw_fp_f2_qtee_gate *gate);
int  rw_fp_f2_qtee_gate_apply_caps(struct rw_fp_f2_qtee_gate *gate,
    const struct redwood_fp_qtee_caps *caps, bool explicit_opt_in);
void rw_fp_f2_qtee_gate_disarm(struct rw_fp_f2_qtee_gate *gate);

bool rw_fp_f2_validate_dma_region(uint64_t phys_addr, uint32_t size_bytes, uint64_t max_phys);
bool rw_fp_f2_dma_regions_overlap(const struct rw_gf95_shm_bridge_desc *a,
    const struct rw_gf95_shm_bridge_desc *b);

int  rw_fp_f2_build_shm_bridge_create(const struct rw_fp_f2_qtee_gate *gate,
    uint64_t phys_addr, uint32_t size_bytes, uint32_t ns_perm, uint32_t s_perm,
    const uint16_t *vmids_opt, uint32_t num_vms, struct rw_gf95_shm_bridge_desc *out_desc);
int  rw_fp_f2_shm_bridge_activate(struct rw_gf95_shm_bridge_desc *desc, uint64_t bridge_handle);
int  rw_fp_f2_build_shm_bridge_delete(const struct rw_gf95_shm_bridge_desc *desc,
    uint32_t *out_smc_id, uint32_t *out_arginfo, uint64_t *out_handle);
void rw_fp_f2_shm_bridge_teardown(struct rw_gf95_shm_bridge_desc *desc, void *mapped_va_opt);

int  rw_fp_f2_marshal_smcinvoke_req(const struct rw_fp_f2_qtee_gate *gate,
    uint32_t tzhandle, uint32_t op,
    const struct rw_gf95_smcinvoke_buf_slice *bi, uint8_t n_bi,
    const uint32_t *bo_caps, uint8_t n_bo,
    const uint32_t *oi_handles, uint8_t n_oi,
    uint8_t n_oo,
    const struct rw_gf95_shm_bridge_desc *in_shm, void *in_buf,
    const struct rw_gf95_shm_bridge_desc *out_shm, void *out_buf,
    struct rw_gf95_smcinvoke_invoke_desc *out_desc);

int  rw_fp_f2_unmarshal_smcinvoke_resp(const void *out_buf, uint32_t out_len,
    uint8_t n_bo, struct rw_gf95_smcinvoke_out_slice *bo_out,
    uint8_t n_oo, uint32_t *oo_handles_out,
    int32_t *out_tz_result);

int  rw_fp_f2_build_qseecompat_open_loader(const struct rw_fp_f2_qtee_gate *gate,
    const struct rw_gf95_shm_bridge_desc *in_shm, void *in_buf,
    const struct rw_gf95_shm_bridge_desc *out_shm, void *out_buf,
    struct rw_gf95_smcinvoke_invoke_desc *out_desc);

int  rw_fp_f2_build_qseecompat_mod_cmd(const struct rw_fp_f2_qtee_gate *gate,
    uint32_t ta_tzhandle, const void *cmd_buf, uint32_t cmd_len, uint32_t resp_cap,
    const uint32_t mem_obj_handles_opt[4],
    const struct rw_gf95_shm_bridge_desc *in_shm, void *in_buf,
    const struct rw_gf95_shm_bridge_desc *out_shm, void *out_buf,
    struct rw_gf95_smcinvoke_invoke_desc *out_desc);

/* ---- Wave 10: Low-4GiB DMA Page Pool & QTEE SHM_BRIDGE/SMCINVOKE Session FSM ---- */

#define RW_GF95_DMA_POOL_MAX_SLOTS      8u
#define RW_GF95_SMCINVOKE_MAX_CB_HOPS   8u

enum rw_fp_f2_qtee_sess_state {
	RW_FP_F2_QSESS_CLOSED           = 0,            /* boot default */
	RW_FP_F2_QSESS_SHM_READY        = 1,
	RW_FP_F2_QSESS_LOADER_OPEN      = 2,
	RW_FP_F2_QSESS_TA_LOADED        = 3,
	RW_FP_F2_QSESS_FAULTED          = 4,            /* fail-closed after error/abort */
};

struct rw_fp_f2_dma_pool {
	bool     initialized;
	uint64_t base_phys;                             /* strictly < 4 GiB, 4 KiB aligned */
	void    *base_va;
	uint32_t total_bytes;
	uint32_t slot_bytes;
	uint32_t num_slots;
	uint32_t in_use_count;
	uint32_t high_watermark;
	bool     slot_in_use[RW_GF95_DMA_POOL_MAX_SLOTS];
};

struct rw_fp_f2_qtee_scm_ops {
	int (*shm_bridge_create)(void *ctx, const struct rw_gf95_shm_bridge_desc *req,
	    uint64_t *out_handle);
	int (*shm_bridge_delete)(void *ctx, uint32_t smc_id, uint32_t arginfo, uint64_t handle);
	int (*smcinvoke_exec)(void *ctx, const struct rw_gf95_smcinvoke_invoke_desc *desc,
	    void *in_va, void *out_va, int32_t *out_smc_rc);
	int (*handle_inbound_cb)(void *ctx, const void *cb_req, uint32_t cb_req_len,
	    void *cb_resp, uint32_t *io_cb_resp_len);
};

struct rw_fp_f2_qtee_session {
	bool                               initialized;
	enum rw_fp_f2_qtee_sess_state      state;
	const struct rw_fp_f2_qtee_gate   *gate;
	struct rw_fp_f2_dma_pool          *pool;
	const struct rw_fp_f2_qtee_scm_ops *scm_ops;
	void                              *scm_ctx;

	bool                               has_in_slot;
	bool                               has_out_slot;
	uint32_t                           in_slot_idx;
	uint32_t                           out_slot_idx;
	void                              *in_va;
	void                              *out_va;
	struct rw_gf95_shm_bridge_desc     in_shm;
	struct rw_gf95_shm_bridge_desc     out_shm;

	uint32_t                           loader_tzhandle;
	uint32_t                           ta_tzhandle;

	/* Lifecycle & audit counters */
	uint32_t                           shm_created_count;
	uint32_t                           shm_deleted_count;
	uint32_t                           invoke_count;
	uint32_t                           cb_hops_total;
	uint32_t                           cb_loop_aborts;
	uint32_t                           abort_count;
};

int  rw_fp_f2_dma_pool_init(struct rw_fp_f2_dma_pool *pool, const struct rw_fp_f2_qtee_gate *gate,
    uint64_t base_phys, void *base_va, uint32_t total_bytes, uint32_t slot_bytes);
int  rw_fp_f2_dma_pool_alloc(struct rw_fp_f2_dma_pool *pool, uint32_t *out_slot_idx,
    uint64_t *out_phys, void **out_va, uint32_t *out_bytes);
int  rw_fp_f2_dma_pool_free(struct rw_fp_f2_dma_pool *pool, uint32_t slot_idx);
void rw_fp_f2_dma_pool_teardown(struct rw_fp_f2_dma_pool *pool);

void rw_fp_f2_qtee_sess_init(struct rw_fp_f2_qtee_session *s, const struct rw_fp_f2_qtee_gate *gate,
    struct rw_fp_f2_dma_pool *pool, const struct rw_fp_f2_qtee_scm_ops *scm_ops, void *scm_ctx);
int  rw_fp_f2_qtee_sess_open(struct rw_fp_f2_qtee_session *s);
int  rw_fp_f2_qtee_sess_load_ta(struct rw_fp_f2_qtee_session *s, const char *ta_name,
    const char *ta_fw_dir, uint64_t ta_img_phys_opt, uint32_t ta_img_len, uint32_t mem_obj_handle_opt);
int  rw_fp_f2_qtee_sess_send_ta_cmd(struct rw_fp_f2_qtee_session *s,
    const void *cmd_buf, uint32_t cmd_len, void *resp_buf, uint32_t resp_cap,
    uint32_t *out_resp_len);
int  rw_fp_f2_qtee_sess_close(struct rw_fp_f2_qtee_session *s);
void rw_fp_f2_qtee_sess_abort(struct rw_fp_f2_qtee_session *s);

#endif /* _USERLAND_REDWOOD_FP_F2_H_ */
