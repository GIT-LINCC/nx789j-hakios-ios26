/*
 * redwood_fingerprint.h -- NX789J (SM8750) under-display optical fingerprint Phase F1 driver.
 *
 * First-hand hardware evidence from stock RedMagic 10 Pro (NX789J, RedMagicOS 10.0.10MR1):
 *   - nx789j-stock.dts:34093 (goodix_fp):
 *       compatible        = "goodix,fingerprint" (platform device, NOT a Linux spi child node)
 *       goodix,gpio_pwr   = TLMM GPIO 214 (0xd6), pinctrl 0x861 output-high, 8 mA
 *       fp-gpio-reset     = TLMM GPIO 78  (0x4e), pinctrl 0x85f active high / 0x860 suspend low
 *       fp-gpio-irq       = TLMM GPIO 99  (0x63), flags 0x2008 (IRQF_ONESHOT | TRIGGER_LOW)
 *       qcom,qup-id       = <3>, spi-max-frequency = <4800000> (0x493e00)
 *   - nx789j-stock.dts:34110 (zte_tp, scaled 16x from 1216x2688 panel):
 *       zte,ufp_circle_center_x = 0x2600 -> 608 px (exact horizontal center)
 *       zte,ufp_circle_center_y = 0x7e80 -> 2024 px (75.3% down from top)
 *       zte,ufp_circle_radius   = 0x780  -> 120 px (240 px diameter, ~11.7 mm @ 520 dpi)
 *   - nx789j-stock.dts:32708 (BF237_RM692H5_6P8_DEV0_DSC_CMD):
 *       zte,hbm_enabled; HBM ON DCS: FE 00 -> 53 20 -> 51 0F E0 (DBV 0x0FE0)
 *   - vendor-periph-dump/modem/firmware_mnt_ls.txt:
 *       goodixfp.mdt + goodixfp.b00..b08 (14,629,056 B ~ 13.95 MiB QSEE TrustZone TA)
 *       + fingerpr.mdt, soter64.mdt, ifaa.mdt
 *
 * STRICT SECURITY & HARDWARE BOUNDARIES:
 *   - The physical SPI serial engine (qcom,qup-id=3) is protected by Qualcomm TrustZone (AC_TZ).
 *     Phase F1 NEVER performs unsafe non-secure MMIO reads/writes to TZ-owned SPI registers
 *     (returns EACCES on direct SPI probe attempts to prevent XPU SError/bus fault).
 *   - Never powers on sensor at boot (opt-in only, zero idle power draw).
 *   - Enforces hard OLED burn-in safety timeout (max 1500 ms HBM pulse, auto-restores DBV).
 *   - ZERO kernel floating-point / NEON instructions (FP_ARITH=0), ZERO dynamic heap allocations,
 *     ZERO ml_io_unmap, lockless sleep-free quiesce.
 *
 * Dual-compiled: KERNEL (XNU bsd/dev/) and host unit tests / userspace (!KERNEL).
 */
#ifndef _BSD_DEV_REDWOOD_FINGERPRINT_H_
#define _BSD_DEV_REDWOOD_FINGERPRINT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#if defined(KERNEL) || defined(__APPLE__) || defined(__linux__)
#include <sys/ioctl.h>
#endif

/* ---- Verified NX789J (SM8750) hardware constants (nx789j-stock.dts) ---- */

#define RW_FP_TLMM_PHYS                 0x0F100000ULL   /* pinctrl@f000000 + 0x100000 */
#define RW_FP_TLMM_SIZE                 0x00102000ULL   /* covers GPIO 0..255 */
/* Free <4 GiB lowdma staging page (+3.5 MiB, 16 KiB: +0x0000 4K in_buf, +0x1000 4K out_buf) */
#define RW_FP_LOWDMA_STAGE_OFF          0x00380000ULL
#define RW_FP_LOWDMA_STAGE_SIZE         0x00004000ULL
#define RW_FP_QTEE_MSG_BUF_SIZE         4096u

#define RW_FP_GPIO_RST                  78u             /* 0x4e: fp-gpio-reset */
#define RW_FP_GPIO_IRQ                  99u             /* 0x63: fp-gpio-irq (active low) */
#define RW_FP_GPIO_PWR                  214u            /* 0xd6: goodix,gpio_pwr (active high) */

#define RW_FP_QUP_ID                    3u              /* DTS qcom,qup-id = <3> */
#define RW_FP_SPI_MAX_HZ                4800000u        /* 0x493e00 */
#define RW_FP_SPI_TZ_EXCLUSIVE          1u              /* QUPAC AC_TZ protected */
#define RW_FP_QSEE_TA_NAME              "goodixfp.mdt"
#define RW_FP_QSEE_TA_TOTAL_BYTES       14629056u       /* .mdt + .b00..b08 */

/* Under-display optical fingerprint circle (zte_tp 16x subpixel -> 1216x2688 panel px) */
#define RW_FP_PANEL_WIDTH_PX            1216u
#define RW_FP_PANEL_HEIGHT_PX           2688u
#define RW_FP_UFP_CENTER_X_PX           608u            /* 0x2600 >> 4 */
#define RW_FP_UFP_CENTER_Y_PX           2024u           /* 0x7e80 >> 4 */
#define RW_FP_UFP_RADIUS_PX             120u            /* 0x780  >> 4 */
#define RW_FP_UFP_MIN_MAJOR_PX          18u             /* reject stray 1-px noise taps */

/* OLED HBM illumination parameters (BF237_RM692H5_6P8_DEV0_DSC_CMD) */
#define RW_FP_HBM_DBV                   0x0FE0u         /* zte,mdss-dsi-hbm-on-commands 51 0F E0 */
#define RW_FP_HBM_DEFAULT_MS            800u
#define RW_FP_HBM_MAX_MS                1500u           /* hard anti-burn-in ceiling */
#define RW_FP_HOLD_CONFIRM_MS           80u             /* minimum dwell for stable optical capture */

#define RW_FP_DEV_PATH                  "/dev/redwood-fp"
#define RW_FP_EVT_RING_CAP              64u
#define RW_FP_MAX_READERS               4u

/* Verified SM8750 Qualcomm QTEE / SMCINVOKE / SHM Bridge SMCCC IDs (read-only capability probe) */
#define RW_FP_QCOM_SMC_SVC_INFO         0x06u
#define RW_FP_QCOM_SMC_IS_CALL_AVAIL    0x01u
#define RW_FP_QCOM_SMC_SMCINVOKE        0x32000600u     /* SMC32 OWNER_TRUSTED_OS(0x32), SVC=6, CMD=0 (INVOKE_LEGACY) */
#define RW_FP_QCOM_SMC_SMCINVOKE_64     0x72000600u     /* SMC64 ARM_SMCCC_SMC_64 | 0x32000600 (INVOKE_LEGACY) */
#define RW_FP_QCOM_SMC_SMCINVOKE_CB_64  0x72000601u     /* SMC64 QCOM_SCM_SMCINVOKE_CB_RSP */
#define RW_FP_QCOM_SMC_SMCINVOKE_V2     0x32000602u     /* SMC32 OWNER_TRUSTED_OS(0x32), SVC=6, CMD=2 (INVOKE) */
#define RW_FP_QCOM_SMC_SMCINVOKE_V2_64  0x72000602u     /* SMC64 QCOM_SCM_SMCINVOKE_INVOKE (Linux qcom_scm_qtee_invoke_smc) */
#define RW_FP_QCOM_SMC_SMCINVOKE_ARGI   0x00000224u     /* QCOM_SCM_ARGS(4, RW, VAL, RW, VAL): nargs=4 -> direct x2..x5! */
#define RW_FP_QCOM_SMC_SMCINVOKE_CB_ARGI 0x00000022u    /* QCOM_SCM_ARGS(2, RW, VAL) */
#define RW_FP_QCOM_SMCCC_NOT_SUPPORTED  (-1)
#define RW_FP_QCOM_SCM_EINVAL_ARG       (-2)
#define RW_FP_QCOM_SCM_EINVAL_ADDR      (-3)
#define RW_FP_QCOM_SCM_EOPNOTSUPP       (-4)
#define RW_FP_QCOM_SCM_ENOMEM           (-5)
#define RW_FP_QCOM_SCM_V2_EBUSY         (-12)
#define RW_FP_QCOM_SCM_WAITQ_SLEEP      2
#define RW_FP_QCOM_QTEE_ERR_FAILURE     ((int32_t)0x80000001u) /* -2147483647: SM8750 QTEE invalid-buffer rc */
#define RW_FP_QCOM_SMC_EBUSY_MAX_RETRY  8u
#define RW_FP_QTEE_PROBE_METHOD_AVAIL   0u              /* legacy SIP IS_CALL_AVAIL fallback */
#define RW_FP_QTEE_PROBE_METHOD_SMC64   1u              /* historical Wave 16 empty-buf 0x72000600 */
#define RW_FP_QTEE_PROBE_METHOD_SMC32   2u              /* historical Wave 16 empty-buf 0x32000600 */
#define RW_FP_QTEE_PROBE_METHOD_V2_64   3u              /* historical Wave 16 empty-buf 0x72000602 */
#define RW_FP_QTEE_PROBE_METHOD_V2_32   4u              /* historical Wave 16 empty-buf 0x32000602 */
#define RW_FP_QTEE_PROBE_METHOD_V2_64_LOWDMA  5u        /* historical Wave 18 lowdma ext_pa probe */
#define RW_FP_QTEE_PROBE_METHOD_SMC64_LOWDMA  6u        /* historical Wave 18 lowdma ext_pa probe */
#define RW_FP_QTEE_PROBE_METHOD_V2_64_4REG    7u        /* Wave 19: fixed 4-reg 0x72000602(0,0,0,0) (x5=0) */
#define RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_DIRECT 8u    /* Wave 19: live getClientEnv + ver + RELEASE (direct lowdma) */
#define RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_SHM    9u    /* Wave 19: live getClientEnv + ver + RELEASE (paired SHM bridge) */
#define RW_FP_QCOM_SMC_SHM_ENABLE       0x02000C1Cu     /* QCOM_SCM_SVC_MP(0x0C), CMD=0x1C (IS_CALL_AVAIL ONLY; NEVER CALL!) */
#define RW_FP_QCOM_SMC_SHM_DELETE       0x02000C1Du     /* QCOM_SCM_SVC_MP(0x0C), CMD=0x1D */
#define RW_FP_QCOM_SMC_SHM_CREATE       0x02000C1Eu     /* QCOM_SCM_SVC_MP(0x0C), CMD=0x1E */
#define RW_FP_QCOM_SMC64_SHM_DELETE     0x42000C1Du     /* SMC64 SIP SHM_BRIDGE_DELETE (arginfo=1) */
#define RW_FP_QCOM_SMC64_SHM_CREATE     0x42000C1Eu     /* SMC64 SIP SHM_BRIDGE_CREATE (arginfo=4, direct x2..x5) */
#define RW_FP_QCOM_SCM_PERM_RW          0x6u            /* QCOM_SCM_PERM_READ(4) | QCOM_SCM_PERM_WRITE(2) */
#define RW_FP_QCOM_SCM_VMID_HLOS        0x3u            /* QCOM_SCM_VMID_HLOS */
#define RW_FP_QCOM_SHM_NUM_VM_SHIFT     9u              /* QCOM_SHM_BRIDGE_NUM_VM_SHIFT */
#define RW_FP_QTEE_APPLOADER_UID        0x7Au           /* CQSEEComCompatAppLoader_UID = 122 */
#define RW_FP_QTEE_DMA_MAX_PHYS         0xFFFFFFFFULL   /* SM8750 QTEE requires <4 GiB low-DMA CMA */

/* Upstream Linux drivers/tee/qcomtee/qcomtee_msg.h read-only handshake constants */
#define RW_FP_QTEE_MSG_OBJECT_NULL      0u
#define RW_FP_QTEE_MSG_OBJECT_ROOT      1u
#define RW_FP_QTEE_MSG_OBJECT_NS_BIT    0x80000000u
#define RW_FP_QTEE_MSG_OP_RELEASE       0xFFFFu
#define RW_FP_QTEE_ROOT_OP_REG_WITH_CREDS 5u            /* QCOMTEE_ROOT_OP_REG_WITH_CREDENTIALS */
#define RW_FP_QTEE_CLIENT_ENV_OP_OPEN   0u              /* QCOMTEE_CLIENT_ENV_OPEN */
#define RW_FP_QTEE_FEATURE_VER_UID      2033u           /* QCOMTEE_FEATURE_VER_UID */
#define RW_FP_QTEE_FEATURE_VER_OP_GET   0u              /* QCOMTEE_FEATURE_VER_OP_GET */
#define RW_FP_QTEE_FEATURE_VER_QTEE_ID  10u             /* QCOMTEE_FEATURE_VER_OP_GET_QTEE_ID */
/* Wave 20: Verified Qualcomm Mink IDL service UIDs & strictly read-only opcodes
 * (github.com/qualcomm/minkipc ce145804 + live SM8750 QTEE 5.2.0):
 *   - CQSEEComCompatAppLoader_UID = 0x7A (122): OP_lookupApp (op=2, counts=0x1011, RO!)
 *   - CAppClient_UID              = 0x97 (151): OP_getAppObject (op=0, counts=0x1001, RO!)
 *   - CAppLoader_UID              = 0x03 (3):   IClientEnv::open probe only (NEVER load*!)
 *   - Legacy 0x82 probe           = 0x82 (130): IClientEnv::open diagnostic only
 */
#define RW_FP_QTEE_UID_APPLOADER_NATIVE     3u          /* CAppLoader_UID (0x03) */
#define RW_FP_QTEE_UID_QSEECOMPAT_LOADER    0x7Au       /* CQSEEComCompatAppLoader_UID (122) */
#define RW_FP_QTEE_UID_APPCLIENT_LEGACY     0x82u       /* legacy 0x82 diagnostic probe */
#define RW_FP_QTEE_UID_APPCLIENT            0x97u       /* CAppClient_UID (151, Mink IDL) */
#define RW_FP_QTEE_OP_QSEECOMPAT_LOOKUP_APP 2u          /* IQSEEComCompatAppLoader::lookupApp (RO) */
#define RW_FP_QTEE_OP_APPCLIENT_GET_APP_OBJ 0u          /* IAppClient::getAppObject (RO) */
#define RW_FP_QTEE_SVC_FLAG_OK              (1u << 0)
#define RW_FP_QTEE_SVC_FLAG_QSEECOMPAT_AVAIL (1u << 1)
#define RW_FP_QTEE_SVC_FLAG_APPCLIENT_AVAIL  (1u << 2)
#define RW_FP_QTEE_SVC_FLAG_APPLOADER3_AVAIL (1u << 3)
#define RW_FP_QTEE_SVC_FLAG_UID82_AVAIL      (1u << 4)
#define RW_FP_QTEE_SVC_FLAG_GOODIX_QSEE_RES  (1u << 5)
#define RW_FP_QTEE_SVC_FLAG_GOODIX_AC_RES    (1u << 6)
#define RW_FP_QTEE_SVC_FLAG_USED_SHM         (1u << 7)
#define RW_FP_QTEE_RESULT_INBOUND_REQ   3               /* QCOMTEE_RESULT_INBOUND_REQ_NEEDED */
#define RW_FP_QTEE_MSG_ERROR_UNAVAIL    (-96)           /* QCOMTEE_MSG_ERROR_UNAVAIL */
#define RW_FP_QTEE_VER_MAJOR(v)         (((uint32_t)(v) >> 22) & 0xFFu)
#define RW_FP_QTEE_VER_MINOR(v)         (((uint32_t)(v) >> 12) & 0xFFu)
#define RW_FP_QTEE_VER_PATCH(v)         ((uint32_t)(v) & 0xFFFu)

static inline uint16_t
rw_fp_qtee_pack_ver16(uint32_t raw)
{
	uint32_t maj = RW_FP_QTEE_VER_MAJOR(raw);
	uint32_t min = RW_FP_QTEE_VER_MINOR(raw);
	uint32_t pat = RW_FP_QTEE_VER_PATCH(raw);
	if (maj > 15u) {
		maj = 15u;
	}
	if (min > 15u) {
		min = 15u;
	}
	if (pat > 255u) {
		pat = 255u;
	}
	return (uint16_t)((maj << 12) | (min << 8) | pat);
}

/* Sensor technology & boundary enums */
enum rw_fp_sensor_kind {
	RW_FP_SENSOR_GOODIX_OPTICAL     = 1,
};

enum rw_fp_spi_boundary {
	RW_FP_BOUNDARY_TZ_EXCLUSIVE     = 1,            /* QUPAC AC_TZ; HLOS MMIO forbidden */
	RW_FP_BOUNDARY_HLOS_SHARED      = 2,            /* Not present on stock NX789J */
};

enum rw_fp_power_state {
	RW_FP_PWR_OFF                   = 0,
	RW_FP_PWR_ON_IDLE               = 1,
	RW_FP_PWR_ACTIVE_CAPTURE        = 2,
	RW_FP_PWR_ERROR                 = 3,
};

enum rw_fp_finger_state {
	RW_FP_FINGER_ABSENT             = 0,
	RW_FP_FINGER_DOWN               = 1,
	RW_FP_FINGER_HOLDING            = 2,
};

/* Event record ABI for /dev/redwood-fp (fixed 64 bytes, zero FP) */
#define RW_FP_EVENT_MAGIC               0x52574650u     /* "RWFP" */
#define RW_FP_EVENT_VERSION             1u

enum rw_fp_event_type {
	RW_FP_EVT_FINGER_DOWN           = 1,
	RW_FP_EVT_FINGER_HOLD           = 2,            /* dwelled >= RW_FP_HOLD_CONFIRM_MS */
	RW_FP_EVT_FINGER_UP             = 3,
	RW_FP_EVT_HBM_ON                = 4,
	RW_FP_EVT_HBM_OFF               = 5,
	RW_FP_EVT_HBM_TIMEOUT           = 6,            /* anti-burn-in forced shutoff */
	RW_FP_EVT_IRQ_EDGE              = 7,            /* TLMM GPIO 99 active-low edge */
	RW_FP_EVT_PWR_CHANGE            = 8,
	RW_FP_EVT_TZ_BOUNDARY_DENIED    = 9,            /* unsafe HLOS SPI attempt blocked */
};

struct redwood_fp_event {
	uint32_t magic;
	uint16_t version;
	uint16_t type;                          /* enum rw_fp_event_type */
	uint64_t timestamp_abs;
	uint64_t mono_ms;
	uint16_t x_px;
	uint16_t y_px;
	uint16_t major_px;
	uint16_t dbv_value;
	uint32_t dwell_ms;
	uint32_t flags;                         /* bit 0: hbm_active, bit 1: pwr_on, bit 2: irq_low */
	uint32_t seq;
	uint32_t reserved[5];
};
_Static_assert(sizeof(struct redwood_fp_event) == 64u, "redwood_fp_event ABI must be 64 bytes");

/* /dev/redwood-fp ioctl payloads */
struct redwood_fp_caps {
	uint32_t abi_version;
	uint32_t sensor_kind;                   /* RW_FP_SENSOR_GOODIX_OPTICAL */
	uint32_t spi_boundary;                  /* RW_FP_BOUNDARY_TZ_EXCLUSIVE */
	uint32_t qup_id;                        /* 3 */
	uint32_t spi_max_hz;                    /* 4800000 */
	uint16_t gpio_pwr;                      /* 214 */
	uint16_t gpio_rst;                      /* 78 */
	uint16_t gpio_irq;                      /* 99 */
	uint16_t ufp_center_x;                  /* 608 */
	uint16_t ufp_center_y;                  /* 2024 */
	uint16_t ufp_radius;                    /* 120 */
	uint16_t hbm_dbv;                       /* 0x0FE0 */
	uint16_t hbm_max_ms;                    /* 1500 */
	uint32_t qsee_ta_bytes;                 /* 14629056 */
	uint32_t sep_apple_pay_supported;       /* ALWAYS 0 (hard security boundary) */
	char     qsee_ta_name[32];              /* "goodixfp.mdt" */
};

struct redwood_fp_ioctl_touch {
	uint16_t x_px;
	uint16_t y_px;
	uint16_t major_px;
	uint8_t  touch_down;                    /* 1=down/move, 0=up */
	uint8_t  reserved;
	uint64_t mono_ms;                       /* 0 -> kernel uses uptime ms */
};

struct redwood_fp_ioctl_hbm_policy {
	uint32_t enable_auto_hbm;               /* 0=disabled (default), 1=opt-in */
	uint32_t max_pulse_ms;                  /* clamped to [100, RW_FP_HBM_MAX_MS] */
};

struct redwood_fp_ioctl_state {
	uint32_t power_state;                   /* enum rw_fp_power_state */
	uint32_t finger_state;                  /* enum rw_fp_finger_state */
	uint32_t hbm_active;
	uint32_t hbm_policy_enabled;
	uint32_t irq_asserted;                  /* 1 when GPIO 99 is LOW */
	uint32_t irq_count;
	uint32_t reset_count;
	uint32_t ufp_down_count;
	uint32_t ufp_hold_count;
	uint32_t hbm_on_count;
	uint32_t hbm_timeout_count;
	uint32_t tz_spi_denied_count;
	uint32_t saved_dbv;
	uint32_t current_dbv;
};

struct redwood_fp_qtee_caps {
	uint32_t abi_version;
	uint32_t probed;                        /* 1 after opt-in read-only SMCCC probe ran */
	uint32_t smcinvoke_call_id;             /* 0x32000600 */
	uint32_t shm_bridge_create_id;          /* 0x02000C1E */
	uint32_t qseecompat_apploader_uid;      /* 0x7A (122) */
	uint32_t smcinvoke_avail;               /* 1 if QTEE reports 0x32000600 available */
	uint32_t shm_bridge_avail;              /* 1 if QTEE reports SHM_BRIDGE CREATE/DELETE/ENABLE */
	uint32_t spi_clk_refcnt;                /* current refcounted SPI clock bracket depth */
	uint32_t spi_clk_enable_count;
	uint32_t spi_clk_disable_count;
	uint64_t dma_max_phys_addr;             /* 0xFFFFFFFF (< 4 GiB low-DMA rule) */
	uint32_t sep_apple_pay_supported;       /* ALWAYS 0 (hard security boundary) */
	uint32_t smcinvoke_probe_method;        /* 0=avail, 1..6=legacy, 7=4reg_0, 8=client_env_direct, 9=client_env_shm */
	int32_t  smcinvoke_probe_rc;            /* raw QTEE x0 rc (0 = client_env handshake OK) */
	int16_t  smcinvoke_probe_a1;            /* response_type (err) or client_env object ID (m=8/9, rc=0) */
	uint16_t smcinvoke_probe_a2;            /* result (err) or packed QTEE ver 0xMNPP (m=8/9, rc=0) */
};
_Static_assert(sizeof(struct redwood_fp_qtee_caps) == 64u, "redwood_fp_qtee_caps ABI must be 64 bytes");

/* Wave 19: Read-only QTEE getClientEnv + FeatureVersions + RELEASE handshake result & transport */
struct rw_fp_qtee_hs_result {
	bool     ran;
	bool     ok;
	bool     used_shm;
	bool     released_ok;
	bool     shm_deleted_ok;
	uint32_t method;                        /* 8=direct, 9=shm, 0=none */
	int32_t  smc_rc;                        /* x0 */
	int32_t  resp_type;                     /* x1 */
	int32_t  qtee_res;                      /* x2 */
	int32_t  direct_rc;                     /* Phase 1 direct x0 diagnostic */
	int32_t  direct_qtee_res;               /* Phase 1 direct x2 diagnostic */
	int32_t  shm_create_rc;                 /* Phase 2 SHM_BRIDGE_CREATE rc diagnostic */
	uint32_t client_env_id;                 /* returned QTEE client_env handle (released before return) */
	uint32_t qtee_version_raw;              /* raw 32-bit version from QCOMTEE_FEATURE_VER_UID(2033) */
};

struct rw_fp_qtee_transport {
	int32_t (*smc_invoke)(void *ctx, uint32_t fn_id,
	            uint64_t in_pa, uint64_t in_sz, uint64_t out_pa, uint64_t out_sz,
	            int64_t *resp_type_out, int64_t *qtee_res_out);
	int32_t (*smc_cb_rsp)(void *ctx, uint64_t out_pa, uint64_t out_sz,
	            int64_t *resp_type_out, int64_t *qtee_res_out);
	int32_t (*shm_create)(void *ctx, uint64_t pa, uint64_t sz, uint64_t *handle_out);
	int32_t (*shm_delete)(void *ctx, uint64_t handle);
	void    (*sync_buf)(void *ctx, void *va, size_t sz);
};

struct redwood_fp_qtee_services {
	uint32_t abi_version;                   /* 1 */
	uint32_t probed;                        /* 1 after opt-in read-only probe ran */
	uint32_t method;                        /* 8=direct_lowdma, 9=shm_lowdma, 0=none */
	uint32_t flags;                         /* RW_FP_QTEE_SVC_FLAG_* */
	uint32_t client_env_id;                 /* transient client_env handle ID (released before return) */
	uint32_t handles_opened;                /* total QTEE object handles opened during probe */
	uint32_t handles_released;              /* total QTEE handles released via OP_RELEASE */
	uint32_t all_released_ok;               /* 1 iff handles_opened > 0 && handles_released == handles_opened */
	uint32_t shm_deleted_ok;                /* 1 iff zero leaked SHM bridges */
	uint32_t goodix_arch;                   /* 0=none, 1=32bit, 2=64bit from lookupApp("goodixfp") */
	int32_t  qseecompat_rc;                 /* IClientEnv::open(0x7a) rc */
	int32_t  appclient_rc;                  /* IClientEnv::open(0x97) rc */
	int32_t  apploader3_rc;                 /* IClientEnv::open(0x03) rc */
	int32_t  uid82_rc;                      /* IClientEnv::open(0x82) rc */
	int32_t  goodix_lookup_rc;              /* IQSEEComCompatAppLoader::lookupApp("goodixfp") rc */
	int32_t  appclient_goodix_rc;           /* IAppClient::getAppObject("goodixfp") rc */
};
_Static_assert(sizeof(struct redwood_fp_qtee_services) == 64u, "redwood_fp_qtee_services ABI must be 64 bytes");

#if defined(_IO) && defined(_IOR) && defined(_IOW)
#define RW_FP_IOC_GET_CAPS              _IOR('F', 1, struct redwood_fp_caps)
#define RW_FP_IOC_GET_STATE             _IOR('F', 2, struct redwood_fp_ioctl_state)
#define RW_FP_IOC_POWER_CTRL            _IOW('F', 3, uint32_t)
#define RW_FP_IOC_RESET_PULSE           _IO('F', 4)
#define RW_FP_IOC_SET_HBM_POLICY        _IOW('F', 5, struct redwood_fp_ioctl_hbm_policy)
#define RW_FP_IOC_FEED_TOUCH            _IOW('F', 6, struct redwood_fp_ioctl_touch)
#define RW_FP_IOC_PROBE_SPI_BOUNDARY    _IO('F', 7)
#define RW_FP_IOC_GET_QTEE_CAPS         _IOR('F', 8, struct redwood_fp_qtee_caps)
#define RW_FP_IOC_SPI_CLK_CTRL          _IOW('F', 9, uint32_t)
#define RW_FP_IOC_PROBE_QTEE_SERVICES   _IOR('F', 10, struct redwood_fp_qtee_services)
#endif

/* Abstract hardware ops table (decouples core FSM from XNU MMIO/DSI for host ASan+UBSan tests) */
struct rw_fp_hw_ops {
	void     (*gpio_set_pwr)(void *ctx, bool on);
	void     (*gpio_set_rst)(void *ctx, bool high);
	bool     (*gpio_read_irq_low)(void *ctx);       /* true when GPIO 99 active-low asserted */
	void     (*delay_ms)(void *ctx, uint32_t ms);
	bool     (*panel_is_off)(void *ctx);
	uint32_t (*panel_get_dbv)(void *ctx);
	bool     (*panel_set_dbv)(void *ctx, uint32_t dbv);
	bool     (*scm_is_call_avail)(void *ctx, uint32_t target_fn_id); /* RO SIP IS_CALL_AVAIL */
	bool     (*scm_probe_qtee_invoke)(void *ctx, uint32_t fn_id, int32_t *raw_rc_out); /* legacy RO empty-buf probe */
	bool     (*scm_probe_qtee_invoke_ex)(void *ctx, uint32_t fn_id,
	             int32_t *raw_rc_out, int64_t *res_a1_out, uint64_t *res_a2_out); /* fixed 4-reg empty-buf probe */
	bool     (*scm_has_lowdma)(void *ctx); /* optional <4 GiB lowdma staging page available */
	bool     (*scm_qtee_handshake)(void *ctx, bool allow_shm,
	             struct rw_fp_qtee_hs_result *out); /* Wave 19: read-only getClientEnv + ver + RELEASE */
	bool     (*scm_qtee_probe_services)(void *ctx, bool allow_shm,
	             struct redwood_fp_qtee_services *out); /* Wave 20: opt-in RO service/TA residency probe */
};

struct rw_fp_reader_slot {
	bool     active;
	int32_t  pid;
	uint32_t head;
	uint32_t last_use_seq;
};

struct rw_fp_ring {
	uint32_t head;
	uint32_t tail;
	uint32_t drops;
	uint32_t seq;
	uint32_t reader_use_seq;
	struct rw_fp_reader_slot readers[RW_FP_MAX_READERS];
	struct redwood_fp_event evts[RW_FP_EVT_RING_CAP];
};

struct rw_fp_state {
	bool     initialized;
	bool     spi_tz_exclusive;              /* MUST remain true on NX789J stock TZ */
	bool     hbm_policy_enabled;            /* opt-in, default false */
	uint32_t hbm_max_pulse_ms;              /* clamped <= RW_FP_HBM_MAX_MS (1500) */

	uint32_t power_state;                   /* enum rw_fp_power_state */
	uint32_t finger_state;                  /* enum rw_fp_finger_state */
	bool     hbm_active;
	uint64_t finger_down_ms;
	uint64_t hbm_on_ms;
	uint32_t saved_dbv;
	uint32_t current_dbv;

	bool     last_irq_low;
	uint32_t irq_count;
	uint32_t reset_count;
	uint32_t ufp_down_count;
	uint32_t ufp_hold_count;
	uint32_t hbm_on_count;
	uint32_t hbm_timeout_count;
	uint32_t tz_spi_denied_count;
	uint16_t last_x_px;
	uint16_t last_y_px;
	uint16_t last_major_px;
	uint16_t reserved_pad;

	/* Opt-in SM8750 QTEE capability probe & SPI clock bracket telemetry (zero TZ SPI MMIO) */
	bool     qtee_probed;
	bool     qtee_smcinvoke_avail;
	bool     qtee_shm_bridge_avail;
	uint32_t qtee_probe_method;
	int32_t  qtee_probe_rc;
	int16_t  qtee_probe_a1;
	uint16_t qtee_probe_a2;
	bool     qtee_hs_ran;
	bool     qtee_hs_ok;
	bool     qtee_hs_used_shm;
	bool     qtee_hs_released_ok;
	bool     qtee_hs_shm_deleted_ok;
	int32_t  qtee_hs_direct_rc;
	int32_t  qtee_hs_direct_res;
	int32_t  qtee_hs_shm_create_rc;
	uint32_t qtee_client_env_id;
	uint32_t qtee_version_raw;
	bool     qtee_svc_probed;
	struct redwood_fp_qtee_services qtee_svc;
	uint32_t spi_clk_refcnt;
	uint32_t spi_clk_enable_count;
	uint32_t spi_clk_disable_count;
};

/* ---- Pure-integer UFP geometry, ring & Phase F1 state machine API ---- */

bool rw_fp_ufp_hit_test(uint16_t x_px, uint16_t y_px, uint16_t major_px);
void rw_fp_ring_reset(struct rw_fp_ring *r);
void rw_fp_ring_push(struct rw_fp_ring *r, struct redwood_fp_event *ev);
bool rw_fp_ring_pop(struct rw_fp_ring *r, struct redwood_fp_event *out);
bool rw_fp_ring_has_pending_for_pid(struct rw_fp_ring *r, int32_t pid);
bool rw_fp_ring_pop_for_pid(struct rw_fp_ring *r, int32_t pid, struct redwood_fp_event *out);
void rw_fp_ring_release_pid(struct rw_fp_ring *r, int32_t pid);

void rw_fp_state_reset(struct rw_fp_state *st);
void rw_fp_fill_caps(struct redwood_fp_caps *caps);
void rw_fp_fill_state(const struct rw_fp_state *st, struct redwood_fp_ioctl_state *out);
const char *rw_fp_qtee_rc_name(int32_t rc);
bool rw_fp_qtee_run_handshake(const struct rw_fp_qtee_transport *tr, void *tr_ctx,
    uint8_t *in_buf, uint64_t in_pa, uint8_t *out_buf, uint64_t out_pa, size_t buf_sz,
    bool allow_shm, struct rw_fp_qtee_hs_result *out);
bool rw_fp_qtee_run_service_probe(const struct rw_fp_qtee_transport *tr, void *tr_ctx,
    uint8_t *in_buf, uint64_t in_pa, uint8_t *out_buf, uint64_t out_pa, size_t buf_sz,
    bool allow_shm, struct redwood_fp_qtee_services *out);
void rw_fp_probe_qtee_caps(struct rw_fp_state *st, const struct rw_fp_hw_ops *ops, void *ops_ctx,
    struct redwood_fp_qtee_caps *out);
void rw_fp_probe_qtee_services(struct rw_fp_state *st, const struct rw_fp_hw_ops *ops, void *ops_ctx,
    struct redwood_fp_qtee_services *out);
int  rw_fp_spi_clk_ctrl(struct rw_fp_state *st, bool enable);
void rw_fp_release_writer_cleanup(struct rw_fp_state *st, struct rw_fp_ring *ring,
    const struct rw_fp_hw_ops *ops, void *ops_ctx, uint64_t now_ms, uint64_t ts_abs);

int  rw_fp_power_ctrl(struct rw_fp_state *st, struct rw_fp_ring *ring,
    const struct rw_fp_hw_ops *ops, void *ops_ctx, bool enable,
    uint64_t now_ms, uint64_t ts_abs);
int  rw_fp_reset_pulse(struct rw_fp_state *st, struct rw_fp_ring *ring,
    const struct rw_fp_hw_ops *ops, void *ops_ctx, uint64_t now_ms, uint64_t ts_abs);
int  rw_fp_set_hbm_policy(struct rw_fp_state *st, bool enable, uint32_t max_pulse_ms);
int  rw_fp_probe_spi_boundary(struct rw_fp_state *st, struct rw_fp_ring *ring,
    uint64_t now_ms, uint64_t ts_abs);
bool rw_fp_on_touch(struct rw_fp_state *st, struct rw_fp_ring *ring,
    const struct rw_fp_hw_ops *ops, void *ops_ctx,
    uint16_t x_px, uint16_t y_px, uint16_t major_px, bool touch_down,
    uint64_t now_ms, uint64_t ts_abs);
bool rw_fp_poll_tick(struct rw_fp_state *st, struct rw_fp_ring *ring,
    const struct rw_fp_hw_ops *ops, void *ops_ctx,
    uint64_t now_ms, uint64_t ts_abs);
size_t rw_fp_format_probe(const struct rw_fp_state *st, char *buf, size_t cap);

/* ---- XNU kernel integration entry points ---- */

#ifdef KERNEL
void redwood_fingerprint_init(void);
void redwood_fingerprint_quiesce(void);
void redwood_fingerprint_on_touch(uint16_t x_px, uint16_t y_px, uint16_t major_px, bool touch_down);
#endif

#endif /* _BSD_DEV_REDWOOD_FINGERPRINT_H_ */
