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
/* Free <4 GiB lowdma staging offset (+3.5 MiB: clear of Audio/ADSP/Sensors/MPSS/Iris/Spectra/Wi-Fi) */
#define RW_FP_LOWDMA_STAGE_OFF          0x00380000ULL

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
#define RW_FP_QCOM_SMC_SMCINVOKE_V2     0x32000602u     /* SMC32 OWNER_TRUSTED_OS(0x32), SVC=6, CMD=2 (INVOKE) */
#define RW_FP_QCOM_SMC_SMCINVOKE_V2_64  0x72000602u     /* SMC64 QCOM_SCM_SMCINVOKE_INVOKE (Linux qcom_scm_qtee_invoke_smc) */
#define RW_FP_QCOM_SMC_SMCINVOKE_ARGI   0x00000224u     /* QCOM_SCM_ARGS(4, QCOM_SCM_RW, VAL, RW, VAL) -> nargs=4 uses x5 ext_pa */
#define RW_FP_QCOM_SMCCC_NOT_SUPPORTED  (-1)
#define RW_FP_QCOM_SCM_EINVAL_ARG       (-2)
#define RW_FP_QCOM_SCM_EINVAL_ADDR      (-3)
#define RW_FP_QCOM_SCM_EOPNOTSUPP       (-4)
#define RW_FP_QCOM_SCM_ENOMEM           (-5)
#define RW_FP_QCOM_SCM_V2_EBUSY         (-12)
#define RW_FP_QCOM_SCM_WAITQ_SLEEP      2
#define RW_FP_QCOM_QTEE_ERR_FAILURE     ((int32_t)0x80000001u) /* -2147483647: live SM8750 QTEE empty-buf/ext-arg rc */
#define RW_FP_QCOM_SMC_EBUSY_MAX_RETRY  8u
#define RW_FP_QTEE_PROBE_METHOD_AVAIL   0u              /* legacy SIP IS_CALL_AVAIL fallback */
#define RW_FP_QTEE_PROBE_METHOD_SMC64   1u              /* empty-buf zero-write SMC64 0x72000600 (BSS ext_pa) */
#define RW_FP_QTEE_PROBE_METHOD_SMC32   2u              /* empty-buf zero-write SMC32 0x32000600 (<4GiB ext_pa) */
#define RW_FP_QTEE_PROBE_METHOD_V2_64   3u              /* empty-buf zero-write SMC64 0x72000602 (BSS ext_pa) */
#define RW_FP_QTEE_PROBE_METHOD_V2_32   4u              /* empty-buf zero-write SMC32 0x32000602 (<4GiB ext_pa) */
#define RW_FP_QTEE_PROBE_METHOD_V2_64_LOWDMA  5u        /* Wave 18: SMC64 0x72000602 with <4GiB lowdma WCOMB x5 */
#define RW_FP_QTEE_PROBE_METHOD_SMC64_LOWDMA  6u        /* Wave 18: SMC64 0x72000600 with <4GiB lowdma WCOMB x5 */
#define RW_FP_QCOM_SMC_SHM_ENABLE       0x02000C1Cu     /* QCOM_SCM_SVC_MP(0x0C), CMD=0x1C */
#define RW_FP_QCOM_SMC_SHM_DELETE       0x02000C1Du     /* QCOM_SCM_SVC_MP(0x0C), CMD=0x1D */
#define RW_FP_QCOM_SMC_SHM_CREATE       0x02000C1Eu     /* QCOM_SCM_SVC_MP(0x0C), CMD=0x1E */
#define RW_FP_QTEE_APPLOADER_UID        0x7Au           /* CQSEEComCompatAppLoader_UID = 122 */
#define RW_FP_QTEE_DMA_MAX_PHYS         0xFFFFFFFFULL   /* SM8750 QTEE requires <4 GiB low-DMA CMA */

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
	uint32_t smcinvoke_probe_method;        /* 0=avail, 1..4=BSS/32b, 5=V2_64+lowdma(<4G), 6=SMC64+lowdma(<4G) */
	int32_t  smcinvoke_probe_rc;            /* raw QTEE x0 rc from empty-buf probe */
	int16_t  smcinvoke_probe_a1;            /* saturated QTEE x1 response_type (Linux qcom_scm res.result[0]) */
	uint16_t smcinvoke_probe_a2;            /* low 16-bit QTEE x2 result (Linux qcom_scm res.result[1]) */
};
_Static_assert(sizeof(struct redwood_fp_qtee_caps) == 64u, "redwood_fp_qtee_caps ABI must be 64 bytes");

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
	             int32_t *raw_rc_out, int64_t *res_a1_out, uint64_t *res_a2_out); /* Wave 16 ext-arg x5 + a1/a2 probe */
	bool     (*scm_has_lowdma)(void *ctx); /* Wave 18: optional <4 GiB lowdma staging page available for x5 */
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
void rw_fp_probe_qtee_caps(struct rw_fp_state *st, const struct rw_fp_hw_ops *ops, void *ops_ctx,
    struct redwood_fp_qtee_caps *out);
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
