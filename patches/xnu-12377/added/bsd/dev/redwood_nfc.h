/* SPDX-License-Identifier: MIT */
/*
 * redwood_nfc.h -- SM8750 (NX789J) NXP SN300 & ST ST21NFC Dual-Chip Auto-Probe NCI 2.0 Driver.
 *
 * Exact hardware wiring verified against H:\unixnu-refs\device-dump\nx789j-stock.dts,
 * L:\hakios-artifacts\nx789j\vendor-periph-dump\periph_probe.txt, and regulator_summary_all.txt:
 *   - QUP1 SE0 I2C : /soc/qcom,qupv3_1_geni_se@ac0000/i2c@a80000 (Linux i2c-5, 1 MHz, SPI 353)
 *   - I2C Pins     : TLMM GPIO 32 (SDA, qup1_se0_l0, eGPIO bit11) / GPIO 33 (SCL, qup1_se0_l1, eGPIO bit11), qcom,i2c_pull
 *   - Control Pins : VEN/RESET = TLMM GPIO 34 (0x22, eGPIO), CLK_REQ = TLMM GPIO 35 (0x23, eGPIO),
 *                    IRQ = TLMM GPIO 75 (0x4b, APSS bias-pull-down), eSE nRESET = GPIO 46 (0x2e, st54spi@0)
 *   - TZ Boundary  : qcom,gpios-reserved = {40,41,42,43,74}; NONE of NFC GPIO 32/33/34/35/46/75 are TZ-reserved.
 *   - Power Rails  : Zero dedicated PMIC LDO node in stock DT (VBAT + always-on 1.8V IO rail, pmic_wr=0).
 *   - Dual DT Nodes: Nubia board overlay adds st21nfc@08 (st,st21nfc, ST54J combo, addr 0x08, phandle 0x87a)
 *                    + st54spi@0 (st,st54spi, power_mode="ST54J", phandle 0x87b) alongside SM8750 ref
 *                    nq@28 (qcom,sn-nci, NXP SN300, addr 0x28) on identical pins!
 */
#ifndef _REDWOOD_NFC_H_
#define _REDWOOD_NFC_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Verified NX789J hardware constants (nx789j-stock.dts) */
#define RWNFC_QUP1_SE0_PHYS         0x00a80000ULL
#define RWNFC_QUP1_SE0_SIZE         0x4000u
#define RWNFC_TLMM_PHYS             0x0f100000ULL
#define RWNFC_TLMM_SIZE             0x102000u

#define RWNFC_PIN_SDA               32u     /* qup1_se0_l0, phandle 0x277 */
#define RWNFC_PIN_SCL               33u     /* qup1_se0_l1, phandle 0x278 */
#define RWNFC_PIN_VEN               34u     /* 0x22: qcom,sn-ven / reset-gpios */
#define RWNFC_PIN_CLKREQ            35u     /* 0x23: qcom,sn-clkreq / clkreq-gpios */
#define RWNFC_PIN_ESE_NRESET        46u     /* 0x2e: st54spi@0 (ST54J) gpio-power_nreset-std */
#define RWNFC_PIN_IRQ               75u     /* 0x4b: qcom,sn-irq / irq-gpios */

#define RWNFC_I2C_ADDR_SN300        0x28u   /* nq@28: qcom,sn-nci (NXP SN300) */
#define RWNFC_I2C_ADDR_ST21NFC      0x08u   /* st21nfc@08: st,st21nfc (ST ST21NFC) */
#define RWNFC_ST21_IDLE_BYTE        0x7eu   /* ST21NFC idle padding byte on I2C read */

/* SM8750 TLMM GPIO_CFG bit definitions (verified against Linux drivers/pinctrl/qcom/pinctrl-msm.c) */
#define RWNFC_TLMM_CFG_PULL_NONE     0u
#define RWNFC_TLMM_CFG_PULL_DOWN     1u
#define RWNFC_TLMM_CFG_PULL_UP       3u
#define RWNFC_TLMM_CFG_OE            (1u << 9)
#define RWNFC_TLMM_CFG_EGPIO_PRESENT (1u << 11) /* RO capability: 1 on GPIO32..35, 0 on GPIO75 */
#define RWNFC_TLMM_CFG_EGPIO_ENABLE  (1u << 12) /* RW owner: 1=APSS TLMM, 0=Island/LPASS eGPIO */
#define RWNFC_TLMM_CFG_I2C_PULL      (1u << 13) /* SM8750 qcom,i2c_pull internal I2C pull-up */

/* Wave 25 pure SM8750 TLMM eGPIO->APSS handover helpers (host-testable, FP_ARITH=0):
 * - Preserves RO bit11 (EGPIO_PRESENT) and sets bit12 (EGPIO_ENABLE=1 -> APSS owner)
 *   iff the pad implements eGPIO; never sets bit11/12 on APSS-only pads (e.g. GPIO75).
 * - Open-drain I2C helper enables PULL_UP | qcom,i2c_pull + APSS ownership cleanly. */
static inline uint32_t
rwnfc_tlmm_claim_apss_cfg(uint32_t orig_cfg, uint32_t desired_cfg)
{
	uint32_t clean = desired_cfg & ~(RWNFC_TLMM_CFG_EGPIO_PRESENT | RWNFC_TLMM_CFG_EGPIO_ENABLE);
	if ((orig_cfg & RWNFC_TLMM_CFG_EGPIO_PRESENT) != 0u) {
		clean |= (RWNFC_TLMM_CFG_EGPIO_PRESENT | RWNFC_TLMM_CFG_EGPIO_ENABLE);
	}
	return clean;
}

static inline uint32_t
rwnfc_tlmm_i2c_line_cfg(uint32_t orig_cfg, bool high)
{
	uint32_t desired = RWNFC_TLMM_CFG_PULL_UP | RWNFC_TLMM_CFG_I2C_PULL |
	                   (high ? 0u : RWNFC_TLMM_CFG_OE);
	return rwnfc_tlmm_claim_apss_cfg(orig_cfg, desired);
}

/* NCI 2.0 / 1.x frame constants (NFC Forum NCI 2.0 Specification) */
#define RWNFC_NCI_HDR_LEN           3u
#define RWNFC_NCI_MAX_PAYLOAD       255u
#define RWNFC_NCI_MAX_FRAME         (RWNFC_NCI_HDR_LEN + RWNFC_NCI_MAX_PAYLOAD)
#define RWNFC_RX_QUEUE_SLOTS        16u

/* NCI Message Types (MT = hdr[0] >> 5) */
#define RWNFC_NCI_MT_DATA           0u
#define RWNFC_NCI_MT_CMD            1u
#define RWNFC_NCI_MT_RSP            2u
#define RWNFC_NCI_MT_NTF            3u

/* NCI Group IDs (GID = hdr[0] & 0x0f) */
#define RWNFC_NCI_GID_CORE          0x00u
#define RWNFC_NCI_GID_RF            0x01u
#define RWNFC_NCI_GID_NFCEE         0x02u
#define RWNFC_NCI_GID_PROP          0x0fu

/* NCI CORE OIDs */
#define RWNFC_OID_CORE_RESET        0x00u
#define RWNFC_OID_CORE_INIT         0x01u
#define RWNFC_OID_CORE_SET_CONFIG   0x02u
#define RWNFC_OID_CORE_GET_CONFIG   0x03u
#define RWNFC_OID_CORE_CONN_CREDITS 0x06u

/* NCI RF OIDs */
#define RWNFC_OID_RF_DISCOVER_MAP   0x00u
#define RWNFC_OID_RF_DISCOVER       0x03u
#define RWNFC_OID_RF_DISCOVER_SELECT 0x04u  /* CMD/RSP: RF_DISCOVER_SELECT; NTF: RF_DISCOVER_NTF */
#define RWNFC_OID_RF_INTF_ACTIVATED 0x05u
#define RWNFC_OID_RF_DEACTIVATE     0x06u

/* NCI RF_DEACTIVATE_NTF / CMD deactivation types (NCI 2.0 Table 80) */
#define RWNFC_DEACT_TYPE_IDLE       0x00u
#define RWNFC_DEACT_TYPE_SLEEP      0x01u
#define RWNFC_DEACT_TYPE_SLEEP_AF   0x02u
#define RWNFC_DEACT_TYPE_DISCOVERY  0x03u

/* NCI Status Codes */
#define RWNFC_STATUS_OK             0x00u
#define RWNFC_STATUS_REJECTED       0x01u
#define RWNFC_STATUS_FAILED         0x03u

/* NFC Forum Manufacturer IDs (ISO/IEC 7816-6) */
#define RWNFC_MFR_ST                0x02u   /* STMicroelectronics */
#define RWNFC_MFR_NXP               0x04u   /* NXP Semiconductors */

/* RF Technology & Mode (NCI 2.0 Table 139) */
#define RWNFC_TECH_A_PASSIVE_POLL   0x00u
#define RWNFC_TECH_B_PASSIVE_POLL   0x01u
#define RWNFC_TECH_F_PASSIVE_POLL   0x02u
#define RWNFC_TECH_V_PASSIVE_POLL   0x06u

/* RF Protocols (NCI 2.0 Table 137) */
#define RWNFC_PROTO_T1T             0x01u
#define RWNFC_PROTO_T2T             0x02u
#define RWNFC_PROTO_T3T             0x03u
#define RWNFC_PROTO_ISO_DEP         0x04u
#define RWNFC_PROTO_NFC_DEP         0x05u
#define RWNFC_PROTO_T5T             0x06u

/* RF Interfaces (NCI 2.0 Table 138) */
#define RWNFC_IFACE_FRAME           0x01u
#define RWNFC_IFACE_ISO_DEP         0x02u
#define RWNFC_IFACE_NFC_DEP         0x03u

enum rwnfc_chip_type {
	RWNFC_CHIP_NONE      = 0,
	RWNFC_CHIP_NXP_SN300 = 1,
	RWNFC_CHIP_ST_ST21   = 2,
};

struct rwnfc_nci_frame {
	uint16_t len;
	uint8_t  data[RWNFC_NCI_MAX_FRAME];
};

struct rwnfc_tag_info {
	uint8_t  valid;
	uint8_t  rf_disc_id;
	uint8_t  rf_interface;
	uint8_t  rf_protocol;
	uint8_t  rf_tech_mode;
	uint8_t  uid_len;
	uint8_t  uid[10];
	uint8_t  atqa[2];
	uint8_t  sak;
	uint8_t  ats_len;
	uint8_t  ats[32];
	uint32_t seq;
};

struct rwnfc_info {
	uint32_t chip_type;     /* enum rwnfc_chip_type */
	uint32_t i2c_addr;      /* 0x28 or 0x08 */
	uint32_t powered;
	uint32_t nci_ready;
	uint32_t polling;
	uint8_t  nci_version;   /* 0x20 = NCI 2.0, 0x21 = 2.1, 0x10 = 1.0 */
	uint8_t  mfr_id;        /* 0x04 = NXP, 0x02 = ST */
	uint8_t  mfr_info_len;
	uint8_t  mfr_info[16];
	uint8_t  max_ctrl_payload;
	uint8_t  irq_level;
	uint8_t  clkreq_level;
	uint8_t  reserved0;
	uint32_t nfcc_features;
	uint32_t tx_frames;
	uint32_t rx_frames;
	uint32_t i2c_errors;
	uint32_t tags_seen;
	int32_t  last_err;
};

struct rwnfc_xchg {
	uint16_t tx_len;
	uint16_t rx_len;
	uint32_t timeout_ms;
	uint8_t  tx[RWNFC_NCI_MAX_FRAME];
	uint8_t  rx[RWNFC_NCI_MAX_FRAME];
};

/* Strictly read-only hardware bus/GPIO probe snapshot (0 VEN toggles, 0 I2C writes) */
struct rwnfc_probe_ro {
	uint32_t sda_level;
	uint32_t scl_level;
	uint32_t ven_level;
	uint32_t clkreq_level;
	uint32_t irq_level;
	uint32_t egpio_mask;        /* bit0=SDA32, bit1=SCL33, bit2=VEN34, bit3=CLKREQ35, bit4=IRQ75 */
	uint32_t sn300_ack;         /* 1 if 0x28 ACKed read-address probe (only when ven_level==1) */
	uint32_t st21_ack;          /* 1 if 0x08 ACKed read-address probe (only when ven_level==1) */
	uint32_t chip_hint;         /* enum rwnfc_chip_type */
	uint32_t i2c_writes;        /* Invariant: MUST remain 0 for read-only probe! */
};

/* Wave 24 strictly read-only TLMM pin-ownership & pull-up diagnostic (0 MMIO/I2C/PMIC writes).
 * Kept separate from struct rwnfc_probe_ro so RWNFC_IOC_PROBE_RO (40B) binary ABI stays frozen. */
struct rwnfc_bus_diag_ro {
	uint32_t valid;             /* 1 if TLMM_GPIO_CFG diagnostic fields were sampled read-only */
	uint32_t egpio_ap_mask;     /* bit0..4: NFC_CFG_EGPIO_ENABLE (bit 12) for GPIO32/33/34/35/75 */
	uint32_t i2c_pull_mask;     /* bit0=SDA32, bit1=SCL33: pull-up / qcom,i2c_pull enabled */
	uint32_t ese_nreset_level;  /* GPIO46 (st54spi@0 ST54J nRESET) read-only input level */
};

/* Platform HAL for clean-room kernel + ASan/UBSan host tests */
struct rwnfc_ops {
	void *cookie;
	int  (*i2c_write)(void *cookie, uint8_t addr, const uint8_t *buf, uint32_t len);
	int  (*i2c_read)(void *cookie, uint8_t addr, uint8_t *buf, uint32_t len);
	void (*set_ven)(void *cookie, bool high);
	bool (*get_irq)(void *cookie);
	bool (*get_clkreq)(void *cookie);
	void (*delay_ms)(void *cookie, uint32_t ms);
	/* Optional Wave-6 read-only probe hooks (NULL-safe for legacy mock ops) */
	int  (*i2c_probe_ro)(void *cookie, uint8_t addr);
	bool (*get_ven)(void *cookie);
	void (*get_bus_lines)(void *cookie, bool *sda_high, bool *scl_high, uint32_t *egpio_mask);
	/* Optional Wave-24 strictly read-only TLMM CFG diagnostic hook (0 MMIO/I2C/PMIC writes) */
	void (*get_bus_diag)(void *cookie, struct rwnfc_bus_diag_ro *diag_out);
};

struct rwnfc_ctx {
	struct rwnfc_ops ops;
	enum rwnfc_chip_type chip_type;
	uint8_t  i2c_addr;
	bool     powered;
	bool     nci_ready;
	bool     polling;

	uint8_t  nci_version;
	uint8_t  mfr_id;
	uint8_t  mfr_info_len;
	uint8_t  mfr_info[16];
	uint8_t  max_ctrl_payload;
	uint8_t  max_data_payload;
	uint8_t  init_credits;
	uint32_t nfcc_features;

	uint32_t tx_frames;
	uint32_t rx_frames;
	uint32_t i2c_errors;
	uint32_t tags_seen;
	uint32_t deact_count;
	uint32_t probe_attempts;
	int32_t  last_err;

	struct rwnfc_tag_info last_tag;

	/* Multi-protocol RF_DISCOVER_NTF (61 04) host-select candidate state */
	bool     disc_pending;
	uint8_t  disc_best_id;
	uint8_t  disc_best_proto;
	uint8_t  disc_best_iface;
	uint8_t  disc_best_prio;

	/* Bounded NCI RX ring buffer for /dev/redwood-nfc read() */
	struct rwnfc_nci_frame rx_q[RWNFC_RX_QUEUE_SLOTS];
	uint32_t rx_head;
	uint32_t rx_tail;
	uint32_t rx_count;
};

/* Core NCI 2.0 & dual-chip auto-probe API */
void rwnfc_ctx_init(struct rwnfc_ctx *ctx, const struct rwnfc_ops *ops);
bool rwnfc_validate_frame(const uint8_t *buf, uint32_t len);
int  rwnfc_probe_ro(struct rwnfc_ctx *ctx, struct rwnfc_probe_ro *out);
int  rwnfc_probe_ro_diag(struct rwnfc_ctx *ctx, struct rwnfc_probe_ro *pr_out,
                         struct rwnfc_bus_diag_ro *diag_out);
const char *rwnfc_probe_ro_state(const struct rwnfc_probe_ro *pr,
                                 const struct rwnfc_bus_diag_ro *diag);
int  rwnfc_format_probe_ro(const struct rwnfc_probe_ro *pr, char *dst, size_t cap);
int  rwnfc_format_probe_ro_diag(const struct rwnfc_probe_ro *pr,
                                const struct rwnfc_bus_diag_ro *diag,
                                char *dst, size_t cap);
int  rwnfc_hw_reset(struct rwnfc_ctx *ctx, enum rwnfc_chip_type chip);
int  rwnfc_power_down(struct rwnfc_ctx *ctx);
void rwnfc_release_cleanup(struct rwnfc_ctx *ctx);
int  rwnfc_send_frame(struct rwnfc_ctx *ctx, const uint8_t *buf, uint32_t len);
int  rwnfc_recv_frame(struct rwnfc_ctx *ctx, uint8_t *buf, uint32_t cap,
                      uint32_t *out_len, uint32_t timeout_ms);
int  rwnfc_xchg_cmd(struct rwnfc_ctx *ctx, const uint8_t *cmd, uint32_t cmd_len,
                    uint8_t *rsp, uint32_t rsp_cap, uint32_t *rsp_len, uint32_t timeout_ms);
int  rwnfc_auto_probe_and_init(struct rwnfc_ctx *ctx);
int  rwnfc_start_discovery(struct rwnfc_ctx *ctx);
int  rwnfc_stop_discovery(struct rwnfc_ctx *ctx);
bool rwnfc_parse_rf_activated_ntf(const uint8_t *frame, uint32_t len, struct rwnfc_tag_info *tag_out);
int  rwnfc_poll_once(struct rwnfc_ctx *ctx, uint32_t timeout_ms);
bool rwnfc_rxq_push(struct rwnfc_ctx *ctx, const uint8_t *buf, uint32_t len);
bool rwnfc_rxq_pop(struct rwnfc_ctx *ctx, struct rwnfc_nci_frame *out);
void rwnfc_snapshot_info(struct rwnfc_ctx *ctx, struct rwnfc_info *out);
const char *rwnfc_mode_name(const struct rwnfc_ctx *ctx);

#ifdef KERNEL
#include <sys/ioccom.h>
#define RWNFC_IOC_GET_INFO          _IOR('N', 1, struct rwnfc_info)
#define RWNFC_IOC_POWER             _IOW('N', 2, uint32_t)
#define RWNFC_IOC_NCI_INIT          _IOR('N', 3, struct rwnfc_info)
#define RWNFC_IOC_DISCOVER          _IOW('N', 4, uint32_t)
#define RWNFC_IOC_XCHG_NCI          _IOWR('N', 5, struct rwnfc_xchg)
#define RWNFC_IOC_GET_TAG           _IOR('N', 6, struct rwnfc_tag_info)
#define RWNFC_IOC_PROBE_RO          _IOR('N', 7, struct rwnfc_probe_ro)

void redwood_nfc_init(void);
void redwood_nfc_quiesce(void);
#endif

#endif /* _REDWOOD_NFC_H_ */
