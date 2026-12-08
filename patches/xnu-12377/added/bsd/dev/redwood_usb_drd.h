/* SPDX-License-Identifier: MIT */
/*
 * redwood_usb_drd.h -- SM8750 (NX789J) USB-C DRD Role Switch, PMIC GLink UCSI/AltMode,
 * eUSB2 Repeater (PMIH010X PPID 0x7FD), and QMP v8 Orientation Controller.
 *
 * Default boot role is strictly DEVICE so COM6/COM7 (hotd) remains 100% zero-regression.
 */
#ifndef _REDWOOD_USB_DRD_H_
#define _REDWOOD_USB_DRD_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* SM8750 physical addresses verified against nx789j-stock.dts */
#define RWDRD_DWC3_PHYS             0x0a600000ULL
#define RWDRD_DWC3_SIZE             0x10000u
#define RWDRD_QSCRATCH_PHYS         0x0a6f8800ULL
#define RWDRD_QSCRATCH_SIZE         0x1000u
#define RWDRD_QMP_PHYS              0x088e8000ULL
#define RWDRD_QMP_SIZE              0x3000u
#define RWDRD_TLMM_GPIO61_PHYS      0x0f13d000ULL
#define RWDRD_TLMM_GPIO61_SIZE      0x1000u

/* DWC3 Global register offsets (relative to RWDRD_DWC3_PHYS) */
#define RWDRD_DWC3_GCTL             0xc110u
#define  RWDRD_GCTL_PRTCAP_MASK     (3u << 12)
#define  RWDRD_GCTL_PRTCAP_HOST     (1u << 12)
#define  RWDRD_GCTL_PRTCAP_DEVICE   (2u << 12)
#define RWDRD_DWC3_GSNPSID          0xc120u /* DWC3 0x5533xxxx / DWC31 0x3331xxxx / DWC32 0x3332xxxx */
#define RWDRD_DWC3_GUSB2PHYCFG0     0xc200u
#define  RWDRD_GUSB2_SUSPHY         (1u << 6)
#define  RWDRD_GUSB2_ENBLSLPM       (1u << 8)
#define RWDRD_DWC3_GUSB3PIPECTL0    0xc2c0u
#define  RWDRD_GUSB3_SUSPHY         (1u << 17)

/* QSCRATCH offsets (relative to RWDRD_QSCRATCH_PHYS) */
#define RWDRD_QSCRATCH_HS_PHY_CTRL  0x10u
#define  RWDRD_QSCRATCH_VBUS_VALID  (1u << 20)

/* QMP v8 USB3/DP Combo PHY orientation register (relative to RWDRD_QMP_PHYS) */
#define RWDRD_QMP_TYPEC_CTRL        0x10u
#define  RWDRD_QMP_SW_PORTSELECT    (1u << 0)
#define  RWDRD_QMP_SW_MUX_EN        (1u << 1)

/* PMIH010X eUSB2 Repeater over SPMI (nx789j-stock.dts: pmih010x@7 / eusb2-repeater@fd00) */
#define RWDRD_SPMI_CORE_PHYS        0x0c400000ULL
#define RWDRD_SPMI_CORE_SIZE        0x3000u
#define RWDRD_SPMI_CNFG_PHYS        0x0c42d000ULL
#define RWDRD_SPMI_CNFG_SIZE        0x4000u
#define RWDRD_SPMI_OBS_PHYS         0x0c440000ULL
#define RWDRD_SPMI_OBS_SIZE         0x80000u
#define RWDRD_SPMI_CHNLS_PHYS       0x0c500000ULL
#define RWDRD_SPMI_CHNLS_STRIDE     0x1000u
#define RWDRD_PPID_EUSB2_REPEATER   0x7fdu
#define RWDRD_PPID_FLASH_FORBIDDEN  0x1eeu  /* HARD-FORBIDDEN PM8550 Flash LED */
#define RWDRD_EUSB2_EN_CTL1         0x46u
#define RWDRD_EUSB2_FORCE_EN_5      0xe8u
#define RWDRD_EUSB2_FORCE_VAL_5     0xedu
#define  RWDRD_EUSB2_CLK_19P2M_EN   (1u << 6)

/* PMIC GLink owners & opcodes (mainline ucsi_glink.c & pmic_glink_altmode.c) */
#define RWDRD_GLINK_OWNER_BATTMGR   32778u
#define RWDRD_GLINK_OWNER_USBC      32779u
#define RWDRD_GLINK_OWNER_USBC_PAN  32780u
#define RWDRD_GLINK_TYPE_REQ_RESP   1u
#define RWDRD_GLINK_TYPE_NOTIFY     2u
#define RWDRD_UCSI_READ_BUF_REQ     0x11u
#define RWDRD_UCSI_WRITE_BUF_REQ    0x12u
#define RWDRD_UCSI_NOTIFY_IND       0x13u
#define RWDRD_ALTMODE_WRITE_REQ     0x15u
#define RWDRD_ALTMODE_NOTIFY_IND    0x16u
#define RWDRD_ALTMODE_SC8180X_IND   0x13u
#define RWDRD_UCSI_BUF_V1_SIZE      48u
#define RWDRD_UCSI_BUF_V2_SIZE      528u

/* UCSI 1.2/2.0 Read-Only Query Commands (zero PMIC/charger writes!) */
#define RWPD_UCSI_CMD_GET_PDOS      0x10u
#define RWPD_UCSI_CMD_GET_CONSTAT   0x12u
#define RWPD_UCSI_OPMODE_NONE       0u
#define RWPD_UCSI_OPMODE_USB_DEF    1u
#define RWPD_UCSI_OPMODE_BC         2u
#define RWPD_UCSI_OPMODE_PD         3u
#define RWPD_UCSI_OPMODE_TC_1P5A    4u
#define RWPD_UCSI_OPMODE_TC_3P0A    5u
#define RWPD_UCSI_OPMODE_PD_EPR     6u

/* USB-PD 3.0 / 3.1 PDO & APDO Types */
#define RWPD_PDO_TYPE_FIXED         0u
#define RWPD_PDO_TYPE_BATTERY       1u
#define RWPD_PDO_TYPE_VARIABLE      2u
#define RWPD_PDO_TYPE_APDO          3u
#define RWPD_APDO_TYPE_PPS          0u
#define RWPD_APDO_TYPE_EPR_AVS      1u
#define RWPD_APDO_TYPE_SPR_AVS      2u
#define RWPD_MAX_PDOS               8u

struct rwpd_pdo_info {
	uint32_t raw;
	uint8_t  type;              /* RWPD_PDO_TYPE_* */
	uint8_t  apdo_type;         /* RWPD_APDO_TYPE_* when type == APDO */
	uint8_t  pps_pwr_limited;
	uint8_t  valid;
	uint32_t min_mv;
	uint32_t max_mv;
	uint32_t max_ma;
	uint32_t max_mw;
};

struct rwpd_rdo_info {
	uint32_t raw;
	uint8_t  obj_pos;           /* 1-based Source PDO index */
	uint8_t  is_pps;
	uint8_t  valid;
	uint8_t  reserved0;
	uint32_t req_mv;
	uint32_t req_ma;
	uint32_t max_ma;
	uint32_t req_mw;
};

/* Strictly Read-Only USB-PD / PPS Fast-Charge Telemetry (pmic_writes ALWAYS 0) */
struct rwpd_telem {
	int32_t  online;
	int32_t  real_type;         /* 8=PD_PPS, 6=PD, 7=PD_DRP, 0x80..0x82=HVDCP */
	int32_t  adap_type;
	int32_t  usb_type;
	int32_t  live_mv;
	int32_t  live_ma;
	int64_t  live_mw;
	int32_t  max_mv;
	int32_t  max_ma;
	int64_t  max_w;
	int32_t  icl_ma;
	int32_t  temp_deci_c;       /* 0.1 C, -2730 if unknown */
	int32_t  cc_orient;         /* 0=open, 1=CC1, 2=CC2, -1=unk */
	int32_t  typec_compliant;
	uint8_t  pwr_op_mode;       /* RWPD_UCSI_OPMODE_* */
	uint8_t  pps_active;        /* 1 when PPS active (read-only observation) */
	uint8_t  epr_active;        /* 1 when PD 3.1 EPR active */
	uint8_t  src_pdo_count;
	uint8_t  pps_pdo_count;
	uint8_t  sink_pdo_count;
	uint8_t  sink_pps_pdo_count;
	uint8_t  reserved[1];
	struct rwpd_pdo_info src_pdos[RWPD_MAX_PDOS];
	struct rwpd_pdo_info sink_pdos[RWPD_MAX_PDOS];
	struct rwpd_rdo_info rdo;
	uint32_t ucsi_pd_updates;
	uint32_t battmgr_updates;
	uint32_t pmic_writes;       /* Invariant: MUST remain 0 forever! */
};

/*
 * Read-Only NX789J Fast-Charge Thermal-Throttling Policy (pmic_writes ALWAYS 0).
 * Grounded in nx789j-stock.dts qcom,battery_charger qcom,thermal-mitigation steps:
 *   13000 -> 6000 -> 4000 -> 2000 -> 1000 -> 300 mA with 1.5..2.0 C hysteresis and
 *   2.0 C screen-on derating (matching qcom,display-panels charger coupling).
 */
enum rwpd_thermal_level {
	RWPD_THERM_NORMAL   = 0,
	RWPD_THERM_MILD     = 1,
	RWPD_THERM_WARM     = 2,
	RWPD_THERM_HOT      = 3,
	RWPD_THERM_SEVERE   = 4,
	RWPD_THERM_CRITICAL = 5,
};

struct rwpd_thermal_policy {
	uint32_t level;             /* enum rwpd_thermal_level (hysteresis-protected) */
	int32_t  batt_deci_c;       /* uncapped ADSP raw battery temp (0.1 C), -2730 if unknown */
	int32_t  batt_health;       /* Linux POWER_SUPPLY_HEALTH_* */
	uint32_t panel_dark;        /* 1=dark, 0=bright */
	uint32_t charging;          /* 1=external charger online */
	uint32_t target_fcc_ma;     /* recommended thermal current cap (mA, stock DT table) */
	uint32_t live_icl_ma;       /* observed ADSP USB ICL (mA) */
	uint32_t live_ma;           /* observed ADSP VBUS current (mA) */
	uint32_t adsp_throttling;   /* 1 when ADSP ICL is actively below negotiated max_ma */
	uint32_t over_budget_ma;    /* excess mA when live_ma > target_fcc_ma */
	uint32_t transitions;       /* count of hysteresis level changes */
	uint32_t pmic_writes;       /* Invariant: MUST remain 0 forever! */
};

/* USB-C role & orientation enums */
enum rwdrd_role {
	RWDRD_ROLE_DEVICE = 0,
	RWDRD_ROLE_HOST   = 1,
	RWDRD_ROLE_AUTO   = 2,
};

enum rwdrd_orient {
	RWDRD_ORIENT_OPEN = 0,
	RWDRD_ORIENT_CC1  = 1,
	RWDRD_ORIENT_CC2  = 2,
};

struct rwdrd_pmic_hdr {
	uint32_t owner;
	uint32_t type;
	uint32_t opcode;
};

struct rwdrd_altmode_state {
	uint8_t  port_idx;
	uint8_t  orientation;   /* 0=none, 1=CC1/normal, 2=CC2/reverse */
	uint8_t  mux_ctrl;      /* 0=none, 1=USB, 2=DP, 3=USB+DP */
	uint8_t  dp_pin_assign; /* 'C'=0x04, 'D'=0x08, 'E'=0x10 */
	uint16_t svid;          /* 0xFF01 = DisplayPort */
	uint8_t  hpd_state;
	uint8_t  hpd_irq;
	uint32_t notify_count;
};

struct rwdrd_ucsi_state {
	uint16_t version;
	uint32_t cci;
	uint8_t  connected;
	uint8_t  power_dir;     /* 0=sink, 1=source */
	uint8_t  partner_type;  /* UCSI partner type: 1=DFP, 2=UFP, 3=PoweredCable, ... */
	uint32_t notify_count;
	uint32_t read_count;
	uint32_t last_ret_code;
};

/* User-space status struct for /dev/redwood-usb-drd ioctl */
struct rwdrd_status {
	uint32_t current_role;      /* RWDRD_ROLE_DEVICE or RWDRD_ROLE_HOST */
	uint32_t policy_mode;       /* RWDRD_ROLE_DEVICE / HOST / AUTO */
	uint32_t cc_orient;         /* RWDRD_ORIENT_* */
	uint32_t gpio61_raw;        /* physical CC polarity pin */
	uint32_t battmgr_scope;     /* 0=unk, 1=sink, 2=source */
	uint32_t device_suspended;  /* 1 while COM6/COM7 paused for Host */
	uint32_t host_active;       /* 1 while xHCI is running */
	uint32_t eusb2_rptr_mode;   /* 0=untouched/dev, 1=host, 2=ro-skipped */
	uint32_t switches_to_host;
	uint32_t switches_to_dev;
	uint32_t rollbacks;
	uint32_t ucsi_notifies;
	uint32_t altmode_notifies;
	uint16_t altmode_svid;
	uint8_t  altmode_dp_pin;
	uint8_t  altmode_hpd;
	int32_t  last_err;
};

/* Platform callback table for clean-room kernel + host ASan/UBSan testing */
struct rwdrd_ops {
	void *cookie;
	uint32_t (*dwc3_rd32)(void *cookie, uint32_t off);
	void     (*dwc3_wr32)(void *cookie, uint32_t off, uint32_t val);
	uint32_t (*qscratch_rd32)(void *cookie, uint32_t off);
	void     (*qscratch_wr32)(void *cookie, uint32_t off, uint32_t val);
	uint32_t (*qmp_rd32)(void *cookie, uint32_t off);
	void     (*qmp_wr32)(void *cookie, uint32_t off, uint32_t val);
	uint32_t (*gpio61_rd)(void *cookie);
	int      (*spmi_rptr_rd)(void *cookie, uint16_t ppid, uint8_t reg, uint8_t *val_out);
	int      (*spmi_rptr_wr)(void *cookie, uint16_t ppid, uint8_t reg, uint8_t val);
	int      (*glink_send)(void *cookie, const void *buf, uint32_t len);
	int      (*suspend_device)(void *cookie);
	int      (*resume_device)(void *cookie);
	int      (*start_host)(void *cookie);
	int      (*stop_host)(void *cookie);
	void     (*delay_us)(void *cookie, uint32_t us);
};

struct rwdrd_ctx {
	struct rwdrd_ops ops;
	enum rwdrd_role  current_role;
	enum rwdrd_role  policy_mode;
	uint32_t         saved_qscratch_vbus;
	bool             qscratch_vbus_saved;
	bool             device_suspended;
	bool             host_active;
	uint32_t         eusb2_rptr_mode;
	int              battmgr_scope;
	int              battmgr_cc_orient;
	int              battmgr_online;
	uint32_t         switches_to_host;
	uint32_t         switches_to_dev;
	uint32_t         rollbacks;
	uint32_t         ucsi_auto_reads;
	uint32_t         drp_auto_host_switches;
	uint32_t         drp_auto_dev_switches;
	uint8_t          drp_host_streak;
	uint8_t          ucsi_pending_cmd;
	uint8_t          drp_reserved[2];
	uint8_t          ucsi_pdo_offset;    /* 0..7 page offset for pending GET_PDOS */
	uint8_t          ucsi_pdo_is_source; /* 1=Source PDOs, 0=SinkCap PDOs */
	uint8_t          ucsi_pdo_pad[2];
	int32_t          last_err;
	struct rwdrd_ucsi_state    ucsi;
	struct rwdrd_altmode_state altmode;
	struct rwpd_telem          pd;
	struct rwpd_thermal_policy thermal;
};

/* Core DRD & PMIC GLink API (dual-build kernel + host unit test) */
void rwdrd_ctx_init(struct rwdrd_ctx *ctx, const struct rwdrd_ops *ops);
bool rwdrd_gsnpsid_valid(uint32_t gsnpsid);
bool rwdrd_spmi_reg_allowed(uint16_t ppid, uint8_t reg);
int  rwdrd_set_eusb2_repeater_mode(struct rwdrd_ctx *ctx, bool host_mode);
int  rwdrd_apply_qmp_orientation(struct rwdrd_ctx *ctx, enum rwdrd_orient orient);
enum rwdrd_orient rwdrd_detect_orientation(struct rwdrd_ctx *ctx);
int  rwdrd_switch_role(struct rwdrd_ctx *ctx, enum rwdrd_role target);
int  rwdrd_set_policy(struct rwdrd_ctx *ctx, enum rwdrd_role policy);
int  rwdrd_eval_auto_role(struct rwdrd_ctx *ctx);
void rwdrd_pmic_glink_rx(struct rwdrd_ctx *ctx, const uint8_t *data, uint32_t len);
uint32_t rwdrd_build_ucsi_read_req(uint8_t *out, uint32_t cap);
uint32_t rwdrd_build_ucsi_write_req(uint8_t *out, uint32_t cap, const uint8_t *ucsi_buf, uint32_t ucsi_len);
void rwdrd_snapshot_status(struct rwdrd_ctx *ctx, struct rwdrd_status *out);
uint32_t rwdrd_read_usb2_lpm(struct rwdrd_ctx *ctx);
int  rwdrd_format_drd_stats(const struct rwdrd_status *st, uint32_t usb2_lpm,
                            uint32_t xhc_noop, uint32_t xhc_ports, char *dst, size_t cap);

/* Strictly read-only OTG preflight evaluation (zero MMIO/SPMI/PMIC writes) */
struct rxhci_state;
struct rxhci_otg_preflight;
void rwdrd_eval_otg_preflight_ro(struct rwdrd_ctx *ctx, const struct rxhci_state *xhc,
                                 bool dma_contig_ok, bool drd_ready,
                                 struct rxhci_otg_preflight *out);

/* Read-Only USB-PD / PPS Fast-Charge Telemetry & Thermal Policy API (ZERO PMIC writes!) */
bool rwpd_decode_pdo(uint32_t raw_pdo, struct rwpd_pdo_info *out);
bool rwpd_decode_rdo(uint32_t raw_rdo, const struct rwpd_pdo_info *src_pdos, uint8_t src_cnt,
                     struct rwpd_rdo_info *out);
void rwpd_ingest_ucsi_pdos(struct rwdrd_ctx *ctx, const uint32_t *raw_pdos, uint8_t count, bool is_source);
void rwpd_ingest_ucsi_pdos_at(struct rwdrd_ctx *ctx, const uint32_t *raw_pdos, uint8_t count,
                              uint8_t offset, bool is_source);
void rwpd_ingest_ucsi_con_status(struct rwdrd_ctx *ctx, const uint8_t *msg_in, uint32_t len);
int32_t rwpd_select_temp_dc(int32_t usb_temp_dc, int32_t batt_temp_dc);
void rwpd_ingest_battmgr(struct rwdrd_ctx *ctx, int online, int real_type, int adap_type, int usb_type,
                         int vbus_mv, int curr_ma, int vmax_mv, int cmax_ma, int icl_ma,
                         int temp_dc, int cc_orient, int typec_comp);
void rwpd_eval_thermal_policy(struct rwpd_thermal_policy *tp, int32_t batt_deci_c, int32_t batt_health,
                              bool panel_dark, bool online, int32_t max_ma, int32_t icl_ma, int32_t live_ma);
uint32_t rwpd_build_ucsi_get_pdos_cmd(uint8_t *cmd8, uint8_t connector, bool partner,
                                      uint8_t offset, uint8_t num_pdos, bool source);
int  rwpd_format_stats(const struct rwpd_telem *t, char *dst, size_t cap);
int  rwpd_format_caps(const struct rwpd_telem *t, char *dst, size_t cap);
int  rwpd_format_sink_caps(const struct rwpd_telem *t, char *dst, size_t cap);
int  rwpd_format_thermal_policy(const struct rwpd_thermal_policy *tp, char *dst, size_t cap);

#ifdef KERNEL
#include <sys/ioccom.h>
#define RWDRD_IOC_GET_STATUS         _IOR('D', 1, struct rwdrd_status)
#define RWDRD_IOC_SET_ROLE           _IOW('D', 2, uint32_t)
#define RWDRD_IOC_UCSI_POLL          _IO('D', 3)
#define RWDRD_IOC_GET_PD_TELEM       _IOR('D', 4, struct rwpd_telem)
#define RWDRD_IOC_GET_THERMAL_POLICY _IOR('D', 5, struct rwpd_thermal_policy)

void redwood_usb_drd_init(void);
void redwood_usb_drd_quiesce(void);
void redwood_usb_drd_on_battmgr(int usb_scope, int cc_orient, int usb_online);
void redwood_usb_drd_on_battmgr_pd(int online, int real_type, int adap_type, int usb_type,
                                   int vbus_mv, int curr_ma, int vmax_mv, int cmax_ma, int icl_ma,
                                   int temp_dc, int cc_orient, int typec_comp);
#endif

#endif /* _REDWOOD_USB_DRD_H_ */
