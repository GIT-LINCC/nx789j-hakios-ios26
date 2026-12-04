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
	int32_t          last_err;
	struct rwdrd_ucsi_state    ucsi;
	struct rwdrd_altmode_state altmode;
};

/* Core DRD & PMIC GLink API (dual-build kernel + host unit test) */
void rwdrd_ctx_init(struct rwdrd_ctx *ctx, const struct rwdrd_ops *ops);
bool rwdrd_spmi_reg_allowed(uint16_t ppid, uint8_t reg);
int  rwdrd_set_eusb2_repeater_mode(struct rwdrd_ctx *ctx, bool host_mode);
int  rwdrd_apply_qmp_orientation(struct rwdrd_ctx *ctx, enum rwdrd_orient orient);
enum rwdrd_orient rwdrd_detect_orientation(struct rwdrd_ctx *ctx);
int  rwdrd_switch_role(struct rwdrd_ctx *ctx, enum rwdrd_role target);
void rwdrd_pmic_glink_rx(struct rwdrd_ctx *ctx, const uint8_t *data, uint32_t len);
uint32_t rwdrd_build_ucsi_read_req(uint8_t *out, uint32_t cap);
uint32_t rwdrd_build_ucsi_write_req(uint8_t *out, uint32_t cap, const uint8_t *ucsi_buf, uint32_t ucsi_len);
void rwdrd_snapshot_status(struct rwdrd_ctx *ctx, struct rwdrd_status *out);

#ifdef KERNEL
#include <sys/ioccom.h>
#define RWDRD_IOC_GET_STATUS        _IOR('D', 1, struct rwdrd_status)
#define RWDRD_IOC_SET_ROLE          _IOW('D', 2, uint32_t)
#define RWDRD_IOC_UCSI_POLL         _IO('D', 3)

void redwood_usb_drd_init(void);
void redwood_usb_drd_quiesce(void);
void redwood_usb_drd_on_battmgr(int usb_scope, int cc_orient, int usb_online);
#endif

#endif /* _REDWOOD_USB_DRD_H_ */
