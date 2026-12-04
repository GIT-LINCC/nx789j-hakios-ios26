/* SPDX-License-Identifier: MIT */
/*
 * redwood_usb_drd.c -- SM8750 (NX789J) USB-C DRD Role Switch, PMIC GLink UCSI/AltMode,
 * eUSB2 Repeater (PMIH010X PPID 0x7FD), and QMP v8 Orientation Controller.
 *
 * Safety invariants:
 *   1. Default boot role is RWDRD_ROLE_DEVICE -- ZERO touches to DWC3/PHY/SPMI at boot so
 *      COM6/COM7 (hotd) has 100% zero regression.
 *   2. Any failed DEVICE -> HOST transition atomically rolls back GCTL, eUSB2 repeater,
 *      QSCRATCH VBUS, and resumes qcom_usb_debug so COM6/COM7 is never lost.
 *   3. SPMI repeater writes strictly enforce PPID == 0x7FD, owner == 0 (APSS), register
 *      whitelist {0x46, 0x51, 0x53, 0x54, 0x57, 0xE8, 0xED}, readback verification, and
 *      explicitly forbid PPID 0x1EE (PM8550 Flash LED).
 *   4. Zero ml_io_unmap() calls, pure integer arithmetic (FP_ARITH=0).
 */
#include "redwood_usb_drd.h"
#include "redwood_xhci.h"

#ifdef KERNEL
#include <kern/clock.h>
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <machine/machine_routines.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <pexpert/qcom_usb_debug.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/proc.h>
#include <sys/redwood_input.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern bool hakios_soc_is_sm8750(void);
extern void loader_log_putc(char c);

typedef void (*redwood_adsp_pmic_rx_t)(const uint8_t *data, uint32_t length);
extern bool redwood_adsp_pmic_glink_is_open(void);
extern int  redwood_adsp_pmic_glink_send(const void *data, uint32_t length);
extern void redwood_adsp_pmic_glink_set_usbc_rx(redwood_adsp_pmic_rx_t cb);
#else
#include <errno.h>
#include <string.h>
#endif

#ifndef EINVAL
#define EINVAL 22
#endif
#ifndef EIO
#define EIO 5
#endif
#ifndef EPERM
#define EPERM 1
#endif
#ifndef ENODEV
#define ENODEV 19
#endif
#ifndef EBUSY
#define EBUSY 16
#endif
#ifndef ENOTSUP
#define ENOTSUP 45
#endif

static uint16_t
rd_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t
rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void
wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

void
rwdrd_ctx_init(struct rwdrd_ctx *ctx, const struct rwdrd_ops *ops)
{
	if (ctx == NULL) {
		return;
	}
	memset(ctx, 0, sizeof(*ctx));
	if (ops != NULL) {
		ctx->ops = *ops;
	}
	ctx->current_role = RWDRD_ROLE_DEVICE;
	ctx->policy_mode = RWDRD_ROLE_DEVICE;
	ctx->battmgr_scope = -1;
	ctx->battmgr_cc_orient = -1;
}

/* Strict SPMI peripheral & register whitelist (mirrors redwood_rm_fan / redwood_bt discipline) */
bool
rwdrd_spmi_reg_allowed(uint16_t ppid, uint8_t reg)
{
	if (ppid == RWDRD_PPID_FLASH_FORBIDDEN || ppid != RWDRD_PPID_EUSB2_REPEATER) {
		return false;
	}
	switch (reg) {
	case RWDRD_EUSB2_EN_CTL1:
	case 0x51u:
	case 0x53u:
	case 0x54u:
	case 0x57u:
	case RWDRD_EUSB2_FORCE_EN_5:
	case RWDRD_EUSB2_FORCE_VAL_5:
		return true;
	default:
		return false;
	}
}

int
rwdrd_set_eusb2_repeater_mode(struct rwdrd_ctx *ctx, bool host_mode)
{
	if (ctx == NULL) {
		return -EINVAL;
	}
	if (ctx->ops.spmi_rptr_wr == NULL || ctx->ops.spmi_rptr_rd == NULL) {
		ctx->eusb2_rptr_mode = 2u; /* skipped / RO */
		return 0;
	}
	uint8_t val = host_mode ? RWDRD_EUSB2_CLK_19P2M_EN : 0u;
	if (!rwdrd_spmi_reg_allowed(RWDRD_PPID_EUSB2_REPEATER, RWDRD_EUSB2_FORCE_EN_5) ||
	    !rwdrd_spmi_reg_allowed(RWDRD_PPID_EUSB2_REPEATER, RWDRD_EUSB2_FORCE_VAL_5)) {
		return -EPERM;
	}
	int rc = ctx->ops.spmi_rptr_wr(ctx->ops.cookie, RWDRD_PPID_EUSB2_REPEATER, RWDRD_EUSB2_FORCE_EN_5, val);
	if (rc == -EPERM || rc == -ENODEV) {
		/* ADSP owns PPID 0x7FD on this firmware build -- degrade gracefully */
		ctx->eusb2_rptr_mode = 2u;
		return 0;
	}
	if (rc != 0) {
		return rc;
	}
	rc = ctx->ops.spmi_rptr_wr(ctx->ops.cookie, RWDRD_PPID_EUSB2_REPEATER, RWDRD_EUSB2_FORCE_VAL_5, val);
	if (rc != 0) {
		return rc;
	}
	uint8_t rb1 = 0u, rb2 = 0u;
	if (ctx->ops.spmi_rptr_rd(ctx->ops.cookie, RWDRD_PPID_EUSB2_REPEATER, RWDRD_EUSB2_FORCE_EN_5, &rb1) != 0 ||
	    ctx->ops.spmi_rptr_rd(ctx->ops.cookie, RWDRD_PPID_EUSB2_REPEATER, RWDRD_EUSB2_FORCE_VAL_5, &rb2) != 0 ||
	    rb1 != val || rb2 != val) {
		return -EIO;
	}
	ctx->eusb2_rptr_mode = host_mode ? 1u : 0u;
	return 0;
}

enum rwdrd_orient
rwdrd_detect_orientation(struct rwdrd_ctx *ctx)
{
	if (ctx == NULL) {
		return RWDRD_ORIENT_OPEN;
	}
	/* 1. Prefer live PMIC GLink AltMode orientation if available */
	if (ctx->altmode.orientation == 1u) {
		return RWDRD_ORIENT_CC1;
	}
	if (ctx->altmode.orientation == 2u) {
		return RWDRD_ORIENT_CC2;
	}
	/* 2. Fallback to ADSP battmgr BATT_TYPEC_CC_ORIENT (prop 31) */
	if (ctx->battmgr_cc_orient == 1) {
		return RWDRD_ORIENT_CC1;
	}
	if (ctx->battmgr_cc_orient == 2) {
		return RWDRD_ORIENT_CC2;
	}
	/* 3. Physical TLMM GPIO61 (0=normal/CC1, 1=reversed/CC2) */
	if (ctx->ops.gpio61_rd != NULL) {
		uint32_t g = ctx->ops.gpio61_rd(ctx->ops.cookie) & 1u;
		return g != 0u ? RWDRD_ORIENT_CC2 : RWDRD_ORIENT_CC1;
	}
	return RWDRD_ORIENT_CC1;
}

int
rwdrd_apply_qmp_orientation(struct rwdrd_ctx *ctx, enum rwdrd_orient orient)
{
	if (ctx == NULL || ctx->ops.qmp_rd32 == NULL || ctx->ops.qmp_wr32 == NULL) {
		return 0;
	}
	uint32_t reverse = (orient == RWDRD_ORIENT_CC2) ? 1u : 0u;
	uint32_t v = ctx->ops.qmp_rd32(ctx->ops.cookie, RWDRD_QMP_TYPEC_CTRL);
	v = (v & ~RWDRD_QMP_SW_PORTSELECT) | reverse;
	ctx->ops.qmp_wr32(ctx->ops.cookie, RWDRD_QMP_TYPEC_CTRL, v);
	v = ctx->ops.qmp_rd32(ctx->ops.cookie, RWDRD_QMP_TYPEC_CTRL);
	ctx->ops.qmp_wr32(ctx->ops.cookie, RWDRD_QMP_TYPEC_CTRL, v | RWDRD_QMP_SW_MUX_EN);
	return 0;
}

/* ========================================================================== */
/* PMIC GLink UCSI (owner 32779) & AltMode/PAN (owner 32780) Protocol Codecs  */
/* ========================================================================== */

uint32_t
rwdrd_build_ucsi_read_req(uint8_t *out, uint32_t cap)
{
	if (out == NULL || cap < 12u) {
		return 0u;
	}
	wr_le32(out + 0, RWDRD_GLINK_OWNER_USBC);
	wr_le32(out + 4, RWDRD_GLINK_TYPE_REQ_RESP);
	wr_le32(out + 8, RWDRD_UCSI_READ_BUF_REQ);
	return 12u;
}

uint32_t
rwdrd_build_ucsi_write_req(uint8_t *out, uint32_t cap, const uint8_t *ucsi_buf, uint32_t ucsi_len)
{
	if (out == NULL || ucsi_buf == NULL || ucsi_len == 0u || ucsi_len > RWDRD_UCSI_BUF_V1_SIZE) {
		return 0u;
	}
	uint32_t total = 12u + RWDRD_UCSI_BUF_V1_SIZE + 4u; /* hdr(12) + buf(48) + reserved(4) = 64 B */
	if (cap < total) {
		return 0u;
	}
	memset(out, 0, total);
	wr_le32(out + 0, RWDRD_GLINK_OWNER_USBC);
	wr_le32(out + 4, RWDRD_GLINK_TYPE_REQ_RESP);
	wr_le32(out + 8, RWDRD_UCSI_WRITE_BUF_REQ);
	memcpy(out + 12, ucsi_buf, ucsi_len);
	return total;
}

void
rwdrd_pmic_glink_rx(struct rwdrd_ctx *ctx, const uint8_t *data, uint32_t len)
{
	if (ctx == NULL || data == NULL || len < 12u) {
		return;
	}
	uint32_t owner  = rd_le32(data + 0);
	uint32_t type   = rd_le32(data + 4);
	uint32_t opcode = rd_le32(data + 8);
	(void)type;

	if (owner == RWDRD_GLINK_OWNER_USBC) {
		if (opcode == RWDRD_UCSI_NOTIFY_IND) {
			ctx->ucsi.notify_count++;
		} else if (opcode == RWDRD_UCSI_READ_BUF_REQ && len >= 12u + RWDRD_UCSI_BUF_V1_SIZE + 4u) {
			/* struct ucsi_read_buf_resp_msg (v1 48 B or v2 528 B) */
			uint32_t buf_sz = (len >= 12u + RWDRD_UCSI_BUF_V2_SIZE + 4u) ?
			                  RWDRD_UCSI_BUF_V2_SIZE : RWDRD_UCSI_BUF_V1_SIZE;
			const uint8_t *ubuf = data + 12u;
			ctx->ucsi.last_ret_code = rd_le32(data + 12u + buf_sz);
			ctx->ucsi.read_count++;
			if (ctx->ucsi.last_ret_code == 0u) {
				ctx->ucsi.version = rd_le16(ubuf + 0);
				ctx->ucsi.cci = rd_le32(ubuf + 4);
				/* Parse GET_CONNECTOR_STATUS in MESSAGE_IN (offset 16) when CCI length >= 9 */
				uint32_t cci_len = (ctx->ucsi.cci >> 8) & 0xffu;
				if (cci_len >= 9u && (16u + 9u) <= buf_sz) {
					uint16_t status_flags = rd_le16(ubuf + 16u + 2u);
					/* UCSI Connector Status: bit 2 = Connect Status, bit 3 = Power Dir (1=Src),
					 * bits [13:11] = Partner Type (1=DFP, 2=UFP) */
					ctx->ucsi.connected = (uint8_t)((status_flags >> 2) & 1u);
					ctx->ucsi.power_dir = (uint8_t)((status_flags >> 3) & 1u);
					ctx->ucsi.partner_type = (uint8_t)((status_flags >> 11) & 7u);
				}
			}
		}
		return;
	}

	if (owner == RWDRD_GLINK_OWNER_USBC_PAN) {
		if (opcode == RWDRD_ALTMODE_NOTIFY_IND && len >= 24u) {
			/* Linux pmic_glink_altmode.c: struct usbc_notify
			 * hdr(12) + payload(8..12): byte 0 port, byte 1 orient, byte 2 mux, ... */
			const uint8_t *p = data + 12u;
			ctx->altmode.port_idx = p[0];
			ctx->altmode.orientation = p[1];
			ctx->altmode.mux_ctrl = p[2];
			ctx->altmode.dp_pin_assign = p[3];
			ctx->altmode.svid = rd_le16(p + 4);
			ctx->altmode.hpd_state = (p[6] & 1u) != 0u ? 1u : 0u;
			ctx->altmode.hpd_irq = (p[6] & 2u) != 0u ? 1u : 0u;
			ctx->altmode.notify_count++;
		} else if (opcode == RWDRD_ALTMODE_SC8180X_IND && len >= 16u) {
			uint32_t word = rd_le32(data + 12u);
			ctx->altmode.orientation = (uint8_t)(word & 0xffu);
			ctx->altmode.mux_ctrl = (uint8_t)((word >> 8) & 0xffu);
			ctx->altmode.notify_count++;
		}
	}
}

/* ========================================================================== */
/* Safe DRD Role Transition Engine (Zero-Regression Rollback to DEVICE)       */
/* ========================================================================== */

static void
dwc3_set_prtcap(struct rwdrd_ctx *ctx, uint32_t prtcap_bits)
{
	uint32_t gctl = ctx->ops.dwc3_rd32(ctx->ops.cookie, RWDRD_DWC3_GCTL);
	gctl = (gctl & ~RWDRD_GCTL_PRTCAP_MASK) | (prtcap_bits & RWDRD_GCTL_PRTCAP_MASK);
	ctx->ops.dwc3_wr32(ctx->ops.cookie, RWDRD_DWC3_GCTL, gctl);
}

static void
rollback_to_device(struct rwdrd_ctx *ctx)
{
	ctx->rollbacks++;
	if (ctx->host_active && ctx->ops.stop_host != NULL) {
		(void)ctx->ops.stop_host(ctx->ops.cookie);
		ctx->host_active = false;
	}
	if (ctx->ops.dwc3_rd32 != NULL && ctx->ops.dwc3_wr32 != NULL) {
		dwc3_set_prtcap(ctx, RWDRD_GCTL_PRTCAP_DEVICE);
	}
	(void)rwdrd_set_eusb2_repeater_mode(ctx, false);
	if (ctx->qscratch_vbus_saved && ctx->ops.qscratch_rd32 != NULL && ctx->ops.qscratch_wr32 != NULL) {
		uint32_t cur = ctx->ops.qscratch_rd32(ctx->ops.cookie, RWDRD_QSCRATCH_HS_PHY_CTRL);
		uint32_t restored = (cur & ~RWDRD_QSCRATCH_VBUS_VALID) |
		                    (ctx->saved_qscratch_vbus & RWDRD_QSCRATCH_VBUS_VALID);
		ctx->ops.qscratch_wr32(ctx->ops.cookie, RWDRD_QSCRATCH_HS_PHY_CTRL, restored);
		ctx->qscratch_vbus_saved = false;
	}
	if (ctx->device_suspended && ctx->ops.resume_device != NULL) {
		if (ctx->ops.resume_device(ctx->ops.cookie) != 0) {
			ctx->device_suspended = false;
		}
	}
	ctx->current_role = RWDRD_ROLE_DEVICE;
}

int
rwdrd_switch_role(struct rwdrd_ctx *ctx, enum rwdrd_role target)
{
	if (ctx == NULL || (target != RWDRD_ROLE_DEVICE && target != RWDRD_ROLE_HOST)) {
		return -EINVAL;
	}
	if (ctx->current_role == target) {
		return 0;
	}
	if (ctx->ops.dwc3_rd32 == NULL || ctx->ops.dwc3_wr32 == NULL) {
		ctx->last_err = -ENODEV;
		return -ENODEV;
	}

	if (target == RWDRD_ROLE_HOST) {
		/* Step 1: Pause COM6/COM7 DWC3 device core while keeping SMMU SID 0x40 bypass */
		if (ctx->ops.suspend_device != NULL) {
			if (ctx->ops.suspend_device(ctx->ops.cookie) == 0) {
				ctx->last_err = -EBUSY;
				return -EBUSY;
			}
			ctx->device_suspended = true;
		}

		/* Step 2: Save and clear QSCRATCH software Device VBUS override */
		if (ctx->ops.qscratch_rd32 != NULL && ctx->ops.qscratch_wr32 != NULL) {
			uint32_t hs = ctx->ops.qscratch_rd32(ctx->ops.cookie, RWDRD_QSCRATCH_HS_PHY_CTRL);
			ctx->saved_qscratch_vbus = hs;
			ctx->qscratch_vbus_saved = true;
			ctx->ops.qscratch_wr32(ctx->ops.cookie, RWDRD_QSCRATCH_HS_PHY_CTRL,
			    hs & ~RWDRD_QSCRATCH_VBUS_VALID);
		}

		/* Step 3: Program eUSB2 repeater HOST clock workaround (strict PPID 0x7FD whitelist) */
		int rc = rwdrd_set_eusb2_repeater_mode(ctx, true);
		if (rc != 0) {
			ctx->last_err = rc;
			rollback_to_device(ctx);
			return rc;
		}

		/* Step 4: Apply CC1/CC2 lane orientation to QMP v8 Combo PHY */
		enum rwdrd_orient orient = rwdrd_detect_orientation(ctx);
		(void)rwdrd_apply_qmp_orientation(ctx, orient);

		/* Step 5: Keep PHYs awake and switch DWC3_GCTL.PRTCAPDIR -> HOST (1) */
		uint32_t g2 = ctx->ops.dwc3_rd32(ctx->ops.cookie, RWDRD_DWC3_GUSB2PHYCFG0);
		ctx->ops.dwc3_wr32(ctx->ops.cookie, RWDRD_DWC3_GUSB2PHYCFG0,
		    g2 & ~(RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM));
		uint32_t g3 = ctx->ops.dwc3_rd32(ctx->ops.cookie, RWDRD_DWC3_GUSB3PIPECTL0);
		ctx->ops.dwc3_wr32(ctx->ops.cookie, RWDRD_DWC3_GUSB3PIPECTL0, g3 & ~RWDRD_GUSB3_SUSPHY);
		dwc3_set_prtcap(ctx, RWDRD_GCTL_PRTCAP_HOST);
		if (ctx->ops.delay_us != NULL) {
			ctx->ops.delay_us(ctx->ops.cookie, 1000u);
		}

		/* Step 6: Bring up xHCI + No-Op self-test */
		if (ctx->ops.start_host != NULL) {
			rc = ctx->ops.start_host(ctx->ops.cookie);
			if (rc != 0) {
				ctx->last_err = rc;
				rollback_to_device(ctx);
				return rc;
			}
			ctx->host_active = true;
		}

		ctx->current_role = RWDRD_ROLE_HOST;
		ctx->switches_to_host++;
		ctx->last_err = 0;
		return 0;
	}

	/* target == RWDRD_ROLE_DEVICE */
	if (ctx->host_active && ctx->ops.stop_host != NULL) {
		int rc = ctx->ops.stop_host(ctx->ops.cookie);
		if (rc != 0) {
			/* Never resume device or drop DMA while xHC halt is unconfirmed! */
			ctx->last_err = rc;
			return rc;
		}
		ctx->host_active = false;
	}
	dwc3_set_prtcap(ctx, RWDRD_GCTL_PRTCAP_DEVICE);
	(void)rwdrd_set_eusb2_repeater_mode(ctx, false);
	if (ctx->qscratch_vbus_saved && ctx->ops.qscratch_rd32 != NULL && ctx->ops.qscratch_wr32 != NULL) {
		uint32_t cur = ctx->ops.qscratch_rd32(ctx->ops.cookie, RWDRD_QSCRATCH_HS_PHY_CTRL);
		uint32_t restored = (cur & ~RWDRD_QSCRATCH_VBUS_VALID) |
		                    (ctx->saved_qscratch_vbus & RWDRD_QSCRATCH_VBUS_VALID);
		ctx->ops.qscratch_wr32(ctx->ops.cookie, RWDRD_QSCRATCH_HS_PHY_CTRL, restored);
		ctx->qscratch_vbus_saved = false;
	}
	if (ctx->device_suspended && ctx->ops.resume_device != NULL) {
		if (ctx->ops.resume_device(ctx->ops.cookie) == 0) {
			ctx->last_err = -EIO;
			return -EIO;
		}
		ctx->device_suspended = false;
	}
	ctx->current_role = RWDRD_ROLE_DEVICE;
	ctx->switches_to_dev++;
	ctx->last_err = 0;
	return 0;
}

void
rwdrd_snapshot_status(struct rwdrd_ctx *ctx, struct rwdrd_status *out)
{
	if (ctx == NULL || out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	out->current_role = (uint32_t)ctx->current_role;
	out->policy_mode = (uint32_t)ctx->policy_mode;
	out->cc_orient = (uint32_t)rwdrd_detect_orientation(ctx);
	out->gpio61_raw = (ctx->ops.gpio61_rd != NULL) ? (ctx->ops.gpio61_rd(ctx->ops.cookie) & 1u) : 0u;
	out->battmgr_scope = (ctx->battmgr_scope >= 0) ? (uint32_t)ctx->battmgr_scope : 0u;
	out->device_suspended = ctx->device_suspended ? 1u : 0u;
	out->host_active = ctx->host_active ? 1u : 0u;
	out->eusb2_rptr_mode = ctx->eusb2_rptr_mode;
	out->switches_to_host = ctx->switches_to_host;
	out->switches_to_dev = ctx->switches_to_dev;
	out->rollbacks = ctx->rollbacks;
	out->ucsi_notifies = ctx->ucsi.notify_count;
	out->altmode_notifies = ctx->altmode.notify_count;
	out->altmode_svid = ctx->altmode.svid;
	out->altmode_dp_pin = ctx->altmode.dp_pin_assign;
	out->altmode_hpd = ctx->altmode.hpd_state;
	out->last_err = ctx->last_err;
}

/* ========================================================================== */
/* XNU Kernel Glue (MMIO / SPMI PPID 0x7FD / devfs / sysctl / quiesce)        */
/* ========================================================================== */

#ifdef KERNEL
static LCK_GRP_DECLARE(rwdrd_lck_grp, "redwood-usb-drd");
static LCK_MTX_DECLARE(rwdrd_lock, &rwdrd_lck_grp);
static struct rwdrd_ctx rwdrd_kern;
static bool rwdrd_ready;
static vm_offset_t drd_dwc3_va, drd_qscratch_va, drd_qmp_va, drd_gpio61_va;
static vm_offset_t drd_spmi_core_va, drd_spmi_cnfg_va, drd_spmi_obs_va, drd_spmi_chnl_va;
static bool drd_spmi_probed, drd_spmi_found;
static uint16_t drd_spmi_apid;
static uint32_t drd_spmi_owner;

static inline uint32_t
kmmio_rd(vm_offset_t a)
{
	uint32_t v = *(volatile uint32_t *)a;
	__asm__ volatile ("dsb sy" ::: "memory");
	return v;
}

static inline void
kmmio_wr(vm_offset_t a, uint32_t v)
{
	__asm__ volatile ("dsb sy" ::: "memory");
	*(volatile uint32_t *)a = v;
	__asm__ volatile ("dsb sy" ::: "memory");
}

static uint32_t
k_dwc3_rd32(void *c, uint32_t off)
{
	(void)c;
	return (drd_dwc3_va != 0 && off < RWDRD_DWC3_SIZE) ? kmmio_rd(drd_dwc3_va + off) : 0xffffffffu;
}

static void
k_dwc3_wr32(void *c, uint32_t off, uint32_t val)
{
	(void)c;
	if (drd_dwc3_va != 0 && off < RWDRD_DWC3_SIZE) {
		kmmio_wr(drd_dwc3_va + off, val);
	}
}

static uint32_t
k_qscratch_rd32(void *c, uint32_t off)
{
	(void)c;
	return (drd_qscratch_va != 0 && off < RWDRD_QSCRATCH_SIZE) ? kmmio_rd(drd_qscratch_va + off) : 0u;
}

static void
k_qscratch_wr32(void *c, uint32_t off, uint32_t val)
{
	(void)c;
	if (drd_qscratch_va != 0 && off < RWDRD_QSCRATCH_SIZE) {
		kmmio_wr(drd_qscratch_va + off, val);
	}
}

static uint32_t
k_qmp_rd32(void *c, uint32_t off)
{
	(void)c;
	return (drd_qmp_va != 0 && off < RWDRD_QMP_SIZE) ? kmmio_rd(drd_qmp_va + off) : 0u;
}

static void
k_qmp_wr32(void *c, uint32_t off, uint32_t val)
{
	(void)c;
	if (drd_qmp_va != 0 && off < RWDRD_QMP_SIZE) {
		kmmio_wr(drd_qmp_va + off, val);
	}
}

static uint32_t
k_gpio61_rd(void *c)
{
	(void)c;
	return (drd_gpio61_va != 0) ? (kmmio_rd(drd_gpio61_va + 4u) & 1u) : 0u;
}

static void
k_spmi_probe_eusb2(void)
{
	if (drd_spmi_probed) {
		return;
	}
	drd_spmi_probed = true;
	drd_spmi_core_va = ml_io_map(RWDRD_SPMI_CORE_PHYS, RWDRD_SPMI_CORE_SIZE);
	drd_spmi_cnfg_va = ml_io_map(RWDRD_SPMI_CNFG_PHYS, RWDRD_SPMI_CNFG_SIZE);
	drd_spmi_obs_va = ml_io_map(RWDRD_SPMI_OBS_PHYS, RWDRD_SPMI_OBS_SIZE);
	if (drd_spmi_core_va == 0 || drd_spmi_cnfg_va == 0 || drd_spmi_obs_va == 0) {
		return;
	}
	if ((kmmio_rd(drd_spmi_core_va) & 0xf0000000u) < 0x70000000u) {
		return;
	}
	for (uint32_t n = 0u; n < 1024u; n++) {
		uint32_t map = kmmio_rd(drd_spmi_core_va + 0x2000UL + 4UL * n);
		uint16_t ppid = (uint16_t)((map >> 8) & 0xfffu);
		if (ppid == RWDRD_PPID_FLASH_FORBIDDEN) {
			continue; /* HARD-SKIP PM8550 Flash LED */
		}
		if (map != 0u && ppid == RWDRD_PPID_EUSB2_REPEATER) {
			drd_spmi_apid = (uint16_t)n;
			drd_spmi_owner = kmmio_rd(drd_spmi_cnfg_va + 4UL * n) & 0x7u;
			drd_spmi_found = true;
			if (drd_spmi_owner == 0u) {
				drd_spmi_chnl_va = ml_io_map(
				    RWDRD_SPMI_CHNLS_PHYS + (vm_offset_t)n * RWDRD_SPMI_CHNLS_STRIDE,
				    RWDRD_SPMI_CHNLS_STRIDE);
			}
			break;
		}
	}
}

static int
k_spmi_rptr_rd(void *c, uint16_t ppid, uint8_t reg, uint8_t *val_out)
{
	(void)c;
	if (!rwdrd_spmi_reg_allowed(ppid, reg) || val_out == NULL) {
		return -EPERM;
	}
	k_spmi_probe_eusb2();
	if (!drd_spmi_found) {
		return -ENODEV;
	}
	vm_offset_t ch = drd_spmi_obs_va + 0x20UL * drd_spmi_apid;
	int rc = -EIO;
	redwood_spmi_lock();
	uint32_t map = kmmio_rd(drd_spmi_core_va + 0x2000UL + 4UL * drd_spmi_apid);
	if (((map >> 8) & 0xfffu) == RWDRD_PPID_EUSB2_REPEATER) {
		kmmio_wr(ch + 0x00u, (1u << 27) | ((uint32_t)reg << 4));
		for (uint32_t i = 0u; i < 400u; i++) {
			uint32_t st = kmmio_rd(ch + 0x08u);
			if ((st & 0x1u) != 0u) {
				if ((st & 0x0fu) == 0x01u) {
					*val_out = (uint8_t)(kmmio_rd(ch + 0x18u) & 0xffu);
					rc = 0;
				}
				break;
			}
			delay_for_interval(5, NSEC_PER_USEC);
		}
	}
	redwood_spmi_unlock();
	return rc;
}

static int
k_spmi_rptr_wr(void *c, uint16_t ppid, uint8_t reg, uint8_t val)
{
	(void)c;
	if (!rwdrd_spmi_reg_allowed(ppid, reg)) {
		return -EPERM;
	}
	k_spmi_probe_eusb2();
	if (!drd_spmi_found) {
		return -ENODEV;
	}
	if (drd_spmi_owner != 0u || drd_spmi_chnl_va == 0) {
		return -EPERM;
	}
	int rc = -EIO;
	redwood_spmi_lock();
	uint32_t map = kmmio_rd(drd_spmi_core_va + 0x2000UL + 4UL * drd_spmi_apid);
	uint32_t owner = kmmio_rd(drd_spmi_cnfg_va + 4UL * drd_spmi_apid) & 0x7u;
	if (((map >> 8) & 0xfffu) == RWDRD_PPID_EUSB2_REPEATER && owner == 0u) {
		kmmio_wr(drd_spmi_chnl_va + 0x10u, (uint32_t)val);
		kmmio_wr(drd_spmi_chnl_va + 0x00u, (0u << 27) | ((uint32_t)reg << 4));
		for (uint32_t i = 0u; i < 400u; i++) {
			uint32_t st = kmmio_rd(drd_spmi_chnl_va + 0x08u);
			if ((st & 0x1u) != 0u) {
				if ((st & 0x0fu) == 0x01u) {
					rc = 0;
				}
				break;
			}
			delay_for_interval(5, NSEC_PER_USEC);
		}
	} else {
		rc = -EPERM;
	}
	redwood_spmi_unlock();
	return rc;
}

static int
k_glink_send(void *c, const void *buf, uint32_t len)
{
	(void)c;
	return redwood_adsp_pmic_glink_send(buf, len);
}

static int
k_suspend_device(void *c)
{
	(void)c;
	return qcom_usb_debug_suspend_for_host();
}

static int
k_resume_device(void *c)
{
	(void)c;
	return qcom_usb_debug_resume_device();
}

static int
k_start_host(void *c)
{
	(void)c;
	return redwood_xhci_kernel_start((void *)(uintptr_t)drd_dwc3_va);
}

static int
k_stop_host(void *c)
{
	(void)c;
	return redwood_xhci_kernel_stop();
}

static void
k_delay_us(void *c, uint32_t us)
{
	(void)c;
	delay_for_interval(us, NSEC_PER_USEC);
}

static void
drd_on_pmic_glink_rx(const uint8_t *data, uint32_t len)
{
	if (!rwdrd_ready) {
		return;
	}
	lck_mtx_lock(&rwdrd_lock);
	rwdrd_pmic_glink_rx(&rwdrd_kern, data, len);
	lck_mtx_unlock(&rwdrd_lock);
}

void
redwood_usb_drd_on_battmgr(int usb_scope, int cc_orient, int usb_online)
{
	if (!rwdrd_ready) {
		return;
	}
	lck_mtx_lock(&rwdrd_lock);
	rwdrd_kern.battmgr_scope = usb_scope;
	rwdrd_kern.battmgr_cc_orient = cc_orient;
	rwdrd_kern.battmgr_online = usb_online;
	lck_mtx_unlock(&rwdrd_lock);
}

static int
sysctl_nx789j_usb_drd_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
                            struct sysctl_req *req)
{
	struct rwdrd_status st;
	char buf[384];

	lck_mtx_lock(&rwdrd_lock);
	rwdrd_snapshot_status(&rwdrd_kern, &st);
	const struct rxhci_state *xhc = redwood_xhci_kernel_state();
	uint32_t xhc_noop = xhc ? xhc->noop_passed : 0u;
	uint32_t xhc_ports = xhc ? xhc->max_ports : 0u;
	lck_mtx_unlock(&rwdrd_lock);

	int len = snprintf(buf, sizeof(buf),
	    "role=%s policy=%u cc=%u gpio61=%u scope=%u dev_susp=%u host=%u rptr=%u "
	    "sw_host=%u sw_dev=%u rollbacks=%u ucsi_ntf=%u alt_ntf=%u svid=%#x dp_pin=%#x hpd=%u "
	    "xhci_noop=%u xhci_ports=%u err=%d",
	    st.current_role == RWDRD_ROLE_HOST ? "host" : "device",
	    st.policy_mode, st.cc_orient, st.gpio61_raw, st.battmgr_scope,
	    st.device_suspended, st.host_active, st.eusb2_rptr_mode,
	    st.switches_to_host, st.switches_to_dev, st.rollbacks,
	    st.ucsi_notifies, st.altmode_notifies, st.altmode_svid,
	    st.altmode_dp_pin, st.altmode_hpd, xhc_noop, xhc_ports, st.last_err);
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_drd_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_usb_drd_stats, "A", "NX789J USB-C DRD / xHCI / UCSI / AltMode telemetry");

static int
sysctl_nx789j_usb_role(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
                       struct sysctl_req *req)
{
	int val = 0;
	lck_mtx_lock(&rwdrd_lock);
	val = (int)rwdrd_kern.current_role;
	lck_mtx_unlock(&rwdrd_lock);

	int err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (!rwdrd_ready || (val != RWDRD_ROLE_DEVICE && val != RWDRD_ROLE_HOST)) {
		return EINVAL;
	}
	lck_mtx_lock(&rwdrd_lock);
	int rc = rwdrd_switch_role(&rwdrd_kern, (enum rwdrd_role)val);
	lck_mtx_unlock(&rwdrd_lock);
	return rc < 0 ? -rc : 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_role, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_usb_role, "I", "NX789J USB-C DRD role (0=device COM6/COM7, 1=host xHCI)");

static int
rwdrd_open(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	return rwdrd_ready ? 0 : ENXIO;
}

static int
rwdrd_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	return 0;
}

static int
rwdrd_ioctl(__unused dev_t dev, u_long cmd, caddr_t data, __unused int fflag, __unused struct proc *p)
{
	if (!rwdrd_ready) {
		return ENXIO;
	}
	switch (cmd) {
	case RWDRD_IOC_GET_STATUS:
		lck_mtx_lock(&rwdrd_lock);
		rwdrd_snapshot_status(&rwdrd_kern, (struct rwdrd_status *)(void *)data);
		lck_mtx_unlock(&rwdrd_lock);
		return 0;
	case RWDRD_IOC_SET_ROLE: {
		uint32_t role = *(uint32_t *)(void *)data;
		if (role != RWDRD_ROLE_DEVICE && role != RWDRD_ROLE_HOST) {
			return EINVAL;
		}
		lck_mtx_lock(&rwdrd_lock);
		int rc = rwdrd_switch_role(&rwdrd_kern, (enum rwdrd_role)role);
		lck_mtx_unlock(&rwdrd_lock);
		return rc < 0 ? -rc : 0;
	}
	case RWDRD_IOC_UCSI_POLL: {
		uint8_t msg[16];
		uint32_t n = rwdrd_build_ucsi_read_req(msg, sizeof(msg));
		if (n == 0u || !redwood_adsp_pmic_glink_is_open()) {
			return ENOTCONN;
		}
		int rc = redwood_adsp_pmic_glink_send(msg, n);
		return rc;
	}
	default:
		return ENOTTY;
	}
}

static const struct cdevsw rwdrd_cdevsw = {
	.d_open     = rwdrd_open,
	.d_close    = rwdrd_close,
	.d_read     = eno_rdwrt,
	.d_write    = eno_rdwrt,
	.d_ioctl    = rwdrd_ioctl,
	.d_stop     = eno_stop,
	.d_reset    = eno_reset,
	.d_select   = eno_select,
	.d_mmap     = eno_mmap,
	.d_strategy = eno_strat,
	.d_type     = 0,
};

void
redwood_usb_drd_init(void)
{
	if (!hakios_soc_is_sm8750()) {
		return;
	}
	drd_dwc3_va = ml_io_map(RWDRD_DWC3_PHYS, RWDRD_DWC3_SIZE);
	drd_qscratch_va = ml_io_map(RWDRD_QSCRATCH_PHYS, RWDRD_QSCRATCH_SIZE);
	drd_qmp_va = ml_io_map(RWDRD_QMP_PHYS, RWDRD_QMP_SIZE);
	drd_gpio61_va = ml_io_map(RWDRD_TLMM_GPIO61_PHYS, RWDRD_TLMM_GPIO61_SIZE);

	struct rwdrd_ops ops = {
		.cookie         = NULL,
		.dwc3_rd32      = k_dwc3_rd32,
		.dwc3_wr32      = k_dwc3_wr32,
		.qscratch_rd32  = k_qscratch_rd32,
		.qscratch_wr32  = k_qscratch_wr32,
		.qmp_rd32       = k_qmp_rd32,
		.qmp_wr32       = k_qmp_wr32,
		.gpio61_rd      = k_gpio61_rd,
		.spmi_rptr_rd   = k_spmi_rptr_rd,
		.spmi_rptr_wr   = k_spmi_rptr_wr,
		.glink_send     = k_glink_send,
		.suspend_device = k_suspend_device,
		.resume_device  = k_resume_device,
		.start_host     = k_start_host,
		.stop_host      = k_stop_host,
		.delay_us       = k_delay_us,
	};
	lck_mtx_lock(&rwdrd_lock);
	rwdrd_ctx_init(&rwdrd_kern, &ops);
	rwdrd_ready = true;
	lck_mtx_unlock(&rwdrd_lock);

	redwood_adsp_pmic_glink_set_usbc_rx(drd_on_pmic_glink_rx);

	int major = cdevsw_add(-1, &rwdrd_cdevsw);
	if (major >= 0) {
		(void)devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0600, "redwood-usb-drd");
	}
	/* Strictly stay in DEVICE mode at boot unless explicit usb_drd_host=1 is passed. */
	printf("redwood-usb-drd: /dev/redwood-usb-drd ready (default DEVICE, COM6/COM7 preserved)\n");
}

void
redwood_usb_drd_quiesce(void)
{
	if (!rwdrd_ready) {
		return;
	}
	redwood_adsp_pmic_glink_set_usbc_rx(NULL);
	if (rwdrd_kern.current_role == RWDRD_ROLE_HOST) {
		redwood_xhci_kernel_quiesce();
		if (drd_dwc3_va != 0) {
			uint32_t gctl = kmmio_rd(drd_dwc3_va + RWDRD_DWC3_GCTL);
			kmmio_wr(drd_dwc3_va + RWDRD_DWC3_GCTL,
			    (gctl & ~RWDRD_GCTL_PRTCAP_MASK) | RWDRD_GCTL_PRTCAP_DEVICE);
		}
		rwdrd_kern.host_active = false;
		rwdrd_kern.current_role = RWDRD_ROLE_DEVICE;
	}
}
#endif /* KERNEL */
