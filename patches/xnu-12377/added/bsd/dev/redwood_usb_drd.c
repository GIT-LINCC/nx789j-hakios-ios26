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
#include <sys/hakios_rpmh.h>
#include <sys/proc.h>
#include <sys/redwood_input.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern bool hakios_soc_is_sm8750(void);
extern void loader_log_putc(char c);
extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
extern void qcom_usb_notify_cable_state(int online) __attribute__((weak));

typedef void (*redwood_adsp_pmic_rx_t)(const uint8_t *data, uint32_t length);
extern bool redwood_adsp_pmic_glink_is_open(void);
extern int  redwood_adsp_pmic_glink_send(const void *data, uint32_t length);
extern void redwood_adsp_pmic_glink_set_usbc_rx(redwood_adsp_pmic_rx_t cb);
#else
#include <errno.h>
#include <stdio.h>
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
	ctx->pd.temp_deci_c = -2730;
	ctx->pd.cc_orient = -1;
	ctx->pd.typec_compliant = -1;
	ctx->pd.pmic_writes = 0u;
	ctx->thermal.level = RWPD_THERM_NORMAL;
	ctx->thermal.batt_deci_c = -2730;
	ctx->thermal.target_fcc_ma = 13000u;
	ctx->thermal.pmic_writes = 0u;
}

bool
rwdrd_gsnpsid_valid(uint32_t gsnpsid)
{
	/* Accept Synopsys DWC3 (0x5533), DWC31 (0x3331), and DWC32 (0x3332) core IDs */
	uint32_t fam = gsnpsid & 0xffff0000u;
	return fam == 0x55330000u || fam == 0x33310000u || fam == 0x33320000u;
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
	if (orient != RWDRD_ORIENT_CC1 && orient != RWDRD_ORIENT_CC2) {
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
			/* Issue strictly read-only UCSI buffer read (0 PMIC writes) on DSP notify */
			if (ctx->ops.glink_send != NULL) {
				uint8_t rreq[16];
				uint32_t rlen = rwdrd_build_ucsi_read_req(rreq, sizeof(rreq));
				if (rlen > 0u && ctx->ops.glink_send(ctx->ops.cookie, rreq, rlen) == 0) {
					ctx->ucsi_auto_reads++;
				}
			}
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
				/* Reject Busy (bit 28) or Error (bit 30) CCI before parsing MESSAGE_IN. */
				if ((ctx->ucsi.cci & ((1u << 28) | (1u << 30))) != 0u) {
					ctx->ucsi_pending_cmd = 0u;
				} else {
					uint32_t cci_len = (ctx->ucsi.cci >> 8) & 0xffu;
					if (ctx->ucsi_pending_cmd == RWPD_UCSI_CMD_GET_PDOS &&
					    cci_len >= 4u && cci_len <= 16u && (cci_len & 3u) == 0u &&
					    (16u + cci_len) <= buf_sz) {
						uint32_t raw_pdos[4];
						uint8_t n_pdos = (uint8_t)(cci_len / 4u);
						for (uint8_t i = 0u; i < n_pdos; i++) {
							raw_pdos[i] = rd_le32(ubuf + 16u + (uint32_t)i * 4u);
						}
						/* Default to source=true unless caller explicitly targeted SinkCap (0x80 flag) */
						bool is_src = (ctx->ucsi_pdo_is_source != 0x80u);
						rwpd_ingest_ucsi_pdos_at(ctx, raw_pdos, n_pdos, ctx->ucsi_pdo_offset, is_src);
						ctx->ucsi_pending_cmd = 0u;
						ctx->ucsi_pdo_offset = 0u;
						ctx->ucsi_pdo_is_source = 0u;
					} else if (cci_len >= 9u && (16u + 9u) <= buf_sz) {
						rwpd_ingest_ucsi_con_status(ctx, ubuf + 16u,
						    cci_len <= (buf_sz - 16u) ? cci_len : (buf_sz - 16u));
					}
				}
			} else {
				ctx->ucsi_pending_cmd = 0u;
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
			if (ctx->altmode.orientation == 0u && ctx->altmode.mux_ctrl == 0u) {
				ctx->altmode.dp_pin_assign = 0u;
				ctx->altmode.svid = 0u;
				ctx->altmode.hpd_state = 0u;
				ctx->altmode.hpd_irq = 0u;
			} else {
				ctx->altmode.dp_pin_assign = p[3];
				ctx->altmode.svid = rd_le16(p + 4);
				ctx->altmode.hpd_state = (p[6] & 1u) != 0u ? 1u : 0u;
				ctx->altmode.hpd_irq = (p[6] & 2u) != 0u ? 1u : 0u;
			}
			ctx->altmode.notify_count++;
			if (ctx->current_role == RWDRD_ROLE_HOST &&
			    (ctx->altmode.orientation == 1u || ctx->altmode.orientation == 2u)) {
				(void)rwdrd_apply_qmp_orientation(ctx, rwdrd_detect_orientation(ctx));
			}
		} else if (opcode == RWDRD_ALTMODE_SC8180X_IND && len >= 16u) {
			uint32_t word = rd_le32(data + 12u);
			ctx->altmode.orientation = (uint8_t)(word & 0xffu);
			ctx->altmode.mux_ctrl = (uint8_t)((word >> 8) & 0xffu);
			if (ctx->altmode.orientation == 0u && ctx->altmode.mux_ctrl == 0u) {
				ctx->altmode.dp_pin_assign = 0u;
				ctx->altmode.svid = 0u;
				ctx->altmode.hpd_state = 0u;
				ctx->altmode.hpd_irq = 0u;
			}
			ctx->altmode.notify_count++;
			if (ctx->current_role == RWDRD_ROLE_HOST &&
			    (ctx->altmode.orientation == 1u || ctx->altmode.orientation == 2u)) {
				(void)rwdrd_apply_qmp_orientation(ctx, rwdrd_detect_orientation(ctx));
			}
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
dwc3_ensure_no_usb2_lpm(struct rwdrd_ctx *ctx)
{
	/* Hard redline: NEVER enable USB2 LPM or SUSPHY (GUSB2PHYCFG0 bits 6 & 8 must stay 0). */
	uint32_t g2 = ctx->ops.dwc3_rd32(ctx->ops.cookie, RWDRD_DWC3_GUSB2PHYCFG0);
	uint32_t bad = RWDRD_GUSB2_SUSPHY | RWDRD_GUSB2_ENBLSLPM;
	if ((g2 & bad) != 0u) {
		ctx->ops.dwc3_wr32(ctx->ops.cookie, RWDRD_DWC3_GUSB2PHYCFG0, g2 & ~bad);
	}
}

static bool
resume_device_with_retry(struct rwdrd_ctx *ctx)
{
	if (!ctx->device_suspended || ctx->ops.resume_device == NULL) {
		return true;
	}
	if (ctx->ops.resume_device(ctx->ops.cookie) != 0) {
		ctx->device_suspended = false;
		return true;
	}
	/* ESD / DWC3 transient busy retry: re-assert zero USB2 LPM + DEVICE PRTCAP and retry once. */
	if (ctx->ops.dwc3_rd32 != NULL && ctx->ops.dwc3_wr32 != NULL) {
		dwc3_ensure_no_usb2_lpm(ctx);
		dwc3_set_prtcap(ctx, RWDRD_GCTL_PRTCAP_DEVICE);
	}
	if (ctx->ops.delay_us != NULL) {
		ctx->ops.delay_us(ctx->ops.cookie, 2000u);
	}
	if (ctx->ops.resume_device(ctx->ops.cookie) != 0) {
		ctx->device_suspended = false;
		return true;
	}
	return false;
}

static void
rollback_to_device(struct rwdrd_ctx *ctx, bool call_stop_host)
{
	ctx->rollbacks++;
	if ((ctx->host_active || call_stop_host) && ctx->ops.stop_host != NULL) {
		(void)ctx->ops.stop_host(ctx->ops.cookie);
		ctx->host_active = false;
	}
	if (ctx->ops.dwc3_rd32 != NULL && ctx->ops.dwc3_wr32 != NULL) {
		dwc3_ensure_no_usb2_lpm(ctx);
		dwc3_set_prtcap(ctx, RWDRD_GCTL_PRTCAP_DEVICE);
		if (ctx->ops.delay_us != NULL) {
			ctx->ops.delay_us(ctx->ops.cookie, 1000u);
		}
	}
	(void)rwdrd_set_eusb2_repeater_mode(ctx, false);
	if (ctx->qscratch_vbus_saved && ctx->ops.qscratch_rd32 != NULL && ctx->ops.qscratch_wr32 != NULL) {
		uint32_t cur = ctx->ops.qscratch_rd32(ctx->ops.cookie, RWDRD_QSCRATCH_HS_PHY_CTRL);
		uint32_t restored = (cur & ~RWDRD_QSCRATCH_VBUS_VALID) |
		                    (ctx->saved_qscratch_vbus & RWDRD_QSCRATCH_VBUS_VALID);
		ctx->ops.qscratch_wr32(ctx->ops.cookie, RWDRD_QSCRATCH_HS_PHY_CTRL, restored);
		ctx->qscratch_vbus_saved = false;
	}
	(void)resume_device_with_retry(ctx);
	ctx->drp_host_streak = 0u;
	ctx->current_role = RWDRD_ROLE_DEVICE;
}

int
rwdrd_switch_role(struct rwdrd_ctx *ctx, enum rwdrd_role target)
{
	if (ctx == NULL || (target != RWDRD_ROLE_DEVICE && target != RWDRD_ROLE_HOST)) {
		return -EINVAL;
	}
	if (ctx->current_role == target &&
	    !(target == RWDRD_ROLE_DEVICE && ctx->device_suspended)) {
		return 0;
	}
	if (ctx->ops.dwc3_rd32 == NULL || ctx->ops.dwc3_wr32 == NULL) {
		ctx->last_err = -ENODEV;
		return -ENODEV;
	}

	if (target == RWDRD_ROLE_HOST) {
		/* Step 0: Qualify live DWC3 GSNPSID BEFORE touching COM6/COM7 device engine */
		uint32_t snpsid = ctx->ops.dwc3_rd32(ctx->ops.cookie, RWDRD_DWC3_GSNPSID);
		if (!rwdrd_gsnpsid_valid(snpsid)) {
			ctx->last_err = -ENODEV;
			return -ENODEV;
		}

		/* Step 1: Pause COM6/COM7 DWC3 device core while keeping SMMU SID 0x40 bypass */
		if (!ctx->device_suspended && ctx->ops.suspend_device != NULL) {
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
			rollback_to_device(ctx, false);
			return rc;
		}

		/* Step 4: Apply CC1/CC2 lane orientation to QMP v8 Combo PHY */
		enum rwdrd_orient orient = rwdrd_detect_orientation(ctx);
		(void)rwdrd_apply_qmp_orientation(ctx, orient);

		/* Step 5: Keep PHYs awake (USB2 LPM strictly disabled) and switch PRTCAPDIR -> HOST (1) */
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
				rollback_to_device(ctx, true);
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
	dwc3_ensure_no_usb2_lpm(ctx);
	dwc3_set_prtcap(ctx, RWDRD_GCTL_PRTCAP_DEVICE);
	if (ctx->ops.delay_us != NULL) {
		ctx->ops.delay_us(ctx->ops.cookie, 1000u);
	}
	(void)rwdrd_set_eusb2_repeater_mode(ctx, false);
	if (ctx->qscratch_vbus_saved && ctx->ops.qscratch_rd32 != NULL && ctx->ops.qscratch_wr32 != NULL) {
		uint32_t cur = ctx->ops.qscratch_rd32(ctx->ops.cookie, RWDRD_QSCRATCH_HS_PHY_CTRL);
		uint32_t restored = (cur & ~RWDRD_QSCRATCH_VBUS_VALID) |
		                    (ctx->saved_qscratch_vbus & RWDRD_QSCRATCH_VBUS_VALID);
		ctx->ops.qscratch_wr32(ctx->ops.cookie, RWDRD_QSCRATCH_HS_PHY_CTRL, restored);
		ctx->qscratch_vbus_saved = false;
	}
	ctx->current_role = RWDRD_ROLE_DEVICE;
	if (!resume_device_with_retry(ctx)) {
		/* Keep device_suspended=true so subsequent ROLE_DEVICE recovery retries COM6/COM7. */
		ctx->last_err = -EIO;
		return -EIO;
	}
	ctx->switches_to_dev++;
	ctx->last_err = 0;
	return 0;
}

/*
 * Opt-in DRP Auto Role Arbiter (active ONLY when policy_mode == RWDRD_ROLE_AUTO).
 * Safety design:
 *   - Requires 2 consecutive OTG Source observations (and !online sink) to enter HOST;
 *   - Returns IMMEDIATELY to DEVICE on disconnect or Sink/PC attach so COM6/COM7 recovers.
 */
int
rwdrd_eval_auto_role(struct rwdrd_ctx *ctx)
{
	if (ctx == NULL) {
		return -EINVAL;
	}
	if (ctx->policy_mode != RWDRD_ROLE_AUTO) {
		return 0;
	}
	/* UCSI 1.2/2.0 partner arbitration (aligned with upstream QcomDwc3 QcomUcsi):
	 *   partner_type 1 = DFP (Host/PC)             -> immediate DEVICE (COM6/COM7/NCM/MTP)
	 *   partner_type 2 = UFP, 4 = Cable+UFP (dock) -> HOST after 2 consecutive observations
	 *   partner_type 3 = Powered cable only        -> stay DEVICE (avoid spurious host switch)
	 *   ucsi_con_seen (drp_reserved[0]) & !conn    -> immediate DEVICE even if battmgr lags */
	bool ucsi_con_seen = (ctx->drp_reserved[0] != 0u);
	bool ucsi_disconnected = ucsi_con_seen && (ctx->ucsi.connected == 0u);
	bool ucsi_dfp_host = (ctx->ucsi.connected != 0u) &&
	    (ctx->ucsi.power_dir == 0u || ctx->ucsi.partner_type == 1u);
	bool ucsi_ufp_otg = (ctx->ucsi.connected != 0u) && (ctx->ucsi.power_dir == 1u) &&
	    (ctx->ucsi.partner_type == 2u || ctx->ucsi.partner_type == 4u);
	bool sink_attached = (ctx->battmgr_scope == 1) || (ctx->battmgr_online != 0) || ucsi_dfp_host;
	bool source_otg = !sink_attached && !ucsi_disconnected &&
	    (ucsi_ufp_otg || (!ucsi_con_seen && ctx->battmgr_scope == 2));

	if (source_otg) {
		if (ctx->drp_host_streak < 2u) {
			ctx->drp_host_streak++;
		}
		if (ctx->drp_host_streak >= 2u && ctx->current_role != RWDRD_ROLE_HOST) {
			int rc = rwdrd_switch_role(ctx, RWDRD_ROLE_HOST);
			if (rc == 0) {
				ctx->drp_auto_host_switches++;
			} else {
				/* Clear streak after rollback so transient OTG faults do not thrash. */
				ctx->drp_host_streak = 0u;
			}
			return rc;
		}
		return 0;
	}
	/* Disconnected or Sink/PC attached: immediately fail-safe back to DEVICE (COM6/COM7/en1/MTP) */
	ctx->drp_host_streak = 0u;
	if (ctx->current_role == RWDRD_ROLE_HOST || ctx->device_suspended) {
		int rc = rwdrd_switch_role(ctx, RWDRD_ROLE_DEVICE);
		if (rc == 0) {
			ctx->drp_auto_dev_switches++;
		}
		return rc;
	}
	return 0;
}

int
rwdrd_set_policy(struct rwdrd_ctx *ctx, enum rwdrd_role policy)
{
	if (ctx == NULL ||
	    (policy != RWDRD_ROLE_DEVICE && policy != RWDRD_ROLE_HOST && policy != RWDRD_ROLE_AUTO)) {
		return -EINVAL;
	}
	ctx->policy_mode = policy;
	ctx->drp_host_streak = 0u;
	if (policy == RWDRD_ROLE_DEVICE || policy == RWDRD_ROLE_HOST) {
		return rwdrd_switch_role(ctx, policy);
	}
	return rwdrd_eval_auto_role(ctx);
}

bool
rwdrd_should_sync_ucsi_ro(bool ro_synced, int prev_online, int usb_online,
                          int prev_scope, int usb_scope, uint32_t read_count)
{
	/* Initial boot one-shot sync OR any real hotplug / role-scope edge triggers one
	 * read-only UCSI_READ_BUF refresh (0 PMIC writes, 0 periodic timers/wakeups). */
	if (!ro_synced && read_count == 0u) {
		return true;
	}
	return (prev_online != usb_online) || (prev_scope != usb_scope);
}

void
rwdrd_quiesce_ctx(struct rwdrd_ctx *ctx)
{
	if (ctx == NULL) {
		return;
	}
	ctx->policy_mode = RWDRD_ROLE_DEVICE;
	ctx->drp_host_streak = 0u;
	ctx->ucsi_pending_cmd = 0u;
	ctx->drp_reserved[0] = 0u;
	if (ctx->current_role == RWDRD_ROLE_HOST || ctx->host_active || ctx->qscratch_vbus_saved) {
		if (ctx->ops.dwc3_rd32 != NULL && ctx->ops.dwc3_wr32 != NULL) {
			dwc3_ensure_no_usb2_lpm(ctx);
			dwc3_set_prtcap(ctx, RWDRD_GCTL_PRTCAP_DEVICE);
		}
		(void)rwdrd_set_eusb2_repeater_mode(ctx, false);
		if (ctx->qscratch_vbus_saved &&
		    ctx->ops.qscratch_rd32 != NULL && ctx->ops.qscratch_wr32 != NULL) {
			uint32_t cur = ctx->ops.qscratch_rd32(ctx->ops.cookie, RWDRD_QSCRATCH_HS_PHY_CTRL);
			uint32_t restored = (cur & ~RWDRD_QSCRATCH_VBUS_VALID) |
			                    (ctx->saved_qscratch_vbus & RWDRD_QSCRATCH_VBUS_VALID);
			ctx->ops.qscratch_wr32(ctx->ops.cookie, RWDRD_QSCRATCH_HS_PHY_CTRL, restored);
			ctx->qscratch_vbus_saved = false;
		}
		ctx->host_active = false;
		ctx->device_suspended = false;
		ctx->current_role = RWDRD_ROLE_DEVICE;
	}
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

void
rwdrd_eval_otg_preflight_ro(struct rwdrd_ctx *ctx, const struct rxhci_state *xhc,
                            bool dma_contig_ok, bool drd_ready,
                            struct rxhci_otg_preflight *out)
{
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	out->dma_contig = dma_contig_ok ? 1u : 0u;
	out->drd_ready = drd_ready ? 1u : 0u;
	out->msc_readonly = (xhc != NULL && xhc->initialized) ? (xhc->msc_readonly ? 1u : 0u) : 1u;
	out->host_active = (ctx != NULL && ctx->host_active) ? 1u : 0u;
	out->pmic_writes = 0u; /* Hard invariant: read-only preflight NEVER writes PMIC/SPMI! */
	if (ctx != NULL && ctx->ops.dwc3_rd32 != NULL) {
		uint32_t snpsid = ctx->ops.dwc3_rd32(ctx->ops.cookie, RWDRD_DWC3_GSNPSID);
		if (rwdrd_gsnpsid_valid(snpsid)) {
			out->gsnpsid_ok = 1u;
			uint32_t g2 = ctx->ops.dwc3_rd32(ctx->ops.cookie, RWDRD_DWC3_GUSB2PHYCFG0);
			out->usb2_lpm = ((g2 & RWDRD_GUSB2_ENBLSLPM) != 0u) ? 1u : 0u;
		}
	}
	out->ready_for_otg = (out->drd_ready && out->dma_contig && out->gsnpsid_ok &&
	                      out->usb2_lpm == 0u && out->msc_readonly) ? 1u : 0u;
}

uint32_t
rwdrd_read_usb2_lpm(struct rwdrd_ctx *ctx)
{
	if (ctx == NULL || ctx->ops.dwc3_rd32 == NULL) {
		return 0u;
	}
	uint32_t snpsid = ctx->ops.dwc3_rd32(ctx->ops.cookie, RWDRD_DWC3_GSNPSID);
	if (!rwdrd_gsnpsid_valid(snpsid)) {
		return 0u;
	}
	uint32_t g2 = ctx->ops.dwc3_rd32(ctx->ops.cookie, RWDRD_DWC3_GUSB2PHYCFG0);
	return ((g2 & RWDRD_GUSB2_ENBLSLPM) != 0u) ? 1u : 0u;
}

int
rwdrd_format_drd_stats(const struct rwdrd_status *st, uint32_t usb2_lpm,
                       uint32_t xhc_noop, uint32_t xhc_ports, char *dst, size_t cap)
{
	if (st == NULL || dst == NULL || cap < 64u) {
		return -EINVAL;
	}
	return snprintf(dst, cap,
	    "role=%s policy=%u cc=%u gpio61=%u scope=%u dev_susp=%u host=%u rptr=%u "
	    "sw_host=%u sw_dev=%u rollbacks=%u ucsi_ntf=%u alt_ntf=%u svid=%#x dp_pin=%#x hpd=%u "
	    "xhci_noop=%u xhci_ports=%u usb2_lpm=%u err=%d",
	    st->current_role == RWDRD_ROLE_HOST ? "host" : "device",
	    st->policy_mode, st->cc_orient, st->gpio61_raw, st->battmgr_scope,
	    st->device_suspended, st->host_active, st->eusb2_rptr_mode,
	    st->switches_to_host, st->switches_to_dev, st->rollbacks,
	    st->ucsi_notifies, st->altmode_notifies, st->altmode_svid,
	    st->altmode_dp_pin, st->altmode_hpd, xhc_noop, xhc_ports,
	    usb2_lpm ? 1u : 0u, st->last_err);
}

/* ========================================================================== */
/* Read-Only USB-PD 3.0/3.1 PPS Fast-Charge Telemetry Engine (0 PMIC Writes)  */
/* ========================================================================== */

bool
rwpd_decode_pdo(uint32_t raw_pdo, struct rwpd_pdo_info *out)
{
	if (out == NULL || raw_pdo == 0u) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	out->raw = raw_pdo;
	out->type = (uint8_t)((raw_pdo >> 30) & 0x03u);

	switch (out->type) {
	case RWPD_PDO_TYPE_FIXED: {
		/* Bits [19:10] = 50mV units, [9:0] = 10mA units */
		uint32_t mv = ((raw_pdo >> 10) & 0x3ffu) * 50u;
		uint32_t ma = (raw_pdo & 0x3ffu) * 10u;
		out->min_mv = mv;
		out->max_mv = mv;
		out->max_ma = ma;
		out->max_mw = (uint32_t)(((uint64_t)mv * (uint64_t)ma) / 1000ULL);
		out->valid = (mv > 0u) ? 1u : 0u;
		return out->valid != 0u;
	}
	case RWPD_PDO_TYPE_BATTERY: {
		/* Bits [29:20] = max 50mV, [19:10] = min 50mV, [9:0] = 250mW */
		out->max_mv = ((raw_pdo >> 20) & 0x3ffu) * 50u;
		out->min_mv = ((raw_pdo >> 10) & 0x3ffu) * 50u;
		out->max_mw = (raw_pdo & 0x3ffu) * 250u;
		out->max_ma = (out->max_mv > 0u) ? (uint32_t)(((uint64_t)out->max_mw * 1000ULL) / out->max_mv) : 0u;
		out->valid = (out->max_mv >= out->min_mv && out->max_mv > 0u) ? 1u : 0u;
		return out->valid != 0u;
	}
	case RWPD_PDO_TYPE_VARIABLE: {
		/* Bits [29:20] = max 50mV, [19:10] = min 50mV, [9:0] = 10mA */
		out->max_mv = ((raw_pdo >> 20) & 0x3ffu) * 50u;
		out->min_mv = ((raw_pdo >> 10) & 0x3ffu) * 50u;
		out->max_ma = (raw_pdo & 0x3ffu) * 10u;
		out->max_mw = (uint32_t)(((uint64_t)out->max_mv * (uint64_t)out->max_ma) / 1000ULL);
		out->valid = (out->max_mv >= out->min_mv && out->max_mv > 0u) ? 1u : 0u;
		return out->valid != 0u;
	}
	case RWPD_PDO_TYPE_APDO: {
		out->apdo_type = (uint8_t)((raw_pdo >> 28) & 0x03u);
		if (out->apdo_type == RWPD_APDO_TYPE_PPS) {
			/* USB PD 3.0/3.1 SPR PPS APDO: [24:17]=max*100mV, [15:8]=min*100mV, [6:0]=max*50mA */
			out->pps_pwr_limited = (uint8_t)((raw_pdo >> 27) & 1u);
			out->max_mv = ((raw_pdo >> 17) & 0xffu) * 100u;
			out->min_mv = ((raw_pdo >> 8) & 0xffu) * 100u;
			out->max_ma = (raw_pdo & 0x7fu) * 50u;
			out->max_mw = (uint32_t)(((uint64_t)out->max_mv * (uint64_t)out->max_ma) / 1000ULL);
			out->valid = (out->max_mv >= out->min_mv && out->max_mv > 0u) ? 1u : 0u;
			return out->valid != 0u;
		}
		if (out->apdo_type == RWPD_APDO_TYPE_EPR_AVS) {
			/* USB PD 3.1 EPR AVS APDO: [25:17]=max*100mV, [15:8]=min*100mV, [7:0]=PDP Watts */
			out->max_mv = ((raw_pdo >> 17) & 0x1ffu) * 100u;
			out->min_mv = ((raw_pdo >> 8) & 0xffu) * 100u;
			uint32_t pdp_w = raw_pdo & 0xffu;
			out->max_mw = pdp_w * 1000u;
			out->max_ma = (out->max_mv > 0u) ? (uint32_t)(((uint64_t)out->max_mw * 1000ULL) / out->max_mv) : 0u;
			out->valid = (out->max_mv >= out->min_mv && out->max_mv > 0u && pdp_w > 0u) ? 1u : 0u;
			return out->valid != 0u;
		}
		if (out->apdo_type == RWPD_APDO_TYPE_SPR_AVS) {
			/* USB PD 3.1/3.2 SPR AVS APDO: [19:10]=max_ma_15V*10mA, [9:0]=max_ma_20V*10mA */
			uint32_t ma15 = ((raw_pdo >> 10) & 0x3ffu) * 10u;
			uint32_t ma20 = (raw_pdo & 0x3ffu) * 10u;
			out->min_mv = 9000u;
			if (ma20 > 0u) {
				out->max_mv = 20000u;
				out->max_ma = ma20;
			} else if (ma15 > 0u) {
				out->max_mv = 15000u;
				out->max_ma = ma15;
			} else {
				return false;
			}
			out->max_mw = (uint32_t)(((uint64_t)out->max_mv * (uint64_t)out->max_ma) / 1000ULL);
			out->valid = 1u;
			return true;
		}
		return false;
	}
	default:
		return false;
	}
}

static bool
rwpd_decode_rdo_ex(uint32_t raw_rdo, const struct rwpd_pdo_info *src_pdos, uint8_t src_cnt,
                   bool hint_pps, bool hint_epr, struct rwpd_rdo_info *out)
{
	if (out == NULL || raw_rdo == 0u) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	out->raw = raw_rdo;
	uint8_t pos = (uint8_t)((raw_rdo >> 28) & 0x0fu);
	if (pos == 0u || pos > 15u) {
		return false;
	}
	out->obj_pos = pos;

	const struct rwpd_pdo_info *matched = NULL;
	if (src_pdos != NULL && pos <= src_cnt && src_pdos[pos - 1u].valid) {
		matched = &src_pdos[pos - 1u];
	}

	if ((matched != NULL && matched->type == RWPD_PDO_TYPE_APDO &&
	     matched->apdo_type == RWPD_APDO_TYPE_PPS) ||
	    (matched == NULL && hint_pps && !hint_epr)) {
		/* PPS RDO: bits [19:9] = output voltage * 20mV, bits [6:0] = operating current * 50mA */
		out->is_pps = 1u;
		out->req_mv = ((raw_rdo >> 9) & 0x7ffu) * 20u;
		out->req_ma = (raw_rdo & 0x7fu) * 50u;
		out->max_ma = (matched != NULL) ? matched->max_ma : out->req_ma;
	} else if ((matched != NULL && matched->type == RWPD_PDO_TYPE_APDO &&
	            (matched->apdo_type == RWPD_APDO_TYPE_EPR_AVS ||
	             matched->apdo_type == RWPD_APDO_TYPE_SPR_AVS)) ||
	           (matched == NULL && hint_epr)) {
		/* AVS RDO: bits [20:9] = output voltage * 25mV (LSB 2 bits 0 -> 100mV steps), [6:0]=50mA */
		out->is_pps = 1u;
		out->req_mv = ((raw_rdo >> 9) & 0xfffu) * 25u;
		out->req_ma = (raw_rdo & 0x7fu) * 50u;
		out->max_ma = (matched != NULL) ? matched->max_ma : out->req_ma;
	} else {
		/* Fixed/Variable RDO: bits [19:10] = op_curr * 10mA, [9:0] = max_curr * 10mA */
		out->is_pps = 0u;
		out->req_mv = (matched != NULL) ? matched->max_mv : 0u;
		out->req_ma = ((raw_rdo >> 10) & 0x3ffu) * 10u;
		out->max_ma = (raw_rdo & 0x3ffu) * 10u;
	}
	out->req_mw = (uint32_t)(((uint64_t)out->req_mv * (uint64_t)out->req_ma) / 1000ULL);
	out->valid = 1u;
	return true;
}

bool
rwpd_decode_rdo(uint32_t raw_rdo, const struct rwpd_pdo_info *src_pdos, uint8_t src_cnt,
                struct rwpd_rdo_info *out)
{
	return rwpd_decode_rdo_ex(raw_rdo, src_pdos, src_cnt, false, false, out);
}

void
rwpd_ingest_ucsi_pdos_at(struct rwdrd_ctx *ctx, const uint32_t *raw_pdos, uint8_t count,
                         uint8_t offset, bool is_source)
{
	if (ctx == NULL || raw_pdos == NULL || offset >= RWPD_MAX_PDOS) {
		return;
	}
	struct rwpd_pdo_info *tbl = is_source ? ctx->pd.src_pdos : ctx->pd.sink_pdos;
	if (offset == 0u) {
		memset(tbl, 0, sizeof(ctx->pd.src_pdos));
	}
	uint8_t pos = offset;
	for (uint8_t i = 0u; i < count && pos < RWPD_MAX_PDOS; i++) {
		struct rwpd_pdo_info info;
		if (rwpd_decode_pdo(raw_pdos[i], &info)) {
			tbl[pos++] = info;
		}
	}

	uint8_t valid_cnt = 0u;
	uint8_t pps_n = 0u;
	bool has_epr = false;
	for (uint8_t i = 0u; i < RWPD_MAX_PDOS; i++) {
		if (!tbl[i].valid) {
			continue;
		}
		valid_cnt = (uint8_t)(i + 1u);
		if (tbl[i].type == RWPD_PDO_TYPE_APDO) {
			if (tbl[i].apdo_type == RWPD_APDO_TYPE_PPS ||
			    tbl[i].apdo_type == RWPD_APDO_TYPE_SPR_AVS) {
				pps_n++;
			} else if (tbl[i].apdo_type == RWPD_APDO_TYPE_EPR_AVS) {
				pps_n++;
				has_epr = true;
			}
		}
	}

	if (is_source) {
		ctx->pd.src_pdo_count = valid_cnt;
		ctx->pd.pps_pdo_count = pps_n;
		if (has_epr) {
			ctx->pd.epr_active = 1u;
		} else if (ctx->pd.pwr_op_mode != RWPD_UCSI_OPMODE_PD_EPR && ctx->pd.max_mv <= 21000) {
			ctx->pd.epr_active = 0u;
		}
		/* Re-decode cached RDO if we already have one so PPS voltage/current resolves immediately */
		if (ctx->pd.rdo.raw != 0u) {
			bool hint_pps = (ctx->pd.real_type == 8 || ctx->pd.pps_active != 0u);
			bool hint_epr = (ctx->pd.pwr_op_mode == RWPD_UCSI_OPMODE_PD_EPR || ctx->pd.epr_active != 0u);
			(void)rwpd_decode_rdo_ex(ctx->pd.rdo.raw, ctx->pd.src_pdos, ctx->pd.src_pdo_count,
			    hint_pps, hint_epr, &ctx->pd.rdo);
			if (ctx->pd.rdo.is_pps) {
				ctx->pd.pps_active = 1u;
			}
		}
	} else {
		ctx->pd.sink_pdo_count = valid_cnt;
		ctx->pd.sink_pps_pdo_count = pps_n;
	}
	ctx->pd.ucsi_pd_updates++;
}

void
rwpd_ingest_ucsi_pdos(struct rwdrd_ctx *ctx, const uint32_t *raw_pdos, uint8_t count, bool is_source)
{
	rwpd_ingest_ucsi_pdos_at(ctx, raw_pdos, count, 0u, is_source);
}

void
rwpd_ingest_ucsi_con_status(struct rwdrd_ctx *ctx, const uint8_t *msg_in, uint32_t len)
{
	if (ctx == NULL || msg_in == NULL || len < 9u) {
		return;
	}
	/* UCSI 1.2/2.0 Table 4-48 GET_CONNECTOR_STATUS (MESSAGE_IN):
	 *   bytes [1:0]: Connector Status Change
	 *   bytes [3:2]: [2:0]=PowerOpMode, [3]=ConnectStatus, [4]=PowerDir,
	 *                [12:5]=PartnerFlags, [15:13]=PartnerType
	 *   bytes [7:4]: Request Data Object (RDO)
	 *   byte  [8]:   [1:0]=BatteryChargingStatus
	 */
	uint16_t flags = rd_le16(msg_in + 2u);
	uint8_t opmode = (uint8_t)(flags & 0x07u);
	ctx->ucsi.connected = (uint8_t)((flags >> 3) & 1u);
	ctx->ucsi.power_dir = (uint8_t)((flags >> 4) & 1u);
	ctx->ucsi.partner_type = (uint8_t)((flags >> 13) & 0x07u);
	ctx->drp_reserved[0] = 1u; /* mark live UCSI GET_CONNECTOR_STATUS observed */

	ctx->pd.pwr_op_mode = opmode;
	if (ctx->ucsi.connected == 0u) {
		memset(&ctx->pd.rdo, 0, sizeof(ctx->pd.rdo));
		memset(ctx->pd.src_pdos, 0, sizeof(ctx->pd.src_pdos));
		memset(ctx->pd.sink_pdos, 0, sizeof(ctx->pd.sink_pdos));
		ctx->pd.src_pdo_count = 0u;
		ctx->pd.pps_pdo_count = 0u;
		ctx->pd.sink_pdo_count = 0u;
		ctx->pd.sink_pps_pdo_count = 0u;
		ctx->pd.pps_active = 0u;
		ctx->pd.epr_active = 0u;
		ctx->ucsi_pending_cmd = 0u;
		ctx->ucsi_pdo_offset = 0u;
		ctx->ucsi_pdo_is_source = 0u;
	} else {
		if (opmode == RWPD_UCSI_OPMODE_PD_EPR) {
			ctx->pd.epr_active = 1u;
		}
		uint32_t raw_rdo = rd_le32(msg_in + 4u);
		if (raw_rdo != 0u && (opmode == RWPD_UCSI_OPMODE_PD || opmode == RWPD_UCSI_OPMODE_PD_EPR)) {
			bool hint_pps = (ctx->pd.real_type == 8 || ctx->pd.pps_active != 0u);
			bool hint_epr = (opmode == RWPD_UCSI_OPMODE_PD_EPR);
			if (rwpd_decode_rdo_ex(raw_rdo, ctx->pd.src_pdos, ctx->pd.src_pdo_count,
			    hint_pps, hint_epr, &ctx->pd.rdo)) {
				if (ctx->pd.rdo.is_pps) {
					ctx->pd.pps_active = 1u;
				}
			}
		}
	}
	ctx->pd.ucsi_pd_updates++;
}

/*
 * Select valid read-only USB-PD telemetry temperature in deci-degC (0 PMIC writes).
 * NX789J has no populated USB-C connector thermistor, so ADSP BATTMGR_USB_GET(USB_TEMP)
 * returns 0 -> sentinel -2730 (0 K). Prefer a valid connector thermistor reading when
 * populated; otherwise fall back to the live read-only ADSP battery/charger loop
 * temperature (same valid window -2000..1500 deci-degC used across redwood telemetry).
 */
int32_t
rwpd_select_temp_dc(int32_t usb_temp_dc, int32_t batt_temp_dc)
{
	if (usb_temp_dc > -2000 && usb_temp_dc < 1500) {
		return usb_temp_dc;
	}
	if (batt_temp_dc > -2000 && batt_temp_dc < 1500) {
		return batt_temp_dc;
	}
	return -2730;
}

void
rwpd_ingest_battmgr(struct rwdrd_ctx *ctx, int online, int real_type, int adap_type, int usb_type,
                    int vbus_mv, int curr_ma, int vmax_mv, int cmax_ma, int icl_ma,
                    int temp_dc, int cc_orient, int typec_comp)
{
	if (ctx == NULL) {
		return;
	}
	ctx->pd.online = online ? 1 : 0;
	ctx->pd.real_type = real_type;
	ctx->pd.adap_type = adap_type;
	ctx->pd.usb_type = usb_type;
	ctx->pd.live_mv = vbus_mv > 0 ? vbus_mv : 0;
	ctx->pd.live_ma = curr_ma > 0 ? curr_ma : 0;
	ctx->pd.live_mw = ((int64_t)ctx->pd.live_mv * (int64_t)ctx->pd.live_ma) / 1000LL;
	ctx->pd.max_mv = vmax_mv > 0 ? vmax_mv : 0;
	ctx->pd.max_ma = cmax_ma > 0 ? cmax_ma : 0;
	ctx->pd.max_w = ((int64_t)ctx->pd.max_mv * (int64_t)ctx->pd.max_ma + 500000LL) / 1000000LL;
	ctx->pd.icl_ma = icl_ma > 0 ? icl_ma : 0;
	ctx->pd.temp_deci_c = temp_dc;
	ctx->pd.cc_orient = cc_orient;
	ctx->pd.typec_compliant = typec_comp;
	/* real_type == 8 is Qualcomm POWER_SUPPLY_USB_TYPE_PD_PPS */
	if (!online) {
		ctx->pd.pps_active = 0u;
		ctx->pd.epr_active = 0u;
	} else if (real_type == 8 || ctx->pd.rdo.is_pps) {
		ctx->pd.pps_active = 1u;
		if (ctx->pd.max_mv > 21000) {
			ctx->pd.epr_active = 1u;
		}
		/* If RDO arrived before GET_PDOS and BATTMGR confirms PD_PPS, refine PPS req_mv/req_ma. */
		if (ctx->pd.rdo.raw != 0u && ctx->pd.src_pdo_count == 0u && !ctx->pd.rdo.is_pps) {
			(void)rwpd_decode_rdo_ex(ctx->pd.rdo.raw, NULL, 0u, true,
			    ctx->pd.epr_active != 0u, &ctx->pd.rdo);
		}
	} else {
		ctx->pd.pps_active = 0u;
	}
	ctx->pd.battmgr_updates++;
}

uint32_t
rwpd_build_ucsi_get_pdos_cmd(uint8_t *cmd8, uint8_t connector, bool partner,
                             uint8_t offset, uint8_t num_pdos, bool source)
{
	if (cmd8 == NULL || connector == 0u || num_pdos == 0u || num_pdos > 4u) {
		return 0u;
	}
	memset(cmd8, 0, 8u);
	/* UCSI GET_PDOS (strictly read-only query command 0x10):
	 *   [7:0]=0x10, [15:8]=len(0), [22:16]=connector, [23]=partner,
	 *   [31:24]=offset, [33:32]=num_pdos-1, [34]=source_pdos
	 */
	cmd8[0] = RWPD_UCSI_CMD_GET_PDOS;
	cmd8[1] = 0u;
	cmd8[2] = (uint8_t)((connector & 0x7fu) | (partner ? 0x80u : 0x00u));
	cmd8[3] = offset;
	cmd8[4] = (uint8_t)(((num_pdos - 1u) & 0x03u) | (source ? 0x04u : 0x00u));
	return 8u;
}

static const char *
rwpd_proto_name(const struct rwpd_telem *t)
{
	if (!t->online && t->real_type == 0 && t->rdo.valid == 0u) {
		return "NONE";
	}
	if (t->epr_active) {
		return "PD_EPR";
	}
	if (t->pps_active || t->real_type == 8) {
		return "PD_PPS";
	}
	if (t->real_type == 7) {
		return "PD_DRP";
	}
	if (t->real_type == 6 || t->pwr_op_mode == RWPD_UCSI_OPMODE_PD) {
		return "PD";
	}
	switch (t->real_type) {
	case 1: return "SDP";
	case 2: return "DCP";
	case 3: return "CDP";
	case 5: return "USB-C";
	case 0x80: return "HVDCP";
	case 0x81: return "HVDCP_3";
	case 0x82: return "HVDCP_3P5";
	default: return (t->usb_type == 5) ? "USB-C" : "Unknown";
	}
}

int
rwpd_format_stats(const struct rwpd_telem *t, char *dst, size_t cap)
{
	if (t == NULL || dst == NULL || cap < 64u) {
		return -EINVAL;
	}
	const char *cc = (t->cc_orient == 1) ? "CC1" :
	                 (t->cc_orient == 2) ? "CC2" :
	                 (t->cc_orient == 0) ? "open" : "unk";
	int n = snprintf(dst, cap,
	    "online=%d proto=%s pps=%u epr=%u live_mv=%d live_ma=%d live_mw=%lld "
	    "neg_mv=%u neg_ma=%u neg_mw=%u max_mv=%d max_ma=%d max_w=%lld icl_ma=%d "
	    "pdo_pos=%u src_pdos=%u pps_pdos=%u cc=%s temp_dc=%d rdo=%#x pmic_wr=%u",
	    t->online, rwpd_proto_name(t), t->pps_active, t->epr_active,
	    t->live_mv, t->live_ma, (long long)t->live_mw,
	    t->rdo.req_mv, t->rdo.req_ma, t->rdo.req_mw,
	    t->max_mv, t->max_ma, (long long)t->max_w, t->icl_ma,
	    t->rdo.obj_pos, t->src_pdo_count, t->pps_pdo_count,
	    cc, t->temp_deci_c, t->rdo.raw, t->pmic_writes);
	if (n > 0 && (size_t)n + 1u < cap && t->sink_pdo_count > 0u) {
		int extra = snprintf(dst + n, cap - (size_t)n, " sink_pdos=%u sink_pps=%u",
		    t->sink_pdo_count, t->sink_pps_pdo_count);
		if (extra > 0) {
			n += extra;
		}
	}
	return n;
}

static int
rwpd_format_pdo_table(const struct rwpd_pdo_info *pdos, uint8_t count, const char *empty_tag,
                      uint32_t pmic_writes, char *dst, size_t cap)
{
	if (pdos == NULL || dst == NULL || cap < 32u) {
		return -EINVAL;
	}
	if (count == 0u) {
		return snprintf(dst, cap, "none (%s=0 pmic_wr=%u)", empty_tag, pmic_writes);
	}
	uint8_t cnt = (count <= RWPD_MAX_PDOS) ? count : RWPD_MAX_PDOS;
	size_t used = 0u;
	uint8_t emitted = 0u;
	for (uint8_t i = 0u; i < cnt && used + 1u < cap; i++) {
		const struct rwpd_pdo_info *p = &pdos[i];
		if (!p->valid) {
			continue;
		}
		const char *sep = (emitted > 0u) ? "; " : "";
		int w = 0;
		if (p->type == RWPD_PDO_TYPE_FIXED) {
			w = snprintf(dst + used, cap - used, "%sPDO%u:FIX %umV %umA",
			    sep, (unsigned)(i + 1u), p->max_mv, p->max_ma);
		} else if (p->type == RWPD_PDO_TYPE_APDO && p->apdo_type == RWPD_APDO_TYPE_PPS) {
			w = snprintf(dst + used, cap - used, "%sPDO%u:PPS %u-%umV %umA",
			    sep, (unsigned)(i + 1u), p->min_mv, p->max_mv, p->max_ma);
		} else if (p->type == RWPD_PDO_TYPE_APDO &&
		           (p->apdo_type == RWPD_APDO_TYPE_EPR_AVS ||
		            p->apdo_type == RWPD_APDO_TYPE_SPR_AVS)) {
			w = snprintf(dst + used, cap - used, "%sPDO%u:AVS %u-%umV %uW",
			    sep, (unsigned)(i + 1u), p->min_mv, p->max_mv, p->max_mw / 1000u);
		} else if (p->type == RWPD_PDO_TYPE_VARIABLE) {
			w = snprintf(dst + used, cap - used, "%sPDO%u:VAR %u-%umV %umA",
			    sep, (unsigned)(i + 1u), p->min_mv, p->max_mv, p->max_ma);
		} else {
			w = snprintf(dst + used, cap - used, "%sPDO%u:BAT %u-%umV %umW",
			    sep, (unsigned)(i + 1u), p->min_mv, p->max_mv, p->max_mw);
		}
		if (w <= 0) {
			break;
		}
		if ((size_t)w >= cap - used) {
			used = cap - 1u;
			break;
		}
		used += (size_t)w;
		emitted++;
	}
	if (emitted == 0u) {
		return snprintf(dst, cap, "none (%s=0 pmic_wr=%u)", empty_tag, pmic_writes);
	}
	return (int)used;
}

int
rwpd_format_caps(const struct rwpd_telem *t, char *dst, size_t cap)
{
	if (t == NULL) {
		return -EINVAL;
	}
	return rwpd_format_pdo_table(t->src_pdos, t->src_pdo_count, "src_pdos",
	    t->pmic_writes, dst, cap);
}

int
rwpd_format_sink_caps(const struct rwpd_telem *t, char *dst, size_t cap)
{
	if (t == NULL) {
		return -EINVAL;
	}
	return rwpd_format_pdo_table(t->sink_pdos, t->sink_pdo_count, "sink_pdos",
	    t->pmic_writes, dst, cap);
}

/*
 * NX789J Fast-Charge Thermal-Throttling Policy (strictly read-only, 0 PMIC writes).
 * Grounded in nx789j-stock.dts qcom,battery_charger qcom,thermal-mitigation steps:
 *   L0=13000mA, L1=6000mA (0x5b8d80), L2=4000mA (0x3d0900),
 *   L3=2000mA (0x1e8480), L4=1000mA (0x0f4240), L5=300mA (0x0493e0).
 * Upward steps apply immediately for battery safety; downward recovery requires
 * 1.5..2.0 C hysteresis to prevent charging-current oscillation.
 */
static const uint32_t rwpd_therm_fcc_ma[6] = {
	13000u, 6000u, 4000u, 2000u, 1000u, 300u
};

static const char *
rwpd_therm_level_name(uint32_t lv)
{
	switch (lv) {
	case RWPD_THERM_NORMAL:   return "normal";
	case RWPD_THERM_MILD:     return "mild";
	case RWPD_THERM_WARM:     return "warm";
	case RWPD_THERM_HOT:      return "hot";
	case RWPD_THERM_SEVERE:   return "severe";
	case RWPD_THERM_CRITICAL: return "critical";
	default:                  return "unknown";
	}
}

void
rwpd_eval_thermal_policy(struct rwpd_thermal_policy *tp, int32_t batt_deci_c, int32_t batt_health,
                         bool panel_dark, bool online, int32_t max_ma, int32_t icl_ma, int32_t live_ma)
{
	if (tp == NULL) {
		return;
	}
	uint32_t prev = tp->level;
	if (prev > RWPD_THERM_CRITICAL) {
		prev = RWPD_THERM_NORMAL;
	}

	bool health_fault = (batt_health == 2 || batt_health == 4 || batt_health == 6 || batt_health == 13);
	bool temp_valid = (batt_deci_c > -2700 && batt_deci_c < 1500);
	int32_t l1_enter = panel_dark ? 380 : 360;  /* 38.0 C dark / 36.0 C bright */
	int32_t l1_exit  = panel_dark ? 360 : 340;  /* 2.0 C hysteresis */

	/* 1. Compute upward target level from current temp & JEITA health */
	uint32_t up = RWPD_THERM_NORMAL;
	if (health_fault || (temp_valid && (batt_deci_c >= 470 || batt_deci_c < 50))) {
		up = RWPD_THERM_CRITICAL;
	} else if (temp_valid && batt_deci_c >= 445) {
		up = RWPD_THERM_SEVERE;
	} else if (temp_valid && batt_deci_c >= 425) {
		up = RWPD_THERM_HOT;
	} else if (temp_valid && batt_deci_c >= 400) {
		up = RWPD_THERM_WARM;
	} else if (temp_valid && batt_deci_c >= l1_enter) {
		up = RWPD_THERM_MILD;
	}

	/* 2. Apply asymmetric hysteresis (step up immediately, step down only past exit margin) */
	uint32_t next = prev;
	if (up > prev) {
		next = up;
	} else if (up < prev) {
		if (!temp_valid && !health_fault) {
			next = RWPD_THERM_NORMAL;
		} else {
			/* Step down across each cleared hysteresis boundary */
			while (next > up) {
				bool clear = false;
				if (next == RWPD_THERM_CRITICAL) {
					clear = !health_fault && temp_valid && batt_deci_c >= 100 && batt_deci_c <= 445;
				} else if (next == RWPD_THERM_SEVERE) {
					clear = batt_deci_c <= 425;
				} else if (next == RWPD_THERM_HOT) {
					clear = batt_deci_c <= 405;
				} else if (next == RWPD_THERM_WARM) {
					clear = batt_deci_c <= 385;
				} else if (next == RWPD_THERM_MILD) {
					clear = batt_deci_c <= l1_exit;
				}
				if (!clear) {
					break;
				}
				next--;
			}
		}
	}

	if (next != prev) {
		tp->transitions++;
	}
	tp->level = next;
	tp->batt_deci_c = temp_valid ? batt_deci_c : -2730;
	tp->batt_health = batt_health;
	tp->panel_dark = panel_dark ? 1u : 0u;
	tp->charging = online ? 1u : 0u;
	tp->target_fcc_ma = rwpd_therm_fcc_ma[next];
	tp->live_icl_ma = (online && icl_ma > 0) ? (uint32_t)icl_ma : 0u;
	tp->live_ma = (online && live_ma > 0) ? (uint32_t)live_ma : 0u;
	tp->adsp_throttling = (online && max_ma > 0 && icl_ma > 0 && (icl_ma + 100 < max_ma)) ? 1u : 0u;
	tp->over_budget_ma = (online && live_ma > (int32_t)tp->target_fcc_ma) ?
	    (uint32_t)(live_ma - (int32_t)tp->target_fcc_ma) : 0u;
	tp->pmic_writes = 0u; /* Invariant: strictly read-only */
}

int
rwpd_format_thermal_policy(const struct rwpd_thermal_policy *tp, char *dst, size_t cap)
{
	if (tp == NULL || dst == NULL || cap < 64u) {
		return -EINVAL;
	}
	char tbuf[16];
	if (tp->batt_deci_c <= -2700) {
		snprintf(tbuf, sizeof(tbuf), "na");
	} else {
		int32_t neg = tp->batt_deci_c < 0;
		int32_t a = neg ? -tp->batt_deci_c : tp->batt_deci_c;
		snprintf(tbuf, sizeof(tbuf), "%s%d.%d", neg ? "-" : "", (int)(a / 10), (int)(a % 10));
	}
	return snprintf(dst, cap,
	    "level=%u(%s) batt_c=%s health=%d dark=%u chg=%u cap_ma=%u icl_ma=%u live_ma=%u "
	    "adsp_throt=%u over_ma=%u trans=%u pmic_wr=%u",
	    tp->level, rwpd_therm_level_name(tp->level), tbuf, tp->batt_health,
	    tp->panel_dark, tp->charging, tp->target_fcc_ma, tp->live_icl_ma, tp->live_ma,
	    tp->adsp_throttling, tp->over_budget_ma, tp->transitions, tp->pmic_writes);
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
	uint32_t prev_reads = rwdrd_kern.ucsi.read_count;
	rwdrd_pmic_glink_rx(&rwdrd_kern, data, len);
	if (rwdrd_kern.policy_mode == RWDRD_ROLE_AUTO &&
	    rwdrd_kern.ucsi.read_count != prev_reads) {
		(void)rwdrd_eval_auto_role(&rwdrd_kern);
	}
	lck_mtx_unlock(&rwdrd_lock);
}

static bool drd_ucsi_ro_synced;
static bool drd_cable_state_synced;

void
redwood_usb_drd_on_battmgr(int usb_scope, int cc_orient, int usb_online)
{
	bool do_ucsi_ro_sync = false;
	bool notify_cable = false;
	if (!rwdrd_ready) {
		return;
	}
	lck_mtx_lock(&rwdrd_lock);
	int prev_online = rwdrd_kern.battmgr_online;
	int prev_scope = rwdrd_kern.battmgr_scope;
	rwdrd_kern.battmgr_scope = usb_scope;
	rwdrd_kern.battmgr_cc_orient = cc_orient;
	rwdrd_kern.battmgr_online = usb_online;
	if (!drd_cable_state_synced || (prev_online != 0) != (usb_online != 0)) {
		drd_cable_state_synced = true;
		notify_cable = true;
	}
	if (rwdrd_should_sync_ucsi_ro(drd_ucsi_ro_synced, prev_online, usb_online,
	    prev_scope, usb_scope, rwdrd_kern.ucsi.read_count) &&
	    redwood_adsp_pmic_glink_is_open()) {
		drd_ucsi_ro_synced = true;
		do_ucsi_ro_sync = true;
	}
	if (rwdrd_kern.policy_mode == RWDRD_ROLE_AUTO) {
		(void)rwdrd_eval_auto_role(&rwdrd_kern);
	}
	lck_mtx_unlock(&rwdrd_lock);

	/* Wave-68: notify qcom_usb_worker immediately on cable attach/detach edges (outside rwdrd_lock)
	 * so dark-idle DWC3 wakes in <1 ms for host GET_DEVICE_DESCRIPTOR & arms the stall watchdog. */
	if (notify_cable && qcom_usb_notify_cable_state != NULL) {
		qcom_usb_notify_cable_state(usb_online ? 1 : 0);
	}

	/* Strictly read-only one-shot UCSI buffer sync (0 PMIC writes, 0 UCSI command writes,
	 * 0 periodic wakeups) so already-attached cables populate UCSI telemetry after boot. */
	if (do_ucsi_ro_sync) {
		uint8_t rreq[16];
		uint32_t rlen = rwdrd_build_ucsi_read_req(rreq, sizeof(rreq));
		if (rlen > 0u && redwood_adsp_pmic_glink_send(rreq, rlen) == 0) {
			lck_mtx_lock(&rwdrd_lock);
			rwdrd_kern.ucsi_auto_reads++;
			lck_mtx_unlock(&rwdrd_lock);
		}
	}
}

void
redwood_usb_drd_on_battmgr_pd(int online, int real_type, int adap_type, int usb_type,
                              int vbus_mv, int curr_ma, int vmax_mv, int cmax_ma, int icl_ma,
                              int temp_dc, int cc_orient, int typec_comp)
{
	if (!rwdrd_ready) {
		return;
	}
	struct hakios_battmgr_telem telem;
	bzero(&telem, sizeof(telem));
	telem.raw_batt_deci_c = -2730;
	telem.chgr_state = -1;
	hakios_battmgr_telemetry(&telem);
	bool panel_dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
	int eff_temp_dc = (int)rwpd_select_temp_dc(temp_dc, telem.raw_batt_deci_c);

	lck_mtx_lock(&rwdrd_lock);
	rwpd_ingest_battmgr(&rwdrd_kern, online, real_type, adap_type, usb_type,
	    vbus_mv, curr_ma, vmax_mv, cmax_ma, icl_ma, eff_temp_dc, cc_orient, typec_comp);
	rwpd_eval_thermal_policy(&rwdrd_kern.thermal, telem.raw_batt_deci_c, telem.batt_health,
	    panel_dark, online != 0, cmax_ma, icl_ma, curr_ma);
	lck_mtx_unlock(&rwdrd_lock);
}

/* Strictly read-only fallback when sysctl/ioctl is queried before first battmgr PD tick
 * or while USB connector NTC is unpopulated (-2730). Called unlocked (0 PMIC writes). */
static void
rwpd_fill_missing_temp_ro(struct rwpd_telem *snap)
{
	if (!rwdrd_ready || snap == NULL ||
	    (snap->temp_deci_c > -2000 && snap->temp_deci_c < 1500)) {
		return;
	}
	struct hakios_battmgr_telem telem;
	bzero(&telem, sizeof(telem));
	telem.raw_batt_deci_c = -2730;
	telem.chgr_state = -1;
	hakios_battmgr_telemetry(&telem);
	snap->temp_deci_c = rwpd_select_temp_dc(snap->temp_deci_c, telem.raw_batt_deci_c);
}

/* Strictly READ-ONLY (CTLFLAG_RD) USB-PD PPS fast-charge telemetry sysctls (0 PMIC writes) */
static int
sysctl_nx789j_usb_pd_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
                           struct sysctl_req *req)
{
	struct rwpd_telem snap;
	char buf[384];

	lck_mtx_lock(&rwdrd_lock);
	snap = rwdrd_kern.pd;
	lck_mtx_unlock(&rwdrd_lock);
	rwpd_fill_missing_temp_ro(&snap);

	int len = rwpd_format_stats(&snap, buf, sizeof(buf));
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_pd_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_usb_pd_stats, "A", "NX789J read-only USB-PD / PPS fast-charge telemetry (zero PMIC writes)");

static int
sysctl_nx789j_usb_pd_caps(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
                          struct sysctl_req *req)
{
	struct rwpd_telem snap;
	char buf[384];

	lck_mtx_lock(&rwdrd_lock);
	snap = rwdrd_kern.pd;
	lck_mtx_unlock(&rwdrd_lock);

	int len = rwpd_format_caps(&snap, buf, sizeof(buf));
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_pd_caps, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_usb_pd_caps, "A", "NX789J read-only USB-PD / PPS Source PDO capabilities");

static int
sysctl_nx789j_usb_pd_sink_caps(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
                               struct sysctl_req *req)
{
	struct rwpd_telem snap;
	char buf[384];

	lck_mtx_lock(&rwdrd_lock);
	snap = rwdrd_kern.pd;
	lck_mtx_unlock(&rwdrd_lock);

	int len = rwpd_format_sink_caps(&snap, buf, sizeof(buf));
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_pd_sink_caps, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_usb_pd_sink_caps, "A", "NX789J read-only USB-PD / PPS SinkCap PDO capabilities");

static int
sysctl_nx789j_usb_pd_int(__unused struct sysctl_oid *oidp, __unused void *arg1, int arg2,
                         struct sysctl_req *req)
{
	int val = 0;
	lck_mtx_lock(&rwdrd_lock);
	switch (arg2) {
	case 0: val = rwdrd_kern.pd.live_mv; break;
	case 1: val = rwdrd_kern.pd.live_ma; break;
	case 2: val = (int)rwdrd_kern.pd.live_mw; break;
	case 3: val = (int)rwdrd_kern.pd.pps_active; break;
	default: val = 0; break;
	}
	lck_mtx_unlock(&rwdrd_lock);
	return SYSCTL_OUT(req, &val, sizeof(val));
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_pd_mv, CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_usb_pd_int, "I", "NX789J read-only USB-PD live VBUS voltage (mV)");
SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_pd_ma, CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 1, sysctl_nx789j_usb_pd_int, "I", "NX789J read-only USB-PD live VBUS current (mA)");
SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_pd_mw, CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 2, sysctl_nx789j_usb_pd_int, "I", "NX789J read-only USB-PD live power (mW)");
SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_pd_pps_active, CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 3, sysctl_nx789j_usb_pd_int, "I", "NX789J read-only USB-PD PPS active flag (0/1)");

static int
sysctl_nx789j_chg_thermal(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
                          struct sysctl_req *req)
{
	struct rwpd_thermal_policy snap;
	char buf[256];

	lck_mtx_lock(&rwdrd_lock);
	snap = rwdrd_kern.thermal;
	lck_mtx_unlock(&rwdrd_lock);

	int len = rwpd_format_thermal_policy(&snap, buf, sizeof(buf));
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_chg_thermal, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_chg_thermal, "A", "NX789J read-only fast-charge thermal-throttling policy (0 PMIC writes)");

static int
sysctl_nx789j_usb_drd_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
                            struct sysctl_req *req)
{
	struct rwdrd_status st;
	char buf[384];

	lck_mtx_lock(&rwdrd_lock);
	rwdrd_snapshot_status(&rwdrd_kern, &st);
	uint32_t usb2_lpm = rwdrd_read_usb2_lpm(&rwdrd_kern);
	/* Strict lock order: rwdrd_lock -> rxhci_lock (never inverted) */
	redwood_xhci_kernel_lock();
	const struct rxhci_state *xhc = redwood_xhci_kernel_state();
	uint32_t xhc_noop = xhc ? xhc->noop_passed : 0u;
	uint32_t xhc_ports = xhc ? xhc->max_ports : 0u;
	redwood_xhci_kernel_unlock();
	lck_mtx_unlock(&rwdrd_lock);

	int len = rwdrd_format_drd_stats(&st, usb2_lpm, xhc_noop, xhc_ports, buf, sizeof(buf));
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
sysctl_nx789j_usb_xhci_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
                             struct sysctl_req *req)
{
	struct rxhci_otg_preflight pf;
	char buf[384];
	bool dma_ok = redwood_xhci_kernel_dma_contig();

	lck_mtx_lock(&rwdrd_lock);
	/* Strict lock order: rwdrd_lock -> rxhci_lock (protects xhc against rusb_strategy) */
	redwood_xhci_kernel_lock();
	const struct rxhci_state *xhc = redwood_xhci_kernel_state();
	rwdrd_eval_otg_preflight_ro(&rwdrd_kern, xhc, dma_ok, rwdrd_ready, &pf);
	int len = rxhci_format_stats(xhc, &pf, buf, sizeof(buf));
	redwood_xhci_kernel_unlock();
	lck_mtx_unlock(&rwdrd_lock);

	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_xhci_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_usb_xhci_stats, "A", "NX789J read-only xHCI OTG preflight & host class diagnostics");

static int
sysctl_nx789j_usb_role(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
                       struct sysctl_req *req)
{
	int val = 0;
	lck_mtx_lock(&rwdrd_lock);
	val = (rwdrd_kern.policy_mode == RWDRD_ROLE_AUTO) ? (int)RWDRD_ROLE_AUTO : (int)rwdrd_kern.current_role;
	lck_mtx_unlock(&rwdrd_lock);

	int err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (!rwdrd_ready ||
	    (val != RWDRD_ROLE_DEVICE && val != RWDRD_ROLE_HOST && val != RWDRD_ROLE_AUTO)) {
		return EINVAL;
	}
	bool do_ucsi_ro_sync = false;
	lck_mtx_lock(&rwdrd_lock);
	int rc = rwdrd_set_policy(&rwdrd_kern, (enum rwdrd_role)val);
	if (rc == 0 && val == RWDRD_ROLE_AUTO &&
	    rwdrd_kern.ucsi.read_count == 0u && redwood_adsp_pmic_glink_is_open()) {
		do_ucsi_ro_sync = true;
	}
	lck_mtx_unlock(&rwdrd_lock);
	if (do_ucsi_ro_sync) {
		uint8_t rreq[16];
		uint32_t rlen = rwdrd_build_ucsi_read_req(rreq, sizeof(rreq));
		if (rlen > 0u && redwood_adsp_pmic_glink_send(rreq, rlen) == 0) {
			lck_mtx_lock(&rwdrd_lock);
			rwdrd_kern.ucsi_auto_reads++;
			lck_mtx_unlock(&rwdrd_lock);
		}
	}
	return rc < 0 ? -rc : 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_usb_role, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_usb_role, "I", "NX789J USB-C DRD role (0=device COM6/COM7, 1=host xHCI, 2=auto DRP)");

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
		bool do_ucsi_ro_sync = false;
		if (role != RWDRD_ROLE_DEVICE && role != RWDRD_ROLE_HOST && role != RWDRD_ROLE_AUTO) {
			return EINVAL;
		}
		lck_mtx_lock(&rwdrd_lock);
		int rc = rwdrd_set_policy(&rwdrd_kern, (enum rwdrd_role)role);
		if (rc == 0 && role == RWDRD_ROLE_AUTO &&
		    rwdrd_kern.ucsi.read_count == 0u && redwood_adsp_pmic_glink_is_open()) {
			do_ucsi_ro_sync = true;
		}
		lck_mtx_unlock(&rwdrd_lock);
		if (do_ucsi_ro_sync) {
			uint8_t rreq[16];
			uint32_t rlen = rwdrd_build_ucsi_read_req(rreq, sizeof(rreq));
			if (rlen > 0u && redwood_adsp_pmic_glink_send(rreq, rlen) == 0) {
				lck_mtx_lock(&rwdrd_lock);
				rwdrd_kern.ucsi_auto_reads++;
				lck_mtx_unlock(&rwdrd_lock);
			}
		}
		return rc < 0 ? -rc : 0;
	}
	case RWDRD_IOC_UCSI_POLL: {
		uint8_t msg[16];
		uint32_t n = rwdrd_build_ucsi_read_req(msg, sizeof(msg));
		if (n == 0u || !redwood_adsp_pmic_glink_is_open()) {
			return ENOTCONN;
		}
		int rc = redwood_adsp_pmic_glink_send(msg, n);
		return rc < 0 ? -rc : rc;
	}
	case RWDRD_IOC_GET_PD_TELEM: {
		struct rwpd_telem snap;
		lck_mtx_lock(&rwdrd_lock);
		snap = rwdrd_kern.pd;
		lck_mtx_unlock(&rwdrd_lock);
		rwpd_fill_missing_temp_ro(&snap);
		*(struct rwpd_telem *)(void *)data = snap;
		return 0;
	}
	case RWDRD_IOC_GET_THERMAL_POLICY:
		lck_mtx_lock(&rwdrd_lock);
		*(struct rwpd_thermal_policy *)(void *)data = rwdrd_kern.thermal;
		lck_mtx_unlock(&rwdrd_lock);
		return 0;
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
	drd_ucsi_ro_synced = false;
	if (rwdrd_kern.current_role == RWDRD_ROLE_HOST || rwdrd_kern.host_active) {
		redwood_xhci_kernel_quiesce();
	}
	rwdrd_quiesce_ctx(&rwdrd_kern);
}
#endif /* KERNEL */
