/* SPDX-License-Identifier: MIT */
/*
 * redwood_nfc.c -- SM8750 (NX789J) NXP SN300 & ST ST21NFC Dual-Chip Auto-Probe NCI 2.0 Driver.
 *
 * Implements:
 *   1. Exact NX789J TLMM GPIO32/33 open-drain I2C (with CFG_I2C_PULL bit 13, eGPIO bit 12,
 *      SCL clock stretching, 9-clock bus recovery, and full pin state save/restore)
 *   2. Exact NX789J VEN/RESET (GPIO34), CLK_REQ (GPIO35), IRQ (GPIO75) hardware control
 *   3. Lossless dual-chip auto-probe: NXP SN300 (0x28, MFR 0x04) -> ST ST21NFC (0x08, MFR 0x02,
 *      with 0x7E idle byte filter)
 *   4. Full NFC Forum NCI 2.0 / 1.x framing, CORE_RESET + CORE_RESET_NTF parser, CORE_INIT,
 *      RF_DISCOVER_MAP, RF_DISCOVER, RF_INTF_ACTIVATED_NTF tag decoder, and /dev/redwood-nfc
 *   5. Default standby (ctl=0) at boot: ZERO GPIO/I2C touches until explicitly opted in,
 *      zero ml_io_unmap(), pure integer arithmetic (FP_ARITH=0), and clean panic quiesce.
 */
#include "redwood_nfc.h"

#ifdef KERNEL
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <machine/machine_routines.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/uio.h>
#include <sys/vnode.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern bool hakios_soc_is_sm8750(void);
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
#ifndef ENODEV
#define ENODEV 19
#endif
#ifndef ETIMEDOUT
#define ETIMEDOUT 60
#endif
#ifndef EAGAIN
#define EAGAIN 35
#endif
#ifndef EMSGSIZE
#define EMSGSIZE 40
#endif

static uint32_t
rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

void
rwnfc_ctx_init(struct rwnfc_ctx *ctx, const struct rwnfc_ops *ops)
{
	if (ctx == NULL) {
		return;
	}
	memset(ctx, 0, sizeof(*ctx));
	if (ops != NULL) {
		ctx->ops = *ops;
	}
}

bool
rwnfc_validate_frame(const uint8_t *buf, uint32_t len)
{
	if (buf == NULL || len < RWNFC_NCI_HDR_LEN || len > RWNFC_NCI_MAX_FRAME) {
		return false;
	}
	uint32_t plen = (uint32_t)buf[2];
	if (len != RWNFC_NCI_HDR_LEN + plen) {
		return false;
	}
	return true;
}

bool
rwnfc_rxq_push(struct rwnfc_ctx *ctx, const uint8_t *buf, uint32_t len)
{
	if (ctx == NULL || !rwnfc_validate_frame(buf, len)) {
		return false;
	}
	if (ctx->rx_count >= RWNFC_RX_QUEUE_SLOTS) {
		/* Drop oldest frame to keep bounded memory */
		ctx->rx_tail = (ctx->rx_tail + 1u) % RWNFC_RX_QUEUE_SLOTS;
		ctx->rx_count--;
	}
	struct rwnfc_nci_frame *slot = &ctx->rx_q[ctx->rx_head];
	slot->len = (uint16_t)len;
	memcpy(slot->data, buf, len);
	ctx->rx_head = (ctx->rx_head + 1u) % RWNFC_RX_QUEUE_SLOTS;
	ctx->rx_count++;
	return true;
}

bool
rwnfc_rxq_pop(struct rwnfc_ctx *ctx, struct rwnfc_nci_frame *out)
{
	if (ctx == NULL || out == NULL || ctx->rx_count == 0u) {
		return false;
	}
	*out = ctx->rx_q[ctx->rx_tail];
	ctx->rx_tail = (ctx->rx_tail + 1u) % RWNFC_RX_QUEUE_SLOTS;
	ctx->rx_count--;
	return true;
}

static void
nfc_sleep_ms(struct rwnfc_ctx *ctx, uint32_t ms)
{
	if (ctx->ops.delay_ms != NULL && ms > 0u) {
		ctx->ops.delay_ms(ctx->ops.cookie, ms);
	}
}

int
rwnfc_hw_reset(struct rwnfc_ctx *ctx, enum rwnfc_chip_type chip)
{
	if (ctx == NULL || ctx->ops.set_ven == NULL) {
		return -EINVAL;
	}
	/*
	 * Both NXP SN300 (VEN active-high enable) and ST ST21NFC (RESET active-low pulse)
	 * cleanly cold-reset with GPIO34 LOW -> HIGH!
	 * SN300 requires >= 10 ms LOW and >= 10 ms HIGH boot settle;
	 * ST21NFC requires >= 2 ms LOW and >= 5 ms HIGH boot settle.
	 */
	uint32_t low_ms = (chip == RWNFC_CHIP_ST_ST21) ? 5u : 15u;
	uint32_t high_ms = (chip == RWNFC_CHIP_ST_ST21) ? 10u : 15u;

	ctx->ops.set_ven(ctx->ops.cookie, false);
	nfc_sleep_ms(ctx, low_ms);
	ctx->ops.set_ven(ctx->ops.cookie, true);
	nfc_sleep_ms(ctx, high_ms);
	ctx->powered = true;
	ctx->nci_ready = false;
	ctx->polling = false;
	ctx->disc_pending = false;
	return 0;
}

int
rwnfc_power_down(struct rwnfc_ctx *ctx)
{
	if (ctx == NULL) {
		return -EINVAL;
	}
	if (ctx->ops.set_ven != NULL) {
		ctx->ops.set_ven(ctx->ops.cookie, false);
	}
	ctx->powered = false;
	ctx->nci_ready = false;
	ctx->polling = false;
	ctx->disc_pending = false;
	return 0;
}

int
rwnfc_send_frame(struct rwnfc_ctx *ctx, const uint8_t *buf, uint32_t len)
{
	if (ctx == NULL || ctx->ops.i2c_write == NULL || ctx->i2c_addr == 0u) {
		return -EINVAL;
	}
	if (!rwnfc_validate_frame(buf, len)) {
		return -EMSGSIZE;
	}
	int rc = ctx->ops.i2c_write(ctx->ops.cookie, ctx->i2c_addr, buf, len);
	if (rc != 0) {
		ctx->i2c_errors++;
		ctx->last_err = rc;
		return rc;
	}
	ctx->tx_frames++;
	return 0;
}

/*
 * Two-phase NCI I2C receive:
 *   1. Wait for IRQ high (up to timeout_ms)
 *   2. Read 3-byte NCI header; on ST21NFC skip idle padding 0x7E frames
 *   3. If payload_len > 0, read exact payload_len bytes
 */
int
rwnfc_recv_frame(struct rwnfc_ctx *ctx, uint8_t *buf, uint32_t cap,
                 uint32_t *out_len, uint32_t timeout_ms)
{
	if (ctx == NULL || ctx->ops.i2c_read == NULL || ctx->i2c_addr == 0u ||
	    buf == NULL || cap < RWNFC_NCI_HDR_LEN) {
		return -EINVAL;
	}

	uint32_t waited = 0u;
	if (ctx->ops.get_irq != NULL) {
		while (!ctx->ops.get_irq(ctx->ops.cookie)) {
			if (waited >= timeout_ms) {
				return -ETIMEDOUT;
			}
			nfc_sleep_ms(ctx, 1u);
			waited++;
		}
	}

	uint32_t max_tries = (timeout_ms >= 20u) ? 16u : 4u;
	for (uint32_t retry = 0u; retry < max_tries; retry++) {
		uint8_t hdr[RWNFC_NCI_HDR_LEN];
		memset(hdr, 0, sizeof(hdr));
		int rc = ctx->ops.i2c_read(ctx->ops.cookie, ctx->i2c_addr, hdr, RWNFC_NCI_HDR_LEN);
		if (rc != 0) {
			if (waited + 2u < timeout_ms && retry + 1u < max_tries) {
				nfc_sleep_ms(ctx, 2u);
				waited += 2u;
				continue;
			}
			ctx->i2c_errors++;
			ctx->last_err = rc;
			return rc;
		}
		/* ST21NFC emits 0x7E idle characters when no frame is latched yet */
		if (ctx->chip_type == RWNFC_CHIP_ST_ST21 &&
		    hdr[0] == RWNFC_ST21_IDLE_BYTE && hdr[1] == RWNFC_ST21_IDLE_BYTE &&
		    hdr[2] == RWNFC_ST21_IDLE_BYTE) {
			nfc_sleep_ms(ctx, 1u);
			waited += 1u;
			continue;
		}
		if (hdr[0] == 0xffu && hdr[1] == 0xffu && hdr[2] == 0xffu) {
			if (waited + 2u < timeout_ms && retry + 1u < max_tries) {
				nfc_sleep_ms(ctx, 2u);
				waited += 2u;
				continue;
			}
			ctx->i2c_errors++;
			ctx->last_err = -EIO;
			return -EIO;
		}
		uint32_t plen = (uint32_t)hdr[2];
		uint32_t total = RWNFC_NCI_HDR_LEN + plen;
		if (total > cap || total > RWNFC_NCI_MAX_FRAME) {
			return -EMSGSIZE;
		}
		memcpy(buf, hdr, RWNFC_NCI_HDR_LEN);
		if (plen > 0u) {
			rc = ctx->ops.i2c_read(ctx->ops.cookie, ctx->i2c_addr,
			    buf + RWNFC_NCI_HDR_LEN, plen);
			if (rc != 0) {
				ctx->i2c_errors++;
				ctx->last_err = rc;
				return rc;
			}
		}
		ctx->rx_frames++;
		if (out_len != NULL) {
			*out_len = total;
		}
		return 0;
	}
	return -EAGAIN;
}

static void
parse_core_reset_ntf(struct rwnfc_ctx *ctx, const uint8_t *frame, uint32_t len)
{
	/* NCI 2.0 CORE_RESET_NTF: [60 00 L trigger cfg nci_ver mfr_id mfr_len mfr_info...] */
	if (len < 8u || !rwnfc_validate_frame(frame, len) ||
	    frame[0] != 0x60u || frame[1] != RWNFC_OID_CORE_RESET) {
		return;
	}
	const uint8_t *p = frame + 3u;
	uint32_t plen = len - 3u;
	ctx->nci_version = p[2];
	ctx->mfr_id = p[3];
	uint8_t mlen = p[4];
	if ((uint32_t)mlen > plen - 5u) {
		mlen = (uint8_t)(plen - 5u);
	}
	if (mlen > sizeof(ctx->mfr_info)) {
		mlen = (uint8_t)sizeof(ctx->mfr_info);
	}
	ctx->mfr_info_len = mlen;
	if (mlen > 0u) {
		memcpy(ctx->mfr_info, p + 5u, mlen);
	}
	if (ctx->mfr_id == RWNFC_MFR_NXP) {
		ctx->chip_type = RWNFC_CHIP_NXP_SN300;
	} else if (ctx->mfr_id == RWNFC_MFR_ST) {
		ctx->chip_type = RWNFC_CHIP_ST_ST21;
	}
}

bool
rwnfc_parse_rf_activated_ntf(const uint8_t *frame, uint32_t len, struct rwnfc_tag_info *tag_out)
{
	/*
	 * NCI 2.0 RF_INTF_ACTIVATED_NTF:
	 *   hdr:  [0]=0x61 (MT=3, GID=1), [1]=0x05, [2]=plen
	 *   body: [0]=RF_Disc_ID, [1]=RF_Interface, [2]=RF_Protocol, [3]=Act_RF_Tech_Mode,
	 *         [4]=Max_Data_Pkt_Payload, [5]=Init_Credits, [6]=RF_Tech_Params_Len,
	 *         [7..7+tlen-1]=Tech_Params, then DataXchgTech, TxBitRate, RxBitRate, ActParamsLen, ActParams...
	 */
	if (frame == NULL || tag_out == NULL || !rwnfc_validate_frame(frame, len)) {
		return false;
	}
	if (frame[0] != 0x61u || frame[1] != RWNFC_OID_RF_INTF_ACTIVATED || len < 10u) {
		return false;
	}
	const uint8_t *p = frame + 3u;
	uint32_t plen = len - 3u;

	struct rwnfc_tag_info t;
	memset(&t, 0, sizeof(t));
	t.valid = 1u;
	t.rf_disc_id = p[0];
	t.rf_interface = p[1];
	t.rf_protocol = p[2];
	t.rf_tech_mode = p[3];

	uint32_t tech_len = p[6];
	if (7u + tech_len > plen) {
		return false;
	}
	const uint8_t *tp = p + 7u;

	if (t.rf_tech_mode == RWNFC_TECH_A_PASSIVE_POLL && tech_len >= 4u) {
		/* NFC-A Poll params: SENS_RES[2], NFCID1_len[1], NFCID1[n], SEL_RES_len[1], SEL_RES[0..1] */
		t.atqa[0] = tp[0];
		t.atqa[1] = tp[1];
		uint32_t uid_len = tp[2];
		if (3u + uid_len <= tech_len) {
			uint32_t copy_len = uid_len <= sizeof(t.uid) ? uid_len : (uint32_t)sizeof(t.uid);
			t.uid_len = (uint8_t)copy_len;
			memcpy(t.uid, tp + 3u, copy_len);
			uint32_t sel_off = 3u + uid_len;
			if (sel_off + 2u <= tech_len && tp[sel_off] >= 1u) {
				t.sak = tp[sel_off + 1u];
			}
		}
	} else if (t.rf_tech_mode == RWNFC_TECH_B_PASSIVE_POLL && tech_len >= 5u) {
		/* NFC-B Poll params: SENSB_RES_len[1], PUPI[4]... */
		uint32_t sb_len = tp[0];
		if (sb_len >= 4u && 1u + 4u <= tech_len) {
			t.uid_len = 4u;
			memcpy(t.uid, tp + 1u, 4u);
		}
	} else if (t.rf_tech_mode == RWNFC_TECH_F_PASSIVE_POLL && tech_len >= 12u) {
		/* NFC-F (FeliCa) Poll params: BitRate[1], SENSF_RES_len[1], ResponseCode[1], NFCID2[8] */
		t.uid_len = 8u;
		memcpy(t.uid, tp + 3u, 8u);
	} else if (t.rf_tech_mode == RWNFC_TECH_V_PASSIVE_POLL && tech_len >= 10u) {
		/* NFC-V (ISO 15693): RES_FLAG[1], DSFID[1], UID[8] */
		t.uid_len = 8u;
		memcpy(t.uid, tp + 2u, 8u);
	}

	/* Optional Activation Parameters (e.g. ISO-DEP ATS) */
	uint32_t act_off = 7u + tech_len + 3u;
	if (act_off < plen) {
		uint32_t act_len = p[act_off];
		if (act_off + 1u + act_len <= plen && act_len > 0u) {
			uint32_t cpy = act_len <= sizeof(t.ats) ? act_len : (uint32_t)sizeof(t.ats);
			t.ats_len = (uint8_t)cpy;
			memcpy(t.ats, p + act_off + 1u, cpy);
		}
	}

	*tag_out = t;
	return true;
}

static void
rwnfc_handle_deactivate_ntf(struct rwnfc_ctx *ctx, const uint8_t *frame, uint32_t len)
{
	/* NCI 2.0 RF_DEACTIVATE_NTF: [61 06 02 deact_type deact_reason] */
	if (ctx == NULL || frame == NULL || len < 5u ||
	    frame[0] != 0x61u || frame[1] != RWNFC_OID_RF_DEACTIVATE) {
		return;
	}
	uint8_t deact_type = frame[3];
	ctx->last_tag.valid = 0u;
	ctx->disc_pending = false;
	ctx->deact_count++;
	if (deact_type == RWNFC_DEACT_TYPE_IDLE) {
		ctx->polling = false;
	} else if (deact_type == RWNFC_DEACT_TYPE_DISCOVERY) {
		ctx->polling = true;
	}
}

static const char *
rwnfc_chip_name_str(uint32_t t)
{
	switch (t) {
	case RWNFC_CHIP_NXP_SN300: return "nxp-sn300";
	case RWNFC_CHIP_ST_ST21:   return "st-st21nfc";
	default:                   return "none";
	}
}

const char *
rwnfc_probe_ro_state(const struct rwnfc_probe_ro *pr, const struct rwnfc_bus_diag_ro *diag)
{
	if (pr == NULL) {
		return "unknown";
	}
	if (pr->ven_level != 0u) {
		if (pr->sn300_ack != 0u) {
			return "active_sn300";
		}
		if (pr->st21_ack != 0u) {
			return "active_st21";
		}
		if (pr->sda_level == 0u || pr->scl_level == 0u) {
			return "powered_bus_low";
		}
		return "powered_no_ack";
	}
	if (pr->sda_level != 0u && pr->scl_level != 0u) {
		return "standby_idle";
	}
	if (pr->sda_level != pr->scl_level) {
		return "standby_bus_asym";
	}
	/* Both SDA & SCL low while VEN=0: classify Island eGPIO ownership vs unpulled sleep vs rail-gated. */
	if (diag != NULL && diag->valid != 0u) {
		if ((pr->egpio_mask & 0x0fu) != 0u && (diag->egpio_ap_mask & 0x0fu) == 0u) {
			return "standby_egpio_island";
		}
		if ((diag->i2c_pull_mask & 0x03u) == 0u) {
			return "standby_unpulled";
		}
	}
	return "standby_rail_gated";
}

int
rwnfc_format_probe_ro(const struct rwnfc_probe_ro *pr, char *dst, size_t cap)
{
	if (pr == NULL || dst == NULL || cap < 64u) {
		return -EINVAL;
	}
	return snprintf(dst, cap,
	    "sda=%u scl=%u ven=%u clkreq=%u irq=%u egpio=%#x sn300_ack=%u st21_ack=%u hint=%s i2c_wr=%u",
	    pr->sda_level, pr->scl_level, pr->ven_level, pr->clkreq_level, pr->irq_level,
	    pr->egpio_mask, pr->sn300_ack, pr->st21_ack, rwnfc_chip_name_str(pr->chip_hint),
	    pr->i2c_writes);
}

int
rwnfc_format_probe_ro_diag(const struct rwnfc_probe_ro *pr, const struct rwnfc_bus_diag_ro *diag,
                           char *dst, size_t cap)
{
	if (pr == NULL || dst == NULL || cap < 64u) {
		return -EINVAL;
	}
	if (diag == NULL || diag->valid == 0u) {
		return rwnfc_format_probe_ro(pr, dst, cap);
	}
	return snprintf(dst, cap,
	    "sda=%u scl=%u ven=%u clkreq=%u irq=%u egpio=%#x sn300_ack=%u st21_ack=%u hint=%s i2c_wr=%u "
	    "egpio_ap=%#x i2c_pull=%#x ese_rst=%u state=%s",
	    pr->sda_level, pr->scl_level, pr->ven_level, pr->clkreq_level, pr->irq_level,
	    pr->egpio_mask, pr->sn300_ack, pr->st21_ack, rwnfc_chip_name_str(pr->chip_hint),
	    pr->i2c_writes, diag->egpio_ap_mask & 0x1fu, diag->i2c_pull_mask & 0x03u,
	    diag->ese_nreset_level ? 1u : 0u, rwnfc_probe_ro_state(pr, diag));
}

int
rwnfc_probe_ro(struct rwnfc_ctx *ctx, struct rwnfc_probe_ro *out)
{
	if (ctx == NULL || out == NULL) {
		return -EINVAL;
	}
	memset(out, 0, sizeof(*out));
	/* Strictly read-only: NEVER toggle VEN and NEVER issue an I2C write! */
	out->i2c_writes = 0u;
	out->sda_level = 1u;
	out->scl_level = 1u;
	if (ctx->ops.get_bus_lines != NULL) {
		bool sda = true, scl = true;
		uint32_t emask = 0u;
		ctx->ops.get_bus_lines(ctx->ops.cookie, &sda, &scl, &emask);
		out->sda_level = sda ? 1u : 0u;
		out->scl_level = scl ? 1u : 0u;
		out->egpio_mask = emask;
	}
	out->ven_level = (ctx->ops.get_ven != NULL) ?
	    (ctx->ops.get_ven(ctx->ops.cookie) ? 1u : 0u) :
	    (ctx->powered ? 1u : 0u);
	out->clkreq_level = (ctx->ops.get_clkreq != NULL && ctx->ops.get_clkreq(ctx->ops.cookie)) ? 1u : 0u;
	out->irq_level = (ctx->ops.get_irq != NULL && ctx->ops.get_irq(ctx->ops.cookie)) ? 1u : 0u;
	out->chip_hint = (uint32_t)ctx->chip_type;

	/* Only probe I2C read-address ACK if chip VEN is already high AND both I2C bus lines
	 * are pulled high (zero standby bus touches and zero clock-banging on unpowered rails). */
	if (out->ven_level != 0u && out->sda_level != 0u && out->scl_level != 0u &&
	    ctx->ops.i2c_probe_ro != NULL) {
		if (ctx->ops.i2c_probe_ro(ctx->ops.cookie, RWNFC_I2C_ADDR_SN300) == 0) {
			out->sn300_ack = 1u;
		}
		if (ctx->ops.i2c_probe_ro(ctx->ops.cookie, RWNFC_I2C_ADDR_ST21NFC) == 0) {
			out->st21_ack = 1u;
		}
		if (out->sn300_ack) {
			out->chip_hint = (uint32_t)RWNFC_CHIP_NXP_SN300;
		} else if (out->st21_ack) {
			out->chip_hint = (uint32_t)RWNFC_CHIP_ST_ST21;
		}
	}
	return 0;
}

int
rwnfc_probe_ro_diag(struct rwnfc_ctx *ctx, struct rwnfc_probe_ro *pr_out,
                    struct rwnfc_bus_diag_ro *diag_out)
{
	int rc = rwnfc_probe_ro(ctx, pr_out);
	if (rc != 0) {
		return rc;
	}
	if (diag_out != NULL) {
		memset(diag_out, 0, sizeof(*diag_out));
		if (ctx->ops.get_bus_diag != NULL) {
			ctx->ops.get_bus_diag(ctx->ops.cookie, diag_out);
			/* Hardware invariant: EGPIO_ENABLE (bit 12) is only meaningful on EGPIO_PRESENT pads. */
			diag_out->egpio_ap_mask &= (pr_out->egpio_mask & 0x1fu);
			diag_out->i2c_pull_mask &= 0x03u;
			diag_out->ese_nreset_level = diag_out->ese_nreset_level ? 1u : 0u;
		}
	}
	return 0;
}

int
rwnfc_xchg_cmd(struct rwnfc_ctx *ctx, const uint8_t *cmd, uint32_t cmd_len,
               uint8_t *rsp, uint32_t rsp_cap, uint32_t *rsp_len, uint32_t timeout_ms)
{
	if (ctx == NULL || !rwnfc_validate_frame(cmd, cmd_len) || rsp == NULL || rsp_cap < RWNFC_NCI_HDR_LEN) {
		return -EINVAL;
	}
	int rc = rwnfc_send_frame(ctx, cmd, cmd_len);
	if (rc != 0) {
		return rc;
	}
	uint8_t tx_mt = (uint8_t)(cmd[0] >> 5);
	bool tx_pbf = (cmd[0] & 0x10u) != 0u;
	uint8_t want_gid = cmd[0] & 0x0fu;
	uint8_t want_oid = cmd[1];

	for (uint32_t tries = 0u; tries < 8u; tries++) {
		uint32_t got = 0u;
		rc = rwnfc_recv_frame(ctx, rsp, rsp_cap, &got, timeout_ms);
		if (rc != 0) {
			return rc;
		}
		uint8_t mt = (uint8_t)(rsp[0] >> 5);
		uint8_t gid = rsp[0] & 0x0fu;
		uint8_t oid = rsp[1];
		bool match = false;
		if (tx_mt == RWNFC_NCI_MT_DATA) {
			if (tx_pbf) {
				/* Intermediate segmented TX (PBF=1) expects CORE_CONN_CREDITS_NTF (60 06) */
				match = (mt == RWNFC_NCI_MT_NTF && gid == RWNFC_NCI_GID_CORE &&
				         oid == RWNFC_OID_CORE_CONN_CREDITS);
			} else {
				match = (mt == RWNFC_NCI_MT_DATA && gid == want_gid);
			}
		} else {
			match = (mt == RWNFC_NCI_MT_RSP && gid == want_gid && oid == want_oid);
		}
		if (match) {
			if (rsp_len != NULL) {
				*rsp_len = got;
			}
			return 0;
		}
		/* Interleaved NTF: handle CORE_RESET / RF_INTF_ACTIVATED / RF_DEACTIVATE and enqueue */
		if (mt == RWNFC_NCI_MT_NTF) {
			if (gid == RWNFC_NCI_GID_CORE && oid == RWNFC_OID_CORE_RESET) {
				parse_core_reset_ntf(ctx, rsp, got);
			} else if (gid == RWNFC_NCI_GID_RF && oid == RWNFC_OID_RF_INTF_ACTIVATED) {
				struct rwnfc_tag_info tag;
				if (rwnfc_parse_rf_activated_ntf(rsp, got, &tag)) {
					tag.seq = ++ctx->tags_seen;
					ctx->last_tag = tag;
					if (got >= 9u) {
						ctx->max_data_payload = rsp[7];
						ctx->init_credits = rsp[8];
					}
				}
			} else if (gid == RWNFC_NCI_GID_RF && oid == RWNFC_OID_RF_DEACTIVATE) {
				rwnfc_handle_deactivate_ntf(ctx, rsp, got);
			}
		}
		(void)rwnfc_rxq_push(ctx, rsp, got);
	}
	return -ETIMEDOUT;
}

static int
try_probe_chip(struct rwnfc_ctx *ctx, enum rwnfc_chip_type chip, uint8_t addr)
{
	ctx->chip_type = chip;
	ctx->i2c_addr = addr;
	ctx->nci_version = 0u;
	ctx->mfr_id = 0u;
	ctx->mfr_info_len = 0u;

	int rc = rwnfc_hw_reset(ctx, chip);
	if (rc != 0) {
		return rc;
	}

	/* Drain any spontaneous power-on CORE_RESET_NTF if IRQ is already asserted */
	uint8_t frame[RWNFC_NCI_MAX_FRAME];
	uint32_t flen = 0u;
	if (ctx->ops.get_irq != NULL && ctx->ops.get_irq(ctx->ops.cookie)) {
		if (rwnfc_recv_frame(ctx, frame, sizeof(frame), &flen, 20u) == 0) {
			parse_core_reset_ntf(ctx, frame, flen);
		}
	}

	/* Send CORE_RESET_CMD (Keep Config = 0x00) */
	static const uint8_t core_reset_cmd[4] = { 0x20u, RWNFC_OID_CORE_RESET, 0x01u, 0x00u };
	uint32_t rx_before_reset = ctx->rx_frames;
	rc = rwnfc_xchg_cmd(ctx, core_reset_cmd, sizeof(core_reset_cmd), frame, sizeof(frame), &flen, 100u);
	if (rc != 0) {
		return rc;
	}
	if (flen < 4u || frame[3] != RWNFC_STATUS_OK) {
		return -EIO;
	}

	if (flen == 6u) {
		/* NCI 1.x CORE_RESET_RSP: [40 00 03 status nci_ver cfg_status] */
		ctx->nci_version = frame[4];
	} else {
		/*
		 * NCI 2.0+: CORE_RESET_CMD always triggers a fresh CORE_RESET_NTF [60 00 ...]
		 * after the 4-byte CORE_RESET_RSP. Consume it now (unless already delivered
		 * interleaved during rwnfc_xchg_cmd above) so it never leaks into rxq.
		 */
		if (ctx->rx_frames <= rx_before_reset + 1u) {
			uint32_t nlen = 0u;
			if (rwnfc_recv_frame(ctx, frame, sizeof(frame), &nlen, 100u) == 0) {
				parse_core_reset_ntf(ctx, frame, nlen);
			}
		}
		if (ctx->nci_version == 0u) {
			ctx->nci_version = 0x20u;
		}
	}

	/* Send CORE_INIT_CMD (NCI 2.0+: 2-byte Feature Enable 00 00; NCI 1.x: 0-byte payload) */
	uint8_t init_cmd[5];
	uint32_t init_len;
	if (ctx->nci_version >= 0x20u) {
		init_cmd[0] = 0x20u;
		init_cmd[1] = RWNFC_OID_CORE_INIT;
		init_cmd[2] = 0x02u;
		init_cmd[3] = 0x00u;
		init_cmd[4] = 0x00u;
		init_len = 5u;
	} else {
		init_cmd[0] = 0x20u;
		init_cmd[1] = RWNFC_OID_CORE_INIT;
		init_cmd[2] = 0x00u;
		init_len = 3u;
	}
	rc = rwnfc_xchg_cmd(ctx, init_cmd, init_len, frame, sizeof(frame), &flen, 150u);
	if (rc != 0 || flen < 12u || frame[3] != RWNFC_STATUS_OK) {
		return rc != 0 ? rc : -EIO;
	}
	ctx->nfcc_features = rd_le32(frame + 4u);
	/* NCI 2.0 CORE_INIT_RSP: status[3], feat[4..7], max_conns[8], rt_sz[9..10], max_ctrl_pkt[11] */
	ctx->max_ctrl_payload = (flen > 11u) ? frame[11] : 255u;
	ctx->nci_ready = true;
	ctx->last_err = 0;
	return 0;
}

int
rwnfc_auto_probe_and_init(struct rwnfc_ctx *ctx)
{
	if (ctx == NULL) {
		return -EINVAL;
	}
	ctx->probe_attempts++;
	/* 1. Try NXP SN300 at 0x28 first (nx789j-stock.dts: nq@28) */
	int rc = try_probe_chip(ctx, RWNFC_CHIP_NXP_SN300, RWNFC_I2C_ADDR_SN300);
	if (rc == 0) {
		return 0;
	}
	/* 2. Auto-fallback to ST ST21NFC / ST54J at 0x08 (nx789j-stock.dts: st21nfc@08).
	 * Per upstream Linux drivers/nfc/st21nfc.c (ST21NFC_PULSE_RESET), a cold-boot ST54J
	 * held in reset may be in Quick-Boot hibernation and require a double reset pulse to
	 * wake its I2C NCI interface; retry once on failure while keeping single-pulse fast path. */
	rc = try_probe_chip(ctx, RWNFC_CHIP_ST_ST21, RWNFC_I2C_ADDR_ST21NFC);
	if (rc == 0) {
		return 0;
	}
	rc = try_probe_chip(ctx, RWNFC_CHIP_ST_ST21, RWNFC_I2C_ADDR_ST21NFC);
	if (rc == 0) {
		return 0;
	}
	/* Neither SN300 nor ST21NFC answered: drive VEN low so pwr=0 (never leave chip powered). */
	(void)rwnfc_power_down(ctx);
	ctx->chip_type = RWNFC_CHIP_NONE;
	ctx->i2c_addr = 0u;
	ctx->nci_ready = false;
	ctx->last_err = -ENODEV;
	return -ENODEV;
}

static uint8_t
rwnfc_proto_select_iface(uint8_t proto, uint8_t *iface_out)
{
	switch (proto) {
	case RWNFC_PROTO_ISO_DEP:
		*iface_out = RWNFC_IFACE_ISO_DEP;
		return 4u;
	case RWNFC_PROTO_T2T:
	case RWNFC_PROTO_T3T:
		*iface_out = RWNFC_IFACE_FRAME;
		return 3u;
	case RWNFC_PROTO_T5T:
		*iface_out = RWNFC_IFACE_FRAME;
		return 2u;
	default:
		*iface_out = RWNFC_IFACE_FRAME;
		return 1u;
	}
}

static void
rwnfc_handle_discover_ntf(struct rwnfc_ctx *ctx, const uint8_t *frame, uint32_t len)
{
	/*
	 * NCI 2.0 Section 7.2.2 RF_DISCOVER_NTF (61 04):
	 *   body: [0]=RF_Disc_ID, [1]=RF_Protocol, [2]=RF_Tech_Mode,
	 *         [3]=Tech_Params_Len, [4..4+tlen-1]=Tech_Params, [4+tlen]=Ntf_Type
	 *   Ntf_Type: 0x00=Last, 0x01=Last(limit), 0x02=More to follow.
	 */
	if (ctx == NULL || frame == NULL || len < 8u ||
	    frame[0] != 0x61u || frame[1] != RWNFC_OID_RF_DISCOVER_SELECT) {
		return;
	}
	const uint8_t *p = frame + 3u;
	uint32_t plen = len - 3u;
	uint32_t tlen = p[3];
	if (4u + tlen >= plen) {
		return;
	}
	uint8_t disc_id = p[0];
	uint8_t proto = p[1];
	uint8_t ntf_type = p[4u + tlen];
	uint8_t iface = RWNFC_IFACE_FRAME;
	uint8_t prio = rwnfc_proto_select_iface(proto, &iface);

	if (!ctx->disc_pending || prio > ctx->disc_best_prio) {
		ctx->disc_pending = true;
		ctx->disc_best_id = disc_id;
		ctx->disc_best_proto = proto;
		ctx->disc_best_iface = iface;
		ctx->disc_best_prio = prio;
	}

	if (ntf_type != 0x02u && ctx->disc_pending) {
		uint8_t sel_cmd[6] = {
			0x21u, RWNFC_OID_RF_DISCOVER_SELECT, 0x03u,
			ctx->disc_best_id, ctx->disc_best_proto, ctx->disc_best_iface,
		};
		uint8_t rsp[RWNFC_NCI_MAX_FRAME];
		uint32_t rlen = 0u;
		ctx->disc_pending = false;
		(void)rwnfc_xchg_cmd(ctx, sel_cmd, sizeof(sel_cmd), rsp, sizeof(rsp), &rlen, 150u);
	}
}

int
rwnfc_start_discovery(struct rwnfc_ctx *ctx)
{
	if (ctx == NULL || !ctx->nci_ready) {
		return -ENODEV;
	}
	ctx->disc_pending = false;

	/* 1. RF_DISCOVER_MAP_CMD: try T2T+T3T+ISO-DEP+T5T, fallback to T2T+ISO-DEP if T5T/T3T unsupported */
	static const uint8_t map_full[] = {
		0x21u, RWNFC_OID_RF_DISCOVER_MAP, 13u,
		4u,
		RWNFC_PROTO_T2T,     0x01u, RWNFC_IFACE_FRAME,
		RWNFC_PROTO_T3T,     0x01u, RWNFC_IFACE_FRAME,
		RWNFC_PROTO_ISO_DEP, 0x01u, RWNFC_IFACE_ISO_DEP,
		RWNFC_PROTO_T5T,     0x01u, RWNFC_IFACE_FRAME,
	};
	static const uint8_t map_ab[] = {
		0x21u, RWNFC_OID_RF_DISCOVER_MAP, 7u,
		2u,
		RWNFC_PROTO_T2T,     0x01u, RWNFC_IFACE_FRAME,
		RWNFC_PROTO_ISO_DEP, 0x01u, RWNFC_IFACE_ISO_DEP,
	};
	uint8_t rsp[RWNFC_NCI_MAX_FRAME];
	uint32_t rlen = 0u;
	int rc = rwnfc_xchg_cmd(ctx, map_full, sizeof(map_full), rsp, sizeof(rsp), &rlen, 150u);
	if (rc != 0) {
		return rc;
	}
	if (rlen < 4u || rsp[3] != RWNFC_STATUS_OK) {
		rc = rwnfc_xchg_cmd(ctx, map_ab, sizeof(map_ab), rsp, sizeof(rsp), &rlen, 150u);
		if (rc != 0 || rlen < 4u || rsp[3] != RWNFC_STATUS_OK) {
			return rc != 0 ? rc : -EIO;
		}
	}

	/*
	 * 2. RF_DISCOVER_CMD: try full Poll [NFC-A, NFC-B, NFC-F, NFC-V]; if NFCC rejects NFC-V (0x06)
	 *    or NFC-F (0x02) with STATUS != OK, fall back to core ISO-14443 [NFC-A 0x00, NFC-B 0x01].
	 */
	static const uint8_t disc_full[] = {
		0x21u, RWNFC_OID_RF_DISCOVER, 9u,
		4u,
		RWNFC_TECH_A_PASSIVE_POLL, 1u,
		RWNFC_TECH_B_PASSIVE_POLL, 1u,
		RWNFC_TECH_F_PASSIVE_POLL, 1u,
		RWNFC_TECH_V_PASSIVE_POLL, 1u,
	};
	static const uint8_t disc_ab[] = {
		0x21u, RWNFC_OID_RF_DISCOVER, 5u,
		2u,
		RWNFC_TECH_A_PASSIVE_POLL, 1u,
		RWNFC_TECH_B_PASSIVE_POLL, 1u,
	};
	rc = rwnfc_xchg_cmd(ctx, disc_full, sizeof(disc_full), rsp, sizeof(rsp), &rlen, 150u);
	if (rc != 0) {
		return rc;
	}
	if (rlen < 4u || rsp[3] != RWNFC_STATUS_OK) {
		rc = rwnfc_xchg_cmd(ctx, disc_ab, sizeof(disc_ab), rsp, sizeof(rsp), &rlen, 150u);
		if (rc != 0 || rlen < 4u || rsp[3] != RWNFC_STATUS_OK) {
			return rc != 0 ? rc : -EIO;
		}
	}
	ctx->polling = true;
	return 0;
}

int
rwnfc_stop_discovery(struct rwnfc_ctx *ctx)
{
	if (ctx == NULL || !ctx->nci_ready) {
		return -ENODEV;
	}
	/* RF_DEACTIVATE_CMD (0x00 = Idle Mode) */
	static const uint8_t deact_cmd[4] = { 0x21u, RWNFC_OID_RF_DEACTIVATE, 0x01u, 0x00u };
	uint8_t rsp[RWNFC_NCI_MAX_FRAME];
	uint32_t rlen = 0u;
	int rc = rwnfc_xchg_cmd(ctx, deact_cmd, sizeof(deact_cmd), rsp, sizeof(rsp), &rlen, 150u);
	ctx->polling = false;
	ctx->disc_pending = false;
	return rc;
}

void
rwnfc_release_cleanup(struct rwnfc_ctx *ctx)
{
	if (ctx == NULL) {
		return;
	}
	if (ctx->polling && ctx->nci_ready) {
		(void)rwnfc_stop_discovery(ctx);
	}
	if (ctx->powered) {
		(void)rwnfc_power_down(ctx);
	}
}

int
rwnfc_poll_once(struct rwnfc_ctx *ctx, uint32_t timeout_ms)
{
	if (ctx == NULL || !ctx->nci_ready) {
		return -ENODEV;
	}
	uint8_t frame[RWNFC_NCI_MAX_FRAME];
	uint32_t flen = 0u;
	int rc = rwnfc_recv_frame(ctx, frame, sizeof(frame), &flen, timeout_ms);
	if (rc != 0) {
		return rc;
	}
	uint8_t mt = (uint8_t)(frame[0] >> 5);
	uint8_t gid = frame[0] & 0x0fu;
	uint8_t oid = frame[1];
	if (mt == RWNFC_NCI_MT_NTF && gid == RWNFC_NCI_GID_RF && oid == RWNFC_OID_RF_INTF_ACTIVATED) {
		struct rwnfc_tag_info tag;
		if (rwnfc_parse_rf_activated_ntf(frame, flen, &tag)) {
			tag.seq = ++ctx->tags_seen;
			ctx->last_tag = tag;
			if (flen >= 9u) {
				ctx->max_data_payload = frame[7];
				ctx->init_credits = frame[8];
			}
		}
	} else if (mt == RWNFC_NCI_MT_NTF && gid == RWNFC_NCI_GID_RF && oid == RWNFC_OID_RF_DEACTIVATE) {
		rwnfc_handle_deactivate_ntf(ctx, frame, flen);
	}
	(void)rwnfc_rxq_push(ctx, frame, flen);
	if (mt == RWNFC_NCI_MT_NTF && gid == RWNFC_NCI_GID_RF && oid == RWNFC_OID_RF_DISCOVER_SELECT) {
		rwnfc_handle_discover_ntf(ctx, frame, flen);
	}
	return 0;
}

const char *
rwnfc_mode_name(const struct rwnfc_ctx *ctx)
{
	if (ctx == NULL) {
		return "standby";
	}
	if (ctx->nci_ready) {
		return "active";
	}
	if (ctx->probe_attempts > 0u) {
		return "probed_none";
	}
	return "standby";
}

void
rwnfc_snapshot_info(struct rwnfc_ctx *ctx, struct rwnfc_info *out)
{
	if (ctx == NULL || out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	out->chip_type = (uint32_t)ctx->chip_type;
	out->i2c_addr = ctx->i2c_addr;
	out->powered = ctx->powered ? 1u : 0u;
	out->nci_ready = ctx->nci_ready ? 1u : 0u;
	out->polling = ctx->polling ? 1u : 0u;
	out->nci_version = ctx->nci_version;
	out->mfr_id = ctx->mfr_id;
	uint8_t mlen = ctx->mfr_info_len <= sizeof(out->mfr_info)
	                   ? ctx->mfr_info_len : (uint8_t)sizeof(out->mfr_info);
	out->mfr_info_len = mlen;
	if (mlen > 0u) {
		memcpy(out->mfr_info, ctx->mfr_info, mlen);
	}
	out->max_ctrl_payload = ctx->max_ctrl_payload;
	out->irq_level = (ctx->ops.get_irq != NULL && ctx->ops.get_irq(ctx->ops.cookie)) ? 1u : 0u;
	out->clkreq_level = (ctx->ops.get_clkreq != NULL && ctx->ops.get_clkreq(ctx->ops.cookie)) ? 1u : 0u;
	out->nfcc_features = ctx->nfcc_features;
	out->tx_frames = ctx->tx_frames;
	out->rx_frames = ctx->rx_frames;
	out->i2c_errors = ctx->i2c_errors;
	out->tags_seen = ctx->tags_seen;
	out->last_err = ctx->last_err;
}

/* ========================================================================== */
/* XNU Kernel Glue: SM8750 TLMM I2C (GPIO32/33) + GPIO34/35/75 + /dev/redwood-nfc */
/* ========================================================================== */

#ifdef KERNEL
#define NFC_GPIO_CFG(n)         (nfc_tlmm + 0x1000UL * (n))
#define NFC_GPIO_IO(n)          (nfc_tlmm + 0x1000UL * (n) + 4UL)
#define NFC_CFG_PULL_NONE       RWNFC_TLMM_CFG_PULL_NONE
#define NFC_CFG_PULL_DOWN       RWNFC_TLMM_CFG_PULL_DOWN
#define NFC_CFG_PULL_UP         RWNFC_TLMM_CFG_PULL_UP
#define NFC_CFG_OE              RWNFC_TLMM_CFG_OE
#define NFC_CFG_EGPIO_PRESENT   RWNFC_TLMM_CFG_EGPIO_PRESENT
#define NFC_CFG_EGPIO_ENABLE    RWNFC_TLMM_CFG_EGPIO_ENABLE
#define NFC_CFG_I2C_PULL        RWNFC_TLMM_CFG_I2C_PULL  /* SM8750 qcom,i2c_pull */
#define NFC_I2C_HALF_US         5u                       /* ~100 kHz open-drain */

enum {
	RWNFC_SAVED_SDA    = 0,
	RWNFC_SAVED_SCL    = 1,
	RWNFC_SAVED_VEN    = 2,
	RWNFC_SAVED_CLKREQ = 3,
	RWNFC_SAVED_IRQ    = 4,
	RWNFC_SAVED_COUNT  = 5
};

static LCK_GRP_DECLARE(rwnfc_lck_grp, "redwood-nfc");
static LCK_MTX_DECLARE(rwnfc_lock, &rwnfc_lck_grp);
static struct rwnfc_ctx rwnfc_kern;
static vm_offset_t nfc_tlmm;
static bool rwnfc_dev_ready;
static bool rwnfc_fd_owned;
static int rwnfc_wait_chan;
static bool rwnfc_leaving;
static bool rwnfc_saved_valid;
static bool rwnfc_bus_claimed;
static uint32_t rwnfc_saved_cfg[RWNFC_SAVED_COUNT];

static inline uint32_t
tlmm_rd(vm_offset_t a)
{
	return *(volatile uint32_t *)a;
}

static inline void
tlmm_wr(vm_offset_t a, uint32_t v)
{
	*(volatile uint32_t *)a = v;
	__asm__ volatile ("dsb sy" ::: "memory");
}

static void
tlmm_spin_us(uint32_t us)
{
	uint64_t until;
	nanoseconds_to_absolutetime((uint64_t)us * NSEC_PER_USEC, &until);
	until += mach_absolute_time();
	while (mach_absolute_time() < until) {
		__asm__ volatile ("yield" ::: "memory");
	}
}

static uint32_t
egpio_bit(unsigned pin)
{
	return (tlmm_rd(NFC_GPIO_CFG(pin)) & NFC_CFG_EGPIO_PRESENT) ?
	    (NFC_CFG_EGPIO_PRESENT | NFC_CFG_EGPIO_ENABLE) : 0u;
}

static void
k_nfc_capture_cold_cfg(void)
{
	if (nfc_tlmm == 0 || rwnfc_saved_valid) {
		return;
	}
	static const unsigned pins[RWNFC_SAVED_COUNT] = {
		RWNFC_PIN_SDA, RWNFC_PIN_SCL, RWNFC_PIN_VEN, RWNFC_PIN_CLKREQ, RWNFC_PIN_IRQ
	};
	for (unsigned i = 0u; i < RWNFC_SAVED_COUNT; i++) {
		rwnfc_saved_cfg[i] = tlmm_rd(NFC_GPIO_CFG(pins[i]));
	}
	rwnfc_saved_valid = true;
}

static bool
i2c_level(unsigned pin)
{
	return (tlmm_rd(NFC_GPIO_IO(pin)) & 1u) != 0u;
}

static void
k_nfc_bus_claim_active(void)
{
	if (nfc_tlmm == 0 || rwnfc_bus_claimed) {
		return;
	}
	k_nfc_capture_cold_cfg();
	/* Safely hand over QUP1 SE0 I2C (GPIO32/33) & control pads from Island eGPIO to APSS
	 * open-drain with internal qcom,i2c_pull BEFORE releasing VEN, and wait up to 200 us
	 * for cold-boot RC rise to V_IH so i2c_bus_recover() never bangs spurious clocks. */
	tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_SDA),
	    rwnfc_tlmm_i2c_line_cfg(rwnfc_saved_cfg[RWNFC_SAVED_SDA], true));
	tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_SCL),
	    rwnfc_tlmm_i2c_line_cfg(rwnfc_saved_cfg[RWNFC_SAVED_SCL], true));
	tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_CLKREQ),
	    rwnfc_tlmm_claim_apss_cfg(rwnfc_saved_cfg[RWNFC_SAVED_CLKREQ], NFC_CFG_PULL_NONE));
	tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_IRQ),
	    rwnfc_tlmm_claim_apss_cfg(rwnfc_saved_cfg[RWNFC_SAVED_IRQ], NFC_CFG_PULL_DOWN));
	for (uint32_t i = 0u; i < 40u && (!i2c_level(RWNFC_PIN_SDA) || !i2c_level(RWNFC_PIN_SCL)); i++) {
		tlmm_spin_us(NFC_I2C_HALF_US);
	}
	rwnfc_bus_claimed = true;
}

static void
k_nfc_bus_restore_standby(void)
{
	if (nfc_tlmm == 0 || !rwnfc_bus_claimed) {
		return;
	}
	/* Restore exact cold-boot TLMM pinmux (0 residual drift on probe failure/standby/quiesce),
	 * while keeping VEN IO driven LOW so an OE-enabled cold config can never re-assert VEN. */
	tlmm_wr(NFC_GPIO_IO(RWNFC_PIN_VEN), 0u);
	tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_SDA), rwnfc_saved_cfg[RWNFC_SAVED_SDA]);
	tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_SCL), rwnfc_saved_cfg[RWNFC_SAVED_SCL]);
	tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_CLKREQ), rwnfc_saved_cfg[RWNFC_SAVED_CLKREQ]);
	tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_IRQ), rwnfc_saved_cfg[RWNFC_SAVED_IRQ]);
	if ((rwnfc_saved_cfg[RWNFC_SAVED_VEN] & NFC_CFG_OE) == 0u) {
		tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_VEN), rwnfc_saved_cfg[RWNFC_SAVED_VEN]);
	} else {
		tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_VEN),
		    rwnfc_tlmm_claim_apss_cfg(rwnfc_saved_cfg[RWNFC_SAVED_VEN],
		        NFC_CFG_PULL_NONE | NFC_CFG_OE));
	}
	rwnfc_bus_claimed = false;
}

static void
i2c_line(unsigned pin, bool high)
{
	uint32_t orig_cfg;
	if (rwnfc_bus_claimed && (pin == RWNFC_PIN_SDA || pin == RWNFC_PIN_SCL)) {
		orig_cfg = rwnfc_saved_cfg[(pin == RWNFC_PIN_SDA) ? RWNFC_SAVED_SDA : RWNFC_SAVED_SCL];
	} else {
		orig_cfg = tlmm_rd(NFC_GPIO_CFG(pin));
	}
	if (!high) {
		tlmm_wr(NFC_GPIO_IO(pin), 0u);
	}
	tlmm_wr(NFC_GPIO_CFG(pin), rwnfc_tlmm_i2c_line_cfg(orig_cfg, high));
}

static bool
i2c_scl_high(void)
{
	i2c_line(RWNFC_PIN_SCL, true);
	for (uint32_t i = 0u; i < 200u && !i2c_level(RWNFC_PIN_SCL); i++) {
		tlmm_spin_us(NFC_I2C_HALF_US);
	}
	return i2c_level(RWNFC_PIN_SCL);
}

static void
i2c_start(void)
{
	i2c_line(RWNFC_PIN_SDA, true);
	(void)i2c_scl_high();
	tlmm_spin_us(NFC_I2C_HALF_US);
	i2c_line(RWNFC_PIN_SDA, false);
	tlmm_spin_us(NFC_I2C_HALF_US);
	i2c_line(RWNFC_PIN_SCL, false);
	tlmm_spin_us(NFC_I2C_HALF_US);
}

static void
i2c_stop(void)
{
	/* Ensure SCL is LOW before pulling SDA LOW so we never emit a spurious START condition. */
	i2c_line(RWNFC_PIN_SCL, false);
	tlmm_spin_us(NFC_I2C_HALF_US);
	i2c_line(RWNFC_PIN_SDA, false);
	tlmm_spin_us(NFC_I2C_HALF_US);
	(void)i2c_scl_high();
	tlmm_spin_us(NFC_I2C_HALF_US);
	i2c_line(RWNFC_PIN_SDA, true);
	tlmm_spin_us(NFC_I2C_HALF_US);
}

static void
i2c_bus_recover(void)
{
	i2c_line(RWNFC_PIN_SDA, true);
	i2c_line(RWNFC_PIN_SCL, true);
	tlmm_spin_us(NFC_I2C_HALF_US);
	/* Healthy idle bus (both SDA & SCL HIGH): do NOT emit clock pulses or a STOP glitch! */
	if (i2c_level(RWNFC_PIN_SDA) && i2c_level(RWNFC_PIN_SCL)) {
		return;
	}
	for (uint32_t n = 0u; n < 9u && !i2c_level(RWNFC_PIN_SDA); n++) {
		i2c_line(RWNFC_PIN_SCL, false);
		tlmm_spin_us(NFC_I2C_HALF_US);
		(void)i2c_scl_high();
		tlmm_spin_us(NFC_I2C_HALF_US);
	}
	i2c_stop();
}

static bool
i2c_put_byte(uint8_t b)
{
	for (int bit = 7; bit >= 0; bit--) {
		i2c_line(RWNFC_PIN_SDA, ((b >> bit) & 1u) != 0u);
		tlmm_spin_us(NFC_I2C_HALF_US);
		(void)i2c_scl_high();
		tlmm_spin_us(NFC_I2C_HALF_US);
		i2c_line(RWNFC_PIN_SCL, false);
	}
	i2c_line(RWNFC_PIN_SDA, true);
	tlmm_spin_us(NFC_I2C_HALF_US);
	(void)i2c_scl_high();
	bool ack = !i2c_level(RWNFC_PIN_SDA);
	tlmm_spin_us(NFC_I2C_HALF_US);
	i2c_line(RWNFC_PIN_SCL, false);
	return ack;
}

static uint8_t
i2c_get_byte(bool ack)
{
	uint8_t b = 0u;
	i2c_line(RWNFC_PIN_SDA, true);
	for (int bit = 7; bit >= 0; bit--) {
		tlmm_spin_us(NFC_I2C_HALF_US);
		(void)i2c_scl_high();
		if (i2c_level(RWNFC_PIN_SDA)) {
			b |= (uint8_t)(1u << bit);
		}
		tlmm_spin_us(NFC_I2C_HALF_US);
		i2c_line(RWNFC_PIN_SCL, false);
	}
	i2c_line(RWNFC_PIN_SDA, !ack);
	tlmm_spin_us(NFC_I2C_HALF_US);
	(void)i2c_scl_high();
	tlmm_spin_us(NFC_I2C_HALF_US);
	i2c_line(RWNFC_PIN_SCL, false);
	i2c_line(RWNFC_PIN_SDA, true);
	return b;
}

static int
k_nfc_i2c_write(void *c, uint8_t addr, const uint8_t *buf, uint32_t len)
{
	(void)c;
	if (nfc_tlmm == 0) {
		return -ENODEV;
	}
	/* Keep session-owned APSS open-drain pull-ups HIGH across NCI frames; only save/restore
	 * per-transfer if invoked outside an active k_nfc_set_ven(true) session. */
	bool temp_claim = !rwnfc_bus_claimed;
	uint32_t saved_sda = 0u, saved_scl = 0u;
	if (temp_claim) {
		saved_sda = tlmm_rd(NFC_GPIO_CFG(RWNFC_PIN_SDA));
		saved_scl = tlmm_rd(NFC_GPIO_CFG(RWNFC_PIN_SCL));
	}
	i2c_bus_recover();
	i2c_start();
	bool ok = i2c_put_byte((uint8_t)(addr << 1));
	for (uint32_t i = 0u; ok && i < len; i++) {
		ok = i2c_put_byte(buf[i]);
	}
	i2c_stop();
	if (temp_claim) {
		tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_SDA), saved_sda);
		tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_SCL), saved_scl);
	}
	return ok ? 0 : -EIO;
}

static int
k_nfc_i2c_read(void *c, uint8_t addr, uint8_t *buf, uint32_t len)
{
	(void)c;
	if (nfc_tlmm == 0) {
		return -ENODEV;
	}
	bool temp_claim = !rwnfc_bus_claimed;
	uint32_t saved_sda = 0u, saved_scl = 0u;
	if (temp_claim) {
		saved_sda = tlmm_rd(NFC_GPIO_CFG(RWNFC_PIN_SDA));
		saved_scl = tlmm_rd(NFC_GPIO_CFG(RWNFC_PIN_SCL));
	}
	i2c_bus_recover();
	i2c_start();
	bool ok = i2c_put_byte((uint8_t)((addr << 1) | 1u));
	if (ok) {
		for (uint32_t i = 0u; i < len; i++) {
			buf[i] = i2c_get_byte(i + 1u < len);
		}
	}
	i2c_stop();
	if (temp_claim) {
		tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_SDA), saved_sda);
		tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_SCL), saved_scl);
	}
	return ok ? 0 : -EIO;
}

static void
k_nfc_set_ven(void *c, bool high)
{
	(void)c;
	if (nfc_tlmm == 0) {
		return;
	}
	k_nfc_capture_cold_cfg();
	if (high) {
		k_nfc_bus_claim_active();
		tlmm_wr(NFC_GPIO_IO(RWNFC_PIN_VEN), 2u);
		tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_VEN),
		    rwnfc_tlmm_claim_apss_cfg(rwnfc_saved_cfg[RWNFC_SAVED_VEN],
		        NFC_CFG_PULL_NONE | NFC_CFG_OE));
	} else {
		tlmm_wr(NFC_GPIO_IO(RWNFC_PIN_VEN), 0u);
		tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_VEN),
		    rwnfc_tlmm_claim_apss_cfg(rwnfc_saved_cfg[RWNFC_SAVED_VEN],
		        NFC_CFG_PULL_NONE | NFC_CFG_OE));
		k_nfc_bus_restore_standby();
	}
}

static bool
k_nfc_get_irq(void *c)
{
	(void)c;
	if (nfc_tlmm == 0) {
		return false;
	}
	/* Strictly zero TLMM writes in standby / read-only sysctl; only enforce pinmux while powered. */
	if (rwnfc_kern.powered) {
		uint32_t cfg = tlmm_rd(NFC_GPIO_CFG(RWNFC_PIN_IRQ));
		uint32_t want = NFC_CFG_PULL_DOWN | egpio_bit(RWNFC_PIN_IRQ);
		uint32_t mask = 3u | (0xfu << 2) | NFC_CFG_OE | NFC_CFG_EGPIO_ENABLE;
		if ((cfg & mask) != (want & mask)) {
			tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_IRQ), want);
		}
	}
	return (tlmm_rd(NFC_GPIO_IO(RWNFC_PIN_IRQ)) & 1u) != 0u;
}

static int
k_nfc_i2c_probe_ro(void *c, uint8_t addr)
{
	(void)c;
	if (nfc_tlmm == 0) {
		return -ENODEV;
	}
	/* Strictly read-only address ACK probe: START + (addr<<1)|1, read 1 dummy byte w/ NACK, STOP. */
	bool temp_claim = !rwnfc_bus_claimed;
	uint32_t saved_sda = 0u, saved_scl = 0u;
	if (temp_claim) {
		saved_sda = tlmm_rd(NFC_GPIO_CFG(RWNFC_PIN_SDA));
		saved_scl = tlmm_rd(NFC_GPIO_CFG(RWNFC_PIN_SCL));
	}
	i2c_bus_recover();
	i2c_start();
	bool ok = i2c_put_byte((uint8_t)((addr << 1) | 1u));
	if (ok) {
		(void)i2c_get_byte(false);
	}
	i2c_stop();
	if (temp_claim) {
		tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_SDA), saved_sda);
		tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_SCL), saved_scl);
	}
	return ok ? 0 : -ENODEV;
}

static bool
k_nfc_get_ven(void *c)
{
	(void)c;
	if (nfc_tlmm == 0) {
		return false;
	}
	uint32_t cfg = tlmm_rd(NFC_GPIO_CFG(RWNFC_PIN_VEN));
	uint32_t io = tlmm_rd(NFC_GPIO_IO(RWNFC_PIN_VEN));
	return ((cfg & NFC_CFG_OE) != 0u) ? ((io & 2u) != 0u) : ((io & 1u) != 0u);
}

static void
k_nfc_get_bus_lines(void *c, bool *sda_high, bool *scl_high, uint32_t *egpio_mask)
{
	(void)c;
	if (nfc_tlmm == 0) {
		if (sda_high) *sda_high = false;
		if (scl_high) *scl_high = false;
		if (egpio_mask) *egpio_mask = 0u;
		return;
	}
	if (sda_high) *sda_high = (tlmm_rd(NFC_GPIO_IO(RWNFC_PIN_SDA)) & 1u) != 0u;
	if (scl_high) *scl_high = (tlmm_rd(NFC_GPIO_IO(RWNFC_PIN_SCL)) & 1u) != 0u;
	if (egpio_mask) {
		static const unsigned pins[5] = {
			RWNFC_PIN_SDA, RWNFC_PIN_SCL, RWNFC_PIN_VEN, RWNFC_PIN_CLKREQ, RWNFC_PIN_IRQ
		};
		uint32_t m = 0u;
		for (unsigned i = 0u; i < 5u; i++) {
			if ((tlmm_rd(NFC_GPIO_CFG(pins[i])) & NFC_CFG_EGPIO_PRESENT) != 0u) {
				m |= (1u << i);
			}
		}
		*egpio_mask = m;
	}
}

/* Strictly read-only TLMM register inspection (0 tlmm_wr, 0 I2C, 0 PMIC writes). */
static void
k_nfc_get_bus_diag(void *c, struct rwnfc_bus_diag_ro *diag_out)
{
	(void)c;
	if (diag_out == NULL) {
		return;
	}
	memset(diag_out, 0, sizeof(*diag_out));
	if (nfc_tlmm == 0) {
		return;
	}
	static const unsigned pins[5] = {
		RWNFC_PIN_SDA, RWNFC_PIN_SCL, RWNFC_PIN_VEN, RWNFC_PIN_CLKREQ, RWNFC_PIN_IRQ
	};
	uint32_t ap_mask = 0u;
	uint32_t pull_mask = 0u;
	for (unsigned i = 0u; i < 5u; i++) {
		uint32_t cfg = tlmm_rd(NFC_GPIO_CFG(pins[i]));
		if ((cfg & NFC_CFG_EGPIO_PRESENT) != 0u && (cfg & NFC_CFG_EGPIO_ENABLE) != 0u) {
			ap_mask |= (1u << i);
		}
		if (i < 2u && ((cfg & NFC_CFG_I2C_PULL) != 0u || (cfg & 3u) == NFC_CFG_PULL_UP)) {
			pull_mask |= (1u << i);
		}
	}
	diag_out->valid = 1u;
	diag_out->egpio_ap_mask = ap_mask;
	diag_out->i2c_pull_mask = pull_mask;
	diag_out->ese_nreset_level = (tlmm_rd(NFC_GPIO_IO(RWNFC_PIN_ESE_NRESET)) & 1u) != 0u ? 1u : 0u;
}

static bool
k_nfc_get_clkreq(void *c)
{
	(void)c;
	if (nfc_tlmm == 0) {
		return false;
	}
	/* Strictly zero TLMM writes in standby / read-only sysctl; only enforce pinmux while powered. */
	if (rwnfc_kern.powered) {
		uint32_t cfg = tlmm_rd(NFC_GPIO_CFG(RWNFC_PIN_CLKREQ));
		uint32_t want = NFC_CFG_PULL_NONE | egpio_bit(RWNFC_PIN_CLKREQ);
		uint32_t mask = 3u | (0xfu << 2) | NFC_CFG_OE | NFC_CFG_EGPIO_ENABLE;
		if ((cfg & mask) != (want & mask)) {
			tlmm_wr(NFC_GPIO_CFG(RWNFC_PIN_CLKREQ), want);
		}
	}
	return (tlmm_rd(NFC_GPIO_IO(RWNFC_PIN_CLKREQ)) & 1u) != 0u;
}

static void
k_nfc_delay_ms(void *c, uint32_t ms)
{
	(void)c;
	if (rwnfc_leaving || !ml_get_interrupts_enabled()) {
		tlmm_spin_us(ms * 1000u);
	} else {
		delay_for_interval(ms, NSEC_PER_MSEC);
	}
}

static const char *
chip_name(uint32_t chip)
{
	switch (chip) {
	case RWNFC_CHIP_NXP_SN300: return "nxp-sn300";
	case RWNFC_CHIP_ST_ST21:   return "st-st21nfc";
	default:                   return "none";
	}
}

static int
sysctl_nx789j_nfc_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
                        struct sysctl_req *req)
{
	struct rwnfc_info info;
	const char *mode;
	uint32_t probes;
	char buf[352];

	lck_mtx_lock(&rwnfc_lock);
	rwnfc_snapshot_info(&rwnfc_kern, &info);
	mode = rwnfc_mode_name(&rwnfc_kern);
	probes = rwnfc_kern.probe_attempts;
	lck_mtx_unlock(&rwnfc_lock);

	int len = snprintf(buf, sizeof(buf),
	    "chip=%s addr=%#x pwr=%u nci=%u poll=%u ver=%#x mfr=%#x max_ctrl=%u "
	    "irq=%u clkreq=%u feat=%#x tx=%u rx=%u i2c_err=%u tags=%u err=%d mode=%s probes=%u",
	    chip_name(info.chip_type), info.i2c_addr, info.powered, info.nci_ready, info.polling,
	    info.nci_version, info.mfr_id, info.max_ctrl_payload,
	    info.irq_level, info.clkreq_level, info.nfcc_features,
	    info.tx_frames, info.rx_frames, info.i2c_errors, info.tags_seen, info.last_err,
	    mode, probes);
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_nfc_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_nfc_stats, "A", "NX789J NFC (SN300/ST21NFC) NCI 2.0 telemetry (read-only)");

static int
sysctl_nx789j_nfc_probe(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
                        struct sysctl_req *req)
{
	struct rwnfc_probe_ro pr;
	struct rwnfc_bus_diag_ro diag;
	char buf[256];

	lck_mtx_lock(&rwnfc_lock);
	(void)rwnfc_probe_ro_diag(&rwnfc_kern, &pr, &diag);
	lck_mtx_unlock(&rwnfc_lock);

	int len = rwnfc_format_probe_ro_diag(&pr, &diag, buf, sizeof(buf));
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_nfc_probe, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_nfc_probe, "A", "NX789J NFC read-only hardware bus/GPIO probe (0 VEN toggles, 0 I2C writes)");

static int
sysctl_nx789j_nfc_ctl(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
                      struct sysctl_req *req)
{
	int val = 0;
	lck_mtx_lock(&rwnfc_lock);
	val = rwnfc_kern.polling ? 2 : (rwnfc_kern.nci_ready ? 1 : 0);
	lck_mtx_unlock(&rwnfc_lock);

	int err = sysctl_handle_int(oidp, &val, 0, req);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (!rwnfc_dev_ready || val < 0 || val > 2) {
		return EINVAL;
	}
	int rc = 0;
	lck_mtx_lock(&rwnfc_lock);
	if (val == 0) {
		rwnfc_release_cleanup(&rwnfc_kern);
		rwnfc_fd_owned = false;
		rc = 0;
	} else if (val == 1) {
		rc = rwnfc_auto_probe_and_init(&rwnfc_kern);
	} else {
		if (!rwnfc_kern.nci_ready) {
			rc = rwnfc_auto_probe_and_init(&rwnfc_kern);
		}
		if (rc == 0) {
			rc = rwnfc_start_discovery(&rwnfc_kern);
		}
	}
	lck_mtx_unlock(&rwnfc_lock);
	return rc < 0 ? -rc : 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_nfc_ctl, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    0, 0, sysctl_nx789j_nfc_ctl, "I", "NX789J NFC control (0=standby, 1=probe+NCI init, 2=RF poll)");

static int
rwnfc_open(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	return rwnfc_dev_ready ? 0 : ENXIO;
}

static int
rwnfc_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	/* Last handle closed (including SIGKILL): unconditionally stop RF polling & drop VEN (pwr=0). */
	lck_mtx_lock(&rwnfc_lock);
	if (rwnfc_fd_owned) {
		rwnfc_release_cleanup(&rwnfc_kern);
		rwnfc_fd_owned = false;
	}
	lck_mtx_unlock(&rwnfc_lock);
	return 0;
}

static int
rwnfc_read(__unused dev_t dev, struct uio *uio, int ioflag)
{
	struct rwnfc_nci_frame fr;
	int err = 0;

	lck_mtx_lock(&rwnfc_lock);
	for (;;) {
		if (rwnfc_rxq_pop(&rwnfc_kern, &fr)) {
			break;
		}
		if (rwnfc_kern.nci_ready && rwnfc_poll_once(&rwnfc_kern, 0u) == 0 &&
		    rwnfc_rxq_pop(&rwnfc_kern, &fr)) {
			break;
		}
		if (ioflag & IO_NDELAY) {
			lck_mtx_unlock(&rwnfc_lock);
			return EAGAIN;
		}
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 25 * NSEC_PER_MSEC };
		err = msleep(&rwnfc_wait_chan, &rwnfc_lock, PZERO | PCATCH, "redwood-nfc-r", &ts);
		if (err && err != EWOULDBLOCK) {
			lck_mtx_unlock(&rwnfc_lock);
			return err;
		}
	}
	lck_mtx_unlock(&rwnfc_lock);

	size_t want = (size_t)uio_resid(uio);
	if (want < fr.len) {
		return EMSGSIZE;
	}
	return uiomove((caddr_t)fr.data, (int)fr.len, uio);
}

static int
rwnfc_write(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	size_t len = (size_t)uio_resid(uio);
	if (len < RWNFC_NCI_HDR_LEN || len > RWNFC_NCI_MAX_FRAME) {
		return EMSGSIZE;
	}
	uint8_t buf[RWNFC_NCI_MAX_FRAME];
	int err = uiomove((caddr_t)buf, (int)len, uio);
	if (err != 0) {
		return err;
	}
	lck_mtx_lock(&rwnfc_lock);
	int rc = rwnfc_send_frame(&rwnfc_kern, buf, (uint32_t)len);
	if (rc == 0) {
		rwnfc_fd_owned = true;
	}
	lck_mtx_unlock(&rwnfc_lock);
	return rc < 0 ? -rc : 0;
}

static int
rwnfc_ioctl(__unused dev_t dev, u_long cmd, caddr_t data, __unused int fflag, __unused struct proc *p)
{
	if (!rwnfc_dev_ready) {
		return ENXIO;
	}
	int rc = 0;
	switch (cmd) {
	case RWNFC_IOC_GET_INFO:
		lck_mtx_lock(&rwnfc_lock);
		rwnfc_snapshot_info(&rwnfc_kern, (struct rwnfc_info *)(void *)data);
		lck_mtx_unlock(&rwnfc_lock);
		return 0;
	case RWNFC_IOC_POWER: {
		uint32_t on = *(uint32_t *)(void *)data;
		lck_mtx_lock(&rwnfc_lock);
		if (on) {
			rc = rwnfc_hw_reset(&rwnfc_kern, rwnfc_kern.chip_type);
			if (rc == 0) {
				rwnfc_fd_owned = true;
			}
		} else {
			rwnfc_release_cleanup(&rwnfc_kern);
			rwnfc_fd_owned = false;
			rc = 0;
		}
		lck_mtx_unlock(&rwnfc_lock);
		return rc < 0 ? -rc : 0;
	}
	case RWNFC_IOC_NCI_INIT:
		lck_mtx_lock(&rwnfc_lock);
		rc = rwnfc_auto_probe_and_init(&rwnfc_kern);
		if (rc == 0) {
			rwnfc_fd_owned = true;
		} else {
			rwnfc_fd_owned = false;
		}
		rwnfc_snapshot_info(&rwnfc_kern, (struct rwnfc_info *)(void *)data);
		lck_mtx_unlock(&rwnfc_lock);
		return rc < 0 ? -rc : 0;
	case RWNFC_IOC_DISCOVER: {
		uint32_t start = *(uint32_t *)(void *)data;
		lck_mtx_lock(&rwnfc_lock);
		rc = start ? rwnfc_start_discovery(&rwnfc_kern) : rwnfc_stop_discovery(&rwnfc_kern);
		if (start && rc == 0) {
			rwnfc_fd_owned = true;
		}
		lck_mtx_unlock(&rwnfc_lock);
		return rc < 0 ? -rc : 0;
	}
	case RWNFC_IOC_XCHG_NCI: {
		struct rwnfc_xchg *x = (struct rwnfc_xchg *)(void *)data;
		uint32_t out_len = 0u;
		uint32_t tmo = x->timeout_ms ? x->timeout_ms : 200u;
		if (tmo > 5000u) {
			tmo = 5000u;
		}
		lck_mtx_lock(&rwnfc_lock);
		rc = rwnfc_xchg_cmd(&rwnfc_kern, x->tx, x->tx_len, x->rx, sizeof(x->rx), &out_len, tmo);
		x->rx_len = (uint16_t)out_len;
		lck_mtx_unlock(&rwnfc_lock);
		return rc < 0 ? -rc : 0;
	}
	case RWNFC_IOC_GET_TAG:
		lck_mtx_lock(&rwnfc_lock);
		*(struct rwnfc_tag_info *)(void *)data = rwnfc_kern.last_tag;
		lck_mtx_unlock(&rwnfc_lock);
		return 0;
	case RWNFC_IOC_PROBE_RO:
		lck_mtx_lock(&rwnfc_lock);
		rc = rwnfc_probe_ro(&rwnfc_kern, (struct rwnfc_probe_ro *)(void *)data);
		lck_mtx_unlock(&rwnfc_lock);
		return rc < 0 ? -rc : 0;
	default:
		return ENOTTY;
	}
}

static const struct cdevsw rwnfc_cdevsw = {
	.d_open     = rwnfc_open,
	.d_close    = rwnfc_close,
	.d_read     = rwnfc_read,
	.d_write    = rwnfc_write,
	.d_ioctl    = rwnfc_ioctl,
	.d_stop     = eno_stop,
	.d_reset    = eno_reset,
	.d_select   = eno_select,
	.d_mmap     = eno_mmap,
	.d_strategy = eno_strat,
	.d_type     = 0,
};

void
redwood_nfc_init(void)
{
	if (!hakios_soc_is_sm8750()) {
		return;
	}
	nfc_tlmm = ml_io_map(RWNFC_TLMM_PHYS, RWNFC_TLMM_SIZE);
	if (nfc_tlmm == 0) {
		printf("redwood-nfc: failed to map SM8750 TLMM\n");
		return;
	}
	struct rwnfc_ops ops = {
		.cookie        = NULL,
		.i2c_write     = k_nfc_i2c_write,
		.i2c_read      = k_nfc_i2c_read,
		.set_ven       = k_nfc_set_ven,
		.get_irq       = k_nfc_get_irq,
		.get_clkreq    = k_nfc_get_clkreq,
		.delay_ms      = k_nfc_delay_ms,
		.i2c_probe_ro  = k_nfc_i2c_probe_ro,
		.get_ven       = k_nfc_get_ven,
		.get_bus_lines = k_nfc_get_bus_lines,
		.get_bus_diag  = k_nfc_get_bus_diag,
	};
	lck_mtx_lock(&rwnfc_lock);
	rwnfc_ctx_init(&rwnfc_kern, &ops);
	rwnfc_dev_ready = true;
	lck_mtx_unlock(&rwnfc_lock);

	int maj = cdevsw_add(-1, &rwnfc_cdevsw);
	if (maj >= 0) {
		(void)devfs_make_node(makedev(maj, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0600, "redwood-nfc");
	}
	/* Strictly passive standby at boot (zero I2C/GPIO writes unless nfc=1 or sysctl) */
	uint32_t auto_nfc = 0u;
	if (PE_parse_boot_argn("nfc", &auto_nfc, sizeof(auto_nfc)) && auto_nfc != 0u) {
		lck_mtx_lock(&rwnfc_lock);
		int rc = rwnfc_auto_probe_and_init(&rwnfc_kern);
		if (rc == 0 && auto_nfc >= 2u) {
			(void)rwnfc_start_discovery(&rwnfc_kern);
		}
		lck_mtx_unlock(&rwnfc_lock);
		printf("redwood-nfc: boot probe rc=%d chip=%s addr=%#x ver=%#x mfr=%#x\n",
		    rc, chip_name((uint32_t)rwnfc_kern.chip_type), rwnfc_kern.i2c_addr,
		    rwnfc_kern.nci_version, rwnfc_kern.mfr_id);
	} else {
		printf("redwood-nfc: /dev/redwood-nfc ready (standby, SN300 0x28 / ST21NFC 0x08 auto-probe)\n");
	}
}

void
redwood_nfc_quiesce(void)
{
	rwnfc_leaving = true;
	if (nfc_tlmm != 0 && (rwnfc_kern.powered || rwnfc_bus_claimed)) {
		k_nfc_set_ven(NULL, false);
		rwnfc_kern.powered = false;
		rwnfc_kern.nci_ready = false;
		rwnfc_kern.polling = false;
	}
}
#endif /* KERNEL */
