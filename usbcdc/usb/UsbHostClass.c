/* SPDX-License-Identifier: MIT */
/*
 * UsbHostClass.c -- Freestanding USB Host Class Driver Framework (UAC2 / HID / BOT-SCSI)
 * compiled directly into standalone libNx789jUsbCdc.a.
 *
 * Design guarantees:
 *   - Strictly gated behind usb_role != 0 (COM6/COM7 DEVICE mode is 100% untouched).
 *   - Freestanding, zero dynamic allocation, zero FP (FP_ARITH=0), zero 128-bit division.
 *   - Bounds-checked against malformed descriptors, truncated reports, and bad CSWs.
 */
#include "UsbHostClass.h"

#ifndef EPERM
#define EPERM       1
#endif
#ifndef EIO
#define EIO         5
#endif
#ifndef ENOMEM
#define ENOMEM      12
#endif
#ifndef ENODEV
#define ENODEV      19
#endif
#ifndef EINVAL
#define EINVAL      22
#endif
#ifndef EROFS
#define EROFS       30
#endif
#ifndef EAGAIN
#define EAGAIN      35
#endif
#ifndef ENOTSUP
#define ENOTSUP     45
#endif

static void
hc_zero(void *dst, size_t n)
{
	uint8_t *p = (uint8_t *)dst;
	for (size_t i = 0u; i < n; i++) {
		p[i] = 0u;
	}
}

static void
hc_copy(void *dst, const void *src, size_t n)
{
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;
	for (size_t i = 0u; i < n; i++) {
		d[i] = s[i];
	}
}

static inline uint16_t
rd_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t
rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t
rd_le64(const uint8_t *p)
{
	return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4u) << 32);
}

static inline uint32_t
rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint64_t
rd_be64(const uint8_t *p)
{
	return ((uint64_t)rd_be32(p) << 32) | (uint64_t)rd_be32(p + 4u);
}

static inline void
wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static inline void
wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline void
wr_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)((v >> 8) & 0xffu);
	p[1] = (uint8_t)(v & 0xffu);
}

static inline void
wr_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)((v >> 24) & 0xffu);
	p[1] = (uint8_t)((v >> 16) & 0xffu);
	p[2] = (uint8_t)((v >> 8) & 0xffu);
	p[3] = (uint8_t)(v & 0xffu);
}

static inline void
wr_be64(uint8_t *p, uint64_t v)
{
	wr_be32(p, (uint32_t)(v >> 32));
	wr_be32(p + 4u, (uint32_t)(v & 0xffffffffu));
}

static inline int
hc_require_host_role(struct qusb_hc_ctx *ctx)
{
	if (ctx == NULL) {
		return -EINVAL;
	}
	if (ctx->usb_role == 0u) {
		ctx->rejected_in_dev_mode++;
		return -EPERM; /* Protect COM6/COM7 DEVICE mode */
	}
	return 0;
}

/* ========================================================================== */
/* Unified Lifecycle & Composite Class Dispatcher                             */
/* ========================================================================== */

void
qusb_hc_init(struct qusb_hc_ctx *ctx, const struct qusb_hc_transport *xport)
{
	if (ctx == NULL) {
		return;
	}
	hc_zero(ctx, sizeof(*ctx));
	if (xport != NULL) {
		ctx->xport = *xport;
	}
	ctx->usb_role = 0u;            /* Strictly DEVICE (COM6/COM7) default */
	ctx->msc.allow_write = false;  /* Strictly read-only default */
	ctx->hid.gp_deadzone = 2048;   /* ~6.25% integer axial deadzone */
}

void
qusb_hc_set_role(struct qusb_hc_ctx *ctx, uint32_t usb_role)
{
	if (ctx == NULL) {
		return;
	}
	if (usb_role == 0u && ctx->usb_role != 0u) {
		qusb_hc_unbind_all(ctx);
	}
	ctx->usb_role = (usb_role != 0u) ? 1u : 0u;
}

void
qusb_hc_unbind_all(struct qusb_hc_ctx *ctx)
{
	if (ctx == NULL) {
		return;
	}
	hc_zero(&ctx->uac2, sizeof(ctx->uac2));
	hc_zero(&ctx->hid, sizeof(ctx->hid));
	hc_zero(&ctx->msc, sizeof(ctx->msc));
	ctx->msc.allow_write = false;
	ctx->hid.gp_deadzone = 2048;
	ctx->bound_mask = 0u;
}

int
qusb_hc_bind_config(struct qusb_hc_ctx *ctx, uint8_t slot, uint16_t vid, uint16_t pid,
                    const uint8_t *cfg_desc, uint16_t cfg_len)
{
	int rc = hc_require_host_role(ctx);
	if (rc != 0) {
		return rc;
	}
	if (cfg_desc == NULL || cfg_len < 9u) {
		return -EINVAL;
	}
	qusb_hc_unbind_all(ctx);

	if (qusb_uac2_parse_config(&ctx->uac2, slot, cfg_desc, cfg_len) == 0) {
		ctx->bound_mask |= QUSB_HC_BOUND_UAC2;
	}
	if (qusb_hid_parse_config(&ctx->hid, slot, vid, pid, cfg_desc, cfg_len) == 0) {
		ctx->bound_mask |= QUSB_HC_BOUND_HID;
	}
	if (qusb_msc_parse_config(&ctx->msc, slot, cfg_desc, cfg_len) == 0) {
		ctx->bound_mask |= QUSB_HC_BOUND_MSC;
	}
	return (ctx->bound_mask != 0u) ? 0 : -ENODEV;
}

/* ========================================================================== */
/* 1. UAC2 USB Audio Class 2.0 Implementation                                 */
/* ========================================================================== */

int
qusb_uac2_parse_config(struct qusb_uac2_dev *dev, uint8_t slot,
                       const uint8_t *cfg, uint16_t cfg_len)
{
	if (dev == NULL || cfg == NULL || cfg_len < 9u) {
		return -EINVAL;
	}
	hc_zero(dev, sizeof(*dev));
	dev->slot = slot;

	uint8_t cur_class = 0u;
	uint8_t cur_sub = 0u;
	uint8_t cur_proto = 0u;
	uint8_t cur_iface = 0u;
	uint8_t cur_alt = 0u;
	int cur_alt_idx = -1;
	bool found_ac = false;

	uint32_t off = 0u;
	while (off + 2u <= (uint32_t)cfg_len) {
		uint8_t blen = cfg[off];
		uint8_t btype = cfg[off + 1u];
		if (blen < 2u || off + (uint32_t)blen > (uint32_t)cfg_len) {
			break;
		}
		if (btype == QUSB_DESC_INTERFACE && blen >= 9u) {
			cur_iface = cfg[off + 2u];
			cur_alt = cfg[off + 3u];
			cur_class = cfg[off + 5u];
			cur_sub = cfg[off + 6u];
			cur_proto = cfg[off + 7u];
			cur_alt_idx = -1;

			if (cur_class == QUSB_CLASS_AUDIO && cur_sub == QUSB_AUD_SUBCLASS_AC &&
			    cur_proto == QUSB_AUD_PROTO_UAC2) {
				dev->ac_iface = cur_iface;
				found_ac = true;
			} else if (cur_class == QUSB_CLASS_AUDIO && cur_sub == QUSB_AUD_SUBCLASS_AS &&
			           cur_proto == QUSB_AUD_PROTO_UAC2 && cur_alt > 0u &&
			           dev->alt_count < QUSB_UAC2_MAX_ALTS) {
				cur_alt_idx = (int)dev->alt_count;
				dev->alt_count++;
				dev->alts[cur_alt_idx].iface_num = cur_iface;
				dev->alts[cur_alt_idx].alt_setting = cur_alt;
			}
		} else if (btype == QUSB_DESC_CS_INTERFACE && cur_class == QUSB_CLASS_AUDIO && blen >= 3u) {
			uint8_t subtype = cfg[off + 2u];
			if (cur_sub == QUSB_AUD_SUBCLASS_AC) {
				if (subtype == QUSB_UAC2_AC_CLOCK_SOURCE && blen >= 8u && dev->clock_source_id == 0u) {
					dev->clock_source_id = cfg[off + 3u];
				} else if (subtype == QUSB_UAC2_AC_CLOCK_SELECTOR && blen >= 7u &&
				           dev->clock_selector_id == 0u) {
					dev->clock_selector_id = cfg[off + 3u];
				} else if (subtype == QUSB_UAC2_AC_FEATURE_UNIT && blen >= 10u &&
				           dev->feature_unit_id == 0u) {
					dev->feature_unit_id = cfg[off + 3u];
					dev->fu_controls = cfg[off + 5u]; /* Master channel bmaControls(0) low byte */
				} else if (subtype == QUSB_UAC2_AC_OUTPUT_TERMINAL && blen >= 12u) {
					uint16_t ttype = rd_le16(cfg + off + 4u);
					if (ttype != QUSB_UAC_TERM_USB_STREAMING && dev->out_terminal_type == 0u) {
						dev->out_terminal_type = ttype;
					}
				} else if (subtype == QUSB_UAC2_AC_INPUT_TERMINAL && blen >= 17u) {
					uint16_t ttype = rd_le16(cfg + off + 4u);
					if (ttype != QUSB_UAC_TERM_USB_STREAMING && dev->in_terminal_type == 0u) {
						dev->in_terminal_type = ttype;
					}
				}
			} else if (cur_sub == QUSB_AUD_SUBCLASS_AS && cur_alt_idx >= 0) {
				struct qusb_uac2_alt *a = &dev->alts[cur_alt_idx];
				if (subtype == QUSB_UAC2_AS_GENERAL && blen >= 16u) {
					a->terminal_link = cfg[off + 3u];
					a->channels = cfg[off + 10u];
				} else if (subtype == QUSB_UAC2_AS_FORMAT_TYPE && blen >= 6u && cfg[off + 3u] == 1u) {
					a->subslot_bytes = cfg[off + 4u];
					a->bit_resolution = cfg[off + 5u];
				}
			}
		} else if (btype == QUSB_DESC_ENDPOINT && cur_class == QUSB_CLASS_AUDIO &&
		           cur_sub == QUSB_AUD_SUBCLASS_AS && cur_alt_idx >= 0 && blen >= 7u) {
			uint8_t ep = cfg[off + 2u];
			uint8_t attr = cfg[off + 3u];
			uint16_t mps = rd_le16(cfg + off + 4u) & 0x07ffu;
			uint8_t iv = cfg[off + 6u];
			if ((attr & 0x03u) == 0x01u) { /* Isochronous */
				struct qusb_uac2_alt *a = &dev->alts[cur_alt_idx];
				uint8_t usage = (attr >> 4) & 0x03u;
				if (usage == 0x01u && (ep & 0x80u) != 0u) {
					/* Explicit Async Feedback IN endpoint */
					a->fb_ep = ep;
				} else if (a->isoc_ep == 0u) {
					a->isoc_ep = ep;
					a->isoc_mps = mps;
					a->isoc_interval = iv;
					a->sync_type = (attr >> 2) & 0x03u;
				}
			}
		}
		off += (uint32_t)blen;
	}

	if (!found_ac || dev->alt_count == 0u) {
		return -ENODEV;
	}
	dev->bound = true;
	/* Select first valid playback alt-setting (OUT endpoint) by default */
	for (uint8_t i = 0u; i < dev->alt_count; i++) {
		if (dev->alts[i].isoc_ep != 0u && (dev->alts[i].isoc_ep & 0x80u) == 0u) {
			dev->active_play_alt = i;
			break;
		}
	}
	return 0;
}

int
qusb_uac2_set_sample_rate(struct qusb_hc_ctx *ctx, uint32_t rate_hz)
{
	int rc = hc_require_host_role(ctx);
	if (rc != 0) {
		return rc;
	}
	if (!ctx->uac2.bound || ctx->uac2.clock_source_id == 0u || ctx->xport.control_xfer == NULL) {
		return -ENODEV;
	}
	if (rate_hz < 8000u || rate_hz > 768000u) {
		return -EINVAL;
	}
	uint8_t payload[4];
	wr_le32(payload, rate_hz);
	uint16_t wValue = (uint16_t)(QUSB_UAC2_CS_SAM_FREQ_CTRL << 8);
	uint16_t wIndex = (uint16_t)(((uint16_t)ctx->uac2.clock_source_id << 8) | ctx->uac2.ac_iface);
	uint32_t act = 0u;
	rc = ctx->xport.control_xfer(ctx->xport.cookie, ctx->uac2.slot,
	    0x21u, QUSB_UAC2_REQ_CUR, wValue, wIndex, sizeof(payload), payload, &act);
	if (rc != 0) {
		return rc;
	}
	ctx->uac2.active_rate_hz = rate_hz;
	qusb_uac2_pacer_init(&ctx->uac2.pacer, rate_hz, true);
	return 0;
}

int
qusb_uac2_query_rate_ranges(struct qusb_hc_ctx *ctx)
{
	int rc = hc_require_host_role(ctx);
	if (rc != 0) {
		return rc;
	}
	if (!ctx->uac2.bound || ctx->uac2.clock_source_id == 0u || ctx->xport.control_xfer == NULL) {
		return -ENODEV;
	}
	uint8_t buf[2u + 12u * QUSB_UAC2_MAX_RATES];
	hc_zero(buf, sizeof(buf));
	uint16_t wValue = (uint16_t)(QUSB_UAC2_CS_SAM_FREQ_CTRL << 8);
	uint16_t wIndex = (uint16_t)(((uint16_t)ctx->uac2.clock_source_id << 8) | ctx->uac2.ac_iface);
	uint32_t act = 0u;
	rc = ctx->xport.control_xfer(ctx->xport.cookie, ctx->uac2.slot,
	    0xa1u, QUSB_UAC2_REQ_RANGE, wValue, wIndex, (uint16_t)sizeof(buf), buf, &act);
	if (rc != 0 || act < 2u) {
		return rc != 0 ? rc : -EIO;
	}
	uint16_t nr = rd_le16(buf);
	ctx->uac2.supported_rate_count = 0u;
	for (uint16_t i = 0u; i < nr && ctx->uac2.supported_rate_count < QUSB_UAC2_MAX_RATES; i++) {
		uint32_t pos = 2u + (uint32_t)i * 12u;
		if (pos + 12u > act) {
			break;
		}
		uint32_t rmin = rd_le32(buf + pos);
		uint32_t rmax = rd_le32(buf + pos + 4u);
		if (rmin >= 8000u && rmin <= 768000u) {
			ctx->uac2.supported_rates[ctx->uac2.supported_rate_count++] = rmin;
		}
		if (rmax > rmin && rmax <= 768000u && ctx->uac2.supported_rate_count < QUSB_UAC2_MAX_RATES) {
			ctx->uac2.supported_rates[ctx->uac2.supported_rate_count++] = rmax;
		}
	}
	return (ctx->uac2.supported_rate_count > 0u) ? 0 : -ENODEV;
}

int
qusb_uac2_set_mute(struct qusb_hc_ctx *ctx, bool mute)
{
	int rc = hc_require_host_role(ctx);
	if (rc != 0) {
		return rc;
	}
	if (!ctx->uac2.bound || ctx->uac2.feature_unit_id == 0u || ctx->xport.control_xfer == NULL) {
		return -ENODEV;
	}
	uint8_t val = mute ? 1u : 0u;
	uint16_t wValue = (uint16_t)(QUSB_UAC2_FU_MUTE_CTRL << 8); /* Master channel 0 */
	uint16_t wIndex = (uint16_t)(((uint16_t)ctx->uac2.feature_unit_id << 8) | ctx->uac2.ac_iface);
	uint32_t act = 0u;
	rc = ctx->xport.control_xfer(ctx->xport.cookie, ctx->uac2.slot,
	    0x21u, QUSB_UAC2_REQ_CUR, wValue, wIndex, 1u, &val, &act);
	if (rc == 0) {
		ctx->uac2.muted = mute;
	}
	return rc;
}

int
qusb_uac2_set_volume_q8_8(struct qusb_hc_ctx *ctx, int16_t vol_q8_8)
{
	int rc = hc_require_host_role(ctx);
	if (rc != 0) {
		return rc;
	}
	if (!ctx->uac2.bound || ctx->uac2.feature_unit_id == 0u || ctx->xport.control_xfer == NULL) {
		return -ENODEV;
	}
	uint8_t payload[2];
	wr_le16(payload, (uint16_t)vol_q8_8);
	uint16_t wValue = (uint16_t)(QUSB_UAC2_FU_VOLUME_CTRL << 8);
	uint16_t wIndex = (uint16_t)(((uint16_t)ctx->uac2.feature_unit_id << 8) | ctx->uac2.ac_iface);
	uint32_t act = 0u;
	rc = ctx->xport.control_xfer(ctx->xport.cookie, ctx->uac2.slot,
	    0x21u, QUSB_UAC2_REQ_CUR, wValue, wIndex, 2u, payload, &act);
	if (rc == 0) {
		ctx->uac2.volume_q8_8 = vol_q8_8;
	}
	return rc;
}

void
qusb_uac2_pacer_init(struct qusb_uac2_pacer *p, uint32_t rate_hz, bool high_speed)
{
	if (p == NULL) {
		return;
	}
	hc_zero(p, sizeof(*p));
	p->sample_rate_hz = rate_hz;
	p->uframes_per_sec = high_speed ? 8000u : 1000u;
}

void
qusb_uac2_pacer_update_feedback(struct qusb_uac2_pacer *p, const uint8_t *fb_bytes, uint32_t len)
{
	if (p == NULL || fb_bytes == NULL) {
		return;
	}
	uint32_t q16_16 = 0u;
	if (len >= 4u) {
		/* High-Speed UAC2 16.16 Q-format samples/uframe */
		q16_16 = rd_le32(fb_bytes);
	} else if (len == 3u) {
		/* Full-Speed 10.14 -> promote to 16.16 */
		uint32_t q10_14 = (uint32_t)fb_bytes[0] | ((uint32_t)fb_bytes[1] << 8) |
		                  ((uint32_t)fb_bytes[2] << 16);
		q16_16 = q10_14 << 2;
	}
	/* Sanity-clamp feedback within +/- 5% of nominal to reject corrupt packets */
	if (q16_16 > 0u && p->uframes_per_sec > 0u && p->sample_rate_hz > 0u) {
		uint64_t nominal = ((uint64_t)p->sample_rate_hz << 16) / p->uframes_per_sec;
		uint64_t margin = nominal / 20ULL;
		if ((uint64_t)q16_16 + margin >= nominal && (uint64_t)q16_16 <= nominal + margin) {
			p->feedback_q16_16 = q16_16;
		}
	}
}

uint32_t
qusb_uac2_pacer_next_samples(struct qusb_uac2_pacer *p)
{
	if (p == NULL || p->uframes_per_sec == 0u || p->sample_rate_hz == 0u) {
		return 0u;
	}
	if (p->feedback_q16_16 != 0u) {
		uint32_t whole = p->feedback_q16_16 >> 16;
		p->feedback_acc += (p->feedback_q16_16 & 0xffffu);
		if (p->feedback_acc >= 0x10000u) {
			p->feedback_acc -= 0x10000u;
			whole++;
		}
		return whole;
	}
	/* Pure integer Bresenham sample pacing: zero drift over 1s for 44.1/48/96/192/384kHz */
	uint32_t base = p->sample_rate_hz / p->uframes_per_sec;
	uint32_t rem = p->sample_rate_hz % p->uframes_per_sec;
	p->frac_acc += rem;
	if (p->frac_acc >= p->uframes_per_sec) {
		p->frac_acc -= p->uframes_per_sec;
		base++;
	}
	return base;
}

/* ========================================================================== */
/* 2. USB HID Class Implementation (Gamepad / Keyboard / Mouse)               */
/* ========================================================================== */

static enum qusb_gamepad_profile
detect_gamepad_profile(uint16_t vid, uint16_t pid)
{
	(void)pid;
	if (vid == 0x054cu) {
		return QUSB_GP_PROFILE_DUALSENSE;
	}
	if (vid == 0x045eu || vid == 0x0e6fu || vid == 0x24c6u) {
		return QUSB_GP_PROFILE_XBOX;
	}
	if (vid == 0x057eu) {
		return QUSB_GP_PROFILE_SWITCHPRO;
	}
	return QUSB_GP_PROFILE_GENERIC;
}

int
qusb_hid_parse_config(struct qusb_hid_dev *dev, uint8_t slot, uint16_t vid, uint16_t pid,
                      const uint8_t *cfg, uint16_t cfg_len)
{
	if (dev == NULL || cfg == NULL || cfg_len < 9u) {
		return -EINVAL;
	}
	hc_zero(dev, sizeof(*dev));
	dev->slot = slot;
	dev->vid = vid;
	dev->pid = pid;
	dev->gp_deadzone = 2048;

	bool in_hid = false;
	uint32_t off = 0u;
	while (off + 2u <= (uint32_t)cfg_len) {
		uint8_t blen = cfg[off];
		uint8_t btype = cfg[off + 1u];
		if (blen < 2u || off + (uint32_t)blen > (uint32_t)cfg_len) {
			break;
		}
		if (btype == QUSB_DESC_INTERFACE && blen >= 9u) {
			uint8_t cls = cfg[off + 5u];
			uint8_t sub = cfg[off + 6u];
			uint8_t proto = cfg[off + 7u];
			/* Standard HID OR Xbox vendor-specific XInput (class 0xFF, sub 0x5D, proto 0x01) */
			bool is_xinput = (cls == 0xffu && sub == 0x5du && proto == 0x01u);
			if (!dev->bound && (cls == QUSB_CLASS_HID || is_xinput)) {
				in_hid = true;
				dev->iface_num = cfg[off + 2u];
				dev->subclass = sub;
				dev->protocol = proto;
				if (is_xinput) {
					dev->kind = QUSB_HID_KIND_GAMEPAD;
					dev->gp_profile = QUSB_GP_PROFILE_XBOX;
				} else if (sub == QUSB_HID_SUBCLASS_BOOT && proto == QUSB_HID_PROTO_KEYBOARD) {
					dev->kind = QUSB_HID_KIND_KEYBOARD;
				} else if (sub == QUSB_HID_SUBCLASS_BOOT && proto == QUSB_HID_PROTO_MOUSE) {
					dev->kind = QUSB_HID_KIND_MOUSE;
				} else {
					dev->kind = QUSB_HID_KIND_GAMEPAD;
					dev->gp_profile = detect_gamepad_profile(vid, pid);
				}
			} else {
				in_hid = false;
			}
		} else if (in_hid && btype == QUSB_DESC_HID && blen >= 9u) {
			if (cfg[off + 6u] == QUSB_DESC_HID_REPORT) {
				dev->report_desc_len = rd_le16(cfg + off + 7u);
			}
		} else if (in_hid && btype == QUSB_DESC_ENDPOINT && blen >= 7u) {
			uint8_t ep = cfg[off + 2u];
			uint8_t attr = cfg[off + 3u];
			if ((attr & 0x03u) == 0x03u) { /* Interrupt */
				if ((ep & 0x80u) != 0u && dev->intr_in_ep == 0u) {
					dev->intr_in_ep = ep;
					dev->intr_in_mps = rd_le16(cfg + off + 4u) & 0x07ffu;
					dev->intr_interval = cfg[off + 6u];
					dev->bound = true;
				} else if ((ep & 0x80u) == 0u && dev->intr_out_ep == 0u) {
					dev->intr_out_ep = ep;
				}
			}
		}
		off += (uint32_t)blen;
	}
	return dev->bound ? 0 : -ENODEV;
}

int
qusb_hid_setup_device(struct qusb_hc_ctx *ctx, bool boot_protocol)
{
	int rc = hc_require_host_role(ctx);
	if (rc != 0) {
		return rc;
	}
	if (!ctx->hid.bound || ctx->xport.control_xfer == NULL) {
		return -ENODEV;
	}
	uint32_t act = 0u;
	/* SET_IDLE(0) so HID device only reports state changes */
	rc = ctx->xport.control_xfer(ctx->xport.cookie, ctx->hid.slot,
	    0x21u, QUSB_HID_REQ_SET_IDLE, 0u, ctx->hid.iface_num, 0u, NULL, &act);
	if (rc != 0) {
		return rc;
	}
	if (boot_protocol && ctx->hid.subclass == QUSB_HID_SUBCLASS_BOOT) {
		/* SET_PROTOCOL(0 = Boot Protocol) */
		rc = ctx->xport.control_xfer(ctx->xport.cookie, ctx->hid.slot,
		    0x21u, QUSB_HID_REQ_SET_PROTOCOL, 0u, ctx->hid.iface_num, 0u, NULL, &act);
		if (rc != 0) {
			return rc;
		}
	}
	return 0;
}

static int32_t
hid_item_s32(const uint8_t *p, uint8_t sz)
{
	if (sz == 1u) {
		return (int32_t)(int8_t)p[0];
	}
	if (sz == 2u) {
		return (int32_t)(int16_t)rd_le16(p);
	}
	if (sz == 4u) {
		return (int32_t)rd_le32(p);
	}
	return 0;
}

static uint32_t
hid_item_u32(const uint8_t *p, uint8_t sz)
{
	if (sz == 1u) {
		return (uint32_t)p[0];
	}
	if (sz == 2u) {
		return (uint32_t)rd_le16(p);
	}
	if (sz == 4u) {
		return rd_le32(p);
	}
	return 0u;
}

/* Compact HID 1.11 Report Descriptor Parser for arbitrary USB-C gamepads/mice/keyboards */
int
qusb_hid_parse_report_desc(struct qusb_hid_dev *dev, const uint8_t *rdesc, uint16_t rlen)
{
	if (dev == NULL || rdesc == NULL || rlen == 0u) {
		return -EINVAL;
	}
	dev->field_count = 0u;

	uint16_t usage_page = 0u;
	uint8_t  report_id = 0u;
	uint32_t report_size = 0u;
	uint32_t report_count = 0u;
	int32_t  logical_min = 0;
	int32_t  logical_max = 0;
	uint16_t bit_cursor = 0u;

	uint16_t local_usages[16];
	uint8_t  local_usage_n = 0u;
	uint16_t usage_min = 0u;
	uint16_t usage_max = 0u;
	bool     has_usage_range = false;

	uint32_t pos = 0u;
	while (pos < (uint32_t)rlen) {
		uint8_t b0 = rdesc[pos++];
		if (b0 == 0xfeu) { /* Long item */
			if (pos + 2u > (uint32_t)rlen) {
				break;
			}
			uint8_t dsz = rdesc[pos];
			if (pos + 2u + (uint32_t)dsz > (uint32_t)rlen) {
				break;
			}
			pos += 2u + (uint32_t)dsz;
			continue;
		}
		uint8_t sz = b0 & 0x03u;
		if (sz == 3u) {
			sz = 4u;
		}
		if (pos + (uint32_t)sz > (uint32_t)rlen) {
			break;
		}
		uint8_t itype = (b0 >> 2) & 0x03u;
		uint8_t itag = (b0 >> 4) & 0x0fu;
		const uint8_t *dp = rdesc + pos;
		pos += (uint32_t)sz;

		if (itype == 1u) { /* Global */
			switch (itag) {
			case 0x0u: usage_page = (uint16_t)hid_item_u32(dp, sz); break;
			case 0x1u: logical_min = hid_item_s32(dp, sz); break;
			case 0x2u: logical_max = hid_item_s32(dp, sz); break;
			case 0x7u: report_size = hid_item_u32(dp, sz); break;
			case 0x8u: report_id = (uint8_t)hid_item_u32(dp, sz); bit_cursor = 8u; break;
			case 0x9u: report_count = hid_item_u32(dp, sz); break;
			default: break;
			}
		} else if (itype == 2u) { /* Local */
			switch (itag) {
			case 0x0u:
				if (local_usage_n < 16u) {
					local_usages[local_usage_n++] = (uint16_t)hid_item_u32(dp, sz);
				}
				break;
			case 0x1u: usage_min = (uint16_t)hid_item_u32(dp, sz); has_usage_range = true; break;
			case 0x2u: usage_max = (uint16_t)hid_item_u32(dp, sz); has_usage_range = true; break;
			default: break;
			}
		} else if (itype == 0u) { /* Main */
			if (itag == 0x8u) { /* Input */
				uint32_t flags = hid_item_u32(dp, sz);
				bool is_const = (flags & 0x01u) != 0u;
				bool is_rel = (flags & 0x04u) != 0u;
				if (!is_const && report_size > 0u && report_size <= 32u) {
					uint32_t cap_cnt = (report_count <= 4096u) ? report_count : 4096u;
					for (uint32_t i = 0u; i < cap_cnt; i++) {
						if (dev->field_count < QUSB_HID_MAX_FIELDS) {
							struct qusb_hid_field *f = &dev->fields[dev->field_count++];
							f->usage_page = usage_page;
							if (has_usage_range) {
								uint32_t u = (uint32_t)usage_min + i;
								f->usage = (uint16_t)(u <= usage_max ? u : usage_max);
							} else if (i < local_usage_n) {
								f->usage = local_usages[i];
							} else if (local_usage_n > 0u) {
								f->usage = local_usages[local_usage_n - 1u];
							} else {
								f->usage = 0u;
							}
							f->bit_offset = bit_cursor;
							f->bit_size = (uint8_t)report_size;
							f->report_id = report_id;
							f->logical_min = logical_min;
							f->logical_max = logical_max;
							f->is_relative = is_rel;
							bit_cursor = (uint16_t)(bit_cursor + report_size);
						} else {
							uint32_t rem = cap_cnt - i;
							bit_cursor = (uint16_t)(bit_cursor + (rem * report_size));
							break;
						}
					}
				} else {
					uint32_t cap_cnt = (report_count <= 4096u) ? report_count : 4096u;
					uint32_t cap_sz = (report_size <= 1024u) ? report_size : 1024u;
					bit_cursor = (uint16_t)(bit_cursor + (cap_sz * cap_cnt));
				}
			} else if (itag == 0xau) { /* Collection */
				if (usage_page == 0x01u && local_usage_n > 0u) {
					if (local_usages[0] == 0x05u || local_usages[0] == 0x04u) {
						dev->kind = QUSB_HID_KIND_GAMEPAD;
					} else if (local_usages[0] == 0x06u) {
						dev->kind = QUSB_HID_KIND_KEYBOARD;
					} else if (local_usages[0] == 0x02u) {
						dev->kind = QUSB_HID_KIND_MOUSE;
					}
				}
			}
			local_usage_n = 0u;
			has_usage_range = false;
		}
	}
	return (dev->field_count > 0u) ? 0 : -ENODEV;
}

uint32_t
qusb_hid_decode_kbd(struct qusb_hid_dev *dev, const uint8_t *rep, uint32_t len,
                    struct qusb_hid_kbd_event *ev_out, uint32_t ev_cap)
{
	if (dev == NULL || rep == NULL || len < 8u || ev_out == NULL || ev_cap == 0u) {
		return 0u;
	}
	/* Ignore ErrorRollOver (0x01) */
	if (rep[2] == 0x01u && rep[3] == 0x01u) {
		return 0u;
	}
	uint32_t emitted = 0u;
	uint8_t mods = rep[0];

	/* 1. Emit releases for keys in prev_kbd_keys absent from rep[2..7] */
	for (uint32_t i = 0u; i < 6u && emitted < ev_cap; i++) {
		uint8_t oldk = dev->prev_kbd_keys[i];
		if (oldk == 0u) {
			continue;
		}
		bool still = false;
		for (uint32_t j = 0u; j < 6u; j++) {
			if (rep[2u + j] == oldk) {
				still = true;
				break;
			}
		}
		if (!still) {
			ev_out[emitted].modifiers = mods;
			ev_out[emitted].keycode = oldk;
			ev_out[emitted].pressed = false;
			emitted++;
		}
	}

	/* 2. Emit presses for new keys in rep[2..7] */
	for (uint32_t i = 0u; i < 6u && emitted < ev_cap; i++) {
		uint8_t newk = rep[2u + i];
		if (newk == 0u) {
			continue;
		}
		bool had = false;
		for (uint32_t j = 0u; j < 6u; j++) {
			if (dev->prev_kbd_keys[j] == newk) {
				had = true;
				break;
			}
		}
		if (!had) {
			ev_out[emitted].modifiers = mods;
			ev_out[emitted].keycode = newk;
			ev_out[emitted].pressed = true;
			emitted++;
		}
	}

	dev->prev_kbd_mods = mods;
	hc_copy(dev->prev_kbd_keys, rep + 2u, 6u);
	dev->reports_rx++;
	return emitted;
}

bool
qusb_hid_decode_mouse(struct qusb_hid_dev *dev, const uint8_t *rep, uint32_t len,
                      struct qusb_hid_mouse_state *out)
{
	if (dev == NULL || rep == NULL || len < 3u || out == NULL) {
		return false;
	}
	out->buttons = rep[0] & 0x1fu;
	out->dx = (int16_t)(int8_t)rep[1];
	out->dy = (int16_t)(int8_t)rep[2];
	out->wheel = (len >= 4u) ? (int8_t)rep[3] : 0;
	dev->last_mouse = *out;
	dev->reports_rx++;
	return true;
}

static int16_t
apply_deadzone(int16_t v, int16_t dz)
{
	if (dz <= 0) {
		return v;
	}
	if (v > -dz && v < dz) {
		return 0;
	}
	return v;
}

static int16_t
scale_u8_to_s16(uint8_t u)
{
	/* Map 0..255 -> -32768..32512 cleanly without FP */
	int32_t v = ((int32_t)u - 128) * 256;
	if (v < -32768) {
		return -32768;
	}
	if (v > 32767) {
		return 32767;
	}
	return (int16_t)v;
}

static uint16_t
hat_to_dpad_bits(uint8_t hat)
{
	switch (hat) {
	case 0u: return QUSB_GP_BTN_DPAD_UP;
	case 1u: return QUSB_GP_BTN_DPAD_UP | QUSB_GP_BTN_DPAD_RIGHT;
	case 2u: return QUSB_GP_BTN_DPAD_RIGHT;
	case 3u: return QUSB_GP_BTN_DPAD_DOWN | QUSB_GP_BTN_DPAD_RIGHT;
	case 4u: return QUSB_GP_BTN_DPAD_DOWN;
	case 5u: return QUSB_GP_BTN_DPAD_DOWN | QUSB_GP_BTN_DPAD_LEFT;
	case 6u: return QUSB_GP_BTN_DPAD_LEFT;
	case 7u: return QUSB_GP_BTN_DPAD_UP | QUSB_GP_BTN_DPAD_LEFT;
	default: return 0u;
	}
}

static uint32_t
extract_bits_le(const uint8_t *buf, uint32_t len, uint16_t bit_off, uint8_t bit_sz)
{
	if (bit_sz == 0u || bit_sz > 32u || (uint64_t)bit_off + (uint64_t)bit_sz > (uint64_t)len * 8ULL) {
		return 0u;
	}
	uint32_t val = 0u;
	for (uint8_t i = 0u; i < bit_sz; i++) {
		uint32_t b = (uint32_t)bit_off + i;
		if ((buf[b >> 3] & (1u << (b & 7u))) != 0u) {
			val |= (1u << i);
		}
	}
	return val;
}

bool
qusb_hid_decode_gamepad(struct qusb_hid_dev *dev, const uint8_t *rep, uint32_t len,
                        struct qusb_gamepad_state *out)
{
	if (dev == NULL || rep == NULL || len < 6u || out == NULL) {
		return false;
	}
	hc_zero(out, sizeof(*out));
	out->hat = 8u; /* Centered */

	if (dev->gp_profile == QUSB_GP_PROFILE_XBOX && len >= 14u && rep[0] == 0x00u && rep[1] >= 0x14u) {
		/* Standard Xbox 360 / XInput 20-byte USB report */
		uint8_t b2 = rep[2];
		uint8_t b3 = rep[3];
		if (b2 & 0x01u) out->buttons |= QUSB_GP_BTN_DPAD_UP;
		if (b2 & 0x02u) out->buttons |= QUSB_GP_BTN_DPAD_DOWN;
		if (b2 & 0x04u) out->buttons |= QUSB_GP_BTN_DPAD_LEFT;
		if (b2 & 0x08u) out->buttons |= QUSB_GP_BTN_DPAD_RIGHT;
		if (b2 & 0x10u) out->buttons |= QUSB_GP_BTN_START;
		if (b2 & 0x20u) out->buttons |= QUSB_GP_BTN_SELECT;
		if (b2 & 0x40u) out->buttons |= QUSB_GP_BTN_L3;
		if (b2 & 0x80u) out->buttons |= QUSB_GP_BTN_R3;
		if (b3 & 0x01u) out->buttons |= QUSB_GP_BTN_L1;
		if (b3 & 0x02u) out->buttons |= QUSB_GP_BTN_R1;
		if (b3 & 0x04u) out->buttons |= QUSB_GP_BTN_HOME;
		if (b3 & 0x10u) out->buttons |= QUSB_GP_BTN_A;
		if (b3 & 0x20u) out->buttons |= QUSB_GP_BTN_B;
		if (b3 & 0x40u) out->buttons |= QUSB_GP_BTN_X;
		if (b3 & 0x80u) out->buttons |= QUSB_GP_BTN_Y;
		out->l2 = (uint16_t)rep[4] * 257u;
		out->r2 = (uint16_t)rep[5] * 257u;
		out->lx = apply_deadzone((int16_t)rd_le16(rep + 6u), dev->gp_deadzone);
		out->ly = apply_deadzone((int16_t)rd_le16(rep + 8u), dev->gp_deadzone);
		out->rx = apply_deadzone((int16_t)rd_le16(rep + 10u), dev->gp_deadzone);
		out->ry = apply_deadzone((int16_t)rd_le16(rep + 12u), dev->gp_deadzone);
	} else if (dev->gp_profile == QUSB_GP_PROFILE_DUALSENSE && len >= 10u && rep[0] == 0x01u) {
		/* Sony DualSense (0x054C:0x0CE6) USB Report ID 0x01 */
		out->lx = apply_deadzone(scale_u8_to_s16(rep[1]), dev->gp_deadzone);
		out->ly = apply_deadzone(scale_u8_to_s16(rep[2]), dev->gp_deadzone);
		out->rx = apply_deadzone(scale_u8_to_s16(rep[3]), dev->gp_deadzone);
		out->ry = apply_deadzone(scale_u8_to_s16(rep[4]), dev->gp_deadzone);
		out->l2 = (uint16_t)rep[5] * 257u;
		out->r2 = (uint16_t)rep[6] * 257u;
		out->hat = rep[8] & 0x0fu;
		out->buttons |= hat_to_dpad_bits(out->hat);
		if (rep[8] & 0x10u) out->buttons |= QUSB_GP_BTN_X;      /* Square */
		if (rep[8] & 0x20u) out->buttons |= QUSB_GP_BTN_A;      /* Cross */
		if (rep[8] & 0x40u) out->buttons |= QUSB_GP_BTN_B;      /* Circle */
		if (rep[8] & 0x80u) out->buttons |= QUSB_GP_BTN_Y;      /* Triangle */
		if (rep[9] & 0x01u) out->buttons |= QUSB_GP_BTN_L1;
		if (rep[9] & 0x02u) out->buttons |= QUSB_GP_BTN_R1;
		if (rep[9] & 0x10u) out->buttons |= QUSB_GP_BTN_SELECT; /* Create */
		if (rep[9] & 0x20u) out->buttons |= QUSB_GP_BTN_START;  /* Options */
		if (rep[9] & 0x40u) out->buttons |= QUSB_GP_BTN_L3;
		if (rep[9] & 0x80u) out->buttons |= QUSB_GP_BTN_R3;
		if (len >= 11u && (rep[10] & 0x01u)) out->buttons |= QUSB_GP_BTN_HOME;
	} else if (dev->field_count > 0u) {
		/* Dynamic HID Report Descriptor field decoding */
		for (uint8_t i = 0u; i < dev->field_count; i++) {
			const struct qusb_hid_field *f = &dev->fields[i];
			if (f->report_id != 0u && rep[0] != f->report_id) {
				continue;
			}
			uint32_t raw = extract_bits_le(rep, len, f->bit_offset, f->bit_size);
			if (f->usage_page == 0x09u && f->usage >= 1u && f->usage <= 12u) {
				if (raw != 0u) {
					out->buttons |= (uint16_t)(1u << (f->usage - 1u));
				}
			} else if (f->usage_page == 0x01u) {
				int16_t axis = (f->bit_size == 8u) ? scale_u8_to_s16((uint8_t)raw) :
				               (int16_t)(raw & 0xffffu);
				switch (f->usage) {
				case 0x30u: out->lx = apply_deadzone(axis, dev->gp_deadzone); break;
				case 0x31u: out->ly = apply_deadzone(axis, dev->gp_deadzone); break;
				case 0x32u: out->rx = apply_deadzone(axis, dev->gp_deadzone); break;
				case 0x35u: out->ry = apply_deadzone(axis, dev->gp_deadzone); break;
				case 0x39u:
					out->hat = (uint8_t)(raw & 0x0fu);
					out->buttons |= hat_to_dpad_bits(out->hat);
					break;
				default: break;
				}
			}
		}
	} else {
		/* Generic 8-byte USB HID Gamepad fallback: [LX LY RX RY hat+btn0..3 btn4..11] */
		out->lx = apply_deadzone(scale_u8_to_s16(rep[0]), dev->gp_deadzone);
		out->ly = apply_deadzone(scale_u8_to_s16(rep[1]), dev->gp_deadzone);
		out->rx = apply_deadzone(scale_u8_to_s16(rep[2]), dev->gp_deadzone);
		out->ry = apply_deadzone(scale_u8_to_s16(rep[3]), dev->gp_deadzone);
		out->hat = rep[4] & 0x0fu;
		out->buttons |= hat_to_dpad_bits(out->hat);
		out->buttons |= (uint16_t)((rep[4] >> 4) & 0x0fu);
		out->buttons |= (uint16_t)(((uint16_t)rep[5] & 0x3fu) << 4);
	}

	dev->last_gamepad = *out;
	dev->reports_rx++;
	return true;
}

/* ========================================================================== */
/* 3. USB Mass Storage BOT + SCSI + MBR/GPT Implementation                    */
/* ========================================================================== */

int
qusb_msc_parse_config(struct qusb_msc_dev *dev, uint8_t slot,
                      const uint8_t *cfg, uint16_t cfg_len)
{
	if (dev == NULL || cfg == NULL || cfg_len < 9u) {
		return -EINVAL;
	}
	hc_zero(dev, sizeof(*dev));
	dev->slot = slot;
	dev->allow_write = false; /* Default read-only safety */

	bool in_msc = false;
	uint32_t off = 0u;
	while (off + 2u <= (uint32_t)cfg_len) {
		uint8_t blen = cfg[off];
		uint8_t btype = cfg[off + 1u];
		if (blen < 2u || off + (uint32_t)blen > (uint32_t)cfg_len) {
			break;
		}
		if (btype == QUSB_DESC_INTERFACE && blen >= 9u) {
			if (!dev->bound && cfg[off + 5u] == QUSB_CLASS_MSC &&
			    cfg[off + 6u] == QUSB_MSC_SUBCLASS_SCSI &&
			    cfg[off + 7u] == QUSB_MSC_PROTO_BOT) {
				in_msc = true;
				dev->iface_num = cfg[off + 2u];
			} else {
				in_msc = false;
			}
		} else if (in_msc && btype == QUSB_DESC_ENDPOINT && blen >= 7u) {
			uint8_t ep = cfg[off + 2u];
			uint8_t attr = cfg[off + 3u];
			if ((attr & 0x03u) == 0x02u) { /* Bulk */
				if ((ep & 0x80u) != 0u) {
					dev->bulk_in_ep = ep;
				} else {
					dev->bulk_out_ep = ep;
				}
				dev->bulk_mps = rd_le16(cfg + off + 4u) & 0x07ffu;
			}
			if (dev->bulk_in_ep != 0u && dev->bulk_out_ep != 0u) {
				dev->bound = true;
			}
		}
		off += (uint32_t)blen;
	}
	return dev->bound ? 0 : -ENODEV;
}

int
qusb_msc_bot_reset_recovery(struct qusb_hc_ctx *ctx)
{
	int rc = hc_require_host_role(ctx);
	if (rc != 0) {
		return rc;
	}
	if (!ctx->msc.bound || ctx->xport.control_xfer == NULL) {
		return -ENODEV;
	}
	uint32_t act = 0u;
	rc = ctx->xport.control_xfer(ctx->xport.cookie, ctx->msc.slot,
	    0x21u, QUSB_MSC_REQ_BOMSR, 0u, ctx->msc.iface_num, 0u, NULL, &act);
	if (ctx->xport.clear_halt != NULL) {
		(void)ctx->xport.clear_halt(ctx->xport.cookie, ctx->msc.slot, ctx->msc.bulk_in_ep);
		(void)ctx->xport.clear_halt(ctx->xport.cookie, ctx->msc.slot, ctx->msc.bulk_out_ep);
	}
	ctx->msc.bot_resets++;
	return rc;
}

static int
msc_bot_exec(struct qusb_hc_ctx *ctx, const uint8_t *cdb, uint8_t cdb_len,
             bool dir_in, void *data, uint32_t data_len, uint8_t *csw_status_out)
{
	if (ctx->xport.bulk_xfer == NULL || cdb == NULL || cdb_len == 0u || cdb_len > 16u) {
		return -EINVAL;
	}
	uint32_t tag = ++ctx->msc.cbw_tag;
	uint8_t cbw[31];
	hc_zero(cbw, sizeof(cbw));
	wr_le32(cbw + 0u, QUSB_MSC_CBW_SIG);
	wr_le32(cbw + 4u, tag);
	wr_le32(cbw + 8u, data_len);
	cbw[12] = dir_in ? 0x80u : 0x00u;
	cbw[13] = ctx->msc.active_lun & 0x0fu;
	cbw[14] = cdb_len;
	hc_copy(cbw + 15u, cdb, cdb_len);

	uint32_t act = 0u;
	int rc = ctx->xport.bulk_xfer(ctx->xport.cookie, ctx->msc.slot,
	    ctx->msc.bulk_out_ep, false, cbw, sizeof(cbw), &act);
	if (rc != 0 || act != sizeof(cbw)) {
		(void)qusb_msc_bot_reset_recovery(ctx);
		return -EIO;
	}

	if (data_len > 0u && data != NULL) {
		uint8_t ep = dir_in ? ctx->msc.bulk_in_ep : ctx->msc.bulk_out_ep;
		rc = ctx->xport.bulk_xfer(ctx->xport.cookie, ctx->msc.slot, ep, dir_in, data, data_len, &act);
		if (rc != 0) {
			if (ctx->xport.clear_halt != NULL) {
				(void)ctx->xport.clear_halt(ctx->xport.cookie, ctx->msc.slot, ep);
			}
		}
	}

	uint8_t csw[13];
	hc_zero(csw, sizeof(csw));
	rc = ctx->xport.bulk_xfer(ctx->xport.cookie, ctx->msc.slot,
	    ctx->msc.bulk_in_ep, true, csw, sizeof(csw), &act);
	if (rc != 0 || act != sizeof(csw) ||
	    rd_le32(csw + 0u) != QUSB_MSC_CSW_SIG || rd_le32(csw + 4u) != tag) {
		(void)qusb_msc_bot_reset_recovery(ctx);
		return -EIO;
	}
	uint8_t st = csw[12];
	if (csw_status_out != NULL) {
		*csw_status_out = st;
	}
	if (st == QUSB_MSC_CSW_PHASE_ERR) {
		(void)qusb_msc_bot_reset_recovery(ctx);
		return -EIO;
	}
	return (st == QUSB_MSC_CSW_PASS) ? 0 : -EAGAIN;
}

static int
msc_request_sense(struct qusb_hc_ctx *ctx)
{
	uint8_t cdb[6];
	uint8_t sense[18];
	uint8_t st = 0u;
	hc_zero(cdb, sizeof(cdb));
	hc_zero(sense, sizeof(sense));
	cdb[0] = QUSB_SCSI_REQUEST_SENSE;
	cdb[4] = sizeof(sense);
	int rc = msc_bot_exec(ctx, cdb, sizeof(cdb), true, sense, sizeof(sense), &st);
	if (rc == 0) {
		ctx->msc.last_sense.sense_key = sense[2] & 0x0fu;
		ctx->msc.last_sense.asc = sense[12];
		ctx->msc.last_sense.ascq = sense[13];
	}
	return rc;
}

static void
trim_scsi_ascii(char *dst, const uint8_t *src, size_t n)
{
	size_t end = n;
	while (end > 0u && (src[end - 1u] == ' ' || src[end - 1u] == 0u)) {
		end--;
	}
	for (size_t i = 0u; i < end; i++) {
		uint8_t c = src[i];
		dst[i] = (c >= 0x20u && c <= 0x7eu) ? (char)c : ' ';
	}
	dst[end] = '\0';
}

int
qusb_msc_probe(struct qusb_hc_ctx *ctx)
{
	int rc = hc_require_host_role(ctx);
	if (rc != 0) {
		return rc;
	}
	if (!ctx->msc.bound) {
		return -ENODEV;
	}
	/* 1. GET_MAX_LUN (optional per BOT spec: stall implies single LUN 0) */
	if (ctx->xport.control_xfer != NULL) {
		uint8_t max_lun = 0u;
		uint32_t act = 0u;
		if (ctx->xport.control_xfer(ctx->xport.cookie, ctx->msc.slot,
		        0xa1u, QUSB_MSC_REQ_GET_MAX_LUN, 0u, ctx->msc.iface_num, 1u, &max_lun, &act) == 0 &&
		    act >= 1u && max_lun <= 15u) {
			ctx->msc.max_lun = max_lun;
		} else {
			ctx->msc.max_lun = 0u;
		}
	}

	/* 2. SCSI INQUIRY (36 bytes) */
	uint8_t inq_cdb[6];
	uint8_t inq[36];
	uint8_t st = 0u;
	hc_zero(inq_cdb, sizeof(inq_cdb));
	hc_zero(inq, sizeof(inq));
	inq_cdb[0] = QUSB_SCSI_INQUIRY;
	inq_cdb[4] = sizeof(inq);
	rc = msc_bot_exec(ctx, inq_cdb, sizeof(inq_cdb), true, inq, sizeof(inq), &st);
	if (rc != 0) {
		return rc;
	}
	trim_scsi_ascii(ctx->msc.vendor, inq + 8u, 8u);
	trim_scsi_ascii(ctx->msc.product, inq + 16u, 16u);
	trim_scsi_ascii(ctx->msc.revision, inq + 32u, 4u);

	/* 3. TEST UNIT READY with Unit Attention (SK=0x06) retry loop */
	uint8_t tur_cdb[6];
	hc_zero(tur_cdb, sizeof(tur_cdb));
	tur_cdb[0] = QUSB_SCSI_TEST_UNIT_READY;
	for (uint32_t tries = 0u; tries < 3u; tries++) {
		rc = msc_bot_exec(ctx, tur_cdb, sizeof(tur_cdb), true, NULL, 0u, &st);
		if (rc == 0) {
			break;
		}
		if (st == QUSB_MSC_CSW_FAIL) {
			(void)msc_request_sense(ctx);
			if (ctx->msc.last_sense.sense_key == 0x06u || ctx->msc.last_sense.sense_key == 0x02u) {
				continue; /* Unit Attention / Becoming Ready: retry */
			}
		}
		return -EIO;
	}
	if (rc != 0) {
		return -EIO;
	}

	/* 4. READ CAPACITY(10); escalate to READ CAPACITY(16) if last_lba == 0xFFFFFFFF (>2TiB) */
	uint8_t rc10_cdb[10];
	uint8_t cap10[8];
	hc_zero(rc10_cdb, sizeof(rc10_cdb));
	hc_zero(cap10, sizeof(cap10));
	rc10_cdb[0] = QUSB_SCSI_READ_CAPACITY_10;
	rc = msc_bot_exec(ctx, rc10_cdb, sizeof(rc10_cdb), true, cap10, sizeof(cap10), &st);
	if (rc != 0) {
		return rc;
	}
	uint32_t last_lba32 = rd_be32(cap10 + 0u);
	uint32_t blk_sz = rd_be32(cap10 + 4u);

	if (last_lba32 == 0xffffffffu) {
		uint8_t rc16_cdb[16];
		uint8_t cap16[32];
		hc_zero(rc16_cdb, sizeof(rc16_cdb));
		hc_zero(cap16, sizeof(cap16));
		rc16_cdb[0] = QUSB_SCSI_SERVICE_ACTION_IN_16;
		rc16_cdb[1] = QUSB_SCSI_SAI_READ_CAPACITY_16;
		wr_be32(rc16_cdb + 10u, sizeof(cap16));
		rc = msc_bot_exec(ctx, rc16_cdb, sizeof(rc16_cdb), true, cap16, sizeof(cap16), &st);
		if (rc != 0) {
			return rc;
		}
		uint64_t last_lba64 = rd_be64(cap16 + 0u);
		if (last_lba64 == UINT64_MAX) {
			return -EIO;
		}
		ctx->msc.total_blocks = last_lba64 + 1ULL;
		ctx->msc.block_size = rd_be32(cap16 + 8u);
		ctx->msc.use_16byte_cmds = true;
	} else {
		ctx->msc.total_blocks = (uint64_t)last_lba32 + 1ULL;
		ctx->msc.block_size = blk_sz;
		ctx->msc.use_16byte_cmds = false;
	}
	if (ctx->msc.block_size == 0u || (ctx->msc.block_size & 511u) != 0u) {
		return -EIO;
	}
	return 0;
}

int
qusb_msc_read_blocks(struct qusb_hc_ctx *ctx, uint64_t lba, uint16_t count,
                     void *buf, uint32_t buf_len)
{
	int rc = hc_require_host_role(ctx);
	if (rc != 0) {
		return rc;
	}
	if (!ctx->msc.bound || ctx->msc.block_size == 0u || count == 0u || buf == NULL) {
		return -EINVAL;
	}
	uint64_t xfer = (uint64_t)count * (uint64_t)ctx->msc.block_size;
	if (xfer > buf_len || lba > ctx->msc.total_blocks || (uint64_t)count > ctx->msc.total_blocks - lba) {
		return -EINVAL;
	}

	uint8_t st = 0u;
	if (ctx->msc.use_16byte_cmds || lba > 0xffffffffULL) {
		uint8_t cdb[16];
		hc_zero(cdb, sizeof(cdb));
		cdb[0] = QUSB_SCSI_READ_16;
		wr_be64(cdb + 2u, lba);
		wr_be32(cdb + 10u, (uint32_t)count);
		rc = msc_bot_exec(ctx, cdb, sizeof(cdb), true, buf, (uint32_t)xfer, &st);
	} else {
		uint8_t cdb[10];
		hc_zero(cdb, sizeof(cdb));
		cdb[0] = QUSB_SCSI_READ_10;
		wr_be32(cdb + 2u, (uint32_t)lba);
		wr_be16(cdb + 7u, count);
		rc = msc_bot_exec(ctx, cdb, sizeof(cdb), true, buf, (uint32_t)xfer, &st);
	}
	if (rc == 0) {
		ctx->msc.io_reads++;
	}
	return rc;
}

int
qusb_msc_write_blocks(struct qusb_hc_ctx *ctx, uint64_t lba, uint16_t count,
                      const void *buf, uint32_t buf_len)
{
	int rc = hc_require_host_role(ctx);
	if (rc != 0) {
		return rc;
	}
	if (!ctx->msc.allow_write) {
		return -EROFS; /* Strict default read-only protection */
	}
	if (!ctx->msc.bound || ctx->msc.block_size == 0u || count == 0u || buf == NULL) {
		return -EINVAL;
	}
	uint64_t xfer = (uint64_t)count * (uint64_t)ctx->msc.block_size;
	if (xfer > buf_len || lba > ctx->msc.total_blocks || (uint64_t)count > ctx->msc.total_blocks - lba || lba > 0xffffffffULL) {
		return -EINVAL;
	}
	uint8_t cdb[10];
	uint8_t st = 0u;
	hc_zero(cdb, sizeof(cdb));
	cdb[0] = QUSB_SCSI_WRITE_10;
	wr_be32(cdb + 2u, (uint32_t)lba);
	wr_be16(cdb + 7u, count);
	/* Cast safe: bulk_xfer with dir_in=false only reads buffer */
	rc = msc_bot_exec(ctx, cdb, sizeof(cdb), false, (void *)(uintptr_t)buf, (uint32_t)xfer, &st);
	if (rc == 0) {
		ctx->msc.io_writes++;
	}
	return rc;
}

int
qusb_msc_parse_mbr(const uint8_t *sec0, uint32_t sec_len,
                   struct qusb_msc_partition *out, uint8_t cap, uint8_t *count_out)
{
	if (sec0 == NULL || sec_len < 512u || out == NULL || cap == 0u || count_out == NULL) {
		return -EINVAL;
	}
	*count_out = 0u;
	if (sec0[510] != 0x55u || sec0[511] != 0xaau) {
		return -ENODEV;
	}
	uint8_t n = 0u;
	for (uint8_t i = 0u; i < 4u && n < cap; i++) {
		const uint8_t *e = sec0 + 446u + (uint32_t)i * 16u;
		uint8_t ptype = e[4];
		uint32_t lba = rd_le32(e + 8u);
		uint32_t cnt = rd_le32(e + 12u);
		if (ptype == 0u || cnt == 0u) {
			continue;
		}
		out[n].index = (uint8_t)(i + 1u);
		out[n].type_code = ptype;
		out[n].is_gpt = (ptype == 0xeeu);
		out[n].first_lba = lba;
		out[n].num_lbas = cnt;
		n++;
	}
	*count_out = n;
	return 0;
}

int
qusb_msc_parse_gpt(const uint8_t *hdr_lba1, uint32_t hdr_len,
                   const uint8_t *entries_buf, uint32_t entries_len,
                   struct qusb_msc_partition *out, uint8_t cap, uint8_t *count_out)
{
	if (hdr_lba1 == NULL || hdr_len < 92u || entries_buf == NULL ||
	    out == NULL || cap == 0u || count_out == NULL) {
		return -EINVAL;
	}
	*count_out = 0u;
	/* Check "EFI PART" signature */
	static const uint8_t sig[8] = { 'E', 'F', 'I', ' ', 'P', 'A', 'R', 'T' };
	for (uint32_t i = 0u; i < 8u; i++) {
		if (hdr_lba1[i] != sig[i]) {
			return -ENODEV;
		}
	}
	uint32_t num_entries = rd_le32(hdr_lba1 + 80u);
	uint32_t entry_sz = rd_le32(hdr_lba1 + 84u);
	if (entry_sz < 128u || entry_sz > 512u || num_entries == 0u) {
		return -EINVAL;
	}
	uint32_t max_in_buf = entries_len / entry_sz;
	uint32_t scan_entries = (num_entries < max_in_buf) ? num_entries : max_in_buf;
	if (scan_entries > 1024u) {
		scan_entries = 1024u;
	}
	uint8_t n = 0u;
	for (uint32_t i = 0u; i < scan_entries && n < cap; i++) {
		uint64_t off = (uint64_t)i * (uint64_t)entry_sz;
		if (off + 128ULL > (uint64_t)entries_len) {
			break;
		}
		const uint8_t *e = entries_buf + (size_t)off;
		/* Skip unused entries (all-zero Type GUID) */
		uint8_t nonzero = 0u;
		for (uint32_t k = 0u; k < 16u; k++) {
			nonzero |= e[k];
		}
		if (nonzero == 0u) {
			continue;
		}
		uint64_t first_lba = rd_le64(e + 32u);
		uint64_t last_lba = rd_le64(e + 40u);
		if (last_lba < first_lba || (first_lba == 0ULL && last_lba == UINT64_MAX)) {
			continue;
		}
		out[n].index = (uint8_t)(i + 1u);
		out[n].type_code = e[0]; /* Low byte of Type GUID for summary */
		out[n].is_gpt = true;
		out[n].first_lba = first_lba;
		out[n].num_lbas = (last_lba - first_lba) + 1ULL;
		n++;
	}
	*count_out = n;
	return 0;
}
