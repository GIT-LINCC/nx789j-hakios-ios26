/*
 * redwood_sensors.c -- SM8750 (NX789J) ADSP SSC (SNS_CLIENT_SVC / QRTR service 400) driver.
 *
 * Implements:
 *   1. Fixed-buffer, zero-heap, zero-FPU QMI (0x0020/0x0021/0x0022) + Protobuf2 codec for
 *      Qualcomm Sensing Hub (SEE/SSC) matching libqmi & DylanVanAssche/libssc wire format.
 *   2. Stage 1 (default ON with adsp=1, 0 B cmdline, read-only, zero boot delay):
 *      Asynchronously enumerates "registry", "accel", "gyro", "ambient_light", "proximity",
 *      "mag" via SUID_LOOKUP (512) + read-only GET_ATTRIBUTES (1) and publishes complete
 *      diagnostics via sysctl hw.nx789j_sensor_stats.
 *   3. Stage 2 (opt-in via RW sysctl hw.nx789j_sensor_enable, default 0):
 *      - Accelerometer streaming (10..25 Hz, hw.nx789j_sensor_accel_hz) with 3x3 Q16 mount
 *        matrix, mg conversion, and 4-way gravity orientation hysteresis FSM.
 *      - Ambient light streaming (on-change 514 or low-rate fallback 513) with lux telemetry
 *        and optional EMA+hysteresis coupling to MiniAppleARMBacklight.
 *      - Automatic zero-power unsubscribe (DISABLE_REQ 10) whenever the OLED panel turns off
 *        (hakios_dada_panel_is_off()) or on orderly shutdown (redwood_sensors_adsp_down()),
 *        plus lockless non-sleeping panic quiesce (redwood_sensors_quiesce()).
 *      - Non-allocating 64-slot /dev/redwood-sensors character device for iOS 26 userland
 *        IOHIDEvent orientation / accelerometer / ALS injection.
 */

#include "redwood_sensors.h"

#ifdef KERNEL
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_types.h>
#include <machine/machine_routines.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/vnode.h>

#include "hakios_soc.h"

extern kern_return_t thread_terminate(thread_t thread);
extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_wcomb(vm_offset_t phys_addr, vm_size_t size);
extern void loader_log_putc(char c);
extern int redwood_ufs_read_named(const char *name, uint64_t offset, void *buf, uint64_t len);
extern lck_mtx_t redwood_smmu_lock;
extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
extern uint32_t hakios_dada_panel_get_brightness(void) __attribute__((weak));
extern bool MiniAppleARMBacklightSetAutoMillinits(uint32_t millinits) __attribute__((weak));
extern bool MiniAppleARMBacklightSetAutoMillinitsEx(uint32_t millinits, uint32_t expected_manual_seq) __attribute__((weak));
extern void hakios_dada_panel_als_lux_hint(uint32_t lux_milli, uint64_t now_ms) __attribute__((weak));
extern uint32_t MiniAppleARMBacklightGetManualSeq(void) __attribute__((weak));
extern uint32_t MiniAppleARMBacklightGetCurrentDBV(void) __attribute__((weak));
#else
#include <stdio.h>
#include <string.h>
#endif

/* ========================================================================== *
 * Section 1: Pure-integer IEEE-754 binary32 <-> scaled fixed-point helpers   *
 * (Zero FP/NEON instructions: safe under XNU arm64e kernel builds)           *
 * ========================================================================== */

static inline uint16_t
rd_le16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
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
	return (uint64_t)rd_le32(p) | ((uint64_t)rd_le32(p + 4) << 32);
}

static inline void
wr_le16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)(v >> 8);
}

static inline void
wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)((v >> 8) & 0xFFu);
	p[2] = (uint8_t)((v >> 16) & 0xFFu);
	p[3] = (uint8_t)(v >> 24);
}

static inline void
wr_le64(uint8_t *p, uint64_t v)
{
	wr_le32(p, (uint32_t)(v & 0xFFFFFFFFu));
	wr_le32(p + 4, (uint32_t)(v >> 32));
}

/*
 * Convert IEEE-754 binary32 bit pattern into rounded milli-units (value * 1000).
 * Rejects NaN, +/-Inf, and values whose |value * 1000| exceeds 2,000,000,000,000 (2e9 units).
 */
bool
rw_f32_bits_to_milli(uint32_t bits, int64_t *out_milli)
{
	uint32_t sign = (bits >> 31) & 1u;
	uint32_t exp = (bits >> 23) & 0xFFu;
	uint32_t frac = bits & 0x7FFFFFu;
	uint64_t num, mag;
	int e;

	if (out_milli == NULL) {
		return false;
	}
	if (exp == 0xFFu) {
		return false;                   /* NaN or Inf */
	}
	if (exp == 0u) {
		*out_milli = 0;                 /* +/-0 or subnormal (< 1.2e-38) */
		return true;
	}
	num = (uint64_t)((1u << 23) | frac) * 1000ULL;
	e = (int)exp - 127 - 23;
	if (e >= 0) {
		if (e > 28) {
			return false;
		}
		mag = num << (unsigned)e;
		if (mag > 2000000000000ULL) {
			return false;
		}
	} else {
		unsigned sh = (unsigned)(-e);
		if (sh >= 64u) {
			mag = 0ULL;
		} else {
			mag = (num >> sh) + ((num >> (sh - 1u)) & 1ULL);
		}
	}
	*out_milli = sign ? -(int64_t)mag : (int64_t)mag;
	return true;
}

/*
 * Convert IEEE-754 binary32 bit pattern into rounded Q16.16 fixed-point (65536 = 1.0).
 * Rejects NaN, +/-Inf, and values whose |value| >= 32768.0 (pure integer, FP_ARITH=0).
 */
bool
rw_f32_bits_to_q16(uint32_t bits, int32_t *out_q16)
{
	uint32_t sign = (bits >> 31) & 1u;
	uint32_t exp = (bits >> 23) & 0xFFu;
	uint32_t frac = bits & 0x7FFFFFu;
	uint64_t num, mag;
	int e;

	if (out_q16 == NULL || exp == 0xFFu) {
		return false;
	}
	if (exp == 0u) {
		*out_q16 = 0;
		return true;
	}
	num = (uint64_t)((1u << 23) | frac);
	e = (int)exp - 134; /* exp - 127 - 23 + 16 */
	if (e >= 0) {
		if (e > 7) {
			return false;
		}
		mag = num << (unsigned)e;
	} else {
		unsigned sh = (unsigned)(-e);
		if (sh >= 64u) {
			mag = 0ULL;
		} else {
			mag = (num >> sh) + ((num >> (sh - 1u)) & 1ULL);
		}
	}
	if (mag > 0x7FFFFFFFULL) {
		return false;
	}
	*out_q16 = sign ? -(int32_t)mag : (int32_t)mag;
	return true;
}

/*
 * Encode positive milli-units (milli_pos / 1000.0) into IEEE-754 binary32 bit pattern.
 * Used for SscEnableConfigRequest.sample_rate (e.g. 20000 -> 20.0f = 0x41a00000).
 */
uint32_t
rw_milli_to_f32_bits(uint32_t milli_pos)
{
	int exp = 0;
	uint64_t num, sig;

	if (milli_pos == 0u) {
		return 0u;
	}
	if ((uint64_t)milli_pos >= 1000ULL) {
		while (exp < 22 && (uint64_t)milli_pos >= (1000ULL << (unsigned)(exp + 1))) {
			exp++;
		}
	} else {
		while (exp > -10 && ((uint64_t)milli_pos << (unsigned)(-exp)) < 1000ULL) {
			exp--;
		}
	}
	num = (uint64_t)milli_pos << (unsigned)(23 - exp);
	sig = (num + 500ULL) / 1000ULL;
	if (sig >= (1ULL << 24)) {
		sig >>= 1;
		exp++;
	}
	return ((uint32_t)(exp + 127) << 23) | ((uint32_t)sig & 0x7FFFFFu);
}

/* ========================================================================== *
 * Section 2: QMI SSC framing codec (service 400: 0x0020 / 0x0021 / 0x0022)   *
 * ========================================================================== */

int
rw_ssc_qmi_encode_req(uint16_t txn_id, const uint8_t *pb, uint16_t pb_len,
    uint8_t report_type, uint8_t *out, size_t cap)
{
	size_t tlv1_val_len;
	size_t body_len;
	size_t total_len;
	size_t pos;

	if (pb == NULL || out == NULL || pb_len == 0u || pb_len > RW_SSC_MAX_REQ_PB) {
		return -1;
	}
	tlv1_val_len = 2u + (size_t)pb_len;     /* guint16 size-prefix + pb bytes */
	/* TLV 0x01 (3 + tlv1_val_len) + TLV 0x10 (3 + 1) */
	body_len = (3u + tlv1_val_len) + 4u;
	total_len = RW_SSC_QMI_HDR_LEN + body_len;
	if (body_len > 0xFFFFu || total_len > cap) {
		return -1;
	}

	out[0] = RW_SSC_QMI_TYPE_REQ;
	wr_le16(out + 1, txn_id);
	wr_le16(out + 3, RW_SSC_QMI_MSG_CONTROL);
	wr_le16(out + 5, (uint16_t)body_len);

	pos = RW_SSC_QMI_HDR_LEN;
	out[pos++] = RW_SSC_TLV_REQ_DATA;
	wr_le16(out + pos, (uint16_t)tlv1_val_len);
	pos += 2u;
	wr_le16(out + pos, pb_len);
	pos += 2u;
	memcpy(out + pos, pb, pb_len);
	pos += pb_len;

	out[pos++] = RW_SSC_TLV_REQ_REPORT_TYPE;
	wr_le16(out + pos, 1u);
	pos += 2u;
	out[pos++] = report_type;

	return (int)pos;
}

bool
rw_ssc_qmi_decode_resp(const uint8_t *pkt, size_t len, struct rw_ssc_qmi_resp *out)
{
	uint16_t body_len;
	size_t off;
	bool has_result = false;

	if (pkt == NULL || out == NULL || len < RW_SSC_QMI_HDR_LEN) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	if (pkt[0] != RW_SSC_QMI_TYPE_RESP) {
		return false;
	}
	out->txn_id = rd_le16(pkt + 1);
	out->msg_id = rd_le16(pkt + 3);
	body_len = rd_le16(pkt + 5);
	if (out->msg_id != RW_SSC_QMI_MSG_CONTROL || (size_t)body_len > len - RW_SSC_QMI_HDR_LEN) {
		return false;
	}

	off = 0;
	while (off < (size_t)body_len) {
		uint8_t tlv_type;
		uint16_t tlv_len;
		const uint8_t *val;

		if ((size_t)body_len - off < 3u) {
			return false;
		}
		tlv_type = pkt[RW_SSC_QMI_HDR_LEN + off];
		tlv_len = rd_le16(pkt + RW_SSC_QMI_HDR_LEN + off + 1u);
		off += 3u;
		if ((size_t)tlv_len > (size_t)body_len - off) {
			return false;
		}
		val = pkt + RW_SSC_QMI_HDR_LEN + off;
		off += tlv_len;

		if (tlv_type == RW_SSC_TLV_RESP_RESULT) {
			if (tlv_len < 4u) {
				return false;
			}
			out->result = rd_le16(val);
			out->error = rd_le16(val + 2);
			has_result = true;
		} else if (tlv_type == RW_SSC_TLV_RESP_CLIENT_ID) {
			if (tlv_len != 8u) {
				return false;
			}
			out->client_id = rd_le64(val);
			out->has_client_id = true;
		} else if (tlv_type == RW_SSC_TLV_RESP_SNS_RESULT) {
			if (tlv_len != 4u) {
				return false;
			}
			out->sns_result = rd_le32(val);
			out->has_sns_result = true;
		}
	}
	return has_result;
}

bool
rw_ssc_qmi_decode_ind(const uint8_t *pkt, size_t len, struct rw_ssc_qmi_ind *out)
{
	uint16_t body_len;
	size_t off;
	bool has_data = false;

	if (pkt == NULL || out == NULL || len < RW_SSC_QMI_HDR_LEN) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	if (pkt[0] != RW_SSC_QMI_TYPE_IND) {
		return false;
	}
	out->txn_id = rd_le16(pkt + 1);
	out->msg_id = rd_le16(pkt + 3);
	body_len = rd_le16(pkt + 5);
	if ((out->msg_id != RW_SSC_QMI_MSG_REPORT_SMALL &&
	     out->msg_id != RW_SSC_QMI_MSG_REPORT_LARGE) ||
	    (size_t)body_len > len - RW_SSC_QMI_HDR_LEN) {
		return false;
	}

	off = 0;
	while (off < (size_t)body_len) {
		uint8_t tlv_type;
		uint16_t tlv_len;
		const uint8_t *val;

		if ((size_t)body_len - off < 3u) {
			return false;
		}
		tlv_type = pkt[RW_SSC_QMI_HDR_LEN + off];
		tlv_len = rd_le16(pkt + RW_SSC_QMI_HDR_LEN + off + 1u);
		off += 3u;
		if ((size_t)tlv_len > (size_t)body_len - off) {
			return false;
		}
		val = pkt + RW_SSC_QMI_HDR_LEN + off;
		off += tlv_len;

		if (tlv_type == RW_SSC_TLV_IND_CLIENT_ID) {
			if (tlv_len != 8u) {
				return false;
			}
			out->client_id = rd_le64(val);
			out->has_client_id = true;
		} else if (tlv_type == RW_SSC_TLV_IND_DATA) {
			uint16_t arr_len;
			if (tlv_len < 2u) {
				return false;
			}
			arr_len = rd_le16(val);
			if ((size_t)arr_len > (size_t)tlv_len - 2u) {
				return false;
			}
			out->pb_data = val + 2u;
			out->pb_len = arr_len;
			has_data = true;
		}
	}
	return has_data;
}

/* ========================================================================== *
 * Section 3: Zero-heap, bounds-checked Protobuf2 wire codec                  *
 * ========================================================================== */

#define PB_WT_VARINT    0u
#define PB_WT_FIXED64   1u
#define PB_WT_BYTES     2u
#define PB_WT_FIXED32   5u

struct pb_writer {
	uint8_t *at;
	uint8_t *end;
	bool     overflow;
};

static inline void
pb_put_byte(struct pb_writer *w, uint8_t b)
{
	if (w->overflow || w->at >= w->end) {
		w->overflow = true;
		return;
	}
	*w->at++ = b;
}

static inline void
pb_put_bytes(struct pb_writer *w, const void *src, size_t n)
{
	if (w->overflow || n > (size_t)(w->end - w->at)) {
		w->overflow = true;
		return;
	}
	if (n != 0u) {
		memcpy(w->at, src, n);
		w->at += n;
	}
}

static void
pb_put_varint(struct pb_writer *w, uint64_t v)
{
	do {
		uint8_t b = (uint8_t)(v & 0x7Fu);
		v >>= 7;
		if (v != 0ULL) {
			b |= 0x80u;
		}
		pb_put_byte(w, b);
	} while (v != 0ULL && !w->overflow);
}

static inline void
pb_put_tag(struct pb_writer *w, uint32_t field, uint32_t wt)
{
	pb_put_varint(w, ((uint64_t)field << 3) | (uint64_t)(wt & 7u));
}

static inline void
pb_put_fixed32(struct pb_writer *w, uint32_t v)
{
	uint8_t b[4];
	wr_le32(b, v);
	pb_put_bytes(w, b, 4u);
}

static inline void
pb_put_fixed64(struct pb_writer *w, uint64_t v)
{
	uint8_t b[8];
	wr_le64(b, v);
	pb_put_bytes(w, b, 8u);
}

static bool
pb_read_varint(const uint8_t **p, const uint8_t *end, uint64_t *val)
{
	uint64_t out = 0ULL;
	unsigned shift = 0u;

	while (*p < end) {
		uint8_t b = *(*p)++;
		if (shift == 63u && (b & 0xFEu) != 0u) {
			return false;           /* > 64 bits */
		}
		out |= (uint64_t)(b & 0x7Fu) << shift;
		if ((b & 0x80u) == 0u) {
			*val = out;
			return true;
		}
		shift += 7u;
		if (shift >= 64u) {
			return false;
		}
	}
	return false;
}

static bool
pb_read_fixed32(const uint8_t **p, const uint8_t *end, uint32_t *val)
{
	if ((size_t)(end - *p) < 4u) {
		return false;
	}
	*val = rd_le32(*p);
	*p += 4u;
	return true;
}

static bool
pb_read_fixed64(const uint8_t **p, const uint8_t *end, uint64_t *val)
{
	if ((size_t)(end - *p) < 8u) {
		return false;
	}
	*val = rd_le64(*p);
	*p += 8u;
	return true;
}

static bool
pb_read_slice(const uint8_t **p, const uint8_t *end, const uint8_t **slice, size_t *slice_len)
{
	uint64_t n = 0ULL;

	if (!pb_read_varint(p, end, &n) || n > (uint64_t)(end - *p)) {
		return false;
	}
	*slice = *p;
	*slice_len = (size_t)n;
	*p += (size_t)n;
	return true;
}

static bool
pb_skip_field(const uint8_t **p, const uint8_t *end, uint32_t wt)
{
	uint64_t dummy;
	const uint8_t *sl;
	size_t sl_len;

	switch (wt) {
	case PB_WT_VARINT:
		return pb_read_varint(p, end, &dummy);
	case PB_WT_FIXED64:
		if ((size_t)(end - *p) < 8u) {
			return false;
		}
		*p += 8u;
		return true;
	case PB_WT_BYTES:
		return pb_read_slice(p, end, &sl, &sl_len);
	case PB_WT_FIXED32:
		if ((size_t)(end - *p) < 4u) {
			return false;
		}
		*p += 4u;
		return true;
	default:
		return false;                   /* deprecated group / unknown wire type */
	}
}

/*
 * Wrap an optional inner payload inside sns_client_request_msg (qualcomm/sensinghub sns_client.proto):
 *   field 1: sns_std_suid suid               = { fixed64 low=1, fixed64 high=2 } (always 18 B)
 *   field 2: fixed32 msg_id
 *   field 3: suspend_config susp_config      = { int32 client_proc_type=1 (APSS=1), int32 delivery_type=2 } (4 B)
 *   field 4: sns_std_request request         = { optional batch_spec batching=1, optional bytes payload=2 }
 *   field 5: optional sns_resampler_client_config resampler_config = { rate_type=1, filter=2 }
 */
static int
pb_encode_client_req_ex(struct rw_ssc_suid suid, uint32_t msg_id,
    const uint8_t *inner, size_t inner_len,
    uint32_t batch_period_us, uint32_t flush_period_us,
    bool enable_resampler, uint32_t resampler_rate_type, bool resampler_filter,
    uint8_t *out, size_t cap)
{
	uint8_t suid_buf[18];
	uint8_t body_buf[RW_SSC_MAX_REQ_PB];
	struct pb_writer sw = { .at = suid_buf, .end = suid_buf + sizeof(suid_buf) };
	struct pb_writer bw = { .at = body_buf, .end = body_buf + sizeof(body_buf) };
	struct pb_writer w  = { .at = out, .end = out + cap };
	static const uint8_t cfg_buf[4] = { 0x08u, RW_SSC_PROC_APSS, 0x10u, RW_SSC_SUSPEND_WAKEUP };
	size_t suid_len, body_len;

	if (out == NULL || (inner_len != 0u && inner == NULL)) {
		return -1;
	}
	pb_put_tag(&sw, 1u, PB_WT_FIXED64);
	pb_put_fixed64(&sw, suid.low);
	pb_put_tag(&sw, 2u, PB_WT_FIXED64);
	pb_put_fixed64(&sw, suid.high);
	suid_len = (size_t)(sw.at - suid_buf);

	/* sns_std_request field 1: optional batch_spec batching (batch_period=1, flush_period=2) */
	if (batch_period_us > 0u) {
		uint8_t bspec[24];
		struct pb_writer bsw = { .at = bspec, .end = bspec + sizeof(bspec) };
		uint32_t flush_us = (flush_period_us >= batch_period_us) ? flush_period_us : batch_period_us;

		pb_put_tag(&bsw, 1u, PB_WT_VARINT);
		pb_put_varint(&bsw, batch_period_us);
		pb_put_tag(&bsw, 2u, PB_WT_VARINT);
		pb_put_varint(&bsw, flush_us);
		if (bsw.overflow) {
			return -1;
		}
		pb_put_tag(&bw, 1u, PB_WT_BYTES);
		pb_put_varint(&bw, (size_t)(bsw.at - bspec));
		pb_put_bytes(&bw, bspec, (size_t)(bsw.at - bspec));
	}

	if (inner_len != 0u) {
		pb_put_tag(&bw, 2u, PB_WT_BYTES);
		pb_put_varint(&bw, inner_len);
		pb_put_bytes(&bw, inner, inner_len);
	}
	if (bw.overflow) {
		return -1;
	}
	body_len = (size_t)(bw.at - body_buf);

	pb_put_tag(&w, 1u, PB_WT_BYTES);
	pb_put_varint(&w, suid_len);
	pb_put_bytes(&w, suid_buf, suid_len);

	pb_put_tag(&w, 2u, PB_WT_FIXED32);
	pb_put_fixed32(&w, msg_id);

	pb_put_tag(&w, 3u, PB_WT_BYTES);
	pb_put_varint(&w, sizeof(cfg_buf));
	pb_put_bytes(&w, cfg_buf, sizeof(cfg_buf));

	pb_put_tag(&w, 4u, PB_WT_BYTES);
	pb_put_varint(&w, body_len);
	pb_put_bytes(&w, body_buf, body_len);

	/* sns_client_request_msg field 5: optional sns_resampler_client_config { rate_type=1, filter=2 } */
	if (enable_resampler) {
		uint8_t rcfg[12];
		struct pb_writer rw = { .at = rcfg, .end = rcfg + sizeof(rcfg) };
		uint32_t rt = (resampler_rate_type == RW_SSC_RESAMPLER_RATE_MINIMUM) ?
		    RW_SSC_RESAMPLER_RATE_MINIMUM : RW_SSC_RESAMPLER_RATE_FIXED;

		pb_put_tag(&rw, 1u, PB_WT_VARINT);
		pb_put_varint(&rw, rt);
		pb_put_tag(&rw, 2u, PB_WT_VARINT);
		pb_put_byte(&rw, resampler_filter ? 1u : 0u);
		if (rw.overflow) {
			return -1;
		}
		pb_put_tag(&w, 5u, PB_WT_BYTES);
		pb_put_varint(&w, (size_t)(rw.at - rcfg));
		pb_put_bytes(&w, rcfg, (size_t)(rw.at - rcfg));
	}

	if (w.overflow) {
		return -1;
	}
	return (int)(w.at - out);
}

static int
pb_encode_client_req(struct rw_ssc_suid suid, uint32_t msg_id,
    const uint8_t *inner, size_t inner_len, uint8_t *out, size_t cap)
{
	return pb_encode_client_req_ex(suid, msg_id, inner, inner_len,
	    0u, 0u, false, RW_SSC_RESAMPLER_RATE_FIXED, false, out, cap);
}

int
rw_ssc_pb_encode_suid_req(const char *data_type, bool register_updates, bool default_only,
    uint8_t *out, size_t cap)
{
	uint8_t inner[96];
	struct pb_writer iw = { .at = inner, .end = inner + sizeof(inner) };
	struct rw_ssc_suid lookup = { RW_SSC_SUID_LOOKUP_LOW, RW_SSC_SUID_LOOKUP_HIGH };
	size_t dt_len;

	if (data_type == NULL || out == NULL) {
		return -1;
	}
	dt_len = strlen(data_type);
	if (dt_len == 0u || dt_len > 64u) {
		return -1;
	}
	/* SscSuidRequest: required string data_type=1, optional bool enable_updates=2, optional bool only_default=3 */
	pb_put_tag(&iw, 1u, PB_WT_BYTES);
	pb_put_varint(&iw, dt_len);
	pb_put_bytes(&iw, data_type, dt_len);

	pb_put_tag(&iw, 2u, PB_WT_VARINT);
	pb_put_byte(&iw, register_updates ? 1u : 0u);

	pb_put_tag(&iw, 3u, PB_WT_VARINT);
	pb_put_byte(&iw, default_only ? 1u : 0u);

	if (iw.overflow) {
		return -1;
	}
	return pb_encode_client_req(lookup, RW_SSC_MSG_SUID_REQ, inner, (size_t)(iw.at - inner), out, cap);
}

int
rw_ssc_pb_encode_attr_req(struct rw_ssc_suid suid, uint8_t *out, size_t cap)
{
	/* SscAttrRequest: optional bool enable_updates = 2 (false) */
	static const uint8_t inner[2] = { 0x10u, 0x00u };

	return pb_encode_client_req(suid, RW_SSC_MSG_ATTR_REQ, inner, sizeof(inner), out, cap);
}

int
rw_ssc_pb_encode_enable_continuous_ex(struct rw_ssc_suid suid, uint32_t rate_milli_hz,
    uint32_t batch_period_us, uint32_t flush_period_us, bool enable_resampler,
    uint32_t resampler_rate_type, bool resampler_filter, uint8_t *out, size_t cap)
{
	uint8_t inner[8];
	struct pb_writer iw = { .at = inner, .end = inner + sizeof(inner) };
	uint32_t f32;

	if (rate_milli_hz == 0u || out == NULL) {
		return -1;
	}
	f32 = rw_milli_to_f32_bits(rate_milli_hz);
	/* SscEnableConfigRequest: required float sample_rate = 1 (wire type 5, tag 0x0d) */
	pb_put_tag(&iw, 1u, PB_WT_FIXED32);
	pb_put_fixed32(&iw, f32);
	if (iw.overflow) {
		return -1;
	}
	return pb_encode_client_req_ex(suid, RW_SSC_MSG_ENABLE_CONT, inner, (size_t)(iw.at - inner),
	    batch_period_us, flush_period_us, enable_resampler, resampler_rate_type, resampler_filter,
	    out, cap);
}

int
rw_ssc_pb_encode_enable_continuous(struct rw_ssc_suid suid, uint32_t rate_milli_hz,
    uint8_t *out, size_t cap)
{
	return rw_ssc_pb_encode_enable_continuous_ex(suid, rate_milli_hz,
	    0u, 0u, false, RW_SSC_RESAMPLER_RATE_FIXED, false, out, cap);
}

int
rw_ssc_pb_encode_enable_onchange_ex(struct rw_ssc_suid suid, uint32_t batch_period_us,
    uint32_t flush_period_us, uint8_t *out, size_t cap)
{
	return pb_encode_client_req_ex(suid, RW_SSC_MSG_ENABLE_ONCHANGE, NULL, 0u,
	    batch_period_us, flush_period_us, false, RW_SSC_RESAMPLER_RATE_FIXED, false, out, cap);
}

int
rw_ssc_pb_encode_enable_onchange(struct rw_ssc_suid suid, uint8_t *out, size_t cap)
{
	return rw_ssc_pb_encode_enable_onchange_ex(suid, 0u, 0u, out, cap);
}

int
rw_ssc_pb_encode_disable(struct rw_ssc_suid suid, uint8_t *out, size_t cap)
{
	return pb_encode_client_req(suid, RW_SSC_MSG_DISABLE_REQ, NULL, 0u, out, cap);
}

static bool
pb_decode_suid(const uint8_t *buf, size_t len, struct rw_ssc_suid *out)
{
	const uint8_t *p = buf;
	const uint8_t *end = buf + len;
	bool got_lo = false, got_hi = false;

	out->low = 0ULL;
	out->high = 0ULL;
	while (p < end) {
		uint64_t tag = 0ULL;
		uint32_t field, wt;

		if (!pb_read_varint(&p, end, &tag)) {
			return false;
		}
		field = (uint32_t)(tag >> 3);
		wt = (uint32_t)(tag & 7u);
		if (field == 1u && wt == PB_WT_FIXED64) {
			if (!pb_read_fixed64(&p, end, &out->low)) {
				return false;
			}
			got_lo = true;
		} else if (field == 2u && wt == PB_WT_FIXED64) {
			if (!pb_read_fixed64(&p, end, &out->high)) {
				return false;
			}
			got_hi = true;
		} else {
			if (!pb_skip_field(&p, end, wt)) {
				return false;
			}
		}
	}
	return got_lo && got_hi;
}

int
rw_ssc_pb_decode_event_msg(const uint8_t *pb, size_t pb_len, rw_ssc_event_cb_t cb, void *ctx)
{
	const uint8_t *p;
	const uint8_t *end;
	struct rw_ssc_suid suid = { 0ULL, 0ULL };
	bool has_suid = false;
	int dispatched = 0;

	if (pb == NULL || pb_len == 0u) {
		return -1;
	}
	/* Pass 1: find SUID (field 1) so out-of-order fields still resolve SUID before dispatch */
	p = pb;
	end = pb + pb_len;
	while (p < end) {
		uint64_t tag = 0ULL;
		uint32_t field, wt;

		if (!pb_read_varint(&p, end, &tag)) {
			return -1;
		}
		field = (uint32_t)(tag >> 3);
		wt = (uint32_t)(tag & 7u);
		if (field == 1u && wt == PB_WT_BYTES) {
			const uint8_t *sl = NULL;
			size_t sl_len = 0u;
			if (!pb_read_slice(&p, end, &sl, &sl_len) || !pb_decode_suid(sl, sl_len, &suid)) {
				return -1;
			}
			has_suid = true;
		} else {
			if (!pb_skip_field(&p, end, wt)) {
				return -1;
			}
		}
	}
	if (!has_suid) {
		return -1;
	}

	/* Pass 2: iterate repeated SscClientResponseBody (field 2) */
	p = pb;
	while (p < end) {
		uint64_t tag = 0ULL;
		uint32_t field, wt;

		if (!pb_read_varint(&p, end, &tag)) {
			return -1;
		}
		field = (uint32_t)(tag >> 3);
		wt = (uint32_t)(tag & 7u);
		if (field == 2u && wt == PB_WT_BYTES) {
			const uint8_t *ev = NULL, *ep, *eend;
			const uint8_t *ev_payload = NULL;
			size_t ev_len = 0u, ev_payload_len = 0u;
			uint32_t msg_id = 0u;
			uint64_t ts = 0ULL;
			bool got_id = false;

			if (!pb_read_slice(&p, end, &ev, &ev_len)) {
				return -1;
			}
			if (dispatched >= (int)RW_SSC_MAX_IND_EVENTS) {
				break;
			}
			ep = ev;
			eend = ev + ev_len;
			while (ep < eend) {
				uint64_t etag = 0ULL;
				uint32_t ef, ewt;

				if (!pb_read_varint(&ep, eend, &etag)) {
					return -1;
				}
				ef = (uint32_t)(etag >> 3);
				ewt = (uint32_t)(etag & 7u);
				if (ef == 1u && ewt == PB_WT_FIXED32) {
					if (!pb_read_fixed32(&ep, eend, &msg_id)) {
						return -1;
					}
					got_id = true;
				} else if (ef == 2u && ewt == PB_WT_FIXED64) {
					if (!pb_read_fixed64(&ep, eend, &ts)) {
						return -1;
					}
				} else if (ef == 3u && ewt == PB_WT_BYTES) {
					if (!pb_read_slice(&ep, eend, &ev_payload, &ev_payload_len)) {
						return -1;
					}
				} else {
					if (!pb_skip_field(&ep, eend, ewt)) {
						return -1;
					}
				}
			}
			if (!got_id) {
				return -1;
			}
			if (cb != NULL) {
				cb(ctx, suid, msg_id, ts, ev_payload, ev_payload_len);
			}
			dispatched++;
		} else {
			if (!pb_skip_field(&p, end, wt)) {
				return -1;
			}
		}
	}
	return dispatched;
}

static void
copy_sanitized_ascii(char *dst, size_t cap, const uint8_t *src, size_t len)
{
	size_t n;

	if (cap == 0u) {
		return;
	}
	n = (len < cap - 1u) ? len : (cap - 1u);
	for (size_t i = 0; i < n; i++) {
		uint8_t c = src[i];
		if (c == 0u) {
			n = i;
			break;
		}
		dst[i] = (c >= 0x20u && c < 0x7Fu) ? (char)c : '_';
	}
	dst[n] = '\0';
}

bool
rw_ssc_pb_decode_suid_event(const uint8_t *payload, size_t len, struct rw_ssc_suid_event *out)
{
	const uint8_t *p, *end;
	bool got_type = false;

	if (payload == NULL || out == NULL || len == 0u) {
		return false;
	}
	p = payload;
	end = payload + len;
	memset(out, 0, sizeof(*out));
	while (p < end) {
		uint64_t tag = 0ULL;
		uint32_t field, wt;

		if (!pb_read_varint(&p, end, &tag)) {
			return false;
		}
		field = (uint32_t)(tag >> 3);
		wt = (uint32_t)(tag & 7u);
		if (field == 1u && wt == PB_WT_BYTES) {
			const uint8_t *sl = NULL;
			size_t sl_len = 0u;
			if (!pb_read_slice(&p, end, &sl, &sl_len)) {
				return false;
			}
			copy_sanitized_ascii(out->data_type, sizeof(out->data_type), sl, sl_len);
			got_type = true;
		} else if (field == 2u && wt == PB_WT_BYTES) {
			const uint8_t *sl = NULL;
			size_t sl_len = 0u;
			struct rw_ssc_suid uid;
			if (!pb_read_slice(&p, end, &sl, &sl_len) || !pb_decode_suid(sl, sl_len, &uid)) {
				return false;
			}
			if (out->suid_count < RW_SSC_MAX_SUIDS_PER_EVENT) {
				out->suids[out->suid_count++] = uid;
			}
		} else {
			if (!pb_skip_field(&p, end, wt)) {
				return false;
			}
		}
	}
	return got_type;
}

void
rw_ssc_mount_matrix_identity(int32_t mat_q16[9])
{
	memset(mat_q16, 0, 9u * sizeof(int32_t));
	mat_q16[0] = 65536;
	mat_q16[4] = 65536;
	mat_q16[8] = 65536;
}

struct attr_val_item {
	bool     has_s;
	const uint8_t *s_ptr;
	size_t   s_len;
	bool     has_f;
	uint32_t f_bits;
	bool     has_i;
	int64_t  i_val;
	bool     has_b;
	bool     b_val;
};

static bool
pb_decode_attr_val(const uint8_t *buf, size_t len, struct attr_val_item *out)
{
	const uint8_t *p = buf;
	const uint8_t *end = buf + len;

	memset(out, 0, sizeof(*out));
	while (p < end) {
		uint64_t tag = 0ULL;
		uint32_t field, wt;

		if (!pb_read_varint(&p, end, &tag)) {
			return false;
		}
		field = (uint32_t)(tag >> 3);
		wt = (uint32_t)(tag & 7u);
		if (field == 2u && wt == PB_WT_BYTES) {
			if (!pb_read_slice(&p, end, &out->s_ptr, &out->s_len)) {
				return false;
			}
			out->has_s = true;
		} else if (field == 3u && wt == PB_WT_FIXED32) {
			if (!pb_read_fixed32(&p, end, &out->f_bits)) {
				return false;
			}
			out->has_f = true;
		} else if (field == 4u && wt == PB_WT_FIXED64) {
			uint64_t u = 0ULL;
			if (!pb_read_fixed64(&p, end, &u)) {
				return false;
			}
			out->i_val = (int64_t)u;
			out->has_i = true;
		} else if (field == 5u && wt == PB_WT_VARINT) {
			uint64_t u = 0ULL;
			if (!pb_read_varint(&p, end, &u)) {
				return false;
			}
			out->b_val = (u != 0ULL);
			out->has_b = true;
		} else {
			if (!pb_skip_field(&p, end, wt)) {
				return false;
			}
		}
	}
	return true;
}

static bool
pb_decode_one_attr(const uint8_t *buf, size_t len, struct rw_ssc_attr_info *out)
{
	const uint8_t *p = buf;
	const uint8_t *end = buf + len;
	int32_t attr_id = -1;
	const uint8_t *arr = NULL;
	size_t arr_len = 0u;
	uint32_t idx = 0u;

	while (p < end) {
		uint64_t tag = 0ULL;
		uint32_t field, wt;

		if (!pb_read_varint(&p, end, &tag)) {
			return false;
		}
		field = (uint32_t)(tag >> 3);
		wt = (uint32_t)(tag & 7u);
		if (field == 1u && wt == PB_WT_VARINT) {
			uint64_t u = 0ULL;
			if (!pb_read_varint(&p, end, &u)) {
				return false;
			}
			attr_id = (int32_t)u;
		} else if (field == 2u && wt == PB_WT_BYTES) {
			if (!pb_read_slice(&p, end, &arr, &arr_len)) {
				return false;
			}
		} else {
			if (!pb_skip_field(&p, end, wt)) {
				return false;
			}
		}
	}
	if (attr_id < 0 || arr == NULL) {
		return true;
	}

	p = arr;
	end = arr + arr_len;
	while (p < end) {
		uint64_t tag = 0ULL;
		uint32_t field, wt;

		if (!pb_read_varint(&p, end, &tag)) {
			return false;
		}
		field = (uint32_t)(tag >> 3);
		wt = (uint32_t)(tag & 7u);
		if (field == 1u && wt == PB_WT_BYTES) {
			const uint8_t *vsl = NULL;
			size_t vlen = 0u;
			struct attr_val_item item;

			if (!pb_read_slice(&p, end, &vsl, &vlen) || !pb_decode_attr_val(vsl, vlen, &item)) {
				return false;
			}
			switch ((uint32_t)attr_id) {
			case RW_SSC_ATTR_NAME:
				if (idx == 0u && item.has_s) {
					copy_sanitized_ascii(out->name, sizeof(out->name), item.s_ptr, item.s_len);
				}
				break;
			case RW_SSC_ATTR_VENDOR:
				if (idx == 0u && item.has_s) {
					copy_sanitized_ascii(out->vendor, sizeof(out->vendor), item.s_ptr, item.s_len);
				}
				break;
			case RW_SSC_ATTR_AVAILABLE:
				if (idx == 0u) {
					if (item.has_b) {
						out->available = item.b_val;
						out->has_available = true;
					} else if (item.has_i) {
						out->available = (item.i_val != 0);
						out->has_available = true;
					}
				}
				break;
			case RW_SSC_ATTR_SAMPLE_RATE:
				if (item.has_f && out->rate_count < RW_SSC_MAX_ATTR_RATES) {
					int64_t mhz = 0;
					if (rw_f32_bits_to_milli(item.f_bits, &mhz) && mhz > 0 && mhz <= 10000000) {
						out->rates_milli_hz[out->rate_count++] = (uint32_t)mhz;
					}
				}
				break;
			case RW_SSC_ATTR_STREAM_TYPE:
				if (idx == 0u && item.has_i && item.i_val >= 0 && item.i_val <= 16) {
					out->stream_type = (uint32_t)item.i_val;
					out->has_stream_type = true;
				}
				break;
			case RW_SSC_ATTR_MOUNT_MATRIX:
				/*
				 * Qualcomm SEE attr_id=20 (SNS_STD_SENSOR_ATTRID_PLACEMENT / Android
				 * AINFO_SENSOR_PLACEMENT) is a 12-float 3x4 physical mounting pose/location
				 * metadata vector (in meters), NOT an unapplied axis-rotation matrix:
				 * ADSP IMU drivers (bmi26x/lsm6dso) already apply *.orient before publishing
				 * SNS_STD_SENSOR_EVENT in standard Android device coordinates (m/s^2).
				 * Record all 12 floats for diagnostics only; never corrupt mount_q16.
				 */
				if (idx < RW_SSC_MAX_PLACEMENT_FLOATS && item.has_f) {
					int64_t mv = 0;
					if (rw_f32_bits_to_milli(item.f_bits, &mv) && mv >= -1000000 && mv <= 1000000) {
						out->placement_milli[idx] = (int32_t)mv;
					}
					if (idx + 1u > out->placement_count) {
						out->placement_count = idx + 1u;
					}
				}
				break;
			default:
				break;
			}
			idx++;
		} else {
			if (!pb_skip_field(&p, end, wt)) {
				return false;
			}
		}
	}
	return true;
}

bool
rw_ssc_pb_decode_attr_event(const uint8_t *payload, size_t len, struct rw_ssc_attr_info *out)
{
	const uint8_t *p, *end;

	if (payload == NULL || out == NULL || len == 0u) {
		return false;
	}
	p = payload;
	end = payload + len;
	memset(out, 0, sizeof(*out));
	while (p < end) {
		uint64_t tag = 0ULL;
		uint32_t field, wt;

		if (!pb_read_varint(&p, end, &tag)) {
			return false;
		}
		field = (uint32_t)(tag >> 3);
		wt = (uint32_t)(tag & 7u);
		if (field == 1u && wt == PB_WT_BYTES) {
			const uint8_t *asl = NULL;
			size_t alen = 0u;
			if (!pb_read_slice(&p, end, &asl, &alen) || !pb_decode_one_attr(asl, alen, out)) {
				return false;
			}
		} else {
			if (!pb_skip_field(&p, end, wt)) {
				return false;
			}
		}
	}
	/*
	 * Always keep mount_q16 at identity for Qualcomm SEE SNS_STD_SENSOR_EVENT:
	 * ADSP drivers already apply platform .orient internally, while attr_id=20
	 * (PLACEMENT) is recorded separately in placement_milli[0..11] for diagnostics.
	 */
	rw_ssc_mount_matrix_identity(out->mount_q16);
	out->has_mount_matrix = false;
	return true;
}

/*
 * Decode msg_id 1025 (SscAccelerometerResponse / SscLightResponse / sns_std_sensor_event).
 * Supports BOTH packed repeated float (wire type 2, observed on SM8750) AND unpacked
 * repeated float (wire type 5, legacy proto2). Rejects truncated or non-4-byte packed arrays.
 */
bool
rw_ssc_pb_decode_std_sensor_event(const uint8_t *payload, size_t len, struct rw_ssc_std_event *out)
{
	const uint8_t *p, *end;

	if (payload == NULL || out == NULL || len == 0u) {
		return false;
	}
	p = payload;
	end = payload + len;
	memset(out, 0, sizeof(*out));
	while (p < end) {
		uint64_t tag = 0ULL;
		uint32_t field, wt;

		if (!pb_read_varint(&p, end, &tag)) {
			return false;
		}
		field = (uint32_t)(tag >> 3);
		wt = (uint32_t)(tag & 7u);
		if (field == 1u && wt == PB_WT_BYTES) {
			/* Packed repeated float */
			const uint8_t *sl = NULL;
			size_t sl_len = 0u;
			if (!pb_read_slice(&p, end, &sl, &sl_len) || (sl_len & 3u) != 0u) {
				return false;
			}
			for (size_t off = 0; off < sl_len; off += 4u) {
				uint32_t bits = rd_le32(sl + off);
				if (out->count < RW_SSC_MAX_STD_FLOATS) {
					int64_t mv = 0;
					out->raw_f32[out->count] = bits;
					out->val_valid[out->count] = rw_f32_bits_to_milli(bits, &mv);
					out->val_milli[out->count] = mv;
					out->count++;
				}
				out->total_count++;
			}
		} else if (field == 1u && wt == PB_WT_FIXED32) {
			/* Unpacked repeated float */
			uint32_t bits = 0u;
			if (!pb_read_fixed32(&p, end, &bits)) {
				return false;
			}
			if (out->count < RW_SSC_MAX_STD_FLOATS) {
				int64_t mv = 0;
				out->raw_f32[out->count] = bits;
				out->val_valid[out->count] = rw_f32_bits_to_milli(bits, &mv);
				out->val_milli[out->count] = mv;
				out->count++;
			}
			out->total_count++;
		} else if (field == 2u && wt == PB_WT_VARINT) {
			uint64_t acc = 0ULL;
			if (!pb_read_varint(&p, end, &acc)) {
				return false;
			}
			out->accuracy = (int32_t)acc;
			out->has_accuracy = true;
		} else {
			if (!pb_skip_field(&p, end, wt)) {
				return false;
			}
		}
	}
	return out->count > 0u || out->has_accuracy;
}

static bool
pb_decode_cal_float_vec(const uint8_t *sl, size_t sl_len, bool is_q16,
    int32_t *dst, uint32_t max_n, uint32_t *cnt, bool *all_ok)
{
	if ((sl_len & 3u) != 0u) {
		return false;
	}
	for (size_t off = 0u; off < sl_len; off += 4u) {
		uint32_t bits = rd_le32(sl + off);
		if (*cnt < max_n) {
			if (is_q16) {
				int32_t qv = 0;
				if (!rw_f32_bits_to_q16(bits, &qv)) {
					*all_ok = false;
				}
				dst[*cnt] = qv;
			} else {
				int64_t mv = 0;
				if (!rw_f32_bits_to_milli(bits, &mv) || mv < -2000000000LL || mv > 2000000000LL) {
					*all_ok = false;
				} else {
					dst[*cnt] = (int32_t)mv;
				}
			}
		}
		(*cnt)++;
	}
	return true;
}

/*
 * Decode QSH SNS_CAL_MSGID_SNS_CAL_EVENT (msg_id=1022, qualcomm/sensinghub sns_cal.proto):
 *   field 1: repeated float bias (uT for mag_cal, rad/s for gyro_cal)
 *   field 2: repeated float scale_factor (3 floats)
 *   field 3: repeated float comp_matrix (9 floats, row-major 3x3)
 *   field 4: required sns_std_sensor_sample_status status (varint 0..3)
 *   field 5: optional fixed32 cal_id
 * Supports both packed (wire type 2) and unpacked (wire type 5) repeated floats.
 */
bool
rw_ssc_pb_decode_cal_event(const uint8_t *payload, size_t len, struct rw_ssc_cal_event *out)
{
	const uint8_t *p, *end;
	uint32_t bias_n = 0u, scale_n = 0u, comp_n = 0u;
	bool bias_ok = true, scale_ok = true, comp_ok = true;

	if (payload == NULL || out == NULL || len == 0u) {
		return false;
	}
	p = payload;
	end = payload + len;
	memset(out, 0, sizeof(*out));
	while (p < end) {
		uint64_t tag = 0ULL;
		uint32_t field, wt;

		if (!pb_read_varint(&p, end, &tag)) {
			return false;
		}
		field = (uint32_t)(tag >> 3);
		wt = (uint32_t)(tag & 7u);
		if (field == 1u && wt == PB_WT_BYTES) {
			const uint8_t *sl = NULL;
			size_t sl_len = 0u;
			if (!pb_read_slice(&p, end, &sl, &sl_len) ||
			    !pb_decode_cal_float_vec(sl, sl_len, false, out->bias_milli, 3u, &bias_n, &bias_ok)) {
				return false;
			}
		} else if (field == 1u && wt == PB_WT_FIXED32) {
			uint8_t tmp[4];
			uint32_t bits = 0u;
			if (!pb_read_fixed32(&p, end, &bits)) {
				return false;
			}
			wr_le32(tmp, bits);
			(void)pb_decode_cal_float_vec(tmp, 4u, false, out->bias_milli, 3u, &bias_n, &bias_ok);
		} else if (field == 2u && wt == PB_WT_BYTES) {
			const uint8_t *sl = NULL;
			size_t sl_len = 0u;
			if (!pb_read_slice(&p, end, &sl, &sl_len) ||
			    !pb_decode_cal_float_vec(sl, sl_len, true, out->scale_q16, 3u, &scale_n, &scale_ok)) {
				return false;
			}
		} else if (field == 2u && wt == PB_WT_FIXED32) {
			uint8_t tmp[4];
			uint32_t bits = 0u;
			if (!pb_read_fixed32(&p, end, &bits)) {
				return false;
			}
			wr_le32(tmp, bits);
			(void)pb_decode_cal_float_vec(tmp, 4u, true, out->scale_q16, 3u, &scale_n, &scale_ok);
		} else if (field == 3u && wt == PB_WT_BYTES) {
			const uint8_t *sl = NULL;
			size_t sl_len = 0u;
			if (!pb_read_slice(&p, end, &sl, &sl_len) ||
			    !pb_decode_cal_float_vec(sl, sl_len, true, out->comp_q16, 9u, &comp_n, &comp_ok)) {
				return false;
			}
		} else if (field == 3u && wt == PB_WT_FIXED32) {
			uint8_t tmp[4];
			uint32_t bits = 0u;
			if (!pb_read_fixed32(&p, end, &bits)) {
				return false;
			}
			wr_le32(tmp, bits);
			(void)pb_decode_cal_float_vec(tmp, 4u, true, out->comp_q16, 9u, &comp_n, &comp_ok);
		} else if (field == 4u && wt == PB_WT_VARINT) {
			uint64_t v = 0ULL;
			if (!pb_read_varint(&p, end, &v)) {
				return false;
			}
			out->status = (v > 3ULL) ? 3 : (int32_t)v;
			out->has_status = true;
		} else if (field == 5u && wt == PB_WT_FIXED32) {
			uint32_t v = 0u;
			if (!pb_read_fixed32(&p, end, &v)) {
				return false;
			}
			out->cal_id = v;
			out->has_cal_id = true;
		} else if (field == 5u && wt == PB_WT_VARINT) {
			uint64_t v = 0ULL;
			if (!pb_read_varint(&p, end, &v)) {
				return false;
			}
			out->cal_id = (uint32_t)v;
			out->has_cal_id = true;
		} else {
			if (!pb_skip_field(&p, end, wt)) {
				return false;
			}
		}
	}
	out->has_bias = (bias_n >= 3u && bias_ok);
	out->has_scale = (scale_n >= 3u && scale_ok);
	out->has_comp_matrix = (comp_n >= 9u && comp_ok);
	return out->has_status || out->has_bias || out->has_scale || out->has_comp_matrix;
}

void
rw_qsh_cal_init(struct rw_qsh_cal_state *st)
{
	if (st != NULL) {
		memset(st, 0, sizeof(*st));
	}
}

bool
rw_qsh_cal_ingest(struct rw_qsh_cal_state *st, const struct rw_ssc_cal_event *ev, int32_t max_bias_milli)
{
	bool bias_nonzero = false;
	bool scale_ok = false;
	bool comp_ok = false;

	if (st == NULL || ev == NULL || max_bias_milli <= 0) {
		return false;
	}
	st->events++;
	if (ev->has_cal_id) {
		st->cal_id = ev->cal_id;
	}
	if (ev->has_bias) {
		for (unsigned i = 0u; i < 3u; i++) {
			int64_t ab = (ev->bias_milli[i] < 0) ? -(int64_t)ev->bias_milli[i] : (int64_t)ev->bias_milli[i];
			if (ab > (int64_t)max_bias_milli) {
				return false;
			}
			if (ab >= 1LL) {
				bias_nonzero = true;
			}
		}
	}
	if (ev->has_scale) {
		scale_ok = true;
		for (unsigned i = 0u; i < 3u; i++) {
			if (ev->scale_q16[i] < 16384 || ev->scale_q16[i] > 262144) {
				scale_ok = false;
				break;
			}
		}
	}
	if (ev->has_comp_matrix) {
		comp_ok = true;
		for (unsigned i = 0u; i < 9u; i++) {
			int64_t ae = (ev->comp_q16[i] < 0) ? -(int64_t)ev->comp_q16[i] : (int64_t)ev->comp_q16[i];
			if (ae > 262144LL) {
				comp_ok = false;
				break;
			}
		}
		if (comp_ok) {
			/* Accept any non-degenerate 3x3 matrix (including axis-swap/soft-iron matrices) */
			for (unsigned r = 0u; r < 3u; r++) {
				int64_t row_max = 0;
				for (unsigned c = 0u; c < 3u; c++) {
					int64_t v = ev->comp_q16[r * 3u + c];
					int64_t av = (v < 0) ? -v : v;
					if (av > row_max) {
						row_max = av;
					}
				}
				if (row_max < 16384LL) {
					comp_ok = false;
					break;
				}
			}
		}
	}

	int32_t st_lv = ev->has_status ? ev->status : 0;
	if (st_lv < 0) {
		st_lv = 0;
	}
	if (st_lv > 3) {
		st_lv = 3;
	}
	/* Ignore empty UNRELIABLE(0) initial heartbeat that carries zero bias and no matrix/scale */
	if (st_lv == 0 && !bias_nonzero && !scale_ok && !comp_ok) {
		return false;
	}
	if (ev->has_bias) {
		for (unsigned i = 0u; i < 3u; i++) {
			st->bias_milli[i] = ev->bias_milli[i];
		}
	}
	st->has_scale = scale_ok;
	if (scale_ok) {
		for (unsigned i = 0u; i < 3u; i++) {
			st->scale_q16[i] = ev->scale_q16[i];
		}
	}
	st->has_comp_matrix = comp_ok;
	if (comp_ok) {
		for (unsigned i = 0u; i < 9u; i++) {
			st->comp_q16[i] = ev->comp_q16[i];
		}
	}
	st->status = st_lv;
	st->valid = true;
	return true;
}

static inline int64_t
rw_q16_div_round(int64_t prod)
{
	return (prod >= 0) ? ((prod + 32768LL) / 65536LL) : ((prod - 32768LL) / 65536LL);
}

/*
 * Apply Qualcomm QSH calibration equation (sns_cal.proto):
 *   Sc = CM * ((S .* SF) - B)
 * Pure 64-bit integer arithmetic (FP_ARITH=0).
 */
bool
rw_qsh_cal_apply_3d(const struct rw_qsh_cal_state *st, int32_t rx, int32_t ry, int32_t rz,
    int32_t clamp_lim, int32_t *ox, int32_t *oy, int32_t *oz)
{
	int64_t s[3] = { (int64_t)rx, (int64_t)ry, (int64_t)rz };
	int64_t t[3];
	int64_t o[3];

	if (st == NULL || !st->valid || clamp_lim <= 0) {
		if (ox != NULL) *ox = rx;
		if (oy != NULL) *oy = ry;
		if (oz != NULL) *oz = rz;
		return false;
	}
	for (unsigned i = 0u; i < 3u; i++) {
		int64_t v = st->has_scale ? rw_q16_div_round(s[i] * (int64_t)st->scale_q16[i]) : s[i];
		t[i] = v - (int64_t)st->bias_milli[i];
	}
	if (st->has_comp_matrix) {
		for (unsigned r = 0u; r < 3u; r++) {
			int64_t acc = (int64_t)st->comp_q16[r * 3u + 0u] * t[0] +
			              (int64_t)st->comp_q16[r * 3u + 1u] * t[1] +
			              (int64_t)st->comp_q16[r * 3u + 2u] * t[2];
			o[r] = rw_q16_div_round(acc);
		}
	} else {
		o[0] = t[0];
		o[1] = t[1];
		o[2] = t[2];
	}
	if (ox != NULL) *ox = (o[0] < -(int64_t)clamp_lim) ? -clamp_lim : ((o[0] > (int64_t)clamp_lim) ? clamp_lim : (int32_t)o[0]);
	if (oy != NULL) *oy = (o[1] < -(int64_t)clamp_lim) ? -clamp_lim : ((o[1] > (int64_t)clamp_lim) ? clamp_lim : (int32_t)o[1]);
	if (oz != NULL) *oz = (o[2] < -(int64_t)clamp_lim) ? -clamp_lim : ((o[2] > (int64_t)clamp_lim) ? clamp_lim : (int32_t)o[2]);
	return true;
}

/*
 * Decode QSH "rotv" (sns_rotv.proto) sns_std_sensor_event into a validated Q16.16 unit
 * quaternion (pure 64-bit integer arithmetic, FP_ARITH=0).
 * Accepts 4 floats (qx, qy, qz, qw) or 5 floats (+ optional heading accuracy in radians).
 */
bool
rw_ssc_std_to_rotv_q16(const struct rw_ssc_std_event *ev, struct rw_rotv_sample *out)
{
	int32_t q[4];
	int64_t n2 = 0;
	int32_t st;

	if (ev == NULL || out == NULL || ev->count < 4u) {
		return false;
	}
	for (unsigned i = 0u; i < 4u; i++) {
		if (!ev->val_valid[i] || !rw_f32_bits_to_q16(ev->raw_f32[i], &q[i])) {
			return false;
		}
		if (q[i] < -78643 || q[i] > 78643) { /* |q_i| <= 1.20 */
			return false;
		}
		n2 += (int64_t)q[i] * (int64_t)q[i];
	}
	/* Unit norm check in Q16.16 squared: 65536^2 = 4294967296; allow [0.81, 1.21] */
	if (n2 < 3478923509LL || n2 > 5196910428LL) {
		return false;
	}
	out->qx_q16 = q[0];
	out->qy_q16 = q[1];
	out->qz_q16 = q[2];
	out->qw_q16 = q[3];
	if (ev->count >= 5u && ev->val_valid[4] && ev->val_milli[4] >= 0 && ev->val_milli[4] <= 10000) {
		out->acc_mrad = (int32_t)ev->val_milli[4];
	} else {
		out->acc_mrad = -1;
	}
	st = ev->has_accuracy ? ev->accuracy : 0;
	if (st < 0) st = 0;
	if (st > 3) st = 3;
	out->status = st;
	return true;
}

bool
rw_ssc_pb_decode_prox_event(const uint8_t *payload, size_t len, struct rw_ssc_prox_event *out)
{
	const uint8_t *p, *end;

	if (payload == NULL || out == NULL || len == 0u) {
		return false;
	}
	p = payload;
	end = payload + len;
	memset(out, 0, sizeof(*out));
	while (p < end) {
		uint64_t tag = 0ULL;
		uint32_t field, wt;

		if (!pb_read_varint(&p, end, &tag)) {
			return false;
		}
		field = (uint32_t)(tag >> 3);
		wt = (uint32_t)(tag & 7u);
		if (field == 1u && wt == PB_WT_VARINT) {
			uint64_t v = 0ULL;
			if (!pb_read_varint(&p, end, &v)) {
				return false;
			}
			out->near = (int32_t)v;
			out->has_near = true;
		} else if (field == 2u && wt == PB_WT_VARINT) {
			uint64_t v = 0ULL;
			if (!pb_read_varint(&p, end, &v)) {
				return false;
			}
			out->distance = (int32_t)v;
		} else if (field == 3u && wt == PB_WT_VARINT) {
			uint64_t v = 0ULL;
			if (!pb_read_varint(&p, end, &v)) {
				return false;
			}
			out->accuracy = (int32_t)v;
		} else {
			if (!pb_skip_field(&p, end, wt)) {
				return false;
			}
		}
	}
	return out->has_near;
}

bool
rw_ssc_pb_decode_resampler_cfg_event(const uint8_t *payload, size_t len, uint32_t *rate_mhz_out)
{
	const uint8_t *p, *end;
	bool got_rate = false;

	if (payload == NULL || len == 0u || rate_mhz_out == NULL) {
		return false;
	}
	*rate_mhz_out = 0u;
	p = payload;
	end = payload + len;
	while (p < end) {
		uint64_t tag = 0ULL;
		uint32_t field, wt;

		if (!pb_read_varint(&p, end, &tag)) {
			return false;
		}
		field = (uint32_t)(tag >> 3);
		wt = (uint32_t)(tag & 7u);
		if (field == 1u && wt == PB_WT_FIXED32) {
			uint32_t bits = 0u;
			int64_t mhz = 0;
			if (!pb_read_fixed32(&p, end, &bits)) {
				return false;
			}
			if (rw_f32_bits_to_milli(bits, &mhz) && mhz > 0 && mhz <= 10000000) {
				*rate_mhz_out = (uint32_t)mhz;
				got_rate = true;
			}
		} else {
			if (!pb_skip_field(&p, end, wt)) {
				return false;
			}
		}
	}
	return got_rate;
}

/* ========================================================================== *
 * Section 4: Mount matrix, accel mg conversion, orientation hysteresis FSM,  *
 *            and ALS EMA/hysteresis -> millinits perceptual curve            *
 * ========================================================================== */

static inline int32_t
clamp_i32(int64_t v, int32_t lo, int32_t hi)
{
	if (v < (int64_t)lo) {
		return lo;
	}
	if (v > (int64_t)hi) {
		return hi;
	}
	return (int32_t)v;
}

static int32_t
mps2_milli_to_mg(int64_t mps2_milli)
{
	/* 1g = 9.80665 m/s^2 -> mg = round(mps2_milli * 100000 / 980665) */
	int64_t num = mps2_milli * 100000LL;
	int64_t res;

	if (num >= 0) {
		res = (num + 490332LL) / 980665LL;
	} else {
		res = (num - 490332LL) / 980665LL;
	}
	return clamp_i32(res, -32000, 32000);
}

/*
 * Pure-integer orthogonality check for a 3x3 Q16.16 rotation matrix:
 * rejects zero, scaled, or misaligned placement vectors (e.g. [0,0,0.102,...])
 * by requiring every row norm^2 in [0.85, 1.15] and |det| in [0.85, 1.15].
 */
bool
rw_ssc_mount_matrix_is_valid(const int32_t mat_q16[9])
{
	int64_t c0, c1, c2, det;

	if (mat_q16 == NULL) {
		return false;
	}
	for (unsigned i = 0u; i < 9u; i++) {
		int64_t a = (mat_q16[i] < 0) ? -(int64_t)mat_q16[i] : (int64_t)mat_q16[i];
		if (a > 75366LL) {              /* > 1.15 in Q16.16 */
			return false;
		}
	}
	for (unsigned r = 0u; r < 3u; r++) {
		int64_t x = mat_q16[r * 3u + 0u];
		int64_t y = mat_q16[r * 3u + 1u];
		int64_t z = mat_q16[r * 3u + 2u];
		int64_t n2 = (x * x + y * y + z * z) / 65536LL;
		if (n2 < 55705LL || n2 > 75366LL) {     /* [0.85, 1.15] in Q16.16 */
			return false;
		}
	}
	c0 = ((int64_t)mat_q16[4] * mat_q16[8] - (int64_t)mat_q16[5] * mat_q16[7]) / 65536LL;
	c1 = ((int64_t)mat_q16[3] * mat_q16[8] - (int64_t)mat_q16[5] * mat_q16[6]) / 65536LL;
	c2 = ((int64_t)mat_q16[3] * mat_q16[7] - (int64_t)mat_q16[4] * mat_q16[6]) / 65536LL;
	det = ((int64_t)mat_q16[0] * c0 - (int64_t)mat_q16[1] * c1 + (int64_t)mat_q16[2] * c2) / 65536LL;
	if (det < 0) {
		det = -det;
	}
	return det >= 55705LL && det <= 75366LL;
}

void
rw_ssc_apply_mount_matrix_mg(const int32_t mat_q16[9],
    int32_t x_mps2_milli, int32_t y_mps2_milli, int32_t z_mps2_milli,
    int32_t *ox_mg, int32_t *oy_mg, int32_t *oz_mg)
{
	int32_t ident[9];
	const int32_t *m = mat_q16;
	int64_t rx, ry, rz;

	if (m == NULL || !rw_ssc_mount_matrix_is_valid(m)) {
		rw_ssc_mount_matrix_identity(ident);
		m = ident;
	}
	rx = ((int64_t)m[0] * x_mps2_milli + (int64_t)m[1] * y_mps2_milli + (int64_t)m[2] * z_mps2_milli) / 65536LL;
	ry = ((int64_t)m[3] * x_mps2_milli + (int64_t)m[4] * y_mps2_milli + (int64_t)m[5] * z_mps2_milli) / 65536LL;
	rz = ((int64_t)m[6] * x_mps2_milli + (int64_t)m[7] * y_mps2_milli + (int64_t)m[8] * z_mps2_milli) / 65536LL;
	if (ox_mg != NULL) {
		*ox_mg = mps2_milli_to_mg(rx);
	}
	if (oy_mg != NULL) {
		*oy_mg = mps2_milli_to_mg(ry);
	}
	if (oz_mg != NULL) {
		*oz_mg = mps2_milli_to_mg(rz);
	}
}

void
rw_ssc_apply_mount_matrix_mrad(const int32_t mat_q16[9],
    int32_t rx_mrad, int32_t ry_mrad, int32_t rz_mrad,
    int32_t *ox_mrad, int32_t *oy_mrad, int32_t *oz_mrad)
{
	int32_t ident[9];
	const int32_t *m = mat_q16;
	int64_t rx, ry, rz;

	if (m == NULL || !rw_ssc_mount_matrix_is_valid(m)) {
		rw_ssc_mount_matrix_identity(ident);
		m = ident;
	}
	rx = ((int64_t)m[0] * rx_mrad + (int64_t)m[1] * ry_mrad + (int64_t)m[2] * rz_mrad) / 65536LL;
	ry = ((int64_t)m[3] * rx_mrad + (int64_t)m[4] * ry_mrad + (int64_t)m[5] * rz_mrad) / 65536LL;
	rz = ((int64_t)m[6] * rx_mrad + (int64_t)m[7] * ry_mrad + (int64_t)m[8] * rz_mrad) / 65536LL;
	if (ox_mrad != NULL) {
		*ox_mrad = clamp_i32(rx, -35000, 35000);
	}
	if (oy_mrad != NULL) {
		*oy_mrad = clamp_i32(ry, -35000, 35000);
	}
	if (oz_mrad != NULL) {
		*oz_mrad = clamp_i32(rz, -35000, 35000);
	}
}

uint32_t
rw_sensors_default_enable_mask(uint32_t boot_mode, unsigned discovered_count,
    bool user_override, uint32_t cur_mask)
{
	if (user_override) {
		return cur_mask;
	}
	if (boot_mode < 2u) {
		return cur_mask;
	}
	if (discovered_count >= 1u && cur_mask == 0u) {
		/*
		 * boot_mode == 2 (default): ACCEL + ALS telemetry only (0x03).
		 * NX789J's stk_stk3a7x sits under the BOE NT37801 OLED panel (+51..+223 lux
		 * white-page self-emission crosstalk) and CoreBrightness owns brightness control.
		 * boot_mode >= 3 (nx789j_sensors=3): opt-in crosstalk-guarded kernel auto-BL (0x07).
		 */
		return (boot_mode >= 3u) ? RW_SENSOR_EN_AUTO_BL_OPTIN : RW_SENSOR_EN_DEFAULT_STAGE2;
	}
	return cur_mask;
}

/* ---- Pure sensors supervisory loop sleep cadence (host-testable, FP_ARITH=0) ---- */
static inline uint32_t __attribute__((unused))
rw_sensors_worker_sleep_ms(bool panel_dark, uint32_t active_sub_mask, uint32_t enable_mask,
    uint32_t gyro_client_refs, bool gyro_subscribed)
{
	if (active_sub_mask == 0u && !gyro_subscribed) {
		if (panel_dark || (enable_mask == 0u && gyro_client_refs == 0u)) {
			return 1000u;
		}
	}
	return 250u;
}
/* ---- End pure sensors supervisory loop sleep cadence ---- */

/* ---- Pure v26 sensors dark-suspended sleep cadence (host-testable, FP_ARITH=0) ---- */
static inline uint32_t __attribute__((unused))
rw_sensors_worker_sleep_ms_v26(uint32_t base_ms, bool panel_dark, uint32_t active_sub_mask,
    bool gyro_subscribed, bool coalesce)
{
	if (panel_dark && coalesce && active_sub_mask == 0u && !gyro_subscribed && base_ms == 1000u) {
		return 5000u; /* 0.2 Hz in dark-suspended standby; redwood_sensors_panel_wake() wakes immediately */
	}
	return base_ms;
}
/* ---- End pure v26 sensors dark-suspended sleep cadence ---- */

/*
 * Wave-16 bright-idle adaptive supervisory sleep cadence (FP_ARITH=0, host-testable):
 *   - Dark-screen standby: preserves v26 5000 ms (0.2 Hz) unchanged via rw_sensors_worker_sleep_ms_v26().
 *   - Bright active (any on-demand IMU/prox client refs, gyro active, ALS ramp/dwell active,
 *     or Stage-1 attr/reprobe window): stays at 250 ms for fast watchdog/ramp reaction.
 *   - Bright steady-idle (default en=0x3 accel+ALS only, no client refs, no active ALS ramp/dwell,
 *     Stage-1 settled): widens to 1000 ms (1 Hz, -75% bright-idle wakeups) because panel-off
 *     (redwood_sensors_panel_wake), ioctl/sysctl (ctl_seq++), and ALS triggers (pending_bl_update)
 *     all wake the worker immediately via wakeup(&g_sns).
 */
uint32_t
rw_sensors_worker_sleep_ms_w16(bool panel_dark, uint32_t active_sub_mask, uint32_t enable_mask,
    uint32_t any_client_refs, bool gyro_subscribed, bool als_ramp_active,
    bool als_dwell_active, bool need_attr_or_reprobe, bool coalesce)
{
	uint32_t base_ms = rw_sensors_worker_sleep_ms(panel_dark, active_sub_mask, enable_mask,
	    any_client_refs, gyro_subscribed);
	uint32_t v26_ms = rw_sensors_worker_sleep_ms_v26(base_ms, panel_dark, active_sub_mask,
	    gyro_subscribed, coalesce);

	if (panel_dark || v26_ms >= 1000u) {
		return v26_ms;
	}
	if (any_client_refs == 0u && !gyro_subscribed && !als_ramp_active &&
	    !als_dwell_active && !need_attr_or_reprobe) {
		return 1000u;
	}
	return v26_ms;
}

/*
 * Wave-16 low-power continuous fallback rate picker for ALS (<= 1 Hz) & Proximity (<= 2 Hz):
 * Prevents misconfigured/continuous SSC attributes from accidentally subscribing at 10 Hz+.
 */
uint32_t
rw_ssc_pick_low_power_rate_milli_hz(const struct rw_ssc_attr_info *attr, uint32_t max_mhz,
    uint32_t fallback_mhz)
{
	uint32_t best = 0u;

	if (max_mhz == 0u) {
		return fallback_mhz;
	}
	if (attr != NULL && attr->rate_count > 0u) {
		for (unsigned i = 0u; i < attr->rate_count && i < RW_SSC_MAX_ATTR_RATES; i++) {
			uint32_t r = attr->rates_milli_hz[i];
			if (r > 0u && r <= max_mhz && (best == 0u || r < best)) {
				best = r;
			}
		}
	}
	return (best != 0u) ? best : fallback_mhz;
}

/*
 * Wave-17 Qualcomm QSH inline resampler & batching policy (verified against qualcomm/sensinghub
 * sns_client.proto / sns_std.proto; pure integer, FP_ARITH=0):
 *   - On NX789J (SM8750), bmi26x advertises only 3 high hardware ODRs (>= 100 Hz). Subscribing
 *     directly at 20 Hz without resampler_config makes bmi26x ceil to ~102 Hz (195k indications /
 *     32 min). Enabling QSH inline resampler_config (FIXED, filter=true) whenever the sensor's
 *     lowest advertised ODR exceeds target_rate + 5 Hz decimates on ADSP to exact 20.0 Hz while
 *     automatically disabling resampling for 100..200 Hz ARKit/Camera VIO streams.
 *   - Batching (sns_std_request.batching.batch_period) coalesces bright-idle AP QMI wakeups to
 *     4 Hz (250 ms) for idle accel and <=1 Hz (1000 ms) for ON_CHANGE ALS, while dropping to 0 us
 *     immediately whenever any userland IMU client (Compass/Measure/ARKit/EIS) or raw_dev is active.
 */
bool
rw_ssc_accel_needs_resampler(const struct rw_ssc_attr_info *attr, uint32_t rate_mhz)
{
	uint32_t min_hw_mhz = 0u;

	if (attr == NULL || attr->rate_count == 0u || rate_mhz == 0u) {
		return false;
	}
	for (unsigned i = 0u; i < attr->rate_count && i < RW_SSC_MAX_ATTR_RATES; i++) {
		uint32_t r = attr->rates_milli_hz[i];
		if (r > 0u && (min_hw_mhz == 0u || r < min_hw_mhz)) {
			min_hw_mhz = r;
		}
	}
	if (min_hw_mhz == 0u) {
		return false;
	}
	return (min_hw_mhz > rate_mhz) && ((min_hw_mhz - rate_mhz) > RW_SENSOR_RESAMPLER_MIN_GAP_MHZ);
}

uint32_t
rw_sensors_pick_batch_period_us(enum rw_sensor_kind kind, uint32_t target_hz,
    uint32_t enable_mask, uint32_t client_refs)
{
	if (kind == RW_SENSOR_ACCEL) {
		if (client_refs > 0u || (enable_mask & RW_SENSOR_EN_RAW_ACCEL_DEV) != 0u ||
		    target_hz > RW_SENSOR_ACCEL_HZ_MAX) {
			return 0u;
		}
		return RW_SENSOR_ACCEL_IDLE_BATCH_US;
	}
	if (kind == RW_SENSOR_ALS) {
		return RW_SENSOR_ALS_IDLE_BATCH_US;
	}
	return 0u;
}

/*
 * Wave-18 QSH stream topology transition guard (FP_ARITH=0, host-testable):
 * When switching an active accel subscription across inline-resampler modes (e.g. 20 Hz resampled
 * idle <-> 100 Hz native ARKit VIO) or exiting QSH batching (250 ms -> 0 us), sending DISABLE
 * before the new CONFIG cleanly flushes the ADSP resampler/batch FIFO so ARKit receives crisp
 * unbatched hardware timestamps immediately with zero residual group-delay or 20 Hz burst jitter.
 * In-place high-rate steps (e.g. 100 -> 200 Hz, rsmp=0->0, batch=0->0) stay seamless without DISABLE.
 */
bool
rw_sensors_reconfig_needs_disable(bool was_sub, bool prev_rsmp, bool new_rsmp,
    uint32_t prev_batch_us, uint32_t new_batch_us)
{
	if (!was_sub) {
		return false;
	}
	return (prev_rsmp != new_rsmp) || (prev_batch_us > 0u && new_batch_us == 0u);
}

/*
 * Wave-16 /dev/redwood-sensors ALS wakeup throttle (FP_ARITH=0):
 * Kernel telemetry & rw_als_filter_update_ex() still process every ALS sample in real time,
 * while userland /dev/redwood-sensors push suppresses minor OLED-crosstalk micro-jitter
 * (< 5 lux and < 10% within 10 s, or < 1 s burst) to eliminate >90% futile backboardd wakeups.
 */
bool
rw_sensors_als_should_push_dev(bool prev_valid, uint32_t prev_lux_milli, uint64_t prev_ms,
    uint32_t new_lux_milli, uint64_t now_ms)
{
	uint32_t diff, thresh;

	if (!prev_valid) {
		return true;
	}
	diff = (new_lux_milli > prev_lux_milli) ?
	    (new_lux_milli - prev_lux_milli) : (prev_lux_milli - new_lux_milli);
	if (diff == 0u) {
		return false;
	}
	if (now_ms >= prev_ms && (now_ms - prev_ms) >= RW_ALS_DEV_PUSH_KEEPALIVE_MS && diff >= 1000u) {
		return true;
	}
	if (now_ms < prev_ms || (now_ms - prev_ms) < RW_ALS_DEV_PUSH_MIN_MS) {
		return false;
	}
	thresh = prev_lux_milli / 10u;
	if (thresh < RW_ALS_DEV_PUSH_DELTA_MLUX) {
		thresh = RW_ALS_DEV_PUSH_DELTA_MLUX;
	}
	return diff >= thresh;
}

uint32_t
rw_ssc_pick_accel_rate_milli_hz(const struct rw_ssc_attr_info *attr, uint32_t target_hz)
{
	uint32_t clamped_hz = target_hz;
	uint32_t target_mhz, best = 0u, best_diff = 0xFFFFFFFFu;

	if (clamped_hz < RW_SENSOR_ACCEL_HZ_MIN) {
		clamped_hz = RW_SENSOR_ACCEL_HZ_MIN;
	} else if (clamped_hz > RW_SENSOR_ACCEL_HZ_MAX) {
		clamped_hz = RW_SENSOR_ACCEL_HZ_MAX;
	}
	target_mhz = clamped_hz * 1000u;
	if (attr == NULL || attr->rate_count == 0u) {
		return target_mhz;
	}
	/* Prefer an advertised rate inside [10, 26] Hz closest to target_hz (SM8750 IMUs often advertise 26 Hz) */
	for (unsigned i = 0; i < attr->rate_count && i < RW_SSC_MAX_ATTR_RATES; i++) {
		uint32_t r = attr->rates_milli_hz[i];
		if (r >= RW_SENSOR_ACCEL_HZ_MIN * 1000u && r <= 26500u) {
			uint32_t d = (r > target_mhz) ? (r - target_mhz) : (target_mhz - r);
			if (d < best_diff) {
				best_diff = d;
				best = r;
			}
		}
	}
	if (best != 0u) {
		return best;
	}
	/* Otherwise pick lowest advertised rate >= 10 Hz, else clamped target */
	for (unsigned i = 0; i < attr->rate_count && i < RW_SSC_MAX_ATTR_RATES; i++) {
		uint32_t r = attr->rates_milli_hz[i];
		if (r >= RW_SENSOR_ACCEL_HZ_MIN * 1000u && (best == 0u || r < best)) {
			best = r;
		}
	}
	return (best != 0u && best <= 55000u) ? best : target_mhz;
}

uint32_t
rw_ssc_pick_gyro_rate_milli_hz(const struct rw_ssc_attr_info *attr, uint32_t target_hz)
{
	uint32_t clamped_hz = target_hz ? target_hz : RW_SENSOR_GYRO_HZ_DEFAULT;
	uint32_t target_mhz, best = 0u, best_diff = 0xFFFFFFFFu;

	if (clamped_hz < RW_SENSOR_GYRO_HZ_MIN) {
		clamped_hz = RW_SENSOR_GYRO_HZ_MIN;
	} else if (clamped_hz > RW_SENSOR_GYRO_HZ_MAX) {
		clamped_hz = RW_SENSOR_GYRO_HZ_MAX;
	}
	target_mhz = clamped_hz * 1000u;
	if (attr == NULL || attr->rate_count == 0u) {
		return target_mhz;
	}
	/* Prefer an advertised rate inside [50, 215] Hz closest to target_hz (SM8750 IMUs advertise 104/208 Hz) */
	for (unsigned i = 0; i < attr->rate_count && i < RW_SSC_MAX_ATTR_RATES; i++) {
		uint32_t r = attr->rates_milli_hz[i];
		if (r >= RW_SENSOR_GYRO_HZ_MIN * 1000u && r <= 215000u) {
			uint32_t d = (r > target_mhz) ? (r - target_mhz) : (target_mhz - r);
			if (d < best_diff) {
				best_diff = d;
				best = r;
			}
		}
	}
	if (best != 0u) {
		return best;
	}
	for (unsigned i = 0; i < attr->rate_count && i < RW_SSC_MAX_ATTR_RATES; i++) {
		uint32_t r = attr->rates_milli_hz[i];
		if (r >= RW_SENSOR_GYRO_HZ_MIN * 1000u && (best == 0u || r < best)) {
			best = r;
		}
	}
	return (best != 0u && best <= 420000u) ? best : target_mhz;
}

uint32_t
rw_ssc_pick_accel_high_rate_milli_hz(const struct rw_ssc_attr_info *attr, uint32_t target_hz)
{
	uint32_t clamped_hz, target_mhz, best = 0u, best_diff = 0xFFFFFFFFu;

	if (target_hz <= RW_SENSOR_ACCEL_HZ_MAX) {
		return rw_ssc_pick_accel_rate_milli_hz(attr, target_hz);
	}
	clamped_hz = target_hz;
	if (clamped_hz > RW_SENSOR_ACCEL_HIGH_HZ_MAX) {
		clamped_hz = RW_SENSOR_ACCEL_HIGH_HZ_MAX;
	}
	target_mhz = clamped_hz * 1000u;
	if (attr == NULL || attr->rate_count == 0u) {
		return target_mhz;
	}
	/* Prefer an advertised rate inside [25, 215] Hz closest to target_hz (SM8750 IMUs: 52/104/208 Hz) */
	for (unsigned i = 0; i < attr->rate_count && i < RW_SSC_MAX_ATTR_RATES; i++) {
		uint32_t r = attr->rates_milli_hz[i];
		if (r >= 25000u && r <= 215000u) {
			uint32_t d = (r > target_mhz) ? (r - target_mhz) : (target_mhz - r);
			if (d < best_diff) {
				best_diff = d;
				best = r;
			}
		}
	}
	if (best != 0u) {
		return best;
	}
	for (unsigned i = 0; i < attr->rate_count && i < RW_SSC_MAX_ATTR_RATES; i++) {
		uint32_t r = attr->rates_milli_hz[i];
		if (r >= 25000u && (best == 0u || r < best)) {
			best = r;
		}
	}
	return (best != 0u && best <= 420000u) ? best : target_mhz;
}

uint32_t
rw_ssc_pick_mag_rate_milli_hz(const struct rw_ssc_attr_info *attr, uint32_t target_hz)
{
	uint32_t clamped_hz = target_hz ? target_hz : RW_SENSOR_MAG_HZ_DEFAULT;
	uint32_t target_mhz, best = 0u, best_diff = 0xFFFFFFFFu;

	if (clamped_hz < RW_SENSOR_MAG_HZ_MIN) {
		clamped_hz = RW_SENSOR_MAG_HZ_MIN;
	} else if (clamped_hz > RW_SENSOR_MAG_HZ_MAX) {
		clamped_hz = RW_SENSOR_MAG_HZ_MAX;
	}
	target_mhz = clamped_hz * 1000u;
	if (attr == NULL || attr->rate_count == 0u) {
		return target_mhz;
	}
	/* Prefer an advertised rate inside [5, 105] Hz closest to target_hz (ak0991x: 10/20/50/100 Hz) */
	for (unsigned i = 0; i < attr->rate_count && i < RW_SSC_MAX_ATTR_RATES; i++) {
		uint32_t r = attr->rates_milli_hz[i];
		if (r >= RW_SENSOR_MAG_HZ_MIN * 1000u && r <= 105000u) {
			uint32_t d = (r > target_mhz) ? (r - target_mhz) : (target_mhz - r);
			if (d < best_diff) {
				best_diff = d;
				best = r;
			}
		}
	}
	if (best != 0u) {
		return best;
	}
	for (unsigned i = 0; i < attr->rate_count && i < RW_SSC_MAX_ATTR_RATES; i++) {
		uint32_t r = attr->rates_milli_hz[i];
		if (r >= RW_SENSOR_MAG_HZ_MIN * 1000u && (best == 0u || r < best)) {
			best = r;
		}
	}
	return (best != 0u && best <= 110000u) ? best : target_mhz;
}

uint32_t
rw_sensors_effective_accel_hz(uint32_t base_hz, uint32_t accel_client_refs, uint32_t accel_target_hz)
{
	uint32_t eff = base_hz ? base_hz : RW_SENSOR_ACCEL_HZ_DEFAULT;

	if (eff < RW_SENSOR_ACCEL_HZ_MIN) {
		eff = RW_SENSOR_ACCEL_HZ_MIN;
	} else if (eff > RW_SENSOR_ACCEL_HZ_MAX) {
		eff = RW_SENSOR_ACCEL_HZ_MAX;
	}
	if (accel_client_refs > 0u) {
		uint32_t hi = accel_target_hz ? accel_target_hz : RW_SENSOR_ACCEL_HIGH_HZ_DEFAULT;
		if (hi < RW_SENSOR_ACCEL_HIGH_HZ_MIN) {
			hi = RW_SENSOR_ACCEL_HIGH_HZ_MIN;
		} else if (hi > RW_SENSOR_ACCEL_HIGH_HZ_MAX) {
			hi = RW_SENSOR_ACCEL_HIGH_HZ_MAX;
		}
		if (hi > eff) {
			eff = hi;
		}
	}
	return eff;
}

uint32_t
rw_sensors_effective_mag_hz(bool sysctl_mag_on, uint32_t mag_client_refs, uint32_t mag_target_hz)
{
	if (mag_client_refs > 0u) {
		uint32_t hz = mag_target_hz ? mag_target_hz : RW_SENSOR_MAG_HZ_DEFAULT;
		if (hz < RW_SENSOR_MAG_HZ_MIN) {
			hz = RW_SENSOR_MAG_HZ_MIN;
		} else if (hz > RW_SENSOR_MAG_HZ_MAX) {
			hz = RW_SENSOR_MAG_HZ_MAX;
		}
		return hz;
	}
	return sysctl_mag_on ? 10u : 0u;
}

/*
 * Dark-screen-aware on-demand client reference / rate control helper (FP_ARITH=0).
 *   - enable == 0: decrement refcount; clear target_hz when refs drops to 0.
 *   - enable == 1: acquire ref (capped at 16) and escalate target_hz; updates last_poll_ms.
 *   - enable == 2: keepalive / rate update / post-watchdog re-arm without leaking extra refs.
 *                  During panel_dark with *refs == 0, keepalive is intentionally a no-op so
 *                  background/dark-screen polls never resurrect stale refs or break 5000 ms standby.
 * Returns true iff the kernel worker should be woken immediately (!panel_dark and state changed).
 */
bool
rw_sensors_ctl_apply_dark_aware(uint32_t enable, uint32_t rate_hz, uint32_t hz_min,
    uint32_t hz_max, uint32_t hz_def, bool panel_dark, uint32_t *refs,
    uint32_t *target_hz, uint64_t *last_poll_ms, uint64_t now_ms)
{
	uint32_t prev_refs, prev_hz;

	if (refs == NULL || target_hz == NULL || last_poll_ms == NULL) {
		return false;
	}
	prev_refs = *refs;
	prev_hz = *target_hz;
	if (enable != 0u) {
		uint32_t hz = rate_hz ? rate_hz : hz_def;
		if (hz < hz_min) {
			hz = hz_min;
		}
		if (hz > hz_max) {
			hz = hz_max;
		}
		if (enable == 2u) {
			if (panel_dark && *refs == 0u) {
				return false;
			}
			if (*refs == 0u) {
				*refs = 1u;
				*target_hz = hz;
			} else if (*refs == 1u || hz > *target_hz) {
				*target_hz = hz;
			}
		} else {
			if (*refs < 16u) {
				(*refs)++;
			}
			if (*refs == 1u || hz > *target_hz) {
				*target_hz = hz;
			}
		}
		*last_poll_ms = now_ms;
	} else {
		if (*refs > 0u) {
			(*refs)--;
		}
		if (*refs == 0u) {
			*target_hz = 0u;
		}
	}
	return !panel_dark && (prev_refs != *refs || prev_hz != *target_hz);
}

/*
 * On-demand proximity subscription decision (FP_ARITH=0):
 *   - Normal standby (panel_dark && prox_client_refs == 0): strictly false -> sub=0x0, 5000 ms standby.
 *   - Active phone call ear-blanking (panel_dark && prox_client_refs > 0 && prox_wake_dark): true
 *     so ON_CHANGE proximity interrupt detects ear-away to wake the display.
 *   - Bright screen (!panel_dark): true when sysctl RW_SENSOR_EN_PROX or prox_client_refs > 0.
 */
bool
rw_sensors_want_prox(bool panel_dark, bool svc_ok, bool sysctl_prox_on,
    uint32_t prox_client_refs, bool prox_wake_dark)
{
	if (!svc_ok) {
		return false;
	}
	if (panel_dark) {
		return (prox_client_refs > 0u && prox_wake_dark);
	}
	return sysctl_prox_on || (prox_client_refs > 0u);
}

/*
 * Wave-14 atomic on-demand proximity refcount & dark-wake FSM (FP_ARITH=0):
 *   - enable == 1 (acquire): refuses bright-only pocket refs while panel_dark so dark=1 stays
 *     sub=0x0 / 5000 ms standby; otherwise increments refs (<= 16) and ORs in wake_dark.
 *   - enable == 2 (atomic update/keepalive):
 *       * panel_dark && !wake_dark: releases single bright-only ref cleanly (0 leaks / 0 dark wakes).
 *       * !panel_dark || wake_dark != 0: acquires refs=1 if 0; if refs == 1 updates prox_wake_dark
 *         ATOMICALLY so active(2) <-> pocket(3) never drops & resubscribes SSC proximity; if
 *         refs > 1 ORs in wake_dark to preserve concurrent active-call clients.
 *   - enable == 0 (release): decrements refs and clears prox_wake_dark on zero.
 */
bool
rw_sensors_prox_ctl_apply(uint32_t enable, uint32_t wake_dark, bool panel_dark,
    uint32_t *refs, bool *prox_wake_dark, uint64_t *last_poll_ms, uint64_t now_ms)
{
	uint32_t prev_refs;
	bool prev_wd;

	if (refs == NULL || prox_wake_dark == NULL || last_poll_ms == NULL) {
		return false;
	}
	prev_refs = *refs;
	prev_wd = *prox_wake_dark;

	if (enable == 1u) {
		if (panel_dark && wake_dark == 0u) {
			if (*refs > 0u && !*prox_wake_dark) {
				*refs = 0u;
				*prox_wake_dark = false;
			}
			return prev_refs != *refs || prev_wd != *prox_wake_dark;
		}
		if (*refs < 16u) {
			(*refs)++;
		}
		if (wake_dark != 0u) {
			*prox_wake_dark = true;
		}
		*last_poll_ms = now_ms;
	} else if (enable == 2u) {
		if (panel_dark && wake_dark == 0u) {
			if (*refs == 1u) {
				*refs = 0u;
				*prox_wake_dark = false;
				return true;
			}
			if (*refs > 1u) {
				*last_poll_ms = now_ms;
			}
			return false;
		}
		if (*refs == 0u) {
			*refs = 1u;
			*prox_wake_dark = (wake_dark != 0u);
			*last_poll_ms = now_ms;
		} else if (*refs == 1u) {
			*prox_wake_dark = (wake_dark != 0u);
			*last_poll_ms = now_ms;
		} else {
			if (wake_dark != 0u) {
				*prox_wake_dark = true;
			}
			*last_poll_ms = now_ms;
		}
	} else {
		if (*refs > 0u) {
			(*refs)--;
		}
		if (*refs == 0u) {
			*prox_wake_dark = false;
		}
	}
	return prev_refs != *refs || prev_wd != *prox_wake_dark;
}

/*
 * Wave-14 ON-CHANGE proximity event deduplicator (FP_ARITH=0):
 * Always emits the first reading after (re-)subscription (!prev_valid) and every real
 * FAR <-> NEAR transition with zero delay, while suppressing duplicate unchanged echoes.
 */
bool
rw_sensors_prox_should_emit(bool prev_valid, int32_t prev_near, int32_t new_near)
{
	if (!prev_valid) {
		return true;
	}
	return (prev_near != 0) != (new_near != 0);
}

/*
 * Pure-integer QTimer (19.2 MHz SSC) -> mach_absolute_time() (19.2 MHz CNTVCT_EL0) clock sync
 * (FP_ARITH=0, 0 ___udivti3, 100% unsigned modular arithmetic -> zero signed-overflow UB):
 *   - Tracks minimum-latency offset floor (IEEE 1588 / Apple SPU / Android TimeSync):
 *       * Lower-latency arrival (err in [-500 ms, 0)) snaps offset down to true hardware floor.
 *       * Delayed/batched arrival (err in (0, +500 ms]) drifts offset upward by at most
 *         min(err >> 10, 19 ticks ~= 1 us) so 20 ms GLINK batch jitter preserves intra-batch
 *         4.807 ms (208 Hz) hardware spacing to < 0.1%.
 *       * Discontinuity > 500 ms (ADSP SSR / deep sleep) triggers immediate step resync.
 *   - Bounds output lag to [now_abs - 250 ms, now_abs] without unsigned underflow.
 *   - Enforces strict per-stream monotonicity (*stream_last_ts) for ARKit VIO / CoreMotion.
 */
void
rw_qtimer_sync_init(struct rw_qtimer_sync *sync)
{
	if (sync != NULL) {
		memset(sync, 0, sizeof(*sync));
	}
}

void
rw_qtimer_sync_reset_offset(struct rw_qtimer_sync *sync)
{
	if (sync != NULL) {
		sync->initialized = false;
		sync->offset_abs = 0ULL;
		sync->offset_cont = 0ULL;
	}
}

/*
 * Wave 18 batch-newest QTimer floor primer (FP_ARITH=0, 0 ___udivti3):
 * When a multi-sample QSH batched indication arrives (e.g. 5 samples @ 20 Hz in a 250 ms batch),
 * priming offset_cont with the newest sample's hardware timestamp BEFORE mapping samples 0..N-1
 * prevents cold-boot sample 0 (lag ~215 ms) from initializing offset_cont too high and clamping
 * samples 1..4 to identical timestamps, and keeps all samples within a lower-latency batch on one
 * coherent offset floor with 0 intra-batch spacing distortion.
 */
void
rw_qtimer_sync_prime_cont(struct rw_qtimer_sync *sync, uint64_t newest_qtimer_ts,
    uint64_t now_cont, uint64_t now_abs)
{
	uint64_t sleep_delta, obs_cont;

	if (sync == NULL || newest_qtimer_ts == 0ULL) {
		return;
	}
	if (now_cont < now_abs) {
		now_cont = now_abs;
	}
	sleep_delta = now_cont - now_abs;
	obs_cont = now_cont - newest_qtimer_ts;
	if (!sync->initialized) {
		sync->offset_cont = obs_cont;
		sync->offset_abs = now_abs - newest_qtimer_ts;
		sync->last_sleep_delta = sleep_delta;
		sync->initialized = true;
		return;
	}
	if (sleep_delta > sync->last_sleep_delta) {
		if (sleep_delta - sync->last_sleep_delta >= RW_QT_TICKS_PER_MS) {
			sync->sleep_bridge_count++;
		}
		sync->last_sleep_delta = sleep_delta;
	}
	uint64_t delta_u = obs_cont - sync->offset_cont;
	if (delta_u >= (0ULL - RW_QT_STEP_RESYNC_TICKS)) {
		sync->offset_cont = obs_cont;
		sync->offset_abs = sync->offset_cont - sleep_delta;
	}
}

/*
 * Wave 15 continuous-clock QTimer synchronizer (FP_ARITH=0, 0 ___udivti3):
 *   - Hardware ADSP QTimer (19.2 MHz) and ARM64 CNTVCT_EL0 / mach_continuous_time() tick
 *     on the identical continuous oscillator (never paused during system sleep).
 *   - Locking offset_cont in the mach_continuous_time() domain eliminates sleep-induced
 *     offset discontinuities and spurious resyncs (sleep_bridge_count++, resync_count == 0),
 *     while projecting strictly monotonic timestamps back to mach_absolute_time() for
 *     IOHIDEvent / CoreMotion / ARKit 6-DoF VIO consumers.
 */
uint64_t
rw_qtimer_sync_map_cont(struct rw_qtimer_sync *sync, uint64_t qtimer_ts,
    uint64_t now_cont, uint64_t now_abs, uint64_t *stream_last_ts)
{
	uint64_t mapped;

	if (now_cont < now_abs) {
		now_cont = now_abs;
	}
	if (sync == NULL) {
		mapped = now_abs ? now_abs : 1ULL;
		if (stream_last_ts != NULL) {
			if (*stream_last_ts != 0ULL && mapped <= *stream_last_ts) {
				mapped = (*stream_last_ts < ~0ULL) ? (*stream_last_ts + 1ULL) : ~0ULL;
			}
			*stream_last_ts = mapped;
		}
		return mapped;
	}

	uint64_t sleep_delta = now_cont - now_abs;
	if (sync->initialized && sleep_delta > sync->last_sleep_delta) {
		if (sleep_delta - sync->last_sleep_delta >= RW_QT_TICKS_PER_MS) {
			sync->sleep_bridge_count++;
		}
		sync->last_sleep_delta = sleep_delta;
	}

	if (qtimer_ts == 0ULL) {
		sync->fallback_count++;
		mapped = now_abs ? now_abs : 1ULL;
	} else {
		uint64_t obs_cont = now_cont - qtimer_ts;
		uint64_t lag = 0ULL;

		if (!sync->initialized) {
			sync->offset_cont = obs_cont;
			sync->offset_abs = now_abs - qtimer_ts;
			sync->last_sleep_delta = sleep_delta;
			sync->initialized = true;
		} else {
			uint64_t delta_u = obs_cont - sync->offset_cont;
			if (delta_u <= RW_QT_STEP_RESYNC_TICKS) {
				uint64_t step = delta_u >> 13;
				if (step > RW_QT_DRIFT_CAP_TICKS) {
					step = RW_QT_DRIFT_CAP_TICKS;
				}
				sync->offset_cont += step;
				lag = delta_u - step;
			} else if (delta_u >= (0ULL - RW_QT_STEP_RESYNC_TICKS)) {
				/* Lower transport delay -> snap down to true hardware floor */
				sync->offset_cont = obs_cont;
				lag = 0ULL;
			} else {
				/* > 500 ms hardware discontinuity (ADSP SSR) -> step resync */
				sync->offset_cont = obs_cont;
				sync->resync_count++;
				lag = 0ULL;
			}
			sync->offset_abs = sync->offset_cont - sleep_delta;
		}

		if (lag > RW_QT_MAX_LAG_TICKS) {
			lag = RW_QT_MAX_LAG_TICKS;
			sync->clamp_count++;
		}
		if (now_abs == 0ULL || lag >= now_abs) {
			mapped = 1ULL;
			if (now_abs != 1ULL) {
				sync->clamp_count++;
			}
		} else {
			mapped = now_abs - lag;
		}
		sync->mapped_count++;
	}

	if (stream_last_ts != NULL) {
		if (*stream_last_ts != 0ULL && mapped <= *stream_last_ts) {
			mapped = (*stream_last_ts < ~0ULL) ? (*stream_last_ts + 1ULL) : ~0ULL;
			sync->clamp_count++;
		}
		*stream_last_ts = mapped;
	}
	return mapped;
}

uint64_t
rw_qtimer_sync_map(struct rw_qtimer_sync *sync, uint64_t qtimer_ts, uint64_t now_abs,
    uint64_t *stream_last_ts)
{
	return rw_qtimer_sync_map_cont(sync, qtimer_ts, now_abs, now_abs, stream_last_ts);
}

static inline int64_t
rw_mag_abs64(int32_t v)
{
	int64_t x = (int64_t)v;
	return (x < 0) ? -x : x;
}

void
rw_mag_cal_init(struct rw_mag_cal *cal)
{
	if (cal == NULL) {
		return;
	}
	memset(cal, 0, sizeof(*cal));
	for (unsigned i = 0u; i < 3u; i++) {
		cal->scale_q12[i] = RW_MAG_CAL_SCALE_ONE;
	}
}

void
rw_mag_cal_reset(struct rw_mag_cal *cal)
{
	if (cal == NULL) {
		return;
	}
	uint32_t sp = cal->spike_rejects;
	uint32_t rst = cal->env_resets;
	rw_mag_cal_init(cal);
	cal->spike_rejects = sp;
	cal->env_resets = rst;
}

/*
 * Wave 15 pure-integer online Magnetometer (ak0991x) hard-iron & diagonal soft-iron calibrator
 * (FP_ARITH=0, 0 ___udivti3):
 *   1. Saturation & stuck-zero guard: rejects |B| > 350 uT or single-axis > 350 uT without
 *      polluting min/max envelopes; leaves NX789J's ~169 uT Z-axis hard-iron offset intact.
 *   2. Transient spike innovation gate: rejects 1..3 sample magnetic pulses (>80 uT axis or
 *      >110 uT L1 from tracked EMA) while holding last clean output; only 4 consecutive
 *      clustered samples confirm a genuine environment shift and trigger controlled reset.
 *   3. Self-healing slow inward relaxation: every 128 valid samples gently pulls envelope
 *      bounds inward (min 20 uT floor) so minor temporary ferrous disturbances self-heal.
 *   4. Joint hard-iron bias + diagonal soft-iron Q12 scale [0.65, 1.55] with smooth stepping.
 */
bool
rw_mag_cal_update(struct rw_mag_cal *cal, int32_t raw_x, int32_t raw_y, int32_t raw_z,
    int32_t *out_x, int32_t *out_y, int32_t *out_z, int32_t *out_acc)
{
	int32_t raw[3] = { raw_x, raw_y, raw_z };
	int32_t out[3] = { raw_x, raw_y, raw_z };
	int32_t acc = 0;

	if (cal == NULL) {
		if (out_x != NULL) *out_x = raw_x;
		if (out_y != NULL) *out_y = raw_y;
		if (out_z != NULL) *out_z = raw_z;
		if (out_acc != NULL) *out_acc = 0;
		return true;
	}

	int64_t ax = rw_mag_abs64(raw_x);
	int64_t ay = rw_mag_abs64(raw_y);
	int64_t az = rw_mag_abs64(raw_z);
	if (ax > (int64_t)RW_MAG_CAL_MAX_MUT || ay > (int64_t)RW_MAG_CAL_MAX_MUT ||
	    az > (int64_t)RW_MAG_CAL_MAX_MUT) {
		cal->spike_rejects++;
		if (cal->has_clean) {
			out[0] = cal->last_clean_mut[0];
			out[1] = cal->last_clean_mut[1];
			out[2] = cal->last_clean_mut[2];
		}
		if (out_x != NULL) *out_x = out[0];
		if (out_y != NULL) *out_y = out[1];
		if (out_z != NULL) *out_z = out[2];
		if (out_acc != NULL) *out_acc = (int32_t)cal->level;
		return false;
	}

	int64_t ux = ax / 1000LL;
	int64_t uy = ay / 1000LL;
	int64_t uz = az / 1000LL;
	int64_t n2 = ux * ux + uy * uy + uz * uz;
	if (n2 > (int64_t)RW_MAG_CAL_MAX_UT * (int64_t)RW_MAG_CAL_MAX_UT) {
		cal->spike_rejects++;
		if (cal->has_clean) {
			out[0] = cal->last_clean_mut[0];
			out[1] = cal->last_clean_mut[1];
			out[2] = cal->last_clean_mut[2];
		}
		if (out_x != NULL) *out_x = out[0];
		if (out_y != NULL) *out_y = out[1];
		if (out_z != NULL) *out_z = out[2];
		if (out_acc != NULL) *out_acc = (int32_t)cal->level;
		return false;
	}
	if (n2 < RW_MAG_CAL_MIN_NORM_UT2) {
		if (cal->has_clean) {
			out[0] = cal->last_clean_mut[0];
			out[1] = cal->last_clean_mut[1];
			out[2] = cal->last_clean_mut[2];
		}
		if (out_x != NULL) *out_x = out[0];
		if (out_y != NULL) *out_y = out[1];
		if (out_z != NULL) *out_z = out[2];
		if (out_acc != NULL) *out_acc = (int32_t)cal->level;
		return false;
	}

	if (!cal->initialized) {
		for (unsigned i = 0u; i < 3u; i++) {
			cal->last_raw_mut[i] = raw[i];
			cal->ema_mut[i] = raw[i];
			cal->min_mut[i] = raw[i];
			cal->max_mut[i] = raw[i];
			cal->scale_q12[i] = RW_MAG_CAL_SCALE_ONE;
			cal->last_clean_mut[i] = raw[i];
		}
		cal->initialized = true;
		cal->has_clean = true;
		cal->accepted_samples = 1u;
		cal->moving_samples = 0u;
		if (out_x != NULL) *out_x = raw[0];
		if (out_y != NULL) *out_y = raw[1];
		if (out_z != NULL) *out_z = raw[2];
		if (out_acc != NULL) *out_acc = 0;
		return true;
	}

	/* Innovation jump gate: distinguish transient spikes from real environment shifts.
	 * Wave-16 shell-radius consistency guard: once calibrated (level >= 2), a rapid 90/180-deg
	 * phone spin can exceed 80 uT/step in raw space (e.g. 180-deg flip at 10 Hz = 2*R ~= 90..120 uT)
	 * while staying strictly on the calibrated geomagnetic sphere around bias_mut -> accept
	 * seamlessly with 0 spike rejects, 0 env resets, and 0 needle whip! */
	int64_t max_d = 0, sum_d = 0;
	for (unsigned i = 0u; i < 3u; i++) {
		int64_t d = (int64_t)raw[i] - (int64_t)cal->ema_mut[i];
		if (d < 0) {
			d = -d;
		}
		if (d > max_d) {
			max_d = d;
		}
		sum_d += d;
	}
	bool on_cal_shell = false;
	if ((max_d > (int64_t)RW_MAG_CAL_JUMP_AXIS_MUT || sum_d > (int64_t)RW_MAG_CAL_JUMP_L1_MUT) &&
	    cal->level >= 2u && cal->radius_mut >= 18000) {
		int64_t rx_u = ((int64_t)raw[0] - (int64_t)cal->bias_mut[0]) / 1000LL;
		int64_t ry_u = ((int64_t)raw[1] - (int64_t)cal->bias_mut[1]) / 1000LL;
		int64_t rz_u = ((int64_t)raw[2] - (int64_t)cal->bias_mut[2]) / 1000LL;
		int64_t r_cur2 = rx_u * rx_u + ry_u * ry_u + rz_u * rz_u;
		int64_t r_est = (int64_t)cal->radius_mut / 1000LL;
		int64_t r_lo = (r_est * RW_MAG_CAL_SHELL_LO_PCT) / 100LL;
		int64_t r_hi = (r_est * RW_MAG_CAL_SHELL_HI_PCT) / 100LL;
		if (r_lo < 12LL) {
			r_lo = 12LL;
		}
		if (r_hi < RW_MAG_CAL_SHELL_HI_FLOOR_UT) {
			r_hi = RW_MAG_CAL_SHELL_HI_FLOOR_UT;
		}
		if (r_cur2 >= r_lo * r_lo && r_cur2 <= r_hi * r_hi) {
			on_cal_shell = true;
		}
	}
	if (!on_cal_shell &&
	    (max_d > (int64_t)RW_MAG_CAL_JUMP_AXIS_MUT || sum_d > (int64_t)RW_MAG_CAL_JUMP_L1_MUT)) {
		bool near_anchor = (cal->jump_streak > 0u);
		if (near_anchor) {
			for (unsigned i = 0u; i < 3u; i++) {
				int64_t da = (int64_t)raw[i] - (int64_t)cal->jump_anchor_mut[i];
				if (da < 0) {
					da = -da;
				}
				if (da > (int64_t)RW_MAG_CAL_JUMP_CLUSTER_MUT) {
					near_anchor = false;
					break;
				}
			}
		}
		if (near_anchor) {
			cal->jump_streak++;
		} else {
			for (unsigned i = 0u; i < 3u; i++) {
				cal->jump_anchor_mut[i] = raw[i];
			}
			cal->jump_streak = 1u;
		}
		if (cal->jump_streak >= RW_MAG_CAL_JUMP_CONFIRM) {
			cal->env_resets++;
			rw_mag_cal_reset(cal);
			for (unsigned i = 0u; i < 3u; i++) {
				cal->last_raw_mut[i] = raw[i];
				cal->ema_mut[i] = raw[i];
				cal->min_mut[i] = raw[i];
				cal->max_mut[i] = raw[i];
				cal->last_clean_mut[i] = raw[i];
			}
			cal->initialized = true;
			cal->has_clean = true;
			cal->accepted_samples = 1u;
			cal->moving_samples = 0u;
			if (out_x != NULL) *out_x = raw[0];
			if (out_y != NULL) *out_y = raw[1];
			if (out_z != NULL) *out_z = raw[2];
			if (out_acc != NULL) *out_acc = 0;
			return true;
		}
		cal->spike_rejects++;
		if (cal->has_clean) {
			out[0] = cal->last_clean_mut[0];
			out[1] = cal->last_clean_mut[1];
			out[2] = cal->last_clean_mut[2];
		}
		if (out_x != NULL) *out_x = out[0];
		if (out_y != NULL) *out_y = out[1];
		if (out_z != NULL) *out_z = out[2];
		if (out_acc != NULL) *out_acc = (int32_t)cal->level;
		return false;
	}

	cal->jump_streak = 0u;
	cal->accepted_samples++;
	int64_t step_l1 = rw_mag_abs64((int64_t)raw[0] - (int64_t)cal->last_raw_mut[0]) +
	                  rw_mag_abs64((int64_t)raw[1] - (int64_t)cal->last_raw_mut[1]) +
	                  rw_mag_abs64((int64_t)raw[2] - (int64_t)cal->last_raw_mut[2]);
	bool is_moving = (step_l1 >= 3000LL); /* >= 3.0 uT L1 change -> genuine rotation, not desk noise */
	bool bounds_changed = false;
	for (unsigned i = 0u; i < 3u; i++) {
		cal->last_raw_mut[i] = raw[i];
		if (on_cal_shell) {
			cal->ema_mut[i] = raw[i];
		} else {
			cal->ema_mut[i] += (int32_t)(((int64_t)raw[i] - (int64_t)cal->ema_mut[i]) / 2LL);
		}
		if (cal->level < 2u || is_moving) {
			if (raw[i] < cal->min_mut[i]) {
				cal->min_mut[i] = raw[i];
				bounds_changed = true;
			}
			if (raw[i] > cal->max_mut[i]) {
				cal->max_mut[i] = raw[i];
				bounds_changed = true;
			}
		}
	}

	/* Wave-97 anti-stationary-drift guard: NEVER shrink [min, max] while phone sits motionless
	 * on a desk (previously dragged mid=(min+max)/2 toward raw by 250 m-uT every 2.1 s!).
	 * Only relax over-widened (>120 uT, above 2x Earth field) disturbance envelopes while genuinely rotating. */
	if (is_moving) {
		cal->moving_samples++;
		if ((cal->moving_samples % RW_MAG_CAL_DECAY_STRIDE) == 0u) {
			for (unsigned i = 0u; i < 3u; i++) {
				int64_t span = (int64_t)cal->max_mut[i] - (int64_t)cal->min_mut[i];
				if (span > 120000LL) {
					int64_t shrink = span / 128LL;
					int64_t max_sh = (span - 120000LL) / 2LL;
					if (shrink < 50LL) {
						shrink = 50LL;
					}
					if (shrink > 250LL) {
						shrink = 250LL;
					}
					if (shrink > max_sh) {
						shrink = max_sh;
					}
					cal->min_mut[i] += (int32_t)shrink;
					cal->max_mut[i] -= (int32_t)shrink;
					bounds_changed = true;
				}
			}
		}
	}

	int64_t span[3], mid[3];
	bool axis_ok[3];
	int valid_axes = 0;
	int64_t span_sum = 0;
	int64_t min_valid_span = 0, max_valid_span = 0;
	for (unsigned i = 0u; i < 3u; i++) {
		span[i] = (int64_t)cal->max_mut[i] - (int64_t)cal->min_mut[i];
		mid[i] = (int64_t)cal->min_mut[i] + span[i] / 2LL;
		axis_ok[i] = (span[i] >= (int64_t)RW_MAG_CAL_MIN_SPAN_MUT &&
		    span[i] <= (int64_t)RW_MAG_CAL_MAX_SPAN_MUT);
		if (axis_ok[i]) {
			if (valid_axes == 0 || span[i] < min_valid_span) {
				min_valid_span = span[i];
			}
			if (valid_axes == 0 || span[i] > max_valid_span) {
				max_valid_span = span[i];
			}
			valid_axes++;
			span_sum += span[i];
		}
	}

	/* Wave-16 4-quadrant plane coverage tracker (XY=0, XZ=1, YZ=2):
	 * Prevents premature false lock on 90-deg partial arcs (which cover at most 3 quadrants)
	 * and pairs with aspect-ratio <= 1.85x to block 180-deg half-arc 2.0x false ellipticity. */
	static const uint8_t kPlanes[3][2] = { { 0u, 1u }, { 0u, 2u }, { 1u, 2u } };
	unsigned full_planes = 0u;
	for (unsigned p = 0u; p < 3u; p++) {
		unsigned a = kPlanes[p][0], b = kPlanes[p][1];
		if (axis_ok[a] && axis_ok[b]) {
			int64_t da = (int64_t)raw[a] - mid[a];
			int64_t db = (int64_t)raw[b] - mid[b];
			int64_t dza = span[a] / 8LL;
			int64_t dzb = span[b] / 8LL;
			int64_t ada = (da < 0) ? -da : da;
			int64_t adb = (db < 0) ? -db : db;
			if (ada >= dza && adb >= dzb) {
				uint8_t qbit = (uint8_t)(((da >= 0) ? 1u : 0u) | ((db >= 0) ? 2u : 0u));
				cal->quad_mask[p] |= (uint8_t)(1u << qbit);
			}
			if (cal->quad_mask[p] == 0x0Fu) {
				full_planes++;
			}
		}
	}

	bool aspect_ok = (valid_axes >= 2 && min_valid_span > 0 &&
	    max_valid_span * 100LL <= min_valid_span * RW_MAG_CAL_MAX_AXIS_RATIO_PCT);
	bool can_lock = (cal->accepted_samples >= RW_MAG_CAL_MIN_SAMPLES &&
	    valid_axes >= 2 && full_planes >= 1u && aspect_ok);

	if (can_lock) {
		bool first_lock = (cal->level < 2u);
		if (first_lock || bounds_changed || is_moving) {
			int64_t mean_span = span_sum / (int64_t)valid_axes;
			for (unsigned i = 0u; i < 3u; i++) {
				if (axis_ok[i]) {
					int32_t tb = clamp_i32(mid[i], -RW_MAG_CAL_MAX_MUT, RW_MAG_CAL_MAX_MUT);
					if (first_lock) {
						cal->bias_mut[i] = tb;
					} else {
						cal->bias_mut[i] += (int32_t)(((int64_t)tb - (int64_t)cal->bias_mut[i]) / 4LL);
					}
					int64_t ts = (mean_span * (int64_t)RW_MAG_CAL_SCALE_ONE + span[i] / 2LL) / span[i];
					int32_t ts32 = clamp_i32(ts, RW_MAG_CAL_SCALE_MIN, RW_MAG_CAL_SCALE_MAX);
					if (first_lock) {
						cal->scale_q12[i] = ts32;
					} else {
						cal->scale_q12[i] += (int32_t)(((int64_t)ts32 - (int64_t)cal->scale_q12[i]) / 8LL);
					}
				} else {
					/* Unrotated axis with large static chassis hard-iron (e.g. NX789J +169 uT Z) */
					if (mid[i] > (int64_t)RW_MAG_CAL_Z_STATIC_BIAS_MUT ||
					    mid[i] < -(int64_t)RW_MAG_CAL_Z_STATIC_BIAS_MUT) {
						int32_t tb = clamp_i32(mid[i], -RW_MAG_CAL_MAX_MUT, RW_MAG_CAL_MAX_MUT);
						if (first_lock) {
							cal->bias_mut[i] = tb;
						} else {
							cal->bias_mut[i] += (int32_t)(((int64_t)tb - (int64_t)cal->bias_mut[i]) / 4LL);
						}
					}
					cal->scale_q12[i] = RW_MAG_CAL_SCALE_ONE;
				}
			}
			cal->radius_mut = clamp_i32(mean_span / 2LL, 10000, RW_MAG_CAL_MAX_MUT);
			cal->level = (valid_axes >= 3 && full_planes >= 2u) ? 3u : 2u;
		}
		if (cal->blend_q8 < RW_MAG_CAL_BLEND_ONE) {
			uint16_t nb = (uint16_t)(cal->blend_q8 + RW_MAG_CAL_BLEND_STEP);
			cal->blend_q8 = (nb > RW_MAG_CAL_BLEND_ONE) ? (uint16_t)RW_MAG_CAL_BLEND_ONE : nb;
		}
	} else if (cal->accepted_samples >= RW_MAG_CAL_MIN_SAMPLES && valid_axes >= 1 && cal->level == 0u) {
		cal->level = 1u;
	}

	if (cal->level >= 2u) {
		for (unsigned i = 0u; i < 3u; i++) {
			int64_t centered = (int64_t)raw[i] - (int64_t)cal->bias_mut[i];
			int64_t scaled = (centered * (int64_t)cal->scale_q12[i]) / (int64_t)RW_MAG_CAL_SCALE_ONE;
			int32_t cal_v = clamp_i32(scaled, -5000000, 5000000);
			if (cal->blend_q8 < RW_MAG_CAL_BLEND_ONE) {
				int64_t bl = (int64_t)raw[i] +
				    (((int64_t)cal_v - (int64_t)raw[i]) * (int64_t)cal->blend_q8) /
				    (int64_t)RW_MAG_CAL_BLEND_ONE;
				out[i] = clamp_i32(bl, -5000000, 5000000);
			} else {
				out[i] = cal_v;
			}
		}
	}
	for (unsigned i = 0u; i < 3u; i++) {
		cal->last_clean_mut[i] = out[i];
	}
	cal->has_clean = true;
	acc = (int32_t)cal->level;

	if (out_x != NULL) *out_x = out[0];
	if (out_y != NULL) *out_y = out[1];
	if (out_z != NULL) *out_z = out[2];
	if (out_acc != NULL) *out_acc = acc;
	return true;
}

/*
 * Pure non-destructive sequence-ring batch window calculator (FP_ARITH=0):
 *   - since == 0 || since > head: returns up to latest batch_max samples, next_since = head.
 *   - since < oldest (ring overwrite): records exact dropped = oldest - since, starts at oldest,
 *     returns up to batch_max samples, next_since = start + count (zero extra skips).
 *   - oldest <= since <= head: starts at since, returns min(head - since, batch_max) samples,
 *     next_since = start + count so >32-sample bursts drain cleanly across consecutive calls
 *     with ZERO silent sample drops.
 */
uint32_t
rw_sensors_batch_window(uint64_t since, uint64_t head, uint32_t ring_sz, uint32_t batch_max,
    uint32_t *dropped_total, uint64_t *start_out, uint64_t *next_since_out)
{
	uint64_t oldest, start, avail;
	uint32_t cnt;

	if (ring_sz == 0u || batch_max == 0u) {
		if (start_out != NULL) {
			*start_out = head;
		}
		if (next_since_out != NULL) {
			*next_since_out = head;
		}
		return 0u;
	}
	oldest = (head > (uint64_t)ring_sz) ? (head - (uint64_t)ring_sz) : 0ULL;
	if (since == 0ULL || since > head) {
		avail = head - oldest;
		cnt = (avail > (uint64_t)batch_max) ? batch_max : (uint32_t)avail;
		start = head - (uint64_t)cnt;
		if (start_out != NULL) {
			*start_out = start;
		}
		if (next_since_out != NULL) {
			*next_since_out = head;
		}
		return cnt;
	}
	if (since < oldest) {
		uint64_t gap64 = oldest - since;
		uint32_t gap = (gap64 > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)gap64;
		if (dropped_total != NULL) {
			*dropped_total += gap;
		}
		start = oldest;
	} else {
		start = since;
	}
	avail = head - start;
	cnt = (avail > (uint64_t)batch_max) ? batch_max : (uint32_t)avail;
	if (start_out != NULL) {
		*start_out = start;
	}
	if (next_since_out != NULL) {
		*next_since_out = start + (uint64_t)cnt;
	}
	return cnt;
}

/*
 * Wave-13 fresh-subscribe batch window (FP_ARITH=0):
 * Prevents stale pre-subscribe samples from an earlier session from being replayed when a
 * newly subscribed client issues its initial batch read with since == 0. Once fresh samples
 * advance past fresh_seq (or when since != 0), behaves identically to rw_sensors_batch_window().
 */
uint32_t
rw_sensors_batch_window_fresh(uint64_t since, uint64_t head, uint64_t fresh_seq,
    uint32_t ring_sz, uint32_t batch_max, uint32_t *dropped_total,
    uint64_t *start_out, uint64_t *next_since_out)
{
	uint64_t oldest, start, avail;
	uint32_t cnt;

	if (since != 0ULL && since <= head) {
		return rw_sensors_batch_window(since, head, ring_sz, batch_max,
		    dropped_total, start_out, next_since_out);
	}
	if (ring_sz == 0u || batch_max == 0u) {
		if (start_out != NULL) {
			*start_out = head;
		}
		if (next_since_out != NULL) {
			*next_since_out = head;
		}
		return 0u;
	}
	oldest = (head > (uint64_t)ring_sz) ? (head - (uint64_t)ring_sz) : 0ULL;
	if (fresh_seq > oldest) {
		oldest = (fresh_seq <= head) ? fresh_seq : head;
	}
	avail = head - oldest;
	cnt = (avail > (uint64_t)batch_max) ? batch_max : (uint32_t)avail;
	start = head - (uint64_t)cnt;
	if (start_out != NULL) {
		*start_out = start;
	}
	if (next_since_out != NULL) {
		*next_since_out = head;
	}
	return cnt;
}

/*
 * Pure Stage 1 missing-attribute probe bitmask (FP_ARITH=0):
 * Bit i is set iff slot i is discovered, has not yet received ATTR_EVENT (!attr_done),
 * and has remaining bounded probe attempts (attr_tries[i] < max_tries).
 * Fixes the Wave 12 lost-wakeup race where an async SUID_EVENT for an earlier slot
 * (e.g. accel idx=0 arriving while fetching gyro idx=1) had need_attr_probe cleared at
 * the end of a single forward pass.
 */
uint32_t
rw_sensors_missing_attr_mask(const bool discovered[RW_SENSOR_COUNT],
    const bool attr_done[RW_SENSOR_COUNT], const uint8_t attr_tries[RW_SENSOR_COUNT],
    uint8_t max_tries)
{
	uint32_t mask = 0u;

	if (discovered == NULL || attr_done == NULL || attr_tries == NULL || max_tries == 0u) {
		return 0u;
	}
	for (unsigned i = 0u; i < RW_SENSOR_COUNT; i++) {
		if (discovered[i] && !attr_done[i] && attr_tries[i] < max_tries) {
			mask |= (1u << i);
		}
	}
	return mask;
}

/*
 * 4-way gravity orientation hysteresis FSM:
 *   - Rejects free-fall / vigorous shake: |g|^2 outside [500^2, 1600^2] mg^2
 *   - Rejects flat-on-table posture: |az| > 820 mg (tilt < ~35 deg from horizontal)
 *   - Angular hysteresis deadband around 45 deg:
 *       Dominant planar axis must be >= 650 mg AND >= 1.65x orthogonal axis (~31 deg window,
 *       giving a ~28 deg deadband between Landscape and Portrait to eliminate diagonal chatter)
 *   - Temporal debounce: candidate must persist for >= 300 ms AND >= 4 consecutive samples
 */
#define ORIENT_MAG2_MIN         (500LL * 500LL)
#define ORIENT_MAG2_MAX         (1600LL * 1600LL)
#define ORIENT_FLAT_Z_MG        820
#define ORIENT_ENTER_DOM_MG     650
#define ORIENT_RATIO_PCT        165     /* dom * 100 >= orth * 165 */
#define ORIENT_DEBOUNCE_MS      300ULL
#define ORIENT_DEBOUNCE_SAMPLES 4u

void
rw_orient_fsm_init(struct rw_orient_fsm *fsm)
{
	if (fsm != NULL) {
		memset(fsm, 0, sizeof(*fsm));
	}
}

const char *
rw_orient_name(uint32_t orient)
{
	switch (orient) {
	case RW_ORIENT_PORTRAIT:             return "portrait";
	case RW_ORIENT_PORTRAIT_UPSIDE_DOWN: return "upside_down";
	case RW_ORIENT_LANDSCAPE_LEFT:       return "land_left";
	case RW_ORIENT_LANDSCAPE_RIGHT:      return "land_right";
	default:                             return "unknown";
	}
}

static inline int32_t
iabs32(int32_t v)
{
	return v < 0 ? -v : v;
}

bool
rw_orient_fsm_update(struct rw_orient_fsm *fsm, int32_t ax_mg, int32_t ay_mg, int32_t az_mg,
    uint64_t now_ms, uint32_t *new_orient_out)
{
	int64_t mag2;
	int32_t abs_x, abs_y, abs_z;
	uint32_t cand = RW_ORIENT_UNKNOWN;

	if (fsm == NULL) {
		return false;
	}
	mag2 = (int64_t)ax_mg * ax_mg + (int64_t)ay_mg * ay_mg + (int64_t)az_mg * az_mg;
	if (mag2 < ORIENT_MAG2_MIN || mag2 > ORIENT_MAG2_MAX) {
		fsm->rejected_mag++;
		fsm->pending = RW_ORIENT_UNKNOWN;
		fsm->pending_samples = 0u;
		return false;
	}
	abs_z = iabs32(az_mg);
	if (abs_z > ORIENT_FLAT_Z_MG) {
		fsm->flat_posture = (az_mg >= 0) ? RW_ORIENT_FLAT_POS_Z : RW_ORIENT_FLAT_NEG_Z;
		fsm->rejected_flat++;
		if (fsm->current != RW_ORIENT_UNKNOWN) {
			/* Already oriented (e.g. Landscape placed flat on desk): hold current orientation */
			fsm->pending = RW_ORIENT_UNKNOWN;
			fsm->pending_samples = 0u;
			return false;
		}
		/*
		 * Wave-18 cold-boot flat posture initialization (face-up +Z or face-down -Z, valid ~1g):
		 * Never remain trapped in RW_ORIENT_UNKNOWN(0) indefinitely while sitting flat on a table.
		 * Debounce into Portrait (1, canonical iOS initial interface orientation) using the standard
		 * >= 4-sample / >= 300 ms window so a quick pickup into Landscape never flashes Portrait.
		 */
		cand = RW_ORIENT_PORTRAIT;
	} else {
		fsm->flat_posture = RW_ORIENT_FLAT_NONE;
		abs_x = iabs32(ax_mg);
		abs_y = iabs32(ay_mg);

		if (abs_y >= ORIENT_ENTER_DOM_MG && (int64_t)abs_y * 100LL >= (int64_t)abs_x * ORIENT_RATIO_PCT) {
			cand = (ay_mg >= 0) ? RW_ORIENT_PORTRAIT : RW_ORIENT_PORTRAIT_UPSIDE_DOWN;
		} else if (abs_x >= ORIENT_ENTER_DOM_MG && (int64_t)abs_x * 100LL >= (int64_t)abs_y * ORIENT_RATIO_PCT) {
			cand = (ax_mg >= 0) ? RW_ORIENT_LANDSCAPE_LEFT : RW_ORIENT_LANDSCAPE_RIGHT;
		} else {
			/* Inside diagonal hysteresis deadband: hold current state and cancel pending switch */
			fsm->pending = RW_ORIENT_UNKNOWN;
			fsm->pending_samples = 0u;
			return false;
		}
	}

	if (cand == fsm->current) {
		fsm->pending = RW_ORIENT_UNKNOWN;
		fsm->pending_samples = 0u;
		return false;
	}
	if (cand != fsm->pending) {
		fsm->pending = cand;
		fsm->pending_samples = 1u;
		fsm->pending_since_ms = now_ms;
		return false;
	}
	fsm->pending_samples++;
	if (fsm->pending_samples >= ORIENT_DEBOUNCE_SAMPLES &&
	    now_ms >= fsm->pending_since_ms &&
	    (now_ms - fsm->pending_since_ms) >= ORIENT_DEBOUNCE_MS) {
		fsm->current = cand;
		fsm->pending = RW_ORIENT_UNKNOWN;
		fsm->pending_samples = 0u;
		fsm->transitions++;
		if (new_orient_out != NULL) {
			*new_orient_out = cand;
		}
		return true;
	}
	return false;
}

/*
 * ALS lux (milli-lux) -> target display millinits (25,000..400,000 mNits), matching
 * MiniAppleARMBacklight.cpp's 5..400 nit calibration envelope with a gentle dark-room floor.
 */
uint32_t
rw_sensors_lux_to_millinits(uint32_t lux_milli)
{
	static const struct { uint32_t lux_m; uint32_t mn; } curve[] = {
		{        0u,  25000u },
		{    10000u,  55000u },     /*   10 lux: dim indoor */
		{    50000u, 110000u },     /*   50 lux: living room */
		{   200000u, 170000u },     /*  200 lux: office */
		{   500000u, 230000u },     /*  500 lux: bright room */
		{  2000000u, 310000u },     /* 2000 lux: overcast outdoor */
		{ 10000000u, 400000u },     /* 10000+ lux: sunlight */
	};
	const unsigned n = (unsigned)(sizeof(curve) / sizeof(curve[0]));

	if (lux_milli <= curve[0].lux_m) {
		return curve[0].mn;
	}
	if (lux_milli >= curve[n - 1u].lux_m) {
		return curve[n - 1u].mn;
	}
	for (unsigned i = 1u; i < n; i++) {
		if (lux_milli <= curve[i].lux_m) {
			uint64_t dx = curve[i].lux_m - curve[i - 1u].lux_m;
			uint64_t dy = curve[i].mn - curve[i - 1u].mn;
			uint64_t pos = lux_milli - curve[i - 1u].lux_m;
			return (uint32_t)(curve[i - 1u].mn + (dy * pos + dx / 2ULL) / dx);
		}
	}
	return curve[n - 1u].mn;
}

/* Exact nearest-integer DBV (16..3515) -> millinits (5,000..400,000), matching MiniAppleARMBacklight.cpp. */
uint32_t
rw_als_dbv_to_millinits(uint32_t panel_dbv)
{
	const uint64_t dbv_min = 16ULL, dbv_max = 3515ULL;
	const uint64_t mn_min = 5000ULL, mn_max = 400000ULL;
	const uint64_t dbv_span = dbv_max - dbv_min;

	if (panel_dbv == 0u) {
		return 0u;
	}
	if (panel_dbv <= (uint32_t)dbv_min) {
		return (uint32_t)mn_min;
	}
	if (panel_dbv >= (uint32_t)dbv_max) {
		return (uint32_t)mn_max;
	}
	return (uint32_t)(mn_min + (((uint64_t)panel_dbv - dbv_min) * (mn_max - mn_min) + dbv_span / 2ULL) / dbv_span);
}

/*
 * Wave-14 pure-integer perceptual ALS auto-BL step ramp (FP_ARITH=0, driven on existing
 * 250 ms bright worker ticks -> 0 extra wakeups). Limits each step to max(35% of cur_mn,
 * 8 nit brighten / 5 nit dim), capped at 60 nits/tick, snapping cleanly within 1.5 nits.
 */
uint32_t
rw_als_ramp_step_millinits(uint32_t cur_mn, uint32_t target_mn)
{
	uint32_t diff, step, min_step;
	bool up;

	if (target_mn < 5000u) {
		target_mn = 5000u;
	} else if (target_mn > 400000u) {
		target_mn = 400000u;
	}
	if (cur_mn == 0u || cur_mn == target_mn) {
		return target_mn;
	}
	if (cur_mn < 5000u) {
		cur_mn = 5000u;
	} else if (cur_mn > 400000u) {
		cur_mn = 400000u;
	}
	if (cur_mn == target_mn) {
		return target_mn;
	}
	up = (target_mn > cur_mn);
	diff = up ? (target_mn - cur_mn) : (cur_mn - target_mn);
	step = (uint32_t)(((uint64_t)cur_mn * 35ULL + 50ULL) / 100ULL);
	min_step = up ? 8000u : 5000u;
	if (step < min_step) {
		step = min_step;
	}
	if (step > 60000u) {
		step = 60000u;
	}
	if (diff <= step || diff <= 1500u) {
		return target_mn;
	}
	return up ? (cur_mn + step) : (cur_mn - step);
}

/*
 * Empirically measured BOE NT37801 OLED -> under-display stk_stk3a7x white-page
 * self-emission crosstalk envelope (trial-116 live sweep, ambient held at 48.85 lux):
 *   DBV   50 -> +3.73 lux   (model:   4.0 lux)
 *   DBV  500 -> +7.30 lux   (model:   8.0 lux)
 *   DBV 1200 -> +26.09 lux  (model:  27.0 lux)
 *   DBV 1710 -> +51.01 lux  (model:  52.0 lux)
 *   DBV 2200 -> +81.42 lux  (model:  82.0 lux)
 *   DBV 3500 -> +223.32 lux (model: 225.0 lux at max 3515)
 * Pure integer piecewise-linear interpolation (zero FPU).
 */
uint32_t
rw_als_white_crosstalk_mlux(uint32_t panel_dbv)
{
	static const struct { uint32_t dbv; uint32_t mlux; } tbl[] = {
		{    0u,      0u },
		{   50u,   4000u },
		{  500u,   8000u },
		{ 1200u,  27000u },
		{ 1710u,  52000u },
		{ 2200u,  82000u },
		{ 3515u, 225000u },
	};
	const unsigned n = (unsigned)(sizeof(tbl) / sizeof(tbl[0]));

	if (panel_dbv == 0u) {
		return 0u;
	}
	if (panel_dbv >= tbl[n - 1u].dbv) {
		return tbl[n - 1u].mlux;
	}
	for (unsigned i = 1u; i < n; i++) {
		if (panel_dbv <= tbl[i].dbv) {
			uint64_t dx = tbl[i].dbv - tbl[i - 1u].dbv;
			uint64_t dy = tbl[i].mlux - tbl[i - 1u].mlux;
			uint64_t pos = panel_dbv - tbl[i - 1u].dbv;
			return (uint32_t)(tbl[i - 1u].mlux + (dy * pos + dx / 2ULL) / dx);
		}
	}
	return tbl[n - 1u].mlux;
}

void
rw_als_filter_init(struct rw_als_filter *f)
{
	if (f != NULL) {
		memset(f, 0, sizeof(*f));
	}
}

/*
 * Wave-16 cold-boot & dark->bright ALS first-jump eliminator (FP_ARITH=0):
 *   1. Refuses auto-BL actuation while panel_dbv == 0 (never falls back to non-UD legacy path
 *      that immediately slams brightness on the first ALS sample).
 *   2. Enforces a 3000 ms silent EMA warm-up window after cold boot or panel-on transition.
 *   3. During the first 12 s of cold boot, waits for CoreBrightness to commit its saved user
 *      brightness (manual_seq >= 1) instead of tugging brightness before CoreBrightness starts.
 */
bool
rw_als_cold_boot_ready(uint32_t panel_dbv, uint32_t manual_seq, bool manual_seq_valid,
    uint64_t now_ms, uint64_t bright_since_ms, uint64_t boot_since_ms)
{
	if (panel_dbv == 0u || !manual_seq_valid) {
		return false;
	}
	if (now_ms < bright_since_ms || (now_ms - bright_since_ms) < RW_ALS_COLD_SETTLE_MS) {
		return false;
	}
	if (manual_seq == 0u && now_ms >= boot_since_ms &&
	    (now_ms - boot_since_ms) < RW_ALS_CB_HANDOFF_GRACE_MS) {
		return false;
	}
	return true;
}

/*
 * Wave-16 silent ALS baseline warm-up: tracks live lux EMA & crosstalk guard during cold-boot
 * settle / CoreBrightness handoff without ever emitting a brightness change or dwell excursion.
 */
void
rw_als_filter_seed_baseline(struct rw_als_filter *f, uint32_t lux_milli, uint32_t panel_dbv,
    uint64_t now_ms)
{
	uint32_t xtalk;

	if (f == NULL) {
		return;
	}
	xtalk = rw_als_white_crosstalk_mlux(panel_dbv);
	f->last_crosstalk_mlux = xtalk;
	f->last_raw_lux_milli = lux_milli;
	f->last_panel_dbv = panel_dbv;
	f->last_sample_ms = now_ms;
	if (!f->initialized) {
		f->initialized = true;
		f->smooth_lux_milli = lux_milli;
	} else {
		f->smooth_lux_milli = (uint32_t)(((uint64_t)f->smooth_lux_milli * 3ULL +
		    (uint64_t)lux_milli + 2ULL) >> 2);
	}
	f->last_applied_lux_milli = f->smooth_lux_milli;
	f->last_apply_ms = now_ms;
	f->dwell_dir = 0;
	f->dwell_since_ms = 0ULL;
}

/*
 * EMA + hysteresis + rate limit + under-display OLED self-emission anti-pumping guard.
 *   - When panel_dbv == 0 (legacy/non-UD-ALS mode): applies first sample immediately with
 *     500 ms interval and 10 lux / 15% hysteresis.
 *   - When panel_dbv > 0 (NX789J under-display OLED mode):
 *       1. Latches initial lux baseline on first sample without slamming user brightness.
 *       2. Computes dynamic deadband >= max(15 lux, 20% of baseline, 1.20 * white_crosstalk(dbv))
 *          so black<->white page switches cannot trigger positive-feedback pumping.
 *       3. Requires sustained same-direction excursion for >= 1500 ms before updating.
 *       4. Stays permanently quiet for the rest of the wake cycle once manual_hold is set.
 */
#define ALS_MIN_INTERVAL_MS     500ULL
#define ALS_YIELD_BACKOFF_MS    2000ULL         /* gentle retry backoff in legacy yield mode */
#define ALS_ABS_HYST_MLUX       10000u          /* >= 10 lux change (legacy panel_dbv == 0) */
#define ALS_REL_HYST_PCT        15u             /* >= 15% relative change (legacy) */
#define ALS_UD_ABS_HYST_MLUX    15000u          /* >= 15 lux floor in under-display mode */
#define ALS_UD_REL_HYST_PCT     20u             /* >= 20% relative floor in under-display mode */
#define ALS_UD_XTALK_MARGIN_PCT 120u            /* 1.20x measured white-page crosstalk bound */
#define ALS_UD_DWELL_MS         1500ULL         /* sustained brighten dwell to reject page flips */
#define ALS_UD_DWELL_DOWN_MS    2500ULL         /* asymmetric longer dark-room dim dwell */
#define ALS_UD_DARK_RAW_MAX     10000u          /* <= 10 lux raw reading proves genuine dark room */
#define ALS_UD_DARK_EMA_MAX     15000u          /* EMA must settle <= 15 lux before dark-room dim */
#define ALS_UD_DARK_BASE_MIN    25000u          /* baseline >= 25 lux before dark-room dim path */

bool
rw_als_filter_update_ex(struct rw_als_filter *f, uint32_t lux_milli, uint32_t panel_dbv,
    uint64_t now_ms, uint32_t *millinits_out)
{
	uint32_t diff, xtalk, eff_hyst, target_mn;
	uint64_t rel_thresh, xtalk_guard;
	bool ud_mode = (panel_dbv > 0u);
	int8_t dir;

	if (f == NULL) {
		return false;
	}
	xtalk = rw_als_white_crosstalk_mlux(panel_dbv);
	f->last_crosstalk_mlux = xtalk;
	f->last_raw_lux_milli = lux_milli;
	f->last_panel_dbv = panel_dbv;
	f->last_sample_ms = now_ms;

	if (f->manual_hold) {
		f->smooth_lux_milli = f->initialized ?
		    (uint32_t)(((uint64_t)f->smooth_lux_milli * 3ULL + (uint64_t)lux_milli + 2ULL) / 4ULL) :
		    lux_milli;
		f->dwell_dir = 0;
		f->dwell_since_ms = 0ULL;
		return false;
	}

	if (!f->initialized) {
		if (f->yield_backoff_until_ms != 0ULL && now_ms < f->yield_backoff_until_ms) {
			f->smooth_lux_milli = lux_milli;
			return false;
		}
		f->prev_initialized = false;
		f->prev_applied_lux_milli = 0u;
		f->prev_applied_millinits = 0u;
		f->initialized = true;
		f->smooth_lux_milli = lux_milli;
		f->last_applied_lux_milli = lux_milli;
		f->last_apply_ms = now_ms;
		f->yield_backoff_until_ms = 0ULL;
		f->dwell_dir = 0;
		f->dwell_since_ms = 0ULL;
		if (ud_mode) {
			/* Latch baseline silently on first UD-ALS sample; never slam current DBV. */
			xtalk_guard = ((uint64_t)xtalk * ALS_UD_XTALK_MARGIN_PCT + 50ULL) / 100ULL;
			rel_thresh = ((uint64_t)lux_milli * ALS_UD_REL_HYST_PCT) / 100ULL;
			eff_hyst = ALS_UD_ABS_HYST_MLUX;
			if (rel_thresh > eff_hyst) {
				eff_hyst = (rel_thresh > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)rel_thresh;
			}
			if (xtalk_guard > eff_hyst) {
				eff_hyst = (xtalk_guard > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)xtalk_guard;
			}
			f->last_eff_hyst_mlux = eff_hyst;
			return false;
		}
		target_mn = rw_sensors_lux_to_millinits(lux_milli);
		f->last_applied_millinits = target_mn;
		f->last_eff_hyst_mlux = ALS_ABS_HYST_MLUX;
		f->apply_count++;
		if (millinits_out != NULL) {
			*millinits_out = target_mn;
		}
		return true;
	}

	if (ud_mode) {
		uint32_t raw_diff = (lux_milli > f->last_applied_lux_milli) ?
		    (lux_milli - f->last_applied_lux_milli) :
		    (f->last_applied_lux_milli - lux_milli);
		int8_t raw_dir = (lux_milli > f->last_applied_lux_milli) ? 1 : -1;
		uint32_t dark_hyst;
		bool is_dark_drop;
		uint64_t req_dwell_ms;

		rel_thresh = ((uint64_t)f->last_applied_lux_milli * ALS_UD_REL_HYST_PCT) / 100ULL;
		xtalk_guard = ((uint64_t)xtalk * ALS_UD_XTALK_MARGIN_PCT + 50ULL) / 100ULL;
		dark_hyst = ALS_UD_ABS_HYST_MLUX;
		if (rel_thresh > dark_hyst) {
			dark_hyst = (rel_thresh > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)rel_thresh;
		}
		eff_hyst = dark_hyst;
		if (xtalk_guard > eff_hyst) {
			eff_hyst = (xtalk_guard > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)xtalk_guard;
		}
		f->last_eff_hyst_mlux = eff_hyst;

		/*
		 * Dark-room dimming path: OLED self-emission is strictly non-negative
		 * (lux_total = lux_ambient + lux_oled >= lux_ambient), so raw lux <= 10 lux
		 * proves genuine dark-room ambient <= 10 lux. Bypass white-page xtalk_guard
		 * only for dimming from >= 25 lux into <= 10 lux, guarded by 2500 ms dwell
		 * and EMA <= 15 lux convergence.
		 */
		is_dark_drop = (raw_dir < 0 &&
		    lux_milli <= ALS_UD_DARK_RAW_MAX &&
		    f->last_applied_lux_milli >= ALS_UD_DARK_BASE_MIN &&
		    raw_diff >= dark_hyst);

		/* Fast 0.50/0.50 integer EMA on large genuine steps (>=4x eff_hyst) or dark-room entry */
		if (is_dark_drop || (uint64_t)raw_diff >= (uint64_t)eff_hyst * 4ULL) {
			f->smooth_lux_milli = (uint32_t)(((uint64_t)f->smooth_lux_milli + (uint64_t)lux_milli + 1ULL) >> 1);
		} else {
			f->smooth_lux_milli = (uint32_t)(((uint64_t)f->smooth_lux_milli * 3ULL + (uint64_t)lux_milli + 2ULL) >> 2);
		}

		if (f->yield_backoff_until_ms != 0ULL && now_ms < f->yield_backoff_until_ms) {
			return false;
		}

		diff = (f->smooth_lux_milli > f->last_applied_lux_milli) ?
		    (f->smooth_lux_milli - f->last_applied_lux_milli) :
		    (f->last_applied_lux_milli - f->smooth_lux_milli);

		if (is_dark_drop) {
			dir = -1;
			req_dwell_ms = ALS_UD_DWELL_DOWN_MS;
		} else {
			/* Both raw sample and EMA must lie outside the deadband in the same direction. */
			dir = (f->smooth_lux_milli > f->last_applied_lux_milli) ? 1 : -1;
			if (diff < eff_hyst || raw_diff < eff_hyst || raw_dir != dir) {
				f->dwell_dir = 0;
				f->dwell_since_ms = 0ULL;
				return false;
			}
			req_dwell_ms = (dir < 0) ? ALS_UD_DWELL_DOWN_MS : ALS_UD_DWELL_MS;
		}
		if (dir != f->dwell_dir) {
			f->dwell_dir = dir;
			f->dwell_since_ms = now_ms;
			return false;
		}
		if (now_ms < f->dwell_since_ms || (now_ms - f->dwell_since_ms) < req_dwell_ms) {
			return false;
		}
		if (is_dark_drop && (f->smooth_lux_milli > ALS_UD_DARK_EMA_MAX || diff < dark_hyst)) {
			return false;
		}
		if (now_ms < f->last_apply_ms || (now_ms - f->last_apply_ms) < ALS_MIN_INTERVAL_MS) {
			return false;
		}
	} else {
		/* 0.75 * old + 0.25 * new integer EMA */
		f->smooth_lux_milli = (uint32_t)(((uint64_t)f->smooth_lux_milli * 3ULL + (uint64_t)lux_milli + 2ULL) / 4ULL);

		if (f->yield_backoff_until_ms != 0ULL && now_ms < f->yield_backoff_until_ms) {
			return false;
		}

		diff = (f->smooth_lux_milli > f->last_applied_lux_milli) ?
		    (f->smooth_lux_milli - f->last_applied_lux_milli) :
		    (f->last_applied_lux_milli - f->smooth_lux_milli);

		rel_thresh = ((uint64_t)f->last_applied_lux_milli * ALS_REL_HYST_PCT) / 100ULL;
		eff_hyst = (rel_thresh > ALS_ABS_HYST_MLUX) ?
		    ((rel_thresh > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)rel_thresh) :
		    ALS_ABS_HYST_MLUX;
		f->last_eff_hyst_mlux = eff_hyst;

		if (now_ms < f->last_apply_ms || (now_ms - f->last_apply_ms) < ALS_MIN_INTERVAL_MS) {
			return false;
		}
		if (diff < eff_hyst) {
			return false;
		}
	}

	f->prev_initialized = true;
	f->prev_applied_lux_milli = f->last_applied_lux_milli;
	f->prev_applied_millinits = f->last_applied_millinits;
	target_mn = rw_sensors_lux_to_millinits(f->smooth_lux_milli);
	f->last_applied_lux_milli = f->smooth_lux_milli;
	f->last_applied_millinits = target_mn;
	f->last_apply_ms = now_ms;
	f->yield_backoff_until_ms = 0ULL;
	f->dwell_dir = 0;
	f->dwell_since_ms = 0ULL;
	f->apply_count++;
	if (millinits_out != NULL) {
		*millinits_out = target_mn;
	}
	return true;
}

bool
rw_als_filter_poll_dwell(struct rw_als_filter *f, uint32_t panel_dbv, uint64_t now_ms,
    uint32_t *millinits_out)
{
	uint32_t use_dbv;

	if (f == NULL || !f->initialized || f->manual_hold || f->dwell_dir == 0) {
		return false;
	}
	if (now_ms <= f->last_sample_ms) {
		return false;
	}
	use_dbv = (panel_dbv > 0u) ? panel_dbv : f->last_panel_dbv;
	if (use_dbv == 0u) {
		return false;
	}
	return rw_als_filter_update_ex(f, f->last_raw_lux_milli, use_dbv, now_ms, millinits_out);
}

bool
rw_als_filter_update(struct rw_als_filter *f, uint32_t lux_milli, uint64_t now_ms,
    uint32_t *millinits_out)
{
	return rw_als_filter_update_ex(f, lux_milli, 0u, now_ms, millinits_out);
}

void
rw_als_filter_on_yield(struct rw_als_filter *f, uint64_t now_ms)
{
	if (f == NULL) {
		return;
	}
	f->initialized = f->prev_initialized;
	f->last_applied_lux_milli = f->prev_applied_lux_milli;
	f->last_applied_millinits = f->prev_applied_millinits;
	f->yield_backoff_until_ms = now_ms + ALS_YIELD_BACKOFF_MS;
	f->dwell_dir = 0;
	f->dwell_since_ms = 0ULL;
	f->yield_count++;
}

void
rw_als_filter_on_manual_hold(struct rw_als_filter *f)
{
	if (f == NULL) {
		return;
	}
	f->manual_hold = true;
	f->dwell_dir = 0;
	f->dwell_since_ms = 0ULL;
	f->yield_count++;
}

/* ========================================================================== *
 * Section 5: Read-only ext4 filesystem reader (zero heap, zero UFS writes)   *
 * ========================================================================== */

_Static_assert(sizeof(struct rw_frpc_msg) == 40u, "rw_frpc_msg wire size must be 40 B");
_Static_assert(sizeof(struct rw_frpc_rsp) == 16u, "rw_frpc_rsp wire size must be 16 B");
_Static_assert(sizeof(struct rw_apps_std_stat) == 96u, "rw_apps_std_stat wire size must be 96 B");

#define RW_EXT4_SUPER_OFF               1024ULL
#define RW_EXT4_SUPER_MAGIC             0xEF53u
#define RW_EXT4_ROOT_INO                2u
#define RW_EXT4_INCOMPAT_64BIT          0x0080u
#define RW_EXT4_EXTENTS_FL              0x00080000u
#define RW_EXT4_EXT_MAGIC               0xF30Au
#define RW_EXT4_S_IFMT                  0xF000u
#define RW_EXT4_S_IFDIR                 0x4000u
#define RW_EXT4_S_IFREG                 0x8000u

static size_t
rw_copy_str(char *dst, const char *src, size_t cap)
{
	size_t n = 0u;

	if (dst == NULL || cap == 0u) {
		return 0u;
	}
	if (src == NULL) {
		dst[0] = '\0';
		return 0u;
	}
	while (src[n] != '\0' && n + 1u < cap) {
		dst[n] = src[n];
		n++;
	}
	dst[n] = '\0';
	while (src[n] != '\0') {
		n++;
	}
	return n;
}

static const char *
rw_find_substr(const char *hay, const char *needle)
{
	size_t nlen;

	if (hay == NULL || needle == NULL) {
		return NULL;
	}
	nlen = strlen(needle);
	if (nlen == 0u) {
		return hay;
	}
	for (const char *p = hay; *p != '\0'; p++) {
		if (*p == needle[0] && strncmp(p, needle, nlen) == 0) {
			return p;
		}
	}
	return NULL;
}

static bool
ext4_read_bytes(struct rw_ext4_fs *fs, uint64_t off, void *buf, uint64_t len)
{
	if (fs == NULL || fs->read_fn == NULL || buf == NULL) {
		return false;
	}
	if (len == 0ULL) {
		return true;
	}
	fs->io_reads++;
	return fs->read_fn(fs->read_ctx, off, buf, len) == 0;
}

static bool
ext4_read_pblock_cached(struct rw_ext4_fs *fs, uint64_t pblock, uint8_t *dst_blk)
{
	uint32_t victim;

	for (uint32_t i = 0u; i < RW_EXT4_BLK_CACHE_SLOTS; i++) {
		if (fs->cache_blk[i].valid && fs->cache_blk[i].pblock == pblock) {
			memcpy(dst_blk, fs->cache_blk[i].data, fs->block_size);
			return true;
		}
	}
	if (!ext4_read_bytes(fs, pblock * (uint64_t)fs->block_size, dst_blk, fs->block_size)) {
		return false;
	}
	victim = fs->cache_blk_next++ % RW_EXT4_BLK_CACHE_SLOTS;
	fs->cache_blk[victim].valid = true;
	fs->cache_blk[victim].pblock = pblock;
	memcpy(fs->cache_blk[victim].data, dst_blk, fs->block_size);
	return true;
}

bool
rw_ext4_mount(struct rw_ext4_fs *fs, rw_block_read_fn read_fn, void *read_ctx)
{
	uint8_t sb[512];
	uint32_t log_bs, rev, bpg, ipg, ino_cnt, blk_lo, blk_hi, incompat, first_blk;
	uint16_t magic, ino_sz, desc_sz;
	uint64_t total_blks, groups;

	if (fs == NULL || read_fn == NULL) {
		return false;
	}
	memset(fs, 0, sizeof(*fs));
	fs->read_fn = read_fn;
	fs->read_ctx = read_ctx;

	if (!ext4_read_bytes(fs, RW_EXT4_SUPER_OFF, sb, sizeof(sb))) {
		return false;
	}
	magic = rd_le16(sb + 0x38u);
	if (magic != RW_EXT4_SUPER_MAGIC) {
		return false;
	}
	log_bs = rd_le32(sb + 0x18u);
	if (log_bs > 2u) {
		return false;                   /* support 1 KiB, 2 KiB, 4 KiB blocks */
	}
	fs->block_size = 1024u << log_bs;
	ino_cnt = rd_le32(sb + 0x00u);
	blk_lo = rd_le32(sb + 0x04u);
	first_blk = rd_le32(sb + 0x14u);
	bpg = rd_le32(sb + 0x20u);
	ipg = rd_le32(sb + 0x28u);
	rev = rd_le32(sb + 0x4Cu);
	incompat = rd_le32(sb + 0x60u);
	blk_hi = ((incompat & RW_EXT4_INCOMPAT_64BIT) != 0u) ? rd_le32(sb + 0x150u) : 0u;
	total_blks = ((uint64_t)blk_hi << 32) | (uint64_t)blk_lo;

	if (rev == 0u) {
		ino_sz = 128u;
	} else {
		ino_sz = rd_le16(sb + 0x58u);
	}
	if (ino_sz < 128u || ino_sz > 1024u || (ino_sz & (ino_sz - 1u)) != 0u) {
		return false;
	}
	if ((incompat & RW_EXT4_INCOMPAT_64BIT) != 0u) {
		desc_sz = rd_le16(sb + 0xFEu);
		if (desc_sz < 64u) {
			desc_sz = 32u;
		} else if (desc_sz > 64u) {
			desc_sz = 64u;
		}
	} else {
		desc_sz = 32u;
	}

	if (ino_cnt < RW_EXT4_ROOT_INO || bpg == 0u || ipg == 0u || total_blks == 0ULL ||
	    first_blk > 1u || total_blks <= (uint64_t)first_blk) {
		return false;
	}
	groups = ((total_blks - (uint64_t)first_blk) + (uint64_t)bpg - 1ULL) / (uint64_t)bpg;
	if (groups == 0ULL || groups > 65536ULL) {
		return false;
	}

	fs->blocks_per_group = bpg;
	fs->inodes_per_group = ipg;
	fs->inode_size = ino_sz;
	fs->desc_size = desc_sz;
	fs->first_data_block = first_blk;
	fs->groups_count = (uint32_t)groups;
	fs->inodes_count = ino_cnt;
	fs->blocks_count = total_blks;
	fs->feature_incompat = incompat;
	fs->mounted = true;
	return true;
}

static bool
ext4_read_inode_raw(struct rw_ext4_fs *fs, uint32_t ino, uint8_t raw[128])
{
	uint32_t grp, idx, victim;
	uint64_t desc_off, itbl_blk, ino_off;

	if (!fs->mounted || ino == 0u || ino > fs->inodes_count) {
		return false;
	}
	for (uint32_t i = 0u; i < RW_EXT4_INO_CACHE_SLOTS; i++) {
		if (fs->cache_ino[i].valid && fs->cache_ino[i].ino == ino) {
			memcpy(raw, fs->cache_ino[i].raw, 128u);
			return true;
		}
	}
	grp = (ino - 1u) / fs->inodes_per_group;
	idx = (ino - 1u) % fs->inodes_per_group;
	if (grp >= fs->groups_count) {
		return false;
	}
	if (!fs->cache_grp_valid || fs->cache_grp != grp) {
		desc_off = (uint64_t)(fs->first_data_block + 1u) * (uint64_t)fs->block_size +
		    (uint64_t)grp * (uint64_t)fs->desc_size;
		memset(fs->cache_desc, 0, sizeof(fs->cache_desc));
		if (!ext4_read_bytes(fs, desc_off, fs->cache_desc, fs->desc_size)) {
			fs->cache_grp_valid = false;
			return false;
		}
		fs->cache_grp = grp;
		fs->cache_grp_valid = true;
	}
	itbl_blk = (uint64_t)rd_le32(fs->cache_desc + 0x08u);
	if (fs->desc_size >= 64u) {
		itbl_blk |= (uint64_t)rd_le32(fs->cache_desc + 0x28u) << 32;
	}
	if (itbl_blk == 0ULL || itbl_blk >= fs->blocks_count) {
		return false;
	}
	ino_off = itbl_blk * (uint64_t)fs->block_size + (uint64_t)idx * (uint64_t)fs->inode_size;
	if (!ext4_read_bytes(fs, ino_off, raw, 128u)) {
		return false;
	}
	victim = fs->cache_ino_next++ % RW_EXT4_INO_CACHE_SLOTS;
	fs->cache_ino[victim].valid = true;
	fs->cache_ino[victim].ino = ino;
	memcpy(fs->cache_ino[victim].raw, raw, 128u);
	return true;
}

static void
ext4_decode_inode_stat(uint32_t ino, const uint8_t raw[128], struct rw_ext4_stat *st)
{
	uint16_t mode = rd_le16(raw + 0x00u);
	uint64_t sz = (uint64_t)rd_le32(raw + 0x04u);

	if ((mode & RW_EXT4_S_IFMT) == RW_EXT4_S_IFREG) {
		sz |= (uint64_t)rd_le32(raw + 0x6Cu) << 32;
	}
	memset(st, 0, sizeof(*st));
	st->ino = ino;
	st->mode = mode;
	st->nlink = rd_le16(raw + 0x1Au);
	st->size = sz;
	st->atime = (int64_t)(uint64_t)rd_le32(raw + 0x08u);
	st->ctime = (int64_t)(uint64_t)rd_le32(raw + 0x0Cu);
	st->mtime = (int64_t)(uint64_t)rd_le32(raw + 0x10u);
	st->is_dir = ((mode & RW_EXT4_S_IFMT) == RW_EXT4_S_IFDIR);
	st->is_reg = ((mode & RW_EXT4_S_IFMT) == RW_EXT4_S_IFREG);
}

static bool
ext4_map_extent_block(struct rw_ext4_fs *fs, const uint8_t inode_raw[128], uint32_t lblock,
    uint64_t *pblock_out, bool *hole_out)
{
	const uint8_t *node = inode_raw + 0x28u;
	uint32_t node_cap = 60u;
	uint16_t prev_depth = 0xFFFFu;

	*pblock_out = 0ULL;
	*hole_out = true;

	for (unsigned level = 0u; level < 6u; level++) {
		uint16_t magic = rd_le16(node + 0u);
		uint16_t entries = rd_le16(node + 2u);
		uint16_t depth = rd_le16(node + 6u);
		uint32_t max_possible = (node_cap - 12u) / 12u;

		if (magic != RW_EXT4_EXT_MAGIC || depth > 5u || (uint32_t)entries > max_possible) {
			return false;
		}
		if (prev_depth != 0xFFFFu && depth != prev_depth - 1u) {
			return false;           /* prevent corrupted tree loop */
		}
		prev_depth = depth;

		if (depth == 0u) {
			for (uint16_t i = 0u; i < entries; i++) {
				const uint8_t *e = node + 12u + (size_t)i * 12u;
				uint32_t ee_blk = rd_le32(e + 0u);
				uint16_t ee_len_raw = rd_le16(e + 4u);
				uint16_t ee_hi = rd_le16(e + 6u);
				uint32_t ee_lo = rd_le32(e + 8u);
				bool unwritten = (ee_len_raw > 32768u);
				uint32_t ee_len = unwritten ? (uint32_t)(ee_len_raw - 32768u) : (uint32_t)ee_len_raw;

				if (ee_len == 0u) {
					continue;
				}
				if (lblock >= ee_blk && lblock - ee_blk < ee_len) {
					if (unwritten) {
						*hole_out = true;
						return true;
					}
					uint64_t pb = (((uint64_t)ee_hi << 32) | (uint64_t)ee_lo) +
					    (uint64_t)(lblock - ee_blk);
					if (pb >= fs->blocks_count) {
						return false;
					}
					*pblock_out = pb;
					*hole_out = false;
					return true;
				}
			}
			*hole_out = true;
			return true;
		} else {
			int match = -1;
			for (uint16_t i = 0u; i < entries; i++) {
				const uint8_t *idx = node + 12u + (size_t)i * 12u;
				uint32_t ei_blk = rd_le32(idx + 0u);
				if (ei_blk <= lblock) {
					match = (int)i;
				} else {
					break;
				}
			}
			if (match < 0) {
				*hole_out = true;
				return true;
			}
			const uint8_t *idx = node + 12u + (size_t)match * 12u;
			uint32_t leaf_lo = rd_le32(idx + 4u);
			uint16_t leaf_hi = rd_le16(idx + 8u);
			uint64_t leaf_blk = ((uint64_t)leaf_hi << 32) | (uint64_t)leaf_lo;
			if (leaf_blk == 0ULL || leaf_blk >= fs->blocks_count) {
				return false;
			}
			if (!ext4_read_bytes(fs, leaf_blk * (uint64_t)fs->block_size, fs->ext_buf, fs->block_size)) {
				return false;
			}
			node = fs->ext_buf;
			node_cap = fs->block_size;
		}
	}
	return false;
}

static bool
ext4_map_legacy_block(struct rw_ext4_fs *fs, const uint8_t inode_raw[128], uint32_t lblock,
    uint64_t *pblock_out, bool *hole_out)
{
	uint32_t ptrs = fs->block_size / 4u;
	uint32_t pb32 = 0u;

	*pblock_out = 0ULL;
	*hole_out = true;

	if (lblock < 12u) {
		pb32 = rd_le32(inode_raw + 0x28u + (size_t)lblock * 4u);
	} else if (lblock < 12u + ptrs) {
		uint32_t ind = rd_le32(inode_raw + 0x28u + 12u * 4u);
		if (ind == 0u) {
			return true;
		}
		if ((uint64_t)ind >= fs->blocks_count ||
		    !ext4_read_bytes(fs, (uint64_t)ind * (uint64_t)fs->block_size, fs->ind_buf, fs->block_size)) {
			return false;
		}
		pb32 = rd_le32(fs->ind_buf + (size_t)(lblock - 12u) * 4u);
	} else {
		uint64_t rem = (uint64_t)lblock - 12ULL - (uint64_t)ptrs;
		uint64_t cap2 = (uint64_t)ptrs * (uint64_t)ptrs;
		uint32_t dind, ind;

		if (rem >= cap2) {
			return false;
		}
		dind = rd_le32(inode_raw + 0x28u + 13u * 4u);
		if (dind == 0u) {
			return true;
		}
		if ((uint64_t)dind >= fs->blocks_count ||
		    !ext4_read_bytes(fs, (uint64_t)dind * (uint64_t)fs->block_size, fs->dind_buf, fs->block_size)) {
			return false;
		}
		ind = rd_le32(fs->dind_buf + (size_t)(rem / ptrs) * 4u);
		if (ind == 0u) {
			return true;
		}
		if ((uint64_t)ind >= fs->blocks_count ||
		    !ext4_read_bytes(fs, (uint64_t)ind * (uint64_t)fs->block_size, fs->ind_buf, fs->block_size)) {
			return false;
		}
		pb32 = rd_le32(fs->ind_buf + (size_t)(rem % ptrs) * 4u);
	}

	if (pb32 == 0u) {
		*hole_out = true;
		return true;
	}
	if ((uint64_t)pb32 >= fs->blocks_count) {
		return false;
	}
	*pblock_out = (uint64_t)pb32;
	*hole_out = false;
	return true;
}

static bool
ext4_read_inode_lblock(struct rw_ext4_fs *fs, const uint8_t inode_raw[128], uint32_t lblock,
    uint8_t *dst_blk)
{
	uint32_t flags = rd_le32(inode_raw + 0x20u);
	uint64_t pblock = 0ULL;
	bool hole = true;
	bool ok;

	if ((flags & RW_EXT4_EXTENTS_FL) != 0u) {
		ok = ext4_map_extent_block(fs, inode_raw, lblock, &pblock, &hole);
	} else {
		ok = ext4_map_legacy_block(fs, inode_raw, lblock, &pblock, &hole);
	}
	if (!ok) {
		return false;
	}
	if (hole) {
		memset(dst_blk, 0, fs->block_size);
		return true;
	}
	return ext4_read_pblock_cached(fs, pblock, dst_blk);
}

int
rw_ext4_read_file(struct rw_ext4_fs *fs, uint32_t ino, uint64_t offset, uint8_t *dst,
    size_t len, size_t *read_out)
{
	uint8_t raw[128];
	struct rw_ext4_stat st;
	size_t done = 0u;
	uint64_t to_read;

	if (read_out != NULL) {
		*read_out = 0u;
	}
	if (fs == NULL || !fs->mounted || dst == NULL) {
		return -1;
	}
	if (!ext4_read_inode_raw(fs, ino, raw)) {
		return -1;
	}
	ext4_decode_inode_stat(ino, raw, &st);
	if (offset >= st.size || len == 0u) {
		return 0;
	}
	to_read = st.size - offset;
	if (to_read > (uint64_t)len) {
		to_read = (uint64_t)len;
	}
	while (done < (size_t)to_read) {
		uint64_t cur_off = offset + (uint64_t)done;
		uint64_t lblock64 = cur_off / (uint64_t)fs->block_size;
		uint32_t in_blk = (uint32_t)(cur_off % (uint64_t)fs->block_size);
		size_t take = (size_t)(fs->block_size - in_blk);
		size_t rem = (size_t)to_read - done;

		if (lblock64 > 0xFFFFFFFFULL) {
			return -1;
		}
		if (take > rem) {
			take = rem;
		}
		if (!ext4_read_inode_lblock(fs, raw, (uint32_t)lblock64, fs->blk_buf)) {
			return -1;
		}
		memcpy(dst + done, fs->blk_buf + in_blk, take);
		done += take;
	}
	if (read_out != NULL) {
		*read_out = done;
	}
	return 0;
}

int
rw_ext4_readdir(struct rw_ext4_fs *fs, struct rw_ext4_dir_cursor *cur,
    struct rw_ext4_dirent *ent_out, bool *eof_out)
{
	uint8_t raw[128];

	if (eof_out != NULL) {
		*eof_out = true;
	}
	if (fs == NULL || !fs->mounted || cur == NULL || ent_out == NULL || eof_out == NULL) {
		return -1;
	}
	if (cur->byte_off >= cur->dir_size) {
		*eof_out = true;
		return 0;
	}
	if (!ext4_read_inode_raw(fs, cur->dir_ino, raw)) {
		return -1;
	}

	while (cur->byte_off < cur->dir_size) {
		uint64_t lblock64 = cur->byte_off / (uint64_t)fs->block_size;
		uint32_t in_blk = (uint32_t)(cur->byte_off % (uint64_t)fs->block_size);
		uint32_t rem = fs->block_size - in_blk;
		const uint8_t *p;
		uint32_t ent_ino;
		uint16_t rec_len;
		uint8_t name_len, ftype;

		if (lblock64 > 0xFFFFFFFFULL) {
			return -1;
		}
		if (rem < 8u) {
			cur->byte_off += (uint64_t)rem;
			continue;
		}
		if (!ext4_read_inode_lblock(fs, raw, (uint32_t)lblock64, fs->blk_buf)) {
			return -1;
		}
		p = fs->blk_buf + in_blk;
		ent_ino = rd_le32(p + 0u);
		rec_len = rd_le16(p + 4u);
		name_len = p[6];
		ftype = p[7];

		if (rec_len < 8u || (rec_len & 3u) != 0u || (uint32_t)rec_len > rem) {
			return -1;
		}
		cur->byte_off += (uint64_t)rec_len;

		if (ent_ino != 0u && name_len > 0u && (uint32_t)name_len <= (uint32_t)rec_len - 8u) {
			size_t n = (size_t)name_len;
			if (n > sizeof(ent_out->name) - 1u) {
				n = sizeof(ent_out->name) - 1u;
			}
			ent_out->ino = ent_ino;
			ent_out->file_type = ftype;
			memcpy(ent_out->name, p + 8u, n);
			ent_out->name[n] = '\0';
			*eof_out = false;
			return 0;
		}
	}
	*eof_out = true;
	return 0;
}

bool
rw_ext4_lookup(struct rw_ext4_fs *fs, const char *path, struct rw_ext4_stat *st_out)
{
	uint8_t raw[128];
	struct rw_ext4_stat cur_st;
	uint32_t cur_ino = RW_EXT4_ROOT_INO;
	const char *p = path;
	unsigned depth = 0u;

	if (fs == NULL || !fs->mounted || path == NULL || st_out == NULL) {
		return false;
	}
	if (!ext4_read_inode_raw(fs, cur_ino, raw)) {
		return false;
	}
	ext4_decode_inode_stat(cur_ino, raw, &cur_st);

	while (*p != '\0') {
		char comp[256];
		size_t clen = 0u;
		struct rw_ext4_dir_cursor dcur;
		struct rw_ext4_dirent ent;
		bool eof = false, found = false;

		while (*p == '/') {
			p++;
		}
		if (*p == '\0') {
			break;
		}
		if (++depth > 16u || !cur_st.is_dir) {
			return false;
		}
		while (*p != '\0' && *p != '/') {
			if (clen + 1u >= sizeof(comp)) {
				return false;
			}
			comp[clen++] = *p++;
		}
		comp[clen] = '\0';
		if (clen == 1u && comp[0] == '.') {
			continue;
		}

		dcur.dir_ino = cur_ino;
		dcur.dir_size = cur_st.size;
		dcur.byte_off = 0ULL;
		while (rw_ext4_readdir(fs, &dcur, &ent, &eof) == 0 && !eof) {
			if (strcmp(ent.name, comp) == 0) {
				cur_ino = ent.ino;
				found = true;
				break;
			}
		}
		if (!found || !ext4_read_inode_raw(fs, cur_ino, raw)) {
			return false;
		}
		ext4_decode_inode_stat(cur_ino, raw, &cur_st);
	}
	*st_out = cur_st;
	return true;
}

bool
rw_ext4_opendir(struct rw_ext4_fs *fs, const char *path, struct rw_ext4_dir_cursor *cur)
{
	struct rw_ext4_stat st;

	if (fs == NULL || cur == NULL || !rw_ext4_lookup(fs, path, &st) || !st.is_dir) {
		return false;
	}
	cur->dir_ino = st.ino;
	cur->dir_size = st.size;
	cur->byte_off = 0ULL;
	return true;
}

/* ========================================================================== *
 * Section 6: Virtual Sensor Registry VFS (persist RO + virtual config + RAM) *
 * ========================================================================== */

#define RW_REGFS_DEFAULT_MTIME          1230768000LL    /* 2009-01-01 00:00:00 UTC (/vendor epoch) */
#define RW_REGFS_MODE_REG               0100644u
#define RW_REGFS_MODE_DIR               0040755u

static const char kVirtRegConfig[] =
    "version=7\n"
    "file=input=json.lst\n"
    "file=output=/mnt/vendor/persist/sensors/registry/registry\n";

static const char kVirtEmptyJson[] = "{}\n";

void
rw_regfs_normalize_path(const char *in, char *out, size_t cap)
{
	const char *seg_ptr[24];
	size_t seg_len[24];
	size_t depth = 0u;
	size_t w = 0u;
	bool abs_path;
	const char *p;

	if (out == NULL || cap == 0u) {
		return;
	}
	if (in == NULL || in[0] == '\0') {
		out[0] = '\0';
		return;
	}
	abs_path = (in[0] == '/');
	p = in;
	while (*p != '\0') {
		const char *start;
		size_t slen;
		while (*p == '/') {
			p++;
		}
		if (*p == '\0') {
			break;
		}
		start = p;
		while (*p != '\0' && *p != '/') {
			p++;
		}
		slen = (size_t)(p - start);
		if (slen == 1u && start[0] == '.') {
			continue;
		}
		if (slen == 2u && start[0] == '.' && start[1] == '.') {
			if (depth > 0u) {
				depth--;
			}
			continue;
		}
		/* Collapse accidental triple ".../registry/registry/registry/..." -> ".../registry/registry/..." */
		if (slen == 8u && memcmp(start, "registry", 8u) == 0 && depth >= 2u &&
		    seg_len[depth - 1u] == 8u && memcmp(seg_ptr[depth - 1u], "registry", 8u) == 0 &&
		    seg_len[depth - 2u] == 8u && memcmp(seg_ptr[depth - 2u], "registry", 8u) == 0) {
			continue;
		}
		if (depth < 24u) {
			seg_ptr[depth] = start;
			seg_len[depth] = slen;
			depth++;
		}
	}

	if (abs_path) {
		if (w + 1u < cap) {
			out[w++] = '/';
		}
	}
	for (size_t i = 0u; i < depth; i++) {
		if (i > 0u && w + 1u < cap) {
			out[w++] = '/';
		}
		for (size_t j = 0u; j < seg_len[i] && w + 1u < cap; j++) {
			out[w++] = seg_ptr[i][j];
		}
	}
	out[w] = '\0';
}

static void
regfs_normalize_path(const char *in, char *out, size_t cap)
{
	rw_regfs_normalize_path(in, out, cap);
}

static bool
regfs_ends_with(const char *s, const char *suffix)
{
	size_t sl = strlen(s);
	size_t fl = strlen(suffix);

	return (sl >= fl && strcmp(s + (sl - fl), suffix) == 0);
}

static const char *
regfs_strip_persist_prefix(const char *norm)
{
	if (strcmp(norm, "/mnt/vendor/persist") == 0) {
		return "";
	}
	if (strncmp(norm, "/mnt/vendor/persist/", 20u) == 0) {
		return norm + 20u;
	}
	if (strcmp(norm, "/persist") == 0) {
		return "";
	}
	if (strncmp(norm, "/persist/", 9u) == 0) {
		return norm + 9u;
	}
	return NULL;
}

static bool
regfs_is_virt_cfg_path(const char *norm)
{
	return strcmp(norm, "/vendor/etc/sensors/sns_reg_config") == 0 ||
	       strcmp(norm, "/vendor/etc/sensors/config/sns_reg_config") == 0 ||
	       strcmp(norm, "/etc/sensors/sns_reg_config") == 0 ||
	       strcmp(norm, "/etc/sensors/config/sns_reg_config") == 0 ||
	       strcmp(norm, "/odm/etc/sensors/sns_reg_config") == 0 ||
	       strcmp(norm, "/odm/etc/sensors/config/sns_reg_config") == 0 ||
	       strcmp(norm, "sns_reg_config") == 0;
}

static bool
regfs_is_virt_json_lst_path(const char *norm)
{
	return strcmp(norm, "/vendor/etc/sensors/config/json.lst") == 0 ||
	       strcmp(norm, "/odm/etc/sensors/config/json.lst") == 0 ||
	       strcmp(norm, "/etc/sensors/config/json.lst") == 0 ||
	       strcmp(norm, "/vendor/etc/sensors/json.lst") == 0 ||
	       strcmp(norm, "json.lst") == 0;
}

static const char *
regfs_match_virt_json_name(const char *norm)
{
	const char *base = NULL;

	if (strncmp(norm, "/vendor/etc/sensors/config/", 27u) == 0) {
		base = norm + 27u;
	} else if (strncmp(norm, "/odm/etc/sensors/config/", 24u) == 0) {
		base = norm + 24u;
	} else if (strncmp(norm, "/etc/sensors/config/", 20u) == 0) {
		base = norm + 20u;
	} else if (strchr(norm, '/') == NULL) {
		base = norm;
	}
	if (base != NULL && strchr(base, '/') == NULL && regfs_ends_with(base, ".json")) {
		return base;
	}
	return NULL;
}

static int
regfs_find_json_entry(const struct rw_regfs *vfs, const char *name)
{
	for (uint32_t i = 0u; i < vfs->json_count; i++) {
		if (strcmp(vfs->json_entries[i].name, name) == 0) {
			return (int)i;
		}
	}
	return -1;
}

static void
regfs_add_json_entry(struct rw_regfs *vfs, const char *name, int64_t mtime, uint64_t size)
{
	size_t nlen;

	if (vfs->json_count >= RW_REGFS_MAX_JSON || name == NULL || name[0] == '\0') {
		return;
	}
	nlen = strlen(name);
	if (nlen >= sizeof(vfs->json_entries[0].name) || !regfs_ends_with(name, ".json")) {
		return;
	}
	if (regfs_find_json_entry(vfs, name) >= 0) {
		return;
	}
	rw_copy_str(vfs->json_entries[vfs->json_count].name, name, sizeof(vfs->json_entries[0].name));
	vfs->json_entries[vfs->json_count].mtime = (mtime != 0) ? mtime : RW_REGFS_DEFAULT_MTIME;
	vfs->json_entries[vfs->json_count].size = (size != 0ULL) ? size : (uint64_t)(sizeof(kVirtEmptyJson) - 1u);
	vfs->json_count++;

	if ((size_t)vfs->json_lst_len + nlen + 2u <= sizeof(vfs->json_lst)) {
		memcpy(vfs->json_lst + vfs->json_lst_len, name, nlen);
		vfs->json_lst_len += (uint32_t)nlen;
		vfs->json_lst[vfs->json_lst_len++] = '\n';
		vfs->json_lst[vfs->json_lst_len] = '\0';
	}
}

static uint64_t
regfs_parse_u64(const char *s, bool *ok_out)
{
	uint64_t v = 0ULL;
	bool any = false;

	*ok_out = false;
	if (s == NULL) {
		return 0ULL;
	}
	while (*s == ' ' || *s == '\t') {
		s++;
	}
	while (*s >= '0' && *s <= '9') {
		uint64_t d = (uint64_t)(*s - '0');
		if (v > (UINT64_MAX - d) / 10ULL) {
			return 0ULL;
		}
		v = v * 10ULL + d;
		any = true;
		s++;
	}
	*ok_out = any;
	return v;
}

static void
regfs_parse_csv_line(struct rw_regfs *vfs, char *line)
{
	char *c1, *c2;
	char *slash;
	const char *base;
	int64_t mtime = 0;
	uint64_t fsz = 0ULL;

	while (*line == ' ' || *line == '\t') {
		line++;
	}
	if (*line == '\0' || *line == '#') {
		return;
	}
	c1 = strchr(line, ',');
	if (c1 != NULL) {
		*c1++ = '\0';
		c2 = strchr(c1, ',');
		if (c2 != NULL) {
			*c2++ = '\0';
		}
		bool ok1 = false, ok2 = false;
		uint64_t v1 = regfs_parse_u64(c1, &ok1);
		uint64_t v2 = (c2 != NULL) ? regfs_parse_u64(c2, &ok2) : 0ULL;
		if (ok1) {
			if (v1 >= 1000000000ULL) {
				mtime = (int64_t)v1;
			} else if (v1 > 0ULL) {
				fsz = v1;
			}
		}
		if (ok2) {
			if (v2 >= 1000000000ULL) {
				mtime = (int64_t)v2;
			} else if (v2 > 0ULL && fsz == 0ULL) {
				fsz = v2;
			}
		}
	}
	slash = strrchr(line, '/');
	base = (slash != NULL) ? (slash + 1) : line;
	if (regfs_ends_with(base, ".json")) {
		regfs_add_json_entry(vfs, base, mtime, fsz);
	} else {
		/*
		 * SM8750 persist parsed_file_list.csv lists parsed registry node names such as
		 * "pakala_bmi26x_0.json.bmi26x_0.accel.config"; extract the leading "*.json" stem.
		 */
		const char *dot_json = rw_find_substr(base, ".json");
		if (dot_json != NULL) {
			size_t plen = (size_t)(dot_json - base) + 5u;
			if (plen < 64u) {
				char jname[64];
				memcpy(jname, base, plen);
				jname[plen] = '\0';
				regfs_add_json_entry(vfs, jname, mtime, fsz);
			}
		}
	}
}

static void
regfs_index_persist(struct rw_regfs *vfs)
{
	struct rw_ext4_stat st;
	struct rw_ext4_dir_cursor cur;
	struct rw_ext4_dirent ent;
	bool eof = false;

	if (vfs->ext4 == NULL || !vfs->ext4->mounted) {
		return;
	}
	/* 1. Parse sensors/registry/parsed_file_list.csv in 512 B chunks (tiny stack) */
	if (rw_ext4_lookup(vfs->ext4, "sensors/registry/parsed_file_list.csv", &st) && st.is_reg) {
		uint8_t chunk[512];
		char line[160];
		size_t lpos = 0u;
		uint64_t off = 0ULL;
		uint64_t limit = (st.size > 65536ULL) ? 65536ULL : st.size;

		while (off < limit) {
			size_t got = 0u;
			size_t ask = sizeof(chunk);
			if ((uint64_t)ask > limit - off) {
				ask = (size_t)(limit - off);
			}
			if (rw_ext4_read_file(vfs->ext4, st.ino, off, chunk, ask, &got) != 0 || got == 0u) {
				break;
			}
			off += (uint64_t)got;
			for (size_t i = 0u; i < got; i++) {
				char c = (char)chunk[i];
				if (c == '\r' || c == '\n') {
					if (lpos > 0u) {
						line[lpos] = '\0';
						regfs_parse_csv_line(vfs, line);
						lpos = 0u;
					}
				} else if (lpos + 1u < sizeof(line)) {
					line[lpos++] = c;
				}
			}
		}
		if (lpos > 0u) {
			line[lpos] = '\0';
			regfs_parse_csv_line(vfs, line);
		}
	}

	/* 2. Scan sensors/registry/registry for file count & fallback .json prefix synthesis */
	if (rw_ext4_opendir(vfs->ext4, "sensors/registry/registry", &cur)) {
		bool need_fallback = (vfs->json_count == 0u);
		while (rw_ext4_readdir(vfs->ext4, &cur, &ent, &eof) == 0 && !eof) {
			if (strcmp(ent.name, ".") == 0 || strcmp(ent.name, "..") == 0) {
				continue;
			}
			vfs->persist_reg_files++;
			if (need_fallback) {
				const char *dot_json = rw_find_substr(ent.name, ".json");
				if (dot_json != NULL) {
					size_t plen = (size_t)(dot_json - ent.name) + 5u;
					if (plen < 64u) {
						char jname[64];
						memcpy(jname, ent.name, plen);
						jname[plen] = '\0';
						regfs_add_json_entry(vfs, jname, RW_REGFS_DEFAULT_MTIME, 0ULL);
					}
				}
			}
		}
	}
	vfs->persist_ok = (vfs->persist_reg_files > 0u || vfs->json_count > 0u);
}

void
rw_regfs_init(struct rw_regfs *vfs, struct rw_ext4_fs *ext4)
{
	if (vfs == NULL) {
		return;
	}
	memset(vfs, 0, sizeof(*vfs));
	vfs->ext4 = ext4;
	vfs->next_dir_handle = 0x1000ULL;
	regfs_index_persist(vfs);
}

static bool
regfs_overlay_is_open(const struct rw_regfs *vfs, uint32_t ov_idx)
{
	for (uint32_t i = 0u; i < RW_REGFS_MAX_FDS; i++) {
		if (vfs->fds[i].kind == RW_REGFS_FD_OVERLAY && vfs->fds[i].overlay_idx == ov_idx) {
			return true;
		}
	}
	return false;
}

static bool
regfs_exists_in_ext4(struct rw_regfs *vfs, const char *norm)
{
	const char *rel = regfs_strip_persist_prefix(norm);
	struct rw_ext4_stat st;

	if (rel == NULL || vfs->ext4 == NULL || !vfs->ext4->mounted) {
		return false;
	}
	return rw_ext4_lookup(vfs->ext4, rel, &st);
}

static bool
regfs_overlay_is_pinned_name(const char *path)
{
	return regfs_ends_with(path, "parsed_file_list.csv") ||
	       regfs_ends_with(path, "sns_reg_config");
}

static int
regfs_find_overlay(const struct rw_regfs *vfs, const char *norm)
{
	for (uint32_t i = 0u; i < RW_REGFS_MAX_OVERLAY; i++) {
		if (vfs->overlays[i].used && strcmp(vfs->overlays[i].path, norm) == 0) {
			return (int)i;
		}
	}
	return -1;
}

static void
regfs_init_overlay_slot(struct rw_regfs *vfs, uint32_t idx, const char *norm)
{
	memset(&vfs->overlays[idx], 0, sizeof(vfs->overlays[idx]));
	vfs->overlays[idx].used = true;
	vfs->overlays[idx].mtime = RW_REGFS_DEFAULT_MTIME;
	vfs->overlays[idx].access_seq = ++vfs->overlay_seq;
	rw_copy_str(vfs->overlays[idx].path, norm, sizeof(vfs->overlays[idx].path));
}

static int
regfs_alloc_overlay_ex(struct rw_regfs *vfs, const char *norm, int exclude_idx)
{
	int idx = regfs_find_overlay(vfs, norm);
	if (idx >= 0) {
		vfs->overlays[idx].access_seq = ++vfs->overlay_seq;
		return idx;
	}
	/* 1. Unused slot */
	for (uint32_t i = 0u; i < RW_REGFS_MAX_OVERLAY; i++) {
		if (!vfs->overlays[i].used) {
			regfs_init_overlay_slot(vfs, i, norm);
			return (int)i;
		}
	}
	/* 2. Reclaim closed deleted slot (prefer non-ext4 tombstones first) */
	for (unsigned pass = 0u; pass < 2u; pass++) {
		for (uint32_t i = 0u; i < RW_REGFS_MAX_OVERLAY; i++) {
			if ((int)i == exclude_idx || !vfs->overlays[i].deleted ||
			    regfs_overlay_is_open(vfs, i)) {
				continue;
			}
			if (pass == 0u && regfs_exists_in_ext4(vfs, vfs->overlays[i].path)) {
				continue;
			}
			vfs->overlay_reclaims++;
			regfs_init_overlay_slot(vfs, i, norm);
			return (int)i;
		}
	}
	/* 3. LRU eviction of oldest closed overlay slot (keep registry index files resident first) */
	for (unsigned pass = 0u; pass < 2u; pass++) {
		int victim = -1;
		uint64_t best_seq = UINT64_MAX;
		for (uint32_t i = 0u; i < RW_REGFS_MAX_OVERLAY; i++) {
			if ((int)i == exclude_idx || regfs_overlay_is_open(vfs, i)) {
				continue;
			}
			if (pass == 0u && regfs_overlay_is_pinned_name(vfs->overlays[i].path)) {
				continue;
			}
			if (victim < 0 || vfs->overlays[i].access_seq < best_seq) {
				best_seq = vfs->overlays[i].access_seq;
				victim = (int)i;
			}
		}
		if (victim >= 0) {
			vfs->overlay_evicts++;
			regfs_init_overlay_slot(vfs, (uint32_t)victim, norm);
			return victim;
		}
	}
	return -1;
}

static int
regfs_alloc_overlay(struct rw_regfs *vfs, const char *norm)
{
	return regfs_alloc_overlay_ex(vfs, norm, -1);
}

static struct rw_regfs_fd *
regfs_get_fd(struct rw_regfs *vfs, int32_t fd)
{
	int32_t slot;

	if (vfs == NULL || fd < RW_REGFS_FD_BASE) {
		return NULL;
	}
	slot = fd - RW_REGFS_FD_BASE;
	if (slot < 0 || (uint32_t)slot >= RW_REGFS_MAX_FDS) {
		return NULL;
	}
	if (vfs->fds[slot].kind == RW_REGFS_FD_NONE) {
		return NULL;
	}
	return &vfs->fds[slot];
}

static void
regfs_record_path(struct rw_regfs *vfs, const char *norm, bool hit)
{
	rw_copy_str(vfs->last_path, norm, sizeof(vfs->last_path));
	if (!hit) {
		rw_copy_str(vfs->last_miss, norm, sizeof(vfs->last_miss));
	}
}

static int
regfs_fopen_inner(struct rw_regfs *vfs, const char *path, const char *mode, int32_t *fd_out,
    bool track_err)
{
	char norm[192];
	bool want_write = false, want_trunc = false, want_append = false;
	int slot = -1;
	int ov_idx;
	const char *rel;
	const char *jname;

	if (vfs == NULL || path == NULL || mode == NULL || fd_out == NULL) {
		return RW_LIN_EINVAL;
	}
	regfs_normalize_path(path, norm, sizeof(norm));
	for (size_t i = 0u; mode[i] != '\0'; i++) {
		if (mode[i] == 'w') {
			want_write = true;
			want_trunc = true;
		} else if (mode[i] == 'a') {
			want_write = true;
			want_append = true;
		} else if (mode[i] == '+') {
			want_write = true;
		}
	}

	for (uint32_t i = 0u; i < RW_REGFS_MAX_FDS; i++) {
		if (vfs->fds[i].kind == RW_REGFS_FD_NONE) {
			slot = (int)i;
			break;
		}
	}
	if (slot < 0) {
		if (track_err) {
			vfs->open_err++;
		}
		return RW_LIN_EMFILE;
	}

	/* 1. Write/update open -> RAM overlay ONLY (never writes UFS/persist!) */
	if (want_write) {
		ov_idx = regfs_alloc_overlay(vfs, norm);
		if (ov_idx < 0) {
			if (track_err) {
				vfs->open_err++;
				regfs_record_path(vfs, norm, false);
			}
			return RW_LIN_ENOSPC;
		}
		if (want_trunc) {
			vfs->overlays[ov_idx].len = 0u;
			vfs->overlays[ov_idx].deleted = false;
		} else if (vfs->overlays[ov_idx].len == 0u && !vfs->overlays[ov_idx].deleted) {
			/* Pre-seed overlay from RO persist ext4 if file exists and fits */
			rel = regfs_strip_persist_prefix(norm);
			if (rel != NULL && vfs->ext4 != NULL && vfs->ext4->mounted) {
				struct rw_ext4_stat st;
				if (rw_ext4_lookup(vfs->ext4, rel, &st) && st.is_reg &&
				    st.size <= RW_REGFS_OVERLAY_CAP) {
					size_t got = 0u;
					if (rw_ext4_read_file(vfs->ext4, st.ino, 0ULL,
					    vfs->overlays[ov_idx].data, (size_t)st.size, &got) == 0) {
						vfs->overlays[ov_idx].len = (uint32_t)got;
					}
				}
			}
		}
		vfs->overlays[ov_idx].deleted = false;
		vfs->overlays[ov_idx].access_seq = ++vfs->overlay_seq;
		memset(&vfs->fds[slot], 0, sizeof(vfs->fds[slot]));
		vfs->fds[slot].kind = RW_REGFS_FD_OVERLAY;
		vfs->fds[slot].writable = true;
		vfs->fds[slot].overlay_idx = (uint32_t)ov_idx;
		vfs->fds[slot].size = vfs->overlays[ov_idx].len;
		vfs->fds[slot].pos = want_append ? (uint64_t)vfs->overlays[ov_idx].len : 0ULL;
		*fd_out = RW_REGFS_FD_BASE + slot;
		vfs->open_ok++;
		regfs_record_path(vfs, norm, true);
		return 0;
	}

	/* 2. Check RAM overlay first on reads */
	ov_idx = regfs_find_overlay(vfs, norm);
	if (ov_idx >= 0) {
		if (vfs->overlays[ov_idx].deleted) {
			if (track_err) {
				vfs->open_err++;
				regfs_record_path(vfs, norm, false);
			}
			return RW_LIN_ENOENT;
		}
		vfs->overlays[ov_idx].access_seq = ++vfs->overlay_seq;
		memset(&vfs->fds[slot], 0, sizeof(vfs->fds[slot]));
		vfs->fds[slot].kind = RW_REGFS_FD_OVERLAY;
		vfs->fds[slot].overlay_idx = (uint32_t)ov_idx;
		vfs->fds[slot].size = vfs->overlays[ov_idx].len;
		*fd_out = RW_REGFS_FD_BASE + slot;
		vfs->open_ok++;
		regfs_record_path(vfs, norm, true);
		return 0;
	}

	/* 3. Persist ext4 read-only files */
	rel = regfs_strip_persist_prefix(norm);
	if (rel != NULL) {
		struct rw_ext4_stat st;
		if (vfs->ext4 != NULL && vfs->ext4->mounted &&
		    rw_ext4_lookup(vfs->ext4, rel, &st) && st.is_reg) {
			memset(&vfs->fds[slot], 0, sizeof(vfs->fds[slot]));
			vfs->fds[slot].kind = RW_REGFS_FD_EXT4;
			vfs->fds[slot].ext4_ino = st.ino;
			vfs->fds[slot].size = st.size;
			*fd_out = RW_REGFS_FD_BASE + slot;
			vfs->open_ok++;
			regfs_record_path(vfs, norm, true);
			return 0;
		}
		if (track_err) {
			if (!want_write && regfs_ends_with(norm, ".so")) {
				vfs->so_miss++;
			} else {
				vfs->open_err++;
			}
			regfs_record_path(vfs, norm, false);
		}
		return RW_LIN_ENOENT;
	}

	/* 4. Virtual vendor sns_reg_config */
	if (regfs_is_virt_cfg_path(norm)) {
		memset(&vfs->fds[slot], 0, sizeof(vfs->fds[slot]));
		vfs->fds[slot].kind = RW_REGFS_FD_VIRT_CFG;
		vfs->fds[slot].size = sizeof(kVirtRegConfig) - 1u;
		*fd_out = RW_REGFS_FD_BASE + slot;
		vfs->open_ok++;
		regfs_record_path(vfs, norm, true);
		return 0;
	}

	/* 5. Virtual synthesized json.lst */
	if (regfs_is_virt_json_lst_path(norm)) {
		memset(&vfs->fds[slot], 0, sizeof(vfs->fds[slot]));
		vfs->fds[slot].kind = RW_REGFS_FD_VIRT_JSON_LST;
		vfs->fds[slot].size = vfs->json_lst_len;
		*fd_out = RW_REGFS_FD_BASE + slot;
		vfs->open_ok++;
		regfs_record_path(vfs, norm, true);
		return 0;
	}

	/* 6. Virtual listed .json files (fallback empty JSON if ADSP opens despite parsed_file_list) */
	jname = regfs_match_virt_json_name(norm);
	if (jname != NULL && regfs_find_json_entry(vfs, jname) >= 0) {
		memset(&vfs->fds[slot], 0, sizeof(vfs->fds[slot]));
		vfs->fds[slot].kind = RW_REGFS_FD_VIRT_EMPTY_JSON;
		vfs->fds[slot].size = sizeof(kVirtEmptyJson) - 1u;
		*fd_out = RW_REGFS_FD_BASE + slot;
		vfs->open_ok++;
		regfs_record_path(vfs, norm, true);
		return 0;
	}

	if (track_err) {
		if (!want_write && regfs_ends_with(norm, ".so")) {
			vfs->so_miss++;
		} else {
			vfs->open_err++;
		}
		regfs_record_path(vfs, norm, false);
	}
	return RW_LIN_ENOENT;
}

int
rw_regfs_fopen(struct rw_regfs *vfs, const char *path, const char *mode, int32_t *fd_out)
{
	return regfs_fopen_inner(vfs, path, mode, fd_out, true);
}

int
rw_regfs_fclose(struct rw_regfs *vfs, int32_t fd)
{
	struct rw_regfs_fd *f = regfs_get_fd(vfs, fd);
	enum rw_regfs_fd_kind kind;
	uint32_t ov_idx;

	if (f == NULL) {
		return RW_LIN_EBADF;
	}
	kind = f->kind;
	ov_idx = f->overlay_idx;
	memset(f, 0, sizeof(*f));
	if (kind == RW_REGFS_FD_OVERLAY && ov_idx < RW_REGFS_MAX_OVERLAY &&
	    vfs->overlays[ov_idx].used && vfs->overlays[ov_idx].deleted &&
	    !regfs_overlay_is_open(vfs, ov_idx) &&
	    !regfs_exists_in_ext4(vfs, vfs->overlays[ov_idx].path)) {
		memset(&vfs->overlays[ov_idx], 0, sizeof(vfs->overlays[ov_idx]));
		vfs->overlay_reclaims++;
	}
	return 0;
}

int
rw_regfs_fread(struct rw_regfs *vfs, int32_t fd, uint8_t *dst, uint32_t len,
    uint32_t *nread_out, int32_t *eof_out)
{
	struct rw_regfs_fd *f = regfs_get_fd(vfs, fd);
	uint64_t avail, take;

	if (nread_out != NULL) {
		*nread_out = 0u;
	}
	if (eof_out != NULL) {
		*eof_out = 0;
	}
	if (f == NULL || (dst == NULL && len != 0u)) {
		return RW_LIN_EBADF;
	}
	vfs->read_ops++;

	if (f->kind == RW_REGFS_FD_OVERLAY) {
		f->size = vfs->overlays[f->overlay_idx].len;
	}
	if (f->pos >= f->size) {
		f->eof_flag = true;
		if (eof_out != NULL) {
			*eof_out = 1;
		}
		return 0;
	}
	avail = f->size - f->pos;
	take = ((uint64_t)len < avail) ? (uint64_t)len : avail;

	if (take > 0ULL) {
		switch (f->kind) {
		case RW_REGFS_FD_EXT4: {
			size_t got = 0u;
			if (vfs->ext4 == NULL ||
			    rw_ext4_read_file(vfs->ext4, f->ext4_ino, f->pos, dst, (size_t)take, &got) != 0) {
				return RW_AEE_EFILE;
			}
			take = (uint64_t)got;
			break;
		}
		case RW_REGFS_FD_VIRT_CFG:
			memcpy(dst, kVirtRegConfig + f->pos, (size_t)take);
			break;
		case RW_REGFS_FD_VIRT_JSON_LST:
			memcpy(dst, vfs->json_lst + f->pos, (size_t)take);
			break;
		case RW_REGFS_FD_VIRT_EMPTY_JSON:
			memcpy(dst, kVirtEmptyJson + f->pos, (size_t)take);
			break;
		case RW_REGFS_FD_OVERLAY:
			memcpy(dst, vfs->overlays[f->overlay_idx].data + f->pos, (size_t)take);
			break;
		default:
			return RW_LIN_EBADF;
		}
		f->pos += take;
	}
	if (nread_out != NULL) {
		*nread_out = (uint32_t)take;
	}
	if (take < (uint64_t)len || f->pos >= f->size) {
		f->eof_flag = (f->pos >= f->size);
	}
	if (eof_out != NULL) {
		/* Match apps_std_fread: bEOF set when short read hits EOF */
		*eof_out = (take < (uint64_t)len && f->pos >= f->size) ? 1 : 0;
	}
	return 0;
}

int
rw_regfs_fwrite(struct rw_regfs *vfs, int32_t fd, const uint8_t *src, uint32_t len,
    uint32_t *nwritten_out, int32_t *eof_out)
{
	struct rw_regfs_fd *f = regfs_get_fd(vfs, fd);
	struct rw_regfs_overlay *ov;
	uint32_t take;

	if (nwritten_out != NULL) {
		*nwritten_out = 0u;
	}
	if (eof_out != NULL) {
		*eof_out = 0;
	}
	if (f == NULL || !f->writable || f->kind != RW_REGFS_FD_OVERLAY || (src == NULL && len != 0u)) {
		return RW_LIN_EBADF;
	}
	vfs->write_ops++;
	ov = &vfs->overlays[f->overlay_idx];
	if (f->pos >= RW_REGFS_OVERLAY_CAP) {
		return RW_LIN_ENOSPC;
	}
	take = len;
	if ((uint64_t)take > (uint64_t)RW_REGFS_OVERLAY_CAP - f->pos) {
		take = (uint32_t)((uint64_t)RW_REGFS_OVERLAY_CAP - f->pos);
	}
	if (take > 0u) {
		memcpy(ov->data + f->pos, src, take);
		f->pos += (uint64_t)take;
		if (f->pos > (uint64_t)ov->len) {
			ov->len = (uint32_t)f->pos;
		}
		f->size = ov->len;
	}
	if (nwritten_out != NULL) {
		*nwritten_out = take;
	}
	return 0;
}

int
rw_regfs_fgets(struct rw_regfs *vfs, int32_t fd, uint8_t *dst, uint32_t len, int32_t *eof_out)
{
	struct rw_regfs_fd *f = regfs_get_fd(vfs, fd);
	uint32_t out_pos = 0u;

	if (eof_out != NULL) {
		*eof_out = 0;
	}
	if (f == NULL || dst == NULL || len == 0u) {
		return RW_LIN_EBADF;
	}
	if (len == 1u) {
		dst[0] = '\0';
		return 0;
	}
	while (out_pos + 1u < len) {
		uint8_t ch = 0u;
		uint32_t got = 0u;
		int32_t eof = 0;
		int rc = rw_regfs_fread(vfs, fd, &ch, 1u, &got, &eof);
		if (rc != 0) {
			return rc;
		}
		if (got == 0u) {
			if (out_pos == 0u && eof_out != NULL) {
				*eof_out = 1;
			}
			break;
		}
		dst[out_pos++] = ch;
		if (ch == '\n') {
			break;
		}
	}
	dst[out_pos] = '\0';
	return 0;
}

int
rw_regfs_fseek(struct rw_regfs *vfs, int32_t fd, int32_t off, int32_t whence)
{
	struct rw_regfs_fd *f = regfs_get_fd(vfs, fd);
	int64_t base, np;

	if (f == NULL) {
		return RW_LIN_EBADF;
	}
	if (f->kind == RW_REGFS_FD_OVERLAY) {
		f->size = vfs->overlays[f->overlay_idx].len;
	}
	if (whence == 0) {
		base = 0;
	} else if (whence == 1) {
		base = (int64_t)f->pos;
	} else if (whence == 2) {
		base = (int64_t)f->size;
	} else {
		return RW_LIN_EINVAL;
	}
	np = base + (int64_t)off;
	if (np < 0 || (uint64_t)np > f->size) {
		return RW_LIN_EINVAL;
	}
	f->pos = (uint64_t)np;
	f->eof_flag = false;
	return 0;
}

int
rw_regfs_ftell(struct rw_regfs *vfs, int32_t fd, int32_t *pos_out)
{
	struct rw_regfs_fd *f = regfs_get_fd(vfs, fd);

	if (f == NULL || pos_out == NULL) {
		return RW_LIN_EBADF;
	}
	*pos_out = (f->pos > 0x7FFFFFFFULL) ? 0x7FFFFFFF : (int32_t)f->pos;
	return 0;
}

int
rw_regfs_flen(struct rw_regfs *vfs, int32_t fd, uint64_t *len_out)
{
	struct rw_regfs_fd *f = regfs_get_fd(vfs, fd);

	if (f == NULL || len_out == NULL) {
		return RW_LIN_EBADF;
	}
	if (f->kind == RW_REGFS_FD_OVERLAY) {
		f->size = vfs->overlays[f->overlay_idx].len;
	}
	*len_out = f->size;
	return 0;
}

int
rw_regfs_feof(struct rw_regfs *vfs, int32_t fd, int32_t *eof_out)
{
	struct rw_regfs_fd *f = regfs_get_fd(vfs, fd);

	if (f == NULL || eof_out == NULL) {
		return RW_LIN_EBADF;
	}
	*eof_out = f->eof_flag ? 1 : 0;
	f->eof_flag = false;
	return 0;
}

int
rw_regfs_ftrunc(struct rw_regfs *vfs, int32_t fd, int32_t new_len)
{
	struct rw_regfs_fd *f = regfs_get_fd(vfs, fd);
	struct rw_regfs_overlay *ov;

	if (f == NULL || !f->writable || f->kind != RW_REGFS_FD_OVERLAY || new_len < 0) {
		return RW_LIN_EBADF;
	}
	if ((uint32_t)new_len > RW_REGFS_OVERLAY_CAP) {
		return RW_LIN_ENOSPC;
	}
	ov = &vfs->overlays[f->overlay_idx];
	if ((uint32_t)new_len > ov->len) {
		memset(ov->data + ov->len, 0, (uint32_t)new_len - ov->len);
	}
	ov->len = (uint32_t)new_len;
	f->size = (uint64_t)new_len;
	if (f->pos > f->size) {
		f->pos = f->size;
	}
	return 0;
}

static bool
regfs_is_virt_sensors_dir(const char *norm)
{
	return strcmp(norm, "/vendor/etc/sensors") == 0 ||
	       strcmp(norm, "/odm/etc/sensors") == 0 ||
	       strcmp(norm, "/etc/sensors") == 0;
}

static bool
regfs_is_virt_config_dir(const char *norm)
{
	return strcmp(norm, "/vendor/etc/sensors/config") == 0 ||
	       strcmp(norm, "/odm/etc/sensors/config") == 0 ||
	       strcmp(norm, "/etc/sensors/config") == 0;
}

static int
regfs_stat_inner(struct rw_regfs *vfs, const char *path, struct rw_apps_std_stat *st_out,
    bool track_err)
{
	char norm[192];
	int ov_idx;
	const char *rel, *jname;

	if (vfs == NULL || path == NULL || st_out == NULL) {
		return RW_LIN_EINVAL;
	}
	memset(st_out, 0, sizeof(*st_out));
	regfs_normalize_path(path, norm, sizeof(norm));

	ov_idx = regfs_find_overlay(vfs, norm);
	if (ov_idx >= 0) {
		if (vfs->overlays[ov_idx].deleted) {
			if (track_err) {
				vfs->stat_err++;
			}
			return RW_LIN_ENOENT;
		}
		vfs->overlays[ov_idx].access_seq = ++vfs->overlay_seq;
		st_out->dev = 1ULL;
		st_out->ino = (uint64_t)(0x9000 + ov_idx);
		st_out->mode = RW_REGFS_MODE_REG;
		st_out->nlink = 1u;
		st_out->size = vfs->overlays[ov_idx].len;
		st_out->atime = vfs->overlays[ov_idx].mtime;
		st_out->mtime = vfs->overlays[ov_idx].mtime;
		st_out->ctime = vfs->overlays[ov_idx].mtime;
		vfs->stat_ok++;
		return 0;
	}

	rel = regfs_strip_persist_prefix(norm);
	if (rel != NULL) {
		struct rw_ext4_stat est;
		if (vfs->ext4 != NULL && vfs->ext4->mounted && rw_ext4_lookup(vfs->ext4, rel, &est)) {
			st_out->dev = 1ULL;
			st_out->ino = est.ino;
			st_out->mode = est.mode;
			st_out->nlink = est.nlink;
			st_out->size = est.size;
			st_out->atime = est.atime;
			st_out->mtime = est.mtime;
			st_out->ctime = est.ctime;
			vfs->stat_ok++;
			return 0;
		}
		if (track_err) {
			vfs->stat_err++;
		}
		return RW_LIN_ENOENT;
	}

	if (regfs_is_virt_cfg_path(norm)) {
		st_out->dev = 2ULL;
		st_out->ino = 1001ULL;
		st_out->mode = RW_REGFS_MODE_REG;
		st_out->nlink = 1u;
		st_out->size = sizeof(kVirtRegConfig) - 1u;
		st_out->atime = RW_REGFS_DEFAULT_MTIME;
		st_out->mtime = RW_REGFS_DEFAULT_MTIME;
		st_out->ctime = RW_REGFS_DEFAULT_MTIME;
		vfs->stat_ok++;
		return 0;
	}
	if (regfs_is_virt_json_lst_path(norm)) {
		st_out->dev = 2ULL;
		st_out->ino = 1002ULL;
		st_out->mode = RW_REGFS_MODE_REG;
		st_out->nlink = 1u;
		st_out->size = vfs->json_lst_len;
		st_out->atime = RW_REGFS_DEFAULT_MTIME;
		st_out->mtime = RW_REGFS_DEFAULT_MTIME;
		st_out->ctime = RW_REGFS_DEFAULT_MTIME;
		vfs->stat_ok++;
		return 0;
	}
	if (regfs_is_virt_sensors_dir(norm) || regfs_is_virt_config_dir(norm)) {
		st_out->dev = 2ULL;
		st_out->ino = regfs_is_virt_sensors_dir(norm) ? 1000ULL : 1003ULL;
		st_out->mode = RW_REGFS_MODE_DIR;
		st_out->nlink = 2u;
		st_out->size = 4096ULL;
		st_out->atime = RW_REGFS_DEFAULT_MTIME;
		st_out->mtime = RW_REGFS_DEFAULT_MTIME;
		st_out->ctime = RW_REGFS_DEFAULT_MTIME;
		vfs->stat_ok++;
		return 0;
	}
	jname = regfs_match_virt_json_name(norm);
	if (jname != NULL) {
		int ji = regfs_find_json_entry(vfs, jname);
		if (ji >= 0) {
			st_out->dev = 2ULL;
			st_out->ino = (uint64_t)(2000 + ji);
			st_out->mode = RW_REGFS_MODE_REG;
			st_out->nlink = 1u;
			st_out->size = vfs->json_entries[ji].size;
			st_out->atime = vfs->json_entries[ji].mtime;
			st_out->mtime = vfs->json_entries[ji].mtime;
			st_out->ctime = vfs->json_entries[ji].mtime;
			vfs->stat_ok++;
			return 0;
		}
	}

	if (track_err) {
		vfs->stat_err++;
	}
	return RW_LIN_ENOENT;
}

int
rw_regfs_stat(struct rw_regfs *vfs, const char *path, struct rw_apps_std_stat *st_out)
{
	return regfs_stat_inner(vfs, path, st_out, true);
}

int
rw_regfs_file_exists(struct rw_regfs *vfs, const char *path, uint8_t *exists_out)
{
	struct rw_apps_std_stat st;

	if (vfs == NULL || path == NULL || exists_out == NULL) {
		return RW_AEE_EBADPARM;
	}
	*exists_out = (regfs_stat_inner(vfs, path, &st, false) == 0) ? 1u : 0u;
	return 0;
}

int
rw_regfs_opendir(struct rw_regfs *vfs, const char *path, uint64_t *handle_out)
{
	char norm[192];
	int slot = -1;
	const char *rel;

	if (vfs == NULL || path == NULL || handle_out == NULL) {
		return RW_LIN_EINVAL;
	}
	vfs->dir_ops++;
	regfs_normalize_path(path, norm, sizeof(norm));
	for (uint32_t i = 0u; i < RW_REGFS_MAX_DIRS; i++) {
		if (vfs->dirs[i].kind == RW_REGFS_DIR_NONE) {
			slot = (int)i;
			break;
		}
	}
	if (slot < 0) {
		return RW_LIN_EMFILE;
	}

	rel = regfs_strip_persist_prefix(norm);
	if (rel != NULL) {
		struct rw_ext4_dir_cursor cur;
		if (vfs->ext4 != NULL && vfs->ext4->mounted && rw_ext4_opendir(vfs->ext4, rel, &cur)) {
			memset(&vfs->dirs[slot], 0, sizeof(vfs->dirs[slot]));
			vfs->dirs[slot].kind = RW_REGFS_DIR_EXT4;
			vfs->dirs[slot].handle = ++vfs->next_dir_handle;
			vfs->dirs[slot].ext4_cur = cur;
			*handle_out = vfs->dirs[slot].handle;
			return 0;
		}
		return RW_LIN_ENOENT;
	}
	if (regfs_is_virt_sensors_dir(norm)) {
		memset(&vfs->dirs[slot], 0, sizeof(vfs->dirs[slot]));
		vfs->dirs[slot].kind = RW_REGFS_DIR_VIRT_SENSORS;
		vfs->dirs[slot].handle = ++vfs->next_dir_handle;
		*handle_out = vfs->dirs[slot].handle;
		return 0;
	}
	if (regfs_is_virt_config_dir(norm)) {
		memset(&vfs->dirs[slot], 0, sizeof(vfs->dirs[slot]));
		vfs->dirs[slot].kind = RW_REGFS_DIR_VIRT_CONFIG;
		vfs->dirs[slot].handle = ++vfs->next_dir_handle;
		*handle_out = vfs->dirs[slot].handle;
		return 0;
	}
	return RW_LIN_ENOENT;
}

static struct rw_regfs_dir *
regfs_get_dir(struct rw_regfs *vfs, uint64_t handle)
{
	if (vfs == NULL || handle == 0ULL) {
		return NULL;
	}
	for (uint32_t i = 0u; i < RW_REGFS_MAX_DIRS; i++) {
		if (vfs->dirs[i].kind != RW_REGFS_DIR_NONE && vfs->dirs[i].handle == handle) {
			return &vfs->dirs[i];
		}
	}
	return NULL;
}

int
rw_regfs_readdir(struct rw_regfs *vfs, uint64_t handle, int32_t *ino_out,
    char name_out[255], int32_t *eof_out)
{
	struct rw_regfs_dir *d = regfs_get_dir(vfs, handle);

	if (ino_out == NULL || name_out == NULL || eof_out == NULL) {
		return RW_LIN_EINVAL;
	}
	*ino_out = 0;
	name_out[0] = '\0';
	*eof_out = 1;
	if (d == NULL) {
		return RW_LIN_ESTALE;
	}
	vfs->dir_ops++;

	if (d->kind == RW_REGFS_DIR_EXT4) {
		struct rw_ext4_dirent ent;
		bool eof = true;
		if (vfs->ext4 == NULL || rw_ext4_readdir(vfs->ext4, &d->ext4_cur, &ent, &eof) != 0) {
			return RW_AEE_EFILE;
		}
		if (eof) {
			*eof_out = 1;
			return 0;
		}
		*ino_out = (int32_t)ent.ino;
		rw_copy_str(name_out, ent.name, 255u);
		*eof_out = 0;
		return 0;
	}
	if (d->kind == RW_REGFS_DIR_VIRT_SENSORS) {
		static const char *const entries[4] = { ".", "..", "sns_reg_config", "config" };
		if (d->virt_idx >= 4u) {
			*eof_out = 1;
			return 0;
		}
		*ino_out = (int32_t)(1000u + d->virt_idx);
		rw_copy_str(name_out, entries[d->virt_idx], 255u);
		d->virt_idx++;
		*eof_out = 0;
		return 0;
	}
	if (d->kind == RW_REGFS_DIR_VIRT_CONFIG) {
		uint32_t idx = d->virt_idx;
		if (idx == 0u) {
			*ino_out = 1003;
			rw_copy_str(name_out, ".", 255u);
		} else if (idx == 1u) {
			*ino_out = 1000;
			rw_copy_str(name_out, "..", 255u);
		} else if (idx == 2u) {
			*ino_out = 1002;
			rw_copy_str(name_out, "json.lst", 255u);
		} else if (idx - 3u < vfs->json_count) {
			*ino_out = (int32_t)(2000u + (idx - 3u));
			rw_copy_str(name_out, vfs->json_entries[idx - 3u].name, 255u);
		} else {
			*eof_out = 1;
			return 0;
		}
		d->virt_idx++;
		*eof_out = 0;
		return 0;
	}
	return RW_LIN_ESTALE;
}

int
rw_regfs_closedir(struct rw_regfs *vfs, uint64_t handle)
{
	struct rw_regfs_dir *d = regfs_get_dir(vfs, handle);

	if (d == NULL) {
		return RW_LIN_ESTALE;
	}
	memset(d, 0, sizeof(*d));
	return 0;
}

int
rw_regfs_mkdir(struct rw_regfs *vfs, const char *path, int32_t mode)
{
	struct rw_apps_std_stat st;
	(void)mode;

	if (vfs == NULL || path == NULL) {
		return RW_LIN_EINVAL;
	}
	if (regfs_stat_inner(vfs, path, &st, false) == 0) {
		return RW_LIN_EEXIST;
	}
	return 0;                           /* virtual success, never writes UFS */
}

int
rw_regfs_remove(struct rw_regfs *vfs, const char *path)
{
	char norm[192];
	int ov_idx;
	bool in_ext4;

	if (vfs == NULL || path == NULL) {
		return RW_LIN_EINVAL;
	}
	regfs_normalize_path(path, norm, sizeof(norm));
	ov_idx = regfs_find_overlay(vfs, norm);
	in_ext4 = regfs_exists_in_ext4(vfs, norm);
	if (!in_ext4) {
		/* Non-ext4 RAM-only file (e.g. fstempfile): reclaim slot immediately if closed, never leak tombstone */
		if (ov_idx >= 0) {
			if (!regfs_overlay_is_open(vfs, (uint32_t)ov_idx)) {
				memset(&vfs->overlays[ov_idx], 0, sizeof(vfs->overlays[ov_idx]));
				vfs->overlay_reclaims++;
			} else {
				vfs->overlays[ov_idx].deleted = true;
				vfs->overlays[ov_idx].len = 0u;
			}
		}
		return 0;
	}
	/* Underlying RO persist ext4 file: keep RAM tombstone so UFS is never mutated */
	ov_idx = regfs_alloc_overlay(vfs, norm);
	if (ov_idx >= 0) {
		vfs->overlays[ov_idx].deleted = true;
		vfs->overlays[ov_idx].len = 0u;
	}
	return 0;
}

int
rw_regfs_rename(struct rw_regfs *vfs, const char *oldp, const char *newp)
{
	char onorm[192], nnorm[192];
	int oidx, nidx;

	if (vfs == NULL || oldp == NULL || newp == NULL) {
		return RW_LIN_EINVAL;
	}
	regfs_normalize_path(oldp, onorm, sizeof(onorm));
	regfs_normalize_path(newp, nnorm, sizeof(nnorm));
	if (strcmp(onorm, nnorm) == 0) {
		return 0;
	}
	oidx = regfs_find_overlay(vfs, onorm);
	if (oidx >= 0 && !vfs->overlays[oidx].deleted) {
		bool old_open = regfs_overlay_is_open(vfs, (uint32_t)oidx);
		bool old_ext4 = regfs_exists_in_ext4(vfs, onorm);
		nidx = regfs_find_overlay(vfs, nnorm);
		/* Fast path: atomic fstempfile -> registry/<node> in-place rename (0 extra slots, 0 memcpy) */
		if (nidx < 0 && !old_open && !old_ext4) {
			rw_copy_str(vfs->overlays[oidx].path, nnorm, sizeof(vfs->overlays[oidx].path));
			vfs->overlays[oidx].deleted = false;
			vfs->overlays[oidx].access_seq = ++vfs->overlay_seq;
			regfs_record_path(vfs, nnorm, true);
			return 0;
		}
		nidx = regfs_alloc_overlay_ex(vfs, nnorm, oidx);
		if (nidx < 0) {
			return RW_LIN_ENOSPC;
		}
		if (nidx != oidx) {
			uint32_t cpy = (vfs->overlays[oidx].len <= RW_REGFS_OVERLAY_CAP) ?
			    vfs->overlays[oidx].len : RW_REGFS_OVERLAY_CAP;
			if (cpy > 0u) {
				memcpy(vfs->overlays[nidx].data, vfs->overlays[oidx].data, cpy);
			}
			vfs->overlays[nidx].len = cpy;
			vfs->overlays[nidx].deleted = false;
			vfs->overlays[nidx].access_seq = ++vfs->overlay_seq;
			if (!old_open && !old_ext4) {
				memset(&vfs->overlays[oidx], 0, sizeof(vfs->overlays[oidx]));
				vfs->overlay_reclaims++;
			} else {
				vfs->overlays[oidx].deleted = true;
				vfs->overlays[oidx].len = 0u;
			}
		}
		regfs_record_path(vfs, nnorm, true);
		return 0;
	}
	if (oidx < 0) {
		/* Source lives only in RO persist ext4: copy into RAM overlay at new path + mask old path */
		const char *rel = regfs_strip_persist_prefix(onorm);
		struct rw_ext4_stat st;
		if (rel != NULL && vfs->ext4 != NULL && vfs->ext4->mounted &&
		    rw_ext4_lookup(vfs->ext4, rel, &st) && st.is_reg &&
		    st.size <= RW_REGFS_OVERLAY_CAP) {
			nidx = regfs_alloc_overlay_ex(vfs, nnorm, -1);
			if (nidx < 0) {
				return RW_LIN_ENOSPC;
			}
			size_t got = 0u;
			if (st.size == 0ULL ||
			    rw_ext4_read_file(vfs->ext4, st.ino, 0ULL, vfs->overlays[nidx].data,
			        (size_t)st.size, &got) == 0) {
				int tidx;
				vfs->overlays[nidx].len = (uint32_t)got;
				vfs->overlays[nidx].deleted = false;
				vfs->overlays[nidx].access_seq = ++vfs->overlay_seq;
				tidx = regfs_alloc_overlay_ex(vfs, onorm, nidx);
				if (tidx >= 0 && tidx != nidx) {
					vfs->overlays[tidx].deleted = true;
					vfs->overlays[tidx].len = 0u;
				}
				regfs_record_path(vfs, nnorm, true);
			}
		}
	}
	return 0;
}

/* ========================================================================== *
 * Section 7: FastRPC Wire Codec + sbuf + Reverse-RPC Dispatcher              *
 * ========================================================================== */

static inline size_t
rw_align_up(size_t v, size_t a)
{
	return (v + (a - 1u)) & ~(a - 1u);
}

/*
 * Pack a FastRPC invoke metadata + inline argument buffer matching Linux fastrpc_get_args().
 *   slot_dma_base = (sid << 32) | slot_phys (4 KiB aligned!)
 *   pkt_size_out  = total payload size rounded up to 4096 B (Linux PAGE_SIZE) for msg.size.
 */
int
rw_frpc_pack_invoke_buf(uint32_t sc, const struct rw_frpc_arg *args, uint32_t nbufs,
    uint8_t *slot_buf, size_t slot_cap, uint64_t slot_dma_base,
    uint32_t *out_arg_offs, size_t *pkt_size_out)
{
	uint32_t inbufs = RW_FRPC_SC_INBUFS(sc);
	uint32_t expected = RW_FRPC_SC_NBUFS(sc);
	size_t meta_len, cur_off, total_sz;
	uint64_t low_phys = slot_dma_base & 0xFFFFFFFFULL;
	uint64_t sid_hi = slot_dma_base & ~0xFFFFFFFFULL;

	if (slot_buf == NULL || pkt_size_out == NULL || expected != nbufs || nbufs > RW_FRPC_MAX_ARGS ||
	    RW_FRPC_SC_INHANDLES(sc) != 0u || RW_FRPC_SC_OUTHANDLES(sc) != 0u) {
		return -1;
	}
	if ((low_phys & (RW_FRPC_PAGE_SIZE - 1u)) != 0ULL) {
		return -1;
	}
	if (nbufs > 0u && args == NULL) {
		return -1;
	}

	meta_len = (size_t)nbufs * (sizeof(struct rw_frpc_remote_buf) +
	                            sizeof(struct rw_frpc_invoke_buf) +
	                            sizeof(struct rw_frpc_phy_page)) +
	           (size_t)RW_FRPC_MAX_FDLIST * sizeof(uint64_t) +
	           (size_t)RW_FRPC_MAX_CRCLIST * sizeof(uint32_t) +
	           sizeof(uint32_t);

	cur_off = rw_align_up(meta_len, RW_FRPC_ALIGN);
	for (uint32_t i = 0u; i < nbufs; i++) {
		if (args[i].len == 0ULL) {
			continue;
		}
		cur_off = rw_align_up(cur_off, RW_FRPC_ALIGN);
		if (args[i].len > slot_cap || cur_off > slot_cap - (size_t)args[i].len) {
			return -1;
		}
		cur_off += (size_t)args[i].len;
	}
	total_sz = rw_align_up(cur_off, RW_FRPC_PAGE_SIZE);
	if (total_sz > slot_cap) {
		return -1;
	}

	memset(slot_buf, 0, cur_off);

	size_t rpra_base = 0u;
	size_t list_base = (size_t)nbufs * sizeof(struct rw_frpc_remote_buf);
	size_t page_base = list_base + (size_t)nbufs * sizeof(struct rw_frpc_invoke_buf);
	uint64_t pv_base = (low_phys != 0ULL) ? low_phys : 0x10000000ULL;

	cur_off = rw_align_up(meta_len, RW_FRPC_ALIGN);
	for (uint32_t i = 0u; i < nbufs; i++) {
		uint64_t len = args[i].len;
		size_t rpra_off = rpra_base + (size_t)i * sizeof(struct rw_frpc_remote_buf);
		size_t list_off = list_base + (size_t)i * sizeof(struct rw_frpc_invoke_buf);
		size_t page_off = page_base + (size_t)i * sizeof(struct rw_frpc_phy_page);

		wr_le64(slot_buf + rpra_off + 8u, len);
		wr_le32(slot_buf + list_off + 0u, (len != 0ULL) ? 1u : 0u);
		wr_le32(slot_buf + list_off + 4u, i);

		if (out_arg_offs != NULL) {
			out_arg_offs[i] = 0u;
		}
		if (len == 0ULL) {
			continue;
		}

		cur_off = rw_align_up(cur_off, RW_FRPC_ALIGN);
		if (out_arg_offs != NULL) {
			out_arg_offs[i] = (uint32_t)cur_off;
		}

		/*
		 * DSP computes byte offset within pages[i].addr from (rpra[i].buf.pv & 0xFFF).
		 * Because pv_base and low_phys are both 4 KiB aligned, (pv_base + cur_off) & 0xFFF
		 * equals (low_phys + cur_off) & 0xFFF identically.
		 */
		uint64_t arg_pv = pv_base + (uint64_t)cur_off;
		uint64_t arg_phys = low_phys + (uint64_t)cur_off;
		uint64_t pg_start = arg_phys >> 12;
		uint64_t pg_end = (arg_phys + len - 1ULL) >> 12;
		uint64_t pg_addr = sid_hi | (arg_phys & ~(uint64_t)(RW_FRPC_PAGE_SIZE - 1u));
		uint64_t pg_size = (pg_end - pg_start + 1ULL) * (uint64_t)RW_FRPC_PAGE_SIZE;

		wr_le64(slot_buf + rpra_off + 0u, arg_pv);
		wr_le64(slot_buf + page_off + 0u, pg_addr);
		wr_le64(slot_buf + page_off + 8u, pg_size);

		if (i < inbufs && args[i].ptr != NULL) {
			memcpy(slot_buf + cur_off, args[i].ptr, (size_t)len);
		}
		cur_off += (size_t)len;
	}

	*pkt_size_out = total_sz;
	return 0;
}

bool
rw_frpc_unpack_invoke_buf(uint32_t sc, struct rw_frpc_arg *args, uint32_t nbufs,
    const uint8_t *slot_buf, size_t slot_cap, const uint32_t *arg_offs)
{
	uint32_t inbufs = RW_FRPC_SC_INBUFS(sc);

	if (slot_buf == NULL || arg_offs == NULL || nbufs != RW_FRPC_SC_NBUFS(sc) ||
	    nbufs > RW_FRPC_MAX_ARGS) {
		return false;
	}
	for (uint32_t i = inbufs; i < nbufs; i++) {
		if (args[i].len == 0ULL || args[i].ptr == NULL) {
			continue;
		}
		if (arg_offs[i] > slot_cap || args[i].len > slot_cap - arg_offs[i]) {
			return false;
		}
		memcpy(args[i].ptr, slot_buf + arg_offs[i], (size_t)args[i].len);
	}
	return true;
}

/*
 * Unpack listener_buf.h sbuf input payload:
 *   - inbufs entries: [u32 len] [align8 + len bytes if len != 0]
 *   - outbufs lengths: [u32 out_len] * outbufs
 */
int
rw_frpc_sbuf_unpack_in(const uint8_t *in_buf, size_t in_len, uint32_t sc,
    struct rw_frpc_arg *args, uint32_t max_args)
{
	uint32_t inb = RW_FRPC_SC_INBUFS(sc);
	uint32_t outb = RW_FRPC_SC_OUTBUFS(sc);
	uint32_t total = inb + outb;
	size_t pos = 0u;

	if (args == NULL || total > max_args ||
	    RW_FRPC_SC_INHANDLES(sc) != 0u || RW_FRPC_SC_OUTHANDLES(sc) != 0u) {
		return RW_AEE_EBADPARM;
	}
	memset(args, 0, sizeof(*args) * total);
	if (total == 0u) {
		return 0;
	}
	if (in_buf == NULL) {
		return RW_AEE_EBADPARM;
	}

	for (uint32_t i = 0u; i < inb; i++) {
		uint32_t blen;
		if (in_len - pos < 4u) {
			return RW_AEE_EBADPARM;
		}
		blen = rd_le32(in_buf + pos);
		pos += 4u;
		args[i].len = blen;
		if (blen != 0u) {
			pos = rw_align_up(pos, 8u);
			if (pos > in_len || (size_t)blen > in_len - pos) {
				return RW_AEE_EBADPARM;
			}
			/* Reverse-RPC dispatcher never mutates input slices */
			args[i].ptr = (void *)(uintptr_t)(in_buf + pos);
			pos += (size_t)blen;
		}
	}
	for (uint32_t i = 0u; i < outb; i++) {
		if (in_len - pos < 4u) {
			return RW_AEE_EBADPARM;
		}
		args[inb + i].len = rd_le32(in_buf + pos);
		args[inb + i].ptr = NULL;
		pos += 4u;
	}
	return 0;
}

/*
 * Prepare listener_buf.h sbuf output payload:
 *   For each outbuf i: writes [u32 len], aligns to 8 bytes if len > 0, zeroes [len] bytes,
 *   and sets args[inb + i].ptr to that slice inside out_buf.
 */
int
rw_frpc_sbuf_pack_out_prepare(uint8_t *out_buf, size_t out_cap, uint32_t sc,
    struct rw_frpc_arg *args, uint32_t max_args, size_t *out_len_out)
{
	uint32_t inb = RW_FRPC_SC_INBUFS(sc);
	uint32_t outb = RW_FRPC_SC_OUTBUFS(sc);
	size_t pos = 0u;

	if (out_len_out != NULL) {
		*out_len_out = 0u;
	}
	if (args == NULL || inb + outb > max_args || (outb > 0u && out_buf == NULL)) {
		return RW_AEE_EBADPARM;
	}
	for (uint32_t i = 0u; i < outb; i++) {
		uint64_t blen64 = args[inb + i].len;
		if (blen64 > 0xFFFFFFFFULL || out_cap - pos < 4u) {
			return RW_AEE_EBUFFERTOOSMALL;
		}
		uint32_t blen = (uint32_t)blen64;
		wr_le32(out_buf + pos, blen);
		pos += 4u;
		if (blen != 0u) {
			size_t aligned = rw_align_up(pos, 8u);
			if (aligned > out_cap || (size_t)blen > out_cap - aligned) {
				return RW_AEE_EBUFFERTOOSMALL;
			}
			if (aligned > pos) {
				memset(out_buf + pos, 0, aligned - pos);
			}
			pos = aligned;
			memset(out_buf + pos, 0, blen);
			args[inb + i].ptr = out_buf + pos;
			pos += blen;
		}
	}
	if (out_len_out != NULL) {
		*out_len_out = pos;
	}
	return 0;
}

static bool
frpc_arg_cstr(const struct rw_frpc_arg *a, uint32_t req_len, const char **str_out)
{
	const char *s;

	if (a == NULL || a->ptr == NULL || req_len == 0u || (uint64_t)req_len > a->len) {
		return false;
	}
	s = (const char *)a->ptr;
	if (s[req_len - 1u] != '\0') {
		return false;
	}
	*str_out = s;
	return true;
}

static int
frpc_dispatch_remotectl(struct rw_frpc_rev_stats *stats, uint32_t sc, struct rw_frpc_arg *args)
{
	uint32_t mid = RW_FRPC_SC_METHOD(sc);
	uint32_t inb = RW_FRPC_SC_INBUFS(sc);
	uint32_t outb = RW_FRPC_SC_OUTBUFS(sc);

	if (stats != NULL) {
		stats->remotectl_calls++;
	}
	if (mid == 0u) {
		/* apps_remotectl_open(name, &handle, dlerr, dlerrLen, &dl_nErr) */
		const uint8_t *pin;
		uint8_t *pout;
		const char *name = NULL;
		uint32_t name_len, dlerr_len;
		uint32_t h = 0u;
		int32_t dl_err = RW_AEE_SUCCESS;

		if (inb != 2u || outb != 2u || args[0].len < 8u || args[2].len < 8u) {
			return RW_AEE_EBADPARM;
		}
		pin = (const uint8_t *)args[0].ptr;
		pout = (uint8_t *)args[2].ptr;
		name_len = rd_le32(pin + 0u);
		dlerr_len = rd_le32(pin + 4u);
		if (!frpc_arg_cstr(&args[1], name_len, &name) || (uint64_t)dlerr_len > args[3].len) {
			return RW_AEE_EBADPARM;
		}
		if (stats != NULL) {
			rw_copy_str(stats->last_mod_open, name, sizeof(stats->last_mod_open));
		}
		if (rw_find_substr(name, "apps_std") != NULL) {
			h = RW_FRPC_H_APPS_STD;
		} else if (rw_find_substr(name, "apps_mem") != NULL) {
			h = RW_FRPC_H_APPS_MEM;
		} else if (rw_find_substr(name, "adspmsgd_apps") != NULL) {
			h = RW_FRPC_H_ADSPMSGD;
		} else {
			dl_err = RW_AEE_ENOSUCHMOD;
			if (stats != NULL) {
				rw_copy_str(stats->last_unknown_mod, name, sizeof(stats->last_unknown_mod));
			}
			if (dlerr_len > 0u && args[3].ptr != NULL) {
				rw_copy_str((char *)args[3].ptr, "not found", dlerr_len);
			}
		}
		wr_le32(pout + 0u, h);
		wr_le32(pout + 4u, (uint32_t)dl_err);
		return RW_AEE_SUCCESS;
	}
	if (mid == 1u) {
		/* apps_remotectl_close(handle, dlerr, dlerrLen, &dl_nErr) */
		if (inb != 1u || outb != 2u || args[0].len < 8u || args[1].len < 4u) {
			return RW_AEE_EBADPARM;
		}
		wr_le32((uint8_t *)args[1].ptr, 0u);
		return RW_AEE_SUCCESS;
	}
	return RW_AEE_EUNSUPPORTED;
}

static const char *const kRegSearchDirs[4] = {
	"/vendor/etc/sensors",
	"/vendor/etc/sensors/config",
	"/mnt/vendor/persist/sensors/registry",
	"/mnt/vendor/persist/sensors/registry/registry",
};

static int
frpc_apps_std_open_search(struct rw_regfs *vfs, const char *name, const char *mode, int32_t *fd_out)
{
	char req_norm[192];
	char full[224];
	bool want_write = false;
	bool is_so;
	int rc;

	if (vfs == NULL || name == NULL || mode == NULL || fd_out == NULL) {
		return RW_LIN_EINVAL;
	}
	regfs_normalize_path(name, req_norm, sizeof(req_norm));
	if (req_norm[0] == '\0') {
		return RW_LIN_EINVAL;
	}
	for (size_t i = 0u; mode[i] != '\0'; i++) {
		if (mode[i] == 'w' || mode[i] == 'a' || mode[i] == '+') {
			want_write = true;
			break;
		}
	}
	if (req_norm[0] == '/' || want_write) {
		return regfs_fopen_inner(vfs, req_norm, mode, fd_out, true);
	}
	rc = regfs_fopen_inner(vfs, req_norm, mode, fd_out, false);
	if (rc == 0) {
		return 0;
	}
	if (rc == RW_LIN_EMFILE) {
		vfs->open_err++;
		return rc;
	}
	is_so = regfs_ends_with(req_norm, ".so");
	for (unsigned i = 0u; i < 4u; i++) {
		size_t dl, nl;
		/* DSP shared objects (.so) never reside inside persist/sensors/registry/registry/ */
		if (is_so && i == 3u) {
			continue;
		}
		dl = strlen(kRegSearchDirs[i]);
		nl = strlen(req_norm);
		if (dl + 1u + nl + 1u <= sizeof(full)) {
			memcpy(full, kRegSearchDirs[i], dl);
			full[dl] = '/';
			memcpy(full + dl + 1u, req_norm, nl + 1u);
			rc = regfs_fopen_inner(vfs, full, mode, fd_out, false);
			if (rc == 0) {
				return 0;
			}
			if (rc == RW_LIN_EMFILE) {
				vfs->open_err++;
				return rc;
			}
		}
	}
	/* Record ONE miss with the requested normalized name rather than 5x synthetic dir misses.
	 * Separate expected optional DSP .so probes (e.g. sns_tppe.so / oemconfig.so) into so_miss
	 * so open_err strictly reflects genuine sensor registry file open failures. */
	if (is_so && !want_write) {
		vfs->so_miss++;
	} else {
		vfs->open_err++;
	}
	regfs_record_path(vfs, req_norm, false);
	return RW_LIN_ENOENT;
}

static int
frpc_apps_std_stat_search(struct rw_regfs *vfs, const char *name, struct rw_apps_std_stat *st_out)
{
	char req_norm[192];
	char full[224];
	bool is_so;
	int rc;

	if (vfs == NULL || name == NULL || st_out == NULL) {
		return RW_LIN_EINVAL;
	}
	regfs_normalize_path(name, req_norm, sizeof(req_norm));
	if (req_norm[0] == '\0') {
		return RW_LIN_EINVAL;
	}
	if (req_norm[0] == '/') {
		return regfs_stat_inner(vfs, req_norm, st_out, true);
	}
	rc = regfs_stat_inner(vfs, req_norm, st_out, false);
	if (rc == 0) {
		return 0;
	}
	is_so = regfs_ends_with(req_norm, ".so");
	for (unsigned i = 0u; i < 4u; i++) {
		size_t dl, nl;
		if (is_so && i == 3u) {
			continue;
		}
		dl = strlen(kRegSearchDirs[i]);
		nl = strlen(req_norm);
		if (dl + 1u + nl + 1u <= sizeof(full)) {
			memcpy(full, kRegSearchDirs[i], dl);
			full[dl] = '/';
			memcpy(full + dl + 1u, req_norm, nl + 1u);
			rc = regfs_stat_inner(vfs, full, st_out, false);
			if (rc == 0) {
				return 0;
			}
		}
	}
	vfs->stat_err++;
	return RW_LIN_ENOENT;
}

static void
frpc_pack_stat(uint8_t *dst, const struct rw_apps_std_stat *st)
{
	wr_le64(dst +  0u, st->tsz);
	wr_le64(dst +  8u, st->dev);
	wr_le64(dst + 16u, st->ino);
	wr_le32(dst + 24u, st->mode);
	wr_le32(dst + 28u, st->nlink);
	wr_le64(dst + 32u, st->rdev);
	wr_le64(dst + 40u, st->size);
	wr_le64(dst + 48u, (uint64_t)st->atime);
	wr_le64(dst + 56u, (uint64_t)st->atimensec);
	wr_le64(dst + 64u, (uint64_t)st->mtime);
	wr_le64(dst + 72u, (uint64_t)st->mtimensec);
	wr_le64(dst + 80u, (uint64_t)st->ctime);
	wr_le64(dst + 88u, (uint64_t)st->ctimensec);
}

static bool
frpc_mode_is_write(const char *mode)
{
	if (mode == NULL) {
		return false;
	}
	for (size_t i = 0u; mode[i] != '\0'; i++) {
		if (mode[i] == 'w' || mode[i] == 'a' || mode[i] == '+') {
			return true;
		}
	}
	return false;
}

/* Read-only existence probe matching apps_std search order without bumping stat_err/open_err */
static bool
frpc_apps_std_exists_probe(struct rw_regfs *vfs, const char *name, bool with_env)
{
	char req_norm[192];
	char full[224];
	struct rw_apps_std_stat st;
	bool is_so;

	if (vfs == NULL || name == NULL) {
		return false;
	}
	regfs_normalize_path(name, req_norm, sizeof(req_norm));
	if (req_norm[0] == '\0') {
		return false;
	}
	if (regfs_stat_inner(vfs, req_norm, &st, false) == 0) {
		return true;
	}
	if (!with_env || req_norm[0] == '/') {
		return false;
	}
	is_so = regfs_ends_with(req_norm, ".so");
	for (unsigned i = 0u; i < 4u; i++) {
		size_t dl, nl;
		if (is_so && i == 3u) {
			continue;
		}
		dl = strlen(kRegSearchDirs[i]);
		nl = strlen(req_norm);
		if (dl + 1u + nl + 1u <= sizeof(full)) {
			memcpy(full, kRegSearchDirs[i], dl);
			full[dl] = '/';
			memcpy(full + dl + 1u, req_norm, nl + 1u);
			if (regfs_stat_inner(vfs, full, &st, false) == 0) {
				return true;
			}
		}
	}
	return false;
}

static int
frpc_dispatch_apps_std(struct rw_regfs *vfs, struct rw_frpc_rev_stats *stats,
    uint32_t sc, struct rw_frpc_arg *args)
{
	uint32_t mid = RW_FRPC_SC_METHOD(sc);
	uint32_t inb = RW_FRPC_SC_INBUFS(sc);
	uint32_t outb = RW_FRPC_SC_OUTBUFS(sc);
	const uint8_t *pin;
	uint8_t *pout;

	if (stats != NULL) {
		stats->apps_std_calls++;
	}
	if (vfs == NULL || inb < 1u || args[0].ptr == NULL) {
		return RW_AEE_EBADPARM;
	}
	pin = (const uint8_t *)args[0].ptr;
	pout = (outb >= 1u) ? (uint8_t *)args[inb].ptr : NULL;

	/* Extended method trampoline for methods >= 31 (fastrpc_apps_std_skel.c L1440) */
	if (mid == 31u) {
		uint32_t ext_mid;
		if (args[0].len < 4u) {
			return RW_AEE_EBADPARM;
		}
		ext_mid = rd_le32(pin + 0u);
		if (ext_mid == 31u) {
			/* apps_std_stat(name, &stat): in=2, out=1, primIn[0]=31, primIn[1]=nameLen, primROut=96B */
			const char *name = NULL;
			struct rw_apps_std_stat st;
			int rc;
			if (inb != 2u || outb != 1u || args[0].len < 8u || args[2].len < 96u || pout == NULL) {
				return RW_AEE_EBADPARM;
			}
			if (!frpc_arg_cstr(&args[1], rd_le32(pin + 4u), &name)) {
				return RW_AEE_EBADPARM;
			}
			rc = frpc_apps_std_stat_search(vfs, name, &st);
			if (rc == 0) {
				frpc_pack_stat(pout, &st);
			}
			return rc;
		}
		if (ext_mid == 32u) {
			/* apps_std_ftrunc(sin, offset): in=1, out=0, primIn[0]=32, primIn[1]=sin, primIn[2]=off */
			if (inb != 1u || outb != 0u || args[0].len < 12u) {
				return RW_AEE_EBADPARM;
			}
			return rw_regfs_ftrunc(vfs, (int32_t)rd_le32(pin + 4u), (int32_t)rd_le32(pin + 8u));
		}
		if (ext_mid == 33u) {
			/* apps_std_frename(old, new): in=3, out=0, primIn[0]=33, primIn[1]=oldLen, primIn[2]=newLen */
			const char *oldp = NULL, *newp = NULL;
			if (inb != 3u || outb != 0u || args[0].len < 12u) {
				return RW_AEE_EBADPARM;
			}
			if (!frpc_arg_cstr(&args[1], rd_le32(pin + 4u), &oldp) ||
			    !frpc_arg_cstr(&args[2], rd_le32(pin + 8u), &newp)) {
				return RW_AEE_EBADPARM;
			}
			return rw_regfs_rename(vfs, oldp, newp);
		}
		if (ext_mid == 34u) {
			/*
			 * apps_std_fopen_fd(name, mode, &fd, &len) (qualcomm/fastrpc apps_std_skel.c:530):
			 *   in=3, out=1, primIn[0]=34, primIn[1]=nameLen, primIn[2]=modeLen, primROut={fd,len}
			 * Missing RO files return ENOENT directly (matching apps_std_imp.c); existing files
			 * return AEE_EUNSUPPORTED so DSP cleanly uses fopen/fread instead of FASTRPC_MAP_FD.
			 */
			const char *name = NULL, *mode = NULL;
			if (inb != 3u || outb != 1u || args[0].len < 12u || args[3].len < 8u || pout == NULL) {
				return RW_AEE_EBADPARM;
			}
			if (!frpc_arg_cstr(&args[1], rd_le32(pin + 4u), &name) ||
			    !frpc_arg_cstr(&args[2], rd_le32(pin + 8u), &mode)) {
				return RW_AEE_EBADPARM;
			}
			if (!frpc_mode_is_write(mode) && !frpc_apps_std_exists_probe(vfs, name, false)) {
				return RW_LIN_ENOENT;
			}
			return RW_AEE_EUNSUPPORTED;
		}
		if (ext_mid == 35u) {
			/* apps_std_fclose_fd(fd) (apps_std_skel.c:510): in=1, out=0, primIn={35, fd} */
			if (inb != 1u || outb != 0u || args[0].len < 8u) {
				return RW_AEE_EBADPARM;
			}
			return RW_AEE_EUNSUPPORTED;
		}
		if (ext_mid == 36u) {
			/*
			 * apps_std_fopen_with_env_fd(env, delim, name, mode, &fd, &len) (apps_std_skel.c:471):
			 *   in=5, out=1, primIn[0]=36, primIn[1..4]=str lens, primROut={fd,len}
			 * Missing RO files (e.g. optional DSP .so) return ENOENT immediately; existing files
			 * return AEE_EUNSUPPORTED so DSP falls back cleanly to fopen_with_env + fread.
			 */
			const char *env = NULL, *delim = NULL, *name = NULL, *mode = NULL;
			if (inb != 5u || outb != 1u || args[0].len < 20u || args[5].len < 8u || pout == NULL) {
				return RW_AEE_EBADPARM;
			}
			if (!frpc_arg_cstr(&args[1], rd_le32(pin + 4u), &env) ||
			    !frpc_arg_cstr(&args[2], rd_le32(pin + 8u), &delim) ||
			    !frpc_arg_cstr(&args[3], rd_le32(pin + 12u), &name) ||
			    !frpc_arg_cstr(&args[4], rd_le32(pin + 16u), &mode)) {
				return RW_AEE_EBADPARM;
			}
			(void)env;
			(void)delim;
			if (!frpc_mode_is_write(mode) && !frpc_apps_std_exists_probe(vfs, name, true)) {
				return RW_LIN_ENOENT;
			}
			return RW_AEE_EUNSUPPORTED;
		}
		return RW_AEE_EUNSUPPORTED;
	}

	switch (mid) {
	case 0u: { /* fopen(name, mode, &psout) */
		const char *name = NULL, *mode = NULL;
		int32_t fd = -1;
		int rc;
		if (inb != 3u || outb != 1u || args[0].len < 8u || args[3].len < 4u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		if (!frpc_arg_cstr(&args[1], rd_le32(pin + 0u), &name) ||
		    !frpc_arg_cstr(&args[2], rd_le32(pin + 4u), &mode)) {
			return RW_AEE_EBADPARM;
		}
		rc = rw_regfs_fopen(vfs, name, mode, &fd);
		if (rc == 0) {
			wr_le32(pout, (uint32_t)fd);
		}
		return rc;
	}
	case 1u: { /* freopen(sin, name, mode, &psout) */
		const char *name = NULL, *mode = NULL;
		int32_t fd = -1;
		int rc;
		if (inb != 3u || outb != 1u || args[0].len < 12u || args[3].len < 4u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		if (!frpc_arg_cstr(&args[1], rd_le32(pin + 4u), &name) ||
		    !frpc_arg_cstr(&args[2], rd_le32(pin + 8u), &mode)) {
			return RW_AEE_EBADPARM;
		}
		(void)rw_regfs_fclose(vfs, (int32_t)rd_le32(pin + 0u));
		rc = rw_regfs_fopen(vfs, name, mode, &fd);
		if (rc == 0) {
			wr_le32(pout, (uint32_t)fd);
		}
		return rc;
	}
	case 2u: /* fflush(sin) */
	case 23u: { /* fsync(sin) */
		int32_t pos = 0;
		if (inb != 1u || outb != 0u || args[0].len < 4u) {
			return RW_AEE_EBADPARM;
		}
		return rw_regfs_ftell(vfs, (int32_t)rd_le32(pin + 0u), &pos);
	}
	case 3u: { /* fclose(sin) */
		if (inb != 1u || outb != 0u || args[0].len < 4u) {
			return RW_AEE_EBADPARM;
		}
		return rw_regfs_fclose(vfs, (int32_t)rd_le32(pin + 0u));
	}
	case 4u: { /* fread(sin, buf, bufLen, &bytesRead, &bEOF) */
		uint32_t blen, nread = 0u;
		int32_t eof = 0;
		int rc;
		if (inb != 1u || outb != 2u || args[0].len < 8u || args[1].len < 8u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		blen = rd_le32(pin + 4u);
		if ((uint64_t)blen > args[2].len) {
			return RW_AEE_EBADPARM;
		}
		rc = rw_regfs_fread(vfs, (int32_t)rd_le32(pin + 0u), (uint8_t *)args[2].ptr,
		    blen, &nread, &eof);
		if (rc == 0) {
			wr_le32(pout + 0u, nread);
			wr_le32(pout + 4u, (uint32_t)eof);
		}
		return rc;
	}
	case 5u: { /* fwrite(sin, buf, bufLen, &bytesWritten, &bEOF) */
		uint32_t blen, nwr = 0u;
		int32_t eof = 0;
		int rc;
		if (inb != 2u || outb != 1u || args[0].len < 8u || args[2].len < 8u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		blen = rd_le32(pin + 4u);
		if ((uint64_t)blen > args[1].len) {
			return RW_AEE_EBADPARM;
		}
		rc = rw_regfs_fwrite(vfs, (int32_t)rd_le32(pin + 0u), (const uint8_t *)args[1].ptr,
		    blen, &nwr, &eof);
		if (rc == 0) {
			wr_le32(pout + 0u, nwr);
			wr_le32(pout + 4u, (uint32_t)eof);
		}
		return rc;
	}
	case 6u: { /* fgetpos(sin, pos, posLen, &posLenReq) */
		int32_t pos = 0;
		uint32_t plen;
		int rc;
		if (inb != 1u || outb != 2u || args[0].len < 8u || args[1].len < 4u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		plen = rd_le32(pin + 4u);
		if ((uint64_t)plen > args[2].len) {
			return RW_AEE_EBADPARM;
		}
		rc = rw_regfs_ftell(vfs, (int32_t)rd_le32(pin + 0u), &pos);
		if (rc == 0) {
			uint8_t tmp[8];
			wr_le64(tmp, (uint64_t)(uint32_t)pos);
			if (plen > 0u && args[2].ptr != NULL) {
				memcpy(args[2].ptr, tmp, (plen < 8u) ? plen : 8u);
			}
			wr_le32(pout, 8u);
		}
		return rc;
	}
	case 7u: { /* fsetpos(sin, pos, posLen) */
		uint32_t plen;
		uint64_t pval;
		if (inb != 2u || outb != 0u || args[0].len < 8u) {
			return RW_AEE_EBADPARM;
		}
		plen = rd_le32(pin + 4u);
		if (plen != 8u || args[1].len < 8u || args[1].ptr == NULL) {
			return RW_LIN_EBADF;
		}
		pval = rd_le64((const uint8_t *)args[1].ptr);
		if (pval > 0x7FFFFFFFULL) {
			return RW_LIN_EINVAL;
		}
		return rw_regfs_fseek(vfs, (int32_t)rd_le32(pin + 0u), (int32_t)pval, 0);
	}
	case 8u: { /* ftell(sin, &pos) */
		int32_t pos = 0;
		int rc;
		if (inb != 1u || outb != 1u || args[0].len < 4u || args[1].len < 4u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		rc = rw_regfs_ftell(vfs, (int32_t)rd_le32(pin + 0u), &pos);
		if (rc == 0) {
			wr_le32(pout, (uint32_t)pos);
		}
		return rc;
	}
	case 9u: { /* fseek(sin, offset, whence) */
		if (inb != 1u || outb != 0u || args[0].len < 12u) {
			return RW_AEE_EBADPARM;
		}
		return rw_regfs_fseek(vfs, (int32_t)rd_le32(pin + 0u),
		    (int32_t)rd_le32(pin + 4u), (int32_t)rd_le32(pin + 8u));
	}
	case 10u: { /* flen(sin, &len64) */
		uint64_t fl = 0ULL;
		int rc;
		if (inb != 1u || outb != 1u || args[0].len < 4u || args[1].len < 8u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		rc = rw_regfs_flen(vfs, (int32_t)rd_le32(pin + 0u), &fl);
		if (rc == 0) {
			wr_le64(pout, fl);
		}
		return rc;
	}
	case 11u: { /* rewind(sin) */
		if (inb != 1u || outb != 0u || args[0].len < 4u) {
			return RW_AEE_EBADPARM;
		}
		return rw_regfs_fseek(vfs, (int32_t)rd_le32(pin + 0u), 0, 0);
	}
	case 12u: { /* feof(sin, &bEOF) */
		int32_t eof = 0;
		int rc;
		if (inb != 1u || outb != 1u || args[0].len < 4u || args[1].len < 4u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		rc = rw_regfs_feof(vfs, (int32_t)rd_le32(pin + 0u), &eof);
		if (rc == 0) {
			wr_le32(pout, (uint32_t)eof);
		}
		return rc;
	}
	case 13u: { /* ferror(sin, &err) */
		int32_t pos = 0;
		int rc;
		if (inb != 1u || outb != 1u || args[0].len < 4u || args[1].len < 4u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		rc = rw_regfs_ftell(vfs, (int32_t)rd_le32(pin + 0u), &pos);
		if (rc == 0) {
			wr_le32(pout, 0u);
		}
		return rc;
	}
	case 14u: { /* clearerr(sin) */
		int32_t eof = 0;
		if (inb != 1u || outb != 0u || args[0].len < 4u) {
			return RW_AEE_EBADPARM;
		}
		return rw_regfs_feof(vfs, (int32_t)rd_le32(pin + 0u), &eof);
	}
	case 15u: /* print_string(str) */
	case 18u: /* unsetenv(name) */
	case 30u: /* rmdir(name) */
		return (inb == 2u && outb == 0u && args[0].len >= 4u) ? 0 : RW_AEE_EBADPARM;
	case 16u: { /* getenv(name, val, valLen, &valLenReq) */
		const char *name = NULL;
		const char *val = NULL;
		uint32_t vlen;
		if (inb != 2u || outb != 2u || args[0].len < 8u || args[2].len < 4u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		vlen = rd_le32(pin + 4u);
		if (!frpc_arg_cstr(&args[1], rd_le32(pin + 0u), &name) || (uint64_t)vlen > args[3].len) {
			return RW_AEE_EBADPARM;
		}
		if (strcmp(name, "ADSP_LIBRARY_PATH") == 0 || strcmp(name, "DSP_LIBRARY_PATH") == 0) {
			val = "/vendor/etc/sensors;/vendor/etc/sensors/config;/mnt/vendor/persist/sensors/registry";
		} else {
			return RW_LIN_ENOENT;
		}
		uint32_t req = (uint32_t)strlen(val) + 1u;
		wr_le32(pout, req);
		if (vlen > 0u && args[3].ptr != NULL) {
			rw_copy_str((char *)args[3].ptr, val, (vlen < req) ? vlen : req);
		}
		return 0;
	}
	case 17u: /* setenv(name, val, override) */
		return (inb == 3u && outb == 0u && args[0].len >= 12u) ? 0 : RW_AEE_EBADPARM;
	case 19u: { /* fopen_with_env(env, delim, name, mode, &psout) */
		const char *env = NULL, *delim = NULL, *name = NULL, *mode = NULL;
		int32_t fd = -1;
		int rc;
		if (inb != 5u || outb != 1u || args[0].len < 16u || args[5].len < 4u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		if (!frpc_arg_cstr(&args[1], rd_le32(pin + 0u), &env) ||
		    !frpc_arg_cstr(&args[2], rd_le32(pin + 4u), &delim) ||
		    !frpc_arg_cstr(&args[3], rd_le32(pin + 8u), &name) ||
		    !frpc_arg_cstr(&args[4], rd_le32(pin + 12u), &mode)) {
			return RW_AEE_EBADPARM;
		}
		(void)env;
		(void)delim;
		rc = frpc_apps_std_open_search(vfs, name, mode, &fd);
		if (rc == 0) {
			wr_le32(pout, (uint32_t)fd);
		}
		return rc;
	}
	case 20u: { /* fgets(sin, buf, bufLen, &bEOF) */
		uint32_t blen;
		int32_t eof = 0;
		int rc;
		if (inb != 1u || outb != 2u || args[0].len < 8u || args[1].len < 4u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		blen = rd_le32(pin + 4u);
		if ((uint64_t)blen > args[2].len) {
			return RW_AEE_EBADPARM;
		}
		rc = rw_regfs_fgets(vfs, (int32_t)rd_le32(pin + 0u), (uint8_t *)args[2].ptr, blen, &eof);
		if (rc == 0) {
			wr_le32(pout, (uint32_t)eof);
		}
		return rc;
	}
	case 21u: { /* get_search_paths_with_env(env, delim, paths[], pathsLen, &numPaths, &maxPathLen) */
		uint32_t plen, max_pl = 0u;
		const uint8_t *caps_buf;
		if (inb < 4u || outb < 1u || args[0].len < 12u || args[inb].len < 6u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		plen = rd_le32(pin + 8u);
		if ((uint64_t)plen * 4ULL > args[3].len || plen > outb - 1u) {
			return RW_AEE_EBADPARM;
		}
		caps_buf = (const uint8_t *)args[3].ptr;
		for (uint32_t i = 0u; i < 3u; i++) {
			uint32_t slen = (uint32_t)strlen(kRegSearchDirs[i]) + 1u;
			if (slen > max_pl) {
				max_pl = slen;
			}
			if (i < plen && caps_buf != NULL && args[inb + 1u + i].ptr != NULL) {
				uint32_t cap_i = rd_le32(caps_buf + (size_t)i * 4u);
				if ((uint64_t)cap_i > args[inb + 1u + i].len) {
					cap_i = (uint32_t)args[inb + 1u + i].len;
				}
				if (cap_i > 0u) {
					rw_copy_str((char *)args[inb + 1u + i].ptr, kRegSearchDirs[i], cap_i);
				}
			}
		}
		wr_le32(pout + 0u, 3u);
		wr_le16(pout + 4u, (uint16_t)max_pl);
		return 0;
	}
	case 22u: { /* fileExists(path, &exists) */
		const char *path = NULL;
		uint8_t exists = 0u;
		int rc;
		if (inb != 2u || outb != 1u || args[0].len < 4u || args[2].len < 1u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		if (!frpc_arg_cstr(&args[1], rd_le32(pin + 0u), &path)) {
			return RW_AEE_EBADPARM;
		}
		rc = rw_regfs_file_exists(vfs, path, &exists);
		if (rc == 0) {
			pout[0] = exists;
		}
		return rc;
	}
	case 24u: { /* fremove(name) */
		const char *name = NULL;
		if (inb != 2u || outb != 0u || args[0].len < 4u ||
		    !frpc_arg_cstr(&args[1], rd_le32(pin + 0u), &name)) {
			return RW_AEE_EBADPARM;
		}
		return rw_regfs_remove(vfs, name);
	}
	case 25u: /* fdopen_decrypt */
		return RW_AEE_EUNSUPPORTED;
	case 26u: { /* opendir(name, &dir) */
		const char *name = NULL;
		uint64_t dh = 0ULL;
		int rc;
		if (inb != 2u || outb != 1u || args[0].len < 4u || args[2].len < 8u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		if (!frpc_arg_cstr(&args[1], rd_le32(pin + 0u), &name)) {
			return RW_AEE_EBADPARM;
		}
		rc = rw_regfs_opendir(vfs, name, &dh);
		if (rc == 0) {
			wr_le64(pout, dh);
		}
		return rc;
	}
	case 27u: { /* closedir(&dir) */
		if (inb != 1u || outb != 0u || args[0].len < 8u) {
			return RW_AEE_EBADPARM;
		}
		return rw_regfs_closedir(vfs, rd_le64(pin));
	}
	case 28u: { /* readdir(&dir, &dirent, &bEOF) */
		int32_t ino = 0, eof = 1;
		char ename[255];
		int rc;
		if (inb != 1u || outb != 1u || args[0].len < 8u || args[1].len < 264u || pout == NULL) {
			return RW_AEE_EBADPARM;
		}
		rc = rw_regfs_readdir(vfs, rd_le64(pin), &ino, ename, &eof);
		if (rc == 0) {
			memset(pout, 0, 264u);
			wr_le32(pout + 0u, (uint32_t)ino);
			memcpy(pout + 4u, ename, 255u);
			wr_le32(pout + 260u, (uint32_t)eof);
		}
		return rc;
	}
	case 29u: { /* mkdir(name, mode) */
		const char *name = NULL;
		if (inb != 2u || outb != 0u || args[0].len < 8u ||
		    !frpc_arg_cstr(&args[1], rd_le32(pin + 0u), &name)) {
			return RW_AEE_EBADPARM;
		}
		return rw_regfs_mkdir(vfs, name, (int32_t)rd_le32(pin + 4u));
	}
	default:
		return RW_AEE_EUNSUPPORTED;
	}
}

int
rw_frpc_dispatch_rev(struct rw_regfs *vfs, struct rw_frpc_rev_stats *stats,
    uint32_t handle, uint32_t sc, const uint8_t *in_buf, size_t in_len,
    uint8_t *out_buf, size_t out_cap, size_t *out_len_out)
{
	struct rw_frpc_arg args[RW_FRPC_MAX_ARGS];
	int rc;

	if (out_len_out != NULL) {
		*out_len_out = 0u;
	}
	if (stats != NULL) {
		stats->rev_total++;
	}
	rc = rw_frpc_sbuf_unpack_in(in_buf, in_len, sc, args, RW_FRPC_MAX_ARGS);
	if (rc != 0) {
		return rc;
	}
	rc = rw_frpc_sbuf_pack_out_prepare(out_buf, out_cap, sc, args, RW_FRPC_MAX_ARGS, out_len_out);
	if (rc != 0) {
		return rc;
	}

	switch (handle) {
	case RW_FRPC_H_REMOTECTL:
		rc = frpc_dispatch_remotectl(stats, sc, args);
		break;
	case RW_FRPC_H_APPS_STD:
		rc = frpc_dispatch_apps_std(vfs, stats, sc, args);
		break;
	case RW_FRPC_H_APPS_MEM:
		if (stats != NULL) {
			stats->apps_mem_calls++;
		}
		rc = RW_AEE_EUNSUPPORTED;
		break;
	case RW_FRPC_H_ADSPMSGD:
		if (stats != NULL) {
			stats->adspmsgd_calls++;
		}
		rc = RW_AEE_SUCCESS;
		break;
	default:
		if (stats != NULL) {
			stats->unknown_calls++;
		}
		rc = RW_AEE_ENOSUCHMOD;
		break;
	}
	if (rc != 0 && stats != NULL &&
	    !(handle == RW_FRPC_H_APPS_STD && rc == RW_LIN_ENOENT)) {
		uint32_t mid = RW_FRPC_SC_METHOD(sc);
		if (handle == RW_FRPC_H_APPS_STD && mid == 31u && args[0].ptr != NULL && args[0].len >= 4u) {
			mid = rd_le32((const uint8_t *)args[0].ptr);
		}
		if (handle == RW_FRPC_H_APPS_STD && (mid == 34u || mid == 36u) && rc == RW_AEE_EUNSUPPORTED) {
			/* Expected DMA-BUF fd-map capability probe -> DSP falls back to fopen/fread */
			stats->fd_fallback_cnt++;
		} else {
			stats->rev_err_cnt++;
			stats->last_err_handle = handle;
			stats->last_err_mid = mid;
			stats->last_err_rc = rc;
		}
	}
	return rc;
}

/* ========================================================================== *
 * Section 8: XNU Kernel Driver Runtime (FastRPC + Stage 1 + Stage 2 + devfs) *
 * ========================================================================== */

#ifdef KERNEL

#define SENSOR_RING_SIZE        64u             /* power of two, static BSS */
#define SENSOR_PROBE_WAIT_MS    400u            /* per-request SUID/ATTR response budget */

/* APPS SMMU (SM8750 compute-cb@3: iommus = <0x1003 0x80>, <0x1043 0x20>) */
#define RW_APPS_SMMU_PHYS       0x15000000UL
#define RW_APPS_SMMU_SIZE       0x100000UL
#define RW_SMMU_IDR0            0x20u
#define RW_SMMU_IDR1            0x24u
#define RW_SMMU_SMR(n)          (0x800u + 4u * (n))
#define RW_SMMU_S2CR(n)         (0xC00u + 4u * (n))
#define RW_SMMU_CBAR(n)         (0x1000u + 4u * (n))
#define RW_SMMU_CBA2R(n)        (0x1800u + 4u * (n))
#define RW_SMMU_SMR_VALID       (1u << 31)

/* Free < 4 GiB lowdma window: [+1.5 MiB .. +1.75 MiB), clear of Audio/ADSP-PIL/Modem/Wi-Fi */
#define RW_FRPC_LOWDMA_OFF      0x180000ULL
#define RW_FRPC_LOWDMA_SPAN     0x30000u        /* 192 KiB total */
#define RW_FRPC_SLOT0_OFF       0x00000u        /* 64 KiB control slot */
#define RW_FRPC_SLOT0_STAGE     32768u
#define RW_FRPC_SLOT1_OFF       0x10000u        /* 128 KiB listener slot */
#define RW_FRPC_SLOT1_STAGE     98304u
#define RW_FRPC_LISTENER_BUFSZ  32768u
#define RW_FRPC_DMA_SID         3ULL            /* SM8750 ADSP compute-cb@3 */
#define RW_FRPC_CLIENT_ID       1
#define RW_FRPC_TID_CTRL        101
#define RW_FRPC_TID_LISTENER    102

static const char *const kSensorTypes[RW_SENSOR_COUNT] = {
	[RW_SENSOR_ACCEL] = "accel",
	[RW_SENSOR_GYRO]  = "gyro",
	[RW_SENSOR_ALS]   = "ambient_light",
	[RW_SENSOR_PROX]  = "proximity",
	[RW_SENSOR_MAG]   = "mag",
};

static const char *const kSensorShort[RW_SENSOR_COUNT] = {
	[RW_SENSOR_ACCEL] = "accel",
	[RW_SENSOR_GYRO]  = "gyro",
	[RW_SENSOR_ALS]   = "als",
	[RW_SENSOR_PROX]  = "prox",
	[RW_SENSOR_MAG]   = "mag",
};

struct rw_sensor_slot {
	bool                    discovered;
	bool                    attr_done;
	bool                    subscribed;
	uint8_t                 attr_tries;
	uint32_t                suid_count;
	struct rw_ssc_suid      suid;           /* primary SUID */
	struct rw_ssc_attr_info attr;
	uint32_t                samples;
	uint32_t                cfg_events;
	uint32_t                active_rate_mhz;
	uint32_t                resampled_rate_mhz;
	uint32_t                active_batch_us;
};

struct sensors_frpc_slot {
	bool                    in_use;
	bool                    done;
	uint64_t                ctx;
	int32_t                 retval;
	uint64_t                pa;
	vm_offset_t             va;
	uint32_t                dma_cap;
	uint8_t                *stage;
	uint32_t                stage_cap;
};

static LCK_GRP_DECLARE(sensors_lck_grp, "nx789j-sensors");
static LCK_MTX_DECLARE(sensors_lock, &sensors_lck_grp);
static LCK_MTX_DECLARE(frpc_lock, &sensors_lck_grp);

/* Static BSS backing for RO ext4, virtual VFS, and FastRPC staging (0 B Mach-O image bloat) */
static struct rw_ext4_fs g_ext4;
static struct rw_regfs   g_regfs;
static uint8_t           g_frpc_stage0[RW_FRPC_SLOT0_STAGE];
static uint8_t           g_frpc_stage1[RW_FRPC_SLOT1_STAGE];
static uint8_t           g_frpc_inbuf[RW_FRPC_LISTENER_BUFSZ];
static uint8_t           g_frpc_outbuf[RW_FRPC_LISTENER_BUFSZ];

static struct {
	bool                     enabled;
	bool                     smmu_ok;
	bool                     attached;
	bool                     listener_running;
	bool                     listener_ready;
	bool                     registered;
	bool                     domain_api;
	vm_offset_t              smmu_va;
	uint64_t                 dma_pa;
	vm_offset_t              dma_va;
	uint32_t                 seq;
	int32_t                  attach_rc;
	int32_t                  init2_rc;
	int32_t                  reg_rc;
	int32_t                  exit_trc;
	int32_t                  exit_dsp;
	uint32_t                 overflow_cnt;
	uint32_t                 rx_rsp;
	uint32_t                 rx_pd_notify;
	uint32_t                 rx_unmatched;
	char                     state[16];     /* off/init/no_ch/no_dma/no_smmu/att_err/running/stopped */
	struct sensors_frpc_slot slot[2];
	struct rw_frpc_rev_stats rev_stats;
} g_frpc;

/* All driver state in __bss (0 B binary bloat, zero dynamic allocation) */
static struct {
	bool                    started;
	bool                    worker_running;
	volatile bool           stopping;
	volatile bool           quiesced;
	bool                    devfs_ready;

	char                    state[16];      /* idle/probing/ready/streaming/suspended/stopped/error */
	bool                    svc_online;
	uint32_t                svc_node;
	uint32_t                svc_port;

	uint32_t                boot_mode;      /* 0=off, 1=Stage1 RO, 2=Stage1+auto Stage2 (default) */
	bool                    enable_user_override;
	bool                    stage2_auto_logged;
	uint32_t                enable_mask;    /* hw.nx789j_sensor_enable */
	uint32_t                active_sub_mask;/* currently active SSC subscriptions */
	uint32_t                accel_hz;       /* hw.nx789j_sensor_accel_hz (10..25) */
	uint32_t                applied_accel_hz;
	uint32_t                applied_accel_batch_us;
	bool                    applied_accel_rsmp;
	bool                    accel_resampler_unsupported;
	uint32_t                accel_rsmp_fallback_cnt;
	uint16_t                accel_rsmp_pending_txn;
	uint64_t                accel_rsmp_sub_ms;
	uint32_t                accel_rsmp_sub_samples;
	bool                    panel_dark;
	uint32_t                orient_test_override; /* hw.nx789j_sensor_orient_test (0=live, 1..4=test) */

	uint16_t                next_txn;
	uint64_t                client_id;
	bool                    registry_found;
	bool                    need_attr_probe;
	bool                    stage1_summary_logged;
	uint8_t                 subscribed_logged_mask; /* suppress repetitive bright/dark subscribe log spam */
	uint8_t                 logged_suid_mask;       /* bitmask of SUIDs already printed in Stage 1 COM6 log */
	uint8_t                 logged_attr_mask;       /* bitmask of SUIDs already printed with complete attrs */
	uint32_t                tx_req;
	uint32_t                tx_err;
	uint32_t                rx_resp;
	uint32_t                rx_ind;
	uint32_t                rx_bad;
	uint32_t                suid_ev_cnt;
	uint32_t                qmi_err_cnt;
	uint32_t                last_qmi_err;
	uint32_t                last_sns_err;

	/* Stage 1 wait coordination */
	uint32_t                suid_reply_seq;
	uint32_t                attr_reply_seq;

	struct rw_sensor_slot   slots[RW_SENSOR_COUNT];

	/* Wave-97/99: On-demand Qualcomm QSH ADSP calibration & 9-axis fusion virtual sensors */
	struct rw_sensor_slot   mag_cal_slot;
	struct rw_sensor_slot   gyro_cal_slot;
	struct rw_sensor_slot   rotv_slot;
	struct rw_qsh_cal_state qsh_mag_cal;
	struct rw_qsh_cal_state qsh_gyro_cal;
	bool                    rotv_valid;
	struct rw_rotv_sample   rotv_latest;
	uint64_t                rotv_seq;
	uint64_t                rotv_last_ts;

	/* Latest decoded telemetry */
	bool                    accel_valid;
	int32_t                 accel_raw_mps2_milli[3];
	int32_t                 accel_mg[3];
	int32_t                 accel_acc;
	struct rw_orient_fsm    orient_fsm;

	bool                    als_valid;
	uint32_t                als_lux_milli;
	int32_t                 als_acc;
	struct rw_als_filter    als_filter;
	uint32_t                cur_panel_dbv;          /* cached live OLED DBV (sampled lock-free outside sensors_lock) */
	uint32_t                bl_manual_seq;          /* latched CoreBrightness req_count when opt-in AUTO_BL armed */
	bool                    bl_manual_seq_valid;
	bool                    bl_sync_manual_seq;
	bool                    bl_cb_handoff_done;     /* true once CoreBrightness initial boot brightness latched */
	uint64_t                boot_ms;                /* monotonic ms when sensors subsystem started */
	uint64_t                bright_since_ms;        /* monotonic ms of boot or latest dark->bright wake */
	bool                    als_dev_pushed_valid;
	uint32_t                als_dev_last_lux_milli;
	uint64_t                als_dev_last_push_ms;
	bool                    pending_bl_update;
	uint32_t                pending_bl_millinits;
	bool                    als_ramp_active;
	uint32_t                als_ramp_cur_mn;
	uint32_t                als_ramp_target_mn;
	uint32_t                last_bl_millinits;
	uint32_t                bl_updates_ok;
	uint32_t                bl_updates_yield;

	bool                    prox_valid;
	int32_t                 prox_near;
	int32_t                 prox_dist;
	int32_t                 prox_acc;
	uint32_t                prox_client_refs;
	bool                    prox_wake_dark;
	uint64_t                prox_last_poll_ms;

	bool                    mag_valid;
	int32_t                 mag_mut[3];             /* raw mx/my/mz in milli-uT (ak0991x) */
	int32_t                 mag_acc;
	struct rw_mag_cal       mag_cal;                /* online hard-iron + diagonal soft-iron + spike guard */
	uint32_t                mag_client_refs;
	uint32_t                mag_target_hz;
	uint32_t                mag_applied_hz;
	uint64_t                mag_last_poll_ms;
	struct rw_mag_sample    mag_ring[RW_MAG_RING_SIZE];
	uint64_t                mag_seq;
	uint64_t                mag_fresh_seq;
	uint32_t                mag_dropped;

	/* On-demand high-rate accelerometer ring (CoreMotion / Compass / ARKit VIO; disjoint from evt_ring) */
	uint32_t                accel_client_refs;
	uint32_t                accel_target_hz;
	uint64_t                accel_last_poll_ms;
	struct rw_accel_sample  accel_ring[RW_ACCEL_RING_SIZE];
	uint64_t                accel_seq;
	uint64_t                accel_fresh_seq;        /* seq floor on idle->active ARKit/CoreMotion switch */
	uint32_t                accel_dropped;

	/* On-demand high-rate gyroscope ring (disjoint from evt_ring; Camera Action Mode EIS / CoreMotion / ARKit) */
	bool                    gyro_valid;
	int32_t                 gyro_mrad[3];           /* gx/gy/gz in milli-rad/s */
	int32_t                 gyro_acc;
	uint32_t                gyro_client_refs;
	uint32_t                gyro_target_hz;
	uint32_t                gyro_applied_hz;
	uint64_t                gyro_last_poll_ms;
	struct rw_gyro_sample   gyro_ring[RW_GYRO_RING_SIZE];
	uint64_t                gyro_seq;               /* monotonically increasing sample sequence */
	uint64_t                gyro_fresh_seq;         /* seq floor when freshly subscribed (suppress stale replay) */
	uint32_t                gyro_dropped;
	uint32_t                ctl_seq;                /* bumped under sensors_lock to prevent worker lost-wakeup */

	/* Hardware QTimer (19.2 MHz SSC) -> mach_continuous_time / mach_absolute_time sync + monotonic floors */
	struct rw_qtimer_sync   qtsync;
	uint64_t                accel_last_ts;
	uint64_t                gyro_last_ts;
	uint64_t                mag_last_ts;
	uint64_t                evt_last_ts;

	/* Fixed 64-entry /dev/redwood-sensors ring */
	struct redwood_sensor_event evt_ring[SENSOR_RING_SIZE];
	uint32_t                evt_head;
	uint32_t                evt_tail;
	uint32_t                evt_dropped;
} g_sns;

static int sensors_say(const char *fmt, ...) __printflike(1, 2);

static int
sensors_say(const char *fmt, ...)
{
	char line[320];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (!g_sns.quiesced) {
		for (const char *c = line; *c != '\0'; c++) {
			loader_log_putc(*c);
		}
		printf("%s", line);
	}
	return n;
}

static uint64_t
sensors_now_ms(void)
{
	uint64_t ns = 0ULL;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / NSEC_PER_MSEC;
}

static size_t
buf_append(char *dst, size_t cap, size_t pos, const char *fmt, ...) __printflike(4, 5);

static size_t
buf_append(char *dst, size_t cap, size_t pos, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (cap == 0u || pos >= cap - 1u) {
		return pos;
	}
	va_start(ap, fmt);
	n = vsnprintf(dst + pos, cap - pos, fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return pos;
	}
	return ((size_t)n >= cap - pos) ? (cap - 1u) : (pos + (size_t)n);
}

/* Called with sensors_lock held. */
static void
sensors_ring_push_ts_locked(uint64_t ts_abs, uint32_t type, uint32_t flags,
    int32_t v0, int32_t v1, int32_t v2)
{
	struct redwood_sensor_event *ev;

	if ((g_sns.evt_tail - g_sns.evt_head) >= SENSOR_RING_SIZE) {
		g_sns.evt_head++;
		g_sns.evt_dropped++;
	}
	ev = &g_sns.evt_ring[g_sns.evt_tail++ & (SENSOR_RING_SIZE - 1u)];
	uint64_t ts = ts_abs ? ts_abs : mach_absolute_time();
	if (g_sns.evt_last_ts != 0ULL && ts <= g_sns.evt_last_ts) {
		ts = (g_sns.evt_last_ts < ~0ULL) ? (g_sns.evt_last_ts + 1ULL) : ~0ULL;
	}
	g_sns.evt_last_ts = ts;
	ev->timestamp_abs = ts;
	ev->type = type;
	ev->flags = flags;
	ev->v0 = v0;
	ev->v1 = v1;
	ev->v2 = v2;
	wakeup(&g_sns.evt_ring);
}

static void
sensors_ring_push_locked(uint32_t type, uint32_t flags, int32_t v0, int32_t v1, int32_t v2)
{
	sensors_ring_push_ts_locked(mach_absolute_time(), type, flags, v0, v1, v2);
}

static int
sensors_find_slot_by_type(const char *dt)
{
	for (int i = 0; i < RW_SENSOR_COUNT; i++) {
		if (strcmp(dt, kSensorTypes[i]) == 0) {
			return i;
		}
	}
	return -1;
}

/* Called with sensors_lock held. */
static int
sensors_find_slot_by_suid_locked(struct rw_ssc_suid uid)
{
	for (int i = 0; i < RW_SENSOR_COUNT; i++) {
		if (g_sns.slots[i].discovered &&
		    g_sns.slots[i].suid.low == uid.low &&
		    g_sns.slots[i].suid.high == uid.high) {
			return i;
		}
	}
	return -1;
}

/* ---- QRTR RX callback (runs in redwood_adsp.c link_thread: MUST NOT sleep or block!) ---- */

static void
sensors_dispatch_pb_event(void *ctx, struct rw_ssc_suid suid, uint32_t msg_id,
    uint64_t timestamp, const uint8_t *payload, size_t payload_len)
{
	(void)ctx;

	/* 1. SUID_LOOKUP response (msg_id == 768 on well-known SUID_LOOKUP address) */
	if (suid.low == RW_SSC_SUID_LOOKUP_LOW && suid.high == RW_SSC_SUID_LOOKUP_HIGH &&
	    msg_id == RW_SSC_MSG_SUID_EVENT) {
		struct rw_ssc_suid_event sev;

		if (payload == NULL || !rw_ssc_pb_decode_suid_event(payload, payload_len, &sev)) {
			lck_mtx_lock(&sensors_lock);
			g_sns.rx_bad++;
			lck_mtx_unlock(&sensors_lock);
			return;
		}
		lck_mtx_lock(&sensors_lock);
		g_sns.suid_ev_cnt++;
		if (strcmp(sev.data_type, "registry") == 0) {
			if (sev.suid_count > 0u) {
				g_sns.registry_found = true;
			}
		} else if (strcmp(sev.data_type, "mag_cal") == 0) {
			if (sev.suid_count > 0u) {
				g_sns.mag_cal_slot.suid_count = sev.suid_count;
				if (!g_sns.mag_cal_slot.discovered) {
					g_sns.mag_cal_slot.suid = sev.suids[0];
					g_sns.mag_cal_slot.discovered = true;
				}
			}
		} else if (strcmp(sev.data_type, "gyro_cal") == 0) {
			if (sev.suid_count > 0u) {
				g_sns.gyro_cal_slot.suid_count = sev.suid_count;
				if (!g_sns.gyro_cal_slot.discovered) {
					g_sns.gyro_cal_slot.suid = sev.suids[0];
					g_sns.gyro_cal_slot.discovered = true;
				}
			}
		} else if (strcmp(sev.data_type, "rotv") == 0) {
			if (sev.suid_count > 0u) {
				g_sns.rotv_slot.suid_count = sev.suid_count;
				if (!g_sns.rotv_slot.discovered) {
					g_sns.rotv_slot.suid = sev.suids[0];
					g_sns.rotv_slot.discovered = true;
				}
			}
		} else {
			int idx = sensors_find_slot_by_type(sev.data_type);
			if (idx >= 0 && sev.suid_count > 0u) {
				struct rw_sensor_slot *sl = &g_sns.slots[idx];
				sl->suid_count = sev.suid_count;
				if (!sl->discovered) {
					sl->suid = sev.suids[0];
					sl->discovered = true;
					sl->attr_tries = 0u;
					rw_ssc_mount_matrix_identity(sl->attr.mount_q16);
					g_sns.need_attr_probe = true;
				}
			}
		}
		g_sns.suid_reply_seq++;
		wakeup(&g_sns);
		lck_mtx_unlock(&sensors_lock);
		return;
	}
	if (suid.low == RW_SSC_SUID_LOOKUP_LOW && suid.high == RW_SSC_SUID_LOOKUP_HIGH &&
	    (msg_id == RW_SSC_MSG_FLUSH_EVENT || msg_id == RW_SSC_MSG_ERROR_EVENT)) {
		/* SNS_STD_MSGID_SNS_STD_ERROR_EVENT (130) on SUID_LOOKUP */
		lck_mtx_lock(&sensors_lock);
		g_sns.qmi_err_cnt++;
		g_sns.last_sns_err = msg_id;
		g_sns.suid_reply_seq++;
		wakeup(&g_sns);
		lck_mtx_unlock(&sensors_lock);
		return;
	}

	/* 2. Attribute response (msg_id == 128) */
	if (msg_id == RW_SSC_MSG_ATTR_EVENT && payload != NULL && payload_len != 0u) {
		struct rw_ssc_attr_info attr;

		if (!rw_ssc_pb_decode_attr_event(payload, payload_len, &attr)) {
			lck_mtx_lock(&sensors_lock);
			g_sns.rx_bad++;
			lck_mtx_unlock(&sensors_lock);
			return;
		}
		lck_mtx_lock(&sensors_lock);
		int idx = sensors_find_slot_by_suid_locked(suid);
		if (idx >= 0) {
			g_sns.slots[idx].attr = attr;
			g_sns.slots[idx].attr_done = true;
			if (idx == RW_SENSOR_ACCEL && g_sns.slots[idx].subscribed &&
			    attr.rate_count > 0u) {
				uint32_t want_mhz = rw_ssc_pick_accel_high_rate_milli_hz(&attr,
				    g_sns.applied_accel_hz ? g_sns.applied_accel_hz : g_sns.accel_hz);
				bool want_rsmp = !g_sns.accel_resampler_unsupported &&
				    rw_ssc_accel_needs_resampler(&attr, want_mhz);
				if (want_mhz != g_sns.slots[idx].active_rate_mhz ||
				    want_rsmp != g_sns.applied_accel_rsmp) {
					g_sns.applied_accel_hz = 0u;
				}
			}
		}
		g_sns.attr_reply_seq++;
		wakeup(&g_sns);
		lck_mtx_unlock(&sensors_lock);
		return;
	}

	/* 2b. Resampler config event (msg_id == 133, qualcomm/sensinghub sns_std.proto) */
	if (msg_id == RW_SSC_MSG_RESAMPLER_CFG_EVENT) {
		uint32_t rmhz = 0u;
		if (payload != NULL && payload_len != 0u &&
		    rw_ssc_pb_decode_resampler_cfg_event(payload, payload_len, &rmhz)) {
			lck_mtx_lock(&sensors_lock);
			int idx = sensors_find_slot_by_suid_locked(suid);
			if (idx >= 0) {
				g_sns.slots[idx].resampled_rate_mhz = rmhz;
			}
			lck_mtx_unlock(&sensors_lock);
		}
		return;
	}

	/* 2c. Sensor flush / error events (msg_id == 129 / 130): auto-fallback if resampler rejected */
	if (msg_id == RW_SSC_MSG_FLUSH_EVENT) {
		return;
	}
	if (msg_id == RW_SSC_MSG_ERROR_EVENT) {
		lck_mtx_lock(&sensors_lock);
		int idx = sensors_find_slot_by_suid_locked(suid);
		if (idx == RW_SENSOR_ACCEL && g_sns.applied_accel_rsmp && !g_sns.accel_resampler_unsupported) {
			g_sns.accel_resampler_unsupported = true;
			g_sns.accel_rsmp_fallback_cnt++;
			g_sns.applied_accel_hz = 0u;
			g_sns.ctl_seq++;
			wakeup(&g_sns);
		}
		lck_mtx_unlock(&sensors_lock);
		return;
	}

	/* 3. Physical config confirmation (msg_id == 768 on sensor SUID) */
	if (msg_id == RW_SSC_MSG_PHYS_CONFIG_EVENT) {
		lck_mtx_lock(&sensors_lock);
		int idx = sensors_find_slot_by_suid_locked(suid);
		if (idx >= 0) {
			g_sns.slots[idx].cfg_events++;
		}
		lck_mtx_unlock(&sensors_lock);
		return;
	}

	/* 3b. QSH calibration event (msg_id == 1022 on "mag_cal" / "gyro_cal" SUID) */
	if (msg_id == RW_SSC_MSG_CAL_EVENT && payload != NULL && payload_len != 0u) {
		struct rw_ssc_cal_event cev;

		if (!rw_ssc_pb_decode_cal_event(payload, payload_len, &cev)) {
			lck_mtx_lock(&sensors_lock);
			g_sns.rx_bad++;
			lck_mtx_unlock(&sensors_lock);
			return;
		}
		lck_mtx_lock(&sensors_lock);
		if (g_sns.mag_cal_slot.discovered &&
		    suid.low == g_sns.mag_cal_slot.suid.low &&
		    suid.high == g_sns.mag_cal_slot.suid.high) {
			g_sns.mag_cal_slot.samples++;
			(void)rw_qsh_cal_ingest(&g_sns.qsh_mag_cal, &cev, 1000000);
		} else if (g_sns.gyro_cal_slot.discovered &&
		    suid.low == g_sns.gyro_cal_slot.suid.low &&
		    suid.high == g_sns.gyro_cal_slot.suid.high) {
			g_sns.gyro_cal_slot.samples++;
			(void)rw_qsh_cal_ingest(&g_sns.qsh_gyro_cal, &cev, 5000);
		}
		lck_mtx_unlock(&sensors_lock);
		return;
	}

	/* 4. Standard float-vector sensor measurement (msg_id == 1025) */
	if (msg_id == RW_SSC_MSG_STD_EVENT && payload != NULL && payload_len != 0u) {
		struct rw_ssc_std_event ev;
		uint64_t now_abs, now_cont, now_ns = 0ULL, now_ms;

		if (!rw_ssc_pb_decode_std_sensor_event(payload, payload_len, &ev)) {
			lck_mtx_lock(&sensors_lock);
			g_sns.rx_bad++;
			lck_mtx_unlock(&sensors_lock);
			return;
		}
		now_abs = mach_absolute_time();
		now_cont = mach_continuous_time();
		absolutetime_to_nanoseconds(now_abs, &now_ns);
		now_ms = now_ns / NSEC_PER_MSEC;
		lck_mtx_lock(&sensors_lock);
		int idx = sensors_find_slot_by_suid_locked(suid);
		if (idx >= 0) {
			g_sns.slots[idx].samples++;
		}
		if (idx == RW_SENSOR_ACCEL && ev.count >= 3u &&
		    ev.val_valid[0] && ev.val_valid[1] && ev.val_valid[2]) {
			int32_t rx = clamp_i32(ev.val_milli[0], -200000, 200000);
			int32_t ry = clamp_i32(ev.val_milli[1], -200000, 200000);
			int32_t rz = clamp_i32(ev.val_milli[2], -200000, 200000);
			int32_t ax_mg = 0, ay_mg = 0, az_mg = 0;
			uint32_t new_orient = RW_ORIENT_UNKNOWN;
			uint64_t ts_abs = rw_qtimer_sync_map_cont(&g_sns.qtsync, timestamp,
			    now_cont, now_abs, &g_sns.accel_last_ts);
			uint64_t orient_ts_ns = 0ULL;
			absolutetime_to_nanoseconds(ts_abs, &orient_ts_ns);
			uint64_t orient_ms = orient_ts_ns / NSEC_PER_MSEC;

			g_sns.accel_raw_mps2_milli[0] = rx;
			g_sns.accel_raw_mps2_milli[1] = ry;
			g_sns.accel_raw_mps2_milli[2] = rz;
			rw_ssc_apply_mount_matrix_mg(g_sns.slots[RW_SENSOR_ACCEL].attr.mount_q16,
			    rx, ry, rz, &ax_mg, &ay_mg, &az_mg);
			g_sns.accel_mg[0] = ax_mg;
			g_sns.accel_mg[1] = ay_mg;
			g_sns.accel_mg[2] = az_mg;
			g_sns.accel_acc = ev.has_accuracy ? ev.accuracy : 0;
			g_sns.accel_valid = true;
			{
				struct rw_accel_sample *as =
				    &g_sns.accel_ring[g_sns.accel_seq & (RW_ACCEL_RING_SIZE - 1u)];
				as->timestamp_abs = ts_abs;
				as->ax_mg = ax_mg;
				as->ay_mg = ay_mg;
				as->az_mg = az_mg;
				as->accuracy = g_sns.accel_acc;
				g_sns.accel_seq++;
			}

			if (g_sns.orient_test_override == 0u &&
			    rw_orient_fsm_update(&g_sns.orient_fsm, ax_mg, ay_mg, az_mg, orient_ms, &new_orient)) {
				sensors_ring_push_ts_locked(ts_abs, REDWOOD_SENSOR_EVT_ORIENTATION, new_orient,
				    ax_mg, ay_mg, az_mg);
			}
			if ((g_sns.enable_mask & RW_SENSOR_EN_RAW_ACCEL_DEV) != 0u) {
				sensors_ring_push_ts_locked(ts_abs, REDWOOD_SENSOR_EVT_ACCEL,
				    (uint32_t)(g_sns.accel_acc & 0xFF), ax_mg, ay_mg, az_mg);
			}
		} else if (idx == RW_SENSOR_ALS && ev.count >= 1u && ev.val_valid[0] && ev.val_milli[0] >= 0) {
			uint32_t lux_m = (ev.val_milli[0] > 100000000LL) ? 100000000u : (uint32_t)ev.val_milli[0];
			uint32_t target_mn = 0u;
			uint32_t panel_dbv = g_sns.cur_panel_dbv;

			g_sns.als_lux_milli = lux_m;
			g_sns.als_acc = ev.has_accuracy ? ev.accuracy : 0;
			g_sns.als_valid = true;
			g_sns.als_filter.last_crosstalk_mlux = rw_als_white_crosstalk_mlux(panel_dbv);
			if (hakios_dada_panel_als_lux_hint != NULL && !g_sns.panel_dark) {
				hakios_dada_panel_als_lux_hint(lux_m, now_ms);
			}

			if (rw_sensors_als_should_push_dev(g_sns.als_dev_pushed_valid,
			    g_sns.als_dev_last_lux_milli, g_sns.als_dev_last_push_ms, lux_m, now_ms)) {
				g_sns.als_dev_pushed_valid = true;
				g_sns.als_dev_last_lux_milli = lux_m;
				g_sns.als_dev_last_push_ms = now_ms;
				sensors_ring_push_locked(REDWOOD_SENSOR_EVT_ALS,
				    (uint32_t)(g_sns.als_acc & 0xFF), (int32_t)lux_m, 0, 0);
			}

			if ((g_sns.enable_mask & (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL)) ==
			    (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL) &&
			    !g_sns.panel_dark) {
				if (!rw_als_cold_boot_ready(panel_dbv, g_sns.bl_manual_seq,
				    g_sns.bl_manual_seq_valid, now_ms, g_sns.bright_since_ms, g_sns.boot_ms)) {
					rw_als_filter_seed_baseline(&g_sns.als_filter, lux_m, panel_dbv, now_ms);
				} else if (rw_als_filter_update_ex(&g_sns.als_filter, lux_m, panel_dbv, now_ms,
				    &target_mn)) {
					g_sns.pending_bl_millinits = target_mn;
					g_sns.pending_bl_update = true;
					wakeup(&g_sns);
				}
			}
		} else if (idx == RW_SENSOR_MAG && ev.count >= 3u &&
		    ev.val_valid[0] && ev.val_valid[1] && ev.val_valid[2]) {
			int32_t mx = clamp_i32(ev.val_milli[0], -5000000, 5000000);
			int32_t my = clamp_i32(ev.val_milli[1], -5000000, 5000000);
			int32_t mz = clamp_i32(ev.val_milli[2], -5000000, 5000000);
			int32_t cx = mx, cy = my, cz = mz, cal_acc = 0;
			int32_t ring_acc;
			uint64_t ts_abs = rw_qtimer_sync_map_cont(&g_sns.qtsync, timestamp,
			    now_cont, now_abs, &g_sns.mag_last_ts);

			g_sns.mag_acc = ev.has_accuracy ? ev.accuracy : 0;
			g_sns.mag_valid = true;
			if (g_sns.qsh_mag_cal.valid) {
				/* Prefer Qualcomm ADSP 3D sphere-fit + persist-backed mag_cal (Sc = CM*((S.*SF)-B)) */
				(void)rw_qsh_cal_apply_3d(&g_sns.qsh_mag_cal, mx, my, mz, 5000000, &cx, &cy, &cz);
				int64_t cux = (int64_t)cx / 1000LL;
				int64_t cuy = (int64_t)cy / 1000LL;
				int64_t cuz = (int64_t)cz / 1000LL;
				int64_t cn2 = cux * cux + cuy * cuy + cuz * cuz;
				ring_acc = g_sns.qsh_mag_cal.status;
				if (ring_acc == 0 && cn2 >= 225LL && cn2 <= 7225LL) {
					ring_acc = 1; /* persisted ADSP bias inside Earth envelope 15..85 uT */
				}
				ring_acc |= RW_MAG_ACC_QSH_CAL;
				g_sns.mag_mut[0] = cx;
				g_sns.mag_mut[1] = cy;
				g_sns.mag_mut[2] = cz;
			} else {
				g_sns.mag_mut[0] = mx;
				g_sns.mag_mut[1] = my;
				g_sns.mag_mut[2] = mz;
				(void)rw_mag_cal_update(&g_sns.mag_cal, mx, my, mz, &cx, &cy, &cz, &cal_acc);
				ring_acc = (g_sns.mag_cal.level >= 2u && cal_acc > g_sns.mag_acc) ?
				    cal_acc : g_sns.mag_acc;
			}
			{
				struct rw_mag_sample *ms =
				    &g_sns.mag_ring[g_sns.mag_seq & (RW_MAG_RING_SIZE - 1u)];
				ms->timestamp_abs = ts_abs;
				ms->mx_mut = cx;
				ms->my_mut = cy;
				ms->mz_mut = cz;
				ms->accuracy = ring_acc;
				g_sns.mag_seq++;
			}
			if ((g_sns.enable_mask & RW_SENSOR_EN_MAG) != 0u) {
				sensors_ring_push_ts_locked(ts_abs, REDWOOD_SENSOR_EVT_MAG,
				    (uint32_t)(ring_acc & 0xFF), cx, cy, cz);
			}
		} else if (idx == RW_SENSOR_GYRO && ev.count >= 3u &&
		    ev.val_valid[0] && ev.val_valid[1] && ev.val_valid[2]) {
			int32_t rx = clamp_i32(ev.val_milli[0], -35000, 35000);
			int32_t ry = clamp_i32(ev.val_milli[1], -35000, 35000);
			int32_t rz = clamp_i32(ev.val_milli[2], -35000, 35000);
			int32_t gx = 0, gy = 0, gz = 0;
			uint64_t ts_abs = rw_qtimer_sync_map_cont(&g_sns.qtsync, timestamp,
			    now_cont, now_abs, &g_sns.gyro_last_ts);

			if (g_sns.qsh_gyro_cal.valid) {
				(void)rw_qsh_cal_apply_3d(&g_sns.qsh_gyro_cal, rx, ry, rz, 35000, &rx, &ry, &rz);
			}
			rw_ssc_apply_mount_matrix_mrad(g_sns.slots[RW_SENSOR_GYRO].attr.mount_q16,
			    rx, ry, rz, &gx, &gy, &gz);
			g_sns.gyro_mrad[0] = gx;
			g_sns.gyro_mrad[1] = gy;
			g_sns.gyro_mrad[2] = gz;
			g_sns.gyro_acc = ev.has_accuracy ? ev.accuracy : 0;
			g_sns.gyro_valid = true;
			struct rw_gyro_sample *gs = &g_sns.gyro_ring[g_sns.gyro_seq & (RW_GYRO_RING_SIZE - 1u)];
			gs->timestamp_abs = ts_abs;
			gs->gx_mrad = gx;
			gs->gy_mrad = gy;
			gs->gz_mrad = gz;
			gs->accuracy = g_sns.gyro_acc;
			g_sns.gyro_seq++;
		} else if (g_sns.rotv_slot.discovered &&
		    suid.low == g_sns.rotv_slot.suid.low &&
		    suid.high == g_sns.rotv_slot.suid.high) {
			struct rw_rotv_sample rv;
			g_sns.rotv_slot.samples++;
			if (rw_ssc_std_to_rotv_q16(&ev, &rv)) {
				uint64_t ts_abs = rw_qtimer_sync_map_cont(&g_sns.qtsync, timestamp,
				    now_cont, now_abs, &g_sns.rotv_last_ts);
				rv.timestamp_abs = ts_abs;
				rv.seq = ++g_sns.rotv_seq;
				g_sns.rotv_latest = rv;
				g_sns.rotv_valid = true;
			}
		}
		lck_mtx_unlock(&sensors_lock);
		return;
	}

	/* 5. Proximity measurement (msg_id == 769 ON_CHANGE or 1031 RECURRENT) */
	if ((msg_id == RW_SSC_MSG_PROX_EVENT || msg_id == RW_SSC_MSG_PROX_EVENT_REC) &&
	    payload != NULL && payload_len != 0u) {
		struct rw_ssc_prox_event pev;

		if (!rw_ssc_pb_decode_prox_event(payload, payload_len, &pev)) {
			lck_mtx_lock(&sensors_lock);
			g_sns.rx_bad++;
			lck_mtx_unlock(&sensors_lock);
			return;
		}
		lck_mtx_lock(&sensors_lock);
		int idx = sensors_find_slot_by_suid_locked(suid);
		if (idx >= 0) {
			g_sns.slots[idx].samples++;
		}
		bool emit = rw_sensors_prox_should_emit(g_sns.prox_valid, g_sns.prox_near, pev.near);
		g_sns.prox_near = pev.near;
		g_sns.prox_dist = pev.distance;
		g_sns.prox_acc = pev.accuracy;
		g_sns.prox_valid = true;
		if (emit) {
			sensors_ring_push_locked(REDWOOD_SENSOR_EVT_PROX,
			    (uint32_t)((pev.near ? 1u : 0u) | ((uint32_t)(pev.accuracy & 0xFF) << 8)),
			    pev.distance, 0, 0);
		}
		lck_mtx_unlock(&sensors_lock);
	}
}

static void
sensors_collect_max_std_ts_cb(void *ctx, __unused struct rw_ssc_suid suid, uint32_t msg_id,
    uint64_t timestamp, __unused const uint8_t *payload, __unused size_t payload_len)
{
	uint64_t *max_ts = (uint64_t *)ctx;

	if (msg_id == RW_SSC_MSG_STD_EVENT && timestamp > *max_ts) {
		*max_ts = timestamp;
	}
}

static void
sensors_qrtr_rx(__unused uint32_t from_node, __unused uint32_t from_port, __unused uint32_t to_port,
    const uint8_t *data, uint32_t length)
{
	if (g_sns.quiesced || data == NULL || length < RW_SSC_QMI_HDR_LEN) {
		return;
	}
	if (data[0] == RW_SSC_QMI_TYPE_RESP) {
		struct rw_ssc_qmi_resp resp;

		if (!rw_ssc_qmi_decode_resp(data, length, &resp)) {
			lck_mtx_lock(&sensors_lock);
			g_sns.rx_bad++;
			lck_mtx_unlock(&sensors_lock);
			return;
		}
		lck_mtx_lock(&sensors_lock);
		g_sns.rx_resp++;
		if (resp.has_client_id) {
			g_sns.client_id = resp.client_id;
		}
		if (resp.result != 0u || (resp.has_sns_result && resp.sns_result != 0u)) {
			if (g_sns.accel_rsmp_pending_txn != 0u && resp.txn_id == g_sns.accel_rsmp_pending_txn) {
				/* Inline resampler rejected by firmware: clean fallback to direct + batching */
				g_sns.accel_rsmp_pending_txn = 0u;
				g_sns.accel_resampler_unsupported = true;
				g_sns.accel_rsmp_fallback_cnt++;
				g_sns.applied_accel_hz = 0u;
				g_sns.ctl_seq++;
				wakeup(&g_sns);
			} else {
				g_sns.qmi_err_cnt++;
				g_sns.last_qmi_err = resp.error;
				if (resp.has_sns_result) {
					g_sns.last_sns_err = resp.sns_result;
				}
			}
		} else if (g_sns.accel_rsmp_pending_txn != 0u && resp.txn_id == g_sns.accel_rsmp_pending_txn) {
			g_sns.accel_rsmp_pending_txn = 0u;
		}
		lck_mtx_unlock(&sensors_lock);
	} else if (data[0] == RW_SSC_QMI_TYPE_IND) {
		struct rw_ssc_qmi_ind ind;

		if (!rw_ssc_qmi_decode_ind(data, length, &ind)) {
			lck_mtx_lock(&sensors_lock);
			g_sns.rx_bad++;
			lck_mtx_unlock(&sensors_lock);
			return;
		}
		lck_mtx_lock(&sensors_lock);
		g_sns.rx_ind++;
		if (ind.has_client_id) {
			g_sns.client_id = ind.client_id;
		}
		lck_mtx_unlock(&sensors_lock);

		if (ind.pb_data != NULL && ind.pb_len != 0u) {
			uint64_t max_std_ts = 0ULL;
			if (rw_ssc_pb_decode_event_msg(ind.pb_data, ind.pb_len,
			    sensors_collect_max_std_ts_cb, &max_std_ts) < 0) {
				lck_mtx_lock(&sensors_lock);
				g_sns.rx_bad++;
				lck_mtx_unlock(&sensors_lock);
				return;
			}
			if (max_std_ts != 0ULL) {
				uint64_t now_abs = mach_absolute_time();
				uint64_t now_cont = mach_continuous_time();
				lck_mtx_lock(&sensors_lock);
				rw_qtimer_sync_prime_cont(&g_sns.qtsync, max_std_ts, now_cont, now_abs);
				lck_mtx_unlock(&sensors_lock);
			}
			if (rw_ssc_pb_decode_event_msg(ind.pb_data, ind.pb_len,
			    sensors_dispatch_pb_event, NULL) < 0) {
				lck_mtx_lock(&sensors_lock);
				g_sns.rx_bad++;
				lck_mtx_unlock(&sensors_lock);
			}
		}
	}
}

/* ---- QRTR TX helper (never called with sensors_lock held) ---- */

static bool
sensors_send_pb_ex(const uint8_t *pb, int pb_len, bool track_accel_rsmp)
{
	uint8_t qmi_buf[RW_SSC_MAX_QMI_REQ];
	uint32_t node, port;
	uint16_t txn;
	int qlen, err;

	if (pb == NULL || pb_len <= 0 || (size_t)pb_len > RW_SSC_MAX_REQ_PB) {
		return false;
	}
	lck_mtx_lock(&sensors_lock);
	if (!g_sns.svc_online || g_sns.quiesced) {
		lck_mtx_unlock(&sensors_lock);
		return false;
	}
	node = g_sns.svc_node;
	port = g_sns.svc_port;
	txn = ++g_sns.next_txn;
	if (txn == 0u) {
		txn = ++g_sns.next_txn;
	}
	if (track_accel_rsmp) {
		/* Latch pending resampler txn BEFORE TX so a fast ADSP RESP cannot race ahead */
		g_sns.accel_rsmp_pending_txn = txn;
	}
	lck_mtx_unlock(&sensors_lock);

	qlen = rw_ssc_qmi_encode_req(txn, pb, (uint16_t)pb_len, RW_SSC_QMI_REPORT_TYPE_LARGE,
	    qmi_buf, sizeof(qmi_buf));
	if (qlen <= 0) {
		if (track_accel_rsmp) {
			lck_mtx_lock(&sensors_lock);
			if (g_sns.accel_rsmp_pending_txn == txn) {
				g_sns.accel_rsmp_pending_txn = 0u;
			}
			lck_mtx_unlock(&sensors_lock);
		}
		return false;
	}
	err = redwood_adsp_qrtr_send(RW_SSC_QRTR_LOCAL_PORT, node, port, qmi_buf, (uint32_t)qlen);
	lck_mtx_lock(&sensors_lock);
	if (err == 0) {
		g_sns.tx_req++;
	} else {
		g_sns.tx_err++;
		if (track_accel_rsmp && g_sns.accel_rsmp_pending_txn == txn) {
			g_sns.accel_rsmp_pending_txn = 0u;
		}
	}
	lck_mtx_unlock(&sensors_lock);
	return err == 0;
}

static bool
sensors_send_pb(const uint8_t *pb, int pb_len)
{
	return sensors_send_pb_ex(pb, pb_len, false);
}

static void
sensors_wait_seq_change(uint32_t *seq_field, uint32_t before, uint32_t timeout_ms)
{
	struct timespec ts = { .tv_sec = 0, .tv_nsec = 25 * NSEC_PER_MSEC };
	uint64_t deadline = sensors_now_ms() + timeout_ms;

	lck_mtx_lock(&sensors_lock);
	while (!g_sns.stopping && *seq_field == before && sensors_now_ms() < deadline) {
		msleep(&g_sns, &sensors_lock, PZERO, "nx789j-sns-wait", &ts);
	}
	lck_mtx_unlock(&sensors_lock);
}

/* ---- Stage 1: Read-only SUID_LOOKUP + GET_ATTRIBUTES discovery ---- */

/* Called with sensors_lock held. */
static uint32_t
sensors_missing_attr_mask_locked(void)
{
	bool disc[RW_SENSOR_COUNT];
	bool done[RW_SENSOR_COUNT];
	uint8_t tries[RW_SENSOR_COUNT];

	for (unsigned i = 0u; i < RW_SENSOR_COUNT; i++) {
		disc[i] = g_sns.slots[i].discovered;
		done[i] = g_sns.slots[i].attr_done;
		tries[i] = g_sns.slots[i].attr_tries;
	}
	return rw_sensors_missing_attr_mask(disc, done, tries, RW_SENSOR_ATTR_MAX_TRIES);
}

static void
sensors_wait_attr_done(unsigned idx, uint32_t timeout_ms)
{
	struct timespec ts = { .tv_sec = 0, .tv_nsec = 25 * NSEC_PER_MSEC };
	uint64_t deadline = sensors_now_ms() + timeout_ms;

	if (idx >= RW_SENSOR_COUNT) {
		return;
	}
	lck_mtx_lock(&sensors_lock);
	while (!g_sns.stopping && !g_sns.slots[idx].attr_done && sensors_now_ms() < deadline) {
		msleep(&g_sns, &sensors_lock, PZERO, "nx789j-sns-attr", &ts);
	}
	lck_mtx_unlock(&sensors_lock);
}

static unsigned
sensors_fetch_missing_attrs(void)
{
	uint8_t pb[RW_SSC_MAX_REQ_PB];
	unsigned found_total = 0u;

	/*
	 * Run up to 2 convergence passes and clear need_attr_probe BEFORE scanning so an async
	 * SUID_EVENT arriving for an earlier slot (e.g. accel idx=0 arriving during gyro idx=1's
	 * GET_ATTRIBUTES wait) is probed immediately before Stage 1 summary & Stage 2 subscribe.
	 */
	for (unsigned pass = 0u; pass < 2u && !g_sns.stopping; pass++) {
		uint32_t mask;

		lck_mtx_lock(&sensors_lock);
		g_sns.need_attr_probe = false;
		mask = sensors_missing_attr_mask_locked();
		lck_mtx_unlock(&sensors_lock);
		if (mask == 0u) {
			break;
		}
		for (unsigned i = 0u; i < RW_SENSOR_COUNT && !g_sns.stopping; i++) {
			struct rw_ssc_suid uid;
			bool do_probe = false;
			int len;

			if ((mask & (1u << i)) == 0u) {
				continue;
			}
			lck_mtx_lock(&sensors_lock);
			if (g_sns.slots[i].discovered && !g_sns.slots[i].attr_done &&
			    g_sns.slots[i].attr_tries < RW_SENSOR_ATTR_MAX_TRIES) {
				uid = g_sns.slots[i].suid;
				g_sns.slots[i].attr_tries++;
				do_probe = true;
			}
			lck_mtx_unlock(&sensors_lock);
			if (!do_probe) {
				continue;
			}
			len = rw_ssc_pb_encode_attr_req(uid, pb, sizeof(pb));
			if (sensors_send_pb(pb, len)) {
				sensors_wait_attr_done(i, SENSOR_PROBE_WAIT_MS);
			}
		}
	}

	lck_mtx_lock(&sensors_lock);
	for (unsigned i = 0u; i < RW_SENSOR_COUNT; i++) {
		if (g_sns.slots[i].discovered) {
			found_total++;
		}
	}
	if (sensors_missing_attr_mask_locked() != 0u) {
		g_sns.need_attr_probe = true;
	}
	lck_mtx_unlock(&sensors_lock);
	return found_total;
}

static void
sensors_log_stage1_summary(unsigned found_total, bool is_final)
{
	uint32_t snode, sport, stx, sresp, sind, sqerr;
	bool sreg, log_hdr = false;
	unsigned attrs_ready = 0u;

	lck_mtx_lock(&sensors_lock);
	snode = g_sns.svc_node;
	sport = g_sns.svc_port;
	sreg = g_sns.registry_found;
	stx = g_sns.tx_req;
	sresp = g_sns.rx_resp;
	sind = g_sns.rx_ind;
	sqerr = g_sns.qmi_err_cnt;
	for (unsigned i = 0u; i < RW_SENSOR_COUNT; i++) {
		if (g_sns.slots[i].discovered && g_sns.slots[i].attr_done) {
			attrs_ready++;
		}
	}
	if (!g_sns.stage1_summary_logged &&
	    ((found_total >= RW_SENSOR_COUNT && attrs_ready >= RW_SENSOR_COUNT) || is_final)) {
		g_sns.stage1_summary_logged = true;
		log_hdr = true;
	}
	lck_mtx_unlock(&sensors_lock);
	if (log_hdr) {
		sensors_say("sensors: Stage 1 RO discovery done (svc 400@%u:%u, registry=%u, found=%u/5, tx=%u resp=%u ind=%u err=%u)\n",
		    snode, sport, sreg ? 1u : 0u, found_total, stx, sresp, sind, sqerr);
	}
	for (unsigned i = 0; i < RW_SENSOR_COUNT; i++) {
		struct rw_sensor_slot sl;
		uint8_t bit = (uint8_t)(1u << i);
		bool should_log = false;

		lck_mtx_lock(&sensors_lock);
		sl = g_sns.slots[i];
		if (sl.discovered && (sl.attr_done || is_final) &&
		    (g_sns.logged_attr_mask & bit) == 0u &&
		    ((g_sns.logged_suid_mask & bit) == 0u || sl.attr_done)) {
			g_sns.logged_suid_mask |= bit;
			if (sl.attr_done) {
				g_sns.logged_attr_mask |= bit;
			}
			should_log = true;
		}
		lck_mtx_unlock(&sensors_lock);
		if (should_log) {
			sensors_say("sensors:   %-13s suid=%016llx:%016llx (n=%u) name=\"%s\" vendor=\"%s\" st=%u rates=%u plc=%u(%d,%d,%d,%d)\n",
			    kSensorTypes[i], (unsigned long long)sl.suid.high, (unsigned long long)sl.suid.low,
			    sl.suid_count, sl.attr.name[0] ? sl.attr.name : "?",
			    sl.attr.vendor[0] ? sl.attr.vendor : "?",
			    sl.attr.has_stream_type ? sl.attr.stream_type : 0u, sl.attr.rate_count,
			    sl.attr.placement_count,
			    sl.attr.placement_milli[0], sl.attr.placement_milli[1],
			    sl.attr.placement_milli[2], sl.attr.placement_milli[3]);
		}
	}
}

static void
sensors_run_stage1(bool reg_updates, bool force_log)
{
	uint8_t pb[RW_SSC_MAX_REQ_PB];
	int len;
	uint32_t seq;
	bool reg_before, reg_after;
	unsigned found_before = 0u, found_total;

	lck_mtx_lock(&sensors_lock);
	strlcpy(g_sns.state, "probing", sizeof(g_sns.state));
	reg_before = g_sns.registry_found;
	for (unsigned i = 0; i < RW_SENSOR_COUNT; i++) {
		if (g_sns.slots[i].discovered) {
			found_before++;
		}
	}
	lck_mtx_unlock(&sensors_lock);

	/* 1. Probe "registry" health check (register_updates=true catches late registration) */
	if (!reg_before && !g_sns.stopping) {
		lck_mtx_lock(&sensors_lock);
		seq = g_sns.suid_reply_seq;
		lck_mtx_unlock(&sensors_lock);
		len = rw_ssc_pb_encode_suid_req("registry", reg_updates, true, pb, sizeof(pb));
		if (sensors_send_pb(pb, len)) {
			sensors_wait_seq_change(&g_sns.suid_reply_seq, seq, 300u);
		}
	}

	/* 2. Enumerate the 5 target sensor data types (default_only=true, fallback false + updates) */
	for (unsigned i = 0; i < RW_SENSOR_COUNT && !g_sns.stopping; i++) {
		for (unsigned pass = 0; pass < 2u && !g_sns.stopping; pass++) {
			bool def_only = (pass == 0u);
			lck_mtx_lock(&sensors_lock);
			bool already = g_sns.slots[i].discovered;
			seq = g_sns.suid_reply_seq;
			lck_mtx_unlock(&sensors_lock);
			if (already) {
				break;
			}
			len = rw_ssc_pb_encode_suid_req(kSensorTypes[i],
			    (!def_only && reg_updates), def_only, pb, sizeof(pb));
			if (sensors_send_pb(pb, len)) {
				sensors_wait_seq_change(&g_sns.suid_reply_seq, seq, SENSOR_PROBE_WAIT_MS);
			}
		}
	}

	/* 2b. Discover QSH calibration & 9-axis fusion virtual sensors ("mag_cal", "gyro_cal", "rotv") */
	{
		static const char *const kCalTypes[3] = { "mag_cal", "gyro_cal", "rotv" };
		for (unsigned c = 0u; c < 3u && !g_sns.stopping; c++) {
			for (unsigned pass = 0u; pass < 2u && !g_sns.stopping; pass++) {
				bool def_only = (pass == 0u);
				lck_mtx_lock(&sensors_lock);
				bool already = (c == 0u) ? g_sns.mag_cal_slot.discovered :
				    (c == 1u) ? g_sns.gyro_cal_slot.discovered :
				    g_sns.rotv_slot.discovered;
				seq = g_sns.suid_reply_seq;
				lck_mtx_unlock(&sensors_lock);
				if (already) {
					break;
				}
				len = rw_ssc_pb_encode_suid_req(kCalTypes[c],
				    (!def_only && reg_updates), def_only, pb, sizeof(pb));
				if (sensors_send_pb(pb, len)) {
					sensors_wait_seq_change(&g_sns.suid_reply_seq, seq, SENSOR_PROBE_WAIT_MS);
				}
			}
		}
	}

	/* 3. Read-only GET_ATTRIBUTES (msg_id=1) for every newly discovered sensor */
	found_total = sensors_fetch_missing_attrs();
	lck_mtx_lock(&sensors_lock);
	reg_after = g_sns.registry_found;
	lck_mtx_unlock(&sensors_lock);
	if (force_log || reg_after != reg_before || found_total != found_before) {
		sensors_log_stage1_summary(found_total, false);
	}
}

/* ---- Stage 2 subscription control (subscribe / unsubscribe) ---- */

static void
sensors_subscribe_slot(enum rw_sensor_kind kind, uint32_t target_hz, uint32_t batch_period_us)
{
	uint8_t pb[RW_SSC_MAX_REQ_PB];
	struct rw_ssc_suid uid;
	struct rw_ssc_attr_info attr;
	bool disc, rsmp_unsup, was_sub_pre, prev_rsmp;
	bool use_rsmp = false, need_disable = false;
	uint32_t prev_batch_us = 0u;
	int len = -1;
	uint32_t rate_mhz = 0u;
	uint32_t flush_us = (batch_period_us > 0u) ? (batch_period_us * 2u) : 0u;

	lck_mtx_lock(&sensors_lock);
	disc = g_sns.slots[kind].discovered;
	uid = g_sns.slots[kind].suid;
	attr = g_sns.slots[kind].attr;
	was_sub_pre = g_sns.slots[kind].subscribed;
	rsmp_unsup = g_sns.accel_resampler_unsupported;
	prev_rsmp = g_sns.applied_accel_rsmp;
	prev_batch_us = g_sns.applied_accel_batch_us;
	lck_mtx_unlock(&sensors_lock);

	if (!disc) {
		return;
	}
	if (kind == RW_SENSOR_ACCEL) {
		rate_mhz = rw_ssc_pick_accel_high_rate_milli_hz(&attr, target_hz);
		use_rsmp = !rsmp_unsup && rw_ssc_accel_needs_resampler(&attr, rate_mhz);
		need_disable = rw_sensors_reconfig_needs_disable(was_sub_pre, prev_rsmp, use_rsmp,
		    prev_batch_us, batch_period_us);
		if (need_disable) {
			uint8_t dpb[RW_SSC_MAX_REQ_PB];
			int dlen = rw_ssc_pb_encode_disable(uid, dpb, sizeof(dpb));
			if (dlen > 0) {
				(void)sensors_send_pb(dpb, dlen);
			}
		}
		len = rw_ssc_pb_encode_enable_continuous_ex(uid, rate_mhz,
		    batch_period_us, flush_us, use_rsmp, RW_SSC_RESAMPLER_RATE_FIXED, true,
		    pb, sizeof(pb));
	} else if (kind == RW_SENSOR_ALS) {
		if (!attr.has_stream_type || attr.stream_type == RW_SSC_STREAM_ON_CHANGE) {
			len = rw_ssc_pb_encode_enable_onchange_ex(uid, batch_period_us, flush_us,
			    pb, sizeof(pb));
		} else {
			/* Continuous ALS fallback: strictly lowest rate <= 1 Hz (zero idle QMI spam) */
			rate_mhz = rw_ssc_pick_low_power_rate_milli_hz(&attr, 1000u, 1000u);
			len = rw_ssc_pb_encode_enable_continuous_ex(uid, rate_mhz,
			    batch_period_us, flush_us, false, RW_SSC_RESAMPLER_RATE_FIXED, false,
			    pb, sizeof(pb));
		}
	} else if (kind == RW_SENSOR_MAG) {
		rate_mhz = rw_ssc_pick_mag_rate_milli_hz(&attr, target_hz ? target_hz : 10u);
		len = rw_ssc_pb_encode_enable_continuous(uid, rate_mhz, pb, sizeof(pb));
	} else if (kind == RW_SENSOR_GYRO) {
		rate_mhz = rw_ssc_pick_gyro_rate_milli_hz(&attr, target_hz ? target_hz : RW_SENSOR_GYRO_HZ_DEFAULT);
		len = rw_ssc_pb_encode_enable_continuous(uid, rate_mhz, pb, sizeof(pb));
	} else if (kind == RW_SENSOR_PROX) {
		if (!attr.has_stream_type || attr.stream_type == RW_SSC_STREAM_ON_CHANGE) {
			len = rw_ssc_pb_encode_enable_onchange(uid, pb, sizeof(pb));
		} else {
			rate_mhz = rw_ssc_pick_low_power_rate_milli_hz(&attr, 2000u, 2000u);
			len = rw_ssc_pb_encode_enable_continuous(uid, rate_mhz, pb, sizeof(pb));
		}
	}
	if (len > 0 && sensors_send_pb_ex(pb, len, (kind == RW_SENSOR_ACCEL && use_rsmp))) {
		uint32_t sub_bit = (kind == RW_SENSOR_ACCEL) ? RW_SENSOR_EN_ACCEL :
		    (kind == RW_SENSOR_MAG) ? RW_SENSOR_EN_MAG :
		    (kind == RW_SENSOR_ALS) ? RW_SENSOR_EN_ALS :
		    (kind == RW_SENSOR_PROX) ? RW_SENSOR_EN_PROX : 0u;
		bool first_accel_log = false;
		lck_mtx_lock(&sensors_lock);
		bool was_sub = g_sns.slots[kind].subscribed;
		g_sns.slots[kind].subscribed = true;
		g_sns.slots[kind].active_rate_mhz = rate_mhz;
		g_sns.slots[kind].active_batch_us = batch_period_us;
		g_sns.active_sub_mask |= sub_bit;
		if (kind == RW_SENSOR_ACCEL) {
			if (use_rsmp && g_sns.accel_resampler_unsupported) {
				/* Fast ADSP RESP already rejected resampler during TX; trigger immediate fallback */
				g_sns.applied_accel_hz = 0u;
				g_sns.applied_accel_rsmp = false;
			} else {
				g_sns.applied_accel_hz = target_hz;
				g_sns.applied_accel_batch_us = batch_period_us;
				g_sns.applied_accel_rsmp = use_rsmp;
			}
			if (use_rsmp && !g_sns.accel_resampler_unsupported) {
				g_sns.accel_rsmp_sub_ms = sensors_now_ms();
				g_sns.accel_rsmp_sub_samples = g_sns.slots[RW_SENSOR_ACCEL].samples;
			} else {
				g_sns.accel_rsmp_pending_txn = 0u;
				g_sns.slots[RW_SENSOR_ACCEL].resampled_rate_mhz = 0u;
			}
			if (need_disable && g_sns.accel_client_refs > 0u && batch_period_us == 0u) {
				/* Advance fresh_seq past any in-flight 20 Hz batched samples from before DISABLE */
				g_sns.accel_fresh_seq = g_sns.accel_seq;
			}
			if ((g_sns.subscribed_logged_mask & 1u) == 0u) {
				g_sns.subscribed_logged_mask |= 1u;
				first_accel_log = true;
			}
		} else if (kind == RW_SENSOR_MAG) {
			if (!was_sub) {
				g_sns.mag_fresh_seq = g_sns.mag_seq;
			}
			g_sns.mag_applied_hz = target_hz ? target_hz : 10u;
		} else if (kind == RW_SENSOR_GYRO) {
			if (!was_sub) {
				g_sns.gyro_fresh_seq = g_sns.gyro_seq;
			}
			g_sns.gyro_applied_hz = target_hz ? target_hz : RW_SENSOR_GYRO_HZ_DEFAULT;
		}
		lck_mtx_unlock(&sensors_lock);
		if (first_accel_log) {
			sensors_say("sensors: subscribed accel (continuous, %u mHz, rsmp=%u, bp=%ums)\n",
			    rate_mhz, use_rsmp ? 1u : 0u, batch_period_us / 1000u);
		}
	} else if (kind == RW_SENSOR_ACCEL && need_disable) {
		/* DISABLE already sent but ENABLE TX failed: mark unsubscribed so supervisory loop retries */
		lck_mtx_lock(&sensors_lock);
		g_sns.slots[RW_SENSOR_ACCEL].subscribed = false;
		g_sns.slots[RW_SENSOR_ACCEL].active_rate_mhz = 0u;
		g_sns.slots[RW_SENSOR_ACCEL].active_batch_us = 0u;
		g_sns.active_sub_mask &= ~RW_SENSOR_EN_ACCEL;
		g_sns.applied_accel_hz = 0u;
		g_sns.applied_accel_batch_us = 0u;
		g_sns.applied_accel_rsmp = false;
		g_sns.accel_rsmp_pending_txn = 0u;
		lck_mtx_unlock(&sensors_lock);
	}
}

static void
sensors_unsubscribe_slot(enum rw_sensor_kind kind, const char *reason)
{
	uint8_t pb[RW_SSC_MAX_REQ_PB];
	struct rw_ssc_suid uid;
	bool was_sub;
	int len;
	uint32_t sub_bit = (kind == RW_SENSOR_ACCEL) ? RW_SENSOR_EN_ACCEL :
	    (kind == RW_SENSOR_MAG) ? RW_SENSOR_EN_MAG :
	    (kind == RW_SENSOR_ALS) ? RW_SENSOR_EN_ALS :
	    (kind == RW_SENSOR_PROX) ? RW_SENSOR_EN_PROX : 0u;

	lck_mtx_lock(&sensors_lock);
	was_sub = g_sns.slots[kind].subscribed;
	uid = g_sns.slots[kind].suid;
	lck_mtx_unlock(&sensors_lock);

	if (!was_sub) {
		return;
	}
	len = rw_ssc_pb_encode_disable(uid, pb, sizeof(pb));
	(void)sensors_send_pb(pb, len);

	lck_mtx_lock(&sensors_lock);
	g_sns.slots[kind].subscribed = false;
	g_sns.slots[kind].active_rate_mhz = 0u;
	g_sns.slots[kind].active_batch_us = 0u;
	g_sns.active_sub_mask &= ~sub_bit;
	if (kind == RW_SENSOR_ACCEL) {
		g_sns.applied_accel_hz = 0u;
		g_sns.applied_accel_batch_us = 0u;
		g_sns.applied_accel_rsmp = false;
		g_sns.accel_rsmp_pending_txn = 0u;
	} else if (kind == RW_SENSOR_MAG) {
		g_sns.mag_applied_hz = 0u;
	} else if (kind == RW_SENSOR_GYRO) {
		g_sns.gyro_applied_hz = 0u;
	} else if (kind == RW_SENSOR_PROX) {
		/* Never leak stale NEAR state across unsubscribe -> later pocket/active re-arm */
		g_sns.prox_valid = false;
		g_sns.prox_near = 0;
		g_sns.prox_dist = 0;
		g_sns.prox_acc = 0;
	}
	lck_mtx_unlock(&sensors_lock);
	if (reason != NULL && (strcmp(reason, "shutdown") == 0 || strcmp(reason, "stale-watchdog") == 0)) {
		sensors_say("sensors: unsubscribed %s (%s)\n", kSensorTypes[kind], reason);
	}
}

static void
sensors_cal_set_sub(struct rw_sensor_slot *slot, bool want)
{
	uint8_t pb[RW_SSC_MAX_REQ_PB];
	struct rw_ssc_suid uid;
	bool disc, cur;
	int len;

	lck_mtx_lock(&sensors_lock);
	disc = slot->discovered;
	cur = slot->subscribed;
	uid = slot->suid;
	lck_mtx_unlock(&sensors_lock);

	if (!disc || cur == want) {
		return;
	}
	len = want ? rw_ssc_pb_encode_enable_onchange(uid, pb, sizeof(pb))
	           : rw_ssc_pb_encode_disable(uid, pb, sizeof(pb));
	if (len > 0 && sensors_send_pb(pb, len)) {
		lck_mtx_lock(&sensors_lock);
		slot->subscribed = want;
		lck_mtx_unlock(&sensors_lock);
	}
}

static void
sensors_rotv_set_sub(bool want, uint32_t rate_hz)
{
	uint8_t pb[RW_SSC_MAX_REQ_PB];
	struct rw_ssc_suid uid;
	bool disc, cur;
	uint32_t mhz = (rate_hz >= 10u && rate_hz <= 100u) ? (rate_hz * 1000u) : 50000u;
	int len;

	lck_mtx_lock(&sensors_lock);
	disc = g_sns.rotv_slot.discovered;
	cur = g_sns.rotv_slot.subscribed;
	uid = g_sns.rotv_slot.suid;
	lck_mtx_unlock(&sensors_lock);

	if (!disc || cur == want) {
		return;
	}
	len = want ? rw_ssc_pb_encode_enable_continuous(uid, mhz, pb, sizeof(pb))
	           : rw_ssc_pb_encode_disable(uid, pb, sizeof(pb));
	if (len > 0 && sensors_send_pb(pb, len)) {
		lck_mtx_lock(&sensors_lock);
		g_sns.rotv_slot.subscribed = want;
		g_sns.rotv_slot.active_rate_mhz = want ? mhz : 0u;
		if (!want) {
			g_sns.rotv_valid = false;
		}
		lck_mtx_unlock(&sensors_lock);
	}
}

/* ---- /dev/redwood-sensors character device ---- */

static int
sensors_dev_open(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	lck_mtx_lock(&sensors_lock);
	if (g_sns.evt_head == g_sns.evt_tail &&
	    g_sns.orient_fsm.current >= RW_ORIENT_PORTRAIT &&
	    g_sns.orient_fsm.current <= RW_ORIENT_LANDSCAPE_RIGHT) {
		sensors_ring_push_locked(REDWOOD_SENSOR_EVT_ORIENTATION, g_sns.orient_fsm.current,
		    g_sns.accel_mg[0], g_sns.accel_mg[1], g_sns.accel_mg[2]);
	}
	lck_mtx_unlock(&sensors_lock);
	return 0;
}

static int
sensors_dev_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	/* Last close of /dev/redwood-sensors: release any leaked on-demand IMU/prox refs immediately */
	lck_mtx_lock(&sensors_lock);
	if (g_sns.gyro_client_refs > 0u || g_sns.mag_client_refs > 0u ||
	    g_sns.accel_client_refs > 0u || g_sns.prox_client_refs > 0u) {
		bool had_prox = (g_sns.prox_client_refs > 0u);
		g_sns.gyro_client_refs = 0u;
		g_sns.gyro_target_hz = 0u;
		g_sns.mag_client_refs = 0u;
		g_sns.mag_target_hz = 0u;
		g_sns.accel_client_refs = 0u;
		g_sns.accel_target_hz = 0u;
		g_sns.prox_client_refs = 0u;
		g_sns.prox_wake_dark = false;
		if (!g_sns.panel_dark || had_prox) {
			g_sns.ctl_seq++;
			wakeup(&g_sns);
		}
	}
	lck_mtx_unlock(&sensors_lock);
	return 0;
}

_Static_assert(sizeof(struct rw_prox_ctl) == 16u, "rw_prox_ctl ABI must be 16 B");
_Static_assert(sizeof(struct rw_rotv_sample) == 40u, "rw_rotv_sample ABI must be 40 B");

static int
sensors_dev_ioctl(__unused dev_t dev, u_long cmd, caddr_t data, __unused int fflag, __unused struct proc *p)
{
	if (cmd == SNSIOC_GYRO_CTL) {
		struct rw_gyro_ctl *ctl = (struct rw_gyro_ctl *)data;
		uint64_t now_ms = sensors_now_ms();
		uint32_t prev_refs;
		bool wake;

		lck_mtx_lock(&sensors_lock);
		prev_refs = g_sns.gyro_client_refs;
		wake = rw_sensors_ctl_apply_dark_aware(ctl->enable, ctl->rate_hz,
		    RW_SENSOR_GYRO_HZ_MIN, RW_SENSOR_GYRO_HZ_MAX, RW_SENSOR_GYRO_HZ_DEFAULT,
		    g_sns.panel_dark, &g_sns.gyro_client_refs, &g_sns.gyro_target_hz,
		    &g_sns.gyro_last_poll_ms, now_ms);
		if (prev_refs == 0u && g_sns.gyro_client_refs > 0u &&
		    !g_sns.slots[RW_SENSOR_GYRO].subscribed) {
			g_sns.gyro_fresh_seq = g_sns.gyro_seq;
		}
		ctl->active_refs = g_sns.gyro_client_refs;
		ctl->applied_mhz = g_sns.slots[RW_SENSOR_GYRO].active_rate_mhz;
		if (wake || (!g_sns.panel_dark && g_sns.gyro_client_refs > 0u &&
		    !g_sns.slots[RW_SENSOR_GYRO].subscribed)) {
			g_sns.ctl_seq++;
			wakeup(&g_sns);
		}
		lck_mtx_unlock(&sensors_lock);
		return 0;
	}
	if (cmd == SNSIOC_G_GYRO_BATCH) {
		struct rw_gyro_batch *batch = (struct rw_gyro_batch *)data;
		uint64_t now_ms = sensors_now_ms();
		uint64_t since = batch->since_seq;

		lck_mtx_lock(&sensors_lock);
		if (!g_sns.panel_dark && g_sns.gyro_client_refs > 0u) {
			g_sns.gyro_last_poll_ms = now_ms;
		}
		uint64_t head = g_sns.gyro_seq;
		uint64_t start = 0ULL, next_since = head;
		uint32_t cnt = rw_sensors_batch_window_fresh(since, head, g_sns.gyro_fresh_seq,
		    RW_GYRO_RING_SIZE, RW_GYRO_BATCH_MAX, &g_sns.gyro_dropped, &start, &next_since);
		for (uint32_t k = 0u; k < cnt; k++) {
			batch->samples[k] = g_sns.gyro_ring[(start + (uint64_t)k) & (RW_GYRO_RING_SIZE - 1u)];
		}
		batch->since_seq = next_since;
		batch->count = cnt;
		batch->dropped = g_sns.gyro_dropped;
		lck_mtx_unlock(&sensors_lock);
		return 0;
	}
	if (cmd == SNSIOC_MAG_CTL) {
		struct rw_mag_ctl *ctl = (struct rw_mag_ctl *)data;
		uint64_t now_ms = sensors_now_ms();
		uint32_t prev_refs;
		bool wake;

		lck_mtx_lock(&sensors_lock);
		prev_refs = g_sns.mag_client_refs;
		wake = rw_sensors_ctl_apply_dark_aware(ctl->enable, ctl->rate_hz,
		    RW_SENSOR_MAG_HZ_MIN, RW_SENSOR_MAG_HZ_MAX, RW_SENSOR_MAG_HZ_DEFAULT,
		    g_sns.panel_dark, &g_sns.mag_client_refs, &g_sns.mag_target_hz,
		    &g_sns.mag_last_poll_ms, now_ms);
		if (prev_refs == 0u && g_sns.mag_client_refs > 0u &&
		    !g_sns.slots[RW_SENSOR_MAG].subscribed) {
			g_sns.mag_fresh_seq = g_sns.mag_seq;
		}
		ctl->active_refs = g_sns.mag_client_refs;
		ctl->applied_mhz = g_sns.slots[RW_SENSOR_MAG].active_rate_mhz;
		if (wake || (!g_sns.panel_dark && g_sns.mag_client_refs > 0u &&
		    !g_sns.slots[RW_SENSOR_MAG].subscribed)) {
			g_sns.ctl_seq++;
			wakeup(&g_sns);
		}
		lck_mtx_unlock(&sensors_lock);
		return 0;
	}
	if (cmd == SNSIOC_G_MAG_BATCH) {
		struct rw_mag_batch *batch = (struct rw_mag_batch *)data;
		uint64_t now_ms = sensors_now_ms();
		uint64_t since = batch->since_seq;

		lck_mtx_lock(&sensors_lock);
		if (!g_sns.panel_dark && g_sns.mag_client_refs > 0u) {
			g_sns.mag_last_poll_ms = now_ms;
		}
		uint64_t head = g_sns.mag_seq;
		uint64_t start = 0ULL, next_since = head;
		uint32_t cnt = rw_sensors_batch_window_fresh(since, head, g_sns.mag_fresh_seq,
		    RW_MAG_RING_SIZE, RW_MAG_BATCH_MAX, &g_sns.mag_dropped, &start, &next_since);
		for (uint32_t k = 0u; k < cnt; k++) {
			batch->samples[k] = g_sns.mag_ring[(start + (uint64_t)k) & (RW_MAG_RING_SIZE - 1u)];
		}
		batch->since_seq = next_since;
		batch->count = cnt;
		batch->dropped = g_sns.mag_dropped;
		lck_mtx_unlock(&sensors_lock);
		return 0;
	}
	if (cmd == SNSIOC_ACCEL_CTL) {
		struct rw_accel_ctl *ctl = (struct rw_accel_ctl *)data;
		uint64_t now_ms = sensors_now_ms();
		uint32_t prev_refs;
		bool wake;

		lck_mtx_lock(&sensors_lock);
		prev_refs = g_sns.accel_client_refs;
		wake = rw_sensors_ctl_apply_dark_aware(ctl->enable, ctl->rate_hz,
		    RW_SENSOR_ACCEL_HIGH_HZ_MIN, RW_SENSOR_ACCEL_HIGH_HZ_MAX,
		    RW_SENSOR_ACCEL_HIGH_HZ_DEFAULT, g_sns.panel_dark,
		    &g_sns.accel_client_refs, &g_sns.accel_target_hz, &g_sns.accel_last_poll_ms, now_ms);
		if (prev_refs == 0u && g_sns.accel_client_refs > 0u) {
			g_sns.accel_fresh_seq = g_sns.accel_seq;
		}
		ctl->active_refs = g_sns.accel_client_refs;
		ctl->applied_mhz = g_sns.slots[RW_SENSOR_ACCEL].active_rate_mhz;
		if (wake || (!g_sns.panel_dark && g_sns.accel_client_refs > 0u &&
		    (!g_sns.slots[RW_SENSOR_ACCEL].subscribed || g_sns.applied_accel_batch_us > 0u))) {
			g_sns.ctl_seq++;
			wakeup(&g_sns);
		}
		lck_mtx_unlock(&sensors_lock);
		return 0;
	}
	if (cmd == SNSIOC_G_ACCEL_BATCH) {
		struct rw_accel_batch *batch = (struct rw_accel_batch *)data;
		uint64_t now_ms = sensors_now_ms();
		uint64_t since = batch->since_seq;

		lck_mtx_lock(&sensors_lock);
		if (!g_sns.panel_dark && g_sns.accel_client_refs > 0u) {
			g_sns.accel_last_poll_ms = now_ms;
		}
		uint64_t head = g_sns.accel_seq;
		uint64_t start = 0ULL, next_since = head;
		uint32_t cnt = (g_sns.accel_client_refs > 0u) ?
		    rw_sensors_batch_window_fresh(since, head, g_sns.accel_fresh_seq,
		        RW_ACCEL_RING_SIZE, RW_ACCEL_BATCH_MAX, &g_sns.accel_dropped, &start, &next_since) :
		    rw_sensors_batch_window(since, head, RW_ACCEL_RING_SIZE,
		        RW_ACCEL_BATCH_MAX, &g_sns.accel_dropped, &start, &next_since);
		for (uint32_t k = 0u; k < cnt; k++) {
			batch->samples[k] = g_sns.accel_ring[(start + (uint64_t)k) & (RW_ACCEL_RING_SIZE - 1u)];
		}
		batch->since_seq = next_since;
		batch->count = cnt;
		batch->dropped = g_sns.accel_dropped;
		lck_mtx_unlock(&sensors_lock);
		return 0;
	}
	if (cmd == SNSIOC_PROX_CTL) {
		struct rw_prox_ctl *ctl = (struct rw_prox_ctl *)data;
		uint64_t now_ms = sensors_now_ms();
		bool wake;

		lck_mtx_lock(&sensors_lock);
		wake = rw_sensors_prox_ctl_apply(ctl->enable, ctl->wake_dark, g_sns.panel_dark,
		    &g_sns.prox_client_refs, &g_sns.prox_wake_dark, &g_sns.prox_last_poll_ms, now_ms);
		ctl->active_refs = g_sns.prox_client_refs;
		ctl->near_state = (g_sns.prox_valid ? 1u : 0u) | (g_sns.prox_near ? 2u : 0u);
		if (wake || ((!g_sns.panel_dark || g_sns.prox_wake_dark) &&
		    g_sns.prox_client_refs > 0u && !g_sns.slots[RW_SENSOR_PROX].subscribed)) {
			g_sns.ctl_seq++;
			wakeup(&g_sns);
		}
		lck_mtx_unlock(&sensors_lock);
		return 0;
	}
	if (cmd == SNSIOC_G_ROTV) {
		struct rw_rotv_sample *out = (struct rw_rotv_sample *)data;
		uint64_t now_ms = sensors_now_ms();
		bool ok;

		lck_mtx_lock(&sensors_lock);
		if (!g_sns.panel_dark && g_sns.mag_client_refs > 0u) {
			g_sns.mag_last_poll_ms = now_ms;
		}
		ok = g_sns.rotv_valid;
		if (ok) {
			*out = g_sns.rotv_latest;
		}
		lck_mtx_unlock(&sensors_lock);
		return ok ? 0 : EAGAIN;
	}
	return ENOTTY;
}

static int
sensors_dev_read(__unused dev_t dev, struct uio *uio, int ioflag)
{
	struct redwood_sensor_event ev;
	int error = 0, moved = 0;

	if (uio_resid(uio) < (user_ssize_t)sizeof(ev)) {
		return EINVAL;
	}
	lck_mtx_lock(&sensors_lock);
	while (g_sns.evt_head == g_sns.evt_tail) {
		if (g_sns.stopping) {
			lck_mtx_unlock(&sensors_lock);
			return ENXIO;
		}
		if ((ioflag & IO_NDELAY) != 0) {
			lck_mtx_unlock(&sensors_lock);
			return EWOULDBLOCK;
		}
		error = msleep(&g_sns.evt_ring, &sensors_lock, PZERO | PCATCH, "rw-sensors", NULL);
		if (error != 0) {
			lck_mtx_unlock(&sensors_lock);
			return error;
		}
	}
	while (g_sns.evt_head != g_sns.evt_tail && uio_resid(uio) >= (user_ssize_t)sizeof(ev)) {
		ev = g_sns.evt_ring[g_sns.evt_head++ & (SENSOR_RING_SIZE - 1u)];
		lck_mtx_unlock(&sensors_lock);
		error = uiomove((caddr_t)&ev, sizeof(ev), uio);
		lck_mtx_lock(&sensors_lock);
		if (error != 0) {
			break;
		}
		moved++;
	}
	lck_mtx_unlock(&sensors_lock);
	return moved ? 0 : error;
}

static const struct cdevsw sensors_cdevsw = {
	.d_open = sensors_dev_open, .d_close = sensors_dev_close,
	.d_read = sensors_dev_read, .d_write = eno_rdwrt,
	.d_ioctl = sensors_dev_ioctl, .d_stop = eno_stop, .d_reset = eno_reset,
	.d_select = eno_select, .d_mmap = eno_mmap, .d_strategy = eno_strat, .d_type = 0
};

/* ---- FastRPC sensorspd Reverse-RPC bridge (SMMU bypass + lowdma + RO persist) ---- */

static inline uint32_t
smmu_rd32(vm_offset_t addr)
{
	return *(volatile uint32_t *)addr;
}

static inline void
smmu_wr32(vm_offset_t addr, uint32_t v)
{
	*(volatile uint32_t *)addr = v;
	__builtin_arm_dsb(0xf);
}

/*
 * Safe volatile Device-GRE copy helpers (lowdma outside Wi-Fi normal_nc window is Device-GRE;
 * never call memset/bzero/memcpy directly on ml_io_map_wcomb VA to avoid DC ZVA alignment faults).
 */
static void
frpc_copy_to_io(vm_offset_t dst_va, const uint8_t *src, size_t len)
{
	volatile uint64_t *d64 = (volatile uint64_t *)dst_va;
	size_t off = 0u;

	while (off + 8u <= len) {
		uint64_t w = rd_le64(src + off);
		*d64++ = w;
		off += 8u;
	}
	while (off < len) {
		*(volatile uint8_t *)(dst_va + off) = src[off];
		off++;
	}
	__builtin_arm_dsb(0xf);
}

static void
frpc_copy_from_io(uint8_t *dst, vm_offset_t src_va, size_t len)
{
	volatile uint64_t *s64 = (volatile uint64_t *)src_va;
	size_t off = 0u;

	__builtin_arm_dsb(0xf);
	while (off + 8u <= len) {
		uint64_t w = *s64++;
		wr_le64(dst + off, w);
		off += 8u;
	}
	while (off < len) {
		dst[off] = *(volatile uint8_t *)(src_va + off);
		off++;
	}
}

static int
sensors_persist_ufs_read(__unused void *ctx, uint64_t off, void *buf, uint64_t len)
{
	return redwood_ufs_read_named("persist", off, buf, len);
}

static bool
sensors_smmu_setup_bypass(void)
{
	/* SM8750 sm8750.dtsi compute-cb@3: iommus = <&apps_smmu 0x1003 0x80>, <&apps_smmu 0x1043 0x20> */
	static const uint32_t kSids[4] = { 0x1003u, 0x1083u, 0x1043u, 0x1063u };
	uint32_t idr0, idr1, count, banks, pages, bank, cb_off;

	if (g_frpc.smmu_ok) {
		return true;
	}
	if (g_frpc.smmu_va == 0) {
		g_frpc.smmu_va = ml_io_map(RW_APPS_SMMU_PHYS, RW_APPS_SMMU_SIZE);
		if (g_frpc.smmu_va == 0) {
			sensors_say("sensors: FastRPC SMMU map failed\n");
			return false;
		}
	}

	lck_mtx_lock(&redwood_smmu_lock);
	idr0 = smmu_rd32(g_frpc.smmu_va + RW_SMMU_IDR0);
	idr1 = smmu_rd32(g_frpc.smmu_va + RW_SMMU_IDR1);
	count = idr0 & 0xFFu;
	banks = idr1 & 0xFFu;
	pages = 1u << (((idr1 >> 28) & 7u) + 1u);
	if (count > 128u) {
		count = 128u;
	}
	if ((idr1 >> 31) != 0u || banks < 2u || pages > 128u ||
	    (uint64_t)(pages + banks) * 0x1000ULL > RW_APPS_SMMU_SIZE) {
		lck_mtx_unlock(&redwood_smmu_lock);
		sensors_say("sensors: FastRPC unsupported SMMU geometry (%#x/%#x)\n", idr0, idr1);
		return false;
	}

	bank = banks - 1u;
	cb_off = (pages + bank) * 0x1000u;
	if ((smmu_rd32(g_frpc.smmu_va + cb_off) & 1u) != 0u) {
		lck_mtx_unlock(&redwood_smmu_lock);
		sensors_say("sensors: FastRPC SMMU last CB[%u] translating; refusing\n", bank);
		return false;
	}
	if (smmu_rd32(g_frpc.smmu_va + cb_off) != 0u ||
	    smmu_rd32(g_frpc.smmu_va + RW_SMMU_CBAR(bank)) != 0x10000u ||
	    smmu_rd32(g_frpc.smmu_va + RW_SMMU_CBA2R(bank)) != 1u) {
		smmu_wr32(g_frpc.smmu_va + cb_off, 0u);
		smmu_wr32(g_frpc.smmu_va + RW_SMMU_CBA2R(bank), 1u);
		smmu_wr32(g_frpc.smmu_va + RW_SMMU_CBAR(bank), 0x10000u);
	}
	if (smmu_rd32(g_frpc.smmu_va + cb_off) != 0u ||
	    smmu_rd32(g_frpc.smmu_va + RW_SMMU_CBA2R(bank)) != 1u ||
	    smmu_rd32(g_frpc.smmu_va + RW_SMMU_CBAR(bank)) != 0x10000u) {
		lck_mtx_unlock(&redwood_smmu_lock);
		sensors_say("sensors: FastRPC SMMU CB[%u] readback mismatch\n", bank);
		return false;
	}

	for (unsigned s = 0u; s < 4u; s++) {
		uint32_t sid = kSids[s];
		uint32_t free_slot = ~0u;
		bool have = false;

		for (uint32_t i = 0u; i < count; i++) {
			uint32_t smr = smmu_rd32(g_frpc.smmu_va + RW_SMMU_SMR(i));
			if ((smr & RW_SMMU_SMR_VALID) == 0u) {
				if (free_slot == ~0u) {
					free_slot = i;
				}
				continue;
			}
			uint32_t s2cr = smmu_rd32(g_frpc.smmu_va + RW_SMMU_S2CR(i));
			uint32_t mask = (smr >> 16) & 0x7FFFu;
			if ((((smr ^ sid) & 0x7FFFu) & ~mask) == 0u) {
				if (((s2cr >> 16) & 3u) == 0u && (s2cr & 0xFFu) == bank) {
					have = true;
					break;
				}
				lck_mtx_unlock(&redwood_smmu_lock);
				sensors_say("sensors: FastRPC SMMU SID %#x already claimed (SMR[%u]=%#x S2CR=%#x)\n",
				    sid, i, smr, s2cr);
				return false;
			}
		}
		if (have) {
			continue;
		}
		if (free_slot == ~0u) {
			lck_mtx_unlock(&redwood_smmu_lock);
			sensors_say("sensors: FastRPC SMMU out of SMR slots for SID %#x\n", sid);
			return false;
		}
		/* Never write 0 back to S2CR (CB0 is QHEE/GPU-protected on SM8750) */
		smmu_wr32(g_frpc.smmu_va + RW_SMMU_S2CR(free_slot), bank);
		if (smmu_rd32(g_frpc.smmu_va + RW_SMMU_S2CR(free_slot)) != bank) {
			lck_mtx_unlock(&redwood_smmu_lock);
			sensors_say("sensors: FastRPC SMMU S2CR[%u] write rejected\n", free_slot);
			return false;
		}
		smmu_wr32(g_frpc.smmu_va + RW_SMMU_SMR(free_slot), RW_SMMU_SMR_VALID | sid);
		if (smmu_rd32(g_frpc.smmu_va + RW_SMMU_SMR(free_slot)) != (RW_SMMU_SMR_VALID | sid)) {
			smmu_wr32(g_frpc.smmu_va + RW_SMMU_SMR(free_slot), 0u);
			lck_mtx_unlock(&redwood_smmu_lock);
			sensors_say("sensors: FastRPC SMMU SMR[%u] write rejected\n", free_slot);
			return false;
		}
	}
	lck_mtx_unlock(&redwood_smmu_lock);
	g_frpc.smmu_ok = true;
	return true;
}

static bool
sensors_dma_setup(void)
{
	uint64_t low = 0ULL;
	uint32_t mb = 128u;
	uint64_t pa;

	if (g_frpc.dma_va != 0) {
		return true;
	}
	if (!PE_parse_boot_argn("lowdma", &low, sizeof(low)) || low == 0ULL) {
		return false;
	}
	(void)PE_parse_boot_argn("lowdma_mb", &mb, sizeof(mb));
	if (mb < 4u || mb > 1024u || low + ((uint64_t)mb << 20) > 0x100000000ULL) {
		return false;
	}
	pa = (low + RW_FRPC_LOWDMA_OFF + (uint64_t)PAGE_MASK) & ~(uint64_t)PAGE_MASK;
	if (pa + (uint64_t)RW_FRPC_LOWDMA_SPAN > low + 0x200000ULL || pa + (uint64_t)RW_FRPC_LOWDMA_SPAN > 0x100000000ULL) {
		return false;
	}
	g_frpc.dma_va = ml_io_map_wcomb((vm_offset_t)pa, RW_FRPC_LOWDMA_SPAN);
	if (g_frpc.dma_va == 0) {
		return false;
	}
	g_frpc.dma_pa = pa;

	g_frpc.slot[0].pa = pa + RW_FRPC_SLOT0_OFF;
	g_frpc.slot[0].va = g_frpc.dma_va + RW_FRPC_SLOT0_OFF;
	g_frpc.slot[0].dma_cap = 0x10000u;
	g_frpc.slot[0].stage = g_frpc_stage0;
	g_frpc.slot[0].stage_cap = sizeof(g_frpc_stage0);

	g_frpc.slot[1].pa = pa + RW_FRPC_SLOT1_OFF;
	g_frpc.slot[1].va = g_frpc.dma_va + RW_FRPC_SLOT1_OFF;
	g_frpc.slot[1].dma_cap = 0x20000u;
	g_frpc.slot[1].stage = g_frpc_stage1;
	g_frpc.slot[1].stage_cap = sizeof(g_frpc_stage1);
	return true;
}

/* FastRPC GLINK RX callback (runs in redwood_adsp.c link_thread: never sleep!). */
static void
sensors_fastrpc_rx(const uint8_t *data, uint32_t length)
{
	uint64_t ctx;
	int32_t retval;

	if (g_sns.quiesced || data == NULL || length < 12u) {
		return;
	}
	ctx = rd_le64(data + 0u);
	retval = (int32_t)rd_le32(data + 8u);

	if (ctx == RW_FRPC_PD_NOTIFY_CTX) {
		lck_mtx_lock(&frpc_lock);
		g_frpc.rx_pd_notify++;
		lck_mtx_unlock(&frpc_lock);
		return;
	}

	lck_mtx_lock(&frpc_lock);
	g_frpc.rx_rsp++;
	bool matched = false;
	for (unsigned i = 0u; i < 2u; i++) {
		if (g_frpc.slot[i].in_use && g_frpc.slot[i].ctx == ctx) {
			g_frpc.slot[i].retval = retval;
			g_frpc.slot[i].done = true;
			wakeup(&g_frpc.slot[i]);
			matched = true;
			break;
		}
	}
	if (!matched) {
		g_frpc.rx_unmatched++;
	}
	lck_mtx_unlock(&frpc_lock);
}

/*
 * Blocking FastRPC invoke on slot_idx (0 = control thread, 1 = listener thread).
 * timeout_ms == 0 means wait indefinitely until DSP responds or g_sns.stopping becomes true.
 * Returns 0 on transport success (DSP result stored in *dsp_rc_out), or negative errno on transport fail.
 */
static int
sensors_fastrpc_invoke(unsigned slot_idx, bool kernel_msg, int32_t tid, uint32_t handle,
    uint32_t sc, struct rw_frpc_arg *args, uint32_t nbufs, uint32_t timeout_ms, int32_t *dsp_rc_out)
{
	struct sensors_frpc_slot *sl;
	uint32_t arg_offs[RW_FRPC_MAX_ARGS];
	size_t pkt_sz = 0u;
	uint64_t dma_base, ctx;
	struct rw_frpc_msg msg;
	uint64_t deadline = 0ULL;
	int err;

	if (slot_idx >= 2u || dsp_rc_out == NULL || nbufs > RW_FRPC_MAX_ARGS) {
		return -EINVAL;
	}
	*dsp_rc_out = -1;
	sl = &g_frpc.slot[slot_idx];
	if (sl->va == 0 || sl->stage == NULL) {
		return -ENXIO;
	}

	dma_base = (RW_FRPC_DMA_SID << 32) | sl->pa;
	memset(arg_offs, 0, sizeof(arg_offs));
	if (rw_frpc_pack_invoke_buf(sc, args, nbufs, sl->stage, sl->stage_cap, dma_base,
	    arg_offs, &pkt_sz) != 0 || pkt_sz > sl->dma_cap) {
		return -EINVAL;
	}

	/* Copy packed metadata + inline inbufs into Device-GRE DMA slot */
	frpc_copy_to_io(sl->va, sl->stage, pkt_sz);

	lck_mtx_lock(&frpc_lock);
	uint32_t seq = ++g_frpc.seq;
	if (seq == 0u) {
		seq = ++g_frpc.seq;
	}
	ctx = ((uint64_t)seq << 16) | ((uint64_t)(slot_idx + 1u) << 8) | (uint64_t)RW_FRPC_SENSORS_PD;
	sl->ctx = ctx;
	sl->done = false;
	sl->retval = -1;
	sl->in_use = true;
	lck_mtx_unlock(&frpc_lock);

	memset(&msg, 0, sizeof(msg));
	msg.client_id = kernel_msg ? 0 : RW_FRPC_CLIENT_ID;
	msg.tid = tid;
	msg.ctx = ctx;
	msg.handle = handle;
	msg.sc = sc;
	msg.addr = dma_base;
	msg.size = pkt_sz;

	err = redwood_adsp_fastrpc_send(&msg, (uint32_t)sizeof(msg));
	if (err != 0) {
		lck_mtx_lock(&frpc_lock);
		sl->in_use = false;
		lck_mtx_unlock(&frpc_lock);
		return -err;
	}

	if (timeout_ms != 0u) {
		deadline = sensors_now_ms() + (uint64_t)timeout_ms;
	}
	lck_mtx_lock(&frpc_lock);
	while (!sl->done && !g_sns.stopping) {
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 50 * NSEC_PER_MSEC };
		if (timeout_ms != 0u && sensors_now_ms() >= deadline) {
			break;
		}
		msleep(sl, &frpc_lock, PZERO, "nx789j-frpc", &ts);
	}
	bool done = sl->done;
	int32_t rc = sl->retval;
	sl->in_use = false;
	lck_mtx_unlock(&frpc_lock);

	if (!done) {
		return g_sns.stopping ? -EINTR : -ETIMEDOUT;
	}
	*dsp_rc_out = rc;

	/* Copy outbufs back from Device-GRE DMA slot if any */
	if (RW_FRPC_SC_OUTBUFS(sc) > 0u) {
		frpc_copy_from_io(sl->stage, sl->va, pkt_sz);
		if (!rw_frpc_unpack_invoke_buf(sc, args, nbufs, sl->stage, sl->stage_cap, arg_offs)) {
			return -EIO;
		}
	}
	return 0;
}

static void
sensors_fastrpc_listener_thread(__unused void *param, __unused wait_result_t wres)
{
	uint32_t l_handle = RW_FRPC_LISTENER1_HANDLE;
	uint32_t mid_next2 = 6u;
	uint32_t mid_getin = 7u;
	bool use_dom = true;
	int32_t dsp_rc = -1;
	int trc;

	/* 1. Try domain API adsp_listener1_init2 (handle 7, mid 5), fallback to adsp_listener_init2 (3, 3) */
	trc = sensors_fastrpc_invoke(1u, false, RW_FRPC_TID_LISTENER, RW_FRPC_LISTENER1_HANDLE,
	    RW_FRPC_SCALARS(5u, 0u, 0u), NULL, 0u, 3000u, &dsp_rc);
	if (trc == 0 && ((uint32_t)dsp_rc == RW_DSP_AEE_ENOSUCHMOD || (uint32_t)dsp_rc == RW_DSP_AEE_ERPC)) {
		use_dom = false;
		l_handle = RW_FRPC_LISTENER_HANDLE;
		mid_next2 = 4u;
		mid_getin = 5u;
		trc = sensors_fastrpc_invoke(1u, false, RW_FRPC_TID_LISTENER, RW_FRPC_LISTENER_HANDLE,
		    RW_FRPC_SCALARS(3u, 0u, 0u), NULL, 0u, 3000u, &dsp_rc);
	}

	lck_mtx_lock(&frpc_lock);
	g_frpc.init2_rc = (trc == 0) ? dsp_rc : trc;
	g_frpc.domain_api = use_dom;
	if (trc != 0 || dsp_rc != 0) {
		g_frpc.listener_running = false;
		g_frpc.listener_ready = true;
		wakeup(&g_frpc);
		lck_mtx_unlock(&frpc_lock);
		sensors_say("sensors: FastRPC listener init2 failed (trc=%d dsp=%#x dom=%u)\n",
		    trc, (unsigned)dsp_rc, use_dom ? 1u : 0u);
		thread_terminate(current_thread());
	}
	g_frpc.listener_ready = true;
	wakeup(&g_frpc);
	lck_mtx_unlock(&frpc_lock);

	/* 2. Reverse-RPC service loop (adsp_listener[1]_next2 -> dispatch -> loop) */
	uint32_t prev_ctx = 0u;
	int32_t prev_res = 0;
	size_t prev_out_len = 0u;

	while (!g_sns.stopping) {
		uint8_t prim_in[16];
		uint8_t prim_out[16];
		struct rw_frpc_arg a[4];
		uint32_t next_ctx, rev_handle, rev_sc, req_len;

		wr_le32(prim_in +  0u, prev_ctx);
		wr_le32(prim_in +  4u, (uint32_t)prev_res);
		wr_le32(prim_in +  8u, (uint32_t)prev_out_len);
		wr_le32(prim_in + 12u, (uint32_t)sizeof(g_frpc_inbuf));

		a[0].ptr = prim_in;
		a[0].len = sizeof(prim_in);
		a[1].ptr = (prev_out_len > 0u) ? (void *)g_frpc_outbuf : NULL;
		a[1].len = prev_out_len;
		a[2].ptr = prim_out;
		a[2].len = sizeof(prim_out);
		a[3].ptr = g_frpc_inbuf;
		a[3].len = sizeof(g_frpc_inbuf);

		trc = sensors_fastrpc_invoke(1u, false, RW_FRPC_TID_LISTENER, l_handle,
		    RW_FRPC_SCALARS(mid_next2, 2u, 2u), a, 4u, 0u, &dsp_rc);
		if (g_sns.stopping || trc != 0) {
			g_frpc.exit_trc = trc;
			g_frpc.exit_dsp = dsp_rc;
			break;
		}
		if (dsp_rc != 0) {
			if (dsp_rc == 46) {     /* AEE_EINTERRUPTED: retry with reset ctx */
				prev_ctx = 0u;
				prev_res = -1;
				prev_out_len = 0u;
				continue;
			}
			g_frpc.exit_trc = trc;
			g_frpc.exit_dsp = dsp_rc;
			if ((uint32_t)dsp_rc == RW_DSP_AEE_EBADSTATE) {
				break;
			}
			/* One retry reporting error back, else exit (matches listener_android.c) */
			prev_res = dsp_rc;
			prev_out_len = 0u;
			break;
		}

		next_ctx = rd_le32(prim_out + 0u);
		rev_handle = rd_le32(prim_out + 4u);
		rev_sc = rd_le32(prim_out + 8u);
		req_len = rd_le32(prim_out + 12u);

		if (req_len > sizeof(g_frpc_inbuf)) {
			/* Overflow > 32 KiB static buffer: report ENOMEMORY safely without OOB */
			g_frpc.overflow_cnt++;
			prev_ctx = next_ctx;
			prev_res = RW_AEE_ENOMEMORY;
			prev_out_len = 0u;
			continue;
		}
		(void)mid_getin;

		size_t out_len = 0u;
		int drc = rw_frpc_dispatch_rev(&g_regfs, &g_frpc.rev_stats, rev_handle, rev_sc,
		    g_frpc_inbuf, (req_len > 0u) ? (size_t)req_len : sizeof(g_frpc_inbuf),
		    g_frpc_outbuf, sizeof(g_frpc_outbuf), &out_len);

		prev_ctx = next_ctx;
		prev_res = drc;
		prev_out_len = out_len;
	}

	lck_mtx_lock(&frpc_lock);
	g_frpc.listener_running = false;
	wakeup(&g_frpc);
	lck_mtx_unlock(&frpc_lock);
	thread_terminate(current_thread());
}

static bool
sensors_fastrpc_register_default_listener(void)
{
	static const char kDomUri[] =
	    "file:///libadsp_default_listener1_skel.so?adsp_default_listener1_skel_handle_invoke&_modver=1.0&_dom=adsp";
	static const char kLegName[] = "adsp_default_listener";
	uint8_t pin[8], pout[8];
	char dlerr[128];
	struct rw_frpc_arg a[4];
	int32_t dsp_rc = -1;
	int trc;

	if (g_frpc.domain_api) {
		uint32_t ulen = (uint32_t)sizeof(kDomUri);
		wr_le32(pin + 0u, ulen);
		wr_le32(pin + 4u, (uint32_t)sizeof(dlerr));
		memset(pout, 0, sizeof(pout));
		memset(dlerr, 0, sizeof(dlerr));

		a[0].ptr = pin;   a[0].len = sizeof(pin);
		a[1].ptr = (void *)(uintptr_t)kDomUri; a[1].len = ulen;
		a[2].ptr = pout;  a[2].len = sizeof(pout);
		a[3].ptr = dlerr; a[3].len = sizeof(dlerr);

		trc = sensors_fastrpc_invoke(0u, false, RW_FRPC_TID_CTRL, RW_FRPC_REMOTECTL1_HANDLE,
		    RW_FRPC_SCALARS(2u, 2u, 2u), a, 4u, 4000u, &dsp_rc);
		if (trc == 0 && dsp_rc == 0) {
			uint32_t lh = rd_le32(pout + 0u);
			int32_t dl_err = (int32_t)rd_le32(pout + 4u);
			if (dl_err == 0 && lh != 0u) {
				trc = sensors_fastrpc_invoke(0u, false, RW_FRPC_TID_CTRL, lh,
				    RW_FRPC_SCALARS(2u, 0u, 0u), NULL, 0u, 4000u, &dsp_rc);
				g_frpc.reg_rc = (trc == 0) ? dsp_rc : trc;
				if (trc == 0 && dsp_rc == 0) {
					return true;
				}
			} else {
				g_frpc.reg_rc = dl_err ? dl_err : -ENOENT;
			}
		} else {
			g_frpc.reg_rc = (trc == 0) ? dsp_rc : trc;
		}
	}

	/* Fallback: non-domain remotectl_open("adsp_default_listener") + register(mid=0) */
	{
		uint32_t nlen = (uint32_t)sizeof(kLegName);
		wr_le32(pin + 0u, nlen);
		wr_le32(pin + 4u, (uint32_t)sizeof(dlerr));
		memset(pout, 0, sizeof(pout));
		memset(dlerr, 0, sizeof(dlerr));

		a[0].ptr = pin;   a[0].len = sizeof(pin);
		a[1].ptr = (void *)(uintptr_t)kLegName; a[1].len = nlen;
		a[2].ptr = pout;  a[2].len = sizeof(pout);
		a[3].ptr = dlerr; a[3].len = sizeof(dlerr);

		trc = sensors_fastrpc_invoke(0u, false, RW_FRPC_TID_CTRL, RW_FRPC_REMOTECTL_HANDLE,
		    RW_FRPC_SCALARS(0u, 2u, 2u), a, 4u, 4000u, &dsp_rc);
		if (trc == 0 && dsp_rc == 0) {
			uint32_t lh = rd_le32(pout + 0u);
			int32_t dl_err = (int32_t)rd_le32(pout + 4u);
			if (dl_err == 0 && lh != 0u) {
				trc = sensors_fastrpc_invoke(0u, false, RW_FRPC_TID_CTRL, lh,
				    RW_FRPC_SCALARS(0u, 0u, 0u), NULL, 0u, 4000u, &dsp_rc);
				g_frpc.reg_rc = (trc == 0) ? dsp_rc : trc;
				return (trc == 0 && dsp_rc == 0);
			}
			g_frpc.reg_rc = dl_err ? dl_err : -ENOENT;
		} else {
			g_frpc.reg_rc = (trc == 0) ? dsp_rc : trc;
		}
	}
	return false;
}

static void
sensors_fastrpc_start(void)
{
	uint32_t rpc_en = 1u;
	uint64_t deadline;
	int32_t cid = RW_FRPC_CLIENT_ID;
	int32_t dsp_rc = -1;
	struct rw_frpc_arg a[1];
	thread_t lthread;
	int trc;

	if (PE_parse_boot_argn("nx789j_sensors_rpc", &rpc_en, sizeof(rpc_en)) && rpc_en == 0u) {
		rw_copy_str(g_frpc.state, "off", sizeof(g_frpc.state));
		return;
	}
	g_frpc.enabled = true;
	rw_copy_str(g_frpc.state, "init", sizeof(g_frpc.state));

	/* 1. Wait up to 3 s for GLINK channel "fastrpcglink-apps-dsp" */
	deadline = sensors_now_ms() + 3000ULL;
	while (!g_sns.stopping && !redwood_adsp_fastrpc_is_open() && sensors_now_ms() < deadline) {
		lck_mtx_lock(&frpc_lock);
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 50 * NSEC_PER_MSEC };
		msleep(&g_frpc, &frpc_lock, PZERO, "nx789j-frpc-ch", &ts);
		lck_mtx_unlock(&frpc_lock);
	}
	if (g_sns.stopping || !redwood_adsp_fastrpc_is_open()) {
		rw_copy_str(g_frpc.state, "no_ch", sizeof(g_frpc.state));
		sensors_say("sensors: FastRPC GLINK channel fastrpcglink-apps-dsp not open; skipping\n");
		return;
	}

	/* 2. Mount persist ext4 read-only via UFS + build virtual registry VFS */
	bool ext4_ok = rw_ext4_mount(&g_ext4, sensors_persist_ufs_read, NULL);
	rw_regfs_init(&g_regfs, ext4_ok ? &g_ext4 : NULL);

	/* 3. Map <4 GiB lowdma slot & configure APPS SMMU bypass for compute-cb@3 */
	if (!sensors_dma_setup()) {
		rw_copy_str(g_frpc.state, "no_dma", sizeof(g_frpc.state));
		sensors_say("sensors: FastRPC lowdma setup failed; skipping\n");
		return;
	}
	if (!sensors_smmu_setup_bypass()) {
		rw_copy_str(g_frpc.state, "no_smmu", sizeof(g_frpc.state));
		return;
	}

	/* 4. Attach to SENSORS_PD (2) via FASTRPC_RMID_INIT_ATTACH */
	redwood_adsp_fastrpc_set_rx(sensors_fastrpc_rx);
	a[0].ptr = &cid;
	a[0].len = sizeof(cid);
	trc = sensors_fastrpc_invoke(0u, true, RW_FRPC_TID_CTRL, RW_FRPC_INIT_HANDLE,
	    RW_FRPC_SCALARS(RW_FRPC_RMID_INIT_ATTACH, 1u, 0u), a, 1u, 5000u, &dsp_rc);
	g_frpc.attach_rc = (trc == 0) ? dsp_rc : trc;
	if (trc != 0 || dsp_rc != 0) {
		rw_copy_str(g_frpc.state, "att_err", sizeof(g_frpc.state));
		sensors_say("sensors: FastRPC INIT_ATTACH(SENSORS_PD) failed (trc=%d dsp=%#x)\n",
		    trc, (unsigned)dsp_rc);
		return;
	}
	g_frpc.attached = true;

	/* 5. Launch reverse-RPC listener thread BEFORE registering default listener */
	lck_mtx_lock(&frpc_lock);
	g_frpc.listener_ready = false;
	g_frpc.listener_running = true;
	lck_mtx_unlock(&frpc_lock);
	if (kernel_thread_start(sensors_fastrpc_listener_thread, NULL, &lthread) == KERN_SUCCESS) {
		thread_deallocate(lthread);
	} else {
		lck_mtx_lock(&frpc_lock);
		g_frpc.listener_running = false;
		lck_mtx_unlock(&frpc_lock);
		rw_copy_str(g_frpc.state, "thr_err", sizeof(g_frpc.state));
		return;
	}

	deadline = sensors_now_ms() + 3500ULL;
	lck_mtx_lock(&frpc_lock);
	while (!g_sns.stopping && !g_frpc.listener_ready && sensors_now_ms() < deadline) {
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 25 * NSEC_PER_MSEC };
		msleep(&g_frpc, &frpc_lock, PZERO, "nx789j-frpc-i2", &ts);
	}
	bool l_ok = g_frpc.listener_running;
	lck_mtx_unlock(&frpc_lock);
	if (!l_ok || g_sns.stopping) {
		rw_copy_str(g_frpc.state, "i2_err", sizeof(g_frpc.state));
		return;
	}

	/* 6. Register as default listener for sensorspd */
	if (sensors_fastrpc_register_default_listener()) {
		g_frpc.registered = true;
		rw_copy_str(g_frpc.state, "running", sizeof(g_frpc.state));
		sensors_say("sensors: FastRPC sensorspd active (dom=%u, ext4=%u, json=%u, reg_files=%u, dma=%#llx)\n",
		    g_frpc.domain_api ? 1u : 0u, ext4_ok ? 1u : 0u, g_regfs.json_count,
		    g_regfs.persist_reg_files, (unsigned long long)g_frpc.dma_pa);
	} else {
		rw_copy_str(g_frpc.state, "reg_err", sizeof(g_frpc.state));
		sensors_say("sensors: FastRPC default_listener register failed (rc=%#x, rev=%u)\n",
		    (unsigned)g_frpc.reg_rc, g_frpc.rev_stats.rev_total);
	}
}

static void
sensors_fastrpc_stop(void)
{
	if (g_frpc.attached && !g_sns.quiesced && redwood_adsp_fastrpc_is_open()) {
		int32_t cid = RW_FRPC_CLIENT_ID;
		int32_t dsp_rc = 0;
		struct rw_frpc_arg a[1] = { { .ptr = &cid, .len = sizeof(cid) } };
		/* Best-effort 200 ms PD release so ADSP cleans up sensorspd listener state */
		(void)sensors_fastrpc_invoke(0u, true, RW_FRPC_TID_CTRL, RW_FRPC_INIT_HANDLE,
		    RW_FRPC_SCALARS(RW_FRPC_RMID_INIT_RELEASE, 1u, 0u), a, 1u, 200u, &dsp_rc);
		g_frpc.attached = false;
	}
	lck_mtx_lock(&frpc_lock);
	wakeup(&g_frpc.slot[0]);
	wakeup(&g_frpc.slot[1]);
	wakeup(&g_frpc);
	uint64_t deadline = sensors_now_ms() + 300ULL;
	while (g_frpc.listener_running && sensors_now_ms() < deadline) {
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 10 * NSEC_PER_MSEC };
		msleep(&g_frpc, &frpc_lock, PZERO, "nx789j-frpc-end", &ts);
	}
	if (g_frpc.enabled) {
		rw_copy_str(g_frpc.state, "stopped", sizeof(g_frpc.state));
	}
	lck_mtx_unlock(&frpc_lock);
	redwood_adsp_fastrpc_set_rx(NULL);
}

/* ---- Asynchronous worker thread (zero boot-path blocking) ---- */

static unsigned
sensors_count_discovered(void)
{
	unsigned n = 0u;

	lck_mtx_lock(&sensors_lock);
	for (unsigned i = 0u; i < RW_SENSOR_COUNT; i++) {
		if (g_sns.slots[i].discovered) {
			n++;
		}
	}
	lck_mtx_unlock(&sensors_lock);
	return n;
}

static void
sensors_worker_thread(__unused void *param, __unused wait_result_t wres)
{
	uint32_t node = 0u, port = 0u;

	/* Bring up FastRPC sensorspd reverse-RPC registry loader first (async, zero boot delay) */
	sensors_fastrpc_start();

	/* Wait up to 15 s for QRTR service 400 (SNS_CLIENT_SVC) without blocking boot */
	{
		uint64_t deadline = sensors_now_ms() + 15000ULL;
		while (!g_sns.stopping && sensors_now_ms() < deadline) {
			if (redwood_adsp_qrtr_find(RW_SSC_QRTR_SERVICE, &node, &port)) {
				break;
			}
			lck_mtx_lock(&sensors_lock);
			if (g_sns.svc_online && g_sns.svc_node != 0u) {
				node = g_sns.svc_node;
				port = g_sns.svc_port;
				lck_mtx_unlock(&sensors_lock);
				break;
			}
			if (!g_sns.stopping) {
				struct timespec ts = { .tv_sec = 0, .tv_nsec = 100 * NSEC_PER_MSEC };
				msleep(&g_sns, &sensors_lock, PZERO, "nx789j-sns-svc", &ts);
			}
			lck_mtx_unlock(&sensors_lock);
		}
	}
	if (g_sns.stopping || node == 0u) {
		sensors_fastrpc_stop();
		lck_mtx_lock(&sensors_lock);
		strlcpy(g_sns.state, g_sns.stopping ? "stopped" : "no_svc400", sizeof(g_sns.state));
		g_sns.worker_running = false;
		lck_mtx_unlock(&sensors_lock);
		if (!g_sns.stopping) {
			sensors_say("sensors: QRTR service 400 not observed within 15 s; idling\n");
		}
		thread_terminate(current_thread());
	}

	lck_mtx_lock(&sensors_lock);
	g_sns.svc_online = true;
	g_sns.svc_node = node;
	g_sns.svc_port = port;
	lck_mtx_unlock(&sensors_lock);

	redwood_adsp_qrtr_set_rx(RW_SSC_QRTR_LOCAL_PORT, sensors_qrtr_rx);

	/*
	 * Give FastRPC sensorspd a brief settle window (up to 2.5 s) so the cached ext4
	 * registry burst completes before the initial SUID_LOOKUP pass, then keep watching
	 * asynchronously via register_updates=true and gentle 2 s retries for up to 60 s
	 * (matching upstream piano-sensors-wait TIMEOUT=60).
	 */
	if (g_frpc.registered) {
		uint64_t settle_end = sensors_now_ms() + 2500ULL;
		uint32_t last_rev = g_frpc.rev_stats.rev_total;
		uint32_t quiet_ticks = 0u;

		while (!g_sns.stopping && sensors_now_ms() < settle_end) {
			lck_mtx_lock(&sensors_lock);
			if (!g_sns.stopping) {
				struct timespec ts = { .tv_sec = 0, .tv_nsec = 150 * NSEC_PER_MSEC };
				msleep(&g_sns, &sensors_lock, PZERO, "nx789j-sns-stl", &ts);
			}
			lck_mtx_unlock(&sensors_lock);
			uint32_t cur_rev = g_frpc.rev_stats.rev_total;
			if (cur_rev > 0u && cur_rev == last_rev) {
				if (++quiet_ticks >= 2u) {
					break;
				}
			} else {
				last_rev = cur_rev;
				quiet_ticks = 0u;
			}
		}
	}

	uint64_t probe_deadline = sensors_now_ms() + 60000ULL;
	uint64_t summary_fallback_deadline = sensors_now_ms() + 10000ULL;
	uint64_t last_probe_ms = sensors_now_ms();
	sensors_run_stage1(true, true);

	/* Stage 2 supervisory loop: dynamic sysctl gating + screen-off zero-power auto-unsubscribe */
	while (!g_sns.stopping) {
		bool dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
		uint32_t live_dbv = 0u;
		uint32_t en, active, want, target_hz, applied_hz;
		uint32_t want_accel_batch_us = 0u, applied_accel_batch_us = 0u, want_als_batch_us = 0u;
		uint32_t mag_hz = 0u, mag_applied_hz = 0u;
		bool gyro_sub = false, want_gyro = false, gyro_stale = false, mag_stale = false, prox_stale = false;
		bool stage1_summary_due = false;
		uint32_t gyro_hz = RW_SENSOR_GYRO_HZ_DEFAULT, gyro_applied_hz = 0u;
		bool do_bl = false, need_attr = false, reg_ok = false, need_mseq_sync = false;
		uint32_t bl_mn = 0u, bl_mseq = 0u;
		bool svc_ok;
		unsigned found = sensors_count_discovered();

		bool auto_promoted = false;
		uint32_t auto_mask = 0u;
		uint32_t ctl_seq_snap = 0u;

		/* Sample live OLED DBV & optional CoreBrightness initial handoff seq outside sensors_lock */
		uint32_t live_mseq = 0u;
		bool sampled_mseq = false;
		if (!dark) {
			if (MiniAppleARMBacklightGetCurrentDBV != NULL) {
				live_dbv = MiniAppleARMBacklightGetCurrentDBV();
			} else if (hakios_dada_panel_get_brightness != NULL) {
				live_dbv = hakios_dada_panel_get_brightness();
			}
			if (MiniAppleARMBacklightGetManualSeq != NULL && !g_sns.bl_cb_handoff_done &&
			    (g_sns.enable_mask & RW_SENSOR_EN_AUTO_BL) != 0u) {
				live_mseq = MiniAppleARMBacklightGetManualSeq();
				sampled_mseq = true;
			}
		}

		lck_mtx_lock(&sensors_lock);
		ctl_seq_snap = g_sns.ctl_seq;
		g_sns.cur_panel_dbv = live_dbv;
		if (dark && !g_sns.panel_dark) {
			rw_als_filter_init(&g_sns.als_filter);
			g_sns.als_dev_pushed_valid = false;
			g_sns.pending_bl_update = false;
			g_sns.als_ramp_active = false;
			g_sns.bl_manual_seq_valid = false;
			if (g_sns.prox_client_refs > 0u && !g_sns.prox_wake_dark) {
				/* Release bright-only pocket prox refs immediately on dark standby (keep call wake_dark=1). */
				g_sns.prox_client_refs = 0u;
			}
		} else if (!dark && g_sns.panel_dark) {
			g_sns.bright_since_ms = sensors_now_ms();
			g_sns.als_dev_pushed_valid = false;
			if ((g_sns.enable_mask & RW_SENSOR_EN_AUTO_BL) != 0u) {
				g_sns.bl_sync_manual_seq = true;
			}
		}
		if (!dark && sampled_mseq && !g_sns.bl_cb_handoff_done &&
		    g_sns.bl_manual_seq_valid && g_sns.bl_manual_seq == 0u && live_mseq > 0u) {
			/* Absorb CoreBrightness's initial cold-boot brightness commit cleanly (0 double-jump). */
			uint64_t h_ms = sensors_now_ms();
			g_sns.bl_manual_seq = live_mseq;
			g_sns.bl_cb_handoff_done = true;
			g_sns.bright_since_ms = h_ms;
			g_sns.pending_bl_update = false;
			g_sns.als_ramp_active = false;
			rw_als_filter_init(&g_sns.als_filter);
			if (g_sns.als_valid && live_dbv > 0u) {
				rw_als_filter_seed_baseline(&g_sns.als_filter, g_sns.als_lux_milli, live_dbv, h_ms);
			}
		}
		g_sns.panel_dark = dark;
		auto_mask = rw_sensors_default_enable_mask(g_sns.boot_mode, found,
		    g_sns.enable_user_override, g_sns.enable_mask);
		if (auto_mask != g_sns.enable_mask) {
			g_sns.enable_mask = auto_mask;
			if ((auto_mask & RW_SENSOR_EN_AUTO_BL) != 0u) {
				g_sns.bl_sync_manual_seq = true;
			}
			if (!g_sns.stage2_auto_logged) {
				g_sns.stage2_auto_logged = true;
				auto_promoted = true;
			}
		}
		en = g_sns.enable_mask;
		active = g_sns.active_sub_mask;
		applied_hz = g_sns.applied_accel_hz;
		applied_accel_batch_us = g_sns.applied_accel_batch_us;
		svc_ok = g_sns.svc_online;
		reg_ok = g_sns.registry_found;
		need_attr = !dark && (g_sns.need_attr_probe || sensors_missing_attr_mask_locked() != 0u);
		if (!g_sns.stage1_summary_logged && sensors_now_ms() >= summary_fallback_deadline) {
			stage1_summary_due = true;
		}
		if (!dark && (en & RW_SENSOR_EN_AUTO_BL) != 0u &&
		    (g_sns.bl_sync_manual_seq || !g_sns.bl_manual_seq_valid)) {
			need_mseq_sync = true;
			g_sns.bl_sync_manual_seq = false;
		}
		{
			uint64_t now_ms_w = sensors_now_ms();
			if (g_sns.gyro_client_refs > 0u && now_ms_w > g_sns.gyro_last_poll_ms + 3000ULL) {
				g_sns.gyro_client_refs = 0u;
				g_sns.gyro_target_hz = 0u;
				gyro_stale = true;
			}
			if (g_sns.mag_client_refs > 0u && now_ms_w > g_sns.mag_last_poll_ms + 3000ULL) {
				g_sns.mag_client_refs = 0u;
				g_sns.mag_target_hz = 0u;
				mag_stale = true;
			}
			if (g_sns.accel_client_refs > 0u && now_ms_w > g_sns.accel_last_poll_ms + 3000ULL) {
				g_sns.accel_client_refs = 0u;
				g_sns.accel_target_hz = 0u;
			}
			if (g_sns.prox_client_refs > 0u && now_ms_w > g_sns.prox_last_poll_ms + 10000ULL) {
				g_sns.prox_client_refs = 0u;
				g_sns.prox_wake_dark = false;
				prox_stale = true;
			}
			/* Fail-safe watchdog: if inline resampler delivers 0 samples within 2.5 s, fall back cleanly */
			if (!dark && g_sns.applied_accel_rsmp && !g_sns.accel_resampler_unsupported &&
			    (active & RW_SENSOR_EN_ACCEL) != 0u &&
			    now_ms_w > g_sns.accel_rsmp_sub_ms + 2500ULL &&
			    g_sns.slots[RW_SENSOR_ACCEL].samples == g_sns.accel_rsmp_sub_samples) {
				g_sns.accel_resampler_unsupported = true;
				g_sns.accel_rsmp_fallback_cnt++;
				g_sns.applied_accel_hz = 0u;
				applied_hz = 0u;
			}
		}
		target_hz = rw_sensors_effective_accel_hz(g_sns.accel_hz, g_sns.accel_client_refs,
		    g_sns.accel_target_hz);
		want_accel_batch_us = rw_sensors_pick_batch_period_us(RW_SENSOR_ACCEL, target_hz,
		    en, g_sns.accel_client_refs);
		want_als_batch_us = rw_sensors_pick_batch_period_us(RW_SENSOR_ALS, 0u, en, 0u);
		mag_hz = rw_sensors_effective_mag_hz((en & RW_SENSOR_EN_MAG) != 0u, g_sns.mag_client_refs,
		    g_sns.mag_target_hz);
		mag_applied_hz = g_sns.mag_applied_hz;
		want = (dark || !svc_ok) ? 0u : (en & (RW_SENSOR_EN_ACCEL | RW_SENSOR_EN_ALS | RW_SENSOR_EN_MAG));
		if (!dark && svc_ok) {
			if (g_sns.accel_client_refs > 0u) {
				want |= RW_SENSOR_EN_ACCEL;
			}
			if (g_sns.mag_client_refs > 0u) {
				want |= RW_SENSOR_EN_MAG;
			}
		}
		if (rw_sensors_want_prox(dark, svc_ok, (en & RW_SENSOR_EN_PROX) != 0u,
		    g_sns.prox_client_refs, g_sns.prox_wake_dark)) {
			want |= RW_SENSOR_EN_PROX;
		}
		gyro_sub = g_sns.slots[RW_SENSOR_GYRO].subscribed;
		gyro_hz = g_sns.gyro_target_hz ? g_sns.gyro_target_hz : RW_SENSOR_GYRO_HZ_DEFAULT;
		gyro_applied_hz = g_sns.gyro_applied_hz;
		want_gyro = (!dark && svc_ok && g_sns.gyro_client_refs > 0u);
		if (!dark && !g_sns.pending_bl_update && !need_mseq_sync &&
		    (en & (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL)) ==
		    (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL) &&
		    g_sns.als_filter.dwell_dir != 0) {
			uint64_t poll_ms = sensors_now_ms();
			uint32_t dwell_mn = 0u;
			if (rw_als_cold_boot_ready(live_dbv, g_sns.bl_manual_seq, g_sns.bl_manual_seq_valid,
			    poll_ms, g_sns.bright_since_ms, g_sns.boot_ms) &&
			    rw_als_filter_poll_dwell(&g_sns.als_filter, live_dbv, poll_ms, &dwell_mn)) {
				g_sns.pending_bl_millinits = dwell_mn;
				g_sns.pending_bl_update = true;
			}
		}
		if (g_sns.pending_bl_update) {
			g_sns.pending_bl_update = false;
			if (!dark && !need_mseq_sync && g_sns.bl_manual_seq_valid && live_dbv > 0u &&
			    (en & (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL)) ==
			    (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL)) {
				if (!g_sns.als_ramp_active) {
					g_sns.als_ramp_cur_mn = rw_als_dbv_to_millinits(live_dbv);
				}
				g_sns.als_ramp_target_mn = g_sns.pending_bl_millinits;
				g_sns.als_ramp_active = true;
			}
		}
		if (g_sns.als_ramp_active) {
			if (!dark && !need_mseq_sync && g_sns.bl_manual_seq_valid &&
			    !g_sns.als_filter.manual_hold &&
			    (en & (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL)) ==
			    (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL)) {
				bl_mn = rw_als_ramp_step_millinits(g_sns.als_ramp_cur_mn, g_sns.als_ramp_target_mn);
				g_sns.als_ramp_cur_mn = bl_mn;
				if (bl_mn == g_sns.als_ramp_target_mn) {
					g_sns.als_ramp_active = false;
				}
				do_bl = true;
				bl_mseq = g_sns.bl_manual_seq;
			} else {
				g_sns.als_ramp_active = false;
			}
		}
		if (!svc_ok) {
			strlcpy(g_sns.state, "svc_down", sizeof(g_sns.state));
		} else if (dark && active == 0u && !gyro_sub &&
		    (en & (RW_SENSOR_EN_ACCEL | RW_SENSOR_EN_ALS | RW_SENSOR_EN_MAG | RW_SENSOR_EN_PROX)) != 0u) {
			strlcpy(g_sns.state, "suspended", sizeof(g_sns.state));
		} else if (active != 0u || gyro_sub) {
			strlcpy(g_sns.state, "streaming", sizeof(g_sns.state));
		} else {
			strlcpy(g_sns.state, "ready", sizeof(g_sns.state));
		}
		lck_mtx_unlock(&sensors_lock);

		if (need_mseq_sync) {
			uint32_t mseq = (MiniAppleARMBacklightGetManualSeq != NULL) ?
			    MiniAppleARMBacklightGetManualSeq() : 0u;
			lck_mtx_lock(&sensors_lock);
			if (!g_sns.panel_dark && (g_sns.enable_mask & RW_SENSOR_EN_AUTO_BL) != 0u) {
				g_sns.bl_manual_seq = mseq;
				g_sns.bl_manual_seq_valid = true;
				if (mseq > 0u) {
					g_sns.bl_cb_handoff_done = true;
				}
			}
			lck_mtx_unlock(&sensors_lock);
		}

		if (auto_promoted) {
			sensors_say("sensors: Stage 2 auto-enabled (en=%#x, found=%u/5, panel-off zero-power armed)\n",
			    auto_mask, found);
		}

		/* Async SUID_EVENT arrived via register_updates=true -> fetch attributes now */
		if (need_attr && svc_ok) {
			found = sensors_fetch_missing_attrs();
			sensors_log_stage1_summary(found, false);
		} else if (stage1_summary_due) {
			sensors_log_stage1_summary(found, true);
		}

		/* Gentle background re-probe (2 s cadence up to 60 s, or on-demand when en!=0 & found<3) */
		if (svc_ok && !(reg_ok && found >= 3u)) {
			uint64_t now_ms = sensors_now_ms();
			bool in_window = (g_frpc.registered && now_ms < probe_deadline);
			bool user_want = (en != 0u && found < 3u);
			if ((in_window || user_want) && now_ms >= last_probe_ms + 2000ULL) {
				last_probe_ms = now_ms;
				sensors_run_stage1(true, false);
			}
		}

		/* Unsubscribe disabled / screen-off sensors first */
		if ((active & RW_SENSOR_EN_ACCEL) != 0u && (want & RW_SENSOR_EN_ACCEL) == 0u) {
			sensors_unsubscribe_slot(RW_SENSOR_ACCEL, dark ? "panel-off" : "disabled");
		}
		if ((active & RW_SENSOR_EN_ALS) != 0u && (want & RW_SENSOR_EN_ALS) == 0u) {
			sensors_unsubscribe_slot(RW_SENSOR_ALS, dark ? "panel-off" : "disabled");
		}
		if ((active & RW_SENSOR_EN_MAG) != 0u && (want & RW_SENSOR_EN_MAG) == 0u) {
			sensors_unsubscribe_slot(RW_SENSOR_MAG,
			    dark ? "panel-off" : (mag_stale ? "stale-watchdog" : "disabled"));
		}
		if ((active & RW_SENSOR_EN_PROX) != 0u && (want & RW_SENSOR_EN_PROX) == 0u) {
			sensors_unsubscribe_slot(RW_SENSOR_PROX,
			    dark ? "panel-off" : (prox_stale ? "stale-watchdog" : "disabled"));
		}
		if (gyro_sub && !want_gyro) {
			sensors_unsubscribe_slot(RW_SENSOR_GYRO,
			    dark ? "panel-off" : (gyro_stale ? "stale-watchdog" : "idle"));
		}
		if ((want & RW_SENSOR_EN_MAG) == 0u) {
			sensors_rotv_set_sub(false, 0u);
			sensors_cal_set_sub(&g_sns.mag_cal_slot, false);
		}
		if (!want_gyro) {
			sensors_cal_set_sub(&g_sns.gyro_cal_slot, false);
		}

		/* Subscribe newly requested sensors (or reconfigure accel/mag/gyro rate & batching) */
		if ((want & RW_SENSOR_EN_ACCEL) != 0u &&
		    ((active & RW_SENSOR_EN_ACCEL) == 0u || target_hz != applied_hz ||
		     want_accel_batch_us != applied_accel_batch_us)) {
			sensors_subscribe_slot(RW_SENSOR_ACCEL, target_hz, want_accel_batch_us);
		}
		if ((want & RW_SENSOR_EN_ALS) != 0u && (active & RW_SENSOR_EN_ALS) == 0u) {
			sensors_subscribe_slot(RW_SENSOR_ALS, 0u, want_als_batch_us);
		}
		if ((want & RW_SENSOR_EN_MAG) != 0u) {
			sensors_cal_set_sub(&g_sns.mag_cal_slot, true);
			sensors_rotv_set_sub(true, mag_hz ? mag_hz : 50u);
		}
		if ((want & RW_SENSOR_EN_MAG) != 0u &&
		    ((active & RW_SENSOR_EN_MAG) == 0u || mag_hz != mag_applied_hz)) {
			sensors_subscribe_slot(RW_SENSOR_MAG, mag_hz ? mag_hz : 10u, 0u);
		}
		if ((want & RW_SENSOR_EN_PROX) != 0u && (active & RW_SENSOR_EN_PROX) == 0u) {
			sensors_subscribe_slot(RW_SENSOR_PROX, 0u, 0u);
		}
		if (want_gyro) {
			sensors_cal_set_sub(&g_sns.gyro_cal_slot, true);
		}
		if (want_gyro && (!gyro_sub || gyro_hz != gyro_applied_hz)) {
			sensors_subscribe_slot(RW_SENSOR_GYRO, gyro_hz, 0u);
		}

		/* Opt-in ALS -> MiniAppleARMBacklight update (strictly yields full wake cycle on manual/CB write) */
		if (do_bl) {
			if (MiniAppleARMBacklightSetAutoMillinitsEx != NULL) {
				if (MiniAppleARMBacklightSetAutoMillinitsEx(bl_mn, bl_mseq)) {
					lck_mtx_lock(&sensors_lock);
					g_sns.last_bl_millinits = bl_mn;
					g_sns.bl_updates_ok++;
					lck_mtx_unlock(&sensors_lock);
				} else {
					lck_mtx_lock(&sensors_lock);
					rw_als_filter_on_manual_hold(&g_sns.als_filter);
					g_sns.als_ramp_active = false;
					g_sns.bl_updates_yield++;
					lck_mtx_unlock(&sensors_lock);
				}
			} else if (MiniAppleARMBacklightSetAutoMillinits != NULL) {
				if (MiniAppleARMBacklightSetAutoMillinits(bl_mn)) {
					lck_mtx_lock(&sensors_lock);
					g_sns.last_bl_millinits = bl_mn;
					g_sns.bl_updates_ok++;
					lck_mtx_unlock(&sensors_lock);
				} else {
					uint64_t y_ms = sensors_now_ms();
					lck_mtx_lock(&sensors_lock);
					rw_als_filter_on_yield(&g_sns.als_filter, y_ms);
					g_sns.als_ramp_active = false;
					g_sns.bl_updates_yield++;
					lck_mtx_unlock(&sensors_lock);
				}
			}
		}

		/* Sleep: 250 ms active (refs/gyro/ramp/dwell/reprobe), 1000 ms bright steady-idle, 5000 ms dark */
		lck_mtx_lock(&sensors_lock);
		if (!g_sns.stopping && !g_sns.pending_bl_update && g_sns.ctl_seq == ctl_seq_snap) {
			static bool v26_sns_cfg_done;
			static uint32_t v26_coal = 1u;
			if (!v26_sns_cfg_done) {
				v26_sns_cfg_done = true;
				(void)PE_parse_boot_argn("v26_dark_coalesce", &v26_coal, sizeof(v26_coal));
			}
			bool coalesce = (v26_coal != 0u);
			uint32_t any_refs = g_sns.gyro_client_refs + g_sns.mag_client_refs +
			    g_sns.accel_client_refs + g_sns.prox_client_refs;
			bool als_dwell_active = ((g_sns.enable_mask & (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL)) ==
			    (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL)) &&
			    (g_sns.als_filter.dwell_dir != 0 || !g_sns.bl_cb_handoff_done);
			bool reprobe_active = g_sns.need_attr_probe ||
			    !(g_sns.registry_found && found >= 3u);
			uint32_t sleep_ms = rw_sensors_worker_sleep_ms_w16(
			    g_sns.panel_dark, g_sns.active_sub_mask, g_sns.enable_mask,
			    any_refs, g_sns.slots[RW_SENSOR_GYRO].subscribed,
			    g_sns.als_ramp_active, als_dwell_active, reprobe_active, coalesce);
			struct timespec ts = {
				.tv_sec = (sleep_ms >= 1000u) ? (sleep_ms / 1000u) : 0,
				.tv_nsec = (sleep_ms % 1000u) * NSEC_PER_MSEC,
			};
			msleep(&g_sns, &sensors_lock, PZERO, "nx789j-sensors", &ts);
		}
		lck_mtx_unlock(&sensors_lock);
	}

	/* Clean teardown while QRTR/FastRPC GLINK channels are still up */
	sensors_rotv_set_sub(false, 0u);
	sensors_cal_set_sub(&g_sns.mag_cal_slot, false);
	sensors_cal_set_sub(&g_sns.gyro_cal_slot, false);
	sensors_unsubscribe_slot(RW_SENSOR_ACCEL, "shutdown");
	sensors_unsubscribe_slot(RW_SENSOR_GYRO, "shutdown");
	sensors_unsubscribe_slot(RW_SENSOR_ALS, "shutdown");
	sensors_unsubscribe_slot(RW_SENSOR_PROX, "shutdown");
	sensors_unsubscribe_slot(RW_SENSOR_MAG, "shutdown");
	redwood_adsp_qrtr_set_rx(0u, NULL);
	(void)redwood_adsp_qrtr_del_client(RW_SSC_QRTR_LOCAL_PORT);
	sensors_fastrpc_stop();

	lck_mtx_lock(&sensors_lock);
	strlcpy(g_sns.state, "stopped", sizeof(g_sns.state));
	g_sns.worker_running = false;
	wakeup(&g_sns.evt_ring);
	wakeup(&g_sns);
	lck_mtx_unlock(&sensors_lock);
	thread_terminate(current_thread());
}

/* ---- Sysctls: hw.nx789j_sensor_stats / hw.nx789j_sensor_enable / hw.nx789j_sensor_accel_hz ---- */

static int
sysctl_nx789j_sensor_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[1280];
	size_t pos = 0u;

	lck_mtx_lock(&sensors_lock);
	pos = buf_append(buf, sizeof(buf), pos,
	    "state=%s svc=%u@%u:%u en=%#x sub=%#x hz=%u dark=%u reg=%u "
	    "tx=%u/%u resp=%u ind=%u bad=%u qerr=%u(%#x/%#x) ",
	    g_sns.state[0] ? g_sns.state : "idle",
	    g_sns.svc_online ? RW_SSC_QRTR_SERVICE : 0u, g_sns.svc_node, g_sns.svc_port,
	    g_sns.enable_mask, g_sns.active_sub_mask, g_sns.accel_hz,
	    g_sns.panel_dark ? 1u : 0u, g_sns.registry_found ? 1u : 0u,
	    g_sns.tx_req, g_sns.tx_err, g_sns.rx_resp, g_sns.rx_ind, g_sns.rx_bad,
	    g_sns.qmi_err_cnt, g_sns.last_qmi_err, g_sns.last_sns_err);

	pos = buf_append(buf, sizeof(buf), pos, "suids=[");
	for (unsigned i = 0; i < RW_SENSOR_COUNT; i++) {
		const struct rw_sensor_slot *sl = &g_sns.slots[i];
		if (sl->discovered) {
			pos = buf_append(buf, sizeof(buf), pos, "%s%s:%016llx:%016llx(n=%u,st=%u,c=%u)",
			    i ? " " : "", kSensorShort[i],
			    (unsigned long long)sl->suid.high, (unsigned long long)sl->suid.low,
			    sl->suid_count, sl->attr.has_stream_type ? sl->attr.stream_type : 0u,
			    sl->samples);
		} else {
			pos = buf_append(buf, sizeof(buf), pos, "%s%s:none", i ? " " : "", kSensorShort[i]);
		}
	}
	pos = buf_append(buf, sizeof(buf), pos, "] ");

	if (g_sns.accel_valid) {
		pos = buf_append(buf, sizeof(buf), pos, "accel_mg=(%d,%d,%d,a=%d) raw_mps2=(%d,%d,%d) ",
		    g_sns.accel_mg[0], g_sns.accel_mg[1], g_sns.accel_mg[2], g_sns.accel_acc,
		    g_sns.accel_raw_mps2_milli[0], g_sns.accel_raw_mps2_milli[1], g_sns.accel_raw_mps2_milli[2]);
	} else {
		pos = buf_append(buf, sizeof(buf), pos, "accel_mg=na ");
	}
	pos = buf_append(buf, sizeof(buf), pos, "orient=%s(%u,chg=%u,tst=%u) ",
	    rw_orient_name(g_sns.orient_fsm.current), g_sns.orient_fsm.current,
	    g_sns.orient_fsm.transitions, g_sns.orient_test_override);

	if (g_sns.als_valid) {
		pos = buf_append(buf, sizeof(buf), pos, "lux=%u.%02u(a=%d,bl=%u/%u/%u,hold=%u,xt=%u) ",
		    g_sns.als_lux_milli / 1000u, (g_sns.als_lux_milli % 1000u) / 10u,
		    g_sns.als_acc, g_sns.last_bl_millinits / 1000u,
		    g_sns.bl_updates_ok, g_sns.bl_updates_yield,
		    g_sns.als_filter.manual_hold ? 1u : 0u,
		    g_sns.als_filter.last_crosstalk_mlux / 1000u);
	} else {
		pos = buf_append(buf, sizeof(buf), pos, "lux=na ");
	}
	if (g_sns.prox_valid) {
		pos = buf_append(buf, sizeof(buf), pos, "prox=%s(d=%d,a=%d) ",
		    g_sns.prox_near ? "near" : "far", g_sns.prox_dist, g_sns.prox_acc);
	} else {
		pos = buf_append(buf, sizeof(buf), pos, "prox=na ");
	}
	if (g_sns.mag_valid) {
		int32_t ax = iabs32(g_sns.mag_mut[0]);
		int32_t ay = iabs32(g_sns.mag_mut[1]);
		int32_t az = iabs32(g_sns.mag_mut[2]);
		pos = buf_append(buf, sizeof(buf), pos, "mag_ut=(%s%d.%01d,%s%d.%01d,%s%d.%01d,a=%d) ",
		    g_sns.mag_mut[0] < 0 ? "-" : "", ax / 1000, (ax % 1000) / 100,
		    g_sns.mag_mut[1] < 0 ? "-" : "", ay / 1000, (ay % 1000) / 100,
		    g_sns.mag_mut[2] < 0 ? "-" : "", az / 1000, (az % 1000) / 100,
		    g_sns.mag_acc);
		pos = buf_append(buf, sizeof(buf), pos, "mcal=(lv=%u,sp=%u,rst=%u,sc=%d/%d/%d) ",
		    (unsigned)g_sns.mag_cal.level, g_sns.mag_cal.spike_rejects,
		    g_sns.mag_cal.env_resets,
		    g_sns.mag_cal.scale_q12[0], g_sns.mag_cal.scale_q12[1], g_sns.mag_cal.scale_q12[2]);
	}
	if (g_sns.mag_cal_slot.discovered || g_sns.gyro_cal_slot.discovered) {
		pos = buf_append(buf, sizeof(buf), pos, "qcal=(m=%u:%d,b=%d/%d/%d,sf=%u,cm=%u,e=%u,g=%u:%d) ",
		    g_sns.qsh_mag_cal.valid ? 1u : 0u, g_sns.qsh_mag_cal.status,
		    g_sns.qsh_mag_cal.bias_milli[0] / 1000,
		    g_sns.qsh_mag_cal.bias_milli[1] / 1000,
		    g_sns.qsh_mag_cal.bias_milli[2] / 1000,
		    g_sns.qsh_mag_cal.has_scale ? 1u : 0u,
		    g_sns.qsh_mag_cal.has_comp_matrix ? 1u : 0u,
		    g_sns.qsh_mag_cal.events,
		    g_sns.qsh_gyro_cal.valid ? 1u : 0u, g_sns.qsh_gyro_cal.status);
	}
	if (g_sns.rotv_slot.discovered) {
		pos = buf_append(buf, sizeof(buf), pos, "rotv=(s=%u,v=%u,st=%d,c=%u,q=%d/%d/%d/%d) ",
		    g_sns.rotv_slot.subscribed ? 1u : 0u,
		    g_sns.rotv_valid ? 1u : 0u,
		    g_sns.rotv_valid ? g_sns.rotv_latest.status : 0,
		    g_sns.rotv_slot.samples,
		    g_sns.rotv_valid ? g_sns.rotv_latest.qx_q16 : 0,
		    g_sns.rotv_valid ? g_sns.rotv_latest.qy_q16 : 0,
		    g_sns.rotv_valid ? g_sns.rotv_latest.qz_q16 : 0,
		    g_sns.rotv_valid ? g_sns.rotv_latest.qw_q16 : 0);
	}
	if (g_sns.gyro_valid || g_sns.gyro_client_refs > 0u) {
		pos = buf_append(buf, sizeof(buf), pos, "gyro_mrad=(%d,%d,%d,a=%d,refs=%u,seq=%llu) ",
		    g_sns.gyro_mrad[0], g_sns.gyro_mrad[1], g_sns.gyro_mrad[2], g_sns.gyro_acc,
		    g_sns.gyro_client_refs, (unsigned long long)g_sns.gyro_seq);
	}
	if (g_sns.accel_client_refs > 0u || g_sns.mag_client_refs > 0u) {
		pos = buf_append(buf, sizeof(buf), pos, "imu_refs=(a=%u@%u,m=%u@%u) ",
		    g_sns.accel_client_refs, g_sns.applied_accel_hz,
		    g_sns.mag_client_refs, g_sns.mag_applied_hz);
	}
	if (g_sns.prox_client_refs > 0u) {
		pos = buf_append(buf, sizeof(buf), pos, "prox_refs=(r=%u,wd=%u) ",
		    g_sns.prox_client_refs, g_sns.prox_wake_dark ? 1u : 0u);
	}
	if (g_sns.qtsync.mapped_count > 0u || g_sns.qtsync.fallback_count > 0u) {
		pos = buf_append(buf, sizeof(buf), pos, "qt=(ok=%u,rs=%u,cl=%u,fb=%u) ",
		    g_sns.qtsync.initialized ? 1u : 0u, g_sns.qtsync.resync_count,
		    g_sns.qtsync.clamp_count, g_sns.qtsync.fallback_count);
		if (g_sns.qtsync.sleep_bridge_count > 0u) {
			pos = buf_append(buf, sizeof(buf), pos, "qtsb=%u ",
			    g_sns.qtsync.sleep_bridge_count);
		}
	}
	if (g_sns.applied_accel_rsmp || g_sns.applied_accel_batch_us > 0u ||
	    g_sns.slots[RW_SENSOR_ALS].active_batch_us > 0u || g_sns.accel_rsmp_fallback_cnt > 0u) {
		uint32_t rmhz = g_sns.slots[RW_SENSOR_ACCEL].resampled_rate_mhz ?
		    g_sns.slots[RW_SENSOR_ACCEL].resampled_rate_mhz :
		    (g_sns.applied_accel_rsmp ? g_sns.slots[RW_SENSOR_ACCEL].active_rate_mhz : 0u);
		pos = buf_append(buf, sizeof(buf), pos, "rsmp=(en=%u,mhz=%u,bp=%u/%u,fb=%u) ",
		    g_sns.applied_accel_rsmp ? 1u : 0u, rmhz,
		    g_sns.applied_accel_batch_us / 1000u,
		    g_sns.slots[RW_SENSOR_ALS].active_batch_us / 1000u,
		    g_sns.accel_rsmp_fallback_cnt);
	}
	lck_mtx_unlock(&sensors_lock);

	lck_mtx_lock(&frpc_lock);
	pos = buf_append(buf, sizeof(buf), pos,
	    "rpc=%s(dom=%u,lr=%u,lrc=%d/%#x,ovf=%u,att=%#x,reg=%#x,rev=%u,std=%u,"
	    "rerr=%u(%u:%#x:%#x),pst=%u/%u,uc=%u,j=%u,op=%u/%u,st=%u/%u,rd=%u,wr=%u,dr=%u,um=%s,lp=%s,lm=%s",
	    g_frpc.state[0] ? g_frpc.state : "idle",
	    g_frpc.domain_api ? 1u : 0u,
	    g_frpc.listener_running ? 1u : 0u,
	    g_frpc.exit_trc, (unsigned)g_frpc.exit_dsp, g_frpc.overflow_cnt,
	    (unsigned)g_frpc.attach_rc, (unsigned)g_frpc.reg_rc,
	    g_frpc.rev_stats.rev_total, g_frpc.rev_stats.apps_std_calls,
	    g_frpc.rev_stats.rev_err_cnt, g_frpc.rev_stats.last_err_handle,
	    g_frpc.rev_stats.last_err_mid, (unsigned)g_frpc.rev_stats.last_err_rc,
	    g_ext4.mounted ? 1u : 0u, g_regfs.persist_reg_files, g_ext4.io_reads,
	    g_regfs.json_count,
	    g_regfs.open_ok, g_regfs.open_err, g_regfs.stat_ok, g_regfs.stat_err,
	    g_regfs.read_ops, g_regfs.write_ops, g_regfs.dir_ops,
	    g_frpc.rev_stats.last_unknown_mod[0] ? g_frpc.rev_stats.last_unknown_mod : "-",
	    g_regfs.last_path[0] ? g_regfs.last_path : "-",
	    g_regfs.last_miss[0] ? g_regfs.last_miss : "-");
	if (g_regfs.so_miss > 0u) {
		pos = buf_append(buf, sizeof(buf), pos, ",som=%u", g_regfs.so_miss);
	}
	pos = buf_append(buf, sizeof(buf), pos, ")");
	lck_mtx_unlock(&frpc_lock);
	return SYSCTL_OUT(req, buf, pos + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_sensor_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_sensor_stats, "A", "NX789J SM8750 ADSP SSC sensor SUIDs and telemetry");

static int
sysctl_nx789j_sensor_enable(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val;
	int error;

	lck_mtx_lock(&sensors_lock);
	val = (int)g_sns.enable_mask;
	lck_mtx_unlock(&sensors_lock);

	error = sysctl_handle_int(oidp, &val, 0, req);
	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		if (val < 0 || ((uint32_t)val & ~RW_SENSOR_EN_MASK) != 0u) {
			return EINVAL;
		}
		lck_mtx_lock(&sensors_lock);
		g_sns.enable_user_override = true;
		g_sns.enable_mask = (uint32_t)val;
		if (((uint32_t)val & (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL)) !=
		    (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL)) {
			rw_als_filter_init(&g_sns.als_filter);
			g_sns.pending_bl_update = false;
			g_sns.als_ramp_active = false;
			g_sns.bl_manual_seq_valid = false;
			g_sns.bl_sync_manual_seq = false;
		} else {
			/* Re-arming opt-in AUTO_BL clears prior manual_hold and latches fresh manual_seq */
			rw_als_filter_init(&g_sns.als_filter);
			g_sns.pending_bl_update = false;
			g_sns.als_ramp_active = false;
			g_sns.bl_manual_seq_valid = false;
			g_sns.bl_sync_manual_seq = true;
		}
		g_sns.ctl_seq++;
		wakeup(&g_sns);
		lck_mtx_unlock(&sensors_lock);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_sensor_enable, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_sensor_enable, "I", "NX789J SSC Stage 2 bitmask (1=accel 2=als 4=auto_bl 8=raw_dev 16=mag 32=prox)");

static int
sysctl_nx789j_sensor_accel_hz(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val;
	int error;

	lck_mtx_lock(&sensors_lock);
	val = (int)(g_sns.accel_hz ? g_sns.accel_hz : RW_SENSOR_ACCEL_HZ_DEFAULT);
	lck_mtx_unlock(&sensors_lock);

	error = sysctl_handle_int(oidp, &val, 0, req);
	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		if (val < (int)RW_SENSOR_ACCEL_HZ_MIN || val > (int)RW_SENSOR_ACCEL_HZ_MAX) {
			return EINVAL;
		}
		lck_mtx_lock(&sensors_lock);
		g_sns.accel_hz = (uint32_t)val;
		g_sns.ctl_seq++;
		wakeup(&g_sns);
		lck_mtx_unlock(&sensors_lock);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_sensor_accel_hz, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_sensor_accel_hz, "I", "NX789J SSC accelerometer sample rate in Hz (10..25)");

static int
sysctl_nx789j_sensor_orient_test(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	int val;
	int error;

	lck_mtx_lock(&sensors_lock);
	val = (int)g_sns.orient_test_override;
	lck_mtx_unlock(&sensors_lock);

	error = sysctl_handle_int(oidp, &val, 0, req);
	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		if (val < 0 || val > (int)RW_ORIENT_LANDSCAPE_RIGHT) {
			return EINVAL;
		}
		lck_mtx_lock(&sensors_lock);
		g_sns.orient_test_override = (uint32_t)val;
		if (val >= (int)RW_ORIENT_PORTRAIT && val <= (int)RW_ORIENT_LANDSCAPE_RIGHT) {
			int32_t gx = (val == (int)RW_ORIENT_LANDSCAPE_LEFT) ? 1000 :
			    (val == (int)RW_ORIENT_LANDSCAPE_RIGHT) ? -1000 : 0;
			int32_t gy = (val == (int)RW_ORIENT_PORTRAIT) ? 1000 :
			    (val == (int)RW_ORIENT_PORTRAIT_UPSIDE_DOWN) ? -1000 : 0;
			g_sns.orient_fsm.current = (uint32_t)val;
			g_sns.orient_fsm.pending = RW_ORIENT_UNKNOWN;
			g_sns.orient_fsm.pending_samples = 0u;
			g_sns.orient_fsm.transitions++;
			sensors_ring_push_locked(REDWOOD_SENSOR_EVT_ORIENTATION,
			    (uint32_t)val | REDWOOD_SENSOR_FLAG_TEST, gx, gy, 0);
		}
		lck_mtx_unlock(&sensors_lock);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_sensor_orient_test, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_sensor_orient_test, "I", "NX789J orientation test injector (0=live, 1=P 2=UD 3=LL 4=LR)");

/* ---- Lifecycle entrypoints called by bsd/dev/redwood_adsp.c ---- */

void
redwood_sensors_service_event(bool arrived, uint32_t node, uint32_t port)
{
	if (g_sns.quiesced) {
		return;
	}
	lck_mtx_lock(&sensors_lock);
	if (arrived) {
		g_sns.svc_online = true;
		g_sns.svc_node = node;
		g_sns.svc_port = port;
		rw_qtimer_sync_reset_offset(&g_sns.qtsync);
	} else {
		g_sns.svc_online = false;
		g_sns.active_sub_mask = 0u;
		g_sns.applied_accel_hz = 0u;
		g_sns.mag_applied_hz = 0u;
		g_sns.gyro_applied_hz = 0u;
		g_sns.logged_suid_mask = 0u;
		g_sns.logged_attr_mask = 0u;
		g_sns.prox_valid = false;
		g_sns.prox_near = 0;
		g_sns.prox_dist = 0;
		g_sns.prox_acc = 0;
		rw_qtimer_sync_reset_offset(&g_sns.qtsync);
		for (unsigned i = 0; i < RW_SENSOR_COUNT; i++) {
			g_sns.slots[i].subscribed = false;
			g_sns.slots[i].attr_tries = 0u;
		}
		g_sns.mag_cal_slot.subscribed = false;
		g_sns.gyro_cal_slot.subscribed = false;
	}
	g_sns.ctl_seq++;
	wakeup(&g_sns);
	lck_mtx_unlock(&sensors_lock);
}

void
redwood_sensors_adsp_up(void)
{
	uint32_t mode = 2u;
	thread_t thread;

	if (!hakios_soc_is_sm8750()) {
		return;
	}
	/*
	 * Default ON (0 B cmdline): Stage 1 RO discovery, then auto-enable low-power Stage 2
	 * (accel + ALS telemetry, en=0x3, panel-off zero-power auto-unsubscribe).
	 * Kernel AUTO_BL (bit 2, 0x04) stays OFF by default so under-display OLED crosstalk
	 * never fights CoreBrightness; opt-in via nx789j_sensors=3 or sysctl hw.nx789j_sensor_enable=7.
	 * Escape hatches: nx789j_sensors=0 disables completely; nx789j_sensors=1 stays Stage 1 RO only.
	 */
	if (PE_parse_boot_argn("nx789j_sensors", &mode, sizeof(mode)) && mode == 0u) {
		sensors_say("sensors: disabled by nx789j_sensors=0\n");
		return;
	}

	lck_mtx_lock(&sensors_lock);
	if (g_sns.started) {
		lck_mtx_unlock(&sensors_lock);
		return;
	}
	g_sns.started = true;
	g_sns.stopping = false;
	g_sns.quiesced = false;
	g_sns.boot_mode = mode;
	g_sns.stage2_auto_logged = false;
	g_sns.logged_suid_mask = 0u;
	g_sns.logged_attr_mask = 0u;
	g_sns.als_ramp_active = false;
	g_sns.orient_test_override = 0u;
	g_sns.cur_panel_dbv = 0u;
	g_sns.bl_manual_seq = 0u;
	g_sns.bl_manual_seq_valid = false;
	g_sns.bl_sync_manual_seq = false;
	g_sns.bl_cb_handoff_done = false;
	g_sns.boot_ms = sensors_now_ms();
	g_sns.bright_since_ms = g_sns.boot_ms;
	g_sns.als_dev_pushed_valid = false;
	g_sns.als_dev_last_lux_milli = 0u;
	g_sns.als_dev_last_push_ms = 0ULL;
	if (g_sns.accel_hz < RW_SENSOR_ACCEL_HZ_MIN || g_sns.accel_hz > RW_SENSOR_ACCEL_HZ_MAX) {
		g_sns.accel_hz = RW_SENSOR_ACCEL_HZ_DEFAULT;
	}
	rw_orient_fsm_init(&g_sns.orient_fsm);
	rw_als_filter_init(&g_sns.als_filter);
	rw_qtimer_sync_init(&g_sns.qtsync);
	rw_mag_cal_init(&g_sns.mag_cal);
	rw_qsh_cal_init(&g_sns.qsh_mag_cal);
	rw_qsh_cal_init(&g_sns.qsh_gyro_cal);
	memset(&g_sns.mag_cal_slot, 0, sizeof(g_sns.mag_cal_slot));
	memset(&g_sns.gyro_cal_slot, 0, sizeof(g_sns.gyro_cal_slot));
	g_sns.accel_last_ts = 0ULL;
	g_sns.gyro_last_ts = 0ULL;
	g_sns.mag_last_ts = 0ULL;
	g_sns.evt_last_ts = 0ULL;
	for (unsigned i = 0; i < RW_SENSOR_COUNT; i++) {
		g_sns.slots[i].attr_tries = 0u;
		rw_ssc_mount_matrix_identity(g_sns.slots[i].attr.mount_q16);
	}
	strlcpy(g_sns.state, "starting", sizeof(g_sns.state));
	g_sns.worker_running = true;
	lck_mtx_unlock(&sensors_lock);

	if (!g_sns.devfs_ready) {
		int major = cdevsw_add(-1, &sensors_cdevsw);
		if (major >= 0 &&
		    devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0644,
		        "redwood-sensors") != NULL) {
			g_sns.devfs_ready = true;
		}
	}

	if (kernel_thread_start(sensors_worker_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	} else {
		lck_mtx_lock(&sensors_lock);
		g_sns.worker_running = false;
		strlcpy(g_sns.state, "error", sizeof(g_sns.state));
		lck_mtx_unlock(&sensors_lock);
	}
}

void
redwood_sensors_adsp_down(void)
{
	struct timespec ts = { .tv_sec = 0, .tv_nsec = 10 * NSEC_PER_MSEC };
	uint64_t deadline;

	lck_mtx_lock(&sensors_lock);
	if (!g_sns.started) {
		lck_mtx_unlock(&sensors_lock);
		return;
	}
	g_sns.stopping = true;
	wakeup(&g_sns);
	wakeup(&g_sns.evt_ring);
	lck_mtx_unlock(&sensors_lock);

	lck_mtx_lock(&frpc_lock);
	wakeup(&g_frpc.slot[0]);
	wakeup(&g_frpc.slot[1]);
	wakeup(&g_frpc);
	lck_mtx_unlock(&frpc_lock);

	lck_mtx_lock(&sensors_lock);
	deadline = sensors_now_ms() + 600ULL;
	while (g_sns.worker_running && sensors_now_ms() < deadline) {
		msleep(&g_sns, &sensors_lock, PZERO, "nx789j-sns-stop", &ts);
	}
	lck_mtx_unlock(&sensors_lock);
	/* Defense-in-depth: detach QRTR & FastRPC RX hooks even if worker timed out */
	redwood_adsp_qrtr_set_rx(0u, NULL);
	redwood_adsp_fastrpc_set_rx(NULL);
}

/* Instant wake on panel power off/on transition (called outside panel_lock in hakios_dada_dpu.c). */
void redwood_sensors_panel_wake(void);
void
redwood_sensors_panel_wake(void)
{
	if (g_sns.quiesced || !g_sns.started || !ml_get_interrupts_enabled()) {
		return;
	}
	lck_mtx_lock(&sensors_lock);
	g_sns.ctl_seq++;
	wakeup(&g_sns);
	lck_mtx_unlock(&sensors_lock);
}

/* Panic / interrupt-off path: lock-free, sleep-free immediate silence. */
void
redwood_sensors_quiesce(void)
{
	g_sns.quiesced = true;
	g_sns.stopping = true;
	redwood_adsp_qrtr_set_rx(0u, NULL);
	redwood_adsp_fastrpc_set_rx(NULL);
}

#endif /* KERNEL */
