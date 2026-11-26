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

#include "hakios_soc.h"

extern kern_return_t thread_terminate(thread_t thread);
extern void loader_log_putc(char c);
extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
extern bool MiniAppleARMBacklightSetAutoMillinits(uint32_t millinits) __attribute__((weak));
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
 * Wrap an optional inner payload inside SscClientRequest (ssc-common.proto):
 *   field 1: SscUid uid         = { fixed64 low=1, fixed64 high=2 } (always 18 B)
 *   field 2: fixed32 msg_id
 *   field 3: SscClientConfig    = { int32 processor=1 (APSS=1), int32 suspend_mode=2 (0) } (4 B)
 *   field 4: SscClientRequestBody = { optional bytes msg=2 }
 */
static int
pb_encode_client_req(struct rw_ssc_suid suid, uint32_t msg_id,
    const uint8_t *inner, size_t inner_len, uint8_t *out, size_t cap)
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

	if (inner_len != 0u) {
		pb_put_tag(&bw, 2u, PB_WT_BYTES);
		pb_put_varint(&bw, inner_len);
		pb_put_bytes(&bw, inner, inner_len);
		if (bw.overflow) {
			return -1;
		}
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

	if (w.overflow) {
		return -1;
	}
	return (int)(w.at - out);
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
rw_ssc_pb_encode_enable_continuous(struct rw_ssc_suid suid, uint32_t rate_milli_hz,
    uint8_t *out, size_t cap)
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
	return pb_encode_client_req(suid, RW_SSC_MSG_ENABLE_CONT, inner, (size_t)(iw.at - inner), out, cap);
}

int
rw_ssc_pb_encode_enable_onchange(struct rw_ssc_suid suid, uint8_t *out, size_t cap)
{
	return pb_encode_client_req(suid, RW_SSC_MSG_ENABLE_ONCHANGE, NULL, 0u, out, cap);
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
	const uint8_t *p = payload;
	const uint8_t *end = payload + len;
	bool got_type = false;

	if (payload == NULL || out == NULL || len == 0u) {
		return false;
	}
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
				if (idx < 9u && item.has_f) {
					int64_t mv = 0;
					if (rw_f32_bits_to_milli(item.f_bits, &mv) && mv >= -10000 && mv <= 10000) {
						out->mount_q16[idx] = (int32_t)((mv * 65536LL) / 1000LL);
						out->has_mount_matrix = true;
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
	const uint8_t *p = payload;
	const uint8_t *end = payload + len;

	if (payload == NULL || out == NULL || len == 0u) {
		return false;
	}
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
	/* Validate mount matrix: fallback to identity if absent or all-zero (matches libssc) */
	if (out->has_mount_matrix) {
		int64_t nz = 0;
		for (unsigned i = 0; i < 9u; i++) {
			nz += (out->mount_q16[i] < 0) ? -(int64_t)out->mount_q16[i] : (int64_t)out->mount_q16[i];
		}
		if (nz == 0) {
			rw_ssc_mount_matrix_identity(out->mount_q16);
			out->has_mount_matrix = false;
		}
	} else {
		rw_ssc_mount_matrix_identity(out->mount_q16);
	}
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
	const uint8_t *p = payload;
	const uint8_t *end = payload + len;

	if (payload == NULL || out == NULL || len == 0u) {
		return false;
	}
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

bool
rw_ssc_pb_decode_prox_event(const uint8_t *payload, size_t len, struct rw_ssc_prox_event *out)
{
	const uint8_t *p = payload;
	const uint8_t *end = payload + len;

	if (payload == NULL || out == NULL || len == 0u) {
		return false;
	}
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

void
rw_ssc_apply_mount_matrix_mg(const int32_t mat_q16[9],
    int32_t x_mps2_milli, int32_t y_mps2_milli, int32_t z_mps2_milli,
    int32_t *ox_mg, int32_t *oy_mg, int32_t *oz_mg)
{
	int32_t ident[9];
	const int32_t *m = mat_q16;
	int64_t rx, ry, rz;

	if (m == NULL) {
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
		fsm->rejected_flat++;
		fsm->pending = RW_ORIENT_UNKNOWN;
		fsm->pending_samples = 0u;
		return false;
	}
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

void
rw_als_filter_init(struct rw_als_filter *f)
{
	if (f != NULL) {
		memset(f, 0, sizeof(*f));
	}
}

/*
 * EMA + relative/absolute hysteresis + 500 ms rate limit to prevent backlight pumping.
 * Returns true and sets *millinits_out only when a meaningful backlight update should apply.
 */
#define ALS_MIN_INTERVAL_MS     500ULL
#define ALS_ABS_HYST_MLUX       10000u          /* >= 10 lux change */
#define ALS_REL_HYST_PCT        15u             /* >= 15% relative change */

bool
rw_als_filter_update(struct rw_als_filter *f, uint32_t lux_milli, uint64_t now_ms,
    uint32_t *millinits_out)
{
	uint32_t diff, rel_thresh, target_mn;

	if (f == NULL) {
		return false;
	}
	if (!f->initialized) {
		f->initialized = true;
		f->smooth_lux_milli = lux_milli;
		f->last_applied_lux_milli = lux_milli;
		target_mn = rw_sensors_lux_to_millinits(lux_milli);
		f->last_applied_millinits = target_mn;
		f->last_apply_ms = now_ms;
		f->apply_count++;
		if (millinits_out != NULL) {
			*millinits_out = target_mn;
		}
		return true;
	}
	/* 0.75 * old + 0.25 * new integer EMA */
	f->smooth_lux_milli = (uint32_t)(((uint64_t)f->smooth_lux_milli * 3ULL + (uint64_t)lux_milli + 2ULL) / 4ULL);

	if (now_ms < f->last_apply_ms || (now_ms - f->last_apply_ms) < ALS_MIN_INTERVAL_MS) {
		return false;
	}
	diff = (f->smooth_lux_milli > f->last_applied_lux_milli) ?
	    (f->smooth_lux_milli - f->last_applied_lux_milli) :
	    (f->last_applied_lux_milli - f->smooth_lux_milli);
	rel_thresh = (uint32_t)(((uint64_t)f->last_applied_lux_milli * ALS_REL_HYST_PCT) / 100ULL);
	if (diff < ALS_ABS_HYST_MLUX || diff < rel_thresh) {
		return false;
	}
	target_mn = rw_sensors_lux_to_millinits(f->smooth_lux_milli);
	f->last_applied_lux_milli = f->smooth_lux_milli;
	f->last_applied_millinits = target_mn;
	f->last_apply_ms = now_ms;
	f->apply_count++;
	if (millinits_out != NULL) {
		*millinits_out = target_mn;
	}
	return true;
}

/* ========================================================================== *
 * Section 5: XNU Kernel Driver Runtime (Stage 1 + Stage 2 + Sysctl + devfs)  *
 * ========================================================================== */

#ifdef KERNEL

#define SENSOR_RING_SIZE        64u             /* power of two, static BSS */
#define SENSOR_PROBE_WAIT_MS    400u            /* per-request SUID/ATTR response budget */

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
	uint32_t                suid_count;
	struct rw_ssc_suid      suid;           /* primary SUID */
	struct rw_ssc_attr_info attr;
	uint32_t                samples;
	uint32_t                cfg_events;
	uint32_t                active_rate_mhz;
};

static LCK_GRP_DECLARE(sensors_lck_grp, "nx789j-sensors");
static LCK_MTX_DECLARE(sensors_lock, &sensors_lck_grp);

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

	uint32_t                enable_mask;    /* hw.nx789j_sensor_enable */
	uint32_t                active_sub_mask;/* currently active SSC subscriptions */
	uint32_t                accel_hz;       /* hw.nx789j_sensor_accel_hz (10..25) */
	uint32_t                applied_accel_hz;
	bool                    panel_dark;

	uint16_t                next_txn;
	uint64_t                client_id;
	bool                    registry_found;
	uint32_t                tx_req;
	uint32_t                tx_err;
	uint32_t                rx_resp;
	uint32_t                rx_ind;
	uint32_t                rx_bad;
	uint32_t                qmi_err_cnt;
	uint32_t                last_qmi_err;
	uint32_t                last_sns_err;

	/* Stage 1 wait coordination */
	uint32_t                suid_reply_seq;
	uint32_t                attr_reply_seq;

	struct rw_sensor_slot   slots[RW_SENSOR_COUNT];

	/* Latest decoded telemetry */
	bool                    accel_valid;
	int32_t                 accel_mg[3];
	int32_t                 accel_acc;
	struct rw_orient_fsm    orient_fsm;

	bool                    als_valid;
	uint32_t                als_lux_milli;
	int32_t                 als_acc;
	struct rw_als_filter    als_filter;
	bool                    pending_bl_update;
	uint32_t                pending_bl_millinits;
	uint32_t                last_bl_millinits;
	uint32_t                bl_updates_ok;

	bool                    prox_valid;
	int32_t                 prox_near;
	int32_t                 prox_dist;
	int32_t                 prox_acc;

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
sensors_ring_push_locked(uint32_t type, uint32_t flags, int32_t v0, int32_t v1, int32_t v2)
{
	struct redwood_sensor_event *ev;

	if ((g_sns.evt_tail - g_sns.evt_head) >= SENSOR_RING_SIZE) {
		g_sns.evt_head++;
		g_sns.evt_dropped++;
	}
	ev = &g_sns.evt_ring[g_sns.evt_tail++ & (SENSOR_RING_SIZE - 1u)];
	ev->timestamp_abs = mach_absolute_time();
	ev->type = type;
	ev->flags = flags;
	ev->v0 = v0;
	ev->v1 = v1;
	ev->v2 = v2;
	wakeup(&g_sns.evt_ring);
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
    __unused uint64_t timestamp, const uint8_t *payload, size_t payload_len)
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
		if (strcmp(sev.data_type, "registry") == 0) {
			if (sev.suid_count > 0u) {
				g_sns.registry_found = true;
			}
		} else {
			int idx = sensors_find_slot_by_type(sev.data_type);
			if (idx >= 0 && sev.suid_count > 0u) {
				struct rw_sensor_slot *sl = &g_sns.slots[idx];
				sl->suid_count = sev.suid_count;
				if (!sl->discovered) {
					sl->suid = sev.suids[0];
					sl->discovered = true;
					rw_ssc_mount_matrix_identity(sl->attr.mount_q16);
				}
			}
		}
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
		}
		g_sns.attr_reply_seq++;
		wakeup(&g_sns);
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

	/* 4. Standard float-vector sensor measurement (msg_id == 1025) */
	if (msg_id == RW_SSC_MSG_STD_EVENT && payload != NULL && payload_len != 0u) {
		struct rw_ssc_std_event ev;
		uint64_t now_ms;

		if (!rw_ssc_pb_decode_std_sensor_event(payload, payload_len, &ev)) {
			lck_mtx_lock(&sensors_lock);
			g_sns.rx_bad++;
			lck_mtx_unlock(&sensors_lock);
			return;
		}
		now_ms = sensors_now_ms();
		lck_mtx_lock(&sensors_lock);
		int idx = sensors_find_slot_by_suid_locked(suid);
		if (idx >= 0) {
			g_sns.slots[idx].samples++;
		}
		if (idx == RW_SENSOR_ACCEL && ev.count >= 3u &&
		    ev.val_valid[0] && ev.val_valid[1] && ev.val_valid[2]) {
			int32_t ax_mg = 0, ay_mg = 0, az_mg = 0;
			uint32_t new_orient = RW_ORIENT_UNKNOWN;

			rw_ssc_apply_mount_matrix_mg(g_sns.slots[RW_SENSOR_ACCEL].attr.mount_q16,
			    clamp_i32(ev.val_milli[0], -200000, 200000),
			    clamp_i32(ev.val_milli[1], -200000, 200000),
			    clamp_i32(ev.val_milli[2], -200000, 200000),
			    &ax_mg, &ay_mg, &az_mg);
			g_sns.accel_mg[0] = ax_mg;
			g_sns.accel_mg[1] = ay_mg;
			g_sns.accel_mg[2] = az_mg;
			g_sns.accel_acc = ev.has_accuracy ? ev.accuracy : 0;
			g_sns.accel_valid = true;

			if (rw_orient_fsm_update(&g_sns.orient_fsm, ax_mg, ay_mg, az_mg, now_ms, &new_orient)) {
				sensors_ring_push_locked(REDWOOD_SENSOR_EVT_ORIENTATION, new_orient,
				    ax_mg, ay_mg, az_mg);
			}
			if ((g_sns.enable_mask & RW_SENSOR_EN_RAW_ACCEL_DEV) != 0u) {
				sensors_ring_push_locked(REDWOOD_SENSOR_EVT_ACCEL,
				    (uint32_t)(g_sns.accel_acc & 0xFF), ax_mg, ay_mg, az_mg);
			}
		} else if (idx == RW_SENSOR_ALS && ev.count >= 1u && ev.val_valid[0] && ev.val_milli[0] >= 0) {
			uint32_t lux_m = (ev.val_milli[0] > 100000000LL) ? 100000000u : (uint32_t)ev.val_milli[0];
			uint32_t target_mn = 0u;

			g_sns.als_lux_milli = lux_m;
			g_sns.als_acc = ev.has_accuracy ? ev.accuracy : 0;
			g_sns.als_valid = true;

			sensors_ring_push_locked(REDWOOD_SENSOR_EVT_ALS,
			    (uint32_t)(g_sns.als_acc & 0xFF), (int32_t)lux_m, 0, 0);

			if ((g_sns.enable_mask & (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL)) ==
			    (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL) &&
			    !g_sns.panel_dark &&
			    rw_als_filter_update(&g_sns.als_filter, lux_m, now_ms, &target_mn)) {
				g_sns.pending_bl_millinits = target_mn;
				g_sns.pending_bl_update = true;
				wakeup(&g_sns);
			}
		}
		lck_mtx_unlock(&sensors_lock);
		return;
	}

	/* 5. Proximity measurement (msg_id == 769) */
	if (msg_id == RW_SSC_MSG_PROX_EVENT && payload != NULL && payload_len != 0u) {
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
		g_sns.prox_near = pev.near;
		g_sns.prox_dist = pev.distance;
		g_sns.prox_acc = pev.accuracy;
		g_sns.prox_valid = true;
		sensors_ring_push_locked(REDWOOD_SENSOR_EVT_PROX,
		    (uint32_t)((pev.near ? 1u : 0u) | ((uint32_t)(pev.accuracy & 0xFF) << 8)),
		    pev.distance, 0, 0);
		lck_mtx_unlock(&sensors_lock);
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
			g_sns.qmi_err_cnt++;
			g_sns.last_qmi_err = resp.error;
			if (resp.has_sns_result) {
				g_sns.last_sns_err = resp.sns_result;
			}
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
sensors_send_pb(const uint8_t *pb, int pb_len)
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
	lck_mtx_unlock(&sensors_lock);

	qlen = rw_ssc_qmi_encode_req(txn, pb, (uint16_t)pb_len, RW_SSC_QMI_REPORT_TYPE_LARGE,
	    qmi_buf, sizeof(qmi_buf));
	if (qlen <= 0) {
		return false;
	}
	err = redwood_adsp_qrtr_send(RW_SSC_QRTR_LOCAL_PORT, node, port, qmi_buf, (uint32_t)qlen);
	lck_mtx_lock(&sensors_lock);
	if (err == 0) {
		g_sns.tx_req++;
	} else {
		g_sns.tx_err++;
	}
	lck_mtx_unlock(&sensors_lock);
	return err == 0;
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

static void
sensors_run_stage1(void)
{
	uint8_t pb[RW_SSC_MAX_REQ_PB];
	int len;
	uint32_t seq;
	unsigned found_total = 0u;

	lck_mtx_lock(&sensors_lock);
	strlcpy(g_sns.state, "probing", sizeof(g_sns.state));
	lck_mtx_unlock(&sensors_lock);

	/* 1. Probe "registry" health check first (retry up to 3x, 300 ms each) */
	for (unsigned attempt = 0; attempt < 3u && !g_sns.stopping; attempt++) {
		bool reg_ok;
		lck_mtx_lock(&sensors_lock);
		seq = g_sns.suid_reply_seq;
		reg_ok = g_sns.registry_found;
		lck_mtx_unlock(&sensors_lock);
		if (reg_ok) {
			break;
		}

		len = rw_ssc_pb_encode_suid_req("registry", false, true, pb, sizeof(pb));
		if (sensors_send_pb(pb, len)) {
			sensors_wait_seq_change(&g_sns.suid_reply_seq, seq, 300u);
		}
		lck_mtx_lock(&sensors_lock);
		reg_ok = g_sns.registry_found;
		if (!reg_ok && !g_sns.stopping) {
			struct timespec ts = { .tv_sec = 0, .tv_nsec = 150 * NSEC_PER_MSEC };
			msleep(&g_sns, &sensors_lock, PZERO, "nx789j-sns-reg", &ts);
			reg_ok = g_sns.registry_found;
		}
		lck_mtx_unlock(&sensors_lock);
		if (reg_ok) {
			break;
		}
	}

	/* 2. Enumerate the 5 target sensor data types (default_only=true, fallback false if 0) */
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
			len = rw_ssc_pb_encode_suid_req(kSensorTypes[i], false, def_only, pb, sizeof(pb));
			if (sensors_send_pb(pb, len)) {
				sensors_wait_seq_change(&g_sns.suid_reply_seq, seq, SENSOR_PROBE_WAIT_MS);
			}
		}
	}

	/* 3. Read-only GET_ATTRIBUTES (msg_id=1) for every discovered sensor */
	for (unsigned i = 0; i < RW_SENSOR_COUNT && !g_sns.stopping; i++) {
		struct rw_ssc_suid uid;
		bool disc;

		lck_mtx_lock(&sensors_lock);
		disc = g_sns.slots[i].discovered;
		uid = g_sns.slots[i].suid;
		seq = g_sns.attr_reply_seq;
		lck_mtx_unlock(&sensors_lock);

		if (!disc) {
			continue;
		}
		found_total++;
		len = rw_ssc_pb_encode_attr_req(uid, pb, sizeof(pb));
		if (sensors_send_pb(pb, len)) {
			sensors_wait_seq_change(&g_sns.attr_reply_seq, seq, SENSOR_PROBE_WAIT_MS);
		}
	}

	{
		uint32_t snode, sport, stx, sresp, sind, sqerr;
		bool sreg;
		lck_mtx_lock(&sensors_lock);
		snode = g_sns.svc_node;
		sport = g_sns.svc_port;
		sreg = g_sns.registry_found;
		stx = g_sns.tx_req;
		sresp = g_sns.rx_resp;
		sind = g_sns.rx_ind;
		sqerr = g_sns.qmi_err_cnt;
		lck_mtx_unlock(&sensors_lock);
		sensors_say("sensors: Stage 1 RO discovery done (svc 400@%u:%u, registry=%u, found=%u/5, tx=%u resp=%u ind=%u err=%u)\n",
		    snode, sport, sreg ? 1u : 0u, found_total, stx, sresp, sind, sqerr);
	}
	for (unsigned i = 0; i < RW_SENSOR_COUNT; i++) {
		struct rw_sensor_slot sl;
		lck_mtx_lock(&sensors_lock);
		sl = g_sns.slots[i];
		lck_mtx_unlock(&sensors_lock);
		if (sl.discovered) {
			sensors_say("sensors:   %-13s suid=%016llx:%016llx (n=%u) name=\"%s\" vendor=\"%s\" st=%u rates=%u\n",
			    kSensorTypes[i], (unsigned long long)sl.suid.high, (unsigned long long)sl.suid.low,
			    sl.suid_count, sl.attr.name[0] ? sl.attr.name : "?",
			    sl.attr.vendor[0] ? sl.attr.vendor : "?",
			    sl.attr.has_stream_type ? sl.attr.stream_type : 0u, sl.attr.rate_count);
		}
	}
}

/* ---- Stage 2 subscription control (subscribe / unsubscribe) ---- */

static void
sensors_subscribe_slot(enum rw_sensor_kind kind, uint32_t target_hz)
{
	uint8_t pb[RW_SSC_MAX_REQ_PB];
	struct rw_ssc_suid uid;
	struct rw_ssc_attr_info attr;
	bool disc;
	int len = -1;
	uint32_t rate_mhz = 0u;

	lck_mtx_lock(&sensors_lock);
	disc = g_sns.slots[kind].discovered;
	uid = g_sns.slots[kind].suid;
	attr = g_sns.slots[kind].attr;
	lck_mtx_unlock(&sensors_lock);

	if (!disc) {
		return;
	}
	if (kind == RW_SENSOR_ACCEL) {
		rate_mhz = rw_ssc_pick_accel_rate_milli_hz(&attr, target_hz);
		len = rw_ssc_pb_encode_enable_continuous(uid, rate_mhz, pb, sizeof(pb));
	} else if (kind == RW_SENSOR_ALS) {
		if (!attr.has_stream_type || attr.stream_type == RW_SSC_STREAM_ON_CHANGE) {
			len = rw_ssc_pb_encode_enable_onchange(uid, pb, sizeof(pb));
		} else {
			/* Continuous ALS fallback: lowest advertised rate or 1 Hz */
			rate_mhz = (attr.rate_count > 0u && attr.rates_milli_hz[0] > 0u &&
			    attr.rates_milli_hz[0] <= 10000u) ? attr.rates_milli_hz[0] : 1000u;
			len = rw_ssc_pb_encode_enable_continuous(uid, rate_mhz, pb, sizeof(pb));
		}
	}
	if (len > 0 && sensors_send_pb(pb, len)) {
		lck_mtx_lock(&sensors_lock);
		g_sns.slots[kind].subscribed = true;
		g_sns.slots[kind].active_rate_mhz = rate_mhz;
		g_sns.active_sub_mask |= (kind == RW_SENSOR_ACCEL) ? RW_SENSOR_EN_ACCEL : RW_SENSOR_EN_ALS;
		if (kind == RW_SENSOR_ACCEL) {
			g_sns.applied_accel_hz = target_hz;
		}
		lck_mtx_unlock(&sensors_lock);
		sensors_say("sensors: subscribed %s (%s, %u mHz)\n", kSensorTypes[kind],
		    rate_mhz ? "continuous" : "on-change", rate_mhz);
	}
}

static void
sensors_unsubscribe_slot(enum rw_sensor_kind kind, const char *reason)
{
	uint8_t pb[RW_SSC_MAX_REQ_PB];
	struct rw_ssc_suid uid;
	bool was_sub;
	int len;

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
	g_sns.active_sub_mask &= ~((kind == RW_SENSOR_ACCEL) ? RW_SENSOR_EN_ACCEL : RW_SENSOR_EN_ALS);
	lck_mtx_unlock(&sensors_lock);
	sensors_say("sensors: unsubscribed %s (%s)\n", kSensorTypes[kind], reason);
}

/* ---- /dev/redwood-sensors character device ---- */

static int
sensors_dev_open(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	return 0;
}

static int
sensors_dev_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	return 0;
}

static int
sensors_dev_read(__unused dev_t dev, struct uio *uio, __unused int ioflag)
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
	.d_ioctl = eno_ioctl, .d_stop = eno_stop, .d_reset = eno_reset,
	.d_select = eno_select, .d_mmap = eno_mmap, .d_strategy = eno_strat, .d_type = 0
};

/* ---- Asynchronous worker thread (zero boot-path blocking) ---- */

static void
sensors_worker_thread(__unused void *param, __unused wait_result_t wres)
{
	uint32_t node = 0u, port = 0u;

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
	sensors_run_stage1();

	/* Stage 2 supervisory loop: dynamic sysctl gating + screen-off zero-power auto-unsubscribe */
	while (!g_sns.stopping) {
		bool dark = (hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off());
		uint32_t en, active, want, target_hz, applied_hz;
		bool do_bl = false;
		uint32_t bl_mn = 0u;
		bool svc_ok;

		lck_mtx_lock(&sensors_lock);
		g_sns.panel_dark = dark;
		en = g_sns.enable_mask;
		active = g_sns.active_sub_mask;
		target_hz = g_sns.accel_hz;
		applied_hz = g_sns.applied_accel_hz;
		svc_ok = g_sns.svc_online;
		want = (dark || !svc_ok) ? 0u : (en & (RW_SENSOR_EN_ACCEL | RW_SENSOR_EN_ALS));
		if (g_sns.pending_bl_update) {
			g_sns.pending_bl_update = false;
			if (!dark && (en & (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL)) ==
			    (RW_SENSOR_EN_ALS | RW_SENSOR_EN_AUTO_BL)) {
				do_bl = true;
				bl_mn = g_sns.pending_bl_millinits;
			}
		}
		if (!svc_ok) {
			strlcpy(g_sns.state, "svc_down", sizeof(g_sns.state));
		} else if (dark && (en & (RW_SENSOR_EN_ACCEL | RW_SENSOR_EN_ALS)) != 0u) {
			strlcpy(g_sns.state, "suspended", sizeof(g_sns.state));
		} else if (active != 0u) {
			strlcpy(g_sns.state, "streaming", sizeof(g_sns.state));
		} else {
			strlcpy(g_sns.state, "ready", sizeof(g_sns.state));
		}
		lck_mtx_unlock(&sensors_lock);

		/* Unsubscribe disabled / screen-off sensors first */
		if ((active & RW_SENSOR_EN_ACCEL) != 0u && (want & RW_SENSOR_EN_ACCEL) == 0u) {
			sensors_unsubscribe_slot(RW_SENSOR_ACCEL, dark ? "panel-off" : "disabled");
		}
		if ((active & RW_SENSOR_EN_ALS) != 0u && (want & RW_SENSOR_EN_ALS) == 0u) {
			sensors_unsubscribe_slot(RW_SENSOR_ALS, dark ? "panel-off" : "disabled");
		}

		/* Subscribe newly requested sensors (or reconfigure accel rate) */
		if ((want & RW_SENSOR_EN_ACCEL) != 0u &&
		    ((active & RW_SENSOR_EN_ACCEL) == 0u || target_hz != applied_hz)) {
			sensors_subscribe_slot(RW_SENSOR_ACCEL, target_hz);
		}
		if ((want & RW_SENSOR_EN_ALS) != 0u && (active & RW_SENSOR_EN_ALS) == 0u) {
			sensors_subscribe_slot(RW_SENSOR_ALS, 0u);
		}

		/* Asynchronous ALS -> MiniAppleARMBacklight update (lock-free, never in link_thread) */
		if (do_bl && MiniAppleARMBacklightSetAutoMillinits != NULL) {
			if (MiniAppleARMBacklightSetAutoMillinits(bl_mn)) {
				lck_mtx_lock(&sensors_lock);
				g_sns.last_bl_millinits = bl_mn;
				g_sns.bl_updates_ok++;
				lck_mtx_unlock(&sensors_lock);
			}
		}

		/* Sleep: 250 ms while streaming (fast panel-off reaction), 1000 ms while idle */
		lck_mtx_lock(&sensors_lock);
		if (!g_sns.stopping && !g_sns.pending_bl_update) {
			struct timespec ts = {
				.tv_sec = (g_sns.active_sub_mask == 0u && g_sns.enable_mask == 0u) ? 1 : 0,
				.tv_nsec = (g_sns.active_sub_mask == 0u && g_sns.enable_mask == 0u) ? 0 : (250 * NSEC_PER_MSEC),
			};
			msleep(&g_sns, &sensors_lock, PZERO, "nx789j-sensors", &ts);
		}
		lck_mtx_unlock(&sensors_lock);
	}

	/* Clean teardown while QRTR is still up */
	sensors_unsubscribe_slot(RW_SENSOR_ACCEL, "shutdown");
	sensors_unsubscribe_slot(RW_SENSOR_ALS, "shutdown");
	redwood_adsp_qrtr_set_rx(0u, NULL);
	(void)redwood_adsp_qrtr_del_client(RW_SSC_QRTR_LOCAL_PORT);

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
	char buf[960];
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
		pos = buf_append(buf, sizeof(buf), pos, "accel_mg=(%d,%d,%d,a=%d) ",
		    g_sns.accel_mg[0], g_sns.accel_mg[1], g_sns.accel_mg[2], g_sns.accel_acc);
	} else {
		pos = buf_append(buf, sizeof(buf), pos, "accel_mg=na ");
	}
	pos = buf_append(buf, sizeof(buf), pos, "orient=%s(%u,chg=%u) ",
	    rw_orient_name(g_sns.orient_fsm.current), g_sns.orient_fsm.current, g_sns.orient_fsm.transitions);

	if (g_sns.als_valid) {
		pos = buf_append(buf, sizeof(buf), pos, "lux=%u.%02u(a=%d,bl=%u/%u) ",
		    g_sns.als_lux_milli / 1000u, (g_sns.als_lux_milli % 1000u) / 10u,
		    g_sns.als_acc, g_sns.last_bl_millinits / 1000u, g_sns.bl_updates_ok);
	} else {
		pos = buf_append(buf, sizeof(buf), pos, "lux=na ");
	}
	if (g_sns.prox_valid) {
		pos = buf_append(buf, sizeof(buf), pos, "prox=%s(d=%d,a=%d)",
		    g_sns.prox_near ? "near" : "far", g_sns.prox_dist, g_sns.prox_acc);
	} else {
		pos = buf_append(buf, sizeof(buf), pos, "prox=na");
	}
	lck_mtx_unlock(&sensors_lock);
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
		g_sns.enable_mask = (uint32_t)val;
		if (((uint32_t)val & RW_SENSOR_EN_ALS) == 0u) {
			rw_als_filter_init(&g_sns.als_filter);
			g_sns.pending_bl_update = false;
		}
		wakeup(&g_sns);
		lck_mtx_unlock(&sensors_lock);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_sensor_enable, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_sensor_enable, "I", "NX789J SSC Stage 2 bitmask (1=accel 2=als 4=auto_bl 8=raw_dev)");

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
		wakeup(&g_sns);
		lck_mtx_unlock(&sensors_lock);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_sensor_accel_hz, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_sensor_accel_hz, "I", "NX789J SSC accelerometer sample rate in Hz (10..25)");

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
	} else {
		g_sns.svc_online = false;
		g_sns.active_sub_mask = 0u;
		for (unsigned i = 0; i < RW_SENSOR_COUNT; i++) {
			g_sns.slots[i].subscribed = false;
		}
	}
	wakeup(&g_sns);
	lck_mtx_unlock(&sensors_lock);
}

void
redwood_sensors_adsp_up(void)
{
	uint32_t mode = 1u;
	thread_t thread;

	if (!hakios_soc_is_sm8750()) {
		return;
	}
	/* Default ON (Stage 1 RO only, 0 B cmdline). Escape hatch: nx789j_sensors=0 disables. */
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
	if (g_sns.accel_hz < RW_SENSOR_ACCEL_HZ_MIN || g_sns.accel_hz > RW_SENSOR_ACCEL_HZ_MAX) {
		g_sns.accel_hz = RW_SENSOR_ACCEL_HZ_DEFAULT;
	}
	if (g_sns.enable_mask == 0u && mode >= 2u) {
		g_sns.enable_mask = RW_SENSOR_EN_ACCEL | RW_SENSOR_EN_ALS;
	}
	rw_orient_fsm_init(&g_sns.orient_fsm);
	rw_als_filter_init(&g_sns.als_filter);
	for (unsigned i = 0; i < RW_SENSOR_COUNT; i++) {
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
	deadline = sensors_now_ms() + 500ULL;
	while (g_sns.worker_running && sensors_now_ms() < deadline) {
		msleep(&g_sns, &sensors_lock, PZERO, "nx789j-sns-stop", &ts);
	}
	lck_mtx_unlock(&sensors_lock);
	/* Defense-in-depth: detach QRTR RX hook even if worker timed out */
	redwood_adsp_qrtr_set_rx(0u, NULL);
}

/* Panic / interrupt-off path: lock-free, sleep-free immediate silence. */
void
redwood_sensors_quiesce(void)
{
	g_sns.quiesced = true;
	g_sns.stopping = true;
	redwood_adsp_qrtr_set_rx(0u, NULL);
}

#endif /* KERNEL */
