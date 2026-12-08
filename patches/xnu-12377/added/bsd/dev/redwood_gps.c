/*
 * redwood_gps.c -- SM8750 (NX789J) GNSS / QMI_LOC (QRTR service 16) full positioning engine.
 *
 * Implements:
 *   1. Bidirectional pure-integer IEEE-754 binary64 (lat/lon <-> 1e-7 deg) and binary32
 *      (alt/unc/speed/heading/elev/azim/SNR <-> milli-units) codecs with ZERO floating-point
 *      or NEON instructions and ZERO 128-bit integer helpers (safe in XNU arm64e kernel).
 *   2. Wire-exact QMI_LOC v02 encoder/decoder matching Freedesktop libqmi qmi-service-loc.json,
 *      qmi-enums-loc.h, qmi-flags64-loc.h and Qualcomm location_service_v02.h:
 *      - Stage 1 read-only two-phase (REQ -> RESP -> IND) probe:
 *          0x001E GET_SUPPORTED_MSGS, 0x003B GET_ENGINE_LOCK, 0x004B GET_OPERATION_MODE,
 *          0x003F GET_NMEA_TYPES, 0x0036 GET_PREDICTED_ORBITS_DATA_SOURCE,
 *          0x0037 GET_PREDICTED_ORBITS_DATA_VALIDITY
 *      - Stage 2 live positioning control & assistance:
 *          0x004A SET_OPERATION_MODE, 0x003E SET_NMEA_TYPES, 0x0038 INJECT_UTC_TIME,
 *          0x0039 INJECT_POSITION (Wi-Fi coarse assist),
 *          0x0035 INJECT_PREDICTED_ORBITS_DATA (XTRA stop-and-wait chunked <= 1024 B),
 *          0x0021 REG_EVENTS, 0x0022 START, 0x0023 STOP
 *      - Unsolicited indication parsers & event producers:
 *          0x0024 POSITION_REPORT_IND, 0x0025 GNSS_SV_INFO_IND,
 *          0x0026 NMEA_IND (with strict XOR checksum check), 0x002B ENGINE_STATE_IND
 *   3. Zero-heap /dev/redwood-gps character device (64-slot 96 B event ring + 32-slot 144 B
 *      NMEA ring + full ioctl control), read-only sysctl hw.nx789j_gps_probe, and opt-in
 *      sysctl hw.nx789j_gps_ctrl.
 *   4. Absolute safety invariants: ZERO LUN 5 / EFS disk access (lun5_touched == false),
 *      ZERO kernel heap allocations, ZERO boot delay, lockless sleep-free quiesce.
 */

#include "redwood_gps.h"

/* Wave 30-31: internal prototypes & RO recovery context (keeps redwood_gps.h ABI untouched) */
#define RW_GPS_RO_MAX_RETRIES          2u
#define RW_GPS_RO_RETRY_INTERVAL_MS    2000ULL
#define RW_GPS_QMI_ERR_NOT_SUPPORTED   94u

struct rw_gps_ro_retry_ctx {
	uint8_t  retries[RW_GPS_RO_QUERY_COUNT];
	uint64_t last_retry_ms;
	uint32_t retry_sent_cnt;
	uint32_t unhandled_ind_cnt;
	uint16_t last_unhandled_ind_msg;
	bool     post_set_nmea_reprobed;
};

void rw_gps_state_on_transport_unbind(struct rw_gps_probe_state *st);
void rw_gps_ro_retry_reset(struct rw_gps_ro_retry_ctx *rc);
bool rw_gps_ro_slot_needs_serial_retry(const struct rw_gps_probe_state *st,
    const struct rw_gps_ro_retry_ctx *rc, unsigned idx);
uint32_t rw_gps_state_poll_stage1_recovery(struct rw_gps_probe_state *st,
    struct rw_gps_ro_retry_ctx *rc, rw_gps_tx_fn tx_fn, void *tx_ctx, uint64_t now_ms);
void rw_gps_note_unhandled_ind(struct rw_gps_ro_retry_ctx *rc,
    const uint8_t *qmi_pkt, uint32_t len);
size_t rw_gps_format_gnss_stats(const struct rw_gps_probe_state *st,
    const struct rw_gps_ring *ring, uint32_t writer_opens, uint32_t quiesced,
    char *buf, size_t cap);
size_t rw_gps_format_gnss_stats_ex(const struct rw_gps_probe_state *st,
    const struct rw_gps_ring *ring, uint32_t writer_opens, uint32_t quiesced,
    const struct rw_gps_ro_retry_ctx *rc, char *buf, size_t cap);

#ifdef KERNEL
#include <kern/clock.h>
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <miscfs/devfs/devfs.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/ioccom.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#else
#include <errno.h>
#include <stdio.h>
#include <string.h>
#ifndef EINVAL
#define EINVAL 22
#endif
#ifndef ENOTCONN
#define ENOTCONN 57
#endif
#ifndef EIO
#define EIO 5
#endif
#ifndef EBUSY
#define EBUSY 16
#endif
#ifndef EAGAIN
#define EAGAIN 35
#endif
#endif

/* ========================================================================== *
 * Section 1: Little-endian wire helpers & pure-integer IEEE-754 codecs       *
 * (Zero floating-point / NEON instructions, zero __uint128_t / ___udivti3)   *
 * ========================================================================== */

static inline uint16_t
gps_rd16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t
gps_rd32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t
gps_rd64(const uint8_t *p)
{
	return (uint64_t)gps_rd32(p) | ((uint64_t)gps_rd32(p + 4) << 32);
}

static inline void
gps_wr16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)(v >> 8);
}

static inline void
gps_wr32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)((v >> 8) & 0xFFu);
	p[2] = (uint8_t)((v >> 16) & 0xFFu);
	p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void
gps_wr64(uint8_t *p, uint64_t v)
{
	gps_wr32(p, (uint32_t)(v & 0xFFFFFFFFULL));
	gps_wr32(p + 4, (uint32_t)(v >> 32));
}

/*
 * Convert IEEE-754 binary64 (bits) to signed degrees scaled by 1e7 (0.0000001 deg ~ 1.1 cm).
 * Valid for |val| < 512.0 deg (covers [-180, +180] with headroom).
 * Rejects NaN, +/-Inf, and out-of-range magnitudes.
 *
 * Math: val * 10^7 = mant * 78125 / 2^(45 - exp), since 10^7 = 5^7 * 2^7 = 78125 * 128.
 * Exact 53-bit * 17-bit -> 70-bit product computed using pure uint64_t arithmetic.
 */
bool
rw_gps_ieee754_f64_to_e7(uint64_t bits, int64_t *out_e7)
{
	bool neg;
	uint32_t exp_raw;
	uint64_t frac, mant;
	int32_t exp, eff_shift;
	uint64_t a_lo, a_hi, t0, t1, prod_lo, prod_hi, mag;

	if (out_e7 == NULL) {
		return false;
	}
	neg = ((bits >> 63) & 1ULL) != 0ULL;
	exp_raw = (uint32_t)((bits >> 52) & 0x7FFu);
	frac = bits & ((1ULL << 52) - 1ULL);

	if (exp_raw == 0x7FFu) {
		return false; /* NaN or Inf */
	}
	if (exp_raw == 0u) {
		*out_e7 = 0; /* zero or subnormal (< 2.23e-308) */
		return true;
	}

	exp = (int32_t)exp_raw - 1023;
	if (exp >= 9) {
		return false; /* |val| >= 512.0 deg: out of geographic range */
	}
	if (exp < -25) {
		*out_e7 = 0; /* |val| < 2.98e-8 < 0.5e-7: rounds to 0 */
		return true;
	}

	mant = (1ULL << 52) | frac; /* 53-bit significand */
	a_lo = mant & 0xFFFFFFFFULL;
	a_hi = mant >> 32;
	t0 = a_lo * 78125ULL;               /* <= 49 bits */
	t1 = a_hi * 78125ULL + (t0 >> 32);  /* <= 38 bits */
	prod_lo = (t0 & 0xFFFFFFFFULL) | (t1 << 32);
	prod_hi = t1 >> 32;                 /* <= 6 bits */

	eff_shift = 45 - exp;               /* strictly in [37, 70] */
	if (eff_shift < 64) {
		uint64_t half = 1ULL << (unsigned)(eff_shift - 1);
		uint64_t new_lo = prod_lo + half;
		if (new_lo < prod_lo) {
			prod_hi++;
		}
		prod_lo = new_lo;
		mag = (prod_hi << (unsigned)(64 - eff_shift)) |
		      (prod_lo >> (unsigned)eff_shift);
	} else if (eff_shift == 64) {
		mag = prod_hi + (prod_lo >> 63);
	} else {
		unsigned s = (unsigned)(eff_shift - 64); /* 1..6 */
		uint64_t half = 1ULL << (s - 1u);
		uint64_t rem_hi = prod_hi & ((1ULL << s) - 1ULL);
		mag = prod_hi >> s;
		if (rem_hi > half || (rem_hi == half && prod_lo != 0ULL)) {
			mag++;
		}
	}

	if (mag > 5120000000ULL) {
		return false;
	}
	*out_e7 = neg ? -(int64_t)mag : (int64_t)mag;
	return true;
}

/*
 * Convert signed degrees * 1e7 ([-1800000000, +1800000000]) into bit-exact IEEE-754 binary64
 * (round-to-nearest-even) using pure 53-step integer long division. Zero FP, zero 128-bit math.
 */
bool
rw_gps_e7_to_ieee754_f64(int64_t deg_e7, uint64_t *out_bits)
{
	bool neg;
	uint64_t mag, rem, den, mant;
	int32_t exp = 0;

	if (out_bits == NULL) {
		return false;
	}
	if (deg_e7 < -1800000000LL || deg_e7 > 1800000000LL) {
		return false;
	}
	if (deg_e7 == 0LL) {
		*out_bits = 0ULL;
		return true;
	}
	neg = (deg_e7 < 0LL);
	mag = neg ? (uint64_t)(-deg_e7) : (uint64_t)deg_e7;

	rem = mag;
	den = 10000000ULL;
	if (rem >= den) {
		while (rem >= (den << 1)) {
			den <<= 1;
			exp++;
		}
	} else {
		while (rem < den) {
			rem <<= 1;
			exp--;
		}
	}

	/* Now strictly den <= rem < 2 * den, den <= 1.28e9 < 2^31. Extract 53-bit significand. */
	mant = 0ULL;
	for (unsigned b = 0u; b < 53u; b++) {
		mant <<= 1;
		if (rem >= den) {
			rem -= den;
			mant |= 1ULL;
		}
		rem <<= 1;
	}
	/* Round-to-nearest-even from remaining fraction rem / (2 * den) */
	if (rem > den || (rem == den && (mant & 1ULL) != 0ULL)) {
		mant++;
		if (mant == (1ULL << 53)) {
			mant >>= 1;
			exp++;
		}
	}

	*out_bits = ((neg ? 1ULL : 0ULL) << 63) |
	            ((uint64_t)(uint32_t)(exp + 1023) << 52) |
	            (mant & ((1ULL << 52) - 1ULL));
	return true;
}

/*
 * Convert IEEE-754 binary32 (bits) to signed milli-units (val * 1000, rounded).
 * Rejects NaN and +/-Inf; saturates magnitudes exceeding +/-2,000,000,000 milli-units.
 *
 * Math: val * 1000 = mant * 125 / 2^(20 - exp), since 1000 = 125 * 8.
 */
bool
rw_gps_ieee754_f32_to_milli(uint32_t bits, int32_t *out_milli)
{
	bool neg;
	uint32_t exp_raw, frac;
	int32_t exp, eff_shift;
	uint64_t mant, prod, mag;

	if (out_milli == NULL) {
		return false;
	}
	neg = ((bits >> 31) & 1u) != 0u;
	exp_raw = (bits >> 23) & 0xFFu;
	frac = bits & 0x7FFFFFu;

	if (exp_raw == 0xFFu) {
		return false; /* NaN or Inf */
	}
	if (exp_raw == 0u) {
		*out_milli = 0;
		return true;
	}

	exp = (int32_t)exp_raw - 127;
	if (exp < -11) {
		*out_milli = 0; /* |val| < 0.000488 < 0.0005 */
		return true;
	}
	if (exp >= 21) {
		*out_milli = neg ? -2000000000 : 2000000000;
		return true;
	}

	mant = (1ULL << 23) | (uint64_t)frac; /* 24-bit */
	prod = mant * 125ULL;                 /* <= 31-bit */
	eff_shift = 20 - exp;                 /* strictly in [0, 31] */
	if (eff_shift == 0) {
		mag = prod;
	} else {
		uint64_t half = 1ULL << (unsigned)(eff_shift - 1);
		mag = (prod + half) >> (unsigned)eff_shift;
	}

	if (mag > 2000000000ULL) {
		mag = 2000000000ULL;
	}
	*out_milli = neg ? -(int32_t)mag : (int32_t)mag;
	return true;
}

/*
 * Convert signed milli-units ([-2,000,000,000, +2,000,000,000]) into bit-exact IEEE-754 binary32
 * (round-to-nearest-even) using pure 24-step integer long division. Zero FP, zero 128-bit math.
 */
bool
rw_gps_milli_to_ieee754_f32(int32_t milli, uint32_t *out_bits)
{
	bool neg;
	uint64_t mag, rem, den, mant;
	int32_t exp = 0;

	if (out_bits == NULL) {
		return false;
	}
	if (milli == 0) {
		*out_bits = 0u;
		return true;
	}
	neg = (milli < 0);
	mag = neg ? (uint64_t)(-(int64_t)milli) : (uint64_t)(int64_t)milli;
	if (mag > 2000000000ULL) {
		return false;
	}

	rem = mag;
	den = 1000ULL;
	if (rem >= den) {
		while (rem >= (den << 1)) {
			den <<= 1;
			exp++;
		}
	} else {
		while (rem < den) {
			rem <<= 1;
			exp--;
		}
	}

	mant = 0ULL;
	for (unsigned b = 0u; b < 24u; b++) {
		mant <<= 1;
		if (rem >= den) {
			rem -= den;
			mant |= 1ULL;
		}
		rem <<= 1;
	}
	if (rem > den || (rem == den && (mant & 1ULL) != 0ULL)) {
		mant++;
		if (mant == (1ULL << 24)) {
			mant >>= 1;
			exp++;
		}
	}

	*out_bits = ((neg ? 1u : 0u) << 31) |
	            ((uint32_t)(exp + 127) << 23) |
	            ((uint32_t)mant & 0x7FFFFFu);
	return true;
}

static int
gps_hex_nibble(char c)
{
	if (c >= '0' && c <= '9') {
		return (int)(c - '0');
	}
	if (c >= 'A' && c <= 'F') {
		return (int)(c - 'A' + 10);
	}
	if (c >= 'a' && c <= 'f') {
		return (int)(c - 'a' + 10);
	}
	return -1;
}

bool
rw_gps_nmea_verify_checksum(const char *s, size_t len)
{
	uint8_t acc = 0u;
	size_t i = 0u;
	int hi, lo;

	if (s == NULL || len < 5u || s[0] != '$') {
		return false;
	}
	for (i = 1u; i < len; i++) {
		char c = s[i];
		if (c == '*') {
			break;
		}
		if ((unsigned char)c < 0x20u || (unsigned char)c > 0x7Eu) {
			return false;
		}
		acc ^= (uint8_t)c;
	}
	if (i >= len || s[i] != '*' || i + 2u >= len) {
		return false;
	}
	hi = gps_hex_nibble(s[i + 1u]);
	lo = gps_hex_nibble(s[i + 2u]);
	if (hi < 0 || lo < 0) {
		return false;
	}
	return acc == (uint8_t)((hi << 4) | lo);
}

/* ========================================================================== *
 * Section 2: QMI TLV helpers & QMI_LOC wire-format encoders/decoders         *
 * ========================================================================== */

static bool
gps_qmi_find_tlv(const uint8_t *tlvs, uint32_t tlv_len, uint8_t want_type,
    const uint8_t **val_out, uint16_t *len_out)
{
	uint32_t off = 0u;

	if (tlvs == NULL) {
		return false;
	}
	while (off + 3u <= tlv_len) {
		uint8_t t = tlvs[off];
		uint16_t l = gps_rd16(tlvs + off + 1u);
		if ((uint32_t)l > tlv_len - off - 3u) {
			break;
		}
		if (t == want_type) {
			if (val_out != NULL) {
				*val_out = tlvs + off + 3u;
			}
			if (len_out != NULL) {
				*len_out = l;
			}
			return true;
		}
		off += 3u + (uint32_t)l;
	}
	return false;
}

static bool
gps_qmi_tlv_put(uint8_t *buf, uint32_t cap, uint32_t *pos, uint8_t type,
    const void *val, uint16_t len)
{
	if (buf == NULL || pos == NULL || *pos > cap || (uint32_t)len + 3u > cap - *pos) {
		return false;
	}
	buf[*pos] = type;
	gps_wr16(buf + *pos + 1u, len);
	if (len > 0u && val != NULL) {
		memcpy(buf + *pos + 3u, val, len);
	}
	*pos += 3u + (uint32_t)len;
	return true;
}

static uint32_t
gps_qmi_finish_req(uint8_t *out, uint32_t total_len, uint16_t txn, uint16_t msg_id)
{
	if (total_len < RW_GPS_QMI_HDR_LEN || total_len > RW_GPS_QMI_HDR_LEN + 0xFFFFu) {
		return 0u;
	}
	out[0] = RW_GPS_QMI_FLAG_REQ;
	gps_wr16(out + 1u, txn);
	gps_wr16(out + 3u, msg_id);
	gps_wr16(out + 5u, (uint16_t)(total_len - RW_GPS_QMI_HDR_LEN));
	return total_len;
}

uint32_t
rw_gps_encode_empty_req(uint8_t *out, uint32_t cap, uint16_t txn, uint16_t msg_id)
{
	if (out == NULL || cap < RW_GPS_QMI_HDR_LEN) {
		return 0u;
	}
	return gps_qmi_finish_req(out, RW_GPS_QMI_HDR_LEN, txn, msg_id);
}

uint32_t
rw_gps_encode_reg_events_req(uint8_t *out, uint32_t cap, uint16_t txn, uint64_t event_mask)
{
	uint32_t pos = RW_GPS_QMI_HDR_LEN;
	uint8_t mask_le[8];

	if (out == NULL || cap < RW_GPS_QMI_HDR_LEN + 11u) {
		return 0u;
	}
	gps_wr64(mask_le, event_mask);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x01u, mask_le, sizeof(mask_le))) {
		return 0u;
	}
	return gps_qmi_finish_req(out, pos, txn, RW_GPS_LOC_REG_EVENTS);
}

uint32_t
rw_gps_encode_start_req_ex(uint8_t *out, uint32_t cap, uint16_t txn, uint8_t session_id,
    uint32_t recurrence, uint32_t accuracy_level, uint32_t intermediate_state, uint32_t min_interval_ms)
{
	uint32_t pos = RW_GPS_QMI_HDR_LEN;
	uint8_t u32_le[4];

	if (out == NULL || cap < RW_GPS_QMI_HDR_LEN + 32u) {
		return 0u;
	}
	if (recurrence != (uint32_t)RW_GPS_RECURRENCE_PERIODIC &&
	    recurrence != (uint32_t)RW_GPS_RECURRENCE_SINGLE) {
		recurrence = (uint32_t)RW_GPS_RECURRENCE_PERIODIC;
	}
	if (accuracy_level < (uint32_t)RW_GPS_ACCURACY_LOW ||
	    accuracy_level > (uint32_t)RW_GPS_ACCURACY_HIGH) {
		accuracy_level = (uint32_t)RW_GPS_ACCURACY_HIGH;
	}
	if (intermediate_state != (uint32_t)RW_GPS_INTERMEDIATE_ENABLE &&
	    intermediate_state != (uint32_t)RW_GPS_INTERMEDIATE_DISABLE) {
		intermediate_state = (uint32_t)RW_GPS_INTERMEDIATE_ENABLE;
	}
	if (min_interval_ms < 200u) {
		min_interval_ms = 200u;
	} else if (min_interval_ms > 60000u) {
		min_interval_ms = 60000u;
	}

	if (!gps_qmi_tlv_put(out, cap, &pos, 0x01u, &session_id, 1u)) {
		return 0u;
	}
	gps_wr32(u32_le, recurrence);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x10u, u32_le, 4u)) {
		return 0u;
	}
	/* Upstream location_service_v02.h TLV 0x11: horizontalAccuracyLevel (1=LOW/2=MED/3=HIGH) */
	gps_wr32(u32_le, accuracy_level);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x11u, u32_le, 4u)) {
		return 0u;
	}
	gps_wr32(u32_le, intermediate_state);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x12u, u32_le, 4u)) {
		return 0u;
	}
	gps_wr32(u32_le, min_interval_ms);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x13u, u32_le, 4u)) {
		return 0u;
	}
	return gps_qmi_finish_req(out, pos, txn, RW_GPS_LOC_START);
}

uint32_t
rw_gps_encode_start_req(uint8_t *out, uint32_t cap, uint16_t txn, uint8_t session_id,
    uint32_t recurrence, uint32_t intermediate_state, uint32_t min_interval_ms)
{
	return rw_gps_encode_start_req_ex(out, cap, txn, session_id, recurrence,
	    (uint32_t)RW_GPS_ACCURACY_HIGH, intermediate_state, min_interval_ms);
}

uint32_t
rw_gps_encode_stop_req(uint8_t *out, uint32_t cap, uint16_t txn, uint8_t session_id)
{
	uint32_t pos = RW_GPS_QMI_HDR_LEN;

	if (out == NULL || cap < RW_GPS_QMI_HDR_LEN + 4u) {
		return 0u;
	}
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x01u, &session_id, 1u)) {
		return 0u;
	}
	return gps_qmi_finish_req(out, pos, txn, RW_GPS_LOC_STOP);
}

/* 0x004A SET_OPERATION_MODE: TLV 0x01 u32 op_mode (libqmi qmi-service-loc.json) */
uint32_t
rw_gps_encode_set_op_mode_req(uint8_t *out, uint32_t cap, uint16_t txn, uint32_t op_mode)
{
	uint32_t pos = RW_GPS_QMI_HDR_LEN;
	uint8_t u32_le[4];

	if (out == NULL || cap < RW_GPS_QMI_HDR_LEN + 7u) {
		return 0u;
	}
	if (op_mode < (uint32_t)RW_GPS_OPMODE_DEFAULT || op_mode > (uint32_t)RW_GPS_OPMODE_WWAN) {
		return 0u;
	}
	gps_wr32(u32_le, op_mode);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x01u, u32_le, 4u)) {
		return 0u;
	}
	return gps_qmi_finish_req(out, pos, txn, RW_GPS_LOC_SET_OPERATION_MODE);
}

/* 0x003E SET_NMEA_TYPES: TLV 0x01 u32 nmea_mask (libqmi qmi-service-loc.json) */
uint32_t
rw_gps_encode_set_nmea_types_req(uint8_t *out, uint32_t cap, uint16_t txn, uint32_t nmea_mask)
{
	uint32_t pos = RW_GPS_QMI_HDR_LEN;
	uint8_t u32_le[4];

	if (out == NULL || cap < RW_GPS_QMI_HDR_LEN + 7u) {
		return 0u;
	}
	gps_wr32(u32_le, nmea_mask);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x01u, u32_le, 4u)) {
		return 0u;
	}
	return gps_qmi_finish_req(out, pos, txn, RW_GPS_LOC_SET_NMEA_TYPES);
}

/*
 * 0x0038 INJECT_UTC_TIME (libqmi qmi-service-loc.json):
 *   TLV 0x01: u64 utc_time_ms (mandatory)
 *   TLV 0x02: u32 time_unc_ms (mandatory)
 *   TLV 0x10: s32 time_source (optional, QmiLocInjectedTimeSource)
 */
uint32_t
rw_gps_encode_inject_utc_req(uint8_t *out, uint32_t cap, uint16_t txn,
    uint64_t utc_time_ms, uint32_t time_unc_ms, int32_t time_source)
{
	uint32_t pos = RW_GPS_QMI_HDR_LEN;
	uint8_t b8[8], b4[4];

	if (out == NULL || utc_time_ms == 0ULL || cap < RW_GPS_QMI_HDR_LEN + 25u) {
		return 0u;
	}
	if (time_unc_ms == 0u) {
		time_unc_ms = 2000u;
	}
	if (time_source < (int32_t)RW_GPS_TIME_SRC_UNKNOWN ||
	    time_source > (int32_t)RW_GPS_TIME_SRC_NTS) {
		time_source = (int32_t)RW_GPS_TIME_SRC_AP;
	}

	gps_wr64(b8, utc_time_ms);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x01u, b8, 8u)) {
		return 0u;
	}
	gps_wr32(b4, time_unc_ms);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x02u, b4, 4u)) {
		return 0u;
	}
	gps_wr32(b4, (uint32_t)time_source);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x10u, b4, 4u)) {
		return 0u;
	}
	return gps_qmi_finish_req(out, pos, txn, RW_GPS_LOC_INJECT_UTC_TIME);
}

/*
 * 0x0039 INJECT_POSITION (libqmi qmi-service-loc.json):
 *   TLV 0x10: f64 lat | TLV 0x11: f64 lon | TLV 0x12: f32 hor_unc_m
 *   TLV 0x13: u8 hor_conf | TLV 0x14: u32 hor_rel
 *   TLV 0x1B: u64 utc_ms (optional if non-zero) | TLV 0x1D: u32 pos_source
 * Pure-integer IEEE-754 encoding; zero FP/NEON instructions.
 */
uint32_t
rw_gps_encode_inject_pos_req(uint8_t *out, uint32_t cap, uint16_t txn,
    const struct redwood_gps_ioctl_pos *p)
{
	uint32_t pos = RW_GPS_QMI_HDR_LEN;
	uint64_t lat_bits = 0ULL, lon_bits = 0ULL;
	uint32_t unc_bits = 0u;
	uint8_t b8[8], b4[4], conf;
	uint32_t rel, src;

	if (out == NULL || p == NULL || cap < RW_GPS_QMI_HDR_LEN + 60u) {
		return 0u;
	}
	if (p->lat_e7 < -900000000LL || p->lat_e7 > 900000000LL ||
	    p->lon_e7 < -1800000000LL || p->lon_e7 > 1800000000LL ||
	    p->hor_unc_mm <= 0) {
		return 0u;
	}
	if (!rw_gps_e7_to_ieee754_f64(p->lat_e7, &lat_bits) ||
	    !rw_gps_e7_to_ieee754_f64(p->lon_e7, &lon_bits) ||
	    !rw_gps_milli_to_ieee754_f32(p->hor_unc_mm, &unc_bits)) {
		return 0u;
	}

	conf = (p->hor_conf == 0u || p->hor_conf > 99u) ? 68u : p->hor_conf;
	rel = (p->hor_rel == 0u || p->hor_rel > (uint32_t)RW_GPS_REL_HIGH) ?
	    (uint32_t)RW_GPS_REL_MEDIUM : (uint32_t)p->hor_rel;
	src = (p->pos_source > (uint32_t)RW_GPS_POS_SRC_OTHER) ?
	    (uint32_t)RW_GPS_POS_SRC_WIFI : p->pos_source;

	gps_wr64(b8, lat_bits);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x10u, b8, 8u)) {
		return 0u;
	}
	gps_wr64(b8, lon_bits);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x11u, b8, 8u)) {
		return 0u;
	}
	gps_wr32(b4, unc_bits);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x12u, b4, 4u)) {
		return 0u;
	}
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x13u, &conf, 1u)) {
		return 0u;
	}
	gps_wr32(b4, rel);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x14u, b4, 4u)) {
		return 0u;
	}
	if (p->utc_ms != 0ULL) {
		gps_wr64(b8, p->utc_ms);
		if (!gps_qmi_tlv_put(out, cap, &pos, 0x1Bu, b8, 8u)) {
			return 0u;
		}
	}
	gps_wr32(b4, src);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x1Du, b4, 4u)) {
		return 0u;
	}
	return gps_qmi_finish_req(out, pos, txn, RW_GPS_LOC_INJECT_POSITION);
}

/*
 * 0x0035 INJECT_PREDICTED_ORBITS_DATA (libqmi qmi-service-loc.json):
 *   TLV 0x01: u32 total_size (mandatory)
 *   TLV 0x02: u16 total_parts (mandatory)
 *   TLV 0x03: u16 part_num (1-based, mandatory)
 *   TLV 0x04: u16 data_len + byte[data_len] (<= 1024 B, mandatory)
 *   TLV 0x10: u32 format_type (optional, 0 = XTRA)
 */
uint32_t
rw_gps_encode_inject_orbits_req(uint8_t *out, uint32_t cap, uint16_t txn,
    const struct redwood_gps_ioctl_xtra_part *part)
{
	uint32_t pos = RW_GPS_QMI_HDR_LEN;
	uint8_t b4[4], b2[2];
	uint32_t need;

	if (out == NULL || part == NULL) {
		return 0u;
	}
	if (part->total_size == 0u || part->total_parts == 0u ||
	    part->part_num == 0u || part->part_num > part->total_parts ||
	    part->data_len == 0u || part->data_len > RW_GPS_XTRA_MAX_PART_BYTES) {
		return 0u;
	}
	/* 7 hdr + 7(0x01) + 5(0x02) + 5(0x03) + (5 + data_len)(0x04) + 7(0x10) */
	need = RW_GPS_QMI_HDR_LEN + 29u + (uint32_t)part->data_len;
	if (cap < need) {
		return 0u;
	}

	gps_wr32(b4, part->total_size);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x01u, b4, 4u)) {
		return 0u;
	}
	gps_wr16(b2, part->total_parts);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x02u, b2, 2u)) {
		return 0u;
	}
	gps_wr16(b2, part->part_num);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x03u, b2, 2u)) {
		return 0u;
	}
	/* TLV 0x04: 2-byte array size prefix + payload */
	out[pos] = 0x04u;
	gps_wr16(out + pos + 1u, (uint16_t)(2u + part->data_len));
	gps_wr16(out + pos + 3u, part->data_len);
	memcpy(out + pos + 5u, part->data, part->data_len);
	pos += 5u + (uint32_t)part->data_len;

	gps_wr32(b4, (uint32_t)part->format_type);
	if (!gps_qmi_tlv_put(out, cap, &pos, 0x10u, b4, 4u)) {
		return 0u;
	}
	return gps_qmi_finish_req(out, pos, txn, RW_GPS_LOC_INJECT_PREDICTED_ORBITS);
}

bool
rw_gps_parse_qmi_result(const uint8_t *tlvs, uint32_t tlv_len,
    uint16_t *result_out, uint16_t *error_out)
{
	const uint8_t *v = NULL;
	uint16_t vl = 0u;

	if (!gps_qmi_find_tlv(tlvs, tlv_len, RW_GPS_QMI_TLV_RESULT, &v, &vl) || vl < 4u) {
		return false;
	}
	if (result_out != NULL) {
		*result_out = gps_rd16(v);
	}
	if (error_out != NULL) {
		*error_out = gps_rd16(v + 2u);
	}
	return true;
}

bool
rw_gps_parse_ind_status(const uint8_t *tlvs, uint32_t tlv_len, int32_t *status_out)
{
	const uint8_t *v = NULL;
	uint16_t vl = 0u;

	if (!gps_qmi_find_tlv(tlvs, tlv_len, 0x01u, &v, &vl) || vl < 4u) {
		return false;
	}
	if (status_out != NULL) {
		*status_out = (int32_t)gps_rd32(v);
	}
	return true;
}

bool
rw_gps_parse_position_ind(const uint8_t *tlvs, uint32_t tlv_len, struct rw_gps_pos_report *out)
{
	const uint8_t *v = NULL;
	uint16_t vl = 0u;
	int64_t deg_e7 = 0;
	int32_t milli = 0;

	if (tlvs == NULL || out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));

	/* Mandatory TLVs 0x01 (Session Status, u32) and 0x02 (Session ID, u8) */
	if (!gps_qmi_find_tlv(tlvs, tlv_len, 0x01u, &v, &vl) || vl < 4u) {
		return false;
	}
	out->session_status = gps_rd32(v);

	if (!gps_qmi_find_tlv(tlvs, tlv_len, 0x02u, &v, &vl) || vl < 1u) {
		return false;
	}
	out->session_id = v[0];

	/* Optional TLV 0x10: Latitude (IEEE-754 double, [-90, +90] deg) */
	if (gps_qmi_find_tlv(tlvs, tlv_len, 0x10u, &v, &vl) && vl >= 8u) {
		if (rw_gps_ieee754_f64_to_e7(gps_rd64(v), &deg_e7) &&
		    deg_e7 >= -900000000LL && deg_e7 <= 900000000LL) {
			out->lat_e7 = deg_e7;
			out->valid_mask |= RW_GPS_POS_VALID_LAT;
		}
	}

	/* Optional TLV 0x11: Longitude (IEEE-754 double, [-180, +180] deg) */
	if (gps_qmi_find_tlv(tlvs, tlv_len, 0x11u, &v, &vl) && vl >= 8u) {
		if (rw_gps_ieee754_f64_to_e7(gps_rd64(v), &deg_e7) &&
		    deg_e7 >= -1800000000LL && deg_e7 <= 1800000000LL) {
			out->lon_e7 = deg_e7;
			out->valid_mask |= RW_GPS_POS_VALID_LON;
		}
	}

	/* Optional TLV 0x12: Horizontal Uncertainty Circular (float meters -> mm) */
	if (gps_qmi_find_tlv(tlvs, tlv_len, 0x12u, &v, &vl) && vl >= 4u) {
		if (rw_gps_ieee754_f32_to_milli(gps_rd32(v), &milli) && milli >= 0) {
			out->hor_unc_mm = milli;
			out->valid_mask |= RW_GPS_POS_VALID_HOR_UNC;
		}
	}

	/* Optional TLV 0x18: Horizontal Speed (float m/s -> mm/s) */
	if (gps_qmi_find_tlv(tlvs, tlv_len, 0x18u, &v, &vl) && vl >= 4u) {
		if (rw_gps_ieee754_f32_to_milli(gps_rd32(v), &milli) && milli >= 0) {
			out->speed_mm_s = milli;
			out->valid_mask |= RW_GPS_POS_VALID_SPEED;
		}
	}

	/* Optional TLV 0x1B: Altitude from Sea Level (float meters -> mm) */
	if (gps_qmi_find_tlv(tlvs, tlv_len, 0x1Bu, &v, &vl) && vl >= 4u) {
		if (rw_gps_ieee754_f32_to_milli(gps_rd32(v), &milli)) {
			out->alt_msl_mm = milli;
			out->valid_mask |= RW_GPS_POS_VALID_ALT_MSL;
		}
	}

	/* Optional TLV 0x1C: Vertical Uncertainty (float meters -> mm) */
	if (gps_qmi_find_tlv(tlvs, tlv_len, 0x1Cu, &v, &vl) && vl >= 4u) {
		if (rw_gps_ieee754_f32_to_milli(gps_rd32(v), &milli) && milli >= 0) {
			out->vert_unc_mm = milli;
			out->valid_mask |= RW_GPS_POS_VALID_VERT_UNC;
		}
	}

	/* Optional TLV 0x20: Heading (float deg -> milli-deg) */
	if (gps_qmi_find_tlv(tlvs, tlv_len, 0x20u, &v, &vl) && vl >= 4u) {
		if (rw_gps_ieee754_f32_to_milli(gps_rd32(v), &milli) &&
		    milli >= 0 && milli <= 360000) {
			out->heading_mdeg = milli;
			out->valid_mask |= RW_GPS_POS_VALID_HEADING;
		}
	}

	/* Optional TLV 0x23: Technology Used (u32 bitmask) */
	if (gps_qmi_find_tlv(tlvs, tlv_len, 0x23u, &v, &vl) && vl >= 4u) {
		out->tech_mask = gps_rd32(v);
		out->valid_mask |= RW_GPS_POS_VALID_TECH;
	}

	/* Optional TLV 0x25: UTC Timestamp (u64 ms since epoch) */
	if (gps_qmi_find_tlv(tlvs, tlv_len, 0x25u, &v, &vl) && vl >= 8u) {
		out->utc_ms = gps_rd64(v);
		out->valid_mask |= RW_GPS_POS_VALID_UTC;
	}

	/* Optional TLV 0x27: GPS Date Time (u16 gps_week + u32 gps_tow_ms) */
	if (gps_qmi_find_tlv(tlvs, tlv_len, 0x27u, &v, &vl) && vl >= 6u) {
		out->gps_week = gps_rd16(v);
		out->gps_tow_ms = gps_rd32(v + 2u);
		out->valid_mask |= RW_GPS_POS_VALID_GPS_TIME;
	}

	/* Optional TLV 0x2B: Session Fix Count (u32) */
	if (gps_qmi_find_tlv(tlvs, tlv_len, 0x2Bu, &v, &vl) && vl >= 4u) {
		out->fix_count = gps_rd32(v);
		out->valid_mask |= RW_GPS_POS_VALID_FIX_COUNT;
	}

	/* Optional TLV 0x2C: Satellites Used (u8 count + count * u16 sv_id) */
	if (gps_qmi_find_tlv(tlvs, tlv_len, 0x2Cu, &v, &vl) && vl >= 1u) {
		uint8_t n = v[0];
		if (1u + (uint32_t)n * 2u <= (uint32_t)vl) {
			uint16_t keep = (n > RW_GPS_MAX_SATS_USED) ? RW_GPS_MAX_SATS_USED : n;
			out->sats_used_cnt = keep;
			for (uint16_t i = 0u; i < keep; i++) {
				out->sats_used[i] = gps_rd16(v + 1u + (uint32_t)i * 2u);
			}
			out->valid_mask |= RW_GPS_POS_VALID_SATS_USED;
		}
	}

	return true;
}

/*
 * Parse QMI_LOC 0x0025 GNSS Sv Info Indication:
 *   TLV 0x01: u8 altitude_assumed (mandatory)
 *   TLV 0x10: u8 count + count * 28-byte packed SV element:
 *       +0: u32 valid_mask | +4: u32 system | +8: u16 sv_id | +10: u8 health |
 *       +11: u32 status | +15: u8 nav_data | +16: f32 elev | +20: f32 azim | +24: f32 snr
 */
bool
rw_gps_parse_sv_info_ind(const uint8_t *tlvs, uint32_t tlv_len, struct rw_gps_sv_report *out)
{
	const uint8_t *v = NULL;
	uint16_t vl = 0u;

	if (tlvs == NULL || out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));

	if (!gps_qmi_find_tlv(tlvs, tlv_len, 0x01u, &v, &vl) || vl < 1u) {
		return false;
	}
	out->altitude_assumed = (v[0] != 0u);

	if (gps_qmi_find_tlv(tlvs, tlv_len, 0x10u, &v, &vl) && vl >= 1u) {
		uint8_t raw_cnt = v[0];
		uint32_t max_fit = ((uint32_t)vl - 1u) / 28u;
		uint32_t avail = ((uint32_t)raw_cnt < max_fit) ? (uint32_t)raw_cnt : max_fit;
		uint32_t keep = (avail > RW_GPS_MAX_SV_ENTRIES) ? RW_GPS_MAX_SV_ENTRIES : avail;

		out->total_in_pkt = raw_cnt;
		out->count = (uint8_t)keep;
		for (uint32_t i = 0u; i < keep; i++) {
			const uint8_t *e = v + 1u + i * 28u;
			struct rw_gps_sv_entry *dst = &out->entries[i];
			int32_t m = 0;

			dst->valid_mask = gps_rd32(e + 0u);
			dst->system = gps_rd32(e + 4u);
			dst->sv_id = gps_rd16(e + 8u);
			dst->health = e[10];
			dst->status = gps_rd32(e + 11u);
			dst->nav_data = e[15];
			if ((dst->valid_mask & (1u << 5)) != 0u &&
			    rw_gps_ieee754_f32_to_milli(gps_rd32(e + 16u), &m)) {
				dst->elev_mdeg = m;
			}
			if ((dst->valid_mask & (1u << 6)) != 0u &&
			    rw_gps_ieee754_f32_to_milli(gps_rd32(e + 20u), &m)) {
				dst->azim_mdeg = m;
			}
			if ((dst->valid_mask & (1u << 7)) != 0u &&
			    rw_gps_ieee754_f32_to_milli(gps_rd32(e + 24u), &m) && m >= 0) {
				dst->snr_mdb = m;
				if (m > out->max_snr_mdb) {
					out->max_snr_mdb = m;
				}
			}
			if (dst->status == (uint32_t)RW_GPS_SV_TRACKING) {
				out->tracking_count++;
			}
			if (dst->system < 6u) {
				out->sys_counts[dst->system]++;
			} else {
				out->sys_counts[0]++;
			}
		}
	}
	return true;
}

bool
rw_gps_parse_nmea_ind(const uint8_t *tlvs, uint32_t tlv_len, char *out, size_t cap, bool *csum_ok)
{
	const uint8_t *v = NULL;
	uint16_t vl = 0u;
	size_t n = 0u;

	if (tlvs == NULL || out == NULL || cap < 2u) {
		return false;
	}
	out[0] = '\0';
	if (csum_ok != NULL) {
		*csum_ok = false;
	}
	if (!gps_qmi_find_tlv(tlvs, tlv_len, 0x01u, &v, &vl) || vl == 0u) {
		return false;
	}

	/* Copy printable ASCII portion, stripping trailing CR/LF/NUL */
	while (n < (size_t)vl && n + 1u < cap) {
		uint8_t c = v[n];
		if (c == '\0' || c == '\r' || c == '\n') {
			break;
		}
		if (c < 0x20u || c > 0x7Eu) {
			return false;
		}
		out[n] = (char)c;
		n++;
	}
	out[n] = '\0';
	if (n == 0u) {
		return false;
	}
	if (csum_ok != NULL) {
		*csum_ok = rw_gps_nmea_verify_checksum(out, n);
	}
	return true;
}

/* ========================================================================== *
 * Section 3: Zero-heap fixed event & NMEA ring buffers                       *
 * ========================================================================== */

void
rw_gps_ring_reset(struct rw_gps_ring *r)
{
	if (r != NULL) {
		memset(r, 0, sizeof(*r));
	}
}

void
rw_gps_ring_push_event(struct rw_gps_ring *r, const struct redwood_gps_event *ev)
{
	if (r == NULL || ev == NULL) {
		return;
	}
	if ((r->evt_tail - r->evt_head) >= RW_GPS_EVT_RING_CAP) {
		r->evt_head++;
		r->evt_drops++;
		for (uint32_t i = 0u; i < RW_GPS_MAX_READERS; i++) {
			if (r->readers[i].active &&
			    (r->evt_tail - r->readers[i].head) >= RW_GPS_EVT_RING_CAP) {
				r->readers[i].head = r->evt_head;
			}
		}
	}
	r->evts[r->evt_tail & (RW_GPS_EVT_RING_CAP - 1u)] = *ev;
	r->evt_tail++;
}

bool
rw_gps_ring_pop_event(struct rw_gps_ring *r, struct redwood_gps_event *out)
{
	if (r == NULL || out == NULL || r->evt_head == r->evt_tail) {
		return false;
	}
	*out = r->evts[r->evt_head & (RW_GPS_EVT_RING_CAP - 1u)];
	r->evt_head++;
	return true;
}

static struct rw_gps_reader_slot *
gps_ring_find_or_alloc_reader(struct rw_gps_ring *r, int32_t pid)
{
	uint32_t free_idx = RW_GPS_MAX_READERS;
	uint32_t lru_idx = 0u;
	uint32_t lru_seq = 0xFFFFFFFFu;

	for (uint32_t i = 0u; i < RW_GPS_MAX_READERS; i++) {
		if (r->readers[i].active && r->readers[i].pid == pid) {
			r->readers[i].last_use_seq = ++r->reader_use_seq;
			return &r->readers[i];
		}
		if (!r->readers[i].active && free_idx == RW_GPS_MAX_READERS) {
			free_idx = i;
		}
		if (r->readers[i].active && r->readers[i].last_use_seq <= lru_seq) {
			lru_seq = r->readers[i].last_use_seq;
			lru_idx = i;
		}
	}
	uint32_t dst = (free_idx < RW_GPS_MAX_READERS) ? free_idx : lru_idx;
	r->readers[dst].active = true;
	r->readers[dst].pid = pid;
	r->readers[dst].head = r->evt_head;
	r->readers[dst].last_use_seq = ++r->reader_use_seq;
	return &r->readers[dst];
}

bool
rw_gps_ring_has_event_for_pid(struct rw_gps_ring *r, int32_t pid)
{
	struct rw_gps_reader_slot *sl;

	if (r == NULL) {
		return false;
	}
	if (pid <= 0) {
		return r->evt_head != r->evt_tail;
	}
	sl = gps_ring_find_or_alloc_reader(r, pid);
	if ((r->evt_tail - sl->head) > RW_GPS_EVT_RING_CAP) {
		sl->head = r->evt_head;
	}
	return sl->head != r->evt_tail;
}

bool
rw_gps_ring_pop_event_for_pid(struct rw_gps_ring *r, int32_t pid, struct redwood_gps_event *out)
{
	struct rw_gps_reader_slot *sl;

	if (r == NULL || out == NULL) {
		return false;
	}
	if (pid <= 0) {
		return rw_gps_ring_pop_event(r, out);
	}
	sl = gps_ring_find_or_alloc_reader(r, pid);
	if ((r->evt_tail - sl->head) > RW_GPS_EVT_RING_CAP) {
		sl->head = r->evt_head;
	}
	if (sl->head == r->evt_tail) {
		return false;
	}
	*out = r->evts[sl->head & (RW_GPS_EVT_RING_CAP - 1u)];
	sl->head++;
	return true;
}

void
rw_gps_ring_release_pid(struct rw_gps_ring *r, int32_t pid)
{
	if (r == NULL || pid <= 0) {
		return;
	}
	for (uint32_t i = 0u; i < RW_GPS_MAX_READERS; i++) {
		if (r->readers[i].active && r->readers[i].pid == pid) {
			r->readers[i].active = false;
			r->readers[i].pid = 0;
			r->readers[i].head = 0u;
			r->readers[i].last_use_seq = 0u;
		}
	}
}

void
rw_gps_ring_push_nmea(struct rw_gps_ring *r, uint64_t ts_abs, const char *sentence, bool csum_ok)
{
	struct redwood_gps_nmea_record *dst;
	size_t n = 0u;

	if (r == NULL || sentence == NULL) {
		return;
	}
	while (n + 1u < RW_GPS_MAX_NMEA_LEN && sentence[n] != '\0') {
		n++;
	}
	if (n == 0u) {
		return;
	}
	if ((r->nmea_tail - r->nmea_head) >= RW_GPS_NMEA_RING_CAP) {
		r->nmea_head++;
		r->nmea_drops++;
	}
	dst = &r->nmeas[r->nmea_tail & (RW_GPS_NMEA_RING_CAP - 1u)];
	memset(dst, 0, sizeof(*dst));
	dst->timestamp_abs = ts_abs;
	dst->len = (uint16_t)n;
	dst->flags = csum_ok ? 1u : 0u;
	dst->seq = ++r->nmea_seq;
	memcpy(dst->sentence, sentence, n);
	dst->sentence[n] = '\0';
	r->nmea_tail++;
}

bool
rw_gps_ring_pop_nmea(struct rw_gps_ring *r, struct redwood_gps_nmea_record *out)
{
	if (r == NULL || out == NULL || r->nmea_head == r->nmea_tail) {
		return false;
	}
	*out = r->nmeas[r->nmea_head & (RW_GPS_NMEA_RING_CAP - 1u)];
	r->nmea_head++;
	return true;
}

/* ========================================================================== *
 * Section 4: Stage 1 read-only probe & Stage 2 live positioning engine       *
 * ========================================================================== */

static const uint16_t gps_ro_msg_ids[RW_GPS_RO_QUERY_COUNT] = {
	RW_GPS_LOC_GET_SUPPORTED_MSGS,          /* 0x001E: RESP-only */
	RW_GPS_LOC_GET_ENGINE_LOCK,             /* 0x003B: RESP + IND */
	RW_GPS_LOC_GET_OPERATION_MODE,          /* 0x004B: RESP + IND */
	RW_GPS_LOC_GET_NMEA_TYPES,              /* 0x003F: RESP + IND */
	RW_GPS_LOC_GET_ORBITS_SOURCE,           /* 0x0036: RESP + IND */
};

static int
gps_ro_index_for_msg(uint16_t msg_id)
{
	for (unsigned i = 0u; i < RW_GPS_RO_QUERY_COUNT; i++) {
		if (gps_ro_msg_ids[i] == msg_id) {
			return (int)i;
		}
	}
	return -1;
}

static uint16_t
gps_alloc_txn(struct rw_gps_probe_state *st)
{
	uint16_t t = st->next_txn++;
	if (t < 0x0200u) {
		t = 0x0200u;
		st->next_txn = 0x0201u;
	}
	return t;
}

void
rw_gps_state_reset(struct rw_gps_probe_state *st)
{
	if (st == NULL) {
		return;
	}
	memset(st, 0, sizeof(*st));
	st->initialized = true;
	st->lun5_touched = false; /* absolute safety invariant */
	st->dms_op_mode = -1;
	st->xtra_last_ind_status = -1;
	st->next_txn = 0x0200u;
	st->desired_op_mode = (uint32_t)RW_GPS_OPMODE_STANDALONE;
	st->desired_nmea_mask = RW_GPS_NMEA_DEFAULT_MASK;
	st->desired_min_interval_ms = 1000u;
	st->desired_session_id = 1u;
	st->desired_accuracy_level = (uint8_t)RW_GPS_ACCURACY_HIGH;
	for (unsigned i = 0u; i < RW_GPS_RO_QUERY_COUNT; i++) {
		st->ro[i].ind_status = -1;
	}
}

void
rw_gps_state_on_qrtr_server(struct rw_gps_probe_state *st, uint32_t svc,
    uint32_t inst_word, uint32_t node, uint32_t port)
{
	if (st == NULL) {
		return;
	}
	if (svc == RW_GPS_QRTR_SVC_LOC) {
		if (!st->loc_found) {
			st->loc_found = true;
			st->loc_node = node;
			st->loc_port = port;
			st->loc_ver = inst_word & 0xFFu;
			st->loc_inst = inst_word >> 8;
		} else if (st->loc_node != node || st->loc_port != port) {
			/*
			 * Wave 21/24: MPSS SSR / QMI_LOC service restart on a new QRTR endpoint.
			 * Rebind cleanly, reset Stage 1 RO slots so capabilities re-probe cleanly,
			 * clear stale inflight/session state, and auto-rearm Stage 2 if it was active.
			 */
			bool was_active = st->stage2_active;
			st->loc_node = node;
			st->loc_port = port;
			st->loc_ver = inst_word & 0xFFu;
			st->loc_inst = inst_word >> 8;
			st->ro_sent_mask = 0u;
			st->ro_resp_ok_mask = 0u;
			st->ro_ind_ok_mask = 0u;
			st->ro_offline_mask = 0u;
			st->ro_first_sent_ms = 0ULL;
			for (unsigned i = 0u; i < RW_GPS_RO_QUERY_COUNT; i++) {
				memset(&st->ro[i], 0, sizeof(st->ro[i]));
				st->ro[i].ind_status = -1;
			}
			st->stage2_active = false;
			st->fix_session_state = 0u;
			st->engine_state = (uint32_t)RW_GPS_ENGINE_UNKNOWN;
			st->stage2_start_ms = 0ULL;
			st->first_fix_ms = 0ULL;
			st->reg_events_fallback = false;
			st->xtra_inflight = false;
			st->xtra_sent_ms = 0ULL;
			st->orbits_valid_hours = 0u;
			st->orbits_valid_start_utc = 0ULL;
			if (was_active) {
				st->pending_cmd_mask |= RW_GPS_CMD_SET_NMEA | RW_GPS_CMD_SET_OPMODE |
				    RW_GPS_CMD_START_SESSION;
				st->pending_cmd_mask &= ~RW_GPS_CMD_STOP_SESSION;
			}
		}
	} else if (svc == RW_GPS_QRTR_SVC_GNSS_CDFW) {
		st->cdfw_found = true;
	} else if (svc == RW_GPS_QRTR_SVC_SLIM) {
		st->slim_found = true;
	}
}

/*
 * Wave 30: Clean MPSS transport disconnect / SSR unbind state transition.
 * Preserves active Stage 2 session intent into pending_cmd_mask so subsequent
 * redwood_gps_bind_transport() + QRTR LOC re-discovery seamlessly re-arms GNSS,
 * while clearing loc_found and stale ephemeris validity so redwood_gnssd observes
 * a clean 0 -> 1 reconnect edge and immediately re-injects UTC/POS/XTRA.
 */
void
rw_gps_state_on_transport_unbind(struct rw_gps_probe_state *st)
{
	if (st == NULL) {
		return;
	}
	bool was_active = st->stage2_active;
	st->transport_bound = false;
	st->loc_found = false;
	st->stage2_active = false;
	st->fix_session_state = 0u;
	st->engine_state = (uint32_t)RW_GPS_ENGINE_UNKNOWN;
	st->stage2_start_ms = 0ULL;
	st->first_fix_ms = 0ULL;
	st->xtra_inflight = false;
	st->xtra_sent_ms = 0ULL;
	st->orbits_valid_hours = 0u;
	st->orbits_valid_start_utc = 0ULL;
	if (was_active) {
		st->pending_cmd_mask |= RW_GPS_CMD_SET_NMEA | RW_GPS_CMD_SET_OPMODE |
		    RW_GPS_CMD_START_SESSION;
		st->pending_cmd_mask &= ~RW_GPS_CMD_STOP_SESSION;
	}
}

void
rw_gps_state_on_dms_op_mode(struct rw_gps_probe_state *st, int32_t op_mode)
{
	int32_t prev;

	if (st == NULL) {
		return;
	}
	prev = st->dms_op_mode;
	st->dms_op_mode = op_mode;
	/*
	 * MPSS transitions -1 -> 5(SHUTTING_DOWN)/3(OFFLINE) -> 0(ONLINE) during cold bring-up.
	 * Automatically re-arm any Stage 1 RO queries that were blocked by PHONE_OFFLINE once ONLINE.
	 */
	if (op_mode == 0 && prev != 0 && st->ro_offline_mask != 0u) {
		for (unsigned i = 1u; i < RW_GPS_RO_QUERY_COUNT; i++) {
			if ((st->ro_offline_mask & (1u << i)) != 0u) {
				st->ro[i].sent = false;
				st->ro[i].resp_rx = false;
				st->ro[i].ind_rx = false;
				st->ro[i].ind_status = -1;
				st->ro_sent_mask &= ~(1u << i);
			}
		}
		st->ro_offline_mask = 0u;
	}
}

/*
 * Stage 1 strictly read-only probe dispatcher:
 *   Sends each of the 5 zero-payload read-only QMI_LOC queries once after service 16
 *   is observed on QRTR. Never writes NV, EFS, or GNSS configuration registers.
 */
uint32_t
rw_gps_state_poll_stage1(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, uint64_t now_ms)
{
	uint32_t sent_now = 0u;
	uint8_t pkt[RW_GPS_MAX_QMI_REQ];

	if (st == NULL || tx_fn == NULL || !st->loc_found) {
		return 0u;
	}
	for (unsigned i = 0u; i < RW_GPS_RO_QUERY_COUNT; i++) {
		uint16_t txn;
		uint32_t len;
		int rc;

		if (st->ro[i].sent) {
			continue;
		}
		txn = (uint16_t)(0x100u + i);
		len = rw_gps_encode_empty_req(pkt, sizeof(pkt), txn, gps_ro_msg_ids[i]);
		if (len == 0u) {
			continue;
		}
		rc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len);
		if (rc == 0) {
			st->ro[i].sent = true;
			st->ro[i].txn = txn;
			st->ro_sent_mask |= (1u << i);
			st->tx_packets++;
			if (st->ro_first_sent_ms == 0ULL) {
				st->ro_first_sent_ms = now_ms;
			}
			sent_now++;
		} else {
			st->tx_errors++;
			break; /* back off until next poll tick */
		}
	}
	return sent_now;
}

/*
 * Wave 31: Bounded serialized recovery for Stage 1 read-only QMI_LOC queries.
 * On SM8750 MPSS, issuing all 5 Stage 1 RO queries back-to-back during early cold boot
 * can return QMI_ERR_INTERNAL (3) on 0x003F GET_NMEA_TYPES (e3=3,i3=-1) or drop the
 * async 0x0036 GET_ORBITS_SOURCE IND (e4=0,i4=-1). Re-probe at most ONE eligible slot
 * per >=2000ms window (bounded to RW_GPS_RO_MAX_RETRIES=2 attempts, skipping permanently
 * unsupported slots and zero LUN5 writes), plus one post-SET_NMEA 0x003F check.
 */
void
rw_gps_ro_retry_reset(struct rw_gps_ro_retry_ctx *rc)
{
	if (rc == NULL) {
		return;
	}
	memset(rc, 0, sizeof(*rc));
}

bool
rw_gps_ro_slot_needs_serial_retry(const struct rw_gps_probe_state *st,
    const struct rw_gps_ro_retry_ctx *rc, unsigned idx)
{
	if (st == NULL || rc == NULL || idx == 0u || idx >= RW_GPS_RO_QUERY_COUNT) {
		return false;
	}
	if (!st->ro[idx].sent) {
		return false;
	}
	if (st->ro_supp_mask != 0u && (st->ro_supp_mask & (1u << idx)) == 0u) {
		return false;
	}
	if ((st->ro_ind_ok_mask & (1u << idx)) != 0u) {
		return false;
	}
	if ((st->ro_offline_mask & (1u << idx)) != 0u) {
		return false;
	}
	if (rc->retries[idx] >= RW_GPS_RO_MAX_RETRIES) {
		return false;
	}
	if (st->ro[idx].resp_rx && st->ro[idx].qmi_result != 0u &&
	    st->ro[idx].qmi_error == RW_GPS_QMI_ERR_NOT_SUPPORTED) {
		return false;
	}
	if (st->ro[idx].ind_rx && st->ro[idx].ind_status == RW_GPS_IND_UNSUPPORTED) {
		return false;
	}
	/* Eligible: transient RESP error (e.g. e3=3 QMI_ERR_INTERNAL) or missing IND (e4=0,i4=-1) */
	if (st->ro[idx].resp_rx && st->ro[idx].qmi_result != 0u) {
		return true;
	}
	if (st->ro[idx].resp_rx && st->ro[idx].qmi_result == 0u && !st->ro[idx].ind_rx) {
		return true;
	}
	return false;
}

uint32_t
rw_gps_state_poll_stage1_recovery(struct rw_gps_probe_state *st,
    struct rw_gps_ro_retry_ctx *rc, rw_gps_tx_fn tx_fn, void *tx_ctx, uint64_t now_ms)
{
	uint8_t pkt[RW_GPS_MAX_QMI_REQ];
	const uint32_t all_ro_mask = (1u << RW_GPS_RO_QUERY_COUNT) - 1u;

	if (st == NULL || rc == NULL || tx_fn == NULL || !st->loc_found) {
		return 0u;
	}
	if ((st->ro_sent_mask & all_ro_mask) != all_ro_mask || st->ro_first_sent_ms == 0ULL) {
		return 0u;
	}
	if (now_ms < st->ro_first_sent_ms ||
	    (now_ms - st->ro_first_sent_ms) < RW_GPS_RO_RETRY_INTERVAL_MS) {
		return 0u;
	}
	if (rc->last_retry_ms > 0ULL &&
	    (now_ms < rc->last_retry_ms ||
	     (now_ms - rc->last_retry_ms) < RW_GPS_RO_RETRY_INTERVAL_MS)) {
		return 0u;
	}

	int pick = -1;
	bool is_post_set_nmea = false;
	for (unsigned i = 1u; i < RW_GPS_RO_QUERY_COUNT; i++) {
		if (rw_gps_ro_slot_needs_serial_retry(st, rc, i)) {
			pick = (int)i;
			break;
		}
	}
	/* Once SET_NMEA_TYPES (0x003E) succeeds in Stage 2, allow 1 read-only 0x003F verification */
	if (pick < 0 && st->nmea_set_ok_cnt > 0u && !rc->post_set_nmea_reprobed &&
	    (st->ro_ind_ok_mask & (1u << RW_GPS_ROQ_NMEA_TYPES)) == 0u &&
	    (st->ro_supp_mask == 0u || (st->ro_supp_mask & (1u << RW_GPS_ROQ_NMEA_TYPES)) != 0u) &&
	    !(st->ro[RW_GPS_ROQ_NMEA_TYPES].resp_rx &&
	      st->ro[RW_GPS_ROQ_NMEA_TYPES].qmi_result != 0u &&
	      st->ro[RW_GPS_ROQ_NMEA_TYPES].qmi_error == RW_GPS_QMI_ERR_NOT_SUPPORTED)) {
		pick = (int)RW_GPS_ROQ_NMEA_TYPES;
		is_post_set_nmea = true;
	}
	if (pick < 0) {
		return 0u;
	}

	unsigned u = (unsigned)pick;
	uint16_t txn = gps_alloc_txn(st);
	uint32_t len = rw_gps_encode_empty_req(pkt, sizeof(pkt), txn, gps_ro_msg_ids[u]);
	if (len == 0u) {
		return 0u;
	}
	int txrc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len);
	if (txrc != 0) {
		st->tx_errors++;
		return 0u;
	}
	st->ro[u].txn = txn;
	st->ro[u].resp_rx = false;
	st->ro[u].ind_rx = false;
	st->ro[u].qmi_result = 0u;
	st->ro[u].qmi_error = 0u;
	st->ro[u].ind_status = -1;
	st->ro_resp_ok_mask &= ~(1u << u);
	st->tx_packets++;
	if (is_post_set_nmea) {
		rc->post_set_nmea_reprobed = true;
	} else {
		rc->retries[u]++;
	}
	rc->retry_sent_cnt++;
	rc->last_retry_ms = now_ms;
	return 1u;
}

void
rw_gps_note_unhandled_ind(struct rw_gps_ro_retry_ctx *rc, const uint8_t *qmi_pkt, uint32_t len)
{
	if (rc == NULL || qmi_pkt == NULL || len < RW_GPS_QMI_HDR_LEN) {
		return;
	}
	if (qmi_pkt[0] != RW_GPS_QMI_FLAG_IND) {
		return;
	}
	uint16_t msg_id = gps_rd16(qmi_pkt + 3u);
	uint16_t tlv_len = gps_rd16(qmi_pkt + 5u);
	if ((uint32_t)tlv_len > len - RW_GPS_QMI_HDR_LEN) {
		return;
	}
	if (gps_ro_index_for_msg(msg_id) > 0) {
		return;
	}
	switch (msg_id) {
	case RW_GPS_LOC_GET_ORBITS_VALIDITY:
	case RW_GPS_LOC_INJECT_PREDICTED_ORBITS:
	case RW_GPS_LOC_INJECT_UTC_TIME:
	case RW_GPS_LOC_INJECT_POSITION:
	case RW_GPS_LOC_SET_OPERATION_MODE:
	case RW_GPS_LOC_SET_NMEA_TYPES:
	case RW_GPS_LOC_EVENT_POSITION_REPORT_IND:
	case RW_GPS_LOC_EVENT_GNSS_SV_INFO_IND:
	case RW_GPS_LOC_EVENT_NMEA_IND:
	case RW_GPS_LOC_EVENT_ENGINE_STATE_IND:
	case RW_GPS_LOC_EVENT_INJECT_TIME_REQ_IND:
	case RW_GPS_LOC_EVENT_INJECT_ORBITS_REQ_IND:
	case RW_GPS_LOC_EVENT_INJECT_POS_REQ_IND:
	case RW_GPS_LOC_EVENT_FIX_SESSION_STATE_IND:
		return;
	default:
		rc->unhandled_ind_cnt++;
		rc->last_unhandled_ind_msg = msg_id;
		return;
	}
}

/*
 * Combined runtime poller: runs Stage 1 read-only probe, then drains any opt-in
 * Stage 2 deferred control commands (SET_NMEA, SET_OPMODE, START, STOP, VALIDITY).
 */
uint32_t
rw_gps_state_poll_runtime(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, uint64_t now_ms)
{
	uint32_t sent = 0u;
	uint8_t pkt[RW_GPS_MAX_QMI_REQ];

	if (st == NULL) {
		return 0u;
	}
	/* Watchdog: prevent permanent XTRA EBUSY wedge if modem drops 0x0035 IND */
	if (st->xtra_inflight) {
		if (st->xtra_sent_ms == 0ULL) {
			st->xtra_sent_ms = now_ms;
		} else if (now_ms >= st->xtra_sent_ms &&
		    (now_ms - st->xtra_sent_ms) >= RW_GPS_XTRA_TIMEOUT_MS) {
			st->xtra_inflight = false;
			st->xtra_sent_ms = 0ULL;
			st->xtra_last_ind_status = (int16_t)RW_GPS_IND_TIMEOUT;
			st->xtra_timeout_cnt++;
		}
	}
	if (tx_fn == NULL || !st->loc_found) {
		return 0u;
	}
	sent += rw_gps_state_poll_stage1(st, tx_fn, tx_ctx, now_ms);

	/* Flush deferred UTC & coarse position assistance BEFORE START to accelerate cold TTFF */
	if ((st->pending_cmd_mask & RW_GPS_CMD_INJECT_UTC) != 0u) {
		struct redwood_gps_ioctl_utc utc = {
			.utc_time_ms = st->pending_utc_ms,
			.time_unc_ms = st->pending_utc_unc_ms,
			.time_source = st->pending_utc_src,
		};
		if (rw_gps_state_inject_utc(st, tx_fn, tx_ctx, &utc) == 0) {
			st->pending_cmd_mask &= ~RW_GPS_CMD_INJECT_UTC;
			sent++;
		} else {
			return sent;
		}
	}
	if ((st->pending_cmd_mask & RW_GPS_CMD_INJECT_POS) != 0u) {
		struct redwood_gps_ioctl_pos p = {
			.lat_e7 = st->pending_pos_lat_e7,
			.lon_e7 = st->pending_pos_lon_e7,
			.hor_unc_mm = st->pending_pos_hor_unc_mm,
			.pos_source = st->pending_pos_src,
			.utc_ms = st->pending_pos_utc_ms,
			.hor_conf = st->pending_pos_conf,
			.hor_rel = st->pending_pos_rel,
			.reserved = 0u,
		};
		if (rw_gps_state_inject_pos(st, tx_fn, tx_ctx, &p) == 0) {
			st->pending_cmd_mask &= ~RW_GPS_CMD_INJECT_POS;
			sent++;
		} else {
			return sent;
		}
	}
	if ((st->pending_cmd_mask & RW_GPS_CMD_SET_NMEA) != 0u) {
		uint32_t len = rw_gps_encode_set_nmea_types_req(pkt, sizeof(pkt),
		    gps_alloc_txn(st), st->desired_nmea_mask);
		if (len > 0u && tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT,
		    st->loc_node, st->loc_port, pkt, len) == 0) {
			st->tx_packets++;
			st->pending_cmd_mask &= ~RW_GPS_CMD_SET_NMEA;
			sent++;
		} else {
			st->tx_errors++;
			return sent;
		}
	}
	if ((st->pending_cmd_mask & RW_GPS_CMD_SET_OPMODE) != 0u) {
		uint32_t len = rw_gps_encode_set_op_mode_req(pkt, sizeof(pkt),
		    gps_alloc_txn(st), st->desired_op_mode);
		if (len > 0u && tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT,
		    st->loc_node, st->loc_port, pkt, len) == 0) {
			st->tx_packets++;
			st->pending_cmd_mask &= ~RW_GPS_CMD_SET_OPMODE;
			sent++;
		} else {
			st->tx_errors++;
			return sent;
		}
	}
	if ((st->pending_cmd_mask & RW_GPS_CMD_QUERY_VALIDITY) != 0u) {
		if (rw_gps_state_query_orbits_validity(st, tx_fn, tx_ctx) == 0) {
			st->pending_cmd_mask &= ~RW_GPS_CMD_QUERY_VALIDITY;
			sent++;
		} else {
			return sent;
		}
	}
	if ((st->pending_cmd_mask & RW_GPS_CMD_START_SESSION) != 0u) {
		if (rw_gps_state_start_stage2(st, tx_fn, tx_ctx,
		    st->desired_session_id, st->desired_min_interval_ms) == 0) {
			st->pending_cmd_mask &= ~RW_GPS_CMD_START_SESSION;
			st->stage2_start_ms = now_ms;
			st->first_fix_ms = 0ULL;
			sent += 2u;
		} else {
			return sent;
		}
	}
	if ((st->pending_cmd_mask & RW_GPS_CMD_STOP_SESSION) != 0u) {
		if (rw_gps_state_stop_stage2(st, tx_fn, tx_ctx) == 0) {
			st->pending_cmd_mask &= ~RW_GPS_CMD_STOP_SESSION;
			sent++;
		}
	}
	return sent;
}

static bool
gps_bm_has_msg(const uint8_t *bm, uint16_t cnt, uint16_t msg_id)
{
	uint16_t byte_idx = (uint16_t)(msg_id >> 3);
	return (byte_idx < cnt) && ((bm[byte_idx] & (uint8_t)(1u << (msg_id & 7u))) != 0u);
}

static void
gps_handle_supported_msgs_resp(struct rw_gps_probe_state *st, const uint8_t *tlvs, uint32_t tlv_len)
{
	const uint8_t *v = NULL;
	uint16_t vl = 0u;
	uint16_t cnt;

	/* QMI_COMMON_GET_SUPPORTED_MSGS_RESP TLV 0x10: u16 num_bytes + bitmap[num_bytes] */
	if (!gps_qmi_find_tlv(tlvs, tlv_len, 0x10u, &v, &vl) || vl < 2u) {
		return;
	}
	cnt = gps_rd16(v);
	if ((uint32_t)cnt > (uint32_t)(vl - 2u)) {
		cnt = (uint16_t)(vl - 2u);
	}
	st->supported_msgs_bytes = cnt;
	st->ro_supp_mask = 0u;
	st->stage2_supp_mask = 0u;
	if (cnt > 0u) {
		const uint8_t *bm = v + 2u;
		bool has_start = gps_bm_has_msg(bm, cnt, RW_GPS_LOC_START);
		bool has_stop = gps_bm_has_msg(bm, cnt, RW_GPS_LOC_STOP);
		st->supports_start_stop = has_start && has_stop;
		for (unsigned i = 0u; i < RW_GPS_RO_QUERY_COUNT; i++) {
			if (gps_bm_has_msg(bm, cnt, gps_ro_msg_ids[i])) {
				st->ro_supp_mask |= (uint8_t)(1u << i);
			}
		}
		if (gps_bm_has_msg(bm, cnt, RW_GPS_LOC_SET_NMEA_TYPES)) {
			st->stage2_supp_mask |= (1u << 0);
		}
		if (gps_bm_has_msg(bm, cnt, RW_GPS_LOC_SET_OPERATION_MODE)) {
			st->stage2_supp_mask |= (1u << 1);
		}
		if (gps_bm_has_msg(bm, cnt, RW_GPS_LOC_INJECT_PREDICTED_ORBITS)) {
			st->stage2_supp_mask |= (1u << 2);
		}
		if (gps_bm_has_msg(bm, cnt, RW_GPS_LOC_GET_ORBITS_VALIDITY)) {
			st->stage2_supp_mask |= (1u << 3);
		}
		if (gps_bm_has_msg(bm, cnt, RW_GPS_LOC_INJECT_UTC_TIME)) {
			st->stage2_supp_mask |= (1u << 4);
		}
		if (gps_bm_has_msg(bm, cnt, RW_GPS_LOC_INJECT_POSITION)) {
			st->stage2_supp_mask |= (1u << 5);
		}
	}
}

static void
gps_emit_pos_event(struct rw_gps_ring *ring, const struct rw_gps_probe_state *st, uint64_t ts_abs)
{
	struct redwood_gps_event ev;

	if (ring == NULL) {
		return;
	}
	memset(&ev, 0, sizeof(ev));
	ev.magic = RW_GPS_EVENT_MAGIC;
	ev.version = RW_GPS_EVENT_VERSION;
	ev.type = RW_GPS_EVENT_TYPE_POSITION;
	ev.timestamp_abs = ts_abs;
	ev.utc_ms = st->last_pos.utc_ms;
	ev.lat_e7 = st->last_pos.lat_e7;
	ev.lon_e7 = st->last_pos.lon_e7;
	ev.alt_msl_mm = st->last_pos.alt_msl_mm;
	ev.hor_unc_mm = st->last_pos.hor_unc_mm;
	ev.vert_unc_mm = st->last_pos.vert_unc_mm;
	ev.speed_mm_s = st->last_pos.speed_mm_s;
	ev.heading_mdeg = st->last_pos.heading_mdeg;
	ev.valid_mask = st->last_pos.valid_mask;
	ev.tech_mask = st->last_pos.tech_mask;
	ev.session_status = st->last_pos.session_status;
	ev.sv_visible = st->last_sv.count;
	ev.sv_tracking = st->last_sv.tracking_count;
	ev.max_snr_mdb = st->last_sv.max_snr_mdb;
	ev.engine_state = st->engine_state;
	rw_gps_ring_push_event(ring, &ev);
}

static void
gps_emit_sv_event(struct rw_gps_ring *ring, const struct rw_gps_probe_state *st, uint64_t ts_abs)
{
	struct redwood_gps_event ev;

	if (ring == NULL) {
		return;
	}
	memset(&ev, 0, sizeof(ev));
	ev.magic = RW_GPS_EVENT_MAGIC;
	ev.version = RW_GPS_EVENT_VERSION;
	ev.type = RW_GPS_EVENT_TYPE_SV_SUMMARY;
	ev.timestamp_abs = ts_abs;
	ev.sv_visible = st->last_sv.count;
	ev.sv_tracking = st->last_sv.tracking_count;
	ev.max_snr_mdb = st->last_sv.max_snr_mdb;
	ev.engine_state = st->engine_state;
	rw_gps_ring_push_event(ring, &ev);
}

static void
gps_emit_engine_event(struct rw_gps_ring *ring, const struct rw_gps_probe_state *st, uint64_t ts_abs)
{
	struct redwood_gps_event ev;

	if (ring == NULL) {
		return;
	}
	memset(&ev, 0, sizeof(ev));
	ev.magic = RW_GPS_EVENT_MAGIC;
	ev.version = RW_GPS_EVENT_VERSION;
	ev.type = RW_GPS_EVENT_TYPE_ENGINE_STATE;
	ev.timestamp_abs = ts_abs;
	ev.engine_state = st->engine_state;
	rw_gps_ring_push_event(ring, &ev);
}

static void
gps_emit_assist_req_event(struct rw_gps_ring *ring, const struct rw_gps_probe_state *st,
    uint32_t assist_mask, uint64_t ts_abs)
{
	struct redwood_gps_event ev;

	if (ring == NULL) {
		return;
	}
	memset(&ev, 0, sizeof(ev));
	ev.magic = RW_GPS_EVENT_MAGIC;
	ev.version = RW_GPS_EVENT_VERSION;
	ev.type = RW_GPS_EVENT_TYPE_ASSIST_REQ;
	ev.timestamp_abs = ts_abs;
	ev.valid_mask = assist_mask;
	ev.engine_state = st->engine_state;
	rw_gps_ring_push_event(ring, &ev);
}

static void
gps_emit_session_state_event(struct rw_gps_ring *ring, const struct rw_gps_probe_state *st,
    uint32_t sess_state, uint64_t ts_abs)
{
	struct redwood_gps_event ev;

	if (ring == NULL) {
		return;
	}
	memset(&ev, 0, sizeof(ev));
	ev.magic = RW_GPS_EVENT_MAGIC;
	ev.version = RW_GPS_EVENT_VERSION;
	ev.type = RW_GPS_EVENT_TYPE_SESSION_STATE;
	ev.timestamp_abs = ts_abs;
	ev.session_status = sess_state;
	ev.engine_state = st->engine_state;
	rw_gps_ring_push_event(ring, &ev);
}

bool
rw_gps_state_on_qmi_rx_ring(struct rw_gps_probe_state *st, struct rw_gps_ring *ring,
    const uint8_t *qmi_pkt, uint32_t len, uint64_t now_ms, uint64_t ts_abs)
{
	uint8_t flags;
	uint16_t msg_id, tlv_len;
	const uint8_t *tlvs;
	int ro_idx;

	if (st == NULL || qmi_pkt == NULL || len < RW_GPS_QMI_HDR_LEN) {
		if (st != NULL) {
			st->rx_bad_packets++;
		}
		return false;
	}

	flags = qmi_pkt[0];
	msg_id = gps_rd16(qmi_pkt + 3u);
	tlv_len = gps_rd16(qmi_pkt + 5u);
	if ((uint32_t)tlv_len > len - RW_GPS_QMI_HDR_LEN) {
		st->rx_bad_packets++;
		return false;
	}
	tlvs = qmi_pkt + RW_GPS_QMI_HDR_LEN;
	st->rx_packets++;
	st->last_rx_ms = now_ms;

	if (flags == RW_GPS_QMI_FLAG_RESP) {
		uint16_t res = 1u, err = 1u;
		bool has_res = rw_gps_parse_qmi_result(tlvs, tlv_len, &res, &err);

		ro_idx = gps_ro_index_for_msg(msg_id);
		if (ro_idx >= 0) {
			st->ro[ro_idx].resp_rx = true;
			st->ro[ro_idx].qmi_result = has_res ? res : 1u;
			st->ro[ro_idx].qmi_error = has_res ? err : 2u;
			if (has_res && res == 0u) {
				st->ro_resp_ok_mask |= (1u << (unsigned)ro_idx);
				if (msg_id == RW_GPS_LOC_GET_SUPPORTED_MSGS) {
					gps_handle_supported_msgs_resp(st, tlvs, tlv_len);
					st->ro[ro_idx].ind_rx = true;
					st->ro[ro_idx].ind_status = RW_GPS_IND_SUCCESS;
					st->ro_ind_ok_mask |= (1u << (unsigned)ro_idx);
				}
			}
			return true;
		}
		if (msg_id == RW_GPS_LOC_REG_EVENTS) {
			if (!has_res || res != 0u) {
				st->last_reg_qmi_err = has_res ? err : 1u;
				if (!st->reg_events_fallback) {
					/* Modem rejected extended event mask: fall back to core 5-event mask */
					st->reg_events_fallback = true;
					st->pending_cmd_mask |= RW_GPS_CMD_START_SESSION;
				}
			} else {
				st->last_reg_qmi_err = 0u;
			}
			return has_res;
		}
		if (msg_id == RW_GPS_LOC_START) {
			if (has_res && res == 0u) {
				st->stage2_active = true;
				st->last_start_qmi_err = 0u;
				if (st->stage2_start_ms == 0ULL) {
					st->stage2_start_ms = now_ms;
				}
			} else {
				st->stage2_active = false;
				st->stage2_start_ms = 0ULL;
				st->first_fix_ms = 0ULL;
				st->last_start_qmi_err = has_res ? err : 1u;
			}
			return has_res;
		}
		if (msg_id == RW_GPS_LOC_STOP && has_res && res == 0u) {
			st->stage2_active = false;
			st->stage2_start_ms = 0ULL;
			st->first_fix_ms = 0ULL;
			return true;
		}
		if (msg_id == RW_GPS_LOC_INJECT_PREDICTED_ORBITS && (!has_res || res != 0u)) {
			st->xtra_inflight = false;
			st->xtra_sent_ms = 0ULL;
			st->xtra_last_ind_status = RW_GPS_IND_GENERAL_FAILURE;
			return has_res;
		}
		return has_res;
	}

	if (flags == RW_GPS_QMI_FLAG_IND) {
		const uint8_t *v = NULL;
		uint16_t vl = 0u;
		int32_t ind_st = -1;

		/* Two-phase Stage 1 read-only query indications */
		ro_idx = gps_ro_index_for_msg(msg_id);
		if (ro_idx > 0) {
			if (!rw_gps_parse_ind_status(tlvs, tlv_len, &ind_st)) {
				st->rx_bad_packets++;
				return false;
			}
			st->ro[ro_idx].ind_rx = true;
			st->ro[ro_idx].ind_status = ind_st;
			if (ind_st == RW_GPS_IND_PHONE_OFFLINE) {
				st->ro_offline_mask |= (1u << (unsigned)ro_idx);
			}
			if (ind_st == RW_GPS_IND_SUCCESS) {
				st->ro_ind_ok_mask |= (1u << (unsigned)ro_idx);
				if (msg_id == RW_GPS_LOC_GET_ENGINE_LOCK &&
				    gps_qmi_find_tlv(tlvs, tlv_len, 0x10u, &v, &vl) && vl >= 4u) {
					st->engine_lock = gps_rd32(v);
				} else if (msg_id == RW_GPS_LOC_GET_OPERATION_MODE &&
				    gps_qmi_find_tlv(tlvs, tlv_len, 0x10u, &v, &vl) && vl >= 4u) {
					st->op_mode = gps_rd32(v);
				} else if (msg_id == RW_GPS_LOC_GET_NMEA_TYPES &&
				    gps_qmi_find_tlv(tlvs, tlv_len, 0x10u, &v, &vl) && vl >= 4u) {
					st->nmea_types = gps_rd32(v);
				} else if (msg_id == RW_GPS_LOC_GET_ORBITS_SOURCE &&
				    gps_qmi_find_tlv(tlvs, tlv_len, 0x10u, &v, &vl) && vl >= 8u) {
					st->orbits_max_file = gps_rd32(v);
					st->orbits_max_part = gps_rd32(v + 4u);
				}
			}
			return true;
		}

		/* Two-phase Stage 2 configuration & assistance indications */
		if (msg_id == RW_GPS_LOC_GET_ORBITS_VALIDITY) {
			if (!rw_gps_parse_ind_status(tlvs, tlv_len, &ind_st)) {
				st->rx_bad_packets++;
				return false;
			}
			if (ind_st == RW_GPS_IND_SUCCESS &&
			    gps_qmi_find_tlv(tlvs, tlv_len, 0x10u, &v, &vl) && vl >= 10u) {
				st->orbits_valid_start_utc = gps_rd64(v);
				st->orbits_valid_hours = gps_rd16(v + 8u);
			} else if (ind_st != RW_GPS_IND_SUCCESS && ind_st != RW_GPS_IND_PHONE_OFFLINE) {
				/* Expired/absent ephemeris on modem: clear cached validity so XTRA refreshes */
				st->orbits_valid_start_utc = 0ULL;
				st->orbits_valid_hours = 0u;
			}
			return true;
		}
		if (msg_id == RW_GPS_LOC_INJECT_PREDICTED_ORBITS) {
			if (!rw_gps_parse_ind_status(tlvs, tlv_len, &ind_st)) {
				st->rx_bad_packets++;
				return false;
			}
			/* Ignore duplicate or stale late INDs from timed-out parts while another part is inflight */
			if (!st->xtra_inflight) {
				return true;
			}
			bool has_part_tlv = (gps_qmi_find_tlv(tlvs, tlv_len, 0x10u, &v, &vl) && vl >= 2u);
			uint16_t ack_part = has_part_tlv ? gps_rd16(v) : st->xtra_last_part_sent;
			if (has_part_tlv && ack_part != st->xtra_last_part_sent) {
				return true;
			}
			st->xtra_inflight = false;
			st->xtra_sent_ms = 0ULL;
			st->xtra_last_ind_status = (int16_t)ind_st;
			if (ind_st == RW_GPS_IND_SUCCESS &&
			    st->xtra_parts_acked < st->xtra_total_parts) {
				st->xtra_parts_acked++;
				if (st->xtra_parts_acked == st->xtra_total_parts &&
				    st->xtra_total_parts > 0u) {
					/* Auto-refresh MPSS ephemeris validity window on final XTRA chunk ACK */
					st->pending_cmd_mask |= RW_GPS_CMD_QUERY_VALIDITY;
				}
			}
			return true;
		}
		if (msg_id == RW_GPS_LOC_INJECT_UTC_TIME) {
			if (!rw_gps_parse_ind_status(tlvs, tlv_len, &ind_st)) {
				st->rx_bad_packets++;
				return false;
			}
			if (ind_st == RW_GPS_IND_SUCCESS) {
				st->utc_inject_ok_cnt++;
			} else {
				st->utc_inject_err_cnt++;
			}
			return true;
		}
		if (msg_id == RW_GPS_LOC_INJECT_POSITION) {
			if (!rw_gps_parse_ind_status(tlvs, tlv_len, &ind_st)) {
				st->rx_bad_packets++;
				return false;
			}
			if (ind_st == RW_GPS_IND_SUCCESS) {
				st->pos_inject_ok_cnt++;
			} else {
				st->pos_inject_err_cnt++;
			}
			return true;
		}
		if (msg_id == RW_GPS_LOC_SET_OPERATION_MODE) {
			if (!rw_gps_parse_ind_status(tlvs, tlv_len, &ind_st)) {
				st->rx_bad_packets++;
				return false;
			}
			if (ind_st == RW_GPS_IND_SUCCESS) {
				st->opmode_set_ok_cnt++;
				st->op_mode = st->desired_op_mode;
			}
			return true;
		}
		if (msg_id == RW_GPS_LOC_SET_NMEA_TYPES) {
			if (!rw_gps_parse_ind_status(tlvs, tlv_len, &ind_st)) {
				st->rx_bad_packets++;
				return false;
			}
			if (ind_st == RW_GPS_IND_SUCCESS) {
				st->nmea_set_ok_cnt++;
				st->nmea_types = st->desired_nmea_mask;
			}
			return true;
		}

		/* Unsolicited Stage 2 indications */
		if (msg_id == RW_GPS_LOC_EVENT_POSITION_REPORT_IND) {
			struct rw_gps_pos_report pos;
			if (!rw_gps_parse_position_ind(tlvs, tlv_len, &pos)) {
				st->rx_bad_packets++;
				return false;
			}
			st->pos_ind_cnt++;
			st->last_pos = pos;
			if (pos.session_status == (uint32_t)RW_GPS_SESS_SUCCESS &&
			    (pos.valid_mask & (RW_GPS_POS_VALID_LAT | RW_GPS_POS_VALID_LON)) ==
			    (RW_GPS_POS_VALID_LAT | RW_GPS_POS_VALID_LON)) {
				st->pos_fix_cnt++;
				st->last_valid_pos = pos;
				st->has_last_valid_fix = true;
				st->last_valid_fix_ts_abs = ts_abs;
				if (st->stage2_start_ms > 0ULL && st->first_fix_ms == 0ULL &&
				    now_ms >= st->stage2_start_ms) {
					uint64_t dt = now_ms - st->stage2_start_ms;
					st->first_fix_ms = now_ms;
					st->last_ttff_ms = (dt > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (uint32_t)dt;
				}
			} else if (pos.session_status == (uint32_t)RW_GPS_SESS_USER_ENDED ||
			    pos.session_status == (uint32_t)RW_GPS_SESS_BAD_PARAMETER ||
			    pos.session_status == (uint32_t)RW_GPS_SESS_PHONE_OFFLINE) {
				/* Terminal session abort reported by MPSS: sync stage2_active for re-arm */
				st->stage2_active = false;
				st->stage2_start_ms = 0ULL;
				st->first_fix_ms = 0ULL;
			}
			gps_emit_pos_event(ring, st, ts_abs);
			return true;
		}
		if (msg_id == RW_GPS_LOC_EVENT_GNSS_SV_INFO_IND) {
			struct rw_gps_sv_report sv;
			if (!rw_gps_parse_sv_info_ind(tlvs, tlv_len, &sv)) {
				st->rx_bad_packets++;
				return false;
			}
			st->sv_ind_cnt++;
			st->last_sv = sv;
			gps_emit_sv_event(ring, st, ts_abs);
			return true;
		}
		if (msg_id == RW_GPS_LOC_EVENT_NMEA_IND) {
			char line[RW_GPS_MAX_NMEA_LEN];
			bool csum_ok = false;
			if (!rw_gps_parse_nmea_ind(tlvs, tlv_len, line, sizeof(line), &csum_ok)) {
				st->rx_bad_packets++;
				return false;
			}
			st->nmea_ind_cnt++;
			if (csum_ok) {
				memcpy(st->last_nmea, line, sizeof(st->last_nmea));
				rw_gps_ring_push_nmea(ring, ts_abs, line, true);
			} else {
				st->nmea_bad_csum_cnt++;
			}
			return true;
		}
		if (msg_id == RW_GPS_LOC_EVENT_ENGINE_STATE_IND) {
			if (gps_qmi_find_tlv(tlvs, tlv_len, 0x01u, &v, &vl) && vl >= 4u) {
				st->engine_state = gps_rd32(v);
				gps_emit_engine_event(ring, st, ts_abs);
				return true;
			}
			st->rx_bad_packets++;
			return false;
		}
		if (msg_id == RW_GPS_LOC_EVENT_INJECT_TIME_REQ_IND) {
			st->assist_req_cnt++;
			gps_emit_assist_req_event(ring, st, RW_GPS_ASSIST_REQ_TIME, ts_abs);
			return true;
		}
		if (msg_id == RW_GPS_LOC_EVENT_INJECT_ORBITS_REQ_IND) {
			st->assist_req_cnt++;
			gps_emit_assist_req_event(ring, st, RW_GPS_ASSIST_REQ_ORBITS, ts_abs);
			return true;
		}
		if (msg_id == RW_GPS_LOC_EVENT_INJECT_POS_REQ_IND) {
			st->assist_req_cnt++;
			gps_emit_assist_req_event(ring, st, RW_GPS_ASSIST_REQ_POSITION, ts_abs);
			return true;
		}
		if (msg_id == RW_GPS_LOC_EVENT_FIX_SESSION_STATE_IND) {
			if (gps_qmi_find_tlv(tlvs, tlv_len, 0x01u, &v, &vl) && vl >= 4u) {
				st->fix_session_state = gps_rd32(v);
				if (st->fix_session_state == (uint32_t)RW_GPS_FIX_SESS_STARTED) {
					st->stage2_active = true;
					if (st->stage2_start_ms == 0ULL) {
						st->stage2_start_ms = now_ms;
					}
				} else if (st->fix_session_state == (uint32_t)RW_GPS_FIX_SESS_STOPPED) {
					st->stage2_active = false;
					st->stage2_start_ms = 0ULL;
					st->first_fix_ms = 0ULL;
				}
				gps_emit_session_state_event(ring, st, st->fix_session_state, ts_abs);
				return true;
			}
			st->rx_bad_packets++;
			return false;
		}
		return true;
	}

	st->rx_bad_packets++;
	return false;
}

bool
rw_gps_state_on_qmi_rx(struct rw_gps_probe_state *st, const uint8_t *qmi_pkt,
    uint32_t len, uint64_t now_ms)
{
	return rw_gps_state_on_qmi_rx_ring(st, NULL, qmi_pkt, len, now_ms, now_ms);
}

int
rw_gps_state_start_stage2(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, uint8_t session_id, uint32_t min_interval_ms)
{
	uint8_t pkt[RW_GPS_MAX_QMI_REQ];
	uint32_t len;
	int rc;

	if (st == NULL || tx_fn == NULL || !st->loc_found) {
		return ENOTCONN;
	}
	uint64_t evt_mask = st->reg_events_fallback ?
	    RW_GPS_LOC_EVT_STAGE2_CORE : RW_GPS_LOC_EVT_STAGE2_DEFAULT;
	len = rw_gps_encode_reg_events_req(pkt, sizeof(pkt), gps_alloc_txn(st), evt_mask);
	if (len == 0u) {
		return EINVAL;
	}
	rc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len);
	if (rc != 0) {
		st->tx_errors++;
		st->desired_session_id = session_id;
		st->desired_min_interval_ms = min_interval_ms;
		st->pending_cmd_mask |= RW_GPS_CMD_START_SESSION;
		st->pending_cmd_mask &= ~RW_GPS_CMD_STOP_SESSION;
		return rc;
	}
	st->tx_packets++;

	uint32_t acc = (st->desired_accuracy_level >= (uint8_t)RW_GPS_ACCURACY_LOW &&
	    st->desired_accuracy_level <= (uint8_t)RW_GPS_ACCURACY_HIGH) ?
	    (uint32_t)st->desired_accuracy_level : (uint32_t)RW_GPS_ACCURACY_HIGH;
	len = rw_gps_encode_start_req_ex(pkt, sizeof(pkt), gps_alloc_txn(st), session_id,
	    (uint32_t)RW_GPS_RECURRENCE_PERIODIC, acc,
	    (uint32_t)RW_GPS_INTERMEDIATE_ENABLE, min_interval_ms);
	if (len == 0u) {
		return EINVAL;
	}
	rc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len);
	if (rc != 0) {
		st->tx_errors++;
		st->desired_session_id = session_id;
		st->desired_min_interval_ms = min_interval_ms;
		st->pending_cmd_mask |= RW_GPS_CMD_START_SESSION;
		st->pending_cmd_mask &= ~RW_GPS_CMD_STOP_SESSION;
		return rc;
	}
	st->tx_packets++;
	st->session_id = session_id;
	return 0;
}

int
rw_gps_state_start_configured(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, const struct redwood_gps_ioctl_start *cfg)
{
	uint8_t pkt[RW_GPS_MAX_QMI_REQ];
	uint32_t op_mode, nmea_mask, interval, len;
	uint8_t sid;
	int rc;

	if (st == NULL || cfg == NULL) {
		return EINVAL;
	}
	op_mode = (cfg->op_mode == 0u) ? (uint32_t)RW_GPS_OPMODE_STANDALONE : cfg->op_mode;
	if (op_mode < (uint32_t)RW_GPS_OPMODE_DEFAULT || op_mode > (uint32_t)RW_GPS_OPMODE_WWAN) {
		return EINVAL;
	}
	nmea_mask = (cfg->nmea_mask == 0u) ? RW_GPS_NMEA_DEFAULT_MASK : cfg->nmea_mask;
	interval = (cfg->min_interval_ms == 0u) ? 1000u : cfg->min_interval_ms;
	sid = (cfg->session_id == 0u) ? 1u : cfg->session_id;

	bool same_active_session = (st->stage2_active && st->session_id == sid);
	st->desired_op_mode = op_mode;
	st->desired_nmea_mask = nmea_mask;
	st->desired_min_interval_ms = interval;
	st->desired_session_id = sid;
	st->desired_accuracy_level = (cfg->reserved[0] >= (uint8_t)RW_GPS_ACCURACY_LOW &&
	    cfg->reserved[0] <= (uint8_t)RW_GPS_ACCURACY_HIGH) ?
	    cfg->reserved[0] : (uint8_t)RW_GPS_ACCURACY_HIGH;
	if (!same_active_session) {
		st->stage2_start_ms = 0ULL;
		st->first_fix_ms = 0ULL;
	}

	if (tx_fn == NULL || !st->loc_found) {
		st->pending_cmd_mask |= RW_GPS_CMD_SET_NMEA | RW_GPS_CMD_SET_OPMODE |
		    RW_GPS_CMD_START_SESSION;
		st->pending_cmd_mask &= ~RW_GPS_CMD_STOP_SESSION;
		return ENOTCONN;
	}

	/* If switching session_id while another session is active, stop the old session first */
	if (st->stage2_active && st->session_id != 0u && st->session_id != sid) {
		len = rw_gps_encode_stop_req(pkt, sizeof(pkt), gps_alloc_txn(st), st->session_id);
		if (len > 0u) {
			if (tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len) == 0) {
				st->tx_packets++;
				st->stage2_active = false;
			} else {
				st->tx_errors++;
			}
		}
	}

	len = rw_gps_encode_set_nmea_types_req(pkt, sizeof(pkt), gps_alloc_txn(st), nmea_mask);
	if (len == 0u) {
		return EINVAL;
	}
	rc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len);
	if (rc != 0) {
		st->tx_errors++;
		st->pending_cmd_mask |= RW_GPS_CMD_SET_NMEA | RW_GPS_CMD_SET_OPMODE |
		    RW_GPS_CMD_START_SESSION;
		st->pending_cmd_mask &= ~RW_GPS_CMD_STOP_SESSION;
		return rc;
	}
	st->tx_packets++;

	len = rw_gps_encode_set_op_mode_req(pkt, sizeof(pkt), gps_alloc_txn(st), op_mode);
	if (len == 0u) {
		return EINVAL;
	}
	rc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len);
	if (rc != 0) {
		st->tx_errors++;
		st->pending_cmd_mask |= RW_GPS_CMD_SET_OPMODE | RW_GPS_CMD_START_SESSION;
		st->pending_cmd_mask &= ~RW_GPS_CMD_STOP_SESSION;
		return rc;
	}
	st->tx_packets++;

	return rw_gps_state_start_stage2(st, tx_fn, tx_ctx, sid, interval);
}

int
rw_gps_state_stop_stage2(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn, void *tx_ctx)
{
	uint8_t pkt[RW_GPS_MAX_QMI_REQ];
	uint32_t len;
	int rc;

	if (st == NULL) {
		return EINVAL;
	}
	st->pending_cmd_mask &= ~(RW_GPS_CMD_START_SESSION | RW_GPS_CMD_SET_OPMODE | RW_GPS_CMD_SET_NMEA);
	st->stage2_start_ms = 0ULL;
	st->first_fix_ms = 0ULL;
	if (tx_fn == NULL || !st->loc_found) {
		st->stage2_active = false;
		return ENOTCONN;
	}
	uint8_t stop_sid = (st->session_id != 0u) ? st->session_id :
	    ((st->desired_session_id != 0u) ? st->desired_session_id : 1u);
	len = rw_gps_encode_stop_req(pkt, sizeof(pkt), gps_alloc_txn(st), stop_sid);
	if (len == 0u) {
		return EINVAL;
	}
	rc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len);
	if (rc != 0) {
		st->tx_errors++;
		st->pending_cmd_mask |= RW_GPS_CMD_STOP_SESSION;
		return rc;
	}
	st->tx_packets++;
	st->stage2_active = false;
	return 0;
}

int
rw_gps_state_inject_utc(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, const struct redwood_gps_ioctl_utc *utc)
{
	uint8_t pkt[RW_GPS_MAX_QMI_REQ];
	uint32_t len;
	int rc;

	if (st == NULL || utc == NULL || utc->utc_time_ms == 0ULL) {
		return EINVAL;
	}
	if (tx_fn == NULL || !st->loc_found) {
		/* Latch deferred UTC assistance so poll_runtime flushes it BEFORE START on late MPSS bind */
		st->pending_utc_ms = utc->utc_time_ms;
		st->pending_utc_unc_ms = utc->time_unc_ms;
		st->pending_utc_src = utc->time_source;
		st->pending_cmd_mask |= RW_GPS_CMD_INJECT_UTC;
		return ENOTCONN;
	}
	len = rw_gps_encode_inject_utc_req(pkt, sizeof(pkt), gps_alloc_txn(st),
	    utc->utc_time_ms, utc->time_unc_ms, utc->time_source);
	if (len == 0u) {
		return EINVAL;
	}
	rc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len);
	if (rc != 0) {
		st->tx_errors++;
		st->pending_utc_ms = utc->utc_time_ms;
		st->pending_utc_unc_ms = utc->time_unc_ms;
		st->pending_utc_src = utc->time_source;
		st->pending_cmd_mask |= RW_GPS_CMD_INJECT_UTC;
		return rc;
	}
	st->tx_packets++;
	return 0;
}

int
rw_gps_state_inject_pos(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, const struct redwood_gps_ioctl_pos *pos)
{
	uint8_t pkt[RW_GPS_MAX_QMI_REQ];
	uint32_t len;
	int rc;

	if (st == NULL || pos == NULL) {
		return EINVAL;
	}
	if (pos->lat_e7 < -900000000LL || pos->lat_e7 > 900000000LL ||
	    pos->lon_e7 < -1800000000LL || pos->lon_e7 > 1800000000LL ||
	    pos->hor_unc_mm <= 0) {
		return EINVAL;
	}
	if (tx_fn == NULL || !st->loc_found) {
		/* Latch deferred coarse position assistance for pre-START flush on late MPSS bind */
		st->pending_pos_lat_e7 = pos->lat_e7;
		st->pending_pos_lon_e7 = pos->lon_e7;
		st->pending_pos_hor_unc_mm = pos->hor_unc_mm;
		st->pending_pos_src = pos->pos_source;
		st->pending_pos_utc_ms = pos->utc_ms;
		st->pending_pos_conf = pos->hor_conf;
		st->pending_pos_rel = pos->hor_rel;
		st->pending_cmd_mask |= RW_GPS_CMD_INJECT_POS;
		return ENOTCONN;
	}
	len = rw_gps_encode_inject_pos_req(pkt, sizeof(pkt), gps_alloc_txn(st), pos);
	if (len == 0u) {
		return EINVAL;
	}
	rc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len);
	if (rc != 0) {
		st->tx_errors++;
		st->pending_pos_lat_e7 = pos->lat_e7;
		st->pending_pos_lon_e7 = pos->lon_e7;
		st->pending_pos_hor_unc_mm = pos->hor_unc_mm;
		st->pending_pos_src = pos->pos_source;
		st->pending_pos_utc_ms = pos->utc_ms;
		st->pending_pos_conf = pos->hor_conf;
		st->pending_pos_rel = pos->hor_rel;
		st->pending_cmd_mask |= RW_GPS_CMD_INJECT_POS;
		return rc;
	}
	st->tx_packets++;
	return 0;
}

int
rw_gps_state_inject_xtra_part(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn,
    void *tx_ctx, const struct redwood_gps_ioctl_xtra_part *part,
    uint8_t *scratch_pkt, uint32_t scratch_cap)
{
	uint32_t len;
	int rc;

	if (st == NULL || part == NULL || scratch_pkt == NULL) {
		return EINVAL;
	}
	if (tx_fn == NULL || !st->loc_found) {
		return ENOTCONN;
	}
	if (part->total_size == 0u || part->total_parts == 0u ||
	    part->part_num == 0u || part->part_num > part->total_parts ||
	    part->data_len == 0u || part->data_len > RW_GPS_XTRA_MAX_PART_BYTES) {
		return EINVAL;
	}
	if ((uint64_t)part->total_parts * (uint64_t)RW_GPS_XTRA_MAX_PART_BYTES <
	    (uint64_t)part->total_size) {
		return EINVAL;
	}
	/* Enforce modem-reported max file / max part limits when known */
	if (st->orbits_max_file > 0u && part->total_size > st->orbits_max_file) {
		return EINVAL;
	}
	if (st->orbits_max_part > 0u && part->data_len > st->orbits_max_part) {
		return EINVAL;
	}
	/* Stop-and-wait flow control: prevent flooding GLINK TX intents */
	if (st->xtra_inflight) {
		return EBUSY;
	}
	if (part->part_num != 1u) {
		if (part->total_size != st->xtra_total_bytes ||
		    part->total_parts != st->xtra_total_parts ||
		    part->part_num != (uint16_t)(st->xtra_parts_acked + 1u)) {
			return EINVAL;
		}
	}

	len = rw_gps_encode_inject_orbits_req(scratch_pkt, scratch_cap, gps_alloc_txn(st), part);
	if (len == 0u) {
		return EINVAL;
	}
	rc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, scratch_pkt, len);
	if (rc != 0) {
		st->tx_errors++;
		return rc;
	}
	st->tx_packets++;
	/* Commit part-1 metadata ONLY after packet encode + TX enqueue succeeded */
	if (part->part_num == 1u) {
		st->xtra_total_bytes = part->total_size;
		st->xtra_total_parts = part->total_parts;
		st->xtra_parts_acked = 0u;
		st->xtra_last_ind_status = -1;
	}
	st->xtra_last_part_sent = part->part_num;
	st->xtra_inflight = true;
	st->xtra_sent_ms = 0ULL; /* stamped on first poll_runtime tick for 3000ms timeout guard */
	return 0;
}

int
rw_gps_state_query_orbits_validity(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn, void *tx_ctx)
{
	uint8_t pkt[RW_GPS_MAX_QMI_REQ];
	uint32_t len;
	int rc;

	if (st == NULL) {
		return EINVAL;
	}
	if (tx_fn == NULL || !st->loc_found) {
		st->pending_cmd_mask |= RW_GPS_CMD_QUERY_VALIDITY;
		return ENOTCONN;
	}
	len = rw_gps_encode_empty_req(pkt, sizeof(pkt), gps_alloc_txn(st),
	    RW_GPS_LOC_GET_ORBITS_VALIDITY);
	if (len == 0u) {
		return EINVAL;
	}
	rc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len);
	if (rc != 0) {
		st->tx_errors++;
		st->pending_cmd_mask |= RW_GPS_CMD_QUERY_VALIDITY;
		return rc;
	}
	st->tx_packets++;
	return 0;
}

void
rw_gps_state_fill_status(const struct rw_gps_probe_state *st, struct redwood_gps_ioctl_status *out)
{
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	if (st == NULL) {
		out->dms_op_mode = -1;
		out->xtra_last_ind_status = -1;
		return;
	}
	out->transport_bound = st->transport_bound ? 1u : 0u;
	out->loc_found = st->loc_found ? 1u : 0u;
	out->dms_op_mode = st->dms_op_mode;
	out->stage2_active = st->stage2_active ? 1u : 0u;
	out->engine_state = st->engine_state;
	out->op_mode = st->op_mode;
	out->engine_lock = st->engine_lock;
	out->nmea_types = st->nmea_types;
	out->orbits_max_file = st->orbits_max_file;
	out->orbits_max_part = st->orbits_max_part;
	out->orbits_valid_start_utc = st->orbits_valid_start_utc;
	out->orbits_valid_hours = st->orbits_valid_hours;
	out->xtra_parts_acked = st->xtra_parts_acked;
	out->xtra_inflight = st->xtra_inflight ? 1u : 0u;
	out->xtra_last_ind_status = st->xtra_last_ind_status;
	out->pos_fix_cnt = st->pos_fix_cnt;
	out->pos_ind_cnt = st->pos_ind_cnt;
	out->sv_ind_cnt = st->sv_ind_cnt;
	out->nmea_ind_cnt = st->nmea_ind_cnt;
	out->utc_inject_ok_cnt = st->utc_inject_ok_cnt;
	out->pos_inject_ok_cnt = st->pos_inject_ok_cnt;
	out->lun5_touched = st->lun5_touched ? 1u : 0u;
}

bool
rw_gps_state_fill_last_fix(const struct rw_gps_probe_state *st, struct redwood_gps_event *out)
{
	if (st == NULL || out == NULL || !st->has_last_valid_fix) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	out->magic = RW_GPS_EVENT_MAGIC;
	out->version = RW_GPS_EVENT_VERSION;
	out->type = RW_GPS_EVENT_TYPE_POSITION;
	out->timestamp_abs = st->last_valid_fix_ts_abs;
	out->utc_ms = st->last_valid_pos.utc_ms;
	out->lat_e7 = st->last_valid_pos.lat_e7;
	out->lon_e7 = st->last_valid_pos.lon_e7;
	out->alt_msl_mm = st->last_valid_pos.alt_msl_mm;
	out->hor_unc_mm = st->last_valid_pos.hor_unc_mm;
	out->vert_unc_mm = st->last_valid_pos.vert_unc_mm;
	out->speed_mm_s = st->last_valid_pos.speed_mm_s;
	out->heading_mdeg = st->last_valid_pos.heading_mdeg;
	out->valid_mask = st->last_valid_pos.valid_mask;
	out->tech_mask = st->last_valid_pos.tech_mask;
	out->session_status = st->last_valid_pos.session_status;
	out->sv_visible = st->last_sv.count;
	out->sv_tracking = st->last_sv.tracking_count;
	out->max_snr_mdb = st->last_sv.max_snr_mdb;
	out->engine_state = st->engine_state;
	return true;
}

const char *
rw_gps_state_verdict(const struct rw_gps_probe_state *st)
{
	if (st == NULL || !st->initialized) {
		return "uninit";
	}
	if (st->pos_fix_cnt > 0u) {
		return "fix_acquired";
	}
	if (st->stage2_active) {
		return "streaming_no_fix";
	}
	if (!st->loc_found) {
		return st->transport_bound ? "waiting_loc" : "idle";
	}
	if (st->ro_offline_mask != 0u && (st->ro_ind_ok_mask & ~1u) == 0u) {
		return "ro_blocked_offline";
	}
	if ((st->ro_ind_ok_mask & ~1u) != 0u) {
		/*
		 * Promote to ro_ok_online when live QMI_LOC RO queries succeeded with zero
		 * PHONE_OFFLINE errors and DMS has not explicitly reported an offline/LPM mode
		 * (dms_op_mode == -1 means DMS was not polled by M1 yet, e.g. M3 owns DMS).
		 */
		if (st->dms_op_mode > 0 || st->ro_offline_mask != 0u) {
			return "ro_ok_offline";
		}
		return "ro_ok_online";
	}
	if (st->ro_sent_mask != 0u) {
		return "ro_probing";
	}
	return "loc_discovered";
}

static const char *
gps_lock_str(uint32_t lock)
{
	switch (lock) {
	case RW_GPS_LOCK_NONE: return "none";
	case RW_GPS_LOCK_MI:   return "mi";
	case RW_GPS_LOCK_MT:   return "mt";
	case RW_GPS_LOCK_ALL:  return "all";
	default:               return "unk";
	}
}

static const char *
gps_opmode_str(uint32_t mode)
{
	switch (mode) {
	case RW_GPS_OPMODE_DEFAULT:    return "default";
	case RW_GPS_OPMODE_MSB:        return "msb";
	case RW_GPS_OPMODE_MSA:        return "msa";
	case RW_GPS_OPMODE_STANDALONE: return "standalone";
	case RW_GPS_OPMODE_CELLID:     return "cellid";
	case RW_GPS_OPMODE_WWAN:       return "wwan";
	default:                       return "unk";
	}
}

static const char *
gps_engine_str(uint32_t eng)
{
	switch (eng) {
	case RW_GPS_ENGINE_ON:  return "on";
	case RW_GPS_ENGINE_OFF: return "off";
	default:                return "unk";
	}
}

size_t
rw_gps_format_probe_ex(const struct rw_gps_probe_state *st, const struct rw_gps_ring *ring,
    char *buf, size_t cap)
{
	int n;
	uint32_t duty_ms, duty_acc, active_readers = 0u, ring_drops = 0u;

	if (buf == NULL || cap == 0u) {
		return 0u;
	}
	if (st == NULL) {
		buf[0] = '\0';
		return 0u;
	}

	duty_ms = (st->desired_min_interval_ms != 0u) ? st->desired_min_interval_ms : 1000u;
	duty_acc = (st->desired_accuracy_level >= (uint8_t)RW_GPS_ACCURACY_LOW &&
	    st->desired_accuracy_level <= (uint8_t)RW_GPS_ACCURACY_HIGH) ?
	    (uint32_t)st->desired_accuracy_level : (uint32_t)RW_GPS_ACCURACY_HIGH;

	if (ring != NULL) {
		for (uint32_t i = 0u; i < RW_GPS_MAX_READERS; i++) {
			if (ring->readers[i].active) {
				active_readers++;
			}
		}
		ring_drops = ring->evt_drops;
	}

	n = snprintf(buf, cap,
	    "state=%s subsys=mpss(%s) lun5_touched=%u efs=ram_shadow_ro "
	    "loc=%u(%u:%u,v%u.%u) cdfw=%u slim=%u dms_op=%d "
	    "ro(tx=0x%x,resp=0x%x,ind=0x%x,off=0x%x) "
	    "supp=%uB(ss=%u) lock=%s(%u) opmode=%s(%u) nmea=0x%x "
	    "orbits=%u/%u(valid=%uh,xtra=%u/%u) "
	    "assist(utc=%u,pos=%u) "
	    "eng=%s s2=%u rx=%u/%u tx=%u/%u fix=%u/%u ttff=%ums areq=%u xto=%u "
	    "pos=(%lld,%lld,u=%dmm,alt=%dmm) sv=(%u/%u,snr=%dmdb) "
	    "duty=(%ums,acc=%u) ring(r=%u/%u,drop=%u)",
	    rw_gps_state_verdict(st),
	    st->transport_bound ? "bound" : (st->loc_found ? "seen" : "inactive"),
	    st->lun5_touched ? 1u : 0u,
	    st->loc_found ? 1u : 0u, st->loc_node, st->loc_port, st->loc_ver, st->loc_inst,
	    st->cdfw_found ? 1u : 0u, st->slim_found ? 1u : 0u,
	    st->dms_op_mode,
	    st->ro_sent_mask, st->ro_resp_ok_mask, st->ro_ind_ok_mask, st->ro_offline_mask,
	    (unsigned)st->supported_msgs_bytes, st->supports_start_stop ? 1u : 0u,
	    gps_lock_str(st->engine_lock), st->engine_lock,
	    gps_opmode_str(st->op_mode), st->op_mode,
	    st->nmea_types,
	    st->orbits_max_file, st->orbits_max_part,
	    (unsigned)st->orbits_valid_hours, (unsigned)st->xtra_parts_acked,
	    (unsigned)st->xtra_total_parts,
	    st->utc_inject_ok_cnt, st->pos_inject_ok_cnt,
	    gps_engine_str(st->engine_state), st->stage2_active ? 1u : 0u,
	    st->rx_packets, st->rx_bad_packets, st->tx_packets, st->tx_errors,
	    st->pos_fix_cnt, st->pos_ind_cnt,
	    st->last_ttff_ms, st->assist_req_cnt, st->xtra_timeout_cnt,
	    (long long)st->last_pos.lat_e7, (long long)st->last_pos.lon_e7,
	    st->last_pos.hor_unc_mm, st->last_pos.alt_msl_mm,
	    (unsigned)st->last_sv.tracking_count, (unsigned)st->last_sv.count,
	    st->last_sv.max_snr_mdb,
	    duty_ms, duty_acc,
	    active_readers, (unsigned)RW_GPS_MAX_READERS, ring_drops);
	if (n < 0) {
		buf[0] = '\0';
		return 0u;
	}
	if ((st->ro_supp_mask != 0u ||
	    (st->ro_sent_mask & (~st->ro_resp_ok_mask | ~st->ro_ind_ok_mask)) != 0u) &&
	    (size_t)n < cap) {
		int extra = snprintf(buf + (size_t)n, cap - (size_t)n,
		    " ro_diag(supp=0x%x,s2=0x%x,e3=%u,i3=%d,e4=%u,i4=%d)",
		    (unsigned)st->ro_supp_mask, (unsigned)st->stage2_supp_mask,
		    (unsigned)st->ro[3].qmi_error, (int)st->ro[3].ind_status,
		    (unsigned)st->ro[4].qmi_error, (int)st->ro[4].ind_status);
		if (extra > 0) {
			n += extra;
		}
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

size_t
rw_gps_format_probe(const struct rw_gps_probe_state *st, char *buf, size_t cap)
{
	return rw_gps_format_probe_ex(st, NULL, buf, cap);
}

/*
 * Wave 30: Unified compact fleet telemetry formatter for hw.nx789j_gnss_stats
 * (pure-integer, FP_ARITH=0, zero secrets, exposes writer open count & quiesce state).
 */
size_t
rw_gps_format_gnss_stats(const struct rw_gps_probe_state *st, const struct rw_gps_ring *ring,
    uint32_t writer_opens, uint32_t quiesced, char *buf, size_t cap)
{
	if (buf == NULL || cap == 0u) {
		return 0u;
	}
	if (st == NULL) {
		int n0 = snprintf(buf, cap, "state=uninit lun5_touched=0");
		return (n0 > 0) ? (((size_t)n0 >= cap) ? (cap - 1u) : (size_t)n0) : 0u;
	}
	uint32_t active_readers = 0u;
	uint32_t ring_drops = 0u;
	if (ring != NULL) {
		ring_drops = ring->evt_drops;
		for (uint32_t i = 0u; i < RW_GPS_MAX_READERS; i++) {
			if (ring->readers[i].active) {
				active_readers++;
			}
		}
	}
	uint32_t duty_ms = (st->desired_min_interval_ms > 0u) ? st->desired_min_interval_ms : 1000u;
	uint32_t duty_acc = (st->desired_accuracy_level >= (uint8_t)RW_GPS_ACCURACY_LOW &&
	    st->desired_accuracy_level <= (uint8_t)RW_GPS_ACCURACY_HIGH) ?
	    (uint32_t)st->desired_accuracy_level : (uint32_t)RW_GPS_ACCURACY_HIGH;
	int n = snprintf(buf, cap,
	    "state=%s transport=%s loc=%u(n=%u,p=%u) dms=%d s2=%u writers=%u "
	    "fix=%u/%u ttff_ms=%u orbits=%uh xtra=%u/%u(to=%u) utc=%u pos=%u "
	    "rx=%u/%u tx=%u/%u duty=(%ums,acc=%u) ring=(r=%u/%u,drop=%u) quiesced=%u lun5_touched=%u",
	    rw_gps_state_verdict(st),
	    st->transport_bound ? "bound" : (st->loc_found ? "seen" : "inactive"),
	    st->loc_found ? 1u : 0u, st->loc_node, st->loc_port,
	    st->dms_op_mode, st->stage2_active ? 1u : 0u, writer_opens,
	    st->pos_fix_cnt, st->pos_ind_cnt, st->last_ttff_ms,
	    (unsigned)st->orbits_valid_hours,
	    (unsigned)st->xtra_parts_acked, (unsigned)st->xtra_total_parts,
	    st->xtra_timeout_cnt, st->utc_inject_ok_cnt, st->pos_inject_ok_cnt,
	    st->rx_packets, st->rx_bad_packets, st->tx_packets, st->tx_errors,
	    duty_ms, duty_acc,
	    active_readers, (unsigned)RW_GPS_MAX_READERS, ring_drops,
	    quiesced != 0u ? 1u : 0u, st->lun5_touched ? 1u : 0u);
	if (n < 0) {
		buf[0] = '\0';
		return 0u;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

size_t
rw_gps_format_gnss_stats_ex(const struct rw_gps_probe_state *st, const struct rw_gps_ring *ring,
    uint32_t writer_opens, uint32_t quiesced, const struct rw_gps_ro_retry_ctx *rc,
    char *buf, size_t cap)
{
	size_t n = rw_gps_format_gnss_stats(st, ring, writer_opens, quiesced, buf, cap);
	if (rc != NULL && st != NULL && n > 0u && n + 1u < cap) {
		int extra = snprintf(buf + n, cap - n,
		    " ro_retry=%u unh_ind=%u(0x%04x)",
		    rc->retry_sent_cnt, rc->unhandled_ind_cnt,
		    (unsigned)rc->last_unhandled_ind_msg);
		if (extra > 0) {
			n += (size_t)extra;
			if (n >= cap) {
				n = cap - 1u;
			}
		}
	}
	return n;
}

/* ========================================================================== *
 * Section 5: XNU-12377 kernel integration, /dev/redwood-gps & sysctls        *
 * ========================================================================== */

#ifdef KERNEL

static LCK_GRP_DECLARE(gps_lck_grp, "nx789j-gps");
static LCK_MTX_DECLARE(gps_lock, &gps_lck_grp);

static struct rw_gps_probe_state g_gps_state;
static struct rw_gps_ring g_gps_ring;
static struct rw_gps_ro_retry_ctx g_gps_ro_retry;
static uint8_t g_gps_xtra_pkt[RW_GPS_MAX_XTRA_QMI_REQ];
static rw_gps_tx_fn g_gps_tx_fn;
static void *g_gps_tx_ctx;
static volatile uint32_t g_gps_quiesced;
static bool g_gps_devfs_ready;
static int g_gps_ctrl_mode;
static uint32_t g_gps_writer_opens;

static void
gps_ensure_init_locked(void)
{
	if (!g_gps_state.initialized) {
		rw_gps_state_reset(&g_gps_state);
		rw_gps_ring_reset(&g_gps_ring);
		rw_gps_ro_retry_reset(&g_gps_ro_retry);
	}
}

static int
gps_dev_open(__unused dev_t dev, int flags, __unused int devtype, __unused struct proc *p)
{
	if (__atomic_load_n(&g_gps_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return ENXIO;
	}
	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	if ((flags & FWRITE) != 0) {
		g_gps_writer_opens++;
	}
	lck_mtx_unlock(&gps_lock);
	return 0;
}

static int
gps_dev_close(__unused dev_t dev, __unused int flags, __unused int devtype, struct proc *p)
{
	lck_mtx_lock(&gps_lock);
	if (p != NULL) {
		rw_gps_ring_release_pid(&g_gps_ring, (int32_t)proc_pid(p));
	}
	/*
	 * In XNU BSD spec_close(), d_close fires once when ALL open file descriptors
	 * on /dev/redwood-gps (both O_RDWR writers and O_RDONLY readers) have closed,
	 * and flags reflect only the last-closed fd. Reset g_gps_writer_opens to 0
	 * and unconditionally stop orphaned Stage 2 RF + clear wedged XTRA inflight state.
	 */
	if (g_gps_writer_opens > 0u) {
		g_gps_writer_opens = 0u;
		g_gps_state.xtra_inflight = false;
		g_gps_state.xtra_sent_ms = 0ULL;
		/* Prevent orphaned MPSS GNSS RF power drain if redwood_gnssd crashes or is SIGKILLed */
		if (g_gps_ctrl_mode == 0 &&
		    (g_gps_state.stage2_active ||
		    (g_gps_state.pending_cmd_mask & RW_GPS_CMD_START_SESSION) != 0u)) {
			(void)rw_gps_state_stop_stage2(&g_gps_state, g_gps_tx_fn, g_gps_tx_ctx);
		}
	}
	lck_mtx_unlock(&gps_lock);
	return 0;
}

static int
gps_dev_read(__unused dev_t dev, struct uio *uio, int ioflag)
{
	struct redwood_gps_event ev;
	struct proc *cp = current_proc();
	int32_t pid = (cp != NULL) ? (int32_t)proc_pid(cp) : 0;
	int error = 0, moved = 0;

	if (uio_resid(uio) < (user_ssize_t)sizeof(ev)) {
		return EINVAL;
	}
	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	while (!rw_gps_ring_has_event_for_pid(&g_gps_ring, pid)) {
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 250000000L };
		if (__atomic_load_n(&g_gps_quiesced, __ATOMIC_ACQUIRE) != 0u) {
			lck_mtx_unlock(&gps_lock);
			return ENXIO;
		}
		if ((ioflag & IO_NDELAY) != 0) {
			lck_mtx_unlock(&gps_lock);
			return EWOULDBLOCK;
		}
		error = msleep(&g_gps_ring.evts, &gps_lock, PZERO | PCATCH, "rw-gps", &ts);
		if (error != 0 && error != EWOULDBLOCK) {
			lck_mtx_unlock(&gps_lock);
			return error;
		}
	}
	while (uio_resid(uio) >= (user_ssize_t)sizeof(ev) &&
	    rw_gps_ring_pop_event_for_pid(&g_gps_ring, pid, &ev)) {
		lck_mtx_unlock(&gps_lock);
		error = uiomove((caddr_t)&ev, (int)sizeof(ev), uio);
		lck_mtx_lock(&gps_lock);
		if (error != 0) {
			break;
		}
		moved++;
	}
	lck_mtx_unlock(&gps_lock);
	return moved ? 0 : error;
}

static int
gps_dev_ioctl(__unused dev_t dev, u_long cmd, caddr_t data, int fflag, __unused struct proc *p)
{
	int rc = 0;

	if (__atomic_load_n(&g_gps_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return ENXIO;
	}
	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();

	switch (cmd) {
	case RW_GPS_IOC_GET_STATUS:
		rw_gps_state_fill_status(&g_gps_state, (struct redwood_gps_ioctl_status *)data);
		rc = 0;
		break;
	case RW_GPS_IOC_START:
		if ((fflag & FWRITE) == 0) {
			rc = EPERM;
			break;
		}
		rc = rw_gps_state_start_configured(&g_gps_state, g_gps_tx_fn, g_gps_tx_ctx,
		    (const struct redwood_gps_ioctl_start *)data);
		break;
	case RW_GPS_IOC_STOP:
		if ((fflag & FWRITE) == 0) {
			rc = EPERM;
			break;
		}
		rc = rw_gps_state_stop_stage2(&g_gps_state, g_gps_tx_fn, g_gps_tx_ctx);
		break;
	case RW_GPS_IOC_INJECT_UTC:
		if ((fflag & FWRITE) == 0) {
			rc = EPERM;
			break;
		}
		rc = rw_gps_state_inject_utc(&g_gps_state, g_gps_tx_fn, g_gps_tx_ctx,
		    (const struct redwood_gps_ioctl_utc *)data);
		break;
	case RW_GPS_IOC_INJECT_POS:
		if ((fflag & FWRITE) == 0) {
			rc = EPERM;
			break;
		}
		rc = rw_gps_state_inject_pos(&g_gps_state, g_gps_tx_fn, g_gps_tx_ctx,
		    (const struct redwood_gps_ioctl_pos *)data);
		break;
	case RW_GPS_IOC_INJECT_XTRA_PART:
		if ((fflag & FWRITE) == 0) {
			rc = EPERM;
			break;
		}
		rc = rw_gps_state_inject_xtra_part(&g_gps_state, g_gps_tx_fn, g_gps_tx_ctx,
		    (const struct redwood_gps_ioctl_xtra_part *)data,
		    g_gps_xtra_pkt, sizeof(g_gps_xtra_pkt));
		break;
	case RW_GPS_IOC_READ_NMEA:
		if (!rw_gps_ring_pop_nmea(&g_gps_ring, (struct redwood_gps_nmea_record *)data)) {
			rc = EAGAIN;
		}
		break;
	case RW_GPS_IOC_QUERY_ORBITS_VALID:
		if ((fflag & FWRITE) == 0) {
			rc = EPERM;
			break;
		}
		rc = rw_gps_state_query_orbits_validity(&g_gps_state, g_gps_tx_fn, g_gps_tx_ctx);
		break;
	case RW_GPS_IOC_GET_LAST_FIX:
		if (!rw_gps_state_fill_last_fix(&g_gps_state, (struct redwood_gps_event *)data)) {
			rc = EAGAIN;
		}
		break;
	default:
		rc = ENOTTY;
		break;
	}

	lck_mtx_unlock(&gps_lock);
	return rc;
}

static const struct cdevsw gps_cdevsw = {
	.d_open = gps_dev_open, .d_close = gps_dev_close,
	.d_read = gps_dev_read, .d_write = eno_rdwrt,
	.d_ioctl = gps_dev_ioctl, .d_stop = eno_stop, .d_reset = eno_reset,
	.d_select = eno_select, .d_mmap = eno_mmap, .d_strategy = eno_strat, .d_type = 0
};

void
redwood_gps_init(void)
{
	__atomic_store_n(&g_gps_quiesced, 0u, __ATOMIC_RELEASE);
	lck_mtx_lock(&gps_lock);
	rw_gps_state_reset(&g_gps_state);
	rw_gps_ring_reset(&g_gps_ring);
	g_gps_tx_fn = NULL;
	g_gps_tx_ctx = NULL;
	if (!g_gps_devfs_ready) {
		int major = cdevsw_add(-1, &gps_cdevsw);
		if (major >= 0 &&
		    devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0644,
		        "redwood-gps") != NULL) {
			g_gps_devfs_ready = true;
			printf("redwood-gps: /dev/redwood-gps ready (qmi_loc=svc16, lun5_writes=0)\n");
		}
	}
	lck_mtx_unlock(&gps_lock);
}

/* Lockless, sleep-free quiesce entry point for reboot/panic path */
void
redwood_gps_quiesce(void)
{
	__atomic_store_n(&g_gps_quiesced, 1u, __ATOMIC_RELEASE);
}

void
redwood_gps_bind_transport(rw_gps_tx_fn tx_fn, void *tx_ctx)
{
	uint32_t saved_pending;
	uint32_t saved_opmode, saved_nmea, saved_intv;
	uint8_t saved_sid, saved_acc;
	uint64_t saved_utc_ms, saved_pos_utc_ms;
	uint32_t saved_utc_unc, saved_pos_src;
	int32_t saved_utc_src, saved_pos_unc;
	int64_t saved_pos_lat, saved_pos_lon;
	uint8_t saved_pos_conf, saved_pos_rel;

	if (__atomic_load_n(&g_gps_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return;
	}
	lck_mtx_lock(&gps_lock);
	saved_pending = g_gps_state.pending_cmd_mask;
	saved_opmode = g_gps_state.desired_op_mode;
	saved_nmea = g_gps_state.desired_nmea_mask;
	saved_intv = g_gps_state.desired_min_interval_ms;
	saved_sid = g_gps_state.desired_session_id;
	saved_acc = g_gps_state.desired_accuracy_level;
	saved_utc_ms = g_gps_state.pending_utc_ms;
	saved_utc_unc = g_gps_state.pending_utc_unc_ms;
	saved_utc_src = g_gps_state.pending_utc_src;
	saved_pos_lat = g_gps_state.pending_pos_lat_e7;
	saved_pos_lon = g_gps_state.pending_pos_lon_e7;
	saved_pos_unc = g_gps_state.pending_pos_hor_unc_mm;
	saved_pos_src = g_gps_state.pending_pos_src;
	saved_pos_utc_ms = g_gps_state.pending_pos_utc_ms;
	saved_pos_conf = g_gps_state.pending_pos_conf;
	saved_pos_rel = g_gps_state.pending_pos_rel;
	rw_gps_state_reset(&g_gps_state);
	rw_gps_ro_retry_reset(&g_gps_ro_retry);
	if (saved_pending != 0u) {
		g_gps_state.pending_cmd_mask = saved_pending;
		g_gps_state.desired_op_mode = saved_opmode;
		g_gps_state.desired_nmea_mask = saved_nmea;
		g_gps_state.desired_min_interval_ms = saved_intv;
		g_gps_state.desired_session_id = saved_sid;
		g_gps_state.desired_accuracy_level = saved_acc;
		g_gps_state.pending_utc_ms = saved_utc_ms;
		g_gps_state.pending_utc_unc_ms = saved_utc_unc;
		g_gps_state.pending_utc_src = saved_utc_src;
		g_gps_state.pending_pos_lat_e7 = saved_pos_lat;
		g_gps_state.pending_pos_lon_e7 = saved_pos_lon;
		g_gps_state.pending_pos_hor_unc_mm = saved_pos_unc;
		g_gps_state.pending_pos_src = saved_pos_src;
		g_gps_state.pending_pos_utc_ms = saved_pos_utc_ms;
		g_gps_state.pending_pos_conf = saved_pos_conf;
		g_gps_state.pending_pos_rel = saved_pos_rel;
	}
	g_gps_tx_fn = tx_fn;
	g_gps_tx_ctx = tx_ctx;
	g_gps_state.transport_bound = (tx_fn != NULL);
	lck_mtx_unlock(&gps_lock);
}

void
redwood_gps_unbind_transport(void)
{
	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	g_gps_tx_fn = NULL;
	g_gps_tx_ctx = NULL;
	rw_gps_state_on_transport_unbind(&g_gps_state);
	rw_gps_ro_retry_reset(&g_gps_ro_retry);
	lck_mtx_unlock(&gps_lock);
	wakeup(&g_gps_ring.evts);
}

void
redwood_gps_on_qrtr_server(uint32_t svc, uint32_t inst_word, uint32_t node, uint32_t port)
{
	if (__atomic_load_n(&g_gps_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return;
	}
	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	bool had_loc = g_gps_state.loc_found;
	uint32_t old_node = g_gps_state.loc_node;
	uint32_t old_port = g_gps_state.loc_port;
	rw_gps_state_on_qrtr_server(&g_gps_state, svc, inst_word, node, port);
	if (svc == RW_GPS_QRTR_SVC_LOC && had_loc &&
	    (old_node != g_gps_state.loc_node || old_port != g_gps_state.loc_port)) {
		rw_gps_ro_retry_reset(&g_gps_ro_retry);
	}
	lck_mtx_unlock(&gps_lock);
}

void
redwood_gps_on_dms_op_mode(int32_t op_mode)
{
	if (__atomic_load_n(&g_gps_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return;
	}
	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	rw_gps_state_on_dms_op_mode(&g_gps_state, op_mode);
	lck_mtx_unlock(&gps_lock);
}

void
redwood_gps_poll_runtime(uint64_t now_ms)
{
	if (__atomic_load_n(&g_gps_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return;
	}
	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	if (g_gps_tx_fn != NULL) {
		(void)rw_gps_state_poll_runtime(&g_gps_state, g_gps_tx_fn, g_gps_tx_ctx, now_ms);
		(void)rw_gps_state_poll_stage1_recovery(&g_gps_state, &g_gps_ro_retry,
		    g_gps_tx_fn, g_gps_tx_ctx, now_ms);
	}
	lck_mtx_unlock(&gps_lock);
}

void
redwood_gps_poll_stage1(uint64_t now_ms)
{
	redwood_gps_poll_runtime(now_ms);
}

void
redwood_gps_on_qmi_rx(uint32_t src_node, uint32_t src_port, const uint8_t *qmi_pkt,
    uint32_t len, uint64_t now_ms)
{
	uint32_t before_tail;
	bool pushed = false;

	if (__atomic_load_n(&g_gps_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return;
	}
	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	before_tail = g_gps_ring.evt_tail;
	if (!g_gps_state.loc_found ||
	    (src_node == g_gps_state.loc_node && src_port == g_gps_state.loc_port)) {
		rw_gps_note_unhandled_ind(&g_gps_ro_retry, qmi_pkt, len);
		(void)rw_gps_state_on_qmi_rx_ring(&g_gps_state, &g_gps_ring,
		    qmi_pkt, len, now_ms, mach_absolute_time());
	}
	pushed = (g_gps_ring.evt_tail != before_tail);
	lck_mtx_unlock(&gps_lock);
	if (pushed) {
		wakeup(&g_gps_ring.evts);
	}
}

static int
sysctl_nx789j_gps_probe(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	char buf[640];

	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	(void)rw_gps_format_probe_ex(&g_gps_state, &g_gps_ring, buf, sizeof(buf));
	lck_mtx_unlock(&gps_lock);

	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

static int
sysctl_nx789j_gnss_stats(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	char buf[448];
	uint32_t q = __atomic_load_n(&g_gps_quiesced, __ATOMIC_ACQUIRE);

	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	(void)rw_gps_format_gnss_stats_ex(&g_gps_state, &g_gps_ring, g_gps_writer_opens,
	    q, &g_gps_ro_retry, buf, sizeof(buf));
	lck_mtx_unlock(&gps_lock);

	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

/*
 * Opt-in runtime control sysctl:
 *   0 = stop Stage 2 session (idle)
 *   1 = start 1 Hz STANDALONE GNSS + NMEA stream
 *   2 = start 1 Hz MSB (assisted) GNSS + NMEA stream
 *   3 = query XTRA predicted orbits validity (0x0037)
 */
static int
sysctl_nx789j_gps_ctrl(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	int val;
	int err;

	lck_mtx_lock(&gps_lock);
	val = g_gps_ctrl_mode;
	lck_mtx_unlock(&gps_lock);

	err = sysctl_io_number(req, val, sizeof(val), &val, NULL);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val < 0 || val > 3) {
		return EINVAL;
	}
	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	g_gps_ctrl_mode = val;
	if (val == 0) {
		(void)rw_gps_state_stop_stage2(&g_gps_state, g_gps_tx_fn, g_gps_tx_ctx);
	} else if (val == 1 || val == 2) {
		struct redwood_gps_ioctl_start cfg;
		memset(&cfg, 0, sizeof(cfg));
		cfg.session_id = 1u;
		cfg.op_mode = (val == 1) ? (uint32_t)RW_GPS_OPMODE_STANDALONE : (uint32_t)RW_GPS_OPMODE_MSB;
		cfg.nmea_mask = RW_GPS_NMEA_DEFAULT_MASK;
		cfg.min_interval_ms = 1000u;
		(void)rw_gps_state_start_configured(&g_gps_state, g_gps_tx_fn, g_gps_tx_ctx, &cfg);
	} else if (val == 3) {
		(void)rw_gps_state_query_orbits_validity(&g_gps_state, g_gps_tx_fn, g_gps_tx_ctx);
	}
	lck_mtx_unlock(&gps_lock);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gps_probe, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_gps_probe, "A",
    "NX789J SM8750 GNSS/QMI_LOC probe & live telemetry summary (zero LUN5 write)");

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gnss_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_gnss_stats, "A",
    "NX789J SM8750 unified GNSS/QMI_LOC fleet telemetry summary (zero LUN5 write)");

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gps_ctrl, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_gps_ctrl, "I",
    "NX789J SM8750 GNSS opt-in control (0=stop, 1=standalone, 2=msb, 3=orbits_validity)");

#endif /* KERNEL */
