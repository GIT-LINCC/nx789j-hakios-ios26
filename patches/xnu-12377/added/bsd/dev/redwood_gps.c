/*
 * redwood_gps.c -- SM8750 (NX789J) GNSS / QMI_LOC (QRTR service 16) probe & protocol engine.
 *
 * Implements:
 *   1. Pure-integer IEEE-754 binary64 (lat/lon -> 1e-7 deg) and binary32 (alt/unc/speed/
 *      heading/elev/azim/SNR -> milli-units) decoders with ZERO floating-point or NEON
 *      instructions (safe in XNU arm64e kernel builds).
 *   2. Wire-exact QMI_LOC v02 encoder/decoder matching Freedesktop libqmi qmi-service-loc.json,
 *      qmi-enums-loc.h, qmi-flags64-loc.h and Qualcomm location_service_v02.h:
 *      - Stage 1 read-only two-phase (REQ -> RESP -> IND) probe:
 *          0x001E GET_SUPPORTED_MSGS
 *          0x003B GET_ENGINE_LOCK
 *          0x004B GET_OPERATION_MODE
 *          0x003F GET_NMEA_TYPES
 *          0x0036 GET_PREDICTED_ORBITS_DATA_SOURCE
 *      - Stage 2 opt-in control & indication parsers:
 *          0x0021 REG_EVENTS (64-bit event mask)
 *          0x0022 START / 0x0023 STOP
 *          0x0024 POSITION_REPORT_IND / 0x0025 GNSS_SV_INFO_IND /
 *          0x0026 NMEA_IND (with XOR checksum verification) / 0x002B ENGINE_STATE_IND
 *   3. Safe read-only sysctl hw.nx789j_gps_probe (0 B cmdline, zero boot delay, zero heap
 *      allocations, ZERO access to UFS LUN 5 /dev/block/sdf or persistent EFS/NV).
 */

#include "redwood_gps.h"

#ifdef KERNEL
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#else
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
#endif

/* ========================================================================== *
 * Section 1: Little-endian wire helpers & pure-integer IEEE-754 decoders     *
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
rw_gps_encode_start_req(uint8_t *out, uint32_t cap, uint16_t txn, uint8_t session_id,
    uint32_t recurrence, uint32_t intermediate_state, uint32_t min_interval_ms)
{
	uint32_t pos = RW_GPS_QMI_HDR_LEN;
	uint8_t u32_le[4];

	if (out == NULL || cap < RW_GPS_QMI_HDR_LEN + 25u) {
		return 0u;
	}
	if (recurrence != (uint32_t)RW_GPS_RECURRENCE_PERIODIC &&
	    recurrence != (uint32_t)RW_GPS_RECURRENCE_SINGLE) {
		recurrence = (uint32_t)RW_GPS_RECURRENCE_PERIODIC;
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
 * Section 3: Stage 1 read-only probe & Stage 2 telemetry state machine       *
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
	if (svc == RW_GPS_QRTR_SVC_LOC && !st->loc_found) {
		st->loc_found = true;
		st->loc_node = node;
		st->loc_port = port;
		st->loc_ver = inst_word & 0xFFu;
		st->loc_inst = inst_word >> 8;
	} else if (svc == RW_GPS_QRTR_SVC_GNSS_CDFW) {
		st->cdfw_found = true;
	} else if (svc == RW_GPS_QRTR_SVC_SLIM) {
		st->slim_found = true;
	}
}

void
rw_gps_state_on_dms_op_mode(struct rw_gps_probe_state *st, int32_t op_mode)
{
	if (st == NULL) {
		return;
	}
	st->dms_op_mode = op_mode;
}

/*
 * Stage 1 strictly read-only probe dispatcher:
 *   Sends each of the 5 zero-payload read-only QMI_LOC queries once after service 16
 *   is observed on QRTR. Never writes NV, EFS, or GNSS configuration registers.
 *   Returns number of packets transmitted on this poll call.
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
	/* Check bits for 0x0022 (byte 4, bit 2) and 0x0023 (byte 4, bit 3) */
	if (cnt > 4u) {
		const uint8_t *bm = v + 2u;
		bool has_start = (bm[0x22u >> 3] & (1u << (0x22u & 7u))) != 0u;
		bool has_stop = (bm[0x23u >> 3] & (1u << (0x23u & 7u))) != 0u;
		st->supports_start_stop = has_start && has_stop;
	}
}

bool
rw_gps_state_on_qmi_rx(struct rw_gps_probe_state *st, const uint8_t *qmi_pkt,
    uint32_t len, uint64_t now_ms)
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
					/* 0x001E is synchronous RESP-only (no trailing IND) */
					st->ro[ro_idx].ind_rx = true;
					st->ro[ro_idx].ind_status = RW_GPS_IND_SUCCESS;
					st->ro_ind_ok_mask |= (1u << (unsigned)ro_idx);
				}
			}
			return true;
		}
		if (msg_id == RW_GPS_LOC_START && has_res && res == 0u) {
			st->stage2_active = true;
			return true;
		}
		if (msg_id == RW_GPS_LOC_STOP && has_res && res == 0u) {
			st->stage2_active = false;
			return true;
		}
		return has_res;
	}

	if (flags == RW_GPS_QMI_FLAG_IND) {
		const uint8_t *v = NULL;
		uint16_t vl = 0u;

		/* Two-phase Stage 1 read-only query indications */
		ro_idx = gps_ro_index_for_msg(msg_id);
		if (ro_idx > 0) { /* slots 1..4 are two-phase REQ->RESP->IND */
			int32_t ind_st = -1;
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
			}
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
			} else {
				st->nmea_bad_csum_cnt++;
			}
			return true;
		}
		if (msg_id == RW_GPS_LOC_EVENT_ENGINE_STATE_IND) {
			if (gps_qmi_find_tlv(tlvs, tlv_len, 0x01u, &v, &vl) && vl >= 4u) {
				st->engine_state = gps_rd32(v);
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
	len = rw_gps_encode_reg_events_req(pkt, sizeof(pkt), 0x201u, RW_GPS_LOC_EVT_STAGE2_DEFAULT);
	if (len == 0u) {
		return EINVAL;
	}
	rc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len);
	if (rc != 0) {
		st->tx_errors++;
		return rc;
	}
	st->tx_packets++;

	len = rw_gps_encode_start_req(pkt, sizeof(pkt), 0x202u, session_id,
	    (uint32_t)RW_GPS_RECURRENCE_PERIODIC,
	    (uint32_t)RW_GPS_INTERMEDIATE_ENABLE, min_interval_ms);
	if (len == 0u) {
		return EINVAL;
	}
	rc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len);
	if (rc != 0) {
		st->tx_errors++;
		return rc;
	}
	st->tx_packets++;
	st->session_id = session_id;
	return 0;
}

int
rw_gps_state_stop_stage2(struct rw_gps_probe_state *st, rw_gps_tx_fn tx_fn, void *tx_ctx)
{
	uint8_t pkt[RW_GPS_MAX_QMI_REQ];
	uint32_t len;
	int rc;

	if (st == NULL || tx_fn == NULL || !st->loc_found) {
		return ENOTCONN;
	}
	len = rw_gps_encode_stop_req(pkt, sizeof(pkt), 0x203u, st->session_id);
	if (len == 0u) {
		return EINVAL;
	}
	rc = tx_fn(tx_ctx, RW_GPS_QRTR_LOCAL_PORT, st->loc_node, st->loc_port, pkt, len);
	if (rc != 0) {
		st->tx_errors++;
		return rc;
	}
	st->tx_packets++;
	st->stage2_active = false;
	return 0;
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
		return (st->dms_op_mode == 0) ? "ro_ok_online" : "ro_ok_offline";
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
rw_gps_format_probe(const struct rw_gps_probe_state *st, char *buf, size_t cap)
{
	int n;

	if (buf == NULL || cap == 0u) {
		return 0u;
	}
	if (st == NULL) {
		buf[0] = '\0';
		return 0u;
	}

	n = snprintf(buf, cap,
	    "state=%s subsys=mpss(%s) lun5_touched=%u efs=ram_only_zero "
	    "loc=%u(%u:%u,v%u.%u) cdfw=%u slim=%u dms_op=%d "
	    "ro(tx=0x%x,resp=0x%x,ind=0x%x,off=0x%x) "
	    "supp=%uB(ss=%u) lock=%s(%u) opmode=%s(%u) nmea=0x%x orbits=%u/%u "
	    "eng=%s s2=%u rx=%u/%u tx=%u/%u fix=%u/%u "
	    "pos=(%lld,%lld,u=%dmm,alt=%dmm) sv=(%u/%u,snr=%dmdb)",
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
	    st->nmea_types, st->orbits_max_file, st->orbits_max_part,
	    gps_engine_str(st->engine_state), st->stage2_active ? 1u : 0u,
	    st->rx_packets, st->rx_bad_packets, st->tx_packets, st->tx_errors,
	    st->pos_fix_cnt, st->pos_ind_cnt,
	    (long long)st->last_pos.lat_e7, (long long)st->last_pos.lon_e7,
	    st->last_pos.hor_unc_mm, st->last_pos.alt_msl_mm,
	    (unsigned)st->last_sv.tracking_count, (unsigned)st->last_sv.count,
	    st->last_sv.max_snr_mdb);
	if (n < 0) {
		buf[0] = '\0';
		return 0u;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

/* ========================================================================== *
 * Section 4: XNU-12377 kernel integration & read-only hw.nx789j_gps_probe    *
 * ========================================================================== */

#ifdef KERNEL

static LCK_GRP_DECLARE(gps_lck_grp, "nx789j-gps");
static LCK_MTX_DECLARE(gps_lock, &gps_lck_grp);

static struct rw_gps_probe_state g_gps_state;
static rw_gps_tx_fn g_gps_tx_fn;
static void *g_gps_tx_ctx;
static volatile uint32_t g_gps_quiesced;

static void
gps_ensure_init_locked(void)
{
	if (!g_gps_state.initialized) {
		rw_gps_state_reset(&g_gps_state);
	}
}

void
redwood_gps_init(void)
{
	__atomic_store_n(&g_gps_quiesced, 0u, __ATOMIC_RELEASE);
	lck_mtx_lock(&gps_lock);
	rw_gps_state_reset(&g_gps_state);
	g_gps_tx_fn = NULL;
	g_gps_tx_ctx = NULL;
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
	if (__atomic_load_n(&g_gps_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return;
	}
	lck_mtx_lock(&gps_lock);
	rw_gps_state_reset(&g_gps_state);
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
	g_gps_state.transport_bound = false;
	lck_mtx_unlock(&gps_lock);
}

void
redwood_gps_on_qrtr_server(uint32_t svc, uint32_t inst_word, uint32_t node, uint32_t port)
{
	if (__atomic_load_n(&g_gps_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return;
	}
	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	rw_gps_state_on_qrtr_server(&g_gps_state, svc, inst_word, node, port);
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
redwood_gps_poll_stage1(uint64_t now_ms)
{
	if (__atomic_load_n(&g_gps_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return;
	}
	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	if (g_gps_tx_fn != NULL) {
		(void)rw_gps_state_poll_stage1(&g_gps_state, g_gps_tx_fn, g_gps_tx_ctx, now_ms);
	}
	lck_mtx_unlock(&gps_lock);
}

void
redwood_gps_on_qmi_rx(uint32_t src_node, uint32_t src_port, const uint8_t *qmi_pkt,
    uint32_t len, uint64_t now_ms)
{
	if (__atomic_load_n(&g_gps_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return;
	}
	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	if (!g_gps_state.loc_found ||
	    (src_node == g_gps_state.loc_node && src_port == g_gps_state.loc_port)) {
		(void)rw_gps_state_on_qmi_rx(&g_gps_state, qmi_pkt, len, now_ms);
	}
	lck_mtx_unlock(&gps_lock);
}

static int
sysctl_nx789j_gps_probe(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	char buf[512];

	lck_mtx_lock(&gps_lock);
	gps_ensure_init_locked();
	(void)rw_gps_format_probe(&g_gps_state, buf, sizeof(buf));
	lck_mtx_unlock(&gps_lock);

	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_gps_probe, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_gps_probe, "A",
    "NX789J SM8750 GNSS/QMI_LOC Stage 1 read-only probe summary (zero LUN5/EFS)");

#endif /* KERNEL */
