// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * redwood_gnss_ekf.h -- NX789J (SM8750) Wave-2 L1+L5 dual-frequency multi-constellation GNSS
 * tracker (GPS L1/L5 + BeiDou B1I/B1C/B2a + Galileo E1/E5a + GLONASS G1/G2 + QZSS L1/L5)
 * and 6-state ENU loosely-coupled IMU + barometer Extended Kalman Filter (INS/GNSS fusion).
 *
 * Shared pure-C11 header for userland/redwood_gnssd.c and userland/inject_location26.c:
 *   - ZERO dynamic heap allocations, fixed bounded tables, pure LF, -Wall -Wextra -Werror clean.
 *   - ZERO LUN 5 / EFS writes, ZERO PrivateFramework dependencies.
 *   - Pure WGS-84 coordinates throughout (NEVER applies GCJ-02 offset in HAL/daemon).
 *   - NMEA-0183 v4.11 GSV Signal ID & GSA System ID decoding:
 *       * GP (GPS):     sig 1 = L1 C/A, sig 6/7/8 = L5 (1176.45 MHz)
 *       * GB/BD (BDS):  sig 1 = B1I, sig 3 = B1C (1575.42 MHz), sig 5 = B2a (1176.45 MHz), B = B2I
 *       * GA (Galileo): sig 7 = E1, sig 1 = E5a (1176.45 MHz), sig 2 = E5b
 *       * GL (GLONASS): sig 1 = G1, sig 2 = G2
 *       * GQ (QZSS):    sig 1 = L1, sig 7/8 = L5
 *   - 6-state ENU Kalman Filter x = [pE, pN, pU, vE, vN, vU]^T:
 *       * IMU accel+gyro prediction with tilt gravity removal & ZUPT zero-velocity clamp
 *       * Adaptive QNH-calibrated ISA barometer altitude update (h = 44330*(1-(P/101325)^(1/5.255)))
 *       * Dual-frequency L1+L5 multi-constellation noise scaling & Mahalanobis chi-square gating
 *       * Joseph-form positive-definite covariance updates & bounded tunnel dead-reckoning
 */
#ifndef _USERLAND_REDWOOD_GNSS_EKF_H_
#define _USERLAND_REDWOOD_GNSS_EKF_H_

#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

/* Forward-compatible /dev/redwood-sensors extended event IDs (32 B ABI untouched) */
#define RW_EKF_SENSOR_EVT_ACCEL         2u      /* v0/v1/v2 = ax/ay/az in mg */
#define RW_EKF_SENSOR_EVT_MAG           5u      /* v0/v1/v2 = mx/my/mz in milli-uT */
#define RW_EKF_SENSOR_EVT_GYRO          6u      /* v0/v1/v2 = gx/gy/gz in milli-rad/s */
#define RW_EKF_SENSOR_EVT_BARO          7u      /* v0 = pressure in Pa (e.g. 101325 Pa) */

/* Constellations tracked (GPS + BeiDou + Galileo + GLONASS + QZSS) */
enum rw_gnss_constellation {
	RW_GNSS_CONST_GPS   = 0,
	RW_GNSS_CONST_BDS   = 1,
	RW_GNSS_CONST_GAL   = 2,
	RW_GNSS_CONST_GLO   = 3,
	RW_GNSS_CONST_QZS   = 4,
	RW_GNSS_CONST_COUNT = 5,
};

/* Multi-frequency GNSS signal bitmask (aligned with Qualcomm LocationDataTypes.h & NMEA 4.11) */
#define RW_GNSS_SIG_GPS_L1CA            (1u << 0)
#define RW_GNSS_SIG_GPS_L5              (1u << 1)
#define RW_GNSS_SIG_BDS_B1I             (1u << 2)
#define RW_GNSS_SIG_BDS_B1C             (1u << 3)
#define RW_GNSS_SIG_BDS_B2A             (1u << 4)
#define RW_GNSS_SIG_BDS_B2I             (1u << 5)
#define RW_GNSS_SIG_GAL_E1              (1u << 6)
#define RW_GNSS_SIG_GAL_E5A             (1u << 7)
#define RW_GNSS_SIG_GAL_E5B             (1u << 8)
#define RW_GNSS_SIG_GLO_G1              (1u << 9)
#define RW_GNSS_SIG_GLO_G2              (1u << 10)
#define RW_GNSS_SIG_QZS_L1              (1u << 11)
#define RW_GNSS_SIG_QZS_L5              (1u << 12)

#define RW_GNSS_SIG_L1_FAMILY_MASK      (RW_GNSS_SIG_GPS_L1CA | RW_GNSS_SIG_BDS_B1I | \
                                         RW_GNSS_SIG_BDS_B1C  | RW_GNSS_SIG_GAL_E1  | \
                                         RW_GNSS_SIG_GLO_G1   | RW_GNSS_SIG_QZS_L1)
#define RW_GNSS_SIG_L5_FAMILY_MASK      (RW_GNSS_SIG_GPS_L5   | RW_GNSS_SIG_BDS_B2A | \
                                         RW_GNSS_SIG_GAL_E5A  | RW_GNSS_SIG_QZS_L5)

#define RW_GNSS_MB_MAX_SLOTS            64u
#define RW_GNSS_MB_SV_TTL_MS            4500ULL
#define RW_GNSS_MB_MIN_CN0_DBHZ         15u

struct rw_gnss_sv_slot {
	bool     valid;
	uint8_t  constellation;         /* enum rw_gnss_constellation */
	uint16_t sv_id;
	uint32_t signal_bit;            /* RW_GNSS_SIG_* */
	int16_t  elev_deg;
	uint16_t azim_deg;
	uint8_t  cn0_dbhz;
	uint8_t  reserved[3];
	uint64_t last_seen_ms;
};

struct rw_gnss_band_summary {
	uint16_t total_tracked;
	uint16_t l1_tracked;
	uint16_t l5_tracked;            /* GPS L5 + BDS B2a + GAL E5a + QZS L5 */
	uint16_t bds_b1c_tracked;
	uint16_t bds_b2a_tracked;
	uint16_t per_const_tracked[RW_GNSS_CONST_COUNT];
	uint32_t active_const_mask;     /* bit i set if constellation i has >=1 tracked SV */
	uint32_t active_signal_mask;    /* union of active RW_GNSS_SIG_* */
	uint8_t  constellation_count;   /* 0..5 */
	uint8_t  fix_mode_gsa;          /* 0=unknown, 1=no fix, 2=2D, 3=3D */
	bool     dual_freq_lock;        /* >=4 L1-family & >=2 L5-family tracked SVs */
	double   mean_cn0_l1;
	double   mean_cn0_l5;
	double   pdop;
	double   hdop;
	double   vdop;
	double   eff_hacc_scale;        /* [0.50, 2.50]: <1 tightens L1+L5, >1 damps canyon multipath */
	uint16_t low_elev_tracked;      /* elev_deg < 20 deg: elevated urban-canyon reflection risk */
	uint16_t high_elev_l5_tracked;  /* L5-family SVs with elev >= 25 deg & C/N0 >= 28 dB-Hz */
	double   canyon_multipath_risk; /* [0.0, 1.0]: 0=open sky, 1=severe urban canyon */
};

struct rw_gnss_multiband {
	struct rw_gnss_sv_slot slots[RW_GNSS_MB_MAX_SLOTS];
	uint32_t               nmea_gsv_ok;
	uint32_t               nmea_gsa_ok;
	uint32_t               nmea_bad;
	uint8_t                fix_mode_gsa;
	double                 pdop;
	double                 hdop;
	double                 vdop;
	uint64_t               last_gsa_ms;
};

/* ---- Multi-band NMEA 4.11 & structured SV helpers ---- */

static inline void
rw_gnss_multiband_init(struct rw_gnss_multiband *mb)
{
	if (mb != NULL) {
		memset(mb, 0, sizeof(*mb));
	}
}

static inline bool
rw_gnss_nmea_csum_ok(const char *s, size_t len)
{
	uint8_t acc = 0u;
	size_t i = 1u;

	if (s == NULL || len < 6u || s[0] != '$') {
		return false;
	}
	while (i < len && s[i] != '*') {
		acc ^= (uint8_t)s[i];
		i++;
	}
	if (i + 2u >= len || s[i] != '*') {
		return false;
	}
	uint8_t hi = 0u, lo = 0u;
	char c1 = s[i + 1u], c2 = s[i + 2u];
	if (c1 >= '0' && c1 <= '9') hi = (uint8_t)(c1 - '0');
	else if (c1 >= 'A' && c1 <= 'F') hi = (uint8_t)(10 + c1 - 'A');
	else if (c1 >= 'a' && c1 <= 'f') hi = (uint8_t)(10 + c1 - 'a');
	else return false;
	if (c2 >= '0' && c2 <= '9') lo = (uint8_t)(c2 - '0');
	else if (c2 >= 'A' && c2 <= 'F') lo = (uint8_t)(10 + c2 - 'A');
	else if (c2 >= 'a' && c2 <= 'f') lo = (uint8_t)(10 + c2 - 'a');
	else return false;
	return acc == (uint8_t)((hi << 4) | lo);
}

static inline uint32_t
rw_gnss_map_nmea411_signal(uint8_t constellation, char sig_id)
{
	switch (constellation) {
	case RW_GNSS_CONST_GPS:
		if (sig_id == '6' || sig_id == '7' || sig_id == '8') {
			return RW_GNSS_SIG_GPS_L5;
		}
		return RW_GNSS_SIG_GPS_L1CA;
	case RW_GNSS_CONST_BDS:
		if (sig_id == '3') return RW_GNSS_SIG_BDS_B1C;
		if (sig_id == '5') return RW_GNSS_SIG_BDS_B2A;
		if (sig_id == 'B' || sig_id == 'b') return RW_GNSS_SIG_BDS_B2I;
		return RW_GNSS_SIG_BDS_B1I;
	case RW_GNSS_CONST_GAL:
		if (sig_id == '1') return RW_GNSS_SIG_GAL_E5A;
		if (sig_id == '2') return RW_GNSS_SIG_GAL_E5B;
		return RW_GNSS_SIG_GAL_E1;
	case RW_GNSS_CONST_GLO:
		if (sig_id == '2') return RW_GNSS_SIG_GLO_G2;
		return RW_GNSS_SIG_GLO_G1;
	case RW_GNSS_CONST_QZS:
		if (sig_id == '7' || sig_id == '8') return RW_GNSS_SIG_QZS_L5;
		return RW_GNSS_SIG_QZS_L1;
	default:
		return 0u;
	}
}

static inline void
rw_gnss_multiband_ingest_sv(struct rw_gnss_multiband *mb, uint8_t constellation,
    uint16_t sv_id, uint32_t signal_bit, int16_t elev_deg, uint16_t azim_deg,
    uint8_t cn0_dbhz, uint64_t now_mono_ms)
{
	uint32_t free_idx = RW_GNSS_MB_MAX_SLOTS;
	uint32_t oldest_idx = 0u;
	uint64_t oldest_ms = UINT64_MAX;

	if (mb == NULL || constellation >= RW_GNSS_CONST_COUNT || sv_id == 0u || signal_bit == 0u) {
		return;
	}
	for (uint32_t i = 0u; i < RW_GNSS_MB_MAX_SLOTS; i++) {
		struct rw_gnss_sv_slot *sl = &mb->slots[i];
		if (sl->valid && sl->constellation == constellation &&
		    sl->sv_id == sv_id && sl->signal_bit == signal_bit) {
			sl->elev_deg = elev_deg;
			sl->azim_deg = azim_deg;
			sl->cn0_dbhz = cn0_dbhz;
			sl->last_seen_ms = now_mono_ms;
			return;
		}
		if (!sl->valid && free_idx == RW_GNSS_MB_MAX_SLOTS) {
			free_idx = i;
		}
		if (sl->valid && sl->last_seen_ms < oldest_ms) {
			oldest_ms = sl->last_seen_ms;
			oldest_idx = i;
		}
	}
	uint32_t dst = (free_idx < RW_GNSS_MB_MAX_SLOTS) ? free_idx : oldest_idx;
	mb->slots[dst].valid = true;
	mb->slots[dst].constellation = constellation;
	mb->slots[dst].sv_id = sv_id;
	mb->slots[dst].signal_bit = signal_bit;
	mb->slots[dst].elev_deg = elev_deg;
	mb->slots[dst].azim_deg = azim_deg;
	mb->slots[dst].cn0_dbhz = cn0_dbhz;
	mb->slots[dst].last_seen_ms = now_mono_ms;
}

static inline int
rw_gnss_split_csv(char *body, char *fields[], int max_fields)
{
	int nf = 0;
	char *p = body;

	if (body == NULL || fields == NULL || max_fields <= 0) {
		return 0;
	}
	fields[nf++] = p;
	while (*p != '\0' && nf < max_fields) {
		if (*p == ',') {
			*p = '\0';
			fields[nf++] = p + 1;
		}
		p++;
	}
	return nf;
}

static inline bool
rw_gnss_multiband_ingest_nmea(struct rw_gnss_multiband *mb, const char *sentence,
    uint64_t now_mono_ms)
{
	char buf[160];
	char *fields[24];
	size_t len;

	if (mb == NULL || sentence == NULL) {
		return false;
	}
	len = strlen(sentence);
	while (len > 0u && (sentence[len - 1u] == '\r' || sentence[len - 1u] == '\n')) {
		len--;
	}
	if (len < 10u || len >= sizeof(buf) || !rw_gnss_nmea_csum_ok(sentence, len)) {
		mb->nmea_bad++;
		return false;
	}
	memcpy(buf, sentence, len);
	buf[len] = '\0';
	char *star = strchr(buf, '*');
	if (star == NULL) {
		mb->nmea_bad++;
		return false;
	}
	*star = '\0';

	int nf = rw_gnss_split_csv(buf, fields, 24);
	if (nf < 4 || strlen(fields[0]) != 6u) {
		mb->nmea_bad++;
		return false;
	}

	const char *hdr = fields[0];
	if (strcmp(hdr + 3, "GSV") == 0) {
		uint8_t c = RW_GNSS_CONST_COUNT;
		if (hdr[1] == 'G' && hdr[2] == 'P') c = RW_GNSS_CONST_GPS;
		else if ((hdr[1] == 'G' && hdr[2] == 'B') || (hdr[1] == 'B' && hdr[2] == 'D')) c = RW_GNSS_CONST_BDS;
		else if (hdr[1] == 'G' && hdr[2] == 'A') c = RW_GNSS_CONST_GAL;
		else if (hdr[1] == 'G' && hdr[2] == 'L') c = RW_GNSS_CONST_GLO;
		else if (hdr[1] == 'G' && hdr[2] == 'Q') c = RW_GNSS_CONST_QZS;
		else return false;

		/*
		 * GSV fields: [0]=$xxGSV, [1]=totalMsgs, [2]=msgNum, [3]=satsInView,
		 *             then K*4 SV tuples, optional trailing [4 + K*4]=signalId (NMEA 4.11).
		 */
		int rem = nf - 4;
		int tuples = rem / 4;
		char sig_id = '1';
		if ((rem % 4) == 1 && fields[4 + tuples * 4][0] != '\0') {
			sig_id = fields[4 + tuples * 4][0];
		} else if (c == RW_GNSS_CONST_GAL) {
			sig_id = '7'; /* Galileo default E1 when NMEA 4.10 omits signal ID */
		}
		uint32_t sig_bit = rw_gnss_map_nmea411_signal(c, sig_id);
		for (int t = 0; t < tuples && t < 4; t++) {
			int base = 4 + t * 4;
			if (fields[base][0] == '\0') {
				continue;
			}
			long prn = strtol(fields[base], NULL, 10);
			long elev = (fields[base + 1][0] != '\0') ? strtol(fields[base + 1], NULL, 10) : 0L;
			long azim = (fields[base + 2][0] != '\0') ? strtol(fields[base + 2], NULL, 10) : 0L;
			long cn0 = (fields[base + 3][0] != '\0') ? strtol(fields[base + 3], NULL, 10) : 0L;
			if (prn > 0L && prn <= 65535L && cn0 >= 0L && cn0 <= 99L) {
				if (elev < -90L) elev = -90L;
				if (elev > 90L) elev = 90L;
				if (azim < 0L) azim = 0L;
				if (azim > 360L) azim = 360L;
				rw_gnss_multiband_ingest_sv(mb, c, (uint16_t)prn, sig_bit,
				    (int16_t)elev, (uint16_t)azim, (uint8_t)cn0, now_mono_ms);
			}
		}
		mb->nmea_gsv_ok++;
		return true;
	}

	if (strcmp(hdr + 3, "GSA") == 0 && nf >= 18) {
		long mode = (fields[2][0] != '\0') ? strtol(fields[2], NULL, 10) : 0L;
		double pdop = (fields[15][0] != '\0') ? strtod(fields[15], NULL) : 0.0;
		double hdop = (fields[16][0] != '\0') ? strtod(fields[16], NULL) : 0.0;
		double vdop = (fields[17][0] != '\0') ? strtod(fields[17], NULL) : 0.0;
		if (mode >= 1L && mode <= 3L) {
			mb->fix_mode_gsa = (uint8_t)mode;
		}
		if (isfinite(pdop) && pdop > 0.0 && pdop < 99.9) mb->pdop = pdop;
		if (isfinite(hdop) && hdop > 0.0 && hdop < 99.9) mb->hdop = hdop;
		if (isfinite(vdop) && vdop > 0.0 && vdop < 99.9) mb->vdop = vdop;
		mb->last_gsa_ms = now_mono_ms;
		mb->nmea_gsa_ok++;
		return true;
	}

	/* Fallback: $GPGGA / $GNGGA fix quality (field 6) & HDOP (field 8) when GSA is omitted */
	if (strcmp(hdr + 3, "GGA") == 0 && nf >= 10) {
		long qual = (fields[6][0] != '\0') ? strtol(fields[6], NULL, 10) : 0L;
		double hdop = (fields[8][0] != '\0') ? strtod(fields[8], NULL) : 0.0;
		if (qual == 0L) {
			mb->fix_mode_gsa = 1u;
		} else if (qual >= 1L && mb->fix_mode_gsa < 2u) {
			mb->fix_mode_gsa = 3u;
		}
		if (isfinite(hdop) && hdop > 0.0 && hdop < 99.9 &&
		    (mb->last_gsa_ms == 0ULL || now_mono_ms > mb->last_gsa_ms + 2500ULL)) {
			mb->hdop = hdop;
			mb->last_gsa_ms = now_mono_ms;
		}
		return true;
	}
	return false;
}

static inline void
rw_gnss_multiband_summarize(const struct rw_gnss_multiband *mb, uint64_t now_mono_ms,
    struct rw_gnss_band_summary *out)
{
	double sum_l1 = 0.0, sum_l5 = 0.0;

	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	out->eff_hacc_scale = 1.0;
	if (mb == NULL) {
		return;
	}

	for (uint32_t i = 0u; i < RW_GNSS_MB_MAX_SLOTS; i++) {
		const struct rw_gnss_sv_slot *sl = &mb->slots[i];
		if (!sl->valid || sl->cn0_dbhz < RW_GNSS_MB_MIN_CN0_DBHZ) {
			continue;
		}
		if (now_mono_ms >= sl->last_seen_ms &&
		    (now_mono_ms - sl->last_seen_ms) > RW_GNSS_MB_SV_TTL_MS) {
			continue;
		}
		out->total_tracked++;
		out->active_signal_mask |= sl->signal_bit;
		if (sl->constellation < RW_GNSS_CONST_COUNT) {
			out->per_const_tracked[sl->constellation]++;
			out->active_const_mask |= (1u << sl->constellation);
		}
		if ((sl->signal_bit & RW_GNSS_SIG_L1_FAMILY_MASK) != 0u) {
			out->l1_tracked++;
			sum_l1 += (double)sl->cn0_dbhz;
		}
		if ((sl->signal_bit & RW_GNSS_SIG_L5_FAMILY_MASK) != 0u) {
			out->l5_tracked++;
			sum_l5 += (double)sl->cn0_dbhz;
			if (sl->elev_deg >= 25 && sl->cn0_dbhz >= 28u) {
				out->high_elev_l5_tracked++;
			}
		}
		if (sl->elev_deg > 0 && sl->elev_deg < 20) {
			out->low_elev_tracked++;
		}
		if (sl->signal_bit == RW_GNSS_SIG_BDS_B1C) out->bds_b1c_tracked++;
		if (sl->signal_bit == RW_GNSS_SIG_BDS_B2A) out->bds_b2a_tracked++;
	}

	for (uint32_t c = 0u; c < RW_GNSS_CONST_COUNT; c++) {
		if ((out->active_const_mask & (1u << c)) != 0u) {
			out->constellation_count++;
		}
	}
	if (out->l1_tracked > 0u) out->mean_cn0_l1 = sum_l1 / (double)out->l1_tracked;
	if (out->l5_tracked > 0u) out->mean_cn0_l5 = sum_l5 / (double)out->l5_tracked;
	out->dual_freq_lock = (out->l1_tracked >= 4u && out->l5_tracked >= 2u);

	if (mb->last_gsa_ms > 0ULL && now_mono_ms >= mb->last_gsa_ms &&
	    (now_mono_ms - mb->last_gsa_ms) <= RW_GNSS_MB_SV_TTL_MS) {
		out->fix_mode_gsa = mb->fix_mode_gsa;
		out->pdop = mb->pdop;
		out->hdop = mb->hdop;
		out->vdop = mb->vdop;
	}

	/*
	 * Wave 10: Urban-canyon L1+L5 C/N0 & elevation multipath risk score [0.0, 1.0].
	 * High-elevation L5/B2a/E5a SVs suppress canyon reflections; low-elevation L1-only weak
	 * signals raise risk so EKF inflates observation sigma instead of snapping across streets.
	 */
	double risk = 0.0;
	if (out->total_tracked > 0u) {
		double low_frac = (double)out->low_elev_tracked / (double)out->total_tracked;
		if (low_frac > 0.45) {
			risk += (low_frac - 0.45) * 0.9;
		}
		if (out->total_tracked < 6u) {
			risk += 0.25;
		}
	}
	if (out->l1_tracked > 0u && out->mean_cn0_l1 < 26.0) {
		risk += (26.0 - out->mean_cn0_l1) * 0.04;
	}
	if (out->hdop > 2.2) {
		risk += fmin(0.40, (out->hdop - 2.2) * 0.14);
	}
	if (out->dual_freq_lock) {
		if (out->high_elev_l5_tracked >= 3u && out->mean_cn0_l5 >= 30.0) {
			risk -= 0.45;
		} else if (out->mean_cn0_l5 >= 28.0) {
			risk -= 0.25;
		}
	}
	if (risk < 0.0) risk = 0.0;
	if (risk > 1.0) risk = 1.0;
	out->canyon_multipath_risk = risk;

	/* Compute dynamic EKF observation sigma scaling factor based on dual-freq, C/N0 & canyon risk */
	double scale = 1.0;
	if (out->dual_freq_lock) {
		if (out->high_elev_l5_tracked >= 3u && out->mean_cn0_l5 >= 32.0) {
			scale *= 0.60;
		} else if (out->mean_cn0_l5 >= 28.0) {
			scale *= 0.66;
		} else {
			scale *= 0.80;
		}
		/* Urban canyon where L5 stays stronger than L1 resists building reflections */
		if (out->l1_tracked > 0u && out->mean_cn0_l5 >= out->mean_cn0_l1 + 2.0) {
			scale *= 0.92;
		}
	}
	if (out->constellation_count >= 3u && out->total_tracked >= 12u) {
		scale *= 0.88;
	} else if (out->total_tracked > 0u && out->total_tracked < 5u) {
		scale *= 1.35;
	}
	if (out->l1_tracked > 0u && out->mean_cn0_l1 < 22.0 && !out->dual_freq_lock) {
		scale *= 1.35;
	}
	if (out->hdop > 3.5) {
		scale *= 1.30;
	} else if (out->hdop > 0.0 && out->hdop <= 1.2) {
		scale *= 0.92;
	}
	/* Apply continuous urban-canyon multipath inflation */
	if (risk > 0.20) {
		scale *= (1.0 + 0.75 * (risk - 0.20));
	}
	if (scale < 0.50) scale = 0.50;
	if (scale > 2.50) scale = 2.50;
	out->eff_hacc_scale = scale;
}

/* ========================================================================== *
 * 6-State ENU Loosely-Coupled GNSS + IMU + Barometer Kalman Filter           *
 * State x = [pE, pN, pU, vE, vN, vU]^T (meters, m/s)                         *
 * ========================================================================== */

#define RW_EKF_WGS84_A                  6378137.0
#define RW_EKF_WGS84_E2                 0.0066943799901413165
#define RW_EKF_GRAVITY_MPS2             9.80665
#define RW_EKF_REANCHOR_DIST_M          50000.0
#define RW_EKF_DR_MAX_MS                6000ULL  /* dead-reckoning bridge up to 6 s in tunnels */
#define RW_EKF_DR_MAX_HACC_M            80.0
#define RW_EKF_BARO_MIN_PA              30000.0  /* ~9100 m */
#define RW_EKF_BARO_MAX_PA              115000.0 /* ~-1000 m */
#define RW_EKF_NIS_GATE_2D              25.0     /* chi-square 2-DoF ~5 sigma gate */

struct rw_gnss_ekf_output {
	double   lat_deg;
	double   lon_deg;
	double   alt_m;
	double   hacc_m;
	double   vacc_m;
	double   speed_m_s;
	double   course_deg;
	bool     dead_reckoning;
	bool     dual_freq_lock;
	bool     baro_fused;
	bool     zupt_active;
	uint8_t  constellation_count;
	uint16_t l5_tracked;
};

struct rw_gnss_ekf {
	bool     initialized;
	double   ref_lat_deg;
	double   ref_lon_deg;
	double   ref_alt_m;
	double   rn_m;                  /* meridional radius of curvature at anchor */
	double   re_cos_lat_m;          /* Re * cos(ref_lat) at anchor */

	double   x[6];                  /* [pE, pN, pU, vE, vN, vU] */
	double   P[6][6];               /* symmetric covariance matrix */

	/* Attitude & IMU bias state */
	bool     has_attitude;
	double   roll_rad;
	double   pitch_rad;
	double   yaw_rad;               /* clockwise from True North */
	double   gyro_z_bias_rads;
	double   last_ax_mps2;
	double   last_ay_mps2;
	double   last_az_mps2;
	uint64_t last_predict_ms;
	uint64_t stationary_ms;
	bool     zupt_active;

	/* Barometer QNH adaptive altitude state */
	bool     has_baro;
	bool     baro_bias_locked;
	double   last_pressure_pa;
	double   baro_offset_m;         /* tracks (gnss_alt - isa_alt) */
	uint64_t last_baro_ms;
	uint32_t baro_updates;

	/* GNSS book-keeping & Mahalanobis outlier guard */
	uint64_t last_gnss_ms;
	uint32_t gnss_updates;
	uint32_t imu_predictions;
	uint32_t nis_rejections;
	uint32_t multipath_damped;      /* Wave 27: Huber/IGG-III canyon multipath R-inflation count */
	uint32_t reanchor_count;
	uint32_t outlier_streak;
	uint32_t tunnel_exit_epochs;    /* Wave 10: remaining smooth DR->GNSS convergence epochs */
	uint32_t tunnel_exit_count;     /* Wave 10: telemetry count of smooth tunnel-exit ramps */
	double   pending_lat_deg;
	double   pending_lon_deg;
};

static inline void
rw_gnss_ekf_init(struct rw_gnss_ekf *ekf)
{
	if (ekf != NULL) {
		memset(ekf, 0, sizeof(*ekf));
	}
}

static inline void
rw_gnss_ekf_set_anchor(struct rw_gnss_ekf *ekf, double lat_deg, double lon_deg, double alt_m)
{
	double lat_rad = lat_deg * (M_PI / 180.0);
	double slat = sin(lat_rad);
	double clat = cos(lat_rad);
	if (fabs(clat) < 1e-4) {
		clat = (clat >= 0.0) ? 1e-4 : -1e-4;
	}
	double denom = sqrt(1.0 - RW_EKF_WGS84_E2 * slat * slat);
	double re = RW_EKF_WGS84_A / denom;
	double rn = RW_EKF_WGS84_A * (1.0 - RW_EKF_WGS84_E2) / (denom * denom * denom);

	ekf->ref_lat_deg = lat_deg;
	ekf->ref_lon_deg = lon_deg;
	ekf->ref_alt_m = alt_m;
	ekf->rn_m = rn;
	ekf->re_cos_lat_m = re * clat;
}

static inline void
rw_gnss_ekf_lla_to_enu(const struct rw_gnss_ekf *ekf, double lat_deg, double lon_deg, double alt_m,
    double *out_e, double *out_n, double *out_u)
{
	double dlat_rad = (lat_deg - ekf->ref_lat_deg) * (M_PI / 180.0);
	double dlon_deg = lon_deg - ekf->ref_lon_deg;
	if (dlon_deg > 180.0) dlon_deg -= 360.0;
	if (dlon_deg < -180.0) dlon_deg += 360.0;
	double dlon_rad = dlon_deg * (M_PI / 180.0);

	if (out_e != NULL) *out_e = dlon_rad * ekf->re_cos_lat_m;
	if (out_n != NULL) *out_n = dlat_rad * ekf->rn_m;
	if (out_u != NULL) *out_u = alt_m - ekf->ref_alt_m;
}

static inline void
rw_gnss_ekf_enu_to_lla(const struct rw_gnss_ekf *ekf, double e, double n, double u,
    double *out_lat, double *out_lon, double *out_alt)
{
	double lat = ekf->ref_lat_deg + (n / ekf->rn_m) * (180.0 / M_PI);
	double lon = ekf->ref_lon_deg + (e / ekf->re_cos_lat_m) * (180.0 / M_PI);
	if (lat > 90.0) lat = 90.0;
	if (lat < -90.0) lat = -90.0;
	while (lon > 180.0) lon -= 360.0;
	while (lon < -180.0) lon += 360.0;

	if (out_lat != NULL) *out_lat = lat;
	if (out_lon != NULL) *out_lon = lon;
	if (out_alt != NULL) *out_alt = ekf->ref_alt_m + u;
}

static inline double
rw_gnss_isa_alt_from_pa(double pressure_pa)
{
	return 44330.0 * (1.0 - pow(pressure_pa / 101325.0, 1.0 / 5.255));
}

static inline void
rw_gnss_ekf_clamp_cov(struct rw_gnss_ekf *ekf)
{
	/* Symmetrize & clamp diagonals to keep P positive-definite forever */
	for (int i = 0; i < 6; i++) {
		double min_v = (i < 3) ? 0.04 : 0.0025;
		double max_v = (i < 3) ? 62500.0 : 22500.0;
		if (!isfinite(ekf->P[i][i]) || ekf->P[i][i] < min_v) ekf->P[i][i] = min_v;
		if (ekf->P[i][i] > max_v) ekf->P[i][i] = max_v;
		for (int j = i + 1; j < 6; j++) {
			double sym = 0.5 * (ekf->P[i][j] + ekf->P[j][i]);
			if (!isfinite(sym)) sym = 0.0;
			ekf->P[i][j] = sym;
			ekf->P[j][i] = sym;
		}
	}
}

/* Sequential scalar Joseph-form update for H = e_idx (observing state x[idx] directly) */
static inline void
rw_gnss_ekf_scalar_update(struct rw_gnss_ekf *ekf, int idx, double z, double r_var)
{
	double innov = z - ekf->x[idx];
	double s = ekf->P[idx][idx] + r_var;
	if (!isfinite(s) || s <= 1e-9 || !isfinite(innov)) {
		return;
	}
	double K[6];
	for (int i = 0; i < 6; i++) {
		K[i] = ekf->P[i][idx] / s;
		ekf->x[i] += K[i] * innov;
	}
	/* Joseph form: P_new = (I - K e_idx^T) P (I - K e_idx^T)^T + K R K^T */
	double P_old[6][6];
	memcpy(P_old, ekf->P, sizeof(P_old));
	for (int i = 0; i < 6; i++) {
		for (int j = 0; j < 6; j++) {
			double a = P_old[i][j] - K[i] * P_old[idx][j];
			double b = a - K[j] * (P_old[i][idx] - K[i] * P_old[idx][idx]);
			ekf->P[i][j] = b + K[i] * K[j] * r_var;
		}
	}
	rw_gnss_ekf_clamp_cov(ekf);
}

static inline void
rw_gnss_ekf_update_heading_deg(struct rw_gnss_ekf *ekf, double true_heading_deg, double weight)
{
	if (ekf == NULL || !isfinite(true_heading_deg) || true_heading_deg < 0.0 ||
	    true_heading_deg > 360.0) {
		return;
	}
	double h_rad = true_heading_deg * (M_PI / 180.0);
	if (!ekf->has_attitude) {
		ekf->yaw_rad = h_rad;
		ekf->has_attitude = true;
		return;
	}
	double diff = atan2(sin(h_rad - ekf->yaw_rad), cos(h_rad - ekf->yaw_rad));
	if (weight < 0.0) weight = 0.0;
	if (weight > 1.0) weight = 1.0;
	ekf->yaw_rad += weight * diff;
	ekf->yaw_rad = atan2(sin(ekf->yaw_rad), cos(ekf->yaw_rad));
}

/*
 * IMU Prediction Step (body frame Android/QSH: +X right, +Y forward/top, +Z up out of screen).
 * Supports accel-only or accel+gyro; enforces ZUPT when device is stationary.
 */
static inline bool
rw_gnss_ekf_predict_imu(struct rw_gnss_ekf *ekf, double ax_mps2, double ay_mps2, double az_mps2,
    bool has_gyro, double gx_rads, double gy_rads, double gz_rads, uint64_t now_mono_ms)
{
	if (ekf == NULL || !ekf->initialized) {
		return false;
	}
	if (!isfinite(ax_mps2) || !isfinite(ay_mps2) || !isfinite(az_mps2)) {
		return false;
	}
	double dt = (ekf->last_predict_ms > 0ULL && now_mono_ms > ekf->last_predict_ms) ?
	    ((double)(now_mono_ms - ekf->last_predict_ms) * 1e-3) : 0.05;
	if (dt < 0.005) dt = 0.005;
	if (dt > 2.0) dt = 2.0;
	ekf->last_predict_ms = now_mono_ms;

	double a_norm = sqrt(ax_mps2 * ax_mps2 + ay_mps2 * ay_mps2 + az_mps2 * az_mps2);
	double w_norm = (has_gyro && isfinite(gx_rads) && isfinite(gy_rads) && isfinite(gz_rads)) ?
	    sqrt(gx_rads * gx_rads + gy_rads * gy_rads + gz_rads * gz_rads) : 0.0;

	/* Update roll/pitch from gravity vector when specific force is near 1g */
	if (fabs(a_norm - RW_EKF_GRAVITY_MPS2) < 2.5 && a_norm > 1.0) {
		double pitch_acc = atan2(ay_mps2, sqrt(ax_mps2 * ax_mps2 + az_mps2 * az_mps2));
		double roll_acc = atan2(-ax_mps2, az_mps2);
		if (!ekf->has_attitude) {
			ekf->pitch_rad = pitch_acc;
			ekf->roll_rad = roll_acc;
			ekf->has_attitude = true;
		} else {
			ekf->pitch_rad = 0.85 * ekf->pitch_rad + 0.15 * pitch_acc;
			ekf->roll_rad = 0.85 * ekf->roll_rad + 0.15 * roll_acc;
		}
	}

	/* Stationary ZUPT detector */
	bool still_now = (fabs(a_norm - RW_EKF_GRAVITY_MPS2) < 0.35) && (!has_gyro || w_norm < 0.08);
	if (still_now) {
		ekf->stationary_ms += (uint64_t)(dt * 1000.0);
		if (has_gyro && isfinite(gz_rads) && ekf->stationary_ms >= 300ULL) {
			/* Slowly track gyro Z bias while stationary */
			ekf->gyro_z_bias_rads = 0.95 * ekf->gyro_z_bias_rads + 0.05 * gz_rads;
		}
	} else {
		ekf->stationary_ms = 0ULL;
	}
	ekf->zupt_active = (ekf->stationary_ms >= 400ULL);

	/* Integrate heading rate (clockwise yaw: positive gz CCW in QSH -> negate for CW azimuth) */
	if (has_gyro && isfinite(gz_rads) && !ekf->zupt_active) {
		ekf->yaw_rad -= (gz_rads - ekf->gyro_z_bias_rads) * dt;
		ekf->yaw_rad = atan2(sin(ekf->yaw_rad), cos(ekf->yaw_rad));
	}

	/* Rotate body specific force into ENU & subtract gravity (0, 0, +g) */
	double cr = cos(ekf->roll_rad), sr = sin(ekf->roll_rad);
	double cp = cos(ekf->pitch_rad), sp = sin(ekf->pitch_rad);
	double cy = cos(ekf->yaw_rad), sy = sin(ekf->yaw_rad);

	/* Levelled body frame (x_lvl right, y_lvl forward, z_lvl up) */
	double x_l = cr * ax_mps2 + sr * az_mps2;
	double y_l = sr * sp * ax_mps2 + cp * ay_mps2 - cr * sp * az_mps2;
	double z_l = -sr * cp * ax_mps2 + sp * ay_mps2 + cr * cp * az_mps2;

	/* Yaw clockwise from North: +y_lvl -> (sin(yaw), cos(yaw)), +x_lvl -> (cos(yaw), -sin(yaw)) */
	double aE = x_l * cy + y_l * sy;
	double aN = -x_l * sy + y_l * cy;
	double aU = z_l - RW_EKF_GRAVITY_MPS2;

	if (ekf->zupt_active) {
		aE = 0.0;
		aN = 0.0;
		aU = 0.0;
	} else {
		if (aE > 30.0) aE = 30.0; else if (aE < -30.0) aE = -30.0;
		if (aN > 30.0) aN = 30.0; else if (aN < -30.0) aN = -30.0;
		if (aU > 20.0) aU = 20.0; else if (aU < -20.0) aU = -20.0;
	}

	double dt2 = 0.5 * dt * dt;
	ekf->x[0] += ekf->x[3] * dt + aE * dt2;
	ekf->x[1] += ekf->x[4] * dt + aN * dt2;
	ekf->x[2] += ekf->x[5] * dt + aU * dt2;
	ekf->x[3] += aE * dt;
	ekf->x[4] += aN * dt;
	ekf->x[5] += aU * dt;

	/* Propagate P = F P F^T + Q where F = [I3, dt*I3; 0, I3] */
	double P_old[6][6];
	memcpy(P_old, ekf->P, sizeof(P_old));
	for (int i = 0; i < 3; i++) {
		for (int j = 0; j < 3; j++) {
			ekf->P[i][j] = P_old[i][j] + dt * (P_old[i + 3][j] + P_old[i][j + 3]) +
			    dt * dt * P_old[i + 3][j + 3];
			ekf->P[i][j + 3] = P_old[i][j + 3] + dt * P_old[i + 3][j + 3];
			ekf->P[i + 3][j] = P_old[i + 3][j] + dt * P_old[i + 3][j + 3];
			ekf->P[i + 3][j + 3] = P_old[i + 3][j + 3];
		}
	}

	double qa_h = ekf->zupt_active ? 0.05 : 1.2; /* m/s^2 process noise */
	double qa_v = ekf->zupt_active ? 0.04 : 0.8;
	double q_pos_h = (qa_h * qa_h) * (0.25 * dt * dt * dt * dt);
	double q_vel_h = (qa_h * qa_h) * (dt * dt);
	double q_pos_v = (qa_v * qa_v) * (0.25 * dt * dt * dt * dt);
	double q_vel_v = (qa_v * qa_v) * (dt * dt);

	ekf->P[0][0] += q_pos_h;
	ekf->P[1][1] += q_pos_h;
	ekf->P[2][2] += q_pos_v;
	ekf->P[3][3] += q_vel_h;
	ekf->P[4][4] += q_vel_h;
	ekf->P[5][5] += q_vel_v;
	rw_gnss_ekf_clamp_cov(ekf);

	/* Apply ZUPT soft velocity clamp when stationary to prevent DR runaway */
	if (ekf->zupt_active) {
		rw_gnss_ekf_scalar_update(ekf, 3, 0.0, 0.0064); /* sigma = 0.08 m/s */
		rw_gnss_ekf_scalar_update(ekf, 4, 0.0, 0.0064);
		rw_gnss_ekf_scalar_update(ekf, 5, 0.0, 0.0064);
	}

	ekf->last_ax_mps2 = ax_mps2;
	ekf->last_ay_mps2 = ay_mps2;
	ekf->last_az_mps2 = az_mps2;
	ekf->imu_predictions++;
	return true;
}

/* Constant-velocity prediction when no IMU samples arrived since last epoch */
static inline bool
rw_gnss_ekf_predict_cv(struct rw_gnss_ekf *ekf, uint64_t now_mono_ms)
{
	if (ekf == NULL || !ekf->initialized || now_mono_ms <= ekf->last_predict_ms) {
		return false;
	}
	double dt = (double)(now_mono_ms - ekf->last_predict_ms) * 1e-3;
	if (dt < 0.01) {
		return false;
	}
	if (dt > 5.0) {
		dt = 5.0;
	}
	ekf->last_predict_ms = now_mono_ms;

	/* Gentle velocity damping under unmeasured CV coasting */
	double damp = exp(-0.15 * dt);
	ekf->x[0] += ekf->x[3] * dt;
	ekf->x[1] += ekf->x[4] * dt;
	ekf->x[2] += ekf->x[5] * dt;
	ekf->x[3] *= damp;
	ekf->x[4] *= damp;
	ekf->x[5] *= damp;

	double P_old[6][6];
	memcpy(P_old, ekf->P, sizeof(P_old));
	for (int i = 0; i < 3; i++) {
		for (int j = 0; j < 3; j++) {
			ekf->P[i][j] = P_old[i][j] + dt * (P_old[i + 3][j] + P_old[i][j + 3]) +
			    dt * dt * P_old[i + 3][j + 3];
			ekf->P[i][j + 3] = P_old[i][j + 3] + dt * P_old[i + 3][j + 3];
			ekf->P[i + 3][j] = P_old[i + 3][j] + dt * P_old[i + 3][j + 3];
			ekf->P[i + 3][j + 3] = P_old[i + 3][j + 3];
		}
	}
	double qa = 2.5;
	ekf->P[0][0] += qa * qa * 0.25 * dt * dt * dt * dt;
	ekf->P[1][1] += qa * qa * 0.25 * dt * dt * dt * dt;
	ekf->P[2][2] += 1.0 * dt * dt;
	ekf->P[3][3] += qa * qa * dt * dt;
	ekf->P[4][4] += qa * qa * dt * dt;
	ekf->P[5][5] += 1.0 * dt * dt;
	rw_gnss_ekf_clamp_cov(ekf);
	return true;
}

/*
 * Barometer altitude fusion update (pressure in Pascals, e.g., 101325.0 Pa).
 * Uses slow GNSS-referenced QNH bias to suppress weather drift while giving sub-meter
 * relative vertical tracking through overpasses, canyons, and stairs.
 */
static inline bool
rw_gnss_ekf_update_baro(struct rw_gnss_ekf *ekf, double pressure_pa, uint64_t now_mono_ms)
{
	if (ekf == NULL || !isfinite(pressure_pa) ||
	    pressure_pa < RW_EKF_BARO_MIN_PA || pressure_pa > RW_EKF_BARO_MAX_PA) {
		return false;
	}
	ekf->last_pressure_pa = pressure_pa;
	ekf->has_baro = true;
	ekf->last_baro_ms = now_mono_ms;

	if (!ekf->initialized) {
		return true;
	}
	double h_isa = rw_gnss_isa_alt_from_pa(pressure_pa);
	if (!ekf->baro_bias_locked) {
		ekf->baro_offset_m = (ekf->ref_alt_m + ekf->x[2]) - h_isa;
		ekf->baro_bias_locked = true;
	}
	double z_u = (h_isa + ekf->baro_offset_m) - ekf->ref_alt_m;
	double r_baro = 2.25; /* sigma = 1.5 m */
	double innov = fabs(z_u - ekf->x[2]);
	double s_std = sqrt(ekf->P[2][2] + r_baro);
	/* 5-sigma spike gate against door-slam / cabin pressurization transients */
	if (innov > 5.0 * s_std && innov > 15.0) {
		return false;
	}
	rw_gnss_ekf_scalar_update(ekf, 2, z_u, r_baro);
	ekf->baro_updates++;
	return true;
}

/*
 * GNSS Measurement Update with L1+L5 dual-frequency noise scaling & Mahalanobis gating.
 * Returns true if fix was accepted into the filter, false if rejected as outlier/invalid.
 */
static inline bool
rw_gnss_ekf_update_gnss(struct rw_gnss_ekf *ekf, const struct rw_gnss_band_summary *band_opt,
    double lat_deg, double lon_deg, bool has_alt, double alt_m, double hacc_m,
    double vacc_m, double speed_m_s, double course_deg, uint64_t now_mono_ms)
{
	if (ekf == NULL || !isfinite(lat_deg) || !isfinite(lon_deg) || !isfinite(hacc_m)) {
		return false;
	}
	if (lat_deg < -90.0 || lat_deg > 90.0 || lon_deg < -180.0 || lon_deg > 180.0 ||
	    hacc_m <= 0.0 || hacc_m > 250.0) {
		return false;
	}

	double scale = (band_opt != NULL && isfinite(band_opt->eff_hacc_scale) &&
	    band_opt->eff_hacc_scale > 0.2) ? band_opt->eff_hacc_scale : 1.0;
	double eff_hacc = hacc_m * scale;
	if (eff_hacc < 0.8) eff_hacc = 0.8;
	double eff_vacc = (has_alt && isfinite(vacc_m) && vacc_m > 0.0) ? (vacc_m * scale) : 18.0;
	if (eff_vacc < 1.2) eff_vacc = 1.2;

	if (!ekf->initialized) {
		rw_gnss_ekf_set_anchor(ekf, lat_deg, lon_deg, has_alt ? alt_m : 0.0);
		memset(ekf->x, 0, sizeof(ekf->x));
		memset(ekf->P, 0, sizeof(ekf->P));
		if (speed_m_s >= 0.0 && course_deg >= 0.0 && course_deg <= 360.0) {
			double crad = course_deg * (M_PI / 180.0);
			ekf->x[3] = speed_m_s * sin(crad);
			ekf->x[4] = speed_m_s * cos(crad);
		}
		ekf->P[0][0] = eff_hacc * eff_hacc;
		ekf->P[1][1] = eff_hacc * eff_hacc;
		ekf->P[2][2] = eff_vacc * eff_vacc;
		ekf->P[3][3] = 4.0;
		ekf->P[4][4] = 4.0;
		ekf->P[5][5] = 2.25;
		ekf->initialized = true;
		ekf->last_gnss_ms = now_mono_ms;
		ekf->last_predict_ms = now_mono_ms;
		ekf->gnss_updates = 1u;
		if (ekf->has_baro && has_alt) {
			ekf->baro_offset_m = alt_m - rw_gnss_isa_alt_from_pa(ekf->last_pressure_pa);
			ekf->baro_bias_locked = true;
		}
		return true;
	}

	/* Bring filter up to current timestamp via CV if no recent IMU prediction ran */
	if (now_mono_ms > ekf->last_predict_ms + 150ULL) {
		(void)rw_gnss_ekf_predict_cv(ekf, now_mono_ms);
	}

	double zE = 0.0, zN = 0.0, zU = 0.0;
	rw_gnss_ekf_lla_to_enu(ekf, lat_deg, lon_deg, has_alt ? alt_m : (ekf->ref_alt_m + ekf->x[2]),
	    &zE, &zN, &zU);

	double yE = zE - ekf->x[0];
	double yN = zN - ekf->x[1];
	double dist_m = sqrt(yE * yE + yN * yN);
	double dt_gnss_s = (now_mono_ms > ekf->last_gnss_ms) ?
	    ((double)(now_mono_ms - ekf->last_gnss_ms) * 1e-3) : 1.0;
	if (dt_gnss_s < 0.25) dt_gnss_s = 0.25;

	/* Wave 10+27: Detect moving DR/tunnel exit (2.0..15.0 s GNSS gap, <= 80 m offset) for smooth convergence;
	 * never misclassify a stationary ZUPT device or an active outlier confirmation streak as tunnel exit. */
	if (dt_gnss_s >= 2.0 && dt_gnss_s <= 15.0 && dist_m <= 80.0 &&
	    ekf->tunnel_exit_epochs == 0u && ekf->outlier_streak == 0u && !ekf->zupt_active) {
		ekf->tunnel_exit_epochs = 4u;
		ekf->tunnel_exit_count++;
	}

	/* 2D Mahalanobis chi-square innovation test + 3-frame consistent relocation acceptance */
	double r_h = eff_hacc * eff_hacc;
	double s00 = ekf->P[0][0] + r_h;
	double s01 = ekf->P[0][1];
	double s11 = ekf->P[1][1] + r_h;
	double det = s00 * s11 - s01 * s01;
	double nis = (det > 1e-9) ? ((s11 * yE * yE - 2.0 * s01 * yE * yN + s00 * yN * yN) / det) : 0.0;
	double nis_gate = (ekf->tunnel_exit_epochs > 0u) ? (RW_EKF_NIS_GATE_2D * 2.0) : RW_EKF_NIS_GATE_2D;

	/*
	 * Wave 27: Stationary ZUPT urban-canyon reflection rejection + gross teleport guard.
	 * A stationary device (ZUPT active outside tunnel exit) cannot teleport >35 m in one epoch
	 * at >5 sigma NIS; route through the 3-frame confirmation gate so single-epoch building
	 * reflections drop cleanly while real 3-frame confirmed relocation still re-anchors.
	 */
	bool zupt_reflection = (ekf->zupt_active && ekf->tunnel_exit_epochs == 0u &&
	    nis > nis_gate && dist_m > 35.0);
	bool gross_jump = (dist_m / dt_gnss_s > 350.0 && dist_m > 500.0) ||
	    (nis > nis_gate && dist_m > 80.0) || zupt_reflection;
	if (gross_jump) {
		double pE = 0.0, pN = 0.0;
		bool close_to_pending = false;
		if (ekf->outlier_streak > 0u) {
			rw_gnss_ekf_lla_to_enu(ekf, ekf->pending_lat_deg, ekf->pending_lon_deg, 0.0,
			    &pE, &pN, NULL);
			double pd = sqrt((zE - pE) * (zE - pE) + (zN - pN) * (zN - pN));
			close_to_pending = (pd < 250.0);
		}
		ekf->outlier_streak = close_to_pending ? (ekf->outlier_streak + 1u) : 1u;
		ekf->pending_lat_deg = lat_deg;
		ekf->pending_lon_deg = lon_deg;
		if (ekf->outlier_streak < 3u) {
			ekf->nis_rejections++;
			return false;
		}
		/* 3 mutually consistent frames confirmed -> cleanly re-anchor filter */
		ekf->outlier_streak = 0u;
		ekf->tunnel_exit_epochs = 0u;
		rw_gnss_ekf_set_anchor(ekf, lat_deg, lon_deg, has_alt ? alt_m : ekf->ref_alt_m);
		memset(ekf->x, 0, sizeof(ekf->x));
		memset(ekf->P, 0, sizeof(ekf->P));
		ekf->P[0][0] = r_h;
		ekf->P[1][1] = r_h;
		ekf->P[2][2] = eff_vacc * eff_vacc;
		ekf->P[3][3] = 4.0;
		ekf->P[4][4] = 4.0;
		ekf->P[5][5] = 2.25;
		ekf->reanchor_count++;
		ekf->last_gnss_ms = now_mono_ms;
		ekf->last_predict_ms = now_mono_ms;
		ekf->gnss_updates++;
		return true;
	}

	ekf->outlier_streak = 0u;
	/*
	 * Stationary ZUPT multipath damping, Wave 10 tunnel-exit smooth convergence ramp, and
	 * Wave 27 Huber / IGG-III adaptive innovation variance inflation for urban-canyon multipath:
	 *   - Stationary ZUPT: inflate R by 4x to keep pin rock-steady under multipath scatter.
	 *   - Tunnel-exit DR->GNSS ramp (4 epochs): progressively tighten observation weight and
	 *     bound single-epoch position pull via exact variance inflation so Kalman covariance P
	 *     stays mathematically consistent while eliminating jarring 10-20 m re-lock snaps.
	 *   - Urban-canyon medium-scale multipath (e.g., 25..75 m building reflection, NIS > 4..9):
	 *     inflate R smoothly via Huber/IGG-III scaling (capped at 16x), preserving exact
	 *     Joseph-form SPD covariance while strongly suppressing cross-street jumps.
	 */
	double canyon_risk = (band_opt != NULL && isfinite(band_opt->canyon_multipath_risk) &&
	    band_opt->canyon_multipath_risk > 0.0) ? band_opt->canyon_multipath_risk : 0.0;
	double r_h_eff = r_h;
	double mp_inflate = 1.0;
	uint8_t tunnel_rem = 0u;
	if (ekf->zupt_active && dist_m < fmax(12.0, 2.5 * eff_hacc)) {
		r_h_eff = r_h * 4.0;
	} else if (ekf->tunnel_exit_epochs > 0u) {
		tunnel_rem = ekf->tunnel_exit_epochs;
		double ramp = 1.0 + 1.25 * (double)tunnel_rem;
		r_h_eff = r_h * ramp;
		if (dist_m > 3.5) {
			double max_step = fmax(3.5, 0.34 * dist_m);
			if (max_step > 4.8) {
				max_step = 4.8;
			}
			double p_max = fmax(ekf->P[0][0], ekf->P[1][1]);
			if (p_max > 0.0 && dist_m > max_step) {
				double r_bound = p_max * ((dist_m / max_step) - 1.0);
				if (r_bound > r_h_eff) {
					r_h_eff = r_bound;
				}
			}
		}
		ekf->tunnel_exit_epochs--;
	}
	if (tunnel_rem == 0u) {
		double mp_thresh = (canyon_risk >= 0.40) ? 4.0 : 9.0;
		if (nis > mp_thresh) {
			mp_inflate = (nis / mp_thresh) * (1.0 + 1.5 * canyon_risk);
			if (mp_inflate < 1.0) {
				mp_inflate = 1.0;
			} else if (mp_inflate > 16.0) {
				mp_inflate = 16.0;
			}
			if (mp_inflate > 1.05) {
				r_h_eff *= mp_inflate;
				ekf->multipath_damped++;
			}
		}
	}
	rw_gnss_ekf_scalar_update(ekf, 0, zE, r_h_eff);
	rw_gnss_ekf_scalar_update(ekf, 1, zN, r_h_eff);

	if (has_alt && isfinite(alt_m)) {
		rw_gnss_ekf_scalar_update(ekf, 2, zU, eff_vacc * eff_vacc);
		/* Slowly calibrate barometer QNH offset using trusted 3D GNSS altitude */
		if (ekf->has_baro && eff_vacc <= 25.0) {
			double h_isa = rw_gnss_isa_alt_from_pa(ekf->last_pressure_pa);
			double target_off = alt_m - h_isa;
			if (!ekf->baro_bias_locked) {
				ekf->baro_offset_m = target_off;
				ekf->baro_bias_locked = true;
			} else {
				double alpha = dt_gnss_s / (30.0 + dt_gnss_s);
				ekf->baro_offset_m += alpha * (target_off - ekf->baro_offset_m);
			}
		}
	}

	/*
	 * Low-speed Doppler course gate: below 0.75 m/s GNSS course is random noise.
	 * Never inject noisy heading while stationary (ZUPT) or crawling; instead softly damp
	 * residual velocity below 0.35 m/s and fuse Doppler vector cleanly once moving >= 0.75 m/s.
	 * During tunnel-exit ramp, also bound velocity-to-position cross-covariance pull (P[0][3],
	 * P[1][4]) via exact R_v inflation so Doppler updates cannot snap position back in one frame.
	 */
	if (!ekf->zupt_active && isfinite(speed_m_s) && speed_m_s >= 0.0 && speed_m_s < 300.0) {
		if (speed_m_s >= 0.75 && isfinite(course_deg) && course_deg >= 0.0 && course_deg <= 360.0) {
			double crad = course_deg * (M_PI / 180.0);
			double zvE = speed_m_s * sin(crad);
			double zvN = speed_m_s * cos(crad);
			double rv_base = (band_opt != NULL && band_opt->dual_freq_lock) ? 0.25 : 0.64;
			double rvE = rv_base;
			double rvN = rv_base;
			if (tunnel_rem > 0u) {
				double v_ramp = 1.0 + 2.0 * (double)tunnel_rem;
				rvE = rv_base * v_ramp;
				rvN = rv_base * v_ramp;
				double max_cross_m = 1.5;
				double crossE = fabs(ekf->P[0][3] * (zvE - ekf->x[3]));
				if (crossE > max_cross_m * (ekf->P[3][3] + rvE)) {
					double req = (crossE / max_cross_m) - ekf->P[3][3];
					if (req > rvE) rvE = req;
				}
				double crossN = fabs(ekf->P[1][4] * (zvN - ekf->x[4]));
				if (crossN > max_cross_m * (ekf->P[4][4] + rvN)) {
					double req = (crossN / max_cross_m) - ekf->P[4][4];
					if (req > rvN) rvN = req;
				}
			} else if (mp_inflate > 1.05) {
				/* Wave 27: down-weight reflected multipath Doppler so vE/vN & yaw stay clean */
				rvE *= mp_inflate;
				rvN *= mp_inflate;
			}
			rw_gnss_ekf_scalar_update(ekf, 3, zvE, rvE);
			rw_gnss_ekf_scalar_update(ekf, 4, zvN, rvN);
			bool suppress_course = (tunnel_rem == 0u &&
			    (nis > 16.0 || (canyon_risk >= 0.65 && nis > 6.0)));
			if (speed_m_s >= 1.5 && !suppress_course) {
				rw_gnss_ekf_update_heading_deg(ekf, course_deg, 0.35);
			}
		} else if (speed_m_s < 0.35) {
			rw_gnss_ekf_scalar_update(ekf, 3, 0.0, 0.25);
			rw_gnss_ekf_scalar_update(ekf, 4, 0.0, 0.25);
		}
	}

	/*
	 * Correlated GNSS error floor (applied AFTER position + altitude + Doppler velocity updates):
	 * Real GNSS errors are temporally correlated (ionosphere / multipath). Applying the diagonal
	 * floor after Doppler fusion prevents P[0][3]/P[1][4] velocity cross-covariance updates from
	 * collapsing P[0][0]/P[1][1] below 0.64 m^2, while adding delta*e_i*e_i^T strictly preserves
	 * 6x6 symmetric positive definiteness.
	 */
	double min_corr_var = fmax(0.64, fmin(25.0, (0.35 * eff_hacc) * (0.35 * eff_hacc)));
	if (ekf->P[0][0] < min_corr_var) ekf->P[0][0] = min_corr_var;
	if (ekf->P[1][1] < min_corr_var) ekf->P[1][1] = min_corr_var;

	/* Re-anchor local ENU origin if moved > 50 km from reference */
	if (sqrt(ekf->x[0] * ekf->x[0] + ekf->x[1] * ekf->x[1]) > RW_EKF_REANCHOR_DIST_M) {
		double nl = 0.0, nlo = 0.0, na = 0.0;
		rw_gnss_ekf_enu_to_lla(ekf, ekf->x[0], ekf->x[1], ekf->x[2], &nl, &nlo, &na);
		rw_gnss_ekf_set_anchor(ekf, nl, nlo, na);
		ekf->x[0] = 0.0;
		ekf->x[1] = 0.0;
		ekf->x[2] = 0.0;
		ekf->reanchor_count++;
	}

	ekf->last_gnss_ms = now_mono_ms;
	ekf->gnss_updates++;
	return true;
}

static inline bool
rw_gnss_ekf_get_output(const struct rw_gnss_ekf *ekf, const struct rw_gnss_band_summary *band_opt,
    uint64_t now_mono_ms, struct rw_gnss_ekf_output *out)
{
	if (ekf == NULL || out == NULL || !ekf->initialized) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	rw_gnss_ekf_enu_to_lla(ekf, ekf->x[0], ekf->x[1], ekf->x[2],
	    &out->lat_deg, &out->lon_deg, &out->alt_m);
	out->hacc_m = sqrt(fmax(0.04, ekf->P[0][0] + ekf->P[1][1]));
	out->vacc_m = sqrt(fmax(0.04, ekf->P[2][2]));
	if (ekf->zupt_active) {
		out->speed_m_s = 0.0;
		out->course_deg = -1.0;
	} else {
		out->speed_m_s = sqrt(ekf->x[3] * ekf->x[3] + ekf->x[4] * ekf->x[4]);
		if (out->speed_m_s >= 0.35) {
			double c = atan2(ekf->x[3], ekf->x[4]) * (180.0 / M_PI);
			if (c < 0.0) c += 360.0;
			out->course_deg = c;
		} else {
			out->course_deg = -1.0;
		}
	}
	uint64_t age_ms = (now_mono_ms >= ekf->last_gnss_ms) ? (now_mono_ms - ekf->last_gnss_ms) : 0ULL;
	out->dead_reckoning = (age_ms > 1500ULL);
	out->baro_fused = (ekf->has_baro && ekf->baro_updates > 0u);
	out->zupt_active = ekf->zupt_active;
	if (band_opt != NULL) {
		out->dual_freq_lock = band_opt->dual_freq_lock;
		out->constellation_count = band_opt->constellation_count;
		out->l5_tracked = band_opt->l5_tracked;
	}
	return true;
}

#endif /* _USERLAND_REDWOOD_GNSS_EKF_H_ */
