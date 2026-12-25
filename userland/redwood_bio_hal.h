// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * redwood_bio_hal.h -- NX789J BiometricKit / BKDeviceTouchID compatible HAL (Phase F1 + F2 seam).
 *
 * Maps /dev/redwood-fp (Goodix optical under-display fingerprint Phase F1 driver) events onto
 * iOS BiometricKit-equivalent operations (BKFingerDetectOperation / BKMatchTouchIDOperation)
 * while strictly enforcing hardware & Apple SEP security boundaries:
 *
 *   - NEVER spoofs or bypasses Apple Pay, AppleKeyStore SEP keys, or App Store purchase auth.
 *     Any request with purpose APPLE_PAY / SEP_KEYCHAIN / APPSTORE_PURCHASE is unconditionally
 *     rejected with RW_BIO_ERR_SEP_REQUIRED even when a Phase F2 QSEE TA is attached.
 *   - Phase F1 (no QSEE TA attached):
 *       * BKFingerDetectOperation (finger down/hold/up + OLED HBM coordination): LIVE.
 *       * BKMatchTouchIDOperation (local unlock): honestly returns RW_BIO_ERR_TZ_TA_UNAVAILABLE
 *         and surfaces the exact QUP-3 AC_TZ / goodixfp.mdt hardware boundary.
 *   - Phase F2 seam (struct rw_bio_qsee_ops):
 *       * Clean adapter for future XNU QSEECom/SMCINVOKE client invoking signed goodixfp.mdt
 *         in TrustZone for real hardware matching, strictly scoped to local unlock with
 *         5-strike biometric lockout enforcement.
 */
#ifndef _USERLAND_REDWOOD_BIO_HAL_H_
#define _USERLAND_REDWOOD_BIO_HAL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../patches/xnu-12377/added/bsd/dev/redwood_fingerprint.h"

#define RW_BIO_MAX_IDENTITIES           5u
#define RW_BIO_MAX_FAILED_ATTEMPTS      5u

/* Caller authentication purpose (explicit security policy gate) */
enum rw_bio_purpose {
	RW_BIO_PURPOSE_NONE             = 0,
	RW_BIO_PURPOSE_FINGER_DETECT    = 1, /* BKFingerDetectOperation (Phase F1 live) */
	RW_BIO_PURPOSE_LOCAL_UNLOCK     = 2, /* Local device unlock only (requires Phase F2 QSEE TA) */
	RW_BIO_PURPOSE_APPLE_PAY        = 3, /* FORBIDDEN: requires hardware Apple SEP */
	RW_BIO_PURPOSE_SEP_KEYCHAIN     = 4, /* FORBIDDEN: requires hardware Apple SEP */
	RW_BIO_PURPOSE_APPSTORE_BUY     = 5, /* FORBIDDEN: requires hardware Apple SEP */
};

/* BiometricKit-aligned status codes delivered to delegates */
enum rw_bio_status {
	RW_BIO_OK                       = 0,
	RW_BIO_ERR_INVALID_ARG          = -1,
	RW_BIO_ERR_SEP_REQUIRED         = -2, /* Hard security boundary: Apple Pay / SEP denied */
	RW_BIO_ERR_TZ_TA_UNAVAILABLE    = -3, /* Phase F1: SPI is AC_TZ; goodixfp.mdt not bridged yet */
	RW_BIO_ERR_LOCKOUT              = -4, /* >= 5 consecutive failed matches -> require passcode */
	RW_BIO_ERR_NO_MATCH             = -5, /* QSEE TA reported non-matching fingerprint */
	RW_BIO_ERR_BUSY                 = -6,
	RW_BIO_ERR_CANCELED             = -7,
	RW_BIO_ERR_HW_OFF               = -8,
};

/* BiometricKit-style presence/status notifications */
enum rw_bio_bk_event {
	RW_BK_EVT_FINGER_ON             = 1, /* BKFingerDetectOperation: finger placed on UFP zone */
	RW_BK_EVT_FINGER_HOLD_READY     = 2, /* Finger held >= 80 ms over optical aperture */
	RW_BK_EVT_FINGER_OFF            = 3, /* Finger lifted from UFP zone */
	RW_BK_EVT_HBM_ON                = 4, /* OLED HBM 0x0FE0 illumination active */
	RW_BK_EVT_HBM_OFF               = 5, /* OLED illumination restored to user DBV */
	RW_BK_EVT_HBM_TIMEOUT           = 6, /* Anti-burn-in 1500 ms cutoff triggered */
	RW_BK_EVT_MATCH_SUCCESS         = 7, /* Phase F2 QSEE TA verified enrolled identity */
	RW_BK_EVT_MATCH_FAILED          = 8, /* Phase F2 QSEE TA rejected finger */
	RW_BK_EVT_LOCKOUT               = 9, /* Biometric lockout reached */
	RW_BK_EVT_TZ_BOUNDARY_LOCKED    = 10,/* Non-secure SPI boundary reminder */
};

struct rw_bio_match_result {
	bool     matched;
	uint32_t identity_uuid;                 /* local enrolled template ID (1..5), 0 if unmatched */
	uint32_t confidence;                    /* 0..100 reported by QSEE TA */
	int32_t  status;                        /* enum rw_bio_status */
};

/* Optional Phase F2 TrustZone QSEE TA adapter (NULL in Phase F1) */
struct rw_bio_qsee_ops {
	bool (*is_ta_loaded)(void *ctx);
	int  (*authenticate_local)(void *ctx, uint32_t *out_identity_id, uint32_t *out_confidence);
	void (*cancel)(void *ctx);
};

typedef void (*rw_bio_event_cb)(void *ctx, enum rw_bio_bk_event evt,
    const struct rw_bio_match_result *match_opt);

struct rw_bio_hal {
	bool                    initialized;
	struct redwood_fp_caps  caps;
	enum rw_bio_purpose     active_purpose;
	bool                    finger_present;
	bool                    finger_held;
	bool                    hbm_active;
	bool                    locked_out;
	uint32_t                failed_attempts;
	uint32_t                sep_denied_count;
	uint32_t                tz_unavail_count;
	uint32_t                detect_events;
	uint32_t                match_success_count;
	const struct rw_bio_qsee_ops *qsee_ops;
	void                   *qsee_ctx;
	rw_bio_event_cb         cb;
	void                   *cb_ctx;
};

/* ---- Public HAL API ---- */

void rw_bio_hal_init(struct rw_bio_hal *hal, const struct redwood_fp_caps *caps_opt,
    rw_bio_event_cb cb, void *cb_ctx);
void rw_bio_hal_attach_qsee(struct rw_bio_hal *hal, const struct rw_bio_qsee_ops *ops, void *ctx);

bool rw_bio_purpose_allowed(enum rw_bio_purpose purpose);
int  rw_bio_hal_start_operation(struct rw_bio_hal *hal, enum rw_bio_purpose purpose);
void rw_bio_hal_cancel(struct rw_bio_hal *hal);
void rw_bio_hal_clear_lockout_after_passcode(struct rw_bio_hal *hal);
int  rw_bio_hal_consume_fp_event(struct rw_bio_hal *hal, const struct redwood_fp_event *ev);
size_t rw_bio_hal_format_status(const struct rw_bio_hal *hal, char *buf, size_t cap);

#endif /* _USERLAND_REDWOOD_BIO_HAL_H_ */
