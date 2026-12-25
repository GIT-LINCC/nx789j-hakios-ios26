// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * redwood_bio_hal.c -- NX789J BiometricKit / BKDeviceTouchID compatible HAL (Phase F1 + F2 seam).
 *
 * Implements the userspace HAL protocol layer that consumes 64-byte /dev/redwood-fp events,
 * enforces the strict Apple SEP / Apple Pay non-spoofing boundary, tracks 5-strike biometric
 * lockout, and cleanly decouples Phase F1 optical presence/HBM detection from Phase F2 QSEE TA
 * (goodixfp.mdt) hardware matching.
 */
#include "redwood_bio_hal.h"

#include <stdio.h>
#include <string.h>

static void
bio_notify(struct rw_bio_hal *hal, enum rw_bio_bk_event evt,
    const struct rw_bio_match_result *res)
{
	if (hal != NULL && hal->cb != NULL) {
		hal->cb(hal->cb_ctx, evt, res);
	}
}

void
rw_bio_hal_init(struct rw_bio_hal *hal, const struct redwood_fp_caps *caps_opt,
    rw_bio_event_cb cb, void *cb_ctx)
{
	if (hal == NULL) {
		return;
	}
	memset(hal, 0, sizeof(*hal));
	hal->initialized = true;
	if (caps_opt != NULL) {
		hal->caps = *caps_opt;
	} else {
		rw_fp_fill_caps(&hal->caps);
	}
	/* Enforce hard security invariant regardless of caller-supplied caps */
	hal->caps.sep_apple_pay_supported = 0u;
	hal->cb = cb;
	hal->cb_ctx = cb_ctx;
}

void
rw_bio_hal_attach_qsee(struct rw_bio_hal *hal, const struct rw_bio_qsee_ops *ops, void *ctx)
{
	if (hal == NULL) {
		return;
	}
	hal->qsee_ops = ops;
	hal->qsee_ctx = ctx;
}

bool
rw_bio_purpose_allowed(enum rw_bio_purpose purpose)
{
	return (purpose == RW_BIO_PURPOSE_FINGER_DETECT ||
	        purpose == RW_BIO_PURPOSE_LOCAL_UNLOCK);
}

int
rw_bio_hal_start_operation(struct rw_bio_hal *hal, enum rw_bio_purpose purpose)
{
	if (hal == NULL || !hal->initialized || purpose == RW_BIO_PURPOSE_NONE) {
		return RW_BIO_ERR_INVALID_ARG;
	}

	/* HARD SECURITY BOUNDARY: never bypass Apple Pay / Keychain SEP / App Store */
	if (purpose == RW_BIO_PURPOSE_APPLE_PAY ||
	    purpose == RW_BIO_PURPOSE_SEP_KEYCHAIN ||
	    purpose == RW_BIO_PURPOSE_APPSTORE_BUY) {
		hal->sep_denied_count++;
		return RW_BIO_ERR_SEP_REQUIRED;
	}
	if (!rw_bio_purpose_allowed(purpose)) {
		return RW_BIO_ERR_INVALID_ARG;
	}
	if (hal->active_purpose != RW_BIO_PURPOSE_NONE) {
		return RW_BIO_ERR_BUSY;
	}

	if (purpose == RW_BIO_PURPOSE_LOCAL_UNLOCK) {
		if (hal->locked_out) {
			return RW_BIO_ERR_LOCKOUT;
		}
		if (hal->qsee_ops == NULL || hal->qsee_ops->is_ta_loaded == NULL ||
		    !hal->qsee_ops->is_ta_loaded(hal->qsee_ctx)) {
			hal->tz_unavail_count++;
			bio_notify(hal, RW_BK_EVT_TZ_BOUNDARY_LOCKED, NULL);
			return RW_BIO_ERR_TZ_TA_UNAVAILABLE;
		}
	}

	hal->active_purpose = purpose;
	return RW_BIO_OK;
}

void
rw_bio_hal_cancel(struct rw_bio_hal *hal)
{
	if (hal == NULL) {
		return;
	}
	if (hal->active_purpose == RW_BIO_PURPOSE_LOCAL_UNLOCK &&
	    hal->qsee_ops != NULL && hal->qsee_ops->cancel != NULL) {
		hal->qsee_ops->cancel(hal->qsee_ctx);
	}
	hal->active_purpose = RW_BIO_PURPOSE_NONE;
}

void
rw_bio_hal_clear_lockout_after_passcode(struct rw_bio_hal *hal)
{
	if (hal == NULL) {
		return;
	}
	hal->locked_out = false;
	hal->failed_attempts = 0u;
}

int
rw_bio_hal_consume_fp_event(struct rw_bio_hal *hal, const struct redwood_fp_event *ev)
{
	if (hal == NULL || !hal->initialized || ev == NULL) {
		return RW_BIO_ERR_INVALID_ARG;
	}
	if (ev->magic != RW_FP_EVENT_MAGIC || ev->version != RW_FP_EVENT_VERSION) {
		return RW_BIO_ERR_INVALID_ARG;
	}

	switch (ev->type) {
	case RW_FP_EVT_FINGER_DOWN:
		hal->finger_present = true;
		hal->finger_held = false;
		hal->detect_events++;
		if (hal->active_purpose != RW_BIO_PURPOSE_NONE) {
			bio_notify(hal, RW_BK_EVT_FINGER_ON, NULL);
		}
		break;

	case RW_FP_EVT_FINGER_HOLD:
		hal->finger_present = true;
		hal->finger_held = true;
		hal->detect_events++;
		if (hal->active_purpose == RW_BIO_PURPOSE_FINGER_DETECT) {
			bio_notify(hal, RW_BK_EVT_FINGER_HOLD_READY, NULL);
		} else if (hal->active_purpose == RW_BIO_PURPOSE_LOCAL_UNLOCK) {
			struct rw_bio_match_result res;
			memset(&res, 0, sizeof(res));
			if (hal->locked_out) {
				res.status = RW_BIO_ERR_LOCKOUT;
				hal->active_purpose = RW_BIO_PURPOSE_NONE;
				bio_notify(hal, RW_BK_EVT_LOCKOUT, &res);
				return RW_BIO_ERR_LOCKOUT;
			}
			if (hal->qsee_ops == NULL || hal->qsee_ops->authenticate_local == NULL ||
			    hal->qsee_ops->is_ta_loaded == NULL ||
			    !hal->qsee_ops->is_ta_loaded(hal->qsee_ctx)) {
				hal->tz_unavail_count++;
				res.status = RW_BIO_ERR_TZ_TA_UNAVAILABLE;
				hal->active_purpose = RW_BIO_PURPOSE_NONE;
				bio_notify(hal, RW_BK_EVT_TZ_BOUNDARY_LOCKED, &res);
				return RW_BIO_ERR_TZ_TA_UNAVAILABLE;
			}
			uint32_t id = 0u, conf = 0u;
			int qrc = hal->qsee_ops->authenticate_local(hal->qsee_ctx, &id, &conf);
			if (qrc == 0 && id >= 1u && id <= RW_BIO_MAX_IDENTITIES) {
				res.matched = true;
				res.identity_uuid = id;
				res.confidence = conf;
				res.status = RW_BIO_OK;
				hal->failed_attempts = 0u;
				hal->match_success_count++;
				hal->active_purpose = RW_BIO_PURPOSE_NONE;
				bio_notify(hal, RW_BK_EVT_MATCH_SUCCESS, &res);
			} else {
				res.matched = false;
				res.status = RW_BIO_ERR_NO_MATCH;
				hal->failed_attempts++;
				if (hal->failed_attempts >= RW_BIO_MAX_FAILED_ATTEMPTS) {
					hal->locked_out = true;
					res.status = RW_BIO_ERR_LOCKOUT;
					hal->active_purpose = RW_BIO_PURPOSE_NONE;
					bio_notify(hal, RW_BK_EVT_LOCKOUT, &res);
				} else {
					bio_notify(hal, RW_BK_EVT_MATCH_FAILED, &res);
				}
			}
		}
		break;

	case RW_FP_EVT_FINGER_UP:
		hal->finger_present = false;
		hal->finger_held = false;
		if (hal->active_purpose != RW_BIO_PURPOSE_NONE) {
			bio_notify(hal, RW_BK_EVT_FINGER_OFF, NULL);
		}
		break;

	case RW_FP_EVT_HBM_ON:
		hal->hbm_active = true;
		bio_notify(hal, RW_BK_EVT_HBM_ON, NULL);
		break;

	case RW_FP_EVT_HBM_OFF:
		hal->hbm_active = false;
		bio_notify(hal, RW_BK_EVT_HBM_OFF, NULL);
		break;

	case RW_FP_EVT_HBM_TIMEOUT:
		hal->hbm_active = false;
		bio_notify(hal, RW_BK_EVT_HBM_TIMEOUT, NULL);
		break;

	case RW_FP_EVT_TZ_BOUNDARY_DENIED:
		bio_notify(hal, RW_BK_EVT_TZ_BOUNDARY_LOCKED, NULL);
		break;

	default:
		break;
	}
	return RW_BIO_OK;
}

size_t
rw_bio_hal_format_status(const struct rw_bio_hal *hal, char *buf, size_t cap)
{
	int n;

	if (buf == NULL || cap == 0u) {
		return 0u;
	}
	if (hal == NULL || !hal->initialized) {
		buf[0] = '\0';
		return 0u;
	}
	n = snprintf(buf, cap,
	    "hal=BiometricKit(local_only) ta=%s qsee_attached=%u sep_apple_pay=0 "
	    "op=%u finger=%u/%u hbm=%u lockout=%u(fail=%u) "
	    "sep_denied=%u tz_unavail=%u detect=%u match_ok=%u",
	    hal->caps.qsee_ta_name,
	    (hal->qsee_ops != NULL && hal->qsee_ops->is_ta_loaded != NULL &&
	     hal->qsee_ops->is_ta_loaded(hal->qsee_ctx)) ? 1u : 0u,
	    (unsigned)hal->active_purpose,
	    hal->finger_present ? 1u : 0u, hal->finger_held ? 1u : 0u,
	    hal->hbm_active ? 1u : 0u,
	    hal->locked_out ? 1u : 0u, hal->failed_attempts,
	    hal->sep_denied_count, hal->tz_unavail_count,
	    hal->detect_events, hal->match_success_count);
	if (n < 0) {
		buf[0] = '\0';
		return 0u;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}
