// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * redwood_fp_f2.c -- NX789J (SM8750) Goodix GF95xx Phase F2 client scaffold & clean-room
 * QSEECom/SMCINVOKE TA wire-protocol adapter.
 *
 * Implements the exact command envelopes, SPI clock bracketing, sendCustomizedCommand (10/30)
 * gating, Keymaster64 HMAC provisioning seam, iOS storage path isolation, and BiometricKit
 * local-unlock adapter verified from stock NX789J fingerprint.gf95xx.default.so & libgf_hal.so.
 *
 * STRICT SECURITY GUARANTEES:
 *   - Disabled by default at boot (c->enabled == false).
 *   - Unconditionally rejects Apple Pay / SEP Keychain / App Store requests (SEP_REQUIRED).
 *   - Unconditionally rejects Android /data/vendor/goodix/ paths (isolated iOS storage only).
 *   - Never bypasses Keymaster/Gatekeeper hw_auth_token_t validation during enrollment.
 */
#include "redwood_fp_f2.h"

#include <stdio.h>
#include <string.h>

static inline void
fp_wr32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFu);
	p[1] = (uint8_t)((v >> 8) & 0xFFu);
	p[2] = (uint8_t)((v >> 16) & 0xFFu);
	p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void
fp_wr64(uint8_t *p, uint64_t v)
{
	fp_wr32(p, (uint32_t)(v & 0xFFFFFFFFULL));
	fp_wr32(p + 4u, (uint32_t)(v >> 32));
}

static inline uint32_t
fp_rd32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t
fp_rd64(const uint8_t *p)
{
	return (uint64_t)fp_rd32(p) | ((uint64_t)fp_rd32(p + 4u) << 32);
}

static inline bool
fp_is_sep_purpose(enum rw_bio_purpose purpose)
{
	return (purpose == RW_BIO_PURPOSE_APPLE_PAY ||
	        purpose == RW_BIO_PURPOSE_SEP_KEYCHAIN ||
	        purpose == RW_BIO_PURPOSE_APPSTORE_BUY);
}

static void
fp_emit_notify(struct rw_fp_f2_client *c, const struct rw_gf95_msg *msg)
{
	if (c != NULL && c->notify_cb != NULL && msg != NULL) {
		c->notify_cb(c->notify_ctx, msg);
	}
}

void
rw_fp_f2_wipe(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;

	if (p == NULL) {
		return;
	}
	while (len-- > 0u) {
		*p++ = 0u;
	}
}

bool
rw_fp_f2_validate_dma_phys(uint64_t phys_addr, uint32_t len)
{
	if (phys_addr == 0ULL || len == 0u) {
		return false;
	}
	if (phys_addr > RW_GF95_QTEE_DMA_MAX_PHYS) {
		return false;
	}
	if ((uint64_t)len > (RW_GF95_QTEE_DMA_MAX_PHYS - phys_addr + 1ULL)) {
		return false;
	}
	return true;
}

/* Matches libQSEEComAPI.so / Mink ObjectCounts_pack(nBI, nBO, nOI, nOO) */
uint32_t
rw_fp_f2_pack_smcinvoke_counts(uint8_t n_bi, uint8_t n_bo, uint8_t n_oi, uint8_t n_oo)
{
	return ((uint32_t)(n_bi & 0x0Fu)) |
	       ((uint32_t)(n_bo & 0x0Fu) << 4) |
	       ((uint32_t)(n_oi & 0x0Fu) << 8) |
	       ((uint32_t)(n_oo & 0x0Fu) << 12);
}

/*
 * Mirrors libgf_hal.so goodix::HalContext::invokeCommand(void *cmd, int len):
 *   1. Clears cmd[0] (reset_flag) and populates +0x04 target_id (1000/1001/1002) & +0x08 cmd_id.
 *   2. Brackets CaEntry::sendCommand with SPI clock enable(1) / disable(0).
 *   3. Reads TA gf_error at +0x0c and tracks TA-requested hardware reset_flag at +0x00.
 */
static int
fp_invoke_ta_target_cmd(struct rw_fp_f2_client *c, uint32_t target_id, uint32_t cmd_id,
    uint8_t *buf, uint32_t len)
{
	int rc;
	uint32_t gf_err;

	if (c == NULL || buf == NULL || len < RW_GF95_TA_HDR_SIZE) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return RW_FP_F2_ERR_DISABLED;
	}
	if (!c->ta_loaded || c->tee_ops == NULL || c->tee_ops->send_cmd == NULL) {
		return RW_FP_F2_ERR_TA_UNAVAILABLE;
	}

	buf[0] = 0u; /* reset_flag cleared before TX */
	fp_wr32(buf + 4u, target_id);
	fp_wr32(buf + 8u, cmd_id);
	fp_wr32(buf + 12u, 0u);

	if (c->tee_ops->control_spi_clock != NULL) {
		(void)c->tee_ops->control_spi_clock(c->tee_ctx, true);
		c->spi_clk_enable_count++;
	}
	rc = c->tee_ops->send_cmd(c->tee_ctx, buf, len);
	c->cmd_sent_count++;
	if (c->tee_ops->control_spi_clock != NULL) {
		(void)c->tee_ops->control_spi_clock(c->tee_ctx, false);
		c->spi_clk_disable_count++;
	}

	if (rc != 0) {
		return RW_FP_F2_ERR_TA_FAILED;
	}
	if (buf[0] != 0u) {
		c->ta_reset_flag_count++;
	}
	gf_err = fp_rd32(buf + 12u);
	if (gf_err != 0u) {
		return RW_FP_F2_ERR_TA_FAILED;
	}
	return RW_FP_F2_OK;
}

static int
fp_invoke_ta_cmd(struct rw_fp_f2_client *c, uint32_t cmd_id, uint8_t *buf, uint32_t len)
{
	return fp_invoke_ta_target_cmd(c, RW_GF95_TA_TARGET_CORE, cmd_id, buf, len);
}

void
rw_fp_f2_init(struct rw_fp_f2_client *c, rw_fp_f2_notify_cb cb, void *cb_ctx)
{
	if (c == NULL) {
		return;
	}
	memset(c, 0, sizeof(*c));
	c->initialized = true;
	c->enabled = false;             /* BOOT-DEFAULT OFF */
	c->spi_tz_exclusive = true;     /* AC_TZ hardware invariant */
	c->notify_cb = cb;
	c->notify_ctx = cb_ctx;
	snprintf(c->store_path, sizeof(c->store_path), "%s", RW_GF95_IOS_STORE_ROOT);
}

void
rw_fp_f2_attach_tee(struct rw_fp_f2_client *c, const struct rw_fp_f2_tee_ops *ops, void *ctx)
{
	if (c == NULL || !c->initialized) {
		return;
	}
	if (c->ta_loaded && c->tee_ops != NULL && c->tee_ops->shutdown_ta != NULL) {
		(void)c->tee_ops->shutdown_ta(c->tee_ctx);
	}
	c->ta_loaded = false;
	c->keymaster_hmac_ready = false;
	c->delmar_initialized = false;
	c->auth_down = false;
	c->hbm_ui_ready = false;
	c->finger_down_sent = false;
	c->active_challenge = 0ULL;
	c->last_matched_fid = 0u;
	c->last_confidence = 0u;
	c->last_match_valid = false;
	c->tee_ops = ops;
	c->tee_ctx = ctx;
}

bool
rw_fp_f2_validate_store_path(const char *path)
{
	size_t prefix_len = strlen(RW_GF95_IOS_STORE_ROOT);

	if (path == NULL || path[0] == '\0') {
		return false;
	}
	if (strstr(path, "..") != NULL) {
		return false;
	}
	/* Strictly forbid Android /data/ partitions to protect Slot B user data */
	if (strncmp(path, "/data/", 6u) == 0) {
		return false;
	}
	if (strncmp(path, RW_GF95_IOS_STORE_ROOT, prefix_len) != 0) {
		return false;
	}
	return strlen(path) < 128u;
}

bool
rw_fp_f2_validate_hat(const rw_gf95_hat_t *hat, uint64_t expected_challenge)
{
	bool hmac_nonzero = false;

	if (hat == NULL || expected_challenge == 0ULL) {
		return false;
	}
	if (hat->version != 0u) {
		return false;
	}
	if (hat->challenge != expected_challenge) {
		return false;
	}
	if (hat->authenticator_type == 0u) {
		return false;
	}
	for (size_t i = 0u; i < sizeof(hat->hmac); i++) {
		if (hat->hmac[i] != 0u) {
			hmac_nonzero = true;
			break;
		}
	}
	return hmac_nonzero;
}

int
rw_fp_f2_set_enabled(struct rw_fp_f2_client *c, bool enable, const char *store_path_opt)
{
	const char *path;

	if (c == NULL || !c->initialized) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!enable) {
		if (c->auth_down) {
			(void)rw_fp_f2_cancel(c);
		}
		if (c->hbm_ui_ready) {
			(void)rw_fp_f2_send_customized_cmd(c, RW_GF95_CMD_SET_HBM_STATUS, 0);
		}
		if (c->ta_loaded && c->tee_ops != NULL && c->tee_ops->shutdown_ta != NULL) {
			(void)c->tee_ops->shutdown_ta(c->tee_ctx);
		}
		c->ta_loaded = false;
		c->keymaster_hmac_ready = false;
		c->delmar_initialized = false;
		c->enabled = false;
		c->active_challenge = 0ULL;
		c->authenticator_id = 0ULL;
		c->last_matched_fid = 0u;
		c->last_confidence = 0u;
		c->last_match_valid = false;
		return RW_FP_F2_OK;
	}

	path = (store_path_opt != NULL) ? store_path_opt : RW_GF95_IOS_STORE_ROOT;
	if (!rw_fp_f2_validate_store_path(path)) {
		return RW_FP_F2_ERR_PATH_FORBIDDEN;
	}
	if (c->tee_ops == NULL || c->tee_ops->start_ta == NULL || c->tee_ops->send_cmd == NULL) {
		return RW_FP_F2_ERR_TA_UNAVAILABLE;
	}

	snprintf(c->store_path, sizeof(c->store_path), "%s", path);
	if (c->tee_ops->start_ta(c->tee_ctx, RW_GF95_TA_FW_DIR, RW_GF95_TA_NAME,
	    RW_GF95_QSEECOM_SBUF_SIZE) != 0) {
		return RW_FP_F2_ERR_TA_UNAVAILABLE;
	}
	c->ta_loaded = true;

	if (c->tee_ops->provision_keymaster_hmac != NULL) {
		c->keymaster_hmac_ready =
		    (c->tee_ops->provision_keymaster_hmac(c->tee_ctx, RW_GF95_KEYMASTER_TA_NAME) == 0);
	} else {
		c->keymaster_hmac_ready = false;
	}
	c->enabled = true;
	return RW_FP_F2_OK;
}

/*
 * Verified libgf_hal.so FingerprintCore::setActiveGroup @ 0x3ce4c..0x3cf1c:
 *   TARGET_CORE(1000) / cmd=0x00, 292 B (0x124): +0x20 u32 gid, +0x24 char path[256].
 * Strictly enforces iOS isolated storage prefix (/private/var/hakios/goodix/).
 */
int
rw_fp_f2_set_active_group(struct rw_fp_f2_client *c, uint32_t gid, const char *store_path)
{
	uint8_t cmd[RW_GF95_TA_LEN_SET_ACTIVE_GROUP];
	const char *path;
	size_t plen;
	int rc;

	if (c == NULL || !c->initialized) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return RW_FP_F2_ERR_DISABLED;
	}
	path = (store_path != NULL) ? store_path : c->store_path;
	if (!rw_fp_f2_validate_store_path(path)) {
		return RW_FP_F2_ERR_PATH_FORBIDDEN;
	}

	memset(cmd, 0, sizeof(cmd));
	fp_wr32(cmd + 0x20u, gid);
	plen = strlen(path);
	if (plen > 255u) {
		plen = 255u;
	}
	memcpy(cmd + 0x24u, path, plen);
	rc = fp_invoke_ta_cmd(c, RW_GF95_TA_CMD_SET_ACTIVE_GROUP, cmd, sizeof(cmd));
	if (rc == RW_FP_F2_OK) {
		c->active_gid = gid;
		snprintf(c->store_path, sizeof(c->store_path), "%s", path);
	}
	rw_fp_f2_wipe(cmd, sizeof(cmd));
	return rc;
}

/*
 * Full Delmar sensor + algorithm + isolated active-group init verified from libgf_hal.so:
 *   1. TARGET_SENSOR(1002) / 0x02 SENSOR_INIT (32 B)
 *   2. TARGET_ALGO(1001)   / 0x00 ALGO_INIT (48 B)
 *   3. TARGET_CORE(1000)   / 0x00 SET_ACTIVE_GROUP (292 B, /private/var/hakios/goodix/ only)
 */
int
rw_fp_f2_delmar_init(struct rw_fp_f2_client *c, uint32_t gid)
{
	uint8_t scmd[RW_GF95_TA_LEN_SENSOR_INIT];
	uint8_t acmd[RW_GF95_TA_LEN_ALGO_INIT];
	int rc;

	if (c == NULL || !c->initialized) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return RW_FP_F2_ERR_DISABLED;
	}

	memset(scmd, 0, sizeof(scmd));
	rc = fp_invoke_ta_target_cmd(c, RW_GF95_TA_TARGET_SENSOR, RW_GF95_TA_CMD_SENSOR_INIT,
	    scmd, sizeof(scmd));
	if (rc != RW_FP_F2_OK) {
		return rc;
	}

	memset(acmd, 0, sizeof(acmd));
	fp_wr32(acmd + 0x28u, 0u); /* cali_state */
	acmd[0x2cu] = 0u;
	rc = fp_invoke_ta_target_cmd(c, RW_GF95_TA_TARGET_ALGO, RW_GF95_TA_CMD_ALGO_INIT,
	    acmd, sizeof(acmd));
	if (rc != RW_FP_F2_OK) {
		return rc;
	}

	rc = rw_fp_f2_set_active_group(c, gid, c->store_path);
	if (rc == RW_FP_F2_OK) {
		c->delmar_initialized = true;
	}
	return rc;
}

/*
 * Verified 3-step Delmar optical capture -> read -> auth sequence from libgf_hal.so:
 *   1. TARGET_SENSOR(1002) / 0x03 SENSOR_CAPTURE_IMAGE (96 B) @ 0x7d608
 *   2. TARGET_SENSOR(1002) / 0x65 SENSOR_READ_IMAGE    (88 B) @ 0x7d934
 *   3. TARGET_ALGO(1001)   / 0x02 ALGO_AUTH_IMAGE     (240 B) @ 0x786a4
 * Strictly gated on enabled && ta_loaded && auth_down && hbm_ui_ready.
 */
int
rw_fp_f2_capture_and_auth_delmar(struct rw_fp_f2_client *c, uint16_t x_px, uint16_t y_px,
    uint16_t major_px, uint32_t *out_matched_fid)
{
	uint8_t cap[RW_GF95_TA_LEN_SENSOR_CAPTURE];
	uint8_t rd[RW_GF95_TA_LEN_SENSOR_READ_IMG];
	uint8_t auth[RW_GF95_TA_LEN_ALGO_AUTH_IMG];
	int rc;

	if (out_matched_fid != NULL) {
		*out_matched_fid = 0u;
	}
	if (c == NULL || !c->initialized) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return RW_FP_F2_ERR_DISABLED;
	}
	if (!c->ta_loaded || !c->auth_down || !c->hbm_ui_ready) {
		return RW_FP_F2_ERR_TA_UNAVAILABLE;
	}

	memset(cap, 0, sizeof(cap));
	fp_wr32(cap + 0x20u, 0u);          /* sensor_id */
	fp_wr32(cap + 0x24u, 1u);          /* mode = auth */
	fp_wr64(cap + 0x30u, 1ULL);        /* sensor_ids bitmask */
	fp_wr32(cap + 0x3cu, 1u);          /* flag_hbm */
	cap[0x49u] = 1u;                   /* hbm_mode */
	rc = fp_invoke_ta_target_cmd(c, RW_GF95_TA_TARGET_SENSOR, RW_GF95_TA_CMD_SENSOR_CAPTURE,
	    cap, sizeof(cap));
	rw_fp_f2_wipe(cap, sizeof(cap));
	if (rc != RW_FP_F2_OK) {
		return rc;
	}
	c->delmar_capture_count++;

	memset(rd, 0, sizeof(rd));
	fp_wr64(rd + 0x20u, 1ULL);         /* sensor_ids */
	rd[0x28u] = 1u;                    /* flag */
	rd[0x29u] = 1u;                    /* ui_ready = 1 */
	fp_wr32(rd + 0x2cu, (uint32_t)x_px);
	fp_wr32(rd + 0x30u, (uint32_t)y_px);
	fp_wr32(rd + 0x34u, (uint32_t)major_px);
	rc = fp_invoke_ta_target_cmd(c, RW_GF95_TA_TARGET_SENSOR, RW_GF95_TA_CMD_SENSOR_READ_IMG,
	    rd, sizeof(rd));
	rw_fp_f2_wipe(rd, sizeof(rd));
	if (rc != RW_FP_F2_OK) {
		return rc;
	}

	memset(auth, 0, sizeof(auth));
	fp_wr64(auth + 0x90u, 1ULL);       /* auth_sensor_ids */
	auth[0x98u] = 1u;                  /* first_sensor */
	fp_wr32(auth + 0x9cu, 0u);         /* cali_state */
	auth[0xaau] = 0u;                  /* disable_study = 0 */
	rc = fp_invoke_ta_target_cmd(c, RW_GF95_TA_TARGET_ALGO, RW_GF95_TA_CMD_ALGO_AUTH_IMG,
	    auth, sizeof(auth));
	c->delmar_auth_count++;
	if (rc == RW_FP_F2_OK) {
		uint32_t fid = fp_rd32(auth + 0x20u);
		uint32_t conf = fp_rd32(auth + 0x24u);
		if (fid >= 1u && fid <= RW_GF95_MAX_TEMPLATES) {
			c->last_matched_fid = fid;
			c->last_confidence = (conf > 0u && conf <= 100u) ? conf : 95u;
			c->last_match_valid = true;
			c->auth_down = false;
			if (out_matched_fid != NULL) {
				*out_matched_fid = fid;
			}
		} else {
			c->last_matched_fid = 0u;
			c->last_confidence = 0u;
			c->last_match_valid = false;
			rc = RW_FP_F2_ERR_NO_MATCH;
		}
	}
	rw_fp_f2_wipe(auth, sizeof(auth));
	return rc;
}

/*
 * Verified 3-step Delmar optical enroll sequence from libgf_hal.so:
 *   SENSOR_CAPTURE_IMAGE(96 B) -> SENSOR_READ_IMAGE(88 B) -> ALGO_ENROLL_IMAGE(1001/0x01, 184 B).
 */
int
rw_fp_f2_capture_and_enroll_delmar(struct rw_fp_f2_client *c, uint16_t x_px, uint16_t y_px,
    uint16_t major_px, uint32_t enroll_step, uint32_t *out_samples_rem)
{
	uint8_t cap[RW_GF95_TA_LEN_SENSOR_CAPTURE];
	uint8_t rd[RW_GF95_TA_LEN_SENSOR_READ_IMG];
	uint8_t enr[RW_GF95_TA_LEN_ALGO_ENROLL_IMG];
	int rc;

	if (out_samples_rem != NULL) {
		*out_samples_rem = 0u;
	}
	if (c == NULL || !c->initialized) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return RW_FP_F2_ERR_DISABLED;
	}
	if (!c->keymaster_hmac_ready) {
		return RW_FP_F2_ERR_KEYMASTER_REQ;
	}
	if (!c->ta_loaded || !c->auth_down || !c->hbm_ui_ready) {
		return RW_FP_F2_ERR_TA_UNAVAILABLE;
	}

	memset(cap, 0, sizeof(cap));
	fp_wr32(cap + 0x20u, 0u);
	fp_wr32(cap + 0x24u, 2u);          /* mode = enroll */
	fp_wr64(cap + 0x30u, 1ULL);
	fp_wr32(cap + 0x3cu, 1u);          /* flag_hbm */
	cap[0x49u] = 1u;
	fp_wr32(cap + 0x4cu, enroll_step);
	rc = fp_invoke_ta_target_cmd(c, RW_GF95_TA_TARGET_SENSOR, RW_GF95_TA_CMD_SENSOR_CAPTURE,
	    cap, sizeof(cap));
	rw_fp_f2_wipe(cap, sizeof(cap));
	if (rc != RW_FP_F2_OK) {
		return rc;
	}
	c->delmar_capture_count++;

	memset(rd, 0, sizeof(rd));
	fp_wr64(rd + 0x20u, 1ULL);
	rd[0x28u] = 1u;
	rd[0x29u] = 1u;
	fp_wr32(rd + 0x2cu, (uint32_t)x_px);
	fp_wr32(rd + 0x30u, (uint32_t)y_px);
	fp_wr32(rd + 0x34u, (uint32_t)major_px);
	rc = fp_invoke_ta_target_cmd(c, RW_GF95_TA_TARGET_SENSOR, RW_GF95_TA_CMD_SENSOR_READ_IMG,
	    rd, sizeof(rd));
	rw_fp_f2_wipe(rd, sizeof(rd));
	if (rc != RW_FP_F2_OK) {
		return rc;
	}

	memset(enr, 0, sizeof(enr));
	fp_wr64(enr + 0x30u, 1ULL);        /* enroll_sensor_ids */
	enr[0x38u] = 1u;                   /* first_sensor */
	enr[0x48u] = 0u;                   /* disable_study */
	rc = fp_invoke_ta_target_cmd(c, RW_GF95_TA_TARGET_ALGO, RW_GF95_TA_CMD_ALGO_ENROLL_IMG,
	    enr, sizeof(enr));
	c->delmar_enroll_img_count++;
	if (rc == RW_FP_F2_OK) {
		uint32_t rem = fp_rd32(enr + 0x24u);
		if (out_samples_rem != NULL) {
			*out_samples_rem = rem;
		}
		if (rem == 0u) {
			c->auth_down = false;
		}
	}
	rw_fp_f2_wipe(enr, sizeof(enr));
	return rc;
}

int
rw_fp_f2_generate_challenge(struct rw_fp_f2_client *c, uint64_t *out_challenge)
{
	uint8_t cmd[RW_GF95_TA_LEN_CHALLENGE];
	struct rw_gf95_msg msg;
	int rc;

	if (c == NULL || out_challenge == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	memset(cmd, 0, sizeof(cmd));
	rc = fp_invoke_ta_cmd(c, RW_GF95_TA_CMD_GEN_CHALLENGE, cmd, sizeof(cmd));
	if (rc != RW_FP_F2_OK) {
		return rc;
	}
	c->active_challenge = fp_rd64(cmd + 0x20u);
	*out_challenge = c->active_challenge;

	memset(&msg, 0, sizeof(msg));
	msg.type = RW_GF95_MSG_CHALLENGE_GENERATED;
	msg.u.value_u64 = c->active_challenge;
	fp_emit_notify(c, &msg);
	return RW_FP_F2_OK;
}

int
rw_fp_f2_revoke_challenge(struct rw_fp_f2_client *c, uint64_t challenge)
{
	uint8_t cmd[RW_GF95_TA_LEN_CHALLENGE];
	struct rw_gf95_msg msg;
	int rc;

	if (c == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	memset(cmd, 0, sizeof(cmd));
	fp_wr64(cmd + 0x20u, challenge);
	rc = fp_invoke_ta_cmd(c, RW_GF95_TA_CMD_REVOKE_CHALLENGE, cmd, sizeof(cmd));
	if (rc != RW_FP_F2_OK) {
		return rc;
	}
	if (c->active_challenge == challenge) {
		c->active_challenge = 0ULL;
	}
	memset(&msg, 0, sizeof(msg));
	msg.type = RW_GF95_MSG_CHALLENGE_REVOKED;
	msg.u.value_u64 = challenge;
	fp_emit_notify(c, &msg);
	return RW_FP_F2_OK;
}

int
rw_fp_f2_get_authenticator_id(struct rw_fp_f2_client *c, uint64_t *out_auth_id)
{
	uint8_t cmd[RW_GF95_TA_LEN_AUTH_ID];
	struct rw_gf95_msg msg;
	int rc;

	if (c == NULL || out_auth_id == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	memset(cmd, 0, sizeof(cmd));
	rc = fp_invoke_ta_cmd(c, RW_GF95_TA_CMD_GET_AUTH_ID, cmd, sizeof(cmd));
	if (rc != RW_FP_F2_OK) {
		return rc;
	}
	c->authenticator_id = fp_rd64(cmd + 0x20u);
	*out_auth_id = c->authenticator_id;

	memset(&msg, 0, sizeof(msg));
	msg.type = RW_GF95_MSG_AUTH_ID_RETRIEVED;
	msg.u.value_u64 = c->authenticator_id;
	fp_emit_notify(c, &msg);
	return RW_FP_F2_OK;
}

int
rw_fp_f2_invalidate_authenticator_id(struct rw_fp_f2_client *c, uint64_t *out_new_id)
{
	uint8_t cmd[RW_GF95_TA_LEN_AUTH_ID];
	struct rw_gf95_msg msg;
	int rc;

	if (c == NULL || out_new_id == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	memset(cmd, 0, sizeof(cmd));
	rc = fp_invoke_ta_cmd(c, RW_GF95_TA_CMD_INVAL_AUTH_ID, cmd, sizeof(cmd));
	if (rc != RW_FP_F2_OK) {
		return rc;
	}
	c->authenticator_id = fp_rd64(cmd + 0x20u);
	*out_new_id = c->authenticator_id;

	memset(&msg, 0, sizeof(msg));
	msg.type = RW_GF95_MSG_AUTH_ID_INVALIDATED;
	msg.u.value_u64 = c->authenticator_id;
	fp_emit_notify(c, &msg);
	return RW_FP_F2_OK;
}

int
rw_fp_f2_enumerate(struct rw_fp_f2_client *c, uint32_t out_fids[RW_GF95_MAX_TEMPLATES],
    uint32_t *out_count)
{
	uint8_t cmd[RW_GF95_TA_LEN_ENUMERATE];
	struct rw_gf95_msg msg;
	uint32_t raw_cnt, keep = 0u;
	int rc;

	if (c == NULL || out_fids == NULL || out_count == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	memset(cmd, 0, sizeof(cmd));
	rc = fp_invoke_ta_cmd(c, RW_GF95_TA_CMD_ENUMERATE, cmd, sizeof(cmd));
	if (rc != RW_FP_F2_OK) {
		return rc;
	}

	/* Verified libgf_hal.so @ 0x40b84..0x40b9c: count @ +0x20, gids[10] @ +0x24, fids[10] @ +0x4c */
	raw_cnt = fp_rd32(cmd + 0x20u);
	if (raw_cnt > 10u) {
		raw_cnt = 10u;
	}
	memset(&msg, 0, sizeof(msg));
	msg.type = RW_GF95_MSG_ENUMERATED;
	for (uint32_t i = 0u; i < raw_cnt && keep < RW_GF95_MAX_TEMPLATES; i++) {
		uint32_t fid = fp_rd32(cmd + 0x4cu + i * 4u);
		if (fid != 0u) {
			out_fids[keep] = fid;
			msg.u.templates.fids[keep] = fid;
			keep++;
		}
	}
	*out_count = keep;
	fp_emit_notify(c, &msg);
	return RW_FP_F2_OK;
}

int
rw_fp_f2_remove(struct rw_fp_f2_client *c, uint32_t fid)
{
	uint8_t cmd[RW_GF95_TA_LEN_REMOVE];
	struct rw_gf95_msg msg;
	int rc;

	if (c == NULL || fid == 0u) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	memset(cmd, 0, sizeof(cmd));
	/* Verified libgf_hal.so @ 0x3de98: gid @ +0x20, fid @ +0x24 */
	fp_wr32(cmd + 0x20u, c->active_gid);
	fp_wr32(cmd + 0x24u, fid);
	rc = fp_invoke_ta_cmd(c, RW_GF95_TA_CMD_REMOVE, cmd, sizeof(cmd));
	if (rc != RW_FP_F2_OK) {
		return rc;
	}
	memset(&msg, 0, sizeof(msg));
	msg.type = RW_GF95_MSG_REMOVED;
	msg.u.templates.fids[0] = fid;
	fp_emit_notify(c, &msg);
	return RW_FP_F2_OK;
}

int
rw_fp_f2_start_enroll(struct rw_fp_f2_client *c, enum rw_bio_purpose purpose,
    const rw_gf95_hat_t *hat, uint32_t gid)
{
	uint8_t cmd[RW_GF95_TA_LEN_ENROLL];
	int rc;

	if (c == NULL || !c->initialized) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (fp_is_sep_purpose(purpose)) {
		c->sep_denied_count++;
		return RW_FP_F2_ERR_SEP_REQUIRED;
	}
	if (purpose != RW_BIO_PURPOSE_LOCAL_UNLOCK) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return RW_FP_F2_ERR_DISABLED;
	}
	if (!c->keymaster_hmac_ready) {
		return RW_FP_F2_ERR_KEYMASTER_REQ;
	}
	/* Strictly validate 69-byte hw_auth_token_t; NEVER bypass Gatekeeper/Keymaster checks */
	if (!rw_fp_f2_validate_hat(hat, c->active_challenge)) {
		c->enroll_hat_rejected_count++;
		return RW_FP_F2_ERR_HAT_INVALID;
	}

	memset(cmd, 0, sizeof(cmd));
	/* Verified libgf_hal.so @ 0x3d550..0x3d588: gid @ +0x20, 69 B HAT @ +0x25, len = 112 B */
	fp_wr32(cmd + 0x20u, gid);
	memcpy(cmd + RW_GF95_TA_ENROLL_HAT_OFFSET, hat, sizeof(*hat));
	c->auth_to_enroll = false;
	c->active_gid = gid;

	rc = fp_invoke_ta_cmd(c, RW_GF95_TA_CMD_ENROLL, cmd, sizeof(cmd));
	rw_fp_f2_wipe(cmd, sizeof(cmd));
	if (rc == RW_FP_F2_OK) {
		c->auth_down = true;
	}
	return rc;
}

int
rw_fp_f2_start_authenticate(struct rw_fp_f2_client *c, enum rw_bio_purpose purpose,
    uint64_t operation_id, uint32_t gid)
{
	uint8_t cmd[RW_GF95_TA_LEN_AUTHENTICATE];
	int rc;

	if (c == NULL || !c->initialized) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (fp_is_sep_purpose(purpose)) {
		c->sep_denied_count++;
		return RW_FP_F2_ERR_SEP_REQUIRED;
	}
	if (purpose != RW_BIO_PURPOSE_LOCAL_UNLOCK) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return RW_FP_F2_ERR_DISABLED;
	}

	memset(cmd, 0, sizeof(cmd));
	/* Verified libgf_hal.so @ 0x3e7d8..0x3e7f8: op_id @ +0x20, gid @ +0x28, len = 56 B */
	fp_wr64(cmd + 0x20u, operation_id);
	fp_wr32(cmd + 0x28u, gid);
	c->auth_to_enroll = true;
	c->active_gid = gid;
	c->last_match_valid = false;

	rc = fp_invoke_ta_cmd(c, RW_GF95_TA_CMD_AUTHENTICATE, cmd, sizeof(cmd));
	if (rc == RW_FP_F2_OK) {
		c->auth_down = true;
	}
	return rc;
}

int
rw_fp_f2_cancel(struct rw_fp_f2_client *c)
{
	if (c == NULL || !c->initialized) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (c->finger_down_sent) {
		(void)rw_fp_f2_send_customized_cmd(c, RW_GF95_CMD_FINGER_PRESS, 0);
	}
	/* Verified libgf_hal.so FingerprintCore::cancel @ 0x3e228: TARGET_CORE(1000) cmd=0x08 (32 B) */
	if (c->enabled && c->ta_loaded && c->auth_down &&
	    c->tee_ops != NULL && c->tee_ops->send_cmd != NULL) {
		uint8_t cmd[RW_GF95_TA_LEN_CANCEL];
		memset(cmd, 0, sizeof(cmd));
		if (fp_invoke_ta_cmd(c, RW_GF95_TA_CMD_CANCEL, cmd, sizeof(cmd)) == RW_FP_F2_OK) {
			c->ta_cancel_sent_count++;
		}
		rw_fp_f2_wipe(cmd, sizeof(cmd));
	}
	c->auth_down = false;
	c->last_matched_fid = 0u;
	c->last_confidence = 0u;
	c->last_match_valid = false;
	return RW_FP_F2_OK;
}

/*
 * Exact clean-room replica of fingerprint.gf95xx.default.so sendCustomizedCommand (0x41e8):
 *   - cmd == 30 (0x1e): updateUiReadyStatus((uint8_t)extras)
 *   - cmd == 10 (0x0a): extras == 1 && auth_down == 1 -> dealFingerPressDown()
 *                       extras == 0 -> dealFingerPressUp()
 *   - other cmd: safe no-op returning 0
 */
int
rw_fp_f2_send_customized_cmd(struct rw_fp_f2_client *c, uint32_t cmd, int32_t extras)
{
	if (c == NULL || !c->initialized) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return RW_FP_F2_ERR_DISABLED;
	}
	if (!c->ta_loaded || c->tee_ops == NULL) {
		return RW_FP_F2_ERR_TA_UNAVAILABLE;
	}

	if (cmd == RW_GF95_CMD_SET_HBM_STATUS) {
		uint8_t ready = (uint8_t)(extras & 0xFF);
		int rc = (c->tee_ops->set_ui_ready != NULL) ?
		    c->tee_ops->set_ui_ready(c->tee_ctx, ready) : 0;
		if (rc == 0) {
			c->hbm_ui_ready = (ready != 0u);
			if (ready != 0u) c->ui_ready_on_count++;
			else c->ui_ready_off_count++;
		}
		return (rc == 0) ? RW_FP_F2_OK : RW_FP_F2_ERR_TA_FAILED;
	}

	if (cmd == RW_GF95_CMD_FINGER_PRESS) {
		if (extras == 1 && c->auth_down) {
			int rc = (c->tee_ops->finger_press != NULL) ?
			    c->tee_ops->finger_press(c->tee_ctx, true) : 0;
			if (rc == 0) {
				c->finger_down_sent = true;
				c->finger_down_count++;
			}
			return (rc == 0) ? RW_FP_F2_OK : RW_FP_F2_ERR_TA_FAILED;
		}
		if (extras == 0) {
			int rc = (c->tee_ops->finger_press != NULL) ?
			    c->tee_ops->finger_press(c->tee_ctx, false) : 0;
			if (rc == 0) {
				c->finger_down_sent = false;
				c->finger_up_count++;
			}
			return (rc == 0) ? RW_FP_F2_OK : RW_FP_F2_ERR_TA_FAILED;
		}
		return RW_FP_F2_OK;
	}

	/* Unknown command IDs are ignored safely just like stock fingerprint.gf95xx.default.so */
	return RW_FP_F2_OK;
}

int
rw_fp_f2_on_fp_event(struct rw_fp_f2_client *c, const struct redwood_fp_event *ev)
{
	if (c == NULL || !c->initialized || ev == NULL ||
	    ev->magic != RW_FP_EVENT_MAGIC || ev->version != RW_FP_EVENT_VERSION) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return RW_FP_F2_ERR_DISABLED;
	}

	switch (ev->type) {
	case RW_FP_EVT_HBM_ON:
		return rw_fp_f2_send_customized_cmd(c, RW_GF95_CMD_SET_HBM_STATUS, 1);

	case RW_FP_EVT_FINGER_HOLD:
		/* Only trigger optical capture once HBM illumination is ready and session armed */
		if (c->auth_down && c->hbm_ui_ready && !c->finger_down_sent) {
			return rw_fp_f2_send_customized_cmd(c, RW_GF95_CMD_FINGER_PRESS, 1);
		}
		return RW_FP_F2_OK;

	case RW_FP_EVT_FINGER_UP:
		if (c->finger_down_sent) {
			return rw_fp_f2_send_customized_cmd(c, RW_GF95_CMD_FINGER_PRESS, 0);
		}
		return RW_FP_F2_OK;

	case RW_FP_EVT_HBM_OFF:
	case RW_FP_EVT_HBM_TIMEOUT:
		/* Anti-burn-in timeout or normal HBM shutoff -> halt exposure cleanly */
		if (c->finger_down_sent) {
			(void)rw_fp_f2_send_customized_cmd(c, RW_GF95_CMD_FINGER_PRESS, 0);
		}
		if (c->hbm_ui_ready) {
			return rw_fp_f2_send_customized_cmd(c, RW_GF95_CMD_SET_HBM_STATUS, 0);
		}
		return RW_FP_F2_OK;

	default:
		return RW_FP_F2_OK;
	}
}

int
rw_fp_f2_on_ta_notify(struct rw_fp_f2_client *c, const struct rw_gf95_msg *msg)
{
	if (c == NULL || !c->initialized || msg == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!c->enabled) {
		return RW_FP_F2_ERR_DISABLED;
	}
	if (msg->type == (uint32_t)RW_GF95_MSG_BIG_DATA) {
		/* Stock fingerprintNotify appends type=1013 telemetry after type=5; absorb cleanly */
		c->bigdata_ignored_count++;
		return RW_FP_F2_OK;
	}
	if (msg->type == (uint32_t)RW_GF95_MSG_AUTHENTICATED) {
		if (msg->u.authenticated.fid >= 1u &&
		    msg->u.authenticated.fid <= RW_GF95_MAX_TEMPLATES) {
			c->last_matched_fid = msg->u.authenticated.fid;
			c->last_confidence = 95u;
			c->last_match_valid = true;
			c->auth_down = false;
		} else {
			c->last_matched_fid = 0u;
			c->last_confidence = 0u;
			c->last_match_valid = false;
		}
	}
	fp_emit_notify(c, msg);
	return RW_FP_F2_OK;
}

/* ---- Adapter bridging Phase F2 client directly into Phase F1 redwood_bio_hal ---- */

static bool
f2_qsee_is_loaded(void *ctx)
{
	const struct rw_fp_f2_client *c = (const struct rw_fp_f2_client *)ctx;
	return (c != NULL && c->initialized && c->enabled && c->ta_loaded);
}

static int
f2_qsee_authenticate_local(void *ctx, uint32_t *out_identity_id, uint32_t *out_confidence)
{
	struct rw_fp_f2_client *c = (struct rw_fp_f2_client *)ctx;

	if (c == NULL || !c->initialized || !c->enabled || !c->ta_loaded) {
		return RW_FP_F2_ERR_TA_UNAVAILABLE;
	}
	if (out_identity_id != NULL) *out_identity_id = 0u;
	if (out_confidence != NULL) *out_confidence = 0u;

	if (!c->last_match_valid || c->last_matched_fid < 1u ||
	    c->last_matched_fid > RW_GF95_MAX_TEMPLATES) {
		return RW_FP_F2_ERR_NO_MATCH;
	}
	if (out_identity_id != NULL) *out_identity_id = c->last_matched_fid;
	if (out_confidence != NULL) *out_confidence = c->last_confidence;
	c->last_match_valid = false; /* consume single-use match result */
	return 0;
}

static void
f2_qsee_cancel(void *ctx)
{
	struct rw_fp_f2_client *c = (struct rw_fp_f2_client *)ctx;
	if (c != NULL) {
		(void)rw_fp_f2_cancel(c);
	}
}

struct rw_bio_qsee_ops
rw_fp_f2_make_qsee_ops(void)
{
	struct rw_bio_qsee_ops ops;
	ops.is_ta_loaded = f2_qsee_is_loaded;
	ops.authenticate_local = f2_qsee_authenticate_local;
	ops.cancel = f2_qsee_cancel;
	return ops;
}

size_t
rw_fp_f2_format_status(const struct rw_fp_f2_client *c, char *buf, size_t cap)
{
	int n;

	if (buf == NULL || cap == 0u) {
		return 0u;
	}
	if (c == NULL || !c->initialized) {
		buf[0] = '\0';
		return 0u;
	}
	n = snprintf(buf, cap,
	    "f2_mod=%s ta=%s km=%s en=%u loaded=%u km_hmac=%u tz_spi=%u "
	    "auth_down=%u hbm_ui=%u cmds=%u spi_clk=%u/%u ui=%u/%u press=%u/%u "
	    "delmar(init=%u,cap=%u,auth=%u,enr=%u,can=%u) "
	    "sep_denied=%u hat_rej=%u bigdata=%u store=%s",
	    RW_GF95_MODULE_ID, RW_GF95_TA_NAME, RW_GF95_KEYMASTER_TA_NAME,
	    c->enabled ? 1u : 0u, c->ta_loaded ? 1u : 0u,
	    c->keymaster_hmac_ready ? 1u : 0u, c->spi_tz_exclusive ? 1u : 0u,
	    c->auth_down ? 1u : 0u, c->hbm_ui_ready ? 1u : 0u,
	    c->cmd_sent_count, c->spi_clk_enable_count, c->spi_clk_disable_count,
	    c->ui_ready_on_count, c->ui_ready_off_count,
	    c->finger_down_count, c->finger_up_count,
	    c->delmar_initialized ? 1u : 0u, c->delmar_capture_count,
	    c->delmar_auth_count, c->delmar_enroll_img_count, c->ta_cancel_sent_count,
	    c->sep_denied_count, c->enroll_hat_rejected_count,
	    c->bigdata_ignored_count, c->store_path);
	if (n < 0) {
		buf[0] = '\0';
		return 0u;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

/* ========================================================================== *
 * Wave 7: Low-4GiB Contiguous DMA / SHM_BRIDGE & SMCINVOKE Builder           *
 * Strictly gated OFF at boot until live probe-qtee confirms QTEE support.    *
 * ========================================================================== */

static inline bool
fp_align8_u32(uint32_t v, uint32_t *out)
{
	if (out == NULL || v > (UINT32_MAX - (RW_GF95_SMCINVOKE_ARG_ALIGN - 1u))) {
		return false;
	}
	*out = (v + (RW_GF95_SMCINVOKE_ARG_ALIGN - 1u)) & ~(RW_GF95_SMCINVOKE_ARG_ALIGN - 1u);
	return true;
}

void
rw_fp_f2_qtee_gate_init(struct rw_fp_f2_qtee_gate *gate)
{
	if (gate == NULL) {
		return;
	}
	memset(gate, 0, sizeof(*gate));
	gate->initialized = true;
	gate->armed = false;                            /* STRICT BOOT-DEFAULT OFF */
	gate->dma_max_phys = RW_GF95_QTEE_DMA_MAX_PHYS;
}

void
rw_fp_f2_qtee_gate_disarm(struct rw_fp_f2_qtee_gate *gate)
{
	if (gate == NULL) {
		return;
	}
	gate->explicit_opt_in = false;
	gate->armed = false;
}

int
rw_fp_f2_qtee_gate_apply_caps(struct rw_fp_f2_qtee_gate *gate,
    const struct redwood_fp_qtee_caps *caps, bool explicit_opt_in)
{
	if (gate == NULL || !gate->initialized || caps == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	gate->armed = false;
	gate->explicit_opt_in = explicit_opt_in;

	/* Absolute security redline: SEP / Apple Pay MUST ALWAYS remain 0 */
	if (caps->sep_apple_pay_supported != 0u) {
		return RW_FP_F2_ERR_SEP_REQUIRED;
	}
	if (caps->smcinvoke_call_id != RW_FP_QCOM_SMC_SMCINVOKE ||
	    caps->shm_bridge_create_id != RW_FP_QCOM_SMC_SHM_CREATE ||
	    caps->qseecompat_apploader_uid != RW_FP_QTEE_APPLOADER_UID ||
	    caps->dma_max_phys_addr == 0ULL ||
	    caps->dma_max_phys_addr > RW_GF95_QTEE_DMA_MAX_PHYS) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}

	gate->probed = (caps->probed != 0u);
	gate->smcinvoke_avail = (caps->smcinvoke_avail != 0u);
	gate->shm_bridge_avail = (caps->shm_bridge_avail != 0u);
	gate->dma_max_phys = caps->dma_max_phys_addr;

	if (!explicit_opt_in) {
		return RW_FP_F2_ERR_DISABLED;
	}
	if (!gate->probed || !gate->smcinvoke_avail || !gate->shm_bridge_avail) {
		return RW_FP_F2_ERR_QTEE_NOT_READY;
	}

	gate->armed = true;
	return RW_FP_F2_OK;
}

bool
rw_fp_f2_validate_dma_region(uint64_t phys_addr, uint32_t size_bytes, uint64_t max_phys)
{
	if (phys_addr == 0ULL || size_bytes == 0u) {
		return false;
	}
	if ((phys_addr & (uint64_t)(RW_GF95_QCOM_PAGE_SIZE - 1u)) != 0ULL) {
		return false;
	}
	if ((size_bytes & (RW_GF95_QCOM_PAGE_SIZE - 1u)) != 0u) {
		return false;
	}
	if (size_bytes > RW_GF95_QCOM_SHM_MAX_BYTES) {
		return false;
	}
	if (max_phys == 0ULL || max_phys > RW_GF95_QTEE_DMA_MAX_PHYS) {
		return false;
	}
	if (phys_addr > max_phys) {
		return false;
	}
	if ((uint64_t)size_bytes > (max_phys - phys_addr + 1ULL)) {
		return false;
	}
	return true;
}

bool
rw_fp_f2_dma_regions_overlap(const struct rw_gf95_shm_bridge_desc *a,
    const struct rw_gf95_shm_bridge_desc *b)
{
	uint64_t a_end, b_end;

	if (a == NULL || b == NULL) {
		return true;
	}
	if (a->size_bytes == 0u || b->size_bytes == 0u) {
		return false;
	}
	if (a->phys_addr > (UINT64_MAX - (uint64_t)a->size_bytes) ||
	    b->phys_addr > (UINT64_MAX - (uint64_t)b->size_bytes)) {
		return true;
	}
	a_end = a->phys_addr + (uint64_t)a->size_bytes;
	b_end = b->phys_addr + (uint64_t)b->size_bytes;
	return !(a_end <= b->phys_addr || b_end <= a->phys_addr);
}

int
rw_fp_f2_build_shm_bridge_create(const struct rw_fp_f2_qtee_gate *gate,
    uint64_t phys_addr, uint32_t size_bytes, uint32_t ns_perm, uint32_t s_perm,
    const uint16_t *vmids_opt, uint32_t num_vms, struct rw_gf95_shm_bridge_desc *out_desc)
{
	uint16_t vms[RW_GF95_QCOM_SHM_MAX_VMS];
	uint32_t nvms;
	uint64_t packed_vms = 0ULL;

	if (gate == NULL || !gate->initialized || out_desc == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	memset(out_desc, 0, sizeof(*out_desc));

	if (!gate->armed) {
		return gate->explicit_opt_in ? RW_FP_F2_ERR_QTEE_NOT_READY : RW_FP_F2_ERR_DISABLED;
	}
	if (!rw_fp_f2_validate_dma_region(phys_addr, size_bytes, gate->dma_max_phys)) {
		return RW_FP_F2_ERR_DMA_UNSAFE;
	}

	/* W^X enforcement: shared TZ memory MUST NEVER grant EXEC permission */
	if (ns_perm == 0u || (ns_perm & ~RW_GF95_QCOM_SCM_PERM_RW) != 0u ||
	    s_perm == 0u || (s_perm & ~RW_GF95_QCOM_SCM_PERM_RW) != 0u) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}

	memset(vms, 0, sizeof(vms));
	if (vmids_opt == NULL && num_vms == 0u) {
		nvms = 1u;
		vms[0] = (uint16_t)RW_GF95_QCOM_SCM_VMID_HLOS;
	} else {
		if (vmids_opt == NULL || num_vms == 0u || num_vms > RW_GF95_QCOM_SHM_MAX_VMS) {
			return RW_FP_F2_ERR_INVALID_ARG;
		}
		nvms = num_vms;
		for (uint32_t i = 0u; i < nvms; i++) {
			if (vmids_opt[i] == 0u) {
				return RW_FP_F2_ERR_INVALID_ARG;
			}
			for (uint32_t j = 0u; j < i; j++) {
				if (vms[j] == vmids_opt[i]) {
					return RW_FP_F2_ERR_INVALID_ARG;
				}
			}
			vms[i] = vmids_opt[i];
		}
	}

	for (uint32_t i = 0u; i < nvms; i++) {
		packed_vms |= ((uint64_t)vms[i]) << (16u * i);
	}

	out_desc->phys_addr       = phys_addr;
	out_desc->size_bytes      = size_bytes;
	out_desc->ns_perm         = ns_perm;
	out_desc->s_perm          = s_perm;
	out_desc->num_ns_vms      = nvms;
	memcpy(out_desc->ns_vmids, vms, sizeof(vms));
	out_desc->create_smc_id   = RW_GF95_QCOM_SMC64_SHM_CREATE;
	out_desc->create_arginfo  = RW_GF95_QCOM_SCM_ARGS_SHM_NEW;
	out_desc->pfn_and_ns_perm = phys_addr | (uint64_t)ns_perm;
	out_desc->ipfn_and_s_perm = phys_addr | (uint64_t)s_perm;
	out_desc->size_and_flags  = (uint64_t)size_bytes |
	    ((uint64_t)nvms << RW_GF95_QCOM_SHM_NUM_VM_SHIFT);
	out_desc->ns_vmids_packed = packed_vms;
	out_desc->delete_smc_id   = RW_GF95_QCOM_SMC64_SHM_DELETE;
	out_desc->delete_arginfo  = RW_GF95_QCOM_SCM_ARGS_SHM_DEL;
	out_desc->bridge_handle   = 0ULL;
	out_desc->active          = false;
	return RW_FP_F2_OK;
}

int
rw_fp_f2_shm_bridge_activate(struct rw_gf95_shm_bridge_desc *desc, uint64_t bridge_handle)
{
	if (desc == NULL || bridge_handle == 0ULL ||
	    !rw_fp_f2_validate_dma_region(desc->phys_addr, desc->size_bytes, RW_GF95_QTEE_DMA_MAX_PHYS)) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	desc->bridge_handle = bridge_handle;
	desc->active = true;
	return RW_FP_F2_OK;
}

int
rw_fp_f2_build_shm_bridge_delete(const struct rw_gf95_shm_bridge_desc *desc,
    uint32_t *out_smc_id, uint32_t *out_arginfo, uint64_t *out_handle)
{
	if (desc == NULL || !desc->active || desc->bridge_handle == 0ULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (out_smc_id != NULL)  *out_smc_id  = desc->delete_smc_id;
	if (out_arginfo != NULL) *out_arginfo = desc->delete_arginfo;
	if (out_handle != NULL)  *out_handle  = desc->bridge_handle;
	return RW_FP_F2_OK;
}

void
rw_fp_f2_shm_bridge_teardown(struct rw_gf95_shm_bridge_desc *desc, void *mapped_va_opt)
{
	if (desc == NULL) {
		return;
	}
	if (mapped_va_opt != NULL && desc->size_bytes > 0u &&
	    desc->size_bytes <= RW_GF95_QCOM_SHM_MAX_BYTES) {
		rw_fp_f2_wipe(mapped_va_opt, desc->size_bytes);
	}
	rw_fp_f2_wipe(desc, sizeof(*desc));
}

int
rw_fp_f2_marshal_smcinvoke_req(const struct rw_fp_f2_qtee_gate *gate,
    uint32_t tzhandle, uint32_t op,
    const struct rw_gf95_smcinvoke_buf_slice *bi, uint8_t n_bi,
    const uint32_t *bo_caps, uint8_t n_bo,
    const uint32_t *oi_handles, uint8_t n_oi,
    uint8_t n_oo,
    const struct rw_gf95_shm_bridge_desc *in_shm, void *in_buf,
    const struct rw_gf95_shm_bridge_desc *out_shm, void *out_buf,
    struct rw_gf95_smcinvoke_invoke_desc *out_desc)
{
	uint32_t total_args, in_hdr_bytes, in_cursor, out_hdr_bytes, out_cursor;
	uint32_t counts;
	uint8_t *in_p;

	if (gate == NULL || !gate->initialized || out_desc == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	memset(out_desc, 0, sizeof(*out_desc));

	if (!gate->armed) {
		return gate->explicit_opt_in ? RW_FP_F2_ERR_QTEE_NOT_READY : RW_FP_F2_ERR_DISABLED;
	}
	if (in_shm == NULL || out_shm == NULL || in_buf == NULL || out_buf == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!in_shm->active || !out_shm->active ||
	    in_shm->bridge_handle == 0ULL || out_shm->bridge_handle == 0ULL) {
		return RW_FP_F2_ERR_QTEE_NOT_READY;
	}
	if (!rw_fp_f2_validate_dma_region(in_shm->phys_addr, in_shm->size_bytes, gate->dma_max_phys) ||
	    !rw_fp_f2_validate_dma_region(out_shm->phys_addr, out_shm->size_bytes, gate->dma_max_phys) ||
	    rw_fp_f2_dma_regions_overlap(in_shm, out_shm)) {
		return RW_FP_F2_ERR_DMA_UNSAFE;
	}

	if (n_bi > 15u || n_bo > 15u || n_oi > 15u || n_oo > 15u) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	total_args = (uint32_t)n_bi + (uint32_t)n_bo + (uint32_t)n_oi + (uint32_t)n_oo;
	if (total_args > RW_GF95_SMCINVOKE_MAX_ARGS) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if ((n_bi > 0u && bi == NULL) || (n_bo > 0u && bo_caps == NULL) ||
	    (n_oi > 0u && oi_handles == NULL)) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}

	if (!fp_align8_u32((uint32_t)sizeof(struct rw_gf95_smcinvoke_msg_hdr) +
	    total_args * (uint32_t)sizeof(union rw_gf95_smcinvoke_tz_arg), &in_hdr_bytes)) {
		return RW_FP_F2_ERR_BUFFER_TOO_SMALL;
	}
	in_cursor = in_hdr_bytes;
	for (uint8_t i = 0u; i < n_bi; i++) {
		uint32_t aligned_len = 0u;
		if (bi[i].len > 0u && bi[i].ptr == NULL) {
			return RW_FP_F2_ERR_INVALID_ARG;
		}
		if (!fp_align8_u32(bi[i].len, &aligned_len) ||
		    aligned_len > (UINT32_MAX - in_cursor)) {
			return RW_FP_F2_ERR_BUFFER_TOO_SMALL;
		}
		in_cursor += aligned_len;
	}
	if (in_cursor > in_shm->size_bytes) {
		return RW_FP_F2_ERR_BUFFER_TOO_SMALL;
	}

	if (!fp_align8_u32((uint32_t)sizeof(struct rw_gf95_smcinvoke_msg_hdr) +
	    ((uint32_t)n_bo + (uint32_t)n_oo) * (uint32_t)sizeof(union rw_gf95_smcinvoke_tz_arg),
	    &out_hdr_bytes)) {
		return RW_FP_F2_ERR_BUFFER_TOO_SMALL;
	}
	out_cursor = out_hdr_bytes;
	for (uint8_t i = 0u; i < n_bo; i++) {
		uint32_t aligned_cap = 0u;
		if (!fp_align8_u32(bo_caps[i], &aligned_cap) ||
		    aligned_cap > (UINT32_MAX - out_cursor)) {
			return RW_FP_F2_ERR_BUFFER_TOO_SMALL;
		}
		out_cursor += aligned_cap;
	}
	if (out_cursor > out_shm->size_bytes) {
		return RW_FP_F2_ERR_BUFFER_TOO_SMALL;
	}

	/* Zero active regions before marshaling to prevent leaking stale memory to TZ */
	memset(in_buf, 0, in_cursor);
	memset(out_buf, 0, out_cursor);

	counts = rw_fp_f2_pack_smcinvoke_counts(n_bi, n_bo, n_oi, n_oo);
	in_p = (uint8_t *)in_buf;
	fp_wr32(in_p + 0u, tzhandle);
	fp_wr32(in_p + 4u, op);
	fp_wr32(in_p + 8u, counts);

	uint32_t arg_off = (uint32_t)sizeof(struct rw_gf95_smcinvoke_msg_hdr);
	uint32_t data_off = in_hdr_bytes;

	for (uint8_t i = 0u; i < n_bi; i++) {
		uint32_t aligned_len = 0u;
		(void)fp_align8_u32(bi[i].len, &aligned_len);
		fp_wr32(in_p + arg_off, (bi[i].len > 0u) ? data_off : 0u);
		fp_wr32(in_p + arg_off + 4u, bi[i].len);
		if (bi[i].len > 0u) {
			memcpy(in_p + data_off, bi[i].ptr, bi[i].len);
		}
		arg_off += 8u;
		data_off += aligned_len;
	}
	for (uint8_t i = 0u; i < n_bo; i++) {
		fp_wr32(in_p + arg_off, 0u);
		fp_wr32(in_p + arg_off + 4u, bo_caps[i]);
		arg_off += 8u;
	}
	for (uint8_t i = 0u; i < n_oi; i++) {
		fp_wr32(in_p + arg_off, oi_handles[i]);
		fp_wr32(in_p + arg_off + 4u, 0u);
		arg_off += 8u;
	}
	for (uint8_t i = 0u; i < n_oo; i++) {
		fp_wr32(in_p + arg_off, 0u);
		fp_wr32(in_p + arg_off + 4u, 0u);
		arg_off += 8u;
	}

	out_desc->smc_id            = RW_FP_QCOM_SMC_SMCINVOKE;
	out_desc->arginfo           = RW_GF95_QCOM_SCM_ARGS_SMCINVOKE;
	out_desc->args[0]           = in_shm->phys_addr;
	out_desc->args[1]           = (uint64_t)in_cursor;
	out_desc->args[2]           = out_shm->phys_addr;
	out_desc->args[3]           = (uint64_t)out_cursor;
	out_desc->in_bridge_handle  = in_shm->bridge_handle;
	out_desc->out_bridge_handle = out_shm->bridge_handle;
	out_desc->tzhandle          = tzhandle;
	out_desc->op                = op;
	out_desc->counts            = counts;
	out_desc->in_msg_bytes      = in_cursor;
	out_desc->out_msg_bytes     = out_cursor;
	return RW_FP_F2_OK;
}

int
rw_fp_f2_unmarshal_smcinvoke_resp(const void *out_buf, uint32_t out_len,
    uint8_t n_bo, struct rw_gf95_smcinvoke_out_slice *bo_out,
    uint8_t n_oo, uint32_t *oo_handles_out,
    int32_t *out_tz_result)
{
	const uint8_t *p = (const uint8_t *)out_buf;
	uint32_t counts, arg_table_end, resp_bo, resp_oo;
	int32_t tz_res;

	if (out_tz_result != NULL) {
		*out_tz_result = -1;
	}
	if (p == NULL || out_len < (uint32_t)sizeof(struct rw_gf95_smcinvoke_msg_hdr)) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if ((n_bo > 0u && bo_out == NULL) || (n_oo > 0u && oo_handles_out == NULL)) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}

	tz_res = (int32_t)fp_rd32(p + 0u);
	counts = fp_rd32(p + 8u);
	if (out_tz_result != NULL) {
		*out_tz_result = tz_res;
	}
	if (tz_res != RW_GF95_SMCINVOKE_RESULT_OK) {
		return RW_FP_F2_ERR_TA_FAILED;
	}

	resp_bo = (counts >> 4) & 0x0Fu;
	resp_oo = (counts >> 12) & 0x0Fu;
	if (resp_bo != (uint32_t)n_bo || resp_oo != (uint32_t)n_oo) {
		return RW_FP_F2_ERR_TA_FAILED;
	}
	arg_table_end = (uint32_t)sizeof(struct rw_gf95_smcinvoke_msg_hdr) +
	    ((uint32_t)n_bo + (uint32_t)n_oo) * (uint32_t)sizeof(union rw_gf95_smcinvoke_tz_arg);
	if (arg_table_end > out_len) {
		return RW_FP_F2_ERR_BUFFER_TOO_SMALL;
	}

	uint32_t arg_off = (uint32_t)sizeof(struct rw_gf95_smcinvoke_msg_hdr);
	for (uint8_t i = 0u; i < n_bo; i++) {
		uint32_t off = fp_rd32(p + arg_off);
		uint32_t sz  = fp_rd32(p + arg_off + 4u);
		arg_off += 8u;
		bo_out[i].actual_len = 0u;
		if (sz > 0u) {
			if (bo_out[i].ptr == NULL || off < arg_table_end ||
			    off > out_len || sz > (out_len - off)) {
				return RW_FP_F2_ERR_BUFFER_TOO_SMALL;
			}
			if (sz > bo_out[i].cap) {
				return RW_FP_F2_ERR_BUFFER_TOO_SMALL;
			}
			memcpy(bo_out[i].ptr, p + off, sz);
			bo_out[i].actual_len = sz;
		}
	}
	for (uint8_t i = 0u; i < n_oo; i++) {
		oo_handles_out[i] = fp_rd32(p + arg_off);
		arg_off += 8u;
	}
	return RW_FP_F2_OK;
}

int
rw_fp_f2_build_qseecompat_open_loader(const struct rw_fp_f2_qtee_gate *gate,
    const struct rw_gf95_shm_bridge_desc *in_shm, void *in_buf,
    const struct rw_gf95_shm_bridge_desc *out_shm, void *out_buf,
    struct rw_gf95_smcinvoke_invoke_desc *out_desc)
{
	uint8_t uid_le[4];
	struct rw_gf95_smcinvoke_buf_slice bi[1];

	fp_wr32(uid_le, RW_GF95_QSEECOMPAT_LOADER_UID);
	bi[0].ptr = uid_le;
	bi[0].len = sizeof(uid_le);
	return rw_fp_f2_marshal_smcinvoke_req(gate,
	    RW_GF95_SMCINVOKE_ROOT_OBJ, 0u,
	    bi, 1u, NULL, 0u, NULL, 0u, 1u,
	    in_shm, in_buf, out_shm, out_buf, out_desc);
}

int
rw_fp_f2_build_qseecompat_mod_cmd(const struct rw_fp_f2_qtee_gate *gate,
    uint32_t ta_tzhandle, const void *cmd_buf, uint32_t cmd_len, uint32_t resp_cap,
    const uint32_t mem_obj_handles_opt[4],
    const struct rw_gf95_shm_bridge_desc *in_shm, void *in_buf,
    const struct rw_gf95_shm_bridge_desc *out_shm, void *out_buf,
    struct rw_gf95_smcinvoke_invoke_desc *out_desc)
{
	uint8_t mod_wrap[RW_GF95_QSEECOM_MOD_CMD_LEN];
	uint8_t cmd_len_le[4];
	uint8_t resp_cap_le[4];
	uint32_t oi[4];
	uint32_t bo_caps[2];
	struct rw_gf95_smcinvoke_buf_slice bi[4];

	if (ta_tzhandle == 0u || cmd_buf == NULL ||
	    cmd_len < RW_GF95_TA_HDR_SIZE || cmd_len > RW_GF95_QSEECOM_SBUF_SIZE ||
	    resp_cap < RW_GF95_TA_HDR_SIZE || resp_cap > RW_GF95_QSEECOM_SBUF_SIZE) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}

	memset(mod_wrap, 0, sizeof(mod_wrap));
	fp_wr32(cmd_len_le, cmd_len);
	fp_wr32(resp_cap_le, resp_cap);
	for (int i = 0; i < 4; i++) {
		oi[i] = (mem_obj_handles_opt != NULL) ? mem_obj_handles_opt[i] : 0u;
	}

	bi[0].ptr = cmd_buf;     bi[0].len = cmd_len;
	bi[1].ptr = mod_wrap;    bi[1].len = sizeof(mod_wrap);
	bi[2].ptr = cmd_len_le;  bi[2].len = sizeof(cmd_len_le);
	bi[3].ptr = resp_cap_le; bi[3].len = sizeof(resp_cap_le);
	bo_caps[0] = resp_cap;
	bo_caps[1] = RW_GF95_QSEECOM_MOD_CMD_LEN;

	return rw_fp_f2_marshal_smcinvoke_req(gate,
	    ta_tzhandle, RW_GF95_QSEECOMPAT_OP_MOD_CMD,
	    bi, 4u, bo_caps, 2u, oi, 4u, 0u,
	    in_shm, in_buf, out_shm, out_buf, out_desc);
}

/* ========================================================================== *
 * Wave 10: Low-4GiB DMA Page Pool & QTEE SHM_BRIDGE/SMCINVOKE Session FSM    *
 * Strictly boot-default OFF; fail-closed full secret wipe on error/exit.     *
 * ========================================================================== */

int
rw_fp_f2_dma_pool_init(struct rw_fp_f2_dma_pool *pool, const struct rw_fp_f2_qtee_gate *gate,
    uint64_t base_phys, void *base_va, uint32_t total_bytes, uint32_t slot_bytes)
{
	uint32_t nslots;

	if (pool == NULL || gate == NULL || !gate->initialized) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	memset(pool, 0, sizeof(*pool));

	if (!gate->armed) {
		return gate->explicit_opt_in ? RW_FP_F2_ERR_QTEE_NOT_READY : RW_FP_F2_ERR_DISABLED;
	}
	if (base_va == NULL || slot_bytes < RW_GF95_QCOM_PAGE_SIZE ||
	    (slot_bytes & (RW_GF95_QCOM_PAGE_SIZE - 1u)) != 0u ||
	    total_bytes < slot_bytes || (total_bytes % slot_bytes) != 0u) {
		return RW_FP_F2_ERR_DMA_UNSAFE;
	}
	if (!rw_fp_f2_validate_dma_region(base_phys, total_bytes, gate->dma_max_phys)) {
		return RW_FP_F2_ERR_DMA_UNSAFE;
	}
	nslots = total_bytes / slot_bytes;
	if (nslots == 0u || nslots > RW_GF95_DMA_POOL_MAX_SLOTS) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}

	rw_fp_f2_wipe(base_va, total_bytes);
	pool->initialized = true;
	pool->base_phys = base_phys;
	pool->base_va = base_va;
	pool->total_bytes = total_bytes;
	pool->slot_bytes = slot_bytes;
	pool->num_slots = nslots;
	return RW_FP_F2_OK;
}

int
rw_fp_f2_dma_pool_alloc(struct rw_fp_f2_dma_pool *pool, uint32_t *out_slot_idx,
    uint64_t *out_phys, void **out_va, uint32_t *out_bytes)
{
	if (pool == NULL || !pool->initialized || out_slot_idx == NULL ||
	    out_phys == NULL || out_va == NULL || out_bytes == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	for (uint32_t i = 0u; i < pool->num_slots; i++) {
		if (!pool->slot_in_use[i]) {
			uint64_t pa = pool->base_phys + (uint64_t)i * (uint64_t)pool->slot_bytes;
			uint8_t *va = (uint8_t *)pool->base_va + (size_t)i * (size_t)pool->slot_bytes;
			rw_fp_f2_wipe(va, pool->slot_bytes);
			pool->slot_in_use[i] = true;
			pool->in_use_count++;
			if (pool->in_use_count > pool->high_watermark) {
				pool->high_watermark = pool->in_use_count;
			}
			*out_slot_idx = i;
			*out_phys = pa;
			*out_va = va;
			*out_bytes = pool->slot_bytes;
			return RW_FP_F2_OK;
		}
	}
	return RW_FP_F2_ERR_POOL_EXHAUSTED;
}

int
rw_fp_f2_dma_pool_free(struct rw_fp_f2_dma_pool *pool, uint32_t slot_idx)
{
	if (pool == NULL || !pool->initialized || slot_idx >= pool->num_slots ||
	    !pool->slot_in_use[slot_idx]) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	uint8_t *va = (uint8_t *)pool->base_va + (size_t)slot_idx * (size_t)pool->slot_bytes;
	rw_fp_f2_wipe(va, pool->slot_bytes);
	pool->slot_in_use[slot_idx] = false;
	if (pool->in_use_count > 0u) {
		pool->in_use_count--;
	}
	return RW_FP_F2_OK;
}

void
rw_fp_f2_dma_pool_teardown(struct rw_fp_f2_dma_pool *pool)
{
	if (pool == NULL) {
		return;
	}
	if (pool->initialized && pool->base_va != NULL &&
	    pool->total_bytes > 0u && pool->total_bytes <= RW_GF95_QCOM_SHM_MAX_BYTES) {
		rw_fp_f2_wipe(pool->base_va, pool->total_bytes);
	}
	rw_fp_f2_wipe(pool, sizeof(*pool));
}

static void
qtee_sess_release_resources(struct rw_fp_f2_qtee_session *s, enum rw_fp_f2_qtee_sess_state next_state)
{
	uint32_t del_smc = 0u, del_arg = 0u;
	uint64_t del_h = 0ULL;

	if (s == NULL) {
		return;
	}
	if (s->out_shm.active && s->scm_ops != NULL && s->scm_ops->shm_bridge_delete != NULL &&
	    rw_fp_f2_build_shm_bridge_delete(&s->out_shm, &del_smc, &del_arg, &del_h) == RW_FP_F2_OK) {
		(void)s->scm_ops->shm_bridge_delete(s->scm_ctx, del_smc, del_arg, del_h);
		s->shm_deleted_count++;
	}
	rw_fp_f2_shm_bridge_teardown(&s->out_shm, s->out_va);

	if (s->in_shm.active && s->scm_ops != NULL && s->scm_ops->shm_bridge_delete != NULL &&
	    rw_fp_f2_build_shm_bridge_delete(&s->in_shm, &del_smc, &del_arg, &del_h) == RW_FP_F2_OK) {
		(void)s->scm_ops->shm_bridge_delete(s->scm_ctx, del_smc, del_arg, del_h);
		s->shm_deleted_count++;
	}
	rw_fp_f2_shm_bridge_teardown(&s->in_shm, s->in_va);

	if (s->has_out_slot && s->pool != NULL && s->pool->initialized) {
		(void)rw_fp_f2_dma_pool_free(s->pool, s->out_slot_idx);
	}
	if (s->has_in_slot && s->pool != NULL && s->pool->initialized) {
		(void)rw_fp_f2_dma_pool_free(s->pool, s->in_slot_idx);
	}
	s->has_in_slot = false;
	s->has_out_slot = false;
	s->in_slot_idx = 0u;
	s->out_slot_idx = 0u;
	s->in_va = NULL;
	s->out_va = NULL;
	s->loader_tzhandle = 0u;
	s->ta_tzhandle = 0u;
	s->state = next_state;
}

static int
qtee_sess_exec_with_cb_loop(struct rw_fp_f2_qtee_session *s,
    struct rw_gf95_smcinvoke_invoke_desc *inv)
{
	if (s == NULL || inv == NULL || s->scm_ops == NULL || s->scm_ops->smcinvoke_exec == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (s->gate == NULL || !s->gate->armed) {
		return RW_FP_F2_ERR_DISABLED;
	}

	for (uint32_t hop = 0u; hop <= RW_GF95_SMCINVOKE_MAX_CB_HOPS; hop++) {
		int32_t smc_rc = -1;
		int rc = s->scm_ops->smcinvoke_exec(s->scm_ctx, inv, s->in_va, s->out_va, &smc_rc);
		s->invoke_count++;
		if (rc != 0 || smc_rc != 0) {
			return RW_FP_F2_ERR_TA_FAILED;
		}
		if (inv->out_msg_bytes < (uint32_t)sizeof(struct rw_gf95_smcinvoke_msg_hdr)) {
			return RW_FP_F2_ERR_BUFFER_TOO_SMALL;
		}
		int32_t tz_res = (int32_t)fp_rd32((const uint8_t *)s->out_va);
		if (tz_res != RW_GF95_SMCINVOKE_RESULT_INB) {
			return RW_FP_F2_OK;
		}
		/* QTEE requested Normal-World callback (SMCINVOKE_RESULT_INBOUND_REQ_NEEDED = 3) */
		if (hop >= RW_GF95_SMCINVOKE_MAX_CB_HOPS) {
			s->cb_loop_aborts++;
			return RW_FP_F2_ERR_CB_LOOP_LIMIT;
		}
		if (s->scm_ops->handle_inbound_cb == NULL) {
			return RW_FP_F2_ERR_TA_FAILED;
		}
		uint32_t cb_resp_len = s->in_shm.size_bytes;
		rw_fp_f2_wipe(s->in_va, s->in_shm.size_bytes);
		rc = s->scm_ops->handle_inbound_cb(s->scm_ctx, s->out_va, inv->out_msg_bytes,
		    s->in_va, &cb_resp_len);
		if (rc != 0 || cb_resp_len == 0u || cb_resp_len > s->in_shm.size_bytes) {
			return RW_FP_F2_ERR_TA_FAILED;
		}
		s->cb_hops_total++;
		inv->in_msg_bytes = cb_resp_len;
		inv->args[1] = (uint64_t)cb_resp_len;
	}
	return RW_FP_F2_ERR_CB_LOOP_LIMIT;
}

void
rw_fp_f2_qtee_sess_init(struct rw_fp_f2_qtee_session *s, const struct rw_fp_f2_qtee_gate *gate,
    struct rw_fp_f2_dma_pool *pool, const struct rw_fp_f2_qtee_scm_ops *scm_ops, void *scm_ctx)
{
	if (s == NULL) {
		return;
	}
	memset(s, 0, sizeof(*s));
	s->initialized = true;
	s->state = RW_FP_F2_QSESS_CLOSED;               /* STRICT BOOT-DEFAULT OFF */
	s->gate = gate;
	s->pool = pool;
	s->scm_ops = scm_ops;
	s->scm_ctx = scm_ctx;
}

void
rw_fp_f2_qtee_sess_abort(struct rw_fp_f2_qtee_session *s)
{
	if (s == NULL || !s->initialized) {
		return;
	}
	s->abort_count++;
	qtee_sess_release_resources(s, RW_FP_F2_QSESS_FAULTED);
}

int
rw_fp_f2_qtee_sess_open(struct rw_fp_f2_qtee_session *s)
{
	uint64_t in_pa = 0ULL, out_pa = 0ULL, h_in = 0ULL, h_out = 0ULL;
	uint32_t in_sz = 0u, out_sz = 0u;
	struct rw_gf95_smcinvoke_invoke_desc inv;
	uint32_t loader_h = 0u;
	int32_t tz_res = -1;
	int rc;

	if (s == NULL || !s->initialized || s->gate == NULL || s->pool == NULL ||
	    s->scm_ops == NULL || s->scm_ops->shm_bridge_create == NULL ||
	    s->scm_ops->shm_bridge_delete == NULL || s->scm_ops->smcinvoke_exec == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!s->gate->armed) {
		return s->gate->explicit_opt_in ? RW_FP_F2_ERR_QTEE_NOT_READY : RW_FP_F2_ERR_DISABLED;
	}
	if (s->state != RW_FP_F2_QSESS_CLOSED && s->state != RW_FP_F2_QSESS_FAULTED) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (!s->pool->initialized) {
		return RW_FP_F2_ERR_QTEE_NOT_READY;
	}

	rc = rw_fp_f2_dma_pool_alloc(s->pool, &s->in_slot_idx, &in_pa, &s->in_va, &in_sz);
	if (rc != RW_FP_F2_OK) {
		return rc;
	}
	s->has_in_slot = true;

	rc = rw_fp_f2_dma_pool_alloc(s->pool, &s->out_slot_idx, &out_pa, &s->out_va, &out_sz);
	if (rc != RW_FP_F2_OK) {
		rw_fp_f2_qtee_sess_abort(s);
		return rc;
	}
	s->has_out_slot = true;

	rc = rw_fp_f2_build_shm_bridge_create(s->gate, in_pa, in_sz,
	    RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &s->in_shm);
	if (rc != RW_FP_F2_OK ||
	    s->scm_ops->shm_bridge_create(s->scm_ctx, &s->in_shm, &h_in) != 0 ||
	    rw_fp_f2_shm_bridge_activate(&s->in_shm, h_in) != RW_FP_F2_OK) {
		rw_fp_f2_qtee_sess_abort(s);
		return RW_FP_F2_ERR_TA_UNAVAILABLE;
	}
	s->shm_created_count++;

	rc = rw_fp_f2_build_shm_bridge_create(s->gate, out_pa, out_sz,
	    RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &s->out_shm);
	if (rc != RW_FP_F2_OK ||
	    s->scm_ops->shm_bridge_create(s->scm_ctx, &s->out_shm, &h_out) != 0 ||
	    rw_fp_f2_shm_bridge_activate(&s->out_shm, h_out) != RW_FP_F2_OK) {
		rw_fp_f2_qtee_sess_abort(s);
		return RW_FP_F2_ERR_TA_UNAVAILABLE;
	}
	s->shm_created_count++;
	s->state = RW_FP_F2_QSESS_SHM_READY;

	rc = rw_fp_f2_build_qseecompat_open_loader(s->gate,
	    &s->in_shm, s->in_va, &s->out_shm, s->out_va, &inv);
	if (rc != RW_FP_F2_OK) {
		rw_fp_f2_qtee_sess_abort(s);
		return rc;
	}
	rc = qtee_sess_exec_with_cb_loop(s, &inv);
	if (rc != RW_FP_F2_OK) {
		rw_fp_f2_qtee_sess_abort(s);
		return rc;
	}
	rc = rw_fp_f2_unmarshal_smcinvoke_resp(s->out_va, inv.out_msg_bytes,
	    0u, NULL, 1u, &loader_h, &tz_res);
	rw_fp_f2_wipe(s->in_va, s->in_shm.size_bytes);
	rw_fp_f2_wipe(s->out_va, s->out_shm.size_bytes);
	if (rc != RW_FP_F2_OK || tz_res != 0 || loader_h == 0u) {
		rw_fp_f2_qtee_sess_abort(s);
		return RW_FP_F2_ERR_TA_FAILED;
	}

	s->loader_tzhandle = loader_h;
	s->state = RW_FP_F2_QSESS_LOADER_OPEN;
	return RW_FP_F2_OK;
}

int
rw_fp_f2_qtee_sess_load_ta(struct rw_fp_f2_qtee_session *s, const char *ta_name,
    const char *ta_fw_dir, uint64_t ta_img_phys_opt, uint32_t ta_img_len, uint32_t mem_obj_handle_opt)
{
	uint8_t load_meta[128];
	struct rw_gf95_smcinvoke_buf_slice bi[1];
	uint32_t oi[1];
	struct rw_gf95_smcinvoke_invoke_desc inv;
	uint32_t ta_h = 0u;
	int32_t tz_res = -1;
	size_t nlen;
	int rc;

	if (s == NULL || !s->initialized || ta_name == NULL || ta_name[0] == '\0' ||
	    ta_fw_dir == NULL || ta_fw_dir[0] == '\0') {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (s->gate == NULL || !s->gate->armed) {
		return RW_FP_F2_ERR_DISABLED;
	}
	if (s->state != RW_FP_F2_QSESS_LOADER_OPEN || s->loader_tzhandle == 0u) {
		return RW_FP_F2_ERR_QTEE_NOT_READY;
	}
	/* Reject Android /data/ or path traversal in firmware path */
	if (strncmp(ta_fw_dir, "/data/", 6u) == 0 || strstr(ta_fw_dir, "..") != NULL) {
		return RW_FP_F2_ERR_PATH_FORBIDDEN;
	}
	if (ta_img_phys_opt != 0ULL &&
	    !rw_fp_f2_validate_dma_region(ta_img_phys_opt, ta_img_len, s->gate->dma_max_phys)) {
		return RW_FP_F2_ERR_DMA_UNSAFE;
	}

	memset(load_meta, 0, sizeof(load_meta));
	nlen = strlen(ta_name);
	if (nlen >= 64u) {
		nlen = 63u;
	}
	memcpy(load_meta, ta_name, nlen);
	fp_wr64(load_meta + 64u, ta_img_phys_opt);
	fp_wr32(load_meta + 72u, ta_img_len);
	fp_wr32(load_meta + 76u, RW_GF95_QSEECOM_SBUF_SIZE);

	bi[0].ptr = load_meta;
	bi[0].len = sizeof(load_meta);
	oi[0] = mem_obj_handle_opt;

	rc = rw_fp_f2_marshal_smcinvoke_req(s->gate,
	    s->loader_tzhandle, RW_GF95_QSEECOMPAT_OP_LOAD_APP,
	    bi, 1u, NULL, 0u, oi, 1u, 1u,
	    &s->in_shm, s->in_va, &s->out_shm, s->out_va, &inv);
	rw_fp_f2_wipe(load_meta, sizeof(load_meta));
	if (rc != RW_FP_F2_OK) {
		rw_fp_f2_qtee_sess_abort(s);
		return rc;
	}
	rc = qtee_sess_exec_with_cb_loop(s, &inv);
	if (rc != RW_FP_F2_OK) {
		rw_fp_f2_qtee_sess_abort(s);
		return rc;
	}
	rc = rw_fp_f2_unmarshal_smcinvoke_resp(s->out_va, inv.out_msg_bytes,
	    0u, NULL, 1u, &ta_h, &tz_res);
	rw_fp_f2_wipe(s->in_va, s->in_shm.size_bytes);
	rw_fp_f2_wipe(s->out_va, s->out_shm.size_bytes);
	if (rc != RW_FP_F2_OK || tz_res != 0 || ta_h == 0u) {
		rw_fp_f2_qtee_sess_abort(s);
		return RW_FP_F2_ERR_TA_FAILED;
	}

	s->ta_tzhandle = ta_h;
	s->state = RW_FP_F2_QSESS_TA_LOADED;
	return RW_FP_F2_OK;
}

int
rw_fp_f2_qtee_sess_send_ta_cmd(struct rw_fp_f2_qtee_session *s,
    const void *cmd_buf, uint32_t cmd_len, void *resp_buf, uint32_t resp_cap,
    uint32_t *out_resp_len)
{
	struct rw_gf95_smcinvoke_invoke_desc inv;
	uint8_t mod_status[RW_GF95_QSEECOM_MOD_CMD_LEN];
	struct rw_gf95_smcinvoke_out_slice bo[2];
	int32_t tz_res = -1;
	int rc;

	if (out_resp_len != NULL) {
		*out_resp_len = 0u;
	}
	if (s == NULL || !s->initialized || cmd_buf == NULL || resp_buf == NULL) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (s->gate == NULL || !s->gate->armed) {
		return RW_FP_F2_ERR_DISABLED;
	}
	if (s->state != RW_FP_F2_QSESS_TA_LOADED || s->ta_tzhandle == 0u) {
		return RW_FP_F2_ERR_QTEE_NOT_READY;
	}

	rc = rw_fp_f2_build_qseecompat_mod_cmd(s->gate, s->ta_tzhandle,
	    cmd_buf, cmd_len, resp_cap, NULL,
	    &s->in_shm, s->in_va, &s->out_shm, s->out_va, &inv);
	if (rc != RW_FP_F2_OK) {
		rw_fp_f2_wipe(s->in_va, s->in_shm.size_bytes);
		rw_fp_f2_wipe(s->out_va, s->out_shm.size_bytes);
		return rc;
	}

	rc = qtee_sess_exec_with_cb_loop(s, &inv);
	if (rc != RW_FP_F2_OK) {
		rw_fp_f2_qtee_sess_abort(s);
		return rc;
	}

	memset(mod_status, 0, sizeof(mod_status));
	bo[0].ptr = resp_buf;   bo[0].cap = resp_cap;           bo[0].actual_len = 0u;
	bo[1].ptr = mod_status; bo[1].cap = sizeof(mod_status); bo[1].actual_len = 0u;
	rc = rw_fp_f2_unmarshal_smcinvoke_resp(s->out_va, inv.out_msg_bytes,
	    2u, bo, 0u, NULL, &tz_res);
	rw_fp_f2_wipe(s->in_va, s->in_shm.size_bytes);
	rw_fp_f2_wipe(s->out_va, s->out_shm.size_bytes);
	rw_fp_f2_wipe(mod_status, sizeof(mod_status));
	if (rc != RW_FP_F2_OK || tz_res != 0) {
		return RW_FP_F2_ERR_TA_FAILED;
	}
	if (out_resp_len != NULL) {
		*out_resp_len = bo[0].actual_len;
	}
	return RW_FP_F2_OK;
}

int
rw_fp_f2_qtee_sess_close(struct rw_fp_f2_qtee_session *s)
{
	if (s == NULL || !s->initialized) {
		return RW_FP_F2_ERR_INVALID_ARG;
	}
	if (s->state == RW_FP_F2_QSESS_TA_LOADED && s->ta_tzhandle != 0u &&
	    s->gate != NULL && s->gate->armed && s->scm_ops != NULL &&
	    s->scm_ops->smcinvoke_exec != NULL) {
		struct rw_gf95_smcinvoke_invoke_desc inv;
		if (rw_fp_f2_marshal_smcinvoke_req(s->gate, s->ta_tzhandle,
		    RW_GF95_QSEECOMPAT_OP_SHUTDOWN,
		    NULL, 0u, NULL, 0u, NULL, 0u, 0u,
		    &s->in_shm, s->in_va, &s->out_shm, s->out_va, &inv) == RW_FP_F2_OK) {
			(void)qtee_sess_exec_with_cb_loop(s, &inv);
		}
	}
	qtee_sess_release_resources(s, RW_FP_F2_QSESS_CLOSED);
	return RW_FP_F2_OK;
}
