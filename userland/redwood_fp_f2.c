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

/*
 * Mirrors libgf_hal.so goodix::HalContext::invokeCommand(void *cmd, int len):
 *   1. Clears cmd[0] (reset_flag) and populates +0x04 target_id (1000) & +0x08 cmd_id.
 *   2. Brackets CaEntry::sendCommand with SPI clock enable(1) / disable(0).
 *   3. Reads TA gf_error at +0x0c and tracks TA-requested hardware reset_flag at +0x00.
 */
static int
fp_invoke_ta_cmd(struct rw_fp_f2_client *c, uint32_t cmd_id, uint8_t *buf, uint32_t len)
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
	fp_wr32(buf + 4u, RW_GF95_TA_TARGET_CORE);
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
	c->auth_down = false;
	c->hbm_ui_ready = false;
	c->finger_down_sent = false;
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
		c->enabled = false;
		c->active_challenge = 0ULL;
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
	c->auth_down = false;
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
	    "sep_denied=%u hat_rej=%u bigdata=%u store=%s",
	    RW_GF95_MODULE_ID, RW_GF95_TA_NAME, RW_GF95_KEYMASTER_TA_NAME,
	    c->enabled ? 1u : 0u, c->ta_loaded ? 1u : 0u,
	    c->keymaster_hmac_ready ? 1u : 0u, c->spi_tz_exclusive ? 1u : 0u,
	    c->auth_down ? 1u : 0u, c->hbm_ui_ready ? 1u : 0u,
	    c->cmd_sent_count, c->spi_clk_enable_count, c->spi_clk_disable_count,
	    c->ui_ready_on_count, c->ui_ready_off_count,
	    c->finger_down_count, c->finger_up_count,
	    c->sep_denied_count, c->enroll_hat_rejected_count,
	    c->bigdata_ignored_count, c->store_path);
	if (n < 0) {
		buf[0] = '\0';
		return 0u;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}
