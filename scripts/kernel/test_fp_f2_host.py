#!/usr/bin/env python3
"""
Host verification harness for P1 #2 Wave-2 (NX789J Goodix GF95xx optical fingerprint
Phase F2 client scaffold + deterministic Mock QSEECom/SMCINVOKE TA + Phase F1 & BiometricKit
end-to-end integration).

Gates:
  [1/5] Pure LF (CR=0) across all Phase F2 owned files.
  [2/5] Static security & hardware boundary invariants:
        - Boot-default OFF (c->enabled = false), AC_TZ SPI invariant (spi_tz_exclusive = true),
          ZERO non-secure TZ SPI MMIO (0x88c000), ZERO LUN 5 / modemst / Android /data/ writes,
          ZERO TouchID / Apple Pay / SEP bypass.
  [3/5] ASan + UBSan host C unit tests on production redwood_fingerprint.c + redwood_bio_hal.c +
        redwood_fp_f2.c with deterministic Mock goodixfp + keymaster64 TA:
        - Verified ABI static assertions (69 B HAT, 32 B TA cmd header, 528 B msg, 64 B fp_event)
        - Boot-default disabled guard (all APIs return RW_FP_F2_ERR_DISABLED until opt-in)
        - Storage isolation guard (/data/vendor/goodix/ & traversal rejected; /private/var/hakios/goodix/ allowed)
        - Verified TA command wire format (target=1000, cmd_id=0x01/0x03/0x05/0x06/0x07/0x0e/0x0f/0x10,
          exact lengths 56/112/40/124/116, HAT @ +0x25, SPI clock bracketing enable/disable)
        - Keymaster64 HMAC provisioning + strict 69 B HAT validation (rejects zero/wrong-challenge/bad-ver)
        - sendCustomizedCommand(10, 1/0) auth_down gating & sendCustomizedCommand(30, u8) HBM sync
        - Full Phase F1 -> Phase F2 -> BiometricKit HAL local unlock flow (UFP touch -> HBM 0x0FE0 ->
          cmd=30(1) -> hold 80ms -> cmd=10(1) -> TA AUTHENTICATED + type=1013 BIG_DATA -> MATCH_SUCCESS ->
          finger up/HBM off -> cmd=10(0) + cmd=30(0))
        - 1500 ms OLED anti-burn-in timeout cleanly halts optical exposure & resets UI-ready(0)
        - 5-strike lockout + passcode recovery + unconditional Apple Pay / SEP Keychain / App Store denial
  [4/5] Cross-compile arm64e iOS 26 object files (-Wall -Wextra -Werror) on xiaoxin.
  [5/5] SHA-256 & size digest summary.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BASE = Path("/root/hakios-nx789j")
ON_LINUX = sys.platform.startswith("linux")

FP_H = REPO / "patches/xnu-12377/added/bsd/dev/redwood_fingerprint.h"
FP_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_fingerprint.c"
HAL_H = REPO / "userland/redwood_bio_hal.h"
HAL_C = REPO / "userland/redwood_bio_hal.c"
F2_H = REPO / "userland/redwood_fp_f2.h"
F2_C = REPO / "userland/redwood_fp_f2.c"
VERIFY_LIVE_PY = REPO / "scripts/userland/verify_bio_gnss_live.py"
THIS_PY = Path(__file__).resolve()

C_HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_fingerprint.h"
#include "redwood_bio_hal.h"
#include "redwood_fp_f2.h"

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd64(const uint8_t *p) {
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}
static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu); p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu); p[3] = (uint8_t)((v >> 24) & 0xFFu);
}
static void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr32(p + 4, (uint32_t)(v >> 32));
}

/* Mock Phase F1 hardware (GPIO + OLED DBV) */
struct mock_hw {
    bool pwr_on, rst_high, irq_low, panel_off;
    uint32_t dbv;
};
static void hw_set_pwr(void *ctx, bool on) { ((struct mock_hw *)ctx)->pwr_on = on; }
static void hw_set_rst(void *ctx, bool hi) { ((struct mock_hw *)ctx)->rst_high = hi; }
static bool hw_read_irq(void *ctx) { return ((struct mock_hw *)ctx)->irq_low; }
static void hw_delay(void *ctx, uint32_t ms) { (void)ctx; (void)ms; }
static bool hw_panel_off(void *ctx) { return ((struct mock_hw *)ctx)->panel_off; }
static uint32_t hw_get_dbv(void *ctx) { return ((struct mock_hw *)ctx)->dbv; }
static bool hw_set_dbv(void *ctx, uint32_t dbv) { ((struct mock_hw *)ctx)->dbv = dbv; return true; }
static const struct rw_fp_hw_ops k_hw_ops = {
    .gpio_set_pwr = hw_set_pwr, .gpio_set_rst = hw_set_rst, .gpio_read_irq_low = hw_read_irq,
    .delay_ms = hw_delay, .panel_is_off = hw_panel_off, .panel_get_dbv = hw_get_dbv,
    .panel_set_dbv = hw_set_dbv,
};

/* Deterministic Mock Goodix GF95xx QSEECom/SMCINVOKE TA + Keymaster64 */
struct mock_goodix_ta {
    bool     started;
    bool     km_ok;
    bool     spi_clk_on;
    bool     ui_ready;
    bool     finger_down;
    uint32_t start_cnt;
    uint32_t shutdown_cnt;
    uint32_t spi_on_cnt;
    uint32_t spi_off_cnt;
    uint32_t ui_ready_cnt;
    uint32_t finger_down_cnt;
    uint32_t finger_up_cnt;
    uint64_t challenge_seq;
    uint64_t active_challenge;
    uint64_t auth_id;
    uint32_t fids[RW_GF95_MAX_TEMPLATES];
    uint32_t fid_cnt;
    uint32_t last_target_id;
    uint32_t last_cmd_id;
    uint32_t last_cmd_len;
    uint32_t cancel_cmd_cnt;
    uint32_t active_group_cnt;
    uint32_t sensor_init_cnt;
    uint32_t algo_init_cnt;
    uint32_t capture_cnt;
    uint32_t read_img_cnt;
    uint32_t auth_img_cnt;
    uint32_t enroll_img_cnt;
    char     active_group_path[256];
    bool     inject_reset_flag;
    bool     next_match;
    uint32_t next_match_fid;
    struct rw_fp_f2_client *client_backref;
};

static int ta_start(void *ctx, const char *fw_dir, const char *ta_name, uint32_t sbuf_len) {
    struct mock_goodix_ta *t = (struct mock_goodix_ta *)ctx;
    assert(strcmp(fw_dir, RW_GF95_TA_FW_DIR) == 0);
    assert(strcmp(ta_name, RW_GF95_TA_NAME) == 0);
    assert(sbuf_len == RW_GF95_QSEECOM_SBUF_SIZE);
    t->started = true;
    t->start_cnt++;
    return 0;
}

static int ta_shutdown(void *ctx) {
    struct mock_goodix_ta *t = (struct mock_goodix_ta *)ctx;
    t->started = false;
    t->shutdown_cnt++;
    return 0;
}

static int ta_prov_km(void *ctx, const char *km_name) {
    struct mock_goodix_ta *t = (struct mock_goodix_ta *)ctx;
    assert(strcmp(km_name, RW_GF95_KEYMASTER_TA_NAME) == 0);
    return t->km_ok ? 0 : -1;
}

static int ta_spi_clk(void *ctx, bool en) {
    struct mock_goodix_ta *t = (struct mock_goodix_ta *)ctx;
    t->spi_clk_on = en;
    if (en) t->spi_on_cnt++; else t->spi_off_cnt++;
    return 0;
}

static int ta_send_cmd(void *ctx, void *cmd_buf, uint32_t cmd_len) {
    struct mock_goodix_ta *t = (struct mock_goodix_ta *)ctx;
    uint8_t *b = (uint8_t *)cmd_buf;
    assert(t->started && t->spi_clk_on);
    assert(cmd_len >= RW_GF95_TA_HDR_SIZE);
    assert(b[0] == 0u);
    uint32_t target_id = rd32(b + 4u);
    uint32_t cmd_id = rd32(b + 8u);
    t->last_target_id = target_id;
    t->last_cmd_id = cmd_id;
    t->last_cmd_len = cmd_len;
    if (t->inject_reset_flag) {
        b[0] = 1u;
        t->inject_reset_flag = false;
    }

    if (target_id == RW_GF95_TA_TARGET_SENSOR) {
        if (cmd_id == RW_GF95_TA_CMD_SENSOR_INIT) {
            assert(cmd_len == RW_GF95_TA_LEN_SENSOR_INIT);
            t->sensor_init_cnt++;
            wr32(b + 12u, 0u);
            return 0;
        }
        if (cmd_id == RW_GF95_TA_CMD_SENSOR_CAPTURE) {
            assert(cmd_len == RW_GF95_TA_LEN_SENSOR_CAPTURE);
            assert(rd32(b + 0x3cu) == 1u && b[0x49u] == 1u); /* HBM active flag */
            t->capture_cnt++;
            wr32(b + 12u, 0u);
            return 0;
        }
        if (cmd_id == RW_GF95_TA_CMD_SENSOR_READ_IMG) {
            assert(cmd_len == RW_GF95_TA_LEN_SENSOR_READ_IMG);
            assert(b[0x29u] == 1u); /* ui_ready */
            t->read_img_cnt++;
            wr32(b + 12u, 0u);
            return 0;
        }
        wr32(b + 12u, 1002u);
        return 0;
    }

    if (target_id == RW_GF95_TA_TARGET_ALGO) {
        if (cmd_id == RW_GF95_TA_CMD_ALGO_INIT) {
            assert(cmd_len == RW_GF95_TA_LEN_ALGO_INIT);
            t->algo_init_cnt++;
            wr32(b + 12u, 0u);
            return 0;
        }
        if (cmd_id == RW_GF95_TA_CMD_ALGO_AUTH_IMG) {
            assert(cmd_len == RW_GF95_TA_LEN_ALGO_AUTH_IMG);
            assert(rd64(b + 0x90u) == 1ULL && b[0x98u] == 1u);
            t->auth_img_cnt++;
            wr32(b + 0x20u, t->next_match ? t->next_match_fid : 0u);
            wr32(b + 0x24u, t->next_match ? 97u : 15u);
            wr32(b + 12u, 0u);
            return 0;
        }
        if (cmd_id == RW_GF95_TA_CMD_ALGO_ENROLL_IMG) {
            assert(cmd_len == RW_GF95_TA_LEN_ALGO_ENROLL_IMG);
            assert(rd64(b + 0x30u) == 1ULL && b[0x38u] == 1u);
            t->enroll_img_cnt++;
            wr32(b + 0x24u, (t->enroll_img_cnt >= 2u) ? 0u : 1u);
            wr32(b + 12u, 0u);
            return 0;
        }
        wr32(b + 12u, 1003u);
        return 0;
    }

    assert(target_id == RW_GF95_TA_TARGET_CORE);
    switch (cmd_id) {
    case RW_GF95_TA_CMD_SET_ACTIVE_GROUP:
        assert(cmd_len == RW_GF95_TA_LEN_SET_ACTIVE_GROUP);
        memcpy(t->active_group_path, b + 0x24u, sizeof(t->active_group_path));
        t->active_group_path[255] = '\0';
        assert(strncmp(t->active_group_path, RW_GF95_IOS_STORE_ROOT, strlen(RW_GF95_IOS_STORE_ROOT)) == 0);
        t->active_group_cnt++;
        wr32(b + 12u, 0u);
        return 0;
    case RW_GF95_TA_CMD_CANCEL:
        assert(cmd_len == RW_GF95_TA_LEN_CANCEL);
        t->cancel_cmd_cnt++;
        wr32(b + 12u, 0u);
        return 0;
    case RW_GF95_TA_CMD_GEN_CHALLENGE:
        assert(cmd_len == RW_GF95_TA_LEN_CHALLENGE);
        t->active_challenge = 0xCAFE000000000000ULL | (++t->challenge_seq);
        wr64(b + 0x20u, t->active_challenge);
        wr32(b + 12u, 0u);
        return 0;
    case RW_GF95_TA_CMD_REVOKE_CHALLENGE:
        assert(cmd_len == RW_GF95_TA_LEN_CHALLENGE);
        assert(rd64(b + 0x20u) == t->active_challenge);
        t->active_challenge = 0ULL;
        wr32(b + 12u, 0u);
        return 0;
    case RW_GF95_TA_CMD_GET_AUTH_ID:
        assert(cmd_len == RW_GF95_TA_LEN_AUTH_ID);
        wr64(b + 0x20u, t->auth_id);
        wr32(b + 12u, 0u);
        return 0;
    case RW_GF95_TA_CMD_INVAL_AUTH_ID:
        assert(cmd_len == RW_GF95_TA_LEN_AUTH_ID);
        t->auth_id++;
        wr64(b + 0x20u, t->auth_id);
        wr32(b + 12u, 0u);
        return 0;
    case RW_GF95_TA_CMD_ENROLL: {
        assert(cmd_len == RW_GF95_TA_LEN_ENROLL);
        rw_gf95_hat_t hat;
        memcpy(&hat, b + RW_GF95_TA_ENROLL_HAT_OFFSET, sizeof(hat));
        assert(hat.version == 0u && hat.challenge == t->active_challenge);
        if (t->fid_cnt >= RW_GF95_MAX_TEMPLATES) {
            wr32(b + 12u, 1005u);
            return 0;
        }
        t->fids[t->fid_cnt] = t->fid_cnt + 1u;
        t->fid_cnt++;
        wr32(b + 12u, 0u);
        return 0;
    }
    case RW_GF95_TA_CMD_AUTHENTICATE:
        assert(cmd_len == RW_GF95_TA_LEN_AUTHENTICATE);
        wr32(b + 12u, 0u);
        return 0;
    case RW_GF95_TA_CMD_ENUMERATE:
        assert(cmd_len == RW_GF95_TA_LEN_ENUMERATE);
        wr32(b + 0x20u, t->fid_cnt);
        for (uint32_t i = 0u; i < t->fid_cnt; i++) {
            wr32(b + 0x24u + i * 4u, 0u);
            wr32(b + 0x4cu + i * 4u, t->fids[i]);
        }
        wr32(b + 12u, 0u);
        return 0;
    case RW_GF95_TA_CMD_REMOVE: {
        assert(cmd_len == RW_GF95_TA_LEN_REMOVE);
        uint32_t fid = rd32(b + 0x24u);
        uint32_t dst = 0u;
        for (uint32_t i = 0u; i < t->fid_cnt; i++) {
            if (t->fids[i] != fid) t->fids[dst++] = t->fids[i];
        }
        t->fid_cnt = dst;
        wr32(b + 12u, 0u);
        return 0;
    }
    default:
        wr32(b + 12u, 1001u);
        return 0;
    }
}

static int ta_set_ui_ready(void *ctx, uint8_t ready) {
    struct mock_goodix_ta *t = (struct mock_goodix_ta *)ctx;
    t->ui_ready = (ready != 0u);
    t->ui_ready_cnt++;
    return 0;
}

static int ta_finger_press(void *ctx, bool down) {
    struct mock_goodix_ta *t = (struct mock_goodix_ta *)ctx;
    t->finger_down = down;
    if (down) {
        t->finger_down_cnt++;
        /* Simulate TA optical capture + match callback + stock type=1013 BIG_DATA telemetry */
        if (t->client_backref != NULL && t->ui_ready) {
            struct rw_gf95_msg m;
            memset(&m, 0, sizeof(m));
            m.type = RW_GF95_MSG_AUTHENTICATED;
            m.u.authenticated.fid = t->next_match ? t->next_match_fid : 0u;
            m.u.authenticated.hat.version = 0u;
            m.u.authenticated.hat.authenticator_type = 0x02000000u;
            memset(m.u.authenticated.hat.hmac, 0x5A, sizeof(m.u.authenticated.hat.hmac));
            assert(rw_fp_f2_on_ta_notify(t->client_backref, &m) == RW_FP_F2_OK);

            memset(&m, 0, sizeof(m));
            m.type = RW_GF95_MSG_BIG_DATA;
            assert(rw_fp_f2_on_ta_notify(t->client_backref, &m) == RW_FP_F2_OK);
        }
    } else {
        t->finger_up_cnt++;
    }
    return 0;
}

static const struct rw_fp_f2_tee_ops k_mock_tee = {
    .kind = RW_FP_F2_TRANS_MOCK,
    .start_ta = ta_start,
    .shutdown_ta = ta_shutdown,
    .provision_keymaster_hmac = ta_prov_km,
    .control_spi_clock = ta_spi_clk,
    .send_cmd = ta_send_cmd,
    .set_ui_ready = ta_set_ui_ready,
    .finger_press = ta_finger_press,
};

struct notify_rec {
    uint32_t count;
    uint32_t types[32];
};
static void on_f2_notify(void *ctx, const struct rw_gf95_msg *m) {
    struct notify_rec *r = (struct notify_rec *)ctx;
    if (r->count < 32u) r->types[r->count++] = m->type;
}

struct bk_rec {
    uint32_t count;
    enum rw_bio_bk_event evts[32];
    uint32_t last_id;
};
static void on_bk_evt(void *ctx, enum rw_bio_bk_event e, const struct rw_bio_match_result *res) {
    struct bk_rec *r = (struct bk_rec *)ctx;
    if (r->count < 32u) r->evts[r->count++] = e;
    if (res != NULL && res->matched) r->last_id = res->identity_uuid;
}

static void test_boot_disabled_and_security_guards(void) {
    struct rw_fp_f2_client f2;
    struct mock_goodix_ta ta;
    uint64_t ch = 0ULL;

    memset(&ta, 0, sizeof(ta));
    ta.km_ok = true;
    ta.auth_id = 0x1122334455667788ULL;

    rw_fp_f2_init(&f2, NULL, NULL);
    /* Boot default MUST be disabled & TZ SPI exclusive */
    assert(!f2.enabled && !f2.ta_loaded && f2.spi_tz_exclusive);
    assert(rw_fp_f2_generate_challenge(&f2, &ch) == RW_FP_F2_ERR_DISABLED);
    assert(rw_fp_f2_send_customized_cmd(&f2, RW_GF95_CMD_SET_HBM_STATUS, 1) == RW_FP_F2_ERR_DISABLED);

    /* Path isolation guard: Android /data/vendor/goodix/ & traversal MUST be rejected */
    assert(!rw_fp_f2_validate_store_path(RW_GF95_STOCK_FORBIDDEN_ROOT));
    assert(!rw_fp_f2_validate_store_path("/data/vendor/goodix/fpdata/"));
    assert(!rw_fp_f2_validate_store_path("/private/var/hakios/goodix/../etc"));
    assert(!rw_fp_f2_validate_store_path(""));
    assert(rw_fp_f2_validate_store_path(RW_GF95_IOS_STORE_ROOT));

    rw_fp_f2_attach_tee(&f2, &k_mock_tee, &ta);
    assert(rw_fp_f2_set_enabled(&f2, true, RW_GF95_STOCK_FORBIDDEN_ROOT) == RW_FP_F2_ERR_PATH_FORBIDDEN);
    assert(!f2.enabled && ta.start_cnt == 0u);

    /* Enable cleanly with isolated iOS storage */
    assert(rw_fp_f2_set_enabled(&f2, true, RW_GF95_IOS_STORE_ROOT) == RW_FP_F2_OK);
    assert(f2.enabled && f2.ta_loaded && f2.keymaster_hmac_ready && ta.start_cnt == 1u);

    /* Apple Pay / SEP Keychain / App Store MUST ALWAYS be rejected with SEP_REQUIRED */
    assert(rw_fp_f2_start_authenticate(&f2, RW_BIO_PURPOSE_APPLE_PAY, 1ULL, 0u) == RW_FP_F2_ERR_SEP_REQUIRED);
    assert(rw_fp_f2_start_authenticate(&f2, RW_BIO_PURPOSE_SEP_KEYCHAIN, 1ULL, 0u) == RW_FP_F2_ERR_SEP_REQUIRED);
    assert(rw_fp_f2_start_enroll(&f2, RW_BIO_PURPOSE_APPSTORE_BUY, NULL, 0u) == RW_FP_F2_ERR_SEP_REQUIRED);
    assert(f2.sep_denied_count == 3u && f2.cmd_sent_count == 0u);

    /* Disable cleanly shuts down TA */
    assert(rw_fp_f2_set_enabled(&f2, false, NULL) == RW_FP_F2_OK);
    assert(!f2.enabled && !f2.ta_loaded && ta.shutdown_cnt == 1u);
}

static void test_enroll_hat_and_template_lifecycle(void) {
    struct rw_fp_f2_client f2;
    struct mock_goodix_ta ta;
    struct notify_rec nrec;
    rw_gf95_hat_t hat;
    uint64_t ch = 0ULL, aid1 = 0ULL, aid2 = 0ULL;
    uint32_t fids[RW_GF95_MAX_TEMPLATES], cnt = 0u;

    memset(&ta, 0, sizeof(ta));
    memset(&nrec, 0, sizeof(nrec));
    ta.km_ok = false; /* First test without keymaster64 HMAC ready */
    ta.auth_id = 0xAA00000000000001ULL;

    rw_fp_f2_init(&f2, on_f2_notify, &nrec);
    rw_fp_f2_attach_tee(&f2, &k_mock_tee, &ta);
    assert(rw_fp_f2_set_enabled(&f2, true, NULL) == RW_FP_F2_OK);
    assert(!f2.keymaster_hmac_ready);
    memset(&hat, 0, sizeof(hat));
    assert(rw_fp_f2_start_enroll(&f2, RW_BIO_PURPOSE_LOCAL_UNLOCK, &hat, 0u) == RW_FP_F2_ERR_KEYMASTER_REQ);

    /* Re-enable with keymaster64 HMAC provisioned */
    assert(rw_fp_f2_set_enabled(&f2, false, NULL) == RW_FP_F2_OK);
    ta.km_ok = true;
    assert(rw_fp_f2_set_enabled(&f2, true, NULL) == RW_FP_F2_OK);
    assert(f2.keymaster_hmac_ready);

    /* Generate challenge + verify HAT validation rejects zero/wrong-challenge/bad-version HAT */
    assert(rw_fp_f2_generate_challenge(&f2, &ch) == RW_FP_F2_OK && ch != 0ULL);
    assert(rw_fp_f2_start_enroll(&f2, RW_BIO_PURPOSE_LOCAL_UNLOCK, &hat, 0u) == RW_FP_F2_ERR_HAT_INVALID);
    hat.challenge = ch ^ 1ULL;
    hat.authenticator_type = 0x01000000u;
    memset(hat.hmac, 0xAB, sizeof(hat.hmac));
    assert(rw_fp_f2_start_enroll(&f2, RW_BIO_PURPOSE_LOCAL_UNLOCK, &hat, 0u) == RW_FP_F2_ERR_HAT_INVALID);
    hat.challenge = ch;
    hat.version = 1u;
    assert(rw_fp_f2_start_enroll(&f2, RW_BIO_PURPOSE_LOCAL_UNLOCK, &hat, 0u) == RW_FP_F2_ERR_HAT_INVALID);
    assert(f2.enroll_hat_rejected_count == 3u);

    /* Valid 69 B HAT succeeds and sets auth_down = true; enroll 2 templates + enumerate + remove */
    hat.version = 0u;
    ta.inject_reset_flag = true;
    assert(rw_fp_f2_start_enroll(&f2, RW_BIO_PURPOSE_LOCAL_UNLOCK, &hat, 0u) == RW_FP_F2_OK);
    assert(f2.auth_down && f2.ta_reset_flag_count == 1u);
    assert(f2.spi_clk_enable_count == f2.spi_clk_disable_count);
    assert(rw_fp_f2_cancel(&f2) == RW_FP_F2_OK && !f2.auth_down);

    assert(rw_fp_f2_start_enroll(&f2, RW_BIO_PURPOSE_LOCAL_UNLOCK, &hat, 0u) == RW_FP_F2_OK);
    assert(rw_fp_f2_enumerate(&f2, fids, &cnt) == RW_FP_F2_OK);
    assert(cnt == 2u && fids[0] == 1u && fids[1] == 2u);
    assert(rw_fp_f2_remove(&f2, 1u) == RW_FP_F2_OK);
    assert(rw_fp_f2_enumerate(&f2, fids, &cnt) == RW_FP_F2_OK && cnt == 1u && fids[0] == 2u);

    assert(rw_fp_f2_get_authenticator_id(&f2, &aid1) == RW_FP_F2_OK && aid1 == 0xAA00000000000001ULL);
    assert(rw_fp_f2_invalidate_authenticator_id(&f2, &aid2) == RW_FP_F2_OK && aid2 == aid1 + 1ULL);
    assert(rw_fp_f2_revoke_challenge(&f2, ch) == RW_FP_F2_OK && f2.active_challenge == 0ULL);
}

static void test_end_to_end_f1_f2_biometrickit_and_burnin(void) {
    struct rw_fp_state fp;
    struct rw_fp_ring ring;
    struct mock_hw hw;
    struct rw_fp_f2_client f2;
    struct mock_goodix_ta ta;
    struct rw_bio_hal hal;
    struct bk_rec bk;
    struct redwood_fp_event ev;

    rw_fp_state_reset(&fp);
    rw_fp_ring_reset(&ring);
    memset(&hw, 0, sizeof(hw));
    hw.dbv = 0x0450u;
    memset(&ta, 0, sizeof(ta));
    memset(&bk, 0, sizeof(bk));
    ta.km_ok = true;
    ta.fids[0] = 2u;
    ta.fid_cnt = 1u;
    ta.next_match = true;
    ta.next_match_fid = 2u;

    rw_fp_f2_init(&f2, NULL, NULL);
    ta.client_backref = &f2;
    rw_fp_f2_attach_tee(&f2, &k_mock_tee, &ta);
    assert(rw_fp_f2_set_enabled(&f2, true, NULL) == RW_FP_F2_OK);

    /* Verify auth_down gating on sendCustomizedCommand(10, 1) */
    assert(rw_fp_f2_send_customized_cmd(&f2, RW_GF95_CMD_FINGER_PRESS, 1) == RW_FP_F2_OK);
    assert(ta.finger_down_cnt == 0u); /* gated off while auth_down == false! */
    assert(rw_fp_f2_send_customized_cmd(&f2, 999u, 0) == RW_FP_F2_OK); /* unknown cmd safe no-op */

    /* Attach Phase F2 into BiometricKit HAL */
    struct rw_bio_qsee_ops qops = rw_fp_f2_make_qsee_ops();
    rw_bio_hal_init(&hal, NULL, on_bk_evt, &bk);
    rw_bio_hal_attach_qsee(&hal, &qops, &f2);

    /* Apple Pay STILL denied even with full F2 TA active! */
    assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_APPLE_PAY) == RW_BIO_ERR_SEP_REQUIRED);

    /* Arm Phase F1 optical sensor + HBM policy + Phase F2 authenticate + BiometricKit LOCAL_UNLOCK */
    assert(rw_fp_power_ctrl(&fp, &ring, &k_hw_ops, &hw, true, 100ULL, 100ULL) == 0);
    assert(rw_fp_set_hbm_policy(&fp, true, 1200u) == 0);
    rw_fp_ring_reset(&ring);

    assert(rw_fp_f2_start_authenticate(&f2, RW_BIO_PURPOSE_LOCAL_UNLOCK, 0x42ULL, 0u) == RW_FP_F2_OK);
    assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_LOCAL_UNLOCK) == RW_BIO_OK);

    /* Finger touches UFP circle (608, 2024) -> HBM ON (0x0FE0) -> hold 90ms -> F2 capture -> MATCH */
    assert(rw_fp_on_touch(&fp, &ring, &k_hw_ops, &hw, 608u, 2024u, 55u, true, 500ULL, 500ULL));
    assert(rw_fp_poll_tick(&fp, &ring, &k_hw_ops, &hw, 590ULL, 590ULL));
    assert(rw_fp_on_touch(&fp, &ring, &k_hw_ops, &hw, 608u, 2024u, 55u, false, 650ULL, 650ULL));

    while (rw_fp_ring_pop(&ring, &ev)) {
        assert(rw_fp_f2_on_fp_event(&f2, &ev) == RW_FP_F2_OK);
        assert(rw_bio_hal_consume_fp_event(&hal, &ev) == RW_BIO_OK);
    }
    assert(ta.ui_ready_cnt == 2u && !ta.ui_ready); /* ON then OFF */
    assert(ta.finger_down_cnt == 1u && ta.finger_up_cnt == 1u);
    assert(f2.bigdata_ignored_count == 1u);
    assert(hal.match_success_count == 1u && bk.last_id == 2u);
    assert(hw.dbv == 0x0450u);

    /* Anti-burn-in timeout test: finger glued for 1500 ms -> forces HBM OFF + UI_READY(0) + FingerUp */
    ta.next_match = false;
    assert(rw_fp_f2_start_authenticate(&f2, RW_BIO_PURPOSE_LOCAL_UNLOCK, 0x43ULL, 0u) == RW_FP_F2_OK);
    assert(rw_fp_on_touch(&fp, &ring, &k_hw_ops, &hw, 608u, 2024u, 55u, true, 1000ULL, 1000ULL));
    assert(rw_fp_poll_tick(&fp, &ring, &k_hw_ops, &hw, 1090ULL, 1090ULL));
    assert(rw_fp_poll_tick(&fp, &ring, &k_hw_ops, &hw, 2500ULL, 2500ULL));
    while (rw_fp_ring_pop(&ring, &ev)) {
        assert(rw_fp_f2_on_fp_event(&f2, &ev) == RW_FP_F2_OK);
    }
    assert(!f2.hbm_ui_ready && !f2.finger_down_sent && hw.dbv == 0x0450u);

    char st_buf[512];
    assert(rw_fp_f2_format_status(&f2, st_buf, sizeof(st_buf)) > 80u);
    assert(strstr(st_buf, "f2_mod=fingerprint.gf95xx") != NULL);
    assert(strstr(st_buf, "ta=goodixfp") != NULL);
    assert(strstr(st_buf, "km=keymaster64") != NULL);
    assert(strstr(st_buf, "store=/private/var/hakios/goodix/") != NULL);
}

static void test_wave6_delmar_pipeline_and_qtee_abi(void) {
    struct rw_fp_f2_client f2;
    struct mock_goodix_ta ta;
    rw_gf95_hat_t hat;
    uint64_t ch = 0ULL;
    uint32_t matched_fid = 0u, rem = 99u;

    /* 1. Verify SM8750 QSEECOMPAT/SMCINVOKE Mink transport ABI & <4 GiB DMA guard */
    assert(sizeof(struct rw_gf95_smcinvoke_arg) == 24u);
    assert(rw_fp_f2_pack_smcinvoke_counts(1u, 0u, 1u, 1u) == RW_GF95_QSEECOMPAT_COUNTS_LOAD);
    assert(rw_fp_f2_pack_smcinvoke_counts(1u, 1u, 0u, 1u) == RW_GF95_QSEECOMPAT_COUNTS_ARCH);
    assert(rw_fp_f2_pack_smcinvoke_counts(4u, 2u, 4u, 0u) == RW_GF95_QSEECOMPAT_COUNTS_MCMD);
    assert(rw_fp_f2_validate_dma_phys(0x88000000ULL, 4096u));
    assert(!rw_fp_f2_validate_dma_phys(0ULL, 4096u));
    assert(!rw_fp_f2_validate_dma_phys(0x100000000ULL, 4096u)); /* >= 4 GiB rejected! */
    assert(!rw_fp_f2_validate_dma_phys(0xFFFFF800ULL, 4096u));  /* crosses 4 GiB rejected! */

    /* 2. Delmar multi-target init + setActiveGroup path isolation */
    memset(&ta, 0, sizeof(ta));
    ta.km_ok = true;
    ta.next_match = true;
    ta.next_match_fid = 3u;
    rw_fp_f2_init(&f2, NULL, NULL);
    rw_fp_f2_attach_tee(&f2, &k_mock_tee, &ta);
    assert(rw_fp_f2_set_enabled(&f2, true, NULL) == RW_FP_F2_OK);
    assert(rw_fp_f2_set_active_group(&f2, 0u, RW_GF95_STOCK_FORBIDDEN_ROOT) == RW_FP_F2_ERR_PATH_FORBIDDEN);
    assert(ta.active_group_cnt == 0u);
    assert(rw_fp_f2_delmar_init(&f2, 0u) == RW_FP_F2_OK);
    assert(f2.delmar_initialized && ta.sensor_init_cnt == 1u && ta.algo_init_cnt == 1u && ta.active_group_cnt == 1u);

    /* 3. Delmar optical capture -> read -> auth requires BOTH auth_down & hbm_ui_ready */
    assert(rw_fp_f2_start_authenticate(&f2, RW_BIO_PURPOSE_LOCAL_UNLOCK, 0x99ULL, 0u) == RW_FP_F2_OK);
    assert(rw_fp_f2_capture_and_auth_delmar(&f2, 608u, 2024u, 55u, &matched_fid) == RW_FP_F2_ERR_TA_UNAVAILABLE);
    assert(rw_fp_f2_send_customized_cmd(&f2, RW_GF95_CMD_SET_HBM_STATUS, 1) == RW_FP_F2_OK);
    assert(rw_fp_f2_capture_and_auth_delmar(&f2, 608u, 2024u, 55u, &matched_fid) == RW_FP_F2_OK);
    assert(matched_fid == 3u && f2.last_match_valid && f2.last_confidence == 97u && !f2.auth_down);
    assert(ta.capture_cnt == 1u && ta.read_img_cnt == 1u && ta.auth_img_cnt == 1u);

    /* 4. Delmar optical enroll sequence + real TARGET_CORE 0x08 CANCEL */
    assert(rw_fp_f2_generate_challenge(&f2, &ch) == RW_FP_F2_OK);
    memset(&hat, 0, sizeof(hat));
    hat.version = 0u; hat.challenge = ch; hat.authenticator_type = 0x01000000u;
    memset(hat.hmac, 0xCC, sizeof(hat.hmac));
    assert(rw_fp_f2_start_enroll(&f2, RW_BIO_PURPOSE_LOCAL_UNLOCK, &hat, 0u) == RW_FP_F2_OK);
    assert(rw_fp_f2_capture_and_enroll_delmar(&f2, 608u, 2024u, 55u, 1u, &rem) == RW_FP_F2_OK && rem == 1u);
    assert(rw_fp_f2_cancel(&f2) == RW_FP_F2_OK && !f2.auth_down && ta.cancel_cmd_cnt == 1u && f2.ta_cancel_sent_count == 1u);
    assert(f2.spi_clk_enable_count == f2.spi_clk_disable_count);

    /* 5. Secret zeroization helper */
    uint8_t sec[32];
    memset(sec, 0xA5, sizeof(sec));
    rw_fp_f2_wipe(sec, sizeof(sec));
    for (size_t i = 0; i < sizeof(sec); i++) assert(sec[i] == 0u);
}

static bool mock_scm_avail_both(void *ctx, uint32_t fn_id) {
    (void)ctx;
    return (fn_id == RW_FP_QCOM_SMC_SMCINVOKE ||
            fn_id == RW_FP_QCOM_SMC_SHM_CREATE ||
            fn_id == RW_FP_QCOM_SMC_SHM_DELETE ||
            fn_id == RW_FP_QCOM_SMC_SHM_ENABLE);
}

static void test_wave7_shm_bridge_and_smcinvoke_builder(void) {
    struct rw_fp_f2_qtee_gate gate;
    struct redwood_fp_qtee_caps qcaps;
    struct rw_gf95_shm_bridge_desc in_shm, out_shm, bad_shm;
    struct rw_gf95_smcinvoke_invoke_desc inv;
    uint8_t in_buf[8192];
    uint8_t out_buf[8192];

    /* 1. Boot-default OFF: gate MUST start disarmed and reject every SHM_BRIDGE / SMCINVOKE build */
    rw_fp_f2_qtee_gate_init(&gate);
    assert(gate.initialized && !gate.armed && !gate.explicit_opt_in);
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88000000ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &in_shm) == RW_FP_F2_ERR_DISABLED);

    /* 2. Live probe-qtee capability gating: partial/unprobed/SEP-spoofed/no-opt-in MUST NOT arm */
    memset(&qcaps, 0, sizeof(qcaps));
    qcaps.abi_version = 1u;
    qcaps.probed = 0u;
    qcaps.smcinvoke_call_id = RW_FP_QCOM_SMC_SMCINVOKE;
    qcaps.shm_bridge_create_id = RW_FP_QCOM_SMC_SHM_CREATE;
    qcaps.qseecompat_apploader_uid = RW_FP_QTEE_APPLOADER_UID;
    qcaps.smcinvoke_avail = 1u;
    qcaps.shm_bridge_avail = 1u;
    qcaps.dma_max_phys_addr = RW_FP_QTEE_DMA_MAX_PHYS;
    qcaps.sep_apple_pay_supported = 0u;
    assert(rw_fp_f2_qtee_gate_apply_caps(&gate, &qcaps, true) == RW_FP_F2_ERR_QTEE_NOT_READY && !gate.armed);

    qcaps.probed = 1u;
    qcaps.shm_bridge_avail = 0u;
    assert(rw_fp_f2_qtee_gate_apply_caps(&gate, &qcaps, true) == RW_FP_F2_ERR_QTEE_NOT_READY && !gate.armed);
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88000000ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &in_shm) == RW_FP_F2_ERR_QTEE_NOT_READY);

    qcaps.shm_bridge_avail = 1u;
    qcaps.sep_apple_pay_supported = 1u; /* hard SEP redline */
    assert(rw_fp_f2_qtee_gate_apply_caps(&gate, &qcaps, true) == RW_FP_F2_ERR_SEP_REQUIRED && !gate.armed);

    qcaps.sep_apple_pay_supported = 0u;
    assert(rw_fp_f2_qtee_gate_apply_caps(&gate, &qcaps, false) == RW_FP_F2_ERR_DISABLED && !gate.armed);

    /* Real kernel probe_qtee_caps populates exact struct -> explicit opt-in arms gate */
    struct rw_fp_state fp_st;
    rw_fp_state_reset(&fp_st);
    struct rw_fp_hw_ops qops = k_hw_ops;
    qops.scm_is_call_avail = mock_scm_avail_both;
    rw_fp_probe_qtee_caps(&fp_st, &qops, NULL, &qcaps);
    assert(qcaps.probed == 1u && qcaps.smcinvoke_avail == 1u && qcaps.shm_bridge_avail == 1u);
    assert(rw_fp_f2_qtee_gate_apply_caps(&gate, &qcaps, true) == RW_FP_F2_OK && gate.armed);

    /* Emit real C-formatted QTEE_CAPS + hw.nx789j_fp_probe for Python verifier E2E check */
    char fp_probe_line[512];
    assert(rw_fp_format_probe(&fp_st, fp_probe_line, sizeof(fp_probe_line)) > 80u);
    printf("E2E_QTEE_CAPS: QTEE_CAPS: probed=%u smcinvoke(0x%08x)=%u shm_bridge(0x%08x)=%u "
           "apploader_uid=0x%x dma_max=0x%llx spi_clk(ref=%u,en=%u,dis=%u) sep_apple_pay=%u\n",
        qcaps.probed, qcaps.smcinvoke_call_id, qcaps.smcinvoke_avail,
        qcaps.shm_bridge_create_id, qcaps.shm_bridge_avail,
        qcaps.qseecompat_apploader_uid, (unsigned long long)qcaps.dma_max_phys_addr,
        qcaps.spi_clk_refcnt, qcaps.spi_clk_enable_count, qcaps.spi_clk_disable_count,
        qcaps.sep_apple_pay_supported);
    printf("E2E_FP_PROBE: %s\n", fp_probe_line);

    /* 3. Low-4GiB contiguous DMA & 4 KiB page-alignment / W^X / VMID boundary matrix */
    /* Exact top valid low-4GiB page (0xFFFFF000 + 0x1000 == 0x100000000) passes */
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0xFFFFF000ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &bad_shm) == RW_FP_F2_OK);
    /* Crossing 4 GiB, >= 4 GiB, unaligned phys/size, zero, > 16 MiB MUST fail */
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0xFFFFF000ULL, 8192u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &bad_shm) == RW_FP_F2_ERR_DMA_UNSAFE);
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x100000000ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &bad_shm) == RW_FP_F2_ERR_DMA_UNSAFE);
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88000800ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &bad_shm) == RW_FP_F2_ERR_DMA_UNSAFE);
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88000000ULL, 4097u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &bad_shm) == RW_FP_F2_ERR_DMA_UNSAFE);
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &bad_shm) == RW_FP_F2_ERR_DMA_UNSAFE);
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88000000ULL, 32u * 1024u * 1024u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &bad_shm) == RW_FP_F2_ERR_DMA_UNSAFE);
    /* W^X EXEC permission forbidden */
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88000000ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW | RW_GF95_QCOM_SCM_PERM_EXEC, RW_GF95_QCOM_SCM_PERM_RW,
        NULL, 0u, &bad_shm) == RW_FP_F2_ERR_INVALID_ARG);
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88000000ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_EXEC,
        NULL, 0u, &bad_shm) == RW_FP_F2_ERR_INVALID_ARG);
    /* Duplicate / zero / oversized VMID list rejected */
    const uint16_t dup_vms[2] = { 3u, 3u };
    const uint16_t zero_vms[1] = { 0u };
    const uint16_t multi_vms[2] = { RW_GF95_QCOM_SCM_VMID_HLOS, 0x2Cu };
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88000000ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, dup_vms, 2u, &bad_shm) == RW_FP_F2_ERR_INVALID_ARG);
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88000000ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, zero_vms, 1u, &bad_shm) == RW_FP_F2_ERR_INVALID_ARG);
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88000000ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, multi_vms, 2u, &bad_shm) == RW_FP_F2_OK);
    assert(bad_shm.num_ns_vms == 2u &&
           bad_shm.size_and_flags == (4096ULL | (2ULL << RW_GF95_QCOM_SHM_NUM_VM_SHIFT)) &&
           bad_shm.ns_vmids_packed == 0x002C0003ULL);

    /* 4. Build & activate paired low-4GiB IN/OUT SHM bridges (8 KiB each, exact upstream register encoding) */
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88000000ULL, 8192u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &in_shm) == RW_FP_F2_OK);
    assert(in_shm.create_smc_id == RW_GF95_QCOM_SMC64_SHM_CREATE && in_shm.create_arginfo == 4u);
    assert(in_shm.pfn_and_ns_perm == 0x88000006ULL && in_shm.ipfn_and_s_perm == 0x88000006ULL);
    assert(in_shm.size_and_flags == (8192ULL | (1ULL << 9)) && in_shm.ns_vmids_packed == 3ULL);

    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88002000ULL, 8192u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &out_shm) == RW_FP_F2_OK);
    assert(!rw_fp_f2_dma_regions_overlap(&in_shm, &out_shm));

    /* Unactivated SHM bridge MUST fail marshal */
    assert(rw_fp_f2_build_qseecompat_open_loader(&gate, &in_shm, in_buf, &out_shm, out_buf, &inv) == RW_FP_F2_ERR_QTEE_NOT_READY);

    assert(rw_fp_f2_shm_bridge_activate(&in_shm, 0xB1000001ULL) == RW_FP_F2_OK);
    assert(rw_fp_f2_shm_bridge_activate(&out_shm, 0xB1000002ULL) == RW_FP_F2_OK);

    /* Overlapping IN/OUT SHM regions MUST be rejected */
    struct rw_gf95_shm_bridge_desc ovl_shm;
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88001000ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &ovl_shm) == RW_FP_F2_OK);
    assert(rw_fp_f2_shm_bridge_activate(&ovl_shm, 0xB1000003ULL) == RW_FP_F2_OK);
    assert(rw_fp_f2_dma_regions_overlap(&in_shm, &ovl_shm));
    assert(rw_fp_f2_build_qseecompat_open_loader(&gate, &in_shm, in_buf, &ovl_shm, out_buf, &inv) == RW_FP_F2_ERR_DMA_UNSAFE);

    /* 5. QSEECOMPAT open loader (CQSEEComCompatAppLoader_UID = 0x7A) + round-trip unmarshal */
    memset(in_buf, 0xDE, sizeof(in_buf));
    memset(out_buf, 0xAD, sizeof(out_buf));
    assert(rw_fp_f2_build_qseecompat_open_loader(&gate, &in_shm, in_buf, &out_shm, out_buf, &inv) == RW_FP_F2_OK);
    assert(inv.smc_id == RW_FP_QCOM_SMC_SMCINVOKE && inv.arginfo == RW_GF95_QCOM_SCM_ARGS_SMCINVOKE);
    assert(inv.args[0] == 0x88000000ULL && inv.args[1] == inv.in_msg_bytes);
    assert(inv.args[2] == 0x88002000ULL && inv.args[3] == inv.out_msg_bytes);
    assert(inv.tzhandle == 0u && inv.op == 0u && inv.counts == RW_GF95_QSEECOMPAT_COUNTS_OPEN);
    assert(rd32(in_buf + 0u) == 0u && rd32(in_buf + 4u) == 0u && rd32(in_buf + 8u) == 0x1001u);
    uint32_t bi0_off = rd32(in_buf + 12u);
    uint32_t bi0_len = rd32(in_buf + 16u);
    assert((bi0_off % 8u) == 0u && bi0_len == 4u && rd32(in_buf + bi0_off) == RW_GF95_QSEECOMPAT_LOADER_UID);

    /* Mock QTEE response returning loader handle 0x10042 */
    memset(out_buf, 0, 64u);
    wr32(out_buf + 0u, 0u);          /* tz_res = OK */
    wr32(out_buf + 4u, 0u);
    wr32(out_buf + 8u, 0x1001u);     /* counts: 1 OO */
    wr32(out_buf + 12u, 0x10042u);   /* oo[0] = loader tzhandle */
    uint32_t loader_h = 0u;
    int32_t tz_res = -1;
    assert(rw_fp_f2_unmarshal_smcinvoke_resp(out_buf, inv.out_msg_bytes, 0u, NULL, 1u, &loader_h, &tz_res) == RW_FP_F2_OK);
    assert(tz_res == 0 && loader_h == 0x10042u);

    /* 6. QSEECOMPAT modified command (counts=0x0424) wrapping 40 B GET_AUTH_ID + BO round-trip */
    uint8_t ta_cmd[RW_GF95_TA_LEN_AUTH_ID];
    memset(ta_cmd, 0, sizeof(ta_cmd));
    wr32(ta_cmd + 4u, RW_GF95_TA_TARGET_CORE);
    wr32(ta_cmd + 8u, RW_GF95_TA_CMD_GET_AUTH_ID);
    const uint32_t mem_objs[4] = { 0x2001u, 0u, 0u, 0u };
    assert(rw_fp_f2_build_qseecompat_mod_cmd(&gate, 0x10099u, ta_cmd, sizeof(ta_cmd), 64u, mem_objs,
        &in_shm, in_buf, &out_shm, out_buf, &inv) == RW_FP_F2_OK);
    assert(inv.tzhandle == 0x10099u && inv.counts == RW_GF95_QSEECOMPAT_COUNTS_MCMD);
    assert(rd32(in_buf + 12u + 6u * 8u) == 0x2001u); /* oi[0] placed after 4 BI + 2 BO */

    /* Build mock QTEE response with 2 BO slices */
    memset(out_buf, 0, 256u);
    wr32(out_buf + 0u, 0u);
    wr32(out_buf + 8u, RW_GF95_QSEECOMPAT_COUNTS_MCMD);
    wr32(out_buf + 12u, 32u); wr32(out_buf + 16u, 40u);  /* bo[0] @ 32, len 40 */
    wr32(out_buf + 20u, 80u); wr32(out_buf + 24u, 64u);  /* bo[1] @ 80, len 64 */
    wr64(out_buf + 32u + 0x20u, 0xAABBCCDDEEFF0011ULL);  /* auth_id */
    uint8_t resp0[64], resp1[64];
    struct rw_gf95_smcinvoke_out_slice bo_out[2] = {
        { .ptr = resp0, .cap = sizeof(resp0), .actual_len = 0u },
        { .ptr = resp1, .cap = sizeof(resp1), .actual_len = 0u },
    };
    assert(rw_fp_f2_unmarshal_smcinvoke_resp(out_buf, inv.out_msg_bytes, 2u, bo_out, 0u, NULL, &tz_res) == RW_FP_F2_OK);
    assert(tz_res == 0 && bo_out[0].actual_len == 40u && bo_out[1].actual_len == 64u);
    assert(rd64(resp0 + 0x20u) == 0xAABBCCDDEEFF0011ULL);

    /* 7. Buffer-too-small & malformed response fuzzing (uint32 wraparound, OOB, non-zero tz_res) */
    struct rw_gf95_shm_bridge_desc tiny_shm;
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88004000ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &tiny_shm) == RW_FP_F2_OK);
    assert(rw_fp_f2_shm_bridge_activate(&tiny_shm, 0xB1000004ULL) == RW_FP_F2_OK);
    /* Full 4096 B resp_cap + 64 B mod_wrap + msg header exceeds 4096 B single page */
    assert(rw_fp_f2_build_qseecompat_mod_cmd(&gate, 0x10099u, ta_cmd, sizeof(ta_cmd),
        RW_GF95_QSEECOM_SBUF_SIZE, NULL, &in_shm, in_buf, &tiny_shm, out_buf, &inv) == RW_FP_F2_ERR_BUFFER_TOO_SMALL);

    /* uint32 offset+size wraparound in response */
    wr32(out_buf + 12u, 0xFFFFFFF0u); wr32(out_buf + 16u, 0x20u);
    assert(rw_fp_f2_unmarshal_smcinvoke_resp(out_buf, 256u, 2u, bo_out, 0u, NULL, &tz_res) == RW_FP_F2_ERR_BUFFER_TOO_SMALL);
    /* offset inside header table */
    wr32(out_buf + 12u, 8u); wr32(out_buf + 16u, 16u);
    assert(rw_fp_f2_unmarshal_smcinvoke_resp(out_buf, 256u, 2u, bo_out, 0u, NULL, &tz_res) == RW_FP_F2_ERR_BUFFER_TOO_SMALL);
    /* Non-zero QTEE result (INBOUND_REQ=3) */
    wr32(out_buf + 0u, (uint32_t)RW_GF95_SMCINVOKE_RESULT_INB);
    assert(rw_fp_f2_unmarshal_smcinvoke_resp(out_buf, 256u, 2u, bo_out, 0u, NULL, &tz_res) == RW_FP_F2_ERR_TA_FAILED);
    assert(tz_res == RW_GF95_SMCINVOKE_RESULT_INB);

    /* 8. SHM_BRIDGE delete descriptor + secret zeroization teardown + disarm */
    uint32_t del_smc = 0u, del_arg = 0u;
    uint64_t del_h = 0ULL;
    assert(rw_fp_f2_build_shm_bridge_delete(&in_shm, &del_smc, &del_arg, &del_h) == RW_FP_F2_OK);
    assert(del_smc == RW_GF95_QCOM_SMC64_SHM_DELETE && del_arg == 1u && del_h == 0xB1000001ULL);
    rw_fp_f2_shm_bridge_teardown(&in_shm, in_buf);
    rw_fp_f2_shm_bridge_teardown(&out_shm, out_buf);
    assert(!in_shm.active && in_shm.bridge_handle == 0ULL && in_shm.phys_addr == 0ULL);
    for (size_t i = 0; i < sizeof(in_buf); i++) assert(in_buf[i] == 0u);
    for (size_t i = 0; i < sizeof(out_buf); i++) assert(out_buf[i] == 0u);

    rw_fp_f2_qtee_gate_disarm(&gate);
    assert(!gate.armed);
    assert(rw_fp_f2_build_shm_bridge_create(&gate, 0x88000000ULL, 4096u,
        RW_GF95_QCOM_SCM_PERM_RW, RW_GF95_QCOM_SCM_PERM_RW, NULL, 0u, &in_shm) == RW_FP_F2_ERR_DISABLED);
}

struct mock_qtee_scm {
    uint64_t next_handle;
    uint32_t active_bridges;
    uint32_t create_cnt;
    uint32_t delete_cnt;
    uint32_t exec_cnt;
    uint32_t cb_cnt;
    uint32_t inject_cb_hops;
    uint32_t pending_cb_hops;
    bool     fail_create_next;
    bool     fail_create_second;
    bool     fail_exec_next;
    bool     fail_cb_next;
};

static int mock_scm_shm_create(void *ctx, const struct rw_gf95_shm_bridge_desc *req, uint64_t *out_handle) {
    struct mock_qtee_scm *m = (struct mock_qtee_scm *)ctx;
    assert(req->create_smc_id == RW_GF95_QCOM_SMC64_SHM_CREATE);
    assert(req->phys_addr != 0ULL && req->phys_addr <= RW_GF95_QTEE_DMA_MAX_PHYS);
    assert((req->phys_addr & 0xFFFULL) == 0ULL && (req->size_bytes & 0xFFFu) == 0u);
    if (m->fail_create_next) {
        m->fail_create_next = false;
        return -1;
    }
    if (m->fail_create_second && m->active_bridges == 1u) {
        m->fail_create_second = false;
        return -2;
    }
    m->create_cnt++;
    m->active_bridges++;
    *out_handle = ++m->next_handle;
    return 0;
}

static int mock_scm_shm_delete(void *ctx, uint32_t smc_id, uint32_t arginfo, uint64_t handle) {
    struct mock_qtee_scm *m = (struct mock_qtee_scm *)ctx;
    assert(smc_id == RW_GF95_QCOM_SMC64_SHM_DELETE && arginfo == 1u && handle != 0ULL);
    assert(m->active_bridges > 0u);
    m->delete_cnt++;
    m->active_bridges--;
    return 0;
}

static int mock_scm_exec(void *ctx, const struct rw_gf95_smcinvoke_invoke_desc *desc,
    void *in_va, void *out_va, int32_t *out_smc_rc) {
    struct mock_qtee_scm *m = (struct mock_qtee_scm *)ctx;
    uint8_t *out = (uint8_t *)out_va;
    (void)in_va;
    assert(desc->smc_id == RW_FP_QCOM_SMC_SMCINVOKE && desc->arginfo == RW_GF95_QCOM_SCM_ARGS_SMCINVOKE);
    m->exec_cnt++;
    if (m->fail_exec_next) {
        m->fail_exec_next = false;
        *out_smc_rc = -5;
        return -1;
    }
    *out_smc_rc = 0;
    if (m->pending_cb_hops > 0u) {
        m->pending_cb_hops--;
        memset(out, 0, 32u);
        wr32(out + 0u, (uint32_t)RW_GF95_SMCINVOKE_RESULT_INB);
        wr32(out + 4u, 0xCAFEu);
        wr32(out + 8u, 0u);
        return 0;
    }
    memset(out, 0, desc->out_msg_bytes);
    wr32(out + 0u, 0u);
    wr32(out + 4u, desc->op);
    wr32(out + 8u, desc->counts);
    if (desc->tzhandle == RW_GF95_SMCINVOKE_ROOT_OBJ && desc->counts == RW_GF95_QSEECOMPAT_COUNTS_OPEN) {
        wr32(out + 12u, 0x10042u); /* loader handle */
    } else if (desc->counts == RW_GF95_QSEECOMPAT_COUNTS_LOAD) {
        wr32(out + 12u, 0x20099u); /* goodixfp TA handle */
    } else if (desc->counts == RW_GF95_QSEECOMPAT_COUNTS_MCMD) {
        wr32(out + 12u, 32u); wr32(out + 16u, 40u); /* bo[0] */
        wr32(out + 20u, 80u); wr32(out + 24u, 64u); /* bo[1] */
        wr64(out + 32u + 0x20u, 0x1122334455667788ULL);
    }
    return 0;
}

static int mock_scm_cb(void *ctx, const void *cb_req, uint32_t cb_req_len,
    void *cb_resp, uint32_t *io_cb_resp_len) {
    struct mock_qtee_scm *m = (struct mock_qtee_scm *)ctx;
    assert(cb_req != NULL && cb_req_len >= 12u && cb_resp != NULL && *io_cb_resp_len >= 32u);
    m->cb_cnt++;
    if (m->fail_cb_next) {
        m->fail_cb_next = false;
        return -3;
    }
    wr32((uint8_t *)cb_resp + 0u, 0u);
    wr32((uint8_t *)cb_resp + 4u, 0xBEEFu);
    *io_cb_resp_len = 32u;
    return 0;
}

static const struct rw_fp_f2_qtee_scm_ops k_mock_scm_ops = {
    .shm_bridge_create = mock_scm_shm_create,
    .shm_bridge_delete = mock_scm_shm_delete,
    .smcinvoke_exec    = mock_scm_exec,
    .handle_inbound_cb = mock_scm_cb,
};

static void test_wave10_qtee_session_pool_and_10k_fuzz(void) {
    struct rw_fp_f2_qtee_gate gate;
    struct rw_fp_state fp_st;
    struct redwood_fp_qtee_caps qcaps;
    struct rw_fp_f2_dma_pool pool;
    struct rw_fp_f2_qtee_session sess;
    struct mock_qtee_scm scm;
    static uint8_t backing_dma[4u * 8192u];

    memset(&scm, 0, sizeof(scm));
    rw_fp_f2_qtee_gate_init(&gate);

    /* 1. Boot-default OFF: DMA pool & QTEE session refuse before probe-qtee + opt-in */
    assert(rw_fp_f2_dma_pool_init(&pool, &gate, 0x89000000ULL, backing_dma, sizeof(backing_dma), 8192u) == RW_FP_F2_ERR_DISABLED);
    rw_fp_f2_qtee_sess_init(&sess, &gate, &pool, &k_mock_scm_ops, &scm);
    assert(sess.state == RW_FP_F2_QSESS_CLOSED);
    assert(rw_fp_f2_qtee_sess_open(&sess) == RW_FP_F2_ERR_DISABLED);

    /* Arm gate via real kernel probe_qtee_caps */
    rw_fp_state_reset(&fp_st);
    struct rw_fp_hw_ops qops = k_hw_ops;
    qops.scm_is_call_avail = mock_scm_avail_both;
    rw_fp_probe_qtee_caps(&fp_st, &qops, NULL, &qcaps);
    assert(rw_fp_f2_qtee_gate_apply_caps(&gate, &qcaps, true) == RW_FP_F2_OK);

    /* 2. DMA pool bounds, exhaustion, double-free rejection & secret wipe on free */
    assert(rw_fp_f2_dma_pool_init(&pool, &gate, 0x100000000ULL, backing_dma, sizeof(backing_dma), 8192u) == RW_FP_F2_ERR_DMA_UNSAFE);
    assert(rw_fp_f2_dma_pool_init(&pool, &gate, 0x89000000ULL, backing_dma, sizeof(backing_dma), 4000u) == RW_FP_F2_ERR_DMA_UNSAFE);
    memset(backing_dma, 0xCC, sizeof(backing_dma));
    assert(rw_fp_f2_dma_pool_init(&pool, &gate, 0x89000000ULL, backing_dma, sizeof(backing_dma), 8192u) == RW_FP_F2_OK);
    for (size_t i = 0; i < sizeof(backing_dma); i++) assert(backing_dma[i] == 0u);

    uint32_t sidx[4], ssz[4];
    uint64_t spa[4];
    void *sva[4];
    for (int i = 0; i < 4; i++) {
        assert(rw_fp_f2_dma_pool_alloc(&pool, &sidx[i], &spa[i], &sva[i], &ssz[i]) == RW_FP_F2_OK);
        memset(sva[i], 0x5A, ssz[i]);
    }
    assert(rw_fp_f2_dma_pool_alloc(&pool, &sidx[0], &spa[0], &sva[0], &ssz[0]) == RW_FP_F2_ERR_POOL_EXHAUSTED);
    for (int i = 0; i < 4; i++) {
        assert(rw_fp_f2_dma_pool_free(&pool, sidx[i]) == RW_FP_F2_OK);
        assert(rw_fp_f2_dma_pool_free(&pool, sidx[i]) == RW_FP_F2_ERR_INVALID_ARG); /* double-free rejected */
    }
    for (size_t i = 0; i < sizeof(backing_dma); i++) assert(backing_dma[i] == 0u);
    assert(pool.in_use_count == 0u && pool.high_watermark == 4u);

    /* 3. Full QTEE session lifecycle with 2-hop INBOUND_REQ callback + path/DMA guards + wipe */
    rw_fp_f2_qtee_sess_init(&sess, &gate, &pool, &k_mock_scm_ops, &scm);
    scm.pending_cb_hops = 1u;
    assert(rw_fp_f2_qtee_sess_open(&sess) == RW_FP_F2_OK);
    assert(sess.state == RW_FP_F2_QSESS_LOADER_OPEN && sess.loader_tzhandle == 0x10042u);
    assert(pool.in_use_count == 2u && scm.active_bridges == 2u && sess.cb_hops_total == 1u);

    /* Reject Android /data/ fw dir & >=4GiB TA image phys */
    assert(rw_fp_f2_qtee_sess_load_ta(&sess, "goodixfp", "/data/vendor/goodix/", 0ULL, 0u, 0u) == RW_FP_F2_ERR_PATH_FORBIDDEN);
    assert(rw_fp_f2_qtee_sess_load_ta(&sess, "goodixfp", "/vendor/firmware_mnt/image", 0x100000000ULL, 4096u, 0u) == RW_FP_F2_ERR_DMA_UNSAFE);

    scm.pending_cb_hops = 2u;
    assert(rw_fp_f2_qtee_sess_load_ta(&sess, RW_GF95_TA_NAME, RW_GF95_TA_FW_DIR, 0x8A000000ULL, 4096u, 0x3001u) == RW_FP_F2_OK);
    assert(sess.state == RW_FP_F2_QSESS_TA_LOADED && sess.ta_tzhandle == 0x20099u && sess.cb_hops_total == 3u);

    uint8_t cmd[RW_GF95_TA_LEN_AUTH_ID], resp[64];
    uint32_t rlen = 0u;
    memset(cmd, 0, sizeof(cmd));
    wr32(cmd + 4u, RW_GF95_TA_TARGET_CORE);
    wr32(cmd + 8u, RW_GF95_TA_CMD_GET_AUTH_ID);
    scm.pending_cb_hops = 2u;
    assert(rw_fp_f2_qtee_sess_send_ta_cmd(&sess, cmd, sizeof(cmd), resp, sizeof(resp), &rlen) == RW_FP_F2_OK);
    assert(rlen == 40u && rd64(resp + 0x20u) == 0x1122334455667788ULL && sess.cb_hops_total == 5u);
    /* Verify zero biometric bytes linger in DMA RAM after transaction */
    for (size_t i = 0; i < sizeof(backing_dma); i++) assert(backing_dma[i] == 0u);

    /* 4. Infinite INBOUND_REQ callback DoS protection (> 8 hops -> fail-closed full teardown!) */
    scm.pending_cb_hops = RW_GF95_SMCINVOKE_MAX_CB_HOPS + 2u;
    assert(rw_fp_f2_qtee_sess_send_ta_cmd(&sess, cmd, sizeof(cmd), resp, sizeof(resp), &rlen) == RW_FP_F2_ERR_CB_LOOP_LIMIT);
    assert(sess.state == RW_FP_F2_QSESS_FAULTED && sess.cb_loop_aborts == 1u && sess.abort_count == 1u);
    assert(pool.in_use_count == 0u && scm.active_bridges == 0u);
    assert(sess.shm_created_count == sess.shm_deleted_count);
    for (size_t i = 0; i < sizeof(backing_dma); i++) assert(backing_dma[i] == 0u);

    /* 5. Second-bridge create failure rolls back first bridge cleanly (zero leak!) */
    scm.pending_cb_hops = 0u;
    scm.fail_create_second = true;
    assert(rw_fp_f2_qtee_sess_open(&sess) == RW_FP_F2_ERR_TA_UNAVAILABLE);
    assert(sess.state == RW_FP_F2_QSESS_FAULTED && pool.in_use_count == 0u && scm.active_bridges == 0u);
    assert(sess.shm_created_count == sess.shm_deleted_count);

    /* 6. 10,000-step randomized ASan+UBSan QTEE session lifecycle fuzz */
    uint32_t rng = 0xF210BEEFu;
    for (uint32_t step = 0u; step < 10000u; step++) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        uint32_t act = rng % 7u;
        scm.pending_cb_hops = (rng >> 8) % 4u;
        scm.fail_create_next = ((rng >> 12) % 19u == 0u);
        scm.fail_create_second = ((rng >> 16) % 23u == 0u);
        scm.fail_exec_next = ((rng >> 20) % 17u == 0u);
        scm.fail_cb_next = ((rng >> 24) % 29u == 0u);

        if (act == 0u) {
            (void)rw_fp_f2_qtee_sess_open(&sess);
        } else if (act == 1u) {
            (void)rw_fp_f2_qtee_sess_load_ta(&sess, RW_GF95_TA_NAME, RW_GF95_TA_FW_DIR, 0ULL, 0u, 0u);
        } else if (act == 2u || act == 3u) {
            (void)rw_fp_f2_qtee_sess_send_ta_cmd(&sess, cmd, sizeof(cmd), resp, sizeof(resp), &rlen);
        } else if (act == 4u) {
            (void)rw_fp_f2_qtee_sess_close(&sess);
        } else if (act == 5u) {
            rw_fp_f2_qtee_sess_abort(&sess);
        } else {
            /* Mid-flight gate disarm/re-arm */
            rw_fp_f2_qtee_gate_disarm(&gate);
            assert(rw_fp_f2_qtee_sess_send_ta_cmd(&sess, cmd, sizeof(cmd), resp, sizeof(resp), &rlen) == RW_FP_F2_ERR_DISABLED);
            assert(rw_fp_f2_qtee_gate_apply_caps(&gate, &qcaps, true) == RW_FP_F2_OK);
        }

        assert(pool.in_use_count <= pool.num_slots);
        if (sess.state == RW_FP_F2_QSESS_CLOSED || sess.state == RW_FP_F2_QSESS_FAULTED) {
            assert(pool.in_use_count == 0u && scm.active_bridges == 0u);
            assert(sess.shm_created_count == sess.shm_deleted_count);
            assert(sess.loader_tzhandle == 0u && sess.ta_tzhandle == 0u);
        } else {
            assert(pool.in_use_count == 2u && scm.active_bridges == 2u);
        }
    }
    assert(rw_fp_f2_qtee_sess_close(&sess) == RW_FP_F2_OK);
    assert(pool.in_use_count == 0u && scm.active_bridges == 0u && scm.create_cnt == scm.delete_cnt);
    rw_fp_f2_dma_pool_teardown(&pool);
    assert(!pool.initialized);
    for (size_t i = 0; i < sizeof(backing_dma); i++) assert(backing_dma[i] == 0u);
}

struct hal_qtee_bridge_ctx {
    struct rw_fp_f2_qtee_session *sess;
    struct mock_qtee_scm         *scm;
    uint32_t                      next_id;
    bool                          next_match;
    uint32_t                      ta_calls;
    uint32_t                      cancel_calls;
};

static bool hal_qtee_is_loaded(void *ctx) {
    struct hal_qtee_bridge_ctx *b = (struct hal_qtee_bridge_ctx *)ctx;
    return b->sess != NULL && b->sess->state == RW_FP_F2_QSESS_TA_LOADED;
}

static int hal_qtee_auth_local(void *ctx, uint32_t *out_id, uint32_t *out_conf) {
    struct hal_qtee_bridge_ctx *b = (struct hal_qtee_bridge_ctx *)ctx;
    uint8_t cmd[RW_GF95_TA_LEN_AUTH_ID], resp[64];
    uint32_t rlen = 0u;
    memset(cmd, 0, sizeof(cmd));
    wr32(cmd + 4u, RW_GF95_TA_TARGET_CORE);
    wr32(cmd + 8u, RW_GF95_TA_CMD_GET_AUTH_ID);
    b->ta_calls++;
    int rc = rw_fp_f2_qtee_sess_send_ta_cmd(b->sess, cmd, sizeof(cmd), resp, sizeof(resp), &rlen);
    if (rc != RW_FP_F2_OK) {
        *out_id = 0u;
        *out_conf = 0u;
        return -1;
    }
    if (b->next_match) {
        *out_id = b->next_id;
        *out_conf = 97u;
        return 0;
    }
    *out_id = 0u;
    *out_conf = 18u;
    return -1;
}

static void hal_qtee_cancel(void *ctx) {
    struct hal_qtee_bridge_ctx *b = (struct hal_qtee_bridge_ctx *)ctx;
    b->cancel_calls++;
    if (b->sess != NULL && b->sess->state == RW_FP_F2_QSESS_TA_LOADED) {
        (void)rw_fp_f2_qtee_sess_close(b->sess);
    }
}

static const struct rw_bio_qsee_ops k_hal_qtee_bridge_ops = {
    .is_ta_loaded       = hal_qtee_is_loaded,
    .authenticate_local = hal_qtee_auth_local,
    .cancel             = hal_qtee_cancel,
};

static uint64_t f2_fuzz_rng(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static void test_wave14_bio_hal_qtee_50k_full_fuzz(void) {
    struct rw_fp_state fp_st;
    struct rw_fp_ring ring;
    struct mock_hw hw;
    struct rw_bio_hal hal;
    struct bk_rec log;
    struct rw_fp_f2_qtee_gate gate;
    struct redwood_fp_qtee_caps qcaps;
    struct rw_fp_f2_dma_pool pool;
    struct rw_fp_f2_qtee_session sess;
    struct mock_qtee_scm scm;
    struct hal_qtee_bridge_ctx bctx;
    struct redwood_fp_event ev;
    static uint8_t dma_ram[4u * 8192u];

    rw_fp_state_reset(&fp_st);
    rw_fp_ring_reset(&ring);
    memset(&hw, 0, sizeof(hw));
    hw.dbv = 0x0400u;
    memset(&log, 0, sizeof(log));
    memset(&scm, 0, sizeof(scm));
    rw_fp_f2_qtee_gate_init(&gate);

    struct rw_fp_hw_ops qops = k_hw_ops;
    qops.scm_is_call_avail = mock_scm_avail_both;
    rw_fp_probe_qtee_caps(&fp_st, &qops, NULL, &qcaps);
    assert(rw_fp_f2_qtee_gate_apply_caps(&gate, &qcaps, true) == RW_FP_F2_OK);
    assert(rw_fp_f2_dma_pool_init(&pool, &gate, 0x8A000000ULL, dma_ram, sizeof(dma_ram), 8192u) == RW_FP_F2_OK);
    rw_fp_f2_qtee_sess_init(&sess, &gate, &pool, &k_mock_scm_ops, &scm);

    memset(&bctx, 0, sizeof(bctx));
    bctx.sess = &sess;
    bctx.scm = &scm;
    rw_bio_hal_init(&hal, NULL, on_bk_evt, &log);
    rw_bio_hal_attach_qsee(&hal, &k_hal_qtee_bridge_ops, &bctx);

    uint64_t rng = 0xB10F2202650000ULL;
    uint64_t now_ms = 2000ULL;
    uint32_t sep_blocked = 0u, dos_aborts = 0u, path_blocked = 0u, dma_blocked = 0u;
    uint32_t matches = 0u, lockouts = 0u;

    /*
     * 50,000-step strict -fno-sanitize-recover=undefined ASan+UBSan coupled fuzz:
     * Bridges Phase F1 UFP/HBM + BiometricKit HAL + Boot-OFF QTEE Gate + Low-4GiB DMA Pool
     * + SHM_BRIDGE/SMCINVOKE goodixfp TA session + Apple Pay/SEP hard isolation!
     */
    for (uint32_t step = 0u; step < 50000u; step++) {
        uint64_t r = f2_fuzz_rng(&rng);
        now_ms += 15ULL + (r % 200ULL);
        uint32_t act = (uint32_t)((r >> 8) % 14u);

        scm.pending_cb_hops = ((r >> 16) % 29u == 0u) ? (RW_GF95_SMCINVOKE_MAX_CB_HOPS + 2u) : (uint32_t)((r >> 18) % 3u);
        scm.fail_create_next = ((r >> 22) % 31u == 0u);
        scm.fail_create_second = ((r >> 27) % 37u == 0u);
        scm.fail_exec_next = ((r >> 33) % 23u == 0u);
        scm.fail_cb_next = ((r >> 39) % 41u == 0u);

        switch (act) {
        case 0u: { /* Open QTEE session & load goodixfp TA (plus hostile path/DMA rejection checks) */
            if (((r >> 45) & 7u) == 0u) {
                assert(rw_fp_f2_qtee_sess_load_ta(&sess, "goodixfp", "/data/vendor/goodix/", 0ULL, 0u, 0u) != RW_FP_F2_OK);
                path_blocked++;
            } else if (((r >> 45) & 7u) == 1u) {
                assert(rw_fp_f2_qtee_sess_load_ta(&sess, "goodixfp", RW_GF95_TA_FW_DIR, 0x100000000ULL, 4096u, 0u) != RW_FP_F2_OK);
                dma_blocked++;
            } else {
                if (sess.state == RW_FP_F2_QSESS_CLOSED || sess.state == RW_FP_F2_QSESS_FAULTED) {
                    (void)rw_fp_f2_qtee_sess_open(&sess);
                }
                if (sess.state == RW_FP_F2_QSESS_LOADER_OPEN) {
                    (void)rw_fp_f2_qtee_sess_load_ta(&sess, RW_GF95_TA_NAME, RW_GF95_TA_FW_DIR, 0x8B000000ULL, 4096u, 0x3001u);
                }
            }
            break;
        }
        case 1u: case 2u: { /* HARD SECURITY REDLINE: Apple Pay / SEP / AppStore MUST NEVER invoke QTEE SMC */
            uint32_t before_exec = scm.exec_cnt;
            assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_APPLE_PAY) == RW_BIO_ERR_SEP_REQUIRED);
            assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_SEP_KEYCHAIN) == RW_BIO_ERR_SEP_REQUIRED);
            assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_APPSTORE_BUY) == RW_BIO_ERR_SEP_REQUIRED);
            assert(scm.exec_cnt == before_exec); /* ZERO QTEE traffic for SEP purposes! */
            sep_blocked += 3u;
            break;
        }
        case 3u: case 4u: case 5u: { /* Start or continue LOCAL_UNLOCK + UFP touch down/hold -> drives QTEE OP_MOD_CMD! */
            if (hal.locked_out && ((r >> 46) & 3u) == 0u) {
                rw_bio_hal_clear_lockout_after_passcode(&hal);
            }
            if (hal.active_purpose == RW_BIO_PURPOSE_FINGER_DETECT && ((r >> 43) & 1u) == 0u) {
                rw_bio_hal_cancel(&hal);
            }
            if (sess.state != RW_FP_F2_QSESS_TA_LOADED && ((r >> 44) & 1u) == 0u) {
                if (sess.state == RW_FP_F2_QSESS_CLOSED || sess.state == RW_FP_F2_QSESS_FAULTED) {
                    (void)rw_fp_f2_qtee_sess_open(&sess);
                }
                if (sess.state == RW_FP_F2_QSESS_LOADER_OPEN) {
                    (void)rw_fp_f2_qtee_sess_load_ta(&sess, RW_GF95_TA_NAME, RW_GF95_TA_FW_DIR, 0x8B000000ULL, 4096u, 0x3001u);
                }
            }
            bctx.next_match = ((r >> 48) & 1u) != 0u;
            bctx.next_id = 1u + (uint32_t)((r >> 49) % 4u);
            (void)rw_fp_power_ctrl(&fp_st, &ring, &k_hw_ops, &hw, true, now_ms, now_ms);
            (void)rw_fp_set_hbm_policy(&fp_st, true, 800u);
            hw.panel_off = false;
            if (hal.active_purpose != RW_BIO_PURPOSE_LOCAL_UNLOCK) {
                (void)rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_LOCAL_UNLOCK);
            }
            if (hal.active_purpose == RW_BIO_PURPOSE_LOCAL_UNLOCK) {
                if (fp_st.finger_state != RW_FP_FINGER_ABSENT) {
                    (void)rw_fp_on_touch(&fp_st, &ring, &k_hw_ops, &hw, 608u, 2024u, 52u, false, now_ms, now_ms);
                    while (rw_fp_ring_pop(&ring, &ev)) {
                        (void)rw_bio_hal_consume_fp_event(&hal, &ev);
                    }
                    now_ms += 10ULL;
                }
                (void)rw_fp_on_touch(&fp_st, &ring, &k_hw_ops, &hw, 608u, 2024u, 52u, true, now_ms, now_ms);
                now_ms += 95ULL;
                (void)rw_fp_poll_tick(&fp_st, &ring, &k_hw_ops, &hw, now_ms, now_ms);
                while (rw_fp_ring_pop(&ring, &ev)) {
                    uint32_t pre_match = hal.match_success_count;
                    uint32_t pre_abort = sess.cb_loop_aborts;
                    bool pre_lockout = hal.locked_out;
                    (void)rw_bio_hal_consume_fp_event(&hal, &ev);
                    if (hal.match_success_count > pre_match) matches++;
                    if (sess.cb_loop_aborts > pre_abort) dos_aborts++;
                    if (!pre_lockout && hal.locked_out) lockouts++;
                }
                (void)rw_fp_on_touch(&fp_st, &ring, &k_hw_ops, &hw, 608u, 2024u, 52u, false, now_ms + 10ULL, now_ms + 10ULL);
                while (rw_fp_ring_pop(&ring, &ev)) {
                    (void)rw_bio_hal_consume_fp_event(&hal, &ev);
                }
            }
            break;
        }
        case 6u: { /* Mid-flight gate disarm -> MUST fail-closed on command, then re-arm */
            rw_fp_f2_qtee_gate_disarm(&gate);
            uint8_t dummy[16] = {0}, dresp[32];
            uint32_t drl = 0u;
            assert(rw_fp_f2_qtee_sess_send_ta_cmd(&sess, dummy, sizeof(dummy), dresp, sizeof(dresp), &drl) == RW_FP_F2_ERR_DISABLED);
            assert(rw_fp_f2_qtee_gate_apply_caps(&gate, &qcaps, true) == RW_FP_F2_OK);
            break;
        }
        case 7u: { /* HAL cancel -> cleanly tears down active QTEE session */
            rw_bio_hal_cancel(&hal);
            break;
        }
        case 8u: { /* Explicit QTEE close */
            (void)rw_fp_f2_qtee_sess_close(&sess);
            break;
        }
        case 9u: { /* Explicit QTEE abort (simulating TA fault / DoS / crash) */
            rw_fp_f2_qtee_sess_abort(&sess);
            break;
        }
        case 10u: { /* Panel-off + anti-burn-in HBM shutoff */
            hw.panel_off = true;
            (void)rw_fp_poll_tick(&fp_st, &ring, &k_hw_ops, &hw, now_ms, now_ms);
            assert(!fp_st.hbm_active);
            break;
        }
        case 11u: { /* Writer release cleanup */
            rw_fp_release_writer_cleanup(&fp_st, &ring, &k_hw_ops, &hw, now_ms, now_ms);
            assert(!fp_st.hbm_active && fp_st.spi_clk_refcnt == 0u);
            break;
        }
        case 12u: { /* FINGER_DETECT non-QTEE path */
            if (rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_FINGER_DETECT) == RW_BIO_OK) {
                (void)rw_fp_on_touch(&fp_st, &ring, &k_hw_ops, &hw, 608u, 2024u, 48u, true, now_ms, now_ms);
                while (rw_fp_ring_pop(&ring, &ev)) {
                    (void)rw_bio_hal_consume_fp_event(&hal, &ev);
                }
                (void)rw_fp_on_touch(&fp_st, &ring, &k_hw_ops, &hw, 608u, 2024u, 48u, false, now_ms + 10ULL, now_ms + 10ULL);
                while (rw_fp_ring_pop(&ring, &ev)) {
                    (void)rw_bio_hal_consume_fp_event(&hal, &ev);
                }
                if (((r >> 47) & 1u) == 0u) {
                    rw_bio_hal_cancel(&hal);
                }
            }
            break;
        }
        default: { /* Power off -> must leave zero HBM & zero SPI clk */
            (void)rw_fp_power_ctrl(&fp_st, &ring, &k_hw_ops, &hw, false, now_ms, now_ms);
            assert(!fp_st.hbm_active && fp_st.spi_clk_refcnt == 0u);
            break;
        }
        }

        /* Strict per-step zero-leak, zero-lingering-biometric-RAM & SEP isolation proof */
        assert(pool.in_use_count <= pool.num_slots);
        assert(fp_st.spi_tz_exclusive);
        if (sess.state == RW_FP_F2_QSESS_CLOSED || sess.state == RW_FP_F2_QSESS_FAULTED) {
            assert(pool.in_use_count == 0u && scm.active_bridges == 0u);
            assert(sess.shm_created_count == sess.shm_deleted_count);
            assert(sess.loader_tzhandle == 0u && sess.ta_tzhandle == 0u);
        } else {
            assert(pool.in_use_count == 2u && scm.active_bridges == 2u);
        }
        if ((step % 500u) == 0u) {
            for (size_t i = 0; i < sizeof(dma_ram); i++) {
                assert(dma_ram[i] == 0u); /* zero biometric residue in DMA backing RAM */
            }
        }
    }

    assert(rw_fp_f2_qtee_sess_close(&sess) == RW_FP_F2_OK);
    assert(pool.in_use_count == 0u && scm.active_bridges == 0u && scm.create_cnt == scm.delete_cnt);
    rw_fp_f2_dma_pool_teardown(&pool);
    for (size_t i = 0; i < sizeof(dma_ram); i++) assert(dma_ram[i] == 0u);
    assert(sep_blocked >= 10000u && bctx.ta_calls >= 1000u && matches >= 300u);
    assert(dos_aborts >= 20u && path_blocked >= 100u && dma_blocked >= 100u && lockouts >= 5u);
    printf("WAVE14_HAL_QTEE_50K_FUZZ_PASS: steps=50000 ta_calls=%u matches=%u lockouts=%u dos_aborts=%u sep_blocked=%u path_blocked=%u dma_blocked=%u\n",
           bctx.ta_calls, matches, lockouts, dos_aborts, sep_blocked, path_blocked, dma_blocked);
}

int main(void) {
    test_boot_disabled_and_security_guards();
    test_enroll_hat_and_template_lifecycle();
    test_end_to_end_f1_f2_biometrickit_and_burnin();
    test_wave6_delmar_pipeline_and_qtee_abi();
    test_wave7_shm_bridge_and_smcinvoke_builder();
    test_wave10_qtee_session_pool_and_10k_fuzz();
    test_wave14_bio_hal_qtee_50k_full_fuzz();
    printf("FP_F2_HOST_TESTS_PASS\n");
    return 0;
}
"""


def pick_host_cc() -> str | None:
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc", "clang", "gcc"):
        if cand.startswith("/"):
            if Path(cand).is_file():
                return cand
            continue
        found = shutil.which(cand)
        if found:
            return found
    return None


def check_pure_lf() -> None:
    print("[1/6] Checking pure LF (CR=0) across Phase F2 & verifier owned files...")
    for p in (FP_H, FP_C, HAL_H, HAL_C, F2_H, F2_C, VERIFY_LIVE_PY, THIS_PY):
        assert p.is_file(), f"missing file: {p}"
        assert b"\r" not in p.read_bytes(), f"CR byte in {p}"
    print("  PASS: 8/8 files are pure LF (CR=0)")


def check_static_security() -> None:
    print("[2/6] Checking Phase F2 security & hardware boundary invariants...")
    src = F2_H.read_text(encoding="utf-8") + "\n" + F2_C.read_text(encoding="utf-8")
    nocmt = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
    nocmt = re.sub(r"//[^\n]*", " ", nocmt)
    for bad in ("0x88c000", "0x0088c000", "ml_io_unmap", "modemst1", "modemst2", "/dev/block/sdf", "0x1ee"):
        assert bad not in nocmt, f"forbidden token {bad} in redwood_fp_f2"
    assert "c->enabled = false;" in src
    assert "c->spi_tz_exclusive = true;" in src
    assert "gate->armed = false;" in src
    assert "RW_FP_F2_ERR_SEP_REQUIRED" in nocmt
    assert "RW_GF95_IOS_STORE_ROOT" in nocmt
    assert 'strncmp(path, "/data/", 6u) == 0' in nocmt
    print("  PASS: boot-default OFF (F2 + QTEE gate), AC_TZ SPI guard, iOS storage isolation, zero SEP/LUN5 bypass")


def check_asan_ubsan() -> dict[str, str]:
    print("[3/6] Running ASan + UBSan Phase F1+F2+SHM_BRIDGE/SMCINVOKE host unit tests...")
    e2e: dict[str, str] = {}
    cc = pick_host_cc()
    if cc is None:
        print("  SKIP (no host C compiler on this OS; run on xiaoxin)")
        return e2e
    with tempfile.TemporaryDirectory(prefix="fp_f2_host_") as td:
        h = Path(td) / "harness.c"
        exe = Path(td) / "fp_f2_test"
        h.write_text(C_HARNESS, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O2", "-g",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
            "-I", str(FP_H.parent),
            "-I", str(F2_H.parent),
            str(FP_C), str(HAL_C), str(F2_C), str(h), "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print("COMPILE STDERR:\n" + res.stderr)
            raise AssertionError(f"compile failed rc={res.returncode}")
        run = subprocess.run([str(exe)], capture_output=True, text=True)
        if run.returncode != 0 or "FP_F2_HOST_TESTS_PASS" not in run.stdout:
            print("STDOUT:\n" + run.stdout + "\nSTDERR:\n" + run.stderr)
            raise AssertionError(f"execution failed rc={run.returncode}")
        for line in run.stdout.splitlines():
            if line.startswith("E2E_QTEE_CAPS: "):
                e2e["qtee_caps"] = line.split("E2E_QTEE_CAPS: ", 1)[1].strip()
            elif line.startswith("E2E_FP_PROBE: "):
                e2e["fp_probe"] = line.split("E2E_FP_PROBE: ", 1)[1].strip()
            elif line.startswith("WAVE14_HAL_QTEE_50K_FUZZ_PASS: "):
                print("  " + line)
    print("  PASS: ASan+UBSan Phase F2 + SHM_BRIDGE/SMCINVOKE + BiometricKit integration 100% passed")
    return e2e


def check_verify_live_e2e(e2e: dict[str, str]) -> None:
    print("[4/6] Running verify_bio_gnss_live.py single + series soak + HTML/MD/XSS + C->Python E2E...")
    with tempfile.TemporaryDirectory(prefix="bio_gnss_w8_") as td:
        td_p = Path(td)
        html_single = td_p / "single.html"
        md_single = td_p / "single.md"
        r = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--offline-fixture", "all",
                "--report-html", str(html_single),
                "--report-md", str(md_single),
            ],
            capture_output=True,
            text=True,
        )
        assert r.returncode == 0, f"verify_bio_gnss_live offline-fixture all failed: {r.stdout}\n{r.stderr}"
        verdict = json.loads(r.stdout)
        assert verdict["verdict"] == "PASS" and verdict["checks_failed"] == 0 and verdict["readonly"] is True
        assert len(verdict["negative_guards"]) == 10 and all(v == "CAUGHT" for v in verdict["negative_guards"].values())
        assert verdict["negative_guards"]["tamper_bio_mode_off_polling"] == "CAUGHT"
        assert verdict["profiles"]["v58w13-live-baseline"]["verdict"] == "PASS"
        assert verdict["profiles"]["v58w14-live-baseline"]["verdict"] == "PASS"
        assert verdict["profiles"]["qtee-client-env-ok"]["verdict"] == "PASS"
        assert b"\r" not in html_single.read_bytes() and b"\r" not in md_single.read_bytes()

        # Wave 8: Multi-sample soak suite (--offline-fixture series-all) + offline HTML/MD reports
        html_series = td_p / "series.html"
        md_series = td_p / "series.md"
        rs = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--offline-fixture", "series-all",
                "--report-html", str(html_series),
                "--report-md", str(md_series),
            ],
            capture_output=True,
            text=True,
        )
        assert rs.returncode == 0, f"verify_bio_gnss_live series-all failed: {rs.stdout}\n{rs.stderr}"
        vs = json.loads(rs.stdout)
        assert vs["schema"] == "nx789j.bio_gnss.series.v1" and vs["verdict"] == "PASS"
        assert vs["checks_failed"] == 0 and vs["readonly"] is True
        assert len(vs["negative_guards"]) == 8 and all(v == "CAUGHT" for v in vs["negative_guards"].values())

        h_bytes = html_series.read_bytes()
        m_bytes = md_series.read_bytes()
        assert b"\r" not in h_bytes and b"\r" not in m_bytes, "CRLF detected in HTML/MD report"
        h_txt = h_bytes.decode("utf-8")
        assert "<svg " in h_txt and "<script" not in h_txt.lower()
        assert "http://" not in h_txt and "https://" not in h_txt, "External CDN/URL forbidden in offline HTML"

        # Explicit XSS escaping check via render_html_report
        import importlib.util
        spec = importlib.util.spec_from_file_location("verify_bio_gnss_live_mod", str(VERIFY_LIVE_PY))
        assert spec is not None and spec.loader is not None
        vmod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vmod)
        xss_html = vmod.render_html_report({
            "schema": "nx789j.bio_gnss.verify.v1",
            "verdict": "FAIL",
            "readonly": True,
            "profile": '<script>alert("p")</script>',
            "error": '<img src=x onerror="alert(1)">',
            "checks_passed": 0,
            "checks_failed": 1,
            "checks": [{"name": "xss_probe", "ok": False, "detail": '<script>alert("xss")</script>'}],
        })
        assert "<script>" not in xss_html and "&lt;script&gt;" in xss_html
        assert "<img " not in xss_html and "&lt;img " in xss_html
        assert "\r" not in xss_html

        if "qtee_caps" in e2e and "fp_probe" in e2e:
            base_gps = (
                "state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro "
                "loc=1(0:33,v2.0) cdfw=1 slim=1 dms_op=0 ro(tx=0x1f,resp=0x1f,ind=0x1f,off=0x0) "
                "supp=16B(ss=1) lock=none(1) opmode=standalone(4) nmea=0x1f "
                "orbits=262144/1024(valid=72h,xtra=0/0) assist(utc=0,pos=0) "
                "eng=off s2=0 rx={rx}/0 tx={tx}/0 fix=0/0 ttff=0ms areq=0 xto=0 "
                "pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=0/4,drop=0)"
            )
            stream = "\n".join([
                e2e["qtee_caps"],
                "fp_f2_optin: off (boot-default OFF; store=/private/var/hakios/goodix/ isolated; /data/vendor/goodix/ FORBIDDEN)",
                "ufp_lockout: strikes=0/5 locked=0 verifies=0 hbm_timeouts=0",
                e2e["qtee_caps"],
                e2e["fp_probe"],
                base_gps.format(rx=10, tx=10),
            ])
            r2 = subprocess.run(
                [sys.executable, str(VERIFY_LIVE_PY), "--stdin", "--expect-profile", "qtee-ready"],
                input=stream,
                capture_output=True,
                text=True,
            )
            assert r2.returncode == 0, f"C->Py E2E qtee-ready failed: {r2.stdout}\n{r2.stderr}"
            v2 = json.loads(r2.stdout)
            assert v2["verdict"] == "PASS" and v2["summary"]["qtee_f2_transport_ready"] is True

            # C->Python 3-sample JSON --series-file soak E2E
            series_samples = []
            for k in range(3):
                series_samples.append({
                    "probe_qtee": e2e["qtee_caps"],
                    "fp_f2_status": (
                        "fp_f2_optin: off (boot-default OFF; store=/private/var/hakios/goodix/ isolated; /data/vendor/goodix/ FORBIDDEN)\n"
                        f"ufp_lockout: strikes=0/5 locked=0 verifies={k} hbm_timeouts=0\n"
                        + e2e["qtee_caps"]
                    ),
                    "fp_probe": e2e["fp_probe"],
                    "gps_probe": base_gps.format(rx=10 + k * 2, tx=10 + k * 2),
                })
            sfile = td_p / "qtee_soak.json"
            sfile.write_text(json.dumps(series_samples), encoding="utf-8", newline="\n")
            r3 = subprocess.run(
                [
                    sys.executable, str(VERIFY_LIVE_PY),
                    "--series-file", str(sfile),
                    "--expect-series", "series-qtee-handoff",
                    "--interval-ms", "500",
                    "--report-html", str(td_p / "qtee_soak.html"),
                    "--report-md", str(td_p / "qtee_soak.md"),
                ],
                capture_output=True,
                text=True,
            )
            assert r3.returncode == 0, f"C->Py series-qtee-handoff failed: {r3.stdout}\n{r3.stderr}"
            v3 = json.loads(r3.stdout)
            assert v3["schema"] == "nx789j.bio_gnss.series.v1" and v3["verdict"] == "PASS"
            assert v3["summary"]["zero_spi_clk_leak"] is True and v3["summary"]["qtee_f2_transport_ready"] is True

        # Wave 9a: Readonly COM6 serial-log suite (--offline-fixture serial-all + --serial-log + --serial-log-stdin)
        html_ser = td_p / "serial.html"
        md_ser = td_p / "serial.md"
        r_ser = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--offline-fixture", "serial-all",
                "--report-html", str(html_ser),
                "--report-md", str(md_ser),
            ],
            capture_output=True,
            text=True,
        )
        assert r_ser.returncode == 0, f"verify_bio_gnss_live serial-all failed: {r_ser.stdout}\n{r_ser.stderr}"
        v_ser = json.loads(r_ser.stdout)
        assert v_ser["schema"] == "nx789j.bio_gnss.serial.v1" and v_ser["verdict"] == "PASS"
        assert v_ser["checks_failed"] == 0 and len(v_ser["negative_guards"]) == 6
        assert all(v == "CAUGHT" for v in v_ser["negative_guards"].values())
        assert b"\r" not in html_ser.read_bytes() and b"\r" not in md_ser.read_bytes()

        if "qtee_caps" in e2e and "fp_probe" in e2e:
            ansi_log = "\n".join([
                "\x1b[32m[0.900] mpss-m1:   rmtfs OPEN \"/boot/modem_fs1\" -> caller=2 (RAM shadow, zero LUN5)\x1b[0m",
                "[1.100] mpss-m1:   EFS LUN5 verify (post-boot): OK (rc=0)",
                "[2.005] /dev/redwood-fp ready",
                "[2.006] /dev/redwood-gps ready",
                "[4.100] [redwood-gnssd] running (op_mode=4, interval=1000ms, sim=1, imu_fd=4, loc=1)",
                "[4.200] fp_f2_optin: off (boot-default OFF; store=/private/var/hakios/goodix/ isolated; /data/vendor/goodix/ FORBIDDEN)",
                e2e["fp_probe"],
                e2e["qtee_caps"],
            ]) + "\n"
            slog_file = td_p / "com6_boot.log"
            slog_file.write_text(ansi_log, encoding="utf-8", newline="\n")
            r_sf = subprocess.run(
                [sys.executable, str(VERIFY_LIVE_PY), "--serial-log", str(slog_file), "--expect-serial", "serial-clean-boot"],
                capture_output=True,
                text=True,
            )
            assert r_sf.returncode == 0 and json.loads(r_sf.stdout)["verdict"] == "PASS"

        # Wave 9b + 12: Deterministic REAL scripts/host/hot.py protocol mock (sysctl raw NUL + run [exit=0])
        cmd_log = td_p / "mock_hot_cmds.log"
        counter_file = td_p / "mock_hot_cnt.txt"
        mock_qtee = e2e.get(
            "qtee_caps",
            "QTEE_CAPS: probed=1 smcinvoke(0x32000600)=1 shm_bridge(0x02000c1e)=1 "
            "apploader_uid=0x7a dma_max=0xffffffff spi_clk(ref=0,en=0,dis=0) sep_apple_pay=0 probe(m=1,rc=-2)",
        )
        mock_fp = e2e.get(
            "fp_probe",
            "phase=F1 model=goodix_optical spi_boundary=tz_exclusive(qup=3,hz=4800000) "
            "qsee_ta=goodixfp.mdt(14629056B) sep_apple_pay=0 gpios(pwr=214,rst=78,irq=99) "
            "ufp=(608,2024,r=120) pwr=off finger=absent "
            "hbm(en=0,act=0,dbv=0x3ff,max=800ms,on=0,to=0) irq(low=0,cnt=0) "
            "rst=0 down=0 hold=0 tz_denied=0 qtee(probed=1,smc=1,shm=1) spi_clk=0/0 qtee_probe=(m=1,rc=-2)",
        )
        mock_hot = td_p / "mock_hot.py"
        mock_hot.write_text(
            "import json, sys\n"
            "from pathlib import Path\n"
            f"CMD_LOG = Path({str(cmd_log)!r})\n"
            f"CNT_F = Path({str(counter_file)!r})\n"
            "args = sys.argv[1:]\n"
            "assert args[0] == '--port' and args[2] in ('sysctl', 'run'), f'non-real hot.py args: {args}'\n"
            "sub = args[2]\n"
            "rest = args[3:]\n"
            "with CMD_LOG.open('a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps([sub] + rest) + '\\n')\n"
            "step = int(CNT_F.read_text()) if CNT_F.exists() else 0\n"
            "if sub == 'run' and rest == ['/redwood/bin/redwood_bio_ctl', 'probe-qtee']:\n"
            "    step += 1\n"
            "    CNT_F.write_text(str(step))\n"
            f"    print({mock_qtee!r})\n"
            "    print('[exit=0]')\n"
            "elif sub == 'run' and rest == ['/redwood/bin/redwood_bio_ctl', 'fp-f2-status']:\n"
            "    print('fp_f2_optin: off (boot-default OFF; store=/private/var/hakios/goodix/ isolated; /data/vendor/goodix/ FORBIDDEN)')\n"
            "    print(f'ufp_lockout: strikes=0/5 locked=0 verifies={step} hbm_timeouts=0')\n"
            f"    print({mock_qtee!r})\n"
            "    print('[exit=0]')\n"
            "elif sub == 'sysctl' and rest == ['hw.nx789j_gps_probe']:\n"
            "    payload = (\n"
            "        f'state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro '\n"
            "        f'loc=1(0:33,v2.0) cdfw=1 slim=1 dms_op=0 ro(tx=0x1f,resp=0x1f,ind=0x1f,off=0x0) '\n"
            "        f'supp=16B(ss=1) lock=none(1) opmode=standalone(4) nmea=0x1f '\n"
            "        f'orbits=262144/1024(valid=72h,xtra=0/0) assist(utc=0,pos=0) '\n"
            "        f'eng=off s2=0 rx={10 + step * 2}/0 tx={10 + step * 2}/0 fix=0/0 ttff=0ms areq=0 xto=0 '\n"
            "        f'pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=1/4,drop=0)'\n"
            "    ).encode('utf-8')\n"
            "    sys.stdout.buffer.write(b'status=0: ' + payload + b'\\x00\\n')\n"
            "elif sub == 'sysctl' and rest == ['hw.nx789j_fp_probe']:\n"
            f"    sys.stdout.buffer.write(b'status=0: ' + {mock_fp!r}.encode('utf-8') + b'\\x00\\n')\n"
            "elif sub == 'run' and len(rest) == 3 and rest[0] == '/var/jb/usr/bin/sh' and rest[1] == '-c' and '--diag-ro' in rest[2]:\n"
            "    if step != 2:\n"
            "        print('GNSSD_RO_DIAG: loc_found=1 stage2=0 lun5_touched=0 fix_cnt=0 '\n"
            "              'duty_active=(1000ms,acc=3) duty_indoor_lp=(5000ms,acc=1) '\n"
            "              'poll_ms=(idle=1000,move=200,zupt=500,lp=1000) ekf_zupt_ok=1 ekf_cov_floor_ok=1 '\n"
            "              'ekf_canyon_ok=1 ekf_tunnel_ok=1 canyon_scale=0.60/2.15 tunnel_max_step=4.80m')\n"
            "    print('[exit=0]')\n"
            "else:\n"
            "    sys.exit(99)\n",
            encoding="utf-8",
            newline="\n",
        )

        r_c7s = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7",
                "--com7-series", "3",
                "--interval-ms", "100",
                "--hot-py", str(mock_hot),
                "--expect-series", "series-qtee-handoff",
                "--report-html", str(td_p / "com7_soak.html"),
                "--report-md", str(td_p / "com7_soak.md"),
            ],
            capture_output=True,
            text=True,
        )
        assert r_c7s.returncode == 0, f"mock --com7-series failed: {r_c7s.stdout}\n{r_c7s.stderr}"
        v_c7s = json.loads(r_c7s.stdout)
        assert v_c7s["schema"] == "nx789j.bio_gnss.series.v1" and v_c7s["verdict"] == "PASS"
        assert v_c7s["sample_count"] == 3 and v_c7s["summary"]["zero_spi_clk_leak"] is True
        exec_argvs = [json.loads(ln) for ln in cmd_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(exec_argvs) == 15, f"expected 3*5=15 real hot.py readonly calls, got {len(exec_argvs)}"
        for ea in exec_argvs:
            vmod._assert_readonly_hot_argv(ea)

        # Write-command refusal guard: 12 shell strings + 10 real hot.py write argvs + bad ports MUST raise BEFORE subprocess
        forbidden_cmds = (
            "sysctl -w hw.nx789j_gps_ctrl=1",
            "redwood_bio_ctl enroll-face",
            "redwood_bio_ctl clear-face",
            "redwood_bio_ctl unlock-face",
            "redwood_bio_ctl unlock-ufp",
            "redwood_bio_ctl mode face",
            "redwood_bio_ctl lockscreen on",
            "redwood_bio_ctl anisette local",
            "dd if=/dev/zero of=/dev/block/sdf bs=4096 count=1",
            "touch /data/vendor/goodix/evil",
            "devmem 0x88c000",
            "echo 1 > /tmp/tamper",
        )
        before_cnt = len(exec_argvs)
        for bad_cmd in forbidden_cmds:
            refused = False
            try:
                vmod._run_readonly_com7_cmd(mock_hot, "COM7", bad_cmd, 5)
            except RuntimeError:
                refused = True
            assert refused, f"write command was NOT refused: {bad_cmd}"

        forbidden_hot_argvs = (
            ("sysctl", "hw.nx789j_gps_probe", "1"),
            ("sysctl", "hw.nx789j_gps_ctrl=1"),
            ("sysctl", "hw.nx789j_fp_ctrl"),
            ("push", "/tmp/a", "/redwood/bin/redwood_bio_ctl"),
            ("respring",),
            ("revert", "/redwood/bin/redwood_bio_ctl"),
            ("tunnel", "2222", "22"),
            ("run", "/redwood/bin/redwood_bio_ctl", "enroll-face"),
            ("run", "/var/jb/usr/bin/sh", "-c", "dd if=/dev/zero of=/dev/block/sdf"),
            ("exec", "sysctl -n hw.nx789j_gps_probe"),
        )
        for bad_argv in forbidden_hot_argvs:
            refused = False
            try:
                vmod._run_readonly_hot_argv(mock_hot, "COM7", bad_argv, 5)
            except RuntimeError:
                refused = True
            assert refused, f"hot.py write argv was NOT refused: {bad_argv}"

        for bad_port in ("COM7; rm -rf /", "../etc/passwd", "COM0", ""):
            refused = False
            try:
                vmod._run_readonly_hot_argv(mock_hot, bad_port, ("sysctl", "hw.nx789j_gps_probe"), 5)
            except ValueError:
                refused = True
            assert refused, f"invalid serial port was NOT refused: {bad_port!r}"

        after_cnt = len([ln for ln in cmd_log.read_text(encoding="utf-8").splitlines() if ln.strip()])
        assert after_cnt == before_cnt, "refused write command must NEVER spawn hot.py!"

        # Wave 11: --offline-fixture diff-all + --compare BASE CUR (PASS=RC0, REGRESS=RC2) + HTML/MD XSS
        diff_html = td_p / "diff_all.html"
        diff_md = td_p / "diff_all.md"
        r_diff_all = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--offline-fixture", "diff-all",
                "--report-html", str(diff_html),
                "--report-md", str(diff_md),
            ],
            capture_output=True,
            text=True,
        )
        assert r_diff_all.returncode == 0, f"diff-all failed: {r_diff_all.stdout}\n{r_diff_all.stderr}"
        v_diff = json.loads(r_diff_all.stdout)
        assert v_diff["schema"] == "nx789j.bio_gnss.diff.v1" and v_diff["verdict"] == "PASS"
        assert v_diff["checks_failed"] == 0 and len(v_diff["negative_guards"]) == 7
        assert all(v == "CAUGHT" for v in v_diff["negative_guards"].values())
        assert v_diff["profiles"]["diff-v58w6-to-v58w7-live"]["improvements"] >= 1
        assert v_diff["profiles"]["diff-v58w7-to-v58w9-live"]["verdict"] == "PASS"
        assert v_diff["profiles"]["diff-v58w9-live-to-v58w10-live"]["improvements"] >= 1
        assert v_diff["profiles"]["diff-v58w10-live-to-v58w11-live"]["verdict"] == "PASS"
        assert v_diff["profiles"]["diff-v58w11-live-to-v58w13-live"]["verdict"] == "PASS"
        assert v_diff["profiles"]["diff-v58w13-live-to-v58w14-live"]["verdict"] == "PASS"
        assert v_diff["profiles"]["diff-v58w13-live-to-v58w14-live"]["improvements"] >= 1
        assert v_diff["profiles"]["diff-v58w13-live-to-w14-client-env"]["verdict"] == "PASS"
        assert v_diff["profiles"]["diff-v58w13-live-to-w14-client-env"]["improvements"] >= 1
        assert v_diff["profiles"]["diff-v58w9-live-to-v58w10-target"]["improvements"] >= 1
        d_html_txt = diff_html.read_text(encoding="utf-8")
        d_md_txt = diff_md.read_text(encoding="utf-8")
        assert "<svg " in d_html_txt and "<script" not in d_html_txt.lower()
        assert "http://" not in d_html_txt and "https://" not in d_html_txt
        assert "\r" not in d_html_txt and "\r" not in d_md_txt

        # Real file-to-file --compare BASE CUR (PASS -> RC=0; safety regression -> RC=2; XSS escaped)
        base_f = td_p / "base_fix.json"
        cur_ok_f = td_p / "cur_ok.json"
        cur_bad_f = td_p / "cur_lun5_bad.json"
        xss_name_f = td_p / "cur_<script>alert(1)</script>.json"
        r_b = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "gps-fix", "--json-out", str(base_f)],
            capture_output=True, text=True,
        )
        assert r_b.returncode == 0
        cur_ok_obj = json.loads(base_f.read_text(encoding="utf-8"))
        cur_ok_obj["parsed"]["gps_probe"]["ttff_ms"] = 2400
        cur_ok_f.write_text(json.dumps(cur_ok_obj, indent=2) + "\n", encoding="utf-8", newline="\n")

        cmp_ok_html = td_p / "cmp_ok.html"
        cmp_ok_md = td_p / "cmp_ok.md"
        r_cmp_ok = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--compare", str(base_f), str(cur_ok_f),
                "--report-html", str(cmp_ok_html),
                "--report-md", str(cmp_ok_md),
            ],
            capture_output=True, text=True,
        )
        assert r_cmp_ok.returncode == 0, f"--compare PASS failed: {r_cmp_ok.stdout}\n{r_cmp_ok.stderr}"
        v_cmp_ok = json.loads(r_cmp_ok.stdout)
        assert v_cmp_ok["verdict"] == "PASS" and v_cmp_ok["summary"]["improvement_count"] >= 1

        cur_bad_obj = json.loads(base_f.read_text(encoding="utf-8"))
        cur_bad_obj["verdict"] = "FAIL"
        cur_bad_obj["checks_failed"] = 1
        cur_bad_obj["summary"]["lun5_safe"] = False
        cur_bad_f.write_text(json.dumps(cur_bad_obj, indent=2) + "\n", encoding="utf-8", newline="\n")
        cmp_bad_html = td_p / "cmp_bad.html"
        r_cmp_bad = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--compare", str(base_f), str(cur_bad_f),
                "--report-html", str(cmp_bad_html),
            ],
            capture_output=True, text=True,
        )
        assert r_cmp_bad.returncode == 2, f"--compare regression MUST exit RC=2, got {r_cmp_bad.returncode}"
        v_cmp_bad = json.loads(r_cmp_bad.stdout)
        assert v_cmp_bad["verdict"] == "FAIL" and v_cmp_bad["summary"]["safety_regression_count"] >= 1

        # XSS check on compare_reports labels & --compare mutual exclusion with --com7
        xss_diff = vmod.compare_reports(
            json.loads(base_f.read_text(encoding="utf-8")),
            cur_bad_obj,
            base_label="<script>xss_base()</script>",
            cur_label='"><img src=x onerror=alert(1)>',
        )
        xss_html = vmod.render_html_report(xss_diff)
        assert "<script>xss_base()" not in xss_html and "<img src=x" not in xss_html
        assert "&lt;script&gt;xss_base()" in xss_html

        r_mutex = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--compare", str(base_f), str(cur_ok_f), "--com7", "COM7"],
            capture_output=True, text=True,
        )
        assert r_mutex.returncode == 2, f"--compare + --com7 must be rejected, got {r_mutex.returncode}"
        _ = xss_name_f

        # Wave 14: Deterministic transient COM7 serial-busy retry backoff test (--com7-retries)
        busy_cnt_f = td_p / "busy_attempts.txt"
        mock_busy_hot = td_p / "mock_busy_hot.py"
        mock_busy_hot.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            f"CNT = Path({str(busy_cnt_f)!r})\n"
            "args = sys.argv[1:]\n"
            "sub = args[2]\n"
            "rest = args[3:]\n"
            "if sub == 'run' and rest == ['/redwood/bin/redwood_bio_ctl', 'probe-qtee']:\n"
            "    n = int(CNT.read_text()) if CNT.exists() else 0\n"
            "    n += 1\n"
            "    CNT.write_text(str(n))\n"
            "    if n <= 2:\n"
            "        sys.stderr.write('PermissionError: COM7 busy (Access is denied)\\n')\n"
            "        sys.exit(1)\n"
            f"    print({mock_qtee!r})\n"
            "    print('[exit=0]')\n"
            "elif sub == 'run' and rest == ['/redwood/bin/redwood_bio_ctl', 'fp-f2-status']:\n"
            "    print('fp_f2_optin: off (boot-default OFF; store=/private/var/hakios/goodix/ isolated; /data/vendor/goodix/ FORBIDDEN)')\n"
            "    print('ufp_lockout: strikes=0/5 locked=0 verifies=1 hbm_timeouts=0')\n"
            f"    print({mock_qtee!r})\n"
            "    print('[exit=0]')\n"
            "elif sub == 'sysctl' and rest == ['hw.nx789j_gps_probe']:\n"
            "    payload = (\n"
            "        'state=ro_ok_online subsys=mpss(bound) lun5_touched=0 efs=ram_shadow_ro '\n"
            "        'loc=1(0:33,v2.0) cdfw=1 slim=1 dms_op=0 ro(tx=0x1f,resp=0x1f,ind=0x1f,off=0x0) '\n"
            "        'supp=16B(ss=1) lock=none(1) opmode=standalone(4) nmea=0x1f '\n"
            "        'orbits=262144/1024(valid=72h,xtra=0/0) assist(utc=0,pos=0) '\n"
            "        'eng=off s2=0 rx=12/0 tx=12/0 fix=0/0 ttff=0ms areq=0 xto=0 '\n"
            "        'pos=(0,0,u=0mm,alt=0mm) sv=(0/0,snr=0mdb) duty=(1000ms,acc=3) ring(r=1/4,drop=0)'\n"
            "    ).encode('utf-8')\n"
            "    sys.stdout.buffer.write(b'status=0: ' + payload + b'\\x00\\n')\n"
            "elif sub == 'sysctl' and rest == ['hw.nx789j_fp_probe']:\n"
            f"    sys.stdout.buffer.write(b'status=0: ' + {mock_fp!r}.encode('utf-8') + b'\\x00\\n')\n"
            "else:\n"
            "    print('[exit=0]')\n",
            encoding="utf-8",
            newline="\n",
        )
        # retries=0 fails cleanly on first busy error with RC=2
        r_no_ret = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7", "--hot-py", str(mock_busy_hot),
                "--com7-retries", "0", "--com7-retry-delay-ms", "0",
            ],
            capture_output=True, text=True,
        )
        assert r_no_ret.returncode == 2 and json.loads(r_no_ret.stdout)["verdict"] == "FAIL"
        # Reset counter: retries=2 recovers on 3rd attempt and reports com7_retries_used == 2
        busy_cnt_f.unlink()
        r_ret = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--com7", "COM7", "--hot-py", str(mock_busy_hot),
                "--com7-retries", "2", "--com7-retry-delay-ms", "0",
            ],
            capture_output=True, text=True,
        )
        assert r_ret.returncode == 0, f"--com7-retries recovery failed: {r_ret.stdout}\n{r_ret.stderr}"
        v_ret = json.loads(r_ret.stdout)
        assert v_ret["verdict"] == "PASS" and v_ret["com7_retries_used"] == 2
        # Out-of-range retry/delay CLI arguments MUST fail-closed with RC=2
        for bad_cli in (
            ["--com7-retries", "-1", "--offline-fixture", "all"],
            ["--com7-retries", "6", "--offline-fixture", "all"],
            ["--com7-retry-delay-ms", "-1", "--offline-fixture", "all"],
            ["--com7-retry-delay-ms", "10001", "--offline-fixture", "all"],
        ):
            r_bad_cli = subprocess.run([sys.executable, str(VERIFY_LIVE_PY)] + bad_cli, capture_output=True, text=True)
            assert r_bad_cli.returncode == 2, f"Expected RC=2 for {bad_cli}, got {r_bad_cli.returncode}"
        # Refused write argv with retries=2 MUST still refuse before spawning hot.py
        before_retry_refuse = len([ln for ln in cmd_log.read_text(encoding="utf-8").splitlines() if ln.strip()])
        refused_with_retry = False
        try:
            vmod._run_readonly_hot_argv(
                mock_hot, "COM7", ("run", "/redwood/bin/redwood_bio_ctl", "enroll-face"), 5, retries=2, retry_delay_ms=0
            )
        except RuntimeError:
            refused_with_retry = True
        assert refused_with_retry
        after_retry_refuse = len([ln for ln in cmd_log.read_text(encoding="utf-8").splitlines() if ln.strip()])
        assert after_retry_refuse == before_retry_refuse, "refused write argv retried or spawned hot.py!"

        # Wave 15, 17 & 18: --offline-fixture bundle-all (5 clean bundles x 8 checks + 8 tamper guards = 48/0)
        b_html = td_p / "bundle_all.html"
        b_md = td_p / "bundle_all.md"
        r_ba = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--offline-fixture", "bundle-all",
                "--report-html", str(b_html),
                "--report-md", str(b_md),
            ],
            capture_output=True, text=True,
        )
        assert r_ba.returncode == 0, f"bundle-all failed: {r_ba.stdout}\n{r_ba.stderr}"
        v_ba = json.loads(r_ba.stdout)
        assert v_ba["schema"] == "nx789j.bio_gnss.bundle_verify.v1" and v_ba["verdict"] == "PASS"
        assert v_ba["checks_passed"] == 48 and v_ba["checks_failed"] == 0
        assert len(v_ba["negative_guards"]) == 8 and all(v == "CAUGHT" for v in v_ba["negative_guards"].values())
        bh_txt = b_html.read_text(encoding="utf-8")
        assert "\r" not in bh_txt and "\r" not in b_md.read_text(encoding="utf-8")
        assert "<script" not in bh_txt.lower() and "http://" not in bh_txt and "https://" not in bh_txt

        # Real CLI export & strictly read-only verify across all 5 report schemas (incl. trend + CSV)
        tree_root = td_p / "signed_tree"
        for bmode, bsub in (
            ("all", "single"),
            ("series-all", "series"),
            ("serial-all", "serial"),
            ("diff-all", "diff"),
            ("trend-all", "trend"),
        ):
            bdir = tree_root / bsub
            r_exp = subprocess.run(
                [
                    sys.executable, str(VERIFY_LIVE_PY),
                    "--offline-fixture", bmode,
                    "--export-bundle", str(bdir),
                    "--wave-name", f"v58-w17-{bsub}",
                ],
                capture_output=True, text=True,
            )
            assert r_exp.returncode == 0, f"--export-bundle {bmode} failed: {r_exp.stdout}\n{r_exp.stderr}"
            before_files = {p.name: p.read_bytes() for p in sorted(bdir.iterdir())}
            exp_names = [
                "SHA256SUMS.txt",
                "bio_gnss_report.html",
                "bio_gnss_report.md",
                "bio_gnss_verdict.json",
                "bundle_manifest.json",
            ]
            if bmode == "trend-all":
                exp_names.insert(3, "bio_gnss_trend.csv")
            assert sorted(before_files.keys()) == sorted(exp_names), f"unexpected files for {bmode}: {sorted(before_files.keys())}"
            r_ver = subprocess.run(
                [
                    sys.executable, str(VERIFY_LIVE_PY),
                    "--verify-bundle", str(bdir),
                    "--require-pass",
                    "--report-html", str(td_p / f"ver_{bsub}.html"),
                    "--report-md", str(td_p / f"ver_{bsub}.md"),
                ],
                capture_output=True, text=True,
            )
            assert r_ver.returncode == 0, f"--verify-bundle {bsub} failed: {r_ver.stdout}\n{r_ver.stderr}"
            v_ver = json.loads(r_ver.stdout)
            assert v_ver["schema"] == "nx789j.bio_gnss.bundle_verify.v1" and v_ver["checks_passed"] == 8 and v_ver["checks_failed"] == 0
            after_files = {p.name: p.read_bytes() for p in sorted(bdir.iterdir())}
            assert after_files == before_files, "--verify-bundle mutated bundle_dir!"

        # Single serial verdict signed bundle export (regression guard for SERIAL_SCHEMA summary audit)
        b_ser_single = td_p / "single_serial_bundle"
        r_ss = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--offline-fixture", "serial-indoor-outdoor",
                "--export-bundle", str(b_ser_single),
                "--wave-name", "v58-w17-serial-single",
            ],
            capture_output=True, text=True,
        )
        assert r_ss.returncode == 0
        r_ss_ver = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(b_ser_single), "--require-pass"],
            capture_output=True, text=True,
        )
        assert r_ss_ver.returncode == 0 and json.loads(r_ss_ver.stdout)["verdict"] == "PASS"

        # 7 independent real CLI tamper detections (all MUST return RC=2)
        src_clean = tree_root / "single"

        t_1b = td_p / "cli_tamper_1byte"
        shutil.copytree(src_clean, t_1b)
        p_1b = t_1b / "bio_gnss_verdict.json"
        b_1b = bytearray(p_1b.read_bytes())
        b_1b[3] ^= 0x01
        p_1b.write_bytes(bytes(b_1b))
        r_t1 = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(t_1b)], capture_output=True, text=True)
        assert r_t1.returncode == 2 and json.loads(r_t1.stdout)["verdict"] == "FAIL"

        t_rogue = td_p / "cli_tamper_rogue"
        shutil.copytree(src_clean, t_rogue)
        (t_rogue / "injected.txt").write_text("rogue\n", encoding="utf-8", newline="\n")
        r_t2 = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(t_rogue)], capture_output=True, text=True)
        assert r_t2.returncode == 2 and json.loads(r_t2.stdout)["verdict"] == "FAIL"

        t_crlf = td_p / "cli_tamper_crlf"
        shutil.copytree(src_clean, t_crlf)
        (t_crlf / "bio_gnss_report.md").write_bytes((t_crlf / "bio_gnss_report.md").read_bytes().replace(b"\n", b"\r\n"))
        vmod._resign_bundle_for_negative_test(t_crlf)
        r_t3 = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(t_crlf)], capture_output=True, text=True)
        assert r_t3.returncode == 2 and json.loads(r_t3.stdout)["verdict"] == "FAIL"

        t_xss = td_p / "cli_tamper_xss"
        shutil.copytree(src_clean, t_xss)
        (t_xss / "bio_gnss_report.html").write_bytes(
            (t_xss / "bio_gnss_report.html").read_bytes().replace(b"</body>", b"<script>alert(1)</script></body>")
        )
        vmod._resign_bundle_for_negative_test(t_xss)
        r_t4 = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(t_xss)], capture_output=True, text=True)
        assert r_t4.returncode == 2 and json.loads(r_t4.stdout)["verdict"] == "FAIL"

        t_fail_req = td_p / "cli_tamper_fail_req"
        fx_bs = vmod._make_fixture("boot-safe")
        v_miss = vmod.verify_capture(
            fx_bs["probe_qtee"], fx_bs["fp_f2_status"], fx_bs["gps_probe"],
            fx_bs["fp_probe"], fx_bs["gnssd_diag"], expect_profile="gps-fix",
        )
        vmod.export_signed_bundle(v_miss, t_fail_req, wave_name="v58-w15-neg-fail")
        r_t5_ok = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(t_fail_req)], capture_output=True, text=True)
        assert r_t5_ok.returncode == 0
        r_t5_fail = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(t_fail_req), "--require-pass"], capture_output=True, text=True)
        assert r_t5_fail.returncode == 2 and json.loads(r_t5_fail.stdout)["verdict"] == "FAIL"

        r_t6_missing = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(td_p / "does_not_exist")], capture_output=True, text=True)
        assert r_t6_missing.returncode == 2 and json.loads(r_t6_missing.stdout)["verdict"] == "FAIL"

        t_csv_1b = td_p / "cli_tamper_trend_csv_1byte"
        shutil.copytree(tree_root / "trend", t_csv_1b)
        p_csv = t_csv_1b / "bio_gnss_trend.csv"
        b_csv = bytearray(p_csv.read_bytes())
        b_csv[-2] ^= 0x01
        p_csv.write_bytes(bytes(b_csv))
        r_t7 = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(t_csv_1b)], capture_output=True, text=True)
        assert r_t7.returncode == 2 and json.loads(r_t7.stdout)["verdict"] == "FAIL"

        # CLI Tamper 8 (Wave 18): Re-signed forged bio_gnss_trend.csv diverging from bio_gnss_verdict.json
        t_csv_forged = td_p / "cli_tamper_resigned_trend_csv_json_mismatch"
        shutil.copytree(tree_root / "trend", t_csv_forged)
        p_csv8 = t_csv_forged / "bio_gnss_trend.csv"
        txt_csv8 = p_csv8.read_text(encoding="utf-8")
        assert ",IMPROVED," in txt_csv8
        p_csv8.write_text(txt_csv8.replace(",IMPROVED,", ",STABLE,", 1), encoding="utf-8", newline="\n")
        vmod._resign_bundle_for_negative_test(t_csv_forged)
        r_t8 = subprocess.run([sys.executable, str(VERIFY_LIVE_PY), "--verify-bundle", str(t_csv_forged)], capture_output=True, text=True)
        v_t8 = json.loads(r_t8.stdout)
        assert r_t8.returncode == 2 and v_t8["verdict"] == "FAIL"
        assert any("trend_csv_matches_verdict_json" in f for f in v_t8["failures"])

        # Wave 17-20: --offline-fixture trend-all (8-wave chain + 9 guards + RFC-4180 CSV formula defense)
        tr_html = td_p / "trend_all.html"
        tr_md = td_p / "trend_all.md"
        tr_csv = td_p / "trend_all.csv"
        r_tr = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--offline-fixture", "trend-all",
                "--report-html", str(tr_html),
                "--report-md", str(tr_md),
                "--csv-out", str(tr_csv),
            ],
            capture_output=True, text=True,
        )
        assert r_tr.returncode == 0, f"trend-all failed: {r_tr.stdout}\n{r_tr.stderr}"
        v_tr = json.loads(r_tr.stdout)
        assert v_tr["schema"] == "nx789j.bio_gnss.trend.v1" and v_tr["verdict"] == "PASS" and v_tr["overall_pass"] is True
        assert v_tr["wave_count"] == 8 and v_tr["checks_failed"] == 0 and v_tr["lun5_touched"] is False
        assert len(v_tr["negative_guards"]) == 9 and all(v == "CAUGHT" for v in v_tr["negative_guards"].values())
        tr_h_txt = tr_html.read_text(encoding="utf-8")
        assert "\r" not in tr_h_txt and "\r" not in tr_md.read_text(encoding="utf-8") and "\r" not in tr_csv.read_text(encoding="utf-8")
        assert "<svg " in tr_h_txt and "<script" not in tr_h_txt.lower() and "http://" not in tr_h_txt and "https://" not in tr_h_txt
        csv_lines = tr_csv.read_text(encoding="utf-8").splitlines()
        assert len(csv_lines) == 9 and csv_lines[0].startswith("wave,schema,verdict,trend_status,")
        # Direct RFC-4180 formula-injection defense check (=, +, -, @, leading tab/space)
        for bad_cell in ("=1+1", "+cmd", "-2+3", "@SUM(A1)", "\t=HYPERLINK()", "  =evil"):
            san = vmod._sanitize_csv_cell(bad_cell)
            assert isinstance(san, str) and san.startswith("'"), f"unsanitized CSV cell: {bad_cell!r} -> {san!r}"
        assert vmod._sanitize_csv_cell("v58-wave14-live") == "v58-wave14-live"
        assert vmod._sanitize_csv_cell(-1) == -1

        # Real CLI --trend & --trend-dir natural-order wave sorting (`wave6 < wave7 < wave9 < wave10`)
        tdir_flat = td_p / "trend_waves_flat"
        tdir_flat.mkdir()
        tdir_bundles = td_p / "trend_waves_bundles"
        tdir_bundles.mkdir()
        wave_specs = (
            ("v58-wave6", "v58w6-live-baseline"),
            ("v58-wave7", "v58w7-live-baseline"),
            ("v58-wave9", "v58w9-target-online"),
            ("v58-wave10", "gps-fix"),
        )
        wave_json_paths: dict[str, Path] = {}
        for wlbl, wprof in wave_specs:
            jpath = tdir_flat / f"{wlbl}.json"
            bpath = tdir_bundles / wlbl
            r_w = subprocess.run(
                [
                    sys.executable, str(VERIFY_LIVE_PY),
                    "--offline-fixture", wprof,
                    "--json-out", str(jpath),
                    "--export-bundle", str(bpath),
                    "--wave-name", wlbl,
                ],
                capture_output=True, text=True,
            )
            assert r_w.returncode == 0
            wave_json_paths[wlbl] = jpath

        # Direct --trend with mixed LABEL=JSON and signed bundle directory
        tr_cli_csv = td_p / "trend_cli.csv"
        r_tcli = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--trend",
                f"w6={wave_json_paths['v58-wave6']}",
                str(tdir_bundles / "v58-wave7"),
                f"w9={wave_json_paths['v58-wave9']}",
                str(tdir_bundles / "v58-wave10"),
                "--csv-out", str(tr_cli_csv),
            ],
            capture_output=True, text=True,
        )
        assert r_tcli.returncode == 0, f"--trend CLI failed: {r_tcli.stdout}\n{r_tcli.stderr}"
        v_tcli = json.loads(r_tcli.stdout)
        assert v_tcli["verdict"] == "PASS" and v_tcli["summary"]["trend_outcome"] == "IMPROVED"
        assert [r["wave"] for r in v_tcli["rows"]] == ["w6", "v58-wave7", "w9", "v58-wave10"]
        assert b"\r" not in tr_cli_csv.read_bytes()

        # --trend-dir natural order on flat JSONs AND signed bundle subdirs (wave10 MUST come AFTER wave9!)
        for td_cand in (tdir_flat, tdir_bundles):
            r_tdir = subprocess.run(
                [sys.executable, str(VERIFY_LIVE_PY), "--trend-dir", str(td_cand)],
                capture_output=True, text=True,
            )
            assert r_tdir.returncode == 0, f"--trend-dir {td_cand} failed: {r_tdir.stdout}\n{r_tdir.stderr}"
            v_tdir = json.loads(r_tdir.stdout)
            assert v_tdir["verdict"] == "PASS" and v_tdir["mode"] == "trend-dir"
            assert [r["wave"] for r in v_tdir["rows"]] == ["v58-wave6", "v58-wave7", "v58-wave9", "v58-wave10"]

        # Regressed --trend (w9 -> w7) MUST exit RC=2
        r_treg = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--trend", str(wave_json_paths["v58-wave9"]), str(wave_json_paths["v58-wave7"]),
            ],
            capture_output=True, text=True,
        )
        assert r_treg.returncode == 2 and json.loads(r_treg.stdout)["verdict"] == "FAIL"

        # Wave 18: Real CLI --verify-signed-inputs + --trend-dir dual-source dedup & tamper fail-closed (no fallback)
        tdir_dual = td_p / "trend_dual_source"
        tdir_dual.mkdir()
        r_w9_j = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58w9-live-baseline", "--json-out", str(tdir_dual / "v58-wave9.json")],
            capture_output=True, text=True,
        )
        assert r_w9_j.returncode == 0
        # Flat v58-wave10.json deliberately holds stale w9 (smcinvoke=0), while signed v58-wave10_bundle holds live w10 (smcinvoke=1)
        shutil.copy2(tdir_dual / "v58-wave9.json", tdir_dual / "v58-wave10.json")
        r_w10_b = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY), "--offline-fixture", "v58w10-live-baseline",
                "--export-bundle", str(tdir_dual / "v58-wave10_bundle"), "--wave-name", "v58-wave10",
            ],
            capture_output=True, text=True,
        )
        assert r_w10_b.returncode == 0
        r_dual_ok = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend-dir", str(tdir_dual), "--verify-signed-inputs"],
            capture_output=True, text=True,
        )
        assert r_dual_ok.returncode == 0, f"dual-source --trend-dir --verify-signed-inputs failed: {r_dual_ok.stdout}\n{r_dual_ok.stderr}"
        v_dual_ok = json.loads(r_dual_ok.stdout)
        assert v_dual_ok["verdict"] == "PASS" and v_dual_ok["wave_count"] == 2
        assert v_dual_ok["rows"][1]["qtee_smcinvoke_avail"] == 1 and v_dual_ok["summary"]["signed_inputs_verified"] is True

        # Tamper signed bundle inside dual-source dir alongside clean flat v58-wave10.json -> MUST fail RC=2, zero fallback!
        tdir_dual_bad = td_p / "trend_dual_source_tampered"
        shutil.copytree(tdir_dual, tdir_dual_bad)
        (tdir_dual_bad / "v58-wave10_bundle" / "bio_gnss_report.md").write_bytes(
            (tdir_dual_bad / "v58-wave10_bundle" / "bio_gnss_report.md").read_bytes() + b"\n# tamper\n"
        )
        r_dual_bad = subprocess.run(
            [sys.executable, str(VERIFY_LIVE_PY), "--trend-dir", str(tdir_dual_bad), "--verify-signed-inputs"],
            capture_output=True, text=True,
        )
        assert r_dual_bad.returncode == 2, f"tampered signed bundle MUST fail RC=2, got {r_dual_bad.returncode}"
        v_dual_bad = json.loads(r_dual_bad.stdout)
        assert v_dual_bad["verdict"] == "FAIL" and any("SIGNED_INPUT_TAMPERED" in x for x in v_dual_bad["regressions"])

        # --compare --verify-signed-inputs on clean vs tampered signed bundle dirs
        r_cmp_sig_ok = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--compare", str(tdir_dual / "v58-wave9.json"), str(tdir_dual / "v58-wave10_bundle"),
                "--verify-signed-inputs",
            ],
            capture_output=True, text=True,
        )
        assert r_cmp_sig_ok.returncode == 0 and json.loads(r_cmp_sig_ok.stdout)["summary"]["signed_inputs_verified"] is True
        r_cmp_sig_bad = subprocess.run(
            [
                sys.executable, str(VERIFY_LIVE_PY),
                "--compare", str(tdir_dual_bad / "v58-wave9.json"), str(tdir_dual_bad / "v58-wave10_bundle"),
                "--verify-signed-inputs",
            ],
            capture_output=True, text=True,
        )
        assert r_cmp_sig_bad.returncode == 2 and json.loads(r_cmp_sig_bad.stdout)["verdict"] == "FAIL"

        # Single-wave --trend & empty --trend-dir & --csv-out / --verify-signed-inputs misuse MUST fail-closed RC=2
        empty_tdir = td_p / "trend_empty"
        empty_tdir.mkdir()
        for bad_bundle_cli in (
            ["--verify-bundle", str(src_clean), "--export-bundle", str(td_p / "x")],
            ["--offline-fixture", "all", "--require-pass"],
            ["--offline-fixture", "all", "--verify-signed-inputs"],
            ["--offline-fixture", "bundle-all", "--export-bundle", str(td_p / "y")],
            ["--offline-fixture", "all", "--csv-out", str(td_p / "bad.csv")],
            ["--trend", str(wave_json_paths["v58-wave7"])],
            ["--trend-dir", str(empty_tdir)],
        ):
            r_bm = subprocess.run([sys.executable, str(VERIFY_LIVE_PY)] + bad_bundle_cli, capture_output=True, text=True)
            assert r_bm.returncode == 2, f"Expected RC=2 for {bad_bundle_cli}, got {r_bm.returncode}"

    print(
        f"  PASS: verify_bio_gnss_live.py (single {verdict['checks_passed']} + series {vs['checks_passed']} + "
        f"serial {v_ser['checks_passed']} + diff {v_diff['checks_passed']} + bundle {v_ba['checks_passed']} + "
        f"trend {v_tr['checks_passed']} checks, 9+8+6+7+8+9 negative guards CAUGHT, 12+10+4 write/port refusals, "
        f"mock --com7-series 3x5 + --com7-retries=2 PASS, --export-bundle/--verify-bundle 5x8 + 8 CLI tampers RC=2, "
        f"--trend/--trend-dir/--verify-signed-inputs dual-source dedup & no-fallback RC=2, CSV formula defense, XSS escaped, C->Py E2E PASS)"
    )


def check_arm64e_cross_compile() -> None:
    print("[5/6] Cross-compiling userland/redwood_fp_f2.c + redwood_bio_hal.c (arm64e iOS 26 -Werror)...")
    sdk = BASE / "sdk/iPhoneOS.sdk"
    cc = BASE / "host-bin/xnu-clang"
    if not ON_LINUX or not sdk.is_dir() or not cc.is_file():
        print("  SKIP (iOS 26 cross SDK not present on this OS; run on xiaoxin)")
        return
    with tempfile.TemporaryDirectory(prefix="fp_f2_ios_") as td:
        for src in (HAL_C, F2_C):
            obj = Path(td) / (src.stem + ".o")
            cmd = [
                str(cc), "-arch", "arm64e", "-isysroot", str(sdk),
                "-miphoneos-version-min=26.0", "-Os", "-c",
                "-Wall", "-Wextra", "-Wformat=2", "-Werror",
                "-I", str(FP_H.parent), "-I", str(F2_H.parent),
                str(src), "-o", str(obj),
            ]
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode != 0:
                print("CROSS STDERR:\n" + r.stderr)
                raise AssertionError(f"arm64e compile failed for {src.name}")
            assert obj.stat().st_size > 1000
    print("  PASS: redwood_bio_hal.o & redwood_fp_f2.o cross-compiled cleanly (arm64e, 0 warnings)")


def print_digests() -> None:
    print("[6/6] Digest summary:")
    out = {}
    for p in (F2_H, F2_C, VERIFY_LIVE_PY, THIS_PY):
        data = p.read_bytes()
        out[str(p.relative_to(REPO))] = {
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest()[:16],
        }
    print(json.dumps(out, indent=2))


def main() -> int:
    check_pure_lf()
    check_static_security()
    e2e = check_asan_ubsan()
    check_verify_live_e2e(e2e)
    check_arm64e_cross_compile()
    print_digests()
    print("ALL_FP_F2_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
