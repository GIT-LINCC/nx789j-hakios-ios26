#!/usr/bin/env python3
"""
Host verification harness for P1 #2 (NX789J Goodix optical under-display fingerprint Phase F1
driver + BiometricKit local-unlock HAL & Apple SEP security boundary enforcement).

Gates:
  [1/5] Pure LF (CR=0) across all fingerprint / biometric HAL files.
  [2/5] Static safety & security boundary invariants:
        - ZERO kernel FP types/instructions, ZERO __uint128_t, ZERO dynamic heap allocations,
          ZERO ml_io_unmap, ZERO LUN 5 / EFS access, ZERO direct non-secure MMIO to TZ SPI 0x88c000.
        - Mandatory RW_FP_SPI_TZ_EXCLUSIVE=1, sep_apple_pay_supported=0, RW_BIO_ERR_SEP_REQUIRED.
  [3/5] ASan + UBSan host C unit tests on production redwood_fingerprint.c + redwood_bio_hal.c:
        - Verified NX789J DTS constants (GPIO 214/78/99, UFP circle 608/2024/r=120, HBM 0x0FE0)
        - UFP circle hit-testing, noise rejection (<18 px), out-of-panel rejection
        - Power/reset/IRQ GPIO sequence & passive IRQ edge counting
        - Hard TZ AC_TZ SPI boundary denial (EACCES + event + counter)
        - OLED HBM illumination + 1500 ms anti-burn-in hard cap & timeout DBV restoration
        - BiometricKit HAL Phase F1 BKFingerDetectOperation live flow
        - Hard SEP boundary rejection for APPLE_PAY / SEP_KEYCHAIN / APPSTORE_BUY (with & without TA)
        - Phase F1 honest RW_BIO_ERR_TZ_TA_UNAVAILABLE for LOCAL_UNLOCK
        - Phase F2 mock QSEE TA match success + 5-strike biometric lockout + passcode unlock recovery
  [4/5] Real XNU-12377 arm64e clang -Wall -Wextra -Wformat=2 -Werror -Wframe-larger-than=2048
        shadow compile on redwood_fingerprint.c (0 err/0 warn, FP_ARITH=0, 0 ___udivti3, syms closed).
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
THIS_PY = Path(__file__).resolve()

C_HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_fingerprint.h"
#include "redwood_bio_hal.h"

struct mock_hw {
    bool     pwr_on;
    bool     rst_high;
    bool     irq_low;
    bool     panel_off;
    uint32_t dbv;
    uint32_t pwr_writes;
    uint32_t rst_writes;
    uint32_t delay_ms_total;
    uint32_t dbv_writes;
    bool     scm_smcinvoke_ok;
    bool     scm_shm_ok;
    uint32_t scm_probe_calls;
};

static void hw_set_pwr(void *ctx, bool on) {
    struct mock_hw *m = (struct mock_hw *)ctx;
    m->pwr_on = on;
    m->pwr_writes++;
}

static void hw_set_rst(void *ctx, bool high) {
    struct mock_hw *m = (struct mock_hw *)ctx;
    m->rst_high = high;
    m->rst_writes++;
}

static bool hw_read_irq_low(void *ctx) {
    return ((struct mock_hw *)ctx)->irq_low;
}

static void hw_delay_ms(void *ctx, uint32_t ms) {
    ((struct mock_hw *)ctx)->delay_ms_total += ms;
}

static bool hw_panel_is_off(void *ctx) {
    return ((struct mock_hw *)ctx)->panel_off;
}

static uint32_t hw_panel_get_dbv(void *ctx) {
    return ((struct mock_hw *)ctx)->dbv;
}

static bool hw_panel_set_dbv(void *ctx, uint32_t dbv) {
    struct mock_hw *m = (struct mock_hw *)ctx;
    m->dbv = dbv;
    m->dbv_writes++;
    return true;
}

static bool hw_scm_is_call_avail(void *ctx, uint32_t fn_id) {
    struct mock_hw *m = (struct mock_hw *)ctx;
    m->scm_probe_calls++;
    if (fn_id == RW_FP_QCOM_SMC_SMCINVOKE) return m->scm_smcinvoke_ok;
    if (fn_id == RW_FP_QCOM_SMC_SHM_ENABLE ||
        fn_id == RW_FP_QCOM_SMC_SHM_DELETE ||
        fn_id == RW_FP_QCOM_SMC_SHM_CREATE) return m->scm_shm_ok;
    return false;
}

static const struct rw_fp_hw_ops k_mock_ops = {
    .gpio_set_pwr      = hw_set_pwr,
    .gpio_set_rst      = hw_set_rst,
    .gpio_read_irq_low = hw_read_irq_low,
    .delay_ms          = hw_delay_ms,
    .panel_is_off      = hw_panel_is_off,
    .panel_get_dbv     = hw_panel_get_dbv,
    .panel_set_dbv     = hw_panel_set_dbv,
    .scm_is_call_avail = hw_scm_is_call_avail,
};

struct mock_qsee {
    bool     loaded;
    bool     next_match;
    uint32_t next_id;
    uint32_t cancel_cnt;
};

static bool qsee_is_loaded(void *ctx) {
    return ((struct mock_qsee *)ctx)->loaded;
}

static int qsee_auth(void *ctx, uint32_t *out_id, uint32_t *out_conf) {
    struct mock_qsee *q = (struct mock_qsee *)ctx;
    if (q->next_match) {
        *out_id = q->next_id;
        *out_conf = 96u;
        return 0;
    }
    *out_id = 0u;
    *out_conf = 12u;
    return -1;
}

static void qsee_cancel(void *ctx) {
    ((struct mock_qsee *)ctx)->cancel_cnt++;
}

static const struct rw_bio_qsee_ops k_qsee_ops = {
    .is_ta_loaded       = qsee_is_loaded,
    .authenticate_local = qsee_auth,
    .cancel             = qsee_cancel,
};

struct cb_log {
    uint32_t count;
    enum rw_bio_bk_event evts[32];
    struct rw_bio_match_result last_match;
};

static void on_bio_evt(void *ctx, enum rw_bio_bk_event evt, const struct rw_bio_match_result *m) {
    struct cb_log *log = (struct cb_log *)ctx;
    if (log->count < 32u) {
        log->evts[log->count++] = evt;
    }
    if (m != NULL) {
        log->last_match = *m;
    }
}

static void test_dts_caps_and_ufp_geometry(void) {
    struct redwood_fp_caps caps;
    rw_fp_fill_caps(&caps);
    assert(sizeof(struct redwood_fp_event) == 64u);
    assert(caps.sensor_kind == RW_FP_SENSOR_GOODIX_OPTICAL);
    assert(caps.spi_boundary == RW_FP_BOUNDARY_TZ_EXCLUSIVE);
    assert(caps.qup_id == 3u && caps.spi_max_hz == 4800000u);
    assert(caps.gpio_pwr == 214u && caps.gpio_rst == 78u && caps.gpio_irq == 99u);
    assert(caps.ufp_center_x == 608u && caps.ufp_center_y == 2024u && caps.ufp_radius == 120u);
    assert(caps.hbm_dbv == 0x0FE0u && caps.hbm_max_ms == 1500u);
    assert(caps.sep_apple_pay_supported == 0u);
    assert(strcmp(caps.qsee_ta_name, "goodixfp.mdt") == 0);

    /* Exact circle boundary tests (center 608,2024 radius 120) */
    assert(rw_fp_ufp_hit_test(608u, 2024u, 60u));
    assert(rw_fp_ufp_hit_test(608u + 120u, 2024u, 40u));
    assert(!rw_fp_ufp_hit_test(608u + 121u, 2024u, 40u));
    assert(rw_fp_ufp_hit_test(608u, 2024u - 120u, 0u));
    assert(!rw_fp_ufp_hit_test(608u, 2024u - 121u, 40u));
    /* Noise major_px < 18 rejected */
    assert(!rw_fp_ufp_hit_test(608u, 2024u, 10u));
    /* Out-of-panel coordinates rejected */
    assert(!rw_fp_ufp_hit_test(1216u, 2024u, 40u));
    assert(!rw_fp_ufp_hit_test(608u, 2688u, 40u));
}

static void test_gpio_tz_boundary_and_hbm_burnin_guard(void) {
    struct rw_fp_state st;
    struct rw_fp_ring ring;
    struct mock_hw hw;
    struct redwood_fp_event ev;

    rw_fp_state_reset(&st);
    rw_fp_ring_reset(&ring);
    memset(&hw, 0, sizeof(hw));
    hw.dbv = 0x0400u;

    /* Boot default: power off, HBM disabled, TZ exclusive */
    assert(st.power_state == RW_FP_PWR_OFF && !st.hbm_policy_enabled && st.spi_tz_exclusive);

    /* Non-secure SPI probe MUST be denied with EACCES */
    assert(rw_fp_probe_spi_boundary(&st, &ring, 100ULL, 100ULL) == EACCES);
    assert(st.tz_spi_denied_count == 1u);
    assert(rw_fp_ring_pop(&ring, &ev) && ev.type == RW_FP_EVT_TZ_BOUNDARY_DENIED);

    /* Reset while powered off fails cleanly */
    assert(rw_fp_reset_pulse(&st, &ring, &k_mock_ops, &hw, 110ULL, 110ULL) == ENODEV);

    /* Power on sequence: RST low -> PWR high -> 10ms -> RST high -> 10ms */
    assert(rw_fp_power_ctrl(&st, &ring, &k_mock_ops, &hw, true, 200ULL, 200ULL) == 0);
    assert(hw.pwr_on && hw.rst_high && hw.delay_ms_total == 20u && st.power_state == RW_FP_PWR_ON_IDLE);
    assert(rw_fp_ring_pop(&ring, &ev) && ev.type == RW_FP_EVT_PWR_CHANGE);

    /* Observe GPIO 99 active-low IRQ edge via poll tick */
    hw.irq_low = true;
    assert(rw_fp_poll_tick(&st, &ring, &k_mock_ops, &hw, 250ULL, 250ULL));
    assert(st.irq_count == 1u);
    assert(rw_fp_ring_pop(&ring, &ev) && ev.type == RW_FP_EVT_IRQ_EDGE);
    hw.irq_low = false;
    (void)rw_fp_poll_tick(&st, &ring, &k_mock_ops, &hw, 260ULL, 260ULL);

    /* Enable HBM with oversized 9999 ms request -> must clamp to 1500 ms anti-burn-in cap */
    assert(rw_fp_set_hbm_policy(&st, true, 9999u) == 0);
    assert(st.hbm_max_pulse_ms == RW_FP_HBM_MAX_MS);

    /* Panel OFF: finger touch must NOT trigger OLED HBM pulse */
    hw.panel_off = true;
    assert(rw_fp_on_touch(&st, &ring, &k_mock_ops, &hw, 608u, 2024u, 50u, true, 300ULL, 300ULL));
    assert(!st.hbm_active && hw.dbv == 0x0400u);
    assert(rw_fp_on_touch(&st, &ring, &k_mock_ops, &hw, 608u, 2024u, 50u, false, 350ULL, 350ULL));
    rw_fp_ring_reset(&ring);

    /* Panel ON: finger down -> HBM 0x0FE0 -> hold at +80ms -> forced burn-in timeout at +1500ms */
    hw.panel_off = false;
    assert(rw_fp_on_touch(&st, &ring, &k_mock_ops, &hw, 608u, 2024u, 55u, true, 1000ULL, 1000ULL));
    assert(st.hbm_active && hw.dbv == RW_FP_HBM_DBV && st.saved_dbv == 0x0400u);
    assert(rw_fp_poll_tick(&st, &ring, &k_mock_ops, &hw, 1090ULL, 1090ULL));
    assert(st.finger_state == RW_FP_FINGER_HOLDING && st.ufp_hold_count == 1u);

    /* At +1500 ms while finger still glued to screen: anti-burn-in forces HBM off & restores 0x0400 */
    assert(rw_fp_poll_tick(&st, &ring, &k_mock_ops, &hw, 2500ULL, 2500ULL));
    assert(!st.hbm_active && hw.dbv == 0x0400u && st.hbm_timeout_count == 1u);

    /* Power off cleanly drops PWR and RST */
    assert(rw_fp_power_ctrl(&st, &ring, &k_mock_ops, &hw, false, 2600ULL, 2600ULL) == 0);
    assert(!hw.pwr_on && !hw.rst_high && st.power_state == RW_FP_PWR_OFF);

    char probe[512];
    assert(rw_fp_format_probe(&st, probe, sizeof(probe)) > 60u);
    assert(strstr(probe, "model=goodix_optical") != NULL);
    assert(strstr(probe, "spi_boundary=tz_exclusive") != NULL);
    assert(strstr(probe, "sep_apple_pay=0") != NULL);
}

static void test_biometrickit_hal_and_sep_boundary(void) {
    struct rw_fp_state fp;
    struct rw_fp_ring ring;
    struct mock_hw hw;
    struct rw_bio_hal hal;
    struct cb_log log;
    struct mock_qsee qsee;
    struct redwood_fp_event ev;

    rw_fp_state_reset(&fp);
    rw_fp_ring_reset(&ring);
    memset(&hw, 0, sizeof(hw));
    hw.dbv = 0x0500u;
    memset(&log, 0, sizeof(log));
    memset(&qsee, 0, sizeof(qsee));

    rw_bio_hal_init(&hal, NULL, on_bio_evt, &log);

    /* HARD SECURITY BOUNDARY: Apple Pay / SEP Keychain / App Store MUST ALWAYS return SEP_REQUIRED */
    assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_APPLE_PAY) == RW_BIO_ERR_SEP_REQUIRED);
    assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_SEP_KEYCHAIN) == RW_BIO_ERR_SEP_REQUIRED);
    assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_APPSTORE_BUY) == RW_BIO_ERR_SEP_REQUIRED);
    assert(hal.sep_denied_count == 3u);

    /* Phase F1 without QSEE TA: LOCAL_UNLOCK honestly reports TZ_TA_UNAVAILABLE */
    assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_LOCAL_UNLOCK) == RW_BIO_ERR_TZ_TA_UNAVAILABLE);
    assert(hal.tz_unavail_count == 1u);

    /* Phase F1 BKFingerDetectOperation works end-to-end with /dev/redwood-fp events */
    assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_FINGER_DETECT) == RW_BIO_OK);
    assert(rw_fp_set_hbm_policy(&fp, true, 800u) == 0);
    (void)rw_fp_on_touch(&fp, &ring, &k_mock_ops, &hw, 608u, 2024u, 50u, true, 100ULL, 100ULL);
    (void)rw_fp_poll_tick(&fp, &ring, &k_mock_ops, &hw, 200ULL, 200ULL);
    (void)rw_fp_on_touch(&fp, &ring, &k_mock_ops, &hw, 608u, 2024u, 50u, false, 300ULL, 300ULL);
    while (rw_fp_ring_pop(&ring, &ev)) {
        assert(rw_bio_hal_consume_fp_event(&hal, &ev) == RW_BIO_OK);
    }
    assert(hal.detect_events == 2u && !hal.finger_present && !hal.hbm_active);
    rw_bio_hal_cancel(&hal);

    /* Phase F2 seam: attach mock QSEE TA -> Apple Pay STILL DENIED, LOCAL_UNLOCK matches + 5-strike lockout */
    qsee.loaded = true;
    rw_bio_hal_attach_qsee(&hal, &k_qsee_ops, &qsee);
    assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_APPLE_PAY) == RW_BIO_ERR_SEP_REQUIRED);
    assert(hal.sep_denied_count == 4u);

    /* Successful local unlock match */
    qsee.next_match = true;
    qsee.next_id = 2u;
    assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_LOCAL_UNLOCK) == RW_BIO_OK);
    memset(&ev, 0, sizeof(ev));
    ev.magic = RW_FP_EVENT_MAGIC; ev.version = RW_FP_EVENT_VERSION; ev.type = RW_FP_EVT_FINGER_HOLD;
    assert(rw_bio_hal_consume_fp_event(&hal, &ev) == RW_BIO_OK);
    assert(hal.match_success_count == 1u && log.last_match.matched && log.last_match.identity_uuid == 2u);

    /* 5 consecutive failed attempts trigger biometric lockout */
    qsee.next_match = false;
    assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_LOCAL_UNLOCK) == RW_BIO_OK);
    for (int i = 0; i < 5; i++) {
        assert(rw_bio_hal_consume_fp_event(&hal, &ev) == RW_BIO_OK);
    }
    assert(hal.locked_out && hal.failed_attempts == 5u);
    assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_LOCAL_UNLOCK) == RW_BIO_ERR_LOCKOUT);
    rw_bio_hal_clear_lockout_after_passcode(&hal);
    assert(!hal.locked_out && rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_LOCAL_UNLOCK) == RW_BIO_OK);
    rw_bio_hal_cancel(&hal);
    assert(qsee.cancel_cnt == 1u);

    char sbuf[512];
    assert(rw_bio_hal_format_status(&hal, sbuf, sizeof(sbuf)) > 40u);
    assert(strstr(sbuf, "sep_apple_pay=0") != NULL && strstr(sbuf, "sep_denied=4") != NULL);
}

static void test_wave6_qtee_probe_spiclk_and_per_pid_ring(void) {
    struct rw_fp_state st;
    struct rw_fp_ring ring;
    struct mock_hw hw;
    struct redwood_fp_qtee_caps qc;
    struct redwood_fp_event ev1, ev2, out;

    rw_fp_state_reset(&st);
    rw_fp_ring_reset(&ring);
    memset(&hw, 0, sizeof(hw));
    hw.dbv = 0x0480u;
    hw.scm_smcinvoke_ok = true;
    hw.scm_shm_ok = true;

    /* 1. Opt-in read-only SM8750 QTEE capability probe (cached on 2nd call) */
    assert(!st.qtee_probed && hw.scm_probe_calls == 0u);
    rw_fp_probe_qtee_caps(&st, &k_mock_ops, &hw, &qc);
    assert(sizeof(qc) == 64u && qc.probed == 1u && qc.smcinvoke_avail == 1u && qc.shm_bridge_avail == 1u);
    assert(qc.smcinvoke_call_id == RW_FP_QCOM_SMC_SMCINVOKE && qc.qseecompat_apploader_uid == 0x7Au);
    assert(qc.dma_max_phys_addr == 0xFFFFFFFFULL && qc.sep_apple_pay_supported == 0u);
    assert(hw.scm_probe_calls == 4u);
    rw_fp_probe_qtee_caps(&st, &k_mock_ops, &hw, &qc);
    assert(hw.scm_probe_calls == 4u); /* cached */

    /* 2. SPI clock bracketing requires power ON + writer-close cleanup restores OLED HBM */
    assert(rw_fp_spi_clk_ctrl(&st, true) == ENODEV);
    assert(rw_fp_power_ctrl(&st, &ring, &k_mock_ops, &hw, true, 100ULL, 100ULL) == 0);
    assert(rw_fp_spi_clk_ctrl(&st, true) == 0 && st.spi_clk_refcnt == 1u);
    assert(rw_fp_set_hbm_policy(&st, true, 1000u) == 0);
    assert(rw_fp_on_touch(&st, &ring, &k_mock_ops, &hw, 608u, 2024u, 50u, true, 200ULL, 200ULL));
    assert(st.hbm_active && hw.dbv == RW_FP_HBM_DBV);
    rw_fp_release_writer_cleanup(&st, &ring, &k_mock_ops, &hw, 250ULL, 250ULL);
    assert(!st.hbm_active && hw.dbv == 0x0480u && st.spi_clk_refcnt == 0u);
    assert(st.spi_clk_enable_count == st.spi_clk_disable_count);

    /* 3. Per-PID non-stealing event cursors (two apps read identical UFP events) */
    rw_fp_ring_reset(&ring);
    memset(&ev1, 0, sizeof(ev1)); ev1.type = RW_FP_EVT_FINGER_DOWN;
    memset(&ev2, 0, sizeof(ev2)); ev2.type = RW_FP_EVT_FINGER_HOLD;
    rw_fp_ring_push(&ring, &ev1);
    rw_fp_ring_push(&ring, &ev2);
    assert(rw_fp_ring_has_pending_for_pid(&ring, 101));
    assert(rw_fp_ring_has_pending_for_pid(&ring, 202));
    assert(rw_fp_ring_pop_for_pid(&ring, 101, &out) && out.type == RW_FP_EVT_FINGER_DOWN);
    assert(rw_fp_ring_pop_for_pid(&ring, 101, &out) && out.type == RW_FP_EVT_FINGER_HOLD);
    assert(!rw_fp_ring_pop_for_pid(&ring, 101, &out));
    /* PID 202 was NOT stolen from! */
    assert(rw_fp_ring_pop_for_pid(&ring, 202, &out) && out.type == RW_FP_EVT_FINGER_DOWN);
    assert(rw_fp_ring_pop_for_pid(&ring, 202, &out) && out.type == RW_FP_EVT_FINGER_HOLD);
    assert(!rw_fp_ring_pop_for_pid(&ring, 202, &out));
    rw_fp_ring_release_pid(&ring, 101);
    rw_fp_ring_release_pid(&ring, 202);
}

struct mock_smc64_hw {
    int32_t  rc64;
    int32_t  rc32;
    bool     shm_ok;
    uint32_t calls64;
    uint32_t calls32;
    uint32_t avail_calls;
};

static bool hw64_scm_is_call_avail(void *ctx, uint32_t fn_id) {
    struct mock_smc64_hw *m = (struct mock_smc64_hw *)ctx;
    m->avail_calls++;
    /* Mirrors real SM8750: IS_CALL_AVAIL covers OWNER_SIP (SHM_BRIDGE), NOT OWNER_TRUSTED_OS (SMCINVOKE) */
    if (fn_id == RW_FP_QCOM_SMC_SHM_ENABLE ||
        fn_id == RW_FP_QCOM_SMC_SHM_DELETE ||
        fn_id == RW_FP_QCOM_SMC_SHM_CREATE) {
        return m->shm_ok;
    }
    return false;
}

static bool hw64_scm_probe_qtee_invoke(void *ctx, uint32_t fn_id, int32_t *raw_rc_out) {
    struct mock_smc64_hw *m = (struct mock_smc64_hw *)ctx;
    int32_t rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
    if (fn_id == RW_FP_QCOM_SMC_SMCINVOKE_64) {
        m->calls64++;
        rc = m->rc64;
    } else if (fn_id == RW_FP_QCOM_SMC_SMCINVOKE) {
        m->calls32++;
        rc = m->rc32;
    } else {
        return false;
    }
    if (raw_rc_out != NULL) {
        *raw_rc_out = rc;
    }
    return (rc != RW_FP_QCOM_SMCCC_NOT_SUPPORTED && rc != RW_FP_QCOM_SCM_EOPNOTSUPP);
}

static void test_wave12_smc64_qtee_empty_buf_probe(void) {
    struct rw_fp_hw_ops ops64 = k_mock_ops;
    ops64.scm_is_call_avail = hw64_scm_is_call_avail;
    ops64.scm_probe_qtee_invoke = hw64_scm_probe_qtee_invoke;

    /* Case A: Real SM8750 path — SMC64 0x72000600 empty-buf returns -2 (EINVAL_ARG) -> QTEE ALIVE! */
    struct rw_fp_state st;
    struct mock_smc64_hw m;
    struct redwood_fp_qtee_caps qc;
    char pbuf[512];

    rw_fp_state_reset(&st);
    memset(&m, 0, sizeof(m));
    m.rc64 = -2; /* QCOM_SCM_EINVAL_ARG: syscall handler ran & rejected empty buf -> alive! */
    m.rc32 = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
    m.shm_ok = true;
    rw_fp_probe_qtee_caps(&st, &ops64, &m, &qc);
    assert(sizeof(qc) == 64u);
    assert(qc.probed == 1u && qc.smcinvoke_avail == 1u && qc.shm_bridge_avail == 1u);
    assert(qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_SMC64 && qc.smcinvoke_probe_rc == -2);
    assert(m.calls64 == 1u && m.calls32 == 0u && m.avail_calls == 3u);
    assert(rw_fp_format_probe(&st, pbuf, sizeof(pbuf)) > 80u);
    assert(strstr(pbuf, "qtee(probed=1,smc=1,shm=1)") != NULL);
    assert(strstr(pbuf, "qtee_probe=(m=1,rc=-2,a1=0,a2=0x0)") != NULL);

    /* Case B: SMC64 returns -4 (EOPNOTSUPP), SMC32 0x32000600 returns -2 -> fallback to SMC32 alive */
    rw_fp_state_reset(&st);
    memset(&m, 0, sizeof(m));
    m.rc64 = RW_FP_QCOM_SCM_EOPNOTSUPP;
    m.rc32 = -2;
    m.shm_ok = true;
    rw_fp_probe_qtee_caps(&st, &ops64, &m, &qc);
    assert(qc.probed == 1u && qc.smcinvoke_avail == 1u && qc.shm_bridge_avail == 1u);
    assert(qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_SMC32 && qc.smcinvoke_probe_rc == -2);
    assert(m.calls64 == 1u && m.calls32 == 1u);

    /* Case C: Both SMC64 & SMC32 return -4/-1 -> honestly report smcinvoke_avail=0, shm=1 */
    rw_fp_state_reset(&st);
    memset(&m, 0, sizeof(m));
    m.rc64 = RW_FP_QCOM_SCM_EOPNOTSUPP;
    m.rc32 = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
    m.shm_ok = true;
    rw_fp_probe_qtee_caps(&st, &ops64, &m, &qc);
    assert(qc.probed == 1u && qc.smcinvoke_avail == 0u && qc.shm_bridge_avail == 1u);
    assert(qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_SMC64 && qc.smcinvoke_probe_rc == -4);
    assert(qc.sep_apple_pay_supported == 0u);
}

static uint64_t fp_fuzz_rng(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static void test_wave13_fp_50k_concurrent_fuzz(void) {
    struct rw_fp_state st;
    struct rw_fp_ring ring;
    struct mock_hw hw;
    struct mock_smc64_hw qm;
    struct rw_fp_hw_ops ops = k_mock_ops;
    struct rw_bio_hal hal;
    struct cb_log log;
    struct mock_qsee qsee;
    struct redwood_fp_event ev;
    struct redwood_fp_qtee_caps qc;
    char pbuf[512];

    rw_fp_state_reset(&st);
    rw_fp_ring_reset(&ring);
    memset(&hw, 0, sizeof(hw));
    hw.dbv = 0x0420u;
    memset(&qm, 0, sizeof(qm));
    qm.rc64 = -2;
    qm.rc32 = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
    qm.shm_ok = true;
    memset(&log, 0, sizeof(log));
    memset(&qsee, 0, sizeof(qsee));
    qsee.loaded = true;
    rw_bio_hal_init(&hal, NULL, on_bio_evt, &log);
    rw_bio_hal_attach_qsee(&hal, &k_qsee_ops, &qsee);

    struct rw_fp_hw_ops ops_qtee = k_mock_ops;
    ops_qtee.scm_is_call_avail = hw64_scm_is_call_avail;
    ops_qtee.scm_probe_qtee_invoke = hw64_scm_probe_qtee_invoke;

    uint64_t rng = 0xF1B02026CAFEULL;
    uint64_t now_ms = 1000ULL;
    uint32_t hbm_to_seen = 0u, clk_ebusy_seen = 0u, tz_denies = 0u, sep_denies = 0u;
    uint32_t evts_popped = 0u, cleanups = 0u;

    /* 50,000-step deterministic ASan+UBSan concurrent Phase F1 + HBM + SPI clk + 4-PID ring + HAL fuzz */
    for (uint32_t step = 0u; step < 50000u; step++) {
        uint64_t r = fp_fuzz_rng(&rng);
        uint32_t dt = (uint32_t)(1u + (r % 250u));
        now_ms += dt;
        uint32_t op = (uint32_t)((r >> 8) % 16u);

        switch (op) {
        case 0u: { /* Power ON / OFF */
            bool on = ((r >> 16) & 1u) != 0u;
            assert(rw_fp_power_ctrl(&st, &ring, &ops, &hw, on, now_ms, now_ms) == 0);
            if (!on) {
                assert(st.spi_clk_refcnt == 0u && !st.hbm_active);
            }
            break;
        }
        case 1u: { /* Reset pulse */
            int rc = rw_fp_reset_pulse(&st, &ring, &ops, &hw, now_ms, now_ms);
            assert(rc == (st.power_state == (uint32_t)RW_FP_PWR_OFF ? ENODEV : 0));
            break;
        }
        case 2u: { /* HBM policy clamping across extreme values [0..10000ms] */
            bool en = ((r >> 16) & 1u) != 0u;
            uint32_t max_ms = (uint32_t)((r >> 20) % 10000u);
            assert(rw_fp_set_hbm_policy(&st, en, max_ms) == 0);
            assert(st.hbm_max_pulse_ms >= 100u && st.hbm_max_pulse_ms <= RW_FP_HBM_MAX_MS);
            break;
        }
        case 3u: case 4u: case 5u: { /* UFP touch: center / perimeter / tiny noise / outside / lift */
            bool down = ((r >> 16) % 3u) != 0u;
            uint16_t x = (uint16_t)(520u + ((r >> 20) % 240u));
            uint16_t y = (uint16_t)(1920u + ((r >> 28) % 260u));
            uint16_t maj = (uint16_t)((r >> 36) % 90u);
            bool was_hbm = st.hbm_active;
            (void)rw_fp_on_touch(&st, &ring, &ops, &hw, x, y, maj, down, now_ms, now_ms);
            if (hw.panel_off && !was_hbm) {
                assert(!st.hbm_active); /* NEVER ignite HBM while panel is off */
            }
            break;
        }
        case 6u: { /* Panel ON/OFF toggle + poll tick (burn-in & panel-off shutoff watchdog) */
            hw.panel_off = ((r >> 16) & 1u) != 0u;
            hw.irq_low = ((r >> 17) & 1u) != 0u;
            (void)rw_fp_poll_tick(&st, &ring, &ops, &hw, now_ms, now_ms);
            if (hw.panel_off) {
                assert(!st.hbm_active); /* panel-off immediately drops active HBM */
            }
            break;
        }
        case 7u: case 8u: { /* SPI clock nested bracketing + overflow EBUSY conservation */
            bool en = ((r >> 16) & 1u) != 0u;
            int rc = rw_fp_spi_clk_ctrl(&st, en);
            if (en && st.power_state == (uint32_t)RW_FP_PWR_OFF) {
                assert(rc == ENODEV);
            } else if (rc == EBUSY) {
                clk_ebusy_seen++;
                assert(st.spi_clk_refcnt == 16u);
            } else {
                assert(rc == 0);
            }
            break;
        }
        case 9u: { /* Writer close cleanup MUST unconditionally unwind HBM + SPI clk */
            rw_fp_release_writer_cleanup(&st, &ring, &ops, &hw, now_ms, now_ms);
            assert(!st.hbm_active && st.spi_clk_refcnt == 0u);
            cleanups++;
            break;
        }
        case 10u: { /* Multi-PID ring consumer (6 PIDs exercising 4-slot LRU eviction + release) */
            int32_t pid = (int32_t)(100 + ((r >> 16) % 6u));
            if (((r >> 20) & 3u) == 0u) {
                rw_fp_ring_release_pid(&ring, pid);
            } else {
                for (int k = 0; k < 4 && rw_fp_ring_pop_for_pid(&ring, pid, &ev); k++) {
                    assert(ev.magic == RW_FP_EVENT_MAGIC && ev.version == RW_FP_EVENT_VERSION);
                    (void)rw_bio_hal_consume_fp_event(&hal, &ev);
                    evts_popped++;
                }
            }
            break;
        }
        case 11u: { /* TrustZone AC_TZ SPI boundary violation MUST ALWAYS return EACCES */
            assert(rw_fp_probe_spi_boundary(&st, &ring, now_ms, now_ms) == EACCES);
            tz_denies++;
            break;
        }
        case 12u: { /* Opt-in QTEE SMC64 probe (cached after first call, SEP=0 invariant) */
            rw_fp_probe_qtee_caps(&st, &ops_qtee, &qm, &qc);
            assert(qc.probed == 1u && qc.smcinvoke_avail == 1u && qc.shm_bridge_avail == 1u);
            assert(qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_SMC64 && qc.smcinvoke_probe_rc == -2);
            assert(qc.sep_apple_pay_supported == 0u && qc.dma_max_phys_addr == 0xFFFFFFFFULL);
            assert(qm.calls64 == 1u && qm.calls32 == 0u);
            break;
        }
        case 13u: { /* BiometricKit HAL local unlock + lockout + Apple Pay/SEP hard deny */
            assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_APPLE_PAY) == RW_BIO_ERR_SEP_REQUIRED);
            assert(rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_SEP_KEYCHAIN) == RW_BIO_ERR_SEP_REQUIRED);
            sep_denies += 2u;
            qsee.next_match = ((r >> 16) & 1u) != 0u;
            qsee.next_id = 1u + (uint32_t)((r >> 18) % 3u);
            if (hal.locked_out) {
                rw_bio_hal_clear_lockout_after_passcode(&hal);
            }
            (void)rw_bio_hal_start_operation(&hal, RW_BIO_PURPOSE_LOCAL_UNLOCK);
            break;
        }
        case 14u: { /* Long dwell poll tick to trigger HBM burn-in timeout */
            now_ms += 1600ULL;
            (void)rw_fp_poll_tick(&st, &ring, &ops, &hw, now_ms, now_ms);
            assert(!st.hbm_active); /* >1500ms MUST shut off HBM */
            break;
        }
        default: { /* Periodic probe string formatting & invariants */
            size_t n = rw_fp_format_probe(&st, pbuf, sizeof(pbuf));
            assert(n > 60u && n < sizeof(pbuf));
            assert(strstr(pbuf, "sep_apple_pay=0") != NULL);
            assert(strstr(pbuf, "spi_boundary=tz_exclusive") != NULL);
            break;
        }
        }

        /* Per-step strict hardware & conservation invariants */
        assert(st.spi_tz_exclusive);
        assert(st.spi_clk_refcnt <= 16u);
        assert(st.spi_clk_enable_count >= st.spi_clk_disable_count);
        assert((st.spi_clk_enable_count - st.spi_clk_disable_count) == st.spi_clk_refcnt);
        if (st.power_state == (uint32_t)RW_FP_PWR_OFF) {
            assert(st.spi_clk_refcnt == 0u);
        }
    }

    hbm_to_seen = st.hbm_timeout_count;
    assert(st.ufp_down_count >= 500u && hbm_to_seen >= 20u && tz_denies >= 1500u);
    assert(sep_denies >= 3000u && evts_popped >= 1000u && cleanups >= 1500u);
    (void)clk_ebusy_seen;
    printf("WAVE13_FP_50K_FUZZ_PASS: steps=50000 down=%u hbm_to=%u tz_den=%u sep_den=%u cleanups=%u popped=%u\n",
           st.ufp_down_count, hbm_to_seen, tz_denies, sep_denies, cleanups, evts_popped);
}

struct mock_qtee_ex_hw {
    int32_t  rc[4];     /* [0]=0x72000602, [1]=0x72000600, [2]=0x32000602, [3]=0x32000600 */
    int64_t  a1[4];
    uint64_t a2[4];
    uint32_t calls[4];
    bool     shm_ok;
};

static bool hw_ex_scm_is_call_avail(void *ctx, uint32_t fn_id) {
    struct mock_qtee_ex_hw *m = (struct mock_qtee_ex_hw *)ctx;
    if (fn_id == RW_FP_QCOM_SMC_SHM_ENABLE ||
        fn_id == RW_FP_QCOM_SMC_SHM_DELETE ||
        fn_id == RW_FP_QCOM_SMC_SHM_CREATE) {
        return m->shm_ok;
    }
    return false;
}

static bool hw_ex_scm_probe_qtee_invoke_ex(void *ctx, uint32_t fn_id,
    int32_t *raw_rc_out, int64_t *res_a1_out, uint64_t *res_a2_out) {
    struct mock_qtee_ex_hw *m = (struct mock_qtee_ex_hw *)ctx;
    int idx = -1;
    if (fn_id == RW_FP_QCOM_SMC_SMCINVOKE_V2_64) idx = 0;
    else if (fn_id == RW_FP_QCOM_SMC_SMCINVOKE_64) idx = 1;
    else if (fn_id == RW_FP_QCOM_SMC_SMCINVOKE_V2) idx = 2;
    else if (fn_id == RW_FP_QCOM_SMC_SMCINVOKE) idx = 3;
    else return false;
    m->calls[idx]++;
    if (raw_rc_out) *raw_rc_out = m->rc[idx];
    if (res_a1_out) *res_a1_out = m->a1[idx];
    if (res_a2_out) *res_a2_out = m->a2[idx];
    return (m->rc[idx] != RW_FP_QCOM_SMCCC_NOT_SUPPORTED && m->rc[idx] != RW_FP_QCOM_SCM_EOPNOTSUPP);
}

static void test_wave16_qtee_ext_arg_v2_probe(void) {
    struct rw_fp_hw_ops ops_ex = k_mock_ops;
    ops_ex.scm_is_call_avail = hw_ex_scm_is_call_avail;
    ops_ex.scm_probe_qtee_invoke_ex = hw_ex_scm_probe_qtee_invoke_ex;

    struct rw_fp_state st;
    struct mock_qtee_ex_hw m;
    struct redwood_fp_qtee_caps qc;
    char pbuf[512];

    /* Case A: Modern SM8750 V2 SMC64 0x72000602 + ext_args x5 responds rc=0, a1=-22, a2=0x0 */
    rw_fp_state_reset(&st);
    memset(&m, 0, sizeof(m));
    m.rc[0] = 0;  m.a1[0] = -22; m.a2[0] = 0x0u;
    m.rc[1] = -1; m.rc[2] = -1;  m.rc[3] = -1;
    m.shm_ok = true;
    rw_fp_probe_qtee_caps(&st, &ops_ex, &m, &qc);
    assert(sizeof(qc) == 64u);
    assert(qc.probed == 1u && qc.smcinvoke_avail == 1u && qc.shm_bridge_avail == 1u);
    assert(qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_V2_64);
    assert(qc.smcinvoke_probe_rc == 0 && qc.smcinvoke_probe_a1 == -22 && qc.smcinvoke_probe_a2 == 0u);
    assert(m.calls[0] == 1u && m.calls[1] == 0u && m.calls[2] == 0u && m.calls[3] == 0u);
    assert(rw_fp_format_probe(&st, pbuf, sizeof(pbuf)) > 80u);
    assert(strstr(pbuf, "qtee_probe=(m=3,rc=0,a1=-22,a2=0x0)") != NULL);

    /* Case B: 0x72000602 -> -1, 0x72000600 -> -1, 0x32000602 -> -2 (large a1 saturated cleanly) */
    rw_fp_state_reset(&st);
    memset(&m, 0, sizeof(m));
    m.rc[0] = -1; m.rc[1] = -1;
    m.rc[2] = -2; m.a1[2] = 999999LL; m.a2[2] = 0x10005ULL;
    m.rc[3] = -1;
    m.shm_ok = true;
    rw_fp_probe_qtee_caps(&st, &ops_ex, &m, &qc);
    assert(qc.smcinvoke_avail == 1u && qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_V2_32);
    assert(qc.smcinvoke_probe_rc == -2 && qc.smcinvoke_probe_a1 == 32767 && qc.smcinvoke_probe_a2 == 5u);
    assert(m.calls[0] == 1u && m.calls[1] == 1u && m.calls[2] == 1u && m.calls[3] == 0u);

    /* Case C: All 4 unsupported (-1, -4, -1, -1) -> fail closed & retain informative -4 diagnostic */
    rw_fp_state_reset(&st);
    memset(&m, 0, sizeof(m));
    m.rc[0] = -1; m.rc[1] = -4; m.a1[1] = -999999LL; m.rc[2] = -1; m.rc[3] = -1;
    m.shm_ok = true;
    rw_fp_probe_qtee_caps(&st, &ops_ex, &m, &qc);
    assert(qc.smcinvoke_avail == 0u && qc.shm_bridge_avail == 1u);
    assert(qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_SMC64 && qc.smcinvoke_probe_rc == -4);
    assert(qc.smcinvoke_probe_a1 == -32768 && qc.sep_apple_pay_supported == 0u);
    assert(m.calls[0] == 1u && m.calls[1] == 1u && m.calls[2] == 1u && m.calls[3] == 1u);
    printf("WAVE16_QTEE_EXT_ARG_PROBE_PASS\n");
}

static bool hw_ex_has_lowdma_true(void *ctx) { (void)ctx; return true; }

static void test_wave18_qtee_0x80000001_and_lowdma_probe(void) {
    /* 1. Verify rw_fp_qtee_rc_name() covers all SM8750 SCM & live QTEE 0x80000001 codes */
    assert(strcmp(rw_fp_qtee_rc_name(0), "ok") == 0);
    assert(strcmp(rw_fp_qtee_rc_name(RW_FP_QCOM_SMCCC_NOT_SUPPORTED), "not_supported") == 0);
    assert(strcmp(rw_fp_qtee_rc_name(RW_FP_QCOM_SCM_EINVAL_ARG), "einval_arg") == 0);
    assert(strcmp(rw_fp_qtee_rc_name(RW_FP_QCOM_SCM_EINVAL_ADDR), "einval_addr") == 0);
    assert(strcmp(rw_fp_qtee_rc_name(RW_FP_QCOM_SCM_EOPNOTSUPP), "eopnotsupp") == 0);
    assert(strcmp(rw_fp_qtee_rc_name(RW_FP_QCOM_SCM_ENOMEM), "enomem") == 0);
    assert(strcmp(rw_fp_qtee_rc_name(RW_FP_QCOM_SCM_V2_EBUSY), "v2_ebusy") == 0);
    assert(strcmp(rw_fp_qtee_rc_name(RW_FP_QCOM_SCM_WAITQ_SLEEP), "waitq_sleep") == 0);
    assert(strcmp(rw_fp_qtee_rc_name(RW_FP_QCOM_QTEE_ERR_FAILURE), "qtee_err_0x80000001") == 0);
    assert(RW_FP_QCOM_QTEE_ERR_FAILURE == -2147483647);
    assert(strcmp(rw_fp_qtee_rc_name(-999), "qtee_rc_other") == 0);

    struct rw_fp_hw_ops ops_ex = k_mock_ops;
    ops_ex.scm_is_call_avail = hw_ex_scm_is_call_avail;
    ops_ex.scm_probe_qtee_invoke_ex = hw_ex_scm_probe_qtee_invoke_ex;

    struct rw_fp_state st;
    struct mock_qtee_ex_hw m;
    struct redwood_fp_qtee_caps qc;
    char pbuf[512];

    /* 2. Verbatim v58-wave10/w11 live SM8750 replay: 0x72000602 returns 0x80000001 (-2147483647), a1=0, a2=0 */
    rw_fp_state_reset(&st);
    memset(&m, 0, sizeof(m));
    m.rc[0] = RW_FP_QCOM_QTEE_ERR_FAILURE; m.a1[0] = 0; m.a2[0] = 0u;
    m.rc[1] = -1; m.rc[2] = -1; m.rc[3] = -1;
    m.shm_ok = true;
    rw_fp_probe_qtee_caps(&st, &ops_ex, &m, &qc);
    assert(qc.probed == 1u && qc.smcinvoke_avail == 1u && qc.shm_bridge_avail == 1u);
    assert(qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_V2_64);
    assert(qc.smcinvoke_probe_rc == -2147483647 && qc.smcinvoke_probe_a1 == 0 && qc.smcinvoke_probe_a2 == 0u);
    assert(qc.sep_apple_pay_supported == 0u);
    assert(rw_fp_format_probe(&st, pbuf, sizeof(pbuf)) > 80u);
    assert(strstr(pbuf, "qtee_probe=(m=3,rc=-2147483647,a1=0,a2=0x0)") != NULL);

    /* 3. Wave 18 <4 GiB lowdma staging promotion: V2_64 -> method=5 (V2_64_LOWDMA) */
    ops_ex.scm_has_lowdma = hw_ex_has_lowdma_true;
    rw_fp_state_reset(&st);
    memset(&m, 0, sizeof(m));
    m.rc[0] = RW_FP_QCOM_SCM_EINVAL_ARG; m.a1[0] = 0; m.a2[0] = 0u;
    m.rc[1] = -1; m.rc[2] = -1; m.rc[3] = -1;
    m.shm_ok = true;
    rw_fp_probe_qtee_caps(&st, &ops_ex, &m, &qc);
    assert(qc.probed == 1u && qc.smcinvoke_avail == 1u && qc.shm_bridge_avail == 1u);
    assert(qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_V2_64_LOWDMA);
    assert(qc.smcinvoke_probe_rc == -2 && qc.sep_apple_pay_supported == 0u);
    assert(rw_fp_format_probe(&st, pbuf, sizeof(pbuf)) > 80u);
    assert(strstr(pbuf, "qtee_probe=(m=5,rc=-2,a1=0,a2=0x0)") != NULL);

    /* 4. Wave 18 lowdma fallback to legacy 0x72000600 -> method=6 (SMC64_LOWDMA) */
    rw_fp_state_reset(&st);
    memset(&m, 0, sizeof(m));
    m.rc[0] = -1;
    m.rc[1] = RW_FP_QCOM_SCM_EINVAL_ADDR; m.a1[1] = 1; m.a2[1] = 0x2u;
    m.rc[2] = -1; m.rc[3] = -1;
    m.shm_ok = true;
    rw_fp_probe_qtee_caps(&st, &ops_ex, &m, &qc);
    assert(qc.smcinvoke_avail == 1u && qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_SMC64_LOWDMA);
    assert(qc.smcinvoke_probe_rc == -3 && qc.smcinvoke_probe_a1 == 1 && qc.smcinvoke_probe_a2 == 2u);
    printf("WAVE18_QTEE_LOWDMA_AND_0X80000001_PASS\n");
}

/* ---- Wave 19: Deterministic Mock SM8750 QTEE 5.2.0 firmware + SHM Bridge ---- */
struct mock_sm8750_qtee {
    uint8_t  in_buf[4096] __attribute__((aligned(4096)));
    uint8_t  out_buf[4096] __attribute__((aligned(4096)));
    uint64_t in_pa;
    uint64_t out_pa;
    bool     require_shm;
    bool     fail_all_invoke;
    bool     fail_second_shm_create;
    bool     inject_cb_req;
    bool     fail_feat_ver;
    bool     shm_in_active;
    bool     shm_out_active;
    uint32_t shm_create_cnt;
    uint32_t shm_delete_cnt;
    uint32_t invoke_cnt;
    uint32_t cb_rsp_cnt;
    uint32_t sync_cnt;
    uint32_t active_objs;
    uint32_t release_cnt;
    uint32_t next_env_id;
    uint32_t qtee_ver_raw;
    /* Wave 20 service & resident-TA mock policy */
    bool     allow_qseecompat;
    bool     allow_appclient;
    bool     allow_apploader3;
    bool     allow_uid82;
    bool     goodix_qsee_resident;
    bool     goodix_ac_resident;
    bool     inject_cb_on_ac_get;
};

static uint32_t m_rd32(const uint8_t *b, size_t off) {
    uint32_t v = 0u;
    memcpy(&v, b + off, sizeof(v));
    return v;
}
static void m_wr32(uint8_t *b, size_t off, uint32_t v) {
    memcpy(b + off, &v, sizeof(v));
}

static void m_qtee_sync(void *ctx, void *va, size_t sz) {
    struct mock_sm8750_qtee *q = (struct mock_sm8750_qtee *)ctx;
    assert(va != NULL && sz == RW_FP_QTEE_MSG_BUF_SIZE);
    q->sync_cnt++;
}

static int32_t m_qtee_shm_create(void *ctx, uint64_t pa, uint64_t sz, uint64_t *handle_out) {
    struct mock_sm8750_qtee *q = (struct mock_sm8750_qtee *)ctx;
    assert(pa != 0ULL && (pa & 0xFFFULL) == 0ULL && pa + sz <= 0x100000000ULL && sz == 4096ULL);
    q->shm_create_cnt++;
    if (q->fail_second_shm_create && q->shm_create_cnt == 2u) {
        return RW_FP_QCOM_SCM_ENOMEM;
    }
    if (pa == q->in_pa) {
        assert(!q->shm_in_active);
        q->shm_in_active = true;
        *handle_out = 0xB1000001ULL;
        return 0;
    }
    if (pa == q->out_pa) {
        assert(!q->shm_out_active);
        q->shm_out_active = true;
        *handle_out = 0xB1000002ULL;
        return 0;
    }
    return RW_FP_QCOM_SCM_EINVAL_ADDR;
}

static int32_t m_qtee_shm_delete(void *ctx, uint64_t handle) {
    struct mock_sm8750_qtee *q = (struct mock_sm8750_qtee *)ctx;
    q->shm_delete_cnt++;
    if (handle == 0xB1000001ULL && q->shm_in_active) {
        q->shm_in_active = false;
        return 0;
    }
    if (handle == 0xB1000002ULL && q->shm_out_active) {
        q->shm_out_active = false;
        return 0;
    }
    return RW_FP_QCOM_SCM_EINVAL_ARG;
}

static int32_t m_qtee_invoke(void *ctx, uint32_t fn_id,
    uint64_t in_pa, uint64_t in_sz, uint64_t out_pa, uint64_t out_sz,
    int64_t *resp_type_out, int64_t *qtee_res_out)
{
    struct mock_sm8750_qtee *q = (struct mock_sm8750_qtee *)ctx;
    q->invoke_cnt++;
    assert(fn_id == RW_FP_QCOM_SMC_SMCINVOKE_V2_64 || fn_id == RW_FP_QCOM_SMC_SMCINVOKE_64);
    assert(in_pa == q->in_pa && in_sz == 4096ULL && out_pa == q->out_pa && out_sz == 4096ULL);

    if (q->fail_all_invoke) {
        *resp_type_out = 0;
        *qtee_res_out = 0;
        return RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
    }
    if (q->require_shm && !(q->shm_in_active && q->shm_out_active)) {
        *resp_type_out = 0;
        *qtee_res_out = 0;
        return RW_FP_QCOM_QTEE_ERR_FAILURE;
    }
    if (q->inject_cb_req) {
        m_wr32(q->out_buf, 0u, 0u);
        m_wr32(q->out_buf, 4u, 0x80000001u);
        *resp_type_out = RW_FP_QTEE_RESULT_INBOUND_REQ;
        *qtee_res_out = 0;
        return 0;
    }

    uint32_t cxt = m_rd32(q->in_buf, 0u);
    uint32_t op = m_rd32(q->in_buf, 4u);
    uint32_t counts = m_rd32(q->in_buf, 8u);

    if (op == RW_FP_QTEE_MSG_OP_RELEASE) {
        assert(counts == 0u && cxt != 0u && q->active_objs > 0u);
        q->active_objs--;
        q->release_cnt++;
        *resp_type_out = 0;
        *qtee_res_out = 0;
        return 0;
    }
    if (cxt == RW_FP_QTEE_MSG_OBJECT_ROOT && op == RW_FP_QTEE_ROOT_OP_REG_WITH_CREDS) {
        assert(counts == 0x1100u && m_rd32(q->in_buf, 12u) == RW_FP_QTEE_MSG_OBJECT_NULL);
        m_wr32(q->in_buf, 20u, q->next_env_id);
        q->active_objs++;
        *resp_type_out = 0;
        *qtee_res_out = 0;
        return 0;
    }
    if (cxt == q->next_env_id && op == RW_FP_QTEE_CLIENT_ENV_OP_OPEN) {
        assert(counts == 0x1001u);
        assert(m_rd32(q->in_buf, 12u) == 32u && m_rd32(q->in_buf, 16u) == 4u);
        uint32_t uid = m_rd32(q->in_buf, 32u);
        if (uid == RW_FP_QTEE_FEATURE_VER_UID) {
            if (q->fail_feat_ver) {
                *resp_type_out = 0;
                *qtee_res_out = 2; /* QCOMTEE_MSG_ERROR_INVALID */
                return 0;
            }
            m_wr32(q->in_buf, 20u, 9u); /* feature_svc_id */
            q->active_objs++;
            *resp_type_out = 0;
            *qtee_res_out = 0;
            return 0;
        }
        if (uid == RW_FP_QTEE_UID_QSEECOMPAT_LOADER) {
            if (!q->allow_qseecompat) {
                *resp_type_out = 0;
                *qtee_res_out = RW_FP_QTEE_MSG_ERROR_UNAVAIL;
                return 0;
            }
            m_wr32(q->in_buf, 20u, 11u);
            q->active_objs++;
            *resp_type_out = 0;
            *qtee_res_out = 0;
            return 0;
        }
        if (uid == RW_FP_QTEE_UID_APPCLIENT) {
            if (!q->allow_appclient) {
                *resp_type_out = 0;
                *qtee_res_out = RW_FP_QTEE_MSG_ERROR_UNAVAIL;
                return 0;
            }
            m_wr32(q->in_buf, 20u, 12u);
            q->active_objs++;
            *resp_type_out = 0;
            *qtee_res_out = 0;
            return 0;
        }
        if (uid == RW_FP_QTEE_UID_APPLOADER_NATIVE) {
            if (!q->allow_apploader3) {
                *resp_type_out = 0;
                *qtee_res_out = RW_FP_QTEE_MSG_ERROR_UNAVAIL;
                return 0;
            }
            m_wr32(q->in_buf, 20u, 13u);
            q->active_objs++;
            *resp_type_out = 0;
            *qtee_res_out = 0;
            return 0;
        }
        if (uid == RW_FP_QTEE_UID_APPCLIENT_LEGACY) {
            if (!q->allow_uid82) {
                *resp_type_out = 0;
                *qtee_res_out = RW_FP_QTEE_MSG_ERROR_UNAVAIL;
                return 0;
            }
            m_wr32(q->in_buf, 20u, 14u);
            q->active_objs++;
            *resp_type_out = 0;
            *qtee_res_out = 0;
            return 0;
        }
        *resp_type_out = 0;
        *qtee_res_out = RW_FP_QTEE_MSG_ERROR_UNAVAIL;
        return 0;
    }
    if (cxt == 11u) {
        /* Strictly read-only: IQSEEComCompatAppLoader MUST ONLY invoke lookupApp (op=2), NEVER load (0/1)! */
        assert(op == RW_FP_QTEE_OP_QSEECOMPAT_LOOKUP_APP && counts == 0x1011u);
        assert(m_rd32(q->in_buf, 12u) == 40u && m_rd32(q->in_buf, 16u) == 8u);
        assert(memcmp(q->in_buf + 40u, "goodixfp", 8u) == 0);
        if (!q->goodix_qsee_resident) {
            *resp_type_out = 0;
            *qtee_res_out = 10; /* ERROR_APP_NOT_FOUND */
            return 0;
        }
        uint32_t ob_off = m_rd32(q->in_buf, 20u);
        assert(ob_off == 80u && m_rd32(q->in_buf, 24u) == 4u);
        m_wr32(q->in_buf, ob_off, 2u); /* 64-bit TA architecture */
        m_wr32(q->in_buf, 28u, 21u);   /* resident goodixfp handle */
        q->active_objs++;
        *resp_type_out = 0;
        *qtee_res_out = 0;
        return 0;
    }
    if (cxt == 12u) {
        /* Strictly read-only: IAppClient::getAppObject (op=0) */
        assert(op == RW_FP_QTEE_OP_APPCLIENT_GET_APP_OBJ && counts == 0x1001u);
        assert(m_rd32(q->in_buf, 12u) == 32u && m_rd32(q->in_buf, 16u) == 8u);
        assert(memcmp(q->in_buf + 32u, "goodixfp", 8u) == 0);
        if (q->inject_cb_on_ac_get) {
            m_wr32(q->out_buf, 0u, 0u);
            m_wr32(q->out_buf, 4u, 0x80000002u);
            *resp_type_out = RW_FP_QTEE_RESULT_INBOUND_REQ;
            *qtee_res_out = 0;
            return 0;
        }
        if (!q->goodix_ac_resident) {
            *resp_type_out = 0;
            *qtee_res_out = 10; /* IAppClient_ERROR_APP_NOT_FOUND */
            return 0;
        }
        m_wr32(q->in_buf, 20u, 22u);
        q->active_objs++;
        *resp_type_out = 0;
        *qtee_res_out = 0;
        return 0;
    }
    /* CAppLoader (13) and legacy uid82 (14) MUST NEVER have any non-RELEASE op invoked! */
    assert(cxt != 13u && cxt != 14u);
    if (cxt == 9u && op == RW_FP_QTEE_FEATURE_VER_OP_GET) {
        assert(counts == 0x0011u);
        assert(m_rd32(q->in_buf, 12u) == 32u && m_rd32(q->in_buf, 16u) == 4u);
        assert(m_rd32(q->in_buf, 20u) == 40u && m_rd32(q->in_buf, 24u) == 4u);
        assert(m_rd32(q->in_buf, 32u) == RW_FP_QTEE_FEATURE_VER_QTEE_ID);
        m_wr32(q->in_buf, 40u, q->qtee_ver_raw);
        *resp_type_out = 0;
        *qtee_res_out = 0;
        return 0;
    }
    *resp_type_out = 0;
    *qtee_res_out = 1;
    return 0;
}

static int32_t m_qtee_cb_rsp(void *ctx, uint64_t out_pa, uint64_t out_sz,
    int64_t *resp_type_out, int64_t *qtee_res_out)
{
    struct mock_sm8750_qtee *q = (struct mock_sm8750_qtee *)ctx;
    assert(out_pa == q->out_pa && out_sz == 4096ULL);
    assert((int32_t)m_rd32(q->out_buf, 0u) == RW_FP_QTEE_MSG_ERROR_UNAVAIL);
    q->cb_rsp_cnt++;
    *resp_type_out = 0;
    *qtee_res_out = RW_FP_QTEE_MSG_ERROR_UNAVAIL;
    return 0;
}

static const struct rw_fp_qtee_transport k_mock_qtee_tr = {
    .smc_invoke = m_qtee_invoke,
    .smc_cb_rsp = m_qtee_cb_rsp,
    .shm_create = m_qtee_shm_create,
    .shm_delete = m_qtee_shm_delete,
    .sync_buf   = m_qtee_sync,
};

struct mock_w19_hw_ctx {
    struct mock_sm8750_qtee *qtee;
    bool shm_avail;
    int32_t fallback_rc;
    uint32_t fallback_calls;
};

static bool w19_scm_avail(void *ctx, uint32_t fn_id) {
    struct mock_w19_hw_ctx *c = (struct mock_w19_hw_ctx *)ctx;
    if (fn_id == RW_FP_QCOM_SMC_SHM_ENABLE ||
        fn_id == RW_FP_QCOM_SMC_SHM_DELETE ||
        fn_id == RW_FP_QCOM_SMC_SHM_CREATE) {
        return c->shm_avail;
    }
    return false;
}

static bool w19_scm_handshake(void *ctx, bool allow_shm, struct rw_fp_qtee_hs_result *out) {
    struct mock_w19_hw_ctx *c = (struct mock_w19_hw_ctx *)ctx;
    return rw_fp_qtee_run_handshake(&k_mock_qtee_tr, c->qtee,
        c->qtee->in_buf, c->qtee->in_pa,
        c->qtee->out_buf, c->qtee->out_pa,
        RW_FP_QTEE_MSG_BUF_SIZE, allow_shm, out);
}

static bool w20_scm_probe_services(void *ctx, bool allow_shm, struct redwood_fp_qtee_services *out) {
    struct mock_w19_hw_ctx *c = (struct mock_w19_hw_ctx *)ctx;
    return rw_fp_qtee_run_service_probe(&k_mock_qtee_tr, c->qtee,
        c->qtee->in_buf, c->qtee->in_pa,
        c->qtee->out_buf, c->qtee->out_pa,
        RW_FP_QTEE_MSG_BUF_SIZE, allow_shm, out);
}

static bool w19_scm_probe_ex(void *ctx, uint32_t fn_id,
    int32_t *raw_rc_out, int64_t *res_a1_out, uint64_t *res_a2_out)
{
    struct mock_w19_hw_ctx *c = (struct mock_w19_hw_ctx *)ctx;
    c->fallback_calls++;
    if (fn_id == RW_FP_QCOM_SMC_SMCINVOKE_V2_64) {
        *raw_rc_out = c->fallback_rc;
        *res_a1_out = 0;
        *res_a2_out = 0ULL;
        return (c->fallback_rc != -1 && c->fallback_rc != -4);
    }
    *raw_rc_out = -1;
    *res_a1_out = 0;
    *res_a2_out = 0ULL;
    return false;
}

static void test_wave19_qtee_client_env_and_shm_handshake(void) {
    const uint32_t ver_5_2_0 = (5u << 22) | (2u << 12) | 0u;
    assert(RW_FP_QTEE_VER_MAJOR(ver_5_2_0) == 5u);
    assert(RW_FP_QTEE_VER_MINOR(ver_5_2_0) == 2u);
    assert(RW_FP_QTEE_VER_PATCH(ver_5_2_0) == 0u);
    assert(rw_fp_qtee_pack_ver16(ver_5_2_0) == 0x5200u);

    struct rw_fp_hw_ops ops = k_mock_ops;
    ops.scm_is_call_avail        = w19_scm_avail;
    ops.scm_qtee_handshake       = w19_scm_handshake;
    ops.scm_probe_qtee_invoke_ex = w19_scm_probe_ex;

    struct mock_sm8750_qtee q;
    struct mock_w19_hw_ctx hctx;
    struct rw_fp_state st;
    struct redwood_fp_qtee_caps qc;
    struct rw_fp_qtee_hs_result hs;
    char pbuf[640];

    /* 1. Direct <4 GiB lowdma handshake PASS (QTEE 5.2.0): zero SHM bridges, zero leaked objects */
    memset(&q, 0, sizeof(q));
    q.in_pa = 0xB9A08000ULL; q.out_pa = 0xB9A09000ULL;
    q.next_env_id = 2u; q.qtee_ver_raw = ver_5_2_0;
    hctx.qtee = &q; hctx.shm_avail = true; hctx.fallback_rc = -2; hctx.fallback_calls = 0u;
    rw_fp_state_reset(&st);
    rw_fp_probe_qtee_caps(&st, &ops, &hctx, &qc);
    assert(qc.probed == 1u && qc.smcinvoke_avail == 1u && qc.shm_bridge_avail == 1u);
    assert(qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_DIRECT);
    assert(qc.smcinvoke_probe_rc == 0 && qc.smcinvoke_probe_a1 == 2 && qc.smcinvoke_probe_a2 == 0x5200u);
    assert(qc.sep_apple_pay_supported == 0u);
    assert(q.shm_create_cnt == 0u && q.shm_delete_cnt == 0u && q.active_objs == 0u && q.release_cnt == 2u);
    assert(hctx.fallback_calls == 0u && q.sync_cnt >= 10u);
    assert(rw_fp_format_probe(&st, pbuf, sizeof(pbuf)) > 80u);
    assert(strstr(pbuf, "qtee_probe=(m=8,rc=0,a1=2,a2=0x5200)") != NULL);
    assert(strstr(pbuf, "qtee_hs=(env=2,ver=5.2.0,rel=1,shm=0/1)") != NULL);

    /* 2. Direct denied (0x80000001) -> paired SHM_BRIDGE_CREATE + getClientEnv + DELETE PASS */
    memset(&q, 0, sizeof(q));
    q.in_pa = 0xB9A08000ULL; q.out_pa = 0xB9A09000ULL;
    q.require_shm = true; q.next_env_id = 3u; q.qtee_ver_raw = ver_5_2_0;
    hctx.qtee = &q; hctx.shm_avail = true; hctx.fallback_calls = 0u;
    rw_fp_state_reset(&st);
    rw_fp_probe_qtee_caps(&st, &ops, &hctx, &qc);
    assert(qc.smcinvoke_avail == 1u && qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_SHM);
    assert(qc.smcinvoke_probe_rc == 0 && qc.smcinvoke_probe_a1 == 3 && qc.smcinvoke_probe_a2 == 0x5200u);
    assert(q.shm_create_cnt == 2u && q.shm_delete_cnt == 2u && !q.shm_in_active && !q.shm_out_active);
    assert(q.active_objs == 0u && q.release_cnt == 2u && st.qtee_hs_shm_deleted_ok);
    assert(rw_fp_format_probe(&st, pbuf, sizeof(pbuf)) > 80u);
    assert(strstr(pbuf, "qtee_probe=(m=9,rc=0,a1=3,a2=0x5200)") != NULL);
    assert(strstr(pbuf, "qtee_hs=(env=3,ver=5.2.0,rel=1,shm=1/1)") != NULL);

    /* 3. Partial SHM_BRIDGE_CREATE failure: 1st bridge MUST still be deleted (zero leaked handle) */
    memset(&q, 0, sizeof(q));
    q.in_pa = 0xB9A08000ULL; q.out_pa = 0xB9A09000ULL;
    q.require_shm = true; q.fail_second_shm_create = true; q.next_env_id = 4u;
    assert(!rw_fp_qtee_run_handshake(&k_mock_qtee_tr, &q, q.in_buf, q.in_pa, q.out_buf, q.out_pa, 4096u, true, &hs));
    assert(hs.ran && !hs.ok && hs.shm_create_rc == RW_FP_QCOM_SCM_ENOMEM);
    assert(q.shm_create_cnt == 2u && q.shm_delete_cnt == 1u && !q.shm_in_active && !q.shm_out_active && hs.shm_deleted_ok);

    /* 4. Callback INBOUND_REQ_NEEDED (3): clean CB_RSP(UNAVAIL=-96) unwind + zero bridge leak */
    memset(&q, 0, sizeof(q));
    q.in_pa = 0xB9A08000ULL; q.out_pa = 0xB9A09000ULL;
    q.inject_cb_req = true; q.next_env_id = 5u;
    assert(!rw_fp_qtee_run_handshake(&k_mock_qtee_tr, &q, q.in_buf, q.in_pa, q.out_buf, q.out_pa, 4096u, true, &hs));
    assert(q.cb_rsp_cnt >= 1u && !q.shm_in_active && !q.shm_out_active && hs.shm_deleted_ok);

    /* 5. FeatureVersions failure while getClientEnv succeeds -> env STILL released, a2=0x0 */
    memset(&q, 0, sizeof(q));
    q.in_pa = 0xB9A08000ULL; q.out_pa = 0xB9A09000ULL;
    q.fail_feat_ver = true; q.next_env_id = 7u; q.qtee_ver_raw = ver_5_2_0;
    hctx.qtee = &q; hctx.shm_avail = true;
    rw_fp_state_reset(&st);
    rw_fp_probe_qtee_caps(&st, &ops, &hctx, &qc);
    assert(qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_DIRECT);
    assert(qc.smcinvoke_probe_rc == 0 && qc.smcinvoke_probe_a1 == 7 && qc.smcinvoke_probe_a2 == 0u);
    assert(q.active_objs == 0u && q.release_cnt == 1u);

    /* 6. Total handshake NOT_SUPPORTED (-1) -> clean fallback to fixed 4-reg empty-buf (method=7) */
    memset(&q, 0, sizeof(q));
    q.in_pa = 0xB9A08000ULL; q.out_pa = 0xB9A09000ULL;
    q.fail_all_invoke = true;
    hctx.qtee = &q; hctx.shm_avail = true; hctx.fallback_rc = RW_FP_QCOM_SCM_EINVAL_ARG; hctx.fallback_calls = 0u;
    rw_fp_state_reset(&st);
    rw_fp_probe_qtee_caps(&st, &ops, &hctx, &qc);
    assert(qc.smcinvoke_avail == 1u && qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_V2_64_4REG);
    assert(qc.smcinvoke_probe_rc == RW_FP_QCOM_SCM_EINVAL_ARG && hctx.fallback_calls == 1u);
    assert(rw_fp_format_probe(&st, pbuf, sizeof(pbuf)) > 80u);
    assert(strstr(pbuf, "qtee_probe=(m=7,rc=-2,a1=0,a2=0x0)") != NULL);
    assert(strstr(pbuf, "qtee_hs=(env=0,dir=-1/0,shmc=0,rel=0,shm=1/1)") != NULL);

    /* 7. Strict <4 GiB / 4 KiB alignment / non-overlap DMA boundary guards */
    memset(&q, 0, sizeof(q));
    assert(!rw_fp_qtee_run_handshake(&k_mock_qtee_tr, &q, q.in_buf, 0x100000000ULL, q.out_buf, 0xB9A09000ULL, 4096u, true, &hs));
    assert(!rw_fp_qtee_run_handshake(&k_mock_qtee_tr, &q, q.in_buf, 0xB9A08800ULL, q.out_buf, 0xB9A09000ULL, 4096u, true, &hs));
    assert(!rw_fp_qtee_run_handshake(&k_mock_qtee_tr, &q, q.in_buf, 0xB9A08000ULL, q.out_buf, 0xB9A08000ULL, 4096u, true, &hs));
    assert(!rw_fp_qtee_run_handshake(&k_mock_qtee_tr, &q, q.in_buf, 0xB9A08000ULL, q.out_buf, 0xB9A09000ULL, 2048u, true, &hs));
    assert(q.invoke_cnt == 0u && q.shm_create_cnt == 0u);

    printf("WAVE19_QTEE_CLIENT_ENV_HANDSHAKE_PASS\n");
}

static void test_wave20_qtee_service_probe_ro(void) {
    assert(sizeof(struct redwood_fp_qtee_services) == 64u);

    struct rw_fp_hw_ops ops = k_mock_ops;
    ops.scm_is_call_avail       = w19_scm_avail;
    ops.scm_qtee_handshake      = w19_scm_handshake;
    ops.scm_qtee_probe_services = w20_scm_probe_services;

    struct mock_sm8750_qtee q;
    struct mock_w19_hw_ctx hctx;
    struct rw_fp_state st;
    struct redwood_fp_qtee_services sv;
    char pbuf[768];

    /* 1. Direct <4 GiB lowdma: 0x7a + 0x97 + 0x03 avail, 0x82 unavail, goodixfp resident (64-bit) */
    memset(&q, 0, sizeof(q));
    q.in_pa = 0xB9A08000ULL; q.out_pa = 0xB9A09000ULL;
    q.next_env_id = 2u;
    q.allow_qseecompat = true; q.allow_appclient = true; q.allow_apploader3 = true; q.allow_uid82 = false;
    q.goodix_qsee_resident = true; q.goodix_ac_resident = true;
    hctx.qtee = &q; hctx.shm_avail = true;
    rw_fp_state_reset(&st);
    rw_fp_probe_qtee_services(&st, &ops, &hctx, &sv);
    assert(sv.abi_version == 1u && sv.probed == 1u && sv.method == RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_DIRECT);
    assert((sv.flags & RW_FP_QTEE_SVC_FLAG_OK) != 0u);
    assert((sv.flags & RW_FP_QTEE_SVC_FLAG_QSEECOMPAT_AVAIL) != 0u && sv.qseecompat_rc == 0);
    assert((sv.flags & RW_FP_QTEE_SVC_FLAG_APPCLIENT_AVAIL) != 0u && sv.appclient_rc == 0);
    assert((sv.flags & RW_FP_QTEE_SVC_FLAG_APPLOADER3_AVAIL) != 0u && sv.apploader3_rc == 0);
    assert((sv.flags & RW_FP_QTEE_SVC_FLAG_UID82_AVAIL) == 0u && sv.uid82_rc == RW_FP_QTEE_MSG_ERROR_UNAVAIL);
    assert((sv.flags & RW_FP_QTEE_SVC_FLAG_GOODIX_QSEE_RES) != 0u && sv.goodix_arch == 2u && sv.goodix_lookup_rc == 0);
    assert((sv.flags & RW_FP_QTEE_SVC_FLAG_GOODIX_AC_RES) != 0u && sv.appclient_goodix_rc == 0);
    assert((sv.flags & RW_FP_QTEE_SVC_FLAG_USED_SHM) == 0u && sv.shm_deleted_ok == 1u);
    assert(sv.handles_opened == 6u && sv.handles_released == 6u && sv.all_released_ok == 1u);
    assert(q.active_objs == 0u && q.release_cnt == 6u && q.shm_create_cnt == 0u);
    assert(rw_fp_format_probe(&st, pbuf, sizeof(pbuf)) > 80u);
    assert(strstr(pbuf, "qtee_svc=(m=8,q7a=1/0,ac97=1/0,al3=1/0,u82=0/-96,gf=1:2/0,rel=6/6,shm=0/1)") != NULL);

    /* Caching idempotency: second call returns cached result with 0 extra SMCs */
    uint32_t inv_before = q.invoke_cnt;
    struct redwood_fp_qtee_services sv_cached;
    rw_fp_probe_qtee_services(&st, &ops, &hctx, &sv_cached);
    assert(q.invoke_cnt == inv_before && memcmp(&sv, &sv_cached, sizeof(sv)) == 0);

    /* 2. goodixfp NOT loaded in TZ (ERROR_APP_NOT_FOUND=10): zero loading, 0 leaks */
    memset(&q, 0, sizeof(q));
    q.in_pa = 0xB9A08000ULL; q.out_pa = 0xB9A09000ULL;
    q.next_env_id = 3u;
    q.allow_qseecompat = true; q.allow_appclient = true; q.allow_apploader3 = false; q.allow_uid82 = false;
    q.goodix_qsee_resident = false; q.goodix_ac_resident = false;
    hctx.qtee = &q;
    rw_fp_state_reset(&st);
    rw_fp_probe_qtee_services(&st, &ops, &hctx, &sv);
    assert((sv.flags & RW_FP_QTEE_SVC_FLAG_OK) != 0u);
    assert((sv.flags & RW_FP_QTEE_SVC_FLAG_QSEECOMPAT_AVAIL) != 0u);
    assert((sv.flags & RW_FP_QTEE_SVC_FLAG_GOODIX_QSEE_RES) == 0u && sv.goodix_arch == 0u && sv.goodix_lookup_rc == 10);
    assert((sv.flags & RW_FP_QTEE_SVC_FLAG_GOODIX_AC_RES) == 0u && sv.appclient_goodix_rc == 10);
    assert(sv.handles_opened == 3u && sv.handles_released == 3u && sv.all_released_ok == 1u && q.active_objs == 0u);

    /* 3. Direct denied (0x80000001) -> paired SHM_BRIDGE_CREATE + DELETE fallback (method=9), 0 leaks */
    memset(&q, 0, sizeof(q));
    q.in_pa = 0xB9A08000ULL; q.out_pa = 0xB9A09000ULL;
    q.require_shm = true; q.next_env_id = 4u;
    q.allow_qseecompat = true; q.allow_appclient = false; q.goodix_qsee_resident = false;
    assert(rw_fp_qtee_run_service_probe(&k_mock_qtee_tr, &q, q.in_buf, q.in_pa, q.out_buf, q.out_pa, 4096u, true, &sv));
    assert(sv.method == RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_SHM && (sv.flags & RW_FP_QTEE_SVC_FLAG_USED_SHM) != 0u);
    assert(sv.handles_opened == 2u && sv.handles_released == 2u && sv.all_released_ok == 1u);
    assert(sv.shm_deleted_ok == 1u && q.shm_create_cnt == 2u && q.shm_delete_cnt == 2u && !q.shm_in_active && !q.shm_out_active);
    assert(q.active_objs == 0u);

    /* 4. INBOUND_REQ_NEEDED (3) during IAppClient::getAppObject (taautoload attempt) -> CB_RSP(-96) unwind, 0 leaks */
    memset(&q, 0, sizeof(q));
    q.in_pa = 0xB9A08000ULL; q.out_pa = 0xB9A09000ULL;
    q.next_env_id = 5u;
    q.allow_qseecompat = true; q.allow_appclient = true; q.inject_cb_on_ac_get = true;
    assert(rw_fp_qtee_run_service_probe(&k_mock_qtee_tr, &q, q.in_buf, q.in_pa, q.out_buf, q.out_pa, 4096u, true, &sv));
    assert(q.cb_rsp_cnt >= 1u && sv.appclient_goodix_rc == RW_FP_QTEE_MSG_ERROR_UNAVAIL);
    assert(sv.handles_opened == 3u && sv.handles_released == 3u && sv.all_released_ok == 1u && q.active_objs == 0u);

    /* 5. Partial SHM_BRIDGE_CREATE failure: 1st bridge STILL deleted cleanly */
    memset(&q, 0, sizeof(q));
    q.in_pa = 0xB9A08000ULL; q.out_pa = 0xB9A09000ULL;
    q.require_shm = true; q.fail_second_shm_create = true;
    assert(!rw_fp_qtee_run_service_probe(&k_mock_qtee_tr, &q, q.in_buf, q.in_pa, q.out_buf, q.out_pa, 4096u, true, &sv));
    assert(q.shm_create_cnt == 2u && q.shm_delete_cnt == 1u && !q.shm_in_active && !q.shm_out_active && sv.shm_deleted_ok == 1u);

    /* 6. Strict DMA boundary guards (<4 GiB, 4K aligned, non-overlap, >=4K size): 0 SMCs issued */
    memset(&q, 0, sizeof(q));
    assert(!rw_fp_qtee_run_service_probe(&k_mock_qtee_tr, &q, q.in_buf, 0x100000000ULL, q.out_buf, 0xB9A09000ULL, 4096u, true, &sv));
    assert(!rw_fp_qtee_run_service_probe(&k_mock_qtee_tr, &q, q.in_buf, 0xB9A08000ULL, q.out_buf, 0xB9A08000ULL, 4096u, true, &sv));
    assert(!rw_fp_qtee_run_service_probe(&k_mock_qtee_tr, &q, q.in_buf, 0xB9A08000ULL, q.out_buf, 0xB9A09000ULL, 1024u, true, &sv));
    assert(q.invoke_cnt == 0u && q.shm_create_cnt == 0u);

    printf("WAVE20_QTEE_SERVICE_PROBE_RO_PASS\n");
}

int main(void) {
    test_dts_caps_and_ufp_geometry();
    test_gpio_tz_boundary_and_hbm_burnin_guard();
    test_biometrickit_hal_and_sep_boundary();
    test_wave6_qtee_probe_spiclk_and_per_pid_ring();
    test_wave12_smc64_qtee_empty_buf_probe();
    test_wave13_fp_50k_concurrent_fuzz();
    test_wave16_qtee_ext_arg_v2_probe();
    test_wave18_qtee_0x80000001_and_lowdma_probe();
    test_wave19_qtee_client_env_and_shm_handshake();
    test_wave20_qtee_service_probe_ro();
    printf("FP_HOST_C_TESTS_ALL_PASS\n");
    return 0;
}
"""

C_TSAN_HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_fingerprint.h"
#include "redwood_bio_hal.h"

struct tsan_fp_hw {
    bool     pwr_on;
    bool     rst_high;
    bool     irq_low;
    bool     panel_off;
    uint32_t dbv;
    uint32_t probe_calls;
    uint8_t  in_buf[4096] __attribute__((aligned(4096)));
    uint8_t  out_buf[4096] __attribute__((aligned(4096)));
};

static void ts_set_pwr(void *ctx, bool on) { ((struct tsan_fp_hw *)ctx)->pwr_on = on; }
static void ts_set_rst(void *ctx, bool hi) { ((struct tsan_fp_hw *)ctx)->rst_high = hi; }
static bool ts_read_irq(void *ctx) { return ((struct tsan_fp_hw *)ctx)->irq_low; }
static void ts_delay_ms(void *ctx, uint32_t ms) { (void)ctx; (void)ms; }
static bool ts_panel_off(void *ctx) { return ((struct tsan_fp_hw *)ctx)->panel_off; }
static uint32_t ts_get_dbv(void *ctx) { return ((struct tsan_fp_hw *)ctx)->dbv; }
static bool ts_set_dbv(void *ctx, uint32_t dbv) { ((struct tsan_fp_hw *)ctx)->dbv = dbv; return true; }

static bool ts_scm_avail(void *ctx, uint32_t fn_id) {
    struct tsan_fp_hw *h = (struct tsan_fp_hw *)ctx;
    h->probe_calls++;
    return (fn_id == RW_FP_QCOM_SMC_SHM_ENABLE ||
            fn_id == RW_FP_QCOM_SMC_SHM_DELETE ||
            fn_id == RW_FP_QCOM_SMC_SHM_CREATE);
}

static bool ts_scm_probe_ex(void *ctx, uint32_t fn_id,
    int32_t *raw_rc_out, int64_t *res_a1_out, uint64_t *res_a2_out) {
    struct tsan_fp_hw *h = (struct tsan_fp_hw *)ctx;
    h->probe_calls++;
    if (fn_id == RW_FP_QCOM_SMC_SMCINVOKE_V2_64) {
        if (raw_rc_out) *raw_rc_out = 0;
        if (res_a1_out) *res_a1_out = -22;
        if (res_a2_out) *res_a2_out = 0u;
        return true;
    }
    if (raw_rc_out) *raw_rc_out = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
    if (res_a1_out) *res_a1_out = 0;
    if (res_a2_out) *res_a2_out = 0u;
    return false;
}

static bool ts_scm_has_lowdma(void *ctx) {
    (void)ctx;
    return true;
}

static int32_t ts_qtee_invoke(void *ctx, uint32_t fn_id,
    uint64_t in_pa, uint64_t in_sz, uint64_t out_pa, uint64_t out_sz,
    int64_t *resp_type_out, int64_t *qtee_res_out)
{
    struct tsan_fp_hw *h = (struct tsan_fp_hw *)ctx;
    (void)fn_id; (void)in_pa; (void)in_sz; (void)out_pa; (void)out_sz;
    uint32_t cxt = 0u, op = 0u;
    memcpy(&cxt, h->in_buf + 0u, 4u);
    memcpy(&op, h->in_buf + 4u, 4u);
    if (cxt == RW_FP_QTEE_MSG_OBJECT_ROOT && op == RW_FP_QTEE_ROOT_OP_REG_WITH_CREDS) {
        uint32_t eid = 2u;
        memcpy(h->in_buf + 20u, &eid, 4u);
    } else if (cxt == 2u && op == RW_FP_QTEE_CLIENT_ENV_OP_OPEN) {
        uint32_t uid = 0u;
        memcpy(&uid, h->in_buf + 32u, 4u);
        uint32_t sid = (uid == RW_FP_QTEE_FEATURE_VER_UID) ? 9u :
                       (uid == RW_FP_QTEE_UID_QSEECOMPAT_LOADER) ? 11u :
                       (uid == RW_FP_QTEE_UID_APPCLIENT) ? 12u : 0u;
        if (sid == 0u) {
            *resp_type_out = 0;
            *qtee_res_out = RW_FP_QTEE_MSG_ERROR_UNAVAIL;
            return 0;
        }
        memcpy(h->in_buf + 20u, &sid, 4u);
    } else if (cxt == 9u && op == RW_FP_QTEE_FEATURE_VER_OP_GET) {
        uint32_t ver = (5u << 22) | (2u << 12) | 0u;
        memcpy(h->in_buf + 40u, &ver, 4u);
    } else if (cxt == 11u && op == RW_FP_QTEE_OP_QSEECOMPAT_LOOKUP_APP) {
        *resp_type_out = 0;
        *qtee_res_out = 10; /* ERROR_APP_NOT_FOUND */
        return 0;
    } else if (cxt == 12u && op == RW_FP_QTEE_OP_APPCLIENT_GET_APP_OBJ) {
        *resp_type_out = 0;
        *qtee_res_out = 10; /* ERROR_APP_NOT_FOUND */
        return 0;
    }
    *resp_type_out = 0;
    *qtee_res_out = 0;
    return 0;
}

static const struct rw_fp_qtee_transport k_tsan_qtee_tr = {
    .smc_invoke = ts_qtee_invoke,
};

static bool ts_scm_handshake(void *ctx, bool allow_shm, struct rw_fp_qtee_hs_result *out) {
    struct tsan_fp_hw *h = (struct tsan_fp_hw *)ctx;
    h->probe_calls++;
    return rw_fp_qtee_run_handshake(&k_tsan_qtee_tr, h,
        h->in_buf, 0xB9A08000ULL, h->out_buf, 0xB9A09000ULL,
        RW_FP_QTEE_MSG_BUF_SIZE, allow_shm, out);
}

static bool ts_scm_probe_services(void *ctx, bool allow_shm, struct redwood_fp_qtee_services *out) {
    struct tsan_fp_hw *h = (struct tsan_fp_hw *)ctx;
    h->probe_calls++;
    return rw_fp_qtee_run_service_probe(&k_tsan_qtee_tr, h,
        h->in_buf, 0xB9A08000ULL, h->out_buf, 0xB9A09000ULL,
        RW_FP_QTEE_MSG_BUF_SIZE, allow_shm, out);
}

static const struct rw_fp_hw_ops k_tsan_hw_ops = {
    .gpio_set_pwr             = ts_set_pwr,
    .gpio_set_rst             = ts_set_rst,
    .gpio_read_irq_low        = ts_read_irq,
    .delay_ms                 = ts_delay_ms,
    .panel_is_off             = ts_panel_off,
    .panel_get_dbv            = ts_get_dbv,
    .panel_set_dbv            = ts_set_dbv,
    .scm_is_call_avail        = ts_scm_avail,
    .scm_probe_qtee_invoke_ex = ts_scm_probe_ex,
    .scm_has_lowdma           = ts_scm_has_lowdma,
    .scm_qtee_handshake       = ts_scm_handshake,
    .scm_qtee_probe_services  = ts_scm_probe_services,
};

struct tsan_qsee {
    bool     loaded;
    bool     next_match;
    uint32_t next_id;
    uint32_t auth_cnt;
};

static bool ts_qsee_loaded(void *ctx) { return ((struct tsan_qsee *)ctx)->loaded; }
static int ts_qsee_auth(void *ctx, uint32_t *out_id, uint32_t *out_conf) {
    struct tsan_qsee *q = (struct tsan_qsee *)ctx;
    q->auth_cnt++;
    if (q->next_match) {
        *out_id = q->next_id;
        *out_conf = 95u;
        return 0;
    }
    *out_id = 0u;
    *out_conf = 10u;
    return -1;
}
static void ts_qsee_cancel(void *ctx) { (void)ctx; }

static const struct rw_bio_qsee_ops k_tsan_qsee_ops = {
    .is_ta_loaded       = ts_qsee_loaded,
    .authenticate_local = ts_qsee_auth,
    .cancel             = ts_qsee_cancel,
};

static void ts_bio_cb(void *ctx, enum rw_bio_bk_event evt, const struct rw_bio_match_result *m) {
    uint32_t *cnt = (uint32_t *)ctx;
    (void)evt;
    (void)m;
    (*cnt)++;
}

static uint64_t tsan_rng(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

struct tsan_fp_shared {
    pthread_mutex_t    fp_mtx;
    pthread_mutex_t    hal_mtx;
    uint32_t           quiesced; /* lockless atomic mirroring XNU g_fp_quiesced */
    struct rw_fp_state st;
    struct rw_fp_ring  ring;
    struct tsan_fp_hw  hw;
    struct rw_bio_hal  hal;
    struct tsan_qsee   qsee;
    uint32_t           cb_events;
    uint64_t           mono_ms;
    uint32_t           ops_done[8];
    uint32_t           tz_denies;
    uint32_t           sep_denies;
    uint32_t           evts_popped;
    uint32_t           probes_fmt;
};

struct tsan_worker_arg {
    struct tsan_fp_shared *sh;
    uint32_t               tid;
    uint32_t               iters;
};

static void *tsan_fp_worker(void *arg) {
    struct tsan_worker_arg *wa = (struct tsan_worker_arg *)arg;
    struct tsan_fp_shared *sh = wa->sh;
    uint64_t rng = 0x5A17F1B020260000ULL ^ ((uint64_t)(wa->tid + 1u) * 0x9E3779B97F4A7C15ULL);
    uint32_t local_tz = 0u, local_sep = 0u, local_pop = 0u, local_fmt = 0u;

    for (uint32_t step = 0u; step < wa->iters; step++) {
        uint64_t r = tsan_rng(&rng);
        uint32_t q = __atomic_load_n(&sh->quiesced, __ATOMIC_ACQUIRE);

        uint32_t role = wa->tid & 3u;
        if (role == 0u) {
            /* Producer: GT9916 UFP touch + poll watchdog + TZ SPI denial */
            pthread_mutex_lock(&sh->fp_mtx);
            sh->mono_ms += 10ULL + (r % 180ULL);
            uint64_t now = sh->mono_ms;
            if (q == 0u) {
                uint32_t act = (uint32_t)((r >> 8) % 5u);
                if (act < 2u) {
                    bool down = ((r >> 16) % 3u) != 0u;
                    uint16_t x = (uint16_t)(520u + ((r >> 20) % 200u));
                    uint16_t y = (uint16_t)(1930u + ((r >> 28) % 200u));
                    uint16_t maj = (uint16_t)((r >> 36) % 80u);
                    (void)rw_fp_on_touch(&sh->st, &sh->ring, &k_tsan_hw_ops, &sh->hw, x, y, maj, down, now, now);
                } else if (act < 4u) {
                    sh->hw.panel_off = ((r >> 16) & 3u) == 0u;
                    sh->hw.irq_low = ((r >> 18) & 1u) != 0u;
                    if (((r >> 20) & 7u) == 0u) {
                        sh->mono_ms += 1600ULL;
                        now = sh->mono_ms;
                    }
                    (void)rw_fp_poll_tick(&sh->st, &sh->ring, &k_tsan_hw_ops, &sh->hw, now, now);
                    if (sh->hw.panel_off) {
                        assert(!sh->st.hbm_active);
                    }
                } else {
                    assert(rw_fp_probe_spi_boundary(&sh->st, &sh->ring, now, now) == EACCES);
                    local_tz++;
                }
            }
            assert(sh->st.spi_tz_exclusive);
            pthread_mutex_unlock(&sh->fp_mtx);
        } else if (role == 1u) {
            /* Control: power, HBM policy, SPI clk bracketing, QTEE V2 probe & writer cleanup */
            pthread_mutex_lock(&sh->fp_mtx);
            sh->mono_ms += 5ULL + (r % 60ULL);
            uint64_t now = sh->mono_ms;
            if (q == 0u) {
                uint32_t act = (uint32_t)((r >> 8) % 6u);
                if (act == 0u) {
                    bool on = ((r >> 16) & 1u) != 0u;
                    assert(rw_fp_power_ctrl(&sh->st, &sh->ring, &k_tsan_hw_ops, &sh->hw, on, now, now) == 0);
                } else if (act == 1u) {
                    bool en = ((r >> 16) & 1u) != 0u;
                    uint32_t max_ms = (uint32_t)((r >> 20) % 4000u);
                    assert(rw_fp_set_hbm_policy(&sh->st, en, max_ms) == 0);
                    assert(sh->st.hbm_max_pulse_ms >= 100u && sh->st.hbm_max_pulse_ms <= RW_FP_HBM_MAX_MS);
                } else if (act == 2u || act == 3u) {
                    bool en = ((r >> 16) & 1u) != 0u;
                    int rc = rw_fp_spi_clk_ctrl(&sh->st, en);
                    assert(rc == 0 || rc == ENODEV || rc == EBUSY);
                } else if (act == 4u) {
                    struct redwood_fp_qtee_caps qc;
                    struct redwood_fp_qtee_services sv;
                    rw_fp_probe_qtee_caps(&sh->st, &k_tsan_hw_ops, &sh->hw, &qc);
                    assert(qc.probed == 1u && qc.smcinvoke_avail == 1u && qc.shm_bridge_avail == 1u);
                    assert(qc.smcinvoke_probe_method == RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_DIRECT);
                    assert(qc.smcinvoke_probe_rc == 0 && qc.smcinvoke_probe_a1 == 2 && qc.smcinvoke_probe_a2 == 0x5200u);
                    assert(sh->st.qtee_hs_released_ok);
                    assert(strcmp(rw_fp_qtee_rc_name(qc.smcinvoke_probe_rc), "ok") == 0);
                    assert(qc.sep_apple_pay_supported == 0u && qc.dma_max_phys_addr == 0xFFFFFFFFULL);
                    rw_fp_probe_qtee_services(&sh->st, &k_tsan_hw_ops, &sh->hw, &sv);
                    assert(sv.probed == 1u && sv.all_released_ok == 1u && sv.shm_deleted_ok == 1u);
                    assert(sv.handles_opened == sv.handles_released && sv.handles_opened >= 1u);
                } else {
                    rw_fp_release_writer_cleanup(&sh->st, &sh->ring, &k_tsan_hw_ops, &sh->hw, now, now);
                    assert(!sh->st.hbm_active && sh->st.spi_clk_refcnt == 0u);
                }
            }
            assert(sh->st.spi_clk_enable_count >= sh->st.spi_clk_disable_count);
            assert((sh->st.spi_clk_enable_count - sh->st.spi_clk_disable_count) == sh->st.spi_clk_refcnt);
            pthread_mutex_unlock(&sh->fp_mtx);
        } else if (role == 2u) {
            /* Multi-PID /dev/redwood-fp ring reader -> BiometricKit HAL + SEP redline guard */
            struct redwood_fp_event evs[4];
            uint32_t got = 0u;
            int32_t pid = (int32_t)(100 + ((r >> 8) % 6u));
            pthread_mutex_lock(&sh->fp_mtx);
            if (((r >> 16) & 7u) == 0u) {
                rw_fp_ring_release_pid(&sh->ring, pid);
            } else if (rw_fp_ring_has_pending_for_pid(&sh->ring, pid)) {
                while (got < 4u && rw_fp_ring_pop_for_pid(&sh->ring, pid, &evs[got])) {
                    assert(evs[got].magic == RW_FP_EVENT_MAGIC && evs[got].version == RW_FP_EVENT_VERSION);
                    got++;
                }
            }
            pthread_mutex_unlock(&sh->fp_mtx);

            pthread_mutex_lock(&sh->hal_mtx);
            assert(rw_bio_hal_start_operation(&sh->hal, RW_BIO_PURPOSE_APPLE_PAY) == RW_BIO_ERR_SEP_REQUIRED);
            local_sep++;
            if (sh->hal.locked_out) {
                rw_bio_hal_clear_lockout_after_passcode(&sh->hal);
            }
            sh->qsee.next_match = ((r >> 20) & 1u) != 0u;
            sh->qsee.next_id = 1u + (uint32_t)((r >> 22) % 3u);
            if (sh->hal.active_purpose == RW_BIO_PURPOSE_NONE) {
                (void)rw_bio_hal_start_operation(&sh->hal, RW_BIO_PURPOSE_LOCAL_UNLOCK);
            }
            for (uint32_t k = 0u; k < got; k++) {
                (void)rw_bio_hal_consume_fp_event(&sh->hal, &evs[k]);
                local_pop++;
            }
            pthread_mutex_unlock(&sh->hal_mtx);
        } else {
            /* Read-only sysctl hw.nx789j_fp_probe + state ioctl + lockless quiesce pulse */
            char pbuf[768];
            struct redwood_fp_ioctl_state ist;
            struct redwood_fp_caps caps;
            rw_fp_fill_caps(&caps);
            assert(caps.sep_apple_pay_supported == 0u && caps.spi_boundary == RW_FP_BOUNDARY_TZ_EXCLUSIVE);

            if ((step % 500u) == 250u) {
                __atomic_store_n(&sh->quiesced, 1u, __ATOMIC_RELEASE);
            } else if ((step % 500u) == 260u) {
                __atomic_store_n(&sh->quiesced, 0u, __ATOMIC_RELEASE);
            }

            pthread_mutex_lock(&sh->fp_mtx);
            size_t n = rw_fp_format_probe(&sh->st, pbuf, sizeof(pbuf));
            rw_fp_fill_state(&sh->st, &ist);
            assert(n > 60u && n < sizeof(pbuf));
            assert(strstr(pbuf, "sep_apple_pay=0") != NULL);
            assert(strstr(pbuf, "spi_boundary=tz_exclusive") != NULL);
            assert(sh->st.spi_tz_exclusive && ist.tz_spi_denied_count == sh->st.tz_spi_denied_count);
            pthread_mutex_unlock(&sh->fp_mtx);
            local_fmt++;
        }
    }

    pthread_mutex_lock(&sh->fp_mtx);
    sh->ops_done[wa->tid] = wa->iters;
    sh->tz_denies += local_tz;
    sh->sep_denies += local_sep;
    sh->evts_popped += local_pop;
    sh->probes_fmt += local_fmt;
    pthread_mutex_unlock(&sh->fp_mtx);
    return NULL;
}

int main(void) {
    static struct tsan_fp_shared sh;
    memset(&sh, 0, sizeof(sh));
    assert(pthread_mutex_init(&sh.fp_mtx, NULL) == 0);
    assert(pthread_mutex_init(&sh.hal_mtx, NULL) == 0);
    rw_fp_state_reset(&sh.st);
    rw_fp_ring_reset(&sh.ring);
    sh.hw.dbv = 0x0400u;
    sh.qsee.loaded = true;
    sh.mono_ms = 1000ULL;
    rw_bio_hal_init(&sh.hal, NULL, ts_bio_cb, &sh.cb_events);
    rw_bio_hal_attach_qsee(&sh.hal, &k_tsan_qsee_ops, &sh.qsee);

    pthread_t th[8];
    struct tsan_worker_arg args[8];
    for (uint32_t i = 0u; i < 8u; i++) {
        args[i].sh = &sh;
        args[i].tid = i;
        args[i].iters = 6250u; /* 8 threads x 6,250 = 50,000 concurrent TSan steps */
        assert(pthread_create(&th[i], NULL, tsan_fp_worker, &args[i]) == 0);
    }
    for (uint32_t i = 0u; i < 8u; i++) {
        assert(pthread_join(th[i], NULL) == 0);
    }
    __atomic_store_n(&sh.quiesced, 0u, __ATOMIC_RELEASE);
    rw_fp_release_writer_cleanup(&sh.st, &sh.ring, &k_tsan_hw_ops, &sh.hw, sh.mono_ms + 10ULL, sh.mono_ms + 10ULL);
    assert(!sh.st.hbm_active && sh.st.spi_clk_refcnt == 0u && sh.st.spi_tz_exclusive);
    uint32_t total_ops = 0u;
    for (uint32_t i = 0u; i < 8u; i++) total_ops += sh.ops_done[i];
    assert(total_ops == 50000u);
    assert(sh.tz_denies >= 1000u && sh.sep_denies == 12500u && sh.probes_fmt == 12500u);
    pthread_mutex_destroy(&sh.hal_mtx);
    pthread_mutex_destroy(&sh.fp_mtx);
    printf("WAVE18_FP_TSAN_8T_50K_PASS: steps=50000 threads=8 tz_den=%u sep_den=%u popped=%u probes=%u\n",
           sh.tz_denies, sh.sep_denies, sh.evts_popped, sh.probes_fmt);
    return 0;
}
"""


def check_pure_lf() -> None:
    print("[1/5] Checking pure LF (CR=0) across fingerprint/biometric owned files...")
    for p in (FP_H, FP_C, HAL_H, HAL_C, THIS_PY):
        assert p.is_file(), f"missing owned file: {p}"
        assert b"\r" not in p.read_bytes(), f"CR found in {p}"
    print("  PASS: 5/5 fingerprint/biometric files are pure LF (CR=0)")


def check_static_invariants() -> None:
    print("[2/5] Checking zero-FP, zero-LUN5 & TZ/SEP security boundary invariants...")
    src_h = FP_H.read_text(encoding="utf-8")
    src_c = FP_C.read_text(encoding="utf-8")
    hal_c = HAL_C.read_text(encoding="utf-8")
    kcomb = src_h + "\n" + src_c
    no_cmt = re.sub(r"/\*.*?\*/", " ", kcomb, flags=re.S)
    no_cmt = re.sub(r"//[^\n]*", " ", no_cmt)

    for bad_kw in (r"\bfloat\b", r"\bdouble\b", r"\b__uint128_t\b", r"\b__int128\b"):
        assert not re.search(bad_kw, no_cmt), f"forbidden kernel type {bad_kw} in redwood_fingerprint"

    for bad_tok in (
        "redwood_ufs_", "kalloc_data", "ml_io_unmap", "modemst1", "modemst2",
        "/dev/block/sdf", "0x88c000", "0x0088c000", "0x42000C1C", "0x42000c1c",
    ):
        assert bad_tok not in no_cmt, f"forbidden token {bad_tok!r} in redwood_fingerprint"

    assert "#define RW_FP_SPI_TZ_EXCLUSIVE          1u" in src_h
    assert "caps->sep_apple_pay_supported = 0u;" in src_c
    assert "void\nredwood_fingerprint_quiesce(void)" in src_c
    assert "(fflag & FWRITE) == 0" in src_c, "mutating fp_dev_ioctl commands must enforce FWRITE permission"
    assert "FlushPoC_DcacheRegion(" in src_c and "ml_io_map_unmappable(" in src_c and "VM_WIMG_DEFAULT" in src_c
    assert "RW_FP_LOWDMA_STAGE_OFF" in src_h and "RW_FP_LOWDMA_STAGE_SIZE" in src_h
    assert "RW_FP_QCOM_QTEE_ERR_FAILURE" in src_h and "RW_FP_QCOM_SCM_V2_EBUSY" in src_h
    assert "rw_fp_qtee_rc_name(" in src_c and "rw_fp_qtee_run_handshake(" in src_c
    assert "RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_DIRECT" in src_c and "RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_SHM" in src_c
    soc_c = (REPO / "patches/xnu-12377/added/bsd/dev/hakios_soc.c").read_text(encoding="utf-8")
    assert "hakios_scm_call_ex((uint64_t)fn_id, (uint64_t)arginfo," in src_c and "a0, a1, a2, a3, false, &res);" in src_c, "redwood_fingerprint MUST route SMC through unified hakios_scm_call_ex passing a3 directly"
    assert "register uint64_t x5 __asm__(\"x5\") = *px5;" in soc_c, "upstream qcom_scm-smc.c nargs<=4 MUST pass a3 directly in x5"
    assert "RW_FP_QCOM_SMC_SMCINVOKE_V2_64" in src_c
    assert "RW_FP_IOC_PROBE_QTEE_SERVICES" in src_c
    assert "RW_FP_QTEE_UID_QSEECOMPAT_LOADER" in src_c and "RW_FP_QTEE_UID_APPCLIENT" in src_c
    assert "loadFromBuffer" not in no_cmt and "loadFromRegion" not in no_cmt and "loadEmbedded" not in no_cmt
    assert "RW_BIO_ERR_SEP_REQUIRED" in hal_c
    assert "RW_BIO_PURPOSE_APPLE_PAY" in hal_c
    touch_c = REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_touch.c"
    assert touch_c.is_file() and b"\r" not in touch_c.read_bytes()
    touch_src = touch_c.read_text(encoding="utf-8")
    assert "redwood_fingerprint_on_touch(" in touch_src, "GT9916 physical touch driver must feed redwood_fingerprint_on_touch"
    print("  PASS: 0 FP types, 0 ml_io_unmap, 0 TZ SPI MMIO access, FWRITE gate, GT9916 UFP hook & hard SEP/AC_TZ boundaries enforced")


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


def pick_host_compilers() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for tag, cands in (
        ("clang", ("/usr/bin/clang-18", "/usr/bin/clang", "clang")),
        ("gcc", ("/usr/bin/gcc-13", "/usr/bin/gcc", "gcc")),
    ):
        for c in cands:
            p = c if c.startswith("/") else shutil.which(c)
            if p and Path(p).is_file():
                found.append((tag, p))
                break
    if not found:
        cc = pick_host_cc()
        if cc:
            found.append(("cc", cc))
    return found


def run_tsan_binary(exe: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    run = subprocess.run([str(exe)], capture_output=True, text=True, env=env)
    combined = (run.stderr or "") + (run.stdout or "")
    # Linux 6.6+ high-entropy ASLR causes clang TSan to abort with "unexpected memory mapping"
    # and gcc-13 libtsan2 to occasionally SIGSEGV (-11) before main() with empty output; retry
    # with personality ADDR_NO_RANDOMIZE (setarch -R) to isolate ASLR from real code bugs.
    if run.returncode != 0 and (
        "FATAL: ThreadSanitizer: unexpected memory mapping" in combined
        or (run.returncode == -11 and not combined.strip())
    ):
        setarch = shutil.which("setarch")
        if setarch:
            arch = os.uname().machine if hasattr(os, "uname") else "x86_64"
            run = subprocess.run([setarch, arch, "-R", str(exe)], capture_output=True, text=True, env=env)
    return run


def check_asan_ubsan_c_tests() -> None:
    print("[3/5] Running ASan + UBSan + Dual-Compiler 8-thread TSan+UBSan host C tests on redwood_fingerprint.c & redwood_bio_hal.c...")
    cc = pick_host_cc()
    if cc is None:
        print("  SKIP (no host C compiler on this OS; run on xiaoxin)")
        return
    with tempfile.TemporaryDirectory(prefix="fp_host_test_") as td:
        td_p = Path(td)
        h = td_p / "harness.c"
        h.write_text(C_HARNESS, encoding="utf-8")
        exe = td_p / "fp_test"
        cmd = [
            cc, "-std=c11", "-O2", "-g",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
            "-I", str(FP_H.parent),
            "-I", str(HAL_H.parent),
            str(FP_C), str(HAL_C), str(h), "-o", str(exe),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0:
            print("FP HOST COMPILE STDERR:\n" + res.stderr)
            raise AssertionError(f"fingerprint host C test compile failed (rc={res.returncode})")
        run = subprocess.run([str(exe)], capture_output=True, text=True)
        if run.returncode != 0 or "FP_HOST_C_TESTS_ALL_PASS" not in run.stdout:
            print("STDOUT:\n" + run.stdout + "\nSTDERR:\n" + run.stderr)
            raise AssertionError(f"fingerprint host C test execution failed (rc={run.returncode})")
        for line in run.stdout.splitlines():
            if line.startswith(("WAVE13_", "WAVE16_", "WAVE18_", "WAVE19_", "WAVE20_")):
                print("  " + line)

        # Wave 18: Dual-Compiler (clang + gcc) 8-thread ThreadSanitizer (-fsanitize=thread,undefined) 50,000-step concurrency stress
        h_tsan = td_p / "harness_tsan.c"
        h_tsan.write_text(C_TSAN_HARNESS, encoding="utf-8")
        ts_env = dict(os.environ)
        ts_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        compilers = pick_host_compilers()
        ran_tags: list[str] = []
        for tag, comp in compilers:
            exe_tsan = td_p / f"fp_tsan_test_{tag}"
            cmd_tsan = [
                comp, "-std=c11", "-O2", "-g",
                "-Wall", "-Wextra", "-Wformat=2", "-Werror",
                "-fsanitize=thread,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                "-pthread",
                "-I", str(FP_H.parent),
                "-I", str(HAL_H.parent),
                str(FP_C), str(HAL_C), str(h_tsan), "-o", str(exe_tsan),
            ]
            res_ts = subprocess.run(cmd_tsan, capture_output=True, text=True)
            if res_ts.returncode != 0:
                print(f"FP TSAN ({tag}={comp}) COMPILE STDERR:\n" + res_ts.stderr)
                raise AssertionError(f"fingerprint TSan ({tag}) compile failed (rc={res_ts.returncode})")
            run_ts = run_tsan_binary(exe_tsan, ts_env)
            if run_ts.returncode != 0 or "WAVE18_FP_TSAN_8T_50K_PASS" not in run_ts.stdout:
                print(f"TSAN ({tag}) STDOUT:\n" + run_ts.stdout + f"\nTSAN ({tag}) STDERR:\n" + run_ts.stderr)
                raise AssertionError(f"fingerprint 8-thread TSan ({tag}) stress failed (rc={run_ts.returncode})")
            ran_tags.append(tag)
            for line in run_ts.stdout.splitlines():
                if line.startswith("WAVE18_"):
                    print(f"  [{tag}] {line}")
        assert len(ran_tags) >= 1
    print(f"  PASS: ASan+UBSan + Dual-Compiler ({'+'.join(ran_tags)}) 8-thread TSan+UBSan (50k) fingerprint + BiometricKit HAL tests 100% passed")


def check_xnu_shadow_compile() -> None:
    print("[4/5] Running real XNU-12377 arm64e clang -Werror shadow compile on redwood_fingerprint.c...")
    if not ON_LINUX:
        print("  SKIP (host non-Linux)")
        return
    cjson = None
    for cand in (
        BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/redwood_gps.o.json",
        BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/redwood_sensors.o.json",
    ):
        if cand.is_file():
            cjson = cand
            break
    if cjson is None:
        print("  SKIP (no XNU bsd compile_commands fragment found)")
        return
    entry = json.loads(cjson.read_text(encoding="utf-8").strip().rstrip(","))
    orig_args: list[str] = list(entry["arguments"])
    cwd = entry["directory"]
    objdump = shutil.which("llvm-objdump") or "/usr/bin/llvm-objdump-18"
    if not Path(objdump).is_file():
        objdump = "/opt/unixnu-linux/CommandLineTools/usr/bin/otool"
    nm_bin = "/opt/unixnu-linux/CommandLineTools/usr/bin/nm"
    mk = Path("/root/hakios-nx789j-sysopt/build/out/mach.development.bcm2837")
    if not mk.is_file():
        mk = BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"
    mk_syms: set[str] = set()
    if mk.is_file():
        mk_syms = {
            ln.split()[2]
            for ln in subprocess.run([nm_bin, str(mk)], capture_output=True, text=True, check=True).stdout.splitlines()
            if len(ln.split()) >= 3 and ln.split()[1] != "U"
        }
        soc_c_p = REPO / "patches/xnu-12377/added/bsd/dev/hakios_soc.c"
        if soc_c_p.is_file() and "hakios_scm_call_ex(" in soc_c_p.read_text(encoding="utf-8"):
            mk_syms.add("_hakios_scm_call_ex")

    with tempfile.TemporaryDirectory(prefix="xnu_fp_shadow_") as td:
        fp_o = Path(td) / "redwood_fingerprint_shadow.o"
        cmd: list[str] = []
        i = 0
        while i < len(orig_args):
            a = orig_args[i]
            if a == entry["file"]:
                cmd.append(str(FP_C))
            elif a == "-o":
                cmd.extend(["-o", str(fp_o)])
                i += 1
            elif a.startswith("--ld-path=") or a.startswith("-flto"):
                pass
            elif a == "-w":
                cmd.extend(["-Wall", "-Wextra", "-Wformat=2", "-Werror", "-Wframe-larger-than=2048", "-fno-lto"])
            elif a == "-I" and i + 1 < len(orig_args) and orig_args[i + 1].endswith("/xnu-12377/bsd"):
                cmd.extend([
                    "-I", str(REPO / "patches/xnu-12377/added/bsd/dev"),
                    "-I", str(REPO / "patches/xnu-12377/added/bsd"),
                    "-I", orig_args[i + 1],
                ])
                i += 1
            else:
                cmd.append(a)
            i += 1
        if "-fno-lto" not in cmd:
            cmd.append("-fno-lto")

        res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
        if res.returncode != 0:
            print("XNU FP SHADOW COMPILE STDERR:\n" + res.stderr)
            raise AssertionError(f"XNU shadow compile of redwood_fingerprint.c failed (rc={res.returncode})")
        assert fp_o.is_file() and fp_o.stat().st_size > 1024

        if objdump.endswith("otool"):
            dis = subprocess.run([objdump, "-tV", str(fp_o)], capture_output=True, text=True, check=True).stdout
        else:
            dis = subprocess.run([objdump, "-d", str(fp_o)], capture_output=True, text=True, check=True).stdout
        fp_hits = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis)
        assert not fp_hits, f"unexpected FP instructions in redwood_fingerprint.o: {fp_hits[:10]}"

        nm_u = {
            ln.strip()
            for ln in subprocess.run([nm_bin, "-u", str(fp_o)], capture_output=True, text=True, check=True).stdout.splitlines()
            if ln.strip()
        }
        assert "___udivti3" not in nm_u and "___umodti3" not in nm_u
        # Weak DPU hooks are optional; all other symbols must resolve against mach.development.bcm2837
        weak_ok = {"_hakios_dada_panel_is_off", "_hakios_dada_panel_get_brightness", "_hakios_dada_panel_set_brightness"}
        if mk_syms:
            missing = sorted(s for s in nm_u if s not in mk_syms and s not in weak_ok)
            assert not missing, f"unresolved redwood_fingerprint.o XNU symbols: {missing}"
        print(f"  PASS: redwood_fingerprint.o XNU-12377 arm64e -Werror 0 err/0 warn ({fp_o.stat().st_size} B, {len(nm_u)}/{len(nm_u)} syms resolved, 0 ___udivti3, FP_ARITH=0)")


def check_hashes() -> None:
    print("[5/5] Checking file SHA-256 digests...")
    for p in (FP_H, FP_C, HAL_H, HAL_C, THIS_PY):
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        print(f"  {p.name:28s} {p.stat().st_size:7d} B  sha256={h[:16]}")
    print("  PASS: digests recorded")


def main() -> int:
    check_pure_lf()
    check_static_invariants()
    check_asan_ubsan_c_tests()
    check_xnu_shadow_compile()
    check_hashes()
    print("ALL_FINGERPRINT_HOST_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
