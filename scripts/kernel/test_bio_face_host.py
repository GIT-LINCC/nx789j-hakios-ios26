#!/usr/bin/env python3
"""Host ASan+UBSan test for redwood_bio_face.h (2D OV16A1Q descriptor, quality gate, lockout, path isolation)."""
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

HDR_DIR = Path(__file__).resolve().parents[2] / "userland"

C_TEST = r"""
#include <assert.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "redwood_bio_face.h"
#include "redwood_bio_ui_geom.h"

/* Deterministic synthetic face-like pattern (eyes, nose bridge, mouth, brow, cheek contour) */
static void make_face(uint8_t *buf, size_t w, size_t h, int person_id, float gain, float bias, int dx, int dy) {
    for (size_t y = 0; y < h; y++) {
        for (size_t x = 0; x < w; x++) {
            float fx = ((float)((int)x - dx) / (float)w) * 2.0f - 1.0f;
            float fy = ((float)((int)y - dy) / (float)h) * 2.0f - 1.0f;
            float v = 128.0f;
            if (person_id == 1) {
                /* Oval face + two dark eyes + bright nose + horizontal mouth */
                float oval = fx * fx * 3.0f + fy * fy * 2.0f;
                v = oval < 0.7f ? 175.0f - 40.0f * oval : 60.0f;
                float le = (fx + 0.16f) * (fx + 0.16f) + (fy + 0.12f) * (fy + 0.12f);
                float re = (fx - 0.16f) * (fx - 0.16f) + (fy + 0.12f) * (fy + 0.12f);
                if (le < 0.008f || re < 0.008f) v = 45.0f;
                if (fabsf(fx) < 0.04f && fy > -0.05f && fy < 0.14f) v += 30.0f;
                if (fabsf(fx) < 0.14f && fabsf(fy - 0.24f) < 0.03f) v = 70.0f;
                /* Fine personal texture */
                v += 14.0f * sinf(fx * 23.0f + fy * 11.0f);
            } else {
                /* Distinct geometric structure (person 2) */
                v = 110.0f + 50.0f * cosf(fx * 17.0f - fy * 19.0f) + 35.0f * sinf(fy * 29.0f);
                if (fx > 0.0f && fy < 0.0f) v -= 45.0f;
                if (fx < 0.0f && fy > 0.0f) v += 35.0f;
            }
            float p = v * gain + bias;
            if (p < 0.0f) p = 0.0f;
            if (p > 255.0f) p = 255.0f;
            buf[y * w + x] = (uint8_t)(p + 0.5f);
        }
    }
}

int main(void) {
    const size_t W = 320, H = 240;
    uint8_t *img = (uint8_t *)malloc(W * H);
    assert(img != NULL);

    /* 1. Path isolation checks */
    assert(rw_bio_validate_path("/private/var/hakios/bio/face_v1.bin") == true);
    assert(rw_bio_validate_path("/data/vendor/goodix/template.bin") == false);
    assert(rw_bio_validate_path("/private/var/hakios/bio/../goodix/x") == false);
    assert(rw_bio_validate_path("/private/var/hakios/bio/") == false);
    assert(rw_bio_validate_path("/tmp/face.bin") == false);

    /* 2. Dark frame & flat wall MUST fail quality gate */
    memset(img, 5, W * H);
    struct rw_bio_face_desc dark_d;
    assert(rw_bio_face_extract_y(img, W, H, W, &dark_d) == RW_BIO_FACE_ERR_QUALITY);
    assert(dark_d.quality.usable == false);

    memset(img, 140, W * H);
    struct rw_bio_face_desc flat_d;
    assert(rw_bio_face_extract_y(img, W, H, W, &flat_d) == RW_BIO_FACE_ERR_QUALITY);
    assert(flat_d.quality.usable == false);

    /* 3. Enroll person 1 */
    struct rw_bio_face_store st;
    rw_bio_store_init(&st);
    make_face(img, W, H, 1, 1.0f, 0.0f, 0, 0);
    struct rw_bio_face_desc p1_ref;
    assert(rw_bio_face_extract_y(img, W, H, W, &p1_ref) == RW_BIO_FACE_OK);
    assert(rw_bio_store_add_pose(&st, &p1_ref) == RW_BIO_FACE_OK);
    assert(rw_bio_store_validate(&st) == RW_BIO_FACE_OK);

    /* 4. Same person under dimmer lighting & slight shift -> MATCH */
    make_face(img, W, H, 1, 0.65f, -12.0f, 2, -1);
    struct rw_bio_face_desc p1_dim;
    assert(rw_bio_face_extract_y(img, W, H, W, &p1_dim) == RW_BIO_FACE_OK);
    float score_same = 0.0f;
    int rc_same = rw_bio_store_verify(&st, &p1_dim, RW_BIO_FACE_MATCH_THRESH, &score_same);
    printf("same_dim_shift score=%.4f rc=%d\n", score_same, rc_same);
    assert(rc_same == RW_BIO_FACE_OK && score_same >= 0.85f);

    /* 5. Different person -> NO_MATCH + 5-strike lockout */
    make_face(img, W, H, 2, 1.0f, 0.0f, 0, 0);
    struct rw_bio_face_desc p2;
    assert(rw_bio_face_extract_y(img, W, H, W, &p2) == RW_BIO_FACE_OK);
    float score_diff = 0.0f;
    for (int i = 1; i <= 4; i++) {
        int rc = rw_bio_store_verify(&st, &p2, RW_BIO_FACE_MATCH_THRESH, &score_diff);
        assert(rc == RW_BIO_FACE_ERR_NO_MATCH);
        assert(st.failed_strikes == (uint32_t)i);
        assert(st.locked_out == 0u);
    }
    printf("diff_person score=%.4f (after 4 strikes)\n", score_diff);
    assert(score_diff < 0.72f);
    assert(rw_bio_store_verify(&st, &p2, RW_BIO_FACE_MATCH_THRESH, &score_diff) == RW_BIO_FACE_ERR_LOCKOUT);
    assert(st.locked_out == 1u);
    /* Even genuine person 1 MUST be refused once locked out! */
    assert(rw_bio_store_verify(&st, &p1_ref, RW_BIO_FACE_MATCH_THRESH, &score_same) == RW_BIO_FACE_ERR_LOCKOUT);

    /* 6. CRC32 corruption detection */
    st.poses[0][0] += 0.1f;
    assert(rw_bio_store_validate(&st) == RW_BIO_FACE_ERR_CORRUPT);

    /* 7. v38 Foreground UFP/Face Overlay Geometry & State Rules */
    struct rw_bio_overlay_layout lay;
    /* 7a. Native NX789J portrait @3x: 1216x2688 px -> 405.333x896 pt, UFP=(608,2024,r=120) */
    rw_bio_compute_overlay_layout(405.333, 896.0, 3.0, 608.0, 2024.0, 120.0, true, &lay);
    assert(lay.show_ring == true);
    assert(fabs(lay.outer_corner_r - 42.0) < 0.01);
    assert(fabs((lay.outer_ring.x + lay.outer_ring.w * 0.5) - (608.0 / 3.0)) < 0.05);
    assert(fabs((lay.outer_ring.y + lay.outer_ring.h * 0.5) - (2024.0 / 3.0)) < 0.05);
    assert(lay.inner_ring.w > 40.0 && lay.inner_ring.w < lay.outer_ring.w);
    assert(lay.pill.y + lay.pill.h < lay.outer_ring.y);
    assert(lay.pill.x >= 12.0 && lay.pill.x + lay.pill.w <= 405.333 - 11.9);

    /* 7b. Landscape fallback stays cleanly in-bounds */
    rw_bio_compute_overlay_layout(896.0, 405.333, 3.0, 608.0, 2024.0, 120.0, true, &lay);
    assert(lay.show_ring == true);
    assert(fabs((lay.outer_ring.x + lay.outer_ring.w * 0.5) - 448.0) < 0.05);
    assert(lay.outer_ring.y >= 12.0 && lay.outer_ring.y + lay.outer_ring.h <= 405.333 - 11.9);

    /* 7c. Face-only top pill below Dynamic Island (no ring) */
    rw_bio_compute_overlay_layout(405.333, 896.0, 3.0, 608.0, 2024.0, 120.0, false, &lay);
    assert(lay.show_ring == false && lay.outer_ring.w == 0.0);
    assert(fabs(lay.pill.y - 66.0) < 0.05 && lay.pill.w >= 180.0);

    /* 7d. Defensive invalid scale/zero-bounds clamping */
    rw_bio_compute_overlay_layout(0.0, -10.0, 0.0, 0.0, 0.0, 0.0, true, &lay);
    assert(lay.show_ring == true && lay.outer_ring.w >= 48.0 && lay.outer_ring.x >= 0.0);

    /* 7e. State accents & captions */
    struct rw_bio_rgba_d cw = rw_bio_state_accent_rgba(RW_BIO_UI_WAITING);
    struct rw_bio_rgba_d cv = rw_bio_state_accent_rgba(RW_BIO_UI_VERIFIED);
    struct rw_bio_rgba_d cd = rw_bio_state_accent_rgba(RW_BIO_UI_DENIED);
    assert(cw.b > cw.r && cv.g > cv.r && cd.r > cd.g);
    assert(strlen(rw_bio_state_caption_utf8(1, RW_BIO_UI_WAITING)) > 0);
    assert(strlen(rw_bio_state_caption_utf8(2, RW_BIO_UI_WAITING)) > 0);
    assert(strlen(rw_bio_state_caption_utf8(3, RW_BIO_UI_WAITING)) > 0);
    assert(strcmp(rw_bio_state_caption_utf8(2, RW_BIO_UI_VERIFIED),
                  rw_bio_state_caption_utf8(2, RW_BIO_UI_DENIED)) != 0);

    /* 8. v39 HTTP/1.x loopback sapd response parser (ASan+UBSan OOB-safe) */
    uint8_t http_ok[600];
    const char *hdr = "HTTP/1.0 200 OK\r\nContent-Length: 501\r\n\r\n";
    size_t hlen = strlen(hdr);
    memcpy(http_ok, hdr, hlen);
    memset(http_ok + hlen, 0xA5, 501);
    int code = 0;
    size_t blen = 0;
    assert(rw_bio_parse_http_sig_resp(http_ok, hlen + 501, &code, &blen) == true);
    assert(code == 200 && blen == 501u);

    const char *http_503 = "HTTP/1.1 503 Service Unavailable\r\n\r\nerr";
    assert(rw_bio_parse_http_sig_resp((const uint8_t *)http_503, strlen(http_503), &code, &blen) == true);
    assert(code == 503 && blen == 3u);

    const char *trunc = "HTTP/1.0 200 OK\r\nNoTerminator";
    assert(rw_bio_parse_http_sig_resp((const uint8_t *)trunc, strlen(trunc), &code, &blen) == false);
    const char *bad_code = "HTTP/1.0 ABC OK\r\n\r\n";
    assert(rw_bio_parse_http_sig_resp((const uint8_t *)bad_code, strlen(bad_code), &code, &blen) == false);
    assert(rw_bio_parse_http_sig_resp(NULL, 0, &code, &blen) == false);

    /* 9. Stage 3 Dynamic Island capsule, three-layer optical ring bloom, anim specs & haptics */
    struct rw_bio_overlay_layout base_ufp;
    rw_bio_compute_overlay_layout(405.333, 896.0, 3.0, 608.0, 2024.0, 120.0, true, &base_ufp);
    struct rw_bio_island_layout ilay;
    rw_bio_compute_island_layout(405.333, 896.0, &base_ufp, RW_BIO_UI_WAITING, &ilay);
    assert(fabs(ilay.capsule.y - 11.0) < 0.05);
    assert(ilay.capsule.w >= 220.0 && ilay.capsule.w <= 405.333 - 24.0);
    assert(fabs((ilay.capsule.x + ilay.capsule.w * 0.5) - (405.333 * 0.5)) < 0.05);
    assert(ilay.glyph_box.w >= 20.0 && ilay.label_box.w >= 120.0);
    assert(ilay.has_bloom_ring == true);
    assert(ilay.bloom_ring.w > base_ufp.outer_ring.w);
    assert(ilay.bloom_ring.x >= 2.0 && ilay.bloom_ring.x + ilay.bloom_ring.w <= 405.333 - 1.9);

    /* Landscape & face-only Dynamic Island bounds */
    struct rw_bio_overlay_layout base_face;
    rw_bio_compute_overlay_layout(896.0, 405.333, 3.0, 608.0, 2024.0, 120.0, false, &base_face);
    rw_bio_compute_island_layout(896.0, 405.333, &base_face, RW_BIO_UI_VERIFIED, &ilay);
    assert(ilay.has_bloom_ring == false);
    assert(ilay.capsule.x >= 12.0 && ilay.capsule.x + ilay.capsule.w <= 896.0 - 12.0);
    assert(ilay.capsule.y >= 6.0 && ilay.capsule.y + ilay.capsule.h <= 405.333 - 12.0);

    /* 4-state animation specs, accent colors, glyphs & haptic transitions */
    struct rw_bio_anim_spec sp_w = rw_bio_state_anim_spec(RW_BIO_UI_WAITING);
    struct rw_bio_anim_spec sp_p = rw_bio_state_anim_spec(RW_BIO_UI_PRESSING);
    struct rw_bio_anim_spec sp_v = rw_bio_state_anim_spec(RW_BIO_UI_VERIFIED);
    struct rw_bio_anim_spec sp_d = rw_bio_state_anim_spec(RW_BIO_UI_DENIED);
    assert(sp_w.pulse_period_s > 0.5 && sp_w.pulse_scale_max > sp_w.pulse_scale_min);
    assert(sp_p.shadow_radius > sp_w.shadow_radius && sp_p.bloom_opacity_max > sp_w.bloom_opacity_max);
    assert(sp_v.bounce_scale > 1.05 && sp_v.hold_ms >= 350u && sp_v.fade_ms >= 150u);
    assert(sp_d.shake_amp_pt >= 8.0 && sp_d.shake_duration_s >= 0.30 && sp_d.hold_ms >= 400u);
    struct rw_bio_rgba_d cp = rw_bio_state_accent_rgba(RW_BIO_UI_PRESSING);
    assert(cp.r > 0.75 && cp.g > 0.90 && cp.b > 0.95);
    assert(rw_bio_haptic_for_state(RW_BIO_UI_WAITING)  == RW_BIO_HAPTIC_IMPACT_LIGHT);
    assert(rw_bio_haptic_for_state(RW_BIO_UI_PRESSING) == RW_BIO_HAPTIC_IMPACT_MEDIUM);
    assert(rw_bio_haptic_for_state(RW_BIO_UI_VERIFIED) == RW_BIO_HAPTIC_NOTIFY_SUCCESS);
    assert(rw_bio_haptic_for_state(RW_BIO_UI_DENIED)   == RW_BIO_HAPTIC_NOTIFY_ERROR);
    assert(strcmp(rw_bio_state_glyph_utf8(2, RW_BIO_UI_VERIFIED), rw_bio_state_glyph_utf8(2, RW_BIO_UI_DENIED)) != 0);
    assert(strlen(rw_bio_state_caption_utf8(2, RW_BIO_UI_PRESSING)) > 0);

    /* 10. Stage 3 hw.nx789j_keystore sysctl parser */
    struct rw_bio_ks_telemetry ks;
    const char *ks_bfu = "loaded=1 has_pass=1 locked=1 unlocked_once=0 damaged=0 sls=1 gen=5 failed=0 blocked_sec=0 kdf=argon2id";
    assert(rw_bio_parse_keystore_sysctl(ks_bfu, &ks) == true);
    assert(ks.valid && ks.has_pass == 1u && ks.locked == 1u && ks.unlocked_once == 0u && ks.damaged == 0u && ks.sls == 1u && ks.blocked_sec == 0u);

    const char *ks_afu_blk = "loaded=1 has_pass=1 locked=1 unlocked_once=1 damaged=0 sls=1 gen=9 failed=5 blocked_sec=58 kdf=argon2id";
    assert(rw_bio_parse_keystore_sysctl(ks_afu_blk, &ks) == true);
    assert(ks.valid && ks.has_pass == 1u && ks.unlocked_once == 1u && ks.blocked_sec == 58u);

    assert(rw_bio_parse_keystore_sysctl("malformed garbage", &ks) == false && !ks.valid);
    assert(rw_bio_parse_keystore_sysctl(NULL, &ks) == false && !ks.valid);

    /* 11. Stage 3 AFU-only lockscreen convenience gate (strict BFU / backoff / double opt-in invariants) */
    struct rw_bio_ls_gate_input gin;
    memset(&gin, 0, sizeof(gin));
    gin.mode_kind = 3;
    gin.lockscreen_opt_in = true;
    gin.mode_ready = true;
    gin.screen_is_on = true;
    gin.ui_is_locked = true;
    gin.now_ms = 50000ULL;
    gin.last_fail_ms = 0ULL;

    /* 11a. Default OFF if either mode==0 or lockscreen_opt_in==false */
    gin.lockscreen_opt_in = false;
    assert(rw_bio_lockscreen_gate_decide(&gin) == RW_BIO_LS_OFF);
    gin.lockscreen_opt_in = true;
    gin.mode_kind = 0;
    assert(rw_bio_lockscreen_gate_decide(&gin) == RW_BIO_LS_OFF);
    gin.mode_kind = 3;

    /* 11b. Screen off & UI unlocked -> denied */
    gin.screen_is_on = false;
    assert(rw_bio_lockscreen_gate_decide(&gin) == RW_BIO_LS_DENY_SCREEN_OFF);
    gin.screen_is_on = true;
    gin.ui_is_locked = false;
    assert(rw_bio_lockscreen_gate_decide(&gin) == RW_BIO_LS_DENY_NOT_LOCKED);
    gin.ui_is_locked = true;

    /* 11c. BFU (has_pass=1, unlocked_once=0) -> HARD DENY (must enter native passcode first!) */
    assert(rw_bio_parse_keystore_sysctl(ks_bfu, &gin.ks) == true);
    assert(rw_bio_lockscreen_gate_decide(&gin) == RW_BIO_LS_DENY_FIRST_UNLOCK_REQUIRED);

    /* 11d. Active KeyStore backoff -> HARD DENY (never bypass passcode penalty!) */
    assert(rw_bio_parse_keystore_sysctl(ks_afu_blk, &gin.ks) == true);
    assert(rw_bio_lockscreen_gate_decide(&gin) == RW_BIO_LS_DENY_BACKOFF);

    /* 11e. Damaged keybag -> HARD DENY */
    gin.ks.blocked_sec = 0u;
    gin.ks.damaged = 1u;
    assert(rw_bio_lockscreen_gate_decide(&gin) == RW_BIO_LS_DENY_DAMAGED);
    gin.ks.damaged = 0u;

    /* 11f. AFU (has_pass=1, unlocked_once=1, locked=1, blocked_sec=0, damaged=0) -> ALLOW_AFU! */
    assert(rw_bio_lockscreen_gate_decide(&gin) == RW_BIO_LS_ALLOW_AFU);

    /* 11g. Post-failure cooldown window (1500ms) -> DENY_COOLDOWN, clears after 1500ms */
    gin.last_fail_ms = 49000ULL;
    assert(rw_bio_lockscreen_gate_decide(&gin) == RW_BIO_LS_DENY_COOLDOWN);
    gin.now_ms = 50500ULL;
    assert(rw_bio_lockscreen_gate_decide(&gin) == RW_BIO_LS_ALLOW_AFU);

    /* 11h. Template not ready / 5-strike locked -> DENY_NOT_READY */
    gin.mode_ready = false;
    assert(rw_bio_lockscreen_gate_decide(&gin) == RW_BIO_LS_DENY_NOT_READY);
    gin.mode_ready = true;

    /* 11i. Passwordless device (has_pass=0, unlocked_once=1) on lockscreen -> ALLOW_AFU */
    gin.ks.has_pass = 0u;
    gin.ks.locked = 0u;
    gin.ks.unlocked_once = 1u;
    assert(rw_bio_lockscreen_gate_decide(&gin) == RW_BIO_LS_ALLOW_AFU);

    /* 11j. Path isolation check for lockscreen.txt, ufp_state.bin, fp_f2.txt */
    assert(rw_bio_validate_path(RW_BIO_LOCKSCREEN_PATH) == true);
    assert(rw_bio_validate_path(RW_BIO_UFP_STATE_PATH) == true);
    assert(rw_bio_validate_path(RW_BIO_FP_F2_OPTIN_PATH) == true);

    /* 12. Wave 6 UFP 5-strike lockout store + CRC32 + Stage 2 ACM-honest LAContext policy gate */
    struct rw_bio_ufp_state ust;
    rw_bio_ufp_state_init(&ust);
    assert(rw_bio_ufp_state_validate(&ust) && ust.failed_strikes == 0u && ust.locked_out == 0u);
    for (int i = 1; i <= 4; i++) {
        rw_bio_ufp_state_record_attempt(&ust, false, (i == 2));
        assert(rw_bio_ufp_state_validate(&ust));
        assert(ust.failed_strikes == (uint32_t)i && ust.locked_out == 0u);
    }
    assert(ust.total_hbm_timeouts == 1u);
    rw_bio_ufp_state_record_attempt(&ust, false, false);
    assert(ust.failed_strikes == 5u && ust.locked_out == 1u);
    /* Success cannot bypass lockout until explicit unlock */
    rw_bio_ufp_state_record_attempt(&ust, true, false);
    assert(ust.locked_out == 1u && ust.total_verifies == 0u);
    /* Corrupt CRC detection */
    ust.failed_strikes ^= 1u;
    assert(!rw_bio_ufp_state_validate(&ust));
    ust.failed_strikes ^= 1u;
    rw_bio_ufp_state_unlock(&ust);
    assert(rw_bio_ufp_state_validate(&ust) && ust.failed_strikes == 0u && ust.locked_out == 0u);
    rw_bio_ufp_state_record_attempt(&ust, true, false);
    assert(ust.total_verifies == 1u && ust.failed_strikes == 0u);

    /* Stage 2 ACM-honest LAContext policy gate */
    struct rw_bio_la_policy_input pin;
    memset(&pin, 0, sizeof(pin));
    pin.proc_allowed = true; pin.policy = 1L; pin.mode_kind = 2; pin.mode_ready = true;
    assert(rw_bio_la_policy_decide(&pin) == RW_BIO_LA_ALLOW_LOCAL);
    pin.policy = 2L;
    assert(rw_bio_la_policy_decide(&pin) == RW_BIO_LA_ALLOW_LOCAL);
    /* Non-allowlisted policies (Apple Pay / Watch / Ratchet / SEP) -> PASSTHROUGH to Stage 2 ACM */
    pin.policy = 3L;
    assert(rw_bio_la_policy_decide(&pin) == RW_BIO_LA_PASSTHROUGH_ACM);
    pin.policy = 1L; pin.sep_or_pay_restricted = true;
    assert(rw_bio_la_policy_decide(&pin) == RW_BIO_LA_PASSTHROUGH_ACM);
    pin.sep_or_pay_restricted = false; pin.proc_allowed = false;
    assert(rw_bio_la_policy_decide(&pin) == RW_BIO_LA_PASSTHROUGH_ACM);
    /* 5-strike lockout -> explicit LAErrorBiometryLockout (-8) */
    pin.proc_allowed = true; pin.local_locked_out = true;
    assert(rw_bio_la_policy_decide(&pin) == RW_BIO_LA_DENY_LOCKOUT);

    free(img);
    puts("TEST_BIO_FACE_HOST_PASS");
    return 0;
}
"""

def main():
    forbidden = ("anni" + "bale").encode("ascii")
    for fname in ("redwood_bio_face.h", "redwood_bio_cam.h", "redwood_bio_ui_geom.h", "redwood_bio_ctl.c", "inject_bio26.m"):
        p = HDR_DIR / fname
        raw = p.read_bytes()
        assert b"\r\n" not in raw, f"CRLF found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"
    cam_h = (HDR_DIR / "redwood_bio_cam.h").read_text(encoding="utf-8")
    assert "RW_BIO_MOBILE_UID" in cam_h and "fchown" in cam_h and "0644" in cam_h
    bio_m = (HDR_DIR / "inject_bio26.m").read_text(encoding="utf-8")
    assert "posix_spawn" not in bio_m, "inject_bio26.m must run in-process (no sandbox-blocked posix_spawn)"
    assert "rw_bio_verify_face_inproc" in bio_m
    assert "#import <UIKit/" not in bio_m and "#import <QuartzCore/" not in bio_m, "inject_bio26.m must stay zero-UIKit-link"
    assert "g_is_ui_proc" in bio_m and "setUserInteractionEnabled:" in bio_m
    assert "UINotificationFeedbackGenerator" in bio_m and "UIImpactFeedbackGenerator" in bio_m
    assert "CABasicAnimation" in bio_m and "CAKeyframeAnimation" in bio_m
    assert "rw_bio_compute_overlay_layout" in bio_m and "rw_bio_compute_island_layout" in bio_m
    assert "hw.nx789j_keystore" in bio_m and "RW_BIO_LS_DENY_FIRST_UNLOCK_REQUIRED" in bio_m
    assert "unlockUIFromSource:withOptions:" in bio_m
    assert "rw_bio_la_policy_decide" in bio_m and "RW_BIO_UFP_STATE_PATH" in bio_m
    ctl_c = (HDR_DIR / "redwood_bio_ctl.c").read_text(encoding="utf-8")
    assert '"doctor"' in ctl_c and '"unlock-face"' in ctl_c and '"lockscreen"' in ctl_c and "rw_bio_parse_http_sig_resp" in ctl_c
    assert '"unlock-ufp"' in ctl_c and '"probe-qtee"' in ctl_c and '"fp-f2-status"' in ctl_c

    cc = None
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "/usr/bin/cc", "clang", "gcc", "cc"):
        if cand.startswith("/"):
            if Path(cand).is_file():
                cc = cand
                break
            continue
        found = shutil.which(cand)
        if found:
            cc = found
            break
    assert cc, "No C compiler found"
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "test_bio.c"
        exe = Path(td) / "test_bio"
        src.write_text(C_TEST, encoding="utf-8")
        flags = ["-O1", "-g", "-Wall", "-Wextra", "-Werror", f"-I{HDR_DIR}", "-lm"]
        if os.name != "nt":
            flags += ["-fsanitize=address,undefined"]
        subprocess.run([cc, *flags, str(src), "-o", str(exe)], check=True)
        r = subprocess.run([str(exe)], capture_output=True, text=True, check=True)
        print(r.stdout.strip())
        assert "TEST_BIO_FACE_HOST_PASS" in r.stdout

if __name__ == "__main__":
    main()
