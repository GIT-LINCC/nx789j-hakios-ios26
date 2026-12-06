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

    free(img);
    puts("TEST_BIO_FACE_HOST_PASS");
    return 0;
}
"""

def main():
    for fname in ("redwood_bio_face.h", "redwood_bio_cam.h", "redwood_bio_ui_geom.h", "redwood_bio_ctl.c", "inject_bio26.m"):
        p = HDR_DIR / fname
        raw = p.read_bytes()
        assert b"\r\n" not in raw, f"CRLF found in {p}"
        assert b"annibale" not in raw.lower(), f"Forbidden token in {p}"
    cam_h = (HDR_DIR / "redwood_bio_cam.h").read_text(encoding="utf-8")
    assert "RW_BIO_MOBILE_UID" in cam_h and "fchown" in cam_h and "0644" in cam_h
    bio_m = (HDR_DIR / "inject_bio26.m").read_text(encoding="utf-8")
    assert "posix_spawn" not in bio_m, "inject_bio26.m must run in-process (no sandbox-blocked posix_spawn)"
    assert "rw_bio_verify_face_inproc" in bio_m
    assert "#import <UIKit/" not in bio_m and "#import <QuartzCore/" not in bio_m, "inject_bio26.m must stay zero-UIKit-link"
    assert "g_is_ui_proc" in bio_m and "setUserInteractionEnabled:" in bio_m
    assert "UINotificationFeedbackGenerator" in bio_m and "rw_bio_compute_overlay_layout" in bio_m
    ctl_c = (HDR_DIR / "redwood_bio_ctl.c").read_text(encoding="utf-8")
    assert '"doctor"' in ctl_c and '"unlock-face"' in ctl_c and "rw_bio_parse_http_sig_resp" in ctl_c

    cc = shutil.which("clang") or shutil.which("gcc") or shutil.which("cc")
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
