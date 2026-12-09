#!/usr/bin/env python3
"""
NX789J Wave 22 Multi-Cam 23G90 StillImage EXIF/Crop & OV50E40 EEPROM 17x13 LSC Closure Suite:
  1. Verifies exact 23G90 CMCaptureCore kFigCaptureStreamMetadata_NondisruptiveSwitchingFormatZoomFactor
     (MD_OPT_NDS_ZOOM) wiring strictly on StillImage metadata (NEVER on Preview/Video where outputIndex=0/1
     multiplies NDSZoom * ZoomFactor).
  2. Verifies Front UDC (OV16A1Q) V53 Center Stage 1.5854922x baseline normalization into cam_exif_effective_zoom()
     and cam_compute_still_exif_plan(), preventing BOTH BWStillImageScalerNode 1.59x/2x double-crop AND
     _FigCaptureMetadataUtilitiesUpdateMetadataForStillImageCrop FocalLenIn35mmFilm/DigitalZoomRatio squaring.
  3. Faithfully simulates the exact disassembled 23G90 CMCapture pipeline proving exact Wave 31 bug reproduction
     (65mm / DZR 3.1105) AND exact Wave 22 closure (0.5x UW=14mm, 1x Main=24mm, 2x ISZ=48mm, 2x digital=48mm,
     Front UDC=26mm).
  4. Verifies OV50E40 factory 17x13 EEPROM LSC companion read-only ioctl CAMIOC_G_EEPROM_LSC
     (_IOWR('C', 6, struct redwood_camera_eeprom_lsc), sizeof == 1792 B, verbatim 0x0025..0x070C 1768 B) while
     preserving sizeof(struct redwood_camera_eeprom) == 1120u (zero ABI break, zero FP, zero extra PMIC write).
  5. Dual-compiler (clang-18 + gcc) -std=c11 -O2 -Wall -Wextra -Werror ASan+LSan+UBSan + 4T TSan.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEV_C = ROOT / "userland/camera_device.c"
STREAM_INC = ROOT / "userland/camera_device_stream.inc"
CAM_H = ROOT / "patches/xnu-12377/added/bsd/sys/redwood_camera.h"
CAM_C = ROOT / "patches/xnu-12377/added/bsd/dev/hakios_dada_camera.c"


def extract_block(src: str, begin_marker: str, end_marker: str) -> str:
    i = src.find(begin_marker)
    j = src.find(end_marker)
    assert i >= 0 and j > i, f"Missing marker block {begin_marker} .. {end_marker}"
    return src[i : j + len(end_marker)]


def gate1_static_and_contracts() -> tuple[str, str, str]:
    print("=== Gate 1: Wave 22 Static Hygiene, 23G90 EXIF/Crop & OV50E40 EEPROM LSC Contracts ===")
    forbidden = "anni" + "bale"
    for p in (DEV_C, STREAM_INC, CAM_H, CAM_C, Path(__file__)):
        assert p.is_file(), f"Missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        txt = raw.decode("utf-8", errors="strict")
        assert forbidden not in txt.lower(), f"Forbidden token in {p}"

    dev_c = DEV_C.read_text(encoding="utf-8")
    stream_inc = STREAM_INC.read_text(encoding="utf-8")
    cam_h = CAM_H.read_text(encoding="utf-8")
    cam_c = CAM_C.read_text(encoding="utf-8")

    # 1. Verified 23G90 CMCaptureCore symbol in camera_device.c
    for tok in (
        "MD_OPT_NDS_ZOOM,",
        '"kFigCaptureStreamMetadata_NondisruptiveSwitchingFormatZoomFactor"',
        "md_opt_key[MD_OPT_NDS_ZOOM] == NULL",
    ):
        assert tok in dev_c, f"Missing Wave 22 NDSZoom contract in camera_device.c: {tok}"

    # 2. Extract Wave 21 + Wave 22 portable C11 blocks
    w21_blk = extract_block(stream_inc, "/* REDWOOD_STREAM_W21_EXIF_P3_BEGIN */", "/* REDWOOD_STREAM_W21_EXIF_P3_END */")
    w22_blk = extract_block(stream_inc, "/* REDWOOD_STREAM_W22_EXIF_CROP_BEGIN */", "/* REDWOOD_STREAM_W22_EXIF_CROP_END */")
    lsc_blk = extract_block(cam_c, "/* REDWOOD_CAM_W22_EEP_LSC_BEGIN */", "/* REDWOOD_CAM_W22_EEP_LSC_END */")

    # 3. CRITICAL INVARIANT: frame_metadata() MUST NEVER stamp MD_OPT_NDS_ZOOM
    fm_start = stream_inc.index("frame_metadata(const struct isp *isp,")
    fm_end = stream_inc.index("struct shot_env {", fm_start)
    fm_body = stream_inc[fm_start:fm_end]
    assert "md_opt_put(m, MD_OPT_NDS_ZOOM" not in fm_body, (
        "CRITICAL REGRESSION: frame_metadata() must NEVER stamp MD_OPT_NDS_ZOOM (Preview multiplies NDSZoom * ZoomFactor)!"
    )
    assert "md_put(m, MD_ZOOM, number_f(eff_zoom));" in fm_body
    assert "cam_compute_exif_optics(f->sensor, hw_isz_2x, eff_exif_zoom, &opt);" in fm_body

    # 4. attach_metadata() StillImage branch MUST use cam_compute_still_exif_plan & stamp MD_OPT_NDS_ZOOM
    am_start = stream_inc.index("attach_metadata(struct stream *s,")
    am_end = stream_inc.index("attach_camera_intrinsics_pb(", am_start)
    am_body = stream_inc[am_start:am_end]
    for tok in (
        "cam_compute_still_exif_plan(",
        "md_opt_key[MD_OPT_NDS_ZOOM] != NULL",
        "md_opt_put(m, MD_OPT_NDS_ZOOM, number_f(plan.nds_zoom));",
        "CFDictionaryRemoveValue(m, md_opt_key[MD_OPT_NDS_ZOOM]);",
        "md_opt_put(m, MD_OPT_FOCAL_LEN_35MM, number_i32(plan.emit_focal_len_35mm));",
        "CFDictionaryRemoveValue(m, md_opt_key[MD_OPT_DIGITAL_ZOOM]);",
        'put(exif, "FocalLenIn35mmFilm", number_i32(plan.emit_focal_len_35mm));',
    ):
        assert tok in am_body, f"Missing Wave 22 StillImage metadata wiring in attach_metadata(): {tok}"

    # 5. worker() & still_prepare() wiring + preserve stream_normalize_front_zoom() anchor
    for tok in (
        "stream_normalize_front_zoom(",
        "const float frame_exif_zoom = cam_exif_effective_zoom(",
        "frame_metadata(&isp, f, s->port, frame_zoom, frame_exif_zoom, cur_hw_isz_2x,",
        "still_prepare(s, out, &isp, f, (uint32_t)bytes, metadata,\n\t\t\t\t    frame_zoom, frame_front_raw_zoom, frame_front_zbase, cur_hw_isz_2x);",
        "vs->reported_zoom = frame_zoom;",
        "float intr_zoom = (s->camera != NULL && s->camera->sensor == 2u)",
    ):
        assert tok in stream_inc, f"Missing Wave 22 worker/still_prepare wiring in camera_device_stream.inc: {tok}"

    # 6. Kernel CAMIOC_G_EEPROM_LSC ABI & safety contracts (zero ABI break on redwood_camera_eeprom 1120B)
    for tok in (
        "#define REDWOOD_CAM_EEP_LSC_W           17u",
        "#define REDWOOD_CAM_EEP_LSC_H           13u",
        "#define REDWOOD_CAM_EEP_LSC_RAW_BYTES   (REDWOOD_CAM_EEP_LSC_N * 4u * 2u)",
        "struct redwood_camera_eeprom_lsc {",
        "#define CAMIOC_G_EEPROM_LSC             _IOWR('C', 6, struct redwood_camera_eeprom_lsc)",
        '_Static_assert(sizeof(struct redwood_camera_eeprom) == 1120u, "redwood_camera_eeprom ABI must be 1120 bytes");',
        '_Static_assert(sizeof(struct redwood_camera_eeprom_lsc) == 1792u, "redwood_camera_eeprom_lsc ABI must be 1792 bytes");',
    ):
        assert tok in cam_h, f"Missing Wave 22 EEPROM LSC ABI contract in redwood_camera.h: {tok}"

    # Verify probe reads LSC strictly AFTER head_ok check inside single power-up window, and ioctl is pure read-only copy
    eep1_idx = cam_c.index("nx_live_eeprom_probe_locked(void)")
    eep2_idx = cam_c.index("nx_live_eeprom_probe_secondary_locked(", eep1_idx)
    eep1_body = cam_c[eep1_idx:eep2_idx]
    assert eep1_body.index("if (!head_ok)") < eep1_body.index("NX_OV50E40_EEPROM_LSC_DATA")
    assert "nx_eep_lsc_populate(&nx_live_eeprom_lsc, 1u, lsc_flag," in eep1_body
    for bad_pmic in ("spmi_write", "pm8010_", "pmic_wr", "pmic_enable"):
        assert bad_pmic not in eep1_body.lower(), f"EEPROM probe must NOT invoke '{bad_pmic}'!"

    ioc_idx = cam_c.index("case CAMIOC_G_EEPROM_LSC:")
    ioc_end = cam_c.index("case CAMIOC_G_PD_FRAME:", ioc_idx)
    ioc_body = cam_c[ioc_idx:ioc_end]
    for tok in ("if (req == NULL)", "if (req_sid > 3u)", "lck_mtx_lock(&nx_live_lock);", "lck_mtx_unlock(&nx_live_lock);"):
        assert tok in ioc_body, f"Missing safety check in CAMIOC_G_EEPROM_LSC handler: {tok}"
    for bad in ("s2_i2c_", "pmic", "kalloc", "float", "double"):
        assert bad not in ioc_body.lower(), f"Forbidden op '{bad}' inside read-only CAMIOC_G_EEPROM_LSC handler!"

    print("  [PASS] Gate 1: All Wave 22 static hygiene, EXIF/Crop & CAMIOC_G_EEPROM_LSC contracts verified")
    return w21_blk, w22_blk, lsc_blk


C_HARNESS_HEAD = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>

#include "redwood_camera.h"
"""

C_HARNESS_TAIL = r"""
/*
 * Faithful simulation of disassembled 23G90 CMCapture StillImage & Preview Zoom/Crop/EXIF pipeline:
 *   - -[BWMultiStreamCameraSourceNode _ispAppliedZoomFactorFromSampleBufferMetadataDictionary:outputIndex:] (0x1aea63920)
 *   - -[BWMultiStreamCameraSourceNode _updateZoomForOutputIndex:sampleBuffer:additionalScaleFactor:deliverSushiRaw:] (0x1aee35410)
 *   - -[BWStillImageScalerNode renderSampleBuffer:forInput:] (0x1aeb0743c)
 *   - _FigCaptureMetadataUtilitiesUpdateMetadataForStillImageCrop (0x1aeae8400)
 *   - _FigCaptureMetadataUtilitiesCreateMetadataAttachments (0x1aed2bb34)
 */
struct sim_23g90_in {
	int    output_index;      /* 0=Preview, 5=StillImage */
	double base_zoom;         /* [captureStream baseZoomFactor]: 1.0 single-cam or 2.0 DualWide Wide */
	double applied_zoom;      /* [[device zoomCommandHandler] appliedZoomFactor] = base_zoom * stream_zoom */
	double meta_zoom;         /* kFigCaptureStreamMetadata_ZoomFactor (MD_ZOOM) */
	double meta_nds_zoom;     /* kFigCaptureStreamMetadata_NondisruptiveSwitchingFormatZoomFactor (0 = absent) */
	int    in_w, in_h;        /* StillImage pixel buffer dimensions (e.g. 2496x2496 or 4032x3024) */
	int    out_w, out_h;      /* BWStillImageScalerNode requested output dimensions (e.g. 3088x3088 or 4032x3024) */
	double meta_fl35;         /* kFigCaptureStreamMetadata_FocalLenIn35mmFilm */
	double meta_dzr;          /* kFigCaptureStreamMetadata_DigitalZoomRatio (0 = absent) */
	double exif_fl_mult;      /* [stream exifFocalLengthMultiplier]: 1.0 for Wide/UW/Front */
};

struct sim_23g90_out {
	double isp_applied_zoom;
	double remaining_zoom;
	double final_crop_w_norm;
	int    crop_w, crop_h;
	bool   scaler_ran;
	int    heic_fl35;
	bool   heic_has_dzr;
	double heic_dzr;
};

static void
sim_23g90_pipeline(const struct sim_23g90_in *in, struct sim_23g90_out *out)
{
	memset(out, 0, sizeof(*out));
	double s8 = in->base_zoom;
	if (in->meta_nds_zoom > 1.0) {
		s8 *= in->meta_nds_zoom;
	}
	if (in->output_index == 0) {
		if (in->meta_zoom > 0.0) {
			s8 *= in->meta_zoom;
		}
	}
	out->isp_applied_zoom = s8;

	double rem = (s8 > 0.0) ? (in->applied_zoom / s8) : 1.0;
	if (rem < 1.0) {
		rem = 1.0;
	}
	out->remaining_zoom = rem;
	double norm_w = 1.0 / rem;
	if (norm_w > 1.0) norm_w = 1.0;
	out->final_crop_w_norm = norm_w;

	double crop_w_f = (double)in->in_w * norm_w;
	double crop_h_f = (double)in->in_h * norm_w;
	out->crop_w = (int)floor(crop_w_f);
	out->crop_h = (int)floor(crop_h_f);
	bool need_crop = (fabs(norm_w - 1.0) > 1e-4);
	bool need_scale = (in->in_w != in->out_w || in->in_h != in->out_h);
	out->scaler_ran = (in->output_index == 5) && (need_crop || need_scale);

	double fl35 = in->meta_fl35;
	double dzr = in->meta_dzr;
	if (out->scaler_ran) {
		double diag_orig = hypot((double)in->in_w, (double)in->in_h);
		double diag_crop = hypot(crop_w_f, crop_h_f);
		fl35 = fl35 * (diag_orig / diag_crop);
		double d8 = (double)in->out_w / (double)out->crop_w;
		double old_dzr = (dzr != 0.0) ? dzr : 1.0;
		double new_dzr = old_dzr * d8;
		dzr = (fabs(new_dzr - 1.0) < 1e-6) ? 0.0 : new_dzr;
	}

	double mult = (in->exif_fl_mult > 0.0) ? in->exif_fl_mult : 1.0;
	out->heic_fl35 = (int)lround(fl35 * mult);
	out->heic_has_dzr = (dzr > 1.0001);
	out->heic_dzr = out->heic_has_dzr ? dzr : 0.0;
}

static void
test_2a_reproduce_wave31_bug_and_prove_wave22_closure(void)
{
	/* 0. Reproduce exact Wave 31 IMG_0335.HEIC bug (raw zoom 1.5854922, no NDSZoom) */
	struct cam_exif_optics w21_bug_opt;
	cam_compute_exif_optics(2u, false, CAM_FRONT_V53_ZOOM_BASE, &w21_bug_opt);
	assert(w21_bug_opt.focal_len_35mm == 41);
	struct sim_23g90_in bug_in = {
		.output_index = 5, .base_zoom = 1.0, .applied_zoom = CAM_FRONT_V53_ZOOM_BASE,
		.meta_zoom = CAM_FRONT_V53_ZOOM_BASE, .meta_nds_zoom = 0.0,
		.in_w = 2496, .in_h = 2496, .out_w = 3088, .out_h = 3088,
		.meta_fl35 = (double)w21_bug_opt.focal_len_35mm,
		.meta_dzr = w21_bug_opt.digital_zoom_ratio,
		.exif_fl_mult = 1.0,
	};
	struct sim_23g90_out bug_out;
	sim_23g90_pipeline(&bug_in, &bug_out);
	assert(bug_out.crop_w == 1574);
	assert(bug_out.heic_fl35 == 65);
	assert(bug_out.heic_has_dzr && fabs(bug_out.heic_dzr - 3.1105) < 0.002);

	/* 1. Wave 22: s1 Rear Main 1x (single-cam base=1.0 AND DualWide base=2.0) -> exact 24mm */
	for (int d = 0; d < 2; d++) {
		double base = (d == 0) ? 1.0 : 2.0;
		struct cam_still_exif_plan plan;
		cam_compute_still_exif_plan(1u, false, 1.0f, false, CAM_FRONT_V53_ZOOM_BASE, true, &plan);
		assert(plan.nds_zoom == 0.0f && plan.emit_focal_len_35mm == 24 && plan.emit_digital_zoom_ratio == 0.0);
		struct sim_23g90_in in = {
			.output_index = 5, .base_zoom = base, .applied_zoom = base * 1.0,
			.meta_zoom = 1.0, .meta_nds_zoom = plan.nds_zoom,
			.in_w = 4032, .in_h = 3024, .out_w = 4032, .out_h = 3024,
			.meta_fl35 = plan.emit_focal_len_35mm, .meta_dzr = plan.emit_digital_zoom_ratio,
			.exif_fl_mult = 1.0,
		};
		struct sim_23g90_out out;
		sim_23g90_pipeline(&in, &out);
		assert(!out.scaler_ran && fabs(out.final_crop_w_norm - 1.0) < 1e-6);
		assert(out.heic_fl35 == 24 && !out.heic_has_dzr);
	}

	/* 2. Wave 22: s3 Rear Ultra-Wide 0.5x -> exact 14mm */
	{
		struct cam_still_exif_plan plan;
		cam_compute_still_exif_plan(3u, false, 1.0f, false, CAM_FRONT_V53_ZOOM_BASE, true, &plan);
		assert(plan.nds_zoom == 0.0f && plan.emit_focal_len_35mm == 14 && plan.emit_digital_zoom_ratio == 0.0);
		struct sim_23g90_in in = {
			.output_index = 5, .base_zoom = 1.0, .applied_zoom = 1.0,
			.meta_zoom = 1.0, .meta_nds_zoom = plan.nds_zoom,
			.in_w = 4032, .in_h = 3024, .out_w = 4032, .out_h = 3024,
			.meta_fl35 = plan.emit_focal_len_35mm, .meta_dzr = plan.emit_digital_zoom_ratio,
			.exif_fl_mult = 1.0,
		};
		struct sim_23g90_out out;
		sim_23g90_pipeline(&in, &out);
		assert(!out.scaler_ran && out.heic_fl35 == 14 && !out.heic_has_dzr);
	}

	/* 3. Wave 22: s1 Rear Main 2x HW ISZ (both single-cam & DualWide base=2.0) -> exact 48mm, NO 4x double-crop! */
	for (int d = 0; d < 2; d++) {
		double base = (d == 0) ? 1.0 : 2.0;
		struct cam_still_exif_plan plan;
		cam_compute_still_exif_plan(1u, true, 2.0f, false, CAM_FRONT_V53_ZOOM_BASE, true, &plan);
		assert(fabsf(plan.nds_zoom - 2.0f) < 1e-6f);
		assert(plan.emit_focal_len_35mm == 48 && plan.emit_digital_zoom_ratio == 0.0);
		struct sim_23g90_in in = {
			.output_index = 5, .base_zoom = base, .applied_zoom = base * 2.0,
			.meta_zoom = 2.0, .meta_nds_zoom = plan.nds_zoom,
			.in_w = 4032, .in_h = 3024, .out_w = 4032, .out_h = 3024,
			.meta_fl35 = plan.emit_focal_len_35mm, .meta_dzr = plan.emit_digital_zoom_ratio,
			.exif_fl_mult = 1.0,
		};
		struct sim_23g90_out out;
		sim_23g90_pipeline(&in, &out);
		assert(!out.scaler_ran && fabs(out.final_crop_w_norm - 1.0) < 1e-6);
		assert(out.crop_w == 4032 && out.heic_fl35 == 48 && !out.heic_has_dzr);
	}

	/* 4. Wave 22: s1 Rear Main 2x Low-Light Digital (hw_isz_2x=false) -> exact 48mm, DZR=2.0, NO 4x/96mm double-crop! */
	{
		struct cam_still_exif_plan plan;
		cam_compute_still_exif_plan(1u, false, 2.0f, false, CAM_FRONT_V53_ZOOM_BASE, true, &plan);
		assert(fabsf(plan.nds_zoom - 2.0f) < 1e-6f);
		assert(plan.emit_focal_len_35mm == 48 && fabs(plan.emit_digital_zoom_ratio - 2.0) < 1e-6);
		struct sim_23g90_in in = {
			.output_index = 5, .base_zoom = 2.0, .applied_zoom = 4.0,
			.meta_zoom = 2.0, .meta_nds_zoom = plan.nds_zoom,
			.in_w = 4032, .in_h = 3024, .out_w = 4032, .out_h = 3024,
			.meta_fl35 = plan.emit_focal_len_35mm, .meta_dzr = plan.emit_digital_zoom_ratio,
			.exif_fl_mult = 1.0,
		};
		struct sim_23g90_out out;
		sim_23g90_pipeline(&in, &out);
		assert(!out.scaler_ran && out.crop_w == 4032);
		assert(out.heic_fl35 == 48 && out.heic_has_dzr && fabs(out.heic_dzr - 2.0) < 1e-6);
	}

	/* 5. Wave 22: s1 4x over 2x HW ISZ -> exact 96mm, DZR=2.0, NO 16x double-crop! */
	{
		struct cam_still_exif_plan plan;
		cam_compute_still_exif_plan(1u, true, 4.0f, false, CAM_FRONT_V53_ZOOM_BASE, true, &plan);
		assert(fabsf(plan.nds_zoom - 4.0f) < 1e-6f);
		assert(plan.emit_focal_len_35mm == 96 && fabs(plan.emit_digital_zoom_ratio - 2.0) < 1e-6);
		struct sim_23g90_in in = {
			.output_index = 5, .base_zoom = 1.0, .applied_zoom = 4.0,
			.meta_zoom = 4.0, .meta_nds_zoom = plan.nds_zoom,
			.in_w = 4032, .in_h = 3024, .out_w = 4032, .out_h = 3024,
			.meta_fl35 = plan.emit_focal_len_35mm, .meta_dzr = plan.emit_digital_zoom_ratio,
			.exif_fl_mult = 1.0,
		};
		struct sim_23g90_out out;
		sim_23g90_pipeline(&in, &out);
		assert(!out.scaler_ran && out.heic_fl35 == 96 && fabs(out.heic_dzr - 2.0) < 1e-6);
	}

	/* 6. Wave 22: s2 Front UDC Camera.app default (1.5854922x, 2496->3088) -> exact 26mm, ZERO nose-crop! */
	{
		struct cam_still_exif_plan plan;
		cam_compute_still_exif_plan(2u, false, CAM_FRONT_V53_ZOOM_BASE, false, CAM_FRONT_V53_ZOOM_BASE, true, &plan);
		assert(fabsf(plan.exif_zoom - 1.0f) < 1e-6f);
		assert(fabsf(plan.nds_zoom - CAM_FRONT_V53_ZOOM_BASE) < 1e-6f);
		assert(plan.emit_focal_len_35mm == 26 && plan.emit_digital_zoom_ratio == 0.0);
		struct sim_23g90_in in = {
			.output_index = 5, .base_zoom = 1.0, .applied_zoom = CAM_FRONT_V53_ZOOM_BASE,
			.meta_zoom = CAM_FRONT_V53_ZOOM_BASE, .meta_nds_zoom = plan.nds_zoom,
			.in_w = 2496, .in_h = 2496, .out_w = 3088, .out_h = 3088,
			.meta_fl35 = plan.emit_focal_len_35mm, .meta_dzr = plan.emit_digital_zoom_ratio,
			.exif_fl_mult = 1.0,
		};
		struct sim_23g90_out out;
		sim_23g90_pipeline(&in, &out);
		assert(fabs(out.final_crop_w_norm - 1.0) < 1e-6 && out.crop_w == 2496 && out.crop_h == 2496);
		assert(out.heic_fl35 == 26);
		assert(out.heic_has_dzr && fabs(out.heic_dzr - (3088.0 / 2496.0)) < 1e-4);
	}

	/* 7. Wave 22: s2 Front UDC 3rd-party 1.0x (2496->2496) -> exact 26mm, no DZR */
	{
		struct cam_still_exif_plan plan;
		cam_compute_still_exif_plan(2u, false, 1.0f, false, CAM_FRONT_V53_ZOOM_BASE, true, &plan);
		assert(plan.nds_zoom == 0.0f && plan.emit_focal_len_35mm == 26 && plan.emit_digital_zoom_ratio == 0.0);
		struct sim_23g90_in in = {
			.output_index = 5, .base_zoom = 1.0, .applied_zoom = 1.0,
			.meta_zoom = 1.0, .meta_nds_zoom = plan.nds_zoom,
			.in_w = 2496, .in_h = 2496, .out_w = 2496, .out_h = 2496,
			.meta_fl35 = plan.emit_focal_len_35mm, .meta_dzr = plan.emit_digital_zoom_ratio,
			.exif_fl_mult = 1.0,
		};
		struct sim_23g90_out out;
		sim_23g90_pipeline(&in, &out);
		assert(!out.scaler_ran && out.heic_fl35 == 26 && !out.heic_has_dzr);
	}

	/* 8. Wave 22: s2 Front UDC pinch 2.0x UI (3.1709844x) -> exact 52mm, NO 165mm explosion! */
	{
		float pinch2x = CAM_FRONT_V53_ZOOM_BASE * 2.0f;
		struct cam_still_exif_plan plan;
		cam_compute_still_exif_plan(2u, false, pinch2x, false, CAM_FRONT_V53_ZOOM_BASE, true, &plan);
		assert(fabsf(plan.exif_zoom - 2.0f) < 1e-5f);
		assert(fabsf(plan.nds_zoom - pinch2x) < 1e-5f);
		assert(plan.emit_focal_len_35mm == 52 && fabs(plan.emit_digital_zoom_ratio - 2.0) < 1e-5);
		struct sim_23g90_in in = {
			.output_index = 5, .base_zoom = 1.0, .applied_zoom = pinch2x,
			.meta_zoom = pinch2x, .meta_nds_zoom = plan.nds_zoom,
			.in_w = 2496, .in_h = 2496, .out_w = 3088, .out_h = 3088,
			.meta_fl35 = plan.emit_focal_len_35mm, .meta_dzr = plan.emit_digital_zoom_ratio,
			.exif_fl_mult = 1.0,
		};
		struct sim_23g90_out out;
		sim_23g90_pipeline(&in, &out);
		assert(out.crop_w == 2496 && out.heic_fl35 == 52);
		assert(fabs(out.heic_dzr - 2.0 * (3088.0 / 2496.0)) < 1e-3);
	}

	/* 9. Wave 22: s2 Front UDC diagnostic REDWOOD_FRONT_ZOOM_RAW=1 -> 41mm (NOT 65mm!) */
	{
		struct cam_still_exif_plan plan;
		cam_compute_still_exif_plan(2u, false, CAM_FRONT_V53_ZOOM_BASE, true, CAM_FRONT_V53_ZOOM_BASE, true, &plan);
		assert(fabsf(plan.exif_zoom - CAM_FRONT_V53_ZOOM_BASE) < 1e-5f);
		assert(plan.emit_focal_len_35mm == 41);
		struct sim_23g90_in in = {
			.output_index = 5, .base_zoom = 1.0, .applied_zoom = CAM_FRONT_V53_ZOOM_BASE,
			.meta_zoom = CAM_FRONT_V53_ZOOM_BASE, .meta_nds_zoom = plan.nds_zoom,
			.in_w = 2496, .in_h = 2496, .out_w = 3088, .out_h = 3088,
			.meta_fl35 = plan.emit_focal_len_35mm, .meta_dzr = plan.emit_digital_zoom_ratio,
			.exif_fl_mult = 1.0,
		};
		struct sim_23g90_out out;
		sim_23g90_pipeline(&in, &out);
		assert(out.crop_w == 2496 && out.heic_fl35 == 41);
	}

	/* 10. Wave 22: s0 Macro 1x -> 28mm */
	{
		struct cam_still_exif_plan plan;
		cam_compute_still_exif_plan(0u, false, 1.0f, false, CAM_FRONT_V53_ZOOM_BASE, true, &plan);
		assert(plan.emit_focal_len_35mm == 28 && plan.nds_zoom == 0.0f && plan.emit_digital_zoom_ratio == 0.0);
	}

	printf("PASS 2A: Exact Wave 31 repro (65mm/3.1105) + Wave 22 4-lens closure (14/24/48/26/28mm, 0 double-crop)\n");
}

static void
test_2b_defensive_fallback_without_nds_key(void)
{
	struct cam_still_exif_plan p_udc;
	cam_compute_still_exif_plan(2u, false, CAM_FRONT_V53_ZOOM_BASE, false, CAM_FRONT_V53_ZOOM_BASE, false, &p_udc);
	assert(p_udc.nds_zoom == 0.0f && p_udc.emit_digital_zoom_ratio == 0.0);
	struct sim_23g90_in in_udc = {
		.output_index = 5, .base_zoom = 1.0, .applied_zoom = CAM_FRONT_V53_ZOOM_BASE,
		.meta_zoom = CAM_FRONT_V53_ZOOM_BASE, .meta_nds_zoom = 0.0,
		.in_w = 2496, .in_h = 2496, .out_w = 3088, .out_h = 3088,
		.meta_fl35 = p_udc.emit_focal_len_35mm, .meta_dzr = p_udc.emit_digital_zoom_ratio,
		.exif_fl_mult = 1.0,
	};
	struct sim_23g90_out out_udc;
	sim_23g90_pipeline(&in_udc, &out_udc);
	assert(out_udc.heic_fl35 >= 25 && out_udc.heic_fl35 <= 26);
	assert(out_udc.heic_dzr < 2.0);

	struct cam_still_exif_plan p_2x;
	cam_compute_still_exif_plan(1u, true, 2.0f, false, CAM_FRONT_V53_ZOOM_BASE, false, &p_2x);
	assert(p_2x.nds_zoom == 0.0f && p_2x.emit_focal_len_35mm == 24 && p_2x.emit_digital_zoom_ratio == 0.0);
	struct sim_23g90_in in_2x = {
		.output_index = 5, .base_zoom = 1.0, .applied_zoom = 2.0,
		.meta_zoom = 2.0, .meta_nds_zoom = 0.0,
		.in_w = 4032, .in_h = 3024, .out_w = 4032, .out_h = 3024,
		.meta_fl35 = p_2x.emit_focal_len_35mm, .meta_dzr = p_2x.emit_digital_zoom_ratio,
		.exif_fl_mult = 1.0,
	};
	struct sim_23g90_out out_2x;
	sim_23g90_pipeline(&in_2x, &out_2x);
	assert(out_2x.heic_fl35 == 48);

	printf("PASS 2B: Defensive fallback without NDSZoom prevents double-multiply (UDC=%dmm, 2x=%dmm)\n",
	    out_udc.heic_fl35, out_2x.heic_fl35);
}

static void
test_2c_preview_non_regression(void)
{
	const double zooms[4] = { 1.0, 1.5854922, 2.0, 5.0 };
	const double bases[2] = { 1.0, 2.0 };
	for (int bi = 0; bi < 2; bi++) {
		for (int zi = 0; zi < 4; zi++) {
			struct sim_23g90_in in = {
				.output_index = 0, .base_zoom = bases[bi], .applied_zoom = bases[bi] * zooms[zi],
				.meta_zoom = zooms[zi], .meta_nds_zoom = 0.0,
				.in_w = 1620, .in_h = 1216, .out_w = 1620, .out_h = 1216,
				.meta_fl35 = 24.0, .meta_dzr = 0.0, .exif_fl_mult = 1.0,
			};
			struct sim_23g90_out out;
			sim_23g90_pipeline(&in, &out);
			assert(fabs(out.remaining_zoom - 1.0) < 1e-6);
			assert(fabs(out.final_crop_w_norm - 1.0) < 1e-6);
		}
	}
	printf("PASS 2C: Preview outputIndex=0 non-regression verified (0 double-zoom on all bases/zooms)\n");
}

static void
test_2d_bounds_and_sanitization(void)
{
	struct cam_still_exif_plan p;
	cam_compute_still_exif_plan(2u, false, 1.5854922f, false, 1.5854922f, true, NULL);
	const float bad_z[] = { NAN, INFINITY, -INFINITY, -3.5f, 0.0f, 0.5f, 999.0f };
	for (size_t i = 0; i < sizeof(bad_z) / sizeof(bad_z[0]); i++) {
		for (uint32_t s = 0u; s <= 4u; s++) {
			cam_compute_still_exif_plan(s, (s == 1u), bad_z[i], false, NAN, true, &p);
			assert(isfinite(p.stream_zoom) && p.stream_zoom >= 1.0f && p.stream_zoom <= 16.0f);
			assert(isfinite(p.exif_zoom) && p.exif_zoom >= 1.0f && p.exif_zoom <= 16.0f);
			assert(p.emit_focal_len_35mm >= 10 && p.emit_focal_len_35mm <= 600);
			assert(isfinite(p.emit_digital_zoom_ratio) && p.emit_digital_zoom_ratio >= 0.0);
			cam_compute_still_exif_plan(s, false, bad_z[i], false, -2.0f, false, &p);
			assert(p.emit_focal_len_35mm >= 10 && p.emit_focal_len_35mm <= 600);
			assert(p.nds_zoom == 0.0f && p.emit_digital_zoom_ratio == 0.0);
		}
	}
	assert(fabsf(cam_exif_effective_zoom(2u, 1.60f, false, CAM_FRONT_V53_ZOOM_BASE) - 1.0f) < 1e-6f);
	assert(cam_exif_effective_zoom(2u, 2.00f, false, CAM_FRONT_V53_ZOOM_BASE) > 1.25f);
	assert(fabsf(cam_exif_effective_zoom(2u, CAM_FRONT_V53_ZOOM_BASE, false, 99.0f) - 1.0f) < 1e-6f);
	assert(fabsf(cam_exif_effective_zoom(2u, CAM_FRONT_V53_ZOOM_BASE, false, 0.1f) - 1.0f) < 1e-6f);
	/* Exercise Wave 21 EXIF/P3 helpers included in the same block */
	assert(cam_resolve_still_color_space(0, false, 0x34323066u, false) == 1);
	assert(cam_compute_exif_iso(4.0f, 1.0f, 100) == 400);
	assert(cam_compute_exif_brightness_value(0.0333, 1.88, 400) < 0.0);
	printf("PASS 2D: NaN/Inf/negative/NULL/tolerance boundary safety verified\n");
}

static void
test_2e_eeprom_lsc_abi_and_parser(void)
{
	/* Exact ABI lock matching cam-native-arch #303 / coordinator #304 */
	assert(sizeof(struct redwood_camera_eeprom) == 1120u);
	assert(sizeof(struct redwood_camera_eeprom_lsc) == 1792u);
	assert(REDWOOD_CAM_EEP_LSC_W == 17u && REDWOOD_CAM_EEP_LSC_H == 13u);
	assert(REDWOOD_CAM_EEP_LSC_N == 221u && REDWOOD_CAM_EEP_LSC_RAW_BYTES == 1768u);
	assert(offsetof(struct redwood_camera_eeprom_lsc, sensor_id) == 0u);
	assert(offsetof(struct redwood_camera_eeprom_lsc, probed) == 4u);
	assert(offsetof(struct redwood_camera_eeprom_lsc, valid) == 8u);
	assert(offsetof(struct redwood_camera_eeprom_lsc, csum_ok) == 12u);
	assert(offsetof(struct redwood_camera_eeprom_lsc, flag) == 16u);
	assert(offsetof(struct redwood_camera_eeprom_lsc, csum_stored) == 17u);
	assert(offsetof(struct redwood_camera_eeprom_lsc, csum_calc) == 18u);
	assert(offsetof(struct redwood_camera_eeprom_lsc, pad0) == 19u);
	assert(offsetof(struct redwood_camera_eeprom_lsc, reserved) == 20u);
	assert(offsetof(struct redwood_camera_eeprom_lsc, raw) == 24u);
	assert(CAMIOC_G_EEPROM_LSC != CAMIOC_G_EEPROM);
	assert(CAMIOC_G_EEPROM_LSC != CAMIOC_G_PD_FRAME);
	assert(NX_OV50E40_EEPROM_LSC_FLAG == 0x0024u);
	assert(NX_OV50E40_EEPROM_LSC_DATA == 0x0025u);
	assert(NX_OV50E40_EEPROM_LSC_CSUM == 0x070Du);

	/* 1. Valid 17x13x4 u16 mesh (out-of-place & in-place zero-aliasing) */
	uint8_t mesh[REDWOOD_CAM_EEP_LSC_RAW_BYTES];
	uint32_t sum = 0u;
	for (uint32_t i = 0u; i < REDWOOD_CAM_EEP_LSC_RAW_BYTES; i++) {
		mesh[i] = (uint8_t)((i * 37u + 13u) & 0xffu);
		sum += mesh[i];
	}
	uint8_t csum_mod256 = (uint8_t)(sum & 0xffu);
	uint8_t csum_mod255 = (uint8_t)((sum % 255u) + 1u);

	struct redwood_camera_eeprom_lsc out;
	memset(&out, 0xaa, sizeof(out));
	nx_eep_lsc_populate(&out, 1u, 0x01u, mesh, csum_mod256);
	assert(out.sensor_id == 1u && out.probed == 1u && out.valid == 1u && out.csum_ok == 1u);
	assert(out.flag == 0x01u && out.csum_stored == csum_mod256 && out.csum_calc == csum_mod256);
	assert(out.pad0 == 0u && out.reserved == 0u);
	assert(memcmp(out.raw, mesh, sizeof(mesh)) == 0);

	/* In-place path (used by hakios_dada_camera.c directly into nx_live_eeprom_lsc.raw) */
	struct redwood_camera_eeprom_lsc inp;
	memset(&inp, 0, sizeof(inp));
	memcpy(inp.raw, mesh, sizeof(mesh));
	nx_eep_lsc_populate(&inp, 1u, 0x01u, inp.raw, csum_mod256);
	assert(inp.probed == 1u && inp.valid == 1u && inp.csum_ok == 1u);
	assert(memcmp(inp.raw, mesh, sizeof(mesh)) == 0);

	/* 2. Mod-255+1 checksum compatibility (matching nx_eep_csum_match) */
	nx_eep_lsc_populate(&out, 1u, 0x01u, mesh, csum_mod255);
	assert(out.valid == 1u && out.csum_ok == 1u && out.csum_calc == csum_mod256);

	/* 3. Bad checksum -> valid=1, csum_ok=0 */
	uint8_t bad_cs = (uint8_t)(csum_mod256 ^ 0x55u);
	if (bad_cs == csum_mod255) bad_cs ^= 0x01u;
	nx_eep_lsc_populate(&out, 1u, 0x01u, mesh, bad_cs);
	assert(out.probed == 1u && out.valid == 1u && out.csum_ok == 0u && out.csum_calc == csum_mod256);

	/* 4. Bad flag (0x00 / 0xFF) -> fail-closed valid=0, csum_ok=0 */
	nx_eep_lsc_populate(&out, 1u, 0x00u, mesh, csum_mod256);
	assert(out.probed == 1u && out.valid == 0u && out.csum_ok == 0u && out.flag == 0x00u);
	nx_eep_lsc_populate(&out, 1u, 0xffu, mesh, csum_mod256);
	assert(out.probed == 1u && out.valid == 0u && out.csum_ok == 0u && out.flag == 0xffu);

	/* 5. All-0x00 and all-0xFF payloads rejected even with flag=0x01 & matching checksum */
	uint8_t zeros[REDWOOD_CAM_EEP_LSC_RAW_BYTES];
	uint8_t ffs[REDWOOD_CAM_EEP_LSC_RAW_BYTES];
	memset(zeros, 0x00, sizeof(zeros));
	memset(ffs, 0xff, sizeof(ffs));
	uint8_t ff_cs = (uint8_t)((REDWOOD_CAM_EEP_LSC_RAW_BYTES * 0xffu) & 0xffu);
	nx_eep_lsc_populate(&out, 1u, 0x01u, zeros, 0x00u);
	assert(out.probed == 1u && out.valid == 0u && out.csum_ok == 0u);
	nx_eep_lsc_populate(&out, 1u, 0x01u, ffs, ff_cs);
	assert(out.probed == 1u && out.valid == 0u && out.csum_ok == 0u);

	/* 6. I2C read failure (raw_1768 == NULL) wipes stale payload */
	memcpy(out.raw, mesh, sizeof(mesh));
	nx_eep_lsc_populate(&out, 1u, 0x01u, NULL, csum_mod256);
	assert(out.probed == 1u && out.valid == 0u && out.csum_ok == 0u);
	assert(memcmp(out.raw, zeros, sizeof(zeros)) == 0);

	/* 7. NULL output safe */
	nx_eep_lsc_populate(NULL, 1u, 0x01u, mesh, csum_mod256);

	printf("PASS 2E: CAMIOC_G_EEPROM_LSC 1792B ABI, 1120B non-break, checksum & fail-closed guards verified\n");
}

struct tsan_arg {
	uint32_t tid;
};

static void *
tsan_worker(void *ctx)
{
	const struct tsan_arg *a = (const struct tsan_arg *)ctx;
	uint8_t mesh[REDWOOD_CAM_EEP_LSC_RAW_BYTES];
	struct redwood_camera_eeprom_lsc lsc;
	for (int i = 0; i < 4000; i++) {
		uint32_t sensor = (a->tid + (uint32_t)i) & 3u;
		bool isz = (sensor == 1u) && ((i & 1) != 0);
		float z = (sensor == 2u) ? (CAM_FRONT_V53_ZOOM_BASE * (1.0f + 0.25f * (float)(i & 3)))
		                         : (1.0f + 0.5f * (float)(i & 7));
		struct cam_still_exif_plan p;
		cam_compute_still_exif_plan(sensor, isz, z, (i & 8) != 0, CAM_FRONT_V53_ZOOM_BASE, (i & 16) == 0, &p);
		assert(p.emit_focal_len_35mm >= 10 && p.emit_focal_len_35mm <= 600);
		assert(isfinite(p.optics.focal_length_mm) && p.optics.focal_length_mm > 1.0);
		if (sensor == 2u && (i & 3) == 0 && (i & 8) == 0 && (i & 16) == 0) {
			assert(p.emit_focal_len_35mm == 26);
			assert(fabsf(p.nds_zoom - CAM_FRONT_V53_ZOOM_BASE) < 1e-5f);
		}
		if ((i & 63) == 0) {
			uint32_t s = 0u;
			for (uint32_t k = 0u; k < REDWOOD_CAM_EEP_LSC_RAW_BYTES; k++) {
				mesh[k] = (uint8_t)((k + a->tid + (uint32_t)i + 1u) & 0xffu);
				s += mesh[k];
			}
			nx_eep_lsc_populate(&lsc, 1u, 0x01u, mesh, (uint8_t)(s & 0xffu));
			assert(lsc.valid == 1u && lsc.csum_ok == 1u);
		}
	}
	return NULL;
}

static void
test_2f_tsan_stress(void)
{
	pthread_t th[4];
	struct tsan_arg args[4];
	for (uint32_t t = 0u; t < 4u; t++) {
		args[t].tid = t;
		assert(pthread_create(&th[t], NULL, tsan_worker, &args[t]) == 0);
	}
	for (uint32_t t = 0u; t < 4u; t++) {
		assert(pthread_join(th[t], NULL) == 0);
	}
	printf("PASS 2F: 4-thread x 4000 iter TSan/ASan concurrency stress (EXIF + EEPROM LSC) verified\n");
}

int
main(void)
{
	test_2a_reproduce_wave31_bug_and_prove_wave22_closure();
	test_2b_defensive_fallback_without_nds_key();
	test_2c_preview_non_regression();
	test_2d_bounds_and_sanitization();
	test_2e_eeprom_lsc_abi_and_parser();
	test_2f_tsan_stress();
	printf("ALL WAVE 22 MULTICAM EXIF/CROP & EEPROM LSC HOST TESTS PASSED\n");
	return 0;
}
"""


def find_compilers() -> list[str]:
    found: list[str] = []
    seen_real: set[str] = set()
    for cand in ("clang-18", "clang", "gcc"):
        p = shutil.which(cand)
        if p:
            rp = os.path.realpath(p)
            if rp not in seen_real:
                seen_real.add(rp)
                found.append(p)
    assert found, "No C compiler (clang-18/clang/gcc) found in PATH"
    return found


def gate2_compile_and_run(w21_blk: str, w22_blk: str, lsc_blk: str) -> None:
    print("=== Gate 2: Dual-Compiler ASan+LSan+UBSan & 4T TSan Verification ===")
    compilers = find_compilers()
    with tempfile.TemporaryDirectory(prefix="cam_w22_host_") as td:
        tdir = Path(td)
        # Linux compatibility stub for <sys/ioccom.h> included by redwood_camera.h
        (tdir / "sys").mkdir()
        (tdir / "sys" / "ioccom.h").write_text("#include <sys/ioctl.h>\n", encoding="utf-8", newline="\n")
        src = tdir / "test_w22.c"
        src.write_text(
            C_HARNESS_HEAD + "\n" + w21_blk + "\n" + w22_blk + "\n" + lsc_blk + "\n" + C_HARNESS_TAIL,
            encoding="utf-8",
            newline="\n",
        )
        inc_sys = str(ROOT / "patches/xnu-12377/added/bsd/sys")
        setarch_bin = shutil.which("setarch")

        for cc in compilers:
            cc_name = Path(cc).name
            # 1. ASan + LSan + UBSan
            bin_asan = tdir / f"w22_{cc_name}_asan"
            cmd_asan = [
                cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-I", str(tdir), "-I", inc_sys,
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                "-fno-omit-frame-pointer",
                str(src), "-o", str(bin_asan), "-lm", "-lpthread",
            ]
            subprocess.run(cmd_asan, check=True)
            env = dict(os.environ)
            env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1:strict_string_checks=1"
            env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
            res = subprocess.run([str(bin_asan)], check=True, capture_output=True, text=True, env=env)
            assert "ALL WAVE 22 MULTICAM EXIF/CROP & EEPROM LSC HOST TESTS PASSED" in res.stdout
            print(f"  [{cc_name} ASan+UBSan] PASS ({len(res.stdout.splitlines())} lines)")

            # 2. TSan (4T concurrency; use setarch -R on Linux 6.6+ for GCC libtsan ASLR compat)
            bin_tsan = tdir / f"w22_{cc_name}_tsan"
            cmd_tsan = [
                cc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-I", str(tdir), "-I", inc_sys,
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                str(src), "-o", str(bin_tsan), "-lm", "-lpthread",
            ]
            subprocess.run(cmd_tsan, check=True)
            env_t = dict(os.environ)
            env_t["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
            tsan_cmd = [setarch_bin, os.uname().machine, "-R", str(bin_tsan)] if setarch_bin else [str(bin_tsan)]
            res_t = subprocess.run(tsan_cmd, check=True, capture_output=True, text=True, env=env_t)
            assert "ALL WAVE 22 MULTICAM EXIF/CROP & EEPROM LSC HOST TESTS PASSED" in res_t.stdout
            print(f"  [{cc_name} 4T TSan]    PASS (0 data races)")


def main() -> int:
    w21_blk, w22_blk, lsc_blk = gate1_static_and_contracts()
    gate2_compile_and_run(w21_blk, w22_blk, lsc_blk)
    print("PASS: NX789J Wave 22 Multi-Cam 23G90 StillImage EXIF/Crop & EEPROM LSC Host Suite")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
