#!/usr/bin/env python3
"""
Host ASan+LSan+UBSan + C->Python Readonly Contract Verifier + arm64e PAC00 Gate for
Wave 8 (#1049): 10-bit P010 HDR10/HLG Color-Aspect Propagation, 120/240fps Slo-Mo &
4K60 Pacing/Drop Telemetry Hardening, and BWPixelTransferNode Intrinsics Remapping.

Also serves as a strict readonly CLI verifier for live/captured cameracaptured logs:
  python3 scripts/kernel/test_cam_v58_w8_hdr_slomo_host.py --verify-log <PATH|-> --profile <MODE> [--json]
  python3 scripts/kernel/test_cam_v58_w8_hdr_slomo_host.py --offline-fixture [--json]

Verifies:
  Gate 1 : Pure-LF (CR=0), UTF-8, 0 forbidden tokens, 0 new boot-args, Wave 8 static contracts
           across camera_device.c, camera_device_stream.inc, and inject_torch26.c.
  Gate 2A: Host clang -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined harness
           testing exact extracted C11 cores:
             - REDWOOD_STREAM_W8_HDR_SLOMO_BEGIN..END (color-tag matrix, profile classifier,
               adaptive cadence, 4K60 HLG/PQ + 120/240fps Slo-Mo + ARKit pacing monitor)
             - REDWOOD_PXFER_W8_HDR_INTR_BEGIN..END (64-case geometric 48B matrix_float3x3
               crop/scale/rot/flip remapper + inverse roundtrips + boundary guards)
  Gate 2B: Real C->Python E2E + positive/negative readonly contract verifier (4K60 HLG, 4K60 PQ,
           Slo-Mo 120/240fps, ARKit 1920x1440@60, Magnifier zoom/zero-err + 6 tamper guards).
  Gate 3 : Full arm64e PAC00 libredwood-vt.dylib + libredwood-torch26.dylib cross-compile,
           codesign -v, 0 CoreGraphics bloat, canonical CoreVideo BT.2020/HLG/PQ/ChromaLocation
           + CameraIntrinsicMatrix symbol audit & Wave 8 telemetry strings.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
USERLAND = ROOT / "userland"
DEV_C = USERLAND / "camera_device.c"
STREAM_INC = USERLAND / "camera_device_stream.inc"
INJECT_C = USERLAND / "inject_torch26.c"

RO_BASE = Path("/root/hakios-nx789j")
IOS_SDK = RO_BASE / "sdk/iPhoneOS.sdk"
VK_INC = RO_BASE / "mesa-t135/include"

HFR_HDR_RE = re.compile(
    r"hfr-hdr:\s+prof=(?P<prof>[A-Z0-9_]+)\s+ctag=(?P<ctag>[A-Z0-9_]+)\s+"
    r"dim=(?P<w>\d+)x(?P<h>\d+)\s+target=(?P<target>\d+)fps\s+eff=(?P<eff>[0-9.]+)fps\s+"
    r"frames=(?P<frames>\d+)\s+drops=(?P<drops>\d+)\(burst=(?P<burst>\d+)\)\s+"
    r"late=(?P<late>\d+)\s+jitter_max=(?P<jmax>[0-9.]+)ms\s+jitter_ema=(?P<jema>[0-9.]+)ms\s+"
    r"pts_clamp=(?P<clamp>\d+)\s+pool_ref=(?P<pool_ref>\d+)\s+"
    r"hdr_f=(?P<hdr_f>\d+)\s+intr_f=(?P<intr_f>\d+)"
)

PXFER_STOP_RE = re.compile(
    r"pxfer-neon stop clean\s+\(cfg=(?P<cfg>-?\d+)\s+frames=(?P<frames>\d+)\s+"
    r"bgra=(?P<bgra>\d+)\s+nv12=(?P<nv12>\d+)\s+avg=(?P<avg>[0-9.]+)ms\s+"
    r"max=(?P<max>[0-9.]+)ms\s+pool_empty=(?P<pool_empty>\d+)"
    r"(?:\s+intr_remap=(?P<intr_remap>\d+)\s+p010_hdr=(?P<p010_hdr>\d+))?\)"
)


def _extract_block(src: str, begin_marker: str, end_marker: str) -> str:
    i = src.find(begin_marker)
    j = src.find(end_marker)
    assert i >= 0 and j > i, f"Missing marker block {begin_marker} .. {end_marker}"
    return src[i : j + len(end_marker)]


def _pick_tool(candidates: list[str]) -> str | None:
    for c in candidates:
        if c and Path(c).exists():
            return c
    return None


def parse_hfr_hdr_lines(log_text: str) -> list[dict]:
    out = []
    for m in HFR_HDR_RE.finditer(log_text):
        out.append({
            "prof": m.group("prof"),
            "ctag": m.group("ctag"),
            "width": int(m.group("w")),
            "height": int(m.group("h")),
            "target_fps": int(m.group("target")),
            "eff_fps": float(m.group("eff")),
            "frames": int(m.group("frames")),
            "drops": int(m.group("drops")),
            "burst": int(m.group("burst")),
            "late": int(m.group("late")),
            "jitter_max_ms": float(m.group("jmax")),
            "jitter_ema_ms": float(m.group("jema")),
            "pts_clamp": int(m.group("clamp")),
            "pool_ref": int(m.group("pool_ref")),
            "hdr_f": int(m.group("hdr_f")),
            "intr_f": int(m.group("intr_f")),
        })
    return out


def parse_pxfer_stop_lines(log_text: str) -> list[dict]:
    out = []
    for m in PXFER_STOP_RE.finditer(log_text):
        out.append({
            "cfg": int(m.group("cfg")),
            "frames": int(m.group("frames")),
            "bgra": int(m.group("bgra")),
            "nv12": int(m.group("nv12")),
            "avg_ms": float(m.group("avg")),
            "max_ms": float(m.group("max")),
            "pool_empty": int(m.group("pool_empty")),
            "intr_remap": int(m.group("intr_remap")) if m.group("intr_remap") is not None else 0,
            "p010_hdr": int(m.group("p010_hdr")) if m.group("p010_hdr") is not None else 0,
        })
    return out


def verify_video_contract_log(log_text: str, profile: str) -> dict:
    """Strict readonly contract verifier for Magnifier / ARKit / HDR10-HLG / Slo-Mo logs."""
    recs = parse_hfr_hdr_lines(log_text)
    pxfers = parse_pxfer_stop_lines(log_text)
    failures: list[str] = []
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            failures.append(f"{name}: {detail}")

    # Global zero-regression invariants across ALL profiles
    fsbp_err = len(re.findall(r"fsbp_Autofocus.*-12780|unexpected pixel format.*-12780", log_text))
    check("zero_fsbp_autofocus_12780", fsbp_err == 0, f"hits={fsbp_err}")
    for p in pxfers:
        check("pxfer_zero_pool_empty", p["pool_empty"] == 0, f"pool_empty={p['pool_empty']}")

    if profile in ("4k60-hlg", "4k60-pq", "slomo-120", "slomo-240", "arkit-measure"):
        check("has_hfr_hdr_telemetry", len(recs) > 0, f"records={len(recs)}")
        if recs:
            r = recs[-1]
            check("zero_pool_refusals", r["pool_ref"] == 0, f"pool_ref={r['pool_ref']}")
            if profile == "4k60-hlg":
                check("prof_4k60_hlg", r["prof"] == "4K60_HLG", f"prof={r['prof']}")
                check("ctag_bt2020_hlg", r["ctag"] == "BT2020_HLG", f"ctag={r['ctag']}")
                check("dim_4k", r["width"] >= 3840 and r["height"] >= 2160, f"{r['width']}x{r['height']}")
                check("fps_4k60", r["eff_fps"] >= 55.0, f"eff={r['eff_fps']}")
                check("hdr_all_frames_tagged", r["hdr_f"] == r["frames"] and r["frames"] > 0, f"hdr_f={r['hdr_f']}/{r['frames']}")
                check("zero_drops", r["drops"] == 0, f"drops={r['drops']}")
                check("jitter_within_6ms", r["jitter_max_ms"] <= 6.0, f"jitter_max={r['jitter_max_ms']}ms")
            elif profile == "4k60-pq":
                check("prof_4k60_pq", r["prof"] == "4K60_PQ", f"prof={r['prof']}")
                check("ctag_bt2020_pq", r["ctag"] == "BT2020_PQ", f"ctag={r['ctag']}")
                check("dim_4k", r["width"] >= 3840 and r["height"] >= 2160, f"{r['width']}x{r['height']}")
                check("fps_4k60", r["eff_fps"] >= 55.0, f"eff={r['eff_fps']}")
                check("hdr_all_frames_tagged", r["hdr_f"] == r["frames"] and r["frames"] > 0, f"hdr_f={r['hdr_f']}/{r['frames']}")
                check("zero_drops", r["drops"] == 0, f"drops={r['drops']}")
            elif profile == "slomo-120":
                check("prof_slomo_120", r["prof"] == "SLOMO_120", f"prof={r['prof']}")
                check("fps_120", r["eff_fps"] >= 110.0, f"eff={r['eff_fps']}")
                drop_pct = (100.0 * r["drops"] / max(1, r["frames"] + r["drops"]))
                check("slomo_120_drop_budget", drop_pct < 1.0 and r["burst"] <= 1, f"drops={r['drops']} ({drop_pct:.2f}%), burst={r['burst']}")
                check("slomo_120_jitter", r["jitter_max_ms"] <= 4.0, f"jitter_max={r['jitter_max_ms']}ms")
            elif profile == "slomo-240":
                check("prof_slomo_240", r["prof"] == "SLOMO_240", f"prof={r['prof']}")
                check("fps_240", r["eff_fps"] >= 220.0, f"eff={r['eff_fps']}")
                drop_pct = (100.0 * r["drops"] / max(1, r["frames"] + r["drops"]))
                check("slomo_240_drop_budget", drop_pct < 1.0 and r["burst"] <= 1, f"drops={r['drops']} ({drop_pct:.2f}%), burst={r['burst']}")
                check("slomo_240_jitter", r["jitter_max_ms"] <= 2.5, f"jitter_max={r['jitter_max_ms']}ms")
            elif profile == "arkit-measure":
                check("prof_arkit_4x3_60", r["prof"] == "ARKIT_4X3_60", f"prof={r['prof']}")
                check("dim_1920x1440", r["width"] == 1920 and r["height"] == 1440, f"{r['width']}x{r['height']}")
                check("fps_arkit_60", r["eff_fps"] >= 55.0, f"eff={r['eff_fps']}")
                check("intrinsics_all_frames", r["intr_f"] == r["frames"] and r["frames"] > 0, f"intr_f={r['intr_f']}/{r['frames']}")
                check("zero_drops", r["drops"] == 0, f"drops={r['drops']}")
    elif profile == "magnifier":
        has_zoom_guard = ("zoom_isz_blk=" in log_text and "zoom_nr_skip=" in log_text)
        check("magnifier_zoom_guard_telemetry", has_zoom_guard, "zoom_isz_blk/zoom_nr_skip tokens")
        if recs:
            r = recs[-1]
            check("magnifier_fps_healthy", r["eff_fps"] >= 28.0, f"eff={r['eff_fps']}")
            check("magnifier_zero_pool_ref", r["pool_ref"] == 0, f"pool_ref={r['pool_ref']}")
    else:
        failures.append(f"unknown_profile: {profile}")

    return {
        "schema": "nx789j.cam_video_w8.verify.v1",
        "readonly": True,
        "profile": profile,
        "verdict": "PASS" if not failures else "FAIL",
        "checks_passed": sum(1 for c in checks if c["ok"]),
        "checks_failed": sum(1 for c in checks if not c["ok"]),
        "checks": checks,
        "failures": failures,
        "hfr_hdr_records": recs,
        "pxfer_records": pxfers,
    }


def run_static_gates() -> None:
    forbidden = "anni" + "bale"
    for p in (DEV_C, STREAM_INC, INJECT_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        txt = raw.decode("utf-8")
        assert forbidden not in txt.lower(), f"Forbidden token in {p}"

    dev_src = DEV_C.read_text(encoding="utf-8")
    stm_src = STREAM_INC.read_text(encoding="utf-8")
    inj_src = INJECT_C.read_text(encoding="utf-8")

    # camera_device.c: canonical CoreVideo SDK constants + ChromaLocation_Left + BGRA helper
    for tok in (
        "kCVImageBufferColorPrimaries_ITU_R_2020",
        "kCVImageBufferYCbCrMatrix_ITU_R_2020",
        "kCVImageBufferTransferFunction_ITU_R_2100_HLG",
        "kCVImageBufferTransferFunction_SMPTE_ST_2084_PQ",
        "kCVImageBufferChromaLocationTopFieldKey",
        "kCVImageBufferChromaLocationBottomFieldKey",
        "kCVImageBufferChromaLocation_Left",
        "colour_attachments_bgra",
    ):
        assert tok in dev_src, f"Missing canonical CoreVideo token in camera_device.c: {tok}"
    assert 'CFSTR("ITU_R_2020")' not in dev_src, "Raw CFSTR ITU_R_2020 literal still present in camera_device.c"
    assert 'CFSTR("ITU_R_2100_HLG")' not in dev_src, "Raw CFSTR ITU_R_2100_HLG literal still present in camera_device.c"
    assert 'CFSTR("SMPTE_ST_2084_PQ")' not in dev_src, "Raw CFSTR SMPTE_ST_2084_PQ literal still present in camera_device.c"

    # camera_device_stream.inc: Wave 8 HDR/Slo-Mo core + attachment propagation + stop/switch flush
    for tok in (
        "REDWOOD_STREAM_W8_HDR_SLOMO_BEGIN",
        "REDWOOD_STREAM_W8_HDR_SLOMO_END",
        "cam_select_color_tag_mode",
        "cam_classify_stream_profile",
        "cam_pacing_report_cadence",
        "cam_pacing_mon_step",
        "cam_pacing_mon_format",
        "stream_ensure_image_color_attachments",
        "stop %s",
        "switch %s",
    ):
        assert tok in stm_src, f"Missing Wave 8 token in camera_device_stream.inc: {tok}"

    # inject_torch26.c: Wave 8 intrinsics remapper + P010 HDR attachment guard + HDR settings log
    for tok in (
        "#include <math.h>",
        "REDWOOD_PXFER_W8_HDR_INTR_BEGIN",
        "REDWOOD_PXFER_W8_HDR_INTR_END",
        "rw_pxfer_remap_intrinsics_48b",
        "pxfer_ensure_p010_hdr_attachments",
        "dict_has_hdr_tag",
        "preserved 10-bit HDR10/HLG MovieFileRecordingSettings",
        "intr_remap=%llu p010_hdr=%llu",
    ):
        assert tok in inj_src, f"Missing Wave 8 token in inject_torch26.c: {tok}"

    print("[PASS] Gate 1: Pure-LF (CR=0), UTF-8, canonical CoreVideo HDR constants & Wave 8 static contracts PASS")


HARNESS_C_TEMPLATE = r"""
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

__STREAM_W8_CORE__
__PXFER_W8_CORE__

static void
pack_intr(uint8_t out[48], float fx, float fy, float ox, float oy)
{
	float one = 1.0f;
	memset(out, 0, 48u);
	memcpy(out +  0, &fx,  4);
	memcpy(out + 20, &fy,  4);
	memcpy(out + 32, &ox,  4);
	memcpy(out + 36, &oy,  4);
	memcpy(out + 40, &one, 4);
}

static void
unpack_intr(const uint8_t in[48], float *fx, float *fy, float *ox, float *oy, float *m22)
{
	memcpy(fx,  in +  0, 4);
	memcpy(fy,  in + 20, 4);
	memcpy(ox,  in + 32, 4);
	memcpy(oy,  in + 36, 4);
	memcpy(m22, in + 40, 4);
}

static void
assert_clean_padding_48b(const uint8_t b[48])
{
	const size_t zero_offs[7] = { 4, 8, 12, 16, 24, 28, 44 };
	for (size_t i = 0; i < 7; i++) {
		uint32_t v = 1u;
		memcpy(&v, b + zero_offs[i], 4);
		assert(v == 0u);
	}
}

static void
test_color_tag_and_profile_matrix(void)
{
	const uint32_t pf_420f = 0x34323066u;
	const uint32_t pf_420v = 0x34323076u;
	const uint32_t pf_x420 = 0x78343230u;
	const uint32_t pf_xf20 = 0x78663230u;
	const uint32_t pf_x422 = 0x78343232u;
	const uint32_t pf_bgra = 0x42475241u;

	assert(cam_select_color_tag_mode(pf_bgra, 0, false) == CAM_COLOR_TAG_BGRA_709);
	assert(cam_select_color_tag_mode(pf_bgra, 2, true)  == CAM_COLOR_TAG_BGRA_709);
	assert(cam_select_color_tag_mode(pf_420f, 0, false) == CAM_COLOR_TAG_SRGB_601_FULL);
	assert(cam_select_color_tag_mode(pf_420v, 0, false) == CAM_COLOR_TAG_BT709_VIDEO);
	assert(cam_select_color_tag_mode(pf_x422, 0, false) == CAM_COLOR_TAG_BT709_VIDEO);

	/* 10-bit P010 ('x420' / 'xf20') exact HLG / PQ / SDR routing */
	assert(cam_select_color_tag_mode(pf_x420, 2, false) == CAM_COLOR_TAG_BT2020_HLG);
	assert(cam_select_color_tag_mode(pf_x420, 2, true)  == CAM_COLOR_TAG_BT2020_HLG);
	assert(cam_select_color_tag_mode(pf_x420, 0, true)  == CAM_COLOR_TAG_BT2020_HLG);
	assert(cam_select_color_tag_mode(pf_xf20, 0, true)  == CAM_COLOR_TAG_BT2020_HLG);
	assert(cam_select_color_tag_mode(pf_x420, 3, false) == CAM_COLOR_TAG_BT2020_PQ);
	assert(cam_select_color_tag_mode(pf_xf20, 3, true)  == CAM_COLOR_TAG_BT2020_PQ);
	assert(cam_select_color_tag_mode(pf_x420, 0, false) == CAM_COLOR_TAG_BT709_VIDEO);

	/* Stream profile classification + adaptive cadence (~5s) */
	assert(cam_classify_stream_profile(3840u, 2160u, 60u, CAM_COLOR_TAG_BT2020_HLG) == CAM_PROF_4K60_HLG);
	assert(cam_classify_stream_profile(3840u, 2160u, 60u, CAM_COLOR_TAG_BT2020_PQ)  == CAM_PROF_4K60_PQ);
	assert(cam_classify_stream_profile(3840u, 2160u, 60u, CAM_COLOR_TAG_BT709_VIDEO)== CAM_PROF_4K60_SDR);
	assert(cam_classify_stream_profile(1920u, 1440u, 60u, CAM_COLOR_TAG_BT709_VIDEO)== CAM_PROF_ARKIT_4X3_60);
	assert(cam_classify_stream_profile(1920u, 1080u, 60u, CAM_COLOR_TAG_BT709_VIDEO)== CAM_PROF_SDR_60);
	assert(cam_classify_stream_profile(1920u, 1080u, 120u, CAM_COLOR_TAG_BT709_VIDEO)== CAM_PROF_SLOMO_120);
	assert(cam_classify_stream_profile(1280u,  720u, 240u, CAM_COLOR_TAG_BT709_VIDEO)== CAM_PROF_SLOMO_240);
	assert(cam_classify_stream_profile(1920u, 1080u, 30u, CAM_COLOR_TAG_BT709_VIDEO)== CAM_PROF_SDR_30);

	assert(cam_pacing_report_cadence(30u)  == 150u);
	assert(cam_pacing_report_cadence(60u)  == 300u);
	assert(cam_pacing_report_cadence(120u) == 600u);
	assert(cam_pacing_report_cadence(240u) == 1200u);
	printf("[C-PASS] Test 2.1: Color-tag matrix + 8-profile classifier + ~5s adaptive cadence\n");
}

static void
run_sim_and_emit(const char *tag, uint32_t w, uint32_t h, uint32_t fps,
    enum cam_color_tag_mode ctag, uint32_t nframes, uint64_t jitter_ns_alt,
    uint32_t drop_at, uint32_t drop_gap)
{
	struct cam_hfr_hdr_pacing_monitor mon;
	cam_pacing_mon_init(&mon, w, h, fps, ctag);
	uint64_t nom = 1000000000ULL / (uint64_t)fps;
	uint64_t pts = 1000000000ULL;
	uint64_t seq = 1ULL;
	for (uint32_t i = 0; i < nframes; i++) {
		if (i > 0u) {
			int64_t d = (i & 1u) ? (int64_t)jitter_ns_alt : -(int64_t)jitter_ns_alt;
			pts += (uint64_t)((int64_t)nom + d);
			seq += 1ULL;
			if (drop_at > 0u && i == drop_at) {
				seq += (uint64_t)drop_gap;
				pts += (uint64_t)drop_gap * nom;
			}
		}
		cam_pacing_mon_step(&mon, seq, pts, nom, w, h, fps, ctag, false, 0ULL, true);
	}
	char line[280];
	int n = cam_pacing_mon_format(&mon, line, sizeof(line));
	assert(n > 40 && (size_t)n < sizeof(line));
	printf("E2E_SIM[%s] %s\n", tag, line);
}

static void
test_pacing_simulations(void)
{
	/* Clean healthy simulations piped directly into Python Gate 2B verifier */
	run_sim_and_emit("4k60-hlg",      3840u, 2160u,  60u, CAM_COLOR_TAG_BT2020_HLG,  300u, 800000ULL, 0u, 0u);
	run_sim_and_emit("4k60-pq",       3840u, 2160u,  60u, CAM_COLOR_TAG_BT2020_PQ,   180u, 600000ULL, 0u, 0u);
	run_sim_and_emit("slomo-120",     1920u, 1080u, 120u, CAM_COLOR_TAG_BT709_VIDEO, 600u, 450000ULL, 0u, 0u);
	run_sim_and_emit("slomo-240",     1280u,  720u, 240u, CAM_COLOR_TAG_BT709_VIDEO, 1200u, 250000ULL, 0u, 0u);
	run_sim_and_emit("arkit-measure", 1920u, 1440u,  60u, CAM_COLOR_TAG_BT709_VIDEO, 180u, 500000ULL, 0u, 0u);

	/* Drop-burst, late-frame, PTS-clamp & pool-refusal accounting verification */
	struct cam_hfr_hdr_pacing_monitor m;
	cam_pacing_mon_init(&m, 1280u, 720u, 240u, CAM_COLOR_TAG_BT709_VIDEO);
	uint64_t nom = 4166667ULL;
	cam_pacing_mon_step(&m, 10ULL, 100000000ULL, nom, 1280u, 720u, 240u, CAM_COLOR_TAG_BT709_VIDEO, false, 0ULL, true);
	cam_pacing_mon_step(&m, 14ULL, 100000000ULL + 4ULL * nom, nom, 1280u, 720u, 240u, CAM_COLOR_TAG_BT709_VIDEO, true, 2ULL, true);
	assert(m.seq_drops == 3ULL);
	assert(m.max_drop_burst == 3ULL);
	assert(m.late_frames == 1ULL);
	assert(m.pts_clamps == 1ULL);
	assert(m.pool_refusals == 2ULL);
	assert(m.hdr_tagged_frames == 0ULL);
	assert(m.intrinsics_tagged_frames == 2ULL);
	/* NULL safety */
	cam_pacing_mon_init(NULL, 0u, 0u, 0u, CAM_COLOR_TAG_BT709_VIDEO);
	cam_pacing_mon_step(NULL, 1ULL, 1ULL, 1ULL, 0u, 0u, 0u, CAM_COLOR_TAG_BT709_VIDEO, false, 0ULL, false);
	assert(cam_pacing_mon_eff_fps(NULL) == 0.0);
	assert(cam_pacing_mon_format(NULL, NULL, 0u) == 0);
	printf("[C-PASS] Test 2.2: 4K60 HLG/PQ + 120/240fps Slo-Mo + ARKit pacing monitor + drop/clamp accounting\n");
}

static void
test_pxfer_intrinsics_remapper(void)
{
	uint8_t src[48], dst[48], rt[48];
	const float fx0 = 1386.42f, fy0 = 1386.42f, ox0 = 960.0f, oy0 = 720.0f;
	pack_intr(src, fx0, fy0, ox0, oy0);

	/* 64-case matrix: 4 rotations x 4 flip combos x 4 crop/scale configs */
	const int rots[4] = { 0, 90, 180, 270 };
	struct cfg { uint32_t cx, cy, cw, ch, dw, dh; };
	const struct cfg cfgs[4] = {
		{   0u,   0u, 1920u, 1440u, 1920u, 1440u }, /* identity */
		{ 480u, 360u,  960u,  720u, 1920u, 1440u }, /* 2x center crop -> 2x focal length */
		{   0u, 180u, 1920u, 1080u, 1280u,  720u }, /* 16:9 crop + 2/3 downscale */
		{ 120u,  80u, 1440u, 1080u,  720u,  540u }, /* off-center crop + 0.5x scale */
	};
	unsigned cases = 0u;
	for (int ci = 0; ci < 4; ci++) {
		for (int ri = 0; ri < 4; ri++) {
			int rot = rots[ri];
			bool swap = (rot == 90 || rot == 270);
			uint32_t dw = swap ? cfgs[ci].dh : cfgs[ci].dw;
			uint32_t dh = swap ? cfgs[ci].dw : cfgs[ci].dh;
			for (int fh = 0; fh < 2; fh++) {
				for (int fv = 0; fv < 2; fv++) {
					memset(dst, 0xCC, sizeof(dst));
					assert(rw_pxfer_remap_intrinsics_48b(src,
					    cfgs[ci].cx, cfgs[ci].cy, cfgs[ci].cw, cfgs[ci].ch,
					    dw, dh, rot, fh != 0, fv != 0, dst));
					assert_clean_padding_48b(dst);
					float fx, fy, ox, oy, m22;
					unpack_intr(dst, &fx, &fy, &ox, &oy, &m22);
					assert(isfinite(fx) && fx > 100.0f);
					assert(isfinite(fy) && fy > 100.0f);
					assert(m22 == 1.0f);
					if (ci == 0) {
						/* Full frame centered: ox=dw/2, oy=dh/2 regardless of rot/flip */
						assert(fabsf(fx - fx0) < 1e-3f);
						assert(fabsf(fy - fy0) < 1e-3f);
						assert(fabsf(ox - (float)dw * 0.5f) < 1e-3f);
						assert(fabsf(oy - (float)dh * 0.5f) < 1e-3f);
					} else if (ci == 1) {
						/* 2x center crop -> exact 2x focal length */
						assert(fabsf(fx - fx0 * 2.0f) < 0.05f);
						assert(fabsf(fy - fy0 * 2.0f) < 0.05f);
						assert(fabsf(ox - (float)dw * 0.5f) < 1e-3f);
						assert(fabsf(oy - (float)dh * 0.5f) < 1e-3f);
					}
					cases++;
				}
			}
		}
	}
	assert(cases == 64u);

	/* Asymmetric principal point inverse-rotation roundtrip (90 + 270 == identity; 180 + 180 == identity) */
	uint8_t asym[48];
	pack_intr(asym, 1400.0f, 1350.0f, 910.0f, 680.0f);
	assert(rw_pxfer_remap_intrinsics_48b(asym, 0u, 0u, 1920u, 1440u, 1440u, 1920u, 90, false, false, dst));
	assert(rw_pxfer_remap_intrinsics_48b(dst,  0u, 0u, 1440u, 1920u, 1920u, 1440u, 270, false, false, rt));
	float fx, fy, ox, oy, m22;
	unpack_intr(rt, &fx, &fy, &ox, &oy, &m22);
	assert(fabsf(fx - 1400.0f) < 1e-3f && fabsf(fy - 1350.0f) < 1e-3f);
	assert(fabsf(ox - 910.0f) < 1e-3f && fabsf(oy - 680.0f) < 1e-3f && m22 == 1.0f);

	assert(rw_pxfer_remap_intrinsics_48b(asym, 0u, 0u, 1920u, 1440u, 1920u, 1440u, 180, true, false, dst));
	assert(rw_pxfer_remap_intrinsics_48b(dst,  0u, 0u, 1920u, 1440u, 1920u, 1440u, 180, true, false, rt));
	unpack_intr(rt, &fx, &fy, &ox, &oy, &m22);
	assert(fabsf(fx - 1400.0f) < 1e-3f && fabsf(fy - 1350.0f) < 1e-3f);
	assert(fabsf(ox - 910.0f) < 1e-3f && fabsf(oy - 680.0f) < 1e-3f);

	/* Defensive rejection guards */
	assert(!rw_pxfer_remap_intrinsics_48b(NULL, 0, 0, 1920, 1440, 1920, 1440, 0, false, false, dst));
	assert(!rw_pxfer_remap_intrinsics_48b(src, 0, 0, 1920, 1440, 1920, 1440, 0, false, false, NULL));
	assert(!rw_pxfer_remap_intrinsics_48b(src, 0, 0, 0, 1440, 1920, 1440, 0, false, false, dst));
	assert(!rw_pxfer_remap_intrinsics_48b(src, 0, 0, 1920, 1440, 0, 1440, 0, false, false, dst));
	uint8_t bad[48];
	pack_intr(bad, NAN, 1300.0f, 960.0f, 720.0f);
	assert(!rw_pxfer_remap_intrinsics_48b(bad, 0, 0, 1920, 1440, 1920, 1440, 0, false, false, dst));
	pack_intr(bad, 1300.0f, 1300.0f, 960.0f, 720.0f);
	float bad_m22 = 0.0f;
	memcpy(bad + 40, &bad_m22, 4);
	assert(!rw_pxfer_remap_intrinsics_48b(bad, 0, 0, 1920, 1440, 1920, 1440, 0, false, false, dst));
	printf("[C-PASS] Test 2.3: BWPixelTransferNode 48B intrinsics remapper (64 cases + rot/flip roundtrips + guards)\n");
}

static void
test_wave13_50k_hfr_hdr_intrinsics_fuzz(void)
{
	const uint32_t pfs[6] = {
		0x34323066u, 0x34323076u, 0x78343230u,
		0x78663230u, 0x78343232u, 0x42475241u,
	};
	const int rots[5] = { 0, 90, 180, 270, 45 };
	struct cam_hfr_hdr_pacing_monitor mon;
	cam_pacing_mon_init(&mon, 3840u, 2160u, 60u, CAM_COLOR_TAG_BT2020_HLG);

	uint64_t rng = 0x5812cafe77119933ull;
	uint64_t pts = 1000000000ull;
	uint64_t seq = 1ull;
	uint32_t remap_ok = 0u, remap_rej = 0u;
	uint8_t src_b[48], dst_b[48];

	for (uint32_t step = 0; step < 50000u; step++) {
		rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
		uint32_t a = (uint32_t)rng;
		uint32_t b = (uint32_t)(rng >> 32);

		uint32_t pf = pfs[a % 6u];
		int hdr_mode = (int)((a >> 4) & 3u);
		bool p010_hdr = ((a >> 6) & 1u) != 0u;
		enum cam_color_tag_mode ctag = cam_select_color_tag_mode(pf, hdr_mode, p010_hdr);
		uint32_t w = ((step & 63u) == 0u) ? 0u : (640u + ((a >> 8) & 4095u));
		uint32_t h = ((step & 63u) == 1u) ? 0u : (480u + ((b >> 8) & 2047u));
		uint32_t fps = ((step & 63u) == 2u) ? 0u : (15u + (b % 241u));
		(void)cam_classify_stream_profile(w, h, fps, ctag);
		uint32_t cad = cam_pacing_report_cadence(fps);
		assert(cad >= 1u);

		if ((step % 500u) == 0u) {
			cam_pacing_mon_init(&mon, w, h, fps, ctag);
			pts = 1000000000ull + (uint64_t)(a & 0xffffu);
			seq = 1ull;
		}
		uint64_t nom = fps > 0u ? (1000000000ull / (uint64_t)fps) : 0ull;
		if ((step & 31u) == 0u) {
			/* Backwards / duplicate PTS resilience */
			pts = pts > 500000ull ? (pts - 500000ull) : 0ull;
		} else {
			pts += nom + (uint64_t)(a & 0x3fffffu);
		}
		seq += 1ull + ((step & 63u) == 5u ? (uint64_t)(b & 7u) : 0ull);
		cam_pacing_mon_step(&mon, seq, pts, nom, w, h, fps, ctag,
		    (step & 127u) == 0u, (step & 255u) == 0u ? 1ull : 0ull, (step & 1u) == 0u);

		double eff = cam_pacing_mon_eff_fps(&mon);
		assert(isfinite(eff) && eff >= 0.0);
		assert(mon.max_drop_burst <= mon.seq_drops);

		if ((step & 31u) == 0u) {
			char tiny[16], full[280];
			int n1 = cam_pacing_mon_format(&mon, tiny, sizeof(tiny));
			int n2 = cam_pacing_mon_format(&mon, full, sizeof(full));
			assert(n1 >= 0 && tiny[sizeof(tiny) - 1u] == '\0');
			assert(n2 > 0 && full[sizeof(full) - 1u] == '\0');
		}

		/* 48B intrinsics remapper fuzz (valid + NaN/Inf/zero/bad-rot guards) */
		float fx = ((step & 63u) == 3u) ? __builtin_nanf("") : ((step & 63u) == 4u ? 0.0f : (200.0f + (float)(a & 4095u)));
		float fy = ((step & 63u) == 5u) ? __builtin_inff() : (200.0f + (float)(b & 4095u));
		float ox = (float)(a & 2047u);
		float oy = (float)(b & 2047u);
		pack_intr(src_b, fx, fy, ox, oy);
		uint32_t cx = a & 511u;
		uint32_t cy = b & 511u;
		uint32_t cw = ((step & 31u) == 7u) ? 0u : (16u + (a & 4095u));
		uint32_t ch = ((step & 31u) == 8u) ? 0u : (16u + (b & 4095u));
		uint32_t dw = ((step & 31u) == 9u) ? 0u : (16u + ((a >> 12) & 4095u));
		uint32_t dh = ((step & 31u) == 10u) ? 0u : (16u + ((b >> 12) & 4095u));
		int rot = rots[step % 5u];
		memset(dst_b, 0xAA, sizeof(dst_b));
		if (rw_pxfer_remap_intrinsics_48b(src_b, cx, cy, cw, ch, dw, dh, rot,
		    (a & 1u) != 0u, (b & 1u) != 0u, dst_b)) {
			assert_clean_padding_48b(dst_b);
			float rfx, rfy, rox, roy, rm22;
			unpack_intr(dst_b, &rfx, &rfy, &rox, &roy, &rm22);
			assert(isfinite(rfx) && rfx > 0.0f);
			assert(isfinite(rfy) && rfy > 0.0f);
			assert(isfinite(rox) && isfinite(roy) && rm22 == 1.0f);
			remap_ok++;
		} else {
			remap_rej++;
		}
	}
	assert(remap_ok > 20000u && remap_rej > 4000u);
	printf("[C-PASS] Test 2.4 (Wave 13): 50,000-step strict UBSan HFR/HDR pacing + 48B intrinsics Fuzz (remap_ok=%u rej=%u)\n",
	    remap_ok, remap_rej);
}

int
main(void)
{
	test_color_tag_and_profile_matrix();
	test_pacing_simulations();
	test_pxfer_intrinsics_remapper();
	test_wave13_50k_hfr_hdr_intrinsics_fuzz();
	printf("V58_W8_HDR_SLOMO_ASAN_ALL_PASS\n");
	return 0;
}
"""

TSAN_HARNESS_C_TEMPLATE = r"""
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

__STREAM_W8_CORE__

__PXFER_W8_CORE__

struct w13_tsan_ctx {
	pthread_mutex_t mon_lock;
	struct cam_hfr_hdr_pacing_monitor mon;
	uint64_t pts;
	uint64_t seq;
};

struct w13_tsan_arg {
	struct w13_tsan_ctx *ctx;
	uint32_t tid;
	uint32_t iters;
	uint32_t done;
};

static void *
w13_tsan_worker(void *vp)
{
	struct w13_tsan_arg *a = (struct w13_tsan_arg *)vp;
	uint64_t rng = 0x5813a5a599887766ull ^ ((uint64_t)(a->tid + 1u) * 0x9e3779b97f4a7c15ull);
	uint8_t src[48], dst[48];
	memset(src, 0, sizeof(src));
	float fx0 = 1386.42f, fy0 = 1386.42f, ox0 = 960.0f, oy0 = 720.0f, m22 = 1.0f;
	memcpy(src + 0, &fx0, 4);
	memcpy(src + 20, &fy0, 4);
	memcpy(src + 32, &ox0, 4);
	memcpy(src + 36, &oy0, 4);
	memcpy(src + 40, &m22, 4);

	for (uint32_t i = 0; i < a->iters; i++) {
		rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
		if (a->tid == 0u) {
			/* Writer thread: advance streaming pacing monitor under mutex */
			pthread_mutex_lock(&a->ctx->mon_lock);
			if ((i % 250u) == 0u) {
				cam_pacing_mon_init(&a->ctx->mon, 3840u, 2160u, 60u, CAM_COLOR_TAG_BT2020_HLG);
				a->ctx->pts = 1000000000ull;
				a->ctx->seq = 1ull;
			}
			a->ctx->pts += 16666667ull + (uint64_t)(rng & 0xffffu);
			a->ctx->seq += 1ull;
			cam_pacing_mon_step(&a->ctx->mon, a->ctx->seq, a->ctx->pts, 16666667ull,
			    3840u, 2160u, 60u, CAM_COLOR_TAG_BT2020_HLG, false, 0ull, true);
			pthread_mutex_unlock(&a->ctx->mon_lock);
		} else if (a->tid == 1u) {
			/* Reader thread: concurrent snapshot readback of pacing stats */
			char line[280];
			pthread_mutex_lock(&a->ctx->mon_lock);
			double eff = cam_pacing_mon_eff_fps(&a->ctx->mon);
			int n = cam_pacing_mon_format(&a->ctx->mon, line, sizeof(line));
			pthread_mutex_unlock(&a->ctx->mon_lock);
			assert(isfinite(eff) && eff >= 0.0);
			assert(n > 20 && line[sizeof(line) - 1u] == '\0');
		} else {
			/* Parallel stateless intrinsics remap + HDR color-tag classification */
			const int rots[4] = { 0, 90, 180, 270 };
			int rot = rots[(rng >> 4) & 3u];
			bool swap = (rot == 90 || rot == 270);
			uint32_t dw = swap ? 1440u : 1920u;
			uint32_t dh = swap ? 1920u : 1440u;
			assert(rw_pxfer_remap_intrinsics_48b(src, 0u, 0u, 1920u, 1440u,
			    dw, dh, rot, (rng & 1u) != 0u, (rng & 2u) != 0u, dst));
			enum cam_color_tag_mode ct = cam_select_color_tag_mode(0x78343230u, 2, true);
			assert(ct == CAM_COLOR_TAG_BT2020_HLG);
			assert(cam_classify_stream_profile(3840u, 2160u, 60u, ct) == CAM_PROF_4K60_HLG);
			assert(cam_pacing_report_cadence(60u) == 300u);
		}
		a->done++;
	}
	return NULL;
}

int
main(void)
{
	struct w13_tsan_ctx ctx;
	pthread_mutex_init(&ctx.mon_lock, NULL);
	cam_pacing_mon_init(&ctx.mon, 3840u, 2160u, 60u, CAM_COLOR_TAG_BT2020_HLG);
	ctx.pts = 1000000000ull;
	ctx.seq = 1ull;
	pthread_t th[4];
	struct w13_tsan_arg args[4];
	for (uint32_t t = 0; t < 4u; t++) {
		args[t].ctx = &ctx;
		args[t].tid = t;
		args[t].iters = 12500u;
		args[t].done = 0u;
		assert(pthread_create(&th[t], NULL, w13_tsan_worker, &args[t]) == 0);
	}
	uint32_t tot = 0u;
	for (uint32_t t = 0; t < 4u; t++) {
		assert(pthread_join(th[t], NULL) == 0);
		tot += args[t].done;
	}
	pthread_mutex_destroy(&ctx.mon_lock);
	assert(tot == 50000u);
	printf("W13_HDR_TSAN_4T_50K_PASS ops=%u\n", tot);
	return 0;
}
"""


def run_host_asan_and_e2e_gates() -> dict[str, str]:
    clang = _pick_tool(["/usr/bin/clang-18", "/usr/bin/clang", shutil.which("clang") or ""])
    gcc = _pick_tool(["/usr/bin/gcc", shutil.which("gcc") or ""])
    assert clang is not None or gcc is not None, "No host C compiler found"
    compilers: list[tuple[str, str]] = []
    if clang:
        compilers.append(("clang", clang))
    if gcc:
        compilers.append(("gcc", gcc))

    stm_block = _extract_block(
        STREAM_INC.read_text(encoding="utf-8"),
        "/* REDWOOD_STREAM_W8_HDR_SLOMO_BEGIN */",
        "/* REDWOOD_STREAM_W8_HDR_SLOMO_END */",
    )
    pxfer_block = _extract_block(
        INJECT_C.read_text(encoding="utf-8"),
        "/* REDWOOD_PXFER_W8_HDR_INTR_BEGIN */",
        "/* REDWOOD_PXFER_W8_HDR_INTR_END */",
    )
    harness_src = (
        HARNESS_C_TEMPLATE
        .replace("__STREAM_W8_CORE__", stm_block)
        .replace("__PXFER_W8_CORE__", pxfer_block)
    )
    tsan_src_txt = (
        TSAN_HARNESS_C_TEMPLATE
        .replace("__STREAM_W8_CORE__", stm_block)
        .replace("__PXFER_W8_CORE__", pxfer_block)
    )

    first_stdout = ""
    with tempfile.TemporaryDirectory(prefix="v58_w13_host_") as td:
        tdp = Path(td)
        hc = tdp / "w8_harness.c"
        hc.write_text(harness_src, encoding="utf-8")
        run_env = os.environ.copy()
        run_env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        run_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

        for cname, cbin in compilers:
            hbin = tdp / f"w8_harness_{cname}"
            subprocess.run(
                [
                    cbin, "-std=c11", "-O2",
                    "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                    "-fno-omit-frame-pointer",
                    str(hc), "-lm", "-o", str(hbin),
                ],
                check=True,
            )
            res = subprocess.run([str(hbin)], env=run_env, capture_output=True, text=True)
            if cname == compilers[0][0] and res.stdout:
                print(res.stdout.strip())
                first_stdout = res.stdout
            if res.stderr:
                print(res.stderr.strip(), file=sys.stderr)
            if res.returncode != 0:
                raise subprocess.CalledProcessError(res.returncode, res.args, res.stdout, res.stderr)
            assert "V58_W8_HDR_SLOMO_ASAN_ALL_PASS" in res.stdout

        # 4-thread ThreadSanitizer zero-data-race stress (50,000 concurrent ops)
        if clang:
            tc = tdp / "w13_hdr_tsan.c"
            tbin = tdp / "w13_hdr_tsan"
            tc.write_text(tsan_src_txt, encoding="utf-8")
            subprocess.run(
                [
                    clang, "-std=c11", "-O2", "-g",
                    "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=thread", "-pthread",
                    str(tc), "-lm", "-o", str(tbin),
                ],
                check=True,
            )
            tsan_env = os.environ.copy()
            tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
            tres = subprocess.run([str(tbin)], env=tsan_env, capture_output=True, text=True)
            if tres.returncode != 0:
                if tres.stdout:
                    print(tres.stdout, file=sys.stderr)
                if tres.stderr:
                    print(tres.stderr, file=sys.stderr)
                raise subprocess.CalledProcessError(tres.returncode, tres.args, tres.stdout, tres.stderr)
            assert "W13_HDR_TSAN_4T_50K_PASS" in tres.stdout
            print(f"[C-PASS] Wave 13 Dual-Compiler ({'+'.join(c for c, _ in compilers)}) + 4T TSan ({tres.stdout.strip()})")

    # Gate 2B: Real C->Python E2E verification on emitted E2E_SIM[...] lines + Magnifier + 6 negative tamper guards
    e2e_lines: dict[str, str] = {}
    for line in first_stdout.splitlines():
        m = re.match(r"^E2E_SIM\[([a-z0-9-]+)\]\s+(.+)$", line.strip())
        if m:
            e2e_lines[m.group(1)] = m.group(2)

    for prof in ("4k60-hlg", "4k60-pq", "slomo-120", "slomo-240", "arkit-measure"):
        assert prof in e2e_lines, f"Missing C-emitted E2E line for {prof}"
        v = verify_video_contract_log(e2e_lines[prof], prof)
        assert v["verdict"] == "PASS", f"Real C->Py E2E failed for {prof}: {v}"

    # Positive Magnifier fixture (stepless zoom + clean pxfer-neon stop + zero fsbp_Autofocus -12780)
    mag_log = (
        "pace: 300 frames in 5.0 s, 0 of the sensor's skipped; at most 18 ms between two; "
        "4.1 ms each here (2.1 giving pictures); av_drift_max=0.40ms av_resync=0 "
        "hdr_jitter_max=1.10ms hdr_drops=0 zoom_isz_blk=14 zoom_nr_skip=32\n"
        "stop hfr-hdr: prof=SDR60 ctag=BT709_VID dim=1920x1080 target=60fps eff=59.9fps "
        "frames=300 drops=0(burst=0) late=0 jitter_max=1.20ms jitter_ema=0.35ms "
        "pts_clamp=0 pool_ref=0 hdr_f=0 intr_f=300\n"
        "redwood: media: pxfer-neon stop clean (cfg=7 frames=300 bgra=0 nv12=300 avg=1.80ms max=3.20ms pool_empty=0 intr_remap=300 p010_hdr=0)\n"
    )
    vm = verify_video_contract_log(mag_log, "magnifier")
    assert vm["verdict"] == "PASS", f"Magnifier positive fixture failed: {vm}"

    # 6 Negative Tamper Guards (must 100% FAIL)
    neg_cases = [
        ("4k60-hlg", e2e_lines["4k60-hlg"].replace("ctag=BT2020_HLG", "ctag=BT709_VID"), "ctag_bt2020_hlg"),
        ("4k60-hlg", e2e_lines["4k60-hlg"].replace("eff=60.0fps", "eff=24.0fps"), "fps_4k60"),
        ("slomo-240", e2e_lines["slomo-240"].replace("drops=0(burst=0)", "drops=35(burst=6)"), "slomo_240_drop_budget"),
        ("arkit-measure", e2e_lines["arkit-measure"].replace("intr_f=180", "intr_f=0"), "intrinsics_all_frames"),
        ("magnifier", mag_log + "fsbp_Autofocus unexpected pixel format -12780\n", "zero_fsbp_autofocus_12780"),
        ("magnifier", mag_log.replace("pool_empty=0", "pool_empty=5"), "pxfer_zero_pool_empty"),
    ]
    for prof, bad_log, expect_fail in neg_cases:
        vn = verify_video_contract_log(bad_log, prof)
        assert vn["verdict"] == "FAIL", f"Negative tamper case {expect_fail} unexpectedly PASSED"
        assert any(expect_fail in f for f in vn["failures"]), (
            f"Expected failure {expect_fail} not in {vn['failures']}"
        )

    print("[PASS] Gate 2A+2B: Host ASan+LSan+UBSan C11 core + 6/6 C->Py E2E + 6/6 negative tamper guards PASS")
    return e2e_lines


def run_w9_live_verifier_gate(e2e_lines: dict[str, str]) -> None:
    """Gate 2C: Full Wave 9 verify_cam_video_arkit_live.py 3-mode E2E + C->Py + XSS + fleet_dashboard parity."""
    import importlib.util
    import py_compile

    vscript = ROOT / "scripts/kernel/verify_cam_video_arkit_live.py"
    assert vscript.is_file(), f"Missing {vscript}"
    raw = vscript.read_bytes()
    assert b"\r" not in raw, f"CR found in {vscript}"
    forbidden = "anni" + "bale"
    assert forbidden not in raw.decode("utf-8").lower(), f"Forbidden token in {vscript}"
    py_compile.compile(str(vscript), doraise=True)

    # 1. Exact fleet_dashboard.py 80-col --help auto-discovery parity (incl. Wave 10-12 diff-all/bundle-all/trend-all)
    env80 = dict(os.environ)
    env80["COLUMNS"] = "80"
    hp = subprocess.run([sys.executable, str(vscript), "--help"], capture_output=True, text=True, check=True, env=env80)
    htxt = re.sub(r"-\s*\r?\n\s*", "-", hp.stdout + "\n" + hp.stderr)
    for tok in (
        "--offline-fixture", "series-all", "serial-all", "diff-all", "bundle-all", "trend-all",
        "--compare", "--trend", "--trend-dir", "--trend-csv", "--csv-out", "--verify-bundle", "--export-bundle", "--require-pass",
        "--com7", "--com7-series", "--com7-retries", "--com7-retry-delay-ms",
        "--interval-ms", "--hot-py", "--timeout", "--serial-log",
    ):
        assert tok in htxt, f"Missing fleet_dashboard discovery token {tok!r} in --help"
    assert re.search(r"(?:^|[\s,\[])--json(?=$|[\s,\]])", htxt, re.M), "Missing standalone --json in --help"
    assert not re.search(r"(?:^|[\s,\[])--port(?=$|[\s,\]])", htxt, re.M), "Unexpected --port flag in --help"

    # 2. All 6 offline fixture modes + zero-CDN pure-LF inline SVG HTML/MD report generation
    expected_modes = [
        ("all", "nx789j.cam_video_arkit.verify.v1", 9),
        ("series-all", "nx789j.cam_video_arkit.series.v1", 5),
        ("serial-all", "nx789j.cam_video_arkit.serial.v1", 6),
        ("diff-all", "nx789j.cam_video_arkit.diff.v1", 9),
        ("bundle-all", "nx789j.cam_video_arkit.bundle_verify.v1", 8),
        ("trend-all", "nx789j.cam_video_arkit.trend.v1", 5),
    ]
    total_asserts = 0
    total_negs = 0
    with tempfile.TemporaryDirectory(prefix="v58_w11_rep_") as td:
        tdp = Path(td)
        for mode, schema, n_neg in expected_modes:
            hp_out = tdp / f"{mode}.html"
            mp_out = tdp / f"{mode}.md"
            p = subprocess.run(
                [
                    sys.executable, str(vscript),
                    "--offline-fixture", mode, "--json",
                    "--report-html", str(hp_out),
                    "--report-md", str(mp_out),
                ],
                capture_output=True, text=True, check=True,
            )
            doc = json.loads(p.stdout)
            assert doc["schema"] == schema, f"Unexpected schema for {mode}: {doc.get('schema')}"
            assert doc["readonly"] is True
            assert doc["verdict"] == "PASS", f"Offline mode {mode} failed: {doc}"
            assert doc["checks_failed"] == 0 and doc["checks_passed"] > 0
            assert doc["lun5_touched"] is False and doc["zero_pii_ok"] is True
            ng = doc.get("negative_guards") or {}
            assert len(ng) == n_neg and all(v == "CAUGHT" for v in ng.values()), f"Negative guards mismatch in {mode}: {ng}"
            total_asserts += int(doc["checks_passed"])
            total_negs += len(ng)

            hbytes = hp_out.read_bytes()
            mbytes = mp_out.read_bytes()
            assert b"\r" not in hbytes and b"\r" not in mbytes, f"CR byte in report for {mode}"
            ht = hbytes.decode("utf-8")
            assert "<svg" in ht and "</svg>" in ht, f"Missing inline SVG in {mode} HTML"
            assert "<script" not in ht.lower(), f"Forbidden <script> in {mode} HTML"
            assert "http://" not in ht.lower() and "https://" not in ht.lower(), f"External URL in {mode} HTML"

    # 3. Real C->Python E2E piping from Gate 2A compiled C harness into verify_cam_video_arkit_live.py
    w10_stamp = "v58-w10-arkit-overcost-v1"
    for prof in ("4k60-hlg", "4k60-pq", "slomo-120", "slomo-240", "arkit-measure"):
        txt = f"volatile_stamp={w10_stamp}\n{e2e_lines[prof]}\n"
        p = subprocess.run(
            [sys.executable, str(vscript), "--stdin", "--profile", prof, "--json"],
            input=txt, capture_output=True, text=True, check=True,
        )
        doc = json.loads(p.stdout)
        assert doc["schema"] == "nx789j.cam_video_arkit.verify.v1"
        assert doc["verdict"] == "PASS", f"C->Py single E2E failed for {prof}: {doc}"

    # Real C->Python multi-sample series E2E (3 advancing frames)
    s0 = e2e_lines["4k60-hlg"].replace("frames=300", "frames=100").replace("hdr_f=300", "hdr_f=100").replace("intr_f=300", "intr_f=100")
    s1 = e2e_lines["4k60-hlg"].replace("frames=300", "frames=200").replace("hdr_f=300", "hdr_f=200").replace("intr_f=300", "intr_f=200")
    s2 = e2e_lines["4k60-hlg"]
    series_blob = f"volatile_stamp={w10_stamp}\n{s0}\n--- SAMPLE ---\nvolatile_stamp={w10_stamp}\n{s1}\n--- SAMPLE ---\nvolatile_stamp={w10_stamp}\n{s2}\n"
    ps = subprocess.run(
        [sys.executable, str(vscript), "--series-stdin", "--profile", "4k60-hlg", "--json"],
        input=series_blob, capture_output=True, text=True, check=True,
    )
    sdoc = json.loads(ps.stdout)
    assert sdoc["schema"] == "nx789j.cam_video_arkit.series.v1" and sdoc["verdict"] == "PASS"

    # 3b. Wave 10 CLI --compare BASE CAND exit 0 (clean/improved) & exit 2 (regression) + HTML/MD diff
    with tempfile.TemporaryDirectory(prefix="v58_w10_cmp_") as td_c:
        tdp = Path(td_c)
        base_ok = subprocess.run(
            [sys.executable, str(vscript), "--stdin", "--profile", "arkit-measure", "--json"],
            input=f"volatile_stamp={w10_stamp}\n{e2e_lines['arkit-measure']}\n",
            capture_output=True, text=True, check=True,
        ).stdout
        cand_reg = subprocess.run(
            [sys.executable, str(vscript), "--stdin", "--profile", "arkit-measure", "--json"],
            input=f"volatile_stamp={w10_stamp}\n{e2e_lines['arkit-measure']}\n-[AVCaptureSession _buildAndRunGraph:]: overcost error Error Domain=AVFoundationErrorDomain Code=-11872\n",
            capture_output=True, text=True,
        ).stdout
        f_base = tdp / "base.json"
        f_cand_ok = tdp / "cand_ok.json"
        f_cand_reg = tdp / "cand_reg.json"
        f_base.write_text(base_ok, encoding="utf-8")
        f_cand_ok.write_text(base_ok, encoding="utf-8")
        f_cand_reg.write_text(cand_reg, encoding="utf-8")

        cmp_ok = subprocess.run(
            [sys.executable, str(vscript), "--compare", str(f_base), str(f_cand_ok), "--json",
             "--report-html", str(tdp / "diff_ok.html"), "--report-md", str(tdp / "diff_ok.md")],
            capture_output=True, text=True,
        )
        assert cmp_ok.returncode == 0, f"--compare clean expected rc=0, got {cmp_ok.returncode}"
        dok = json.loads(cmp_ok.stdout)
        assert dok["schema"] == "nx789j.cam_video_arkit.diff.v1" and dok["verdict"] == "PASS" and dok["overall_pass"] is True

        cmp_reg = subprocess.run(
            [sys.executable, str(vscript), "--compare", str(f_base), str(f_cand_reg), "--json",
             "--report-html", str(tdp / "diff_reg.html"), "--report-md", str(tdp / "diff_reg.md")],
            capture_output=True, text=True,
        )
        assert cmp_reg.returncode == 2, f"--compare regression expected rc=2, got {cmp_reg.returncode}"
        dreg = json.loads(cmp_reg.stdout)
        assert dreg["schema"] == "nx789j.cam_video_arkit.diff.v1" and dreg["verdict"] == "REGRESSED" and dreg["overall_pass"] is False
        assert any("11872" in r for r in dreg["blocking_reasons"]), f"Missing -11872 reason: {dreg['blocking_reasons']}"
        for rep in (tdp / "diff_ok.html", tdp / "diff_reg.html"):
            ht = rep.read_text(encoding="utf-8")
            assert "<svg" in ht and "http://" not in ht.lower() and "https://" not in ht.lower()

    # 4. Mock COM7 readonly whitelist + invalid port rejection + XSS injection escape test
    spec = importlib.util.spec_from_file_location("verify_cam_video_arkit_live_w10", str(vscript))
    vmod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(vmod)

    seen_cmds: list[str] = []
    def mock_runner(port, hot_py, cmd, timeout_s):
        seen_cmds.append(cmd)
        if cmd.startswith("cat "):
            return f"{w10_stamp}\n"
        if cmd.startswith("sysctl "):
            return "live_frames=300 live_err=0 pd_err=0 s3a_sf=0x0 dma_held=0\n"
        return e2e_lines["4k60-hlg"] + "\n"

    snap_txt = vmod.collect_com7_snapshot("COM7", Path("scripts/host/hot.py"), 10, runner=mock_runner)
    assert len(seen_cmds) == 3 and all(c in vmod.ALLOWED_READONLY_CMDS for c in seen_cmds)
    assert vmod.verify_snapshot(snap_txt, profile="4k60-hlg")["verdict"] == "PASS"

    # Real subprocess mock-hot.py test verifying real hot.py `sysctl` / `pull` / `ps` subcommands & NUL stripping
    with tempfile.TemporaryDirectory(prefix="v58_w10_hotpy_") as td_h:
        mock_hot = Path(td_h) / "mock_hot.py"
        mock_hot.write_text(
            "import pathlib, sys\n"
            "args = sys.argv[1:]\n"
            "assert args[0] == '--port' and args[1] == 'COM7'\n"
            "sub = args[2]\n"
            "if sub == 'sysctl':\n"
            "    assert len(args) == 4 and args[3] == 'hw.nx789j_cam_stats'\n"
            "    sys.stdout.buffer.write(b'status=0: live_frames=300 live_err=0 pd_err=0 s3a_sf=0x0\\x00\\n')\n"
            "elif sub == 'pull':\n"
            "    remote, local = args[3], pathlib.Path(args[4])\n"
            "    if 'volatile.stamp' in remote:\n"
            "        local.write_bytes(b'v58-w10-arkit-overcost-v1\\x00\\n')\n"
            "    else:\n"
            "        local.write_text(" + repr(e2e_lines["4k60-hlg"] + "\n") + ", encoding='utf-8')\n"
            "elif sub == 'ps':\n"
            "    sys.stdout.write('123 cameracaptured\\n')\n"
            "else:\n"
            "    raise SystemExit(9)\n",
            encoding="utf-8",
        )
        pulled = vmod.collect_com7_snapshot("COM7", mock_hot, 10)
        assert vmod.verify_snapshot(pulled, profile="4k60-hlg")["verdict"] == "PASS"
        assert "cameracaptured" in vmod._run_readonly_com7_cmd("COM7", mock_hot, "pgrep -x cameracaptured", 10)

    try:
        vmod.assert_valid_port("COM7; rm -rf /")
        raise AssertionError("Unsafe serial port was not rejected")
    except RuntimeError:
        pass

    xss_payload = {
        "schema": vmod.VERIFY_SCHEMA,
        "readonly": True,
        "mode": "single",
        "verdict": "FAIL",
        "checks_passed": 0,
        "checks_failed": 1,
        "checks": [{"name": "xss<script>alert(1)</script>", "ok": False, "detail": '<img src=x onerror="alert(2)">'}],
        "failures": ["<script>evil()</script>"],
    }
    xss_html = vmod.render_report_html(xss_payload)
    assert "<script>" not in xss_html and "<img " not in xss_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in xss_html
    assert "&lt;img src=x onerror=&quot;alert(2)&quot;&gt;" in xss_html

    # 5. Wave 11: CLI --export-bundle / --verify-bundle (7 checks + GNU sha256sum -c + tamper traps rc=2)
    with tempfile.TemporaryDirectory(prefix="v58_w11_bundle_") as td_b:
        tdp = Path(td_b)
        b_ok = tdp / "b_ok"
        p_exp = subprocess.run(
            [
                sys.executable, str(vscript),
                "--offline-fixture", "all",
                "--export-bundle", str(b_ok),
                "--wave-name", "v58-w11-test",
                "--json",
            ],
            capture_output=True, text=True, check=True,
        )
        assert json.loads(p_exp.stdout)["verdict"] == "PASS"
        p_ver = subprocess.run(
            [
                sys.executable, str(vscript),
                "--verify-bundle", str(b_ok),
                "--require-pass", "--json",
                "--report-html", str(tdp / "bv.html"),
                "--report-md", str(tdp / "bv.md"),
            ],
            capture_output=True, text=True, check=True,
        )
        bv = json.loads(p_ver.stdout)
        assert bv["schema"] == "nx789j.cam_video_arkit.bundle_verify.v1"
        assert bv["verdict"] == "PASS" and bv["overall_pass"] is True
        assert bv["checks_passed"] == 7 and bv["checks_failed"] == 0
        sha_bin = shutil.which("sha256sum")
        if sha_bin:
            sc = subprocess.run([sha_bin, "-c", "SHA256SUMS.txt"], cwd=str(b_ok), capture_output=True, text=True)
            assert sc.returncode == 0, f"sha256sum -c failed: {sc.stdout}\n{sc.stderr}"

        # Mutually exclusive flags -> rc=2
        p_mut = subprocess.run(
            [sys.executable, str(vscript), "--verify-bundle", str(b_ok), "--export-bundle", str(tdp / "b_mut"), "--json"],
            capture_output=True, text=True,
        )
        assert p_mut.returncode == 2 and json.loads(p_mut.stdout)["verdict"] == "FAIL"

        # Tamper 1 byte -> --verify-bundle exits rc=2
        vp_ok = b_ok / "cam_video_arkit_verdict.json"
        orig_bytes = vp_ok.read_bytes()
        vp_ok.write_bytes(orig_bytes[:-1] + b" \n")
        p_t1 = subprocess.run(
            [sys.executable, str(vscript), "--verify-bundle", str(b_ok), "--require-pass", "--json"],
            capture_output=True, text=True,
        )
        assert p_t1.returncode == 2 and json.loads(p_t1.stdout)["verdict"] == "FAIL"
        vp_ok.write_bytes(orig_bytes)

        # Wild untracked file -> rc=2
        (b_ok / "stray.tmp").write_text("x\n", encoding="utf-8")
        p_t2 = subprocess.run(
            [sys.executable, str(vscript), "--verify-bundle", str(b_ok), "--require-pass", "--json"],
            capture_output=True, text=True,
        )
        assert p_t2.returncode == 2 and json.loads(p_t2.stdout)["verdict"] == "FAIL"
        (b_ok / "stray.tmp").unlink()

    # 6. Wave 11: CLI --com7-retries 0..3 flaky transient recovery + 0-retry on real contract FAIL + bounds rc=2
    with tempfile.TemporaryDirectory(prefix="v58_w11_retry_") as td_r:
        tdp = Path(td_r)
        state_file = tdp / "flaky_state.txt"
        flaky_hot = tdp / "flaky_hot.py"
        flaky_hot.write_text(
            "import pathlib, sys\n"
            "sf = pathlib.Path(" + repr(str(state_file)) + ")\n"
            "args = sys.argv[1:]\n"
            "sub = args[2]\n"
            "if sub == 'sysctl':\n"
            "    n = int(sf.read_text()) if sf.exists() else 0\n"
            "    sf.write_text(str(n + 1))\n"
            "    if n == 0:\n"
            "        sys.stderr.write('SerialException: Access is denied on COM7\\n')\n"
            "        raise SystemExit(1)\n"
            "    if n == 1:\n"
            "        sys.stderr.write('HOTR CRC timeout reading response\\n')\n"
            "        raise SystemExit(1)\n"
            "    sys.stdout.buffer.write(b'status=0: live_frames=300 live_err=0 pd_err=0 s3a_sf=0x0\\x00\\n')\n"
            "elif sub == 'pull':\n"
            "    remote, local = args[3], pathlib.Path(args[4])\n"
            "    if 'volatile.stamp' in remote:\n"
            "        local.write_bytes(b'v58-w10-arkit-overcost-v1\\n')\n"
            "    else:\n"
            "        local.write_text(" + repr(e2e_lines["4k60-hlg"] + "\n") + ", encoding='utf-8')\n"
            "else:\n"
            "    raise SystemExit(9)\n",
            encoding="utf-8",
        )
        # retries=0 fails on busy COM7 (0 retries used)
        p_r0 = subprocess.run(
            [sys.executable, str(vscript), "--com7", "COM7", "--hot-py", str(flaky_hot),
             "--profile", "4k60-hlg", "--com7-retries", "0", "--com7-retry-delay-ms", "1", "--json"],
            capture_output=True, text=True,
        )
        r0_doc = json.loads(p_r0.stdout)
        assert r0_doc["com7_retries_used"] == 0

        # retries=2 recovers on 3rd sysctl attempt -> PASS with com7_retries_used=2
        state_file.unlink(missing_ok=True)
        p_r2 = subprocess.run(
            [sys.executable, str(vscript), "--com7", "COM7", "--hot-py", str(flaky_hot),
             "--profile", "4k60-hlg", "--com7-retries", "2", "--com7-retry-delay-ms", "1", "--json"],
            capture_output=True, text=True, check=True,
        )
        r2_doc = json.loads(p_r2.stdout)
        assert r2_doc["verdict"] == "PASS" and r2_doc["com7_retries_used"] == 2

        # Real contract FAIL (overcost -11872) must perform 0 retries even with --com7-retries 3
        fail_hot = tdp / "fail_contract_hot.py"
        calls_file = tdp / "calls.txt"
        fail_hot.write_text(
            "import pathlib, sys\n"
            "cf = pathlib.Path(" + repr(str(calls_file)) + ")\n"
            "cf.write_text(str((int(cf.read_text()) if cf.exists() else 0) + 1))\n"
            "args = sys.argv[1:]\n"
            "sub = args[2]\n"
            "if sub == 'sysctl':\n"
            "    sys.stdout.write('status=0: live_frames=300 live_err=0 pd_err=0 s3a_sf=0x0\\n')\n"
            "elif sub == 'pull':\n"
            "    remote, local = args[3], pathlib.Path(args[4])\n"
            "    if 'volatile.stamp' in remote:\n"
            "        local.write_text('v58-w10-arkit-overcost-v1\\n', encoding='utf-8')\n"
            "    else:\n"
            "        local.write_text(" + repr(e2e_lines["arkit-measure"] + "\novercost error Code=-11872\n") + ", encoding='utf-8')\n",
            encoding="utf-8",
        )
        p_rf = subprocess.run(
            [sys.executable, str(vscript), "--com7", "COM7", "--hot-py", str(fail_hot),
             "--profile", "arkit-measure", "--com7-retries", "3", "--com7-retry-delay-ms", "1", "--json"],
            capture_output=True, text=True,
        )
        rf_doc = json.loads(p_rf.stdout)
        assert p_rf.returncode == 1 and rf_doc["verdict"] == "FAIL"
        assert rf_doc["com7_retries_used"] == 0 and int(calls_file.read_text()) == 3

        # Out-of-range --com7-retries 5 / -1 -> rc=2 structured JSON
        for bad_r in ("5", "-1"):
            p_bad = subprocess.run(
                [sys.executable, str(vscript), "--offline-fixture", "all", "--com7-retries", bad_r, "--json"],
                capture_output=True, text=True,
            )
            assert p_bad.returncode == 2 and json.loads(p_bad.stdout)["readonly"] is True

        # Missing hot.py -> rc=2 structured JSON (0 retries)
        p_miss = subprocess.run(
            [sys.executable, str(vscript), "--com7", "COM7", "--hot-py", str(tdp / "no_such_hot.py"),
             "--com7-retries", "3", "--json"],
            capture_output=True, text=True,
        )
        assert p_miss.returncode == 2 and json.loads(p_miss.stdout)["verdict"] == "FAIL"

    # 7. Wave 12: CLI --trend multi-wave progression (IMPROVED rc=0 + CSV + SVG + signed bundle) & regression (rc=2)
    with tempfile.TemporaryDirectory(prefix="v58_w12_trend_") as td_t:
        tdp = Path(td_t)
        w6_json = subprocess.run(
            [sys.executable, str(vscript), "--stdin", "--profile", "arkit-measure", "--json"],
            input=f"volatile_stamp={w10_stamp}\n{e2e_lines['arkit-measure']}\novercost error Error Domain=AVFoundationErrorDomain Code=-11872\n",
            capture_output=True, text=True,
        ).stdout
        w8_json = subprocess.run(
            [sys.executable, str(vscript), "--stdin", "--profile", "arkit-measure", "--json"],
            input=f"volatile_stamp={w10_stamp}\n{e2e_lines['arkit-measure']}\n",
            capture_output=True, text=True, check=True,
        ).stdout
        w10_json = subprocess.run(
            [sys.executable, str(vscript), "--stdin", "--profile", "4k60-hlg", "--json"],
            input=f"volatile_stamp={w10_stamp}\n{e2e_lines['4k60-hlg']}\n",
            capture_output=True, text=True, check=True,
        ).stdout
        f6, f8, f10 = tdp / "v58_w6_overcost.json", tdp / "v58_w8_arkit.json", tdp / "v58_w10_hlg.json"
        f6.write_text(w6_json, encoding="utf-8")
        f8.write_text(w8_json, encoding="utf-8")
        f10.write_text(w10_json, encoding="utf-8")

        t_csv = tdp / "trend.csv"
        t_html = tdp / "trend.html"
        t_md = tdp / "trend.md"
        t_bundle = tdp / "trend_bundle"
        p_tr = subprocess.run(
            [
                sys.executable, str(vscript),
                "--trend", str(f6), str(f8), str(f10),
                "--trend-csv", str(t_csv),
                "--report-html", str(t_html),
                "--report-md", str(t_md),
                "--export-bundle", str(t_bundle),
                "--wave-name", "v58-w12-trend",
                "--json",
            ],
            capture_output=True, text=True, check=True,
        )
        tdoc = json.loads(p_tr.stdout)
        assert tdoc["schema"] == "nx789j.cam_video_arkit.trend.v1"
        assert tdoc["verdict"] == "PASS" and tdoc["trend_status"] == "IMPROVED" and tdoc["overall_pass"] is True
        assert tdoc["waves_total"] == 3 and tdoc["delta_first_to_latest"]["overcost_11872"] < 0
        assert tdoc["waves"][0]["overcost_11872"] >= 1 and tdoc["waves"][-1]["overcost_11872"] == 0
        cbytes = t_csv.read_bytes()
        assert b"\r" not in cbytes and len(cbytes.decode("utf-8").splitlines()) == 4
        hbytes = t_html.read_bytes()
        assert b"\r" not in hbytes and b"<polyline" in hbytes and b"<circle" in hbytes
        assert b"http://" not in hbytes.lower() and b"https://" not in hbytes.lower() and b"<script" not in hbytes.lower()
        assert (t_bundle / "cam_video_arkit_trend.csv").is_file()
        p_tbv = subprocess.run(
            [sys.executable, str(vscript), "--verify-bundle", str(t_bundle), "--require-pass", "--json"],
            capture_output=True, text=True, check=True,
        )
        tbv = json.loads(p_tbv.stdout)
        assert tbv["verdict"] == "PASS" and tbv["checks_passed"] == 7 and tbv["checks_failed"] == 0
        sha_bin = shutil.which("sha256sum")
        if sha_bin:
            assert subprocess.run([sha_bin, "-c", "SHA256SUMS.txt"], cwd=str(t_bundle), capture_output=True).returncode == 0

        # Regression trend (clean -> overcost -11872) must exit rc=2
        p_treg = subprocess.run(
            [sys.executable, str(vscript), "--trend", str(f8), str(f6), "--json"],
            capture_output=True, text=True,
        )
        assert p_treg.returncode == 2
        tr_reg = json.loads(p_treg.stdout)
        assert tr_reg["verdict"] == "REGRESSED" and tr_reg["trend_status"] == "REGRESSED" and not tr_reg["overall_pass"]

        # Single file --trend must fail rc=2
        p_t1 = subprocess.run(
            [sys.executable, str(vscript), "--trend", str(f8), "--json"],
            capture_output=True, text=True,
        )
        assert p_t1.returncode == 2

        # Wave 13: --trend-dir natural wave order across mixed raw JSONs + signed bundle dir + --csv-out
        tdir = tdp / "mixed_waves"
        tdir.mkdir()
        (tdir / "v58-wave10.json").write_text(w10_json, encoding="utf-8")
        (tdir / "v58-wave6.json").write_text(w6_json, encoding="utf-8")
        (tdir / "noise.json").write_text('{"schema":"other.v1"}\n', encoding="utf-8")
        b_w8 = tdir / "bundle_w8"
        subprocess.run(
            [sys.executable, str(vscript), "--stdin", "--profile", "arkit-measure",
             "--export-bundle", str(b_w8), "--wave-name", "v58-wave8", "--json"],
            input=f"volatile_stamp={w10_stamp}\n{e2e_lines['arkit-measure']}\n",
            capture_output=True, text=True, check=True,
        )
        tdir_csv = tdp / "tdir_ledger.csv"
        tdir_bundle = tdp / "tdir_bundle"
        p_td = subprocess.run(
            [
                sys.executable, str(vscript),
                "--trend-dir", str(tdir),
                "--csv-out", str(tdir_csv),
                "--export-bundle", str(tdir_bundle),
                "--wave-name", "v58-w13-tdir",
                "--json",
            ],
            capture_output=True, text=True, check=True,
        )
        tdd = json.loads(p_td.stdout)
        assert [w["wave"] for w in tdd["waves"]] == ["v58-wave6", "v58-wave8", "v58-wave10"]
        assert tdd["verdict"] == "PASS" and tdd["trend_status"] == "IMPROVED"
        assert b"\r" not in tdir_csv.read_bytes() and len(tdir_csv.read_text(encoding="utf-8").splitlines()) == 4
        assert json.loads(subprocess.run(
            [sys.executable, str(vscript), "--verify-bundle", str(tdir_bundle), "--require-pass", "--json"],
            capture_output=True, text=True, check=True,
        ).stdout)["verdict"] == "PASS"

        # Labeled mixed --trend LABEL=bundle_dir LABEL=raw_json
        p_lbl = subprocess.run(
            [sys.executable, str(vscript), "--trend", f"w8_live={b_w8}", f"w10_hlg={f10}", "--json"],
            capture_output=True, text=True, check=True,
        )
        lbld = json.loads(p_lbl.stdout)
        assert [w["wave"] for w in lbld["waves"]] == ["w8_live", "w10_hlg"] and lbld["overall_pass"] is True

        # Missing / <2 waves --trend-dir -> fail-closed rc=2
        empty_d = tdp / "empty_waves"
        empty_d.mkdir()
        (empty_d / "only_one.json").write_text(w8_json, encoding="utf-8")
        for bad_d in (tdp / "no_such_dir", empty_d):
            pb = subprocess.run(
                [sys.executable, str(vscript), "--trend-dir", str(bad_d), "--json"],
                capture_output=True, text=True,
            )
            assert pb.returncode == 2

    print(
        f"[PASS] Gate 2C: Wave 13 verify_cam_video_arkit_live.py 6-mode offline ({total_asserts} asserts, {total_negs}/{total_negs} neg CAUGHT), "
        f"--compare/--trend/--trend-dir/--csv-out rc=0/2, 7-check signed bundles & tamper traps, --com7-retries, 6/6 C->Py E2E, zero-CDN SVG & XSS PASS"
    )


def run_arm64e_cross_gate() -> None:
    xnu_clang = _pick_tool([
        str(RO_BASE / "host-bin/xnu-clang"),
        shutil.which("xnu-clang") or "",
        "/opt/unixnu-linux/CommandLineTools/usr/bin/xnu-clang",
    ])
    codesign = _pick_tool([str(RO_BASE / "host-bin/codesign")])
    nm_bin = _pick_tool([
        "/opt/unixnu-linux/CommandLineTools/usr/bin/nm",
        "/usr/bin/llvm-nm-18",
        "/usr/bin/llvm-nm",
        shutil.which("llvm-nm") or "",
    ])
    otool_bin = _pick_tool([
        "/opt/unixnu-linux/CommandLineTools/usr/bin/otool",
        "/usr/bin/llvm-otool-18",
        "/usr/bin/llvm-otool",
        shutil.which("llvm-otool") or "",
    ])
    if not (xnu_clang and IOS_SDK.exists() and codesign and nm_bin):
        print("[SKIP] Gate 3: iOS arm64e cross-toolchain not present in this environment")
        return

    env = os.environ.copy()
    env["PATH"] = f"{RO_BASE / 'host-bin'}:/opt/unixnu-linux/CommandLineTools/usr/bin:{env.get('PATH', '')}"
    sys_inc = ROOT / "patches/xnu-12377/added/bsd/sys"
    dev_inc = ROOT / "patches/xnu-12377/added/bsd/dev"
    forbidden = "anni" + "bale"

    with tempfile.TemporaryDirectory(prefix="v58_w8_arm64e_") as td:
        tdp = Path(td)
        stub_c = tdp / "cmcapture_stub.c"
        stub_dylib = tdp / "CMCapture.dylib"
        stub_c.write_text("int FigCapturePreloadShaders(void) { return 0; }\n", encoding="utf-8")
        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-dynamiclib",
                "-install_name", "/System/Library/PrivateFrameworks/CMCapture.framework/CMCapture",
                "-o", str(stub_dylib), str(stub_c),
            ],
            env=env, check=True,
        )

        vt_out = tdp / "libredwood-vt.dylib"
        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-DIRIS_VT_PLUGIN_BUILD",
                "-install_name", "/redwood/lib/libredwood-vt.dylib",
                f"-I{sys_inc}", f"-I{USERLAND}",
                "-framework", "CoreFoundation", "-framework", "CoreMedia",
                "-framework", "CoreVideo", "-framework", "VideoToolbox", "-lm",
                str(USERLAND / "iris_vt_plugin.c"),
                str(USERLAND / "iris_vt_decoder.c"),
                str(USERLAND / "iris_vt_encoder.c"),
                "-o", str(vt_out),
            ],
            env=env, check=True,
        )

        dylib = tdp / "libredwood-torch26.dylib"
        subprocess.run(
            [
                xnu_clang, "-arch", "arm64e",
                "-isysroot", str(IOS_SDK), "-miphoneos-version-min=17.0",
                "-Os", "-fblocks", "-dynamiclib", "-Wall", "-Wextra", "-Werror",
                "-install_name", "/redwood/lib/libredwood-torch26.dylib",
                f"-I{sys_inc}", f"-I{dev_inc}", f"-I{USERLAND}", f"-I{VK_INC}",
                "-framework", "CoreFoundation", "-framework", "CoreMedia",
                "-framework", "CoreVideo", "-framework", "IOSurface",
                "-framework", "Metal", "-framework", "VideoToolbox",
                "-lobjc", "-lz", "-lm", "-lMobileGestalt",
                str(USERLAND / "inject_torch26.c"),
                str(USERLAND / "camera_device.c"),
                str(USERLAND / "camera_m3.c"),
                str(USERLAND / "camera_isp.c"),
                str(USERLAND / "camera_isp_gpu.c"),
                str(USERLAND / "camera_isp_spectra.c"),
                str(USERLAND / "camera_pdaf.c"),
                str(USERLAND / "cam3ad_client.c"),
                str(vt_out),
                str(stub_dylib),
                "-o", str(dylib),
            ],
            env=env, check=True,
        )
        subprocess.run([codesign, "-s", "-", "-f", str(dylib)], env=env, check=True)
        subprocess.run([codesign, "-v", str(dylib)], env=env, check=True)

        f_torch = subprocess.run(["file", str(dylib)], capture_output=True, text=True, check=True).stdout
        assert "arm64e (caps: PAC00)" in f_torch, f"Unexpected arch: {f_torch}"

        raw = dylib.read_bytes()
        assert forbidden.encode("ascii") not in raw.lower(), "Forbidden string leaked into dylib"
        for tok in (
            b"hfr-hdr: prof=",
            b"BT2020_HLG",
            b"BT2020_PQ",
            b"SLOMO_240",
            b"ARKIT_4X3_60",
            b"intr_remap=",
            b"p010_hdr=",
            b"v58-w10-arkit-overcost-v1",
            b"aligned CMCapture ISP hw characteristics",
            b"MultiCamConfiguration",
        ):
            assert tok in raw, f"Missing Wave 8 token {tok!r} in arm64e dylib"

        nm_out = subprocess.run([nm_bin, "-u", str(dylib)], env=env, capture_output=True, text=True, check=True).stdout
        for sym in (
            "_kCVImageBufferColorPrimaries_ITU_R_2020",
            "_kCVImageBufferYCbCrMatrix_ITU_R_2020",
            "_kCVImageBufferTransferFunction_ITU_R_2100_HLG",
            "_kCVImageBufferTransferFunction_SMPTE_ST_2084_PQ",
            "_kCVImageBufferChromaLocationTopFieldKey",
            "_kCVImageBufferChromaLocationBottomFieldKey",
            "_kCVImageBufferChromaLocation_Left",
            "_kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix",
        ):
            assert sym in nm_out, f"Missing CoreVideo/CoreMedia symbol {sym} in arm64e dylib"

        if otool_bin:
            ot = subprocess.run([otool_bin, "-L", str(dylib)], env=env, capture_output=True, text=True, check=True).stdout
        else:
            objd = _pick_tool(["/usr/bin/llvm-objdump-18", "/usr/bin/llvm-objdump", shutil.which("llvm-objdump") or ""])
            assert objd is not None, "Neither otool nor llvm-objdump found"
            ot = subprocess.run([objd, "--macho", "--dylibs-used", str(dylib)], env=env, capture_output=True, text=True, check=True).stdout
        assert "CoreGraphics" not in ot, f"Unexpected CoreGraphics linkage:\n{ot}"

        print(
            f"[PASS] Gate 3: arm64e PAC00 libredwood-torch26.dylib ({dylib.stat().st_size} B), "
            f"8/8 CoreVideo HDR10/HLG + ChromaLocation + Intrinsics symbols & codesign -v PASS"
        )


def run_offline_fixtures_cli(as_json: bool) -> int:
    fixtures = [
        ("4k60-hlg", "stop hfr-hdr: prof=4K60_HLG ctag=BT2020_HLG dim=3840x2160 target=60fps eff=60.0fps frames=300 drops=0(burst=0) late=0 jitter_max=1.10ms jitter_ema=0.40ms pts_clamp=0 pool_ref=0 hdr_f=300 intr_f=300"),
        ("4k60-pq", "stop hfr-hdr: prof=4K60_PQ ctag=BT2020_PQ dim=3840x2160 target=60fps eff=59.9fps frames=180 drops=0(burst=0) late=0 jitter_max=0.90ms jitter_ema=0.35ms pts_clamp=0 pool_ref=0 hdr_f=180 intr_f=180"),
        ("slomo-120", "stop hfr-hdr: prof=SLOMO_120 ctag=BT709_VID dim=1920x1080 target=120fps eff=119.9fps frames=600 drops=0(burst=0) late=0 jitter_max=0.90ms jitter_ema=0.30ms pts_clamp=0 pool_ref=0 hdr_f=0 intr_f=600"),
        ("slomo-240", "stop hfr-hdr: prof=SLOMO_240 ctag=BT709_VID dim=1280x720 target=240fps eff=239.8fps frames=1200 drops=0(burst=0) late=0 jitter_max=0.50ms jitter_ema=0.20ms pts_clamp=0 pool_ref=0 hdr_f=0 intr_f=1200"),
        ("arkit-measure", "stop hfr-hdr: prof=ARKIT_4X3_60 ctag=BT709_VID dim=1920x1440 target=60fps eff=60.0fps frames=180 drops=0(burst=0) late=0 jitter_max=1.00ms jitter_ema=0.35ms pts_clamp=0 pool_ref=0 hdr_f=0 intr_f=180"),
        ("magnifier", "pace: 300 frames in 5.0 s, 0 of the sensor's skipped; zoom_isz_blk=10 zoom_nr_skip=24\nstop hfr-hdr: prof=SDR60 ctag=BT709_VID dim=1920x1080 target=60fps eff=60.0fps frames=300 drops=0(burst=0) late=0 jitter_max=1.10ms jitter_ema=0.35ms pts_clamp=0 pool_ref=0 hdr_f=0 intr_f=300\nredwood: media: pxfer-neon stop clean (cfg=1 frames=300 bgra=0 nv12=300 avg=1.90ms max=3.10ms pool_empty=0 intr_remap=300 p010_hdr=0)"),
    ]
    results = [verify_video_contract_log(txt, prof) for prof, txt in fixtures]
    ok = all(r["verdict"] == "PASS" for r in results)
    summary = {
        "schema": "nx789j.cam_video_w8.verify.v1",
        "readonly": True,
        "verdict": "PASS" if ok else "FAIL",
        "checks_passed": sum(r["checks_passed"] for r in results),
        "checks_failed": sum(r["checks_failed"] for r in results),
        "profiles": results,
    }
    if as_json:
        print(json.dumps(summary, indent=2))
    else:
        print(f"W8_VIDEO_CONTRACT_FIXTURES verdict={summary['verdict']} passed={summary['checks_passed']} failed={summary['checks_failed']}")
    return 0 if ok else 1


def main() -> int:
    ap = argparse.ArgumentParser(description="Wave 8 HDR10/HLG + Slo-Mo + Intrinsics host test & readonly log contract verifier")
    ap.add_argument("--verify-log", help="Readonly audit of a cameracaptured log file (or '-' for stdin)")
    ap.add_argument("--profile", default="4k60-hlg", choices=["4k60-hlg", "4k60-pq", "slomo-120", "slomo-240", "arkit-measure", "magnifier"])
    ap.add_argument("--offline-fixture", action="store_true", help="Run readonly offline fixture contract checks")
    ap.add_argument("--json", action="store_true", help="Emit JSON verdict for --verify-log or --offline-fixture")
    args = ap.parse_args()

    if args.offline_fixture:
        return run_offline_fixtures_cli(args.json)
    if args.verify_log:
        txt = sys.stdin.read() if args.verify_log == "-" else Path(args.verify_log).read_text(encoding="utf-8", errors="replace")
        res = verify_video_contract_log(txt, args.profile)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"verdict={res['verdict']} passed={res['checks_passed']} failed={res['checks_failed']}")
        return 0 if res["verdict"] == "PASS" else 1

    run_static_gates()
    e2e_lines = run_host_asan_and_e2e_gates()
    run_w9_live_verifier_gate(e2e_lines)
    run_arm64e_cross_gate()
    print("V58_W8_HDR_SLOMO_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
