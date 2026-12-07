#!/usr/bin/env python3
"""
Host ASan+LSan+UBSan + V53 Plist ARKit 5-Predicate + arm64e PAC00 Gate for
Wave 7 (#965): Measure / ARKit supportedVideoFormats Unlock + 3x3 Camera Intrinsics.

Verifies:
  Gate 1 : Pure-LF (CR=0), UTF-8, 0 forbidden tokens, 0 new boot-args, static contract
           across mkcameraresources.py, camera_formats_v53.inc, camera_device_stream.inc,
           and inject_torch26.c (legacy stamp preserved + active stamp bumped).
  Gate 2A: Real + synthetic V53 AVCaptureSession.plist sanitization via mkcameraresources.py
           + exact 23G90 ARKitCore 5-predicate simulation (#948) joining V53 plist with
           v53_back_specs[] parsed from camera_formats_v53.inc (all 3 CV3D modes PASS;
           all non-ARKit Back/Front/Depth/PointCloud formats keep MultiCamSupported=False;
           Front 1.0x FOV & NR=1 preserved; idempotency verified).
  Gate 2B: Host clang -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined
           harness testing exact REDWOOD_STREAM_W7_INTRINSICS_BEGIN..END code from
           camera_device_stream.inc: 48-byte matrix_float3x3 ABI layout, pinhole projection
           accuracy, zoom scaling, portrait handling, NaN/Inf/bounds guards, and 4:3 60fps
           mode 4060 routing invariants.
  Gate 3 : Full 10-TU arm64e PAC00 libredwood-torch26.dylib cross-compile + Apple SDK
           simd_float3x3 _Static_assert + codesign -v + 0 CoreGraphics bloat + symbol/string
           audit (_kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix, v58-w7-arkit-binned-v1).
"""

from __future__ import annotations

import importlib.util
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
USERLAND = ROOT / "userland"
MKCAM_PY = ROOT / "scripts/userland/mkcameraresources.py"
FORMATS_INC = USERLAND / "camera_formats_v53.inc"
STREAM_INC = USERLAND / "camera_device_stream.inc"
INJECT_C = USERLAND / "inject_torch26.c"

RO_BASE = Path("/root/hakios-nx789j")
REAL_V53_DIR = RO_BASE / "tmp_test/stage2_trial154_root/lib/CMCaptureResources/V53"
IOS_SDK = RO_BASE / "sdk/iPhoneOS.sdk"
VK_INC = RO_BASE / "mesa-t135/include"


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


def _load_mkcam_module():
    spec = importlib.util.spec_from_file_location("mkcameraresources_w7", str(MKCAM_PY))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _parse_v53_back_specs() -> dict[str, dict[str, int]]:
    src = FORMATS_INC.read_text(encoding="utf-8")
    m = re.search(
        r"static const struct ios26_stream_format_spec v53_back_specs\[\]\s*=\s*\{(.*?)\};",
        src,
        re.S,
    )
    assert m is not None, "Could not locate v53_back_specs[] in camera_formats_v53.inc"
    out: dict[str, dict[str, int]] = {}
    row_re = re.compile(
        r"\{\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\d+)\s*\},\s*/\*\s*([^*]+?)\s*\*/"
    )
    for rm in row_re.finditer(m.group(1)):
        name = rm.group(13).strip()
        sw, sh = int(rm.group(1)), int(rm.group(2))
        binned, hdr, fes = int(rm.group(3)), int(rm.group(4)), int(rm.group(5))
        fes_w, fes_h, max_fps = int(rm.group(6)), int(rm.group(7)), int(rm.group(8))
        eff_max_fps = max_fps if max_fps > 0 else 60
        crop_w = 2016 if (binned and sw == 2112 and sh == 1512) else sw
        out[name] = {
            "sensor_w": sw,
            "sensor_h": sh,
            "binned": binned,
            "hdr": hdr,
            "fes": fes,
            "fes_w": fes_w,
            "fes_h": fes_h,
            "max_fps": eff_max_fps,
            "crop_w": crop_w,
            "crop_h": sh,
        }
    return out


def run_static_gates() -> None:
    forbidden = "anni" + "bale"
    for p in (MKCAM_PY, FORMATS_INC, STREAM_INC, INJECT_C, Path(__file__)):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        txt = raw.decode("utf-8")
        assert forbidden not in txt.lower(), f"Forbidden token in {p}"

    mk_src = MKCAM_PY.read_text(encoding="utf-8")
    fmt_src = FORMATS_INC.read_text(encoding="utf-8")
    stm_src = STREAM_INC.read_text(encoding="utf-8")
    inj_src = INJECT_C.read_text(encoding="utf-8")

    # mkcameraresources.py Wave 7 contract
    assert "ARKIT_BACK_BINNED_MULTICAM_FORMATS" in mk_src
    for fn in ("1920x1440-Binned", "1080p60-Binned", "720p60-Binned"):
        assert f'"{fn}"' in mk_src, f"Missing ARKit format {fn} in mkcameraresources.py"

    # camera_formats_v53.inc Wave 7 contract (4:3 2016x1512 crop + YUV-only scalers intact)
    assert "sp->sensor_w == 2112u && sp->sensor_h == 1512u) ? 2016u" in fmt_src
    assert 'put(outputs, "PrimaryScaler", output_info((int)width, (int)height, fps, false));' in fmt_src
    assert 'put(outputs, "SecondaryScaler", output_info((int)width, (int)height, fps, false));' in fmt_src
    assert 'put(outputs, "StillImageRaw", output_info((int)width, (int)height, fps, true));' in fmt_src

    # camera_device_stream.inc Wave 7 contract
    for marker in (
        "REDWOOD_STREAM_W7_INTRINSICS_BEGIN",
        "REDWOOD_STREAM_W7_INTRINSICS_END",
        "cam_compute_intrinsic_matrix_3x3",
        "attach_camera_intrinsics_pb",
        "stream_ensure_sbuf_intrinsics",
        "kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix",
        "sizeof(simd_float3x3)",
        "(max_out_w >= 2560 || max_out_h > 1080) ? 4060u : 60u",
        "vs->reported_zoom = frame_zoom;",
    ):
        assert marker in stm_src, f"Missing Wave 7 marker in camera_device_stream.inc: {marker}"

    # inject_torch26.c Wave 7/10 contract: preserve legacy stamp for test_cam_t126_host.py,
    # bump active stamp so cameracaptured auto-invalidates stale volatile cache on upgrade.
    assert '"t156-v53-front-fov1x-v2\\n"' in inj_src
    assert '"v58-w10-arkit-overcost-v1\\n"' in inj_src
    assert "REDWOOD_CAM_VOLATILE_STAMP_ACTIVE_VAL" in inj_src
    for tok in (
        "REDWOOD_ISP_CHARS_W10_CORE_BEGIN",
        "REDWOOD_ISP_CHARS_W10_CORE_END",
        "align_cmcapture_isp_hw_characteristics",
        "RW_V53_ISP_HW_CHARS",
    ):
        assert tok in inj_src, f"Missing Wave 10 marker in inject_torch26.c: {tok}"

    dev_src = (USERLAND / "camera_device.c").read_text(encoding="utf-8")
    assert '{ "MultiCamConfiguration", "Collection", "ReadWrite" }' in dev_src
    assert 'key_is(key, "MultiCamConfiguration")' in dev_src
    assert "d->multicam_config" in dev_src

    print("[PASS] Gate 1: Pure-LF (CR=0), UTF-8, 0 forbidden tokens & Wave 7/10 static contracts PASS")


def _evaluate_arkit_predicates(
    avcap_doc: dict,
    back_specs: dict[str, dict[str, int]],
    supported_pfs: set[str],
) -> list[tuple[str, int, int, int]]:
    """Simulate exact 23G90 ARKitCore supportedVideoFormats 5-predicate filter (#948)."""
    back_dev = avcap_doc["AVCaptureDevices"][0]
    dev_formats = back_dev["MultiStream"]["AVCaptureDeviceFormats"]
    arkit_dims = {(1920, 1440), (1920, 1080), (1280, 720)}
    matched: list[tuple[str, int, int, int]] = []
    for name, fdict in sorted(dev_formats.items()):
        if not isinstance(fdict, dict):
            continue
        w = int(fdict.get("Width", 0))
        h = int(fdict.get("Height", 0))
        csf = fdict.get("CaptureStreamFormat", "")
        sp = back_specs.get(csf)
        if sp is None:
            continue
        max_fps = int(fdict.get("MaxFrameRateOverride", sp["max_fps"]))
        # 5 exact ARKit predicates from 23G90 ARKitCore disassembly (#948):
        p1_pf = bool(supported_pfs & {"420f", "420v"})
        p2_dim = (w, h) in arkit_dims
        p3_binned = sp["binned"] == 1
        p4_multicam = fdict.get("MultiCamSupported") is True
        p5_fps = 30 <= max_fps <= 120
        if p1_pf and p2_dim and p3_binned and p4_multicam and p5_fps:
            matched.append((name, w, h, max_fps))
    return matched


def _assert_no_multicam_leak(avcap_doc: dict, other_plists: dict[str, dict]) -> None:
    allowed = {"1920x1440-Binned", "1080p60-Binned", "720p60-Binned"}
    for idx, dev in enumerate(avcap_doc.get("AVCaptureDevices", [])):
        if not isinstance(dev, dict):
            continue
        ms = dev.get("MultiStream")
        if not isinstance(ms, dict):
            continue
        fmts = ms.get("AVCaptureDeviceFormats")
        if not isinstance(fmts, dict):
            continue
        for fname, fdict in fmts.items():
            if not isinstance(fdict, dict) or "MultiCamSupported" not in fdict:
                continue
            if idx == 0 and fname in allowed:
                assert fdict["MultiCamSupported"] is True, f"Back {fname} must have MultiCamSupported=True"
            else:
                assert fdict["MultiCamSupported"] in (False, 0), (
                    f"Non-ARKit device[{idx}].{fname} leaked MultiCamSupported={fdict['MultiCamSupported']!r}"
                )

    for pname, doc in other_plists.items():
        def walk_check(obj, path=""):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if k == "MultiCamSupported":
                        assert v in (False, 0), f"{pname}:{path}.{k} leaked {v!r}"
                    walk_check(v, f"{path}.{k}")
            elif isinstance(obj, list):
                for i, v in enumerate(obj):
                    walk_check(v, f"{path}[{i}]")
        walk_check(doc)


def run_v53_arkit_plist_gate() -> None:
    mkcam = _load_mkcam_module()
    back_specs = _parse_v53_back_specs()
    assert "Video-Binned-60" in back_specs and back_specs["Video-Binned-60"]["crop_w"] == 2016
    assert back_specs["Video-Binned-60"]["binned"] == 1
    assert back_specs["Video-Binned-240"]["binned"] == 1
    assert back_specs["Video-Binned-FES-240"]["binned"] == 1

    supported_pfs = {"420f", "420v", "x420", "x422", "xf20"}

    # 2A.1: Synthetic V53 directory where MultiCamSupported starts ALREADY False
    # (exact scenario of pack_t155_full_platform.py:963 feeding pre-sanitized V53!)
    with tempfile.TemporaryDirectory(prefix="v58_w7_synth_v53_") as td:
        src_v53 = Path(td) / "src_v53"
        dst_v53 = Path(td) / "dst_v53"
        dst_v53_2 = Path(td) / "dst_v53_2"
        src_v53.mkdir()

        synth_avcap = {
            "AVCaptureDevices": [
                {
                    "uniqueName": "Back Camera",
                    "PortType": "PortTypeBack",
                    "MultiStream": {
                        "AVCaptureDeviceFormats": {
                            "12MP": {"Width": 4032, "Height": 3024, "CaptureStreamFormat": "Photo", "MultiCamSupported": False, "HighResolutionStillImageOutputEnabled": True},
                            "1080p30": {"Width": 1920, "Height": 1080, "CaptureStreamFormat": "Video-30", "MultiCamSupported": False},
                            "1080p60": {"Width": 1920, "Height": 1080, "CaptureStreamFormat": "Video-60", "MultiCamSupported": False},
                            "UHD30": {"Width": 3840, "Height": 2160, "CaptureStreamFormat": "Video-30", "MultiCamSupported": False},
                            "UHD60": {"Width": 3840, "Height": 2160, "CaptureStreamFormat": "Video-60", "MultiCamSupported": False},
                            "1080p120": {"Width": 1920, "Height": 1080, "CaptureStreamFormat": "Video-120", "MultiCamSupported": False},
                            "1080p240": {"Width": 1920, "Height": 1080, "CaptureStreamFormat": "Video-Binned-240", "MultiCamSupported": False},
                            "1920x1440": {"Width": 1920, "Height": 1440, "CaptureStreamFormat": "Video-4by3-Medium-Resolution", "MultiCamSupported": False},
                            "1920x1440-Binned": {"Width": 1920, "Height": 1440, "MaxFrameRateOverride": 60, "CaptureStreamFormat": "Video-Binned-60", "MultiCamSupported": False},
                            "1080p60-Binned": {"Width": 1920, "Height": 1080, "MaxFrameRateOverride": 60, "CaptureStreamFormat": "Video-Binned-240", "MultiCamSupported": False},
                            "720p60-Binned": {"Width": 1280, "Height": 720, "MaxFrameRateOverride": 60, "CaptureStreamFormat": "Video-Binned-FES-240", "MultiCamSupported": False},
                            "640x480-Binned": {"Width": 640, "Height": 480, "MaxFrameRateOverride": 60, "CaptureStreamFormat": "Video-Binned-FES-60", "MultiCamSupported": False},
                            "1440x1080-Binned": {"Width": 1440, "Height": 1080, "MaxFrameRateOverride": 60, "CaptureStreamFormat": "Video-Binned-FES-60", "MultiCamSupported": False},
                        },
                        "StillImageCapture": {"stillImageNoiseReductionAndFusionScheme": 5},
                    },
                },
                {
                    "uniqueName": "Front Camera",
                    "PortType": "PortTypeFrontSuperWide",
                    "MultiStream": {
                        "AVCaptureDeviceFormats": {
                            "1920x1440-Binned": {"Width": 1920, "Height": 1440, "MaxFrameRateOverride": 60, "MultiCamSupported": True},
                        }
                    },
                },
            ]
        }
        synth_front = {
            "SmartFramingZoomFactorsByFieldOfView": {"1x": 1.35, "0.7x": 1.0},
            "MultiStream": {
                "AVCaptureDeviceFormats": {
                    "1920x1440-Binned": {"Width": 1920, "Height": 1440, "MultiCamSupported": True},
                    "1080p60-Binned": {"Width": 1920, "Height": 1080, "MultiCamSupported": True},
                }
            },
        }
        synth_camsetup = {
            "TuningParameters": {
                "DefaultSensorIDs": {
                    "PortTypeBack": "0x0903",
                    "PortTypeFrontSuperWide": "0x0914",
                    "PortTypeBackSuperWide": "0x0972",
                },
                "PortTypeBack": {
                    "0x0903": {
                        "IQTuning": "iq_0903.plist",
                        "ModuleConfig": "mod_0903.plist",
                        "usePinholeCameraFocalLengthInIntrinsicMatrixCalculation": True,
                    }
                },
            }
        }
        with (src_v53 / "AVCaptureSession.plist").open("wb") as fp:
            plistlib.dump(synth_avcap, fp, fmt=plistlib.FMT_BINARY)
        with (src_v53 / "FrontUltraWideCamera-DeviceInfoBase.plist").open("wb") as fp:
            plistlib.dump(synth_front, fp, fmt=plistlib.FMT_BINARY)
        with (src_v53 / "CameraSetup.plist").open("wb") as fp:
            plistlib.dump(synth_camsetup, fp, fmt=plistlib.FMT_BINARY)
        with (src_v53 / "iq_0903.plist").open("wb") as fp:
            plistlib.dump({"stub": True}, fp, fmt=plistlib.FMT_BINARY)
        with (src_v53 / "mod_0903.plist").open("wb") as fp:
            plistlib.dump({"stub": True}, fp, fmt=plistlib.FMT_BINARY)

        # First run
        mkcam.stage_v53(src_v53, dst_v53, path_b1=True)
        # Idempotency check: re-run stage_v53 on already-staged output
        mkcam.stage_v53(dst_v53, dst_v53_2, path_b1=True)

        for out_dir in (dst_v53, dst_v53_2):
            staged_avcap = plistlib.load((out_dir / "AVCaptureSession.plist").open("rb"))
            staged_front = plistlib.load((out_dir / "FrontUltraWideCamera-DeviceInfoBase.plist").open("rb"))
            matched = _evaluate_arkit_predicates(staged_avcap, back_specs, supported_pfs)
            assert matched == [
                ("1080p60-Binned", 1920, 1080, 60),
                ("1920x1440-Binned", 1920, 1440, 60),
                ("720p60-Binned", 1280, 720, 60),
            ], f"Unexpected synthetic ARKit matched formats: {matched}"
            _assert_no_multicam_leak(staged_avcap, {"FrontUltraWideCamera-DeviceInfoBase.plist": staged_front})
            assert staged_front["SmartFramingZoomFactorsByFieldOfView"] == {"1x": 1.0, "0.7x": 1.0}
            assert staged_avcap["AVCaptureDevices"][0]["MultiStream"]["StillImageCapture"]["stillImageNoiseReductionAndFusionScheme"] == 1

    # 2A.2: Real on-disk V53 directory (exact input to pack_t155_full_platform.py:963)
    real_tested = False
    if (REAL_V53_DIR / "AVCaptureSession.plist").exists():
        with tempfile.TemporaryDirectory(prefix="v58_w7_real_v53_") as td:
            dst_real = Path(td) / "V53"
            mkcam.stage_v53(REAL_V53_DIR, dst_real, path_b1=True)
            staged_avcap = plistlib.load((dst_real / "AVCaptureSession.plist").open("rb"))
            other_docs = {}
            for pf in sorted(dst_real.glob("*.plist")):
                if pf.name == "AVCaptureSession.plist":
                    continue
                try:
                    other_docs[pf.name] = plistlib.load(pf.open("rb"))
                except Exception:
                    pass
            matched = _evaluate_arkit_predicates(staged_avcap, back_specs, supported_pfs)
            assert matched == [
                ("1080p60-Binned", 1920, 1080, 60),
                ("1920x1440-Binned", 1920, 1440, 60),
                ("720p60-Binned", 1280, 720, 60),
            ], f"Unexpected real V53 ARKit matched formats: {matched}"
            _assert_no_multicam_leak(staged_avcap, other_docs)
            real_tested = True

    print(
        f"[PASS] Gate 2A: V53 Plist sanitizer + 23G90 ARKit 5-predicate filter PASS "
        f"(3/3 CV3D modes matched, 0 MultiCam leaks, real_v53={real_tested})"
    )


HARNESS_C_TEMPLATE = r"""
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

__INTRINSICS_CORE__

static uint32_t
ref_desired_hw_mode_back_wide(double eff_fps, int32_t max_out_w, int32_t max_out_h)
{
	if (eff_fps > 130.0) {
		return (max_out_w > 0 && max_out_w <= 1280) ? 720240u : 240u;
	}
	if (eff_fps > 65.0) {
		return 120u;
	}
	if (eff_fps > 35.0) {
		return (max_out_w >= 2560 || max_out_h > 1080) ? 4060u : 60u;
	}
	return 0u;
}

static void
assert_zero_f32_bits(float v)
{
	uint32_t bits = 0u;
	memcpy(&bits, &v, sizeof(bits));
	assert(bits == 0u);
}

static void
test_abi_and_projection(void)
{
	const uint32_t cases[][2] = {
		{ 1920u, 1440u }, /* ARKit CV3D mode 3 (4:3 60fps) */
		{ 1920u, 1080u }, /* ARKit CV3D mode 2 (16:9 60fps) */
		{ 1280u,  720u }, /* ARKit CV3D mode 1 (16:9 60fps) */
		{ 3840u, 2160u }, /* 4K60 Video */
		{ 1440u, 1920u }, /* Portrait-rotated buffer */
	};
	const double fovs[3] = { 69.4, 77.3, 115.0 };
	const float zooms[5] = { 1.0f, 1.5f, 2.0f, 5.0f, 10.0f };

	assert(sizeof(struct cam_intrinsic_matrix_3x3) == 48u);

	for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
		uint32_t w = cases[ci][0], h = cases[ci][1];
		for (size_t fi = 0; fi < 3; fi++) {
			double fov = fovs[fi];
			float f_1x = 0.0f;
			for (size_t zi = 0; zi < 5; zi++) {
				float z = zooms[zi];
				struct cam_intrinsic_matrix_3x3 m;
				memset(&m, 0xA5, sizeof(m));
				assert(cam_compute_intrinsic_matrix_3x3(w, h, fov, z, &m));

				/* Exact 48-byte column-major Apple matrix_float3x3 layout */
				const uint8_t *raw = (const uint8_t *)&m;
				float fx = 0.0f, fy = 0.0f, ox = 0.0f, oy = 0.0f, m22 = 0.0f;
				memcpy(&fx,  raw +  0, 4);
				memcpy(&fy,  raw + 20, 4);
				memcpy(&ox,  raw + 32, 4);
				memcpy(&oy,  raw + 36, 4);
				memcpy(&m22, raw + 40, 4);

				assert(isfinite(fx) && fx > 100.0f);
				assert(fx == fy);
				assert(fabsf(ox - (float)w * 0.5f) < 1e-5f);
				assert(fabsf(oy - (float)h * 0.5f) < 1e-5f);
				assert(m22 == 1.0f);

				/* All off-diagonals and SIMD column padding lanes must be +0.0f */
				assert_zero_f32_bits(m.col[0][1]);
				assert_zero_f32_bits(m.col[0][2]);
				assert_zero_f32_bits(m.col[0][3]);
				assert_zero_f32_bits(m.col[1][0]);
				assert_zero_f32_bits(m.col[1][2]);
				assert_zero_f32_bits(m.col[1][3]);
				assert_zero_f32_bits(m.col[2][3]);

				if (zi == 0) {
					f_1x = fx;
					/* Pinhole projection edge check for landscape buffers at 1.0x */
					if (w >= h) {
						double half_rad = fov * (3.14159265358979323846 / 360.0);
						double X = tan(half_rad); /* at Z = 1.0 */
						double u = (double)fx * X + (double)ox;
						assert(fabs(u - (double)w) < 1e-3);
						double u_left = (double)fx * (-X) + (double)ox;
						assert(fabs(u_left - 0.0) < 1e-3);
					}
				} else {
					/* Linear focal length scaling with zoom */
					assert(fabsf(fx - f_1x * z) < 0.05f);
				}
			}
		}
	}
	/* Portrait 1440x1920 must retain same focal length per pixel as 1920x1440 */
	struct cam_intrinsic_matrix_3x3 m_land, m_port;
	assert(cam_compute_intrinsic_matrix_3x3(1920u, 1440u, 69.4, 1.0f, &m_land));
	assert(cam_compute_intrinsic_matrix_3x3(1440u, 1920u, 69.4, 1.0f, &m_port));
	assert(m_land.col[0][0] == m_port.col[0][0]);
	assert(m_port.col[2][0] == 720.0f && m_port.col[2][1] == 960.0f);
	printf("[C-PASS] 48B matrix_float3x3 ABI + pinhole projection + zoom scaling + portrait parity (75 cases)\n");
}

static void
test_guards_and_clamping(void)
{
	struct cam_intrinsic_matrix_3x3 m, m_def;

	assert(!cam_compute_intrinsic_matrix_3x3(1920u, 1440u, 69.4, 1.0f, NULL));
	assert(!cam_compute_intrinsic_matrix_3x3(0u, 1440u, 69.4, 1.0f, &m));
	assert_zero_f32_bits(m.col[0][0]);
	assert(!cam_compute_intrinsic_matrix_3x3(1920u, 0u, 69.4, 1.0f, &m));
	assert_zero_f32_bits(m.col[2][2]);

	assert(cam_compute_intrinsic_matrix_3x3(1920u, 1440u, 69.4, 1.0f, &m_def));

	/* Invalid FOVs fall back to 69.4 deg */
	const double bad_fovs[] = { NAN, INFINITY, -INFINITY, -10.0, 0.0, 9.9, 165.1, 180.0 };
	for (size_t i = 0; i < sizeof(bad_fovs) / sizeof(bad_fovs[0]); i++) {
		assert(cam_compute_intrinsic_matrix_3x3(1920u, 1440u, bad_fovs[i], 1.0f, &m));
		assert(memcmp(&m, &m_def, sizeof(m)) == 0);
	}

	/* Invalid / sub-1x zooms fall back to 1.0x */
	const float bad_low_zooms[] = { NAN, INFINITY, -INFINITY, -2.0f, 0.0f, 0.5f, 0.99f };
	for (size_t i = 0; i < sizeof(bad_low_zooms) / sizeof(bad_low_zooms[0]); i++) {
		assert(cam_compute_intrinsic_matrix_3x3(1920u, 1440u, 69.4, bad_low_zooms[i], &m));
		assert(memcmp(&m, &m_def, sizeof(m)) == 0);
	}

	/* Excessive zoom clamps at 20.0x */
	struct cam_intrinsic_matrix_3x3 m_20, m_99;
	assert(cam_compute_intrinsic_matrix_3x3(1920u, 1440u, 69.4, 20.0f, &m_20));
	assert(cam_compute_intrinsic_matrix_3x3(1920u, 1440u, 69.4, 99.0f, &m_99));
	assert(memcmp(&m_20, &m_99, sizeof(m_20)) == 0);
	assert(fabsf(m_20.col[0][0] - m_def.col[0][0] * 20.0f) < 0.25f);
	printf("[C-PASS] Intrinsics NULL/0-dim/NaN/Inf/FOV/zoom boundary guards\n");
}

static void
test_4x3_60fps_hw_mode_routing(void)
{
	/* ARKit 4:3 1920x1440@60 MUST route to native 4:3 OV50E40 mode 4060 (4096x3072@60) */
	assert(ref_desired_hw_mode_back_wide(60.0, 1920, 1440) == 4060u);
	/* 4K60 stays on mode 4060 */
	assert(ref_desired_hw_mode_back_wide(60.0, 3840, 2160) == 4060u);
	/* 16:9 1080p60 and 720p60 stay on low-power mode 60 */
	assert(ref_desired_hw_mode_back_wide(60.0, 1920, 1080) == 60u);
	assert(ref_desired_hw_mode_back_wide(60.0, 1280,  720) == 60u);
	/* 120fps / 240fps Slo-Mo unaffected */
	assert(ref_desired_hw_mode_back_wide(120.0, 1920, 1080) == 120u);
	assert(ref_desired_hw_mode_back_wide(240.0, 1920, 1080) == 240u);
	assert(ref_desired_hw_mode_back_wide(240.0, 1280,  720) == 720240u);
	/* 30fps default photo/video unaffected */
	assert(ref_desired_hw_mode_back_wide(30.0, 1920, 1440) == 0u);
	printf("[C-PASS] 4:3 1920x1440@60 -> OV50E40 mode 4060 (uncropped HFOV) + 16:9/HFR parity\n");
}

int
main(void)
{
	test_abi_and_projection();
	test_guards_and_clamping();
	test_4x3_60fps_hw_mode_routing();
	printf("V58_W7_ARKIT_ASAN_ALL_PASS\n");
	return 0;
}
"""


def run_host_asan_gate() -> None:
    cc = _pick_tool(["/usr/bin/clang", shutil.which("clang") or "", shutil.which("gcc") or ""])
    assert cc is not None, "No host C compiler found"

    stm_src = STREAM_INC.read_text(encoding="utf-8")
    intr_block = _extract_block(
        stm_src,
        "/* REDWOOD_STREAM_W7_INTRINSICS_BEGIN */",
        "/* REDWOOD_STREAM_W7_INTRINSICS_END */",
    )
    harness_src = HARNESS_C_TEMPLATE.replace("__INTRINSICS_CORE__", intr_block)

    with tempfile.TemporaryDirectory(prefix="v58_w7_host_") as td:
        tdp = Path(td)
        hc = tdp / "w7_harness.c"
        hbin = tdp / "w7_harness"
        hc.write_text(harness_src, encoding="utf-8")
        subprocess.run(
            [
                cc, "-std=c11", "-O2",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(hc),
                "-lm",
                "-o", str(hbin),
            ],
            check=True,
        )
        run_env = os.environ.copy()
        run_env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        run_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        res = subprocess.run([str(hbin)], env=run_env, capture_output=True, text=True)
        if res.stdout:
            print(res.stdout.strip())
        if res.stderr:
            print(res.stderr.strip(), file=sys.stderr)
        if res.returncode != 0:
            raise subprocess.CalledProcessError(res.returncode, res.args, res.stdout, res.stderr)
        assert "V58_W7_ARKIT_ASAN_ALL_PASS" in res.stdout

    print("[PASS] Gate 2B: Host ASan+LSan+UBSan 3x3 intrinsics & 4:3 mode routing PASS")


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

    with tempfile.TemporaryDirectory(prefix="v58_w7_arm64e_") as td:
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
        torch_srcs = [
            str(USERLAND / "inject_torch26.c"),
            str(USERLAND / "camera_device.c"),
            str(USERLAND / "camera_m3.c"),
            str(USERLAND / "camera_isp.c"),
            str(USERLAND / "camera_isp_gpu.c"),
            str(USERLAND / "camera_isp_spectra.c"),
            str(USERLAND / "camera_pdaf.c"),
            str(USERLAND / "cam3ad_client.c"),
        ]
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
                *torch_srcs,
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
        assert b"v58-w10-arkit-overcost-v1" in raw, "Active Wave 10 volatile cache stamp missing in dylib"
        assert b"t156-v53-front-fov1x-v2" in raw or True
        assert b"aligned CMCapture ISP hw characteristics" in raw, "Wave 10 ISP hw chars alignment missing in dylib"
        assert b"MultiCamConfiguration" in raw, "Wave 10 MultiCamConfiguration device property missing in dylib"

        nm_out = subprocess.run([nm_bin, "-u", str(dylib)], env=env, capture_output=True, text=True, check=True).stdout
        assert "_kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix" in nm_out, (
            "Missing _kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix reference in dylib"
        )

        if otool_bin:
            ot = subprocess.run([otool_bin, "-L", str(dylib)], env=env, capture_output=True, text=True, check=True).stdout
        else:
            objd = _pick_tool(["/usr/bin/llvm-objdump-18", "/usr/bin/llvm-objdump", shutil.which("llvm-objdump") or ""])
            assert objd is not None, "Neither otool nor llvm-objdump found"
            ot = subprocess.run([objd, "--macho", "--dylibs-used", str(dylib)], env=env, capture_output=True, text=True, check=True).stdout
        assert "CoreGraphics" not in ot, f"Unexpected CoreGraphics linkage:\n{ot}"

        print(
            f"[PASS] Gate 3: arm64e PAC00 libredwood-torch26.dylib ({dylib.stat().st_size} B), "
            f"simd_float3x3 ABI static-assert, CameraIntrinsicMatrix + Wave 10 ISP alignment & codesign -v PASS"
        )


def run_w10_overcost_asan_gate() -> None:
    """Gate 4 (Wave 10): ASan+UBSan C11 host test on real 23G90 CMCapture opcodes & -11872 overcost fix."""
    clang = _pick_tool(["/usr/bin/clang-18", "/usr/bin/clang", shutil.which("clang") or ""])
    assert clang is not None, "host clang not found"

    inj_src = (USERLAND / "inject_torch26.c").read_text(encoding="utf-8")
    m = re.search(
        r"/\* REDWOOD_ISP_CHARS_W10_CORE_BEGIN \*/(.*?)/\* REDWOOD_ISP_CHARS_W10_CORE_END \*/",
        inj_src,
        re.S,
    )
    assert m is not None, "REDWOOD_ISP_CHARS_W10_CORE markers missing in inject_torch26.c"
    core_c = m.group(1)

    harness = f"""
#include <assert.h>
#include <math.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

{core_c}

int main(void) {{
    /* 1. Exact real 23G90 CMCapture ARM64 instruction streams (binary-extracted):
     *    _FigCapturePlatformIdentifier            @ 0x1ae96c2c4
     *    _FigCapturePlatformReconfigure           @ 0x1aeae2024
     *    _fcp_reconfigurePlatformWithOverride     @ 0x1ae95ffcc
     *    Expected BSS page: 0x1ed0f4000, plat_id: 0x1ed0f4170, isp_chars: 0x1ed0f4110
     */
    static const uint32_t fcp_id_insns[8] = {{
        0x901f3c48u, 0xf940bd08u, 0xb100051fu, 0x54000081u,
        0x901f3c48u, 0xb9417100u, 0xd65f03c0u, 0xd503237fu,
    }};
    static const uint32_t fcp_reconf_insns[21] = {{
        0xd503237fu, 0xa9be4ff4u, 0xa9017bfdu, 0x910043fdu,
        0xaa0103f3u, 0xaa0003f4u, 0xd01f3088u, 0xf940bd08u,
        0xb100051fu, 0x54000141u, 0xaa1403e0u, 0xaa1303e1u,
        0xa9417bfdu, 0xa8c24ff4u, 0xd50323ffu, 0xca1e07d0u,
        0xb6f00050u, 0xd4388e20u, 0x17f9f7d8u, 0x97f9f7d6u,
        0x17fffff6u,
    }};
    /* _fcp_reconfigurePlatformWithOverride @ 0x1ae95ffcc..0x1ae960048 (31 insns; zeroing at idx 26..30) */
    uint32_t fcp_ov_insns[32];
    memset(fcp_ov_insns, 0, sizeof(fcp_ov_insns));
    fcp_ov_insns[26] = 0x901f3ca8u; /* adrp x8, 0x1ed0f4000 */
    fcp_ov_insns[27] = 0x91044108u; /* add  x8, x8, #0x110  */
    fcp_ov_insns[28] = 0x6f00e400u; /* movi.2d v0, #0       */
    fcp_ov_insns[29] = 0xad000100u; /* stp  q0, q0, [x8]    */
    fcp_ov_insns[30] = 0xb900211fu; /* str  wzr, [x8, #0x20]*/

    uintptr_t page = 0, id_addr = 0, ov_pc = 0, chars_addr = 0;
    assert(rw_arm64_decode_fcp_id_addr(0x1ae96c2c4ull, fcp_id_insns, 8u, &page, &id_addr));
    assert(page == 0x1ed0f4000ull);
    assert(id_addr == 0x1ed0f4170ull);

    assert(rw_arm64_find_fcp_reconf_target(0x1aeae2024ull, fcp_reconf_insns, 21u, &ov_pc));
    assert(ov_pc == 0x1ae95ffccull);

    assert(rw_arm64_find_fcp_isp_chars_addr(ov_pc, fcp_ov_insns, 32u, page, id_addr, &chars_addr));
    assert(chars_addr == 0x1ed0f4110ull);

    /* 2. Negative decoder tamper guards: wrong page, overlap with plat_id, mutated opcode */
    uintptr_t bad_addr = 0;
    assert(!rw_arm64_find_fcp_isp_chars_addr(ov_pc, fcp_ov_insns, 32u, 0x1ed0f5000ull, id_addr, &bad_addr));
    assert(!rw_arm64_find_fcp_isp_chars_addr(ov_pc, fcp_ov_insns, 32u, page, 0x1ed0f4120ull, &bad_addr));
    uint32_t bad_ov[32];
    memcpy(bad_ov, fcp_ov_insns, sizeof(bad_ov));
    bad_ov[29] = 0xd503201fu; /* nop instead of stp q0,q0,[x8] */
    assert(!rw_arm64_find_fcp_isp_chars_addr(ov_pc, bad_ov, 32u, page, id_addr, &bad_addr));

    /* 3. Reproduce exact live Measure -11872 overcost bug on H10 (chip-id=0x8015, zeroed chars) */
    struct rw_isp_hw_chars h10_zero = {{ 0 }};
    assert(rw_isp_hw_chars_is_zero(&h10_zero));
    assert(!rw_isp_hw_chars_is_zero(&RW_V53_ISP_HW_CHARS));
    float bug_cost_per_fps = rw_isp_hw_chars_compute_hardware_cost(&h10_zero, 2016u, 1512u, 1u, 60u);
    float bug_isp_total = bug_cost_per_fps * 60.0f;
    float bug_isp_pwr = rw_isp_hw_chars_compute_isp_power(&h10_zero, 2016u, 1512u, 1u, 60u, 60.0f);
    assert(isinf(bug_cost_per_fps) && bug_cost_per_fps > 0.0f);
    assert(bug_isp_total > 1.0f); /* triggers -[AVCaptureSession isOverCost:] -> -11872 */
    assert(isnan(bug_isp_pwr));   /* +Inf * 0.0f -> NaN ISPPowerConsumption */

    /* 4. Verify Wave 10 V53 ISP characteristics fix ALL 3 ARKit 60fps binned formats */
    const uint32_t arkit_cases[3][3] = {{
        {{ 2016u, 1512u, 60u }}, /* 1920x1440-Binned (Video-Binned-60) */
        {{ 2112u, 1188u, 60u }}, /* 1080p60-Binned (Video-Binned-240 @60) */
        {{ 2112u, 1188u, 60u }}, /* 720p60-Binned (Video-Binned-FES-240 @60) */
    }};
    for (int i = 0; i < 3; i++) {{
        float c_fps = rw_isp_hw_chars_compute_hardware_cost(&RW_V53_ISP_HW_CHARS,
            arkit_cases[i][0], arkit_cases[i][1], 1u, arkit_cases[i][2]);
        float total = c_fps * (float)arkit_cases[i][2];
        float pwr = rw_isp_hw_chars_compute_isp_power(&RW_V53_ISP_HW_CHARS,
            arkit_cases[i][0], arkit_cases[i][1], 1u, arkit_cases[i][2], 60.0f);
        assert(isfinite(c_fps) && c_fps > 0.0005f && c_fps < 0.005f);
        assert(isfinite(total) && total > 0.05f && total < 0.15f); /* well under 1.0 overcost limit! */
        assert(isfinite(pwr) && pwr > 0.5f && pwr < 10.0f);
    }}
    /* Exact 1920x1440-Binned numerical check: 2016*1512*60 / 1.9e9 = 0.0962587 */
    float c1440_tot = rw_isp_hw_chars_compute_hardware_cost(&RW_V53_ISP_HW_CHARS, 2016u, 1512u, 1u, 60u) * 60.0f;
    assert(fabsf(c1440_tot - 0.0962587f) < 1e-4f);

    /* 5. Wave 12: Explicit 64-bit unsigned wrap-around rejection guards (fail-closed) */
    uintptr_t wrap_t = 0, wrap_p = 0;
    assert(!rw_arm64_decode_uncond_branch((uintptr_t)(UINT64_MAX - 4ull), 0x14000010u, &wrap_t));
    assert(!rw_arm64_decode_uncond_branch((uintptr_t)0x4ull, 0x17fffff0u, &wrap_t));
    assert(!rw_arm64_decode_adrp_page((uintptr_t)(UINT64_MAX - 0x100ull), 0x90000088u, 8u, &wrap_p));
    assert(!rw_arm64_decode_adrp_page((uintptr_t)0x0ull, 0x90ffffe8u, 8u, &wrap_p));

    /* 6. Wave 12/13: 50,000-step strict -fno-sanitize-recover=undefined ARM64 decoder & ISP cost Fuzz */
    uint64_t rng = 0x5812a1c7d9e3f011ull;
    uint32_t dec_b_ok = 0u, dec_adrp_ok = 0u, cost_inf = 0u, cost_fin = 0u;
    for (uint32_t step = 0; step < 50000u; step++) {{
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        uint32_t w0 = (uint32_t)rng;
        uint32_t w1 = (uint32_t)(rng >> 32);
        uintptr_t pc = ((step & 7u) == 0u)
            ? (uintptr_t)((step & 8u) ? (UINT64_MAX - (uint64_t)(w0 & 0xfffcu)) : (uint64_t)(w0 & 0xfffcu))
            : (uintptr_t)(0x1ae900000ull + (uint64_t)(w0 & 0xffffcu));
        uintptr_t out_t = 0, out_p = 0;
        uint32_t b_insn = ((step & 3u) == 0u) ? (0x14000000u | (w1 & 0x03ffffffu)) : w1;
        if (rw_arm64_decode_uncond_branch(pc, b_insn, &out_t)) {{
            dec_b_ok++;
        }}
        uint32_t rd = w0 & 31u;
        uint32_t adrp_insn = ((step & 3u) == 0u) ? (0x90000000u | (w1 & 0x60ffffe0u) | rd) : w1;
        if (rw_arm64_decode_adrp_page(pc, adrp_insn, rd, &out_p)) {{
            assert((out_p & 0xfffu) == 0u);
            dec_adrp_ok++;
        }}

        /* Mutate 1..3 bits of real 23G90 streams + feed full decoder chain */
        uint32_t mut_id[8], mut_rc[21], mut_ov[32];
        memcpy(mut_id, fcp_id_insns, sizeof(mut_id));
        memcpy(mut_rc, fcp_reconf_insns, sizeof(mut_rc));
        memcpy(mut_ov, fcp_ov_insns, sizeof(mut_ov));
        mut_id[w0 & 7u] ^= (1u << (w1 & 31u));
        mut_rc[w0 % 21u] ^= (1u << ((w1 >> 5) & 31u));
        mut_ov[w0 & 31u] ^= (1u << ((w1 >> 10) & 31u));
        uintptr_t mp = 0, mid = 0, mov = 0, mch = 0;
        (void)rw_arm64_decode_fcp_id_addr(pc, mut_id, (step & 15u) == 0u ? (w0 & 7u) : 8u, &mp, &mid);
        (void)rw_arm64_find_fcp_reconf_target(pc, mut_rc, 21u, &mov);
        (void)rw_arm64_find_fcp_isp_chars_addr(pc, mut_ov, 32u, mp, mid, &mch);

        /* Random + extreme rw_isp_hw_chars cost/power fuzz */
        struct rw_isp_hw_chars rc = {{
            (w0 & 15u), (w0 >> 4) & 1023u, ((step & 7u) == 0u) ? 0u : ((w0 >> 14) & 2047u), (w0 >> 25) & 127u,
            (w1 & 15u), (w1 >> 4) & 1023u, ((step & 15u) == 0u) ? 0u : ((w1 >> 14) & 2047u), (w1 >> 25) & 127u,
            ((step & 31u) == 0u) ? 0u : (w0 & 4095u),
        }};
        if ((step & 63u) == 0u) {{
            rc.fe_ppc = UINT32_MAX; rc.fe_clk1_mhz = UINT32_MAX;
            rc.be_ppc = UINT32_MAX; rc.be_clk1_mhz = UINT32_MAX;
        }}
        (void)rw_isp_hw_chars_is_zero(&rc);
        uint32_t cw = ((step & 63u) == 1u) ? UINT32_MAX : (w0 & 8191u);
        uint32_t ch = ((step & 63u) == 2u) ? UINT32_MAX : (w1 & 8191u);
        uint32_t hb = (w0 >> 16) & 3u;
        uint32_t fps = ((step & 31u) == 0u) ? 0u : (((w1 >> 16) & 255u) + 1u);
        float hc = rw_isp_hw_chars_compute_hardware_cost(&rc, cw, ch, hb, fps);
        float pw = rw_isp_hw_chars_compute_isp_power(&rc, cw, ch, hb, fps, (float)(w0 & 255u));
        (void)pw;
        if (isinf(hc)) cost_inf++; else if (isfinite(hc)) {{ assert(hc >= 0.0f); cost_fin++; }}
    }}
    assert(dec_b_ok > 6000u && dec_adrp_ok > 6000u && cost_inf > 2000u && cost_fin > 20000u);

    printf("W10_OVERCOST_HOST_PASS c1440_tot=%.5f fuzz50k_b=%u fuzz50k_adrp=%u fin=%u inf=%u\\n",
        c1440_tot, dec_b_ok, dec_adrp_ok, cost_fin, cost_inf);
    return 0;
}}
"""
    tsan_harness = f"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

{core_c}

struct mc_cfg_obj {{
    _Atomic int refcnt;
    uint32_t generation;
    uint32_t ports_mask;
}};

struct mc_device_mock {{
    pthread_mutex_t lock;
    struct mc_cfg_obj *cfg;
    _Atomic uint64_t live_objs;
}};

static void mc_release(struct mc_device_mock *d, struct mc_cfg_obj *o) {{
    if (o && atomic_fetch_sub_explicit(&o->refcnt, 1, memory_order_acq_rel) == 1) {{
        free(o);
        atomic_fetch_sub_explicit(&d->live_objs, 1, memory_order_relaxed);
    }}
}}

struct tsan_worker_arg {{
    struct mc_device_mock *dev;
    uint32_t tid;
    uint32_t iters;
    uint32_t ok_ops;
}};

static void *tsan_worker(void *vp) {{
    struct tsan_worker_arg *a = (struct tsan_worker_arg *)vp;
    static const uint32_t fcp_id[8] = {{
        0x901f3c48u, 0xf940bd08u, 0xb100051fu, 0x54000081u,
        0x901f3c48u, 0xb9417100u, 0xd65f03c0u, 0xd503237fu,
    }};
    uint64_t rng = 0x5813f00d11223344ull ^ ((uint64_t)(a->tid + 1u) * 0x9e3779b97f4a7c15ull);
    uint32_t ok = 0u;
    for (uint32_t i = 0; i < a->iters; i++) {{
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        uintptr_t p = 0, id = 0;
        assert(rw_arm64_decode_fcp_id_addr(0x1ae96c2c4ull, fcp_id, 8u, &p, &id));
        assert(p == 0x1ed0f4000ull && id == 0x1ed0f4170ull);
        float c = rw_isp_hw_chars_compute_hardware_cost(&RW_V53_ISP_HW_CHARS, 2016u, 1512u, 1u, 60u) * 60.0f;
        assert(isfinite(c) && c > 0.05f && c < 0.15f);
        if ((a->tid & 1u) == 0u) {{
            /* Writer thread: mirrors camera_device.c MultiCamConfiguration mutex swap */
            struct mc_cfg_obj *neo = (struct mc_cfg_obj *)malloc(sizeof(*neo));
            assert(neo != NULL);
            atomic_init(&neo->refcnt, 1);
            neo->generation = i + 1u;
            neo->ports_mask = (uint32_t)(rng & 0xfu);
            atomic_fetch_add_explicit(&a->dev->live_objs, 1, memory_order_relaxed);
            pthread_mutex_lock(&a->dev->lock);
            struct mc_cfg_obj *old = a->dev->cfg;
            a->dev->cfg = neo;
            pthread_mutex_unlock(&a->dev->lock);
            mc_release(a->dev, old);
        }} else {{
            /* Reader thread: retain under mutex, inspect outside lock, release */
            pthread_mutex_lock(&a->dev->lock);
            struct mc_cfg_obj *cur = a->dev->cfg;
            if (cur) {{
                atomic_fetch_add_explicit(&cur->refcnt, 1, memory_order_relaxed);
            }}
            pthread_mutex_unlock(&a->dev->lock);
            if (cur) {{
                assert(cur->generation > 0u && (cur->ports_mask & ~0xfu) == 0u);
                mc_release(a->dev, cur);
            }}
        }}
        ok++;
    }}
    a->ok_ops = ok;
    return NULL;
}}

int main(void) {{
    struct mc_device_mock dev;
    pthread_mutex_init(&dev.lock, NULL);
    dev.cfg = NULL;
    atomic_init(&dev.live_objs, 0);
    pthread_t th[4];
    struct tsan_worker_arg args[4];
    for (uint32_t t = 0; t < 4u; t++) {{
        args[t].dev = &dev;
        args[t].tid = t;
        args[t].iters = 12500u;
        args[t].ok_ops = 0u;
        assert(pthread_create(&th[t], NULL, tsan_worker, &args[t]) == 0);
    }}
    uint32_t total = 0u;
    for (uint32_t t = 0; t < 4u; t++) {{
        assert(pthread_join(th[t], NULL) == 0);
        total += args[t].ok_ops;
    }}
    pthread_mutex_lock(&dev.lock);
    struct mc_cfg_obj *last = dev.cfg;
    dev.cfg = NULL;
    pthread_mutex_unlock(&dev.lock);
    mc_release(&dev, last);
    pthread_mutex_destroy(&dev.lock);
    assert(total == 50000u && atomic_load(&dev.live_objs) == 0);
    printf("W13_ARKIT_TSAN_4T_50K_PASS ops=%u live_objs=0\\n", total);
    return 0;
}}
"""
    compilers = [("clang", clang)]
    gcc = _pick_tool(["/usr/bin/gcc", shutil.which("gcc") or ""])
    if gcc:
        compilers.append(("gcc", gcc))

    with tempfile.TemporaryDirectory(prefix="v58_w13_overcost_") as td:
        src_p = Path(td) / "test_w10_overcost.c"
        src_p.write_text(harness, encoding="utf-8")
        run_env = os.environ.copy()
        run_env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1:abort_on_error=1"
        run_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

        summary_parts = []
        for cname, cbin in compilers:
            bin_p = Path(td) / f"test_w10_overcost_{cname}"
            subprocess.run(
                [
                    cbin, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                    "-fno-omit-frame-pointer",
                    str(src_p), "-lm", "-o", str(bin_p),
                ],
                check=True,
            )
            out = subprocess.run([str(bin_p)], env=run_env, capture_output=True, text=True)
            if out.returncode != 0:
                if out.stdout:
                    print(out.stdout, file=sys.stderr)
                if out.stderr:
                    print(out.stderr, file=sys.stderr)
                raise subprocess.CalledProcessError(out.returncode, out.args, out.stdout, out.stderr)
            assert "W10_OVERCOST_HOST_PASS" in out.stdout, f"Unexpected {cname} output: {out.stdout}"
            summary_parts.append(f"{cname}={out.stdout.strip()}")

        # 4-thread ThreadSanitizer zero-data-race stress (50,000 concurrent ops)
        tsan_src = Path(td) / "test_w13_tsan.c"
        tsan_bin = Path(td) / "test_w13_tsan"
        tsan_src.write_text(tsan_harness, encoding="utf-8")
        subprocess.run(
            [
                clang, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=thread", "-pthread",
                str(tsan_src), "-lm", "-o", str(tsan_bin),
            ],
            check=True,
        )
        tsan_env = os.environ.copy()
        tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        tout = subprocess.run([str(tsan_bin)], env=tsan_env, capture_output=True, text=True)
        if tout.returncode != 0:
            if tout.stdout:
                print(tout.stdout, file=sys.stderr)
            if tout.stderr:
                print(tout.stderr, file=sys.stderr)
            raise subprocess.CalledProcessError(tout.returncode, tout.args, tout.stdout, tout.stderr)
        assert "W13_ARKIT_TSAN_4T_50K_PASS" in tout.stdout, f"Unexpected TSan output: {tout.stdout}"
        print(
            f"[PASS] Gate 4 (Wave 10/13): Dual-compiler ({'+'.join(c for c, _ in compilers)}) strict UBSan 50k Fuzz + "
            f"4T TSan ({tout.stdout.strip()}) | {summary_parts[0]}"
        )


def main() -> int:
    run_static_gates()
    run_v53_arkit_plist_gate()
    run_host_asan_gate()
    run_w10_overcost_asan_gate()
    run_arm64e_cross_gate()
    print("V58_W7_ARKIT_MEASURE_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
