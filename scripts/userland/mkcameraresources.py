#!/usr/bin/env python3
"""Stage iOS 26 (23G90 / V53 / iPhone18,1) CMCapture.framework/V53 resources for NX789J.

Based on upstream iola1999/hackios-xnu-userland@ed1b53d6 tools/mkcameraresources.py,
adapted to 23G90__iPhone18,1 (V53, DefaultSensorIDs.PortTypeBack = "0x0903"):
  - Disables iPhone-ISP / ANE-only features (SoftISP, SmartStyle, SemanticRendering,
    DeepFusion, SWFR, VideoSTF, DepthData, ZeroShutterLag, Iris, DeferredPhotoProcessing).
  - Path B1 (--path-b1, default on): overrides stillImageNoiseReductionAndFusionScheme 5 -> 1
    so still-photo capture routes through FigCaptureStillImageSinkPipeline + BWGNRNode
    passthrough + VCPHEVC software HEIC encoder with ZERO changes to system-zh.apfs.
  - Optional --emit-formats <out.inc>: regenerates camera_formats_v53.inc (primary + all
    companion formats) from V53/AVCaptureSession.plist and Front*-DeviceInfoBase.plist.
"""
import argparse
import plistlib
import shutil
import zlib
from pathlib import Path

DEFAULT_V53_SRC = Path("/root/hakios-nx789j/repo/ios26pro/rootfs/System/Library/PrivateFrameworks/CMCapture.framework/V53")

ISP_FEATURES = (
    "SmartStyleRenderingSupported", "SemanticRenderingSupported",
    "softISPSupported", "ConfigureForSoftISPSupport",
    "SWFRSupported", "DigitalFlashSupported", "DigitalFlashRawNightModeSupported",
    "ConfigureForDigitalFlashSupport",
    "DeepFusionSupported", "DeferredPhotoProcessingSupported",
    "LearnedFusionSupported", "LearnedNRSupported", "LearnedHRNRSupported",
    "StillImageGGMSupported", "SISSupported", "ConfigureForSISSupport", "SushiRawSupported",
    "HDRSupported", "10BitVideoHDRSupportedForProRes",
    "VideoSTFSupported", "VideoSTFMetadataEnabled", "VideoSTFMetadataSupported",
    "ConfigureForDepthDataDelivery", "ZeroShutterLagWithDepthSupported",
    "PortraitAutoSuggestSupported", "PortraitAutoSuggestEnabled",
    "BackgroundBlurSupported", "BackgroundReplacementSupported", "ReactionEffectsSupported",
    "StudioLightingSupported",
    "StudioAndContourPreviewRenderingSupported", "StagePreviewRenderingSupported",
    "ZeroShutterLagSupported", "UltraHighResolutionZeroShutterLagSupported",
    "ResponsiveShutterSupported",
    "IrisSupported", "IrisVideoStabilizationSupported",
    # V53 (iPhone18,1) ANE/Espresso/Metal inference, smudge, smart-camera & multi-cam/VIS features
    "LensSmudgeDetectionSupported",
    "SmartFramingSupported",
    "FaceAwareVideoStabilizationSupported",
    "CinematicFramingSupportedForContinuityCapture",
    "cinematicAudioCaptureSupported",
    "DynamicAspectRatioSupported",
    "geometricDistortionCorrection",
    "geometricDistortionCorrectionForSmartCropEnabled",
    "smartCameraSupported",
    "visionDataDeliverySupported",
    "realtimeFSDNetSupported",
    "objectDetectionSupported",
    "faceTrackingSupported",
    "livePhotoVitalityScoringSupported",
    "CaptureTimePhotoCurationSupported",
    "DeepZoomSupported",
    "GainMapSupported",
    "ContentAwareAWBSupported",
    "ContentAwareEnhancementSupported",
    "IntelligentDistortionCorrectionSupported",
    "MotionCompensatedTemporalFilteringSupported",
    "PocketDetectionSupported",
    "VideoGreenGhostMitigationSupported",
    "VideoGreenGhostOfflineMetadataEnabled",
    "previewQualityAdjustedPhotoFilterRenderingSupported",
    "lowlightSingleFrameHighlightRecoverySupported",
    "singleFrameHighlightRecoverySupported",
    "quadraQSubProcessingSupported",
    "ispMBNRSupported",
    "UsesPacked10BitFirmwareStillImageOutputPixelFormat",
    "CinematicVideoSupported",
    "CinematicVideoStabilizationSupported",
    "CinematicVideoStabilizationExtendedEnhancedSupported",
    "PreviewStabilizationSupported",
    "VideoStabilizationSupported",
    "VideoStabilizationAdaptiveOverscanSupported",
    "SpatialOverCaptureSupported",
    "ConfigureForSpatialOverCaptureSupport",
    "StereoPhotoCaptureSupported",
    "ConfigureForStereoPhotoCaptureSupport",
    "StereoVideoCaptureSupported",
    "MultiCamSupported",
    "SensorOutputLargerThanImageCircle",
    "SmartCropSupported",
)

OMITTED_KEYS = (
    "stillImageDepthDataType", "SupportedDepthDataFormats",
    "DepthDataFormats", "DepthCompanionFormat", "DepthDataDeliveryConfigurations",
    "MonocularStreamingDepth", "PortraitAutoSuggest",
    "PortraitSceneMonitoringParameters", "PortraitSceneMonitoringParametersByZoomFactor",
    "PersonSemantics", "SWFRVersion",
    "ColorConstancyVersion", "ColourConstancyParameters",
    "SmartStyleRenderingVersion", "SemanticRenderingVersion",
    "SemanticDevelopmentVersion", "SubjectRelightingPreviewVersion",
    "SupportedSemanticSegmentationMatteURNs",
)

COMPANION_KEYS = {
    "ActionCameraCompanionFormat",
    "FESCompanionFormats",
    "FullBinSIFRCompanionFormat",
    "MidFrameSynchronizationOptimizedCompanionFormat",
    "UltraHighResCompanionFormat",
    "FastSwitchingConfiguration",
    "DepthCompanionFormat",
}

# Back Camera binned 60fps formats required by 23G90 ARKitCore (Measure / ARWorldTrackingConfiguration):
# +[ARVideoFormat _querySupportedVideoFormatsForDevicePosition:deviceType:videoBinned:frameRate:]
# filters Back Wide formats for {1920x1440, 1920x1080, 1280x720}, VideoIsBinned=YES,
# MultiCamSupported=YES (on iPhone18,1 / V53), and 30<=maxFrameRate<=120.
# Keep MultiCamSupported=False everywhere else (Photo/Video/Portrait/Front/Dual/Triple) for safety.
ARKIT_BACK_BINNED_MULTICAM_FORMATS = (
    "1920x1440-Binned",
    "1080p60-Binned",
    "720p60-Binned",
)


def without_isp_features(value):
    if isinstance(value, dict):
        return {
            k: (False if k in ISP_FEATURES else without_isp_features(v))
            for k, v in value.items()
            if k not in OMITTED_KEYS
        }
    if isinstance(value, list):
        return [without_isp_features(v) for v in value]
    return value


def apply_path_b1(value, path="", hits=None):
    if hits is None:
        hits = []
    if isinstance(value, dict):
        for k, v in list(value.items()):
            if k == "stillImageNoiseReductionAndFusionScheme" and isinstance(v, int) and v > 1:
                hits.append((f"{path}.{k}", v, 1))
                value[k] = 1
            elif k == "CameraSensorOrientationCompensation" and isinstance(v, int) and v != 0:
                hits.append((f"{path}.{k}", v, 0))
                value[k] = 0
            elif k == "SmartFramingZoomFactorsByFieldOfView" and isinstance(v, dict):
                # V53 (iPhone18,1) defaults FrontUltraWideCamera to 1.5855x Center Stage crop for
                # its 18MP square front sensor; NX789J OV16A1Q is a native 4:3 UDC sensor, so force
                # 1.0x full FOV across all orientations (+59% linear width / 2.53x area, zero distortion).
                for fk, fv in list(v.items()):
                    if isinstance(fv, (int, float)) and abs(float(fv) - 1.0) > 1e-6:
                        hits.append((f"{path}.{k}.{fk}", fv, 1.0))
                        v[fk] = 1.0
            elif k == "BaseZoomFactorOverridesByAspectRatio" and isinstance(v, dict):
                for ak, av in list(v.items()):
                    if isinstance(av, (int, float)) and abs(float(av) - 1.0) > 1e-6:
                        hits.append((f"{path}.{k}.{ak}", av, 1.0))
                        v[ak] = 1.0
            elif k == "MaxContinuousZoomFactorForDepthDataDelivery" and isinstance(v, (int, float)) and float(v) > 1.0 + 1e-6:
                hits.append((f"{path}.{k}", v, 1.0))
                value[k] = 1.0
            elif k == "FastSwitchingMainCaptureStreamFormat":
                # Without 10-bit HDR (SDR 8-bit video), V53's 1080p30/1080p60/720p30/720p60
                # FastSwitchingMainCaptureStreamFormat='Photo' routes video onto 4:3 Photo
                # (4032x3024@30fps dual-scaler) instead of native 16:9 1080p@30/60fps.
                hits.append((f"{path}.{k}", v, None))
                del value[k]
            elif k == "HighResStillImageDimensions" and isinstance(v, list):
                # Under Path B1 (no Apple DeepFusion/Quadra remosaic), drop non-native 24MP
                # (5712x4284, Flavor=1) and 48MP (8064x6048, Flavor=2) upscale entries when a
                # native 12MP (4032x3024) entry is present. Keeps BWStillImageScalerNode at
                # 1:1 native 4032x3024, halving VCPHEVC encode time and doubling bits-per-pixel.
                has_native_12mp = any(
                    isinstance(d, dict) and d.get("Width") == 4032 and d.get("Height") == 3024 and "Flavor" not in d
                    for d in v
                )
                if has_native_12mp:
                    filtered = [
                        d for d in v
                        if not (isinstance(d, dict) and (d.get("Width", 0) > 4032 or d.get("Flavor", 0) in (1, 2)))
                    ]
                    if filtered and len(filtered) < len(v):
                        hits.append((f"{path}.{k}", len(v), len(filtered)))
                        value[k] = filtered
                apply_path_b1(value[k], f"{path}.{k}", hits)
            elif (
                k == "Photo"
                and isinstance(v, dict)
                and v.get("SensorWidth") == 4224
                and v.get("SensorHeight") == 3024
                and "FESCompanionFormats" in v
            ):
                # Without DeepFusion/ZSL (Path B1), V53 Photo.FESCompanionFormats (2464x1764)
                # downscales StillImage to 4.15MP (2352x1764) before upscaling to 24MP HEIC.
                # Removing Photo's FES companion keeps full 12.2MP (4032x3024) StillImage on
                # both Rear Wide (OV50E40) and Rear Ultra-Wide (OV50D40) while preview stays 1620x1216.
                hits.append((f"{path}.{k}.FESCompanionFormats", len(v["FESCompanionFormats"]), 0))
                del v["FESCompanionFormats"]
                apply_path_b1(v, f"{path}.{k}", hits)
            elif (
                k == "AVCaptureDevices"
                and isinstance(v, list)
                and len(v) > 0
                and isinstance(v[0], dict)
                and v[0].get("uniqueName") == "Back Camera"
            ):
                # Re-enable MultiCamSupported ONLY on Back Camera's 3 binned 60fps ARKit formats
                # (1920x1440-Binned, 1080p60-Binned, 720p60-Binned) so ARWorldTrackingConfiguration
                # (Measure) finds all 3 CV3D VIO video modes without enabling dual-camera sessions.
                back_fmts = v[0].get("MultiStream", {}).get("AVCaptureDeviceFormats")
                if isinstance(back_fmts, dict):
                    for fname in ARKIT_BACK_BINNED_MULTICAM_FORMATS:
                        fdict = back_fmts.get(fname)
                        if isinstance(fdict, dict) and fdict.get("MultiCamSupported") is not True:
                            hits.append((f"{path}.AVCaptureDevices[0].MultiStream.AVCaptureDeviceFormats.{fname}.MultiCamSupported", fdict.get("MultiCamSupported"), True))
                            fdict["MultiCamSupported"] = True
                apply_path_b1(v, f"{path}.{k}", hits)
            else:
                apply_path_b1(v, f"{path}.{k}", hits)
    elif isinstance(value, list):
        for i, v in enumerate(value):
            apply_path_b1(v, f"{path}[{i}]", hits)
    return hits


def zsize(blob: bytes) -> int:
    return sum(
        min(len(blob[i:i + 65536]), len(zlib.compress(blob[i:i + 65536])))
        for i in range(0, len(blob), 65536)
    ) if blob else 0


def stage_v53(source: Path, output: Path, path_b1: bool = True):
    if not source.is_dir():
        raise FileNotFoundError(f"missing V53 source dir: {source}")
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True, mode=0o755)

    total_raw = total_zlib = 0
    b1_hits = []
    count = 0
    for src in sorted(source.iterdir()):
        if not src.is_file():
            continue
        data = src.read_bytes()
        if src.suffix == ".plist":
            orig = plistlib.loads(data)
            cleaned = without_isp_features(orig)
            if path_b1:
                b1_hits.extend(apply_path_b1(cleaned, src.name))
            if cleaned != orig:
                data = plistlib.dumps(cleaned, fmt=plistlib.FMT_BINARY)
            assert isinstance(plistlib.loads(data), (dict, list)), f"invalid plist {src.name}"
            count += 1
        dst = output / src.name
        dst.write_bytes(data)
        dst.chmod(0o644)
        total_raw += len(data)
        total_zlib += zsize(data)

    # Verify V53 DefaultSensorIDs & sanitization completeness
    cs = plistlib.loads((output / "CameraSetup.plist").read_bytes())
    tp = cs["TuningParameters"]
    assert tp["DefaultSensorIDs"]["PortTypeBack"] == "0x0903", (
        f"unexpected V53 PortTypeBack sensor ID: {tp['DefaultSensorIDs'].get('PortTypeBack')}"
    )
    assert tp["DefaultSensorIDs"]["PortTypeFrontSuperWide"] == "0x0914"
    b0903 = tp["PortTypeBack"]["0x0903"]
    for ref_key in ("IQTuning", "ModuleConfig"):
        assert (output / b0903[ref_key]).is_file(), f"missing referenced {ref_key}: {b0903[ref_key]}"

    forbidden = set(OMITTED_KEYS)
    isp_false = set(ISP_FEATURES)
    arkit_mc_allow = {
        f".AVCaptureDevices[0].MultiStream.AVCaptureDeviceFormats.{fn}.MultiCamSupported"
        for fn in ARKIT_BACK_BINNED_MULTICAM_FORMATS
    }
    for p in sorted(output.glob("*.plist")):
        doc = plistlib.loads(p.read_bytes())
        def audit(o, cur_path=""):
            if isinstance(o, dict):
                for k, v in o.items():
                    child_path = f"{cur_path}.{k}"
                    assert k not in forbidden, f"{p.name}: forbidden key {k}"
                    if k in isp_false:
                        if path_b1 and p.name == "AVCaptureSession.plist" and child_path in arkit_mc_allow:
                            assert v is True, f"{p.name}: expected ARKit {child_path}=True, got {v!r}"
                        else:
                            assert v in (False, 0), f"{p.name}: {child_path}={v}"
                    if path_b1 and k == "stillImageNoiseReductionAndFusionScheme":
                        assert v == 1, f"{p.name}: scheme={v}"
                    if path_b1 and k in (
                        "SmartFramingZoomFactorsByFieldOfView",
                        "BaseZoomFactorOverridesByAspectRatio",
                    ) and isinstance(v, dict):
                        for fk, fv in v.items():
                            if isinstance(fv, (int, float)):
                                assert abs(float(fv) - 1.0) < 1e-6, f"{p.name}: {k}.{fk}={fv}"
                    if path_b1 and k == "MaxContinuousZoomFactorForDepthDataDelivery" and isinstance(v, (int, float)):
                        assert float(v) <= 1.0 + 1e-6, f"{p.name}: {k}={v}"
                    audit(v, child_path)
            elif isinstance(o, list):
                for idx, item in enumerate(o):
                    audit(item, f"{cur_path}[{idx}]")
        audit(doc)

    print(
        f"mkcameraresources: staged {count} V53 plists to {output} "
        f"(raw={total_raw:,} B, zlib={total_zlib:,} B, path_b1_overrides={len(b1_hits)})"
    )
    return count, total_raw, total_zlib


def _to_spec(fmt: dict):
    sw = int(fmt.get("SensorWidth", fmt.get("Width", 0)))
    sh = int(fmt.get("SensorHeight", fmt.get("Height", 0)))
    if sw <= 0 or sh <= 0:
        return None
    binned = 1 if fmt.get("Binned", fmt.get("VideoIsBinned", False)) else 0
    hdr = int(fmt.get("SensorHDRMode", fmt.get("HDR", 0)) or 0)
    has_fes = (
        bool(fmt.get("FES", False))
        or ("FESWidth" in fmt and "FESHeight" in fmt)
        or ("FrontEndScalerOutputWidth" in fmt and "FrontEndScalerOutputHeight" in fmt)
    )
    if "FES" in fmt and fmt["FES"] is False:
        has_fes = False
    fes = 1 if has_fes else 0
    fes_w = int(fmt.get("FESWidth", fmt.get("FrontEndScalerOutputWidth", 0))) if fes else 0
    fes_h = int(fmt.get("FESHeight", fmt.get("FrontEndScalerOutputHeight", 0))) if fes else 0
    max_fps = int(fmt.get("MaxFrameRate", fmt.get("VideoMaxFrameRate", 0)) or 0)
    sifr = 1 if fmt.get("SIFREnabled", fmt.get("SIFR", False)) else 0
    sifr_bin = int(fmt.get("SIFRBinningFactor", 0) or 0) if sifr else 0
    quadra = int(fmt.get("QuadraBinningFactor", 0) or 0)
    midframe = 1 if fmt.get("OptimizedForMidFrameSynchronization", False) else 0
    return (sw, sh, binned, hdr, fes, fes_w, fes_h, max_fps, sifr, sifr_bin, quadra, midframe)


def _extract_all_specs(fsf_dicts):
    specs, seen = [], set()
    def add(d, tag):
        sp = _to_spec(d)
        if sp is not None and sp not in seen:
            seen.add(sp)
            specs.append((tag, sp))
    for fsf in fsf_dicts:
        if not isinstance(fsf, dict):
            continue
        for name, d in fsf.items():
            if not isinstance(d, dict):
                continue
            base = {k: v for k, v in d.items() if k not in COMPANION_KEYS}
            add(base, name)
            if isinstance(d.get("ActionCameraCompanionFormat"), dict):
                add({**base, **d["ActionCameraCompanionFormat"]}, f"{name}.ActionCam")
            if isinstance(d.get("FESCompanionFormats"), list):
                for idx, c in enumerate(d["FESCompanionFormats"]):
                    if isinstance(c, dict):
                        add({**base, "FES": True, **c}, f"{name}.FES[{idx}]")
            if isinstance(d.get("FullBinSIFRCompanionFormat"), dict):
                add({**base, "SIFREnabled": True, "SIFRBinningFactor": 1, **d["FullBinSIFRCompanionFormat"]}, f"{name}.FullBinSIFR")
            if isinstance(d.get("MidFrameSynchronizationOptimizedCompanionFormat"), dict):
                add({**base, "OptimizedForMidFrameSynchronization": True, **d["MidFrameSynchronizationOptimizedCompanionFormat"]}, f"{name}.MidFrameSync")
            if isinstance(d.get("UltraHighResCompanionFormat"), dict):
                add(d["UltraHighResCompanionFormat"], f"{name}.UltraHighRes")
    return specs


def emit_formats_inc(v53_dir: Path, out_inc: Path):
    av = plistlib.loads((v53_dir / "AVCaptureSession.plist").read_bytes())
    by_name = {
        dev.get("uniqueName"): dev
        for dev in av["AVCaptureDevices"]
        if isinstance(dev, dict) and dev.get("uniqueName")
    }
    back_dev = av["AVCaptureDevices"][0]
    back_fsf = back_dev["MultiStream"]["FigCaptureStreamFormats"]
    v53_back = _extract_all_specs([back_fsf])

    def _merge_fsf(base_fsf: dict, ov_fsf: dict) -> dict:
        merged = {k: dict(v) for k, v in base_fsf.items() if isinstance(v, dict)}
        for k, v in ov_fsf.items():
            if not isinstance(v, dict):
                continue
            if k in merged:
                merged[k] = {**merged[k], **v}
            else:
                merged[k] = dict(v)
        return merged

    back_sw_fsfs = []
    uw_dev = by_name.get("Back Ultra Wide Camera")
    if uw_dev is not None and "MultiStream" in uw_dev and "FigCaptureStreamFormats" in uw_dev["MultiStream"]:
        base_name = uw_dev.get("baseCaptureDeviceUniqueName")
        base_dev = by_name.get(base_name) if base_name else back_dev
        base_m = base_dev.get("MultiStream", {}).get("FigCaptureStreamFormats", {}) if isinstance(base_dev, dict) else {}
        back_sw_fsfs.append(_merge_fsf(base_m, uw_dev["MultiStream"]["FigCaptureStreamFormats"]))
    v53_back_sw = _extract_all_specs(back_sw_fsfs)

    fuw = plistlib.loads((v53_dir / "FrontUltraWideCamera-DeviceInfoBase.plist").read_bytes())
    fvc = plistlib.loads((v53_dir / "FrontVirtualCamera-DeviceInfoBase.plist").read_bytes())
    front_fsfs = [fuw["MultiStream"]["FigCaptureStreamFormats"], fvc["MultiStream"]["FigCaptureStreamFormats"]]
    for dev in av["AVCaptureDevices"]:
        if isinstance(dev, dict) and dev.get("uniqueName") in ("Front Ultra Wide Camera", "Front Virtual Camera"):
            if "MultiStream" in dev and "FigCaptureStreamFormats" in dev["MultiStream"]:
                front_fsfs.append(dev["MultiStream"]["FigCaptureStreamFormats"])
    v53_front = _extract_all_specs(front_fsfs)

    def fmt_rows(rows):
        return "\n".join(
            f"\t{{ {sp[0]:4d}, {sp[1]:4d}, {sp[2]}, {sp[3]}, {sp[4]}, {sp[5]:4d}, {sp[6]:4d}, {sp[7]:3d}, {sp[8]}, {sp[9]}, {sp[10]}, {sp[11]} }}, /* {tag} */"
            for tag, sp in rows
        )

    max_list = max(len(v53_back), len(v53_front), len(v53_back_sw)) + 8
    src = f"""/*
 * iOS 26 (23G90 / V53 / iPhone18,1) FigCaptureStream format descriptors and SupportedOutputs builders.
 * Generated by scripts/userland/mkcameraresources.py from 23G90__iPhone18,1 CMCapture.framework/V53/*.plist.
 *
 * V53 DefaultSensorIDs (verified in V53/CameraSetup.plist):
 *   PortTypeBack           = "0x0903"
 *   PortTypeFrontSuperWide = "0x0914"
 *   PortTypeBackSuperWide  = "0x0972"
 *
 * NX789J (SM8750) Hardware Sensors:
 *   Back Wide       (Sensor 1): OV50E40 @ CSIPHY2 3-trio C-PHY mode 7 (1920x1080 RAW10, stride=2400, CFA=BGGR) + DW9784 VCM AF
 *   Front UDC       (Sensor 2): OV16A1Q @ CSIPHY3 4-lane D-PHY mode 1 (2304x1728 RAW10, stride=2880, CFA=GBRG)
 *   Back Ultra-Wide (Sensor 3): OV50D40 @ CSIPHY1 4-lane D-PHY mode 1 (3840x2160 RAW10, stride=4800, CFA=BGGR)
 */

#define PF_420F         0x34323066      /* '420f' */
#define PF_420V         0x34323076      /* '420v' */
#define PF_X420         0x78343230      /* 'x420' */
#define PF_X422         0x78343232      /* 'x422' */
#define PF_XF20         0x78663230      /* 'xf20' */
#define PF_BGRA         0x42475241      /* 'BGRA' */
#define PF_L008         0x4c303038      /* 'L008' */

#define V53_BACK_SENSOR_ID      "0x0903"
#define V53_FRONT_SW_SENSOR_ID  "0x0914"
#define V53_BACK_SW_SENSOR_ID   "0x0972"

struct ios26_stream_format_spec {{
\tuint16_t        sensor_w, sensor_h;
\tuint8_t         binned, hdr, fes;
\tuint16_t        fes_w, fes_h;
\tuint16_t        max_fps;
\tuint8_t         sifr, sifr_bin, quadra, midframe;
}};

/* V53/AVCaptureSession.plist AVCaptureDevices[0] ("Back Camera", PortTypeBack, {len(v53_back)} unique primary+companion specs) */
static const struct ios26_stream_format_spec v53_back_specs[] = {{
{fmt_rows(v53_back)}
}};

/* V53/FrontUltraWideCamera-DeviceInfoBase.plist + FrontVirtualCamera-DeviceInfoBase.plist ({len(v53_front)} specs) */
static const struct ios26_stream_format_spec v53_front_specs[] = {{
{fmt_rows(v53_front)}
}};

/* V53/AVCaptureSession.plist AVCaptureDevices[2] ("Back Ultra Wide Camera", PortTypeBackSuperWide, {len(v53_back_sw)} specs) */
static const struct ios26_stream_format_spec v53_back_sw_specs[] = {{
{fmt_rows(v53_back_sw)}
}};

static CFDictionaryRef
output_info(int width, int height, double max_fps, bool include_bgra)
{{
\tCFMutableDictionaryRef o = (CFMutableDictionaryRef)new_dict();
\tCFNumberRef pf[6] = {{
\t\tnumber_i(PF_420F), number_i(PF_420V),
\t\tnumber_i(PF_X420), number_i(PF_X422),
\t\tnumber_i(PF_XF20), number_i(PF_BGRA)
\t}};
\tCFIndex n_pf = include_bgra ? 6 : 5;
\tCFArrayRef pfs = CFArrayCreate(NULL, (const void **)pf, n_pf, &kCFTypeArrayCallBacks);

\tfor (int i = 0; i < 6; i++) {{
\t\tCFRelease(pf[i]);
\t}}
\tput(o, "SupportedPixelFormats", pfs);
\tput(o, "NativeWidth", number_i(width));
\tput(o, "NativeHeight", number_i(height));
\tput(o, "NativeWidthPostGeometricDistortionCorrection", number_i(width));
\tput(o, "NativeHeightPostGeometricDistortionCorrection", number_i(height));
\tput(o, "MaxDownscaleFactor", number_f(32));
\tput(o, "MaxScaleFactor", number_f(1));
\tput(o, "MinScaleFactor", number_f(1.0 / 32));
\tput(o, "OutputWidthAlignmentRequirement", number_i(16));
\tput(o, "MaxFrameRate", number_f(max_fps));
\tput(o, "SashimiRawPixelFormat", number_i(PF_BGRA));
\tput(o, "SushiRawPixelFormat", number_i(PF_BGRA));
\tput(o, "FocusPixelDataSupported", CFRetain(kCFBooleanFalse));
\tput(o, "GeometricDistortionCorrectionSupported", CFRetain(kCFBooleanTrue));
\treturn o;
}}

static void
populate_outputs(CFMutableDictionaryRef f, uint32_t width, uint32_t height, double fps)
{{
\tCFMutableDictionaryRef outputs = (CFMutableDictionaryRef)new_dict();

\tput(outputs, "PrimaryScaler", output_info((int)width, (int)height, fps, false));
\tput(outputs, "SecondaryScaler", output_info((int)width, (int)height, fps, false));
\tput(outputs, "IntermediateTap", output_info((int)width, (int)height, fps, false));
\tput(outputs, "StillImage", output_info((int)width, (int)height, fps, false));
\tput(outputs, "StillImageRaw", output_info((int)width, (int)height, fps, true));
\tput(f, "SupportedOutputs", outputs);
}}

static CFDictionaryRef
native_format(uint32_t sensor_w, uint32_t sensor_h, double fps, uint32_t width, uint32_t height, double field_of_view)
{{
\tCFMutableDictionaryRef f = (CFMutableDictionaryRef)new_dict();
\tCMVideoFormatDescriptionRef fd = NULL;

\tCMVideoFormatDescriptionCreate(NULL, PF_420F, (int32_t)width, (int32_t)height, NULL, &fd);
\tif (fd != NULL) {{
\t\tput(f, "FormatDescription", fd);
\t}}
\tput(f, "VideoMinFrameRate", number_f(fps));
\tput(f, "VideoMaxFrameRate", number_f(fps));
\tput(f, "VideoRawBitDepth", number_i(10));
\tput(f, "VideoMaxWidth", number_i((int)width));
\tput(f, "VideoMaxHeight", number_i((int)height));
\tput(f, "VideoFieldOfView", number_f(field_of_view));
\tput(f, "Experimental", CFRetain(kCFBooleanFalse));
\tput(f, "VideoIsBinned", CFRetain(kCFBooleanFalse));
\tput(f, "SensorHDRMode", number_i(0));
\tput(f, "SIFREnabled", CFRetain(kCFBooleanFalse));
\tput(f, "QuadraBinningFactor", number_i(0));
\tput(f, "OptimizedForMidFrameSynchronization", CFRetain(kCFBooleanFalse));
\tput(f, "SensorWidth", number_i((int)sensor_w));
\tput(f, "SensorHeight", number_i((int)sensor_h));
\tput(f, "SashimiRawPixelFormat", number_i(PF_BGRA));
\tput(f, "SushiRawPixelFormat", number_i(PF_BGRA));
\tput(f, "FocusPixelDataSupported", CFRetain(kCFBooleanFalse));
\tput(f, "SensorCropWidth", number_i((int)sensor_w));
\tput(f, "SensorCropHeight", number_i((int)sensor_h));
\tput(f, "PreGDCSensorCropWidth", number_i((int)sensor_w));
\tput(f, "PreGDCSensorCropHeight", number_i((int)sensor_h));
\tput(f, "PostGDCCropWidth", number_i((int)width));
\tput(f, "PostGDCCropHeight", number_i((int)height));
\tput(f, "GeometricDistortionCorrectedNativeWidth", number_i((int)width));
\tput(f, "GeometricDistortionCorrectedNativeHeight", number_i((int)height));
\tput(f, "FrontEndScalerOutputWidth", number_i((int)width));
\tput(f, "FrontEndScalerOutputHeight", number_i((int)height));
\tpopulate_outputs(f, width, height, fps);
\treturn f;
}}

static CFDictionaryRef
v53_stream_format(const struct ios26_stream_format_spec *sp, double field_of_view)
{{
\tCFMutableDictionaryRef f = (CFMutableDictionaryRef)new_dict();
\tCMVideoFormatDescriptionRef fd = NULL;
\tuint32_t out_w = sp->fes ? sp->fes_w : sp->sensor_w;
\tuint32_t out_h = sp->fes ? sp->fes_h : sp->sensor_h;
\tuint32_t crop_w = (sp->binned && sp->sensor_w == 2112u && sp->sensor_h == 1512u) ? 2016u : sp->sensor_w;
\tuint32_t crop_h = sp->sensor_h;
\tdouble max_fps = sp->max_fps > 0 ? (double)sp->max_fps : 60.0;

\tCMVideoFormatDescriptionCreate(NULL, PF_420F, (int32_t)out_w, (int32_t)out_h, NULL, &fd);
\tif (fd != NULL) {{
\t\tput(f, "FormatDescription", fd);
\t}}
\tput(f, "VideoMinFrameRate", number_f(1.0));
\tput(f, "VideoMaxFrameRate", number_f(max_fps));
\tput(f, "VideoRawBitDepth", number_i(10));
\tput(f, "VideoMaxWidth", number_i((int)out_w));
\tput(f, "VideoMaxHeight", number_i((int)out_h));
\tput(f, "VideoFieldOfView", number_f(field_of_view));
\tput(f, "Experimental", CFRetain(kCFBooleanFalse));
\tput(f, "SensorWidth", number_i((int)sp->sensor_w));
\tput(f, "SensorHeight", number_i((int)sp->sensor_h));
\tput(f, "VideoIsBinned", CFRetain(sp->binned ? kCFBooleanTrue : kCFBooleanFalse));
\tput(f, "SensorHDRMode", number_i(sp->hdr ? 1 : 0));
\tif (sp->fes) {{
\t\tput(f, "FrontEndScalerOutputWidth", number_i((int)sp->fes_w));
\t\tput(f, "FrontEndScalerOutputHeight", number_i((int)sp->fes_h));
\t}}
\tput(f, "QuadraBinningFactor", number_i(sp->quadra));
\tput(f, "SIFREnabled", CFRetain(sp->sifr ? kCFBooleanTrue : kCFBooleanFalse));
\tif (sp->sifr) {{
\t\tput(f, "SIFRBinningFactor", number_i(sp->sifr_bin));
\t}}
\tput(f, "OptimizedForMidFrameSynchronization", CFRetain(sp->midframe ? kCFBooleanTrue : kCFBooleanFalse));
\tput(f, "SashimiRawPixelFormat", number_i(PF_BGRA));
\tput(f, "SushiRawPixelFormat", number_i(PF_BGRA));
\tput(f, "FocusPixelDataSupported", CFRetain(kCFBooleanFalse));
\tput(f, "SensorCropWidth", number_i((int)crop_w));
\tput(f, "SensorCropHeight", number_i((int)crop_h));
\tput(f, "PreGDCSensorCropWidth", number_i((int)crop_w));
\tput(f, "PreGDCSensorCropHeight", number_i((int)crop_h));
\tput(f, "PostGDCCropWidth", number_i((int)out_w));
\tput(f, "PostGDCCropHeight", number_i((int)out_h));
\tput(f, "GeometricDistortionCorrectedNativeWidth", number_i((int)out_w));
\tput(f, "GeometricDistortionCorrectedNativeHeight", number_i((int)out_h));
\tpopulate_outputs(f, out_w, out_h, max_fps);
\treturn f;
}}

static CFArrayRef
build_v53_stream_formats(uint32_t sensor_role, uint32_t native_w, uint32_t native_h, double fps, double field_of_view)
{{
\tCFDictionaryRef list[{max_list}];
\tCFIndex nf = 0;
\tuint32_t sizes[3][2] = {{ {{ native_w, native_h }}, {{ 1920, 1080 }}, {{ 1280, 720 }} }};
\tconst struct ios26_stream_format_spec *specs = NULL;
\tsize_t nspecs = 0;

\tfor (int i = 0; i < 3; i++) {{
\t\tlist[nf++] = native_format(native_w, native_h, fps, sizes[i][0], sizes[i][1], field_of_view);
\t}}
\tif (sensor_role == 1) {{
\t\tspecs = v53_back_specs;
\t\tnspecs = sizeof(v53_back_specs) / sizeof(v53_back_specs[0]);
\t}} else if (sensor_role == 2) {{
\t\tspecs = v53_front_specs;
\t\tnspecs = sizeof(v53_front_specs) / sizeof(v53_front_specs[0]);
\t}} else if (sensor_role == 3) {{
\t\tspecs = v53_back_sw_specs;
\t\tnspecs = sizeof(v53_back_sw_specs) / sizeof(v53_back_sw_specs[0]);
\t}}
\tfor (size_t i = 0; i < nspecs && (size_t)nf < sizeof(list) / sizeof(list[0]); i++) {{
\t\tlist[nf++] = v53_stream_format(&specs[i], field_of_view);
\t}}
\tCFArrayRef arr = CFArrayCreate(NULL, (const void **)list, nf, &kCFTypeArrayCallBacks);
\tfor (CFIndex i = 0; i < nf; i++) {{
\t\tCFRelease(list[i]);
\t}}
\treturn arr;
}}
"""
    out_inc.write_text(src)
    print(f"mkcameraresources: emitted {out_inc} (Back={len(v53_back)}, Front={len(v53_front)}, BackSW={len(v53_back_sw)}, {len(src):,} B)")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", nargs="?", type=Path, default=DEFAULT_V53_SRC, help="Unpacked iOS 26 CMCapture.framework/V53")
    ap.add_argument("output", type=Path, help="Output directory for sanitized V53/*.plist")
    ap.add_argument("--no-path-b1", action="store_true", help="Keep stillImageNoiseReductionAndFusionScheme=5 (Path B2 / NRFV4)")
    ap.add_argument("--emit-formats", type=Path, default=None, help="Also emit camera_formats_v53.inc")
    args = ap.parse_args()
    stage_v53(args.source, args.output, path_b1=not args.no_path_b1)
    if args.emit_formats is not None:
        emit_formats_inc(args.output, args.emit_formats)


if __name__ == "__main__":
    main()
