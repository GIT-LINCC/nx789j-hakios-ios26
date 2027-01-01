// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Stream frame rendering, metadata attachment, contrast autofocus state machine,
 * 3-slot still RAW ring pool + decoupled delivery queues, and /dev/redwood-camera worker thread
 * (included by camera_device.c).
 */
#include <sys/sysctl.h>
#include "redwood_torch.h"
#include "camera_isp_gpu.h"
#include "camera_pdaf.h"
#include "cam3ad_client.h"

/* REDWOOD_STREAM_W6_CORE_BEGIN */
/*
 * Wave 6 + Magnifier Stepless Zoom Core (portable C11, host ASan+UBSan testable):
 * 1. cam_zoom_drag_guard: detects active 60-120 Hz zoom slider drags (e.g. Magnifier / Camera
 *    wheel), holds 2x ISZ hardware mode-switch stop/reopen for 450 ms after the last zoom move
 *    so dragging across 1.98x..2.55x never freezes preview, and bypasses invalidated CPU preview
 *    3DNR/bilateral NR for 180 ms after each move so frame render drops from ~12 ms to ~2.5 ms.
 * 2. stream_monotonic_pts_ticks: prevents 1-tick (~41 ns) micro-steps on jitter/backwards sensor
 *    timestamps by enforcing a minimum monotonic advance of max(1, nom_period_ticks / 4).
 */
#define CAM_ZOOM_DRAG_EPS        0.005f
#define CAM_ZOOM_NR_SETTLE_NS    180000000ULL
#define CAM_ZOOM_ISZ_SETTLE_NS   450000000ULL

struct cam_zoom_drag_guard {
	float    last_zoom;
	uint64_t last_change_ns;
	uint64_t drag_frames;
	uint64_t isz_blocks;
	uint64_t nr_skips;
	bool     initialized;
};

static void
cam_zoom_drag_guard_init(struct cam_zoom_drag_guard *g)
{
	if (g == NULL) {
		return;
	}
	memset(g, 0, sizeof(*g));
	g->last_zoom = 1.0f;
}

static bool
cam_zoom_drag_guard_is_isz_held(struct cam_zoom_drag_guard *g, float target_zoom,
    uint64_t now_ns, uint64_t prop_update_ns)
{
	if (g == NULL) {
		return false;
	}
	float z = (isfinite(target_zoom) && target_zoom >= 1.0f) ? target_zoom : 1.0f;
	if (prop_update_ns > now_ns) {
		prop_update_ns = now_ns;
	}
	if (prop_update_ns > g->last_change_ns) {
		g->last_change_ns = prop_update_ns;
	}
	if (g->initialized && fabsf(z - g->last_zoom) >= CAM_ZOOM_DRAG_EPS) {
		g->last_change_ns = now_ns;
		return true;
	}
	if (g->last_change_ns == 0ULL || now_ns < g->last_change_ns) {
		return false;
	}
	return (now_ns - g->last_change_ns) < CAM_ZOOM_ISZ_SETTLE_NS;
}

static void
cam_zoom_drag_guard_step(struct cam_zoom_drag_guard *g, float target_zoom,
    uint64_t now_ns, uint64_t prop_update_ns, bool *hold_isz_out, bool *skip_nr_out)
{
	if (g == NULL) {
		if (hold_isz_out != NULL) *hold_isz_out = false;
		if (skip_nr_out != NULL) *skip_nr_out = false;
		return;
	}
	float z = (isfinite(target_zoom) && target_zoom >= 1.0f) ? target_zoom : 1.0f;
	if (prop_update_ns > now_ns) {
		prop_update_ns = now_ns;
	}
	if (!g->initialized) {
		g->last_zoom = z;
		g->last_change_ns = prop_update_ns;
		g->initialized = true;
	} else {
		if (fabsf(z - g->last_zoom) >= CAM_ZOOM_DRAG_EPS) {
			g->last_zoom = z;
			g->last_change_ns = now_ns;
		}
		if (prop_update_ns > g->last_change_ns) {
			g->last_change_ns = prop_update_ns;
		}
	}
	bool skip_nr = false;
	bool hold_isz = false;
	if (g->last_change_ns != 0ULL && now_ns >= g->last_change_ns) {
		uint64_t since = now_ns - g->last_change_ns;
		skip_nr = (since < CAM_ZOOM_NR_SETTLE_NS);
		hold_isz = (since < CAM_ZOOM_ISZ_SETTLE_NS);
	}
	if (skip_nr) {
		g->drag_frames++;
		g->nr_skips++;
	}
	if (hold_isz_out != NULL) *hold_isz_out = hold_isz;
	if (skip_nr_out != NULL) *skip_nr_out = skip_nr;
}

static uint64_t
stream_monotonic_pts_ticks(uint64_t last_pts_ticks, uint64_t cand_ticks, uint64_t nom_period_ticks)
{
	if (last_pts_ticks == 0ULL) {
		return cand_ticks;
	}
	uint64_t min_step = nom_period_ticks / 4ULL;
	if (min_step < 1ULL) {
		min_step = 1ULL;
	}
	if (cand_ticks <= last_pts_ticks || (cand_ticks - last_pts_ticks) < min_step) {
		return last_pts_ticks + min_step;
	}
	return cand_ticks;
}
/* REDWOOD_STREAM_W6_CORE_END */

/* REDWOOD_STREAM_W7_INTRINSICS_BEGIN */
/*
 * Wave 7 ARKit / Measure Camera Intrinsic Matrix Core (portable C11, host ASan+UBSan testable):
 * Matches Apple CoreMedia kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix ABI:
 * 48-byte column-major simd_float3x3 / matrix_float3x3 (3 x 16-byte padded float3 columns):
 *   col[0] = { fx, 0,  0,    0 }
 *   col[1] = { 0,  fy, 0,    0 }
 *   col[2] = { ox, oy, 1.0f, 0 }
 */
struct cam_intrinsic_matrix_3x3 {
	float col[3][4];
};
_Static_assert(sizeof(struct cam_intrinsic_matrix_3x3) == 48u,
    "cam_intrinsic_matrix_3x3 must be 48 bytes (Apple matrix_float3x3)");

static bool
cam_compute_intrinsic_matrix_3x3(uint32_t width, uint32_t height, double hfov_deg,
    float zoom, struct cam_intrinsic_matrix_3x3 *out)
{
	if (out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	if (width == 0u || height == 0u) {
		return false;
	}
	if (!isfinite(hfov_deg) || hfov_deg < 10.0 || hfov_deg > 165.0) {
		hfov_deg = 69.4;
	}
	float z = (isfinite(zoom) && zoom >= 1.0f) ? zoom : 1.0f;
	if (z > 20.0f) {
		z = 20.0f;
	}
	double ref_w = (width >= height) ? (double)width : (double)height;
	double half_rad = hfov_deg * (3.14159265358979323846 / 360.0);
	double t = tan(half_rad);
	if (!isfinite(t) || t <= 1e-6) {
		return false;
	}
	float f_px = (float)(((ref_w * 0.5) / t) * (double)z);
	if (!isfinite(f_px) || f_px <= 0.0f) {
		return false;
	}
	out->col[0][0] = f_px;
	out->col[1][1] = f_px;
	out->col[2][0] = (float)width * 0.5f;
	out->col[2][1] = (float)height * 0.5f;
	out->col[2][2] = 1.0f;
	return true;
}
/* REDWOOD_STREAM_W7_INTRINSICS_END */

#ifdef __APPLE__
#include <simd/types.h>
_Static_assert(sizeof(struct cam_intrinsic_matrix_3x3) == sizeof(simd_float3x3),
    "cam_intrinsic_matrix_3x3 size must match Apple simd_float3x3");
#endif

/* REDWOOD_STREAM_W8_HDR_SLOMO_BEGIN */
/*
 * Wave 8 10-bit P010 HDR10/HLG Color-Aspect Selector & 120/240fps Slo-Mo / 4K60 Pacing Telemetry
 * (portable C11, zero heap allocations, host ASan+LSan+UBSan testable).
 */
enum cam_color_tag_mode {
	CAM_COLOR_TAG_SRGB_601_FULL = 0,
	CAM_COLOR_TAG_BT709_VIDEO   = 1,
	CAM_COLOR_TAG_BT2020_HLG    = 2,
	CAM_COLOR_TAG_BT2020_PQ     = 3,
	CAM_COLOR_TAG_BGRA_709      = 4,
	CAM_COLOR_TAG_P3_D65_FULL   = 5,
	CAM_COLOR_TAG_P3_D65_VIDEO  = 6,
};

enum cam_stream_profile_class {
	CAM_PROF_SDR_30      = 0,
	CAM_PROF_SDR_60      = 1,
	CAM_PROF_4K60_SDR    = 2,
	CAM_PROF_4K60_HLG    = 3,
	CAM_PROF_4K60_PQ     = 4,
	CAM_PROF_SLOMO_120   = 5,
	CAM_PROF_SLOMO_240   = 6,
	CAM_PROF_ARKIT_4X3_60 = 7,
};

static enum cam_color_tag_mode
cam_select_color_tag_mode(uint32_t pf, int color_space, bool hdr10_enabled)
{
	if (pf == 0x42475241u /* 'BGRA' */) {
		return CAM_COLOR_TAG_BGRA_709;
	}
	bool is_p010 = (pf == 0x78343230u /* 'x420' */ || pf == 0x78663230u /* 'xf20' */);
	if (is_p010) {
		if (color_space == 3) {
			return CAM_COLOR_TAG_BT2020_PQ;
		}
		if (color_space == 2 || hdr10_enabled) {
			return CAM_COLOR_TAG_BT2020_HLG;
		}
		if (color_space == 1) {
			return (pf == 0x78663230u /* 'xf20' */) ? CAM_COLOR_TAG_P3_D65_FULL : CAM_COLOR_TAG_P3_D65_VIDEO;
		}
		return CAM_COLOR_TAG_BT709_VIDEO;
	}
	if (pf == 0x34323076u /* '420v' */ || pf == 0x78343232u /* 'x422' */) {
		return (color_space == 1) ? CAM_COLOR_TAG_P3_D65_VIDEO : CAM_COLOR_TAG_BT709_VIDEO;
	}
	return (color_space == 1) ? CAM_COLOR_TAG_P3_D65_FULL : CAM_COLOR_TAG_SRGB_601_FULL;
}

static const char *
cam_color_tag_name(enum cam_color_tag_mode m)
{
	switch (m) {
	case CAM_COLOR_TAG_BT709_VIDEO:  return "BT709_VID";
	case CAM_COLOR_TAG_BT2020_HLG:   return "BT2020_HLG";
	case CAM_COLOR_TAG_BT2020_PQ:    return "BT2020_PQ";
	case CAM_COLOR_TAG_BGRA_709:     return "BGRA_709";
	case CAM_COLOR_TAG_P3_D65_FULL:  return "P3_FULL";
	case CAM_COLOR_TAG_P3_D65_VIDEO: return "P3_VID";
	default:                         return "BT709_FULL";
	}
}

static enum cam_stream_profile_class
cam_classify_stream_profile(uint32_t width, uint32_t height, uint32_t target_fps,
    enum cam_color_tag_mode ctag)
{
	if (target_fps >= 200u) {
		return CAM_PROF_SLOMO_240;
	}
	if (target_fps >= 100u) {
		return CAM_PROF_SLOMO_120;
	}
	if (target_fps >= 50u) {
		if (width >= 3200u || height >= 1800u) {
			if (ctag == CAM_COLOR_TAG_BT2020_PQ) return CAM_PROF_4K60_PQ;
			if (ctag == CAM_COLOR_TAG_BT2020_HLG) return CAM_PROF_4K60_HLG;
			return CAM_PROF_4K60_SDR;
		}
		if (width == 1920u && height == 1440u) {
			return CAM_PROF_ARKIT_4X3_60;
		}
		return CAM_PROF_SDR_60;
	}
	return CAM_PROF_SDR_30;
}

static const char *
cam_profile_class_name(enum cam_stream_profile_class p)
{
	switch (p) {
	case CAM_PROF_SDR_60:       return "SDR60";
	case CAM_PROF_4K60_SDR:     return "4K60_SDR";
	case CAM_PROF_4K60_HLG:     return "4K60_HLG";
	case CAM_PROF_4K60_PQ:      return "4K60_PQ";
	case CAM_PROF_SLOMO_120:    return "SLOMO_120";
	case CAM_PROF_SLOMO_240:    return "SLOMO_240";
	case CAM_PROF_ARKIT_4X3_60: return "ARKIT_4X3_60";
	default:                    return "SDR30";
	}
}

static uint32_t
cam_pacing_report_cadence(uint32_t target_fps)
{
	if (target_fps >= 200u) return 1200u; /* ~5.0 s at 240 fps */
	if (target_fps >= 100u) return 600u;  /* ~5.0 s at 120 fps */
	if (target_fps >= 50u)  return 300u;  /* ~5.0 s at 60 fps */
	return 150u;                          /* ~5.0 s at 30 fps */
}

struct cam_hfr_hdr_pacing_monitor {
	uint32_t                    width;
	uint32_t                    height;
	uint32_t                    target_fps;
	enum cam_color_tag_mode     color_tag;
	enum cam_stream_profile_class prof;
	uint64_t                    delivered_frames;
	uint64_t                    last_seq;
	uint64_t                    first_pts_ns;
	uint64_t                    last_pts_ns;
	uint64_t                    seq_drops;
	uint64_t                    max_drop_burst;
	uint64_t                    late_frames;
	uint64_t                    max_jitter_ns;
	uint64_t                    ema_jitter_ns;
	uint64_t                    pts_clamps;
	uint64_t                    pool_refusals;
	uint64_t                    hdr_tagged_frames;
	uint64_t                    intrinsics_tagged_frames;
	bool                        have_frame;
};

static void
cam_pacing_mon_init(struct cam_hfr_hdr_pacing_monitor *m, uint32_t width, uint32_t height,
    uint32_t target_fps, enum cam_color_tag_mode ctag)
{
	if (m == NULL) {
		return;
	}
	memset(m, 0, sizeof(*m));
	m->width = width;
	m->height = height;
	m->target_fps = target_fps > 0u ? target_fps : 30u;
	m->color_tag = ctag;
	m->prof = cam_classify_stream_profile(width, height, m->target_fps, ctag);
}

static void
cam_pacing_mon_step(struct cam_hfr_hdr_pacing_monitor *m, uint64_t seq, uint64_t pts_ns,
    uint64_t nom_period_ns, uint32_t width, uint32_t height, uint32_t target_fps,
    enum cam_color_tag_mode ctag, bool pts_clamped, uint64_t pool_ref_delta, bool intr_attached)
{
	if (m == NULL) {
		return;
	}
	if (width > 0u && height > 0u) {
		m->width = width;
		m->height = height;
	}
	if (target_fps > 0u) {
		m->target_fps = target_fps;
	}
	m->color_tag = ctag;
	m->prof = cam_classify_stream_profile(m->width, m->height, m->target_fps, ctag);

	if (m->have_frame) {
		if (seq > m->last_seq + 1ULL) {
			uint64_t gap = seq - m->last_seq - 1ULL;
			m->seq_drops += gap;
			if (gap > m->max_drop_burst) {
				m->max_drop_burst = gap;
			}
		}
		if (pts_ns > m->last_pts_ns && nom_period_ns > 0ULL) {
			uint64_t dt = pts_ns - m->last_pts_ns;
			uint64_t jitter = dt > nom_period_ns ? (dt - nom_period_ns) : (nom_period_ns - dt);
			if (jitter > m->max_jitter_ns) {
				m->max_jitter_ns = jitter;
			}
			m->ema_jitter_ns = (m->ema_jitter_ns == 0ULL)
			    ? jitter : ((m->ema_jitter_ns * 7ULL + jitter) / 8ULL);
			if (dt > (nom_period_ns + (nom_period_ns >> 1))) {
				m->late_frames++;
			}
		}
	} else {
		m->first_pts_ns = pts_ns;
		m->have_frame = true;
	}
	m->last_seq = seq;
	if (pts_ns > m->last_pts_ns) {
		m->last_pts_ns = pts_ns;
	}
	m->delivered_frames++;
	if (pts_clamped) {
		m->pts_clamps++;
	}
	m->pool_refusals += pool_ref_delta;
	if (ctag == CAM_COLOR_TAG_BT2020_HLG || ctag == CAM_COLOR_TAG_BT2020_PQ) {
		m->hdr_tagged_frames++;
	}
	if (intr_attached) {
		m->intrinsics_tagged_frames++;
	}
}

static double
cam_pacing_mon_eff_fps(const struct cam_hfr_hdr_pacing_monitor *m)
{
	if (m == NULL || m->delivered_frames < 2ULL || m->last_pts_ns <= m->first_pts_ns) {
		return 0.0;
	}
	double dur_s = (double)(m->last_pts_ns - m->first_pts_ns) * 1e-9;
	if (dur_s <= 1e-6) {
		return 0.0;
	}
	return (double)(m->delivered_frames - 1ULL) / dur_s;
}

static int
cam_pacing_mon_format(const struct cam_hfr_hdr_pacing_monitor *m, char *buf, size_t cap)
{
	if (m == NULL || buf == NULL || cap == 0u) {
		return 0;
	}
	double eff = cam_pacing_mon_eff_fps(m);
	return snprintf(buf, cap,
	    "hfr-hdr: prof=%s ctag=%s dim=%ux%u target=%ufps eff=%.1ffps frames=%llu "
	    "drops=%llu(burst=%llu) late=%llu jitter_max=%.2fms jitter_ema=%.2fms "
	    "pts_clamp=%llu pool_ref=%llu hdr_f=%llu intr_f=%llu",
	    cam_profile_class_name(m->prof),
	    cam_color_tag_name(m->color_tag),
	    m->width, m->height, m->target_fps, eff,
	    (unsigned long long)m->delivered_frames,
	    (unsigned long long)m->seq_drops,
	    (unsigned long long)m->max_drop_burst,
	    (unsigned long long)m->late_frames,
	    (double)m->max_jitter_ns * 1e-6,
	    (double)m->ema_jitter_ns * 1e-6,
	    (unsigned long long)m->pts_clamps,
	    (unsigned long long)m->pool_refusals,
	    (unsigned long long)m->hdr_tagged_frames,
	    (unsigned long long)m->intrinsics_tagged_frames);
}
/* REDWOOD_STREAM_W8_HDR_SLOMO_END */

/* REDWOOD_STREAM_W21_EXIF_P3_BEGIN */
/*
 * Wave 21 Display P3 Still ColorSpace Resolver & NX789J Stock Optical EXIF Metadata Calculator
 * (portable C11, zero heap allocations, host dual-compiler ASan+LSan+UBSan+TSan testable).
 * Optics verified directly from NX789J Android 15 Stock Camera EXIF & 23G90 CMCapture binary.
 */
struct cam_exif_optics {
	double  focal_length_mm;
	double  f_number;
	int32_t focal_len_35mm;
	int32_t base_iso;
	double  digital_zoom_ratio;
};

static inline int
cam_resolve_still_color_space(int stream_cs, bool explicit_set, uint32_t pf, bool force_srgb)
{
	if (force_srgb || pf == 0x42475241u /* 'BGRA' */) {
		return 0;
	}
	bool is_p010 = (pf == 0x78343230u /* 'x420' */ || pf == 0x78663230u /* 'xf20' */);
	if (is_p010 && (stream_cs == 2 || stream_cs == 3)) {
		return stream_cs;
	}
	if (stream_cs == 1 || stream_cs == 2 || stream_cs == 3) {
		return 1; /* Display P3 (P3_D65) */
	}
	if (!explicit_set) {
		return 1; /* Wide-color Display P3 default when client did not explicitly force sRGB */
	}
	return 0;
}

static inline void
cam_compute_exif_optics(uint32_t sensor, bool hw_isz_2x, float zoom, struct cam_exif_optics *out)
{
	if (out == NULL) {
		return;
	}
	double fl_mm = 5.43;
	double f_num = 1.88;
	double base_35mm = 24.0;
	int32_t base_iso = 100;
	if (sensor == 3u) {
		/* OV50D40 0.5x Ultra-Wide */
		fl_mm = 2.09;
		f_num = 2.20;
		base_35mm = 14.0;
		hw_isz_2x = false;
	} else if (sensor == 2u) {
		/* OV16A1Q Front UDC */
		fl_mm = 3.22;
		f_num = 2.00;
		base_35mm = 26.0;
		hw_isz_2x = false;
	} else if (sensor == 0u) {
		/* OV02F10 Macro */
		fl_mm = 1.69;
		f_num = 2.40;
		base_35mm = 28.0;
		hw_isz_2x = false;
	}
	double z = (isfinite(zoom) && zoom > 1.0f) ? (double)zoom : 1.0;
	if (z > 16.0) {
		z = 16.0;
	}
	double eff_z = z;
	double dzr = z;
	if (hw_isz_2x) {
		/* OV50E40 2x hardware in-sensor zoom (48mm equiv): optical-quality 2x crop */
		if (eff_z < 2.0) {
			eff_z = 2.0;
		}
		dzr = eff_z / 2.0;
		if (dzr < 1.0) {
			dzr = 1.0;
		}
	}
	long fl35 = lround(base_35mm * eff_z);
	if (fl35 < 10L) fl35 = 10L;
	if (fl35 > 600L) fl35 = 600L;

	out->focal_length_mm    = fl_mm;
	out->f_number           = f_num;
	out->focal_len_35mm     = (int32_t)fl35;
	out->base_iso           = base_iso;
	out->digital_zoom_ratio = dzr;
}

static inline int32_t
cam_compute_exif_iso(float sensor_gain, float digital_gain, int32_t base_iso)
{
	if (base_iso <= 0 || base_iso > 1600) {
		base_iso = 100;
	}
	float sg = (isfinite(sensor_gain) && sensor_gain > 0.0f) ? sensor_gain : 1.0f;
	float dg = (isfinite(digital_gain) && digital_gain >= 1.0f) ? digital_gain : 1.0f;
	if (sg > 256.0f) sg = 256.0f;
	if (dg > 16.0f) dg = 16.0f;
	long iso = lround((double)base_iso * (double)sg * (double)dg);
	if (iso < 25L) iso = 25L;
	if (iso > 102400L) iso = 102400L;
	return (int32_t)iso;
}

static inline double
cam_compute_exif_brightness_value(double exposure_time_s, double f_number, int32_t iso)
{
	if (!isfinite(exposure_time_s) || exposure_time_s <= 1e-7 ||
	    !isfinite(f_number) || f_number <= 0.1 || iso <= 0) {
		return 0.0;
	}
	/* Standard ISO 2720 / EXIF 2.32 APEX BrightnessValue: Bv = Av + Tv - Sv = log2(3.125 * N^2 / (t * ISO)) */
	double arg = (3.125 * f_number * f_number) / (exposure_time_s * (double)iso);
	if (!isfinite(arg) || arg <= 0.0) {
		return 0.0;
	}
	double bv = log2(arg);
	if (!isfinite(bv)) {
		return 0.0;
	}
	if (bv < -10.0) bv = -10.0;
	if (bv > 20.0) bv = 20.0;
	return bv;
}
/* REDWOOD_STREAM_W21_EXIF_P3_END */

/* REDWOOD_STREAM_W22_EXIF_CROP_BEGIN */
/*
 * Wave 22 23G90 StillImage Zoom/Crop & EXIF Parity (portable C11, host-testable):
 *   On iOS 26 (23G90) CMCapture:
 *     1) -[BWMultiStreamCameraSourceNode _ispAppliedZoomFactorFromSampleBufferMetadataDictionary:outputIndex:]
 *        reads kFigCaptureStreamMetadata_ZoomFactor ONLY for preview/video/intermediate-tap (outputIndex 0/1/2),
 *        and for StillImage (outputIndex 5) reads ONLY kFigCaptureStreamMetadata_NondisruptiveSwitchingFormatZoomFactor!
 *     2) Without NDSZoom on StillImage, BWMultiStreamCameraSourceNode computes remainingZoom = appliedZoomFactor / baseZoomFactor,
 *        stamps a cropped FinalCropRect, and BWStillImageScalerNode crops our already-rendered still a SECOND time AND calls
 *        _FigCaptureMetadataUtilitiesUpdateMetadataForStillImageCrop, multiplying FocalLenIn35mmFilm & DigitalZoomRatio twice
 *        (e.g. Front UDC V53 Center Stage baseline 1.5854922x -> 26*1.5855=41 -> 41*1.5855=65mm & DZR 3.1105; Rear 2x -> 4x & 96mm!).
 *     3) Stamping NondisruptiveSwitchingFormatZoomFactor ONLY on StillImage metadata (never on Preview/Video where it would
 *        multiply with MD_ZOOM!) plus normalizing Front UDC V53 1.5854922x baseline back to 1.0x native 26mm eliminates BOTH
 *        the secondary StillImage double-crop AND EXIF focal/DZR double-multiplication across 0.5x/1x/2x-ISZ/2x-digital/UDC.
 */
#define CAM_FRONT_V53_ZOOM_BASE 1.5854922f

struct cam_still_exif_plan {
	struct cam_exif_optics optics;
	float                  stream_zoom;             /* exact CMCapture ZoomFactor for StillImage NDSZoom */
	float                  exif_zoom;               /* optical/EXIF zoom (front V53 1.5855x normalized -> 1.0x) */
	float                  nds_zoom;                /* >1.001: stamp NDSZoom on StillImage ONLY; 0 = omit */
	int32_t                emit_focal_len_35mm;     /* FocalLenIn35mmFilm to stamp on StillImage */
	double                 emit_digital_zoom_ratio; /* >1.01: stamp DigitalZoomRatio; <=1.01: omit/remove */
};

static inline float
cam_exif_effective_zoom(uint32_t sensor, float stream_zoom, bool front_raw_zoom, float front_zbase)
{
	float z = (isfinite(stream_zoom) && stream_zoom >= 1.0f) ? stream_zoom : 1.0f;
	if (z > 16.0f) {
		z = 16.0f;
	}
	if (sensor == 2u && !front_raw_zoom) {
		float base = (isfinite(front_zbase) && front_zbase >= 1.0f && front_zbase <= 4.0f)
		    ? front_zbase : CAM_FRONT_V53_ZOOM_BASE;
		if (z <= base * 1.02f) {
			return 1.0f;
		}
		float eff = z / base;
		return (eff < 1.0f) ? 1.0f : eff;
	}
	return z;
}

static inline void
cam_compute_still_exif_plan(uint32_t sensor, bool hw_isz_2x, float stream_zoom,
    bool front_raw_zoom, float front_zbase, bool has_nds_zoom_key, struct cam_still_exif_plan *out)
{
	if (out == NULL) {
		return;
	}
	float sz = (isfinite(stream_zoom) && stream_zoom >= 1.0f) ? stream_zoom : 1.0f;
	if (sz > 16.0f) {
		sz = 16.0f;
	}
	float ez = cam_exif_effective_zoom(sensor, sz, front_raw_zoom, front_zbase);
	cam_compute_exif_optics(sensor, hw_isz_2x, ez, &out->optics);
	out->stream_zoom = sz;
	out->exif_zoom = ez;
	if (has_nds_zoom_key) {
		out->nds_zoom = (sz > 1.001f) ? sz : 0.0f;
		out->emit_focal_len_35mm = out->optics.focal_len_35mm;
		out->emit_digital_zoom_ratio =
		    (out->optics.digital_zoom_ratio > 1.01) ? out->optics.digital_zoom_ratio : 0.0;
	} else {
		/* Defensive fallback if CMCaptureCore lacks NDSZoom key: BWStillImageScalerNode will
		 * multiply FocalLenIn35mmFilm by sz and DigitalZoomRatio by out_w/crop_w, so pre-divide
		 * FocalLenIn35mmFilm by sz and omit DigitalZoomRatio to prevent squaring. */
		out->nds_zoom = 0.0f;
		long comp = lround((double)out->optics.focal_len_35mm / (double)sz);
		if (comp < 10L) comp = 10L;
		if (comp > 600L) comp = 600L;
		out->emit_focal_len_35mm = (int32_t)comp;
		out->emit_digital_zoom_ratio = 0.0;
	}
}
/* REDWOOD_STREAM_W22_EXIF_CROP_END */

/* REDWOOD_STREAM_W21_CAM3AD_POLICY_BEGIN */
/*
 * Wave 21 cam3ad Multi-Sensor Session Guard (portable C11, zero malloc, host TSan/ASan testable):
 * Eliminates false permanent s2/s3 tuning blacklisting when still renders (M4 / UDC dehaze /
 * UDC Stage B / M3 MFNR) temporarily hold single-threaded cam3ad beyond the 80 ms STEP_3A timeout.
 */
#define CAM3AD_W21_STILL_GRACE_NS       150000000ULL  /* 150 ms drain tail after still slot frees */
#define CAM3AD_W21_RECONNECT_HOLD_NS    3000000000ULL /* 3.0 s max hold of converged Stock 3A during reconnect */
#define CAM3AD_W21_UNAVAIL_STRIKE_LIMIT 3u            /* genuine daemon rejections before C ISP fallback */

struct cam3ad_sensor_guard {
	bool     had_active_session[4];
	uint8_t  unavail_streak[4];
	uint32_t blocked_mask;
	uint64_t last_still_busy_ns;
	uint64_t last_active_ns[4];
	uint32_t still_holds;
	uint32_t transient_skips;
};

static inline void
cam3ad_guard_init(struct cam3ad_sensor_guard *g)
{
	if (g != NULL) {
		memset(g, 0, sizeof(*g));
	}
}

static inline void
cam3ad_guard_on_sensor_switch(struct cam3ad_sensor_guard *g, uint32_t sensor)
{
	if (g == NULL || sensor >= 4u) {
		return;
	}
	g->unavail_streak[sensor] = 0u;
	g->blocked_mask &= ~(1u << sensor);
}

static inline bool
cam3ad_guard_should_hold_for_still(struct cam3ad_sensor_guard *g, uint32_t sensor,
    bool still_busy_now, uint64_t now_ns)
{
	if (g == NULL) {
		return false;
	}
	if (still_busy_now) {
		g->last_still_busy_ns = now_ns;
	}
	bool in_window = still_busy_now ||
	    (g->last_still_busy_ns != 0ULL && now_ns >= g->last_still_busy_ns &&
	     (now_ns - g->last_still_busy_ns) < CAM3AD_W21_STILL_GRACE_NS);
	if (in_window && sensor < 4u && g->had_active_session[sensor]) {
		g->still_holds++;
		return true;
	}
	return false;
}

static inline void
cam3ad_guard_on_reset_ok(struct cam3ad_sensor_guard *g, uint32_t sensor, uint64_t now_ns)
{
	if (g == NULL || sensor >= 4u) {
		return;
	}
	g->had_active_session[sensor] = true;
	g->unavail_streak[sensor] = 0u;
	g->blocked_mask &= ~(1u << sensor);
	g->last_active_ns[sensor] = now_ns;
}

static inline void
cam3ad_guard_on_step_ok(struct cam3ad_sensor_guard *g, uint32_t sensor, uint64_t now_ns)
{
	if (g == NULL || sensor >= 4u) {
		return;
	}
	g->had_active_session[sensor] = true;
	g->last_active_ns[sensor] = now_ns;
}

static inline bool
cam3ad_guard_on_reset_fail(struct cam3ad_sensor_guard *g, uint32_t sensor, bool transient_ipc)
{
	if (g == NULL || sensor >= 4u || sensor == 1u) {
		return false;
	}
	if (transient_ipc || g->had_active_session[sensor]) {
		g->transient_skips++;
		return false;
	}
	if (g->unavail_streak[sensor] < 255u) {
		g->unavail_streak[sensor]++;
	}
	if (g->unavail_streak[sensor] >= CAM3AD_W21_UNAVAIL_STRIKE_LIMIT &&
	    (g->blocked_mask & (1u << sensor)) == 0u) {
		g->blocked_mask |= (1u << sensor);
		return true;
	}
	return false;
}

static inline bool
cam3ad_guard_is_blocked(const struct cam3ad_sensor_guard *g, uint32_t sensor)
{
	return (g != NULL && sensor < 4u && (g->blocked_mask & (1u << sensor)) != 0u);
}

static inline bool
cam3ad_guard_should_preserve_3a_during_reconnect(const struct cam3ad_sensor_guard *g,
    uint32_t sensor, uint64_t now_ns)
{
	if (g == NULL || sensor >= 4u || !g->had_active_session[sensor] || g->last_active_ns[sensor] == 0ULL) {
		return false;
	}
	return (now_ns >= g->last_active_ns[sensor] &&
	    (now_ns - g->last_active_ns[sensor]) <= CAM3AD_W21_RECONNECT_HOLD_NS);
}
/* REDWOOD_STREAM_W21_CAM3AD_POLICY_END */

/* REDWOOD_STREAM_W14_LIFECYCLE_BEGIN */
/*
 * Wave 14 Stream Lifecycle, Probe Metadata Cache, Pool Reclamation & Zoom/FPS Guard Core
 * (portable C11, zero heap allocations, host dual-compiler ASan+UBSan+TSan testable).
 */
#define CAM_PROBE_CACHE_SLOTS       4u
#define CAM_PROBE_WARM_LOG_MIN_NS   300000000000ULL /* 300 s between warm create summaries */
#define CAM_ZOOM_W14_PROP_EPS       0.005f
#define CAM_ZOOM_W14_ISZ_OFF_THR    1.90f
#define CAM_FPS_W14_MAX_VALID       240.0

struct cam_probe_meta {
	uint32_t valid;
	uint32_t sensor;
	uint32_t width;
	uint32_t height;
	uint32_t stride;
	uint32_t bayer;
	uint32_t black;
	uint32_t fps_milli;
	uint32_t info_flags;
	uint16_t chip_id;
};

struct cam_probe_cache {
	struct cam_probe_meta slot[CAM_PROBE_CACHE_SLOTS];
	bool                  probed[CAM_PROBE_CACHE_SLOTS];
	bool                  torch_probed;
	bool                  torch_avail;
	uint64_t              device_creates;
	uint64_t              cold_probes;
	uint64_t              warm_hits;
	uint64_t              warm_suppressed_logs;
	uint64_t              last_warm_log_ns;
};

enum cam_create_log_action {
	CAM_CREATE_LOG_SILENT       = 0,
	CAM_CREATE_LOG_FULL         = 1,
	CAM_CREATE_LOG_WARM_SUMMARY = 2,
};

enum cam_stop_action {
	CAM_STOP_IDLE_NOOP    = 0, /* never started & zero pending state -> silent fast-exit */
	CAM_STOP_WAIT_JOINER  = 1, /* another thread owns worker join -> wait on condvar */
	CAM_STOP_JOIN_WORKER  = 2, /* caller owns single-owner pthread_join(s->worker, NULL) */
	CAM_STOP_CLEANUP_ONLY = 3, /* no worker to join, but had active/faulted/frames/flash */
};

static void
cam_probe_cache_init(struct cam_probe_cache *c)
{
	if (c == NULL) {
		return;
	}
	memset(c, 0, sizeof(*c));
}

static bool
cam_probe_cache_lookup(const struct cam_probe_cache *c, uint32_t sensor,
    struct cam_probe_meta *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (c == NULL || sensor >= CAM_PROBE_CACHE_SLOTS || !c->probed[sensor]) {
		return false;
	}
	if (out != NULL && c->slot[sensor].valid) {
		*out = c->slot[sensor];
	}
	return true;
}

static bool
cam_probe_cache_store(struct cam_probe_cache *c, uint32_t sensor,
    const struct cam_probe_meta *meta)
{
	if (c == NULL || sensor >= CAM_PROBE_CACHE_SLOTS) {
		return false;
	}
	struct cam_probe_meta next;
	memset(&next, 0, sizeof(next));
	if (meta != NULL && meta->valid) {
		next = *meta;
	}
	bool changed = !c->probed[sensor] ||
	    memcmp(&c->slot[sensor], &next, sizeof(next)) != 0;
	c->slot[sensor] = next;
	c->probed[sensor] = true;
	return changed;
}

static void
cam_probe_cache_invalidate(struct cam_probe_cache *c, uint32_t sensor)
{
	if (c == NULL || sensor >= CAM_PROBE_CACHE_SLOTS) {
		return;
	}
	memset(&c->slot[sensor], 0, sizeof(c->slot[sensor]));
	c->probed[sensor] = false;
}

static enum cam_create_log_action
cam_probe_cache_record_create(struct cam_probe_cache *c, bool any_cold,
    uint64_t now_ns, uint64_t *suppressed_out)
{
	if (suppressed_out != NULL) {
		*suppressed_out = 0ULL;
	}
	if (c == NULL) {
		return any_cold ? CAM_CREATE_LOG_FULL : CAM_CREATE_LOG_SILENT;
	}
	c->device_creates++;
	if (any_cold) {
		c->cold_probes++;
		return CAM_CREATE_LOG_FULL;
	}
	c->warm_hits++;
	bool interval_ok = (c->warm_hits == 1ULL) ||
	    (now_ns >= c->last_warm_log_ns &&
	     (now_ns - c->last_warm_log_ns) >= CAM_PROBE_WARM_LOG_MIN_NS);
	if (interval_ok) {
		if (suppressed_out != NULL) {
			*suppressed_out = c->warm_suppressed_logs;
		}
		c->warm_suppressed_logs = 0ULL;
		c->last_warm_log_ns = now_ns;
		return CAM_CREATE_LOG_WARM_SUMMARY;
	}
	c->warm_suppressed_logs++;
	return CAM_CREATE_LOG_SILENT;
}

static enum cam_stop_action
cam_life_begin_stop(int *state_io, bool worker_started, bool *worker_joining_io,
    bool has_pending_work, uint64_t *idle_teardowns_io, uint64_t *active_stops_io)
{
	if (state_io == NULL || worker_joining_io == NULL) {
		return CAM_STOP_IDLE_NOOP;
	}
	if (*worker_joining_io) {
		return CAM_STOP_WAIT_JOINER;
	}
	int prev_state = *state_io;
	if (!worker_started && prev_state == 0 /* CAM_STREAM_STOPPED */ && !has_pending_work) {
		if (idle_teardowns_io != NULL) {
			(*idle_teardowns_io)++;
		}
		return CAM_STOP_IDLE_NOOP;
	}
	*state_io = 0; /* CAM_STREAM_STOPPED */
	if (active_stops_io != NULL) {
		(*active_stops_io)++;
	}
	if (worker_started) {
		*worker_joining_io = true;
		return CAM_STOP_JOIN_WORKER;
	}
	return CAM_STOP_CLEANUP_ONLY;
}

static uint32_t
cam_pool_held_limit(uint32_t pf, uint32_t width, uint32_t height, uint32_t max_held)
{
	if (max_held == 0u) {
		return 0u;
	}
	bool is_p010 = (pf == 0x78343230u /* 'x420' */ || pf == 0x78663230u /* 'xf20' */);
	if (is_p010 || width >= 3200u || height >= 1800u) {
		return 1u;
	}
	return max_held;
}

static uint32_t
cam_pool_reclaim_slot(uint32_t held_next, uint32_t attempt, uint32_t max_held)
{
	if (max_held == 0u) {
		return 0u;
	}
	return (held_next + attempt) % max_held;
}

static bool
cam_zoom_prop_step(double raw_zoom, float max_zoom, float *clamped_out, float *anchor_io)
{
	float lim = (isfinite(max_zoom) && max_zoom >= 1.0f) ? max_zoom : 16.0f;
	double z = isfinite(raw_zoom) ? raw_zoom : 1.0;
	if (z < 1.0) z = 1.0;
	if (z > (double)lim) z = (double)lim;
	float zf = (float)z;
	if (clamped_out != NULL) {
		*clamped_out = zf;
	}
	if (anchor_io == NULL) {
		return false;
	}
	float anchor = (isfinite(*anchor_io) && *anchor_io >= 1.0f) ? *anchor_io : 1.0f;
	if (fabsf(zf - anchor) >= CAM_ZOOM_W14_PROP_EPS) {
		*anchor_io = zf;
		return true;
	}
	return false;
}

static bool
cam_zoom_should_hold_isz(uint32_t active_mode, float target_zoom, bool drag_guard_held)
{
	if (!drag_guard_held) {
		return false;
	}
	float z = (isfinite(target_zoom) && target_zoom >= 1.0f) ? target_zoom : 1.0f;
	/* Never pin hardware 2x ISZ mode (2.0x optical floor) while zooming out below 1.90x:
	 * releasing immediately preserves strict magnification monotonicity down to 1.0x. */
	if (active_mode == 200u && z < CAM_ZOOM_W14_ISZ_OFF_THR) {
		return false;
	}
	return true;
}

static bool
cam_sanitize_fps_prop(double raw_fps, double *clamped_out)
{
	if (!isfinite(raw_fps) || raw_fps < 0.0) {
		return false;
	}
	double v = raw_fps > CAM_FPS_W14_MAX_VALID ? CAM_FPS_W14_MAX_VALID : raw_fps;
	if (clamped_out != NULL) {
		*clamped_out = v;
	}
	return true;
}

static uint64_t
cam_ticks_to_ns_safe(uint64_t ticks, uint32_t numer, uint32_t denom)
{
	if (denom == 0u || numer == denom) {
		return ticks;
	}
	uint64_t q = ticks / (uint64_t)denom;
	uint64_t r = ticks % (uint64_t)denom;
	return q * (uint64_t)numer + (r * (uint64_t)numer) / (uint64_t)denom;
}
/* REDWOOD_STREAM_W14_LIFECYCLE_END */

/* REDWOOD_STREAM_W15_HARDENING_BEGIN */
/*
 * Wave 15 Hot-Path TTL Flag Cache, Portrait 1080p240 Slo-Mo Routing, Global Cross-Stream
 * Monotonic PTS Floor, Bounded Transient Capture Recovery & Torch/Flash Thermal Backoff Core
 * (portable C11, zero heap allocations, host dual-compiler ASan+UBSan+TSan testable).
 */
#define CAM_TTL_DEFAULT_NS            1000000000ULL /* 1.0 s monotonic TTL (0 per-frame VFS syscalls) */
#define CAM_TTL_VAL_MASK              0x7FFFFFu     /* 23-bit unsigned payload (0..8388607) */
#define CAM_TTL_MAX_MS                ((1ULL << 40) - 1000000ULL)
#define CAM_CAP_REC_MAX_FRAME_RETRIES 3u
#define CAM_CAP_REC_MAX_REOPENS       2u
#define CAM_TORCH_BACKOFF_MAX_NS      30000000000ULL /* 30 s exponential thermal cooldown cap */

struct cam_flag_ttl_slot {
	/* bit 0: valid, bits [1..23]: 23-bit payload, bits [24..63]: 40-bit expiry ms (~34.8 yr) */
	uint64_t packed;
};

static bool
cam_flag_ttl_try_read(const struct cam_flag_ttl_slot *slot, uint64_t now_ns, uint32_t *val_out)
{
	if (slot == NULL) {
		return false;
	}
	uint64_t now_ms = now_ns / 1000000ULL;
	if (now_ms >= CAM_TTL_MAX_MS) {
		return false;
	}
	uint64_t p = __atomic_load_n(&slot->packed, __ATOMIC_ACQUIRE);
	if ((p & 1ULL) == 0ULL) {
		return false;
	}
	uint64_t exp_ms = p >> 24;
	if (now_ms >= exp_ms) {
		return false;
	}
	if (val_out != NULL) {
		*val_out = (uint32_t)((p >> 1) & (uint64_t)CAM_TTL_VAL_MASK);
	}
	return true;
}

static void
cam_flag_ttl_write(struct cam_flag_ttl_slot *slot, uint64_t now_ns, uint64_t ttl_ns, uint32_t val)
{
	if (slot == NULL || ttl_ns == 0ULL) {
		return;
	}
	uint64_t now_ms = now_ns / 1000000ULL;
	uint64_t ttl_ms = (ttl_ns + 999999ULL) / 1000000ULL;
	if (ttl_ms == 0ULL) {
		ttl_ms = 1ULL;
	}
	if (now_ms >= CAM_TTL_MAX_MS || ttl_ms > (CAM_TTL_MAX_MS - now_ms)) {
		return;
	}
	uint64_t exp_ms = now_ms + ttl_ms;
	uint64_t p = (exp_ms << 24) | (((uint64_t)(val & CAM_TTL_VAL_MASK)) << 1) | 1ULL;
	__atomic_store_n(&slot->packed, p, __ATOMIC_RELEASE);
}

static uint32_t
cam_slomo240_hw_mode(int32_t max_out_w, int32_t max_out_h)
{
	int32_t w = max_out_w > 0 ? max_out_w : 0;
	int32_t h = max_out_h > 0 ? max_out_h : 0;
	int32_t long_edge = w >= h ? w : h;
	/* Route by long edge so portrait 1080x1920@240fps selects 1080p240 (mode 240),
	 * while both landscape 1280x720 and portrait 720x1280 select 720p240 (mode 720240). */
	if (long_edge > 0 && long_edge <= 1280) {
		return 720240u;
	}
	return 240u;
}

static uint64_t
cam_pts_monotonic_global_step(uint64_t last_stream_pts, uint64_t *global_floor_io,
    uint64_t cand_ticks, uint64_t nom_period_ticks, bool *clamped_out)
{
	uint64_t min_step = (nom_period_ticks >= 4ULL) ? (nom_period_ticks / 4ULL) : 1ULL;
	uint64_t gfloor = (global_floor_io != NULL)
	    ? __atomic_load_n(global_floor_io, __ATOMIC_ACQUIRE) : 0ULL;
	uint64_t base = last_stream_pts > gfloor ? last_stream_pts : gfloor;
	uint64_t out = cand_ticks;
	bool clamped = false;
	if (base != 0ULL && out <= base) {
		out = (base <= UINT64_MAX - min_step) ? (base + min_step) : UINT64_MAX;
		clamped = true;
	}
	if (global_floor_io != NULL) {
		uint64_t cur = gfloor;
		while (out > cur) {
			if (__atomic_compare_exchange_n(global_floor_io, &cur, out, false,
			    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
				break;
			}
		}
	}
	if (clamped_out != NULL) {
		*clamped_out = clamped;
	}
	return out;
}

enum cam_capture_recovery_action {
	CAM_CAP_REC_STOP_CLEAN    = 0, /* stream stopping -> silent exit */
	CAM_CAP_REC_RETRY_FRAME   = 1, /* transient frame fault -> retry CAMIOC_CAPTURE */
	CAM_CAP_REC_REOPEN_STREAM = 2, /* retries exhausted -> bounded stop+reopen */
	CAM_CAP_REC_FATAL_ABORT   = 3, /* fatal errno or reopen budget exhausted -> fault */
};

static enum cam_capture_recovery_action
cam_capture_recovery_decide(bool stream_active, bool capture_failed, int err_code,
    uint32_t *consec_fail_io, uint32_t *reopen_cnt_io)
{
	if (!stream_active) {
		return CAM_CAP_REC_STOP_CLEAN;
	}
	if (err_code == ENODEV || err_code == ENOTSUP || err_code == EBADF || err_code == ENOMEM) {
		return CAM_CAP_REC_FATAL_ABORT;
	}
	uint32_t fails = (consec_fail_io != NULL) ? (++(*consec_fail_io)) : 1u;
	bool retryable = capture_failed ||
	    err_code == EAGAIN || err_code == EINTR || err_code == ETIMEDOUT;
	if (retryable && fails <= CAM_CAP_REC_MAX_FRAME_RETRIES) {
		return CAM_CAP_REC_RETRY_FRAME;
	}
	uint32_t reopens = (reopen_cnt_io != NULL) ? (*reopen_cnt_io) : CAM_CAP_REC_MAX_REOPENS;
	if (reopens < CAM_CAP_REC_MAX_REOPENS) {
		if (reopen_cnt_io != NULL) {
			*reopen_cnt_io = reopens + 1u;
		}
		if (consec_fail_io != NULL) {
			*consec_fail_io = 0u;
		}
		return CAM_CAP_REC_REOPEN_STREAM;
	}
	return CAM_CAP_REC_FATAL_ABORT;
}

struct cam_torch_backoff {
	uint32_t fault_streak;
	uint64_t cooldown_until_ns;
	uint64_t suppressed_on_calls;
};

static void
cam_torch_backoff_init(struct cam_torch_backoff *b)
{
	if (b != NULL) {
		memset(b, 0, sizeof(*b));
	}
}

/* OFF (want_on == false) ALWAYS bypasses backoff so LED can never stay stuck ON. */
static bool
cam_torch_backoff_allow(struct cam_torch_backoff *b, bool want_on, uint64_t now_ns)
{
	if (!want_on || b == NULL) {
		return true;
	}
	if (b->cooldown_until_ns != 0ULL && now_ns < b->cooldown_until_ns) {
		b->suppressed_on_calls++;
		return false;
	}
	return true;
}

static void
cam_torch_backoff_record_ok(struct cam_torch_backoff *b, bool was_on)
{
	if (b == NULL) {
		return;
	}
	if (was_on) {
		b->fault_streak = 0u;
		b->cooldown_until_ns = 0ULL;
	}
}

static uint64_t
cam_torch_backoff_record_fault(struct cam_torch_backoff *b, uint64_t now_ns)
{
	static const uint64_t steps_ns[4] = {
		2000000000ULL,           /* 2 s */
		5000000000ULL,           /* 5 s */
		15000000000ULL,          /* 15 s */
		CAM_TORCH_BACKOFF_MAX_NS /* 30 s */
	};
	if (b == NULL) {
		return steps_ns[0];
	}
	uint32_t idx = b->fault_streak > 3u ? 3u : b->fault_streak;
	if (b->fault_streak < UINT32_MAX) {
		b->fault_streak++;
	}
	uint64_t dur = steps_ns[idx];
	b->cooldown_until_ns = (now_ns <= UINT64_MAX - dur) ? (now_ns + dur) : UINT64_MAX;
	return dur;
}
/* REDWOOD_STREAM_W15_HARDENING_END */

/* REDWOOD_STREAM_W16_VIDEO_CORE_BEGIN */
/*
 * Wave 16 4K60 HEVC/P010 Video Pipeline Core:
 *   1. Adaptive buffer-pool backpressure controller (cam_pool_bp_ctrl): caps HFR/4K/P010 parked
 *      IOSurfaces to 1 in steady state and drops to 0-park during pool pressure so downstream
 *      Iris VPU / BWVideoCompressorNode retains 6/6 buffers without starvation.
 *   2. Long-duration 4K60 wall-clock PTS sanitizer & bounded A/V drift guard (cam_av_drift_guard):
 *      prevents single bad hardware timestamps from permanently latching the global monotonic PTS
 *      floor ahead of wall clock, and smoothly pulls back temporary lead via sub-period pacing
 *      while guaranteeing strict monotonicity (zero backwards/duplicate PTS).
 *   3. Cross-focal-length logarithmic zoom smoother (cam_zoom_smoother): 0-latency passthrough
 *      for continuous slider drags (<= 0.08 oct/frame) and smooth 4.5 oct/s ramp for discrete
 *      1x<->2x<->5x button jumps during video recording.
 *   4. DW9784 OIS active-state & EIS metadata tracker (cam_ois_tracker): 1.0 s write-fault
 *      backoff, 3-frame settle window, and exact alignment with kernel Wave 15 ois_mode (0/1/2).
 * (Portable C11, zero heap allocations, host dual-compiler ASan+UBSan+TSan testable.)
 */
#define CAM_POOL_BP_COOLDOWN_FRAMES     60u
#define CAM_AV_WALL_MAX_FUTURE_NS       10000000ULL  /* 10 ms max future hardware timestamp */
#define CAM_AV_WALL_MAX_PAST_NS         250000000ULL /* 250 ms max stale hardware timestamp */
#define CAM_AV_DRIFT_GUARD_MAX_NS       2000000LL    /* +-2.0 ms hard wall-clock lock */
#define CAM_ZOOM_SMOOTH_PASS_OCT        0.08f        /* <= ~5.7% drag step -> 0-latency passthrough */
#define CAM_ZOOM_SMOOTH_MAX_OCT_PER_SEC 4.5f         /* ~220 ms for 1x->2x discrete recording jump */
#define CAM_OIS_RETRY_COOLDOWN_NS       1000000000ULL /* 1.0 s retry backoff on OIS write fault */
#define CAM_OIS_SETTLE_FRAMES           3u

enum cam_ois_live_stat {
	CAM_OIS_STAT_OFF   = 0u,
	CAM_OIS_STAT_STILL = 1u,
	CAM_OIS_STAT_MOVIE = 2u,
};

struct cam_pool_bp_ctrl {
	uint32_t cooldown_frames;
	uint64_t bp_events;
	uint64_t refusals;
	uint64_t zero_park_frames;
};

static void
cam_pool_bp_init(struct cam_pool_bp_ctrl *bp)
{
	if (bp != NULL) {
		memset(bp, 0, sizeof(*bp));
	}
}

static void
cam_pool_bp_record(struct cam_pool_bp_ctrl *bp, bool alloc_ok, bool forced_reclaim)
{
	if (bp == NULL) {
		return;
	}
	if (!alloc_ok || forced_reclaim) {
		bp->cooldown_frames = CAM_POOL_BP_COOLDOWN_FRAMES;
		bp->bp_events++;
		if (!alloc_ok) {
			bp->refusals++;
		}
	} else if (bp->cooldown_frames > 0u) {
		bp->cooldown_frames--;
	}
}

static uint32_t
cam_pool_bp_keep_limit(struct cam_pool_bp_ctrl *bp, uint32_t pf, uint32_t width, uint32_t height,
    uint32_t target_fps, uint32_t max_held)
{
	if (max_held == 0u) {
		return 0u;
	}
	if (bp != NULL && bp->cooldown_frames > 0u) {
		bp->zero_park_frames++;
		return 0u;
	}
	bool is_p010 = (pf == 0x78343230u /* 'x420' */ || pf == 0x78663230u /* 'xf20' */);
	if (is_p010 || width >= 3200u || height >= 1800u || target_fps >= 100u) {
		return 1u;
	}
	return max_held;
}

static uint64_t
cam_pts_sanitize_wall_ticks(uint64_t raw_ticks, uint64_t now_ticks,
    uint64_t max_past_ticks, uint64_t max_future_ticks, bool *sanitized_out)
{
	bool bad = false;
	if (raw_ticks == 0ULL) {
		bad = true;
	} else if (raw_ticks > now_ticks) {
		if ((raw_ticks - now_ticks) > max_future_ticks) {
			bad = true;
		}
	} else if ((now_ticks - raw_ticks) > max_past_ticks) {
		bad = true;
	}
	if (sanitized_out != NULL) {
		*sanitized_out = bad;
	}
	return bad ? now_ticks : raw_ticks;
}

struct cam_av_drift_guard {
	int64_t  max_drift_ns;
	uint64_t frames;
	uint64_t wall_sanitizes;
	uint64_t drift_clamps;
	uint64_t soft_pullbacks;
	uint64_t max_abs_drift_ns;
	uint64_t ema_abs_drift_ns;
};

static void
cam_av_drift_guard_init(struct cam_av_drift_guard *g, int64_t max_drift_ns)
{
	if (g == NULL) {
		return;
	}
	memset(g, 0, sizeof(*g));
	g->max_drift_ns = (max_drift_ns >= 250000LL && max_drift_ns <= 10000000LL)
	    ? max_drift_ns : CAM_AV_DRIFT_GUARD_MAX_NS;
}

static uint64_t
cam_av_drift_guard_step(struct cam_av_drift_guard *g, uint64_t last_stream_pts_ns,
    uint64_t *global_floor_ns_io, uint64_t raw_pts_ns, uint64_t synced_pts_ns,
    uint64_t nom_period_ns, bool *clamped_out)
{
	int64_t max_d = (g != NULL && g->max_drift_ns > 0LL) ? g->max_drift_ns : CAM_AV_DRIFT_GUARD_MAX_NS;
	uint64_t max_du = (uint64_t)max_d;
	uint64_t nom = (nom_period_ns >= 2000000ULL && nom_period_ns <= 200000000ULL)
	    ? nom_period_ns : 16666667ULL;
	uint64_t min_step = nom / 4ULL;
	if (min_step < 1000ULL) {
		min_step = 1000ULL;
	}
	uint64_t soft_cap = (nom * 7ULL) / 8ULL;
	if (soft_cap < min_step) {
		soft_cap = min_step;
	}

	uint64_t cand = synced_pts_ns != 0ULL ? synced_pts_ns : raw_pts_ns;
	bool clamped = false;

	/* Hard wall-clock drift clamp: keep candidate inside raw_pts_ns +- max_drift_ns. */
	if (raw_pts_ns != 0ULL) {
		uint64_t hi = (raw_pts_ns <= UINT64_MAX - max_du) ? (raw_pts_ns + max_du) : UINT64_MAX;
		uint64_t lo = (raw_pts_ns > max_du) ? (raw_pts_ns - max_du) : 0ULL;
		if (cand > hi) {
			cand = hi;
			clamped = true;
			if (g != NULL) g->drift_clamps++;
		} else if (cand < lo) {
			cand = lo;
			clamped = true;
			if (g != NULL) g->drift_clamps++;
		}
	}

	uint64_t gfloor = (global_floor_ns_io != NULL)
	    ? __atomic_load_n(global_floor_ns_io, __ATOMIC_ACQUIRE) : 0ULL;
	uint64_t base = last_stream_pts_ns > gfloor ? last_stream_pts_ns : gfloor;
	uint64_t out = cand;

	if (base != 0ULL) {
		if (out <= base) {
			/* Strictly monotonic advance without runaway: advance by min_step so a temporary
			 * lead decays back onto wall clock within a few frames. */
			out = (base <= UINT64_MAX - min_step) ? (base + min_step) : UINT64_MAX;
			clamped = true;
			if (g != NULL) g->soft_pullbacks++;
		} else if (raw_pts_ns != 0ULL && base > raw_pts_ns) {
			/* Already leading wall clock (e.g. right after hot-switch): cap step to 7/8 nom
			 * so PTS gently converges back within +-2 ms without ever jumping backwards. */
			uint64_t max_out = (base <= UINT64_MAX - soft_cap) ? (base + soft_cap) : UINT64_MAX;
			if (out > max_out) {
				out = max_out;
				clamped = true;
				if (g != NULL) g->soft_pullbacks++;
			}
		}
	}

	if (global_floor_ns_io != NULL) {
		uint64_t cur = gfloor;
		while (out > cur) {
			if (__atomic_compare_exchange_n(global_floor_ns_io, &cur, out, false,
			    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
				break;
			}
		}
	}

	if (g != NULL) {
		g->frames++;
		if (raw_pts_ns != 0ULL) {
			uint64_t abs_d = (out >= raw_pts_ns) ? (out - raw_pts_ns) : (raw_pts_ns - out);
			if (abs_d > g->max_abs_drift_ns) {
				g->max_abs_drift_ns = abs_d;
			}
			g->ema_abs_drift_ns = (g->ema_abs_drift_ns == 0ULL)
			    ? abs_d : ((g->ema_abs_drift_ns * 7ULL + abs_d) / 8ULL);
		}
	}
	if (clamped_out != NULL) {
		*clamped_out = clamped;
	}
	return out;
}

struct cam_zoom_smoother {
	float    cur_zoom;
	uint64_t last_ns;
	uint64_t ramp_frames;
	bool     initialized;
};

static void
cam_zoom_smoother_init(struct cam_zoom_smoother *z)
{
	if (z != NULL) {
		memset(z, 0, sizeof(*z));
		z->cur_zoom = 1.0f;
	}
}

static float
cam_zoom_smoother_step(struct cam_zoom_smoother *z, float target_zoom, float max_zoom,
    uint64_t now_ns, bool video_recording)
{
	float lim = (isfinite(max_zoom) && max_zoom >= 1.0f) ? max_zoom : 16.0f;
	float tgt = (isfinite(target_zoom) && target_zoom >= 1.0f) ? target_zoom : 1.0f;
	if (tgt > lim) tgt = lim;
	if (z == NULL) {
		return tgt;
	}
	if (!z->initialized || !video_recording || now_ns <= z->last_ns) {
		z->cur_zoom = tgt;
		z->last_ns = now_ns;
		z->initialized = true;
		return tgt;
	}
	float cur = (isfinite(z->cur_zoom) && z->cur_zoom >= 1.0f) ? z->cur_zoom : 1.0f;
	float ratio = tgt / cur;
	if (!isfinite(ratio) || ratio <= 0.0f) {
		z->cur_zoom = tgt;
		z->last_ns = now_ns;
		return tgt;
	}
	float delta_oct = log2f(ratio);
	if (fabsf(delta_oct) <= CAM_ZOOM_SMOOTH_PASS_OCT) {
		z->cur_zoom = tgt;
		z->last_ns = now_ns;
		return tgt;
	}
	double dt_s = (double)(now_ns - z->last_ns) * 1e-9;
	if (dt_s < 0.002) dt_s = 0.002;
	if (dt_s > 0.100) dt_s = 0.100;
	float max_step = CAM_ZOOM_SMOOTH_MAX_OCT_PER_SEC * (float)dt_s;
	float step = delta_oct;
	if (step > max_step) {
		step = max_step;
		z->ramp_frames++;
	} else if (step < -max_step) {
		step = -max_step;
		z->ramp_frames++;
	}
	float next = cur * exp2f(step);
	if (!isfinite(next) || next < 1.0f) next = 1.0f;
	if (next > lim) next = lim;
	if ((delta_oct > 0.0f && next > tgt) || (delta_oct < 0.0f && next < tgt)) {
		next = tgt;
	}
	z->cur_zoom = next;
	z->last_ns = now_ns;
	return next;
}

struct cam_ois_tracker {
	int      applied_cmd;       /* -1 = unapplied, 0 = STILL, 1 = MOVIE */
	uint32_t live_stat;         /* enum cam_ois_live_stat (0=OFF, 1=STILL, 2=MOVIE) */
	uint32_t settle_rem;        /* frames remaining before reporting settled=true */
	uint64_t retry_after_ns;    /* 1.0 s fault backoff prevents 60-240 Hz ioctl storms */
	uint32_t write_ok;
	uint32_t write_fail;
};

static void
cam_ois_tracker_init(struct cam_ois_tracker *t)
{
	if (t != NULL) {
		memset(t, 0, sizeof(*t));
		t->applied_cmd = -1;
	}
}

static void
cam_ois_tracker_plan(const struct cam_ois_tracker *t, uint32_t sensor, bool video_rec,
    bool ois_movie_off, uint64_t now_ns, bool *need_write_out, uint32_t *cmd_mode_out)
{
	if (need_write_out != NULL) *need_write_out = false;
	if (cmd_mode_out != NULL) *cmd_mode_out = 0u;
	if (t == NULL || sensor != 1u) {
		return;
	}
	uint32_t want_cmd = (video_rec && !ois_movie_off) ? 1u /* MOVIE */ : 0u /* STILL */;
	if (cmd_mode_out != NULL) {
		*cmd_mode_out = want_cmd;
	}
	if ((int)want_cmd == t->applied_cmd) {
		return;
	}
	if (t->retry_after_ns != 0ULL && now_ns < t->retry_after_ns) {
		return;
	}
	if (need_write_out != NULL) {
		*need_write_out = true;
	}
}

static void
cam_ois_tracker_on_write_result(struct cam_ois_tracker *t, uint32_t cmd_mode, bool ok, uint64_t now_ns)
{
	if (t == NULL) {
		return;
	}
	if (ok) {
		t->applied_cmd = (int)cmd_mode;
		t->live_stat = (cmd_mode == 1u) ? CAM_OIS_STAT_MOVIE : CAM_OIS_STAT_STILL;
		t->settle_rem = CAM_OIS_SETTLE_FRAMES;
		t->retry_after_ns = 0ULL;
		t->write_ok++;
	} else {
		t->live_stat = CAM_OIS_STAT_OFF;
		t->settle_rem = 0u;
		t->retry_after_ns = (now_ns <= UINT64_MAX - CAM_OIS_RETRY_COOLDOWN_NS)
		    ? (now_ns + CAM_OIS_RETRY_COOLDOWN_NS) : UINT64_MAX;
		t->write_fail++;
	}
}

static void
cam_ois_tracker_on_frame(struct cam_ois_tracker *t, uint32_t *live_stat_out, bool *settled_out)
{
	if (t == NULL) {
		if (live_stat_out != NULL) *live_stat_out = CAM_OIS_STAT_OFF;
		if (settled_out != NULL) *settled_out = false;
		return;
	}
	if (t->live_stat != CAM_OIS_STAT_OFF && t->settle_rem > 0u) {
		t->settle_rem--;
	}
	if (live_stat_out != NULL) {
		*live_stat_out = t->live_stat;
	}
	if (settled_out != NULL) {
		*settled_out = (t->live_stat != CAM_OIS_STAT_OFF) && (t->settle_rem == 0u);
	}
}
/* REDWOOD_STREAM_W16_VIDEO_CORE_END */

/* REDWOOD_STREAM_W20_MULTICAM_GUARD_BEGIN */
/*
 * Wave 20 pure-C host-testable multi-cam exposure-delay alignment, cross-switch drift reset,
 * and sustained rapid-switch thermal/I2C cooldown guard.
 */
#define CAM_SWITCH_GUARD_WINDOW_NS   (10ULL * 1000000000ULL) /* 10 s sliding window */
#define CAM_SWITCH_GUARD_WINDOW_MAX  8u                      /* max rapid auto-switches / 10 s */
#define CAM_SWITCH_GUARD_COOLDOWN_NS (250ULL * 1000000ULL)   /* 250 ms thermal/I2C hysteresis */

static inline uint32_t
cam_ae_readback_frames_for_sensor(uint32_t sensor)
{
	/* Stock sensormodule exposure shadow latency: OV02F10 (s0) = N+1; OV50E40/OV16A1Q/OV50D40 = N+2 */
	return (sensor == 0u) ? 1u : 2u;
}

static inline void
cam_av_drift_guard_on_switch(struct cam_av_drift_guard *g)
{
	if (g == NULL) {
		return;
	}
	/* Reset per-segment drift window while preserving cumulative telemetry & global PTS floor */
	g->max_abs_drift_ns = 0ULL;
	g->ema_abs_drift_ns = 0ULL;
}

struct cam_multicam_switch_guard {
	uint64_t stamp_ns[CAM_SWITCH_GUARD_WINDOW_MAX];
	uint32_t head;
	uint32_t count;
	uint64_t last_switch_ns;
	uint64_t total_switches;
	uint64_t thermal_defers;
};

static inline void
cam_multicam_switch_guard_init(struct cam_multicam_switch_guard *g)
{
	if (g != NULL) {
		memset(g, 0, sizeof(*g));
	}
}

static inline bool
cam_multicam_switch_guard_allow(struct cam_multicam_switch_guard *g, uint64_t now_ns, bool urgent)
{
	if (g == NULL || urgent) {
		return true;
	}
	/* Count recent switches within 10 s sliding window */
	uint32_t recent = 0u;
	uint32_t n = (g->count < CAM_SWITCH_GUARD_WINDOW_MAX) ? g->count : CAM_SWITCH_GUARD_WINDOW_MAX;
	for (uint32_t i = 0u; i < n; i++) {
		if (now_ns >= g->stamp_ns[i] && (now_ns - g->stamp_ns[i]) <= CAM_SWITCH_GUARD_WINDOW_NS) {
			recent++;
		}
	}
	if (recent >= CAM_SWITCH_GUARD_WINDOW_MAX &&
	    g->last_switch_ns != 0ULL && now_ns >= g->last_switch_ns &&
	    (now_ns - g->last_switch_ns) < CAM_SWITCH_GUARD_COOLDOWN_NS) {
		/* Sustained rapid thrash (>8 switches/10s): pace at >=250 ms thermal/I2C settle
		 * without ever starving the user out of switching once 250 ms elapses. */
		g->thermal_defers++;
		return false;
	}
	return true;
}

static inline void
cam_multicam_switch_guard_on_switch(struct cam_multicam_switch_guard *g, uint64_t now_ns)
{
	if (g == NULL) {
		return;
	}
	g->stamp_ns[g->head] = now_ns;
	g->head = (g->head + 1u) % CAM_SWITCH_GUARD_WINDOW_MAX;
	if (g->count < CAM_SWITCH_GUARD_WINDOW_MAX) {
		g->count++;
	}
	g->last_switch_ns = now_ns;
	g->total_switches++;
}
/* REDWOOD_STREAM_W20_MULTICAM_GUARD_END */

static uint64_t g_last_delivered_pts_ns;

static uint64_t
stream_now_ns(void)
{
	static mach_timebase_info_data_t tb;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		mach_timebase_info(&tb);
		if (tb.denom == 0u) {
			tb.numer = 1u;
			tb.denom = 1u;
		}
	});
	return cam_ticks_to_ns_safe(mach_absolute_time(), tb.numer, tb.denom);
}

static uint64_t g_last_delivered_pts_ticks;
static pthread_mutex_t g_torch_backoff_lock = PTHREAD_MUTEX_INITIALIZER;
static struct cam_torch_backoff g_torch_backoff;
static bool g_torch_backoff_inited;

static bool
stream_torch_backoff_allow(bool want_on)
{
	if (!want_on) {
		return true;
	}
	uint64_t now_ns = stream_now_ns();
	pthread_mutex_lock(&g_torch_backoff_lock);
	if (!g_torch_backoff_inited) {
		cam_torch_backoff_init(&g_torch_backoff);
		g_torch_backoff_inited = true;
	}
	bool ok = cam_torch_backoff_allow(&g_torch_backoff, true, now_ns);
	pthread_mutex_unlock(&g_torch_backoff_lock);
	return ok;
}

static void
stream_torch_backoff_record_ok(bool was_on)
{
	if (!was_on) {
		return;
	}
	pthread_mutex_lock(&g_torch_backoff_lock);
	if (!g_torch_backoff_inited) {
		cam_torch_backoff_init(&g_torch_backoff);
		g_torch_backoff_inited = true;
	}
	cam_torch_backoff_record_ok(&g_torch_backoff, true);
	pthread_mutex_unlock(&g_torch_backoff_lock);
}

static uint64_t
stream_torch_backoff_record_fault(void)
{
	uint64_t now_ns = stream_now_ns();
	pthread_mutex_lock(&g_torch_backoff_lock);
	if (!g_torch_backoff_inited) {
		cam_torch_backoff_init(&g_torch_backoff);
		g_torch_backoff_inited = true;
	}
	uint64_t dur = cam_torch_backoff_record_fault(&g_torch_backoff, now_ns);
	pthread_mutex_unlock(&g_torch_backoff_lock);
	return dur;
}

static struct cam_flag_ttl_slot g_ttl_p010_eis_off;
static struct cam_flag_ttl_slot g_ttl_zsl_ring;
static struct cam_flag_ttl_slot g_ttl_pano_active;
static struct cam_flag_ttl_slot g_ttl_pdaf_off;
static struct cam_flag_ttl_slot g_ttl_night_longexp;
static struct cam_flag_ttl_slot g_ttl_photo_60fps;
static struct cam_flag_ttl_slot g_ttl_portrait_bokeh;
static struct cam_flag_ttl_slot g_ttl_front_zoom_raw;
static struct cam_flag_ttl_slot g_ttl_front_zoom_base;
static struct cam_flag_ttl_slot g_ttl_front_isp_rot;
static struct cam_flag_ttl_slot g_ttl_udc_glare_off;
static struct cam_flag_ttl_slot g_ttl_udc_glare;
static struct cam_flag_ttl_slot g_ttl_udc_dehaze;
static struct cam_flag_ttl_slot g_ttl_still_srgb;

static void
cam_stream_lens_specs(uint32_t sensor, double *focal_mm_out, double *f_number_out)
{
	struct cam_exif_optics opt;
	cam_compute_exif_optics(sensor, false, 1.0f, &opt);
	if (focal_mm_out != NULL) *focal_mm_out = opt.focal_length_mm;
	if (f_number_out != NULL) *f_number_out = opt.f_number;
}

static CFDictionaryRef
colour_attachments_for_tag(enum cam_color_tag_mode ctag)
{
	switch (ctag) {
	case CAM_COLOR_TAG_BT2020_HLG:   return colour_attachments_hlg();
	case CAM_COLOR_TAG_BT2020_PQ:    return colour_attachments_pq();
	case CAM_COLOR_TAG_P3_D65_FULL:  return colour_attachments_p3();
	case CAM_COLOR_TAG_P3_D65_VIDEO: return colour_attachments_p3_video();
	case CAM_COLOR_TAG_BT709_VIDEO:  return colour_attachments_video();
	case CAM_COLOR_TAG_BGRA_709:     return colour_attachments_bgra();
	default:                         return colour_attachments();
	}
}

static bool
stream_switch_on_cached(struct cam_flag_ttl_slot *slot, const char *env_name, const char *path)
{
	uint64_t now_ns = stream_now_ns();
	uint32_t cached = 0u;
	if (cam_flag_ttl_try_read(slot, now_ns, &cached)) {
		return cached != 0u;
	}
	bool on = rigging_switch_on(env_name, path);
	cam_flag_ttl_write(slot, now_ns, CAM_TTL_DEFAULT_NS, on ? 1u : 0u);
	return on;
}

static bool
stream_switch_default_true_cached(struct cam_flag_ttl_slot *slot, const char *env_name, const char *path)
{
	uint64_t now_ns = stream_now_ns();
	uint32_t cached = 0u;
	if (cam_flag_ttl_try_read(slot, now_ns, &cached)) {
		return cached != 0u;
	}
	char buf[16];
	const char *v = rigging_switch_value(env_name, path, buf, sizeof(buf));
	bool enabled = !(v != NULL && v[0] == '0');
	cam_flag_ttl_write(slot, now_ns, CAM_TTL_DEFAULT_NS, enabled ? 1u : 0u);
	return enabled;
}

static int
stream_switch_rot_cached(struct cam_flag_ttl_slot *slot, const char *env_name, const char *path)
{
	uint64_t now_ns = stream_now_ns();
	uint32_t cached = 0u;
	if (cam_flag_ttl_try_read(slot, now_ns, &cached)) {
		return (int)cached;
	}
	char buf[16];
	const char *rv = rigging_switch_value(env_name, path, buf, sizeof(buf));
	/* NX789J OV16A1Q physical mount is 270 deg landscape (CCW90): produces upright portrait
	 * pixels across Camera.app (BWPreviewStitcherNode rot=0 + FlipH), FaceTime TX/RX
	 * (BWPixelTransferNode 270 + VCImageRotationConverter 90 + FlipH), and 3rd-party SDKs
	 * once MiniM2Scaler kM2FlagFlipV/kM2FlagFlipH ABI bits match Apple's SymmetricTransform. */
	int rdeg = 270;
	if (rv != NULL) {
		int parsed = atoi(rv);
		if (parsed == 0 || parsed == 90 || parsed == 180 || parsed == 270) {
			rdeg = parsed;
		}
	}
	cam_flag_ttl_write(slot, now_ns, CAM_TTL_DEFAULT_NS, (uint32_t)rdeg);
	return rdeg;
}

static float
stream_switch_zbase_cached(struct cam_flag_ttl_slot *slot, const char *env_name, const char *path)
{
	uint64_t now_ns = stream_now_ns();
	uint32_t cached_ppm = 0u;
	if (cam_flag_ttl_try_read(slot, now_ns, &cached_ppm) && cached_ppm >= 1000000u && cached_ppm <= 4000000u) {
		return (float)cached_ppm * 1e-6f;
	}
	float zbase = 1.5854922f;
	char zbuf[24];
	const char *zv = rigging_switch_value(env_name, path, zbuf, sizeof(zbuf));
	if (zv != NULL) {
		float parsed = strtof(zv, NULL);
		if (isfinite(parsed) && parsed >= 1.0f && parsed <= 4.0f) {
			zbase = parsed;
		}
	}
	uint32_t ppm = (uint32_t)lroundf(zbase * 1000000.0f);
	if (ppm < 1000000u) ppm = 1000000u;
	if (ppm > 4000000u) ppm = 4000000u;
	cam_flag_ttl_write(slot, now_ns, CAM_TTL_DEFAULT_NS, ppm);
	return zbase;
}

static pthread_mutex_t g_probe_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static struct cam_probe_cache g_probe_cache;
static bool g_probe_cache_inited;

static float
stream_read_zoom_atomic(const struct stream *s)
{
	uint32_t zb = __atomic_load_n(&s->zoom_bits, __ATOMIC_ACQUIRE);
	float zf = 1.0f;
	memcpy(&zf, &zb, sizeof(zf));
	if (!isfinite(zf) || zf < 1.0f) {
		zf = 1.0f;
	} else if (zf > (float)MAX_ZOOM) {
		zf = (float)MAX_ZOOM;
	}
	return zf;
}

/*
 * ModuleInfo follows V53/CameraSetup.plist's ModuleIDSchemeVersion 1 and BWFigVideoCaptureDevice:
 *   V53 DefaultSensorIDs: PortTypeBack = 0x0903, PortTypeFrontSuperWide = 0x0914.
 */
static CFDictionaryRef
stream_module_info_build(int32_t sensor_id)
{
	CFMutableDictionaryRef m = (CFMutableDictionaryRef)new_dict();

	put(m, "sensorID", number_i32(sensor_id));
	put(m, "SensorID", number_i32(sensor_id));
	put(m, "ModuleFocusID", number_i32(1));
	put(m, "ModuleActuatorID", number_i32(1));
	put(m, "ModuleLensID", number_i32(1));
	put(m, "ModuleIntegratorID", number_i32(1));
	CFDictionaryRef imm = CFDictionaryCreateCopy(NULL, m);
	CFRelease(m);
	return imm;
}

static CFDictionaryRef
stream_module_info(const struct stream *s)
{
	static CFDictionaryRef cached_back, cached_front, cached_sw;
	static dispatch_once_t once;

	dispatch_once(&once, ^{
		cached_back = stream_module_info_build(0x0903);
		cached_front = stream_module_info_build(0x0914);
		cached_sw = stream_module_info_build(0x0972);
	});
	uint32_t sensor = s->camera->sensor;
	CFDictionaryRef pick = (sensor == 1u) ? cached_back :
	    (sensor == 3u ? cached_sw : cached_front);
	return (CFDictionaryRef)CFRetain(pick);
}

static CFDictionaryRef
stream_raw_pool_requirements(const struct stream *s)
{
	CFMutableDictionaryRef r = (CFMutableDictionaryRef)new_dict();
	int32_t w = (int32_t)s->profile.width;
	int32_t h = (int32_t)s->profile.height;

	put(r, "MinimumBufferCount", number_i32(4));
	put(r, "Width", number_i32(w));
	put(r, "Height", number_i32(h));
	put(r, "BytesPerRowAlignment", number_i32(64));
	put(r, "PlaneAlignment", number_i32(64));
	put(r, "PixelFormatType", number_i32((int32_t)PF_BGRA));
	return r;
}

static CFDictionaryRef
stream_gdc_rects(const struct stream *s)
{
	CFMutableDictionaryRef d = (CFMutableDictionaryRef)new_dict();
	int32_t def_w = (int32_t)s->profile.width;
	int32_t def_h = (int32_t)s->profile.height;

	if (s->formats != NULL && s->format_index >= 0 && s->format_index < CFArrayGetCount(s->formats)) {
		CFDictionaryRef fmt = CFArrayGetValueAtIndex(s->formats, s->format_index);
		CFNumberRef fw = fmt != NULL ? CFDictionaryGetValue(fmt, CFSTR("VideoMaxWidth")) : NULL;
		CFNumberRef fh = fmt != NULL ? CFDictionaryGetValue(fmt, CFSTR("VideoMaxHeight")) : NULL;

		if (fw != NULL && CFGetTypeID(fw) == CFNumberGetTypeID()) {
			CFNumberGetValue(fw, kCFNumberSInt32Type, &def_w);
		}
		if (fh != NULL && CFGetTypeID(fh) == CFNumberGetTypeID()) {
			CFNumberGetValue(fh, kCFNumberSInt32Type, &def_h);
		}
	}
	for (int i = 0; i < OUTPUTS; i++) {
		CFDictionaryRef oc = s->out[i].config;
		CFTypeRef cr = oc != NULL ? CFDictionaryGetValue(oc, CFSTR("CropRect")) : NULL;

		if (cr != NULL && CFGetTypeID(cr) == CFDictionaryGetTypeID()) {
			put(d, output_names[i], CFRetain(cr));
			continue;
		}
		int32_t w = def_w, h = def_h;
		CFNumberRef cw = oc != NULL ? CFDictionaryGetValue(oc, CFSTR("Width")) : NULL;
		CFNumberRef ch = oc != NULL ? CFDictionaryGetValue(oc, CFSTR("Height")) : NULL;

		if (cw != NULL && CFGetTypeID(cw) == CFNumberGetTypeID()) {
			CFNumberGetValue(cw, kCFNumberSInt32Type, &w);
		}
		if (ch != NULL && CFGetTypeID(ch) == CFNumberGetTypeID()) {
			CFNumberGetValue(ch, kCFNumberSInt32Type, &h);
		}
		CFMutableDictionaryRef r = (CFMutableDictionaryRef)new_dict();

		put(r, "X", number_f(0));
		put(r, "Y", number_f(0));
		put(r, "Width", number_f(w));
		put(r, "Height", number_f(h));
		put(d, output_names[i], r);
	}
	return d;
}

/* ---- the frames ------------------------------------------------------------------------------------- */

struct render_job {
	const struct isp *isp;
	const struct redwood_camera_frame *f;
	const uint8_t *raw;
	CVPixelBufferRef pb;
	uint32_t format, width, height, pieces;
	bool still;                     /* the photograph: every pixel of the sensor (isp_render_still_nv12) */
	enum isp_hdr_mode hdr_mode;     /* 10-bit P010 OETF & gamut mode (SDR709 / HLG / PQ) */
	uint8_t *dst_y;                 /* optional cached RAM target (avoids uncached IOSurface readback in TNR) */
	size_t dst_y_stride;
	uint8_t *dst_uv;
	size_t dst_uv_stride;
};

static void
render_piece(void *context, size_t i)
{
	struct render_job *j = context;
	uint32_t rows = (j->height + j->pieces - 1) / j->pieces, first = (uint32_t)i * rows, end = first + rows;

	first &= ~1u;
	end = i + 1 == j->pieces ? j->height : end & ~1u;
	if (j->format == PF_BGRA) {
		isp_render_bgra(j->isp, j->f, j->raw, CVPixelBufferGetBaseAddress(j->pb), CVPixelBufferGetBytesPerRow(j->pb), j->width,
		    j->height, first, end);
	} else if (!j->still && (j->format == PF_X420 || j->format == PF_XF20)) {
		isp_render_p010(j->isp, j->f, j->raw,
		    (uint16_t *)CVPixelBufferGetBaseAddressOfPlane(j->pb, 0),
		    CVPixelBufferGetBytesPerRowOfPlane(j->pb, 0),
		    (uint16_t *)CVPixelBufferGetBaseAddressOfPlane(j->pb, 1),
		    CVPixelBufferGetBytesPerRowOfPlane(j->pb, 1),
		    j->width, j->height, first, end, j->format == PF_X420, j->hdr_mode);
	} else if (j->still) {
		isp_render_still_nv12(j->isp, j->f, j->raw, CVPixelBufferGetBaseAddressOfPlane(j->pb, 0),
		    CVPixelBufferGetBytesPerRowOfPlane(j->pb, 0), CVPixelBufferGetBaseAddressOfPlane(j->pb, 1),
		    CVPixelBufferGetBytesPerRowOfPlane(j->pb, 1), j->width, j->height, first, end,
		    j->format == PF_420V || j->format == PF_X420 || j->format == PF_X422);
	} else {
		uint8_t *dy = j->dst_y != NULL ? j->dst_y : CVPixelBufferGetBaseAddressOfPlane(j->pb, 0);
		size_t dys = j->dst_y != NULL ? j->dst_y_stride : CVPixelBufferGetBytesPerRowOfPlane(j->pb, 0);
		uint8_t *duv = j->dst_uv != NULL ? j->dst_uv : CVPixelBufferGetBaseAddressOfPlane(j->pb, 1);
		size_t duvs = j->dst_uv != NULL ? j->dst_uv_stride : CVPixelBufferGetBytesPerRowOfPlane(j->pb, 1);
		isp_render_nv12(j->isp, j->f, j->raw, dy, dys, duv, duvs, j->width, j->height, first, end,
		    j->format == PF_420V || j->format == PF_X420 || j->format == PF_X422);
	}
}

static CVPixelBufferRef
output_buffer(struct output *out)
{
	CVPixelBufferPoolRef pool = NULL;
	CVPixelBufferRef pb = NULL;
	CFTypeRef value = out->config != NULL ? CFDictionaryGetValue(out->config, CFSTR("BufferPool")) : NULL;

	if (value != NULL && CFGetTypeID(value) == CVPixelBufferPoolGetTypeID()) {
		pool = (CVPixelBufferPoolRef)value;
	}
	if (pool == NULL) {
		if (!out->said_shape) {
			out->said_shape = true;
			say("%s: no pool of the graph's in the configuration: no pictures", out->name);
		}
		return NULL;
	}
	if (CVPixelBufferPoolCreatePixelBuffer(NULL, pool, &pb) != kCVReturnSuccess || pb == NULL) {
		pb = NULL;
		for (unsigned i = 0; i < HELD; i++) {
			unsigned victim = cam_pool_reclaim_slot(out->held_next, i, HELD);
			if (out->held[victim] == NULL) {
				continue;
			}
			CVPixelBufferRelease(out->held[victim]);
			out->held[victim] = NULL;
			if (!out->said_pool) {
				out->said_pool = true;
				say("%s: the graph's pool will not grow by %u: fewer pictures kept", out->name, HELD);
			}
			if (CVPixelBufferPoolCreatePixelBuffer(NULL, pool, &pb) == kCVReturnSuccess && pb != NULL) {
				break;
			}
			pb = NULL;
		}
	}
	if (pb == NULL) {
		uint64_t ref = __atomic_fetch_add(&out->refused, 1ULL, __ATOMIC_RELAXED);
		if (ref % 300ULL == 0ULL) {
			say("%s: the graph's pool has no buffer to spare (%llu frames so)", out->name,
			    (unsigned long long)(ref + 1ULL));
		}
		return NULL;
	}
	return pb;
}

static CVPixelBufferRef
output_buffer_from_pool(struct stream *s, struct output *out, CVPixelBufferPoolRef pool,
    struct cam_pool_bp_ctrl *bp)
{
	CVPixelBufferRef pb = NULL;
	bool forced_reclaim = false;

	if (pool == NULL) {
		if (!out->said_shape) {
			out->said_shape = true;
			say("%s: no pool of the graph's in the configuration: no pictures", out->name);
		}
		return NULL;
	}
	if (CVPixelBufferPoolCreatePixelBuffer(NULL, pool, &pb) != kCVReturnSuccess || pb == NULL) {
		pb = NULL;
		for (unsigned i = 0; i < HELD; i++) {
			CVPixelBufferRef drop = NULL;

			pthread_mutex_lock(&s->lock);
			unsigned victim = cam_pool_reclaim_slot(out->held_next, i, HELD);
			drop = out->held[victim];
			out->held[victim] = NULL;
			pthread_mutex_unlock(&s->lock);
			if (drop == NULL) {
				continue;
			}
			forced_reclaim = true;
			CVPixelBufferRelease(drop);
			if (!out->said_pool) {
				out->said_pool = true;
				say("%s: the graph's pool will not grow by %u: fewer pictures kept", out->name, HELD);
			}
			if (CVPixelBufferPoolCreatePixelBuffer(NULL, pool, &pb) == kCVReturnSuccess && pb != NULL) {
				break;
			}
			pb = NULL;
		}
	}
	cam_pool_bp_record(bp, pb != NULL, forced_reclaim);
	if (pb == NULL) {
		uint64_t ref = __atomic_fetch_add(&out->refused, 1ULL, __ATOMIC_RELAXED);
		if (ref % 300ULL == 0ULL) {
			say("%s: the graph's pool has no buffer to spare (%llu frames so)", out->name,
			    (unsigned long long)(ref + 1ULL));
		}
		return NULL;
	}
	return pb;
}

typedef void (^pixel_buffer_handler)(CVPixelBufferRef, CMTime);

static void
let_go(struct output *out)
{
	__atomic_store_n(&out->tnr_reset, true, __ATOMIC_RELEASE);
	for (unsigned i = 0; i < HELD; i++) {
		if (out->held[i] != NULL) {
			CVPixelBufferRelease(out->held[i]);
			out->held[i] = NULL;
		}
	}
}

static void
md_put(CFMutableDictionaryRef m, int key, CFTypeRef value)
{
	if (md_key[key] != NULL && value != NULL) {
		CFDictionarySetValue(m, md_key[key], value);
	}
	if (value != NULL) {
		CFRelease(value);
	}
}

static void
md_opt_put(CFMutableDictionaryRef m, int key, CFTypeRef value)
{
	if (key >= 0 && key < MD_OPT_KEYS && md_opt_key[key] != NULL && value != NULL) {
		CFDictionarySetValue(m, md_opt_key[key], value);
	}
	if (value != NULL) {
		CFRelease(value);
	}
}

/* the frame's metadata, as H10ISP/H16ISP's stream gives them (see md_names) */
static CFDictionaryRef
frame_metadata(const struct isp *isp, const struct redwood_camera_frame *f, CFStringRef port, float reported_zoom,
    float exif_zoom, bool hw_isz_2x, uint64_t pts_ticks, int af_status, bool af_locked, bool af_stable,
    unsigned focus_pos, int64_t focus_cmdid, uint32_t ois_live_stat, bool ois_settled)
{
	CFMutableDictionaryRef m;
	if (md_attachment == NULL) {
		return NULL;
	}
	m = (CFMutableDictionaryRef)new_dict();
	md_put(m, MD_PORT, CFRetain(port));
	md_put(m, MD_PTS, CMTimeCopyAsDictionary(CMClockMakeHostTimeFromSystemUnits(pts_ticks != 0 ? pts_ticks : f->time), NULL));
	double exp_sec = 0.0;
	if (f->exposure_lines != 0 && f->line_ns != 0) {
		exp_sec = f->exposure_lines * (double)f->line_ns / 1e9;
		md_put(m, MD_EXPOSURE, number_f(exp_sec));
	}
	float sg = 1.0f;
	if (f->gain != 0 && f->gain_unity != 0) {
		sg = (float)f->gain / (float)f->gain_unity;
		md_put(m, MD_AGC, number_i((int64_t)((double)sg * 256.0 + 0.5)));
	}
	md_put(m, MD_ISP_DGAIN, number_i((int64_t)(isp->digital * 256 + 0.5)));
	if (f->frame_lines != 0 && f->line_ns != 0) {
		md_put(m, MD_FRAME_RATE, number_f(1e9 / ((double)f->frame_lines * f->line_ns)));
	}
	/* Report the requested/smoothed stream zoom factor so BWVideoPreviewSink never sees a
	 * zoom shortfall and never applies a secondary GPU crop! NEVER set MD_OPT_NDS_ZOOM here
	 * because Preview (outputIndex 0) multiplies NDSZoom * MD_ZOOM; NDSZoom is StillImage-only. */
	float eff_zoom = (isfinite(reported_zoom) && reported_zoom >= 1.0f) ? reported_zoom : isp->zoom;
	float eff_exif_zoom = (isfinite(exif_zoom) && exif_zoom >= 1.0f) ? exif_zoom : eff_zoom;
	md_put(m, MD_ZOOM, number_f(eff_zoom));
	if (af_status >= 0) {
		md_put(m, MD_AFSTATUS, number_i(af_status));
		md_put(m, MD_AFLOCKED, CFRetain(af_locked ? kCFBooleanTrue : kCFBooleanFalse));
		md_put(m, MD_AFSTABLE, CFRetain(af_stable ? kCFBooleanTrue : kCFBooleanFalse));
		md_put(m, MD_FOCUSPOS, number_i((int64_t)focus_pos));
		if (focus_cmdid != 0) {
			md_put(m, MD_FOCUSCMDID, number_i(focus_cmdid));
		}
	}
	if (md_focus_peaks != NULL) {
		md_put(m, MD_FOCUSPEAKS, CFRetain(md_focus_peaks));
	}
	/* Wave 16: propagate closed-loop DW9784 OIS active state when CMCapture exposes standard keys */
	if (md_opt_key[MD_OPT_OIS_MODE] != NULL) {
		CFNumberRef om = number_i32((int32_t)ois_live_stat);
		if (om != NULL) {
			CFDictionarySetValue(m, md_opt_key[MD_OPT_OIS_MODE], om);
			CFRelease(om);
		}
	}
	if (md_opt_key[MD_OPT_OIS_ACTIVE] != NULL) {
		bool active = (ois_live_stat != CAM_OIS_STAT_OFF) && ois_settled;
		CFDictionarySetValue(m, md_opt_key[MD_OPT_OIS_ACTIVE],
		    active ? kCFBooleanTrue : kCFBooleanFalse);
	}
	/* Wave 21/22: populate top-level kFigCaptureStreamMetadata_* EXIF keys read by 23G90
	 * _FigCaptureMetadataUtilitiesCreateMetadataAttachments() -> BWPhotoEncoderNode -> HEIC EXIF. */
	{
		struct cam_exif_optics opt;
		cam_compute_exif_optics(f->sensor, hw_isz_2x, eff_exif_zoom, &opt);
		int32_t iso = cam_compute_exif_iso(sg, isp->digital, opt.base_iso);
		md_opt_put(m, MD_OPT_FOCAL_LENGTH, number_f(opt.focal_length_mm));
		md_opt_put(m, MD_OPT_FOCAL_LEN_35MM, number_i32(opt.focal_len_35mm));
		md_opt_put(m, MD_OPT_FNUMBER, number_f(opt.f_number));
		md_opt_put(m, MD_OPT_ISO_SPEED, number_i32(iso));
		md_opt_put(m, MD_OPT_ISO_BASE, number_i32(opt.base_iso));
		if (exp_sec > 0.0) {
			md_opt_put(m, MD_OPT_BRIGHTNESS,
			    number_f(cam_compute_exif_brightness_value(exp_sec, opt.f_number, iso)));
		}
		if (opt.digital_zoom_ratio > 1.01) {
			md_opt_put(m, MD_OPT_DIGITAL_ZOOM, number_f(opt.digital_zoom_ratio));
		}
	}
	return m;
}

struct shot_env {
	float           lux, cct;
	double          exposure_time;
	int32_t         iso;
	float           zoom;           /* optical/EXIF zoom (front V53 1.5855x normalized -> 1.0x) */
	float           stream_zoom;    /* raw CMCapture ZoomFactor for StillImage NDSZoom */
	float           front_zbase;    /* active V53 front Center Stage baseline (default 1.5854922f) */
	bool            front_raw_zoom; /* true only when REDWOOD_FRONT_ZOOM_RAW override enabled */
	bool            hw_isz_2x;
	bool            redeye, flash_lit, torch;
	int32_t         exif_orientation;
};

static struct shot_env
make_shot_env(const struct stream *s, const struct isp *isp, const struct redwood_camera_frame *f,
    float stream_zoom, bool front_raw_zoom, float front_zbase, bool hw_isz_2x)
{
	double exp_sec = (f != NULL && f->exposure_lines != 0 && f->line_ns != 0)
	    ? (f->exposure_lines * (double)f->line_ns / 1e9) : 0.0;
	float sg = (f != NULL && f->gain_unity > 0 && f->gain > 0)
	    ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
	float dg = (isp != NULL && isp->digital > 0.5f && isfinite(isp->digital)) ? isp->digital : 1.0f;
	uint32_t sensor_id = (f != NULL) ? f->sensor : (s->camera != NULL ? s->camera->sensor : 1u);
	float sz = (isfinite(stream_zoom) && stream_zoom >= 1.0f) ? stream_zoom : 1.0f;
	float ez = cam_exif_effective_zoom(sensor_id, sz, front_raw_zoom, front_zbase);
	struct cam_exif_optics opt;
	cam_compute_exif_optics(sensor_id, hw_isz_2x, ez, &opt);
	int32_t iso = cam_compute_exif_iso(sg, dg, opt.base_iso);
	return (struct shot_env){
		.lux              = s->last_lux,
		.cct              = s->last_cct,
		.exposure_time    = exp_sec,
		.iso              = iso,
		.zoom             = ez,
		.stream_zoom      = sz,
		.front_zbase      = front_zbase,
		.front_raw_zoom   = front_raw_zoom,
		.hw_isz_2x        = hw_isz_2x,
		.redeye           = s->still_redeye_wanted,
		.flash_lit        = s->flash_lit,
		.torch            = (s->torch >= 0 || s->torch_capable),
		.exif_orientation = still_exif_orientation(s),
	};
}

static CVPixelBufferRef
picture_buffer_check(struct output *out, CVPixelBufferRef pb, uint32_t *pf, uint32_t *width, uint32_t *height)
{
	if (pb == NULL) {
		return NULL;
	}
	*pf = CVPixelBufferGetPixelFormatType(pb);
	*width = (uint32_t)CVPixelBufferGetWidth(pb);
	*height = (uint32_t)CVPixelBufferGetHeight(pb);
	if (*width == 0 || *height == 0 ||
	    (*pf != PF_420F && *pf != PF_420V && *pf != PF_X420 && *pf != PF_X422 && *pf != PF_XF20 && *pf != PF_BGRA)) {
		if (out->delivered == 0 && out->said_shape == false) {
			out->said_shape = true;
			say("%s: %ux%u %c%c%c%c buffers are not for this ISP", out->name, *width, *height, *pf >> 24,
			    *pf >> 16 & 255, *pf >> 8 & 255, *pf & 255);
		}
		CVPixelBufferRelease(pb);
		return NULL;
	}
	return pb;
}

static CVPixelBufferRef
picture_buffer(struct output *out, uint32_t *pf, uint32_t *width, uint32_t *height)
{
	return picture_buffer_check(out, output_buffer(out), pf, width, height);
}

static CVPixelBufferRef
picture_buffer_from_pool(struct stream *s, struct output *out, CVPixelBufferPoolRef pool,
    struct cam_pool_bp_ctrl *bp, uint32_t *pf, uint32_t *width, uint32_t *height)
{
	return picture_buffer_check(out, output_buffer_from_pool(s, out, pool, bp), pf, width, height);
}

static uint32_t
still_render_pieces(void)
{
	int ncpu = 0;
	size_t size = sizeof(ncpu);
	unsigned half;

	if (sysctlbyname("hw.ncpu", &ncpu, &size, NULL, 0) != 0 || ncpu < 1) {
		return 2;
	}
	half = (unsigned)ncpu / 2;
	return half < 2 ? 2 : half;
}

struct preview_nr_job {
	struct isp_tnr *tnr;
	const struct isp *isp;
	const struct redwood_camera_frame *f;
	uint8_t        *y;
	size_t          y_stride;
	uint8_t        *uv;
	size_t          uv_stride;
	uint32_t        width;
	uint32_t        height;
	uint32_t        pieces;
	bool            video_range;
};

static void
preview_tnr_piece(void *context, size_t i)
{
	struct preview_nr_job *j = context;
	uint32_t rows = (j->height + j->pieces - 1u) / j->pieces;
	rows = (rows + 1u) & ~1u;
	uint32_t first = (uint32_t)i * rows;
	if (first >= j->height) {
		return;
	}
	uint32_t end = (i + 1u == j->pieces || first + rows > j->height) ? j->height : first + rows;
	isp_tnr_apply_slice(j->tnr, j->isp, j->f, j->y, j->y_stride, j->uv, j->uv_stride, first, end);
}

static void
preview_spatial_piece(void *context, size_t i)
{
	struct preview_nr_job *j = context;
	uint32_t rows = (j->height + j->pieces - 1u) / j->pieces;
	rows = (rows + 1u) & ~1u;
	uint32_t first = (uint32_t)i * rows;
	if (first >= j->height) {
		return;
	}
	uint32_t end = (i + 1u == j->pieces || first + rows > j->height) ? j->height : first + rows;
	isp_denoise_preview_slice(j->tnr, j->isp, j->f, j->y, j->y_stride, j->uv, j->uv_stride,
	    first, end, j->video_range);
}

static enum isp_hdr_mode
hdr_mode_for_color_space(int color_space, uint32_t pf)
{
	if (color_space == 2) {
		return ISP_HDR_BT2020_HLG;
	}
	if (color_space == 3) {
		return ISP_HDR_BT2020_PQ;
	}
	if (pf == PF_X420 || pf == PF_XF20) {
		return camera_hdr10_enabled() ? ISP_HDR_BT2020_HLG : ISP_HDR_SDR_709;
	}
	return ISP_HDR_SDR_709;
}

static void
preview_tnr_copy_piece(void *context, size_t i)
{
	struct preview_nr_job *j = context;
	uint32_t rows = (j->height + j->pieces - 1u) / j->pieces;
	rows = (rows + 1u) & ~1u;
	uint32_t first = (uint32_t)i * rows;
	if (first >= j->height) {
		return;
	}
	uint32_t end = (i + 1u == j->pieces || first + rows > j->height) ? j->height : first + rows;
	uint32_t w = j->width;
	for (uint32_t r = first; r < end; r++) {
		memcpy(j->y + (size_t)r * j->y_stride, j->tnr->prev_y + (size_t)r * w, w);
	}
	uint32_t ur0 = first >> 1, ur1 = (end + 1u) >> 1;
	uint32_t ch = j->height >> 1;
	if (ur1 > ch) ur1 = ch;
	for (uint32_t ur = ur0; ur < ur1; ur++) {
		memcpy(j->uv + (size_t)ur * j->uv_stride, j->tnr->prev_uv + (size_t)ur * w, w);
	}
}

#ifdef CAM3AD_CLIENT_HAS_UDC_DEHAZE
static pthread_mutex_t g_udc_rpc_lock = PTHREAD_MUTEX_INITIALIZER;
static struct cam3ad_client g_udc_rpc_client;
static bool g_udc_rpc_inited = false;
static bool g_udc_stageb_unavail = false;
#endif

static void
stream_udc_stageb_config(bool *enabled_out, bool *force_out, bool *prefer_528_out)
{
	bool enabled = true;
	bool force = false;
	bool prefer_528 = false;
	if (rigging_switch_on("REDWOOD_CAM_UDC_STAGEB_OFF", "/private/var/tmp/redwood_udc_stageb_off")) {
		enabled = false;
	} else {
		char sbuf[16];
		const char *sv = rigging_switch_value("REDWOOD_CAM_UDC_STAGEB",
		    "/private/var/tmp/redwood_udc_stageb", sbuf, sizeof(sbuf));
		if (sv != NULL) {
			if (sv[0] == '0' || strcmp(sv, "off") == 0 || strcmp(sv, "OFF") == 0) {
				enabled = false;
			} else if (strcmp(sv, "force") == 0 || strcmp(sv, "FORCE") == 0 || strcmp(sv, "always") == 0) {
				force = true;
			} else if (strcmp(sv, "528") == 0) {
				prefer_528 = true;
			}
		}
	}
	if (enabled_out != NULL) *enabled_out = enabled;
	if (force_out != NULL) *force_out = force;
	if (prefer_528_out != NULL) *prefer_528_out = prefer_528;
}

static bool
stream_udc_glare_enabled(void)
{
	if (stream_switch_on_cached(&g_ttl_udc_glare_off,
	    "REDWOOD_CAM_UDC_GLARE_OFF", "/private/var/tmp/redwood_udc_glare_off")) {
		return false;
	}
	return stream_switch_default_true_cached(&g_ttl_udc_glare,
	    "REDWOOD_CAM_UDC_GLARE", "/private/var/tmp/redwood_udc_glare");
}

static void
stream_apply_udc_dehaze(const struct isp *isp, const struct redwood_camera_frame *f,
    uint8_t *yp, size_t ys, uint8_t *cp, size_t cs,
    uint32_t width, uint32_t height, bool video_range, bool is_still,
    const struct isp_udc_gate_decision *gate_opt, const struct isp_udc_scene_metrics *metrics_opt)
{
	if (!stream_switch_default_true_cached(&g_ttl_udc_dehaze,
	    "REDWOOD_UDC_DEHAZE", "/private/var/tmp/redwood_udc_dehaze")) {
		return;
	}
	struct isp_udc_scene_metrics local_m;
	struct isp_udc_gate_decision local_g;
	const struct isp_udc_gate_decision *gate = gate_opt;
	const struct isp_udc_scene_metrics *metrics = metrics_opt;
	if (gate == NULL) {
		float gx = (f != NULL && f->gain_unity > 0u && f->gain > 0u)
		    ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
		if (isp != NULL && isfinite(isp->digital) && isp->digital > 1.0f) {
			gx *= isp->digital;
		}
		isp_udc_measure_nv12_scene(yp, ys, width, height, video_range, 100.0f * gx, &local_m);
		isp_udc_decide_pipeline(&local_m, is_still, false, false, false,
		    stream_udc_glare_enabled(), &local_g);
		metrics = &local_m;
		gate = &local_g;
	}
	bool stock_ok = false;
#ifdef CAM3AD_CLIENT_HAS_UDC_DEHAZE
	if (is_still && !rigging_switch_on("REDWOOD_UDC_DEHAZE_NEON_ONLY",
	    "/private/var/tmp/redwood_udc_dehaze_neon_only") &&
	    ys <= (size_t)UINT32_MAX && cs <= (size_t)UINT32_MAX) {
		uint32_t preset = 1u; /* Stock FULL: sat=1.00, roi_reserve=0.85, manual=0.00 */
		char pbuf[16];
		const char *pv = rigging_switch_value("REDWOOD_UDC_DEHAZE_PRESET",
		    "/private/var/tmp/redwood_udc_dehaze_preset", pbuf, sizeof(pbuf));
		bool override_preset = false;
		if (pv != NULL && pv[0] != '\0') {
			override_preset = true;
			if (pv[0] == '0') {
				preset = 0u; /* Stock LIGHT */
			} else if (pv[0] == '2') {
				preset = 2u; /* Stock FAST */
			}
		}
		const bool use_custom = (!override_preset && gate->use_custom_dehaze);
		uint32_t proc_us = 0u;
		pthread_mutex_lock(&g_udc_rpc_lock);
		if (!g_udc_rpc_inited) {
			cam3ad_client_init(&g_udc_rpc_client);
			g_udc_rpc_inited = true;
		}
		if (!cam3ad_client_is_disabled(&g_udc_rpc_client)) {
#ifdef CAM3AD_CLIENT_HAS_UDC_DEHAZE_EX
			stock_ok = cam3ad_client_udc_dehaze_nv12_ex(&g_udc_rpc_client, f->sequence,
			    yp, (uint32_t)ys, cp, (uint32_t)cs, width, height, preset,
			    use_custom, gate->dehaze_sat_max, gate->dehaze_roi_reserve,
			    gate->dehaze_manual_add, &proc_us);
#else
			stock_ok = cam3ad_client_udc_dehaze_nv12(&g_udc_rpc_client, f->sequence,
			    yp, (uint32_t)ys, cp, (uint32_t)cs, width, height, preset, &proc_us);
#endif
		}
		pthread_mutex_unlock(&g_udc_rpc_lock);
		if (stock_ok) {
			say("udc: stock libdehaze_nvx.so still ok (seq=%llu %ux%u custom=%u[%.2f/%.2f/%.2f] iso=%.0f haze=%.2f glare=%.2f %uus)",
			    (unsigned long long)f->sequence, width, height, use_custom ? 1u : 0u,
			    gate->dehaze_sat_max, gate->dehaze_roi_reserve, gate->dehaze_manual_add,
			    metrics->eff_iso, metrics->haze_index, metrics->glare_score, proc_us);
		}
	}
#else
	(void)is_still;
#endif
	if (!stock_ok) {
		isp_apply_udc_dehaze_nv12(isp, f, yp, ys, cp, cs, width, height, video_range);
	}
	if (gate->run_glare_suppress && gate->glare_strength > 0.01f) {
		struct isp_udc_glare_diag gdiag;
		isp_apply_udc_glare_suppress_nv12(yp, ys, cp, cs, width, height, video_range,
		    gate->glare_strength, &gdiag);
		if (is_still && gdiag.applied) {
			say("udc-glare: OLED bloom suppressed (seq=%llu str=%.2f cells=%u peak=%.1f mean=%.2f px=%u)",
			    (unsigned long long)f->sequence, gate->glare_strength,
			    gdiag.bright_cells, gdiag.peak_veil_sub, gdiag.mean_veil_sub, gdiag.suppressed_pixels);
		}
	}
}

struct still_m3_mf_desc {
	sp_m3_still_mode_t        mode;
	uint32_t                  num_normal;
	uint32_t                  num_short;
	float                     hdr_gain;
	float                     preview_brightness;
	float                     lux_index;
	float                     cct;
	bool                      is_night;
	bool                      hw_isz_2x;
	const sp_m3_frame_meta_t *metas;
};

struct p3_convert_job {
	uint8_t *y;
	size_t   y_stride;
	uint8_t *uv;
	size_t   uv_stride;
	uint32_t width;
	uint32_t height;
	uint32_t pieces;
	bool     video_range;
};

static void
p3_convert_piece(void *context, size_t i)
{
	struct p3_convert_job *j = context;
	uint32_t rows = (j->height + j->pieces - 1u) / j->pieces;
	rows = (rows + 1u) & ~1u;
	uint32_t first = (uint32_t)i * rows;
	if (first >= j->height) {
		return;
	}
	uint32_t end = (i + 1u == j->pieces || first + rows > j->height) ? j->height : first + rows;
	end = (end == j->height) ? j->height : (end & ~1u);
	if (end > first) {
		(void)isp_convert_nv12_srgb_to_p3_slice(j->y, j->y_stride, j->uv, j->uv_stride,
		    j->width, j->height, first, end, j->video_range);
	}
}

static void
render_picture(struct output *out, CVPixelBufferRef pb, uint32_t pf, uint32_t width, uint32_t height,
    const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, bool still,
    int color_space, bool skip_preview_nr, const uint8_t *const *burst_raws, uint32_t burst_count,
    const struct still_m3_mf_desc *m3_desc)
{
	enum isp_hdr_mode hdr_mode = hdr_mode_for_color_space(color_space, pf);
	bool direct_p010 = (!still && (pf == PF_X420 || pf == PF_XF20));
	enum isp_color_gamut target_gamut = ISP_GAMUT_SRGB;
	if (pf != PF_BGRA) {
		(void)isp_hdr_mode_for_color_space(color_space, direct_p010, &target_gamut);
	}
	/* Local copy with target output gamut wired into CPU/GPU CCM; Front UDC (s2) stays in sRGB
	 * until Stock libdehaze_nvx.so finishes, then converts NV12 sRGB -> Display P3 cleanly. */
	struct isp render_isp = *isp;
	isp_set_output_gamut(&render_isp, (f->sensor == 2u) ? ISP_GAMUT_SRGB : target_gamut);
	uint32_t eco_fll = (f->frame_lines > 0u) ? f->frame_lines : f->frame_lines_min;
	uint64_t eco_frame_ns = (eco_fll > 0u && f->line_ns > 0u)
	    ? ((uint64_t)eco_fll * (uint64_t)f->line_ns) : 33333333ULL;
	/* Wave 37 thermal governor: standard <=1440p 30fps viewfinder uses 4 workers on USER_INITIATED
	 * (staying on E-cores instead of waking all 8 cores + 4.3 GHz Prime cores 90x/sec -> 324% CPU / 75C).
	 * Keep 8 workers + USER_INTERACTIVE for 4K video (>1920w) and >=55fps HFR/Slo-Mo (<25ms period). */
	bool preview_eco = (!still && width <= 1920u && height <= 1440u && eco_frame_ns >= 25000000ULL);
	struct render_job job = {
		&render_isp, f, raw, pb, pf, width, height, preview_eco ? 4u : 8u, still && pf != PF_BGRA, hdr_mode, NULL, 0, NULL, 0
	};
	bool governed = still && !rigging_switch_on("REDWOOD_STILL_SWARM", "/private/var/tmp/redwood_still_swarm");
	uint64_t began;
	double still_y = 0, still_cb = 0, still_cr = 0;

	if (governed) {
		job.pieces = still_render_pieces();
	}
	CVPixelBufferLockBaseAddress(pb, 0);
	began = mach_absolute_time();

	bool do_preview_nr = false;
	if (!job.still && !direct_p010 && pf != PF_BGRA && out != NULL && width >= 640u && height >= 360u &&
	    (uint64_t)width * (uint64_t)height <= (uint64_t)3840u * 2160u) {
		/* HFR & active-zoom real-time frame-budget guard:
		 *   - 240fps Slo-Mo (frame <= 5.5 ms): direct fast NEON render only (no CPU 3DNR/bilateral stall)
		 *   - 120fps Slo-Mo (frame <= 9.5 ms): skip heavy CPU NR at low/mid ISO (< 3.5x gain)
		 *   - Active zoom slider drag (skip_preview_nr): 3DNR resets on every zoom change anyway;
		 *     bypassing invalidated 3DNR + bilateral NR keeps Magnifier/Camera zoom locked at ~2.5 ms/frame. */
		uint64_t f_min_ns = (f->frame_lines_min > 0u && f->line_ns > 0u) ?
		    ((uint64_t)f->frame_lines_min * (uint64_t)f->line_ns) : 33333333ULL;
		float gain_x = (f->gain_unity > 0u && f->gain > 0u) ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
		bool hfr_skip_nr = (f_min_ns <= 5500000ULL) || (f_min_ns <= 9500000ULL && gain_x < 3.5f);
		if (hfr_skip_nr || skip_preview_nr) {
			isp_tnr_reset(&out->tnr);
		} else {
			if (__atomic_exchange_n(&out->tnr_reset, false, __ATOMIC_ACQ_REL)) {
				isp_tnr_reset(&out->tnr);
			}
			if (isp_tnr_prepare(&out->tnr, isp, f, width, height)) {
				do_preview_nr = true;
				/* <=1440p renders into L2-cached heap cur_y/cur_uv; 4K zero-extra-RAM 3DNR renders
				 * directly into pb, blends into L2-cached prev_y/prev_uv, and writes final output back. */
				if (out->tnr.cur_y != NULL && out->tnr.cur_uv != NULL) {
					job.dst_y = out->tnr.cur_y;
					job.dst_y_stride = width;
					job.dst_uv = out->tnr.cur_uv;
					job.dst_uv_stride = width;
				}
			}
		}
	}

	bool used_mfnr = false;
	bool used_spectra = false;
	bool used_gpu = false;
	double gpu_ms = 0.0;
	struct isp_udc_scene_metrics udc_metrics;
	struct isp_udc_gate_decision udc_dec;
	bool has_udc_gate = false;
	uint8_t *udc_stageb_raw = NULL;
	const uint8_t *active_raw = raw;

	if (job.still && f->sensor == 2u && pf != PF_BGRA && !direct_p010 &&
	    f->width >= 64u && f->height >= 64u && f->stride >= (f->width * 5u) / 4u) {
		float gx = (f->gain_unity > 0u && f->gain > 0u)
		    ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
		float dg = (isfinite(isp->digital) && isp->digital > 1.0f) ? isp->digital : 1.0f;
		float udc_iso = 100.0f * gx * dg;
		isp_udc_measure_raw10_scene(raw, f->width, f->height, f->stride,
		    f->bayer, f->black, udc_iso, &udc_metrics);
		bool sb_en = false, sb_force = false, sb_528 = false;
		stream_udc_stageb_config(&sb_en, &sb_force, &sb_528);
		bool sb_avail = false;
#ifdef CAM3AD_CLIENT_HAS_UDC_STAGEB
		pthread_mutex_lock(&g_udc_rpc_lock);
		sb_avail = !g_udc_stageb_unavail;
		pthread_mutex_unlock(&g_udc_rpc_lock);
#endif
		isp_udc_decide_pipeline(&udc_metrics, true, sb_en, sb_force, sb_avail,
		    stream_udc_glare_enabled(), &udc_dec);
		has_udc_gate = true;
#ifdef CAM3AD_CLIENT_HAS_UDC_STAGEB
		if (udc_dec.run_stageb_raw) {
			size_t rbytes = (size_t)f->stride * (size_t)f->height;
			bool sb_ok = false;
			if (rbytes > 0u && rbytes <= CAM3AD_UDC_SHM_BYTES) {
				udc_stageb_raw = (uint8_t *)malloc(rbytes);
			}
			if (udc_stageb_raw != NULL) {
				cam3ad_udc_stageb_resp_t sb_resp;
				memset(&sb_resp, 0, sizeof(sb_resp));
				uint32_t sb_flags = sb_528 ? CAM3AD_UDC_SB_F_PREFER_528 : 0u;
				pthread_mutex_lock(&g_udc_rpc_lock);
				if (!g_udc_rpc_inited) {
					cam3ad_client_init(&g_udc_rpc_client);
					g_udc_rpc_inited = true;
				}
				if (!cam3ad_client_is_disabled(&g_udc_rpc_client)) {
					sb_ok = cam3ad_client_udc_stageb_raw10(&g_udc_rpc_client, f->sequence,
					    raw, udc_stageb_raw, f->width, f->height, f->stride,
					    f->bayer, f->black, (int32_t)lroundf(udc_iso),
					    udc_metrics.haze_index, udc_metrics.glare_score, sb_flags, &sb_resp);
					if (!sb_ok && sb_resp.status == -3) {
						/* TFLite model .so absent on device: avoid retrying on every shot */
						g_udc_stageb_unavail = true;
					}
				}
				pthread_mutex_unlock(&g_udc_rpc_lock);
				if (sb_ok) {
					active_raw = udc_stageb_raw;
					job.raw = udc_stageb_raw;
					say("udc-stageb: RAW neural denoise OK (seq=%llu iso=%.0f haze=%.2f glare=%.2f tile=%u(%ut) noise=%.2f->%.2f(+%.2fdB) %.1fms)",
					    (unsigned long long)f->sequence, udc_iso, udc_metrics.haze_index,
					    udc_metrics.glare_score, sb_resp.tile_size, sb_resp.tiles_run,
					    sb_resp.noise_before_dn, sb_resp.noise_after_dn, sb_resp.snr_gain_db,
					    (double)sb_resp.proc_us / 1000.0);
				} else {
					free(udc_stageb_raw);
					udc_stageb_raw = NULL;
				}
			}
			isp_udc_refine_post_stageb(&udc_metrics, sb_ok, &udc_dec);
		}
#endif
	}

	if (pf != PF_BGRA && !do_preview_nr && !direct_p010) {
		uint8_t *yp = CVPixelBufferGetBaseAddressOfPlane(pb, 0);
		uint8_t *cp = CVPixelBufferGetBaseAddressOfPlane(pb, 1);
		size_t ys = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
		size_t cs = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
		bool video_range = (pf == PF_420V || pf == PF_X420 || pf == PF_X422);
		if (job.still) {
			const bool still_isz_2x = (m3_desc != NULL && m3_desc->hw_isz_2x);
			if (m3_desc != NULL && m3_desc->mode != SP_M3_STILL_NONE &&
			    burst_raws != NULL && m3_desc->num_normal >= 1u &&
			    burst_count == m3_desc->num_normal + m3_desc->num_short) {
				used_mfnr = isp_spectra_render_still_m3_mf_nv12_v2(isp, f, burst_raws,
				    m3_desc->num_normal, m3_desc->num_short, m3_desc->metas,
				    m3_desc->hdr_gain, m3_desc->is_night, still_isz_2x,
				    m3_desc->preview_brightness, m3_desc->lux_index, m3_desc->cct,
				    yp, ys, cp, cs, width, height, video_range, &gpu_ms);
				used_spectra = used_mfnr;
				if (!used_spectra && !still_isz_2x && m3_desc->num_short > 0u) {
					/* M3 DeghostHDR failed: fall back to Phase N4 Bayer dual-exp HDR (normal0+short0)
					 * instead of feeding mismatched short frames into equal-exposure SPG4 MFNR. */
					used_spectra = isp_spectra_render_still_hdr_nv12(isp, f,
					    burst_raws[0], burst_raws[m3_desc->num_normal], m3_desc->hdr_gain,
					    yp, ys, cp, cs, width, height, video_range, &gpu_ms);
				}
			}
			if (!used_spectra && f->sensor == 1u && burst_raws != NULL && !still_isz_2x && burst_count >= 5u &&
			    (m3_desc == NULL || m3_desc->num_short == 0u)) {
				used_mfnr = isp_spectra_render_still_mfnr_nv12(isp, f, burst_raws, burst_count,
				    yp, ys, cp, cs, width, height, video_range, &gpu_ms);
				used_spectra = used_mfnr;
			}
			if (!used_spectra) {
				used_spectra = isp_spectra_render_still_nv12_ex(isp, f, active_raw, still_isz_2x,
				    yp, ys, cp, cs, width, height, video_range, &gpu_ms);
			}
		}
		/* Only invoke GPU Vulkan ISP for stills; preview/120fps HFR runs in still-only mode,
		 * so calling isp_gpu_render_nv12() on preview caused a 1.67s first-frame Vulkan init stall! */
		if (!used_spectra && job.still) {
			used_gpu = isp_gpu_render_nv12(&render_isp, f, active_raw, yp, ys, cp, cs, width, height,
			    video_range, job.still, &gpu_ms);
		}
	}
	if (!used_spectra && !used_gpu) {
		dispatch_qos_class_t rqos = governed ? QOS_CLASS_UTILITY
		    : (preview_eco ? QOS_CLASS_USER_INITIATED : QOS_CLASS_USER_INTERACTIVE);
		dispatch_apply_f(job.pieces, dispatch_get_global_queue(rqos, 0), &job, render_piece);
	}
	if (udc_stageb_raw != NULL) {
		free(udc_stageb_raw);
		udc_stageb_raw = NULL;
	}

	/* Motion-adaptive 3DNR + wide edge-preserving chroma/luma NR + adaptive USM for preview/video/Slo-Mo */
	if (do_preview_nr) {
		uint64_t t_after_render = mach_absolute_time();
		uint8_t *yp = CVPixelBufferGetBaseAddressOfPlane(pb, 0);
		uint8_t *cp = CVPixelBufferGetBaseAddressOfPlane(pb, 1);
		size_t ys = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
		size_t cs = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
		bool video_range = (pf == PF_420V || pf == PF_X420 || pf == PF_X422);
		uint32_t nr_pieces = preview_eco ? 4u : 8u;
		struct preview_nr_job nr_sp = {
			&out->tnr, isp, f, yp, ys, cp, cs, width, height, nr_pieces, video_range
		};
		dispatch_queue_t q = dispatch_get_global_queue(
		    preview_eco ? QOS_CLASS_USER_INITIATED : QOS_CLASS_USER_INTERACTIVE, 0);
		if (out->tnr.tnr_enabled) {
			uint8_t *in_y = out->tnr.cur_y != NULL ? out->tnr.cur_y : yp;
			size_t in_ys = out->tnr.cur_y != NULL ? (size_t)width : ys;
			uint8_t *in_uv = out->tnr.cur_uv != NULL ? out->tnr.cur_uv : cp;
			size_t in_uvs = out->tnr.cur_uv != NULL ? (size_t)width : cs;
			isp_tnr_estimate_motion(&out->tnr, isp, f, in_y, in_ys);
			struct preview_nr_job nr_tnr = {
				&out->tnr, isp, f, in_y, in_ys, in_uv, in_uvs, width, height, nr_pieces, video_range
			};
			dispatch_apply_f(nr_tnr.pieces, q, &nr_tnr, preview_tnr_piece);
			isp_tnr_commit(&out->tnr, isp, f);
		}
		uint64_t t_after_tnr = mach_absolute_time();
		/* In active >=55 fps HFR preview (e.g. OV50E40 mode 4060 daylight 60fps & 120fps Slo-Mo),
		 * temporal 3DNR already smooths noise at 0.2 ms; skip spatial bilateral to stay < 10 ms.
		 * When Auto-FPS relaxes mode 4060 VTS to 30fps indoors (cur_fll*line_ns ~ 33.3 ms),
		 * automatically re-enable spatial bilateral NR + halo-clamped USM for crisp indoor preview! */
		uint32_t cur_fll = (f->frame_lines > 0u) ? f->frame_lines : f->frame_lines_min;
		bool skip_hfr_spatial = (cur_fll > 0u && f->line_ns > 0u &&
		    (uint64_t)cur_fll * (uint64_t)f->line_ns <= 18500000ULL &&
		    out->tnr.tnr_enabled && out->tnr.prev_y != NULL && out->tnr.prev_uv != NULL);
		/* Wave 38 Thermal/Power Optimization: in 30fps preview_eco at daylight/indoor gain (<=6x, ISO<=600),
		 * motion-adaptive 3D TNR already smooths preview noise in 0.4ms; skip redundant 4-core full-frame
		 * spatial bilateral pass (-2.3ms * 4 cores) and engage spatial NR automatically above 6x (dim/night). */
		bool skip_eco_spatial = (preview_eco &&
		    out->tnr.tnr_enabled && out->tnr.prev_y != NULL && out->tnr.prev_uv != NULL &&
		    f->gain_unity > 0u && f->gain <= f->gain_unity * 6u);
		if (skip_hfr_spatial || skip_eco_spatial) {
			dispatch_apply_f(nr_sp.pieces, q, &nr_sp, preview_tnr_copy_piece);
		} else {
			dispatch_apply_f(nr_sp.pieces, q, &nr_sp, preview_spatial_piece);
		}
		uint64_t t_after_sp = mach_absolute_time();
		if (out->delivered == 0 || (out->delivered % 300u) == 0u) {
			static mach_timebase_info_data_t pnr_tb;
			if (pnr_tb.denom == 0) {
				mach_timebase_info(&pnr_tb);
			}
			double scale_ms = (double)pnr_tb.numer / (double)pnr_tb.denom / 1e6;
			say("%s: preview-nr %ux%u (raw %ux%u, tnr=%d mot=%u) render=%.1fms tnr=%.1fms spatial=%.1fms",
			    out->name, width, height, f->width, f->height, (int)out->tnr.tnr_enabled,
			    out->tnr.motion_boost_q8,
			    (double)(t_after_render - began) * scale_ms,
			    (double)(t_after_tnr - t_after_render) * scale_ms,
			    (double)(t_after_sp - t_after_tnr) * scale_ms);
		}
	}

	/* Post-ISP per-sensor & mode enhancements (before 10-bit packing & luma telemetry) */
	if (pf != PF_BGRA) {
		uint8_t *yp = CVPixelBufferGetBaseAddressOfPlane(pb, 0);
		uint8_t *cp = CVPixelBufferGetBaseAddressOfPlane(pb, 1);
		size_t ys = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
		size_t cs = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
		bool video_range = (pf == PF_420V || pf == PF_X420 || pf == PF_X422);

		/* Front UDC (OV16A1Q) v57 Stage B + Scene-Adaptive Stage A Dehaze + OLED Glare Suppression */
		if (f->sensor == 2u && !direct_p010) {
			stream_apply_udc_dehaze(isp, f, yp, ys, cp, cs, width, height, video_range, job.still,
			    has_udc_gate ? &udc_dec : NULL, has_udc_gate ? &udc_metrics : NULL);
		}
		if (job.still) {
			bool skip_cpu_still_usm = (f->sensor == 2u && has_udc_gate && udc_dec.skip_extra_still_usm);
			if (!used_spectra && !used_gpu && !skip_cpu_still_usm) {
				isp_enhance_still_nv12(isp, f, yp, ys, cp, cs, width, height, video_range);
			}
			if (isp->night_mode) {
				isp_apply_night_enhance_nv12(yp, ys, cp, cs, width, height, video_range,
				    used_mfnr ? 0.35f : 1.0f);
			}
			if (isp->portrait_mode) {
				float pcx = (isp->focus_cx > 0.01f && isp->focus_cx < 0.99f) ? isp->focus_cx : 0.5f;
				float pcy = (isp->focus_cy > 0.01f && isp->focus_cy < 0.99f) ? isp->focus_cy : 0.5f;
				isp_apply_portrait_bokeh_nv12(yp, ys, cp, cs, width, height, pcx, pcy, 0.75f);
			}
		}
		/* Wave 21: Exact CIE 1931 D65 sRGB -> Display P3 colorimetric conversion for NV12 paths
		 * whose upstream Stock engine outputs sRGB NV12 (Spectra Titan 980 M4/M3+M4 or Front UDC
		 * after Stock libdehaze_nvx.so). CPU/GPU non-UDC paths already applied kSrgbToDisplayP3 in linear space. */
		if (target_gamut == ISP_GAMUT_DISPLAY_P3 && !direct_p010 &&
		    (used_spectra || f->sensor == 2u) && (width & 1u) == 0u && (height & 1u) == 0u) {
			struct p3_convert_job p3j = {
				yp, ys, cp, cs, width, height, job.pieces, video_range
			};
			dispatch_apply_f(p3j.pieces,
			    dispatch_get_global_queue(governed ? QOS_CLASS_UTILITY : QOS_CLASS_USER_INTERACTIVE, 0),
			    &p3j, p3_convert_piece);
		}
	}

	if (job.still) {
		uint8_t *yp = CVPixelBufferGetBaseAddressOfPlane(pb, 0);
		uint8_t *cp = CVPixelBufferGetBaseAddressOfPlane(pb, 1);
		size_t ys = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
		size_t cs = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
		unsigned n = 0;

		for (uint32_t y = 0; y + 1 < height; y += 16) {
			for (uint32_t x = 0; x + 1 < width; x += 16, n++) {
				still_y += yp[(size_t)y * ys + x];
				still_cb += cp[(size_t)(y / 2) * cs + (x & ~1u)];
				still_cr += cp[(size_t)(y / 2) * cs + (x & ~1u) + 1];
			}
		}
		if (n > 0) {
			still_y /= n;
			still_cb /= n;
			still_cr /= n;
		}
	}
	if (!direct_p010 && (pf == PF_X420 || pf == PF_X422 || pf == PF_XF20)) {
		uint8_t *y_base = CVPixelBufferGetBaseAddressOfPlane(pb, 0);
		size_t y_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
		uint8_t *uv_base = CVPixelBufferGetBaseAddressOfPlane(pb, 1);
		size_t uv_stride = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);

		for (uint32_t y = 0; y < height; y++) {
			uint8_t *r8 = y_base + (size_t)y * y_stride;
			uint16_t *r16 = (uint16_t *)r8;

			for (int32_t x = (int32_t)width - 1; x >= 0; x--) {
				r16[x] = (uint16_t)r8[x] << 8;
			}
		}
		if (pf == PF_X422) {
			for (int32_t y = (int32_t)height - 1; y >= 0; y--) {
				const uint8_t *r8 = uv_base + (size_t)(y / 2) * uv_stride;
				uint16_t *r16 = (uint16_t *)(uv_base + (size_t)y * uv_stride);

				for (int32_t x = (int32_t)width - 1; x >= 0; x--) {
					r16[x] = (uint16_t)r8[x] << 8;
				}
			}
		} else {
			for (uint32_t y = 0; y < height / 2; y++) {
				uint8_t *r8 = uv_base + (size_t)y * uv_stride;
				uint16_t *r16 = (uint16_t *)r8;

				for (int32_t x = (int32_t)width - 1; x >= 0; x--) {
					r16[x] = (uint16_t)r8[x] << 8;
				}
			}
		}
	}
	if (job.still) {
		static mach_timebase_info_data_t tb;

		if (tb.denom == 0) {
			mach_timebase_info(&tb);
		}
		say("%s: %ux%u %c%c%c%c made of every pixel in %.0f ms (%s, gamut=%s); Y %.0f Cb %.0f Cr %.0f; exposure %u lines gain %.2fx, AE's tone curve %.2f",
		    out->name, width, height, pf >> 24, pf >> 16 & 255, pf >> 8 & 255, pf & 255,
		    (double)(mach_absolute_time() - began) * tb.numer / tb.denom / 1e6,
		    used_mfnr ? ((m3_desc != NULL && m3_desc->num_short > 0u)
		        ? "Spectra Titan 980 DeghostHDR HW ISP" : "Spectra Titan 980 5F-MFNR HW ISP") :
		    (used_spectra ? "Spectra Titan 980 1F HW ISP" :
		    (used_gpu ? "Adreno830 GPU Vulkan" : (governed ? "CPU QOS_CLASS_UTILITY" : "CPU QOS_CLASS_USER_INTERACTIVE"))),
		    target_gamut == ISP_GAMUT_DISPLAY_P3 ? "P3_D65" :
		    (target_gamut == ISP_GAMUT_BT2020 ? "BT2020" : "sRGB"),
		    still_y, still_cb, still_cr,
		    f->exposure_lines, f->gain_unity ? (double)f->gain / f->gain_unity : 0, isp->drc);
	}
	CVPixelBufferUnlockBaseAddress(pb, 0);
}

static void
attach_metadata(struct stream *s, struct output *out, CVPixelBufferRef pb, CFDictionaryRef metadata,
    const struct isp *isp, const struct shot_env *env)
{
	CFMutableDictionaryRef m;

	if (metadata == NULL) {
		return;
	}
	m = CFDictionaryCreateMutableCopy(NULL, 0, metadata);
	if (strncmp(out->name, "StillImage", 10) == 0) {
		/* V53 DefaultSensorIDs: PortTypeBack = 0x0903, PortTypeBackSuperWide = 0x0972, PortTypeFrontSuperWide = 0x0914 */
		put(m, "SensorID", number_i32(s->camera->sensor == 1 ? 0x0903 : (s->camera->sensor == 3 ? 0x0972 : 0x0914)));
		if (env->exif_orientation != 0) {
			put(m, "ExifOrientation", number_i32(env->exif_orientation));
		}
		put(m, "AWBRGain", number_i32((int32_t)(isp->wb[0] * 4096.0f + 0.5f)));
		put(m, "AWBGGain", number_i32(4096));
		put(m, "AWBBGain", number_i32((int32_t)(isp->wb[2] * 4096.0f + 0.5f)));
		if (env->lux >= 0 && isfinite(env->lux)) {
			put(m, "LuxLevel", number_f(env->lux));
		}
		if (env->cct > 0 && isfinite(env->cct)) {
			put(m, "CCT", number_f(env->cct));
		}
		if (env->redeye) {
			put(m, "RedEyeAuxiliaryImage", CFRetain(kCFBooleanTrue));
		}
		{
			struct cam_still_exif_plan plan;
			cam_compute_still_exif_plan(s->camera != NULL ? s->camera->sensor : 1u,
			    env->hw_isz_2x, env->stream_zoom, env->front_raw_zoom, env->front_zbase,
			    md_opt_key[MD_OPT_NDS_ZOOM] != NULL, &plan);
			/* Wave 22: Stamp NondisruptiveSwitchingFormatZoomFactor on StillImage ONLY so 23G90
			 * BWMultiStreamCameraSourceNode (outputIndex=5) sees ispAppliedZoom == appliedZoom,
			 * leaves FinalCropRect=(0,0,1,1), and skips BWStillImageScalerNode double-crop /
			 * _FigCaptureMetadataUtilitiesUpdateMetadataForStillImageCrop EXIF double-multiply! */
			if (plan.nds_zoom > 1.001f) {
				md_opt_put(m, MD_OPT_NDS_ZOOM, number_f(plan.nds_zoom));
			} else if (md_opt_key[MD_OPT_NDS_ZOOM] != NULL) {
				CFDictionaryRemoveValue(m, md_opt_key[MD_OPT_NDS_ZOOM]);
			}
			/* Stamp top-level kFigCaptureStreamMetadata_* keys read by 23G90
			 * _FigCaptureMetadataUtilitiesCreateMetadataAttachments() -> BWPhotoEncoderNode. */
			md_opt_put(m, MD_OPT_FOCAL_LENGTH, number_f(plan.optics.focal_length_mm));
			md_opt_put(m, MD_OPT_FOCAL_LEN_35MM, number_i32(plan.emit_focal_len_35mm));
			md_opt_put(m, MD_OPT_FNUMBER, number_f(plan.optics.f_number));
			if (env->iso > 0) {
				md_opt_put(m, MD_OPT_ISO_SPEED, number_i32(env->iso));
			}
			md_opt_put(m, MD_OPT_ISO_BASE, number_i32(plan.optics.base_iso));
			if (env->exposure_time > 0.0 && isfinite(env->exposure_time) && env->iso > 0) {
				md_opt_put(m, MD_OPT_BRIGHTNESS,
				    number_f(cam_compute_exif_brightness_value(env->exposure_time, plan.optics.f_number, env->iso)));
			}
			if (plan.emit_digital_zoom_ratio > 1.01) {
				md_opt_put(m, MD_OPT_DIGITAL_ZOOM, number_f(plan.emit_digital_zoom_ratio));
			} else if (md_opt_key[MD_OPT_DIGITAL_ZOOM] != NULL) {
				CFDictionaryRemoveValue(m, md_opt_key[MD_OPT_DIGITAL_ZOOM]);
			}

			CFMutableDictionaryRef exif = (CFMutableDictionaryRef)new_dict();
			put(exif, "FocalLength", number_f(plan.optics.focal_length_mm));
			put(exif, "FocalLenIn35mmFilm", number_i32(plan.emit_focal_len_35mm));
			put(exif, "FNumber", number_f(plan.optics.f_number));
			if (env->exposure_time > 0.0 && isfinite(env->exposure_time)) {
				put(exif, "ExposureTime", number_f(env->exposure_time));
				if (env->iso > 0) {
					put(exif, "BrightnessValue",
					    number_f(cam_compute_exif_brightness_value(env->exposure_time, plan.optics.f_number, env->iso)));
				}
			}
			if (env->iso > 0) {
				CFTypeRef iso_num = number_i32(env->iso);
				if (iso_num != NULL) {
					CFArrayRef iso_arr = CFArrayCreate(NULL, (const void **)&iso_num, 1,
					    &kCFTypeArrayCallBacks);
					CFRelease(iso_num);
					if (iso_arr != NULL) {
						put(exif, "ISOSpeedRatings", iso_arr);
					}
				}
			}
			put(exif, "Flash", number_i32((env->torch && env->flash_lit) ? 1 : 16));
			put(m, "{Exif}", exif);
		}
	}
	CVBufferSetAttachment(pb, md_attachment, m, kCVAttachmentMode_ShouldPropagate);
	CFRelease(m);
}

static void
attach_camera_intrinsics_pb(CVPixelBufferRef pb, uint32_t width, uint32_t height,
    double hfov_deg, float zoom)
{
	struct cam_intrinsic_matrix_3x3 mat;
	CFDataRef data;

	if (pb == NULL || kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix == NULL) {
		return;
	}
	if (!cam_compute_intrinsic_matrix_3x3(width, height, hfov_deg, zoom, &mat)) {
		return;
	}
	data = CFDataCreate(NULL, (const UInt8 *)&mat, (CFIndex)sizeof(mat));
	if (data != NULL) {
		CVBufferSetAttachment(pb, kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix,
		    data, kCVAttachmentMode_ShouldPropagate);
		CFRelease(data);
	}
}

struct rendered_nv12_ref {
	CVPixelBufferRef pb;
	uint32_t        pf, width, height;
	bool            video_range;
};

struct downscale_job {
	const uint8_t  *src_y, *src_uv;
	size_t          src_ys, src_uvs;
	uint32_t        src_w, src_h;
	uint8_t        *dst_y, *dst_uv;
	size_t          dst_ys, dst_uvs;
	uint32_t        dst_w, dst_h;
	uint32_t        pieces;
	bool            p010_eis_off;
};

static void
downscale_nv12_piece(void *context, size_t i)
{
	struct downscale_job *j = context;
	uint32_t rows = (j->dst_h + j->pieces - 1u) / j->pieces;
	uint32_t first = ((uint32_t)i * rows) & ~1u;
	uint32_t end = (i + 1u == j->pieces) ? j->dst_h : (((uint32_t)(i + 1u) * rows) & ~1u);

	isp_downscale_nv12_slice(j->src_y, j->src_ys, j->src_uv, j->src_uvs, j->src_w, j->src_h,
	    j->dst_y, j->dst_ys, j->dst_uv, j->dst_uvs, j->dst_w, j->dst_h, first, end);
}

static void
downscale_p010_piece(void *context, size_t i)
{
	struct downscale_job *j = context;
	uint32_t rows = (j->dst_h + j->pieces - 1u) / j->pieces;
	uint32_t first = ((uint32_t)i * rows) & ~1u;
	uint32_t end = (i + 1u == j->pieces) ? j->dst_h : (((uint32_t)(i + 1u) * rows) & ~1u);

	if (!j->p010_eis_off &&
	    cam_p010_downscale_slice((const uint16_t *)j->src_y, j->src_ys,
	        (const uint16_t *)j->src_uv, j->src_uvs, j->src_w, j->src_h,
	        (uint16_t *)j->dst_y, j->dst_ys, (uint16_t *)j->dst_uv, j->dst_uvs,
	        j->dst_w, j->dst_h, first, end)) {
		return;
	}
	isp_downscale_p010_slice((const uint16_t *)j->src_y, j->src_ys,
	    (const uint16_t *)j->src_uv, j->src_uvs, j->src_w, j->src_h,
	    (uint16_t *)j->dst_y, j->dst_ys, (uint16_t *)j->dst_uv, j->dst_uvs,
	    j->dst_w, j->dst_h, first, end);
}

struct vid_deliver_snap {
	int                  out_idx;
	uint64_t             area;
	CVPixelBufferPoolRef pool;      /* CFRetain'd under s->lock */
	void                *handler;   /* CFRetain'd under s->lock */
	struct shot_env      env;
	bool                 want_zsl;
	bool                 want_pano;
	float                last_lux;
	float                last_cct;
	float                last_af_sharpness;
	uint32_t             last_af_pos;
	bool                 last_af_settled;
	float                reported_zoom;
	struct cam_pool_bp_ctrl *bp;
	uint32_t             target_fps;
};

static void
deliver_ex(struct stream *s, struct output *out, const struct vid_deliver_snap *snap,
    const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *raw, CFDictionaryRef metadata, uint64_t pts_ticks, int color_space,
    bool skip_preview_nr, const struct rendered_nv12_ref *reuse_src, struct rendered_nv12_ref *save_out)
{
	uint32_t pf, width, height;
	CVPixelBufferRef pb = picture_buffer_from_pool(s, out, snap->pool, snap->bp, &pf, &width, &height);
	bool is_still;

	if (pb == NULL) {
		return;
	}
	is_still = strncmp(out->name, "StillImage", 10) == 0;
	bool is_nv12_8 = (pf == PF_420F || pf == PF_420V);
	bool is_p010 = (pf == PF_X420 || pf == PF_XF20);
	bool vr = (pf == PF_420V || pf == PF_X420 || pf == PF_X422);

	bool reused = false;
	bool aspect_ok = false;
	if (reuse_src != NULL && reuse_src->pb != NULL && reuse_src->width > 0u && reuse_src->height > 0u) {
		uint64_t a = (uint64_t)reuse_src->width * (uint64_t)height;
		uint64_t b = (uint64_t)width * (uint64_t)reuse_src->height;
		uint64_t diff = a > b ? (a - b) : (b - a);
		uint64_t hi = a > b ? a : b;
		aspect_ok = (hi > 0u && diff * 16u <= hi);
	}
	if (!is_still && (is_nv12_8 || (is_p010 && reuse_src != NULL && reuse_src->pf == pf)) &&
	    aspect_ok && reuse_src->video_range == vr &&
	    width <= reuse_src->width && height <= reuse_src->height) {
		if (CVPixelBufferLockBaseAddress(reuse_src->pb, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess) {
			if (CVPixelBufferLockBaseAddress(pb, 0) == kCVReturnSuccess) {
				struct downscale_job dj = {
					.src_y   = CVPixelBufferGetBaseAddressOfPlane(reuse_src->pb, 0),
					.src_uv  = CVPixelBufferGetBaseAddressOfPlane(reuse_src->pb, 1),
					.src_ys  = CVPixelBufferGetBytesPerRowOfPlane(reuse_src->pb, 0),
					.src_uvs = CVPixelBufferGetBytesPerRowOfPlane(reuse_src->pb, 1),
					.src_w   = reuse_src->width,
					.src_h   = reuse_src->height,
					.dst_y   = CVPixelBufferGetBaseAddressOfPlane(pb, 0),
					.dst_uv  = CVPixelBufferGetBaseAddressOfPlane(pb, 1),
					.dst_ys  = CVPixelBufferGetBytesPerRowOfPlane(pb, 0),
					.dst_uvs = CVPixelBufferGetBytesPerRowOfPlane(pb, 1),
					.dst_w   = width,
					.dst_h   = height,
					.pieces  = height >= 720u ? 4u : 2u,
					.p010_eis_off = is_p010 && stream_switch_on_cached(&g_ttl_p010_eis_off,
					    "REDWOOD_P010_EIS_OFF", "/private/var/tmp/redwood_p010_eis_off"),
				};
				if (dj.src_y != NULL && dj.src_uv != NULL && dj.dst_y != NULL && dj.dst_uv != NULL) {
					dispatch_apply_f(dj.pieces,
					    dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0),
					    &dj, is_p010 ? downscale_p010_piece : downscale_nv12_piece);
					reused = true;
				}
				CVPixelBufferUnlockBaseAddress(pb, 0);
			}
			CVPixelBufferUnlockBaseAddress(reuse_src->pb, kCVPixelBufferLock_ReadOnly);
		}
	}
	if (!reused) {
		render_picture(out, pb, pf, width, height, isp, f, raw, is_still, color_space,
		    skip_preview_nr, NULL, 0u, NULL);
	}
	if (!is_still && (is_nv12_8 || is_p010) && save_out != NULL && save_out->pb == NULL) {
		save_out->pb = CVPixelBufferRetain(pb);
		save_out->pf = pf;
		save_out->width = width;
		save_out->height = height;
		save_out->video_range = vr;
	}
	enum cam_color_tag_mode ctag = cam_select_color_tag_mode(pf, color_space, camera_hdr10_enabled());
	if (ctag == CAM_COLOR_TAG_BGRA_709) {
		CVBufferRemoveAttachment(pb, kCVImageBufferYCbCrMatrixKey);
		CVBufferRemoveAttachment(pb, kCVImageBufferChromaLocationTopFieldKey);
		CVBufferRemoveAttachment(pb, kCVImageBufferChromaLocationBottomFieldKey);
		CVBufferSetAttachments(pb, colour_attachments_bgra(), kCVAttachmentMode_ShouldPropagate);
	} else {
		CVBufferSetAttachments(pb, colour_attachments_for_tag(ctag), kCVAttachmentMode_ShouldPropagate);
	}
	attach_metadata(s, out, pb, metadata, isp, &snap->env);
	if (!is_still) {
		double hfov = (s->camera != NULL && s->camera->field_of_view > 10.0)
		    ? s->camera->field_of_view : 69.4;
		float intr_zoom = (s->camera != NULL && s->camera->sensor == 2u)
		    ? snap->env.zoom : snap->reported_zoom;
		attach_camera_intrinsics_pb(pb, width, height, hfov, intr_zoom);
	}

	CMTime pts = CMClockMakeHostTimeFromSystemUnits(pts_ticks != 0 ? pts_ticks : f->time);

	if (snap->handler != NULL && __atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == CAM_STREAM_ACTIVE) {
		((pixel_buffer_handler)snap->handler)(pb, pts);
	}
	if (!is_still) {
		/* Phase M3: Hybrid gyro tracker + opt-in 8-frame ZSL ring & gyro-guided Panorama strip capture */
		bool want_zsl = snap->want_zsl ||
		    stream_switch_on_cached(&g_ttl_zsl_ring, "REDWOOD_ZSL_RING", "/private/var/tmp/redwood_zsl_ring");
		bool want_pano = snap->want_pano ||
		    stream_switch_on_cached(&g_ttl_pano_active, "REDWOOD_PANO_ACTIVE", "/private/var/tmp/redwood_pano_active");
		if ((want_zsl || want_pano) && pf != PF_BGRA && out == &s->out[0] &&
		    (!want_zsl || (width <= 2560u && height <= 1920u))) {
			static mach_timebase_info_data_t m3_tb;
			if (m3_tb.denom == 0) mach_timebase_info(&m3_tb);
			uint64_t pts_ns = (uint64_t)((double)f->time * (double)m3_tb.numer / (double)m3_tb.denom);
			float hfov = (s->camera != NULL && s->camera->field_of_view > 10.0)
			    ? (float)s->camera->field_of_view : 69.0f;
			CVPixelBufferLockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
			const uint8_t *yp = CVPixelBufferGetBaseAddressOfPlane(pb, 0);
			size_t ys = CVPixelBufferGetBytesPerRowOfPlane(pb, 0);
			const uint8_t *cp = CVPixelBufferGetBaseAddressOfPlane(pb, 1);
			size_t cs = CVPixelBufferGetBytesPerRowOfPlane(pb, 1);
			struct cam_gyro_sample g;
			if (is_p010) {
				cam_gyro_tracker_update_p010(&s->gyro_tracker, pts_ns,
				    (const uint16_t *)yp, ys, width, height, hfov, &g);
			} else {
				cam_gyro_tracker_update_nv12(&s->gyro_tracker, pts_ns,
				    yp, ys, width, height, hfov, &g);
			}
			if (want_zsl && is_nv12_8) {
				struct cam_zsl_meta zm;
				memset(&zm, 0, sizeof(zm));
				zm.sequence = f->sequence;
				zm.pts_ns = pts_ns;
				zm.sensor = f->sensor;
				zm.width = width;
				zm.height = height;
				zm.video_range = vr;
				zm.exposure_ns = (uint64_t)f->exposure_lines * (uint64_t)f->line_ns;
				zm.analog_gain = (f->gain_unity > 0u) ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
				zm.digital_gain = isp->digital;
				zm.lux_index = snap->last_lux;
				zm.cct = snap->last_cct;
				zm.wb[0] = isp->wb[0]; zm.wb[1] = isp->wb[1]; zm.wb[2] = isp->wb[2];
				zm.zoom = isp->zoom;
				zm.af_sharpness = snap->last_af_sharpness;
				zm.af_pos = snap->last_af_pos;
				zm.af_settled = snap->last_af_settled;
				zm.ae_settled = !isp_ae_pending(isp, f);
				zm.gyro_mag_rad_s = cam_gyro_magnitude(&g);
				zm.flash_on = isp->flash_on;
				(void)cam_zsl_ring_push(&s->zsl_ring, &zm, yp, ys, cp, cs);
			}
			if (want_pano && is_nv12_8) {
				if (s->pano_ctx.state == CAM_PANO_IDLE || s->pano_ctx.state == CAM_PANO_DONE ||
				    s->pano_ctx.state == CAM_PANO_ABORTED) {
					(void)cam_pano_start(&s->pano_ctx, width, height, hfov, 8192u, 240.0f);
				}
				struct cam_pano_step_out po;
				if (cam_pano_feed_frame(&s->pano_ctx, pts_ns, &g, yp, ys, cp, cs, &po) &&
				    (po.guide_flags != CAM_PANO_GUIDE_OK || po.state == CAM_PANO_DONE)) {
					if ((s->pano_ctx.strips_stitched % 15u) == 0u || po.state == CAM_PANO_DONE) {
						say("pano: st=%d dir=%d w=%u strips=%u pan=%.1fdeg pitch=%.1fdeg rate=%.1fdps guide=%#x",
						    (int)po.state, po.direction, po.canvas_used_w, s->pano_ctx.strips_stitched,
						    po.total_pan_deg, po.pitch_drift_deg, po.pan_rate_deg_s, po.guide_flags);
					}
				}
			} else if (s->pano_ctx.state == CAM_PANO_CAPTURING) {
				(void)cam_pano_finish(&s->pano_ctx);
				say("pano: finished canvas %ux%u (%u strips, max_pitch=%.1fdeg)",
				    s->pano_ctx.used_w, s->pano_ctx.canvas_h, s->pano_ctx.strips_stitched,
				    s->pano_ctx.max_abs_pitch_deg);
			}
			CVPixelBufferUnlockBaseAddress(pb, kCVPixelBufferLock_ReadOnly);
		}
		/* Re-acquire s->lock briefly to park pb in out->held[]; drop cleanly if stream stopped
		 * or BufferPool was hot-switched during unlocked render/delivery (zero IOSurface leak).
		 * Wave 14/16: cap 4K / P010 / HFR parked ring to 1 IOSurface in steady state and drop
		 * to 0-park during pool backpressure so Iris VPU / compressor retains 6/6 buffers. */
		CVPixelBufferRef drops[HELD] = { NULL };
		unsigned ndrops = 0u;
		bool keep = false;
		uint32_t keep_limit = (snap->bp != NULL)
		    ? cam_pool_bp_keep_limit(snap->bp, pf, width, height, snap->target_fps, HELD)
		    : cam_pool_held_limit(pf, width, height, HELD);
		pthread_mutex_lock(&s->lock);
		if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == CAM_STREAM_ACTIVE && out->config != NULL &&
		    CFDictionaryGetValue(out->config, CFSTR("BufferPool")) == (CFTypeRef)snap->pool) {
			for (unsigned k = keep_limit; k < HELD; k++) {
				if (out->held[k] != NULL) {
					drops[ndrops++] = out->held[k];
					out->held[k] = NULL;
				}
			}
			if (keep_limit > 0u) {
				unsigned slot = out->held_next % keep_limit;
				if (out->held[slot] != NULL) {
					drops[ndrops++] = out->held[slot];
				}
				out->held[slot] = pb;
				out->held_next = (slot + 1u) % keep_limit;
				keep = true;
			}
		}
		pthread_mutex_unlock(&s->lock);
		for (unsigned k = 0u; k < ndrops; k++) {
			CVPixelBufferRelease(drops[k]);
		}
		if (!keep) {
			CVPixelBufferRelease(pb);
		}
	} else {
		CVPixelBufferRelease(pb);
	}
	if (__atomic_fetch_add(&out->delivered, 1ULL, __ATOMIC_RELAXED) == 0ULL) {
		say("%s: the first picture given (%ux%u %c%c%c%c%s)", out->name, width, height, pf >> 24, pf >> 16 & 255,
		    pf >> 8 & 255, pf & 255, reused ? " reuse" : "");
	}
}

struct still_job {
	struct stream *s;
	struct output *out;
	void *          handler;
	CVPixelBufferRef pb;
	CFDictionaryRef metadata;
	struct isp      isp;
	struct shot_env env;
	uint32_t        pf, width, height;
	int             color_space;     /* Wave 21: resolved still ColorSpace (1=P3_D65 default, 0=sRGB) */
	uint32_t        frame_bytes;
	int             slot_idx;
	CMTime          pts;
	uint64_t        enqueued;
	uint8_t        *burst_buf;       /* extra (burst_count-1) RAW10 frames for MFNR/HDR; NULL for 1F */
	uint32_t        burst_raw_bytes; /* bytes per RAW10 frame */
	uint32_t        burst_count;     /* total frames: 5/8 MFNR, 4N+2S DeghostHDR, or 1 for 1F */
	sp_m3_still_mode_t m3_mf_mode;   /* v56 M3+M4 route (NONE = legacy SPG4/1F) */
	uint32_t        burst_normal_count;
	uint32_t        burst_short_count;
	uint32_t        burst_short_base_off; /* frame-slot offset in burst_buf for short[0] */
	float           burst_hdr_gain;
	float           burst_preview_brightness;
	float           burst_lux;
	float           burst_cct;
	bool            burst_night_mode;
	bool            hw_isz_2x;       /* v58: OV50E40 Mode 0 2x ISZ center crop active on this shot */
	sp_m3_frame_meta_t burst_metas[SPG4_MAX_RAW_FRAMES];
	bool            save_dng;        /* Phase M3: also write standard DNG 1.4 / ProRAW file */
};

static void
still_release_slot(struct stream *s, int *slot_idx)
{
	if (*slot_idx >= 0 && *slot_idx < STILL_POOL_SLOTS) {
		pthread_mutex_lock(&s->lock);
		s->still_pool[*slot_idx].busy = false;
		pthread_mutex_unlock(&s->lock);
		*slot_idx = -1;
	}
}

static void
still_free(struct still_job *j)
{
	free(j->burst_buf);
	j->burst_buf = NULL;
	still_release_slot(j->s, &j->slot_idx);
	CVPixelBufferRelease(j->pb);
	if (j->handler != NULL) {
		CFRelease(j->handler);
	}
	if (j->metadata != NULL) {
		CFRelease(j->metadata);
	}
	free(j);
}

static void
still_deliver(void *context)
{
	struct still_job *j = context;
	struct stream *s = j->s;
	static mach_timebase_info_data_t tb;
	bool live;

	if (tb.denom == 0) {
		mach_timebase_info(&tb);
	}
	pthread_mutex_lock(&s->lock);
	live = s->state == CAM_STREAM_ACTIVE;
	pthread_mutex_unlock(&s->lock);
	if (live && j->handler != NULL) {
		uint64_t hand = mach_absolute_time();

		((pixel_buffer_handler)j->handler)(j->pb, j->pts);
		double handler_ms = (double)(mach_absolute_time() - hand) * tb.numer / tb.denom / 1e6;

		if (j->out->delivered++ == 0) {
			say("%s: the first picture given (%ux%u %c%c%c%c)", j->out->name, j->width, j->height,
			    j->pf >> 24, j->pf >> 16 & 255, j->pf >> 8 & 255, j->pf & 255);
		}
		pthread_mutex_lock(&s->lock);
		say("the photograph is given (%llu so far, exif=%d): %.0f ms in graph handler",
		    (unsigned long long)++s->stills_given, j->env.exif_orientation, handler_ms);
		pthread_mutex_unlock(&s->lock);
	}
	still_free(j);
}

static void
still_run(void *context)
{
	struct still_job *j = context;
	struct stream *s = j->s;
	const uint8_t *frame = s->still_pool[j->slot_idx].buf;
	const struct redwood_camera_frame *f = (const void *)frame;
	const uint8_t *raw = frame + f->header_bytes;
	static mach_timebase_info_data_t tb;
	bool live;

	if (tb.denom == 0) {
		mach_timebase_info(&tb);
	}
	pthread_mutex_lock(&s->lock);
	live = s->state == CAM_STREAM_ACTIVE;
	pthread_mutex_unlock(&s->lock);
	if (live) {
		j->pts = CMClockMakeHostTimeFromSystemUnits(f->time);
		say("the %s's photograph of frame %llu begins rendering after %.0f ms in queue (frames=%u)",
		    j->out->name, (unsigned long long)f->sequence,
		    (double)(mach_absolute_time() - j->enqueued) * tb.numer / tb.denom / 1e6,
		    j->burst_count > 1u ? j->burst_count : 1u);
		const uint8_t *burst_ptrs[SPG4_MAX_RAW_FRAMES] = { raw };
		uint32_t bcnt = 0u;
		struct still_m3_mf_desc m3_desc;
		memset(&m3_desc, 0, sizeof(m3_desc));
		m3_desc.hw_isz_2x = j->hw_isz_2x;
		if (j->m3_mf_mode != SP_M3_STILL_NONE && j->burst_buf != NULL && j->burst_raw_bytes > 0u &&
		    j->burst_normal_count >= 1u &&
		    j->burst_normal_count + j->burst_short_count <= SPG4_MAX_RAW_FRAMES) {
			for (uint32_t bi = 1u; bi < j->burst_normal_count; bi++) {
				burst_ptrs[bi] = j->burst_buf + (size_t)(bi - 1u) * j->burst_raw_bytes;
			}
			for (uint32_t si = 0u; si < j->burst_short_count; si++) {
				burst_ptrs[j->burst_normal_count + si] =
				    j->burst_buf + (size_t)(j->burst_short_base_off + si) * j->burst_raw_bytes;
			}
			bcnt = j->burst_normal_count + j->burst_short_count;
			m3_desc.mode               = j->m3_mf_mode;
			m3_desc.num_normal         = j->burst_normal_count;
			m3_desc.num_short          = j->burst_short_count;
			m3_desc.hdr_gain           = j->burst_hdr_gain;
			m3_desc.preview_brightness = j->burst_preview_brightness;
			m3_desc.lux_index          = j->burst_lux;
			m3_desc.cct                = j->burst_cct;
			m3_desc.is_night           = j->burst_night_mode;
			m3_desc.metas              = j->burst_metas;
		} else if (j->burst_count >= 5u && j->burst_count <= SPG4_MAX_RAW_FRAMES &&
		    j->burst_buf != NULL && j->burst_raw_bytes > 0u) {
			for (uint32_t bi = 1u; bi < j->burst_count; bi++) {
				burst_ptrs[bi] = j->burst_buf + (size_t)(bi - 1u) * j->burst_raw_bytes;
			}
			bcnt = j->burst_count;
		}
		render_picture(j->out, j->pb, j->pf, j->width, j->height, &j->isp, f, raw, true, j->color_space, false,
		    bcnt >= 2u ? burst_ptrs : NULL, bcnt,
		    ((m3_desc.mode != SP_M3_STILL_NONE && bcnt >= 2u) || j->hw_isz_2x) ? &m3_desc : NULL);
		if (j->save_dng && j->frame_bytes > f->header_bytes) {
			struct cam_dng_params dp;
			memset(&dp, 0, sizeof(dp));
			dp.frame = f;
			dp.raw10 = raw;
			dp.raw10_bytes = (size_t)(j->frame_bytes - f->header_bytes);
			dp.wb[0] = j->isp.wb[0]; dp.wb[1] = j->isp.wb[1]; dp.wb[2] = j->isp.wb[2];
			memcpy(dp.ccm, j->isp.ccm, sizeof(dp.ccm));
			dp.has_ccm = true;
			dp.baseline_ev = (j->isp.bias > 0.0f) ? log2f(j->isp.bias) : 0.0f;
			dp.exif_orientation = j->env.exif_orientation;
			char dng_path[160];
			size_t dng_sz = 0u;
			snprintf(dng_path, sizeof(dng_path), "/private/var/mobile/Media/DCIM/100APPLE/IMG_RAW_%llu.DNG",
			    (unsigned long long)f->sequence);
			if (!cam_dng_write_file(&dp, dng_path, &dng_sz)) {
				snprintf(dng_path, sizeof(dng_path), "/private/var/tmp/IMG_RAW_%llu.DNG",
				    (unsigned long long)f->sequence);
				(void)cam_dng_write_file(&dp, dng_path, &dng_sz);
			}
			if (dng_sz > 0u) {
				say("dng: wrote DNG 1.4 ProRAW %s (%zu B, s%u %ux%u)",
				    dng_path, dng_sz, f->sensor, f->width, f->height);
			}
		}
		free(j->burst_buf);
		j->burst_buf = NULL;
		j->burst_count = 0u;
		enum cam_color_tag_mode still_ctag = cam_select_color_tag_mode(j->pf, j->color_space, camera_hdr10_enabled());
		if (still_ctag == CAM_COLOR_TAG_BGRA_709) {
			CVBufferRemoveAttachment(j->pb, kCVImageBufferYCbCrMatrixKey);
			CVBufferRemoveAttachment(j->pb, kCVImageBufferChromaLocationTopFieldKey);
			CVBufferRemoveAttachment(j->pb, kCVImageBufferChromaLocationBottomFieldKey);
		}
		CVBufferSetAttachments(j->pb, colour_attachments_for_tag(still_ctag), kCVAttachmentMode_ShouldPropagate);
		attach_metadata(s, j->out, j->pb, j->metadata, &j->isp, &j->env);
	} else {
		free(j->burst_buf);
		j->burst_buf = NULL;
		j->burst_count = 0u;
	}
	still_release_slot(s, &j->slot_idx);
	if (live) {
		pthread_mutex_lock(&s->lock);
		live = s->state == CAM_STREAM_ACTIVE;
		pthread_mutex_unlock(&s->lock);
	}
	if (live && s->still_deliver_queue != NULL) {
		dispatch_async_f(s->still_deliver_queue, j, still_deliver);
		return;
	}
	if (live) {
		still_deliver(j);
		return;
	}
	still_free(j);
}

static struct still_job *
still_prepare(struct stream *s, struct output *out, const struct isp *isp, const struct redwood_camera_frame *f,
    uint32_t frame_bytes, CFDictionaryRef metadata, float stream_zoom, bool front_raw_zoom, float front_zbase,
    bool hw_isz_2x)
{
	uint32_t pf, width, height;
	int slot_idx = -1;

	for (int i = 0; i < STILL_POOL_SLOTS; i++) {
		if (!s->still_pool[i].busy) {
			slot_idx = i;
			break;
		}
	}
	if (slot_idx < 0) {
		say("%s: all %d still RAW slots busy: photograph skipped", out->name, STILL_POOL_SLOTS);
		return NULL;
	}
	if (s->still_pool[slot_idx].cap < frame_bytes) {
		uint8_t *nb = realloc(s->still_pool[slot_idx].buf, frame_bytes);
		if (nb == NULL) {
			say("%s: no room for the photograph's frame: skipped", out->name);
			return NULL;
		}
		s->still_pool[slot_idx].buf = nb;
		s->still_pool[slot_idx].cap = frame_bytes;
	}
	CVPixelBufferRef pb = picture_buffer(out, &pf, &width, &height);
	if (pb == NULL) {
		return NULL;
	}
	struct still_job *j = calloc(1, sizeof(*j));
	if (j == NULL) {
		CVPixelBufferRelease(pb);
		say("%s: no room for the photograph's job: skipped", out->name);
		return NULL;
	}
	s->still_pool[slot_idx].busy = true;
	j->s = s;
	j->out = out;
	j->handler = out->handler != NULL ? (void *)CFRetain(out->handler) : NULL;
	j->pb = pb;
	j->metadata = metadata != NULL ? (CFDictionaryRef)CFRetain(metadata) : NULL;
	j->isp = *isp;
	j->isp.tuning = NULL;
	j->env = make_shot_env(s, isp, f, stream_zoom, front_raw_zoom, front_zbase, hw_isz_2x);
	j->isp.flash_lit = (j->env.torch && j->env.flash_lit);
	j->pf = pf;
	j->width = width;
	j->height = height;
	j->color_space = cam_resolve_still_color_space(s->color_space, s->color_space_explicit, pf,
	    stream_switch_on_cached(&g_ttl_still_srgb, "REDWOOD_STILL_SRGB", "/private/var/tmp/redwood_still_srgb"));
	j->frame_bytes = frame_bytes;
	j->slot_idx = slot_idx;
	j->save_dng = s->still_dng_wanted;
	return j;
}

static void
stream_ensure_still_queues_locked(struct stream *s)
{
	if (s->still_queue != NULL && s->still_deliver_queue != NULL) {
		return;
	}
	dispatch_queue_attr_t still_attr = dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL,
	    QOS_CLASS_USER_INITIATED, 0);
	if (s->still_queue == NULL) {
		s->still_queue = dispatch_queue_create("redwood-camera-still", still_attr);
	}
	if (s->still_deliver_queue == NULL) {
		s->still_deliver_queue = dispatch_queue_create("redwood-camera-still-deliver", still_attr);
	}
}

static void
still_dispatch(struct stream *s, struct still_job *j, const uint8_t *frame)
{
	if (frame != NULL) {
		memcpy(s->still_pool[j->slot_idx].buf, frame, j->frame_bytes);
	}
	j->enqueued = mach_absolute_time();
	pthread_mutex_lock(&s->lock);
	stream_ensure_still_queues_locked(s);
	dispatch_queue_t sq = s->still_queue;
	pthread_mutex_unlock(&s->lock);
	if (sq != NULL) {
		dispatch_async_f(sq, j, still_run);
	} else {
		say("%s: the stills' queue is not there: the photograph is skipped", j->out->name);
		still_free(j);
	}
}

static float
lux_index(const struct isp *isp, const struct redwood_camera_frame *f)
{
	if (f->exposure_lines == 0 || f->line_ns == 0 || f->gain == 0 || f->gain_unity == 0) {
		return NAN;
	}
	double exposure = f->exposure_lines * (double)f->line_ns / 1e9 * f->gain / f->gain_unity * isp->digital;

	return (float)(197 + 46 * log2(exposure > 1e-6 ? exposure / 0.0333 : 1e-6 / 0.0333));
}

static float
colour_temperature(const struct isp *isp)
{
	static const float ratio[3] = { 0.8f, 1.3f, 2.0f }, kelvin[3] = { 6500, 4000, 2850 };
	float r = isp->wb[0] > 0 ? isp->wb[2] / isp->wb[0] : 1, cct = isp_cct(isp);

	if (cct > 0) {
		return cct;
	}
	if (r <= ratio[0]) {
		return kelvin[0];
	}
	for (int i = 1; i < 3; i++) {
		if (r <= ratio[i]) {
			float t = logf(r / ratio[i - 1]) / logf(ratio[i] / ratio[i - 1]);

			return kelvin[i - 1] + t * (kelvin[i] - kelvin[i - 1]);
		}
	}
	return kelvin[2];
}

/*
 * Seamless Continuous + Tap-to-Focus Hybrid 2PD-PDAF / Hill-Climb / Fast-Coarse / Parabolic-Fine AF:
 *   - Unified 10-bit logical DAC convention (0..1023, +DAC = nearer/macro, -DAC = farther/infinity)
 *     matching OV50E40 OTP (af_inf=369, af_macro=649), PDLib defocus, and kernel DW9784 dataShift=1.
 *   - Dynamic travel bounds [far_min, near_max] derived from EEPROM OTP ±20% margin (defaults 313..705).
 *   - Waits briefly for startup AE stabilization (AF_WAIT_AE) so dark warmup frames never cause false locks.
 *   - Immediately confirms redundant back-to-back iOS FocusNow (CommandID=2 right after CommandID=1) when
 *     already sharply locked on the same ROI -> zero double-hunting!
 *   - Drives closed-loop 2PD PDAF to ±4 DAC settle (or ±8 DAC fine polish), falling back to local hill-climb
 *     (AF_HILL) and 7-point optical-zone coarse sweep (AF_SEARCH) only when PDAF confidence is low.
 */
enum { AF_WATCH, AF_WAIT_AE, AF_STEADY, AF_PDAF, AF_HILL, AF_SEARCH, AF_FINE, AF_SETTLE };
#define AF_FAR_MIN_DEFAULT  313u    /* 10-bit logical infinity - 20% margin (OTP 369 - 56) */
#define AF_NEAR_MAX_DEFAULT 705u    /* 10-bit logical macro + 20% margin (OTP 649 + 56) */
#define AF_HYPERFOCAL       416u    /* 10-bit logical hyperfocal (~0.8m; 0xD013 = 832) */
#define AF_HILL_PROBE       16u
#define AF_HILL_STEP        22u
#define AF_FINE_SPAN        9u

struct af {
	int             state;
	uint32_t        at;
	uint32_t        init_pos;       /* Kernel hyperfocal/EEPROM-calibrated optical anchor */
	uint32_t        far_min;        /* Dynamic 10-bit logical far bound (OTP inf - 20%) */
	uint32_t        near_max;       /* Dynamic 10-bit logical near bound (OTP macro + 20%) */
	struct af_search search;
	uint32_t        pos[AF_POSITIONS];
	float           sharp[AF_POSITIONS];
	unsigned        count, next, best, below;
	float           sharpness, level;
	float           last_sharpness, last_level;
	unsigned        unlike, steady, steps;
	unsigned        watch_tick;     /* Passive AF_WATCH decimation counter (saves ~75% idle AF CPU) */
	unsigned        ae_wait_frames;
	unsigned        ae_wait_cap;    /* Optional shorter AE-wait cap for dark tap-to-focus (0 = default) */
	unsigned        lag;
	unsigned        skip;
	uint32_t        fps_milli;
	bool            exp_long;       /* true when exposure > 50% of frame period (tiny VBI -> skip 2 frames) */
	int             hill_dir;
	unsigned        hill_phase; /* 0=init, 1=probed +dir, 2=climbing, 3=probed -dir */
	uint32_t        hill_p0, hill_p1;
	float           hill_s0, hill_s1, hill_level0;
	bool            settled;
	bool            settle_retried;
	bool            lock_after;
	bool            used_pdaf;      /* true while current lock path is driven by closed-loop 2PD PDAF */
	bool            video_recording;/* true during active movie recording -> smooth damped Video CAF */
	bool            user_triggered; /* true when initiated by explicit tap-to-focus (allows full sweep) */
	uint64_t        began;
	uint64_t        settled_at;
	/* Hardware 2PD PDAF (CSID-Lite0 RDI1 + VFE-Lite0 WM1) + Factory OV50E40 EEPROM */
	struct redwood_camera_eeprom eep;
	bool            eep_loaded;
	bool            pd_enabled;
	bool            pdaf_off;
	uint8_t         *pd_buf;
	size_t          pd_buf_cap;
	float           pd_sign;
	unsigned        pdaf_iter;
	unsigned        pdaf_zc_count;       /* Phase N4: zero-crossing count (<=2 with 0.65x closed-loop reverse jump) */
	unsigned        pdaf_lowconf_streak; /* Phase N4: require 2 consecutive low-conf frames before CDAF fallback */
	bool            pdaf_caf_mode;       /* Phase N4: true = Monitor/CAF damping (sid=0x219d), false = Search 2.0 (sid=0x21b5) */
	bool            pdaf_confirm_pending;/* Phase N4: 2-frame same-sign glitch guard when settled & conf<450 or |def|>40 */
	float           pdaf_prev_pd;
	float           pdaf_prev_abs_pd;
	unsigned        pdaf_stale_wait;
	uint32_t        last_pd_conf;          /* v13: last valid PDLib confidence (0..1000) */
	float           last_pd_defocus_dac;   /* v13: last valid PDLib signed defocus in logical DAC */
	uint64_t        last_pd_ns;            /* v13: mach_absolute_time() of last valid PDLib eval */
	float           pdaf_ref_level;        /* v13: scene brightness when entering AF_SETTLE from PDAF */
	bool            micro_cdaf_active;     /* v13: true during +/-6 DAC micro-CDAF polish */
	uint32_t        micro_cdaf_orig_pos;   /* v13: original PDAF DAC before micro-CDAF */
	float           micro_cdaf_orig_sharp; /* v13: measured sharpness at orig_pos during micro-CDAF */
	unsigned        fine_ext;
	uint32_t        fine_span;
	float           cur_sharpness;
	float           cur_level;
	/* Stock Qualcomm cam3ad client (shared by worker 3A & PDLib) */
	struct cam3ad_client *cam3ad;
	float           cur_gain;
	float           cur_exp_sec;
};

static inline void
af_ensure_bounds(struct af *af)
{
	if (af->far_min == 0u || af->near_max <= af->far_min) {
		af->far_min = AF_FAR_MIN_DEFAULT;
		af->near_max = AF_NEAR_MAX_DEFAULT;
	}
}

static inline uint32_t
af_clamp(const struct af *af, int32_t target)
{
	uint32_t lo = (af->far_min > 0u) ? af->far_min : AF_FAR_MIN_DEFAULT;
	uint32_t hi = (af->near_max > lo) ? af->near_max : AF_NEAR_MAX_DEFAULT;

	if (target < (int32_t)lo) {
		return lo;
	}
	if (target > (int32_t)hi) {
		return hi;
	}
	return (uint32_t)target;
}

static void
af_apply_eeprom_bounds(struct af *af)
{
	af_ensure_bounds(af);
	if (af->eep.af_inf >= 150u && af->eep.af_macro <= 950u &&
	    af->eep.af_macro >= af->eep.af_inf + 80u) {
		uint32_t inf = (uint32_t)af->eep.af_inf;
		uint32_t mac = (uint32_t)af->eep.af_macro;
		uint32_t margin = (mac - inf) / 5u; /* ±20% stock travel margin */
		uint32_t lo = (inf > margin) ? (inf - margin) : 200u;
		uint32_t hi = mac + margin;
		if (lo < 200u) {
			lo = 200u;
		}
		if (lo > 450u) {
			lo = 450u;
		}
		if (hi < 550u) {
			hi = 550u;
		}
		if (hi > 820u) {
			hi = 820u;
		}
		af->far_min = lo;
		af->near_max = hi;
		af->init_pos = inf + (mac - inf) / 6u;
	}
}

static double
af_elapsed_ms(uint64_t from, uint64_t to)
{
	static mach_timebase_info_data_t tb;
	if (tb.denom == 0) {
		mach_timebase_info(&tb);
	}
	return to > from ? (double)(to - from) * (double)tb.numer / (double)tb.denom / 1e6 : 0.0;
}

static void
af_go(int device, struct af *af, uint32_t target)
{
	struct redwood_camera_command c = { .command = REDWOOD_CAMERA_FOCUS };
	uint32_t from = af->at;

	af_ensure_bounds(af);
	af->at = c.a = af_clamp(af, (int32_t)target);
	af->steps++;
	af->lag = 0;
	/* Wait for DW9784 closed-loop mechanical settling (~12-16ms) + full rolling-shutter exposure
	 * pipeline flush. When exposure > 50% of frame period (tiny VBI at 33-40ms indoor shutter) or
	 * lens jump >= 40 logical DAC codes (80 hw codes), skip 2 frames at 30fps so we NEVER sample blur! */
	uint32_t delta = from > af->at ? from - af->at : af->at - from;
	if (delta == 0u) {
		af->skip = 0u;
	} else if (af->fps_milli >= 180000u) {
		af->skip = 5u; /* ~21ms at 240fps */
	} else if (af->fps_milli >= 90000u) {
		af->skip = 3u; /* ~25ms at 120fps */
	} else if (af->fps_milli >= 45000u) {
		af->skip = 2u; /* ~33ms at 60fps */
	} else if (af->exp_long || delta >= 40u) {
		af->skip = 2u; /* ~66ms: guarantees settled photons under long indoor exposure / big coarse jumps */
	} else {
		af->skip = 1u; /* ~33ms: fast daylight fine steps */
	}
	(void)write(device, &c, sizeof(c));
}

static void
af_search_fast(int device, struct af *af)
{
	/*
	 * 7 evenly spaced coarse stops across the OTP-bounded active travel [far_min..near_max]
	 * (e.g. [313, 378, 443, 509, 574, 639, 705] for NX789J OTP 369..649).
	 */
	af_ensure_bounds(af);
	af->used_pdaf = false;
	af->micro_cdaf_active = false;
	uint32_t lo = af->far_min;
	uint32_t hi = af->near_max;
	uint32_t coarse_pts[7];
	for (unsigned i = 0u; i < 7u; i++) {
		coarse_pts[i] = lo + ((hi - lo) * i) / 6u;
	}
	uint32_t first = coarse_pts[0], last = coarse_pts[6];
	bool backwards = (af->at > first ? af->at - first : first - af->at) >
	    (af->at > last ? af->at - last : last - af->at);

	af->count = 7u;
	for (unsigned i = 0; i < 7u; i++) {
		af->pos[i] = coarse_pts[backwards ? (6u - i) : i];
	}
	af->state = AF_SEARCH;
	af->next = af->best = af->below = 0;
	af_go(device, af, af->pos[0]);
}

static uint32_t
af_peak(const struct af *af)
{
	unsigned b = af->best;

	if (!af->search.peak_prediction || b == 0 || b >= af->next) {
		return af->pos[b];
	}
	double x0 = af->pos[b - 1], x1 = af->pos[b], x2 = af->pos[b + 1];
	double y0 = af->sharp[b - 1], y1 = af->sharp[b], y2 = af->sharp[b + 1];
	double d = (x0 - x1) * (x0 - x2) * (x1 - x2);
	if (fabs(d) < 1e-6) {
		return af->pos[b];
	}
	double a = (x2 * (y1 - y0) + x1 * (y0 - y2) + x0 * (y2 - y1)) / d;
	double bb = (x2 * x2 * (y0 - y1) + x1 * x1 * (y2 - y0) + x0 * x0 * (y1 - y2)) / d;

	if (a >= 0 || !isfinite(a) || !isfinite(bb)) {
		return af->pos[b];
	}
	double peak = -bb / (2 * a), lo = x0 < x2 ? x0 : x2, hi = x0 < x2 ? x2 : x0;

	return (uint32_t)(peak < lo ? lo : peak > hi ? hi : peak + 0.5);
}

static void
af_start_fine(int device, struct af *af, uint32_t center, uint32_t span)
{
	af_ensure_bounds(af);
	center = af_clamp(af, (int32_t)center);
	uint32_t lo = (center > af->far_min + span) ? (center - span) : af->far_min;
	uint32_t hi = (center + span < af->near_max) ? (center + span) : af->near_max;
	uint32_t pts[3];
	unsigned n = 0;

	pts[n++] = lo;
	if (center > lo && center < hi) {
		pts[n++] = center;
	}
	if (hi > pts[n - 1]) {
		pts[n++] = hi;
	}
	if (n < 2) {
		af->state = AF_SETTLE;
		af_go(device, af, center);
		return;
	}
	bool rev = (af->at > pts[0] ? af->at - pts[0] : pts[0] - af->at) >
	    (af->at > pts[n - 1] ? af->at - pts[n - 1] : pts[n - 1] - af->at);
	af->count = n;
	for (unsigned i = 0; i < n; i++) {
		af->pos[i] = pts[rev ? (n - 1 - i) : i];
	}
	af->state = AF_FINE;
	af->next = af->best = af->below = 0;
	af->fine_ext = 0;
	af->fine_span = span;
	af->micro_cdaf_active = false;
	af_go(device, af, af->pos[0]);
}

static void
af_start_micro_cdaf(int device, struct af *af, uint32_t orig_pos)
{
	af_ensure_bounds(af);
	uint32_t orig = af_clamp(af, (int32_t)orig_pos);
	af->settle_retried = true;
	af_start_fine(device, af, orig, 6u);
	if (af->state == AF_FINE) {
		af->micro_cdaf_active = true;
		af->micro_cdaf_orig_pos = orig;
		af->micro_cdaf_orig_sharp = 0.0f;
	}
}

static bool
af_pdaf_measure(int device, struct af *af, const float window[4], struct pdaf_result *out,
    bool *stale_out, uint32_t *focus_out)
{
	if (stale_out != NULL) {
		*stale_out = false;
	}
	if (focus_out != NULL) {
		*focus_out = REDWOOD_CAMERA_NO_FOCUS;
	}
	if (!af->eep_loaded) {
		memset(&af->eep, 0, sizeof(af->eep));
		if (ioctl(device, CAMIOC_G_EEPROM, &af->eep) == 0 && af->eep.probed != 0u) {
			af->eep_loaded = true;
			af_apply_eeprom_bounds(af);
			say("focus: EEPROM loaded valid=%#x csum=%#x af=%u/%u(bounds=%u..%u init=%u) gm=%ux%u dcc=%ux%u(q=%u)",
			    af->eep.valid_mask, af->eep.csum_mask, af->eep.af_inf, af->eep.af_macro,
			    af->far_min, af->near_max, af->init_pos,
			    af->eep.pd_gm_w, af->eep.pd_gm_h, af->eep.pd_dcc_w, af->eep.pd_dcc_h, af->eep.pd_dcc_q);
		}
	}
	if (!af->pd_enabled || af->pdaf_off) {
		return false;
	}
	const size_t need = 4096u * 768u * 5u / 4u;
	if (af->pd_buf == NULL || af->pd_buf_cap < need) {
		uint8_t *nb = realloc(af->pd_buf, need);
		if (nb == NULL) {
			return false;
		}
		af->pd_buf = nb;
		af->pd_buf_cap = need;
	}
	struct redwood_camera_pd_frame req;
	memset(&req, 0, sizeof(req));
	req.user_buf = (uint64_t)(uintptr_t)af->pd_buf;
	req.buf_bytes = (uint32_t)af->pd_buf_cap;
	if (ioctl(device, CAMIOC_G_PD_FRAME, &req) != 0) {
		return false;
	}
	if ((req.flags & REDWOOD_CAM_PD_FLAG_VALID) == 0u ||
	    req.width == 0u || req.height == 0u ||
	    req.copied_bytes < req.stride * req.height) {
		return false;
	}
	if (focus_out != NULL) {
		*focus_out = req.focus;
	}
	/* Reject stale RDI1 PD frames captured before the lens arrived at af->at */
	if (stale_out != NULL && req.focus != REDWOOD_CAMERA_NO_FOCUS && af->at > 0u && req.focus != af->at) {
		*stale_out = true;
		return false;
	}
	float sgn = (af->pd_sign < 0.0f) ? -1.0f : 1.0f;
	if (af->cam3ad != NULL && af->cam3ad->session_ready && af->cam3ad->pdlib_ready) {
		cam3ad_step_pd_resp_t rpd;
		if (cam3ad_client_step_pd(af->cam3ad, req.sequence, af->pd_buf,
		    req.width, req.height, req.stride, req.copied_bytes,
		    window, af->cur_gain > 0.0f ? af->cur_gain : 1.0f, 1.0f,
		    af->cur_exp_sec > 0.0f ? af->cur_exp_sec : 0.016f,
		    (int32_t)req.focus, &rpd)) {
			memset(out, 0, sizeof(*out));
			out->phase_px = rpd.phase_diff;
			out->defocus_dac = rpd.defocus_dac * sgn;
			out->confidence = (rpd.proc_result == 1 && rpd.confidence > 0) ? (uint32_t)rpd.confidence : 0u;
			out->dcc_slope = (fabsf(rpd.phase_diff) > 0.05f) ? fabsf(rpd.defocus_dac / rpd.phase_diff) : 33.9f;
			out->valid = (rpd.proc_result == 1 && out->confidence > 0u);
			if (out->valid) {
				af->last_pd_conf = out->confidence;
				af->last_pd_defocus_dac = out->defocus_dac;
				af->last_pd_ns = mach_absolute_time();
			}
			say("focus: cam3ad-pdlib seq=%llu(r0=%llu) at=%u defocus=%dum(%+.1fdac) pd=%+.2f conf=%u res=%d (%uus)",
			    (unsigned long long)req.sequence, (unsigned long long)req.rdi0_sequence, req.focus,
			    rpd.defocus_um, out->defocus_dac, out->phase_px, out->confidence, rpd.proc_result, rpd.proc_us);
			return out->valid;
		}
	}
	pdaf_compute_2pd(af->pd_buf, req.width, req.height, req.stride, 64u,
	    af->eep_loaded ? &af->eep : NULL,
	    window[0], window[1], window[2], window[3], sgn, out);
	if (out->valid) {
		af->last_pd_conf = out->confidence;
		af->last_pd_defocus_dac = out->defocus_dac;
		af->last_pd_ns = mach_absolute_time();
	}
	say("focus: pdaf seq=%llu(r0=%llu) at=%u pd=%+.2fpx conf=%u dcc=%.2f defocus=%+.0f (L=%.0f R=%.0f)",
	    (unsigned long long)req.sequence, (unsigned long long)req.rdi0_sequence, req.focus,
	    out->phase_px, out->confidence, out->dcc_slope, out->defocus_dac, out->mean_l, out->mean_r);
	return out->valid;
}

static void
af_start_hill(int device, struct af *af, float cur_sharp, float cur_level);

static void
af_start_focus(int device, struct af *af, const float window[4], float cur_sharp, float cur_level,
    bool explicit_tap)
{
	struct pdaf_result pd;
	uint32_t pd_focus = REDWOOD_CAMERA_NO_FOCUS;
	uint32_t min_conf = pdaf_min_confidence(af->cur_gain);

	af_ensure_bounds(af);
	if (af_pdaf_measure(device, af, window, &pd, NULL, &pd_focus) && pd.confidence >= min_conf) {
		uint32_t base = (pd_focus != REDWOOD_CAMERA_NO_FOCUS && pd_focus <= 1023u) ? pd_focus : af->at;
		float abs_def = fabsf(pd.defocus_dac);
		bool was_settled = af->settled;
		af->steps = 0;
		af->settle_retried = false;
		af->used_pdaf = true;
		af->micro_cdaf_active = false;
		af->pdaf_stale_wait = 0u;
		af->pdaf_zc_count = 0u;
		af->pdaf_lowconf_streak = 0u;
		af->pdaf_confirm_pending = false;
		af->pdaf_caf_mode = was_settled && !explicit_tap;
		af->began = mach_absolute_time();
		if (pdaf_is_converged(abs_def, pd.confidence)) {
			af->pos[0] = af->at;
			af->sharp[0] = cur_sharp;
			af->pdaf_ref_level = cur_level;
			af->best = 0u;
			af->state = AF_SETTLE;
			af_go(device, af, af->at);
			return;
		}
		if (pdaf_needs_glitch_confirm(was_settled, explicit_tap, pd.confidence, abs_def)) {
			/* Stock PDLib@+0x1c (conf<450) / >40 DAC handheld glitch guard: hold lens stationary
			 * for 1 frame and require consecutive same-sign confirmation before commanding VCM. */
			af->state = AF_PDAF;
			af->pdaf_iter = 0u;
			af->pdaf_confirm_pending = true;
			af->pdaf_prev_pd = pd.phase_px;
			af->pdaf_prev_abs_pd = fabsf(pd.phase_px);
			return;
		}
		float step = pdaf_compute_step_dac(pd.defocus_dac, pd.confidence, af->cur_gain,
		    af->pdaf_caf_mode, false);
		int32_t dstep = (int32_t)lroundf(step);
		if (dstep == 0 && abs_def > 5.0f) {
			dstep = (pd.defocus_dac > 0.0f) ? 1 : -1;
		}
		if (af->video_recording && !af->user_triggered) {
			/* Smooth cinematic video focus pull (<=48 DAC/step) without jarring focus snap */
			if (dstep > 48) dstep = 48;
			if (dstep < -48) dstep = -48;
		}
		uint32_t target = af_clamp(af, (int32_t)base + dstep);
		if (target != af->at) {
			af->state = AF_PDAF;
			af->pdaf_iter = 1u;
			af->pdaf_prev_pd = pd.phase_px;
			af->pdaf_prev_abs_pd = fabsf(pd.phase_px);
			af_go(device, af, target);
			return;
		}
		/* Already at mechanical/OTP travel limit: lock cleanly without pointless CDAF hunt */
		af->pos[0] = af->at;
		af->sharp[0] = cur_sharp;
		af->pdaf_ref_level = cur_level;
		af->best = 0u;
		af->state = AF_SETTLE;
		af_go(device, af, af->at);
		return;
	}
	af->used_pdaf = false;
	af->micro_cdaf_active = false;
	af->pdaf_confirm_pending = false;
	af_start_hill(device, af, cur_sharp, cur_level);
}

static void
af_start_hill(int device, struct af *af, float cur_sharp, float cur_level)
{
	af_ensure_bounds(af);
	af->used_pdaf = false;
	af->micro_cdaf_active = false;
	uint32_t p0 = af_clamp(af, (int32_t)af->at);
	uint32_t mid = af->far_min + (af->near_max - af->far_min) / 2u;
	/* From far/hyperfocal half, probe +dir (toward mid-field/macro) first; from macro half, probe -dir first. */
	int dir = (p0 > mid) ? -1 : ((p0 + AF_HILL_PROBE <= af->near_max) ? 1 : -1);
	uint32_t p1 = af_clamp(af, (int32_t)p0 + dir * (int32_t)AF_HILL_PROBE);

	af->state = AF_HILL;
	af->steps = 0;
	af->settle_retried = false;
	af->began = mach_absolute_time();
	af->hill_dir = dir;
	af->hill_phase = 1u;
	af->hill_p0 = p0;
	af->hill_s0 = cur_sharp;
	af->hill_level0 = cur_level;
	af->hill_p1 = p1;
	af->hill_s1 = 0.0f;
	af->pos[0] = p0;
	af->sharp[0] = cur_sharp;
	af->next = 0;
	af->best = 0;
	af->below = 0;
	af_go(device, af, p1);
}

static void
af_frame(int device, struct af *af, const struct redwood_camera_frame *f, const uint8_t *raw,
    const float window[4], bool locked, bool af_now, bool win_changed, bool lock_after, bool ae_pending,
    uint32_t fps_milli, uint32_t hfr_div, int64_t focus_cmdid)
{
	float level, sharpness;

	if (f->focus == REDWOOD_CAMERA_NO_FOCUS) {
		return;
	}
	af_ensure_bounds(af);
	af->fps_milli = fps_milli;
	af->exp_long = (f->frame_lines > 0u && f->exposure_lines * 2u > f->frame_lines);
	if (af->at == 0) {
		af->at = f->focus;
	}
	if (af->init_pos == 0) {
		af->init_pos = (f->focus >= 200u && f->focus <= 820u) ? f->focus : AF_HYPERFOCAL;
	}
	uint64_t now = mach_absolute_time();

	/* Handle explicit FocusNow / Tap-to-Focus requests cleanly without double-hunting:
	 * only skip genuinely redundant back-to-back auto FocusNow (non-lock, <800ms since settle);
	 * explicit user tap-to-focus (lock_after or win_changed or >=800ms) ALWAYS re-sweeps! */
	if (af_now) {
		af->lock_after = lock_after;
		if (win_changed || lock_after) {
			af->user_triggered = true;
		}
		bool busy = (af->state == AF_WAIT_AE || af->state == AF_PDAF || af->state == AF_HILL ||
		    af->state == AF_SEARCH || af->state == AF_FINE || af->state == AF_SETTLE);
		if (busy && !win_changed && !lock_after) {
			/* Already converging on the same auto ROI; keep going without restarting */
			af_now = false;
		} else if (!win_changed && !lock_after && af->state == AF_WATCH && af->settled &&
		    af_elapsed_ms(af->settled_at, now) < 800.0) {
			sharpness = isp_sharpness(f, raw, window[0], window[1], window[2], window[3], &level);
			bool dark_or_still_sharp = (level < 12.0f && af->sharpness < 0.002f && sharpness < 0.004f) ||
			    (af->sharpness >= 0.28f && sharpness >= af->sharpness * 0.80f);
			if (dark_or_still_sharp &&
			    level >= af->level * 0.72f && level <= af->level * 1.38f + 4.0f) {
				af->settled_at = now;
				af->unlike = 0;
				say("focus: already sharp at %u (%.3f vs %.3f, cmdid=%lld) — skip re-sweep",
				    af->at, sharpness, af->sharpness, (long long)focus_cmdid);
				return;
			}
			af_start_focus(device, af, window, sharpness, level, win_changed || lock_after);
			return;
		} else if (!af->settled && !win_changed && !lock_after) {
			af->state = AF_WAIT_AE;
			af->ae_wait_frames = 0;
			af->ae_wait_cap = 0;
			af->steady = 0;
			af->last_level = 0.0f;
			return;
		} else {
			sharpness = isp_sharpness(f, raw, window[0], window[1], window[2], window[3], &level);
			if (level < 12.0f && ae_pending) {
				af->state = AF_WAIT_AE;
				af->ae_wait_frames = 0;
				af->ae_wait_cap = 10u;
				af->steady = 0;
				af->last_level = level;
				return;
			}
			af_start_focus(device, af, window, sharpness, level, win_changed || lock_after);
			return;
		}
	}

	if (f->focus != af->at && af->lag < 4u) {
		af->lag++;
		return;
	}
	af->lag = 0;
	if (af->skip > 0u) {
		af->skip--;
		return;
	}
	/* Idle AF_WATCH fast bypass BEFORE isp_sharpness():
	 *   - When locked or lock_after, skip isp_sharpness() completely (0.0 ms).
	 *   - When settled in passive CAF watch, decimate scene-change polling to ~7.5 Hz
	 *     (1 of every 4*hfr_div frames), cutting idle AF CPU by 75% without delaying tap-to-focus. */
	if (af->state == AF_WATCH) {
		if (locked || af->lock_after) {
			af->unlike = 0;
			af->watch_tick = 0;
			return;
		}
		if (af->settled) {
			unsigned wdiv = 4u * (hfr_div > 0u ? hfr_div : 1u);
			if ((af->watch_tick++ % wdiv) != 0u) {
				return;
			}
		} else {
			af->watch_tick = 0;
		}
	} else {
		af->watch_tick = 0;
	}
	sharpness = isp_sharpness(f, raw, window[0], window[1], window[2], window[3], &level);
	af->cur_sharpness = sharpness;
	af->cur_level = level;

	switch (af->state) {
	case AF_WATCH: {
		if (locked || af->lock_after) {
			af->unlike = 0;
			return;
		}
		if (!af->settled) {
			af->state = AF_WAIT_AE;
			af->ae_wait_frames = 0;
			af->ae_wait_cap = 0;
			af->steady = 0;
			af->last_level = level;
			return;
		}
		if (af->sharpness < 0.002f) {
			/* Featureless / pitch-dark scene: stay completely silent until light or texture appears */
			if (sharpness < 0.008f && fabsf(level - af->level) <= fmaxf(af->level * 0.35f, 12.0f)) {
				af->unlike = 0;
				return;
			}
		} else if (sharpness > af->sharpness * (af->video_recording ? 0.76f : 0.82f) &&
		    level > af->level * 0.78f && level < af->level * 1.32f + 4.0f) {
			af->unlike = 0;
			return;
		}
		/* 2 consecutive decimated polls (every 4*hfr_div frames) ~= 133-266ms sustained scene change */
		unsigned trig = 2u;
		if (++af->unlike < trig) {
			return;
		}
		af->user_triggered = false;
		af->state = AF_STEADY;
		af->steady = 0;
		af->last_sharpness = sharpness;
		af->last_level = level;
		return;
	}
	case AF_WAIT_AE: {
		af->ae_wait_frames++;
		bool lv_ok = af->last_level > 0.0f &&
		    fabsf(level - af->last_level) <= 0.08f * fmaxf(af->last_level, 8.0f);
		af->last_level = level;
		if (!ae_pending && lv_ok) {
			af->steady++;
		} else {
			af->steady = 0u;
		}
		/* Require (hfr_div + 2) consecutive stable !ae_pending frames so at 60/120fps we span at least
		 * one full run_3a tick where isp_ae() explicitly confirmed convergence (no odd-frame gap leak!). */
		unsigned div = hfr_div > 0u ? hfr_div : 1u;
		unsigned need_steady = div + 2u;
		unsigned max_wait = (af->ae_wait_cap > 0u) ? (af->ae_wait_cap * div) : (24u * div);
		if (max_wait > 72u) {
			max_wait = 72u;
		}
		if (af->steady >= need_steady || af->ae_wait_frames >= max_wait) {
			af->ae_wait_cap = 0u;
			af_start_focus(device, af, window, sharpness, level, af->lock_after);
		}
		return;
	}
	case AF_STEADY: {
		unsigned want_steady = 3u * (hfr_div > 0u ? hfr_div : 1u);
		if (fabsf(sharpness - af->last_sharpness) < 0.15f * fmaxf(af->last_sharpness, 0.001f) &&
		    fabsf(level - af->last_level) < 0.12f * fmaxf(af->last_level, 8.0f)) {
			af->steady++;
		} else {
			af->steady = 0;
		}
		af->last_sharpness = sharpness;
		af->last_level = level;
		if (af->steady < want_steady) {
			return;
		}
		af_start_focus(device, af, window, sharpness, level, false);
		return;
	}
	case AF_PDAF: {
		struct pdaf_result pd;
		bool stale = false;
		uint32_t pd_focus = REDWOOD_CAMERA_NO_FOCUS;
		uint32_t min_conf = pdaf_min_confidence(af->cur_gain);
		bool meas_ok = af_pdaf_measure(device, af, window, &pd, &stale, &pd_focus);
		bool video_smooth = (af->video_recording && !af->user_triggered);

		if (!meas_ok && stale && af->pdaf_stale_wait < 3u) {
			af->pdaf_stale_wait++;
			return;
		}
		af->pdaf_stale_wait = 0u;

		/* Phase N4 settled-state anti-glitch confirmation: require 2 consecutive same-sign frames */
		if (af->pdaf_confirm_pending) {
			af->pdaf_confirm_pending = false;
			if (!meas_ok || pd.confidence < min_conf ||
			    pdaf_is_converged(fabsf(pd.defocus_dac), pd.confidence) ||
			    (pd.phase_px * af->pdaf_prev_pd <= 0.0f)) {
				af->state = AF_WATCH;
				af->unlike = 0u;
				return;
			}
			float step = pdaf_compute_step_dac(pd.defocus_dac, pd.confidence, af->cur_gain,
			    af->pdaf_caf_mode, false);
			int32_t dstep = (int32_t)lroundf(step);
			if (dstep == 0 && fabsf(pd.defocus_dac) > 5.0f) {
				dstep = (pd.defocus_dac > 0.0f) ? 1 : -1;
			}
			if (video_smooth) {
				if (dstep > 48) dstep = 48;
				if (dstep < -48) dstep = -48;
			}
			uint32_t target = af_clamp(af, (int32_t)af->at + dstep);
			if (target != af->at) {
				af->pdaf_iter = 1u;
				af->pdaf_prev_pd = pd.phase_px;
				af->pdaf_prev_abs_pd = fabsf(pd.phase_px);
				af_go(device, af, target);
				return;
			}
			af->state = AF_WATCH;
			af->unlike = 0u;
			return;
		}

		if (meas_ok && pd.confidence >= min_conf) {
			af->pdaf_lowconf_streak = 0u;
			float abs_pd = fabsf(pd.phase_px);
			float abs_def = fabsf(pd.defocus_dac);
			if (pdaf_is_converged(abs_def, pd.confidence)) {
				af->pos[0] = af->at;
				af->sharp[0] = sharpness;
				af->pdaf_ref_level = level;
				af->best = 0u;
				af->state = AF_SETTLE;
				af_go(device, af, af->at);
				return;
			}
			bool zero_cross = (af->pdaf_prev_pd != 0.0f) && (pd.phase_px * af->pdaf_prev_pd < 0.0f);
			if (zero_cross) {
				/* Stock closed-loop zero-crossing recovery: stay on PDAF with 0.65x reverse
				 * damping (up to 2 crossings, iter<=6) instead of aborting into slow AF_HILL! */
				if (pd.confidence >= 300u && af->pdaf_zc_count < 2u && af->pdaf_iter < 6u) {
					af->pdaf_zc_count++;
					float step = pdaf_compute_step_dac(pd.defocus_dac, pd.confidence,
					    af->cur_gain, af->pdaf_caf_mode, true);
					int32_t dstep = (int32_t)lroundf(step);
					if (dstep == 0) {
						dstep = (pd.defocus_dac > 0.0f) ? 1 : -1;
					}
					if (video_smooth) {
						if (dstep > 48) dstep = 48;
						if (dstep < -48) dstep = -48;
					}
					uint32_t target = af_clamp(af, (int32_t)af->at + dstep);
					if (target != af->at) {
						af->pdaf_iter++;
						af->pdaf_prev_pd = pd.phase_px;
						af->pdaf_prev_abs_pd = abs_pd;
						af_go(device, af, target);
						return;
					}
					af->pos[0] = af->at;
					af->sharp[0] = sharpness;
					af->pdaf_ref_level = level;
					af->best = 0u;
					af->state = AF_SETTLE;
					af_go(device, af, af->at);
					return;
				}
				say("focus: pdaf handoff -> hill after zc=%u (pd=%+.2f prev=%+.2f def=%+.1f conf=%u)",
				    af->pdaf_zc_count, pd.phase_px, af->pdaf_prev_pd, pd.defocus_dac, pd.confidence);
			} else {
				bool converging = (af->pdaf_prev_abs_pd <= 0.0f) ||
				    (abs_pd < af->pdaf_prev_abs_pd * (video_smooth ? 0.92f : 0.85f)) || (abs_def <= 12.0f);
				unsigned max_pdaf_iter = video_smooth ? 10u : 6u;
				if (converging && af->pdaf_iter < max_pdaf_iter) {
					float step = pdaf_compute_step_dac(pd.defocus_dac, pd.confidence,
					    af->cur_gain, af->pdaf_caf_mode, false);
					int32_t dstep = (int32_t)lroundf(step);
					if (dstep == 0) {
						dstep = (pd.defocus_dac > 0.0f) ? 1 : -1;
					}
					if (video_smooth) {
						if (dstep > 48) dstep = 48;
						if (dstep < -48) dstep = -48;
					}
					uint32_t target = af_clamp(af, (int32_t)af->at + dstep);
					if (target != af->at) {
						af->pdaf_iter++;
						af->pdaf_prev_pd = pd.phase_px;
						af->pdaf_prev_abs_pd = abs_pd;
						af_go(device, af, target);
						return;
					}
					af->pos[0] = af->at;
					af->sharp[0] = sharpness;
					af->pdaf_ref_level = level;
					af->best = 0u;
					af->state = AF_SETTLE;
					af_go(device, af, af->at);
					return;
				}
				if (abs_def <= 10.0f) {
					af->pos[0] = af->at;
					af->sharp[0] = sharpness;
					af->pdaf_ref_level = level;
					af->best = 0u;
					af->state = AF_SETTLE;
					af_go(device, af, af->at);
					return;
				}
				say("focus: pdaf handoff -> hill (iter=%u pd=%+.2f prev=%+.2f def=%+.1f conf=%u)",
				    af->pdaf_iter, pd.phase_px, af->pdaf_prev_pd, pd.defocus_dac, pd.confidence);
			}
		} else if (++af->pdaf_lowconf_streak < 2u && af->pdaf_iter < 6u) {
			/* Tolerate 1 transient low-confidence frame before abandoning PDAF */
			return;
		}
		af->pdaf_lowconf_streak = 0u;
		af->used_pdaf = false;
		af_start_hill(device, af, sharpness, level);
		return;
	}
	case AF_HILL: {
		uint32_t near_wall = (af->near_max > 16u) ? (af->near_max - 16u) : af->near_max;
		/* Abort & wait for AE if brightness jumped >25% mid-probe (prevents AE ramp from faking gradient) */
		if (af->hill_phase == 1u && af->hill_level0 > 8.0f &&
		    fabsf(level - af->hill_level0) > 0.25f * af->hill_level0) {
			af->state = AF_WAIT_AE;
			af->ae_wait_frames = 0;
			af->ae_wait_cap = 0;
			af->steady = 0;
			af->last_level = level;
			af_go(device, af, af->hill_p0);
			return;
		}
		if (af->hill_phase == 1u) {
			/* Probed p1 = p0 + dir*AF_HILL_PROBE: unless p1 is already an overwhelming >35% jump, bracket
			 * opposite side p2 = p0 - dir*AF_HILL_PROBE first so AE/noise drift never commits wrong way! */
			af->hill_s1 = sharpness;
			uint32_t p2 = af_clamp(af, (int32_t)af->hill_p0 - af->hill_dir * (int32_t)AF_HILL_PROBE);
			bool can_bracket = (p2 != af->hill_p0 && p2 != af->hill_p1);
			if (sharpness > af->hill_s0 * 1.35f || (!can_bracket && sharpness > af->hill_s0 * 1.03f)) {
				/* Unmistakable uphill confirmed in +dir (or at boundary) */
				af->pos[1] = af->at;
				af->sharp[1] = sharpness;
				af->next = 1u;
				af->best = 1u;
				af->below = 0;
				af->hill_phase = 2u;
				uint32_t nxt = af_clamp(af, (int32_t)af->at + af->hill_dir * (int32_t)AF_HILL_STEP);
				if (nxt != af->at) {
					af_go(device, af, nxt);
					return;
				}
				if (af->at >= near_wall && sharpness < 0.25f) {
					af_search_fast(device, af);
					return;
				}
				af->state = AF_SETTLE;
				af_go(device, af, af->at);
				return;
			}
			if (can_bracket) {
				af->hill_phase = 3u;
				af_go(device, af, p2);
				return;
			}
			/* p0 is at boundary and better than p1 -> fall back if flat or weak macro wall, else settle at p0 */
			if (fabsf(af->hill_s1 - af->hill_s0) <= af->hill_s0 * 0.03f ||
			    (af->hill_p0 >= near_wall && af->hill_s0 < 0.25f)) {
				af_search_fast(device, af);
				return;
			}
			af->state = AF_SETTLE;
			af_go(device, af, af->hill_p0);
			return;
		}
		if (af->hill_phase == 3u) {
			/* Bracketed all 3 symmetric points (p1, p0, p2): compare both sides cleanly! */
			float s2 = sharpness;
			uint32_t p2 = af->at;
			if (af->hill_s1 > af->hill_s0 * 1.03f && af->hill_s1 >= s2) {
				/* p1 (+dir) beats both p0 and p2 -> store monotonic (p2, p0, p1) and climb +dir */
				af->pos[0] = p2;          af->sharp[0] = s2;
				af->pos[1] = af->hill_p0; af->sharp[1] = af->hill_s0;
				af->pos[2] = af->hill_p1; af->sharp[2] = af->hill_s1;
				af->next = 2u;
				af->best = 2u;
				af->below = 0;
				af->hill_phase = 2u;
				uint32_t nxt = af_clamp(af, (int32_t)af->hill_p1 + af->hill_dir * (int32_t)AF_HILL_STEP);
				if (nxt != af->hill_p1) {
					af_go(device, af, nxt);
					return;
				}
				af->state = AF_SETTLE;
				af_go(device, af, af->hill_p1);
				return;
			}
			if (s2 > af->hill_s0 * 1.03f && s2 > af->hill_s1) {
				/* p2 (-dir) beats both p0 and p1 -> store monotonic (p1, p0, p2) and climb -dir */
				af->pos[0] = af->hill_p1; af->sharp[0] = af->hill_s1;
				af->pos[1] = af->hill_p0; af->sharp[1] = af->hill_s0;
				af->pos[2] = p2;          af->sharp[2] = s2;
				af->next = 2u;
				af->best = 2u;
				af->below = 0;
				af->hill_dir = -af->hill_dir;
				af->hill_phase = 2u;
				uint32_t nxt = af_clamp(af, (int32_t)p2 + af->hill_dir * (int32_t)AF_HILL_STEP);
				if (nxt != p2) {
					af_go(device, af, nxt);
					return;
				}
				af->state = AF_SETTLE;
				af_go(device, af, p2);
				return;
			}
			float peak_req = af->settled ? 1.04f : 1.06f;
			if (af->hill_s0 > af->hill_s1 * peak_req && af->hill_s0 > s2 * peak_req) {
				/* p0 strictly beats BOTH neighbors -> true bracketed peak; polish via +/-9 DAC fine pass! */
				af->pos[0] = af->hill_p1; af->sharp[0] = af->hill_s1;
				af->pos[1] = af->hill_p0; af->sharp[1] = af->hill_s0;
				af->pos[2] = p2;          af->sharp[2] = s2;
				af->next = 2u;
				af->best = 1u;
				af_start_fine(device, af, af_peak(af), AF_FINE_SPAN);
				return;
			}
			/* Flat/ambiguous plateau (lens out of focus) -> fast optical-zone 7-point sweep,
			 * except during continuous video recording without explicit tap (never hunt/breathe!) */
			if (af->video_recording && !af->user_triggered) {
				af->state = AF_SETTLE;
				af_go(device, af, af->hill_p0);
				return;
			}
			af_search_fast(device, af);
			return;
		}
		/* hill_phase == 2: monotonic uphill climb */
		if (af->next + 1u < AF_POSITIONS) {
			af->next++;
			af->pos[af->next] = af->at;
			af->sharp[af->next] = sharpness;
		}
		if (sharpness > af->sharp[af->best]) {
			af->best = af->next;
			af->below = 0;
		} else if (sharpness < af->sharp[af->best] * 0.94f) {
			/* Clear drop past peak -> run +/-9 DAC 3-point fine polish for f/1.88 shallow DOF! */
			af_start_fine(device, af, af_peak(af), AF_FINE_SPAN);
			return;
		} else {
			af->below++;
		}
		uint32_t nxt = af_clamp(af, (int32_t)af->at + af->hill_dir * (int32_t)AF_HILL_STEP);
		if (af->below < 2u && af->next + 1u < AF_POSITIONS && nxt != af->at) {
			af_go(device, af, nxt);
			return;
		}
		/* Reached boundary or flat top: avoid locking onto macro wall with weak contrast */
		uint32_t pk = af_peak(af);
		if (pk >= near_wall && af->sharp[af->best] < 0.25f) {
			af_search_fast(device, af);
			return;
		}
		af_start_fine(device, af, pk, AF_FINE_SPAN);
		return;
	}
	case AF_SEARCH: {
		say("focus: coarse %u: sharpness %.4f level %.1f frame %llu", af->at, sharpness, level,
		    (unsigned long long)f->sequence);
		af->sharp[af->next] = sharpness;
		if (sharpness > af->sharp[af->best]) {
			af->best = af->next;
			af->below = 0;
		} else if (af->best >= 1u && sharpness < af->sharp[af->best] * 0.80f) {
			/* Only count fall-off after a true interior peak (best >= 1); never early-abort
			 * on a boundary endpoint (next == 0) that could reflect post-jump transient blur. */
			af->below++;
		}
		if (af->next + 1u < af->count && af->below < 2u) {
			af_go(device, af, af->pos[++af->next]);
			return;
		}
		/* Featureless / pitch-dark scene across all 7 coarse stops: park cleanly at optical hyperfocal */
		if (af->sharp[af->best] < 0.002f) {
			af->state = AF_SETTLE;
			af_go(device, af, af->init_pos ? af->init_pos : AF_HYPERFOCAL);
			return;
		}
		af_start_fine(device, af, af_peak(af), 18u);
		return;
	}
	case AF_FINE: {
		say("focus: fine %u: sharpness %.4f level %.1f frame %llu", af->at, sharpness, level,
		    (unsigned long long)f->sequence);
		af->sharp[af->next] = sharpness;
		if (af->micro_cdaf_active && af->pos[af->next] == af->micro_cdaf_orig_pos) {
			af->micro_cdaf_orig_sharp = sharpness;
		}
		if (sharpness > af->sharp[af->best]) {
			af->best = af->next;
		}
		if (af->next + 1u < af->count) {
			af_go(device, af, af->pos[++af->next]);
			return;
		}
		/* If an endpoint of the 3-point fine bracket strictly won, slide one notch past it (up to 2x)
		 * so shallow f/1.88 DOF never stops on an ascending shoulder (fixes IMG_0217 endpoint miss).
		 * During +/-6 DAC micro-CDAF polish, require >=+8% margin so brightness/handheld noise never slides! */
		float ext_req = af->micro_cdaf_active ? 1.08f : 1.03f;
		if (af->count == 3u && (af->best == 0u || af->best == 2u) && af->fine_ext < 2u &&
		    af->sharp[af->best] > af->sharp[1] * ext_req) {
			int32_t dir = (af->pos[af->best] > af->pos[1]) ? 1 : -1;
			uint32_t step = (af->fine_span > 8u) ? 8u : af->fine_span;
			if (step < 5u) {
				step = 5u;
			}
			uint32_t nxt = af_clamp(af, (int32_t)af->pos[af->best] + dir * (int32_t)step);
			if (nxt != af->pos[af->best]) {
				uint32_t p_mid = af->pos[1], p_best = af->pos[af->best];
				float s_mid = af->sharp[1], s_best = af->sharp[af->best];
				af->pos[0] = p_mid;   af->sharp[0] = s_mid;
				af->pos[1] = p_best;  af->sharp[1] = s_best;
				af->pos[2] = nxt;
				af->best = 1u;
				af->next = 2u;
				af->fine_ext++;
				af_go(device, af, nxt);
				return;
			}
		}
		uint32_t target = af_peak(af);
		if (af->micro_cdaf_active) {
			float orig_s = af->micro_cdaf_orig_sharp;
			if (orig_s <= 0.0f && af->count == 3u && af->pos[1] == af->micro_cdaf_orig_pos) {
				orig_s = af->sharp[1];
			}
			if (target != af->micro_cdaf_orig_pos && orig_s > 0.0f &&
			    af->sharp[af->best] < orig_s * 1.08f) {
				say("focus: micro-cdaf keeping orig %u (best %.4f at %u < +8%% over orig %.4f)",
				    af->micro_cdaf_orig_pos, af->sharp[af->best], af->pos[af->best], orig_s);
				target = af->micro_cdaf_orig_pos;
				af->pos[af->best] = af->micro_cdaf_orig_pos;
				af->sharp[af->best] = orig_s;
				af->micro_cdaf_active = false;
			}
		}
		af->state = AF_SETTLE;
		af_go(device, af, target);
		return;
	}
	case AF_SETTLE: {
		/*
		 * v13 micro-CDAF settle regression guard: if +/-6 DAC micro-CDAF moved away from the
		 * original PDAF DAC and settled WORSE than the original center sharpness, revert cleanly!
		 */
		if (af->micro_cdaf_active) {
			af->micro_cdaf_active = false;
			if (af->at != af->micro_cdaf_orig_pos && af->micro_cdaf_orig_sharp > 0.0f &&
			    sharpness < af->micro_cdaf_orig_sharp) {
				say("focus: micro-cdaf settle dropped at %u (%.3f < orig %.3f) — reverting to %u",
				    af->at, sharpness, af->micro_cdaf_orig_sharp, af->micro_cdaf_orig_pos);
				af->settle_retried = true;
				af->pos[af->best] = af->micro_cdaf_orig_pos;
				af->sharp[af->best] = af->micro_cdaf_orig_sharp;
				af_go(device, af, af->micro_cdaf_orig_pos);
				return;
			}
		}
		/*
		 * Self-verifying settle check for BOTH 2PD PDAF and CDAF paths:
		 * - High-confidence Stock PDLib lock (conf>=700 && |defocus|<=3 DAC) MUST NOT be overridden
		 *   by single-frame handheld CDAF jitter (fixes v12 IMG_0236/0237 false +6 DAC drift!).
		 * - Lower-confidence PDAF (<700) or severe steady-brightness collapse (<65% ref, |dlv|<8%)
		 *   runs ONE guarded +/-6 DAC micro-CDAF polish.
		 * - CDAF path peak drop or weak lit hill-climb: run one 7-point optical sweep.
		 */
		bool pdaf_high_conf_lock = (af->last_pd_conf >= 700u && fabsf(af->last_pd_defocus_dac) <= 3.0f);
		bool lv_stable = (af->pdaf_ref_level <= 1.0f) ||
		    (fabsf(level - af->pdaf_ref_level) < af->pdaf_ref_level * 0.08f);
		bool pdaf_drop = af->used_pdaf && !pdaf_high_conf_lock &&
		    (af->sharp[af->best] >= 0.15f) && lv_stable &&
		    ((af->last_pd_conf < 700u && sharpness < af->sharp[af->best] * 0.78f) ||
		     (sharpness < af->sharp[af->best] * 0.65f));
		if (!af->settle_retried && pdaf_drop) {
			af->settle_retried = true;
			af->used_pdaf = false;
			say("focus: pdaf settle drop at %u (%.3f vs ref %.3f, conf=%u, def=%+.1f, lv=%.1f/%.1f) — running +/-6 DAC micro-CDAF",
			    af->at, sharpness, af->sharp[af->best], af->last_pd_conf, af->last_pd_defocus_dac,
			    level, af->pdaf_ref_level);
			af_start_micro_cdaf(device, af, af->at);
			return;
		}
		bool peak_drop = !af->used_pdaf && (af->sharp[af->best] >= 0.15f && sharpness < af->sharp[af->best] * 0.78f);
		bool weak_lit_hill = !af->used_pdaf && (level >= 20.0f && sharpness < 0.25f && af->steps <= 6u);
		bool allow_resweep = !(af->video_recording && !af->user_triggered);
		if (allow_resweep && !af->settle_retried && (peak_drop || weak_lit_hill)) {
			af->settle_retried = true;
			say("focus: settle verify mismatch at %u (%.3f vs best %.3f at %u, lv=%.1f) — running optical sweep",
			    af->at, sharpness, af->sharp[af->best], af->pos[af->best], level);
			af_search_fast(device, af);
			return;
		}
		af->state = AF_WATCH;
		af->settled = true;
		af->settle_retried = false;
		af->micro_cdaf_active = false;
		af->sharpness = sharpness;
		af->level = level;
		af->unlike = 0;
		af->watch_tick = 1u;
		af->settled_at = now;
		say("focus: the lens at %u after %u moves in %.0f ms (sharpness %.3f, pdaf=%u, best %.3f at %u)", af->at,
		    af->steps, af_elapsed_ms(af->began, now), sharpness, af->used_pdaf ? 1u : 0u,
		    af->sharp[af->best], af->pos[af->best]);
		return;
	}
	}
}

/*
 * v13: Pre-shutter silent 2PD PDLib verification when lens has been settled >1.5s since last PDLib eval.
 * If high-confidence (conf>=750) defocus >=4 DAC is detected, issues ONE bounded VCM move into AF_SETTLE
 * (<100ms mechanical settle) and returns true. Otherwise updates last_pd_* telemetry and returns false (0ms).
 */
static bool
af_pre_shutter_pdaf_check(int device, struct af *af, const float window[4], uint64_t now)
{
	if (af == NULL || !af->settled || !af->pd_enabled || af->state != AF_WATCH) {
		return false;
	}
	if (af->last_pd_ns != 0ull && af_elapsed_ms(af->last_pd_ns, now) <= 1500.0) {
		return false;
	}
	struct pdaf_result pd;
	uint32_t pd_focus = REDWOOD_CAMERA_NO_FOCUS;
	if (!af_pdaf_measure(device, af, window, &pd, NULL, &pd_focus)) {
		return false;
	}
	if (pd.confidence < 750u || fabsf(pd.defocus_dac) < 4.0f) {
		return false;
	}
	uint32_t base = (pd_focus != REDWOOD_CAMERA_NO_FOCUS && pd_focus <= 1023u) ? pd_focus : af->at;
	float step = pdaf_compute_step_dac(pd.defocus_dac, pd.confidence, af->cur_gain, false, false);
	int32_t dstep = (int32_t)lroundf(step);
	if (dstep == 0) {
		dstep = (pd.defocus_dac > 0.0f) ? 1 : -1;
	}
	uint32_t target = af_clamp(af, (int32_t)base + dstep);
	if (target == af->at) {
		return false;
	}
	af->began = now;
	af->steps = 0u;
	af->used_pdaf = true;
	af->settle_retried = true; /* bounded 1-shot correction (<100ms), never triggers CDAF sweep */
	af->micro_cdaf_active = false;
	af->pdaf_ref_level = (af->cur_level > 0.0f) ? af->cur_level : af->level;
	af->pos[0] = target;
	af->sharp[0] = af->cur_sharpness;
	af->best = 0u;
	af->state = AF_SETTLE;
	af_go(device, af, target);
	say("focus: pre-shutter silent PDLib correction %u -> %u (defocus=%+.1fdac conf=%u)",
	    base, target, pd.defocus_dac, pd.confidence);
	return true;
}

/* Optional per-sensor CCM/LSC tuning file under /redwood/fw/camera-<sensor>.isp. */
static void
load_tuning(struct isp *isp, uint32_t sensor)
{
	static const char *const names[] = { "ov02f10", "ov50e40", "ov16a1q", "ov50d40" };
	char path[96];

	if (sensor >= sizeof(names) / sizeof(names[0]) || names[sensor] == NULL) {
		return;
	}
	snprintf(path, sizeof(path), "/redwood/fw/camera-%s.isp", names[sensor]);
	if (isp_load_tuning(isp, path)) {
		say("the %s's colour tuning from %s: %u colour matrices' lights, %u lens shadings'", names[sensor], path,
		    isp->tuning->ccm.lights, isp->tuning->lsc.lights);
	} else {
		say("no colour tuning for the %s (%s): identity CCM, no LSC", names[sensor], path);
		isp_set_ccm(isp, (const float[9]){ 1, 0, 0, 0, 1, 0, 0, 0, 1 });
		isp->lsc.on = false;
	}
}

enum {
	FLASH_ST_IDLE = 0,
	FLASH_ST_PRE_WARMUP = 1,
	FLASH_ST_MAIN_WAIT = 2,
	FLASH_ST_MAIN_FIRE = 3,
};

struct flash_meter {
	int      state;
	bool     legacy_torch;
	unsigned frames;
	uint32_t lines, gain;
	double   amb_key;
	float    amb_wb[3];
	float    amb_digital;
	float    amb_drc;
	uint32_t amb_lines, amb_gain, amb_vts;
	float    led_sens;
	uint32_t target_lines, target_gain, target_vts;
};

static bool
flash_strobe_off(int torch_fd)
{
	if (torch_fd < 0) {
		return false;
	}
	struct redwood_torch_strobe st = {
		.mode = REDWOOD_TORCH_STROBE_OFF,
		.current_ma = 0u,
		.duration_ms = 0u,
		.ch_mask = 0u,
	};
	if (ioctl(torch_fd, TORCHIOC_FLASH_STROBE, &st) == 0) {
		return true;
	}
	uint32_t dark = 0u;
	return write(torch_fd, &dark, sizeof(dark)) == (ssize_t)sizeof(dark);
}

static void
flash_restore_ambient(int device, const struct flash_meter *flash, struct isp *isp)
{
	if (flash == NULL || isp == NULL || flash->legacy_torch || flash->amb_lines < 4u) {
		return;
	}
	if (device >= 0) {
		struct redwood_camera_command c;
		memset(&c, 0, sizeof(c));
		c.command = REDWOOD_CAMERA_EXPOSURE;
		c.a = flash->amb_lines;
		c.b = flash->amb_gain;
		c.c = flash->amb_vts;
		(void)write(device, &c, sizeof(c));
	}
	memcpy(isp->wb, flash->amb_wb, sizeof(isp->wb));
	isp->digital = flash->amb_digital;
	if (flash->amb_drc >= 1.0f) {
		isp_set_drc_direct(isp, flash->amb_drc);
	}
}

static bool
flash_strobe_fire(int torch_fd, uint32_t mode, uint32_t ma, uint32_t ms, bool *used_legacy)
{
	if (torch_fd < 0) {
		return false;
	}
	if (!stream_torch_backoff_allow(true)) {
		return false;
	}
	struct redwood_torch_strobe st = {
		.mode = mode,
		.current_ma = ma,
		.duration_ms = ms,
		.ch_mask = 0u, /* kernel selects SM8750 dual-LED 0x9 */
	};
	if (ioctl(torch_fd, TORCHIOC_FLASH_STROBE, &st) == 0) {
		stream_torch_backoff_record_ok(true);
		if (used_legacy != NULL) {
			*used_legacy = false;
		}
		return true;
	}
	if (errno == ENOTTY) {
		uint32_t full = 1000u;
		if (write(torch_fd, &full, sizeof(full)) == (ssize_t)sizeof(full)) {
			stream_torch_backoff_record_ok(true);
			if (used_legacy != NULL) {
				*used_legacy = true;
			}
			return true;
		}
	}
	(void)stream_torch_backoff_record_fault();
	return false;
}

/* Main-flash photometric exposure & EEPROM-anchored WB math live in camera_m3.{h,c}. */

static bool
flash_wait_for_exposure(struct flash_meter *meter, const struct isp *isp, const struct redwood_camera_frame *f)
{
	const unsigned warmup = 2;
	if (++meter->frames <= warmup) {
		return true;
	}
	if (meter->frames == warmup + 1 && isp_ae_pending(isp, f)) {
		meter->lines = isp->asked_lines;
		meter->gain = isp->asked_gain;
	}
	return meter->lines != 0 && meter->frames <= warmup + ISP_AE_READBACK_FRAMES &&
	    (f->exposure_lines != meter->lines || f->gain != meter->gain);
}

static uint32_t
stream_desired_hw_mode(struct stream *s, uint32_t active_mode, bool hold_mode)
{
	uint32_t sensor = s->camera->sensor;
	double max_fps = 30.0, max_allowed = 0.0, eff_fps;
	int32_t max_out_w = 0, max_out_h = 0;
	bool want_night = false;
	bool want_isz = false;
	bool vid_rec = false;
	bool still_or_flash_busy = false;
	float cur_lux = -1.0f;

	if (sensor == 0u || sensor == 2u) {
		return 0u;
	}
	pthread_mutex_lock(&s->lock);
	max_fps = s->max_fps;
	max_allowed = s->max_allowed_fps;
	want_night = s->still_night_wanted;
	want_isz = s->isz_active;
	vid_rec = s->video_recording;
	still_or_flash_busy = s->flash_lit || (s->stills_wanted > 0);
	cur_lux = s->last_lux;
	for (int i = 0; i < 2; i++) {
		CFDictionaryRef oc = s->out[i].config;
		CFNumberRef cw = oc != NULL ? CFDictionaryGetValue(oc, CFSTR("Width")) : NULL;
		CFNumberRef ch = oc != NULL ? CFDictionaryGetValue(oc, CFSTR("Height")) : NULL;
		int32_t w = 0, h = 0;
		if (cw != NULL && CFGetTypeID(cw) == CFNumberGetTypeID() &&
		    CFNumberGetValue(cw, kCFNumberSInt32Type, &w) && w > max_out_w) {
			max_out_w = w;
		}
		if (ch != NULL && CFGetTypeID(ch) == CFNumberGetTypeID() &&
		    CFNumberGetValue(ch, kCFNumberSInt32Type, &h) && h > max_out_h) {
			max_out_h = h;
		}
	}
	pthread_mutex_unlock(&s->lock);
	eff_fps = (max_allowed > 0.0 && max_allowed < max_fps) ? max_allowed : max_fps;
	if (sensor == 3u) {
		if (want_night && cur_lux >= 430.0f &&
		    stream_switch_on_cached(&g_ttl_night_longexp,
		        "REDWOOD_NIGHT_LONGEXP", "/private/var/tmp/redwood_night_longexp")) {
			return 6u; /* OV50D40 Mode 2 Night UW 6fps long-exposure */
		}
		return eff_fps > 35.0 ? 60u : 0u;
	}
	if (want_night && cur_lux >= 430.0f &&
	    stream_switch_on_cached(&g_ttl_night_longexp,
	        "REDWOOD_NIGHT_LONGEXP", "/private/var/tmp/redwood_night_longexp")) {
		return 10u; /* OV50E40 Mode 3 Night Wide 10fps long-exposure */
	}
	if (eff_fps > 130.0) {
		return cam_slomo240_hw_mode(max_out_w, max_out_h);
	}
	if (eff_fps > 65.0) {
		return 120u;
	}
	if (eff_fps > 35.0) {
		/* Route 4K60 AND 4:3 1920x1440@60 (ARKit / Measure CV3D mode 3, max_out_h > 1080)
		 * onto native 4:3 OV50E40 mode 4060 (4096x3072@60fps) to preserve full HFOV! */
		return (max_out_w >= 2560 || max_out_h > 1080) ? 4060u : 60u;
	}
	/* v58 graduated default ON: true 12.5MP 1x1 2x ISZ via OV50E40 Mode 0 (50MP QBC Remosaic) +
	 * CSID-Lite0 RDI0 center crop with 370/395 lux hysteresis, burst/shutter hold guard, and
	 * instant kill-switch (REDWOOD_ISZ_2X=0 or /private/var/tmp/redwood_isz_2x_off). */
	if (sp_isz2x_should_activate(want_isz, vid_rec, hold_mode || still_or_flash_busy,
	    cur_lux, active_mode == 200u, isp_spectra_isz2x_enabled())) {
		return 200u;
	}
	/* Optional 60fps 12MP Photo viewfinder via OV50E40 mode 2 (4096x3072@60fps + 2PD PDAF, fll_min=3128) */
	if (stream_switch_on_cached(&g_ttl_photo_60fps,
	    "REDWOOD_PHOTO_60FPS", "/private/var/tmp/redwood_photo_60fps")) {
		return 4060u;
	}
	return 0u;
}

static bool
stream_load_eeprom_lsc_file(cam3ad_lsc_table_t *out)
{
	static const char *const paths[] = {
		"/redwood/fw/ov50e40_eeprom.bin",
		"/private/var/tmp/ov50e40_eeprom.bin",
	};
	for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		int fd = open(paths[i], O_RDONLY);
		if (fd < 0) {
			continue;
		}
		uint8_t buf[4096];
		ssize_t n = read(fd, buf, sizeof(buf));
		close(fd);
		if (n >= (ssize_t)CAM3AD_OV50E40_LSC_MIN_BYTES &&
		    cam3ad_lsc_parse_ov50e40_eeprom(buf, (size_t)n, out)) {
			return true;
		}
	}
	return false;
}

static uint16_t
stream_lsc_float_to_q10(float g)
{
	if (!isfinite(g) || g <= 0.0f) {
		return (uint16_t)CAM3AD_LSC_UNITY_Q10;
	}
	float scaled = g * (float)CAM3AD_LSC_UNITY_Q10;
	if (scaled < (float)CAM3AD_LSC_MIN_Q10) {
		return (uint16_t)CAM3AD_LSC_MIN_Q10;
	}
	if (scaled > (float)CAM3AD_LSC_MAX_Q10) {
		return (uint16_t)CAM3AD_LSC_MAX_Q10;
	}
	return (uint16_t)(scaled + 0.5f);
}

static void
stream_update_fe_lsc(const struct isp *isp, uint32_t sensor_id, float lux, float cct,
    bool hw_isz_2x, bool isp_lsc_already_cropped, bool *probed_static, bool *isz_state,
    const char **lsc_src, float *last_lux, float *last_cct, cam3ad_lsc_table_t *lsc_out)
{
	const bool isz = (sensor_id == 1u) && hw_isz_2x;
	if (isz_state != NULL && isz != *isz_state) {
		*isz_state = isz;
		*probed_static = false;
		*lsc_src = NULL;
		*last_lux = -1000.0f;
		*last_cct = -1000.0f;
		lsc_out->valid = false;
	}
	if (!*probed_static) {
		*probed_static = true;
		if (sensor_id == 1u) {
			if (stream_load_eeprom_lsc_file(lsc_out)) {
				if (isz) {
					(void)cam3ad_lsc_crop_center_50_q10(lsc_out, lsc_out);
					*lsc_src = "eeprom-isz2x";
				} else {
					*lsc_src = "eeprom";
				}
				return;
			}
			/* Align FrontEndLSC 100% with Titan 980 SPG4 Stage 0 OFE_LSC (R/G=1.0462, B/G=0.9802),
			 * eliminating the -3.3% B/G mismatch from uncalibrated lsc502_tfe_v2 tuning! */
			cam3ad_lsc_init_ov50e40_ofe_hw(lsc_out);
			if (isz) {
				(void)cam3ad_lsc_crop_center_50_q10(lsc_out, lsc_out);
				*lsc_src = "ofe_hw-isz2x";
			} else {
				*lsc_src = "ofe_hw";
			}
			return;
		}
	}
	if (*lsc_src != NULL && lsc_out->valid &&
	    (strncmp(*lsc_src, "eeprom", 6) == 0 || strncmp(*lsc_src, "ofe_hw", 6) == 0)) {
		return;
	}
	float use_lux = (lux >= 0.0f && isfinite(lux)) ? lux : 250.0f;
	float use_cct = (cct >= 1500.0f && isfinite(cct)) ? cct : 4500.0f;
	if (lsc_out->valid &&
	    fabsf(use_lux - *last_lux) < 5.0f &&
	    fabsf(use_cct - *last_cct) < 100.0f) {
		return;
	}
	uint16_t q10[CAM3AD_LSC_CHANNELS][CAM3AD_LSC_GRID_H][CAM3AD_LSC_GRID_W];
	if (isp->tuning != NULL && isp->tuning->lsc.lights > 0u) {
		const struct isp_tune_set *set = &isp->tuning->lsc;
		uint32_t li = set->lights - 1u;
		for (uint32_t i = 0; i < set->lights; i++) {
			if (use_lux <= set->light[i].lux_to) {
				li = i;
				break;
			}
		}
		uint32_t ci = set->light[li].ccts - 1u;
		for (uint32_t j = 0; j < set->light[li].ccts; j++) {
			if (use_cct <= set->light[li].cct_to[j]) {
				ci = j;
				break;
			}
		}
		const float *v = set->light[li].v[ci];
		if (v != NULL) {
			const size_t plane = (size_t)CAM3AD_LSC_GRID_H * (size_t)CAM3AD_LSC_GRID_W;
			for (uint32_t c = 0; c < CAM3AD_LSC_CHANNELS; c++) {
				for (uint32_t y = 0; y < CAM3AD_LSC_GRID_H; y++) {
					for (uint32_t x = 0; x < CAM3AD_LSC_GRID_W; x++) {
						q10[c][y][x] = stream_lsc_float_to_q10(
						    v[(size_t)c * plane + (size_t)y * CAM3AD_LSC_GRID_W + x]);
					}
				}
			}
			if (cam3ad_lsc_set_q10(lsc_out, q10)) {
				if (isz) {
					(void)cam3ad_lsc_crop_center_50_q10(lsc_out, lsc_out);
					*lsc_src = "tuning-isz2x";
				} else {
					*lsc_src = "tuning";
				}
				*last_lux = use_lux;
				*last_cct = use_cct;
				return;
			}
		}
	}
	if (isp->lsc.on) {
		for (uint32_t y = 0; y < CAM3AD_LSC_GRID_H; y++) {
			for (uint32_t x = 0; x < CAM3AD_LSC_GRID_W; x++) {
				uint16_t gr_gb = stream_lsc_float_to_q10(isp->lsc.gain[1][y][x]);
				q10[0][y][x] = stream_lsc_float_to_q10(isp->lsc.gain[0][y][x]);
				q10[1][y][x] = gr_gb;
				q10[2][y][x] = gr_gb;
				q10[3][y][x] = stream_lsc_float_to_q10(isp->lsc.gain[2][y][x]);
			}
		}
		if (cam3ad_lsc_set_q10(lsc_out, q10)) {
			if (isz && !isp_lsc_already_cropped) {
				(void)cam3ad_lsc_crop_center_50_q10(lsc_out, lsc_out);
			}
			*last_lux = use_lux;
			*last_cct = use_cct;
			*lsc_src = isz ? "tuning-isz2x" : "tuning";
		}
	}
}

static inline uint64_t
stream_ticks_to_ns(uint64_t ticks, mach_timebase_info_data_t tb)
{
	return cam_ticks_to_ns_safe(ticks, tb.numer, tb.denom);
}

static inline uint64_t
stream_ns_to_ticks(uint64_t ns, mach_timebase_info_data_t tb)
{
	if (tb.numer == 0u) {
		return ns;
	}
	return (uint64_t)(((__uint128_t)ns * (__uint128_t)tb.denom + (tb.numer / 2u)) / (__uint128_t)tb.numer);
}

static void
stream_gyro_release(int *gyro_fd, bool *gyro_acquired)
{
	if (*gyro_fd >= 0) {
		if (*gyro_acquired) {
			struct rw_gyro_ctl ctl;
			memset(&ctl, 0, sizeof(ctl));
			ctl.enable = 0u;
			(void)ioctl(*gyro_fd, SNSIOC_GYRO_CTL, &ctl);
			*gyro_acquired = false;
		}
		close(*gyro_fd);
		*gyro_fd = -1;
	}
}

/*
 * 60-second per-sensor warm-start cache: remembers converged exposure/gain/VTS/WB/CCM/focus/Auto-FPS
 * across stream stop/start cycles (mode transitions, brief backgrounding, post-capture reconnects).
 * Pre-written into /dev/redwood-camera BEFORE first CAMIOC_CAPTURE so kernel nx_live_start_locked()
 * programs OV50E40 + DW9784 at warm values before Frame 1 is exposed — eliminating the 1s dark flash!
 */
#define CAM_WARM_TTL_NS (60ULL * 1000000000ULL)

struct cam_warm_state {
	bool     valid;
	uint64_t saved_ns;
	uint32_t sensor;
	uint32_t active_mode;
	uint32_t width;
	uint32_t height;
	uint32_t line_ns;
	uint32_t fll_min;
	uint32_t fll_max;
	uint32_t margin;
	uint32_t gain_unity;
	uint32_t gain_max;
	uint64_t exp_ns;
	float    gain_x;
	uint64_t frame_ns;
	uint32_t focus_pos;
	bool     focus_valid;
	float    wb[3];
	float    ccm[3][3];
	bool     has_ccm;
	float    lux;
	float    cct;
	float    drc;
	float    digital;
	bool     lowlight_30fps;
};

static pthread_mutex_t g_cam_warm_lock = PTHREAD_MUTEX_INITIALIZER;
static struct cam_warm_state g_cam_warm_cache[4];

static void
cam_warm_save(uint32_t sensor, uint32_t active_mode, const struct redwood_camera_frame *f,
    const struct isp *isp, float lux, float cct, const struct af *af, bool lowlight_30fps)
{
	if (sensor > 3u || f == NULL || isp == NULL ||
	    f->exposure_lines == 0u || f->line_ns == 0u || f->gain == 0u || f->gain_unity == 0u) {
		return;
	}
	struct cam_warm_state w;
	memset(&w, 0, sizeof(w));
	w.valid = true;
	w.saved_ns = stream_now_ns();
	w.sensor = sensor;
	w.active_mode = active_mode;
	w.width = f->width;
	w.height = f->height;
	w.line_ns = f->line_ns;
	w.fll_min = f->frame_lines_min;
	w.fll_max = f->frame_lines_max;
	w.margin = f->margin;
	w.gain_unity = f->gain_unity;
	w.gain_max = f->gain_max;
	w.exp_ns = (uint64_t)f->exposure_lines * (uint64_t)f->line_ns;
	w.gain_x = (float)f->gain / (float)f->gain_unity;
	uint32_t cur_fll = (f->frame_lines >= f->frame_lines_min) ? f->frame_lines : f->frame_lines_min;
	w.frame_ns = (uint64_t)cur_fll * (uint64_t)f->line_ns;
	if (af != NULL && sensor == 1u && af->at >= AF_FAR_MIN_DEFAULT && af->at <= AF_NEAR_MAX_DEFAULT) {
		w.focus_pos = af->at;
		w.focus_valid = true;
	} else if (sensor == 1u && f->focus != REDWOOD_CAMERA_NO_FOCUS &&
	    f->focus >= AF_FAR_MIN_DEFAULT && f->focus <= AF_NEAR_MAX_DEFAULT) {
		w.focus_pos = f->focus;
		w.focus_valid = true;
	}
	w.wb[0] = (isfinite(isp->wb[0]) && isp->wb[0] >= 0.5f && isp->wb[0] <= 6.0f) ? isp->wb[0] : 1.0f;
	w.wb[1] = 1.0f;
	w.wb[2] = (isfinite(isp->wb[2]) && isp->wb[2] >= 0.5f && isp->wb[2] <= 6.0f) ? isp->wb[2] : 1.0f;
	if (isfinite(isp->ccm[0][0]) && isp->ccm[0][0] > 0.5f &&
	    isfinite(isp->ccm[1][1]) && isp->ccm[1][1] > 0.5f &&
	    isfinite(isp->ccm[2][2]) && isp->ccm[2][2] > 0.5f) {
		memcpy(w.ccm, isp->ccm, sizeof(w.ccm));
		w.has_ccm = true;
	}
	w.lux = isfinite(lux) ? lux : -1.0f;
	w.cct = isfinite(cct) ? cct : -1.0f;
	w.drc = (isfinite(isp->drc) && isp->drc >= 1.0f && isp->drc <= 3.0f) ? isp->drc : 1.0f;
	w.digital = (isfinite(isp->digital) && isp->digital >= 1.0f && isp->digital <= 4.0f) ? isp->digital : 1.0f;
	w.lowlight_30fps = lowlight_30fps;

	pthread_mutex_lock(&g_cam_warm_lock);
	g_cam_warm_cache[sensor] = w;
	pthread_mutex_unlock(&g_cam_warm_lock);
}

#define CAM_WARM_CROSS_TTL_NS (10ULL * 1000000000ULL)

static bool
cam_warm_load_or_cross_sensor(uint32_t sensor, struct cam_warm_state *out, bool *cross_sensor_out)
{
	if (cross_sensor_out != NULL) {
		*cross_sensor_out = false;
	}
	if (out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	if (sensor > 3u) {
		return false;
	}
	uint64_t now = stream_now_ns();
	uint32_t peer = (sensor == 1u) ? 3u : ((sensor == 3u) ? 1u : 0u);
	struct cam_warm_state own, pw;
	memset(&own, 0, sizeof(own));
	memset(&pw, 0, sizeof(pw));

	pthread_mutex_lock(&g_cam_warm_lock);
	own = g_cam_warm_cache[sensor];
	if (peer >= 1u && peer <= 3u) {
		pw = g_cam_warm_cache[peer];
	}
	pthread_mutex_unlock(&g_cam_warm_lock);

	bool own_fresh = own.valid && now >= own.saved_ns && (now - own.saved_ns) <= CAM_WARM_TTL_NS;
	bool peer_fresh = (peer != 0u) && pw.valid && now >= pw.saved_ns &&
	    (now - pw.saved_ns) <= CAM_WARM_CROSS_TTL_NS;
	bool use_peer = peer_fresh && (!own_fresh || pw.saved_ns > own.saved_ns);

	if (use_peer) {
		struct cam_warm_handoff_in hi;
		struct cam_warm_handoff_out ho;
		memset(&hi, 0, sizeof(hi));
		hi.src_sensor = peer;
		hi.dst_sensor = sensor;
		hi.src_exp_ns = pw.exp_ns;
		hi.src_gain_x = pw.gain_x;
		hi.src_wb[0] = pw.wb[0];
		hi.src_wb[1] = pw.wb[1];
		hi.src_wb[2] = pw.wb[2];
		hi.src_lux = pw.lux;
		hi.src_cct = pw.cct;
		hi.src_drc = pw.drc;
		if (cam_warm_handoff_transfer(&hi, &ho)) {
			struct cam_warm_state syn;
			memset(&syn, 0, sizeof(syn));
			/* Preserve dst sensor's cached timing/AF anchor when previously seen */
			if (own.valid && own.line_ns > 0u && own.fll_min > own.margin) {
				syn = own;
			} else {
				syn.active_mode = ~0u;
			}
			syn.valid = true;
			syn.saved_ns = pw.saved_ns;
			syn.sensor = sensor;
			syn.exp_ns = ho.dst_exp_ns;
			syn.gain_x = ho.dst_gain_x;
			syn.frame_ns = 0ULL;
			syn.wb[0] = ho.dst_wb[0];
			syn.wb[1] = ho.dst_wb[1];
			syn.wb[2] = ho.dst_wb[2];
			syn.has_ccm = false; /* never carry source sensor CCM across OV50D40 <-> OV50E40 */
			syn.lux = ho.dst_lux;
			syn.cct = ho.dst_cct;
			syn.drc = ho.dst_drc;
			syn.lowlight_30fps = pw.lowlight_30fps;
			*out = syn;
			if (cross_sensor_out != NULL) {
				*cross_sensor_out = true;
			}
			return true;
		}
	}
	if (!own_fresh) {
		return false;
	}
	*out = own;
	return true;
}

static bool
cam_warm_apply_pre(int device, uint32_t sensor, uint32_t active_mode,
    const struct redwood_camera_profile *profile, bool allow_lowlight_autofps,
    const struct cam_warm_state *w, struct isp *isp, struct af *af,
    float *lux_io, float *cct_io, cam3ad_autofps_state_t *auto_fps)
{
	if (w == NULL || !w->valid || profile == NULL || isp == NULL) {
		return false;
	}
	if (w->wb[0] > 0.5f && w->wb[2] > 0.5f) {
		isp->wb[0] = w->wb[0];
		isp->wb[1] = 1.0f;
		isp->wb[2] = w->wb[2];
	}
	if (w->has_ccm) {
		memcpy(isp->ccm, w->ccm, sizeof(isp->ccm));
	}
	if (w->drc >= 1.0f) {
		isp_set_drc_direct(isp, w->drc);
	}
	if (sensor == 2u && isfinite(w->digital) && w->digital >= 1.0f && w->digital <= 4.0f) {
		isp->digital = w->digital;
	}
	if (lux_io != NULL && w->lux >= 0.0f) {
		*lux_io = w->lux;
	}
	if (cct_io != NULL && w->cct >= 1500.0f) {
		*cct_io = w->cct;
	}
	if (auto_fps != NULL) {
		auto_fps->lowlight_30fps = allow_lowlight_autofps && w->lowlight_30fps;
		auto_fps->enter_streak = 0u;
		auto_fps->exit_streak = 0u;
	}
	if (sensor == 1u && w->focus_valid &&
	    w->focus_pos >= AF_FAR_MIN_DEFAULT && w->focus_pos <= AF_NEAR_MAX_DEFAULT) {
		struct redwood_camera_command fc;
		memset(&fc, 0, sizeof(fc));
		fc.command = REDWOOD_CAMERA_FOCUS;
		fc.a = w->focus_pos;
		(void)write(device, &fc, sizeof(fc));
		if (af != NULL) {
			af->at = w->focus_pos;
		}
	}
	bool applied_exp = false;
	if (w->active_mode == active_mode && w->width == profile->width && w->height == profile->height &&
	    w->line_ns > 0u && w->fll_min > w->margin) {
		uint32_t max_fll = 0u;
		if (sensor == 2u) {
			max_fll = (allow_lowlight_autofps && auto_fps != NULL && auto_fps->lowlight_30fps)
			    ? (w->fll_min * 2u) : w->fll_min;
		} else if (profile->fps_milli >= 55000u) {
			max_fll = (allow_lowlight_autofps && auto_fps != NULL && auto_fps->lowlight_30fps)
			    ? (w->fll_min * 2u) : w->fll_min;
		}
		uint32_t w_lines = 0u, w_gain = 0u, w_vts = 0u;
		if (cam3ad_warm_convert_exposure(w->exp_ns, w->gain_x, w->frame_ns,
		    w->line_ns, w->fll_min, w->fll_max, max_fll, w->margin,
		    w->gain_unity, w->gain_max, &w_lines, &w_gain, &w_vts)) {
			struct redwood_camera_command ec;
			memset(&ec, 0, sizeof(ec));
			ec.command = REDWOOD_CAMERA_EXPOSURE;
			ec.a = w_lines;
			ec.b = w_gain;
			ec.c = (w_vts > w->fll_min) ? w_vts : 0u;
			(void)write(device, &ec, sizeof(ec));
			isp->asked_lines = w_lines;
			isp->asked_gain = w_gain;
			isp->asked_frame_lines = ec.c;
			applied_exp = true;
			double age_s = (double)(stream_now_ns() - w->saved_ns) * 1e-9;
			say("stream: warm-start s%u mode %u (age=%.1fs exp=%u gain=%#x vts=%u focus=%u wb=%.2f/%.2f lux=%.0f lowlight=%u)",
			    sensor, active_mode, age_s, w_lines, w_gain, w_vts,
			    w->focus_valid ? w->focus_pos : 0u, w->wb[0], w->wb[2],
			    w->lux >= 0.0f ? w->lux : 0.0f,
			    (auto_fps != NULL && auto_fps->lowlight_30fps) ? 1u : 0u);
		}
	}
	return applied_exp;
}

/* Backfill lightweight isp_stats (mean[0..2] + center-weighted key in 10-bit scale) from
 * the 64x48 14-bit BG grid in <0.02 ms, eliminating redundant 12ms isp_measure() when cam3ad is active. */
static void
fill_isp_stats_from_bg(const cam3ad_bg_cell_t grid[CAM3AD_BG_CELLS], struct isp_stats *s)
{
	if (grid == NULL || s == NULL) {
		return;
	}
	double sr = 0.0, sg = 0.0, sb = 0.0, logs = 0.0, log_w = 0.0;
	uint64_t cnt = 0ULL;
	for (uint32_t cy = 0u; cy < CAM3AD_BG_H; cy++) {
		bool in_y = (cy >= 10u && cy <= 37u);
		for (uint32_t cx = 0u; cx < CAM3AD_BG_W; cx++) {
			const cam3ad_bg_cell_t *c = &grid[cy * CAM3AD_BG_W + cx];
			if (c->valid_cnt == 0u) {
				continue;
			}
			double inv = 1.0 / ((double)c->valid_cnt * 16.0); /* 14-bit -> 10-bit above black */
			double mr = (double)c->r_sum * inv;
			double mg = (double)(c->gr_sum + c->gb_sum) * (0.5 * inv);
			double mb = (double)c->b_sum * inv;
			sr += mr;
			sg += mg;
			sb += mb;
			cnt++;
			double cw = (in_y && cx >= 13u && cx <= 50u) ? 2.0 : 1.0;
			logs += cw * log(mg > 20.0 ? mg : 20.0);
			log_w += cw;
		}
	}
	if (cnt > 0ULL) {
		s->mean[0] = sr / (double)cnt;
		s->mean[1] = sg / (double)cnt;
		s->mean[2] = sb / (double)cnt;
		s->cells = (uint32_t)cnt;
	}
	if (log_w > 0.0) {
		s->key = exp(logs / log_w);
	}
}

/*
 * Normalize V53 (iPhone18,1) FrontUltraWideCamera 1.5854922x Center Stage default crop back
 * to 1.00x native OV16A1Q sensor width (+59% linear FOV / 2.53x area, zero distortion/black bars).
 */
static float
stream_normalize_front_zoom(uint32_t sensor, float zoom, bool raw_override, float zbase)
{
	if (sensor != 2u || raw_override) {
		return zoom;
	}
	float base = (isfinite(zbase) && zbase >= 1.0f && zbase <= 4.0f) ? zbase : 1.5854922f;
	if (!isfinite(zoom) || zoom <= base * 1.02f) {
		return 1.0f;
	}
	float eff = zoom / base;
	return eff < 1.0f ? 1.0f : eff;
}
static void *
worker(void *context)
{
	CMBaseObjectRef o = context;
	struct stream *s = stream_of(o);
	struct redwood_camera_profile profile;
	struct redwood_camera_capture capture;
	struct isp isp;
	struct isp_eis eis = { 0 };
	struct isp_action_eis action_eis;
	struct isp_timelapse tl = { 0 };
	struct isp_av_sync av_sync;
	struct flash_meter flash = { 0 };
	struct isp_stats st = { 0 };
	uint8_t *buffer = NULL;
	size_t bytes = 0, bytes_cap = 0;
	uint32_t tuned_for = ~0u;
	uint64_t last_pts_ticks = 0;
	uint64_t last_pts_ns = 0;
	uint64_t worker_start_ns = stream_now_ns();
	bool first_frame_logged = false;
	struct cam_ois_tracker ois_trk;
	struct cam_av_drift_guard drift_guard;
	struct cam_zoom_smoother zsmooth;
	struct cam_multicam_switch_guard sw_guard;
	struct cam_pool_bp_ctrl out_bp[OUTPUTS];
	cam_ois_tracker_init(&ois_trk);
	cam_av_drift_guard_init(&drift_guard, CAM_AV_DRIFT_GUARD_MAX_NS);
	cam_zoom_smoother_init(&zsmooth);
	cam_multicam_switch_guard_init(&sw_guard);
	for (int bi = 0; bi < OUTPUTS; bi++) {
		cam_pool_bp_init(&out_bp[bi]);
	}
	int gyro_fd = -1;
	bool gyro_acquired = false;
	uint64_t gyro_seq = 0;
	bool ois_movie_off = rigging_switch_on("REDWOOD_OIS_MOVIE_OFF", "/private/var/tmp/redwood_ois_movie_off");
	bool video_eis_off = rigging_switch_on("REDWOOD_VIDEO_EIS_OFF", "/private/var/tmp/redwood_video_eis_off");
	bool p010_eis_off = rigging_switch_on("REDWOOD_P010_EIS_OFF", "/private/var/tmp/redwood_p010_eis_off");
	bool action_mode_env = rigging_switch_on("REDWOOD_ACTION_MODE", "/private/var/tmp/redwood_action_mode");
	uint32_t tl_env_iv = 0u;
	{
		char ebuf[16];
		const char *ev = rigging_switch_value("REDWOOD_VIDEO_EIS",
		    "/private/var/tmp/redwood_video_eis", ebuf, sizeof(ebuf));
		if (ev != NULL && atoi(ev) == 0) {
			video_eis_off = true;
		}
		const char *tv = rigging_switch_value("REDWOOD_TIMELAPSE",
		    "/private/var/tmp/redwood_timelapse", ebuf, sizeof(ebuf));
		if (tv != NULL) {
			int iv = atoi(tv);
			if (iv > 0) {
				tl_env_iv = (iv == 1) ? 15u : (uint32_t)iv;
			}
		}
	}
	float eis_default_ro = (s->camera->sensor == 1u) ? 0.01637f : 0.0280f;
	float saved_zoom_base_digital = 0.0f;
	struct cam_video_hdr_eis_tracker hdr_eis_trk;
	struct cam_zoom_drag_guard zguard;
	struct cam_hfr_hdr_pacing_monitor pacing_mon;
	uint64_t pacing_prev_refused = 0ULL;
	uint32_t pacing_window_frames = 0u;
	uint32_t last_primary_w = 0u, last_primary_h = 0u, last_primary_pf = 0u;
	cam_video_hdr_eis_tracker_init(&hdr_eis_trk);
	cam_zoom_drag_guard_init(&zguard);
	cam_pacing_mon_init(&pacing_mon, 0u, 0u, 30u, CAM_COLOR_TAG_BT709_VIDEO);
	isp_action_eis_reset(&action_eis, (float)s->camera->field_of_view, eis_default_ro);
	float lux = -1, cct = -1;
	struct af af = { 0 };
	struct cam3ad_client cam3ad;
	cam3ad_lsc_table_t fe_lsc;
	bool fe_lsc_probed_static = false;
	bool fe_lsc_isz_state = false;
	const char *fe_lsc_src = NULL;
	float fe_lsc_last_lux = -1000.0f;
	float fe_lsc_last_cct = -1000.0f;
	float isp_lsc_full_rgb[3][CAM3AD_LSC_GRID_H][CAM3AD_LSC_GRID_W];
	bool isp_lsc_full_valid = false;
	bool isp_lsc_isz_applied = false;
	cam3ad_bg_cell_t *bg_grid = malloc(sizeof(cam3ad_bg_cell_t) * CAM3AD_BG_CELLS);
	cam3ad_bg_cell_t *aec_bg_grid = malloc(sizeof(cam3ad_bg_cell_t) * CAM3AD_BG_CELLS);
	uint32_t active_mode = stream_desired_hw_mode(s, 0u, false);
	int device = camera_native_open_mode(s->camera->sensor, active_mode, &profile);

	memset(&fe_lsc, 0, sizeof(fe_lsc));
	memset(isp_lsc_full_rgb, 0, sizeof(isp_lsc_full_rgb));
	cam3ad_client_init(&cam3ad);
	af.cam3ad = &cam3ad;
	af.far_min = AF_FAR_MIN_DEFAULT;
	af.near_max = AF_NEAR_MAX_DEFAULT;
	af.cur_gain = 1.0f;
	af.cur_exp_sec = 0.016f;
	pthread_setname_np("redwood-camera");
	(void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
	if (device < 0) {
		int open_err = errno;
		say("no %s (%s): no frames", REDWOOD_CAMERA_DEVICE, strerror(open_err));
		if (open_err != EBUSY) {
			pthread_mutex_lock(&g_probe_cache_lock);
			cam_probe_cache_invalidate(&g_probe_cache, s->camera->sensor);
			pthread_mutex_unlock(&g_probe_cache_lock);
		}
		free(aec_bg_grid);
		free(bg_grid);
		cam3ad_client_close(&cam3ad);
		pthread_mutex_lock(&s->lock);
		if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == CAM_STREAM_ACTIVE) {
			__atomic_store_n(&s->state, CAM_STREAM_FAULTED, __ATOMIC_RELEASE);
		}
		pthread_mutex_unlock(&s->lock);
		return NULL;
	}
	say("stream: live sensor %u mode %u (%ux%u @ %.2f fps, pdaf=%u)", s->camera->sensor, active_mode,
	    profile.width, profile.height, profile.fps_milli / 1000.0,
	    (profile.info_flags & REDWOOD_CAM_INFO_FLAG_PDAF_2PD) != 0u ? 1u : 0u);
	isp_av_sync_reset(&av_sync,
	    profile.fps_milli > 0u ? (1000000000000ULL / profile.fps_milli) : 33333333ULL,
	    2000000LL);
	af.pd_enabled = (profile.info_flags & REDWOOD_CAM_INFO_FLAG_PDAF_2PD) != 0u;
	af.pd_sign = 1.0f;
	{
		char sbuf[16];
		const char *sv = rigging_switch_value("REDWOOD_PDAF_SIGN",
		    "/private/var/tmp/redwood_pdaf_sign", sbuf, sizeof(sbuf));
		if (sv != NULL && atoi(sv) < 0) {
			af.pd_sign = -1.0f;
		}
	}
	bytes = bytes_cap = sizeof(struct redwood_camera_frame) + (size_t)profile.stride * profile.height;
	buffer = malloc(bytes_cap);
	if (buffer == NULL) {
		free(aec_bg_grid);
		free(bg_grid);
		cam3ad_client_close(&cam3ad);
		camera_native_stop(device);
		pthread_mutex_lock(&s->lock);
		if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == CAM_STREAM_ACTIVE) {
			__atomic_store_n(&s->state, CAM_STREAM_FAULTED, __ATOMIC_RELEASE);
		}
		pthread_mutex_unlock(&s->lock);
		return NULL;
	}
	uint32_t consecutive_failures = 0u;
	uint32_t capture_reopens = 0u;
	mach_timebase_info_data_t tb;
	uint64_t got = 0, pace_from = 0, longest = 0, work = 0, rendering = 0;
	uint32_t pace_frames = 0, skipped = 0, last_sequence = 0;
	/* Zero-idle-RAM 5F/8F MFNR & 4N+2S DeghostHDR burst RAW10 collection state (v56 M3+M4 + SPG4 fallback) */
	struct still_job *burst_jobs[OUTPUTS];
	unsigned burst_job_count = 0u;
	unsigned burst_have = 0u;
	unsigned burst_target = 5u;
	uint32_t burst_raw_bytes = 0u;
	uint32_t burst_sensor = 0u;
	sp_m3_still_mode_t burst_m3_mode = SP_M3_STILL_NONE;
	sp_m3_hdr_bracket_state_t hdr_brk;
	memset(&hdr_brk, 0, sizeof(hdr_brk));
	float last_bhist_clip_pct = 0.0f;
	sp_m3_preview_luma_t last_preview_luma;
	memset(&last_preview_luma, 0, sizeof(last_preview_luma));
	uint32_t last_preview_luma_sensor = 0u;
	struct cam3ad_sensor_guard cam3ad_guard;
	cam3ad_guard_init(&cam3ad_guard);
	bool live_photo_on = rigging_switch_on("REDWOOD_LIVE_PHOTO", "/private/var/tmp/redwood_live_photo");
	cam3ad_step_3a_resp_t last_aec_log;
	memset(&last_aec_log, 0, sizeof(last_aec_log));
	cam3ad_autofps_state_t auto_fps;
	memset(&auto_fps, 0, sizeof(auto_fps));
	struct cam_warm_state warm_snap;
	memset(&warm_snap, 0, sizeof(warm_snap));
	bool warm_exp_applied = false;
	struct redwood_camera_frame last_warm_frame;
	memset(&last_warm_frame, 0, sizeof(last_warm_frame));
	bool have_last_warm_frame = false;

	mach_timebase_info(&tb);
	isp_init(&isp);
	double init_max_fps = 30.0;
	bool init_video_rec = false;
	pthread_mutex_lock(&s->lock);
	s->exif_mode = orient_exif_mode();
	init_max_fps = s->max_fps;
	init_video_rec = s->video_recording;
	pthread_mutex_unlock(&s->lock);
	/* Wave 16: pre-queue DW9784 OIS target mode BEFORE Frame 1 CAMIOC_CAPTURE so kernel
	 * hakios_dada_camera.c starts Frame 1 directly in MOVIE or STILL closed-loop OIS! */
	{
		bool need_ois0 = false;
		uint32_t cmd_ois0 = 0u;
		uint64_t ois_now0 = stream_now_ns();
		cam_ois_tracker_plan(&ois_trk, s->camera->sensor, init_video_rec, ois_movie_off,
		    ois_now0, &need_ois0, &cmd_ois0);
		if (need_ois0) {
			struct redwood_camera_command oc0;
			memset(&oc0, 0, sizeof(oc0));
			oc0.command = REDWOOD_CAMERA_OIS_MODE;
			oc0.a = cmd_ois0;
			bool ok0 = (write(device, &oc0, sizeof(oc0)) == (ssize_t)sizeof(oc0));
			cam_ois_tracker_on_write_result(&ois_trk, cmd_ois0, ok0, ois_now0);
			if (ok0) {
				say("stream: pre-queued DW9784 OIS mode -> %s before frame 1 (video_rec=%u)",
				    cmd_ois0 == REDWOOD_CAM_OIS_MOVIE ? "MOVIE" : "STILL",
				    init_video_rec ? 1u : 0u);
			}
		}
	}
	bool warm_cross_sensor = false;
	if (cam_warm_load_or_cross_sensor(s->camera->sensor, &warm_snap, &warm_cross_sensor)) {
		bool init_dyn = (active_mode == 4060u && init_max_fps <= 35.0) ||
		    (s->camera->sensor == 2u && !init_video_rec && init_max_fps <= 35.0);
		warm_exp_applied = cam_warm_apply_pre(device, s->camera->sensor, active_mode,
		    &profile, init_dyn, &warm_snap, &isp, &af, &lux, &cct, &auto_fps);
		if (warm_cross_sensor) {
			say("stream: cross-sensor warm handoff -> s%u (pre_exp=%u wb=%.2f/%.2f lux=%.0f cct=%.0fK)",
			    s->camera->sensor, warm_exp_applied ? 1u : 0u,
			    warm_snap.wb[0], warm_snap.wb[2],
			    warm_snap.lux >= 0.0f ? warm_snap.lux : 0.0f,
			    warm_snap.cct >= 1500.0f ? warm_snap.cct : 0.0f);
		}
	}
	if (s->exif_mode > 0) {
		say("stream: photographs ExifOrientation fixed at %d", s->exif_mode);
	} else if (s->exif_mode < 0) {
		say("stream: photographs ExifOrientation auto from DeviceOrientation");
	}
	while (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == CAM_STREAM_ACTIVE) {
		if (saved_zoom_base_digital > 0.0f) {
			isp.digital = saved_zoom_base_digital;
			saved_zoom_base_digital = 0.0f;
		}
		uint64_t loop_now_ns = stream_ticks_to_ns(mach_absolute_time(), tb);
		uint64_t loop_zupd_ns = stream_ticks_to_ns(
		    __atomic_load_n(&s->zoom_update_mach, __ATOMIC_ACQUIRE), tb);
		float loop_zoom = stream_read_zoom_atomic(s);
		bool zoom_drag_held = cam_zoom_drag_guard_is_isz_held(&zguard, loop_zoom,
		    loop_now_ns, loop_zupd_ns);
		bool zoom_hold_isz_loop = cam_zoom_should_hold_isz(active_mode, loop_zoom, zoom_drag_held);
		uint32_t want_mode = stream_desired_hw_mode(s, active_mode,
		    burst_have > 0u || hdr_brk.active || zoom_hold_isz_loop);
		if (zoom_hold_isz_loop) {
			uint32_t unheld_mode = stream_desired_hw_mode(s, active_mode,
			    burst_have > 0u || hdr_brk.active);
			if (unheld_mode != want_mode) {
				zguard.isz_blocks++;
			}
		}
		if (want_mode != active_mode) {
			bool is_isz_auto = ((want_mode == 200u && active_mode == 0u) ||
			    (want_mode == 0u && active_mode == 200u));
			if (!cam_multicam_switch_guard_allow(&sw_guard, loop_now_ns, !is_isz_auto)) {
				want_mode = active_mode;
			}
		}
		if (want_mode != active_mode) {
			cam_multicam_switch_guard_on_switch(&sw_guard, loop_now_ns);
			struct redwood_camera_profile next_prof;
			if (have_last_warm_frame && !s->flash_lit) {
				cam_warm_save(s->camera->sensor, active_mode, &last_warm_frame, &isp,
				    lux, cct, &af, auto_fps.lowlight_30fps);
			}
			if (sp_m3_hdr_bracket_abort(&hdr_brk)) {
				struct redwood_camera_command rc_exp = { 0 };
				rc_exp.command = REDWOOD_CAMERA_EXPOSURE;
				rc_exp.a = hdr_brk.base_lines;
				rc_exp.b = hdr_brk.base_gain;
				rc_exp.c = hdr_brk.base_vts;
				(void)write(device, &rc_exp, sizeof(rc_exp));
			}
			for (unsigned bk = 0u; bk < burst_job_count; bk++) {
				still_free(burst_jobs[bk]);
			}
			burst_job_count = 0u;
			burst_have = 0u;
			burst_sensor = 0u;
			burst_m3_mode = SP_M3_STILL_NONE;
			bool still_busy_any = false;
			pthread_mutex_lock(&s->lock);
			for (int si = 0; si < STILL_POOL_SLOTS && !still_busy_any; si++) {
				if (s->still_pool[si].busy) {
					still_busy_any = true;
				}
			}
			pthread_mutex_unlock(&s->lock);
			if (still_busy_any && s->still_queue != NULL) {
				dispatch_sync(s->still_queue, ^{});
			}
			pthread_mutex_lock(&s->lock);
			for (int oi = 0; oi < OUTPUTS; oi++) {
				let_go(&s->out[oi]);
			}
			pthread_mutex_unlock(&s->lock);
			isp_spectra_shutdown();
			__atomic_store_n(&s->ois_live_state, CAM_OIS_STAT_OFF, __ATOMIC_RELEASE);
			__atomic_store_n(&s->ois_settled, false, __ATOMIC_RELEASE);
			camera_native_stop(device);
			uint32_t next_mode = want_mode;
			device = camera_native_open_mode(s->camera->sensor, next_mode, &next_prof);
			if (device < 0) {
				int sw_err = errno;
				say("mode switch %u -> %u failed (%s); falling back to mode %u",
				    active_mode, want_mode, strerror(sw_err), active_mode);
				next_mode = active_mode;
				device = camera_native_open_mode(s->camera->sensor, next_mode, &next_prof);
				if (device < 0) {
					say("mode switch fallback reopen %u failed (%s)", next_mode, strerror(errno));
					break;
				}
			}
			active_mode = next_mode;
			profile = next_prof;
			bytes = sizeof(struct redwood_camera_frame) + (size_t)profile.stride * profile.height;
			if (bytes > bytes_cap) {
				uint8_t *nb = realloc(buffer, bytes);
				if (nb == NULL) {
					break;
				}
				buffer = nb;
				bytes_cap = bytes;
			}
			consecutive_failures = 0u;
			capture_reopens = 0u;
			got = 0ULL;
			last_sequence = 0;
			have_last_warm_frame = false;
			isp.ae_wait = 0;
			isp.ae_steps = 0;
			isp.awb_frames = 0;
			af.at = 0;
			af.init_pos = 0;
			af.far_min = AF_FAR_MIN_DEFAULT;
			af.near_max = AF_NEAR_MAX_DEFAULT;
			af.settled = false;
			af.lock_after = false;
			af.used_pdaf = false;
			af.sharpness = 0.0f;
			af.state = AF_WAIT_AE;
			af.ae_wait_frames = 0;
			af.ae_wait_cap = 0;
			af.pdaf_stale_wait = 0;
			af.pd_enabled = (profile.info_flags & REDWOOD_CAM_INFO_FLAG_PDAF_2PD) != 0u;
			af.eep_loaded = false;
			cam3ad.session_ready = false;
			cam_ois_tracker_init(&ois_trk);
			for (int bi = 0; bi < OUTPUTS; bi++) {
				cam_pool_bp_init(&out_bp[bi]);
			}
			{
				bool sw_vrec = false;
				pthread_mutex_lock(&s->lock);
				sw_vrec = s->video_recording;
				pthread_mutex_unlock(&s->lock);
				bool need_sw_ois = false;
				uint32_t cmd_sw_ois = 0u;
				uint64_t ois_sw_now = stream_now_ns();
				cam_ois_tracker_plan(&ois_trk, s->camera->sensor, sw_vrec, ois_movie_off,
				    ois_sw_now, &need_sw_ois, &cmd_sw_ois);
				if (need_sw_ois) {
					struct redwood_camera_command oc_sw;
					memset(&oc_sw, 0, sizeof(oc_sw));
					oc_sw.command = REDWOOD_CAMERA_OIS_MODE;
					oc_sw.a = cmd_sw_ois;
					bool ok_sw = (write(device, &oc_sw, sizeof(oc_sw)) == (ssize_t)sizeof(oc_sw));
					cam_ois_tracker_on_write_result(&ois_trk, cmd_sw_ois, ok_sw, ois_sw_now);
				}
			}
			isp_eis_reset(&eis);
			isp_action_eis_reset(&action_eis, (float)s->camera->field_of_view, eis_default_ro);
			isp_av_sync_reset(&av_sync,
			    profile.fps_milli > 0u ? (1000000000000ULL / profile.fps_milli) : 33333333ULL,
			    2000000LL);
			cam_av_drift_guard_on_switch(&drift_guard);
			cam_video_hdr_eis_tracker_init(&hdr_eis_trk);
			if (pacing_mon.delivered_frames > 0ULL) {
				char pbuf[280];
				if (cam_pacing_mon_format(&pacing_mon, pbuf, sizeof(pbuf)) > 0) {
					say("switch %s", pbuf);
				}
			}
			cam_pacing_mon_init(&pacing_mon, profile.width, profile.height,
			    profile.fps_milli >= 1000u ? ((profile.fps_milli + 500u) / 1000u) : 30u,
			    CAM_COLOR_TAG_BT709_VIDEO);
			pacing_window_frames = 0u;
			stream_gyro_release(&gyro_fd, &gyro_acquired);
			gyro_seq = 0;
			memset(&last_aec_log, 0, sizeof(last_aec_log));
			memset(&auto_fps, 0, sizeof(auto_fps));
			memset(&warm_snap, 0, sizeof(warm_snap));
			warm_exp_applied = false;
			if (cam_warm_load_or_cross_sensor(s->camera->sensor, &warm_snap, NULL)) {
				pthread_mutex_lock(&s->lock);
				double sw_max_fps = s->max_fps;
				bool sw_video_rec = s->video_recording;
				pthread_mutex_unlock(&s->lock);
				bool sw_dyn = (active_mode == 4060u && sw_max_fps <= 35.0) ||
				    (s->camera->sensor == 2u && !sw_video_rec && sw_max_fps <= 35.0);
				warm_exp_applied = cam_warm_apply_pre(device, s->camera->sensor, active_mode,
				    &profile, sw_dyn, &warm_snap, &isp, &af, &lux, &cct, &auto_fps);
			}
			say("stream: hot-switched sensor %u -> mode %u (%ux%u @ %.2f fps, pdaf=%u isz=%u)",
			    s->camera->sensor, active_mode, profile.width, profile.height,
			    profile.fps_milli / 1000.0, af.pd_enabled ? 1u : 0u,
			    (profile.info_flags & REDWOOD_CAM_INFO_FLAG_ISZ_2X) != 0u ? 1u : 0u);
		}
		uint64_t asked = mach_absolute_time();

		if (camera_native_frame(device, &profile, buffer, bytes, &capture) < 0) {
			int cap_err = errno;
			bool still_active = (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == CAM_STREAM_ACTIVE);
			enum cam_capture_recovery_action rec = cam_capture_recovery_decide(
			    still_active, capture.state == REDWOOD_CAM_CAPTURE_FAILED, cap_err,
			    &consecutive_failures, &capture_reopens);
			if (rec == CAM_CAP_REC_STOP_CLEAN) {
				break;
			}
			if (rec == CAM_CAP_REC_RETRY_FRAME) {
				say("transient capture error (%u/%u): state %u flags %#x error %u (%s)",
				    consecutive_failures, CAM_CAP_REC_MAX_FRAME_RETRIES,
				    capture.state, capture.flags, capture.error, strerror(cap_err));
				af.at = 0;
				af.settled = false;
				af.lock_after = false;
				af.used_pdaf = false;
				af.micro_cdaf_active = false;
				af.last_pd_conf = 0u;
				af.last_pd_defocus_dac = 0.0f;
				af.last_pd_ns = 0ull;
				af.sharpness = 0.0f;
				af.state = AF_WAIT_AE;
				af.ae_wait_frames = 0;
				af.ae_wait_cap = 0;
				af.pdaf_stale_wait = 0;
				af.steady = 0;
				continue;
			}
			if (rec == CAM_CAP_REC_REOPEN_STREAM) {
				struct redwood_camera_profile rec_prof;
				say("capture recovery reopen (%u/%u) s%u mode %u: state %u flags %#x error %u (%s)",
				    capture_reopens, CAM_CAP_REC_MAX_REOPENS, s->camera->sensor, active_mode,
				    capture.state, capture.flags, capture.error, strerror(cap_err));
				pthread_mutex_lock(&s->lock);
				for (int oi = 0; oi < OUTPUTS; oi++) {
					let_go(&s->out[oi]);
				}
				pthread_mutex_unlock(&s->lock);
				isp_spectra_shutdown();
				__atomic_store_n(&s->ois_live_state, CAM_OIS_STAT_OFF, __ATOMIC_RELEASE);
				__atomic_store_n(&s->ois_settled, false, __ATOMIC_RELEASE);
				camera_native_stop(device);
				device = camera_native_open_mode(s->camera->sensor, active_mode, &rec_prof);
				if (device < 0) {
					say("capture recovery reopen failed (%s)", strerror(errno));
					break;
				}
				profile = rec_prof;
				size_t need_bytes = sizeof(struct redwood_camera_frame) +
				    (size_t)profile.stride * profile.height;
				if (need_bytes > bytes_cap) {
					uint8_t *nb = realloc(buffer, need_bytes);
					if (nb == NULL) {
						break;
					}
					buffer = nb;
					bytes_cap = need_bytes;
				}
				bytes = need_bytes;
				got = 0ULL;
				last_sequence = 0u;
				have_last_warm_frame = false;
				isp.ae_wait = 0;
				isp.ae_steps = 0;
				isp.awb_frames = 0;
				cam_ois_tracker_init(&ois_trk);
				{
					bool rec_vrec = false;
					pthread_mutex_lock(&s->lock);
					rec_vrec = s->video_recording;
					pthread_mutex_unlock(&s->lock);
					bool need_rec_ois = false;
					uint32_t cmd_rec_ois = 0u;
					uint64_t ois_rec_now = stream_now_ns();
					cam_ois_tracker_plan(&ois_trk, s->camera->sensor, rec_vrec, ois_movie_off,
					    ois_rec_now, &need_rec_ois, &cmd_rec_ois);
					if (need_rec_ois) {
						struct redwood_camera_command oc_rec;
						memset(&oc_rec, 0, sizeof(oc_rec));
						oc_rec.command = REDWOOD_CAMERA_OIS_MODE;
						oc_rec.a = cmd_rec_ois;
						bool ok_rec = (write(device, &oc_rec, sizeof(oc_rec)) == (ssize_t)sizeof(oc_rec));
						cam_ois_tracker_on_write_result(&ois_trk, cmd_rec_ois, ok_rec, ois_rec_now);
					}
				}
				isp_eis_reset(&eis);
				isp_action_eis_reset(&action_eis, (float)s->camera->field_of_view, eis_default_ro);
				cam_video_hdr_eis_tracker_init(&hdr_eis_trk);
				isp_av_sync_reset(&av_sync,
				    profile.fps_milli > 0u ? (1000000000000ULL / profile.fps_milli) : 33333333ULL,
				    2000000LL);
				cam_av_drift_guard_on_switch(&drift_guard);
				af.at = 0;
				af.settled = false;
				af.state = AF_WAIT_AE;
				af.ae_wait_frames = 0;
				af.pdaf_stale_wait = 0;
				continue;
			}
			say("capture failed: state %u flags %#x error %u (%s)", capture.state, capture.flags,
			    capture.error, strerror(cap_err));
			break;
		}
		consecutive_failures = 0u;
		capture_reopens = 0u;

		const struct redwood_camera_frame *f = (const void *)buffer;
		uint64_t now = mach_absolute_time();

		if (got != 0 && now - got > longest) {
			longest = now - got;
		}
		if (got != 0 && stream_ticks_to_ns(now - got, tb) > 200000000ull) {
			say("frame %llu came %.0f ms after the one before: %.0f ms of it waiting for it",
			    (unsigned long long)f->sequence,
			    (double)stream_ticks_to_ns(now - got, tb) / 1e6,
			    (double)stream_ticks_to_ns(now - asked, tb) / 1e6);
		}
		if (last_sequence != 0 && f->sequence > last_sequence + 1) {
			skipped += (uint32_t)(f->sequence - last_sequence - 1);
		}
		last_sequence = (uint32_t)f->sequence;
		got = now;
		if (pace_from == 0) {
			pace_from = now;
		}
		const uint8_t *raw = buffer + f->header_bytes;
		struct redwood_camera_command c;
		uint64_t mark[5];
		uint32_t active_fll = (f->frame_lines > 0u) ? f->frame_lines : f->frame_lines_min;
		uint64_t active_period_ns = (active_fll > 0u && f->line_ns > 0u)
		    ? ((uint64_t)active_fll * (uint64_t)f->line_ns) : 0ULL;
		uint32_t eff_fps_milli = (active_period_ns > 0ULL)
		    ? (uint32_t)(1000000000000ULL / active_period_ns) : profile.fps_milli;
		uint32_t hfr_div = eff_fps_milli >= 200000u ? 8u :
		    (eff_fps_milli >= 100000u ? 4u : (eff_fps_milli >= 55000u ? 2u : 1u));
		bool in_mfnr_burst = (burst_have > 0u);
		bool sensor_changed = (f->sensor != tuned_for);
		const bool cur_hw_isz_2x = (f->sensor == 1u) &&
		    ((profile.info_flags & REDWOOD_CAM_INFO_FLAG_ISZ_2X) != 0u);
		bool flash_busy = false;
		double max_fps_cur = 30.0;

		if (sensor_changed) {
			tuned_for = f->sensor;
			load_tuning(&isp, f->sensor);
			if (isp.lsc.on) {
				memcpy(isp_lsc_full_rgb, isp.lsc.gain, sizeof(isp_lsc_full_rgb));
				isp_lsc_full_valid = true;
			} else {
				isp_lsc_full_valid = false;
			}
			isp_lsc_isz_applied = false;
			memset(&fe_lsc, 0, sizeof(fe_lsc));
			fe_lsc_probed_static = false;
			fe_lsc_isz_state = cur_hw_isz_2x;
			fe_lsc_src = NULL;
			fe_lsc_last_lux = -1000.0f;
			fe_lsc_last_cct = -1000.0f;
			cam3ad.session_ready = false;
			cam3ad_guard_on_sensor_switch(&cam3ad_guard, f->sensor);
			af.eep_loaded = false;
		}
		bool ae_locked = false, awb_locked = false, portrait_on = false, night_on = false;
		float cur_fcx = 0.5f, cur_fcy = 0.5f;
		pthread_mutex_lock(&s->lock);
		isp.bias = s->exposure_bias / 256.0f;
		ae_locked = s->ae_locked;
		awb_locked = s->awb_locked;
		portrait_on = s->portrait_mode;
		night_on = s->still_night_wanted;
		cur_fcx = 0.5f * (s->af_window[0] + s->af_window[2]);
		cur_fcy = 0.5f * (s->af_window[1] + s->af_window[3]);
		int color_space_snap = s->color_space;
		bool tl_capture_snap = s->timelapse_capture;
		int stab_mode_snap = s->video_stab_mode;
		bool video_rec_snap = s->video_recording;
		double max_fps_snap = s->max_fps;
		bool still_busy_snap = false;
		for (int si = 0; si < STILL_POOL_SLOTS; si++) {
			if (s->still_pool[si].busy) {
				still_busy_snap = true;
				break;
			}
		}
		flash_busy = s->flash_lit || (s->stills_wanted > 0 && s->still_flash_wanted);
		max_fps_cur = max_fps_snap;
		pthread_mutex_unlock(&s->lock);
		if (flash.state == FLASH_ST_MAIN_WAIT || flash.state == FLASH_ST_MAIN_FIRE) {
			ae_locked = true;
			awb_locked = true;
		}
		isp.night_mode = night_on;
		isp.portrait_mode = portrait_on ||
		    stream_switch_on_cached(&g_ttl_portrait_bokeh,
		        "REDWOOD_PORTRAIT_BOKEH", "/private/var/tmp/redwood_portrait_bokeh");
		isp.focus_cx = cur_fcx;
		isp.focus_cy = cur_fcy;
		af.pdaf_off = stream_switch_on_cached(&g_ttl_pdaf_off,
		    "REDWOOD_PDAF_OFF", "/private/var/tmp/redwood_pdaf_off");

		/* Phase V3 Pillar 4 + Wave 16: Sanitize hardware wall-clock glitches before A/V PLL so
		 * no single corrupt sensor timestamp can latch PTS ahead of wall clock during long 4K60 recordings. */
		uint64_t max_past_ticks = stream_ns_to_ticks(CAM_AV_WALL_MAX_PAST_NS, tb);
		uint64_t max_fut_ticks = stream_ns_to_ticks(CAM_AV_WALL_MAX_FUTURE_NS, tb);
		bool wall_sanitized = false;
		uint64_t raw_pts_ticks = cam_pts_sanitize_wall_ticks(f->time, now,
		    max_past_ticks, max_fut_ticks, &wall_sanitized);
		if (wall_sanitized) {
			drift_guard.wall_sanitizes++;
		}
		uint64_t raw_pts_ns = stream_ticks_to_ns(raw_pts_ticks, tb);
		uint64_t nom_period_ns = (f->frame_lines > 0u && f->line_ns > 0u) ?
		    ((uint64_t)f->frame_lines * (uint64_t)f->line_ns) :
		    (profile.fps_milli > 0u ? (1000000000000ULL / profile.fps_milli) : 33333333ULL);
		uint64_t synced_pts_ns = isp_av_sync_step(&av_sync, raw_pts_ns, f->sequence, nom_period_ns);
		bool drift_clamped = false;
		uint64_t guarded_pts_ns = cam_av_drift_guard_step(&drift_guard, last_pts_ns,
		    &g_last_delivered_pts_ns, raw_pts_ns, synced_pts_ns, nom_period_ns, &drift_clamped);
		last_pts_ns = guarded_pts_ns;

		/* Phase V3 Pillar 2: Adaptive Time-Lapse decimation + AE/AWB anti-flicker lock */
		bool want_tl = video_rec_snap && (tl_capture_snap || tl_env_iv > 0u ||
		    (max_fps_snap > 0.0 && max_fps_snap <= 4.0));
		bool tl_emit = true;
		bool tl_lock_3a = false;
		uint64_t tl_pts_ns = synced_pts_ns;
		if (want_tl && !tl.active) {
			isp_timelapse_init(&tl, tl_env_iv >= 2u ? tl_env_iv : 15u, 30u, 900u);
			say("stream: Time-Lapse started (interval=%u out_fps=%u target=%u)",
			    tl.interval, tl.out_fps, tl.target_max_frames);
		} else if (!want_tl && tl.active) {
			say("stream: Time-Lapse stopped (raw=%llu emitted=%llu interval=%u doublings=%u)",
			    (unsigned long long)tl.raw_frames, (unsigned long long)tl.emitted_frames,
			    tl.interval, tl.doublings);
			tl.active = false;
		}
		if (tl.active) {
			tl_emit = isp_timelapse_step(&tl, synced_pts_ns, &tl_pts_ns, &tl_lock_3a);
		}
		bool eff_ae_lock = ae_locked || tl_lock_3a;
		bool eff_awb_lock = awb_locked || tl_lock_3a;

		/* Steady-state 3A rate: run every frame during cold startup (frames < 8), sensor switch,
		 * active flash metering, or active AE convergence; decimate to ~15 Hz once settled so
		 * 1x Photo & 4K/60fps preview hold 0-drop frame pacing with <1.5 ms amortized 3A cost. */
		uint64_t pre_frames = __atomic_load_n(&s->frames, __ATOMIC_RELAXED);
		bool a3_warmup = (pre_frames < 8u) || sensor_changed || flash_busy ||
		    (isp.ae_wait > 0u) || (isp.ae_settle > 0u);
		uint32_t a3_div = a3_warmup ? hfr_div : (hfr_div * 2u);
		bool run_3a = !in_mfnr_burst && (pre_frames == 0 || (pre_frames % a3_div) == 0 || sensor_changed || flash_busy);
		bool photo_60fps_dyn = (active_mode == 4060u && max_fps_cur <= 35.0);
		bool front_30fps_dyn = (f->sensor == 2u && !video_rec_snap && max_fps_cur <= 35.0);
		if (!photo_60fps_dyn && !front_30fps_dyn) {
			auto_fps.lowlight_30fps = false;
			auto_fps.enter_streak = 0u;
			auto_fps.exit_streak = 0u;
		}

		/* Lock VTS to frame_lines_min in locked 60/120/240fps HFR modes & Front video recording.
		 * In Smart Auto-FPS modes:
		 *   - Front UDC OV16A1Q (sensor==2, !video_rec): 30fps bright <-> 15fps dim (VTS<=7840, ET<=66.6ms)
		 *   - Rear OV50E40 Photo (4060, max_fps<=35):   60fps bright <-> 30fps dim (VTS<=6256, ET<=33.2ms) */
		if (f->sensor == 2u) {
			isp.max_frame_lines = (front_30fps_dyn && auto_fps.lowlight_30fps)
			    ? (f->frame_lines_min * 2u) : f->frame_lines_min;
		} else if (profile.fps_milli >= 55000u) {
			isp.max_frame_lines = (photo_60fps_dyn && auto_fps.lowlight_30fps)
			    ? (f->frame_lines_min * 2u) : f->frame_lines_min;
		} else {
			isp.max_frame_lines = 0u;
		}
		if (warm_snap.valid && !warm_exp_applied && !flash_busy) {
			/* Cross-mode warm handoff (different geometry/line_ns): apply EV-matched exposure on Frame 1! */
			uint32_t w_lines = 0u, w_gain = 0u, w_vts = 0u;
			if (cam3ad_warm_convert_exposure(warm_snap.exp_ns, warm_snap.gain_x, warm_snap.frame_ns,
			    f->line_ns, f->frame_lines_min, f->frame_lines_max, isp.max_frame_lines,
			    f->margin, f->gain_unity, f->gain_max, &w_lines, &w_gain, &w_vts)) {
				memset(&c, 0, sizeof(c));
				c.command = REDWOOD_CAMERA_EXPOSURE;
				c.a = w_lines;
				c.b = w_gain;
				c.c = (w_vts > f->frame_lines_min) ? w_vts : 0u;
				(void)write(device, &c, sizeof(c));
				isp.asked_lines = w_lines;
				isp.asked_gain = w_gain;
				isp.asked_frame_lines = c.c;
				isp.ae_wait = cam_ae_readback_frames_for_sensor(f->sensor);
				isp.ae_settle = 1u;
				say("stream: warm-start cross-mode s%u mode %u (exp=%u gain=%#x vts=%u)",
				    f->sensor, active_mode, w_lines, w_gain, w_vts);
			}
			warm_exp_applied = true;
		}
		af.cur_gain = (f->gain_unity > 0u && f->gain > 0u) ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
		af.cur_exp_sec = (float)((uint64_t)f->exposure_lines * (uint64_t)f->line_ns) * 1e-9f;

		uint64_t now_cam3ad_ns = stream_now_ns();
		bool hold_3a_for_still = cam3ad_guard_should_hold_for_still(&cam3ad_guard, f->sensor,
		    still_busy_snap, now_cam3ad_ns);
		bool use_cam3ad_path = (f->sensor >= 1u && f->sensor <= 3u &&
		    !cam3ad_guard_is_blocked(&cam3ad_guard, f->sensor) &&
		    bg_grid != NULL && !cam3ad_client_is_disabled(&cam3ad));
		bool in_cam3ad_cooldown = (cam3ad.retry_after_ns != 0ULL && now_cam3ad_ns < cam3ad.retry_after_ns);
		bool hold_3a_reconnect = (use_cam3ad_path && !cam3ad.session_ready && in_cam3ad_cooldown &&
		    cam3ad_guard_should_preserve_3a_during_reconnect(&cam3ad_guard, f->sensor, now_cam3ad_ns));
		bool skip_legacy_measure = use_cam3ad_path && !flash_busy &&
		    (cam3ad.session_ready || hold_3a_for_still || hold_3a_reconnect);
		if (run_3a && !skip_legacy_measure) {
			isp_measure(&isp, f, raw, &st);
		}
		mark[0] = mach_absolute_time();

		bool used_stock_awb = false;
		bool used_stock_aec = false;
		bool used_stock_ccm = false;
		if (run_3a && use_cam3ad_path) {
			if (!af.eep_loaded) {
				memset(&af.eep, 0, sizeof(af.eep));
				if (ioctl(device, CAMIOC_G_EEPROM, &af.eep) == 0 && af.eep.probed != 0u) {
					af.eep_loaded = true;
					if (f->sensor == 1u) {
						af_apply_eeprom_bounds(&af);
					}
					say("focus: s%u EEPROM loaded valid=%#x csum=%#x af=%u/%u(bounds=%u..%u init=%u) awb=%u/%u gm=%ux%u dcc=%ux%u(q=%u)",
					    f->sensor, af.eep.valid_mask, af.eep.csum_mask, af.eep.af_inf, af.eep.af_macro,
					    af.far_min, af.near_max, af.init_pos,
					    af.eep.awb_rg, af.eep.awb_bg,
					    af.eep.pd_gm_w, af.eep.pd_gm_h, af.eep.pd_dcc_w, af.eep.pd_dcc_h, af.eep.pd_dcc_q);
				}
			}
			if (hold_3a_for_still && !flash_busy) {
				/* Wave 21: Single-threaded cam3ad is running still M4/UDC/MFNR; hold preview 3A RPC
				 * cleanly and preserve converged Stock AWB/AEC/CCM without triggering 80ms timeout drop. */
				used_stock_awb = true;
				used_stock_aec = true;
				used_stock_ccm = true;
			} else if (!cam3ad.session_ready && in_cam3ad_cooldown) {
				if (hold_3a_reconnect && !flash_busy) {
					used_stock_awb = true;
					used_stock_aec = true;
					used_stock_ccm = true;
				}
			} else {
				if (!cam3ad.session_ready) {
					float fps_max = profile.fps_milli > 0u ? ((float)profile.fps_milli / 1000.0f) : 30.0f;
					float fps_min = photo_60fps_dyn ? 30.0f : ((profile.fps_milli >= 55000u) ? fps_max : 10.0f);
					cam3ad_reset_resp_t rr;
					stream_update_fe_lsc(&isp, f->sensor, lux, cct, cur_hw_isz_2x, isp_lsc_isz_applied,
					    &fe_lsc_probed_static, &fe_lsc_isz_state, &fe_lsc_src,
					    &fe_lsc_last_lux, &fe_lsc_last_cct, &fe_lsc);
					if (cam3ad_client_reset(&cam3ad, f, &af.eep, af.eep_loaded,
					    fps_min, fps_max, &rr)) {
						cam3ad_guard_on_reset_ok(&cam3ad_guard, f->sensor, stream_now_ns());
						say("cam3ad: s%u session active (%ux%u fps=%.1f..%.1f awb=%u aec=%u pd=%u lsc=%s otp=%.4f/%.4f)",
						    f->sensor, f->width, f->height, fps_min, fps_max,
						    rr.awb_ready, rr.aec_ready, rr.pdlib_ready,
						    (fe_lsc.valid && fe_lsc_src != NULL) ? fe_lsc_src : "off",
						    rr.otp_rg, rr.otp_bg);
					} else {
						uint64_t fail_now_ns = stream_now_ns();
						bool transient_ipc = (cam3ad.fd < 0 || cam3ad.err_streak > 0u ||
						    still_busy_snap ||
						    (cam3ad.retry_after_ns != 0ULL && fail_now_ns < cam3ad.retry_after_ns));
						if (cam3ad_guard_on_reset_fail(&cam3ad_guard, f->sensor, transient_ipc)) {
							say("cam3ad: s%u tuning unavailable; using built-in C ISP", f->sensor);
						} else if (transient_ipc && !flash_busy &&
						    cam3ad_guard_should_preserve_3a_during_reconnect(&cam3ad_guard,
						    f->sensor, fail_now_ns)) {
							used_stock_awb = true;
							used_stock_aec = true;
							used_stock_ccm = true;
						}
					}
				}
				if (cam3ad.session_ready) {
					uint32_t saved_wait = isp.ae_wait;
					uint32_t saved_settle = isp.ae_settle;
					bool ae_pend = false;
					if (isp.ae_wait > 0u && (f->exposure_lines != isp.asked_lines || f->gain != isp.asked_gain)) {
						isp.ae_wait--;
						ae_pend = true;
					} else {
						isp.ae_wait = 0u;
						if (isp.ae_settle > 0u) {
							isp.ae_settle--;
							ae_pend = true;
						}
					}
					/* Wave 38 Thermal/Power Optimization: once 3A has converged in steady 30fps preview
					 * (frame > 24, not flashing, not waiting on exposure readback), decimate full-12MP
					 * RAW10 BG+BHIST extraction + cam3ad 3A IPC to 15 Hz (even frames, matching Stock
					 * Android 10-15 Hz 3A cadence), halving single-thread stats CPU while keeping
					 * instant cold-start convergence & full 30 Hz response on exposure changes. */
					bool skip_steady_3a = (s->frames > 24u && (s->frames & 1u) != 0u &&
					    !flash_busy && !still_busy_snap && !ae_pend &&
					    last_aec_log.aec_valid && isp.awb_frames >= 8u);
					if (skip_steady_3a) {
						if (skip_legacy_measure) {
							fill_isp_stats_from_bg(bg_grid, &st);
						}
						used_stock_awb = true;
						used_stock_aec = true;
						used_stock_ccm = true;
					} else {
					stream_update_fe_lsc(&isp, f->sensor, lux, cct, cur_hw_isz_2x, isp_lsc_isz_applied,
					    &fe_lsc_probed_static, &fe_lsc_isz_state, &fe_lsc_src,
					    &fe_lsc_last_lux, &fe_lsc_last_cct, &fe_lsc);
					uint32_t bhist_y[CAM3AD_BHIST_BINS];
					const cam3ad_bg_cell_t *send_aec_grid = NULL;
					if (fe_lsc.valid) {
						cam3ad_extract_awbbg_bhist_lsc_raw10(raw, f->width, f->height, f->stride, f->bayer, f->black,
						    &fe_lsc, bg_grid, aec_bg_grid, bhist_y);
						send_aec_grid = aec_bg_grid;
					} else {
						cam3ad_extract_awbbg_bhist_raw10(raw, f->width, f->height, f->stride, f->bayer, f->black,
						    bg_grid, bhist_y);
					}
					last_bhist_clip_pct = sp_m3_bhist_highlight_clip_pct(bhist_y, CAM3AD_BHIST_BINS);
					if (skip_legacy_measure) {
						fill_isp_stats_from_bg(bg_grid, &st);
					}
					uint32_t sflags = CAM3AD_F_HAS_BHIST |
					    (eff_awb_lock ? 0u : CAM3AD_F_RUN_AWB) |
					    ((ae_pend || eff_ae_lock) ? 0u : CAM3AD_F_RUN_AEC) |
					    (isp.flash_on ? CAM3AD_F_FLASH_ON : 0u) |
					    ((photo_60fps_dyn && auto_fps.lowlight_30fps) ? CAM3AD_F_CAP_FPS_30 : 0u) |
					    ((front_30fps_dyn && auto_fps.lowlight_30fps) ? CAM3AD_F_CAP_FPS_15 : 0u);
					uint64_t cur_exp_ns = (uint64_t)f->exposure_lines * (uint64_t)f->line_ns;
					cam3ad_step_3a_resp_t r3a;
					if ((sflags & (CAM3AD_F_RUN_AWB | CAM3AD_F_RUN_AEC)) == 0u) {
						used_stock_awb = true;
						used_stock_aec = true;
					} else if ((send_aec_grid != NULL)
					    ? cam3ad_client_step_3a_full(&cam3ad, f->sequence, cur_exp_ns, af.cur_gain,
					          isp.bias, sflags, bg_grid, send_aec_grid, bhist_y, &r3a)
					    : cam3ad_client_step_3a_bhist(&cam3ad, f->sequence, cur_exp_ns, af.cur_gain,
					          isp.bias, sflags, bg_grid, bhist_y, &r3a)) {
						cam3ad_guard_on_step_ok(&cam3ad_guard, f->sensor, stream_now_ns());
						if (r3a.awb_valid && !eff_awb_lock) {
							isp.wb[0] = r3a.wb_r;
							isp.wb[1] = 1.0f;
							isp.wb[2] = r3a.wb_b;
							isp.awb_frames++;
							cct = (float)r3a.cct;
							used_stock_awb = true;
						} else if (eff_awb_lock) {
							used_stock_awb = true;
						}
						if (ae_pend || eff_ae_lock) {
							used_stock_aec = true;
						} else if (r3a.aec_valid) {
							lux = r3a.lux_index;
							isp_set_drc_direct(&isp, r3a.adrc_gain);
							bool prev_ll = auto_fps.lowlight_30fps;
							bool next_ll = false;
							if (front_30fps_dyn) {
								float tot_g = r3a.next_gain *
								    ((isfinite(r3a.digital_gain) && r3a.digital_gain >= 1.0f)
								        ? r3a.digital_gain : 1.0f);
								next_ll = cam3ad_autofps_front_update(&auto_fps, !flash_busy,
								    r3a.next_exp_ns, tot_g, f->frame_lines_min, f->line_ns,
								    s->frames < 4u);
								isp.max_frame_lines = next_ll
								    ? (f->frame_lines_min * 2u) : f->frame_lines_min;
								if (next_ll != prev_ll) {
									say("stream: auto-fps s%u mode %u -> %s (VTS<=%u, raw ET=%.2fms G=%.2fx dg=%.2fx Lux=%.1f)",
									    f->sensor, active_mode,
									    next_ll ? "15fps-lowlight" : "30fps-bright",
									    isp.max_frame_lines,
									    (double)r3a.next_exp_ns * 1e-6, r3a.next_gain,
									    r3a.digital_gain, r3a.lux_index);
								}
							} else {
								next_ll = cam3ad_autofps_update(&auto_fps,
								    photo_60fps_dyn && !flash_busy,
								    r3a.next_exp_ns, r3a.next_gain,
								    f->frame_lines_min, f->line_ns,
								    s->frames < 4u);
								if (photo_60fps_dyn) {
									isp.max_frame_lines = next_ll
									    ? (f->frame_lines_min * 2u) : f->frame_lines_min;
									if (next_ll != prev_ll) {
										say("stream: auto-fps s%u mode %u -> %s (VTS<=%u, raw ET=%.2fms G=%.2fx Lux=%.1f)",
										    f->sensor, active_mode,
										    next_ll ? "30fps-lowlight" : "60fps-bright",
										    isp.max_frame_lines,
										    (double)r3a.next_exp_ns * 1e-6, r3a.next_gain, r3a.lux_index);
									}
								}
							}
							uint64_t eff_exp_ns = r3a.next_exp_ns;
							float eff_gain = r3a.next_gain;
							float eff_dg = r3a.digital_gain;
							if (front_30fps_dyn && next_ll) {
								float eff_tot_g = eff_gain *
								    ((isfinite(eff_dg) && eff_dg >= 1.0f) ? eff_dg : 1.0f);
								if (cam3ad_autofps_remap_exposure(true, f,
								    isp.max_frame_lines, &eff_exp_ns, &eff_tot_g)) {
									eff_gain = eff_tot_g;
									eff_dg = 1.0f;
								}
							} else if (photo_60fps_dyn && next_ll) {
								(void)cam3ad_autofps_remap_exposure(true, f,
								    isp.max_frame_lines, &eff_exp_ns, &eff_gain);
							}
							uint32_t q_lines = 0u, q_gain = 0u, q_vts = 0u;
							float q_dg = 1.0f;
							if (cam3ad_quantize_exposure(eff_exp_ns, eff_gain, eff_dg,
							    f, isp.max_frame_lines, &q_lines, &q_gain, &q_vts, &q_dg)) {
								isp.digital = q_dg;
								isp.asked_lines = q_lines;
								isp.asked_gain = q_gain;
								isp.asked_frame_lines = q_vts;
								isp.ae_wait = cam_ae_readback_frames_for_sensor(f->sensor);
								isp.ae_settle = 1u;
								isp.ae_steps++;
								memset(&c, 0, sizeof(c));
								c.command = REDWOOD_CAMERA_EXPOSURE;
								c.a = q_lines;
								c.b = q_gain;
								c.c = q_vts;
								(void)write(device, &c, sizeof(c));
							} else {
								isp.digital = q_dg;
							}
							used_stock_aec = true;
							last_aec_log = r3a;
						}
						if (r3a.has_ccm && isfinite(r3a.ccm[0]) && isfinite(r3a.ccm[4]) && isfinite(r3a.ccm[8]) &&
						    r3a.ccm[0] > 0.5f && r3a.ccm[4] > 0.5f && r3a.ccm[8] > 0.5f) {
							isp_set_ccm(&isp, r3a.ccm);
							used_stock_ccm = true;
						}
						if (s->frames == 0 || s->frames == 5 || s->frames == 15 ||
						    s->frames == 30 || s->frames == 60 || (s->frames % 300) == 0) {
							const cam3ad_step_3a_resp_t *al = (r3a.aec_valid || !last_aec_log.aec_valid)
							    ? &r3a : &last_aec_log;
							say("cam3ad: s%u f=%llu (%uus) aec=%u(pend=%u Lux=%.1f ISO=%u ET=%.2fms G=%.2fx dg=%.2fx ADRC=%.2f st=%u) awb=%u(R=%.3f B=%.3f CCT=%uK st=%u) ccm=%u(%.2f,%.2f,%.2f)",
							    f->sensor, (unsigned long long)f->sequence, r3a.proc_us,
							    al->aec_valid, ae_pend ? 1u : 0u, al->lux_index, al->iso,
							    (double)al->next_exp_ns * 1e-6, al->next_gain, isp.digital, al->adrc_gain, al->aec_settled,
							    r3a.awb_valid, r3a.wb_r, r3a.wb_b, r3a.cct, r3a.awb_state,
							    r3a.has_ccm, isp.ccm[0][0], isp.ccm[1][1], isp.ccm[2][2]);
						}
					} else {
						isp.ae_wait = saved_wait;
						isp.ae_settle = saved_settle;
						if (!flash_busy && cam3ad_guard_should_preserve_3a_during_reconnect(
						    &cam3ad_guard, f->sensor, stream_now_ns())) {
							used_stock_awb = true;
							used_stock_aec = true;
							used_stock_ccm = true;
						}
					}
					}
				}
			}
		}

		if (run_3a) {
			if (skip_legacy_measure && (!used_stock_awb || !used_stock_aec)) {
				isp_measure(&isp, f, raw, &st);
			}
			if (!used_stock_awb && !eff_awb_lock) {
				isp_awb(&isp, &st);
				cct = cct < 0 ? colour_temperature(&isp) : cct * 0.97f + colour_temperature(&isp) * 0.03f;
			}
			if (!used_stock_aec && !eff_ae_lock) {
				float measured_lux = lux_index(&isp, f);
				if (isfinite(measured_lux)) {
					lux = lux < 0 ? measured_lux : lux * 0.9f + measured_lux * 0.1f;
				}
			}
			if (lux >= 0 && !eff_awb_lock) {
				float saved_ccm[3][3];
				if (used_stock_ccm) {
					memcpy(saved_ccm, isp.ccm, sizeof(saved_ccm));
				}
				isp_tune(&isp, lux, cct);
				if (used_stock_ccm) {
					memcpy(isp.ccm, saved_ccm, sizeof(isp.ccm));
				}
				if (isp.lsc.on) {
					memcpy(isp_lsc_full_rgb, isp.lsc.gain, sizeof(isp_lsc_full_rgb));
					isp_lsc_full_valid = true;
				} else {
					isp_lsc_full_valid = false;
				}
				isp_lsc_isz_applied = false;
			}
		}
		if (isp_lsc_full_valid && isp.lsc.on && cur_hw_isz_2x != isp_lsc_isz_applied) {
			memcpy(isp.lsc.gain, isp_lsc_full_rgb, sizeof(isp_lsc_full_rgb));
			if (cur_hw_isz_2x) {
				cam3ad_lsc_crop_center_50_rgb_f32(isp.lsc.gain);
			}
			isp_lsc_isz_applied = cur_hw_isz_2x;
		}
		/* Single atomic ZoomFactor snapshot per frame + Wave 16 log-focal smoother during
		 * video recording (0-latency passthrough for continuous drags; smooth ramp on 1x<->2x jumps)
		 * shared identically by ISP crop, spectral handoff, and MD_ZOOM metadata. */
		const float raw_frame_zoom = stream_read_zoom_atomic(s);
		uint64_t frame_now_ns = stream_ticks_to_ns(now, tb);
		const float frame_zoom = cam_zoom_smoother_step(&zsmooth, raw_frame_zoom, (float)MAX_ZOOM,
		    frame_now_ns, video_rec_snap);
		uint64_t frame_zupd_ns = stream_ticks_to_ns(
		    __atomic_load_n(&s->zoom_update_mach, __ATOMIC_ACQUIRE), tb);
		bool zoom_hold_isz = false;
		bool zoom_skip_nr = false;
		cam_zoom_drag_guard_step(&zguard, frame_zoom, frame_now_ns, frame_zupd_ns,
		    &zoom_hold_isz, &zoom_skip_nr);
		(void)zoom_hold_isz;
		bool frame_front_raw_zoom = (s->camera->sensor == 2u) &&
		    stream_switch_on_cached(&g_ttl_front_zoom_raw,
		        "REDWOOD_FRONT_ZOOM_RAW", "/private/var/tmp/redwood_front_zoom_raw");
		float frame_front_zbase = CAM_FRONT_V53_ZOOM_BASE;
		if (s->camera->sensor == 2u && !frame_front_raw_zoom) {
			frame_front_zbase = stream_switch_zbase_cached(&g_ttl_front_zoom_base,
			    "REDWOOD_FRONT_ZOOM_BASE", "/private/var/tmp/redwood_front_zoom_base");
		}
		isp.zoom = stream_normalize_front_zoom(s->camera->sensor, frame_zoom, frame_front_raw_zoom,
		    frame_front_zbase);
		const float frame_exif_zoom = cam_exif_effective_zoom(s->camera->sensor, frame_zoom,
		    frame_front_raw_zoom, frame_front_zbase);
		/* Phase M3 + Multi-Cam Align: Spectrally-aligned seamless zoom handoff (0.5x UW <-> 1x Main <-> 2x ISZ) */
		float zoom_ev_mult = 1.0f;
		bool zoom_isz_want = false;
		if (s->camera->sensor == 1u || s->camera->sensor == 3u) {
			uint64_t now_ms_z = (uint64_t)((double)now * (double)tb.numer / (double)tb.denom / 1e6);
			struct cam_zoom_decision zdec;
			cam_zoom_ctrl_step_spectral(&s->zoom_ctrl, frame_zoom, now_ms_z, lux, cct, isp.wb, isp.drc, &zdec);
			if (zdec.in_transition) {
				isp.wb[0] = zdec.smooth_wb[0];
				isp.wb[1] = 1.0f;
				isp.wb[2] = zdec.smooth_wb[2];
				isp_set_drc_direct(&isp, zdec.smooth_drc);
				if (!used_stock_aec && isfinite(zdec.smooth_ev_scale) &&
				    zdec.smooth_ev_scale >= 0.50f && zdec.smooth_ev_scale <= 2.00f) {
					float ev_s = zdec.smooth_ev_scale;
					if (ev_s < 0.65f) ev_s = 0.65f;
					if (ev_s > 1.55f) ev_s = 1.55f;
					zoom_ev_mult = ev_s;
				}
			}
			zoom_isz_want = zdec.isz_active;
			if (s->camera->sensor == 1u) {
				bool hw_isz_2x = (profile.info_flags & REDWOOD_CAM_INFO_FLAG_ISZ_2X) != 0u;
				isp.zoom = cam_isz_effective_sub_zoom(isp.zoom, hw_isz_2x);
			}
			if (zdec.sensor_switched) {
				say("zoom-handoff: req=%.2fx -> s%u sub=%.2fx isz=%u ev_scale=%.2f wb=%.2f/%.2f (switches=%u hyst_blk=%u)",
				    zdec.requested_zoom, zdec.active_sensor, zdec.sensor_sub_zoom,
				    zdec.isz_active ? 1u : 0u, zdec.smooth_ev_scale,
				    zdec.smooth_wb[0], zdec.smooth_wb[2],
				    s->zoom_ctrl.switch_count, s->zoom_ctrl.hysteresis_blocked);
			}
		}
		isp.turned = s->camera->turned;
		isp.rotate_deg = 0;
		if (s->camera->sensor == 2) {
			/* On V53 (iPhone18,1), FrontSuperWide uses RotationDegrees=0 (square sensor
			 * convention) while NX789J OV16A1Q is physically mounted at 270 deg landscape.
			 * Rotate in ISP so preview, stills, and video are all upright portrait. */
			int rdeg = stream_switch_rot_cached(&g_ttl_front_isp_rot,
			    "REDWOOD_FRONT_ISP_ROT", "/private/var/tmp/redwood_front_isp_rot");
			if (rdeg == 180) {
				isp.turned = !isp.turned;
			} else {
				isp.rotate_deg = rdeg;
			}
		}
		mark[1] = mach_absolute_time();
		if (run_3a && !used_stock_aec && !eff_ae_lock && isp_ae(&isp, f, &st, &c)) {
			(void)write(device, &c, sizeof(c));
		}
		if (zoom_ev_mult != 1.0f && isfinite(isp.digital) && isp.digital > 0.0f) {
			saved_zoom_base_digital = isp.digital;
			float dg = isp.digital * zoom_ev_mult;
			if (dg < 0.50f) dg = 0.50f;
			if (dg > 2.00f) dg = 2.00f;
			isp.digital = dg;
		}
		mark[2] = mach_absolute_time();
		bool af_now, af_win_changed = false, af_lock_after = false, af_locked, video_rec;
		float af_win[4];
		int64_t focus_cmdid;
		pthread_mutex_lock(&s->lock);
		if (af.state != AF_PDAF && af.state != AF_HILL && af.state != AF_SEARCH &&
		    af.state != AF_FINE && af.state != AF_SETTLE) {
			af.search = s->af_search;
		}
		s->last_lux = lux;
		s->last_cct = cct;
		s->isz_active = zoom_isz_want;
		s->last_af_sharpness = af.sharpness;
		s->last_af_pos = af.at;
		s->last_af_settled = af.settled;
		af_now = s->af_now;
		s->af_now = false;
		if (af_now) {
			/* Only consume af_window_changed with FocusNow (iOS sends AFWindowParams ~250ms before FocusNow!) */
			af_win_changed = s->af_window_changed;
			s->af_window_changed = false;
			af_lock_after = s->af_lock_after;
		}
		af_locked = s->af_locked;
		video_rec = s->video_recording;
		focus_cmdid = s->focus_cmdid;
		bool want_still_pd_check = (!in_mfnr_burst && s->stills_wanted > 0 && !s->still_af_retried &&
		    !s->still_flash_wanted && !s->still_redeye_wanted && pre_frames >= 4u);
		memcpy(af_win, s->af_window, sizeof(af_win));
		pthread_mutex_unlock(&s->lock);
		af.video_recording = video_rec;
		/* Switch DW9784 hardware OIS servo between Stock Still (0x8000) and Movie (0x8001) modes
		 * with 1.0 s fault backoff and 3-frame settle tracking aligned to kernel Wave 15 ois_mode. */
		{
			bool need_ois = false;
			uint32_t want_ois_cmd = 0u;
			cam_ois_tracker_plan(&ois_trk, f->sensor, video_rec, ois_movie_off,
			    frame_now_ns, &need_ois, &want_ois_cmd);
			if (need_ois) {
				struct redwood_camera_command oc;
				memset(&oc, 0, sizeof(oc));
				oc.command = REDWOOD_CAMERA_OIS_MODE;
				oc.a = want_ois_cmd;
				bool ois_ok = (write(device, &oc, sizeof(oc)) == (ssize_t)sizeof(oc));
				cam_ois_tracker_on_write_result(&ois_trk, want_ois_cmd, ois_ok, frame_now_ns);
				if (ois_ok) {
					say("stream: DW9784 OIS mode -> %s (video_rec=%u)",
					    want_ois_cmd == REDWOOD_CAM_OIS_MOVIE ? "MOVIE" : "STILL",
					    video_rec ? 1u : 0u);
				}
			}
		}
		uint32_t frame_ois_stat = CAM_OIS_STAT_OFF;
		bool frame_ois_settled = false;
		cam_ois_tracker_on_frame(&ois_trk, &frame_ois_stat, &frame_ois_settled);
		__atomic_store_n(&s->ois_live_state, frame_ois_stat, __ATOMIC_RELEASE);
		__atomic_store_n(&s->ois_settled, frame_ois_settled, __ATOMIC_RELEASE);
		/* Phase V3 Pillar 3 + Multi-Cam Align: Standard & Action Mode Gyro 2nd-Order HPF EIS +
		 * Rolling-Shutter Skew Compensation across Rear Wide (s1), Rear Ultra-Wide (s3), and
		 * Front UDC (s2, rotated 90/270 deg). */
		struct isp_eis_policy eis_pol;
		(void)isp_eis_policy_for_sensor(f->sensor, f->width, f->height, profile.fps_milli,
		    isp.turned, isp.rotate_deg, video_rec && !video_eis_off, stab_mode_snap,
		    action_mode_env, &eis_pol);
		if (eis_pol.eligible && eis_pol.want_action) {
			if (gyro_fd < 0) {
				gyro_fd = open(REDWOOD_SENSORS_DEVICE, O_RDONLY | O_NONBLOCK);
			}
			if (gyro_fd >= 0 && !gyro_acquired) {
				struct rw_gyro_ctl gctl;
				memset(&gctl, 0, sizeof(gctl));
				gctl.enable = 1u;
				gctl.rate_hz = RW_SENSOR_GYRO_HZ_DEFAULT;
				if (ioctl(gyro_fd, SNSIOC_GYRO_CTL, &gctl) == 0) {
					gyro_acquired = true;
					gyro_seq = 0;
					say("stream: Action Mode SSC gyro acquired (s%u refs=%u, rate=%u mHz)",
					    f->sensor, gctl.active_refs, gctl.applied_mhz);
				}
			}
			if (gyro_fd >= 0 && gyro_acquired) {
				struct rw_gyro_batch gb;
				memset(&gb, 0, sizeof(gb));
				gb.since_seq = gyro_seq;
				if (ioctl(gyro_fd, SNSIOC_G_GYRO_BATCH, &gb) == 0) {
					gyro_seq = gb.since_seq;
					for (uint32_t gi = 0u; gi < gb.count && gi < RW_GYRO_BATCH_MAX; gi++) {
						uint64_t gns = stream_ticks_to_ns(gb.samples[gi].timestamp_abs, tb);
						isp_action_eis_push_gyro(&action_eis, gns,
						    (float)gb.samples[gi].gx_mrad * 0.001f,
						    (float)gb.samples[gi].gy_mrad * 0.001f,
						    (float)gb.samples[gi].gz_mrad * 0.001f);
					}
				}
			}
			if (isp.zoom < eis_pol.min_zoom) {
				isp.zoom = eis_pol.min_zoom;
			}
			float cells_w = (float)(f->width / 2u);
			float cells_h = (float)(f->height / 2u);
			float eff_w = cells_w / isp.zoom;
			float eff_h = cells_h / isp.zoom;
			float max_sx = (cells_w - eff_w) * 0.5f;
			float max_sy = (cells_h - eff_h) * 0.5f;
			if (max_sx > eis_pol.max_shift_x_cap) max_sx = eis_pol.max_shift_x_cap;
			if (max_sy > eis_pol.max_shift_y_cap) max_sy = eis_pol.max_shift_y_cap;
			if (!isp_action_eis_update(&action_eis, f, raw, raw_pts_ns, isp.zoom, max_sx, max_sy,
			    &isp.eis_dx, &isp.eis_dy, &isp.rs_skew_x, &isp.rs_skew_y)) {
				isp.eis_dx = 0.0f;
				isp.eis_dy = 0.0f;
				isp.rs_skew_x = 0.0f;
				isp.rs_skew_y = 0.0f;
			}
		} else {
			if (gyro_acquired || gyro_fd >= 0) {
				stream_gyro_release(&gyro_fd, &gyro_acquired);
				gyro_seq = 0;
				isp_action_eis_reset(&action_eis, (float)s->camera->field_of_view, eis_default_ro);
			}
			isp.rs_skew_x = 0.0f;
			isp.rs_skew_y = 0.0f;
			if (eis_pol.eligible) {
				if (isp.zoom < eis_pol.min_zoom) {
					isp.zoom = eis_pol.min_zoom;
				}
				float cells_w = (float)(f->width / 2u);
				float cells_h = (float)(f->height / 2u);
				float eff_w = cells_w / isp.zoom;
				float eff_h = cells_h / isp.zoom;
				float max_sx = (cells_w - eff_w) * 0.5f;
				float max_sy = (cells_h - eff_h) * 0.5f;
				if (max_sx > eis_pol.max_shift_x_cap) max_sx = eis_pol.max_shift_x_cap;
				if (max_sy > eis_pol.max_shift_y_cap) max_sy = eis_pol.max_shift_y_cap;
				if (!isp_eis_update(&eis, f, raw, isp.zoom, max_sx, max_sy, &isp.eis_dx, &isp.eis_dy)) {
					isp.eis_dx = 0.0f;
					isp.eis_dy = 0.0f;
				}
			} else {
				isp.eis_dx = 0.0f;
				isp.eis_dy = 0.0f;
				if (eis.valid) {
					isp_eis_reset(&eis);
				}
			}
		}
		bool pre_pd_moved = false;
		bool pre_pd_verified_sharp = false;
		if (!in_mfnr_burst) {
			af_frame(device, &af, f, raw, af_win, af_locked, af_now, af_win_changed, af_lock_after,
			    isp_ae_pending(&isp, f), eff_fps_milli, hfr_div, focus_cmdid);
			if (want_still_pd_check && !af_locked && af.settled && af.state == AF_WATCH &&
			    f->focus != REDWOOD_CAMERA_NO_FOCUS &&
			    (af.last_pd_ns == 0ull || af_elapsed_ms(af.last_pd_ns, now) > 1500.0)) {
				pre_pd_moved = af_pre_shutter_pdaf_check(device, &af, af_win, now);
				if (!pre_pd_moved && af.last_pd_conf >= 700u && fabsf(af.last_pd_defocus_dac) <= 3.0f &&
				    af.last_pd_ns != 0ull && af_elapsed_ms(af.last_pd_ns, now) <= 1500.0) {
					pre_pd_verified_sharp = true;
				}
			}
		}
		if (!in_mfnr_burst && !flash_busy && pre_frames >= 5u &&
		    f->exposure_lines > 0u && f->gain > 0u) {
			last_warm_frame = *f;
			have_last_warm_frame = true;
			if ((pre_frames % 5u) == 0u) {
				cam_warm_save(f->sensor, active_mode, f, &isp, lux, cct, &af,
				    auto_fps.lowlight_30fps);
			}
		}
		mark[3] = mach_absolute_time();
		uint64_t cur_frames = __atomic_add_fetch(&s->frames, 1ULL, __ATOMIC_RELAXED);

		/* Strictly monotonic wall-clock-locked timestamp (<= 2 ms drift) across both
		 * single-stream and front<->rear<->UW hot-switches for AVAssetWriter / CoreAudio */
		uint64_t pts_ticks = stream_ns_to_ticks(guarded_pts_ns, tb);
		if (pts_ticks == 0) {
			pts_ticks = raw_pts_ticks;
		}
		uint64_t nom_period_ticks = stream_ns_to_ticks(nom_period_ns, tb);
		uint64_t pre_clamp_pts = pts_ticks;
		pts_ticks = stream_monotonic_pts_ticks(last_pts_ticks, pts_ticks, nom_period_ticks);
		bool global_clamped = false;
		pts_ticks = cam_pts_monotonic_global_step(last_pts_ticks, &g_last_delivered_pts_ticks,
		    pts_ticks, nom_period_ticks, &global_clamped);
		bool pts_was_clamped = (pts_ticks != pre_clamp_pts) || global_clamped || drift_clamped;
		last_pts_ticks = pts_ticks;
		uint64_t tl_pts_ticks = tl.active ? stream_ns_to_ticks(tl_pts_ns, tb) : pts_ticks;

		bool af_searching = af.state == AF_WAIT_AE || af.state == AF_STEADY ||
		    af.state == AF_PDAF || af.state == AF_HILL || af.state == AF_SEARCH ||
		    af.state == AF_FINE || af.state == AF_SETTLE;
		int af_status = f->focus == REDWOOD_CAMERA_NO_FOCUS ? -1 : (af_searching ? 2 : 4);
		bool af_stable = af.state == AF_WATCH && af.unlike == 0;
		CFDictionaryRef metadata = frame_metadata(&isp, f, s->port, frame_zoom, frame_exif_zoom, cur_hw_isz_2x,
		    pts_ticks, af_status, af_locked, af_stable, af.at, focus_cmdid, frame_ois_stat, frame_ois_settled);

		if (metadata != NULL) {
			pthread_mutex_lock(&s->metadata_lock);
			if (s->metadata != NULL) {
				CFRelease(s->metadata);
			}
			s->metadata = CFRetain(metadata);
			pthread_mutex_unlock(&s->metadata_lock);
		}
		pthread_mutex_lock(&s->lock);
		if (live_photo_on) {
			uint32_t slot = s->live_ring_head % 90u;
			s->live_ring[slot].pts_mach = f->time;
			s->live_ring[slot].sequence = f->sequence;
			s->live_ring[slot].width = f->width;
			s->live_ring[slot].height = f->height;
			s->live_ring_head = (slot + 1u) % 90u;
			if (s->live_ring_count < 90u) {
				s->live_ring_count++;
			}
		}
		bool hold_still = false;
		bool need_pre_shutter_polish = false;
		if (in_mfnr_burst) {
			hold_still = true;
		} else if (s->stills_wanted > 0 && !s->still_redeye_wanted && s->still_flash_wanted &&
		    (s->torch >= 0 || s->torch_capable)) {
			if (s->torch < 0 && s->torch_capable) {
				s->torch = open("/dev/redwood-torch", O_RDWR | O_CLOEXEC);
			}
			if (s->torch < 0) {
				s->still_flash_wanted = false;
			} else if (!s->flash_lit) {
				bool used_legacy = false;
				if (flash_strobe_fire(s->torch, REDWOOD_TORCH_STROBE_PREFLASH, 200u, 350u, &used_legacy)) {
					s->flash_lit = true;
					flash = (struct flash_meter){ 0 };
					flash.state = FLASH_ST_PRE_WARMUP;
					flash.legacy_torch = used_legacy;
					flash.amb_key = st.key;
					memcpy(flash.amb_wb, isp.wb, sizeof(flash.amb_wb));
					flash.amb_digital = isp.digital;
					flash.amb_drc = isp.drc;
					flash.amb_lines = f->exposure_lines;
					flash.amb_gain = f->gain;
					flash.amb_vts = f->frame_lines;
					hold_still = true;
					say("still flash PRE-FLASH lit (%s) amb_key=%.1f exp=%u gain=%#x",
					    used_legacy ? "legacy-torch" : "200mA dual-LED strobe",
					    flash.amb_key, flash.amb_lines, flash.amb_gain);
				} else {
					s->still_flash_wanted = false;
					say("still flash strobe failed; delivering photograph without flash");
				}
			} else if (flash.legacy_torch) {
				hold_still = flash_wait_for_exposure(&flash, &isp, f);
			} else if (flash.state == FLASH_ST_PRE_WARMUP) {
				if (++flash.frames <= 2u) {
					hold_still = true;
				} else {
					cam_flash_solve_main_exposure(flash.amb_key, st.key, 200.0f, 600.0f, f,
					    f->exposure_lines, f->gain,
					    &flash.target_lines, &flash.target_gain, &flash.target_vts,
					    &flash.led_sens);
					/* Program main-flash exposure and blend AWB toward 5000K PM8550 flash LED */
					memset(&c, 0, sizeof(c));
					c.command = REDWOOD_CAMERA_EXPOSURE;
					c.a = flash.target_lines;
					c.b = flash.target_gain;
					c.c = flash.target_vts;
					(void)write(device, &c, sizeof(c));
					cam_flash_blend_wb(f->sensor, flash.amb_wb, flash.led_sens,
					    af.eep_loaded, af.eep.awb_rg, af.eep.awb_bg, isp.wb);
					isp.digital = 1.0f;
					if (isp.drc > 1.25f) {
						isp_set_drc_direct(&isp, 1.25f);
					}
					isp.flash_on = true;
					isp.led_sensitivity = flash.led_sens;
					/* Cool LED during sensor exposure pipeline settle before Main Flash */
					(void)flash_strobe_off(s->torch);
					flash.state = FLASH_ST_MAIN_WAIT;
					flash.frames = 0u;
					hold_still = true;
					say("still flash PRE-FLASH metered: pre_key=%.1f amb=%.1f led_sens=%.2f -> main exp=%u gain=%#x",
					    st.key, flash.amb_key, flash.led_sens, flash.target_lines, flash.target_gain);
				}
			} else if (flash.state == FLASH_ST_MAIN_WAIT) {
				bool echoed = (f->exposure_lines == flash.target_lines && f->gain == flash.target_gain);
				if (!echoed && ++flash.frames < ISP_AE_READBACK_FRAMES) {
					hold_still = true;
				} else {
					bool unused_leg = false;
					if (flash_strobe_fire(s->torch, REDWOOD_TORCH_STROBE_MAINFLASH, 600u, 300u, &unused_leg)) {
						flash.state = FLASH_ST_MAIN_FIRE;
						flash.frames = 0u;
						hold_still = true;
						say("still flash MAIN-FLASH fired (600mA dual-LED, 300ms hw-timer, echoed=%u)",
						    echoed ? 1u : 0u);
					} else {
						/* Restore ambient exposure/WB/DRC so sensor never stays stuck dark after
						 * PRE-FLASH metering when MAIN-FLASH trips thermal/hardware fault. */
						flash_restore_ambient(device, &flash, &isp);
						flash.state = FLASH_ST_IDLE;
						isp.flash_on = false;
						isp.led_sensitivity = 0.0f;
						s->flash_lit = false;
						s->still_flash_wanted = false;
						hold_still = false;
						say("still flash MAIN-FLASH failed; restored ambient exposure/WB and releasing still");
					}
				}
			} else if (flash.state == FLASH_ST_MAIN_FIRE) {
				/* Skip 1 transition frame so full rolling-shutter scan sees uniform 600 mA Main Flash */
				if (++flash.frames < 2u) {
					hold_still = true;
				} else {
					hold_still = false;
				}
			}
		} else if (s->stills_wanted > 0) {
			/*
			 * Cold-open / active-focus shutter guard: if the user taps shutter while AE is warming up
			 * or AF is actively locking focus (WAIT_AE/STEADY/PDAF/HILL/SEARCH/FINE/SETTLE), hold briefly
			 * (<=45 frames, ~1.5s max at 30fps) so the photograph lands sharp and exposed like Android.
			 * Also guard against pre-shutter sharpness collapse (>22% drop under steady brightness):
			 * trigger ONE fast +/-6 DAC 3-point micro-CDAF polish (<=60ms) before starting the 5F burst.
			 */
			bool wait_af = (f->focus != REDWOOD_CAMERA_NO_FOCUS && !af_locked && (!af.settled || af_searching));
			bool wait_ae = (cur_frames < 4u);
			if (pre_pd_moved) {
				s->still_af_retried = true;
			}
			bool fresh_pd_lock = pre_pd_verified_sharp ||
			    (af.last_pd_conf >= 700u && fabsf(af.last_pd_defocus_dac) <= 3.0f &&
			     af.last_pd_ns != 0ull && af_elapsed_ms(af.last_pd_ns, now) <= 1500.0);
			bool pre_drop = (!wait_af && !wait_ae && !fresh_pd_lock &&
			    f->focus != REDWOOD_CAMERA_NO_FOCUS && !af_locked && af.settled && !af_searching &&
			    !s->still_af_retried && af.sharpness >= 0.15f && af.cur_sharpness > 0.0f &&
			    af.cur_sharpness < af.sharpness * 0.78f &&
			    fabsf(af.cur_level - af.level) <= 0.12f * fmaxf(af.level, 8.0f));
			if (pre_drop && s->still_wait_frames < 40u) {
				s->still_af_retried = true;
				s->still_wait_frames++;
				need_pre_shutter_polish = true;
				hold_still = true;
				say("still capture pre-shutter sharpness drop at %u (%.3f vs locked %.3f, lv=%.1f) — running +/-6 DAC micro-CDAF",
				    af.at, af.cur_sharpness, af.sharpness, af.cur_level);
			} else if ((wait_af || wait_ae) && s->still_wait_frames < 45u) {
				if (s->still_wait_frames == 0u) {
					say("still capture waiting for focus/AE lock (frame=%llu focus=%u settled=%u searching=%u)",
					    (unsigned long long)cur_frames, af.at, af.settled ? 1u : 0u, af_searching ? 1u : 0u);
				}
				s->still_wait_frames++;
				hold_still = true;
			} else if (s->still_wait_frames > 0u) {
				say("still capture releasing after %u wait frames (focus=%u settled=%u searching=%u)",
				    s->still_wait_frames, af.at, af.settled ? 1u : 0u, af_searching ? 1u : 0u);
				s->still_wait_frames = 0u;
			}
		} else {
			s->still_wait_frames = 0u;
			s->still_af_retried = false;
		}
		sp_m3_route_decision_t m3_dec;
		memset(&m3_dec, 0, sizeof(m3_dec));
		const sp_m3_preview_luma_t *cur_prev_luma =
		    (last_preview_luma.valid && last_preview_luma_sensor == f->sensor) ? &last_preview_luma : NULL;
		if (!in_mfnr_burst && s->stills_wanted > 0 && !hold_still) {
			isp_spectra_plan_m3_still_route_v2(&isp, f, last_bhist_clip_pct,
			    s->still_night_wanted, s->flash_lit || isp.flash_on,
			    s->still_redeye_wanted, cur_hw_isz_2x,
			    s->last_lux, cur_prev_luma, &m3_dec);
		}
		bool want_m3_burst = (m3_dec.mode != SP_M3_STILL_NONE);
		bool prefer_m4_still = !want_m3_burst && (s->stills_wanted > 0 && !hold_still) &&
		    (cur_hw_isz_2x
		        ? isp_spectra_should_prefer_m4_still_ex(&isp, f, s->still_night_wanted,
		            s->flash_lit || isp.flash_on, true)
		        : isp_spectra_should_prefer_m4_still(&isp, f, s->still_night_wanted,
		            s->flash_lit || isp.flash_on));
		bool want_mfnr_burst = want_m3_burst ||
		    (!in_mfnr_burst && !cur_hw_isz_2x && s->stills_wanted > 0 && !hold_still &&
		    !prefer_m4_still && !s->still_redeye_wanted && !s->flash_lit &&
		    f->sensor == 1u && f->width == 4096u && f->height == 3072u && f->stride == 5120u &&
		    (f->bayer & 3u) == 0u && !isp.turned && isp.rotate_deg == 0 && isp.zoom <= 2.55f &&
		    isp_spectra_mfnr_available());
		if (want_m3_burst) {
			burst_target = m3_dec.total_frames;
		} else if (want_mfnr_burst) {
			burst_target = s->still_night_wanted ? 8u : 5u;
		}
		bool gave_still = false;
		struct still_job *pending_stills[OUTPUTS];
		unsigned pending_still_count = 0;
		struct still_job *ready_bursts[OUTPUTS];
		unsigned ready_burst_count = 0;
		uint64_t render_from = mach_absolute_time();

		struct vid_deliver_snap vid_snaps[OUTPUTS];
		int vid_count = 0;

		for (int i = 0; __atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == CAM_STREAM_ACTIVE && i < OUTPUTS; i++) {
			struct output *out = &s->out[i];

			if (strcmp(out->name, "Depth") == 0 || strcmp(out->name, "IntermediateTap") == 0) {
				continue;
			}
			bool still = strncmp(out->name, "StillImage", 10) == 0;

			if (out->handler == NULL || out->config == NULL || !(out->enabled || i == 0)) {
				continue;
			}
			if (still && (s->stills_wanted == 0 || hold_still)) {
				continue;
			}
			if (still) {
				struct still_job *j = still_prepare(s, out, &isp, f, (uint32_t)bytes, metadata,
				    frame_zoom, frame_front_raw_zoom, frame_front_zbase, cur_hw_isz_2x);
				if (j != NULL) {
					j->hw_isz_2x = cur_hw_isz_2x;
					uint32_t rbytes = f->stride * f->height;
					uint8_t *bbuf = NULL;
					if (want_mfnr_burst && (size_t)f->header_bytes + rbytes <= bytes) {
						bbuf = (uint8_t *)malloc((size_t)(burst_target - 1u) * (size_t)rbytes);
					}
					if (bbuf != NULL) {
						j->burst_buf = bbuf;
						j->burst_raw_bytes = rbytes;
						j->burst_count = burst_target;
						j->m3_mf_mode = want_m3_burst ? m3_dec.mode : SP_M3_STILL_NONE;
						j->burst_night_mode = s->still_night_wanted;
						j->burst_hdr_gain = want_m3_burst ? m3_dec.target_hdr_ratio : 1.0f;
						j->burst_preview_brightness = (cur_prev_luma != NULL) ? cur_prev_luma->mean_y : 0.0f;
						j->burst_lux = s->last_lux;
						j->burst_cct = s->last_cct;
						j->burst_short_base_off = (m3_dec.mode == SP_M3_STILL_HDR_DGHDR_M4 && m3_dec.target_normal > 0u)
						    ? (m3_dec.target_normal - 1u) : 0u;
						{
							float sg0 = (f->gain_unity > 0u && f->gain > 0u)
							    ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
							float dg0 = (isfinite(isp.digital) && isp.digital >= 1.0f) ? isp.digital : 1.0f;
							int32_t iso0 = (int32_t)lroundf(100.0f * sg0 * dg0);
							j->burst_metas[0].exp_time_ns  = (uint64_t)f->exposure_lines * (uint64_t)f->line_ns;
							j->burst_metas[0].sensor_gain  = sg0;
							j->burst_metas[0].digital_gain = dg0;
							j->burst_metas[0].iso          = (iso0 > 0) ? iso0 : 100;
							j->burst_metas[0].is_short     = 0u;
						}
						memcpy(s->still_pool[j->slot_idx].buf, buffer, j->frame_bytes);
						burst_jobs[burst_job_count++] = j;
						burst_raw_bytes = rbytes;
					} else {
						j->burst_count = 1u;
						pending_stills[pending_still_count++] = j;
						gave_still = true;
					}
				}
			} else {
				CFTypeRef pv = CFDictionaryGetValue(out->config, CFSTR("BufferPool"));
				CVPixelBufferPoolRef pool = (pv != NULL && CFGetTypeID(pv) == CVPixelBufferPoolGetTypeID())
				    ? (CVPixelBufferPoolRef)pv : NULL;
				if (pool == NULL) {
					if (!out->said_shape) {
						out->said_shape = true;
						say("%s: no pool of the graph's in the configuration: no pictures", out->name);
					}
					continue;
				}
				int32_t ow = 0, oh = 0;
				CFNumberRef cw = CFDictionaryGetValue(out->config, CFSTR("Width"));
				CFNumberRef ch = CFDictionaryGetValue(out->config, CFSTR("Height"));
				if (cw != NULL && CFGetTypeID(cw) == CFNumberGetTypeID()) {
					(void)CFNumberGetValue(cw, kCFNumberSInt32Type, &ow);
				}
				if (ch != NULL && CFGetTypeID(ch) == CFNumberGetTypeID()) {
					(void)CFNumberGetValue(ch, kCFNumberSInt32Type, &oh);
				}
				struct vid_deliver_snap *vs = &vid_snaps[vid_count++];
				vs->out_idx = i;
				vs->area = (ow > 0 && oh > 0) ? ((uint64_t)ow * (uint64_t)oh) : 0ULL;
				vs->pool = (CVPixelBufferPoolRef)CFRetain(pool);
				vs->handler = (void *)CFRetain(out->handler);
				vs->env = make_shot_env(s, &isp, f, frame_zoom, frame_front_raw_zoom, frame_front_zbase,
				    cur_hw_isz_2x);
				vs->want_zsl = s->still_zsl_wanted;
				vs->want_pano = s->pano_active;
				vs->last_lux = s->last_lux;
				vs->last_cct = s->last_cct;
				vs->last_af_sharpness = s->last_af_sharpness;
				vs->last_af_pos = s->last_af_pos;
				vs->last_af_settled = s->last_af_settled;
				vs->reported_zoom = frame_zoom;
			}
		}
		/* Render largest active video output first (e.g. 4K PrimaryScaler) so smaller compatible
		 * NV12 outputs (e.g. 1080p/720p SecondaryScaler preview) reuse it via NEON downscale. */
		for (int a = 0; a < vid_count; a++) {
			for (int b = a + 1; b < vid_count; b++) {
				if (vid_snaps[b].area > vid_snaps[a].area) {
					struct vid_deliver_snap tmp = vid_snaps[a];
					vid_snaps[a] = vid_snaps[b];
					vid_snaps[b] = tmp;
				}
			}
		}
		/* Release s->lock BEFORE rendering and graph callback delivery so 60-120 Hz ZoomFactor /
		 * AFWindowParams updates from Magnifier/Camera never stall behind 10-30 ms ISP work and
		 * graph callback re-entry cannot deadlock! */
		pthread_mutex_unlock(&s->lock);

		struct rendered_nv12_ref primary_ref = { 0 };
		uint32_t cur_target_fps = profile.fps_milli >= 1000u ? ((profile.fps_milli + 500u) / 1000u) : 30u;
		for (int v = 0; v < vid_count; v++) {
			struct vid_deliver_snap *vs = &vid_snaps[v];
			int out_i = vs->out_idx;
			struct output *out = &s->out[out_i];
			/* In Time-Lapse mode, decimate PrimaryScaler (recording encoder) on adaptive cadence
			 * with synthesized 30fps PTS while keeping SecondaryScaler viewfinder live. */
			bool emit_this = (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == CAM_STREAM_ACTIVE) &&
			    !(tl.active && out_i == 0 && !tl_emit);
			if (emit_this) {
				uint64_t out_pts = (tl.active && out_i == 0) ? tl_pts_ticks : pts_ticks;
				vs->bp = &out_bp[out_i];
				vs->target_fps = cur_target_fps;
				out->tnr.af_moving = af_searching;
				if (primary_ref.pb == NULL) {
					deliver_ex(s, out, vs, &isp, f, raw, metadata, out_pts,
					    color_space_snap, zoom_skip_nr, NULL, &primary_ref);
				} else {
					deliver_ex(s, out, vs, &isp, f, raw, metadata, out_pts,
					    color_space_snap, zoom_skip_nr, &primary_ref, NULL);
				}
			}
			CFRelease(vs->pool);
			CFRelease(vs->handler);
		}
		if (!first_frame_logged && vid_count > 0) {
			first_frame_logged = true;
			uint64_t ff_ns = stream_now_ns();
			double ff_ms = ff_ns >= worker_start_ns ? (double)(ff_ns - worker_start_ns) * 1e-6 : 0.0;
			say("stream: first video frame delivered s%u mode %u in %.1f ms (ois=%u/%u warm_exp=%u)",
			    f->sensor, active_mode, ff_ms, frame_ois_stat, frame_ois_settled ? 1u : 0u,
			    warm_exp_applied ? 1u : 0u);
		}
		if (primary_ref.pb != NULL) {
			last_primary_w = primary_ref.width;
			last_primary_h = primary_ref.height;
			last_primary_pf = primary_ref.pf;
			if ((primary_ref.pf == PF_420F || primary_ref.pf == PF_420V) &&
			    CVPixelBufferLockBaseAddress(primary_ref.pb, kCVPixelBufferLock_ReadOnly) == kCVReturnSuccess) {
				const uint8_t *pyp = CVPixelBufferGetBaseAddressOfPlane(primary_ref.pb, 0);
				size_t pys = CVPixelBufferGetBytesPerRowOfPlane(primary_ref.pb, 0);
				sp_m3_measure_preview_luma_nv12(pyp, pys, primary_ref.width, primary_ref.height,
				    primary_ref.video_range, &last_preview_luma);
				last_preview_luma_sensor = f->sensor;
				CVPixelBufferUnlockBaseAddress(primary_ref.pb, kCVPixelBufferLock_ReadOnly);
			}
			CVPixelBufferRelease(primary_ref.pb);
		}
		if (video_rec_snap || color_space_snap >= 2 || profile.fps_milli >= 55000u) {
			struct cam_video_hdr_eis_cfg vh_cfg;
			struct cam_video_hdr_eis_plan vh_plan;
			memset(&vh_cfg, 0, sizeof(vh_cfg));
			vh_cfg.sensor = f->sensor;
			vh_cfg.width = last_primary_w > 0u ? last_primary_w : f->width;
			vh_cfg.height = last_primary_h > 0u ? last_primary_h : f->height;
			vh_cfg.target_fps = profile.fps_milli >= 1000u ? ((profile.fps_milli + 500u) / 1000u) : 30u;
			vh_cfg.pixel_format = last_primary_pf != 0u ? last_primary_pf : PF_420V;
			vh_cfg.color_space = color_space_snap;
			vh_cfg.stab_mode = stab_mode_snap;
			vh_cfg.video_recording = video_rec_snap;
			vh_cfg.ois_movie_off = ois_movie_off;
			vh_cfg.p010_eis_off = p010_eis_off;
			vh_cfg.line_ns = f->line_ns;
			vh_cfg.sensor_height = f->height;
			(void)cam_video_hdr_eis_plan_step(&hdr_eis_trk, &vh_cfg, synced_pts_ns, &vh_plan);
		}
		{
			uint32_t mon_w = last_primary_w > 0u ? last_primary_w : f->width;
			uint32_t mon_h = last_primary_h > 0u ? last_primary_h : f->height;
			uint32_t mon_pf = last_primary_pf != 0u ? last_primary_pf : PF_420V;
			uint32_t mon_fps = profile.fps_milli >= 1000u ? ((profile.fps_milli + 500u) / 1000u) : 30u;
			enum cam_color_tag_mode mon_ctag = cam_select_color_tag_mode(mon_pf, color_space_snap,
			    camera_hdr10_enabled());
			uint64_t cur_ref = __atomic_load_n(&s->out[0].refused, __ATOMIC_RELAXED) +
			    __atomic_load_n(&s->out[1].refused, __ATOMIC_RELAXED);
			uint64_t ref_delta = cur_ref >= pacing_prev_refused ? (cur_ref - pacing_prev_refused) : 0ULL;
			pacing_prev_refused = cur_ref;
			cam_pacing_mon_step(&pacing_mon, f->sequence, stream_ticks_to_ns(pts_ticks, tb),
			    nom_period_ns, mon_w, mon_h, mon_fps, mon_ctag, pts_was_clamped,
			    ref_delta, vid_count > 0);
			uint32_t cad = cam_pacing_report_cadence(mon_fps);
			if (++pacing_window_frames >= cad) {
				char pbuf[280];
				if (cam_pacing_mon_format(&pacing_mon, pbuf, sizeof(pbuf)) > 0) {
					say("%s", pbuf);
				}
				pacing_window_frames = 0u;
			}
		}
		if (burst_job_count > 0u || gave_still) {
			pthread_mutex_lock(&s->lock);
			if (!in_mfnr_burst && burst_job_count > 0u) {
			burst_have = 1u;
			burst_sensor = f->sensor;
			burst_m3_mode = want_m3_burst ? m3_dec.mode : SP_M3_STILL_NONE;
			if (burst_m3_mode == SP_M3_STILL_HDR_DGHDR_M4) {
				if (sp_m3_hdr_bracket_begin(&hdr_brk, m3_dec.target_normal, m3_dec.target_short,
				    f->exposure_lines, f->gain, f->frame_lines, f->gain_unity, f->line_ns,
				    isp.digital, m3_dec.target_hdr_ratio)) {
					say("still M3+M4 DeghostHDR bracket started: s%u %uN+%uS (seq=%llu exp=%u gain=%#x -> short=%u/%#x adrc=%.2f clip=%.1f%% pb=%.1f dk=%.1f%% br=%.2f%%)",
					    f->sensor, m3_dec.target_normal, m3_dec.target_short, (unsigned long long)f->sequence,
					    hdr_brk.base_lines, hdr_brk.base_gain, hdr_brk.short_lines, hdr_brk.short_gain,
					    isp.drc, last_bhist_clip_pct,
					    (cur_prev_luma != NULL) ? cur_prev_luma->mean_y : 0.0f,
					    (cur_prev_luma != NULL) ? cur_prev_luma->dark_pct : 0.0f,
					    (cur_prev_luma != NULL) ? cur_prev_luma->bright_pct_245 : 0.0f);
				} else {
					burst_m3_mode = SP_M3_STILL_MFNR_M4;
					burst_target = m3_dec.target_normal;
					for (unsigned bk = 0u; bk < burst_job_count; bk++) {
						burst_jobs[bk]->m3_mf_mode = SP_M3_STILL_MFNR_M4;
						burst_jobs[bk]->burst_count = burst_target;
						burst_jobs[bk]->burst_hdr_gain = 1.0f;
					}
					say("still M3+M4 MFNR burst started (HDR headroom fallback): s%u frame 1/%u (seq=%llu)",
					    f->sensor, burst_target, (unsigned long long)f->sequence);
				}
			} else if (burst_m3_mode == SP_M3_STILL_MFNR_M4) {
				say("still M3+M4 MFNR burst started: s%u frame 1/%u (seq=%llu, night=%u, adrc=%.2f, pb=%.1f, 3A/AF locked)",
				    f->sensor, burst_target, (unsigned long long)f->sequence, s->still_night_wanted ? 1u : 0u,
				    isp.drc, (cur_prev_luma != NULL) ? cur_prev_luma->mean_y : 0.0f);
			} else {
				say("still MFNR burst started: s%u frame 1/%u (seq=%llu, 3A/AF locked)",
				    f->sensor, burst_target, (unsigned long long)f->sequence);
			}
		} else if (in_mfnr_burst && burst_job_count > 0u) {
			bool frame_ok = (f->sensor == burst_sensor &&
			    (f->sensor == 1u || f->sensor == 3u) &&
			    f->width == 4096u && f->height == 3072u &&
			    f->stride == 5120u && (size_t)f->header_bytes + burst_raw_bytes <= bytes);
			if (burst_m3_mode == SP_M3_STILL_HDR_DGHDR_M4 && hdr_brk.active) {
				bool brk_done = false;
				if (!frame_ok) {
					if (sp_m3_hdr_bracket_abort(&hdr_brk)) {
						memset(&c, 0, sizeof(c));
						c.command = REDWOOD_CAMERA_EXPOSURE;
						c.a = hdr_brk.base_lines;
						c.b = hdr_brk.base_gain;
						c.c = hdr_brk.base_vts;
						(void)write(device, &c, sizeof(c));
					}
					for (unsigned bk = 0u; bk < burst_job_count; bk++) {
						free(burst_jobs[bk]->burst_buf);
						burst_jobs[bk]->burst_buf = NULL;
						burst_jobs[bk]->burst_count = 1u;
						burst_jobs[bk]->m3_mf_mode = SP_M3_STILL_NONE;
						burst_jobs[bk]->burst_normal_count = 0u;
						burst_jobs[bk]->burst_short_count = 0u;
					}
					brk_done = true;
				} else {
					uint32_t store_slot = 0u;
					uint32_t act = sp_m3_hdr_bracket_step(&hdr_brk, f->exposure_lines,
					    f->gain, f->line_ns, isp.digital, &store_slot);
					if ((act & SP_M3_BRK_STORE_NORMAL) != 0u && store_slot >= 1u) {
						size_t dst_off = (size_t)(store_slot - 1u) * (size_t)burst_raw_bytes;
						for (unsigned bk = 0u; bk < burst_job_count; bk++) {
							memcpy(burst_jobs[bk]->burst_buf + dst_off, raw, burst_raw_bytes);
						}
					} else if ((act & SP_M3_BRK_STORE_SHORT) != 0u) {
						for (unsigned bk = 0u; bk < burst_job_count; bk++) {
							size_t dst_off = (size_t)(burst_jobs[bk]->burst_short_base_off + store_slot) *
							    (size_t)burst_raw_bytes;
							memcpy(burst_jobs[bk]->burst_buf + dst_off, raw, burst_raw_bytes);
						}
					}
					if ((act & SP_M3_BRK_SEND_SHORT_EXP) != 0u) {
						memset(&c, 0, sizeof(c));
						c.command = REDWOOD_CAMERA_EXPOSURE;
						c.a = hdr_brk.short_lines;
						c.b = hdr_brk.short_gain;
						c.c = hdr_brk.base_vts;
						(void)write(device, &c, sizeof(c));
					}
					if ((act & SP_M3_BRK_RESTORE_BASE_EXP) != 0u) {
						memset(&c, 0, sizeof(c));
						c.command = REDWOOD_CAMERA_EXPOSURE;
						c.a = hdr_brk.base_lines;
						c.b = hdr_brk.base_gain;
						c.c = hdr_brk.base_vts;
						(void)write(device, &c, sizeof(c));
					}
					burst_have = hdr_brk.normal_have + hdr_brk.short_have;
					if ((act & SP_M3_BRK_COMPLETE) != 0u) {
						const uint32_t nn = hdr_brk.normal_have;
						const uint32_t ns = hdr_brk.short_have;
						for (unsigned bk = 0u; bk < burst_job_count; bk++) {
							struct still_job *bj = burst_jobs[bk];
							bj->burst_normal_count = nn;
							bj->burst_short_count  = ns;
							bj->burst_count        = nn + ns;
							bj->burst_hdr_gain     = (ns > 0u) ? hdr_brk.measured_hdr_ratio : 1.0f;
							bj->m3_mf_mode         = (ns > 0u)
							    ? SP_M3_STILL_HDR_DGHDR_M4 : SP_M3_STILL_MFNR_M4;
							for (uint32_t mi = 0u; mi < nn && mi < SPG4_MAX_RAW_FRAMES; mi++) {
								bj->burst_metas[mi] = hdr_brk.normal_metas[mi];
							}
							for (uint32_t si = 0u; si < ns && (nn + si) < SPG4_MAX_RAW_FRAMES; si++) {
								bj->burst_metas[nn + si] = hdr_brk.short_metas[si];
							}
						}
						say("still M3+M4 DeghostHDR bracket complete: %uN+%uS ratio=%.2fx (wait=%u, last seq=%llu); dispatching",
						    nn, ns, hdr_brk.measured_hdr_ratio, hdr_brk.wait_frames,
						    (unsigned long long)f->sequence);
						brk_done = true;
					}
				}
				if (brk_done) {
					for (unsigned bk = 0u; bk < burst_job_count; bk++) {
						ready_bursts[ready_burst_count++] = burst_jobs[bk];
					}
					burst_job_count = 0u;
					burst_have = 0u;
					burst_m3_mode = SP_M3_STILL_NONE;
					gave_still = true;
				}
			} else {
				if (frame_ok && burst_have < burst_target) {
					size_t dst_off = (size_t)(burst_have - 1u) * (size_t)burst_raw_bytes;
					float sgi = (f->gain_unity > 0u && f->gain > 0u)
					    ? ((float)f->gain / (float)f->gain_unity) : 1.0f;
					float dgi = (isfinite(isp.digital) && isp.digital >= 1.0f) ? isp.digital : 1.0f;
					int32_t isoi = (int32_t)lroundf(100.0f * sgi * dgi);
					for (unsigned bk = 0u; bk < burst_job_count; bk++) {
						memcpy(burst_jobs[bk]->burst_buf + dst_off, raw, burst_raw_bytes);
						if (burst_have < SPG4_MAX_RAW_FRAMES) {
							burst_jobs[bk]->burst_metas[burst_have].exp_time_ns  =
							    (uint64_t)f->exposure_lines * (uint64_t)f->line_ns;
							burst_jobs[bk]->burst_metas[burst_have].sensor_gain  = sgi;
							burst_jobs[bk]->burst_metas[burst_have].digital_gain = dgi;
							burst_jobs[bk]->burst_metas[burst_have].iso          = (isoi > 0) ? isoi : 100;
							burst_jobs[bk]->burst_metas[burst_have].is_short     = 0u;
						}
					}
					burst_have++;
				} else {
					/* Geometry changed mid-burst: drop extra frames cleanly and dispatch anchor as 1F */
					for (unsigned bk = 0u; bk < burst_job_count; bk++) {
						free(burst_jobs[bk]->burst_buf);
						burst_jobs[bk]->burst_buf = NULL;
						burst_jobs[bk]->burst_count = 1u;
						burst_jobs[bk]->m3_mf_mode = SP_M3_STILL_NONE;
						burst_jobs[bk]->burst_normal_count = 0u;
						burst_jobs[bk]->burst_short_count = 0u;
					}
					burst_have = burst_target;
				}
				if (burst_have >= burst_target) {
					for (unsigned bk = 0u; bk < burst_job_count; bk++) {
						if (burst_jobs[bk]->m3_mf_mode != SP_M3_STILL_NONE &&
						    burst_jobs[bk]->burst_buf != NULL) {
							burst_jobs[bk]->burst_normal_count = burst_target;
							burst_jobs[bk]->burst_short_count  = 0u;
						}
						ready_bursts[ready_burst_count++] = burst_jobs[bk];
					}
					burst_job_count = 0u;
					burst_have = 0u;
					burst_m3_mode = SP_M3_STILL_NONE;
					gave_still = true;
					say("still %s burst complete: %u frames captured (last seq=%llu); dispatching",
					    (ready_burst_count > 0u && ready_bursts[0]->m3_mf_mode != SP_M3_STILL_NONE)
					        ? "M3+M4 MFNR" : "MFNR",
					    burst_target, (unsigned long long)f->sequence);
				}
			}
		}
		if (gave_still && s->stills_wanted > 0) {
			s->stills_wanted--;
			s->still_redeye_wanted = false;
			s->still_af_retried = false;
			if (live_photo_on && s->live_ring_count > 0u) {
				say("live-photo: captured still with %u buffered timeline frames (window=%.2fs)",
				    s->live_ring_count, (double)s->live_ring_count / 30.0);
			}
			if (s->still_zsl_wanted && s->zsl_ring.count > 0u) {
				uint64_t sh_ns = (uint64_t)((double)now * (double)tb.numer / (double)tb.denom);
				float zscore = 0.0f;
				int zidx = cam_zsl_ring_pick_best(&s->zsl_ring, sh_ns, CAM_ZSL_DEFAULT_MAX_AGE_NS, &zscore);
				if (zidx >= 0) {
					const struct cam_zsl_meta *zm = &s->zsl_ring.slots[zidx].meta;
					say("zsl: picked slot=%d seq=%llu score=%.1f (sharp=%.3f af_st=%u gyro=%.3frad/s, ring=%u)",
					    zidx, (unsigned long long)zm->sequence, zscore, zm->af_sharpness,
					    zm->af_settled ? 1u : 0u, zm->gyro_mag_rad_s, s->zsl_ring.count);
				}
			}
			if (s->stills_wanted == 0) {
				if (s->flash_lit && s->torch >= 0) {
					(void)flash_strobe_off(s->torch);
					say("still flash extinguished after photograph (led_sens=%.2f)", flash.led_sens);
					flash_restore_ambient(device, &flash, &isp);
				}
				flash.state = FLASH_ST_IDLE;
				isp.flash_on = false;
				isp.led_sensitivity = 0.0f;
				s->flash_lit = false;
				s->still_flash_wanted = false;
				s->still_night_wanted = false;
				s->still_dng_wanted = false;
				s->still_zsl_wanted = false;
			}
		}
		pthread_mutex_unlock(&s->lock);
		}
		mark[4] = mach_absolute_time();
		rendering += mark[4] - render_from;
		if (need_pre_shutter_polish) {
			af.began = mach_absolute_time();
			af.steps = 0;
			af.used_pdaf = false;
			af.settle_retried = true;
			af_start_micro_cdaf(device, &af, af.at);
		}
		for (unsigned k = 0; k < pending_still_count; k++) {
			still_dispatch(s, pending_stills[k], buffer);
		}
		for (unsigned k = 0; k < ready_burst_count; k++) {
			still_dispatch(s, ready_bursts[k], NULL);
		}
		if (metadata != NULL) {
			CFRelease(metadata);
		}
		uint64_t work_ticks = mach_absolute_time() - got;
		work += work_ticks;
		if (stream_ticks_to_ns(work_ticks, tb) > 150000000ull) {
			double ms = (double)tb.numer / tb.denom / 1e6;

			say("frame %llu took %.0f ms here: measuring %.0f, tuning %.0f, AE %.0f, focus %.0f, giving pictures %.0f",
			    (unsigned long long)f->sequence, (double)stream_ticks_to_ns(work_ticks, tb) / 1e6,
			    (mark[0] - got) * ms,
			    (mark[1] - mark[0]) * ms, (mark[2] - mark[1]) * ms, (mark[3] - mark[2]) * ms,
			    (mark[4] - render_from) * ms);
		}
		if (++pace_frames == 300) {
			double ms = (double)tb.numer / tb.denom / 1e6;

			say("pace: %u frames in %.1f s, %u of the sensor's skipped; at most %.0f ms between two; %.1f ms each here (%.1f giving pictures); av_drift_max=%.2fms av_resync=%llu hdr_jitter_max=%.2fms hdr_drops=%llu zoom_isz_blk=%llu zoom_nr_skip=%llu ois=%u/%u bp=%llu zsmooth=%llu drift_pb=%llu",
			    pace_frames, (got - pace_from) * ms / 1000, skipped, longest * ms, work * ms / pace_frames,
			    rendering * ms / pace_frames, (double)av_sync.max_abs_drift_ns * 1e-6,
			    (unsigned long long)av_sync.resync_count,
			    (double)hdr_eis_trk.max_abs_jitter_ns * 1e-6,
			    (unsigned long long)hdr_eis_trk.est_drops,
			    (unsigned long long)zguard.isz_blocks,
			    (unsigned long long)zguard.nr_skips,
			    frame_ois_stat, frame_ois_settled ? 1u : 0u,
			    (unsigned long long)(out_bp[0].bp_events + out_bp[1].bp_events),
			    (unsigned long long)zsmooth.ramp_frames,
			    (unsigned long long)drift_guard.soft_pullbacks);
			pace_frames = skipped = 0;
			pace_from = got;
			longest = work = rendering = 0;
		}
		if (cur_frames == 1 || cur_frames == 10 || cur_frames == 30 || cur_frames == 60 || cur_frames % 300 == 0) {
			say("frame %llu: s%u %ux%u RAW10, green %.0f above black; wb R %.2f B %.2f; exp=%u gain=%#x vts=%u focus=%#x dgain=%.2f",
			    (unsigned long long)f->sequence, f->sensor, f->width, f->height, st.mean[1], isp.wb[0], isp.wb[2],
			    f->exposure_lines, f->gain, f->frame_lines, f->focus, isp.digital);
		}
	}
	if (have_last_warm_frame && !s->flash_lit) {
		cam_warm_save(s->camera->sensor, active_mode, &last_warm_frame, &isp,
		    lux, cct, &af, auto_fps.lowlight_30fps);
	}
	if (sp_m3_hdr_bracket_abort(&hdr_brk) && device >= 0) {
		struct redwood_camera_command rc_exp = { 0 };
		rc_exp.command = REDWOOD_CAMERA_EXPOSURE;
		rc_exp.a = hdr_brk.base_lines;
		rc_exp.b = hdr_brk.base_gain;
		rc_exp.c = hdr_brk.base_vts;
		(void)write(device, &rc_exp, sizeof(rc_exp));
	}
	for (unsigned bk = 0u; bk < burst_job_count; bk++) {
		still_free(burst_jobs[bk]);
	}
	burst_job_count = 0u;
	burst_have = 0u;
	burst_m3_mode = SP_M3_STILL_NONE;
	if (s->still_queue != NULL) {
		dispatch_sync(s->still_queue, ^{});
	}
	if (s->still_deliver_queue != NULL) {
		dispatch_sync(s->still_deliver_queue, ^{});
	}
	stream_gyro_release(&gyro_fd, &gyro_acquired);
	free(af.pd_buf);
	free(aec_bg_grid);
	free(bg_grid);
	cam3ad_client_close(&cam3ad);
	free(buffer);
	if (flash.state != FLASH_ST_IDLE && device >= 0) {
		flash_restore_ambient(device, &flash, &isp);
		flash.state = FLASH_ST_IDLE;
	}
	isp_destroy(&isp);
	isp_spectra_shutdown();
	__atomic_store_n(&s->ois_live_state, CAM_OIS_STAT_OFF, __ATOMIC_RELEASE);
	__atomic_store_n(&s->ois_settled, false, __ATOMIC_RELEASE);
	camera_native_stop(device);
	pthread_mutex_lock(&s->lock);
	if (s->flash_lit && s->torch >= 0) {
		(void)flash_strobe_off(s->torch);
	}
	s->flash_lit = false;
	s->still_flash_wanted = false;
	s->still_redeye_wanted = false;
	s->still_night_wanted = false;
	if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == CAM_STREAM_ACTIVE) {
		__atomic_store_n(&s->state, CAM_STREAM_FAULTED, __ATOMIC_RELEASE);
	}
	uint64_t end_frames = __atomic_load_n(&s->frames, __ATOMIC_RELAXED);
	pthread_mutex_unlock(&s->lock);
	if (pacing_mon.delivered_frames > 0ULL) {
		char pbuf[280];
		if (cam_pacing_mon_format(&pacing_mon, pbuf, sizeof(pbuf)) > 0) {
			say("stop %s", pbuf);
		}
	}
	say("the frames stopped (%llu)", (unsigned long long)end_frames);
	return NULL;
}

/* Frames are read from the kernel from the graph's Start of a stream until its Stop. */
#define MAX_STREAMS 3
static pthread_mutex_t g_all_streams_lock = PTHREAD_MUTEX_INITIALIZER;
static CMBaseObjectRef all_streams[MAX_STREAMS];
static OSStatus stream_stop(CMBaseObjectRef o);

static void
stream_unregister_global(CMBaseObjectRef o)
{
	pthread_mutex_lock(&g_all_streams_lock);
	for (int i = 0; i < MAX_STREAMS; i++) {
		if (all_streams[i] == o) {
			all_streams[i] = NULL;
		}
	}
	pthread_mutex_unlock(&g_all_streams_lock);
}

static OSStatus
stream_start(CMBaseObjectRef o)
{
	struct stream *s = stream_of(o);

	if (!s->profile.valid) {
		return ERR_NOT_AVAILABLE;
	}

	/* Snapshot & CFRetain active peer streams under g_all_streams_lock before stopping them
	 * outside both g_all_streams_lock and s->lock (zero AB-BA deadlock, zero peer UAF). */
	CMBaseObjectRef peers[MAX_STREAMS] = { NULL };
	int npeers = 0;
	pthread_mutex_lock(&g_all_streams_lock);
	for (int i = 0; i < MAX_STREAMS; i++) {
		if (all_streams[i] != NULL && all_streams[i] != o) {
			peers[npeers++] = (CMBaseObjectRef)CFRetain(all_streams[i]);
		}
	}
	pthread_mutex_unlock(&g_all_streams_lock);
	for (int i = 0; i < npeers; i++) {
		struct stream *ps = stream_of(peers[i]);
		pthread_mutex_lock(&ps->lock);
		bool peer_busy = (__atomic_load_n(&ps->state, __ATOMIC_ACQUIRE) != CAM_STREAM_STOPPED) ||
		    ps->worker_started || ps->worker_joining;
		pthread_mutex_unlock(&ps->lock);
		if (peer_busy) {
			say("stream: the %s's frames stop for the %s's", ps->camera->name, s->camera->name);
			(void)stream_stop(peers[i]);
		}
		CFRelease(peers[i]);
	}

	pthread_mutex_lock(&s->lock);
	for (;;) {
		while (s->worker_joining) {
			pthread_cond_wait(&s->worker_done_cond, &s->lock);
		}
		if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == CAM_STREAM_FAULTED && s->worker_started) {
			s->worker_joining = true;
			pthread_mutex_unlock(&s->lock);
			pthread_join(s->worker, NULL);
			pthread_mutex_lock(&s->lock);
			s->worker_started = false;
			s->worker_joining = false;
			__atomic_store_n(&s->state, CAM_STREAM_STOPPED, __ATOMIC_RELEASE);
			pthread_cond_broadcast(&s->worker_done_cond);
			continue;
		}
		break;
	}
	if (__atomic_load_n(&s->state, __ATOMIC_ACQUIRE) == CAM_STREAM_ACTIVE) {
		pthread_mutex_unlock(&s->lock);
		return 0;
	}
	stream_ensure_still_queues_locked(s);
	__atomic_store_n(&s->state, CAM_STREAM_ACTIVE, __ATOMIC_RELEASE);
	__atomic_store_n(&s->frames, 0ULL, __ATOMIC_RELAXED);
	s->still_wait_frames = 0;
	s->still_af_retried = false;
	int fmt_idx = s->format_index;
	if (pthread_create(&s->worker, NULL, worker, o) != 0) {
		__atomic_store_n(&s->state, CAM_STREAM_STOPPED, __ATOMIC_RELEASE);
		pthread_mutex_unlock(&s->lock);
		return ERR_UNSUPPORTED;
	}
	s->worker_started = true;
	pthread_mutex_unlock(&s->lock);
	say("stream: the graph starts the stream (format %d)", fmt_idx);
	return 0;
}

static OSStatus
stream_stop(CMBaseObjectRef o)
{
	struct stream *s = stream_of(o);
	enum cam_stop_action act;
	bool had_worker = false;
	uint64_t snap_frames = 0ULL;
	uint64_t snap_delivered = 0ULL;

	pthread_mutex_lock(&s->lock);
	for (;;) {
		bool has_held = false;
		for (int i = 0; i < OUTPUTS && !has_held; i++) {
			for (unsigned h = 0; h < HELD; h++) {
				if (s->out[i].held[h] != NULL) {
					has_held = true;
					break;
				}
			}
		}
		int st_val = __atomic_load_n(&s->state, __ATOMIC_ACQUIRE);
		uint64_t cur_f = __atomic_load_n(&s->frames, __ATOMIC_RELAXED);
		bool has_pending = has_held || cur_f != 0ULL ||
		    s->flash_lit || s->stills_wanted != 0u || s->still_flash_wanted ||
		    s->pano_active || s->isz_active;
		act = cam_life_begin_stop(&st_val, s->worker_started, &s->worker_joining,
		    has_pending, &s->idle_teardowns, &s->active_stops);
		if (act == CAM_STOP_WAIT_JOINER) {
			pthread_cond_wait(&s->worker_done_cond, &s->lock);
			continue;
		}
		if (act == CAM_STOP_IDLE_NOOP) {
			pthread_mutex_unlock(&s->lock);
			return 0;
		}
		__atomic_store_n(&s->state, st_val, __ATOMIC_RELEASE);
		had_worker = (act == CAM_STOP_JOIN_WORKER);
		snap_frames = cur_f;
		snap_delivered = __atomic_load_n(&s->out[0].delivered, __ATOMIC_RELAXED);
		for (int i = 0; i < OUTPUTS; i++) {
			let_go(&s->out[i]);
		}
		break;
	}
	pthread_mutex_unlock(&s->lock);

	say("stream: stop (%llu frames, %llu pictures given)", (unsigned long long)snap_frames,
	    (unsigned long long)snap_delivered);
	if (had_worker) {
		pthread_join(s->worker, NULL);
	}
	for (int i = 0; i < OUTPUTS; i++) {
		isp_tnr_destroy(&s->out[i].tnr);
	}
	cam_zsl_ring_destroy(&s->zsl_ring);
	cam_pano_destroy(&s->pano_ctx);
	pthread_mutex_lock(&s->lock);
	if (had_worker) {
		s->worker_started = false;
		s->worker_joining = false;
	}
	/* Second pass after worker join guarantees zero leaked IOSurface buffers from any
	 * in-flight unlocked deliver_ex() racing with stop or front<->rear hot-switch. */
	for (int i = 0; i < OUTPUTS; i++) {
		let_go(&s->out[i]);
	}
	for (int i = 0; i < STILL_POOL_SLOTS; i++) {
		if (!s->still_pool[i].busy && s->still_pool[i].buf != NULL) {
			free(s->still_pool[i].buf);
			s->still_pool[i].buf = NULL;
			s->still_pool[i].cap = 0;
		}
	}
	if (s->flash_lit && s->torch >= 0) {
		(void)flash_strobe_off(s->torch);
		s->flash_lit = false;
	}
	/* Auto-extinguish active camera torch on session teardown or front<->rear switch;
	 * gated on had_worker so standalone Control Center flashlight streams are untouched. */
	if (had_worker && s->torch >= 0 && s->torch_level > 0.0f) {
		uint32_t zero_torch = 0u;
		(void)write(s->torch, &zero_torch, sizeof(zero_torch));
		s->torch_level = 0.0f;
		say("stream: auto-extinguished torch on stream stop/switch");
	}
	s->still_flash_wanted = false;
	s->still_redeye_wanted = false;
	s->still_night_wanted = false;
	s->still_dng_wanted = false;
	s->still_zsl_wanted = false;
	s->pano_active = false;
	s->isz_active = false;
	s->stills_wanted = 0;
	s->still_wait_frames = 0;
	s->still_af_retried = false;
	__atomic_store_n(&s->frames, 0ULL, __ATOMIC_RELAXED);
	if (had_worker) {
		pthread_cond_broadcast(&s->worker_done_cond);
	}
	pthread_mutex_unlock(&s->lock);
	return 0;
}

static void
add_absent(const void *key, const void *value, void *context)
{
	if (!CFDictionaryContainsKey(context, key)) {
		CFDictionarySetValue(context, key, value);
	}
}

static void
stream_ensure_sbuf_intrinsics(const struct stream *s, CMSampleBufferRef sbuf, CVImageBufferRef image)
{
	if (sbuf == NULL || image == NULL || kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix == NULL) {
		return;
	}
	if (CMGetAttachment(sbuf, kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix, NULL) != NULL) {
		return;
	}
	CFTypeRef intr = CVBufferCopyAttachment(image, kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix, NULL);
	if (intr != NULL && CFGetTypeID(intr) == CFDataGetTypeID() &&
	    CFDataGetLength((CFDataRef)intr) == (CFIndex)sizeof(struct cam_intrinsic_matrix_3x3)) {
		CMSetAttachment(sbuf, kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix, intr,
		    kCMAttachmentMode_ShouldPropagate);
		CFRelease(intr);
		return;
	}
	if (intr != NULL) {
		CFRelease(intr);
	}
	uint32_t w = (uint32_t)CVPixelBufferGetWidth(image);
	uint32_t h = (uint32_t)CVPixelBufferGetHeight(image);
	double hfov = (s != NULL && s->camera != NULL && s->camera->field_of_view > 10.0)
	    ? s->camera->field_of_view : 69.4;
	float z = s != NULL ? stream_read_zoom_atomic(s) : 1.0f;
	struct cam_intrinsic_matrix_3x3 mat;
	if (cam_compute_intrinsic_matrix_3x3(w, h, hfov, z, &mat)) {
		CFDataRef d = CFDataCreate(NULL, (const UInt8 *)&mat, (CFIndex)sizeof(mat));
		if (d != NULL) {
			CMSetAttachment(sbuf, kCMSampleBufferAttachmentKey_CameraIntrinsicMatrix, d,
			    kCMAttachmentMode_ShouldPropagate);
			CFRelease(d);
		}
	}
}

static void
stream_ensure_image_color_attachments(const struct stream *s, CVImageBufferRef image)
{
	if (image == NULL) {
		return;
	}
	uint32_t pf = (uint32_t)CVPixelBufferGetPixelFormatType(image);
	int cs = 0;
	if (s != NULL) {
		cs = __atomic_load_n(&s->color_space, __ATOMIC_RELAXED);
	}
	enum cam_color_tag_mode ctag = cam_select_color_tag_mode(pf, cs, camera_hdr10_enabled());
	if (ctag == CAM_COLOR_TAG_BGRA_709) {
		CFTypeRef cur_cp = CVBufferCopyAttachment(image, kCVImageBufferColorPrimariesKey, NULL);
		if (cur_cp == NULL) {
			CVBufferRemoveAttachment(image, kCVImageBufferYCbCrMatrixKey);
			CVBufferRemoveAttachment(image, kCVImageBufferChromaLocationTopFieldKey);
			CVBufferRemoveAttachment(image, kCVImageBufferChromaLocationBottomFieldKey);
			CVBufferSetAttachments(image, colour_attachments_bgra(), kCVAttachmentMode_ShouldPropagate);
		} else {
			CFRelease(cur_cp);
		}
		return;
	}
	CFTypeRef cur_cp = CVBufferCopyAttachment(image, kCVImageBufferColorPrimariesKey, NULL);
	CFTypeRef cur_ym = CVBufferCopyAttachment(image, kCVImageBufferYCbCrMatrixKey, NULL);
	CFTypeRef cur_tf = CVBufferCopyAttachment(image, kCVImageBufferTransferFunctionKey, NULL);
	bool need_stamp = (cur_cp == NULL || cur_ym == NULL || cur_tf == NULL);
	if (!need_stamp && (ctag == CAM_COLOR_TAG_BT2020_HLG || ctag == CAM_COLOR_TAG_BT2020_PQ)) {
		CFStringRef want_tf = (ctag == CAM_COLOR_TAG_BT2020_PQ)
		    ? kCVImageBufferTransferFunction_SMPTE_ST_2084_PQ
		    : kCVImageBufferTransferFunction_ITU_R_2100_HLG;
		if (CFGetTypeID(cur_cp) != CFStringGetTypeID() ||
		    !CFEqual(cur_cp, kCVImageBufferColorPrimaries_ITU_R_2020) ||
		    CFGetTypeID(cur_ym) != CFStringGetTypeID() ||
		    !CFEqual(cur_ym, kCVImageBufferYCbCrMatrix_ITU_R_2020) ||
		    CFGetTypeID(cur_tf) != CFStringGetTypeID() ||
		    !CFEqual(cur_tf, want_tf)) {
			need_stamp = true;
		}
	} else if (!need_stamp && (ctag == CAM_COLOR_TAG_P3_D65_FULL || ctag == CAM_COLOR_TAG_P3_D65_VIDEO) &&
	    !(pf == PF_420F && stream_switch_on_cached(&g_ttl_still_srgb, "REDWOOD_STILL_SRGB", "/private/var/tmp/redwood_still_srgb"))) {
		if (CFGetTypeID(cur_cp) != CFStringGetTypeID() ||
		    !CFEqual(cur_cp, kCVImageBufferColorPrimaries_P3_D65)) {
			need_stamp = true;
		}
	}
	if (cur_cp != NULL) CFRelease(cur_cp);
	if (cur_ym != NULL) CFRelease(cur_ym);
	if (cur_tf != NULL) CFRelease(cur_tf);
	if (need_stamp) {
		CVBufferSetAttachments(image, colour_attachments_for_tag(ctag), kCVAttachmentMode_ShouldPropagate);
	}
}

static OSStatus
stream_add_attachments(CMBaseObjectRef o, CMSampleBufferRef sbuf, CFDictionaryRef options)
{
	struct stream *s = stream_of(o);
	static bool said;
	CVImageBufferRef image = sbuf != NULL ? CMSampleBufferGetImageBuffer(sbuf) : NULL;
	CFTypeRef ours = image != NULL && md_attachment != NULL ? CVBufferCopyAttachment(image, md_attachment, NULL) : NULL, theirs;
	CFMutableDictionaryRef m;

	if (!said) {
		said = true;
		say("stream: AddAttachmentsToSampleBuffer (options %s): the frames' metadata %s", options ? "given" : "none",
		    md_attachment != NULL ? "attached" : "NOT THERE");
	}
	if (sbuf != NULL && image != NULL) {
		stream_ensure_image_color_attachments(s, image);
		stream_ensure_sbuf_intrinsics(s, sbuf, image);
	}
	if (md_attachment == NULL || sbuf == NULL) {
		if (ours != NULL) {
			CFRelease(ours);
		}
		return 0;
	}
	if (ours == NULL || CFGetTypeID(ours) != CFDictionaryGetTypeID()) {
		if (ours != NULL) {
			CFRelease(ours);
		}
		pthread_mutex_lock(&s->metadata_lock);
		ours = s->metadata != NULL ? CFDictionaryCreateMutableCopy(NULL, 0, s->metadata) : NULL;
		pthread_mutex_unlock(&s->metadata_lock);
	}
	if (ours == NULL) {
		return 0;
	}
	theirs = CMGetAttachment(sbuf, md_attachment, NULL);
	if (theirs == ours) {
		CFRelease(ours);
		return 0;
	}
	if (theirs != NULL && CFGetTypeID(theirs) == CFDictionaryGetTypeID()) {
		m = CFDictionaryCreateMutableCopy(NULL, 0, theirs);
		CFDictionaryApplyFunction(ours, add_absent, m);
	} else {
		m = (CFMutableDictionaryRef)CFRetain(ours);
	}
	CMSetAttachment(sbuf, md_attachment, m, kCMAttachmentMode_ShouldPropagate);
	CFRelease(m);
	CFRelease(ours);
	return 0;
}

static OSStatus
stream_invalidate(CMBaseObjectRef o)
{
	stream_unregister_global(o);
	(void)stream_stop(o);
	return 0;
}

static void
stream_finalize(CMBaseObjectRef o)
{
	struct stream *s = stream_of(o);

	stream_unregister_global(o);
	(void)stream_stop(o);
	for (int i = 0; i < OUTPUTS; i++) {
		if (s->out[i].config) {
			CFRelease(s->out[i].config);
			s->out[i].config = NULL;
		}
		if (s->out[i].handler) {
			CFRelease(s->out[i].handler);
			s->out[i].handler = NULL;
		}
	}
	if (s->formats) {
		CFRelease(s->formats);
		s->formats = NULL;
	}
	if (s->supported) {
		CFRelease(s->supported);
		s->supported = NULL;
	}
	if (s->face_config) {
		CFRelease(s->face_config);
		s->face_config = NULL;
	}
	if (s->meta_config) {
		CFRelease(s->meta_config);
		s->meta_config = NULL;
	}
	if (s->metadata) {
		CFRelease(s->metadata);
		s->metadata = NULL;
	}
	if (s->roi_camera_controls) {
		CFRelease(s->roi_camera_controls);
		s->roi_camera_controls = NULL;
	}
	if (s->ae_metering_mode) {
		CFRelease(s->ae_metering_mode);
		s->ae_metering_mode = NULL;
	}
	if (s->still_queue != NULL) {
		dispatch_release(s->still_queue);
		s->still_queue = NULL;
	}
	if (s->still_deliver_queue != NULL) {
		dispatch_release(s->still_deliver_queue);
		s->still_deliver_queue = NULL;
	}
	for (int i = 0; i < STILL_POOL_SLOTS; i++) {
		free(s->still_pool[i].buf);
		s->still_pool[i].buf = NULL;
		s->still_pool[i].cap = 0;
	}
	if (s->torch >= 0) {
		close(s->torch);
		s->torch = -1;
	}
	pthread_cond_destroy(&s->worker_done_cond);
	pthread_mutex_destroy(&s->metadata_lock);
	pthread_mutex_destroy(&s->lock);
}

static CFStringRef
stream_description(CMBaseObjectRef o)
{
	return CFStringCreateWithFormat(NULL, NULL, CFSTR("<RedwoodCaptureStream: %s>"), stream_of(o)->camera->name);
}

static const struct base_class stream_base = {
	1, sizeof(struct stream), NULL, stream_invalidate, stream_finalize, stream_description, stream_copy_property, stream_set_property,
	NULL, NULL, NULL
};
static const struct stream_class stream_derived = { 2, stream_start, stream_stop, stream_add_attachments };
static const struct stream_vtable stream_vtable = { NULL, &stream_base, &stream_derived };

static CMBaseObjectRef
stream_create(CFAllocatorRef allocator, const struct camera *camera, CFStringRef port,
    const struct redwood_camera_profile *profile, bool torch_capable)
{
	CMBaseObjectRef o = NULL;
	struct stream *s;

	if (derived_create(allocator, &stream_vtable, stream_class_id(), &o) != 0 || o == NULL) {
		say("the stream cannot be made");
		return NULL;
	}
	s = stream_of(o);
	memset(s, 0, sizeof(*s));
	pthread_mutex_init(&s->lock, NULL);
	pthread_mutex_init(&s->metadata_lock, NULL);
	pthread_cond_init(&s->worker_done_cond, NULL);
	/* Wave 14: still_queue/still_deliver_queue and /dev/redwood-torch fd are created lazily
	 * on actual stream_start() / TorchLevel use (0 queues & 0 fds during 5s idle probes). */
	s->torch = -1;
	s->torch_capable = torch_capable;
	s->multiple_output_support = true;
	s->chroma_nr_enabled = true;
	s->temporal_nr_enabled = true;
	s->zoom = 1.0f;
	s->zoom_bits = 0x3f800000u;        /* IEEE-754 1.0f */
	s->zoom_anchor_bits = 0x3f800000u; /* IEEE-754 1.0f */
	s->zoom_logged = 1.0f;
	s->exposure_bias = s->said_bias = 256;
	s->af_search = (struct af_search){ 9, { 13, 42, 72, 102, 132, 162, 193, 224, 255 }, true, 2, 48 / 256.0f,
		true, true };
	s->af_window[0] = s->af_window[1] = 0.3f;
	s->af_window[2] = s->af_window[3] = 0.7f;
	s->camera = camera;
	s->port = port;
	cam_gyro_tracker_init(&s->gyro_tracker);
	cam_zsl_ring_init(&s->zsl_ring);
	cam_zoom_ctrl_init(&s->zoom_ctrl, camera != NULL ? camera->sensor : 1u);
	cam_pano_init(&s->pano_ctx);
	for (int i = 0; i < OUTPUTS; i++) {
		s->out[i].name = output_names[i];
	}

	if (profile != NULL && profile->valid) {
		s->profile = *profile;
		s->min_fps = s->max_fps = profile->fps_milli / 1000.0;
		s->formats = build_v53_stream_formats_cached(profile->sensor, profile->width, profile->height,
		    profile->fps_milli, camera->field_of_view);
		s->supported = stream_supported_cached(true, torch_capable);
	} else {
		s->formats = empty_formats_cached();
		s->supported = stream_supported_cached(false, torch_capable);
	}
	return o;
}
