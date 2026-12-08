/*
 * What the phone's ISP would do with the cameras' RAW10 frames, done by the processor instead
 * (userland/camera_isp.c): the levels of a frame, the exposure for the next ones (AE), the white
 * balance (AWB), and a picture: each 2x2 Bayer cell one pixel of colour, scaled to the size asked
 * for, or every pixel (bilinear demosaic) at the sensor's own size; lens shading (a grid of gains
 * per colour), the white balance's and AE's gains, a colour matrix, a gamma; as 8-bit YCbCr 4:2:0
 * (NV12, full range: CoreVideo's 420f, or video range: 420v) or BGRA.
 */
#ifndef CAMERA_ISP_H
#define CAMERA_ISP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "redwood_camera.h"

struct isp_stats {
	double          mean[3];        /* R, G, B above black, in 10-bit steps */
	/* lens-shaded, as the picture will have it: */
	double          key;            /* green's log average, a cell near black counted as near black (24) */
	double          bright;         /* the level that 1 % of the cells' brightest colour (white balanced) is above */
	uint32_t        hist[64];       /* of the brightest colours, 16 steps a bin */
	uint32_t        cells;
	/*
	 * Red over green and blue over green, lens-shaded, each cell's counted once however bright it is:
	 * the mean of the cells none of whose colours is near white or near black, and of those of them
	 * that are grey or nearly with the white balance as it is.
	 */
	double          grey[2], neutral[2];
	uint32_t        grey_cells, neutral_cells;
};

/*
 * Lens shading: a gain for each colour at each point of a grid laid over the sensor (corners on its
 * corners), between the points bilinear. Off until it is given one (isp_lsc_from_flat(), isp_tune()).
 */
#define LSC_W           17
#define LSC_H           13
struct isp_lsc {
	bool            on;
	float           gain[3][LSC_H][LSC_W];
};

/*
 * A camera's colour tuning: colour matrices and lens shading grids, each per range of the scene's
 * light (a lux index, Qualcomm's measure: higher is darker) and within that per range of the
 * light's colour temperature.
 */
#define TUNE_LIGHTS     6
#define TUNE_CCTS       6
struct isp_tune_set {
	uint32_t        lights;
	struct {
		float           lux_from, lux_to;
		uint32_t        ccts;
		float           cct_from[TUNE_CCTS], cct_to[TUNE_CCTS];
		const float     *v[TUNE_CCTS];  /* a matrix by rows (9), or R, Gr, Gb and B grids (4 x 13 x 17) */
	} light[TUNE_LIGHTS];
};
struct isp_tuning {
	struct isp_tune_set ccm, lsc;
	/*
	 * The white balance's reference lights, from the bluest to the reddest: each as the sensor sees a
	 * grey under it (red over green, blue over green), and the colour temperature its tables are
	 * picked by. Between them, the line the white balance keeps to.
	 */
	uint32_t        refs;
	float           ref[16][3];
	void            *file;
};

enum isp_color_gamut {
	ISP_GAMUT_SRGB       = 0, /* sRGB / ITU-R BT.709 D65 primaries (default) */
	ISP_GAMUT_DISPLAY_P3 = 1, /* Apple Display P3 (P3_D65) wide-color HEIF/preview primaries */
	ISP_GAMUT_BT2020     = 2, /* ITU-R BT.2020 D65 HDR wide-gamut primaries */
};

struct isp {
	float           wb[3];          /* the white balance's gains, green 1 */
	float           digital;        /* more gain, for what AE cannot reach with the sensor's */
	float           bias;           /* AE's target times this: the exposure bias asked for (2^EV) */
	float           zoom;           /* the picture is the middle 1/zoom of the sensor each way (1: the whole of it) */
	float           eis_dx, eis_dy; /* optional video EIS crop shift in 2x2 Bayer cells (clamped safely inside margin) */
	float           rs_skew_x, rs_skew_y; /* optional Action Mode rolling-shutter top-to-bottom shear in 2x2 cells */
	bool            turned;         /* the picture turned half round (a sensor mounted the other way up) */
	int             rotate_deg;     /* quarter-turn clockwise rotation in degrees (0, 90, 180, 270) */
	float           ccm[3][3];      /* the colour matrix, camera RGB (white balanced) to linear sRGB; rows sum to 1 */
	struct isp_lsc  lsc;
	float           drc;            /* the tone curve's gain at black (isp_ae(): 1 to 2) */
	uint8_t         gamma[4096];    /* linear 0..4092 to 8 bits: the tone curve, then sRGB's curve */
	uint32_t        asked_lines, asked_gain, asked_frame_lines;     /* what AE asked for last */
	uint32_t        ae_wait;        /* frames left to wait for the sensor to apply asked_lines/asked_gain */
	uint32_t        ae_settle;      /* run_3a ticks after metadata echo for sensor integration/readout */
	uint32_t        ae_steps;       /* AE updates issued since stream start (for fast cold-start convergence) */
	uint32_t        awb_frames;     /* AWB updates since stream start (fast cold-start lock on first frames) */
	uint32_t        max_frame_lines;/* the longest frame AE may ask for (0: twice the shortest) */
	bool            flash_on;       /* active flash main-strobe capture (selects stock flash_indoor HWLIQ/CCM) */
	bool            flash_lit;      /* true when flash strobe fired on this still shot (M4 Phase 2) */
	float           led_sensitivity;/* pre-flash measured flash contribution ratio [0..1] */
	bool            night_mode;     /* active low-light Night Mode capture */
	bool            portrait_mode;  /* active Portrait mode (optional gentle focus-aware bokeh) */
	float           focus_cx;       /* normalized AF ROI center X [0..1] for Portrait bokeh */
	float           focus_cy;       /* normalized AF ROI center Y [0..1] for Portrait bokeh */
	struct isp_tuning *tuning;      /* isp_load_tuning()'s, or none */
	/* Wave 17: Wide-gamut output selection & first-3-frame warm cross-sensor AE/AWB anti-flash guards */
	enum isp_color_gamut output_gamut;
	uint32_t        warm_ae_frames;
	uint32_t        warm_awb_frames;
};

void isp_init(struct isp *isp);
/* Releases the processor's tuning allocation. */
void isp_destroy(struct isp *isp);
/* Updates the preview/still tone curve DRC gain smoothly when driven by external stock AECXCore ADRC. */
void isp_set_drc(struct isp *isp, float drc);
/* Applies already-smoothed stock AECXCore ADRC directly (clamp [1.0, 3.0], deadband 0.002, no extra EMA). */
void isp_set_drc_direct(struct isp *isp, float drc);
/*
 * How sharp the picture is in a part of the frame (fractions of it, x0 < x1, y0 < y1): the squares of
 * green's steps between neighbouring blocks of 4x4 cells, over green's level squared -- higher is sharper,
 * the same scene at any exposure the same; and green's mean level there (level, may be NULL).
 */
float isp_sharpness(const struct redwood_camera_frame *f, const uint8_t *raw, float x0, float y0, float x1, float y1, float *level);
/* the levels, from every 4th cell of every 4th pair of lines (with the processor's lens shading and white balance, if isp) */
void isp_measure(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, struct isp_stats *s);
#define ISP_AE_READBACK_FRAMES 4u

/* Stock sensormodule exposure group-launch latency (CAMERA_STOCK_PARITY_RULES.md):
 *   OV50E40 (1), OV16A1Q UDC (2), OV50D40 UW (3): OmniVision 0x3208=0xA0 -> N+2 frames
 *   OV02F10 Macro (0): bank-1 0xfe=0x02 commit -> N+1 frame */
#define ISP_SENSOR_EXP_DELAY_OV02F10 1u
#define ISP_SENSOR_EXP_DELAY_OV50E40 2u
#define ISP_SENSOR_EXP_DELAY_OV16A1Q 2u
#define ISP_SENSOR_EXP_DELAY_OV50D40 2u

uint32_t isp_sensor_exposure_delay_frames(uint32_t sensor);
uint32_t isp_ae_readback_frames_for_sensor(uint32_t sensor);

static inline bool
isp_ae_pending(const struct isp *isp, const struct redwood_camera_frame *f)
{
	if (isp == NULL || f == NULL) {
		return false;
	}
	if (isp->ae_wait > 0 && (f->exposure_lines != isp->asked_lines || f->gain != isp->asked_gain)) {
		return true;
	}
	return isp->ae_settle > 0;
}

/* Exposure adjustment requires known timing/gain and valid frame limits; true fills the next command. */
bool isp_ae(struct isp *isp, const struct redwood_camera_frame *f, const struct isp_stats *s, struct redwood_camera_command *c);
/*
 * The white balance: grey world -- of the nearly grey, when enough is -- kept to the line of the
 * tuning's reference lights when there is one, a little of the way at a time.
 */
void isp_awb(struct isp *isp, const struct isp_stats *s);
/*
 * A picture of the frame, width x height, of the sensor's middle part with the picture's proportions
 * (rows from first_row to end_row only, for doing it in pieces). NV12: y and uv planes, full range (420f) or video
 * range (420v); BGRA: y only.
 */
void isp_render_nv12(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint8_t *y, size_t y_stride,
    uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height, uint32_t first_row, uint32_t end_row, bool video_range);
void isp_render_bgra(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint8_t *out, size_t stride,
    uint32_t width, uint32_t height, uint32_t first_row, uint32_t end_row);
/*
 * A photograph, width x height: every pixel of the sensor's part the picture shows (the zoom's, turned as the
 * moving pictures are) demosaiced as isp_render_full_nv12() does, and scaled to the picture between the
 * two nearest lines and pixels; rows from first_row to end_row (even), NV12.
 */
void isp_render_still_nv12(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint8_t *y,
    size_t y_stride, uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height, uint32_t first_row, uint32_t end_row,
    bool video_range);
/*
 * Post-demosaic still enhancement directly in NV12: ISO/gain-adaptive wide edge-preserving
 * chroma denoise + shadow chroma suppression on CbCr, plus edge-preserving bilateral luma
 * denoise and halo-clamped unsharp mask on Y.
 */
void isp_enhance_still_nv12(const struct isp *isp, const struct redwood_camera_frame *f, uint8_t *y, size_t y_stride,
    uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height, bool video_range);
/*
 * Front Under-Display Camera (OV16A1Q UDC) optical veiling-glare floor removal & local clarity
 * restoration calibrated to stock mfnr_network_denoise_config_underdisplay.xml (clahe_strength=0.5).
 */
void isp_apply_udc_dehaze_nv12(const struct isp *isp, const struct redwood_camera_frame *f, uint8_t *y,
    size_t y_stride, uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height, bool video_range);
/*
 * Stock Night Mode shadow lift & highlight-safe tone curve calibrated to
 * mfnr_network_denoise_config_night.xml (brighten_factor=1.25f) for non-Spectra sensors or dark stills.
 */
void isp_apply_night_enhance_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, float strength);
/*
 * Lightweight focus-aware Portrait background bokeh transition (zero BWGraph dependency).
 */
void isp_apply_portrait_bokeh_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, float focus_cx, float focus_cy, float strength);

/*
 * Motion-adaptive temporal + spatial preview/video/Slo-Mo NV12 denoiser & sharpener state.
 * Owned exclusively by the stream worker thread while streaming; freed in stream_stop() after
 * pthread_join(worker) so output reconfiguration never races with active rendering.
 */
struct isp_tnr {
	uint8_t        *cur_y;
	uint8_t        *cur_uv;
	uint8_t        *prev_y;
	uint8_t        *prev_uv;
	uint32_t        width;
	uint32_t        height;
	uint32_t        sensor;
	float           prev_ev;
	float           prev_zoom;
	uint32_t        motion_boost_q8; /* 0 = static scene full TNR, 256 = camera shake / AF moving -> bypass */
	bool            af_moving;       /* true while VCM lens is moving -> bypass temporal blend */
	bool            tnr_enabled;
	bool            valid;
};

void isp_tnr_reset(struct isp_tnr *t);
void isp_tnr_destroy(struct isp_tnr *t);
size_t isp_tnr_resident_bytes(const struct isp_tnr *t);
bool isp_tnr_prepare(struct isp_tnr *t, const struct isp *isp, const struct redwood_camera_frame *f,
    uint32_t width, uint32_t height);
void isp_tnr_estimate_motion(struct isp_tnr *t, const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *y_in, size_t y_stride);
void isp_tnr_apply_slice(struct isp_tnr *t, const struct isp *isp, const struct redwood_camera_frame *f,
    const uint8_t *y_in, size_t y_stride, const uint8_t *uv_in, size_t uv_stride,
    uint32_t first_row, uint32_t end_row);
void isp_tnr_commit(struct isp_tnr *t, const struct isp *isp, const struct redwood_camera_frame *f);
void isp_denoise_preview_slice(const struct isp_tnr *t, const struct isp *isp, const struct redwood_camera_frame *f,
    uint8_t *y_out, size_t y_stride, uint8_t *uv_out, size_t uv_stride,
    uint32_t first_row, uint32_t end_row, bool video_range);
void isp_enhance_preview_nv12(struct isp_tnr *t, const struct isp *isp, const struct redwood_camera_frame *f,
    uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height, bool video_range);
/*
 * Lightweight software video EIS (paired with DW9784 hardware Movie OIS):
 * estimates frame-to-frame global translation from 64x48 RAW10 green 1D projections (<0.2 ms),
 * applies high-pass damped filtering to reject handheld jitter while tracking deliberate pans,
 * and outputs bounded 2x2-cell crop offsets safely within the sensor overscan margin.
 */
#define ISP_EIS_W       64u
#define ISP_EIS_H       48u
struct isp_eis {
	float           prev_x[ISP_EIS_W];
	float           prev_y[ISP_EIS_H];
	float           filt_x, filt_y;  /* high-pass stabilized offset in 2x2 Bayer cells */
	uint32_t        width, height;
	uint32_t        sensor;
	float           prev_zoom;
	bool            valid;
};

void isp_eis_reset(struct isp_eis *e);
bool isp_eis_update(struct isp_eis *e, const struct redwood_camera_frame *f, const uint8_t *raw,
    float zoom, float max_shift_x, float max_shift_y, float *out_dx, float *out_dy);

/*
 * Fast multi-threaded NEON NV12 -> NV12 downscaler for dual-output video recording
 * (e.g. PrimaryScaler 4K/1080p -> SecondaryScaler 1080p/720p preview without re-running RAW10
 * demosaic, 3DNR, or spatial denoise). Rows [first_row, end_row) are rounded to even pairs.
 */
void isp_downscale_nv12_slice(const uint8_t *src_y, size_t src_y_stride,
    const uint8_t *src_uv, size_t src_uv_stride, uint32_t src_w, uint32_t src_h,
    uint8_t *dst_y, size_t dst_y_stride, uint8_t *dst_uv, size_t dst_uv_stride,
    uint32_t dst_w, uint32_t dst_h, uint32_t first_row, uint32_t end_row);

/* ---- Phase V3 Pillar 1: True 10-bit P010 HDR10/HLG/BT.2020 ISP & P010 Downscaler -------------------- */

enum isp_hdr_mode {
	ISP_HDR_SDR_709    = 0, /* 10-bit BT.709 / sRGB OETF + BT.709 YCbCr */
	ISP_HDR_BT2020_HLG = 1, /* ITU-R BT.2100 HLG OETF + BT.2020 gamut + BT.2020 NCL YCbCr */
	ISP_HDR_BT2020_PQ  = 2, /* SMPTE ST 2084 PQ (HDR10, 1000-nit peak) + BT.2020 gamut + BT.2020 NCL YCbCr */
};

/*
 * Direct 10-bit RAW10 -> MSB-aligned P010 ('x420' video_range=true / 'xf20' video_range=false)
 * renderer bypassing the 8-bit gamma LUT. y_stride and uv_stride are in BYTES.
 */
void isp_render_p010(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw,
    uint16_t *y, size_t y_stride_bytes, uint16_t *uv, size_t uv_stride_bytes,
    uint32_t width, uint32_t height, uint32_t first_row, uint32_t end_row,
    bool video_range, enum isp_hdr_mode hdr_mode);

/* Wave 18: Canonical ColorSpace (0=sRGB, 1=P3_D65, 2=HLG_BT2020, 3=PQ_BT2020) -> ISP HDR/gamut pairing
 * & zero-malloc 10-bit P010 highlight zero-blowout / neutral-chroma fidelity audit. */
enum isp_hdr_mode isp_hdr_mode_for_color_space(int color_space, bool is_p010,
    enum isp_color_gamut *gamut_out);

struct isp_p010_highlight_metrics {
	float    dead_white_pct;      /* % of 10-bit luma pixels clipped >= ymax10 - 1 */
	float    contrast;            /* (p98_y10 - p10_y10) / (ymax10 - ymin10) in [0..1] */
	uint16_t max_y10;             /* peak 10-bit luma code observed [0..1023] */
	uint16_t p10_y10;
	uint16_t p98_y10;
	float    max_hi_chroma_err10; /* max |Cb10/Cr10 - 512| on interior bright 2x2 quads */
	uint32_t clipped_pixels;
};

bool isp_eval_p010_highlight_fidelity(const uint16_t *y, size_t y_stride_bytes,
    const uint16_t *uv, size_t uv_stride_bytes, uint32_t width, uint32_t height,
    bool video_range, struct isp_p010_highlight_metrics *out);

/* Multi-threaded slice P010 -> P010 downscaler (strides in BYTES, preserves << 6 MSB alignment). */
void isp_downscale_p010_slice(const uint16_t *src_y, size_t src_y_stride_bytes,
    const uint16_t *src_uv, size_t src_uv_stride_bytes, uint32_t src_w, uint32_t src_h,
    uint16_t *dst_y, size_t dst_y_stride_bytes, uint16_t *dst_uv, size_t dst_uv_stride_bytes,
    uint32_t dst_w, uint32_t dst_h, uint32_t first_row, uint32_t end_row);

/*
 * Wave 21: Exact CIE 1931 D65 colorimetric NV12 sRGB/BT.709 -> Display P3 (P3_D65) gamut transform
 * (IEC 61966-2-1 EOTF -> exact kSrgbToDisplayP3 3x3 matrix -> IEC 61966-2-1 OETF; zero tone-curve
 * modification; Cb=Cr=128 neutrals are bit-exact identity; thread-safe lock-free slice execution).
 */
bool isp_convert_nv12_srgb_to_p3_slice(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t first_row, uint32_t end_row, bool video_range);
bool isp_convert_nv12_srgb_to_p3(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range);

/* ---- Phase V3 Pillar 2: Adaptive Time-Lapse Capture Engine ----------------------------------------- */

struct isp_timelapse {
	bool            active;
	uint32_t        out_fps;            /* playback fps (default 30) */
	uint32_t        interval;           /* adaptive decimation: 15 -> 30 -> 60 -> 120 -> 240 -> 480 */
	uint32_t        max_interval;       /* cap (default 480 = 16 s @ 30 fps) */
	uint32_t        target_max_frames;  /* doubling threshold (default 900 = 30 s @ 30 fps) */
	uint32_t        warmup_frames;      /* frames before locking AE/AWB anti-flicker (default 15) */
	uint64_t        raw_frames;
	uint64_t        emitted_frames;
	uint64_t        phase_frames;
	uint64_t        base_pts_ns;
	uint32_t        doublings;
	bool            ae_awb_locked;
};

void isp_timelapse_init(struct isp_timelapse *tl, uint32_t initial_interval,
    uint32_t out_fps, uint32_t target_max_frames);
bool isp_timelapse_step(struct isp_timelapse *tl, uint64_t raw_pts_ns,
    uint64_t *out_pts_ns, bool *want_lock_3a);

/* ---- Phase V3 Pillar 3: Action Mode Gyro 2nd-Order HPF EIS + Rolling-Shutter Skew ------------------ */

#define ISP_ACTION_GYRO_RING 64u

struct isp_gyro_pt {
	uint64_t        t_ns;
	float           wx, wy, wz;     /* rad/s in sensor frame */
};

struct isp_action_eis {
	struct isp_gyro_pt ring[ISP_ACTION_GYRO_RING];
	uint32_t        head;
	uint32_t        count;
	uint64_t        last_frame_ns;
	float           bias_x, bias_y;     /* slow DC bias estimator (rad/s) */
	float           angle_x, angle_y;   /* integrated angle (rad) */
	float           hpf1_x, hpf1_y;     /* 1st-stage HPF state */
	float           hpf2_x, hpf2_y;     /* 2nd-stage HPF state */
	float           prev_in_x, prev_in_y;
	float           prev_hpf1_x, prev_hpf1_y;
	float           fov_deg;            /* horizontal FOV (69.4 deg for OV50E40) */
	float           readout_sec;        /* rolling-shutter readout time (0.01637 s default) */
	struct isp_eis  visual_fallback;    /* seamless fallback when SSC gyro absent */
	bool            gyro_active;
	bool            valid;
	uint32_t        last_sensor;        /* Wave 16: flush HPF/visual state on cross-sensor switch */
	bool            last_isz;           /* Wave 18: track OV50E40 1x <-> 2x ISZ optical FOV */
	uint32_t        switch_ramp_step;   /* Wave 18: 0=steady, 1..2 smooth post-switch ramp-in */
	uint32_t        lens_reconfig_count;/* Wave 18: count of cross-lens FOV/readout reconfigs */
};

void isp_lens_calibrated_optics(uint32_t sensor, bool isz_2x,
    float *fov_deg_out, float *readout_sec_out);
void isp_action_eis_reset(struct isp_action_eis *ae, float fov_deg, float readout_sec);
void isp_action_eis_reconfigure_lens(struct isp_action_eis *ae, uint32_t sensor, bool isz_2x);
void isp_action_eis_push_gyro(struct isp_action_eis *ae, uint64_t t_ns, float wx, float wy, float wz);
bool isp_action_eis_update(struct isp_action_eis *ae, const struct redwood_camera_frame *f,
    const uint8_t *raw, uint64_t frame_ns, float zoom, float max_shift_x, float max_shift_y,
    float *out_dx, float *out_dy, float *out_rs_x, float *out_rs_y);

/*
 * Multi-sensor Video EIS & Action Mode eligibility and overscan/readout policy covering
 * Rear Wide (OV50E40 s1), Rear Ultra-Wide (OV50D40 s3), and Front UDC (OV16A1Q s2, rotated 90/270).
 */
struct isp_eis_policy {
	bool  eligible;
	bool  want_action;
	float min_zoom;
	float max_shift_x_cap;
	float max_shift_y_cap;
	float default_readout_sec;
};

bool isp_eis_policy_for_sensor(uint32_t sensor, uint32_t width, uint32_t height,
    uint32_t fps_milli, bool turned, int rotate_deg, bool video_rec_allowed,
    int stab_mode, bool action_env, struct isp_eis_policy *out);

/* ---- Phase V3 Pillar 4: 4K30/60 Bounded-Drift A/V PTS Tracker (<= 2 ms wall-clock lock) ------------ */

struct isp_av_sync {
	bool            valid;
	uint64_t        nominal_period_ns;  /* expected frame interval (e.g. 16,666,667 ns @ 60 fps) */
	double          pll_period_ns;      /* crystal-tracked filtered period */
	uint64_t        last_pts_ns;        /* emitted monotonic PTS */
	uint64_t        last_raw_ns;        /* last hardware capture wall-clock timestamp */
	uint64_t        last_seq;           /* last sensor frame sequence */
	int64_t         max_drift_ns;       /* hard drift clamp (default 2,000,000 ns = 2 ms) */
	int64_t         last_drift_ns;      /* signed (emitted - raw) on latest frame */
	uint64_t        max_abs_drift_ns;   /* peak |drift| observed since reset */
	uint64_t        resync_count;       /* count of large-gap snaps */
	uint64_t        drop_count;         /* cumulative sensor frame drops absorbed */
	/* Wave 18: Cross-sensor video zoom PTS continuity & out-of-order stale frame guards */
	bool            seq_reanchor;       /* next frame starts a new sensor sequence domain */
	uint32_t        active_sensor;      /* current sensor ID (0..3) */
	uint64_t        switch_count;       /* seamless cross-sensor PTS handoffs */
	uint64_t        stale_ooo_drops;    /* non-monotonic / stale old-sensor timestamp guards */
	uint64_t        last_step_delta_ns; /* emitted PTS step (pts - prev_pts) */
};

void isp_av_sync_reset(struct isp_av_sync *av, uint64_t nominal_period_ns, int64_t max_drift_ns);
void isp_av_sync_on_sensor_switch(struct isp_av_sync *av, uint32_t new_sensor,
    uint64_t nominal_period_ns);
uint64_t isp_av_sync_step(struct isp_av_sync *av, uint64_t raw_ns, uint64_t seq, uint64_t nominal_period_ns);

void isp_render_full_nv12(const struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, uint8_t *y, size_t y_stride,
    uint8_t *uv, size_t uv_stride, uint32_t first_row, uint32_t end_row, bool video_range);
/*
 * Lens shading measured from a frame of a flat field (a white sheet held over the lens, evenly lit):
 * each colour's level at each grid point (a block's mean) over the brightest of its own; false if
 * the frame is too dark or clipped for it. min_ratio: the darkest point's level over the brightest's.
 */
bool isp_lsc_from_flat(struct isp *isp, const struct redwood_camera_frame *f, const uint8_t *raw, float *min_ratio);
void isp_set_ccm(struct isp *isp, const float m[9]);
/* Wave 17: Display P3 / sRGB / BT.2020 linear gamut composition & warm switch convergence control. */
void isp_set_output_gamut(struct isp *isp, enum isp_color_gamut gamut);
enum isp_color_gamut isp_get_output_gamut(const struct isp *isp);
bool isp_compose_gamut_ccm(const float ccm_srgb[9], enum isp_color_gamut gamut, float out_ccm[9]);
void isp_arm_warm_switch_converge(struct isp *isp, uint32_t ae_frames, uint32_t awb_frames);

/* Wave 17: Quantitative high-contrast white-text highlight zero-clipping & stroke-contrast audit
 * (CAMERA_STOCK_PARITY_RULES.md §4: dead_white_pct < 0.5%, stroke_contrast >= 90%, neutral chroma). */
struct isp_white_text_metrics {
	float    dead_white_pct;      /* % of pixels clipped to dead white (Y >= ymax - 1) */
	float    stroke_contrast;     /* (p98_luma - p10_luma) / (ymax - ymin) in [0..1] */
	float    p10_luma;            /* 10th percentile background luma */
	float    p98_luma;            /* 98th percentile bright stroke luma */
	float    max_hi_chroma_err;   /* max |Cb/Cr - 128| across bright neutral strokes (Y >= 180) */
	uint32_t bright_pixels;       /* pixels with Y >= 180 */
	uint32_t clipped_pixels;      /* pixels with Y >= ymax - 1 */
};

bool isp_eval_white_text_fidelity_nv12(const uint8_t *y, size_t y_stride,
    const uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height,
    bool video_range, struct isp_white_text_metrics *out);

/* Atomic cross-sensor ISP color/3A state reset (WB + row-normalized CCM + DRC + LSC invalidation)
 * so rapid multi-cam switches (UW <-> Wide <-> 2x ISZ <-> UDC) never drag stale AWB/AE/LSC/CCM. */
bool isp_reset_cross_sensor_color_state(struct isp *isp, const float dst_wb[3],
    const float dst_ccm[9], float dst_drc, bool invalidate_lsc);
/* the tuning in PATH in place of the one there was: false, and none, if it is not one */
bool isp_load_tuning(struct isp *isp, const char *path);
/* the colour matrix and lens shading for a scene of this lux index and colour temperature, from the tuning */
void isp_tune(struct isp *isp, float lux_index, float cct);
/* the colour temperature the white balance is at, by the tuning's reference lights (0: there are none) */
float isp_cct(const struct isp *isp);

/* ---- v57 Front UDC (OV16A1Q) Smart ISO>=600/Haze Gate & OLED Diffraction Glare Suppression ---- */

#define ISP_UDC_STAGEB_DEFAULT_MIN_ISO   600.0f /* Low-light Stage B neural RAW denoise trigger */
#define ISP_UDC_STAGEB_HAZE_MIN_ISO      350.0f /* Mid-ISO backlit/hazy Stage B trigger floor */
#define ISP_UDC_STAGEB_HAZE_THRESH       0.42f  /* Dark-channel haze index threshold for mid-ISO */
#define ISP_UDC_STAGEB_GLARE_THRESH      0.40f  /* OLED diffraction glare score threshold for mid-ISO */
#define ISP_UDC_GLARE_SUPPRESS_THRESH    0.15f  /* Minimum glare score to activate bloom suppression */

#define ISP_UDC_REASON_DAYLIGHT_CRISP    (1u << 0) /* Bright low-haze: dampen Stage A & skip extra USM */
#define ISP_UDC_REASON_STAGEB_ISO        (1u << 1) /* Stage B triggered by ISO >= 600 */
#define ISP_UDC_REASON_STAGEB_HAZE_GLARE (1u << 2) /* Stage B triggered by mid-ISO + heavy haze/glare */
#define ISP_UDC_REASON_STAGEB_FORCED     (1u << 3) /* Stage B forced via REDWOOD_CAM_UDC_STAGEB=force */
#define ISP_UDC_REASON_GLARE_BLOOM       (1u << 4) /* OLED diffraction bloom halo detected */
#define ISP_UDC_REASON_HIGH_ISO_NO_SB    (1u << 5) /* High ISO without Stage B: taper Stage A noise amp */

struct isp_udc_scene_metrics {
	float eff_iso;        /* Effective ISO = 100 * sensor_gain * digital_gain */
	float haze_index;     /* [0..1] dark-channel OLED veiling-glare / contrast-compression index */
	float glare_score;    /* [0..1] clipped light-source + OLED diffraction bloom-skirt score */
	float p2_norm;        /* [0..1] 2nd percentile luminance */
	float p98_norm;       /* [0..1] 98th percentile luminance */
	float mean_luma;      /* [0..1] frame mean luminance */
	float clipped_pct;    /* [0..100] % of clipped bright-source pixels */
	float bloom_halo_pct; /* [0..100] % of image area covered by bloom halo skirt */
};

struct isp_udc_gate_decision {
	bool     run_stageb_raw;       /* Run CAM3AD_OP_UDC_STAGEB_RAW (TFLite FT 256/959) pre-ISP */
	bool     run_glare_suppress;   /* Run isp_apply_udc_glare_suppress_nv12 post-dehaze */
	bool     use_custom_dehaze;    /* Pass explicit sat/roi_reserve/manual_add to libdehaze_nvx.so */
	bool     skip_extra_still_usm; /* Suppress extra CPU still USM to prevent daytime over-sharpening */
	float    glare_strength;       /* [0..1] smooth OLED diffraction bloom removal strength */
	float    dehaze_sat_max;       /* Stock libdehaze_nvx.so sat_max_strength */
	float    dehaze_roi_reserve;   /* Stock libdehaze_nvx.so roi_reserve_strength */
	float    dehaze_manual_add;    /* Stock libdehaze_nvx.so manual_add_strength */
	uint32_t reason_mask;          /* ISP_UDC_REASON_* bitmask */
};

struct isp_udc_glare_diag {
	bool     applied;
	float    peak_veil_sub;     /* Max luma veil subtracted (0..36) */
	float    mean_veil_sub;     /* Mean luma veil subtracted across frame */
	uint32_t bright_cells;      /* Count of 32x24 grid cells containing bright glare sources */
	uint32_t suppressed_pixels; /* Count of pixels with >0 luma halo suppression */
};

void isp_udc_measure_raw10_scene(const uint8_t *raw10, uint32_t width, uint32_t height,
    uint32_t stride, uint32_t bayer, uint32_t black, float eff_iso,
    struct isp_udc_scene_metrics *out);

void isp_udc_measure_nv12_scene(const uint8_t *y, size_t y_stride, uint32_t width, uint32_t height,
    bool video_range, float eff_iso, struct isp_udc_scene_metrics *out);

void isp_udc_decide_pipeline(const struct isp_udc_scene_metrics *m, bool is_still,
    bool stageb_enabled, bool stageb_force, bool stageb_available, bool glare_enabled,
    struct isp_udc_gate_decision *out);

/* Recompute Stage A dehaze strength after Stage B RAW denoise succeeded (or fell back). */
void isp_udc_refine_post_stageb(const struct isp_udc_scene_metrics *m, bool stageb_applied,
    struct isp_udc_gate_decision *io);

/* Zero-malloc OLED diffraction bloom / halo veil suppressor on NV12 with shadow/highlight guards. */
void isp_apply_udc_glare_suppress_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, float strength,
    struct isp_udc_glare_diag *diag_out);

/* Zero-malloc OLED diffraction purple/magenta highlight-edge fringe suppressor on NV12
 * (disjoint Cb>132 && Cr>132 quadrant; 0.00 LSB drift on human skin and mid-tone purple objects). */
void isp_apply_udc_defringe_nv12(const uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, float strength);

/* Verbatim Stock librmMug-lib.so / defg_data.txt Block 1 (Front UDC OV16A1Q, Lux 100/280/350/410)
 * zero-HTP real-time anti-veil LUT (clip_mode=1) + 3x3 tile CLAHE (STOCK_UDC_MATH_SPEC.md §2). */
struct isp_udc_rmmug_params {
	float low_pct;
	float high_pct;
	float clahe_clip_limit;
};

void isp_udc_rmmug_params_for_lux(float lux_index, struct isp_udc_rmmug_params *out);
void isp_apply_udc_rmmug_nv12(uint8_t *y, size_t y_stride, uint32_t width, uint32_t height,
    bool video_range, float lux_index);

/*
 * Verbatim zero-HTP Stock libin_display.so::global_contrast_raw_cpu_func (STOCK_UDC_MATH_SPEC.md §4.1):
 * perceptual gamma=2.2 linear-domain Bayer RAW CLAHE (min_clip=0.001, max_clip=0.99, 2-stage
 * smoothed tile CDF LUTs) applying identical scalar luminance gain to all 4 Bayer phases so
 * R/G and B/G white balance stays exact (0.00% hue shift). Optional gain_out receives quad gains.
 */
bool isp_udc_global_contrast_raw16(uint16_t *raw16, uint32_t width, uint32_t height,
    uint32_t bayer, uint32_t black_level, uint32_t white_level, const float wb[3],
    const int32_t roi[4], float clahe_strength, float roi_strength, float *gain_out);

bool isp_udc_global_contrast_raw10(uint8_t *raw10, uint32_t width, uint32_t height,
    uint32_t stride, uint32_t bayer, uint32_t black_level, uint32_t white_level,
    const float wb[3], const int32_t roi[4], float clahe_strength, float roi_strength);

/*
 * #945 verified Stage B TFLite (denoised_528/608) Bayer <-> canonical RGGB [R,Gr,Gb,B] 4-ch
 * tensor reorder (maps OV16A1Q GBRG via [2,3,0,1] to avoid -17.02 dB color collapse).
 */
bool isp_udc_bayer_to_rggb4_f32(const uint16_t *raw16, uint32_t width, uint32_t height,
    uint32_t bayer, uint32_t black_level, uint32_t white_level, bool normalize, float *out_rggb4);

bool isp_udc_rggb4_to_bayer_f32(const float *in_rggb4, uint32_t width, uint32_t height,
    uint32_t bayer, uint32_t black_level, uint32_t white_level, bool denormalize, uint16_t *out_raw16);

/*
 * #945 / STOCK_UDC_MATH_SPEC.md §5.1 verified BT.601 full-range NV12 <-> 12-ch channel-grouped
 * R4|G4|B4 (tl,tr,bl,br) packer & highlight-magenta masked fusion for libtflite_model_depurple_544_544.so
 * (preserves 100% of clean 1px sharp edges & warm skin while applying full purple-fringe removal).
 */
bool isp_udc_nv12_to_r4g4b4_f32(const uint8_t *y, size_t y_stride, const uint8_t *uv,
    size_t uv_stride, uint32_t width, uint32_t height, float *out_12ch);

bool isp_udc_r4g4b4_to_nv12_masked(const float *net_12ch, uint8_t *y, size_t y_stride,
    uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height,
    bool video_range, bool use_magenta_mask, float strength);

/*
 * Wave 8 reusable UDC tiled feathered-blend engine (STOCK_UDC_MATH_SPEC.md §4.2, §4.3, §5.1, §5.2):
 *   - Unified overlapping tile grid planner + verbatim libyuv_udc.so::sr_tile_merge separable ramp
 *   - Full-frame tiled Stage B RAW16/RAW10 driver (#945 GBRG->RGGB + OV16A1Q Freeman-Tukey VST)
 *   - Full-frame tiled depurple_544 NV12 driver (R4|G4|B4 packing + highlight-magenta masked fusion)
 */
#define ISP_UDC_TILE_MAX_DIM 8u

struct isp_udc_tile_grid {
	uint32_t img_w;
	uint32_t img_h;
	uint32_t tile_w;
	uint32_t tile_h;
	uint32_t min_overlap;
	uint32_t nx;
	uint32_t ny;
	uint32_t xs[ISP_UDC_TILE_MAX_DIM];
	uint32_t ys[ISP_UDC_TILE_MAX_DIM];
};

struct isp_udc_tile_stats {
	uint32_t nx;
	uint32_t ny;
	uint32_t tiles_run;
	float max_seam_delta;
};

typedef int (*isp_udc_raw4_tile_fn)(void *ctx, const float *in_rggb4, float *out_rggb4,
    uint32_t tile_w, uint32_t tile_h);

typedef int (*isp_udc_r4g4b4_tile_fn)(void *ctx, const float *in_12ch, float *out_12ch,
    uint32_t tile_qw, uint32_t tile_qh);

bool isp_udc_plan_tile_grid(uint32_t img_w, uint32_t img_h, uint32_t tile_w, uint32_t tile_h,
    uint32_t min_overlap, struct isp_udc_tile_grid *out);

float isp_udc_sr_tile_ramp(int32_t coord, int32_t edge, int32_t half_w, bool active);

bool isp_udc_stageb_run_tiled_raw16(uint16_t *raw16, uint32_t width, uint32_t height,
    uint32_t bayer, uint32_t black_level, uint32_t white_level, float iso, bool use_vst,
    bool is_residual, uint32_t tile_quads, uint32_t min_overlap, isp_udc_raw4_tile_fn tile_fn,
    void *tile_ctx, struct isp_udc_tile_stats *stats_out);

bool isp_udc_stageb_run_tiled_raw10(uint8_t *raw10, uint32_t width, uint32_t height,
    uint32_t stride, uint32_t bayer, uint32_t black_level, uint32_t white_level, float iso,
    bool use_vst, bool is_residual, uint32_t tile_quads, uint32_t min_overlap,
    isp_udc_raw4_tile_fn tile_fn, void *tile_ctx, struct isp_udc_tile_stats *stats_out);

bool isp_udc_depurple_run_tiled_nv12(uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, bool video_range, bool use_magenta_mask, float strength,
    uint32_t tile_quads, uint32_t min_overlap, isp_udc_r4g4b4_tile_fn tile_fn, void *tile_ctx,
    struct isp_udc_tile_stats *stats_out);

/* ---- Wave 13: Explicit Stock libdehaze_nvx.so UDC ABI Bridge & Zero-Silent-Fallback Telemetry ---- */

#define ISP_UDC_STOCK_SONAME                 "libdehaze_nvx.so"
#define ISP_UDC_STOCK_DEFAULT_DIR            "/private/var/hakios/cam3a"
#define ISP_UDC_STOCK_SYM_NVX_WITH_ROI       "dehaze_for_nvx_with_roi"
#define ISP_UDC_STOCK_SYM_NVX_PLANE_WITH_ROI "dehaze_for_nvx_plane_with_roi"
#define ISP_UDC_STOCK_BRIDGE_ABI_V1          1u

/* Exact Stock ChiUDCEffectEnhanceNode presets verified from libcamxudceffectenhance.so */
#define ISP_UDC_STOCK_PRESET_FULL            1u /* sat_max=1.00, roi_reserve=0.85, manual_add=0.00 */
#define ISP_UDC_STOCK_PRESET_FAST            2u /* sat_max=1.00, roi_reserve=1.00, manual_add=0.00 */

/* Observable bridge status flags — bit 3 (0x08) matches CAM3AD_M3_RESP_F_USED_STOCK_SO */
#define ISP_UDC_BRIDGE_F_FALLBACK_C          (1u << 0) /* 0x01: Explicit logged C fallback executed */
#define ISP_UDC_BRIDGE_F_FAIL_CLOSED         (1u << 1) /* 0x02: Stock failed & C fallback disabled */
#define ISP_UDC_BRIDGE_F_USED_ROI            (1u << 2) /* 0x04: Clamped face ROI passed to Stock .so */
#define ISP_UDC_BRIDGE_F_USED_STOCK_SO       (1u << 3) /* 0x08: Genuine Stock libdehaze_nvx.so ran */
#define ISP_UDC_BRIDGE_F_REPACKED            (1u << 4) /* 0x10: Tight-stride repack buffer allocated */
#define ISP_UDC_BRIDGE_F_VIDEO_RANGE         (1u << 5) /* 0x20: 420v legal [16..235]/[16..240] enforced */
#define ISP_UDC_BRIDGE_F_RPC_BACKEND         (1u << 6) /* 0x40: Executed via cam3ad RPC backend */
#define ISP_UDC_BRIDGE_F_DIRECT_PLANE_ABI    (1u << 7) /* 0x80: Executed via dehaze_for_nvx_plane_with_roi */
#define ISP_UDC_BRIDGE_F_DIRECT_CONTIG_ABI   (1u << 8) /* 0x100: Executed via dehaze_for_nvx_with_roi */

#define ISP_UDC_STOCK_MAX_DIM                8192u
#define ISP_UDC_STOCK_MAX_REPACK_BYTES       (48u * 1024u * 1024u)
#define ISP_UDC_FOURCC_420F                  0x34323066u /* '420f' Full-range NV12 */
#define ISP_UDC_FOURCC_420V                  0x34323076u /* '420v' Video-range NV12 */

enum isp_udc_stock_rc {
	ISP_UDC_STOCK_OK              =  0,
	ISP_UDC_STOCK_ERR_INVALID     = -1,
	ISP_UDC_STOCK_ERR_NO_BACKEND  = -2,
	ISP_UDC_STOCK_ERR_JETSAM_CAP  = -3,
	ISP_UDC_STOCK_ERR_OOM         = -4,
	ISP_UDC_STOCK_ERR_RUNTIME     = -5,
	ISP_UDC_STOCK_ERR_FAIL_CLOSED = -6,
	ISP_UDC_STOCK_ERR_ABI_FLAG    = -7,
	ISP_UDC_STOCK_ERR_ABI_VERSION = -8,
};

/* Exact C entry-point signatures verified by ARM64 disassembly of Stock libdehaze_nvx.so */
typedef void (*isp_udc_stock_nvx_with_roi_fn)(
    uint8_t *in_nvx, int32_t width, int32_t height, int32_t *roi4,
    uint8_t *out_nvx, float sat_max, float roi_reserve, float manual_add);

typedef void (*isp_udc_stock_nvx_plane_with_roi_fn)(
    uint8_t *in_y, uint8_t *in_uv, int32_t width, int32_t height, int32_t *roi4,
    uint8_t *out_y, uint8_t *out_uv, float sat_max, float roi_reserve, float manual_add);

/* Out-of-process Stock backend callback (e.g. cam3ad_client_udc_dehaze_nv12_ex).
 * Must return 0 on success and set ISP_UDC_BRIDGE_F_USED_STOCK_SO (0x08) in *out_backend_flags. */
typedef int32_t (*isp_udc_stock_rpc_nv12_fn)(
    void *ctx, uint8_t *y, size_t y_stride, uint8_t *uv, size_t uv_stride,
    uint32_t width, uint32_t height, uint32_t preset, bool use_custom,
    float sat_max, float roi_reserve, float manual_add,
    const int32_t roi4[4], uint32_t *out_backend_flags);

typedef void (*isp_udc_stock_log_fn)(void *ctx, const char *msg);

struct isp_udc_stock_bridge_ops {
	uint32_t                            abi_version;        /* Must be ISP_UDC_STOCK_BRIDGE_ABI_V1 */
	isp_udc_stock_rpc_nv12_fn           rpc_dehaze_nv12;    /* Preferred: cam3ad Stock ELF RPC */
	isp_udc_stock_nvx_plane_with_roi_fn nvx_plane_with_roi; /* Direct Stock plane symbol */
	isp_udc_stock_nvx_with_roi_fn       nvx_with_roi;       /* Direct Stock contiguous symbol */
	void                               *backend_ctx;
	isp_udc_stock_log_fn                log_fn;             /* Optional non-silent diagnostic sink */
	void                               *log_ctx;
};

struct isp_udc_stock_bridge_cfg {
	uint32_t preset;           /* ISP_UDC_STOCK_PRESET_FULL (1) or FAST (2); 0 -> FULL */
	bool     use_custom;       /* true: apply custom sat_max/roi_reserve/manual_add */
	float    sat_max;          /* Clamped [0.0..2.0], default 1.00f */
	float    roi_reserve;      /* Clamped [0.0..1.0], default 0.85f (FULL) / 1.00f (FAST) */
	float    manual_add;       /* Clamped [-1.0..1.0], default 0.00f */
	int32_t  roi[4];           /* {left, top, right, bottom} or {-1,-1,-1,-1} whole-frame */
	bool     has_roi;          /* false forces Stock {-1,-1,-1,-1} sentinel */
	bool     video_range;      /* true enforces legal 420v range post-Stock */
	bool     allow_c_fallback; /* Stock-First default=false (fail-closed); true logs & runs C fallback */
	bool     has_sensor;       /* true to honor explicit sensor below; false defaults to 2 (OV16A1Q) */
	uint32_t sensor;           /* Sensor ID when has_sensor=true (default 2 = OV16A1Q UDC, N+2) */
	uint32_t pixel_format;     /* Optional FourCC: 0=use video_range, '420f'=full, '420v'=video; other=fail-closed */
};

struct isp_udc_stock_bridge_result {
	uint32_t flags;            /* ISP_UDC_BRIDGE_F_* (0x08 == USED_STOCK_SO) */
	int32_t  stock_so_rc;      /* 0 on Stock success, negative isp_udc_stock_rc on failure */
	uint32_t exp_delay_frames; /* Aligned Stock sensormodule exposure delay (OV16A1Q = 2) */
	int32_t  effective_roi[4]; /* Exact 4-int ROI passed to libdehaze_nvx.so */
	float    eff_sat_max;
	float    eff_roi_reserve;
	float    eff_manual_add;
	bool     diag_logged;      /* True whenever any failure or fallback occurred (never silent) */
	char     reason[96];
};

struct isp_udc_stock_bridge_stats {
	uint64_t calls_total;
	uint64_t stock_so_ok;
	uint64_t stock_so_fail;
	uint64_t c_fallback_count;
	uint64_t fail_closed_count;
	uint64_t repacked_frames;
	uint64_t roi_frames;
	int32_t  last_stock_rc;
	uint32_t last_flags;
};

void isp_udc_stock_preset_params(uint32_t preset, float *sat_max, float *roi_reserve, float *manual_add);

void isp_udc_stock_normalize_roi(const int32_t *roi_in, bool has_roi, uint32_t width, uint32_t height,
    int32_t roi_out[4], bool *valid_roi_out);

/* Validate NV12 FourCC ('420f'/'420v'); rejects P010 ('x420'/'xf20') and non-NV12 fail-closed. */
bool isp_udc_stock_validate_nv12_format(uint32_t pixel_format, bool *video_range_out);

/* Transform normalized [0..1] face ROI (nx,ny,nw,nh) through OV16A1Q rotation (rotate_deg + turned)
 * and optional front selfie horizontal mirror (mirror_x) into even-4:2:0 upright NV12 pixels.
 * Degenerate/invalid inputs fall back cleanly to Stock {-1, -1, -1, -1} sentinel. */
void isp_udc_stock_transform_norm_roi(float nx, float ny, float nw, float nh,
    int rotate_deg, bool turned, bool mirror_x, uint32_t width, uint32_t height,
    int32_t roi_out[4], bool *valid_roi_out);

bool isp_udc_stock_bridge_set_default_ops(const struct isp_udc_stock_bridge_ops *ops);
bool isp_udc_stock_bridge_has_default_ops(void);
/* Convenience binder for cam3ad_client UDC RPC adapter (pass rpc_fn == NULL to unbind). */
bool isp_udc_stock_bridge_bind_rpc(isp_udc_stock_rpc_nv12_fn rpc_fn, void *backend_ctx,
    isp_udc_stock_log_fn log_fn, void *log_ctx);
/* Canonical mapper from cam3ad_udc_dehaze_resp_t (status, used_stock_so) to bridge rc & flags.
 * Enforces Stock-First fail-closed invariant: sets 0x08 ONLY when rpc_status==0 && used_stock_so==1. */
int32_t isp_udc_stock_bridge_map_cam3ad_reply(int32_t rpc_status, uint32_t used_stock_so,
    bool repacked, uint32_t *out_backend_flags);
void isp_udc_stock_bridge_get_stats(struct isp_udc_stock_bridge_stats *out);
void isp_udc_stock_bridge_reset_stats(void);

bool isp_udc_stock_dehaze_nv12(const struct isp_udc_stock_bridge_ops *ops,
    const struct isp_udc_stock_bridge_cfg *cfg, const struct isp *isp,
    const struct redwood_camera_frame *f, uint8_t *y, size_t y_stride,
    uint8_t *uv, size_t uv_stride, uint32_t width, uint32_t height,
    struct isp_udc_stock_bridge_result *res_out);

#endif
