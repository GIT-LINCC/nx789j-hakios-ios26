// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad_m2_cdm.c — M2b Dynamic Stock Titan 980 OFE + IPE680 CDM Stream Engine.
 *
 * Implements:
 *   1. Feature flag gate (default OFF; preserves existing SPG3/SPG4 production path).
 *   2. Pure-C ABI builders for all 5 binary-verified outer HWL structs
 *      (cam_titan980_hwl_abi_spec.h) + 24-substruct IPE680 execution arena.
 *   3. Full 10-opcode Titan 980 CDM stream auditor & SPG3/SPG4 structural envelope validator.
 *   4. Raw binary CDM packet + m2_cdm_manifest.json dumper for --m2-cdm-dump <dir>.
 *   5. Decoupled cam3ad_m2_run_with_ops() driving full OFE + IPE680 lifecycle with 0 leaks.
 *   6. Native arm64 Stock ELF driver (cam3ad_m2_cdm_selftest) loading real Stock
 *      libcamximageformatutils.so, libcamxsettingsmanager.so, CamX::ImageBuffer (CFI-verified),
 *      OFEProfileManager::vt[0/2/3], and IPEHWLInterfaceEntry::{create, config_io, activate,
 *      process_request, request_done, deactivate, destroy}.
 */
#if !defined(__APPLE__) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "cam3ad_m2_cdm.h"
#ifndef CAM3AD_M2_CDM_HOST_TEST
#include "bionic_shims.h"
#include "cam3ad_spectra_exec.h"
#endif

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
#ifndef CAMIOC_G_EEPROM_LSC
#define CAMIOC_G_EEPROM_LSC _IOWR('C', 6, cam3ad_eeprom_lsc_ioctl_t)
#endif
#endif

/* ---- 1. Feature Flag & Defaults ---- */
bool
cam3ad_m2_cdm_feature_enabled(void)
{
	const char *env = getenv(CAM3AD_M2_FEATURE_ENV);
	if (env != NULL && strcmp(env, "1") == 0) {
		return true;
	}
	struct stat st;
	if (stat(CAM3AD_M2_FEATURE_FLAG_PATH, &st) == 0) {
		return true;
	}
	return false;
}

bool
cam3ad_m2_ref_3a_enabled(void)
{
	const char *env = getenv(CAM3AD_M2_REF_3A_ENV);
	return (env != NULL && strcmp(env, "1") == 0);
}

bool
cam3ad_m2_ref_mfsr_enabled(void)
{
	const char *env = getenv(CAM3AD_M2_REF_MFSR_ENV);
	return (env != NULL && strcmp(env, "1") == 0);
}

void
cam3ad_m2_scene_default(cam3ad_m2_scene_cfg_t *cfg)
{
	if (cfg == NULL) {
		return;
	}
	memset(cfg, 0, sizeof(*cfg));
	cfg->width = 4096u;
	cfg->height = 3072u;
	cfg->raw_format = CAM3AD_CAMX_FMT_MIPI_RAW10;
	/* Match Stock Android 15 ZSLSnapshotYUVHAL0_OFE4 -> IPE3 port formats:
	 * OFE Full Out -> IPE Full In = 10-bit UBWC_TP10 (0x0c); DS4/16/64 = PD10 (0x12);
	 * IPE Display Out (port 8) = NV21 (0x04); IPE Profile = IPEProfileIdDefault (0u -> Pass ID 5, full NPS+PPS, no AI port 43). */
	cfg->yuv_format = CAM3AD_CAMX_FMT_UBWC_TP10;
	cfg->ipe_out_format = CAM3AD_CAMX_FMT_NV21;
	cfg->ds_format = CAM3AD_CAMX_FMT_PD10;
	cfg->ipe_profile = CAM3AD_IPE_PROFILE_DEFAULT;
	cfg->fps = 30u;
	cfg->camera_id = 0u;
	cfg->sensor_id = 1u;
	cfg->bayer_order = 0u;
	cfg->request_id = 1ULL;
	cfg->mfnr_frame_idx = 0u;
	cfg->mfnr_total_frames = 1u;
	cfg->is_mfnr = false;
	cfg->lux_index = 220.0f;
	cfg->prev_lux_index = 220.0f;
	cfg->gain = 2.0f;
	cfg->drc_gain = 1.25f;
	cfg->drc_gain_dark = 1.0f;
	cfg->ofe_drc_gain_dark = 1.0f;
	cfg->digital_gain = 1.0f;
	cfg->cct = 5200.0f;
	cfg->awb_gain_r = 1.8f;
	cfg->awb_gain_g = 1.0f;
	cfg->awb_gain_b = 1.6f;
	cfg->exp_time_ns = 33333333ULL;
	cfg->sensitivity = 100000000.0f;
}

void
cam3ad_m2_scene_slotb_seq69(cam3ad_m2_scene_cfg_t *cfg)
{
	if (cfg == NULL) {
		return;
	}
	/* Exact Stock Android 15 Slot B converged Shot#12 (OFE seq=69 / IPE680 seq=71) 3A parameters
	 * extracted from camx_full.log (seq69_3a_reference.json) for OFE/IPE parity verification. */
	cam3ad_m2_scene_default(cfg);
	cfg->yuv_format        = CAM3AD_CAMX_FMT_UBWC_TP10;
	cfg->ipe_out_format    = CAM3AD_CAMX_FMT_NV21;
	cfg->ipe_profile       = CAM3AD_IPE_PROFILE_DEFAULT;
	cfg->lux_index         = 347.241913f;
	cfg->prev_lux_index    = 347.261017f;
	cfg->gain              = 17.724224f;
	cfg->drc_gain          = 1.014889f;
	cfg->drc_gain_dark     = 1.000000f; /* Slot B IPE IQSetupTriggerData L156289 */
	cfg->ofe_drc_gain_dark = 1.000000f; /* Slot B AEC DBGain input (tmc20_sw_v2 internally adds +0.20 -> 1.217867 out!) */
	cfg->digital_gain      = 1.0f;
	/* Exact Slot B seq=69 CG142 analog-gain quantization residual (libcamxofehwl.so:0x8ee98 +
	 * libhwliqinterface2.so:0x1f60c4 -> round(1024 * 16383/(16383-1024) * 1.00616) = 1099),
	 * decoupled from WB14 digitalGain (1.0f) so WB14 0x00d4d0 stays bit-exact! */
	cfg->bls_digital_gain  = 1.00616f;
	cfg->cct               = 4385.0f;
	cfg->awb_gain_r        = 2.090427f;
	cfg->awb_gain_g        = 1.000000f;
	cfg->awb_gain_b        = 2.122002f;
	cfg->exp_time_ns       = 50000000ULL;
	cfg->sensitivity       = 886211200.0f;
}

void
cam3ad_m2_scene_slotb_seq185(cam3ad_m2_scene_cfg_t *cfg)
{
	if (cfg == NULL) {
		return;
	}
	/* Exact Stock Android 15 Slot B converged 5F-MFSR (OFE seq=175 / IPE680 seq=185
	 * MfsrPostFilter0_IPE3_cam0) 3A & mode parameters verified in camx_full.log L265737..L266168:
	 *   mode=0.0|1.1|2.1|3.2|4.13|5.0|6.0, EdgeMode=2, CAC=2, Final AEC gain=15.747744,
	 *   Lux=347.446350, DRC=1.000000, AWB=(2.084382, 1.000000, 2.128800), CCT=4372 K. */
	cam3ad_m2_scene_default(cfg);
	cfg->yuv_format        = CAM3AD_CAMX_FMT_UBWC_TP10;
	cfg->ipe_out_format    = CAM3AD_CAMX_FMT_NV21;
	cfg->ipe_profile       = CAM3AD_IPE_PROFILE_DEFAULT;
	cfg->lux_index         = 347.446350f;
	cfg->prev_lux_index    = 347.446350f;
	cfg->gain              = 15.747744f;
	cfg->drc_gain          = 1.000000f;
	cfg->drc_gain_dark     = 1.000000f;
	cfg->ofe_drc_gain_dark = 1.000000f;
	cfg->digital_gain      = 1.000000f;
	cfg->bls_digital_gain  = 1.003840f;
	cfg->cct               = 4372.0f;
	cfg->awb_gain_r        = 2.084382f;
	cfg->awb_gain_g        = 1.000000f;
	cfg->awb_gain_b        = 2.128800f;
	cfg->exp_time_ns       = 50000000ULL;
	cfg->sensitivity       = 787387200.0f;
	cfg->ipe_feature2      = CAM3AD_TUNING_FEATURE2_MFSR_POSTFILTER;
	cfg->ipe_edge_mode     = 2u;
}

void
cam3ad_m2_envelope_stock_default(cam3ad_m2_envelope_t *env)
{
	if (env == NULL) {
		return;
	}
	/* Structural envelope aligned with RedMagic 10 Pro Android 15 Stock captures:
	 * OFE: 701..989 regs + 30..34 DMI; IPE680: CONFIG_IO + 834..1,393 regs + 76..91 DMI. */
	env->min_ofe_regs = 700u;
	env->min_ofe_dmis = 30u;
	env->min_ipe_regs = 800u;
	env->min_ipe_dmis = 75u;
	env->min_relocs = 2u;
	env->require_ipe_config_io = true;
}

void
cam3ad_m2_init_format_param_info(cam3ad_camx_format_param_info_t *fpi, uint32_t camx_fmt)
{
	if (fpi == NULL) {
		return;
	}
	memset(fpi, 0, sizeof(*fpi));
	/* Binary-verified @ libcamximageformatutils.so:0x24f60..0x250ac (GetUBWCVersionForLink):
	 * For internal CamX node-to-node links (isHALBuffer == 0, e.g. OFE VIDEO_FULL -> IPE FULL_IN),
	 * Stock computes mask = (ubwcVersionConsumerUsage & ubwcVersionProducerUsage) & 0x17u and
	 * returns floor(log2(mask)) when mask >= 2, else 0. Setting bit 4 (0x10u) on both sides
	 * selects lossless UBWC 4.0 (ubwcVersion=4, ubwcLossy=0), causing Stock OFE (0x75450) and
	 * IPE680 (0x329bf0 -> HWNodeContext::GetUBWC*) to emit bit-exact SPG3 CONFIG_IO descriptors
	 * (v=4, bwl=4, th0=0x08440000, th1=0x00040406) instead of UBWCVersion=0! */
	fpi->isHALBuffer = 0u;
	if (cam3ad_imgfmt_is_ubwc(camx_fmt)) {
		fpi->ubwcVersionConsumerUsage = CAM3AD_UBWC_VERSION_MASK_V4;
		fpi->ubwcVersionProducerUsage = CAM3AD_UBWC_VERSION_MASK_V4;
		fpi->ubwcLossyConsumerUsage   = 0u;
		fpi->ubwcLossyProducerUsage   = 0u;
	}
}

int32_t
cam3ad_m2_init_image_format_fallback(cam3ad_camx_image_format_t *fmt,
    uint32_t width, uint32_t height, uint32_t camx_fmt)
{
	if (fmt == NULL || width == 0u || height == 0u) {
		return -1;
	}
	memset(fmt, 0, sizeof(*fmt));
	fmt->width = width;
	fmt->height = height;
	fmt->format = camx_fmt;
	if (cam3ad_imgfmt_is_ubwc(camx_fmt)) {
		fmt->ubwcVersion = CAM3AD_UBWC_VERSION_4;
		fmt->ubwcLossy   = 0u;
	}

	uint32_t np = cam3ad_imgfmt_num_planes(fmt);
	if (np == 0u) {
		np = 1u;
	}
	fmt->numPlanes = np;

	uint32_t stride0 = 0u;
	if (camx_fmt == CAM3AD_CAMX_FMT_MIPI_RAW10) {
		stride0 = ((width * 5u / 4u) + 15u) & ~15u;
		fmt->rawBitsPerPixel = 10u; /* Checked @ libcamxofehwl.so:0x5eb28 (TranslateFormatToFirmwareImageFormat) */
		fmt->rawStride       = stride0;
		fmt->rawScanlines    = height;
		fmt->rawPacking      = 5u;  /* Stock InitializeRawFormatParams @ 0x248e0 */
	} else if (camx_fmt == CAM3AD_CAMX_FMT_MIPI_RAW12) {
		stride0 = ((width * 3u / 2u) + 15u) & ~15u;
		fmt->rawBitsPerPixel = 12u;
		fmt->rawStride       = stride0;
		fmt->rawScanlines    = height;
		fmt->rawPacking      = 3u;
	} else if (camx_fmt == CAM3AD_CAMX_FMT_UBWC_TP10) {
		/* UBWC TP10 packs 3x10-bit pixels into 4 bytes (48x4 tile, 256B aligned stride) + metadata. */
		stride0 = (((width * 4u + 2u) / 3u) + 255u) & ~255u;
	} else {
		float bpp = cam3ad_imgfmt_bpp(fmt);
		stride0 = (uint32_t)((double)width * (double)bpp + 0.5);
		stride0 = (stride0 + 63u) & ~63u;
	}
	if (stride0 < 64u) {
		stride0 = 64u;
		if (camx_fmt == CAM3AD_CAMX_FMT_MIPI_RAW10 || camx_fmt == CAM3AD_CAMX_FMT_MIPI_RAW12) {
			fmt->rawStride = stride0;
		}
	}
	uint32_t scan0 = (height + 15u) & ~15u;
	fmt->planes[0].stride = stride0;
	fmt->planes[0].scanlines = scan0;
	fmt->planes[0].planeSize = stride0 * scan0;

	uint32_t total = fmt->planes[0].planeSize;
	if (np >= 2u) {
		uint32_t scan1 = ((height + 1u) / 2u + 15u) & ~15u;
		fmt->planes[1].stride = stride0;
		fmt->planes[1].scanlines = scan1;
		fmt->planes[1].planeSize = stride0 * scan1;
		total += fmt->planes[1].planeSize;
	}
	if (camx_fmt == CAM3AD_CAMX_FMT_UBWC_TP10) {
		/* Reserve 256 KiB UBWC metadata headroom (4096x3072 -> 26,214,400 B >= Stock 26,099,712 B). */
		total += 262144u;
	}
	/* Align total allocation to 4 KiB page boundary */
	total = (total + 4095u) & ~4095u;
	fmt->totalSize = total;
	return 0;
}

void
cam3ad_m2_init_tuning_mode_default(cam3ad_chi_tuning_mode_param_t *out)
{
	if (out == NULL) {
		return;
	}
	/* Stock RedMagic 10 Pro ZSL Snapshot tuning mode pairs verified in Slot B camx_full.log
	 * (ZSLSnapshotYUVHAL0_OFE4_cam0 & ZSLSnapshotYUVHAL0_IPE3_cam0: 0.0|1.1|2.1|3.2|4.0|5.0|6.0),
	 * libcamxofehwl.so:0xe36ac..0xe36d4, and libcamxhwlipedriver.so:0x288954 & 0x331aa0:
	 *   numModes=7, {0,0}, {1,1} (Sensor=1), {2,1} (Usecase=Snapshot), {3,2} (Feature1=2),
	 *   {4,0}, {5,0}, {6,0}. */
	memset(out, 0, sizeof(*out));
	out->numModes = 7u;
	for (uint32_t i = 0u; i < 7u; i++) {
		out->modes[i].modeType = i;
		out->modes[i].subMode = 0u;
	}
	out->modes[1].subMode = 1u; /* SensorMode = 1 (4096x3072) */
	out->modes[2].subMode = 1u; /* Usecase = 1 (Snapshot) */
	out->modes[3].subMode = 2u; /* Feature1 = 2 (ADRCLuxFaceCap) */
}

bool
cam3ad_m2_get_sensor_profile(uint32_t sensor_id, cam3ad_m2_sensor_profile_t *out)
{
	static const cam3ad_m2_sensor_profile_t k_profiles[4] = {
		{ /* sid=0: OV02F10 Macro (1600x1200 BGGR, N+1 immediate commit, SensorMode 0) */
			.sensor_id = 0u, .stock_camera_id = 3u, .sensor_mode = 0u,
			.bayer_order = 3u, .camx_pixel_fmt = 1u, .exp_frame_delay = 1u,
			.m4_dual_icp_supported = false,
			.tuned_bin_name = "com.zte.tuned.zte_ov02f10_aston.bin",
		},
		{ /* sid=1: OV50E40 Rear Wide (4096x3072 RGGB, N+2 group-hold, SensorMode 1) */
			.sensor_id = 1u, .stock_camera_id = 0u, .sensor_mode = 1u,
			.bayer_order = 0u, .camx_pixel_fmt = 3u, .exp_frame_delay = 2u,
			.m4_dual_icp_supported = true,
			.tuned_bin_name = "com.zte.tuned.zte_ov50e40_aston.bin",
		},
		{ /* sid=2: OV16A1Q Front UDC (2304x1728/2320x1744 GBRG, N+2 group-hold, SensorMode 0) */
			.sensor_id = 2u, .stock_camera_id = 1u, .sensor_mode = 0u,
			.bayer_order = 2u, .camx_pixel_fmt = 0u, .exp_frame_delay = 2u,
			.m4_dual_icp_supported = false,
			.tuned_bin_name = "com.zte.tuned.zte_ov16a1q_aston.bin",
		},
		{ /* sid=3: OV50D40 Rear UltraWide (4096x3072 RGGB, N+2 group-hold, SensorMode 0) */
			.sensor_id = 3u, .stock_camera_id = 2u, .sensor_mode = 0u,
			.bayer_order = 0u, .camx_pixel_fmt = 3u, .exp_frame_delay = 2u,
			.m4_dual_icp_supported = true,
			.tuned_bin_name = "com.zte.tuned.zte_ov50d40_aston.bin",
		},
	};
	if (out == NULL || sensor_id > 3u) {
		return false;
	}
	*out = k_profiles[sensor_id];
	return true;
}

void
cam3ad_m2_init_tuning_mode_for_sensor(uint32_t sensor_id, cam3ad_chi_tuning_mode_param_t *out)
{
	if (out == NULL) {
		return;
	}
	cam3ad_m2_init_tuning_mode_default(out);
	/* Stock NX789J OV50D40 UltraWide (sid=3) & OV16A1Q Front UDC (sid=2) use SensorMode 0,
	 * while OV50E40 Wide (sid=1, plus legacy zero-init sid=0) uses SensorMode 1 (4096x3072). */
	if (sensor_id == 2u || sensor_id == 3u) {
		out->modes[1].subMode = 0u;
	}
}

void
cam3ad_m2_init_tuning_mode_for_camera(uint32_t camera_id, cam3ad_chi_tuning_mode_param_t *out)
{
	if (out == NULL) {
		return;
	}
	cam3ad_m2_init_tuning_mode_default(out);
	/* Unambiguous Stock XML camera_id mapping across all 4 sensors:
	 *   0 / 30 (OV50E40 Wide / 2x ISZ) -> SensorMode 1
	 *   1 (OV16A1Q UDC), 2 (OV50D40 UW), 3 (OV02F10 Macro) -> SensorMode 0 */
	if (camera_id == 1u || camera_id == 2u || camera_id == 3u) {
		out->modes[1].subMode = 0u;
	}
}

void
cam3ad_m2_init_ipe_tuning_mode(const cam3ad_m2_scene_cfg_t *scene,
    cam3ad_chi_tuning_mode_param_t *out)
{
	if (out == NULL) {
		return;
	}
	const uint32_t sid = (scene != NULL) ? scene->sensor_id : 1u;
	cam3ad_m2_init_tuning_mode_for_sensor(sid, out);
	if (scene != NULL && scene->ipe_feature2 != CAM3AD_TUNING_FEATURE2_SNAPSHOT) {
		const char *env_f2 = getenv("CAM3AD_M4_MFSR_FEATURE2");
		if (env_f2 == NULL || strcmp(env_f2, "0") != 0) {
			out->modes[4].subMode = scene->ipe_feature2;
		}
	}
}

uint32_t
cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer(uint32_t bayer)
{
	/* Binary-verified across libcamxofehwl.so:0x38a58 & libhwliqinterface2.so:0x750e0:
	 *   CamX PixelFormat 0->FW 2 (GBRG), 1->FW 3 (BGGR), 2->FW 1 (GRBG), 3->FW 0 (RGGB).
	 * Inverse from redwood f->bayer (0=RGGB, 1=GRBG, 2=GBRG, 3=BGGR): */
	static const uint32_t k_bayer_to_camx_pixfmt[4] = { 3u, 2u, 0u, 1u };
	return k_bayer_to_camx_pixfmt[bayer & 3u];
}

static uint64_t
m2_fnv1a64_bytes(uint64_t h, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	for (size_t i = 0u; i < len; i++) {
		h ^= (uint64_t)p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

uint64_t
cam3ad_m2_pack_tintless_stats_from_bg(const cam3ad_m2_bg_cell_in_t *cells_3072,
    uint32_t sat_limit, cam3ad_ofe_tintless_stats_t *out)
{
	if (cells_3072 == NULL || out == NULL) {
		return 0ULL;
	}
	memset(out, 0, sizeof(*out));
	const uint32_t slim = (sat_limit >= 256u && sat_limit <= 65536u) ? sat_limit : 16384u;
	const uint64_t sat_val = (uint64_t)(slim - 1u);
	uint64_t total_cnt = 0ULL;

	out->flags      = CAM3AD_OFE_TINTLESS_FLAG_BG_VALID;
	out->numCells   = CAM3AD_OFE_TINTLESS_GRID_CELLS;
	out->satLimitR  = slim;
	out->satLimitB  = slim;
	out->satLimitGr = slim;
	out->satLimitGb = slim;

	uint64_t h = 14695981039346656037ULL;
	h = m2_fnv1a64_bytes(h, &slim, sizeof(slim));
	for (uint32_t i = 0u; i < CAM3AD_OFE_TINTLESS_GRID_CELLS; i++) {
		const cam3ad_m2_bg_cell_in_t *c = &cells_3072[i];
		cam3ad_ofe_tintless_bg_cell_t *dst = &out->cells[i];
		if (c->valid_cnt > 0u) {
			dst->nonSat.rSum    = (uint64_t)c->r_sum;
			dst->nonSat.bSum    = (uint64_t)c->b_sum;
			dst->nonSat.grSum   = (uint64_t)c->gr_sum;
			dst->nonSat.gbSum   = (uint64_t)c->gb_sum;
			dst->nonSat.rCount  = c->valid_cnt;
			dst->nonSat.bCount  = c->valid_cnt;
			dst->nonSat.grCount = c->valid_cnt;
			dst->nonSat.gbCount = c->valid_cnt;
			total_cnt += (uint64_t)c->valid_cnt;
		}
		if (c->sat_cnt > 0u) {
			uint64_t ssum = (uint64_t)c->sat_cnt * sat_val;
			dst->sat.rSum    = ssum;
			dst->sat.bSum    = ssum;
			dst->sat.grSum   = ssum;
			dst->sat.gbSum   = ssum;
			dst->sat.rCount  = c->sat_cnt;
			dst->sat.bCount  = c->sat_cnt;
			dst->sat.grCount = c->sat_cnt;
			dst->sat.gbCount = c->sat_cnt;
			total_cnt += (uint64_t)c->sat_cnt;
		}
		h = m2_fnv1a64_bytes(h, c, sizeof(*c));
	}
	if (total_cnt == 0ULL) {
		out->flags = 0u;
		out->numCells = 0u;
		return 0ULL;
	}
	return (h != 0ULL) ? h : 1ULL;
}

static inline uint16_t
m2_read_mipi_raw10_px(const uint8_t *row, uint32_t x)
{
	const uint8_t *g = row + (size_t)(x >> 2) * 5u;
	const uint32_t lane = x & 3u;
	return (uint16_t)(((uint16_t)g[lane] << 2) | ((g[4] >> (lane * 2u)) & 0x03u));
}

static inline void
m2_accum_tintless_quad(uint16_t p00, uint16_t p01, uint16_t p10, uint16_t p11,
    uint32_t bayer_ord, const uint16_t lut14[1024], uint32_t sat_lim,
    uint64_t *r_sum, uint64_t *b_sum, uint64_t *gr_sum, uint64_t *gb_sum,
    uint32_t *r_cnt, uint32_t *b_cnt, uint32_t *gr_cnt, uint32_t *gb_cnt)
{
	uint16_t r10, gr10, gb10, b10;
	switch (bayer_ord & 3u) {
	case 0u:  /* RGGB */ r10 = p00; gr10 = p01; gb10 = p10; b10  = p11; break;
	case 1u:  /* GRBG */ gr10 = p00; r10 = p01; b10  = p10; gb10 = p11; break;
	case 2u:  /* GBRG */ gb10 = p00; b10 = p01; r10  = p10; gr10 = p11; break;
	default:  /* BGGR */ b10  = p00; gb10 = p01; gr10 = p10; r10 = p11; break;
	}
	const uint16_t r14  = lut14[r10  & 1023u];
	const uint16_t b14  = lut14[b10  & 1023u];
	const uint16_t gr14 = lut14[gr10 & 1023u];
	const uint16_t gb14 = lut14[gb10 & 1023u];
	if (r14  < sat_lim) { *r_sum  += r14;  (*r_cnt)++;  }
	if (b14  < sat_lim) { *b_sum  += b14;  (*b_cnt)++;  }
	if (gr14 < sat_lim) { *gr_sum += gr14; (*gr_cnt)++; }
	if (gb14 < sat_lim) { *gb_sum += gb14; (*gb_cnt)++; }
}

uint64_t
cam3ad_m2_extract_tintless_stats_from_raw10(const uint8_t *raw10,
    uint32_t width, uint32_t height, uint32_t stride, uint32_t bayer,
    uint32_t black_level_10b, uint32_t sat_limit_14b,
    cam3ad_ofe_tintless_stats_t *out)
{
	if (out == NULL) {
		return 0ULL;
	}
	memset(out, 0, sizeof(*out));
	if (raw10 == NULL || width < 64u || height < 48u ||
	    (width & 1u) != 0u || (height & 1u) != 0u ||
	    stride < ((width * 5u + 3u) / 4u)) {
		return 0ULL;
	}
	const uint32_t cols = CAM3AD_OFE_TINTLESS_32X24_COLS;
	const uint32_t rows = CAM3AD_OFE_TINTLESS_32X24_ROWS;
	const uint32_t subgrid_w = (width / cols) & ~1u;
	const uint32_t subgrid_h = (height / rows) & ~1u;
	if (subgrid_w < 2u || subgrid_h < 2u ||
	    (width - subgrid_w * cols) > (cols * 2u) ||
	    (height - subgrid_h * rows) > (rows * 2u)) {
		return 0ULL;
	}
	const uint32_t max_quads = (subgrid_w >> 1) * (subgrid_h >> 1);
	if (max_quads == 0u || max_quads > 65535u) {
		return 0ULL;
	}

	const uint32_t slim = (sat_limit_14b >= 256u && sat_limit_14b <= 16384u)
	    ? sat_limit_14b : CAM3AD_OFE_TINTLESS_SAT_LIMIT_14B;
	const uint32_t bl = (black_level_10b <= 255u) ? black_level_10b : 64u;
	const uint32_t denom = 1023u - bl;
	const uint32_t scale_max = slim - 1u;
	uint16_t lut14[1024];
	for (uint32_t v = 0u; v < 1024u; v++) {
		if (v >= 1023u) {
			lut14[v] = 0xffffu; /* ADC clip -> saturated */
		} else if (v <= bl) {
			lut14[v] = 0u;
		} else {
			uint32_t mapped = ((v - bl) * scale_max + (denom >> 1)) / denom;
			lut14[v] = (mapped >= slim) ? 0xffffu : (uint16_t)mapped;
		}
	}

	const uint32_t x_off = ((width - subgrid_w * cols) >> 1) & ~1u;
	const uint32_t y_off = ((height - subgrid_h * rows) >> 1) & ~1u;
	const uint32_t bayer_ord = bayer & 3u;
	const bool fast_aligned = (((x_off | subgrid_w) & 3u) == 0u);

	for (uint32_t cy = 0u; cy < rows; cy++) {
		cam3ad_ofe_tintless_bg_cell_t *row_cells = &out->cells[cy * cols];
		const uint32_t y_base = y_off + cy * subgrid_h;
		for (uint32_t ry = 0u; ry < subgrid_h; ry += 2u) {
			const uint8_t *r0 = raw10 + (size_t)(y_base + ry) * stride;
			const uint8_t *r1 = raw10 + (size_t)(y_base + ry + 1u) * stride;
			for (uint32_t cx = 0u; cx < cols; cx++) {
				const uint32_t x_base = x_off + cx * subgrid_w;
				uint64_t rs = 0ULL, bs = 0ULL, grs = 0ULL, gbs = 0ULL;
				uint32_t rc = 0u, bc = 0u, grc = 0u, gbc = 0u;
				if (fast_aligned) {
					const uint8_t *s0 = r0 + (size_t)(x_base >> 2) * 5u;
					const uint8_t *s1 = r1 + (size_t)(x_base >> 2) * 5u;
					const uint32_t groups = subgrid_w >> 2;
					for (uint32_t g = 0u; g < groups; g++) {
						const uint8_t l0 = s0[4], l1 = s1[4];
						const uint16_t a0 = (uint16_t)(((uint16_t)s0[0] << 2) | (l0 & 3u));
						const uint16_t a1 = (uint16_t)(((uint16_t)s0[1] << 2) | ((l0 >> 2) & 3u));
						const uint16_t a2 = (uint16_t)(((uint16_t)s0[2] << 2) | ((l0 >> 4) & 3u));
						const uint16_t a3 = (uint16_t)(((uint16_t)s0[3] << 2) | ((l0 >> 6) & 3u));
						const uint16_t b0 = (uint16_t)(((uint16_t)s1[0] << 2) | (l1 & 3u));
						const uint16_t b1 = (uint16_t)(((uint16_t)s1[1] << 2) | ((l1 >> 2) & 3u));
						const uint16_t b2 = (uint16_t)(((uint16_t)s1[2] << 2) | ((l1 >> 4) & 3u));
						const uint16_t b3 = (uint16_t)(((uint16_t)s1[3] << 2) | ((l1 >> 6) & 3u));
						m2_accum_tintless_quad(a0, a1, b0, b1, bayer_ord, lut14, slim,
						    &rs, &bs, &grs, &gbs, &rc, &bc, &grc, &gbc);
						m2_accum_tintless_quad(a2, a3, b2, b3, bayer_ord, lut14, slim,
						    &rs, &bs, &grs, &gbs, &rc, &bc, &grc, &gbc);
						s0 += 5;
						s1 += 5;
					}
				} else {
					for (uint32_t rx = 0u; rx < subgrid_w; rx += 2u) {
						const uint16_t a0 = m2_read_mipi_raw10_px(r0, x_base + rx);
						const uint16_t a1 = m2_read_mipi_raw10_px(r0, x_base + rx + 1u);
						const uint16_t b0 = m2_read_mipi_raw10_px(r1, x_base + rx);
						const uint16_t b1 = m2_read_mipi_raw10_px(r1, x_base + rx + 1u);
						m2_accum_tintless_quad(a0, a1, b0, b1, bayer_ord, lut14, slim,
						    &rs, &bs, &grs, &gbs, &rc, &bc, &grc, &gbc);
					}
				}
				cam3ad_ofe_tintless_bg_bank_t *ns = &row_cells[cx].nonSat;
				ns->rSum    += rs;
				ns->bSum    += bs;
				ns->grSum   += grs;
				ns->gbSum   += gbs;
				ns->rCount   = (uint16_t)(ns->rCount  + rc);
				ns->bCount   = (uint16_t)(ns->bCount  + bc);
				ns->grCount  = (uint16_t)(ns->grCount + grc);
				ns->gbCount  = (uint16_t)(ns->gbCount + gbc);
			}
		}
	}

	const uint64_t sat_val = (uint64_t)(slim - 1u);
	for (uint32_t i = 0u; i < CAM3AD_OFE_TINTLESS_32X24_CELLS; i++) {
		cam3ad_ofe_tintless_bg_bank_t *ns = &out->cells[i].nonSat;
		cam3ad_ofe_tintless_bg_bank_t *st = &out->cells[i].sat;
		if (ns->rCount  > max_quads) ns->rCount  = (uint16_t)max_quads;
		if (ns->bCount  > max_quads) ns->bCount  = (uint16_t)max_quads;
		if (ns->grCount > max_quads) ns->grCount = (uint16_t)max_quads;
		if (ns->gbCount > max_quads) ns->gbCount = (uint16_t)max_quads;
		st->rCount  = (uint16_t)(max_quads - ns->rCount);
		st->bCount  = (uint16_t)(max_quads - ns->bCount);
		st->grCount = (uint16_t)(max_quads - ns->grCount);
		st->gbCount = (uint16_t)(max_quads - ns->gbCount);
		st->rSum    = (uint64_t)st->rCount  * sat_val;
		st->bSum    = (uint64_t)st->bCount  * sat_val;
		st->grSum   = (uint64_t)st->grCount * sat_val;
		st->gbSum   = (uint64_t)st->gbCount * sat_val;
	}

	out->flags      = CAM3AD_OFE_TINTLESS_FLAG_BG_VALID;
	out->numCells   = CAM3AD_OFE_TINTLESS_32X24_CELLS;
	out->satLimitR  = slim;
	out->satLimitB  = slim;
	out->satLimitGr = slim;
	out->satLimitGb = slim;

	uint64_t h = 14695981039346656037ULL;
	h = m2_fnv1a64_bytes(h, out, offsetof(cam3ad_ofe_tintless_stats_t, cells));
	h = m2_fnv1a64_bytes(h, out->cells,
	    CAM3AD_OFE_TINTLESS_32X24_CELLS * sizeof(cam3ad_ofe_tintless_bg_cell_t));
	return (h != 0ULL) ? h : 1ULL;
}

/* ---- 1b. OV50E40 Factory EEPROM 17x13 LSC Decoder, Sanity Validator & Disk Cache ---- */
bool
cam3ad_m2_eeprom_lsc_csum_match(const uint8_t *data, uint32_t len, uint8_t expected)
{
	if (data == NULL || len == 0u) {
		return false;
	}
	uint32_t sum = 0u;
	for (uint32_t i = 0u; i < len; i++) {
		sum += data[i];
	}
	return ((sum & 0xffu) == expected) || (((sum % 255u) + 1u) == expected);
}

static bool
m2_validate_eeprom_lsc_floats(const float *r, const float *gr, const float *gb, const float *b)
{
	/* Match lscgolden502_ofe_v2 10-bit brightness domain [16..1023] with optical vignetting
	 * (center node [110] = row 6 col 8 strictly brighter than 4-corner mean * 1.20). */
	const float *chs[4] = { r, gr, gb, b };
	for (int c = 0; c < 4; c++) {
		const float *p = chs[c];
		for (uint32_t i = 0u; i < CAM3AD_OFE_EEPROM_LSC_NODES; i++) {
			if (!isfinite(p[i]) || p[i] < 16.0f || p[i] > 1023.0f) {
				return false;
			}
		}
		const float ctr = p[6u * CAM3AD_OFE_EEPROM_LSC_GRID_W + 8u]; /* idx 110 */
		const float corner_avg = 0.25f * (p[0u] + p[16u] + p[204u] + p[220u]);
		if (ctr < 256.0f || ctr <= corner_avg * 1.20f) {
			return false;
		}
	}
	return true;
}

static uint64_t
m2_hash_eeprom_lsc(const cam3ad_ofe_eeprom_lsc_t *lsc)
{
	uint64_t h = 14695981039346656037ULL;
	h = m2_fnv1a64_bytes(h, &lsc->sensor_id, sizeof(lsc->sensor_id));
	h = m2_fnv1a64_bytes(h, lsc->r,  sizeof(lsc->r));
	h = m2_fnv1a64_bytes(h, lsc->gr, sizeof(lsc->gr));
	h = m2_fnv1a64_bytes(h, lsc->gb, sizeof(lsc->gb));
	h = m2_fnv1a64_bytes(h, lsc->b,  sizeof(lsc->b));
	return (h != 0ULL) ? h : 1ULL;
}

int
cam3ad_m2_decode_eeprom_lsc_raw1768(const uint8_t *raw1768, size_t len, uint32_t sensor_id,
    bool check_csum, uint8_t expected_csum, cam3ad_ofe_eeprom_lsc_t *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (raw1768 == NULL || out == NULL || len != CAM3AD_OFE_EEPROM_LSC_RAW_BYTES) {
		return -1;
	}
	if (check_csum && !cam3ad_m2_eeprom_lsc_csum_match(raw1768, (uint32_t)len, expected_csum)) {
		return -2;
	}
	bool all_zero = true, all_ff = true;
	for (size_t i = 0u; i < len; i++) {
		if (raw1768[i] != 0x00u) all_zero = false;
		if (raw1768[i] != 0xffu) all_ff = false;
	}
	if (all_zero || all_ff) {
		return -3;
	}

	/* Binary-verified camera.qcom.so:0x5bea44..0x5beb18 (EEPROMData::FormatLSCData):
	 * 221 mesh nodes x 8 bytes starting at 0x0025..0x070C, Big-Endian 16-bit {R, Gr, Gb, B},
	 * directly cast via scvtf to raw 10-bit float brightness matching lscgolden502_ofe_v2! */
	for (uint32_t i = 0u; i < CAM3AD_OFE_EEPROM_LSC_NODES; i++) {
		const uint8_t *p = raw1768 + (size_t)i * 8u;
		out->r[i]  = (float)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
		out->gr[i] = (float)(((uint16_t)p[2] << 8) | (uint16_t)p[3]);
		out->gb[i] = (float)(((uint16_t)p[4] << 8) | (uint16_t)p[5]);
		out->b[i]  = (float)(((uint16_t)p[6] << 8) | (uint16_t)p[7]);
	}
	if (!m2_validate_eeprom_lsc_floats(out->r, out->gr, out->gb, out->b)) {
		/* Defensive fallback for LE16 offline dumps (only if strictly valid in [16..1023] with vignetting) */
		for (uint32_t i = 0u; i < CAM3AD_OFE_EEPROM_LSC_NODES; i++) {
			const uint8_t *p = raw1768 + (size_t)i * 8u;
			out->r[i]  = (float)(((uint16_t)p[1] << 8) | (uint16_t)p[0]);
			out->gr[i] = (float)(((uint16_t)p[3] << 8) | (uint16_t)p[2]);
			out->gb[i] = (float)(((uint16_t)p[5] << 8) | (uint16_t)p[4]);
			out->b[i]  = (float)(((uint16_t)p[7] << 8) | (uint16_t)p[6]);
		}
		if (!m2_validate_eeprom_lsc_floats(out->r, out->gr, out->gb, out->b)) {
			memset(out, 0, sizeof(*out));
			return -4;
		}
	}
	out->sensor_id = sensor_id ? sensor_id : 1u;
	out->hash      = m2_hash_eeprom_lsc(out);
	out->valid     = 1u;
	return 0;
}

int
cam3ad_m2_load_eeprom_lsc_file(const char *path, uint32_t sensor_id,
    cam3ad_ofe_eeprom_lsc_t *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (path == NULL || path[0] == '\0' || out == NULL) {
		return -1;
	}
	FILE *fp = fopen(path, "rb");
	if (fp == NULL) {
		return -2;
	}
	uint8_t buf[3544];
	size_t got = fread(buf, 1u, sizeof(buf), fp);
	fclose(fp);

	if (got == sizeof(cam3ad_eeprom_lsc_ioctl_t)) {
		cam3ad_eeprom_lsc_ioctl_t pkt;
		memcpy(&pkt, buf, sizeof(pkt));
		if (pkt.probed == 0u || pkt.valid == 0u || pkt.flag != 0x01u || pkt.csum_ok == 0u) {
			return -3;
		}
		uint32_t sid = pkt.sensor_id ? pkt.sensor_id : (sensor_id ? sensor_id : 1u);
		return cam3ad_m2_decode_eeprom_lsc_raw1768(pkt.raw, sizeof(pkt.raw), sid,
		    true, pkt.csum_stored, out);
	}
	if (got == CAM3AD_OFE_EEPROM_LSC_RAW_BYTES + 2u) {
		/* Raw [0x0024 flag, 0x0025..0x070C 1768B, 0x070D csum] */
		if (buf[0] != 0x01u) {
			return -4;
		}
		return cam3ad_m2_decode_eeprom_lsc_raw1768(buf + 1u, CAM3AD_OFE_EEPROM_LSC_RAW_BYTES,
		    sensor_id, true, buf[CAM3AD_OFE_EEPROM_LSC_RAW_BYTES + 1u], out);
	}
	if (got == CAM3AD_OFE_EEPROM_LSC_RAW_BYTES) {
		return cam3ad_m2_decode_eeprom_lsc_raw1768(buf, got, sensor_id, false, 0u, out);
	}
	if (got == CAM3AD_OFE_EEPROM_LSC_NODES * 4u * sizeof(float)) {
		const size_t ch_bytes = CAM3AD_OFE_EEPROM_LSC_NODES * sizeof(float);
		memcpy(out->r,  buf + 0u * ch_bytes, ch_bytes);
		memcpy(out->gr, buf + 1u * ch_bytes, ch_bytes);
		memcpy(out->gb, buf + 2u * ch_bytes, ch_bytes);
		memcpy(out->b,  buf + 3u * ch_bytes, ch_bytes);
		if (!m2_validate_eeprom_lsc_floats(out->r, out->gr, out->gb, out->b)) {
			memset(out, 0, sizeof(*out));
			return -5;
		}
		out->sensor_id = sensor_id ? sensor_id : 1u;
		out->hash      = m2_hash_eeprom_lsc(out);
		out->valid     = 1u;
		return 0;
	}
	return -6;
}

int
cam3ad_m2_save_eeprom_lsc_cache(const char *path, const cam3ad_eeprom_lsc_ioctl_t *pkt)
{
	if (path == NULL || path[0] == '\0' || pkt == NULL || pkt->probed == 0u ||
	    pkt->valid == 0u || pkt->csum_ok == 0u || pkt->flag != 0x01u) {
		return -1;
	}
	/* Skip redundant flash write if identical 1792 B cache already exists on disk */
	FILE *rf = fopen(path, "rb");
	if (rf != NULL) {
		cam3ad_eeprom_lsc_ioctl_t existing;
		size_t got = fread(&existing, 1u, sizeof(existing), rf);
		fclose(rf);
		if (got == sizeof(existing) && memcmp(&existing, pkt, sizeof(existing)) == 0) {
			return 0;
		}
	}
	char tmp_path[560];
	int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", path, (long)getpid());
	if (n <= 0 || (size_t)n >= sizeof(tmp_path)) {
		return -2;
	}
	FILE *wf = fopen(tmp_path, "wb");
	if (wf == NULL) {
		return -3;
	}
	size_t wn = fwrite(pkt, 1u, sizeof(*pkt), wf);
	int cl = fclose(wf);
	if (wn != sizeof(*pkt) || cl != 0) {
		(void)unlink(tmp_path);
		return -4;
	}
	(void)chmod(tmp_path, 0644);
	if (rename(tmp_path, path) != 0) {
		(void)unlink(tmp_path);
		return -5;
	}
	return 0;
}

int
cam3ad_m2_acquire_eeprom_lsc(uint32_t sensor_id, const char *override_path,
    const char *cache_path, cam3ad_ofe_eeprom_lsc_t *out, const char **out_source)
{
	if (out_source != NULL) {
		*out_source = "none";
	}
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (out == NULL) {
		return -1;
	}
	const uint32_t eff_sid = (sensor_id == 0u) ? 1u : sensor_id;
	const char *ov = (override_path != NULL && override_path[0] != '\0')
	    ? override_path : getenv(CAM3AD_M4_EEPROM_LSC_ENV);
	if (ov != NULL && ov[0] != '\0') {
		if (strcmp(ov, "none") == 0 || strcmp(ov, "off") == 0 || strcmp(ov, "0") == 0) {
			if (out_source != NULL) *out_source = "disabled";
			return 1;
		}
		int frc = cam3ad_m2_load_eeprom_lsc_file(ov, eff_sid, out);
		if (frc == 0 && out_source != NULL) {
			*out_source = "override_file";
		}
		return frc;
	}
	/* Factory 17x13 LSC EEPROM map (0x0024..0x070D) is calibrated for OV50E40 Wide (sid=1). */
	if (eff_sid != 1u) {
		return 1;
	}
#if defined(__APPLE__) && !defined(CAM3AD_M2_CDM_HOST_TEST)
	{
		int fd = open("/dev/redwood-camera", O_RDONLY | O_NONBLOCK);
		if (fd >= 0) {
			cam3ad_eeprom_lsc_ioctl_t pkt;
			memset(&pkt, 0, sizeof(pkt));
			pkt.sensor_id = eff_sid;
			int irc = ioctl(fd, CAMIOC_G_EEPROM_LSC, &pkt);
			close(fd);
			if (irc == 0 && pkt.probed != 0u && pkt.valid != 0u && pkt.flag == 0x01u &&
			    pkt.csum_ok != 0u) {
				if (cam3ad_m2_decode_eeprom_lsc_raw1768(pkt.raw, sizeof(pkt.raw),
				    eff_sid, true, pkt.csum_stored, out) == 0) {
					const char *cp = (cache_path != NULL && cache_path[0] != '\0')
					    ? cache_path : CAM3AD_OV50E40_EEPROM_LSC_CACHE_PATH;
					(void)cam3ad_m2_save_eeprom_lsc_cache(cp, &pkt);
					if (out_source != NULL) *out_source = "kernel_ioctl";
					return 0;
				}
			}
		}
	}
#endif
	const char *cp = (cache_path != NULL && cache_path[0] != '\0')
	    ? cache_path : CAM3AD_OV50E40_EEPROM_LSC_CACHE_PATH;
	int crc = cam3ad_m2_load_eeprom_lsc_file(cp, eff_sid, out);
	if (crc == 0 && out_source != NULL) {
		*out_source = "disk_cache";
	}
	return crc;
}

static void
m2_set_trig(float master[CAM3AD_HWLIQ_NUM_TRIGGERS], uint64_t mask[2], int idx, float val)
{
	if (idx < 0 || (uint32_t)idx >= CAM3AD_HWLIQ_NUM_TRIGGERS) {
		return;
	}
	master[idx] = isfinite(val) ? val : 0.0f;
	uint32_t u = (uint32_t)idx;
	mask[u >> 6] |= (1ULL << (u & 63u));
}

static void
m2_pack_scene_triggers(const cam3ad_m2_scene_cfg_t *scene,
    float master[CAM3AD_HWLIQ_NUM_TRIGGERS], uint64_t mask[2])
{
	memset(master, 0, sizeof(float) * CAM3AD_HWLIQ_NUM_TRIGGERS);
	mask[0] = 0ULL;
	mask[1] = 0ULL;
	if (scene == NULL) {
		return;
	}
	float lux  = (isfinite(scene->lux_index) && scene->lux_index >= 0.0f) ? scene->lux_index : 220.0f;
	float gain = (isfinite(scene->gain) && scene->gain >= 1.0f) ? scene->gain : 2.0f;
	float drc  = (isfinite(scene->drc_gain) && scene->drc_gain >= 1.0f) ? scene->drc_gain : 1.25f;
	float cct  = (isfinite(scene->cct) && scene->cct >= 1500.0f && scene->cct <= 15000.0f) ? scene->cct : 5200.0f;

	m2_set_trig(master, mask, CAM3AD_TRIG_LUX_IDX,             lux);
	m2_set_trig(master, mask, CAM3AD_TRIG_GAIN,                gain);
	m2_set_trig(master, mask, CAM3AD_TRIG_DRC_GAIN,            drc);
	m2_set_trig(master, mask, CAM3AD_TRIG_EXP_TIME_RATIO,      1.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_EXP_GAIN_RATIO,      1.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_AEC_EXP_SENS_RATIO,  1.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_CCT,                 cct);
	m2_set_trig(master, mask, CAM3AD_TRIG_HDR_MODE,            0.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_LENS_POSITION,       0.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_LENS_ZOOM,           1.0f);
	float led_sens = (scene->flash_on && isfinite(scene->led_sensitivity) && scene->led_sensitivity > 0.0f)
	    ? scene->led_sensitivity : (scene->flash_on ? 1.0f : 0.0f);
	float led_idx_f = scene->flash_on ? (float)(scene->led_idx ? scene->led_idx : 1u) : 0.0f;
	m2_set_trig(master, mask, CAM3AD_TRIG_LED_SENSITIVITY,     led_sens);
	m2_set_trig(master, mask, CAM3AD_TRIG_IFE_SCALE_RATIO,     1.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_EFFECTIVE_GAIN,      gain * drc);
	m2_set_trig(master, mask, CAM3AD_TRIG_PRE_NR_SCALE_RATIO,  1.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_POST_NR_SCALE_RATIO, 1.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_SR_SCALE_RATIO,      1.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_TOTAL_SCALE_RATIO,   1.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_T2T3_SENS_RATIO,     1.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_T1T2_SENS_RATIO,     1.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_INSTANCE,            0.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_COLOR_FORMAT,        0.0f);
	m2_set_trig(master, mask, CAM3AD_TRIG_LED_IDX,             led_idx_f);
}

/* ---- 2. Binary-Verified 5 Outer Struct Builders ---- */
int
cam3ad_m2_build_ofe_finalize_in(const cam3ad_m2_scene_cfg_t *scene,
    const cam3ad_ofe_port_cfg_t *in_ports, uint32_t num_in,
    const cam3ad_ofe_out_port_cfg_t *out_ports, uint32_t num_out,
    const cam3ad_ofe_sensor_mode_t *sensor_mode,
    cam3ad_ofe_finalize_profile_in_t *out)
{
	if (scene == NULL || in_ports == NULL || out_ports == NULL || sensor_mode == NULL || out == NULL) {
		return -1;
	}
	if (num_in == 0u || num_in > 0x3eu || num_out == 0u || num_out > 0x16u) {
		return -2;
	}
	if (sensor_mode->sensorPixelFormat >= 4u ||
	    sensor_mode->cropRight < sensor_mode->cropLeft ||
	    sensor_mode->cropBottom < sensor_mode->cropTop ||
	    sensor_mode->rawBitWidth < 8u || sensor_mode->rawBitWidth > 16u) {
		return -5;
	}
	for (uint32_t i = 0u; i < num_in; i++) {
		if (in_ports[i].portId == CAM3AD_OFE_IN_PORT_INVALID ||
		    in_ports[i].pImageFormat == NULL ||
		    in_ports[i].pImageBuffer == NULL ||
		    in_ports[i].isEnabled == 0u) {
			return -3;
		}
	}
	for (uint32_t i = 0u; i < num_out; i++) {
		if (out_ports[i].portId == CAM3AD_OFE_OUT_PORT_INVALID ||
		    out_ports[i].pImageFormat == NULL ||
		    out_ports[i].ppImageBuffer == NULL ||
		    *out_ports[i].ppImageBuffer == NULL ||
		    out_ports[i].numBuffers == 0u ||
		    out_ports[i].isEnabled == 0u) {
			return -4;
		}
	}
	memset(out, 0, sizeof(*out));
	out->pInputPorts = in_ports;
	out->numInputPorts = num_in;
	out->pOutputPorts = out_ports;
	out->numOutputPorts = num_out;
	out->numCameraGroups = 1u;
	out->fps = scene->fps ? scene->fps : 30u;
	out->pSensorMode = sensor_mode;
	out->maxBatchSize = 1u;
	out->sysCacheSCID = CAM3AD_OFE_SYSCACHE_SCID_NONE;
	out->profileFlags = 0u; /* mainOut = Display */
	out->maxSrScaling = 1.0f;
	out->initStripingLibrary = 1u;
	return 0;
}

int
cam3ad_m2_build_ofe_setup_in(const uint32_t *dev_indices, int32_t h_session,
    uint32_t max_buf_count, uint32_t setup_stage,
    cam3ad_ofe_setup_device_res_in_t *out)
{
	if (dev_indices == NULL || out == NULL || setup_stage > 1u || max_buf_count == 0u) {
		return -1;
	}
	memset(out, 0, sizeof(*out));
	out->hDeviceOut = 0;
	out->pDeviceIndices = dev_indices;
	out->hCSLSession = h_session;
	out->isSecureMode = 0u;
	out->maxBufferCount = max_buf_count;
	out->setupStage = setup_stage;
	return 0;
}

int
cam3ad_m2_build_ofe_execute_in(const cam3ad_m2_scene_cfg_t *scene,
    const cam3ad_chi_tuning_mode_param_t *tuning_mode, void *tdm,
    const cam3ad_ofe_sensor_mode_t *sensor_mode, const void *p_in_format,
    const cam3ad_ofe_exec_port_t *in_io, uint32_t num_in,
    const cam3ad_ofe_exec_out_port_t *out_io, uint32_t num_out,
    cam3ad_m2_ofe_exec_scratch_t *scratch,
    cam3ad_ofe_hwl_execute_in_t *out)
{
	if (scene == NULL || tuning_mode == NULL || sensor_mode == NULL || p_in_format == NULL ||
	    in_io == NULL || out_io == NULL || scratch == NULL || out == NULL) {
		return -1;
	}
	if (num_in == 0u || num_in > 8u || num_out == 0u) {
		return -2;
	}
	if (sensor_mode->sensorPixelFormat >= 4u ||
	    sensor_mode->rawBitWidth < 8u || sensor_mode->rawBitWidth > 16u) {
		return -5;
	}
	for (uint32_t i = 0u; i < num_in; i++) {
		if (in_io[i].pImageBuffer == NULL) {
			return -3;
		}
	}
	for (uint32_t i = 0u; i < num_out; i++) {
		if (out_io[i].ppImageBuffer == NULL || *out_io[i].ppImageBuffer == NULL ||
		    out_io[i].pFence == NULL || *out_io[i].pFence == 0) {
			return -4;
		}
	}
	memset(scratch, 0, sizeof(*scratch));
	m2_pack_scene_triggers(scene, scratch->trigger_cur, scratch->trigger_mask);
	/* Keep scratch->trigger_prev zeroed on frame 1 so FillMasterTriggerDataMask marks all active triggers changed. */
	for (uint32_t i = 0u; i < num_in; i++) {
		scratch->geolib_in_ports[i].portId       = in_io[i].portId;
		scratch->geolib_in_ports[i].pImageFormat = p_in_format;
		scratch->geolib_in_ports[i].pImageBuffer = in_io[i].pImageBuffer;
		scratch->geolib_in_ports[i].isEnabled    = 1u;
	}

	uint32_t w = scene->width ? scene->width : 4096u;
	uint32_t h = scene->height ? scene->height : 3072u;
	/* Decouple digitalGain (1.0f) from drc_gain (TRIG_DRC_GAIN):
	 * Passing drc_gain=1.25f into +0x100/+0x1bc scaled WB14 0x00d4d0 to 0x14002000 instead of 0x100021f4! */
	float lux_val      = (isfinite(scene->lux_index) && scene->lux_index >= 0.0f) ? scene->lux_index : 220.0f;
	float plux_val     = (isfinite(scene->prev_lux_index) && scene->prev_lux_index > 0.0f)
	    ? scene->prev_lux_index : lux_val;
	float gain_val     = (isfinite(scene->gain) && scene->gain >= 1.0f) ? scene->gain : 2.0f;
	float drc_val      = (isfinite(scene->drc_gain) && scene->drc_gain >= 1.0f) ? scene->drc_gain : 1.25f;
	float ofe_drc_dark = (isfinite(scene->ofe_drc_gain_dark) && scene->ofe_drc_gain_dark >= 1.0f)
	    ? scene->ofe_drc_gain_dark : 1.0f;
	float dig_gain = (isfinite(scene->digital_gain) && scene->digital_gain >= 1.0f && scene->digital_gain <= 8.0f)
	    ? scene->digital_gain : 1.0f;
	float bls_dig_gain = (isfinite(scene->bls_digital_gain) && scene->bls_digital_gain >= 0.5f && scene->bls_digital_gain <= 16.0f)
	    ? scene->bls_digital_gain : dig_gain;
	/* Allow R/B gains down to 0.5x for warm tungsten (2400K-2800K) and deep blue scenes (matching cam3ad_main.c) */
	float awb_r    = (isfinite(scene->awb_gain_r) && scene->awb_gain_r >= 0.5f && scene->awb_gain_r <= 8.0f)
	    ? scene->awb_gain_r : 1.8f;
	float awb_g    = (isfinite(scene->awb_gain_g) && scene->awb_gain_g >= 0.5f && scene->awb_gain_g <= 4.0f)
	    ? scene->awb_gain_g : 1.0f;
	float awb_b    = (isfinite(scene->awb_gain_b) && scene->awb_gain_b >= 0.5f && scene->awb_gain_b <= 8.0f)
	    ? scene->awb_gain_b : 1.6f;
	float cct_val  = (isfinite(scene->cct) && scene->cct >= 1500.0f && scene->cct <= 15000.0f)
	    ? scene->cct : 5200.0f;

	memset(out, 0, sizeof(*out));
	out->isRealTime = 0u;
	out->isMultiCamera = 0u;
	out->requestId = scene->request_id ? scene->request_id : 1ULL;
	out->activeGroupIdx = 0u;
	/* Binary-verified @ libcamxofehwl.so:0xe5030->0xc7bb8->0x76628/0x7686c (PatchPassImageBuffers)
	 * & 0xe554c->0x75f28 (FillFrameProcessCmd HFI cmd0+0x18): MUST be 1u for single-frame so
	 * Stock OFE emits all 38 IO + SCRATCH_IO cam_patch_desc relocations (118 -> 156)! */
	out->numBatchedFrames = 1u;
	out->batchIndex = 0u;
	out->passIndex = 0u;
	/* Binary-verified @ libcamxofehwl.so:0xe3690..0xe36a0:
	 *   +0x0028 = pTuningDataManager (checked non-NULL!), +0x0030 = pTuningModeParam (60 B).
	 *   +0x0c28 = pTransformMatrix (3x3 float homography; MUST be NULL for 1-cam!). */
	out->pTuningDataManager = tdm;
	out->pTuningModeParam = tuning_mode;
	out->cameraId = scene->camera_id;
	out->profileId = 0u;
	/* Binary-verified @ libcamxofehwl.so:0xd35a4, 0xe22e8 & 0x2eea8:
	 *   +0x0048 = domainId (0), +0x004c = groupIndex (0, indexes m_pGeoLibInitInputs[groupIndex]!). */
	out->domainId = 0u;
	out->groupIndex = 0u;
	/* Binary-verified @ 0xe3770 (FillMasterTriggerDataMask) & 0xe5238..0xe523c (unconditional write to [p+0x60]+4!) */
	out->pTriggerDataCur = scratch->trigger_cur;
	out->pTriggerDataPrev = scratch->trigger_prev;
	/* Binary-verified @ FillGeoLibFrameInputSizes 0xd47e0..0xd4978 (48 B/elem, count >= 1!) */
	out->pGeoLibInputPorts = scratch->geolib_in_ports;
	out->numGeoLibInputPorts = num_in;
	/* Binary-verified Anchor Bayer PSM gates (abfbincorr45 0x86bd8, cg142 0x8f060/0x8f260,
	 * lsc502 0x9ee00, pdpc33 0xa3120/0xa3304, wb14 0xa8120): CFA=0 (Bayer), isBayerProcessDone=0! */
	out->primaryInputPortCFAPattern = 0u;
	out->isBayerProcessDone = 0u;
	out->pInputConfigIO = in_io;
	out->pOutputConfigIO = out_io;
	out->numInputConfigIO = num_in;
	out->numOutputConfigIO = num_out;
	/* Binary-verified @ OFEHWLSWTMC::FillDependenceData (0xa6440..0xa6564) & OFEHWLLSC502 (0x9ebf8..0x9ec30):
	 * Populate luxIndex (+0xb8), prevLuxIndex (+0xc0), drcGain (+0xc8), drcGainDark (+0xcc),
	 * highlightKeepEnable (+0x1ac), gtmCompensationEnable (+0x1ad), and scaleRatioWB (+0x1b4) so
	 * tmc20_sw_v2 computes real GTM133 (4 DMIs) + LTM203 (8 DMIs) tone-mapping LUTs instead of flat identity! */
	out->lscAecGain            = gain_val;
	out->luxIndex              = lux_val;
	out->prevLuxIndex          = plux_val;
	out->lscDrcGain            = drc_val;
	out->drcGain               = drc_val;
	out->drcGainDark           = ofe_drc_dark;
	/* Binary-verified @ lsc502 (0x9eee0..0x9ef3c), cg142 (0x8ee98 -> +0x178), wb14 (0xa7fa8..0xa820c -> +0x204/+0x2b0),
	 * cc131 (0x8e658..0x8e68c) & OFENode (0xac90c0..0xac9ccc):
	 * Populate digitalGain/blsDigitalGain/drcOrDigitalGain=1.0f, AWB G/B/R gains, CCT, isAutoWBCCMode=1 (+0x204),
	 * LSC/ABF sensor crop, wbUseUnityGains=0, lscSensorCropValid=1 (+0x8e8), and rawPipelineMode=1 (+0x9b0)! */
	out->digitalGain           = dig_gain;
	out->awbGainG              = awb_g;
	out->awbGainB              = awb_b;
	out->awbGainR              = awb_r;
	out->awbCCT                = cct_val;
	out->blsDigitalGain        = bls_dig_gain; /* +0x0178: CG142 @ 0x8ee98 (decoupled from WB14 digitalGain!) */
	if (scene->is_isz_2x) {
		/* True 2x In-Sensor Zoom (OV50E40 Mode 0 8192x6144 QBC Remosaic + CSID-Lite0
		 * center crop [2048..6143] x [1536..4607] -> 4096x3072): binary-verified
		 * libcamxofehwl.so OFEHWLLSC502 (0x9dddc..0x9de3c, 0x9ef54..0x9f114) resamples
		 * the full-sensor 17x13 Chromatix LSC mesh onto the center 50% sub-grid. */
		out->sensorCropFullWidth   = w * 2u;
		out->sensorCropFullHeight  = h * 2u;
		out->sensorCropOutWidth    = w;
		out->sensorCropOutHeight   = h;
		out->sensorCropOffsetX     = w / 2u;
		out->sensorCropOffsetY     = h / 2u;
		out->sensorCropScaleX      = 1u;
		out->sensorCropScaleY      = 1u;
		out->sensorCropBinning     = 1u;
	} else {
		out->sensorCropFullWidth   = w;
		out->sensorCropFullHeight  = h;
		out->sensorCropOutWidth    = w;
		out->sensorCropOutHeight   = h;
		out->sensorCropOffsetX     = 0u;
		out->sensorCropOffsetY     = 0u;
		out->sensorCropScaleX      = 1u;
		out->sensorCropScaleY      = 1u;
		out->sensorCropBinning     = 1u;
	}
	out->highlightKeepEnable   = 0u;       /* +0x01ac: SWTMC @ 0xa6530 */
	out->gtmCompensationEnable = 0u;       /* +0x01ad: SWTMC @ 0xa653c */
	out->scaleRatioWB          = 1.0f;     /* +0x01b4: SWTMC @ 0xa6484 */
	out->wbUseUnityGains       = 0u;
	out->drcOrDigitalGain      = dig_gain;
	out->satZoomScale          = 1.0f;
	out->longResidualOffset    = 0u;
	out->shortResidualOffset   = 0u;
	if (scene->has_dynamic_black_level) {
		for (int c = 0; c < 4; c++) {
			float bl = (isfinite(scene->dynamic_black_level[c]) && scene->dynamic_black_level[c] >= 0.0f)
			    ? scene->dynamic_black_level[c] : 0.0f;
			out->dynamicBlackLevelShort[c] = bl;
			out->dynamicBlackLevelLong[c]  = bl;
		}
	}
	out->ccManualMode          = 0u;       /* +0x0200: Auto CC131 (@ 0x8e68c) */
	out->isAutoWBCCMode        = 1u;       /* +0x0204: Auto WB14/CC131 (@ 0xa8168 & 0x8e658; fixes 0x00d868..70=0!) */
	out->postRawBoostMode           = scene->post_raw_boost_mode;
	out->postRawSensitivityBoostPct = scene->post_raw_sensitivity_boost_pct;
	out->postRawDigitalGainF        = (isfinite(scene->post_raw_digital_gain) && scene->post_raw_digital_gain > 0.0f)
	    ? scene->post_raw_digital_gain : 0.0f;
	out->postRawInternalGainF       = (isfinite(scene->post_raw_internal_gain) && scene->post_raw_internal_gain > 0.0f)
	    ? scene->post_raw_internal_gain : 0.0f;
	out->wbManualMode               = 0u;  /* +0x02b0: Auto AWB (@ 0xa81b8) */
	out->wbManualGainR              = awb_r; /* +0x02b4: Manual WB fallback (@ 0xa7f94) */
	out->wbManualGainG              = awb_g; /* +0x02b8: Manual WB fallback (@ 0xa7f88) */
	out->wbManualGainB              = awb_b; /* +0x02c0: Manual WB fallback (@ 0xa7f90) */
	out->lscSensorCropValid         = 1u;
	if (scene->p_tintless_stats != NULL &&
	    (scene->p_tintless_stats->flags & CAM3AD_OFE_TINTLESS_FLAG_BG_VALID) != 0u) {
		const bool is_64x48 = (scene->p_tintless_stats->numCells == CAM3AD_OFE_TINTLESS_GRID_CELLS);
		const uint32_t tl_cols = is_64x48
		    ? CAM3AD_OFE_TINTLESS_GRID_COLS : CAM3AD_OFE_TINTLESS_32X24_COLS;
		const uint32_t tl_rows = is_64x48
		    ? CAM3AD_OFE_TINTLESS_GRID_ROWS : CAM3AD_OFE_TINTLESS_32X24_ROWS;
		uint32_t tl_subw = (w / tl_cols) & ~1u;
		uint32_t tl_subh = (h / tl_rows) & ~1u;
		if (tl_subw < 2u) tl_subw = 2u;
		if (tl_subh < 2u) tl_subh = 2u;
		out->tintlessAwbGains[0]     = awb_r;
		out->tintlessAwbGains[1]     = awb_g;
		out->tintlessAwbGains[2]     = awb_b;
		out->tintlessAwbScale[0]     = 1.0f;
		out->tintlessAwbScale[1]     = 1.0f;
		out->tintlessAwbScale[2]     = 1.0f;
		out->tintlessBgNumCols       = tl_cols;
		out->tintlessBgNumRows       = tl_rows;
		out->tintlessBgBitDepth      = 14u;
		out->tintlessBgSubgridHeight = tl_subh;
		out->tintlessBgSubgridWidth  = tl_subw;
		out->pTintlessStats          = scene->p_tintless_stats;
	} else {
		out->pTintlessStats          = NULL;
	}
	out->pLTMStats                  = NULL;
	if (scene->p_eeprom_lsc != NULL && scene->p_eeprom_lsc->valid != 0u) {
		/* Binary-verified libcamxofehwl.so:0x9e758..0x9e838 (TranslateCalibrationTableToCommonLibrary)
		 * & libhwliqinterface2.so:0x87f6c..0x880a0: feed factory 17x13 EEPROM LSC table into
		 * OFEHWLLSC502 so ratio = lscgolden502_ofe_v2 / EEPROM calibrates the Chromatix mesh! */
		scratch->lsc_calib_entry.type  = CAM3AD_OFE_EXTRA_CFG_TYPE_LSC_CALIB;
		scratch->lsc_calib_entry.pad04 = 0u;
		scratch->lsc_calib_entry.pR    = scene->p_eeprom_lsc->r;
		scratch->lsc_calib_entry.pGr   = scene->p_eeprom_lsc->gr;
		scratch->lsc_calib_entry.pGb   = scene->p_eeprom_lsc->gb;
		scratch->lsc_calib_entry.pB    = scene->p_eeprom_lsc->b;
		out->numExtraConfigs           = 1u;
		out->pExtraConfigs             = &scratch->lsc_calib_entry;
	} else {
		out->numExtraConfigs           = 0u;
		out->pExtraConfigs             = NULL;
	}
	/* Binary-verified @ 0x8de98, 0x8f224, 0x8f6b4, 0x92e74, 0x9f1bc, 0xa5cb4 & 0x9de2c (k=20):
	 * Unconditionally dereferenced (NO cbz!) by OFE IQ modules for +0x00 Bayer, +0x60 rawBitWidth,
	 * AND k=20 reads u32 [pSensorMode + 0x888]! Back with 0x900 B zeroed buffer to eliminate stack OOB! */
	memcpy(scratch->sensor_mode_ext, sensor_mode, sizeof(*sensor_mode));
	out->pSensorMode = (const cam3ad_ofe_sensor_mode_t *)(const void *)scratch->sensor_mode_ext;
	/* Binary-verified @ libcamxofehwl.so:0xa9c00..0xa9c08 (k=30): ldr x8,[x24,#0x958]; ldr w9,[x8,#0x14] (NO cbz!). */
	out->pExtraIQ0958 = scratch->extra_iq_0958;
	out->rawPipelineMode = 1u; /* Normal single-exposure Bayer RAW (OFENode @ 0xabe638) */
	/* Binary-verified @ FillGeoLibFrameInput 0xd374c..0xd3798 & 0xd55a8..0xd569c (log 0x229de):
	 * parentCropWindow {0, 0, w, h}, refCropWindow {w, h} -> scaleFactor = [1.0, 1.0] (no 0/0 NaN!). */
	out->parentCropLeft   = 0;
	out->parentCropTop    = 0;
	out->parentCropWidth  = (int32_t)w;
	out->parentCropHeight = (int32_t)h;
	out->refCropWidth     = (int32_t)w;
	out->refCropHeight    = (int32_t)h;
	/* Binary-verified @ 0xd4250, 0xd4318, 0xd45a0..0xd45d8, 0x8f13c & 0x906bc:
	 * Per-pass CamX::ImageFormat* translated via 0xd1a10 -> NcLib inputFormat (fixes rc=67108866!). */
	out->pPassInputFormat[0] = p_in_format;
	out->pPassInputFormat[1] = p_in_format;
	out->pPassInputFormat[2] = p_in_format;
	/* Binary-verified @ 0xe5348..0xe534c (+0xa28), OFEIQModule::Execute 0x9a824..0x9a848 (+0xa30 & +0xc30),
	 * 0xe37dc..0xe37e4 (+0xa40 reconfigFlags == 1 REQUIRED to execute OFEPass::ReconfigIO on all 7 passes,
	 * sl_v2_run_striping, CalculateClockBW @ 0xe4ad0, and per-pass IQModule::Execute @ 0xe5180!),
	 * and unconditional ldr w9,[x8] @ 0x8c9b8..0x8c9bc (+0xc00 pManualControlData, >=0x6400 B)! */
	/* Wave 22: Disable Stock libofestriping.so per-frame StripingDump_OFE_*.txt disk dump by default!
	 * Zero-filled sim_flags[+0x48] == 0 means SL_V2_DUMP_ALL in libofestriping.so @ 0x43708, which
	 * dumped 288 files / 112.5 MiB into /private/var/hakios/cam3a/. Setting 2u (SL_V2_DUMP_DISABLED)
	 * eliminates all StripingDump fopen/fprintf I/O while keeping OFE striping output bit-identical.
	 * Opt-in debug override: CAM3AD_ALLOW_STRIPING_DUMP=1 restores 0u (DUMP_ALL). */
	{
		const char *allow_dump = getenv("CAM3AD_ALLOW_STRIPING_DUMP");
		uint32_t dump_mode = (allow_dump != NULL && allow_dump[0] == '1' && allow_dump[1] == '\0')
		    ? CAM3AD_OFE_STRIPING_DUMP_MODE_ALL
		    : CAM3AD_OFE_STRIPING_DUMP_MODE_DISABLED;
		_Static_assert(sizeof(scratch->sim_flags) >= CAM3AD_OFE_SIM_FLAGS_STRIPING_DUMP_MODE_OFF + sizeof(uint32_t),
		    "sim_flags too small for OFEStripingDumpMode @+0x48");
		memcpy(scratch->sim_flags + CAM3AD_OFE_SIM_FLAGS_STRIPING_DUMP_MODE_OFF,
		    &dump_mode, sizeof(dump_mode));
	}
	out->pSimInputFlags = scratch->sim_flags;
	out->pTriggerMask = scratch->trigger_mask;
	out->reconfigFlags = 1u;
	out->pManualControlData = scratch->manual_ctrl;
	out->pTransformMatrix = NULL;
	out->forceTuningUpdate = 1u;
	return 0;
}

int
cam3ad_m2_init_ofe_execute_out(cam3ad_m2_ofe_exec_scratch_t *scratch,
    cam3ad_ofe_hwl_execute_out_t *out)
{
	if (scratch == NULL || out == NULL) {
		return -1;
	}
	memset(out, 0, sizeof(*out));
	memset(scratch->tmc_output_data, 0, sizeof(scratch->tmc_output_data));
	/* Binary-verified @ libcamxofehwl.so:0xe34c8/0xe36a4/0xe526c/0xba9c4 & 0xa6a34..0xa6a3c (LR=0x9a33c):
	 * tmc20_sw_v2 unconditionally loads *(void **)(pOut + 0x3b8) and reads [+0x08..+0x1414]! */
	out->pTMCOutputData = scratch->tmc_output_data;
	return 0;
}

static bool
m2_buf_nonzero(const uint8_t *p, size_t n)
{
	if (p == NULL) {
		return false;
	}
	for (size_t i = 0u; i < n; i++) {
		if (p[i] != 0u) {
			return true;
		}
	}
	return false;
}

void
cam3ad_m2_extract_ofe_handoff(const cam3ad_ofe_hwl_execute_out_t *ofe_out,
    cam3ad_m2_ofe_to_ipe_handoff_t *handoff)
{
	if (handoff == NULL) {
		return;
	}
	memset(handoff, 0, sizeof(*handoff));
	if (ofe_out == NULL) {
		return;
	}
	if (ofe_out->pTMCOutputData != NULL &&
	    m2_buf_nonzero((const uint8_t *)ofe_out->pTMCOutputData, CAM3AD_OFE_TMC_OUTPUT_BYTES)) {
		memcpy(handoff->tmc_output, ofe_out->pTMCOutputData, CAM3AD_OFE_TMC_OUTPUT_BYTES);
		handoff->has_tmc = true;
	}
	if (m2_buf_nonzero(ofe_out->offlineGammaOutput, CAM3AD_OFE_GAMMA_OUTPUT_BYTES)) {
		memcpy(handoff->gamma_output, ofe_out->offlineGammaOutput, CAM3AD_OFE_GAMMA_OUTPUT_BYTES);
		handoff->has_gamma = true;
	}
	if (m2_buf_nonzero(ofe_out->offlineUVGammaInfo, CAM3AD_OFE_UVGAMMA_INFO_BYTES)) {
		memcpy(handoff->uvgamma_info, ofe_out->offlineUVGammaInfo, CAM3AD_OFE_UVGAMMA_INFO_BYTES);
		handoff->has_uvgamma = true;
	}
	if (m2_buf_nonzero(ofe_out->offlineGTMInfo, CAM3AD_OFE_GTM_INFO_BYTES)) {
		memcpy(handoff->gtm_info, ofe_out->offlineGTMInfo, CAM3AD_OFE_GTM_INFO_BYTES);
		handoff->has_gtm = true;
	}
	handoff->valid = (handoff->has_tmc || handoff->has_gamma ||
	                  handoff->has_uvgamma || handoff->has_gtm);
}

void
cam3ad_m2_merge_ofe_handoff(const cam3ad_ofe_hwl_execute_out_t *ofe_out,
    bool preserve_cached, cam3ad_m2_ofe_to_ipe_handoff_t *handoff)
{
	if (handoff == NULL) {
		return;
	}
	if (!preserve_cached) {
		cam3ad_m2_extract_ofe_handoff(ofe_out, handoff);
		return;
	}
	if (ofe_out == NULL) {
		return;
	}
	/* Warm IQ cache hit (forceTuningUpdate==0): preserve prior handoff fields for any
	 * OFE IQ module (SWTMC/Gamma/UVGamma/GTM) that reused its cached CDM without rewriting
	 * ofe_out, while still absorbing any freshly recomputed non-zero fields. */
	if (ofe_out->pTMCOutputData != NULL &&
	    m2_buf_nonzero((const uint8_t *)ofe_out->pTMCOutputData, CAM3AD_OFE_TMC_OUTPUT_BYTES)) {
		memcpy(handoff->tmc_output, ofe_out->pTMCOutputData, CAM3AD_OFE_TMC_OUTPUT_BYTES);
		handoff->has_tmc = true;
	}
	if (m2_buf_nonzero(ofe_out->offlineGammaOutput, CAM3AD_OFE_GAMMA_OUTPUT_BYTES)) {
		memcpy(handoff->gamma_output, ofe_out->offlineGammaOutput, CAM3AD_OFE_GAMMA_OUTPUT_BYTES);
		handoff->has_gamma = true;
	}
	if (m2_buf_nonzero(ofe_out->offlineUVGammaInfo, CAM3AD_OFE_UVGAMMA_INFO_BYTES)) {
		memcpy(handoff->uvgamma_info, ofe_out->offlineUVGammaInfo, CAM3AD_OFE_UVGAMMA_INFO_BYTES);
		handoff->has_uvgamma = true;
	}
	if (m2_buf_nonzero(ofe_out->offlineGTMInfo, CAM3AD_OFE_GTM_INFO_BYTES)) {
		memcpy(handoff->gtm_info, ofe_out->offlineGTMInfo, CAM3AD_OFE_GTM_INFO_BYTES);
		handoff->has_gtm = true;
	}
	handoff->valid = (handoff->has_tmc || handoff->has_gamma ||
	                  handoff->has_uvgamma || handoff->has_gtm);
}

void
cam3ad_m2_apply_ofe_handoff_to_ipe(const cam3ad_m2_ofe_to_ipe_handoff_t *handoff_or_null,
    cam3ad_m2_ipe_substructs_t *arena)
{
	if (arena == NULL) {
		return;
	}
	/* 1. TMCOutput (0x140c B) -> pIQModuleTMCData + 0x6818 (binary-verified @ 0x183154 & 0x277620) */
	uint8_t *tmc_dst = arena->iq_tmc + 0x6818u;
	if (handoff_or_null != NULL && handoff_or_null->has_tmc) {
		memcpy(tmc_dst, handoff_or_null->tmc_output, CAM3AD_OFE_TMC_OUTPUT_BYTES);
	} else {
		memset(tmc_dst, 0, CAM3AD_OFE_TMC_OUTPUT_BYTES);
		uint32_t tmc_en = 1u;
		uint8_t  gtm_en = 1u;
		uint8_t  ltm_en = 1u;
		float    gtm_pct = 0.2f;
		float    ltm_pct = 0.8f;
		memcpy(tmc_dst + 0x00u, &tmc_en, sizeof(tmc_en));
		tmc_dst[0x04u] = gtm_en;
		tmc_dst[0x05u] = ltm_en;
		memcpy(tmc_dst + 0x08u, &gtm_pct, sizeof(gtm_pct));
		memcpy(tmc_dst + 0x0cu, &ltm_pct, sizeof(ltm_pct));
	}

	/* 2. OfflineGammaOutput (0x0404 B) -> pIQModuleGammaData + 0x00 (+0x408 ptr = NULL @ 0x17db74) */
	if (handoff_or_null != NULL && handoff_or_null->has_gamma) {
		memcpy(arena->iq_gamma, handoff_or_null->gamma_output, CAM3AD_OFE_GAMMA_OUTPUT_BYTES);
	} else {
		memset(arena->iq_gamma, 0, CAM3AD_OFE_GAMMA_OUTPUT_BYTES);
		uint32_t gamma_valid = 1u;
		memcpy(arena->iq_gamma + 0x00u, &gamma_valid, sizeof(gamma_valid));
		for (uint32_t i = 0u; i < 256u; i++) {
			uint32_t v = (i * 1023u) / 255u;
			memcpy(arena->iq_gamma + 0x04u + (size_t)i * sizeof(uint32_t), &v, sizeof(v));
		}
	}
	void *null_ptr = NULL;
	memcpy(arena->iq_gamma + 0x408u, &null_ptr, sizeof(null_ptr));
	/* Binary-verified #666 @ libcamxhwlipedriver.so:0x2786ac..0x2788fc (LR=0x126254):
	 * When OfflineGammaOutput.valid != 0, IPE loads *(void **)(pIQModuleGammaData + 0x828)
	 * unguarded (NO cbz!) and reads 256 u32 entries from [+0x04..+0x403] (caused SIGSEGV far=0x4!). */
	void *p_gamma_828 = (void *)arena->iq_gamma;
	memcpy(arena->iq_gamma + 0x828u, &p_gamma_828, sizeof(p_gamma_828));

	/* 3. OfflineUVGammaInfo (0x0208 B) -> pIQModuleUVGammaData + 0x00 (Slot B ramp {0,8,16,24,32,...}) */
	if (handoff_or_null != NULL && handoff_or_null->has_uvgamma) {
		memcpy(arena->iq_uvgamma, handoff_or_null->uvgamma_info, CAM3AD_OFE_UVGAMMA_INFO_BYTES);
	} else {
		memset(arena->iq_uvgamma, 0, CAM3AD_OFE_UVGAMMA_INFO_BYTES);
		uint32_t uv_valid = 1u;
		memcpy(arena->iq_uvgamma + 0x00u, &uv_valid, sizeof(uv_valid));
		for (uint32_t i = 0u; i < 128u; i++) {
			uint32_t v = i * 8u;
			memcpy(arena->iq_uvgamma + 0x04u + (size_t)i * sizeof(uint32_t), &v, sizeof(v));
		}
	}
	/* Binary-verified @ libcamxhwlipedriver.so:0x291188..0x29119c (IPEHWLUVGamma101P):
	 * When [pExtraFrameData+0x30]==1, UVGamma dereferences *(void **)(pIQModuleUVGammaData + 0x208)
	 * and reads 128 u32 entries from [+0x04..+0x203]. Mirror iq_gamma+0x828 self-pointer. */
	void *p_uvgamma_208 = (void *)arena->iq_uvgamma;
	memcpy(arena->iq_uvgamma + 0x208u, &p_uvgamma_208, sizeof(p_uvgamma_208));

	/* 4. OfflineGTMInfo (0x1510 B) -> pIQModuleGTMData + 0x00 (+0x1510 ptr = NULL @ 0x277618) */
	if (handoff_or_null != NULL && handoff_or_null->has_gtm) {
		memcpy(arena->iq_gtm, handoff_or_null->gtm_info, CAM3AD_OFE_GTM_INFO_BYTES);
	} else {
		memset(arena->iq_gtm, 0, CAM3AD_OFE_GTM_INFO_BYTES);
		for (uint32_t i = 0u; i < 256u; i++) {
			float f = (float)i / 255.0f;
			memcpy(arena->iq_gtm + (size_t)i * sizeof(float), &f, sizeof(f));
		}
		uint32_t y_slope_q = 30u;
		uint32_t y_base    = 69590u;
		uint32_t ife_adj   = 0u;
		uint32_t bps_adj   = 0u;
		uint32_t ofe_adj   = 1u;
		uint32_t gtm_sz    = 256u;
		memcpy(arena->iq_gtm + 0x0800u, &y_slope_q, sizeof(y_slope_q));
		memcpy(arena->iq_gtm + 0x0804u, &y_base,    sizeof(y_base));
		arena->iq_gtm[0x1000u] = 1u; /* gtmEnable */
		arena->iq_gtm[0x1001u] = 1u; /* ltmEnable */
		memcpy(arena->iq_gtm + 0x1100u, &ife_adj,   sizeof(ife_adj));
		memcpy(arena->iq_gtm + 0x1104u, &bps_adj,   sizeof(bps_adj));
		memcpy(arena->iq_gtm + 0x1108u, &ofe_adj,   sizeof(ofe_adj));
		memcpy(arena->iq_gtm + 0x110cu, &gtm_sz,    sizeof(gtm_sz));
	}
	memcpy(arena->iq_gtm + 0x1510u, &null_ptr, sizeof(null_ptr));
}

int
cam3ad_m2_build_ipe_configure_in(const cam3ad_m2_scene_cfg_t *scene,
    const cam3ad_ipe_port_cfg_t *in_ports, uint32_t num_in,
    const cam3ad_ipe_port_cfg_t *out_ports, uint32_t num_out,
    int32_t dev_index, int32_t h_session, const char *node_name,
    cam3ad_ipe_hw_configure_in_t *out)
{
	if (scene == NULL || in_ports == NULL || out_ports == NULL || out == NULL) {
		return -1;
	}
	if (num_in == 0u || num_in > 8u || num_out == 0u || num_out > 6u) {
		return -2;
	}
	for (uint32_t i = 0u; i < num_in; i++) {
		if (in_ports[i].pImageFormat == NULL) {
			return -3;
		}
	}
	for (uint32_t i = 0u; i < num_out; i++) {
		if (out_ports[i].pImageFormat == NULL) {
			return -4;
		}
	}
	memset(out, 0, sizeof(*out));
	out->numBatchedFrames = 1u;
	/* Binary-verified @ libcamxhwlipedriver.so:0x174bd0..0x1755c0 (CreateIPEGenericCommandBufferManagers):
	 * [pIn + 0x04] -> [this + 0xff8] multiplies every CmdBufferManager::InitializePool totalSize!
	 * Setting 0 yields CSLAlloc(size=0) -> CamxResultEInvalidArg (4) -> Out of memory. */
	out->maxBufferCount = 4u;
	/* Binary-verified @ libcamxhwlipedriver.so:0x17316c & 0x173614..0x173634 (NeedInternalMultipass):
	 * [pIn + 0x08] -> [this + 0x1fb4] is numPasses (supplied input pyramid passes, 4 for Full/DS4/DS16/DS64).
	 * NeedInternalMultipass compares maxSupportedPasses (4) <= numPasses: passing 0 forced needInternalMultipass=1,
	 * spawning extra InternalDSPass (DSX101 0x008800..0x008a00, +704 writes, 12 DSX DMIs, frame_cycles=8.55M);
	 * passing 4u skips InternalDSPass completely (0 DSX101 writes, matching Slot B frame_cycles ~ 5.34M)! */
	out->numPasses = (num_in >= 1u && num_in <= 4u) ? num_in : 4u;
	/* Binary-verified @ libcamxhwlipedriver.so:0x173128..0x173144 & 0x185d3c..0x185e64:
	 * [pIn + 0x10] -> [this + 0xfac] = batchSize (multiplies targetCompletionTimeInNs; MUST be >= 1!).
	 * [pIn + 0x14] -> [this + 0xf98] = fps (target frame rate divisor for budgetNS & BW). */
	out->batchSize = 1u;
	out->fps = scene->fps ? scene->fps : 30u;
	out->isSecureMode = 0u;
	/* Binary-verified Stock ZSLSnapshot IPEHWConfigureData (camera.qcom.sm8750.so & libcamxhwlipedriver.so):
	 *   +0x1c = 1u (isStreamIntentSnapshot), +0x40 = 0xFFFFFFFFFFFFFFFFULL (IQ mask), +0x48 = 0x7ULL (post mask) */
	out->cameraIdFlags = 1u;
	out->numInputPorts = num_in;
	out->numOutputPorts = num_out;
	out->pInputPorts = in_ports;
	out->pOutputPorts = out_ports;
	out->featureMask0 = CAM3AD_IPE_DEFAULT_IQ_MODULE_MASK;
	out->featureMask1 = CAM3AD_IPE_DEFAULT_POST_MODULE_MASK;
	out->deviceIndex = dev_index;
	out->pNodeName = (node_name != NULL && node_name[0] != '\0') ? node_name : "IPE680_TITAN980";
	out->hCSLSession = h_session;
	out->isRealTime = 0u; /* offline still / 5F-MFNR */
	/* Binary-verified @ libcamxhwlipedriver.so:0x1731bc..0x1731d4, 0x147cf4..0x147e48, 0x13da70 & 0x1459c0..0x145a48:
	 * HWConfigure overwrites [this + 0x38] (m_profile!) from [pIn + 0x0930].
	 * profile = 0 (IPEProfileIdDefault) selects Pass ID 5 (IPEGenericPassDefault, vt=0x4b6638, shares vt[7]=0x136720
	 * full 4-pass NPS+PPS with Pass ID 13 and accepts standard ports 0..3 -> 8) WITHOUT calling 0x1459c0 (which
	 * unconditionally looks up AI Catmap Port 43 in Pass ID 13 -> memcpy(sp+0x78, NULL, 0x180) SIGSEGV @ 0x145a48!). */
	out->profile = scene->ipe_profile;
	out->aiPreprocFlags = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
	return 0;
}

int
cam3ad_m2_build_ipe_execute_in(const cam3ad_m2_scene_cfg_t *scene,
    const cam3ad_chi_tuning_mode_param_t *tuning_mode, void *tdm,
    const cam3ad_ipe_exec_port_entry_t *in_ports, uint32_t num_in,
    const cam3ad_ipe_exec_out_port_entry_t *out_ports, uint32_t num_out,
    cam3ad_m2_ipe_substructs_t *arena,
    cam3ad_ipe_hw_execute_in_t *out)
{
	if (scene == NULL || in_ports == NULL || out_ports == NULL || arena == NULL || out == NULL) {
		return -1;
	}
	if (num_in == 0u || num_in > 8u || num_out == 0u || num_out > 6u) {
		return -2;
	}
	for (uint32_t i = 0u; i < num_in; i++) {
		if (in_ports[i].pImageBuffer == NULL || in_ports[i].isValid != 1u) {
			return -3;
		}
	}
	for (uint32_t i = 0u; i < num_out; i++) {
		if (out_ports[i].ppImageBuffer == NULL || *out_ports[i].ppImageBuffer == NULL ||
		    out_ports[i].isValid != 1u) {
			return -4;
		}
	}

	uint32_t w = scene->width ? scene->width : 4096u;
	uint32_t h = scene->height ? scene->height : 3072u;

	memset(arena, 0, sizeof(*arena));
	memcpy(arena->in_ports, in_ports, (size_t)num_in * sizeof(in_ports[0]));
	memcpy(arena->out_ports, out_ports, (size_t)num_out * sizeof(out_ports[0]));
	/* Binary-verified @ libcamxhwlipedriver.so:0x1807d4..0x180818:
	 * Input Port Packet::AddIOConfig loads pFenceInfo = [in_port + 0x10] -> pHandleFences = [pFenceInfo + 0x08]!
	 * Leaving +0x10 NULL fails AddIOConfig with result=4 & cascades into CheckAndUpdateClockBW rc=1280! */
	for (uint32_t i = 0u; i < num_in; i++) {
		arena->in_fences[i] = (arena->in_ports[i].fence != 0)
		    ? arena->in_ports[i].fence : (int32_t)(1u + i);
		arena->in_ports[i].fence = arena->in_fences[i];
		arena->in_fence_infos[i].pFence = &arena->in_fences[i];
		if (arena->in_ports[i].pFenceInfo == NULL) {
			arena->in_ports[i].pFenceInfo = &arena->in_fence_infos[i];
		}
	}
	for (uint32_t i = 0u; i < num_out; i++) {
		if (arena->out_ports[i].numBuffers == 0u) {
			arena->out_ports[i].numBuffers = 1u;
		}
		arena->out_fences[i] = (arena->out_ports[i].fence != 0)
		    ? arena->out_ports[i].fence : (int32_t)(10u + i);
		arena->out_ports[i].fence = arena->out_fences[i];
		arena->out_fence_infos[i].pFence = &arena->out_fences[i];
		if (arena->out_ports[i].pFenceInfo == NULL) {
			arena->out_ports[i].pFenceInfo = &arena->out_fence_infos[i];
		}
	}
	arena->in_ports_info.numPorts = num_in;
	arena->in_ports_info.pPorts = arena->in_ports;
	arena->out_ports_info.numPorts = num_out;
	arena->out_ports_info.pPorts = arena->out_ports;

	/* Binary-verified @ libcamxhwlipedriver.so:0x17db94 (+0x00), 0x2acc28 (+0x18),
	 * 0x241124..0x241134 & 0x23f8a4 (+0x24 camVersion = 0x00090800u -> loads anr142_ipe_v2;
	 * leaving 0 skipped anr142_ipe_v2 -> GetChromatix failed -> ProgramIQStatsConfigGenericPassV2
	 * aborted @ 0x1568c4 -> anr/tf/numcores all 0 -> FillStripingParams failed 0xA000B!),
	 * 0x17dbb0 (+0x30), 0x189eac..0x189eb0 (+0x48 hCSLSession != 0 else rc=3 skips CSLSubmit!),
	 * & 0x17da28..0x17da2c / 0x184edc / 0x185f40 / 0x189bbc (+0xf0 -> [this+0x6218] per-request
	 * tracking ring buffer of maxBufferCount * 0x70 B elements; passing scalar req_id=1 crashed
	 * at 0x1+0x28=0x29 in libcamxhwlipedriver.so+0x184edc!). */
	uint64_t req_id = scene->request_id ? scene->request_id : 1ULL;
	arena->frame_proc.requestIdHead = req_id;
	arena->frame_proc.pFrameMetadata = arena->frame_meta;
	arena->frame_proc.camVersion = CAM3AD_IPE_TITAN980_CAM_VER;
	arena->frame_proc.requestIdCmd = req_id;
	arena->frame_proc.hCSLSession = 1;
	/* Binary-verified #705 @ libcamxhwlipedriver.so:0x23f89c..0x23f954 (ANR142p "max pass %d")
	 * & 0x23713c..0x237144 (TF241): +0x5c is maxNumPasses (4u for Full/DS4/DS16/DS64 pyramid;
	 * leaving 0 zeroed ANR142 0x4870..0x489c & mismatched multi-pass TF241/ANR142 regs!). */
	arena->frame_proc.maxNumPasses = (num_in >= 1u && num_in <= 4u) ? num_in : 4u;
	arena->frame_proc.activeFlag = 1u;
	arena->frame_proc.passMode = scene->is_mfnr ? 1u : 0u;
	arena->frame_proc.frameIdx = scene->mfnr_frame_idx;
	arena->frame_proc.pPerReqBufInfo = arena->per_req_buf_info;

	/* Binary-verified @ libcamxhwlipedriver.so:0x15372c, 0x288954, 0x2acc38..0x2acc9c,
	 * AND #666 @ 0x125768 & 0x125900:
	 *   [+0x00] = isTuningValid (1u), [+0x08] = ChiTuningModeParameter*, [+0x10] = TuningDataManager*.
	 *   IPEGenericPassDefault writes CamxCalloc(216) ptr to [+0x30] and 216 (0xd8) to [+0x38], so
	 *   keep ChiTuningModeParameter in separate arena->tuning_mode_storage (prevents 2.9408|1.216 clobber!). */
	arena->tuning.isTuningValid = 1u;
	if (tuning_mode != NULL) {
		arena->tuning_mode_storage = *tuning_mode;
	} else {
		cam3ad_m2_init_ipe_tuning_mode(scene, &arena->tuning_mode_storage);
	}
	arena->tuning.pTuningModeData = &arena->tuning_mode_storage;
	arena->tuning.pTuningDataManager = tdm;

	/* Binary-verified @ libcamxhwlipedriver.so:
	 *   - 0x182d08..0x182d48: unconditional deref of [p3AData+0x00]+0x14 (pAECUpdateData)
	 *   - 0x2a9a80..0x2aa260 (IQSetupTriggerData): reads real AEC (3x0x20B Short/Safe/Long blocks +
	 *     +0x60 lux, +0x64 prevLux, +0x88 predictiveGain, +0x90 drcGain, +0x98..+0xa0 histStretch,
	 *     +0xd8 drcGainDark, +0xe8 shortBlendRatio) & AWB (+0x00..+0x08 float R/G/B, +0x0c uint32_t CCT via ucvtf @ 0x2a9d0c!)
	 *   - 0x277600..0x27760c (IPELTM): UNGUARDED ldr x11,[p3AData+0x18]; ldr s1,[x11+0x0c] (sensitivity)! */
	float one = 1.0f;
	float zero_f = 0.0f;
	uint32_t zero_u = 0u;
	uint64_t exp_ns   = scene->exp_time_ns ? scene->exp_time_ns : 33333333ULL;
	float gain_val    = (isfinite(scene->gain) && scene->gain >= 1.0f) ? scene->gain : 2.0f;
	float sens_val    = (isfinite(scene->sensitivity) && scene->sensitivity > 0.0f)
	    ? scene->sensitivity : 100000000.0f;
	float lux_val     = (isfinite(scene->lux_index) && scene->lux_index >= 0.0f) ? scene->lux_index : 220.0f;
	float plux_val    = (isfinite(scene->prev_lux_index) && scene->prev_lux_index > 0.0f)
	    ? scene->prev_lux_index : lux_val;
	float drc_val     = (isfinite(scene->drc_gain) && scene->drc_gain >= 1.0f) ? scene->drc_gain : 1.25f;
	float drc_dark    = (isfinite(scene->drc_gain_dark) && scene->drc_gain_dark >= 1.0f)
	    ? scene->drc_gain_dark : 1.0f;
	float awb_r       = (isfinite(scene->awb_gain_r) && scene->awb_gain_r >= 0.5f && scene->awb_gain_r <= 8.0f)
	    ? scene->awb_gain_r : 1.8f;
	float awb_g       = (isfinite(scene->awb_gain_g) && scene->awb_gain_g >= 0.5f && scene->awb_gain_g <= 4.0f)
	    ? scene->awb_gain_g : 1.0f;
	float awb_b       = (isfinite(scene->awb_gain_b) && scene->awb_gain_b >= 0.5f && scene->awb_gain_b <= 8.0f)
	    ? scene->awb_gain_b : 1.6f;
	float cct_f       = (isfinite(scene->cct) && scene->cct >= 1500.0f && scene->cct <= 15000.0f)
	    ? scene->cct : 5200.0f;
	uint32_t cct_u32  = (uint32_t)(cct_f + 0.5f);

	for (uint32_t e = 0u; e < 3u; e++) {
		size_t base = (size_t)e * 0x20u;
		memcpy(arena->aec_update + base + 0x00u, &exp_ns,   sizeof(exp_ns));
		memcpy(arena->aec_update + base + 0x08u, &gain_val, sizeof(gain_val));
		memcpy(arena->aec_update + base + 0x0cu, &sens_val, sizeof(sens_val));
		memcpy(arena->aec_update + base + 0x14u, &one,      sizeof(one));
		memcpy(arena->aec_update + base + 0x18u, &one,      sizeof(one));
	}
	memcpy(arena->aec_update + 0x60u, &lux_val,  sizeof(lux_val));
	memcpy(arena->aec_update + 0x64u, &plux_val, sizeof(plux_val));
	memcpy(arena->aec_update + 0x88u, &one,      sizeof(one));      /* predictiveGain */
	memcpy(arena->aec_update + 0x90u, &drc_val,  sizeof(drc_val));  /* drcGain */
	memcpy(arena->aec_update + 0x98u, &zero_u,   sizeof(zero_u));   /* enableAECYHistStretching */
	memcpy(arena->aec_update + 0x9cu, &zero_f,   sizeof(zero_f));   /* AECYHistStretchClampOffset */
	memcpy(arena->aec_update + 0xa0u, &one,      sizeof(one));      /* AECYHistStretchScaleFactor */
	memcpy(arena->aec_update + 0xd8u, &drc_dark, sizeof(drc_dark)); /* drcGainDark */
	memcpy(arena->aec_update + 0xe8u, &one,      sizeof(one));      /* shortBlendRatio */

	memcpy(arena->awb_update + 0x00u, &awb_r,   sizeof(awb_r));
	memcpy(arena->awb_update + 0x04u, &awb_g,   sizeof(awb_g));
	memcpy(arena->awb_update + 0x08u, &awb_b,   sizeof(awb_b));
	memcpy(arena->awb_update + 0x0cu, &cct_u32, sizeof(cct_u32)); /* uint32_t Kelvin (fixes 1065353216 K!) */

	for (uint32_t k = 0u; k < 6u; k++) {
		memcpy(arena->aec_extra_0018 + (size_t)k * sizeof(float), &one, sizeof(one));
	}
	memcpy(arena->aec_extra_0018 + 0x0cu, &sens_val, sizeof(sens_val)); /* IPELTM sensitivity @ 0x277608 */
	arena->data_3a.pAECUpdateData = arena->aec_update;
	arena->data_3a.pAWBUpdateData = arena->awb_update;
	arena->data_3a.pAECExposureExtra = arena->aec_extra_0018;

	/* Wire all remaining binary-verified unguarded nested substruct pointers & ICA version so enabling
	 * all 24 IQ modules cannot NULL-deref or fail ICA validation:
	 *   - pStatsData[+0x10] -> aec_stats_ctrl (0xc00 B; reads +0x5e0/+0x5e4 @ 0x2fc758!)
	 *   - pIQModuleICAData[+0x00] = 43 (0x2b Titan 980 ICA 4.3.1 @ 0x253e54 & 0x2c77c8; fixes Invalid ICA Version 0!)
	 *   - pIQModuleICAData[+0x878] -> ica_extra_0878 (reads 24 B @ 0x235260!)
	 *   - pIQModuleLinkData[+0x20] -> iq_link_0020 (reads 24 B @ 0x27c1bc & 0x2f0468!)
	 *   - pIQModuleAuxData[+0x18] -> iq_aux_0018 (unguarded ldr w8,[x30,#0x4] @ 0x2864d4..0x2864e0!)
	 *   - pTriggerData[+0x18/+0x4d8] -> trigger_out_0018 / trigger_04d8 (@ 0x2a8e04..0x2a8e14!) */
	void *p_stats_ctrl = (void *)arena->aec_stats_ctrl;
	memcpy(arena->stats_data + 0x10u, &p_stats_ctrl, sizeof(p_stats_ctrl));

	uint32_t ica_ver = CAM3AD_IPE_ICA_VERSION_43;
	memcpy(arena->iq_ica + 0x00u, &ica_ver, sizeof(ica_ver));
	void *p_ica_ext = (void *)arena->ica_extra_0878;
	memcpy(arena->iq_ica + 0x878u, &p_ica_ext, sizeof(p_ica_ext));

	for (uint32_t k = 1u; k <= 5u; k++) {
		memcpy(arena->iq_link_0020 + (size_t)k * sizeof(float), &one, sizeof(one));
	}
	void *p_link_20 = (void *)arena->iq_link_0020;
	memcpy(arena->iq_link + 0x20u, &p_link_20, sizeof(p_link_20));

	void *p_aux_18 = (void *)arena->iq_aux_0018;
	memcpy(arena->iq_aux + 0x18u, &p_aux_18, sizeof(p_aux_18));

	/* Binary-verified Stock pManualControlData defaults (libcamxhwlipedriver.so & camera.qcom.sm8750.so:0x592ca0..0x592cd8):
	 *   - +0x0008 colorCorrectionAberrationMode = 1 (Fast; fixes CAC231 0x010a68..74!)
	 *   - +0x000c colorCorrectionMode           = 2 (Fast; fixes CC141 0x015768..7c!)
	 *   - +0x0010 controlMode = 1 (Auto), +0x0014 controlAEMode = 1, +0x0018 controlAWBMode = 1, +0x001c controlAWBLock = 0
	 *   - +0x0028 NR mode = 1 (Fast; 0 or 3 sets m_bypassMode=1 in ANR/TF/LENR/HNR @ 0x238d1c & 0x28c374!)
	 *   - +0x002c toneMapMode = 2 (Fast; Slot B toneMapMode:2 @ 0x2582b0 & 0x2cc278)
	 *   - +0x0030 EdgeMode = 1 (Fast; 0 bypasses IPEASF @ 0x243b68 & 0x2b5304!)
	 *   - +0x0090 curvePoints = 64 (Slot B curvePoints:64 @ 0x2582b4 & 0x2cc27c)
	 *   - +0x30a4 saturation = 5 (neutral; 0 forces grayscale CE121 0x011674..80 @ 0x24fee4 & 0x2c08a8!)
	 *   - +0x30a8 sharpness = 1.0f (@ 0x243b48 & 0x2b52e4)
	 *   - +0x30ac contrastLevel = 5 (neutral @ 0x25865c & 0x592ccc) */
	const bool is_mfsr_post = (arena->tuning_mode_storage.modes[4].subMode ==
	    CAM3AD_TUNING_FEATURE2_MFSR_POSTFILTER);
	uint32_t cac_mode    = is_mfsr_post ? 2u : 1u; /* Stock seq185 MfsrPostFilter: CAC=2 (L265737) */
	uint32_t cc_mode     = 2u;
	uint32_t ctrl_mode   = 1u;
	uint32_t ae_mode     = 1u;
	uint32_t awb_mode    = 1u;
	uint32_t awb_lock    = 0u;
	uint32_t nr_mode     = 1u;
	uint32_t tm_mode     = 2u;
	/* Stock seq71 ZSLSnapshot uses EdgeMode=1 (L59873); Stock seq185 MfsrPostFilter uses EdgeMode=2 (L266166)! */
	uint32_t edge_mode   = (scene->ipe_edge_mode != 0u)
	    ? scene->ipe_edge_mode : (is_mfsr_post ? 2u : 1u);
	uint32_t curve_pts   = 64u;
	int32_t  saturation  = 5;
	float    sharpness   = 1.0f;
	uint32_t contrast    = 5u;
	memcpy(arena->manual_ctrl + 0x0008u, &cac_mode,   sizeof(cac_mode));
	memcpy(arena->manual_ctrl + 0x000cu, &cc_mode,    sizeof(cc_mode));
	memcpy(arena->manual_ctrl + 0x0010u, &ctrl_mode,  sizeof(ctrl_mode));
	memcpy(arena->manual_ctrl + 0x0014u, &ae_mode,    sizeof(ae_mode));
	memcpy(arena->manual_ctrl + 0x0018u, &awb_mode,   sizeof(awb_mode));
	memcpy(arena->manual_ctrl + 0x001cu, &awb_lock,   sizeof(awb_lock));
	memcpy(arena->manual_ctrl + 0x0028u, &nr_mode,    sizeof(nr_mode));
	memcpy(arena->manual_ctrl + 0x002cu, &tm_mode,    sizeof(tm_mode));
	memcpy(arena->manual_ctrl + 0x0030u, &edge_mode,  sizeof(edge_mode));
	memcpy(arena->manual_ctrl + 0x0090u, &curve_pts,  sizeof(curve_pts));
	memcpy(arena->manual_ctrl + 0x30a4u, &saturation, sizeof(saturation));
	memcpy(arena->manual_ctrl + 0x30a8u, &sharpness,  sizeof(sharpness));
	memcpy(arena->manual_ctrl + 0x30acu, &contrast,   sizeof(contrast));

	/* Binary-verified pGeolibData (@ TF241 0x236fe0..0x23709c, ANR142 0x23f314..0x23f3d0,
	 * ASF352 0x243b0c, HNR111 0x2663b8 & camxipecmus101.cpp::SetGeoLibInputData 0x7ff7dc):
	 *   Pass 0 (Full): +0x2180/+0x2184 float (w, h),      upscale @ +0x2708
	 *   Pass 1 (DS4):  +0x2198/+0x219c float (w/4, h/4),  upscale @ +0x270c
	 *   Pass 2 (DS16): +0x21b0/+0x21b4 float (w/16,h/16), upscale @ +0x2710
	 *   Pass 3 (DS64): +0x26d0/+0x26d4 float (w/64,h/64), upscale @ +0x2714
	 *   (+0x2700..+0x2717 uint32_t[6] = {1,1,1,1,1,1} covers both +0x2700..0c & Pass 0..3 +0x2708..14). */
	float geo_p0[2] = { (float)w, (float)h };
	float geo_p1[2] = { (float)(w >= 4u ? (w / 4u) : 1u),   (float)(h >= 4u ? (h / 4u) : 1u) };
	float geo_p2[2] = { (float)(w >= 16u ? (w / 16u) : 1u), (float)(h >= 16u ? (h / 16u) : 1u) };
	float geo_p3[2] = { (float)(w >= 64u ? (w / 64u) : 1u), (float)(h >= 64u ? (h / 64u) : 1u) };
	uint32_t geo_upscale[6] = { 1u, 1u, 1u, 1u, 1u, 1u };
	memcpy(arena->geolib_data + 0x2180u, geo_p0,      sizeof(geo_p0));
	memcpy(arena->geolib_data + 0x2198u, geo_p1,      sizeof(geo_p1));
	memcpy(arena->geolib_data + 0x21b0u, geo_p2,      sizeof(geo_p2));
	memcpy(arena->geolib_data + 0x26d0u, geo_p3,      sizeof(geo_p3));
	memcpy(arena->geolib_data + 0x2700u, geo_upscale, sizeof(geo_upscale));

	/* Binary-verified pCropScaleData (@ 0x110520..0x110630, TF241 0x23710c, ANR142 0x23f538 &
	 * IQSetupTriggerData 0x2a9d70..0x2a9d84):
	 *   +0x001c/+0x003c ICA1 zoom window {0,0,w,h}, +0x00b0 preScaleRatio=1.0f,
	 *   +0x00b4 postScaleRatio=1.0f, +0x00d4 preScaleRatio=1.0f, +0x00dc full {w,h}. */
	int32_t  zoom_win[4]     = { 0, 0, (int32_t)w, (int32_t)h };
	uint32_t full_wh[2]      = { w, h };
	float    scale_ratios[2] = { 1.0f, 1.0f };
	memcpy(arena->crop_scale + 0x001cu, zoom_win,     sizeof(zoom_win));
	memcpy(arena->crop_scale + 0x003cu, zoom_win,     sizeof(zoom_win));
	memcpy(arena->crop_scale + 0x00b0u, scale_ratios, sizeof(scale_ratios));
	memcpy(arena->crop_scale + 0x00d4u, &one,         sizeof(one));
	memcpy(arena->crop_scale + 0x00dcu, full_wh,      sizeof(full_wh));

	/* Binary-verified @ libcamxhwlipedriver.so:0x124a08..0x124a18 & 0x1260dc..0x126108:
	 *   trigger_data + 0x018 / +0x4d8 = scratch trigger ptrs
	 *   trigger_data + 0x048..+0x1e7  = cur 104 floats (0x1a0 B)
	 *   trigger_data + 0x1e8..+0x387  = prev 104 floats (zeroed on frame 1)
	 *   trigger_data + 0x598 / +0x5a0 = EnumTriggerMaskStruct* (16 B each; also updated by IPEGenericPassDefault) */
	float trig_cur[CAM3AD_HWLIQ_NUM_TRIGGERS];
	uint64_t trig_mask[2];
	m2_pack_scene_triggers(scene, trig_cur, trig_mask);
	void *p_trig_18  = (void *)arena->trigger_out_0018;
	void *p_trig_4d8 = (void *)arena->trigger_04d8;
	memcpy(arena->trigger_data + 0x018u, &p_trig_18,  sizeof(p_trig_18));
	memcpy(arena->trigger_data + 0x048u, trig_cur,    sizeof(trig_cur));
	memcpy(arena->trigger_data + 0x4d8u, &p_trig_4d8, sizeof(p_trig_4d8));
	memcpy(arena->trigger_mask0, trig_mask, sizeof(trig_mask));
	memcpy(arena->trigger_mask1, trig_mask, sizeof(trig_mask));
	void *p_mask0 = (void *)arena->trigger_mask0;
	void *p_mask1 = (void *)arena->trigger_mask1;
	memcpy(arena->trigger_data + 0x598u, &p_mask0, sizeof(p_mask0));
	memcpy(arena->trigger_data + 0x5a0u, &p_mask1, sizeof(p_mask1));

	/* Seed Stock Slot-B Snapshot TMC/Gamma/UVGamma/GTM defaults (overlaid by live OFE handoff when chained!) */
	cam3ad_m2_apply_ofe_handoff_to_ipe(NULL, arena);

	/* Populate ALL 24 required non-NULL pointers (verified @ libcamxhwlipedriver.so:0x17c48c..0x17c5b0) */
	memset(out, 0, sizeof(*out));
	out->pInputPortsInfo      = &arena->in_ports_info;
	out->pOutputPortsInfo     = &arena->out_ports_info;
	out->pFrameProcessData    = &arena->frame_proc;
	out->pSensorData          = arena->sensor_data;
	out->p3AData              = &arena->data_3a;
	out->pStatsData           = arena->stats_data;
	out->pManualControlData   = arena->manual_ctrl;
	out->pGeolibData          = arena->geolib_data;
	out->pTuningData          = &arena->tuning;
	out->pExtraFrameData      = arena->extra_frame;
	out->pTriggerData         = arena->trigger_data;
	out->pIQModuleICAData     = arena->iq_ica;
	out->pIQModuleTFData      = arena->iq_tf;
	out->pIQModuleLTMData     = arena->iq_ltm;
	out->pIQModuleBlurData    = arena->iq_blur;
	out->pIQModuleLinkData    = arena->iq_link;
	out->pIQModuleTMCData     = arena->iq_tmc;
	out->pIQModuleGammaData   = arena->iq_gamma;
	out->pIQModuleUVGammaData = arena->iq_uvgamma;
	out->pIQModuleGTMData     = arena->iq_gtm;
	out->pIQModuleAWBRData    = arena->iq_awbr;
	out->pCropScaleData       = arena->crop_scale;
	out->pFDData              = arena->fd_data;
	out->pIQModuleAuxData     = arena->iq_aux;
	out->pIQModuleAIData      = arena->iq_ai; /* non-NULL zeroed even when AI=0 */
	return 0;
}

/* ---- 3. Full 10-Opcode Titan 980 CDM Stream Auditor & Envelope Check ---- */
bool
cam3ad_m2_audit_cdm_stream(const uint32_t *words, size_t num_dwords,
    cam3ad_m2_cdm_audit_t *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (words == NULL || num_dwords == 0u || out == NULL) {
		return false;
	}
	size_t idx = 0u;
	while (idx < num_dwords) {
		uint32_t hdr = words[idx];
		uint32_t op = (hdr >> 24) & 0xffu;
		size_t step = 0u;

		switch (op) {
		case CAM3AD_CSL_CDM_CMD_DMI:
			step = 3u;
			if (idx + step > num_dwords) {
				out->first_bad_dword = (uint32_t)idx;
				return false;
			}
			out->dmi_cmds++;
			out->total_dmi_bytes += (hdr & 0xffffu) + 1u;
			break;
		case CAM3AD_CSL_CDM_CMD_DMI32:
			step = 3u;
			if (idx + step > num_dwords) {
				out->first_bad_dword = (uint32_t)idx;
				return false;
			}
			out->dmi32_cmds++;
			out->total_dmi_bytes += (hdr & 0xffffu) + 1u;
			break;
		case CAM3AD_CSL_CDM_CMD_DMI64:
			step = 3u;
			if (idx + step > num_dwords) {
				out->first_bad_dword = (uint32_t)idx;
				return false;
			}
			out->dmi64_cmds++;
			out->total_dmi_bytes += (hdr & 0xffffu) + 1u;
			break;
		case CAM3AD_CSL_CDM_CMD_REG_CONT: {
			uint32_t cnt = hdr & 0xffffu;
			step = 2u + (size_t)cnt;
			if (idx + step > num_dwords) {
				out->first_bad_dword = (uint32_t)idx;
				return false;
			}
			out->reg_cont_cmds++;
			out->total_reg_writes += cnt;
			break;
		}
		case CAM3AD_CSL_CDM_CMD_REG_RANDOM: {
			uint32_t cnt = hdr & 0xffffu;
			step = 1u + 2u * (size_t)cnt;
			if (idx + step > num_dwords) {
				out->first_bad_dword = (uint32_t)idx;
				return false;
			}
			out->reg_rand_cmds++;
			out->total_reg_writes += cnt;
			break;
		}
		case CAM3AD_CSL_CDM_CMD_BUFF_INDIRECT:
			step = 2u;
			if (idx + step > num_dwords) {
				out->first_bad_dword = (uint32_t)idx;
				return false;
			}
			out->indirect_cmds++;
			break;
		case CAM3AD_CSL_CDM_CMD_GEN_IRQ:
			step = 2u;
			if (idx + step > num_dwords) {
				out->first_bad_dword = (uint32_t)idx;
				return false;
			}
			out->gen_irq_cmds++;
			break;
		case CAM3AD_CSL_CDM_CMD_WAIT_EVENT:
			step = 3u;
			if (idx + step > num_dwords) {
				out->first_bad_dword = (uint32_t)idx;
				return false;
			}
			out->wait_event_cmds++;
			break;
		case CAM3AD_CSL_CDM_CMD_CHANGE_BASE: {
			step = 1u;
			uint32_t base = hdr & 0x00ffffffu;
			out->change_base_cmds++;
			out->last_base_addr = base;
			if (base == CAM3AD_OFE_TITAN980_BASE_ADDR) {
				out->has_ofe_base = true;
			}
			if (base == CAM3AD_IPE_TITAN980_BASE_ADDR) {
				out->has_ipe_base = true;
			}
			break;
		}
		case CAM3AD_CSL_CDM_CMD_PERF_CTRL:
			step = 1u;
			out->perf_ctrl_cmds++;
			break;
		default:
			out->first_bad_dword = (uint32_t)idx;
			return false;
		}
		idx += step;
	}
	out->total_dwords = (uint32_t)num_dwords;
	out->total_bytes = (uint32_t)(num_dwords * 4u);
	out->valid = true;
	return true;
}

bool
cam3ad_m2_check_envelope(const cam3ad_m2_run_summary_t *sum,
    const cam3ad_m2_envelope_t *env)
{
	if (sum == NULL || env == NULL) {
		return false;
	}
	if (sum->ofe_total_regs < env->min_ofe_regs ||
	    sum->ofe_total_dmis < env->min_ofe_dmis) {
		return false;
	}
	if (sum->ipe_total_regs < env->min_ipe_regs ||
	    sum->ipe_total_dmis < env->min_ipe_dmis) {
		return false;
	}
	if (sum->total_relocs < env->min_relocs) {
		return false;
	}
	if (env->require_ipe_config_io && sum->ipe_config_io_pkts == 0u) {
		return false;
	}
	return true;
}

/* ---- 4. Binary Packet + Manifest Dumper ---- */
static const char *
m2_dev_kind_str(cam3ad_csl_dev_kind_t k)
{
	if (k == CAM3AD_CSL_DEV_OFE) return "ofe";
	if (k == CAM3AD_CSL_DEV_IPE) return "ipe";
	return "unk";
}

int
cam3ad_m2_dump_captures(cam3ad_csl_shim_ctx_t *csl, const char *dump_dir,
    cam3ad_m2_run_summary_t *summary)
{
	if (csl == NULL || summary == NULL) {
		return -1;
	}
	/* Reset capture-derived totals so dump_captures is idempotent across Phase 1 (OFE) & Phase 2 (IPE) */
	summary->ofe_pkts = 0u;
	summary->ipe_pkts = 0u;
	summary->ipe_config_io_pkts = 0u;
	summary->ofe_cdm_streams = 0u;
	summary->ipe_cdm_streams = 0u;
	summary->ofe_total_regs = 0u;
	summary->ofe_total_dmis = 0u;
	summary->ofe_total_cdm_bytes = 0u;
	summary->ipe_total_regs = 0u;
	summary->ipe_total_dmis = 0u;
	summary->ipe_total_cdm_bytes = 0u;
	summary->total_relocs = 0u;
	summary->dumped_files = 0u;

	bool write_files = (dump_dir != NULL && dump_dir[0] != '\0');
	FILE *mf = NULL;
	if (write_files) {
		if (mkdir(dump_dir, 0755) != 0 && errno != EEXIST) {
			return -2;
		}
		char mf_path[512];
		snprintf(mf_path, sizeof(mf_path), "%s/m2_cdm_manifest.json", dump_dir);
		mf = fopen(mf_path, "wb");
		if (mf == NULL) {
			return -3;
		}
		fprintf(mf, "{\n  \"packets\": [\n");
	}

	uint32_t count = cam3ad_csl_shim_capture_count(csl);
	bool all_cdm_valid = true;
	uint32_t dumped_cnt = 0u;

	for (uint32_t i = 0u; i < count; i++) {
		const cam3ad_csl_shim_pkt_t *pkt = cam3ad_csl_shim_get_capture(csl, i);
		if (pkt == NULL) {
			continue;
		}
		if (pkt->dev_kind == CAM3AD_CSL_DEV_OFE) {
			summary->ofe_pkts++;
		} else if (pkt->dev_kind == CAM3AD_CSL_DEV_IPE) {
			summary->ipe_pkts++;
			if (pkt->spectra.is_config_io) {
				summary->ipe_config_io_pkts++;
			}
		}
		summary->total_relocs += pkt->num_relocs;

		uint32_t pkt_regs = 0u;
		uint32_t pkt_dmis = 0u;
		uint32_t pkt_cdm_bytes = 0u;
		bool     has_clk_bw = false;
		uint32_t clk_blob_type = 0u;
		uint64_t clk_budget_ns = 0ULL;
		uint64_t clk_frame_cycles = 0ULL;

		if (mf != NULL) {
			fprintf(mf,
			    "    %s{\"seq\": %llu, \"dev\": \"%s\", \"op_code\": %u, \"request_id\": %llu, "
			    "\"is_config_io\": %s, \"num_cmds\": %u, \"num_ios\": %u, \"num_relocs\": %u, "
			    "\"num_cdm_streams\": %u, \"cmds\": [",
			    (i > 0u) ? "," : "",
			    (unsigned long long)pkt->seq,
			    m2_dev_kind_str(pkt->dev_kind),
			    pkt->op_code,
			    (unsigned long long)pkt->request_id,
			    pkt->spectra.is_config_io ? "true" : "false",
			    pkt->num_cmds, pkt->num_ios, pkt->num_relocs, pkt->num_cdm_streams);
		}

		for (uint32_t c = 0u; c < pkt->num_cmds; c++) {
			const cam3ad_csl_cmd_rec_t *cmd = &pkt->cmds[c];
			bool is_cdm_buf = (!pkt->spectra.is_config_io &&
			    cmd->data_copy != NULL && cmd->length >= 4u && (cmd->length & 3u) == 0u &&
			    (cmd->type == CAM3AD_CMD_BUF_TYPE_DIRECT ||
			     cmd->type == CAM3AD_CMD_BUF_TYPE_INDIRECT));

			/* Parse Stock CAM_ICP_CMD_GENERIC_BLOB_CLK_V2 (cmd type=9, hdr low byte=5):
			 *   +0x00: (blob_size << 8) | blob_type
			 *   +0x04: uint64_t budget_ns   (unaligned -> memcpy)
			 *   +0x0c: uint64_t frame_cycles */
			if (!has_clk_bw && cmd->type == 9u && cmd->data_copy != NULL && cmd->length >= 20u) {
				uint32_t bhdr = 0u;
				memcpy(&bhdr, cmd->data_copy, sizeof(bhdr));
				if ((bhdr & 0xffu) == 5u) {
					has_clk_bw = true;
					clk_blob_type = bhdr & 0xffu;
					memcpy(&clk_budget_ns, cmd->data_copy + 4u, sizeof(clk_budget_ns));
					memcpy(&clk_frame_cycles, cmd->data_copy + 12u, sizeof(clk_frame_cycles));
				}
			}

			cam3ad_m2_cdm_audit_t aud;
			memset(&aud, 0, sizeof(aud));
			if (is_cdm_buf) {
				/* Copy to aligned uint32_t buffer for strict UBSan alignment safety */
				size_t ndw = (size_t)cmd->length / 4u;
				uint32_t *aligned = (uint32_t *)malloc(ndw * sizeof(uint32_t));
				if (aligned != NULL) {
					memcpy(aligned, cmd->data_copy, ndw * sizeof(uint32_t));
					bool ok = cam3ad_m2_audit_cdm_stream(aligned, ndw, &aud);
					free(aligned);
					if (ok) {
						pkt_regs += aud.total_reg_writes;
						pkt_dmis += aud.dmi_cmds + aud.dmi32_cmds + aud.dmi64_cmds;
						pkt_cdm_bytes += aud.total_bytes;
					} else {
						all_cdm_valid = false;
					}
				}
			} else if (cmd->cdm_reg_writes > 0u || cmd->cdm_dmi_count > 0u) {
				pkt_regs += cmd->cdm_reg_writes;
				pkt_dmis += cmd->cdm_dmi_count;
				pkt_cdm_bytes += cmd->length;
			}

			char rel_bin[128] = "";
			if (write_files && cmd->data_copy != NULL && cmd->length > 0u) {
				snprintf(rel_bin, sizeof(rel_bin), "pkt_%03llu_%s_cmd%u.bin",
				    (unsigned long long)pkt->seq, m2_dev_kind_str(pkt->dev_kind), c);
				char bin_path[512];
				snprintf(bin_path, sizeof(bin_path), "%s/%s", dump_dir, rel_bin);
				FILE *bf = fopen(bin_path, "wb");
				if (bf != NULL) {
					size_t wn = fwrite(cmd->data_copy, 1u, cmd->length, bf);
					fclose(bf);
					if (wn == cmd->length) {
						dumped_cnt++;
					}
				}
			}

			if (mf != NULL) {
				fprintf(mf,
				    "%s{\"idx\": %u, \"type\": %u, \"length\": %u, \"iova\": \"0x%08x\", "
				    "\"cdm_valid\": %s, \"regs\": %u, \"dmis\": %u, \"dmi_bytes\": %u, \"file\": \"%s\"}",
				    (c > 0u) ? ", " : "",
				    c, cmd->type, cmd->length, cmd->buf_iova,
				    aud.valid ? "true" : "false",
				    aud.valid ? aud.total_reg_writes : cmd->cdm_reg_writes,
				    aud.valid ? (aud.dmi_cmds + aud.dmi32_cmds + aud.dmi64_cmds) : cmd->cdm_dmi_count,
				    aud.total_dmi_bytes, rel_bin);
			}
		}

		if (mf != NULL) {
			fprintf(mf, "], \"cdm_streams\": [");
		}
		for (uint32_t s = 0u; s < pkt->num_cdm_streams; s++) {
			const cam3ad_csl_cdm_substream_t *st = &pkt->cdm_streams[s];
			cam3ad_m2_cdm_audit_t aud;
			memset(&aud, 0, sizeof(aud));
			if (st->data_copy != NULL && st->length >= 4u && (st->length & 3u) == 0u) {
				size_t ndw = (size_t)st->length / 4u;
				uint32_t *aligned = (uint32_t *)malloc(ndw * sizeof(uint32_t));
				if (aligned != NULL) {
					memcpy(aligned, st->data_copy, ndw * sizeof(uint32_t));
					bool ok = cam3ad_m2_audit_cdm_stream(aligned, ndw, &aud);
					free(aligned);
					if (ok) {
						pkt_regs += aud.total_reg_writes;
						pkt_dmis += aud.dmi_cmds + aud.dmi32_cmds + aud.dmi64_cmds;
						pkt_cdm_bytes += aud.total_bytes;
					} else {
						all_cdm_valid = false;
					}
				}
			}

			char rel_bin[128] = "";
			if (write_files && st->data_copy != NULL && st->length > 0u) {
				snprintf(rel_bin, sizeof(rel_bin), "pkt_%03llu_%s_cdm%02u.bin",
				    (unsigned long long)pkt->seq, m2_dev_kind_str(pkt->dev_kind), s);
				char bin_path[512];
				snprintf(bin_path, sizeof(bin_path), "%s/%s", dump_dir, rel_bin);
				FILE *bf = fopen(bin_path, "wb");
				if (bf != NULL) {
					size_t wn = fwrite(st->data_copy, 1u, st->length, bf);
					fclose(bf);
					if (wn == st->length) {
						dumped_cnt++;
					}
				}
			}

			if (mf != NULL) {
				fprintf(mf,
				    "%s{\"idx\": %u, \"src_hdl\": \"0x%08x\", \"start_off\": \"0x%x\", "
				    "\"dst_hdl\": \"0x%08x\", \"dst_off\": \"0x%x\", \"iova\": \"0x%08x\", "
				    "\"bytes\": %u, \"ref_count\": %u, \"cdm_valid\": %s, \"cmds\": %u, "
				    "\"regs\": %u, \"dmis\": %u, \"dmi_bytes\": %u, \"file\": \"%s\", \"dmi_luts\": [",
				    (s > 0u) ? ", " : "",
				    s, (uint32_t)st->src_buf_hdl, st->src_offset,
				    (uint32_t)st->dst_buf_hdl, st->dst_offset, st->iova,
				    st->length, st->ref_count,
				    aud.valid ? "true" : "false",
				    st->cdm_cmd_count,
				    aud.valid ? aud.total_reg_writes : st->cdm_reg_writes,
				    aud.valid ? (aud.dmi_cmds + aud.dmi32_cmds + aud.dmi64_cmds) : st->cdm_dmi_count,
				    aud.total_dmi_bytes, rel_bin);
			}
			for (uint32_t d = 0u; d < st->num_dmi_luts; d++) {
				const cam3ad_csl_dmi_lut_t *dl = &st->dmi_luts[d];
				char lut_bin[160] = "";
				if (write_files && dl->data_copy != NULL && dl->length > 0u) {
					snprintf(lut_bin, sizeof(lut_bin), "pkt_%03llu_%s_cdm%02u_dmi%02u.bin",
					    (unsigned long long)pkt->seq, m2_dev_kind_str(pkt->dev_kind), s, d);
					char lut_path[512];
					snprintf(lut_path, sizeof(lut_path), "%s/%s", dump_dir, lut_bin);
					FILE *lf = fopen(lut_path, "wb");
					if (lf != NULL) {
						size_t wn = fwrite(dl->data_copy, 1u, dl->length, lf);
						fclose(lf);
						if (wn == dl->length) {
							dumped_cnt++;
						}
					}
				}
				if (mf != NULL) {
					fprintf(mf,
					    "%s{\"cmd_byte_off\": %u, \"dmi_sel\": %u, \"dmi_addr\": \"0x%06x\", "
					    "\"iova\": \"0x%08x\", \"bytes\": %u, \"file\": \"%s\"}",
					    (d > 0u) ? ", " : "",
					    dl->cmd_byte_off, dl->dmi_sel, dl->dmi_addr,
					    dl->data_iova, dl->length, lut_bin);
				}
			}
			if (mf != NULL) {
				fprintf(mf, "]}");
			}
		}

		if (mf != NULL) {
			if (has_clk_bw) {
				fprintf(mf,
				    "], \"clk_bw\": {\"present\": true, \"blob_type\": %u, "
				    "\"budget_ns\": %llu, \"frame_cycles\": %llu}}\n",
				    clk_blob_type,
				    (unsigned long long)clk_budget_ns,
				    (unsigned long long)clk_frame_cycles);
			} else {
				fprintf(mf, "], \"clk_bw\": {\"present\": false}}\n");
			}
		}
		if (pkt->dev_kind == CAM3AD_CSL_DEV_OFE) {
			summary->ofe_cdm_streams += pkt->num_cdm_streams;
			summary->ofe_total_regs += pkt_regs;
			summary->ofe_total_dmis += pkt_dmis;
			summary->ofe_total_cdm_bytes += pkt_cdm_bytes;
		} else if (pkt->dev_kind == CAM3AD_CSL_DEV_IPE) {
			summary->ipe_cdm_streams += pkt->num_cdm_streams;
			summary->ipe_total_regs += pkt_regs;
			summary->ipe_total_dmis += pkt_dmis;
			summary->ipe_total_cdm_bytes += pkt_cdm_bytes;
		}
	}

	summary->dumped_files = dumped_cnt;
	summary->cdm_audit_pass = all_cdm_valid;

	if (mf != NULL) {
		fprintf(mf,
		    "  ],\n"
		    "  \"summary\": {\n"
		    "    \"ofe_pkts\": %u,\n"
		    "    \"ipe_pkts\": %u,\n"
		    "    \"ipe_config_io_pkts\": %u,\n"
		    "    \"ofe_cdm_streams\": %u,\n"
		    "    \"ipe_cdm_streams\": %u,\n"
		    "    \"ofe_total_regs\": %u,\n"
		    "    \"ofe_total_dmis\": %u,\n"
		    "    \"ofe_total_cdm_bytes\": %u,\n"
		    "    \"ipe_total_regs\": %u,\n"
		    "    \"ipe_total_dmis\": %u,\n"
		    "    \"ipe_total_cdm_bytes\": %u,\n"
		    "    \"total_relocs\": %u,\n"
		    "    \"dumped_files\": %u,\n"
		    "    \"cdm_audit_pass\": %s\n"
		    "  }\n"
		    "}\n",
		    summary->ofe_pkts, summary->ipe_pkts, summary->ipe_config_io_pkts,
		    summary->ofe_cdm_streams, summary->ipe_cdm_streams,
		    summary->ofe_total_regs, summary->ofe_total_dmis, summary->ofe_total_cdm_bytes,
		    summary->ipe_total_regs, summary->ipe_total_dmis, summary->ipe_total_cdm_bytes,
		    summary->total_relocs, summary->dumped_files,
		    summary->cdm_audit_pass ? "true" : "false");
		fclose(mf);
	}
	return 0;
}

/* ---- 5. Decoupled End-to-End OFE + IPE680 Dynamic CDM Lifecycle Runner ---- */
int
cam3ad_m2_run_with_ops_flags(cam3ad_csl_shim_ctx_t *csl, const cam3ad_m2_hwl_ops_t *ops,
    const cam3ad_m2_scene_cfg_t *scene, void *tdm, const char *dump_dir_or_null,
    const cam3ad_m2_envelope_t *env_or_null, uint32_t run_flags,
    cam3ad_m2_run_summary_t *summary)
{
	bool do_clear = ((run_flags & CAM3AD_M2_RUN_CLEAR) != 0u);
	bool do_ofe   = ((run_flags & CAM3AD_M2_RUN_OFE) != 0u);
	bool do_ipe   = ((run_flags & CAM3AD_M2_RUN_IPE) != 0u);

	if (summary != NULL && do_clear) {
		memset(summary, 0, sizeof(*summary));
	}
	if (csl == NULL || ops == NULL || scene == NULL || summary == NULL || (!do_ofe && !do_ipe)) {
		return -1;
	}
	bool has_ofe_ops = (ops->ofe_finalize != NULL && ops->ofe_setup_dev != NULL &&
	    ops->ofe_execute != NULL);
	bool has_ipe_ops = (ops->ipe_config_io != NULL && ops->ipe_activate != NULL &&
	    ops->ipe_process_req != NULL && ops->ipe_req_done != NULL);
	if ((do_ofe && !has_ofe_ops && !do_ipe) || (do_ipe && !has_ipe_ops && !do_ofe) ||
	    (!has_ofe_ops && !has_ipe_ops)) {
		return -2;
	}

	if (do_clear) {
		summary->ofe_finalize_rc  = -99;
		summary->ofe_setup0_rc    = -99;
		summary->ofe_setup1_rc    = -99;
		summary->ofe_exec_rc      = -99;
		summary->ofe_req_done_rc  = -99;
		summary->ipe_config_io_rc = -99;
		summary->ipe_activate_rc  = -99;
		summary->ipe_exec_rc      = -99;
		summary->ipe_req_done_rc  = -99;
	} else {
		if (do_ofe) {
			summary->ofe_finalize_rc = -99;
			summary->ofe_setup0_rc   = -99;
			summary->ofe_setup1_rc   = -99;
			summary->ofe_exec_rc     = -99;
			summary->ofe_req_done_rc = -99;
		}
		if (do_ipe) {
			summary->ipe_config_io_rc = -99;
			summary->ipe_activate_rc  = -99;
			summary->ipe_exec_rc      = -99;
			summary->ipe_req_done_rc  = -99;
		}
	}

	cam3ad_csl_shim_set_active(csl);
	if (do_clear) {
		cam3ad_csl_shim_clear_captures(csl);
	}

	/* 1. Initialize ImageFormat descriptors matching Stock ZSLSnapshotYUVHAL0_OFE4 -> IPE3:
	 *    RAW10 input (0x09), OFE->IPE Full = 10-bit UBWC_TP10 (0x0c), DS4/DS16/DS64 = PD10 (0x12),
	 *    and IPE Display output (port 8) = NV21 (0x04).
	 *    Binary-verified @ libcamxofehwl.so:0x7ab00..0x7ab28 & Slot B camx_full.log L22853..22856 / L37818! */
	cam3ad_camx_image_format_t fmt_raw, fmt_full, fmt_disp_out, fmt_ds4, fmt_ds16, fmt_ds64;
	uint32_t w = scene->width ? scene->width : 4096u;
	uint32_t h = scene->height ? scene->height : 3072u;
	uint32_t ds4_w = (w >= 4u) ? (w / 4u) : 64u;
	uint32_t ds4_h = (h >= 4u) ? (h / 4u) : 64u;
	uint32_t ds16_w = (w >= 16u) ? (w / 16u) : 32u;
	uint32_t ds16_h = (h >= 16u) ? (h / 16u) : 32u;
	uint32_t ds64_w = (w >= 64u) ? (w / 64u) : 16u;
	uint32_t ds64_h = (h >= 64u) ? (h / 64u) : 16u;
	uint32_t full_fmt = scene->yuv_format ? scene->yuv_format : CAM3AD_CAMX_FMT_UBWC_TP10;
	uint32_t disp_fmt = scene->ipe_out_format ? scene->ipe_out_format : full_fmt;
	uint32_t ds_fmt = scene->ds_format ? scene->ds_format : CAM3AD_CAMX_FMT_PD10;

	int32_t (*fn_fmt)(void *, cam3ad_camx_image_format_t *, uint32_t, uint32_t, uint32_t) =
	    ops->init_image_format;
	int32_t frc = 0;
	if (fn_fmt != NULL) {
		frc |= fn_fmt(ops->user_ctx, &fmt_raw,      w,      h,      scene->raw_format);
		frc |= fn_fmt(ops->user_ctx, &fmt_full,     w,      h,      full_fmt);
		frc |= fn_fmt(ops->user_ctx, &fmt_disp_out, w,      h,      disp_fmt);
		frc |= fn_fmt(ops->user_ctx, &fmt_ds4,      ds4_w,  ds4_h,  ds_fmt);
		frc |= fn_fmt(ops->user_ctx, &fmt_ds16,     ds16_w, ds16_h, ds_fmt);
		frc |= fn_fmt(ops->user_ctx, &fmt_ds64,     ds64_w, ds64_h, ds_fmt);
	} else {
		frc |= cam3ad_m2_init_image_format_fallback(&fmt_raw,      w,      h,      scene->raw_format);
		frc |= cam3ad_m2_init_image_format_fallback(&fmt_full,     w,      h,      full_fmt);
		frc |= cam3ad_m2_init_image_format_fallback(&fmt_disp_out, w,      h,      disp_fmt);
		frc |= cam3ad_m2_init_image_format_fallback(&fmt_ds4,      ds4_w,  ds4_h,  ds_fmt);
		frc |= cam3ad_m2_init_image_format_fallback(&fmt_ds16,     ds16_w, ds16_h, ds_fmt);
		frc |= cam3ad_m2_init_image_format_fallback(&fmt_ds64,     ds64_w, ds64_h, ds_fmt);
	}
	if (frc != 0) {
		return -3;
	}

	/* 2. Allocate CSL IO backing buffers & construct 6 CamX::ImageBuffer objects on heap
	 *    (raw_in, full_yuv, ds4_yuv, ds16_yuv, ds64_yuv, disp_out) */
	enum { M2_NUM_IO_BUFS = 6 };
	const cam3ad_camx_image_format_t *buf_fmts[M2_NUM_IO_BUFS] = {
		&fmt_raw, &fmt_full, &fmt_ds4, &fmt_ds16, &fmt_ds64, &fmt_disp_out
	};
	static const char *const k_buf_names[M2_NUM_IO_BUFS] = {
		"M2_OFE_RawIn", "M2_OFE_FullOut", "M2_OFE_DS4Out",
		"M2_OFE_DS16Out", "M2_OFE_DS64Out", "M2_IPE_DispOut"
	};

	cam3ad_csl_buffer_info_t csl_bufs[M2_NUM_IO_BUFS];
	void *img_bufs[M2_NUM_IO_BUFS];
	memset(csl_bufs, 0, sizeof(csl_bufs));
	memset(img_bufs, 0, sizeof(img_bufs));

	cam3ad_ofe_hwl_execute_in_t    *ofe_exec_in   = NULL;
	cam3ad_ofe_hwl_execute_out_t   *ofe_exec_out  = NULL;
	cam3ad_m2_ofe_exec_scratch_t   *ofe_scratch   = NULL;
	cam3ad_ipe_hw_configure_in_t   *ipe_cfg_in    = NULL;
	cam3ad_ipe_hw_execute_in_t     *ipe_exec_in   = NULL;
	cam3ad_ipe_hw_execute_out_t    *ipe_exec_out  = NULL;
	cam3ad_m2_ipe_substructs_t     *ipe_arena     = NULL;
	cam3ad_m2_ofe_to_ipe_handoff_t *local_handoff = NULL;
	cam3ad_m2_ofe_to_ipe_handoff_t *handoff       = ops->handoff;

	int rc = 0;
	bool all_cfi_ok = true;

	for (int i = 0; i < M2_NUM_IO_BUFS; i++) {
		size_t need = buf_fmts[i]->totalSize ? (size_t)buf_fmts[i]->totalSize : 65536u;
		/* Cap dummy backing buffer in host/selftest to <= 32 MiB while always >= totalSize */
		if (cam3ad_csl_alloc(k_buf_names[i], &csl_bufs[i], need, 4096u, 1u, NULL, 0u) != CAM3AD_CSL_SUCCESS) {
			rc = -4;
			goto cleanup;
		}
		img_bufs[i] = calloc(1u, CAM3AD_CAMX_IMAGE_BUFFER_BYTES);
		if (img_bufs[i] == NULL) {
			rc = -5;
			goto cleanup;
		}
		bool cfi_ok = false;
		if (ops->import_image_buf != NULL) {
			if (ops->import_image_buf(ops->user_ctx, img_bufs[i], buf_fmts[i], &csl_bufs[i], &cfi_ok) != 0) {
				rc = -6;
				goto cleanup;
			}
			all_cfi_ok = all_cfi_ok && cfi_ok;
		} else {
			/* Host mock path: stamp buffer handle & format pointer in mock slot */
			memcpy(img_bufs[i], &csl_bufs[i], sizeof(csl_bufs[i]));
			all_cfi_ok = true;
		}
	}
	summary->stock_imagebuf_cfi_ok = do_clear ? all_cfi_ok : (summary->stock_imagebuf_cfi_ok && all_cfi_ok);
	fprintf(stderr, "[cam3ad_m2] 6/6 CamX::ImageBuffer imported (cfi=%d)\n",
	    summary->stock_imagebuf_cfi_ok ? 1 : 0);
	fflush(stderr);

	/* 3. Allocate large HWL I/O structs on heap (avoid blowing stack: ~48 KiB combined) */
	ofe_exec_in  = (cam3ad_ofe_hwl_execute_in_t *)calloc(1u, sizeof(*ofe_exec_in));
	ofe_exec_out = (cam3ad_ofe_hwl_execute_out_t *)calloc(1u, sizeof(*ofe_exec_out));
	ofe_scratch  = (cam3ad_m2_ofe_exec_scratch_t *)calloc(1u, sizeof(*ofe_scratch));
	ipe_cfg_in   = (cam3ad_ipe_hw_configure_in_t *)calloc(1u, sizeof(*ipe_cfg_in));
	ipe_exec_in  = (cam3ad_ipe_hw_execute_in_t *)calloc(1u, sizeof(*ipe_exec_in));
	ipe_exec_out = (cam3ad_ipe_hw_execute_out_t *)calloc(1u, sizeof(*ipe_exec_out));
	ipe_arena    = (cam3ad_m2_ipe_substructs_t *)calloc(1u, sizeof(*ipe_arena));
	if (!ofe_exec_in || !ofe_exec_out || !ofe_scratch ||
	    !ipe_cfg_in || !ipe_exec_in || !ipe_exec_out || !ipe_arena) {
		rc = -7;
		goto cleanup;
	}
	if (handoff == NULL && do_ofe && do_ipe) {
		local_handoff = (cam3ad_m2_ofe_to_ipe_handoff_t *)calloc(1u, sizeof(*local_handoff));
		if (local_handoff == NULL) {
			rc = -7;
			goto cleanup;
		}
		handoff = local_handoff;
	}

	/* Stock RedMagic 10 Pro tuning mode parameter: numModes=7, sensor=1, feature1=2 */
	cam3ad_chi_tuning_mode_param_t tmode;
	cam3ad_m2_init_tuning_mode_default(&tmode);

	/* 4. OFE (icp1) Lifecycle: vt[0] FinalizeProfileProperty -> vt[2] SetupDeviceResource(0 -> 1) -> vt[3] HWLExecute.
	 *    Isolated so an OFE create/stage error NEVER prevents IPE680 (icp0) from running and reporting status! */
	int ofe_rc = 0;
	if (!do_ofe) {
		/* Phase 2 (IPE-only) preserves Phase 1 OFE summary status intact */
	} else if (!has_ofe_ops || ops->ofe_obj == NULL) {
		ofe_rc = -10;
		summary->ofe_ok = false;
		fprintf(stderr, "[cam3ad_m2] OFE skipped (has_ops=%d obj=%p)%s\n",
		    has_ofe_ops ? 1 : 0, ops->ofe_obj, do_ipe ? "; continuing to IPE680" : "");
		fflush(stderr);
	} else {
		cam3ad_ofe_port_cfg_t ofe_in_ports[1];
		cam3ad_ofe_out_port_cfg_t ofe_out_ports[4];
		cam3ad_ofe_sensor_mode_t ofe_sensor_mode;
		memset(ofe_in_ports, 0, sizeof(ofe_in_ports));
		memset(ofe_out_ports, 0, sizeof(ofe_out_ports));
		memset(&ofe_sensor_mode, 0, sizeof(ofe_sensor_mode));
		ofe_sensor_mode.sensorPixelFormat = 3u; /* BGGR (OV50E40; <4 per TranslateOFEFormatToFirmwareBayerOrder) */
		ofe_sensor_mode.width = w;
		ofe_sensor_mode.height = h;
		ofe_sensor_mode.cropLeft = 0u;
		ofe_sensor_mode.cropTop = 0u;
		ofe_sensor_mode.cropRight = w - 1u;
		ofe_sensor_mode.cropBottom = h - 1u;
		ofe_sensor_mode.rawBitWidth = (scene->raw_format == CAM3AD_CAMX_FMT_MIPI_RAW12) ? 12u : 10u;

		/* Binary-verified @ libcamxofehwl.so:0xdaab8..0xdaae4, 0xc7c30..0xc7c44, 0xc7fac..0xc7fbc,
		 * 0xcb460 (passType=5 accepts VIDEO_DS16/64=7/8), 0xd10fc..0xd1134 (VIDEO_FULL=5 populates
		 * vidOutSize@+0x18 & vidOutFov@+0x28), 0xd17a0..0xd1828 (GetMainOut returns 1=Video!), &
		 * Stock Android 15 Slot B ZSLSnapshotYUVHAL0_OFE4_cam0 seq=69 (ProfileID=9, ports 5,6,7,8):
		 * FinalizeProfileProperty saves raw pInputPorts (+0x550) & pOutputPorts (+0x560) pointers;
		 * PatchImageBuffers reads ofe_in_ports[i].pImageBuffer (+0x20) & dereferences
		 * *ofe_out_ports[i].ppImageBuffer (+0x18 -> far=0 SIGSEGV if NULL!) + numBuffers (+0x20)! */
		ofe_in_ports[0].portId = CAM3AD_OFE_IN_PORT_RAW;
		ofe_in_ports[0].pImageFormat = &fmt_raw;
		ofe_in_ports[0].groupId = 0u;
		ofe_in_ports[0].pImageBuffer = img_bufs[0];
		ofe_in_ports[0].isEnabled = 1u; /* Required @ FillGeoLibInitInput 0xd04dc & 0xd0a60 */
		ofe_out_ports[0].portId = CAM3AD_OFE_OUT_PORT_VIDEO_FULL;
		ofe_out_ports[0].pImageFormat = &fmt_full;
		ofe_out_ports[0].ppImageBuffer = &img_bufs[1];
		ofe_out_ports[0].numBuffers = 1u;
		ofe_out_ports[0].isEnabled = 1u;
		ofe_out_ports[1].portId = CAM3AD_OFE_OUT_PORT_VIDEO_DS4;
		ofe_out_ports[1].pImageFormat = &fmt_ds4;
		ofe_out_ports[1].ppImageBuffer = &img_bufs[2];
		ofe_out_ports[1].numBuffers = 1u;
		ofe_out_ports[1].isEnabled = 1u;
		ofe_out_ports[2].portId = CAM3AD_OFE_OUT_PORT_VIDEO_DS16;
		ofe_out_ports[2].pImageFormat = &fmt_ds16;
		ofe_out_ports[2].ppImageBuffer = &img_bufs[3];
		ofe_out_ports[2].numBuffers = 1u;
		ofe_out_ports[2].isEnabled = 1u;
		ofe_out_ports[3].portId = CAM3AD_OFE_OUT_PORT_VIDEO_DS64;
		ofe_out_ports[3].pImageFormat = &fmt_ds64;
		ofe_out_ports[3].ppImageBuffer = &img_bufs[4];
		ofe_out_ports[3].numBuffers = 1u;
		ofe_out_ports[3].isEnabled = 1u;

		cam3ad_ofe_finalize_profile_in_t ofe_fin;
		if (cam3ad_m2_build_ofe_finalize_in(scene, ofe_in_ports, 1u, ofe_out_ports, 4u,
		    &ofe_sensor_mode, &ofe_fin) != 0) {
			ofe_rc = -10;
		} else {
			fprintf(stderr, "[cam3ad_m2] OFE step 1/4: vt[0] FinalizeProfileProperty...\n");
			fflush(stderr);
			summary->ofe_finalize_rc = ops->ofe_finalize(ops->ofe_obj, &ofe_fin);
			fprintf(stderr, "[cam3ad_m2] OFE step 1/4: FinalizeProfileProperty rc=%d\n",
			    summary->ofe_finalize_rc);
			fflush(stderr);
			if (summary->ofe_finalize_rc != 0) {
				ofe_rc = -11;
			}
		}

		uint32_t ofe_dev_idx = 0u;
		cam3ad_ofe_setup_device_res_in_t ofe_setup0, ofe_setup1;
		if (ofe_rc == 0) {
			/* Use maxBufferCount=2 (double-buffered) to halve OFE 7-pass internal CSL pool RSS under iOS Jetsam. */
			(void)cam3ad_m2_build_ofe_setup_in(&ofe_dev_idx, 1, 2u, 0u, &ofe_setup0);
			fprintf(stderr, "[cam3ad_m2] OFE step 2/4: vt[2] SetupDeviceResource(stage=0)...\n");
			fflush(stderr);
			summary->ofe_setup0_rc = ops->ofe_setup_dev(ops->ofe_obj, &ofe_setup0);
			summary->ofe_h_device = ofe_setup0.hDeviceOut;
			fprintf(stderr, "[cam3ad_m2] OFE step 2/4: SetupDeviceResource(stage=0) rc=%d hDev=%d\n",
			    summary->ofe_setup0_rc, summary->ofe_h_device);
			fflush(stderr);
			if (summary->ofe_setup0_rc != 0) {
				ofe_rc = -12;
			}
		}

		if (ofe_rc == 0) {
			(void)cam3ad_m2_build_ofe_setup_in(&ofe_dev_idx, 1, 2u, 1u, &ofe_setup1);
			ofe_setup1.hDeviceOut = ofe_setup0.hDeviceOut;
			fprintf(stderr, "[cam3ad_m2] OFE step 3/4: vt[2] SetupDeviceResource(stage=1)...\n");
			fflush(stderr);
			summary->ofe_setup1_rc = ops->ofe_setup_dev(ops->ofe_obj, &ofe_setup1);
			fprintf(stderr, "[cam3ad_m2] OFE step 3/4: SetupDeviceResource(stage=1) rc=%d\n",
			    summary->ofe_setup1_rc);
			fflush(stderr);
			if (summary->ofe_setup1_rc != 0) {
				ofe_rc = -13;
			}
		}

		if (ofe_rc == 0) {
			static const int32_t k_ofe_out_fences[4] = { 1, 2, 3, 4 };
			cam3ad_ofe_exec_port_t ofe_exec_in_io[1];
			cam3ad_ofe_exec_out_port_t ofe_exec_out_io[4];
			memset(ofe_exec_in_io, 0, sizeof(ofe_exec_in_io));
			memset(ofe_exec_out_io, 0, sizeof(ofe_exec_out_io));
			ofe_exec_in_io[0].portId = CAM3AD_OFE_IN_PORT_RAW;
			ofe_exec_in_io[0].pImageBuffer = img_bufs[0];
			ofe_exec_out_io[0].portId = CAM3AD_OFE_OUT_PORT_VIDEO_FULL;
			ofe_exec_out_io[0].ppImageBuffer = &img_bufs[1];
			ofe_exec_out_io[0].pFence = &k_ofe_out_fences[0];
			ofe_exec_out_io[0].numBuffers = 1u;
			ofe_exec_out_io[1].portId = CAM3AD_OFE_OUT_PORT_VIDEO_DS4;
			ofe_exec_out_io[1].ppImageBuffer = &img_bufs[2];
			ofe_exec_out_io[1].pFence = &k_ofe_out_fences[1];
			ofe_exec_out_io[1].numBuffers = 1u;
			ofe_exec_out_io[2].portId = CAM3AD_OFE_OUT_PORT_VIDEO_DS16;
			ofe_exec_out_io[2].ppImageBuffer = &img_bufs[3];
			ofe_exec_out_io[2].pFence = &k_ofe_out_fences[2];
			ofe_exec_out_io[2].numBuffers = 1u;
			ofe_exec_out_io[3].portId = CAM3AD_OFE_OUT_PORT_VIDEO_DS64;
			ofe_exec_out_io[3].ppImageBuffer = &img_bufs[4];
			ofe_exec_out_io[3].pFence = &k_ofe_out_fences[3];
			ofe_exec_out_io[3].numBuffers = 1u;

			if (cam3ad_m2_build_ofe_execute_in(scene, &tmode, tdm,
			    &ofe_sensor_mode, &fmt_raw,
			    ofe_exec_in_io, 1u, ofe_exec_out_io, 4u, ofe_scratch, ofe_exec_in) != 0 ||
			    cam3ad_m2_init_ofe_execute_out(ofe_scratch, ofe_exec_out) != 0) {
				ofe_rc = -14;
			} else {
				fprintf(stderr, "[cam3ad_m2] OFE step 4/4: vt[3] HWLExecute...\n");
				fflush(stderr);
				summary->ofe_exec_rc = ops->ofe_execute(ops->ofe_obj, ofe_exec_in, ofe_exec_out);
				fprintf(stderr, "[cam3ad_m2] OFE step 4/4: HWLExecute rc=%d\n",
				    summary->ofe_exec_rc);
				fflush(stderr);
				if (summary->ofe_exec_rc != 0) {
					ofe_rc = -15;
				} else if (handoff != NULL) {
					cam3ad_m2_extract_ofe_handoff(ofe_exec_out, handoff);
					fprintf(stderr,
					    "[cam3ad_m2] OFE->IPE handoff extracted: valid=%d tmc=%d gamma=%d uvgamma=%d gtm=%d\n",
					    handoff->valid ? 1 : 0, handoff->has_tmc ? 1 : 0,
					    handoff->has_gamma ? 1 : 0, handoff->has_uvgamma ? 1 : 0,
					    handoff->has_gtm ? 1 : 0);
					fflush(stderr);
				}
			}
		}

		/* Stock OFENode request completion + Destroy() order:
		 * 1. vt[4] HWLRequestDone / ReleaseBuffers (0xdf720) calls OFEBufferManager::RecycleBuffer
		 *    for every registered CmdBufferManager & ImageBufferManager, draining m_imageBufferMap
		 *    ([bufMgr+0x70]) BEFORE ImageBufferManagers are destroyed (prevents UAF SIGKILL in
		 *    OFEBufferManager::Destroy @ 0xaca04..0xaca20!).
		 * 2. vt[5] ReleaseDeviceResource (0xdfb60) destroys the top-level OFE buffer managers while
		 *    ofe_in_ports / ofe_out_ports & img_bufs[] are still live and BEFORE DestroyHWLOFEInterface. */
		if (summary->ofe_setup1_rc == 0 && summary->ofe_exec_rc != -99 && ops->ofe_req_done != NULL) {
			cam3ad_ofe_req_done_in_t ofe_done_in;
			memset(&ofe_done_in, 0, sizeof(ofe_done_in));
			ofe_done_in.requestId = scene->request_id ? scene->request_id : 1ULL;
			ofe_done_in.isError = (summary->ofe_exec_rc != 0) ? 1u : 0u;
			summary->ofe_req_done_rc = ops->ofe_req_done(ops->ofe_obj, &ofe_done_in);
			fprintf(stderr, "[cam3ad_m2] OFE step 5/6: vt[4] HWLRequestDone(req=%llu,err=%u) rc=%d\n",
			    (unsigned long long)ofe_done_in.requestId, ofe_done_in.isError,
			    summary->ofe_req_done_rc);
			fflush(stderr);
			if (ofe_rc == 0 && summary->ofe_req_done_rc != 0) {
				ofe_rc = -16;
			}
		}
		if (summary->ofe_setup1_rc == 0 && ops->ofe_release_dev != NULL) {
			int32_t rel_rc = ops->ofe_release_dev(ops->ofe_obj);
			fprintf(stderr, "[cam3ad_m2] OFE step 6/6: vt[5] ReleaseDeviceResource rc=%d\n", rel_rc);
			fflush(stderr);
		}

		if (ofe_rc != 0) {
			fprintf(stderr,
			    "[cam3ad_m2] OFE lifecycle failed rc=%d (fin=%d s0=%d s1=%d ex=%d)%s\n",
			    ofe_rc, summary->ofe_finalize_rc, summary->ofe_setup0_rc,
			    summary->ofe_setup1_rc, summary->ofe_exec_rc,
			    do_ipe ? "; continuing to IPE680" : "");
			fflush(stderr);
		}
		summary->ofe_ok = (ofe_rc == 0);
	}

	/* 5. IPE680 (icp0) Lifecycle: config_io -> activate -> process_request -> request_done -> deactivate.
	 *    Always runs independently of OFE status so real-silicon diagnostics cover both engines in one run. */
	int ipe_rc = 0;
	if (!do_ipe) {
		/* Phase 1 (OFE-only) leaves IPE680 for Phase 2 */
	} else if (!has_ipe_ops || ops->ipe_driver == NULL) {
		ipe_rc = -20;
		summary->ipe_ok = false;
		fprintf(stderr, "[cam3ad_m2] IPE680 skipped (has_ops=%d drv=%p)\n",
		    has_ipe_ops ? 1 : 0, ops->ipe_driver);
		fflush(stderr);
	} else {
		cam3ad_ipe_port_cfg_t ipe_in_ports[4];
		cam3ad_ipe_port_cfg_t ipe_out_ports[1];
		memset(ipe_in_ports, 0, sizeof(ipe_in_ports));
		memset(ipe_out_ports, 0, sizeof(ipe_out_ports));
		ipe_in_ports[0].portId = CAM3AD_IPE_IN_PORT_FULL;
		ipe_in_ports[0].pImageFormat = &fmt_full;
		ipe_in_ports[1].portId = CAM3AD_IPE_IN_PORT_DS4;
		ipe_in_ports[1].pImageFormat = &fmt_ds4;
		ipe_in_ports[2].portId = CAM3AD_IPE_IN_PORT_DS16;
		ipe_in_ports[2].pImageFormat = &fmt_ds16;
		ipe_in_ports[3].portId = CAM3AD_IPE_IN_PORT_DS64;
		ipe_in_ports[3].pImageFormat = &fmt_ds64;
		ipe_out_ports[0].portId = CAM3AD_IPE_OUT_PORT_DISPLAY;
		ipe_out_ports[0].pImageFormat = &fmt_disp_out;

		if (cam3ad_m2_build_ipe_configure_in(scene, ipe_in_ports, 4u, ipe_out_ports, 1u,
		    0, 1, "IPE680_TITAN980", ipe_cfg_in) != 0) {
			ipe_rc = -20;
		} else {
			cam3ad_ipe_libcxx_hash_table_t ipe_out_set0;
			cam3ad_ipe_libcxx_hash_table_t ipe_out_set1;
			cam3ad_ipe_hw_configure_out_pair_t ipe_out_pair;
			cam3ad_ipe_hw_configure_out_t ipe_cfg_out;
			memset(&ipe_out_set0, 0, sizeof(ipe_out_set0));
			memset(&ipe_out_set1, 0, sizeof(ipe_out_set1));
			memset(&ipe_out_pair, 0, sizeof(ipe_out_pair));
			memset(&ipe_cfg_out, 0, sizeof(ipe_cfg_out));
			/* Binary-verified @ libcamxhwlipedriver.so:0x173e00..0x173e50 & 0x148f8c..0x1492f8:
			 * pass->vt[+0x88] (0x13db80) emplaces input port IDs into pOutPair->pOut0 and
			 * pass->vt[+0x90] (0x13de40) emplaces output port IDs into pOutPair->pOut1 via
			 * std::__1::__hash_table::__emplace_unique_key_args (0x138d50). Both MUST be
			 * valid 40 B libc++ __hash_table instances with max_load_factor = 1.0f! */
			ipe_out_set0.max_load_factor = 1.0f;
			ipe_out_set1.max_load_factor = 1.0f;
			ipe_out_pair.pOut0 = &ipe_out_set0;
			ipe_out_pair.pOut1 = &ipe_out_set1;
			ipe_cfg_out.pOutPair = &ipe_out_pair;

			fprintf(stderr, "[cam3ad_m2] IPE680 step 1/5: config_io...\n");
			fflush(stderr);
			summary->ipe_config_io_rc = ops->ipe_config_io(ops->ipe_driver, ipe_cfg_in, &ipe_cfg_out);
			fprintf(stderr, "[cam3ad_m2] IPE680 step 1/5: config_io rc=%d in_set=%zu out_set=%zu\n",
			    summary->ipe_config_io_rc, ipe_out_set0.size, ipe_out_set1.size);
			fflush(stderr);
			if (summary->ipe_config_io_rc != 0) {
				ipe_rc = -21;
			}
		}

		bool ipe_activated = false;
		if (ipe_rc == 0) {
			fprintf(stderr, "[cam3ad_m2] IPE680 step 2/5: activate...\n");
			fflush(stderr);
			summary->ipe_activate_rc = ops->ipe_activate(ops->ipe_driver);
			fprintf(stderr, "[cam3ad_m2] IPE680 step 2/5: activate rc=%d\n",
			    summary->ipe_activate_rc);
			fflush(stderr);
			if (summary->ipe_activate_rc != 0) {
				ipe_rc = -22;
			} else {
				ipe_activated = true;
			}
		}

		if (ipe_rc == 0) {
			cam3ad_ipe_exec_port_entry_t ipe_exec_in_ports[4];
			cam3ad_ipe_exec_out_port_entry_t ipe_exec_out_ports[1];
			memset(ipe_exec_in_ports, 0, sizeof(ipe_exec_in_ports));
			memset(ipe_exec_out_ports, 0, sizeof(ipe_exec_out_ports));
			ipe_exec_in_ports[0].portId       = CAM3AD_IPE_IN_PORT_FULL;
			ipe_exec_in_ports[0].pImageBuffer = img_bufs[1];
			ipe_exec_in_ports[0].fence        = 1;
			ipe_exec_in_ports[0].isValid      = 1u;
			ipe_exec_in_ports[1].portId       = CAM3AD_IPE_IN_PORT_DS4;
			ipe_exec_in_ports[1].pImageBuffer = img_bufs[2];
			ipe_exec_in_ports[1].fence        = 2;
			ipe_exec_in_ports[1].isValid      = 1u;
			ipe_exec_in_ports[2].portId       = CAM3AD_IPE_IN_PORT_DS16;
			ipe_exec_in_ports[2].pImageBuffer = img_bufs[3];
			ipe_exec_in_ports[2].fence        = 3;
			ipe_exec_in_ports[2].isValid      = 1u;
			ipe_exec_in_ports[3].portId       = CAM3AD_IPE_IN_PORT_DS64;
			ipe_exec_in_ports[3].pImageBuffer = img_bufs[4];
			ipe_exec_in_ports[3].fence        = 4;
			ipe_exec_in_ports[3].isValid      = 1u;

			ipe_exec_out_ports[0].portId        = CAM3AD_IPE_OUT_PORT_DISPLAY;
			ipe_exec_out_ports[0].ppImageBuffer = &img_bufs[5];
			ipe_exec_out_ports[0].numBuffers    = 1u;
			ipe_exec_out_ports[0].fence         = 10;
			ipe_exec_out_ports[0].isValid       = 1u;
			ipe_exec_out_ports[0].skipAddIO     = 0u;

			cam3ad_chi_tuning_mode_param_t ipe_tmode;
			cam3ad_m2_init_ipe_tuning_mode(scene, &ipe_tmode);
			if (cam3ad_m2_build_ipe_execute_in(scene, &ipe_tmode, tdm,
			    ipe_exec_in_ports, 4u, ipe_exec_out_ports, 1u, ipe_arena, ipe_exec_in) != 0) {
				ipe_rc = -23;
			} else {
				if (handoff != NULL && handoff->valid) {
					cam3ad_m2_apply_ofe_handoff_to_ipe(handoff, ipe_arena);
					fprintf(stderr,
					    "[cam3ad_m2] OFE->IPE handoff applied to IPE680 (tmc=%d gamma=%d uvgamma=%d gtm=%d)\n",
					    handoff->has_tmc ? 1 : 0, handoff->has_gamma ? 1 : 0,
					    handoff->has_uvgamma ? 1 : 0, handoff->has_gtm ? 1 : 0);
					fflush(stderr);
				}
				fprintf(stderr, "[cam3ad_m2] IPE680 step 3/5: process_request...\n");
				fflush(stderr);
				summary->ipe_exec_rc = ops->ipe_process_req(ops->ipe_driver, ipe_exec_in, ipe_exec_out);
				fprintf(stderr, "[cam3ad_m2] IPE680 step 3/5: process_request rc=%d\n",
				    summary->ipe_exec_rc);
				fflush(stderr);
				if (summary->ipe_exec_rc != 0) {
					ipe_rc = -24;
				}
			}
		}

		if (ipe_rc == 0) {
			fprintf(stderr, "[cam3ad_m2] IPE680 step 4/5: request_done...\n");
			fflush(stderr);
			summary->ipe_req_done_rc = ops->ipe_req_done(ops->ipe_driver,
			    ipe_arena->frame_proc.requestIdHead,
			    ipe_arena->frame_proc.requestIdCmd);
			fprintf(stderr, "[cam3ad_m2] IPE680 step 4/5: request_done rc=%d\n",
			    summary->ipe_req_done_rc);
			fflush(stderr);
			if (summary->ipe_req_done_rc != 0) {
				ipe_rc = -25;
			}
		}
		if (ipe_activated && ops->ipe_deactivate != NULL) {
			fprintf(stderr, "[cam3ad_m2] IPE680 step 5/5: deactivate...\n");
			fflush(stderr);
			(void)ops->ipe_deactivate(ops->ipe_driver);
		}
		if (ipe_rc != 0) {
			fprintf(stderr,
			    "[cam3ad_m2] IPE680 lifecycle failed rc=%d (cfg=%d act=%d ex=%d done=%d)\n",
			    ipe_rc, summary->ipe_config_io_rc, summary->ipe_activate_rc,
			    summary->ipe_exec_rc, summary->ipe_req_done_rc);
			fflush(stderr);
		}
		summary->ipe_ok = (ipe_rc == 0);
	}

	/* 6. Audit all captured CSLSubmit packets & optionally dump raw .bin + m2_cdm_manifest.json
	 *    immediately after this phase (so Phase 1 OFE dumps safely before Phase 2 IPE680 starts). */
	int dump_rc = cam3ad_m2_dump_captures(csl, dump_dir_or_null, summary);
	if (dump_rc != 0) {
		dump_rc = -26;
	}

	cam3ad_m2_envelope_t env;
	if (env_or_null != NULL) {
		env = *env_or_null;
	} else {
		cam3ad_m2_envelope_stock_default(&env);
	}
	summary->envelope_pass = cam3ad_m2_check_envelope(summary, &env);
	summary->ok = (summary->ofe_ok && summary->ipe_ok &&
	    summary->cdm_audit_pass && summary->envelope_pass);
	rc = (ofe_rc != 0) ? ofe_rc : ((ipe_rc != 0) ? ipe_rc : dump_rc);

cleanup:
	free(local_handoff);
	free(ipe_arena);
	free(ipe_exec_out);
	free(ipe_exec_in);
	free(ipe_cfg_in);
	free(ofe_scratch);
	free(ofe_exec_out);
	free(ofe_exec_in);
	for (int i = M2_NUM_IO_BUFS - 1; i >= 0; i--) {
		if (img_bufs[i] != NULL) {
			if (ops->destroy_image_buf != NULL) {
				ops->destroy_image_buf(ops->user_ctx, img_bufs[i]);
			}
			free(img_bufs[i]);
		}
		if (csl_bufs[i].hBuffer > 0) {
			(void)cam3ad_csl_release_buffer(csl_bufs[i].hBuffer);
		}
	}
	return rc;
}

uint32_t
cam3ad_m2_parse_phase_arg(const char *arg)
{
	if (arg == NULL || arg[0] == '\0') {
		return 0u;
	}
	if (strcmp(arg, "ofe") == 0 || strcmp(arg, "OFE") == 0) {
		return CAM3AD_M2_RUN_OFE;
	}
	if (strcmp(arg, "ipe") == 0 || strcmp(arg, "IPE") == 0) {
		return CAM3AD_M2_RUN_IPE;
	}
	if (strcmp(arg, "both") == 0 || strcmp(arg, "BOTH") == 0 || strcmp(arg, "all") == 0) {
		return CAM3AD_M2_RUN_OFE | CAM3AD_M2_RUN_IPE;
	}
	return 0u;
}

int
cam3ad_m2_run_with_ops(cam3ad_csl_shim_ctx_t *csl, const cam3ad_m2_hwl_ops_t *ops,
    const cam3ad_m2_scene_cfg_t *scene, void *tdm, const char *dump_dir_or_null,
    const cam3ad_m2_envelope_t *env_or_null, cam3ad_m2_run_summary_t *summary)
{
	return cam3ad_m2_run_with_ops_flags(csl, ops, scene, tdm, dump_dir_or_null,
	    env_or_null, CAM3AD_M2_RUN_ALL, summary);
}

/* ---- 5b. M4 Phase 1 Real /dev/redwood-spectra Hardware Execution Helpers ---- */
int
cam3ad_m4_generate_synthetic_raw10(uint8_t *dst, uint32_t width, uint32_t height,
    uint32_t stride)
{
	if (dst == NULL || width < 4u || (width & 3u) != 0u || height < 2u || (height & 1u) != 0u) {
		return -1;
	}
	uint32_t min_stride = (width * 5u) / 4u;
	if (stride < min_stride) {
		return -2;
	}

	/* Deterministic 8x6 color-checker + horizontal ramp in OV50E40 BGGR 10-bit MIPI_RAW10
	 * (black level = 64, dynamic range [80..920], 4 pixels packed into 5 bytes). */
	static const uint16_t k_patch_rgb[8][3] = {
		{ 760u, 220u, 200u }, /* warm red */
		{ 220u, 740u, 240u }, /* vivid green */
		{ 210u, 260u, 780u }, /* deep blue */
		{ 760u, 720u, 220u }, /* yellow */
		{ 220u, 720u, 760u }, /* cyan */
		{ 740u, 240u, 740u }, /* magenta */
		{ 680u, 510u, 400u }, /* skin tone */
		{ 540u, 540u, 540u }, /* neutral gray */
	};

	for (uint32_t y = 0u; y < height; y++) {
		uint8_t *row = dst + (size_t)y * (size_t)stride;
		uint32_t py = (y * 6u) / height;
		if (py > 5u) py = 5u;
		uint32_t y_row_odd = y & 1u;

		for (uint32_t x = 0u; x < width; x += 4u) {
			uint16_t p[4];
			for (uint32_t k = 0u; k < 4u; k++) {
				uint32_t xx = x + k;
				uint32_t px = (xx * 8u) / width;
				if (px > 7u) px = 7u;
				uint32_t idx = (px + py) & 7u;

				/* Bottom band (py == 5) is a pure smooth neutral gray ramp [96..900] */
				uint32_t r_val, g_val, b_val;
				if (py == 5u) {
					uint32_t ramp = 96u + ((xx * 804u) / (width - 1u));
					r_val = g_val = b_val = ramp;
				} else {
					/* Modulate patch brightness gently across x so gradients test ANR/ASF */
					uint32_t mod = 70u + ((xx * 50u) / (width - 1u)); /* 0.70x .. 1.20x */
					r_val = 64u + ((k_patch_rgb[idx][0] - 64u) * mod) / 100u;
					g_val = 64u + ((k_patch_rgb[idx][1] - 64u) * mod) / 100u;
					b_val = 64u + ((k_patch_rgb[idx][2] - 64u) * mod) / 100u;
				}

				/* BGGR Bayer ordering (OV50E40 sensorPixelFormat = 3):
				 *   even row: B, Gb, B, Gb
				 *   odd  row: Gr, R, Gr, R */
				uint32_t val;
				if (y_row_odd == 0u) {
					val = ((xx & 1u) == 0u) ? b_val : g_val;
				} else {
					val = ((xx & 1u) == 0u) ? g_val : r_val;
				}
				if (val > 1023u) val = 1023u;
				p[k] = (uint16_t)val;
			}
			uint8_t *o = row + ((size_t)(x >> 2) * 5u);
			o[0] = (uint8_t)(p[0] >> 2);
			o[1] = (uint8_t)(p[1] >> 2);
			o[2] = (uint8_t)(p[2] >> 2);
			o[3] = (uint8_t)(p[3] >> 2);
			o[4] = (uint8_t)((p[0] & 3u) |
			                 ((p[1] & 3u) << 2) |
			                 ((p[2] & 3u) << 4) |
			                 ((p[3] & 3u) << 6));
		}
		if (stride > min_stride) {
			memset(row + min_stride, 0, (size_t)(stride - min_stride));
		}
	}
	return 0;
}

bool
cam3ad_m4_analyze_nv12(const uint8_t *buf, size_t buf_len, uint32_t width, uint32_t height,
    uint32_t stride, uint32_t slice_height, cam3ad_m4_nv12_stats_t *out_stats)
{
	if (out_stats == NULL) {
		return false;
	}
	memset(out_stats, 0, sizeof(*out_stats));
	if (buf == NULL || width < 2u || height < 2u || stride < width || slice_height < height) {
		return false;
	}
	size_t y_plane_bytes = (size_t)stride * (size_t)slice_height;
	size_t uv_h = (size_t)(height / 2u);
	size_t uv_need = (uv_h > 0u) ? ((uv_h - 1u) * (size_t)stride + (size_t)width) : 0u;
	if (y_plane_bytes > buf_len || uv_need > buf_len - y_plane_bytes) {
		return false;
	}

	uint8_t y_min = 255u, y_max = 0u;
	uint64_t y_sum = 0ULL, y_nz = 0ULL, y_cnt = 0ULL;
	for (uint32_t y = 0u; y < height; y++) {
		const uint8_t *row = buf + (size_t)y * (size_t)stride;
		for (uint32_t x = 0u; x < width; x++) {
			uint8_t v = row[x];
			if (v < y_min) y_min = v;
			if (v > y_max) y_max = v;
			if (v != 0u) y_nz++;
			y_sum += v;
			y_cnt++;
		}
	}

	const uint8_t *uv_base = buf + y_plane_bytes;
	uint8_t u_min = 255u, u_max = 0u, v_min = 255u, v_max = 0u;
	uint64_t u_sum = 0ULL, v_sum = 0ULL, uv_nz = 0ULL, uv_nonneut = 0ULL, uv_pairs = 0ULL;
	for (size_t y = 0u; y < uv_h; y++) {
		const uint8_t *row = uv_base + y * (size_t)stride;
		for (uint32_t x = 0u; x + 1u < width; x += 2u) {
			uint8_t c0 = row[x];
			uint8_t c1 = row[x + 1u];
			if (c0 < u_min) u_min = c0;
			if (c0 > u_max) u_max = c0;
			if (c1 < v_min) v_min = c1;
			if (c1 > v_max) v_max = c1;
			if (c0 != 0u || c1 != 0u) uv_nz++;
			int d0 = (int)c0 - 128;
			int d1 = (int)c1 - 128;
			if (d0 < -2 || d0 > 2 || d1 < -2 || d1 > 2) uv_nonneut++;
			u_sum += c0;
			v_sum += c1;
			uv_pairs++;
		}
	}

	out_stats->valid = true;
	out_stats->width = width;
	out_stats->height = height;
	out_stats->stride = stride;
	out_stats->slice_height = slice_height;
	out_stats->y_min = y_min;
	out_stats->y_max = y_max;
	out_stats->y_mean = (y_cnt > 0ULL) ? ((double)y_sum / (double)y_cnt) : 0.0;
	out_stats->y_nonzero_pct = (y_cnt > 0ULL) ? (100.0 * (double)y_nz / (double)y_cnt) : 0.0;
	out_stats->u_min = u_min;
	out_stats->u_max = u_max;
	out_stats->u_mean = (uv_pairs > 0ULL) ? ((double)u_sum / (double)uv_pairs) : 0.0;
	out_stats->v_min = v_min;
	out_stats->v_max = v_max;
	out_stats->v_mean = (uv_pairs > 0ULL) ? ((double)v_sum / (double)uv_pairs) : 0.0;
	out_stats->uv_nonzero_pct = (uv_pairs > 0ULL) ? (100.0 * (double)uv_nz / (double)uv_pairs) : 0.0;
	out_stats->uv_nonneutral_pct = (uv_pairs > 0ULL) ? (100.0 * (double)uv_nonneut / (double)uv_pairs) : 0.0;
	return true;
}

int
cam3ad_m4_hw_run_with_ops(cam3ad_csl_shim_ctx_t *csl, const cam3ad_m2_hwl_ops_t *ops,
    const cam3ad_m2_scene_cfg_t *scene_in, void *tdm, const cam3ad_m4_hw_cfg_t *cfg,
    cam3ad_m4_hw_result_t *res)
{
	if (res != NULL) {
		memset(res, 0, sizeof(*res));
	}
	if (csl == NULL || ops == NULL || scene_in == NULL || cfg == NULL || res == NULL) {
		return -1;
	}
	uint32_t warmup = (cfg->warmup_frames == 0u) ? 1u : cfg->warmup_frames;
	if (warmup > CAM3AD_M4_MAX_WARMUP_FRAMES) {
		return -1;
	}
	uint32_t ofe_warmup = (cfg->ofe_tintless_warmup > 0u) ? cfg->ofe_tintless_warmup : warmup;
	if (ofe_warmup > CAM3AD_M4_MAX_OFE_TINTLESS_WARMUP) {
		return -1;
	}
	bool has_ofe_ops = (ops->ofe_finalize != NULL && ops->ofe_setup_dev != NULL &&
	    ops->ofe_execute != NULL && ops->ofe_obj != NULL);
	bool has_ipe_ops = (ops->ipe_config_io != NULL && ops->ipe_activate != NULL &&
	    ops->ipe_process_req != NULL && ops->ipe_req_done != NULL &&
	    (ops->ipe_driver != NULL || ops->on_ofe_to_ipe_switch != NULL));
	if (!has_ofe_ops || !has_ipe_ops) {
		return -2;
	}

	cam3ad_m2_scene_cfg_t scene = *scene_in;
	if (cfg->out_format != 0u) {
		scene.ipe_out_format = cfg->out_format;
	}
	uint32_t w = scene.width ? scene.width : 4096u;
	uint32_t h = scene.height ? scene.height : 3072u;
	uint32_t ds4_w = (w >= 4u) ? (w / 4u) : 64u;
	uint32_t ds4_h = (h >= 4u) ? (h / 4u) : 64u;
	uint32_t ds16_w = (w >= 16u) ? (w / 16u) : 32u;
	uint32_t ds16_h = (h >= 16u) ? (h / 16u) : 32u;
	uint32_t ds64_w = (w >= 64u) ? (w / 64u) : 16u;
	uint32_t ds64_h = (h >= 64u) ? (h / 64u) : 16u;
	uint32_t full_fmt = scene.yuv_format ? scene.yuv_format : CAM3AD_CAMX_FMT_UBWC_TP10;
	uint32_t disp_fmt = scene.ipe_out_format ? scene.ipe_out_format : CAM3AD_CAMX_FMT_NV21;
	uint32_t ds_fmt   = scene.ds_format ? scene.ds_format : CAM3AD_CAMX_FMT_PD10;

	res->warmup_frames = ofe_warmup;
	res->out_format = disp_fmt;
	res->m2_sum.ofe_finalize_rc  = -99;
	res->m2_sum.ofe_setup0_rc    = -99;
	res->m2_sum.ofe_setup1_rc    = -99;
	res->m2_sum.ofe_exec_rc      = -99;
	res->m2_sum.ofe_req_done_rc  = -99;
	res->m2_sum.ipe_config_io_rc = -99;
	res->m2_sum.ipe_activate_rc  = -99;
	res->m2_sum.ipe_exec_rc      = -99;
	res->m2_sum.ipe_req_done_rc  = -99;

	cam3ad_csl_shim_set_active(csl);
	cam3ad_csl_shim_clear_captures(csl);
	cam3ad_csl_shim_reset_hw_stats(csl);
	cam3ad_csl_shim_set_ipe_scratch_fallback(csl, cfg->ipe_scratch_fallback);

	/* 1. Initialize all 6 shared ImageFormat descriptors ONCE */
	cam3ad_camx_image_format_t fmt_raw, fmt_full, fmt_disp_out, fmt_ds4, fmt_ds16, fmt_ds64;
	int32_t (*fn_fmt)(void *, cam3ad_camx_image_format_t *, uint32_t, uint32_t, uint32_t) =
	    ops->init_image_format;
	int32_t frc = 0;
	if (fn_fmt != NULL) {
		frc |= fn_fmt(ops->user_ctx, &fmt_raw,      w,      h,      scene.raw_format);
		frc |= fn_fmt(ops->user_ctx, &fmt_full,     w,      h,      full_fmt);
		frc |= fn_fmt(ops->user_ctx, &fmt_disp_out, w,      h,      disp_fmt);
		frc |= fn_fmt(ops->user_ctx, &fmt_ds4,      ds4_w,  ds4_h,  ds_fmt);
		frc |= fn_fmt(ops->user_ctx, &fmt_ds16,     ds16_w, ds16_h, ds_fmt);
		frc |= fn_fmt(ops->user_ctx, &fmt_ds64,     ds64_w, ds64_h, ds_fmt);
	} else {
		frc |= cam3ad_m2_init_image_format_fallback(&fmt_raw,      w,      h,      scene.raw_format);
		frc |= cam3ad_m2_init_image_format_fallback(&fmt_full,     w,      h,      full_fmt);
		frc |= cam3ad_m2_init_image_format_fallback(&fmt_disp_out, w,      h,      disp_fmt);
		frc |= cam3ad_m2_init_image_format_fallback(&fmt_ds4,      ds4_w,  ds4_h,  ds_fmt);
		frc |= cam3ad_m2_init_image_format_fallback(&fmt_ds16,     ds16_w, ds16_h, ds_fmt);
		frc |= cam3ad_m2_init_image_format_fallback(&fmt_ds64,     ds64_w, ds64_h, ds_fmt);
	}
	if (frc != 0) {
		res->rc = -3;
		return -3;
	}

	/* 2. Allocate 6 shared IO DMA buffers ONCE in SPECTRA_BUF_REGION_IO (flags=0x0009 -> shift8=1)
	 *    so OFE outputs [1..4] chain zero-copy directly into IPE680 inputs [0..3]! */
	enum { M4_NUM_IO_BUFS = 6 };
	const cam3ad_camx_image_format_t *buf_fmts[M4_NUM_IO_BUFS] = {
		&fmt_raw, &fmt_full, &fmt_ds4, &fmt_ds16, &fmt_ds64, &fmt_disp_out
	};
	static const char *const k_buf_names[M4_NUM_IO_BUFS] = {
		"M4_IO_RawIn", "M4_IO_FullPyr", "M4_IO_DS4Pyr",
		"M4_IO_DS16Pyr", "M4_IO_DS64Pyr", "M4_IO_DispOut"
	};

	cam3ad_csl_buffer_info_t csl_bufs[M4_NUM_IO_BUFS];
	void *img_bufs[M4_NUM_IO_BUFS];
	memset(csl_bufs, 0, sizeof(csl_bufs));
	memset(img_bufs, 0, sizeof(img_bufs));

	cam3ad_ofe_hwl_execute_in_t    *ofe_exec_in  = NULL;
	cam3ad_ofe_hwl_execute_out_t   *ofe_exec_out = NULL;
	cam3ad_m2_ofe_exec_scratch_t   *ofe_scratch  = NULL;
	cam3ad_ipe_hw_configure_in_t   *ipe_cfg_in   = NULL;
	cam3ad_ipe_hw_execute_in_t     *ipe_exec_in  = NULL;
	cam3ad_ipe_hw_execute_out_t    *ipe_exec_out = NULL;
	cam3ad_m2_ipe_substructs_t     *ipe_arena    = NULL;
	cam3ad_m2_ofe_to_ipe_handoff_t *handoff      = NULL;
	cam3ad_ofe_tintless_stats_t    *auto_tl      = NULL;

	int rc = 0;
	bool all_cfi_ok = true;
	for (int i = 0; i < M4_NUM_IO_BUFS; i++) {
		size_t need = buf_fmts[i]->totalSize ? (size_t)buf_fmts[i]->totalSize : 65536u;
		/* CSL flags = 0x0009 (HW_RW | UMD, NO 0x00a4) -> SPECTRA_BUF_REGION_IO & shift8=1 */
		if (cam3ad_csl_alloc(k_buf_names[i], &csl_bufs[i], need, 4096u, 0x0009u, NULL, 0u) != CAM3AD_CSL_SUCCESS) {
			rc = -4;
			goto cleanup;
		}
		img_bufs[i] = calloc(1u, CAM3AD_CAMX_IMAGE_BUFFER_BYTES);
		if (img_bufs[i] == NULL) {
			rc = -5;
			goto cleanup;
		}
		bool cfi_ok = false;
		if (ops->import_image_buf != NULL) {
			if (ops->import_image_buf(ops->user_ctx, img_bufs[i], buf_fmts[i], &csl_bufs[i], &cfi_ok) != 0) {
				rc = -6;
				goto cleanup;
			}
			all_cfi_ok = all_cfi_ok && cfi_ok;
		} else {
			memcpy(img_bufs[i], &csl_bufs[i], sizeof(csl_bufs[i]));
			all_cfi_ok = true;
		}
	}
	res->m2_sum.stock_imagebuf_cfi_ok = all_cfi_ok;

	/* Record real shared SMMU IOVAs for telemetry & zero-copy audit */
	(void)cam3ad_csl_shim_lookup_iova(csl, csl_bufs[0].hBuffer, &res->raw_iova, NULL, NULL);
	for (int p = 0; p < 4; p++) {
		(void)cam3ad_csl_shim_lookup_iova(csl, csl_bufs[1 + p].hBuffer, &res->pyramid_iova[p], NULL, NULL);
	}
	(void)cam3ad_csl_shim_lookup_iova(csl, csl_bufs[5].hBuffer, &res->nv12_iova, NULL, NULL);

	/* 3. Load input RAW10 from disk or generate deterministic synthetic BGGR MIPI_RAW10,
	 *    upload to kernel DMA, and mark pyramid/output buffers [1..5] hw_owned! */
	uint32_t raw_stride = fmt_raw.rawStride ? fmt_raw.rawStride : (((w * 5u / 4u) + 15u) & ~15u);
	size_t raw_bytes = (size_t)raw_stride * (size_t)h;
	if (raw_bytes == 0u || raw_bytes > csl_bufs[0].size) {
		rc = -7;
		goto cleanup;
	}
	if (cfg->raw10_mem != NULL && cfg->raw10_mem_bytes >= raw_bytes) {
		memcpy(csl_bufs[0].pVirtualAddr, cfg->raw10_mem, raw_bytes);
	} else if (cfg->raw10_path != NULL && cfg->raw10_path[0] != '\0') {
		FILE *rf = fopen(cfg->raw10_path, "rb");
		if (rf == NULL) {
			fprintf(stderr, "[cam3ad_m4] ERROR: cannot open --m4-raw10 '%s' (errno=%d)\n",
			    cfg->raw10_path, errno);
			fflush(stderr);
			rc = -8;
			goto cleanup;
		}
		size_t got = fread(csl_bufs[0].pVirtualAddr, 1u, raw_bytes, rf);
		fclose(rf);
		if (got < raw_bytes) {
			fprintf(stderr, "[cam3ad_m4] ERROR: short RAW10 read (%zu < %zu bytes)\n",
			    got, raw_bytes);
			fflush(stderr);
			rc = -9;
			goto cleanup;
		}
	} else {
		if (cam3ad_m4_generate_synthetic_raw10((uint8_t *)csl_bufs[0].pVirtualAddr,
		    w, h, raw_stride) != 0) {
			rc = -10;
			goto cleanup;
		}
	}
	if (scene.p_tintless_stats == NULL && !scene.is_isz_2x) {
		const char *tl_env = getenv("CAM3AD_M4_TINTLESS");
		if (tl_env == NULL || tl_env[0] != '0') {
			auto_tl = (cam3ad_ofe_tintless_stats_t *)calloc(1u, sizeof(*auto_tl));
			if (auto_tl != NULL) {
				uint32_t tl_bl = 64u;
				if (scene.has_dynamic_black_level) {
					float bl_avg = 0.25f * (scene.dynamic_black_level[0] + scene.dynamic_black_level[1] +
					    scene.dynamic_black_level[2] + scene.dynamic_black_level[3]);
					if (isfinite(bl_avg) && bl_avg >= 0.0f && bl_avg <= 255.0f) {
						tl_bl = (uint32_t)(bl_avg + 0.5f);
					}
				}
				uint64_t tl_h = cam3ad_m2_extract_tintless_stats_from_raw10(
				    (const uint8_t *)csl_bufs[0].pVirtualAddr,
				    w, h, raw_stride, scene.bayer_order, tl_bl,
				    CAM3AD_OFE_TINTLESS_SAT_LIMIT_14B, auto_tl);
				if (tl_h != 0ULL) {
					scene.p_tintless_stats = auto_tl;
					scene.tintless_hash    = tl_h;
				}
			}
		}
	}
	if (cam3ad_csl_shim_sync_buf_to_hw(csl, csl_bufs[0].hBuffer, 0u, (uint32_t)raw_bytes) != CAM3AD_CSL_SUCCESS) {
		rc = -11;
		goto cleanup;
	}
	res->raw_bytes = (uint32_t)raw_bytes;

	/* Mark OFE->IPE shared pyramid [1..4] and IPE output [5] hw_owned so CSLSubmit NEVER
	 * overwrites hardware-written UBWC_TP10/PD10/NV12 DMA contents from CPU shadows! */
	for (int i = 1; i < M4_NUM_IO_BUFS; i++) {
		if (cam3ad_csl_shim_mark_buf_hw_owned(csl, csl_bufs[i].hBuffer, true) != CAM3AD_CSL_SUCCESS) {
			rc = -12;
			goto cleanup;
		}
	}

	ofe_exec_in  = (cam3ad_ofe_hwl_execute_in_t *)calloc(1u, sizeof(*ofe_exec_in));
	ofe_exec_out = (cam3ad_ofe_hwl_execute_out_t *)calloc(1u, sizeof(*ofe_exec_out));
	ofe_scratch  = (cam3ad_m2_ofe_exec_scratch_t *)calloc(1u, sizeof(*ofe_scratch));
	ipe_cfg_in   = (cam3ad_ipe_hw_configure_in_t *)calloc(1u, sizeof(*ipe_cfg_in));
	ipe_exec_in  = (cam3ad_ipe_hw_execute_in_t *)calloc(1u, sizeof(*ipe_exec_in));
	ipe_exec_out = (cam3ad_ipe_hw_execute_out_t *)calloc(1u, sizeof(*ipe_exec_out));
	ipe_arena    = (cam3ad_m2_ipe_substructs_t *)calloc(1u, sizeof(*ipe_arena));
	handoff      = (cam3ad_m2_ofe_to_ipe_handoff_t *)calloc(1u, sizeof(*handoff));
	if (!ofe_exec_in || !ofe_exec_out || !ofe_scratch ||
	    !ipe_cfg_in || !ipe_exec_in || !ipe_exec_out || !ipe_arena || !handoff) {
		rc = -13;
		goto cleanup;
	}

	cam3ad_chi_tuning_mode_param_t tmode;
	cam3ad_m2_init_tuning_mode_for_sensor(scene.sensor_id, &tmode);

	/* 4. PHASE 1 — OFE (icp1) on Real Hardware: RAW10 -> 4-level UBWC_TP10/PD10 Pyramid */
	cam3ad_csl_shim_set_default_core(csl, CAM3AD_CSL_CORE_ICP1_OFE);
	int ofe_rc = 0;
	{
		cam3ad_ofe_port_cfg_t ofe_in_ports[1];
		cam3ad_ofe_out_port_cfg_t ofe_out_ports[4];
		cam3ad_ofe_sensor_mode_t ofe_sensor_mode;
		memset(ofe_in_ports, 0, sizeof(ofe_in_ports));
		memset(ofe_out_ports, 0, sizeof(ofe_out_ports));
		memset(&ofe_sensor_mode, 0, sizeof(ofe_sensor_mode));
		ofe_sensor_mode.sensorPixelFormat = cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer(scene.bayer_order);
		ofe_sensor_mode.width = w;
		ofe_sensor_mode.height = h;
		ofe_sensor_mode.cropLeft = 0u;
		ofe_sensor_mode.cropTop = 0u;
		ofe_sensor_mode.cropRight = w - 1u;
		ofe_sensor_mode.cropBottom = h - 1u;
		ofe_sensor_mode.rawBitWidth = (scene.raw_format == CAM3AD_CAMX_FMT_MIPI_RAW12) ? 12u : 10u;

		ofe_in_ports[0].portId = CAM3AD_OFE_IN_PORT_RAW;
		ofe_in_ports[0].pImageFormat = &fmt_raw;
		ofe_in_ports[0].pImageBuffer = img_bufs[0];
		ofe_in_ports[0].isEnabled = 1u;
		ofe_out_ports[0].portId = CAM3AD_OFE_OUT_PORT_VIDEO_FULL;
		ofe_out_ports[0].pImageFormat = &fmt_full;
		ofe_out_ports[0].ppImageBuffer = &img_bufs[1];
		ofe_out_ports[0].numBuffers = 1u;
		ofe_out_ports[0].isEnabled = 1u;
		ofe_out_ports[1].portId = CAM3AD_OFE_OUT_PORT_VIDEO_DS4;
		ofe_out_ports[1].pImageFormat = &fmt_ds4;
		ofe_out_ports[1].ppImageBuffer = &img_bufs[2];
		ofe_out_ports[1].numBuffers = 1u;
		ofe_out_ports[1].isEnabled = 1u;
		ofe_out_ports[2].portId = CAM3AD_OFE_OUT_PORT_VIDEO_DS16;
		ofe_out_ports[2].pImageFormat = &fmt_ds16;
		ofe_out_ports[2].ppImageBuffer = &img_bufs[3];
		ofe_out_ports[2].numBuffers = 1u;
		ofe_out_ports[2].isEnabled = 1u;
		ofe_out_ports[3].portId = CAM3AD_OFE_OUT_PORT_VIDEO_DS64;
		ofe_out_ports[3].pImageFormat = &fmt_ds64;
		ofe_out_ports[3].ppImageBuffer = &img_bufs[4];
		ofe_out_ports[3].numBuffers = 1u;
		ofe_out_ports[3].isEnabled = 1u;

		cam3ad_ofe_finalize_profile_in_t ofe_fin;
		if (cam3ad_m2_build_ofe_finalize_in(&scene, ofe_in_ports, 1u, ofe_out_ports, 4u,
		    &ofe_sensor_mode, &ofe_fin) != 0) {
			ofe_rc = -20;
		} else {
			res->m2_sum.ofe_finalize_rc = ops->ofe_finalize(ops->ofe_obj, &ofe_fin);
			if (res->m2_sum.ofe_finalize_rc != 0) {
				ofe_rc = -21;
			}
		}

		uint32_t ofe_dev_idx = 0u;
		cam3ad_ofe_setup_device_res_in_t ofe_setup0, ofe_setup1;
		if (ofe_rc == 0) {
			(void)cam3ad_m2_build_ofe_setup_in(&ofe_dev_idx, 1, 2u, 0u, &ofe_setup0);
			res->m2_sum.ofe_setup0_rc = ops->ofe_setup_dev(ops->ofe_obj, &ofe_setup0);
			res->m2_sum.ofe_h_device = ofe_setup0.hDeviceOut;
			if (res->m2_sum.ofe_setup0_rc != 0) {
				ofe_rc = -22;
			}
		}
		if (ofe_rc == 0) {
			(void)cam3ad_m2_build_ofe_setup_in(&ofe_dev_idx, 1, 2u, 1u, &ofe_setup1);
			ofe_setup1.hDeviceOut = ofe_setup0.hDeviceOut;
			res->m2_sum.ofe_setup1_rc = ops->ofe_setup_dev(ops->ofe_obj, &ofe_setup1);
			if (res->m2_sum.ofe_setup1_rc != 0) {
				ofe_rc = -23;
			}
		}

		if (ofe_rc == 0) {
			static const int32_t k_ofe_fences[4] = { 1, 2, 3, 4 };
			cam3ad_ofe_exec_port_t ofe_in_io[1];
			cam3ad_ofe_exec_out_port_t ofe_out_io[4];
			memset(ofe_in_io, 0, sizeof(ofe_in_io));
			memset(ofe_out_io, 0, sizeof(ofe_out_io));
			ofe_in_io[0].portId = CAM3AD_OFE_IN_PORT_RAW;
			ofe_in_io[0].pImageBuffer = img_bufs[0];
			for (int p = 0; p < 4; p++) {
				ofe_out_io[p].portId = CAM3AD_OFE_OUT_PORT_VIDEO_FULL + (uint32_t)p;
				ofe_out_io[p].ppImageBuffer = &img_bufs[1 + p];
				ofe_out_io[p].pFence = &k_ofe_fences[p];
				ofe_out_io[p].numBuffers = 1u;
			}

			for (uint32_t f = 0u; f < ofe_warmup && ofe_rc == 0; f++) {
				cam3ad_m2_scene_cfg_t fscene = scene;
				fscene.request_id = 1ULL + (uint64_t)f;
				if (cam3ad_m2_build_ofe_execute_in(&fscene, &tmode, tdm,
				    &ofe_sensor_mode, &fmt_raw,
				    ofe_in_io, 1u, ofe_out_io, 4u, ofe_scratch, ofe_exec_in) != 0 ||
				    cam3ad_m2_init_ofe_execute_out(ofe_scratch, ofe_exec_out) != 0) {
					ofe_rc = -24;
					break;
				}
				res->m2_sum.ofe_exec_rc = ops->ofe_execute(ops->ofe_obj, ofe_exec_in, ofe_exec_out);
				if (res->m2_sum.ofe_exec_rc != 0) {
					ofe_rc = -25;
				} else {
					cam3ad_m2_extract_ofe_handoff(ofe_exec_out, handoff);
				}
				if (ops->ofe_req_done != NULL) {
					cam3ad_ofe_req_done_in_t done_in;
					memset(&done_in, 0, sizeof(done_in));
					done_in.requestId = fscene.request_id;
					done_in.isError = (res->m2_sum.ofe_exec_rc != 0) ? 1u : 0u;
					res->m2_sum.ofe_req_done_rc = ops->ofe_req_done(ops->ofe_obj, &done_in);
					if (ofe_rc == 0 && res->m2_sum.ofe_req_done_rc != 0) {
						ofe_rc = -26;
					}
				}
			}
		}

		if (res->m2_sum.ofe_setup1_rc == 0 && ops->ofe_release_dev != NULL) {
			(void)ops->ofe_release_dev(ops->ofe_obj);
		}
		res->m2_sum.ofe_ok = (ofe_rc == 0);
	}
	(void)cam3ad_csl_shim_get_hw_stats(csl, CAM3AD_CSL_CORE_ICP1_OFE, &res->ofe_hw);
	if (ofe_rc != 0) {
		rc = ofe_rc;
		goto dump_and_cleanup;
	}

	/* Switch default core to ICP0 (IPE680) BEFORE on_ofe_to_ipe_switch so any CSLAlloc
	 * inside cam3ad_ipehwl_init (as well as ipe_config_io) targets ICP0_SHARED! */
	cam3ad_csl_shim_set_default_core(csl, CAM3AD_CSL_CORE_ICP0_IPE);

	/* Optional native phase-switch hook: tear down ofehwl & init ipehwl while shared IO pyramid stays live */
	void *ipe_driver = ops->ipe_driver;
	if (ops->on_ofe_to_ipe_switch != NULL) {
		int32_t sw_rc = ops->on_ofe_to_ipe_switch(ops->user_ctx, &ipe_driver);
		if (sw_rc != 0 || ipe_driver == NULL) {
			rc = -29;
			goto dump_and_cleanup;
		}
	}
	if (ipe_driver == NULL) {
		rc = -29;
		goto dump_and_cleanup;
	}

	/* 5. PHASE 2 — IPE680 (icp0) on Real Hardware: Zero-Copy UBWC_TP10/PD10 Pyramid -> NV21/NV12 */
	int ipe_rc = 0;
	{
		cam3ad_ipe_port_cfg_t ipe_in_ports[4];
		cam3ad_ipe_port_cfg_t ipe_out_ports[1];
		memset(ipe_in_ports, 0, sizeof(ipe_in_ports));
		memset(ipe_out_ports, 0, sizeof(ipe_out_ports));
		ipe_in_ports[0].portId = CAM3AD_IPE_IN_PORT_FULL;
		ipe_in_ports[0].pImageFormat = &fmt_full;
		ipe_in_ports[1].portId = CAM3AD_IPE_IN_PORT_DS4;
		ipe_in_ports[1].pImageFormat = &fmt_ds4;
		ipe_in_ports[2].portId = CAM3AD_IPE_IN_PORT_DS16;
		ipe_in_ports[2].pImageFormat = &fmt_ds16;
		ipe_in_ports[3].portId = CAM3AD_IPE_IN_PORT_DS64;
		ipe_in_ports[3].pImageFormat = &fmt_ds64;
		ipe_out_ports[0].portId = CAM3AD_IPE_OUT_PORT_DISPLAY;
		ipe_out_ports[0].pImageFormat = &fmt_disp_out;

		if (cam3ad_m2_build_ipe_configure_in(&scene, ipe_in_ports, 4u, ipe_out_ports, 1u,
		    0, 1, "IPE680_TITAN980", ipe_cfg_in) != 0) {
			ipe_rc = -30;
		} else {
			cam3ad_ipe_libcxx_hash_table_t set0, set1;
			cam3ad_ipe_hw_configure_out_pair_t pair;
			cam3ad_ipe_hw_configure_out_t cfg_out;
			memset(&set0, 0, sizeof(set0));
			memset(&set1, 0, sizeof(set1));
			memset(&pair, 0, sizeof(pair));
			memset(&cfg_out, 0, sizeof(cfg_out));
			set0.max_load_factor = 1.0f;
			set1.max_load_factor = 1.0f;
			pair.pOut0 = &set0;
			pair.pOut1 = &set1;
			cfg_out.pOutPair = &pair;

			res->m2_sum.ipe_config_io_rc = ops->ipe_config_io(ipe_driver, ipe_cfg_in, &cfg_out);
			if (res->m2_sum.ipe_config_io_rc != 0) {
				ipe_rc = -31;
			}
		}

		bool ipe_activated = false;
		if (ipe_rc == 0) {
			res->m2_sum.ipe_activate_rc = ops->ipe_activate(ipe_driver);
			if (res->m2_sum.ipe_activate_rc != 0) {
				ipe_rc = -32;
			} else {
				ipe_activated = true;
			}
		}

		if (ipe_rc == 0) {
			cam3ad_ipe_exec_port_entry_t ipe_exec_in_ports[4];
			cam3ad_ipe_exec_out_port_entry_t ipe_exec_out_ports[1];
			memset(ipe_exec_in_ports, 0, sizeof(ipe_exec_in_ports));
			memset(ipe_exec_out_ports, 0, sizeof(ipe_exec_out_ports));
			for (int p = 0; p < 4; p++) {
				ipe_exec_in_ports[p].portId = CAM3AD_IPE_IN_PORT_FULL + (uint32_t)p;
				ipe_exec_in_ports[p].pImageBuffer = img_bufs[1 + p];
				ipe_exec_in_ports[p].fence = 1 + p;
				ipe_exec_in_ports[p].isValid = 1u;
			}
			ipe_exec_out_ports[0].portId = CAM3AD_IPE_OUT_PORT_DISPLAY;
			ipe_exec_out_ports[0].ppImageBuffer = &img_bufs[5];
			ipe_exec_out_ports[0].numBuffers = 1u;
			ipe_exec_out_ports[0].fence = 10;
			ipe_exec_out_ports[0].isValid = 1u;

			cam3ad_chi_tuning_mode_param_t ipe_tmode;
			cam3ad_m2_init_ipe_tuning_mode(&scene, &ipe_tmode);
			for (uint32_t f = 0u; f < warmup && ipe_rc == 0; f++) {
				cam3ad_m2_scene_cfg_t fscene = scene;
				fscene.request_id = 100ULL + (uint64_t)f;
				if (cam3ad_m2_build_ipe_execute_in(&fscene, &ipe_tmode, tdm,
				    ipe_exec_in_ports, 4u, ipe_exec_out_ports, 1u, ipe_arena, ipe_exec_in) != 0) {
					ipe_rc = -33;
					break;
				}
				cam3ad_m2_apply_ofe_handoff_to_ipe(handoff, ipe_arena);
				memset(ipe_exec_out, 0, sizeof(*ipe_exec_out));
				res->m2_sum.ipe_exec_rc = ops->ipe_process_req(ipe_driver, ipe_exec_in, ipe_exec_out);
				if (res->m2_sum.ipe_exec_rc != 0) {
					ipe_rc = -34;
				}
				res->m2_sum.ipe_req_done_rc = ops->ipe_req_done(ipe_driver,
				    ipe_arena->frame_proc.requestIdHead,
				    ipe_arena->frame_proc.requestIdCmd);
				if (ipe_rc == 0 && res->m2_sum.ipe_req_done_rc != 0) {
					ipe_rc = -35;
				}
			}
		}

		if (ipe_activated && ops->ipe_deactivate != NULL) {
			(void)ops->ipe_deactivate(ipe_driver);
		}
		res->m2_sum.ipe_ok = (ipe_rc == 0);
	}
	(void)cam3ad_csl_shim_get_hw_stats(csl, CAM3AD_CSL_CORE_ICP0_IPE, &res->ipe_hw);
	if (ipe_rc != 0) {
		rc = ipe_rc;
		goto dump_and_cleanup;
	}

	/* 6. Read back IPE680 port 8 NV21/NV12 from kernel SMMU DMA, compute Y/UV stats, save file */
	uint32_t out_stride = (fmt_disp_out.planes[0].stride >= w) ? fmt_disp_out.planes[0].stride : w;
	uint32_t out_slice  = (fmt_disp_out.planes[0].scanlines >= h) ? fmt_disp_out.planes[0].scanlines : h;
	size_t out_bytes = (size_t)out_stride * (size_t)out_slice * 3u / 2u;
	if (out_bytes > csl_bufs[5].size) {
		out_bytes = (size_t)csl_bufs[5].size;
	}
	if (cam3ad_csl_shim_sync_buf_from_hw(csl, csl_bufs[5].hBuffer, 0u, (uint32_t)out_bytes) != CAM3AD_CSL_SUCCESS) {
		rc = -40;
		goto dump_and_cleanup;
	}
	res->out_bytes = (uint32_t)out_bytes;
	(void)cam3ad_m4_analyze_nv12((const uint8_t *)csl_bufs[5].pVirtualAddr, out_bytes,
	    w, h, out_stride, out_slice, &res->nv12);

	if (cfg->out_nv12_path != NULL && cfg->out_nv12_path[0] != '\0') {
		FILE *of = fopen(cfg->out_nv12_path, "wb");
		if (of == NULL) {
			fprintf(stderr, "[cam3ad_m4] ERROR: cannot open --m4-out-nv12 '%s' (errno=%d)\n",
			    cfg->out_nv12_path, errno);
			fflush(stderr);
			rc = -41;
			goto dump_and_cleanup;
		}
		size_t wn = fwrite(csl_bufs[5].pVirtualAddr, 1u, out_bytes, of);
		int cl_rc = fclose(of);
		if (wn != out_bytes || cl_rc != 0) {
			rc = -42;
			goto dump_and_cleanup;
		}
		res->out_written = true;
	}

dump_and_cleanup:
	(void)cam3ad_m2_dump_captures(csl, cfg->dump_dir, &res->m2_sum);
	res->rc = rc;
	res->ok = (rc == 0 && res->m2_sum.ofe_ok && res->m2_sum.ipe_ok &&
	    res->m2_sum.cdm_audit_pass && res->nv12.valid);

cleanup:
	free(auto_tl);
	free(handoff);
	free(ipe_arena);
	free(ipe_exec_out);
	free(ipe_exec_in);
	free(ipe_cfg_in);
	free(ofe_scratch);
	free(ofe_exec_out);
	free(ofe_exec_in);
	for (int i = M4_NUM_IO_BUFS - 1; i >= 0; i--) {
		if (img_bufs[i] != NULL) {
			if (ops->destroy_image_buf != NULL) {
				ops->destroy_image_buf(ops->user_ctx, img_bufs[i]);
			}
			free(img_bufs[i]);
		}
		if (csl_bufs[i].hBuffer > 0) {
			(void)cam3ad_csl_release_buffer(csl_bufs[i].hBuffer);
		}
	}
	res->rc = rc;
	return rc;
}

/* ---- 5b. M4 Phase 2 Reusable Warm-Session Engine & Live 3A Scene Builder ---- */

static uint64_t
m4_mono_us(void)
{
	struct timespec ts;
	memset(&ts, 0, sizeof(ts));
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0ULL;
	}
	return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static bool
m4_finite_in(float v, float lo, float hi)
{
	return isfinite(v) && v >= lo && v <= hi;
}

uint32_t
cam3ad_m4_get_rss_kb(void)
{
#ifdef __APPLE__
	mach_task_basic_info_data_t info;
	mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
	memset(&info, 0, sizeof(info));
	if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
	    (task_info_t)&info, &count) == KERN_SUCCESS) {
		return (uint32_t)(info.resident_size / 1024u);
	}
#else
	FILE *fp = fopen("/proc/self/status", "r");
	if (fp != NULL) {
		char line[128];
		uint32_t kb = 0u;
		while (fgets(line, sizeof(line), fp) != NULL) {
			if (strncmp(line, "VmRSS:", 6) == 0) {
				unsigned long val = 0ul;
				if (sscanf(line + 6, "%lu", &val) == 1) {
					kb = (uint32_t)val;
				}
				break;
			}
		}
		fclose(fp);
		if (kb > 0u) {
			return kb;
		}
	}
#endif
	struct rusage ru;
	memset(&ru, 0, sizeof(ru));
	if (getrusage(RUSAGE_SELF, &ru) == 0 && ru.ru_maxrss > 0) {
#ifdef __APPLE__
		return (uint32_t)((uint64_t)ru.ru_maxrss / 1024ULL);
#else
		return (uint32_t)ru.ru_maxrss;
#endif
	}
	return 0u;
}

bool
cam3ad_m4_parse_scene_arg(const char *arg, cam3ad_m2_scene_cfg_t *out_scene)
{
	if (arg == NULL || arg[0] == '\0' || out_scene == NULL) {
		return false;
	}
	float lux = 0.0f, gain = 0.0f, drc = 0.0f, cct = 0.0f;
	float wb_r = 0.0f, wb_b = 0.0f, ofe_dark = 0.0f, exp_ms = 0.0f;
	int n = sscanf(arg, "%f,%f,%f,%f,%f,%f,%f,%f",
	    &lux, &gain, &drc, &cct, &wb_r, &wb_b, &ofe_dark, &exp_ms);
	if (n < 6) {
		return false;
	}
	if (!m4_finite_in(lux, 1.0f, 800.0f) ||
	    !m4_finite_in(gain, 1.0f, 128.0f) ||
	    !m4_finite_in(drc, 1.0f, 8.0f) ||
	    !m4_finite_in(cct, 1500.0f, 15000.0f) ||
	    !m4_finite_in(wb_r, 0.5f, 8.0f) ||
	    !m4_finite_in(wb_b, 0.5f, 8.0f)) {
		return false;
	}
	cam3ad_m2_scene_default(out_scene);
	out_scene->lux_index = lux;
	out_scene->prev_lux_index = lux;
	out_scene->gain = gain;
	out_scene->drc_gain = drc;
	out_scene->drc_gain_dark = 1.0f;
	if (n >= 7 && m4_finite_in(ofe_dark, 1.0f, 4.0f)) {
		out_scene->ofe_drc_gain_dark = ofe_dark;
	} else {
		/* True AEC DBGain input defaults to 1.0f (SWTMC internally applies Chromatix dark offset). */
		out_scene->ofe_drc_gain_dark = 1.0f;
	}
	out_scene->digital_gain = 1.0f;
	out_scene->cct = cct;
	out_scene->awb_gain_r = wb_r;
	out_scene->awb_gain_g = 1.0f;
	out_scene->awb_gain_b = wb_b;
	if (n >= 8 && m4_finite_in(exp_ms, 0.01f, 5000.0f)) {
		out_scene->exp_time_ns = (uint64_t)((double)exp_ms * 1000000.0 + 0.5);
	} else {
		out_scene->exp_time_ns = 33333333ULL;
	}
	out_scene->sensitivity = (float)((double)out_scene->exp_time_ns * (double)out_scene->gain);
	return true;
}

bool
cam3ad_m2_audit_stock_tuning_pack(const cam3ad_m2_scene_cfg_t *scene,
    const cam3ad_chi_tuning_mode_param_t *tmode, cam3ad_m2_parity_audit_t *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
		out->required_iq_mask = CAM3AD_M2_PARITY_IQ_ALL_7_MASK;
	}
	if (scene == NULL) {
		if (out != NULL) out->fail_mask = CAM3AD_M2_PARITY_FAIL_PROFILE;
		return false;
	}

	cam3ad_chi_tuning_mode_param_t derived_tm;
	if (tmode == NULL) {
		cam3ad_m2_init_ipe_tuning_mode(scene, &derived_tm);
		tmode = &derived_tm;
	}

	uint32_t fails = 0u;
	cam3ad_m2_sensor_profile_t prof;
	memset(&prof, 0, sizeof(prof));
	const bool prof_ok = cam3ad_m2_get_sensor_profile(scene->sensor_id, &prof) &&
	    prof.m4_dual_icp_supported;
	if (!prof_ok) {
		fails |= CAM3AD_M2_PARITY_FAIL_PROFILE;
	}

	bool tm_ok = (tmode->numModes == 7u);
	for (uint32_t i = 0u; i < 7u && tm_ok; i++) {
		if (tmode->modes[i].modeType != i) tm_ok = false;
	}
	if (tm_ok && prof_ok) {
		const bool valid_f2 = (scene->ipe_feature2 == CAM3AD_TUNING_FEATURE2_SNAPSHOT ||
		    scene->ipe_feature2 == CAM3AD_TUNING_FEATURE2_MFSR_POSTFILTER);
		if (!valid_f2 ||
		    tmode->modes[0].subMode != 0u ||
		    tmode->modes[1].subMode != prof.sensor_mode ||
		    tmode->modes[2].subMode != 1u ||
		    tmode->modes[3].subMode != 2u ||
		    tmode->modes[4].subMode != scene->ipe_feature2 ||
		    tmode->modes[5].subMode != 0u ||
		    tmode->modes[6].subMode != 0u) {
			tm_ok = false;
		}
	}
	if (!tm_ok) {
		fails |= CAM3AD_M2_PARITY_FAIL_TMODE;
	}

	const uint32_t camx_fmt = cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer(scene->bayer_order);
	if (prof_ok && camx_fmt != prof.camx_pixel_fmt) {
		fails |= CAM3AD_M2_PARITY_FAIL_BAYER;
	}

	if (scene->width != 4096u || scene->height != 3072u) {
		fails |= CAM3AD_M2_PARITY_FAIL_DIMS;
	}

	const bool isz_ok = (!scene->is_isz_2x) || (scene->sensor_id == 1u);
	if (!isz_ok) {
		fails |= CAM3AD_M2_PARITY_FAIL_ISZ_CROP;
	}

	const bool tl_ok = (!scene->is_isz_2x) || (scene->p_tintless_stats == NULL);
	if (!tl_ok) {
		fails |= CAM3AD_M2_PARITY_FAIL_TINTLESS;
	}

	const bool adrc_ok =
	    m4_finite_in(scene->drc_gain, 1.0f, 2.40f) &&
	    m4_finite_in(scene->ofe_drc_gain_dark, 1.0f, 1.45f) &&
	    m4_finite_in(scene->drc_gain_dark, 1.0f, 1.45f) &&
	    m4_finite_in(scene->lux_index, 0.0f, 800.0f) &&
	    m4_finite_in(scene->gain, 1.0f, 128.0f);
	if (!adrc_ok) {
		fails |= CAM3AD_M2_PARITY_FAIL_ADRC;
	}

	const bool awb_ok =
	    m4_finite_in(scene->awb_gain_r, 0.5f, 8.0f) &&
	    m4_finite_in(scene->awb_gain_g, 0.5f, 4.0f) &&
	    m4_finite_in(scene->awb_gain_b, 0.5f, 8.0f) &&
	    m4_finite_in(scene->cct, 1500.0f, 15000.0f);
	if (!awb_ok) {
		fails |= CAM3AD_M2_PARITY_FAIL_AWB;
	}

	if (out != NULL) {
		out->sensor_id = scene->sensor_id;
		out->stock_camera_id = prof_ok ? prof.stock_camera_id : 0xffu;
		out->sensor_mode = tmode->modes[1].subMode;
		out->usecase_mode = tmode->modes[2].subMode;
		out->feature1_mode = tmode->modes[3].subMode;
		out->camx_pixel_fmt = camx_fmt;
		out->exp_frame_delay = prof_ok ? prof.exp_frame_delay : 0u;
		out->fail_mask = fails;
		out->isz_2x_crop_ok = isz_ok;
		out->tintless_guard_ok = tl_ok;
		out->adrc_bounds_ok = adrc_ok;
		out->ok = (fails == 0u);
	}
	return (fails == 0u);
}

void
cam3ad_m4_build_live_scene(const cam3ad_m4_shot_params_t *params,
    const cam3ad_m4_live_3a_t *live_3a, cam3ad_m2_scene_cfg_t *out_scene)
{
	if (out_scene == NULL) {
		return;
	}
	cam3ad_m2_scene_default(out_scene);
	/* Production live camera still path outputs true NV12 ('420f'/'420v') by default. */
	out_scene->ipe_out_format = CAM3AD_CAMX_FMT_NV12;
	if (params != NULL) {
		if (params->width >= 64u && params->height >= 64u) {
			out_scene->width = params->width;
			out_scene->height = params->height;
		}
		if (params->out_format == CAM3AD_CAMX_FMT_NV12 ||
		    params->out_format == CAM3AD_CAMX_FMT_NV21) {
			out_scene->ipe_out_format = params->out_format;
		}
		if (params->frame_id > 0ULL) {
			out_scene->request_id = params->frame_id;
		}
		if (params->sensor_id >= 1u && params->sensor_id <= 3u) {
			out_scene->sensor_id = params->sensor_id;
		}
		out_scene->bayer_order = params->bayer_order & 3u;
		out_scene->is_isz_2x   = params->is_isz_2x;
		if (m4_finite_in(params->bls_digital_gain, 0.5f, 16.0f)) {
			out_scene->bls_digital_gain = params->bls_digital_gain;
		}
		if (params->p_tintless_stats != NULL &&
		    (params->p_tintless_stats->flags & CAM3AD_OFE_TINTLESS_FLAG_BG_VALID) != 0u) {
			out_scene->p_tintless_stats = params->p_tintless_stats;
			out_scene->tintless_hash    = params->tintless_hash ? params->tintless_hash : 1ULL;
		}
		if (params->p_eeprom_lsc != NULL && params->p_eeprom_lsc->valid != 0u) {
			out_scene->p_eeprom_lsc    = params->p_eeprom_lsc;
			out_scene->eeprom_lsc_hash = params->eeprom_lsc_hash
			    ? params->eeprom_lsc_hash
			    : (params->p_eeprom_lsc->hash ? params->p_eeprom_lsc->hash : 1ULL);
		}
		out_scene->ipe_feature2  = params->ipe_feature2;
		out_scene->ipe_edge_mode = params->ipe_edge_mode;
	}

	const bool has_3a = (live_3a != NULL && live_3a->valid);

	/* 1. Shutter-frame exact exposure time & analog/digital gain take precedence over preview 3A */
	uint64_t exp_ns = 0ULL;
	if (params != NULL && params->exp_time_ns >= 10000ULL &&
	    params->exp_time_ns <= 5000000000ULL) {
		exp_ns = params->exp_time_ns;
	} else if (has_3a && live_3a->exp_time_ns >= 10000ULL &&
	    live_3a->exp_time_ns <= 5000000000ULL) {
		exp_ns = live_3a->exp_time_ns;
	} else {
		exp_ns = 33333333ULL;
	}
	out_scene->exp_time_ns = exp_ns;

	float gain = 2.0f;
	if (params != NULL && m4_finite_in(params->sensor_gain, 1.0f, 128.0f)) {
		gain = params->sensor_gain;
	} else if (has_3a && m4_finite_in(live_3a->gain, 1.0f, 128.0f)) {
		gain = live_3a->gain;
	}
	out_scene->gain = gain;

	float dgain = 1.0f;
	if (params != NULL && m4_finite_in(params->digital_gain, 1.0f, 16.0f)) {
		dgain = params->digital_gain;
	} else if (has_3a && m4_finite_in(live_3a->digital_gain, 1.0f, 16.0f)) {
		dgain = live_3a->digital_gain;
	}
	out_scene->digital_gain = dgain;

	/* Exact Stock AEC sensitivity = exp_time_ns * total_gain (verified seq69: 50e6 * 17.7242 = 8.862e8) */
	out_scene->sensitivity = (float)((double)exp_ns * (double)gain * (double)dgain);

	/* 2. Lux index (current & previous) + ADRC / dark boost */
	float lux = 220.0f;
	if (params != NULL && m4_finite_in(params->lux_index, 1.0f, 800.0f)) {
		lux = params->lux_index;
	} else if (has_3a && m4_finite_in(live_3a->lux_index, 1.0f, 800.0f)) {
		lux = live_3a->lux_index;
	}
	out_scene->lux_index = lux;
	if (has_3a && m4_finite_in(live_3a->prev_lux_index, 1.0f, 800.0f)) {
		out_scene->prev_lux_index = live_3a->prev_lux_index;
	} else {
		out_scene->prev_lux_index = lux;
	}

	/* Wave 38: Live paired verification (Wave 37 IMG_0364 Y_mean=81.3 at drc=1.65 vs Stock
	 * IMG_20261209_160629 Y_mean=101.1 when AEC requested ADRC=3.00) showed the 1.65f cap
	 * under-exposed midtones by ~0.35 EV while dark<=5 was already tight (1.30% vs 1.23%).
	 * Raise the soft-knee ceiling gently to 2.00f (0.40x slope above 1.35f) while keeping
	 * ofe_drc_gain_dark <= 1.20f so midtones match Stock brightness without lifting blacks. */
	float drc = 1.25f;
	if (params != NULL && m4_finite_in(params->drc_gain, 1.0f, 8.0f)) {
		drc = params->drc_gain;
		if (drc > 1.35f) {
			drc = 1.35f + 0.40f * (drc - 1.35f);
			if (drc > 2.00f) {
				drc = 2.00f;
			}
		}
	} else if (has_3a && m4_finite_in(live_3a->adrc_gain, 1.0f, 8.0f)) {
		drc = live_3a->adrc_gain;
		if (drc > 1.35f) {
			drc = 1.35f + 0.40f * (drc - 1.35f);
			if (drc > 2.00f) {
				drc = 2.00f;
			}
		}
	}
	out_scene->drc_gain = drc;
	out_scene->drc_gain_dark = 1.0f;
	if (has_3a && m4_finite_in(live_3a->dark_boost, 1.0f, 4.0f)) {
		out_scene->ofe_drc_gain_dark = (live_3a->dark_boost > 1.20f) ? 1.20f : live_3a->dark_boost;
	} else {
		out_scene->ofe_drc_gain_dark = 1.0f;
	}

	/* 3. Live AWB CCT + green-normalized RGB gains (preserve warm tungsten wb_r in [0.5..8.0]!) */
	float cct = 5200.0f;
	if (params != NULL && m4_finite_in(params->cct, 1500.0f, 15000.0f)) {
		cct = params->cct;
	} else if (has_3a && m4_finite_in(live_3a->cct, 1500.0f, 15000.0f)) {
		cct = live_3a->cct;
	}
	out_scene->cct = cct;

	float wb_r = 1.8f, wb_g = 1.0f, wb_b = 1.6f;
	if (params != NULL &&
	    m4_finite_in(params->wb_r, 0.5f, 8.0f) &&
	    m4_finite_in(params->wb_b, 0.5f, 8.0f)) {
		float gnorm = m4_finite_in(params->wb_g, 0.5f, 4.0f) ? params->wb_g : 1.0f;
		wb_r = params->wb_r / gnorm;
		wb_b = params->wb_b / gnorm;
	} else if (has_3a &&
	    m4_finite_in(live_3a->wb_r, 0.5f, 8.0f) &&
	    m4_finite_in(live_3a->wb_b, 0.5f, 8.0f)) {
		float gnorm = m4_finite_in(live_3a->wb_g, 0.5f, 4.0f) ? live_3a->wb_g : 1.0f;
		wb_r = live_3a->wb_r / gnorm;
		wb_b = live_3a->wb_b / gnorm;
	}
	if (wb_r < 0.5f) wb_r = 0.5f;
	if (wb_r > 8.0f) wb_r = 8.0f;
	if (wb_b < 0.5f) wb_b = 0.5f;
	if (wb_b > 8.0f) wb_b = 8.0f;
	out_scene->awb_gain_r = wb_r;
	out_scene->awb_gain_g = wb_g;
	out_scene->awb_gain_b = wb_b;

	/* 4. Flash strobe triggers */
	if (params != NULL && params->flash_on) {
		out_scene->flash_on = true;
		out_scene->led_sensitivity = m4_finite_in(params->led_sensitivity, 0.01f, 100.0f)
		    ? params->led_sensitivity : 1.0f;
		out_scene->led_idx = (params->led_idx > 0u) ? params->led_idx : 1u;
	} else {
		out_scene->flash_on = false;
		out_scene->led_sensitivity = 0.0f;
		out_scene->led_idx = 0u;
	}
}

void
cam3ad_m4_session_close(cam3ad_m4_session_t *sess)
{
	if (sess == NULL) {
		return;
	}
	if (sess->csl != NULL) {
		cam3ad_csl_shim_set_active(sess->csl);
	}
	if (sess->ipe_activated && sess->ops.ipe_deactivate != NULL && sess->ops.ipe_driver != NULL) {
		cam3ad_csl_shim_set_default_core(sess->csl, CAM3AD_CSL_CORE_ICP0_IPE);
		(void)sess->ops.ipe_deactivate(sess->ops.ipe_driver);
		sess->ipe_activated = false;
	}
	if (sess->ofe_acquired && sess->ops.ofe_release_dev != NULL && sess->ops.ofe_obj != NULL) {
		cam3ad_csl_shim_set_default_core(sess->csl, CAM3AD_CSL_CORE_ICP1_OFE);
		(void)sess->ops.ofe_release_dev(sess->ops.ofe_obj);
		sess->ofe_acquired = false;
	}
	for (int i = 5; i >= 0; i--) {
		if (sess->img_bufs[i] != NULL) {
			if (sess->ops.destroy_image_buf != NULL) {
				sess->ops.destroy_image_buf(sess->ops.user_ctx, sess->img_bufs[i]);
			}
			free(sess->img_bufs[i]);
			sess->img_bufs[i] = NULL;
		}
		if (sess->csl_bufs[i].hBuffer > 0) {
			(void)cam3ad_csl_release_buffer(sess->csl_bufs[i].hBuffer);
			sess->csl_bufs[i].hBuffer = 0;
		}
	}
	free(sess->handoff);
	free(sess->ipe_arena);
	free(sess->ipe_exec_out);
	free(sess->ipe_exec_in);
	free(sess->ipe_cfg_in);
	free(sess->ofe_scratch);
	free(sess->ofe_exec_out);
	free(sess->ofe_exec_in);
	if (sess->csl != NULL) {
		cam3ad_csl_shim_invalidate_warm_replay(sess->csl, CAM3AD_CSL_CORE_ICP1_OFE);
		cam3ad_csl_shim_set_capture_payloads(sess->csl, true);
		cam3ad_csl_shim_clear_captures(sess->csl);
	}
	memset(sess, 0, sizeof(*sess));
}

bool
cam3ad_m4_should_idle_shutdown(bool rt_active, bool has_shm, uint64_t now_us,
    uint64_t last_activity_us, uint32_t timeout_sec)
{
	if ((!rt_active && !has_shm) || timeout_sec == 0u || last_activity_us == 0ULL || now_us < last_activity_us) {
		return false;
	}
	const uint64_t timeout_us = (uint64_t)timeout_sec * 1000000ULL;
	return (now_us - last_activity_us) >= timeout_us;
}

int
cam3ad_m4_session_open_ex(cam3ad_m4_session_t *sess, cam3ad_csl_shim_ctx_t *csl,
    const cam3ad_m2_hwl_ops_t *ops, uint32_t width, uint32_t height, uint32_t out_format,
    uint32_t bayer_order)
{
	if (sess == NULL || csl == NULL || ops == NULL ||
	    ops->ofe_obj == NULL || ops->ofe_finalize == NULL ||
	    ops->ofe_setup_dev == NULL || ops->ofe_execute == NULL ||
	    ops->ipe_driver == NULL || ops->ipe_config_io == NULL ||
	    ops->ipe_activate == NULL || ops->ipe_process_req == NULL ||
	    ops->ipe_req_done == NULL) {
		return -1;
	}
	memset(sess, 0, sizeof(*sess));
	const uint32_t w = width ? width : 4096u;
	const uint32_t h = height ? height : 3072u;
	const uint32_t disp_fmt = (out_format == CAM3AD_CAMX_FMT_NV21)
	    ? CAM3AD_CAMX_FMT_NV21 : CAM3AD_CAMX_FMT_NV12;
	const uint32_t full_fmt = CAM3AD_CAMX_FMT_UBWC_TP10;
	const uint32_t ds_fmt   = CAM3AD_CAMX_FMT_PD10;
	const uint32_t ds4_w  = (w / 4u)  ? (w / 4u)  : 64u;
	const uint32_t ds4_h  = (h / 4u)  ? (h / 4u)  : 64u;
	const uint32_t ds16_w = (w / 16u) ? (w / 16u) : 16u;
	const uint32_t ds16_h = (h / 16u) ? (h / 16u) : 16u;
	const uint32_t ds64_w = (w / 64u) ? (w / 64u) : 4u;
	const uint32_t ds64_h = (h / 64u) ? (h / 64u) : 4u;

	sess->csl = csl;
	sess->ops = *ops;
	sess->width = w;
	sess->height = h;
	sess->out_format = disp_fmt;
	sess->bayer_order = bayer_order & 3u;

	cam3ad_m2_scene_cfg_t init_scene;
	cam3ad_m2_scene_default(&init_scene);
	init_scene.width = w;
	init_scene.height = h;
	init_scene.yuv_format = full_fmt;
	init_scene.ipe_out_format = disp_fmt;
	init_scene.ds_format = ds_fmt;

	cam3ad_csl_shim_set_active(csl);
	cam3ad_csl_shim_clear_captures(csl);

	/* 1. Initialize all 6 shared ImageFormat descriptors ONCE */
	int32_t (*fn_fmt)(void *, cam3ad_camx_image_format_t *, uint32_t, uint32_t, uint32_t) =
	    ops->init_image_format;
	int32_t frc = 0;
	if (fn_fmt != NULL) {
		frc |= fn_fmt(ops->user_ctx, &sess->fmts[0], w,      h,      init_scene.raw_format);
		frc |= fn_fmt(ops->user_ctx, &sess->fmts[1], w,      h,      full_fmt);
		frc |= fn_fmt(ops->user_ctx, &sess->fmts[2], ds4_w,  ds4_h,  ds_fmt);
		frc |= fn_fmt(ops->user_ctx, &sess->fmts[3], ds16_w, ds16_h, ds_fmt);
		frc |= fn_fmt(ops->user_ctx, &sess->fmts[4], ds64_w, ds64_h, ds_fmt);
		frc |= fn_fmt(ops->user_ctx, &sess->fmts[5], w,      h,      disp_fmt);
	} else {
		frc |= cam3ad_m2_init_image_format_fallback(&sess->fmts[0], w,      h,      init_scene.raw_format);
		frc |= cam3ad_m2_init_image_format_fallback(&sess->fmts[1], w,      h,      full_fmt);
		frc |= cam3ad_m2_init_image_format_fallback(&sess->fmts[2], ds4_w,  ds4_h,  ds_fmt);
		frc |= cam3ad_m2_init_image_format_fallback(&sess->fmts[3], ds16_w, ds16_h, ds_fmt);
		frc |= cam3ad_m2_init_image_format_fallback(&sess->fmts[4], ds64_w, ds64_h, ds_fmt);
		frc |= cam3ad_m2_init_image_format_fallback(&sess->fmts[5], w,      h,      disp_fmt);
	}
	if (frc != 0) {
		cam3ad_m4_session_close(sess);
		return -2;
	}

	/* 2. Allocate 6 shared IO DMA buffers ONCE (0 CPU shadow RSS via demand-paged mmap + hw_owned!) */
	static const char *const k_sess_buf_names[6] = {
		"M4_Warm_RawIn", "M4_Warm_FullPyr", "M4_Warm_DS4Pyr",
		"M4_Warm_DS16Pyr", "M4_Warm_DS64Pyr", "M4_Warm_DispOut"
	};
	bool all_cfi_ok = true;
	for (int i = 0; i < 6; i++) {
		size_t need = sess->fmts[i].totalSize ? (size_t)sess->fmts[i].totalSize : 65536u;
		if (cam3ad_csl_alloc(k_sess_buf_names[i], &sess->csl_bufs[i], need, 4096u,
		    0x0009u, NULL, 0u) != CAM3AD_CSL_SUCCESS) {
			cam3ad_m4_session_close(sess);
			return -3;
		}
		if (cam3ad_csl_shim_mark_buf_hw_owned(csl, sess->csl_bufs[i].hBuffer, true) != CAM3AD_CSL_SUCCESS) {
			cam3ad_m4_session_close(sess);
			return -4;
		}
		sess->img_bufs[i] = calloc(1u, CAM3AD_CAMX_IMAGE_BUFFER_BYTES);
		if (sess->img_bufs[i] == NULL) {
			cam3ad_m4_session_close(sess);
			return -5;
		}
		bool cfi_ok = false;
		if (ops->import_image_buf != NULL) {
			if (ops->import_image_buf(ops->user_ctx, sess->img_bufs[i],
			    &sess->fmts[i], &sess->csl_bufs[i], &cfi_ok) != 0) {
				cam3ad_m4_session_close(sess);
				return -6;
			}
			all_cfi_ok = all_cfi_ok && cfi_ok;
		} else {
			memcpy(sess->img_bufs[i], &sess->csl_bufs[i], sizeof(sess->csl_bufs[i]));
			all_cfi_ok = true;
		}
	}
	sess->cfi_ok = all_cfi_ok;

	sess->raw_stride = sess->fmts[0].rawStride
	    ? sess->fmts[0].rawStride : (((w * 5u / 4u) + 15u) & ~15u);
	sess->raw_bytes = sess->raw_stride * h;
	sess->out_stride = (sess->fmts[5].planes[0].stride >= w) ? sess->fmts[5].planes[0].stride : w;
	sess->out_slice_height = (sess->fmts[5].planes[0].scanlines >= h) ? sess->fmts[5].planes[0].scanlines : h;
	size_t out_b = (size_t)sess->out_stride * (size_t)sess->out_slice_height * 3u / 2u;
	if (out_b > sess->csl_bufs[5].size) {
		out_b = sess->csl_bufs[5].size;
	}
	sess->out_bytes = (uint32_t)out_b;
	if (sess->raw_bytes == 0u || sess->raw_bytes > sess->csl_bufs[0].size || sess->out_bytes == 0u) {
		cam3ad_m4_session_close(sess);
		return -7;
	}

	/* 3. Allocate all 8 HWL execution arenas ONCE for the lifetime of the warm session */
	sess->ofe_exec_in  = (cam3ad_ofe_hwl_execute_in_t *)calloc(1u, sizeof(*sess->ofe_exec_in));
	sess->ofe_exec_out = (cam3ad_ofe_hwl_execute_out_t *)calloc(1u, sizeof(*sess->ofe_exec_out));
	sess->ofe_scratch  = (cam3ad_m2_ofe_exec_scratch_t *)calloc(1u, sizeof(*sess->ofe_scratch));
	sess->ipe_cfg_in   = (cam3ad_ipe_hw_configure_in_t *)calloc(1u, sizeof(*sess->ipe_cfg_in));
	sess->ipe_exec_in  = (cam3ad_ipe_hw_execute_in_t *)calloc(1u, sizeof(*sess->ipe_exec_in));
	sess->ipe_exec_out = (cam3ad_ipe_hw_execute_out_t *)calloc(1u, sizeof(*sess->ipe_exec_out));
	sess->ipe_arena    = (cam3ad_m2_ipe_substructs_t *)calloc(1u, sizeof(*sess->ipe_arena));
	sess->handoff      = (cam3ad_m2_ofe_to_ipe_handoff_t *)calloc(1u, sizeof(*sess->handoff));
	if (!sess->ofe_exec_in || !sess->ofe_exec_out || !sess->ofe_scratch ||
	    !sess->ipe_cfg_in || !sess->ipe_exec_in || !sess->ipe_exec_out ||
	    !sess->ipe_arena || !sess->handoff) {
		cam3ad_m4_session_close(sess);
		return -8;
	}
	cam3ad_m2_init_tuning_mode_default(&sess->tmode);

	/* 4. Configure & acquire OFE (icp1) ONCE */
	cam3ad_csl_shim_set_default_core(csl, CAM3AD_CSL_CORE_ICP1_OFE);
	sess->ofe_sensor_mode.sensorPixelFormat = cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer(sess->bayer_order);
	sess->ofe_sensor_mode.width = w;
	sess->ofe_sensor_mode.height = h;
	sess->ofe_sensor_mode.cropLeft = 0u;
	sess->ofe_sensor_mode.cropTop = 0u;
	sess->ofe_sensor_mode.cropRight = w - 1u;
	sess->ofe_sensor_mode.cropBottom = h - 1u;
	sess->ofe_sensor_mode.rawBitWidth = 10u;

	sess->ofe_in_ports[0].portId = CAM3AD_OFE_IN_PORT_RAW;
	sess->ofe_in_ports[0].pImageFormat = &sess->fmts[0];
	sess->ofe_in_ports[0].pImageBuffer = sess->img_bufs[0];
	sess->ofe_in_ports[0].isEnabled = 1u;
	for (int p = 0; p < 4; p++) {
		sess->ofe_out_ports[p].portId = CAM3AD_OFE_OUT_PORT_VIDEO_FULL + (uint32_t)p;
		sess->ofe_out_ports[p].pImageFormat = &sess->fmts[1 + p];
		sess->ofe_out_ports[p].ppImageBuffer = &sess->img_bufs[1 + p];
		sess->ofe_out_ports[p].numBuffers = 1u;
		sess->ofe_out_ports[p].isEnabled = 1u;
	}

	cam3ad_ofe_finalize_profile_in_t ofe_fin;
	if (cam3ad_m2_build_ofe_finalize_in(&init_scene, sess->ofe_in_ports, 1u,
	    sess->ofe_out_ports, 4u, &sess->ofe_sensor_mode, &ofe_fin) != 0 ||
	    ops->ofe_finalize(ops->ofe_obj, &ofe_fin) != 0) {
		cam3ad_m4_session_close(sess);
		return -10;
	}

	uint32_t ofe_dev_idx = 0u;
	cam3ad_ofe_setup_device_res_in_t ofe_setup0, ofe_setup1;
	(void)cam3ad_m2_build_ofe_setup_in(&ofe_dev_idx, 1, 2u, 0u, &ofe_setup0);
	if (ops->ofe_setup_dev(ops->ofe_obj, &ofe_setup0) != 0) {
		cam3ad_m4_session_close(sess);
		return -11;
	}
	(void)cam3ad_m2_build_ofe_setup_in(&ofe_dev_idx, 1, 2u, 1u, &ofe_setup1);
	ofe_setup1.hDeviceOut = ofe_setup0.hDeviceOut;
	if (ops->ofe_setup_dev(ops->ofe_obj, &ofe_setup1) != 0) {
		cam3ad_m4_session_close(sess);
		return -12;
	}
	sess->ofe_acquired = true;

	/* 5. Configure & activate IPE680 (icp0) ONCE (kept warm alongside OFE!) */
	cam3ad_csl_shim_set_default_core(csl, CAM3AD_CSL_CORE_ICP0_IPE);
	cam3ad_ipe_port_cfg_t ipe_in_ports[4];
	cam3ad_ipe_port_cfg_t ipe_out_ports[1];
	memset(ipe_in_ports, 0, sizeof(ipe_in_ports));
	memset(ipe_out_ports, 0, sizeof(ipe_out_ports));
	for (int p = 0; p < 4; p++) {
		ipe_in_ports[p].portId = CAM3AD_IPE_IN_PORT_FULL + (uint32_t)p;
		ipe_in_ports[p].pImageFormat = &sess->fmts[1 + p];
	}
	ipe_out_ports[0].portId = CAM3AD_IPE_OUT_PORT_DISPLAY;
	ipe_out_ports[0].pImageFormat = &sess->fmts[5];

	if (cam3ad_m2_build_ipe_configure_in(&init_scene, ipe_in_ports, 4u,
	    ipe_out_ports, 1u, 0, 1, "IPE680_TITAN980", sess->ipe_cfg_in) != 0) {
		cam3ad_m4_session_close(sess);
		return -20;
	}
	cam3ad_ipe_libcxx_hash_table_t set0, set1;
	cam3ad_ipe_hw_configure_out_pair_t pair;
	cam3ad_ipe_hw_configure_out_t cfg_out;
	memset(&set0, 0, sizeof(set0));
	memset(&set1, 0, sizeof(set1));
	memset(&pair, 0, sizeof(pair));
	memset(&cfg_out, 0, sizeof(cfg_out));
	set0.max_load_factor = 1.0f;
	set1.max_load_factor = 1.0f;
	pair.pOut0 = &set0;
	pair.pOut1 = &set1;
	cfg_out.pOutPair = &pair;

	if (ops->ipe_config_io(ops->ipe_driver, sess->ipe_cfg_in, &cfg_out) != 0) {
		cam3ad_m4_session_close(sess);
		return -21;
	}
	if (ops->ipe_activate(ops->ipe_driver) != 0) {
		cam3ad_m4_session_close(sess);
		return -22;
	}
	sess->ipe_activated = true;
	sess->open = true;
	cam3ad_csl_shim_clear_captures(csl);
	/* Warm production session never dumps captured CDM/DMI blobs; skip redundant per-shot deep copies. */
	cam3ad_csl_shim_set_capture_payloads(csl, false);
	return 0;
}

int
cam3ad_m4_session_open(cam3ad_m4_session_t *sess, cam3ad_csl_shim_ctx_t *csl,
    const cam3ad_m2_hwl_ops_t *ops, uint32_t width, uint32_t height, uint32_t out_format)
{
	return cam3ad_m4_session_open_ex(sess, csl, ops, width, height, out_format, 0u);
}

void
cam3ad_m2_apply_ofe_warm_state_ex(const cam3ad_m4_session_t *sess,
    const cam3ad_m2_scene_cfg_t *scene,
    const cam3ad_chi_tuning_mode_param_t *tmode,
    const void *tdm,
    bool force_reconfig, bool force_tuning,
    cam3ad_m2_ofe_exec_scratch_t *scratch,
    cam3ad_ofe_hwl_execute_in_t *exec_in)
{
	if (sess == NULL || scene == NULL || scratch == NULL || exec_in == NULL) {
		return;
	}
	if (!sess->ofe_prev_valid) {
		/* Shot #1 (or after an OFE error): keep cold defaults (reconfigFlags=1,
		 * forceTuningUpdate=1, zeroed trigger_prev) so GeoLib, sl_v2_run_striping,
		 * ICP1 FW striping latch, and all 32 IQ module caches initialize cleanly. */
		return;
	}

	/* Binary-verified Stock OFENode warm-frame alignment (camera.qcom.sm8750.so:0xabe4b8,
	 * 0xac0120..0xac02f4 + libcamxofehwl.so:0xe3770..0xe37e4, 0x9a820..0x9b3dc, 0x6ddf0):
	 *  1. Restore prior frame trigger vector into trigger_prev so IQInterface2::FillMasterTriggerDataMask
	 *     computes the exact 128-bit changedTriggerMask for live 3A deltas (lux/gain/drc/cct/flash).
	 *  2. Clear reconfigFlags (+0xa40) when geometry, TDM, & raw format are unchanged, skipping
	 *     GeoLibOfeCalcFrame + ReconfigIO + sl_v2_run_striping + CalculateClockBW (~100+ ms)
	 *     while FillFrameProcessCmd (0x75ea0) writes cmd0+0x34280=0 for ICP1 FW striping reuse.
	 *  3. Clear forceTuningUpdate (+0xc30) when tuningMode, TDM, geometry, and non-trigger 3A scalars
	 *     (awbGainR/G/B, digitalGain, drcGainDark) are unchanged; OFEIQModule::Execute (0x9a824)
	 *     reuses cached Chromatix/NcLib outputs while OFEHWModule::Execute (0x6ddf0) still emits
	 *     fresh CDM/DMI streams into the current frame's CmdBuffer slot. */
	_Static_assert(sizeof(sess->ofe_prev_trigger_cur) == sizeof(scratch->trigger_prev),
	    "ofe_prev_trigger_cur size must match scratch->trigger_prev");
	memcpy(scratch->trigger_prev, sess->ofe_prev_trigger_cur, sizeof(scratch->trigger_prev));

	const uint32_t cur_sid   = scene->sensor_id ? scene->sensor_id : 1u;
	const uint32_t cur_bayer = scene->bayer_order & 3u;
	const bool tdm_same = (tdm == NULL || sess->ofe_prev_tdm == tdm);
	const bool geom_same = (sess->ofe_prev_width == scene->width &&
	                        sess->ofe_prev_height == scene->height &&
	                        sess->ofe_prev_raw_format == scene->raw_format &&
	                        sess->ofe_prev_camera_id == scene->camera_id &&
	                        sess->ofe_prev_sensor_id == cur_sid &&
	                        sess->ofe_prev_bayer_order == cur_bayer &&
	                        sess->ofe_prev_is_isz_2x == scene->is_isz_2x &&
	                        tdm_same);
	const bool do_reconfig = force_reconfig || !geom_same;
	exec_in->reconfigFlags = do_reconfig ? 1u : 0u;

	const bool tmode_same = (tmode != NULL &&
	    memcmp(&sess->ofe_prev_tmode, tmode, sizeof(*tmode)) == 0);
	const bool cur_has_tintless = (exec_in->pTintlessStats != NULL);
	const uint64_t cur_tl_hash  = cur_has_tintless ? (scene->tintless_hash ? scene->tintless_hash : 1ULL) : 0ULL;
	const bool cur_has_eeplsc   = (exec_in->numExtraConfigs > 0u && exec_in->pExtraConfigs != NULL);
	const uint64_t cur_eeplsc_h = cur_has_eeplsc
	    ? (scene->eeprom_lsc_hash ? scene->eeprom_lsc_hash
	       : ((scene->p_eeprom_lsc != NULL && scene->p_eeprom_lsc->hash) ? scene->p_eeprom_lsc->hash : 1ULL))
	    : 0ULL;
	bool dyn_bl_changed = (scene->has_dynamic_black_level != sess->ofe_prev_has_dyn_bl);
	if (!dyn_bl_changed && scene->has_dynamic_black_level) {
		for (int c = 0; c < 4; c++) {
			if (fabsf(exec_in->dynamicBlackLevelShort[c] - sess->ofe_prev_dyn_bl[c]) > 1e-4f) {
				dyn_bl_changed = true;
				break;
			}
		}
	}
	const bool scalar_changed =
	    (fabsf(exec_in->awbGainR       - sess->ofe_prev_awb_r)        > 1e-4f) ||
	    (fabsf(exec_in->awbGainG       - sess->ofe_prev_awb_g)        > 1e-4f) ||
	    (fabsf(exec_in->awbGainB       - sess->ofe_prev_awb_b)        > 1e-4f) ||
	    (fabsf(exec_in->digitalGain    - sess->ofe_prev_dig_gain)     > 1e-4f) ||
	    (fabsf(exec_in->blsDigitalGain - sess->ofe_prev_bls_dig_gain) > 1e-4f) ||
	    (fabsf(exec_in->drcGainDark    - sess->ofe_prev_drc_dark)     > 1e-4f) ||
	    (exec_in->postRawBoostMode != sess->ofe_prev_post_raw_mode) ||
	    (exec_in->postRawSensitivityBoostPct != sess->ofe_prev_post_raw_pct) ||
	    (fabsf(exec_in->postRawDigitalGainF  - sess->ofe_prev_post_raw_dig) > 1e-4f) ||
	    (fabsf(exec_in->postRawInternalGainF - sess->ofe_prev_post_raw_int) > 1e-4f) ||
	    dyn_bl_changed ||
	    (cur_has_tintless != sess->ofe_prev_has_tintless) ||
	    (cur_tl_hash != sess->ofe_prev_tintless_hash) ||
	    (cur_has_eeplsc != sess->ofe_prev_has_eeprom_lsc) ||
	    (cur_eeplsc_h != sess->ofe_prev_eeprom_lsc_hash);
	const bool do_ftune = force_tuning || do_reconfig || !tmode_same || scalar_changed;
	exec_in->forceTuningUpdate = do_ftune ? 1u : 0u;
}

void
cam3ad_m2_apply_ofe_warm_state(const cam3ad_m4_session_t *sess,
    const cam3ad_m2_scene_cfg_t *scene,
    const cam3ad_chi_tuning_mode_param_t *tmode,
    bool force_reconfig, bool force_tuning,
    cam3ad_m2_ofe_exec_scratch_t *scratch,
    cam3ad_ofe_hwl_execute_in_t *exec_in)
{
	cam3ad_m2_apply_ofe_warm_state_ex(sess, scene, tmode, NULL,
	    force_reconfig, force_tuning, scratch, exec_in);
}

bool
cam3ad_m2_can_ofe_warm_replay(const cam3ad_m4_session_t *sess,
    const cam3ad_m2_scene_cfg_t *scene,
    const cam3ad_chi_tuning_mode_param_t *tmode,
    const void *tdm,
    bool force_reconfig, bool force_tuning,
    bool fast_reuse_enabled, uint32_t min_stock_shots,
    const cam3ad_m2_ofe_exec_scratch_t *scratch,
    const cam3ad_ofe_hwl_execute_in_t *exec_in,
    const char **out_reason)
{
	const char *reason = "invalid";
	bool eligible = false;

	const uint32_t cur_sid   = (scene != NULL && scene->sensor_id != 0u) ? scene->sensor_id : 1u;
	const uint32_t cur_bayer = (scene != NULL) ? (scene->bayer_order & 3u) : 0u;
	if (sess == NULL || scene == NULL || scratch == NULL || exec_in == NULL) {
		reason = "invalid_args";
	} else if (!fast_reuse_enabled) {
		reason = "disabled";
	} else if (force_reconfig) {
		reason = "force_rcfg";
	} else if (force_tuning) {
		reason = "force_tune";
	} else if (!sess->ofe_prev_valid) {
		reason = "cold";
	} else if (sess->ofe_stock_shots < (min_stock_shots ? min_stock_shots : 1u)) {
		reason = "warmup_cap";
	} else if (sess->ofe_prev_width != scene->width ||
	           sess->ofe_prev_height != scene->height ||
	           sess->ofe_prev_raw_format != scene->raw_format ||
	           sess->ofe_prev_camera_id != scene->camera_id ||
	           sess->ofe_prev_sensor_id != cur_sid ||
	           sess->ofe_prev_bayer_order != cur_bayer) {
		reason = "geom";
	} else if (sess->ofe_prev_is_isz_2x != scene->is_isz_2x) {
		reason = "isz_crop";
	} else if (sess->ofe_prev_tdm != tdm) {
		reason = "tdm";
	} else if (tmode == NULL || memcmp(&sess->ofe_prev_tmode, tmode, sizeof(*tmode)) != 0) {
		reason = "tmode";
	} else {
		bool trig_diff = false;
		for (size_t i = 0u; i < 128u; i++) {
			if (scratch->trigger_cur[i] != sess->ofe_prev_trigger_cur[i]) {
				trig_diff = true;
				break;
			}
		}
		bool dyn_bl_diff = (scene->has_dynamic_black_level != sess->ofe_prev_has_dyn_bl);
		if (!dyn_bl_diff && scene->has_dynamic_black_level) {
			for (int c = 0; c < 4; c++) {
				if (exec_in->dynamicBlackLevelShort[c] != sess->ofe_prev_dyn_bl[c]) {
					dyn_bl_diff = true;
					break;
				}
			}
		}
		const bool cur_has_tintless = (exec_in->pTintlessStats != NULL);
		const uint64_t cur_tl_hash  = cur_has_tintless ? (scene->tintless_hash ? scene->tintless_hash : 1ULL) : 0ULL;
		const bool cur_has_eeplsc   = (exec_in->numExtraConfigs > 0u && exec_in->pExtraConfigs != NULL);
		const uint64_t cur_eeplsc_h = cur_has_eeplsc
		    ? (scene->eeprom_lsc_hash ? scene->eeprom_lsc_hash
		       : ((scene->p_eeprom_lsc != NULL && scene->p_eeprom_lsc->hash) ? scene->p_eeprom_lsc->hash : 1ULL))
		    : 0ULL;
		if (trig_diff) {
			reason = "trigger_delta";
		} else if (exec_in->luxIndex     != sess->ofe_prev_lux ||
		           exec_in->prevLuxIndex != sess->ofe_prev_prev_lux ||
		           exec_in->lscAecGain   != sess->ofe_prev_gain ||
		           exec_in->drcGain      != sess->ofe_prev_drc_gain ||
		           exec_in->awbCCT       != sess->ofe_prev_cct ||
		           exec_in->awbGainR     != sess->ofe_prev_awb_r ||
		           exec_in->awbGainG     != sess->ofe_prev_awb_g ||
		           exec_in->awbGainB     != sess->ofe_prev_awb_b ||
		           exec_in->digitalGain  != sess->ofe_prev_dig_gain ||
		           exec_in->drcGainDark  != sess->ofe_prev_drc_dark) {
			reason = "scalar_delta";
		} else if (exec_in->blsDigitalGain             != sess->ofe_prev_bls_dig_gain ||
		           exec_in->postRawBoostMode           != sess->ofe_prev_post_raw_mode ||
		           exec_in->postRawSensitivityBoostPct != sess->ofe_prev_post_raw_pct ||
		           exec_in->postRawDigitalGainF        != sess->ofe_prev_post_raw_dig ||
		           exec_in->postRawInternalGainF       != sess->ofe_prev_post_raw_int ||
		           dyn_bl_diff) {
			reason = "cg142_delta";
		} else if (cur_has_tintless != sess->ofe_prev_has_tintless ||
		           cur_tl_hash != sess->ofe_prev_tintless_hash) {
			reason = "tintless_delta";
		} else if (cur_has_eeplsc != sess->ofe_prev_has_eeprom_lsc ||
		           cur_eeplsc_h != sess->ofe_prev_eeprom_lsc_hash) {
			reason = "eeprom_lsc_delta";
		} else if (!cam3ad_csl_shim_has_warm_replay(sess->csl, CAM3AD_CSL_CORE_ICP1_OFE)) {
			reason = "csl_not_ready";
		} else {
			reason = "replay_hit";
			eligible = true;
		}
	}

	if (out_reason != NULL) {
		*out_reason = reason;
	}
	return eligible;
}

int
cam3ad_m4_session_render_frame(cam3ad_m4_session_t *sess, const cam3ad_m2_scene_cfg_t *scene,
    void *tdm, const uint8_t *raw10_in, uint32_t raw10_bytes,
    uint8_t *nv12_out, uint32_t nv12_cap, cam3ad_m4_shot_result_t *res)
{
	if (res != NULL) {
		memset(res, 0, sizeof(*res));
	}
	if (sess == NULL || !sess->open || sess->csl == NULL || scene == NULL ||
	    raw10_in == NULL || nv12_out == NULL || res == NULL) {
		return -1;
	}
	if (raw10_bytes < sess->raw_bytes || nv12_cap < sess->out_bytes) {
		res->rc = -2;
		return -2;
	}

	const uint64_t t0 = m4_mono_us();
	cam3ad_csl_shim_ctx_t *csl = sess->csl;
	cam3ad_csl_shim_set_active(csl);
	cam3ad_csl_shim_clear_captures(csl);
	cam3ad_csl_shim_reset_hw_stats(csl);

	/* 1. Zero-shadow direct upload of RAW10 into kernel SMMU DMA buffer [0] */
	const uint64_t t_wr0 = m4_mono_us();
	if (cam3ad_csl_shim_write_buf_hw(csl, sess->csl_bufs[0].hBuffer, 0u,
	    raw10_in, sess->raw_bytes) != CAM3AD_CSL_SUCCESS) {
		res->rc = -3;
		return -3;
	}
	const uint64_t t_wr1 = m4_mono_us();
	res->raw_write_us = (t_wr1 >= t_wr0) ? (uint32_t)(t_wr1 - t_wr0) : 0u;

	sess->shot_seq++;
	cam3ad_m2_scene_cfg_t ofe_scene = *scene;
	ofe_scene.width = sess->width;
	ofe_scene.height = sess->height;
	ofe_scene.yuv_format = CAM3AD_CAMX_FMT_UBWC_TP10;
	ofe_scene.ipe_out_format = sess->out_format;
	ofe_scene.ds_format = CAM3AD_CAMX_FMT_PD10;
	ofe_scene.request_id = (uint64_t)sess->shot_seq;
	if (ofe_scene.sensor_id == 0u) {
		ofe_scene.sensor_id = 1u;
	}
	ofe_scene.bayer_order = ofe_scene.bayer_order & 3u;
	cam3ad_m2_init_tuning_mode_for_sensor(ofe_scene.sensor_id, &sess->tmode);
	sess->ofe_sensor_mode.sensorPixelFormat = cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer(ofe_scene.bayer_order);
	res->used_scene = ofe_scene;
	res->shot_seq = sess->shot_seq;
	res->out_width = sess->width;
	res->out_height = sess->height;
	res->out_stride = sess->out_stride;
	res->out_slice_height = sess->out_slice_height;
	res->out_bytes = sess->out_bytes;
	res->out_format = sess->out_format;

	/* 2. Execute OFE (icp1): RAW10 -> zero-copy 4-level UBWC_TP10/PD10 pyramid */
	const uint64_t t_ofe0 = m4_mono_us();
	cam3ad_csl_shim_set_default_core(csl, CAM3AD_CSL_CORE_ICP1_OFE);
	static const int32_t k_ofe_fences[4] = { 1, 2, 3, 4 };
	cam3ad_ofe_exec_port_t ofe_in_io[1];
	cam3ad_ofe_exec_out_port_t ofe_out_io[4];
	memset(ofe_in_io, 0, sizeof(ofe_in_io));
	memset(ofe_out_io, 0, sizeof(ofe_out_io));
	ofe_in_io[0].portId = CAM3AD_OFE_IN_PORT_RAW;
	ofe_in_io[0].pImageBuffer = sess->img_bufs[0];
	for (int p = 0; p < 4; p++) {
		ofe_out_io[p].portId = CAM3AD_OFE_OUT_PORT_VIDEO_FULL + (uint32_t)p;
		ofe_out_io[p].ppImageBuffer = &sess->img_bufs[1 + p];
		ofe_out_io[p].pFence = &k_ofe_fences[p];
		ofe_out_io[p].numBuffers = 1u;
	}

	int rc = 0;
	uint64_t t_ofe_ex0 = 0ULL, t_ofe_ex1 = 0ULL;
	uint32_t ofe_done_us = 0u;
	bool ofe_preserve_handoff = false;
	const char *ofe_replay_reason = "build_fail";
	const char *env_prof = getenv("CAM3AD_M4_OFE_PROFILE");
	const bool ofe_prof = (env_prof != NULL && strcmp(env_prof, "1") == 0);
	if (cam3ad_m2_build_ofe_execute_in(&ofe_scene, &sess->tmode, tdm,
	    &sess->ofe_sensor_mode, &sess->fmts[0],
	    ofe_in_io, 1u, ofe_out_io, 4u, sess->ofe_scratch, sess->ofe_exec_in) != 0 ||
	    cam3ad_m2_init_ofe_execute_out(sess->ofe_scratch, sess->ofe_exec_out) != 0) {
		rc = -10;
	} else {
		const char *env_rcfg = getenv("CAM3AD_M4_OFE_FORCE_RECONFIG");
		const char *env_ftun = getenv("CAM3AD_M4_OFE_FORCE_TUNING");
		const char *env_fast = getenv("CAM3AD_M4_OFE_FAST_REUSE");
		const char *env_cap  = getenv("CAM3AD_M4_OFE_REPLAY_CAPTURE_SHOT");
		const bool force_rcfg = (env_rcfg != NULL && strcmp(env_rcfg, "1") == 0);
		const bool force_ftun = (env_ftun != NULL && strcmp(env_ftun, "1") == 0);
		const bool fast_reuse = (env_fast == NULL || strcmp(env_fast, "0") != 0);
		uint32_t min_stock_shots = 1u;
		if (env_cap != NULL && env_cap[0] != '\0') {
			char *endp = NULL;
			long v = strtol(env_cap, &endp, 10);
			if (endp != env_cap && (endp == NULL || *endp == '\0') && v >= 1L && v <= 20L) {
				min_stock_shots = (uint32_t)v;
			}
		}

		if (cam3ad_m2_can_ofe_warm_replay(sess, &ofe_scene, &sess->tmode, tdm,
		    force_rcfg, force_ftun, fast_reuse, min_stock_shots,
		    sess->ofe_scratch, sess->ofe_exec_in, &ofe_replay_reason)) {
			/* Deterministic zero-drift warm OFE fast-reuse:
			 * All geometry, tuningMode, TDM, 128 triggers, and 10 sanitized 3A scalars are
			 * bit-identical to the last validated Stock OFE shot. Replay the pinned HFI cmd0
			 * + CDM/DMI/striping SMMU buffers (patching only requestId & reconfigFlags=0),
			 * bypassing Stock libcamxofehwl.so's ~119.6ms unconditional per-frame striping/
			 * GeoLib/IQ-miss recomputation while preserving sess->handoff and keeping
			 * OFEBufferManager's queue count balanced (skip both ofe_execute & ofe_req_done). */
			res->ofe_reconfig     = false;
			res->ofe_force_tuning = false;
			res->ofe_replay_hit   = true;
			t_ofe_ex0 = m4_mono_us();
			int rep_rc = cam3ad_csl_shim_replay_ofe_warm(csl, CAM3AD_CSL_CORE_ICP1_OFE,
			    ofe_scene.request_id, true);
			t_ofe_ex1 = m4_mono_us();
			if (rep_rc != CAM3AD_CSL_SUCCESS) {
				rc = -11;
			}
		} else {
			cam3ad_m2_apply_ofe_warm_state_ex(sess, &ofe_scene, &sess->tmode, tdm,
			    force_rcfg, force_ftun, sess->ofe_scratch, sess->ofe_exec_in);
			res->ofe_reconfig     = (sess->ofe_exec_in->reconfigFlags != 0u);
			res->ofe_force_tuning = (sess->ofe_exec_in->forceTuningUpdate != 0u);
			res->ofe_replay_hit   = false;
			ofe_preserve_handoff  = (sess->ofe_prev_valid && !res->ofe_force_tuning);

			t_ofe_ex0 = m4_mono_us();
			int32_t ofe_ex = sess->ops.ofe_execute(sess->ops.ofe_obj,
			    sess->ofe_exec_in, sess->ofe_exec_out);
			t_ofe_ex1 = m4_mono_us();
			if (ofe_ex != 0) {
				rc = -11;
			} else {
				cam3ad_m2_merge_ofe_handoff(sess->ofe_exec_out, ofe_preserve_handoff,
				    sess->handoff);
			}
			if (sess->ops.ofe_req_done != NULL) {
				cam3ad_ofe_req_done_in_t done_in;
				memset(&done_in, 0, sizeof(done_in));
				done_in.requestId = ofe_scene.request_id;
				done_in.isError = (ofe_ex != 0) ? 1u : 0u;
				const uint64_t t_dn0 = m4_mono_us();
				int32_t drc = sess->ops.ofe_req_done(sess->ops.ofe_obj, &done_in);
				const uint64_t t_dn1 = m4_mono_us();
				ofe_done_us = (t_dn1 >= t_dn0) ? (uint32_t)(t_dn1 - t_dn0) : 0u;
				if (rc == 0 && drc != 0) {
					rc = -12;
				}
			}
		}
	}
	const uint64_t t_ofe1 = m4_mono_us();
	res->ofe_total_us = (t_ofe1 >= t_ofe0) ? (uint32_t)(t_ofe1 - t_ofe0) : 0u;
	res->ofe_done_us = ofe_done_us;

	cam3ad_csl_hw_exec_stats_t ofe_hw, ipe_hw;
	memset(&ofe_hw, 0, sizeof(ofe_hw));
	memset(&ipe_hw, 0, sizeof(ipe_hw));
	(void)cam3ad_csl_shim_get_hw_stats(csl, CAM3AD_CSL_CORE_ICP1_OFE, &ofe_hw);
	res->ofe_rtt_us = ofe_hw.frm_rtt_us;
	res->ofe_ioctl_wall_us = ofe_hw.ioctl_wall_us;
	if (t_ofe_ex0 > 0ULL && ofe_hw.submit_enter_us >= t_ofe_ex0) {
		res->ofe_pre_submit_us = (uint32_t)(ofe_hw.submit_enter_us - t_ofe_ex0);
	}
	if (ofe_hw.submit_exit_us > 0ULL && t_ofe_ex1 >= ofe_hw.submit_exit_us) {
		res->ofe_post_submit_us = (uint32_t)(t_ofe_ex1 - ofe_hw.submit_exit_us);
	}
	res->ofe_sync_us = ofe_hw.sync_us;
	res->ofe_sync_bytes = ofe_hw.bytes_synced;
	res->ofe_err = ofe_hw.frm_err_type;
	res->smmu_fsr |= ofe_hw.frm_smmu_fsr;
	res->pfault_info |= ofe_hw.frm_pfault_info;
	if (rc == 0 && (ofe_hw.frm_err_type != 0u || ofe_hw.frm_pfault_info != 0u ||
	    (ofe_hw.frm_smmu_fsr & CAM3AD_CSL_SMMU_FAULT_MASK) != 0u)) {
		rc = -13;
	}
	if (ofe_prof) {
		fprintf(stderr,
		    "[cam3ad_m4_prof] shot=%u mode=%s reason=%s pre_us=%u sync_us=%u sync_bufs=%u sync_b=%llu io_us=%u post_us=%u dn_us=%u rc=%d\n",
		    res->shot_seq, res->ofe_replay_hit ? "replay" : "stock", ofe_replay_reason,
		    res->ofe_pre_submit_us, res->ofe_sync_us, ofe_hw.bufs_synced,
		    (unsigned long long)res->ofe_sync_bytes, res->ofe_ioctl_wall_us,
		    res->ofe_post_submit_us, res->ofe_done_us, rc);
		fflush(stderr);
	}
	if (rc != 0) {
		sess->ofe_prev_valid = false;
		sess->ofe_stock_shots = 0u;
		cam3ad_csl_shim_invalidate_warm_replay(csl, CAM3AD_CSL_CORE_ICP1_OFE);
	} else if (!res->ofe_replay_hit) {
		sess->ofe_prev_valid      = true;
		sess->ofe_stock_shots     = res->ofe_reconfig ? 1u
		    : ((sess->ofe_stock_shots < 1000u) ? (sess->ofe_stock_shots + 1u) : 1000u);
		sess->ofe_prev_width      = ofe_scene.width;
		sess->ofe_prev_height     = ofe_scene.height;
		sess->ofe_prev_raw_format = ofe_scene.raw_format;
		sess->ofe_prev_camera_id  = ofe_scene.camera_id;
		sess->ofe_prev_sensor_id  = ofe_scene.sensor_id;
		sess->ofe_prev_bayer_order = ofe_scene.bayer_order;
		sess->ofe_prev_is_isz_2x  = ofe_scene.is_isz_2x;
		sess->ofe_prev_tdm        = tdm;
		sess->ofe_prev_tmode      = sess->tmode;
		sess->ofe_prev_lux        = sess->ofe_exec_in->luxIndex;
		sess->ofe_prev_prev_lux   = sess->ofe_exec_in->prevLuxIndex;
		sess->ofe_prev_gain       = sess->ofe_exec_in->lscAecGain;
		sess->ofe_prev_drc_gain   = sess->ofe_exec_in->drcGain;
		sess->ofe_prev_cct        = sess->ofe_exec_in->awbCCT;
		sess->ofe_prev_awb_r      = sess->ofe_exec_in->awbGainR;
		sess->ofe_prev_awb_g      = sess->ofe_exec_in->awbGainG;
		sess->ofe_prev_awb_b      = sess->ofe_exec_in->awbGainB;
		sess->ofe_prev_dig_gain   = sess->ofe_exec_in->digitalGain;
		sess->ofe_prev_bls_dig_gain = sess->ofe_exec_in->blsDigitalGain;
		sess->ofe_prev_drc_dark   = sess->ofe_exec_in->drcGainDark;
		sess->ofe_prev_post_raw_mode = sess->ofe_exec_in->postRawBoostMode;
		sess->ofe_prev_post_raw_pct  = sess->ofe_exec_in->postRawSensitivityBoostPct;
		sess->ofe_prev_post_raw_dig  = sess->ofe_exec_in->postRawDigitalGainF;
		sess->ofe_prev_post_raw_int  = sess->ofe_exec_in->postRawInternalGainF;
		sess->ofe_prev_has_dyn_bl    = ofe_scene.has_dynamic_black_level;
		memcpy(sess->ofe_prev_dyn_bl, sess->ofe_exec_in->dynamicBlackLevelShort,
		    sizeof(sess->ofe_prev_dyn_bl));
		sess->ofe_prev_has_tintless  = (sess->ofe_exec_in->pTintlessStats != NULL);
		sess->ofe_prev_tintless_hash = sess->ofe_prev_has_tintless
		    ? (ofe_scene.tintless_hash ? ofe_scene.tintless_hash : 1ULL) : 0ULL;
		sess->ofe_prev_has_eeprom_lsc  = (sess->ofe_exec_in->numExtraConfigs > 0u &&
		    sess->ofe_exec_in->pExtraConfigs != NULL);
		sess->ofe_prev_eeprom_lsc_hash = sess->ofe_prev_has_eeprom_lsc
		    ? (ofe_scene.eeprom_lsc_hash ? ofe_scene.eeprom_lsc_hash
		       : ((ofe_scene.p_eeprom_lsc != NULL && ofe_scene.p_eeprom_lsc->hash)
		          ? ofe_scene.p_eeprom_lsc->hash : 1ULL))
		    : 0ULL;
		memcpy(sess->ofe_prev_trigger_cur, sess->ofe_scratch->trigger_cur,
		    sizeof(sess->ofe_prev_trigger_cur));
	}

	/* 3. Execute IPE680 (icp0): Zero-copy UBWC_TP10/PD10 pyramid -> NV12/NV21 */
	if (rc == 0) {
		const uint64_t t_ipe0 = m4_mono_us();
		cam3ad_csl_shim_set_default_core(csl, CAM3AD_CSL_CORE_ICP0_IPE);
		cam3ad_ipe_exec_port_entry_t ipe_exec_in_ports[4];
		cam3ad_ipe_exec_out_port_entry_t ipe_exec_out_ports[1];
		memset(ipe_exec_in_ports, 0, sizeof(ipe_exec_in_ports));
		memset(ipe_exec_out_ports, 0, sizeof(ipe_exec_out_ports));
		for (int p = 0; p < 4; p++) {
			ipe_exec_in_ports[p].portId = CAM3AD_IPE_IN_PORT_FULL + (uint32_t)p;
			ipe_exec_in_ports[p].pImageBuffer = sess->img_bufs[1 + p];
			ipe_exec_in_ports[p].fence = 1 + p;
			ipe_exec_in_ports[p].isValid = 1u;
		}
		ipe_exec_out_ports[0].portId = CAM3AD_IPE_OUT_PORT_DISPLAY;
		ipe_exec_out_ports[0].ppImageBuffer = &sess->img_bufs[5];
		ipe_exec_out_ports[0].numBuffers = 1u;
		ipe_exec_out_ports[0].fence = 10;
		ipe_exec_out_ports[0].isValid = 1u;

		cam3ad_m2_scene_cfg_t ipe_scene = ofe_scene;
		ipe_scene.request_id = 100000ULL + (uint64_t)sess->shot_seq;
		cam3ad_chi_tuning_mode_param_t ipe_tmode;
		cam3ad_m2_init_ipe_tuning_mode(&ipe_scene, &ipe_tmode);
		if (cam3ad_m2_build_ipe_execute_in(&ipe_scene, &ipe_tmode, tdm,
		    ipe_exec_in_ports, 4u, ipe_exec_out_ports, 1u,
		    sess->ipe_arena, sess->ipe_exec_in) != 0) {
			rc = -20;
		} else {
			cam3ad_m2_apply_ofe_handoff_to_ipe(sess->handoff, sess->ipe_arena);
			memset(sess->ipe_exec_out, 0, sizeof(*sess->ipe_exec_out));
			int32_t ipe_ex = sess->ops.ipe_process_req(sess->ops.ipe_driver,
			    sess->ipe_exec_in, sess->ipe_exec_out);
			if (ipe_ex != 0) {
				rc = -21;
			}
			int32_t ipe_dn = sess->ops.ipe_req_done(sess->ops.ipe_driver,
			    sess->ipe_arena->frame_proc.requestIdHead,
			    sess->ipe_arena->frame_proc.requestIdCmd);
			if (rc == 0 && ipe_dn != 0) {
				rc = -22;
			}
		}
		const uint64_t t_ipe1 = m4_mono_us();
		res->ipe_total_us = (t_ipe1 >= t_ipe0) ? (uint32_t)(t_ipe1 - t_ipe0) : 0u;

		(void)cam3ad_csl_shim_get_hw_stats(csl, CAM3AD_CSL_CORE_ICP0_IPE, &ipe_hw);
		res->ipe_rtt_us = ipe_hw.frm_rtt_us;
		res->ipe_sync_us = ipe_hw.sync_us;
		res->ipe_sync_bytes = ipe_hw.bytes_synced;
		res->ipe_err = ipe_hw.frm_err_type;
		res->smmu_fsr |= ipe_hw.frm_smmu_fsr;
		res->pfault_info |= ipe_hw.frm_pfault_info;
		if (rc == 0 && (ipe_hw.frm_err_type != 0u || ipe_hw.frm_pfault_info != 0u ||
		    (ipe_hw.frm_smmu_fsr & CAM3AD_CSL_SMMU_FAULT_MASK) != 0u)) {
			rc = -23;
		}
	}

	/* 4. Zero-shadow direct readback of NV12/NV21 from kernel SMMU DMA buffer [5] */
	if (rc == 0) {
		const uint64_t t_rd0 = m4_mono_us();
		if (cam3ad_csl_shim_read_buf_hw(csl, sess->csl_bufs[5].hBuffer, 0u,
		    nv12_out, sess->out_bytes) != CAM3AD_CSL_SUCCESS) {
			rc = -30;
		}
		const uint64_t t_rd1 = m4_mono_us();
		res->nv12_read_us = (t_rd1 >= t_rd0) ? (uint32_t)(t_rd1 - t_rd0) : 0u;
	}

	/* Release per-shot capture snapshots so csl->captures[] never fills across burst shots */
	cam3ad_csl_shim_clear_captures(csl);

	const uint64_t t1 = m4_mono_us();
	res->total_us = (t1 >= t0) ? (uint32_t)(t1 - t0) : 0u;
	res->live_csl_bufs = cam3ad_csl_shim_live_buf_count(csl);
	res->rss_kb = cam3ad_m4_get_rss_kb();
	res->rc = rc;
	res->ok = (rc == 0);
	return rc;
}

/* ---- 6. Native Stock ARM64 Device Runtime Driver ---- */
#ifndef CAM3AD_M2_CDM_HOST_TEST

struct m2_stock_binding {
	void (*fn_imgbuf_ctor)(void *self);
	void (*fn_imgbuf_dtor)(void *self);
	int32_t (*fn_imgbuf_import_csl)(void *self, const void *pFmt, const cam3ad_csl_buffer_info_t *pCSL);
	int32_t (*fn_imgbuf_update_fmt)(void *self, const void *pFmt);
	void *imgbuf_expected_vptr;
	void *static_settings_ptr;

	int32_t (*fn_imgfmt_init_params)(void *pFmt, void *pParamInfo);
	size_t  (*fn_imgfmt_total_size)(const void *pFmt);
	void   *(*fn_settings_get_instance)(void *pStaticSettings);
};

static int32_t
stock_init_image_format(void *user_ctx, cam3ad_camx_image_format_t *fmt,
    uint32_t w, uint32_t h, uint32_t camx_fmt)
{
	struct m2_stock_binding *sb = (struct m2_stock_binding *)user_ctx;
	if (cam3ad_m2_init_image_format_fallback(fmt, w, h, camx_fmt) != 0) {
		return -1;
	}
	if (sb != NULL && sb->fn_imgfmt_init_params != NULL) {
		/* Binary-verified in libcamximageformatutils.so @ 0x23bc4 & 0x24f60..0x250ac:
		 *   InitializeFormatParams dereferences pParamInfo unconditionally ([x1 + 0x00..+0x50])
		 *   and calls GetUBWCVersionForLink(pParamInfo) using +0x1c/+0x20/+0x24/+0x28 to populate
		 *   fmt->ubwcVersion (+0xe0) and fmt->ubwcLossy (+0xe4)! */
		cam3ad_camx_format_param_info_t fpi;
		cam3ad_m2_init_format_param_info(&fpi, camx_fmt);
		int32_t irc = sb->fn_imgfmt_init_params(fmt, &fpi);
		size_t tsz = (sb->fn_imgfmt_total_size != NULL) ? sb->fn_imgfmt_total_size(fmt) : 0u;
		if (tsz > 0u) {
			fmt->totalSize = (uint32_t)tsz;
		}
		fprintf(stderr,
		    "[cam3ad_m2] ImageFormatUtils::InitializeFormatParams(fmt=0x%x %ux%u) rc=%d planes=%u w18=%u ubwc=%u(lossy=%u) total=%u\n",
		    camx_fmt, w, h, irc, fmt->numPlanes, fmt->rawBitsPerPixel,
		    fmt->ubwcVersion, fmt->ubwcLossy, fmt->totalSize);
		if (irc == 0 && cam3ad_imgfmt_is_ubwc(camx_fmt) && fmt->ubwcVersion == 0u) {
			fprintf(stderr,
			    "[cam3ad_m2] WARN: UBWC fmt=0x%x resolved ubwcVersion=0 (expected %u)!\n",
			    camx_fmt, CAM3AD_UBWC_VERSION_4);
		}
		fflush(stderr);
		/* NEVER overwrite a succeeded Stock InitializeFormatParams result on numPlanes == 0:
		 * Stock libcamximageformatutils.so stores RAW bpp/stride AND NV12/PD10 plane[0].stride at
		 * +0x18..+0xe7 while leaving +0xe8=0 for BOTH RAW and YUV/PD10! Only fall back if Stock
		 * InitializeFormatParams actually failed (irc != 0) or left totalSize == 0. */
		if (irc != 0 || fmt->totalSize == 0u) {
			(void)cam3ad_m2_init_image_format_fallback(fmt, w, h, camx_fmt);
		}
	}
	return 0;
}

static int32_t
stock_import_image_buf(void *user_ctx, void *imgbuf_mem,
    const cam3ad_camx_image_format_t *fmt, const cam3ad_csl_buffer_info_t *csl_info,
    bool *cfi_ok_out)
{
	struct m2_stock_binding *sb = (struct m2_stock_binding *)user_ctx;
	if (sb == NULL || sb->fn_imgbuf_ctor == NULL || sb->fn_imgbuf_import_csl == NULL ||
	    imgbuf_mem == NULL || fmt == NULL || csl_info == NULL) {
		return -1;
	}
	sb->fn_imgbuf_ctor(imgbuf_mem);
	void *vptr = *(void **)imgbuf_mem;
	bool cfi_ok = (sb->imgbuf_expected_vptr == NULL || vptr == sb->imgbuf_expected_vptr);
	if (cfi_ok_out != NULL) {
		*cfi_ok_out = cfi_ok;
	}
	int32_t rc = sb->fn_imgbuf_import_csl(imgbuf_mem, fmt, csl_info);
	if (rc == 0) {
		/* Binary-verified @ libcamxcoreutils.so:0xc60b8:
		 * ImageBuffer::Initialize() caches SettingsManager::GetStaticSettings() at [this + 0x10].
		 * Populate [this + 0x10] if NULL so any Stock helper reading [imgbuf + 0x10] never NULL-derefs. */
		void *cur_ss = NULL;
		memcpy(&cur_ss, (const uint8_t *)imgbuf_mem + 0x10u, sizeof(cur_ss));
		if (cur_ss == NULL) {
			static uint8_t s_fallback_static_settings[0x280];
			void *ss_ptr = (sb->static_settings_ptr != NULL)
			    ? sb->static_settings_ptr
			    : (void *)s_fallback_static_settings;
			memcpy((uint8_t *)imgbuf_mem + 0x10u, &ss_ptr, sizeof(ss_ptr));
		}
		/* Binary-verified @ libcamxcoreutils.so:
		 * - ImportCSLBuffer (0xbffe0..0xc01f4) copies 48B CSLBufferInfo to +0x20 and sets +0x414=1,
		 *   but leaves +0x18=0, +0xb0=0, +0x230=0, +0x410=0 (causing GetFormat(0) @ 0xc5540 -> NULL!).
		 * - UpdateImageFormat (0xbfba0..0xbfef0) checks [this+0x18]==1 to copy fmt -> +0x230 and
		 *   re-run ImportCSLBuffer (populating both primary & alternate plane offsets), then copies
		 *   fmt -> +0xb0 and sets BOTH [this+0x410]=1 & [this+0x414]=1 via str d0, [x19, #0x410]!
		 * - IsInValidUsageState() (0xc02e8) checks *(uint32_t *)(this + 0x678) != 0 (normally set by
		 *   ImageBufferManager::GetImageBuffer @ 0xd2388; cleared on release @ 0xd3274/0xd3444). */
		uint32_t imported_flag = 1u;
		memcpy((uint8_t *)imgbuf_mem + 0x18u, &imported_flag, sizeof(imported_flag));
		if (sb->fn_imgbuf_update_fmt != NULL) {
			rc = sb->fn_imgbuf_update_fmt(imgbuf_mem, fmt);
		}
		if (rc == 0) {
			uint32_t valid_usage = 1u;
			memcpy((uint8_t *)imgbuf_mem + 0x678u, &valid_usage, sizeof(valid_usage));
		}
	}
	if (rc != 0 || !cfi_ok) {
		fprintf(stderr,
		    "[cam3ad_m2] WARN: ImageBuffer::ImportCSLBuffer+UpdateImageFormat(fmt=0x%x %ux%u sz=%u csl_sz=%zu) rc=%d cfi=%d vptr=%p\n",
		    fmt->format, fmt->width, fmt->height, fmt->totalSize, csl_info->size,
		    rc, cfi_ok ? 1 : 0, vptr);
		fflush(stderr);
	}
	return (rc == 0 && cfi_ok) ? 0 : (rc != 0 ? rc : -2);
}

static void
stock_destroy_image_buf(void *user_ctx, void *imgbuf_mem)
{
	struct m2_stock_binding *sb = (struct m2_stock_binding *)user_ctx;
	if (sb != NULL && sb->fn_imgbuf_dtor != NULL && imgbuf_mem != NULL) {
		/* Binary-verified @ libcamxcoreutils.so:0xbf5bc..0xbf5ec & 0xc60b8..0xc60c0:
		 * ~ImageBuffer() invokes Release(1, 0) iff *(uint32_t *)(this + 0x18) == 1.
		 * Clear +0x18 and +0x678 before invoking ~ImageBuffer() because cam3ad_m2_run_with_ops_flags()
		 * owns and releases the underlying CSLBuffer via cam3ad_csl_release_buffer() right after
		 * (eliminates both the [this+0x10]+0x20c SIGSEGV and any double-CSLReleaseBuffer). */
		uint32_t zero_flag = 0u;
		memcpy((uint8_t *)imgbuf_mem + 0x18u, &zero_flag, sizeof(zero_flag));
		memcpy((uint8_t *)imgbuf_mem + 0x678u, &zero_flag, sizeof(zero_flag));
		sb->fn_imgbuf_dtor(imgbuf_mem);
	}
}

static int32_t
stock_ofe_finalize_tramp(void *ofe_obj, const cam3ad_ofe_finalize_profile_in_t *in)
{
	if (ofe_obj == NULL || in == NULL) return -1;
	void **vt = *(void ***)ofe_obj;
	if (vt == NULL || vt[0] == NULL) return -2;
	typedef int32_t (*fn_t)(void *, const cam3ad_ofe_finalize_profile_in_t *);
	fn_t fn = NULL;
	*(void **)&fn = vt[0];
	return fn(ofe_obj, in);
}

static int32_t
stock_ofe_setup_tramp(void *ofe_obj, cam3ad_ofe_setup_device_res_in_t *inout)
{
	if (ofe_obj == NULL || inout == NULL) return -1;
	void **vt = *(void ***)ofe_obj;
	if (vt == NULL || vt[2] == NULL) return -2;
	typedef int32_t (*fn_t)(void *, cam3ad_ofe_setup_device_res_in_t *);
	fn_t fn = NULL;
	*(void **)&fn = vt[2];
	return fn(ofe_obj, inout);
}

static int32_t
stock_ofe_exec_tramp(void *ofe_obj, cam3ad_ofe_hwl_execute_in_t *in,
    cam3ad_ofe_hwl_execute_out_t *out)
{
	if (ofe_obj == NULL || in == NULL || out == NULL) return -1;
	void **vt = *(void ***)ofe_obj;
	if (vt == NULL || vt[3] == NULL) return -2;
	typedef int32_t (*fn_t)(void *, cam3ad_ofe_hwl_execute_in_t *, cam3ad_ofe_hwl_execute_out_t *);
	fn_t fn = NULL;
	*(void **)&fn = vt[3];
	return fn(ofe_obj, in, out);
}

static int32_t
stock_ofe_req_done_tramp(void *ofe_obj, const cam3ad_ofe_req_done_in_t *in)
{
	/* Binary-verified @ libcamxofehwl.so:0xdf720 (OFEProfileManager::vt[4], HWLRequestDone):
	 * takes x0=this, x1=cam3ad_ofe_req_done_in_t* (+0x00 requestId, +0x08 isError),
	 * loops m_pOFEBufferManager->m_bufferMgrList invoking RecycleBuffer(pBufMgr, requestId, NULL). */
	if (ofe_obj == NULL || in == NULL) return -1;
	void **vt = *(void ***)ofe_obj;
	if (vt == NULL || vt[4] == NULL) return -2;
	typedef int32_t (*fn_t)(void *, const cam3ad_ofe_req_done_in_t *);
	fn_t fn = NULL;
	*(void **)&fn = vt[4];
	return fn(ofe_obj, in);
}

static int32_t
stock_ofe_release_tramp(void *ofe_obj)
{
	/* Binary-verified @ libcamxofehwl.so:0xdfb60 (OFEProfileManager::vt[5], ReleaseDeviceResource):
	 * takes only x0=this, invokes OFEBufferManager::DestroyBufferManager([this+0x2c8..0x2d7]) and zeroes them. */
	if (ofe_obj == NULL) return -1;
	void **vt = *(void ***)ofe_obj;
	if (vt == NULL || vt[5] == NULL) return -2;
	typedef int32_t (*fn_t)(void *);
	fn_t fn = NULL;
	*(void **)&fn = vt[5];
	return fn(ofe_obj);
}

static int32_t
stock_ipe_config_io_tramp(void *ipe_drv, const cam3ad_ipe_hw_configure_in_t *in,
    cam3ad_ipe_hw_configure_out_t *out)
{
	cam3ad_ipehwl_ctx_t *ctx = (cam3ad_ipehwl_ctx_t *)ipe_drv;
	if (ctx == NULL || ctx->hwl_driver_handle == NULL || ctx->hwl_iface.config_io == NULL) {
		return -1;
	}
	return ctx->hwl_iface.config_io(ctx->hwl_driver_handle, in, out);
}

static int32_t
stock_ipe_activate_tramp(void *ipe_drv)
{
	cam3ad_ipehwl_ctx_t *ctx = (cam3ad_ipehwl_ctx_t *)ipe_drv;
	if (ctx == NULL || ctx->hwl_driver_handle == NULL || ctx->hwl_iface.activate == NULL) {
		return -1;
	}
	return ctx->hwl_iface.activate(ctx->hwl_driver_handle);
}

static int32_t
stock_ipe_process_req_tramp(void *ipe_drv, const cam3ad_ipe_hw_execute_in_t *in,
    cam3ad_ipe_hw_execute_out_t *out)
{
	cam3ad_ipehwl_ctx_t *ctx = (cam3ad_ipehwl_ctx_t *)ipe_drv;
	if (ctx == NULL || ctx->hwl_driver_handle == NULL || ctx->hwl_iface.process_request == NULL) {
		return -1;
	}
	return ctx->hwl_iface.process_request(ctx->hwl_driver_handle, in, out);
}

static int32_t
stock_ipe_req_done_tramp(void *ipe_drv, uint64_t request_id, uint64_t csl_sync_id)
{
	cam3ad_ipehwl_ctx_t *ctx = (cam3ad_ipehwl_ctx_t *)ipe_drv;
	if (ctx == NULL || ctx->hwl_driver_handle == NULL || ctx->hwl_iface.request_done == NULL) {
		return -1;
	}
	return ctx->hwl_iface.request_done(ctx->hwl_driver_handle, request_id, csl_sync_id);
}

static int32_t
stock_ipe_deactivate_tramp(void *ipe_drv)
{
	cam3ad_ipehwl_ctx_t *ctx = (cam3ad_ipehwl_ctx_t *)ipe_drv;
	if (ctx == NULL || ctx->hwl_driver_handle == NULL || ctx->hwl_iface.deactivate == NULL) {
		return -1;
	}
	return ctx->hwl_iface.deactivate(ctx->hwl_driver_handle);
}

int
cam3ad_m2_cdm_selftest_ex(bionic_elf_ctx_t *elf, cam3ad_csl_shim_ctx_t *csl,
    cam3ad_ofehwl_ctx_t *ofehwl, cam3ad_ipehwl_ctx_t *ipehwl, cam3ad_hwliq_ctx_t *hwliq,
    void *tdm, const char *lib_dir, const char *dump_dir_or_null, uint32_t phase_flags,
    cam3ad_m2_run_summary_t *summary_out)
{
	cam3ad_m2_run_summary_t local_sum;
	cam3ad_m2_run_summary_t *sum = (summary_out != NULL) ? summary_out : &local_sum;
	memset(sum, 0, sizeof(*sum));

	uint32_t masked_phase = phase_flags & (CAM3AD_M2_RUN_OFE | CAM3AD_M2_RUN_IPE);
	if (masked_phase == 0u) {
		masked_phase = CAM3AD_M2_RUN_OFE | CAM3AD_M2_RUN_IPE;
	}
	const bool do_ofe = (masked_phase & CAM3AD_M2_RUN_OFE) != 0u;
	const bool do_ipe = (masked_phase & CAM3AD_M2_RUN_IPE) != 0u;

	if (elf == NULL || csl == NULL || (do_ofe && ofehwl == NULL) || (do_ipe && ipehwl == NULL)) {
		fprintf(stderr, "CAM3AD_M2_CDM_SELFTEST_FAIL invalid_args\n");
		return -1;
	}

	/* Enable Stock CamX [ERROR]/[WARN] logs on stderr during selftest for direct silicon visibility */
	bionic_shims_set_camx_log(1);

	/* Re-assert unified cam3ad_csl_shim as active CSL backend */
	cam3ad_csl_shim_set_active(csl);

	/* Resolve genuine Stock CamX::ImageBuffer, ImageFormatUtils & SettingsManager symbols */
	bionic_elf_module_t *m_cu   = bionic_elf_find_mod(elf, "libcamxcoreutils.so");
	bionic_elf_module_t *m_ifmt = bionic_elf_find_mod(elf, "libcamximageformatutils.so");
	bionic_elf_module_t *m_set  = bionic_elf_find_mod(elf, "libcamxsettingsmanager.so");
	fprintf(stderr,
	    "[cam3ad_m2] phase=%s stock mods: coreutils=%p(u=%u) imgfmt=%p(u=%u) settings=%p(u=%u)\n",
	    (do_ofe && do_ipe) ? "both" : (do_ofe ? "ofe" : "ipe"),
	    (void *)m_cu,   m_cu   ? m_cu->unresolved_count   : 999u,
	    (void *)m_ifmt, m_ifmt ? m_ifmt->unresolved_count : 999u,
	    (void *)m_set,  m_set  ? m_set->unresolved_count  : 999u);
	fflush(stderr);
	if (m_cu == NULL || m_ifmt == NULL || m_set == NULL) {
		fprintf(stderr, "CAM3AD_M2_CDM_SELFTEST_FAIL missing_mods cu=%p ifmt=%p set=%p\n",
		    (void *)m_cu, (void *)m_ifmt, (void *)m_set);
		return -4;
	}

	struct m2_stock_binding sb;
	memset(&sb, 0, sizeof(sb));
	*(void **)&sb.fn_imgbuf_ctor = bionic_elf_sym(m_cu, "_ZN4CamX11ImageBufferC2Ev");
	*(void **)&sb.fn_imgbuf_dtor = bionic_elf_sym(m_cu, "_ZN4CamX11ImageBufferD2Ev");
	*(void **)&sb.fn_imgbuf_import_csl = bionic_elf_sym(m_cu,
	    "_ZN4CamX11ImageBuffer15ImportCSLBufferEPKNS_11ImageFormatEPK13CSLBufferInfo");
	*(void **)&sb.fn_imgbuf_update_fmt = bionic_elf_sym(m_cu,
	    "_ZN4CamX11ImageBuffer17UpdateImageFormatEPKNS_11ImageFormatE");
	uint8_t *vtv = (uint8_t *)bionic_elf_sym(m_cu, "_ZTVN4CamX11ImageBufferE");
	if (vtv != NULL) {
		sb.imgbuf_expected_vptr = (void *)(vtv + 0x10u);
	}
	*(void **)&sb.fn_imgfmt_init_params = bionic_elf_sym(m_ifmt,
	    "_ZN4CamX16ImageFormatUtils22InitializeFormatParamsEPNS_11ImageFormatEPNS_15FormatParamInfoE");
	*(void **)&sb.fn_imgfmt_total_size = bionic_elf_sym(m_ifmt,
	    "_ZN4CamX16ImageFormatUtils12GetTotalSizeEPKNS_11ImageFormatE");
	*(void **)&sb.fn_settings_get_instance = bionic_elf_sym(m_set,
	    "_ZN4CamX15SettingsManager11GetInstanceEPNS_14StaticSettingsE");

	if (sb.fn_imgbuf_ctor == NULL || sb.fn_imgbuf_import_csl == NULL ||
	    sb.fn_imgbuf_update_fmt == NULL || sb.fn_imgfmt_init_params == NULL ||
	    sb.fn_settings_get_instance == NULL) {
		fprintf(stderr, "CAM3AD_M2_CDM_SELFTEST_FAIL missing_stock_symbols\n");
		return -5;
	}

	/* Trigger real Stock SettingsManager singleton initialization (0x60f0 B StaticSettings @ [sm+0x10]) */
	void *sm_inst = sb.fn_settings_get_instance(NULL);
	if (sm_inst != NULL) {
		memcpy(&sb.static_settings_ptr, (const uint8_t *)sm_inst + 0x10u, sizeof(sb.static_settings_ptr));
	}
	fprintf(stderr, "[cam3ad_m2] SettingsManager::GetInstance(NULL)=%p StaticSettings=%p ImageBuffer_vptr=%p\n",
	    sm_inst, sb.static_settings_ptr, sb.imgbuf_expected_vptr);
	fflush(stderr);
	if (sm_inst == NULL) {
		fprintf(stderr, "CAM3AD_M2_CDM_SELFTEST_FAIL settings_mgr_null\n");
		return -6;
	}

	cam3ad_m2_ofe_to_ipe_handoff_t *handoff = NULL;
	if (do_ofe && do_ipe) {
		handoff = (cam3ad_m2_ofe_to_ipe_handoff_t *)calloc(1u, sizeof(*handoff));
	}

	cam3ad_m2_hwl_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.user_ctx          = &sb;
	ops.init_image_format = stock_init_image_format;
	ops.import_image_buf  = stock_import_image_buf;
	ops.destroy_image_buf = stock_destroy_image_buf;
	ops.ofe_finalize      = stock_ofe_finalize_tramp;
	ops.ofe_setup_dev     = stock_ofe_setup_tramp;
	ops.ofe_execute       = stock_ofe_exec_tramp;
	ops.ofe_req_done      = stock_ofe_req_done_tramp;
	ops.ofe_release_dev   = stock_ofe_release_tramp;
	ops.ipe_config_io     = stock_ipe_config_io_tramp;
	ops.ipe_activate      = stock_ipe_activate_tramp;
	ops.ipe_process_req   = stock_ipe_process_req_tramp;
	ops.ipe_req_done      = stock_ipe_req_done_tramp;
	ops.ipe_deactivate    = stock_ipe_deactivate_tramp;
	ops.handoff           = handoff;

	cam3ad_m2_scene_cfg_t scene;
	const bool use_ref_mfsr = cam3ad_m2_ref_mfsr_enabled();
	const bool use_ref_3a   = cam3ad_m2_ref_3a_enabled();
	if (use_ref_mfsr) {
		cam3ad_m2_scene_slotb_seq185(&scene);
	} else if (use_ref_3a) {
		cam3ad_m2_scene_slotb_seq69(&scene);
	} else {
		cam3ad_m2_scene_default(&scene);
	}
	cam3ad_ofe_eeprom_lsc_t selftest_lsc;
	const char *selftest_lsc_src = "none";
	if (cam3ad_m2_acquire_eeprom_lsc(scene.sensor_id, NULL,
	    CAM3AD_OV50E40_EEPROM_LSC_CACHE_PATH, &selftest_lsc, &selftest_lsc_src) == 0) {
		scene.p_eeprom_lsc    = &selftest_lsc;
		scene.eeprom_lsc_hash = selftest_lsc.hash;
	}
	fprintf(stderr,
	    "[cam3ad_m2] scene=%s fmt=(0x%x->0x%x) ipe_prof=%u f2=%u edge=%u eep_lsc=%s lux=%.3f(prev=%.3f) gain=%.3f "
	    "drc=%.4f(ofe_dark=%.4f,ipe_dark=%.4f) dig=%.3f cct=%.1f awb=(%.4f,%.4f,%.4f)\n",
	    use_ref_mfsr ? "slotb_seq185" : (use_ref_3a ? "slotb_seq69" : "default"),
	    scene.yuv_format, scene.ipe_out_format, scene.ipe_profile,
	    scene.ipe_feature2, scene.ipe_edge_mode, selftest_lsc_src,
	    scene.lux_index, scene.prev_lux_index, scene.gain,
	    scene.drc_gain, scene.ofe_drc_gain_dark, scene.drc_gain_dark,
	    scene.digital_gain, scene.cct,
	    scene.awb_gain_r, scene.awb_gain_g, scene.awb_gain_b);
	fflush(stderr);

	/* Stock libcamxhwlipedriver.so sends HFI CONFIG_IO via CSLAcquireDevice (0x173f98) rather than
	 * a separate CSLSubmit packet; only real FRAME_PROCESS (op_code=0x10000000, is_config_io=false)
	 * is submitted via CSLSubmit. Keep host default envelope intact while matching Stock runtime. */
	cam3ad_m2_envelope_t stock_env;
	cam3ad_m2_envelope_stock_default(&stock_env);
	stock_env.require_ipe_config_io = false;

	/* ============================================================================
	 * PHASE 1: OFE (icp1) — init -> FinalizeProfile -> SetupDeviceResources(0/1) ->
	 *          HWLExecute -> vt[4] HWLRequestDone -> vt[5] ReleaseDeviceResource ->
	 *          dump & flush OFE CDM BEFORE touching IPE680!
	 * ============================================================================ */
	int rc_ofe = 0;
	int ofe_run_rc = 0;
	if (do_ofe) {
		fprintf(stderr, "[cam3ad_m2] === PHASE 1: OFE (icp1) init + lifecycle ===\n");
		fflush(stderr);
		rc_ofe = cam3ad_ofehwl_init(ofehwl, elf, lib_dir, NULL);
		if (rc_ofe != 0 || ofehwl->hwl_ofe_obj == NULL) {
			fprintf(stderr,
			    "[cam3ad_m2] WARN: ofehwl_init rc=%d create_rc=%d profile=%u obj=%p%s\n",
			    rc_ofe, ofehwl->hwl_ofe_create_rc, ofehwl->hwl_ofe_profile_id,
			    ofehwl->hwl_ofe_obj, do_ipe ? "; continuing to IPE680" : "");
		}
		fflush(stderr);
		cam3ad_csl_shim_set_active(csl);
		ops.ofe_obj = (rc_ofe == 0) ? ofehwl->hwl_ofe_obj : NULL;
		ofe_run_rc = cam3ad_m2_run_with_ops_flags(csl, &ops, &scene, tdm, dump_dir_or_null, &stock_env,
		    CAM3AD_M2_RUN_OFE | CAM3AD_M2_RUN_CLEAR, sum);
		sum->ofe_create_rc  = ofehwl->hwl_ofe_create_rc;
		sum->ofe_profile_id = ofehwl->hwl_ofe_profile_id;
		printf(
		    "CAM3AD_M2_OFE_PHASE_DONE init=%d crc=%d prof=%u obj=%d cfi=%d "
		    "fin=%d s0=%d s1=%d ex=%d done=%d pkts=%u streams=%u regs=%u dmi=%u cdm=%uB relocs=%u dumped=%u audit=%d\n",
		    rc_ofe, sum->ofe_create_rc, sum->ofe_profile_id, ofehwl->hwl_ofe_obj != NULL ? 1 : 0,
		    sum->stock_imagebuf_cfi_ok ? 1 : 0,
		    sum->ofe_finalize_rc, sum->ofe_setup0_rc, sum->ofe_setup1_rc, sum->ofe_exec_rc,
		    sum->ofe_req_done_rc,
		    sum->ofe_pkts, sum->ofe_cdm_streams, sum->ofe_total_regs, sum->ofe_total_dmis,
		    sum->ofe_total_cdm_bytes, sum->total_relocs, sum->dumped_files,
		    sum->cdm_audit_pass ? 1 : 0);
		fflush(stdout);
		fflush(stderr);
	}

	/* ============================================================================
	 * PHASE 2: IPE680 (icp0) — init -> ConfigIO -> Activate -> Execute -> Done ->
	 *          Deactivate -> dump & flush combined (or IPE-only) CDM!
	 * ============================================================================ */
	int rc_ipe = 0;
	int ipe_run_rc = 0;
	if (do_ipe) {
		fprintf(stderr, "[cam3ad_m2] === PHASE 2: IPE680 (icp0) init + lifecycle ===\n");
		fflush(stderr);
		rc_ipe = cam3ad_ipehwl_init(ipehwl, elf, hwliq, csl, NULL);
		if (rc_ipe != 0 || ipehwl->hwl_driver_handle == NULL) {
			fprintf(stderr,
			    "[cam3ad_m2] WARN: ipehwl_init rc=%d create_rc=%d drv=%p\n",
			    rc_ipe, ipehwl->hwl_ipe_create_rc, ipehwl->hwl_driver_handle);
		}
		fflush(stderr);
		cam3ad_csl_shim_set_active(csl);
		ops.ipe_driver = (rc_ipe == 0 && ipehwl->hwl_driver_handle != NULL) ? ipehwl : NULL;
		uint32_t ipe_flags = CAM3AD_M2_RUN_IPE | (do_ofe ? 0u : CAM3AD_M2_RUN_CLEAR);
		ipe_run_rc = cam3ad_m2_run_with_ops_flags(csl, &ops, &scene, tdm, dump_dir_or_null, &stock_env,
		    ipe_flags, sum);
		sum->ipe_create_rc = ipehwl->hwl_ipe_create_rc;
		printf(
		    "CAM3AD_M2_IPE_PHASE_DONE init=%d crc=%d drv=%d "
		    "cfg=%d act=%d ex=%d done=%d pkts=%u cio=%u streams=%u regs=%u dmi=%u cdm=%uB relocs=%u dumped=%u audit=%d\n",
		    rc_ipe, sum->ipe_create_rc, ipehwl->hwl_driver_handle != NULL ? 1 : 0,
		    sum->ipe_config_io_rc, sum->ipe_activate_rc, sum->ipe_exec_rc, sum->ipe_req_done_rc,
		    sum->ipe_pkts, sum->ipe_config_io_pkts, sum->ipe_cdm_streams, sum->ipe_total_regs,
		    sum->ipe_total_dmis, sum->ipe_total_cdm_bytes, sum->total_relocs, sum->dumped_files,
		    sum->cdm_audit_pass ? 1 : 0);
		fflush(stdout);
		fflush(stderr);
	}

	if (do_ofe) {
		sum->ofe_create_rc  = ofehwl->hwl_ofe_create_rc;
		sum->ofe_profile_id = ofehwl->hwl_ofe_profile_id;
	}
	if (do_ipe) {
		sum->ipe_create_rc  = ipehwl->hwl_ipe_create_rc;
	}
	sum->settings_mgr_ok = (sm_inst != NULL);
	sum->stock_imgfmt_loaded = (!do_ofe || ofehwl->using_stock_imgfmt) &&
	                           (!do_ipe || ipehwl->using_stock_imgfmt);
	sum->stock_settings_loaded = (!do_ofe || ofehwl->using_stock_settings) &&
	                             (!do_ipe || ipehwl->using_stock_settings);

	int run_rc = (ofe_run_rc != 0) ? ofe_run_rc : ipe_run_rc;
	bool ofe_pass = !do_ofe || (rc_ofe == 0 && ofehwl->hwl_ofe_obj != NULL && sum->ofe_ok);
	bool ipe_pass = !do_ipe || (rc_ipe == 0 && ipehwl->hwl_driver_handle != NULL && sum->ipe_ok);
	bool pass = (ofe_pass && ipe_pass && run_rc == 0 && sum->cdm_audit_pass &&
	    sum->stock_imgfmt_loaded && sum->stock_settings_loaded &&
	    sum->settings_mgr_ok && sum->stock_imagebuf_cfi_ok &&
	    (!do_ofe || !do_ipe || sum->ok));
	printf(
	    "%s phase=%s rc=%d stock_imgfmt=%d stock_settings=%d sm=%d cfi=%d "
	    "ofe(init=%d,crc=%d,prof=%u,obj=%d,fin=%d,s0=%d,s1=%d,ex=%d,pkts=%u,streams=%u,regs=%u,dmi=%u,cdm=%uB) "
	    "ipe(init=%d,crc=%d,drv=%d,cfg=%d,act=%d,ex=%d,done=%d,pkts=%u,cio=%u,streams=%u,regs=%u,dmi=%u,cdm=%uB) "
	    "relocs=%u dumped=%u audit=%d env=%d\n",
	    pass ? "CAM3AD_M2_CDM_SELFTEST_PASS" : "CAM3AD_M2_CDM_SELFTEST_FAIL",
	    (do_ofe && do_ipe) ? "both" : (do_ofe ? "ofe" : "ipe"),
	    run_rc,
	    sum->stock_imgfmt_loaded ? 1 : 0,
	    sum->stock_settings_loaded ? 1 : 0,
	    sum->settings_mgr_ok ? 1 : 0,
	    sum->stock_imagebuf_cfi_ok ? 1 : 0,
	    rc_ofe, sum->ofe_create_rc, sum->ofe_profile_id,
	    (do_ofe && ofehwl->hwl_ofe_obj != NULL) ? 1 : 0,
	    sum->ofe_finalize_rc, sum->ofe_setup0_rc, sum->ofe_setup1_rc, sum->ofe_exec_rc,
	    sum->ofe_pkts, sum->ofe_cdm_streams, sum->ofe_total_regs, sum->ofe_total_dmis, sum->ofe_total_cdm_bytes,
	    rc_ipe, sum->ipe_create_rc,
	    (do_ipe && ipehwl->hwl_driver_handle != NULL) ? 1 : 0,
	    sum->ipe_config_io_rc, sum->ipe_activate_rc, sum->ipe_exec_rc, sum->ipe_req_done_rc,
	    sum->ipe_pkts, sum->ipe_config_io_pkts, sum->ipe_cdm_streams, sum->ipe_total_regs, sum->ipe_total_dmis,
	    sum->ipe_total_cdm_bytes,
	    sum->total_relocs, sum->dumped_files,
	    sum->cdm_audit_pass ? 1 : 0,
	    sum->envelope_pass ? 1 : 0);
	fflush(stdout);
	free(handoff);
	return pass ? 0 : (run_rc != 0 ? run_rc : -9);
}

int
cam3ad_m2_cdm_selftest(bionic_elf_ctx_t *elf, cam3ad_csl_shim_ctx_t *csl,
    cam3ad_ofehwl_ctx_t *ofehwl, cam3ad_ipehwl_ctx_t *ipehwl, cam3ad_hwliq_ctx_t *hwliq,
    void *tdm, const char *lib_dir, const char *dump_dir_or_null,
    cam3ad_m2_run_summary_t *summary_out)
{
	return cam3ad_m2_cdm_selftest_ex(elf, csl, ofehwl, ipehwl, hwliq,
	    tdm, lib_dir, dump_dir_or_null, CAM3AD_M2_RUN_OFE | CAM3AD_M2_RUN_IPE, summary_out);
}

struct m4_stock_switch_ctx {
	struct m2_stock_binding base;
	bionic_elf_ctx_t       *elf;
	cam3ad_csl_shim_ctx_t  *csl;
	cam3ad_ofehwl_ctx_t    *ofehwl;
	cam3ad_ipehwl_ctx_t    *ipehwl;
	cam3ad_hwliq_ctx_t     *hwliq;
};

static int
m4_resolve_stock_binding(bionic_elf_ctx_t *elf, struct m2_stock_binding *sb)
{
	if (elf == NULL || sb == NULL) {
		return -1;
	}
	memset(sb, 0, sizeof(*sb));
	bionic_elf_module_t *m_cu   = bionic_elf_find_mod(elf, "libcamxcoreutils.so");
	bionic_elf_module_t *m_ifmt = bionic_elf_find_mod(elf, "libcamximageformatutils.so");
	bionic_elf_module_t *m_set  = bionic_elf_find_mod(elf, "libcamxsettingsmanager.so");
	if (m_cu == NULL || m_ifmt == NULL || m_set == NULL) {
		return -2;
	}
	*(void **)&sb->fn_imgbuf_ctor = bionic_elf_sym(m_cu, "_ZN4CamX11ImageBufferC2Ev");
	*(void **)&sb->fn_imgbuf_dtor = bionic_elf_sym(m_cu, "_ZN4CamX11ImageBufferD2Ev");
	*(void **)&sb->fn_imgbuf_import_csl = bionic_elf_sym(m_cu,
	    "_ZN4CamX11ImageBuffer15ImportCSLBufferEPKNS_11ImageFormatEPK13CSLBufferInfo");
	*(void **)&sb->fn_imgbuf_update_fmt = bionic_elf_sym(m_cu,
	    "_ZN4CamX11ImageBuffer17UpdateImageFormatEPKNS_11ImageFormatE");
	uint8_t *vtv = (uint8_t *)bionic_elf_sym(m_cu, "_ZTVN4CamX11ImageBufferE");
	if (vtv != NULL) {
		sb->imgbuf_expected_vptr = (void *)(vtv + 0x10u);
	}
	*(void **)&sb->fn_imgfmt_init_params = bionic_elf_sym(m_ifmt,
	    "_ZN4CamX16ImageFormatUtils22InitializeFormatParamsEPNS_11ImageFormatEPNS_15FormatParamInfoE");
	*(void **)&sb->fn_imgfmt_total_size = bionic_elf_sym(m_ifmt,
	    "_ZN4CamX16ImageFormatUtils12GetTotalSizeEPKNS_11ImageFormatE");
	*(void **)&sb->fn_settings_get_instance = bionic_elf_sym(m_set,
	    "_ZN4CamX15SettingsManager11GetInstanceEPNS_14StaticSettingsE");

	void *sm_inst = (sb->fn_settings_get_instance != NULL)
	    ? sb->fn_settings_get_instance(NULL) : NULL;
	if (sm_inst != NULL) {
		memcpy(&sb->static_settings_ptr, (const uint8_t *)sm_inst + 0x10u,
		    sizeof(sb->static_settings_ptr));
	}
	if (sb->fn_imgbuf_ctor == NULL || sb->fn_imgbuf_import_csl == NULL ||
	    sb->fn_imgbuf_update_fmt == NULL || sb->fn_imgfmt_init_params == NULL ||
	    sm_inst == NULL) {
		return -3;
	}
	return 0;
}

static int32_t
m4_stock_on_ofe_to_ipe_switch(void *user_ctx, void **out_ipe_driver)
{
	struct m4_stock_switch_ctx *sc = (struct m4_stock_switch_ctx *)user_ctx;
	if (sc == NULL || out_ipe_driver == NULL) {
		return -1;
	}
	fprintf(stderr, "[cam3ad_m4] phase switch: destroying ofehwl & initializing ipehwl (shared pyramid stays live)...\n");
	fflush(stderr);
	cam3ad_ofehwl_destroy(sc->ofehwl);
	int rc_ipe = cam3ad_ipehwl_init(sc->ipehwl, sc->elf, sc->hwliq, sc->csl, NULL);
	cam3ad_csl_shim_set_active(sc->csl);
	if (rc_ipe != 0 || sc->ipehwl->hwl_driver_handle == NULL) {
		fprintf(stderr, "[cam3ad_m4] ERROR: ipehwl_init failed rc=%d create_rc=%d drv=%p\n",
		    rc_ipe, sc->ipehwl->hwl_ipe_create_rc, sc->ipehwl->hwl_driver_handle);
		fflush(stderr);
		*out_ipe_driver = NULL;
		return (rc_ipe != 0) ? rc_ipe : -2;
	}
	*out_ipe_driver = sc->ipehwl;
	return 0;
}

void
cam3ad_m4_live_shutdown(cam3ad_m4_live_runtime_t *rt, cam3ad_csl_shim_ctx_t *csl,
    cam3ad_ofehwl_ctx_t *ofehwl, cam3ad_ipehwl_ctx_t *ipehwl,
    uint32_t *out_shots_served, uint32_t *out_live_hw_bufs)
{
	uint32_t shots = 0u;
	uint32_t hw_bufs = 0u;
	if (rt != NULL) {
		shots = rt->shots_served;
		if (rt->sess.open) {
			cam3ad_m4_session_close(&rt->sess);
		}
		if (rt->hwl_inited) {
			if (ipehwl != NULL) {
				cam3ad_ipehwl_destroy(ipehwl);
			}
			if (ofehwl != NULL) {
				cam3ad_ofehwl_destroy(ofehwl);
			}
			rt->hwl_inited = false;
		}
		if (csl != NULL) {
			cam3ad_csl_shim_clear_captures(csl);
			(void)cam3ad_csl_shim_set_hw_backend(csl, NULL);
		}
		if (rt->spectra_open) {
			uint32_t pre_hw_bufs = rt->exec.live_bufs;
			if (pre_hw_bufs != 0u) {
				fprintf(stderr,
				    "[cam3ad_m4] WARN: pre-shutdown live_hw_bufs=%u (reclaiming cleanly)\n",
				    pre_hw_bufs);
				fflush(stderr);
			}
			cam3ad_spectra_exec_destroy(&rt->exec);
			hw_bufs = rt->exec.live_bufs;
			rt->spectra_open = false;
		}
		free(rt->binding_storage);
		rt->binding_storage = NULL;
		rt->active = false;
		rt->shots_served = 0u;
	}
	if (out_shots_served != NULL) {
		*out_shots_served = shots;
	}
	if (out_live_hw_bufs != NULL) {
		*out_live_hw_bufs = hw_bufs;
	}
}

/* Sequential fallback (OFE -> destroy OFE -> init IPE -> IPE -> full shutdown):
 * Used only when force_sequential / CAM3AD_M4_SEQUENTIAL=1 is set or if simultaneous warm
 * dual-ICP open cannot be acquired. Zero shadow RSS, zero leaked SMMU buffers. */
static int
m4_live_render_still_sequential(bionic_elf_ctx_t *elf, cam3ad_csl_shim_ctx_t *csl,
    cam3ad_ofehwl_ctx_t *ofehwl, cam3ad_ipehwl_ctx_t *ipehwl, cam3ad_hwliq_ctx_t *hwliq,
    void *tdm, const char *lib_dir, uint32_t ipe_scratch_fallback,
    const cam3ad_m2_scene_cfg_t *scene, const uint8_t *raw10_in, uint32_t raw10_bytes,
    uint8_t *nv12_out, uint32_t nv12_cap, cam3ad_m4_shot_result_t *res)
{
	const uint64_t t0 = m4_mono_us();
	cam3ad_spectra_exec_ctx_t exec;
	int rc_open = cam3ad_spectra_exec_init(&exec, NULL, NULL);
	if (rc_open != CAM3AD_SPECTRA_OK) {
		return -2;
	}
	struct spectra_device_info dinfo;
	memset(&dinfo, 0, sizeof(dinfo));
	if (cam3ad_spectra_exec_get_info(&exec, &dinfo) == CAM3AD_SPECTRA_OK &&
	    (dinfo.active_handles[0] > 0u || dinfo.active_handles[1] > 0u)) {
		exec.shutdown_on_destroy = false;
		cam3ad_spectra_exec_destroy(&exec);
		return -3;
	}
	exec.shutdown_on_destroy = true;

	uint32_t rtt0 = 0u, rtt1 = 0u;
	if (cam3ad_spectra_exec_boot(&exec, SPECTRA_CORE_MASK_ALL) != CAM3AD_SPECTRA_OK ||
	    cam3ad_spectra_exec_ping(&exec, SPECTRA_CORE_ICP0, 0x4d340010ULL, &rtt0) != CAM3AD_SPECTRA_OK ||
	    cam3ad_spectra_exec_ping(&exec, SPECTRA_CORE_ICP1, 0x4d340011ULL, &rtt1) != CAM3AD_SPECTRA_OK) {
		cam3ad_spectra_exec_destroy(&exec);
		return -4;
	}

	cam3ad_csl_hw_backend_t hw_be;
	if (cam3ad_spectra_exec_make_csl_backend(&exec, &hw_be) != CAM3AD_SPECTRA_OK ||
	    cam3ad_csl_shim_set_hw_backend(csl, &hw_be) != CAM3AD_CSL_SUCCESS) {
		cam3ad_spectra_exec_destroy(&exec);
		return -5;
	}
	cam3ad_csl_shim_set_active(csl);
	cam3ad_csl_shim_clear_captures(csl);
	cam3ad_csl_shim_reset_hw_stats(csl);
	cam3ad_csl_shim_set_ipe_scratch_fallback(csl, ipe_scratch_fallback);

	struct m4_stock_switch_ctx sc;
	memset(&sc, 0, sizeof(sc));
	sc.elf = elf;
	sc.csl = csl;
	sc.ofehwl = ofehwl;
	sc.ipehwl = ipehwl;
	sc.hwliq = hwliq;
	if (m4_resolve_stock_binding(elf, &sc.base) != 0) {
		(void)cam3ad_csl_shim_set_hw_backend(csl, NULL);
		cam3ad_spectra_exec_destroy(&exec);
		return -6;
	}

	cam3ad_csl_shim_set_default_core(csl, CAM3AD_CSL_CORE_ICP1_OFE);
	if (cam3ad_ofehwl_init(ofehwl, elf, lib_dir, NULL) != 0 || ofehwl->hwl_ofe_obj == NULL) {
		(void)cam3ad_csl_shim_set_hw_backend(csl, NULL);
		cam3ad_spectra_exec_destroy(&exec);
		return -7;
	}
	cam3ad_csl_shim_set_active(csl);

	const uint32_t w = scene->width ? scene->width : 4096u;
	const uint32_t h = scene->height ? scene->height : 3072u;
	const uint32_t disp_fmt = (scene->ipe_out_format == CAM3AD_CAMX_FMT_NV21)
	    ? CAM3AD_CAMX_FMT_NV21 : CAM3AD_CAMX_FMT_NV12;
	const uint32_t ds4_w = (w / 4u) ? (w / 4u) : 64u, ds4_h = (h / 4u) ? (h / 4u) : 64u;
	const uint32_t ds16_w = (w / 16u) ? (w / 16u) : 16u, ds16_h = (h / 16u) ? (h / 16u) : 16u;
	const uint32_t ds64_w = (w / 64u) ? (w / 64u) : 4u, ds64_h = (h / 64u) ? (h / 64u) : 4u;

	cam3ad_camx_image_format_t fmts[6];
	cam3ad_csl_buffer_info_t csl_bufs[6];
	void *img_bufs[6];
	memset(fmts, 0, sizeof(fmts));
	memset(csl_bufs, 0, sizeof(csl_bufs));
	memset(img_bufs, 0, sizeof(img_bufs));

	int rc = 0;
	bool ofe_live = true;
	bool ipe_live = false;
	cam3ad_ofe_hwl_execute_in_t    *ofe_exec_in  = NULL;
	cam3ad_ofe_hwl_execute_out_t   *ofe_exec_out = NULL;
	cam3ad_m2_ofe_exec_scratch_t   *ofe_scratch  = NULL;
	cam3ad_ipe_hw_configure_in_t   *ipe_cfg_in   = NULL;
	cam3ad_ipe_hw_execute_in_t     *ipe_exec_in  = NULL;
	cam3ad_ipe_hw_execute_out_t    *ipe_exec_out = NULL;
	cam3ad_m2_ipe_substructs_t     *ipe_arena    = NULL;
	cam3ad_m2_ofe_to_ipe_handoff_t *handoff      = NULL;

	if (stock_init_image_format(&sc.base, &fmts[0], w, h, scene->raw_format) != 0 ||
	    stock_init_image_format(&sc.base, &fmts[1], w, h, CAM3AD_CAMX_FMT_UBWC_TP10) != 0 ||
	    stock_init_image_format(&sc.base, &fmts[2], ds4_w, ds4_h, CAM3AD_CAMX_FMT_PD10) != 0 ||
	    stock_init_image_format(&sc.base, &fmts[3], ds16_w, ds16_h, CAM3AD_CAMX_FMT_PD10) != 0 ||
	    stock_init_image_format(&sc.base, &fmts[4], ds64_w, ds64_h, CAM3AD_CAMX_FMT_PD10) != 0 ||
	    stock_init_image_format(&sc.base, &fmts[5], w, h, disp_fmt) != 0) {
		rc = -8;
		goto seq_cleanup;
	}

	static const char *const k_seq_names[6] = {
		"M4_Seq_RawIn", "M4_Seq_FullPyr", "M4_Seq_DS4Pyr",
		"M4_Seq_DS16Pyr", "M4_Seq_DS64Pyr", "M4_Seq_DispOut"
	};
	for (int i = 0; i < 6; i++) {
		size_t need = fmts[i].totalSize ? (size_t)fmts[i].totalSize : 65536u;
		if (cam3ad_csl_alloc(k_seq_names[i], &csl_bufs[i], need, 4096u, 0x0009u, NULL, 0u) != CAM3AD_CSL_SUCCESS ||
		    cam3ad_csl_shim_mark_buf_hw_owned(csl, csl_bufs[i].hBuffer, true) != CAM3AD_CSL_SUCCESS) {
			rc = -9;
			goto seq_cleanup;
		}
		img_bufs[i] = calloc(1u, CAM3AD_CAMX_IMAGE_BUFFER_BYTES);
		bool cfi_ok = false;
		if (img_bufs[i] == NULL ||
		    stock_import_image_buf(&sc.base, img_bufs[i], &fmts[i], &csl_bufs[i], &cfi_ok) != 0) {
			rc = -10;
			goto seq_cleanup;
		}
	}

	uint32_t raw_stride = fmts[0].rawStride ? fmts[0].rawStride : (((w * 5u / 4u) + 15u) & ~15u);
	uint32_t raw_need = raw_stride * h;
	uint32_t out_stride = (fmts[5].planes[0].stride >= w) ? fmts[5].planes[0].stride : w;
	uint32_t out_slice  = (fmts[5].planes[0].scanlines >= h) ? fmts[5].planes[0].scanlines : h;
	uint32_t out_need   = (uint32_t)((size_t)out_stride * (size_t)out_slice * 3u / 2u);
	if (out_need > csl_bufs[5].size) out_need = (uint32_t)csl_bufs[5].size;
	if (raw10_bytes < raw_need || nv12_cap < out_need) {
		rc = -11;
		goto seq_cleanup;
	}
	if (cam3ad_csl_shim_write_buf_hw(csl, csl_bufs[0].hBuffer, 0u, raw10_in, raw_need) != CAM3AD_CSL_SUCCESS) {
		rc = -12;
		goto seq_cleanup;
	}

	ofe_exec_in  = (cam3ad_ofe_hwl_execute_in_t *)calloc(1u, sizeof(*ofe_exec_in));
	ofe_exec_out = (cam3ad_ofe_hwl_execute_out_t *)calloc(1u, sizeof(*ofe_exec_out));
	ofe_scratch  = (cam3ad_m2_ofe_exec_scratch_t *)calloc(1u, sizeof(*ofe_scratch));
	ipe_cfg_in   = (cam3ad_ipe_hw_configure_in_t *)calloc(1u, sizeof(*ipe_cfg_in));
	ipe_exec_in  = (cam3ad_ipe_hw_execute_in_t *)calloc(1u, sizeof(*ipe_exec_in));
	ipe_exec_out = (cam3ad_ipe_hw_execute_out_t *)calloc(1u, sizeof(*ipe_exec_out));
	ipe_arena    = (cam3ad_m2_ipe_substructs_t *)calloc(1u, sizeof(*ipe_arena));
	handoff      = (cam3ad_m2_ofe_to_ipe_handoff_t *)calloc(1u, sizeof(*handoff));
	if (!ofe_exec_in || !ofe_exec_out || !ofe_scratch || !ipe_cfg_in ||
	    !ipe_exec_in || !ipe_exec_out || !ipe_arena || !handoff) {
		rc = -13;
		goto seq_cleanup;
	}

	cam3ad_chi_tuning_mode_param_t tmode;
	cam3ad_m2_init_tuning_mode_for_sensor(scene->sensor_id, &tmode);

	/* Phase 1: OFE */
	{
		cam3ad_ofe_sensor_mode_t smode;
		cam3ad_ofe_port_cfg_t in_p[1];
		cam3ad_ofe_out_port_cfg_t out_p[4];
		memset(&smode, 0, sizeof(smode));
		memset(in_p, 0, sizeof(in_p));
		memset(out_p, 0, sizeof(out_p));
		smode.sensorPixelFormat = cam3ad_m2_ofe_sensor_pixel_fmt_from_bayer(scene->bayer_order);
		smode.width = w;
		smode.height = h;
		smode.cropRight = w - 1u;
		smode.cropBottom = h - 1u;
		smode.rawBitWidth = 10u;
		in_p[0].portId = CAM3AD_OFE_IN_PORT_RAW;
		in_p[0].pImageFormat = &fmts[0];
		in_p[0].pImageBuffer = img_bufs[0];
		in_p[0].isEnabled = 1u;
		for (int p = 0; p < 4; p++) {
			out_p[p].portId = CAM3AD_OFE_OUT_PORT_VIDEO_FULL + (uint32_t)p;
			out_p[p].pImageFormat = &fmts[1 + p];
			out_p[p].ppImageBuffer = &img_bufs[1 + p];
			out_p[p].numBuffers = 1u;
			out_p[p].isEnabled = 1u;
		}
		cam3ad_ofe_finalize_profile_in_t fin;
		cam3ad_ofe_setup_device_res_in_t s0, s1;
		uint32_t dev_idx = 0u;
		bool s1_ok = false;
		if (cam3ad_m2_build_ofe_finalize_in(scene, in_p, 1u, out_p, 4u, &smode, &fin) != 0 ||
		    stock_ofe_finalize_tramp(ofehwl->hwl_ofe_obj, &fin) != 0) {
			rc = -20;
		} else {
			(void)cam3ad_m2_build_ofe_setup_in(&dev_idx, 1, 2u, 0u, &s0);
			if (stock_ofe_setup_tramp(ofehwl->hwl_ofe_obj, &s0) != 0) {
				rc = -21;
			} else {
				(void)cam3ad_m2_build_ofe_setup_in(&dev_idx, 1, 2u, 1u, &s1);
				s1.hDeviceOut = s0.hDeviceOut;
				if (stock_ofe_setup_tramp(ofehwl->hwl_ofe_obj, &s1) != 0) {
					rc = -22;
				} else {
					s1_ok = true;
				}
			}
		}
		if (rc == 0) {
			static const int32_t k_f[4] = { 1, 2, 3, 4 };
			cam3ad_ofe_exec_port_t e_in[1];
			cam3ad_ofe_exec_out_port_t e_out[4];
			memset(e_in, 0, sizeof(e_in));
			memset(e_out, 0, sizeof(e_out));
			e_in[0].portId = CAM3AD_OFE_IN_PORT_RAW;
			e_in[0].pImageBuffer = img_bufs[0];
			for (int p = 0; p < 4; p++) {
				e_out[p].portId = CAM3AD_OFE_OUT_PORT_VIDEO_FULL + (uint32_t)p;
				e_out[p].ppImageBuffer = &img_bufs[1 + p];
				e_out[p].pFence = &k_f[p];
				e_out[p].numBuffers = 1u;
			}
			cam3ad_m2_scene_cfg_t fscene = *scene;
			fscene.request_id = 1ULL;
			if (cam3ad_m2_build_ofe_execute_in(&fscene, &tmode, tdm, &smode, &fmts[0],
			    e_in, 1u, e_out, 4u, ofe_scratch, ofe_exec_in) != 0 ||
			    cam3ad_m2_init_ofe_execute_out(ofe_scratch, ofe_exec_out) != 0 ||
			    stock_ofe_exec_tramp(ofehwl->hwl_ofe_obj, ofe_exec_in, ofe_exec_out) != 0) {
				rc = -23;
			} else {
				cam3ad_m2_extract_ofe_handoff(ofe_exec_out, handoff);
			}
			cam3ad_ofe_req_done_in_t dn = { fscene.request_id, (rc != 0) ? 1u : 0u, 0u };
			(void)stock_ofe_req_done_tramp(ofehwl->hwl_ofe_obj, &dn);
		}
		if (s1_ok) {
			(void)stock_ofe_release_tramp(ofehwl->hwl_ofe_obj);
		}
	}
	cam3ad_csl_hw_exec_stats_t ofe_hw, ipe_hw;
	memset(&ofe_hw, 0, sizeof(ofe_hw));
	memset(&ipe_hw, 0, sizeof(ipe_hw));
	(void)cam3ad_csl_shim_get_hw_stats(csl, CAM3AD_CSL_CORE_ICP1_OFE, &ofe_hw);
	res->ofe_rtt_us = ofe_hw.frm_rtt_us;
	res->ofe_err = ofe_hw.frm_err_type;
	res->smmu_fsr |= ofe_hw.frm_smmu_fsr;
	res->pfault_info |= ofe_hw.frm_pfault_info;
	if (rc != 0 || ofe_hw.frm_err_type != 0u || ofe_hw.frm_pfault_info != 0u ||
	    (ofe_hw.frm_smmu_fsr & CAM3AD_CSL_SMMU_FAULT_MASK) != 0u) {
		if (rc == 0) rc = -24;
		goto seq_cleanup;
	}

	/* Phase switch: destroy OFE, init IPE680 */
	cam3ad_csl_shim_set_default_core(csl, CAM3AD_CSL_CORE_ICP0_IPE);
	void *ipe_drv = NULL;
	if (m4_stock_on_ofe_to_ipe_switch(&sc, &ipe_drv) != 0 || ipe_drv == NULL) {
		ofe_live = false;
		rc = -29;
		goto seq_cleanup;
	}
	ofe_live = false;
	ipe_live = true;

	/* Phase 2: IPE680 */
	{
		cam3ad_ipe_port_cfg_t in_p[4], out_p[1];
		memset(in_p, 0, sizeof(in_p));
		memset(out_p, 0, sizeof(out_p));
		for (int p = 0; p < 4; p++) {
			in_p[p].portId = CAM3AD_IPE_IN_PORT_FULL + (uint32_t)p;
			in_p[p].pImageFormat = &fmts[1 + p];
		}
		out_p[0].portId = CAM3AD_IPE_OUT_PORT_DISPLAY;
		out_p[0].pImageFormat = &fmts[5];
		cam3ad_ipe_libcxx_hash_table_t set0, set1;
		cam3ad_ipe_hw_configure_out_pair_t pair;
		cam3ad_ipe_hw_configure_out_t cfg_out;
		memset(&set0, 0, sizeof(set0));
		memset(&set1, 0, sizeof(set1));
		memset(&pair, 0, sizeof(pair));
		memset(&cfg_out, 0, sizeof(cfg_out));
		set0.max_load_factor = 1.0f;
		set1.max_load_factor = 1.0f;
		pair.pOut0 = &set0;
		pair.pOut1 = &set1;
		cfg_out.pOutPair = &pair;

		bool ipe_act = false;
		if (cam3ad_m2_build_ipe_configure_in(scene, in_p, 4u, out_p, 1u,
		    0, 1, "IPE680_TITAN980", ipe_cfg_in) != 0 ||
		    stock_ipe_config_io_tramp(ipe_drv, ipe_cfg_in, &cfg_out) != 0) {
			rc = -30;
		} else if (stock_ipe_activate_tramp(ipe_drv) != 0) {
			rc = -31;
		} else {
			ipe_act = true;
			cam3ad_ipe_exec_port_entry_t e_in[4];
			cam3ad_ipe_exec_out_port_entry_t e_out[1];
			memset(e_in, 0, sizeof(e_in));
			memset(e_out, 0, sizeof(e_out));
			for (int p = 0; p < 4; p++) {
				e_in[p].portId = CAM3AD_IPE_IN_PORT_FULL + (uint32_t)p;
				e_in[p].pImageBuffer = img_bufs[1 + p];
				e_in[p].fence = 1 + p;
				e_in[p].isValid = 1u;
			}
			e_out[0].portId = CAM3AD_IPE_OUT_PORT_DISPLAY;
			e_out[0].ppImageBuffer = &img_bufs[5];
			e_out[0].numBuffers = 1u;
			e_out[0].fence = 10;
			e_out[0].isValid = 1u;

			cam3ad_m2_scene_cfg_t fscene = *scene;
			fscene.request_id = 100ULL;
			cam3ad_chi_tuning_mode_param_t ipe_tmode;
			cam3ad_m2_init_ipe_tuning_mode(&fscene, &ipe_tmode);
			if (cam3ad_m2_build_ipe_execute_in(&fscene, &ipe_tmode, tdm, e_in, 4u, e_out, 1u,
			    ipe_arena, ipe_exec_in) != 0) {
				rc = -32;
			} else {
				cam3ad_m2_apply_ofe_handoff_to_ipe(handoff, ipe_arena);
				memset(ipe_exec_out, 0, sizeof(*ipe_exec_out));
				if (stock_ipe_process_req_tramp(ipe_drv, ipe_exec_in, ipe_exec_out) != 0) {
					rc = -33;
				}
				(void)stock_ipe_req_done_tramp(ipe_drv,
				    ipe_arena->frame_proc.requestIdHead,
				    ipe_arena->frame_proc.requestIdCmd);
			}
		}
		if (ipe_act) {
			(void)stock_ipe_deactivate_tramp(ipe_drv);
		}
	}
	(void)cam3ad_csl_shim_get_hw_stats(csl, CAM3AD_CSL_CORE_ICP0_IPE, &ipe_hw);
	res->ipe_rtt_us = ipe_hw.frm_rtt_us;
	res->ipe_err = ipe_hw.frm_err_type;
	res->smmu_fsr |= ipe_hw.frm_smmu_fsr;
	res->pfault_info |= ipe_hw.frm_pfault_info;
	if (rc == 0 && (ipe_hw.frm_err_type != 0u || ipe_hw.frm_pfault_info != 0u ||
	    (ipe_hw.frm_smmu_fsr & CAM3AD_CSL_SMMU_FAULT_MASK) != 0u)) {
		rc = -34;
	}
	if (rc == 0) {
		if (cam3ad_csl_shim_read_buf_hw(csl, csl_bufs[5].hBuffer, 0u, nv12_out, out_need) != CAM3AD_CSL_SUCCESS) {
			rc = -35;
		} else {
			res->out_width = w;
			res->out_height = h;
			res->out_stride = out_stride;
			res->out_slice_height = out_slice;
			res->out_bytes = out_need;
			res->out_format = disp_fmt;
		}
	}

seq_cleanup:
	free(handoff);
	free(ipe_arena);
	free(ipe_exec_out);
	free(ipe_exec_in);
	free(ipe_cfg_in);
	free(ofe_scratch);
	free(ofe_exec_out);
	free(ofe_exec_in);
	for (int i = 5; i >= 0; i--) {
		if (img_bufs[i] != NULL) {
			stock_destroy_image_buf(&sc.base, img_bufs[i]);
			free(img_bufs[i]);
		}
		if (csl_bufs[i].hBuffer > 0) {
			(void)cam3ad_csl_release_buffer(csl_bufs[i].hBuffer);
		}
	}
	if (ipe_live) {
		cam3ad_ipehwl_destroy(ipehwl);
	}
	if (ofe_live) {
		cam3ad_ofehwl_destroy(ofehwl);
	}
	cam3ad_csl_shim_clear_captures(csl);
	(void)cam3ad_csl_shim_set_hw_backend(csl, NULL);
	cam3ad_spectra_exec_destroy(&exec);

	const uint64_t t1 = m4_mono_us();
	res->used_scene = *scene;
	res->warm_reused = false;
	res->total_us = (t1 >= t0) ? (uint32_t)(t1 - t0) : 0u;
	res->live_csl_bufs = cam3ad_csl_shim_live_buf_count(csl);
	res->live_hw_bufs = exec.live_bufs;
	res->rss_kb = cam3ad_m4_get_rss_kb();
	res->rc = rc;
	res->ok = (rc == 0);
	return rc;
}

int
cam3ad_m4_live_render_still(cam3ad_m4_live_runtime_t *rt, bionic_elf_ctx_t *elf,
    cam3ad_csl_shim_ctx_t *csl, cam3ad_ofehwl_ctx_t *ofehwl, cam3ad_ipehwl_ctx_t *ipehwl,
    cam3ad_hwliq_ctx_t *hwliq, void *tdm, const char *lib_dir,
    const cam3ad_m4_shot_params_t *params, const cam3ad_m4_live_3a_t *live_3a,
    const uint8_t *raw10_in, uint32_t raw10_bytes,
    uint8_t *nv12_out, uint32_t nv12_cap, bool verbose_camx_log,
    bool force_sequential, cam3ad_m4_shot_result_t *res_out)
{
	cam3ad_m4_shot_result_t local_res;
	cam3ad_m4_shot_result_t *res = (res_out != NULL) ? res_out : &local_res;
	memset(res, 0, sizeof(*res));

	if (rt == NULL || elf == NULL || csl == NULL || ofehwl == NULL ||
	    ipehwl == NULL || hwliq == NULL || raw10_in == NULL || nv12_out == NULL) {
		res->rc = -1;
		return -1;
	}

	bionic_shims_set_camx_log(verbose_camx_log ? 1 : 0);

	cam3ad_m2_scene_cfg_t scene;
	cam3ad_m4_build_live_scene(params, live_3a, &scene);

	bool want_seq = force_sequential;
	const char *env_seq = getenv("CAM3AD_M4_SEQUENTIAL");
	if (env_seq != NULL && strcmp(env_seq, "1") == 0) {
		want_seq = true;
	}

	if (!want_seq) {
		if (rt->active && rt->sess.open &&
		    (rt->sess.width != scene.width || rt->sess.height != scene.height ||
		     rt->sess.out_format != scene.ipe_out_format ||
		     rt->sess.bayer_order != (scene.bayer_order & 3u))) {
			cam3ad_m4_live_shutdown(rt, csl, ofehwl, ipehwl, NULL, NULL);
		}
		if (!rt->active) {
			if (cam3ad_spectra_exec_init(&rt->exec, NULL, NULL) != CAM3AD_SPECTRA_OK) {
				res->rc = -2;
				return -2;
			}
			struct spectra_device_info dinfo;
			memset(&dinfo, 0, sizeof(dinfo));
			if (cam3ad_spectra_exec_get_info(&rt->exec, &dinfo) == CAM3AD_SPECTRA_OK &&
			    (dinfo.active_handles[0] > 0u || dinfo.active_handles[1] > 0u)) {
				rt->exec.shutdown_on_destroy = false;
				cam3ad_spectra_exec_destroy(&rt->exec);
				res->rc = -3;
				return -3;
			}
			rt->exec.shutdown_on_destroy = true;
			rt->spectra_open = true;

			uint32_t rtt0 = 0u, rtt1 = 0u;
			if (cam3ad_spectra_exec_boot(&rt->exec, SPECTRA_CORE_MASK_ALL) != CAM3AD_SPECTRA_OK ||
			    cam3ad_spectra_exec_ping(&rt->exec, SPECTRA_CORE_ICP0, 0x4d340020ULL, &rtt0) != CAM3AD_SPECTRA_OK ||
			    cam3ad_spectra_exec_ping(&rt->exec, SPECTRA_CORE_ICP1, 0x4d340021ULL, &rtt1) != CAM3AD_SPECTRA_OK) {
				cam3ad_m4_live_shutdown(rt, csl, ofehwl, ipehwl, NULL, NULL);
				res->rc = -4;
				return -4;
			}

			cam3ad_csl_hw_backend_t hw_be;
			if (cam3ad_spectra_exec_make_csl_backend(&rt->exec, &hw_be) != CAM3AD_SPECTRA_OK ||
			    cam3ad_csl_shim_set_hw_backend(csl, &hw_be) != CAM3AD_CSL_SUCCESS) {
				cam3ad_m4_live_shutdown(rt, csl, ofehwl, ipehwl, NULL, NULL);
				res->rc = -5;
				return -5;
			}
			cam3ad_csl_shim_set_active(csl);
			cam3ad_csl_shim_set_ipe_scratch_fallback(csl, rt->ipe_scratch_fallback);

			struct m4_stock_switch_ctx *sc =
			    (struct m4_stock_switch_ctx *)calloc(1u, sizeof(*sc));
			if (sc == NULL) {
				cam3ad_m4_live_shutdown(rt, csl, ofehwl, ipehwl, NULL, NULL);
				res->rc = -6;
				return -6;
			}
			rt->binding_storage = sc;
			sc->elf = elf;
			sc->csl = csl;
			sc->ofehwl = ofehwl;
			sc->ipehwl = ipehwl;
			sc->hwliq = hwliq;
			if (m4_resolve_stock_binding(elf, &sc->base) != 0) {
				cam3ad_m4_live_shutdown(rt, csl, ofehwl, ipehwl, NULL, NULL);
				res->rc = -7;
				return -7;
			}

			/* Bring up both Stock OFE (icp1) & IPE680 (icp0) once for zero-churn warm shots */
			cam3ad_csl_shim_set_default_core(csl, CAM3AD_CSL_CORE_ICP1_OFE);
			int rc_ofe = cam3ad_ofehwl_init(ofehwl, elf, lib_dir, NULL);
			cam3ad_csl_shim_set_active(csl);
			cam3ad_csl_shim_set_default_core(csl, CAM3AD_CSL_CORE_ICP0_IPE);
			int rc_ipe = (rc_ofe == 0 && ofehwl->hwl_ofe_obj != NULL)
			    ? cam3ad_ipehwl_init(ipehwl, elf, hwliq, csl, NULL) : -1;
			cam3ad_csl_shim_set_active(csl);
			rt->hwl_inited = true;

			int rc_sess = -1;
			if (rc_ofe == 0 && ofehwl->hwl_ofe_obj != NULL &&
			    rc_ipe == 0 && ipehwl->hwl_driver_handle != NULL) {
				cam3ad_m2_hwl_ops_t ops;
				memset(&ops, 0, sizeof(ops));
				ops.user_ctx          = &sc->base;
				ops.init_image_format = stock_init_image_format;
				ops.import_image_buf  = stock_import_image_buf;
				ops.destroy_image_buf = stock_destroy_image_buf;
				ops.ofe_obj           = ofehwl->hwl_ofe_obj;
				ops.ofe_finalize      = stock_ofe_finalize_tramp;
				ops.ofe_setup_dev     = stock_ofe_setup_tramp;
				ops.ofe_execute       = stock_ofe_exec_tramp;
				ops.ofe_req_done      = stock_ofe_req_done_tramp;
				ops.ofe_release_dev   = stock_ofe_release_tramp;
				ops.ipe_driver        = ipehwl;
				ops.ipe_config_io     = stock_ipe_config_io_tramp;
				ops.ipe_activate      = stock_ipe_activate_tramp;
				ops.ipe_process_req   = stock_ipe_process_req_tramp;
				ops.ipe_req_done      = stock_ipe_req_done_tramp;
				ops.ipe_deactivate    = stock_ipe_deactivate_tramp;
				rc_sess = cam3ad_m4_session_open_ex(&rt->sess, csl, &ops,
				    scene.width, scene.height, scene.ipe_out_format, scene.bayer_order);
			}
			if (rc_sess != 0) {
				fprintf(stderr,
				    "[cam3ad_m4] warm dual-ICP open failed (ofe=%d ipe=%d sess=%d); falling back to sequential\n",
				    rc_ofe, rc_ipe, rc_sess);
				fflush(stderr);
				cam3ad_m4_live_shutdown(rt, csl, ofehwl, ipehwl, NULL, NULL);
				want_seq = true;
			} else {
				rt->active = true;
				fprintf(stderr,
				    "[cam3ad_m4] warm dual-ICP session OPEN (%ux%u fmt=0x%x hw_bufs=%u csl_bufs=%u rss_kb=%u)\n",
				    rt->sess.width, rt->sess.height, rt->sess.out_format,
				    rt->exec.live_bufs, cam3ad_csl_shim_live_buf_count(csl),
				    cam3ad_m4_get_rss_kb());
				fflush(stderr);
			}
		}
	}

	if (want_seq) {
		if (rt->active) {
			cam3ad_m4_live_shutdown(rt, csl, ofehwl, ipehwl, NULL, NULL);
		}
		int sq_rc = m4_live_render_still_sequential(elf, csl, ofehwl, ipehwl, hwliq,
		    tdm, lib_dir, rt->ipe_scratch_fallback, &scene,
		    raw10_in, raw10_bytes, nv12_out, nv12_cap, res);
		if (sq_rc == 0 && res->ok) {
			rt->shots_served++;
			res->shot_seq = rt->shots_served;
		}
		return sq_rc;
	}

	const bool was_warm = (rt->shots_served > 0u);
	int rc = cam3ad_m4_session_render_frame(&rt->sess, &scene, tdm,
	    raw10_in, raw10_bytes, nv12_out, nv12_cap, res);
	res->warm_reused = was_warm;
	res->live_hw_bufs = rt->exec.live_bufs;
	if (rc != 0 || !res->ok) {
		fprintf(stderr,
		    "[cam3ad_m4] ERROR: warm render failed rc=%d err=%#x/%#x pf=%#x; tearing down cleanly\n",
		    rc, res->ofe_err, res->ipe_err, res->pfault_info);
		fflush(stderr);
		cam3ad_m4_live_shutdown(rt, csl, ofehwl, ipehwl, NULL, NULL);
		return (rc != 0) ? rc : -40;
	}
	rt->shots_served++;
	return 0;
}

int
cam3ad_m4_hw_exec(bionic_elf_ctx_t *elf, cam3ad_csl_shim_ctx_t *csl,
    cam3ad_ofehwl_ctx_t *ofehwl, cam3ad_ipehwl_ctx_t *ipehwl, cam3ad_hwliq_ctx_t *hwliq,
    void *tdm, const char *lib_dir, const cam3ad_m4_hw_cfg_t *cfg,
    cam3ad_m4_hw_result_t *res_out)
{
	cam3ad_m4_hw_result_t local_res;
	cam3ad_m4_hw_result_t *res = (res_out != NULL) ? res_out : &local_res;
	memset(res, 0, sizeof(*res));

	if (elf == NULL || csl == NULL || ofehwl == NULL || ipehwl == NULL ||
	    hwliq == NULL || cfg == NULL) {
		fprintf(stderr, "CAM3AD_M4_HW_EXEC_FAIL invalid_args\n");
		return -1;
	}

	cam3ad_m2_scene_cfg_t scene;
	if (cfg->has_custom_scene) {
		scene = cfg->custom_scene;
	} else if (cam3ad_m2_ref_mfsr_enabled()) {
		cam3ad_m2_scene_slotb_seq185(&scene);
	} else if (cam3ad_m2_ref_3a_enabled()) {
		cam3ad_m2_scene_slotb_seq69(&scene);
	} else {
		cam3ad_m2_scene_default(&scene);
	}
	if (cfg->out_format == CAM3AD_CAMX_FMT_NV12 || cfg->out_format == CAM3AD_CAMX_FMT_NV21) {
		scene.ipe_out_format = cfg->out_format;
	}
	cam3ad_ofe_eeprom_lsc_t hw_lsc;
	memset(&hw_lsc, 0, sizeof(hw_lsc));
	if (scene.p_eeprom_lsc == NULL) {
		const char *lsc_src = "none";
		int lsc_rc = cam3ad_m2_acquire_eeprom_lsc(scene.sensor_id, cfg->eeprom_lsc_path,
		    CAM3AD_OV50E40_EEPROM_LSC_CACHE_PATH, &hw_lsc, &lsc_src);
		if (lsc_rc == 0 && hw_lsc.valid != 0u) {
			scene.p_eeprom_lsc    = &hw_lsc;
			scene.eeprom_lsc_hash = hw_lsc.hash;
			fprintf(stderr,
			    "[cam3ad_m4] OV50E40 EEPROM LSC17x13 active src=%s hash=0x%016llx "
			    "ctr=[%.0f,%.0f,%.0f,%.0f] tl=[%.0f,%.0f,%.0f,%.0f]\n",
			    lsc_src, (unsigned long long)hw_lsc.hash,
			    hw_lsc.r[110], hw_lsc.gr[110], hw_lsc.gb[110], hw_lsc.b[110],
			    hw_lsc.r[0], hw_lsc.gr[0], hw_lsc.gb[0], hw_lsc.b[0]);
		} else {
			fprintf(stderr, "[cam3ad_m4] OV50E40 EEPROM LSC17x13 inactive src=%s rc=%d\n",
			    lsc_src, lsc_rc);
		}
		fflush(stderr);
	}

	/* M4 Phase 2 burst stress path: --m4-repeat N (2..20) via persistent warm dual-ICP runtime */
	if (cfg->repeat_shots >= 2u) {
		const uint32_t w = scene.width ? scene.width : 4096u;
		const uint32_t h = scene.height ? scene.height : 3072u;
		const uint32_t raw_stride = ((w * 5u / 4u) + 15u) & ~15u;
		const uint32_t raw_bytes  = raw_stride * h;
		const uint32_t nv12_cap   = w * h * 3u / 2u + 65536u;
		uint8_t *raw_buf  = (uint8_t *)malloc(raw_bytes);
		uint8_t *nv12_buf = (uint8_t *)malloc(nv12_cap);
		if (raw_buf == NULL || nv12_buf == NULL) {
			free(raw_buf);
			free(nv12_buf);
			fprintf(stderr, "CAM3AD_M4_HW_EXEC_FAIL repeat_oom\n");
			return -2;
		}
		if (cfg->raw10_path != NULL && cfg->raw10_path[0] != '\0') {
			FILE *rf = fopen(cfg->raw10_path, "rb");
			size_t got = (rf != NULL) ? fread(raw_buf, 1u, raw_bytes, rf) : 0u;
			if (rf != NULL) fclose(rf);
			if (got < raw_bytes) {
				free(raw_buf);
				free(nv12_buf);
				fprintf(stderr, "CAM3AD_M4_HW_EXEC_FAIL repeat_raw_read\n");
				return -3;
			}
		} else {
			(void)cam3ad_m4_generate_synthetic_raw10(raw_buf, w, h, raw_stride);
		}

		cam3ad_m4_live_runtime_t rt;
		memset(&rt, 0, sizeof(rt));
		rt.ipe_scratch_fallback = cfg->ipe_scratch_fallback;

		cam3ad_m4_shot_params_t sp;
		memset(&sp, 0, sizeof(sp));
		sp.width = w;
		sp.height = h;
		sp.stride = raw_stride;
		sp.out_format = scene.ipe_out_format;
		sp.sensor_id = scene.sensor_id;
		sp.bayer_order = scene.bayer_order;
		sp.is_isz_2x = scene.is_isz_2x;
		sp.exp_time_ns = scene.exp_time_ns;
		sp.sensor_gain = scene.gain;
		sp.digital_gain = scene.digital_gain;
		sp.bls_digital_gain = scene.bls_digital_gain;
		sp.drc_gain = scene.drc_gain;
		sp.wb_r = scene.awb_gain_r;
		sp.wb_g = scene.awb_gain_g;
		sp.wb_b = scene.awb_gain_b;
		sp.lux_index = scene.lux_index;
		sp.cct = scene.cct;
		sp.flash_on = scene.flash_on;
		sp.led_sensitivity = scene.led_sensitivity;
		sp.led_idx = scene.led_idx;
		sp.p_eeprom_lsc = scene.p_eeprom_lsc;
		sp.eeprom_lsc_hash = scene.eeprom_lsc_hash;
		sp.ipe_feature2 = scene.ipe_feature2;
		sp.ipe_edge_mode = scene.ipe_edge_mode;

		cam3ad_ofe_tintless_stats_t *repeat_tl = NULL;
		if (!sp.is_isz_2x) {
			const char *tl_env = getenv("CAM3AD_M4_TINTLESS");
			if (tl_env == NULL || tl_env[0] != '0') {
				repeat_tl = (cam3ad_ofe_tintless_stats_t *)calloc(1u, sizeof(*repeat_tl));
				if (repeat_tl != NULL) {
					uint32_t tl_bl = 64u;
					if (scene.has_dynamic_black_level) {
						float bl_avg = 0.25f * (scene.dynamic_black_level[0] + scene.dynamic_black_level[1] +
						    scene.dynamic_black_level[2] + scene.dynamic_black_level[3]);
						if (isfinite(bl_avg) && bl_avg >= 0.0f && bl_avg <= 255.0f) {
							tl_bl = (uint32_t)(bl_avg + 0.5f);
						}
					}
					uint64_t tl_h = cam3ad_m2_extract_tintless_stats_from_raw10(
					    raw_buf, w, h, raw_stride, sp.bayer_order, tl_bl,
					    CAM3AD_OFE_TINTLESS_SAT_LIMIT_14B, repeat_tl);
					if (tl_h != 0ULL) {
						sp.p_tintless_stats = repeat_tl;
						sp.tintless_hash    = tl_h;
					}
				}
			}
		}

		cam3ad_m4_live_3a_t l3a;
		memset(&l3a, 0, sizeof(l3a));
		l3a.valid = true;
		l3a.exp_time_ns = scene.exp_time_ns;
		l3a.gain = scene.gain;
		l3a.digital_gain = scene.digital_gain;
		l3a.sensitivity = scene.sensitivity;
		l3a.lux_index = scene.lux_index;
		l3a.prev_lux_index = scene.prev_lux_index;
		l3a.adrc_gain = scene.drc_gain;
		l3a.dark_boost = scene.ofe_drc_gain_dark;
		l3a.cct = scene.cct;
		l3a.wb_r = scene.awb_gain_r;
		l3a.wb_g = scene.awb_gain_g;
		l3a.wb_b = scene.awb_gain_b;

		uint32_t ok_shots = 0u, warm_hits = 0u, ofe_replays = 0u;
		uint32_t first_hw_bufs = 0u, last_hw_bufs = 0u;
		uint32_t min_rss_kb = 0xffffffffu, max_rss_kb = 0u;
		cam3ad_m4_shot_result_t last_sr;
		memset(&last_sr, 0, sizeof(last_sr));
		int first_err = 0;

		for (uint32_t s = 0u; s < cfg->repeat_shots; s++) {
			sp.frame_id = 1ULL + (uint64_t)s;
			cam3ad_m4_shot_result_t sr;
			int s_rc = cam3ad_m4_live_render_still(&rt, elf, csl, ofehwl, ipehwl, hwliq,
			    tdm, lib_dir, &sp, &l3a, raw_buf, raw_bytes, nv12_buf, nv12_cap,
			    false, cfg->force_sequential, &sr);
			uint32_t ofe_cpu_us = (sr.ofe_total_us > sr.ofe_rtt_us + sr.ofe_sync_us)
			    ? (sr.ofe_total_us - sr.ofe_rtt_us - sr.ofe_sync_us) : 0u;
			uint32_t ipe_cpu_us = (sr.ipe_total_us > sr.ipe_rtt_us + sr.ipe_sync_us)
			    ? (sr.ipe_total_us - sr.ipe_rtt_us - sr.ipe_sync_us) : 0u;
			fprintf(stderr,
			    "[cam3ad_m4] repeat shot=%u/%u rc=%d warm=%d ofe_ms=%.2f ipe_ms=%.2f tot_ms=%.2f "
			    "(wr=%.1f ofe_cpu=%.1f[pre=%.1f/post=%.1f/dn=%.1f/io=%.1f/r=%d/ft=%d/rep=%d]/sync=%.1f[%.1fMB] "
			    "ipe_cpu=%.1f/sync=%.1f[%.1fMB] rd=%.1f) "
			    "hw_bufs=%u csl_bufs=%u rss_kb=%u err=%#x/%#x pf=%#x\n",
			    s + 1u, cfg->repeat_shots, s_rc, sr.warm_reused ? 1 : 0,
			    (double)sr.ofe_rtt_us / 1000.0, (double)sr.ipe_rtt_us / 1000.0,
			    (double)sr.total_us / 1000.0,
			    (double)sr.raw_write_us / 1000.0,
			    (double)ofe_cpu_us / 1000.0,
			    (double)sr.ofe_pre_submit_us / 1000.0,
			    (double)sr.ofe_post_submit_us / 1000.0,
			    (double)sr.ofe_done_us / 1000.0,
			    (double)sr.ofe_ioctl_wall_us / 1000.0,
			    sr.ofe_reconfig ? 1 : 0, sr.ofe_force_tuning ? 1 : 0,
			    sr.ofe_replay_hit ? 1 : 0,
			    (double)sr.ofe_sync_us / 1000.0,
			    (double)sr.ofe_sync_bytes / (1024.0 * 1024.0),
			    (double)ipe_cpu_us / 1000.0, (double)sr.ipe_sync_us / 1000.0,
			    (double)sr.ipe_sync_bytes / (1024.0 * 1024.0),
			    (double)sr.nv12_read_us / 1000.0,
			    sr.live_hw_bufs, sr.live_csl_bufs, sr.rss_kb,
			    sr.ofe_err, sr.ipe_err, sr.pfault_info);
			fflush(stderr);
			if (s_rc == 0 && sr.ok) {
				ok_shots++;
				if (sr.warm_reused) warm_hits++;
				if (sr.ofe_replay_hit) ofe_replays++;
				if (s == 0u) first_hw_bufs = sr.live_hw_bufs;
				last_hw_bufs = sr.live_hw_bufs;
				if (sr.rss_kb > 0u && sr.rss_kb < min_rss_kb) min_rss_kb = sr.rss_kb;
				if (sr.rss_kb > max_rss_kb) max_rss_kb = sr.rss_kb;
				last_sr = sr;
			} else if (first_err == 0) {
				first_err = (s_rc != 0) ? s_rc : -41;
			}
		}

		uint32_t served = 0u, post_hw_bufs = 0u;
		cam3ad_m4_live_shutdown(&rt, csl, ofehwl, ipehwl, &served, &post_hw_bufs);
		uint32_t post_csl_bufs = cam3ad_csl_shim_live_buf_count(csl);
		uint32_t post_rss_kb = cam3ad_m4_get_rss_kb();
		if (min_rss_kb == 0xffffffffu) min_rss_kb = post_rss_kb;

		res->raw_bytes = raw_bytes;
		res->out_format = last_sr.out_format ? last_sr.out_format : scene.ipe_out_format;
		res->out_bytes = last_sr.out_bytes;
		if (ok_shots > 0u && last_sr.out_bytes > 0u) {
			(void)cam3ad_m4_analyze_nv12(nv12_buf, last_sr.out_bytes,
			    w, h, last_sr.out_stride, last_sr.out_slice_height, &res->nv12);
			if (cfg->out_nv12_path != NULL && cfg->out_nv12_path[0] != '\0') {
				FILE *of = fopen(cfg->out_nv12_path, "wb");
				if (of != NULL) {
					size_t wn = fwrite(nv12_buf, 1u, last_sr.out_bytes, of);
					int cl = fclose(of);
					res->out_written = (wn == last_sr.out_bytes && cl == 0);
				}
			}
		}
		free(repeat_tl);
		free(nv12_buf);
		free(raw_buf);

		bool pass = (ok_shots == cfg->repeat_shots && first_err == 0 &&
		    post_hw_bufs == 0u && post_csl_bufs == 0u &&
		    first_hw_bufs == last_hw_bufs &&
		    res->nv12.valid && res->nv12.y_nonzero_pct > 0.0);
		res->ok = pass;
		res->rc = pass ? 0 : (first_err != 0 ? first_err : -42);
		printf(
		    "%s repeat=%u/%u warm_hits=%u ofe_replays=%u fmt=%s(0x%x) hw_bufs(s1=%u,sN=%u,post=%u) "
		    "csl_post=%u rss_kb(min=%u,max=%u,post=%u) last_ms(ofe=%.2f,ipe=%.2f,tot=%.2f) "
		    "y(mean=%.2f,nz=%.1f%%) uv(u=%.1f,v=%.1f) out_written=%d\n",
		    pass ? "CAM3AD_M4_HW_EXEC_PASS" : "CAM3AD_M4_HW_EXEC_FAIL",
		    ok_shots, cfg->repeat_shots, warm_hits, ofe_replays,
		    (res->out_format == CAM3AD_CAMX_FMT_NV12) ? "nv12" : "nv21", res->out_format,
		    first_hw_bufs, last_hw_bufs, post_hw_bufs, post_csl_bufs,
		    min_rss_kb, max_rss_kb, post_rss_kb,
		    (double)last_sr.ofe_rtt_us / 1000.0, (double)last_sr.ipe_rtt_us / 1000.0,
		    (double)last_sr.total_us / 1000.0,
		    res->nv12.y_mean, res->nv12.y_nonzero_pct,
		    res->nv12.u_mean, res->nv12.v_mean, res->out_written ? 1 : 0);
		fflush(stdout);
		return pass ? 0 : res->rc;
	}

	bionic_shims_set_camx_log(1);
	cam3ad_csl_shim_set_active(csl);

	/* 1. Open, check busy, boot & ping real /dev/redwood-spectra dual-ICP (icp0 IPE680 + icp1 OFE) */
	cam3ad_spectra_exec_ctx_t exec;
	int rc_open = cam3ad_spectra_exec_init(&exec, NULL, NULL);
	if (rc_open != CAM3AD_SPECTRA_OK) {
		fprintf(stderr, "CAM3AD_M4_HW_EXEC_FAIL open_spectra rc=%d errno=%d\n", rc_open, errno);
		return -2;
	}
	struct spectra_device_info dinfo;
	memset(&dinfo, 0, sizeof(dinfo));
	if (cam3ad_spectra_exec_get_info(&exec, &dinfo) == CAM3AD_SPECTRA_OK &&
	    (dinfo.active_handles[0] > 0u || dinfo.active_handles[1] > 0u)) {
		exec.shutdown_on_destroy = false;
		cam3ad_spectra_exec_destroy(&exec);
		fprintf(stderr, "CAM3AD_M4_HW_EXEC_FAIL spectra_busy handles=%u/%u\n",
		    dinfo.active_handles[0], dinfo.active_handles[1]);
		return -3;
	}
	exec.shutdown_on_destroy = true;

	uint32_t rtt0 = 0u, rtt1 = 0u;
	if (cam3ad_spectra_exec_boot(&exec, SPECTRA_CORE_MASK_ALL) != CAM3AD_SPECTRA_OK ||
	    cam3ad_spectra_exec_ping(&exec, SPECTRA_CORE_ICP0, 0x4d340000ULL, &rtt0) != CAM3AD_SPECTRA_OK ||
	    cam3ad_spectra_exec_ping(&exec, SPECTRA_CORE_ICP1, 0x4d340001ULL, &rtt1) != CAM3AD_SPECTRA_OK) {
		cam3ad_spectra_exec_destroy(&exec);
		fprintf(stderr, "CAM3AD_M4_HW_EXEC_FAIL boot_or_ping_failed\n");
		return -4;
	}
	fprintf(stderr, "[cam3ad_m4] /dev/redwood-spectra ready: fw=%#x/%#x ping=%u/%uus\n",
	    exec.fw_version[0], exec.fw_version[1], rtt0, rtt1);
	fflush(stderr);

	/* 2. Attach real SMMU DMA backend (expanded_memory_shift8=true) to cam3ad_csl_shim */
	cam3ad_csl_hw_backend_t hw_be;
	if (cam3ad_spectra_exec_make_csl_backend(&exec, &hw_be) != CAM3AD_SPECTRA_OK ||
	    cam3ad_csl_shim_set_hw_backend(csl, &hw_be) != CAM3AD_CSL_SUCCESS) {
		cam3ad_spectra_exec_destroy(&exec);
		fprintf(stderr, "CAM3AD_M4_HW_EXEC_FAIL attach_hw_backend\n");
		return -5;
	}

	/* 3. Resolve genuine Stock ImageBuffer / ImageFormatUtils / SettingsManager symbols */
	struct m4_stock_switch_ctx sc;
	memset(&sc, 0, sizeof(sc));
	sc.elf = elf;
	sc.csl = csl;
	sc.ofehwl = ofehwl;
	sc.ipehwl = ipehwl;
	sc.hwliq = hwliq;
	if (m4_resolve_stock_binding(elf, &sc.base) != 0) {
		(void)cam3ad_csl_shim_set_hw_backend(csl, NULL);
		cam3ad_spectra_exec_destroy(&exec);
		fprintf(stderr, "CAM3AD_M4_HW_EXEC_FAIL missing_stock_syms\n");
		return -7;
	}

	/* 4. Initialize OFE (Phase 1); IPE680 is initialized in m4_stock_on_ofe_to_ipe_switch! */
	cam3ad_csl_shim_set_default_core(csl, CAM3AD_CSL_CORE_ICP1_OFE);
	int rc_ofe = cam3ad_ofehwl_init(ofehwl, elf, lib_dir, NULL);
	cam3ad_csl_shim_set_active(csl);
	if (rc_ofe != 0 || ofehwl->hwl_ofe_obj == NULL) {
		(void)cam3ad_csl_shim_set_hw_backend(csl, NULL);
		cam3ad_spectra_exec_destroy(&exec);
		fprintf(stderr, "CAM3AD_M4_HW_EXEC_FAIL ofehwl_init rc=%d crc=%d\n",
		    rc_ofe, ofehwl->hwl_ofe_create_rc);
		return -8;
	}

	cam3ad_m2_hwl_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.user_ctx             = &sc;
	ops.init_image_format    = stock_init_image_format;
	ops.import_image_buf     = stock_import_image_buf;
	ops.destroy_image_buf    = stock_destroy_image_buf;
	ops.ofe_obj              = ofehwl->hwl_ofe_obj;
	ops.ofe_finalize         = stock_ofe_finalize_tramp;
	ops.ofe_setup_dev        = stock_ofe_setup_tramp;
	ops.ofe_execute          = stock_ofe_exec_tramp;
	ops.ofe_req_done         = stock_ofe_req_done_tramp;
	ops.ofe_release_dev      = stock_ofe_release_tramp;
	ops.ipe_config_io        = stock_ipe_config_io_tramp;
	ops.ipe_activate         = stock_ipe_activate_tramp;
	ops.ipe_process_req      = stock_ipe_process_req_tramp;
	ops.ipe_req_done         = stock_ipe_req_done_tramp;
	ops.ipe_deactivate       = stock_ipe_deactivate_tramp;
	ops.on_ofe_to_ipe_switch = m4_stock_on_ofe_to_ipe_switch;

	int run_rc = cam3ad_m4_hw_run_with_ops(csl, &ops, &scene, tdm, cfg, res);

	/* Detach backend and tear down /dev/redwood-spectra cleanly (handles already destroyed, bufs freed) */
	(void)cam3ad_csl_shim_set_hw_backend(csl, NULL);
	cam3ad_spectra_exec_destroy(&exec);

	bool pass = (run_rc == 0 && res->ok &&
	    res->ofe_hw.frm_err_type == 0u && res->ofe_hw.frm_pfault_info == 0u &&
	    (res->ofe_hw.frm_smmu_fsr & CAM3AD_CSL_SMMU_FAULT_MASK) == 0u &&
	    res->ipe_hw.frm_err_type == 0u && res->ipe_hw.frm_pfault_info == 0u &&
	    (res->ipe_hw.frm_smmu_fsr & CAM3AD_CSL_SMMU_FAULT_MASK) == 0u &&
	    res->nv12.valid && res->nv12.y_nonzero_pct > 0.0);

	printf(
	    "%s rc=%d warmup=%u fmt=%s(0x%x) raw=%uB(0x%08x) pyr=[0x%08x,0x%08x,0x%08x,0x%08x] "
	    "out=%uB(0x%08x,written=%d) "
	    "ofe(cfg_ms=%.2f,frm_ms=%.2f,err=%#x,fsr=%#x,pf=%#x,frms=%u,sync=%u/%lluB) "
	    "ipe(cfg_ms=%.2f,scratch=%#x%s,frm_ms=%.2f,err=%#x,fsr=%#x,pf=%#x,frms=%u,sync=%u/%lluB) "
	    "relocs=%u y(min=%u,mean=%.2f,max=%u,nz=%.1f%%) "
	    "uv(u=%.1f[%u..%u],v=%.1f[%u..%u],nz=%.1f%%,nonneut=%.1f%%)\n",
	    pass ? "CAM3AD_M4_HW_EXEC_PASS" : "CAM3AD_M4_HW_EXEC_FAIL",
	    run_rc, res->warmup_frames,
	    (res->out_format == CAM3AD_CAMX_FMT_NV12) ? "nv12" : "nv21", res->out_format,
	    res->raw_bytes, res->raw_iova,
	    res->pyramid_iova[0], res->pyramid_iova[1], res->pyramid_iova[2], res->pyramid_iova[3],
	    res->out_bytes, res->nv12_iova, res->out_written ? 1 : 0,
	    (double)res->ofe_hw.cfg_rtt_us / 1000.0, (double)res->ofe_hw.frm_rtt_us / 1000.0,
	    res->ofe_hw.frm_err_type, res->ofe_hw.frm_smmu_fsr, res->ofe_hw.frm_pfault_info,
	    res->ofe_hw.frames_submitted, res->ofe_hw.bufs_synced, (unsigned long long)res->ofe_hw.bytes_synced,
	    (double)res->ipe_hw.cfg_rtt_us / 1000.0, res->ipe_hw.scratch_mem_size,
	    res->ipe_hw.scratch_fallback_used ? "(fb)" : "",
	    (double)res->ipe_hw.frm_rtt_us / 1000.0,
	    res->ipe_hw.frm_err_type, res->ipe_hw.frm_smmu_fsr, res->ipe_hw.frm_pfault_info,
	    res->ipe_hw.frames_submitted, res->ipe_hw.bufs_synced, (unsigned long long)res->ipe_hw.bytes_synced,
	    res->m2_sum.total_relocs,
	    res->nv12.y_min, res->nv12.y_mean, res->nv12.y_max, res->nv12.y_nonzero_pct,
	    res->nv12.u_mean, res->nv12.u_min, res->nv12.u_max,
	    res->nv12.v_mean, res->nv12.v_min, res->nv12.v_max,
	    res->nv12.uv_nonzero_pct, res->nv12.uv_nonneutral_pct);
	fflush(stdout);
	return pass ? 0 : (run_rc != 0 ? run_rc : -50);
}
#endif /* !CAM3AD_M2_CDM_HOST_TEST */
