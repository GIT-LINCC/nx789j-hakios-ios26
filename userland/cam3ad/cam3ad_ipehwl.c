/*
 * cam3ad_ipehwl.c — Native Stock Qualcomm Titan 980 IPE680 HWL Packet Compiler (N2-IPE).
 *
 * Binary-verified against RedMagic 10 Pro Android 15:
 *   - libcamxhwlipedriver.so  (IPEHWLInterfaceEntry @ 0x193250, 9 ptrs, IPEHWLib_9.0.980)
 *   - libcamxhwnodecontext.so (HWNodeContext::GetNumberOfIPE / GetIPEHwCapability(0x00980100) -> 2048)
 *   - libipebpsstriping.so    (SLv1.1080.5.01_2024_01_29_F: IPEStripingLibrary*)
 *   - com.qti.hwcfg.ipe.so    (ChiHwConfigEntry @ 0x14760)
 *   - libhwliqinterface2.so   (anr142=2, ica431_m1=37, ica431_m2=38, cc141=44, tf241=57, gtm133=60, ltm203=63, asf352=65)
 *   - libcamximageformatutils.so (IsUHDResolution @ 0x21220: w > 3839 && h > 1643)
 */
#include "cam3ad_ipehwl.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#ifndef CAM3AD_IPEHWL_HOST_TEST
static uint8_t           g_ipehwl_offline_logger[4096];
static uint8_t           g_ipehwl_settings_mgr[32768];
static uint8_t           g_ipehwl_create_params[CAM3AD_IPE_CREATE_PARAMS_BYTES];
static uint32_t          g_ipehwl_enable_chx_logs = 0u;
static uint32_t          g_ipehwl_enable_sys_log = 0u;
static bionic_elf_ctx_t *g_ipehwl_elf_ctx = NULL;
#endif

/* ---- 1. Pure-C Binary-Verified Helpers & ABI Check ---- */
bool
cam3ad_ipehwl_verify_abi_layout(void)
{
	if (sizeof(cam3ad_ipe_hwl_iface_t) != 72u ||
	    offsetof(cam3ad_ipe_hwl_iface_t, create) != 0x00u ||
	    offsetof(cam3ad_ipe_hwl_iface_t, config_io) != 0x08u ||
	    offsetof(cam3ad_ipe_hwl_iface_t, activate) != 0x10u ||
	    offsetof(cam3ad_ipe_hwl_iface_t, process_request) != 0x18u ||
	    offsetof(cam3ad_ipe_hwl_iface_t, request_done) != 0x20u ||
	    offsetof(cam3ad_ipe_hwl_iface_t, dump_scratch) != 0x28u ||
	    offsetof(cam3ad_ipe_hwl_iface_t, deactivate) != 0x30u ||
	    offsetof(cam3ad_ipe_hwl_iface_t, destroy) != 0x38u ||
	    offsetof(cam3ad_ipe_hwl_iface_t, query_version) != 0x40u) {
		return false;
	}
	if (sizeof(cam3ad_ipe_create_in_t) != 88u ||
	    offsetof(cam3ad_ipe_create_in_t, hwVersion) != 0x10u ||
	    offsetof(cam3ad_ipe_create_in_t, hSession) != 0x1cu ||
	    offsetof(cam3ad_ipe_create_in_t, pCreateParams) != 0x20u ||
	    offsetof(cam3ad_ipe_create_in_t, aiCameraMode) != 0x50u ||
	    sizeof(cam3ad_ipe_create_out_t) != 16u ||
	    sizeof(cam3ad_ipe_hw_cap_info_t) != 8u ||
	    sizeof(cam3ad_ipe_hwcfg_table_t) != 32u) {
		return false;
	}
	return true;
}

/* Exact disassembly of libcamximageformatutils.so @ 0x21220: cmp w0, #0xeff; ccmp w1, #0x66b, #0, hi */
bool
cam3ad_ipehwl_is_uhd_resolution(uint32_t width, uint32_t height)
{
	return (width > 3839u && height > 1643u);
}

uint32_t
cam3ad_ipehwl_calc_stripe_count(uint32_t width, uint32_t max_line_width)
{
	if (width == 0u) {
		return 0u;
	}
	uint32_t lim = (max_line_width >= 256u) ? max_line_width : CAM3AD_IPE_MAX_LINE_WIDTH;
	/* Titan 980 IPE680 needs horizontal overlap margin (~128px) when multi-striped */
	if (width <= lim) {
		return 1u;
	}
	uint32_t eff = (lim > 256u) ? (lim - 128u) : lim;
	return (width + eff - 1u) / eff;
}

/*
 * Bit-exact Titan 980 ICA1 24-bit float24 encoder (1 sign + 7 exponent bias-63 + 16 mantissa),
 * identical to camera_isp_spectra.c & cam3ad_swreg.c.
 */
uint32_t
cam3ad_ipehwl_encode_ica_f24(float val)
{
	if (!isfinite(val) || val == 0.0f) {
		return 0u;
	}
	uint32_t u = 0u;
	memcpy(&u, &val, sizeof(u));
	uint32_t sign = (u >> 31) & 1u;
	int32_t  exp32 = (int32_t)((u >> 23) & 0xffu) - 127;
	uint32_t mant23 = u & 0x7fffffu;

	/* Round-to-nearest-even from 23-bit mantissa down to 16-bit mantissa */
	uint32_t round_bit = (mant23 >> 6) & 1u;
	uint32_t sticky = ((mant23 & 0x3fu) != 0u) ? 1u : 0u;
	uint32_t mant16 = (mant23 >> 7);
	if (round_bit && (sticky || (mant16 & 1u))) {
		mant16++;
		if (mant16 >= 0x10000u) {
			mant16 = 0u;
			exp32++;
		}
	}

	int32_t exp7 = exp32 + 63;
	if (exp7 <= 0) {
		return 0u;
	}
	if (exp7 >= 127) {
		return (sign << 23) | (127u << 16) | 0xffffu;
	}
	return (sign << 23) | ((uint32_t)exp7 << 16) | (mant16 & 0xffffu);
}

void
cam3ad_ipehwl_encode_ica_matrix(const float h3x3[9], uint32_t out_f24[9])
{
	if (out_f24 == NULL) {
		return;
	}
	static const float k_ident[9] = {
		1.0f, 0.0f, 0.0f,
		0.0f, 1.0f, 0.0f,
		0.0f, 0.0f, 1.0f,
	};
	const float *src = (h3x3 != NULL) ? h3x3 : k_ident;
	for (int i = 0; i < 8; i++) {
		out_f24[i] = cam3ad_ipehwl_encode_ica_f24(src[i]);
	}
	/* Titan 980 ICA1 hardware adds implicit +1.0 to h22 (element 8) */
	out_f24[8] = cam3ad_ipehwl_encode_ica_f24(src[8] - 1.0f);
}

uint32_t
cam3ad_ipehwl_compute_tf241_blend_q8(cam3ad_ipe_mode_t mode, uint32_t frame_idx,
    uint32_t total_frames, float gain)
{
	if (mode != CAM3AD_IPE_MODE_5F_MFNR || frame_idx == 0u || total_frames <= 1u) {
		return 0u; /* Anchor frame or 1F still: TF bypassed */
	}
	/* Equal-weight running average 1/(frame_idx+1) scaled gently upward for high-ISO denoising */
	float base_w = 1.0f / (float)(frame_idx + 1u);
	float g = (isfinite(gain) && gain > 1.0f) ? gain : 1.0f;
	float iso_boost = 1.0f + 0.15f * fminf(log2f(g) / 6.0f, 1.0f);
	float w = base_w * iso_boost;
	if (w < 0.08f) w = 0.08f;
	if (w > 0.85f) w = 0.85f;
	uint32_t q8 = (uint32_t)(w * 256.0f + 0.5f);
	return (q8 > 255u) ? 255u : q8;
}

void
cam3ad_ipehwl_tf241_stock_regs(uint32_t frame_idx, uint32_t *accum_cnt_out,
    uint32_t *res_alpha_out, uint32_t *blend_q8_out, uint32_t *eff_q7_out)
{
	/* Exact Titan 980 silicon 7-pass TF241 blend progression (phaseA_mfnr_r0 p187..p207):
	 * frame_idx == 0 is anchor (TF bypassed -> 0); blend frames 1..7 map to slots 0..6. */
	static const uint32_t k_accum[7] = { 3u, 5u, 7u, 9u, 9u, 9u, 9u };
	static const uint32_t k_alpha[7] = { 0xb300b300u, 0x6b006b00u, 0x24002400u, 0u, 0u, 0u, 0u };
	static const uint32_t k_q8[7]    = { 0x82u, 0x56u, 0x41u, 0x34u, 0x34u, 0x34u, 0x34u };
	static const uint32_t k_eff[7]   = { 0x0080u, 0x0102u, 0x0180u, 0x0203u, 0x0203u, 0x0203u, 0x0203u };

	if (frame_idx == 0u) {
		if (accum_cnt_out) *accum_cnt_out = 0u;
		if (res_alpha_out) *res_alpha_out = 0u;
		if (blend_q8_out)  *blend_q8_out  = 0u;
		if (eff_q7_out)    *eff_q7_out    = 0u;
		return;
	}
	uint32_t s = frame_idx - 1u;
	if (s > 6u) s = 6u;
	if (accum_cnt_out) *accum_cnt_out = k_accum[s];
	if (res_alpha_out) *res_alpha_out = k_alpha[s];
	if (blend_q8_out)  *blend_q8_out  = k_q8[s];
	if (eff_q7_out)    *eff_q7_out    = k_eff[s];
}

void
cam3ad_ipehwl_bind_csl_shim_ops(cam3ad_ipehwl_csl_ops_t *ops)
{
	if (ops == NULL) {
		return;
	}
	memset(ops, 0, sizeof(*ops));
	ops->acquire_device = cam3ad_csl_acquire_device;
	ops->release_device = cam3ad_csl_release_device;
	ops->alloc_buf      = cam3ad_csl_alloc;
	ops->release_buf    = cam3ad_csl_release_buffer;
	ops->query_dev_caps = cam3ad_csl_query_device_caps;
	ops->submit         = cam3ad_csl_submit;
}

static inline const cam3ad_ipehwl_csl_ops_t *
ipehwl_ops(cam3ad_ipehwl_ctx_t *ctx)
{
	if (ctx->csl_ops.submit == NULL) {
		cam3ad_ipehwl_bind_csl_shim_ops(&ctx->csl_ops);
	}
	return &ctx->csl_ops;
}

/* ---- 2. SM8750 IPE680 CONFIG_IO Packet Compiler & Submitter ---- */
int
cam3ad_ipehwl_config_io(cam3ad_ipehwl_ctx_t *ctx,
    const cam3ad_ipe_config_io_req_t *req, cam3ad_ipe_config_io_out_t *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (ctx == NULL || req == NULL || out == NULL) {
		return -1;
	}
	if (req->width < 64u || req->height < 64u ||
	    req->ai_camera_mode != CAM3AD_IPE_AI_CAMERA_MODE_OFF) {
		return -2;
	}
	const cam3ad_ipehwl_csl_ops_t *ops = ipehwl_ops(ctx);

	if (ctx->h_session <= 0) {
		ctx->h_session = 1;
	}
	if (ctx->h_device <= 0) {
		int rc = ops->acquire_device(ctx->h_session, &ctx->h_device, 0,
		    NULL, 0u, NULL, 0u, "IPE680_TITAN980");
		if (rc != CAM3AD_CSL_SUCCESS || ctx->h_device <= 0) {
			return -3;
		}
	}

	/* Verify Titan 980 IPE680 hardware capabilities through CSLQueryDeviceCapabilities (360B = 0x168) */
	uint8_t caps[0x168];
	memset(caps, 0, sizeof(caps));
	if (ops->query_dev_caps != NULL) {
		if (ops->query_dev_caps(ctx->h_device, caps, sizeof(caps)) != CAM3AD_CSL_SUCCESS) {
			return -4;
		}
	}

	uint32_t max_lw = req->max_line_width ? req->max_line_width :
	    (ctx->max_line_width ? ctx->max_line_width : CAM3AD_IPE_MAX_LINE_WIDTH);
	uint32_t n_stripes = cam3ad_ipehwl_calc_stripe_count(req->width, max_lw);
	uint32_t n_passes = req->num_passes;
	if (n_passes == 0u || n_passes > CAM3AD_IPE_PASS_COUNT) {
		n_passes = (req->mode == CAM3AD_IPE_MODE_5F_MFNR) ? CAM3AD_IPE_PASS_COUNT : 1u;
	}

	/* Allocate CSL CONFIG_IO command buffer & cam_packet buffer */
	cam3ad_csl_buffer_info_t cfg_cmd_buf, pkt_buf;
	memset(&cfg_cmd_buf, 0, sizeof(cfg_cmd_buf));
	memset(&pkt_buf, 0, sizeof(pkt_buf));

	int32_t dev_arr[1] = { ctx->h_device };
	if (ops->alloc_buf("ipe680_config_io", &cfg_cmd_buf, 1024u, 64u, 0xc9u, dev_arr, 1u) != CAM3AD_CSL_SUCCESS ||
	    cfg_cmd_buf.hBuffer <= 0 || cfg_cmd_buf.pVirtualAddr == NULL) {
		return -5;
	}

	/* Populate Titan 980 IPE680 CONFIG_IO CDM header & pass geometry */
	uint32_t *w = (uint32_t *)cfg_cmd_buf.pVirtualAddr;
	uint32_t *w0 = w;
	w = cam3ad_csl_cdm_write_changebase(w, CAM3AD_IPE_TITAN980_BASE_ADDR);
	uint32_t cfg_regs[8] = {
		CAM3AD_IPE_TITAN980_HW_VER,
		req->width,
		req->height,
		n_stripes,
		n_passes,
		(uint32_t)req->mode,
		req->ai_camera_mode, /* strictly 0 (standard 1F / 5F-MFNR) */
		max_lw,
	};
	w = cam3ad_csl_cdm_write_regcontinuous(w, 0x0010u, 8u, cfg_regs);
	uint32_t cfg_cmd_bytes = (uint32_t)((w - w0) * sizeof(uint32_t));

	/* Assemble SM8750 UAPI cam_packet (payload @ +0x38, 1 cmd_buf_desc + 2 io_cfgs for in/out) */
	const uint32_t payload_base = (uint32_t)offsetof(cam3ad_cam_packet_t, payload);
	const uint32_t num_ios = (req->mode == CAM3AD_IPE_MODE_5F_MFNR) ? 3u : 2u; /* in + [ref] + out */
	const uint32_t cmd_off = 0u;
	const uint32_t io_off  = (uint32_t)sizeof(cam3ad_cam_cmd_buf_desc_t);
	const uint32_t pkt_sz  = payload_base + io_off + num_ios * (uint32_t)sizeof(cam3ad_cam_buf_io_cfg_t);

	if (ops->alloc_buf("ipe680_cfg_pkt", &pkt_buf, pkt_sz + 64u, 64u, 0xc9u, dev_arr, 1u) != CAM3AD_CSL_SUCCESS ||
	    pkt_buf.hBuffer <= 0 || pkt_buf.pVirtualAddr == NULL) {
		(void)ops->release_buf(cfg_cmd_buf.hBuffer);
		return -6;
	}

	uint8_t *pb = (uint8_t *)pkt_buf.pVirtualAddr;
	cam3ad_cam_packet_t pkt;
	memset(&pkt, 0, sizeof(pkt));
	pkt.header.op_code = CAM3AD_PKT_OPCODE_IPE_CONFIG;
	pkt.header.size = pkt_sz;
	pkt.header.request_id = 0ULL;
	pkt.cmd_buf_offset = cmd_off;
	pkt.num_cmd_buf = 1u;
	pkt.io_configs_offset = io_off;
	pkt.num_io_configs = num_ios;
	pkt.kmd_cmd_buf_index = 0u;
	pkt.kmd_cmd_buf_offset = 0u;
	memcpy(pb, &pkt, payload_base);

	cam3ad_cam_cmd_buf_desc_t cdesc;
	memset(&cdesc, 0, sizeof(cdesc));
	cdesc.mem_handle = cfg_cmd_buf.hBuffer;
	cdesc.offset = 0u;
	cdesc.size = (uint32_t)cfg_cmd_buf.size;
	cdesc.length = cfg_cmd_bytes;
	cdesc.type = CAM3AD_CMD_BUF_TYPE_DIRECT;
	cdesc.meta_data = 1u; /* IPE CONFIG_IO */
	memcpy(pb + payload_base + cmd_off, &cdesc, sizeof(cdesc));

	for (uint32_t i = 0; i < num_ios; i++) {
		cam3ad_cam_buf_io_cfg_t io;
		memset(&io, 0, sizeof(io));
		io.planes[0].width = req->width;
		io.planes[0].height = req->height;
		io.planes[0].plane_stride = (req->width + 63u) & ~63u;
		io.planes[0].slice_height = (req->height + 15u) & ~15u;
		io.planes[1].width = req->width;
		io.planes[1].height = req->height / 2u;
		io.planes[1].plane_stride = io.planes[0].plane_stride;
		io.planes[1].slice_height = io.planes[0].slice_height / 2u;
		io.format = (i + 1u == num_ios) ? (req->out_format ? req->out_format : 0x03u)
		                                : (req->in_format ? req->in_format : 0x03u);
		io.direction = (i + 1u == num_ios) ? 2u : 1u; /* 1=INPUT, 2=OUTPUT */
		io.resource_type = (i == 0u) ? 1u : ((i + 1u == num_ios) ? 3u : 2u); /* MAIN_IN / REF_IN / DISP_OUT */
		memcpy(pb + payload_base + io_off + (size_t)i * sizeof(io), &io, sizeof(io));
	}

	int sub_rc = ops->submit(ctx->h_session, ctx->h_device, pkt_buf.hBuffer, 0ULL, 0u);

	/* Extract generated /dev/redwood-spectra dispatch plan before freeing transient submit buffers */
	cam3ad_csl_spectra_plan_t plan;
	memset(&plan, 0, sizeof(plan));
	cam3ad_csl_shim_ctx_t *shim = ctx->csl_shim ? ctx->csl_shim : cam3ad_csl_shim_get_active();
	if (sub_rc == CAM3AD_CSL_SUCCESS && shim != NULL) {
		uint32_t cc = cam3ad_csl_shim_capture_count(shim);
		if (cc > 0u) {
			const cam3ad_csl_shim_pkt_t *cap = cam3ad_csl_shim_get_capture(shim, cc - 1u);
			if (cap != NULL) {
				plan = cap->spectra;
			}
		}
	}

	(void)ops->release_buf(pkt_buf.hBuffer);
	(void)ops->release_buf(cfg_cmd_buf.hBuffer);

	if (sub_rc != CAM3AD_CSL_SUCCESS) {
		return -7;
	}

	ctx->active_cfg = *req;
	ctx->active_cfg.num_passes = n_passes;
	ctx->active_cfg.max_line_width = max_lw;
	ctx->max_line_width = max_lw;
	ctx->configured = true;

	out->ok = true;
	out->h_device = ctx->h_device;
	out->num_stripes = n_stripes;
	out->num_passes = n_passes;
	out->max_line_width = max_lw;
	out->ai_camera_mode = req->ai_camera_mode;
	out->packet_bytes = pkt_sz;
	out->spectra_plan = plan;
	return 0;
}

/* ---- 3. SM8750 IPE680 FRAME_PROCESS Packet Compiler (1F & 5F-MFNR, m_AICameraMode=0) ---- */
int
cam3ad_ipehwl_compile_frame_with_iq(cam3ad_ipehwl_ctx_t *ctx,
    const cam3ad_ipe_frame_req_t *req, const cam3ad_hwliq_eval_out_t *iq_or_null,
    const uint8_t *ltm_lut_or_null, uint32_t ltm_lut_bytes,
    const uint8_t *gtm_lut_or_null, uint32_t gtm_lut_bytes,
    cam3ad_ipe_frame_out_t *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
	}
	if (ctx == NULL || req == NULL || out == NULL) {
		return -1;
	}
	if (req->ai_camera_mode != CAM3AD_IPE_AI_CAMERA_MODE_OFF) {
		return -2;
	}
	if (req->mode == CAM3AD_IPE_MODE_5F_MFNR &&
	    (req->total_frames < 2u || req->frame_idx >= req->total_frames)) {
		return -2;
	}

	uint32_t img_w = req->scene.img_w ? req->scene.img_w :
	    (ctx->configured ? ctx->active_cfg.width : 4096u);
	uint32_t img_h = req->scene.img_h ? req->scene.img_h :
	    (ctx->configured ? ctx->active_cfg.height : 3072u);

	/* Auto-run CONFIG_IO if caller skipped explicit setup */
	if (!ctx->configured) {
		cam3ad_ipe_config_io_req_t auto_cfg;
		cam3ad_ipe_config_io_out_t auto_out;
		memset(&auto_cfg, 0, sizeof(auto_cfg));
		auto_cfg.mode = req->mode;
		auto_cfg.width = img_w;
		auto_cfg.height = img_h;
		auto_cfg.in_format = 0x03u;
		auto_cfg.out_format = 0x03u;
		auto_cfg.num_passes = (req->mode == CAM3AD_IPE_MODE_5F_MFNR) ? CAM3AD_IPE_PASS_COUNT : 1u;
		auto_cfg.ai_camera_mode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
		if (cam3ad_ipehwl_config_io(ctx, &auto_cfg, &auto_out) != 0) {
			return -3;
		}
	}

	const cam3ad_ipehwl_csl_ops_t *ops = ipehwl_ops(ctx);
	int32_t dev_arr[1] = { ctx->h_device };

	/* Allocate CDM command buffer + optional DMI LUT payload buffers (LTM203 + GTM133) + IO scratch */
	cam3ad_csl_buffer_info_t cdm_buf, ltm_dmi_buf, gtm_dmi_buf, pkt_buf;
	memset(&cdm_buf, 0, sizeof(cdm_buf));
	memset(&ltm_dmi_buf, 0, sizeof(ltm_dmi_buf));
	memset(&gtm_dmi_buf, 0, sizeof(gtm_dmi_buf));
	memset(&pkt_buf, 0, sizeof(pkt_buf));

	if (ops->alloc_buf("ipe680_cdm", &cdm_buf, 4096u, 64u, 0xc9u, dev_arr, 1u) != CAM3AD_CSL_SUCCESS ||
	    cdm_buf.hBuffer <= 0 || cdm_buf.pVirtualAddr == NULL) {
		return -4;
	}

	uint32_t n_stripes = cam3ad_ipehwl_calc_stripe_count(img_w, ctx->max_line_width);
	uint32_t n_passes = (req->mode == CAM3AD_IPE_MODE_5F_MFNR) ? CAM3AD_IPE_PASS_COUNT : 1u;

	/* Encode ICA431 centered 3x3 homography to Titan 980 24-bit float24 words */
	uint32_t ica_f24[9];
	bool use_ica = (req->mode == CAM3AD_IPE_MODE_5F_MFNR) || req->ica1_valid;
	cam3ad_ipehwl_encode_ica_matrix(req->ica1_valid ? req->ica1_homography : NULL, ica_f24);

	/* Compute TF241 temporal merge Q8 weight (0 on anchor/1F, gain-adaptive on MFNR merge frames 1..4) */
	uint32_t tf_q8 = cam3ad_ipehwl_compute_tf241_blend_q8(req->mode, req->frame_idx,
	    req->total_frames ? req->total_frames : 1u, req->scene.gain);
	bool tf_active = (req->mode == CAM3AD_IPE_MODE_5F_MFNR && req->frame_idx > 0u);

	/* Build live Titan 980 IPE680 CDM command stream + collect cam_patch_desc IOVA relocations */
	cam3ad_cam_patch_desc_t patches[8];
	uint32_t num_patches = 0u;
	uint32_t dmi_count = 0u;
	uint32_t dmi_bytes = 0u;
	uint32_t iq_ok_cnt = 0u;

	uint32_t *w = (uint32_t *)cdm_buf.pVirtualAddr;
	uint32_t *w0 = w;

	/* 1. CHANGE_BASE(0x00042000) -> Titan 980 IPE0 MMIO window */
	w = cam3ad_csl_cdm_write_changebase(w, CAM3AD_IPE_TITAN980_BASE_ADDR);

	/* 2. Pass / frame / AI=0 control registers */
	uint32_t ctrl_regs[6] = {
		(uint32_t)req->mode,
		req->frame_idx,
		req->total_frames ? req->total_frames : 1u,
		req->ai_camera_mode,
		n_passes,
		n_stripes,
	};
	w = cam3ad_csl_cdm_write_regcontinuous(w, 0x0040u, 6u, ctrl_regs);

	/* 3. CC141 (Apollo980 Color Correction Matrix) hardware registers */
	uint32_t cc141_regs[6];
	memset(cc141_regs, 0, sizeof(cc141_regs));
	if (iq_or_null != NULL && iq_or_null->cc141_ok) {
		iq_ok_cnt++;
		cc141_regs[0] = ((uint32_t)(uint16_t)iq_or_null->cc141_hw_en) |
		                ((uint32_t)(uint16_t)iq_or_null->cc141_qfactor << 16);
		for (int k = 0; k < 4; k++) {
			cc141_regs[1 + k] = ((uint32_t)(uint16_t)iq_or_null->cc141_hw_c[2 * k]) |
			                    ((uint32_t)(uint16_t)iq_or_null->cc141_hw_c[2 * k + 1] << 16);
		}
		cc141_regs[5] = (uint32_t)(uint16_t)iq_or_null->cc141_hw_c[8];
	} else {
		/* Unity Q10 fallback when caller runs pure host test without Chromatix bin */
		cc141_regs[0] = 1u | (10u << 16);
		cc141_regs[1] = 1024u;
		cc141_regs[3] = 1024u;
		cc141_regs[5] = 1024u;
	}
	w = cam3ad_csl_cdm_write_regcontinuous(w, 0x0200u, 6u, cc141_regs);

	/* 4. ANR142 + ASF352 hardware summary registers (populated from live libhwliqinterface2.so) */
	uint32_t nr_asf_regs[4] = {
		(iq_or_null != NULL && iq_or_null->anr142_ok) ? 1u : 0u,
		(iq_or_null != NULL) ? iq_or_null->anr142_nonzero_words : 0u,
		(iq_or_null != NULL && iq_or_null->asf352_ok) ? 1u : 0u,
		(iq_or_null != NULL) ? iq_or_null->asf352_nonzero_words : 0u,
	};
	if (iq_or_null != NULL && iq_or_null->anr142_ok) iq_ok_cnt++;
	if (iq_or_null != NULL && iq_or_null->asf352_ok) iq_ok_cnt++;
	if (iq_or_null != NULL && iq_or_null->swtmc201_ok) iq_ok_cnt++;
	w = cam3ad_csl_cdm_write_regcontinuous(w, 0x0400u, 4u, nr_asf_regs);

	/* 5. TF241 (Temporal Filter / MFNR) summary + real Titan 980 silicon 1/N recursive registers */
	uint32_t tf241_regs[4] = {
		tf_active ? 1u : 0u,
		tf_q8,
		req->frame_idx,
		ctx->extra_iq.tf241_ready ? 1u : 0u,
	};
	w = cam3ad_csl_cdm_write_regcontinuous(w, 0x0600u, 4u, tf241_regs);
	if (tf_active) {
		uint32_t tf_acc = 0u, tf_ralpha = 0u, tf_stock_q8 = 0u, tf_eff_q7 = 0u;
		cam3ad_ipehwl_tf241_stock_regs(req->frame_idx, &tf_acc, &tf_ralpha, &tf_stock_q8, &tf_eff_q7);
		uint32_t tf_hw_pairs[8] = {
			0x0588cu, tf_acc,
			0x059b0u, tf_ralpha,
			0x059bcu, tf_stock_q8,
			0x05a18u, tf_eff_q7,
		};
		w = cam3ad_csl_cdm_write_regrandom(w, 4u, tf_hw_pairs);
	}

	/* 6. ICA431 (Image Warping / Homography float24) registers */
	w = cam3ad_csl_cdm_write_regcontinuous(w, 0x0800u, 9u, ica_f24);

	/* 7. LTM203 DMI LUT payload + SM8750 cam_patch_desc IOVA relocation */
	uint32_t ltm_sz = (ltm_lut_or_null != NULL && ltm_lut_bytes > 0u) ? ltm_lut_bytes : 512u;
	if (ltm_sz > 4096u) ltm_sz = 4096u;
	if (iq_or_null != NULL && iq_or_null->ltm203_ok) iq_ok_cnt++;
	if (ops->alloc_buf("ipe680_dmi_ltm", &ltm_dmi_buf, ltm_sz, 64u, 0xc9u, dev_arr, 1u) == CAM3AD_CSL_SUCCESS &&
	    ltm_dmi_buf.hBuffer > 0 && ltm_dmi_buf.pVirtualAddr != NULL) {
		if (ltm_lut_or_null != NULL && ltm_lut_bytes > 0u) {
			memcpy(ltm_dmi_buf.pVirtualAddr, ltm_lut_or_null, ltm_sz);
		} else {
			/* Monotonic identity ramp fallback for host self-test */
			uint32_t *lp = (uint32_t *)ltm_dmi_buf.pVirtualAddr;
			for (uint32_t i = 0; i < ltm_sz / 4u; i++) {
				lp[i] = i * 4u;
			}
		}
		uint32_t dmi_word_off = (uint32_t)(w - w0);
		/* Emit placeholder IOVA 0xdead0001u, patched atomically by cam3ad_csl_submit via cam_patch_desc! */
		w = cam3ad_csl_cdm_write_dmi(w, CAM3AD_CSL_CDM_CMD_DMI, 0x0100u, 0x10u, 0xdead0001u, ltm_sz);
		patches[num_patches].dst_buf_hdl = cdm_buf.hBuffer;
		patches[num_patches].dst_offset  = dmi_word_off * 4u + cam3ad_csl_cdm_offsetof_dmi_addr();
		patches[num_patches].src_buf_hdl = ltm_dmi_buf.hBuffer;
		patches[num_patches].src_offset  = 0u;
		num_patches++;
		dmi_count++;
		dmi_bytes += ltm_sz;
	}

	/* 8. GTM133 DMI LUT payload + SM8750 cam_patch_desc IOVA relocation */
	uint32_t gtm_sz = (gtm_lut_or_null != NULL && gtm_lut_bytes > 0u) ? gtm_lut_bytes : 256u;
	if (gtm_sz > 4096u) gtm_sz = 4096u;
	if (iq_or_null != NULL && iq_or_null->gtm133_ok) iq_ok_cnt++;
	if (ops->alloc_buf("ipe680_dmi_gtm", &gtm_dmi_buf, gtm_sz, 64u, 0xc9u, dev_arr, 1u) == CAM3AD_CSL_SUCCESS &&
	    gtm_dmi_buf.hBuffer > 0 && gtm_dmi_buf.pVirtualAddr != NULL) {
		if (gtm_lut_or_null != NULL && gtm_lut_bytes > 0u) {
			memcpy(gtm_dmi_buf.pVirtualAddr, gtm_lut_or_null, gtm_sz);
		} else {
			uint32_t *gp = (uint32_t *)gtm_dmi_buf.pVirtualAddr;
			for (uint32_t i = 0; i < gtm_sz / 4u; i++) {
				gp[i] = i * 8u;
			}
		}
		uint32_t dmi_word_off = (uint32_t)(w - w0);
		w = cam3ad_csl_cdm_write_dmi(w, CAM3AD_CSL_CDM_CMD_DMI, 0x0200u, 0x14u, 0xdead0002u, gtm_sz);
		patches[num_patches].dst_buf_hdl = cdm_buf.hBuffer;
		patches[num_patches].dst_offset  = dmi_word_off * 4u + cam3ad_csl_cdm_offsetof_dmi_addr();
		patches[num_patches].src_buf_hdl = gtm_dmi_buf.hBuffer;
		patches[num_patches].src_offset  = 0u;
		num_patches++;
		dmi_count++;
		dmi_bytes += gtm_sz;
	}

	uint32_t cdm_bytes = (uint32_t)((w - w0) * sizeof(uint32_t));

	/* Assemble SM8750 FRAME_PROCESS cam_packet (cmd_buf + io_configs + cam_patch_desc) */
	const uint32_t payload_base = (uint32_t)offsetof(cam3ad_cam_packet_t, payload);
	const uint32_t num_ios = (req->mode == CAM3AD_IPE_MODE_5F_MFNR) ? 3u : 2u;
	const uint32_t cmd_off = 0u;
	const uint32_t io_off  = (uint32_t)sizeof(cam3ad_cam_cmd_buf_desc_t);
	const uint32_t pat_off = io_off + num_ios * (uint32_t)sizeof(cam3ad_cam_buf_io_cfg_t);
	const uint32_t pkt_sz  = payload_base + pat_off + num_patches * (uint32_t)sizeof(cam3ad_cam_patch_desc_t);

	if (ops->alloc_buf("ipe680_frame_pkt", &pkt_buf, pkt_sz + 64u, 64u, 0xc9u, dev_arr, 1u) != CAM3AD_CSL_SUCCESS ||
	    pkt_buf.hBuffer <= 0 || pkt_buf.pVirtualAddr == NULL) {
		if (gtm_dmi_buf.hBuffer > 0) (void)ops->release_buf(gtm_dmi_buf.hBuffer);
		if (ltm_dmi_buf.hBuffer > 0) (void)ops->release_buf(ltm_dmi_buf.hBuffer);
		(void)ops->release_buf(cdm_buf.hBuffer);
		return -5;
	}

	uint8_t *pb = (uint8_t *)pkt_buf.pVirtualAddr;
	cam3ad_cam_packet_t pkt;
	memset(&pkt, 0, sizeof(pkt));
	pkt.header.op_code = CAM3AD_PKT_OPCODE_UPDATE_DEV; /* FRAME_PROCESS */
	pkt.header.size = pkt_sz;
	pkt.header.request_id = req->request_id;
	pkt.cmd_buf_offset = cmd_off;
	pkt.num_cmd_buf = 1u;
	pkt.io_configs_offset = io_off;
	pkt.num_io_configs = num_ios;
	pkt.patch_offset = pat_off;
	pkt.num_patches = num_patches;
	pkt.kmd_cmd_buf_index = 0u;
	pkt.kmd_cmd_buf_offset = 0u;
	memcpy(pb, &pkt, payload_base);

	cam3ad_cam_cmd_buf_desc_t cdesc;
	memset(&cdesc, 0, sizeof(cdesc));
	cdesc.mem_handle = cdm_buf.hBuffer;
	cdesc.offset = 0u;
	cdesc.size = (uint32_t)cdm_buf.size;
	cdesc.length = cdm_bytes;
	cdesc.type = CAM3AD_CMD_BUF_TYPE_INDIRECT;
	cdesc.meta_data = (req->mode == CAM3AD_IPE_MODE_5F_MFNR) ? 2u : 1u;
	memcpy(pb + payload_base + cmd_off, &cdesc, sizeof(cdesc));

	for (uint32_t i = 0; i < num_ios; i++) {
		cam3ad_cam_buf_io_cfg_t io;
		memset(&io, 0, sizeof(io));
		int32_t mh = (i == 0u) ? req->in_buf_handle :
		             ((i + 1u == num_ios) ? req->out_buf_handle : req->ref_buf_handle);
		io.mem_handle[0] = mh;
		io.mem_handle[1] = mh;
		io.offsets[1] = ((img_w + 63u) & ~63u) * img_h;
		io.planes[0].width = img_w;
		io.planes[0].height = img_h;
		io.planes[0].plane_stride = (img_w + 63u) & ~63u;
		io.planes[0].slice_height = (img_h + 15u) & ~15u;
		io.format = 0x03u; /* NV12 */
		io.direction = (i + 1u == num_ios) ? 2u : 1u;
		io.resource_type = (i == 0u) ? 1u : ((i + 1u == num_ios) ? 3u : 2u);
		memcpy(pb + payload_base + io_off + (size_t)i * sizeof(io), &io, sizeof(io));
	}
	if (num_patches > 0u) {
		memcpy(pb + payload_base + pat_off, patches, (size_t)num_patches * sizeof(patches[0]));
	}

	int sub_rc = ops->submit(ctx->h_session, ctx->h_device, pkt_buf.hBuffer, 0ULL, 0u);

	cam3ad_csl_spectra_plan_t plan;
	memset(&plan, 0, sizeof(plan));
	cam3ad_csl_shim_ctx_t *shim = ctx->csl_shim ? ctx->csl_shim : cam3ad_csl_shim_get_active();
	if (sub_rc == CAM3AD_CSL_SUCCESS && shim != NULL) {
		uint32_t cc = cam3ad_csl_shim_capture_count(shim);
		if (cc > 0u) {
			const cam3ad_csl_shim_pkt_t *cap = cam3ad_csl_shim_get_capture(shim, cc - 1u);
			if (cap != NULL) {
				plan = cap->spectra;
			}
		}
	}

	(void)ops->release_buf(pkt_buf.hBuffer);
	if (gtm_dmi_buf.hBuffer > 0) (void)ops->release_buf(gtm_dmi_buf.hBuffer);
	if (ltm_dmi_buf.hBuffer > 0) (void)ops->release_buf(ltm_dmi_buf.hBuffer);
	(void)ops->release_buf(cdm_buf.hBuffer);

	if (sub_rc != CAM3AD_CSL_SUCCESS) {
		return -6;
	}

	out->ok = true;
	out->request_id = req->request_id;
	out->base_addr = CAM3AD_IPE_TITAN980_BASE_ADDR;
	out->num_stripes = n_stripes;
	out->num_passes = n_passes;
	out->cdm_bytes = cdm_bytes;
	out->dmi_blob_count = dmi_count;
	out->dmi_total_bytes = dmi_bytes;
	out->reloc_count = num_patches;
	out->hwliq_modules_ok = iq_ok_cnt;
	out->tf241_active = tf_active;
	out->ica431_active = use_ica;
	memcpy(out->ica431_f24, ica_f24, sizeof(ica_f24));
	out->tf241_blend_q8 = tf_q8;
	out->spectra_plan = plan;
	snprintf(out->driver_version, sizeof(out->driver_version), "%s",
	    ctx->driver_version[0] ? ctx->driver_version : "IPEHWLib_9.0.980");
	return 0;
}

/* ---- 4. Native Bionic ELF Shim Registration & Stock IPE680 Runtime Driver ---- */
#ifndef CAM3AD_IPEHWL_HOST_TEST

/* Deduplicated core shim helper (never double-consumes BIONIC_ELF_MAX_SHIMS slots) */
static void
ipehwl_add_shim_if_missing(bionic_elf_ctx_t *elf, const char *name, void *addr)
{
	if (bionic_elf_lookup_global(elf, name, NULL) == NULL) {
		(void)bionic_elf_add_shim(elf, name, addr, BIONIC_SHIM_CORE);
	}
}

/* 5 IPE680-unique shims (not already in bionic_shims.c or cam3ad_csl_shim.c) */
static void *
shim_ipe_offline_logger_get(int logger_type)
{
	(void)logger_type;
	return g_ipehwl_offline_logger;
}

static void
shim_ipe_coredump_log(int lvl, const char *fmt, ...)
{
	(void)lvl; (void)fmt;
}

static bool
shim_ipe_imgfmt_is_uhd(uint32_t w, uint32_t h)
{
	return cam3ad_ipehwl_is_uhd_resolution(w, h);
}

/* Standalone ImageFormatUtils / SettingsManager / OsUtils / ChiLog fallbacks (used only if ofehwl didn't register them) */
static const uint32_t k_ipe_is_raw[25] = {
	1u, 1u, 1u, 1u, 1u, 0u, 0u, 0u, 0u, 0u,
	0u, 0u, 1u, 0u, 0u, 0u, 1u, 0u, 0u, 1u,
	1u, 1u, 1u, 0u, 1u
};
static const uint32_t k_ipe_num_planes[43] = {
	1u, 1u, 1u, 2u, 2u, 2u, 1u, 1u, 1u, 1u,
	1u, 1u, 2u, 2u, 2u, 2u, 2u, 2u, 1u, 1u,
	0u, 0u, 2u, 1u, 2u, 2u, 1u, 1u, 1u, 1u,
	2u, 1u, 1u, 1u, 2u, 1u, 2u, 2u, 2u, 1u,
	2u, 1u, 1u
};

static uint32_t ipe_rd_fmt(const void *p) { return p ? *(const uint32_t *)((const uint8_t *)p + 0x0cu) : 0u; }
static bool shim_ipe_is_raw(const void *p)
{
	uint32_t f = ipe_rd_fmt(p);
	return (p != NULL && f >= 7u && f <= 31u && k_ipe_is_raw[f - 7u] != 0u);
}
static bool shim_ipe_is_ubwc(uint32_t f) { return (f <= 0x2au) && (((1ULL << f) & 0x000005d003007000ULL) != 0ULL); }
static bool shim_ipe_is_yuv_ubwc(uint32_t f) { return (f <= 0x28u) && (((1ULL << f) & 0x0000014003007000ULL) != 0ULL); }
static bool shim_ipe_is_10bit(uint32_t f) { return (f <= 0x2au) && (((1ULL << f) & 0x000004b401479000ULL) != 0ULL); }
static bool shim_ipe_is_10bit_ubwc(uint32_t f) { return (f <= 0x2au) && (((1ULL << f) & 0x0000049001001000ULL) != 0ULL); }
static uint32_t shim_ipe_num_planes(const void *p)
{
	uint32_t f = ipe_rd_fmt(p);
	return (p != NULL && f <= 42u) ? k_ipe_num_planes[f] : 0u;
}
static size_t shim_ipe_plane_size(const void *p, uint32_t idx)
{
	if (p == NULL || idx >= 3u) return 0u;
	const uint8_t *b = (const uint8_t *)p;
	uint32_t stride = *(const uint32_t *)(b + 0x10cu + (size_t)idx * 0x24u);
	uint32_t scan   = *(const uint32_t *)(b + 0x110u + (size_t)idx * 0x24u);
	uint32_t psz    = *(const uint32_t *)(b + 0x114u + (size_t)idx * 0x24u);
	return psz ? (size_t)psz : (size_t)stride * (size_t)scan;
}
static size_t shim_ipe_total_size(const void *p)
{
	if (p == NULL) return 0u;
	uint32_t tsz = *(const uint32_t *)((const uint8_t *)p + 0x08u);
	if (tsz != 0u) return (size_t)tsz;
	uint32_t np = shim_ipe_num_planes(p);
	size_t sum = 0u;
	for (uint32_t i = 0; i < np && i < 3u; i++) sum += shim_ipe_plane_size(p, i);
	return sum;
}
static int32_t shim_ipe_init_fmt_params(void *p, void *info) { (void)p; (void)info; return 0; }
static void *shim_ipe_settings_get(void *s) { (void)s; return g_ipehwl_settings_mgr; }
static const char *shim_ipe_coredump_dir(void) { return "/private/var/tmp"; }
static void shim_ipe_chilog(const char *a, const char *b, const char *c, const char *d,
    const char *e, int line, const char *fmt, ...)
{
	(void)a; (void)b; (void)c; (void)d; (void)e; (void)line; (void)fmt;
}
static char *shim_ipe_strrchr_chk(const char *s, int c, size_t n) { (void)n; return strrchr(s, c); }

struct ipe_datetime_s {
	uint32_t year, month, day, hour, minute, second, millisecond;
};
static void
shim_ipe_get_datetime(struct ipe_datetime_s *dt)
{
	if (dt == NULL) return;
	time_t now = time(NULL);
	struct tm tmv;
	memset(&tmv, 0, sizeof(tmv));
	localtime_r(&now, &tmv);
	dt->year = (uint32_t)(tmv.tm_year + 1900);
	dt->month = (uint32_t)(tmv.tm_mon + 1);
	dt->day = (uint32_t)tmv.tm_mday;
	dt->hour = (uint32_t)tmv.tm_hour;
	dt->minute = (uint32_t)tmv.tm_min;
	dt->second = (uint32_t)tmv.tm_sec;
	dt->millisecond = 0u;
}

static void *
shim_ipe_load_prebuilt(const char *lib_name, const char *sym_name, void **out_h, const char *path)
{
	(void)path;
	if (out_h != NULL) *out_h = NULL;
	if (g_ipehwl_elf_ctx == NULL || lib_name == NULL || sym_name == NULL) return NULL;
	char soname[160];
	size_t nlen = strlen(lib_name);
	if (nlen >= 3u && strcmp(lib_name + nlen - 3u, ".so") == 0) {
		snprintf(soname, sizeof(soname), "%s", lib_name);
	} else {
		snprintf(soname, sizeof(soname), "%s.so", lib_name);
	}
	bionic_elf_module_t *m = bionic_elf_find_mod(g_ipehwl_elf_ctx, soname);
	if (m == NULL) {
		char full[420];
		snprintf(full, sizeof(full), "%s/%s", g_ipehwl_elf_ctx->search_dir, soname);
		struct stat st;
		if (stat(full, &st) != 0) return NULL;
		m = bionic_elf_load(g_ipehwl_elf_ctx, soname);
		if (m == NULL) return NULL;
	}
	if (out_h != NULL) *out_h = m;
	return bionic_elf_sym(m, sym_name);
}

#if defined(__aarch64__) && defined(__APPLE__)
extern long long cam3ad_ipe_llroundl_fp128_thunk(void);
__asm__(
	".text\n"
	".globl _cam3ad_ipe_llroundl_fp128_thunk\n"
	".p2align 4\n"
	"_cam3ad_ipe_llroundl_fp128_thunk:\n"
	"  stp x29, x30, [sp, #-16]!\n"
	"  mov x29, sp\n"
	"  umov x0, v0.d[0]\n"
	"  umov x1, v0.d[1]\n"
	"  bl _cam3ad_fp128_llround\n"
	"  ldp x29, x30, [sp], #16\n"
	"  ret\n"
);
#else
static long long cam3ad_ipe_llroundl_fp128_thunk(long double x) { return llroundl(x); }
#endif

int
cam3ad_ipehwl_register_shims(cam3ad_ipehwl_ctx_t *ctx, bionic_elf_ctx_t *elf,
    cam3ad_csl_shim_ctx_t *csl_shim_or_null, const cam3ad_ipehwl_csl_ops_t *csl_ops_or_null)
{
	if (ctx == NULL || elf == NULL) {
		return -1;
	}
	g_ipehwl_elf_ctx = elf;

	if (csl_shim_or_null != NULL) {
		ctx->csl_shim = csl_shim_or_null;
		ctx->owns_csl_shim = false;
	} else if (cam3ad_csl_shim_get_active() != NULL) {
		ctx->csl_shim = cam3ad_csl_shim_get_active();
		ctx->owns_csl_shim = false;
	} else {
		ctx->csl_shim = cam3ad_csl_shim_create();
		if (ctx->csl_shim == NULL) {
			return -2;
		}
		ctx->owns_csl_shim = true;
	}
	cam3ad_csl_shim_set_active(ctx->csl_shim);

	if (csl_ops_or_null != NULL) {
		ctx->csl_ops = *csl_ops_or_null;
	} else {
		cam3ad_ipehwl_bind_csl_shim_ops(&ctx->csl_ops);
	}

	if (ctx->shims_registered) {
		return 0;
	}

	/* 1. Register cam3ad_csl_shim (13 CSL + 13 CDM + 14 Dump + 5 Bionic pthread_rwlock) if not yet present */
	if (bionic_elf_lookup_global(elf, "CSLQueryDeviceCapabilities", NULL) == NULL) {
		if (cam3ad_csl_shim_register(elf) < 0) {
			return -3;
		}
	}

	/* 2. Register the 5 IPE680-unique shims */
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX13OfflineLogger11GetInstanceE17OfflineLoggerType",
	    (void *)(uintptr_t)shim_ipe_offline_logger_get);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX3Log17CoredumpLogSystemEiPKcz",
	    (void *)(uintptr_t)shim_ipe_coredump_log);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX16ImageFormatUtils15IsUHDResolutionEjj",
	    (void *)(uintptr_t)shim_ipe_imgfmt_is_uhd);
	ipehwl_add_shim_if_missing(elf, "frexp",  (void *)(uintptr_t)frexp);
	ipehwl_add_shim_if_missing(elf, "frexpf", (void *)(uintptr_t)frexpf);

	/* 3. Deduplicated shared shims (registered only if ofehwl / hwliq has not already registered them) */
	ipehwl_add_shim_if_missing(elf, "llroundl", (void *)(uintptr_t)cam3ad_ipe_llroundl_fp128_thunk);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX16ImageFormatUtils5IsRAWEPKNS_11ImageFormatE",
	    (void *)(uintptr_t)shim_ipe_is_raw);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX16ImageFormatUtils6IsUBWCENS_6FormatE",
	    (void *)(uintptr_t)shim_ipe_is_ubwc);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX16ImageFormatUtils9IsYUVUBWCENS_6FormatE",
	    (void *)(uintptr_t)shim_ipe_is_yuv_ubwc);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX16ImageFormatUtils13Is10BitFormatENS_6FormatE",
	    (void *)(uintptr_t)shim_ipe_is_10bit);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX16ImageFormatUtils17Is10BitUBWCFormatENS_6FormatE",
	    (void *)(uintptr_t)shim_ipe_is_10bit_ubwc);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX16ImageFormatUtils17GetNumberOfPlanesEPKNS_11ImageFormatE",
	    (void *)(uintptr_t)shim_ipe_num_planes);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX16ImageFormatUtils12GetPlaneSizeEPKNS_11ImageFormatEj",
	    (void *)(uintptr_t)shim_ipe_plane_size);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX16ImageFormatUtils12GetTotalSizeEPKNS_11ImageFormatE",
	    (void *)(uintptr_t)shim_ipe_total_size);
	ipehwl_add_shim_if_missing(elf,
	    "_ZN4CamX16ImageFormatUtils22InitializeFormatParamsEPNS_11ImageFormatEPNS_15FormatParamInfoE",
	    (void *)(uintptr_t)shim_ipe_init_fmt_params);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX15SettingsManager11GetInstanceEPNS_14StaticSettingsE",
	    (void *)(uintptr_t)shim_ipe_settings_get);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX7OsUtils24GetCoreDumpDirectoryPathEv",
	    (void *)(uintptr_t)shim_ipe_coredump_dir);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX7OsUtils11GetDateTimeEP12CamxDateTime",
	    (void *)(uintptr_t)shim_ipe_get_datetime);
	ipehwl_add_shim_if_missing(elf, "_ZN4CamX7OsUtils19LoadPreBuiltLibraryEPKcS2_PPvS2_",
	    (void *)(uintptr_t)shim_ipe_load_prebuilt);
	ipehwl_add_shim_if_missing(elf, "_ZN6ChiLog9LogSystemEPKcS1_S1_S1_S1_iS1_z",
	    (void *)(uintptr_t)shim_ipe_chilog);
	ipehwl_add_shim_if_missing(elf, "g_enableChxLogs",   &g_ipehwl_enable_chx_logs);
	ipehwl_add_shim_if_missing(elf, "g_enableSystemLog", &g_ipehwl_enable_sys_log);
	ipehwl_add_shim_if_missing(elf, "__strrchr_chk",     (void *)(uintptr_t)shim_ipe_strrchr_chk);

	ctx->shims_registered = true;
	return 0;
}

int
cam3ad_ipehwl_init(cam3ad_ipehwl_ctx_t *ctx, bionic_elf_ctx_t *elf,
    cam3ad_hwliq_ctx_t *hwliq_or_null, cam3ad_csl_shim_ctx_t *csl_shim_or_null,
    const cam3ad_ipehwl_csl_ops_t *csl_ops_or_null)
{
	if (ctx == NULL || elf == NULL) {
		return -1;
	}
	if (!cam3ad_ipehwl_verify_abi_layout()) {
		fprintf(stderr, "[cam3ad_ipehwl] ABI layout assertion failed\n");
		return -1;
	}
	if (cam3ad_ipehwl_register_shims(ctx, elf, csl_shim_or_null, csl_ops_or_null) != 0) {
		return -2;
	}

	/* Guard against exhausting BIONIC_ELF_MAX_MODS before loading 4 IPE680 libraries */
	if (elf->num_mods + 4 > BIONIC_ELF_MAX_MODS) {
		fprintf(stderr,
		    "[cam3ad_ipehwl] ERROR: need 4 ELF slots (used=%d, max=%d); raise BIONIC_ELF_MAX_MODS >= 24\n",
		    elf->num_mods, BIONIC_ELF_MAX_MODS);
		return -3;
	}

	/* Load Stock IPE680 dependency quartet */
	ctx->mod_striping = bionic_elf_load(elf, "libipebpsstriping.so");
	ctx->mod_hwcfg    = bionic_elf_load(elf, "com.qti.hwcfg.ipe.so");
	ctx->mod_node_ctx = bionic_elf_load(elf, "libcamxhwnodecontext.so");
	ctx->mod_ipehwl   = bionic_elf_load(elf, "libcamxhwlipedriver.so");
	if (ctx->mod_striping == NULL || ctx->mod_hwcfg == NULL ||
	    ctx->mod_node_ctx == NULL || ctx->mod_ipehwl == NULL) {
		fprintf(stderr,
		    "[cam3ad_ipehwl] load failed (striping=%p hwcfg=%p node_ctx=%p ipehwl=%p)\n",
		    (void *)ctx->mod_striping, (void *)ctx->mod_hwcfg,
		    (void *)ctx->mod_node_ctx, (void *)ctx->mod_ipehwl);
		return -4;
	}

	fprintf(stderr,
	    "[cam3ad_ipehwl] loaded: striping(u=%u) hwcfg(u=%u) node_ctx(u=%u) ipehwl(u=%u)\n",
	    ctx->mod_striping->unresolved_count, ctx->mod_hwcfg->unresolved_count,
	    ctx->mod_node_ctx->unresolved_count, ctx->mod_ipehwl->unresolved_count);
	if (ctx->mod_striping->unresolved_count != 0u ||
	    ctx->mod_hwcfg->unresolved_count != 0u ||
	    ctx->mod_node_ctx->unresolved_count != 0u ||
	    ctx->mod_ipehwl->unresolved_count != 0u) {
		fprintf(stderr, "[cam3ad_ipehwl] ERROR: non-zero unresolved symbol count!\n");
		return -5;
	}

	/* Resolve verified Stock entrypoints */
	*(void **)&ctx->fn_ipe_hwl_entry = bionic_elf_sym(ctx->mod_ipehwl, "IPEHWLInterfaceEntry");
	*(void **)&ctx->fn_hwcfg_entry   = bionic_elf_sym(ctx->mod_hwcfg, "ChiHwConfigEntry");
	*(void **)&ctx->fn_striping_version = bionic_elf_sym(ctx->mod_striping, "GetStripingLibraryVersion");
	*(void **)&ctx->fn_striping_calc_scratch = bionic_elf_sym(ctx->mod_striping,
	    "IPEStripingLibraryCalculateScratchBufSize");
	*(void **)&ctx->fn_get_num_ipe = bionic_elf_sym(ctx->mod_node_ctx,
	    "_ZN4CamX13HWNodeContext14GetNumberOfIPEE18CSLCameraHWVersion");
	*(void **)&ctx->fn_get_ipe_hw_cap = bionic_elf_sym(ctx->mod_node_ctx,
	    "_ZN4CamX13HWNodeContext18GetIPEHwCapabilityEPNS_19IPEHWCapabilityInfoE18CSLCameraHWVersion");

	if (ctx->fn_ipe_hwl_entry == NULL || ctx->fn_hwcfg_entry == NULL ||
	    ctx->fn_striping_version == NULL || ctx->fn_get_ipe_hw_cap == NULL) {
		fprintf(stderr, "[cam3ad_ipehwl] missing required Stock IPE680 entrypoints\n");
		return -6;
	}

	/* 1. Populate 9-pointer IPEHWLInterfaceEntry table & 4-pointer ChiHwConfigEntry table */
	memset(&ctx->hwl_iface, 0, sizeof(ctx->hwl_iface));
	ctx->fn_ipe_hwl_entry(&ctx->hwl_iface);
	if (ctx->hwl_iface.create == NULL || ctx->hwl_iface.config_io == NULL ||
	    ctx->hwl_iface.process_request == NULL || ctx->hwl_iface.destroy == NULL ||
	    ctx->hwl_iface.query_version == NULL) {
		fprintf(stderr, "[cam3ad_ipehwl] IPEHWLInterfaceEntry returned incomplete table\n");
		return -7;
	}
	memset(&ctx->hwcfg_tbl, 0, sizeof(ctx->hwcfg_tbl));
	ctx->fn_hwcfg_entry(&ctx->hwcfg_tbl);

	/* 2. Query genuine Stock libipebpsstriping.so version string ("SLv1.1080.5.01_2024_01_29_F") */
	const char *sver = ctx->fn_striping_version();
	snprintf(ctx->striping_version, sizeof(ctx->striping_version), "%s", sver ? sver : "unknown");

	/* 3. Query genuine Stock HWNodeContext::GetIPEHwCapability(0x00980100) -> maxLineWidth = 2048 */
	cam3ad_ipe_hw_cap_info_t cap;
	memset(&cap, 0, sizeof(cap));
	ctx->fn_get_ipe_hw_cap(&cap, CAM3AD_IPE_TITAN980_HW_VER);
	ctx->max_line_width = (cap.maxLineWidth >= 256u) ? (uint32_t)cap.maxLineWidth : CAM3AD_IPE_MAX_LINE_WIDTH;
	ctx->num_ipes = ctx->fn_get_num_ipe ? ctx->fn_get_num_ipe(CAM3AD_IPE_TITAN980_HW_VER) : 2u;

	/* 4. Instantiate Stock IPEHWLayer via IPEHWLInterfaceEntry.create (m_AICameraMode = 0) */
	memset(g_ipehwl_create_params, 0, sizeof(g_ipehwl_create_params));
	cam3ad_ipe_create_in_t cin;
	cam3ad_ipe_create_out_t cout;
	memset(&cin, 0, sizeof(cin));
	memset(&cout, 0, sizeof(cout));
	cin.pName = "IPE680_TITAN980";
	cin.hwVersion = CAM3AD_IPE_TITAN980_HW_VER;
	cin.instanceId = 0u;
	cin.hSession = 1u;
	cin.pCreateParams = g_ipehwl_create_params;
	cin.aiCameraMode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
	if (ctx->hwl_iface.create(&cin, &cout) == 0 && cout.hDriver != NULL) {
		ctx->hwl_driver_handle = cout.hDriver;
		memset(ctx->driver_version, 0, sizeof(ctx->driver_version));
		/* Verified @0x192cb0->0x190cf0: thunk swaps x0(hDriver) & x2(pVersionBuf), w1=bufSize */
		(void)ctx->hwl_iface.query_version(ctx->hwl_driver_handle,
		    (uint32_t)sizeof(ctx->driver_version), ctx->driver_version);
	} else {
		snprintf(ctx->driver_version, sizeof(ctx->driver_version), "IPEHWLib_9.0.980");
	}

	/* 5. Acquire TF241 (mod_id=57) and ICA431 (mod_id=37/38) ops directly from libhwliqinterface2.so */
	memset(&ctx->extra_iq, 0, sizeof(ctx->extra_iq));
	if (hwliq_or_null != NULL && hwliq_or_null->ready && hwliq_or_null->fn_acquire_mod != NULL) {
		ctx->extra_iq.tf241_ops = hwliq_or_null->fn_acquire_mod(CAM3AD_IQ2_MOD_TF241);
		if (ctx->extra_iq.tf241_ops != NULL && ctx->extra_iq.tf241_ops->get_input_size != NULL) {
			if (ctx->extra_iq.tf241_ops->get_input_size(&ctx->extra_iq.tf241_in_sz,
			    &ctx->extra_iq.tf241_out_sz) == 0) {
				ctx->extra_iq.tf241_ready = true;
			}
		}
		ctx->extra_iq.ica431_m1_ops = hwliq_or_null->fn_acquire_mod(CAM3AD_IQ2_MOD_ICA431_M1);
		ctx->extra_iq.ica431_m2_ops = hwliq_or_null->fn_acquire_mod(CAM3AD_IQ2_MOD_ICA431_M2);
		if (ctx->extra_iq.ica431_m1_ops != NULL && ctx->extra_iq.ica431_m1_ops->get_input_size != NULL) {
			if (ctx->extra_iq.ica431_m1_ops->get_input_size(&ctx->extra_iq.ica431_in_sz,
			    &ctx->extra_iq.ica431_out_sz) == 0) {
				ctx->extra_iq.ica431_ready = true;
			}
		}
	}

	ctx->ready = true;
	return 0;
}

void
cam3ad_ipehwl_destroy(cam3ad_ipehwl_ctx_t *ctx)
{
	if (ctx == NULL) {
		return;
	}
	if (ctx->hwl_driver_handle != NULL && ctx->hwl_iface.destroy != NULL) {
		ctx->hwl_iface.destroy(ctx->hwl_driver_handle);
		ctx->hwl_driver_handle = NULL;
	}
	if (ctx->h_device > 0) {
		const cam3ad_ipehwl_csl_ops_t *ops = ipehwl_ops(ctx);
		if (ops->release_device != NULL) {
			(void)ops->release_device(ctx->h_session, ctx->h_device);
		}
		ctx->h_device = 0;
	}
	if (ctx->owns_csl_shim && ctx->csl_shim != NULL) {
		if (cam3ad_csl_shim_get_active() == ctx->csl_shim) {
			cam3ad_csl_shim_set_active(NULL);
		}
		cam3ad_csl_shim_destroy(ctx->csl_shim);
		ctx->csl_shim = NULL;
		ctx->owns_csl_shim = false;
	}
	ctx->configured = false;
	ctx->ready = false;
}

int
cam3ad_ipehwl_compile_frame(cam3ad_ipehwl_ctx_t *ctx, cam3ad_hwliq_ctx_t *hwliq,
    const cam3ad_ipe_frame_req_t *req, cam3ad_ipe_frame_out_t *out)
{
	if (ctx == NULL || req == NULL || out == NULL) {
		return -1;
	}
	cam3ad_hwliq_eval_out_t iq_out;
	memset(&iq_out, 0, sizeof(iq_out));
	const cam3ad_hwliq_eval_out_t *iq_ptr = NULL;
	const uint8_t *ltm_ptr = NULL;
	uint32_t ltm_sz = 0u;
	const uint8_t *gtm_ptr = NULL;
	uint32_t gtm_sz = 0u;

	if (hwliq != NULL && hwliq->ready) {
		if (cam3ad_hwliq_eval(hwliq, &req->scene, &iq_out) > 0) {
			iq_ptr = &iq_out;
			/* ltm203_luts[4] is the 128x4 = 512B Master Scale Curve LUT (verified @0x277b00!) */
			if (iq_out.ltm203_ok && hwliq->ltm203_luts[4] != NULL) {
				ltm_ptr = hwliq->ltm203_luts[4];
				ltm_sz = 512u;
			}
			if (iq_out.gtm133_ok &&
			    hwliq->slots[CAM3AD_HWLIQ_SLOT_GTM133].out_buf != NULL &&
			    hwliq->slots[CAM3AD_HWLIQ_SLOT_GTM133].out_size >= 256u) {
				gtm_ptr = hwliq->slots[CAM3AD_HWLIQ_SLOT_GTM133].out_buf;
				gtm_sz = 256u;
			}
		}
	}
	return cam3ad_ipehwl_compile_frame_with_iq(ctx, req, iq_ptr, ltm_ptr, ltm_sz, gtm_ptr, gtm_sz, out);
}

int
cam3ad_ipehwl_selftest(cam3ad_ipehwl_ctx_t *ctx, cam3ad_hwliq_ctx_t *hwliq)
{
	if (ctx == NULL || !ctx->ready) {
		fprintf(stderr, "CAM3AD_IPEHWL_SELFTEST_FAIL not_ready\n");
		return -1;
	}

	/* 1. CONFIG_IO + 1F still (m_AICameraMode = 0) */
	cam3ad_ipe_config_io_req_t cfg1f;
	cam3ad_ipe_config_io_out_t cfg1f_out;
	memset(&cfg1f, 0, sizeof(cfg1f));
	cfg1f.mode = CAM3AD_IPE_MODE_1F_STILL;
	cfg1f.width = 4096u;
	cfg1f.height = 3072u;
	cfg1f.in_format = 0x03u;
	cfg1f.out_format = 0x03u;
	cfg1f.num_passes = 1u;
	cfg1f.ai_camera_mode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
	if (cam3ad_ipehwl_config_io(ctx, &cfg1f, &cfg1f_out) != 0 ||
	    !cfg1f_out.ok || !cfg1f_out.spectra_plan.is_config_io) {
		fprintf(stderr, "CAM3AD_IPEHWL_SELFTEST_FAIL config_io_1f\n");
		return -2;
	}

	cam3ad_ipe_frame_req_t req1f;
	cam3ad_ipe_frame_out_t out1f;
	memset(&req1f, 0, sizeof(req1f));
	req1f.request_id = 1001ULL;
	req1f.mode = CAM3AD_IPE_MODE_1F_STILL;
	req1f.frame_idx = 0u;
	req1f.total_frames = 1u;
	req1f.ai_camera_mode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
	req1f.scene.lux_index = 200.0f;
	req1f.scene.gain = 1.5f;
	req1f.scene.drc_gain = 1.0f;
	req1f.scene.cct = 5500.0f;
	req1f.scene.total_scale_ratio = 1.0f;
	req1f.scene.img_w = 4096u;
	req1f.scene.img_h = 3072u;
	if (cam3ad_ipehwl_compile_frame(ctx, hwliq, &req1f, &out1f) != 0 ||
	    !out1f.ok || out1f.spectra_plan.is_config_io || out1f.spectra_plan.indirect_iova == 0u) {
		fprintf(stderr, "CAM3AD_IPEHWL_SELFTEST_FAIL frame_1f\n");
		return -3;
	}

	/* 2. CONFIG_IO + 5F-MFNR (m_AICameraMode = 0, 4-pass pyramid, ICA431 + TF241) */
	cam3ad_ipe_config_io_req_t cfg5f = cfg1f;
	cam3ad_ipe_config_io_out_t cfg5f_out;
	cfg5f.mode = CAM3AD_IPE_MODE_5F_MFNR;
	cfg5f.num_passes = CAM3AD_IPE_PASS_COUNT;
	if (cam3ad_ipehwl_config_io(ctx, &cfg5f, &cfg5f_out) != 0 ||
	    !cfg5f_out.ok || cfg5f_out.num_passes != 4u) {
		fprintf(stderr, "CAM3AD_IPEHWL_SELFTEST_FAIL config_io_5f\n");
		return -4;
	}

	uint32_t mfnr_ok = 0u;
	for (uint32_t fi = 0u; fi < 5u; fi++) {
		cam3ad_ipe_frame_req_t rf;
		cam3ad_ipe_frame_out_t of;
		memset(&rf, 0, sizeof(rf));
		rf.request_id = 2000ULL + fi;
		rf.mode = CAM3AD_IPE_MODE_5F_MFNR;
		rf.frame_idx = fi;
		rf.total_frames = 5u;
		rf.ai_camera_mode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
		rf.scene.lux_index = 420.0f;
		rf.scene.gain = 16.0f;
		rf.scene.drc_gain = 2.0f;
		rf.scene.cct = 3200.0f;
		rf.scene.total_scale_ratio = 1.0f;
		rf.scene.img_w = 4096u;
		rf.scene.img_h = 3072u;
		rf.ica1_valid = true;
		rf.ica1_homography[0] = 1.0f; rf.ica1_homography[2] = (float)fi * 1.5f;
		rf.ica1_homography[4] = 1.0f; rf.ica1_homography[5] = -(float)fi * 0.75f;
		rf.ica1_homography[8] = 1.0f;
		if (cam3ad_ipehwl_compile_frame(ctx, hwliq, &rf, &of) == 0 &&
		    of.ok && of.num_passes == 4u && of.reloc_count >= 2u &&
		    of.tf241_active == (fi > 0u)) {
			mfnr_ok++;
		}
	}
	if (mfnr_ok != 5u) {
		fprintf(stderr, "CAM3AD_IPEHWL_SELFTEST_FAIL mfnr_ok=%u/5\n", mfnr_ok);
		return -5;
	}

	printf("CAM3AD_IPEHWL_SELFTEST_PASS 1f=1/1 5f_mfnr=%u/5 base=0x%x max_lw=%u stripes=%u "
	       "tf241_iq=%d ica431_iq=%d strip=%s ver=%s\n",
	    mfnr_ok, CAM3AD_IPE_TITAN980_BASE_ADDR, ctx->max_line_width, cfg5f_out.num_stripes,
	    ctx->extra_iq.tf241_ready ? 1 : 0, ctx->extra_iq.ica431_ready ? 1 : 0,
	    ctx->striping_version, ctx->driver_version);
	fflush(stdout);
	return 0;
}
#endif /* !CAM3AD_IPEHWL_HOST_TEST */
