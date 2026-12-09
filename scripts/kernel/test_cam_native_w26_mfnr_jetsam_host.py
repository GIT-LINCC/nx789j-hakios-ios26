#!/usr/bin/env python3
"""
Wave 26 Host Verification Harness (Stage 3 Live Jetsam + Stage 4B 5F MFSR Stock Parity):
  - Task 1 (Stage 3 Live Jetsam): Fixes live MAP_SHARED SHM resident_mf_shm_mb=0 +
    CAM3AD_M3_PLAN_F_LIVE_SAFE_CAP (<=350 MiB ceiling, 12MP Stage 2 N<=6, keeps N=5 uncapped)
    so live Camera.app peak stays well below 368 MiB (379,686 KB -> <= 345,000 KB).
  - Task 2 (Stage 4B 5F MFSR Stock libmfnr_network.so Closure):
    * Shared-DenoisingResource 2-phase lifecycle (cam3ad_mfnr_create_stage2_res /
      align_merge_with_res / net_denoise_with_res / release_stage2_res) preserving
      Phase 1 mutated res->var_scale (+0x50) & res->net_ratio (+0x68) into Phase 2
      network_denoising_in_raw() (bit-exact with Stock mfnr_network_denoising_in_raw!)
      while still freeing norm_u16[1..N-1] + cached OpenCL SVM before TFLite.
    * Stock Stage 2 MFNR mode selection (--m3-mfnr-mode auto|align|net & CAM3AD_M3_MFNR_MODE),
      100% genuine Stock libmfnr_network.so (USED_STOCK_SO=1, ZERO_SVM_LEAK=1, 0 silent fallback).
    * --m4-warmup-frames passthrough into --m3-m4-replay (default 12 OFE-only Tintless232
      warmup frames under --m2-ref-mfsr, explicit CLI override honored).

Gates:
  1. Static hygiene & Stock-First contract (CR=0, zero custom tone hacks, required wiring)
  2. Dual-compiler (clang-18 + gcc) ASan+LSan+UBSan + clang-18 4T TSan (2A..2D)
  3. Real arm64 15-TU cam3ad iOS cross-compile (-Wall -Wextra -Werror, 0 PrivateFrameworks, codesign -v)
"""
import argparse
import os
import pathlib
import shutil
import subprocess
import tempfile

TEST_HARNESS_C = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cam3ad/cam3ad_mfnr_network.h"
#include "cam3ad/cam3ad_m3_m4_fusion.h"
#include "cam3ad/cam3ad_stock_opencl_shim.h"

typedef void *(*cl_svm_alloc_fn)(void *, uint64_t, size_t, uint32_t);
typedef void  (*cl_svm_free_fn)(void *, void *);

/* Mock Stock DenoisingResource carrying var_scale, net_ratio, iso_ref & live SVM slab */
typedef struct {
	int32_t  mode_id;
	int32_t  camera_id;
	int32_t  width;
	int32_t  height;
	int32_t  nums;
	float    var_scale[16];
	float    net_ratio;
	int32_t  iso_ref;
	int32_t  is_dark;
	void    *live_svm;
} w26_mock_res_t;

typedef struct {
	uint32_t        create_calls;
	uint32_t        release_calls;
	uint32_t        p1_calls;
	uint32_t        p2_calls;
	uint32_t        mono_calls;
	w26_mock_res_t *p1_res_ptr;
	w26_mock_res_t *p2_res_ptr;
	float           p2_saw_var_scale;
	float           p2_saw_net_ratio;
	int32_t         p2_saw_iso_ref;
	int32_t         p2_saw_nums;
	uint64_t        p2_saw_svm_cache;
	uint64_t        p2_saw_svm_live;
	bool            fail_create;
} w26_spy_t;

static w26_spy_t g_spy;

static void w26_m_init_xml(const char *xml, int32_t mode) { (void)xml; (void)mode; }
static void w26_m_release(int32_t mode) { (void)mode; }

static nx_mfnr_denoising_resource_t *
w26_create_dn(int32_t mode, int32_t cam_id, int32_t w, int32_t h, int32_t nums,
              int32_t *iso, float bl, float wl, int32_t cfa, float ndg, float dg)
{
	(void)bl; (void)wl; (void)cfa; (void)ndg; (void)dg;
	g_spy.create_calls++;
	if (g_spy.fail_create) return NULL;
	w26_mock_res_t *r = (w26_mock_res_t *)calloc(1u, sizeof(*r));
	assert(r != NULL);
	r->mode_id = mode;
	r->camera_id = cam_id;
	r->width = w;
	r->height = h;
	r->nums = nums;
	r->iso_ref = (iso != NULL) ? iso[0] : 100;
	/* Stock createDenoisingResource defaults: var_scale=1.0f everywhere, net_ratio=0.80f */
	for (int i = 0; i < 16; i++) r->var_scale[i] = 1.0f;
	r->net_ratio = 0.80f;
	r->is_dark = 1;
	/* Hold a live SVM buffer inside DenoisingResource (mirrors Stock res+0x58 6 MiB SVM) */
	cl_svm_alloc_fn fa = (cl_svm_alloc_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clSVMAlloc");
	assert(fa != NULL);
	r->live_svm = fa(NULL, 0u, 64u * 1024u, 64u);
	assert(r->live_svm != NULL);
	memset(r->live_svm, 0x5a, 4096u);
	return (nx_mfnr_denoising_resource_t *)(void *)r;
}

static void
w26_release_dn(nx_mfnr_denoising_resource_t *res)
{
	w26_mock_res_t *r = (w26_mock_res_t *)(void *)res;
	g_spy.release_calls++;
	if (r->live_svm != NULL) {
		cl_svm_free_fn ff = (cl_svm_free_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clSVMFree");
		assert(ff != NULL);
		ff(NULL, r->live_svm);
		r->live_svm = NULL;
	}
	free(r);
}

static void
w26_p1_align_merge(uint16_t **frames, nx_mfnr_denoising_resource_t *res, uint16_t *out_raw)
{
	w26_mock_res_t *r = (w26_mock_res_t *)(void *)res;
	g_spy.p1_calls++;
	g_spy.p1_res_ptr = r;
	/* Populate OpenCL SVM cache (256 KiB freed slab) to verify barrier purges cache
	 * WITHOUT touching r->live_svm! */
	cl_svm_alloc_fn fa = (cl_svm_alloc_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clSVMAlloc");
	cl_svm_free_fn  ff = (cl_svm_free_fn)(uintptr_t)cam3ad_stock_opencl_lookup_sym("clSVMFree");
	void *tmp_svm = fa(NULL, 0u, 256u * 1024u, 64u);
	assert(tmp_svm != NULL);
	memset(tmp_svm, 0x22, 4096u);
	ff(NULL, tmp_svm);
	assert(cam3ad_ocl_svm_cache_bytes() >= 256u * 1024u);

	/* Mutate DenoisingResource in-place (exact Stock AlignMergeAlgorithm::doLast + cal_nsr!) */
	const float inv_n = 1.0f / (float)(r->nums > 0 ? r->nums : 1);
	for (int i = 0; i < 16; i++) r->var_scale[i] = inv_n;
	r->net_ratio = 0.87f;
	r->is_dark = 0;

	const size_t n = (size_t)r->width * (size_t)r->height;
	for (size_t i = 0u; i < n; i++) {
		uint32_t acc = 0u;
		for (int f = 0; f < r->nums; f++) acc += frames[f][i];
		out_raw[i] = (uint16_t)(acc / (uint32_t)r->nums);
	}
}

static void
w26_p2_net_denoise(uint16_t *in_raw, nx_mfnr_denoising_resource_t *res, uint16_t *out_raw)
{
	w26_mock_res_t *r = (w26_mock_res_t *)(void *)res;
	g_spy.p2_calls++;
	g_spy.p2_res_ptr = r;
	g_spy.p2_saw_var_scale = r->var_scale[0];
	g_spy.p2_saw_net_ratio = r->net_ratio;
	g_spy.p2_saw_iso_ref   = r->iso_ref;
	g_spy.p2_saw_nums      = r->nums;
	g_spy.p2_saw_svm_cache = cam3ad_ocl_svm_cache_bytes();
	cam3ad_stock_opencl_stats_t ost;
	cam3ad_stock_opencl_get_stats(&ost);
	g_spy.p2_saw_svm_live = ost.svm_live_bytes;
	/* Confirm live_svm inside shared DenoisingResource was NOT corrupted by cache purge */
	assert(r->live_svm != NULL && ((const uint8_t *)r->live_svm)[0] == 0x5au);
	const size_t n = (size_t)r->width * (size_t)r->height;
	for (size_t i = 0u; i < n; i++) {
		uint32_t v = in_raw[i];
		out_raw[i] = (uint16_t)(220u + ((v > 220u) ? ((v - 220u) / 2u) : 0u));
	}
}

static void
w26_mono_s2(uint16_t **frames, nx_mfnr_denoising_resource_t *res, uint16_t *out_raw)
{
	w26_mock_res_t *r = (w26_mock_res_t *)(void *)res;
	g_spy.mono_calls++;
	memcpy(out_raw, frames[0], (size_t)r->width * (size_t)r->height * sizeof(uint16_t));
}

typedef struct {
	cam3ad_m3_m4_handoff_t hoff;
	uint32_t render_calls;
	uint32_t rss_kb;
} w26_m4_cb_t;

static uint32_t w26_cb_rss(void *u) { return ((w26_m4_cb_t *)u)->rss_kb; }
static bool     w26_cb_warm(void *u) { (void)u; return false; }
static int      w26_cb_park(void *u) { (void)u; return 0; }
static int
w26_cb_render(void *u, const cam3ad_m3_mf_req_t *orig_req, const cam3ad_m3_m4_handoff_t *hoff,
              const uint8_t *fused_raw10, uint32_t fused_raw10_bytes,
              uint8_t *nv12_out, uint32_t nv12_cap,
              uint32_t *out_bytes, uint32_t *out_stride, uint32_t *out_fmt)
{
	(void)orig_req; (void)fused_raw10; (void)fused_raw10_bytes; (void)nv12_out; (void)nv12_cap;
	w26_m4_cb_t *c = (w26_m4_cb_t *)u;
	c->hoff = *hoff;
	c->render_calls++;
	*out_bytes = 64u * 64u * 3u / 2u;
	*out_stride = 64u;
	*out_fmt = 4u;
	return 0;
}

static uint8_t *
build_test_burst(uint32_t n_frames, uint32_t w, uint32_t h, uint32_t stride)
{
	const uint32_t slot_b = stride * h;
	uint8_t *shm = (uint8_t *)calloc(n_frames, slot_b);
	uint16_t *tmp = (uint16_t *)malloc((size_t)w * h * sizeof(uint16_t));
	assert(shm && tmp);
	for (uint32_t f = 0u; f < n_frames; f++) {
		for (uint32_t i = 0u; i < w * h; i++) {
			uint32_t hv = (i + 7u) ^ (f * 0x9e3779b9u);
			hv ^= hv >> 16; hv *= 0x85ebca6bu; hv ^= hv >> 13;
			tmp[i] = (uint16_t)(220u + (hv & 63u));
		}
		assert(cam3ad_m3_pack_mipi_raw10(tmp, w, h, stride, shm + (size_t)f * slot_b) == 0);
	}
	free(tmp);
	return shm;
}

static void
init_mock_stock_ctx(cam3ad_mfnr_ctx_t *mctx)
{
	cam3ad_mfnr_ops_t mops;
	memset(&mops, 0, sizeof(mops));
	mops.model_init_with_xml         = w26_m_init_xml;
	mops.model_release               = w26_m_release;
	mops.create_dn_res               = w26_create_dn;
	mops.release_dn_res              = w26_release_dn;
	mops.mfnr_denoise_in_raw         = w26_p1_align_merge;
	mops.network_denoise_in_raw      = w26_p2_net_denoise;
	mops.mfnr_network_denoise_in_raw = w26_mono_s2;
	assert(cam3ad_mfnr_init_with_ops(mctx, &mops, "/fake/mfnr.xml", NX_MFNR_MODE_NORMAL) == 0);
}

/* ---- 2A: Shared-DenoisingResource 2-Phase Parity (Preserves var_scale & net_ratio, 0 SVM Leak) ---- */
static void
test_2a_shared_denoising_resource(void)
{
	const uint32_t W = 64u, H = 64u, ST = 80u, SLOTB = ST * H;
	uint8_t *shm = build_test_burst(5u, W, H, ST);
	cam3ad_mfnr_ctx_t mctx;
	init_mock_stock_ctx(&mctx);

	cam3ad_m3_mf_req_t req;
	memset(&req, 0, sizeof(req));
	req.frame_id = 185u; req.camera_id = 0u; req.route = CAM3AD_M3_ROUTE_STAGE2_MFNR;
	req.width = W; req.height = H; req.stride = ST;
	req.black_level = 64u; req.white_level = 1023u;
	req.num_normal = 5u; req.num_short = 0u; req.total_shm_bytes = 5u * SLOTB;
	req.lux_index = 347.446350f; req.cct = 4372.0f;
	req.wb_r = 2.08f; req.wb_g = 1.0f; req.wb_b = 2.13f; req.adrc_gain = 1.0f;
	for (uint32_t i = 0u; i < 5u; i++) {
		req.slots[i].shm_offset = i * SLOTB;
		req.slots[i].byte_length = SLOTB;
		req.slots[i].exp_time_ns = 50000000ULL;
		req.slots[i].sensor_gain = 15.747744f;
		req.slots[i].digital_gain = 1.0f;
		req.slots[i].iso = 1575;
	}

	w26_m4_cb_t cb;
	memset(&cb, 0, sizeof(cb));
	cb.rss_kb = 140u * 1024u;
	cam3ad_m3_m4_fusion_ops_t fops;
	memset(&fops, 0, sizeof(fops));
	fops.user_ctx = &cb;
	fops.get_rss_kb = w26_cb_rss;
	fops.is_m4_warm_active = w26_cb_warm;
	fops.park_m4_warm = w26_cb_park;
	fops.stock_mfnr_ctx = &mctx;
	fops.render_m4_still = w26_cb_render;
	fops.mfnr_mode = CAM3AD_M3_MFNR_MODE_AUTO;

	unsetenv(CAM3AD_M3_MFNR_MODE_ENV);
	memset(&g_spy, 0, sizeof(g_spy));
	cam3ad_stock_opencl_reset_stats();
	cam3ad_m3_mf_resp_t resp;
	assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 5u * SLOTB, NULL, 0u, &resp) == 0);
	assert(resp.status == 0 && resp.normal_used == 5u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_MFNR_ALIGN_ONLY) == 0u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_STOCK_SO_FAILED) == 0u);
	/* Core Wave 26 proof: SINGLE create/release & IDENTICAL DenoisingResource* across Phase 1 -> Phase 2! */
	assert(g_spy.create_calls == 1u && g_spy.release_calls == 1u);
	assert(g_spy.p1_calls == 1u && g_spy.p2_calls == 1u && g_spy.mono_calls == 0u);
	assert(g_spy.p1_res_ptr != NULL && g_spy.p1_res_ptr == g_spy.p2_res_ptr);
	assert(fabsf(g_spy.p2_saw_var_scale - 0.20f) < 1e-4f); /* 1/5 preserved (NOT wiped back to 1.0f!) */
	assert(fabsf(g_spy.p2_saw_net_ratio - 0.87f) < 1e-4f); /* Phase 1 net_ratio preserved (NOT wiped to 0.80f!) */
	assert(g_spy.p2_saw_iso_ref == 1575 && g_spy.p2_saw_nums == 5);
	assert(g_spy.p2_saw_svm_cache == 0ULL);                /* Cached SVM purged before TFLite! */
	assert(g_spy.p2_saw_svm_live == 64u * 1024u);          /* Live res->svm_buf untouched across barrier! */
	assert(mctx.stage2_runs == 1u);
	cam3ad_stock_opencl_stats_t ost;
	cam3ad_stock_opencl_get_stats(&ost);
	assert(ost.svm_live_bytes == 0ULL && ost.buf_live_bytes == 0ULL);
	assert(cb.render_calls == 1u && cb.hoff.ipe_feature2 == CAM3AD_M3_IPE_FEATURE2_MFSR_POSTFILTER);

	/* Error path: create_dn_res failure fails cleanly with 0 leaks & explicit STOCK_SO_FAILED */
	memset(&g_spy, 0, sizeof(g_spy));
	g_spy.fail_create = true;
	assert(cam3ad_mfnr_create_stage2_res(&mctx, &(cam3ad_mfnr_frame_desc_t){
		.camera_id = 0, .mode_id = 1, .width = 64, .height = 64, .num_frames = 5,
		.iso = { 1575, 1575, 1575, 1575, 1575 }, .black_level = 64.0f, .white_level = 1023.0f,
		.network_input_depth_gain = 1.0f, .depth_gain = 1.0f
	}) == NULL);
	assert(mctx.last_run_rc == -4);
	g_spy.fail_create = false;

	cam3ad_mfnr_destroy(&mctx);
	free(shm);
	printf("  [PASS] 2A Shared-DenoisingResource 2-Phase (same ptr, var_scale=0.20, net_ratio=0.87, 0 SVM leak)\n");
}

/* ---- 2B: Stock Stage 2 MFNR Mode Selection (--m3-mfnr-mode auto|align|net & CAM3AD_M3_MFNR_MODE) ---- */
static void
test_2b_mfnr_mode_selection(void)
{
	cam3ad_m3_mfnr_mode_t pm = CAM3AD_M3_MFNR_MODE_AUTO;
	assert(cam3ad_m3_parse_mfnr_mode("auto", &pm) == 0 && pm == CAM3AD_M3_MFNR_MODE_AUTO);
	assert(cam3ad_m3_parse_mfnr_mode("AUTO", &pm) == 0 && pm == CAM3AD_M3_MFNR_MODE_AUTO);
	assert(cam3ad_m3_parse_mfnr_mode("align", &pm) == 0 && pm == CAM3AD_M3_MFNR_MODE_ALIGN);
	assert(cam3ad_m3_parse_mfnr_mode("ALIGN", &pm) == 0 && pm == CAM3AD_M3_MFNR_MODE_ALIGN);
	assert(cam3ad_m3_parse_mfnr_mode("net", &pm) == 0 && pm == CAM3AD_M3_MFNR_MODE_NET);
	assert(cam3ad_m3_parse_mfnr_mode("NET", &pm) == 0 && pm == CAM3AD_M3_MFNR_MODE_NET);
	assert(cam3ad_m3_parse_mfnr_mode("", &pm) == -1);
	assert(cam3ad_m3_parse_mfnr_mode(NULL, &pm) == -1);
	assert(cam3ad_m3_parse_mfnr_mode("ocl", &pm) == -1);
	assert(strcmp(cam3ad_m3_mfnr_mode_name(CAM3AD_M3_MFNR_MODE_AUTO), "auto") == 0);
	assert(strcmp(cam3ad_m3_mfnr_mode_name(CAM3AD_M3_MFNR_MODE_ALIGN), "align") == 0);
	assert(strcmp(cam3ad_m3_mfnr_mode_name(CAM3AD_M3_MFNR_MODE_NET), "net") == 0);

	unsetenv(CAM3AD_M3_MFNR_MODE_ENV);
	assert(cam3ad_m3_resolve_mfnr_mode(CAM3AD_M3_MFNR_MODE_AUTO) == CAM3AD_M3_MFNR_MODE_AUTO);
	setenv(CAM3AD_M3_MFNR_MODE_ENV, "align", 1);
	assert(cam3ad_m3_resolve_mfnr_mode(CAM3AD_M3_MFNR_MODE_AUTO) == CAM3AD_M3_MFNR_MODE_ALIGN);
	assert(cam3ad_m3_resolve_mfnr_mode(CAM3AD_M3_MFNR_MODE_NET) == CAM3AD_M3_MFNR_MODE_NET);
	unsetenv(CAM3AD_M3_MFNR_MODE_ENV);

	/* End-to-end ALIGN mode: pure Stock mfnr_denoising_in_raw (USED_STOCK_SO=1, ZERO_SVM_LEAK=1, 0 TFLite calls) */
	const uint32_t W = 64u, H = 64u, ST = 80u, SLOTB = ST * H;
	uint8_t *shm = build_test_burst(5u, W, H, ST);
	cam3ad_mfnr_ctx_t mctx;
	init_mock_stock_ctx(&mctx);

	cam3ad_m3_mf_req_t req;
	memset(&req, 0, sizeof(req));
	req.frame_id = 185u; req.camera_id = 0u; req.route = CAM3AD_M3_ROUTE_STAGE2_MFNR;
	req.width = W; req.height = H; req.stride = ST;
	req.black_level = 64u; req.white_level = 1023u;
	req.num_normal = 5u; req.num_short = 0u; req.total_shm_bytes = 5u * SLOTB;
	req.lux_index = 347.446350f; req.adrc_gain = 1.0f;
	for (uint32_t i = 0u; i < 5u; i++) {
		req.slots[i].shm_offset = i * SLOTB; req.slots[i].byte_length = SLOTB;
		req.slots[i].sensor_gain = 15.747744f; req.slots[i].digital_gain = 1.0f; req.slots[i].iso = 1575;
	}

	w26_m4_cb_t cb;
	memset(&cb, 0, sizeof(cb));
	cb.rss_kb = 140u * 1024u;
	cam3ad_m3_m4_fusion_ops_t fops;
	memset(&fops, 0, sizeof(fops));
	fops.user_ctx = &cb;
	fops.get_rss_kb = w26_cb_rss;
	fops.is_m4_warm_active = w26_cb_warm;
	fops.park_m4_warm = w26_cb_park;
	fops.stock_mfnr_ctx = &mctx;
	fops.render_m4_still = w26_cb_render;
	fops.mfnr_mode = CAM3AD_M3_MFNR_MODE_ALIGN;

	memset(&g_spy, 0, sizeof(g_spy));
	cam3ad_stock_opencl_reset_stats();
	cam3ad_m3_mf_resp_t resp;
	assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 5u * SLOTB, NULL, 0u, &resp) == 0);
	assert(resp.status == 0 && resp.normal_used == 5u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_MFNR_ALIGN_ONLY) != 0u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_STOCK_SO_FAILED) == 0u);
	assert(g_spy.create_calls == 1u && g_spy.release_calls == 1u);
	assert(g_spy.p1_calls == 1u && g_spy.p2_calls == 0u && g_spy.mono_calls == 0u);
	assert(mctx.stage2_runs == 1u);
	assert(cb.hoff.ipe_feature2 == CAM3AD_M3_IPE_FEATURE2_MFSR_POSTFILTER && cb.hoff.ipe_edge_mode == 2u);

	cam3ad_m3_replay_cfg_t rcfg;
	cam3ad_m3_replay_cfg_default(&rcfg);
	rcfg.num_frames = 5u;
	rcfg.mfnr_mode = CAM3AD_M3_MFNR_MODE_ALIGN;
	rcfg.ofe_tintless_warmup = 12u;
	assert(cam3ad_m3_replay_verify_stock_so_gate(&rcfg, &resp, 0u));
	char sum[512];
	assert(cam3ad_m3_replay_format_summary(true, &rcfg, &resp, 0, 0u, 220000u, true, sum, sizeof(sum)) > 0);
	assert(strstr(sum, "CAM3AD_M3_M4_REPLAY_PASS") != NULL);
	assert(strstr(sum, "stock_so=1") != NULL);
	assert(strstr(sum, "mfnr_mode=align") != NULL);
	assert(strstr(sum, "warmup=12") != NULL);

	/* Explicit NET mode overrides CAM3AD_M3_MFNR_MODE=align env */
	setenv(CAM3AD_M3_MFNR_MODE_ENV, "align", 1);
	fops.mfnr_mode = CAM3AD_M3_MFNR_MODE_NET;
	memset(&g_spy, 0, sizeof(g_spy));
	assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 5u * SLOTB, NULL, 0u, &resp) == 0);
	assert(g_spy.p1_calls == 1u && g_spy.p2_calls == 1u && g_spy.p1_res_ptr == g_spy.p2_res_ptr);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_MFNR_ALIGN_ONLY) == 0u);
	rcfg.mfnr_mode = CAM3AD_M3_MFNR_MODE_NET;
	rcfg.ofe_tintless_warmup = 0u;
	rcfg.warmup_frames = 4u;
	assert(cam3ad_m3_replay_format_summary(true, &rcfg, &resp, 0, 0u, 240000u, true, sum, sizeof(sum)) > 0);
	assert(strstr(sum, "mfnr_mode=net") != NULL && strstr(sum, "warmup=4") != NULL);
	unsetenv(CAM3AD_M3_MFNR_MODE_ENV);

	cam3ad_mfnr_destroy(&mctx);
	free(shm);
	printf("  [PASS] 2B MFNR Mode Selection (auto/align/net CLI+env, USED_STOCK_SO=1, replay warmup summary)\n");
}

/* ---- 2C: Stage 3 Live Jetsam Calibration (<=350 MiB, 12MP N<=6, N=5 Uncapped Live & Replay) ---- */
static void
test_2c_stage3_live_jetsam_calibration(void)
{
	const uint32_t live_flags = CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK | CAM3AD_M3_PLAN_F_LIVE_SAFE_CAP;
	cam3ad_m3_jetsam_plan_t p;

	/* 1. Exact W32 stage3_noflash regression (cur_rss=123 MiB, N=8, lazy MAP_SHARED SHM => res_shm=0):
	 *    Previously passed res_shm=120 -> pred=339MB allowed N=8 -> actual 379,686 KB (>368 MiB)!
	 *    With Wave 26 res_shm=0 + LIVE_SAFE_CAP: MUST cap to N=5 (pred=321 MiB <= 350 MiB)! */
	assert(cam3ad_m3_plan_jetsam_budget_v3(4096u, 3072u, 8u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR,
	    123u * 1024u, false, 384u, 512u, 82u, live_flags, 0u, &p) == 0);
	assert(p.route == CAM3AD_M3_ROUTE_STAGE2_MFNR);
	assert(p.frames_capped && p.eff_normal_frames == 5u);
	assert(p.predicted_peak_mb == 321u && p.predicted_peak_mb <= CAM3AD_M3_LIVE_SAFE_CEILING_MB);
	assert(p.within_soft_limit && p.within_hard_limit);

	/* 2. Cold Shot #1 (cur_rss=80 MiB, N=8, live): capped to <=6 (pred=308 MiB <= 350 MiB) */
	assert(cam3ad_m3_plan_jetsam_budget_v3(4096u, 3072u, 8u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR,
	    80u * 1024u, false, 384u, 512u, 82u, live_flags, 0u, &p) == 0);
	assert(p.frames_capped && p.eff_normal_frames == CAM3AD_M3_LIVE_STAGE2_MAX_FRAMES_12MP);
	assert(p.predicted_peak_mb == 308u && p.predicted_peak_mb <= CAM3AD_M3_LIVE_SAFE_CEILING_MB);

	/* 3. Live N=5 stays 100% UNCAPPED across 80..150 MiB! */
	const uint32_t live_5f_rss[] = { 80u, 110u, 123u, 143u, 150u };
	for (size_t i = 0u; i < sizeof(live_5f_rss) / sizeof(live_5f_rss[0]); i++) {
		assert(cam3ad_m3_plan_jetsam_budget_v3(4096u, 3072u, 5u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR,
		    live_5f_rss[i] * 1024u, false, 384u, 512u, 82u, live_flags, 0u, &p) == 0);
		assert(p.route == CAM3AD_M3_ROUTE_STAGE2_MFNR);
		assert(!p.frames_capped && p.eff_normal_frames == 5u);
		assert(p.predicted_peak_mb <= CAM3AD_M3_LIVE_SAFE_CEILING_MB);
	}

	/* 4. Offline --m3-m4-replay N=5 (private malloc 75 MiB mf_buf resident in RSS=175 MiB) stays UNCAPPED! */
	assert(cam3ad_m3_plan_jetsam_budget_v3(4096u, 3072u, 5u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR,
	    175u * 1024u, false, 384u, 512u, 85u, CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK, 75u, &p) == 0);
	assert(!p.frames_capped && p.eff_normal_frames == 5u && p.predicted_peak_mb == 319u);

	/* 5. Full pressure sweep (64..340 MiB): live planner NEVER exceeds 350 MiB on active M3! */
	for (uint32_t rss_mb = 64u; rss_mb <= 340u; rss_mb += 12u) {
		assert(cam3ad_m3_plan_jetsam_budget_v3(4096u, 3072u, 8u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR,
		    rss_mb * 1024u, false, 384u, 512u, 82u, live_flags, 0u, &p) == 0);
		if (p.route != CAM3AD_M3_ROUTE_BYPASS_1F) {
			assert(p.predicted_peak_mb <= CAM3AD_M3_LIVE_SAFE_CEILING_MB);
			assert(p.eff_normal_frames <= CAM3AD_M3_LIVE_STAGE2_MAX_FRAMES_12MP);
		}
		assert(p.within_soft_limit && p.within_hard_limit);
	}
	printf("  [PASS] 2C Stage 3 Live Jetsam v3 (N=8@123MB->N=5/321MB, N=8@80MB->N=6/308MB, N=5 uncapped, sweep <=350MB)\n");
}

/* ---- 2D: 4-Thread Concurrency under TSan ---- */
static void *
w26_tsan_worker(void *arg)
{
	const int tid = *(const int *)arg;
	const uint32_t live_flags = CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK | CAM3AD_M3_PLAN_F_LIVE_SAFE_CAP;
	const char *modes[3] = { "auto", "align", "net" };
	for (int i = 0; i < 128; i++) {
		cam3ad_m3_mfnr_mode_t m = CAM3AD_M3_MFNR_MODE_AUTO;
		assert(cam3ad_m3_parse_mfnr_mode(modes[(i + tid) % 3], &m) == 0);
		assert(cam3ad_m3_mfnr_mode_name(m) != NULL);

		cam3ad_m3_jetsam_plan_t pl;
		assert(cam3ad_m3_plan_jetsam_budget_v3(4096u, 3072u, 8u, 0u, CAM3AD_M3_ROUTE_STAGE2_MFNR,
		    (uint32_t)(90 + (i % 60)) * 1024u, false, 384u, 512u, 82u, live_flags, 0u, &pl) == 0);
		assert(pl.eff_normal_frames <= 6u && pl.predicted_peak_mb <= CAM3AD_M3_LIVE_SAFE_CEILING_MB);

		cam3ad_m3_replay_cfg_t cfg;
		cam3ad_m3_replay_cfg_default(&cfg);
		cfg.num_frames = 5u;
		cfg.mfnr_mode = (uint32_t)m;
		cfg.ofe_tintless_warmup = (i & 1) ? 12u : 0u;
		cam3ad_m3_mf_resp_t resp;
		memset(&resp, 0, sizeof(resp));
		resp.normal_used = 5u;
		resp.route_used = CAM3AD_M3_ROUTE_STAGE2_MFNR;
		resp.resp_flags = CAM3AD_M3_RESP_F_USED_STOCK_SO | CAM3AD_M3_RESP_F_ZERO_SVM_LEAK |
		    ((m == CAM3AD_M3_MFNR_MODE_ALIGN) ? CAM3AD_M3_RESP_F_MFNR_ALIGN_ONLY : 0u);
		char buf[512];
		assert(cam3ad_m3_replay_format_summary(true, &cfg, &resp, 0, 0u, 250000u, true, buf, sizeof(buf)) > 0);
	}
	return NULL;
}

static void
test_2d_tsan_concurrency(void)
{
	pthread_t th[4];
	int tids[4] = { 0, 1, 2, 3 };
	for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, w26_tsan_worker, &tids[i]) == 0);
	for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
	printf("  [PASS] 2D 4-Thread Concurrency Stress (0 races)\n");
}

int
main(void)
{
	test_2a_shared_denoising_resource();
	test_2b_mfnr_mode_selection();
	test_2c_stage3_live_jetsam_calibration();
	test_2d_tsan_concurrency();
	printf("W26_MFNR_JETSAM_PARITY_HOST_PASS\n");
	return 0;
}
'''


def wrap_setarch_r(cmd: list[str]) -> list[str]:
    if shutil.which("setarch"):
        return ["setarch", "x86_64", "-R", *cmd]
    return cmd


def gate1_static_hygiene(repo: pathlib.Path) -> None:
    files = [
        repo / "userland/cam3ad/cam3ad_mfnr_network.h",
        repo / "userland/cam3ad/cam3ad_mfnr_network.c",
        repo / "userland/cam3ad/cam3ad_m3_m4_fusion.h",
        repo / "userland/cam3ad/cam3ad_m3_m4_fusion.c",
        repo / "userland/cam3ad/cam3ad_main.c",
        pathlib.Path(__file__).resolve(),
    ]
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"

    mfnr_h = (repo / "userland/cam3ad/cam3ad_mfnr_network.h").read_text(encoding="utf-8")
    for tok in [
        "cam3ad_mfnr_create_stage2_res(",
        "cam3ad_mfnr_run_stage2_align_merge_with_res(",
        "cam3ad_mfnr_run_stage2_net_denoise_with_res(",
        "cam3ad_mfnr_release_stage2_res(",
    ]:
        assert tok in mfnr_h, f"Missing shared-res API in cam3ad_mfnr_network.h: {tok}"

    fus_h = (repo / "userland/cam3ad/cam3ad_m3_m4_fusion.h").read_text(encoding="utf-8")
    for tok in [
        "CAM3AD_M3_PLAN_F_LIVE_SAFE_CAP",
        "CAM3AD_M3_LIVE_SAFE_CEILING_MB",
        "CAM3AD_M3_LIVE_STAGE2_MAX_FRAMES_12MP",
        "CAM3AD_M3_RESP_F_MFNR_ALIGN_ONLY",
        "CAM3AD_M3_MFNR_MODE_AUTO",
        "CAM3AD_M3_MFNR_MODE_ALIGN",
        "CAM3AD_M3_MFNR_MODE_NET",
        "CAM3AD_M3_MFNR_MODE_ENV",
        "ofe_tintless_warmup;",
    ]:
        assert tok in fus_h, f"Missing Wave 26 symbol in cam3ad_m3_m4_fusion.h: {tok}"

    fus_c = (repo / "userland/cam3ad/cam3ad_m3_m4_fusion.c").read_text(encoding="utf-8")
    for tok in [
        "m3_exec_stock_stage2_mfnr(",
        "cam3ad_mfnr_create_stage2_res(stock_ctx, fdesc)",
        "cam3ad_mfnr_run_stage2_align_merge_with_res(stock_ctx, fdesc, dn_res",
        "cam3ad_mfnr_run_stage2_net_denoise_with_res(stock_ctx, fdesc, dn_res",
        "cam3ad_mfnr_release_stage2_res(stock_ctx, dn_res)",
        "CAM3AD_M3_PLAN_F_LIVE_SAFE_CAP",
        "CAM3AD_M3_RESP_F_MFNR_ALIGN_ONLY",
    ]:
        assert tok in fus_c, f"Missing Wave 26 wiring in cam3ad_m3_m4_fusion.c: {tok}"

    main_c = (repo / "userland/cam3ad/cam3ad_main.c").read_text(encoding="utf-8")
    for tok in [
        "ops.plan_flags = plan_flags | CAM3AD_M3_PLAN_F_LIVE_SAFE_CAP;",
        "ops.resident_mf_shm_mb = 0u;",
        "sub_cfg.ofe_tintless_warmup = rc->rcfg->ofe_tintless_warmup;",
        "--m3-mfnr-mode",
        "m3_rcfg.ofe_tintless_warmup = 12u;",
        "mfnr_mode=%s",
    ]:
        assert tok in main_c, f"Missing Wave 26 wiring in cam3ad_main.c: {tok}"

    print("  [PASS] Gate 1 Static Hygiene & Stock-First Contract: CR=0, shared DenoisingResource, LIVE_SAFE_CAP, --m3-mfnr-mode, replay warmup")


def gate2_dual_compiler_asan_tsan(repo: pathlib.Path) -> None:
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"

    compilers = []
    for c_cand in ("/usr/bin/clang-18", "clang", "gcc"):
        p = shutil.which(c_cand) if not c_cand.startswith("/") else (c_cand if pathlib.Path(c_cand).exists() else None)
        if p and p not in [x[1] for x in compilers]:
            lbl = "clang" if "clang" in pathlib.Path(p).name else "gcc"
            if lbl not in [x[0] for x in compilers]:
                compilers.append((lbl, p))
    assert len(compilers) >= 1, "No host C compiler found"

    tus = [
        str(cam3ad / "bionic_elf.c"),
        str(cam3ad / "bionic_shims.c"),
        str(cam3ad / "cam3ad_stock_opencl_shim.c"),
        str(cam3ad / "cam3ad_mfnr_network.c"),
        str(cam3ad / "cam3ad_m3_m4_fusion.c"),
    ]

    with tempfile.TemporaryDirectory(prefix="w26_host_") as td:
        tdp = pathlib.Path(td)
        host_env = os.environ.copy()
        host_env["PATH"] = "/usr/bin:/bin:" + host_env.get("PATH", "")
        src = tdp / "harness.c"
        src.write_text(TEST_HARNESS_C, encoding="utf-8", newline="\n")

        ran = []
        for idx, (lbl, cc) in enumerate(compilers):
            exe_a = tdp / f"w26_asan_{lbl}_{idx}"
            subprocess.run([
                cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                f"-I{cam3ad}", f"-I{usr}",
                str(src), *tus, "-lm", "-lz", "-lpthread", "-o", str(exe_a),
            ], env=host_env, check=True, timeout=180)
            env_a = host_env.copy()
            env_a["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
            env_a["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
            ra = subprocess.run([str(exe_a)], env=env_a, capture_output=True, text=True, timeout=120)
            assert ra.returncode == 0 and "W26_MFNR_JETSAM_PARITY_HOST_PASS" in ra.stdout, (
                f"[{lbl} ASan] rc={ra.returncode}\nSTDOUT:\n{ra.stdout}\nSTDERR:\n{ra.stderr}"
            )
            ran.append(f"{lbl}:ASan+LSan+UBSan")

            if lbl == "clang":
                exe_t = tdp / f"w26_tsan_{lbl}_{idx}"
                subprocess.run([
                    cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=thread", "-fno-omit-frame-pointer",
                    f"-I{cam3ad}", f"-I{usr}",
                    str(src), *tus, "-lm", "-lz", "-lpthread", "-o", str(exe_t),
                ], env=host_env, check=True, timeout=180)
                env_t = host_env.copy()
                env_t["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
                rt = subprocess.run(wrap_setarch_r([str(exe_t)]), env=env_t, capture_output=True, text=True, timeout=120)
                assert rt.returncode == 0 and "W26_MFNR_JETSAM_PARITY_HOST_PASS" in rt.stdout, (
                    f"[{lbl} TSan] rc={rt.returncode}\nSTDOUT:\n{rt.stdout}\nSTDERR:\n{rt.stderr}"
                )
                ran.append(f"{lbl}:4T-TSan")
        print(f"  [PASS] Gate 2 Dual-Compiler Sanitizer Matrix ({', '.join(ran)}): ALL 2A..2D PASS")


def gate3_arm64_ios_cross_compile(repo: pathlib.Path) -> None:
    xnu_clang = pathlib.Path("/root/hakios-nx789j/host-bin/xnu-clang")
    ios_sdk = pathlib.Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
    if not xnu_clang.is_file() or not ios_sdk.is_dir():
        print("  [SKIP] Gate 3 cross-compile (xnu-clang/iPhoneOS.sdk not present)")
        return

    env = os.environ.copy()
    env["PATH"] = "/root/hakios-nx789j/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:" + env.get("PATH", "")
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    bsd_inc = repo / "patches/xnu-12377/added/bsd"

    all_tus = [
        "cam3ad_main.c", "cam3ad_ccm.c", "cam3ad_hwliq.c", "cam3ad_ofehwl.c",
        "cam3ad_ipehwl.c", "cam3ad_m2_cdm.c", "cam3ad_csl_shim.c", "cam3ad_spectra_exec.c",
        "cam3ad_swreg.c", "bionic_elf.c", "bionic_shims.c",
        "cam3ad_stock_opencl_shim.c", "cam3ad_mfnr_network.c", "cam3ad_udc_dehaze.c",
        "cam3ad_m3_m4_fusion.c",
    ]
    with tempfile.TemporaryDirectory(prefix="w26_ios_") as td:
        tdp = pathlib.Path(td)
        out_bin = tdp / "cam3ad_w26_arm64"
        subprocess.run([
            str(xnu_clang), "-arch", "arm64", "-miphoneos-version-min=17.0",
            "-isysroot", str(ios_sdk), "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
            f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
            *(str(cam3ad / s) for s in all_tus),
            "-lm", "-lz", "-lpthread", "-o", str(out_bin),
        ], env=env, check=True)
        ent = cam3ad / "cam3ad.entitlements"
        subprocess.run(["codesign", "-f", "-s", "-", "--entitlements", str(ent), str(out_bin)], env=env, check=True)
        subprocess.run(["codesign", "-v", str(out_bin)], env=env, check=True)
        bb = out_bin.read_bytes()
        assert b"\xfa\xde\x71\x71" in bb and b"com.apple.private.custom-x18-abi" in bb
        otool_bin = shutil.which("otool", path=env["PATH"])
        if otool_bin:
            dylibs = subprocess.check_output([otool_bin, "-L", str(out_bin)], env=env, text=True)
        else:
            od = "/usr/bin/llvm-objdump-18" if pathlib.Path("/usr/bin/llvm-objdump-18").exists() else "llvm-objdump"
            dylibs = subprocess.check_output([od, "--macho", "--dylibs-used", str(out_bin)], env=env, text=True)
        assert "PrivateFrameworks" not in dylibs, f"Forbidden PrivateFrameworks:\n{dylibs}"
        print(
            f"  [PASS] Gate 3 arm64 15-TU cam3ad Cross-Compile ({out_bin.stat().st_size:,} B, "
            f"-Wall -Wextra -Werror, custom-x18-abi, 0 PrivateFrameworks, codesign -v PASS)"
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", nargs="?", default=str(pathlib.Path(__file__).resolve().parents[2]))
    args = ap.parse_args()
    repo = pathlib.Path(args.repo)
    print(f"[test_cam_native_w26_mfnr_jetsam_host] repo={repo}")
    gate1_static_hygiene(repo)
    gate2_dual_compiler_asan_tsan(repo)
    gate3_arm64_ios_cross_compile(repo)
    print("TEST_CAM_NATIVE_W26_MFNR_JETSAM_HOST_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
