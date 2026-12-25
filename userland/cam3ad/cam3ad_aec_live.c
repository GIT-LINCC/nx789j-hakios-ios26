// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Live NX789J iOS 26 silicon end-to-end verification of REAL STOCK Qualcomm AEC + AECXCore:
 *   libcamxcoreutils.so (TuningDataManager) -> parses real com.zte.tuned.zte_ov50e40_aston.bin
 *   com.qti.stats.aec.so + com.qti.stats.aecxcore.so (CreateAECAlgorithm + AECSetParam + AECProcess)
 *   Outputs: genuine Stock RedMagic 10 Pro (exposure_ns, gain, LuxIndex, ADRCGain, settled)!
 */
#include "bionic_elf.h"
#include "bionic_shims.h"

#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ucontext.h>
#include <unistd.h>

static bionic_elf_ctx_t *g_dbg_ctx = NULL;

static void
crash_handler(int sig, siginfo_t *si, void *vuc)
{
	ucontext_t *uc = (ucontext_t *)vuc;
	uint64_t pc = uc->uc_mcontext->__ss.__pc;
	uint64_t lr = uc->uc_mcontext->__ss.__lr;
	uint64_t far = (uint64_t)(uintptr_t)si->si_addr;
	fprintf(stderr, "\n[CRASH sig=%d] pc=%#llx lr=%#llx far=%#llx\n",
	    sig, (unsigned long long)pc, (unsigned long long)lr, (unsigned long long)far);
	if (g_dbg_ctx != NULL) {
		for (int i = 0; i < g_dbg_ctx->num_mods; i++) {
			const bionic_elf_module_t *m = &g_dbg_ctx->mods[i];
			uint64_t lo = (uint64_t)(uintptr_t)(m->base + m->min_vaddr);
			uint64_t hi = lo + m->span_size;
			if (pc >= lo && pc < hi) {
				fprintf(stderr, "  PC in %s + %#llx\n", m->name, (unsigned long long)(pc - (uint64_t)(uintptr_t)m->base));
			}
			if (lr >= lo && lr < hi) {
				fprintf(stderr, "  LR in %s + %#llx\n", m->name, (unsigned long long)(lr - (uint64_t)(uintptr_t)m->base));
			}
		}
	}
	fflush(stderr);
	_exit(128 + sig);
}

/* ---- Stock Qualcomm AEC binary ABI structs (verified from com.qti.stats.aec.so disasm) ---- */
typedef struct {
	uint32_t size;
	uint32_t pad;
	uint64_t version;
	void    *GetCapabilities;
	void    *reserved18;
	int    (*CreateAECAlgorithm)(const void *create_info, void **out_handle);
	int    (*DestroyAECAlgorithm)(void *handle);
} chi_aec_entry_t;

typedef struct {
	int  (*Process)(void *handle, const void *input_list, void *output_list);
	int  (*GetParam)(void *handle, void *param_list);
	int  (*SetParam)(void *handle, const void *param_list);
	void  *reserved18;
	int  (*Destroy)(void *handle);
	void  *internal_ctx;
} aec_handle_t;

typedef struct {
	void    *pData;
	uint32_t size;
	uint32_t type;
} qti_tlv_in_t;

typedef struct {
	qti_tlv_in_t *entries;
	uint32_t      count;
	uint32_t      pad;
} qti_tlv_in_list_t;

typedef struct {
	void    *pData;
	uint32_t capacity;
	uint32_t actualSize;
	uint32_t outputType;
	uint32_t pad;
} qti_tlv_out_t;

typedef struct {
	qti_tlv_out_t *entries;
	uint32_t       count;
	uint32_t       pad;
} qti_tlv_out_list_t;

typedef struct {
	uint64_t rSum;
	uint64_t bSum;
	uint64_t grSum;
	uint64_t gbSum;
	uint64_t reserved;
	uint16_t rCount;
	uint16_t bCount;
	uint16_t grCount;
	uint16_t gbCount;
	uint64_t satCount;
} awb_bg_grid_56_t;

typedef struct {
	uint8_t   pad0[0x30];
	uint32_t  width;
	uint32_t  height;
	uint32_t  totalRegionCount;
	uint32_t  rgnWidth;
	uint32_t  rgnHeight;
	uint16_t  bitDepth;
	uint16_t  pad2;
	uint32_t  flags;
	uint8_t   pad3[0x10];
	uint32_t  numValidRegions;
	uint32_t  isSkipStats;
	int32_t   exposureType;
	void     *pStatsBuffer;
} awb_bg_stats_slot_t;

typedef struct {
	void     *pParameterParser;
	uint32_t *pModeInfo;
	uint32_t  numModes;
	uint32_t  pad;
} stats_chromatix_param_t;

static void
fill_bg_scene_14b(awb_bg_grid_56_t *grid, uint32_t w, uint32_t h, float rg_ratio, float bg_ratio, float g_level_10b)
{
	/* Spectra 880 AWBBG stats are 14-bit (0..16383 = 10-bit << 4) */
	const uint16_t cnt = 1024u;
	double g14 = (double)g_level_10b * 16.0;
	uint64_t g_sum = (uint64_t)(g14 * (double)cnt + 0.5);
	uint64_t r_sum = (uint64_t)(g14 * (double)rg_ratio * (double)cnt + 0.5);
	uint64_t b_sum = (uint64_t)(g14 * (double)bg_ratio * (double)cnt + 0.5);
	for (uint32_t i = 0; i < w * h; i++) {
		grid[i].rSum = r_sum;
		grid[i].bSum = b_sum;
		grid[i].grSum = g_sum;
		grid[i].gbSum = g_sum;
		grid[i].reserved = 0;
		grid[i].rCount = cnt;
		grid[i].bCount = cnt;
		grid[i].grCount = cnt;
		grid[i].gbCount = cnt;
		grid[i].satCount = 0;
	}
}

int
main(int argc, char **argv)
{
	const char *dir = (argc > 1) ? argv[1] : "/private/var/tmp/cam3a";
	char tuned_path[512];
	snprintf(tuned_path, sizeof(tuned_path), "%s/com.zte.tuned.zte_ov50e40_aston.bin", dir);

	bionic_elf_ctx_t ctx;
	if (bionic_elf_ctx_init(&ctx, dir) != 0) {
		fprintf(stderr, "ctx_init failed\n");
		return 1;
	}
	g_dbg_ctx = &ctx;
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = crash_handler;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGSEGV, &sa, NULL);
	sigaction(SIGBUS, &sa, NULL);
	sigaction(SIGILL, &sa, NULL);
	ctx.verbose = false;
	bionic_shims_set_camx_log(1);
	bionic_shims_register(&ctx);

	bionic_elf_module_t *m_cpp  = bionic_elf_load(&ctx, "libc++.so");
	bionic_elf_module_t *m_com  = bionic_elf_load(&ctx, "com.qti.stats.common.so");
	bionic_elf_module_t *m_cv   = bionic_elf_load(&ctx, "libopencv3a.so");
	bionic_elf_module_t *m_cu   = bionic_elf_load(&ctx, "libcamxcoreutils.so");
	bionic_elf_module_t *m_aecx = bionic_elf_load(&ctx, "com.qti.stats.aecxcore.so");
	bionic_elf_module_t *m_aec  = bionic_elf_load(&ctx, "com.qti.stats.aec.so");
	if (!m_cpp || !m_com || !m_cv || !m_cu || !m_aecx || !m_aec) {
		fprintf(stderr, "Failed loading modules\n");
		return 2;
	}

	/* 1. Parse real com.zte.tuned.zte_ov50e40_aston.bin via stock TuningDataManager */
	typedef void *(*tdm_create_fn)(void);
	typedef int   (*tdm_load_fn)(void *self, const char *path);
	typedef int   (*tdm_tree_fn)(void *self);
	typedef void *(*tdm_get_fn)(void *self);

	tdm_create_fn fn_tdm_create = (tdm_create_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager6CreateEv");
	tdm_load_fn   fn_tdm_load   = (tdm_load_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager17LoadTunedDataFileEPKc");
	tdm_tree_fn   fn_tdm_tree   = (tdm_tree_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager19CreateTunedModeTreeEv");
	tdm_get_fn    fn_tdm_get    = (tdm_get_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager12GetChromatixEv");

	void *tdm = fn_tdm_create();
	int rc_load = fn_tdm_load(tdm, tuned_path);
	int rc_tree = fn_tdm_tree(tdm);
	void *chromatix_pp = fn_tdm_get(tdm);
	printf("[TDM] rc_load=%d rc_tree=%d chromatix_pp=%p\n", rc_load, rc_tree, chromatix_pp);
	fflush(stdout);
	if (chromatix_pp == NULL) return 3;

	/* 2. ChiAECAlgorithmEntry + CreateAECAlgorithm */
	typedef void (*aec_entry_fn)(chi_aec_entry_t *);
	aec_entry_fn fn_entry = (aec_entry_fn)bionic_elf_sym(m_aec, "ChiAECAlgorithmEntry");
	chi_aec_entry_t entry;
	memset(&entry, 0, sizeof(entry));
	entry.size = sizeof(entry);
	fn_entry(&entry);
	printf("[AEC] ChiAECAlgorithmEntry OK: Create=%p Destroy=%p\n",
	    (void *)entry.CreateAECAlgorithm, (void *)entry.DestroyAECAlgorithm);
	fflush(stdout);

	uint32_t mode_pairs[14] = {
		0, 0,   /* Mode */
		1, 1,   /* SensorMode=1 */
		2, 0,   /* Usecase */
		3, 0,   /* Feature1 */
		4, 0,   /* Feature2 */
		5, 0,   /* Scene */
		6, 0,   /* Effect */
	};
	stats_chromatix_param_t ch_param = { chromatix_pp, mode_pairs, 7u, 0u };
	uint32_t cam_info[8] = { 0, 0, 0, 0, 0, 0, 0, 0 }; /* [1]=cameraId=0 */
	void *log_cb = bionic_shims_get_stats_log_cb();

	/* AEC create_info: [0] type=0 log_cb, [1] type=3 cam_info, [2] type=4 StatsTuningData (0x18B) */
	qti_tlv_in_t create_entries[5] = {
		{ log_cb,    sizeof(log_cb),   0u },
		{ NULL,      0u,               1u },
		{ NULL,      0u,               2u },
		{ cam_info,  sizeof(cam_info), 3u },
		{ &ch_param, sizeof(ch_param), 4u },
	};
	qti_tlv_in_list_t create_info = { create_entries, 5u, 0u };

	aec_handle_t *aec = NULL;
	int rc_cr = entry.CreateAECAlgorithm(&create_info, (void **)&aec);
	printf("[AEC] CreateAECAlgorithm rc=%d handle=%p (Process=%p GetParam=%p SetParam=%p)\n",
	    rc_cr, (void *)aec,
	    aec ? (void *)aec->Process : NULL,
	    aec ? (void *)aec->GetParam : NULL,
	    aec ? (void *)aec->SetParam : NULL);
	fflush(stdout);
	if (rc_cr != 0 || aec == NULL) return 4;

	/* 3. SetParam: OperationMode (1), ChromatixData (2), FPSRange (8), SensorInfo (19), CameraInfo (20) */
	uint32_t op_mode = 0u; /* Preview */
	float fps_range[2] = { 15.0f, 30.0f };

	uint8_t sensor_info[0x98];
	memset(sensor_info, 0, sizeof(sensor_info));
	uint32_t max_lines = 30000u;
	float max_gain = 64.0f, min_gain = 1.0f;
	uint64_t pclk_hz = 1440000000ULL;
	uint32_t llp = 14976u; /* ~10.4us/line */
	uint32_t sw = 4096u, sh = 3072u;
	float f_num = 1.7f, focal = 4.64f;
	uint64_t min_exp_ns = 10400ULL;
	double iso100_gain = 1.0;
	memcpy(sensor_info + 0x00, &sw, 4);
	memcpy(sensor_info + 0x04, &sh, 4);
	memcpy(sensor_info + 0x0c, &max_lines, 4);
	memcpy(sensor_info + 0x10, &max_gain, 4);
	memcpy(sensor_info + 0x14, &min_gain, 4);
	memcpy(sensor_info + 0x18, &pclk_hz, 8);
	memcpy(sensor_info + 0x20, &llp, 4);
	memcpy(sensor_info + 0x30, &sw, 4);
	memcpy(sensor_info + 0x34, &sh, 4);
	memcpy(sensor_info + 0x3c, &f_num, 4);
	memcpy(sensor_info + 0x48, &focal, 4);
	memcpy(sensor_info + 0x50, &min_exp_ns, 8);
	memcpy(sensor_info + 0x88, &iso100_gain, 8);

	uint32_t cam_role[4] = { 0, 0, 0, 0 };
	uint32_t crop_win[4] = { 0, 0, 4096u, 3072u };

	qti_tlv_in_t sp_entries[6] = {
		{ &op_mode,    sizeof(op_mode),     1u },
		{ &ch_param,   sizeof(ch_param),    2u },
		{ fps_range,   sizeof(fps_range),   8u },
		{ sensor_info, sizeof(sensor_info), 19u },
		{ cam_role,    sizeof(cam_role),    20u },
		{ crop_win,    sizeof(crop_win),    25u },
	};
	qti_tlv_in_list_t sp_list = { sp_entries, 6u, 0u };
	int rc_sp = aec->SetParam(aec, &sp_list);
	printf("[AEC] SetParam(OpMode+Chromatix+FPS+Sensor+CamInfo+Crop) rc=%d\n", rc_sp);
	fflush(stdout);

	/* 3b. Query StartExposure via GetParam(paramType=1) with all 5 outputs (types 0,1,2,3,16)
	 *     to seed AECXCore history->hasStartExposure = 1! */
	uint8_t start_out0[1024], start_exp_arr[512], start_out2[64], start_out3[64], start_out16[256];
	memset(start_out0, 0, sizeof(start_out0));
	memset(start_exp_arr, 0, sizeof(start_exp_arr));
	memset(start_out2, 0, sizeof(start_out2));
	memset(start_out3, 0, sizeof(start_out3));
	memset(start_out16, 0, sizeof(start_out16));
	struct {
		void    *pArray;
		uint32_t count;
		uint32_t elemSize;
		uint64_t reserved;
	} start_out1_desc = { start_exp_arr, 4u, 64u, 0ULL };
	qti_tlv_out_t gp_outs[5] = {
		{ start_out0,      sizeof(start_out0),      0u, 0u,  0u },
		{ &start_out1_desc, sizeof(start_out1_desc), 0u, 1u,  0u },
		{ start_out2,      sizeof(start_out2),      0u, 2u,  0u },
		{ start_out3,      sizeof(start_out3),      0u, 3u,  0u },
		{ start_out16,     sizeof(start_out16),     0u, 16u, 0u },
	};
	struct {
		uint32_t       paramType;
		uint32_t       pad0;
		qti_tlv_in_t  *inEntries;
		uint32_t       inCount;
		uint32_t       pad1;
		qti_tlv_out_t *outEntries;
		uint32_t       outCount;
		uint32_t       pad2;
	} gp_start;
	memset(&gp_start, 0, sizeof(gp_start));
	gp_start.paramType = 1u; /* AECAlgoGetParamStartExposure */
	gp_start.outEntries = gp_outs;
	gp_start.outCount = 5u;
	int rc_gp = aec->GetParam(aec, &gp_start);
	printf("[AEC] GetParam(StartExposure) rc=%d | sz=(%u,%u,%u,%u,%u)\n",
	    rc_gp, gp_outs[0].actualSize, gp_outs[1].actualSize, gp_outs[2].actualSize,
	    gp_outs[3].actualSize, gp_outs[4].actualSize);
	fflush(stdout);

	/* 4. Run AECProcess across Bright / Indoor / Dim scenes with 14-bit Spectra 880 AWBBG! */
	awb_bg_grid_56_t *grid = calloc(64u * 48u, sizeof(awb_bg_grid_56_t));
	uint8_t *out0_buf = calloc(1, 2048);
	uint8_t *out1_buf = calloc(1, 512);
	uint8_t *out2_buf = calloc(1, 64);
	uint8_t *out3_buf = calloc(1, 64);
	struct {
		uint32_t exposureType;
		uint32_t pad0;
		uint64_t exposureTimeNs;
		float    linearGain;
		float    sensitivity;
		float    deltaEV;
		uint32_t pad1;
		float    ispGain;
		float    digitalGain;
	} exp_items[4];
	_Static_assert(sizeof(exp_items[0]) == 0x28, "aec_exposure_item must be 40B");
	struct {
		void    *pArray;
		uint32_t count;
		uint32_t elemSize;
		uint64_t reserved;
	} exp_desc = { exp_items, 4u, sizeof(exp_items[0]), 0ULL };

	qti_tlv_out_t out_entries[5] = {
		{ out0_buf,  2048u,            0u, 0u, 0u },
		{ out1_buf,  512u,             0u, 1u, 0u },
		{ out2_buf,  64u,              0u, 2u, 0u },
		{ out3_buf,  64u,              0u, 3u, 0u },
		{ &exp_desc, sizeof(exp_desc), 0u, 4u, 0u },
	};
	qti_tlv_out_list_t out_list = { out_entries, 5u, 0u };

	struct {
		const char *label;
		float g10;
	} scenes[3] = {
		{ "Bright Daylight (g10=650)", 650.0f },
		{ "Indoor Normal (g10=200)",   200.0f },
		{ "Low Light (g10=35)",         35.0f },
	};

	uint64_t frame_id = 10;
	for (int s = 0; s < 3; s++) {
		fill_bg_scene_14b(grid, 64, 48, 0.43f, 0.48f, scenes[s].g10);
		awb_bg_stats_slot_t slots[4];
		memset(slots, 0, sizeof(slots));
		slots[0].width = 64u;
		slots[0].height = 48u;
		slots[0].totalRegionCount = 64u * 48u;
		slots[0].rgnWidth = 64u;
		slots[0].rgnHeight = 64u;
		slots[0].bitDepth = 14u;
		slots[0].numValidRegions = 64u * 48u;
		slots[0].isSkipStats = 0u;
		slots[0].flags = 0u;
		slots[0].exposureType = 0;
		slots[0].pStatsBuffer = grid;
		slots[1].exposureType = -1;
		slots[2].exposureType = -1;
		slots[3].exposureType = -1;

		uint64_t hdr[3] = { frame_id, frame_id, frame_id };
		int rc_pr = 0;
		for (int iter = 0; iter < 10; iter++, frame_id++) {
			memset(exp_items, 0, sizeof(exp_items));
			qti_tlv_in_t fid_sp = { &frame_id, sizeof(frame_id), 41u };
			qti_tlv_in_list_t fid_list = { &fid_sp, 1u, 0u };
			(void)aec->SetParam(aec, &fid_list);
			hdr[0] = frame_id;
			hdr[1] = frame_id;
			hdr[2] = frame_id + 2u;
			qti_tlv_in_t in_entries[2] = {
				{ hdr,   sizeof(hdr),   0u },
				{ slots, sizeof(slots), 1u },
			};
			qti_tlv_in_list_t in_list = { in_entries, 2u, 0u };
			rc_pr = aec->Process(aec, &in_list, &out_list);
		}
		const float *f1 = (const float *)out1_buf;
		const uint32_t *u1 = (const uint32_t *)out1_buf;
		const float *f0 = (const float *)out0_buf;
		printf("[AEC SCENE %d: %s] rc=%d | Lux=%.2f ISO=%u luma=%.2f | Safe/Short: ET=%.3fms Gain=%.3fx ispG=%.3f | Long: ET=%.3fms Gain=%.3fx ispG=%.3f | Mid: ET=%.3fms Gain=%.3fx\n",
		    s, scenes[s].label, rc_pr,
		    f1[4], u1[5], f0[7],
		    (double)exp_items[0].exposureTimeNs * 1e-6, exp_items[0].linearGain, exp_items[0].ispGain,
		    (double)exp_items[1].exposureTimeNs * 1e-6, exp_items[1].linearGain, exp_items[1].ispGain,
		    (double)exp_items[2].exposureTimeNs * 1e-6, exp_items[2].linearGain);
		fflush(stdout);
	}

	free(out0_buf);
	free(out1_buf);
	free(out2_buf);
	free(out3_buf);
	free(grid);
	bionic_elf_ctx_destroy(&ctx);
	printf("CAM3AD_AEC_LIVE_DONE\n");
	return 0;
}
