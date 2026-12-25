// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Live NX789J iOS 26 silicon end-to-end verification of REAL STOCK Qualcomm AWB:
 *   libcamxcoreutils.so (TuningDataManager) -> parses real com.zte.tuned.zte_ov50e40_aston.bin
 *   com.qti.stats.awb.so (CreateAWBAlgorithm + AWBSetParam + AWBProcess)
 *   Outputs: genuine Stock RedMagic 10 Pro (rGain, gGain, bGain), CCT, and 3x3 CCM!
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

/* ---- Stock Qualcomm AWB binary ABI structs (verified from com.qti.stats.awb.so disasm) ---- */
typedef struct {
	uint32_t size;
	uint32_t pad;
	uint64_t version;
	void    *GetCapabilities;
	void    *reserved18;
	int    (*CreateAWBAlgorithm)(const void *create_info, void **out_handle);
	int    (*DestroyAWBAlgorithm)(void *handle);
} chi_awb_entry_t;

typedef struct {
	int  (*Process)(void *handle, const void *input_list, void *output_list);
	int  (*SetParam)(void *handle, const void *param_list);
	int  (*GetParam)(void *handle, void *param_list);
	void  *reserved18;
	int  (*Callback)(void *handle);
	void  *internal_ctx;
	uint8_t refcount;
	uint8_t pad[3];
	uint32_t camera_id;
} awb_handle_t;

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

/* 56-byte (0x38) hardware AWBBG per-grid record (CStatParserV1::GetStat @ 0x11d394) */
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

/* 112-byte (0x70) AWBBGStatsData slot; AWBProcess input dataType=1 expects 4 x 0x70 = 0x1c0 */
typedef struct {
	uint8_t   pad0[0x30];
	uint32_t  width;
	uint32_t  height;
	uint8_t   pad1[0x0c];
	uint16_t  bitDepth;
	uint16_t  pad2;
	uint32_t  flags;
	uint8_t   pad3[0x18];
	int32_t   exposureType;
	void     *pStatsBuffer;
} awb_bg_stats_slot_t;

_Static_assert(sizeof(awb_bg_grid_56_t) == 0x38, "grid must be 56B");
_Static_assert(sizeof(awb_bg_stats_slot_t) == 0x70, "slot must be 112B");

typedef struct {
	void     *pParameterParser;
	uint32_t *pModeInfo;
	uint32_t  numModes;
	uint32_t  pad;
} awb_chromatix_param_t;

static void
fill_bg_scene(awb_bg_grid_56_t *grid, uint32_t w, uint32_t h, float rg_ratio, float bg_ratio, float g_level_10b)
{
	/* Each 64x48 grid cell covers (4096/64)*(3072/48) = 64x64 = 4096 pixels => 1024 per Bayer channel */
	const uint16_t cnt = 1024u;
	uint64_t g_sum = (uint64_t)((double)g_level_10b * (double)cnt + 0.5);
	uint64_t r_sum = (uint64_t)((double)g_level_10b * (double)rg_ratio * (double)cnt + 0.5);
	uint64_t b_sum = (uint64_t)((double)g_level_10b * (double)bg_ratio * (double)cnt + 0.5);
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

	bionic_elf_module_t *m_cpp = bionic_elf_load(&ctx, "libc++.so");
	bionic_elf_module_t *m_com = bionic_elf_load(&ctx, "com.qti.stats.common.so");
	bionic_elf_module_t *m_cu  = bionic_elf_load(&ctx, "libcamxcoreutils.so");
	bionic_elf_module_t *m_awb = bionic_elf_load(&ctx, "com.qti.stats.awb.so");
	if (!m_cpp || !m_com || !m_cu || !m_awb) {
		fprintf(stderr, "Failed loading modules\n");
		return 2;
	}

	/* 1. Load & parse real com.zte.tuned.zte_ov50e40_aston.bin via stock TuningDataManager */
	typedef void *(*tdm_create_fn)(void);
	typedef int   (*tdm_load_fn)(void *self, const char *path);
	typedef int   (*tdm_tree_fn)(void *self);
	typedef void *(*tdm_get_fn)(void *self);

	tdm_create_fn fn_tdm_create = (tdm_create_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager6CreateEv");
	tdm_load_fn   fn_tdm_load   = (tdm_load_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager17LoadTunedDataFileEPKc");
	tdm_tree_fn   fn_tdm_tree   = (tdm_tree_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager19CreateTunedModeTreeEv");
	tdm_get_fn    fn_tdm_get    = (tdm_get_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager12GetChromatixEv");
	printf("[TDM] syms create=%p load=%p tree=%p get=%p\n",
	    (void *)fn_tdm_create, (void *)fn_tdm_load, (void *)fn_tdm_tree, (void *)fn_tdm_get);
	fflush(stdout);

	void *tdm = fn_tdm_create();
	int rc_load = fn_tdm_load(tdm, tuned_path);
	int rc_tree = fn_tdm_tree(tdm);
	void *chromatix_pp = fn_tdm_get(tdm);
	printf("[TDM] tdm=%p rc_load=%d rc_tree=%d chromatix_pp=%p\n", tdm, rc_load, rc_tree, chromatix_pp);
	fflush(stdout);
	if (chromatix_pp == NULL) {
		fprintf(stderr, "FAIL: chromatix_pp is NULL!\n");
		return 3;
	}

	/* 2. Entry + CreateAWBAlgorithm (create_info is a qti_tlv_in_list_t where
	 *    entries[0]=type 0 StatsTuningData (24B: {ParameterParser*, modePairs*, numModes}),
	 *    entries[1].pData (+0x10) = log_cb, entries[5].pData (+0x50) = cam_info!) */
	typedef void (*awb_entry_fn)(chi_awb_entry_t *);
	awb_entry_fn fn_entry = (awb_entry_fn)bionic_elf_sym(m_awb, "ChiAWBAlgorithmEntry");
	chi_awb_entry_t entry;
	memset(&entry, 0, sizeof(entry));
	entry.size = sizeof(entry);
	fn_entry(&entry);
	printf("[AWB] ChiAWBAlgorithmEntry OK: Create=%p Destroy=%p\n",
	    (void *)entry.CreateAWBAlgorithm, (void *)entry.DestroyAWBAlgorithm);
	fflush(stdout);

	/* 7 mode pairs {type, value}: SensorMode=1 (4096x3072), Usecase=0 (Preview/Snapshot), Feature1/2=0, Scene=0, Effect=0 */
	uint32_t mode_pairs[14] = {
		0, 0,   /* Mode */
		1, 1,   /* Sensor mode / value */
		2, 0,   /* Usecase */
		3, 0,   /* Feature1 */
		4, 0,   /* Feature2 */
		5, 0,   /* Scene */
		6, 0,   /* Effect */
	};
	awb_chromatix_param_t ch_param;
	ch_param.pParameterParser = chromatix_pp;
	ch_param.pModeInfo = mode_pairs;
	ch_param.numModes = 7;
	ch_param.pad = 0;

	uint32_t cam_info[8] = { 0, 0, 0, 0, 0, 0, 0, 0 }; /* [1]=cameraId=0 */
	void *log_cb = bionic_shims_get_stats_log_cb();

	qti_tlv_in_t create_entries[6] = {
		{ &ch_param, sizeof(ch_param), 0u }, /* [0] +0x00: StatsTuningData (size=0x18, type=0) */
		{ log_cb,    sizeof(log_cb),   1u }, /* [1] +0x10: log callback */
		{ NULL,      0u,               2u }, /* [2] +0x20 */
		{ NULL,      0u,               3u }, /* [3] +0x30 */
		{ NULL,      0u,               4u }, /* [4] +0x40 */
		{ cam_info,  sizeof(cam_info), 5u }, /* [5] +0x50: cam_info (cam_info[1]=cameraId) */
	};
	qti_tlv_in_list_t create_info = { create_entries, 6u, 0u };

	awb_handle_t *awb = NULL;
	int rc_cr = entry.CreateAWBAlgorithm(&create_info, (void **)&awb);
	printf("[AWB] CreateAWBAlgorithm rc=%d handle=%p (Process=%p SetParam=%p GetParam=%p)\n",
	    rc_cr, (void *)awb,
	    awb ? (void *)awb->Process : NULL,
	    awb ? (void *)awb->SetParam : NULL,
	    awb ? (void *)awb->GetParam : NULL);
	fflush(stdout);
	if (rc_cr != 0 || awb == NULL) {
		return 4;
	}

	/* 3. SetParam: SensorInfo (2), ChromatixData (4), CameraInfo (16), StatsWindow (3) */
	uint8_t sensor_info[0x98];
	memset(sensor_info, 0, sizeof(sensor_info));
	uint32_t sw = 4096u, sh = 3072u;
	float focal = 4.64f;
	memcpy(sensor_info + 0x00, &sw, 4);
	memcpy(sensor_info + 0x04, &sh, 4);
	memcpy(sensor_info + 0x48, &focal, 4);

	uint32_t cam_role_info[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
	uint32_t stats_win[8] = { 0, 0, 4096, 3072, 0, 0, 0, 0 };

	qti_tlv_in_t sp_entries[4] = {
		{ sensor_info,   sizeof(sensor_info),   2u }, /* AWBSetParamTypeSensorInfo */
		{ &ch_param,     sizeof(ch_param),      4u }, /* AWBSetParamTypeChromatixData */
		{ cam_role_info, sizeof(cam_role_info), 16u }, /* AWBSetParamTypeCameraInfo */
		{ stats_win,     sizeof(stats_win),     3u }, /* AWBSetParamTypeStatsWindow */
	};
	qti_tlv_in_list_t sp_list = { sp_entries, 4u, 0u };
	int rc_sp = awb->SetParam(awb, &sp_list);
	printf("[AWB] SetParam(Sensor+Chromatix+CamInfo+StatsWin) rc=%d\n", rc_sp);
	fflush(stdout);

	/* 4. Run AWBProcess on 3 distinct illuminant scenes (D65 gray, 2800K warm, 7500K cool)! */
	awb_bg_grid_56_t *grid = calloc(64u * 48u, sizeof(awb_bg_grid_56_t));
	struct {
		const char *label;
		float rg;
		float bg;
		float g10;
	} scenes[3] = {
		{ "D65 Neutral Gray (OV50E40 golden 436/492)", 436.0f / 1024.0f, 492.0f / 1024.0f, 240.0f },
		{ "2800K Warm Incandescent",                   0.72f,            0.25f,            200.0f },
		{ "7500K Cool Shade",                          0.32f,            0.68f,            260.0f },
	};

	uint64_t frame_id = 1;
	for (int s = 0; s < 3; s++) {
		fill_bg_scene(grid, 64, 48, scenes[s].rg, scenes[s].bg, scenes[s].g10);
		awb_bg_stats_slot_t slots[4];
		memset(slots, 0, sizeof(slots));
		slots[0].width = 64u;
		slots[0].height = 48u;
		slots[0].bitDepth = 10u;
		slots[0].flags = 0u;
		slots[0].exposureType = 0;
		slots[0].pStatsBuffer = grid;
		slots[1].exposureType = -1;
		slots[2].exposureType = -1;
		slots[3].exposureType = -1;

		/* AECInfo (0x20B): luxIndex, gain, expTime, ... */
		float aec_info[8] = { 280.0f, 1.5f, 0.016f, 1.0f, 1.0f, 0.0f, 0.0f, 0.0f };

		float out_gains[3] = { 0, 0, 0 };
		uint32_t out_cct = 0;
		int32_t out_dec = -1;
		uint32_t out_state = 0;
		struct { float m[9]; uint32_t valid; } out_ccm;
		memset(&out_ccm, 0, sizeof(out_ccm));

		qti_tlv_out_t out_entries[5] = {
			{ out_gains,  sizeof(out_gains), 0, 1u,  0 }, /* RGB gains */
			{ &out_cct,   sizeof(out_cct),   0, 2u,  0 }, /* CCT */
			{ &out_dec,   sizeof(out_dec),   0, 3u,  0 }, /* Final decision */
			{ &out_state, sizeof(out_state), 0, 6u,  0 }, /* State */
			{ &out_ccm,   sizeof(out_ccm),   0, 11u, 0 }, /* 3x3 CCM */
		};
		qti_tlv_out_list_t out_list = { out_entries, 5u, 0u };

		int rc_pr = 0;
		for (int iter = 0; iter < 5; iter++, frame_id++) {
			qti_tlv_in_t in_entries[3] = {
				{ &frame_id, sizeof(frame_id), 0u },
				{ slots,     sizeof(slots),    1u },
				{ aec_info,  sizeof(aec_info), 2u },
			};
			qti_tlv_in_list_t in_list = { in_entries, 3u, 0u };
			rc_pr = awb->Process(awb, &in_list, &out_list);
		}
		printf("[SCENE %d: %s] rc=%d | Gains=(R=%.4f G=%.4f B=%.4f) | CCT=%uK | dec=%d state=%u | CCM(v=%u)=[%.3f %.3f %.3f; %.3f %.3f %.3f; %.3f %.3f %.3f]\n",
		    s, scenes[s].label, rc_pr,
		    out_gains[0], out_gains[1], out_gains[2],
		    out_cct, out_dec, out_state, out_ccm.valid,
		    out_ccm.m[0], out_ccm.m[1], out_ccm.m[2],
		    out_ccm.m[3], out_ccm.m[4], out_ccm.m[5],
		    out_ccm.m[6], out_ccm.m[7], out_ccm.m[8]);
		fflush(stdout);
	}

	free(grid);
	bionic_elf_ctx_destroy(&ctx);
	printf("CAM3AD_AWB_LIVE_DONE\n");
	return 0;
}
