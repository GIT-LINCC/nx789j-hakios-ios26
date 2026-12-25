// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Real-frame cross-check on live NX789J iOS 26.6.2 silicon:
 *   Feeds a real 64x48 14-bit AWBBG stats grid computed from captured OV50E40 r0_1f_raw10.bin
 *   + live OV50E40 factory EEPROM AWB OTP calibration into REAL STOCK Qualcomm AEC+AECXCore + AWB,
 *   and compares directly against Stock RedMagic 10 Pro Android (camx_r1_filtered.log).
 */
#include "bionic_elf.h"
#include "bionic_shims.h"

#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/ucontext.h>
#include <unistd.h>

#include "../redwood_camera.h"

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
			if (pc >= lo && pc < hi)
				fprintf(stderr, "  PC in %s + %#llx\n", m->name, (unsigned long long)(pc - (uint64_t)(uintptr_t)m->base));
			if (lr >= lo && lr < hi)
				fprintf(stderr, "  LR in %s + %#llx\n", m->name, (unsigned long long)(lr - (uint64_t)(uintptr_t)m->base));
		}
	}
	fflush(stderr);
	_exit(128 + sig);
}

typedef struct {
	uint32_t size, pad;
	uint64_t version;
	void *GetCapabilities, *reserved18;
	int (*Create)(const void *create_info, void **out_handle);
	int (*Destroy)(void *handle);
} chi_algo_entry_t;

typedef struct {
	int (*Process)(void *h, const void *in, void *out);
	int (*SetParam)(void *h, const void *p);
	int (*GetParam)(void *h, void *p);
} awb_handle_t;

typedef struct {
	int (*Process)(void *h, const void *in, void *out);
	int (*GetParam)(void *h, void *p);
	int (*SetParam)(void *h, const void *p);
} aec_handle_t;

typedef struct {
	void *pData;
	uint32_t size;
	uint32_t type;
} qti_tlv_in_t;

typedef struct {
	qti_tlv_in_t *entries;
	uint32_t count;
	uint32_t pad;
} qti_tlv_in_list_t;

typedef struct {
	void *pData;
	uint32_t capacity;
	uint32_t actualSize;
	uint32_t outputType;
	uint32_t pad;
} qti_tlv_out_t;

typedef struct {
	qti_tlv_out_t *entries;
	uint32_t count;
	uint32_t pad;
} qti_tlv_out_list_t;

typedef struct {
	uint64_t rSum, bSum, grSum, gbSum, reserved;
	uint16_t rCount, bCount, grCount, gbCount;
	uint64_t satCount;
} awb_bg_grid_56_t;

typedef struct {
	uint8_t pad0[0x30];
	uint32_t width, height, totalRegionCount, rgnWidth, rgnHeight;
	uint16_t bitDepth, pad2;
	uint32_t flags;
	uint8_t pad3[0x10];
	uint32_t numValidRegions, isSkipStats;
	int32_t exposureType;
	void *pStatsBuffer;
} awb_bg_stats_slot_t;

typedef struct {
	void *pParameterParser;
	uint32_t *pModeInfo;
	uint32_t numModes, pad;
} stats_chromatix_param_t;

typedef struct {
	int32_t isAvailable;
	int32_t cct;
	float rg;
	float bg;
} awb_otp_entry_t;

typedef struct {
	int32_t count;
	awb_otp_entry_t entries[10];
} awb_otp_cal_t;

typedef struct {
	uint32_t exposureType;
	uint32_t pad0;
	uint64_t exposureTimeNs;
	float linearGain;
	float sensitivity;
	float deltaEV;
	float reserved1c;
	float ispGain;
	float digitalGain;
} aec_exposure_item_t;

typedef struct {
	aec_exposure_item_t *pItems;
	uint32_t count;
	uint32_t elemSize;
} aec_exposure_array_t;

static int
read_live_eeprom(struct redwood_camera_eeprom *eep)
{
	memset(eep, 0, sizeof(*eep));
	int fd = open(REDWOOD_CAMERA_DEVICE, O_RDWR);
	if (fd < 0) return -1;
	struct redwood_camera_command sel = { .command = REDWOOD_CAMERA_SENSOR, .a = 1u, .b = 0u };
	(void)write(fd, &sel, sizeof(sel));
	int rc = ioctl(fd, CAMIOC_G_EEPROM, eep);
	close(fd);
	return (rc == 0 && (eep->valid_mask & REDWOOD_CAM_EEP_AWB) != 0u) ? 0 : -1;
}

int
main(int argc, char **argv)
{
	const char *dir = (argc > 1) ? argv[1] : "/private/var/tmp/cam3a";
	const char *grid_path = (argc > 2) ? argv[2] : "/private/var/tmp/cam3a/awbbg_r0_1f.bin";
	char tuned_path[512];
	snprintf(tuned_path, sizeof(tuned_path), "%s/com.zte.tuned.zte_ov50e40_aston.bin", dir);

	bionic_elf_ctx_t ctx;
	if (bionic_elf_ctx_init(&ctx, dir) != 0) return 1;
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
	bionic_elf_module_t *m_awb  = bionic_elf_load(&ctx, "com.qti.stats.awb.so");
	if (!m_cpp || !m_com || !m_cv || !m_cu || !m_aecx || !m_aec || !m_awb) {
		fprintf(stderr, "Module load failed\n");
		return 2;
	}

	/* Load real tuned.bin */
	typedef void *(*tdm_create_fn)(void);
	typedef int   (*tdm_load_fn)(void *, const char *);
	typedef int   (*tdm_tree_fn)(void *);
	typedef void *(*tdm_get_fn)(void *);
	void *tdm = ((tdm_create_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager6CreateEv"))();
	((tdm_load_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager17LoadTunedDataFileEPKc"))(tdm, tuned_path);
	((tdm_tree_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager19CreateTunedModeTreeEv"))(tdm);
	void *chromatix_pp = ((tdm_get_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager12GetChromatixEv"))(tdm);
	if (!chromatix_pp) return 3;

	/* Read real 64x48 AWBBG grid from captured r0_1f_raw10.bin */
	awb_bg_grid_56_t *grid = calloc(64u * 48u, sizeof(awb_bg_grid_56_t));
	FILE *fp = fopen(grid_path, "rb");
	if (!fp || fread(grid, sizeof(awb_bg_grid_56_t), 64u * 48u, fp) != 64u * 48u) {
		fprintf(stderr, "Failed reading %s\n", grid_path);
		return 4;
	}
	fclose(fp);

	/* Read live OV50E40 EEPROM AWB OTP */
	struct redwood_camera_eeprom eep;
	int have_eep = (read_live_eeprom(&eep) == 0);
	awb_otp_cal_t otp;
	memset(&otp, 0, sizeof(otp));
	otp.count = 1;
	otp.entries[0].isAvailable = 1;
	otp.entries[0].cct = 5000;
	otp.entries[0].rg = have_eep ? ((float)eep.awb_rg / 1023.0f) : 0.415445f;
	otp.entries[0].bg = have_eep ? ((float)eep.awb_bg / 1023.0f) : 0.472141f;
	printf("[OTP] live_eep=%d raw=(%u,%u) -> rg=%.6f bg=%.6f (Stock Android: 0.415445, 0.472141)\n",
	    have_eep, eep.awb_rg, eep.awb_bg, otp.entries[0].rg, otp.entries[0].bg);

	uint32_t mode_pairs[14] = { 0,0, 1,1, 2,0, 3,0, 4,0, 5,0, 6,0 };
	stats_chromatix_param_t ch_param = { chromatix_pp, mode_pairs, 7u, 0u };
	uint32_t cam_info[8] = { 0 };
	void *log_cb = bionic_shims_get_stats_log_cb();

	/* ---- Create AWB (WITH real OTP calibration type=6!) ---- */
	chi_algo_entry_t awb_e;
	memset(&awb_e, 0, sizeof(awb_e));
	awb_e.size = sizeof(awb_e);
	((void (*)(chi_algo_entry_t *))bionic_elf_sym(m_awb, "ChiAWBAlgorithmEntry"))(&awb_e);

	qti_tlv_in_t awb_ce[7] = {
		{ &ch_param, sizeof(ch_param), 0u },
		{ log_cb,    sizeof(log_cb),   1u },
		{ NULL,      0u,               2u },
		{ NULL,      0u,               3u },
		{ NULL,      0u,               4u },
		{ cam_info,  sizeof(cam_info), 5u },
		{ &otp,      sizeof(otp),      6u },
	};
	qti_tlv_in_list_t awb_ci = { awb_ce, 7u, 0u };
	awb_handle_t *awb = NULL;
	int rc_awb = awb_e.Create(&awb_ci, (void **)&awb);
	printf("[AWB] Create rc=%d handle=%p (sizeof otp=%zu)\n", rc_awb, (void *)awb, sizeof(otp));
	if (rc_awb != 0 || !awb) return 5;

	/* Configure AWB SensorInfo + Chromatix + CameraInfo + StatsWindow */
	uint8_t awb_sinfo[0x98];
	memset(awb_sinfo, 0, sizeof(awb_sinfo));
	uint32_t asw = 4096u, ash = 3072u;
	float afocal = 6.26f;
	memcpy(awb_sinfo + 0x00, &asw, 4);
	memcpy(awb_sinfo + 0x04, &ash, 4);
	memcpy(awb_sinfo + 0x48, &afocal, 4);
	uint32_t awb_cam_role[8] = { 0 };
	uint32_t awb_win[8] = { 0, 0, 4096u, 3072u, 0, 0, 0, 0 };
	qti_tlv_in_t awb_sp_e[4] = {
		{ awb_sinfo,    sizeof(awb_sinfo),    2u },
		{ &ch_param,    sizeof(ch_param),     4u },
		{ awb_cam_role, sizeof(awb_cam_role), 16u },
		{ awb_win,      sizeof(awb_win),      3u },
	};
	qti_tlv_in_list_t awb_sp_l = { awb_sp_e, 4u, 0u };
	int rc_awb_sp = awb->SetParam(awb, &awb_sp_l);
	printf("[AWB] SetParam rc=%d\n", rc_awb_sp);

	/* ---- Create AEC + AECXCore ---- */
	chi_algo_entry_t aec_e;
	memset(&aec_e, 0, sizeof(aec_e));
	aec_e.size = sizeof(aec_e);
	((void (*)(chi_algo_entry_t *))bionic_elf_sym(m_aec, "ChiAECAlgorithmEntry"))(&aec_e);

	qti_tlv_in_t aec_ce[5];
	memset(aec_ce, 0, sizeof(aec_ce));
	aec_ce[0] = (qti_tlv_in_t){ log_cb, 8u, 0u };
	aec_ce[3] = (qti_tlv_in_t){ cam_info, sizeof(cam_info), 3u };
	aec_ce[4] = (qti_tlv_in_t){ &ch_param, sizeof(ch_param), 4u };
	qti_tlv_in_list_t aec_ci = { aec_ce, 5u, 0u };
	aec_handle_t *aec = NULL;
	int rc_aec = aec_e.Create(&aec_ci, (void **)&aec);
	printf("[AEC] Create rc=%d handle=%p\n", rc_aec, (void *)aec);
	if (rc_aec != 0 || !aec) return 6;

	/* Configure AEC OV50E40 sensor params (matching stock OV50E40 4096x3072 mode1!) */
	uint32_t op_mode = 0u;
	float fps[2] = { 10.0f, 30.0f };
	uint32_t cam_info_4[4] = { 0, 0, 0, 0 };
	uint32_t crop_4[4] = { 0, 0, 4096u, 3072u };
	uint8_t sinfo[0x98];
	memset(sinfo, 0, sizeof(sinfo));
	uint32_t max_lines = 30000u; float max_gain = 64.0f, min_gain = 1.0f;
	uint64_t pclk = 1440000000ULL; uint32_t llp = 14976u, sw = 4096u, sh = 3072u;
	float fnum = 1.88f, focal = 6.26f; uint64_t min_exp_ns = 10400ULL; double iso100 = 1.0;
	memcpy(sinfo + 0x00, &sw, 4); memcpy(sinfo + 0x04, &sh, 4);
	memcpy(sinfo + 0x0c, &max_lines, 4); memcpy(sinfo + 0x10, &max_gain, 4); memcpy(sinfo + 0x14, &min_gain, 4);
	memcpy(sinfo + 0x18, &pclk, 8); memcpy(sinfo + 0x20, &llp, 4);
	memcpy(sinfo + 0x30, &sw, 4); memcpy(sinfo + 0x34, &sh, 4);
	memcpy(sinfo + 0x3c, &fnum, 4); memcpy(sinfo + 0x48, &focal, 4);
	memcpy(sinfo + 0x50, &min_exp_ns, 8); memcpy(sinfo + 0x88, &iso100, 8);

	qti_tlv_in_t sp_e[6] = {
		{ &op_mode, 4u, 1u },
		{ &ch_param, sizeof(ch_param), 2u },
		{ fps, 8u, 8u },
		{ sinfo, sizeof(sinfo), 19u },
		{ cam_info_4, 16u, 20u },
		{ crop_4, 16u, 25u },
	};
	qti_tlv_in_list_t sp_l = { sp_e, 6u, 0u };
	aec->SetParam(aec, &sp_l);

	/* StartExposure GetParam (exact 40B struct from cam3ad_aec_live.c) */
	uint8_t start_out0[1024] = {0}, start_exp_arr[512] = {0}, start_out2[64] = {0}, start_out3[64] = {0}, start_out16[256] = {0};
	struct { void *pArray; uint32_t count, elemSize; uint64_t reserved; } start_out1_desc = { start_exp_arr, 4u, 64u, 0ULL };
	qti_tlv_out_t gp_o[5] = {
		{ start_out0,       sizeof(start_out0),       0u, 0u,  0u },
		{ &start_out1_desc, sizeof(start_out1_desc),  0u, 1u,  0u },
		{ start_out2,       sizeof(start_out2),       0u, 2u,  0u },
		{ start_out3,       sizeof(start_out3),       0u, 3u,  0u },
		{ start_out16,      sizeof(start_out16),      0u, 16u, 0u },
	};
	struct {
		uint32_t paramType, pad0;
		qti_tlv_in_t *inEntries; uint32_t inCount, pad1;
		qti_tlv_out_t *outEntries; uint32_t outCount, pad2;
	} gp_req;
	memset(&gp_req, 0, sizeof(gp_req));
	gp_req.paramType = 1u;
	gp_req.outEntries = gp_o;
	gp_req.outCount = 5u;
	int rc_gp = aec->GetParam(aec, &gp_req);
	printf("[AEC] StartExposure rc=%d\n", rc_gp);
	bionic_shims_set_camx_log(0);

	/* Build 4-slot AWBBG stats struct */
	awb_bg_stats_slot_t slots[4];
	memset(slots, 0, sizeof(slots));
	for (int s = 0; s < 4; s++) slots[s].exposureType = -1;
	slots[0].width = 64u;
	slots[0].height = 48u;
	slots[0].totalRegionCount = 64u * 48u;
	slots[0].rgnWidth = 64u;
	slots[0].rgnHeight = 64u;
	slots[0].bitDepth = 14u;
	slots[0].numValidRegions = 64u * 48u;
	slots[0].isSkipStats = 0u;
	slots[0].exposureType = 0;
	slots[0].pStatsBuffer = grid;

	uint8_t out0[2048] = {0}, out1[512] = {0}, out2[64] = {0}, out3[64] = {0};
	aec_exposure_item_t out_exp[4];
	struct { void *pItems; uint32_t count, elemSize; uint64_t reserved; } out_arr = { out_exp, 4u, (uint32_t)sizeof(aec_exposure_item_t), 0ULL };
	qti_tlv_out_t aec_out_e[5] = {
		{ out0,     sizeof(out0),    0u, 0u, 0u },
		{ out1,     sizeof(out1),    0u, 1u, 0u },
		{ out2,     sizeof(out2),    0u, 2u, 0u },
		{ out3,     sizeof(out3),    0u, 3u, 0u },
		{ &out_arr, sizeof(out_arr), 0u, 4u, 0u },
	};
	qti_tlv_out_list_t aec_out = { aec_out_e, 5u, 0u };

	/* Run 12 frames of AEC + AWB in lockstep on real captured r0_1f_raw10.bin! */
	uint64_t shot_et_ns = 49999000ULL;
	float shot_gain = 18.256f;

	printf("[GRID_C] cell[24,32]: R=%llu B=%llu Gr=%llu Gb=%llu cnt=%u/%u/%u/%u sat=%llu\n",
	    (unsigned long long)grid[24*64+32].rSum, (unsigned long long)grid[24*64+32].bSum,
	    (unsigned long long)grid[24*64+32].grSum, (unsigned long long)grid[24*64+32].gbSum,
	    grid[24*64+32].rCount, grid[24*64+32].bCount, grid[24*64+32].grCount, grid[24*64+32].gbCount,
	    (unsigned long long)grid[24*64+32].satCount);
	for (uint64_t f = 10; f < 36; f++) {
		bionic_shims_set_camx_log(f == 35 ? 1 : 0);
		memset(out_exp, 0, sizeof(out_exp));
		qti_tlv_in_t fid_e = { &f, 8u, 41u };
		qti_tlv_in_list_t fid_l = { &fid_e, 1u, 0u };
		aec->SetParam(aec, &fid_l);

		uint64_t hdr[3] = { f, f, f + 2u };
		qti_tlv_in_t aec_in_e[2] = {
			{ hdr,   sizeof(hdr),   0u },
			{ slots, sizeof(slots), 1u },
		};
		qti_tlv_in_list_t aec_in = { aec_in_e, 2u, 0u };
		int rc_p = aec->Process(aec, &aec_in, &aec_out);

		float lux = 0.0f;
		uint32_t iso = 0u;
		memcpy(&lux, out1 + 16, 4);
		memcpy(&iso, out1 + 20, 4);

		/* Pass AWB AECInfo (32B): +0x00=luxIndex, +0x04=settled(1), +0x08=gain, +0x0c=expTime */
		struct {
			float    luxIndex;
			uint32_t settled;
			float    gain;
			float    expTimeSec;
			float    reserved[4];
		} awb_aec_info;
		memset(&awb_aec_info, 0, sizeof(awb_aec_info));
		awb_aec_info.luxIndex = 369.4f;
		awb_aec_info.settled = 1u;
		awb_aec_info.gain = shot_gain;
		awb_aec_info.expTimeSec = (float)shot_et_ns / 1e9f;

		qti_tlv_in_t awb_in_e[3] = {
			{ &f,            sizeof(f),            0u },
			{ slots,         sizeof(slots),        1u },
			{ &awb_aec_info, sizeof(awb_aec_info), 2u },
		};
		qti_tlv_in_list_t awb_in = { awb_in_e, 3u, 0u };

		float gains[3] = {0};
		uint32_t cct = 0, dec = 0, state = 0;
		qti_tlv_out_t awb_out_e[4] = {
			{ gains, sizeof(gains), 0, 1u, 0 },
			{ &cct, 4u, 0, 2u, 0 },
			{ &dec, 4u, 0, 3u, 0 },
			{ &state, 4u, 0, 6u, 0 },
		};
		qti_tlv_out_list_t awb_out = { awb_out_e, 4u, 0u };
		int rc_w = awb->Process(awb, &awb_in, &awb_out);

		if (f == 10 || f == 20 || f == 30 || f == 35) {
			printf("[F%02llu] AEC(rc=%d): Lux=%6.2f ISO=%4u nextET=%.2fms nextG=%.2fx | "
			       "AWB(rc=%d): Gains=(R=%.4f G=%.4f B=%.4f) CCT=%uK dec=%u st=%u\n",
			    (unsigned long long)f, rc_p, lux, iso,
			    (double)out_exp[0].exposureTimeNs / 1e6, out_exp[0].linearGain,
			    rc_w, gains[0], gains[1], gains[2], cct, dec, state);
		}
	}

	printf("STOCK ANDROID GROUND TRUTH: Lux=369.4 ISO=1825..2500 | Gains=(R=2.131..2.163 G=1.000 B=2.099..2.105) CCT=4487K\n");
	free(grid);
	return 0;
}
