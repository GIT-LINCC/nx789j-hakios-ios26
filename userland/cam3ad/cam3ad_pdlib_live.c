// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Live NX789J iOS 26 silicon end-to-end verification of REAL STOCK Qualcomm PDLib:
 *   libcamxcoreutils.so (TuningDataManager) -> parses real com.zte.tuned.zte_ov50e40_aston.bin
 *   com.qti.stats.pdlib.so (ChiPDLibraryEntry + CreatePDLib + PDLibInitialize + PDLibProcess)
 *   Feeds real OV50E40 EEPROM (17x13 GainMap + 8x6 DCC) + synthetic phase-shift sweep
 *   + live t150 hardware 2PD RAW10 capture (4096x768 -> Plain16 stride 8192).
 */
#include "bionic_elf.h"
#include "bionic_shims.h"

#include <errno.h>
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
			if (pc >= lo && pc < hi) {
				fprintf(stderr, "  PC in %s + %#llx\n", m->name,
				    (unsigned long long)(pc - (uint64_t)(uintptr_t)m->base));
			}
			if (lr >= lo && lr < hi) {
				fprintf(stderr, "  LR in %s + %#llx\n", m->name,
				    (unsigned long long)(lr - (uint64_t)(uintptr_t)m->base));
			}
		}
	}
	fflush(stderr);
	_exit(128 + sig);
}

/* ---- Stock Qualcomm PDLib binary ABI structs (verified from com.qti.stats.pdlib.so) ---- */
typedef struct {
	uint32_t size;
	uint32_t pad0;
	uint64_t version;
	void    *fn_10;
	void    *QueryVendorTag;
	int    (*CreatePDLib)(void **out_handle, const void *create_info);
	void    *fn_28;
} chi_pd_entry_t;

typedef struct {
	int  (*Initialize)(void *handle, const void *pInitParam);
	void (*Destroy)(void *handle, const void *pDestroyParam);
	int  (*Configure)(void *handle, const void *pCfgList);
	int  (*GetParam)(void *handle, void *pGetParam);
	int  (*Process)(void *handle, const void *pIn, void *pOut);
	void  *internal_ctx;
} pd_handle_t;

typedef struct {
	uint32_t type;
	uint32_t pad0;
	void    *pData;
	uint32_t size;
	uint32_t pad1;
} pd_create_entry_t;

typedef struct {
	pd_create_entry_t *entries;
	uint32_t           count;
	uint32_t           pad;
} pd_create_info_t;

typedef struct {
	void     *pParameterParser;
	uint32_t *pModeInfo;
	uint32_t  numModes;
	uint32_t  pad;
} stats_chromatix_param_t;

static inline void
wr_u32(uint8_t *buf, size_t off, uint32_t v)
{
	memcpy(buf + off, &v, sizeof(v));
}

static inline void
wr_i32(uint8_t *buf, size_t off, int32_t v)
{
	memcpy(buf + off, &v, sizeof(v));
}

static inline void
wr_u16(uint8_t *buf, size_t off, uint16_t v)
{
	memcpy(buf + off, &v, sizeof(v));
}

static inline void
wr_i16(uint8_t *buf, size_t off, int16_t v)
{
	memcpy(buf + off, &v, sizeof(v));
}

static inline void
wr_u64(uint8_t *buf, size_t off, uint64_t v)
{
	memcpy(buf + off, &v, sizeof(v));
}

static inline void
wr_f32(uint8_t *buf, size_t off, float v)
{
	memcpy(buf + off, &v, sizeof(v));
}

static inline void
wr_ptr(uint8_t *buf, size_t off, const void *p)
{
	uintptr_t v = (uintptr_t)p;
	memcpy(buf + off, &v, sizeof(v));
}

static void
unpack_mipi_raw10_to_plain16(const uint8_t *raw10, uint16_t *dst16, uint32_t w, uint32_t h)
{
	uint32_t row_bytes = (w * 5u) / 4u;
	for (uint32_t y = 0; y < h; y++) {
		const uint8_t *s = raw10 + (size_t)y * row_bytes;
		uint16_t *d = dst16 + (size_t)y * w;
		for (uint32_t x = 0; x + 3u < w; x += 4u) {
			uint8_t b4 = s[4];
			d[x + 0u] = (uint16_t)(((uint16_t)s[0] << 2) | (b4 & 0x03u));
			d[x + 1u] = (uint16_t)(((uint16_t)s[1] << 2) | ((b4 >> 2) & 0x03u));
			d[x + 2u] = (uint16_t)(((uint16_t)s[2] << 2) | ((b4 >> 4) & 0x03u));
			d[x + 3u] = (uint16_t)(((uint16_t)s[3] << 2) | ((b4 >> 6) & 0x03u));
			s += 5;
		}
	}
}

/* Generate synthetic 2PD Plain16 (4096x768) where R photodiode is shifted by `shift_pairs` relative to L */
static void
fill_synth_2pd_plain16(uint16_t *dst16, uint32_t w, uint32_t h, float shift_pairs)
{
	uint32_t pairs = w / 2u;
	for (uint32_t y = 0; y < h; y++) {
		uint16_t *row = dst16 + (size_t)y * w;
		float ymod = 0.85f + 0.15f * sinf((float)y * 0.04f);
		for (uint32_t px = 0; px < pairs; px++) {
			float xl = (float)px;
			float xr = (float)px + shift_pairs;
			/* Multi-frequency high-contrast texture + sharp edges so correlation is unambiguous */
			float sl = 0.50f
			    + 0.22f * sinf(xl * 0.13f)
			    + 0.16f * sinf(xl * 0.31f + 0.7f)
			    + 0.10f * cosf(xl * 0.67f - 0.3f);
			float sr = 0.50f
			    + 0.22f * sinf(xr * 0.13f)
			    + 0.16f * sinf(xr * 0.31f + 0.7f)
			    + 0.10f * cosf(xr * 0.67f - 0.3f);
			int vl = 64 + (int)(620.0f * sl * ymod);
			int vr = 64 + (int)(620.0f * sr * ymod);
			if (vl < 64) vl = 64;
			if (vl > 950) vl = 950;
			if (vr < 64) vr = 64;
			if (vr > 950) vr = 950;
			row[px * 2u + 0u] = (uint16_t)vl;
			row[px * 2u + 1u] = (uint16_t)vr;
		}
	}
}

static int
try_read_live_eeprom(struct redwood_camera_eeprom *eep)
{
	memset(eep, 0, sizeof(*eep));
	int fd = open(REDWOOD_CAMERA_DEVICE, O_RDWR);
	if (fd < 0) return -1;
	struct redwood_camera_command sel = { .command = REDWOOD_CAMERA_SENSOR, .a = 1u, .b = 0u };
	(void)write(fd, &sel, sizeof(sel));
	int rc = ioctl(fd, CAMIOC_G_EEPROM, eep);
	if (rc != 0 || (eep->valid_mask & (REDWOOD_CAM_EEP_PDAF_GM | REDWOOD_CAM_EEP_PDAF_DCC)) == 0u) {
		/* Trigger 1 capture to wake sensor & probe EEPROM if lazy-powered */
		struct redwood_camera_info info;
		memset(&info, 0, sizeof(info));
		if (ioctl(fd, CAMIOC_G_INFO, &info) == 0 && info.stride > 0 && info.height > 0) {
			size_t raw_bytes = sizeof(struct redwood_camera_frame) + (size_t)info.stride * info.height;
			uint8_t *tmp = malloc(raw_bytes);
			if (tmp != NULL) {
				struct redwood_camera_capture cap;
				memset(&cap, 0, sizeof(cap));
				if (ioctl(fd, CAMIOC_CAPTURE, &cap) == 0) {
					(void)read(fd, tmp, raw_bytes);
				}
				free(tmp);
			}
		}
		rc = ioctl(fd, CAMIOC_G_EEPROM, eep);
	}
	close(fd);
	return (rc == 0 && (eep->valid_mask & REDWOOD_CAM_EEP_PDAF_DCC) != 0u) ? 0 : -1;
}

static void
run_pd_frame(pd_handle_t *pd, uint16_t *plain16, uint32_t w, uint32_t h,
    int16_t lens_pos, uint64_t req_id, const char *label)
{
	uint8_t in_buf[0x840];
	uint8_t *out_buf = calloc(1, 0x10000);
	if (out_buf == NULL) return;
	memset(in_buf, 0, sizeof(in_buf));

	wr_ptr(in_buf, 0x000, plain16);
	wr_i32(in_buf, 0x008, -1);                     /* PDBufferFd */
	wr_u64(in_buf, 0x010, (uint64_t)w * h * 2u);   /* PDBufferSize = 6291456 */
	wr_i32(in_buf, 0x020, 0);                      /* windowConfig.type = 0 (center/fixed) */
	wr_f32(in_buf, 0x024, 0.30f);                  /* window x */
	wr_f32(in_buf, 0x028, 0.30f);                  /* window y */
	wr_f32(in_buf, 0x02c, 0.40f);                  /* window w */
	wr_f32(in_buf, 0x030, 0.40f);                  /* window h */
	wr_u32(in_buf, 0x034, 1u);                     /* horizontalWindowCount */
	wr_u32(in_buf, 0x038, 1u);                     /* verticalWindowCount */
	in_buf[0x048] = 0u;                            /* multiRoiCount = 0 */
	wr_f32(in_buf, 0x0ec, 0.0f);                   /* cropWindow x */
	wr_f32(in_buf, 0x0f0, 0.0f);                   /* cropWindow y */
	wr_f32(in_buf, 0x0f4, 1.0f);                   /* cropWindow w */
	wr_f32(in_buf, 0x0f8, 1.0f);                   /* cropWindow h */
	wr_f32(in_buf, 0x0fc, 1.0f);                   /* analogGain */
	wr_f32(in_buf, 0x100, 1.0f);                   /* digitalGain */
	wr_f32(in_buf, 0x104, 0.010f);                 /* integrationTime */
	wr_i16(in_buf, 0x108, lens_pos);               /* lensPosition */
	wr_u32(in_buf, 0x110, 0u);                     /* cameraId */
	wr_u32(in_buf, 0x4f8, 4096u);                  /* IFEInputResolution.w */
	wr_u32(in_buf, 0x4fc, 3072u);                  /* IFEInputResolution.h */
	wr_u64(in_buf, 0x508, req_id);                 /* requestId */
	wr_f32(in_buf, 0x7f8, 1.0f);                   /* imageAnalogGain */
	wr_u32(in_buf, 0x818, 1u);                     /* isEndOfFrame / processing flag */
	wr_u64(in_buf, 0x828, req_id);                 /* requestId copied into local+0x508 */

	int rc = pd->Process(pd, in_buf, out_buf);
	int32_t defocus = 0, conf = 0, proc_res = 0;
	float pd_val = 0.0f;
	memcpy(&defocus, out_buf + 0x000, 4);
	memcpy(&conf, out_buf + 0x004, 4);
	memcpy(&pd_val, out_buf + 0x008, 4);
	memcpy(&proc_res, out_buf + 0xd04, 4);
	printf("[PDLIB %-18s] req=%llu rc=%d procRes=%d | defocus=%5d um | pd=%+8.4f | conf=%4d\n",
	    label, (unsigned long long)req_id, rc, proc_res, defocus, pd_val, conf);
	fflush(stdout);
	free(out_buf);
}

int
main(int argc, char **argv)
{
	const char *dir = (argc > 1) ? argv[1] : "/private/var/tmp/cam3a";
	const char *raw_path = (argc > 2) ? argv[2] : "/private/var/tmp/cam3a/pd0_live_t150.raw";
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

	bionic_elf_module_t *m_cpp   = bionic_elf_load(&ctx, "libc++.so");
	bionic_elf_module_t *m_com   = bionic_elf_load(&ctx, "com.qti.stats.common.so");
	bionic_elf_module_t *m_cu    = bionic_elf_load(&ctx, "libcamxcoreutils.so");
	bionic_elf_module_t *m_pdlib = bionic_elf_load(&ctx, "com.qti.stats.pdlib.so");
	if (!m_cpp || !m_com || !m_cu || !m_pdlib) {
		fprintf(stderr, "Failed loading modules\n");
		return 2;
	}

	/* 1. Load real com.zte.tuned.zte_ov50e40_aston.bin via stock TuningDataManager */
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

	/* 2. ChiPDLibraryEntry + CreatePDLib */
	typedef void (*pd_entry_fn)(chi_pd_entry_t *);
	pd_entry_fn fn_entry = (pd_entry_fn)bionic_elf_sym(m_pdlib, "ChiPDLibraryEntry");
	chi_pd_entry_t entry;
	memset(&entry, 0, sizeof(entry));
	entry.size = sizeof(entry);
	fn_entry(&entry);
	printf("[PDLIB] ChiPDLibraryEntry OK: CreatePDLib=%p\n", (void *)entry.CreatePDLib);
	fflush(stdout);
	if (entry.CreatePDLib == NULL) return 4;

	uint32_t cam_info[8] = { 0, 0, 0, 0, 0, 0, 0, 0 }; /* cam_info[1] = cameraId = 0 */
	pd_create_entry_t ce[1];
	memset(ce, 0, sizeof(ce));
	ce[0].type = 2u;
	ce[0].pData = cam_info;
	ce[0].size = sizeof(cam_info);
	pd_create_info_t ci = { ce, 1u, 0u };

	pd_handle_t *pd = NULL;
	int rc_create = entry.CreatePDLib((void **)&pd, &ci);
	printf("[PDLIB] CreatePDLib rc=%d handle=%p Init=%p Process=%p\n",
	    rc_create, (void *)pd,
	    pd ? (void *)pd->Initialize : NULL,
	    pd ? (void *)pd->Process : NULL);
	fflush(stdout);
	if (rc_create != 0 || pd == NULL) return 5;

	/* 3. Build real OV50E40 PDLibCalibration (from live kernel EEPROM, with clean synthetic fallback) */
	struct redwood_camera_eeprom eep;
	int have_live_eep = (try_read_live_eeprom(&eep) == 0);
	printf("[EEPROM] live=%d valid=%#x ver=%#x gm=%ux%u dcc=%ux%u(q=%u) af=%u..%u\n",
	    have_live_eep, eep.valid_mask, eep.pd_version, eep.pd_gm_w, eep.pd_gm_h,
	    eep.pd_dcc_w, eep.pd_dcc_h, eep.pd_dcc_q, eep.af_inf, eep.af_macro);
	fflush(stdout);

	uint8_t *cal = calloc(1, 0x1400);
	wr_i32(cal, 0x000, 1); /* isAvailable */
	if (have_live_eep) {
		wr_u16(cal, 0x004, eep.pd_version);
		wr_u16(cal, 0x006, eep.pd_gm_w);
		wr_u16(cal, 0x008, eep.pd_gm_h);
		memcpy(cal + 0x00a, eep.pd_gm_left,  221u * sizeof(uint16_t));
		memcpy(cal + 0x1c4, eep.pd_gm_right, 221u * sizeof(uint16_t));
		memcpy(cal + 0x8ac, eep.pd_dcc,      48u * sizeof(int16_t));
		wr_u16(cal, 0xbcc, eep.pd_dcc_q);
		wr_u16(cal, 0xbce, eep.pd_dcc_q);
		wr_u16(cal, 0xbd0, eep.pd_dcc_w);
		wr_u16(cal, 0xbd2, eep.pd_dcc_h);
		wr_u16(cal, 0xbe2, eep.pd_dcc_w);
		wr_u16(cal, 0xbe4, eep.pd_dcc_h);
	} else {
		wr_u16(cal, 0x004, 0x0001u);
		wr_u16(cal, 0x006, 17u);
		wr_u16(cal, 0x008, 13u);
		for (int i = 0; i < 221; i++) {
			wr_u16(cal, 0x00a + (size_t)i * 2u, 256u);
			wr_u16(cal, 0x1c4 + (size_t)i * 2u, 256u);
		}
		for (int i = 0; i < 48; i++) {
			wr_i16(cal, 0x8ac + (size_t)i * 2u, (int16_t)(35 * 16));
		}
		wr_u16(cal, 0xbcc, 4u);
		wr_u16(cal, 0xbce, 4u);
		wr_u16(cal, 0xbd0, 8u);
		wr_u16(cal, 0xbd2, 6u);
		wr_u16(cal, 0xbe2, 8u);
		wr_u16(cal, 0xbe4, 6u);
	}

	/* 4. Build exact stock OV50E40 PDLibInitParam (0x3200 bytes) matching stock Android camx_r1_verb.log */
	uint32_t mode_pairs[14] = {
		0, 0,   /* Mode */
		1, 1,   /* SensorMode = 1 */
		2, 0,   /* Usecase */
		3, 0,   /* Feature1 */
		4, 0,   /* Feature2 */
		5, 0,   /* Scene */
		6, 0,   /* Effect */
	};
	stats_chromatix_param_t ch_param = { chromatix_pp, mode_pairs, 7u, 0u };

	uint8_t *init_p = calloc(1, 0x3200);
	/* nativePatternInfo */
	wr_u32(init_p, 0x0c20, 4096u);   /* horizontalBlockCount */
	wr_u32(init_p, 0x0c24, 768u);    /* verticalBlockCount */
	wr_i32(init_p, 0x0c28, 0);       /* cropRegion.x */
	wr_i32(init_p, 0x0c2c, 0);       /* cropRegion.y */
	wr_u32(init_p, 0x0c30, 8192u);   /* cropRegion.width */
	wr_u32(init_p, 0x0c34, 6144u);   /* cropRegion.height */
	wr_u32(init_p, 0x0c38, 8192u);   /* originalImageWidth */
	wr_u32(init_p, 0x0c3c, 6144u);   /* originalImageHeight */
	wr_u32(init_p, 0x0c40, 4096u);   /* currentImageWidth */
	wr_u32(init_p, 0x0c44, 3072u);   /* currentImageHeight */
	wr_i32(init_p, 0x0c48, 3);       /* orientation = 3 (stock ov50e40_pdaf) */
	wr_i32(init_p, 0x0c4c, 1);       /* bufferFormat = 1 (MIPI RAW10 native) */
	wr_f32(init_p, 0x0c50, 2.0f);    /* horizontalDownscaleFactor */
	wr_f32(init_p, 0x0c54, 4.0f);    /* verticalDownscaleFactor */
	wr_f32(init_p, 0x0c58, 0.0f);    /* PDOffsetCorrection */
	wr_f32(init_p, 0x0c5c, 0.0f);    /* lcrPDOffset */
	/* Sensor/Actuator info */
	wr_i32(init_p, 0x0d78, 3);       /* bayerPattern = BGGR */
	wr_u32(init_p, 0x0d7c, 64u);     /* blackLevel */
	wr_u32(init_p, 0x0d80, 10u);     /* pixelDepth */
	wr_u32(init_p, 0x0d84, 0u);      /* isHdrModeEnabled */
	wr_u32(init_p, 0x0d88, 0u);      /* PDPixelOverflowThreshold */
	wr_i16(init_p, 0x0d8c, have_live_eep ? (int16_t)eep.af_macro : 649);
	wr_i16(init_p, 0x0d8e, have_live_eep ? (int16_t)eep.af_inf : 369);
	wr_f32(init_p, 0x0d90, 1.023018f); /* actuatorSensitivity (stock ov50e40_pdaf) */
	wr_i32(init_p, 0x0d94, 1);       /* pixelOrderType = 1 (stock ov50e40_pdaf) */
	wr_ptr(init_p, 0x0d98, cal);     /* pCalibration */
	/* bufferDataInfo (base 0xd6c + XML offsets, verified via 0x981e0) */
	wr_u32(init_p, 0x25dc, 4096u);   /* isp1BufferWidth */
	wr_u32(init_p, 0x25e0, 8192u);   /* isp1BufferStride (Plain16: 4096*2) */
	wr_u32(init_p, 0x25ec, 768u);    /* ispBufferHeight */
	wr_u32(init_p, 0x25f0, 0u);      /* imageOverlap */
	wr_i32(init_p, 0x25f8, 2);       /* bufferFormat = 2 (Plain16, stock Android log!) */
	wr_i32(init_p, 0x25fc, 4);       /* sensorType = 4 (2PD, stock Android log!) */
	/* LCR & settings */
	wr_u32(init_p, 0x284c, 1u);      /* LCR buffer format = 1 (RAW10 -> BufMultiplier 1.25) */
	wr_u32(init_p, 0x2854, 0u);      /* cameraId = 0 */
	wr_i32(init_p, 0x286c, 1);       /* disableLCR = 1 */
	wr_u32(init_p, 0x2874, 2u);      /* enablePDLibProLog = 2 (full diagnostic logs) */
	wr_i32(init_p, 0x287c, 0);       /* DualPDHWEnable = 0 (SW 2PD!) */
	wr_i32(init_p, 0x2880, 0);       /* SparsePDHWEnable = 0 */
	wr_i32(init_p, 0x2884, 0);       /* LCRHWEnable = 0 */
	wr_u32(init_p, 0x2890, 0u);      /* sensorCropInfo.firstPixel */
	wr_u32(init_p, 0x2894, 0u);      /* sensorCropInfo.firstLine */
	wr_u32(init_p, 0x2898, 4095u);   /* sensorCropInfo.lastPixel */
	wr_u32(init_p, 0x289c, 3071u);   /* sensorCropInfo.lastLine */
	wr_i32(init_p, 0x28a8, 0);       /* hardwareVersionInfo */
	wr_u32(init_p, 0x28ac, 1u);      /* currentSensorMode = 1 */
	/* StatsTuningData at +0x31e0 */
	memcpy(init_p + 0x31e0, &ch_param, sizeof(ch_param));

	int rc_init = pd->Initialize(pd, init_p);
	printf("[PDLIB] PDLibInitialize rc=%d internal_ctx=%p\n", rc_init, pd->internal_ctx);
	fflush(stdout);
	if (rc_init != 0) return 6;

	/* 5. Test A: Synthetic 2PD phase-shift sweep (-4, -2, 0, +2, +4 pairs) */
	uint16_t *plain16 = malloc(4096u * 768u * sizeof(uint16_t));
	if (plain16 == NULL) return 7;

	const float shifts[5] = { -4.0f, -2.0f, 0.0f, +2.0f, +4.0f };
	for (int i = 0; i < 5; i++) {
		char lbl[32];
		snprintf(lbl, sizeof(lbl), "SYNTH shift=%+.1f", shifts[i]);
		fill_synth_2pd_plain16(plain16, 4096u, 768u, shifts[i]);
		run_pd_frame(pd, plain16, 4096u, 768u, 500, (uint64_t)(i + 1), lbl);
	}

	/* 6. Test B: Real captured t150 hardware 2PD RAW10 stream (4096x768) */
	FILE *fp = fopen(raw_path, "rb");
	if (fp != NULL) {
		size_t raw10_sz = 4096u * 768u * 5u / 4u;
		uint8_t *raw10 = malloc(raw10_sz);
		if (raw10 != NULL && fread(raw10, 1, raw10_sz, fp) == raw10_sz) {
			unpack_mipi_raw10_to_plain16(raw10, plain16, 4096u, 768u);
			run_pd_frame(pd, plain16, 4096u, 768u, 760, 100u, "LIVE_T150_RAW10");
		}
		free(raw10);
		fclose(fp);
	} else {
		printf("[PDLIB] Note: %s not found, skipping offline raw10 test\n", raw_path);
	}

	free(plain16);
	free(init_p);
	free(cal);
	printf("=== PDLIB LIVE SILICON TEST COMPLETE ===\n");
	return 0;
}
