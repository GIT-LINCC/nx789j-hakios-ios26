// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * cam3ad — Production arm64 Stock Qualcomm 3A + PDLib Daemon for NX789J iOS 26.6.2 (OV50E40 + DW9784).
 *
 * Loads and runs genuine Stock RedMagic 10 Pro Android 15 vendor libraries natively on Oryon silicon
 * via our Bionic ELF64 dynamic loader & Darwin ABI shim layer:
 *   - libcamxcoreutils.so (TuningDataManager -> com.zte.tuned.zte_ov50e40_aston.bin)
 *   - com.qti.stats.awb.so (with live OV50E40 factory AWB OTP calibration)
 *   - com.qti.stats.aec.so + com.qti.stats.aecxcore.so (StartExposure + full AECXCONVRG + ADRC)
 *   - com.qti.stats.pdlib.so (with live OV50E40 17x13 GainMap + 8x6 DCC + 4096x768 2PD RAW10)
 *
 * Serves arm64e libredwood-torch26.dylib (cameracaptured) over:
 *   - Unix socket: /private/var/tmp/cam3ad.sock (chmod 0666)
 *   - Shared 2PD mmap: /private/var/tmp/cam3ad_pd.shm (4 MiB, root:mobile 0660)
 */
#include "bionic_elf.h"
#include "bionic_shims.h"
#include "cam3ad_ccm.h"
#include "cam3ad_csl_shim.h"
#include "cam3ad_hwliq.h"
#include "cam3ad_ipehwl.h"
#include "cam3ad_m2_cdm.h"
#include "cam3ad_ofehwl.h"
#include "cam3ad_spectra_exec.h"
#include "cam3ad_swreg.h"
#include "cam3ad_stock_opencl_shim.h"
#include "cam3ad_mfnr_network.h"
#include "cam3ad_udc_dehaze.h"
#include "cam3ad_m3_m4_fusion.h"
#include "cam3ad_ipc.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/ucontext.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

extern int memorystatus_control(uint32_t command, int32_t pid, uint32_t flags, void *buffer, size_t buffersize);
#define CAM3AD_MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK 5u
#define CAM3AD_MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT      6u

/* ---- Stock Qualcomm Algorithm Binary ABIs (verified on NX789J iOS 26.6.2 silicon) ---- */
typedef struct {
	uint32_t size, pad;
	uint64_t version;
	void    *GetCapabilities, *reserved18;
	int    (*Create)(const void *create_info, void **out_handle);
	int    (*RegisterCallbacks)(const void *callbacks);
} chi_algo_entry_t;

typedef struct {
	int  (*Process)(void *h, const void *in, void *out);
	int  (*SetParam)(void *h, const void *p);
	int  (*GetParam)(void *h, void *p);
	void  *reserved18;
	void (*Destroy)(void *h, const void *pDestroyInfo);
} awb_handle_t;

typedef struct {
	int  (*Process)(void *h, const void *in, void *out);
	int  (*GetParam)(void *h, void *p);
	int  (*SetParam)(void *h, const void *p);
	void  *reserved18;
	void (*Destroy)(void *h, const void *pDestroyInfo);
} aec_handle_t;

_Static_assert(offsetof(awb_handle_t, Destroy) == 0x20, "awb_handle_t::Destroy must be at +0x20");
_Static_assert(offsetof(aec_handle_t, Destroy) == 0x20, "aec_handle_t::Destroy must be at +0x20");

typedef struct {
	uint32_t type, pad0;
	void    *pData;
	uint32_t size, pad1;
} algo_destroy_entry_t;

typedef struct {
	algo_destroy_entry_t *entries;
	uint32_t              count, pad;
} algo_destroy_list_t;

_Static_assert(sizeof(algo_destroy_entry_t) == 24, "algo_destroy_entry_t must be 24 bytes");
_Static_assert(offsetof(algo_destroy_entry_t, pData) == 0x08, "algo_destroy_entry_t::pData at +0x08");

typedef struct {
	uint32_t size, pad0;
	uint64_t version;
	void    *fn_10, *QueryVendorTag;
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
	uint32_t type, pad0;
	void    *pData;
	uint32_t size, pad1;
} pd_create_entry_t;

typedef struct {
	pd_create_entry_t *entries;
	uint32_t           count, pad;
} pd_create_info_t;

typedef struct {
	uint64_t rSum, bSum, grSum, gbSum, reserved;
	uint16_t rCount, bCount, grCount, gbCount;
	uint64_t satCount;
} awb_bg_grid_56_t;

typedef struct {
	uint8_t  pad0[0x30];
	uint32_t width, height, totalRegionCount, rgnWidth, rgnHeight;
	uint16_t bitDepth, pad2;
	uint32_t flags;
	uint8_t  pad3[0x10];
	uint32_t numValidRegions, isSkipStats;
	int32_t  exposureType;
	void    *pStatsBuffer;
} awb_bg_stats_slot_t;

typedef struct {
	void     *pParameterParser;
	uint32_t *pModeInfo;
	uint32_t  numModes, pad;
} stats_chromatix_param_t;

typedef struct {
	int32_t isAvailable;
	int32_t cct;
	float   rg;
	float   bg;
} awb_otp_entry_t;

typedef struct {
	int32_t         count;
	awb_otp_entry_t entries[10];
} awb_otp_cal_t;

typedef struct {
	uint32_t exposureType, pad0;
	uint64_t exposureTimeNs;
	float    linearGain;
	float    sensitivity;
	float    deltaEV;
	uint32_t pad1;
	float    ispGain;
	float    digitalGain;
} aec_exposure_item_t;

_Static_assert(sizeof(aec_exposure_item_t) == 0x28, "aec_exposure_item_t must be 40 bytes");

typedef cam3ad_aec_bhist_slot_t aec_bhist_slot_t;
_Static_assert(sizeof(aec_bhist_slot_t) == 112, "aec_bhist_slot_t must be 112 bytes");

typedef struct {
	float    luxIndex;
	uint32_t settled;
	float    gain;
	float    expTimeSec;
	float    reserved[4];
} awb_aec_info_t;

static inline void wr_u32(uint8_t *b, size_t o, uint32_t v) { memcpy(b + o, &v, 4); }
static inline void wr_i32(uint8_t *b, size_t o, int32_t v)  { memcpy(b + o, &v, 4); }
static inline void wr_u16(uint8_t *b, size_t o, uint16_t v) { memcpy(b + o, &v, 2); }
static inline void wr_i16(uint8_t *b, size_t o, int16_t v)  { memcpy(b + o, &v, 2); }
static inline void wr_u64(uint8_t *b, size_t o, uint64_t v) { memcpy(b + o, &v, 8); }
static inline void wr_f32(uint8_t *b, size_t o, float v)    { memcpy(b + o, &v, 4); }
static inline void wr_ptr(uint8_t *b, size_t o, const void *p) { uintptr_t v = (uintptr_t)p; memcpy(b + o, &v, sizeof(v)); }

static uint64_t
mono_us(void)
{
	return clock_gettime_nsec_np(CLOCK_UPTIME_RAW) / 1000ULL;
}

static volatile sig_atomic_t g_stop = 0;
static bionic_elf_ctx_t *g_dbg_ctx = NULL;

static void
term_handler(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void
crash_handler(int sig, siginfo_t *si, void *vuc)
{
	ucontext_t *uc = (ucontext_t *)vuc;
	uint64_t pc = uc->uc_mcontext->__ss.__pc;
	uint64_t lr = uc->uc_mcontext->__ss.__lr;
	uint64_t far = (uint64_t)(uintptr_t)si->si_addr;
	fprintf(stderr, "\ncam3ad: [CRASH sig=%d] pc=%#llx lr=%#llx far=%#llx\n",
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

typedef struct {
	bool                tried;
	bool                loaded;
	void               *tdm;
	void               *chromatix_pp;
	cam3ad_cc14_table_t cc14;
} cam3ad_sensor_tuning_t;

/* ---- Daemon runtime state (zero steady-state mallocs) ---- */
typedef struct {
	bionic_elf_ctx_t     elf;
	bool                 libs_loaded;
	void                *tdm;
	void                *chromatix_pp;
	void               *(*fn_tdm_create)(void);
	int                 (*fn_tdm_load)(void *, const char *);
	int                 (*fn_tdm_tree)(void *);
	void               *(*fn_tdm_get)(void *);
	cam3ad_sensor_tuning_t sensor_tuning[4];
	uint32_t             active_sensor_id;
	void                *log_cb;
	uint32_t             mode_pairs[14];
	stats_chromatix_param_t ch_param;

	chi_algo_entry_t     awb_entry;
	chi_algo_entry_t     aec_entry;
	chi_pd_entry_t       pd_entry;

	awb_handle_t        *awb;
	aec_handle_t        *aec;
	pd_handle_t         *pd;
	uint8_t             *pd_cal;
	uint8_t             *pd_init_p;
	bool                 pd_has_live_eep;
	struct redwood_camera_eeprom pd_eep;

	/* Pre-allocated steady-state working buffers */
	awb_bg_grid_56_t    *awb_grid;
	awb_bg_grid_56_t    *aec_grid;
	uint32_t             aec_bhist[CAM3AD_BHIST_BINS];
	uint8_t             *aec_out0;
	uint8_t             *aec_out1;
	uint8_t              aec_out2[64];
	uint8_t              aec_out3[64];
	uint16_t            *pd_plain16;
	uint8_t             *pd_out;
	uint8_t             *pd_shm;
	int                  pd_shm_fd;
	uint8_t             *swreg_shm;
	int                  swreg_shm_fd;
	uint8_t             *m4_shm;
	int                  m4_shm_fd;
	cam3ad_bg_cell_t    *last_bg_grid;
	bool                 has_last_bg_grid;
	uint32_t             last_bg_sensor_id;
	cam3ad_ofe_tintless_stats_t *m4_tintless_buf;
	bool                 tintless_lib_checked;
	bool                 tintless_lib_present;
	cam3ad_ofe_eeprom_lsc_t ov50e40_eeprom_lsc;
	bool                 ov50e40_eeprom_lsc_logged;
	uint64_t             m4_last_activity_us;
	uint32_t             m4_idle_timeout_sec;

	/* Session tracking */
	uint32_t             last_sensor_id;
	uint32_t             sensor_w;
	uint32_t             sensor_h;
	float                max_gain;
	float                last_fps_min;
	float                last_fps_max;
	float                active_fps_max;
	float                last_otp_rg;
	float                last_otp_bg;
	uint64_t             last_3a_us;
	bool                 warm_reused;
	uint32_t             sessions;
	uint64_t             frames_3a;
	uint64_t             frames_pd;
	uint64_t             frames_swreg;
	uint64_t             frames_eval_isp;
	uint64_t             frames_render_still;
	uint64_t             aec_fid;
	uint64_t             awb_fid;
	uint32_t             aec_steps;
	uint32_t             aec_settled_cnt;
	uint64_t             last_aec_exp_ns;
	float                last_aec_gain;
	float                last_digital_gain;
	float                last_lux;
	float                prev_lux;
	float                last_cct;
	float                last_adrc;
	float                last_dark_boost;
	float                last_wb_r;
	float                last_wb_g;
	float                last_wb_b;
	bool                 has_live_3a;
	double               start_ev;
	double               aec_hist_ev[16];
	cam3ad_cc14_table_t  cc14;
	cam3ad_hwliq_ctx_t   hwliq;
	cam3ad_ofehwl_ctx_t  ofehwl;
	cam3ad_ipehwl_ctx_t  ipehwl;
	cam3ad_csl_shim_ctx_t *csl_shim;
	cam3ad_ofehwl_csl_ops_t csl_ops;
	cam3ad_m4_live_runtime_t m4_rt;
	cam3ad_swreg_ctx_t   swreg;
	bool                 swreg_tried;
	/* Step 1 Pure-CPU UDC Dehaze + v57 Stage B RAW TFLite Denoise (lazy init, 0 idle footprint) */
	cam3ad_udc_dehaze_ctx_t udc_dehaze;
	bool                 udc_dehaze_tried;
	int32_t              udc_dehaze_init_rc;
	cam3ad_udc_stageb_ctx_t udc_stageb;
	bool                 udc_stageb_tried;
	int32_t              udc_stageb_init_rc;
	uint64_t             frames_udc_stageb;
	uint8_t             *udc_shm;
	size_t               udc_shm_len;
	int                  udc_shm_fd;
	uint64_t             frames_udc_dehaze;
	/* Step 2 M3+M4 Multi-Frame MFNR / RawHDR / DeghostHDR lazy runtime */
	cam3ad_mfnr_ctx_t    mfnr_ctx;
	bool                 mfnr_tried;
	bool                 mfnr_night_missing;
	int32_t              mfnr_init_rc;
	bool                 m3_shims_registered;
	uint8_t             *m3_mf_shm;
	size_t               m3_mf_shm_len;
	int                  m3_mf_shm_fd;
	uint64_t             frames_m3_mf;
	uint64_t             m3_last_activity_us;
	char                 lib_dir[256];
	bool                 enable_ofehwl;
	bool                 enable_ipehwl;
	bool                 enable_m2_cdm;
	bool                 verbose;
} cam3ad_state_t;

static void cam3ad_reclaim_cross_camera(cam3ad_state_t *st, const char *reason,
    bool park_m4, bool drop_mfnr_models, bool drop_udc_shm, bool drop_m3_shm);

_Static_assert(CAM3AD_M3_IPE_FEATURE2_MFSR_POSTFILTER == CAM3AD_TUNING_FEATURE2_MFSR_POSTFILTER,
    "M3 and M2 MFSR PostFilter feature2 subMode constants must match");

static const cam3ad_ofe_eeprom_lsc_t *
cam3ad_ensure_ov50e40_eeprom_lsc(cam3ad_state_t *st, uint32_t sid)
{
	if (st == NULL || sid != 1u) {
		return NULL;
	}
	if (st->ov50e40_eeprom_lsc.valid != 0u) {
		return &st->ov50e40_eeprom_lsc;
	}
	const char *src = "none";
	int rc = cam3ad_m2_acquire_eeprom_lsc(sid, NULL,
	    CAM3AD_OV50E40_EEPROM_LSC_CACHE_PATH, &st->ov50e40_eeprom_lsc, &src);
	if (rc == 0 && st->ov50e40_eeprom_lsc.valid != 0u) {
		fprintf(stderr,
		    "cam3ad: OV50E40 EEPROM LSC17x13 loaded src=%s hash=0x%016llx "
		    "ctr=[%.0f,%.0f,%.0f,%.0f] tl=[%.0f,%.0f,%.0f,%.0f]\n",
		    src, (unsigned long long)st->ov50e40_eeprom_lsc.hash,
		    st->ov50e40_eeprom_lsc.r[110], st->ov50e40_eeprom_lsc.gr[110],
		    st->ov50e40_eeprom_lsc.gb[110], st->ov50e40_eeprom_lsc.b[110],
		    st->ov50e40_eeprom_lsc.r[0], st->ov50e40_eeprom_lsc.gr[0],
		    st->ov50e40_eeprom_lsc.gb[0], st->ov50e40_eeprom_lsc.b[0]);
		fflush(stderr);
		st->ov50e40_eeprom_lsc_logged = true;
		return &st->ov50e40_eeprom_lsc;
	}
	if (!st->ov50e40_eeprom_lsc_logged) {
		fprintf(stderr, "cam3ad: OV50E40 EEPROM LSC17x13 unavailable src=%s rc=%d\n", src, rc);
		fflush(stderr);
		st->ov50e40_eeprom_lsc_logged = true;
	}
	return NULL;
}

static int
write_all(int fd, const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	while (len > 0) {
		ssize_t n = write(fd, p, len);
		if (n < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (n == 0) return -1;
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static int
read_all(int fd, void *buf, size_t len)
{
	uint8_t *p = (uint8_t *)buf;
	while (len > 0) {
		ssize_t n = read(fd, p, len);
		if (n < 0) {
			if (errno == EINTR) continue;
			return -1;
		}
		if (n == 0) return -1;
		p += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

/* ---- Bridge cam3ad_csl_shim -> cam3ad_ofehwl_csl_ops_t (zero coupling to cam3ad_ofehwl) ---- */
static int32_t
csl_shim_ofe_acquire_device(void *user_ctx, uint32_t hSession, int32_t *phDevice,
    uint32_t devIndex, void *pDevInfo, uint32_t numRes, void *pRes, void *pCb, const char *pName)
{
	(void)pDevInfo; (void)pCb;
	cam3ad_csl_shim_set_active((cam3ad_csl_shim_ctx_t *)user_ctx);
	return (int32_t)cam3ad_csl_acquire_device((int32_t)hSession, phDevice, (int32_t)devIndex,
	    pRes, (size_t)numRes, NULL, 0u, (pName != NULL) ? pName : "OFE_Offline");
}

static int32_t
csl_shim_ofe_release_device(void *user_ctx, uint32_t hSession, int32_t hDevice)
{
	cam3ad_csl_shim_set_active((cam3ad_csl_shim_ctx_t *)user_ctx);
	return (int32_t)cam3ad_csl_release_device((int32_t)hSession, hDevice);
}

static int32_t
csl_shim_ofe_alloc_buf(void *user_ctx, const char *pName, cam3ad_csl_buf_info_t *pBufInfo,
    uint32_t size, uint32_t alignment, uint32_t flags, uint64_t heapMask, uint32_t reserved)
{
	(void)heapMask; (void)reserved;
	cam3ad_csl_shim_ctx_t *shim = (cam3ad_csl_shim_ctx_t *)user_ctx;
	if (shim == NULL || pBufInfo == NULL) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	cam3ad_csl_shim_set_active(shim);
	cam3ad_csl_buffer_info_t bi;
	memset(&bi, 0, sizeof(bi));
	int rc = cam3ad_csl_alloc((pName != NULL) ? pName : "OFE_Buf", &bi,
	    (size_t)size, (size_t)alignment, flags, NULL, 0u);
	if (rc != CAM3AD_CSL_SUCCESS) {
		return (int32_t)rc;
	}
	uint32_t iova = 0u;
	(void)cam3ad_csl_shim_lookup_iova(shim, bi.hBuffer, &iova, NULL, NULL);
	memset(pBufInfo, 0, sizeof(*pBufInfo));
	pBufInfo->hBuffer = bi.hBuffer;
	pBufInfo->pVirtualAddr = bi.pVirtualAddr;
	pBufInfo->offset = iova;
	pBufInfo->fd = bi.fd;
	pBufInfo->size = bi.size;
	pBufInfo->flags = bi.flags;
	return CAM3AD_CSL_SUCCESS;
}

static int32_t
csl_shim_ofe_release_buf(void *user_ctx, uint32_t hBuffer)
{
	cam3ad_csl_shim_set_active((cam3ad_csl_shim_ctx_t *)user_ctx);
	return (int32_t)cam3ad_csl_release_buffer((int32_t)hBuffer);
}

static int32_t
csl_shim_ofe_submit(void *user_ctx, uint32_t hSession, int32_t hDevice,
    uint32_t hPacketBuf, uint64_t offset, uint32_t flags)
{
	cam3ad_csl_shim_ctx_t *shim = (cam3ad_csl_shim_ctx_t *)user_ctx;
	if (shim == NULL) {
		return CAM3AD_CSL_EINVALIDARG;
	}
	cam3ad_csl_shim_set_active(shim);
	/* Primary path: stock libcamxofehwl.so submits a structured SM8750 cam_packet. */
	int rc = cam3ad_csl_submit((int32_t)hSession, hDevice, (int32_t)hPacketBuf, offset, flags);
	if (rc == CAM3AD_CSL_SUCCESS) {
		return CAM3AD_CSL_SUCCESS;
	}
	/* Secondary path: cam3ad_ofehwl_compile_frame() passes a raw CDM byte stream with length in flags. */
	cam3ad_csl_buffer_info_t bi;
	if (cam3ad_csl_get_buffer_info((int32_t)hPacketBuf, &bi) != CAM3AD_CSL_SUCCESS ||
	    offset >= bi.size) {
		return (int32_t)rc;
	}
	uint32_t cmd_len = (flags > 0u && (uint64_t)flags <= bi.size - offset)
	    ? flags : (uint32_t)(bi.size - offset);
	cam3ad_csl_buffer_info_t wrap;
	const uint32_t pkt_sz = (uint32_t)offsetof(cam3ad_cam_packet_t, payload) +
	    (uint32_t)sizeof(cam3ad_cam_cmd_buf_desc_t);
	if (cam3ad_csl_alloc("OFE_WrapPkt", &wrap, pkt_sz, 64u, 0u, &hDevice, 1u) != CAM3AD_CSL_SUCCESS) {
		return CAM3AD_CSL_ENOMEMORY;
	}
	cam3ad_cam_packet_t hdr;
	memset(&hdr, 0, sizeof(hdr));
	hdr.header.op_code = CAM3AD_PKT_OPCODE_UPDATE_DEV;
	hdr.header.size = pkt_sz;
	hdr.header.request_id = cam3ad_csl_shim_total_submits(shim) + 1u;
	hdr.cmd_buf_offset = 0u;
	hdr.num_cmd_buf = 1u;
	memcpy(wrap.pVirtualAddr, &hdr, offsetof(cam3ad_cam_packet_t, payload));
	cam3ad_cam_cmd_buf_desc_t cd;
	memset(&cd, 0, sizeof(cd));
	cd.mem_handle = (int32_t)hPacketBuf;
	cd.offset = (uint32_t)offset;
	cd.size = (uint32_t)bi.size;
	cd.length = cmd_len;
	cd.type = CAM3AD_CMD_BUF_TYPE_DIRECT;
	memcpy((uint8_t *)wrap.pVirtualAddr + offsetof(cam3ad_cam_packet_t, payload), &cd, sizeof(cd));
	rc = cam3ad_csl_submit((int32_t)hSession, hDevice, wrap.hBuffer, 0u, flags);
	(void)cam3ad_csl_release_buffer(wrap.hBuffer);
	return (int32_t)rc;
}

static uint32_t
csl_shim_ofe_cdm_hdr_size(void *user_ctx, uint32_t cmd_type)
{
	(void)user_ctx;
	return cam3ad_csl_cdm_get_cmd_header_size(cmd_type);
}

static void
bind_csl_shim_to_ofehwl_ops(cam3ad_csl_shim_ctx_t *shim, cam3ad_ofehwl_csl_ops_t *ops)
{
	memset(ops, 0, sizeof(*ops));
	ops->user_ctx = shim;
	ops->acquire_device = csl_shim_ofe_acquire_device;
	ops->release_device = csl_shim_ofe_release_device;
	ops->alloc_buf = csl_shim_ofe_alloc_buf;
	ops->release_buf = csl_shim_ofe_release_buf;
	ops->submit = csl_shim_ofe_submit;
	ops->cdm_get_cmd_header_size = csl_shim_ofe_cdm_hdr_size;
}

static int
cam3ad_load_libs(cam3ad_state_t *st, const char *lib_dir)
{
	char tuned_path[512];
	snprintf(st->lib_dir, sizeof(st->lib_dir), "%s", lib_dir);
	snprintf(tuned_path, sizeof(tuned_path), "%s/com.zte.tuned.zte_ov50e40_aston.bin", lib_dir);

	if (bionic_elf_ctx_init(&st->elf, lib_dir) != 0) {
		fprintf(stderr, "cam3ad: bionic_elf_ctx_init(%s) failed\n", lib_dir);
		return -1;
	}
	g_dbg_ctx = &st->elf;
	st->elf.verbose = false;
	bionic_shims_set_camx_log(st->verbose ? 1 : 0);
	bionic_shims_register(&st->elf);
	/* Always initialize lightweight unified CSL shim + M2a Stock ImageFormatUtils/SettingsManager
	 * bindings (< 1 MB) BEFORE libcamxcoreutils.so so zero-restart hot-toggle of M4 Dynamic Still
	 * (CAM3AD_OP_RENDER_STILL) works anytime while heavy OFE/IPE .so remain 100% lazy! */
	st->csl_shim = cam3ad_csl_shim_create();
	if (st->csl_shim != NULL) {
		cam3ad_csl_shim_set_active(st->csl_shim);
		bind_csl_shim_to_ofehwl_ops(st->csl_shim, &st->csl_ops);
		(void)cam3ad_ofehwl_register_shims(&st->ofehwl, &st->elf, lib_dir, &st->csl_ops);
		(void)cam3ad_ipehwl_register_shims(&st->ipehwl, &st->elf, st->csl_shim, NULL);
		/* Register unified cam3ad_csl_shim LAST so all 13 CSL + 13 CDM + 5 Bionic rwlock
		 * shims route to st->csl_shim for libcamxcoreutils, libcamxofehwl & libcamxhwlipedriver! */
		(void)cam3ad_csl_shim_register(&st->elf);
	}

	bionic_elf_module_t *m_cpp   = bionic_elf_load(&st->elf, "libc++.so");
	bionic_elf_module_t *m_com   = bionic_elf_load(&st->elf, "com.qti.stats.common.so");
	bionic_elf_module_t *m_cv    = bionic_elf_load(&st->elf, "libopencv3a.so");
	/* M2a/M4: Non-fatally load Stock libcamximageformatutils.so & libcamxsettingsmanager.so BEFORE
	 * libcamxcoreutils.so so ImageBuffer/PacketBuilder/OFE/IPE bind genuine Stock symbols. */
	{
		bionic_elf_module_t *m_ifmt = bionic_elf_load(&st->elf, "libcamximageformatutils.so");
		bionic_elf_module_t *m_set  = bionic_elf_load(&st->elf, "libcamxsettingsmanager.so");
		if (m_ifmt != NULL || m_set != NULL ||
		    st->enable_ofehwl || st->enable_ipehwl || st->enable_m2_cdm) {
			fprintf(stderr, "cam3ad: M2a aux libs imgfmt=%p(u=%u) settings=%p(u=%u)\n",
			    (void *)m_ifmt, m_ifmt ? m_ifmt->unresolved_count : 999u,
			    (void *)m_set,  m_set  ? m_set->unresolved_count  : 999u);
		}
	}
	bionic_elf_module_t *m_cu    = bionic_elf_load(&st->elf, "libcamxcoreutils.so");
	bionic_elf_module_t *m_aecx  = bionic_elf_load(&st->elf, "com.qti.stats.aecxcore.so");
	bionic_elf_module_t *m_aec   = bionic_elf_load(&st->elf, "com.qti.stats.aec.so");
	bionic_elf_module_t *m_awb   = bionic_elf_load(&st->elf, "com.qti.stats.awb.so");
	bionic_elf_module_t *m_pdlib = bionic_elf_load(&st->elf, "com.qti.stats.pdlib.so");
	if (!m_cpp || !m_com || !m_cv || !m_cu || !m_aecx || !m_aec || !m_awb || !m_pdlib) {
		fprintf(stderr, "cam3ad: failed loading one or more stock libraries from %s\n", lib_dir);
		return -2;
	}

	typedef void *(*tdm_create_fn)(void);
	typedef int   (*tdm_load_fn)(void *, const char *);
	typedef int   (*tdm_tree_fn)(void *);
	typedef void *(*tdm_get_fn)(void *);
	tdm_create_fn fn_create = (tdm_create_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager6CreateEv");
	tdm_load_fn   fn_load   = (tdm_load_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager17LoadTunedDataFileEPKc");
	tdm_tree_fn   fn_tree   = (tdm_tree_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager19CreateTunedModeTreeEv");
	tdm_get_fn    fn_get    = (tdm_get_fn)bionic_elf_sym(m_cu, "_ZN4CamX17TuningDataManager12GetChromatixEv");
	if (!fn_create || !fn_load || !fn_tree || !fn_get) {
		fprintf(stderr, "cam3ad: TuningDataManager symbols missing\n");
		return -3;
	}
	st->fn_tdm_create = fn_create;
	st->fn_tdm_load   = fn_load;
	st->fn_tdm_tree   = fn_tree;
	st->fn_tdm_get    = fn_get;
	st->tdm = fn_create();
	int rc_load = fn_load(st->tdm, tuned_path);
	int rc_tree = fn_tree(st->tdm);
	st->chromatix_pp = fn_get(st->tdm);
	if (rc_load != 0 || rc_tree != 0 || st->chromatix_pp == NULL) {
		fprintf(stderr, "cam3ad: TuningDataManager failed load=%d tree=%d pp=%p (%s)\n",
		    rc_load, rc_tree, st->chromatix_pp, tuned_path);
		return -4;
	}
	st->sensor_tuning[1].tried = true;
	st->sensor_tuning[1].loaded = true;
	st->sensor_tuning[1].tdm = st->tdm;
	st->sensor_tuning[1].chromatix_pp = st->chromatix_pp;
	st->active_sensor_id = 1u;

	/* Match Stock RedMagic 10 Pro camx_r1_filtered.log FillStatsTuningData:
	 * mode=0, sensor=1, usecase=0, feature1=2 (activates ADRCLuxFaceCap -> ADRC ~1.25 indoor). */
	uint32_t pairs[14] = { 0,0, 1,1, 2,0, 3,2, 4,0, 5,0, 6,0 };
	memcpy(st->mode_pairs, pairs, sizeof(pairs));
	st->ch_param.pParameterParser = st->chromatix_pp;
	st->ch_param.pModeInfo = st->mode_pairs;
	st->ch_param.numModes = 7u;
	st->ch_param.pad = 0u;
	st->log_cb = bionic_shims_get_stats_log_cb();

	memset(&st->awb_entry, 0, sizeof(st->awb_entry));
	st->awb_entry.size = sizeof(st->awb_entry);
	((void (*)(chi_algo_entry_t *))bionic_elf_sym(m_awb, "ChiAWBAlgorithmEntry"))(&st->awb_entry);

	memset(&st->aec_entry, 0, sizeof(st->aec_entry));
	st->aec_entry.size = sizeof(st->aec_entry);
	((void (*)(chi_algo_entry_t *))bionic_elf_sym(m_aec, "ChiAECAlgorithmEntry"))(&st->aec_entry);

	memset(&st->pd_entry, 0, sizeof(st->pd_entry));
	st->pd_entry.size = sizeof(st->pd_entry);
	((void (*)(chi_pd_entry_t *))bionic_elf_sym(m_pdlib, "ChiPDLibraryEntry"))(&st->pd_entry);

	if (!st->awb_entry.Create || !st->aec_entry.Create || !st->pd_entry.CreatePDLib) {
		fprintf(stderr, "cam3ad: algorithm entry points missing\n");
		return -5;
	}

	st->awb_grid  = calloc(CAM3AD_BG_CELLS, sizeof(awb_bg_grid_56_t));
	st->aec_grid  = calloc(CAM3AD_BG_CELLS, sizeof(awb_bg_grid_56_t));
	st->last_bg_grid = calloc(CAM3AD_BG_CELLS, sizeof(cam3ad_bg_cell_t));
	st->aec_out0  = calloc(1, 2048);
	st->aec_out1  = calloc(1, 512);
	st->pd_plain16 = malloc(4096u * 768u * sizeof(uint16_t));
	st->pd_out    = calloc(1, 0x10000);
	st->pd_cal    = calloc(1, 0x1400);
	st->pd_init_p = calloc(1, 0x3200);
	if (!st->awb_grid || !st->aec_grid || !st->last_bg_grid || !st->aec_out0 || !st->aec_out1 ||
	    !st->pd_plain16 || !st->pd_out || !st->pd_cal || !st->pd_init_p) {
		fprintf(stderr, "cam3ad: OOM allocating scratch buffers\n");
		return -6;
	}

	if (cam3ad_cc14_load_file(tuned_path, &st->cc14)) {
		st->sensor_tuning[1].cc14 = st->cc14;
		fprintf(stderr, "cam3ad: loaded stock cc14_ipe_v2 2D CCM (%u lux bands, %u matrices, flash=%d)\n",
		    st->cc14.num_lights, st->cc14.total_mats, st->cc14.has_flash ? 1 : 0);
	} else {
		fprintf(stderr, "cam3ad: WARNING: cc14_ipe_v2 parse failed for %s\n", tuned_path);
	}

	/* Optional N1a native Stock libhwliqinterface2.so bridge (100% non-fatal if absent on device) */
	if (cam3ad_hwliq_init(&st->hwliq, &st->elf, st->chromatix_pp) != 0) {
		fprintf(stderr, "cam3ad: optional libhwliqinterface2.so not active (falling back to cc14 parser)\n");
	}

	st->libs_loaded = true;
	fprintf(stderr, "cam3ad: loaded stock QTI AWB+AEC+AECXCore+PDLib + TuningDataManager from %s\n", lib_dir);
	fflush(stderr);
	return 0;
}

static bool
cam3ad_ensure_sensor_tuning(cam3ad_state_t *st, uint32_t sensor_id)
{
	static const char *const k_tuned_names[4] = {
		"com.zte.tuned.zte_ov02f10_aston.bin",
		"com.zte.tuned.zte_ov50e40_aston.bin",
		"com.zte.tuned.zte_ov16a1q_aston.bin",
		"com.zte.tuned.zte_ov50d40_aston.bin",
	};
	if (sensor_id > 3u || !st->libs_loaded) {
		return false;
	}
	cam3ad_sensor_tuning_t *slot = &st->sensor_tuning[sensor_id];
	if (slot->tried) {
		return slot->loaded;
	}
	slot->tried = true;
	slot->loaded = false;

	char tuned_path[512];
	snprintf(tuned_path, sizeof(tuned_path), "%s/%s", st->lib_dir, k_tuned_names[sensor_id]);
	struct stat sb;
	if (stat(tuned_path, &sb) != 0 || sb.st_size <= 0) {
		fprintf(stderr, "cam3ad: sensor=%u tuning %s not present (secondary fallback)\n",
		    sensor_id, tuned_path);
		fflush(stderr);
		return false;
	}
	if (!st->fn_tdm_create || !st->fn_tdm_load || !st->fn_tdm_tree || !st->fn_tdm_get) {
		return false;
	}
	void *tdm = st->fn_tdm_create();
	if (tdm == NULL) {
		return false;
	}
	int rc_load = st->fn_tdm_load(tdm, tuned_path);
	int rc_tree = (rc_load == 0) ? st->fn_tdm_tree(tdm) : -1;
	void *pp = (rc_tree == 0) ? st->fn_tdm_get(tdm) : NULL;
	if (rc_load != 0 || rc_tree != 0 || pp == NULL) {
		fprintf(stderr, "cam3ad: sensor=%u TuningDataManager failed load=%d tree=%d pp=%p (%s)\n",
		    sensor_id, rc_load, rc_tree, pp, tuned_path);
		fflush(stderr);
		return false;
	}
	slot->tdm = tdm;
	slot->chromatix_pp = pp;
	if (cam3ad_cc14_load_file(tuned_path, &slot->cc14)) {
		fprintf(stderr, "cam3ad: sensor=%u loaded %s + cc14 (%u lux bands, %u mats, flash=%d)\n",
		    sensor_id, k_tuned_names[sensor_id], slot->cc14.num_lights, slot->cc14.total_mats,
		    slot->cc14.has_flash ? 1 : 0);
	} else {
		fprintf(stderr, "cam3ad: sensor=%u loaded %s (no cc14_ipe_v2 table)\n",
		    sensor_id, k_tuned_names[sensor_id]);
	}
	fflush(stderr);
	slot->loaded = true;
	return true;
}

static int
cam3ad_init_pdlib(cam3ad_state_t *st, const struct redwood_camera_eeprom *eep, bool has_eep)
{
	bool eep_pd_valid = has_eep &&
	    (eep->valid_mask & REDWOOD_CAM_EEP_PDAF_DCC) != 0u &&
	    (eep->valid_mask & REDWOOD_CAM_EEP_PDAF_GM) != 0u;

	if (st->pd != NULL) {
		if (!eep_pd_valid || (st->pd_has_live_eep &&
		    memcmp(&st->pd_eep, eep, sizeof(*eep)) == 0)) {
			return 0; /* already initialized with identical factory EEPROM */
		}
		if (st->pd->Destroy != NULL) {
			st->pd->Destroy(st->pd, NULL);
		}
		st->pd = NULL;
	}

	uint32_t cam_info[8] = { 0 };
	pd_create_entry_t ce[1];
	memset(ce, 0, sizeof(ce));
	ce[0].type = 2u;
	ce[0].pData = cam_info;
	ce[0].size = sizeof(cam_info);
	pd_create_info_t ci = { ce, 1u, 0u };

	pd_handle_t *pd = NULL;
	int rc_cr = st->pd_entry.CreatePDLib((void **)&pd, &ci);
	if (rc_cr != 0 || pd == NULL) {
		fprintf(stderr, "cam3ad: CreatePDLib failed rc=%d\n", rc_cr);
		return -1;
	}

	uint8_t *cal = st->pd_cal;
	memset(cal, 0, 0x1400);
	wr_i32(cal, 0x000, 1); /* isAvailable */
	if (eep_pd_valid) {
		wr_u16(cal, 0x004, eep->pd_version);
		wr_u16(cal, 0x006, eep->pd_gm_w);
		wr_u16(cal, 0x008, eep->pd_gm_h);
		memcpy(cal + 0x00a, eep->pd_gm_left,  221u * sizeof(uint16_t));
		memcpy(cal + 0x1c4, eep->pd_gm_right, 221u * sizeof(uint16_t));
		memcpy(cal + 0x8ac, eep->pd_dcc,      48u * sizeof(int16_t));
		wr_u16(cal, 0xbcc, eep->pd_dcc_q);
		wr_u16(cal, 0xbce, eep->pd_dcc_q);
		wr_u16(cal, 0xbd0, eep->pd_dcc_w);
		wr_u16(cal, 0xbd2, eep->pd_dcc_h);
		wr_u16(cal, 0xbe2, eep->pd_dcc_w);
		wr_u16(cal, 0xbe4, eep->pd_dcc_h);
	} else {
		wr_u16(cal, 0x004, 0x000au);
		wr_u16(cal, 0x006, 17u);
		wr_u16(cal, 0x008, 13u);
		for (int i = 0; i < 221; i++) {
			wr_u16(cal, 0x00a + (size_t)i * 2u, 256u);
			wr_u16(cal, 0x1c4 + (size_t)i * 2u, 256u);
		}
		for (int i = 0; i < 48; i++) {
			wr_i16(cal, 0x8ac + (size_t)i * 2u, (int16_t)(35 * 16));
		}
		wr_u16(cal, 0xbcc, 4u); wr_u16(cal, 0xbce, 4u);
		wr_u16(cal, 0xbd0, 8u); wr_u16(cal, 0xbd2, 6u);
		wr_u16(cal, 0xbe2, 8u); wr_u16(cal, 0xbe4, 6u);
	}

	uint8_t *ip = st->pd_init_p;
	memset(ip, 0, 0x3200);
	/* nativePatternInfo (stock ov50e40_pdaf 4096x768 2PD) */
	wr_u32(ip, 0x0c20, 4096u);
	wr_u32(ip, 0x0c24, 768u);
	wr_i32(ip, 0x0c28, 0);
	wr_i32(ip, 0x0c2c, 0);
	wr_u32(ip, 0x0c30, 8192u);
	wr_u32(ip, 0x0c34, 6144u);
	wr_u32(ip, 0x0c38, 8192u);
	wr_u32(ip, 0x0c3c, 6144u);
	wr_u32(ip, 0x0c40, 4096u);
	wr_u32(ip, 0x0c44, 3072u);
	wr_i32(ip, 0x0c48, 3);       /* orientation = 3 */
	wr_i32(ip, 0x0c4c, 1);       /* bufferFormat = 1 (MIPI RAW10 native) */
	wr_f32(ip, 0x0c50, 2.0f);    /* H downscale */
	wr_f32(ip, 0x0c54, 4.0f);    /* V downscale */
	/* Sensor/Actuator info */
	wr_i32(ip, 0x0d78, 3);       /* bayerPattern = BGGR (stock ov50e40_pdaf) */
	wr_u32(ip, 0x0d7c, 64u);     /* blackLevel */
	wr_u32(ip, 0x0d80, 10u);     /* pixelDepth */
	wr_i16(ip, 0x0d8c, (eep_pd_valid && eep->af_macro > 0) ? (int16_t)eep->af_macro : 649);
	wr_i16(ip, 0x0d8e, (eep_pd_valid && eep->af_inf > 0) ? (int16_t)eep->af_inf : 369);
	wr_f32(ip, 0x0d90, CAM3AD_ACTUATOR_SENS_UM_PER_DAC);
	wr_i32(ip, 0x0d94, 1);       /* pixelOrderType = 1 */
	wr_ptr(ip, 0x0d98, cal);     /* pCalibration */
	/* bufferDataInfo */
	wr_u32(ip, 0x25dc, 4096u);
	wr_u32(ip, 0x25e0, 8192u);   /* Plain16 stride */
	wr_u32(ip, 0x25ec, 768u);
	wr_i32(ip, 0x25f8, 2);       /* Plain16 */
	wr_i32(ip, 0x25fc, 4);       /* 2PD */
	/* Settings */
	wr_u32(ip, 0x284c, 1u);
	wr_u32(ip, 0x2854, 0u);
	wr_i32(ip, 0x286c, 1);       /* disableLCR = 1 */
	wr_u32(ip, 0x2874, st->verbose ? 2u : 0u);
	wr_i32(ip, 0x287c, 0);       /* DualPDHWEnable = 0 (SW 2PD) */
	wr_i32(ip, 0x2880, 0);
	wr_i32(ip, 0x2884, 0);
	wr_u32(ip, 0x2890, 0u);
	wr_u32(ip, 0x2894, 0u);
	wr_u32(ip, 0x2898, 4095u);
	wr_u32(ip, 0x289c, 3071u);
	wr_u32(ip, 0x28ac, 1u);      /* sensorMode = 1 */
	memcpy(ip + 0x31e0, &st->ch_param, sizeof(st->ch_param));

	int rc_init = pd->Initialize(pd, ip);
	if (rc_init != 0) {
		fprintf(stderr, "cam3ad: PDLibInitialize failed rc=%d\n", rc_init);
		if (pd->Destroy != NULL) pd->Destroy(pd, NULL);
		return -2;
	}
	st->pd = pd;
	st->pd_has_live_eep = eep_pd_valid;
	if (eep_pd_valid) {
		st->pd_eep = *eep;
	}
	fprintf(stderr, "cam3ad: PDLib initialized OK (live_eep=%d af=%u..%u gm=%ux%u dcc=%ux%u(q=%u))\n",
	    eep_pd_valid ? 1 : 0,
	    eep_pd_valid ? eep->af_inf : 369u,
	    eep_pd_valid ? eep->af_macro : 649u,
	    eep_pd_valid ? eep->pd_gm_w : 17u,
	    eep_pd_valid ? eep->pd_gm_h : 13u,
	    eep_pd_valid ? eep->pd_dcc_w : 8u,
	    eep_pd_valid ? eep->pd_dcc_h : 6u,
	    eep_pd_valid ? eep->pd_dcc_q : 4u);
	fflush(stderr);
	return 0;
}

static void
destroy_awb_handle(awb_handle_t *awb)
{
	if (awb == NULL || awb->Destroy == NULL) return;
	uint32_t destroy_mask = 1u; /* bit cameraId=0 */
	uint32_t cam_info[8] = { 0 };
	algo_destroy_entry_t entries[2] = {
		{ 0u, 0u, &destroy_mask, (uint32_t)sizeof(destroy_mask), 0u },
		{ 1u, 0u, cam_info,      (uint32_t)sizeof(cam_info),     0u },
	};
	algo_destroy_list_t dlist = { entries, 2u, 0u };
	awb->Destroy(awb, &dlist);
}

static void
destroy_aec_handle(aec_handle_t *aec)
{
	if (aec == NULL || aec->Destroy == NULL) return;
	uint32_t destroy_mask = 1u; /* bit cameraId=0 */
	uint32_t cam_info[8] = { 0 };
	algo_destroy_entry_t entries[2] = {
		{ 0u, 0u, &destroy_mask, (uint32_t)sizeof(destroy_mask), 0u },
		{ 1u, 0u, cam_info,      (uint32_t)sizeof(cam_info),     0u },
	};
	algo_destroy_list_t dlist = { entries, 2u, 0u };
	aec->Destroy(aec, &dlist);
}

static void
cam3ad_set_aec_fps_range(aec_handle_t *aec, float fps_min, float fps_max)
{
	if (aec == NULL || aec->SetParam == NULL) {
		return;
	}
	if (fps_min < 5.0f) fps_min = 5.0f;
	if (fps_max < fps_min) fps_max = fps_min;
	float fps[2] = { fps_min, fps_max };
	qti_tlv_in_t e = { fps, sizeof(fps), 8u }; /* AECAlgoSetParamFPSRange */
	qti_tlv_in_list_t l = { &e, 1u, 0u };
	(void)aec->SetParam(aec, &l);
}

_Static_assert(sizeof(cam3ad_bg_cell_t) == sizeof(cam3ad_m2_bg_cell_in_t), "bg cell size parity");
_Static_assert(offsetof(cam3ad_bg_cell_t, r_sum) == offsetof(cam3ad_m2_bg_cell_in_t, r_sum), "r_sum parity");
_Static_assert(offsetof(cam3ad_bg_cell_t, valid_cnt) == offsetof(cam3ad_m2_bg_cell_in_t, valid_cnt), "valid_cnt parity");
_Static_assert(offsetof(cam3ad_bg_cell_t, sat_cnt) == offsetof(cam3ad_m2_bg_cell_in_t, sat_cnt), "sat_cnt parity");

static void cam3ad_m4_teardown_all(cam3ad_state_t *st, uint32_t *out_shots, uint32_t *out_bufs);

static void
cam3ad_handle_reset(cam3ad_state_t *st, const cam3ad_reset_req_t *req, cam3ad_reset_resp_t *resp)
{
	memset(resp, 0, sizeof(*resp));
	if (!st->libs_loaded) {
		resp->status = -1;
		return;
	}

	uint32_t sw = (req->sensor_w >= 640u) ? req->sensor_w : 4096u;
	uint32_t sh = (req->sensor_h >= 480u) ? req->sensor_h : 3072u;
	uint32_t line_ns = (req->line_ns >= 1000u) ? req->line_ns : 5333u;
	uint32_t max_lines = (req->frame_lines_max >= 1000u) ? req->frame_lines_max : 65534u;
	float max_gain = (req->gain_unity > 0u && req->gain_max >= req->gain_unity)
	    ? ((float)req->gain_max / (float)req->gain_unity) : 63.75f;
	float fps_min = (req->fps_min >= 5.0f && req->fps_min <= 120.0f) ? req->fps_min : 10.0f;
	float fps_max = (req->fps_max >= fps_min && req->fps_max <= 240.0f) ? req->fps_max : 30.0f;

	/* Warm-start session reuse (<60s reconnect on identical sensor & geometry):
	 * keeps already-converged Stock AWB + AECXCore handles alive so stream stop/start
	 * (photo mode transitions, brief backgrounding) never cold-resets to 1.95ms / 1.00x! */
	uint64_t now_us = mono_us();
	bool can_warm_reuse = (st->awb != NULL && st->aec != NULL &&
	    st->aec_steps >= 2u &&
	    req->sensor_id != 0u && req->sensor_id == st->last_sensor_id &&
	    sw == st->sensor_w && sh == st->sensor_h &&
	    req->init_exp_ns >= 10000ULL &&
	    isfinite(req->init_gain) && req->init_gain >= 0.99f &&
	    st->last_3a_us > 0ULL && now_us >= st->last_3a_us &&
	    (now_us - st->last_3a_us) <= 60000000ULL);
	if (can_warm_reuse) {
		st->max_gain = max_gain;
		st->last_fps_min = fps_min;
		st->last_fps_max = fps_max;
		if (fabsf(fps_max - st->active_fps_max) > 0.5f) {
			cam3ad_set_aec_fps_range(st->aec, fps_min, fps_max);
			st->active_fps_max = fps_max;
		}
		double warm_ev = (double)req->init_exp_ns * (double)req->init_gain;
		for (int hi = 0; hi < 16; hi++) {
			st->aec_hist_ev[hi] = warm_ev;
		}
		st->last_aec_exp_ns = req->init_exp_ns;
		st->last_aec_gain = req->init_gain;
		st->warm_reused = true;
		if (sw == 4096u && sh == 3072u && st->pd == NULL) {
			(void)cam3ad_init_pdlib(st, &req->eep, req->has_eeprom != 0u);
		}
		st->sessions++;
		resp->awb_ready = 1u;
		resp->aec_ready = 1u;
		resp->pdlib_ready = (st->pd != NULL) ? 1u : 0u;
		resp->start_exp_ns = req->init_exp_ns;
		resp->start_gain = req->init_gain;
		resp->otp_rg = st->last_otp_rg;
		resp->otp_bg = st->last_otp_bg;
		resp->status = 0;
		fprintf(stderr, "cam3ad: WARM-RESET session=#%u (age=%.1fs kept AWB+AEC, %ux%u fps=[%.1f..%.1f] init=%.2fms/%.2fx pd=%u)\n",
		    st->sessions, (double)(now_us - st->last_3a_us) * 1e-6, sw, sh,
		    fps_min, fps_max, (double)req->init_exp_ns * 1e-6, req->init_gain, resp->pdlib_ready);
		fflush(stderr);
		return;
	}

	if (st->awb != NULL) {
		destroy_awb_handle(st->awb);
		st->awb = NULL;
	}
	if (st->aec != NULL) {
		destroy_aec_handle(st->aec);
		st->aec = NULL;
	}

	uint32_t sid = (req->sensor_id <= 3u) ? req->sensor_id : 1u;
	st->has_last_bg_grid = false;
	if (sid != 1u && sid != 3u) {
		cam3ad_reclaim_cross_camera(st, "reset-non-rear", true, true, false, true);
	} else {
		cam3ad_reclaim_cross_camera(st, "reset-rear", false, false, true, false);
	}
	if (!cam3ad_ensure_sensor_tuning(st, sid)) {
		resp->status = -3;
		fprintf(stderr, "cam3ad: RESET sensor=%u tuning unavailable; client should use C ISP\n", sid);
		fflush(stderr);
		return;
	}
	st->active_sensor_id = sid;
	st->last_sensor_id = req->sensor_id;
	st->ch_param.pParameterParser = st->sensor_tuning[sid].chromatix_pp;

	/* Stock NX789J optical & binning parameters per physical sensor (DTS + sensormodule .so) */
	float sensor_focal = 5.43f;
	float sensor_fnum = 1.88f;
	uint32_t sensor_bin = 2u;
	if (sid == 2u) {        /* Front UDC OV16A1Q */
		sensor_focal = 3.54f;
		sensor_fnum = 2.00f;
		sensor_bin = 2u;
	} else if (sid == 3u) { /* Rear UltraWide OV50D40 */
		sensor_focal = 2.16f;
		sensor_fnum = 2.20f;
		sensor_bin = 2u;
	} else if (sid == 0u) { /* Rear Macro OV02F10 */
		sensor_focal = 1.97f;
		sensor_fnum = 2.40f;
		sensor_bin = 1u;
	}
	st->sensor_w = sw;
	st->sensor_h = sh;
	st->max_gain = max_gain;
	st->last_fps_min = fps_min;
	st->last_fps_max = fps_max;
	st->active_fps_max = fps_max;
	st->warm_reused = false;
	st->aec_fid = 10u;
	st->awb_fid = 10u;
	st->aec_steps = 0u;
	st->aec_settled_cnt = 0u;
	st->last_aec_exp_ns = req->init_exp_ns > 0u ? req->init_exp_ns : 16665625ULL;
	st->last_aec_gain = req->init_gain >= 1.0f ? req->init_gain : 3.0f;
	st->last_digital_gain = 1.0f;
	st->last_lux = 250.0f;
	st->last_cct = 5000.0f;
	st->last_adrc = 1.0f;
	st->last_dark_boost = 1.0f;

	/* ---- 1. Create & configure Stock AWB with live per-sensor OTP calibration ---- */
	awb_otp_cal_t otp;
	memset(&otp, 0, sizeof(otp));
	bool has_awb_otp = req->has_eeprom &&
	    (req->eep.valid_mask & REDWOOD_CAM_EEP_AWB) != 0u &&
	    req->eep.awb_rg > 100u && req->eep.awb_bg > 100u;
	if (has_awb_otp) {
		otp.count = 1;
		otp.entries[0].isAvailable = 1;
		otp.entries[0].cct = 5000;
		otp.entries[0].rg = (float)req->eep.awb_rg / 1023.0f;
		otp.entries[0].bg = (float)req->eep.awb_bg / 1023.0f;
	} else if (sid == 1u) {
		otp.count = 1;
		otp.entries[0].isAvailable = 1;
		otp.entries[0].cct = 5000;
		otp.entries[0].rg = 0.415445f;
		otp.entries[0].bg = 0.472141f;
	} else {
		/* Per-sensor Stock Chromatix refPtV1 D50 (5000K) golden white points (otp.count=0 => golden mode) */
		otp.count = 0;
		otp.entries[0].isAvailable = 0;
		otp.entries[0].cct = 5000;
		if (sid == 3u) {        /* Rear UltraWide OV50D40 */
			otp.entries[0].rg = 0.524047f;
			otp.entries[0].bg = 0.708586f;
		} else if (sid == 2u) { /* Front UDC OV16A1Q */
			otp.entries[0].rg = 0.660929f;
			otp.entries[0].bg = 0.375669f;
		} else {                /* Rear Macro OV02F10 */
			otp.entries[0].rg = 0.613004f;
			otp.entries[0].bg = 0.743699f;
		}
	}
	st->last_otp_rg = otp.entries[0].rg;
	st->last_otp_bg = otp.entries[0].bg;
	resp->otp_rg = otp.entries[0].rg;
	resp->otp_bg = otp.entries[0].bg;

	uint32_t cam_info[8] = { 0 };
	qti_tlv_in_t awb_ce[7] = {
		{ &st->ch_param, sizeof(st->ch_param), 0u },
		{ st->log_cb,    sizeof(st->log_cb),   1u },
		{ NULL,          0u,                   2u },
		{ NULL,          0u,                   3u },
		{ NULL,          0u,                   4u },
		{ cam_info,      sizeof(cam_info),     5u },
		{ &otp,          sizeof(otp),          6u },
	};
	qti_tlv_in_list_t awb_ci = { awb_ce, 7u, 0u };
	awb_handle_t *awb = NULL;
	int rc_awb = st->awb_entry.Create(&awb_ci, (void **)&awb);
	if (rc_awb == 0 && awb != NULL) {
		uint8_t awb_sinfo[0x98];
		memset(awb_sinfo, 0, sizeof(awb_sinfo));
		wr_u32(awb_sinfo, 0x00, sw);
		wr_u32(awb_sinfo, 0x04, sh);
		wr_f32(awb_sinfo, 0x48, sensor_focal);
		wr_u32(awb_sinfo, 0x88, sensor_bin);
		wr_u32(awb_sinfo, 0x8c, sensor_bin);
		uint32_t awb_role[8] = { 0 };
		uint32_t awb_win[8] = { 0, 0, sw, sh, 0, 0, 0, 0 };
		/* Binary-verified in com.qti.stats.awb.so (AWBSetParameter table @0x58e44/0x5b0f0):
		 *   type 17 (0x11) = AWBSetParamTypeOperationMode (u32=1)
		 *   type 25 (0x19) = AWBSetParamTypeOverrideSettings (16B zero, matching camx_r1_filtered.log:883)
		 *   type 29 (0x1d) = AWBSetParamTypePipelineDelay (u32=1 -> [ctx+0x65c] @0x133460) */
		uint32_t awb_op_mode = 1u;
		uint32_t awb_pipe_delay = 1u;
		uint32_t awb_override[4] = { 0u, 0u, 0u, 0u };
		qti_tlv_in_t awb_sp_e[7] = {
			{ awb_override,   sizeof(awb_override),   25u },
			{ &awb_pipe_delay, sizeof(awb_pipe_delay), 29u },
			{ awb_sinfo,      sizeof(awb_sinfo),      2u },
			{ &st->ch_param,  sizeof(st->ch_param),   4u },
			{ &awb_op_mode,   sizeof(awb_op_mode),    17u },
			{ awb_role,       sizeof(awb_role),       16u },
			{ awb_win,        sizeof(awb_win),        3u },
		};
		qti_tlv_in_list_t awb_sp_l = { awb_sp_e, 7u, 0u };
		(void)awb->SetParam(awb, &awb_sp_l);
		st->awb = awb;
		resp->awb_ready = 1u;
	} else {
		fprintf(stderr, "cam3ad: AWB Create failed rc=%d (sensor=%u)\n", rc_awb, sid);
	}

	/* ---- 2. Create & configure Stock AEC + AECXCore ---- */
	qti_tlv_in_t aec_ce[5] = {
		{ st->log_cb,    sizeof(st->log_cb),   0u },
		{ NULL,          0u,                   1u },
		{ NULL,          0u,                   2u },
		{ cam_info,      sizeof(cam_info),     3u },
		{ &st->ch_param, sizeof(st->ch_param), 4u },
	};
	qti_tlv_in_list_t aec_ci = { aec_ce, 5u, 0u };
	aec_handle_t *aec = NULL;
	int rc_aec = st->aec_entry.Create(&aec_ci, (void **)&aec);
	if (rc_aec == 0 && aec != NULL) {
		uint32_t op_mode = 0u;
		float fps[2] = { fps_min, fps_max };
		uint32_t cam_role[4] = { 0, 0, 0, 0 };
		uint32_t crop_win[4] = { 0, 0, sw, sh };
		uint8_t sinfo[0x98];
		memset(sinfo, 0, sizeof(sinfo));
		float min_gain = 1.0f;
		uint64_t pclk = 1000000000ULL;
		uint32_t llp = line_ns; /* llp / pclk == line_ns * 1e-9 exact! */
		uint64_t min_exp_ns = (uint64_t)line_ns * 4ULL;
		wr_u32(sinfo, 0x00, sw);
		wr_u32(sinfo, 0x04, sh);
		wr_u32(sinfo, 0x0c, max_lines);
		wr_f32(sinfo, 0x10, max_gain);
		wr_f32(sinfo, 0x14, min_gain);
		wr_u64(sinfo, 0x18, pclk);
		wr_u32(sinfo, 0x20, llp);
		wr_u32(sinfo, 0x30, sw);
		wr_u32(sinfo, 0x34, sh);
		wr_f32(sinfo, 0x3c, sensor_fnum);
		wr_f32(sinfo, 0x48, sensor_focal);
		wr_u64(sinfo, 0x50, min_exp_ns);
		/* Binary-verified in CopySensorInfo (0x3da54) & SetCHIInput (0x3947c):
		 * sinfo+0x88 is uint32_t hBin, sinfo+0x8c is uint32_t vBin. */
		wr_u32(sinfo, 0x88, sensor_bin);
		wr_u32(sinfo, 0x8c, sensor_bin);

		/* Client waits ae_wait+ae_settle frames before next RUN_AEC so every settled frame carries
		 * next_ev_{k-1} (1-step effective lag). Verified in com.qti.stats.aec.so @0x276bc..0x27770. */
		uint32_t pipe_delay = 1u;
		uint32_t multi_exp[4] = { 0u, 1u, 0u, 0u }; /* hdrMode=0, numOfExposures=1, pad=0, DCGMode=0 */
		qti_tlv_in_t sp_e[8] = {
			{ &op_mode,      sizeof(op_mode),      1u },
			{ &st->ch_param, sizeof(st->ch_param), 2u },
			{ fps,           sizeof(fps),          8u },
			{ sinfo,         sizeof(sinfo),        19u },
			{ cam_role,      sizeof(cam_role),     20u },
			{ crop_win,      sizeof(crop_win),     25u },
			{ &pipe_delay,   sizeof(pipe_delay),   26u },
			{ multi_exp,     sizeof(multi_exp),    29u },
		};
		qti_tlv_in_list_t sp_l = { sp_e, 8u, 0u };
		(void)aec->SetParam(aec, &sp_l);

		/* Query StartExposure via exact 40B struct to seed AECXCore history */
		uint8_t s0[1024] = {0}, sexp[512] = {0}, s2[64] = {0}, s3[64] = {0}, s16[256] = {0};
		struct { void *pArray; uint32_t count, elemSize; uint64_t reserved; } s1_desc = { sexp, 4u, 64u, 0ULL };
		qti_tlv_out_t gp_o[5] = {
			{ s0,       sizeof(s0),      0u, 0u,  0u },
			{ &s1_desc, sizeof(s1_desc), 0u, 1u,  0u },
			{ s2,       sizeof(s2),      0u, 2u,  0u },
			{ s3,       sizeof(s3),      0u, 3u,  0u },
			{ s16,      sizeof(s16),     0u, 16u, 0u },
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
		if (rc_gp == 0) {
			st->aec = aec;
			resp->aec_ready = 1u;
			/* Extract StartExposure sensitivity from gp_o[1] (64B items) or gp_o[0], default 270000 ns*1x */
			uint64_t se_ns = 0ULL;
			float se_gain = 1.0f;
			memcpy(&se_ns,   sexp + 0x08, 8);
			memcpy(&se_gain, sexp + 0x10, 4);
			if (se_ns >= 10000ULL && se_ns <= 1000000000ULL && isfinite(se_gain) && se_gain >= 0.99f && se_gain <= 64.0f) {
				resp->start_exp_ns = se_ns;
				resp->start_gain = se_gain;
			} else {
				resp->start_exp_ns = 270000ULL; /* Stock OV50E40 cold-start StartExposure (camx_r1_filtered.log) */
				resp->start_gain = 1.0f;
			}
			st->start_ev = (double)resp->start_exp_ns * (double)resp->start_gain;
			for (int hi = 0; hi < 16; hi++) {
				st->aec_hist_ev[hi] = st->start_ev;
			}
		} else {
			fprintf(stderr, "cam3ad: AEC StartExposure failed rc=%d\n", rc_gp);
			destroy_aec_handle(aec);
		}
	} else {
		fprintf(stderr, "cam3ad: AEC Create failed rc=%d\n", rc_aec);
	}

	/* ---- 3. Initialize Stock PDLib (Rear Wide OV50E40 4096x3072 2PD mode only) ---- */
	if (sid == 1u && sw == 4096u && sh == 3072u) {
		if (cam3ad_init_pdlib(st, &req->eep, req->has_eeprom != 0u) == 0) {
			resp->pdlib_ready = 1u;
		}
	} else if (sid == 1u && st->pd != NULL) {
		resp->pdlib_ready = 1u;
	}

	st->sessions++;
	resp->status = (resp->awb_ready || resp->aec_ready) ? 0 : -2;
	fprintf(stderr, "cam3ad: RESET session=#%u sensor=%u %ux%u line=%uns fps=[%.1f..%.1f] maxG=%.2fx otp=(%.4f,%.4f) ready(awb=%u aec=%u pd=%u)\n",
	    st->sessions, sid, sw, sh, line_ns, fps_min, fps_max, max_gain,
	    resp->otp_rg, resp->otp_bg, resp->awb_ready, resp->aec_ready, resp->pdlib_ready);
	fflush(stderr);
}

/*
 * Expand 20-byte IPC BG grid cells to Stock Qualcomm 56-byte awb_bg_grid_56_t.
 *   - include_sat_for_aec == false (AWB_BG, CH_GainThr=15423): excludes sat_cnt from sums so
 *     clipped white highlights never corrupt AWB chromaticity ratios.
 *   - include_sat_for_aec == true  (AEC_BG, CGTh=15999): restores bright pixels that crossed the
 *     AWB threshold (post-BLC 14-bit full-scale = (1023-64)<<4 = 15344 < 15999) into AEC sums and
 *     valid counts so bright monitors / windows never collapse AEC AvgLuma by -4 EV!
 */
static void
expand_bg_grid(const cam3ad_bg_cell_t in[CAM3AD_BG_CELLS], awb_bg_grid_56_t out[CAM3AD_BG_CELLS],
    float scale, bool include_sat_for_aec, uint64_t aec_sat_pix_14b)
{
	const bool do_scale = (fabsf(scale - 1.0f) > 0.005f);
	const uint64_t max_pix_14b = include_sat_for_aec ? 15999ULL : 16383ULL;

	for (uint32_t i = 0; i < CAM3AD_BG_CELLS; i++) {
		uint64_t rs  = in[i].r_sum;
		uint64_t bs  = in[i].b_sum;
		uint64_t grs = in[i].gr_sum;
		uint64_t gbs = in[i].gb_sum;
		uint32_t cnt = in[i].valid_cnt;
		uint64_t sat_out = in[i].sat_cnt;

		if (include_sat_for_aec && in[i].sat_cnt > 0u) {
			uint64_t sat_add = (uint64_t)in[i].sat_cnt * aec_sat_pix_14b;
			rs  += sat_add;
			bs  += sat_add;
			grs += sat_add;
			gbs += sat_add;
			cnt += in[i].sat_cnt;
			if (cnt > 65535u) cnt = 65535u;
			sat_out = 0ULL;
		}
		if (do_scale) {
			uint64_t max_sum = (uint64_t)cnt * max_pix_14b;
			rs  = (uint64_t)((double)rs  * (double)scale + 0.5);
			bs  = (uint64_t)((double)bs  * (double)scale + 0.5);
			grs = (uint64_t)((double)grs * (double)scale + 0.5);
			gbs = (uint64_t)((double)gbs * (double)scale + 0.5);
			if (rs  > max_sum) rs  = max_sum;
			if (bs  > max_sum) bs  = max_sum;
			if (grs > max_sum) grs = max_sum;
			if (gbs > max_sum) gbs = max_sum;
		}
		out[i].rSum = rs;
		out[i].bSum = bs;
		out[i].grSum = grs;
		out[i].gbSum = gbs;
		out[i].reserved = 0ULL;
		out[i].rCount = (uint16_t)cnt;
		out[i].bCount = (uint16_t)cnt;
		out[i].grCount = (uint16_t)cnt;
		out[i].gbCount = (uint16_t)cnt;
		out[i].satCount = sat_out;
	}
}

static void
fill_bg_slots(awb_bg_stats_slot_t slots[4], awb_bg_grid_56_t *grid, uint32_t sw, uint32_t sh)
{
	memset(slots, 0, sizeof(awb_bg_stats_slot_t) * 4u);
	for (int i = 0; i < 4; i++) {
		slots[i].exposureType = -1;
	}
	slots[0].width = CAM3AD_BG_W;
	slots[0].height = CAM3AD_BG_H;
	slots[0].totalRegionCount = CAM3AD_BG_CELLS;
	slots[0].rgnWidth = (sw >= CAM3AD_BG_W) ? (sw / CAM3AD_BG_W) : 64u;
	slots[0].rgnHeight = (sh >= CAM3AD_BG_H) ? (sh / CAM3AD_BG_H) : 64u;
	slots[0].bitDepth = 14u;
	slots[0].numValidRegions = CAM3AD_BG_CELLS;
	slots[0].isSkipStats = 0u;
	slots[0].exposureType = 0;
	slots[0].pStatsBuffer = grid;
}

static void
fill_bhist_slots(aec_bhist_slot_t slots[4], uint32_t *bhist_buf)
{
	memset(slots, 0, sizeof(aec_bhist_slot_t) * 4u);
	for (int i = 0; i < 4; i++) {
		slots[i].exposureType = -1;
		for (int c = 0; c < 7; c++) {
			slots[i].channelColor[c] = -1;
		}
	}
	slots[0].channelCount = 1u;
	slots[0].pChannelData[0] = bhist_buf;
	/* Algo ABI enum Y=5 (verified in com.qti.stats.aec.so::AreHistogramChannelsValid 0x47524
	 * which checks != -1 & CopyHistChannel 0x4d934 indexing pChannelData[0]; CamX HW reg enum is 6). */
	slots[0].channelColor[0] = 5;
	slots[0].binCount = CAM3AD_BHIST_BINS;
	slots[0].isSkipStats = 0u;
	slots[0].isEven = 1u;
	slots[0].exposureType = 0;
}

static void
cam3ad_handle_step_3a(cam3ad_state_t *st, const cam3ad_step_3a_req_t *req, cam3ad_step_3a_resp_t *resp)
{
	uint64_t t0 = mono_us();
	memset(resp, 0, sizeof(*resp));
	resp->wb_r = 1.0f; resp->wb_g = 1.0f; resp->wb_b = 1.0f;
	resp->adrc_gain = 1.0f;
	resp->digital_gain = 1.0f;
	resp->ltm_gain = 1.0f;
	resp->ltm_dark_boost = 1.0f;

	if (!st->libs_loaded || (st->awb == NULL && st->aec == NULL)) {
		resp->status = -1;
		return;
	}

	/* Unscaled 14-bit AWB_BG (excludes sat_cnt >= 15423) for AWB;
	 * separate AEC_BG (CGTh=15999, restores bright sat_cnt) + EV-bias scaling for AEC */
	float bias = (isfinite(req->exposure_bias) && req->exposure_bias >= 0.125f && req->exposure_bias <= 8.0f)
	    ? req->exposure_bias : 1.0f;
	if (st->last_bg_grid != NULL) {
		memcpy(st->last_bg_grid, req->grid, sizeof(req->grid));
		st->has_last_bg_grid = true;
		st->last_bg_sensor_id = st->active_sensor_id;
	}
	expand_bg_grid(req->grid, st->awb_grid, 1.0f, false, 15344ULL);

	awb_bg_stats_slot_t slots[4];
	/* ---- 1. Stock AEC + AECXCore ---- */
	if ((req->flags & CAM3AD_F_RUN_AEC) != 0u && st->aec != NULL) {
		/* Dynamic Auto-FPS ceiling sync: toggle Stock AECXCore FPSRange (type=8) between
		 * [fps_min..15.0] (Front UDC dim), [fps_min..30.0] (Rear 60fps photo dim), and
		 * [fps_min..fps_max] in bright light without session reset! */
		float want_fps_max = st->last_fps_max;
		if ((req->flags & CAM3AD_F_CAP_FPS_15) != 0u) {
			want_fps_max = fminf(st->last_fps_max, 15.0f);
		} else if ((req->flags & CAM3AD_F_CAP_FPS_30) != 0u) {
			want_fps_max = fminf(st->last_fps_max, 30.0f);
		}
		if (want_fps_max < st->last_fps_min) {
			want_fps_max = st->last_fps_min;
		}
		if (fabsf(want_fps_max - st->active_fps_max) > 0.5f) {
			cam3ad_set_aec_fps_range(st->aec, st->last_fps_min, want_fps_max);
			st->active_fps_max = want_fps_max;
		}

		const bool has_aec_grid = ((req->flags & CAM3AD_F_HAS_AEC_GRID) != 0u);
		const cam3ad_bg_cell_t *in_aec_grid = has_aec_grid ? req->aec_grid : req->grid;
		bool has_bhist = ((req->flags & CAM3AD_F_HAS_BHIST) != 0u);
		if (has_bhist) {
			uint64_t bh_sum = 0ULL;
			for (uint32_t bi = 0u; bi < CAM3AD_BHIST_BINS; bi++) {
				bh_sum += req->bhist_y[bi];
			}
			if (bh_sum == 0ULL) {
				has_bhist = false;
			}
		}

		/* Cold-start photometric pre-convergence (<=12 in-memory steps, ~3ms total on Frame 1):
		 * eliminates the 1-second dark flash where a brand-new AECXCore starts at 1.95ms / 1.00x
		 * and drags the sensor down to gain=0x100 (near black!) before slowly ramping back up!
		 * Guarded by unsaturated linear scene check (<15% saturated cells) and monotonic ramp-up. */
		uint32_t max_aec_iters = 1u;
		if (st->aec_steps == 0u && !st->warm_reused &&
		    req->cur_exp_ns >= 10000ULL && isfinite(req->cur_gain) && req->cur_gain >= 0.99f) {
			double init_actual_ev = (double)req->cur_exp_ns * (double)req->cur_gain;
			if (init_actual_ev > st->start_ev * 1.25) {
				uint32_t sat_cells = 0u;
				for (uint32_t ci = 0u; ci < CAM3AD_BG_CELLS; ci++) {
					if (in_aec_grid[ci].sat_cnt > in_aec_grid[ci].valid_cnt) {
						sat_cells++;
					}
				}
				if (sat_cells < (CAM3AD_BG_CELLS * 15u) / 100u) {
					max_aec_iters = 12u;
				}
			}
		}

		double prev_iter_ev = 0.0;
		for (uint32_t aec_it = 0u; aec_it < max_aec_iters; aec_it++) {
			uint64_t fid = st->aec_fid++;
			/* Align stats brightness to what AECXCore's internal history assumes captured `fid`:
			 * eliminates cold-start dark dip & any sensor quantization/HFR clamp drift! */
			double assumed_ev = st->aec_hist_ev[fid & 15u];
			double actual_ev = (req->cur_exp_ns >= 10000ULL && isfinite(req->cur_gain) && req->cur_gain >= 0.99f)
			    ? ((double)req->cur_exp_ns * (double)req->cur_gain) : assumed_ev;
			float ev_scale = (assumed_ev > 1000.0 && actual_ev > 1000.0)
			    ? (float)(assumed_ev / actual_ev) : 1.0f;
			if (ev_scale < (1.0f / 256.0f)) ev_scale = 1.0f / 256.0f;
			if (ev_scale > 256.0f) ev_scale = 256.0f;
			float total_scale = ev_scale / bias;

			expand_bg_grid(in_aec_grid, st->aec_grid, total_scale, true,
			    has_aec_grid ? 15999ULL : 15344ULL);
			fill_bg_slots(slots, st->aec_grid, st->sensor_w, st->sensor_h);

			aec_bhist_slot_t bhist_slots[4];
			if (has_bhist) {
				cam3ad_remap_bhist_y(req->bhist_y, st->aec_bhist, total_scale);
				fill_bhist_slots(bhist_slots, st->aec_bhist);
			}

			qti_tlv_in_t fid_e = { &fid, sizeof(fid), 41u };
			qti_tlv_in_list_t fid_l = { &fid_e, 1u, 0u };
			(void)st->aec->SetParam(st->aec, &fid_l);

			uint64_t hdr[3] = { fid, fid, fid + 1u }; /* matches settled-AEC pipe_delay = 1 */
			qti_tlv_in_t aec_in_e[3] = {
				{ hdr,         sizeof(hdr),         0u },
				{ slots,       sizeof(slots),       1u },
				{ bhist_slots, sizeof(bhist_slots), 2u },
			};
			qti_tlv_in_list_t aec_in = { aec_in_e, has_bhist ? 3u : 2u, 0u };

			aec_exposure_item_t exp_items[4];
			memset(exp_items, 0, sizeof(exp_items));
			memset(st->aec_out0, 0, 2048);
			memset(st->aec_out1, 0, 512);
			struct { void *pItems; uint32_t count, elemSize; uint64_t reserved; } exp_desc = {
				exp_items, 4u, (uint32_t)sizeof(aec_exposure_item_t), 0ULL
			};
			qti_tlv_out_t aec_out_e[5] = {
				{ st->aec_out0, 2048u,            0u, 0u, 0u },
				{ st->aec_out1, 512u,             0u, 1u, 0u },
				{ st->aec_out2, 64u,              0u, 2u, 0u },
				{ st->aec_out3, 64u,              0u, 3u, 0u },
				{ &exp_desc,    sizeof(exp_desc), 0u, 4u, 0u },
			};
			qti_tlv_out_list_t aec_out = { aec_out_e, 5u, 0u };

			int rc_aec = st->aec->Process(st->aec, &aec_in, &aec_out);
			resp->aec_rc = rc_aec;
			if (rc_aec != 0 || exp_items[0].exposureTimeNs < 10000ULL ||
			    !isfinite(exp_items[0].linearGain) || exp_items[0].linearGain < 0.99f) {
				break;
			}
			float lux = 0.0f, avg_luma = 0.0f, adrc_raw = 1.0f, dark_boost_raw = 1.0f;
			uint32_t iso = 0u;
			/* AECAlgoFrameControl (outputType=1, 184B): +0x10 luxIndex, +0x14 SafeISO,
			 * +0x34 drcGain/ADRCGain, +0x78 darkBoostGain (verified in CopyFrameControl). */
			memcpy(&lux,            st->aec_out1 + 0x10, 4);
			memcpy(&iso,            st->aec_out1 + 0x14, 4);
			memcpy(&adrc_raw,       st->aec_out1 + 0x34, 4);
			memcpy(&dark_boost_raw, st->aec_out1 + 0x78, 4);
			memcpy(&avg_luma,       st->aec_out0 + 0x1c, 4);

			float adrc = (isfinite(adrc_raw) && adrc_raw >= 1.0f) ? adrc_raw : 1.0f;
			if (adrc > 3.0f) adrc = 3.0f;
			float dark_boost = (isfinite(dark_boost_raw) && dark_boost_raw >= 1.0f)
			    ? dark_boost_raw : 1.0f;
			if (dark_boost > 3.0f) dark_boost = 3.0f;

			float dg = (isfinite(exp_items[0].digitalGain) && exp_items[0].digitalGain >= 1.0f && exp_items[0].digitalGain <= 4.0f)
			    ? exp_items[0].digitalGain : 1.0f;

			/* Hard-clamp AEC linearGain <= sensor max_gain (OV50E40 63.75x, OV16A1Q 15.5x).
			 * On Front UDC OV16A1Q (sid==2, Stock ISO 6400 = 15.5x analog * 4.0x ISP digital),
			 * Stock com.qti.stats.aec.so reports combined total linearGain while leaving
			 * digitalGain=1.0; split overflow above max_g into ISP digital_gain <= 4.0x and
			 * store total applied EV (exp * out_gain * dg) in aec_hist_ev so AECXCore tracks
			 * true post-digital-gain luminance without runaway oscillation. */
			float max_g = (st->max_gain >= 1.0f) ? st->max_gain : 63.75f;
			float out_gain = exp_items[0].linearGain;
			if (out_gain > max_g) {
				if (st->active_sensor_id == 2u) {
					float over_dg = dg * (out_gain / max_g);
					if (!isfinite(over_dg) || over_dg < 1.0f) {
						over_dg = 1.0f;
					} else if (over_dg > 4.0f) {
						over_dg = 4.0f;
					}
					dg = over_dg;
				}
				out_gain = max_g;
			}

			double prev_dg = (st->active_sensor_id == 2u && isfinite(st->last_digital_gain) &&
			    st->last_digital_gain >= 1.0f) ? (double)st->last_digital_gain : 1.0;
			double cur_dg_ev = (st->active_sensor_id == 2u) ? (double)dg : 1.0;
			double prev_ev = (double)st->last_aec_exp_ns * (double)st->last_aec_gain * prev_dg;
			double next_ev = (double)exp_items[0].exposureTimeNs * (double)out_gain * cur_dg_ev;
			if (st->aec_steps > 0u && prev_ev > 1.0 && fabs(next_ev - prev_ev) <= 0.035 * prev_ev) {
				st->aec_settled_cnt++;
			} else {
				st->aec_settled_cnt = 0u;
			}
			st->aec_steps++;
			st->last_aec_exp_ns = exp_items[0].exposureTimeNs;
			st->last_aec_gain = out_gain;
			st->last_digital_gain = dg;
			st->aec_hist_ev[(fid + 1u) & 15u] = next_ev;
			if (isfinite(lux) && lux >= 0.0f && lux <= 800.0f) {
				st->prev_lux = (st->last_lux > 0.0f) ? st->last_lux : lux;
				st->last_lux = lux;
			}
			st->has_live_3a = true;

			resp->aec_valid = 1u;
			resp->next_exp_ns = exp_items[0].exposureTimeNs;
			resp->next_gain = out_gain;
			resp->adrc_gain = adrc;
			st->last_adrc = adrc;
			st->last_dark_boost = dark_boost;
			resp->digital_gain = dg;
			resp->lux_index = st->last_lux;
			resp->avg_luma = isfinite(avg_luma) ? avg_luma : 0.0f;
			/* Wave 36: st->aec_out1+0x14 is Long-ADRC ISO (out_gain * adrc * 100, e.g. 800 at 2.1x);
			 * report actual Sensor ISO (100 * out_gain * dg) matching Stock Android EXIF & Auto-Flash! */
			long s_iso_l = lroundf(100.0f * out_gain * dg);
			if (s_iso_l < 50L) s_iso_l = 50L;
			if (s_iso_l > 102400L) s_iso_l = 102400L;
			(void)iso;
			resp->iso = (uint32_t)s_iso_l;
			resp->aec_settled = (st->aec_settled_cnt >= 1u) ? 1u : 0u;

			if (max_aec_iters > 1u) {
				if (aec_it == 0u && next_ev <= st->start_ev * 1.02) {
					break; /* bright scene wants <= start_ev */
				}
				if (aec_it >= 1u && prev_iter_ev > 1.0 &&
				    (fabs(next_ev - prev_iter_ev) <= 0.04 * prev_iter_ev ||
				     next_ev < prev_iter_ev * 0.98)) {
					break; /* converged cleanly */
				}
				prev_iter_ev = next_ev;
			}
		}
	}

	/* ---- 2. Stock AWB ---- */
	if ((req->flags & CAM3AD_F_RUN_AWB) != 0u && st->awb != NULL) {
		fill_bg_slots(slots, st->awb_grid, st->sensor_w, st->sensor_h);
		uint64_t fid = st->awb_fid++;

		awb_aec_info_t awb_aec;
		memset(&awb_aec, 0, sizeof(awb_aec));
		awb_aec.luxIndex = st->last_lux;
		/* Tell AWB AEC is settled once settled or after 2 frames so State transitions 0 -> 2 cleanly */
		awb_aec.settled = (resp->aec_settled || st->aec_steps >= 2u || fid >= 12u) ? 1u : 0u;
		awb_aec.gain = (req->cur_gain >= 1.0f) ? req->cur_gain : st->last_aec_gain;
		awb_aec.expTimeSec = (req->cur_exp_ns >= 10000ULL)
		    ? ((float)req->cur_exp_ns * 1e-9f) : ((float)st->last_aec_exp_ns * 1e-9f);

		qti_tlv_in_t awb_in_e[3] = {
			{ &fid,     sizeof(fid),     0u },
			{ slots,    sizeof(slots),   1u },
			{ &awb_aec, sizeof(awb_aec), 2u },
		};
		qti_tlv_in_list_t awb_in = { awb_in_e, 3u, 0u };

		float gains[3] = { 1.0f, 1.0f, 1.0f };
		uint32_t cct = 0u, dec = 0u, state = 0u;
		qti_tlv_out_t awb_out_e[4] = {
			{ gains,  sizeof(gains), 0u, 1u, 0u },
			{ &cct,   sizeof(cct),   0u, 2u, 0u },
			{ &dec,   sizeof(dec),   0u, 3u, 0u },
			{ &state, sizeof(state), 0u, 6u, 0u },
		};
		qti_tlv_out_list_t awb_out = { awb_out_e, 4u, 0u };

		int rc_awb = st->awb->Process(st->awb, &awb_in, &awb_out);
		resp->awb_rc = rc_awb;
		if (rc_awb == 0 && isfinite(gains[0]) && isfinite(gains[1]) && isfinite(gains[2]) &&
		    gains[1] > 0.1f) {
			float wr = gains[0] / gains[1];
			float wb = gains[2] / gains[1];
			if (wr >= 0.5f && wr <= 6.0f && wb >= 0.5f && wb <= 6.0f) {
				resp->awb_valid = 1u;
				resp->wb_r = wr;
				resp->wb_g = 1.0f;
				resp->wb_b = wb;
				resp->cct = (cct >= 1500u && cct <= 15000u) ? cct : 5000u;
				st->last_wb_r = wr;
				st->last_wb_g = 1.0f;
				st->last_wb_b = wb;
				st->last_cct = (float)resp->cct;
				st->has_live_3a = true;
				resp->awb_decision = dec;
				resp->awb_state = state;
			}
		}
	}

	/* ---- 3. Live Stock 2D (LuxIndex x CCT x Flash) cc14_ipe_v2 3x3 CCM + LTM ADRC gain ---- */
	bool native_isp_off = false;
	{
		const char *env = getenv("REDWOOD_NATIVE_ISP_OFF");
		if (env != NULL && env[0] != '\0' && strcmp(env, "0") != 0) {
			native_isp_off = true;
		} else {
			struct stat nst;
			if (stat("/private/var/tmp/redwood_native_isp_off", &nst) == 0) {
				native_isp_off = true;
			}
		}
	}
	bool flash_on = (req->flags & CAM3AD_F_FLASH_ON) != 0u;
	uint32_t sid = (st->active_sensor_id <= 3u) ? st->active_sensor_id : 1u;
	const cam3ad_cc14_table_t *cc14 = &st->sensor_tuning[sid].cc14;
	if (sid == 1u && !native_isp_off && st->hwliq.ready &&
	    cam3ad_hwliq_eval_cc141_fast(&st->hwliq, st->last_lux, st->last_cct, flash_on, resp->ccm)) {
		resp->has_ccm = 1u;
		resp->reserved[0] = 1.0f; /* 1.0 = genuine live Stock libhwliqinterface2.so cc141 */
	} else if (cc14->loaded) {
		if (cam3ad_cc14_eval(cc14, st->last_lux, st->last_cct, flash_on, resp->ccm)) {
			resp->has_ccm = 1u;
			resp->reserved[0] = 0.0f; /* 0.0 = fallback Chromatix V5073 cc14 parser */
		}
	}
	resp->ltm_gain = st->last_adrc;
	resp->ltm_dark_boost = st->last_dark_boost;

	st->frames_3a++;
	if (resp->aec_valid || resp->awb_valid) {
		st->last_3a_us = mono_us();
	}
	resp->proc_us = (uint32_t)(mono_us() - t0);
	resp->status = (resp->aec_valid || resp->awb_valid) ? 0 : -2;
}

static void
unpack_mipi_raw10_to_plain16(const uint8_t *raw10, uint32_t stride, uint16_t *dst16, uint32_t w, uint32_t h)
{
	for (uint32_t y = 0; y < h; y++) {
		const uint8_t *s = raw10 + (size_t)y * stride;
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

static void
cam3ad_handle_step_pd(cam3ad_state_t *st, const cam3ad_step_pd_req_t *req, cam3ad_step_pd_resp_t *resp)
{
	uint64_t t0 = mono_us();
	memset(resp, 0, sizeof(*resp));
	if (!st->libs_loaded || st->pd == NULL || st->pd_shm == NULL) {
		resp->status = -1;
		return;
	}
	if (req->pd_width != 4096u || req->pd_height != 768u ||
	    req->pd_stride < 5120u || req->pd_bytes < req->pd_stride * req->pd_height ||
	    req->pd_bytes > CAM3AD_PD_SHM_BYTES) {
		resp->status = -2;
		return;
	}

	unpack_mipi_raw10_to_plain16(st->pd_shm, req->pd_stride, st->pd_plain16, req->pd_width, req->pd_height);

	float rx = isfinite(req->roi_x) ? req->roi_x : 0.30f;
	float ry = isfinite(req->roi_y) ? req->roi_y : 0.30f;
	float rw = isfinite(req->roi_w) ? req->roi_w : 0.40f;
	float rh = isfinite(req->roi_h) ? req->roi_h : 0.40f;
	if (rw < 0.16f) { rx -= 0.5f * (0.16f - rw); rw = 0.16f; }
	if (rh < 0.16f) { ry -= 0.5f * (0.16f - rh); rh = 0.16f; }
	if (rx < 0.05f) rx = 0.05f;
	if (ry < 0.05f) ry = 0.05f;
	if (rx + rw > 0.95f) rx = fmaxf(0.05f, 0.95f - rw);
	if (ry + rh > 0.95f) ry = fmaxf(0.05f, 0.95f - rh);

	uint8_t in_buf[0x840];
	memset(in_buf, 0, sizeof(in_buf));
	memset(st->pd_out, 0, 0x10000);

	float ag = (isfinite(req->analog_gain) && req->analog_gain >= 1.0f) ? req->analog_gain : 1.0f;
	float dg = (isfinite(req->digital_gain) && req->digital_gain >= 1.0f) ? req->digital_gain : 1.0f;
	float et = (isfinite(req->integration_sec) && req->integration_sec > 0.0f) ? req->integration_sec : 0.016f;
	uint64_t rid = req->frame_id ? req->frame_id : (st->frames_pd + 1u);

	wr_ptr(in_buf, 0x000, st->pd_plain16);
	wr_i32(in_buf, 0x008, -1);
	wr_u64(in_buf, 0x010, (uint64_t)req->pd_width * req->pd_height * 2u);
	wr_i32(in_buf, 0x020, 0);
	wr_f32(in_buf, 0x024, rx);
	wr_f32(in_buf, 0x028, ry);
	wr_f32(in_buf, 0x02c, rw);
	wr_f32(in_buf, 0x030, rh);
	wr_u32(in_buf, 0x034, 1u);
	wr_u32(in_buf, 0x038, 1u);
	wr_f32(in_buf, 0x0ec, 0.0f);
	wr_f32(in_buf, 0x0f0, 0.0f);
	wr_f32(in_buf, 0x0f4, 1.0f);
	wr_f32(in_buf, 0x0f8, 1.0f);
	wr_f32(in_buf, 0x0fc, ag);
	wr_f32(in_buf, 0x100, dg);
	wr_f32(in_buf, 0x104, et);
	wr_i16(in_buf, 0x108, (int16_t)req->lens_pos_dac);
	wr_u32(in_buf, 0x110, 0u);
	wr_u32(in_buf, 0x4f8, 4096u);
	wr_u32(in_buf, 0x4fc, 3072u);
	wr_u64(in_buf, 0x508, rid);
	wr_f32(in_buf, 0x7f8, ag);
	wr_u32(in_buf, 0x818, 1u);
	wr_u64(in_buf, 0x828, rid);

	int rc = st->pd->Process(st->pd, in_buf, st->pd_out);
	int32_t defocus_um = 0, conf = 0, proc_res = 0;
	float pd_val = 0.0f;
	memcpy(&defocus_um, st->pd_out + 0x000, 4);
	memcpy(&conf,       st->pd_out + 0x004, 4);
	memcpy(&pd_val,     st->pd_out + 0x008, 4);
	memcpy(&proc_res,   st->pd_out + 0xd04, 4);

	/* Stock Android com.qti.stats.pdlib.so@0x480f4..0x48128 verified ABI:
	 *   out_buf[0x000] is ALREADY signed 10-bit logical DAC defocus (PDLib multiplies by
	 *   actuatorSensitivity 1.023018f only for its own debug print, never on out_buf[0x000]!).
	 *   Negative PDLib defocus moves HAF toward macro -> DW9784 DAC increases (+DAC = macro). */
	resp->status = (rc == 0) ? 0 : -3;
	resp->pd_rc = rc;
	resp->proc_result = proc_res;
	resp->defocus_um = defocus_um;
	resp->confidence = conf;
	resp->phase_diff = isfinite(pd_val) ? pd_val : 0.0f;
	resp->defocus_dac = -(float)defocus_um;
	st->frames_pd++;
	resp->proc_us = (uint32_t)(mono_us() - t0);
}

static void
cam3ad_gc_mfnr_cache_default(const char *tag)
{
#ifdef __APPLE__
	const char *cache_dir = "/private/var/tmp";
#else
	const char *cache_dir = "/tmp";
#endif
	uint32_t rm_cnt = 0u;
	uint64_t rm_bytes = 0ULL;
	if (bionic_shim_gc_mfnr_cache(cache_dir,
	        CAM3AD_MFNR_CACHE_MAX_AGE_SEC,
	        CAM3AD_MFNR_CACHE_MAX_FILES,
	        CAM3AD_MFNR_CACHE_MAX_BYTES,
	        &rm_cnt, &rm_bytes) == 0 && rm_cnt > 0u) {
		fprintf(stderr, "cam3ad: GC(%s) reclaimed %u stale mfnr_cache_* (%llu KB) from %s\n",
		    tag != NULL ? tag : "gc", rm_cnt,
		    (unsigned long long)(rm_bytes / 1024ULL), cache_dir);
		fflush(stderr);
	}
}

static int
open_hardened_shm(const char *path, int oflags)
{
	int flags = oflags | O_NOFOLLOW | O_CLOEXEC;
	int fd = open(path, flags, (mode_t)CAM3AD_SHM_MODE);
	if (fd < 0) return -1;
	if ((oflags & O_CREAT) != 0) {
		int hrc = bionic_shim_harden_shm_fd(fd, (mode_t)CAM3AD_SHM_MODE, "mobile");
		if (hrc != 0) {
			close(fd);
			errno = -hrc;
			return -1;
		}
	} else {
		struct stat sb;
		if (fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
			close(fd);
			errno = EINVAL;
			return -1;
		}
	}
	return fd;
}

static int
setup_pd_shm(cam3ad_state_t *st)
{
	int fd = open_hardened_shm(CAM3AD_PD_SHM_PATH, O_RDWR | O_CREAT);
	if (fd < 0) {
		fprintf(stderr, "cam3ad: open(%s) failed: %s\n", CAM3AD_PD_SHM_PATH, strerror(errno));
		return -1;
	}
	if (ftruncate(fd, (off_t)CAM3AD_PD_SHM_BYTES) != 0) {
		fprintf(stderr, "cam3ad: ftruncate(%s) failed: %s\n", CAM3AD_PD_SHM_PATH, strerror(errno));
		close(fd);
		return -1;
	}
	void *p = mmap(NULL, CAM3AD_PD_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		fprintf(stderr, "cam3ad: mmap(%s) failed: %s\n", CAM3AD_PD_SHM_PATH, strerror(errno));
		close(fd);
		return -1;
	}
	st->pd_shm_fd = fd;
	st->pd_shm = (uint8_t *)p;
	return 0;
}

static int
setup_swreg_shm(cam3ad_state_t *st)
{
	int fd = open_hardened_shm(CAM3AD_SWREG_SHM_PATH, O_RDWR | O_CREAT);
	if (fd < 0) {
		fprintf(stderr, "cam3ad: open(%s) failed: %s\n", CAM3AD_SWREG_SHM_PATH, strerror(errno));
		return -1;
	}
	if (ftruncate(fd, (off_t)CAM3AD_SWREG_SHM_BYTES) != 0) {
		fprintf(stderr, "cam3ad: ftruncate(%s) failed: %s\n", CAM3AD_SWREG_SHM_PATH, strerror(errno));
		close(fd);
		return -1;
	}
	void *p = mmap(NULL, CAM3AD_SWREG_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		fprintf(stderr, "cam3ad: mmap(%s) failed: %s\n", CAM3AD_SWREG_SHM_PATH, strerror(errno));
		close(fd);
		return -1;
	}
	st->swreg_shm_fd = fd;
	st->swreg_shm = (uint8_t *)p;
	return 0;
}

static void
cam3ad_handle_swreg(cam3ad_state_t *st, const cam3ad_swreg_req_t *req, cam3ad_swreg_resp_t *resp)
{
	memset(resp, 0, sizeof(*resp));
	uint64_t t0 = mono_us();

	if (st->swreg_shm == NULL || req->num_frames < 2u || req->num_frames > CAM3AD_SWREG_IPC_MAX_FRAMES ||
	    req->reg_width < 8u || req->reg_height < 8u || req->reg_stride < req->reg_width) {
		resp->status = -1;
		return;
	}
	uint64_t frame_bytes = (uint64_t)req->reg_stride * (uint64_t)req->reg_height;
	uint64_t total_bytes = frame_bytes * (uint64_t)req->num_frames;
	if (frame_bytes == 0u || total_bytes > (uint64_t)CAM3AD_SWREG_SHM_BYTES ||
	    req->total_shm_bytes < (uint32_t)total_bytes) {
		resp->status = -1;
		return;
	}

	/* On-demand lazy load of 5.26 MB stock libswregistrationalgo.so (zero preview RAM impact!). */
	if (!st->swreg_tried) {
		st->swreg_tried = true;
		int irc = cam3ad_swreg_init(&st->swreg, &st->elf, st->lib_dir, false);
		fprintf(stderr, "cam3ad: lazy libswregistrationalgo.so init rc=%d ready=%d\n",
		    irc, st->swreg.ready ? 1 : 0);
		fflush(stderr);
	}
	if (!st->swreg.ready) {
		resp->status = -2;
		return;
	}

	cam3ad_swreg_frame_t frames[CAM3AD_SWREG_MAX_FRAMES];
	memset(frames, 0, sizeof(frames));
	for (uint32_t i = 0u; i < req->num_frames; i++) {
		frames[i].data = st->swreg_shm + (size_t)i * (size_t)frame_bytes;
		frames[i].width = req->reg_width;
		frames[i].height = req->reg_height;
		frames[i].stride = req->reg_stride;
		frames[i].bit_depth = (req->bit_depth >= 8u && req->bit_depth <= 16u) ? req->bit_depth : 8u;
		frames[i].is_16bit = req->is_16bit ? 1u : 0u;
		frames[i].format = 0u;
	}

	cam3ad_swreg_policy_t pol;
	cam3ad_swreg_policy_default(&pol);
	pol.select_sharpest = (req->flags & CAM3AD_SWREG_F_SELECT_ANCHOR) != 0u;
	if (isfinite(req->max_corner_disp_frac) && req->max_corner_disp_frac > 0.001f &&
	    req->max_corner_disp_frac <= 0.50f) {
		pol.max_corner_disp_frac = req->max_corner_disp_frac;
	}
	if (isfinite(req->max_persp_dev) && req->max_persp_dev > 0.01f &&
	    req->max_persp_dev <= 0.90f) {
		pol.max_persp_dev = req->max_persp_dev;
	}

	cam3ad_swreg_burst_res_t burst;
	if (cam3ad_swreg_align_burst(&st->swreg, frames, req->num_frames,
	    req->full_width, req->full_height, &pol, &burst) != 0) {
		resp->status = -3;
		return;
	}

	resp->status = 0;
	resp->num_frames = burst.num_frames;
	resp->anchor_index = burst.anchor_index;
	resp->accepted_count = burst.accepted_count;
	resp->rejected_count = burst.rejected_count;
	for (uint32_t i = 0u; i < burst.num_frames && i < CAM3AD_SWREG_IPC_MAX_FRAMES; i++) {
		const cam3ad_swreg_frame_res_t *src = &burst.frames[i];
		cam3ad_swreg_frame_wire_t *dst = &resp->frames[i];
		dst->accepted = src->accepted ? 1u : 0u;
		dst->reject_flags = src->reject_flags;
		dst->confidence = src->confidence;
		dst->sharpness_score = src->sharpness_score;
		dst->max_corner_disp_px = src->max_corner_disp_px;
		dst->det_2x2 = src->det_2x2;
		dst->persp_dev = src->persp_dev;
		for (int k = 0; k < 9; k++) {
			dst->h_full[k] = (float)src->h_full[k];
			dst->ica1_hw[k] = src->ica1_hw[k];
		}
	}
	st->frames_swreg++;
	resp->proc_us = (uint32_t)(mono_us() - t0);
}

static inline int32_t
nisp_sext17(uint32_t v)
{
	v &= 0x1FFFFu;
	return (v & 0x10000u) ? ((int32_t)v - 0x20000) : (int32_t)v;
}

static inline int32_t
nisp_sext12(uint32_t v)
{
	v &= 0xFFFu;
	return (v & 0x800u) ? ((int32_t)v - 0x1000) : (int32_t)v;
}

static bool
nisp_validate_ltm203_luts(const uint8_t mc256[256], const uint8_t ms512[512],
    const uint8_t sc64[64], const uint8_t ss64[64])
{
	/* Validate 12-bit PWL LUTs (0x03004508, 0x06004508, 0x07004508) */
	const uint8_t *p12_ptrs[3] = { mc256, sc64, ss64 };
	const uint32_t p12_cnts[3] = { 64u, 16u, 16u };
	for (int k = 0; k < 3; k++) {
		for (uint32_t i = 0u; i < p12_cnts[k]; i++) {
			uint32_t w = 0u;
			memcpy(&w, p12_ptrs[k] + (size_t)i * 4u, 4);
			if ((w >> 24) != 0u) return false;
			int32_t b = (int32_t)(w & 0xFFFu);
			int32_t d = nisp_sext12((w >> 12) & 0xFFFu);
			if (i + 1u < p12_cnts[k]) {
				uint32_t nw = 0u;
				memcpy(&nw, p12_ptrs[k] + (size_t)(i + 1u) * 4u, 4);
				int32_t diff = d - ((int32_t)(nw & 0xFFFu) - b);
				if (diff < -1 || diff > 1) return false;
			}
		}
	}
	uint32_t mc0 = 0u, mc63 = 0u;
	memcpy(&mc0, mc256, 4);
	memcpy(&mc63, mc256 + 63u * 4u, 4);
	/* Genuine Stock OFE Master Curve ends in [1579..3314] (reject flat-zero <512 and IPE 4032 washout). */
	if ((mc0 & 0xFFFu) > 256u || (mc63 & 0xFFFu) < 512u || (mc63 & 0xFFFu) > 3700u) return false;

	/* Require genuine non-zero Shift Curve / Shift Scale (0x06004508/0x07004508):
	 * Stock Titan 980 OFE SCURVE/SSCALE is a symmetric trapezoid/bell curve ([31,31,31,46,62,77,85,...,85,77,62,46],
	 * deltas[12..15]=[-8,-15,-16,-15], NOT monotonic!), so rely on the +/-1 LSB PWL continuity check above plus
	 * non-zero count >= 4 and peak base in [16..512] to reject all-zero IPE lut[5..6] without false-killing OFE! */
	uint32_t sc_nz = 0u, ss_nz = 0u;
	uint32_t sc_max = 0u, ss_max = 0u;
	for (uint32_t i = 0u; i < 16u; i++) {
		uint32_t sw = 0u, ssw = 0u;
		memcpy(&sw,  sc64 + (size_t)i * 4u, 4);
		memcpy(&ssw, ss64 + (size_t)i * 4u, 4);
		uint32_t sb = sw & 0xFFFu, ssb = ssw & 0xFFFu;
		if (sw  != 0u) sc_nz++;
		if (ssw != 0u) ss_nz++;
		if (sb  > sc_max) sc_max = sb;
		if (ssb > ss_max) ss_max = ssb;
	}
	if (sc_nz < 4u || ss_nz < 4u ||
	    sc_max < 16u || sc_max > 512u ||
	    ss_max < 16u || ss_max > 512u) return false;

	/* Validate 17-bit Master Scale LUT (0x04004508, 64 x u64, verified @0x24de38) */
	int32_t b17[64], d17[64];
	for (uint32_t i = 0u; i < 64u; i++) {
		uint64_t q = 0ULL;
		memcpy(&q, ms512 + (size_t)i * 8u, 8);
		if ((q >> 34) != 0ULL) return false;
		b17[i] = nisp_sext17((uint32_t)(q & 0x1FFFFULL));
		d17[i] = nisp_sext17((uint32_t)((q >> 17) & 0x1FFFFULL));
		if (b17[i] < 0 || b17[i] > 65535) return false;
	}
	if (b17[0] < 0x20 || b17[0] > 0x2000) return false;
	for (uint32_t i = 0u; i < 64u; i++) {
		if (i + 1u < 64u) {
			int32_t diff = d17[i] - (b17[i + 1u] - b17[i]);
			if (diff < -1 || diff > 1) return false;
		} else if (d17[i] < -4096 || d17[i] > 4096 || b17[i] + d17[i] < 0) {
			return false;
		}
	}
	return true;
}

static void
cam3ad_handle_eval_isp(cam3ad_state_t *st, const cam3ad_eval_isp_req_t *req, cam3ad_eval_isp_resp_t *resp)
{
	uint64_t t0 = mono_us();
	memset(resp, 0, sizeof(*resp));

	const char *env = getenv("REDWOOD_NATIVE_ISP_OFF");
	if (env != NULL && env[0] != '\0' && strcmp(env, "0") != 0) {
		resp->status = -10;
		return;
	}
	struct stat nst;
	if (stat("/private/var/tmp/redwood_native_isp_off", &nst) == 0) {
		resp->status = -10;
		return;
	}
	if (!st->libs_loaded || !st->hwliq.ready) {
		resp->status = -1;
		return;
	}

	cam3ad_hwliq_eval_in_t ein;
	memset(&ein, 0, sizeof(ein));
	ein.lux_index = (isfinite(req->lux_index) && req->lux_index > 0.0f)
	    ? req->lux_index : ((st->last_lux > 0.0f) ? st->last_lux : 300.0f);
	ein.gain = (isfinite(req->gain) && req->gain >= 1.0f)
	    ? req->gain : ((st->last_aec_gain >= 1.0f) ? st->last_aec_gain : 1.0f);
	ein.drc_gain = (isfinite(req->drc_gain) && req->drc_gain >= 1.0f)
	    ? req->drc_gain : ((st->last_adrc >= 1.0f) ? st->last_adrc : 1.0f);
	ein.dark_boost = (isfinite(st->last_dark_boost) && st->last_dark_boost >= 1.0f && st->last_dark_boost <= 16.0f)
	    ? st->last_dark_boost : 1.0f;
	ein.cct = (isfinite(req->cct) && req->cct >= 1500.0f && req->cct <= 15000.0f)
	    ? req->cct : ((st->last_cct >= 1500.0f) ? st->last_cct : 5000.0f);
	ein.flash_on = (req->flags & CAM3AD_EVAL_ISP_F_FLASH_ON) != 0u;
	ein.led_sensitivity = isfinite(req->led_sensitivity) ? req->led_sensitivity : (ein.flash_on ? 1.0f : 0.0f);
	ein.total_scale_ratio = (isfinite(req->total_scale_ratio) && req->total_scale_ratio > 0.0f)
	    ? req->total_scale_ratio : 1.0f;
	ein.led_idx = ein.flash_on ? (req->led_idx ? req->led_idx : 1u) : 0u;
	ein.img_w = (req->img_w >= 64u) ? req->img_w : 4096u;
	ein.img_h = (req->img_h >= 64u) ? req->img_h : 3072u;

	cam3ad_hwliq_eval_out_t eout;
	int ok_cnt = cam3ad_hwliq_eval(&st->hwliq, &ein, &eout);
	if (ok_cnt <= 0) {
		resp->status = -2;
		resp->proc_us = (uint32_t)(mono_us() - t0);
		return;
	}

	uint32_t mask = 0u;
	if (eout.cc141_ok)    mask |= (1u << CAM3AD_HWLIQ_SLOT_CC141);
	if (eout.cc131_ok)    mask |= (1u << CAM3AD_HWLIQ_SLOT_CC131);
	if (eout.swtmc201_ok) mask |= (1u << CAM3AD_HWLIQ_SLOT_SWTMC201);
	if (eout.ltm203_ok)   mask |= (1u << CAM3AD_HWLIQ_SLOT_LTM203);
	if (eout.gtm133_ok)   mask |= (1u << CAM3AD_HWLIQ_SLOT_GTM133);
	if (eout.anr142_ok)   mask |= (1u << CAM3AD_HWLIQ_SLOT_ANR142);
	if (eout.asf352_ok)   mask |= (1u << CAM3AD_HWLIQ_SLOT_ASF352);

	resp->status = 0;
	resp->ok_mask = mask;
	resp->cc141_ok = eout.cc141_ok ? 1u : 0u;
	resp->used_lux_index = ein.lux_index;
	resp->used_gain = ein.gain;
	resp->used_drc_gain = ein.drc_gain;
	resp->used_cct = ein.cct;
	memcpy(resp->cc141_ccm,    eout.cc141_ccm,    sizeof(resp->cc141_ccm));
	memcpy(resp->cc141_offset, eout.cc141_offset, sizeof(resp->cc141_offset));
	resp->cc141_hw_en = eout.cc141_hw_en;
	resp->cc141_qfactor = eout.cc141_qfactor;
	memcpy(resp->cc141_hw_c, eout.cc141_hw_c, sizeof(resp->cc141_hw_c));

	if (eout.ltm203_ok && st->hwliq.ltm203_luts[3] != NULL && st->hwliq.ltm203_luts[4] != NULL &&
	    st->hwliq.ltm203_luts[5] != NULL && st->hwliq.ltm203_luts[6] != NULL) {
		memcpy(resp->ltm_mcurve_256, st->hwliq.ltm203_luts[3], 256u); /* 0x03004508 */
		memcpy(resp->ltm_mscale_512, st->hwliq.ltm203_luts[4], 512u); /* 0x04004508 */
		memcpy(resp->ltm_scurve_64,  st->hwliq.ltm203_luts[5], 64u);  /* 0x06004508 */
		memcpy(resp->ltm_sscale_64,  st->hwliq.ltm203_luts[6], 64u);  /* 0x07004508 */
		if (nisp_validate_ltm203_luts(resp->ltm_mcurve_256, resp->ltm_mscale_512,
		    resp->ltm_scurve_64, resp->ltm_sscale_64)) {
			resp->ltm203_luts_valid = 1u;
		}
	}
	if (eout.gtm133_ok && st->hwliq.slots[CAM3AD_HWLIQ_SLOT_GTM133].out_buf != NULL &&
	    st->hwliq.slots[CAM3AD_HWLIQ_SLOT_GTM133].out_size >= 0x11cu) {
		memcpy(resp->gtm_lut_256, st->hwliq.slots[CAM3AD_HWLIQ_SLOT_GTM133].out_buf + 0x1cu, 256u);
		uint32_t gnz = 0u;
		for (uint32_t i = 0u; i < 64u; i++) {
			uint32_t w = 0u;
			memcpy(&w, resp->gtm_lut_256 + (size_t)i * 4u, 4);
			if (w != 0u) gnz++;
		}
		resp->gtm133_lut_valid = (gnz > 0u) ? 1u : 0u;
	}
	resp->swtmc201_nonzero_words = eout.swtmc201_nonzero_words;
	resp->ltm203_nonzero_words   = eout.ltm203_nonzero_words;
	resp->gtm133_nonzero_words   = eout.gtm133_nonzero_words;
	resp->anr142_nonzero_words   = eout.anr142_nonzero_words;
	resp->asf352_nonzero_words   = eout.asf352_nonzero_words;

	st->frames_eval_isp++;
	resp->proc_us = (uint32_t)(mono_us() - t0);
}

static void
prep_m4_shm_file(void)
{
	/* Create a 0-byte root:mobile 0660 placeholder at startup (ZERO HFS+ /private/var disk blocks until
	 * first M4 shot; both cam3ad_client_map_m4_shm() and ensure_m4_shm() ftruncate(20 MiB) lazily). */
	int fd = open_hardened_shm(CAM3AD_M4_SHM_PATH, O_RDWR | O_CREAT);
	if (fd < 0) {
		return;
	}
	if (ftruncate(fd, 0) != 0) {
		/* best-effort zero placeholder */
	}
	close(fd);
}

static int
ensure_m4_shm(cam3ad_state_t *st)
{
	if (st->m4_shm != NULL) {
		return 0;
	}
	int fd = open_hardened_shm(CAM3AD_M4_SHM_PATH, O_RDWR | O_CREAT);
	if (fd < 0) {
		fprintf(stderr, "cam3ad: open(%s) failed: %s\n", CAM3AD_M4_SHM_PATH, strerror(errno));
		return -1;
	}
	struct stat sb;
	if (fstat(fd, &sb) != 0 || (size_t)sb.st_size < CAM3AD_M4_SHM_BYTES) {
		if (ftruncate(fd, (off_t)CAM3AD_M4_SHM_BYTES) != 0) {
			fprintf(stderr, "cam3ad: ftruncate(%s) failed: %s\n", CAM3AD_M4_SHM_PATH, strerror(errno));
			close(fd);
			return -1;
		}
	}
	void *p = mmap(NULL, CAM3AD_M4_SHM_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		fprintf(stderr, "cam3ad: mmap(%s) failed: %s\n", CAM3AD_M4_SHM_PATH, strerror(errno));
		close(fd);
		return -1;
	}
	st->m4_shm_fd = fd;
	st->m4_shm = (uint8_t *)p;
	return 0;
}

static void
release_m4_shm(cam3ad_state_t *st)
{
	if (st->m4_shm != NULL) {
		(void)madvise(st->m4_shm, CAM3AD_M4_SHM_BYTES, MADV_DONTNEED);
		(void)munmap(st->m4_shm, CAM3AD_M4_SHM_BYTES);
		st->m4_shm = NULL;
	}
	if (st->m4_shm_fd >= 0) {
		/* Wave 38: Only ftruncate(0) if no client holds an active POSIX read lock (F_RDLCK),
		 * preventing concurrent SIGBUS when cameracaptured begins memcpy() right at the 10s idle tick. */
		struct flock fl;
		memset(&fl, 0, sizeof(fl));
		fl.l_type = F_WRLCK;
		fl.l_whence = SEEK_SET;
		fl.l_start = 0;
		fl.l_len = 0;
		if (fcntl(st->m4_shm_fd, F_SETLK, &fl) == 0) {
			(void)ftruncate(st->m4_shm_fd, 0);
			fl.l_type = F_UNLCK;
			(void)fcntl(st->m4_shm_fd, F_SETLK, &fl);
		}
		close(st->m4_shm_fd);
		st->m4_shm_fd = -1;
	}
}

static void
cam3ad_m4_teardown_all(cam3ad_state_t *st, uint32_t *out_shots, uint32_t *out_bufs)
{
	cam3ad_m4_live_shutdown(&st->m4_rt, st->csl_shim, &st->ofehwl, &st->ipehwl, out_shots, out_bufs);
	release_m4_shm(st);
	if (st->m4_tintless_buf != NULL) {
		free(st->m4_tintless_buf);
		st->m4_tintless_buf = NULL;
	}
	st->m4_last_activity_us = 0ULL;
	cam3ad_m3_trim_heap();
}

static bool
cam3ad_m4_tintless_available(cam3ad_state_t *st)
{
	const char *env = getenv("CAM3AD_M4_TINTLESS");
	if (env != NULL && env[0] == '0') {
		return false;
	}
	if (!st->tintless_lib_checked) {
		st->tintless_lib_checked = true;
		char p[512];
		snprintf(p, sizeof(p), "%s/libcamxtintlessalgo.so", st->lib_dir);
		struct stat sb;
		st->tintless_lib_present = (stat(p, &sb) == 0 && sb.st_size > 0);
	}
	return st->tintless_lib_present;
}

static void
cam3ad_handle_render_still(cam3ad_state_t *st, const cam3ad_render_still_req_t *req,
    cam3ad_render_still_resp_t *resp)
{
	memset(resp, 0, sizeof(*resp));
	if (!st->libs_loaded || st->csl_shim == NULL || st->tdm == NULL) {
		resp->status = -1;
		return;
	}
	uint32_t sid = (req->sensor_id >= 1u && req->sensor_id <= 3u)
	    ? req->sensor_id : ((st->sessions > 0u) ? st->active_sensor_id : 1u);
	if (sid != 1u && sid != 3u) {
		if (st->m4_rt.active || st->m4_shm != NULL) {
			cam3ad_m4_teardown_all(st, NULL, NULL);
		}
		resp->status = -5;
		return;
	}
	if (req->width != 4096u || req->height != 3072u || req->stride < 5120u ||
	    req->raw_bytes < req->stride * req->height || req->raw_bytes > CAM3AD_M4_SHM_BYTES) {
		resp->status = -2;
		return;
	}
	void *use_tdm = (sid == 1u)
	    ? st->tdm
	    : (cam3ad_ensure_sensor_tuning(st, sid) ? st->sensor_tuning[sid].tdm : NULL);
	if (use_tdm == NULL) {
		resp->status = -6;
		return;
	}
	/* Cross-camera Jetsam guard (<368 MiB): release idle UDC/M3 SHM & evict heavy MFNR models
	 * if current RSS + ~125 MiB M4 warm dual-ICP would approach the 368 MiB safe ceiling. */
	const bool m4_high_rss = (cam3ad_m4_get_rss_kb() > 220u * 1024u) &&
	    st->mfnr_ctx.initialized && (st->mfnr_ctx.loaded_modes_mask != 0u);
	cam3ad_reclaim_cross_camera(st, m4_high_rss ? "pre-m4-high-rss" : "pre-m4",
	    false, m4_high_rss, true, true);
	if (ensure_m4_shm(st) != 0) {
		resp->status = -3;
		return;
	}

	cam3ad_m4_shot_params_t sp;
	memset(&sp, 0, sizeof(sp));
	sp.frame_id         = req->frame_id;
	sp.exp_time_ns      = req->exp_time_ns;
	sp.width            = req->width;
	sp.height           = req->height;
	sp.stride           = req->stride;
	sp.out_format       = ((req->flags & CAM3AD_RENDER_STILL_F_NV21) != 0u)
	    ? CAM3AD_CAMX_FMT_NV21 : CAM3AD_CAMX_FMT_NV12;
	sp.sensor_id        = sid;
	sp.bayer_order      = req->bayer & 3u;
	sp.sensor_gain      = req->sensor_gain;
	sp.digital_gain     = req->digital_gain;
	sp.bls_digital_gain = req->bls_digital_gain;
	sp.drc_gain         = req->drc_gain;
	sp.wb_r             = req->wb_r;
	sp.wb_g             = req->wb_g;
	sp.wb_b             = req->wb_b;
	sp.lux_index        = req->lux_index;
	sp.cct              = req->cct;
	sp.flash_on         = (req->flags & CAM3AD_RENDER_STILL_F_FLASH_ON) != 0u;
	sp.led_sensitivity  = req->led_sensitivity;
	sp.led_idx          = req->led_idx;
	sp.is_isz_2x        = (sid == 1u) && ((req->flags & CAM3AD_RENDER_STILL_F_ISZ_2X) != 0u);
	{
		const cam3ad_ofe_eeprom_lsc_t *eep_lsc = cam3ad_ensure_ov50e40_eeprom_lsc(st, sid);
		if (eep_lsc != NULL) {
			sp.p_eeprom_lsc    = eep_lsc;
			sp.eeprom_lsc_hash = eep_lsc->hash;
		}
	}
	if (sp.is_isz_2x && isfinite(sp.sensor_gain) && sp.sensor_gain >= 1.0f) {
		/* Unbinned 0.7um QBC 2x ISZ carries ~1.7-2.0x higher raw noise std than 1x binned
		 * Mode 1 while IPE680 ANR142/ASF352 runs 1x binned tuning tables: gently scale the
		 * NR/sharpening trigger gain by 1.35x (0 effect on exposure/AWB) for seamless 1x<->2x parity. */
		sp.sensor_gain = fminf(sp.sensor_gain * 1.35f, 64.0f);
	}

	/* Guard Tintless232 off on 2x ISZ: wide-angle corner shading mismatches center-50% LSC mesh.
	 * Wave 24: extract same-frame pre-LSC 32x24 BG stats directly from shutter RAW10 (matches
	 * OFEHWLLSC502 TintlessCoreInit w24=0 768-cell ABI); fall back to cached BG grid only if empty. */
	if (!sp.is_isz_2x && cam3ad_m4_tintless_available(st)) {
		if (st->m4_tintless_buf == NULL) {
			st->m4_tintless_buf = (cam3ad_ofe_tintless_stats_t *)calloc(1u, sizeof(*st->m4_tintless_buf));
		}
		if (st->m4_tintless_buf != NULL) {
			uint64_t tl_hash = cam3ad_m2_extract_tintless_stats_from_raw10(
			    st->m4_shm, req->width, req->height, req->stride,
			    sp.bayer_order, 64u, CAM3AD_OFE_TINTLESS_SAT_LIMIT_14B,
			    st->m4_tintless_buf);
			if (tl_hash == 0ULL && st->has_last_bg_grid &&
			    st->last_bg_sensor_id == sid && st->last_bg_grid != NULL) {
				tl_hash = cam3ad_m2_pack_tintless_stats_from_bg(
				    (const cam3ad_m2_bg_cell_in_t *)(const void *)st->last_bg_grid,
				    CAM3AD_OFE_TINTLESS_SAT_LIMIT_14B, st->m4_tintless_buf);
			}
			if (tl_hash != 0ULL) {
				sp.p_tintless_stats = st->m4_tintless_buf;
				sp.tintless_hash    = tl_hash;
			}
		}
	}

	cam3ad_m4_live_3a_t l3a;
	memset(&l3a, 0, sizeof(l3a));
	l3a.valid          = st->has_live_3a && (st->active_sensor_id == sid);
	l3a.exp_time_ns    = st->last_aec_exp_ns;
	l3a.gain           = st->last_aec_gain;
	l3a.digital_gain   = (st->last_digital_gain >= 1.0f) ? st->last_digital_gain : 1.0f;
	l3a.sensitivity    = (float)((double)l3a.exp_time_ns * (double)l3a.gain * (double)l3a.digital_gain);
	l3a.lux_index      = st->last_lux;
	l3a.prev_lux_index = (st->prev_lux > 0.0f) ? st->prev_lux : st->last_lux;
	l3a.adrc_gain      = (st->last_adrc >= 1.0f) ? st->last_adrc : 1.0f;
	l3a.dark_boost     = (st->last_dark_boost >= 1.0f) ? st->last_dark_boost : 1.0f;
	l3a.cct            = st->last_cct;
	l3a.wb_r           = st->last_wb_r;
	l3a.wb_g           = (st->last_wb_g > 0.1f) ? st->last_wb_g : 1.0f;
	l3a.wb_b           = st->last_wb_b;

	const bool force_seq = (req->flags & CAM3AD_RENDER_STILL_F_SEQUENTIAL) != 0u;
	cam3ad_m4_shot_result_t sr;
	int rc = cam3ad_m4_live_render_still(&st->m4_rt, &st->elf, st->csl_shim,
	    &st->ofehwl, &st->ipehwl, &st->hwliq, use_tdm, st->lib_dir,
	    &sp, &l3a, st->m4_shm, req->raw_bytes, st->m4_shm, CAM3AD_M4_SHM_BYTES,
	    st->verbose, force_seq, &sr);

	resp->status           = (rc == 0 && sr.ok) ? 0 : (rc != 0 ? rc : -4);
	resp->out_width        = sr.out_width;
	resp->out_height       = sr.out_height;
	resp->out_stride       = sr.out_stride;
	resp->out_slice_height = sr.out_slice_height;
	resp->out_bytes        = sr.out_bytes;
	resp->out_format       = sr.out_format;
	resp->warm_reused      = sr.warm_reused ? 1u : 0u;
	resp->ofe_rtt_us       = sr.ofe_rtt_us;
	resp->ipe_rtt_us       = sr.ipe_rtt_us;
	resp->total_us         = sr.total_us;
	resp->shot_seq         = sr.shot_seq;
	resp->live_hw_bufs     = sr.live_hw_bufs;
	resp->rss_kb           = sr.rss_kb;
	resp->ofe_err          = sr.ofe_err;
	resp->ipe_err          = sr.ipe_err;
	resp->smmu_fsr         = sr.smmu_fsr;
	resp->pfault_info      = sr.pfault_info;
	resp->used_lux         = sr.used_scene.lux_index;
	resp->used_cct         = sr.used_scene.cct;
	resp->used_gain        = sr.used_scene.gain;
	resp->used_drc         = sr.used_scene.drc_gain;
	resp->used_wb_r        = sr.used_scene.awb_gain_r;
	resp->used_wb_b        = sr.used_scene.awb_gain_b;

	if (resp->status == 0) {
		st->frames_render_still++;
		st->m4_last_activity_us = mono_us();
	} else if (!st->m4_rt.active) {
		cam3ad_m4_teardown_all(st, NULL, NULL);
	}
	uint32_t ofe_cpu_us = (sr.ofe_total_us > sr.ofe_rtt_us + sr.ofe_sync_us)
	    ? (sr.ofe_total_us - sr.ofe_rtt_us - sr.ofe_sync_us) : 0u;
	fprintf(stderr,
	    "cam3ad: M4_RENDER_STILL shot=#%u sid=%u tl=%u eep_lsc=%u status=%d warm=%u ofe=%.1fms(cpu=%.1f[pre=%.1f/dn=%.1f/r=%d/ft=%d/rep=%d]) "
	    "ipe=%.1fms tot=%.1fms 3a(lux=%.1f cct=%.0f g=%.2f drc=%.2f wb=%.3f/%.3f) hw_bufs=%u rss=%uKB\n",
	    resp->shot_seq, sid, (sp.p_tintless_stats != NULL) ? 1u : 0u,
	    (sp.p_eeprom_lsc != NULL) ? 1u : 0u, resp->status, resp->warm_reused,
	    (double)resp->ofe_rtt_us / 1000.0,
	    (double)ofe_cpu_us / 1000.0,
	    (double)sr.ofe_pre_submit_us / 1000.0,
	    (double)sr.ofe_done_us / 1000.0,
	    sr.ofe_reconfig ? 1 : 0, sr.ofe_force_tuning ? 1 : 0, sr.ofe_replay_hit ? 1 : 0,
	    (double)resp->ipe_rtt_us / 1000.0,
	    (double)resp->total_us / 1000.0,
	    resp->used_lux, resp->used_cct, resp->used_gain, resp->used_drc,
	    resp->used_wb_r, resp->used_wb_b, resp->live_hw_bufs, resp->rss_kb);
	{
		cam3ad_stock_opencl_stats_t ocl_m4;
		cam3ad_stock_opencl_get_stats(&ocl_m4);
		if (resp->rss_kb > CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u || ocl_m4.svm_live_bytes != 0ULL) {
			fprintf(stderr,
			    "cam3ad: WARN M4_RENDER_STILL memory anomaly (rss=%uKB safe=%uKB svm_live=%lluB sid=%u)\n",
			    resp->rss_kb, CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u,
			    (unsigned long long)ocl_m4.svm_live_bytes, sid);
		}
	}
	fflush(stderr);
}

static void
cam3ad_handle_still_shutdown(cam3ad_state_t *st, cam3ad_still_shutdown_resp_t *resp)
{
	memset(resp, 0, sizeof(*resp));
	uint32_t served = 0u, hw_bufs = 0u;
	cam3ad_m4_teardown_all(st, &served, &hw_bufs);
	(void)cam3ad_mfnr_release_models(&st->mfnr_ctx);
	(void)cam3ad_ocl_svm_cache_purge();
	cam3ad_m3_trim_heap();
	resp->status = 0;
	resp->shots_served = served;
	resp->live_hw_bufs = hw_bufs;
	resp->rss_kb = cam3ad_m4_get_rss_kb();
	fprintf(stderr,
	    "cam3ad: M4_STILL_SHUTDOWN shots=%u live_hw_bufs=%u rss=%uKB\n",
	    resp->shots_served, resp->live_hw_bufs, resp->rss_kb);
	fflush(stderr);
}

static void
unmap_udc_shm_keep_file(cam3ad_state_t *st)
{
	if (st->udc_shm != NULL) {
		size_t len = (st->udc_shm_len > 0u) ? st->udc_shm_len : (size_t)CAM3AD_UDC_SHM_BYTES;
		(void)munmap(st->udc_shm, len);
		st->udc_shm = NULL;
		st->udc_shm_len = 0u;
	}
	if (st->udc_shm_fd >= 0) {
		close(st->udc_shm_fd);
		st->udc_shm_fd = -1;
	}
}

static void
release_udc_shm(cam3ad_state_t *st)
{
	if (st->udc_shm != NULL) {
		size_t len = (st->udc_shm_len > 0u) ? st->udc_shm_len : (size_t)CAM3AD_UDC_SHM_BYTES;
		(void)madvise(st->udc_shm, len, MADV_DONTNEED);
		(void)munmap(st->udc_shm, len);
		st->udc_shm = NULL;
		st->udc_shm_len = 0u;
	}
	if (st->udc_shm_fd >= 0) {
		(void)ftruncate(st->udc_shm_fd, 0);
		close(st->udc_shm_fd);
		st->udc_shm_fd = -1;
	}
}

static int
map_udc_shm(cam3ad_state_t *st, size_t need_bytes)
{
	if (need_bytes == 0u || need_bytes > CAM3AD_UDC_SHM_BYTES) return -1;
	if (st->udc_shm != NULL) {
		if (st->udc_shm_len >= need_bytes) return 0;
		unmap_udc_shm_keep_file(st);
	}
	int fd = open_hardened_shm(CAM3AD_UDC_SHM_PATH, O_RDWR | O_CREAT);
	if (fd < 0) return -1;
	struct stat sb;
	if (fstat(fd, &sb) != 0 || sb.st_size < (off_t)need_bytes) {
		close(fd);
		return -1;
	}
	size_t map_len = ((size_t)sb.st_size < (size_t)CAM3AD_UDC_SHM_BYTES)
	    ? (size_t)sb.st_size : (size_t)CAM3AD_UDC_SHM_BYTES;
	void *p = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		close(fd);
		return -1;
	}
	st->udc_shm_fd = fd;
	st->udc_shm = (uint8_t *)p;
	st->udc_shm_len = map_len;
	return 0;
}

static void
cam3ad_handle_udc_dehaze(cam3ad_state_t *st, const cam3ad_udc_dehaze_req_t *req,
    cam3ad_udc_dehaze_resp_t *resp)
{
	memset(resp, 0, sizeof(*resp));
	uint64_t t0 = mono_us();
	if (!st->libs_loaded || req->width < 16u || req->height < 16u ||
	    req->width > (uint32_t)CAM3AD_UDC_DEHAZE_MAX_DIM ||
	    req->height > (uint32_t)CAM3AD_UDC_DEHAZE_MAX_DIM ||
	    (req->width & 1u) != 0u || (req->height & 1u) != 0u) {
		resp->status = -1;
		resp->rss_kb = cam3ad_m4_get_rss_kb();
		fprintf(stderr,
		    "cam3ad: WARN UDC_DEHAZE rejected (libs_loaded=%u %ux%u status=-1 stock_so=0 rss=%uKB)\n",
		    st->libs_loaded ? 1u : 0u, req->width, req->height, resp->rss_kb);
		fflush(stderr);
		return;
	}
	const uint64_t tight_bytes = (uint64_t)req->width * (uint64_t)req->height * 3ULL / 2ULL;
	if (req->total_bytes < tight_bytes || req->total_bytes > CAM3AD_UDC_SHM_BYTES) {
		resp->status = -2;
		resp->rss_kb = cam3ad_m4_get_rss_kb();
		fprintf(stderr,
		    "cam3ad: WARN UDC_DEHAZE bad total_bytes=%u need=%llu (status=-2 stock_so=0 rss=%uKB)\n",
		    req->total_bytes, (unsigned long long)tight_bytes, resp->rss_kb);
		fflush(stderr);
		return;
	}
	/* Cross-camera Jetsam guard: park rear M4 (~125 MiB), release heavy MFNR models (~60-110 MiB)
	 * & M3 SHM, and purge idle OpenCL SVM cache so Front UDC stays well below 368 MiB! */
	cam3ad_reclaim_cross_camera(st, "pre-udc-dehaze", true, true, false, true);
	if (!st->udc_dehaze.initialized && !st->udc_dehaze_tried) {
		st->udc_dehaze_tried = true;
		st->udc_dehaze_init_rc = cam3ad_udc_dehaze_init(&st->udc_dehaze, &st->elf);
	}
	if (!st->udc_dehaze.initialized) {
		resp->status = -3;
		resp->used_stock_so = 0u;
		resp->rss_kb = cam3ad_m4_get_rss_kb();
		fprintf(stderr,
		    "cam3ad: WARN UDC_DEHAZE Stock libdehaze_nvx.so unavailable "
		    "(status=-3 stock_so=0 stock_so_init_rc=%d unres=%u rss=%uKB)\n",
		    st->udc_dehaze_init_rc, st->udc_dehaze.unres_dehaze, resp->rss_kb);
		fflush(stderr);
		return;
	}
	uint32_t pre_rss_kb = cam3ad_m4_get_rss_kb();
	if (pre_rss_kb > CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u) {
		resp->status = -6;
		resp->used_stock_so = 0u;
		resp->rss_kb = pre_rss_kb;
		fprintf(stderr,
		    "cam3ad: WARN UDC_DEHAZE Jetsam safe ceiling exceeded pre_rss=%uKB > %uKB "
		    "(status=-6 stock_so=0 stock_so_init_rc=%d)\n",
		    pre_rss_kb, CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u, st->udc_dehaze_init_rc);
		fflush(stderr);
		return;
	}
	if (map_udc_shm(st, req->total_bytes) != 0) {
		resp->status = -4;
		resp->rss_kb = pre_rss_kb;
		fprintf(stderr,
		    "cam3ad: WARN UDC_DEHAZE map_udc_shm(%u) failed (status=-4 stock_so=0 rss=%uKB)\n",
		    req->total_bytes, pre_rss_kb);
		fflush(stderr);
		return;
	}
	int rc = cam3ad_udc_dehaze_exec_req(&st->udc_dehaze, req,
	    st->udc_shm, st->udc_shm_len, pre_rss_kb, resp);
	unmap_udc_shm_keep_file(st);
	cam3ad_m3_trim_heap();
	resp->proc_us = (uint32_t)(mono_us() - t0);
	resp->rss_kb = cam3ad_m4_get_rss_kb();
	if (rc == 0) st->frames_udc_dehaze++;
	resp->frames_processed = st->frames_udc_dehaze;
	cam3ad_stock_opencl_stats_t ocl;
	cam3ad_stock_opencl_get_stats(&ocl);
	fprintf(stderr,
	    "cam3ad: UDC_DEHAZE %ux%u plane_abi=1 preset=%s custom=%u roi=%u[%d,%d,%d,%d] "
	    "status=%d stock_so=%u stock_so_init_rc=%d %.1fms svm_live=%uKB rss=%uKB\n",
	    req->width, req->height,
	    ((req->flags & CAM3AD_UDC_F_FAST_PRESET) != 0u) ? "FAST" : "FULL",
	    ((req->flags & CAM3AD_UDC_F_CUSTOM_PARAMS) != 0u) ? 1u : 0u,
	    ((req->flags & CAM3AD_UDC_F_HAS_ROI) != 0u) ? 1u : 0u,
	    req->roi_left, req->roi_top, req->roi_right, req->roi_bottom,
	    resp->status, resp->used_stock_so, st->udc_dehaze_init_rc,
	    (double)resp->proc_us / 1000.0,
	    (uint32_t)(ocl.svm_live_bytes / 1024ULL), resp->rss_kb);
	if (resp->status != 0 || resp->used_stock_so != 1u || ocl.svm_live_bytes != 0ULL) {
		fprintf(stderr,
		    "cam3ad: WARN UDC_DEHAZE anomaly (status=%d stock_so=%u stock_so_init_rc=%d "
		    "svm_live=%lluB rss=%uKB)\n",
		    resp->status, resp->used_stock_so, st->udc_dehaze_init_rc,
		    (unsigned long long)ocl.svm_live_bytes, resp->rss_kb);
	}
	fflush(stderr);
}

static void
cam3ad_handle_udc_stageb_raw(cam3ad_state_t *st, const cam3ad_udc_stageb_req_t *req,
    cam3ad_udc_stageb_resp_t *resp)
{
	memset(resp, 0, sizeof(*resp));
	uint64_t t0 = mono_us();
	if (!st->libs_loaded || req->width < 64u || req->height < 64u ||
	    (req->width & 3u) != 0u || (req->height & 1u) != 0u) {
		resp->status = -1;
		return;
	}
	const uint32_t min_stride = (req->width * 5u) / 4u;
	if (req->stride < min_stride) {
		resp->status = -2;
		return;
	}
	const uint64_t need_bytes = (uint64_t)req->stride * (uint64_t)req->height;
	if (req->total_bytes < need_bytes || req->total_bytes > CAM3AD_UDC_SHM_BYTES) {
		resp->status = -2;
		return;
	}
	/* Cross-camera Jetsam guard: park rear M4 + release MFNR models + M3 SHM before UDC Stage B */
	cam3ad_reclaim_cross_camera(st, "pre-udc-stageb", true, true, false, true);
	if (!st->m3_shims_registered && cam3ad_mfnr_register_shims(&st->elf) == 0) {
		st->m3_shims_registered = true;
	}
	if (!st->udc_stageb.initialized && !st->udc_stageb_tried) {
		st->udc_stageb_tried = true;
		const bool prefer_528 = (req->flags & CAM3AD_UDC_SB_F_PREFER_528) != 0u;
		st->udc_stageb_init_rc = cam3ad_udc_stageb_init(&st->udc_stageb, &st->elf, prefer_528);
	}
	if (!st->udc_stageb.initialized) {
		resp->status = -3;
		resp->used_stock_tflite = 0u;
		resp->rss_kb = cam3ad_m4_get_rss_kb();
		fprintf(stderr,
		    "cam3ad: WARN UDC_STAGEB Stock libtensorflowlite_jni.so unavailable "
		    "(status=-3 stock_so=0 stock_so_init_rc=%d rss=%uKB)\n",
		    st->udc_stageb_init_rc, resp->rss_kb);
		fflush(stderr);
		return;
	}
	uint32_t pre_rss_kb = cam3ad_m4_get_rss_kb();
	if (pre_rss_kb > CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u) {
		resp->status = -6;
		resp->used_stock_tflite = 0u;
		resp->rss_kb = pre_rss_kb;
		fprintf(stderr,
		    "cam3ad: WARN UDC_STAGEB Jetsam safe ceiling exceeded pre_rss=%uKB > %uKB "
		    "(status=-6 stock_so=0 stock_so_init_rc=%d)\n",
		    pre_rss_kb, CAM3AD_M3_JETSAM_SAFE_TARGET_MB * 1024u, st->udc_stageb_init_rc);
		fflush(stderr);
		return;
	}
	if (map_udc_shm(st, req->total_bytes) != 0) {
		resp->status = -4;
		resp->rss_kb = pre_rss_kb;
		fprintf(stderr,
		    "cam3ad: WARN UDC_STAGEB map_udc_shm(%u) failed (status=-4 stock_so=0 rss=%uKB)\n",
		    req->total_bytes, pre_rss_kb);
		fflush(stderr);
		return;
	}
	cam3ad_udc_stageb_stats_t sb_st;
	memset(&sb_st, 0, sizeof(sb_st));
	const uint32_t bl = (req->black_level > 0u) ? req->black_level : 64u;
	const uint32_t wl = (req->white_level > bl) ? req->white_level : 1023u;
	int rc = cam3ad_udc_stageb_process_raw10(&st->udc_stageb, st->udc_shm,
	    req->width, req->height, req->stride, req->bayer & 3u, bl, wl,
	    (req->iso > 0) ? req->iso : 800, req->min_net_ratio, &sb_st);
	unmap_udc_shm_keep_file(st);
	cam3ad_m3_trim_heap();
	resp->status = rc;
	resp->proc_us = (uint32_t)(mono_us() - t0);
	resp->used_stock_tflite = (rc == 0 && sb_st.used_stock_tflite) ? 1u : 0u;
	resp->tile_size = sb_st.tile_size;
	resp->tiles_run = sb_st.tiles_run;
	resp->rss_kb = cam3ad_m4_get_rss_kb();
	resp->noise_before_dn = sb_st.noise_before_dn;
	resp->noise_after_dn = sb_st.noise_after_dn;
	resp->snr_gain_db = sb_st.snr_gain_db;
	if (rc == 0) st->frames_udc_stageb++;
	resp->frames_processed = st->frames_udc_stageb;
	fprintf(stderr,
	    "cam3ad: UDC_STAGEB %ux%u iso=%d haze=%.2f glare=%.2f status=%d stock_so=%u "
	    "stock_so_init_rc=%d tile=%u(%ut) noise=%.2f->%.2f(+%.2fdB) %.1fms rss=%uKB xnn=%u(%llu/%llu)\n",
	    req->width, req->height, req->iso, req->haze_index, req->glare_score,
	    resp->status, resp->used_stock_tflite, st->udc_stageb_init_rc,
	    resp->tile_size, resp->tiles_run,
	    resp->noise_before_dn, resp->noise_after_dn, resp->snr_gain_db,
	    (double)resp->proc_us / 1000.0, resp->rss_kb,
	    sb_st.used_xnnpack ? 1u : 0u,
	    (unsigned long long)st->udc_stageb.xnnpack_applied,
	    (unsigned long long)st->udc_stageb.xnnpack_fallbacks);
	if (resp->status != 0 || resp->used_stock_tflite != 1u) {
		fprintf(stderr,
		    "cam3ad: WARN UDC_STAGEB anomaly (status=%d stock_so=%u stock_so_init_rc=%d rss=%uKB)\n",
		    resp->status, resp->used_stock_tflite, st->udc_stageb_init_rc, resp->rss_kb);
	}
	fflush(stderr);
}

static void
release_m3_mf_shm(cam3ad_state_t *st)
{
	if (st->m3_mf_shm != NULL && st->m3_mf_shm_len > 0u) {
		(void)madvise(st->m3_mf_shm, st->m3_mf_shm_len, MADV_DONTNEED);
		(void)munmap(st->m3_mf_shm, st->m3_mf_shm_len);
		st->m3_mf_shm = NULL;
		st->m3_mf_shm_len = 0u;
	}
	if (st->m3_mf_shm_fd >= 0) {
		(void)ftruncate(st->m3_mf_shm_fd, 0);
		close(st->m3_mf_shm_fd);
		st->m3_mf_shm_fd = -1;
	}
}

static void
cam3ad_reclaim_cross_camera(cam3ad_state_t *st, const char *reason,
    bool park_m4, bool drop_mfnr_models, bool drop_udc_shm, bool drop_m3_shm)
{
	if (st == NULL) return;
	const uint32_t pre_rss_kb = cam3ad_m4_get_rss_kb();
	bool m4_parked = false;
	uint32_t m4_shots = 0u, m4_bufs = 0u;
	if (park_m4 && (st->m4_rt.active || st->m4_shm != NULL)) {
		cam3ad_m4_teardown_all(st, &m4_shots, &m4_bufs);
		m4_parked = true;
	}
	bool m3_shm_dropped = false;
	if (drop_m3_shm && (st->m3_mf_shm != NULL || st->m3_mf_shm_fd >= 0)) {
		release_m3_mf_shm(st);
		m3_shm_dropped = true;
	}
	bool udc_shm_dropped = false;
	if (drop_udc_shm && (st->udc_shm != NULL || st->udc_shm_fd >= 0)) {
		release_udc_shm(st);
		udc_shm_dropped = true;
	}
	uint32_t rel_modes = 0u;
	if (drop_mfnr_models && st->mfnr_ctx.initialized &&
	    (st->mfnr_ctx.loaded_modes_mask != 0u || st->mfnr_ctx.model_loaded)) {
		rel_modes = cam3ad_mfnr_release_models(&st->mfnr_ctx);
	}
	const uint64_t purged_svm = cam3ad_ocl_svm_cache_purge();
	if (m4_parked || rel_modes > 0u || purged_svm > 0ULL || m3_shm_dropped || udc_shm_dropped) {
		cam3ad_m3_trim_heap();
		fprintf(stderr,
		    "cam3ad: RECLAIM (%s) m4_parked=%u(shots=%u bufs=%u) mfnr_rel=%u "
		    "shm_drop=%u/%u svm_purged=%lluB rss=%uKB->%uKB\n",
		    reason ? reason : "cross", m4_parked ? 1u : 0u, m4_shots, m4_bufs,
		    rel_modes, m3_shm_dropped ? 1u : 0u, udc_shm_dropped ? 1u : 0u,
		    (unsigned long long)purged_svm, pre_rss_kb, cam3ad_m4_get_rss_kb());
		fflush(stderr);
	}
}

static int
map_m3_mf_shm(cam3ad_state_t *st, size_t need_bytes)
{
	const size_t max_bytes = (size_t)CAM3AD_M3_MAX_TOTAL_FRAMES * (size_t)CAM3AD_M3_RAW10_SLOT_BYTES;
	if (need_bytes == 0u || need_bytes > max_bytes) return -1;
	release_m3_mf_shm(st);
	int fd = open_hardened_shm(CAM3AD_M3_MF_SHM_PATH, O_RDWR);
	if (fd < 0) return -1;
	struct stat sb;
	if (fstat(fd, &sb) != 0 || (size_t)sb.st_size < need_bytes) {
		close(fd);
		return -1;
	}
	void *p = mmap(NULL, need_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (p == MAP_FAILED) {
		close(fd);
		return -1;
	}
	st->m3_mf_shm_fd = fd;
	st->m3_mf_shm = (uint8_t *)p;
	st->m3_mf_shm_len = need_bytes;
	return 0;
}

static uint32_t m3_m4_cb_rss(void *u) { (void)u; return cam3ad_m3_get_rss_kb(); }
static bool     m3_m4_cb_is_warm(void *u) { return ((cam3ad_state_t *)u)->m4_rt.active; }
static int      m3_m4_cb_park_warm(void *u)
{
	cam3ad_state_t *st = (cam3ad_state_t *)u;
	cam3ad_m4_teardown_all(st, NULL, NULL);
	return 0;
}
static void     m3_m4_cb_release_shm(void *u) { release_m3_mf_shm((cam3ad_state_t *)u); }
static void
m3_m4_cb_release_m3_session(void *u)
{
	cam3ad_state_t *st = (cam3ad_state_t *)u;
	if (st == NULL) return;
	const uint32_t pre_rss = cam3ad_m4_get_rss_kb();
	const uint32_t rel = cam3ad_mfnr_release_models(&st->mfnr_ctx);
	const uint64_t svm_p = cam3ad_ocl_svm_cache_purge();
	cam3ad_m3_trim_heap();
	const uint32_t post_rss = cam3ad_m4_get_rss_kb();
	if (rel > 0u || svm_p > 0ULL) {
		fprintf(stderr,
		    "cam3ad: M3_SESSION_RELEASE mfnr_rel=%u svm_purged=%lluB rss=%uKB->%uKB rel=%.1fms\n",
		    rel, (unsigned long long)svm_p, pre_rss, post_rss,
		    (double)st->mfnr_ctx.last_release_us / 1000.0);
		fflush(stderr);
	}
}

static bool
m3_m4_cb_get_hdr_calib(void *u,
    const cam3ad_m3_mf_req_t *orig_req,
    float out_ccm[9], bool *out_has_ccm,
    float *out_lsc_rgba, uint32_t lsc_cap_floats,
    int32_t *out_lsc_w, int32_t *out_lsc_h)
{
	cam3ad_state_t *st = (cam3ad_state_t *)u;
	if (out_has_ccm != NULL) *out_has_ccm = false;
	if (out_lsc_w != NULL) *out_lsc_w = 0;
	if (out_lsc_h != NULL) *out_lsc_h = 0;
	if (st == NULL || orig_req == NULL) return false;

	const uint32_t sid = cam3ad_mfnr_camera_id_to_sensor_id(orig_req->camera_id);
	const bool is_isz_2x = (sid == 1u) &&
	    (orig_req->camera_id == 30u || (orig_req->flags & CAM3AD_M3_MF_F_ISZ_2X) != 0u);
	bool any = false;

	/* 1. Live 2D (Lux x CCT x Flash) Stock cc14_ipe_v2 3x3 CCM */
	if (out_ccm != NULL && sid <= 3u) {
		const float lux = (isfinite(orig_req->lux_index) && orig_req->lux_index > 0.0f)
		    ? orig_req->lux_index : (st->last_lux > 0.0f ? st->last_lux : 220.0f);
		const float cct = (isfinite(orig_req->cct) && orig_req->cct >= 1500.0f && orig_req->cct <= 15000.0f)
		    ? orig_req->cct : ((st->last_cct >= 1500.0f && st->last_cct <= 15000.0f) ? st->last_cct : 5200.0f);
		const bool flash_on = (orig_req->flags & CAM3AD_M3_MF_F_FLASH_ON) != 0u;
		float cand[9];
		bool ccm_ok = false;
		if (sid == 1u && st->hwliq.ready &&
		    cam3ad_hwliq_eval_cc141_fast(&st->hwliq, lux, cct, flash_on, cand)) {
			ccm_ok = true;
		} else {
			if (sid != 1u) (void)cam3ad_ensure_sensor_tuning(st, sid);
			const cam3ad_cc14_table_t *cc14 = &st->sensor_tuning[sid].cc14;
			if (cc14->loaded && cam3ad_cc14_eval(cc14, lux, cct, flash_on, cand)) {
				ccm_ok = true;
			}
		}
		if (ccm_ok) {
			bool all_fin = true;
			for (int i = 0; i < 9; i++) {
				if (!isfinite(cand[i])) { all_fin = false; break; }
			}
			if (all_fin) {
				memcpy(out_ccm, cand, sizeof(cand));
				if (out_has_ccm != NULL) *out_has_ccm = true;
				any = true;
			}
		}
	}

	/* 2. Factory 17x13 EEPROM LSC converted to Stock [13][17][4] multiplicative gain (>=1.0f) */
	if (out_lsc_rgba != NULL && lsc_cap_floats >= CAM3AD_M3_HDR_LSC_FLOATS && sid == 1u) {
		const cam3ad_ofe_eeprom_lsc_t *eep_lsc = cam3ad_ensure_ov50e40_eeprom_lsc(st, sid);
		if (eep_lsc != NULL && eep_lsc->valid != 0u) {
			if (cam3ad_m3_convert_eeprom_lsc_to_gain_rgba(
			    eep_lsc->r, eep_lsc->gr, eep_lsc->gb, eep_lsc->b,
			    is_isz_2x, out_lsc_rgba, lsc_cap_floats, out_lsc_w, out_lsc_h)) {
				any = true;
			}
		}
	}
	return any;
}

static int
m3_m4_cb_render_still(void *u, const cam3ad_m3_mf_req_t *orig_req,
    const cam3ad_m3_m4_handoff_t *hoff, const uint8_t *fused_raw10, uint32_t fused_raw10_bytes,
    uint8_t *nv12_out, uint32_t nv12_cap,
    uint32_t *out_bytes, uint32_t *out_stride, uint32_t *out_fmt)
{
	cam3ad_state_t *st = (cam3ad_state_t *)u;
	if (st == NULL || st->csl_shim == NULL) return -30;

	/* Canonical 4-sensor M3 XML camera_id -> runtime sensor_id mapping (never misroute UDC/Macro into Wide TDM!). */
	const uint32_t sid = cam3ad_mfnr_camera_id_to_sensor_id(orig_req->camera_id);
	if (sid != 1u && sid != 3u) return -30;
	const bool is_isz_2x = (sid == 1u) &&
	    (orig_req->camera_id == 30u || (orig_req->flags & CAM3AD_M3_MF_F_ISZ_2X) != 0u);
	void *use_tdm = (sid == 1u)
	    ? st->tdm
	    : (cam3ad_ensure_sensor_tuning(st, sid) ? st->sensor_tuning[sid].tdm : NULL);
	if (use_tdm == NULL) return (sid == 3u) ? -36 : -30;

	/* Lazily (re-)map st->m4_shm AFTER M3 has freed all multi-frame RAW16 buffers & parked M4:
	 * prevents dangling pointer SIGSEGV when park_m4_warm() unmaps st->m4_shm before M3! */
	uint8_t *dst_ptr = nv12_out;
	uint32_t dst_cap = nv12_cap;
	if (dst_ptr == NULL) {
		if (ensure_m4_shm(st) != 0) return -32;
		dst_ptr = st->m4_shm;
		dst_cap = CAM3AD_M4_SHM_BYTES;
	}

	/* Wave 23: pick first normal anchor slot (is_short == 0) instead of hardcoded slots[0]. */
	uint64_t anchor_exp_ns = orig_req->slots[0].exp_time_ns;
	uint32_t total_slots = orig_req->num_normal + orig_req->num_short;
	if (total_slots > CAM3AD_M3_MAX_TOTAL_FRAMES) total_slots = CAM3AD_M3_MAX_TOTAL_FRAMES;
	for (uint32_t si = 0u; si < total_slots; si++) {
		if (orig_req->slots[si].is_short == 0u && orig_req->slots[si].exp_time_ns >= 10000ULL) {
			anchor_exp_ns = orig_req->slots[si].exp_time_ns;
			break;
		}
	}
	cam3ad_m4_shot_params_t sp;
	memset(&sp, 0, sizeof(sp));
	sp.frame_id        = orig_req->frame_id;
	sp.exp_time_ns     = anchor_exp_ns;
	sp.width           = orig_req->width;
	sp.height          = orig_req->height;
	sp.stride          = orig_req->stride;
	sp.out_format      = ((orig_req->flags & CAM3AD_M3_MF_F_NV21_OUT) != 0u)
	    ? CAM3AD_CAMX_FMT_NV21 : CAM3AD_CAMX_FMT_NV12;
	sp.sensor_id       = sid;
	sp.bayer_order     = orig_req->bayer & 3u;
	sp.sensor_gain     = hoff->eff_sensor_gain;
	sp.digital_gain    = hoff->eff_digital_gain;
	sp.drc_gain        = hoff->eff_drc_gain;
	sp.wb_r            = orig_req->wb_r;
	sp.wb_g            = orig_req->wb_g;
	sp.wb_b            = orig_req->wb_b;
	sp.lux_index       = orig_req->lux_index;
	sp.cct             = orig_req->cct;
	sp.flash_on        = (orig_req->flags & CAM3AD_M3_MF_F_FLASH_ON) != 0u;
	sp.led_sensitivity = (sp.flash_on && isfinite(orig_req->led_sensitivity) && orig_req->led_sensitivity > 0.01f)
	    ? orig_req->led_sensitivity : (sp.flash_on ? 1.0f : 0.0f);
	sp.led_idx         = sp.flash_on ? 1u : 0u;
	sp.is_isz_2x       = is_isz_2x;
	sp.ipe_feature2    = hoff->ipe_feature2;
	sp.ipe_edge_mode   = hoff->ipe_edge_mode;
	{
		const cam3ad_ofe_eeprom_lsc_t *eep_lsc = cam3ad_ensure_ov50e40_eeprom_lsc(st, sid);
		if (eep_lsc != NULL) {
			sp.p_eeprom_lsc    = eep_lsc;
			sp.eeprom_lsc_hash = eep_lsc->hash;
		}
	}

	/* Guard Tintless232 off on 2x ISZ; extract pre-LSC 32x24 BG directly from fused RAW10. */
	if (!sp.is_isz_2x && cam3ad_m4_tintless_available(st)) {
		if (st->m4_tintless_buf == NULL) {
			st->m4_tintless_buf = (cam3ad_ofe_tintless_stats_t *)calloc(1u, sizeof(*st->m4_tintless_buf));
		}
		if (st->m4_tintless_buf != NULL) {
			uint64_t tl_hash = cam3ad_m2_extract_tintless_stats_from_raw10(
			    fused_raw10, orig_req->width, orig_req->height, orig_req->stride,
			    sp.bayer_order, orig_req->black_level, CAM3AD_OFE_TINTLESS_SAT_LIMIT_14B,
			    st->m4_tintless_buf);
			if (tl_hash == 0ULL && st->has_last_bg_grid &&
			    st->last_bg_sensor_id == sid && st->last_bg_grid != NULL) {
				tl_hash = cam3ad_m2_pack_tintless_stats_from_bg(
				    (const cam3ad_m2_bg_cell_in_t *)(const void *)st->last_bg_grid,
				    CAM3AD_OFE_TINTLESS_SAT_LIMIT_14B, st->m4_tintless_buf);
			}
			if (tl_hash != 0ULL) {
				sp.p_tintless_stats = st->m4_tintless_buf;
				sp.tintless_hash    = tl_hash;
			}
		}
	}

	cam3ad_m4_live_3a_t l3a;
	memset(&l3a, 0, sizeof(l3a));
	l3a.valid          = st->has_live_3a && (st->active_sensor_id == sid);
	l3a.exp_time_ns    = st->last_aec_exp_ns;
	l3a.gain           = st->last_aec_gain;
	l3a.digital_gain   = (st->last_digital_gain >= 1.0f) ? st->last_digital_gain : 1.0f;
	l3a.sensitivity    = (float)((double)l3a.exp_time_ns * (double)l3a.gain * (double)l3a.digital_gain);
	l3a.lux_index      = st->last_lux;
	l3a.prev_lux_index = (st->prev_lux > 0.0f) ? st->prev_lux : st->last_lux;
	l3a.adrc_gain      = (st->last_adrc >= 1.0f) ? st->last_adrc : 1.0f;
	l3a.dark_boost     = (st->last_dark_boost >= 1.0f) ? st->last_dark_boost : 1.0f;
	/* Wave 23: Stage 3 Stock RawHDR/DeghostHDR already fused short+normal dynamic range;
	 * cap M4 OFE SWTMC dark_boost <= post-M3 eff_drc_gain to avoid double shadow lift. */
	if (orig_req->num_short > 0u && isfinite(hoff->eff_drc_gain) &&
	    hoff->eff_drc_gain >= 1.0f && l3a.dark_boost > hoff->eff_drc_gain) {
		l3a.dark_boost = hoff->eff_drc_gain;
	}
	l3a.cct            = st->last_cct;
	l3a.wb_r           = st->last_wb_r;
	l3a.wb_g           = (st->last_wb_g > 0.1f) ? st->last_wb_g : 1.0f;
	l3a.wb_b           = st->last_wb_b;

	cam3ad_m4_shot_result_t sr;
	int rc = cam3ad_m4_live_render_still(&st->m4_rt, &st->elf, st->csl_shim,
	    &st->ofehwl, &st->ipehwl, &st->hwliq, use_tdm, st->lib_dir,
	    &sp, &l3a, fused_raw10, fused_raw10_bytes, dst_ptr, dst_cap,
	    st->verbose, false, &sr);
	if (rc != 0 || !sr.ok) {
		if (!st->m4_rt.active) {
			cam3ad_m4_teardown_all(st, NULL, NULL);
		}
		return (rc != 0) ? rc : -31;
	}
	st->m4_last_activity_us = mono_us();
	*out_bytes = sr.out_bytes;
	*out_stride = sr.out_stride;
	*out_fmt = sr.out_format;
	return 0;
}

static void
cam3ad_handle_render_still_mf(cam3ad_state_t *st, const cam3ad_m3_mf_req_t *req,
    cam3ad_m3_mf_resp_t *resp)
{
	memset(resp, 0, sizeof(*resp));
	if (!st->libs_loaded) { resp->status = -1; return; }
	if (!st->m3_shims_registered) {
		if (cam3ad_mfnr_register_shims(&st->elf) == 0) {
			st->m3_shims_registered = true;
		} else {
			st->mfnr_init_rc = -2;
			fprintf(stderr, "cam3ad: WARN Stock M3 shim registration failed stock_so_init_rc=%d\n",
			    st->mfnr_init_rc);
			fflush(stderr);
		}
	}
	const cam3ad_m3_route_t pre_route = cam3ad_m3_select_route(req);
	const bool need_stock_mfnr = (pre_route != CAM3AD_M3_ROUTE_BYPASS_1F) &&
	    ((req->flags & CAM3AD_M3_MF_F_OCL_KERNEL_ONLY) == 0u);
	if (!st->mfnr_ctx.initialized && !st->mfnr_tried && st->m3_shims_registered && need_stock_mfnr) {
		st->mfnr_tried = true;
		char xml_path[512] = { 0 }, etc_dir[512] = { 0 };
		snprintf(etc_dir, sizeof(etc_dir), "%s/etc_camera", st->lib_dir);
		if (cam3ad_mfnr_resolve_xml_path(etc_dir, NX_MFNR_MODE_NORMAL, false, xml_path, sizeof(xml_path)) != 0) {
			(void)cam3ad_mfnr_resolve_xml_path(st->lib_dir, NX_MFNR_MODE_NORMAL, false, xml_path, sizeof(xml_path));
		}
		/* Load Stock ELFs ONLY (call_model_init=false): never eagerly pin Day mode=1 alongside Night mode=2! */
		st->mfnr_init_rc = cam3ad_mfnr_init(&st->mfnr_ctx, &st->elf, xml_path[0] ? xml_path : NULL,
		    NX_MFNR_MODE_NORMAL, false);
		if (st->mfnr_init_rc == 0) {
			fprintf(stderr,
			    "cam3ad: Stock libmfnr_network.so ELF ready (lazy-single-mode hdr_ready=%u xml=%s)\n",
			    st->mfnr_ctx.hdr_ready ? 1u : 0u,
			    st->mfnr_ctx.xml_path[0] ? st->mfnr_ctx.xml_path : "(none)");
		} else {
			fprintf(stderr,
			    "cam3ad: WARN Stock libmfnr_network.so init FAILED mfnr_init_rc=%d stock_so_init_rc=%d "
			    "(unres tflite=%u model=%u mfnr=%u xml=%s)\n",
			    st->mfnr_init_rc, st->mfnr_init_rc, st->mfnr_ctx.unres_tflite, st->mfnr_ctx.unres_model,
			    st->mfnr_ctx.unres_mfnr, xml_path[0] ? xml_path : "(missing)");
		}
		fflush(stderr);
	}
	const bool skip_m4 = (req->flags & CAM3AD_M3_MF_F_SKIP_M4_ISP) != 0u;
	const uint32_t req_sid = cam3ad_mfnr_camera_id_to_sensor_id(req->camera_id);
	/* Fast-fail BEFORE parking M4 / loading TFLite / unpacking frames if sensor/tuning cannot run M4 Dual-ICP. */
	if (!skip_m4) {
		if (req_sid != 1u && req_sid != 3u) {
			resp->status = -5;
			return;
		}
		void *chk_tdm = (req_sid == 1u)
		    ? st->tdm
		    : (cam3ad_ensure_sensor_tuning(st, req_sid) ? st->sensor_tuning[req_sid].tdm : NULL);
		if (chk_tdm == NULL) {
			resp->status = -6;
			return;
		}
	}
	/* Park inactive M4 warm (~125 MiB) & drop UDC SHM BEFORE loading Stock libmfnr_network.so
	 * so M4 and M3 TFLite NEVER coexist in RAM! */
	cam3ad_reclaim_cross_camera(st, need_stock_mfnr ? "pre-m3-mf-park" : "pre-m3-mf",
	    need_stock_mfnr, false, true, false);
	uint32_t stock_unfaulted_mb = 0u;
	uint32_t plan_flags = 0u;
	if (st->mfnr_ctx.initialized && need_stock_mfnr) {
		/* Wave 21: defer +222 MiB XNNPACK materialization until Phase 5c (GetInputTensor),
		 * strictly AFTER Phase 5a OpenCL align+merge frees norm_u16[1..N-1] & 40 MiB SVM! */
		cam3ad_tflite_set_defer_xnnpack(true);
		const bool want_night = ((req->flags & CAM3AD_M3_MF_F_NIGHT_MODE) != 0u) &&
		    (req->camera_id != 30u) && !st->mfnr_night_missing;
		const int32_t want_mode = want_night ? NX_MFNR_MODE_NIGHT : NX_MFNR_MODE_NORMAL;
		const uint32_t pre_model_rss = cam3ad_m4_get_rss_kb();
		char mode_xml[512] = { 0 }, etc_dir[512] = { 0 };
		snprintf(etc_dir, sizeof(etc_dir), "%s/etc_camera", st->lib_dir);
		if (cam3ad_mfnr_resolve_xml_path(etc_dir, want_mode, false, mode_xml, sizeof(mode_xml)) != 0) {
			(void)cam3ad_mfnr_resolve_xml_path(st->lib_dir, want_mode, false, mode_xml, sizeof(mode_xml));
		}
		const uint32_t want_bit = (want_mode >= 0 && want_mode < 31) ? (1u << (uint32_t)want_mode) : 0u;
		int mrc = ((st->mfnr_ctx.loaded_modes_mask & ~want_bit) != 0u)
		    ? cam3ad_mfnr_switch_single_mode(&st->mfnr_ctx, mode_xml[0] ? mode_xml : NULL, want_mode)
		    : cam3ad_mfnr_ensure_mode(&st->mfnr_ctx, mode_xml[0] ? mode_xml : NULL, want_mode);
		if (mrc != 0 && want_night) {
			if (mode_xml[0] == '\0' || mrc == -4) {
				st->mfnr_night_missing = true;
			}
			char norm_xml[512] = { 0 };
			if (cam3ad_mfnr_resolve_xml_path(etc_dir, NX_MFNR_MODE_NORMAL, false, norm_xml, sizeof(norm_xml)) != 0) {
				(void)cam3ad_mfnr_resolve_xml_path(st->lib_dir, NX_MFNR_MODE_NORMAL, false, norm_xml, sizeof(norm_xml));
			}
			mrc = cam3ad_mfnr_switch_single_mode(&st->mfnr_ctx,
			    norm_xml[0] ? norm_xml : (st->mfnr_ctx.xml_path[0] ? st->mfnr_ctx.xml_path : NULL),
			    NX_MFNR_MODE_NORMAL);
		}
		const uint32_t post_model_rss = cam3ad_m4_get_rss_kb();
		const uint32_t loaded_mb = (post_model_rss > pre_model_rss)
		    ? ((post_model_rss - pre_model_rss + 1023u) / 1024u) : 0u;
		const uint32_t xnn_pending = cam3ad_tflite_pending_xnnpack_count();
		cam3ad_stock_opencl_stats_t xnn_st;
		cam3ad_stock_opencl_get_stats(&xnn_st);
		if (xnn_pending > 0u) {
			plan_flags = CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK;
			const uint32_t target_xnn_mb = cam3ad_tflite_xnnpack_uses_transient_indirection()
			    ? CAM3AD_M3_XNNPACK_TRANSIENT_MB : CAM3AD_M3_XNNPACK_FOOTPRINT_MB;
			stock_unfaulted_mb = (target_xnn_mb > loaded_mb)
			    ? (target_xnn_mb - loaded_mb) : 0u;
		} else if (xnn_st.tflite_xnnpack_delegates_active > 0u) {
			plan_flags = CAM3AD_M3_PLAN_F_XNNPACK_RESIDENT;
			stock_unfaulted_mb = 0u;
		} else {
			stock_unfaulted_mb = (CAM3AD_M3_STOCK_SO_EXTRA_MB > loaded_mb)
			    ? (CAM3AD_M3_STOCK_SO_EXTRA_MB - loaded_mb) : 0u;
		}
		fprintf(stderr,
		    "cam3ad: Stock libmfnr_network.so single-mode=%d %s rc=%d mask=%#x rss=%uKB->%uKB(+%uMB unfaulted=%uMB) init=%.1fms inits=%llu sw=%llu xnn=%llu/%llu defer=%u\n",
		    st->mfnr_ctx.mode_id, (mrc == 0) ? "OK" : "FAILED", mrc,
		    st->mfnr_ctx.loaded_modes_mask, pre_model_rss, post_model_rss, loaded_mb, stock_unfaulted_mb,
		    (double)st->mfnr_ctx.last_init_us / 1000.0,
		    (unsigned long long)st->mfnr_ctx.model_inits,
		    (unsigned long long)st->mfnr_ctx.mode_switches,
		    (unsigned long long)xnn_st.tflite_xnnpack_delegates_applied,
		    (unsigned long long)xnn_st.tflite_xnnpack_fallbacks,
		    xnn_pending);
		fflush(stderr);
	}
	if (map_m3_mf_shm(st, req->total_shm_bytes) != 0) {
		m3_m4_cb_release_m3_session(st);
		resp->status = -2;
		return;
	}

	const int32_t eff_stock_init_rc = (st->mfnr_init_rc != 0) ? st->mfnr_init_rc : st->mfnr_ctx.last_init_rc;
	cam3ad_m3_m4_fusion_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.user_ctx = st;
	ops.get_rss_kb = m3_m4_cb_rss;
	ops.is_m4_warm_active = m3_m4_cb_is_warm;
	ops.park_m4_warm = m3_m4_cb_park_warm;
	ops.release_mf_shm = m3_m4_cb_release_shm;
	ops.stock_mfnr_ctx = st->mfnr_ctx.initialized ? (void *)&st->mfnr_ctx : NULL;
	ops.render_m4_still = m3_m4_cb_render_still;
	ops.stock_so_init_rc = eff_stock_init_rc;
	ops.release_m3_session = m3_m4_cb_release_m3_session;
	ops.stock_so_extra_mb = stock_unfaulted_mb;
	ops.plan_flags = plan_flags | CAM3AD_M3_PLAN_F_LIVE_SAFE_CAP;
	/* Wave 26: st->m3_mf_shm is a file-backed MAP_SHARED mmap (NOT billed to XNU phys_footprint);
	 * never subtract its size from exec_base_mb, or N=8 under-predicts (339MB vs 379,686KB actual)! */
	ops.resident_mf_shm_mb = 0u;
	ops.mfnr_mode = (uint32_t)cam3ad_m3_resolve_mfnr_mode((uint32_t)CAM3AD_M3_MFNR_MODE_AUTO);
	ops.get_hdr_calib = m3_m4_cb_get_hdr_calib;

	/* When !skip_m4, pass NULL out_dst so m3_m4_cb_render_still maps st->m4_shm lazily AFTER M3
	 * frees all RAW16 frames (zero dangling pointer after park_m4_warm & saves 20 MiB at M3 peak). */
	uint8_t *out_dst = NULL;
	uint32_t out_cap = skip_m4 ? (req->stride * req->height) : CAM3AD_M4_SHM_BYTES;
	uint8_t *raw_tmp = NULL;
	if (skip_m4) {
		raw_tmp = (uint8_t *)malloc(out_cap);
		if (raw_tmp == NULL) {
			release_m3_mf_shm(st);
			m3_m4_cb_release_m3_session(st);
			resp->status = -4;
			return;
		}
		out_dst = raw_tmp;
	}

	int rc = cam3ad_m3_m4_execute_multiframe(&ops, req, st->m3_mf_shm, st->m3_mf_shm_len,
	    out_dst, out_cap, resp);
	release_m3_mf_shm(st);
	if (skip_m4) {
		if (rc == 0 && resp->out_bytes > 0u) {
			int ofd = open_hardened_shm(CAM3AD_M3_MF_SHM_PATH, O_RDWR | O_CREAT);
			if (ofd >= 0) {
				if (ftruncate(ofd, (off_t)resp->out_bytes) == 0 &&
				    pwrite(ofd, raw_tmp, resp->out_bytes, 0) != (ssize_t)resp->out_bytes) {
					resp->status = -5;
				}
				close(ofd);
			}
		}
		free(raw_tmp);
	}
	if (resp->status == 0) st->frames_m3_mf++;
	st->m3_last_activity_us = mono_us();
	/* Defense-in-depth: ensure 0 Stock MFNR TFLite models remain pinned after any M3 path */
	m3_m4_cb_release_m3_session(st);
	cam3ad_stock_opencl_stats_t ocl_post;
	cam3ad_stock_opencl_get_stats(&ocl_post);
	const uint32_t used_stock_so = ((resp->resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u) ? 1u : 0u;
	const uint32_t used_ocl_fb   = ((resp->resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_OCL) != 0u) ? 1u : 0u;
	const uint32_t svm_live_kb   = (uint32_t)(ocl_post.svm_live_bytes / 1024ULL);
	const char *mfnr_mode_str    = ((resp->resp_flags & CAM3AD_M3_RESP_F_MFNR_ALIGN_ONLY) != 0u)
	    ? "align" : cam3ad_m3_mfnr_mode_name((cam3ad_m3_mfnr_mode_t)ops.mfnr_mode);
	fprintf(stderr,
	    "cam3ad: M3_MF_STILL sid=%u cam_id=%u route=%u N=%u+%u status=%d stock_so=%u ocl=%u "
	    "mfnr_init_rc=%d stock_so_init_rc=%d flags=%#x ocl_disp=%u m3=%.1fms(u=%.1f/a=%.1f/p=%.1f) "
	    "m4=%.1fms tot=%.1fms snr=+%.2fdB hl=%.1f%% ghost=%.1f%% svm=%uKB svm_peak=%uKB rss=%uKB pred=%uMB "
	    "init=%.1fms rel=%.1fms svm_hits=%llu svm_miss=%llu svm_ev=%llu xnn=%llu/%llu mfnr_mode=%s pb=%.1f adrc=%.2f post_drc=%.2f\n",
	    req_sid, req->camera_id, resp->route_used, resp->normal_used, resp->short_used, resp->status,
	    used_stock_so, used_ocl_fb, eff_stock_init_rc, eff_stock_init_rc, resp->resp_flags, resp->ocl_dispatches,
	    (double)(resp->m3_unpack_us + resp->m3_algo_us + resp->m3_pack_us) / 1000.0,
	    (double)resp->m3_unpack_us / 1000.0, (double)resp->m3_algo_us / 1000.0,
	    (double)resp->m3_pack_us / 1000.0, (double)resp->m4_isp_us / 1000.0,
	    (double)resp->total_us / 1000.0, resp->m3_snr_gain_db, resp->m3_hl_recovery_pct,
	    resp->m3_ghost_reject_pct, svm_live_kb, resp->m3_svm_peak_kb, resp->peak_rss_kb, resp->predicted_peak_mb,
	    (double)st->mfnr_ctx.last_init_us / 1000.0, (double)st->mfnr_ctx.last_release_us / 1000.0,
	    (unsigned long long)ocl_post.svm_cache_hits,
	    (unsigned long long)ocl_post.svm_cache_misses,
	    (unsigned long long)ocl_post.svm_cache_evictions,
	    (unsigned long long)ocl_post.tflite_xnnpack_delegates_applied,
	    (unsigned long long)ocl_post.tflite_xnnpack_fallbacks,
	    mfnr_mode_str, req->preview_brightness, req->adrc_gain, resp->post_m3_drc_gain);
	if ((req->flags & CAM3AD_M3_MF_F_OCL_KERNEL_ONLY) == 0u && used_stock_so == 0u &&
	    resp->route_used != (uint32_t)CAM3AD_M3_ROUTE_BYPASS_1F) {
		fprintf(stderr,
		    "cam3ad: WARN M3_MF_STILL non-stock fallback (stock_so=0 stock_so_init_rc=%d ocl=%u "
		    "flags=%#x sid=%u cam_id=%u route=%u)\n",
		    eff_stock_init_rc, used_ocl_fb, resp->resp_flags, req_sid, req->camera_id, resp->route_used);
	}
	fflush(stderr);
}

static void
cam3ad_handle_m3_status(cam3ad_state_t *st, cam3ad_m3_status_resp_t *resp)
{
	memset(resp, 0, sizeof(*resp));
	cam3ad_stock_opencl_stats_t ocl;
	cam3ad_stock_opencl_get_stats(&ocl);
	resp->status = 0;
	resp->udc_ready = (st->udc_dehaze.initialized && !st->udc_dehaze.using_mock) ? 1u : 0u;
	resp->mfnr_ready = (st->mfnr_ctx.initialized && !st->mfnr_ctx.using_mock) ? 1u : 0u;
	resp->hdr_ready = st->mfnr_ctx.hdr_ready ? 1u : 0u;
	resp->ocl_kernels = (uint32_t)cam3ad_stock_opencl_kernel_count();
	resp->cur_rss_kb = cam3ad_m3_get_rss_kb();
	resp->svm_live_kb = (uint32_t)(ocl.svm_live_bytes / 1024ULL);
	resp->svm_peak_kb = (uint32_t)(ocl.svm_peak_bytes / 1024ULL);
	resp->jetsam_soft_mb = CAM3AD_M3_JETSAM_SOFT_MB;
	resp->jetsam_hard_mb = CAM3AD_M3_JETSAM_HARD_MB;
	resp->mf_shots_served = st->frames_m3_mf;
	resp->udc_frames_served = st->frames_udc_dehaze;
	uint32_t cap = CAM3AD_M3_STATUS_CAP_JOB_POOL | CAM3AD_M3_STATUS_CAP_M4_READY |
	    (((uint32_t)cam3ad_ocl_get_max_workers() & 0xffu) << CAM3AD_M3_STATUS_CAP_WORKERS_SHIFT);
#if defined(__aarch64__) && !defined(CAM3AD_FORCE_SCALAR)
	cap |= CAM3AD_M3_STATUS_CAP_NEON;
#endif
	resp->reserved[0] = cap;
	resp->reserved[1] = cam3ad_ocl_job_pool_active_workers();
}

static int
setup_listen_sock(void)
{
	(void)unlink(CAM3AD_SOCK_PATH);
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		fprintf(stderr, "cam3ad: socket() failed: %s\n", strerror(errno));
		return -1;
	}
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strncpy(addr.sun_path, CAM3AD_SOCK_PATH, sizeof(addr.sun_path) - 1);
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		fprintf(stderr, "cam3ad: bind(%s) failed: %s\n", CAM3AD_SOCK_PATH, strerror(errno));
		close(fd);
		return -1;
	}
	(void)chmod(CAM3AD_SOCK_PATH, 0666);
	if (listen(fd, 4) != 0) {
		fprintf(stderr, "cam3ad: listen() failed: %s\n", strerror(errno));
		close(fd);
		return -1;
	}
	return fd;
}

/* Handle a single framed RPC message on client fd; returns 0 to keep alive, -1 on EOF/error. */
static int
serve_one_rpc(cam3ad_state_t *st, int cfd, void *req_storage)
{
	union req_u {
		cam3ad_reset_req_t        reset;
		cam3ad_step_3a_req_t      s3a;
		cam3ad_step_pd_req_t      spd;
		cam3ad_swreg_req_t        swreg;
		cam3ad_eval_isp_req_t     eval_isp;
		cam3ad_render_still_req_t render_still;
		cam3ad_udc_dehaze_req_t   udc_dehaze;
		cam3ad_udc_stageb_req_t   udc_stageb;
		cam3ad_m3_mf_req_t        m3_mf;
	};
	union req_u *req_buf = (union req_u *)req_storage;

	cam3ad_msg_hdr_t hdr;
	if (read_all(cfd, &hdr, sizeof(hdr)) != 0) {
		return -1;
	}
	if (hdr.magic != CAM3AD_MAGIC || hdr.version != CAM3AD_VERSION) {
		return -1;
	}
	if (hdr.op == CAM3AD_OP_PING && hdr.payload_bytes == 0u) {
		cam3ad_ping_resp_t resp;
		memset(&resp, 0, sizeof(resp));
		resp.status = 0;
		resp.libs_loaded = st->libs_loaded ? 1u : 0u;
		resp.awb_ready = st->awb != NULL ? 1u : 0u;
		resp.aec_ready = st->aec != NULL ? 1u : 0u;
		resp.pdlib_ready = st->pd != NULL ? 1u : 0u;
		resp.sessions = st->sessions;
		resp.frames_3a = st->frames_3a;
		resp.frames_pd = st->frames_pd;
		cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_PING, sizeof(resp) };
		if (write_all(cfd, &rh, sizeof(rh)) != 0 || write_all(cfd, &resp, sizeof(resp)) != 0) return -1;
		return 0;
	}
	if (hdr.op == CAM3AD_OP_RESET && hdr.payload_bytes == sizeof(cam3ad_reset_req_t)) {
		if (read_all(cfd, &req_buf->reset, sizeof(req_buf->reset)) != 0) return -1;
		cam3ad_reset_resp_t resp;
		cam3ad_handle_reset(st, &req_buf->reset, &resp);
		cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_RESET, sizeof(resp) };
		if (write_all(cfd, &rh, sizeof(rh)) != 0 || write_all(cfd, &resp, sizeof(resp)) != 0) return -1;
		return 0;
	}
	if (hdr.op == CAM3AD_OP_STEP_3A &&
	    (hdr.payload_bytes == sizeof(cam3ad_step_3a_req_t) ||
	     hdr.payload_bytes == CAM3AD_STEP_3A_REQ_V2_BYTES ||
	     hdr.payload_bytes == CAM3AD_STEP_3A_REQ_V1_BYTES)) {
		if (read_all(cfd, &req_buf->s3a, hdr.payload_bytes) != 0) return -1;
		if (hdr.payload_bytes == CAM3AD_STEP_3A_REQ_V1_BYTES) {
			req_buf->s3a.flags &= ~(CAM3AD_F_HAS_BHIST | CAM3AD_F_HAS_AEC_GRID);
			memset(req_buf->s3a.bhist_y, 0, sizeof(req_buf->s3a.bhist_y));
			memset(req_buf->s3a.aec_grid, 0, sizeof(req_buf->s3a.aec_grid));
		} else if (hdr.payload_bytes == CAM3AD_STEP_3A_REQ_V2_BYTES) {
			req_buf->s3a.flags &= ~CAM3AD_F_HAS_AEC_GRID;
			memset(req_buf->s3a.aec_grid, 0, sizeof(req_buf->s3a.aec_grid));
		}
		cam3ad_step_3a_resp_t resp;
		cam3ad_handle_step_3a(st, &req_buf->s3a, &resp);
		cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_STEP_3A, sizeof(resp) };
		if (write_all(cfd, &rh, sizeof(rh)) != 0 || write_all(cfd, &resp, sizeof(resp)) != 0) return -1;
		return 0;
	}
	if (hdr.op == CAM3AD_OP_STEP_PD && hdr.payload_bytes == sizeof(cam3ad_step_pd_req_t)) {
		if (read_all(cfd, &req_buf->spd, sizeof(req_buf->spd)) != 0) return -1;
		cam3ad_step_pd_resp_t resp;
		cam3ad_handle_step_pd(st, &req_buf->spd, &resp);
		cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_STEP_PD, sizeof(resp) };
		if (write_all(cfd, &rh, sizeof(rh)) != 0 || write_all(cfd, &resp, sizeof(resp)) != 0) return -1;
		return 0;
	}
	if (hdr.op == CAM3AD_OP_SWREG && hdr.payload_bytes == sizeof(cam3ad_swreg_req_t)) {
		if (read_all(cfd, &req_buf->swreg, sizeof(req_buf->swreg)) != 0) return -1;
		cam3ad_swreg_resp_t resp;
		cam3ad_handle_swreg(st, &req_buf->swreg, &resp);
		cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_SWREG, sizeof(resp) };
		if (write_all(cfd, &rh, sizeof(rh)) != 0 || write_all(cfd, &resp, sizeof(resp)) != 0) return -1;
		return 0;
	}
	if (hdr.op == CAM3AD_OP_EVAL_ISP && hdr.payload_bytes == sizeof(cam3ad_eval_isp_req_t)) {
		if (read_all(cfd, &req_buf->eval_isp, sizeof(req_buf->eval_isp)) != 0) return -1;
		cam3ad_eval_isp_resp_t resp;
		cam3ad_handle_eval_isp(st, &req_buf->eval_isp, &resp);
		cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_EVAL_ISP, sizeof(resp) };
		if (write_all(cfd, &rh, sizeof(rh)) != 0 || write_all(cfd, &resp, sizeof(resp)) != 0) return -1;
		return 0;
	}
	if (hdr.op == CAM3AD_OP_RENDER_STILL && hdr.payload_bytes == sizeof(cam3ad_render_still_req_t)) {
		if (read_all(cfd, &req_buf->render_still, sizeof(req_buf->render_still)) != 0) return -1;
		cam3ad_render_still_resp_t resp;
		cam3ad_handle_render_still(st, &req_buf->render_still, &resp);
		cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_RENDER_STILL, sizeof(resp) };
		if (write_all(cfd, &rh, sizeof(rh)) != 0 || write_all(cfd, &resp, sizeof(resp)) != 0) return -1;
		return 0;
	}
	if (hdr.op == CAM3AD_OP_STILL_SHUTDOWN && hdr.payload_bytes == 0u) {
		cam3ad_still_shutdown_resp_t resp;
		cam3ad_handle_still_shutdown(st, &resp);
		cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_STILL_SHUTDOWN, sizeof(resp) };
		if (write_all(cfd, &rh, sizeof(rh)) != 0 || write_all(cfd, &resp, sizeof(resp)) != 0) return -1;
		return 0;
	}
	if (hdr.op == CAM3AD_OP_UDC_DEHAZE && hdr.payload_bytes == sizeof(cam3ad_udc_dehaze_req_t)) {
		if (read_all(cfd, &req_buf->udc_dehaze, sizeof(req_buf->udc_dehaze)) != 0) return -1;
		cam3ad_udc_dehaze_resp_t resp;
		cam3ad_handle_udc_dehaze(st, &req_buf->udc_dehaze, &resp);
		cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_UDC_DEHAZE, sizeof(resp) };
		if (write_all(cfd, &rh, sizeof(rh)) != 0 || write_all(cfd, &resp, sizeof(resp)) != 0) return -1;
		return 0;
	}
	if (hdr.op == CAM3AD_OP_RENDER_STILL_MF && hdr.payload_bytes == sizeof(cam3ad_m3_mf_req_t)) {
		if (read_all(cfd, &req_buf->m3_mf, sizeof(req_buf->m3_mf)) != 0) return -1;
		cam3ad_m3_mf_resp_t resp;
		cam3ad_handle_render_still_mf(st, &req_buf->m3_mf, &resp);
		cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_RENDER_STILL_MF, sizeof(resp) };
		if (write_all(cfd, &rh, sizeof(rh)) != 0 || write_all(cfd, &resp, sizeof(resp)) != 0) return -1;
		return 0;
	}
	if (hdr.op == CAM3AD_OP_M3_STATUS && hdr.payload_bytes == 0u) {
		cam3ad_m3_status_resp_t resp;
		cam3ad_handle_m3_status(st, &resp);
		cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_M3_STATUS, sizeof(resp) };
		if (write_all(cfd, &rh, sizeof(rh)) != 0 || write_all(cfd, &resp, sizeof(resp)) != 0) return -1;
		return 0;
	}
	if (hdr.op == CAM3AD_OP_UDC_STAGEB_RAW && hdr.payload_bytes == sizeof(cam3ad_udc_stageb_req_t)) {
		if (read_all(cfd, &req_buf->udc_stageb, sizeof(req_buf->udc_stageb)) != 0) return -1;
		cam3ad_udc_stageb_resp_t resp;
		cam3ad_handle_udc_stageb_raw(st, &req_buf->udc_stageb, &resp);
		cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_UDC_STAGEB_RAW, sizeof(resp) };
		if (write_all(cfd, &rh, sizeof(rh)) != 0 || write_all(cfd, &resp, sizeof(resp)) != 0) return -1;
		return 0;
	}
	return -1;
}

static const char *resolve_lib_dir(const char *arg_dir);

static int
cli_connect_readonly_sock(const char *sock_path, long timeout_ms)
{
	const char *sp = (sock_path != NULL && sock_path[0] != '\0') ? sock_path : CAM3AD_SOCK_PATH;
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) return -1;
	struct timeval tv;
	tv.tv_sec = timeout_ms / 1000L;
	tv.tv_usec = (suseconds_t)((timeout_ms % 1000L) * 1000L);
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strncpy(addr.sun_path, sp, sizeof(addr.sun_path) - 1);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static int
run_cli_ping(const char *sock_path)
{
	const char *sp = (sock_path != NULL && sock_path[0] != '\0') ? sock_path : CAM3AD_SOCK_PATH;
	int fd = cli_connect_readonly_sock(sp, 2000L);
	if (fd < 0) {
		fprintf(stderr, "cam3ad --ping: connect(%s) failed: %s\n", sp, strerror(errno));
		return 2;
	}
	cam3ad_msg_hdr_t req = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_PING, 0u };
	cam3ad_msg_hdr_t rh;
	cam3ad_ping_resp_t resp;
	if (write_all(fd, &req, sizeof(req)) != 0 ||
	    read_all(fd, &rh, sizeof(rh)) != 0 ||
	    rh.magic != CAM3AD_MAGIC || rh.payload_bytes != sizeof(resp) ||
	    read_all(fd, &resp, sizeof(resp)) != 0) {
		fprintf(stderr, "cam3ad --ping: RPC failed\n");
		close(fd);
		return 3;
	}
	close(fd);
	char line[384];
	if (cam3ad_m3_format_ping_line(resp.status, resp.libs_loaded, resp.awb_ready, resp.aec_ready,
	        resp.pdlib_ready, resp.sessions, resp.frames_3a, resp.frames_pd, line, sizeof(line)) > 0) {
		fputs(line, stdout);
	}
	fflush(stdout);
	return (resp.status == 0 && resp.libs_loaded == 1u) ? 0 : 4;
}

static int
run_cli_diag_json(const char *arg_dir, const char *sock_path)
{
	/* Strictly read-only: NEVER opens camera/spectra devs, SHM, or mutates state. */
	_Static_assert(sizeof(cam3ad_msg_hdr_t) == 16u, "cam3ad_msg_hdr_t must stay 16 B");
	_Static_assert(sizeof(cam3ad_ping_resp_t) == 40u, "cam3ad_ping_resp_t must stay 40 B");
	const char *lib_dir = resolve_lib_dir(arg_dir);
	const char *sp = (sock_path != NULL && sock_path[0] != '\0') ? sock_path : CAM3AD_SOCK_PATH;
	char jbuf[4096];
	if (cam3ad_m3_probe_diag_json(lib_dir, sp, jbuf, sizeof(jbuf)) < 0) {
		fprintf(stderr, "cam3ad --diag-json: format error\n");
		return 1;
	}
	fputs(jbuf, stdout);
	fflush(stdout);
	return 0;
}

static int
run_selftest(cam3ad_state_t *st)
{
	cam3ad_reset_req_t rr;
	cam3ad_reset_resp_t rresp;
	memset(&rr, 0, sizeof(rr));
	rr.sensor_id = 1u; rr.sensor_w = 4096u; rr.sensor_h = 3072u;
	rr.line_ns = 5333u; rr.frame_lines_min = 6250u; rr.frame_lines_max = 65534u; rr.margin = 16u;
	rr.gain_unity = 256u; rr.gain_max = 16320u; rr.fps_min = 10.0f; rr.fps_max = 30.0f;
	rr.init_exp_ns = 16665625ULL; rr.init_gain = 3.0f;
	cam3ad_handle_reset(st, &rr, &rresp);
	if (rresp.status != 0 || !rresp.awb_ready || !rresp.aec_ready || !rresp.pdlib_ready) {
		fprintf(stderr, "CAM3AD_SELFTEST_FAIL reset status=%d awb=%u aec=%u pd=%u\n",
		    rresp.status, rresp.awb_ready, rresp.aec_ready, rresp.pdlib_ready);
		return 1;
	}

	cam3ad_step_3a_req_t *s3a = calloc(1, sizeof(*s3a));
	if (s3a == NULL) return 2;
	cam3ad_step_3a_resp_t resp3a;
	s3a->cur_exp_ns = 20000000ULL; s3a->cur_gain = 4.0f; s3a->exposure_bias = 1.0f;
	s3a->flags = CAM3AD_F_RUN_AEC | CAM3AD_F_RUN_AWB | CAM3AD_F_HAS_BHIST;
	for (uint32_t i = 0; i < CAM3AD_BG_CELLS; i++) {
		/* Synthetic D65 indoor neutral grey (14-bit G~3200, R/G=0.45, B/G=0.49) */
		s3a->grid[i].gr_sum = 3200u * 1024u;
		s3a->grid[i].gb_sum = 3200u * 1024u;
		s3a->grid[i].r_sum  = 1440u * 1024u;
		s3a->grid[i].b_sum  = 1568u * 1024u;
		s3a->grid[i].valid_cnt = 1024u;
		s3a->grid[i].sat_cnt = 0u;
	}
	/* Synced BhistY for neutral grey: R10=90, G10=200, B10=98 -> Y10=(5*90+9*200+2*98+8)>>4 = 153 */
	s3a->bhist_y[153] = CAM3AD_BG_CELLS * 1024u;
	for (int k = 0; k < 5; k++) {
		s3a->frame_id = (uint64_t)(k + 1);
		cam3ad_handle_step_3a(st, s3a, &resp3a);
	}

	/* High-DR backlit synthetic scene: 90% dark interior (y10~38) + 10% bright window (y10=980..1023)
	 * with synced AWBBG + BhistY. Proves AECXCore ShortSatPrevSA triggers ADRC >= 1.20x! */
	cam3ad_handle_reset(st, &rr, &rresp);
	memset(s3a, 0, sizeof(*s3a));
	s3a->cur_exp_ns = 20000000ULL; s3a->cur_gain = 4.0f; s3a->exposure_bias = 1.0f;
	s3a->flags = CAM3AD_F_RUN_AEC | CAM3AD_F_RUN_AWB | CAM3AD_F_HAS_BHIST;
	const uint32_t dark_cells = (CAM3AD_BG_CELLS * 9u) / 10u; /* 2764 cells (90%) */
	const uint32_t hi_valid_end = dark_cells + (CAM3AD_BG_CELLS - dark_cells) / 2u; /* 5% bright valid, 5% sat */
	for (uint32_t i = 0; i < CAM3AD_BG_CELLS; i++) {
		if (i < dark_cells) {
			/* Dark interior: R10=32, G10=42, B10=34 -> Y10=(5*32+9*42+2*34+8)>>4 = 38 */
			s3a->grid[i].r_sum  = (32u << 4) * 1024u;
			s3a->grid[i].gr_sum = (42u << 4) * 1024u;
			s3a->grid[i].gb_sum = (42u << 4) * 1024u;
			s3a->grid[i].b_sum  = (34u << 4) * 1024u;
			s3a->grid[i].valid_cnt = 1024u;
			s3a->grid[i].sat_cnt = 0u;
			s3a->bhist_y[38] += 1024u;
		} else if (i < hi_valid_end) {
			/* Bright window near clip: Y10=980 */
			s3a->grid[i].r_sum  = (980u << 4) * 1024u;
			s3a->grid[i].gr_sum = (980u << 4) * 1024u;
			s3a->grid[i].gb_sum = (980u << 4) * 1024u;
			s3a->grid[i].b_sum  = (980u << 4) * 1024u;
			s3a->grid[i].valid_cnt = 1024u;
			s3a->grid[i].sat_cnt = 0u;
			s3a->bhist_y[980] += 1024u;
		} else {
			/* Saturated highlight: AWBBG excludes into sat_cnt, BhistY counts into bin 1023 */
			s3a->grid[i].valid_cnt = 0u;
			s3a->grid[i].sat_cnt = 1024u;
			s3a->bhist_y[1023] += 1024u;
		}
	}
	cam3ad_step_3a_resp_t resp_hdr;
	memset(&resp_hdr, 0, sizeof(resp_hdr));
	for (int k = 0; k < 20; k++) {
		s3a->frame_id = (uint64_t)(k + 1);
		cam3ad_handle_step_3a(st, s3a, &resp_hdr);
	}
	free(s3a);
	bool hdr_ok = (resp_hdr.aec_valid != 0u && resp_hdr.adrc_gain >= 1.20f);
	cam3ad_eval_isp_req_t nreq;
	cam3ad_eval_isp_resp_t nresp;
	memset(&nreq, 0, sizeof(nreq));
	memset(&nresp, 0, sizeof(nresp));
	nreq.frame_id = 1u;
	nreq.gain = resp3a.next_gain;
	nreq.drc_gain = resp_hdr.adrc_gain;
	nreq.img_w = 4096u;
	nreq.img_h = 3072u;
	cam3ad_handle_eval_isp(st, &nreq, &nresp);
	bool eval_isp_ok = (!st->hwliq.ready) || (nresp.status == 0 && nresp.cc141_ok != 0u);
	printf("%s aec(ok=%u lux=%.1f iso=%u et=%.2fms g=%.2fx adrc=%.2f) hdr(ok=%u lux=%.1f iso=%u adrc=%.2f db=%.2f) awb(ok=%u wb=%.3f/%.3f/%.3f cct=%uK st=%u) ccm(ok=%u hwliq=%d diag=%.3f/%.3f/%.3f) eval_isp(ok=%d mask=0x%02x ltm_v=%u us=%u) pd_ready=%u us=%u\n",
	    (resp3a.aec_valid && resp3a.awb_valid && resp3a.has_ccm && rresp.pdlib_ready && hdr_ok && eval_isp_ok)
	        ? "CAM3AD_SELFTEST_PASS" : "CAM3AD_SELFTEST_FAIL",
	    resp3a.aec_valid, resp3a.lux_index, resp3a.iso,
	    (double)resp3a.next_exp_ns * 1e-6, resp3a.next_gain, resp3a.adrc_gain,
	    resp_hdr.aec_valid, resp_hdr.lux_index, resp_hdr.iso, resp_hdr.adrc_gain, resp_hdr.ltm_dark_boost,
	    resp3a.awb_valid, resp3a.wb_r, resp3a.wb_g, resp3a.wb_b, resp3a.cct, resp3a.awb_state,
	    resp3a.has_ccm, (resp3a.reserved[0] > 0.5f) ? 1 : 0, resp3a.ccm[0], resp3a.ccm[4], resp3a.ccm[8],
	    eval_isp_ok ? 1 : 0, nresp.ok_mask, nresp.ltm203_luts_valid, nresp.proc_us,
	    rresp.pdlib_ready, resp3a.proc_us);
	return (resp3a.aec_valid && resp3a.awb_valid && resp3a.has_ccm && rresp.pdlib_ready && hdr_ok && eval_isp_ok) ? 0 : 2;
}

static const char *
resolve_lib_dir(const char *arg_dir)
{
	struct stat st;
	char probe[512];
	const char *cands[3] = { arg_dir, CAM3AD_DEFAULT_LIB_DIR, CAM3AD_FALLBACK_LIB_DIR };
	for (int i = 0; i < 3; i++) {
		if (cands[i] == NULL || cands[i][0] == '\0') continue;
		snprintf(probe, sizeof(probe), "%s/com.zte.tuned.zte_ov50e40_aston.bin", cands[i]);
		if (stat(probe, &st) == 0 && st.st_size > 100000) {
			return cands[i];
		}
	}
	return CAM3AD_DEFAULT_LIB_DIR;
}

static uint8_t
swreg_synth_px(int x, int y)
{
	/* Rich multi-frequency non-periodic synthetic texture for stock ORB/FAST/LK features */
	double fx = (double)x;
	double fy = (double)y;
	double v = 124.0
	    + 42.0 * sin(fx * 0.071 + fy * 0.031)
	    + 34.0 * cos(fx * 0.029 - fy * 0.083)
	    + 26.0 * sin((fx * fx + fy * fy) * 0.00018);
	if ((((x / 24) * 7 + (y / 24) * 13) & 3) == 0 && (x % 24) >= 4 && (x % 24) < 18 &&
	    (y % 24) >= 4 && (y % 24) < 18) {
		v += (((x + y) & 4) ? 28.0 : -28.0);
	}
	if (v < 8.0) v = 8.0;
	if (v > 247.0) v = 247.0;
	return (uint8_t)(v + 0.5);
}

static int
run_swreg_selftest(cam3ad_state_t *st, const char *lib_dir)
{
	int irc = cam3ad_swreg_init(&st->swreg, &st->elf, lib_dir, false);
	if (irc != 0 || !st->swreg.ready) {
		fprintf(stderr, "CAM3AD_SWREG_SELFTEST_FAIL init rc=%d (lib_dir=%s)\n", irc, lib_dir);
		return 1;
	}
	if (st->swreg.fn_print_version != NULL) {
		st->swreg.fn_print_version();
	}

	const uint32_t W = 512u, H = 384u;
	uint8_t *bufs[5] = { NULL, NULL, NULL, NULL, NULL };
	cam3ad_swreg_frame_t frames[5];
	memset(frames, 0, sizeof(frames));
	for (uint32_t i = 0u; i < 5u; i++) {
		bufs[i] = malloc((size_t)W * H);
		if (bufs[i] == NULL) {
			for (uint32_t j = 0u; j < i; j++) free(bufs[j]);
			return 2;
		}
		frames[i].data = bufs[i];
		frames[i].width = W;
		frames[i].height = H;
		frames[i].stride = W;
		frames[i].bit_depth = 8u;
		frames[i].is_16bit = 0u;
		frames[i].format = 0u;
	}

	/* Frame 2: crispest anchor; Frame 0: shifted (+6,-4); Frame 1: shifted (-5,+7);
	 * Frame 3: flat low-contrast (match fail); Frame 4: huge +180px whip-pan (rejected). */
	for (uint32_t y = 0u; y < H; y++) {
		for (uint32_t x = 0u; x < W; x++) {
			uint8_t base = swreg_synth_px((int)x, (int)y);
			bufs[2][(size_t)y * W + x] = base;
			/* Slightly lower contrast on frames 0/1 so frame 2 deterministically wins anchor */
			uint8_t s0 = swreg_synth_px((int)x - 6, (int)y + 4);
			uint8_t s1 = swreg_synth_px((int)x + 5, (int)y - 7);
			bufs[0][(size_t)y * W + x] = (uint8_t)(128 + ((int)s0 - 128) * 7 / 8);
			bufs[1][(size_t)y * W + x] = (uint8_t)(128 + ((int)s1 - 128) * 7 / 8);
			bufs[3][(size_t)y * W + x] = 128u;
			bufs[4][(size_t)y * W + x] = swreg_synth_px((int)x - 180, (int)y + 110);
		}
	}

	cam3ad_swreg_policy_t pol;
	cam3ad_swreg_policy_default(&pol);
	cam3ad_swreg_burst_res_t br;
	uint64_t t0 = mono_us();
	int brc = cam3ad_swreg_align_burst(&st->swreg, frames, 5u, 4096u, 3072u, &pol, &br);
	uint64_t us = mono_us() - t0;

	for (uint32_t i = 0u; i < 5u; i++) free(bufs[i]);

	bool ok = (brc == 0 && br.anchor_index == 2u && br.frames[2].is_anchor &&
	    br.frames[0].accepted && br.frames[1].accepted &&
	    !br.frames[3].accepted && !br.frames[4].accepted);
	printf("%s anchor=%u acc=%u rej=%u f0(ok=%d conf=%d tx=%.1f ty=%.1f disp=%.1f) f1(ok=%d conf=%d tx=%.1f ty=%.1f) f3(rej=%#x) f4(rej=%#x) us=%llu\n",
	    ok ? "CAM3AD_SWREG_SELFTEST_PASS" : "CAM3AD_SWREG_SELFTEST_FAIL",
	    br.anchor_index, br.accepted_count, br.rejected_count,
	    br.frames[0].accepted ? 1 : 0, br.frames[0].confidence,
	    br.frames[0].h_full[2], br.frames[0].h_full[5], br.frames[0].max_corner_disp_px,
	    br.frames[1].accepted ? 1 : 0, br.frames[1].confidence,
	    br.frames[1].h_full[2], br.frames[1].h_full[5],
	    br.frames[3].reject_flags, br.frames[4].reject_flags,
	    (unsigned long long)us);
	return ok ? 0 : 3;
}

/* ---- Native Stock ISP End-to-End Self-Test (--native-isp-selftest) ---- */
#define NISP_SPG3_MAGIC               0x33475053u /* "SPG3" */
#define NISP_SPG3_VERSION             3u
#define NISP_SPG3_MAX_STAGES          4u
#define NISP_SPG3_MAX_BUFS            48u
#define NISP_SPG3_ROLE_IO_RAW_IN      3u
#define NISP_SPG3_ROLE_IO_NV12_OUT    8u
#define NISP_SPG3_RAW_FMT_MIPI_RAW10  1u
#define NISP_SPG3_DYN_IPE_CCM_6REGS   11u
#define NISP_SPG3_DEFAULT_PATH        "/redwood/fw/spectra_golden_p3.bin"

typedef struct {
	uint32_t magic, version, num_stages, num_bufs, num_chunks, num_relocs;
	uint32_t num_presets, num_deltas, num_dyn_patches, raw_format;
	uint32_t raw_width, raw_height, raw_stride, nv12_stride, nv12_uv_offset;
	uint32_t stages_off, bufs_off, chunks_off, relocs_off, presets_off;
	uint32_t deltas_off, dyn_patches_off, data_off, total_size;
} nisp_spg3_hdr_t;

typedef struct {
	uint32_t core_id, handle_type, config_io_buf_id, config_io_size;
	uint32_t frame_cmd_buf_id, frame_cmd_offset, first_reloc, num_relocs;
} nisp_spg3_stage_t;

typedef struct {
	uint32_t buf_id, role, region, alloc_size, num_chunks, first_chunk, orig_hdl, pad;
} nisp_spg3_buf_t;

typedef struct {
	uint32_t dst_offset, length, file_offset, pad;
} nisp_spg3_chunk_t;

typedef struct {
	uint32_t dst_buf_id, dst_offset, src_buf_id, src_offset, shift8, pad;
} nisp_spg3_reloc_t;

typedef struct {
	uint32_t kind, buf_id, offset, base_val;
} nisp_spg3_dyn_t;

_Static_assert(sizeof(nisp_spg3_hdr_t)   == 96u, "nisp_spg3_hdr_t ABI");
_Static_assert(sizeof(nisp_spg3_stage_t) == 32u, "nisp_spg3_stage_t ABI");
_Static_assert(sizeof(nisp_spg3_buf_t)   == 32u, "nisp_spg3_buf_t ABI");
_Static_assert(sizeof(nisp_spg3_chunk_t) == 16u, "nisp_spg3_chunk_t ABI");
_Static_assert(sizeof(nisp_spg3_reloc_t) == 24u, "nisp_spg3_reloc_t ABI");
_Static_assert(sizeof(nisp_spg3_dyn_t)   == 16u, "nisp_spg3_dyn_t ABI");

static uint32_t
nisp_encode_s12_q7(float v)
{
	if (!isfinite(v)) v = 0.0f;
	long q = lrintf(v * 128.0f);
	if (q < -2048L) q = -2048L;
	if (q > 2047L) q = 2047L;
	return (uint32_t)(q & 0xFFFL);
}

static void
nisp_encode_ccm_q7(const float ccm9[9], uint32_t out_regs[6])
{
	/* IPE680 CC13 hardware layout (0x15768..0x1577c), bit-exact to Stock Android 15 */
	out_regs[0] = (nisp_encode_s12_q7(ccm9[7]) << 16) | nisp_encode_s12_q7(ccm9[4]);
	out_regs[1] =  nisp_encode_s12_q7(ccm9[1]);
	out_regs[2] = (nisp_encode_s12_q7(ccm9[8]) << 16) | nisp_encode_s12_q7(ccm9[5]);
	out_regs[3] =  nisp_encode_s12_q7(ccm9[2]);
	out_regs[4] = (nisp_encode_s12_q7(ccm9[6]) << 16) | nisp_encode_s12_q7(ccm9[3]);
	out_regs[5] =  nisp_encode_s12_q7(ccm9[0]);
}

static bool
nisp_range_ok(size_t total, uint64_t off, uint64_t cnt, uint64_t elem_sz)
{
	if (off > (uint64_t)total) return false;
	if (cnt > 0u && elem_sz > ((uint64_t)total - off) / cnt) return false;
	return true;
}

typedef struct {
	bool     attempted;
	bool     ok;
	uint32_t stages_ok;
	uint32_t ccm_patches;
	uint32_t ofe_us;
	uint32_t ipe_us;
	uint32_t err_or;
	uint32_t fsr_or;
	uint32_t pfault_or;
	uint32_t y_mean;
	uint32_t y_span;
	uint32_t uv_nonzero;
} nisp_spg3_hw_res_t;

static int
nisp_run_spg3_hw(cam3ad_spectra_exec_ctx_t *exec, const float live_ccm[9], nisp_spg3_hw_res_t *res)
{
	memset(res, 0, sizeof(*res));
	const char *path = getenv("REDWOOD_SPECTRA_SPG3");
	if (path == NULL || path[0] == '\0') {
		path = NISP_SPG3_DEFAULT_PATH;
	}
	FILE *fp = fopen(path, "rb");
	if (fp == NULL) {
		return 0; /* SPG3 not present -> caller keeps Phase B DMA-roundtrip PASS */
	}
	res->attempted = true;
	if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
	long fsz = ftell(fp);
	if (fsz < (long)sizeof(nisp_spg3_hdr_t) || fsz > 16L * 1024L * 1024L) {
		fclose(fp);
		return -2;
	}
	rewind(fp);
	uint8_t *blob = malloc((size_t)fsz);
	if (blob == NULL) { fclose(fp); return -3; }
	if (fread(blob, 1, (size_t)fsz, fp) != (size_t)fsz) {
		free(blob);
		fclose(fp);
		return -4;
	}
	fclose(fp);

	const nisp_spg3_hdr_t *h = (const nisp_spg3_hdr_t *)blob;
	if (h->magic != NISP_SPG3_MAGIC || h->version != NISP_SPG3_VERSION ||
	    h->total_size > (size_t)fsz || h->num_stages == 0u || h->num_stages > NISP_SPG3_MAX_STAGES ||
	    h->num_bufs == 0u || h->num_bufs > NISP_SPG3_MAX_BUFS ||
	    h->raw_width == 0u || h->raw_height == 0u || h->raw_stride == 0u || h->nv12_stride == 0u ||
	    !nisp_range_ok(h->total_size, h->stages_off, h->num_stages, sizeof(nisp_spg3_stage_t)) ||
	    !nisp_range_ok(h->total_size, h->bufs_off, h->num_bufs, sizeof(nisp_spg3_buf_t)) ||
	    !nisp_range_ok(h->total_size, h->chunks_off, h->num_chunks, sizeof(nisp_spg3_chunk_t)) ||
	    !nisp_range_ok(h->total_size, h->relocs_off, h->num_relocs, sizeof(nisp_spg3_reloc_t)) ||
	    !nisp_range_ok(h->total_size, h->dyn_patches_off, h->num_dyn_patches, sizeof(nisp_spg3_dyn_t))) {
		free(blob);
		return -5;
	}

	const nisp_spg3_stage_t *stages = (const nisp_spg3_stage_t *)(blob + h->stages_off);
	const nisp_spg3_buf_t   *bufs   = (const nisp_spg3_buf_t *)(blob + h->bufs_off);
	const nisp_spg3_chunk_t *chunks = (const nisp_spg3_chunk_t *)(blob + h->chunks_off);
	const nisp_spg3_reloc_t *relocs = (const nisp_spg3_reloc_t *)(blob + h->relocs_off);
	const nisp_spg3_dyn_t   *dyns   = (const nisp_spg3_dyn_t *)(blob + h->dyn_patches_off);

	uint32_t k_bid[NISP_SPG3_MAX_BUFS] = { 0 };
	uint32_t k_iova[NISP_SPG3_MAX_BUFS] = { 0 };
	int raw_in_idx = -1, nv12_out_idx = -1;

	/* 1. Allocate all real 64 KiB-aligned SMMU buffers via cam3ad_spectra_exec */
	for (uint32_t i = 0u; i < h->num_bufs; i++) {
		if (bufs[i].buf_id != i || bufs[i].region >= 3u || bufs[i].alloc_size == 0u ||
		    (uint64_t)bufs[i].first_chunk + bufs[i].num_chunks > h->num_chunks) {
			free(blob);
			return -6;
		}
		cam3ad_spectra_buf_slot_t slot;
		if (cam3ad_spectra_exec_alloc_buf(exec, bufs[i].region, bufs[i].alloc_size,
		    0u, true, "nisp_spg3", &slot) != CAM3AD_SPECTRA_OK) {
			free(blob);
			return -7;
		}
		k_bid[i] = slot.buf_id;
		k_iova[i] = slot.iova;
		if (bufs[i].role == NISP_SPG3_ROLE_IO_RAW_IN) raw_in_idx = (int)i;
		else if (bufs[i].role == NISP_SPG3_ROLE_IO_NV12_OUT) nv12_out_idx = (int)i;
	}
	if (raw_in_idx < 0 || nv12_out_idx < 0) {
		free(blob);
		return -8;
	}

	/* 2. Upload all static HFI/CDM/DMI chunks */
	for (uint32_t i = 0u; i < h->num_bufs; i++) {
		for (uint32_t c = 0u; c < bufs[i].num_chunks; c++) {
			const nisp_spg3_chunk_t *ch = &chunks[bufs[i].first_chunk + c];
			if ((uint64_t)ch->file_offset + ch->length > h->total_size ||
			    (uint64_t)ch->dst_offset + ch->length > bufs[i].alloc_size) {
				free(blob);
				return -9;
			}
			if (cam3ad_spectra_exec_buf_write(exec, k_bid[i], ch->dst_offset,
			    blob + ch->file_offset, ch->length) != CAM3AD_SPECTRA_OK) {
				free(blob);
				return -10;
			}
		}
	}

	/* 3. Apply all SMMU IOVA relocations */
	for (uint32_t r = 0u; r < h->num_relocs; r++) {
		const nisp_spg3_reloc_t *rl = &relocs[r];
		if (rl->dst_buf_id >= h->num_bufs || rl->src_buf_id >= h->num_bufs ||
		    (uint64_t)rl->dst_offset + 4ULL > bufs[rl->dst_buf_id].alloc_size) {
			free(blob);
			return -11;
		}
		uint64_t addr = (uint64_t)k_iova[rl->src_buf_id] + (uint64_t)rl->src_offset;
		uint32_t val = rl->shift8 ? (uint32_t)(addr >> 8) : (uint32_t)addr;
		if (cam3ad_spectra_exec_buf_write(exec, k_bid[rl->dst_buf_id], rl->dst_offset,
		    &val, sizeof(val)) != CAM3AD_SPECTRA_OK) {
			free(blob);
			return -12;
		}
	}

	/* 4. Patch live Stock libhwliqinterface2.so (cc141) 3x3 CCM into IPE680 HW registers! */
	uint32_t ccm_regs[6];
	nisp_encode_ccm_q7(live_ccm, ccm_regs);
	for (uint32_t d = 0u; d < h->num_dyn_patches; d++) {
		if (dyns[d].kind == NISP_SPG3_DYN_IPE_CCM_6REGS &&
		    dyns[d].buf_id < h->num_bufs &&
		    (uint64_t)dyns[d].offset + sizeof(ccm_regs) <= bufs[dyns[d].buf_id].alloc_size) {
			if (cam3ad_spectra_exec_buf_write(exec, k_bid[dyns[d].buf_id], dyns[d].offset,
			    ccm_regs, (uint32_t)sizeof(ccm_regs)) != CAM3AD_SPECTRA_OK) {
				free(blob);
				return -13;
			}
			res->ccm_patches++;
		}
	}

	/* 5. Synthesize non-uniform Bayer gradient RAW frame directly into SMMU IO_RAW_IN (chunked low-RAM) */
	const uint32_t strip_rows = 64u;
	const uint32_t strip_bytes = strip_rows * h->raw_stride;
	uint8_t *raw_strip = calloc(1, strip_bytes);
	if (raw_strip == NULL) { free(blob); return -14; }
	for (uint32_t y0 = 0u; y0 < h->raw_height; y0 += strip_rows) {
		uint32_t rows = (h->raw_height - y0 < strip_rows) ? (h->raw_height - y0) : strip_rows;
		for (uint32_t ry = 0u; ry < rows; ry++) {
			uint32_t y = y0 + ry;
			uint8_t *dst = raw_strip + (size_t)ry * h->raw_stride;
			if (h->raw_format == NISP_SPG3_RAW_FMT_MIPI_RAW10) {
				for (uint32_t x = 0u; x + 3u < h->raw_width; x += 4u) {
					uint16_t p0 = (uint16_t)(160u + ((x * 520u) / h->raw_width) + ((y * 220u) / h->raw_height));
					uint16_t p1 = (uint16_t)(p0 + 40u);
					uint16_t p2 = (uint16_t)(p0 + 12u);
					uint16_t p3 = (uint16_t)(p0 + 52u);
					if (p0 > 960u) p0 = 960u;
					if (p1 > 960u) p1 = 960u;
					if (p2 > 960u) p2 = 960u;
					if (p3 > 960u) p3 = 960u;
					dst[0] = (uint8_t)(p0 >> 2);
					dst[1] = (uint8_t)(p1 >> 2);
					dst[2] = (uint8_t)(p2 >> 2);
					dst[3] = (uint8_t)(p3 >> 2);
					dst[4] = (uint8_t)((p0 & 3u) | ((p1 & 3u) << 2) | ((p2 & 3u) << 4) | ((p3 & 3u) << 6));
					dst += 5;
				}
			} else {
				for (uint32_t x = 0u; x < h->raw_width; x++) {
					uint16_t v14 = (uint16_t)((160u + ((x * 520u) / h->raw_width) + ((y * 220u) / h->raw_height)) << 4);
					dst[x * 2u + 0u] = (uint8_t)(v14 & 0xffu);
					dst[x * 2u + 1u] = (uint8_t)(v14 >> 8);
				}
			}
		}
		if (cam3ad_spectra_exec_buf_write(exec, k_bid[raw_in_idx], y0 * h->raw_stride,
		    raw_strip, rows * h->raw_stride) != CAM3AD_SPECTRA_OK) {
			free(raw_strip);
			free(blob);
			return -15;
		}
	}
	free(raw_strip);

	/* 6. Execute CONFIG_IO + FRAME_PROCESS on icp1 (OFE) -> icp0 (IPE680) via /dev/redwood-spectra */
	for (uint32_t s = 0u; s < h->num_stages; s++) {
		const nisp_spg3_stage_t *stg = &stages[s];
		if (stg->core_id >= SPECTRA_CORE_COUNT ||
		    stg->config_io_buf_id >= h->num_bufs ||
		    stg->frame_cmd_buf_id >= h->num_bufs) {
			free(blob);
			return -16;
		}
		if (cam3ad_spectra_exec_ensure_handle(exec, stg->core_id, stg->handle_type) != CAM3AD_SPECTRA_OK) {
			free(blob);
			return -17;
		}
		uint32_t fw_hdl = exec->fw_handle[stg->core_id];

		struct spectra_config_io_req cio;
		memset(&cio, 0, sizeof(cio));
		cio.core_id = stg->core_id;
		cio.fw_handle = fw_hdl;
		cio.config_iova = k_iova[stg->config_io_buf_id];
		cio.config_size = stg->config_io_size;
		cio.flags = (stg->config_io_size > 0u) ? SPECTRA_CFGIO_FLAG_WRAP_MEM_MAP : 0u;
		cio.timeout_ms = CAM3AD_SPECTRA_EXEC_DEFAULT_CFG_MS;
		if (exec->io.ioctl_fn(exec->io.user_ctx, exec->fd, SPECTRA_IOC_CONFIG_IO, &cio) != 0 ||
		    cio.err_type != 0u || (cio.smmu_fsr & CAM3AD_SPECTRA_EXEC_SMMU_FAULT_MASK) != 0u) {
			res->err_or |= cio.err_type;
			res->fsr_or |= cio.smmu_fsr;
			free(blob);
			return -18;
		}

		struct spectra_frame_req fr;
		memset(&fr, 0, sizeof(fr));
		fr.core_id = stg->core_id;
		fr.fw_handle = fw_hdl;
		fr.indirect_iova = k_iova[stg->frame_cmd_buf_id] + stg->frame_cmd_offset;
		fr.timeout_ms = CAM3AD_SPECTRA_EXEC_DEFAULT_FRM_MS;
		fr.request_id = (uint64_t)s + 1ULL;
		if (exec->io.ioctl_fn(exec->io.user_ctx, exec->fd, SPECTRA_IOC_FRAME_PROCESS, &fr) != 0 ||
		    fr.err_type != 0u || (fr.smmu_fsr & CAM3AD_SPECTRA_EXEC_SMMU_FAULT_MASK) != 0u ||
		    fr.pfault_info != 0u) {
			res->err_or |= fr.err_type;
			res->fsr_or |= fr.smmu_fsr;
			res->pfault_or |= fr.pfault_info;
			free(blob);
			return -19;
		}
		if (stg->core_id == SPECTRA_CORE_ICP1) res->ofe_us = fr.rtt_us;
		else res->ipe_us = fr.rtt_us;
		res->stages_ok++;
	}

	/* 7. Read back center Y + UV slices of NV12 output and assert real non-zero Titan 980 pixels! */
	uint32_t y_sample_rows = (h->raw_height >= 64u) ? 64u : h->raw_height;
	uint32_t y_off = (h->raw_height / 2u) * h->nv12_stride;
	uint32_t y_bytes = y_sample_rows * h->nv12_stride;
	uint32_t uv_sample_rows = (h->raw_height >= 64u) ? 32u : (h->raw_height / 2u);
	uint32_t uv_off = h->nv12_uv_offset + (h->raw_height / 4u) * h->nv12_stride;
	uint32_t uv_bytes = uv_sample_rows * h->nv12_stride;
	uint8_t *y_buf = malloc(y_bytes);
	uint8_t *uv_buf = malloc(uv_bytes);
	if (y_buf == NULL || uv_buf == NULL) {
		free(y_buf); free(uv_buf); free(blob);
		return -20;
	}
	int rry = cam3ad_spectra_exec_buf_read(exec, k_bid[nv12_out_idx], y_off, y_buf, y_bytes);
	int rruv = cam3ad_spectra_exec_buf_read(exec, k_bid[nv12_out_idx], uv_off, uv_buf, uv_bytes);
	if (rry == CAM3AD_SPECTRA_OK && rruv == CAM3AD_SPECTRA_OK) {
		uint64_t y_sum = 0ULL;
		uint32_t y_min = 255u, y_max = 0u, y_cnt = 0u;
		for (uint32_t ry = 0u; ry < y_sample_rows; ry++) {
			const uint8_t *row = y_buf + (size_t)ry * h->nv12_stride;
			for (uint32_t x = 0u; x < h->raw_width; x += 4u) {
				uint8_t v = row[x];
				y_sum += v;
				if (v < y_min) y_min = v;
				if (v > y_max) y_max = v;
				y_cnt++;
			}
		}
		uint32_t uv_nz = 0u;
		for (uint32_t ry = 0u; ry < uv_sample_rows; ry++) {
			const uint8_t *row = uv_buf + (size_t)ry * h->nv12_stride;
			for (uint32_t x = 0u; x < h->raw_width; x += 4u) {
				if (row[x] != 0u) uv_nz++;
			}
		}
		res->y_mean = (y_cnt > 0u) ? (uint32_t)(y_sum / y_cnt) : 0u;
		res->y_span = (y_max >= y_min) ? (y_max - y_min) : 0u;
		res->uv_nonzero = uv_nz;
		res->ok = (res->stages_ok == h->num_stages && res->y_mean > 0u && res->uv_nonzero > 0u);
	}
	free(y_buf);
	free(uv_buf);
	free(blob);
	return res->ok ? 0 : -21;
}

static int
run_native_isp_selftest(cam3ad_state_t *st, const char *lib_dir)
{
	if (st == NULL || !st->hwliq.ready || st->csl_shim == NULL) {
		fprintf(stderr, "CAM3AD_NATIVE_ISP_SELFTEST_FAIL prereq(hwliq=%d csl=%p)\n",
		    (st != NULL && st->hwliq.ready) ? 1 : 0, (void *)(st ? st->csl_shim : NULL));
		return 1;
	}

	/* ---- Phase A: Full Native Stock Compilation (HWLIQ -> OFE HWL -> IPE680 HWL -> CSL -> CDM Audit) ---- */
	int rc_ofe_init = cam3ad_ofehwl_init(&st->ofehwl, &st->elf, lib_dir, &st->csl_ops);
	int rc_ipe_init = cam3ad_ipehwl_init(&st->ipehwl, &st->elf, &st->hwliq, st->csl_shim, NULL);
	if (rc_ofe_init != 0 || rc_ipe_init != 0) {
		fprintf(stderr, "CAM3AD_NATIVE_ISP_SELFTEST_FAIL hwl_init(ofe=%d ipe=%d)\n",
		    rc_ofe_init, rc_ipe_init);
		cam3ad_ipehwl_destroy(&st->ipehwl);
		cam3ad_ofehwl_destroy(&st->ofehwl);
		return 2;
	}

	const cam3ad_hwliq_eval_in_t scene = {
		.lux_index = 347.1f, .gain = 2.5f, .drc_gain = 1.25f, .cct = 5000.0f,
		.led_sensitivity = 0.0f, .total_scale_ratio = 1.0f, .led_idx = 0u,
		.img_w = 4096u, .img_h = 3072u, .flash_on = false,
	};
	cam3ad_hwliq_eval_out_t iq_out;
	int iq_ok_cnt = cam3ad_hwliq_eval(&st->hwliq, &scene, &iq_out);
	if (!iq_out.cc141_ok || !iq_out.swtmc201_ok) {
		fprintf(stderr, "CAM3AD_NATIVE_ISP_SELFTEST_FAIL hwliq_eval(ok=%d/7 cc141=%d swtmc201=%d)\n",
		    iq_ok_cnt, iq_out.cc141_ok ? 1 : 0, iq_out.swtmc201_ok ? 1 : 0);
		cam3ad_ipehwl_destroy(&st->ipehwl);
		cam3ad_ofehwl_destroy(&st->ofehwl);
		return 3;
	}

	cam3ad_ofehwl_frame_out_t ofe_out;
	memset(&ofe_out, 0, sizeof(ofe_out));
	int rc_ofe = cam3ad_ofehwl_compile_frame(&st->ofehwl, &st->hwliq, &scene, &ofe_out);

	cam3ad_ipe_config_io_req_t ipe_cfg;
	cam3ad_ipe_config_io_out_t ipe_cfg_out;
	memset(&ipe_cfg, 0, sizeof(ipe_cfg));
	ipe_cfg.mode = CAM3AD_IPE_MODE_1F_STILL;
	ipe_cfg.width = 4096u;
	ipe_cfg.height = 3072u;
	ipe_cfg.in_format = 0x03u;
	ipe_cfg.out_format = 0x03u;
	ipe_cfg.num_passes = 1u;
	ipe_cfg.ai_camera_mode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
	int rc_ipe_cfg = cam3ad_ipehwl_config_io(&st->ipehwl, &ipe_cfg, &ipe_cfg_out);

	cam3ad_ipe_frame_req_t ipe_req;
	cam3ad_ipe_frame_out_t ipe_out;
	memset(&ipe_req, 0, sizeof(ipe_req));
	ipe_req.request_id = 1541ULL;
	ipe_req.mode = CAM3AD_IPE_MODE_1F_STILL;
	ipe_req.frame_idx = 0u;
	ipe_req.total_frames = 1u;
	ipe_req.ai_camera_mode = CAM3AD_IPE_AI_CAMERA_MODE_OFF;
	ipe_req.scene = scene;
	int rc_ipe = cam3ad_ipehwl_compile_frame(&st->ipehwl, &st->hwliq, &ipe_req, &ipe_out);

	if (rc_ofe != 0 || !ofe_out.ok || rc_ipe_cfg != 0 || !ipe_cfg_out.ok || rc_ipe != 0 || !ipe_out.ok) {
		fprintf(stderr, "CAM3AD_NATIVE_ISP_SELFTEST_FAIL compile(ofe=%d/%d ipe_cfg=%d/%d ipe=%d/%d)\n",
		    rc_ofe, ofe_out.ok ? 1 : 0, rc_ipe_cfg, ipe_cfg_out.ok ? 1 : 0, rc_ipe, ipe_out.ok ? 1 : 0);
		cam3ad_ipehwl_destroy(&st->ipehwl);
		cam3ad_ofehwl_destroy(&st->ofehwl);
		return 4;
	}

	/* Audit every CSL-captured CDM stream with cam3ad_spectra_exec_validate_cdm() */
	uint32_t cap_n = cam3ad_csl_shim_capture_count(st->csl_shim);
	uint32_t valid_ofe_cdms = 0u, valid_ipe_cdms = 0u, invalid_cdms = 0u;
	uint32_t total_cdm_bytes = 0u, total_dmi_cmds = 0u;
	const uint8_t *sample_ofe_cdm = NULL; uint32_t sample_ofe_len = 0u;
	const uint8_t *sample_ipe_cdm = NULL; uint32_t sample_ipe_len = 0u;

	for (uint32_t i = 0u; i < cap_n; i++) {
		const cam3ad_csl_shim_pkt_t *pkt = cam3ad_csl_shim_get_capture(st->csl_shim, i);
		if (pkt == NULL || pkt->cmds == NULL) continue;
		for (uint32_t c = 0u; c < pkt->num_cmds; c++) {
			if (pkt->cmds[c].data_copy == NULL || pkt->cmds[c].length == 0u) continue;
			if (pkt->spectra.is_config_io) continue;
			cam3ad_spectra_cdm_audit_t aud;
			if (cam3ad_spectra_exec_validate_cdm(pkt->cmds[c].data_copy, pkt->cmds[c].length, &aud)) {
				total_cdm_bytes += aud.total_bytes;
				total_dmi_cmds += aud.dmi_cmds;
				if (pkt->spectra.core_id == SPECTRA_CORE_ICP1) {
					valid_ofe_cdms++;
					sample_ofe_cdm = pkt->cmds[c].data_copy;
					sample_ofe_len = pkt->cmds[c].length;
				} else {
					valid_ipe_cdms++;
					sample_ipe_cdm = pkt->cmds[c].data_copy;
					sample_ipe_len = pkt->cmds[c].length;
				}
			} else {
				invalid_cdms++;
			}
		}
	}
	if (valid_ofe_cdms == 0u || valid_ipe_cdms == 0u || invalid_cdms != 0u) {
		fprintf(stderr, "CAM3AD_NATIVE_ISP_SELFTEST_FAIL cdm_audit(ofe=%u ipe=%u bad=%u cap=%u)\n",
		    valid_ofe_cdms, valid_ipe_cdms, invalid_cdms, cap_n);
		cam3ad_ipehwl_destroy(&st->ipehwl);
		cam3ad_ofehwl_destroy(&st->ofehwl);
		return 5;
	}

	/* ---- Phase B: Real /dev/redwood-spectra Dual-ICP Hardware Execution via cam3ad_spectra_exec ---- */
	cam3ad_spectra_exec_ctx_t exec;
	int rc_open = cam3ad_spectra_exec_init(&exec, NULL, NULL);
	if (rc_open != CAM3AD_SPECTRA_OK) {
		printf("CAM3AD_NATIVE_ISP_SELFTEST_PASS phase_a=ok(iq=%d/7 ofe_cdm=%uB ipe_cdm=%uB valid=%u/%u dmi=%u) "
		    "phase_b=skipped_no_dev(rc=%d errno=%d)\n",
		    iq_ok_cnt, ofe_out.cdm_bytes, ipe_out.cdm_bytes,
		    valid_ofe_cdms, valid_ipe_cdms, total_dmi_cmds, rc_open, errno);
		fflush(stdout);
		cam3ad_ipehwl_destroy(&st->ipehwl);
		cam3ad_ofehwl_destroy(&st->ofehwl);
		return 0;
	}

	struct spectra_device_info dinfo;
	memset(&dinfo, 0, sizeof(dinfo));
	if (cam3ad_spectra_exec_get_info(&exec, &dinfo) == CAM3AD_SPECTRA_OK &&
	    (dinfo.active_handles[0] > 0u || dinfo.active_handles[1] > 0u)) {
		exec.shutdown_on_destroy = false;
		cam3ad_spectra_exec_destroy(&exec);
		printf("CAM3AD_NATIVE_ISP_SELFTEST_PASS phase_a=ok(iq=%d/7 ofe_cdm=%uB ipe_cdm=%uB valid=%u/%u dmi=%u) "
		    "phase_b=skipped_busy(handles=%u/%u)\n",
		    iq_ok_cnt, ofe_out.cdm_bytes, ipe_out.cdm_bytes,
		    valid_ofe_cdms, valid_ipe_cdms, total_dmi_cmds,
		    dinfo.active_handles[0], dinfo.active_handles[1]);
		fflush(stdout);
		cam3ad_ipehwl_destroy(&st->ipehwl);
		cam3ad_ofehwl_destroy(&st->ofehwl);
		return 0;
	}

	exec.shutdown_on_destroy = true;
	int rc_hw = 0;
	uint32_t rtt0 = 0u, rtt1 = 0u;
	bool dma_ok = false;
	nisp_spg3_hw_res_t spg3_res;
	memset(&spg3_res, 0, sizeof(spg3_res));

	if (cam3ad_spectra_exec_boot(&exec, SPECTRA_CORE_MASK_ALL) != CAM3AD_SPECTRA_OK) {
		rc_hw = -101;
	} else if (cam3ad_spectra_exec_ping(&exec, SPECTRA_CORE_ICP0, 0x1540ULL, &rtt0) != CAM3AD_SPECTRA_OK ||
	           cam3ad_spectra_exec_ping(&exec, SPECTRA_CORE_ICP1, 0x1541ULL, &rtt1) != CAM3AD_SPECTRA_OK) {
		rc_hw = -102;
	} else {
		/* Verify real 64 KiB-aligned SMMU DMA staging & readback of Stock-compiled OFE & IPE680 CDM streams */
		cam3ad_spectra_buf_slot_t b_ofe, b_ipe;
		if (cam3ad_spectra_exec_alloc_buf(&exec, SPECTRA_BUF_REGION_ICP1_SHARED,
		        sample_ofe_len < 4096u ? 4096u : sample_ofe_len, 0u, false, "nisp_ofe_cdm", &b_ofe) == CAM3AD_SPECTRA_OK &&
		    cam3ad_spectra_exec_alloc_buf(&exec, SPECTRA_BUF_REGION_ICP0_SHARED,
		        sample_ipe_len < 4096u ? 4096u : sample_ipe_len, 0u, false, "nisp_ipe_cdm", &b_ipe) == CAM3AD_SPECTRA_OK) {
			uint8_t *rb_ofe = malloc(sample_ofe_len);
			uint8_t *rb_ipe = malloc(sample_ipe_len);
			if (rb_ofe != NULL && rb_ipe != NULL &&
			    cam3ad_spectra_exec_buf_write(&exec, b_ofe.buf_id, 0u, sample_ofe_cdm, sample_ofe_len) == CAM3AD_SPECTRA_OK &&
			    cam3ad_spectra_exec_buf_write(&exec, b_ipe.buf_id, 0u, sample_ipe_cdm, sample_ipe_len) == CAM3AD_SPECTRA_OK &&
			    cam3ad_spectra_exec_buf_read(&exec, b_ofe.buf_id, 0u, rb_ofe, sample_ofe_len) == CAM3AD_SPECTRA_OK &&
			    cam3ad_spectra_exec_buf_read(&exec, b_ipe.buf_id, 0u, rb_ipe, sample_ipe_len) == CAM3AD_SPECTRA_OK &&
			    memcmp(rb_ofe, sample_ofe_cdm, sample_ofe_len) == 0 &&
			    memcmp(rb_ipe, sample_ipe_cdm, sample_ipe_len) == 0) {
				dma_ok = true;
			}
			free(rb_ofe);
			free(rb_ipe);
			(void)cam3ad_spectra_exec_free_buf(&exec, b_ofe.buf_id);
			(void)cam3ad_spectra_exec_free_buf(&exec, b_ipe.buf_id);
		}
		if (!dma_ok) {
			rc_hw = -103;
		} else {
			int s3_rc = nisp_run_spg3_hw(&exec, iq_out.cc141_ccm, &spg3_res);
			if (spg3_res.attempted && s3_rc != 0) {
				rc_hw = s3_rc;
			}
		}
	}

	uint32_t fw0 = exec.fw_version[0], fw1 = exec.fw_version[1];
	cam3ad_spectra_exec_destroy(&exec);
	cam3ad_ipehwl_destroy(&st->ipehwl);
	cam3ad_ofehwl_destroy(&st->ofehwl);

	bool pass = (rc_hw == 0 && dma_ok && (!spg3_res.attempted || spg3_res.ok));
	printf("%s phase_a=ok(iq=%d/7 cc141=%.3f/%.3f/%.3f ofe_cdm=%uB ipe_cdm=%uB total_cdm=%uB dmi=%u) "
	    "phase_b=%s(rc=%d fw=%#x/%#x ping=%u/%uus dma=%d spg3_try=%d stg=%u ccm_p=%u ofe=%uus ipe=%uus err=%#x fsr=%#x pf=%#x y=%u/%u uv_nz=%u)\n",
	    pass ? "CAM3AD_NATIVE_ISP_SELFTEST_PASS" : "CAM3AD_NATIVE_ISP_SELFTEST_FAIL",
	    iq_ok_cnt, iq_out.cc141_ccm[0], iq_out.cc141_ccm[4], iq_out.cc141_ccm[8],
	    ofe_out.cdm_bytes, ipe_out.cdm_bytes, total_cdm_bytes, total_dmi_cmds,
	    pass ? "ok" : "fail", rc_hw, fw0, fw1, rtt0, rtt1, dma_ok ? 1 : 0,
	    spg3_res.attempted ? 1 : 0, spg3_res.stages_ok, spg3_res.ccm_patches,
	    spg3_res.ofe_us, spg3_res.ipe_us, spg3_res.err_or, spg3_res.fsr_or, spg3_res.pfault_or,
	    spg3_res.y_mean, spg3_res.y_span, spg3_res.uv_nonzero);
	fflush(stdout);
	return pass ? 0 : 6;
}

static int
run_m0_closure_selftest(cam3ad_state_t *st, const char *lib_dir)
{
	if (st == NULL || !st->libs_loaded) {
		fprintf(stderr, "CAM3AD_M0_CLOSURE_SELFTEST_FAIL base libs not loaded\n");
		return 1;
	}
	/* Register OFE + IPE + CSL + SWReg shims so all M0 Stock targets close with 0 unresolved */
	if (st->csl_shim == NULL) {
		st->csl_shim = cam3ad_csl_shim_create();
		if (st->csl_shim != NULL) {
			cam3ad_csl_shim_set_active(st->csl_shim);
		}
	}
	if (st->csl_shim != NULL) {
		bind_csl_shim_to_ofehwl_ops(st->csl_shim, &st->csl_ops);
		(void)cam3ad_ofehwl_register_shims(&st->ofehwl, &st->elf, lib_dir, &st->csl_ops);
		(void)cam3ad_ipehwl_register_shims(&st->ipehwl, &st->elf, st->csl_shim, NULL);
		(void)cam3ad_csl_shim_register(&st->elf);
	}
	(void)cam3ad_swreg_register_shims(&st->elf);

	static const char *const k_m0_targets[] = {
		"com.qti.stats.af.so",
		"com.qti.stats.asd.so",
		"libhwliqinterface2.so",
		"libofestriping.so",
		"com.qti.hwcfg.ofe.so",
		"libcamxofehwl.so",
		"libipebpsstriping.so",
		"com.qti.hwcfg.ipe.so",
		"libcamxhwnodecontext.so",
		"libcamxhwlipedriver.so",
		"com.qti.camx.chiiqutils.so",
		"libchilog.so",
		"libcommonchiutils.so",
		"libcom.qti.chinodeutils.so",
		"libswregistrationalgo.so",
		"libopencv.so",
		"libmmcamera_mfnr.so",
		"libmmcamera_mfnr_t4.so",
		"com.qti.node.swregistration.so",
		"libcamxswispiqmodule.so",
		"com.qti.node.swhme.so",
	};

	const size_t n = sizeof(k_m0_targets) / sizeof(k_m0_targets[0]);
	uint32_t loaded_ok = 0u, skipped_missing = 0u, failed_load = 0u, total_undef = 0u;

	for (size_t i = 0u; i < n; i++) {
		char full[512];
		snprintf(full, sizeof(full), "%s/%s", lib_dir, k_m0_targets[i]);
		struct stat fst;
		if (stat(full, &fst) != 0) {
			skipped_missing++;
			continue;
		}
		bionic_elf_module_t *m = bionic_elf_load(&st->elf, k_m0_targets[i]);
		if (m == NULL) {
			fprintf(stderr, "  [M0 FAIL] load failed: %s\n", k_m0_targets[i]);
			failed_load++;
			continue;
		}
		total_undef += m->unresolved_count;
		if (m->unresolved_count != 0u) {
			fprintf(stderr, "  [M0 UNDEF] %s unresolved=%u\n", m->name, m->unresolved_count);
		} else {
			loaded_ok++;
		}
	}

	/* Verify NX789J property table + HwInterface singleton + hardened dlsym sentinels */
	char dev_prop[96] = { 0 };
	int plen = bionic_shim_property_get("ro.product.device", dev_prop, "fallback");
	void *hw_inst = bionic_shim_hw_iface_get_instance();
	bool shims_ok = (plen == 6 && strcmp(dev_prop, "NX789J") == 0 &&
	    hw_inst != NULL && *(void **)hw_inst != NULL &&
	    bionic_shim_hw_iface_get_titan_version(hw_inst) == 0x00090800u &&
	    bionic_shim_hw_iface_get_hw_version(hw_inst) == 0x00980100u &&
	    bionic_shim_dlsym((void *)(intptr_t)-1, "property_get") != NULL &&
	    bionic_shim_dlsym((void *)(intptr_t)0xdeadbeefu, "property_get") == NULL);

	bool pass = (failed_load == 0u && total_undef == 0u && loaded_ok > 0u && shims_ok);
	printf("%s loaded=%u/%zu skipped_missing=%u failed=%u total_undef=%u mods=%d/%d shims=%d\n",
	    pass ? "CAM3AD_M0_CLOSURE_SELFTEST_PASS" : "CAM3AD_M0_CLOSURE_SELFTEST_FAIL",
	    loaded_ok, n, skipped_missing, failed_load, total_undef,
	    st->elf.num_mods, BIONIC_ELF_MAX_MODS, shims_ok ? 1 : 0);
	fflush(stdout);
	return pass ? 0 : 7;
}

/* ---- Wave 24: 5-Frame MFSR Golden-RAW Offline E2E Replay (`--m3-m4-replay`) ---- */
typedef struct {
	cam3ad_state_t               *st;
	const char                   *lib_dir;
	const cam3ad_m3_replay_cfg_t *rcfg;
	cam3ad_m2_scene_cfg_t         base_scene;
	void                         *use_tdm;
	uint8_t                      *mf_buf;
	size_t                        mf_bytes;
	bool                          m4_out_written;
} m3_replay_exec_ctx_t;

static uint32_t m3_replay_cb_rss(void *ctx) { (void)ctx; return cam3ad_m3_get_rss_kb(); }
static bool     m3_replay_cb_is_warm(void *ctx) { (void)ctx; return false; }
static int      m3_replay_cb_park_warm(void *ctx) { (void)ctx; return 0; }

static void
m3_replay_cb_release_shm(void *ctx)
{
	m3_replay_exec_ctx_t *rc = (m3_replay_exec_ctx_t *)ctx;
	if (rc == NULL) return;
	if (rc->mf_buf != NULL) {
		free(rc->mf_buf);
		rc->mf_buf = NULL;
		rc->mf_bytes = 0u;
		cam3ad_m3_trim_heap();
	}
}

static void
m3_replay_cb_release_m3(void *ctx)
{
	m3_replay_exec_ctx_t *rc = (m3_replay_exec_ctx_t *)ctx;
	if (rc != NULL && rc->st != NULL) {
		m3_m4_cb_release_m3_session(rc->st);
	}
}

static int
m3_replay_cb_render_m4(void *ctx, const cam3ad_m3_mf_req_t *orig_req,
    const cam3ad_m3_m4_handoff_t *hoff,
    const uint8_t *fused_raw10, uint32_t fused_raw10_bytes,
    uint8_t *nv12_out, uint32_t nv12_cap,
    uint32_t *out_bytes, uint32_t *out_stride, uint32_t *out_fmt)
{
	(void)nv12_out;
	(void)nv12_cap;
	m3_replay_exec_ctx_t *rc = (m3_replay_exec_ctx_t *)ctx;
	if (rc == NULL || rc->st == NULL || rc->rcfg == NULL || orig_req == NULL ||
	    hoff == NULL || fused_raw10 == NULL || fused_raw10_bytes == 0u ||
	    out_bytes == NULL || out_stride == NULL || out_fmt == NULL) {
		return -1;
	}
	cam3ad_m4_hw_cfg_t sub_cfg;
	memset(&sub_cfg, 0, sizeof(sub_cfg));
	sub_cfg.raw10_mem       = fused_raw10;
	sub_cfg.raw10_mem_bytes = fused_raw10_bytes;
	sub_cfg.out_nv12_path   = rc->rcfg->out_path;
	sub_cfg.dump_dir        = rc->rcfg->dump_dir;
	sub_cfg.eeprom_lsc_path     = rc->rcfg->eeprom_lsc_path;
	sub_cfg.warmup_frames       = (rc->rcfg->warmup_frames >= 1u) ? rc->rcfg->warmup_frames : 1u;
	sub_cfg.ofe_tintless_warmup = rc->rcfg->ofe_tintless_warmup;
	sub_cfg.out_format          = (rc->rcfg->out_format == CAM3AD_CAMX_FMT_NV12)
	    ? CAM3AD_CAMX_FMT_NV12 : CAM3AD_CAMX_FMT_NV21;
	sub_cfg.has_custom_scene = true;
	sub_cfg.custom_scene    = rc->base_scene;
	sub_cfg.custom_scene.width          = orig_req->width;
	sub_cfg.custom_scene.height         = orig_req->height;
	sub_cfg.custom_scene.camera_id      = orig_req->camera_id;
	sub_cfg.custom_scene.sensor_id      = cam3ad_mfnr_camera_id_to_sensor_id(orig_req->camera_id);
	sub_cfg.custom_scene.bayer_order    = orig_req->bayer & 3u;
	sub_cfg.custom_scene.is_isz_2x      = (orig_req->flags & CAM3AD_M3_MF_F_ISZ_2X) != 0u;
	sub_cfg.custom_scene.ipe_out_format = sub_cfg.out_format;
	sub_cfg.custom_scene.gain           = hoff->eff_sensor_gain;
	sub_cfg.custom_scene.digital_gain   = hoff->eff_digital_gain;
	sub_cfg.custom_scene.drc_gain       = hoff->eff_drc_gain;
	if (hoff->ipe_feature2 != 0u) {
		sub_cfg.custom_scene.ipe_feature2 = hoff->ipe_feature2;
	}
	if (hoff->ipe_edge_mode != 0u) {
		sub_cfg.custom_scene.ipe_edge_mode = hoff->ipe_edge_mode;
	}
	sub_cfg.custom_scene.sensitivity    = (float)((double)sub_cfg.custom_scene.exp_time_ns *
	    (double)hoff->eff_sensor_gain * (double)hoff->eff_digital_gain);

	cam3ad_m4_hw_result_t m4_res;
	int m4_rc = cam3ad_m4_hw_exec(&rc->st->elf, rc->st->csl_shim,
	    &rc->st->ofehwl, &rc->st->ipehwl, &rc->st->hwliq,
	    rc->use_tdm, rc->lib_dir, &sub_cfg, &m4_res);
	rc->m4_out_written = m4_res.out_written;
	*out_bytes  = m4_res.out_bytes;
	*out_stride = m4_res.nv12.stride ? m4_res.nv12.stride : orig_req->width;
	*out_fmt    = m4_res.out_format ? m4_res.out_format : sub_cfg.out_format;
	return (m4_rc == 0 && m4_res.ok) ? 0 : (m4_rc != 0 ? m4_rc : -31);
}

static int
run_m3_m4_replay(cam3ad_state_t *st, const char *lib_dir,
    const cam3ad_m3_replay_cfg_t *rcfg, const cam3ad_m4_hw_cfg_t *m4_cfg,
    bool has_m3_scene, const cam3ad_m2_scene_cfg_t *m3_scene)
{
	if (st == NULL || lib_dir == NULL || rcfg == NULL || rcfg->num_frames == 0u ||
	    rcfg->num_frames > CAM3AD_M3_MAX_TOTAL_FRAMES) {
		fprintf(stderr, "CAM3AD_M3_M4_REPLAY_FAIL invalid_args num_frames=%u\n",
		    rcfg ? rcfg->num_frames : 0u);
		return 1;
	}

	const uint32_t sid = cam3ad_mfnr_camera_id_to_sensor_id(rcfg->camera_id);
	void *use_tdm = NULL;
	if (!rcfg->skip_m4_isp) {
		if (sid != 1u && sid != 3u) {
			fprintf(stderr, "CAM3AD_M3_M4_REPLAY_FAIL unsupported_camera_id=%u sid=%u\n",
			    rcfg->camera_id, sid);
			return 2;
		}
		use_tdm = (sid == 1u)
		    ? st->tdm
		    : (cam3ad_ensure_sensor_tuning(st, sid) ? st->sensor_tuning[sid].tdm : NULL);
		if (use_tdm == NULL) {
			fprintf(stderr, "CAM3AD_M3_M4_REPLAY_FAIL missing_tdm sid=%u\n", sid);
			return 2;
		}
	}

	cam3ad_m2_scene_cfg_t base_scene;
	if (has_m3_scene && m3_scene != NULL) {
		base_scene = *m3_scene;
	} else if (m4_cfg != NULL && m4_cfg->has_custom_scene) {
		base_scene = m4_cfg->custom_scene;
	} else if (cam3ad_m2_ref_mfsr_enabled()) {
		cam3ad_m2_scene_slotb_seq185(&base_scene);
	} else if (cam3ad_m2_ref_3a_enabled()) {
		cam3ad_m2_scene_slotb_seq69(&base_scene);
	} else {
		cam3ad_m2_scene_default(&base_scene);
	}

	cam3ad_m3_mf_req_t req;
	if (cam3ad_m3_replay_build_req(rcfg, base_scene.exp_time_ns, base_scene.gain,
	    base_scene.digital_gain, base_scene.lux_index, base_scene.cct,
	    base_scene.awb_gain_r, base_scene.awb_gain_g, base_scene.awb_gain_b,
	    base_scene.drc_gain, &req) != 0) {
		fprintf(stderr, "CAM3AD_M3_M4_REPLAY_FAIL build_req_failed\n");
		return 2;
	}

	/* 1. Load all N golden MIPI RAW10 frames into contiguous buffer (freed right after unpack!). */
	uint8_t *mf_buf = (uint8_t *)malloc(req.total_shm_bytes);
	if (mf_buf == NULL) {
		fprintf(stderr, "CAM3AD_M3_M4_REPLAY_FAIL oom bytes=%u\n", req.total_shm_bytes);
		return 3;
	}
	for (uint32_t i = 0u; i < rcfg->num_frames; i++) {
		FILE *rf = fopen(rcfg->frame_paths[i], "rb");
		if (rf == NULL) {
			fprintf(stderr, "CAM3AD_M3_M4_REPLAY_FAIL open_raw idx=%u path='%s' errno=%d\n",
			    i, rcfg->frame_paths[i], errno);
			free(mf_buf);
			return 3;
		}
		size_t need = req.slots[i].byte_length;
		size_t got  = fread(mf_buf + req.slots[i].shm_offset, 1u, need, rf);
		fclose(rf);
		if (got != need) {
			fprintf(stderr, "CAM3AD_M3_M4_REPLAY_FAIL short_raw idx=%u got=%zu need=%zu path='%s'\n",
			    i, got, need, rcfg->frame_paths[i]);
			free(mf_buf);
			return 3;
		}
	}

	/* 2. Stock-First Iron Rule: initialize genuine Stock libmfnr_network.so (fail-closed if N>=2!). */
	uint32_t stock_unfaulted_mb = 0u;
	uint32_t plan_flags = 0u;
	int32_t stock_init_rc = 0;
	if (rcfg->num_frames >= 2u) {
		if (!st->m3_shims_registered) {
			if (cam3ad_mfnr_register_shims(&st->elf) == 0) {
				st->m3_shims_registered = true;
			} else {
				stock_init_rc = -2;
			}
		}
		const int32_t want_mode = rcfg->night_mode ? NX_MFNR_MODE_NIGHT : NX_MFNR_MODE_NORMAL;
		char xml_path[512] = { 0 }, etc_dir[512] = { 0 };
		snprintf(etc_dir, sizeof(etc_dir), "%s/etc_camera", lib_dir);
		if (cam3ad_mfnr_resolve_xml_path(etc_dir, want_mode, false, xml_path, sizeof(xml_path)) != 0) {
			(void)cam3ad_mfnr_resolve_xml_path(lib_dir, want_mode, false, xml_path, sizeof(xml_path));
		}
		if (stock_init_rc == 0) {
			stock_init_rc = cam3ad_mfnr_init(&st->mfnr_ctx, &st->elf,
			    xml_path[0] ? xml_path : NULL, want_mode, false);
		}
		if (stock_init_rc == 0) {
			cam3ad_tflite_set_defer_xnnpack(true);
			const uint32_t pre_rss = cam3ad_m4_get_rss_kb();
			stock_init_rc = cam3ad_mfnr_ensure_mode(&st->mfnr_ctx,
			    xml_path[0] ? xml_path : NULL, want_mode);
			const uint32_t post_rss = cam3ad_m4_get_rss_kb();
			const uint32_t loaded_mb = (post_rss > pre_rss)
			    ? ((post_rss - pre_rss + 1023u) / 1024u) : 0u;
			const uint32_t xnn_pending = cam3ad_tflite_pending_xnnpack_count();
			cam3ad_stock_opencl_stats_t xnn_st;
			cam3ad_stock_opencl_get_stats(&xnn_st);
			if (xnn_pending > 0u) {
				plan_flags = CAM3AD_M3_PLAN_F_DEFERRED_XNNPACK;
				const uint32_t target_xnn_mb = cam3ad_tflite_xnnpack_uses_transient_indirection()
				    ? CAM3AD_M3_XNNPACK_TRANSIENT_MB : CAM3AD_M3_XNNPACK_FOOTPRINT_MB;
				stock_unfaulted_mb = (target_xnn_mb > loaded_mb)
				    ? (target_xnn_mb - loaded_mb) : 0u;
			} else if (xnn_st.tflite_xnnpack_delegates_active > 0u) {
				plan_flags = CAM3AD_M3_PLAN_F_XNNPACK_RESIDENT;
				stock_unfaulted_mb = 0u;
			} else {
				stock_unfaulted_mb = (CAM3AD_M3_STOCK_SO_EXTRA_MB > loaded_mb)
				    ? (CAM3AD_M3_STOCK_SO_EXTRA_MB - loaded_mb) : 0u;
			}
		}
		if (stock_init_rc != 0 || !st->mfnr_ctx.initialized) {
			fprintf(stderr,
			    "CAM3AD_M3_M4_REPLAY_FAIL stock_so_unavailable stock_so_init_rc=%d "
			    "unres=(%u,%u,%u) xml=%s\n",
			    stock_init_rc, st->mfnr_ctx.unres_tflite, st->mfnr_ctx.unres_model,
			    st->mfnr_ctx.unres_mfnr, xml_path[0] ? xml_path : "(missing)");
			free(mf_buf);
			cam3ad_mfnr_destroy(&st->mfnr_ctx);
			(void)cam3ad_ocl_svm_cache_purge();
			return 4;
		}
	}

	/* 3. Execute M3 (Stock libmfnr_network.so) -> unload M3 -> M4 Dual-ICP (OFE+IPE680). */
	m3_replay_exec_ctx_t rctx;
	memset(&rctx, 0, sizeof(rctx));
	rctx.st         = st;
	rctx.lib_dir    = lib_dir;
	rctx.rcfg       = rcfg;
	rctx.base_scene = base_scene;
	rctx.use_tdm    = use_tdm;
	rctx.mf_buf     = mf_buf;
	rctx.mf_bytes   = req.total_shm_bytes;

	cam3ad_m3_m4_fusion_ops_t ops;
	memset(&ops, 0, sizeof(ops));
	ops.user_ctx           = &rctx;
	ops.get_rss_kb         = m3_replay_cb_rss;
	ops.is_m4_warm_active  = m3_replay_cb_is_warm;
	ops.park_m4_warm       = m3_replay_cb_park_warm;
	ops.release_mf_shm     = m3_replay_cb_release_shm;
	ops.stock_mfnr_ctx     = st->mfnr_ctx.initialized ? (void *)&st->mfnr_ctx : NULL;
	ops.render_m4_still    = m3_replay_cb_render_m4;
	ops.stock_so_init_rc   = stock_init_rc;
	ops.release_m3_session = m3_replay_cb_release_m3;
	ops.stock_so_extra_mb  = stock_unfaulted_mb;
	ops.plan_flags         = plan_flags;
	ops.resident_mf_shm_mb = (uint32_t)((req.total_shm_bytes + (1024u * 1024u - 1u)) / (1024u * 1024u));
	ops.mfnr_mode          = rcfg->mfnr_mode;

	uint8_t *raw_tmp = NULL;
	uint8_t *out_dst = NULL;
	uint32_t out_cap = CAM3AD_M4_SHM_BYTES;
	if (rcfg->skip_m4_isp) {
		out_cap = req.stride * req.height;
		raw_tmp = (uint8_t *)malloc(out_cap);
		if (raw_tmp == NULL) {
			m3_replay_cb_release_shm(&rctx);
			cam3ad_mfnr_destroy(&st->mfnr_ctx);
			(void)cam3ad_ocl_svm_cache_purge();
			fprintf(stderr, "CAM3AD_M3_M4_REPLAY_FAIL raw_tmp_oom\n");
			return 3;
		}
		out_dst = raw_tmp;
	}

	cam3ad_m3_mf_resp_t resp;
	memset(&resp, 0, sizeof(resp));
	int exec_rc = cam3ad_m3_m4_execute_multiframe(&ops, &req, rctx.mf_buf, rctx.mf_bytes,
	    out_dst, out_cap, &resp);
	m3_replay_cb_release_shm(&rctx);

	bool out_written = rctx.m4_out_written;
	if (rcfg->skip_m4_isp) {
		if (exec_rc == 0 && resp.out_bytes > 0u && rcfg->out_path != NULL && rcfg->out_path[0] != '\0') {
			FILE *of = fopen(rcfg->out_path, "wb");
			if (of != NULL) {
				size_t wn = fwrite(raw_tmp, 1u, resp.out_bytes, of);
				out_written = (wn == resp.out_bytes && fclose(of) == 0);
			}
		}
		free(raw_tmp);
	}

	m3_m4_cb_release_m3_session(st);
	cam3ad_mfnr_destroy(&st->mfnr_ctx);
	(void)cam3ad_ocl_svm_cache_purge();

	cam3ad_stock_opencl_stats_t ocl_post;
	cam3ad_stock_opencl_get_stats(&ocl_post);
	const uint32_t svm_live_kb = (uint32_t)(ocl_post.svm_live_bytes / 1024ULL);
	const uint32_t rss_kb = resp.peak_rss_kb ? resp.peak_rss_kb : cam3ad_m3_get_rss_kb();
	const bool out_ok = (rcfg->out_path == NULL || rcfg->out_path[0] == '\0' || out_written);
	const bool pass = (exec_rc == 0) && out_ok &&
	    cam3ad_m3_replay_verify_stock_so_gate(rcfg, &resp, svm_live_kb);

	char summary[512];
	if (cam3ad_m3_replay_format_summary(pass, rcfg, &resp, stock_init_rc,
	    svm_live_kb, rss_kb, out_written, summary, sizeof(summary)) > 0) {
		fputs(summary, stdout);
		fflush(stdout);
	}
	return pass ? 0 : 5;
}

int
main(int argc, char **argv)
{
	const char *arg_dir = NULL;
	const char *sock_path = NULL;
	const char *m2_dump_dir = NULL;
	uint32_t m2_phase_flags = CAM3AD_M2_RUN_OFE | CAM3AD_M2_RUN_IPE;
	bool do_ping = false, do_diag_json = false, do_selftest = false, do_hwliq_selftest = false;
	bool do_ofehwl_selftest = false, do_ipehwl_selftest = false;
	bool do_swreg_selftest = false, do_native_isp_selftest = false;
	bool do_m0_closure_selftest = false, do_m2_cdm_selftest = false;
	bool do_m4_hw_exec = false, do_m3_m4_replay = false, verbose = false;
	cam3ad_m4_hw_cfg_t m4_cfg;
	memset(&m4_cfg, 0, sizeof(m4_cfg));
	m4_cfg.warmup_frames = 1u;
	cam3ad_m3_replay_cfg_t m3_rcfg;
	cam3ad_m3_replay_cfg_default(&m3_rcfg);
	const char *m3_raw10_list = NULL;
	const char *m3_raw10_dir  = NULL;
	bool has_m3_scene  = false;
	bool has_m3_fmt    = false;
	bool has_m4_warmup = false;
	cam3ad_m2_scene_cfg_t m3_scene;
	memset(&m3_scene, 0, sizeof(m3_scene));
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--ping") == 0) do_ping = true;
		else if (strcmp(argv[i], "--diag-json") == 0) do_diag_json = true;
		else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) sock_path = argv[++i];
		else if (strncmp(argv[i], "--sock=", 7) == 0) sock_path = argv[i] + 7;
		else if (strcmp(argv[i], "--selftest") == 0) do_selftest = true;
		else if (strcmp(argv[i], "--hwliq-selftest") == 0) do_hwliq_selftest = true;
		else if (strcmp(argv[i], "--ofehwl-selftest") == 0) do_ofehwl_selftest = true;
		else if (strcmp(argv[i], "--ipehwl-selftest") == 0) do_ipehwl_selftest = true;
		else if (strcmp(argv[i], "--swreg-selftest") == 0) do_swreg_selftest = true;
		else if (strcmp(argv[i], "--native-isp-selftest") == 0) do_native_isp_selftest = true;
		else if (strcmp(argv[i], "--m0-closure-selftest") == 0) do_m0_closure_selftest = true;
		else if (strcmp(argv[i], "--m2-cdm-selftest") == 0) do_m2_cdm_selftest = true;
		else if (strcmp(argv[i], "--m2-cdm-dump") == 0 && i + 1 < argc) {
			do_m2_cdm_selftest = true;
			m2_dump_dir = argv[++i];
		}
		else if (strcmp(argv[i], "--m4-hw-exec") == 0) {
			do_m4_hw_exec = true;
		}
		else if (strcmp(argv[i], "--m4-raw10") == 0 && i + 1 < argc) {
			m4_cfg.raw10_path = argv[++i];
		}
		else if (strncmp(argv[i], "--m4-raw10=", 11) == 0) {
			m4_cfg.raw10_path = argv[i] + 11;
		}
		else if (strcmp(argv[i], "--m4-synthetic-raw") == 0) {
			m4_cfg.synthetic_raw = true;
		}
		else if (strcmp(argv[i], "--m4-out-nv12") == 0 && i + 1 < argc) {
			m4_cfg.out_nv12_path = argv[++i];
		}
		else if (strncmp(argv[i], "--m4-out-nv12=", 14) == 0) {
			m4_cfg.out_nv12_path = argv[i] + 14;
		}
		else if (strcmp(argv[i], "--m4-warmup-frames") == 0 && i + 1 < argc) {
			long v = strtol(argv[++i], NULL, 10);
			if (v < 1L || v > (long)CAM3AD_M4_MAX_OFE_TINTLESS_WARMUP) {
				fprintf(stderr, "cam3ad: invalid --m4-warmup-frames=%ld (expected 1..%u)\n",
				    v, CAM3AD_M4_MAX_OFE_TINTLESS_WARMUP);
				return 1;
			}
			if (v <= (long)CAM3AD_M4_MAX_WARMUP_FRAMES) {
				m4_cfg.warmup_frames = (uint32_t)v;
				m4_cfg.ofe_tintless_warmup = 0u;
			} else {
				m4_cfg.warmup_frames = 1u;
				m4_cfg.ofe_tintless_warmup = (uint32_t)v;
			}
			has_m4_warmup = true;
		}
		else if (strncmp(argv[i], "--m4-warmup-frames=", 19) == 0) {
			long v = strtol(argv[i] + 19, NULL, 10);
			if (v < 1L || v > (long)CAM3AD_M4_MAX_OFE_TINTLESS_WARMUP) {
				fprintf(stderr, "cam3ad: invalid --m4-warmup-frames=%ld (expected 1..%u)\n",
				    v, CAM3AD_M4_MAX_OFE_TINTLESS_WARMUP);
				return 1;
			}
			if (v <= (long)CAM3AD_M4_MAX_WARMUP_FRAMES) {
				m4_cfg.warmup_frames = (uint32_t)v;
				m4_cfg.ofe_tintless_warmup = 0u;
			} else {
				m4_cfg.warmup_frames = 1u;
				m4_cfg.ofe_tintless_warmup = (uint32_t)v;
			}
			has_m4_warmup = true;
		}
		else if ((strcmp(argv[i], "--m4-eeprom-lsc") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m4-eeprom-lsc=", 16) == 0) {
			const char *ep = (argv[i][15] == '=') ? (argv[i] + 16) : argv[++i];
			m4_cfg.eeprom_lsc_path = ep;
			m3_rcfg.eeprom_lsc_path = ep;
		}
		else if ((strcmp(argv[i], "--m4-fmt") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m4-fmt=", 9) == 0) {
			const char *fv = (argv[i][8] == '=') ? (argv[i] + 9) : argv[++i];
			if (strcmp(fv, "nv12") == 0 || strcmp(fv, "NV12") == 0) {
				m4_cfg.out_format = CAM3AD_CAMX_FMT_NV12;
			} else if (strcmp(fv, "nv21") == 0 || strcmp(fv, "NV21") == 0) {
				m4_cfg.out_format = CAM3AD_CAMX_FMT_NV21;
			} else {
				fprintf(stderr, "cam3ad: invalid --m4-fmt='%s' (expected nv12|nv21)\n", fv);
				return 1;
			}
		}
		else if ((strcmp(argv[i], "--m4-ipe-scratch") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m4-ipe-scratch=", 17) == 0) {
			const char *sv = (argv[i][16] == '=') ? (argv[i] + 17) : argv[++i];
			char *endp = NULL;
			unsigned long v = strtoul(sv, &endp, 0);
			if (endp == sv || (endp != NULL && *endp != '\0') || v == 0UL || v > (48UL * 1024UL * 1024UL)) {
				fprintf(stderr, "cam3ad: invalid --m4-ipe-scratch='%s' (expected 1..48MiB)\n", sv);
				return 1;
			}
			m4_cfg.ipe_scratch_fallback = (uint32_t)v;
		}
		else if ((strcmp(argv[i], "--m4-repeat") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m4-repeat=", 12) == 0) {
			const char *rv = (argv[i][11] == '=') ? (argv[i] + 12) : argv[++i];
			long v = strtol(rv, NULL, 10);
			if (v < 1L || v > 20L) {
				fprintf(stderr, "cam3ad: invalid --m4-repeat=%ld (expected 1..20)\n", v);
				return 1;
			}
			m4_cfg.repeat_shots = (uint32_t)v;
		}
		else if ((strcmp(argv[i], "--m4-scene") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m4-scene=", 11) == 0) {
			const char *scv = (argv[i][10] == '=') ? (argv[i] + 11) : argv[++i];
			if (!cam3ad_m4_parse_scene_arg(scv, &m4_cfg.custom_scene)) {
				fprintf(stderr,
				    "cam3ad: invalid --m4-scene='%s' (expected lux,gain,drc,cct,wb_r,wb_b[,ofe_dark[,exp_ms]])\n",
				    scv);
				return 1;
			}
			m4_cfg.has_custom_scene = true;
		}
		else if (strcmp(argv[i], "--m4-sequential") == 0) {
			m4_cfg.force_sequential = true;
		}
		else if (strcmp(argv[i], "--m3-m4-replay") == 0) {
			do_m3_m4_replay = true;
		}
		else if ((strcmp(argv[i], "--m3-raw10-list") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m3-raw10-list=", 16) == 0) {
			m3_raw10_list = (argv[i][15] == '=') ? (argv[i] + 16) : argv[++i];
		}
		else if ((strcmp(argv[i], "--m3-raw10-dir") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m3-raw10-dir=", 15) == 0) {
			m3_raw10_dir = (argv[i][14] == '=') ? (argv[i] + 15) : argv[++i];
		}
		else if ((strcmp(argv[i], "--m3-max-frames") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m3-max-frames=", 16) == 0) {
			const char *mv = (argv[i][15] == '=') ? (argv[i] + 16) : argv[++i];
			long v = strtol(mv, NULL, 10);
			if (v < 1L || v > (long)CAM3AD_M3_MAX_TOTAL_FRAMES) {
				fprintf(stderr, "cam3ad: invalid --m3-max-frames=%ld (expected 1..%u)\n",
				    v, CAM3AD_M3_MAX_TOTAL_FRAMES);
				return 1;
			}
			m3_rcfg.max_frames = (uint32_t)v;
		}
		else if ((strcmp(argv[i], "--m3-out-nv12") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m3-out-nv12=", 14) == 0) {
			m3_rcfg.out_path = (argv[i][13] == '=') ? (argv[i] + 14) : argv[++i];
		}
		else if ((strcmp(argv[i], "--m3-fmt") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m3-fmt=", 9) == 0) {
			const char *fv = (argv[i][8] == '=') ? (argv[i] + 9) : argv[++i];
			if (strcmp(fv, "nv12") == 0 || strcmp(fv, "NV12") == 0) {
				m3_rcfg.out_format = CAM3AD_CAMX_FMT_NV12;
				has_m3_fmt = true;
			} else if (strcmp(fv, "nv21") == 0 || strcmp(fv, "NV21") == 0) {
				m3_rcfg.out_format = CAM3AD_CAMX_FMT_NV21;
				has_m3_fmt = true;
			} else {
				fprintf(stderr, "cam3ad: invalid --m3-fmt='%s' (expected nv12|nv21)\n", fv);
				return 1;
			}
		}
		else if ((strcmp(argv[i], "--m3-scene") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m3-scene=", 11) == 0) {
			const char *scv = (argv[i][10] == '=') ? (argv[i] + 11) : argv[++i];
			if (!cam3ad_m4_parse_scene_arg(scv, &m3_scene)) {
				fprintf(stderr,
				    "cam3ad: invalid --m3-scene='%s' (expected lux,gain,drc,cct,wb_r,wb_b[,ofe_dark[,exp_ms]])\n",
				    scv);
				return 1;
			}
			has_m3_scene = true;
		}
		else if ((strcmp(argv[i], "--m3-camera-id") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m3-camera-id=", 15) == 0) {
			const char *cv = (argv[i][14] == '=') ? (argv[i] + 15) : argv[++i];
			long v = strtol(cv, NULL, 10);
			if (v != 0L && v != 2L && v != 30L) {
				fprintf(stderr, "cam3ad: invalid --m3-camera-id=%ld (expected 0|2|30)\n", v);
				return 1;
			}
			m3_rcfg.camera_id = (uint32_t)v;
		}
		else if ((strcmp(argv[i], "--m3-bayer") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m3-bayer=", 11) == 0) {
			const char *bv = (argv[i][10] == '=') ? (argv[i] + 11) : argv[++i];
			long v = strtol(bv, NULL, 10);
			if (v < 0L || v > 3L) {
				fprintf(stderr, "cam3ad: invalid --m3-bayer=%ld (expected 0..3)\n", v);
				return 1;
			}
			m3_rcfg.bayer = (uint32_t)v;
		}
		else if (strcmp(argv[i], "--m3-night") == 0) {
			m3_rcfg.night_mode = true;
		}
		else if (strcmp(argv[i], "--m3-skip-m4") == 0) {
			m3_rcfg.skip_m4_isp = true;
		}
		else if ((strcmp(argv[i], "--m3-mfnr-mode") == 0 && i + 1 < argc) ||
		         strncmp(argv[i], "--m3-mfnr-mode=", 15) == 0) {
			const char *mv = (argv[i][14] == '=') ? (argv[i] + 15) : argv[++i];
			cam3ad_m3_mfnr_mode_t pm = CAM3AD_M3_MFNR_MODE_AUTO;
			if (cam3ad_m3_parse_mfnr_mode(mv, &pm) != 0) {
				fprintf(stderr, "cam3ad: invalid --m3-mfnr-mode='%s' (expected auto|align|net)\n", mv);
				return 1;
			}
			m3_rcfg.mfnr_mode = (uint32_t)pm;
		}
		else if (strncmp(argv[i], "--m2-phase=", 11) == 0) {
			uint32_t pf = cam3ad_m2_parse_phase_arg(argv[i] + 11);
			if (pf == 0u) {
				fprintf(stderr, "cam3ad: invalid --m2-phase='%s' (expected ofe|ipe|both)\n",
				    argv[i] + 11);
				return 1;
			}
			m2_phase_flags = pf;
		}
		else if (strcmp(argv[i], "--m2-phase") == 0 && i + 1 < argc) {
			const char *pv = argv[++i];
			uint32_t pf = cam3ad_m2_parse_phase_arg(pv);
			if (pf == 0u) {
				fprintf(stderr, "cam3ad: invalid --m2-phase '%s' (expected ofe|ipe|both)\n", pv);
				return 1;
			}
			m2_phase_flags = pf;
		}
		else if (strcmp(argv[i], "--m2-ref-3a") == 0) {
			(void)setenv(CAM3AD_M2_REF_3A_ENV, "1", 1);
		}
		else if (strcmp(argv[i], "--m2-ref-mfsr") == 0) {
			(void)setenv(CAM3AD_M2_REF_MFSR_ENV, "1", 1);
		}
		else if (strcmp(argv[i], "--verbose") == 0) verbose = true;
		else if (argv[i][0] != '-') arg_dir = argv[i];
	}
	if (do_diag_json) {
		return run_cli_diag_json(arg_dir, sock_path);
	}
	if (do_ping) {
		return run_cli_ping(sock_path);
	}

	/* Defense-in-depth alongside com.redwood.cam3ad.plist (M0 foundation: ActiveSoft=384 MB, Hard=512 MB
	 * to accommodate full M1+M2+M3 Stock .so closure + 5F-MFNR zero-copy buffers without Jetsam kills). */
	(void)memorystatus_control(CAM3AD_MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT, (int32_t)getpid(), 512u, NULL, 0u);
	(void)memorystatus_control(CAM3AD_MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK, (int32_t)getpid(), 384u, NULL, 0u);

	signal(SIGPIPE, SIG_IGN);
	signal(SIGTERM, term_handler);
	signal(SIGINT, term_handler);
	static uint8_t s_crash_altstack[65536];
	stack_t altss;
	altss.ss_sp = s_crash_altstack;
	altss.ss_size = sizeof(s_crash_altstack);
	altss.ss_flags = 0;
	(void)sigaltstack(&altss, NULL);
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = crash_handler;
	sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
	sigaction(SIGSEGV, &sa, NULL);
	sigaction(SIGBUS, &sa, NULL);
	sigaction(SIGILL, &sa, NULL);
	sigaction(SIGABRT, &sa, NULL);
	sigaction(SIGTRAP, &sa, NULL);

	cam3ad_state_t *st = calloc(1, sizeof(*st));
	if (st == NULL) return 1;
	st->pd_shm_fd = -1;
	st->swreg_shm_fd = -1;
	st->m4_shm_fd = -1;
	st->m4_idle_timeout_sec = 10u;
	{
		const char *idle_env = getenv("CAM3AD_M4_IDLE_TIMEOUT_SEC");
		if (idle_env != NULL && idle_env[0] != '\0') {
			char *endp = NULL;
			long v = strtol(idle_env, &endp, 10);
			if (endp != idle_env && (endp == NULL || *endp == '\0')) {
				if (v <= 0L) {
					st->m4_idle_timeout_sec = 0u;
				} else if (v >= 2L && v <= 600L) {
					st->m4_idle_timeout_sec = (uint32_t)v;
				}
			}
		}
	}
	st->udc_shm_fd = -1;
	st->m3_mf_shm_fd = -1;
	st->enable_ofehwl = do_ofehwl_selftest || do_native_isp_selftest || do_m2_cdm_selftest || do_m4_hw_exec || do_m3_m4_replay;
	st->enable_ipehwl = do_ipehwl_selftest || do_native_isp_selftest || do_m2_cdm_selftest || do_m4_hw_exec || do_m3_m4_replay;
	st->enable_m2_cdm = do_m2_cdm_selftest || do_m4_hw_exec || do_m3_m4_replay || cam3ad_m2_cdm_feature_enabled();
	st->verbose = verbose || (getenv("CAM3AD_VERBOSE") != NULL);

	const char *lib_dir = resolve_lib_dir(arg_dir);
	if (cam3ad_load_libs(st, lib_dir) != 0) {
		fprintf(stderr, "cam3ad: startup failed (lib_dir=%s); sleeping 30s before exit\n", lib_dir);
		fflush(stderr);
		if (!do_selftest && !do_hwliq_selftest && !do_ofehwl_selftest &&
		    !do_ipehwl_selftest && !do_swreg_selftest && !do_native_isp_selftest &&
		    !do_m0_closure_selftest && !do_m2_cdm_selftest && !do_m4_hw_exec &&
		    !do_m3_m4_replay) sleep(30);
		return 2;
	}

	if (do_m3_m4_replay) {
		if (m3_rcfg.out_path == NULL) m3_rcfg.out_path = m4_cfg.out_nv12_path;
		if (!has_m3_fmt && m4_cfg.out_format != 0u) m3_rcfg.out_format = m4_cfg.out_format;
		if (has_m4_warmup) {
			m3_rcfg.warmup_frames       = m4_cfg.warmup_frames;
			m3_rcfg.ofe_tintless_warmup = m4_cfg.ofe_tintless_warmup;
		} else if (cam3ad_m2_ref_mfsr_enabled()) {
			m3_rcfg.warmup_frames       = 1u;
			m3_rcfg.ofe_tintless_warmup = 12u;
		}
		m3_rcfg.dump_dir = m2_dump_dir;
		int n_found = 0;
		if (m3_raw10_list != NULL) {
			n_found = cam3ad_m3_replay_parse_raw10_list(m3_raw10_list, &m3_rcfg);
			if (n_found <= 0) {
				fprintf(stderr, "CAM3AD_M3_M4_REPLAY_FAIL invalid_raw10_list rc=%d list='%s'\n",
				    n_found, m3_raw10_list);
			}
		} else if (m3_raw10_dir != NULL) {
			n_found = cam3ad_m3_replay_discover_raw10_dir(m3_raw10_dir, m3_rcfg.max_frames, &m3_rcfg);
			if (n_found <= 0) {
				fprintf(stderr, "CAM3AD_M3_M4_REPLAY_FAIL invalid_raw10_dir rc=%d dir='%s'\n",
				    n_found, m3_raw10_dir);
			}
		} else {
			fprintf(stderr, "CAM3AD_M3_M4_REPLAY_FAIL missing_raw10_input (specify --m3-raw10-list or --m3-raw10-dir)\n");
			n_found = -1;
		}
		int rc = (n_found > 0)
		    ? run_m3_m4_replay(st, lib_dir, &m3_rcfg, &m4_cfg, has_m3_scene, &m3_scene)
		    : 1;
		cam3ad_ipehwl_destroy(&st->ipehwl);
		cam3ad_ofehwl_destroy(&st->ofehwl);
		cam3ad_csl_shim_destroy(st->csl_shim);
		st->csl_shim = NULL;
		cam3ad_hwliq_destroy(&st->hwliq);
		return rc;
	}

	if (do_m4_hw_exec) {
		m4_cfg.dump_dir = m2_dump_dir;
		int rc = cam3ad_m4_hw_exec(&st->elf, st->csl_shim, &st->ofehwl, &st->ipehwl,
		    &st->hwliq, st->tdm, lib_dir, &m4_cfg, NULL);
		cam3ad_ipehwl_destroy(&st->ipehwl);
		cam3ad_ofehwl_destroy(&st->ofehwl);
		cam3ad_csl_shim_destroy(st->csl_shim);
		st->csl_shim = NULL;
		cam3ad_hwliq_destroy(&st->hwliq);
		return rc;
	}

	if (do_m2_cdm_selftest) {
		int rc = cam3ad_m2_cdm_selftest_ex(&st->elf, st->csl_shim, &st->ofehwl, &st->ipehwl,
		    &st->hwliq, st->tdm, lib_dir, m2_dump_dir, m2_phase_flags, NULL);
		fprintf(stderr, "[cam3ad_m2] teardown: ipehwl...\n"); fflush(stderr);
		cam3ad_ipehwl_destroy(&st->ipehwl);
		fprintf(stderr, "[cam3ad_m2] teardown: ofehwl...\n"); fflush(stderr);
		cam3ad_ofehwl_destroy(&st->ofehwl);
		fprintf(stderr, "[cam3ad_m2] teardown: csl_shim...\n"); fflush(stderr);
		cam3ad_csl_shim_destroy(st->csl_shim);
		st->csl_shim = NULL;
		fprintf(stderr, "[cam3ad_m2] teardown: hwliq...\n"); fflush(stderr);
		cam3ad_hwliq_destroy(&st->hwliq);
		fprintf(stderr, "[cam3ad_m2] teardown: done rc=%d\n", rc); fflush(stderr);
		return rc;
	}

	if (do_m0_closure_selftest) {
		int rc = run_m0_closure_selftest(st, lib_dir);
		cam3ad_csl_shim_destroy(st->csl_shim);
		st->csl_shim = NULL;
		cam3ad_hwliq_destroy(&st->hwliq);
		return rc;
	}

	if (do_native_isp_selftest) {
		int rc = run_native_isp_selftest(st, lib_dir);
		cam3ad_csl_shim_destroy(st->csl_shim);
		st->csl_shim = NULL;
		cam3ad_hwliq_destroy(&st->hwliq);
		return rc;
	}

	if (do_ipehwl_selftest) {
		int rc = cam3ad_ipehwl_init(&st->ipehwl, &st->elf, &st->hwliq, st->csl_shim, NULL);
		if (rc == 0) {
			rc = cam3ad_ipehwl_selftest(&st->ipehwl, &st->hwliq);
		}
		if (st->csl_shim != NULL) {
			printf("cam3ad: ipehwl csl_shim submits=%llu captured=%u\n",
			    (unsigned long long)cam3ad_csl_shim_total_submits(st->csl_shim),
			    cam3ad_csl_shim_capture_count(st->csl_shim));
		}
		cam3ad_ipehwl_destroy(&st->ipehwl);
		cam3ad_csl_shim_destroy(st->csl_shim);
		st->csl_shim = NULL;
		cam3ad_hwliq_destroy(&st->hwliq);
		return rc;
	}

	if (do_ofehwl_selftest) {
		const cam3ad_ofehwl_csl_ops_t *ops_ptr = (st->csl_shim != NULL) ? &st->csl_ops : NULL;
		int rc = cam3ad_ofehwl_init(&st->ofehwl, &st->elf, lib_dir, ops_ptr);
		if (rc == 0) {
			rc = cam3ad_ofehwl_selftest(&st->ofehwl, &st->hwliq, st->chromatix_pp);
		}
		if (st->csl_shim != NULL) {
			printf("cam3ad: csl_shim bridge submits=%llu captured=%u\n",
			    (unsigned long long)cam3ad_csl_shim_total_submits(st->csl_shim),
			    cam3ad_csl_shim_capture_count(st->csl_shim));
		}
		cam3ad_ofehwl_destroy(&st->ofehwl);
		cam3ad_csl_shim_destroy(st->csl_shim);
		st->csl_shim = NULL;
		cam3ad_hwliq_destroy(&st->hwliq);
		return rc;
	}

	if (do_swreg_selftest) {
		int rc = run_swreg_selftest(st, lib_dir);
		cam3ad_swreg_destroy(&st->swreg);
		cam3ad_hwliq_destroy(&st->hwliq);
		return rc;
	}

	if (do_hwliq_selftest) {
		int rc = cam3ad_hwliq_selftest(&st->hwliq, &st->cc14);
		cam3ad_hwliq_destroy(&st->hwliq);
		return rc;
	}

	if (do_selftest) {
		int rc = run_selftest(st);
		cam3ad_hwliq_destroy(&st->hwliq);
		return rc;
	}

	/* Wave 22: Reclaim historical Stock libofestriping.so StripingDump_*.txt files on daemon startup
	 * (strict prefix+suffix+O_NOFOLLOW+S_ISREG only; never runs in --ping/--diag-json/selftest modes). */
	{
		uint32_t dump_rm = 0u;
		uint64_t dump_bytes = 0ULL;
		if (bionic_shim_cleanup_striping_dumps(lib_dir, &dump_rm, &dump_bytes) == 0 && dump_rm > 0u) {
			fprintf(stderr, "cam3ad: cleaned %u legacy StripingDump_*.txt (%llu KB) from %s\n",
			    dump_rm, (unsigned long long)(dump_bytes / 1024ULL), lib_dir);
			fflush(stderr);
		}
	}
	/* Wave 23: Bounded startup GC for stale mfnr_cache_* files (strictly after --ping/--diag-json/selftest). */
	cam3ad_gc_mfnr_cache_default("startup");

	if (setup_pd_shm(st) != 0) {
		return 3;
	}
	if (setup_swreg_shm(st) != 0) {
		fprintf(stderr, "cam3ad: WARNING: swreg_shm setup failed (3A/PD unaffected)\n");
	}
	prep_m4_shm_file();
	int lfd = setup_listen_sock();
	if (lfd < 0) {
		return 4;
	}

	fprintf(stderr, "cam3ad: ready on %s (pd_shm=%s, swreg_shm=%s, m4_shm=%s[lazy], pid=%d)\n",
	    CAM3AD_SOCK_PATH, CAM3AD_PD_SHM_PATH,
	    st->swreg_shm != NULL ? CAM3AD_SWREG_SHM_PATH : "off",
	    CAM3AD_M4_SHM_PATH, (int)getpid());
	fflush(stderr);

	enum { MAX_CLIENTS = 8 };
	struct pollfd pfds[1 + MAX_CLIENTS];
	pfds[0].fd = lfd;
	pfds[0].events = POLLIN;
	int nfds = 1;

	size_t req_sz = sizeof(cam3ad_step_3a_req_t);
	if (sizeof(cam3ad_reset_req_t) > req_sz) req_sz = sizeof(cam3ad_reset_req_t);
	if (sizeof(cam3ad_step_pd_req_t) > req_sz) req_sz = sizeof(cam3ad_step_pd_req_t);
	if (sizeof(cam3ad_swreg_req_t) > req_sz) req_sz = sizeof(cam3ad_swreg_req_t);
	if (sizeof(cam3ad_eval_isp_req_t) > req_sz) req_sz = sizeof(cam3ad_eval_isp_req_t);
	if (sizeof(cam3ad_render_still_req_t) > req_sz) req_sz = sizeof(cam3ad_render_still_req_t);
	if (sizeof(cam3ad_udc_dehaze_req_t) > req_sz) req_sz = sizeof(cam3ad_udc_dehaze_req_t);
	if (sizeof(cam3ad_udc_stageb_req_t) > req_sz) req_sz = sizeof(cam3ad_udc_stageb_req_t);
	if (sizeof(cam3ad_m3_mf_req_t) > req_sz) req_sz = sizeof(cam3ad_m3_mf_req_t);
	void *req_storage = malloc(req_sz);
	if (req_storage == NULL) {
		close(lfd);
		return 5;
	}

	while (!g_stop) {
		int pr = poll(pfds, (nfds_t)nfds, 1000);
		if (pr < 0) {
			if (errno == EINTR) continue;
			usleep(20000);
			continue;
		}
		if (st->m4_rt.active || st->m4_shm != NULL) {
			uint64_t now_us = mono_us();
			if (cam3ad_m4_should_idle_shutdown(st->m4_rt.active, st->m4_shm != NULL,
			    now_us, st->m4_last_activity_us, st->m4_idle_timeout_sec)) {
				double idle_s = (now_us >= st->m4_last_activity_us)
				    ? ((double)(now_us - st->m4_last_activity_us) * 1e-6) : 0.0;
				uint32_t served = 0u, hw_bufs = 0u;
				cam3ad_m4_teardown_all(st, &served, &hw_bufs);
				cam3ad_m3_trim_heap();
				fprintf(stderr,
				    "cam3ad: M4 idle auto-shutdown after %.1fs (shots=%u live_hw_bufs=%u rss=%uKB)\n",
				    idle_s, served, hw_bufs, cam3ad_m4_get_rss_kb());
				fflush(stderr);
			}
		}
		if (st->m4_idle_timeout_sec > 0u && st->m3_last_activity_us > 0ULL) {
			uint64_t now_us = mono_us();
			if (now_us >= st->m3_last_activity_us &&
			    (now_us - st->m3_last_activity_us) >= (uint64_t)st->m4_idle_timeout_sec * 1000000ULL) {
				if (st->mfnr_ctx.initialized &&
				    (st->mfnr_ctx.loaded_modes_mask != 0u || st->mfnr_ctx.model_loaded)) {
					cam3ad_reclaim_cross_camera(st, "m3-idle-timeout", false, true, true, true);
				}
				cam3ad_gc_mfnr_cache_default("m3-idle");
				st->m3_last_activity_us = 0ULL;
			}
		}
		if (pr == 0) continue;

		if ((pfds[0].revents & POLLIN) != 0) {
			int cfd = accept(lfd, NULL, NULL);
			if (cfd >= 0) {
				struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
				int sock_buf = 262144;
				(void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
				(void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
				(void)setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &sock_buf, sizeof(sock_buf));
				(void)setsockopt(cfd, SOL_SOCKET, SO_RCVBUF, &sock_buf, sizeof(sock_buf));
#ifdef SO_NOSIGPIPE
				int one = 1;
				(void)setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
				if (nfds < 1 + MAX_CLIENTS) {
					pfds[nfds].fd = cfd;
					pfds[nfds].events = POLLIN;
					pfds[nfds].revents = 0;
					nfds++;
				} else {
					/* Drop oldest client slot if all 8 saturated */
					close(pfds[1].fd);
					pfds[1].fd = cfd;
					pfds[1].events = POLLIN;
					pfds[1].revents = 0;
				}
			}
		}

		for (int i = 1; i < nfds; ) {
			if ((pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
				if ((pfds[i].revents & (POLLHUP | POLLERR)) != 0 && (pfds[i].revents & POLLIN) == 0) {
					close(pfds[i].fd);
					pfds[i] = pfds[nfds - 1];
					nfds--;
					continue;
				}
				if (serve_one_rpc(st, pfds[i].fd, req_storage) != 0) {
					close(pfds[i].fd);
					pfds[i] = pfds[nfds - 1];
					nfds--;
					continue;
				}
			}
			i++;
		}
	}

	for (int i = 1; i < nfds; i++) close(pfds[i].fd);
	free(req_storage);
	close(lfd);
	(void)unlink(CAM3AD_SOCK_PATH);
	cam3ad_m4_teardown_all(st, NULL, NULL);
	free(st->last_bg_grid);
	st->last_bg_grid = NULL;
	release_udc_shm(st);
	release_m3_mf_shm(st);
	cam3ad_udc_dehaze_destroy(&st->udc_dehaze);
	cam3ad_udc_stageb_destroy(&st->udc_stageb);
	cam3ad_mfnr_destroy(&st->mfnr_ctx);
	if (st->swreg_shm != NULL) munmap(st->swreg_shm, CAM3AD_SWREG_SHM_BYTES);
	if (st->swreg_shm_fd >= 0) close(st->swreg_shm_fd);
	if (st->pd_shm != NULL) munmap(st->pd_shm, CAM3AD_PD_SHM_BYTES);
	if (st->pd_shm_fd >= 0) close(st->pd_shm_fd);
	if (st->csl_shim != NULL) {
		cam3ad_csl_shim_destroy(st->csl_shim);
		st->csl_shim = NULL;
	}
	cam3ad_hwliq_destroy(&st->hwliq);
	return 0;
}
