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
 *   - Shared 2PD mmap: /private/var/tmp/cam3ad_pd.shm (4 MiB, chmod 0666)
 */
#include "bionic_elf.h"
#include "bionic_shims.h"
#include "cam3ad_ccm.h"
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

/* ---- Daemon runtime state (zero steady-state mallocs) ---- */
typedef struct {
	bionic_elf_ctx_t     elf;
	bool                 libs_loaded;
	void                *tdm;
	void                *chromatix_pp;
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

	/* Session tracking */
	uint32_t             sensor_w;
	uint32_t             sensor_h;
	uint32_t             sessions;
	uint64_t             frames_3a;
	uint64_t             frames_pd;
	uint64_t             aec_fid;
	uint64_t             awb_fid;
	uint32_t             aec_steps;
	uint32_t             aec_settled_cnt;
	uint64_t             last_aec_exp_ns;
	float                last_aec_gain;
	float                last_lux;
	float                last_cct;
	float                last_adrc;
	float                last_dark_boost;
	double               start_ev;
	double               aec_hist_ev[16];
	cam3ad_cc14_table_t  cc14;
	bool                 verbose;
} cam3ad_state_t;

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

static int
cam3ad_load_libs(cam3ad_state_t *st, const char *lib_dir)
{
	char tuned_path[512];
	snprintf(tuned_path, sizeof(tuned_path), "%s/com.zte.tuned.zte_ov50e40_aston.bin", lib_dir);

	if (bionic_elf_ctx_init(&st->elf, lib_dir) != 0) {
		fprintf(stderr, "cam3ad: bionic_elf_ctx_init(%s) failed\n", lib_dir);
		return -1;
	}
	g_dbg_ctx = &st->elf;
	st->elf.verbose = false;
	bionic_shims_set_camx_log(st->verbose ? 1 : 0);
	bionic_shims_register(&st->elf);

	bionic_elf_module_t *m_cpp   = bionic_elf_load(&st->elf, "libc++.so");
	bionic_elf_module_t *m_com   = bionic_elf_load(&st->elf, "com.qti.stats.common.so");
	bionic_elf_module_t *m_cv    = bionic_elf_load(&st->elf, "libopencv3a.so");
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
	st->tdm = fn_create();
	int rc_load = fn_load(st->tdm, tuned_path);
	int rc_tree = fn_tree(st->tdm);
	st->chromatix_pp = fn_get(st->tdm);
	if (rc_load != 0 || rc_tree != 0 || st->chromatix_pp == NULL) {
		fprintf(stderr, "cam3ad: TuningDataManager failed load=%d tree=%d pp=%p (%s)\n",
		    rc_load, rc_tree, st->chromatix_pp, tuned_path);
		return -4;
	}

	uint32_t pairs[14] = { 0,0, 1,1, 2,0, 3,0, 4,0, 5,0, 6,0 };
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
	st->aec_out0  = calloc(1, 2048);
	st->aec_out1  = calloc(1, 512);
	st->pd_plain16 = malloc(4096u * 768u * sizeof(uint16_t));
	st->pd_out    = calloc(1, 0x10000);
	st->pd_cal    = calloc(1, 0x1400);
	st->pd_init_p = calloc(1, 0x3200);
	if (!st->awb_grid || !st->aec_grid || !st->aec_out0 || !st->aec_out1 ||
	    !st->pd_plain16 || !st->pd_out || !st->pd_cal || !st->pd_init_p) {
		fprintf(stderr, "cam3ad: OOM allocating scratch buffers\n");
		return -6;
	}

	if (cam3ad_cc14_load_file(tuned_path, &st->cc14)) {
		fprintf(stderr, "cam3ad: loaded stock cc14_ipe_v2 2D CCM (%u lux bands, %u matrices, flash=%d)\n",
		    st->cc14.num_lights, st->cc14.total_mats, st->cc14.has_flash ? 1 : 0);
	} else {
		fprintf(stderr, "cam3ad: WARNING: cc14_ipe_v2 parse failed for %s\n", tuned_path);
	}

	st->libs_loaded = true;
	fprintf(stderr, "cam3ad: loaded stock QTI AWB+AEC+AECXCore+PDLib + TuningDataManager from %s\n", lib_dir);
	fflush(stderr);
	return 0;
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
cam3ad_handle_reset(cam3ad_state_t *st, const cam3ad_reset_req_t *req, cam3ad_reset_resp_t *resp)
{
	memset(resp, 0, sizeof(*resp));
	if (!st->libs_loaded) {
		resp->status = -1;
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

	uint32_t sw = (req->sensor_w >= 640u) ? req->sensor_w : 4096u;
	uint32_t sh = (req->sensor_h >= 480u) ? req->sensor_h : 3072u;
	uint32_t line_ns = (req->line_ns >= 1000u) ? req->line_ns : 5333u;
	uint32_t max_lines = (req->frame_lines_max >= 1000u) ? req->frame_lines_max : 65534u;
	float max_gain = (req->gain_unity > 0u && req->gain_max >= req->gain_unity)
	    ? ((float)req->gain_max / (float)req->gain_unity) : 63.75f;
	float fps_min = (req->fps_min >= 5.0f && req->fps_min <= 120.0f) ? req->fps_min : 20.0f;
	float fps_max = (req->fps_max >= fps_min && req->fps_max <= 240.0f) ? req->fps_max : 30.0f;

	st->sensor_w = sw;
	st->sensor_h = sh;
	st->aec_fid = 10u;
	st->awb_fid = 10u;
	st->aec_steps = 0u;
	st->aec_settled_cnt = 0u;
	st->last_aec_exp_ns = req->init_exp_ns > 0u ? req->init_exp_ns : 16665625ULL;
	st->last_aec_gain = req->init_gain >= 1.0f ? req->init_gain : 3.0f;
	st->last_lux = 250.0f;
	st->last_cct = 5000.0f;
	st->last_adrc = 1.0f;
	st->last_dark_boost = 1.0f;

	/* ---- 1. Create & configure Stock AWB with live OV50E40 OTP calibration ---- */
	awb_otp_cal_t otp;
	memset(&otp, 0, sizeof(otp));
	otp.count = 1;
	otp.entries[0].isAvailable = 1;
	otp.entries[0].cct = 5000;
	bool has_awb_otp = req->has_eeprom &&
	    (req->eep.valid_mask & REDWOOD_CAM_EEP_AWB) != 0u &&
	    req->eep.awb_rg > 100u && req->eep.awb_bg > 100u;
	otp.entries[0].rg = has_awb_otp ? ((float)req->eep.awb_rg / 1023.0f) : 0.415445f;
	otp.entries[0].bg = has_awb_otp ? ((float)req->eep.awb_bg / 1023.0f) : 0.472141f;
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
		float afocal = 6.26f;
		wr_u32(awb_sinfo, 0x00, sw);
		wr_u32(awb_sinfo, 0x04, sh);
		wr_f32(awb_sinfo, 0x48, afocal);
		uint32_t awb_role[8] = { 0 };
		uint32_t awb_win[8] = { 0, 0, sw, sh, 0, 0, 0, 0 };
		qti_tlv_in_t awb_sp_e[4] = {
			{ awb_sinfo,     sizeof(awb_sinfo),    2u },
			{ &st->ch_param, sizeof(st->ch_param), 4u },
			{ awb_role,      sizeof(awb_role),     16u },
			{ awb_win,       sizeof(awb_win),      3u },
		};
		qti_tlv_in_list_t awb_sp_l = { awb_sp_e, 4u, 0u };
		(void)awb->SetParam(awb, &awb_sp_l);
		st->awb = awb;
		resp->awb_ready = 1u;
	} else {
		fprintf(stderr, "cam3ad: AWB Create failed rc=%d\n", rc_awb);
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
		float min_gain = 1.0f, fnum = 1.88f, focal = 6.26f;
		uint64_t pclk = 1000000000ULL;
		uint32_t llp = line_ns; /* llp / pclk == line_ns * 1e-9 exact! */
		uint64_t min_exp_ns = (uint64_t)line_ns * 4ULL;
		double iso100 = 1.0;
		wr_u32(sinfo, 0x00, sw);
		wr_u32(sinfo, 0x04, sh);
		wr_u32(sinfo, 0x0c, max_lines);
		wr_f32(sinfo, 0x10, max_gain);
		wr_f32(sinfo, 0x14, min_gain);
		wr_u64(sinfo, 0x18, pclk);
		wr_u32(sinfo, 0x20, llp);
		wr_u32(sinfo, 0x30, sw);
		wr_u32(sinfo, 0x34, sh);
		wr_f32(sinfo, 0x3c, fnum);
		wr_f32(sinfo, 0x48, focal);
		wr_u64(sinfo, 0x50, min_exp_ns);
		memcpy(sinfo + 0x88, &iso100, sizeof(iso100));

		uint32_t pipe_delay = 2u; /* matches hdr[2] = fid + 2u */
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

	/* ---- 3. Initialize Stock PDLib (4096x3072 2PD mode) ---- */
	if (sw == 4096u && sh == 3072u) {
		if (cam3ad_init_pdlib(st, &req->eep, req->has_eeprom != 0u) == 0) {
			resp->pdlib_ready = 1u;
		}
	} else if (st->pd != NULL) {
		resp->pdlib_ready = 1u;
	}

	st->sessions++;
	resp->status = (resp->awb_ready || resp->aec_ready) ? 0 : -2;
	fprintf(stderr, "cam3ad: RESET session=#%u %ux%u line=%uns fps=[%.1f..%.1f] maxG=%.2fx otp=(%.4f,%.4f) ready(awb=%u aec=%u pd=%u)\n",
	    st->sessions, sw, sh, line_ns, fps_min, fps_max, max_gain,
	    resp->otp_rg, resp->otp_bg, resp->awb_ready, resp->aec_ready, resp->pdlib_ready);
	fflush(stderr);
}

static void
expand_bg_grid(const cam3ad_bg_cell_t in[CAM3AD_BG_CELLS], awb_bg_grid_56_t out[CAM3AD_BG_CELLS], float scale)
{
	const bool do_scale = (fabsf(scale - 1.0f) > 0.005f);
	for (uint32_t i = 0; i < CAM3AD_BG_CELLS; i++) {
		uint64_t rs = in[i].r_sum;
		uint64_t bs = in[i].b_sum;
		uint64_t grs = in[i].gr_sum;
		uint64_t gbs = in[i].gb_sum;
		if (do_scale) {
			uint64_t max_sum = (uint64_t)in[i].valid_cnt * 16383ULL;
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
		out[i].rCount = in[i].valid_cnt;
		out[i].bCount = in[i].valid_cnt;
		out[i].grCount = in[i].valid_cnt;
		out[i].gbCount = in[i].valid_cnt;
		out[i].satCount = in[i].sat_cnt;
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
	slots[0].channelColor[0] = 5; /* Y (Luma) channel matching BhistY */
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

	/* Unscaled 14-bit AWBBG for AWB; EV-bias-scaled AWBBG for AEC when user drags EV slider */
	float bias = (isfinite(req->exposure_bias) && req->exposure_bias >= 0.125f && req->exposure_bias <= 8.0f)
	    ? req->exposure_bias : 1.0f;
	expand_bg_grid(req->grid, st->awb_grid, 1.0f);

	awb_bg_stats_slot_t slots[4];
	/* ---- 1. Stock AEC + AECXCore ---- */
	if ((req->flags & CAM3AD_F_RUN_AEC) != 0u && st->aec != NULL) {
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

		awb_bg_grid_56_t *aec_buf = st->awb_grid;
		if (fabsf(total_scale - 1.0f) > 0.01f) {
			expand_bg_grid(req->grid, st->aec_grid, total_scale);
			aec_buf = st->aec_grid;
		}
		fill_bg_slots(slots, aec_buf, st->sensor_w, st->sensor_h);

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
		aec_bhist_slot_t bhist_slots[4];
		if (has_bhist) {
			cam3ad_remap_bhist_y(req->bhist_y, st->aec_bhist, total_scale);
			fill_bhist_slots(bhist_slots, st->aec_bhist);
		}

		qti_tlv_in_t fid_e = { &fid, sizeof(fid), 41u };
		qti_tlv_in_list_t fid_l = { &fid_e, 1u, 0u };
		(void)st->aec->SetParam(st->aec, &fid_l);

		uint64_t hdr[3] = { fid, fid, fid + 2u };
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
		if (rc_aec == 0 && exp_items[0].exposureTimeNs >= 10000ULL &&
		    isfinite(exp_items[0].linearGain) && exp_items[0].linearGain >= 0.99f) {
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

			double prev_ev = (double)st->last_aec_exp_ns * (double)st->last_aec_gain;
			double next_ev = (double)exp_items[0].exposureTimeNs * (double)exp_items[0].linearGain;
			if (st->aec_steps > 0u && prev_ev > 1.0 && fabs(next_ev - prev_ev) <= 0.035 * prev_ev) {
				st->aec_settled_cnt++;
			} else {
				st->aec_settled_cnt = 0u;
			}
			st->aec_steps++;
			st->last_aec_exp_ns = exp_items[0].exposureTimeNs;
			st->last_aec_gain = exp_items[0].linearGain;
			st->aec_hist_ev[(fid + 2u) & 15u] = next_ev;
			if (isfinite(lux) && lux >= 0.0f && lux <= 800.0f) {
				st->last_lux = lux;
			}

			resp->aec_valid = 1u;
			resp->next_exp_ns = exp_items[0].exposureTimeNs;
			resp->next_gain = exp_items[0].linearGain;
			resp->adrc_gain = adrc;
			st->last_adrc = adrc;
			st->last_dark_boost = dark_boost;
			resp->digital_gain = dg;
			resp->lux_index = st->last_lux;
			resp->avg_luma = isfinite(avg_luma) ? avg_luma : 0.0f;
			resp->iso = iso;
			resp->aec_settled = (st->aec_settled_cnt >= 1u) ? 1u : 0u;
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
				st->last_cct = (float)resp->cct;
				resp->awb_decision = dec;
				resp->awb_state = state;
			}
		}
	}

	/* ---- 3. Live Stock 2D (LuxIndex x CCT) cc14_ipe_v2 3x3 CCM + LTM ADRC gain ---- */
	if (st->cc14.loaded) {
		if (cam3ad_cc14_eval(&st->cc14, st->last_lux, st->last_cct, false, resp->ccm)) {
			resp->has_ccm = 1u;
		}
	}
	resp->ltm_gain = st->last_adrc;
	resp->ltm_dark_boost = st->last_dark_boost;

	st->frames_3a++;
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

	/* Stock Android camx_r1_verb.log verified polarity:
	 *   Negative PDLib defocus moves HAF step down toward macro -> DW9784 DAC increases (+DAC = macro). */
	resp->status = (rc == 0) ? 0 : -3;
	resp->pd_rc = rc;
	resp->proc_result = proc_res;
	resp->defocus_um = defocus_um;
	resp->confidence = conf;
	resp->phase_diff = isfinite(pd_val) ? pd_val : 0.0f;
	resp->defocus_dac = -(float)defocus_um / CAM3AD_ACTUATOR_SENS_UM_PER_DAC;
	st->frames_pd++;
	resp->proc_us = (uint32_t)(mono_us() - t0);
}

static int
setup_pd_shm(cam3ad_state_t *st)
{
	int fd = open(CAM3AD_PD_SHM_PATH, O_RDWR | O_CREAT, 0666);
	if (fd < 0) {
		fprintf(stderr, "cam3ad: open(%s) failed: %s\n", CAM3AD_PD_SHM_PATH, strerror(errno));
		return -1;
	}
	(void)fchmod(fd, 0666);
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
		cam3ad_reset_req_t   reset;
		cam3ad_step_3a_req_t s3a;
		cam3ad_step_pd_req_t spd;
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
	    (hdr.payload_bytes == sizeof(cam3ad_step_3a_req_t) || hdr.payload_bytes == CAM3AD_STEP_3A_REQ_V1_BYTES)) {
		if (read_all(cfd, &req_buf->s3a, hdr.payload_bytes) != 0) return -1;
		if (hdr.payload_bytes == CAM3AD_STEP_3A_REQ_V1_BYTES) {
			req_buf->s3a.flags &= ~CAM3AD_F_HAS_BHIST;
			memset(req_buf->s3a.bhist_y, 0, sizeof(req_buf->s3a.bhist_y));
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
	return -1;
}

static int
run_cli_ping(void)
{
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) return 1;
	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
	(void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	struct sockaddr_un addr;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strncpy(addr.sun_path, CAM3AD_SOCK_PATH, sizeof(addr.sun_path) - 1);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
		fprintf(stderr, "cam3ad --ping: connect(%s) failed: %s\n", CAM3AD_SOCK_PATH, strerror(errno));
		close(fd);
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
	printf("CAM3AD_PING_OK status=%d libs=%u awb=%u aec=%u pdlib=%u sessions=%u f3a=%llu fpd=%llu\n",
	    resp.status, resp.libs_loaded, resp.awb_ready, resp.aec_ready, resp.pdlib_ready,
	    resp.sessions, (unsigned long long)resp.frames_3a, (unsigned long long)resp.frames_pd);
	return (resp.status == 0 && resp.libs_loaded == 1u) ? 0 : 4;
}

static int
run_selftest(cam3ad_state_t *st)
{
	cam3ad_reset_req_t rr;
	cam3ad_reset_resp_t rresp;
	memset(&rr, 0, sizeof(rr));
	rr.sensor_id = 1u; rr.sensor_w = 4096u; rr.sensor_h = 3072u;
	rr.line_ns = 5333u; rr.frame_lines_min = 6250u; rr.frame_lines_max = 65534u; rr.margin = 16u;
	rr.gain_unity = 256u; rr.gain_max = 16320u; rr.fps_min = 20.0f; rr.fps_max = 30.0f;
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
	printf("%s aec(ok=%u lux=%.1f iso=%u et=%.2fms g=%.2fx adrc=%.2f) hdr(ok=%u lux=%.1f iso=%u adrc=%.2f db=%.2f) awb(ok=%u wb=%.3f/%.3f/%.3f cct=%uK st=%u) ccm(ok=%u diag=%.3f/%.3f/%.3f) pd_ready=%u us=%u\n",
	    (resp3a.aec_valid && resp3a.awb_valid && resp3a.has_ccm && rresp.pdlib_ready && hdr_ok)
	        ? "CAM3AD_SELFTEST_PASS" : "CAM3AD_SELFTEST_FAIL",
	    resp3a.aec_valid, resp3a.lux_index, resp3a.iso,
	    (double)resp3a.next_exp_ns * 1e-6, resp3a.next_gain, resp3a.adrc_gain,
	    resp_hdr.aec_valid, resp_hdr.lux_index, resp_hdr.iso, resp_hdr.adrc_gain, resp_hdr.ltm_dark_boost,
	    resp3a.awb_valid, resp3a.wb_r, resp3a.wb_g, resp3a.wb_b, resp3a.cct, resp3a.awb_state,
	    resp3a.has_ccm, resp3a.ccm[0], resp3a.ccm[4], resp3a.ccm[8],
	    rresp.pdlib_ready, resp3a.proc_us);
	return (resp3a.aec_valid && resp3a.awb_valid && resp3a.has_ccm && rresp.pdlib_ready && hdr_ok) ? 0 : 2;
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

int
main(int argc, char **argv)
{
	const char *arg_dir = NULL;
	bool do_ping = false, do_selftest = false, verbose = false;
	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--ping") == 0) do_ping = true;
		else if (strcmp(argv[i], "--selftest") == 0) do_selftest = true;
		else if (strcmp(argv[i], "--verbose") == 0) verbose = true;
		else if (argv[i][0] != '-') arg_dir = argv[i];
	}
	if (do_ping) {
		return run_cli_ping();
	}

	/* Defense-in-depth alongside com.apple.jetsamproperties.V53.plist: raise own jetsam limit to 256 MB
	 * BEFORE loading 22.7 MB of stock QTI vendor libraries. */
	(void)memorystatus_control(CAM3AD_MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT, (int32_t)getpid(), 256u, NULL, 0u);
	(void)memorystatus_control(CAM3AD_MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK, (int32_t)getpid(), 256u, NULL, 0u);

	signal(SIGPIPE, SIG_IGN);
	signal(SIGTERM, term_handler);
	signal(SIGINT, term_handler);
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = crash_handler;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGSEGV, &sa, NULL);
	sigaction(SIGBUS, &sa, NULL);
	sigaction(SIGILL, &sa, NULL);

	cam3ad_state_t *st = calloc(1, sizeof(*st));
	if (st == NULL) return 1;
	st->pd_shm_fd = -1;
	st->verbose = verbose || (getenv("CAM3AD_VERBOSE") != NULL);

	const char *lib_dir = resolve_lib_dir(arg_dir);
	if (cam3ad_load_libs(st, lib_dir) != 0) {
		fprintf(stderr, "cam3ad: startup failed (lib_dir=%s); sleeping 30s before exit\n", lib_dir);
		fflush(stderr);
		if (!do_selftest) sleep(30);
		return 2;
	}

	if (do_selftest) {
		return run_selftest(st);
	}

	if (setup_pd_shm(st) != 0) {
		return 3;
	}
	int lfd = setup_listen_sock();
	if (lfd < 0) {
		return 4;
	}

	fprintf(stderr, "cam3ad: ready on %s (pd_shm=%s, pid=%d)\n",
	    CAM3AD_SOCK_PATH, CAM3AD_PD_SHM_PATH, (int)getpid());
	fflush(stderr);

	enum { MAX_CLIENTS = 8 };
	struct pollfd pfds[1 + MAX_CLIENTS];
	pfds[0].fd = lfd;
	pfds[0].events = POLLIN;
	int nfds = 1;

	size_t req_sz = sizeof(cam3ad_step_3a_req_t);
	if (sizeof(cam3ad_reset_req_t) > req_sz) req_sz = sizeof(cam3ad_reset_req_t);
	if (sizeof(cam3ad_step_pd_req_t) > req_sz) req_sz = sizeof(cam3ad_step_pd_req_t);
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
		if (pr == 0) continue;

		if ((pfds[0].revents & POLLIN) != 0) {
			int cfd = accept(lfd, NULL, NULL);
			if (cfd >= 0) {
				struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
				int sock_buf = 131072;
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
	if (st->pd_shm != NULL) munmap(st->pd_shm, CAM3AD_PD_SHM_BYTES);
	if (st->pd_shm_fd >= 0) close(st->pd_shm_fd);
	return 0;
}
