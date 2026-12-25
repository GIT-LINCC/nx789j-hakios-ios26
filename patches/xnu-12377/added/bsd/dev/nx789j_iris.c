/*
 * Character device /dev/redwood-iris for SM8750 Iris VPU v3.5 (encode + decode).
 * Registration and open() perform zero hardware or firmware accesses; hardware
 * bring-up runs lazily on OPEN_SESSION under iris_lock.
 */
#ifndef NX789J_IRIS_HOST_TEST
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <miscfs/devfs/devfs.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/ioccom.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#endif

#include "nx789j_iris_private.h"

struct iris_controller g_iris;

#ifndef NX789J_IRIS_HOST_TEST
static LCK_GRP_DECLARE(iris_lck_grp, "nx789j-iris");
static LCK_MTX_DECLARE(iris_lock, &iris_lck_grp);

static void
iris_lock_acquire(void)
{
	lck_mtx_lock(&iris_lock);
}

static void
iris_lock_release(void)
{
	lck_mtx_unlock(&iris_lock);
}

static int
iris_caller_pid(struct proc *p)
{
	return p != NULL ? proc_pid(p) : 0;
}

static bool
iris_pid_alive(int pid)
{
	if (pid <= 0) {
		return true;
	}
	proc_t p = proc_find(pid);
	if (p != PROC_NULL) {
		proc_rele(p);
		return true;
	}
	return false;
}
#endif /* !NX789J_IRIS_HOST_TEST */

static int
iris_dev_open(dev_t dev __unused, int flags __unused, int devtype __unused, struct proc *p __unused)
{
	return 0;
}

static void
iris_reap_dead_pool_entries_locked(void)
{
	if (g_iris.dma_pool_count == 0u) {
		return;
	}
	for (uint32_t i = 0; i < IRIS_DMA_POOL_MAX; i++) {
		if (g_iris.dma_pool[i].in_use &&
		    g_iris.dma_pool[i].owner_pid > 0 &&
		    !iris_pid_alive(g_iris.dma_pool[i].owner_pid)) {
			int dead_pid = g_iris.dma_pool[i].owner_pid;
			iris_dma_pool_purge_pid(dead_pid);
		}
	}
}

static void
iris_reap_dead_sessions(void)
{
	int saved_owner = iris_dma_get_owner_pid();

	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		struct iris_session *s = &g_iris.sessions[i];
		if (!s->active) {
			continue;
		}
		bool dead_owner = (s->owner_pid > 0 && !iris_pid_alive(s->owner_pid));
		bool retry_retained = (s->closing &&
		    (!s->opened || (g_iris.hw_ready && s->close_retries < IRIS_SESSION_CLOSE_MAX_RETRIES)));
		if (dead_owner || retry_retained) {
			int dead_pid = s->owner_pid;
			iris_say("reaping %s slot=%u pid=%d domain=%u\n",
			    dead_owner ? "orphaned" : "retained-closing",
			    s->session_id, s->owner_pid, s->domain);
			iris_dma_set_owner_pid(0);
			int res = iris_hfi_session_close(s);
			if (res == 0) {
				g_iris.reap_count++;
				memset(s, 0, sizeof(*s));
				if (dead_owner && dead_pid > 0) {
					iris_dma_pool_purge_pid(dead_pid);
				}
			} else {
				if (s->close_retries < 255u) {
					s->close_retries++;
				}
				iris_say("reap retained slot=%u err=%d retries=%u\n",
				    s->session_id, res, (unsigned)s->close_retries);
			}
		}
	}
	iris_reap_dead_pool_entries_locked();
	iris_dma_set_owner_pid(saved_owner);
}

static uint32_t
iris_active_session_count(void)
{
	uint32_t count = 0;

	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		const struct iris_session *s = &g_iris.sessions[i];
		/*
		 * Wave-16/18: do not let a fault-retained closing slot with hw_ready==false
		 * pin RPMh active indefinitely (mirrors Linux qcom-iris runtime PM leak fix).
		 */
		if (s->active && !(s->closing && !g_iris.hw_ready)) {
			count++;
		}
	}
	return count;
}

static uint32_t
iris_calc_active_mc0_bw_kbps_locked(void)
{
	uint64_t total_eff_px = 0ULL;
	uint32_t active = 0u;
	bool need_high = false;

	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		const struct iris_session *s = &g_iris.sessions[i];
		if (!s->active || s->closing) {
			continue;
		}
		if (s->domain == IRIS_DOMAIN_DECODER &&
		    ((s->started_ports & (1u << HFI_PORT_RAW)) != 0u || s->dec_prealloc_hint) &&
		    iris_dec_post_psc_needs_high_bw(s->width, s->height, s->is_10bit)) {
			need_high = true;
		}
		uint32_t fps = (s->domain == IRIS_DOMAIN_ENCODER) ?
		    (s->enc_fps ? s->enc_fps : 30u) :
		    (iris_is_4k_p010(s->width, s->height, s->is_10bit) ? 60u : 30u);
		total_eff_px += iris_session_eff_px_per_sec(s->width, s->height, fps, s->is_10bit);
		active++;
	}
	uint32_t bw = iris_aggregate_mc0_bw_kbps(total_eff_px, active);
	if (need_high && bw < (uint32_t)IRIS_BCM_MC0_BW_HIGH_KBPS) {
		bw = (uint32_t)IRIS_BCM_MC0_BW_HIGH_KBPS;
	}
	return bw;
}

static bool
iris_validate_open_params(const struct iris_session_params *params, int *err_out)
{
	if (params == NULL ||
	    (params->codec_type != IRIS_CODEC_H264 && params->codec_type != IRIS_CODEC_HEVC) ||
	    (params->domain != IRIS_DOMAIN_DECODER && params->domain != IRIS_DOMAIN_ENCODER) ||
	    params->width < IRIS_MIN_DIM || params->width > IRIS_MAX_WIDTH ||
	    params->height < IRIS_MIN_DIM || params->height > IRIS_MAX_HEIGHT ||
	    (params->width & 1u) != 0 || (params->height & 1u) != 0) {
		if (err_out != NULL) *err_out = EINVAL;
		return false;
	}
	if (params->domain == IRIS_DOMAIN_DECODER &&
	    (params->width < IRIS_DEC_MIN_DIM || params->height < IRIS_DEC_MIN_DIM)) {
		if (err_out != NULL) *err_out = EOPNOTSUPP;
		return false;
	}
	if (params->domain == IRIS_DOMAIN_ENCODER) {
		if ((uint64_t)params->width * (uint64_t)params->height > 4096ULL * 2160ULL) {
			if (err_out != NULL) *err_out = EINVAL;
			return false;
		}
		bool want_10bit = ((params->color_full_range & IRIS_COLOR_FLAG_10BIT_P010) != 0u) ||
		    (params->codec_type == IRIS_CODEC_HEVC && params->profile == IRIS_HEVC_PROFILE_MAIN10);
		if (want_10bit && params->codec_type != IRIS_CODEC_HEVC) {
			if (err_out != NULL) *err_out = EOPNOTSUPP;
			return false;
		}
	}
	if (err_out != NULL) *err_out = 0;
	return true;
}

static void
iris_sync_rpmh_activity(void)
{
	if (!g_iris.hw_ready) {
		g_iris.target_mc0_bw_kbps = 0u;
		if (g_iris.rpmh_active) {
			iris_hw_set_rpmh_active(false);
		}
		return;
	}
	uint32_t active = iris_active_session_count();
	if (active == 0u) {
		g_iris.target_mc0_bw_kbps = 0u;
		iris_hw_set_rpmh_active(false);
		return;
	}
	g_iris.target_mc0_bw_kbps = iris_calc_active_mc0_bw_kbps_locked();
	iris_hw_set_rpmh_active(true);
}

static int
iris_dev_close(dev_t dev __unused, int flags __unused, int devtype __unused, struct proc *p)
{
	int pid = iris_caller_pid(p);
	int error = 0;

	iris_lock_acquire();
	/* Device close / process exit: bypass DMA pool caching and purge cached mappings to free RAM. */
	iris_dma_set_owner_pid(0);
	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		struct iris_session *s = &g_iris.sessions[i];
		if (!s->active) {
			continue;
		}
		/*
		 * Wave-16/18: when d_close is invoked with p==NULL (pid==0, e.g. vnode reclaim),
		 * NEVER kill live sessions owned by other active processes; only reap dead
		 * owners, owner_pid==0, or retained-closing slots within retry budget.
		 */
		bool dead_owner = (s->owner_pid > 0 && !iris_pid_alive(s->owner_pid));
		bool match = (pid > 0) ?
		    (s->owner_pid == pid || dead_owner) :
		    (s->owner_pid == 0 || dead_owner ||
		     (s->closing && s->close_retries < IRIS_SESSION_CLOSE_MAX_RETRIES));
		if (match) {
			int result = iris_hfi_session_close(s);
			if (result == 0) {
				if (dead_owner) {
					g_iris.reap_count++;
				}
				memset(s, 0, sizeof(*s));
			} else {
				if (s->close_retries < 255u) {
					s->close_retries++;
				}
				if (error == 0) {
					error = result;
				}
				iris_say("device close retained slot=%u error=%d\n", s->session_id, result);
			}
		}
	}
	if (pid > 0) {
		iris_dma_pool_purge_pid(pid);
	}
	iris_reap_dead_pool_entries_locked();
	if (iris_active_session_count() == 0u) {
		iris_dma_pool_purge_all();
	}
	iris_sync_rpmh_activity();
	iris_lock_release();
	return error;
}

static int
iris_ioctl_get_info(struct iris_device_info *info)
{
	struct iris_device_info out;

	memset(&out, 0, sizeof(out));
	out.version = IRIS_ABI_VERSION;
	out.flags = IRIS_INFO_DEV_PRESENT | IRIS_INFO_ENCODER | IRIS_INFO_HEVC_MAIN10 | IRIS_INFO_DECODER;
	out.max_width = IRIS_MAX_WIDTH;
	out.max_height = IRIS_MAX_HEIGHT;

	if (iris_hw_probe_firmware()) {
		out.flags |= IRIS_INFO_FW_PRESENT;
		out.fw_size = g_iris.fw_size;
		out.codecs_mask = IRIS_CODEC_MASK_H264 | IRIS_CODEC_MASK_HEVC;
	}
	if (g_iris.hw_ready) {
		out.flags |= IRIS_INFO_HW_READY;
	}
	*info = out;
	return 0;
}

static int
iris_ioctl_open_session(struct iris_session_params *params, int pid)
{
	int val_err = 0;
	if (!iris_validate_open_params(params, &val_err)) {
		return val_err;
	}
	if (!iris_hw_ensure_ready()) {
		iris_sync_rpmh_activity();
		return EOPNOTSUPP;
	}

	iris_reap_dead_sessions();

	struct iris_session *slot = NULL;
	uint32_t sid = 0;
	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		if (!g_iris.sessions[i].active) {
			slot = &g_iris.sessions[i];
			sid = i + 1u;
			break;
		}
	}
	if (slot == NULL) {
		return EBUSY;
	}

	memset(slot, 0, sizeof(*slot));
	slot->session_id = sid;
	slot->domain = params->domain;
	slot->codec_type = params->codec_type;
	slot->width = params->width;
	slot->height = params->height;
	slot->owner_pid = pid;
	slot->active = true;

	if (slot->domain == IRIS_DOMAIN_ENCODER) {
		uint32_t fps = params->fps ? params->fps : 30u;
		if (fps > 240u) {
			fps = 240u;
		}
		uint32_t clean_color_flags = params->color_full_range &
		    (IRIS_COLOR_RANGE_FULL | IRIS_COLOR_SPACE_MASK | IRIS_COLOR_FLAG_10BIT_P010);
		if ((params->color_full_range & IRIS_COLOR_FLAG_EXACT_CICP) != 0u) {
			clean_color_flags |= params->color_full_range &
			    (IRIS_COLOR_FLAG_EXACT_CICP | IRIS_COLOR_PRIMARIES_MASK |
			     IRIS_COLOR_TRANSFER_MASK | IRIS_COLOR_MATRIX_MASK);
		}
		bool want_10bit = ((clean_color_flags & IRIS_COLOR_FLAG_10BIT_P010) != 0u) ||
		    (slot->codec_type == IRIS_CODEC_HEVC && params->profile == IRIS_HEVC_PROFILE_MAIN10);
		uint32_t bitrate = params->bitrate_bps;
		if (bitrate == 0) {
			/* Auto target bitrate by resolution, fps & 10-bit HDR10/HLG uplift */
			uint64_t pixels = (uint64_t)slot->width * (uint64_t)slot->height;
			if (pixels >= 3840ULL * 2160ULL) {
				bitrate = fps >= 50u ? 45000000u : 30000000u;
			} else if (pixels >= 1920ULL * 1080ULL) {
				bitrate = fps >= 100u ? 32000000u : (fps >= 50u ? 20000000u : 12000000u);
			} else {
				bitrate = 8000000u;
			}
			if (want_10bit) {
				bitrate = (uint32_t)(((uint64_t)bitrate * 5ULL) / 4ULL);
			}
		}
		if (bitrate < 250000u) {
			bitrate = 250000u;
		}
		if (bitrate > 160000000u) {
			bitrate = 160000000u;
		}
		uint32_t gop = params->gop_frames ? params->gop_frames : fps;
		if (gop > 600u) {
			gop = 600u;
		}
		slot->enc_fps = fps;
		slot->enc_bitrate = bitrate;
		slot->enc_gop = gop;
		slot->enc_rc_mode = params->rc_mode == IRIS_RC_MODE_CBR ? IRIS_RC_MODE_CBR : IRIS_RC_MODE_VBR;
		slot->enc_stage = slot->enc_rc_mode == IRIS_RC_MODE_CBR ? 1u : 2u;
		slot->enc_color_flags = clean_color_flags;
		slot->enc_color_full_range = (clean_color_flags & IRIS_COLOR_RANGE_FULL) ? 1u : 0u;
		slot->enc_profile = params->profile;
		slot->enc_level = params->level;
		slot->is_10bit = want_10bit;
		if (want_10bit) {
			slot->enc_profile = IRIS_HEVC_PROFILE_MAIN10;
			slot->enc_color_flags |= IRIS_COLOR_FLAG_10BIT_P010;
		}
	} else {
		bool dec_10bit = (slot->codec_type == IRIS_CODEC_HEVC) &&
		    (((params->color_full_range & IRIS_COLOR_FLAG_10BIT_P010) != 0u) ||
		     (params->profile == IRIS_HEVC_PROFILE_MAIN10));
		slot->is_10bit = dec_10bit;
		slot->dec_prealloc_hint = iris_dec_should_prealloc_open(slot->codec_type,
		    dec_10bit, params->fps);
		slot->dec_decode_order = (params->color_full_range & IRIS_DEC_FLAG_DECODE_ORDER) != 0u;
	}

	g_iris.target_mc0_bw_kbps = iris_calc_active_mc0_bw_kbps_locked();
	iris_hw_set_rpmh_active(true);

	int err = iris_hfi_session_open(slot);
	if (err != 0) {
		g_iris.last_error = err;
		int cleanup = iris_hfi_session_close(slot);
		if (cleanup == 0) {
			memset(slot, 0, sizeof(*slot));
		} else {
			iris_say("open cleanup retained slot=%u open_err=%d close_err=%d\n", sid, err, cleanup);
		}
		iris_sync_rpmh_activity();
		return cleanup != 0 ? cleanup : err;
	}
	if (slot->domain == IRIS_DOMAIN_ENCODER) {
		g_iris.enc_sessions_opened++;
		if (slot->is_10bit) {
			g_iris.p010_sessions_opened++;
		}
	} else {
		g_iris.dec_sessions_opened++;
	}
	params->session_id = sid;
	return 0;
}

static struct iris_session *
iris_find_session(uint32_t session_id, int pid)
{
	if (session_id == 0 || session_id > IRIS_MAX_SESSIONS) {
		return NULL;
	}
	struct iris_session *s = &g_iris.sessions[session_id - 1u];
	if (!s->active) {
		return NULL;
	}
	if (pid != 0 && s->owner_pid != 0 && s->owner_pid != pid) {
		return NULL;
	}
	return s;
}

static int
iris_dev_ioctl(dev_t dev __unused, u_long cmd, caddr_t data, int flags __unused, struct proc *p)
{
	if (data == NULL) {
		switch (cmd) {
		case IRIS_IOC_GET_INFO:
		case IRIS_IOC_OPEN_SESSION:
		case IRIS_IOC_DECODE_FRAME:
		case IRIS_IOC_ENCODE_FRAME:
		case IRIS_IOC_SET_ENC_PARAM:
		case IRIS_IOC_FLUSH_SESSION:
		case IRIS_IOC_CLOSE_SESSION:
			return EINVAL;
		default:
			return ENOTTY;
		}
	}

	int pid = iris_caller_pid(p);
	int err = 0;
	iris_lock_acquire();
	iris_dma_set_owner_pid(pid);
	switch (cmd) {
	case IRIS_IOC_GET_INFO:
		err = iris_ioctl_get_info((struct iris_device_info *)data);
		break;
	case IRIS_IOC_OPEN_SESSION:
		err = iris_ioctl_open_session((struct iris_session_params *)data, pid);
		break;
	case IRIS_IOC_DECODE_FRAME: {
		struct iris_decode_frame *req = (struct iris_decode_frame *)data;
		struct iris_session *s = iris_find_session(req->session_id, pid);
		err = (s != NULL && s->domain == IRIS_DOMAIN_DECODER) ? iris_hfi_decode_frame(s, req) : EINVAL;
		break;
	}
	case IRIS_IOC_ENCODE_FRAME: {
		struct iris_encode_frame *req = (struct iris_encode_frame *)data;
		struct iris_session *s = iris_find_session(req->session_id, pid);
		err = (s != NULL && s->domain == IRIS_DOMAIN_ENCODER) ? iris_hfi_encode_frame(s, req) : EINVAL;
		break;
	}
	case IRIS_IOC_SET_ENC_PARAM: {
		const struct iris_enc_runtime_params *req = (const struct iris_enc_runtime_params *)data;
		struct iris_session *s = iris_find_session(req->session_id, pid);
		err = (s != NULL && s->domain == IRIS_DOMAIN_ENCODER) ?
		    iris_hfi_enc_set_runtime_params(s, req) : EINVAL;
		if (err == 0 && (req->flags & IRIS_ENC_RT_FLAG_SET_FPS) != 0u) {
			iris_sync_rpmh_activity();
		}
		break;
	}
	case IRIS_IOC_FLUSH_SESSION: {
		uint32_t sid = *(const uint32_t *)data;
		struct iris_session *s = iris_find_session(sid, pid);
		err = (s != NULL) ? iris_hfi_session_flush(s) : EINVAL;
		break;
	}
	case IRIS_IOC_CLOSE_SESSION: {
		uint32_t sid = *(const uint32_t *)data;
		struct iris_session *s = iris_find_session(sid, pid);
		if (s == NULL) {
			err = EINVAL;
		} else {
			err = iris_hfi_session_close(s);
			if (err == 0) {
				memset(s, 0, sizeof(*s));
			} else {
				iris_say("ioctl close retained slot=%u error=%d\n", sid, err);
			}
			if (iris_active_session_count() > 0u || g_iris.dma_pool_count > 0u) {
				iris_reap_dead_sessions();
			}
			iris_sync_rpmh_activity();
		}
		break;
	}
	default:
		err = ENOTTY;
		break;
	}
	if (err != 0) {
		g_iris.last_error = err;
	}
	iris_lock_release();
	return err;
}

static uint32_t
iris_count_session_dma_live_locked(void)
{
	uint32_t live = iris_dma_pool_live_count();

	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		const struct iris_session *s = &g_iris.sessions[i];
		if (s->bitstream.kva != 0) live++;
		if (s->intern_slab.kva != 0) live++;
		if (s->intern_bin.kva != 0) live++;
		if (s->intern_comv.kva != 0) live++;
		if (s->intern_non_comv.kva != 0) live++;
		if (s->intern_line.kva != 0) live++;
		if (s->intern_persist.kva != 0) live++;
		if (s->intern_dpb.kva != 0) live++;
		for (uint32_t j = 0; j < IRIS_ENC_BS_POOL_COUNT; j++) {
			if (s->enc_bs[j].kva != 0) live++;
		}
		for (uint32_t j = 0; j < IRIS_RAW_POOL_MAX; j++) {
			if (s->raw[j].kva != 0) live++;
		}
	}
	return live;
}

size_t
iris_format_diag(char *buf, size_t cap)
{
	uint32_t active = 0, dma_live = 0;
	uint64_t enc_frames = 0, enc_avg_us = 0, dec_frames = 0, dec_avg_us = 0;
	uint32_t enc_max_us = 0, dec_max_us = 0, enc_sess = 0, dec_sess = 0;
	uint32_t mc0_kbps = 0, bringup_us = 0, rpmh_drops = 0, reaped = 0, cmdq_bp = 0;
	uint32_t rec = 0, rec_fail = 0, fault_code = 0;
	bool fw = false, hw = false, rpmh_act = false, uc_nc = false;
	char sfr_copy[96];
	int last_err = 0;
	int n;

	if (buf == NULL || cap == 0) {
		return 0;
	}
	sfr_copy[0] = '\0';
	iris_lock_acquire();
	fw = g_iris.fw_present;
	hw = g_iris.hw_ready;
	rpmh_act = g_iris.rpmh_active;
	uc_nc = g_iris.uc_nc_ready;
	enc_sess = g_iris.enc_sessions_opened;
	dec_sess = g_iris.dec_sessions_opened;
	enc_frames = g_iris.enc_frames_total;
	enc_avg_us = enc_frames > 0 ? (g_iris.enc_us_total / enc_frames) : 0;
	enc_max_us = g_iris.enc_us_max;
	dec_frames = g_iris.dec_frames_total;
	dec_avg_us = dec_frames > 0 ? (g_iris.dec_us_total / dec_frames) : 0;
	dec_max_us = g_iris.dec_us_max;
	last_err = g_iris.last_error;
	mc0_kbps = g_iris.mc0_bw_kbps;
	bringup_us = g_iris.bringup_us;
	rpmh_drops = g_iris.rpmh_drops;
	reaped = g_iris.reap_count;
	cmdq_bp = g_iris.cmdq_backpressure;
	rec = g_iris.recovery_count;
	rec_fail = g_iris.recovery_fail_count;
	fault_code = g_iris.last_fault_code;
	memcpy(sfr_copy, g_iris.last_sfr, sizeof(sfr_copy));
	sfr_copy[sizeof(sfr_copy) - 1u] = '\0';
	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		if (g_iris.sessions[i].active) {
			active++;
		}
	}
	dma_live = iris_count_session_dma_live_locked();
	iris_lock_release();

	n = snprintf(buf, cap,
	    "fw=%u hw=%u active=%u enc_sess=%u enc_frames=%llu enc_avg_us=%llu enc_max_us=%u dec_sess=%u dec_frames=%llu last_err=%d dec_avg_us=%llu dec_max_us=%u rpmh_active=%u dma_live=%u mc0_kbps=%u bringup_us=%u rpmh_drops=%u reaped=%u cmdq_bp=%u uc_nc=%u rec=%u rec_fail=%u fault_code=0x%x sfr=%s",
	    fw ? 1u : 0u, hw ? 1u : 0u, active, enc_sess,
	    (unsigned long long)enc_frames, (unsigned long long)enc_avg_us, enc_max_us,
	    dec_sess, (unsigned long long)dec_frames, last_err,
	    (unsigned long long)dec_avg_us, dec_max_us, rpmh_act ? 1u : 0u, dma_live,
	    mc0_kbps, bringup_us, rpmh_drops, reaped, cmdq_bp,
	    uc_nc ? 1u : 0u, rec, rec_fail, fault_code,
	    sfr_copy[0] != '\0' ? sfr_copy : "none");
	if (n < 0) {
		buf[0] = '\0';
		return 0;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

size_t
iris_format_stats(char *buf, size_t cap)
{
	uint32_t active = 0, dma_live = 0;
	uint32_t enc_sess = 0, dec_sess = 0, p010_sess = 0;
	uint64_t enc_frames = 0, dec_frames = 0, p010_enc = 0, p010_dec = 0;
	uint32_t faults = 0, hangs = 0, timeouts = 0, oob_drops = 0, corrupt_frames = 0;
	uint32_t smmu_tables = 0, smmu_l3_batches = 0, smmu_tlb_syncs = 0, smmu_tlb_fails = 0;
	uint64_t smmu_pages_mapped = 0, dma_pool_hits = 0;
	uint32_t mc0_kbps = 0, cmdq_bp = 0, msgq_drops = 0, reaped = 0;
	uint32_t rec = 0, rec_fail = 0;
	bool fw = false, hw = false, rpmh_act = false, uc_nc = false;
	int last_err = 0;
	int n;

	if (buf == NULL || cap == 0) {
		return 0;
	}
	iris_lock_acquire();
	fw = g_iris.fw_present;
	hw = g_iris.hw_ready;
	rpmh_act = g_iris.rpmh_active;
	uc_nc = g_iris.uc_nc_ready;
	enc_sess = g_iris.enc_sessions_opened;
	dec_sess = g_iris.dec_sessions_opened;
	p010_sess = g_iris.p010_sessions_opened;
	enc_frames = g_iris.enc_frames_total;
	dec_frames = g_iris.dec_frames_total;
	p010_enc = g_iris.p010_enc_frames_total;
	p010_dec = g_iris.p010_dec_frames_total;
	faults = g_iris.fault_count;
	hangs = g_iris.hang_count;
	timeouts = g_iris.timeout_count;
	oob_drops = g_iris.oob_drop_count;
	corrupt_frames = g_iris.corrupt_frame_count;
	rec = g_iris.recovery_count;
	rec_fail = g_iris.recovery_fail_count;
	smmu_tables = g_iris.table_count;
	smmu_l3_batches = g_iris.smmu_l3_batches;
	smmu_pages_mapped = g_iris.smmu_pages_mapped;
	smmu_tlb_syncs = g_iris.smmu_tlb_syncs;
	smmu_tlb_fails = g_iris.smmu_tlb_fails;
	dma_pool_hits = g_iris.dma_pool_hits;
	mc0_kbps = g_iris.mc0_bw_kbps;
	cmdq_bp = g_iris.cmdq_backpressure;
	msgq_drops = g_iris.msgq_drops;
	reaped = g_iris.reap_count;
	last_err = g_iris.last_error;
	for (uint32_t i = 0; i < IRIS_MAX_SESSIONS; i++) {
		if (g_iris.sessions[i].active) {
			active++;
		}
	}
	dma_live = iris_count_session_dma_live_locked();
	iris_lock_release();

	n = snprintf(buf, cap,
	    "fw=%u hw=%u active=%u enc_sess=%u dec_sess=%u p010_sess=%u enc_frames=%llu dec_frames=%llu p010_enc=%llu p010_dec=%llu faults=%u hangs=%u timeouts=%u oob_drops=%u corrupt_frames=%u smmu_tables=%u smmu_l3_batches=%u smmu_pages_mapped=%llu smmu_tlb_syncs=%u smmu_tlb_fails=%u dma_live=%u rpmh_active=%u mc0_kbps=%u cmdq_bp=%u msgq_drops=%u reaped=%u last_err=%d dma_pool_hits=%llu uc_nc=%u rec=%u rec_fail=%u",
	    fw ? 1u : 0u, hw ? 1u : 0u, active, enc_sess, dec_sess, p010_sess,
	    (unsigned long long)enc_frames, (unsigned long long)dec_frames,
	    (unsigned long long)p010_enc, (unsigned long long)p010_dec,
	    faults, hangs, timeouts, oob_drops, corrupt_frames,
	    smmu_tables, smmu_l3_batches, (unsigned long long)smmu_pages_mapped,
	    smmu_tlb_syncs, smmu_tlb_fails, dma_live, rpmh_act ? 1u : 0u,
	    mc0_kbps, cmdq_bp, msgq_drops, reaped, last_err,
	    (unsigned long long)dma_pool_hits, uc_nc ? 1u : 0u, rec, rec_fail);
	if (n < 0) {
		buf[0] = '\0';
		return 0;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

#ifndef NX789J_IRIS_HOST_TEST

static int
sysctl_nx789j_iris_diag(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[640];

	(void)iris_format_diag(buf, sizeof(buf));
	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_iris_diag, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_iris_diag, "A", "NX789J SM8750 Iris VPU v3.5 diagnostics");

static int
sysctl_nx789j_iris_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[640];

	(void)iris_format_stats(buf, sizeof(buf));
	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_iris_stats, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_iris_stats, "A", "NX789J SM8750 Iris VPU v3.5 telemetry statistics");

static const struct cdevsw iris_cdevsw = {
	.d_open = iris_dev_open,
	.d_close = iris_dev_close,
	.d_read = eno_rdwrt,
	.d_write = eno_rdwrt,
	.d_ioctl = iris_dev_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_select = eno_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0
};

void
nx789j_iris_init(void)
{
	static bool initialized = false;

	if (initialized) {
		return;
	}
	initialized = true;

	int major = cdevsw_add(-1, &iris_cdevsw);
	if (major >= 0) {
		if (devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "redwood-iris") != NULL) {
			iris_say("/dev/redwood-iris registered (SM8750 Iris VPU v3.5 lazy)\n");
		} else {
			iris_say("warning: failed to create /dev/redwood-iris\n");
		}
	} else {
		iris_say("warning: failed to allocate cdevsw major for iris\n");
	}
}

#endif /* !NX789J_IRIS_HOST_TEST */
