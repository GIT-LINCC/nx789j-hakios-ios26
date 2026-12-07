/*
 * redwood_fingerprint.c -- NX789J (SM8750) under-display optical fingerprint Phase F1 driver.
 *
 * Clean-room XNU-12377 implementation strictly honoring hardware & security boundaries:
 *   1. Hardware topology verified directly from nx789j-stock.dts, getevent.txt, and
 *      vendor-periph-dump/modem/firmware_mnt_ls.txt:
 *        - Goodix under-display optical sensor (goodix,fingerprint), NOT ultrasonic.
 *        - HLOS-owned TLMM GPIOs: PWR=214 (active high), RST=78 (active high), IRQ=99 (active low).
 *        - Physical SPI bus (qcom,qup-id=3, 4.8 MHz) is Qualcomm TrustZone AC_TZ exclusive
 *          and driven exclusively by the signed 13.95 MiB QSEE TA goodixfp.mdt.
 *        - Optical fingerprint touch circle: center (608, 2024) px, radius 120 px on 1216x2688.
 *        - Panel HBM illumination DBV: 0x0FE0 with hard 1500 ms OLED burn-in shutoff ceiling.
 *   2. Zero unsafe TZ SPI MMIO reads/writes: any non-secure SPI probe attempt is deterministically
 *      rejected with EACCES and logged in tz_spi_denied_count.
 *   3. Zero boot-time sensor power-on, zero dynamic heap allocation, zero ml_io_unmap,
 *      zero kernel floating-point / NEON instructions (FP_ARITH=0), lockless sleep-free quiesce.
 *   4. Exposes /dev/redwood-fp (64-byte event ABI + ioctl) and sysctl hw.nx789j_fp_probe /
 *      hw.nx789j_fp_hbm_en.
 */

#include "redwood_fingerprint.h"

#ifdef KERNEL
#include <kern/clock.h>
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <mach/vm_param.h>
#include <miscfs/devfs/devfs.h>
#include <pexpert/pexpert.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/ioccom.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include <vm/memory_types.h>
#include <vm/vm_kern.h>
#include <vm/vm_kern_xnu.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_unmappable(vm_offset_t phys_addr, vm_size_t size, unsigned int flags);
extern void FlushPoC_DcacheRegion(vm_offset_t va, size_t length);
extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
extern uint32_t hakios_dada_panel_get_brightness(void) __attribute__((weak));
extern bool hakios_dada_panel_set_brightness(uint32_t dbv) __attribute__((weak));
#else
#include <errno.h>
#include <stdio.h>
#include <string.h>
#ifndef EINVAL
#define EINVAL 22
#endif
#ifndef EACCES
#define EACCES 13
#endif
#ifndef ENODEV
#define ENODEV 19
#endif
#ifndef EAGAIN
#define EAGAIN 35
#endif
#endif

/* ========================================================================== *
 * Section 1: Pure-integer UFP geometry & zero-heap 64-byte event ring        *
 * ========================================================================== */

bool
rw_fp_ufp_hit_test(uint16_t x_px, uint16_t y_px, uint16_t major_px)
{
	int32_t dx, dy;
	uint32_t dist2, rad2;

	if (x_px >= RW_FP_PANEL_WIDTH_PX || y_px >= RW_FP_PANEL_HEIGHT_PX) {
		return false;
	}
	if (major_px > 0u && major_px < RW_FP_UFP_MIN_MAJOR_PX) {
		return false; /* reject tiny stray noise touches */
	}
	dx = (int32_t)x_px - (int32_t)RW_FP_UFP_CENTER_X_PX;
	dy = (int32_t)y_px - (int32_t)RW_FP_UFP_CENTER_Y_PX;
	dist2 = (uint32_t)(dx * dx) + (uint32_t)(dy * dy);
	rad2 = RW_FP_UFP_RADIUS_PX * RW_FP_UFP_RADIUS_PX;
	return dist2 <= rad2;
}

void
rw_fp_ring_reset(struct rw_fp_ring *r)
{
	if (r != NULL) {
		memset(r, 0, sizeof(*r));
	}
}

void
rw_fp_ring_push(struct rw_fp_ring *r, struct redwood_fp_event *ev)
{
	if (r == NULL || ev == NULL) {
		return;
	}
	if ((r->tail - r->head) >= RW_FP_EVT_RING_CAP) {
		r->head++;
		r->drops++;
		for (uint32_t i = 0u; i < RW_FP_MAX_READERS; i++) {
			if (r->readers[i].active &&
			    (r->tail - r->readers[i].head) >= RW_FP_EVT_RING_CAP) {
				r->readers[i].head = r->head;
			}
		}
	}
	ev->magic = RW_FP_EVENT_MAGIC;
	ev->version = RW_FP_EVENT_VERSION;
	ev->seq = ++r->seq;
	r->evts[r->tail & (RW_FP_EVT_RING_CAP - 1u)] = *ev;
	r->tail++;
}

bool
rw_fp_ring_pop(struct rw_fp_ring *r, struct redwood_fp_event *out)
{
	if (r == NULL || out == NULL || r->head == r->tail) {
		return false;
	}
	*out = r->evts[r->head & (RW_FP_EVT_RING_CAP - 1u)];
	r->head++;
	return true;
}

static struct rw_fp_reader_slot *
fp_ring_find_or_alloc_reader(struct rw_fp_ring *r, int32_t pid)
{
	uint32_t free_idx = RW_FP_MAX_READERS;
	uint32_t lru_idx = 0u;
	uint32_t lru_seq = 0xFFFFFFFFu;

	for (uint32_t i = 0u; i < RW_FP_MAX_READERS; i++) {
		if (r->readers[i].active && r->readers[i].pid == pid) {
			r->readers[i].last_use_seq = ++r->reader_use_seq;
			return &r->readers[i];
		}
		if (!r->readers[i].active && free_idx == RW_FP_MAX_READERS) {
			free_idx = i;
		}
		if (r->readers[i].active && r->readers[i].last_use_seq <= lru_seq) {
			lru_seq = r->readers[i].last_use_seq;
			lru_idx = i;
		}
	}
	uint32_t dst = (free_idx < RW_FP_MAX_READERS) ? free_idx : lru_idx;
	r->readers[dst].active = true;
	r->readers[dst].pid = pid;
	r->readers[dst].head = r->head;
	r->readers[dst].last_use_seq = ++r->reader_use_seq;
	return &r->readers[dst];
}

bool
rw_fp_ring_has_pending_for_pid(struct rw_fp_ring *r, int32_t pid)
{
	struct rw_fp_reader_slot *sl;

	if (r == NULL) {
		return false;
	}
	if (pid <= 0) {
		return r->head != r->tail;
	}
	sl = fp_ring_find_or_alloc_reader(r, pid);
	if ((r->tail - sl->head) > RW_FP_EVT_RING_CAP) {
		sl->head = r->head;
	}
	return sl->head != r->tail;
}

bool
rw_fp_ring_pop_for_pid(struct rw_fp_ring *r, int32_t pid, struct redwood_fp_event *out)
{
	struct rw_fp_reader_slot *sl;

	if (r == NULL || out == NULL) {
		return false;
	}
	if (pid <= 0) {
		return rw_fp_ring_pop(r, out);
	}
	sl = fp_ring_find_or_alloc_reader(r, pid);
	if ((r->tail - sl->head) > RW_FP_EVT_RING_CAP) {
		sl->head = r->head;
	}
	if (sl->head == r->tail) {
		return false;
	}
	*out = r->evts[sl->head & (RW_FP_EVT_RING_CAP - 1u)];
	sl->head++;
	return true;
}

void
rw_fp_ring_release_pid(struct rw_fp_ring *r, int32_t pid)
{
	if (r == NULL || pid <= 0) {
		return;
	}
	for (uint32_t i = 0u; i < RW_FP_MAX_READERS; i++) {
		if (r->readers[i].active && r->readers[i].pid == pid) {
			r->readers[i].active = false;
			r->readers[i].pid = 0;
			r->readers[i].head = 0u;
			r->readers[i].last_use_seq = 0u;
		}
	}
}

/* ========================================================================== *
 * Section 2: Phase F1 power/reset/IRQ, TZ boundary guard & HBM state machine *
 * ========================================================================== */

static uint32_t
fp_state_flags(const struct rw_fp_state *st)
{
	uint32_t f = 0u;
	if (st->hbm_active) {
		f |= (1u << 0);
	}
	if (st->power_state == (uint32_t)RW_FP_PWR_ON_IDLE ||
	    st->power_state == (uint32_t)RW_FP_PWR_ACTIVE_CAPTURE) {
		f |= (1u << 1);
	}
	if (st->last_irq_low) {
		f |= (1u << 2);
	}
	return f;
}

static void
fp_emit(struct rw_fp_ring *ring, const struct rw_fp_state *st, uint16_t type,
    uint64_t now_ms, uint64_t ts_abs, uint32_t dwell_ms)
{
	struct redwood_fp_event ev;

	if (ring == NULL || st == NULL) {
		return;
	}
	memset(&ev, 0, sizeof(ev));
	ev.type = type;
	ev.timestamp_abs = ts_abs;
	ev.mono_ms = now_ms;
	ev.x_px = st->last_x_px;
	ev.y_px = st->last_y_px;
	ev.major_px = st->last_major_px;
	ev.dbv_value = (uint16_t)st->current_dbv;
	ev.dwell_ms = dwell_ms;
	ev.flags = fp_state_flags(st);
	rw_fp_ring_push(ring, &ev);
}

static void
fp_hbm_disable(struct rw_fp_state *st, struct rw_fp_ring *ring,
    const struct rw_fp_hw_ops *ops, void *ops_ctx,
    bool timed_out, uint64_t now_ms, uint64_t ts_abs)
{
	if (!st->hbm_active) {
		return;
	}
	st->hbm_active = false;
	if (ops != NULL && ops->panel_set_dbv != NULL && st->saved_dbv > 0u) {
		(void)ops->panel_set_dbv(ops_ctx, st->saved_dbv);
		st->current_dbv = st->saved_dbv;
	}
	if (timed_out) {
		st->hbm_timeout_count++;
		fp_emit(ring, st, (uint16_t)RW_FP_EVT_HBM_TIMEOUT, now_ms, ts_abs,
		    (now_ms >= st->hbm_on_ms) ? (uint32_t)(now_ms - st->hbm_on_ms) : 0u);
	} else {
		fp_emit(ring, st, (uint16_t)RW_FP_EVT_HBM_OFF, now_ms, ts_abs,
		    (now_ms >= st->hbm_on_ms) ? (uint32_t)(now_ms - st->hbm_on_ms) : 0u);
	}
}

static void
fp_hbm_enable_if_allowed(struct rw_fp_state *st, struct rw_fp_ring *ring,
    const struct rw_fp_hw_ops *ops, void *ops_ctx,
    uint64_t now_ms, uint64_t ts_abs)
{
	if (!st->hbm_policy_enabled || st->hbm_active) {
		return;
	}
	/* Never force OLED bright pulse while panel is off/suspended */
	if (ops != NULL && ops->panel_is_off != NULL && ops->panel_is_off(ops_ctx)) {
		return;
	}
	if (ops != NULL && ops->panel_get_dbv != NULL) {
		uint32_t cur = ops->panel_get_dbv(ops_ctx);
		st->saved_dbv = (cur > 0u && cur < RW_FP_HBM_DBV) ? cur : 0x03FFu;
	} else {
		st->saved_dbv = 0x03FFu;
	}
	if (ops != NULL && ops->panel_set_dbv != NULL) {
		if (!ops->panel_set_dbv(ops_ctx, RW_FP_HBM_DBV)) {
			return;
		}
	}
	st->current_dbv = RW_FP_HBM_DBV;
	st->hbm_active = true;
	st->hbm_on_ms = now_ms;
	st->hbm_on_count++;
	fp_emit(ring, st, (uint16_t)RW_FP_EVT_HBM_ON, now_ms, ts_abs, 0u);
}

void
rw_fp_state_reset(struct rw_fp_state *st)
{
	if (st == NULL) {
		return;
	}
	memset(st, 0, sizeof(*st));
	st->initialized = true;
	st->spi_tz_exclusive = (RW_FP_SPI_TZ_EXCLUSIVE != 0u);
	st->hbm_policy_enabled = false; /* strict opt-in */
	st->hbm_max_pulse_ms = RW_FP_HBM_DEFAULT_MS;
	st->power_state = (uint32_t)RW_FP_PWR_OFF;
	st->finger_state = (uint32_t)RW_FP_FINGER_ABSENT;
}

void
rw_fp_fill_caps(struct redwood_fp_caps *caps)
{
	if (caps == NULL) {
		return;
	}
	memset(caps, 0, sizeof(*caps));
	caps->abi_version = RW_FP_EVENT_VERSION;
	caps->sensor_kind = (uint32_t)RW_FP_SENSOR_GOODIX_OPTICAL;
	caps->spi_boundary = (uint32_t)RW_FP_BOUNDARY_TZ_EXCLUSIVE;
	caps->qup_id = RW_FP_QUP_ID;
	caps->spi_max_hz = RW_FP_SPI_MAX_HZ;
	caps->gpio_pwr = RW_FP_GPIO_PWR;
	caps->gpio_rst = RW_FP_GPIO_RST;
	caps->gpio_irq = RW_FP_GPIO_IRQ;
	caps->ufp_center_x = RW_FP_UFP_CENTER_X_PX;
	caps->ufp_center_y = RW_FP_UFP_CENTER_Y_PX;
	caps->ufp_radius = RW_FP_UFP_RADIUS_PX;
	caps->hbm_dbv = RW_FP_HBM_DBV;
	caps->hbm_max_ms = RW_FP_HBM_MAX_MS;
	caps->qsee_ta_bytes = RW_FP_QSEE_TA_TOTAL_BYTES;
	caps->sep_apple_pay_supported = 0u; /* HARD SECURITY INVARIANT */
	memcpy(caps->qsee_ta_name, RW_FP_QSEE_TA_NAME, sizeof(RW_FP_QSEE_TA_NAME));
}

void
rw_fp_fill_state(const struct rw_fp_state *st, struct redwood_fp_ioctl_state *out)
{
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	if (st == NULL) {
		return;
	}
	out->power_state = st->power_state;
	out->finger_state = st->finger_state;
	out->hbm_active = st->hbm_active ? 1u : 0u;
	out->hbm_policy_enabled = st->hbm_policy_enabled ? 1u : 0u;
	out->irq_asserted = st->last_irq_low ? 1u : 0u;
	out->irq_count = st->irq_count;
	out->reset_count = st->reset_count;
	out->ufp_down_count = st->ufp_down_count;
	out->ufp_hold_count = st->ufp_hold_count;
	out->hbm_on_count = st->hbm_on_count;
	out->hbm_timeout_count = st->hbm_timeout_count;
	out->tz_spi_denied_count = st->tz_spi_denied_count;
	out->saved_dbv = st->saved_dbv;
	out->current_dbv = st->current_dbv;
}

static int16_t
fp_clamp_i16(int64_t v)
{
	if (v > 32767LL) {
		return 32767;
	}
	if (v < -32768LL) {
		return -32768;
	}
	return (int16_t)v;
}

const char *
rw_fp_qtee_rc_name(int32_t rc)
{
	switch (rc) {
	case 0:
		return "ok";
	case RW_FP_QCOM_SMCCC_NOT_SUPPORTED:
		return "not_supported";
	case RW_FP_QCOM_SCM_EINVAL_ARG:
		return "einval_arg";
	case RW_FP_QCOM_SCM_EINVAL_ADDR:
		return "einval_addr";
	case RW_FP_QCOM_SCM_EOPNOTSUPP:
		return "eopnotsupp";
	case RW_FP_QCOM_SCM_ENOMEM:
		return "enomem";
	case RW_FP_QCOM_SCM_V2_EBUSY:
		return "v2_ebusy";
	case RW_FP_QCOM_SCM_WAITQ_SLEEP:
		return "waitq_sleep";
	case RW_FP_QCOM_QTEE_ERR_FAILURE:
		return "qtee_err_0x80000001";
	default:
		return "qtee_rc_other";
	}
}

/*
 * Wave 19: Upstream Linux drivers/tee/qcomtee/ (qcomtee_msg.h, core.c, call.c, shm.c)
 * strictly read-only QTEE handshake engine (shared between XNU kernel and host ASan/UBSan/TSan):
 *   1. getClientEnv: ROOT(1), op=5 (REG_WITH_CREDENTIALS), counts=0x1100 (1 IO=NULL, 1 OO=env)
 *   2. getService:   env, op=0 (CLIENT_ENV_OPEN), counts=0x1001 (1 IB=2033, 1 OO=svc)
 *   3. getVersion:   svc, op=0 (FEATURE_VER_OP_GET), counts=0x0011 (1 IB=10, 1 OB=u32)
 *   4. Unconditional RELEASE (op=0xFFFF, counts=0) on svc and env on ALL exit paths.
 *   5. Two-phase buffer binding: direct <4 GiB lowdma first (method=8); if rejected and SHM Bridge
 *      is available, paired SHM_BRIDGE_CREATE(0x42000C1E) + unconditional DELETE(0x42000C1D)
 *      (method=9). NEVER invokes SHM_BRIDGE_ENABLE(0x42000C1C) so boot-time TZ default bridge
 *      remains untouched for MPSS/ADSP/Iris/Spectra/Camera/Wi-Fi.
 */
struct rw_fp_qtee_msg_hdr {
	uint32_t cxt;
	uint32_t op;
	uint32_t counts;
};
_Static_assert(sizeof(struct rw_fp_qtee_msg_hdr) == 12u, "qcomtee_msg_object_invoke hdr must be 12 B");

union rw_fp_qtee_msg_arg {
	struct {
		uint32_t offset;
		uint32_t size;
	} b;
	uint32_t o;
};
_Static_assert(sizeof(union rw_fp_qtee_msg_arg) == 8u, "qcomtee_msg_arg must be 8 B");

static void
fp_qtee_zero_buf(uint8_t *buf, size_t sz)
{
	if (buf == NULL || sz == 0u) {
		return;
	}
	if ((((uintptr_t)buf) & 7u) == 0u && (sz & 7u) == 0u) {
		volatile uint64_t *vp = (volatile uint64_t *)(void *)buf;
		size_t n = sz >> 3;
		for (size_t i = 0u; i < n; i++) {
			vp[i] = 0ULL;
		}
		return;
	}
	volatile uint8_t *bp = (volatile uint8_t *)buf;
	for (size_t i = 0u; i < sz; i++) {
		bp[i] = 0u;
	}
}

static void
fp_qtee_wr32(uint8_t *buf, size_t off, uint32_t val)
{
	volatile uint32_t *p = (volatile uint32_t *)(void *)(buf + off);
	*p = val;
}

static uint32_t
fp_qtee_rd32(const uint8_t *buf, size_t off)
{
	const volatile uint32_t *p = (const volatile uint32_t *)(const void *)(buf + off);
	return *p;
}

static bool
fp_qtee_invoke_one(const struct rw_fp_qtee_transport *tr, void *tr_ctx, uint32_t fn_id,
    uint8_t *in_buf, uint64_t in_pa, uint8_t *out_buf, uint64_t out_pa, size_t buf_sz,
    int32_t *smc_rc_out, int32_t *resp_type_out, int32_t *qtee_res_out)
{
	int64_t r_type = 0;
	int64_t r_res = 0;
	int32_t rc;

	if (tr->sync_buf != NULL) {
		tr->sync_buf(tr_ctx, in_buf, buf_sz);
		tr->sync_buf(tr_ctx, out_buf, buf_sz);
	}
	rc = tr->smc_invoke(tr_ctx, fn_id, in_pa, (uint64_t)buf_sz, out_pa, (uint64_t)buf_sz,
	    &r_type, &r_res);
	if (tr->sync_buf != NULL) {
		tr->sync_buf(tr_ctx, in_buf, buf_sz);
		tr->sync_buf(tr_ctx, out_buf, buf_sz);
	}

	/* Bounded 2-hop clean callback unwind if QTEE ever emits INBOUND_REQ_NEEDED (3) */
	for (unsigned hop = 0u;
	    hop < 2u && rc == 0 && r_type == (int64_t)RW_FP_QTEE_RESULT_INBOUND_REQ &&
	    tr->smc_cb_rsp != NULL;
	    hop++) {
		fp_qtee_wr32(out_buf, 0u, (uint32_t)(int32_t)RW_FP_QTEE_MSG_ERROR_UNAVAIL);
		if (tr->sync_buf != NULL) {
			tr->sync_buf(tr_ctx, out_buf, buf_sz);
		}
		rc = tr->smc_cb_rsp(tr_ctx, out_pa, (uint64_t)buf_sz, &r_type, &r_res);
		if (tr->sync_buf != NULL) {
			tr->sync_buf(tr_ctx, in_buf, buf_sz);
			tr->sync_buf(tr_ctx, out_buf, buf_sz);
		}
	}

	if (smc_rc_out != NULL) {
		*smc_rc_out = rc;
	}
	if (resp_type_out != NULL) {
		*resp_type_out = (int32_t)r_type;
	}
	if (qtee_res_out != NULL) {
		*qtee_res_out = (int32_t)r_res;
	}
	return (rc == 0 && r_type != (int64_t)RW_FP_QTEE_RESULT_INBOUND_REQ && r_res == 0);
}

static bool
fp_qtee_release_obj(const struct rw_fp_qtee_transport *tr, void *tr_ctx, uint32_t fn_id,
    uint8_t *in_buf, uint64_t in_pa, uint8_t *out_buf, uint64_t out_pa, size_t buf_sz,
    uint32_t obj_id)
{
	int32_t rc = -1, rt = 0, qr = 0;

	if (obj_id == RW_FP_QTEE_MSG_OBJECT_NULL ||
	    (obj_id & RW_FP_QTEE_MSG_OBJECT_NS_BIT) != 0u) {
		return true;
	}
	fp_qtee_zero_buf(in_buf, buf_sz);
	fp_qtee_zero_buf(out_buf, buf_sz);
	fp_qtee_wr32(in_buf, 0u, obj_id);
	fp_qtee_wr32(in_buf, 4u, RW_FP_QTEE_MSG_OP_RELEASE);
	fp_qtee_wr32(in_buf, 8u, 0u);
	return fp_qtee_invoke_one(tr, tr_ctx, fn_id, in_buf, in_pa, out_buf, out_pa, buf_sz,
	    &rc, &rt, &qr);
}

static bool
fp_qtee_try_session(const struct rw_fp_qtee_transport *tr, void *tr_ctx,
    uint8_t *in_buf, uint64_t in_pa, uint8_t *out_buf, uint64_t out_pa, size_t buf_sz,
    int32_t *smc_rc_out, int32_t *resp_type_out, int32_t *qtee_res_out,
    uint32_t *env_id_out, uint32_t *ver_raw_out, bool *released_ok_out)
{
	uint32_t fn_id = RW_FP_QCOM_SMC_SMCINVOKE_V2_64;
	int32_t rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
	int32_t rt = 0;
	int32_t qr = 0;
	bool ok;

	/* Step 1: getClientEnv on ROOT_OBJECT(1), op=5 (REG_WITH_CREDENTIALS), counts=0x1100 (1 IO, 1 OO) */
	fp_qtee_zero_buf(in_buf, buf_sz);
	fp_qtee_zero_buf(out_buf, buf_sz);
	fp_qtee_wr32(in_buf, 0u, RW_FP_QTEE_MSG_OBJECT_ROOT);
	fp_qtee_wr32(in_buf, 4u, RW_FP_QTEE_ROOT_OP_REG_WITH_CREDS);
	fp_qtee_wr32(in_buf, 8u, 0x1100u);
	fp_qtee_wr32(in_buf, 12u, RW_FP_QTEE_MSG_OBJECT_NULL); /* args[0].o = NULL (privileged kernel creds) */
	fp_qtee_wr32(in_buf, 20u, 0u);                         /* args[1].o = output client_env */

	ok = fp_qtee_invoke_one(tr, tr_ctx, fn_id, in_buf, in_pa, out_buf, out_pa, buf_sz, &rc, &rt, &qr);
	if (!ok && (rc == RW_FP_QCOM_SMCCC_NOT_SUPPORTED || rc == RW_FP_QCOM_SCM_EOPNOTSUPP)) {
		fn_id = RW_FP_QCOM_SMC_SMCINVOKE_64;
		fp_qtee_zero_buf(in_buf, buf_sz);
		fp_qtee_zero_buf(out_buf, buf_sz);
		fp_qtee_wr32(in_buf, 0u, RW_FP_QTEE_MSG_OBJECT_ROOT);
		fp_qtee_wr32(in_buf, 4u, RW_FP_QTEE_ROOT_OP_REG_WITH_CREDS);
		fp_qtee_wr32(in_buf, 8u, 0x1100u);
		fp_qtee_wr32(in_buf, 12u, RW_FP_QTEE_MSG_OBJECT_NULL);
		fp_qtee_wr32(in_buf, 20u, 0u);
		ok = fp_qtee_invoke_one(tr, tr_ctx, fn_id, in_buf, in_pa, out_buf, out_pa, buf_sz, &rc, &rt, &qr);
	}

	if (smc_rc_out != NULL) {
		*smc_rc_out = rc;
	}
	if (resp_type_out != NULL) {
		*resp_type_out = rt;
	}
	if (qtee_res_out != NULL) {
		*qtee_res_out = qr;
	}
	if (!ok) {
		return false;
	}

	uint32_t env_id = fp_qtee_rd32(in_buf, 20u);
	if (env_id == RW_FP_QTEE_MSG_OBJECT_NULL ||
	    (env_id & RW_FP_QTEE_MSG_OBJECT_NS_BIT) != 0u) {
		if (qtee_res_out != NULL) {
			*qtee_res_out = RW_FP_QTEE_MSG_ERROR_UNAVAIL;
		}
		return false;
	}
	if (env_id_out != NULL) {
		*env_id_out = env_id;
	}

	/* Step 2 (optional read-only telemetry): open FeatureVersions service (UID=2033) */
	uint32_t svc_id = 0u;
	uint32_t ver_raw = 0u;
	int32_t s_rc = 0, s_rt = 0, s_qr = 0;

	fp_qtee_zero_buf(in_buf, buf_sz);
	fp_qtee_zero_buf(out_buf, buf_sz);
	fp_qtee_wr32(in_buf, 0u, env_id);
	fp_qtee_wr32(in_buf, 4u, RW_FP_QTEE_CLIENT_ENV_OP_OPEN);
	fp_qtee_wr32(in_buf, 8u, 0x1001u);  /* 1 IB (offset=32, size=4), 1 OO */
	fp_qtee_wr32(in_buf, 12u, 32u);
	fp_qtee_wr32(in_buf, 16u, 4u);
	fp_qtee_wr32(in_buf, 20u, 0u);
	fp_qtee_wr32(in_buf, 32u, RW_FP_QTEE_FEATURE_VER_UID);

	if (fp_qtee_invoke_one(tr, tr_ctx, fn_id, in_buf, in_pa, out_buf, out_pa, buf_sz,
	    &s_rc, &s_rt, &s_qr)) {
		uint32_t cand = fp_qtee_rd32(in_buf, 20u);
		if (cand != RW_FP_QTEE_MSG_OBJECT_NULL &&
		    (cand & RW_FP_QTEE_MSG_OBJECT_NS_BIT) == 0u) {
			svc_id = cand;
		}
	}

	/* Step 3 (optional read-only telemetry): query QTEE version (id=10) */
	if (svc_id != 0u) {
		fp_qtee_zero_buf(in_buf, buf_sz);
		fp_qtee_zero_buf(out_buf, buf_sz);
		fp_qtee_wr32(in_buf, 0u, svc_id);
		fp_qtee_wr32(in_buf, 4u, RW_FP_QTEE_FEATURE_VER_OP_GET);
		fp_qtee_wr32(in_buf, 8u, 0x0011u); /* 1 IB @ 32 (4 B), 1 OB @ 40 (4 B) */
		fp_qtee_wr32(in_buf, 12u, 32u);
		fp_qtee_wr32(in_buf, 16u, 4u);
		fp_qtee_wr32(in_buf, 20u, 40u);
		fp_qtee_wr32(in_buf, 24u, 4u);
		fp_qtee_wr32(in_buf, 32u, RW_FP_QTEE_FEATURE_VER_QTEE_ID);
		fp_qtee_wr32(in_buf, 40u, 0u);

		if (fp_qtee_invoke_one(tr, tr_ctx, fn_id, in_buf, in_pa, out_buf, out_pa, buf_sz,
		    &s_rc, &s_rt, &s_qr)) {
			uint32_t ob_off = fp_qtee_rd32(in_buf, 20u);
			uint32_t ob_sz = fp_qtee_rd32(in_buf, 24u);
			if (ob_sz >= 4u && ob_off >= 32u && ob_off <= (uint32_t)(buf_sz - 4u) &&
			    (ob_off & 3u) == 0u) {
				ver_raw = fp_qtee_rd32(in_buf, ob_off);
			}
		}
	}
	if (ver_raw_out != NULL) {
		*ver_raw_out = ver_raw;
	}

	/* Step 4: UNCONDITIONAL object release (zero leaked QTEE object handles) */
	bool svc_rel = true;
	if (svc_id != 0u) {
		svc_rel = fp_qtee_release_obj(tr, tr_ctx, fn_id, in_buf, in_pa, out_buf, out_pa, buf_sz, svc_id);
	}
	bool env_rel = fp_qtee_release_obj(tr, tr_ctx, fn_id, in_buf, in_pa, out_buf, out_pa, buf_sz, env_id);
	if (released_ok_out != NULL) {
		*released_ok_out = (svc_rel && env_rel);
	}
	return true;
}

bool
rw_fp_qtee_run_handshake(const struct rw_fp_qtee_transport *tr, void *tr_ctx,
    uint8_t *in_buf, uint64_t in_pa, uint8_t *out_buf, uint64_t out_pa, size_t buf_sz,
    bool allow_shm, struct rw_fp_qtee_hs_result *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
		out->smc_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		out->direct_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		out->shm_create_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
	}
	if (tr == NULL || tr->smc_invoke == NULL || in_buf == NULL || out_buf == NULL ||
	    buf_sz < RW_FP_QTEE_MSG_BUF_SIZE || (buf_sz & 0xFFFu) != 0u) {
		return false;
	}
	if (in_pa == 0ULL || out_pa == 0ULL ||
	    (in_pa & 0xFFFULL) != 0ULL || (out_pa & 0xFFFULL) != 0ULL ||
	    in_pa + (uint64_t)buf_sz > 0x100000000ULL ||
	    out_pa + (uint64_t)buf_sz > 0x100000000ULL ||
	    !(in_pa + (uint64_t)buf_sz <= out_pa || out_pa + (uint64_t)buf_sz <= in_pa)) {
		return false;
	}

	struct rw_fp_qtee_hs_result res;
	memset(&res, 0, sizeof(res));
	res.ran = true;
	res.smc_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
	res.direct_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
	res.shm_create_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
	res.shm_deleted_ok = true;

	/* Phase 1: Direct <4 GiB lowdma handshake (zero SHM Bridge calls, zero global TZ mutation) */
	int32_t d_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED, d_rt = 0, d_qr = 0;
	uint32_t env_id = 0u, ver_raw = 0u;
	bool rel_ok = false;

	if (fp_qtee_try_session(tr, tr_ctx, in_buf, in_pa, out_buf, out_pa, buf_sz,
	    &d_rc, &d_rt, &d_qr, &env_id, &ver_raw, &rel_ok)) {
		res.ok = true;
		res.method = RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_DIRECT;
		res.smc_rc = 0;
		res.resp_type = d_rt;
		res.qtee_res = 0;
		res.direct_rc = 0;
		res.direct_qtee_res = 0;
		res.client_env_id = env_id;
		res.qtee_version_raw = ver_raw;
		res.released_ok = rel_ok;
		fp_qtee_zero_buf(in_buf, buf_sz);
		fp_qtee_zero_buf(out_buf, buf_sz);
		if (tr->sync_buf != NULL) {
			tr->sync_buf(tr_ctx, in_buf, buf_sz);
			tr->sync_buf(tr_ctx, out_buf, buf_sz);
		}
		if (out != NULL) {
			*out = res;
		}
		return true;
	}

	res.method = RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_DIRECT;
	res.smc_rc = d_rc;
	res.resp_type = d_rt;
	res.qtee_res = d_qr;
	res.direct_rc = d_rc;
	res.direct_qtee_res = d_qr;

	/* Phase 2: Paired SHM_BRIDGE_CREATE (0x42000C1E) + unconditional DELETE (0x42000C1D) */
	if (allow_shm && tr->shm_create != NULL && tr->shm_delete != NULL) {
		uint64_t h_in = 0ULL, h_out = 0ULL;
		bool have_in = false, have_out = false;
		int32_t c_rc = tr->shm_create(tr_ctx, in_pa, (uint64_t)buf_sz, &h_in);
		res.shm_create_rc = c_rc;
		if (c_rc == 0) {
			have_in = true;
			c_rc = tr->shm_create(tr_ctx, out_pa, (uint64_t)buf_sz, &h_out);
			res.shm_create_rc = c_rc;
			if (c_rc == 0) {
				have_out = true;
			}
		}

		if (have_in && have_out) {
			int32_t s_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED, s_rt = 0, s_qr = 0;
			res.used_shm = true;
			res.method = RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_SHM;
			if (fp_qtee_try_session(tr, tr_ctx, in_buf, in_pa, out_buf, out_pa, buf_sz,
			    &s_rc, &s_rt, &s_qr, &env_id, &ver_raw, &rel_ok)) {
				res.ok = true;
				res.smc_rc = 0;
				res.resp_type = s_rt;
				res.qtee_res = 0;
				res.client_env_id = env_id;
				res.qtee_version_raw = ver_raw;
				res.released_ok = rel_ok;
			} else {
				res.smc_rc = s_rc;
				res.resp_type = s_rt;
				res.qtee_res = s_qr;
			}
		}

		/* Unconditional paired SHM bridge teardown on ALL paths (zero leaked bridges!) */
		bool del_ok = true;
		if (have_out && tr->shm_delete(tr_ctx, h_out) != 0) {
			del_ok = false;
		}
		if (have_in && tr->shm_delete(tr_ctx, h_in) != 0) {
			del_ok = false;
		}
		res.shm_deleted_ok = del_ok;
	}

	fp_qtee_zero_buf(in_buf, buf_sz);
	fp_qtee_zero_buf(out_buf, buf_sz);
	if (tr->sync_buf != NULL) {
		tr->sync_buf(tr_ctx, in_buf, buf_sz);
		tr->sync_buf(tr_ctx, out_buf, buf_sz);
	}
	if (out != NULL) {
		*out = res;
	}
	return res.ok;
}

/*
 * Wave 20: Strictly read-only QTEE service & resident-TA probe helpers.
 * Opens IClientEnv services by verified Qualcomm Mink IDL UID and queries resident TA handles
 * ONLY via read-only lookupApp (op=2) / getAppObject (op=0) with ZERO TA loading, ZERO ELF
 * buffers, ZERO RPMB/SPI/storage writes, and UNCONDITIONAL OP_RELEASE (0xFFFF) on every handle!
 */
static int32_t
fp_qtee_invoke_rc(int32_t smc_rc, int32_t resp_type, int32_t qtee_res)
{
	if (smc_rc != 0) {
		return smc_rc;
	}
	if (resp_type == RW_FP_QTEE_RESULT_INBOUND_REQ) {
		return RW_FP_QTEE_MSG_ERROR_UNAVAIL;
	}
	return qtee_res;
}

static int32_t
fp_qtee_open_service(const struct rw_fp_qtee_transport *tr, void *tr_ctx, uint32_t fn_id,
    uint8_t *in_buf, uint64_t in_pa, uint8_t *out_buf, uint64_t out_pa, size_t buf_sz,
    uint32_t env_id, uint32_t svc_uid, uint32_t *obj_out)
{
	int32_t rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED, rt = 0, qr = 0;

	if (obj_out != NULL) {
		*obj_out = 0u;
	}
	fp_qtee_zero_buf(in_buf, buf_sz);
	fp_qtee_zero_buf(out_buf, buf_sz);
	fp_qtee_wr32(in_buf, 0u, env_id);
	fp_qtee_wr32(in_buf, 4u, RW_FP_QTEE_CLIENT_ENV_OP_OPEN);
	fp_qtee_wr32(in_buf, 8u, 0x1001u);  /* 1 IB @ 32 (4 B), 1 OO @ 20 */
	fp_qtee_wr32(in_buf, 12u, 32u);
	fp_qtee_wr32(in_buf, 16u, 4u);
	fp_qtee_wr32(in_buf, 20u, 0u);
	fp_qtee_wr32(in_buf, 32u, svc_uid);

	if (!fp_qtee_invoke_one(tr, tr_ctx, fn_id, in_buf, in_pa, out_buf, out_pa, buf_sz,
	    &rc, &rt, &qr)) {
		int32_t err = fp_qtee_invoke_rc(rc, rt, qr);
		return (err != 0) ? err : RW_FP_QTEE_MSG_ERROR_UNAVAIL;
	}
	uint32_t cand = fp_qtee_rd32(in_buf, 20u);
	if (cand == RW_FP_QTEE_MSG_OBJECT_NULL ||
	    (cand & RW_FP_QTEE_MSG_OBJECT_NS_BIT) != 0u) {
		return RW_FP_QTEE_MSG_ERROR_UNAVAIL;
	}
	if (obj_out != NULL) {
		*obj_out = cand;
	}
	return 0;
}

static int32_t
fp_qtee_lookup_qseecompat_ta(const struct rw_fp_qtee_transport *tr, void *tr_ctx, uint32_t fn_id,
    uint8_t *in_buf, uint64_t in_pa, uint8_t *out_buf, uint64_t out_pa, size_t buf_sz,
    uint32_t loader_id, const char *ta_name, uint32_t name_len,
    uint32_t *arch_out, uint32_t *app_obj_out)
{
	int32_t rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED, rt = 0, qr = 0;

	if (arch_out != NULL) {
		*arch_out = 0u;
	}
	if (app_obj_out != NULL) {
		*app_obj_out = 0u;
	}
	if (ta_name == NULL || name_len == 0u || name_len > 32u) {
		return RW_FP_QCOM_SCM_EINVAL_ARG;
	}

	/*
	 * IQSEEComCompatAppLoader::lookupApp (op=2, counts=0x1011: 1 IB, 1 OB, 0 OI, 1 OO):
	 *   args[0]@12: IB[0] = { offset=40, size=name_len } (non-NUL TA name)
	 *   args[1]@20: OB[0] = { offset=80, size=4 }        (u32 arch: 1=32-bit, 2=64-bit)
	 *   args[2]@28: OO[0] = 0                            (returned resident TA handle)
	 */
	fp_qtee_zero_buf(in_buf, buf_sz);
	fp_qtee_zero_buf(out_buf, buf_sz);
	fp_qtee_wr32(in_buf, 0u, loader_id);
	fp_qtee_wr32(in_buf, 4u, RW_FP_QTEE_OP_QSEECOMPAT_LOOKUP_APP);
	fp_qtee_wr32(in_buf, 8u, 0x1011u);
	fp_qtee_wr32(in_buf, 12u, 40u);
	fp_qtee_wr32(in_buf, 16u, name_len);
	fp_qtee_wr32(in_buf, 20u, 80u);
	fp_qtee_wr32(in_buf, 24u, 4u);
	fp_qtee_wr32(in_buf, 28u, 0u);
	memcpy(in_buf + 40u, ta_name, name_len);

	if (!fp_qtee_invoke_one(tr, tr_ctx, fn_id, in_buf, in_pa, out_buf, out_pa, buf_sz,
	    &rc, &rt, &qr)) {
		int32_t err = fp_qtee_invoke_rc(rc, rt, qr);
		return (err != 0) ? err : RW_FP_QTEE_MSG_ERROR_UNAVAIL;
	}
	uint32_t ob_off = fp_qtee_rd32(in_buf, 20u);
	uint32_t ob_sz = fp_qtee_rd32(in_buf, 24u);
	if (arch_out != NULL && ob_sz >= 4u && ob_off >= 40u &&
	    ob_off <= (uint32_t)(buf_sz - 4u) && (ob_off & 3u) == 0u) {
		*arch_out = fp_qtee_rd32(in_buf, ob_off);
	}
	uint32_t app_id = fp_qtee_rd32(in_buf, 28u);
	if (app_id != RW_FP_QTEE_MSG_OBJECT_NULL &&
	    (app_id & RW_FP_QTEE_MSG_OBJECT_NS_BIT) == 0u &&
	    app_obj_out != NULL) {
		*app_obj_out = app_id;
	}
	return 0;
}

static int32_t
fp_qtee_appclient_get_app(const struct rw_fp_qtee_transport *tr, void *tr_ctx, uint32_t fn_id,
    uint8_t *in_buf, uint64_t in_pa, uint8_t *out_buf, uint64_t out_pa, size_t buf_sz,
    uint32_t appclient_id, const char *ta_name, uint32_t name_len, uint32_t *app_obj_out)
{
	int32_t rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED, rt = 0, qr = 0;

	if (app_obj_out != NULL) {
		*app_obj_out = 0u;
	}
	if (ta_name == NULL || name_len == 0u || name_len > 32u) {
		return RW_FP_QCOM_SCM_EINVAL_ARG;
	}

	/*
	 * IAppClient::getAppObject (op=0, counts=0x1001: 1 IB, 0 OB, 0 OI, 1 OO):
	 *   args[0]@12: IB[0] = { offset=32, size=name_len }
	 *   args[1]@20: OO[0] = 0 (returned resident app object if loaded)
	 */
	fp_qtee_zero_buf(in_buf, buf_sz);
	fp_qtee_zero_buf(out_buf, buf_sz);
	fp_qtee_wr32(in_buf, 0u, appclient_id);
	fp_qtee_wr32(in_buf, 4u, RW_FP_QTEE_OP_APPCLIENT_GET_APP_OBJ);
	fp_qtee_wr32(in_buf, 8u, 0x1001u);
	fp_qtee_wr32(in_buf, 12u, 32u);
	fp_qtee_wr32(in_buf, 16u, name_len);
	fp_qtee_wr32(in_buf, 20u, 0u);
	memcpy(in_buf + 32u, ta_name, name_len);

	if (!fp_qtee_invoke_one(tr, tr_ctx, fn_id, in_buf, in_pa, out_buf, out_pa, buf_sz,
	    &rc, &rt, &qr)) {
		int32_t err = fp_qtee_invoke_rc(rc, rt, qr);
		return (err != 0) ? err : RW_FP_QTEE_MSG_ERROR_UNAVAIL;
	}
	uint32_t app_id = fp_qtee_rd32(in_buf, 20u);
	if (app_id != RW_FP_QTEE_MSG_OBJECT_NULL &&
	    (app_id & RW_FP_QTEE_MSG_OBJECT_NS_BIT) == 0u &&
	    app_obj_out != NULL) {
		*app_obj_out = app_id;
	}
	return 0;
}

static bool
fp_qtee_try_service_session(const struct rw_fp_qtee_transport *tr, void *tr_ctx,
    uint8_t *in_buf, uint64_t in_pa, uint8_t *out_buf, uint64_t out_pa, size_t buf_sz,
    struct redwood_fp_qtee_services *svc)
{
	static const char k_goodix_ta[] = "goodixfp";
	const uint32_t k_goodix_len = 8u;
	uint32_t fn_id = RW_FP_QCOM_SMC_SMCINVOKE_V2_64;
	int32_t rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED, rt = 0, qr = 0;
	bool ok;

	/* Step 1: getClientEnv on ROOT_OBJECT(1), op=5, counts=0x1100 */
	fp_qtee_zero_buf(in_buf, buf_sz);
	fp_qtee_zero_buf(out_buf, buf_sz);
	fp_qtee_wr32(in_buf, 0u, RW_FP_QTEE_MSG_OBJECT_ROOT);
	fp_qtee_wr32(in_buf, 4u, RW_FP_QTEE_ROOT_OP_REG_WITH_CREDS);
	fp_qtee_wr32(in_buf, 8u, 0x1100u);
	fp_qtee_wr32(in_buf, 12u, RW_FP_QTEE_MSG_OBJECT_NULL);
	fp_qtee_wr32(in_buf, 20u, 0u);

	ok = fp_qtee_invoke_one(tr, tr_ctx, fn_id, in_buf, in_pa, out_buf, out_pa, buf_sz, &rc, &rt, &qr);
	if (!ok && (rc == RW_FP_QCOM_SMCCC_NOT_SUPPORTED || rc == RW_FP_QCOM_SCM_EOPNOTSUPP)) {
		fn_id = RW_FP_QCOM_SMC_SMCINVOKE_64;
		fp_qtee_zero_buf(in_buf, buf_sz);
		fp_qtee_zero_buf(out_buf, buf_sz);
		fp_qtee_wr32(in_buf, 0u, RW_FP_QTEE_MSG_OBJECT_ROOT);
		fp_qtee_wr32(in_buf, 4u, RW_FP_QTEE_ROOT_OP_REG_WITH_CREDS);
		fp_qtee_wr32(in_buf, 8u, 0x1100u);
		fp_qtee_wr32(in_buf, 12u, RW_FP_QTEE_MSG_OBJECT_NULL);
		fp_qtee_wr32(in_buf, 20u, 0u);
		ok = fp_qtee_invoke_one(tr, tr_ctx, fn_id, in_buf, in_pa, out_buf, out_pa, buf_sz, &rc, &rt, &qr);
	}
	if (!ok) {
		return false;
	}

	uint32_t env_id = fp_qtee_rd32(in_buf, 20u);
	if (env_id == RW_FP_QTEE_MSG_OBJECT_NULL ||
	    (env_id & RW_FP_QTEE_MSG_OBJECT_NS_BIT) != 0u) {
		return false;
	}
	svc->client_env_id = env_id;
	svc->handles_opened++;
	svc->flags |= RW_FP_QTEE_SVC_FLAG_OK;

	/* Service 1: CQSEEComCompatAppLoader (0x7A) + strictly read-only lookupApp("goodixfp") */
	uint32_t loader_id = 0u;
	svc->qseecompat_rc = fp_qtee_open_service(tr, tr_ctx, fn_id,
	    in_buf, in_pa, out_buf, out_pa, buf_sz, env_id, RW_FP_QTEE_UID_QSEECOMPAT_LOADER, &loader_id);
	if (svc->qseecompat_rc == 0 && loader_id != 0u) {
		uint32_t arch = 0u, gf_app = 0u;
		svc->handles_opened++;
		svc->flags |= RW_FP_QTEE_SVC_FLAG_QSEECOMPAT_AVAIL;
		svc->goodix_lookup_rc = fp_qtee_lookup_qseecompat_ta(tr, tr_ctx, fn_id,
		    in_buf, in_pa, out_buf, out_pa, buf_sz, loader_id,
		    k_goodix_ta, k_goodix_len, &arch, &gf_app);
		svc->goodix_arch = arch;
		if (svc->goodix_lookup_rc == 0 && gf_app != 0u) {
			svc->handles_opened++;
			svc->flags |= RW_FP_QTEE_SVC_FLAG_GOODIX_QSEE_RES;
			if (fp_qtee_release_obj(tr, tr_ctx, fn_id,
			    in_buf, in_pa, out_buf, out_pa, buf_sz, gf_app)) {
				svc->handles_released++;
			}
		}
		if (fp_qtee_release_obj(tr, tr_ctx, fn_id,
		    in_buf, in_pa, out_buf, out_pa, buf_sz, loader_id)) {
			svc->handles_released++;
		}
	}

	/* Service 2: CAppClient (0x97) + strictly read-only getAppObject("goodixfp") */
	uint32_t ac_id = 0u;
	svc->appclient_rc = fp_qtee_open_service(tr, tr_ctx, fn_id,
	    in_buf, in_pa, out_buf, out_pa, buf_sz, env_id, RW_FP_QTEE_UID_APPCLIENT, &ac_id);
	if (svc->appclient_rc == 0 && ac_id != 0u) {
		uint32_t ac_gf = 0u;
		svc->handles_opened++;
		svc->flags |= RW_FP_QTEE_SVC_FLAG_APPCLIENT_AVAIL;
		svc->appclient_goodix_rc = fp_qtee_appclient_get_app(tr, tr_ctx, fn_id,
		    in_buf, in_pa, out_buf, out_pa, buf_sz, ac_id,
		    k_goodix_ta, k_goodix_len, &ac_gf);
		if (svc->appclient_goodix_rc == 0 && ac_gf != 0u) {
			svc->handles_opened++;
			svc->flags |= RW_FP_QTEE_SVC_FLAG_GOODIX_AC_RES;
			if (fp_qtee_release_obj(tr, tr_ctx, fn_id,
			    in_buf, in_pa, out_buf, out_pa, buf_sz, ac_gf)) {
				svc->handles_released++;
			}
		}
		if (fp_qtee_release_obj(tr, tr_ctx, fn_id,
		    in_buf, in_pa, out_buf, out_pa, buf_sz, ac_id)) {
			svc->handles_released++;
		}
	}

	/* Service 3: CAppLoader (0x03) open-only availability check (NEVER loadFromBuffer/Region!) */
	uint32_t al3_id = 0u;
	svc->apploader3_rc = fp_qtee_open_service(tr, tr_ctx, fn_id,
	    in_buf, in_pa, out_buf, out_pa, buf_sz, env_id, RW_FP_QTEE_UID_APPLOADER_NATIVE, &al3_id);
	if (svc->apploader3_rc == 0 && al3_id != 0u) {
		svc->handles_opened++;
		svc->flags |= RW_FP_QTEE_SVC_FLAG_APPLOADER3_AVAIL;
		if (fp_qtee_release_obj(tr, tr_ctx, fn_id,
		    in_buf, in_pa, out_buf, out_pa, buf_sz, al3_id)) {
			svc->handles_released++;
		}
	}

	/* Service 4: Legacy 0x82 diagnostic open-only check */
	uint32_t u82_id = 0u;
	svc->uid82_rc = fp_qtee_open_service(tr, tr_ctx, fn_id,
	    in_buf, in_pa, out_buf, out_pa, buf_sz, env_id, RW_FP_QTEE_UID_APPCLIENT_LEGACY, &u82_id);
	if (svc->uid82_rc == 0 && u82_id != 0u) {
		svc->handles_opened++;
		svc->flags |= RW_FP_QTEE_SVC_FLAG_UID82_AVAIL;
		if (fp_qtee_release_obj(tr, tr_ctx, fn_id,
		    in_buf, in_pa, out_buf, out_pa, buf_sz, u82_id)) {
			svc->handles_released++;
		}
	}

	/* Unconditional client_env release on ALL exit paths */
	if (fp_qtee_release_obj(tr, tr_ctx, fn_id,
	    in_buf, in_pa, out_buf, out_pa, buf_sz, env_id)) {
		svc->handles_released++;
	}
	svc->all_released_ok = (svc->handles_opened > 0u &&
	    svc->handles_released == svc->handles_opened) ? 1u : 0u;
	return true;
}

bool
rw_fp_qtee_run_service_probe(const struct rw_fp_qtee_transport *tr, void *tr_ctx,
    uint8_t *in_buf, uint64_t in_pa, uint8_t *out_buf, uint64_t out_pa, size_t buf_sz,
    bool allow_shm, struct redwood_fp_qtee_services *out)
{
	struct redwood_fp_qtee_services svc;
	memset(&svc, 0, sizeof(svc));
	svc.abi_version = 1u;
	svc.shm_deleted_ok = 1u;
	svc.qseecompat_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
	svc.appclient_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
	svc.apploader3_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
	svc.uid82_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
	svc.goodix_lookup_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
	svc.appclient_goodix_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;

	if (tr == NULL || tr->smc_invoke == NULL || in_buf == NULL || out_buf == NULL ||
	    buf_sz < RW_FP_QTEE_MSG_BUF_SIZE || (buf_sz & 0xFFFu) != 0u ||
	    in_pa == 0ULL || out_pa == 0ULL ||
	    (in_pa & 0xFFFULL) != 0ULL || (out_pa & 0xFFFULL) != 0ULL ||
	    in_pa + (uint64_t)buf_sz > 0x100000000ULL ||
	    out_pa + (uint64_t)buf_sz > 0x100000000ULL ||
	    !(in_pa + (uint64_t)buf_sz <= out_pa || out_pa + (uint64_t)buf_sz <= in_pa)) {
		if (out != NULL) {
			*out = svc;
		}
		return false;
	}

	svc.probed = 1u;
	svc.method = RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_DIRECT;

	/* Phase 1: Direct <4 GiB lowdma (proven live on SM8750 QTEE 5.2.0) */
	if (fp_qtee_try_service_session(tr, tr_ctx, in_buf, in_pa, out_buf, out_pa, buf_sz, &svc)) {
		fp_qtee_zero_buf(in_buf, buf_sz);
		fp_qtee_zero_buf(out_buf, buf_sz);
		if (tr->sync_buf != NULL) {
			tr->sync_buf(tr_ctx, in_buf, buf_sz);
			tr->sync_buf(tr_ctx, out_buf, buf_sz);
		}
		if (out != NULL) {
			*out = svc;
		}
		return true;
	}

	/* Phase 2: Fallback paired SHM_BRIDGE_CREATE (0x42000C1E) + unconditional DELETE (0x42000C1D) */
	if (allow_shm && tr->shm_create != NULL && tr->shm_delete != NULL) {
		uint64_t h_in = 0ULL, h_out = 0ULL;
		bool have_in = false, have_out = false;
		if (tr->shm_create(tr_ctx, in_pa, (uint64_t)buf_sz, &h_in) == 0) {
			have_in = true;
			if (tr->shm_create(tr_ctx, out_pa, (uint64_t)buf_sz, &h_out) == 0) {
				have_out = true;
			}
		}
		if (have_in && have_out) {
			svc.method = RW_FP_QTEE_PROBE_METHOD_CLIENT_ENV_SHM;
			svc.flags |= RW_FP_QTEE_SVC_FLAG_USED_SHM;
			(void)fp_qtee_try_service_session(tr, tr_ctx, in_buf, in_pa,
			    out_buf, out_pa, buf_sz, &svc);
		}
		uint32_t del_ok = 1u;
		if (have_out && tr->shm_delete(tr_ctx, h_out) != 0) {
			del_ok = 0u;
		}
		if (have_in && tr->shm_delete(tr_ctx, h_in) != 0) {
			del_ok = 0u;
		}
		svc.shm_deleted_ok = del_ok;
	}

	fp_qtee_zero_buf(in_buf, buf_sz);
	fp_qtee_zero_buf(out_buf, buf_sz);
	if (tr->sync_buf != NULL) {
		tr->sync_buf(tr_ctx, in_buf, buf_sz);
		tr->sync_buf(tr_ctx, out_buf, buf_sz);
	}
	if (out != NULL) {
		*out = svc;
	}
	return (svc.flags & RW_FP_QTEE_SVC_FLAG_OK) != 0u;
}

/*
 * Opt-in read-only SM8750 QTEE capability probe:
 *   - SHM Bridge (0x02000C1C..1E) lives in ARM_SMCCC_OWNER_SIP (0x02), so QCOM_SCM_SVC_INFO(0x06) /
 *     IS_CALL_AVAIL(0x01) accurately reports availability (verified live on NX789J SM8750).
 *   - SMCINVOKE lives in ARM_SMCCC_OWNER_TRUSTED_OS (0x32), which IS_CALL_AVAIL does NOT cover.
 *     Wave 19 aligns 100% with upstream Linux drivers/firmware/qcom/qcom_scm-smc.c
 *     (SCM_SMC_N_REG_ARGS=4: x2..x5 hold args[0..3] directly for nargs=4!) and
 *     drivers/tee/qcomtee/ (read-only getClientEnv + FeatureVersions(2033) + RELEASE) on a
 *     conflict-free <4 GiB lowdma cacheable page (+3.5 MiB), falling back cleanly to the
 *     fixed 4-register empty-buffer probe (0,0,0,0) if needed.
 */
void
rw_fp_probe_qtee_caps(struct rw_fp_state *st, const struct rw_fp_hw_ops *ops, void *ops_ctx,
    struct redwood_fp_qtee_caps *out)
{
	if (st != NULL && !st->qtee_probed && ops != NULL &&
	    (ops->scm_is_call_avail != NULL || ops->scm_probe_qtee_invoke != NULL ||
	     ops->scm_probe_qtee_invoke_ex != NULL || ops->scm_qtee_handshake != NULL)) {
		bool smc_ok = false;
		bool shm_ok = false;
		uint32_t method = RW_FP_QTEE_PROBE_METHOD_AVAIL;
		int32_t raw_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		int16_t raw_a1 = 0;
		uint16_t raw_a2 = 0u;
		struct rw_fp_qtee_hs_result hs;
		memset(&hs, 0, sizeof(hs));

		/* 1. Strictly read-only SIP IS_CALL_AVAIL query for SHM Bridge */
		if (ops->scm_is_call_avail != NULL) {
			bool shm_en = ops->scm_is_call_avail(ops_ctx, RW_FP_QCOM_SMC_SHM_ENABLE);
			bool shm_del = ops->scm_is_call_avail(ops_ctx, RW_FP_QCOM_SMC_SHM_DELETE);
			bool shm_cre = ops->scm_is_call_avail(ops_ctx, RW_FP_QCOM_SMC_SHM_CREATE);
			shm_ok = (shm_en && shm_del && shm_cre);
		}

		/* 2. Wave 19: Read-only getClientEnv + FeatureVersions + RELEASE handshake */
		if (ops->scm_qtee_handshake != NULL) {
			(void)ops->scm_qtee_handshake(ops_ctx, shm_ok, &hs);
			if (hs.ok) {
				smc_ok = true;
				method = hs.method;
				raw_rc = 0;
				raw_a1 = fp_clamp_i16((int64_t)hs.client_env_id);
				raw_a2 = rw_fp_qtee_pack_ver16(hs.qtee_version_raw);
			} else if (hs.ran &&
			    hs.smc_rc != RW_FP_QCOM_SMCCC_NOT_SUPPORTED &&
			    hs.smc_rc != RW_FP_QCOM_SCM_EOPNOTSUPP) {
				smc_ok = true;
				method = hs.method;
				raw_rc = hs.smc_rc;
				raw_a1 = fp_clamp_i16((int64_t)hs.resp_type);
				raw_a2 = (uint16_t)((uint32_t)hs.qtee_res & 0xFFFFu);
			}
		}

		/* 3. Fallback: Fixed 4-register empty-buffer probe (or legacy mock ops) */
		if (!smc_ok && ops->scm_probe_qtee_invoke_ex != NULL) {
			static const struct {
				uint32_t fn;
				uint32_t method;
			} k_probes[4] = {
				{ RW_FP_QCOM_SMC_SMCINVOKE_V2_64, RW_FP_QTEE_PROBE_METHOD_V2_64 },
				{ RW_FP_QCOM_SMC_SMCINVOKE_64,    RW_FP_QTEE_PROBE_METHOD_SMC64 },
				{ RW_FP_QCOM_SMC_SMCINVOKE_V2,    RW_FP_QTEE_PROBE_METHOD_V2_32 },
				{ RW_FP_QCOM_SMC_SMCINVOKE,       RW_FP_QTEE_PROBE_METHOD_SMC32 },
			};
			bool have_diag = false;
			bool has_lowdma = (ops->scm_has_lowdma != NULL) ? ops->scm_has_lowdma(ops_ctx) : false;

			for (unsigned i = 0u; i < 4u; i++) {
				int32_t rc_i = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
				int64_t a1_i = 0;
				uint64_t a2_i = 0ULL;
				uint32_t m_i = k_probes[i].method;
				if (hs.ran && m_i == RW_FP_QTEE_PROBE_METHOD_V2_64) {
					m_i = RW_FP_QTEE_PROBE_METHOD_V2_64_4REG;
				} else if (has_lowdma) {
					if (m_i == RW_FP_QTEE_PROBE_METHOD_V2_64) {
						m_i = RW_FP_QTEE_PROBE_METHOD_V2_64_LOWDMA;
					} else if (m_i == RW_FP_QTEE_PROBE_METHOD_SMC64) {
						m_i = RW_FP_QTEE_PROBE_METHOD_SMC64_LOWDMA;
					}
				}
				bool ok_i = ops->scm_probe_qtee_invoke_ex(ops_ctx, k_probes[i].fn,
				    &rc_i, &a1_i, &a2_i);
				if (ok_i) {
					smc_ok = true;
					method = m_i;
					raw_rc = rc_i;
					raw_a1 = fp_clamp_i16(a1_i);
					raw_a2 = (uint16_t)(a2_i & 0xFFFFu);
					break;
				}
				if (!have_diag ||
				    (raw_rc == RW_FP_QCOM_SMCCC_NOT_SUPPORTED &&
				     rc_i != RW_FP_QCOM_SMCCC_NOT_SUPPORTED)) {
					have_diag = true;
					method = m_i;
					raw_rc = rc_i;
					raw_a1 = fp_clamp_i16(a1_i);
					raw_a2 = (uint16_t)(a2_i & 0xFFFFu);
				}
			}
		} else if (!smc_ok && ops->scm_probe_qtee_invoke != NULL) {
			method = RW_FP_QTEE_PROBE_METHOD_SMC64;
			smc_ok = ops->scm_probe_qtee_invoke(ops_ctx, RW_FP_QCOM_SMC_SMCINVOKE_64, &raw_rc);
			if (!smc_ok) {
				int32_t rc32 = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
				if (ops->scm_probe_qtee_invoke(ops_ctx, RW_FP_QCOM_SMC_SMCINVOKE, &rc32)) {
					smc_ok = true;
					method = RW_FP_QTEE_PROBE_METHOD_SMC32;
					raw_rc = rc32;
				}
			}
		} else if (!smc_ok && ops->scm_is_call_avail != NULL) {
			smc_ok = ops->scm_is_call_avail(ops_ctx, RW_FP_QCOM_SMC_SMCINVOKE);
			raw_rc = smc_ok ? 0 : RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		}
		st->qtee_probed = true;
		st->qtee_smcinvoke_avail = smc_ok;
		st->qtee_shm_bridge_avail = shm_ok;
		st->qtee_probe_method = method;
		st->qtee_probe_rc = raw_rc;
		st->qtee_probe_a1 = raw_a1;
		st->qtee_probe_a2 = raw_a2;
		st->qtee_hs_ran = hs.ran;
		st->qtee_hs_ok = hs.ok;
		st->qtee_hs_used_shm = hs.used_shm;
		st->qtee_hs_released_ok = hs.released_ok;
		st->qtee_hs_shm_deleted_ok = hs.shm_deleted_ok;
		st->qtee_hs_direct_rc = hs.direct_rc;
		st->qtee_hs_direct_res = hs.direct_qtee_res;
		st->qtee_hs_shm_create_rc = hs.shm_create_rc;
		st->qtee_client_env_id = hs.client_env_id;
		st->qtee_version_raw = hs.qtee_version_raw;
	}
	if (out == NULL) {
		return;
	}
	memset(out, 0, sizeof(*out));
	out->abi_version = RW_FP_EVENT_VERSION;
	out->smcinvoke_call_id = RW_FP_QCOM_SMC_SMCINVOKE;
	out->shm_bridge_create_id = RW_FP_QCOM_SMC_SHM_CREATE;
	out->qseecompat_apploader_uid = RW_FP_QTEE_APPLOADER_UID;
	out->dma_max_phys_addr = RW_FP_QTEE_DMA_MAX_PHYS;
	out->sep_apple_pay_supported = 0u; /* HARD SECURITY INVARIANT */
	if (st != NULL) {
		out->probed = st->qtee_probed ? 1u : 0u;
		out->smcinvoke_avail = st->qtee_smcinvoke_avail ? 1u : 0u;
		out->shm_bridge_avail = st->qtee_shm_bridge_avail ? 1u : 0u;
		out->spi_clk_refcnt = st->spi_clk_refcnt;
		out->spi_clk_enable_count = st->spi_clk_enable_count;
		out->spi_clk_disable_count = st->spi_clk_disable_count;
		out->smcinvoke_probe_method = st->qtee_probe_method;
		out->smcinvoke_probe_rc = st->qtee_probe_rc;
		out->smcinvoke_probe_a1 = st->qtee_probe_a1;
		out->smcinvoke_probe_a2 = st->qtee_probe_a2;
	}
}

void
rw_fp_probe_qtee_services(struct rw_fp_state *st, const struct rw_fp_hw_ops *ops, void *ops_ctx,
    struct redwood_fp_qtee_services *out)
{
	if (st != NULL && !st->qtee_svc_probed) {
		struct redwood_fp_qtee_services svc;
		memset(&svc, 0, sizeof(svc));
		svc.abi_version = 1u;
		svc.shm_deleted_ok = 1u;
		svc.qseecompat_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		svc.appclient_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		svc.apploader3_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		svc.uid82_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		svc.goodix_lookup_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		svc.appclient_goodix_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;

		if (ops != NULL && ops->scm_qtee_probe_services != NULL) {
			bool allow_shm = st->qtee_shm_bridge_avail;
			if (!st->qtee_probed && ops->scm_is_call_avail != NULL) {
				allow_shm = ops->scm_is_call_avail(ops_ctx, RW_FP_QCOM_SMC_SHM_ENABLE) &&
				    ops->scm_is_call_avail(ops_ctx, RW_FP_QCOM_SMC_SHM_DELETE) &&
				    ops->scm_is_call_avail(ops_ctx, RW_FP_QCOM_SMC_SHM_CREATE);
			}
			(void)ops->scm_qtee_probe_services(ops_ctx, allow_shm, &svc);
			svc.probed = 1u;
			st->qtee_svc = svc;
			st->qtee_svc_probed = true;
		}
	}
	if (out != NULL) {
		if (st != NULL && st->qtee_svc_probed) {
			*out = st->qtee_svc;
		} else {
			memset(out, 0, sizeof(*out));
			out->abi_version = 1u;
			out->shm_deleted_ok = 1u;
			out->qseecompat_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
			out->appclient_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
			out->apploader3_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
			out->uid82_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
			out->goodix_lookup_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
			out->appclient_goodix_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		}
	}
}

int
rw_fp_spi_clk_ctrl(struct rw_fp_state *st, bool enable)
{
	if (st == NULL) {
		return EINVAL;
	}
	if (enable) {
		if (st->power_state == (uint32_t)RW_FP_PWR_OFF) {
			return ENODEV;
		}
		if (st->spi_clk_refcnt >= 16u) {
			return EBUSY;
		}
		st->spi_clk_refcnt++;
		st->spi_clk_enable_count++;
		return 0;
	}
	if (st->spi_clk_refcnt > 0u) {
		st->spi_clk_refcnt--;
		st->spi_clk_disable_count++;
	}
	return 0;
}

void
rw_fp_release_writer_cleanup(struct rw_fp_state *st, struct rw_fp_ring *ring,
    const struct rw_fp_hw_ops *ops, void *ops_ctx, uint64_t now_ms, uint64_t ts_abs)
{
	if (st == NULL) {
		return;
	}
	fp_hbm_disable(st, ring, ops, ops_ctx, false, now_ms, ts_abs);
	if (st->spi_clk_refcnt > 0u) {
		st->spi_clk_disable_count += st->spi_clk_refcnt;
		st->spi_clk_refcnt = 0u;
	}
}

int
rw_fp_power_ctrl(struct rw_fp_state *st, struct rw_fp_ring *ring,
    const struct rw_fp_hw_ops *ops, void *ops_ctx, bool enable,
    uint64_t now_ms, uint64_t ts_abs)
{
	if (st == NULL) {
		return EINVAL;
	}
	if (enable) {
		if (ops != NULL) {
			if (ops->gpio_set_rst != NULL) {
				ops->gpio_set_rst(ops_ctx, false);
			}
			if (ops->gpio_set_pwr != NULL) {
				ops->gpio_set_pwr(ops_ctx, true);
			}
			if (ops->delay_ms != NULL) {
				ops->delay_ms(ops_ctx, 10u);
			}
			if (ops->gpio_set_rst != NULL) {
				ops->gpio_set_rst(ops_ctx, true);
			}
			if (ops->delay_ms != NULL) {
				ops->delay_ms(ops_ctx, 10u);
			}
			if (ops->gpio_read_irq_low != NULL) {
				st->last_irq_low = ops->gpio_read_irq_low(ops_ctx);
			}
		}
		st->power_state = (uint32_t)RW_FP_PWR_ON_IDLE;
		st->reset_count++;
	} else {
		fp_hbm_disable(st, ring, ops, ops_ctx, false, now_ms, ts_abs);
		if (ops != NULL) {
			if (ops->gpio_set_rst != NULL) {
				ops->gpio_set_rst(ops_ctx, false);
			}
			if (ops->gpio_set_pwr != NULL) {
				ops->gpio_set_pwr(ops_ctx, false);
			}
		}
		st->power_state = (uint32_t)RW_FP_PWR_OFF;
		st->last_irq_low = false;
		if (st->spi_clk_refcnt > 0u) {
			st->spi_clk_disable_count += st->spi_clk_refcnt;
			st->spi_clk_refcnt = 0u;
		}
	}
	fp_emit(ring, st, (uint16_t)RW_FP_EVT_PWR_CHANGE, now_ms, ts_abs, 0u);
	return 0;
}

int
rw_fp_reset_pulse(struct rw_fp_state *st, struct rw_fp_ring *ring,
    const struct rw_fp_hw_ops *ops, void *ops_ctx, uint64_t now_ms, uint64_t ts_abs)
{
	if (st == NULL) {
		return EINVAL;
	}
	if (st->power_state == (uint32_t)RW_FP_PWR_OFF) {
		return ENODEV;
	}
	if (ops != NULL) {
		if (ops->gpio_set_rst != NULL) {
			ops->gpio_set_rst(ops_ctx, false);
		}
		if (ops->delay_ms != NULL) {
			ops->delay_ms(ops_ctx, 10u);
		}
		if (ops->gpio_set_rst != NULL) {
			ops->gpio_set_rst(ops_ctx, true);
		}
		if (ops->delay_ms != NULL) {
			ops->delay_ms(ops_ctx, 10u);
		}
		if (ops->gpio_read_irq_low != NULL) {
			bool irq_now = ops->gpio_read_irq_low(ops_ctx);
			if (irq_now && !st->last_irq_low) {
				st->irq_count++;
				st->last_irq_low = true;
				fp_emit(ring, st, (uint16_t)RW_FP_EVT_IRQ_EDGE, now_ms, ts_abs, 0u);
			} else {
				st->last_irq_low = irq_now;
			}
		}
	}
	st->reset_count++;
	return 0;
}

int
rw_fp_set_hbm_policy(struct rw_fp_state *st, bool enable, uint32_t max_pulse_ms)
{
	if (st == NULL) {
		return EINVAL;
	}
	if (max_pulse_ms < 100u) {
		max_pulse_ms = 100u;
	} else if (max_pulse_ms > RW_FP_HBM_MAX_MS) {
		max_pulse_ms = RW_FP_HBM_MAX_MS; /* anti-burn-in hard cap */
	}
	st->hbm_policy_enabled = enable;
	st->hbm_max_pulse_ms = max_pulse_ms;
	return 0;
}

/*
 * Explicit TrustZone AC_TZ SPI boundary guard:
 * On stock NX789J (SM8750), QUP ID 3 SPI is exclusively owned by QSEE TA goodixfp.mdt.
 * Direct non-secure HLOS MMIO probing MUST be denied with EACCES to prevent XPU SError.
 */
int
rw_fp_probe_spi_boundary(struct rw_fp_state *st, struct rw_fp_ring *ring,
    uint64_t now_ms, uint64_t ts_abs)
{
	if (st == NULL) {
		return EINVAL;
	}
	if (st->spi_tz_exclusive) {
		st->tz_spi_denied_count++;
		fp_emit(ring, st, (uint16_t)RW_FP_EVT_TZ_BOUNDARY_DENIED, now_ms, ts_abs, 0u);
		return EACCES;
	}
	return 0;
}

bool
rw_fp_on_touch(struct rw_fp_state *st, struct rw_fp_ring *ring,
    const struct rw_fp_hw_ops *ops, void *ops_ctx,
    uint16_t x_px, uint16_t y_px, uint16_t major_px, bool touch_down,
    uint64_t now_ms, uint64_t ts_abs)
{
	bool hit;

	if (st == NULL) {
		return false;
	}
	hit = touch_down && rw_fp_ufp_hit_test(x_px, y_px, major_px);

	if (hit) {
		st->last_x_px = x_px;
		st->last_y_px = y_px;
		st->last_major_px = major_px;

		if (st->finger_state == (uint32_t)RW_FP_FINGER_ABSENT) {
			st->finger_state = (uint32_t)RW_FP_FINGER_DOWN;
			st->finger_down_ms = now_ms;
			st->ufp_down_count++;
			if (st->power_state == (uint32_t)RW_FP_PWR_ON_IDLE) {
				st->power_state = (uint32_t)RW_FP_PWR_ACTIVE_CAPTURE;
			}
			fp_emit(ring, st, (uint16_t)RW_FP_EVT_FINGER_DOWN, now_ms, ts_abs, 0u);
			fp_hbm_enable_if_allowed(st, ring, ops, ops_ctx, now_ms, ts_abs);
			return true;
		}
		if (st->finger_state == (uint32_t)RW_FP_FINGER_DOWN &&
		    now_ms >= st->finger_down_ms &&
		    (now_ms - st->finger_down_ms) >= RW_FP_HOLD_CONFIRM_MS) {
			st->finger_state = (uint32_t)RW_FP_FINGER_HOLDING;
			st->ufp_hold_count++;
			fp_emit(ring, st, (uint16_t)RW_FP_EVT_FINGER_HOLD, now_ms, ts_abs,
			    (uint32_t)(now_ms - st->finger_down_ms));
			return true;
		}
		/* Enforce anti-burn-in HBM shutoff even if finger stays glued to screen */
		if (st->hbm_active && now_ms >= st->hbm_on_ms &&
		    (now_ms - st->hbm_on_ms) >= st->hbm_max_pulse_ms) {
			fp_hbm_disable(st, ring, ops, ops_ctx, true, now_ms, ts_abs);
			return true;
		}
		return false;
	}

	/* Finger lifted or slid outside UFP circle */
	if (st->finger_state != (uint32_t)RW_FP_FINGER_ABSENT) {
		uint32_t dwell = (now_ms >= st->finger_down_ms) ?
		    (uint32_t)(now_ms - st->finger_down_ms) : 0u;
		st->finger_state = (uint32_t)RW_FP_FINGER_ABSENT;
		if (st->power_state == (uint32_t)RW_FP_PWR_ACTIVE_CAPTURE) {
			st->power_state = (uint32_t)RW_FP_PWR_ON_IDLE;
		}
		fp_hbm_disable(st, ring, ops, ops_ctx, false, now_ms, ts_abs);
		fp_emit(ring, st, (uint16_t)RW_FP_EVT_FINGER_UP, now_ms, ts_abs, dwell);
		return true;
	}
	return false;
}

bool
rw_fp_poll_tick(struct rw_fp_state *st, struct rw_fp_ring *ring,
    const struct rw_fp_hw_ops *ops, void *ops_ctx,
    uint64_t now_ms, uint64_t ts_abs)
{
	bool changed = false;

	if (st == NULL) {
		return false;
	}
	/* 1. Anti-burn-in HBM timeout watchdog & immediate panel-off shutoff */
	if (st->hbm_active) {
		if (ops != NULL && ops->panel_is_off != NULL && ops->panel_is_off(ops_ctx)) {
			fp_hbm_disable(st, ring, ops, ops_ctx, false, now_ms, ts_abs);
			changed = true;
		} else if (now_ms >= st->hbm_on_ms &&
		    (now_ms - st->hbm_on_ms) >= st->hbm_max_pulse_ms) {
			fp_hbm_disable(st, ring, ops, ops_ctx, true, now_ms, ts_abs);
			changed = true;
		}
	}
	/* 2. Dwell-hold promotion if touch driver only sends edge updates */
	if (st->finger_state == (uint32_t)RW_FP_FINGER_DOWN &&
	    now_ms >= st->finger_down_ms &&
	    (now_ms - st->finger_down_ms) >= RW_FP_HOLD_CONFIRM_MS) {
		st->finger_state = (uint32_t)RW_FP_FINGER_HOLDING;
		st->ufp_hold_count++;
		fp_emit(ring, st, (uint16_t)RW_FP_EVT_FINGER_HOLD, now_ms, ts_abs,
		    (uint32_t)(now_ms - st->finger_down_ms));
		changed = true;
	}
	/* 3. Passive GPIO 99 active-low IRQ edge observation when powered on */
	if (ops != NULL && ops->gpio_read_irq_low != NULL &&
	    st->power_state != (uint32_t)RW_FP_PWR_OFF) {
		bool irq_now = ops->gpio_read_irq_low(ops_ctx);
		if (irq_now && !st->last_irq_low) {
			st->irq_count++;
			st->last_irq_low = true;
			fp_emit(ring, st, (uint16_t)RW_FP_EVT_IRQ_EDGE, now_ms, ts_abs, 0u);
			changed = true;
		} else {
			st->last_irq_low = irq_now;
		}
	}
	return changed;
}

static const char *
fp_pwr_str(uint32_t p)
{
	switch (p) {
	case RW_FP_PWR_OFF:            return "off";
	case RW_FP_PWR_ON_IDLE:        return "on_idle";
	case RW_FP_PWR_ACTIVE_CAPTURE: return "active";
	default:                       return "error";
	}
}

static const char *
fp_finger_str(uint32_t f)
{
	switch (f) {
	case RW_FP_FINGER_ABSENT:  return "absent";
	case RW_FP_FINGER_DOWN:    return "down";
	case RW_FP_FINGER_HOLDING: return "holding";
	default:                   return "unk";
	}
}

size_t
rw_fp_format_probe(const struct rw_fp_state *st, char *buf, size_t cap)
{
	int n;

	if (buf == NULL || cap == 0u) {
		return 0u;
	}
	if (st == NULL) {
		buf[0] = '\0';
		return 0u;
	}
	n = snprintf(buf, cap,
	    "phase=F1 model=goodix_optical spi_boundary=%s(qup=%u,hz=%u) "
	    "qsee_ta=%s(%uB) sep_apple_pay=0 "
	    "gpios(pwr=%u,rst=%u,irq=%u) ufp=(%u,%u,r=%u) "
	    "pwr=%s finger=%s hbm(en=%u,act=%u,dbv=0x%x,max=%ums,on=%u,to=%u) "
	    "irq(low=%u,cnt=%u) rst=%u down=%u hold=%u tz_denied=%u "
	    "qtee(probed=%u,smc=%u,shm=%u) spi_clk=%u/%u",
	    st->spi_tz_exclusive ? "tz_exclusive" : "hlos_shared",
	    RW_FP_QUP_ID, RW_FP_SPI_MAX_HZ,
	    RW_FP_QSEE_TA_NAME, RW_FP_QSEE_TA_TOTAL_BYTES,
	    RW_FP_GPIO_PWR, RW_FP_GPIO_RST, RW_FP_GPIO_IRQ,
	    RW_FP_UFP_CENTER_X_PX, RW_FP_UFP_CENTER_Y_PX, RW_FP_UFP_RADIUS_PX,
	    fp_pwr_str(st->power_state), fp_finger_str(st->finger_state),
	    st->hbm_policy_enabled ? 1u : 0u, st->hbm_active ? 1u : 0u,
	    st->current_dbv, st->hbm_max_pulse_ms,
	    st->hbm_on_count, st->hbm_timeout_count,
	    st->last_irq_low ? 1u : 0u, st->irq_count,
	    st->reset_count, st->ufp_down_count, st->ufp_hold_count,
	    st->tz_spi_denied_count,
	    st->qtee_probed ? 1u : 0u, st->qtee_smcinvoke_avail ? 1u : 0u,
	    st->qtee_shm_bridge_avail ? 1u : 0u,
	    st->spi_clk_enable_count, st->spi_clk_disable_count);
	if (n < 0) {
		buf[0] = '\0';
		return 0u;
	}
	if (st->qtee_probe_method != 0u && (size_t)n < cap) {
		int extra = snprintf(buf + (size_t)n, cap - (size_t)n,
		    " qtee_probe=(m=%u,rc=%d,a1=%d,a2=0x%x)",
		    (unsigned)st->qtee_probe_method, (int)st->qtee_probe_rc,
		    (int)st->qtee_probe_a1, (unsigned)st->qtee_probe_a2);
		if (extra > 0) {
			n += extra;
		}
	}
	if (st->qtee_hs_ran && (size_t)n < cap) {
		int extra;
		if (st->qtee_hs_ok) {
			extra = snprintf(buf + (size_t)n, cap - (size_t)n,
			    " qtee_hs=(env=%u,ver=%u.%u.%u,rel=%u,shm=%u/%u)",
			    st->qtee_client_env_id,
			    RW_FP_QTEE_VER_MAJOR(st->qtee_version_raw),
			    RW_FP_QTEE_VER_MINOR(st->qtee_version_raw),
			    RW_FP_QTEE_VER_PATCH(st->qtee_version_raw),
			    st->qtee_hs_released_ok ? 1u : 0u,
			    st->qtee_hs_used_shm ? 1u : 0u,
			    st->qtee_hs_shm_deleted_ok ? 1u : 0u);
		} else {
			extra = snprintf(buf + (size_t)n, cap - (size_t)n,
			    " qtee_hs=(env=0,dir=%d/%d,shmc=%d,rel=%u,shm=%u/%u)",
			    (int)st->qtee_hs_direct_rc, (int)st->qtee_hs_direct_res,
			    (int)st->qtee_hs_shm_create_rc,
			    st->qtee_hs_released_ok ? 1u : 0u,
			    st->qtee_hs_used_shm ? 1u : 0u,
			    st->qtee_hs_shm_deleted_ok ? 1u : 0u);
		}
		if (extra > 0) {
			n += extra;
		}
	}
	if (st->qtee_svc_probed && (size_t)n < cap) {
		const struct redwood_fp_qtee_services *sv = &st->qtee_svc;
		int extra = snprintf(buf + (size_t)n, cap - (size_t)n,
		    " qtee_svc=(m=%u,q7a=%u/%d,ac97=%u/%d,al3=%u/%d,u82=%u/%d,gf=%u:%u/%d,rel=%u/%u,shm=%u/%u)",
		    (unsigned)sv->method,
		    (sv->flags & RW_FP_QTEE_SVC_FLAG_QSEECOMPAT_AVAIL) ? 1u : 0u, (int)sv->qseecompat_rc,
		    (sv->flags & RW_FP_QTEE_SVC_FLAG_APPCLIENT_AVAIL) ? 1u : 0u, (int)sv->appclient_rc,
		    (sv->flags & RW_FP_QTEE_SVC_FLAG_APPLOADER3_AVAIL) ? 1u : 0u, (int)sv->apploader3_rc,
		    (sv->flags & RW_FP_QTEE_SVC_FLAG_UID82_AVAIL) ? 1u : 0u, (int)sv->uid82_rc,
		    (sv->flags & RW_FP_QTEE_SVC_FLAG_GOODIX_QSEE_RES) ? 1u : 0u,
		    (unsigned)sv->goodix_arch, (int)sv->goodix_lookup_rc,
		    (unsigned)sv->handles_released, (unsigned)sv->handles_opened,
		    (sv->flags & RW_FP_QTEE_SVC_FLAG_USED_SHM) ? 1u : 0u,
		    (unsigned)sv->shm_deleted_ok);
		if (extra > 0) {
			n += extra;
		}
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

/* ========================================================================== *
 * Section 3: XNU-12377 kernel integration, TLMM GPIO, /dev/redwood-fp        *
 * ========================================================================== */

#ifdef KERNEL

static LCK_GRP_DECLARE(fp_lck_grp, "nx789j-fp");
static LCK_MTX_DECLARE(fp_lock, &fp_lck_grp);

static struct rw_fp_state g_fp_state;
static struct rw_fp_ring g_fp_ring;
static vm_offset_t g_fp_tlmm;   /* permanently cached TLMM mapping (zero ml_io_unmap) */
static vm_offset_t g_fp_lowdma_va; /* permanently cached <4 GiB lowdma WCOMB page (zero ml_io_unmap) */
static uint64_t g_fp_lowdma_pa;
static bool g_fp_lowdma_checked;
static volatile uint32_t g_fp_quiesced;
static bool g_fp_devfs_ready;
static uint32_t g_fp_open_writers;

static uint64_t
fp_now_ms(void)
{
	uint64_t ns = 0ULL;
	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / 1000000ULL;
}

static bool
fp_tlmm_ensure_mapped_locked(void)
{
	if (g_fp_tlmm == 0) {
		g_fp_tlmm = ml_io_map(RW_FP_TLMM_PHYS, RW_FP_TLMM_SIZE);
	}
	return g_fp_tlmm != 0;
}

static void
fp_tlmm_gpio_output(unsigned pin, bool high, unsigned drive_ma)
{
	uint32_t drv = (drive_ma >= 2u) ? ((drive_ma / 2u - 1u) & 7u) : 0u;

	if (!fp_tlmm_ensure_mapped_locked() || pin >= 256u) {
		return;
	}
	*(volatile uint32_t *)(g_fp_tlmm + 0x1000UL * pin + 4UL) = high ? 2u : 0u;
	*(volatile uint32_t *)(g_fp_tlmm + 0x1000UL * pin) = (drv << 6) | (1u << 9);
}

static bool
fp_tlmm_gpio_read(unsigned pin)
{
	if (!fp_tlmm_ensure_mapped_locked() || pin >= 256u) {
		return false;
	}
	return (*(volatile uint32_t *)(g_fp_tlmm + 0x1000UL * pin + 4UL) & 1u) != 0u;
}

static void
fp_hw_set_pwr(__unused void *ctx, bool on)
{
	fp_tlmm_gpio_output(RW_FP_GPIO_PWR, on, 8u);
}

static void
fp_hw_set_rst(__unused void *ctx, bool high)
{
	fp_tlmm_gpio_output(RW_FP_GPIO_RST, high, 8u);
}

static bool
fp_hw_read_irq_low(__unused void *ctx)
{
	/* GPIO 99 is active-low (flags 0x2008): return true when line is LOW */
	return !fp_tlmm_gpio_read(RW_FP_GPIO_IRQ);
}

static void
fp_hw_delay_ms(__unused void *ctx, uint32_t ms)
{
	if (ms > 50u) {
		ms = 50u;
	}
	delay(ms * 1000u);
}

static bool
fp_hw_panel_is_off(__unused void *ctx)
{
	return (hakios_dada_panel_is_off != NULL) ? hakios_dada_panel_is_off() : false;
}

static uint32_t
fp_hw_panel_get_dbv(__unused void *ctx)
{
	return (hakios_dada_panel_get_brightness != NULL) ? hakios_dada_panel_get_brightness() : 0x03FFu;
}

static bool
fp_hw_panel_set_dbv(__unused void *ctx, uint32_t dbv)
{
	return (hakios_dada_panel_set_brightness != NULL) ? hakios_dada_panel_set_brightness(dbv) : false;
}

/*
 * Strictly read-only Qualcomm ARM64 SMCCC QCOM_SCM_SVC_INFO(0x06)/IS_CALL_AVAIL(0x01) probe.
 * Matches hakios_nx789j_modem.c / hakios_dada_camera.c SMC64 SIP calling convention.
 * Only called on explicit opt-in RW_FP_IOC_GET_QTEE_CAPS (never at boot, never writes TZ).
 */
static bool
fp_hw_scm_is_call_avail(__unused void *ctx, uint32_t target_fn_id)
{
#if defined(__aarch64__) || defined(__arm64__)
	const uint64_t fn = (1ULL << 30) | (2ULL << 24) |
	    ((uint64_t)RW_FP_QCOM_SMC_SVC_INFO << 8) | (uint64_t)RW_FP_QCOM_SMC_IS_CALL_AVAIL;
	uint64_t session = 0ULL;

	for (int i = 0; i < 64; i++) {
		register uint64_t x0 __asm__("x0") = (i == 0) ? fn : 1ULL;
		register uint64_t x1 __asm__("x1") = 1ULL; /* QCOM_SCM_ARGS(1, VAL) */
		register uint64_t x2 __asm__("x2") = (uint64_t)target_fn_id;
		register uint64_t x3 __asm__("x3") = 0ULL;
		register uint64_t x4 __asm__("x4") = 0ULL;
		register uint64_t x5 __asm__("x5") = 0ULL;
		register uint64_t x6 __asm__("x6") = session;
		register uint64_t x7 __asm__("x7") = 0ULL;

		__asm__ volatile ("smc #0"
		    : "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3),
		      "+r" (x4), "+r" (x5), "+r" (x6), "+r" (x7)
		    :
		    : "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");
		session = x6;
		if (x0 != 1ULL) {
			return (x0 == 0ULL && x1 != 0ULL);
		}
	}
#else
	(void)target_fn_id;
#endif
	return false;
}

/*
 * Lazily map a dedicated conflict-free 16 KiB <4 GiB lowdma staging page (+3.5 MiB) for SM8750
 * QTEE bidirectional IN/OUT shared buffers (+0x0000 4K in_buf, +0x1000 4K out_buf).
 * Mapped with VM_WIMG_DEFAULT (Normal Inner-Shareable WB Cacheable, matching Linux qcomtee CMA
 * and redwood_ufs.c) + FlushPoC_DcacheRegion before/after SMC (zero boot-time map, zero ml_io_unmap).
 */
static bool
fp_lowdma_ensure_mapped_locked(uint64_t *pa_out)
{
	if (!g_fp_lowdma_checked) {
		uint64_t low = 0ULL;
		uint32_t low_mb = 128u;
		g_fp_lowdma_checked = true;
		if (PE_parse_boot_argn("lowdma", &low, sizeof(low)) &&
		    low != 0ULL && low < 0x100000000ULL) {
			(void)PE_parse_boot_argn("lowdma_mb", &low_mb, sizeof(low_mb));
			if (low_mb == 0u || low_mb > 1024u) {
				low_mb = 128u;
			}
			uint64_t stage_pa = (low + RW_FP_LOWDMA_STAGE_OFF + (uint64_t)PAGE_MASK) &
			    ~(uint64_t)PAGE_MASK;
			uint64_t low_end = low + ((uint64_t)low_mb << 20);
			if (stage_pa + RW_FP_LOWDMA_STAGE_SIZE <= low_end &&
			    stage_pa + RW_FP_LOWDMA_STAGE_SIZE <= low + 0x00400000ULL &&
			    stage_pa + RW_FP_LOWDMA_STAGE_SIZE <= 0x100000000ULL &&
			    (stage_pa & 0xFFFULL) == 0ULL) {
				vm_offset_t va = ml_io_map_unmappable((vm_offset_t)stage_pa,
				    RW_FP_LOWDMA_STAGE_SIZE, VM_WIMG_DEFAULT);
				if (va != 0) {
					g_fp_lowdma_va = va;
					g_fp_lowdma_pa = stage_pa;
				}
			}
		}
	}
	if (g_fp_lowdma_va != 0 && g_fp_lowdma_pa != 0ULL) {
		if (pa_out != NULL) {
			*pa_out = g_fp_lowdma_pa;
		}
		return true;
	}
	return false;
}

static bool
fp_hw_scm_has_lowdma(__unused void *ctx)
{
	return fp_lowdma_ensure_mapped_locked(NULL);
}

/*
 * Upstream Linux drivers/firmware/qcom/qcom_scm-smc.c exact 4-register SCM call helper:
 *   - SCM_SMC_N_REG_ARGS = 4: args[0..3] go DIRECTLY in x2, x3, x4, x5 (ext_pa ONLY when nargs > 4!).
 *   - Strictly whitelisted to read-only QTEE SMCInvoke & paired SHM_BRIDGE CREATE/DELETE calls.
 *   - NEVER permits SHM_BRIDGE_ENABLE (0x42000C1C), preserving global TZ boot-time bridge policy.
 */
static int32_t
fp_hw_scm_smc64_4arg(uint32_t fn_id, uint32_t arginfo,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    int64_t *x1_out, int64_t *x2_out)
{
	if (x1_out != NULL) {
		*x1_out = 0;
	}
	if (x2_out != NULL) {
		*x2_out = 0;
	}
	if (fn_id != RW_FP_QCOM_SMC_SMCINVOKE_V2_64 &&
	    fn_id != RW_FP_QCOM_SMC_SMCINVOKE_64 &&
	    fn_id != RW_FP_QCOM_SMC_SMCINVOKE_V2 &&
	    fn_id != RW_FP_QCOM_SMC_SMCINVOKE &&
	    fn_id != RW_FP_QCOM_SMC_SMCINVOKE_CB_64 &&
	    fn_id != RW_FP_QCOM_SMC64_SHM_CREATE &&
	    fn_id != RW_FP_QCOM_SMC64_SHM_DELETE) {
		return RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
	}
#if defined(__aarch64__) || defined(__arm64__)
	const uint64_t fn = (uint64_t)fn_id;

	for (unsigned retry = 0u; retry <= RW_FP_QCOM_SMC_EBUSY_MAX_RETRY; retry++) {
		uint64_t session = 0ULL;
		int32_t rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		int64_t r1 = 0;
		int64_t r2 = 0;
		bool completed = false;

		for (int i = 0; i < 64; i++) {
			register uint64_t x0 __asm__("x0") = (i == 0) ? fn : 1ULL;
			register uint64_t x1 __asm__("x1") = (uint64_t)arginfo;
			register uint64_t x2 __asm__("x2") = a0;
			register uint64_t x3 __asm__("x3") = a1;
			register uint64_t x4 __asm__("x4") = a2;
			register uint64_t x5 __asm__("x5") = a3;
			register uint64_t x6 __asm__("x6") = session;
			register uint64_t x7 __asm__("x7") = 0ULL;

			__asm__ volatile ("smc #0"
			    : "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3),
			      "+r" (x4), "+r" (x5), "+r" (x6), "+r" (x7)
			    :
			    : "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");
			session = x6;
			if (x0 != 1ULL) {
				rc = (int32_t)(int64_t)x0;
				r1 = (int64_t)x1;
				r2 = (int64_t)x2;
				completed = true;
				break;
			}
		}
		if (!completed) {
			break;
		}
		if (rc == RW_FP_QCOM_SCM_V2_EBUSY && retry < RW_FP_QCOM_SMC_EBUSY_MAX_RETRY) {
			delay(1000u);
			continue;
		}
		if (x1_out != NULL) {
			*x1_out = r1;
		}
		if (x2_out != NULL) {
			*x2_out = r2;
		}
		return rc;
	}
#else
	(void)arginfo; (void)a0; (void)a1; (void)a2; (void)a3;
#endif
	return RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
}

static int32_t
fp_hw_tr_smc_invoke(__unused void *ctx, uint32_t fn_id,
    uint64_t in_pa, uint64_t in_sz, uint64_t out_pa, uint64_t out_sz,
    int64_t *resp_type_out, int64_t *qtee_res_out)
{
	return fp_hw_scm_smc64_4arg(fn_id, RW_FP_QCOM_SMC_SMCINVOKE_ARGI,
	    in_pa, in_sz, out_pa, out_sz, resp_type_out, qtee_res_out);
}

static int32_t
fp_hw_tr_smc_cb_rsp(__unused void *ctx, uint64_t out_pa, uint64_t out_sz,
    int64_t *resp_type_out, int64_t *qtee_res_out)
{
	return fp_hw_scm_smc64_4arg(RW_FP_QCOM_SMC_SMCINVOKE_CB_64, RW_FP_QCOM_SMC_SMCINVOKE_CB_ARGI,
	    out_pa, out_sz, 0ULL, 0ULL, resp_type_out, qtee_res_out);
}

static int32_t
fp_hw_tr_shm_create(__unused void *ctx, uint64_t pa, uint64_t sz, uint64_t *handle_out)
{
	int64_t res0 = 0, res1 = 0;
	uint64_t pfn_ns = pa | (uint64_t)RW_FP_QCOM_SCM_PERM_RW;
	uint64_t ipfn_s = pa | (uint64_t)RW_FP_QCOM_SCM_PERM_RW;
	uint64_t sz_fl = sz | (1ULL << RW_FP_QCOM_SHM_NUM_VM_SHIFT);
	int32_t rc = fp_hw_scm_smc64_4arg(RW_FP_QCOM_SMC64_SHM_CREATE, 4u,
	    pfn_ns, ipfn_s, sz_fl, (uint64_t)RW_FP_QCOM_SCM_VMID_HLOS, &res0, &res1);
	if (rc != 0) {
		return rc;
	}
	if (res0 != 0) {
		return (int32_t)res0;
	}
	if (handle_out != NULL) {
		*handle_out = (uint64_t)res1;
	}
	return 0;
}

static int32_t
fp_hw_tr_shm_delete(__unused void *ctx, uint64_t handle)
{
	int64_t res0 = 0, res1 = 0;
	return fp_hw_scm_smc64_4arg(RW_FP_QCOM_SMC64_SHM_DELETE, 1u,
	    handle, 0ULL, 0ULL, 0ULL, &res0, &res1);
}

static void
fp_hw_tr_sync_buf(__unused void *ctx, void *va, size_t sz)
{
#if defined(__aarch64__) || defined(__arm64__)
	if (va != NULL && sz > 0u) {
		FlushPoC_DcacheRegion((vm_offset_t)va, sz);
		__asm__ volatile ("dsb sy" ::: "memory");
	}
#else
	(void)va; (void)sz;
#endif
}

static const struct rw_fp_qtee_transport g_fp_qtee_tr = {
	.smc_invoke = fp_hw_tr_smc_invoke,
	.smc_cb_rsp = fp_hw_tr_smc_cb_rsp,
	.shm_create = fp_hw_tr_shm_create,
	.shm_delete = fp_hw_tr_shm_delete,
	.sync_buf   = fp_hw_tr_sync_buf,
};

static bool
fp_hw_scm_qtee_handshake(__unused void *ctx, bool allow_shm, struct rw_fp_qtee_hs_result *out)
{
	uint64_t stage_pa = 0ULL;
	if (!fp_lowdma_ensure_mapped_locked(&stage_pa)) {
		return false;
	}
	uint8_t *in_va = (uint8_t *)g_fp_lowdma_va;
	uint8_t *out_va = (uint8_t *)(g_fp_lowdma_va + RW_FP_QTEE_MSG_BUF_SIZE);
	return rw_fp_qtee_run_handshake(&g_fp_qtee_tr, NULL,
	    in_va, stage_pa, out_va, stage_pa + RW_FP_QTEE_MSG_BUF_SIZE,
	    RW_FP_QTEE_MSG_BUF_SIZE, allow_shm, out);
}

static bool
fp_hw_scm_qtee_probe_services(__unused void *ctx, bool allow_shm,
    struct redwood_fp_qtee_services *out)
{
	uint64_t stage_pa = 0ULL;
	if (!fp_lowdma_ensure_mapped_locked(&stage_pa)) {
		return false;
	}
	uint8_t *in_va = (uint8_t *)g_fp_lowdma_va;
	uint8_t *out_va = (uint8_t *)(g_fp_lowdma_va + RW_FP_QTEE_MSG_BUF_SIZE);
	return rw_fp_qtee_run_service_probe(&g_fp_qtee_tr, NULL,
	    in_va, stage_pa, out_va, stage_pa + RW_FP_QTEE_MSG_BUF_SIZE,
	    RW_FP_QTEE_MSG_BUF_SIZE, allow_shm, out);
}

/*
 * Strictly read-only, fixed 4-register zero-buffer SMCINVOKE fallback probe matching upstream
 * Linux qcom_scm_qtee_init() -> qcom_scm_qtee_invoke_smc(0,0,0,0) (x2..x5 all 0, zero DMA).
 */
static bool
fp_hw_scm_probe_qtee_invoke_ex(__unused void *ctx, uint32_t fn_id,
    int32_t *raw_rc_out, int64_t *res_a1_out, uint64_t *res_a2_out)
{
	int64_t r1 = 0, r2 = 0;
	int32_t rc = fp_hw_scm_smc64_4arg(fn_id, RW_FP_QCOM_SMC_SMCINVOKE_ARGI,
	    0ULL, 0ULL, 0ULL, 0ULL, &r1, &r2);
	if (raw_rc_out != NULL) {
		*raw_rc_out = rc;
	}
	if (res_a1_out != NULL) {
		*res_a1_out = r1;
	}
	if (res_a2_out != NULL) {
		*res_a2_out = (uint64_t)r2;
	}
	return (rc != RW_FP_QCOM_SMCCC_NOT_SUPPORTED &&
	    rc != RW_FP_QCOM_SCM_EOPNOTSUPP);
}

static bool
fp_hw_scm_probe_qtee_invoke(void *ctx, uint32_t fn_id, int32_t *raw_rc_out)
{
	return fp_hw_scm_probe_qtee_invoke_ex(ctx, fn_id, raw_rc_out, NULL, NULL);
}

static const struct rw_fp_hw_ops g_fp_hw_ops = {
	.gpio_set_pwr             = fp_hw_set_pwr,
	.gpio_set_rst             = fp_hw_set_rst,
	.gpio_read_irq_low        = fp_hw_read_irq_low,
	.delay_ms                 = fp_hw_delay_ms,
	.panel_is_off             = fp_hw_panel_is_off,
	.panel_get_dbv            = fp_hw_panel_get_dbv,
	.panel_set_dbv            = fp_hw_panel_set_dbv,
	.scm_is_call_avail        = fp_hw_scm_is_call_avail,
	.scm_probe_qtee_invoke    = fp_hw_scm_probe_qtee_invoke,
	.scm_probe_qtee_invoke_ex = fp_hw_scm_probe_qtee_invoke_ex,
	.scm_has_lowdma           = fp_hw_scm_has_lowdma,
	.scm_qtee_handshake       = fp_hw_scm_qtee_handshake,
	.scm_qtee_probe_services  = fp_hw_scm_qtee_probe_services,
};

static void
fp_ensure_init_locked(void)
{
	if (!g_fp_state.initialized) {
		rw_fp_state_reset(&g_fp_state);
		rw_fp_ring_reset(&g_fp_ring);
	}
}

static int
fp_dev_open(__unused dev_t dev, int flags, __unused int devtype, __unused struct proc *p)
{
	if (__atomic_load_n(&g_fp_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return ENXIO;
	}
	lck_mtx_lock(&fp_lock);
	fp_ensure_init_locked();
	if ((flags & FWRITE) != 0) {
		g_fp_open_writers++;
	}
	lck_mtx_unlock(&fp_lock);
	return 0;
}

static int
fp_dev_close(__unused dev_t dev, int flags, __unused int devtype, struct proc *p)
{
	bool wake = false;
	uint32_t before_tail;

	lck_mtx_lock(&fp_lock);
	if (p != NULL) {
		rw_fp_ring_release_pid(&g_fp_ring, (int32_t)proc_pid(p));
	}
	before_tail = g_fp_ring.tail;
	if ((flags & FWRITE) != 0 && g_fp_open_writers > 0u) {
		g_fp_open_writers--;
		if (g_fp_open_writers == 0u &&
		    __atomic_load_n(&g_fp_quiesced, __ATOMIC_ACQUIRE) == 0u) {
			rw_fp_release_writer_cleanup(&g_fp_state, &g_fp_ring, &g_fp_hw_ops, NULL,
			    fp_now_ms(), mach_absolute_time());
		}
	}
	wake = (g_fp_ring.tail != before_tail);
	lck_mtx_unlock(&fp_lock);
	if (wake) {
		wakeup(&g_fp_ring.evts);
	}
	return 0;
}

static int
fp_dev_read(__unused dev_t dev, struct uio *uio, int ioflag)
{
	struct redwood_fp_event ev;
	struct proc *cp = current_proc();
	int32_t pid = (cp != NULL) ? (int32_t)proc_pid(cp) : 0;
	int error = 0, moved = 0;

	if (uio_resid(uio) < (user_ssize_t)sizeof(ev)) {
		return EINVAL;
	}
	lck_mtx_lock(&fp_lock);
	fp_ensure_init_locked();
	while (!rw_fp_ring_has_pending_for_pid(&g_fp_ring, pid)) {
		struct timespec ts = { .tv_sec = 0, .tv_nsec = 100000000L };
		if (__atomic_load_n(&g_fp_quiesced, __ATOMIC_ACQUIRE) != 0u) {
			lck_mtx_unlock(&fp_lock);
			return ENXIO;
		}
		if (rw_fp_poll_tick(&g_fp_state, &g_fp_ring, &g_fp_hw_ops, NULL,
		    fp_now_ms(), mach_absolute_time()) &&
		    rw_fp_ring_has_pending_for_pid(&g_fp_ring, pid)) {
			break;
		}
		if ((ioflag & IO_NDELAY) != 0) {
			lck_mtx_unlock(&fp_lock);
			return EWOULDBLOCK;
		}
		error = msleep(&g_fp_ring.evts, &fp_lock, PZERO | PCATCH, "rw-fp", &ts);
		if (error != 0 && error != EWOULDBLOCK) {
			lck_mtx_unlock(&fp_lock);
			return error;
		}
	}
	while (uio_resid(uio) >= (user_ssize_t)sizeof(ev) &&
	    rw_fp_ring_pop_for_pid(&g_fp_ring, pid, &ev)) {
		lck_mtx_unlock(&fp_lock);
		error = uiomove((caddr_t)&ev, (int)sizeof(ev), uio);
		lck_mtx_lock(&fp_lock);
		if (error != 0) {
			break;
		}
		moved++;
	}
	lck_mtx_unlock(&fp_lock);
	return moved ? 0 : error;
}

static int
fp_dev_ioctl(__unused dev_t dev, u_long cmd, caddr_t data, int fflag, __unused struct proc *p)
{
	int rc = 0;
	bool wake = false;
	uint32_t before_tail;

	if (__atomic_load_n(&g_fp_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return ENXIO;
	}
	lck_mtx_lock(&fp_lock);
	fp_ensure_init_locked();
	before_tail = g_fp_ring.tail;

	switch (cmd) {
	case RW_FP_IOC_GET_CAPS:
		rw_fp_fill_caps((struct redwood_fp_caps *)data);
		rc = 0;
		break;
	case RW_FP_IOC_GET_STATE:
		(void)rw_fp_poll_tick(&g_fp_state, &g_fp_ring, &g_fp_hw_ops, NULL,
		    fp_now_ms(), mach_absolute_time());
		rw_fp_fill_state(&g_fp_state, (struct redwood_fp_ioctl_state *)data);
		rc = 0;
		break;
	case RW_FP_IOC_POWER_CTRL:
		if ((fflag & FWRITE) == 0) {
			rc = EPERM;
			break;
		}
		rc = rw_fp_power_ctrl(&g_fp_state, &g_fp_ring, &g_fp_hw_ops, NULL,
		    (*(const uint32_t *)data) != 0u, fp_now_ms(), mach_absolute_time());
		break;
	case RW_FP_IOC_RESET_PULSE:
		if ((fflag & FWRITE) == 0) {
			rc = EPERM;
			break;
		}
		rc = rw_fp_reset_pulse(&g_fp_state, &g_fp_ring, &g_fp_hw_ops, NULL,
		    fp_now_ms(), mach_absolute_time());
		break;
	case RW_FP_IOC_SET_HBM_POLICY: {
		if ((fflag & FWRITE) == 0) {
			rc = EPERM;
			break;
		}
		const struct redwood_fp_ioctl_hbm_policy *pol =
		    (const struct redwood_fp_ioctl_hbm_policy *)data;
		rc = rw_fp_set_hbm_policy(&g_fp_state, pol->enable_auto_hbm != 0u, pol->max_pulse_ms);
		break;
	}
	case RW_FP_IOC_FEED_TOUCH: {
		if ((fflag & FWRITE) == 0) {
			rc = EPERM;
			break;
		}
		const struct redwood_fp_ioctl_touch *t = (const struct redwood_fp_ioctl_touch *)data;
		uint64_t ms = (t->mono_ms != 0ULL) ? t->mono_ms : fp_now_ms();
		(void)rw_fp_on_touch(&g_fp_state, &g_fp_ring, &g_fp_hw_ops, NULL,
		    t->x_px, t->y_px, t->major_px, t->touch_down != 0u,
		    ms, mach_absolute_time());
		rc = 0;
		break;
	}
	case RW_FP_IOC_PROBE_SPI_BOUNDARY:
		rc = rw_fp_probe_spi_boundary(&g_fp_state, &g_fp_ring, fp_now_ms(), mach_absolute_time());
		break;
	case RW_FP_IOC_GET_QTEE_CAPS:
		rw_fp_probe_qtee_caps(&g_fp_state, &g_fp_hw_ops, NULL,
		    (struct redwood_fp_qtee_caps *)data);
		rc = 0;
		break;
	case RW_FP_IOC_SPI_CLK_CTRL:
		if ((fflag & FWRITE) == 0) {
			rc = EPERM;
			break;
		}
		rc = rw_fp_spi_clk_ctrl(&g_fp_state, (*(const uint32_t *)data) != 0u);
		break;
	case RW_FP_IOC_PROBE_QTEE_SERVICES:
		rw_fp_probe_qtee_services(&g_fp_state, &g_fp_hw_ops, NULL,
		    (struct redwood_fp_qtee_services *)data);
		rc = 0;
		break;
	default:
		rc = ENOTTY;
		break;
	}

	wake = (g_fp_ring.tail != before_tail);
	lck_mtx_unlock(&fp_lock);
	if (wake) {
		wakeup(&g_fp_ring.evts);
	}
	return rc;
}

static const struct cdevsw fp_cdevsw = {
	.d_open = fp_dev_open, .d_close = fp_dev_close,
	.d_read = fp_dev_read, .d_write = eno_rdwrt,
	.d_ioctl = fp_dev_ioctl, .d_stop = eno_stop, .d_reset = eno_reset,
	.d_select = eno_select, .d_mmap = eno_mmap, .d_strategy = eno_strat, .d_type = 0
};

void
redwood_fingerprint_init(void)
{
	__atomic_store_n(&g_fp_quiesced, 0u, __ATOMIC_RELEASE);
	lck_mtx_lock(&fp_lock);
	rw_fp_state_reset(&g_fp_state);
	rw_fp_ring_reset(&g_fp_ring);
	if (!g_fp_devfs_ready) {
		int major = cdevsw_add(-1, &fp_cdevsw);
		if (major >= 0 &&
		    devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0644,
		        "redwood-fp") != NULL) {
			g_fp_devfs_ready = true;
			printf("redwood-fp: /dev/redwood-fp ready (phase=F1, tz_spi=exclusive, boot_off=1)\n");
		}
	}
	lck_mtx_unlock(&fp_lock);
}

/* Lockless, sleep-free quiesce entry point for reboot/panic path */
void
redwood_fingerprint_quiesce(void)
{
	__atomic_store_n(&g_fp_quiesced, 1u, __ATOMIC_RELEASE);
}

void
redwood_fingerprint_on_touch(uint16_t x_px, uint16_t y_px, uint16_t major_px, bool touch_down)
{
	bool wake;

	if (__atomic_load_n(&g_fp_quiesced, __ATOMIC_ACQUIRE) != 0u) {
		return;
	}
	lck_mtx_lock(&fp_lock);
	fp_ensure_init_locked();
	wake = rw_fp_on_touch(&g_fp_state, &g_fp_ring, &g_fp_hw_ops, NULL,
	    x_px, y_px, major_px, touch_down, fp_now_ms(), mach_absolute_time());
	lck_mtx_unlock(&fp_lock);
	if (wake) {
		wakeup(&g_fp_ring.evts);
	}
}

static int
sysctl_nx789j_fp_probe(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	char buf[768];

	lck_mtx_lock(&fp_lock);
	fp_ensure_init_locked();
	(void)rw_fp_format_probe(&g_fp_state, buf, sizeof(buf));
	lck_mtx_unlock(&fp_lock);

	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

static int
sysctl_nx789j_fp_hbm_en(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	int val;
	int err;

	lck_mtx_lock(&fp_lock);
	fp_ensure_init_locked();
	val = g_fp_state.hbm_policy_enabled ? 1 : 0;
	lck_mtx_unlock(&fp_lock);

	err = sysctl_io_number(req, val, sizeof(val), &val, NULL);
	if (err != 0 || req->newptr == USER_ADDR_NULL) {
		return err;
	}
	if (val != 0 && val != 1) {
		return EINVAL;
	}
	lck_mtx_lock(&fp_lock);
	(void)rw_fp_set_hbm_policy(&g_fp_state, val != 0, g_fp_state.hbm_max_pulse_ms);
	lck_mtx_unlock(&fp_lock);
	return 0;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_fp_probe, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_fp_probe, "A",
    "NX789J Goodix optical UFP Phase F1 probe & TZ boundary summary");

SYSCTL_PROC(_hw, OID_AUTO, nx789j_fp_hbm_en, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_fp_hbm_en, "I",
    "NX789J optical UFP auto-HBM illumination policy (0=off, 1=opt-in with 1500ms cap)");

#endif /* KERNEL */
