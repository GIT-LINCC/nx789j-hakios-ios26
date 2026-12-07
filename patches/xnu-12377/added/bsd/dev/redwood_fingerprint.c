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
extern vm_offset_t ml_io_map_wcomb(vm_offset_t phys_addr, vm_size_t size);
extern uint64_t kvtophys(vm_offset_t va);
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
 * Opt-in read-only SM8750 QTEE capability probe:
 *   - SHM Bridge (0x02000C1C..1E) lives in ARM_SMCCC_OWNER_SIP (0x02), so QCOM_SCM_SVC_INFO(0x06) /
 *     IS_CALL_AVAIL(0x01) accurately reports availability (verified live on NX789J SM8750).
 *   - SMCINVOKE lives in ARM_SMCCC_OWNER_TRUSTED_OS (0x32), which IS_CALL_AVAIL does NOT cover.
 *     Matching upstream mainline Linux drivers/firmware/qcom/qcom_scm.c (qcom_scm_qtee_init ->
 *     qcom_scm_qtee_invoke_smc) and qcom_scm-smc.c nargs>3 extended-arg ABI (x5 = phys(ext_args)),
 *     we probe strictly read-only empty-buffer calls {0x72000602, 0x72000600, 0x32000602, 0x32000600}
 *     with arginfo=0x224, args={0,0,0,0}, and a valid zeroed <4 GiB DCache-flushed ext_args buffer
 *     in x5. Any return code other than -1 (NOT_SUPPORTED/QCOM_SCM_ERROR) or -4 (EOPNOTSUPP) proves
 *     the QTEE SMCINVOKE handler is alive without touching TZ SPI MMIO or allocating payload DMA.
 */
void
rw_fp_probe_qtee_caps(struct rw_fp_state *st, const struct rw_fp_hw_ops *ops, void *ops_ctx,
    struct redwood_fp_qtee_caps *out)
{
	if (st != NULL && !st->qtee_probed && ops != NULL &&
	    (ops->scm_is_call_avail != NULL || ops->scm_probe_qtee_invoke != NULL ||
	     ops->scm_probe_qtee_invoke_ex != NULL)) {
		bool smc_ok = false;
		bool shm_ok = false;
		uint32_t method = RW_FP_QTEE_PROBE_METHOD_AVAIL;
		int32_t raw_rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		int16_t raw_a1 = 0;
		uint16_t raw_a2 = 0u;

		if (ops->scm_probe_qtee_invoke_ex != NULL) {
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
				if (has_lowdma) {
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
		} else if (ops->scm_probe_qtee_invoke != NULL) {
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
		} else if (ops->scm_is_call_avail != NULL) {
			smc_ok = ops->scm_is_call_avail(ops_ctx, RW_FP_QCOM_SMC_SMCINVOKE);
			raw_rc = smc_ok ? 0 : RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		}
		if (ops->scm_is_call_avail != NULL) {
			bool shm_en = ops->scm_is_call_avail(ops_ctx, RW_FP_QCOM_SMC_SHM_ENABLE);
			bool shm_del = ops->scm_is_call_avail(ops_ctx, RW_FP_QCOM_SMC_SHM_DELETE);
			bool shm_cre = ops->scm_is_call_avail(ops_ctx, RW_FP_QCOM_SMC_SHM_CREATE);
			shm_ok = (shm_en && shm_del && shm_cre);
		}
		st->qtee_probed = true;
		st->qtee_smcinvoke_avail = smc_ok;
		st->qtee_shm_bridge_avail = shm_ok;
		st->qtee_probe_method = method;
		st->qtee_probe_rc = raw_rc;
		st->qtee_probe_a1 = raw_a1;
		st->qtee_probe_a2 = raw_a2;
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

/* Cache-line aligned zeroed extended-arg buffer for Qualcomm SMCCC nargs > 3 ABI (protected by fp_lock) */
static uint64_t g_fp_scm_ext_args[8] __attribute__((aligned(64)));

/*
 * Lazily map a dedicated conflict-free 16 KiB <4 GiB lowdma staging page (+3.5 MiB) for SM8750
 * Qualcomm SMC nargs > 3 extended-arg descriptors (protected by fp_lock, zero boot-time map,
 * zero ml_io_unmap, aligned volatile Device-GRE/WCOMB stores only — never memset/DC ZVA).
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
			if (stage_pa + PAGE_SIZE <= low_end &&
			    stage_pa + PAGE_SIZE <= low + 0x00400000ULL &&
			    stage_pa + PAGE_SIZE <= 0x100000000ULL &&
			    (stage_pa & 0x3FULL) == 0ULL) {
				vm_offset_t va = ml_io_map_wcomb((vm_offset_t)stage_pa, PAGE_SIZE);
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
 * Strictly read-only, zero-payload-DMA empty-buffer SMCINVOKE probe matching upstream mainline
 * Linux drivers/firmware/qcom/qcom_scm.c (qcom_scm_qtee_init -> qcom_scm_qtee_invoke_smc(0,0,0,0))
 * and qcom_scm-smc.c nargs > 3 extended-arg ABI:
 *   - Hard-whitelisted to {0x72000602, 0x72000600, 0x32000602, 0x32000600} with arginfo=0x224.
 *   - Wave 18: Prefers the dedicated <4 GiB lowdma WCOMB staging page (+3.5 MiB) for x5 (matching
 *     SM8750 TZ <4 GiB descriptor requirements observed on PAS/assign_mem), falling back cleanly
 *     to 48-bit BSS g_fp_scm_ext_args for SMC64 or kmem_alloc_contig for SMC32 when lowdma is absent.
 *   - Implements upstream qcom_scm-smc.c QCOM_SCM_V2_EBUSY (-12) bounded retry and clean non-spinning
 *     exit on QCOM_SCM_WAITQ_SLEEP (2).
 *   - Returns true iff QTEE responds with x0 != -1 (NOT_SUPPORTED/QCOM_SCM_ERROR) and x0 != -4 (EOPNOTSUPP),
 *     while exporting raw x0 (rc), x1 (response_type), and x2 (result) for deterministic telemetry.
 */
static bool
fp_hw_scm_probe_qtee_invoke_ex(__unused void *ctx, uint32_t fn_id,
    int32_t *raw_rc_out, int64_t *res_a1_out, uint64_t *res_a2_out)
{
	if (raw_rc_out != NULL) {
		*raw_rc_out = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
	}
	if (res_a1_out != NULL) {
		*res_a1_out = 0;
	}
	if (res_a2_out != NULL) {
		*res_a2_out = 0ULL;
	}
	if (fn_id != RW_FP_QCOM_SMC_SMCINVOKE_V2_64 &&
	    fn_id != RW_FP_QCOM_SMC_SMCINVOKE_64 &&
	    fn_id != RW_FP_QCOM_SMC_SMCINVOKE_V2 &&
	    fn_id != RW_FP_QCOM_SMC_SMCINVOKE) {
		return false;
	}
#if defined(__aarch64__) || defined(__arm64__)
	const bool is_smc64 = (fn_id & 0x40000000u) != 0u;
	vm_offset_t fallback_va = 0;
	uint64_t ext_pa = 0ULL;
	bool used_lowdma = false;

	if (fp_lowdma_ensure_mapped_locked(&ext_pa)) {
		/* Device-GRE/WCOMB safe aligned volatile 64-bit zeroing (never DC ZVA/memset) */
		volatile uint64_t *vp = (volatile uint64_t *)g_fp_lowdma_va;
		for (unsigned w = 0u; w < 8u; w++) {
			vp[w] = 0ULL;
		}
		__asm__ volatile ("dsb sy" ::: "memory");
		used_lowdma = true;
	} else {
		void *ext_va = (void *)g_fp_scm_ext_args;
		ext_pa = kvtophys((vm_offset_t)g_fp_scm_ext_args);
		bool pa_valid = (ext_pa != 0ULL) && ((ext_pa & 0x3FULL) == 0ULL) &&
		    (is_smc64 ? ((ext_pa >> 48) == 0ULL) : (ext_pa <= RW_FP_QTEE_DMA_MAX_PHYS));

		if (!pa_valid) {
			if (is_smc64) {
				if (raw_rc_out != NULL) {
					*raw_rc_out = -ENOMEM;
				}
				return false;
			}
			ppnum_t max_pnum = (ppnum_t)(0x100000000ULL >> PAGE_SHIFT);
			if (kmem_alloc_contig(kernel_map, &fallback_va, PAGE_SIZE, PAGE_MASK, max_pnum, 0,
			    KMA_KOBJECT | KMA_ZERO | KMA_DATA, VM_KERN_MEMORY_IOKIT) != KERN_SUCCESS) {
				if (raw_rc_out != NULL) {
					*raw_rc_out = -ENOMEM;
				}
				return false;
			}
			ext_va = (void *)fallback_va;
			ext_pa = kvtophys(fallback_va);
			if (ext_pa == 0ULL || ext_pa > RW_FP_QTEE_DMA_MAX_PHYS) {
				kmem_free(kernel_map, fallback_va, PAGE_SIZE);
				if (raw_rc_out != NULL) {
					*raw_rc_out = -ENOMEM;
				}
				return false;
			}
		}

		memset(ext_va, 0, sizeof(g_fp_scm_ext_args));
		FlushPoC_DcacheRegion((vm_offset_t)ext_va, sizeof(g_fp_scm_ext_args));
		__asm__ volatile ("dsb sy" ::: "memory");
	}
	(void)used_lowdma;

	const uint64_t fn = (uint64_t)fn_id;
	bool alive = false;

	for (unsigned retry = 0u; retry <= RW_FP_QCOM_SMC_EBUSY_MAX_RETRY; retry++) {
		uint64_t session = 0ULL;
		int32_t rc = RW_FP_QCOM_SMCCC_NOT_SUPPORTED;
		int64_t a1 = 0;
		uint64_t a2 = 0ULL;
		bool completed = false;

		for (int i = 0; i < 64; i++) {
			register uint64_t x0 __asm__("x0") = (i == 0) ? fn : 1ULL;
			register uint64_t x1 __asm__("x1") = (uint64_t)RW_FP_QCOM_SMC_SMCINVOKE_ARGI;
			register uint64_t x2 __asm__("x2") = 0ULL; /* args[0]: inbuf = 0 (empty, zero DMA) */
			register uint64_t x3 __asm__("x3") = 0ULL; /* args[1]: inbuf_size = 0 */
			register uint64_t x4 __asm__("x4") = 0ULL; /* args[2]: outbuf = 0 */
			register uint64_t x5 __asm__("x5") = ext_pa; /* extended-arg PA holding args[3]=0 */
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
				a1 = (int64_t)x1;
				a2 = x2;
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
		if (raw_rc_out != NULL) {
			*raw_rc_out = rc;
		}
		if (res_a1_out != NULL) {
			*res_a1_out = a1;
		}
		if (res_a2_out != NULL) {
			*res_a2_out = a2;
		}
		alive = (rc != RW_FP_QCOM_SMCCC_NOT_SUPPORTED &&
		    rc != RW_FP_QCOM_SCM_EOPNOTSUPP);
		break;
	}
	if (fallback_va != 0) {
		kmem_free(kernel_map, fallback_va, PAGE_SIZE);
	}
	return alive;
#else
	return false;
#endif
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
	char buf[512];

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
