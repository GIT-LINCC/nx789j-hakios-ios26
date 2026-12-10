/*
 * hakios_soc.h -- which phone is this?
 *
 * One place that answers it, so that no driver has to carry its own copy of
 * the question. See hakios_soc.c for where the numbers come from.
 */

#ifndef _HAKIOS_SOC_H
#define _HAKIOS_SOC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef KERNEL
#include <sys/types.h>
#endif

/*
 * The hardware facts of a phone: what its SoC is, and where its blocks live.
 * Every value was read out of the phone's own device tree.
 */
struct hakios_soc_facts {
	const char *name;                    /* the SoC's family: "sm8750" */
	const char *const *device_names;     /* the phones of this family */

	uint64_t soc_base;                   /* where the loader says the peripherals begin */
	uint64_t gic_dist, gic_redist;
	uint64_t gic_redist_size;
	uint64_t gic_redist_stride;

	int cores;
	int core_shift;                      /* the bit of MPIDR the cores are numbered in */

	uint64_t smem_phys, smem_size;
	uint64_t cmd_db_phys;
	uint64_t adsp_phys;                  /* the ADSP remoteproc */
	uint64_t adsp_memory, adsp_memory_size;
	uint64_t ipcc_phys;
	uint64_t rsc_phys;                   /* drv-2, the third pair */

	uint64_t ufs_hc_phys;
	uint64_t apps_smmu_phys;
	uint64_t aoss_phys;
};

/* What is this phone's own, as opposed to its SoC's. */
struct hakios_soc_device {
	const char *name;                    /* "dodge", "dada" */
	const char *model;                   /* "OnePlus 13 (PJZ110)" */
	const struct hakios_soc_facts *facts;

	uint32_t panel_width, panel_height;
	const char *touch_chip;
	const char *gpu_model;
	const char *project;                 /* the vendor's project number */
};

/*
 * The phone's name ("dodge"), or NULL when the tree does not say.
 * The tree is read once, in a startup function; this just hands back the answer.
 */
const char *hakios_soc_device(void);

/* The hardware facts of the SoC, or NULL when the phone is unknown. */
const struct hakios_soc_facts *hakios_soc_facts(void);

/* True when this is one of the phones of the SM8750 family. */
bool hakios_soc_is_sm8750(void);

/* The phone's own facts (panel, touch, GPU), or NULL. */
const struct hakios_soc_device *hakios_soc_device_info(void);

/*
 * Unified SM8750 Qualcomm SCM SMC transport (aligned with upstream Linux
 * drivers/firmware/qcom/qcom_scm-smc.c & qcom_scm.h):
 *   - Global kernel mutex serialization for non-atomic SMC calls across all drivers
 *   - Never-abandon QCOM_SCM_INTERRUPTED (1) resumption loop preserving x6 session
 *   - QCOM_SCM_WAITQ_SLEEP (2) wait via GET_WQ_CTX (0xC2002403) + WAITQ_RESUME (0x42002402)
 *   - QCOM_SCM_V2_EBUSY (-12) backoff retry (20 x 30 ms)
 *   - Lockless, sleep-free execution when atomic == true (or interrupts disabled)
 */
#define HAKIOS_SCM_INTERRUPTED          1
#define HAKIOS_SCM_WAITQ_SLEEP          2
#define HAKIOS_SCM_ERROR                (-1)
#define HAKIOS_SCM_EOPNOTSUPP           (-4)
#define HAKIOS_SCM_V2_EBUSY             (-12)

#define HAKIOS_SCM_WAITQ_RESUME_FN      0x42002402ULL
#define HAKIOS_SCM_WAITQ_GET_CTX_FN     0xC2002403ULL

#define HAKIOS_SCM_EBUSY_WAIT_MS        30u
#define HAKIOS_SCM_EBUSY_MAX_RETRY      20u
#define HAKIOS_SCM_MAX_PREEMPTS         1000000u
#define HAKIOS_SCM_WAITQ_POLL_MS        2u
#define HAKIOS_SCM_WAITQ_MAX_POLLS      2500u
#define HAKIOS_SCM_WAITQ_MAX_SLEEPS     64u

struct hakios_scm_res {
	uint64_t a1;
	uint64_t a2;
	uint64_t a3;
};

struct hakios_scm_stats {
	uint64_t calls;
	uint64_t atomic_calls;
	uint64_t preempts;
	uint64_t max_preempts;
	uint64_t waitq_sleeps;
	uint64_t ebusy_retries;
	uint64_t failures;
};

int32_t hakios_scm_call_ex(uint64_t fn, uint64_t arginfo,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    bool atomic, struct hakios_scm_res *res_out);

void hakios_scm_get_stats(struct hakios_scm_stats *out);

#ifdef HAKIOS_SCM_DEFINE_CORE
/* Pure single-source-of-truth SCM state machine (FP_ARITH=0, kernel + host testable) */
struct hakios_scm_ops {
	void (*smc)(void *ctx,
	    uint64_t *x0, uint64_t *x1, uint64_t *x2, uint64_t *x3,
	    uint64_t *x4, uint64_t *x5, uint64_t *x6, uint64_t *x7);
	void (*lock)(void *ctx);
	void (*unlock)(void *ctx);
	void (*sleep_ms)(void *ctx, uint32_t ms);
	uint32_t max_preempts;
	uint32_t ebusy_wait_ms;
	uint32_t ebusy_max_retry;
	uint32_t waitq_poll_ms;
	uint32_t max_waitq_polls;
	uint32_t max_waitq_sleeps;
};

struct hakios_scm_call_trace {
	uint32_t preempts;
	uint32_t waitq_sleeps;
	uint32_t ebusy_retries;
	bool preempt_exhausted;
};

static inline bool
hakios_scm_core_do_quirk(const struct hakios_scm_ops *ops, void *ctx,
    uint64_t fn, uint64_t arginfo,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t *r0, uint64_t *r1, uint64_t *r2, uint64_t *r3,
    struct hakios_scm_call_trace *tr)
{
	uint64_t x0_in = fn;
	uint64_t session = 0ULL;
	uint32_t limit = (ops->max_preempts != 0u) ? ops->max_preempts : HAKIOS_SCM_MAX_PREEMPTS;
	uint32_t p = 0u;

	for (;;) {
		uint64_t rx0 = x0_in;
		uint64_t rx1 = arginfo;
		uint64_t rx2 = a0;
		uint64_t rx3 = a1;
		uint64_t rx4 = a2;
		uint64_t rx5 = a3;
		uint64_t rx6 = session;
		uint64_t rx7 = 0ULL;

		ops->smc(ctx, &rx0, &rx1, &rx2, &rx3, &rx4, &rx5, &rx6, &rx7);
		session = rx6;
		if (rx0 != (uint64_t)HAKIOS_SCM_INTERRUPTED) {
			*r0 = rx0;
			*r1 = rx1;
			*r2 = rx2;
			*r3 = rx3;
			if (tr != NULL) {
				tr->preempts += p;
			}
			return true;
		}
		x0_in = (uint64_t)HAKIOS_SCM_INTERRUPTED;
		p++;
		if (p >= limit) {
			*r0 = (uint64_t)(int64_t)HAKIOS_SCM_ERROR;
			*r1 = ~0ULL;
			*r2 = 0ULL;
			*r3 = 0ULL;
			if (tr != NULL) {
				tr->preempts += p;
				tr->preempt_exhausted = true;
			}
			return false;
		}
	}
}

static inline bool
hakios_scm_core_do_waitq(const struct hakios_scm_ops *ops, void *ctx,
    uint64_t fn, uint64_t arginfo,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t *r0, uint64_t *r1, uint64_t *r2, uint64_t *r3,
    struct hakios_scm_call_trace *tr)
{
	uint64_t cur_fn = fn;
	uint64_t cur_ai = arginfo;
	uint64_t cur_a0 = a0;
	uint64_t cur_a1 = a1;
	uint64_t cur_a2 = a2;
	uint64_t cur_a3 = a3;
	uint32_t max_sleeps = (ops->max_waitq_sleeps != 0u) ? ops->max_waitq_sleeps : HAKIOS_SCM_WAITQ_MAX_SLEEPS;
	uint32_t max_polls = (ops->max_waitq_polls != 0u) ? ops->max_waitq_polls : HAKIOS_SCM_WAITQ_MAX_POLLS;
	uint32_t poll_ms = (ops->waitq_poll_ms != 0u) ? ops->waitq_poll_ms : HAKIOS_SCM_WAITQ_POLL_MS;
	uint32_t fallback_ms = (ops->ebusy_wait_ms != 0u) ? ops->ebusy_wait_ms : HAKIOS_SCM_EBUSY_WAIT_MS;
	uint32_t wq_rounds = 0u;

	for (;;) {
		if (!hakios_scm_core_do_quirk(ops, ctx, cur_fn, cur_ai,
		    cur_a0, cur_a1, cur_a2, cur_a3, r0, r1, r2, r3, tr)) {
			return false;
		}
		if (*r0 != (uint64_t)HAKIOS_SCM_WAITQ_SLEEP) {
			return true;
		}
		uint32_t wq_ctx = (uint32_t)(*r1);
		uint32_t smc_call_ctx = (uint32_t)(*r2);
		if (wq_rounds >= max_sleeps) {
			return true;
		}
		wq_rounds++;
		if (tr != NULL) {
			tr->waitq_sleeps++;
		}

		bool got_wake = false;
		bool get_ctx_unavail = false;
		for (uint32_t poll = 0u; poll < max_polls; poll++) {
			uint64_t w0 = 0ULL, w1 = 0ULL, w2 = 0ULL, w3 = 0ULL;
			if (hakios_scm_core_do_quirk(ops, ctx, HAKIOS_SCM_WAITQ_GET_CTX_FN,
			    0ULL, 0ULL, 0ULL, 0ULL, 0ULL, &w0, &w1, &w2, &w3, tr)) {
				int32_t wst = (int32_t)w0;
				if (wst == 0) {
					if ((uint32_t)w1 == wq_ctx) {
						got_wake = true;
						break;
					}
					if (w3 != 0ULL) {
						continue;
					}
				} else if (wst == HAKIOS_SCM_EOPNOTSUPP) {
					get_ctx_unavail = true;
					break;
				}
			}
			if (ops->sleep_ms != NULL) {
				ops->sleep_ms(ctx, poll_ms);
			}
		}
		if (get_ctx_unavail && ops->sleep_ms != NULL) {
			ops->sleep_ms(ctx, fallback_ms);
		}

		cur_fn = HAKIOS_SCM_WAITQ_RESUME_FN;
		cur_ai = 1ULL; /* QCOM_SCM_ARGS(1) */
		cur_a0 = (uint64_t)smc_call_ctx;
		cur_a1 = 0ULL;
		cur_a2 = 0ULL;
		cur_a3 = 0ULL;
		if (!got_wake && !get_ctx_unavail) {
			(void)hakios_scm_core_do_quirk(ops, ctx, cur_fn, cur_ai,
			    cur_a0, cur_a1, cur_a2, cur_a3, r0, r1, r2, r3, tr);
			return true;
		}
	}
}

static inline int32_t
hakios_scm_core_exec(const struct hakios_scm_ops *ops, void *ctx,
    uint64_t fn, uint64_t arginfo,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    bool atomic, struct hakios_scm_res *res_out,
    struct hakios_scm_call_trace *tr_out)
{
	uint64_t r0 = (uint64_t)(int64_t)HAKIOS_SCM_ERROR;
	uint64_t r1 = ~0ULL, r2 = 0ULL, r3 = 0ULL;
	struct hakios_scm_call_trace tr = { 0u, 0u, 0u, false };
	uint32_t ebusy_max = (ops->ebusy_max_retry != 0u) ? ops->ebusy_max_retry : HAKIOS_SCM_EBUSY_MAX_RETRY;
	uint32_t ebusy_ms = (ops->ebusy_wait_ms != 0u) ? ops->ebusy_wait_ms : HAKIOS_SCM_EBUSY_WAIT_MS;

	if (atomic) {
		(void)hakios_scm_core_do_quirk(ops, ctx, fn, arginfo,
		    a0, a1, a2, a3, &r0, &r1, &r2, &r3, &tr);
	} else {
		for (uint32_t retry = 0u; ; retry++) {
			if (ops->lock != NULL) {
				ops->lock(ctx);
			}
			bool ok = hakios_scm_core_do_waitq(ops, ctx, fn, arginfo,
			    a0, a1, a2, a3, &r0, &r1, &r2, &r3, &tr);
			if (ops->unlock != NULL) {
				ops->unlock(ctx);
			}
			if (!ok) {
				break;
			}
			if ((int32_t)r0 == HAKIOS_SCM_V2_EBUSY && retry < ebusy_max) {
				tr.ebusy_retries++;
				if (ops->sleep_ms != NULL) {
					ops->sleep_ms(ctx, ebusy_ms);
				}
				continue;
			}
			break;
		}
	}

	if (res_out != NULL) {
		res_out->a1 = r1;
		res_out->a2 = r2;
		res_out->a3 = r3;
	}
	if (tr_out != NULL) {
		*tr_out = tr;
	}
	return (int32_t)r0;
}
#endif /* HAKIOS_SCM_DEFINE_CORE */

#endif /* _HAKIOS_SOC_H */
