/*
 * hakios_soc.c -- multi-device SM8750 hardware facts (nx789j, dada, dodge)
 *
 * Addresses verified against H:\unixnu-refs\device-dump\nx789j-stock.dts
 * and device trees for dada / dodge.
 */

#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/startup.h>
#include <libkern/libkern.h>
#include <mach/machine.h>
#include <mach/machine/vm_types.h>
#include <machine/machine_routines.h>
#include <pexpert/device_tree.h>
#include <pexpert/pexpert.h>
#include <sys/sysctl.h>
#include <sys/types.h>

#define HAKIOS_SCM_DEFINE_CORE
#include "hakios_soc.h"

const struct hakios_soc_facts hakios_soc_nx789j_facts = {
	.name = "sm8750",
	.device_names = (const char *const[]){ "nx789j", "dada", "dodge", "pakala", "sm8750", NULL },

	.soc_base = 0x00400000UL,
	.gic_dist = 0x16000000UL,
	.gic_redist = 0x16080000UL,
	.gic_redist_size = 0x200000UL,
	.gic_redist_stride = 0x40000UL,

	.cores = 8,
	.core_shift = 8,

	.smem_phys = 0x81d00000UL,
	.smem_size = 0x200000UL,
	.cmd_db_phys = 0x81c60000UL,
	.adsp_phys = 0x03000000UL,
	.adsp_memory = 0x9ee00000UL,
	.adsp_memory_size = 0x03a80000UL,   /* nx789j-stock.dts: adspslpi_region@9ee00000 */
	.ipcc_phys = 0x00406000UL,
	.rsc_phys = 0x16520000UL,          /* rsc@16500000 drv-2 */

	.ufs_hc_phys = 0x01d84000UL,
	.apps_smmu_phys = 0x15000000UL,
	.aoss_phys = 0x0c300000UL,
};

const struct hakios_soc_facts hakios_soc_dada_facts = {
	.name = "sm8750",
	.device_names = (const char *const[]){ "nx789j", "dada", "dodge", "pakala", "sm8750", NULL },

	.soc_base = 0x00400000UL,
	.gic_dist = 0x16000000UL,
	.gic_redist = 0x16080000UL,
	.gic_redist_size = 0x200000UL,
	.gic_redist_stride = 0x40000UL,

	.cores = 8,
	.core_shift = 8,

	.smem_phys = 0x81d00000UL,
	.smem_size = 0x200000UL,
	.cmd_db_phys = 0x81c60000UL,
	.adsp_phys = 0x03000000UL,
	.adsp_memory = 0x9ee00000UL,
	.adsp_memory_size = 0x04580000UL,
	.ipcc_phys = 0x00406000UL,
	.rsc_phys = 0x16520000UL,

	.ufs_hc_phys = 0x01d84000UL,
	.apps_smmu_phys = 0x15000000UL,
	.aoss_phys = 0x0c300000UL,
};

const struct hakios_soc_facts hakios_soc_dodge_facts = {
	.name = "sm8750",
	.device_names = (const char *const[]){ "nx789j", "dada", "dodge", "pakala", "sm8750", NULL },

	.soc_base = 0x00400000UL,
	.gic_dist = 0x16000000UL,
	.gic_redist = 0x16080000UL,
	.gic_redist_size = 0x200000UL,
	.gic_redist_stride = 0x40000UL,

	.cores = 8,
	.core_shift = 8,

	.smem_phys = 0x81d00000UL,
	.smem_size = 0x200000UL,
	.cmd_db_phys = 0x81c60000UL,
	.adsp_phys = 0x03000000UL,
	.adsp_memory = 0x9ee00000UL,
	.adsp_memory_size = 0x05080000UL,
	.ipcc_phys = 0x00406000UL,
	.rsc_phys = 0x16520000UL,

	.ufs_hc_phys = 0x01d84000UL,
	.apps_smmu_phys = 0x15000000UL,
	.aoss_phys = 0x0c300000UL,
};

static const struct hakios_soc_device hakios_devices[] = {
	{
		.name = "nx789j",
		.model = "nubia RedMagic 10 Pro (NX789J)",
		.facts = &hakios_soc_nx789j_facts,
		.panel_width = 1216, .panel_height = 2688,
		.touch_chip = "GT9916",
		.gpu_model = "Adreno830v2",
		.project = "NX789J",
	},
	{
		.name = "dodge",
		.model = "OnePlus 13 (PJZ110)",
		.facts = &hakios_soc_dodge_facts,
		.panel_width = 1440, .panel_height = 3168,
		.touch_chip = "S3910",
		.gpu_model = "Adreno830v2",
		.project = "23821",
	},
	{
		.name = "dada",
		.model = "Xiaomi 15",
		.facts = &hakios_soc_dada_facts,
		.panel_width = 1200, .panel_height = 2670,
		.touch_chip = NULL,
		.gpu_model = NULL,
		.project = NULL,
	},
};

static const char *hakios_soc_device_name;
static const struct hakios_soc_facts *hakios_soc_current;
static bool hakios_soc_read;

static const char *
hakios_soc_read_device_type(void)
{
	DTEntry entry;
	void const *value = NULL;
	unsigned int size = 0;

	if (kSuccess != SecureDTLookupEntry(0, "/arm-io", &entry))
		return NULL;
	if (kSuccess != SecureDTGetProperty(entry, "device_type", &value, &size))
		return NULL;
	if (value == NULL || size == 0 || size > 63)
		return NULL;

	static char buf[64];
	memcpy(buf, value, size);
	buf[size] = '\0';
	return buf;
}

/* ---- Pure v58-w7 NX789J SoC panel-geometry matcher (host-testable, FP_ARITH=0) --------------- */
static inline bool
hakios_soc_panel_geom_matches(uint32_t dev_w, uint32_t dev_h, uint64_t vid_w, uint64_t vid_h)
{
	return vid_w > 0ull && vid_h > 0ull &&
	    vid_w <= 65535ull && vid_h <= 65535ull &&
	    (uint32_t)vid_w == dev_w && (uint32_t)vid_h == dev_h;
}
/* ---- End pure v58-w7 NX789J SoC panel-geometry matcher --------------------------------------- */

__startup_func
static void
hakios_soc_init(void)
{
	if (hakios_soc_read)
		return;
	hakios_soc_read = true;

	const char *name = hakios_soc_read_device_type();
	if (name == NULL) {
		uint32_t fbw = 0, fbh = 0;
		if (PE_parse_boot_argn("nx789j", NULL, 0) != 0)
			name = "nx789j";
		else if (PE_parse_boot_argn("dada", NULL, 0) != 0)
			name = "dada";
		else if (PE_parse_boot_argn("dodge", NULL, 0) != 0)
			name = "dodge";
		else if (PE_parse_boot_argn("fbwidth", &fbw, sizeof(fbw)) &&
		    PE_parse_boot_argn("fbheight", &fbh, sizeof(fbh))) {
			for (unsigned i = 0; i < sizeof(hakios_devices) / sizeof(hakios_devices[0]); i++) {
				if (hakios_devices[i].panel_width == fbw && hakios_devices[i].panel_height == fbh) {
					name = hakios_devices[i].name;
					break;
				}
			}
		} else if (PE_state.video.v_width > 0 && PE_state.video.v_height > 0) {
			for (unsigned i = 0; i < sizeof(hakios_devices) / sizeof(hakios_devices[0]); i++) {
				if (hakios_soc_panel_geom_matches(hakios_devices[i].panel_width,
				    hakios_devices[i].panel_height,
				    (uint64_t)PE_state.video.v_width,
				    (uint64_t)PE_state.video.v_height)) {
					name = hakios_devices[i].name;
					break;
				}
			}
		}
	}

	if (name != NULL) {
		for (unsigned i = 0; i < sizeof(hakios_devices) / sizeof(hakios_devices[0]); i++) {
			if (strcmp(hakios_devices[i].name, name) == 0) {
				hakios_soc_device_name = hakios_devices[i].name;
				hakios_soc_current = hakios_devices[i].facts;
				printf("hakios: this is the %s (%s)\n", hakios_soc_device_name,
				    hakios_devices[i].model);
				return;
			}
		}
		printf("hakios: unknown device \"%s\": no hardware facts for it\n", name);
		return;
	}

	printf("hakios: no device identity in the device tree\n");
}

const char *
hakios_soc_device(void)
{
	hakios_soc_init();
	return hakios_soc_device_name;
}

const struct hakios_soc_facts *
hakios_soc_facts(void)
{
	hakios_soc_init();
	return hakios_soc_current;
}

bool
hakios_soc_is_sm8750(void)
{
	hakios_soc_init();
	return hakios_soc_current != NULL && strcmp(hakios_soc_current->name, "sm8750") == 0;
}

const struct hakios_soc_device *
hakios_soc_device_info(void)
{
	hakios_soc_init();
	if (hakios_soc_device_name == NULL)
		return NULL;
	for (unsigned i = 0; i < sizeof(hakios_devices) / sizeof(hakios_devices[0]); i++)
		if (strcmp(hakios_devices[i].name, hakios_soc_device_name) == 0)
			return &hakios_devices[i];
	return NULL;
}

/* ---- Unified Qualcomm SCM SMC Coordinator (upstream Linux qcom_scm-smc.c parity) ------------- */
static LCK_GRP_DECLARE(hakios_scm_lock_grp, "hakios-scm");
static LCK_MTX_DECLARE(hakios_scm_lock, &hakios_scm_lock_grp);

static uint64_t g_scm_calls;
static uint64_t g_scm_atomic_calls;
static uint64_t g_scm_preempts;
static uint64_t g_scm_max_preempts;
static uint64_t g_scm_waitq_sleeps;
static uint64_t g_scm_ebusy_retries;
static uint64_t g_scm_failures;

static void
hakios_scm_hw_smc(__unused void *ctx,
    uint64_t *px0, uint64_t *px1, uint64_t *px2, uint64_t *px3,
    uint64_t *px4, uint64_t *px5, uint64_t *px6, uint64_t *px7)
{
#if defined(__aarch64__) || defined(__arm64__)
	register uint64_t x0 __asm__("x0") = *px0;
	register uint64_t x1 __asm__("x1") = *px1;
	register uint64_t x2 __asm__("x2") = *px2;
	register uint64_t x3 __asm__("x3") = *px3;
	register uint64_t x4 __asm__("x4") = *px4;
	register uint64_t x5 __asm__("x5") = *px5;
	register uint64_t x6 __asm__("x6") = *px6;
	register uint64_t x7 __asm__("x7") = *px7;

	__asm__ volatile ("smc #0"
	    : "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3),
	      "+r" (x4), "+r" (x5), "+r" (x6), "+r" (x7)
	    :
	    : "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "memory");

	*px0 = x0;
	*px1 = x1;
	*px2 = x2;
	*px3 = x3;
	*px4 = x4;
	*px5 = x5;
	*px6 = x6;
	*px7 = x7;
#else
	*px0 = (uint64_t)(int64_t)HAKIOS_SCM_EOPNOTSUPP;
	*px1 = ~0ULL;
	*px2 = 0ULL;
	*px3 = 0ULL;
	(void)px4; (void)px5; (void)px6; (void)px7;
#endif
}

static void
hakios_scm_hw_lock(__unused void *ctx)
{
	lck_mtx_lock(&hakios_scm_lock);
}

static void
hakios_scm_hw_unlock(__unused void *ctx)
{
	lck_mtx_unlock(&hakios_scm_lock);
}

static void
hakios_scm_hw_sleep_ms(__unused void *ctx, uint32_t ms)
{
	if (ms == 0u) {
		return;
	}
	if (ml_get_interrupts_enabled()) {
		delay_for_interval(ms, NSEC_PER_MSEC);
	} else {
		delay(ms * 1000u);
	}
}

static const struct hakios_scm_ops hakios_scm_hw_ops = {
	.smc = hakios_scm_hw_smc,
	.lock = hakios_scm_hw_lock,
	.unlock = hakios_scm_hw_unlock,
	.sleep_ms = hakios_scm_hw_sleep_ms,
	.max_preempts = HAKIOS_SCM_MAX_PREEMPTS,
	.ebusy_wait_ms = HAKIOS_SCM_EBUSY_WAIT_MS,
	.ebusy_max_retry = HAKIOS_SCM_EBUSY_MAX_RETRY,
	.waitq_poll_ms = HAKIOS_SCM_WAITQ_POLL_MS,
	.max_waitq_polls = HAKIOS_SCM_WAITQ_MAX_POLLS,
	.max_waitq_sleeps = HAKIOS_SCM_WAITQ_MAX_SLEEPS,
};

int32_t
hakios_scm_call_ex(uint64_t fn, uint64_t arginfo,
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    bool atomic, struct hakios_scm_res *res_out)
{
	struct hakios_scm_res res = { ~0ULL, 0ULL, 0ULL };
	struct hakios_scm_call_trace tr = { 0u, 0u, 0u, false };
	bool use_atomic = atomic || !ml_get_interrupts_enabled();

	__atomic_fetch_add(&g_scm_calls, 1ULL, __ATOMIC_RELAXED);
	if (use_atomic) {
		__atomic_fetch_add(&g_scm_atomic_calls, 1ULL, __ATOMIC_RELAXED);
	}

	int32_t rc = hakios_scm_core_exec(&hakios_scm_hw_ops, NULL,
	    fn, arginfo, a0, a1, a2, a3, use_atomic, &res, &tr);

	if (tr.preempts != 0u) {
		__atomic_fetch_add(&g_scm_preempts, (uint64_t)tr.preempts, __ATOMIC_RELAXED);
		uint64_t prev = __atomic_load_n(&g_scm_max_preempts, __ATOMIC_RELAXED);
		while ((uint64_t)tr.preempts > prev &&
		    !__atomic_compare_exchange_n(&g_scm_max_preempts, &prev, (uint64_t)tr.preempts,
		        true, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
		}
	}
	if (tr.waitq_sleeps != 0u) {
		__atomic_fetch_add(&g_scm_waitq_sleeps, (uint64_t)tr.waitq_sleeps, __ATOMIC_RELAXED);
	}
	if (tr.ebusy_retries != 0u) {
		__atomic_fetch_add(&g_scm_ebusy_retries, (uint64_t)tr.ebusy_retries, __ATOMIC_RELAXED);
	}
	if (rc != 0) {
		__atomic_fetch_add(&g_scm_failures, 1ULL, __ATOMIC_RELAXED);
	}
	if (tr.preempts >= 100u || tr.waitq_sleeps != 0u || tr.ebusy_retries != 0u || tr.preempt_exhausted) {
		printf("hakios-scm: fn=%#llx a0=%#llx rc=%d ans=%#llx preempts=%u waitq=%u ebusy=%u atomic=%u\n",
		    fn, a0, rc, res.a1, tr.preempts, tr.waitq_sleeps, tr.ebusy_retries,
		    use_atomic ? 1u : 0u);
	}

	if (res_out != NULL) {
		*res_out = res;
	}
	return rc;
}

void
hakios_scm_get_stats(struct hakios_scm_stats *out)
{
	if (out == NULL) {
		return;
	}
	out->calls = __atomic_load_n(&g_scm_calls, __ATOMIC_RELAXED);
	out->atomic_calls = __atomic_load_n(&g_scm_atomic_calls, __ATOMIC_RELAXED);
	out->preempts = __atomic_load_n(&g_scm_preempts, __ATOMIC_RELAXED);
	out->max_preempts = __atomic_load_n(&g_scm_max_preempts, __ATOMIC_RELAXED);
	out->waitq_sleeps = __atomic_load_n(&g_scm_waitq_sleeps, __ATOMIC_RELAXED);
	out->ebusy_retries = __atomic_load_n(&g_scm_ebusy_retries, __ATOMIC_RELAXED);
	out->failures = __atomic_load_n(&g_scm_failures, __ATOMIC_RELAXED);
}

static int
hakios_scm_stats_sysctl(__unused struct sysctl_oid *oidp, __unused void *arg1,
    __unused int arg2, struct sysctl_req *req)
{
	struct hakios_scm_stats st;
	char buf[224];

	hakios_scm_get_stats(&st);
	snprintf(buf, sizeof(buf),
	    "calls=%llu atomic=%llu preempts=%llu max_preempts=%llu waitq_sleeps=%llu ebusy_retries=%llu failures=%llu",
	    st.calls, st.atomic_calls, st.preempts, st.max_preempts,
	    st.waitq_sleeps, st.ebusy_retries, st.failures);
	return sysctl_io_string(req, buf, sizeof(buf), 0, NULL);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_scm_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, hakios_scm_stats_sysctl, "A",
    "Unified SM8750 Qualcomm SCM SMC telemetry");
