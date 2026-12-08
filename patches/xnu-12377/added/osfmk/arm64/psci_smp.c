/*
 * More than one processor on generic (non-Apple) ARMv8 boards.
 *
 * On Apple hardware the other cores are powered up by closed drivers. Here
 * the firmware does it, through the standard power interface of ARM systems
 * (PSCI): CPU_ON starts a core at an address of the caller's choice, CPU_OFF
 * stops the calling core for good. The address we give is the kernel's own
 * reset vector (LowResetVectorBase in start.s), so that a new core takes the
 * path Apple's cores take: it finds its cpu data by its MPIDR, turns the MMU
 * on and comes out in arm_init_cpu(). The calls are made with SMC or, under
 * a hypervisor that implements them itself, with HVC; the boot loader says
 * which (/chosen/psci-method).
 *
 * The platform expert (iokit/Kernel/GenericARMPE.cpp) registers the cores of
 * the device tree and starts them here, one after the other. Signals between
 * processors are interrupts of the GIC (gic_v3_irq.c).
 *
 * A new core begins with its MMU and caches off, and what it reads then it
 * reads from memory. On real hardware that is not the same as what the
 * running processors see: under Qualcomm's hypervisor (the phone this was
 * written for) a line that is dirty in another core's cache is simply not
 * there yet. QEMU has no cache and shows none of this. So before CPU_ON
 * everything that core will read before its MMU is on is written back to
 * memory (psci_smp_start_cpu()), and what it writes in that state is read
 * only after throwing away the reader's cached copy.
 *
 * The other half is the way out. The kernel ends by returning to the boot
 * loader (loader_return.c), and the loader gets back only what it started:
 * one core, the boot processor's. psci_smp_stop_others() makes every other
 * core switch itself off first, wherever it is.
 */
#include <mach/mach_types.h>
#include <kern/clock.h>
#include <kern/cpu_number.h>
#include <kern/debug.h>
#include <kern/kalloc.h>
#include <kern/misc_protos.h>
#include <libkern/kernel_mach_header.h>
#include <machine/atomic.h>

#include <kern/processor.h>

/*
 * The boot processor's number. (Not redwood's master_cpu: nothing sets it in this kernel, it stays -1,
 * and with it the boot processor took itself for another core at the return to the loader.)
 */
static inline int
psci_smp_boot_cpu(void)
{
	return master_processor->cpu_id;
}
#include <arm/caches_internal.h>
#include <arm/cpu_data_internal.h>
#include <arm/cpu_internal.h>
#include <arm/machine_routines.h>
#include <arm64/proc_reg.h>
#include <arm64/psci_smp.h>
#include <pexpert/pexpert.h>
#include <pexpert/device_tree.h>
#include <pexpert/arm64/board_config.h>
#include <vm/pmap.h>

#if defined(GENERIC_PSCI_SMP)

#define PSCI_CPU_SUSPEND        0xC4000001u
#define PSCI_CPU_OFF            0x84000002u
#define PSCI_CPU_ON             0xC4000003u
#define PSCI_AFFINITY_INFO      0xC4000004u
#define PSCI_SYSTEM_OFF         0x84000008u
#define PSCI_FEATURES           0x8400000Au
#define PSCI_SET_SUSPEND_MODE   0x8400000Fu     /* DEN0022D §5.19: 0=PC, 1=OSI (0x0E was SYSTEM_SUSPEND!) */
#define PSCI_RET_DENIED         (-3)

/* Qualcomm SM8750 PSCI 1.0 retention idle states (StateType bit 30 == 0: standby/retention, returns inline like WFI) */
#define PSCI_STATE_CORE_RET     0x00000004u     /* medium/large-cluster c4 ret (min residency 560 us) */
#define PSCI_STATE_CLUS_RET_PLL 0x01000054u     /* cluster cl5 ret-pll-off (min residency 9144 us) */

static uint32_t psci_idle_mode;
static uint32_t psci_core0_idle_dt;
static bool     psci_idle_supported;
static bool     psci_osi_active;
static bool     psci_smp_init_done;
static volatile uint32_t psci_c4_disabled, psci_cl5_disabled;
static volatile uint32_t psci_c0_active_mask, psci_c1_active_mask;
static volatile uint32_t psci_c0_online_mask, psci_c1_online_mask; /* v58-w23: online cluster members */
static volatile uint64_t psci_cpu_wake_abs[32];                    /* v58-w23: expected wake abs ticks while CL5-voting */
static uint32_t psci_smp_boot_pending_mask;             /* v58-w16: registered non-boot CPUs pending CPU_ON */
static volatile uint32_t psci_idle_policy_flags;        /* bit0=interactive touch boost, bit1=panel dark */
static volatile uint64_t psci_c4_ok, psci_cl5_ok, psci_cl5_c0_ok, psci_cl5_c1_ok;
static volatile uint64_t psci_cl5_denied, psci_idle_errs, psci_wfi_skips;
static volatile uint64_t psci_cl5_short_kept, psci_cl5_sib_skips, psci_cl5_cool_blocks; /* v58-w23 telemetry */
static volatile uint32_t psci_bright_cl5_inhibit;       /* v58-w24: bright high-concurrency CL5 inhibit (C4 untouched) */
static volatile uint64_t psci_cl5_busy_skips;           /* v58-w24: CL5 attempts skipped by bright concurrency inhibit */
static volatile uint64_t psci_cl5_c_den[2];             /* v58-w27: per-cluster (0=Perf+C0, 1=Prime) CL5 DENIED */
static volatile uint32_t psci_cl5_consec_den[2];        /* v58-w27: consecutive DENIED without intervening CL5 ok */
static volatile uint64_t psci_cl5_c_cool_until[2];      /* v58-w27: per-cluster micro-backoff deadline (ticks) */
static volatile uint64_t psci_cl5_c_cool_skips;         /* v58-w27: doomed CL5 SMCs skipped by micro-backoff */
static uint64_t psci_cl5_mb_ticks[3];                   /* v58-w27: 20 ms / 80 ms / 250 ms in mach ticks */
static uint64_t psci_boot_t0;                           /* v58-w29: mach_absolute_time at psci_smp_init */
static uint64_t psci_boot_bright_grace_ticks;           /* v58-w29: 15 s bright-only early-boot CL5 grace */
static uint64_t psci_cl5_mb_w29_win_ticks;              /* v58-w29: 1.0 s per-cluster sliding DENIED window (dark) */
static uint64_t psci_cl5_mb_w29_ticks[3];               /* v58-w29: 80 ms / 200 ms / 500 ms dark sliding micro-backoff */
static uint64_t psci_cl5_mb_w30_bright_win_ticks;       /* v58-w30: 4.0 s bright Prime sliding DENIED window */
static uint64_t psci_cl5_mb_w30_bright_ticks[4];        /* v58-w30: 100 / 300 / 800 / 1500 ms bright Prime micro-backoff */
static uint64_t psci_cl5_sib_prime_bright_ticks;        /* v58-w30/w31: 12.0 ms bright Prime sibling margin (>9.144ms DTS + jitter) */
static uint64_t psci_cl5_sib_prime_dark_w31_ticks;      /* v58-w31: 6.5 ms dark Prime sibling margin (Perf stays 4.5 ms) */
static uint64_t psci_cl5_prime_bright_settle_ticks;     /* v58-w31: 8.0 ms bright short-sleep post-wake burst settle */
static uint64_t psci_cl5_prime_dark_settle_ticks;       /* v58-w31: 4.0 ms dark short-sleep post-wake burst settle */
static uint64_t psci_cl5_mb_w31_pdark_win_ticks;        /* v58-w31: 1.5 s dark Prime sliding DENIED window */
static uint64_t psci_cl5_mb_w31_pdark_ticks[4];         /* v58-w31: 40 / 120 / 300 / 600 ms dark Prime micro-backoff */
static uint64_t psci_cl5_mb_w31_pbright_win_ticks;      /* v58-w31: 6.0 s bright Prime sliding DENIED window */
static uint64_t psci_cl5_mb_w31_pbright_ticks[4];       /* v58-w31: 150 / 400 / 1000 / 2000 ms bright Prime micro-backoff */
static volatile uint64_t psci_cl5_c1_last_wake_abs;     /* v58-w31: last Prime deep-sleep exit abs ticks */
static volatile uint64_t psci_cl5_c1_gate_skips;        /* v58-w31: doomed Prime CL5 attempts gated before mask RMW/SMC */
static volatile uint64_t psci_cl5_c_win_t0[2];          /* v58-w29: per-cluster 500 ms window anchor */
static volatile uint32_t psci_cl5_c_win_cnt[2];         /* v58-w29: per-cluster DENIEDs inside 500 ms window */
static volatile uint32_t psci_cl5_c_ok_streak[2];       /* v58-w29: consecutive CL5 ok before decaying win_cnt */
static volatile int64_t  psci_idle_last_err;
static uint32_t psci_cl5_bright = 2u;                   /* v58-w8: default 2 = Prime-only CL5 while lit & quiet; 0=dark-only, 1=both */
static uint64_t psci_cl5_win_ticks;                     /* v25: 1 s DENIED storm window in mach ticks */
static uint64_t psci_cl5_sib_min_ticks;                 /* v58-w23: 4.5 ms min sibling remaining ticks for CL5 */
static volatile uint64_t psci_cl5_win_t0, psci_cl5_storm_trips;
static volatile uint32_t psci_cl5_win_denied;
static volatile uint64_t psci_cl5_cool_until;           /* v58-w23: exponential storm cooldown deadline (ticks) */
static volatile uint32_t psci_cl5_storm_streak;         /* v58-w23: consecutive storm trips (0..3 -> 1/2/4/8 s) */
static uint32_t psci_c4_v54 = 1u;                       /* v54: boot-arg psci_c4_v54=0 restores the Wave-5 C4 floors */
static uint32_t psci_c4_quiet_us = 1000u;               /* v54: boot-arg psci_c4_quiet_us (bright, no boost) */
static uint32_t psci_c4_active_us = 2000u;              /* v54: boot-arg psci_c4_active_us (touch / GPU boost) */
static bool     psci_c4_quiet_explicit;                 /* v58-w23: true if boot-arg psci_c4_quiet_us was explicit */

/* H1_PSCI_CL5_PURE_START */
/* ---- Pure Wave-5 adaptive PSCI C4 residency threshold (host-testable, FP_ARITH=0) ---- */
static inline uint64_t
psci_idle_min_residency_ns(bool interactive, bool dark)
{
	if (dark) {
		return 600000ULL;       /* screen-off standby: exact legacy 0.6 ms C4 floor (0 power regression) */
	}
	if (interactive) {
		return 12000000ULL;     /* active 120 Hz touch/scroll: use sub-1us WFI instead of 26k/s EL3 SMC C4 */
	}
	return 2500000ULL;              /* bright quiet UI: avoid 0.6..2.4 ms C4 micro-thrashing while keeping C4 idle */
}
/* ---- End pure Wave-5 adaptive PSCI C4 residency threshold ---- */

/* V54_PSCI_C4_PURE_START */
/*
 * v54 bright-screen C4 floor (host-testable, FP_ARITH=0), from the phone's own idle-states
 * (nx789j-stock.dts): medium-cluster0-c4 entry 93 / exit 129 / min-residency 560 us,
 * large-cluster1-c4 entry 172 / exit 130 / min-residency 686 us.
 * The Wave-5 profile (2.5 ms quiet, 12 ms while touching / GPU >= 10%) is longer than a 120 Hz frame
 * (8.33 ms), so while anything moves on screen no core ever reached C4 and every 0.6..12 ms idle gap
 * was spent in WFI (the wfiskip counter). v54 keeps a floor of ~1.8x (quiet) / ~3x (interactive) the
 * vendor break-even, i.e. the 130 us exit latency is at most 6.5% of the shortest window it is used in.
 */
#define PSCI_C4_V54_FLOOR_NS            600000ULL       /* never below the vendor 560/686 us break-even */
#define PSCI_C4_V54_CEIL_NS             12000000ULL     /* never above the Wave-5 interactive floor */
#define PSCI_C4_V54_QUIET_US_DEFAULT    1000u           /* bright, no touch/GPU boost */
#define PSCI_C4_V54_ACTIVE_US_DEFAULT   2000u           /* touch / scroll / GPU >= 10% */

static inline uint64_t
psci_c4_v54_clamp_ns(uint32_t us)
{
	uint64_t ns = (uint64_t)us * 1000ULL;

	if (ns < PSCI_C4_V54_FLOOR_NS) {
		ns = PSCI_C4_V54_FLOOR_NS;
	}
	if (ns > PSCI_C4_V54_CEIL_NS) {
		ns = PSCI_C4_V54_CEIL_NS;
	}
	return ns;
}

static inline uint64_t __attribute__((unused))
psci_idle_min_residency_v54_ns(bool interactive, bool dark, uint32_t quiet_us, uint32_t active_us)
{
	if (dark) {
		return 600000ULL;       /* identical to the legacy dark floor */
	}
	return psci_c4_v54_clamp_ns(interactive ? active_us : quiet_us);
}

/* The idle-state choice with the C4 floor given by the caller (legacy or v54 profile). */
static inline uint32_t
psci_select_idle_state_v54_pure(uint32_t idle_mode, bool osi_active, bool cl5_disabled, bool c4_disabled,
    bool interactive, bool is_prime, uint32_t cluster_rem_active, bool core0_suspended, uint64_t rem_ns,
    uint64_t c4_min_ns)
{
	if (idle_mode >= 2u && osi_active && !cl5_disabled && !interactive && rem_ns >= 10000000ULL &&
	    cluster_rem_active == 0u && (is_prime || core0_suspended)) {
		return PSCI_STATE_CLUS_RET_PLL;
	}
	if (idle_mode >= 1u && !c4_disabled && rem_ns >= c4_min_ns) {
		return PSCI_STATE_CORE_RET;
	}
	return 0u;
}

/*
 * v54 psci_cl5_bright=2: CL5 while lit only for the Prime cluster and only outside a touch/GPU boost
 * (the Perf cluster carries the UI; the 2.15 ms entry + 1.98 ms exit of CL5 stay off its frames).
 * Returns true when CL5 must be blocked for this request.
 */
static inline bool __attribute__((unused))
psci_cl5_bright_prime_only_block_pure(uint32_t cl5_bright, bool dark, bool is_prime, bool interactive)
{
	return !dark && cl5_bright == 2u && (!is_prime || interactive);
}

/*
 * v58-w8: promote psci_cl5_bright=2 (Prime-only CL5 while lit & quiet) to the compiled-in default.
 * 100% overridable via boot-arg psci_cl5_bright=0 (legacy dark-only) or =1 (both clusters);
 * values > 2 clamp to 1 (matching v54). Dark standby, interactive touch/GPU boost, v25 DENIED
 * storm guard, and OSI/non-OSI gating remain unconditional.
 */
#define PSCI_CL5_BRIGHT_DEFAULT         2u

static inline uint32_t __attribute__((unused))
psci_cl5_bright_resolve_pure(bool has_arg, uint32_t arg_val)
{
	uint32_t v = has_arg ? arg_val : PSCI_CL5_BRIGHT_DEFAULT;

	if (v > 2u) {
		v = 1u;
	}
	return v;
}
/* V54_PSCI_C4_PURE_END */

static inline uint32_t
psci_select_idle_state_pure(uint32_t idle_mode, bool osi_active, bool cl5_disabled, bool c4_disabled,
    bool interactive, bool dark, bool is_prime, uint32_t cluster_rem_active, bool core0_suspended, uint64_t rem_ns)
{
	return psci_select_idle_state_v54_pure(idle_mode, osi_active, cl5_disabled, c4_disabled, interactive,
	           is_prime, cluster_rem_active, core0_suspended, rem_ns, psci_idle_min_residency_ns(interactive, dark));
}

/*
 * Classify PSCI_CPU_SUSPEND return code per ARM DEN0022D §5.4.2.2:
 *   0 = entered & returned cleanly
 *   1 = benign OSI CL5 race (-3 DENIED) -> single-shot fallback to C4 WITHOUT latching cl5_disabled
 *   2 = hard CL5 error (-1/-2/etc.) -> permanently latch cl5_disabled and fallback to C4
 *  -1 = hard C4 error -> permanently latch c4_disabled
 */
static inline int
psci_classify_idle_rc_pure(uint32_t req_state, int64_t rc)
{
	if (rc == 0) {
		return 0;
	}
	if (req_state == PSCI_STATE_CLUS_RET_PLL) {
		return (rc == PSCI_RET_DENIED) ? 1 : 2;
	}
	return -1;
}
/* H1_PSCI_CL5_PURE_END */

/* V25_PSCI_CL5_GUARD_PURE_START */
/*
 * v25 core0_idle=2 hardening (host-testable, FP_ARITH=0):
 *   - Cluster CL5 (2.1 ms entry / ~2 ms exit on SM8750) is requested only while the panel is dark, unless
 *     boot-arg psci_cl5_bright=1: bright UI keeps the v24 C4-only latency profile.
 *   - DENIED storm guard: more than PSCI_CL5_DENY_STORM_LIMIT benign OSI -3 answers inside one window pause
 *     CL5 requests for the rest of that window (each -3 costs a second SMC for the C4 retry).
 */
#define PSCI_CL5_DENY_STORM_LIMIT       64u

static inline bool
psci_cl5_allowed_pure(bool dark, bool cl5_bright, uint64_t now, uint64_t win_t0, uint32_t win_denied,
    uint64_t win_ticks)
{
	if (!dark && !cl5_bright) {
		return false;
	}
	if (win_denied >= PSCI_CL5_DENY_STORM_LIMIT && win_ticks != 0u && now >= win_t0 && now - win_t0 < win_ticks) {
		return false;
	}
	return true;
}

/* Account one benign -3 answer; returns the window's new DENIED count (a new window starts at 1). */
static inline uint32_t
psci_cl5_note_denied_pure(uint64_t now, uint64_t *win_t0, uint32_t win_denied, uint64_t win_ticks)
{
	if (*win_t0 == 0u || now < *win_t0 || now - *win_t0 >= win_ticks) {
		*win_t0 = now;
		return 1u;
	}
	return (win_denied < UINT32_MAX) ? win_denied + 1u : win_denied;
}
/* V25_PSCI_CL5_GUARD_PURE_END */
#define PSCI_AFFINITY_OFF       1

/* W16_PSCI_OFFLINE_PURE_START */
/*
 * v58-w16 P0 thermal fix: when a secondary core fails to join within PSCI_SMP_START_SECONDS,
 * query PSCI_AFFINITY_INFO(phys_id, 0). Only when EL3/TZ explicitly confirms PSCI_AFFINITY_OFF (1)
 * is it safe to clear psci_cluster_mark_active(cpu, false) and psci_smp_started so surviving
 * cluster sibling(s) can enter Last-Man CL5 sleep; any other return (0=ON, 2=ON_PENDING, <0 error)
 * keeps the active bit conservatively.
 */
static inline bool __attribute__((unused))
psci_timeout_should_clear_active_w16(int64_t affinity_info_rc)
{
	return affinity_info_rc == 1LL;
}

/*
 * v58-w16 P0 root-cause fix: prevent any early online sibling (e.g. Prime CPU 5 under default
 * psci_cl5_bright=2) from entering cluster CL5 (PLL off) before remaining secondary CPUs (e.g.
 * Prime CPU 6) finish PSCI CPU_ON bring-up. Eliminates the boot-time CL5-vs-CPU_ON race while
 * leaving C4 retention untouched and enabling full CL5 immediately once SMP bring-up finishes.
 */
static inline bool __attribute__((unused))
psci_cl5_boot_pending_block_w16(uint32_t boot_pending_mask)
{
	return boot_pending_mask != 0u;
}
/* W16_PSCI_OFFLINE_PURE_END */

/* W23_PSCI_CL5_OPT_PURE_START */
/*
 * Wave-23 PSCI OSI Last-Man CL5 precision voting, sibling next-wakeup check, exponential
 * DENIED-storm cooldown, and quiet-light C4 floor tuning (host-testable, lock-free, FP_ARITH=0):
 *   1. Short C4 (rem_ns < 10 ms) MUST NOT clear psci_c{0,1}_active_mask or publish
 *      cluster0_xnu_idle=1: matches upstream Linux cpuidle-psci/genpd domain residency rules,
 *      eliminates cross-core PSCI_RET_DENIED (-3) traps in dark/bright standby, avoids bogus
 *      Core-0 CL5 triggers, and saves cross-core atomic RMW cache-line bouncing on short C4.
 *   2. Stale sibling wake-deadline guard: before Last-Man requests CL5 or publishes
 *      cluster0_xnu_idle=1, verify every already-sleeping sibling in the same cluster still has
 *      >= 4.5 ms remaining (> SM8750 CL5 2.15 + 1.98 = 4.13 ms break-even). If any sibling's
 *      timer already expired or fires within < 4.5 ms, skip CL5 cleanly and enter C4.
 *   3. Exponential storm cooldown (1 s -> 2 s -> 4 s -> 8 s): stops repeating 64x DENIED/s bursts
 *      during sustained dark/bright micro-wakeup storms; resets to 0 on the first successful CL5.
 *   4. Quiet-light C4 floor (700 us Perf / 800 us Prime, >=25%/17% above SM8750 DTS 560/686 us
 *      break-even): active ONLY when !dark && !interactive && quiet_light && default v54 (never
 *      touches dark 600 us, interactive 120 Hz 2000 us, or explicit psci_c4_quiet_us= overrides).
 */
#define PSCI_CL5_MIN_RESIDENCY_NS_W23   10000000ULL     /* 10 ms CL5 residency threshold */
#define PSCI_CL5_SIBLING_MIN_REM_NS_W23 4500000ULL      /* 4.5 ms min sibling remaining residency */
#define PSCI_CL5_COOL_MAX_SHIFT_W23     3u              /* 1 s << 3 = 8 s max storm cooldown */
#define PSCI_C4_QLIGHT_PERF_NS_W23      700000ULL       /* 700 us Perf quiet-light C4 (>560 us DTS) */
#define PSCI_C4_QLIGHT_PRIME_NS_W23     800000ULL       /* 800 us Prime quiet-light C4 (>686 us DTS) */
#define PSCI_REM_TICKS_CAP_NS_W23       3600000000000ULL /* 1 h clamp before ns->ticks conversion */
#define PSCI_W23_MAX_TRACKED_CPUS       32u

static inline uint64_t
psci_sat_add_u64_w23(uint64_t a, uint64_t b)
{
	return (a > UINT64_MAX - b) ? UINT64_MAX : (a + b);
}

static inline bool
psci_should_vote_cl5_w23(uint32_t idle_mode, bool osi_active, bool cl5_block,
    bool interactive, uint64_t rem_ns)
{
	return idle_mode >= 2u && osi_active && !cl5_block && !interactive &&
	    rem_ns >= PSCI_CL5_MIN_RESIDENCY_NS_W23;
}

static inline bool
psci_cluster_siblings_cl5_safe_w23(int self_cpu, uint32_t cluster_online_mask,
    const volatile uint64_t *wake_abs_arr, uint32_t max_cpus, uint64_t now_abs, uint64_t min_sib_rem_ticks)
{
	if (wake_abs_arr == NULL || self_cpu < 0 || self_cpu >= 32) {
		return false;
	}
	uint32_t lim = max_cpus < PSCI_W23_MAX_TRACKED_CPUS ? max_cpus : PSCI_W23_MAX_TRACKED_CPUS;
	uint32_t sib_mask = cluster_online_mask & ~(1u << (unsigned)self_cpu);
	for (uint32_t c = 0u; c < lim && sib_mask != 0u; c++) {
		if ((sib_mask & (1u << c)) == 0u) {
			continue;
		}
		sib_mask &= ~(1u << c);
		uint64_t w = __atomic_load_n(&wake_abs_arr[c], __ATOMIC_ACQUIRE);
		if (w == 0ULL || w <= now_abs || (w - now_abs) < min_sib_rem_ticks) {
			return false;
		}
	}
	return true;
}

static inline bool
psci_cl5_cooldown_blocked_w23(uint64_t now, uint64_t cool_until, uint64_t win_ticks)
{
	if (cool_until == 0ULL || win_ticks == 0ULL || now >= cool_until) {
		return false;
	}
	uint64_t max_span = win_ticks << PSCI_CL5_COOL_MAX_SHIFT_W23;
	if ((cool_until - now) > max_span) {
		return false;
	}
	return true;
}

static inline uint64_t
psci_cl5_storm_cooldown_deadline_w23(uint64_t now, uint32_t *streak, uint64_t win_ticks)
{
	uint32_t sh = 0u;
	if (streak != NULL) {
		sh = *streak;
		if (sh > PSCI_CL5_COOL_MAX_SHIFT_W23) {
			sh = PSCI_CL5_COOL_MAX_SHIFT_W23;
		}
		if (*streak < PSCI_CL5_COOL_MAX_SHIFT_W23) {
			(*streak)++;
		}
	}
	if (win_ticks == 0ULL) {
		return 0ULL;
	}
	uint64_t span = win_ticks << sh;
	return psci_sat_add_u64_w23(now, span);
}

static inline uint64_t
psci_c4_floor_w23_ns(uint64_t base_c4_ns, bool dark, bool interactive, bool is_prime,
    bool quiet_light, bool explicit_quiet_arg)
{
	if (dark || interactive || !quiet_light || explicit_quiet_arg) {
		return base_c4_ns;
	}
	if (base_c4_ns != (uint64_t)PSCI_C4_V54_QUIET_US_DEFAULT * 1000ULL) {
		return base_c4_ns;
	}
	return is_prime ? PSCI_C4_QLIGHT_PRIME_NS_W23 : PSCI_C4_QLIGHT_PERF_NS_W23;
}
/* W23_PSCI_CL5_OPT_PURE_END */

/* W24_PSCI_BRIGHT_CL5_PURE_START */
/*
 * Wave-24 bright high-concurrency CL5 inhibit (host-testable, lock-free, FP_ARITH=0):
 *   - Decoupled from interactive C4 floor (keeps 1000 us quiet C4 retention active without extra
 *     wfiskip) and strictly inactive during panel_dark (dark=true ALWAYS returns false, preserving
 *     dark standby Core-0 / Cluster-0 / Cluster-1 CL5 residency).
 */
static inline bool __attribute__((unused))
psci_cl5_bright_busy_block_w24(bool dark, bool busy_inhibit)
{
	return !dark && busy_inhibit;
}
/* W24_PSCI_BRIGHT_CL5_PURE_END */

/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_START */
/*
 * Wave-27 per-cluster PSCI OSI CL5 consecutive-DENIED micro-backoff (host-testable, lock-free, FP_ARITH=0):
 *   - Real v58-wave17b silicon showed sustained 6..9.5/s PSCI_RET_DENIED (-3) during Core-0 UFS /
 *     background daemon micro-bursts without ever reaching the 64/s storm threshold (cl5_storm=0).
 *   - Isolated single race (consec <= 1) applies 0 ns backoff (100% unchanged dark & bright CL5 residency).
 *   - Back-to-back consecutive DENIEDs on the SAME cluster (0=Cluster-0 Perf+Core0, 1=Cluster-1 Prime)
 *     independently engage bounded micro-backoff (20 ms -> 80 ms -> 250 ms cap), skipping doomed CL5 SMCs,
 *     mask RMWs, and cluster0_xnu_idle writes while still entering C4 retention on the 1st SMC.
 *   - Resets immediately to 0 on the very first successful CL5 on that cluster; C4 floors untouched.
 */
#define PSCI_W27_MB_TIER1_NS            20000000ULL     /* consec==2 -> 20 ms */
#define PSCI_W27_MB_TIER2_NS            80000000ULL     /* consec==3 -> 80 ms */
#define PSCI_W27_MB_TIER3_NS            250000000ULL    /* consec>=4 -> 250 ms cap */
#define PSCI_W27_MB_MAX_CONSEC          8u

static inline uint64_t __attribute__((unused))
psci_cl5_micro_backoff_ns_w27(uint32_t consec_den)
{
	if (consec_den <= 1u) {
		return 0ULL;
	}
	if (consec_den == 2u) {
		return PSCI_W27_MB_TIER1_NS;
	}
	if (consec_den == 3u) {
		return PSCI_W27_MB_TIER2_NS;
	}
	return PSCI_W27_MB_TIER3_NS;
}

static inline uint64_t
psci_cl5_micro_backoff_ticks_w27(uint32_t consec_den, const uint64_t mb_ticks[3])
{
	if (mb_ticks == NULL || consec_den <= 1u) {
		return 0ULL;
	}
	if (consec_den == 2u) {
		return mb_ticks[0];
	}
	if (consec_den == 3u) {
		return mb_ticks[1];
	}
	return mb_ticks[2];
}

static inline bool
psci_cl5_cluster_cool_blocked_w27(uint64_t now, uint64_t cool_until, uint64_t max_span_ticks)
{
	if (cool_until == 0ULL || max_span_ticks == 0ULL || now >= cool_until) {
		return false;
	}
	if ((cool_until - now) > max_span_ticks) {
		return false;
	}
	return true;
}

static inline uint64_t
psci_cl5_note_cluster_denied_w27(uint64_t now, uint32_t *consec_den, const uint64_t mb_ticks[3])
{
	uint32_t c = 1u;
	if (consec_den != NULL) {
		c = (*consec_den < PSCI_W27_MB_MAX_CONSEC) ? (*consec_den + 1u) : PSCI_W27_MB_MAX_CONSEC;
		*consec_den = c;
	}
	uint64_t span = psci_cl5_micro_backoff_ticks_w27(c, mb_ticks);
	if (span == 0ULL) {
		return 0ULL;
	}
	return psci_sat_add_u64_w23(now, span);
}
/* W27_PSCI_CL5_MICRO_BACKOFF_PURE_END */

/* W29_PSCI_CL5_STABILITY_PURE_START */
/*
 * Wave-29 PSCI CL5 stability & interleaved Cluster-1 DENIED suppression (host-testable, lock-free, FP_ARITH=0):
 *   - Real v58-wave19..21 silicon showed cl5_den=13..27 with 98.2% (56/57) on Cluster-1 (2 Prime cores)
 *     and cl5_mb=0 across all 3 boots due to two mechanisms:
 *       1. Pre-governor early-boot window (L84..L2784, before dcpu cl5_inh arms): accounted for 13/13 of
 *          wave19 and 11/27 of wave20 cl5_den plus wasted 4.13 ms Prime PLL power-down stalls while booting.
 *       2. Interleaved 2-core Cluster-1 races (DEN, OK, OK, DEN within 200..400 ms): Wave-27's strict
 *          consecutive-only streak reset to 0 on every single OK, so micro-backoff never engaged (cl5_mb=0).
 *   - Wave-29 closes both with zero dark deep-sleep residency loss:
 *       1. 15 s bright-only early-boot grace (dark==true ALWAYS bypasses; C4 stays 100% active).
 *       2. Per-cluster 500 ms sliding-window micro-backoff (isolated single race = 0 ms; 2nd/3rd/4th+
 *          DENIED within 500 ms -> 40 / 120 / 300 ms cap; decays cleanly after 500 ms quiet or 4 clean OKs).
 *       3. 6.0 ms bright Prime 2-core sibling safety margin (dark standby stays exact 4.5 ms).
 */
#define PSCI_W29_BOOT_BRIGHT_GRACE_NS       15000000000ULL  /* 15 s bright-only cold-boot CL5 grace */
#define PSCI_W29_MB_WIN_NS                  1000000000ULL   /* 1.0 s per-cluster sliding DENIED window */
#define PSCI_W29_MB_TIER1_NS                80000000ULL     /* win_cnt==2 -> 80 ms */
#define PSCI_W29_MB_TIER2_NS                200000000ULL    /* win_cnt==3 -> 200 ms */
#define PSCI_W29_MB_TIER3_NS                500000000ULL    /* win_cnt>=4 -> 500 ms cap */
#define PSCI_W29_MB_OK_DECAY_STREAK         12u             /* 12 clean CL5 successes decay win_cnt by 1 */
#define PSCI_W29_PRIME_BRIGHT_SIB_MIN_NS    6000000ULL      /* 6.0 ms bright Prime sibling margin */

static inline bool
psci_cl5_boot_bright_grace_w29(bool dark, uint64_t now, uint64_t boot_t0, uint64_t grace_ticks)
{
	if (dark || boot_t0 == 0ULL || grace_ticks == 0ULL || now < boot_t0) {
		return false;
	}
	return (now - boot_t0) < grace_ticks;
}

static inline uint64_t
psci_cl5_sliding_mb_ticks_w29(uint32_t win_cnt, const uint64_t mb_ticks[3])
{
	if (mb_ticks == NULL || win_cnt <= 1u) {
		return 0ULL;
	}
	if (win_cnt == 2u) {
		return mb_ticks[0];
	}
	if (win_cnt == 3u) {
		return mb_ticks[1];
	}
	return mb_ticks[2];
}

static inline uint64_t
psci_cl5_note_cluster_denied_w29(uint64_t now, uint64_t *win_t0, uint32_t *win_cnt,
    uint32_t *ok_streak, uint64_t win_ticks, const uint64_t mb_ticks[3])
{
	uint32_t cnt = 1u;

	if (ok_streak != NULL) {
		*ok_streak = 0u;
	}
	if (win_t0 != NULL && win_cnt != NULL) {
		uint64_t t0 = *win_t0;
		if (t0 == 0ULL || win_ticks == 0ULL || now < t0 || (now - t0) >= win_ticks) {
			*win_t0 = now;
			cnt = 1u;
		} else {
			cnt = (*win_cnt < PSCI_W27_MB_MAX_CONSEC) ? (*win_cnt + 1u) : PSCI_W27_MB_MAX_CONSEC;
			*win_t0 = now; /* slide observation anchor on active cluster burst */
		}
		*win_cnt = cnt;
	}
	uint64_t span = psci_cl5_sliding_mb_ticks_w29(cnt, mb_ticks);
	if (span == 0ULL) {
		return 0ULL;
	}
	return psci_sat_add_u64_w23(now, span);
}

static inline void
psci_cl5_note_cluster_success_w29(uint64_t now, uint64_t *win_t0, uint32_t *win_cnt,
    uint32_t *ok_streak, uint64_t win_ticks)
{
	if (win_t0 == NULL || win_cnt == NULL || ok_streak == NULL) {
		return;
	}
	uint64_t t0 = *win_t0;
	if (t0 != 0ULL && (win_ticks == 0ULL || now < t0 || (now - t0) >= win_ticks)) {
		*win_t0 = 0ULL;
		*win_cnt = 0u;
		*ok_streak = 0u;
		return;
	}
	if (*win_cnt == 0u) {
		*ok_streak = 0u;
		return;
	}
	uint32_t st = (*ok_streak < 255u) ? (*ok_streak + 1u) : 255u;
	if (st >= PSCI_W29_MB_OK_DECAY_STREAK) {
		*win_cnt = (*win_cnt > 0u) ? (*win_cnt - 1u) : 0u;
		if (*win_cnt == 0u) {
			*win_t0 = 0ULL;
		}
		*ok_streak = 0u;
	} else {
		*ok_streak = st;
	}
}

static inline uint64_t
psci_cl5_sib_min_ticks_w29(bool dark, bool is_prime, uint64_t base_sib_ticks, uint64_t bright_prime_sib_ticks)
{
	if (!dark && is_prime && bright_prime_sib_ticks > base_sib_ticks) {
		return bright_prime_sib_ticks;
	}
	return base_sib_ticks;
}
/* W29_PSCI_CL5_STABILITY_PURE_END */

/* W30_PSCI_CL5_ADAPTIVE_PURE_START */
/*
 * Wave-30 PSCI CL5 bright-Prime adaptive backoff & OK-clobber race fix (host-testable, lock-free, FP_ARITH=0):
 *   - Real v58-wave23e 30-min silicon (15-min CoolMarket 120Hz HDR) showed cl5_den=1130 despite
 *     cl5_inh=0/322186 due to 3 mechanisms in psci_smp.c:
 *       1. Racing sibling CL5 OK unconditionally zeroed psci_cl5_c_cool_until[cl_idx] whenever
 *          psci_cl5_consec_den != 0, cancelling Wave-29's active sliding-window backoff deadline.
 *       2. Bright Prime sibling margin (6.0 ms) was still below SM8750 DTS large-cluster-cl5
 *          min-residency-us (9,144 us), allowing energy-negative collapses that raced into -3 DENIED.
 *       3. Sparse 0.6..1.0/s bright Prime UI DENIEDs expired Wave-29's 1.0 s window before win_cnt>=2.
 *   - Wave-30 fixes all three while keeping dark standby 100% bit-identical to Wave-29 (>=99.8% CL5):
 *       1. Only clear c_cool_until on CL5 OK when win_cnt <= 1 or deadline already expired.
 *       2. Raise bright Prime sibling margin to 9.5 ms (>9.144 ms DTS; dark stays exact 4.5 ms).
 *       3. Bright Prime-only 2.0 s sliding window with 100/300/800/1500 ms adaptive tiers (isolated
 *          single DENIED = 0 ms; decays cleanly on 2.0 s quiet or 12 clean OKs; dark untouched).
 */
#define PSCI_W30_PRIME_BRIGHT_SIB_MIN_NS    9500000ULL      /* 9.5 ms (>9.144 ms SM8750 DTS min-residency) */
#define PSCI_W30_BRIGHT_MB_WIN_NS           4000000000ULL   /* 4.0 s (>2x 1.5 s max backoff) bright Prime window */
#define PSCI_W30_BRIGHT_MB_TIER1_NS         100000000ULL    /* win_cnt==2 -> 100 ms */
#define PSCI_W30_BRIGHT_MB_TIER2_NS         300000000ULL    /* win_cnt==3 -> 300 ms */
#define PSCI_W30_BRIGHT_MB_TIER3_NS         800000000ULL    /* win_cnt==4 -> 800 ms */
#define PSCI_W30_BRIGHT_MB_TIER4_NS         1500000000ULL   /* win_cnt>=5 -> 1500 ms cap */

static inline bool
psci_cl5_should_clear_cool_on_ok_w30(uint64_t now, uint64_t cool_until, uint32_t win_cnt)
{
	if (cool_until == 0ULL || now >= cool_until) {
		return true;
	}
	return win_cnt <= 1u;
}

static inline uint64_t
psci_cl5_win_ticks_for_cluster_w30(bool dark, bool is_prime, uint64_t dark_win_ticks, uint64_t bright_win_ticks)
{
	if (!dark && is_prime && bright_win_ticks > dark_win_ticks) {
		return bright_win_ticks;
	}
	return dark_win_ticks;
}

static inline uint64_t
psci_cl5_max_mb_ticks_w30(bool dark, bool is_prime, uint64_t dark_max_ticks, uint64_t bright_max_ticks)
{
	if (!dark && is_prime && bright_max_ticks > dark_max_ticks) {
		return bright_max_ticks;
	}
	return dark_max_ticks;
}

static inline uint64_t
psci_cl5_bright_mb_ticks_w30(uint32_t win_cnt, const uint64_t bright_mb[4])
{
	if (bright_mb == NULL || win_cnt <= 1u) {
		return 0ULL;
	}
	if (win_cnt == 2u) {
		return bright_mb[0];
	}
	if (win_cnt == 3u) {
		return bright_mb[1];
	}
	if (win_cnt == 4u) {
		return bright_mb[2];
	}
	return bright_mb[3];
}

static inline uint64_t
psci_cl5_note_cluster_denied_w30(bool dark, bool is_prime, uint64_t now,
    uint64_t *win_t0, uint32_t *win_cnt, uint32_t *ok_streak,
    uint64_t dark_win_ticks, const uint64_t dark_mb[3],
    uint64_t bright_win_ticks, const uint64_t bright_mb[4])
{
	if (dark || !is_prime) {
		return psci_cl5_note_cluster_denied_w29(now, win_t0, win_cnt, ok_streak, dark_win_ticks, dark_mb);
	}
	uint32_t cnt = 1u;
	if (ok_streak != NULL) {
		*ok_streak = 0u;
	}
	if (win_t0 != NULL && win_cnt != NULL) {
		uint64_t t0 = *win_t0;
		if (t0 == 0ULL || bright_win_ticks == 0ULL || now < t0 || (now - t0) >= bright_win_ticks) {
			*win_t0 = now;
			cnt = 1u;
		} else {
			cnt = (*win_cnt < PSCI_W27_MB_MAX_CONSEC) ? (*win_cnt + 1u) : PSCI_W27_MB_MAX_CONSEC;
			*win_t0 = now;
		}
		*win_cnt = cnt;
	}
	uint64_t span = psci_cl5_bright_mb_ticks_w30(cnt, bright_mb);
	if (span == 0ULL) {
		return 0ULL;
	}
	return psci_sat_add_u64_w23(now, span);
}
/* W30_PSCI_CL5_ADAPTIVE_PURE_END */

/* W31_PSCI_PRIME_CL5_PURE_START */
/*
 * Wave-31 Prime Cluster-1 CL5 precision gating & immediate 1st-DENIED backoff (host-testable, lock-free, FP_ARITH=0):
 *   - Real v58-wave24-diag-usb23e silicon showed Perf Cluster-0 at 2.07% CL5 deny (73/3522), while
 *     2-core Prime Cluster-1 remained at 25.7% (104/404) due to four structural gaps:
 *       1. Bright Prime (psci_cl5_bright=2) attempted CL5 whenever !interactive && !cl5_inh even when
 *          quiet_light==false (e.g. T+15..30s cold_boot_boost, 500ms wake_grace, cam_live, Gaming, or
 *          moderate UI where hakios_cpu_idle.c is NOT shielding Prime from wakeups).
 *       2. Bright Prime 10 ms self-residency collided with 60 Hz (16.67 ms) VSync frame pauses before
 *          30 Hz idle cadence engaged; raising bright Prime self>=18 ms & sibling>=12 ms avoids 60 Hz
 *          races while preserving 100% of 30 Hz / truly idle bright Prime CL5 savings.
 *       3. On a 2-core cluster, short post-wake bursts (<50 ms dark / <100 ms bright) immediately raced
 *          the waking sibling in EL3; a bounded short-sleep settle (4 ms dark / 8 ms bright, ALWAYS
 *          bypassed for long sleeps >=50 ms dark / >=100 ms bright) prevents multi-second C4 traps.
 *       4. Wave-30 left win_cnt==1 at 0 ms backoff, letting every sparse Prime burst pay a free DENIED;
 *          immediate 1st-DENIED Prime backoff (40/120/300/600 ms dark, 150/400/1000/2000 ms bright)
 *          slashes Prime cl5_den well below 10% while keeping Perf Cluster-0 & dark standby >=99.8% CL5.
 */
#define PSCI_W31_PRIME_BRIGHT_SELF_MIN_NS       18000000ULL     /* 18.0 ms (> 60 Hz 16.67 ms frame, < 30 Hz 33.3 ms) */
#define PSCI_W31_PRIME_BRIGHT_SIB_MIN_NS        12000000ULL     /* 12.0 ms (> 9.144 ms SM8750 DTS + ~2.8 ms margin) */
#define PSCI_W31_PRIME_DARK_SIB_MIN_NS          6500000ULL      /* 6.5 ms dark Prime sibling margin (Perf stays 4.5 ms) */
#define PSCI_W31_PRIME_BRIGHT_WAKE_SETTLE_NS    8000000ULL      /* 8.0 ms bright post-wake burst settle */
#define PSCI_W31_PRIME_BRIGHT_LONG_REM_NS       100000000ULL    /* >= 100 ms bright idle bypasses wake settle */
#define PSCI_W31_PRIME_DARK_WAKE_SETTLE_NS      4000000ULL      /* 4.0 ms dark post-wake burst settle */
#define PSCI_W31_PRIME_DARK_LONG_REM_NS         50000000ULL     /* >= 50 ms dark sleep ALWAYS bypasses wake settle */
#define PSCI_W31_PRIME_DARK_MB_WIN_NS           1500000000ULL   /* 1.5 s dark Prime sliding window */
#define PSCI_W31_PRIME_DARK_MB_TIER0_NS         40000000ULL     /* win_cnt==1 -> 40 ms immediate dark Prime backoff */
#define PSCI_W31_PRIME_DARK_MB_TIER1_NS         120000000ULL    /* win_cnt==2 -> 120 ms */
#define PSCI_W31_PRIME_DARK_MB_TIER2_NS         300000000ULL    /* win_cnt==3 -> 300 ms */
#define PSCI_W31_PRIME_DARK_MB_TIER3_NS         600000000ULL    /* win_cnt>=4 -> 600 ms cap */
#define PSCI_W31_PRIME_BRIGHT_MB_WIN_NS         6000000000ULL   /* 6.0 s bright Prime sliding window */
#define PSCI_W31_PRIME_BRIGHT_MB_TIER0_NS       150000000ULL    /* win_cnt==1 -> 150 ms immediate bright Prime backoff */
#define PSCI_W31_PRIME_BRIGHT_MB_TIER1_NS       400000000ULL    /* win_cnt==2 -> 400 ms */
#define PSCI_W31_PRIME_BRIGHT_MB_TIER2_NS       1000000000ULL   /* win_cnt==3 -> 1000 ms */
#define PSCI_W31_PRIME_BRIGHT_MB_TIER3_NS       2000000000ULL   /* win_cnt>=4 -> 2000 ms cap */

static inline bool
psci_cl5_prime_entry_block_w31(bool dark, bool is_prime, uint32_t cl5_bright, bool quiet_light,
    bool has_qlight_fn, uint64_t rem_ns, uint64_t now_abs, uint64_t c1_last_wake_abs,
    uint64_t bright_settle_ticks, uint64_t dark_settle_ticks)
{
	if (!is_prime) {
		return false;
	}
	if (!dark) {
		if (cl5_bright == 2u && has_qlight_fn && !quiet_light) {
			return true;
		}
		if (rem_ns < PSCI_W31_PRIME_BRIGHT_SELF_MIN_NS) {
			return true;
		}
		if (rem_ns < PSCI_W31_PRIME_BRIGHT_LONG_REM_NS && c1_last_wake_abs != 0ULL &&
		    bright_settle_ticks != 0ULL && now_abs >= c1_last_wake_abs &&
		    (now_abs - c1_last_wake_abs) < bright_settle_ticks) {
			return true;
		}
		return false;
	}
	if (rem_ns < PSCI_W31_PRIME_DARK_LONG_REM_NS && c1_last_wake_abs != 0ULL &&
	    dark_settle_ticks != 0ULL && now_abs >= c1_last_wake_abs &&
	    (now_abs - c1_last_wake_abs) < dark_settle_ticks) {
		return true;
	}
	return false;
}

static inline uint64_t
psci_cl5_sib_min_ticks_w31(bool dark, bool is_prime, uint64_t base_sib_ticks,
    uint64_t prime_dark_sib_ticks, uint64_t prime_bright_sib_ticks)
{
	if (!is_prime) {
		return base_sib_ticks;
	}
	if (dark) {
		return (prime_dark_sib_ticks > base_sib_ticks) ? prime_dark_sib_ticks : base_sib_ticks;
	}
	return (prime_bright_sib_ticks > base_sib_ticks) ? prime_bright_sib_ticks : base_sib_ticks;
}

static inline uint64_t
psci_cl5_prime_mb_ticks_w31(uint32_t win_cnt, const uint64_t mb[4])
{
	if (mb == NULL || win_cnt == 0u) {
		return 0ULL;
	}
	if (win_cnt == 1u) {
		return mb[0];
	}
	if (win_cnt == 2u) {
		return mb[1];
	}
	if (win_cnt == 3u) {
		return mb[2];
	}
	return mb[3];
}

static inline uint64_t
psci_cl5_win_ticks_for_cluster_w31(bool dark, bool is_prime, uint64_t c0_win_ticks,
    uint64_t c1_dark_win_ticks, uint64_t c1_bright_win_ticks)
{
	if (!is_prime) {
		return c0_win_ticks;
	}
	if (dark) {
		return (c1_dark_win_ticks > c0_win_ticks) ? c1_dark_win_ticks : c0_win_ticks;
	}
	return (c1_bright_win_ticks > c0_win_ticks) ? c1_bright_win_ticks : c0_win_ticks;
}

static inline uint64_t
psci_cl5_max_mb_ticks_w31(bool dark, bool is_prime, uint64_t c0_max_ticks,
    uint64_t c1_dark_max_ticks, uint64_t c1_bright_max_ticks)
{
	if (!is_prime) {
		return c0_max_ticks;
	}
	if (dark) {
		return (c1_dark_max_ticks > c0_max_ticks) ? c1_dark_max_ticks : c0_max_ticks;
	}
	return (c1_bright_max_ticks > c0_max_ticks) ? c1_bright_max_ticks : c0_max_ticks;
}

static inline uint64_t
psci_cl5_note_prime_denied_w31(bool dark, uint64_t now, uint64_t *win_t0, uint32_t *win_cnt,
    uint32_t *ok_streak, uint64_t pdark_win_ticks, const uint64_t pdark_mb[4],
    uint64_t pbright_win_ticks, const uint64_t pbright_mb[4])
{
	uint64_t win_ticks = dark ? pdark_win_ticks : pbright_win_ticks;
	const uint64_t *mb = dark ? pdark_mb : pbright_mb;
	uint32_t cnt = 1u;

	if (ok_streak != NULL) {
		*ok_streak = 0u;
	}
	if (win_t0 != NULL && win_cnt != NULL) {
		uint64_t t0 = *win_t0;
		if (t0 == 0ULL || win_ticks == 0ULL || now < t0 || (now - t0) >= win_ticks) {
			*win_t0 = now;
			cnt = 1u;
		} else {
			cnt = (*win_cnt < PSCI_W27_MB_MAX_CONSEC) ? (*win_cnt + 1u) : PSCI_W27_MB_MAX_CONSEC;
			*win_t0 = now;
		}
		*win_cnt = cnt;
	}
	uint64_t span = psci_cl5_prime_mb_ticks_w31(cnt, mb);
	if (span == 0ULL) {
		return 0ULL;
	}
	return psci_sat_add_u64_w23(now, span);
}

static inline bool
psci_cl5_should_clear_cool_on_ok_w31(bool is_prime, uint64_t now, uint64_t cool_until, uint32_t win_cnt)
{
	if (!is_prime) {
		return psci_cl5_should_clear_cool_on_ok_w30(now, cool_until, win_cnt);
	}
	if (cool_until == 0ULL || now >= cool_until) {
		return true;
	}
	return win_cnt == 0u;
}
/* W31_PSCI_PRIME_CL5_PURE_END */

#define PSCI_SMP_START_SECONDS  5       /* how long a started core is waited for */
#define PSCI_SMP_STOP_SECONDS   3       /* ... and the cores that were told to stop */

extern void loader_return(void);
extern void loader_log_putc(char c);
extern unsigned long gVirtBase, gPhysBase;

/* The firmware is called with HVC, not SMC. (start.s reads this too, at its physical address.) */
uint32_t psci_smp_hvc;

/*
 * hakios: where the loader wants the other cores started (/chosen/hakios,secondary-entry), 0 if
 * nowhere in particular. Its code puts the pointer-authentication keys in place first -- under
 * Qualcomm's hypervisor the kernel's own writes to those registers do not take -- and goes on to the
 * address given as the CPU_ON context, the kernel's reset vector.
 */
static uint64_t psci_smp_loader_entry;

/*
 * Left by a core that took an exception between its first instruction and the kernel's vectors
 * (Lsecondary_early_exception in start.s). That core writes it with its cache off; it has a
 * cache line to itself so that looking at memory does not disturb anything else.
 */
struct psci_smp_start_fault {
	uint64_t valid, mpidr, esr, elr, far, lr, sp, unused;
} psci_smp_start_fault __attribute__((aligned(64)));
_Static_assert(sizeof(struct psci_smp_start_fault) == 64, "one cache line");

static uint32_t psci_smp_cpu_stage[MAX_CPUS];   /* PSCI_SMP_CPU_*, by cpu number */
static uint32_t psci_smp_started;               /* a bit per core that CPU_ON was granted for */

static int      psci_smp_stop_owner = -1;       /* the processor that began the return to the boot loader */
static bool     psci_smp_boot_wanted;           /* it was not the boot processor: that one is to finish */
static bool     psci_smp_boot_busy;             /* ... and has begun to */
static bool     psci_smp_stopping;              /* every other core switches itself off */

static int64_t
psci_call(uint64_t function, uint64_t arg1, uint64_t arg2, uint64_t arg3)
{
	register uint64_t x0 __asm__("x0") = function;
	register uint64_t x1 __asm__("x1") = arg1;
	register uint64_t x2 __asm__("x2") = arg2;
	register uint64_t x3 __asm__("x3") = arg3;

	if (psci_smp_hvc) {
		__asm__ volatile ("hvc #0" : "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3) : :
                    "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17");
	} else {
		__asm__ volatile ("smc #0" : "+r" (x0), "+r" (x1), "+r" (x2), "+r" (x3) : :
                    "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17");
	}
	return (int64_t)(int32_t)(uint32_t)x0;
}

extern bool redwood_ufs_core0_is_suspended(void) __attribute__((weak));
extern void redwood_ufs_set_c0_xnu_idle(uint32_t idle) __attribute__((weak));
extern bool hakios_cpu_idle_quiet_light_get(void) __attribute__((weak));

/* v54: the C4 floor in force (psci_c4_v54=0: the Wave-5 floors exactly as before). */
static inline uint64_t
psci_c4_floor_ns(bool interactive, bool dark)
{
	if (psci_c4_v54 == 0u) {
		return psci_idle_min_residency_ns(interactive, dark);
	}
	return psci_idle_min_residency_v54_ns(interactive, dark, psci_c4_quiet_us, psci_c4_active_us);
}

static inline bool
psci_cpu_is_prime(int cpu)
{
	cpu_data_t *cdp = (cpu >= 0 && cpu < MAX_CPUS) ? cpu_datap(cpu) : NULL;

	return cdp != NULL && (((cdp->cpu_phys_id >> 16) & 0xffu) != 0u);
}

static inline void
psci_cluster_mark_active(int cpu, bool active)
{
	if (cpu < 0 || cpu >= 32) {
		return;
	}
	bool is_prime = psci_cpu_is_prime(cpu);
	volatile uint32_t *maskp = is_prime ? &psci_c1_active_mask : &psci_c0_active_mask;
	volatile uint32_t *onp = is_prime ? &psci_c1_online_mask : &psci_c0_online_mask;
	uint32_t bit = (1u << (unsigned)cpu);
	if (active) {
		(void)__atomic_or_fetch(onp, bit, __ATOMIC_ACQ_REL);
		(void)__atomic_or_fetch(maskp, bit, __ATOMIC_ACQ_REL);
	} else {
		__atomic_store_n(&psci_cpu_wake_abs[cpu], 0ULL, __ATOMIC_RELEASE);
		(void)__atomic_and_fetch(maskp, ~bit, __ATOMIC_ACQ_REL);
		(void)__atomic_and_fetch(onp, ~bit, __ATOMIC_ACQ_REL);
	}
}

static const char *
psci_error(int64_t status)
{
	static const char *const names[] = {
		"success", "not supported", "invalid parameters", "denied", "already on", "on pending",
		"internal failure", "not present", "disabled", "invalid address",
	};

	return (status <= 0 && status > -(int64_t)(sizeof(names) / sizeof(names[0]))) ? names[-status] : "?";
}

void
psci_smp_init(void)
{
	DTEntry chosen;
	void const *prop;
	unsigned int size;

	if (psci_smp_init_done) {
		return;
	}
	psci_smp_init_done = true;

	if (SecureDTLookupEntry(NULL, "/chosen", &chosen) == kSuccess &&
	    SecureDTGetProperty(chosen, "psci-method", &prop, &size) == kSuccess &&
	    size >= 3 && strncmp((const char *)prop, "hvc", 3) == 0) {
		psci_smp_hvc = 1;
	}
	{
		extern void loader_log_line(const char *line);
		char line[120];
		int found = SecureDTLookupEntry(NULL, "/chosen", &chosen) == kSuccess &&
		    SecureDTGetProperty(chosen, "hakios,secondary-entry", &prop, &size) == kSuccess;

		if (found && size == sizeof(uint64_t)) {
			memcpy(&psci_smp_loader_entry, prop, sizeof(psci_smp_loader_entry));
		}
		snprintf(line, sizeof(line), "hakios: psci_smp_init: secondary-entry %s, size %u, 0x%llx\n",
		    found ? "found" : "not found", found ? size : 0, psci_smp_loader_entry);
		loader_log_line(line);
		(void)PE_parse_boot_argn("psci_idle", &psci_idle_mode, sizeof(psci_idle_mode));
		{
			bool has_cl5_bright = PE_parse_boot_argn("psci_cl5_bright", &psci_cl5_bright, sizeof(psci_cl5_bright));
			psci_cl5_bright = psci_cl5_bright_resolve_pure(has_cl5_bright, psci_cl5_bright);
		}
		(void)PE_parse_boot_argn("psci_c4_v54", &psci_c4_v54, sizeof(psci_c4_v54));
		psci_c4_quiet_explicit = PE_parse_boot_argn("psci_c4_quiet_us", &psci_c4_quiet_us, sizeof(psci_c4_quiet_us));
		(void)PE_parse_boot_argn("psci_c4_active_us", &psci_c4_active_us, sizeof(psci_c4_active_us));
		nanoseconds_to_absolutetime(NSEC_PER_SEC, &psci_cl5_win_ticks);
		nanoseconds_to_absolutetime(PSCI_CL5_SIBLING_MIN_REM_NS_W23, &psci_cl5_sib_min_ticks);
		nanoseconds_to_absolutetime(PSCI_W27_MB_TIER1_NS, &psci_cl5_mb_ticks[0]);
		nanoseconds_to_absolutetime(PSCI_W27_MB_TIER2_NS, &psci_cl5_mb_ticks[1]);
		nanoseconds_to_absolutetime(PSCI_W27_MB_TIER3_NS, &psci_cl5_mb_ticks[2]);
		psci_boot_t0 = mach_absolute_time();
		nanoseconds_to_absolutetime(PSCI_W29_BOOT_BRIGHT_GRACE_NS, &psci_boot_bright_grace_ticks);
		nanoseconds_to_absolutetime(PSCI_W29_MB_WIN_NS, &psci_cl5_mb_w29_win_ticks);
		nanoseconds_to_absolutetime(PSCI_W29_MB_TIER1_NS, &psci_cl5_mb_w29_ticks[0]);
		nanoseconds_to_absolutetime(PSCI_W29_MB_TIER2_NS, &psci_cl5_mb_w29_ticks[1]);
		nanoseconds_to_absolutetime(PSCI_W29_MB_TIER3_NS, &psci_cl5_mb_w29_ticks[2]);
		nanoseconds_to_absolutetime(PSCI_W30_BRIGHT_MB_WIN_NS, &psci_cl5_mb_w30_bright_win_ticks);
		nanoseconds_to_absolutetime(PSCI_W30_BRIGHT_MB_TIER1_NS, &psci_cl5_mb_w30_bright_ticks[0]);
		nanoseconds_to_absolutetime(PSCI_W30_BRIGHT_MB_TIER2_NS, &psci_cl5_mb_w30_bright_ticks[1]);
		nanoseconds_to_absolutetime(PSCI_W30_BRIGHT_MB_TIER3_NS, &psci_cl5_mb_w30_bright_ticks[2]);
		nanoseconds_to_absolutetime(PSCI_W30_BRIGHT_MB_TIER4_NS, &psci_cl5_mb_w30_bright_ticks[3]);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_BRIGHT_SIB_MIN_NS, &psci_cl5_sib_prime_bright_ticks);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_DARK_SIB_MIN_NS, &psci_cl5_sib_prime_dark_w31_ticks);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_BRIGHT_WAKE_SETTLE_NS, &psci_cl5_prime_bright_settle_ticks);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_DARK_WAKE_SETTLE_NS, &psci_cl5_prime_dark_settle_ticks);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_DARK_MB_WIN_NS, &psci_cl5_mb_w31_pdark_win_ticks);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_DARK_MB_TIER0_NS, &psci_cl5_mb_w31_pdark_ticks[0]);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_DARK_MB_TIER1_NS, &psci_cl5_mb_w31_pdark_ticks[1]);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_DARK_MB_TIER2_NS, &psci_cl5_mb_w31_pdark_ticks[2]);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_DARK_MB_TIER3_NS, &psci_cl5_mb_w31_pdark_ticks[3]);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_BRIGHT_MB_WIN_NS, &psci_cl5_mb_w31_pbright_win_ticks);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_BRIGHT_MB_TIER0_NS, &psci_cl5_mb_w31_pbright_ticks[0]);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_BRIGHT_MB_TIER1_NS, &psci_cl5_mb_w31_pbright_ticks[1]);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_BRIGHT_MB_TIER2_NS, &psci_cl5_mb_w31_pbright_ticks[2]);
		nanoseconds_to_absolutetime(PSCI_W31_PRIME_BRIGHT_MB_TIER3_NS, &psci_cl5_mb_w31_pbright_ticks[3]);
		int64_t feat = psci_call(PSCI_FEATURES, PSCI_CPU_SUSPEND, 0, 0);
		psci_idle_supported = (feat >= 0);
		uint32_t dt_osi = 0u, dt_c0_idle = 0u;
		int64_t osi_rc = -1;
		if (SecureDTLookupEntry(NULL, "/chosen", &chosen) == kSuccess) {
			if (SecureDTGetProperty(chosen, "hakios,psci-osi", &prop, &size) == kSuccess && size == sizeof(uint32_t)) {
				memcpy(&dt_osi, prop, sizeof(dt_osi));
			}
			if (SecureDTGetProperty(chosen, "hakios,core0-idle", &prop, &size) == kSuccess && size == sizeof(uint32_t)) {
				memcpy(&dt_c0_idle, prop, sizeof(dt_c0_idle));
			}
		}
		psci_core0_idle_dt = dt_c0_idle;
		/*
		 * v24-r2: OSI mode is ONLY ever entered by the loader (core0_idle=2), before PSCI_CPU_ON(bootcpu),
		 * while physical Core 0 is the sole online CPU (DEN0022D §5.19). This kernel never calls
		 * PSCI_SET_SUSPEND_MODE itself: on v24-all the old in-kernel call (now with the correct 0x8400000F ID)
		 * was accepted mid-boot and the Prime cluster's Last-Man CL5 raced cpu 6's CPU_ON ("has not joined").
		 */
		if (dt_osi != 0u) {
			psci_osi_active = true;
			osi_rc = 0;
		}
		/*
		 * Pre-disable cluster CL5 whenever OSI mode is not active (core0_idle=0/1: firmware stays in
		 * Platform-Coordinated mode); only under loader OSI (core0_idle=2) is Last-Man CL5 armed.
		 */
		if (psci_idle_mode >= 2u && osi_rc != 0) {
			os_atomic_store(&psci_cl5_disabled, 1u, release);
		}
		psci_cluster_mark_active(cpu_number(), true);
		{
			int boot_cpu = psci_smp_boot_cpu();
			int max_cpu = ml_get_max_cpu_number();
			uint32_t pending = 0u;

			for (int c = 0; c <= max_cpu && c < 32; c++) {
				if (c != boot_cpu && cpu_datap(c) != NULL) {
					pending |= (1u << (unsigned)c);
				}
			}
			os_atomic_store(&psci_smp_boot_pending_mask, pending, release);
		}
		snprintf(line, sizeof(line),
		    "hakios: psci_smp_init: CPU_SUSPEND feat=%lld (%#llx) psci_idle=%u osi=%lld(ldr=%u) cl5=%u core0_idle=%u cl5_bright=%u\n",
		    feat, (unsigned long long)feat, psci_idle_mode, osi_rc, dt_osi,
		    os_atomic_load(&psci_cl5_disabled, relaxed) ? 0u : 1u, psci_core0_idle_dt, psci_cl5_bright);
		loader_log_line(line);
		snprintf(line, sizeof(line), "hakios: psci_smp_init: v54 c4 floors: %s quiet=%llu us active=%llu us dark=600 us\n",
		    psci_c4_v54 != 0u ? "v54" : "wave5",
		    (unsigned long long)(psci_c4_floor_ns(false, false) / 1000ULL),
		    (unsigned long long)(psci_c4_floor_ns(true, false) / 1000ULL));
		loader_log_line(line);
	}
}

bool
psci_smp_idle(uint64_t rem_ns)
{
	uint32_t state = 0u;
	uint32_t flags = os_atomic_load(&psci_idle_policy_flags, relaxed);
	bool interactive = (flags & 1u) != 0u;
	bool dark = (flags & 2u) != 0u;
	uint64_t c4_min_ns = psci_c4_floor_ns(interactive, dark);
	int cpu = cpu_number();
	bool is_prime = psci_cpu_is_prime(cpu);
	bool tracked = (cpu >= 0 && cpu < 32);
	bool quiet_light = (!dark && !interactive && hakios_cpu_idle_quiet_light_get != NULL &&
	    hakios_cpu_idle_quiet_light_get());
	c4_min_ns = psci_c4_floor_w23_ns(c4_min_ns, dark, interactive, is_prime, quiet_light, psci_c4_quiet_explicit);
	volatile uint32_t *maskp = is_prime ? &psci_c1_active_mask : &psci_c0_active_mask;
	volatile uint32_t *onp = is_prime ? &psci_c1_online_mask : &psci_c0_online_mask;
	uint32_t rem_active = 1u;
	bool core0_susp = false;
	bool cl5_block;
	bool vote_cl5 = false;
	uint64_t now_abs = 0ULL;

	if (!psci_idle_supported || psci_idle_mode == 0 || os_atomic_load(&psci_smp_stopping, acquire)) {
		return false;
	}
	if (rem_ns < c4_min_ns) {
		if (psci_idle_mode >= 1u && rem_ns >= 600000ULL) {
			os_atomic_inc(&psci_wfi_skips, relaxed);
		}
		return false;
	}
	/* v25: CL5 only under loader OSI, while dark (or psci_cl5_bright=1/2), outside a DENIED storm window. */
	cl5_block = os_atomic_load(&psci_cl5_disabled, relaxed) != 0u || !psci_osi_active;
	if (!cl5_block) {
		now_abs = mach_absolute_time();
		cl5_block = !psci_cl5_allowed_pure(dark, psci_cl5_bright != 0u, mach_absolute_time(),
		    os_atomic_load(&psci_cl5_win_t0, relaxed), os_atomic_load(&psci_cl5_win_denied, relaxed),
		    psci_cl5_win_ticks);
	}
	if (!cl5_block) {
		/* v54 psci_cl5_bright=2: while lit, Prime-cluster CL5 only, never during a touch/GPU boost */
		cl5_block = psci_cl5_bright_prime_only_block_pure(psci_cl5_bright, dark, is_prime, interactive);
	}
	if (!cl5_block) {
		/* v58-w16: keep cluster CL5 off until all registered secondary CPUs finish CPU_ON bring-up */
		cl5_block = psci_cl5_boot_pending_block_w16(os_atomic_load(&psci_smp_boot_pending_mask, acquire));
	}
	if (!cl5_block && psci_cl5_cooldown_blocked_w23(now_abs, os_atomic_load(&psci_cl5_cool_until, acquire),
	    psci_cl5_win_ticks)) {
		/* v58-w23: exponential storm cooldown active (1..8 s); skip CL5 without extra DENIED traps */
		cl5_block = true;
		os_atomic_inc(&psci_cl5_cool_blocks, relaxed);
	}
	if (!cl5_block && psci_cl5_bright_busy_block_w24(dark,
	    os_atomic_load(&psci_bright_cl5_inhibit, relaxed) != 0u)) {
		/* v58-w24: bright high-concurrency burst -> skip doomed Prime CL5 while keeping C4 floor untouched */
		cl5_block = true;
		os_atomic_inc(&psci_cl5_busy_skips, relaxed);
	}
	if (!cl5_block && psci_cl5_cluster_cool_blocked_w27(now_abs,
	    os_atomic_load(&psci_cl5_c_cool_until[is_prime ? 1u : 0u], acquire),
	    psci_cl5_max_mb_ticks_w31(dark, is_prime, psci_cl5_mb_w29_ticks[2],
	        psci_cl5_mb_w31_pdark_ticks[3], psci_cl5_mb_w31_pbright_ticks[3]))) {
		/* v58-w27/w29/w30/w31: per-cluster DENIED micro-backoff active -> enter C4 on 1st SMC */
		cl5_block = true;
		os_atomic_inc(&psci_cl5_c_cool_skips, relaxed);
	}
	if (!cl5_block && psci_cl5_boot_bright_grace_w29(dark, now_abs, psci_boot_t0, psci_boot_bright_grace_ticks)) {
		/* v58-w29: skip bright-only Cluster-1 CL5 during initial 15 s cold boot (dark never blocked) */
		cl5_block = true;
		os_atomic_inc(&psci_cl5_busy_skips, relaxed);
	}
	if (!cl5_block && psci_cl5_prime_entry_block_w31(dark, is_prime, psci_cl5_bright, quiet_light,
	    hakios_cpu_idle_quiet_light_get != NULL, rem_ns, now_abs,
	    os_atomic_load(&psci_cl5_c1_last_wake_abs, acquire),
	    psci_cl5_prime_bright_settle_ticks, psci_cl5_prime_dark_settle_ticks)) {
		/* v58-w31: Prime Cluster-1 quiet_light / 18ms bright self / short-sleep wake settle gate */
		cl5_block = true;
		os_atomic_inc(&psci_cl5_c1_gate_skips, relaxed);
	}
	vote_cl5 = tracked && psci_should_vote_cl5_w23(psci_idle_mode, psci_osi_active, cl5_block, interactive, rem_ns);
	if (vote_cl5) {
		uint64_t capped_ns = rem_ns > PSCI_REM_TICKS_CAP_NS_W23 ? PSCI_REM_TICKS_CAP_NS_W23 : rem_ns;
		uint64_t rem_ticks = 0ULL;
		nanoseconds_to_absolutetime(capped_ns, &rem_ticks);
		__atomic_store_n(&psci_cpu_wake_abs[cpu], psci_sat_add_u64_w23(now_abs, rem_ticks), __ATOMIC_RELEASE);
		rem_active = __atomic_and_fetch(maskp, ~(1u << (unsigned)cpu), __ATOMIC_ACQ_REL);
		if (rem_active == 0u && !cl5_block) {
			uint32_t on_mask = __atomic_load_n(onp, __ATOMIC_ACQUIRE);
			uint64_t sib_min_ticks = psci_cl5_sib_min_ticks_w31(dark, is_prime,
			    psci_cl5_sib_min_ticks, psci_cl5_sib_prime_dark_w31_ticks,
			    psci_cl5_sib_prime_bright_ticks);
			if (!psci_cluster_siblings_cl5_safe_w23(cpu, on_mask, psci_cpu_wake_abs,
			    PSCI_W23_MAX_TRACKED_CPUS, now_abs, sib_min_ticks)) {
				/* v58-w23/w29/w31: a sleeping sibling wakes too soon -> skip CL5 & do not arm Core-0 CL5 */
				cl5_block = true;
				os_atomic_inc(&psci_cl5_sib_skips, relaxed);
			}
		}
		if (!is_prime && rem_active == 0u && !cl5_block && redwood_ufs_set_c0_xnu_idle != NULL) {
			redwood_ufs_set_c0_xnu_idle(1u);
			if (__atomic_load_n(maskp, __ATOMIC_ACQUIRE) != 0u) {
				redwood_ufs_set_c0_xnu_idle(0u);
				rem_active = 1u;
			}
		}
	} else if (tracked && psci_osi_active && !cl5_block && !interactive && rem_ns < PSCI_CL5_MIN_RESIDENCY_NS_W23) {
		/* v58-w23: short C4 (<10 ms) keeps cluster active bit so siblings/Core-0 never issue doomed CL5 */
		os_atomic_inc(&psci_cl5_short_kept, relaxed);
	}
	if (!is_prime && rem_active == 0u && !cl5_block && redwood_ufs_core0_is_suspended != NULL) {
		core0_susp = redwood_ufs_core0_is_suspended();
	}
	state = psci_select_idle_state_v54_pure(psci_idle_mode, psci_osi_active, cl5_block,
	    os_atomic_load(&psci_c4_disabled, relaxed) != 0u,
	    interactive, is_prime, rem_active, core0_susp, rem_ns, c4_min_ns);
	if (state == 0u) {
		if (vote_cl5) {
			(void)__atomic_or_fetch(maskp, (1u << (unsigned)cpu), __ATOMIC_ACQ_REL);
			__atomic_store_n(&psci_cpu_wake_abs[cpu], 0ULL, __ATOMIC_RELEASE);
			if (!is_prime && psci_osi_active && redwood_ufs_set_c0_xnu_idle != NULL) {
				redwood_ufs_set_c0_xnu_idle(0u);
			}
		}
		return false;
	}

	int64_t rc = psci_call(PSCI_CPU_SUSPEND, state, 0, 0);
	int cls = psci_classify_idle_rc_pure(state, rc);
	if (cls == 1 || cls == 2) {
		if (cls == 1) {
			uint64_t win_t0 = os_atomic_load(&psci_cl5_win_t0, relaxed);
			uint32_t den;
			uint64_t den_now = mach_absolute_time();
			uint32_t cl_idx = is_prime ? 1u : 0u;

			os_atomic_inc(&psci_cl5_denied, relaxed);
			os_atomic_inc(&psci_cl5_c_den[cl_idx], relaxed);
			{
				uint32_t c_consec = os_atomic_load(&psci_cl5_consec_den[cl_idx], relaxed);
				uint64_t c_dl_w27 = psci_cl5_note_cluster_denied_w27(den_now, &c_consec, psci_cl5_mb_ticks);
				uint64_t c_wt0 = os_atomic_load(&psci_cl5_c_win_t0[cl_idx], relaxed);
				uint32_t c_wcnt = os_atomic_load(&psci_cl5_c_win_cnt[cl_idx], relaxed);
				uint32_t c_okst = os_atomic_load(&psci_cl5_c_ok_streak[cl_idx], relaxed);
				uint64_t c_dl_w31 = is_prime
				    ? psci_cl5_note_prime_denied_w31(dark, den_now, &c_wt0, &c_wcnt, &c_okst,
				          psci_cl5_mb_w31_pdark_win_ticks, psci_cl5_mb_w31_pdark_ticks,
				          psci_cl5_mb_w31_pbright_win_ticks, psci_cl5_mb_w31_pbright_ticks)
				    : psci_cl5_note_cluster_denied_w30(dark, false, den_now,
				          &c_wt0, &c_wcnt, &c_okst,
				          psci_cl5_mb_w29_win_ticks, psci_cl5_mb_w29_ticks,
				          psci_cl5_mb_w30_bright_win_ticks, psci_cl5_mb_w30_bright_ticks);
				uint64_t c_dl = (c_dl_w31 > c_dl_w27) ? c_dl_w31 : c_dl_w27;
				os_atomic_store(&psci_cl5_consec_den[cl_idx], c_consec, relaxed);
				os_atomic_store(&psci_cl5_c_win_t0[cl_idx], c_wt0, relaxed);
				os_atomic_store(&psci_cl5_c_win_cnt[cl_idx], c_wcnt, relaxed);
				os_atomic_store(&psci_cl5_c_ok_streak[cl_idx], c_okst, relaxed);
				if (c_dl != 0ULL) {
					os_atomic_store(&psci_cl5_c_cool_until[cl_idx], c_dl, release);
				}
			}
			if (!is_prime && vote_cl5 && psci_osi_active && redwood_ufs_set_c0_xnu_idle != NULL) {
				redwood_ufs_set_c0_xnu_idle(0u);
			}
			/* v25+w23 storm guard (racy heuristic, never a correctness gate) + exponential cooldown */
			den = psci_cl5_note_denied_pure(mach_absolute_time(), &win_t0,
			    os_atomic_load(&psci_cl5_win_denied, relaxed), psci_cl5_win_ticks);
			os_atomic_store(&psci_cl5_win_t0, win_t0, relaxed);
			os_atomic_store(&psci_cl5_win_denied, den, relaxed);
			if (den == PSCI_CL5_DENY_STORM_LIMIT) {
				/* (no printf here: this is the idle path, interrupts masked) */
				uint32_t streak = os_atomic_load(&psci_cl5_storm_streak, relaxed);
				uint64_t cool_dl = psci_cl5_storm_cooldown_deadline_w23(den_now, &streak, psci_cl5_win_ticks);
				os_atomic_store(&psci_cl5_storm_streak, streak, relaxed);
				os_atomic_store(&psci_cl5_cool_until, cool_dl, release);
				os_atomic_inc(&psci_cl5_storm_trips, relaxed);
			}
		} else {
			psci_idle_last_err = rc;
			os_atomic_inc(&psci_idle_errs, relaxed);
			os_atomic_store(&psci_cl5_disabled, 1u, release);
		}
		/* Single-shot fallback to C4 so this idle interval still enters retention cleanly. */
		if (os_atomic_load(&psci_c4_disabled, relaxed) == 0u) {
			state = PSCI_STATE_CORE_RET;
			rc = psci_call(PSCI_CPU_SUSPEND, state, 0, 0);
			cls = psci_classify_idle_rc_pure(state, rc);
		}
	}

	if (vote_cl5) {
		/* Publish active bit BEFORE clearing wake_abs so siblings never see active==0 with wake_abs==0. */
		(void)__atomic_or_fetch(maskp, (1u << (unsigned)cpu), __ATOMIC_ACQ_REL);
		__atomic_store_n(&psci_cpu_wake_abs[cpu], 0ULL, __ATOMIC_RELEASE);
		if (is_prime) {
			os_atomic_store(&psci_cl5_c1_last_wake_abs, mach_absolute_time(), release);
		}
		if (!is_prime && psci_osi_active && redwood_ufs_set_c0_xnu_idle != NULL) {
			redwood_ufs_set_c0_xnu_idle(0u);
		}
	}

	if (cls == 0) {
		if (state == PSCI_STATE_CLUS_RET_PLL) {
			uint32_t cl_idx = is_prime ? 1u : 0u;
			if (os_atomic_load(&psci_cl5_storm_streak, relaxed) != 0u) {
				os_atomic_store(&psci_cl5_storm_streak, 0u, relaxed);
				os_atomic_store(&psci_cl5_cool_until, 0ULL, release);
			}
			uint64_t ok_now = (now_abs != 0ULL) ? now_abs : mach_absolute_time();
			uint32_t c_wcnt_ok = os_atomic_load(&psci_cl5_c_win_cnt[cl_idx], relaxed);
			if (c_wcnt_ok != 0u) {
				uint64_t c_wt0 = os_atomic_load(&psci_cl5_c_win_t0[cl_idx], relaxed);
				uint32_t c_okst = os_atomic_load(&psci_cl5_c_ok_streak[cl_idx], relaxed);
				uint64_t c_win = psci_cl5_win_ticks_for_cluster_w31(dark, is_prime,
				    psci_cl5_mb_w29_win_ticks, psci_cl5_mb_w31_pdark_win_ticks,
				    psci_cl5_mb_w31_pbright_win_ticks);
				psci_cl5_note_cluster_success_w29(ok_now, &c_wt0, &c_wcnt_ok, &c_okst, c_win);
				os_atomic_store(&psci_cl5_c_win_t0[cl_idx], c_wt0, relaxed);
				os_atomic_store(&psci_cl5_c_win_cnt[cl_idx], c_wcnt_ok, relaxed);
				os_atomic_store(&psci_cl5_c_ok_streak[cl_idx], c_okst, relaxed);
			}
			if (os_atomic_load(&psci_cl5_consec_den[cl_idx], relaxed) != 0u) {
				os_atomic_store(&psci_cl5_consec_den[cl_idx], 0u, relaxed);
				uint64_t cur_cool = os_atomic_load(&psci_cl5_c_cool_until[cl_idx], acquire);
				bool clr_ok = is_prime
				    ? psci_cl5_should_clear_cool_on_ok_w31(true, ok_now, cur_cool, c_wcnt_ok)
				    : psci_cl5_should_clear_cool_on_ok_w30(ok_now, cur_cool, c_wcnt_ok);
				if (clr_ok) {
					os_atomic_store(&psci_cl5_c_cool_until[cl_idx], 0ULL, release);
				}
			}
			os_atomic_inc(&psci_cl5_ok, relaxed);
			if (is_prime) {
				os_atomic_inc(&psci_cl5_c1_ok, relaxed);
			} else {
				os_atomic_inc(&psci_cl5_c0_ok, relaxed);
			}
		} else {
			os_atomic_inc(&psci_c4_ok, relaxed);
		}
		return true;
	}
	if (cls < 0) {
		psci_idle_last_err = rc;
		os_atomic_inc(&psci_idle_errs, relaxed);
		os_atomic_store(&psci_c4_disabled, 1u, release);
	}
	return false;
}

extern void hakios_cpu_idle_set_panel_dark(bool dark) __attribute__((weak));
extern void hakios_fb_touch_kick(void) __attribute__((weak));

void hakios_psci_set_interactive(bool interactive, bool dark);
void
hakios_psci_set_interactive(bool interactive, bool dark)
{
	uint32_t val = (interactive ? 1u : 0u) | (dark ? 2u : 0u);
	if (os_atomic_load(&psci_idle_policy_flags, relaxed) != val) {
		os_atomic_store(&psci_idle_policy_flags, val, release);
	}
	if (hakios_cpu_idle_set_panel_dark != NULL) {
		hakios_cpu_idle_set_panel_dark(dark);
	}
	/* v54: a touch (or GPU boost) brings a VSync clock slowed down on a static screen back to full rate at once. */
	if (interactive && !dark && hakios_fb_touch_kick != NULL) {
		hakios_fb_touch_kick();
	}
}

/* v54: the bright-screen C4 policy in force (hw.nx789j_bright_power). */
void psci_smp_c4_policy_stats(uint32_t *v54, uint32_t *quiet_us, uint32_t *active_us, uint32_t *cl5_bright,
    uint32_t *flags);
void
psci_smp_c4_policy_stats(uint32_t *v54, uint32_t *quiet_us, uint32_t *active_us, uint32_t *cl5_bright,
    uint32_t *flags)
{
	if (v54) *v54 = psci_c4_v54;
	if (quiet_us) *quiet_us = (uint32_t)(psci_c4_floor_ns(false, false) / 1000ULL);
	if (active_us) *active_us = (uint32_t)(psci_c4_floor_ns(true, false) / 1000ULL);
	if (cl5_bright) *cl5_bright = psci_cl5_bright;
	if (flags) *flags = os_atomic_load(&psci_idle_policy_flags, relaxed);
}

uint64_t psci_smp_wfi_skips(void);
uint64_t
psci_smp_wfi_skips(void)
{
	return os_atomic_load(&psci_wfi_skips, relaxed);
}

void
psci_smp_idle_stats(uint64_t *c4, uint64_t *cl5, uint64_t *err, int64_t *last_err)
{
	if (c4) *c4 = os_atomic_load(&psci_c4_ok, relaxed);
	if (cl5) *cl5 = os_atomic_load(&psci_cl5_ok, relaxed);
	if (err) *err = os_atomic_load(&psci_idle_errs, relaxed);
	if (last_err) *last_err = psci_idle_last_err;
}

void psci_smp_cl5_detail_stats(uint64_t *c0_cl5, uint64_t *c1_cl5, uint64_t *denied, uint32_t *osi_active);
void
psci_smp_cl5_detail_stats(uint64_t *c0_cl5, uint64_t *c1_cl5, uint64_t *denied, uint32_t *osi_active)
{
	if (c0_cl5) *c0_cl5 = os_atomic_load(&psci_cl5_c0_ok, relaxed);
	if (c1_cl5) *c1_cl5 = os_atomic_load(&psci_cl5_c1_ok, relaxed);
	if (denied) *denied = os_atomic_load(&psci_cl5_denied, relaxed);
	if (osi_active) *osi_active = psci_osi_active ? 1u : 0u;
}

/* v25: CL5 DENIED storm-guard telemetry (trips = windows in which CL5 was paused; bright = psci_cl5_bright). */
void psci_smp_cl5_guard_stats(uint64_t *trips, uint32_t *bright);
void
psci_smp_cl5_guard_stats(uint64_t *trips, uint32_t *bright)
{
	if (trips) *trips = os_atomic_load(&psci_cl5_storm_trips, relaxed);
	if (bright) *bright = psci_cl5_bright;
}

/* v58-w23: CL5 precision-voting & cooldown diagnostics (0 cmdline cost). */
void psci_smp_w23_stats(uint64_t *short_c4_kept, uint64_t *sib_skips, uint64_t *cool_blocks);
void
psci_smp_w23_stats(uint64_t *short_c4_kept, uint64_t *sib_skips, uint64_t *cool_blocks)
{
	if (short_c4_kept) *short_c4_kept = os_atomic_load(&psci_cl5_short_kept, relaxed);
	if (sib_skips) *sib_skips = os_atomic_load(&psci_cl5_sib_skips, relaxed);
	if (cool_blocks) *cool_blocks = os_atomic_load(&psci_cl5_cool_blocks, relaxed);
}

/* v58-w24: bright high-concurrency CL5 inhibit (decoupled from C4 floor; dark always ignores). */
void hakios_psci_set_bright_cl5_inhibit(bool inhibit);
void
hakios_psci_set_bright_cl5_inhibit(bool inhibit)
{
	uint32_t v = inhibit ? 1u : 0u;
	if (os_atomic_load(&psci_bright_cl5_inhibit, relaxed) != v) {
		os_atomic_store(&psci_bright_cl5_inhibit, v, release);
	}
}

uint64_t psci_smp_cl5_busy_skips(void);
uint64_t
psci_smp_cl5_busy_skips(void)
{
	return os_atomic_load(&psci_cl5_busy_skips, relaxed);
}

/* v58-w27: per-cluster CL5 DENIED split & micro-backoff telemetry (0 cmdline cost). */
void psci_smp_w27_stats(uint64_t *c0_den, uint64_t *c1_den, uint64_t *mb_skips);
void
psci_smp_w27_stats(uint64_t *c0_den, uint64_t *c1_den, uint64_t *mb_skips)
{
	if (c0_den) *c0_den = os_atomic_load(&psci_cl5_c_den[0], relaxed);
	if (c1_den) *c1_den = os_atomic_load(&psci_cl5_c_den[1], relaxed);
	if (mb_skips) *mb_skips = os_atomic_load(&psci_cl5_c_cool_skips, relaxed);
}

/* v58-w31: Prime Cluster-1 precision entry gate skip counter (0 cmdline cost). */
uint64_t psci_smp_cl5_prime_gate_skips(void);
uint64_t
psci_smp_cl5_prime_gate_skips(void)
{
	return os_atomic_load(&psci_cl5_c1_gate_skips, relaxed);
}

/* A processor other than the boot processor says how far it has come. */
void
psci_smp_cpu_reached(uint32_t stage)
{
	os_atomic_store(&psci_smp_cpu_stage[cpu_number()], stage, release);
}

/* ... all the way: from GenericARMCPU::initCPU(), where the scheduler takes it. */
void
psci_smp_cpu_running(void)
{
	psci_cluster_mark_active(cpu_number(), true);
	psci_smp_cpu_reached(PSCI_SMP_CPU_RUNNING);
}

static void
psci_smp_clean_segment(const char *name)
{
	unsigned long size = 0;
	vm_offset_t start = (vm_offset_t)getsegdatafromheader(&_mh_execute_header, name, &size);

	if (start != 0 && size != 0) {
		CleanPoC_DcacheRegion(start, size);
	}
}

static inline void
psci_smp_clear_boot_pending(int cpu)
{
	if (cpu >= 0 && cpu < 32) {
		os_atomic_andnot(&psci_smp_boot_pending_mask, 1u << (unsigned)cpu, release);
	}
}

/*
 * Start a registered processor: the platform's half of cpu_start(). Waits until the core has
 * joined the scheduler, and says what became of it if it has not: on a phone the log is all
 * there is to go by.
 */
kern_return_t
psci_smp_start_cpu(int cpu)
{
	cpu_data_t *cdp = cpu_datap(cpu);
	uint32_t phys_id = cdp->cpu_phys_id, stage;
	uint64_t entry = ml_static_vtop((vm_offset_t)&LowResetVectorBase);
	uint64_t now, deadline;
	int64_t status;

	/* (psci_smp_init() is guarded globally so /chosen and PSCI features are probed exactly once) */
	if (!psci_smp_init_done) {
		psci_smp_init();
	}

	/*
	 * What that core reads with its MMU off: the code and the page tables of start.s, and what
	 * the reset vector finds its way by (ResetHandlerData, CpuDataEntries, the boot arguments,
	 * cpu_ttep, psci_smp_hvc ...), all of it in the kernel's own segments; and the cpu data of
	 * every processor, which the reset vector goes through looking for its own.
	 * Clean, not flush: the processors that are running keep using all of it.
	 */
	psci_smp_start_fault.valid = 0;
	psci_smp_clean_segment("__TEXT");
	psci_smp_clean_segment("__DATA_CONST");
	psci_smp_clean_segment("__TEXT_EXEC");
	psci_smp_clean_segment("__DATA");
	psci_smp_clean_segment("__BOOTDATA");
	for (int other = 0; other <= ml_get_max_cpu_number(); other++) {
		if (cpu_datap(other) != NULL) {
			CleanPoC_DcacheRegion((vm_offset_t)cpu_datap(other), sizeof(cpu_data_t));
		}
	}
	__builtin_arm_dsb(DSB_SY);

	os_atomic_store(&psci_smp_cpu_stage[cpu], PSCI_SMP_CPU_ASKED, release);
	/*
	 * v24-r2: count the core as active in its cluster BEFORE CPU_ON, so a sibling's Last-Man check can never
	 * request cluster CL5 while this core is still powering up. Cleared only if the firmware refuses or the
	 * core faults on its way in; a core that never joins keeps its bit (its cluster simply stays out of CL5).
	 */
	psci_cluster_mark_active(cpu, true);
	{
		extern void loader_log_line(const char *line);
		char line[120];
		snprintf(line, sizeof(line), "hakios: psci CPU_ON cpu %d (MPIDR 0x%x) at 0x%llx, kernel entry 0x%llx\n", cpu,
		    phys_id, psci_smp_loader_entry ? psci_smp_loader_entry : entry, entry);
		loader_log_line(line);
	}
	if (psci_smp_loader_entry != 0) {
		status = psci_call(PSCI_CPU_ON, phys_id, psci_smp_loader_entry, entry);
	} else {
		status = psci_call(PSCI_CPU_ON, phys_id, entry, 0);
	}
	if (status != 0) {
		os_atomic_store(&psci_smp_cpu_stage[cpu], 0, release);
		psci_cluster_mark_active(cpu, false);
		psci_smp_clear_boot_pending(cpu);
		printf("psci: cpu %d (MPIDR 0x%x) was not started: the firmware answers %lld (%s)\n",
		    cpu, phys_id, status, psci_error(status));
		return KERN_FAILURE;
	}
	os_atomic_or(&psci_smp_started, 1u << cpu, relaxed);

	clock_interval_to_deadline(PSCI_SMP_START_SECONDS, NSEC_PER_SEC, &deadline);
	do {
		stage = os_atomic_load(&psci_smp_cpu_stage[cpu], acquire);
		if (stage >= PSCI_SMP_CPU_RUNNING) {
			psci_smp_clear_boot_pending(cpu);
			return KERN_SUCCESS;
		}
		/* memory, not this processor's copy of it */
		FlushPoC_DcacheRegion((vm_offset_t)&psci_smp_start_fault, sizeof(psci_smp_start_fault));
		if (psci_smp_start_fault.valid != 0) {
			break;
		}
		delay_for_interval(1, NSEC_PER_MSEC);
		now = mach_absolute_time();
	} while (now < deadline);

	if (psci_smp_start_fault.valid != 0) {
		struct psci_smp_start_fault *f = &psci_smp_start_fault;
		uint64_t to_virtual = gVirtBase - gPhysBase;

		printf("psci: cpu %d (MPIDR 0x%llx) took an exception on its way in and has switched itself off: "
		    "ESR 0x%llx ELR 0x%llx FAR 0x%llx LR 0x%llx SP 0x%llx (ELR and LR as kernel addresses: 0x%llx 0x%llx)\n",
		    cpu, f->mpidr, f->esr, f->elr, f->far, f->lr, f->sp, f->elr + to_virtual, f->lr + to_virtual);
		os_atomic_andnot(&psci_smp_started, 1u << cpu, relaxed);        /* nothing of it is left to stop */
		psci_cluster_mark_active(cpu, false);
	} else {
		int64_t aff = psci_call(PSCI_AFFINITY_INFO, phys_id, 0, 0);
		bool cleared = psci_timeout_should_clear_active_w16(aff);

		if (cleared) {
			os_atomic_andnot(&psci_smp_started, 1u << cpu, relaxed);
			psci_cluster_mark_active(cpu, false);
		}
		printf("psci: cpu %d (MPIDR 0x%x) was started %d seconds ago and has not joined: %s (affinity_info=%lld, active_mask=%s)\n",
		    cpu, phys_id, PSCI_SMP_START_SECONDS,
		    stage >= PSCI_SMP_CPU_IN_KERNEL ? "it got as far as arm_init_cpu()" : "no sign of it since the firmware took the request",
		    (long long)aff, cleared ? "cleared" : "kept");
	}
	psci_smp_clear_boot_pending(cpu);
	return KERN_FAILURE;
}

/*
 * The calling processor switches itself off. Its interrupted work, if any, is abandoned where
 * it was: only for the end of the system.
 */
void
psci_smp_cpu_off(void)
{
	__builtin_arm_wsr("DAIFSet", DAIFSC_ALL);
	/* leave nothing behind that would interrupt a core that is no longer there */
	__builtin_arm_wsr64("CNTV_CTL_EL0", CNTV_CTL_EL0_IMASKED);
	gic_v3_irq_cpu_shutdown();
	psci_cluster_mark_active(cpu_number(), false);
	os_atomic_store(&psci_smp_cpu_stage[cpu_number()], PSCI_SMP_CPU_OFF, release);
	__builtin_arm_dsb(DSB_SY);

	(void) psci_call(PSCI_CPU_OFF, 0, 0, 0);
	for (;;) {
		__builtin_arm_wfi();    /* the firmware refused: stay out of the way all the same */
	}
}

static void
psci_smp_note(const char *what, int cpu)
{
	static const char prefix[] = "\npsci: cpu ";

	for (const char *c = prefix; *c; c++) {
		loader_log_putc(*c);
	}
	loader_log_putc((char)('0' + cpu));
	for (const char *c = what; *c; c++) {
		loader_log_putc(*c);
	}
}

/* Tell every core but this one to switch itself off (psci_smp_stop_here() is where they hear it). */
static void
psci_smp_stop_rest(void)
{
	int me = cpu_number(), max_cpu = ml_get_max_cpu_number();

	os_atomic_store(&psci_smp_stopping, true, release);
	__builtin_arm_dsb(DSB_SY);
	for (int cpu = 0; cpu <= max_cpu; cpu++) {
		cpu_data_t *cdp = cpu_datap(cpu);

		if (cpu != me && cdp != NULL && (cpu == psci_smp_boot_cpu() || (psci_smp_started & (1u << cpu)))) {
			gic_v3_irq_signal_stop(cdp->cpu_phys_id);
		}
	}
	/* for those that wait with their interrupts off (wait_while_mp_kdp_trap(), after a panic) */
	__builtin_arm_sev();
}

/*
 * The system is going back to the boot loader (loader_return()). Returns on the boot processor
 * only, once the other cores are off -- or have been given up on. On any other processor it
 * does not return: that one hands the job to the boot processor, which the loader's side of
 * the return belongs to, and switches itself off like the rest.
 */
void
psci_smp_stop_others(void)
{
	int me, max_cpu;
	uint64_t now, deadline;

	if (psci_smp_started == 0) {
		return;                 /* there is only this one */
	}
	__builtin_arm_wsr("DAIFSet", DAIFSC_ALL);
	me = cpu_number();
	max_cpu = ml_get_max_cpu_number();
	if (!os_atomic_cmpxchg(&psci_smp_stop_owner, -1, me, acq_rel) && psci_smp_stop_owner != me && me != psci_smp_boot_cpu()) {
		psci_smp_cpu_off();     /* another processor is at it already */
	}

	if (me != psci_smp_boot_cpu()) {
		/*
		 * Nobody is stopped before the boot processor has answered: a core that is switched
		 * off while it holds a lock the boot processor is waiting for would take the return
		 * with it.
		 */
		psci_smp_note(" ends the system: the return to the boot loader is the boot processor's to make\n", me);
		os_atomic_store(&psci_smp_boot_wanted, true, release);
		__builtin_arm_dsb(DSB_SY);
		gic_v3_irq_signal_stop(cpu_datap(psci_smp_boot_cpu())->cpu_phys_id);
		__builtin_arm_sev();
		now = mach_absolute_time();
		nanoseconds_to_absolutetime(PSCI_SMP_STOP_SECONDS * NSEC_PER_SEC, &deadline);
		deadline += now;
		while (!os_atomic_load(&psci_smp_stopping, acquire) && now < deadline) {
			now = mach_absolute_time();
		}
		if (!os_atomic_load(&psci_smp_stopping, acquire)) {
			/*
			 * It does not hear (stuck with its interrupts off). There is no return without
			 * it; a loader that watches from its own core will find the kernel silent and
			 * take the log as it is, and so this goes into the log.
			 */
			psci_smp_note(" cannot return to the boot loader and the boot processor does not answer: all cores stop here\n", me);
			psci_smp_stop_rest();
		}
		psci_smp_cpu_off();
	}

	psci_smp_stop_rest();
	now = mach_absolute_time();
	nanoseconds_to_absolutetime(PSCI_SMP_STOP_SECONDS * NSEC_PER_SEC, &deadline);
	deadline += now;
	for (int cpu = 0; cpu <= max_cpu; cpu++) {
		cpu_data_t *cdp = cpu_datap(cpu);

		if (cpu == me || cdp == NULL || !(psci_smp_started & (1u << cpu))) {
			continue;
		}
		while (now < deadline) {
			if (os_atomic_load(&psci_smp_cpu_stage[cpu], acquire) == PSCI_SMP_CPU_OFF) {
				/* it has said it is going; the firmware knows when it has gone (if it can tell at all) */
				int64_t state = psci_call(PSCI_AFFINITY_INFO, cdp->cpu_phys_id, 0, 0);

				if (state == PSCI_AFFINITY_OFF || state < 0) {
					break;
				}
			}
			now = mach_absolute_time();
		}
		if (os_atomic_load(&psci_smp_cpu_stage[cpu], acquire) != PSCI_SMP_CPU_OFF &&
		    psci_call(PSCI_AFFINITY_INFO, cdp->cpu_phys_id, 0, 0) != PSCI_AFFINITY_OFF) {
			psci_smp_note(" did not stop: it is left running\n", cpu);
		}
	}
}

/*
 * Where a processor learns that the system is ending: the interrupt psci_smp_stop_rest() sends,
 * and the loop in which the processors wait while another one panics (they have their
 * interrupts off there). Comes back if there is nothing of the kind going on.
 */
void
psci_smp_stop_here(void)
{
	if (psci_smp_started == 0) {
		return;
	}
	if (cpu_number() != psci_smp_boot_cpu()) {
		if (os_atomic_load(&psci_smp_stopping, acquire)) {
			psci_smp_cpu_off();
		}
		return;
	}
	if (os_atomic_load(&psci_smp_boot_wanted, acquire) && !psci_smp_boot_busy) {
		psci_smp_boot_busy = true;
		loader_return();        /* stops the rest (psci_smp_stop_others()); back only if no loader listens */
		for (;;) {
			__builtin_arm_wfi();
		}
	}
}

int64_t
psci_smp_system_off(void)
{
	extern void loader_log_line(const char *line);
	char line[128];
	int64_t feat, rc;

	feat = psci_call(PSCI_FEATURES, PSCI_SYSTEM_OFF, 0, 0);
	snprintf(line, sizeof(line), "hakios: psci_smp_system_off: PSCI_SYSTEM_OFF feat=%lld (%s), invoking...\n",
	    (long long)feat, feat >= 0 ? "supported" : psci_error(feat));
	loader_log_line(line);
	if (feat < 0) {
		return feat;
	}
	rc = psci_call(PSCI_SYSTEM_OFF, 0, 0, 0);
	snprintf(line, sizeof(line), "hakios: psci_smp_system_off: PSCI_SYSTEM_OFF returned %lld (%s)\n",
	    (long long)rc, psci_error(rc));
	loader_log_line(line);
	return rc;
}

#else /* !defined(GENERIC_PSCI_SMP) */

int64_t
psci_smp_system_off(void)
{
	return -1;
}

#endif /* defined(GENERIC_PSCI_SMP) */
