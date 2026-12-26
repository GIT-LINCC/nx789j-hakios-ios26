/*
 * For the dada CPU governor (bsd/dev/hakios_dada_cpu.c), which cannot see a processor from BSD: how long each CPU
 * has been idle, from the scheduler's own bookkeeping (recount: every idle entry and exit is stamped), and which
 * cluster a CPU is in (MPIDR Aff2: dada's two prime cores are cluster 1, the rest cluster 0).
 *
 * Wave-3: single-pset Oryon 6+2 heterogeneous Prime-aware idle CPU selection (zero multi-pset lock risk;
 * runtime-toggleable via sysctl hw.nx789j_prime_bias: 0=off, 1=smart balanced, 2=gaming).
 */
#include <kern/clock.h>
#include <kern/processor.h>
#include <kern/recount.h>
#include <machine/machine_routines.h>
#include <os/atomic_private.h>

/* ---- Pure Oryon Prime-aware idle CPU selection (host-testable, lock-free, FP_ARITH=0) ---------- */

static inline int
hakios_lsb_first64(uint64_t mask)
{
	return mask != 0ULL ? __builtin_ctzll(mask) : -1;
}

static inline int
hakios_lsb_next64(uint64_t mask, int prev)
{
	if (mask == 0ULL) {
		return -1;
	}
	if (prev >= 0 && prev < 63) {
		uint64_t above = mask & (~0ULL << (unsigned)(prev + 1));
		if (above != 0ULL) {
			return __builtin_ctzll(above);
		}
	}
	return __builtin_ctzll(mask);
}

/*
 * Classify a non-RT thread priority into a target Oryon cluster preference:
 *   +1 = prefer Prime cluster (Aff2 != 0, 4.09 GHz)
 *   -1 = prefer Perf cluster  (Aff2 == 0, 384 MHz..3.53 GHz; keeps Prime in deep PSCI C4)
 *    0 = neutral (stock lsb_first)
 *
 * Priority bands on XNU iOS 26:
 *   BG=4, UT=20, DEFAULT=31, USER_INITIATED=37, USER_INTERACTIVE=46/47,
 *   KERNEL=81..95 (periodic housekeeping timers), RT>=97.
 */
static inline int
hakios_prime_tier_for_pri(int pri, int mode)
{
	if (mode == 1) {
		if (pri >= 37 && pri < 80) {
			return 1;
		}
		/*
		 * Wave-6: pack pri=85 (4x MiniIOMobileFramebuffer 13 MiB scanout copy threads)
		 * onto Perf CPUs 0..4 so they cannot preempt backboardd (pri=47) off Prime CPUs 5/6;
		 * keep pri 86..92 (GPU preempt_thread=86, touch SPI IRQ=92) exempt as neutral.
		 */
		if (pri <= 31 || (pri >= 80 && pri <= 85) || (pri >= 93 && pri < 97)) {
			return -1;
		}
		return 0;
	}
	if (mode == 2) {
		if (pri >= 31 && pri < 80) {
			return 1;
		}
		if (pri <= 20 || (pri >= 80 && pri <= 85) || (pri >= 93 && pri < 97)) {
			return -1;
		}
		return 0;
	}
	return 0;
}

/*
 * Decide whether to override an idle last_processor hint to avoid pinning top-tier foreground/game
 * threads on Perf cores when Prime is idle, or waking Prime for background/kernel housekeeping timers
 * and pri=85 bandwidth-bound FB scanout threads when Perf is idle. Wave-5/6 narrow forced overrides
 * to pri>=46 (USER_INTERACTIVE) and pri<=20 / 80..85 so mid-tier pri 21..45 & pri 86..92 (GPU
 * preempt / touch IRQ) keep their warm L1/L2 cache instead of thrashing cross-cluster migrations.
 *
 * Wave-8/v22 P1-6 (panel_dark=true):
 *   - Strictly disable Perf -> Prime migrations while the OLED panel is off (zero dark-screen pmig
 *     waking Prime cores out of deep PSCI C4).
 *   - Consolidate any non-RT (pri < 97) thread whose last_processor was Prime onto an idle Perf core
 *     once on its first dark wakeup, after which last_processor is Perf and pmig settles to 0/s.
 */
static inline bool
hakios_should_override_idle_hint_pure_ex(int hint_cpu, uint64_t idle_map, uint64_t prime_mask,
    int pri, int mode, bool panel_dark)
{
	int tier;
	bool hint_is_prime;

	if (mode == 0 || prime_mask == 0ULL || idle_map == 0ULL || hint_cpu < 0 || hint_cpu >= 64) {
		return false;
	}
	hint_is_prime = ((prime_mask >> (unsigned)hint_cpu) & 1ULL) != 0ULL;
	if (panel_dark) {
		if (!hint_is_prime) {
			return false;   /* never pull a Perf thread onto Prime while screen is off */
		}
		if (pri < 97 && (idle_map & ~prime_mask) != 0ULL) {
			return true;    /* one-shot Prime -> Perf consolidation so Prime stays in C4 */
		}
		return false;
	}
	tier = hakios_prime_tier_for_pri(pri, mode);
	if (tier == 0) {
		return false;
	}
	if (tier > 0 && !hint_is_prime && (idle_map & prime_mask) != 0ULL) {
		return (mode == 2) ? (pri >= 37) : (pri >= 46);
	}
	if (tier < 0 && hint_is_prime && (idle_map & ~prime_mask) != 0ULL) {
		return (pri <= 20) || (pri >= 80 && pri <= 85);
	}
	return false;
}

static inline bool __attribute__((unused))
hakios_should_override_idle_hint_pure(int hint_cpu, uint64_t idle_map, uint64_t prime_mask,
    int pri, int mode)
{
	return hakios_should_override_idle_hint_pure_ex(hint_cpu, idle_map, prime_mask, pri, mode, false);
}

/*
 * Pick an idle CPU from idle_map (which is already masked by pset->recommended_bitmask).
 * High-QoS threads round-robin across idle Prime cores via *rr_cursor; low/housekeeping threads
 * pack onto lowest Perf CPUs; both seamlessly spill to any idle CPU when their preferred tier is busy.
 * While panel_dark=true (v22 P1-6), pack all non-RT (pri < 97) work onto idle Perf CPUs first and
 * spill to Prime only when all Perf CPUs are busy (e.g. heavy background compute/downloads).
 */
static inline int
hakios_pick_idle_cpu_pure_ex(uint64_t idle_map, uint64_t prime_mask, int pri, int mode, int *rr_cursor,
    bool panel_dark)
{
	int tier, chosen;

	if (idle_map == 0ULL) {
		return -1;
	}
	if (mode != 0 && prime_mask != 0ULL) {
		if (panel_dark && pri < 97) {
			uint64_t perf_idle = idle_map & ~prime_mask;
			if (perf_idle != 0ULL) {
				return hakios_lsb_first64(perf_idle);
			}
			/*
			 * v23 P0-B: While screen is dark and all Perf cores are momentarily busy,
			 * refuse to wake deep-sleeping Prime cores (PSCI C4) for low-priority /
			 * kernel housekeeping threads (pri < 37 or 80..96). Returning -1 lets
			 * sched_prim.c:5304-5398 enqueue onto the least-loaded active Perf core
			 * (deadlock-free via lsb_first(available_map)), eliminating p2p/pmig Prime
			 * ping-pong while still allowing high-priority wake work (37..79) to spill.
			 */
			if (pri < 37 || (pri >= 80 && pri < 97)) {
				return -1;
			}
			return hakios_lsb_first64(idle_map);
		}
		tier = hakios_prime_tier_for_pri(pri, mode);
		if (tier > 0) {
			uint64_t prime_idle = idle_map & prime_mask;
			if (prime_idle != 0ULL) {
				int prev = rr_cursor != NULL ? *rr_cursor : -1;
				chosen = hakios_lsb_next64(prime_idle, prev);
				if (rr_cursor != NULL && chosen >= 0) {
					*rr_cursor = chosen;
				}
				return chosen;
			}
		} else if (tier < 0) {
			uint64_t perf_idle = idle_map & ~prime_mask;
			if (perf_idle != 0ULL) {
				return hakios_lsb_first64(perf_idle);
			}
		}
	}
	return hakios_lsb_first64(idle_map);
}

static inline int __attribute__((unused))
hakios_pick_idle_cpu_pure(uint64_t idle_map, uint64_t prime_mask, int pri, int mode, int *rr_cursor)
{
	return hakios_pick_idle_cpu_pure_ex(idle_map, prime_mask, pri, mode, rr_cursor, false);
}

/* ---- End pure Oryon Prime-aware idle CPU selection --------------------------------------------- */

/* V54_PRIME_STICKY_PURE_START */
/*
 * v54 bright-screen Prime anti-ping-pong (host-testable, lock-free, FP_ARITH=0).
 *
 * Seen on the phone (99 min lit): p2p = pmig = 2.78 M (468/s). Every wakeup of a pri >= 46 thread whose
 * last CPU was an idle Perf core was overridden onto an idle Prime core (each a cross-cluster migration
 * with cold L1/L2 and a Prime core taken out of C4 onto its >= 1.0 GHz floor); the next time Prime was
 * busy it fell back to Perf, and the wakeup after that was pulled back to Prime again. pmig == p2p shows
 * that nearly every Prime placement came from this override.
 *
 * Only while a finger is (recently) on the glass is the latency of the 4.3 GHz cores worth it: then the
 * Wave-3/5/6 policy applies unchanged. On a lit screen without touch (reading, video, a clock ticking on
 * the home screen) a pri >= 37 thread keeps its warm idle Perf hint, an idle-CPU search tries Perf first,
 * and Prime is used only when every Perf core is busy (a real load still spills onto it at once).
 * Dark (v22 P1-6), gaming (mode 2) and off (mode 0) are exactly as before.
 */
#define HAKIOS_TOUCH_ACTIVE_NS          1500000000ULL   /* "touching": a touch report within 1.5 s */

static inline bool
hakios_touch_active_pure(uint64_t now, uint64_t last_touch, uint64_t window_ticks)
{
	return last_touch != 0ULL && window_ticks != 0ULL && now >= last_touch && now - last_touch < window_ticks;
}

static inline bool
hakios_quiet_bright_pure(int mode, bool panel_dark, bool touch_active)
{
	return mode == 1 && !panel_dark && !touch_active;
}

static inline bool
hakios_should_override_idle_hint_v54(int hint_cpu, uint64_t idle_map, uint64_t prime_mask,
    int pri, int mode, bool panel_dark, bool touch_active)
{
	if (hakios_quiet_bright_pure(mode, panel_dark, touch_active) && prime_mask != 0ULL &&
	    hint_cpu >= 0 && hint_cpu < 64 && ((prime_mask >> (unsigned)hint_cpu) & 1ULL) == 0ULL) {
		return false;   /* quiet bright: keep the warm idle Perf hint, never force-wake an idle Prime core */
	}
	return hakios_should_override_idle_hint_pure_ex(hint_cpu, idle_map, prime_mask, pri, mode, panel_dark);
}

static inline int
hakios_pick_idle_cpu_v54(uint64_t idle_map, uint64_t prime_mask, int pri, int mode, int *rr_cursor,
    bool panel_dark, bool touch_active)
{
	if (hakios_quiet_bright_pure(mode, panel_dark, touch_active) && prime_mask != 0ULL && pri < 97 &&
	    hakios_prime_tier_for_pri(pri, mode) > 0) {
		uint64_t perf_idle = idle_map & ~prime_mask;

		if (perf_idle != 0ULL) {
			return hakios_lsb_first64(perf_idle);   /* Perf first; Prime only when all Perf are busy */
		}
	}
	return hakios_pick_idle_cpu_pure_ex(idle_map, prime_mask, pri, mode, rr_cursor, panel_dark);
}
/* V54_PRIME_STICKY_PURE_END */

/* V56_QUIET_LIGHT_PURE_START */
/*
 * v56 quiet-bright light-load Prime consolidation & background-spill guard (FP_ARITH=0):
 *   - Active ONLY when the governor confirms sustained quiet bright light load (quiet_light=true:
 *     !panel_dark, !touch, mode==1, perf_ema<25%, prime_ema<20%, gpu_ema<15% for >=200 ms).
 *   - One-shot Prime -> Perf consolidation drains lingering UI threads (SpringBoard/backboardd)
 *     off Prime CPUs 5/6 once touch ends, allowing Prime to stay in deep PSCI C4 / CL5 without
 *     affecting sustained non-touch compute (Geekbench single-core keeps prime_ema>=20% -> off).
 *   - Low-priority/housekeeping spill guard (pri<37 or 80..96) refuses to wake sleeping Prime
 *     when all Perf cores are momentarily busy (matching v23 dark standby; deadlock-free).
 */
static inline bool
hakios_v56_should_drain_prime_hint(int hint_cpu, uint64_t idle_map, uint64_t prime_mask,
    int pri, int mode, bool panel_dark, bool touch_active, bool quiet_light)
{
	if (!quiet_light || !hakios_quiet_bright_pure(mode, panel_dark, touch_active)) {
		return false;
	}
	if (prime_mask == 0ULL || idle_map == 0ULL || hint_cpu < 0 || hint_cpu >= 64 || pri >= 97) {
		return false;
	}
	if (((prime_mask >> (unsigned)hint_cpu) & 1ULL) == 0ULL) {
		return false;
	}
	return (idle_map & ~prime_mask) != 0ULL;
}

static inline int
hakios_v56_filter_quiet_prime_spill(int chosen, uint64_t prime_mask, int pri,
    int mode, bool panel_dark, bool touch_active, bool quiet_light)
{
	if (!quiet_light || !hakios_quiet_bright_pure(mode, panel_dark, touch_active)) {
		return chosen;
	}
	if (chosen < 0 || chosen >= 64 || prime_mask == 0ULL) {
		return chosen;
	}
	if (((prime_mask >> (unsigned)chosen) & 1ULL) == 0ULL) {
		return chosen;
	}
	if (pri < 37 || (pri >= 80 && pri < 97)) {
		return -1;
	}
	return chosen;
}
/* V56_QUIET_LIGHT_PURE_END */

/* W23_PRIME_GUARD_PURE_START */
/*
 * Wave-23 Prime deep-sleep hint guard (host-testable, lock-free, FP_ARITH=0):
 *   Closes the last_processor bypass where a low-priority / housekeeping thread (pri < 37 or
 *   80..96) whose hint_cpu is an idle Prime core slips past hakios_pick_idle_cpu()'s v23/v56
 *   no-spill guard when all Perf cores are momentarily busy during panel_dark or quiet_light.
 *   Overriding the hint sends sched_prim.c into hakios_pick_idle_cpu(), which returns -1 so the
 *   thread queues onto the least-loaded active Perf core (deadlock-free) instead of waking
 *   Prime out of CL5 PLL-off sleep and causing cross-core CL5 DENIED churn.
 */
static inline bool
hakios_w23_should_guard_prime_lowpri_hint(int hint_cpu, uint64_t idle_map, uint64_t prime_mask,
    int pri, int mode, bool panel_dark, bool touch_active, bool quiet_light)
{
	if (mode == 0 || prime_mask == 0ULL || idle_map == 0ULL || hint_cpu < 0 || hint_cpu >= 64) {
		return false;
	}
	if (((prime_mask >> (unsigned)hint_cpu) & 1ULL) == 0ULL) {
		return false;
	}
	if (!(pri < 37 || (pri >= 80 && pri < 97))) {
		return false;
	}
	if (panel_dark) {
		return true;
	}
	if (quiet_light && hakios_quiet_bright_pure(mode, false, touch_active)) {
		return true;
	}
	return false;
}
/* W23_PRIME_GUARD_PURE_END */

/* W29_BOOT_BOOST_PURE_START */
/*
 * Wave-29 unattended cold-boot Prime scheduler boost (host-testable, lock-free, FP_ARITH=0):
 *   - Real v58-wave18..21 silicon showed unattended cold boot (redwood_touch_last == 0) triggering
 *     hakios_quiet_bright_pure() == true during T+0..10 s, starving Oryon Prime CPUs 5/6 at 31-34%
 *     while Perf CPUs 0..2 ran 55-62% busy launching init/rc/launchd/SpringBoard/backboardd/hotd.
 *   - While boot_boost is armed (!panel_dark, cleared by dcpu governor once boot settles or <=30 s,
 *     with an autonomous 35 s monotonic self-expiry fallback if dadacpu=0), high-priority boot
 *     threads (pri >= 37) get immediate Wave-3/5/6 Prime placement; panel_dark==true and post-boot
 *     quiet bright reading stay 100% untouched.
 */
#define HAKIOS_BOOT_BOOST_FALLBACK_NS_W29   35000000000ULL  /* 35 s autonomous safety self-expiry */

static inline bool
hakios_boot_boost_active_pure_w29(uint32_t boost_flag, uint64_t now, uint64_t deadline)
{
	if (boost_flag == 0u) {
		return false;
	}
	return (deadline == 0ULL) || (now < deadline);
}
/* W29_BOOT_BOOST_PURE_END */

/* W32_GPU_BURST_LEASE_PURE_START */
/*
 * Wave-32 non-touch active Ring-1 GPU-burst Prime scheduler lease (host-testable, lock-free, FP_ARITH=0):
 *   - Adapted from upstream UniXNU-sheng#177 (250 ms GPU render lease) onto NX789J's lock-free
 *     single-pset Oryon 5P+2Prime selector (0 sched_prim.c / struct thread ABI changes, 0 new boot-args,
 *     0 periodic timers).
 *   - hakios_dada_gpu.c invokes hakios_dada_cpu_gpu_burst_hint() ONLY on heavy bright-screen Ring-1
 *     bursts (>=12..15 ms compute/3D bursts or Ring-1 multi-IB count>=4; NEVER Ring-0 120 Hz UI,
 *     reading, video, or dark standby).
 *   - Unlocks Prime CPUs 5/6 for high-QoS render threads (pri>=37/46) for 250 ms when no finger touch
 *     occurred in the last 1.5 s, auto-expiring cleanly after 250 ms and immediately cleared on
 *     panel_dark or severe thermal pressure (>=3 / batt L3).
 */
#define HAKIOS_GPU_BURST_LEASE_NS_W32       250000000ULL    /* 250 ms self-expiring GPU render lease */

static inline bool
hakios_gpu_burst_active_pure_w32(uint64_t now, uint64_t last_burst, uint64_t window_ticks)
{
	return last_burst != 0ULL && window_ticks != 0ULL && now >= last_burst && (now - last_burst) < window_ticks;
}
/* W32_GPU_BURST_LEASE_PURE_END */

/* W46_COMPUTE_UPMIGRATE_PURE_START */
/*
 * Wave-46 WALT-inspired non-touch sustained-compute Prime lease & running-thread upmigration
 * (host-testable, lock-free, FP_ARITH=0):
 *   - Armed ONLY by hakios_dada_cpu.c after >=40 ms continuous bright-screen CPU saturation
 *     (perf_busy >= 85% or prime_busy >= 80%); self-expires in 300 ms and clears immediately on
 *     panel_dark (zero impact on dark standby or brief <=20 ms bright-idle timer blips).
 *   - While compute_burst is active (!panel_dark, mode != 0):
 *       1. Unlocks Prime CPUs 5/6 for standard foreground compute threads (pri 31..79, including
 *          BASEPRI_DEFAULT=31 Geekbench/scientific workers) without promoting background (pri<=20)
 *          or kernel housekeeping (pri 80..96).
 *       2. Allows AST_QUANTUM Perf->Prime upmigration of an already-running unbound thread onto
 *          an idle recommended Prime core via sched_prim.c avoid_processor/AST_REBALANCE.
 */
#define HAKIOS_COMPUTE_BURST_LEASE_NS_W46   300000000ULL    /* 300 ms self-expiring compute lease */

static inline bool
hakios_compute_burst_active_pure_w46(uint64_t now, uint64_t last_burst, uint64_t window_ticks)
{
	return last_burst != 0ULL && window_ticks != 0ULL && now >= last_burst && (now - last_burst) < window_ticks;
}

static inline bool
hakios_should_override_idle_hint_w46(int hint_cpu, uint64_t idle_map, uint64_t prime_mask,
    int pri, int mode, bool panel_dark, bool touch_active, bool compute_burst)
{
	if (!panel_dark && mode != 0 && (compute_burst || mode == 2) && prime_mask != 0ULL && idle_map != 0ULL &&
	    hint_cpu >= 0 && hint_cpu < 64 && pri >= 31 && pri < 80) {
		bool hint_is_prime = ((prime_mask >> (unsigned)hint_cpu) & 1ULL) != 0ULL;
		if (!hint_is_prime && (idle_map & prime_mask) != 0ULL) {
			return true;
		}
	}
	return hakios_should_override_idle_hint_v54(hint_cpu, idle_map, prime_mask, pri, mode,
	    panel_dark, touch_active || compute_burst);
}

static inline int
hakios_pick_idle_cpu_w46(uint64_t idle_map, uint64_t prime_mask, int pri, int mode, int *rr_cursor,
    bool panel_dark, bool touch_active, bool compute_burst)
{
	if (!panel_dark && mode != 0 && compute_burst && prime_mask != 0ULL && idle_map != 0ULL &&
	    pri >= 31 && pri < 80) {
		uint64_t prime_idle = idle_map & prime_mask;
		if (prime_idle != 0ULL) {
			int prev = rr_cursor != NULL ? *rr_cursor : -1;
			int chosen = hakios_lsb_next64(prime_idle, prev);
			if (rr_cursor != NULL && chosen >= 0) {
				*rr_cursor = chosen;
			}
			return chosen;
		}
	}
	return hakios_pick_idle_cpu_v54(idle_map, prime_mask, pri, mode, rr_cursor,
	    panel_dark, touch_active || compute_burst);
}

static inline bool
hakios_should_migrate_perf_to_prime_w46(int cur_cpu, uint64_t idle_map, uint64_t prime_mask,
    int pri, int mode, bool panel_dark, bool compute_burst)
{
	if (panel_dark || mode == 0 || prime_mask == 0ULL || idle_map == 0ULL ||
	    cur_cpu < 0 || cur_cpu >= 64) {
		return false;
	}
	if (mode != 2 && !compute_burst) {
		return false;
	}
	if (pri < 31 || pri >= 80) {
		return false;
	}
	if (((prime_mask >> (unsigned)cur_cpu) & 1ULL) != 0ULL) {
		return false;   /* already on Prime: never bounce */
	}
	return (idle_map & prime_mask) != 0ULL;
}
/* W46_COMPUTE_UPMIGRATE_PURE_END */

/* W66_BG_PRIME_ISOLATION_PURE_START */
/*
 * Wave-66/Wave-69 background-thread Prime core isolation (lock-free, FP_ARITH=0):
 *   - Idle / desktop / dark screen: strictly confine pri <= 20 (BG=4, UT=20) to Perf cluster so
 *     background daemons never wake Prime out of C4/CL5.
 *   - Active bright GPU/compute burst (e.g. 3D game rendering/loading/shader compile): keep true
 *     background daemons (pri <= 10, iOS BG=4) strictly isolated off Prime, while allowing
 *     foreground-app Utility threads (pri 11..20, e.g. UE4 TaskGraphThreadBP / BackgroundThreadPool)
 *     to use idle Prime cores instead of starving on saturated Perf cores (P2-7d item 5).
 *   - Returning -1 from pick_idle_cpu sends sched_prim.c:5304-5398 to enqueue onto the least-loaded
 *     active Perf core (deadlock-free, identical to proven v23/v56 mechanism).
 *   - Foreground threads (pri >= 31: DEFAULT/UI/UX) and RT (>= 97) are 100% untouched.
 */
#define HAKIOS_BG_PRIME_ISO_MAX_PRI_W66        20
#define HAKIOS_BG_PRIME_ISO_ACTIVE_MAX_PRI_W69 10

static inline int
hakios_w69_bg_prime_iso_max_pri(bool dark, bool active_burst)
{
	return (!dark && active_burst) ? HAKIOS_BG_PRIME_ISO_ACTIVE_MAX_PRI_W69
	                               : HAKIOS_BG_PRIME_ISO_MAX_PRI_W66;
}

static inline bool
hakios_w69_should_block_bg_prime_hint(int hint_cpu, uint64_t idle_map, uint64_t prime_mask,
    int pri, int mode, bool bg_iso_en, bool dark, bool active_burst)
{
	if (!bg_iso_en || mode == 0 || prime_mask == 0ULL || idle_map == 0ULL ||
	    hint_cpu < 0 || hint_cpu >= 64) {
		return false;
	}
	if (pri > hakios_w69_bg_prime_iso_max_pri(dark, active_burst)) {
		return false;
	}
	return ((prime_mask >> (unsigned)hint_cpu) & 1ULL) != 0ULL;
}

static inline int
hakios_w69_filter_bg_prime_spill(int chosen, uint64_t prime_mask, int pri,
    int mode, bool bg_iso_en, bool dark, bool active_burst)
{
	if (!bg_iso_en || mode == 0 || chosen < 0 || chosen >= 64 || prime_mask == 0ULL) {
		return chosen;
	}
	if (pri > hakios_w69_bg_prime_iso_max_pri(dark, active_burst)) {
		return chosen;
	}
	if (((prime_mask >> (unsigned)chosen) & 1ULL) != 0ULL) {
		return -1;
	}
	return chosen;
}

static inline bool
hakios_w66_should_block_bg_prime_hint(int hint_cpu, uint64_t idle_map, uint64_t prime_mask,
    int pri, int mode, bool bg_iso_en)
{
	return hakios_w69_should_block_bg_prime_hint(hint_cpu, idle_map, prime_mask,
	    pri, mode, bg_iso_en, false, false);
}

static inline int
hakios_w66_filter_bg_prime_spill(int chosen, uint64_t prime_mask, int pri,
    int mode, bool bg_iso_en)
{
	return hakios_w69_filter_bg_prime_spill(chosen, prime_mask, pri,
	    mode, bg_iso_en, false, false);
}
/* W66_BG_PRIME_ISOLATION_PURE_END */

extern uint64_t redwood_touch_last;     /* bsd/dev/redwood_input.c: mach time of the latest touch report */
static uint64_t hakios_touch_window_ticks;
static uint64_t hakios_sched_quiet_keep;        /* v54: Perf->Prime overrides declined on a quiet lit screen */
static uint64_t hakios_sched_quiet_perf;        /* v54: idle searches answered Perf-first on a quiet lit screen */
static uint32_t hakios_sched_quiet_light;       /* v56: governor-confirmed sustained quiet bright light load */
static uint64_t hakios_sched_prime_guard;       /* v58-w23: low-pri Prime hints blocked while dark/quiet_light */
static uint32_t hakios_sched_boot_boost = 1u;   /* v58-w29: active during cold boot until settled/dark/35s */
static uint64_t hakios_boot_boost_deadline;
static uint64_t hakios_gpu_burst_last_abs;      /* v58-w32: mach time of latest Ring-1 GPU burst (0=inactive) */
static uint64_t hakios_gpu_burst_window_ticks;  /* v58-w32: cached 250 ms lease window in mach ticks */
static uint64_t hakios_compute_burst_last_abs;  /* v58-w46: mach time of latest sustained compute burst */
static uint64_t hakios_compute_burst_window_ticks; /* v58-w46: cached 300 ms lease window in mach ticks */
static uint64_t hakios_sched_compute_mig;       /* v58-w46: committed AST_QUANTUM Perf->Prime upmigrations */
static int      hakios_bg_prime_iso_en = 1;     /* w66: 1=strictly confine pri<=20 (BG/UT) to Perf cluster */
static uint64_t hakios_sched_bg_prime_blk;      /* w66: total pri<=20 Prime hint/spill blocks */

static inline uint64_t
hakios_compute_burst_window_now_w46(void)
{
	uint64_t win = os_atomic_load(&hakios_compute_burst_window_ticks, acquire);
	if (win == 0ULL) {
		uint64_t span = 0ULL;
		nanoseconds_to_absolutetime(HAKIOS_COMPUTE_BURST_LEASE_NS_W46, &span);
		if (span == 0ULL) {
			span = 1ULL;
		}
		(void)os_atomic_cmpxchg(&hakios_compute_burst_window_ticks, 0ULL, span, acq_rel);
		win = os_atomic_load(&hakios_compute_burst_window_ticks, acquire);
	}
	return win;
}

static inline bool
hakios_compute_burst_active_now_w46(void)
{
	uint64_t last = os_atomic_load(&hakios_compute_burst_last_abs, acquire);
	if (last == 0ULL) {
		return false;
	}
	uint64_t win = os_atomic_load(&hakios_compute_burst_window_ticks, acquire);
	if (win == 0ULL) {
		return false;
	}
	uint64_t now = mach_absolute_time();
	if (hakios_compute_burst_active_pure_w46(now, last, win)) {
		return true;
	}
	if (now >= last) {
		(void)os_atomic_cmpxchg(&hakios_compute_burst_last_abs, last, 0ULL, acq_rel);
	}
	return false;
}

static inline uint64_t
hakios_gpu_burst_window_now_w32(void)
{
	uint64_t win = os_atomic_load(&hakios_gpu_burst_window_ticks, acquire);
	if (win == 0ULL) {
		uint64_t span = 0ULL;
		nanoseconds_to_absolutetime(HAKIOS_GPU_BURST_LEASE_NS_W32, &span);
		if (span == 0ULL) {
			span = 1ULL;
		}
		(void)os_atomic_cmpxchg(&hakios_gpu_burst_window_ticks, 0ULL, span, acq_rel);
		win = os_atomic_load(&hakios_gpu_burst_window_ticks, acquire);
	}
	return win;
}

static inline bool
hakios_gpu_burst_active_now_w32(void)
{
	uint64_t last = os_atomic_load(&hakios_gpu_burst_last_abs, acquire);
	if (last == 0ULL) {
		return false;
	}
	uint64_t win = hakios_gpu_burst_window_now_w32();
	uint64_t now = mach_absolute_time();
	if (hakios_gpu_burst_active_pure_w32(now, last, win)) {
		return true;
	}
	if (now >= last) {
		(void)os_atomic_cmpxchg(&hakios_gpu_burst_last_abs, last, 0ULL, acq_rel);
	}
	return false;
}

static inline bool
hakios_boot_boost_active_now_w29(void)
{
	if (os_atomic_load(&hakios_sched_boot_boost, relaxed) == 0u) {
		return false;
	}
	uint64_t now = mach_absolute_time();
	uint64_t dl = os_atomic_load(&hakios_boot_boost_deadline, acquire);
	if (dl == 0ULL) {
		uint64_t span = 0ULL;
		nanoseconds_to_absolutetime(HAKIOS_BOOT_BOOST_FALLBACK_NS_W29, &span);
		uint64_t cand = (now > UINT64_MAX - span) ? UINT64_MAX : (now + span);
		(void)os_atomic_cmpxchg(&hakios_boot_boost_deadline, 0ULL, cand, acq_rel);
		dl = os_atomic_load(&hakios_boot_boost_deadline, acquire);
	}
	if (!hakios_boot_boost_active_pure_w29(1u, now, dl)) {
		os_atomic_store(&hakios_sched_boot_boost, 0u, release);
		return false;
	}
	return true;
}

static inline bool
hakios_touch_active_now(void)
{
	uint64_t win = hakios_touch_window_ticks;

	if (win == 0ULL) {
		nanoseconds_to_absolutetime(HAKIOS_TOUCH_ACTIVE_NS, &win);
		hakios_touch_window_ticks = win;
	}
	return hakios_touch_active_pure(mach_absolute_time(), __atomic_load_n(&redwood_touch_last, __ATOMIC_RELAXED), win);
}

static uint32_t hakios_prime_mask_inited;
static uint64_t hakios_prime_mask_cached;
static int      hakios_prime_bias_mode = 1;     /* 0=off, 1=smart balanced (default), 2=gaming */
static uint32_t hakios_sched_panel_dark;        /* 1 while OLED panel is off (v22 P1-6) */
static uint64_t hakios_sched_to_prime;
static uint64_t hakios_sched_to_perf;
static uint64_t hakios_sched_hint_migr;

uint64_t hakios_prime_cpu_mask(void);
uint64_t
hakios_prime_cpu_mask(void)
{
	if (os_atomic_load(&hakios_prime_mask_inited, acquire) != 0u) {
		return hakios_prime_mask_cached;
	}
	const ml_topology_info_t *topology = ml_get_topology_info();
	if (topology == NULL || topology->num_cpus == 0u) {
		return 0ULL;
	}
	uint64_t pmask = 0ULL, emask = 0ULL;
	unsigned n = topology->num_cpus < 64u ? topology->num_cpus : 64u;
	for (unsigned i = 0; i < n; i++) {
		if (((topology->cpus[i].phys_id >> 16) & 0xffu) != 0u) {
			pmask |= 1ULL << i;
		} else {
			emask |= 1ULL << i;
		}
	}
	/* Only enable heterogeneous biasing when BOTH Perf (Aff2==0) and Prime (Aff2!=0) clusters exist. */
	if (emask == 0ULL) {
		pmask = 0ULL;
	}
	hakios_prime_mask_cached = pmask;
	os_atomic_store(&hakios_prime_mask_inited, 1u, release);
	return pmask;
}

int hakios_prime_bias_get(void);
int
hakios_prime_bias_get(void)
{
	return os_atomic_load(&hakios_prime_bias_mode, relaxed);
}

void hakios_prime_bias_set(int mode);
void
hakios_prime_bias_set(int mode)
{
	if (mode < 0 || mode > 2) {
		return;
	}
	os_atomic_store(&hakios_prime_bias_mode, mode, release);
}

int hakios_bg_prime_iso_get(void);
int
hakios_bg_prime_iso_get(void)
{
	return os_atomic_load(&hakios_bg_prime_iso_en, relaxed);
}

void hakios_bg_prime_iso_set(int mode);
void
hakios_bg_prime_iso_set(int mode)
{
	if (mode < 0 || mode > 1) {
		return;
	}
	os_atomic_store(&hakios_bg_prime_iso_en, mode, release);
}

void hakios_bg_sched_stats_w66(uint64_t *bg_prime_blk);
void
hakios_bg_sched_stats_w66(uint64_t *bg_prime_blk)
{
	if (bg_prime_blk != NULL) {
		*bg_prime_blk = os_atomic_load(&hakios_sched_bg_prime_blk, relaxed);
	}
}

void hakios_prime_sched_stats(uint64_t *to_prime, uint64_t *to_perf, uint64_t *hint_migr);
void
hakios_prime_sched_stats(uint64_t *to_prime, uint64_t *to_perf, uint64_t *hint_migr)
{
	if (to_prime != NULL) {
		*to_prime = os_atomic_load(&hakios_sched_to_prime, relaxed);
	}
	if (to_perf != NULL) {
		*to_perf = os_atomic_load(&hakios_sched_to_perf, relaxed);
	}
	if (hint_migr != NULL) {
		*hint_migr = os_atomic_load(&hakios_sched_hint_migr, relaxed);
	}
}

void hakios_cpu_idle_set_panel_dark(bool dark);
void
hakios_cpu_idle_set_panel_dark(bool dark)
{
	uint32_t val = dark ? 1u : 0u;
	if (os_atomic_load(&hakios_sched_panel_dark, relaxed) != val) {
		os_atomic_store(&hakios_sched_panel_dark, val, release);
	}
	if (dark && os_atomic_load(&hakios_sched_boot_boost, relaxed) != 0u) {
		os_atomic_store(&hakios_sched_boot_boost, 0u, release);
	}
	if (dark && os_atomic_load(&hakios_gpu_burst_last_abs, relaxed) != 0ULL) {
		os_atomic_store(&hakios_gpu_burst_last_abs, 0ULL, release);
	}
	if (dark && os_atomic_load(&hakios_compute_burst_last_abs, relaxed) != 0ULL) {
		os_atomic_store(&hakios_compute_burst_last_abs, 0ULL, release);
	}
}

bool hakios_cpu_idle_panel_dark_get(void);
bool
hakios_cpu_idle_panel_dark_get(void)
{
	return os_atomic_load(&hakios_sched_panel_dark, relaxed) != 0u;
}

void hakios_cpu_idle_set_quiet_light(bool quiet_light);
void
hakios_cpu_idle_set_quiet_light(bool quiet_light)
{
	uint32_t val = quiet_light ? 1u : 0u;
	if (os_atomic_load(&hakios_sched_quiet_light, relaxed) != val) {
		os_atomic_store(&hakios_sched_quiet_light, val, release);
	}
}

bool hakios_cpu_idle_quiet_light_get(void);
bool
hakios_cpu_idle_quiet_light_get(void)
{
	return os_atomic_load(&hakios_sched_quiet_light, relaxed) != 0u;
}

void hakios_cpu_idle_set_boot_boost(bool active);
void
hakios_cpu_idle_set_boot_boost(bool active)
{
	uint32_t val = active ? 1u : 0u;
	if (os_atomic_load(&hakios_sched_boot_boost, relaxed) != val) {
		os_atomic_store(&hakios_sched_boot_boost, val, release);
	}
}

bool hakios_cpu_idle_boot_boost_get(void);
bool
hakios_cpu_idle_boot_boost_get(void)
{
	return os_atomic_load(&hakios_sched_boot_boost, relaxed) != 0u;
}

void hakios_cpu_idle_set_gpu_burst(bool active);
void
hakios_cpu_idle_set_gpu_burst(bool active)
{
	if (!active || os_atomic_load(&hakios_sched_panel_dark, acquire) != 0u) {
		if (os_atomic_load(&hakios_gpu_burst_last_abs, relaxed) != 0ULL) {
			os_atomic_store(&hakios_gpu_burst_last_abs, 0ULL, release);
		}
		return;
	}
	(void)hakios_gpu_burst_window_now_w32();
	uint64_t now = mach_absolute_time();
	if (now == 0ULL) {
		now = 1ULL;
	}
	os_atomic_store(&hakios_gpu_burst_last_abs, now, release);
}

bool hakios_cpu_idle_gpu_burst_get(void);
bool
hakios_cpu_idle_gpu_burst_get(void)
{
	return hakios_gpu_burst_active_now_w32();
}

void hakios_cpu_idle_set_compute_burst(bool active);
void
hakios_cpu_idle_set_compute_burst(bool active)
{
	if (!active || os_atomic_load(&hakios_sched_panel_dark, acquire) != 0u) {
		if (os_atomic_load(&hakios_compute_burst_last_abs, relaxed) != 0ULL) {
			os_atomic_store(&hakios_compute_burst_last_abs, 0ULL, release);
		}
		return;
	}
	(void)hakios_compute_burst_window_now_w46();
	uint64_t now = mach_absolute_time();
	if (now == 0ULL) {
		now = 1ULL;
	}
	os_atomic_store(&hakios_compute_burst_last_abs, now, release);
}

bool hakios_cpu_idle_compute_burst_get(void);
bool
hakios_cpu_idle_compute_burst_get(void)
{
	return hakios_compute_burst_active_now_w46();
}

bool hakios_should_migrate_perf_to_prime(int cur_cpu, uint64_t idle_map, int pri, bool count_mig);
bool
hakios_should_migrate_perf_to_prime(int cur_cpu, uint64_t idle_map, int pri, bool count_mig)
{
	int mode = os_atomic_load(&hakios_prime_bias_mode, relaxed);
	bool dark = os_atomic_load(&hakios_sched_panel_dark, relaxed) != 0u;
	uint64_t pmask = hakios_prime_cpu_mask();
	bool cburst = (!dark && mode != 0) ? hakios_compute_burst_active_now_w46() : false;
	bool mig = hakios_should_migrate_perf_to_prime_w46(cur_cpu, idle_map, pmask, pri, mode, dark, cburst);
	if (mig && count_mig) {
		os_atomic_inc(&hakios_sched_compute_mig, relaxed);
	}
	return mig;
}

void hakios_prime_sched_stats_w46(uint64_t *compute_mig, uint32_t *compute_burst);
void
hakios_prime_sched_stats_w46(uint64_t *compute_mig, uint32_t *compute_burst)
{
	if (compute_mig != NULL) {
		*compute_mig = os_atomic_load(&hakios_sched_compute_mig, relaxed);
	}
	if (compute_burst != NULL) {
		*compute_burst = hakios_compute_burst_active_now_w46() ? 1u : 0u;
	}
}

bool hakios_should_override_idle_hint(int hint_cpu, uint64_t idle_map, int pri);
bool
hakios_should_override_idle_hint(int hint_cpu, uint64_t idle_map, int pri)
{
	int mode = os_atomic_load(&hakios_prime_bias_mode, relaxed);
	bool dark = os_atomic_load(&hakios_sched_panel_dark, relaxed) != 0u;
	uint64_t pmask = hakios_prime_cpu_mask();
	bool touch = (mode == 1 && !dark) ? hakios_touch_active_now() : false;
	if (mode == 1 && !dark && !touch && hakios_boot_boost_active_now_w29()) {
		touch = true;
	}
	bool gburst = (mode != 0 && !dark) ? hakios_gpu_burst_active_now_w32() : false;
	if (mode == 1 && !dark && !touch && gburst) {
		touch = true;
	}
	bool cburst = (mode != 0 && !dark) ? hakios_compute_burst_active_now_w46() : false;
	bool qlight = (mode == 1 && !dark && !touch && !cburst) &&
	    (os_atomic_load(&hakios_sched_quiet_light, relaxed) != 0u);
	bool ov = hakios_should_override_idle_hint_w46(hint_cpu, idle_map, pmask, pri, mode, dark, touch, cburst);

	if (!ov && hakios_v56_should_drain_prime_hint(hint_cpu, idle_map, pmask, pri, mode, dark, touch, qlight)) {
		ov = true;
	}
	if (!ov && hakios_w23_should_guard_prime_lowpri_hint(hint_cpu, idle_map, pmask, pri, mode, dark, touch, qlight)) {
		ov = true;
		os_atomic_inc(&hakios_sched_prime_guard, relaxed);
	}
	if (!ov && hakios_w69_should_block_bg_prime_hint(hint_cpu, idle_map, pmask, pri, mode,
	    os_atomic_load(&hakios_bg_prime_iso_en, relaxed) != 0, dark, (gburst || cburst))) {
		ov = true;
		os_atomic_inc(&hakios_sched_bg_prime_blk, relaxed);
	}
	if (ov) {
		os_atomic_inc(&hakios_sched_hint_migr, relaxed);
	} else if (mode == 1 && !dark && !touch && !cburst &&
	    hakios_should_override_idle_hint_pure_ex(hint_cpu, idle_map, pmask, pri, mode, dark)) {
		os_atomic_inc(&hakios_sched_quiet_keep, relaxed);
	}
	return ov;
}

int hakios_pick_idle_cpu(uint64_t idle_map, int pri, int *rr_cursor);
int
hakios_pick_idle_cpu(uint64_t idle_map, int pri, int *rr_cursor)
{
	int mode = os_atomic_load(&hakios_prime_bias_mode, relaxed);
	bool dark = os_atomic_load(&hakios_sched_panel_dark, relaxed) != 0u;
	uint64_t pmask = hakios_prime_cpu_mask();
	bool touch = (mode == 1 && !dark) ? hakios_touch_active_now() : false;
	if (mode == 1 && !dark && !touch && hakios_boot_boost_active_now_w29()) {
		touch = true;
	}
	bool gburst = (mode != 0 && !dark) ? hakios_gpu_burst_active_now_w32() : false;
	if (mode == 1 && !dark && !touch && gburst) {
		touch = true;
	}
	bool cburst = (mode != 0 && !dark) ? hakios_compute_burst_active_now_w46() : false;
	bool qlight = (mode == 1 && !dark && !touch && !cburst) &&
	    (os_atomic_load(&hakios_sched_quiet_light, relaxed) != 0u);
	int chosen = hakios_pick_idle_cpu_w46(idle_map, pmask, pri, mode, rr_cursor, dark, touch, cburst);

	chosen = hakios_v56_filter_quiet_prime_spill(chosen, pmask, pri, mode, dark, touch, qlight);
	{
		int pre_bg = chosen;
		chosen = hakios_w69_filter_bg_prime_spill(chosen, pmask, pri, mode,
		    os_atomic_load(&hakios_bg_prime_iso_en, relaxed) != 0, dark, (gburst || cburst));
		if (pre_bg >= 0 && chosen < 0) {
			os_atomic_inc(&hakios_sched_bg_prime_blk, relaxed);
		}
	}
	if (chosen >= 0 && mode != 0 && pmask != 0ULL) {
		if (((pmask >> (unsigned)chosen) & 1ULL) != 0ULL) {
			os_atomic_inc(&hakios_sched_to_prime, relaxed);
		} else {
			os_atomic_inc(&hakios_sched_to_perf, relaxed);
			if (mode == 1 && !dark && !touch && !cburst && (idle_map & pmask) != 0ULL &&
			    hakios_prime_tier_for_pri(pri, mode) > 0) {
				os_atomic_inc(&hakios_sched_quiet_perf, relaxed);
			}
		}
	}
	return chosen;
}

/* v54: quiet-bright Prime anti-ping-pong counters (hw.nx789j_bright_power). */
void hakios_prime_sched_stats_v54(uint64_t *quiet_keep, uint64_t *quiet_perf, uint32_t *touch_active);
void
hakios_prime_sched_stats_v54(uint64_t *quiet_keep, uint64_t *quiet_perf, uint32_t *touch_active)
{
	if (quiet_keep != NULL) {
		*quiet_keep = os_atomic_load(&hakios_sched_quiet_keep, relaxed);
	}
	if (quiet_perf != NULL) {
		*quiet_perf = os_atomic_load(&hakios_sched_quiet_perf, relaxed);
	}
	if (touch_active != NULL) {
		*touch_active = hakios_touch_active_now() ? 1u : 0u;
	}
}

uint64_t hakios_cpu_idle_mach(int cpu);
uint64_t
hakios_cpu_idle_mach(int cpu)
{
	processor_t p = cpu_to_processor(cpu);
	struct recount_usage usage;
	uint64_t idle = 0;

	if (p == PROCESSOR_NULL) {
		return 0;
	}
	recount_processor_usage(&p->pr_recount, &usage, &idle);
	return idle;
}

bool hakios_cpu_is_online(int cpu);
bool
hakios_cpu_is_online(int cpu)
{
	processor_t p;
	processor_state_t st;

	if (cpu < 0) {
		return false;
	}
	p = cpu_to_processor(cpu);
	if (p == PROCESSOR_NULL) {
		return false;
	}
	st = os_atomic_load(&p->state, relaxed);
	return st == PROCESSOR_IDLE || st == PROCESSOR_DISPATCHING || st == PROCESSOR_RUNNING;
}

int hakios_cpu_cluster(int cpu);
int
hakios_cpu_cluster(int cpu)
{
	const ml_topology_info_t *topology = ml_get_topology_info();

	if (topology == NULL || cpu < 0 || (unsigned)cpu >= topology->num_cpus) {
		return -1;
	}
	return (int)((topology->cpus[cpu].phys_id >> 16) & 0xff);
}
