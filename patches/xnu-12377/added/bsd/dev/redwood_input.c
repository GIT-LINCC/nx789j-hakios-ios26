/*
 * /dev/redwood-touch: a queue of touch samples (see sys/redwood_input.h).
 */
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/thread_call.h>
#include <libkern/libkern.h>
#include <miscfs/devfs/devfs.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/proc.h>
#include <sys/redwood_input.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/uio.h>
#include <pexpert/pexpert.h>

#define TOUCH_QUEUE     512             /* records; a power of two */

/*
 * Boot-arg touch_lat=1: for measuring how long a touch takes to reach the panel, a line for every
 * sample posted ("tl: p TYPE FINGER X Y at US", the time in microseconds of mach_absolute_time),
 * to be matched with the window server's lines about reading it (userland/src/inject.c), drawing
 * (eagl.c) and the display driver's about the frame (MiniIOMobileFramebuffer.cpp): see
 * tools/latency.py.
 */
static uint32_t touch_lat = 2;          /* 2: not yet looked up */
static uint32_t touch_lock_guard = 2;   /* 2: not yet looked up; default 1 (touch_lock_guard=0 to disable) */

extern void loader_log_line(const char *line);

/* ---- Pure Wave-70 pre-lock & dark-screen touch guard (host-testable, FP_ARITH=0) ---- */
/*
 * Prevents the SpringBoard UIEventFetcher dark-wake wedge caused by an edge finger/palm
 * remaining active across physical Power lock (performSleep -> TouchDetectionMode=0xfe ->
 * TouchSuppression + dark MOVE/keepalive flood -> UIEventFetcher stuck in synchronization
 * while SpringBoard drops all subsequent Lock wake presses):
 *   1. On Lock DOWN while bright with active touches: immediately emit clean REDWOOD_TOUCH_UP
 *      for every active slot (clearing libredwood26 touch_hb_mask=0 while display is bright &
 *      120 Hz active) and move them to suppressed_mask until their physical UP arrives.
 *   2. On Lock UP while bright: release any contact still active, guarantee >=16 ms drain
 *      between pre-lock TOUCH_UP and LOCK UP so backboardd+SpringBoard return to Idle before
 *      performSleep runs, and arm a 650 ms lock grace window bridging fade-out -> panel_dark.
 *   3. During lock grace & panel_dark: drop all MOVE/keepalive frames, block edge-palm (<5%
 *      or >95% width) and post-dark (<500 ms) taps from synthesizing fake 0 ms Lock wake
 *      presses, while preserving intentional center tap-to-wake (>500 ms, touch_sleep=0).
 *   4. On auto-lock panel_dark transition (no Power button): release any residual active
 *      contacts so libredwood26 touch_hb_mask never runs while dark.
 */
#define RW_GUARD_MAX_SLOTS            16u
#define RW_GUARD_PRE_LOCK_DRAIN_MS    16u
#define RW_GUARD_PRE_LOCK_DRAIN_NS    (16ULL * 1000000ULL)
#define RW_GUARD_LOCK_SHORT_MAX_NS    (550ULL * 1000000ULL)
#define RW_GUARD_LOCK_GRACE_NS        (650ULL * 1000000ULL)
#define RW_GUARD_DARK_SETTLE_NS       (500ULL * 1000000ULL)
#define RW_GUARD_EDGE_LO              3277u     /* ~5% of 65535 */
#define RW_GUARD_EDGE_HI              62258u    /* ~95% of 65535 */

struct rw_touch_guard_state {
	uint32_t active_mask;
	uint32_t suppressed_mask;
	uint32_t waking_mask;
	uint32_t other_btn_mask;
	uint32_t last_x[RW_GUARD_MAX_SLOTS];
	uint32_t last_y[RW_GUARD_MAX_SLOTS];
	bool     panel_dark;
	bool     lock_down;
	bool     lock_rearm_inhibit;
	uint64_t dark_entered_ns;
	uint64_t lock_down_ns;
	uint64_t lock_grace_until_ns;
	uint64_t last_pre_lock_release_ns;
	uint32_t pre_lock_releases;
	uint32_t dark_releases;
	uint32_t grace_drops;
	uint32_t dark_drops;
	uint32_t palm_drops;
	uint32_t orphan_drops;
};

struct rw_touch_guard_out {
	uint32_t release_mask;
	bool     forward_event;
	bool     need_drain_delay;
};

static inline bool
rw_touch_guard_is_edge_palm(uint32_t x)
{
	return x < RW_GUARD_EDGE_LO || x > RW_GUARD_EDGE_HI;
}

static inline uint32_t
rw_touch_guard_on_panel_dark(struct rw_touch_guard_state *st, bool enabled, bool dark, uint64_t now_ns)
{
	st->panel_dark = dark;
	st->lock_grace_until_ns = 0ULL;
	st->lock_rearm_inhibit = false;
	if (!dark) {
		return 0u;
	}
	st->dark_entered_ns = now_ns;
	if (!enabled || st->active_mask == 0u) {
		return 0u;
	}
	{
		uint32_t rel = st->active_mask;

		st->suppressed_mask |= rel;
		st->active_mask = 0u;
		st->dark_releases += (uint32_t)__builtin_popcount(rel);
		return rel;
	}
}

static inline struct rw_touch_guard_out
rw_touch_guard_step(struct rw_touch_guard_state *st, bool enabled, uint32_t type,
    uint32_t finger, uint32_t x, uint32_t y, uint64_t now_ns)
{
	struct rw_touch_guard_out out = { 0u, true, false };

	if (!enabled) {
		return out;
	}
	if (type == REDWOOD_BUTTON_DOWN || type == REDWOOD_BUTTON_UP) {
		if (finger != REDWOOD_BUTTON_LOCK) {
			if (finger < 32u) {
				if (type == REDWOOD_BUTTON_DOWN) {
					st->other_btn_mask |= (1u << finger);
					if (st->lock_down) {
						/* Combo press (e.g. Power + VolUp screenshot): do not arm lock grace. */
						st->lock_rearm_inhibit = true;
					}
				} else {
					st->other_btn_mask &= ~(1u << finger);
				}
			}
			return out;
		}
		if (st->panel_dark) {
			st->lock_down = (type == REDWOOD_BUTTON_DOWN);
			st->lock_grace_until_ns = 0ULL;
			st->lock_rearm_inhibit = false;
			return out;
		}
		if (type == REDWOOD_BUTTON_DOWN) {
			st->lock_down = true;
			st->lock_down_ns = now_ns;
			if ((st->lock_grace_until_ns != 0ULL && now_ns < st->lock_grace_until_ns) ||
			    st->other_btn_mask != 0u) {
				/* Second Power click during fade-out (cancel lock / double-click) or
				 * combo with Vol button: clear grace window and inhibit re-arm on UP. */
				st->lock_grace_until_ns = 0ULL;
				st->lock_rearm_inhibit = true;
			} else {
				st->lock_rearm_inhibit = false;
			}
			if (st->active_mask != 0u) {
				out.release_mask = st->active_mask;
				st->suppressed_mask |= st->active_mask;
				st->active_mask = 0u;
				st->last_pre_lock_release_ns = now_ns;
				st->pre_lock_releases += (uint32_t)__builtin_popcount(out.release_mask);
			}
		} else {
			/* REDWOOD_BUTTON_UP(LOCK) while bright */
			bool short_click = !st->lock_down ||
			    (now_ns >= st->lock_down_ns && (now_ns - st->lock_down_ns) < RW_GUARD_LOCK_SHORT_MAX_NS);
			st->lock_down = false;
			if (st->active_mask != 0u) {
				out.release_mask = st->active_mask;
				st->suppressed_mask |= st->active_mask;
				st->active_mask = 0u;
				st->last_pre_lock_release_ns = now_ns;
				st->pre_lock_releases += (uint32_t)__builtin_popcount(out.release_mask);
				out.need_drain_delay = true;
			} else if (st->last_pre_lock_release_ns != 0ULL &&
			    now_ns >= st->last_pre_lock_release_ns &&
			    (now_ns - st->last_pre_lock_release_ns) < RW_GUARD_PRE_LOCK_DRAIN_NS) {
				out.need_drain_delay = true;
			}
			if (st->lock_rearm_inhibit || !short_click || st->other_btn_mask != 0u) {
				st->lock_rearm_inhibit = false;
			} else {
				st->lock_grace_until_ns = now_ns + RW_GUARD_LOCK_GRACE_NS;
			}
		}
		return out;
	}

	if (finger >= RW_GUARD_MAX_SLOTS) {
		return out;
	}
	{
		uint32_t bit = 1u << finger;
		bool in_grace = (st->lock_grace_until_ns != 0ULL && now_ns < st->lock_grace_until_ns);

		if (type == REDWOOD_TOUCH_DOWN) {
			if (in_grace) {
				st->suppressed_mask |= bit;
				st->grace_drops++;
				out.forward_event = false;
				return out;
			}
			if (st->panel_dark) {
				bool edge_palm = rw_touch_guard_is_edge_palm(x);
				bool settling = (now_ns < st->dark_entered_ns ||
				    (now_ns - st->dark_entered_ns) < RW_GUARD_DARK_SETTLE_NS);
				if (st->suppressed_mask != 0u || settling || edge_palm) {
					st->suppressed_mask |= bit;
					if (edge_palm) {
						st->palm_drops++;
					} else {
						st->dark_drops++;
					}
					out.forward_event = false;
					return out;
				}
				/* Intentional center tap-to-wake (>500 ms dark, no palm): forward DOWN
				 * and track in waking_mask so matching UP also clears libredwood26 waking. */
				st->waking_mask |= bit;
				out.forward_event = true;
				return out;
			}
			st->suppressed_mask &= ~bit;
			st->waking_mask &= ~bit;
			st->active_mask |= bit;
			st->last_x[finger] = x > 65535u ? 65535u : x;
			st->last_y[finger] = y > 65535u ? 65535u : y;
			out.forward_event = true;
			return out;
		}
		if (type == REDWOOD_TOUCH_MOVE) {
			if (st->panel_dark) {
				st->dark_drops++;
				out.forward_event = false;
				return out;
			}
			if (in_grace) {
				st->grace_drops++;
				out.forward_event = false;
				return out;
			}
			if ((st->suppressed_mask & bit) != 0u || (st->waking_mask & bit) != 0u) {
				st->dark_drops++;
				out.forward_event = false;
				return out;
			}
			if ((st->active_mask & bit) == 0u) {
				st->orphan_drops++;
				out.forward_event = false;
				return out;
			}
			st->last_x[finger] = x > 65535u ? 65535u : x;
			st->last_y[finger] = y > 65535u ? 65535u : y;
			out.forward_event = true;
			return out;
		}
		if (type == REDWOOD_TOUCH_UP) {
			if ((st->waking_mask & bit) != 0u) {
				st->waking_mask &= ~bit;
				out.forward_event = true;
				return out;
			}
			if ((st->suppressed_mask & bit) != 0u) {
				st->suppressed_mask &= ~bit;
				out.forward_event = false;
				return out;
			}
			if ((st->active_mask & bit) == 0u) {
				st->orphan_drops++;
				out.forward_event = false;
				return out;
			}
			st->active_mask &= ~bit;
			out.forward_event = true;
			return out;
		}
	}
	return out;
}
/* ---- End pure Wave-70 pre-lock & dark-screen touch guard ---- */

/* ---- Pure Wave-5 redwood_tl line-termination guard (host-testable, FP_ARITH=0) ---- */
static inline void
redwood_tl_finish_line(char *line, size_t cap, int ret, bool want_nl)
{
	if (line == NULL || cap < 2u) {
		return;
	}
	line[cap - 1u] = '\0';
	if (want_nl && ret >= (int)cap) {
		line[cap - 2u] = '\n';
	}
}
/* ---- End pure Wave-5 redwood_tl line-termination guard ---- */

/*
 * A "tl:" line, for the kernel's drivers: into the loader's log as it is written -- the kernel's own
 * log keeps only the last of a run, and a live look at the loader's (XL_FOLLOW) then misses nothing.
 */
void redwood_tl(const char *format, ...) __printflike(1, 2);

void
redwood_tl(const char *format, ...)
{
	char line[384];
	va_list list;
	int ret;
	bool want_nl = false;

	va_start(list, format);
	ret = vsnprintf(line, sizeof(line), format, list);
	va_end(list);
	if (ret >= (int)sizeof(line) && format != NULL) {
		size_t flen = strlen(format);
		want_nl = (flen > 0u && format[flen - 1u] == '\n');
	}
	redwood_tl_finish_line(line, sizeof(line), ret, want_nl);
	loader_log_line(line);
}

static bool
latency_lines(void)
{
	if (touch_lat == 2) {
		uint32_t on = 0;

		touch_lat = PE_parse_boot_argn("touch_lat", &on, sizeof(on)) && on != 0;
	}
	return touch_lat != 0;
}

static bool
touch_lock_guard_enabled(void)
{
	uint32_t cur = __atomic_load_n(&touch_lock_guard, __ATOMIC_RELAXED);

	if (cur == 2u) {
		uint32_t val = 1u;

		if (PE_parse_boot_argn("touch_lock_guard", &val, sizeof(val))) {
			cur = (val != 0u) ? 1u : 0u;
		} else {
			cur = 1u;
		}
		__atomic_store_n(&touch_lock_guard, cur, __ATOMIC_RELAXED);
	}
	return cur != 0u;
}

static LCK_GRP_DECLARE(touch_lck_grp, "redwood-touch");
static LCK_MTX_DECLARE(touch_lock, &touch_lck_grp);
static struct redwood_touch touch_queue[TOUCH_QUEUE];
static uint32_t touch_head, touch_tail;        /* read from head, add at tail */
static struct rw_touch_guard_state rw_guard;

/*
 * The way out when nothing else is at hand: five fingers held on the screen for a second and a
 * half end the run -- control goes back to the loader, as when loader_return_after expires.
 * Only a driver's fingers count, not samples a program writes to the device.
 */
#define EXIT_FINGERS    5
#define EXIT_HOLD_MS    1500

extern void loader_return_graceful(void);

static thread_call_t exit_call;
static uint32_t fingers_down;           /* one bit for each finger a driver says is down */

static void
exit_hold_elapsed(__unused thread_call_param_t p0, __unused thread_call_param_t p1)
{
	printf("\n--- %d fingers held on the screen for %d ms: back to the loader ---\n", EXIT_FINGERS, EXIT_HOLD_MS);
	loader_return_graceful();
}

/* With touch_lock held. */
static void
count_fingers(uint32_t type, uint32_t finger)
{
	int before = __builtin_popcount(fingers_down), now;
	uint64_t deadline;

	if (finger >= 32 || exit_call == NULL || (type != REDWOOD_TOUCH_DOWN && type != REDWOOD_TOUCH_UP)) {
		return;
	}
	if (type == REDWOOD_TOUCH_DOWN) {
		fingers_down |= 1u << finger;
	} else {
		fingers_down &= ~(1u << finger);
	}
	now = __builtin_popcount(fingers_down);
	if (now >= EXIT_FINGERS && before < EXIT_FINGERS) {
		clock_interval_to_deadline(EXIT_HOLD_MS, NSEC_PER_MSEC, &deadline);
		thread_call_enter_delayed(exit_call, deadline);
	} else if (now < EXIT_FINGERS && before >= EXIT_FINGERS) {
		thread_call_cancel(exit_call);
	}
}

/* With touch_lock held. */
static void
touch_enqueue_locked(uint32_t type, uint32_t finger, uint32_t x, uint32_t y,
    uint64_t now, bool from_driver)
{
	struct redwood_touch *t;

	if (touch_tail - touch_head == TOUCH_QUEUE) {
		touch_head++;                   /* nobody reads: drop the oldest */
	}
	t = &touch_queue[touch_tail++ % TOUCH_QUEUE];
	t->time = now;
	if (latency_lines()) {
		uint64_t ns;

		absolutetime_to_nanoseconds(t->time, &ns);
		redwood_tl("tl: p %u %u %u %u at %llu\n", type, finger, x, y, ns / 1000);
	}
	t->type = type;
	t->finger = finger;
	t->x = x > 65535 ? 65535 : x;
	t->y = y > 65535 ? 65535 : y;
	if (from_driver) {
		count_fingers(type, finger);
	}
}

static bool
touch_post(uint32_t type, uint32_t finger, uint32_t x, uint32_t y, bool from_driver)
{
	uint64_t now = mach_absolute_time();
	uint64_t now_ns = 0ULL;
	struct rw_touch_guard_out out;
	bool woke_early = false;

	absolutetime_to_nanoseconds(now, &now_ns);
	lck_mtx_lock(&touch_lock);
	out = rw_touch_guard_step(&rw_guard, touch_lock_guard_enabled(), type, finger, x, y, now_ns);
	if (out.release_mask != 0u) {
		for (uint32_t f = 0u; f < RW_GUARD_MAX_SLOTS; f++) {
			if ((out.release_mask & (1u << f)) != 0u) {
				touch_enqueue_locked(REDWOOD_TOUCH_UP, f, rw_guard.last_x[f],
				    rw_guard.last_y[f], now, true);
			}
		}
		if (out.need_drain_delay) {
			lck_mtx_unlock(&touch_lock);
			wakeup(&touch_queue);
			woke_early = true;
			delay_for_interval(RW_GUARD_PRE_LOCK_DRAIN_MS, NSEC_PER_MSEC);
			now = mach_absolute_time();
			lck_mtx_lock(&touch_lock);
		}
	} else if (out.need_drain_delay) {
		lck_mtx_unlock(&touch_lock);
		delay_for_interval(RW_GUARD_PRE_LOCK_DRAIN_MS, NSEC_PER_MSEC);
		now = mach_absolute_time();
		lck_mtx_lock(&touch_lock);
	}
	if (out.forward_event) {
		touch_enqueue_locked(type, finger, x, y, now, from_driver);
	}
	lck_mtx_unlock(&touch_lock);
	if (out.forward_event || (out.release_mask != 0u && !woke_early)) {
		wakeup(&touch_queue);
	}
	return out.forward_event;
}

void
redwood_input_set_panel_dark(bool dark)
{
	uint64_t now = mach_absolute_time();
	uint64_t now_ns = 0ULL;
	uint32_t rel = 0u;

	absolutetime_to_nanoseconds(now, &now_ns);
	lck_mtx_lock(&touch_lock);
	rel = rw_touch_guard_on_panel_dark(&rw_guard, touch_lock_guard_enabled(), dark, now_ns);
	if (rel != 0u) {
		for (uint32_t f = 0u; f < RW_GUARD_MAX_SLOTS; f++) {
			if ((rel & (1u << f)) != 0u) {
				touch_enqueue_locked(REDWOOD_TOUCH_UP, f, rw_guard.last_x[f],
				    rw_guard.last_y[f], now, true);
			}
		}
	}
	lck_mtx_unlock(&touch_lock);
	if (rel != 0u) {
		wakeup(&touch_queue);
	}
}

static int
sysctl_nx789j_touch_guard(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2,
    struct sysctl_req *req)
{
	char buf[224];
	struct rw_touch_guard_state snap;
	bool en = touch_lock_guard_enabled();
	int len;

	lck_mtx_lock(&touch_lock);
	snap = rw_guard;
	lck_mtx_unlock(&touch_lock);

	len = snprintf(buf, sizeof(buf),
	    "en=%u dark=%u active=%#x supp=%#x wake=%#x pre_lock_rel=%u dark_rel=%u grace_drop=%u dark_drop=%u palm_drop=%u orphan_drop=%u",
	    en ? 1u : 0u, snap.panel_dark ? 1u : 0u,
	    snap.active_mask, snap.suppressed_mask, snap.waking_mask,
	    snap.pre_lock_releases, snap.dark_releases,
	    snap.grace_drops, snap.dark_drops, snap.palm_drops, snap.orphan_drops);
	if (len < 0) {
		return EINVAL;
	}
	if ((size_t)len >= sizeof(buf)) {
		len = (int)sizeof(buf) - 1;
	}
	return SYSCTL_OUT(req, buf, (size_t)len + 1u);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_touch_guard,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_touch_guard, "A",
    "NX789J Wave-70 pre-lock & dark-screen touch guard telemetry");

/* when a finger last touched the screen, in absolute time: the dada governor boosts the clocks for a while after (hakios_dada_cpu.c) */
uint64_t redwood_touch_last;
extern void hakios_dada_cpu_touch_hint(void) __attribute__((weak));

static inline void
redwood_touch_notify_governor(uint32_t type)
{
	if (hakios_dada_cpu_touch_hint != NULL &&
	    (type == REDWOOD_TOUCH_DOWN || type == REDWOOD_TOUCH_MOVE || type == REDWOOD_BUTTON_DOWN)) {
		hakios_dada_cpu_touch_hint();
	}
}

void
redwood_touch_post(uint32_t type, uint32_t finger, uint32_t x, uint32_t y)
{
	if (touch_post(type, finger, x, y, true)) {
		redwood_touch_last = mach_absolute_time();
		redwood_touch_notify_governor(type);
	}
}

void
redwood_touch_post_stationary(uint32_t finger, uint32_t x, uint32_t y)
{
	/*
	 * Stationary-hold HID keepalive: enqueues a MOVE sample so backboardd/UIKit
	 * keeps 120 Hz frame pacing alive while a finger is held still, without
	 * renewing redwood_touch_last or triggering CPU/GPU touch boost windows.
	 */
	touch_post(REDWOOD_TOUCH_MOVE, finger, x, y, false);
}

static int
touch_open(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	return 0;
}

static int
touch_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused struct proc *p)
{
	return 0;
}

static int
touch_read(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	struct redwood_touch t;
	int error = 0, moved = 0;

	lck_mtx_lock(&touch_lock);
	while (touch_head == touch_tail) {
		error = msleep(&touch_queue, &touch_lock, PZERO | PCATCH, "redwood-touch", NULL);
		if (error) {
			lck_mtx_unlock(&touch_lock);
			return error;
		}
	}
	while (touch_head != touch_tail && uio_resid(uio) >= (user_ssize_t)sizeof(t)) {
		t = touch_queue[touch_head++ % TOUCH_QUEUE];
		lck_mtx_unlock(&touch_lock);
		error = uiomove((caddr_t)&t, sizeof(t), uio);
		lck_mtx_lock(&touch_lock);
		if (error) {
			break;
		}
		moved++;
	}
	lck_mtx_unlock(&touch_lock);
	return moved ? 0 : error;
}

static int
touch_write(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	struct redwood_touch t;
	int error = 0;

	while (uio_resid(uio) >= (user_ssize_t)sizeof(t)) {
		error = uiomove((caddr_t)&t, sizeof(t), uio);
		if (error) {
			break;
		}
		if (t.type < REDWOOD_TOUCH_DOWN || t.type > REDWOOD_BUTTON_UP) {
			return EINVAL;
		}
		if (touch_post(t.type, t.finger, t.x, t.y, false)) {
			redwood_touch_last = mach_absolute_time();
			redwood_touch_notify_governor(t.type);
		}
	}
	return error;
}

static const struct cdevsw touch_cdevsw = {
	.d_open = touch_open, .d_close = touch_close, .d_read = touch_read, .d_write = touch_write,
	.d_ioctl = eno_ioctl, .d_stop = eno_stop, .d_reset = eno_reset, .d_select = eno_select,
	.d_mmap = eno_mmap, .d_strategy = eno_strat, .d_type = 0
};

static int
sysctl_hakios_reboot SYSCTL_HANDLER_ARGS
{
	#pragma unused(oidp, arg1, arg2)
	int val = 0;
	int error = sysctl_handle_int(oidp, &val, 0, req);

	if (error == 0 && req->newptr != USER_ADDR_NULL && val != 0 && exit_call != NULL) {
		uint64_t deadline;

		clock_interval_to_deadline(150, NSEC_PER_MSEC, &deadline);
		thread_call_enter_delayed(exit_call, deadline);
	}
	return error;
}

SYSCTL_PROC(_kern, OID_AUTO, hakios_reboot, CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_hakios_reboot, "I", "Trigger graceful return to Android bootloader");

void
redwood_input_init(void)
{
	int major = cdevsw_add(-1, &touch_cdevsw);

	if (major < 0 || devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "redwood-touch") == NULL) {
		printf("redwood-touch: cannot create the device\n");
	}
	exit_call = thread_call_allocate(exit_hold_elapsed, NULL);
	redwood_ufs_init();
	redwood_cpufreq_init();
	redwood_virtio_input_init();
	redwood_goodix_init();
	hakios_dada_touch_init();
	hakios_nx789j_touch_init();
	{
		extern void hakios_dada_gauge_init(void);

		hakios_dada_gauge_init();      /* boot-arg dadagauge=1: the fuel gauge (hakios_dada_gauge.c) */
	}
	{
		extern void hakios_dada_amp_init(void);

		hakios_dada_amp_init();        /* boot-arg dadaamp=1: the speakers' amplifiers (hakios_dada_amp.c) */
	}
	{
		extern void hakios_dada_audio_init(void);

		hakios_dada_audio_init();      /* boot-arg dadaaudio=N: the sound's path (hakios_dada_audio.c) */
		extern void hakios_dada_camera_init(void);

		hakios_dada_camera_init();     /* boot-arg dadacam=N: the cameras (hakios_dada_camera.c) */
		extern void hakios_dada_wifi_init(void);

		hakios_dada_wifi_init();       /* boot-arg dadawifi=N: the Wi-Fi's PCIe link (hakios_dada_wifi.c) */
		extern void hakios_dada_cpu_init(void);

		hakios_dada_cpu_init();        /* boot-arg dadacpu=N: the CPU clocks through SCMI (hakios_dada_cpu.c) */
		extern void hakios_prof_start(void);

		hakios_prof_start();           /* boot-arg dadaprof=NAME: a sampling profiler (osfmk/arm64/hakios_prof.c) */
	}
	hakios_dada_gpu_init();
	redwood_buttons_init();
	redwood_battery_init();
	redwood_net_init();
	redwood_adreno_init();
	redwood_wifi_init();
	redwood_adsp_init();
	{
		extern void hakios_ipa_boot_init(void);
		extern void hakios_nx789j_modem_init(void);

		hakios_ipa_boot_init();        /* boot-arg bb_ipa=1: SM8750 IPA v5.5 pdp_ip0..3 early attach (default 0: no-op) */
		hakios_nx789j_modem_init();    /* boot-arg mpss_probe=1..6 / bb=1: SM8750 MPSS & baseband bridge */
	}
	{
		extern void redwood_rtc_init(void);

		redwood_rtc_init();            /* Step 24/22/27 read-only Stage 1 hardware probe (periph_probe=0 to disable) */
	}
	redwood_rm_fan_init();                 /* Step 27B: NX789J active cooling fan (default OFF at boot, 0 hw writes) */
	{
		extern void redwood_bt_init(void);

		redwood_bt_init();             /* Step 22 QCC2072 BT Stage 2+3 (0 boot hw writes; auto post-Wi-Fi / hw.nx789j_bt_ctl) */
	}
	{
		extern void redwood_fingerprint_init(void);

		redwood_fingerprint_init();    /* Phase F1 Goodix optical UFP (/dev/redwood-fp; default OFF at boot, 0 hw writes) */
	}
	{
		extern void nx789j_iris_init(void);

		nx789j_iris_init();            /* Step 41h: SM8750 Iris VPU v3.5 (/dev/redwood-iris, lazy HW bring-up) */
	}
	{
		extern void nx789j_spectra_init(void);

		nx789j_spectra_init();         /* Route 3 Phase 1: SM8750 Spectra Titan 980 dual-ICP (/dev/redwood-spectra, lazy) */
	}
	{
		extern void hakios_fairplay_init(void);

		hakios_fairplay_init();        /* Wave 43: In-kernel apple_protect_pager FairPlay crypter (/dev/hakios_fp) */
	}
	{
		extern void hakios_dada_fb_dev_init(void);

		hakios_dada_fb_dev_init();     /* Read-only /dev/redwood-fb live scanout capture device */
	}
}
