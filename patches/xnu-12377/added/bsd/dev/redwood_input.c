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

extern void loader_log_line(const char *line);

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

static LCK_GRP_DECLARE(touch_lck_grp, "redwood-touch");
static LCK_MTX_DECLARE(touch_lock, &touch_lck_grp);
static struct redwood_touch touch_queue[TOUCH_QUEUE];
static uint32_t touch_head, touch_tail;        /* read from head, add at tail */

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

static void
touch_post(uint32_t type, uint32_t finger, uint32_t x, uint32_t y, bool from_driver)
{
	struct redwood_touch *t;

	lck_mtx_lock(&touch_lock);
	if (touch_tail - touch_head == TOUCH_QUEUE) {
		touch_head++;                   /* nobody reads: drop the oldest */
	}
	t = &touch_queue[touch_tail++ % TOUCH_QUEUE];
	t->time = mach_absolute_time();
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
	lck_mtx_unlock(&touch_lock);
	wakeup(&touch_queue);
}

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
	redwood_touch_last = mach_absolute_time();
	redwood_touch_notify_governor(type);
	touch_post(type, finger, x, y, true);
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
		redwood_touch_last = mach_absolute_time();
		redwood_touch_notify_governor(t.type);
		touch_post(t.type, t.finger, t.x, t.y, false);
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
