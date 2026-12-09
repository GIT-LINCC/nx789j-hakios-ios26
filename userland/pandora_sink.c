/*
 * pandora_sink: runs in place of a disabled launchd daemon (upstream data-a-live 5fc9d2f).
 *
 * Adapted cleanly for trial-48 / trial-116:
 *   - Supports either a single-job LaunchDaemon plist path passed in argv[1]
 *     (e.g. /redwood/LaunchDaemons/com.redwood.xpc-sink.plist) or upstream's
 *     /System/Library/xpc/launchd.plist lookup by XPC_SERVICE_NAME / argv[0].
 *   - Checks in every Mach service listed in the job's MachServices dict via
 *     bootstrap_check_in(), adds them to a port set, and drains requests:
 *       * MIG requests (0 < msgh_id < 0x10000000) carrying a reply port receive
 *         an immediate MIG_BAD_ID error reply.
 *       * Services listed in ImmediateRejectServices (trial-116, e.g. synchronous
 *         clients such as CoreMedia endpointmanager.xpc and Biome access.{system,user})
 *         are destroyed immediately (0 ms) so synchronous callers (audiomxd, Control
 *         Center volume slider, SpringBoard, backboardd) NEVER stall for 1 second.
 *         A per-service burst guard (>256 msgs in 100 ms) applies a 5 ms micro-backoff
 *         only against pathological infinite retry loops.
 *       * Other non-MIG (XPC) requests are held in a 256-slot ring for 1 second
 *         (HOLD_NS) before mach_msg_destroy(), preventing tight-loop XPC reconnect
 *         CPU storms while still returning an error to synchronous callers in ~1s.
 *   - Installs SIGTERM/SIGINT handler (no SA_RESTART) for instant clean shutdown.
 *   - Logs check-in summary and first 24 messages to both os_log and /dev/console.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mig_errors.h>
#include <mach/ndr.h>
#include <os/log.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* libSystem (libxpc) exports it; iOS SDK does not ship servers/bootstrap.h. */
extern kern_return_t bootstrap_check_in(mach_port_t bp, const char *service_name, mach_port_t *sp);

#define LAUNCHD_PLIST "/System/Library/xpc/launchd.plist"
#define MAX_SERVICES 128

static os_log_t sink_log;
static int console_fd = -1;
static char job[128] = "?";
static volatile sig_atomic_t g_stop = 0;

static void
on_term_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void
sink_console_log(const char *fmt, ...)
{
	if (console_fd < 0) {
		console_fd = open("/dev/console", O_WRONLY | O_NOCTTY | O_CLOEXEC);
		if (console_fd < 0) {
			return;
		}
	}
	char buf[512];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n > 0) {
		size_t len = (size_t)n < sizeof(buf) ? (size_t)n : sizeof(buf) - 1;
		(void)write(console_fd, buf, len);
	}
}

#define HOLD_NS                 (1000ull * 1000 * 1000)       /* 1 s base hold (sync XPC unblocks in 1 s) */
#define SLOW_HOLD_RESET_NS      (30000ull * 1000 * 1000)      /* 30 s quiet resets adaptive hold back to 1 s */
#define SLOW_HOLD_MID_NS        (3000ull * 1000 * 1000)       /* 3 s escalation after >= 3 reconnect hits */
#define SLOW_HOLD_MAX_NS        (10000ull * 1000 * 1000)      /* 10 s cap after >= 6 hits (0.1 Hz max) */
#define SLOW_HOLD_MID_HITS      3u
#define SLOW_HOLD_MAX_HITS      6u
#define BURST_WINDOW_NS         (500ull * 1000 * 1000)
#define BURST_LIMIT             8u
#define BURST_BACKOFF_MIN       (50ull * 1000 * 1000)
#define BURST_BACKOFF_MID       (200ull * 1000 * 1000)
#define BURST_BACKOFF_MAX       (500ull * 1000 * 1000)
#define HOLD_MAX                256

/* PANDORA_SINK_HOLD_PURE_START */
struct pandora_hold_state {
	uint64_t win_start_ns;
	uint64_t last_hit_ns;
	uint32_t hits;
};

/*
 * Adaptive bounded hold duration for non-immediate XPC services (e.g. com.apple.StatusKit.*):
 *   - Hits 1..2 (or after >= 30 s quiet): 1 s base hold so one-shot synchronous XPC callers
 *     (e.g. StatusKit synchronousRemoteDaemonWithErrorHandler:) return cleanly in <= 1 s.
 *   - Hits 3..5: escalates to 3 s; Hits >= 6: caps at 10 s (0.1 Hz steady-state ceiling),
 *     eliminating main-thread invalidation-reconnect loops (e.g. MobileSMS CKCoreChatController)
 *     without deadlocking synchronous callers or spawning StatusKitAgent/CloudKit.
 */
static inline uint64_t
pandora_sink_next_hold_ns(struct pandora_hold_state *st, uint64_t now_ns)
{
	if (!st) {
		return HOLD_NS;
	}
	if (st->last_hit_ns == 0 || now_ns < st->last_hit_ns ||
	    (now_ns - st->last_hit_ns) >= SLOW_HOLD_RESET_NS) {
		st->win_start_ns = now_ns;
		st->last_hit_ns = now_ns;
		st->hits = 1u;
		return HOLD_NS;
	}
	st->last_hit_ns = now_ns;
	if (st->hits < UINT32_MAX) {
		st->hits++;
	}
	if (st->hits >= SLOW_HOLD_MAX_HITS) {
		return SLOW_HOLD_MAX_NS;
	}
	if (st->hits >= SLOW_HOLD_MID_HITS) {
		return SLOW_HOLD_MID_NS;
	}
	return HOLD_NS;
}
/* PANDORA_SINK_HOLD_PURE_END */

/* PANDORA_SINK_W22_PURE_START */
#define PANDORA_LARGE_MSG_MAX_W22       (4u * 1024u * 1024u)  /* 4 MiB OOM cap on MACH_RCV_TOO_LARGE */
#define PANDORA_LARGE_MSG_TIMEOUT_MS_W22 50u                  /* bounded drain timeout prevents hang */
#define PANDORA_WAIT_MS_CAP_W22         60000u                /* cap mach_msg timeout at 60 s */

static inline uint64_t
pandora_sink_deadline_add_w22(uint64_t now_ns, uint64_t duration_ns)
{
	if (now_ns > UINT64_MAX - duration_ns) {
		return UINT64_MAX;
	}
	return now_ns + duration_ns;
}

/*
 * Bounded wait timeout in milliseconds for held-message expiration (returns 0 when no message is held,
 * meaning caller should use MACH_MSG_TIMEOUT_NONE without MACH_RCV_TIMEOUT).
 */
static inline uint32_t
pandora_sink_timeout_ms_w22(bool has_held, uint64_t next_deadline_ns, uint64_t now_ns)
{
	if (!has_held) {
		return 0u;
	}
	if (next_deadline_ns <= now_ns) {
		return 1u;
	}
	uint64_t delta_ms = (next_deadline_ns - now_ns) / 1000000ull + 1ull;
	if (delta_ms > (uint64_t)PANDORA_WAIT_MS_CAP_W22) {
		return PANDORA_WAIT_MS_CAP_W22;
	}
	return (uint32_t)delta_ms;
}

/*
 * Clock-rollback-safe, saturation-safe immediate-reject burst guard (Wave 22):
 * preserves exact 8 / 16 / 32 burst thresholds -> 50 / 200 / 500 ms micro-backoff.
 */
static inline uint64_t
pandora_sink_imm_backoff_ns_w22(uint64_t *win_start_ns, uint32_t *burst_cnt, uint64_t now_ns)
{
	if (!win_start_ns || !burst_cnt) {
		return 0ull;
	}
	if (*win_start_ns == 0ull || now_ns < *win_start_ns ||
	    (now_ns - *win_start_ns) >= BURST_WINDOW_NS) {
		*win_start_ns = now_ns;
		*burst_cnt = 1u;
		return 0ull;
	}
	if (*burst_cnt < UINT32_MAX) {
		(*burst_cnt)++;
	}
	if (*burst_cnt > BURST_LIMIT * 4u) {
		return BURST_BACKOFF_MAX;
	}
	if (*burst_cnt > BURST_LIMIT * 2u) {
		return BURST_BACKOFF_MID;
	}
	if (*burst_cnt > BURST_LIMIT) {
		return BURST_BACKOFF_MIN;
	}
	return 0ull;
}

/*
 * Validate allocation size for MACH_RCV_TOO_LARGE drain: guards against uint32 wrap and >4 MiB OOM.
 * Returns 0 when oversized/invalid so caller safely backs off instead of triggering Jetsam or spin.
 */
static inline uint32_t
pandora_sink_large_alloc_size_w22(uint32_t msgh_size, uint32_t trailer_size)
{
	if (msgh_size == 0u || msgh_size > PANDORA_LARGE_MSG_MAX_W22) {
		return 0u;
	}
	if (trailer_size > PANDORA_LARGE_MSG_MAX_W22 - msgh_size) {
		return 0u;
	}
	return msgh_size + trailer_size;
}
/* PANDORA_SINK_W22_PURE_END */

/* PANDORA_SINK_W24_PURE_START */
#define PANDORA_LOG_SLOTS_W24           32u
#define PANDORA_LOG_CONSOLE_BUDGET_W24  32u
#define PANDORA_LOG_OSLOG_BUDGET_W24    128u
#define PANDORA_LOG_SUMMARY_NS_W24      (60ull * 1000ull * 1000ull * 1000ull)

#define PANDORA_ACT_MIG_ERR_W24         1u
#define PANDORA_ACT_IMM_DROP_W24        2u
#define PANDORA_ACT_BURST_W24           3u
#define PANDORA_ACT_ADAPT_HOLD_W24      4u
#define PANDORA_ACT_HOLD_1S_W24         5u

struct pandora_log_slot_w24 {
	int32_t  svc_idx;
	int32_t  msgh_id;
	uint8_t  action;
	uint8_t  used;
	uint16_t pad;
	uint64_t total_count;
	uint64_t suppressed;
	uint64_t last_emit_ns;
};

struct pandora_log_tracker_w24 {
	struct pandora_log_slot_w24 slots[PANDORA_LOG_SLOTS_W24];
	uint64_t total_messages;
	uint64_t overflow_messages;
	uint32_t oslog_emitted;
	uint32_t console_emitted;
};

struct pandora_log_decision_w24 {
	bool     emit_oslog;
	bool     emit_console;
	bool     is_summary;
	uint64_t key_total;
	uint64_t key_suppressed;
};

static inline bool
pandora_sink_is_milestone_w24(uint64_t count)
{
	if (count == 64ull || count == 256ull || count == 1024ull) {
		return true;
	}
	return (count >= 4096ull) && ((count % 4096ull) == 0ull);
}

/*
 * Wave-24 bounded per-(service, msgh_id, action) log coalescer (message-driven, ZERO timers):
 *   - Always preserves exact message counters (never drops accounting).
 *   - First occurrence of each unique (svc_idx, msgh_id, action) emits 1 concise line immediately.
 *   - Duplicate spam is coalesced silently until a geometric count milestone (64/256/1024/4096...)
 *     or >=60 s elapsed upon arrival of a new message, bounded by global console/os_log budgets.
 */
static inline void
pandora_sink_log_record_w24(struct pandora_log_tracker_w24 *tr, int32_t svc_idx, int32_t msgh_id,
    uint8_t action, uint64_t now_ns, struct pandora_log_decision_w24 *out)
{
	if (out == NULL) {
		return;
	}
	out->emit_oslog = false;
	out->emit_console = false;
	out->is_summary = false;
	out->key_total = 0ull;
	out->key_suppressed = 0ull;
	if (tr == NULL) {
		return;
	}
	if (tr->total_messages < UINT64_MAX) {
		tr->total_messages++;
	}

	struct pandora_log_slot_w24 *slot = NULL;
	for (uint32_t i = 0u; i < PANDORA_LOG_SLOTS_W24; i++) {
		if (tr->slots[i].used &&
		    tr->slots[i].svc_idx == svc_idx &&
		    tr->slots[i].msgh_id == msgh_id &&
		    tr->slots[i].action == action) {
			slot = &tr->slots[i];
			break;
		}
		if (!tr->slots[i].used && slot == NULL) {
			slot = &tr->slots[i];
		}
	}
	if (slot == NULL) {
		if (tr->overflow_messages < UINT64_MAX) {
			tr->overflow_messages++;
		}
		return;
	}
	if (!slot->used) {
		slot->svc_idx = svc_idx;
		slot->msgh_id = msgh_id;
		slot->action = action;
		slot->used = 1u;
		slot->pad = 0u;
		slot->total_count = 1ull;
		slot->suppressed = 0ull;
		slot->last_emit_ns = now_ns;
		out->key_total = 1ull;
		out->key_suppressed = 0ull;
		out->is_summary = false;
		if (tr->oslog_emitted < PANDORA_LOG_OSLOG_BUDGET_W24) {
			tr->oslog_emitted++;
			out->emit_oslog = true;
		}
		if (tr->console_emitted < PANDORA_LOG_CONSOLE_BUDGET_W24) {
			tr->console_emitted++;
			out->emit_console = true;
		}
		return;
	}

	if (slot->total_count < UINT64_MAX) {
		slot->total_count++;
	}
	if (slot->suppressed < UINT64_MAX) {
		slot->suppressed++;
	}
	bool time_due = (now_ns >= slot->last_emit_ns) &&
	    ((now_ns - slot->last_emit_ns) >= PANDORA_LOG_SUMMARY_NS_W24);
	bool count_due = pandora_sink_is_milestone_w24(slot->total_count);
	out->key_total = slot->total_count;
	out->key_suppressed = slot->suppressed;
	if (!time_due && !count_due) {
		return;
	}
	if (tr->oslog_emitted < PANDORA_LOG_OSLOG_BUDGET_W24) {
		tr->oslog_emitted++;
		out->emit_oslog = true;
	}
	if (tr->console_emitted < PANDORA_LOG_CONSOLE_BUDGET_W24) {
		tr->console_emitted++;
		out->emit_console = true;
	}
	if (out->emit_oslog || out->emit_console) {
		out->is_summary = true;
		slot->suppressed = 0ull;
		slot->last_emit_ns = now_ns;
	}
}
/* PANDORA_SINK_W24_PURE_END */

/* PANDORA_SINK_W34_PURE_START */
static inline uint32_t
pandora_sink_plan_capacity_w34(uint32_t requested, uint32_t max_cap, uint32_t *truncated_out)
{
	if (requested > max_cap) {
		if (truncated_out != NULL) {
			*truncated_out = requested - max_cap;
		}
		return max_cap;
	}
	if (truncated_out != NULL) {
		*truncated_out = 0u;
	}
	return requested;
}
/* PANDORA_SINK_W34_PURE_END */

static mach_msg_header_t *held[HOLD_MAX];
static uint64_t held_until[HOLD_MAX];
static unsigned held_head, held_count;

static void
drop_oldest(void)
{
	mach_msg_header_t *m = held[held_head];
	held[held_head] = NULL;
	held_head = (held_head + 1) % HOLD_MAX;
	held_count--;
	if (m) {
		mach_msg_destroy(m);
		free(m);
	}
}

static void
release_held(uint64_t now)
{
	while (held_count && now >= held_until[held_head]) {
		drop_oldest();
	}
}

static void
release_all_held(void)
{
	while (held_count) {
		drop_oldest();
	}
}

static void
hold_for(mach_msg_header_t *m, uint64_t now, uint64_t duration_ns)
{
	mach_msg_header_t *copy = malloc(m->msgh_size);
	if (copy == NULL) {
		mach_msg_destroy(m);
		return;
	}
	memcpy(copy, m, m->msgh_size);
	if (held_count == HOLD_MAX) {
		drop_oldest();
	}
	const uint64_t deadline = pandora_sink_deadline_add_w22(now, duration_ns);
	/* Insert sorted by deadline so short 5 ms burst-guard items never queue behind 1 s items. */
	unsigned pos = held_count;
	while (pos > 0) {
		unsigned prev_idx = (held_head + pos - 1) % HOLD_MAX;
		if (held_until[prev_idx] <= deadline) {
			break;
		}
		unsigned dst_idx = (held_head + pos) % HOLD_MAX;
		held[dst_idx] = held[prev_idx];
		held_until[dst_idx] = held_until[prev_idx];
		pos--;
	}
	unsigned at = (held_head + pos) % HOLD_MAX;
	held[at] = copy;
	held_until[at] = deadline;
	held_count++;
}

static bool
array_contains_cstr(CFArrayRef arr, const char *target)
{
	if (!arr || !target || CFGetTypeID(arr) != CFArrayGetTypeID()) {
		return false;
	}
	const CFIndex n = CFArrayGetCount(arr);
	for (CFIndex i = 0; i < n; i++) {
		char buf[128];
		CFTypeRef v = CFArrayGetValueAtIndex(arr, i);
		if (v && CFGetTypeID(v) == CFStringGetTypeID() &&
		    CFStringGetCString(v, buf, sizeof(buf), kCFStringEncodingUTF8) &&
		    strcmp(buf, target) == 0) {
			return true;
		}
	}
	return false;
}

static CFDictionaryRef
load_plist_at(const char *plist_path)
{
	int fd = open(plist_path, O_RDONLY | O_CLOEXEC);
	struct stat st;
	if (fd < 0 || fstat(fd, &st) != 0 || st.st_size <= 0) {
		if (fd >= 0) {
			close(fd);
		}
		return NULL;
	}
	UInt8 *bytes = malloc((size_t)st.st_size);
	ssize_t got = bytes ? read(fd, bytes, (size_t)st.st_size) : -1;
	close(fd);
	if (got != st.st_size) {
		free(bytes);
		return NULL;
	}
	CFDataRef data = CFDataCreateWithBytesNoCopy(NULL, bytes, got, kCFAllocatorMalloc);
	if (!data) {
		free(bytes);
		return NULL;
	}
	CFPropertyListRef plist = CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
	CFRelease(data);
	if (plist && CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
		CFRelease(plist);
		plist = NULL;
	}
	return (CFDictionaryRef)plist;
}

static bool
string_is(CFTypeRef value, const char *text)
{
	char buf[1024];
	return text && value && CFGetTypeID(value) == CFStringGetTypeID() &&
	       CFStringGetCString(value, buf, sizeof(buf), kCFStringEncodingUTF8) && strcmp(buf, text) == 0;
}

static CFDictionaryRef
find_job(CFDictionaryRef plist, const char *label, const char *path)
{
	/* Support standalone LaunchDaemon plist files (Label / MachServices at top level). */
	if (CFDictionaryGetValue(plist, CFSTR("MachServices")) != NULL ||
	    CFDictionaryGetValue(plist, CFSTR("Label")) != NULL) {
		return plist;
	}
	CFDictionaryRef daemons = CFDictionaryGetValue(plist, CFSTR("LaunchDaemons"));
	if (!daemons || CFGetTypeID(daemons) != CFDictionaryGetTypeID()) {
		return NULL;
	}
	const CFIndex n = CFDictionaryGetCount(daemons);
	if (n <= 0) {
		return NULL;
	}
	const void **jobs = calloc((size_t)n, sizeof(void *));
	if (!jobs) {
		return NULL;
	}
	CFDictionaryRef by_label = NULL, by_path = NULL;
	CFDictionaryGetKeysAndValues(daemons, NULL, jobs);
	for (CFIndex i = 0; i < n; i++) {
		CFDictionaryRef j = jobs[i];
		if (!j || CFGetTypeID(j) != CFDictionaryGetTypeID()) {
			continue;
		}
		if (!by_label && string_is(CFDictionaryGetValue(j, CFSTR("Label")), label)) {
			by_label = j;
		}
		CFTypeRef program = CFDictionaryGetValue(j, CFSTR("Program"));
		CFArrayRef args = CFDictionaryGetValue(j, CFSTR("ProgramArguments"));
		if (!program && args && CFGetTypeID(args) == CFArrayGetTypeID() && CFArrayGetCount(args) > 0) {
			program = CFArrayGetValueAtIndex(args, 0);
		}
		if (!by_path && string_is(program, path)) {
			by_path = j;
		}
	}
	free(jobs);
	return by_label ? by_label : by_path;
}

int
main(int argc, char **argv)
{
	{
		struct sigaction sa;
		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = on_term_signal;
		sigemptyset(&sa.sa_mask);
		sa.sa_flags = 0; /* no SA_RESTART so blocking mach_msg exits immediately on SIGTERM */
		(void)sigaction(SIGTERM, &sa, NULL);
		(void)sigaction(SIGINT, &sa, NULL);
	}
	sink_log = os_log_create("com.data-a-live.sink", "sink");
	const char *label = getenv("XPC_SERVICE_NAME");
	const char *path = argc > 0 ? argv[0] : NULL;
	const char *plist_path = (argc >= 2 && argv[1] && argv[1][0] == '/') ? argv[1] : LAUNCHD_PLIST;
	mach_port_t set = MACH_PORT_NULL;
	char names[MAX_SERVICES][128];
	mach_port_t ports[MAX_SERVICES];
	bool immediate[MAX_SERVICES];
	uint64_t burst_win_start[MAX_SERVICES];
	uint32_t burst_count[MAX_SERVICES];
	struct pandora_hold_state hold_state[MAX_SERVICES];
	unsigned count = 0;
	unsigned imm_count = 0;

	memset(immediate, 0, sizeof(immediate));
	memset(burst_win_start, 0, sizeof(burst_win_start));
	memset(burst_count, 0, sizeof(burst_count));
	memset(hold_state, 0, sizeof(hold_state));

	CFDictionaryRef plist = load_plist_at(plist_path);
	CFDictionaryRef j = plist ? find_job(plist, label, path) : NULL;
	if (j) {
		CFTypeRef l = CFDictionaryGetValue(j, CFSTR("Label"));
		if (l && CFGetTypeID(l) == CFStringGetTypeID()) {
			CFStringGetCString(l, job, sizeof(job), kCFStringEncodingUTF8);
		}
	}
	CFDictionaryRef services = j ? CFDictionaryGetValue(j, CFSTR("MachServices")) : NULL;
	CFArrayRef imm_list = j ? (CFArrayRef)CFDictionaryGetValue(j, CFSTR("ImmediateRejectServices")) : NULL;
	if (services && CFGetTypeID(services) == CFDictionaryGetTypeID() &&
	    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_PORT_SET, &set) == KERN_SUCCESS) {
		const CFIndex n = CFDictionaryGetCount(services);
		uint32_t truncated = 0u;
		const uint32_t req_cnt = (n > 0) ? ((n > (CFIndex)UINT32_MAX) ? UINT32_MAX : (uint32_t)n) : 0u;
		const uint32_t cap_cnt = pandora_sink_plan_capacity_w34(req_cnt, MAX_SERVICES, &truncated);
		if (truncated != 0u) {
			os_log_error(sink_log, "pandora-sink %{public}s: MachServices count %u exceeds MAX_SERVICES=%u (%u truncated)",
			    job, req_cnt, (unsigned)MAX_SERVICES, truncated);
			sink_console_log("pandora-sink %s: MachServices count %u exceeds MAX_SERVICES=%u (%u truncated)\n",
			    job, req_cnt, (unsigned)MAX_SERVICES, truncated);
		}
		const void **keys = n > 0 ? calloc((size_t)n, sizeof(void *)) : NULL;
		if (keys) {
			CFDictionaryGetKeysAndValues(services, keys, NULL);
			for (CFIndex i = 0; i < n && count < cap_cnt; i++) {
				char name[128];
				mach_port_t port = MACH_PORT_NULL;
				if (!keys[i] || CFGetTypeID(keys[i]) != CFStringGetTypeID() ||
				    !CFStringGetCString(keys[i], name, sizeof(name), kCFStringEncodingUTF8)) {
					continue;
				}
				kern_return_t kr = bootstrap_check_in(bootstrap_port, name, &port);
				if (kr == KERN_SUCCESS &&
				    mach_port_insert_member(mach_task_self(), port, set) == KERN_SUCCESS) {
					strlcpy(names[count], name, sizeof(names[count]));
					ports[count] = port;
					immediate[count] = array_contains_cstr(imm_list, name);
					if (immediate[count]) {
						imm_count++;
					}
					count++;
				} else {
					os_log_error(sink_log, "pandora-sink %{public}s: check-in of %{public}s -> %#x",
					    job, name, kr);
					sink_console_log("pandora-sink %s: check-in of %s -> %#x\n", job, name, kr);
				}
			}
			free(keys);
		}
	}
	if (plist) {
		CFRelease(plist);
	}
	os_log_error(sink_log, "pandora-sink: in place of %{public}s (%{public}s, label %{public}s, plist %{public}s): %u services (%u immediate-reject) checked in",
	    job, path ? path : "?", label ? label : "none", plist_path, count, imm_count);
	sink_console_log("pandora-sink: in place of %s (%s, label %s, plist %s): %u services (%u immediate-reject) checked in\n",
	    job, path ? path : "?", label ? label : "none", plist_path, count, imm_count);
	if (!count) {
		while (!g_stop) {
			pause();
		}
		if (console_fd >= 0) {
			close(console_fd);
			console_fd = -1;
		}
		return 0;
	}

	struct pandora_log_tracker_w24 log_tr;
	memset(&log_tr, 0, sizeof(log_tr));
	while (!g_stop) {
		union {
			mach_msg_header_t head;
			uint8_t bytes[16384 + MAX_TRAILER_SIZE];
		} in;
		const uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
		release_held(now);
		const uint32_t wait_ms = pandora_sink_timeout_ms_w22(held_count != 0u,
		    held_count ? held_until[held_head] : 0ull, now);
		const mach_msg_timeout_t wait = (wait_ms != 0u) ? (mach_msg_timeout_t)wait_ms : MACH_MSG_TIMEOUT_NONE;
		kern_return_t kr = mach_msg(&in.head, MACH_RCV_MSG | MACH_RCV_LARGE | (held_count ? MACH_RCV_TIMEOUT : 0),
		    0, sizeof(in), set, wait, MACH_PORT_NULL);
		if (g_stop) {
			if (kr == KERN_SUCCESS) {
				mach_msg_destroy(&in.head);
			}
			break;
		}
		if (kr == MACH_RCV_TIMED_OUT || kr == MACH_RCV_INTERRUPTED) {
			continue;
		}
		if (kr == MACH_RCV_TOO_LARGE) {
			const uint32_t size = pandora_sink_large_alloc_size_w22(in.head.msgh_size, MAX_TRAILER_SIZE);
			mach_msg_header_t *big = size != 0u ? malloc(size) : NULL;
			if (big != NULL) {
				kern_return_t lkr = mach_msg(big, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, size, set,
				    PANDORA_LARGE_MSG_TIMEOUT_MS_W22, MACH_PORT_NULL);
				if (lkr == KERN_SUCCESS) {
					mach_msg_destroy(big);
				}
				free(big);
			} else if (!g_stop) {
				/* Bounded sleep prevents 100% CPU tight-spin on oversized/OOM Mach message. */
				(void)usleep(PANDORA_LARGE_MSG_TIMEOUT_MS_W22 * 1000u);
			}
			continue;
		}
		if (kr != KERN_SUCCESS) {
			continue;
		}
		const char *service = "?";
		int svc_idx = -1;
		for (unsigned i = 0; i < count; i++) {
			if (ports[i] == in.head.msgh_local_port) {
				service = names[i];
				svc_idx = (int)i;
				break;
			}
		}
		const mach_msg_bits_t reply_type = MACH_MSGH_BITS_REMOTE(in.head.msgh_bits);
		const mach_port_t reply = in.head.msgh_remote_port;
		const bool mig = in.head.msgh_id > 0 && in.head.msgh_id < 0x10000000;
		const bool is_imm = (svc_idx >= 0) && immediate[svc_idx];
		const uint64_t msg_now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
		uint64_t imm_backoff_ns = 0;
		uint64_t slow_hold_ns = HOLD_NS;
		if (!mig && is_imm) {
			imm_backoff_ns = pandora_sink_imm_backoff_ns_w22(&burst_win_start[svc_idx],
			    &burst_count[svc_idx], msg_now);
		} else if (!mig && svc_idx >= 0) {
			slow_hold_ns = pandora_sink_next_hold_ns(&hold_state[svc_idx], msg_now);
		}
		{
			const uint8_t act_code = (mig && reply) ? PANDORA_ACT_MIG_ERR_W24 :
			    (is_imm ? (imm_backoff_ns ? PANDORA_ACT_BURST_W24 : PANDORA_ACT_IMM_DROP_W24) :
			    (slow_hold_ns > HOLD_NS ? PANDORA_ACT_ADAPT_HOLD_W24 : PANDORA_ACT_HOLD_1S_W24));
			const char *action = (mig && reply) ? "MIG error reply" :
			    (is_imm ? (imm_backoff_ns ? "burst-throttled" : "dropped immediately") :
			    (slow_hold_ns > HOLD_NS ? "dropped after adaptive hold" : "dropped after 1 s"));
			struct pandora_log_decision_w24 dec;
			pandora_sink_log_record_w24(&log_tr, (int32_t)svc_idx, (int32_t)in.head.msgh_id,
			    act_code, msg_now, &dec);
			if (dec.emit_oslog) {
				if (dec.is_summary) {
					os_log_error(sink_log,
					    "pandora-sink %{public}s: message %d on %{public}s, %{public}s (total=%llu, +%llu coalesced)",
					    job, in.head.msgh_id, service, action,
					    (unsigned long long)dec.key_total, (unsigned long long)dec.key_suppressed);
				} else {
					os_log_error(sink_log, "pandora-sink %{public}s: message %d on %{public}s, %{public}s",
					    job, in.head.msgh_id, service, action);
				}
			}
			if (dec.emit_console) {
				if (dec.is_summary) {
					sink_console_log(
					    "pandora-sink %s: message %d on %s, %s (total=%llu, +%llu coalesced)\n",
					    job, in.head.msgh_id, service, action,
					    (unsigned long long)dec.key_total, (unsigned long long)dec.key_suppressed);
				} else {
					sink_console_log("pandora-sink %s: message %d on %s, %s\n",
					    job, in.head.msgh_id, service, action);
				}
			}
		}
		if (!mig) {
			if (is_imm && imm_backoff_ns == 0) {
				mach_msg_destroy(&in.head);
			} else if (is_imm) {
				hold_for(&in.head, msg_now, imm_backoff_ns);
			} else {
				hold_for(&in.head, msg_now, slow_hold_ns);
			}
			continue;
		}
		if (mig && reply != MACH_PORT_NULL && reply_type != 0) {
			mig_reply_error_t out;
			memset(&out, 0, sizeof(out));
			out.Head.msgh_bits = MACH_MSGH_BITS(reply_type, 0);
			out.Head.msgh_size = sizeof(out);
			out.Head.msgh_remote_port = reply;
			out.Head.msgh_id = in.head.msgh_id + 100;
			out.NDR = NDR_record;
			out.RetCode = MIG_BAD_ID;
			kr = mach_msg(&out.Head, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof(out), 0, MACH_PORT_NULL,
			    100, MACH_PORT_NULL);
			if (kr == KERN_SUCCESS) {
				in.head.msgh_remote_port = MACH_PORT_NULL;
				in.head.msgh_bits &= ~MACH_MSGH_BITS_REMOTE_MASK;
			}
		}
		mach_msg_destroy(&in.head);
	}
	release_all_held();
	if (log_tr.total_messages > (uint64_t)log_tr.console_emitted) {
		sink_console_log("pandora-sink %s: shutdown summary total=%llu console_lines=%u overflow=%llu\n",
		    job, (unsigned long long)log_tr.total_messages, log_tr.console_emitted,
		    (unsigned long long)log_tr.overflow_messages);
	}
	if (console_fd >= 0) {
		close(console_fd);
		console_fd = -1;
	}
	return 0;
}
