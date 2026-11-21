/*
 * pandora_sink: runs in place of a disabled launchd daemon (upstream data-a-live 5fc9d2f).
 *
 * Adapted cleanly for trial-48:
 *   - Supports either a single-job LaunchDaemon plist path passed in argv[1]
 *     (e.g. /redwood/LaunchDaemons/com.apple.CommCenter.plist) or upstream's
 *     /System/Library/xpc/launchd.plist lookup by XPC_SERVICE_NAME / argv[0].
 *   - Checks in every Mach service listed in the job's MachServices dict via
 *     bootstrap_check_in(), adds them to a port set, and drains requests:
 *       * MIG requests (0 < msgh_id < 0x10000000) carrying a reply port receive
 *         an immediate MIG_BAD_ID error reply.
 *       * Non-MIG (XPC) requests are held in a 256-slot ring for 1 second
 *         (HOLD_NS) before mach_msg_destroy(), preventing tight-loop XPC reconnect
 *         CPU storms while still returning an error to synchronous callers in ~1s.
 *   - Logs check-in summary and first 24 messages to both os_log and /dev/console.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mig_errors.h>
#include <mach/ndr.h>
#include <os/log.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* libSystem (libxpc) exports it; iOS SDK does not ship servers/bootstrap.h. */
extern kern_return_t bootstrap_check_in(mach_port_t bp, const char *service_name, mach_port_t *sp);

#define LAUNCHD_PLIST "/System/Library/xpc/launchd.plist"
#define MAX_SERVICES 64

static os_log_t sink_log;
static int console_fd = -1;
static char job[128] = "?";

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

#define HOLD_NS  (1000ull * 1000 * 1000)
#define HOLD_MAX 256
static mach_msg_header_t *held[HOLD_MAX];
static uint64_t held_at[HOLD_MAX];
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
	while (held_count && now - held_at[held_head] >= HOLD_NS) {
		drop_oldest();
	}
}

static void
hold(mach_msg_header_t *m, uint64_t now)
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
	const unsigned at = (held_head + held_count) % HOLD_MAX;
	held[at] = copy;
	held_at[at] = now;
	held_count++;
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
	sink_log = os_log_create("com.data-a-live.sink", "sink");
	const char *label = getenv("XPC_SERVICE_NAME");
	const char *path = argc > 0 ? argv[0] : NULL;
	const char *plist_path = (argc >= 2 && argv[1] && argv[1][0] == '/') ? argv[1] : LAUNCHD_PLIST;
	mach_port_t set = MACH_PORT_NULL;
	char names[MAX_SERVICES][128];
	mach_port_t ports[MAX_SERVICES];
	unsigned count = 0;

	CFDictionaryRef plist = load_plist_at(plist_path);
	CFDictionaryRef j = plist ? find_job(plist, label, path) : NULL;
	if (j) {
		CFTypeRef l = CFDictionaryGetValue(j, CFSTR("Label"));
		if (l && CFGetTypeID(l) == CFStringGetTypeID()) {
			CFStringGetCString(l, job, sizeof(job), kCFStringEncodingUTF8);
		}
	}
	CFDictionaryRef services = j ? CFDictionaryGetValue(j, CFSTR("MachServices")) : NULL;
	if (services && CFGetTypeID(services) == CFDictionaryGetTypeID() &&
	    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_PORT_SET, &set) == KERN_SUCCESS) {
		const CFIndex n = CFDictionaryGetCount(services);
		const void **keys = n > 0 ? calloc((size_t)n, sizeof(void *)) : NULL;
		if (keys) {
			CFDictionaryGetKeysAndValues(services, keys, NULL);
			for (CFIndex i = 0; i < n && count < MAX_SERVICES; i++) {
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
					ports[count++] = port;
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
	os_log_error(sink_log, "pandora-sink: in place of %{public}s (%{public}s, label %{public}s, plist %{public}s): %u services checked in",
	    job, path ? path : "?", label ? label : "none", plist_path, count);
	sink_console_log("pandora-sink: in place of %s (%s, label %s, plist %s): %u services checked in\n",
	    job, path ? path : "?", label ? label : "none", plist_path, count);
	if (!count) {
		for (;;) {
			pause();
		}
	}

	unsigned logged = 0;
	for (;;) {
		union {
			mach_msg_header_t head;
			uint8_t bytes[16384 + MAX_TRAILER_SIZE];
		} in;
		const uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
		release_held(now);
		const mach_msg_timeout_t wait = held_count ?
		    (mach_msg_timeout_t)((held_at[held_head] + HOLD_NS - now) / 1000000 + 1) : MACH_MSG_TIMEOUT_NONE;
		kern_return_t kr = mach_msg(&in.head, MACH_RCV_MSG | MACH_RCV_LARGE | (held_count ? MACH_RCV_TIMEOUT : 0),
		    0, sizeof(in), set, wait, MACH_PORT_NULL);
		if (kr == MACH_RCV_TIMED_OUT) {
			continue;
		}
		if (kr == MACH_RCV_TOO_LARGE) {
			const mach_msg_size_t size = in.head.msgh_size + MAX_TRAILER_SIZE;
			mach_msg_header_t *big = malloc(size);
			if (big && mach_msg(big, MACH_RCV_MSG, 0, size, set, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL) ==
			    KERN_SUCCESS) {
				mach_msg_destroy(big);
			}
			free(big);
			continue;
		}
		if (kr != KERN_SUCCESS) {
			continue;
		}
		const char *service = "?";
		for (unsigned i = 0; i < count; i++) {
			if (ports[i] == in.head.msgh_local_port) {
				service = names[i];
				break;
			}
		}
		const mach_msg_bits_t reply_type = MACH_MSGH_BITS_REMOTE(in.head.msgh_bits);
		const mach_port_t reply = in.head.msgh_remote_port;
		const bool mig = in.head.msgh_id > 0 && in.head.msgh_id < 0x10000000;
		if (logged < 64) {
			logged++;
			os_log_error(sink_log, "pandora-sink %{public}s: message %d on %{public}s, %{public}s",
			    job, in.head.msgh_id, service, mig && reply ? "MIG error reply" : "dropped after 1 s");
			if (logged <= 24) {
				sink_console_log("pandora-sink %s: message %d on %s, %s\n",
				    job, in.head.msgh_id, service, mig && reply ? "MIG error reply" : "dropped after 1 s");
			}
		}
		if (!mig) {
			hold(&in.head, clock_gettime_nsec_np(CLOCK_UPTIME_RAW));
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
}
