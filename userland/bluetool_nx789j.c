/*
 * bluetool_nx789j.c -- NX789J (SM8750) QCC2072 com.apple.BlueTool XPC shim
 *
 * Replaces Apple's /usr/sbin/BlueTool (via LaunchDaemon com.apple.BlueTool.plist
 * AND zero-cmdline kern_exec.c exec_swap fallback) so iOS 26 23G90 bluetoothd
 * accepts the kernel-managed Qualcomm QCC2072/WCN7851 controller.
 *
 * Responsibilities:
 *   1. Ensure /private/var/mobile/Library/Preferences/com.apple.MobileBluetooth.debug.plist
 *      disables Apple Low-Power-Core LE scan (0xFDD7) so bluetoothd uses standard
 *      HCI LE scanning (0x200B/0x200C), matching superboyyy's verified btnolpcore=1.
 *   2. Listen on Mach service "com.apple.BlueTool" and reply to RunBuiltinScript /
 *      RunExternalScript / RunCommand with result=0, manufacturer=15 (Broadcom, so
 *      bluetoothd drives the UART H4 Skywalk transport whose VSCs redwood_bt.c shims).
 *   3. On "boot" / "init" / "reset" scripts, check hw.nx789j_bt_stats: if the kernel
 *      driver is idle/off, trigger hw.nx789j_bt_ctl=1 and wait (bounded <= 25 s) for
 *      state=ready before replying. Never touches s7i or shared Wi-Fi rails.
 *   4. Exit cleanly (<1 ms) on SIGTERM / SIGINT so orderly shutdown stays fast.
 *
 * Build (arm64e iOS 26 SDK):
 *   xnu-clang -arch arm64e -isysroot "$IOS_SDK" -Os -Wall -Wextra -Werror \
 *     -fblocks -o bluetool_nx789j userland/bluetool_nx789j.c
 *   codesign -f -s - bluetool_nx789j
 */
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <xpc/xpc.h>

/* Present in iOS libxpc, marked unavailable in public SDK headers */
extern xpc_connection_t bt_listen_on(const char *name, dispatch_queue_t queue, uint64_t flags)
    __asm__("_xpc_connection_create_mach_service");

static const char kMobileBtDebugPlistPath[] =
    "/private/var/mobile/Library/Preferences/com.apple.MobileBluetooth.debug.plist";

static const char kMobileBtDebugPlistXml[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
    "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    "<plist version=\"1.0\">\n"
    "<dict>\n"
    "\t<key>DisableLowPowerCoreScan</key>\n"
    "\t<true/>\n"
    "\t<key>LowPowerCoreScan</key>\n"
    "\t<false/>\n"
    "\t<key>EnableScanCore</key>\n"
    "\t<false/>\n"
    "</dict>\n"
    "</plist>\n";

static volatile sig_atomic_t g_stopping = 0;

static void
on_term_signal(int sig __unused)
{
	g_stopping = 1;
	_exit(0);
}

static void
ensure_lpcore_disabled_plist(void)
{
	struct stat st;
	if (stat(kMobileBtDebugPlistPath, &st) == 0 && st.st_size > 0) {
		return;
	}
	int fd = open(kMobileBtDebugPlistPath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) {
		fprintf(stderr, "bluetool: open(%s) failed: %s\n",
		    kMobileBtDebugPlistPath, strerror(errno));
		return;
	}
	size_t want = sizeof(kMobileBtDebugPlistXml) - 1u;
	ssize_t wr = write(fd, kMobileBtDebugPlistXml, want);
	(void)fchown(fd, 501, 501);
	(void)fchmod(fd, 0600);
	close(fd);
	if (wr == (ssize_t)want) {
		fprintf(stderr, "bluetool: installed MobileBluetooth.debug.plist (DisableLowPowerCoreScan=true)\n");
	}
}

static bool
read_bt_stats(char *buf, size_t cap)
{
	size_t len = cap > 0 ? cap - 1u : 0;
	if (len == 0) {
		return false;
	}
	if (sysctlbyname("hw.nx789j_bt_stats", buf, &len, NULL, 0) != 0) {
		buf[0] = '\0';
		return false;
	}
	buf[len < cap ? len : cap - 1u] = '\0';
	return true;
}

enum bt_wait_action {
	BT_ACT_READY = 0,       /* Already ready or sleep/off script: reply immediately */
	BT_ACT_DISABLED = 1,    /* s3(en=0) escape hatch: do NOT trigger ctl=1, fail closed */
	BT_ACT_WAIT_AUTO = 2,   /* state=idle/probing with s3(en=1): let nx789j-bt-auto wait for Wi-Fi */
	BT_ACT_TRIGGER_UP = 3,  /* state=off/error with s3(en=1): safe post-boot ctl=1 recovery */
};

static enum bt_wait_action
bluetool_decide_action(const char *script, const char *stats)
{
	if (script != NULL &&
	    (strstr(script, "sleep") != NULL || strstr(script, "off") != NULL ||
	     strstr(script, "shutdown") != NULL || strstr(script, "powerdown") != NULL)) {
		return BT_ACT_READY;
	}
	if (stats == NULL || stats[0] == '\0') {
		return BT_ACT_DISABLED;
	}
	/* Respect nx789j_bt=0 escape hatch strictly: never write hw.nx789j_bt_ctl=1. */
	if (strstr(stats, "s3(en=0") != NULL) {
		return BT_ACT_DISABLED;
	}
	if (strstr(stats, "state=ready") != NULL) {
		return BT_ACT_READY;
	}
	/*
	 * While state=idle or state=probing under s3(en=1), nx789j-bt-auto is already
	 * waiting cleanly for Wi-Fi (nw_wifi_stats.stage >= 6) before raising BT_EN.
	 * Never preempt it with ctl=1!
	 */
	if (strstr(stats, "state=idle") != NULL || strstr(stats, "state=probing") != NULL) {
		return BT_ACT_WAIT_AUTO;
	}
	/* Only trigger ctl=1 when recovering from state=off or state=error. */
	if (strstr(stats, "state=off") != NULL || strstr(stats, "state=error") != NULL) {
		return BT_ACT_TRIGGER_UP;
	}
	return BT_ACT_WAIT_AUTO;
}

static bool
ensure_kernel_bt_ready(const char *script)
{
	char stats[1024];

	if (script != NULL &&
	    (strstr(script, "sleep") != NULL || strstr(script, "off") != NULL ||
	     strstr(script, "shutdown") != NULL || strstr(script, "powerdown") != NULL)) {
		return true;
	}

	if (!read_bt_stats(stats, sizeof(stats))) {
		return false;
	}
	enum bt_wait_action act = bluetool_decide_action(script, stats);
	if (act == BT_ACT_READY) {
		return true;
	}
	if (act == BT_ACT_DISABLED) {
		fprintf(stderr, "bluetool: s3 disabled (nx789j_bt=0), skipping ctl=1\n");
		return false;
	}

	bool triggered = false;
	if (act == BT_ACT_TRIGGER_UP) {
		int mode = 1;
		int rc = sysctlbyname("hw.nx789j_bt_ctl", NULL, NULL, &mode, sizeof(mode));
		triggered = (rc == 0);
		fprintf(stderr, "bluetool: recovery trigger hw.nx789j_bt_ctl=1 (rc=%d, errno=%d)\n",
		    rc, rc == 0 ? 0 : errno);
	} else {
		fprintf(stderr, "bluetool: waiting for nx789j-bt-auto post-Wi-Fi bring-up (<=40 s)\n");
	}

	/*
	 * Bounded wait <= 40 s (160 * 250 ms, aligned with bt_dev_open 40 s window
	 * and bt_auto_bringup_thread 35 s Wi-Fi settle + firmware stream).
	 * Allow a 1 s grace window (i >= 4) after ctl=1 so the async worker thread
	 * transitions state=off/error -> state=probing before checking terminal states.
	 */
	for (unsigned i = 0; i < 160u && !g_stopping; i++) {
		usleep(250000);
		if (!read_bt_stats(stats, sizeof(stats))) {
			break;
		}
		if (strstr(stats, "s3(en=0") != NULL) {
			return false;
		}
		if (strstr(stats, "state=ready") != NULL) {
			fprintf(stderr, "bluetool: kernel QCC2072 ready after %u ms\n", (i + 1u) * 250u);
			return true;
		}
		if ((!triggered || i >= 4u) &&
		    (strstr(stats, "state=error") != NULL || strstr(stats, "state=off") != NULL)) {
			fprintf(stderr, "bluetool: kernel QCC2072 stopped waiting (%s)\n", stats);
			return false;
		}
	}
	return false;
}

static void
answer_message(xpc_object_t message)
{
	const char *id = xpc_dictionary_get_string(message, "kMsgId");
	xpc_object_t args = xpc_dictionary_get_value(message, "kMsgArgs");
	const char *script = (args != NULL && xpc_get_type(args) == XPC_TYPE_DICTIONARY) ?
	    xpc_dictionary_get_string(args, "script") : NULL;
	xpc_object_t reply = xpc_dictionary_create_reply(message);
	xpc_connection_t peer = xpc_dictionary_get_remote_connection(message);

	bool ready = ensure_kernel_bt_ready(script);
	fprintf(stderr, "bluetool: %s script=%s ready=%u -> result=0 manufacturer=15\n",
	    id != NULL ? id : "(none)", script != NULL ? script : "(none)", ready ? 1u : 0u);

	if (reply == NULL || peer == NULL) {
		if (reply != NULL) {
			xpc_release(reply);
		}
		return;
	}
	xpc_dictionary_set_int64(reply, "result", 0);
	xpc_dictionary_set_int64(reply, "manufacturer", 15); /* Broadcom SIG ID expected by iOS bluetoothd */
	xpc_dictionary_set_string(reply, "firmware", "Qualcomm QCC2072 ganges, managed by redwood_bt");
	xpc_dictionary_set_string(reply, "output", "");
	xpc_connection_send_message(peer, reply);
	xpc_release(reply);
}

int
main(void)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_term_signal;
	sigemptyset(&sa.sa_mask);
	(void)sigaction(SIGTERM, &sa, NULL);
	(void)sigaction(SIGINT, &sa, NULL);

	setvbuf(stderr, NULL, _IOLBF, 0);
	ensure_lpcore_disabled_plist();

	xpc_connection_t listener = bt_listen_on("com.apple.BlueTool", NULL,
	    XPC_CONNECTION_MACH_SERVICE_LISTENER);
	if (listener == NULL) {
		fprintf(stderr, "bluetool: failed to bind mach service com.apple.BlueTool\n");
		return 1;
	}

	xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
		if (xpc_get_type(peer) != XPC_TYPE_CONNECTION) {
			return;
		}
		xpc_connection_set_event_handler((xpc_connection_t)peer, ^(xpc_object_t message) {
			if (xpc_get_type(message) == XPC_TYPE_DICTIONARY) {
				answer_message(message);
			}
		});
		xpc_connection_resume((xpc_connection_t)peer);
	});
	xpc_connection_resume(listener);
	fprintf(stderr, "bluetool: serving com.apple.BlueTool (NX789J QCC2072 Stage 3)\n");
	dispatch_main();
}
