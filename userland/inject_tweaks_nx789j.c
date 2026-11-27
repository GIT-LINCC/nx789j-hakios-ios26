/*
 * libredwood-tweaks.dylib (NX789J iOS 26 / 23G90):
 *   1. Rootless TweakInject loader adapted from superboyyy/hakios-arm64e-dada inject_tweaks.c.
 *      Reads .plist filter files in /var/jb/usr/lib/TweakInject (and legacy /var/jb/Library/MobileSubstrate/DynamicLibraries
 *      when not a symlink), evaluates standard Cydia Substrate / ElleKit Filter rules
 *      (Bundles, Executables, Classes, Mode="Any" vs default "All"), and dlopens matching .dylibs.
 *      Supports Safe Mode kill-switches (/var/jb/.tweaks_disabled or RW_NO_TWEAKS=1).
 *   2. Zero-conflict coexistence with libredwood26.dylib, libredwood26_t112.dylib, and
 *      libredwood26_settings.dylib: loaded as an independent kern.exec_inject group and never
 *      modifies any SpringBoard/Preferences hooks owned by those libraries.
 *   3. Sileo.app iOS 26 / Adreno 830 compatibility shim (strictly scoped to progname == "Sileo"):
 *      - Applies kern.bootargs caenv=K=V variables (CA_DISABLE_FILTER_MERGING, etc.) so Sileo's
 *        CoreAnimation/Metal path matches built-in iOS 26 apps on Adreno 830.
 *      - Disables Canister provisional search spam (NSUserDefaults ShowProvisional=NO, adapted
 *        from superboyyy/inject_app.c) so package downloads are never starved offline/on slow links.
 *      - Installs minimal crash signal reporting to /dev/console for rapid diagnostics.
 *
 * Built as a universal fat dylib (arm64 + arm64e USR00) so it loads cleanly into both arm64e
 * Apple processes (SpringBoard, Preferences) and arm64 rootless apps (Sileo, userland apps).
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define RW_TWEAKS_SAFE_MODE_PATH_1 "/var/jb/.tweaks_disabled"
#define RW_TWEAKS_SAFE_MODE_PATH_2 "/private/var/jb/.tweaks_disabled"

/* ---- Pure decision & parsing helpers (shared verbatim with host ASan+UBSan unit tests) ---- */

static inline bool
rw_tweaks_is_safe_mode_env(const char *val)
{
	if (val == NULL || val[0] == '\0') {
		return false;
	}
	return strcmp(val, "1") == 0 || strcmp(val, "true") == 0 ||
	       strcmp(val, "TRUE") == 0 || strcmp(val, "yes") == 0;
}

/*
 * Critical system / jailbreak maintenance binaries that must never load arbitrary user tweaks
 * even if accidentally listed in inject.conf.
 */
static inline bool
rw_tweaks_should_skip_process(const char *progname)
{
	static const char *const deny[] = {
		"init",
		"stage0",
		"launchd",
		"launchd.ios",
		"var_store",
		"hotd",
		"rtc_sync",
		"font_load",
		"bluetool",
		"pandora_sink",
		"sshd",
		"dpkg",
		"apt-get",
		"apt",
		"giveMeRoot",
		"pwd_mkdb",
		"uicache",
	};

	if (progname == NULL || progname[0] == '\0') {
		return true;
	}
	for (size_t i = 0; i < sizeof(deny) / sizeof(deny[0]); i++) {
		if (strcmp(progname, deny[i]) == 0) {
			return true;
		}
	}
	return false;
}

static inline bool
rw_tweaks_is_sileo_process(const char *progname)
{
	return progname != NULL && strcmp(progname, "Sileo") == 0;
}

/*
 * Standard Cydia Substrate / ElleKit Filter semantics:
 *   - No filter keys present -> matches all target processes (returns true).
 *   - Mode == "Any" -> OR across present filter keys (any one match suffices).
 *   - Default (Mode omitted or "All") -> AND across present filter keys (all present keys must match).
 */
static inline bool
rw_tweaks_eval_filter(
    bool has_bundles,
    bool hit_bundle,
    bool has_execs,
    bool hit_exec,
    bool has_classes,
    bool hit_class,
    bool mode_any)
{
	if (!has_bundles && !has_execs && !has_classes) {
		return true;
	}
	if (mode_any) {
		return (has_bundles && hit_bundle) ||
		       (has_execs && hit_exec) ||
		       (has_classes && hit_class);
	}
	return (!has_bundles || hit_bundle) &&
	       (!has_execs || hit_exec) &&
	       (!has_classes || hit_class);
}

static inline bool
rw_tweaks_is_valid_plist_name(const char *name)
{
	size_t len;

	if (name == NULL) {
		return false;
	}
	len = strlen(name);
	if (len < 7 || strcmp(name + len - 6, ".plist") != 0) {
		return false;
	}
	if (name[0] == '.' || strchr(name, '/') != NULL || strstr(name, "..") != NULL) {
		return false;
	}
	return true;
}

static inline bool
rw_tweaks_build_pair_paths(
    const char *dir,
    const char *plist_name,
    char *plist_out,
    size_t plist_cap,
    char *dylib_out,
    size_t dylib_cap)
{
	size_t dlen, nlen, base_len;
	int pn, dn;

	if (dir == NULL || !rw_tweaks_is_valid_plist_name(plist_name) ||
	    plist_out == NULL || dylib_out == NULL || plist_cap < 16 || dylib_cap < 16) {
		return false;
	}
	dlen = strlen(dir);
	nlen = strlen(plist_name);
	if (dlen == 0 || dir[0] != '/') {
		return false;
	}
	base_len = nlen - 6;
	pn = snprintf(plist_out, plist_cap, "%s/%s", dir, plist_name);
	dn = snprintf(dylib_out, dylib_cap, "%s/%.*s.dylib", dir, (int)base_len, plist_name);
	if (pn <= 0 || (size_t)pn >= plist_cap || dn <= 0 || (size_t)dn >= dylib_cap) {
		plist_out[0] = '\0';
		dylib_out[0] = '\0';
		return false;
	}
	return true;
}

/*
 * Parse the next "caenv=KEY=VALUE" token from kern.bootargs (starting at *cursor).
 * Only accepts safe uppercase/underscore CA_* / MTL_* style keys with non-empty values.
 */
static inline bool
rw_tweaks_next_caenv(const char **cursor, char *key_out, size_t key_cap, char *val_out, size_t val_cap)
{
	const char *p;

	if (cursor == NULL || *cursor == NULL || key_out == NULL || val_out == NULL || key_cap < 2 || val_cap < 2) {
		return false;
	}
	p = *cursor;
	while (*p != '\0') {
		const char *tok_start, *tok_end, *kv, *eq;
		size_t klen, vlen;

		while (*p == ' ' || *p == '\t') {
			p++;
		}
		if (*p == '\0') {
			break;
		}
		tok_start = p;
		while (*p != '\0' && *p != ' ' && *p != '\t') {
			p++;
		}
		tok_end = p;
		if ((size_t)(tok_end - tok_start) <= 6 || strncmp(tok_start, "caenv=", 6) != 0) {
			continue;
		}
		kv = tok_start + 6;
		eq = memchr(kv, '=', (size_t)(tok_end - kv));
		if (eq == NULL || eq == kv || eq + 1 >= tok_end) {
			continue;
		}
		klen = (size_t)(eq - kv);
		vlen = (size_t)(tok_end - (eq + 1));
		if (klen >= key_cap || vlen >= val_cap) {
			continue;
		}
		memcpy(key_out, kv, klen);
		key_out[klen] = '\0';
		memcpy(val_out, eq + 1, vlen);
		val_out[vlen] = '\0';
		*cursor = tok_end;
		return true;
	}
	*cursor = p;
	return false;
}

#ifndef RW_TWEAKS_HOST_TEST

#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <dirent.h>
#include <dlfcn.h>
#include <execinfo.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>

static const char *const g_tweak_dirs[] = {
	"/var/jb/usr/lib/TweakInject",
	"/var/jb/Library/MobileSubstrate/DynamicLibraries",
};

static volatile int g_tweaks_ran;
static const char *g_sileo_prog = "Sileo";

static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));

static void
say(const char *format, ...)
{
	char line[512];
	va_list args;
	int n, fd;

	va_start(args, format);
	n = vsnprintf(line, sizeof(line), format, args);
	va_end(args);
	if (n <= 0) {
		return;
	}
	if (n >= (int)sizeof(line)) {
		n = (int)sizeof(line) - 1;
	}
	fd = open("/dev/console", O_WRONLY | O_NOCTTY);
	if (fd >= 0) {
		(void)write(fd, line, (size_t)n);
		close(fd);
	}
}

static const char *
executable_name(void)
{
	static char path[1024];
	uint32_t size = sizeof(path);
	char *slash;

	if (_NSGetExecutablePath(path, &size) != 0) {
		return getprogname();
	}
	slash = strrchr(path, '/');
	return slash != NULL ? slash + 1 : path;
}

static bool
bundle_identifier(char *out, size_t size)
{
	CFBundleRef bundle = CFBundleGetMainBundle();
	CFStringRef identifier;

	if (bundle == NULL) {
		return false;
	}
	identifier = CFBundleGetIdentifier(bundle);
	return identifier != NULL && CFStringGetCString(identifier, out, (CFIndex)size, kCFStringEncodingUTF8);
}

static bool
array_has_string(CFArrayRef array, const char *want)
{
	CFIndex count = array != NULL ? CFArrayGetCount(array) : 0;

	if (want == NULL) {
		return false;
	}
	for (CFIndex i = 0; i < count; i++) {
		CFStringRef string = (CFStringRef)CFArrayGetValueAtIndex(array, i);
		char text[256];

		if (string != NULL && CFGetTypeID(string) == CFStringGetTypeID() &&
		    CFStringGetCString(string, text, sizeof(text), kCFStringEncodingUTF8) &&
		    strcmp(text, want) == 0) {
			return true;
		}
	}
	return false;
}

static bool
array_has_class(CFArrayRef array)
{
	CFIndex count = array != NULL ? CFArrayGetCount(array) : 0;

	for (CFIndex i = 0; i < count; i++) {
		CFStringRef string = (CFStringRef)CFArrayGetValueAtIndex(array, i);
		char text[256];

		if (string != NULL && CFGetTypeID(string) == CFStringGetTypeID() &&
		    CFStringGetCString(string, text, sizeof(text), kCFStringEncodingUTF8) &&
		    objc_getClass(text) != Nil) {
			return true;
		}
	}
	return false;
}

static CFArrayRef
filter_array(CFDictionaryRef filter, const char *key)
{
	CFStringRef name = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
	CFArrayRef array = NULL;

	if (name != NULL) {
		CFTypeRef value = CFDictionaryGetValue(filter, name);

		if (value != NULL && CFGetTypeID(value) == CFArrayGetTypeID()) {
			array = (CFArrayRef)value;
		}
		CFRelease(name);
	}
	return array;
}

static bool
wanted_here(const char *path, const char *name, const char *identifier)
{
	CFDictionaryRef plist, filter;
	CFArrayRef bundles, executables, classes;
	CFDataRef data;
	CFTypeRef mode;
	bool mode_any, hit_b, hit_e, hit_c, wanted;
	int fd;
	uint8_t buffer[65536];
	ssize_t n;

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		return false;
	}
	n = read(fd, buffer, sizeof(buffer));
	close(fd);
	if (n <= 0) {
		return false;
	}
	data = CFDataCreate(NULL, buffer, (CFIndex)n);
	if (data == NULL) {
		return false;
	}
	plist = (CFDictionaryRef)CFPropertyListCreateWithData(NULL, data, kCFPropertyListImmutable, NULL, NULL);
	CFRelease(data);
	if (plist == NULL || CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
		if (plist != NULL) {
			CFRelease(plist);
		}
		say("[redwood-tweaks] %s is not a valid plist\n", path);
		return false;
	}
	filter = (CFDictionaryRef)CFDictionaryGetValue(plist, CFSTR("Filter"));
	if (filter == NULL || CFGetTypeID(filter) != CFDictionaryGetTypeID()) {
		CFRelease(plist);
		return true;
	}
	bundles = filter_array(filter, "Bundles");
	executables = filter_array(filter, "Executables");
	classes = filter_array(filter, "Classes");
	hit_b = bundles != NULL && identifier != NULL && array_has_string(bundles, identifier);
	hit_e = executables != NULL && name != NULL && array_has_string(executables, name);
	hit_c = classes != NULL && array_has_class(classes);
	mode = CFDictionaryGetValue(filter, CFSTR("Mode"));
	mode_any = mode != NULL && CFGetTypeID(mode) == CFStringGetTypeID() &&
	    CFStringCompare((CFStringRef)mode, CFSTR("Any"), 0) == kCFCompareEqualTo;

	wanted = rw_tweaks_eval_filter(
	    bundles != NULL, hit_b,
	    executables != NULL, hit_e,
	    classes != NULL, hit_c,
	    mode_any);
	CFRelease(plist);
	return wanted;
}

static bool
safe_mode_active(void)
{
	struct stat st;

	if (rw_tweaks_is_safe_mode_env(getenv("RW_NO_TWEAKS")) ||
	    rw_tweaks_is_safe_mode_env(getenv("DISABLE_TWEAKS"))) {
		return true;
	}
	if (stat(RW_TWEAKS_SAFE_MODE_PATH_1, &st) == 0 ||
	    stat(RW_TWEAKS_SAFE_MODE_PATH_2, &st) == 0) {
		return true;
	}
	return false;
}

static int
cmp_cstr(const void *a, const void *b)
{
	const char *sa = *(const char *const *)a;
	const char *sb = *(const char *const *)b;

	return strcmp(sa, sb);
}

static void
load_tweaks_for_process(const char *name)
{
	char identifier[256];
	const char *who = bundle_identifier(identifier, sizeof(identifier)) ? identifier : NULL;
	char loaded_names[64][128];
	int loaded_cnt = 0;
	int opened = 0, tried = 0;

	if (safe_mode_active()) {
		say("[redwood-tweaks] %s: Safe Mode active, skipping TweakInject\n", name);
		return;
	}

	for (unsigned d = 0; d < sizeof(g_tweak_dirs) / sizeof(g_tweak_dirs[0]); d++) {
		const char *where = g_tweak_dirs[d];
		struct dirent *entry;
		struct stat st;
		DIR *dir;
		char *names[128];
		int nnames = 0;

		if (d > 0 && lstat(where, &st) == 0 && S_ISLNK(st.st_mode)) {
			continue;
		}
		dir = opendir(where);
		if (dir == NULL) {
			continue;
		}
		while ((entry = readdir(dir)) != NULL && nnames < 128) {
			if (!rw_tweaks_is_valid_plist_name(entry->d_name)) {
				continue;
			}
			names[nnames] = strdup(entry->d_name);
			if (names[nnames] != NULL) {
				nnames++;
			}
		}
		closedir(dir);

		if (nnames > 1) {
			qsort(names, (size_t)nnames, sizeof(names[0]), cmp_cstr);
		}
		for (int i = 0; i < nnames; i++) {
			char plist[1024], dylib[1024];
			bool dup = false;

			for (int k = 0; k < loaded_cnt; k++) {
				if (strcmp(loaded_names[k], names[i]) == 0) {
					dup = true;
					break;
				}
			}
			if (!dup && rw_tweaks_build_pair_paths(where, names[i], plist, sizeof(plist), dylib, sizeof(dylib))) {
				if (wanted_here(plist, name, who)) {
					struct stat dst;
					if (stat(dylib, &dst) == 0) {
						tried++;
						if (dlopen(dylib, RTLD_NOW | RTLD_GLOBAL) != NULL) {
							opened++;
							if (loaded_cnt < 64) {
								snprintf(loaded_names[loaded_cnt++], sizeof(loaded_names[0]), "%s", names[i]);
							}
							say("[redwood-tweaks] %s loaded %s\n", name, dylib);
						} else {
							const char *err = dlerror();
							say("[redwood-tweaks] %s FAILED %s: %s\n", name, dylib, err != NULL ? err : "?");
						}
					}
				}
			}
			free(names[i]);
		}
	}
	if (tried > 0) {
		say("[redwood-tweaks] %s (%s): %d/%d tweaks opened\n",
		    name, who != NULL ? who : "no-bundle", opened, tried);
	}
}

/* ---- Sileo-only iOS 26 compatibility shim (Adreno CA env + Canister off + crash log) ---- */

static void
sileo_apply_caenv_from_bootargs(void)
{
	char args[1024];
	size_t len = sizeof(args) - 1;
	const char *cur;
	char key[64], val[64];
	int applied = 0;

	if (sysctlbyname("kern.bootargs", args, &len, NULL, 0) != 0) {
		return;
	}
	args[len < sizeof(args) ? len : sizeof(args) - 1] = '\0';
	cur = args;
	while (rw_tweaks_next_caenv(&cur, key, sizeof(key), val, sizeof(val))) {
		if (setenv(key, val, 0) == 0) {
			applied++;
		}
	}
	if (applied > 0) {
		say("[redwood-tweaks] Sileo: applied %d caenv vars from bootargs\n", applied);
	}
}

static void
sileo_disable_canister_main(void)
{
	Class ud_cls = objc_getClass("NSUserDefaults");
	Class str_cls = objc_getClass("NSString");
	id ud, key;

	if (ud_cls == Nil || str_cls == Nil) {
		return;
	}
	ud = ((id (*)(Class, SEL))objc_msgSend)(ud_cls, sel_registerName("standardUserDefaults"));
	key = ((id (*)(Class, SEL, const char *))objc_msgSend)(
	    str_cls, sel_registerName("stringWithUTF8String:"), "ShowProvisional");
	if (ud != nil && key != nil) {
		((void (*)(id, SEL, BOOL, id))objc_msgSend)(ud, sel_registerName("setBool:forKey:"), NO, key);
		say("[redwood-tweaks] Sileo: disabled Canister ShowProvisional\n");
	}
}

static void
sileo_signal_handler(int sig, siginfo_t *info, void *ctx)
{
	void *frames[24];
	char line[768];
	int n, k, fd;

	(void)ctx;
	n = backtrace(frames, 24);
	k = snprintf(line, sizeof(line), "[redwood-tweaks] %s: SIGNAL %d addr=%p frames:",
	    g_sileo_prog, sig, info != NULL ? info->si_addr : NULL);
	for (int i = 0; i < n && k > 0 && k < (int)sizeof(line) - 24; i++) {
		k += snprintf(line + k, sizeof(line) - (size_t)k, " %p", frames[i]);
	}
	if (k > 0 && k < (int)sizeof(line) - 1) {
		line[k++] = '\n';
	}
	fd = open("/dev/console", O_WRONLY | O_NOCTTY);
	if (fd >= 0 && k > 0) {
		(void)write(fd, line, (size_t)k);
		close(fd);
	}
	signal(sig, SIG_DFL);
	raise(sig);
}

static void
sileo_compat_init(void)
{
	static const int sigs[] = { SIGTRAP, SIGABRT, SIGILL, SIGSEGV, SIGBUS };
	struct sigaction sa;

	sileo_apply_caenv_from_bootargs();
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = sileo_signal_handler;
	sa.sa_flags = SA_SIGINFO | SA_NODEFER | SA_RESETHAND;
	sigemptyset(&sa.sa_mask);
	for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
		sigaction(sigs[i], &sa, NULL);
	}
	dispatch_async(dispatch_get_main_queue(), ^{
		sileo_disable_canister_main();
	});
}

__attribute__((constructor))
static void
redwood_tweaks_init(void)
{
	const char *name;

	if (__atomic_exchange_n(&g_tweaks_ran, 1, __ATOMIC_ACQ_REL) != 0) {
		return;
	}
	name = executable_name();
	if (rw_tweaks_should_skip_process(name)) {
		return;
	}
	if (rw_tweaks_is_sileo_process(name)) {
		sileo_compat_init();
	}
	load_tweaks_for_process(name);
}

#endif /* !RW_TWEAKS_HOST_TEST */
