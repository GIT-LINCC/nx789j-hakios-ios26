/*
 * libredwood26_bb.dylib (userland/inject_bb26.c):
 * Lightweight, zero-DSC-modification runtime hook library for NX789J (SM8750)
 * iOS 26.6.2 (23G90) CommCenter & abm-helper bring-up.
 *
 * Loaded via XNU kern.exec_inject (/redwood/etc/inject.conf):
 *   ; /redwood/lib/libredwood26_bb.dylib CommCenter abm-helper
 *
 * Verified 23G90 mechanisms (ZERO modification to the 8 GiB dyld_shared_cache):
 *   1. Fake Boot (default ON; disable with boot-arg bb_fake_boot=0 or HAKIOS_BB_FAKE_BOOT=0):
 *      - libBasebandManager::BootModule::boot_sync() queries capabilities::abs::shouldBoot()
 *        in libTelephonyCapabilities.dylib. When false, it executes Apple's native
 *        "#I Faking bootup" -> "Wait for Ready on Fake Boot" path, skipping PBL/Sahara/
 *        prepareRemoteData and waiting directly for bootstage == 2 (AMSS) + QMI.
 *      - In 23G90, capabilities::abs::shouldBoot() caches its boolean in a process-private
 *        writable __DATA_DIRTY byte guarded by a C++ __cxa_guard byte.
 *      - We decode & strictly validate the exact 7-instruction ARM64 prologue, invoke the
 *        function once so __cxa_guard completes safely, then atomically set the cached byte
 *        to 0 (zero vm_protect, zero W^X mutation, works for all intra-DSC direct BL callers).
 *   2. Baseband reset-panic guard (default ON; disable with bb_panic_on_reset=1):
 *      - Uses the same verified 7-instruction cache decoder to ensure
 *        capabilities::abs::shouldPanicOnBasebandReset() returns 0, and optionally sets
 *        capabilities::abs::shouldBlockResets() = 1 when bb_block_resets=1.
 *   3. UseAPMediaStack = true (default ON; disable with bb_ap_media=0 or HAKIOS_BB_AP_MEDIA=0):
 *      - libIPTelephony::ImsDefaultPrefs::addDefaultPrefs() registers "UseAPMediaStack"=false
 *        under section "Internal" via ims::CFString -> CFStringCreateWithCString ->
 *        CFDictionarySetValue, and ImsPrefs::UseAPMediaStack() reads it back via
 *        CFStringCreateWithCString -> CFDictionaryGetValue.
 *      - We interpose CFStringCreateWithCString (and CFStringCreateWithBytesNoCopy when
 *        contentsDeallocator == kCFAllocatorNull) to return our single canonical immortal
 *        CFSTR("UseAPMediaStack") pointer, and interpose CFDictionarySetValue /
 *        CFDictionaryGetValue / CFDictionaryGetValueIfPresent using a 1-pointer-compare
 *        fast path (`key == g_ap_media_key`) with zero CFGetTypeID calls on arbitrary keys.
 *      - Forces IPTelephonyManager::_initialize() to select kRTPStackTypeAVC (AP AVConference
 *        RTP + CoreAudio), bypassing Apple-private QMI MS 0x52 and PCIe BasebandVoice.driver.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef RW_BB26_HOST_TEST
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <ptrauth.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>
#endif

#define RW_BB26_USE_AP_MEDIA_KEY "UseAPMediaStack"
#define RW_BB26_USE_AP_MEDIA_LEN 15u

#define RW_BB26_CAP_PROLOGUE_INSNS 7u
#define RW_BB26_CAP_MAX_DATA_SPAN 0x10000u /* guard & flag live in same __DATA_DIRTY segment */

typedef struct {
	bool fake_boot;
	bool ap_media_stack;
	bool block_resets;
	bool disable_panic_on_reset;
} rw_bb26_policy_t;

typedef struct {
	uint64_t guard_addr;
	uint64_t flag_addr;
} rw_bb26_cap_cache_t;

/* -------------------------------------------------------------------------
 * Pure-C helpers (shared between arm64e iOS dylib and host ASan+UBSan tests)
 * ------------------------------------------------------------------------- */

static bool
rw_bb26_is_target_process(const char *prog)
{
	if (prog == NULL || prog[0] == '\0') {
		return false;
	}
	return strcmp(prog, "CommCenter") == 0 || strcmp(prog, "abm-helper") == 0;
}

static bool
rw_bb26_is_ws(char c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/*
 * Parse a boolean key=0|1 token from a space-separated boot-args string.
 * Enforces exact token boundaries so "xbb_fake_boot=0" or "bb_fake_boot=01" do not match.
 * If the key appears multiple times, the last valid occurrence wins (matching XNU PE_parse_boot_argn).
 */
static bool
rw_bb26_parse_bootarg_bool(const char *bootargs, const char *key, bool *out_val)
{
	size_t key_len;
	const char *p;
	bool found = false;

	if (bootargs == NULL || key == NULL || out_val == NULL) {
		return false;
	}
	key_len = strlen(key);
	if (key_len == 0) {
		return false;
	}

	p = bootargs;
	while (*p != '\0') {
		while (*p != '\0' && rw_bb26_is_ws(*p)) {
			p++;
		}
		if (*p == '\0') {
			break;
		}
		const char *tok = p;
		while (*p != '\0' && !rw_bb26_is_ws(*p)) {
			p++;
		}
		size_t tok_len = (size_t)(p - tok);
		if (tok_len == key_len + 2u && memcmp(tok, key, key_len) == 0 && tok[key_len] == '=') {
			char v = tok[key_len + 1u];
			if (v == '0') {
				*out_val = false;
				found = true;
			} else if (v == '1') {
				*out_val = true;
				found = true;
			}
		}
	}
	return found;
}

static bool
rw_bb26_parse_env_bool(const char *env_val, bool *out_val)
{
	if (env_val == NULL || out_val == NULL) {
		return false;
	}
	if (strcmp(env_val, "0") == 0 || strcmp(env_val, "false") == 0 || strcmp(env_val, "FALSE") == 0) {
		*out_val = false;
		return true;
	}
	if (strcmp(env_val, "1") == 0 || strcmp(env_val, "true") == 0 || strcmp(env_val, "TRUE") == 0) {
		*out_val = true;
		return true;
	}
	return false;
}

static void
rw_bb26_resolve_policy(const char *bootargs, const char *env_fake_boot, const char *env_ap_media,
    const char *env_block_resets, const char *env_panic_on_reset, rw_bb26_policy_t *out)
{
	bool v = false;

	if (out == NULL) {
		return;
	}
	out->fake_boot = true;
	out->ap_media_stack = true;
	out->block_resets = false;
	out->disable_panic_on_reset = true;

	if (rw_bb26_parse_bootarg_bool(bootargs, "bb_fake_boot", &v)) {
		out->fake_boot = v;
	}
	if (rw_bb26_parse_bootarg_bool(bootargs, "bb_ap_media", &v)) {
		out->ap_media_stack = v;
	}
	if (rw_bb26_parse_bootarg_bool(bootargs, "bb_block_resets", &v)) {
		out->block_resets = v;
	}
	if (rw_bb26_parse_bootarg_bool(bootargs, "bb_panic_on_reset", &v)) {
		out->disable_panic_on_reset = !v;
	}

	if (rw_bb26_parse_env_bool(env_fake_boot, &v)) {
		out->fake_boot = v;
	}
	if (rw_bb26_parse_env_bool(env_ap_media, &v)) {
		out->ap_media_stack = v;
	}
	if (rw_bb26_parse_env_bool(env_block_resets, &v)) {
		out->block_resets = v;
	}
	if (rw_bb26_parse_env_bool(env_panic_on_reset, &v)) {
		out->disable_panic_on_reset = !v;
	}
}

static bool
rw_bb26_decode_adrp_x8(uint64_t pc, uint32_t insn, uint64_t *out_page)
{
	if (out_page == NULL) {
		return false;
	}
	/* ADRP: op=1 (bit 31), bits[28:24]=10000 -> (insn & 0x9F000000) == 0x90000000, Rd == x8 */
	if ((insn & 0x9F00001Fu) != 0x90000008u) {
		return false;
	}
	uint32_t immlo = (insn >> 29) & 0x3u;
	uint32_t immhi = (insn >> 5) & 0x7FFFFu;
	uint32_t imm21 = (immhi << 2) | immlo;
	int64_t simm = (imm21 & (1u << 20)) != 0u ? (int64_t)((uint64_t)imm21 | ~0x1FFFFFuLL) : (int64_t)imm21;
	uint64_t base_page = pc & ~0xFFFuLL;
	uint64_t delta = (uint64_t)simm * 4096uLL;
	*out_page = base_page + delta;
	return true;
}

/*
 * Strictly decode the 23G90 libTelephonyCapabilities cached-boolean prologue:
 *   [0] adrp   x8, <guard_page>
 *   [1] add    x8, x8, #<guard_off>   (64-bit, sh=0)
 *   [2] ldaprb w8, [x8]               (0x38bfc108)
 *   [3] tbz    w8, #0, <init_label>   (forward branch)
 *   [4] adrp   x8, <flag_page>
 *   [5] ldrb   w0, [x8, #<flag_off>]
 *   [6] ret                           (0xd65f03c0)
 */
static bool
rw_bb26_decode_cap_bool_cache(uint64_t fn_pc, const uint32_t insns[RW_BB26_CAP_PROLOGUE_INSNS],
    rw_bb26_cap_cache_t *out)
{
	uint64_t guard_page = 0;
	uint64_t flag_page = 0;
	uint64_t guard_addr;
	uint64_t flag_addr;
	uint64_t span;

	if (fn_pc == 0u || (fn_pc & 3u) != 0u || insns == NULL || out == NULL) {
		return false;
	}

	/* [0] adrp x8, <guard_page> */
	if (!rw_bb26_decode_adrp_x8(fn_pc, insns[0], &guard_page)) {
		return false;
	}
	/* [1] add x8, x8, #imm12 (sf=1, op=0, S=0, sh=0, Rn=8, Rd=8) */
	if ((insns[1] & 0xFFC003FFu) != 0x91000108u) {
		return false;
	}
	uint32_t guard_off = (insns[1] >> 10) & 0xFFFu;

	/* [2] ldaprb w8, [x8] */
	if (insns[2] != 0x38BFC108u) {
		return false;
	}
	/* [3] tbz w8, #0, #imm14 (b5=0, op=0, b40=0, Rt=8, positive forward offset) */
	if ((insns[3] & 0xFFF8001Fu) != 0x36000008u) {
		return false;
	}
	uint32_t tbz_imm14 = (insns[3] >> 5) & 0x3FFFu;
	if (tbz_imm14 == 0u || (tbz_imm14 & 0x2000u) != 0u) {
		return false;
	}

	/* [4] adrp x8, <flag_page> */
	if (!rw_bb26_decode_adrp_x8(fn_pc + 16u, insns[4], &flag_page)) {
		return false;
	}
	/* [5] ldrb w0, [x8, #imm12] (unsigned offset, Rn=8, Rt=0) */
	if ((insns[5] & 0xFFC003FFu) != 0x39400100u) {
		return false;
	}
	uint32_t flag_off = (insns[5] >> 10) & 0xFFFu;

	/* [6] ret */
	if (insns[6] != 0xD65F03C0u) {
		return false;
	}

	guard_addr = guard_page + guard_off;
	flag_addr = flag_page + flag_off;
	if (guard_addr == 0u || flag_addr == 0u || guard_addr == flag_addr) {
		return false;
	}
	span = guard_addr > flag_addr ? (guard_addr - flag_addr) : (flag_addr - guard_addr);
	if (span > RW_BB26_CAP_MAX_DATA_SPAN) {
		return false;
	}

	out->guard_addr = guard_addr;
	out->flag_addr = flag_addr;
	return true;
}

static bool
rw_bb26_apply_cap_override_raw(volatile uint8_t *guard_ptr, volatile uint8_t *flag_ptr, uint8_t desired)
{
	if (guard_ptr == NULL || flag_ptr == NULL) {
		return false;
	}
	if ((__atomic_load_n(guard_ptr, __ATOMIC_ACQUIRE) & 1u) == 0u) {
		return false;
	}
	__atomic_store_n(flag_ptr, desired ? (uint8_t)1u : (uint8_t)0u, __ATOMIC_RELEASE);
	return true;
}

static bool
rw_bb26_is_use_ap_media_cstr(const char *s)
{
	return s != NULL && s[0] == 'U' && strcmp(s, RW_BB26_USE_AP_MEDIA_KEY) == 0;
}

static bool
rw_bb26_is_use_ap_media_bytes(const uint8_t *bytes, size_t len)
{
	return bytes != NULL && len == RW_BB26_USE_AP_MEDIA_LEN && bytes[0] == (uint8_t)'U' &&
	    memcmp(bytes, RW_BB26_USE_AP_MEDIA_KEY, RW_BB26_USE_AP_MEDIA_LEN) == 0;
}

#ifndef RW_BB26_HOST_TEST

/* -------------------------------------------------------------------------
 * iOS 26 (arm64e) runtime logging, capability cache overrides & interpose
 * ------------------------------------------------------------------------- */

#define RW_BB26_LOG_CAP_BYTES (64u * 1024u)

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static size_t g_log_bytes;
static int g_log_fd = -2;

static bool g_bb26_active;
static int g_ap_media_active;
static CFStringRef g_ap_media_key;
static int g_ap_media_set_logged;
static int g_ap_media_get_logged;

static void
bb_log(const char *fmt, ...)
{
	char line[320];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n <= 0) {
		return;
	}
	if (n > (int)sizeof(line) - 1) {
		n = (int)sizeof(line) - 1;
	}

	pthread_mutex_lock(&g_log_lock);
	if (g_log_bytes < RW_BB26_LOG_CAP_BYTES) {
		if (g_log_fd == -2) {
			struct stat st;
			if (fstat(2, &st) == 0 && S_ISREG(st.st_mode)) {
				g_log_fd = -1;
			} else {
				g_log_fd = open("/tmp/hakios_bb26.log", O_WRONLY | O_CREAT | O_APPEND, 0666);
			}
		}
		(void)write(2, line, (size_t)n);
		if (g_log_fd >= 0) {
			(void)write(g_log_fd, line, (size_t)n);
		}
		g_log_bytes += (size_t)n;
	}
	pthread_mutex_unlock(&g_log_lock);
}

#define DYLD_INTERPOSE(_replacement, _replacee) \
	__attribute__((used)) static struct { \
		const void *replacement; \
		const void *replacee; \
	} _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
		(const void *)(uintptr_t)&_replacement, \
		(const void *)(uintptr_t)&_replacee \
	};

static CFStringRef
rw_CFStringCreateWithCString(CFAllocatorRef alloc, const char *cStr, CFStringEncoding encoding)
{
	if (__builtin_expect(__atomic_load_n(&g_ap_media_active, __ATOMIC_ACQUIRE) != 0 &&
	    rw_bb26_is_use_ap_media_cstr(cStr), 0)) {
		CFStringRef k = g_ap_media_key;
		if (k != NULL) {
			return (CFStringRef)CFRetain(k);
		}
	}
	return CFStringCreateWithCString(alloc, cStr, encoding);
}
DYLD_INTERPOSE(rw_CFStringCreateWithCString, CFStringCreateWithCString)

static CFStringRef
rw_CFStringCreateWithBytesNoCopy(CFAllocatorRef alloc, const UInt8 *bytes, CFIndex numBytes,
    CFStringEncoding encoding, Boolean isExternalRepresentation, CFAllocatorRef contentsDeallocator)
{
	if (__builtin_expect(__atomic_load_n(&g_ap_media_active, __ATOMIC_ACQUIRE) != 0 &&
	    contentsDeallocator == kCFAllocatorNull && numBytes == (CFIndex)RW_BB26_USE_AP_MEDIA_LEN &&
	    rw_bb26_is_use_ap_media_bytes(bytes, (size_t)numBytes), 0)) {
		CFStringRef k = g_ap_media_key;
		if (k != NULL) {
			return (CFStringRef)CFRetain(k);
		}
	}
	return CFStringCreateWithBytesNoCopy(alloc, bytes, numBytes, encoding, isExternalRepresentation,
	    contentsDeallocator);
}
DYLD_INTERPOSE(rw_CFStringCreateWithBytesNoCopy, CFStringCreateWithBytesNoCopy)

static void
rw_CFDictionarySetValue(CFMutableDictionaryRef theDict, const void *key, const void *value)
{
	if (__builtin_expect(__atomic_load_n(&g_ap_media_active, __ATOMIC_ACQUIRE) != 0 &&
	    value == kCFBooleanFalse && key != NULL && key == (const void *)g_ap_media_key, 0)) {
		value = kCFBooleanTrue;
		if (__atomic_exchange_n(&g_ap_media_set_logged, 1, __ATOMIC_RELAXED) == 0) {
			bb_log("hakios-bb: forced UseAPMediaStack=true on CFDictionarySetValue\n");
		}
	}
	CFDictionarySetValue(theDict, key, value);
}
DYLD_INTERPOSE(rw_CFDictionarySetValue, CFDictionarySetValue)

static const void *
rw_CFDictionaryGetValue(CFDictionaryRef theDict, const void *key)
{
	const void *val = CFDictionaryGetValue(theDict, key);
	if (__builtin_expect(__atomic_load_n(&g_ap_media_active, __ATOMIC_ACQUIRE) != 0 &&
	    val == kCFBooleanFalse && key != NULL && key == (const void *)g_ap_media_key, 0)) {
		if (__atomic_exchange_n(&g_ap_media_get_logged, 1, __ATOMIC_RELAXED) == 0) {
			bb_log("hakios-bb: forced UseAPMediaStack=true on CFDictionaryGetValue\n");
		}
		return kCFBooleanTrue;
	}
	return val;
}
DYLD_INTERPOSE(rw_CFDictionaryGetValue, CFDictionaryGetValue)

static Boolean
rw_CFDictionaryGetValueIfPresent(CFDictionaryRef theDict, const void *key, const void **value)
{
	Boolean ok = CFDictionaryGetValueIfPresent(theDict, key, value);
	if (__builtin_expect(ok && __atomic_load_n(&g_ap_media_active, __ATOMIC_ACQUIRE) != 0 &&
	    value != NULL && *value == kCFBooleanFalse && key != NULL && key == (const void *)g_ap_media_key, 0)) {
		*value = kCFBooleanTrue;
		if (__atomic_exchange_n(&g_ap_media_get_logged, 1, __ATOMIC_RELAXED) == 0) {
			bb_log("hakios-bb: forced UseAPMediaStack=true on CFDictionaryGetValueIfPresent\n");
		}
	}
	return ok;
}
DYLD_INTERPOSE(rw_CFDictionaryGetValueIfPresent, CFDictionaryGetValueIfPresent)

static void
rw_bb26_override_capability_bool(const char *dlsym_name, const char *label, uint8_t desired)
{
	void *sym = dlsym(RTLD_DEFAULT, dlsym_name);
	if (sym == NULL) {
		bb_log("hakios-bb: %s not loaded in this process (skipped)\n", label);
		return;
	}

	uintptr_t fn_pc = (uintptr_t)ptrauth_strip(sym, ptrauth_key_function_pointer);
	uint32_t insns[RW_BB26_CAP_PROLOGUE_INSNS];
	memcpy(insns, (const void *)fn_pc, sizeof(insns));

	rw_bb26_cap_cache_t cache;
	if (!rw_bb26_decode_cap_bool_cache((uint64_t)fn_pc, insns, &cache)) {
		bb_log("hakios-bb: %s prologue mismatch at %p (refusing unsafe write)\n", label, (void *)fn_pc);
		return;
	}

	typedef uint8_t (*cap_bool_fn_t)(void);
	cap_bool_fn_t fn = (cap_bool_fn_t)sym;
	uint8_t before = fn();

	if (!rw_bb26_apply_cap_override_raw((volatile uint8_t *)(uintptr_t)cache.guard_addr,
	    (volatile uint8_t *)(uintptr_t)cache.flag_addr, desired)) {
		bb_log("hakios-bb: %s guard uninitialized at 0x%llx (skipped)\n", label,
		    (unsigned long long)cache.guard_addr);
		return;
	}

	uint8_t after = fn();
	bb_log("hakios-bb: %s %u -> %u (flag=0x%llx guard=0x%llx)\n", label, (unsigned)before, (unsigned)after,
	    (unsigned long long)cache.flag_addr, (unsigned long long)cache.guard_addr);
}

__attribute__((constructor))
static void
rw_bb26_init(void)
{
	const char *prog = getprogname();
	if (!rw_bb26_is_target_process(prog)) {
		return;
	}
	g_bb26_active = true;

	char bootargs[1024];
	size_t len = sizeof(bootargs) - 1u;
	bootargs[0] = '\0';
	if (sysctlbyname("kern.bootargs", bootargs, &len, NULL, 0) == 0 && len < sizeof(bootargs)) {
		bootargs[len] = '\0';
	} else {
		bootargs[0] = '\0';
	}

	rw_bb26_policy_t pol;
	rw_bb26_resolve_policy(bootargs, getenv("HAKIOS_BB_FAKE_BOOT"), getenv("HAKIOS_BB_AP_MEDIA"),
	    getenv("HAKIOS_BB_BLOCK_RESETS"), getenv("HAKIOS_BB_PANIC_ON_RESET"), &pol);

	bb_log("hakios-bb: init proc=%s pid=%d fake_boot=%d ap_media=%d block_resets=%d no_reset_panic=%d\n",
	    prog, (int)getpid(), (int)pol.fake_boot, (int)pol.ap_media_stack, (int)pol.block_resets,
	    (int)pol.disable_panic_on_reset);

	if (pol.ap_media_stack) {
		g_ap_media_key = CFSTR(RW_BB26_USE_AP_MEDIA_KEY);
		__atomic_store_n(&g_ap_media_active, 1, __ATOMIC_RELEASE);
	}

	if (pol.fake_boot) {
		rw_bb26_override_capability_bool("_ZN12capabilities3abs10shouldBootEv",
		    "capabilities::abs::shouldBoot", 0u);
	}
	if (pol.block_resets) {
		rw_bb26_override_capability_bool("_ZN12capabilities3abs17shouldBlockResetsEv",
		    "capabilities::abs::shouldBlockResets", 1u);
	}
	if (pol.disable_panic_on_reset) {
		rw_bb26_override_capability_bool("_ZN12capabilities3abs26shouldPanicOnBasebandResetEv",
		    "capabilities::abs::shouldPanicOnBasebandReset", 0u);
	}
}

#else /* RW_BB26_HOST_TEST */

/* -------------------------------------------------------------------------
 * Host unit test harness (compiled with -fsanitize=address,undefined)
 * ------------------------------------------------------------------------- */

#define ASSERT_TRUE(cond) \
	do { \
		if (!(cond)) { \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			return 1; \
		} \
	} while (0)

int
main(void)
{
	/* 1. Process gating */
	ASSERT_TRUE(rw_bb26_is_target_process("CommCenter"));
	ASSERT_TRUE(rw_bb26_is_target_process("abm-helper"));
	ASSERT_TRUE(!rw_bb26_is_target_process("SpringBoard"));
	ASSERT_TRUE(!rw_bb26_is_target_process("CommCenter2"));
	ASSERT_TRUE(!rw_bb26_is_target_process("abm-helperd"));
	ASSERT_TRUE(!rw_bb26_is_target_process(""));
	ASSERT_TRUE(!rw_bb26_is_target_process(NULL));

	/* 2. Boot-arg & env policy resolution */
	rw_bb26_policy_t pol;
	rw_bb26_resolve_policy("", NULL, NULL, NULL, NULL, &pol);
	ASSERT_TRUE(pol.fake_boot == true);
	ASSERT_TRUE(pol.ap_media_stack == true);
	ASSERT_TRUE(pol.block_resets == false);
	ASSERT_TRUE(pol.disable_panic_on_reset == true);

	/* Substring collisions and invalid values must be ignored */
	rw_bb26_resolve_policy("xbb_fake_boot=0 bb_fake_boot=01 bb_ap_media=2 bb_block_resets=yes",
	    NULL, NULL, NULL, NULL, &pol);
	ASSERT_TRUE(pol.fake_boot == true);
	ASSERT_TRUE(pol.ap_media_stack == true);
	ASSERT_TRUE(pol.block_resets == false);

	/* Valid boot-args & last-wins semantics */
	rw_bb26_resolve_policy("debug=0x8 bb_fake_boot=0 bb_ap_media=0 bb_block_resets=1 bb_panic_on_reset=1",
	    NULL, NULL, NULL, NULL, &pol);
	ASSERT_TRUE(pol.fake_boot == false);
	ASSERT_TRUE(pol.ap_media_stack == false);
	ASSERT_TRUE(pol.block_resets == true);
	ASSERT_TRUE(pol.disable_panic_on_reset == false);

	rw_bb26_resolve_policy("bb_fake_boot=0 bb_fake_boot=1", NULL, NULL, NULL, NULL, &pol);
	ASSERT_TRUE(pol.fake_boot == true);

	/* Env overrides boot-args */
	rw_bb26_resolve_policy("bb_fake_boot=1 bb_ap_media=1", "0", "false", "1", "true", &pol);
	ASSERT_TRUE(pol.fake_boot == false);
	ASSERT_TRUE(pol.ap_media_stack == false);
	ASSERT_TRUE(pol.block_resets == true);
	ASSERT_TRUE(pol.disable_panic_on_reset == false);

	/* 3. Exact 23G90 libTelephonyCapabilities prologue decoding (real machine words!) */
	rw_bb26_cap_cache_t cache;

	/* capabilities::abs::shouldBoot() @ 0x1cde1bfac -> guard=0x1ed0aa560, flag=0x1ed0aa4ca */
	const uint32_t should_boot_insns[RW_BB26_CAP_PROLOGUE_INSNS] = {
		0xf00f9468u, 0x91158108u, 0x38bfc108u, 0x36000088u,
		0xf00f9468u, 0x39532900u, 0xd65f03c0u
	};
	ASSERT_TRUE(rw_bb26_decode_cap_bool_cache(0x1cde1bfacuLL, should_boot_insns, &cache));
	ASSERT_TRUE(cache.guard_addr == 0x1ed0aa560uLL);
	ASSERT_TRUE(cache.flag_addr == 0x1ed0aa4cauLL);

	/* Verify ASLR slide invariance (+0x24000000 slide) */
	ASSERT_TRUE(rw_bb26_decode_cap_bool_cache(0x1cde1bfacuLL + 0x24000000uLL, should_boot_insns, &cache));
	ASSERT_TRUE(cache.guard_addr == 0x1ed0aa560uLL + 0x24000000uLL);
	ASSERT_TRUE(cache.flag_addr == 0x1ed0aa4cauLL + 0x24000000uLL);

	/* capabilities::abs::shouldBlockResets() @ 0x1cde1c004 -> guard=0x1ed0aa568, flag=0x1ed0aa4cb */
	const uint32_t block_resets_insns[RW_BB26_CAP_PROLOGUE_INSNS] = {
		0xd00f9468u, 0x9115a108u, 0x38bfc108u, 0x36000088u,
		0xd00f9468u, 0x39532d00u, 0xd65f03c0u
	};
	ASSERT_TRUE(rw_bb26_decode_cap_bool_cache(0x1cde1c004uLL, block_resets_insns, &cache));
	ASSERT_TRUE(cache.guard_addr == 0x1ed0aa568uLL);
	ASSERT_TRUE(cache.flag_addr == 0x1ed0aa4cbuLL);

	/* capabilities::abs::shouldPanicOnBasebandReset() @ 0x1cde1c300 -> guard=0x1ed0aa590, flag=0x1ed0aa4ce */
	const uint32_t panic_reset_insns[RW_BB26_CAP_PROLOGUE_INSNS] = {
		0xd00f9468u, 0x91164108u, 0x38bfc108u, 0x36000088u,
		0xd00f9468u, 0x39533900u, 0xd65f03c0u
	};
	ASSERT_TRUE(rw_bb26_decode_cap_bool_cache(0x1cde1c300uLL, panic_reset_insns, &cache));
	ASSERT_TRUE(cache.guard_addr == 0x1ed0aa590uLL);
	ASSERT_TRUE(cache.flag_addr == 0x1ed0aa4ceuLL);

	/* Negative ADRP displacement test (simulating data page below text page) */
	uint32_t neg_adrp_insns[RW_BB26_CAP_PROLOGUE_INSNS];
	memcpy(neg_adrp_insns, should_boot_insns, sizeof(neg_adrp_insns));
	/* ADRP x8, -1 page: imm21 = 0x1fffff -> immlo=3 (0x60000000), immhi=0x7ffff (0x00ffffe0) -> 0xf0ffffe8 */
	neg_adrp_insns[0] = 0xf0ffffe8u;
	neg_adrp_insns[4] = 0xf0ffffe8u;
	ASSERT_TRUE(rw_bb26_decode_cap_bool_cache(0x100010000uLL, neg_adrp_insns, &cache));
	ASSERT_TRUE(cache.guard_addr == 0x10000f560uLL);
	ASSERT_TRUE(cache.flag_addr == 0x10000f4cauLL);

	/* Reject corrupted/tampered prologues */
	for (size_t i = 0; i < RW_BB26_CAP_PROLOGUE_INSNS; i++) {
		uint32_t bad[RW_BB26_CAP_PROLOGUE_INSNS];
		memcpy(bad, should_boot_insns, sizeof(bad));
		bad[i] = 0xd503201fu; /* NOP */
		ASSERT_TRUE(!rw_bb26_decode_cap_bool_cache(0x1cde1bfacuLL, bad, &cache));
	}
	ASSERT_TRUE(!rw_bb26_decode_cap_bool_cache(0x1cde1bfaduLL, should_boot_insns, &cache)); /* unaligned PC */
	ASSERT_TRUE(!rw_bb26_decode_cap_bool_cache(0uLL, should_boot_insns, &cache));

	/* 4. Atomic guard + flag override semantics */
	uint8_t sim_guard = 0u;
	uint8_t sim_flag = 1u;
	ASSERT_TRUE(!rw_bb26_apply_cap_override_raw(&sim_guard, &sim_flag, 0u)); /* uninitialized guard refused */
	ASSERT_TRUE(sim_flag == 1u);
	sim_guard = 1u;
	ASSERT_TRUE(rw_bb26_apply_cap_override_raw(&sim_guard, &sim_flag, 0u));
	ASSERT_TRUE(sim_flag == 0u);
	ASSERT_TRUE(rw_bb26_apply_cap_override_raw(&sim_guard, &sim_flag, 1u));
	ASSERT_TRUE(sim_flag == 1u);

	/* 5. UseAPMediaStack matchers */
	ASSERT_TRUE(rw_bb26_is_use_ap_media_cstr("UseAPMediaStack"));
	ASSERT_TRUE(!rw_bb26_is_use_ap_media_cstr("useAPMediaStack"));
	ASSERT_TRUE(!rw_bb26_is_use_ap_media_cstr("UseAPMediaStack2"));
	ASSERT_TRUE(!rw_bb26_is_use_ap_media_cstr("UseAPMediaStac"));
	ASSERT_TRUE(!rw_bb26_is_use_ap_media_cstr(""));
	ASSERT_TRUE(!rw_bb26_is_use_ap_media_cstr(NULL));

	const uint8_t ok_bytes[] = "UseAPMediaStack";
	ASSERT_TRUE(rw_bb26_is_use_ap_media_bytes(ok_bytes, 15u));
	ASSERT_TRUE(!rw_bb26_is_use_ap_media_bytes(ok_bytes, 14u));
	ASSERT_TRUE(!rw_bb26_is_use_ap_media_bytes(ok_bytes, 16u));
	ASSERT_TRUE(!rw_bb26_is_use_ap_media_bytes(NULL, 15u));

	printf("[PASS] inject_bb26 host unit tests (all 5 suites, ASan+UBSan clean)\n");
	return 0;
}

#endif /* RW_BB26_HOST_TEST */
