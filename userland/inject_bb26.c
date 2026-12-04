/*
 * libredwood26_bb.dylib (userland/inject_bb26.c + userland/inject_bb26_cxx.cpp):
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
 *   3. AP Media Stack (default ON in CommCenter; disable with bb_ap_media=0 or HAKIOS_BB_AP_MEDIA=0):
 *      - In 23G90, Default.bundle/overrides_V53_V54_V57.plist sets
 *        IMSConfig/Media/VoiceOnAP/EnableAPOnlyMode = False, flipping both CommCenter's
 *        usingBaseband=1 and libIPTelephony's StackConfig+0x140 -> kRTPStackTypeBaseband.
 *      - Because CommCenter is a standalone Mach-O outside the dyld shared cache, its plist
 *        parsing, carrier-bundle merging, and shouldUseAPMediaStack calls go through
 *        CommCenter's own __DATA_CONST,__auth_got (never bypassed by DSC direct branch islands)
 *        while VerifyCarrierBundleSignature continues verifying untouched on-disk bundles.
 *      - 4 cold-path DYLD_INTERPOSE hooks (active ONLY in CommCenter):
 *          a. CFPropertyListCreateWithData  (CoreFoundation, __auth_got 0x101e93498)
 *          b. CFPropertyListCreateWithStream (CoreFoundation, __auth_got 0x101e934a0)
 *          c. dictAfterMergingPlistsAtPath  (/usr/lib/CarrierBundleUtilities.dylib, __auth_got
 *             0x101e8dc40; implemented in inject_bb26_cxx.cpp with ARM64e x8 indirect sret ABI)
 *             -> On any CFDictionary containing a top-level CFDictionary "IMSConfig", returns a
 *                mutable copy setting:
 *                  IMSConfig["Media"]["VoiceOnAP"]["EnableAPOnlyMode"] = true
 *                  IMSConfig["Internal"]["UseAPMediaStack"]            = true
 *                leaving all non-IMSConfig plists untouched (zero copy).
 *          d. sd::IMSSubscriberConfigInterface::shouldUseAPMediaStack(bool, bool, bool)
 *             (/System/Library/Frameworks/CoreTelephony.framework/Support/libCommCenterBase.dylib,
 *              __auth_got 0x101e90300)
 *             -> Returns (isCS ? false : true), covering all 4 CommCenter call sites while
 *                preserving CS fallback behavior.
 *   4. AP RTP BSD-Socket Fallback (Pre-Plan A, default ON in CommCenter; disable with
 *      bb_skywalk=1 or HAKIOS_BB_SKYWALK=1):
 *      - On NX789J, pdp_ip1 uses legacy ifnet TX without a Skywalk flowswitch
 *        ("skip attaching fsw to pdp_ip1 using legacy TX model"), so AVCAudioSession's
 *        Skywalk path fails with err=9.
 *      - Both CommCenter (via __auth_got) and libIPTelephony.dylib (via direct intra-DSC
 *        branch island -> libsystem_featureflags.dylib!_os_feature_enabled_impl @ 0x232f459b8)
 *        query os_feature_enabled(ipTelephony, PSVoiceOnApUseSkywalk).
 *      - Belt #1 (covers ALL intra-DSC callers including libIPTelephony.dylib): set/append
 *        FEATUREFLAGS_DISABLED="ipTelephony/PSVoiceOnApUseSkywalk" (deduped) and strictly
 *        validate the 22-instruction _os_feature_enabled_impl prologue to flip process-private
 *        __DATA_DIRTY g_has_env_overrides=1 if dispatch_once already ran before constructor.
 *      - Belt #2 (covers CommCenter GOT directly): DYLD_INTERPOSE(_os_feature_enabled_impl)
 *        returning false for ("ipTelephony", "PSVoiceOnApUseSkywalk").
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

#define RW_BB26_CAP_PROLOGUE_INSNS  7u
#define RW_BB26_CAP_FRAMED_INSNS    13u
#define RW_BB26_CAP_MAX_DATA_SPAN   0x10000u /* guard & flag live in same __DATA_DIRTY segment */
#define RW_BB26_FF_PROLOGUE_INSNS   22u
#define RW_BB26_FF_MAX_DATA_SPAN    64u      /* g_has_env_overrides (+0x6d0) & g_once (+0x6d8) */
#define RW_BB26_FF_SKYWALK_DOMAIN   "ipTelephony"
#define RW_BB26_FF_SKYWALK_FEATURE  "PSVoiceOnApUseSkywalk"
#define RW_BB26_FF_SKYWALK_ENTRY    "ipTelephony/PSVoiceOnApUseSkywalk"

typedef struct {
	bool fake_boot;
	bool ap_media_stack;
	bool block_resets;
	bool disable_panic_on_reset;
	bool no_esim;
	bool disable_skywalk;
} rw_bb26_policy_t;

typedef struct {
	uint64_t guard_addr;
	uint64_t flag_addr;
} rw_bb26_cap_cache_t;

typedef struct {
	uint64_t guard_addr;
	uint64_t value_addr;
	uint8_t  value_width; /* 4 (ldr w0) or 8 (ldr x0) */
} rw_bb26_cap_scalar_cache_t;

typedef struct {
	uint64_t once_addr;
	uint64_t flag_addr;
} rw_bb26_ff_env_t;

/* -------------------------------------------------------------------------
 * Pure-C helpers (shared between arm64e iOS dylib and host ASan+UBSan tests)
 * ------------------------------------------------------------------------- */

static bool
rw_bb26_is_commcenter(const char *prog)
{
	return prog != NULL && strcmp(prog, "CommCenter") == 0;
}

static bool
rw_bb26_is_target_process(const char *prog)
{
	if (prog == NULL || prog[0] == '\0') {
		return false;
	}
	return rw_bb26_is_commcenter(prog) || strcmp(prog, "abm-helper") == 0;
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
    const char *env_block_resets, const char *env_panic_on_reset, const char *env_no_esim,
    const char *env_skywalk, rw_bb26_policy_t *out)
{
	bool v = false;

	if (out == NULL) {
		return;
	}
	out->fake_boot = true;
	out->ap_media_stack = true;
	out->block_resets = false;
	out->disable_panic_on_reset = true;
	out->no_esim = true;
	out->disable_skywalk = true;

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
	if (rw_bb26_parse_bootarg_bool(bootargs, "bb_no_esim", &v)) {
		out->no_esim = v;
	}
	if (rw_bb26_parse_bootarg_bool(bootargs, "bb_skywalk", &v)) {
		out->disable_skywalk = !v;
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
	if (rw_bb26_parse_env_bool(env_no_esim, &v)) {
		out->no_esim = v;
	}
	if (rw_bb26_parse_env_bool(env_skywalk, &v)) {
		out->disable_skywalk = !v;
	}
}

static bool
rw_bb26_should_disable_skywalk_ff(bool active, const char *domain, const char *feature)
{
	if (!active || domain == NULL || feature == NULL) {
		return false;
	}
	return domain[0] == 'i' && feature[0] == 'P' &&
	    strcmp(domain, RW_BB26_FF_SKYWALK_DOMAIN) == 0 &&
	    strcmp(feature, RW_BB26_FF_SKYWALK_FEATURE) == 0;
}

/*
 * Build a colon-separated FEATUREFLAGS_DISABLED value containing `entry` without
 * introducing duplicates (libsystem_featureflags logs a warning on duplicate tokens).
 */
static bool
rw_bb26_append_ff_disabled(const char *existing, const char *entry, char *out, size_t out_cap)
{
	if (entry == NULL || entry[0] == '\0' || out == NULL || out_cap == 0u) {
		return false;
	}
	size_t entry_len = strlen(entry);
	if (existing == NULL || existing[0] == '\0') {
		if (entry_len + 1u > out_cap) {
			return false;
		}
		memcpy(out, entry, entry_len + 1u);
		return true;
	}

	/* Scan colon-delimited tokens for an exact match to avoid duplicates */
	const char *p = existing;
	while (*p != '\0') {
		const char *sep = strchr(p, ':');
		size_t tok_len = (sep != NULL) ? (size_t)(sep - p) : strlen(p);
		if (tok_len == entry_len && memcmp(p, entry, entry_len) == 0) {
			size_t ex_len = strlen(existing);
			if (ex_len + 1u > out_cap) {
				return false;
			}
			memcpy(out, existing, ex_len + 1u);
			return true;
		}
		if (sep == NULL) {
			break;
		}
		p = sep + 1;
	}

	size_t ex_len = strlen(existing);
	bool need_sep = existing[ex_len - 1u] != ':';
	size_t total = ex_len + (need_sep ? 1u : 0u) + entry_len;
	if (total + 1u > out_cap) {
		return false;
	}
	memcpy(out, existing, ex_len);
	size_t pos = ex_len;
	if (need_sep) {
		out[pos++] = ':';
	}
	memcpy(out + pos, entry, entry_len + 1u);
	return true;
}

static bool
rw_bb26_should_use_ap_media_stack_decide(bool active, bool is_wifi, bool is_ap_only, bool is_cs,
    bool (*orig_fn)(bool, bool, bool))
{
	if (active) {
		return is_cs ? false : true;
	}
	return orig_fn != NULL ? orig_fn(is_wifi, is_ap_only, is_cs) : false;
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

/*
 * Strictly decode the 23G90 libTelephonyCapabilities framed cached-scalar prologue:
 *   [0]  pacibsp                      (0xd503237f)
 *   [1]  stp    x20, x19, [sp, #-32]! (0xa9be4ff4)
 *   [2]  stp    x29, x30, [sp, #16]   (0xa9017bfd)
 *   [3]  add    x29, sp, #16          (0x910043fd)
 *   [4]  adrp   x8, <guard_page>
 *   [5]  add    x8, x8, #<guard_off>
 *   [6]  ldaprb w8, [x8]              (0x38bfc108)
 *   [7]  tbz    w8, #0, <init_label>  (forward branch)
 *   [8]  adrp   x8, <val_page>
 *   [9]  ldr    w0, [x8, #imm12*4]    (width=4) OR ldr x0, [x8, #imm12*8] (width=8)
 *   [10] ldp    x29, x30, [sp, #16]   (0xa9417bfd)
 *   [11] ldp    x20, x19, [sp], #32   (0xa8c24ff4)
 *   [12] retab                        (0xd65f0fff)
 */
static bool
rw_bb26_decode_cap_framed_scalar_cache(uint64_t fn_pc, const uint32_t insns[RW_BB26_CAP_FRAMED_INSNS],
    rw_bb26_cap_scalar_cache_t *out)
{
	uint64_t guard_page = 0;
	uint64_t val_page = 0;
	uint64_t guard_addr;
	uint64_t val_addr;
	uint64_t span;
	uint32_t val_off;
	uint8_t width;

	if (fn_pc == 0u || (fn_pc & 3u) != 0u || insns == NULL || out == NULL) {
		return false;
	}
	if (insns[0] != 0xD503237Fu || insns[1] != 0xA9BE4FF4u ||
	    insns[2] != 0xA9017BFDu || insns[3] != 0x910043FDu) {
		return false;
	}
	if (!rw_bb26_decode_adrp_x8(fn_pc + 16u, insns[4], &guard_page)) {
		return false;
	}
	if ((insns[5] & 0xFFC003FFu) != 0x91000108u) {
		return false;
	}
	uint32_t guard_off = (insns[5] >> 10) & 0xFFFu;
	if (insns[6] != 0x38BFC108u) {
		return false;
	}
	if ((insns[7] & 0xFFF8001Fu) != 0x36000008u) {
		return false;
	}
	uint32_t tbz_imm14 = (insns[7] >> 5) & 0x3FFFu;
	if (tbz_imm14 == 0u || (tbz_imm14 & 0x2000u) != 0u) {
		return false;
	}
	if (!rw_bb26_decode_adrp_x8(fn_pc + 32u, insns[8], &val_page)) {
		return false;
	}
	if ((insns[9] & 0xFFC003FFu) == 0xB9400100u) {
		val_off = ((insns[9] >> 10) & 0xFFFu) * 4u;
		width = 4u;
	} else if ((insns[9] & 0xFFC003FFu) == 0xF9400100u) {
		val_off = ((insns[9] >> 10) & 0xFFFu) * 8u;
		width = 8u;
	} else {
		return false;
	}
	if (insns[10] != 0xA9417BFDu || insns[11] != 0xA8C24FF4u || insns[12] != 0xD65F0FFFu) {
		return false;
	}

	guard_addr = guard_page + guard_off;
	val_addr = val_page + val_off;
	if (guard_addr == 0u || val_addr == 0u || guard_addr == val_addr) {
		return false;
	}
	if ((val_addr & (uint64_t)(width - 1u)) != 0u) {
		return false;
	}
	span = guard_addr > val_addr ? (guard_addr - val_addr) : (val_addr - guard_addr);
	if (span > RW_BB26_CAP_MAX_DATA_SPAN) {
		return false;
	}

	out->guard_addr = guard_addr;
	out->value_addr = val_addr;
	out->value_width = width;
	return true;
}

static bool
rw_bb26_apply_cap_override_scalar(volatile uint8_t *guard_ptr, volatile void *val_ptr,
    uint8_t width, uint64_t desired)
{
	if (guard_ptr == NULL || val_ptr == NULL || (width != 4u && width != 8u)) {
		return false;
	}
	if ((__atomic_load_n(guard_ptr, __ATOMIC_ACQUIRE) & 1u) == 0u) {
		return false;
	}
	if (width == 4u) {
		__atomic_store_n((volatile uint32_t *)val_ptr, (uint32_t)desired, __ATOMIC_RELEASE);
	} else {
		__atomic_store_n((volatile uint64_t *)val_ptr, desired, __ATOMIC_RELEASE);
	}
	return true;
}

/*
 * Strictly decode the 23G90 libsystem_featureflags.dylib!_os_feature_enabled_impl
 * 22-instruction prologue (0x232f459b8) to locate:
 *   - g_once_env_overrides (dispatch_once_t, [13..14]: adrp x8 + ldr x8, [x8, #imm*8])
 *   - g_has_env_overrides  (uint8_t,         [19..20]: adrp x8 + ldrb w8, [x8, #imm])
 * Used solely to activate FEATUREFLAGS_DISABLED for intra-DSC callers (libIPTelephony.dylib)
 * if dispatch_once already completed before our constructor executed.
 */
static bool
rw_bb26_decode_ff_env_flag(uint64_t fn_pc, const uint32_t insns[RW_BB26_FF_PROLOGUE_INSNS],
    rw_bb26_ff_env_t *out)
{
	uint64_t canary_page = 0;
	uint64_t once_page = 0;
	uint64_t flag_page = 0;
	uint64_t once_addr;
	uint64_t flag_addr;

	if (fn_pc == 0u || (fn_pc & 3u) != 0u || insns == NULL || out == NULL) {
		return false;
	}
	/* [0..8] exact pacibsp + stack frame + x20/x21 saves */
	if (insns[0] != 0xD503237Fu || insns[1] != 0xD101C3FFu ||
	    insns[2] != 0xA9035FF8u || insns[3] != 0xA90457F6u ||
	    insns[4] != 0xA9054FF4u || insns[5] != 0xA9067BFDu ||
	    insns[6] != 0x910183FDu || insns[7] != 0xAA0103F4u ||
	    insns[8] != 0xAA0003F5u) {
		return false;
	}
	/* [9..12] stack protector guard load & spill */
	if (!rw_bb26_decode_adrp_x8(fn_pc + 9u * 4u, insns[9], &canary_page)) {
		return false;
	}
	if ((insns[10] & 0xFFC003FFu) != 0xF9400108u || insns[11] != 0xF9400108u ||
	    (insns[12] & 0xFFC003FFu) != 0xF90003E8u) {
		return false;
	}
	/* [13..16] adrp x8; ldr x8, [x8, #once_off]; cmn x8, #1; b.ne <fwd> */
	if (!rw_bb26_decode_adrp_x8(fn_pc + 13u * 4u, insns[13], &once_page)) {
		return false;
	}
	if ((insns[14] & 0xFFC003FFu) != 0xF9400108u || insns[15] != 0xB100051Fu) {
		return false;
	}
	if ((insns[16] & 0xFF00001Fu) != 0x54000001u) {
		return false;
	}
	uint32_t bne_imm19 = (insns[16] >> 5) & 0x7FFFFu;
	if (bne_imm19 == 0u || (bne_imm19 & 0x40000u) != 0u) {
		return false;
	}
	/* [17..18] bl <get_shm>; cbz x0, <fwd> */
	if ((insns[17] & 0xFC000000u) != 0x94000000u ||
	    (insns[18] & 0xFF00001Fu) != 0xB4000000u) {
		return false;
	}
	uint32_t cbz_imm19 = (insns[18] >> 5) & 0x7FFFFu;
	if (cbz_imm19 == 0u || (cbz_imm19 & 0x40000u) != 0u) {
		return false;
	}
	/* [19..21] adrp x8; ldrb w8, [x8, #flag_off]; tbnz w8, #0, <fwd> */
	if (!rw_bb26_decode_adrp_x8(fn_pc + 19u * 4u, insns[19], &flag_page)) {
		return false;
	}
	if ((insns[20] & 0xFFC003FFu) != 0x39400108u ||
	    (insns[21] & 0xFFF8001Fu) != 0x37000008u) {
		return false;
	}
	uint32_t tbnz_imm14 = (insns[21] >> 5) & 0x3FFFu;
	if (tbnz_imm14 == 0u || (tbnz_imm14 & 0x2000u) != 0u) {
		return false;
	}

	uint32_t once_off = ((insns[14] >> 10) & 0xFFFu) * 8u;
	uint32_t flag_off = (insns[20] >> 10) & 0xFFFu;
	once_addr = once_page + once_off;
	flag_addr = flag_page + flag_off;
	if (once_addr == 0u || flag_addr == 0u || (once_addr & 7u) != 0u ||
	    once_addr <= flag_addr || (once_addr - flag_addr) > RW_BB26_FF_MAX_DATA_SPAN) {
		return false;
	}

	out->once_addr = once_addr;
	out->flag_addr = flag_addr;
	return true;
}

/* -------------------------------------------------------------------------
 * Shared runtime state & mock CF shim (for Linux ASan+LSan+UBSan testing)
 * ------------------------------------------------------------------------- */

static int g_ap_media_active;
static uint32_t g_ims_patch_count;
static uint32_t g_verify_bypass_count;
static _Thread_local uint32_t g_cb_verify_depth;

void
rw_bb26_verify_enter(void)
{
	if (g_cb_verify_depth < UINT32_MAX) {
		g_cb_verify_depth++;
	}
}

void
rw_bb26_verify_leave(void)
{
	if (g_cb_verify_depth > 0u) {
		g_cb_verify_depth--;
	}
}

bool
rw_bb26_in_cb_verify(void)
{
	return g_cb_verify_depth > 0u;
}

#ifdef RW_BB26_HOST_TEST

#include <pthread.h>
#include <stdarg.h>

typedef unsigned long CFTypeID;
typedef long CFIndex;
typedef const void *CFTypeRef;
typedef const void *CFAllocatorRef;
typedef struct mock_cf_obj *CFStringRef;
typedef struct mock_cf_obj *CFBooleanRef;
typedef struct mock_cf_obj *CFDictionaryRef;
typedef struct mock_cf_obj *CFMutableDictionaryRef;

#define kCFAllocatorDefault ((CFAllocatorRef)NULL)

enum {
	MOCK_CF_TYPE_STRING = 1,
	MOCK_CF_TYPE_BOOL = 2,
	MOCK_CF_TYPE_DICT = 3,
};

typedef struct {
	CFStringRef key;
	CFTypeRef val;
} mock_cf_kv_t;

struct mock_cf_obj {
	CFTypeID type_id;
	int refcount;
	bool immortal;
	const char *str_val;
	bool bool_val;
	mock_cf_kv_t *entries;
	size_t count;
	size_t cap;
};

static int g_mock_cf_live_objs;
static struct mock_cf_obj g_mock_true = { MOCK_CF_TYPE_BOOL, 1, true, NULL, true, NULL, 0, 0 };
static struct mock_cf_obj g_mock_false = { MOCK_CF_TYPE_BOOL, 1, true, NULL, false, NULL, 0, 0 };
static const int kCFTypeDictionaryKeyCallBacks = 1;
static const int kCFTypeDictionaryValueCallBacks = 1;

#define kCFBooleanTrue ((CFBooleanRef)&g_mock_true)
#define kCFBooleanFalse ((CFBooleanRef)&g_mock_false)

static struct mock_cf_obj g_mock_str_pool[32];
static size_t g_mock_str_pool_used;

static CFStringRef
mock_cfstr(const char *s)
{
	for (size_t i = 0; i < g_mock_str_pool_used; i++) {
		if (strcmp(g_mock_str_pool[i].str_val, s) == 0) {
			return &g_mock_str_pool[i];
		}
	}
	if (g_mock_str_pool_used >= 32u) {
		abort();
	}
	struct mock_cf_obj *o = &g_mock_str_pool[g_mock_str_pool_used++];
	o->type_id = MOCK_CF_TYPE_STRING;
	o->refcount = 1;
	o->immortal = true;
	o->str_val = s;
	return o;
}

#define CFSTR(s) mock_cfstr(s)

static CFTypeID
CFGetTypeID(CFTypeRef cf)
{
	if (cf == NULL) {
		abort();
	}
	return ((const struct mock_cf_obj *)cf)->type_id;
}

static CFTypeID
CFDictionaryGetTypeID(void)
{
	return MOCK_CF_TYPE_DICT;
}

static CFTypeRef
CFRetain(CFTypeRef cf)
{
	if (cf == NULL) {
		abort();
	}
	struct mock_cf_obj *o = (struct mock_cf_obj *)(uintptr_t)cf;
	if (!o->immortal) {
		if (o->refcount <= 0) {
			abort();
		}
		o->refcount++;
	}
	return cf;
}

static void
CFRelease(CFTypeRef cf)
{
	if (cf == NULL) {
		abort();
	}
	struct mock_cf_obj *o = (struct mock_cf_obj *)(uintptr_t)cf;
	if (o->immortal) {
		return;
	}
	if (o->refcount <= 0) {
		abort();
	}
	o->refcount--;
	if (o->refcount == 0) {
		if (o->type_id == MOCK_CF_TYPE_DICT) {
			for (size_t i = 0; i < o->count; i++) {
				CFRelease(o->entries[i].key);
				CFRelease(o->entries[i].val);
			}
			free(o->entries);
		}
		free(o);
		g_mock_cf_live_objs--;
	}
}

static CFMutableDictionaryRef
CFDictionaryCreateMutable(CFAllocatorRef alloc, CFIndex capacity, const void *kcb, const void *vcb)
{
	(void)alloc;
	(void)capacity;
	(void)kcb;
	(void)vcb;
	struct mock_cf_obj *d = (struct mock_cf_obj *)calloc(1, sizeof(*d));
	if (d == NULL) {
		return NULL;
	}
	d->type_id = MOCK_CF_TYPE_DICT;
	d->refcount = 1;
	d->immortal = false;
	g_mock_cf_live_objs++;
	return d;
}

static void
CFDictionarySetValue(CFMutableDictionaryRef dict, const void *key, const void *val)
{
	if (dict == NULL || key == NULL || val == NULL) {
		abort();
	}
	CFStringRef ks = (CFStringRef)(uintptr_t)key;
	for (size_t i = 0; i < dict->count; i++) {
		if (strcmp(dict->entries[i].key->str_val, ks->str_val) == 0) {
			CFTypeRef old = dict->entries[i].val;
			dict->entries[i].val = CFRetain(val);
			CFRelease(old);
			return;
		}
	}
	if (dict->count == dict->cap) {
		size_t ncap = dict->cap == 0 ? 4u : dict->cap * 2u;
		mock_cf_kv_t *ne = (mock_cf_kv_t *)realloc(dict->entries, ncap * sizeof(*ne));
		if (ne == NULL) {
			abort();
		}
		dict->entries = ne;
		dict->cap = ncap;
	}
	dict->entries[dict->count].key = (CFStringRef)(uintptr_t)CFRetain(key);
	dict->entries[dict->count].val = CFRetain(val);
	dict->count++;
}

static CFMutableDictionaryRef
CFDictionaryCreateMutableCopy(CFAllocatorRef alloc, CFIndex capacity, CFDictionaryRef src)
{
	if (src == NULL || src->type_id != MOCK_CF_TYPE_DICT) {
		abort();
	}
	CFMutableDictionaryRef dst = CFDictionaryCreateMutable(alloc, capacity, &kCFTypeDictionaryKeyCallBacks,
	    &kCFTypeDictionaryValueCallBacks);
	if (dst == NULL) {
		return NULL;
	}
	for (size_t i = 0; i < src->count; i++) {
		CFDictionarySetValue(dst, src->entries[i].key, src->entries[i].val);
	}
	return dst;
}

static const void *
CFDictionaryGetValue(CFDictionaryRef dict, const void *key)
{
	if (dict == NULL || dict->type_id != MOCK_CF_TYPE_DICT || key == NULL) {
		return NULL;
	}
	CFStringRef ks = (CFStringRef)(uintptr_t)key;
	for (size_t i = 0; i < dict->count; i++) {
		if (strcmp(dict->entries[i].key->str_val, ks->str_val) == 0) {
			return dict->entries[i].val;
		}
	}
	return NULL;
}

static char g_mock_last_log[320];

__attribute__((format(printf, 1, 2)))
static void
bb_log(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	(void)vsnprintf(g_mock_last_log, sizeof(g_mock_last_log), fmt, ap);
	va_end(ap);
}

#else /* !RW_BB26_HOST_TEST */

/* -------------------------------------------------------------------------
 * iOS 26 (arm64e) runtime logging (D4-2 hardened)
 * ------------------------------------------------------------------------- */

#define RW_BB26_LOG_CAP_BYTES (64u * 1024u)

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static size_t g_log_bytes;
static int g_log_fd = -2;
static bool g_bb26_active;
static int g_disable_skywalk_active;
static uint32_t g_should_ap_count;
static uint32_t g_skywalk_ff_count;

__attribute__((format(printf, 1, 2)))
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
				g_log_fd = open("/tmp/hakios_bb26.log",
				    O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0644);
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

#endif /* RW_BB26_HOST_TEST */

/* -------------------------------------------------------------------------
 * D4-1 Core IMSConfig plist mutator (shared across C, C++, and host tests)
 *
 * Ownership contract:
 *   Takes ownership of an owned (+1) CFTypeRef `plist` and returns an owned (+1)
 *   CFTypeRef. Non-IMSConfig plists are returned verbatim with zero allocation.
 * ------------------------------------------------------------------------- */

static CFMutableDictionaryRef
rw_bb26_clone_or_create_subdict(CFDictionaryRef parent, CFStringRef key)
{
	CFTypeRef existing = CFDictionaryGetValue(parent, key);
	if (existing != NULL && CFGetTypeID(existing) == CFDictionaryGetTypeID()) {
		return CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, (CFDictionaryRef)existing);
	}
	return CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
	    &kCFTypeDictionaryValueCallBacks);
}

CFTypeRef
rw_bb26_patch_ims_config_plist(CFTypeRef plist, const char *src)
{
	if (__builtin_expect(plist == NULL || __atomic_load_n(&g_ap_media_active, __ATOMIC_ACQUIRE) == 0, 1)) {
		return plist;
	}
	/*
	 * CRITICAL: CarrierBundleUtilities.dylib!VerifyCarrierBundleSignature() hashes .plist
	 * files by reading them via CFPropertyListCreateWithStream() -> CFPropertyListCreateData()
	 * (DSC __AUTH_CONST GOT slot interposed process-wide by dyld). Mutating IMSConfig while
	 * signature verification is active on this thread invalidates Apple's ECDSA signature
	 * (-67808) and blocks CarrierBundle loading (kValidCarrierBundle=0). Pass through untouched.
	 */
	if (__builtin_expect(g_cb_verify_depth > 0u, 0)) {
		uint32_t bcnt = __atomic_add_fetch(&g_verify_bypass_count, 1u, __ATOMIC_RELAXED);
		if (bcnt <= 4u) {
			bb_log("hakios-bb: skip IMSConfig patch during CarrierBundle verify (src=%s depth=%u count=%u)\n",
			    src != NULL ? src : "?", (unsigned)g_cb_verify_depth, bcnt);
		}
		return plist;
	}
	if (CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
		return plist;
	}

	CFDictionaryRef root = (CFDictionaryRef)plist;
	CFTypeRef orig_ims = CFDictionaryGetValue(root, CFSTR("IMSConfig"));
	if (orig_ims == NULL || CFGetTypeID(orig_ims) != CFDictionaryGetTypeID()) {
		return plist;
	}

	CFMutableDictionaryRef root_mut = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, root);
	if (root_mut == NULL) {
		return plist;
	}
	CFMutableDictionaryRef ims_mut = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0,
	    (CFDictionaryRef)orig_ims);
	if (ims_mut == NULL) {
		CFRelease(root_mut);
		return plist;
	}

	CFMutableDictionaryRef media_mut = rw_bb26_clone_or_create_subdict(ims_mut, CFSTR("Media"));
	CFMutableDictionaryRef voap_mut = media_mut != NULL
	    ? rw_bb26_clone_or_create_subdict(media_mut, CFSTR("VoiceOnAP"))
	    : NULL;
	CFMutableDictionaryRef int_mut = rw_bb26_clone_or_create_subdict(ims_mut, CFSTR("Internal"));

	if (media_mut == NULL || voap_mut == NULL || int_mut == NULL) {
		if (int_mut != NULL) {
			CFRelease(int_mut);
		}
		if (voap_mut != NULL) {
			CFRelease(voap_mut);
		}
		if (media_mut != NULL) {
			CFRelease(media_mut);
		}
		CFRelease(ims_mut);
		CFRelease(root_mut);
		return plist;
	}

	/* 1. Override Default.bundle/overrides_V53_V54_V57.plist EnableAPOnlyMode = False -> True */
	CFDictionarySetValue(voap_mut, CFSTR("EnableAPOnlyMode"), kCFBooleanTrue);
	CFDictionarySetValue(media_mut, CFSTR("VoiceOnAP"), voap_mut);
	CFRelease(voap_mut);
	CFDictionarySetValue(ims_mut, CFSTR("Media"), media_mut);
	CFRelease(media_mut);

	/* 2. Override ImsDefaultPrefs UseAPMediaStack = false -> true under IMSConfig/Internal */
	CFDictionarySetValue(int_mut, CFSTR("UseAPMediaStack"), kCFBooleanTrue);
	CFDictionarySetValue(ims_mut, CFSTR("Internal"), int_mut);
	CFRelease(int_mut);

	CFDictionarySetValue(root_mut, CFSTR("IMSConfig"), ims_mut);
	CFRelease(ims_mut);

	/* Release caller's original (+1) plist now that root_mut (+1) replaces it */
	CFRelease(plist);

	uint32_t cnt = __atomic_add_fetch(&g_ims_patch_count, 1u, __ATOMIC_RELAXED);
	bb_log("hakios-bb: patched IMSConfig plist (src=%s count=%u EnableAPOnlyMode=true UseAPMediaStack=true)\n",
	    src != NULL ? src : "?", cnt);
	return root_mut;
}

#ifndef RW_BB26_HOST_TEST

/* -------------------------------------------------------------------------
 * iOS 26 (arm64e) 3 cold-path C DYLD_INTERPOSE hooks
 * (4th hook, dictAfterMergingPlistsAtPath x8-sret, lives in inject_bb26_cxx.cpp)
 * ------------------------------------------------------------------------- */

#define DYLD_INTERPOSE(_replacement, _replacee) \
	__attribute__((used)) static const struct { \
		const void *replacement; \
		const void *replacee; \
	} _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
		(const void *)(uintptr_t)&_replacement, \
		(const void *)(uintptr_t)&_replacee \
	};

static CFPropertyListRef
rw_CFPropertyListCreateWithData(CFAllocatorRef allocator, CFDataRef data, CFOptionFlags options,
    CFPropertyListFormat *format, CFErrorRef *error)
{
	CFPropertyListRef pl = CFPropertyListCreateWithData(allocator, data, options, format, error);
	return rw_bb26_patch_ims_config_plist(pl, "CFPropertyListCreateWithData");
}
DYLD_INTERPOSE(rw_CFPropertyListCreateWithData, CFPropertyListCreateWithData)

static CFPropertyListRef
rw_CFPropertyListCreateWithStream(CFAllocatorRef allocator, CFReadStreamRef stream, CFIndex streamLength,
    CFOptionFlags options, CFPropertyListFormat *format, CFErrorRef *error)
{
	CFPropertyListRef pl = CFPropertyListCreateWithStream(allocator, stream, streamLength, options, format, error);
	return rw_bb26_patch_ims_config_plist(pl, "CFPropertyListCreateWithStream");
}
DYLD_INTERPOSE(rw_CFPropertyListCreateWithStream, CFPropertyListCreateWithStream)

extern bool orig_shouldUseAPMediaStack(bool isWifi, bool isAPOnly, bool isCS)
    __asm__("__ZN2sd28IMSSubscriberConfigInterface21shouldUseAPMediaStackEbbb");

static bool
rw_shouldUseAPMediaStack(bool isWifi, bool isAPOnly, bool isCS)
{
	bool active = __atomic_load_n(&g_ap_media_active, __ATOMIC_ACQUIRE) != 0;
	bool res = rw_bb26_should_use_ap_media_stack_decide(active, isWifi, isAPOnly, isCS,
	    orig_shouldUseAPMediaStack);
	if (__builtin_expect(active, 0)) {
		uint32_t cnt = __atomic_add_fetch(&g_should_ap_count, 1u, __ATOMIC_RELAXED);
		if (cnt <= 4u) {
			bb_log("hakios-bb: shouldUseAPMediaStack(wifi=%d apOnly=%d cs=%d) -> %d (count=%u)\n",
			    (int)isWifi, (int)isAPOnly, (int)isCS, (int)res, cnt);
		}
	}
	return res;
}
DYLD_INTERPOSE(rw_shouldUseAPMediaStack, orig_shouldUseAPMediaStack)

extern bool orig_os_feature_enabled_impl(const char *domain, const char *feature)
    __asm__("__os_feature_enabled_impl");

static bool
rw_os_feature_enabled_impl(const char *domain, const char *feature)
{
	bool active = __atomic_load_n(&g_disable_skywalk_active, __ATOMIC_ACQUIRE) != 0;
	if (__builtin_expect(rw_bb26_should_disable_skywalk_ff(active, domain, feature), 0)) {
		uint32_t cnt = __atomic_add_fetch(&g_skywalk_ff_count, 1u, __ATOMIC_RELAXED);
		if (cnt <= 4u) {
			bb_log("hakios-bb: interpose _os_feature_enabled_impl(%s/%s) -> 0 (count=%u)\n",
			    domain, feature, cnt);
		}
		return false;
	}
	return orig_os_feature_enabled_impl(domain, feature);
}
DYLD_INTERPOSE(rw_os_feature_enabled_impl, orig_os_feature_enabled_impl)

static void
rw_bb26_disable_skywalk_feature_flag(void)
{
	char ff_env[512];

	__atomic_store_n(&g_disable_skywalk_active, 1, __ATOMIC_RELEASE);

	if (rw_bb26_append_ff_disabled(getenv("FEATUREFLAGS_DISABLED"),
	    RW_BB26_FF_SKYWALK_ENTRY, ff_env, sizeof(ff_env))) {
		(void)setenv("FEATUREFLAGS_DISABLED", ff_env, 1);
	} else {
		bb_log("hakios-bb: FEATUREFLAGS_DISABLED buffer too small (interpose only)\n");
	}

	uintptr_t fn_pc = (uintptr_t)ptrauth_strip((const void *)&orig_os_feature_enabled_impl,
	    ptrauth_key_function_pointer);
	uint32_t insns[RW_BB26_FF_PROLOGUE_INSNS];
	memcpy(insns, (const void *)fn_pc, sizeof(insns));

	rw_bb26_ff_env_t ff;
	if (!rw_bb26_decode_ff_env_flag((uint64_t)fn_pc, insns, &ff)) {
		bool after = orig_os_feature_enabled_impl(RW_BB26_FF_SKYWALK_DOMAIN,
		    RW_BB26_FF_SKYWALK_FEATURE);
		bb_log("hakios-bb: PSVoiceOnApUseSkywalk prologue mismatch at %p (after=%u env+interpose)\n",
		    (void *)fn_pc, after ? 1u : 0u);
		return;
	}

	volatile int64_t *once_ptr = (volatile int64_t *)(uintptr_t)ff.once_addr;
	volatile uint8_t *flag_ptr = (volatile uint8_t *)(uintptr_t)ff.flag_addr;
	int64_t once_before = __atomic_load_n(once_ptr, __ATOMIC_ACQUIRE);
	uint8_t flag_before = __atomic_load_n(flag_ptr, __ATOMIC_ACQUIRE);
	bool before = false;
	bool after = false;

	if (once_before == -1) {
		/* dispatch_once already ran before constructor: capture before, activate env path, verify */
		before = orig_os_feature_enabled_impl(RW_BB26_FF_SKYWALK_DOMAIN,
		    RW_BB26_FF_SKYWALK_FEATURE);
		if (flag_before == 0u) {
			__atomic_store_n(flag_ptr, 1u, __ATOMIC_RELEASE);
		}
		after = orig_os_feature_enabled_impl(RW_BB26_FF_SKYWALK_DOMAIN,
		    RW_BB26_FF_SKYWALK_FEATURE);
	} else {
		/* Fresh process: FEATUREFLAGS_DISABLED is already set before dispatch_once runs */
		after = orig_os_feature_enabled_impl(RW_BB26_FF_SKYWALK_DOMAIN,
		    RW_BB26_FF_SKYWALK_FEATURE);
		before = after;
	}
	uint8_t flag_after = __atomic_load_n(flag_ptr, __ATOMIC_ACQUIRE);

	bb_log("hakios-bb: PSVoiceOnApUseSkywalk %u -> %u (once=%lld flag=%u->%u addr=0x%llx)\n",
	    before ? 1u : 0u, after ? 1u : 0u, (long long)once_before,
	    (unsigned)flag_before, (unsigned)flag_after, (unsigned long long)ff.flag_addr);
}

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

static void
rw_bb26_override_capability_scalar(const char *dlsym_name, const char *label, uint8_t expected_width, uint64_t desired)
{
	void *sym = dlsym(RTLD_DEFAULT, dlsym_name);
	if (sym == NULL) {
		bb_log("hakios-bb: %s not loaded in this process (skipped)\n", label);
		return;
	}

	uintptr_t fn_pc = (uintptr_t)ptrauth_strip(sym, ptrauth_key_function_pointer);
	uint32_t insns[RW_BB26_CAP_FRAMED_INSNS];
	memcpy(insns, (const void *)fn_pc, sizeof(insns));

	rw_bb26_cap_scalar_cache_t cache;
	if (!rw_bb26_decode_cap_framed_scalar_cache((uint64_t)fn_pc, insns, &cache) ||
	    cache.value_width != expected_width) {
		bb_log("hakios-bb: %s framed prologue mismatch at %p (refusing unsafe write)\n", label, (void *)fn_pc);
		return;
	}

	uint64_t before;
	uint64_t after;
	if (expected_width == 4u) {
		typedef uint32_t (*cap_u32_fn_t)(void);
		cap_u32_fn_t fn = (cap_u32_fn_t)sym;
		before = (uint64_t)fn();
		if (!rw_bb26_apply_cap_override_scalar((volatile uint8_t *)(uintptr_t)cache.guard_addr,
		    (volatile void *)(uintptr_t)cache.value_addr, 4u, desired)) {
			bb_log("hakios-bb: %s guard uninitialized at 0x%llx (skipped)\n", label,
			    (unsigned long long)cache.guard_addr);
			return;
		}
		after = (uint64_t)fn();
	} else {
		typedef uint64_t (*cap_u64_fn_t)(void);
		cap_u64_fn_t fn = (cap_u64_fn_t)sym;
		before = fn();
		if (!rw_bb26_apply_cap_override_scalar((volatile uint8_t *)(uintptr_t)cache.guard_addr,
		    (volatile void *)(uintptr_t)cache.value_addr, 8u, desired)) {
			bb_log("hakios-bb: %s guard uninitialized at 0x%llx (skipped)\n", label,
			    (unsigned long long)cache.guard_addr);
			return;
		}
		after = fn();
	}

	bb_log("hakios-bb: %s %llu -> %llu (val=0x%llx width=%u guard=0x%llx)\n", label,
	    (unsigned long long)before, (unsigned long long)after,
	    (unsigned long long)cache.value_addr, (unsigned)cache.value_width,
	    (unsigned long long)cache.guard_addr);
}

static void
rw_bb26_log_mobilegestalt(void)
{
	typedef uint8_t (*mg_get_bool_fn_t)(CFStringRef);
	void *sym = dlsym(RTLD_DEFAULT, "MGGetBoolAnswer");
	if (sym == NULL) {
		bb_log("hakios-bb: mg MGGetBoolAnswer not loaded (skipped)\n");
		return;
	}
	mg_get_bool_fn_t mg_bool = (mg_get_bool_fn_t)sym;
	uint8_t has_bb = mg_bool(CFSTR("HasBaseband"));
	uint8_t cell_data = mg_bool(CFSTR("cellular-data"));
	bb_log("hakios-bb: mg HasBaseband=%d cellular-data=%d\n", (int)(has_bb != 0u), (int)(cell_data != 0u));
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
	    getenv("HAKIOS_BB_BLOCK_RESETS"), getenv("HAKIOS_BB_PANIC_ON_RESET"),
	    getenv("HAKIOS_BB_NO_ESIM"), getenv("HAKIOS_BB_SKYWALK"), &pol);

	bool enable_ap_hooks = pol.ap_media_stack && rw_bb26_is_commcenter(prog);
	bool enable_skywalk_fix = pol.disable_skywalk && rw_bb26_is_commcenter(prog);

	bb_log("hakios-bb: init proc=%s pid=%d fake_boot=%d ap_media=%d block_resets=%d no_reset_panic=%d no_esim=%d no_skywalk=%d\n",
	    prog, (int)getpid(), (int)pol.fake_boot, (int)enable_ap_hooks, (int)pol.block_resets,
	    (int)pol.disable_panic_on_reset, (int)pol.no_esim, (int)enable_skywalk_fix);

	rw_bb26_log_mobilegestalt();

	if (enable_ap_hooks) {
		__atomic_store_n(&g_ap_media_active, 1, __ATOMIC_RELEASE);
	}
	if (enable_skywalk_fix) {
		rw_bb26_disable_skywalk_feature_flag();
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
	if (pol.no_esim) {
		/*
		 * NX789J has dual physical SIMs and zero eSIM/Vinyl hardware (vin=0/0/0).
		 * Align V53 CommCenter with Apple's native dual-physical-SIM no-eSIM profile
		 * (C4000/C4020/C4030) so CellularPlanController does not gate pdp:0 on an
		 * empty fVinylInfoList (kCellularPlan=0) or stall waiting for Vinyl readiness.
		 */
		rw_bb26_override_capability_scalar("_ZN12capabilities2ct29getProvisioningProfileSupportEv",
		    "capabilities::ct::getProvisioningProfileSupport", 4u, 0uLL);
		rw_bb26_override_capability_scalar("_ZN12capabilities2ct23supportedVinylSlotCountEv",
		    "capabilities::ct::supportedVinylSlotCount", 8u, 0uLL);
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

static bool
mock_orig_should_use_ap(bool is_wifi, bool is_ap_only, bool is_cs)
{
	return is_cs ? false : (is_wifi || is_ap_only);
}

static void *
mock_verify_peer_thread(void *arg)
{
	bool *saw_verify = (bool *)arg;
	*saw_verify = rw_bb26_in_cb_verify();
	return NULL;
}

int
main(void)
{
	/* 1. Process gating (CommCenter-only AP media hooks vs CommCenter+abm-helper target) */
	ASSERT_TRUE(rw_bb26_is_commcenter("CommCenter"));
	ASSERT_TRUE(!rw_bb26_is_commcenter("abm-helper"));
	ASSERT_TRUE(!rw_bb26_is_commcenter(NULL));
	ASSERT_TRUE(rw_bb26_is_target_process("CommCenter"));
	ASSERT_TRUE(rw_bb26_is_target_process("abm-helper"));
	ASSERT_TRUE(!rw_bb26_is_target_process("SpringBoard"));
	ASSERT_TRUE(!rw_bb26_is_target_process("CommCenter2"));
	ASSERT_TRUE(!rw_bb26_is_target_process("abm-helperd"));
	ASSERT_TRUE(!rw_bb26_is_target_process(""));
	ASSERT_TRUE(!rw_bb26_is_target_process(NULL));

	/* 2. Boot-arg & env policy resolution */
	rw_bb26_policy_t pol;
	rw_bb26_resolve_policy("", NULL, NULL, NULL, NULL, NULL, NULL, &pol);
	ASSERT_TRUE(pol.fake_boot == true);
	ASSERT_TRUE(pol.ap_media_stack == true);
	ASSERT_TRUE(pol.block_resets == false);
	ASSERT_TRUE(pol.disable_panic_on_reset == true);
	ASSERT_TRUE(pol.no_esim == true);
	ASSERT_TRUE(pol.disable_skywalk == true);

	rw_bb26_resolve_policy("xbb_fake_boot=0 bb_fake_boot=01 bb_ap_media=2 bb_block_resets=yes bb_no_esim=nope bb_skywalk=yes",
	    NULL, NULL, NULL, NULL, NULL, NULL, &pol);
	ASSERT_TRUE(pol.fake_boot == true);
	ASSERT_TRUE(pol.ap_media_stack == true);
	ASSERT_TRUE(pol.block_resets == false);
	ASSERT_TRUE(pol.no_esim == true);
	ASSERT_TRUE(pol.disable_skywalk == true);

	rw_bb26_resolve_policy("debug=0x8 bb_fake_boot=0 bb_ap_media=0 bb_block_resets=1 bb_panic_on_reset=1 bb_no_esim=0 bb_skywalk=1",
	    NULL, NULL, NULL, NULL, NULL, NULL, &pol);
	ASSERT_TRUE(pol.fake_boot == false);
	ASSERT_TRUE(pol.ap_media_stack == false);
	ASSERT_TRUE(pol.block_resets == true);
	ASSERT_TRUE(pol.disable_panic_on_reset == false);
	ASSERT_TRUE(pol.no_esim == false);
	ASSERT_TRUE(pol.disable_skywalk == false);

	rw_bb26_resolve_policy("bb_fake_boot=0 bb_fake_boot=1 bb_no_esim=0 bb_no_esim=1 bb_skywalk=1 bb_skywalk=0",
	    NULL, NULL, NULL, NULL, NULL, NULL, &pol);
	ASSERT_TRUE(pol.fake_boot == true);
	ASSERT_TRUE(pol.no_esim == true);
	ASSERT_TRUE(pol.disable_skywalk == true);

	rw_bb26_resolve_policy("bb_fake_boot=1 bb_ap_media=1 bb_no_esim=1 bb_skywalk=0",
	    "0", "false", "1", "true", "0", "1", &pol);
	ASSERT_TRUE(pol.fake_boot == false);
	ASSERT_TRUE(pol.ap_media_stack == false);
	ASSERT_TRUE(pol.block_resets == true);
	ASSERT_TRUE(pol.disable_panic_on_reset == false);
	ASSERT_TRUE(pol.no_esim == false);
	ASSERT_TRUE(pol.disable_skywalk == false);

	/* 3. Exact 23G90 libTelephonyCapabilities prologue decoding (real machine words!) */
	rw_bb26_cap_cache_t cache;

	const uint32_t should_boot_insns[RW_BB26_CAP_PROLOGUE_INSNS] = {
		0xf00f9468u, 0x91158108u, 0x38bfc108u, 0x36000088u,
		0xf00f9468u, 0x39532900u, 0xd65f03c0u
	};
	ASSERT_TRUE(rw_bb26_decode_cap_bool_cache(0x1cde1bfacuLL, should_boot_insns, &cache));
	ASSERT_TRUE(cache.guard_addr == 0x1ed0aa560uLL);
	ASSERT_TRUE(cache.flag_addr == 0x1ed0aa4cauLL);

	ASSERT_TRUE(rw_bb26_decode_cap_bool_cache(0x1cde1bfacuLL + 0x24000000uLL, should_boot_insns, &cache));
	ASSERT_TRUE(cache.guard_addr == 0x1ed0aa560uLL + 0x24000000uLL);
	ASSERT_TRUE(cache.flag_addr == 0x1ed0aa4cauLL + 0x24000000uLL);

	const uint32_t block_resets_insns[RW_BB26_CAP_PROLOGUE_INSNS] = {
		0xd00f9468u, 0x9115a108u, 0x38bfc108u, 0x36000088u,
		0xd00f9468u, 0x39532d00u, 0xd65f03c0u
	};
	ASSERT_TRUE(rw_bb26_decode_cap_bool_cache(0x1cde1c004uLL, block_resets_insns, &cache));
	ASSERT_TRUE(cache.guard_addr == 0x1ed0aa568uLL);
	ASSERT_TRUE(cache.flag_addr == 0x1ed0aa4cbuLL);

	const uint32_t panic_reset_insns[RW_BB26_CAP_PROLOGUE_INSNS] = {
		0xd00f9468u, 0x91164108u, 0x38bfc108u, 0x36000088u,
		0xd00f9468u, 0x39533900u, 0xd65f03c0u
	};
	ASSERT_TRUE(rw_bb26_decode_cap_bool_cache(0x1cde1c300uLL, panic_reset_insns, &cache));
	ASSERT_TRUE(cache.guard_addr == 0x1ed0aa590uLL);
	ASSERT_TRUE(cache.flag_addr == 0x1ed0aa4ceuLL);

	uint32_t neg_adrp_insns[RW_BB26_CAP_PROLOGUE_INSNS];
	memcpy(neg_adrp_insns, should_boot_insns, sizeof(neg_adrp_insns));
	neg_adrp_insns[0] = 0xf0ffffe8u;
	neg_adrp_insns[4] = 0xf0ffffe8u;
	ASSERT_TRUE(rw_bb26_decode_cap_bool_cache(0x100010000uLL, neg_adrp_insns, &cache));
	ASSERT_TRUE(cache.guard_addr == 0x10000f560uLL);
	ASSERT_TRUE(cache.flag_addr == 0x10000f4cauLL);

	for (size_t i = 0; i < RW_BB26_CAP_PROLOGUE_INSNS; i++) {
		uint32_t bad[RW_BB26_CAP_PROLOGUE_INSNS];
		memcpy(bad, should_boot_insns, sizeof(bad));
		bad[i] = 0xd503201fu;
		ASSERT_TRUE(!rw_bb26_decode_cap_bool_cache(0x1cde1bfacuLL, bad, &cache));
	}
	ASSERT_TRUE(!rw_bb26_decode_cap_bool_cache(0x1cde1bfaduLL, should_boot_insns, &cache));
	ASSERT_TRUE(!rw_bb26_decode_cap_bool_cache(0uLL, should_boot_insns, &cache));

	/* 4. Atomic guard + flag override semantics */
	uint8_t sim_guard = 0u;
	uint8_t sim_flag = 1u;
	ASSERT_TRUE(!rw_bb26_apply_cap_override_raw(&sim_guard, &sim_flag, 0u));
	ASSERT_TRUE(sim_flag == 1u);
	sim_guard = 1u;
	ASSERT_TRUE(rw_bb26_apply_cap_override_raw(&sim_guard, &sim_flag, 0u));
	ASSERT_TRUE(sim_flag == 0u);
	ASSERT_TRUE(rw_bb26_apply_cap_override_raw(&sim_guard, &sim_flag, 1u));
	ASSERT_TRUE(sim_flag == 1u);

	/* 5. D4-1 IMSConfig plist mutation (refcount + leak-free under ASan+LSan+UBSan) */
	__atomic_store_n(&g_ap_media_active, 1, __ATOMIC_RELEASE);
	g_ims_patch_count = 0u;
	g_mock_cf_live_objs = 0;

	/* 5a. Default.bundle: IMSConfig.Media.VoiceOnAP.EnableAPOnlyMode=False -> True + Internal.UseAPMediaStack=True */
	{
		CFMutableDictionaryRef root = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFMutableDictionaryRef ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFMutableDictionaryRef media = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFMutableDictionaryRef voap = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(voap, CFSTR("EnableAPOnlyMode"), kCFBooleanFalse);
		CFDictionarySetValue(voap, CFSTR("KeepExistingKey"), CFSTR("preserved"));
		CFDictionarySetValue(media, CFSTR("VoiceOnAP"), voap);
		CFRelease(voap);
		CFDictionarySetValue(ims, CFSTR("Media"), media);
		CFRelease(media);
		CFDictionarySetValue(root, CFSTR("IMSConfig"), ims);
		CFRelease(ims);
		CFDictionarySetValue(root, CFSTR("CarrierName"), CFSTR("Default"));

		CFDictionaryRef out = (CFDictionaryRef)rw_bb26_patch_ims_config_plist(root, "Default.bundle");
		ASSERT_TRUE(out != NULL);
		ASSERT_TRUE(g_ims_patch_count == 1u);
		ASSERT_TRUE(strstr(g_mock_last_log, "patched IMSConfig plist (src=Default.bundle count=1") != NULL);
		ASSERT_TRUE(CFDictionaryGetValue(out, CFSTR("CarrierName")) == CFSTR("Default"));

		CFDictionaryRef o_ims = (CFDictionaryRef)CFDictionaryGetValue(out, CFSTR("IMSConfig"));
		ASSERT_TRUE(o_ims != NULL);
		CFDictionaryRef o_media = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("Media"));
		ASSERT_TRUE(o_media != NULL);
		CFDictionaryRef o_voap = (CFDictionaryRef)CFDictionaryGetValue(o_media, CFSTR("VoiceOnAP"));
		ASSERT_TRUE(o_voap != NULL);
		ASSERT_TRUE(CFDictionaryGetValue(o_voap, CFSTR("EnableAPOnlyMode")) == kCFBooleanTrue);
		ASSERT_TRUE(CFDictionaryGetValue(o_voap, CFSTR("KeepExistingKey")) == CFSTR("preserved"));

		CFDictionaryRef o_int = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("Internal"));
		ASSERT_TRUE(o_int != NULL);
		ASSERT_TRUE(CFDictionaryGetValue(o_int, CFSTR("UseAPMediaStack")) == kCFBooleanTrue);

		CFRelease(out);
		ASSERT_TRUE(g_mock_cf_live_objs == 0);
	}

	/* 5b. 4 Chinese carriers (CMCC/CUCC/CTCC/CBN): IMSConfig without Media/VoiceOnAP/Internal */
	const char *carriers[4] = { "CMCC_cn", "Unicom_cn", "ChinaTelecom_USIM_cn", "CBN_cn" };
	for (size_t i = 0; i < 4u; i++) {
		CFMutableDictionaryRef root = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFMutableDictionaryRef ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFMutableDictionaryRef sig = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(sig, CFSTR("UseIPSec"), kCFBooleanTrue);
		CFDictionarySetValue(ims, CFSTR("Signaling"), sig);
		CFRelease(sig);
		CFDictionarySetValue(root, CFSTR("IMSConfig"), ims);
		CFRelease(ims);

		CFDictionaryRef out = (CFDictionaryRef)rw_bb26_patch_ims_config_plist(root, carriers[i]);
		ASSERT_TRUE(out != NULL);
		ASSERT_TRUE(g_ims_patch_count == (uint32_t)(2u + i));

		CFDictionaryRef o_ims = (CFDictionaryRef)CFDictionaryGetValue(out, CFSTR("IMSConfig"));
		CFDictionaryRef o_sig = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("Signaling"));
		ASSERT_TRUE(CFDictionaryGetValue(o_sig, CFSTR("UseIPSec")) == kCFBooleanTrue);
		CFDictionaryRef o_media = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("Media"));
		CFDictionaryRef o_voap = (CFDictionaryRef)CFDictionaryGetValue(o_media, CFSTR("VoiceOnAP"));
		CFDictionaryRef o_int = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("Internal"));
		ASSERT_TRUE(CFDictionaryGetValue(o_voap, CFSTR("EnableAPOnlyMode")) == kCFBooleanTrue);
		ASSERT_TRUE(CFDictionaryGetValue(o_int, CFSTR("UseAPMediaStack")) == kCFBooleanTrue);

		CFRelease(out);
		ASSERT_TRUE(g_mock_cf_live_objs == 0);
	}

	/* 5c. Existing Internal section preserves sibling keys; non-dict Media is replaced cleanly */
	{
		CFMutableDictionaryRef root = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFMutableDictionaryRef ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFMutableDictionaryRef intern = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(intern, CFSTR("OtherFlag"), kCFBooleanFalse);
		CFDictionarySetValue(ims, CFSTR("Internal"), intern);
		CFRelease(intern);
		CFDictionarySetValue(ims, CFSTR("Media"), kCFBooleanFalse); /* unexpected type */
		CFDictionarySetValue(root, CFSTR("IMSConfig"), ims);
		CFRelease(ims);

		CFDictionaryRef out = (CFDictionaryRef)rw_bb26_patch_ims_config_plist(root, "partial");
		CFDictionaryRef o_ims = (CFDictionaryRef)CFDictionaryGetValue(out, CFSTR("IMSConfig"));
		CFDictionaryRef o_int = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("Internal"));
		CFDictionaryRef o_media = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("Media"));
		CFDictionaryRef o_voap = (CFDictionaryRef)CFDictionaryGetValue(o_media, CFSTR("VoiceOnAP"));
		ASSERT_TRUE(CFDictionaryGetValue(o_int, CFSTR("OtherFlag")) == kCFBooleanFalse);
		ASSERT_TRUE(CFDictionaryGetValue(o_int, CFSTR("UseAPMediaStack")) == kCFBooleanTrue);
		ASSERT_TRUE(CFDictionaryGetValue(o_voap, CFSTR("EnableAPOnlyMode")) == kCFBooleanTrue);

		CFRelease(out);
		ASSERT_TRUE(g_mock_cf_live_objs == 0);
	}

	/* 5d. Non-IMSConfig plists (Info.plist / ERI.plist / non-dict / NULL) pass through untouched (0 copies!) */
	{
		uint32_t before_cnt = g_ims_patch_count;
		ASSERT_TRUE(rw_bb26_patch_ims_config_plist(NULL, "null") == NULL);
		ASSERT_TRUE(rw_bb26_patch_ims_config_plist(CFSTR("NotADict"), "str") == CFSTR("NotADict"));

		CFMutableDictionaryRef info = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(info, CFSTR("CFBundleIdentifier"), CFSTR("com.apple.Unicom_cn"));
		CFTypeRef ret = rw_bb26_patch_ims_config_plist(info, "Info.plist");
		ASSERT_TRUE(ret == info);
		ASSERT_TRUE(g_ims_patch_count == before_cnt);
		CFRelease(info);

		/* Non-dict IMSConfig value also passed through untouched */
		CFMutableDictionaryRef bad_ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(bad_ims, CFSTR("IMSConfig"), kCFBooleanFalse);
		ASSERT_TRUE(rw_bb26_patch_ims_config_plist(bad_ims, "bad") == bad_ims);
		ASSERT_TRUE(g_ims_patch_count == before_cnt);
		CFRelease(bad_ims);
		ASSERT_TRUE(g_mock_cf_live_objs == 0);
	}

	/* 5e. Disabled gate (g_ap_media_active=0) passes IMSConfig through untouched */
	{
		__atomic_store_n(&g_ap_media_active, 0, __ATOMIC_RELEASE);
		uint32_t before_cnt = g_ims_patch_count;
		CFMutableDictionaryRef root = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFMutableDictionaryRef ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(root, CFSTR("IMSConfig"), ims);
		CFRelease(ims);
		ASSERT_TRUE(rw_bb26_patch_ims_config_plist(root, "disabled") == root);
		ASSERT_TRUE(g_ims_patch_count == before_cnt);
		CFRelease(root);
		ASSERT_TRUE(g_mock_cf_live_objs == 0);
	}

	/* 6. D4-1 shouldUseAPMediaStack logic (CS preserved, all non-CS forced true when active) */
	ASSERT_TRUE(rw_bb26_should_use_ap_media_stack_decide(true, false, false, false, mock_orig_should_use_ap) == true);
	ASSERT_TRUE(rw_bb26_should_use_ap_media_stack_decide(true, true, false, false, mock_orig_should_use_ap) == true);
	ASSERT_TRUE(rw_bb26_should_use_ap_media_stack_decide(true, false, true, false, mock_orig_should_use_ap) == true);
	ASSERT_TRUE(rw_bb26_should_use_ap_media_stack_decide(true, true, true, false, mock_orig_should_use_ap) == true);
	ASSERT_TRUE(rw_bb26_should_use_ap_media_stack_decide(true, false, false, true, mock_orig_should_use_ap) == false);
	ASSERT_TRUE(rw_bb26_should_use_ap_media_stack_decide(true, true, true, true, mock_orig_should_use_ap) == false);
	/* Inactive delegates to orig */
	ASSERT_TRUE(rw_bb26_should_use_ap_media_stack_decide(false, false, false, false, mock_orig_should_use_ap) == false);
	ASSERT_TRUE(rw_bb26_should_use_ap_media_stack_decide(false, true, false, false, mock_orig_should_use_ap) == true);
	ASSERT_TRUE(rw_bb26_should_use_ap_media_stack_decide(false, false, true, false, mock_orig_should_use_ap) == true);
	ASSERT_TRUE(rw_bb26_should_use_ap_media_stack_decide(false, true, true, true, mock_orig_should_use_ap) == false);

	/* 7. CarrierBundle ECDSA verify scope guard: zero IMSConfig mutation while verifying + nesting + TLS isolation */
	{
		__atomic_store_n(&g_ap_media_active, 1, __ATOMIC_RELEASE);
		g_verify_bypass_count = 0u;
		uint32_t before_patch_cnt = g_ims_patch_count;
		ASSERT_TRUE(!rw_bb26_in_cb_verify());

		/* Defensive extra leave must not underflow */
		rw_bb26_verify_leave();
		ASSERT_TRUE(!rw_bb26_in_cb_verify());

		CFMutableDictionaryRef root = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFMutableDictionaryRef ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFMutableDictionaryRef media = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFMutableDictionaryRef voap = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(voap, CFSTR("EnableAPOnlyMode"), kCFBooleanFalse);
		CFDictionarySetValue(media, CFSTR("VoiceOnAP"), voap);
		CFRelease(voap);
		CFDictionarySetValue(ims, CFSTR("Media"), media);
		CFRelease(media);
		CFDictionarySetValue(root, CFSTR("IMSConfig"), ims);
		CFRelease(ims);

		rw_bb26_verify_enter();
		ASSERT_TRUE(rw_bb26_in_cb_verify());
		/* Another thread must NOT see verify active (thread-local isolation) */
		bool peer_saw = true;
		pthread_t th;
		ASSERT_TRUE(pthread_create(&th, NULL, mock_verify_peer_thread, &peer_saw) == 0);
		ASSERT_TRUE(pthread_join(th, NULL) == 0);
		ASSERT_TRUE(peer_saw == false);

		/* Nested enter -> still guarded after 1 leave */
		rw_bb26_verify_enter();
		CFTypeRef ret1 = rw_bb26_patch_ims_config_plist(root, "CFPropertyListCreateWithStream");
		ASSERT_TRUE(ret1 == root);
		ASSERT_TRUE(g_ims_patch_count == before_patch_cnt);
		ASSERT_TRUE(g_verify_bypass_count == 1u);
		rw_bb26_verify_leave();
		ASSERT_TRUE(rw_bb26_in_cb_verify());

		CFTypeRef ret2 = rw_bb26_patch_ims_config_plist(root, "CFPropertyListCreateWithStream");
		ASSERT_TRUE(ret2 == root);
		ASSERT_TRUE(g_ims_patch_count == before_patch_cnt);
		ASSERT_TRUE(g_verify_bypass_count == 2u);
		/* Confirm EnableAPOnlyMode remained untouched kCFBooleanFalse */
		{
			CFDictionaryRef o_ims = (CFDictionaryRef)CFDictionaryGetValue(root, CFSTR("IMSConfig"));
			CFDictionaryRef o_media = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("Media"));
			CFDictionaryRef o_voap = (CFDictionaryRef)CFDictionaryGetValue(o_media, CFSTR("VoiceOnAP"));
			ASSERT_TRUE(CFDictionaryGetValue(o_voap, CFSTR("EnableAPOnlyMode")) == kCFBooleanFalse);
		}

		/* Final leave restores normal IMSConfig patching outside verify */
		rw_bb26_verify_leave();
		ASSERT_TRUE(!rw_bb26_in_cb_verify());
		CFDictionaryRef patched = (CFDictionaryRef)rw_bb26_patch_ims_config_plist(root, "dictAfterMergingPlistsAtPath");
		ASSERT_TRUE(patched != NULL && patched != root);
		ASSERT_TRUE(g_ims_patch_count == before_patch_cnt + 1u);
		{
			CFDictionaryRef o_ims = (CFDictionaryRef)CFDictionaryGetValue(patched, CFSTR("IMSConfig"));
			CFDictionaryRef o_media = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("Media"));
			CFDictionaryRef o_voap = (CFDictionaryRef)CFDictionaryGetValue(o_media, CFSTR("VoiceOnAP"));
			ASSERT_TRUE(CFDictionaryGetValue(o_voap, CFSTR("EnableAPOnlyMode")) == kCFBooleanTrue);
		}
		CFRelease(patched);
		ASSERT_TRUE(g_mock_cf_live_objs == 0);
	}

	/* 8. Exact 23G90 libTelephonyCapabilities framed scalar prologue decoding (eSIM/Vinyl) + atomic override */
	{
		rw_bb26_cap_scalar_cache_t sc;

		/* capabilities::ct::getProvisioningProfileSupport() @ 0x1cde2f210 -> guard=0x1ed0ab460, u32=0x1ed0aaf94 */
		const uint32_t prov_insns[RW_BB26_CAP_FRAMED_INSNS] = {
			0xd503237fu, 0xa9be4ff4u, 0xa9017bfdu, 0x910043fdu,
			0x900f93e8u, 0x91118108u, 0x38bfc108u, 0x360000c8u,
			0xf00f93c8u, 0xb94f9500u, 0xa9417bfdu, 0xa8c24ff4u,
			0xd65f0fffu
		};
		ASSERT_TRUE(rw_bb26_decode_cap_framed_scalar_cache(0x1cde2f210uLL, prov_insns, &sc));
		ASSERT_TRUE(sc.guard_addr == 0x1ed0ab460uLL);
		ASSERT_TRUE(sc.value_addr == 0x1ed0aaf94uLL);
		ASSERT_TRUE(sc.value_width == 4u);
		/* ASLR slide invariance */
		ASSERT_TRUE(rw_bb26_decode_cap_framed_scalar_cache(0x1cde2f210uLL + 0x18000000uLL, prov_insns, &sc));
		ASSERT_TRUE(sc.guard_addr == 0x1ed0ab460uLL + 0x18000000uLL);
		ASSERT_TRUE(sc.value_addr == 0x1ed0aaf94uLL + 0x18000000uLL);

		/* capabilities::ct::supportedVinylSlotCount() @ 0x1cde294fc -> guard=0x1ed0ab178, u64=0x1ed0ab170 */
		const uint32_t vinyl_insns[RW_BB26_CAP_FRAMED_INSNS] = {
			0xd503237fu, 0xa9be4ff4u, 0xa9017bfdu, 0x910043fdu,
			0xd00f9408u, 0x9105e108u, 0x38bfc108u, 0x360000c8u,
			0xd00f9408u, 0xf940b900u, 0xa9417bfdu, 0xa8c24ff4u,
			0xd65f0fffu
		};
		ASSERT_TRUE(rw_bb26_decode_cap_framed_scalar_cache(0x1cde294fcuLL, vinyl_insns, &sc));
		ASSERT_TRUE(sc.guard_addr == 0x1ed0ab178uLL);
		ASSERT_TRUE(sc.value_addr == 0x1ed0ab170uLL);
		ASSERT_TRUE(sc.value_width == 8u);

		/* Reject tampering on any single instruction of the 13-word prologue */
		for (size_t i = 0; i < RW_BB26_CAP_FRAMED_INSNS; i++) {
			uint32_t bad[RW_BB26_CAP_FRAMED_INSNS];
			memcpy(bad, prov_insns, sizeof(bad));
			bad[i] = 0xd503201fu; /* NOP */
			ASSERT_TRUE(!rw_bb26_decode_cap_framed_scalar_cache(0x1cde2f210uLL, bad, &sc));
		}

		/* Atomic 32-bit & 64-bit override semantics */
		uint8_t g = 0u;
		uint32_t v32 = 1u;
		uint64_t v64 = 1uLL;
		ASSERT_TRUE(!rw_bb26_apply_cap_override_scalar(&g, &v32, 4u, 0uLL));
		ASSERT_TRUE(v32 == 1u);
		g = 1u;
		ASSERT_TRUE(!rw_bb26_apply_cap_override_scalar(&g, &v32, 2u, 0uLL));
		ASSERT_TRUE(rw_bb26_apply_cap_override_scalar(&g, &v32, 4u, 0uLL));
		ASSERT_TRUE(v32 == 0u);
		ASSERT_TRUE(rw_bb26_apply_cap_override_scalar(&g, &v64, 8u, 0uLL));
		ASSERT_TRUE(v64 == 0uLL);
	}

	/* 9. Pre-Plan A: PSVoiceOnApUseSkywalk=false (FEATUREFLAGS_DISABLED dedup, 22-word 23G90 prologue, interpose) */
	{
		/* 9a. Interpose matcher */
		ASSERT_TRUE(rw_bb26_should_disable_skywalk_ff(true, "ipTelephony", "PSVoiceOnApUseSkywalk"));
		ASSERT_TRUE(!rw_bb26_should_disable_skywalk_ff(false, "ipTelephony", "PSVoiceOnApUseSkywalk"));
		ASSERT_TRUE(!rw_bb26_should_disable_skywalk_ff(true, "ipTelephony", "PSVoiceOnApUseSkywalk2"));
		ASSERT_TRUE(!rw_bb26_should_disable_skywalk_ff(true, "OtherDomain", "PSVoiceOnApUseSkywalk"));
		ASSERT_TRUE(!rw_bb26_should_disable_skywalk_ff(true, NULL, "PSVoiceOnApUseSkywalk"));
		ASSERT_TRUE(!rw_bb26_should_disable_skywalk_ff(true, "ipTelephony", NULL));

		/* 9b. FEATUREFLAGS_DISABLED colon-delimited dedup builder */
		char buf[128];
		ASSERT_TRUE(rw_bb26_append_ff_disabled(NULL, RW_BB26_FF_SKYWALK_ENTRY, buf, sizeof(buf)));
		ASSERT_TRUE(strcmp(buf, "ipTelephony/PSVoiceOnApUseSkywalk") == 0);
		ASSERT_TRUE(rw_bb26_append_ff_disabled("", RW_BB26_FF_SKYWALK_ENTRY, buf, sizeof(buf)));
		ASSERT_TRUE(strcmp(buf, "ipTelephony/PSVoiceOnApUseSkywalk") == 0);
		ASSERT_TRUE(rw_bb26_append_ff_disabled("CoreAudio/Foo", RW_BB26_FF_SKYWALK_ENTRY, buf, sizeof(buf)));
		ASSERT_TRUE(strcmp(buf, "CoreAudio/Foo:ipTelephony/PSVoiceOnApUseSkywalk") == 0);
		ASSERT_TRUE(rw_bb26_append_ff_disabled("CoreAudio/Foo:", RW_BB26_FF_SKYWALK_ENTRY, buf, sizeof(buf)));
		ASSERT_TRUE(strcmp(buf, "CoreAudio/Foo:ipTelephony/PSVoiceOnApUseSkywalk") == 0);
		/* Exact duplicate in middle -> unchanged */
		ASSERT_TRUE(rw_bb26_append_ff_disabled("A/B:ipTelephony/PSVoiceOnApUseSkywalk:C/D",
		    RW_BB26_FF_SKYWALK_ENTRY, buf, sizeof(buf)));
		ASSERT_TRUE(strcmp(buf, "A/B:ipTelephony/PSVoiceOnApUseSkywalk:C/D") == 0);
		/* Prefix/superstring is NOT a duplicate -> appended */
		ASSERT_TRUE(rw_bb26_append_ff_disabled("ipTelephony/PSVoiceOnApUseSkywalk2",
		    RW_BB26_FF_SKYWALK_ENTRY, buf, sizeof(buf)));
		ASSERT_TRUE(strcmp(buf, "ipTelephony/PSVoiceOnApUseSkywalk2:ipTelephony/PSVoiceOnApUseSkywalk") == 0);
		/* Buffer too small -> fail closed */
		ASSERT_TRUE(!rw_bb26_append_ff_disabled("CoreAudio/Foo", RW_BB26_FF_SKYWALK_ENTRY, buf, 16u));
		ASSERT_TRUE(!rw_bb26_append_ff_disabled(NULL, "", buf, sizeof(buf)));

		/* 9c. Exact 22-word 23G90 libsystem_featureflags!_os_feature_enabled_impl @ 0x232f459b8 */
		const uint32_t ff_insns[RW_BB26_FF_PROLOGUE_INSNS] = {
			0xd503237fu, 0xd101c3ffu, 0xa9035ff8u, 0xa90457f6u,
			0xa9054ff4u, 0xa9067bfdu, 0x910183fdu, 0xaa0103f4u,
			0xaa0003f5u, 0xf022a828u, 0xf9424108u, 0xf9400108u,
			0xf90017e8u, 0xf026cb08u, 0xf9436d08u, 0xb100051fu,
			0x54003c21u, 0x940001e3u, 0xb40039a0u, 0xf026cb08u,
			0x395b4108u, 0x37003948u
		};
		rw_bb26_ff_env_t ff;
		ASSERT_TRUE(rw_bb26_decode_ff_env_flag(0x232f459b8uLL, ff_insns, &ff));
		ASSERT_TRUE(ff.once_addr == 0x2808a86d8uLL);
		ASSERT_TRUE(ff.flag_addr == 0x2808a86d0uLL);
		ASSERT_TRUE(ff.once_addr - ff.flag_addr == 8u);
		/* ASLR slide invariance */
		ASSERT_TRUE(rw_bb26_decode_ff_env_flag(0x232f459b8uLL + 0x14000000uLL, ff_insns, &ff));
		ASSERT_TRUE(ff.once_addr == 0x2808a86d8uLL + 0x14000000uLL);
		ASSERT_TRUE(ff.flag_addr == 0x2808a86d0uLL + 0x14000000uLL);
		/* Reject tampering on ANY of the 22 instructions */
		for (size_t i = 0; i < RW_BB26_FF_PROLOGUE_INSNS; i++) {
			uint32_t bad[RW_BB26_FF_PROLOGUE_INSNS];
			memcpy(bad, ff_insns, sizeof(bad));
			bad[i] = 0xd503201fu; /* NOP */
			ASSERT_TRUE(!rw_bb26_decode_ff_env_flag(0x232f459b8uLL, bad, &ff));
		}
		ASSERT_TRUE(!rw_bb26_decode_ff_env_flag(0x232f459b9uLL, ff_insns, &ff));
		ASSERT_TRUE(!rw_bb26_decode_ff_env_flag(0uLL, ff_insns, &ff));
	}

	printf("[PASS] inject_bb26 host unit tests (all 9 suites, D4-1 IMSConfig+VerifyGuard+NoEsim+NoSkywalk+shouldUseAPMediaStack, ASan+LSan+UBSan clean)\n");
	return 0;
}

#endif /* RW_BB26_HOST_TEST */
