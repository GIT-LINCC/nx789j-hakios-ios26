// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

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
 *                  IMSConfig["Internal"]["AllowRTPStackHandover"]      = false
 *                leaving all non-IMSConfig plists untouched (zero copy).
 *          d. sd::IMSSubscriberConfigInterface::shouldUseAPMediaStack(bool, bool, bool)
 *             (/System/Library/Frameworks/CoreTelephony.framework/Support/libCommCenterBase.dylib,
 *              __auth_got 0x101e90300)
 *             -> Returns (isCS ? false : true), covering all 4 CommCenter call sites while
 *                preserving CS fallback behavior.
 *      - Belt #1 (active calls): IMSConfig["Internal"]["AllowRTPStackHandover"] = false prevents
 *        BambiClient::setMediaManagerForStack(toAP=false) from triggering an AP->Baseband media
 *        stack handover on LTE cell changes (kLteCellChanged) during an active VoLTE call.
 *      - Belt #2 (idle LTE handovers + defense-in-depth, zero new DYLD_INTERPOSE / zero new dylibs):
 *        When activeCalls == 0, IPTelephonyManager::updateNetworkServices computes
 *        toAP = (vendor==4 || isWifi) -> false on Qualcomm LTE, bypassing AllowRTPStackHandover
 *        and calling RTPManager::initializeApplicationId(stackId, appId, kRTPStackTypeBaseband=2)
 *        -> QMIRTPCommandDriver::serviceBindReq (Apple QMI MS 0x52) -> QMI_ERR_NOT_SUPPORTED (94)
 *        -> RTPManager::stackError -> BambiClient::handleFatalError ("BasebandCrash").
 *        We strictly decode 23G90 libIPTelephony.dylib prologues via dlsym to locate the serial
 *        ims::getQueue() and IPTelephonyManager::instance() globals, then on ims::getQueue()
 *        atomically alias RTPManager::m_controllers[Baseband(2)] -> AVCRTPStackController(1)
 *        and release the unused QMIRTPStackController. Subsequent Baseband init requests resolve
 *        to AVCRTPStackController (m_type=1), keeping m_stackTypes[stackId]=AP with zero QMI
 *        MS 0x52 traffic and preserving Wi-Fi <-> Cellular handover.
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
 *   5. Wave 6 23G90 CommCenter Reliability & DSDS Hygiene (CommCenter only; ZERO new
 *      boot-args, ZERO new DYLD_INTERPOSE entries; env-overridable via HAKIOS_BB_*):
 *      - SMS TransportFallback (default ON; disable with HAKIOS_BB_SMS_FALLBACK=0):
 *        In 23G90 Unicom_cn / ChinaTelecom_USIM_cn / CBN_cn bundles, IMSConfig.SMS
 *        sets TransportFallback=False (or omits it). When an existing IMSConfig["SMS"]
 *        subdict is loaded outside VerifyCarrierBundleSignature, force TransportFallback=true
 *        so failed IMS SIP MESSAGE cleanly falls back to 3GPP NAS (WMS 0x0020).
 *      - Disable Apple dormancy packet filtering (default ON; restore with HAKIOS_BB_PKT_FILTER=1):
 *        Override capabilities::radio::getPacketFilteringVersion() (0x1cde144e4, framed u32)
 *        from 3 -> 0 so QMIDormancyCommandDriver takes its clean no-op branch instead of
 *        sending unsupported Apple WDS 0x5559/0x555C/0x5564 drop-filter requests on sleep.
 *      - Disable simultaneous dual-SIM 5G SA assumption (default ON; restore with HAKIOS_BB_DSDS_DUAL_SA=1):
 *        Override capabilities::ct::supportsSimultaneousNRStandaloneInDualSIMMode()
 *        (0x1cde305a4, framed u8) from 1 -> 0 so WRM DDS arbitration aligns with SM8750 DSDS.
 *   6. Wave 7 23G90 Multi-PDP / MMS Slot Alignment (CommCenter only; ZERO new boot-args,
 *      ZERO new DYLD_INTERPOSE entries; env-overridable via HAKIOS_BB_PDP_COUNT):
 *      - Align supportedPDPContextCount() (0x1cde14468, framed u64) from stock V53 10 -> 4
 *        (matching kernel HAKIOS_IPA_PDP_MAX = QMUX_WDS_PDP_MAX = 4, pdp_ip0..pdp_ip3 <->
 *        mux_id 1..4) so Chinese carrier MMS APNs (cmwap/3gwap/CTWAP) under DSDS/Hotspot
 *        never spill onto nonexistent pdp_ip4..9 (mux_id 5..10) and instead reuse/preempt
 *        within live kernel ifnets. Set HAKIOS_BB_PDP_COUNT=0 to keep stock 10.
 *      - capabilities::ct::supportsVoNR() (0x1cde2fdd0) already returns 1 on V53AP (0xA4)
 *        and is deliberately left untouched along with carrier IMSConfig.Signaling.
 *   7. Wave 8 23G90 Emergency E911 Standard-QMI Path (CommCenter only; ZERO new boot-args,
 *      ZERO new DYLD_INTERPOSE entries; env-overridable via HAKIOS_BB_EMERG_QMI_EXT):
 *      - Override capabilities::ct::supportsEmergencyQMIExtensions() (0x1cde2f738, framed u8)
 *        from stock V53 1 -> 0 so QMINetworkRegistrationDriver::enterE911State (0x23e3698d4)
 *        bypasses unsupported Apple NAS 0x1002/0x1004 (and NAS 0x007A Apple ext TLV 0x13)
 *        and uses standard Qualcomm NAS 0x007A (QMI_NAS_SET_E911_STATE_REQ), natively
 *        supported by SM8750 MPSS qmi_nas_ims_extn.c. Set HAKIOS_BB_EMERG_QMI_EXT=1 to
 *        keep stock 1.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef RW_BB26_HOST_TEST
#include <Block.h>
#include <CoreFoundation/CoreFoundation.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <ptrauth.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <xpc/xpc.h>
#endif

#define RW_BB26_CAP_PROLOGUE_INSNS     7u
#define RW_BB26_CAP_FRAMED_INSNS       13u
#define RW_BB26_CAP_MAX_DATA_SPAN      0x10000u /* guard & flag live in same __DATA_DIRTY segment */
#define RW_BB26_PDP_COUNT_DEFAULT      4u       /* matches HAKIOS_IPA_PDP_MAX = QMUX_WDS_PDP_MAX = 4 */
#define RW_BB26_PDP_COUNT_MIN          1u
#define RW_BB26_PDP_COUNT_MAX          10u      /* stock V53AP supportedPDPContextCount() */
#define RW_BB26_FF_PROLOGUE_INSNS      22u
#define RW_BB26_FF_MAX_DATA_SPAN       64u      /* g_has_env_overrides (+0x6d0) & g_once (+0x6d8) */
#define RW_BB26_FF_SKYWALK_DOMAIN      "ipTelephony"
#define RW_BB26_FF_SKYWALK_FEATURE     "PSVoiceOnApUseSkywalk"
#define RW_BB26_FF_SKYWALK_ENTRY       "ipTelephony/PSVoiceOnApUseSkywalk"

/* Verified 23G90 libIPTelephony.dylib Belt #2 constants (zero DSC mod, zero new dylibs) */
#define RW_BB26_IPT_CALL_QUEUE_INSNS   8u
#define RW_BB26_IPT_GET_QUEUE_INSNS    10u
#define RW_BB26_IPT_SEND_STATUS_INSNS  14u
#define RW_BB26_IPT_INSTANCE_INSNS     9u
#define RW_BB26_IPT_MAX_SLOT_SPAN      0x1000u  /* g_ipt_mgr (+0xa40) & g_ims_queue (+0xa60) */
#define RW_BB26_IPT_MGR_BAMBI_OFF      0xE8u    /* IPTelephonyManager::m_bambiClient.__ptr_ */
#define RW_BB26_BAMBI_RTPMGR_OFF       0xD8u    /* BambiClient::m_rtpManager.__ptr_ */
#define RW_BB26_RTPMGR_CTRL_MAP_OFF    0xB8u    /* RTPManager::m_controllers (std::map) */
#define RW_BB26_CTRL_TYPE_OFF          0x40u    /* RTPStackController::m_type (1=AP, 2=Baseband) */
#define RW_BB26_RTP_TYPE_AP            1u
#define RW_BB26_RTP_TYPE_BASEBAND      2u
#define RW_BB26_RTPMGR_MAX_CTRLS       8u
#define RW_BB26_RBTREE_MAX_DEPTH       16u
#define RW_BB26_IPT_CALL_QUEUE_SYM     "_ZN16IMSClientManager14callOnImsQueueEU13block_pointerFvvE"
#define RW_BB26_IPT_SEND_STATUS_SYM \
	"_ZN14IMSCallManager21sendCallStatusRequestERKNSt3__112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE13UacCallStatusbb"
#define RW_BB26_LIBCXX_REL_SHARED_SYM  "_ZNSt3__119__shared_weak_count16__release_sharedEv"

typedef struct {
	bool     fake_boot;
	bool     ap_media_stack;
	bool     block_resets;
	bool     disable_panic_on_reset;
	bool     no_esim;
	bool     disable_skywalk;
	bool     sms_fallback;
	bool     disable_pkt_filter;
	bool     disable_dsds_dual_sa;
	bool     disable_emerg_qmi_ext;
	uint32_t pdp_count; /* 0 = keep stock 10; 1..10 = override supportedPDPContextCount() */
} rw_bb26_policy_t;

typedef struct {
	uint64_t guard_addr;
	uint64_t flag_addr;
} rw_bb26_cap_cache_t;

typedef struct {
	uint64_t guard_addr;
	uint64_t value_addr;
	uint8_t  value_width; /* 1 (ldrb w0), 4 (ldr w0), or 8 (ldr x0) */
} rw_bb26_cap_scalar_cache_t;

typedef struct {
	uint64_t once_addr;
	uint64_t flag_addr;
} rw_bb26_ff_env_t;

/* Exact libc++ ARM64 ABI layout verified against 23G90 libIPTelephony.dylib */
typedef struct rw_bb26_shared_cntrl {
	void   *vtable;
	int64_t shared_owners;
	int64_t shared_weak_owners;
} rw_bb26_shared_cntrl_t;

typedef struct rw_bb26_ctrl_node {
	struct rw_bb26_ctrl_node *left;      /* +0x00 */
	struct rw_bb26_ctrl_node *right;     /* +0x08 */
	struct rw_bb26_ctrl_node *parent;    /* +0x10 */
	uint8_t                   is_black;  /* +0x18 */
	uint8_t                   pad0[7];
	uint32_t                  key;       /* +0x20: RTPStackType */
	uint32_t                  pad1;
	void                     *ctrl_ptr;  /* +0x28: shared_ptr.__ptr_ */
	rw_bb26_shared_cntrl_t   *ctrl_cntrl;/* +0x30: shared_ptr.__cntrl_ */
} rw_bb26_ctrl_node_t;

typedef struct rw_bb26_ctrl_map {
	rw_bb26_ctrl_node_t *begin_node;     /* +0x00 (RTPManager + 0xB8) */
	rw_bb26_ctrl_node_t *root;           /* +0x08 (RTPManager + 0xC0) */
	size_t               size;           /* +0x10 (RTPManager + 0xC8) */
} rw_bb26_ctrl_map_t;

_Static_assert(offsetof(rw_bb26_shared_cntrl_t, shared_owners) == 0x08u, "shared_owners offset");
_Static_assert(offsetof(rw_bb26_ctrl_node_t, left) == 0x00u, "node.left offset");
_Static_assert(offsetof(rw_bb26_ctrl_node_t, right) == 0x08u, "node.right offset");
_Static_assert(offsetof(rw_bb26_ctrl_node_t, key) == 0x20u, "node.key offset");
_Static_assert(offsetof(rw_bb26_ctrl_node_t, ctrl_ptr) == 0x28u, "node.ctrl_ptr offset");
_Static_assert(offsetof(rw_bb26_ctrl_node_t, ctrl_cntrl) == 0x30u, "node.ctrl_cntrl offset");
_Static_assert(offsetof(rw_bb26_ctrl_map_t, root) == 0x08u, "map.root offset");
_Static_assert(offsetof(rw_bb26_ctrl_map_t, size) == 0x10u, "map.size offset");

typedef enum {
	RW_BB26_ALIAS_NOT_READY = 0,
	RW_BB26_ALIAS_APPLIED = 1,
	RW_BB26_ALIAS_ALREADY_DONE = 2,
	RW_BB26_ALIAS_INVALID_LAYOUT = 3,
} rw_bb26_alias_status_t;

typedef struct {
	rw_bb26_alias_status_t status;
	void                  *ap_ctrl;
	void                  *prev_bb_ctrl;
	bool                   released_prev;
} rw_bb26_alias_result_t;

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
 * Wave-102: SIM own-phone-number IMS trusted_number promotion helpers (pure C, zero PII).
 * Some Chinese carrier SIMs ship EF_MSISDN blank ("") or country-code-only ("+86"/"86"),
 * while VoLTE IMS 200 OK P-Associated-URI provides the carrier-authoritative full MSISDN
 * (stored in CommCenter's rest::PhoneNumber.trusted_number). Promote trusted_number ONLY
 * for the same SIM slot when the SIM/display number has < 6 digits (never overriding a
 * valid >= 6-digit SIM or user-edited number, and never cross-contaminating Slot 1 <-> 2).
 */
#define RW_BB26_PHONE_MAX_LEN      36u
#define RW_BB26_PHONE_MIN_SIM_DIG  6u
#define RW_BB26_PHONE_MIN_IMS_DIG  7u
#define RW_BB26_PHONE_SLOTS        3u /* index 1=Slot1, 2=Slot2 */

static size_t
rw_bb26_phone_digit_count(const char *s)
{
	size_t cnt = 0u;
	if (s == NULL) {
		return 0u;
	}
	for (size_t i = 0u; i < 64u && s[i] != '\0'; i++) {
		if (s[i] >= '0' && s[i] <= '9') {
			cnt++;
		}
	}
	return cnt;
}

static bool
rw_bb26_phone_is_incomplete(const char *s)
{
	return rw_bb26_phone_digit_count(s) < RW_BB26_PHONE_MIN_SIM_DIG;
}

static bool
rw_bb26_phone_normalize_trusted(const char *raw, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if (raw == NULL || out == NULL || cap < 2u) {
		return false;
	}
	const char *p = raw;
	while (*p == ' ' || *p == '\t') {
		p++;
	}
	if (((p[0] == 't' || p[0] == 'T') && (p[1] == 'e' || p[1] == 'E') &&
	     (p[2] == 'l' || p[2] == 'L') && p[3] == ':') ||
	    ((p[0] == 's' || p[0] == 'S') && (p[1] == 'i' || p[1] == 'I') &&
	     (p[2] == 'p' || p[2] == 'P') && p[3] == ':')) {
		p += 4;
	}
	size_t len = 0u;
	size_t digits = 0u;
	while (*p != '\0' && *p != '@' && *p != ';' && *p != '>' && *p != '\r' && *p != '\n') {
		unsigned char c = (unsigned char)*p++;
		if (c == ' ' || c == '\t' || c == '-' || c == '(' || c == ')') {
			continue;
		}
		if (c == '+') {
			if (len != 0u) {
				out[0] = '\0';
				return false;
			}
		} else if (c >= '0' && c <= '9') {
			digits++;
		} else {
			out[0] = '\0';
			return false;
		}
		if (len + 1u >= cap || len >= RW_BB26_PHONE_MAX_LEN) {
			out[0] = '\0';
			return false;
		}
		out[len++] = (char)c;
	}
	if (digits < RW_BB26_PHONE_MIN_IMS_DIG) {
		out[0] = '\0';
		return false;
	}
	out[len] = '\0';
	return true;
}

static bool
rw_bb26_phone_should_promote(const char *cur_num, const char *trusted_raw, char *out_num, size_t cap)
{
	if (!rw_bb26_phone_is_incomplete(cur_num)) {
		if (out_num != NULL && cap > 0u) {
			out_num[0] = '\0';
		}
		return false;
	}
	return rw_bb26_phone_normalize_trusted(trusted_raw, out_num, cap);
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
	out->sms_fallback = true;
	out->disable_pkt_filter = true;
	out->disable_dsds_dual_sa = true;
	out->disable_emerg_qmi_ext = true;
	out->pdp_count = RW_BB26_PDP_COUNT_DEFAULT;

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

/* Wave 6 env-only overrides (ZERO new kern.bootargs tokens; cmdline budget preserved) */
static void
rw_bb26_resolve_wave6_env(const char *env_sms_fallback, const char *env_pkt_filter,
    const char *env_dsds_dual_sa, rw_bb26_policy_t *out)
{
	bool v = false;

	if (out == NULL) {
		return;
	}
	if (rw_bb26_parse_env_bool(env_sms_fallback, &v)) {
		out->sms_fallback = v;
	}
	if (rw_bb26_parse_env_bool(env_pkt_filter, &v)) {
		out->disable_pkt_filter = !v;
	}
	if (rw_bb26_parse_env_bool(env_dsds_dual_sa, &v)) {
		out->disable_dsds_dual_sa = !v;
	}
}

static bool
rw_bb26_parse_env_u32_range(const char *env_val, uint32_t min_val, uint32_t max_val, uint32_t *out_val)
{
	uint64_t acc = 0uLL;

	if (env_val == NULL || env_val[0] == '\0' || out_val == NULL || min_val > max_val) {
		return false;
	}
	for (const char *p = env_val; *p != '\0'; p++) {
		if (*p < '0' || *p > '9') {
			return false;
		}
		acc = acc * 10uLL + (uint64_t)(unsigned char)(*p - '0');
		if (acc > (uint64_t)max_val) {
			return false;
		}
	}
	if (acc < (uint64_t)min_val) {
		return false;
	}
	*out_val = (uint32_t)acc;
	return true;
}

/* Wave 7 env-only PDP context cap (ZERO new kern.bootargs tokens; 0 disables -> stock 10) */
static void
rw_bb26_resolve_wave7_env(const char *env_pdp_count, rw_bb26_policy_t *out)
{
	uint32_t v = 0u;

	if (out == NULL) {
		return;
	}
	if (rw_bb26_parse_env_u32_range(env_pdp_count, 0u, RW_BB26_PDP_COUNT_MAX, &v)) {
		out->pdp_count = v;
	}
}

/* Wave 8 env-only emergency QMI extension guard (ZERO new kern.bootargs tokens) */
static void
rw_bb26_resolve_wave8_env(const char *env_emerg_qmi_ext, rw_bb26_policy_t *out)
{
	bool v = false;

	if (out == NULL) {
		return;
	}
	if (rw_bb26_parse_env_bool(env_emerg_qmi_ext, &v)) {
		out->disable_emerg_qmi_ext = !v;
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
rw_bb26_decode_adrp_reg(uint64_t pc, uint32_t insn, uint32_t expected_rd, uint64_t *out_page)
{
	if (out_page == NULL || expected_rd > 30u || pc == 0u || (pc & 3u) != 0u) {
		return false;
	}
	/* ADRP: op=1 (bit 31), bits[28:24]=10000 -> (insn & 0x9F000000) == 0x90000000, Rd == expected_rd */
	if ((insn & 0x9F00001Fu) != (0x90000000u | expected_rd)) {
		return false;
	}
	uint32_t immlo = (insn >> 29) & 0x3u;
	uint32_t immhi = (insn >> 5) & 0x7FFFFu;
	uint32_t imm21 = (immhi << 2) | immlo;
	int64_t simm = (imm21 & (1u << 20)) != 0u ? (int64_t)((uint64_t)imm21 | ~0x1FFFFFuLL) : (int64_t)imm21;
	uint64_t base_page = pc & ~0xFFFuLL;
	if (simm < 0) {
		uint64_t mag = (uint64_t)(-simm) * 4096uLL;
		if (mag > base_page) {
			return false;
		}
		*out_page = base_page - mag;
	} else {
		uint64_t mag = (uint64_t)simm * 4096uLL;
		if (mag > UINT64_MAX - base_page) {
			return false;
		}
		*out_page = base_page + mag;
	}
	return true;
}

static bool
rw_bb26_decode_adrp_x8(uint64_t pc, uint32_t insn, uint64_t *out_page)
{
	return rw_bb26_decode_adrp_reg(pc, insn, 8u, out_page);
}

static bool
rw_bb26_decode_bl_target(uint64_t pc, uint32_t insn, uint64_t *out_target)
{
	if (out_target == NULL || pc == 0u || (pc & 3u) != 0u) {
		return false;
	}
	/* BL: bits[31:26] == 100101 -> (insn & 0xFC000000) == 0x94000000 */
	if ((insn & 0xFC000000u) != 0x94000000u) {
		return false;
	}
	uint32_t imm26 = insn & 0x03FFFFFFu;
	int64_t simm = (imm26 & (1u << 25)) != 0u ? (int64_t)((uint64_t)imm26 | ~0x03FFFFFFuLL) : (int64_t)imm26;
	uint64_t target;
	if (simm < 0) {
		uint64_t mag = (uint64_t)(-simm) * 4uLL;
		if (mag > pc) {
			return false;
		}
		target = pc - mag;
	} else {
		uint64_t mag = (uint64_t)simm * 4uLL;
		if (mag > UINT64_MAX - pc) {
			return false;
		}
		target = pc + mag;
	}
	if (target == 0u || (target & 3u) != 0u) {
		return false;
	}
	*out_target = target;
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

	if (fn_pc == 0u || (fn_pc & 3u) != 0u ||
	    fn_pc > UINT64_MAX - (RW_BB26_CAP_PROLOGUE_INSNS * 4uLL) ||
	    insns == NULL || out == NULL) {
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

	if (guard_off > UINT64_MAX - guard_page || flag_off > UINT64_MAX - flag_page) {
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
 *   [9]  ldrb   w0, [x8, #imm12]      (width=1) OR
 *        ldr    w0, [x8, #imm12*4]    (width=4) OR ldr x0, [x8, #imm12*8] (width=8)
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

	if (fn_pc == 0u || (fn_pc & 3u) != 0u ||
	    fn_pc > UINT64_MAX - (RW_BB26_CAP_FRAMED_INSNS * 4uLL) ||
	    insns == NULL || out == NULL) {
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
	if ((insns[9] & 0xFFC003FFu) == 0x39400100u) {
		val_off = (insns[9] >> 10) & 0xFFFu;
		width = 1u;
	} else if ((insns[9] & 0xFFC003FFu) == 0xB9400100u) {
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

	if (guard_off > UINT64_MAX - guard_page || val_off > UINT64_MAX - val_page) {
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
	if (guard_ptr == NULL || val_ptr == NULL || (width != 1u && width != 4u && width != 8u)) {
		return false;
	}
	if ((__atomic_load_n(guard_ptr, __ATOMIC_ACQUIRE) & 1u) == 0u) {
		return false;
	}
	if (width == 1u) {
		__atomic_store_n((volatile uint8_t *)val_ptr, desired != 0uLL ? (uint8_t)1u : (uint8_t)0u,
		    __ATOMIC_RELEASE);
	} else if (width == 4u) {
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

	if (fn_pc == 0u || (fn_pc & 3u) != 0u ||
	    fn_pc > UINT64_MAX - (RW_BB26_FF_PROLOGUE_INSNS * 4uLL) ||
	    insns == NULL || out == NULL) {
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
	if (once_off > UINT64_MAX - once_page || flag_off > UINT64_MAX - flag_page) {
		return false;
	}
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

/*
 * Strictly decode 23G90 libIPTelephony.dylib!IMSClientManager::callOnImsQueue(void (^)(void))
 * 8-instruction prologue (0x20da315e0) to locate internal ims::getQueue() (0x20da31648).
 */
static bool
rw_bb26_decode_ipt_call_on_queue_bl(uint64_t fn_pc, const uint32_t insns[RW_BB26_IPT_CALL_QUEUE_INSNS],
    uint64_t *out_get_queue_pc)
{
	if (fn_pc == 0u || (fn_pc & 3u) != 0u ||
	    fn_pc > UINT64_MAX - (RW_BB26_IPT_CALL_QUEUE_INSNS * 4uLL) ||
	    insns == NULL || out_get_queue_pc == NULL) {
		return false;
	}
	if (insns[0] != 0xD503237Fu || insns[1] != 0xD100C3FFu ||
	    insns[2] != 0xA9014FF4u || insns[3] != 0xA9027BFDu ||
	    insns[4] != 0x910083FDu || insns[5] != 0xAA0003F4u ||
	    insns[6] != 0x910023E8u) {
		return false;
	}
	return rw_bb26_decode_bl_target(fn_pc + 7u * 4u, insns[7], out_get_queue_pc);
}

/*
 * Strictly decode 23G90 libIPTelephony.dylib!ims::getQueue() 10-instruction prologue
 * (0x20da31648) to locate the serial dispatch_queue_t singleton slot (0x280f64a60 + slide).
 */
static bool
rw_bb26_decode_ipt_get_queue_slot(uint64_t fn_pc, const uint32_t insns[RW_BB26_IPT_GET_QUEUE_INSNS],
    uint64_t *out_queue_slot)
{
	uint64_t page = 0;

	if (fn_pc == 0u || (fn_pc & 3u) != 0u ||
	    fn_pc > UINT64_MAX - (RW_BB26_IPT_GET_QUEUE_INSNS * 4uLL) ||
	    insns == NULL || out_queue_slot == NULL) {
		return false;
	}
	if (insns[0] != 0xD503237Fu || insns[1] != 0xA9BD57F6u ||
	    insns[2] != 0xA9014FF4u || insns[3] != 0xA9027BFDu ||
	    insns[4] != 0x910083FDu || insns[5] != 0xAA0803F3u) {
		return false;
	}
	/* [6] adrp x21, <page> */
	if (!rw_bb26_decode_adrp_reg(fn_pc + 6u * 4u, insns[6], 21u, &page)) {
		return false;
	}
	/* [7] ldr x20, [x21, #imm12*8] (Rn=21, Rt=20) */
	if ((insns[7] & 0xFFC003FFu) != 0xF94002B4u) {
		return false;
	}
	/* [8] cbz x20, <fwd> (Rt=20, positive forward imm19) */
	if ((insns[8] & 0xFF00001Fu) != 0xB4000014u) {
		return false;
	}
	uint32_t cbz_imm19 = (insns[8] >> 5) & 0x7FFFFu;
	if (cbz_imm19 == 0u || (cbz_imm19 & 0x40000u) != 0u) {
		return false;
	}
	/* [9] str x20, [x19] */
	if (insns[9] != 0xF9000274u) {
		return false;
	}

	uint64_t slot_off = (uint64_t)(((insns[7] >> 10) & 0xFFFu) * 8u);
	if (slot_off > UINT64_MAX - page) {
		return false;
	}
	uint64_t slot = page + slot_off;
	if (slot == 0u || (slot & 7u) != 0u) {
		return false;
	}
	*out_queue_slot = slot;
	return true;
}

/*
 * Strictly decode 23G90 libIPTelephony.dylib!IMSCallManager::sendCallStatusRequest(...)
 * 14-instruction prologue (0x20dafb30c) to locate internal IPTelephonyManager::instance() (0x20da318cc).
 */
static bool
rw_bb26_decode_ipt_send_status_bl(uint64_t fn_pc, const uint32_t insns[RW_BB26_IPT_SEND_STATUS_INSNS],
    uint64_t *out_instance_pc)
{
	if (fn_pc == 0u || (fn_pc & 3u) != 0u ||
	    fn_pc > UINT64_MAX - (RW_BB26_IPT_SEND_STATUS_INSNS * 4uLL) ||
	    insns == NULL || out_instance_pc == NULL) {
		return false;
	}
	if (insns[0] != 0xD503237Fu || insns[1] != 0xD10283FFu ||
	    insns[2] != 0xA90757F6u || insns[3] != 0xA9084FF4u ||
	    insns[4] != 0xA9097BFDu || insns[5] != 0x910243FDu ||
	    insns[6] != 0xAA0403F5u || insns[7] != 0xAA0303F6u ||
	    insns[8] != 0xAA0203F3u || insns[9] != 0xAA0103F4u ||
	    insns[10] != 0xB81D83A2u || insns[11] != 0xD10103A8u ||
	    insns[13] != 0xF85C03A0u) {
		return false;
	}
	return rw_bb26_decode_bl_target(fn_pc + 12u * 4u, insns[12], out_instance_pc);
}

/*
 * Strictly decode 23G90 libIPTelephony.dylib!IPTelephonyManager::instance() 9-instruction prologue
 * (0x20da318cc) to locate the shared_ptr<IPTelephonyManager> singleton slot (0x280f64a40 + slide).
 */
static bool
rw_bb26_decode_ipt_instance_slot(uint64_t fn_pc, const uint32_t insns[RW_BB26_IPT_INSTANCE_INSNS],
    uint64_t *out_mgr_slot)
{
	uint64_t page = 0;

	if (fn_pc == 0u || (fn_pc & 3u) != 0u ||
	    fn_pc > UINT64_MAX - (RW_BB26_IPT_INSTANCE_INSNS * 4uLL) ||
	    insns == NULL || out_mgr_slot == NULL) {
		return false;
	}
	if (insns[0] != 0xD503237Fu || insns[1] != 0xD10103FFu ||
	    insns[2] != 0xA9024FF4u || insns[3] != 0xA9037BFDu ||
	    insns[4] != 0x9100C3FDu || insns[5] != 0xAA0803F3u) {
		return false;
	}
	/* [6] adrp x20, <page> */
	if (!rw_bb26_decode_adrp_reg(fn_pc + 6u * 4u, insns[6], 20u, &page)) {
		return false;
	}
	/* [7] ldr x8, [x20, #imm12*8] (Rn=20, Rt=8) */
	if ((insns[7] & 0xFFC003FFu) != 0xF9400288u) {
		return false;
	}
	/* [8] cbnz x8, <fwd> (Rt=8, positive forward imm19) */
	if ((insns[8] & 0xFF00001Fu) != 0xB5000008u) {
		return false;
	}
	uint32_t cbnz_imm19 = (insns[8] >> 5) & 0x7FFFFu;
	if (cbnz_imm19 == 0u || (cbnz_imm19 & 0x40000u) != 0u) {
		return false;
	}

	uint64_t slot_off = (uint64_t)(((insns[7] >> 10) & 0xFFFu) * 8u);
	if (slot_off > UINT64_MAX - page) {
		return false;
	}
	uint64_t slot = page + slot_off;
	if (slot == 0u || (slot & 7u) != 0u) {
		return false;
	}
	*out_mgr_slot = slot;
	return true;
}

static bool
rw_bb26_validate_ipt_slot_pair(uint64_t mgr_slot, uint64_t queue_slot)
{
	if (mgr_slot == 0u || queue_slot == 0u || (mgr_slot & 7u) != 0u || (queue_slot & 7u) != 0u) {
		return false;
	}
	return queue_slot > mgr_slot && (queue_slot - mgr_slot) <= RW_BB26_IPT_MAX_SLOT_SPAN;
}

static rw_bb26_ctrl_node_t *
rw_bb26_ctrl_map_find(const rw_bb26_ctrl_map_t *map, uint32_t key, bool *out_corrupt)
{
	if (out_corrupt != NULL) {
		*out_corrupt = false;
	}
	if (map == NULL || map->root == NULL) {
		return NULL;
	}
	rw_bb26_ctrl_node_t *cur = map->root;
	for (uint32_t depth = 0u; depth < RW_BB26_RBTREE_MAX_DEPTH && cur != NULL; depth++) {
		if (((uintptr_t)cur & 7u) != 0u) {
			if (out_corrupt != NULL) {
				*out_corrupt = true;
			}
			return NULL;
		}
		if (cur->key == key) {
			return cur;
		}
		cur = (key < cur->key) ? cur->left : cur->right;
	}
	if (cur != NULL && out_corrupt != NULL) {
		*out_corrupt = true;
	}
	return NULL;
}

/*
 * Alias RTPManager::m_controllers[Baseband(2)] -> AVCRTPStackController(1).
 * Must execute serialized on ims::getQueue() (the sole owner of RTPManager).
 * Fail-closed on any unexpected map size, tree cycle, controller m_type, or refcount.
 */
static rw_bb26_alias_status_t
rw_bb26_alias_rtp_controllers_raw(rw_bb26_ctrl_map_t *map, void (*release_fn)(void *),
    rw_bb26_alias_result_t *out)
{
	if (out != NULL) {
		memset(out, 0, sizeof(*out));
		out->status = RW_BB26_ALIAS_NOT_READY;
	}
	if (map == NULL) {
		return RW_BB26_ALIAS_NOT_READY;
	}
	if (map->size > RW_BB26_RTPMGR_MAX_CTRLS) {
		if (out != NULL) {
			out->status = RW_BB26_ALIAS_INVALID_LAYOUT;
		}
		return RW_BB26_ALIAS_INVALID_LAYOUT;
	}
	if (map->root == NULL || map->size < 2u) {
		return RW_BB26_ALIAS_NOT_READY;
	}

	bool corrupt_ap = false;
	bool corrupt_bb = false;
	rw_bb26_ctrl_node_t *node_ap = rw_bb26_ctrl_map_find(map, RW_BB26_RTP_TYPE_AP, &corrupt_ap);
	rw_bb26_ctrl_node_t *node_bb = rw_bb26_ctrl_map_find(map, RW_BB26_RTP_TYPE_BASEBAND, &corrupt_bb);
	if (corrupt_ap || corrupt_bb) {
		if (out != NULL) {
			out->status = RW_BB26_ALIAS_INVALID_LAYOUT;
		}
		return RW_BB26_ALIAS_INVALID_LAYOUT;
	}
	if (node_ap == NULL || node_bb == NULL) {
		return RW_BB26_ALIAS_NOT_READY;
	}

	void *ap_ptr = node_ap->ctrl_ptr;
	rw_bb26_shared_cntrl_t *ap_cntrl = node_ap->ctrl_cntrl;
	void *bb_ptr = node_bb->ctrl_ptr;
	rw_bb26_shared_cntrl_t *bb_cntrl = node_bb->ctrl_cntrl;
	if (ap_ptr == NULL || ap_cntrl == NULL || bb_ptr == NULL || bb_cntrl == NULL ||
	    ((uintptr_t)ap_ptr & 7u) != 0u || ((uintptr_t)ap_cntrl & 7u) != 0u ||
	    ((uintptr_t)bb_ptr & 7u) != 0u || ((uintptr_t)bb_cntrl & 7u) != 0u) {
		if (out != NULL) {
			out->status = RW_BB26_ALIAS_INVALID_LAYOUT;
		}
		return RW_BB26_ALIAS_INVALID_LAYOUT;
	}

	uint32_t ap_type = *(const uint32_t *)((const uint8_t *)ap_ptr + RW_BB26_CTRL_TYPE_OFF);
	uint32_t bb_type = *(const uint32_t *)((const uint8_t *)bb_ptr + RW_BB26_CTRL_TYPE_OFF);
	if (ap_type != RW_BB26_RTP_TYPE_AP) {
		if (out != NULL) {
			out->status = RW_BB26_ALIAS_INVALID_LAYOUT;
		}
		return RW_BB26_ALIAS_INVALID_LAYOUT;
	}
	if (bb_ptr == ap_ptr && bb_cntrl == ap_cntrl) {
		if (out != NULL) {
			out->status = RW_BB26_ALIAS_ALREADY_DONE;
			out->ap_ctrl = ap_ptr;
			out->prev_bb_ctrl = bb_ptr;
		}
		return RW_BB26_ALIAS_ALREADY_DONE;
	}
	if (bb_type != RW_BB26_RTP_TYPE_BASEBAND) {
		if (out != NULL) {
			out->status = RW_BB26_ALIAS_INVALID_LAYOUT;
		}
		return RW_BB26_ALIAS_INVALID_LAYOUT;
	}

	/* libc++ __shared_owners_ is 0-based (0 == 1 strong owner, < 0 == expired/corrupt) */
	int64_t ap_owners = __atomic_load_n(&ap_cntrl->shared_owners, __ATOMIC_ACQUIRE);
	int64_t bb_owners = __atomic_load_n(&bb_cntrl->shared_owners, __ATOMIC_ACQUIRE);
	if (ap_owners < 0 || ap_owners == INT64_MAX || bb_owners < 0) {
		if (out != NULL) {
			out->status = RW_BB26_ALIAS_INVALID_LAYOUT;
		}
		return RW_BB26_ALIAS_INVALID_LAYOUT;
	}

	/* Retain AP controller (+1 strong ref) before storing into key=2 slot */
	(void)__atomic_fetch_add(&ap_cntrl->shared_owners, 1, __ATOMIC_RELAXED);
	node_bb->ctrl_ptr = ap_ptr;
	node_bb->ctrl_cntrl = ap_cntrl;

	bool released = false;
	if (release_fn != NULL) {
		release_fn(bb_cntrl);
		released = true;
	}

	if (out != NULL) {
		out->status = RW_BB26_ALIAS_APPLIED;
		out->ap_ctrl = ap_ptr;
		out->prev_bb_ctrl = bb_ptr;
		out->released_prev = released;
	}
	return RW_BB26_ALIAS_APPLIED;
}

/* -------------------------------------------------------------------------
 * Shared runtime state & mock CF shim (for Linux ASan+LSan+UBSan testing)
 * ------------------------------------------------------------------------- */

static int g_ap_media_active;
static int g_sms_fallback_active;
static uint32_t g_ims_patch_count;
static uint32_t g_ims_idempotent_count;
static uint32_t g_sms_fallback_patch_count;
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

static pthread_mutex_t g_mock_cf_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_mock_cf_live_objs;
static _Thread_local int g_mock_cf_fail_after = -1; /* <0 disables per-thread host OOM injection; 0 fails next alloc */
static struct mock_cf_obj g_mock_true = { MOCK_CF_TYPE_BOOL, 1, true, NULL, true, NULL, 0, 0 };
static struct mock_cf_obj g_mock_false = { MOCK_CF_TYPE_BOOL, 1, true, NULL, false, NULL, 0, 0 };
static const int kCFTypeDictionaryKeyCallBacks = 1;
static const int kCFTypeDictionaryValueCallBacks = 1;

#define kCFBooleanTrue ((CFBooleanRef)&g_mock_true)
#define kCFBooleanFalse ((CFBooleanRef)&g_mock_false)

static struct mock_cf_obj g_mock_str_pool[256];
static size_t g_mock_str_pool_used;

static CFStringRef
mock_cfstr(const char *s)
{
	pthread_mutex_lock(&g_mock_cf_lock);
	for (size_t i = 0; i < g_mock_str_pool_used; i++) {
		if (strcmp(g_mock_str_pool[i].str_val, s) == 0) {
			CFStringRef hit = &g_mock_str_pool[i];
			pthread_mutex_unlock(&g_mock_cf_lock);
			return hit;
		}
	}
	if (g_mock_str_pool_used >= 256u) {
		pthread_mutex_unlock(&g_mock_cf_lock);
		abort();
	}
	struct mock_cf_obj *o = &g_mock_str_pool[g_mock_str_pool_used++];
	o->type_id = MOCK_CF_TYPE_STRING;
	o->refcount = 1;
	o->immortal = true;
	o->str_val = s;
	pthread_mutex_unlock(&g_mock_cf_lock);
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
		int prev = __atomic_fetch_add(&o->refcount, 1, __ATOMIC_RELAXED);
		if (prev <= 0) {
			abort();
		}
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
	int prev = __atomic_fetch_sub(&o->refcount, 1, __ATOMIC_ACQ_REL);
	if (prev <= 0) {
		abort();
	}
	if (prev == 1) {
		if (o->type_id == MOCK_CF_TYPE_DICT) {
			for (size_t i = 0; i < o->count; i++) {
				CFRelease(o->entries[i].key);
				CFRelease(o->entries[i].val);
			}
			free(o->entries);
		}
		free(o);
		(void)__atomic_sub_fetch(&g_mock_cf_live_objs, 1, __ATOMIC_RELAXED);
	}
}

static CFMutableDictionaryRef
CFDictionaryCreateMutable(CFAllocatorRef alloc, CFIndex capacity, const void *kcb, const void *vcb)
{
	(void)alloc;
	(void)capacity;
	(void)kcb;
	(void)vcb;
	bool fail_now = false;
	if (g_mock_cf_fail_after >= 0) {
		if (g_mock_cf_fail_after == 0) {
			g_mock_cf_fail_after = -1;
			fail_now = true;
		} else {
			g_mock_cf_fail_after--;
		}
	}
	if (fail_now) {
		return NULL;
	}
	struct mock_cf_obj *d = (struct mock_cf_obj *)calloc(1, sizeof(*d));
	if (d == NULL) {
		return NULL;
	}
	d->type_id = MOCK_CF_TYPE_DICT;
	d->refcount = 1;
	d->immortal = false;
	(void)__atomic_add_fetch(&g_mock_cf_live_objs, 1, __ATOMIC_RELAXED);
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
static uint32_t g_mock_log_count;

__attribute__((format(printf, 1, 2)))
static void
bb_log(const char *fmt, ...)
{
	va_list ap;
	pthread_mutex_lock(&g_mock_cf_lock);
	va_start(ap, fmt);
	(void)vsnprintf(g_mock_last_log, sizeof(g_mock_last_log), fmt, ap);
	va_end(ap);
	g_mock_log_count++;
	pthread_mutex_unlock(&g_mock_cf_lock);
}

/* Host-only bridge helpers exported for C++17 inject_bb26_cxx.cpp MT + RAII stress tests */
typedef struct mock_xpc_dict {
	int  refcnt;
	char number[64];
	char qualified_number[64];
	char trusted_number[64];
} mock_xpc_dict_t;

static int g_mock_xpc_live_objs;

void *rw_bb26_host_make_xpc_phone(const char *num, const char *qnum, const char *trusted);
const char *rw_bb26_host_xpc_get_str(void *obj, const char *key);
void rw_bb26_host_xpc_release(void *obj);
int rw_bb26_host_live_xpc_objs(void);
void rw_bb26_host_reset_phone_cache(void);
void rw_bb26_note_sim_slot(int slot);
int rw_bb26_take_sim_slot(void);
void rw_bb26_patch_rest_phone_number(void *xpc_dict, int hint_slot);
bool rw_bb26_get_ims_trusted_num(int slot, char *out, size_t cap);

void *
rw_bb26_host_make_xpc_phone(const char *num, const char *qnum, const char *trusted)
{
	mock_xpc_dict_t *d = (mock_xpc_dict_t *)calloc(1u, sizeof(*d));
	if (d == NULL) {
		return NULL;
	}
	d->refcnt = 1;
	if (num != NULL) {
		snprintf(d->number, sizeof(d->number), "%s", num);
	}
	if (qnum != NULL) {
		snprintf(d->qualified_number, sizeof(d->qualified_number), "%s", qnum);
	}
	if (trusted != NULL) {
		snprintf(d->trusted_number, sizeof(d->trusted_number), "%s", trusted);
	}
	(void)__atomic_add_fetch(&g_mock_xpc_live_objs, 1, __ATOMIC_RELAXED);
	return d;
}

const char *
rw_bb26_host_xpc_get_str(void *obj, const char *key)
{
	const mock_xpc_dict_t *d = (const mock_xpc_dict_t *)obj;
	if (d == NULL || key == NULL) {
		return NULL;
	}
	if (strcmp(key, "number") == 0) {
		return d->number;
	}
	if (strcmp(key, "qualified_number") == 0) {
		return d->qualified_number;
	}
	if (strcmp(key, "trusted_number") == 0) {
		return d->trusted_number;
	}
	return NULL;
}

void
rw_bb26_host_xpc_release(void *obj)
{
	mock_xpc_dict_t *d = (mock_xpc_dict_t *)obj;
	if (d == NULL) {
		return;
	}
	if (__atomic_sub_fetch(&d->refcnt, 1, __ATOMIC_ACQ_REL) == 0) {
		free(d);
		(void)__atomic_sub_fetch(&g_mock_xpc_live_objs, 1, __ATOMIC_RELAXED);
	}
}

int
rw_bb26_host_live_xpc_objs(void)
{
	return __atomic_load_n(&g_mock_xpc_live_objs, __ATOMIC_ACQUIRE);
}

void rw_bb26_host_set_gates(int ap_active, int sms_active);
void rw_bb26_host_set_oom_after(int fail_after);
int rw_bb26_host_live_cf_objs(void);
void rw_bb26_host_reset_counters(void);
void rw_bb26_host_get_counters(uint32_t *ims_cnt, uint32_t *sms_cnt, uint32_t *bypass_cnt);
uint32_t rw_bb26_host_get_idemp_count(void);
uint32_t rw_bb26_host_get_log_count(void);
CFDictionaryRef rw_bb26_host_make_ims_plist(int with_sms, int enable_ap_false);
CFDictionaryRef rw_bb26_host_make_non_ims_plist(void);
bool rw_bb26_host_verify_patched(CFTypeRef plist, int expect_ap, int expect_sms);
bool rw_bb26_host_verify_unmodified(CFTypeRef plist);
bool rw_bb26_host_verify_any_valid_plist(CFTypeRef plist);
bool rw_bb26_host_rbtree_stress_step(uint64_t seed);
CFDictionaryRef rw_bb26_host_make_nested_malformed_plist(int variant);
bool rw_bb26_host_verify_nested_variant(CFTypeRef plist, int variant, int mode);
void rw_bb26_host_init_wide_keys(void);
CFDictionaryRef rw_bb26_host_make_wide_ims_plist(int n_keys);
bool rw_bb26_host_verify_wide_plist(CFTypeRef plist, int n_keys, int mode);
void rw_bb26_host_cf_release(CFTypeRef cf);

void
rw_bb26_host_set_gates(int ap_active, int sms_active)
{
	__atomic_store_n(&g_ap_media_active, ap_active ? 1 : 0, __ATOMIC_RELEASE);
	__atomic_store_n(&g_sms_fallback_active, sms_active ? 1 : 0, __ATOMIC_RELEASE);
}

void
rw_bb26_host_set_oom_after(int fail_after)
{
	g_mock_cf_fail_after = fail_after;
}

int
rw_bb26_host_live_cf_objs(void)
{
	return __atomic_load_n(&g_mock_cf_live_objs, __ATOMIC_ACQUIRE);
}

void
rw_bb26_host_reset_counters(void)
{
	__atomic_store_n(&g_ims_patch_count, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_ims_idempotent_count, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_sms_fallback_patch_count, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&g_verify_bypass_count, 0u, __ATOMIC_RELEASE);
	pthread_mutex_lock(&g_mock_cf_lock);
	g_mock_last_log[0] = '\0';
	g_mock_log_count = 0u;
	pthread_mutex_unlock(&g_mock_cf_lock);
}

uint32_t
rw_bb26_host_get_idemp_count(void)
{
	return __atomic_load_n(&g_ims_idempotent_count, __ATOMIC_ACQUIRE);
}

uint32_t
rw_bb26_host_get_log_count(void)
{
	uint32_t n;
	pthread_mutex_lock(&g_mock_cf_lock);
	n = g_mock_log_count;
	pthread_mutex_unlock(&g_mock_cf_lock);
	return n;
}

void
rw_bb26_host_get_counters(uint32_t *ims_cnt, uint32_t *sms_cnt, uint32_t *bypass_cnt)
{
	if (ims_cnt != NULL) {
		*ims_cnt = __atomic_load_n(&g_ims_patch_count, __ATOMIC_ACQUIRE);
	}
	if (sms_cnt != NULL) {
		*sms_cnt = __atomic_load_n(&g_sms_fallback_patch_count, __ATOMIC_ACQUIRE);
	}
	if (bypass_cnt != NULL) {
		*bypass_cnt = __atomic_load_n(&g_verify_bypass_count, __ATOMIC_ACQUIRE);
	}
}

CFDictionaryRef
rw_bb26_host_make_ims_plist(int with_sms, int enable_ap_false)
{
	CFMutableDictionaryRef root = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFMutableDictionaryRef ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFMutableDictionaryRef media = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFMutableDictionaryRef voap = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFDictionarySetValue(voap, CFSTR("EnableAPOnlyMode"), enable_ap_false ? kCFBooleanFalse : kCFBooleanTrue);
	CFDictionarySetValue(voap, CFSTR("KeepExistingKey"), CFSTR("preserved"));
	CFDictionarySetValue(media, CFSTR("VoiceOnAP"), voap);
	CFRelease(voap);
	CFDictionarySetValue(ims, CFSTR("Media"), media);
	CFRelease(media);
	if (with_sms) {
		CFMutableDictionaryRef sms = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(sms, CFSTR("TransportFallback"), kCFBooleanFalse);
		CFDictionarySetValue(sms, CFSTR("allowCSFBInVolteMode"), kCFBooleanTrue);
		CFDictionarySetValue(ims, CFSTR("SMS"), sms);
		CFRelease(sms);
	}
	CFDictionarySetValue(root, CFSTR("IMSConfig"), ims);
	CFRelease(ims);
	CFDictionarySetValue(root, CFSTR("CarrierName"), CFSTR("HostMT"));
	return root;
}

CFDictionaryRef
rw_bb26_host_make_non_ims_plist(void)
{
	CFMutableDictionaryRef info = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFDictionarySetValue(info, CFSTR("CFBundleIdentifier"), CFSTR("com.apple.Unicom_cn"));
	return info;
}

bool
rw_bb26_host_verify_patched(CFTypeRef plist, int expect_ap, int expect_sms)
{
	if (plist == NULL || CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFDictionaryRef root = (CFDictionaryRef)plist;
	if (CFDictionaryGetValue(root, CFSTR("CarrierName")) != CFSTR("HostMT")) {
		return false;
	}
	CFDictionaryRef ims = (CFDictionaryRef)CFDictionaryGetValue(root, CFSTR("IMSConfig"));
	if (ims == NULL || CFGetTypeID(ims) != CFDictionaryGetTypeID()) {
		return false;
	}
	if (expect_ap) {
		CFDictionaryRef media = (CFDictionaryRef)CFDictionaryGetValue(ims, CFSTR("Media"));
		CFDictionaryRef voap = media != NULL ? (CFDictionaryRef)CFDictionaryGetValue(media, CFSTR("VoiceOnAP")) : NULL;
		CFDictionaryRef intern = (CFDictionaryRef)CFDictionaryGetValue(ims, CFSTR("Internal"));
		if (voap == NULL || intern == NULL) {
			return false;
		}
		if (CFDictionaryGetValue(voap, CFSTR("EnableAPOnlyMode")) != kCFBooleanTrue ||
		    CFDictionaryGetValue(voap, CFSTR("KeepExistingKey")) != CFSTR("preserved") ||
		    CFDictionaryGetValue(intern, CFSTR("UseAPMediaStack")) != kCFBooleanTrue ||
		    CFDictionaryGetValue(intern, CFSTR("AllowRTPStackHandover")) != kCFBooleanFalse) {
			return false;
		}
	}
	if (expect_sms) {
		CFDictionaryRef sms = (CFDictionaryRef)CFDictionaryGetValue(ims, CFSTR("SMS"));
		if (sms == NULL ||
		    CFDictionaryGetValue(sms, CFSTR("TransportFallback")) != kCFBooleanTrue ||
		    CFDictionaryGetValue(sms, CFSTR("allowCSFBInVolteMode")) != kCFBooleanTrue) {
			return false;
		}
	}
	return true;
}

bool
rw_bb26_host_verify_unmodified(CFTypeRef plist)
{
	if (plist == NULL || CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFDictionaryRef root = (CFDictionaryRef)plist;
	CFDictionaryRef ims = (CFDictionaryRef)CFDictionaryGetValue(root, CFSTR("IMSConfig"));
	if (ims == NULL) {
		return false;
	}
	CFDictionaryRef media = (CFDictionaryRef)CFDictionaryGetValue(ims, CFSTR("Media"));
	CFDictionaryRef voap = media != NULL ? (CFDictionaryRef)CFDictionaryGetValue(media, CFSTR("VoiceOnAP")) : NULL;
	if (voap == NULL || CFDictionaryGetValue(voap, CFSTR("EnableAPOnlyMode")) != kCFBooleanFalse) {
		return false;
	}
	return CFDictionaryGetValue(ims, CFSTR("Internal")) == NULL;
}

bool
rw_bb26_host_verify_any_valid_plist(CFTypeRef plist)
{
	if (plist == NULL || CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFDictionaryRef root = (CFDictionaryRef)plist;
	if (CFDictionaryGetValue(root, CFSTR("CarrierName")) != CFSTR("HostMT")) {
		return false;
	}
	CFDictionaryRef ims = (CFDictionaryRef)CFDictionaryGetValue(root, CFSTR("IMSConfig"));
	if (ims == NULL || CFGetTypeID(ims) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFDictionaryRef media = (CFDictionaryRef)CFDictionaryGetValue(ims, CFSTR("Media"));
	CFDictionaryRef voap = media != NULL ? (CFDictionaryRef)CFDictionaryGetValue(media, CFSTR("VoiceOnAP")) : NULL;
	if (voap == NULL || CFDictionaryGetValue(voap, CFSTR("KeepExistingKey")) != CFSTR("preserved")) {
		return false;
	}
	CFDictionaryRef intern = (CFDictionaryRef)CFDictionaryGetValue(ims, CFSTR("Internal"));
	if (intern != NULL) {
		if (CFDictionaryGetValue(voap, CFSTR("EnableAPOnlyMode")) != kCFBooleanTrue ||
		    CFDictionaryGetValue(intern, CFSTR("UseAPMediaStack")) != kCFBooleanTrue ||
		    CFDictionaryGetValue(intern, CFSTR("AllowRTPStackHandover")) != kCFBooleanFalse) {
			return false;
		}
	} else {
		if (CFDictionaryGetValue(voap, CFSTR("EnableAPOnlyMode")) != kCFBooleanFalse) {
			return false;
		}
	}
	CFDictionaryRef sms = (CFDictionaryRef)CFDictionaryGetValue(ims, CFSTR("SMS"));
	if (sms != NULL) {
		CFTypeRef tf = CFDictionaryGetValue(sms, CFSTR("TransportFallback"));
		if ((tf != kCFBooleanTrue && tf != kCFBooleanFalse) ||
		    CFDictionaryGetValue(sms, CFSTR("allowCSFBInVolteMode")) != kCFBooleanTrue) {
			return false;
		}
	}
	return true;
}

static void
rw_bb26_host_mt_release_shared(void *cntrl_void)
{
	rw_bb26_shared_cntrl_t *c = (rw_bb26_shared_cntrl_t *)cntrl_void;
	(void)__atomic_fetch_sub(&c->shared_owners, 1, __ATOMIC_ACQ_REL);
}

bool
rw_bb26_host_rbtree_stress_step(uint64_t seed)
{
	_Alignas(8) uint8_t ap_obj[0x48];
	_Alignas(8) uint8_t bb_obj[0x48];
	_Alignas(8) uint8_t unk_obj[0x48];
	memset(ap_obj, 0, sizeof(ap_obj));
	memset(bb_obj, 0, sizeof(bb_obj));
	memset(unk_obj, 0, sizeof(unk_obj));
	*(uint32_t *)(ap_obj + RW_BB26_CTRL_TYPE_OFF) = RW_BB26_RTP_TYPE_AP;
	*(uint32_t *)(bb_obj + RW_BB26_CTRL_TYPE_OFF) = RW_BB26_RTP_TYPE_BASEBAND;
	*(uint32_t *)(unk_obj + RW_BB26_CTRL_TYPE_OFF) = 77u;

	rw_bb26_ctrl_node_t nodes[3];
	rw_bb26_shared_cntrl_t ctrls[2];
	memset(nodes, 0, sizeof(nodes));
	memset(ctrls, 0, sizeof(ctrls));
	rw_bb26_alias_result_t res;

	uint32_t mode = (uint32_t)(seed & 3uLL);
	int64_t ap_init = (int64_t)((seed >> 4) & 7uLL);
	int64_t bb_init = (int64_t)((seed >> 8) & 7uLL);
	ctrls[0].shared_owners = ap_init;
	ctrls[1].shared_owners = bb_init;

	if (mode == 0u) {
		nodes[0].key = RW_BB26_RTP_TYPE_AP;
		nodes[0].ctrl_ptr = ap_obj;
		nodes[0].ctrl_cntrl = &ctrls[0];
		nodes[0].parent = &nodes[1];
		nodes[1].key = RW_BB26_RTP_TYPE_BASEBAND;
		nodes[1].ctrl_ptr = bb_obj;
		nodes[1].ctrl_cntrl = &ctrls[1];
		nodes[1].left = &nodes[0];
		nodes[1].is_black = 1u;
		rw_bb26_ctrl_map_t map = { &nodes[0], &nodes[1], 2u };
		if (rw_bb26_alias_rtp_controllers_raw(&map, rw_bb26_host_mt_release_shared, &res) != RW_BB26_ALIAS_APPLIED) {
			return false;
		}
		if (!res.released_prev || nodes[1].ctrl_ptr != ap_obj || nodes[1].ctrl_cntrl != &ctrls[0] ||
		    ctrls[0].shared_owners != ap_init + 1 || ctrls[1].shared_owners != bb_init - 1) {
			return false;
		}
		if (rw_bb26_alias_rtp_controllers_raw(&map, rw_bb26_host_mt_release_shared, &res) != RW_BB26_ALIAS_ALREADY_DONE) {
			return false;
		}
		return ctrls[0].shared_owners == ap_init + 1 && ctrls[1].shared_owners == bb_init - 1;
	}
	if (mode == 1u) {
		nodes[0].key = 0u;
		nodes[1].key = RW_BB26_RTP_TYPE_AP;
		nodes[1].left = &nodes[0];
		nodes[1].right = &nodes[2];
		nodes[1].ctrl_ptr = ap_obj;
		nodes[1].ctrl_cntrl = &ctrls[0];
		nodes[2].key = RW_BB26_RTP_TYPE_BASEBAND;
		nodes[2].ctrl_ptr = bb_obj;
		nodes[2].ctrl_cntrl = &ctrls[1];
		rw_bb26_ctrl_map_t map = { &nodes[0], &nodes[1], 3u };
		if (rw_bb26_alias_rtp_controllers_raw(&map, NULL, &res) != RW_BB26_ALIAS_APPLIED) {
			return false;
		}
		if (res.released_prev || nodes[2].ctrl_ptr != ap_obj || ctrls[0].shared_owners != ap_init + 1 ||
		    ctrls[1].shared_owners != bb_init) {
			return false;
		}
		return rw_bb26_alias_rtp_controllers_raw(&map, NULL, &res) == RW_BB26_ALIAS_ALREADY_DONE;
	}
	if (mode == 2u) {
		nodes[0].key = RW_BB26_RTP_TYPE_AP;
		nodes[0].ctrl_ptr = ap_obj;
		nodes[0].ctrl_cntrl = &ctrls[0];
		nodes[1].key = RW_BB26_RTP_TYPE_BASEBAND;
		nodes[1].ctrl_ptr = (seed & 4uLL) ? unk_obj : bb_obj;
		nodes[1].ctrl_cntrl = &ctrls[1];
		nodes[1].left = &nodes[0];
		if ((seed & 4uLL) == 0uLL) {
			ctrls[0].shared_owners = INT64_MAX;
		}
		void *orig_ptr = nodes[1].ctrl_ptr;
		int64_t orig_cnt = ctrls[0].shared_owners;
		rw_bb26_ctrl_map_t map = { &nodes[0], &nodes[1], 2u };
		if (rw_bb26_alias_rtp_controllers_raw(&map, rw_bb26_host_mt_release_shared, &res) != RW_BB26_ALIAS_INVALID_LAYOUT) {
			return false;
		}
		return nodes[1].ctrl_ptr == orig_ptr && ctrls[0].shared_owners == orig_cnt;
	}
	/* mode == 3: cyclic tree must fail closed */
	nodes[0].key = 0u;
	nodes[0].right = &nodes[1];
	nodes[1].key = 3u;
	nodes[1].left = &nodes[0];
	rw_bb26_ctrl_map_t cyc = { &nodes[0], &nodes[0], 2u };
	return rw_bb26_alias_rtp_controllers_raw(&cyc, rw_bb26_host_mt_release_shared, &res) == RW_BB26_ALIAS_INVALID_LAYOUT;
}

CFDictionaryRef
rw_bb26_host_make_nested_malformed_plist(int variant)
{
	CFMutableDictionaryRef root = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFDictionarySetValue(root, CFSTR("CarrierName"), CFSTR("HostW13"));

	/* 5-level deep sibling subtree (must always survive IMSConfig patching intact) */
	CFMutableDictionaryRef l4 = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFDictionarySetValue(l4, CFSTR("BundleTag"), CFSTR("NestedW13"));
	CFMutableDictionaryRef l3 = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFDictionarySetValue(l3, CFSTR("L4"), l4);
	CFRelease(l4);
	CFMutableDictionaryRef l2 = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFDictionarySetValue(l2, CFSTR("L3"), l3);
	CFRelease(l3);
	CFMutableDictionaryRef l1 = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFDictionarySetValue(l1, CFSTR("L2"), l2);
	CFRelease(l2);
	CFMutableDictionaryRef ov = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFDictionarySetValue(ov, CFSTR("L1"), l1);
	CFRelease(l1);
	CFDictionarySetValue(root, CFSTR("Overrides"), ov);
	CFRelease(ov);

	if (variant == 3) {
		/* Top-level scalar IMSConfig -> patcher must return original untouched */
		CFDictionarySetValue(root, CFSTR("IMSConfig"), CFSTR("scalar_ims"));
		return root;
	}

	CFMutableDictionaryRef ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	if (variant == 0) {
		CFMutableDictionaryRef codec = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(codec, CFSTR("EVS"), kCFBooleanTrue);
		CFMutableDictionaryRef voap = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(voap, CFSTR("EnableAPOnlyMode"), kCFBooleanFalse);
		CFDictionarySetValue(voap, CFSTR("CodecList"), codec);
		CFRelease(codec);
		CFMutableDictionaryRef media = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(media, CFSTR("VoiceOnAP"), voap);
		CFRelease(voap);
		CFDictionarySetValue(ims, CFSTR("Media"), media);
		CFRelease(media);

		CFMutableDictionaryRef intern = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(intern, CFSTR("AllowRTPStackHandover"), kCFBooleanTrue);
		CFDictionarySetValue(intern, CFSTR("ExtraFlag"), kCFBooleanTrue);
		CFDictionarySetValue(ims, CFSTR("Internal"), intern);
		CFRelease(intern);

		CFMutableDictionaryRef sms = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(sms, CFSTR("TransportFallback"), kCFBooleanFalse);
		CFDictionarySetValue(sms, CFSTR("allowCSFBInVolteMode"), kCFBooleanTrue);
		CFDictionarySetValue(ims, CFSTR("SMS"), sms);
		CFRelease(sms);
	} else if (variant == 1) {
		/* Malformed scalar subfields under IMSConfig */
		CFDictionarySetValue(ims, CFSTR("Media"), kCFBooleanFalse);
		CFDictionarySetValue(ims, CFSTR("Internal"), CFSTR("bad_int"));
		CFDictionarySetValue(ims, CFSTR("SMS"), kCFBooleanTrue);
	} else if (variant == 2) {
		/* Valid Media dict with malformed VoiceOnAP + valid SMS dict */
		CFMutableDictionaryRef media = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(media, CFSTR("SiblingMedia"), CFSTR("keep_m"));
		CFDictionarySetValue(media, CFSTR("VoiceOnAP"), CFSTR("bad_voap"));
		CFDictionarySetValue(ims, CFSTR("Media"), media);
		CFRelease(media);

		CFMutableDictionaryRef sms = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(sms, CFSTR("TransportFallback"), kCFBooleanFalse);
		CFDictionarySetValue(sms, CFSTR("allowCSFBInVolteMode"), kCFBooleanTrue);
		CFDictionarySetValue(ims, CFSTR("SMS"), sms);
		CFRelease(sms);
	} else if (variant == 4) {
		/* SMS-only IMSConfig (no Media, no Internal) */
		CFMutableDictionaryRef sms = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(sms, CFSTR("TransportFallback"), kCFBooleanFalse);
		CFDictionarySetValue(sms, CFSTR("allowCSFBInVolteMode"), kCFBooleanTrue);
		CFDictionarySetValue(ims, CFSTR("SMS"), sms);
		CFRelease(sms);
	}
	/* variant == 5: empty IMSConfig dict */
	CFDictionarySetValue(root, CFSTR("IMSConfig"), ims);
	CFRelease(ims);
	return root;
}

static bool
rw_bb26_host_check_nested_sibling(CFDictionaryRef root)
{
	if (CFDictionaryGetValue(root, CFSTR("CarrierName")) != CFSTR("HostW13")) {
		return false;
	}
	CFTypeRef ov = CFDictionaryGetValue(root, CFSTR("Overrides"));
	if (ov == NULL || CFGetTypeID(ov) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFTypeRef l1 = CFDictionaryGetValue((CFDictionaryRef)ov, CFSTR("L1"));
	if (l1 == NULL || CFGetTypeID(l1) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFTypeRef l2 = CFDictionaryGetValue((CFDictionaryRef)l1, CFSTR("L2"));
	if (l2 == NULL || CFGetTypeID(l2) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFTypeRef l3 = CFDictionaryGetValue((CFDictionaryRef)l2, CFSTR("L3"));
	if (l3 == NULL || CFGetTypeID(l3) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFTypeRef l4 = CFDictionaryGetValue((CFDictionaryRef)l3, CFSTR("L4"));
	if (l4 == NULL || CFGetTypeID(l4) != CFDictionaryGetTypeID()) {
		return false;
	}
	return CFDictionaryGetValue((CFDictionaryRef)l4, CFSTR("BundleTag")) == CFSTR("NestedW13");
}

/* mode: 0=strict unmodified, 1=strict patched (gates 1,1), 2=any valid (dynamic gates) */
bool
rw_bb26_host_verify_nested_variant(CFTypeRef plist, int variant, int mode)
{
	if (plist == NULL || CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFDictionaryRef root = (CFDictionaryRef)plist;
	if (!rw_bb26_host_check_nested_sibling(root)) {
		return false;
	}
	CFTypeRef raw_ims = CFDictionaryGetValue(root, CFSTR("IMSConfig"));
	if (variant == 3) {
		return raw_ims == CFSTR("scalar_ims");
	}
	if (raw_ims == NULL || CFGetTypeID(raw_ims) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFDictionaryRef ims = (CFDictionaryRef)raw_ims;
	CFTypeRef media = CFDictionaryGetValue(ims, CFSTR("Media"));
	CFTypeRef intern = CFDictionaryGetValue(ims, CFSTR("Internal"));
	CFTypeRef sms = CFDictionaryGetValue(ims, CFSTR("SMS"));

	bool ap_patched = false;
	if (media != NULL && CFGetTypeID(media) == CFDictionaryGetTypeID() &&
	    intern != NULL && CFGetTypeID(intern) == CFDictionaryGetTypeID()) {
		CFTypeRef voap = CFDictionaryGetValue((CFDictionaryRef)media, CFSTR("VoiceOnAP"));
		if (voap != NULL && CFGetTypeID(voap) == CFDictionaryGetTypeID() &&
		    CFDictionaryGetValue((CFDictionaryRef)voap, CFSTR("EnableAPOnlyMode")) == kCFBooleanTrue &&
		    CFDictionaryGetValue((CFDictionaryRef)intern, CFSTR("UseAPMediaStack")) == kCFBooleanTrue &&
		    CFDictionaryGetValue((CFDictionaryRef)intern, CFSTR("AllowRTPStackHandover")) == kCFBooleanFalse) {
			ap_patched = true;
		}
	}

	if (variant == 0) {
		if (media == NULL || CFGetTypeID(media) != CFDictionaryGetTypeID() ||
		    intern == NULL || CFGetTypeID(intern) != CFDictionaryGetTypeID() ||
		    sms == NULL || CFGetTypeID(sms) != CFDictionaryGetTypeID()) {
			return false;
		}
		CFTypeRef voap = CFDictionaryGetValue((CFDictionaryRef)media, CFSTR("VoiceOnAP"));
		if (voap == NULL || CFGetTypeID(voap) != CFDictionaryGetTypeID()) {
			return false;
		}
		CFTypeRef codec = CFDictionaryGetValue((CFDictionaryRef)voap, CFSTR("CodecList"));
		if (codec == NULL || CFGetTypeID(codec) != CFDictionaryGetTypeID() ||
		    CFDictionaryGetValue((CFDictionaryRef)codec, CFSTR("EVS")) != kCFBooleanTrue ||
		    CFDictionaryGetValue((CFDictionaryRef)intern, CFSTR("ExtraFlag")) != kCFBooleanTrue ||
		    CFDictionaryGetValue((CFDictionaryRef)sms, CFSTR("allowCSFBInVolteMode")) != kCFBooleanTrue) {
			return false;
		}
		CFTypeRef tf = CFDictionaryGetValue((CFDictionaryRef)sms, CFSTR("TransportFallback"));
		if (mode == 0) {
			return !ap_patched &&
			    CFDictionaryGetValue((CFDictionaryRef)voap, CFSTR("EnableAPOnlyMode")) == kCFBooleanFalse &&
			    CFDictionaryGetValue((CFDictionaryRef)intern, CFSTR("AllowRTPStackHandover")) == kCFBooleanTrue &&
			    tf == kCFBooleanFalse;
		}
		if (mode == 1) {
			return ap_patched && tf == kCFBooleanTrue;
		}
		bool ap_unmod = (CFDictionaryGetValue((CFDictionaryRef)voap, CFSTR("EnableAPOnlyMode")) == kCFBooleanFalse &&
		    CFDictionaryGetValue((CFDictionaryRef)intern, CFSTR("AllowRTPStackHandover")) == kCFBooleanTrue &&
		    CFDictionaryGetValue((CFDictionaryRef)intern, CFSTR("UseAPMediaStack")) == NULL);
		return (ap_patched || ap_unmod) && (tf == kCFBooleanTrue || tf == kCFBooleanFalse);
	}

	if (variant == 1) {
		/* Non-dict SMS must NEVER be overwritten */
		if (sms != kCFBooleanTrue) {
			return false;
		}
		bool raw_unmod = (media == kCFBooleanFalse && intern == CFSTR("bad_int"));
		if (mode == 0) {
			return raw_unmod;
		}
		if (mode == 1) {
			return ap_patched;
		}
		return ap_patched || raw_unmod;
	}

	if (variant == 2) {
		if (media == NULL || CFGetTypeID(media) != CFDictionaryGetTypeID() ||
		    CFDictionaryGetValue((CFDictionaryRef)media, CFSTR("SiblingMedia")) != CFSTR("keep_m") ||
		    sms == NULL || CFGetTypeID(sms) != CFDictionaryGetTypeID() ||
		    CFDictionaryGetValue((CFDictionaryRef)sms, CFSTR("allowCSFBInVolteMode")) != kCFBooleanTrue) {
			return false;
		}
		CFTypeRef voap = CFDictionaryGetValue((CFDictionaryRef)media, CFSTR("VoiceOnAP"));
		CFTypeRef tf = CFDictionaryGetValue((CFDictionaryRef)sms, CFSTR("TransportFallback"));
		bool ap_unmod = (voap == CFSTR("bad_voap") && intern == NULL);
		if (mode == 0) {
			return ap_unmod && tf == kCFBooleanFalse;
		}
		if (mode == 1) {
			return ap_patched && tf == kCFBooleanTrue;
		}
		return (ap_patched || ap_unmod) && (tf == kCFBooleanTrue || tf == kCFBooleanFalse);
	}

	if (variant == 4) {
		if (sms == NULL || CFGetTypeID(sms) != CFDictionaryGetTypeID() ||
		    CFDictionaryGetValue((CFDictionaryRef)sms, CFSTR("allowCSFBInVolteMode")) != kCFBooleanTrue) {
			return false;
		}
		CFTypeRef tf = CFDictionaryGetValue((CFDictionaryRef)sms, CFSTR("TransportFallback"));
		bool ap_unmod = (media == NULL && intern == NULL);
		if (mode == 0) {
			return ap_unmod && tf == kCFBooleanFalse;
		}
		if (mode == 1) {
			return ap_patched && tf == kCFBooleanTrue;
		}
		return (ap_patched || ap_unmod) && (tf == kCFBooleanTrue || tf == kCFBooleanFalse);
	}

	/* variant == 5: empty IMSConfig dict — SMS must NEVER be synthesized */
	if (sms != NULL) {
		return false;
	}
	bool ap_unmod = (media == NULL && intern == NULL);
	if (mode == 0) {
		return ap_unmod;
	}
	if (mode == 1) {
		return ap_patched;
	}
	return ap_patched || ap_unmod;
}

static char g_wide_key_bufs[128][24];
static CFStringRef g_wide_key_refs[128];
static CFStringRef g_wide_val_ref;
static CFStringRef g_wide_host_ref;

void
rw_bb26_host_init_wide_keys(void)
{
	if (g_wide_key_refs[0] != NULL) {
		return;
	}
	for (unsigned i = 0u; i < 128u; i++) {
		(void)snprintf(g_wide_key_bufs[i], sizeof(g_wide_key_bufs[i]), "WideKey_%03u", i);
		g_wide_key_refs[i] = mock_cfstr(g_wide_key_bufs[i]);
	}
	g_wide_val_ref = CFSTR("WideVal");
	g_wide_host_ref = CFSTR("HostW16");
}

CFDictionaryRef
rw_bb26_host_make_wide_ims_plist(int n_keys)
{
	int n = n_keys < 32 ? 32 : (n_keys > 128 ? 128 : n_keys);
	CFMutableDictionaryRef root = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFDictionarySetValue(root, CFSTR("CarrierName"), g_wide_host_ref);
	for (int i = 0; i < n; i++) {
		CFDictionarySetValue(root, g_wide_key_refs[i], g_wide_val_ref);
	}

	CFMutableDictionaryRef voap = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFDictionarySetValue(voap, CFSTR("EnableAPOnlyMode"), kCFBooleanFalse);
	for (int i = 0; i < 32; i++) {
		CFDictionarySetValue(voap, g_wide_key_refs[i], g_wide_val_ref);
	}
	CFMutableDictionaryRef media = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFDictionarySetValue(media, CFSTR("VoiceOnAP"), voap);
	CFRelease(voap);

	CFMutableDictionaryRef sms = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	CFDictionarySetValue(sms, CFSTR("TransportFallback"), kCFBooleanFalse);
	CFDictionarySetValue(sms, CFSTR("allowCSFBInVolteMode"), kCFBooleanTrue);

	CFMutableDictionaryRef ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
	for (int i = 0; i < n; i++) {
		CFDictionarySetValue(ims, g_wide_key_refs[i], g_wide_val_ref);
	}
	CFDictionarySetValue(ims, CFSTR("Media"), media);
	CFRelease(media);
	CFDictionarySetValue(ims, CFSTR("SMS"), sms);
	CFRelease(sms);

	CFDictionarySetValue(root, CFSTR("IMSConfig"), ims);
	CFRelease(ims);
	return root;
}

/* mode: 0=strict unmodified, 1=strict patched (gates 1,1), 2=any valid (dynamic gates) */
bool
rw_bb26_host_verify_wide_plist(CFTypeRef plist, int n_keys, int mode)
{
	int n = n_keys < 32 ? 32 : (n_keys > 128 ? 128 : n_keys);
	if (plist == NULL || CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFDictionaryRef root = (CFDictionaryRef)plist;
	if (root->count != (size_t)n + 2u || CFDictionaryGetValue(root, CFSTR("CarrierName")) != g_wide_host_ref) {
		return false;
	}
	int probes[5] = { 0, n / 4, n / 2, (3 * n) / 4, n - 1 };
	for (int p = 0; p < 5; p++) {
		if (CFDictionaryGetValue(root, g_wide_key_refs[probes[p]]) != g_wide_val_ref) {
			return false;
		}
	}
	CFTypeRef raw_ims = CFDictionaryGetValue(root, CFSTR("IMSConfig"));
	if (raw_ims == NULL || CFGetTypeID(raw_ims) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFDictionaryRef ims = (CFDictionaryRef)raw_ims;
	if (ims->count < (size_t)n + 2u) {
		return false;
	}
	for (int p = 0; p < 5; p++) {
		if (CFDictionaryGetValue(ims, g_wide_key_refs[probes[p]]) != g_wide_val_ref) {
			return false;
		}
	}
	CFTypeRef raw_media = CFDictionaryGetValue(ims, CFSTR("Media"));
	CFTypeRef raw_sms = CFDictionaryGetValue(ims, CFSTR("SMS"));
	if (raw_media == NULL || CFGetTypeID(raw_media) != CFDictionaryGetTypeID() ||
	    raw_sms == NULL || CFGetTypeID(raw_sms) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFTypeRef raw_voap = CFDictionaryGetValue((CFDictionaryRef)raw_media, CFSTR("VoiceOnAP"));
	if (raw_voap == NULL || CFGetTypeID(raw_voap) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFDictionaryRef voap = (CFDictionaryRef)raw_voap;
	if (voap->count != 33u ||
	    CFDictionaryGetValue(voap, g_wide_key_refs[0]) != g_wide_val_ref ||
	    CFDictionaryGetValue(voap, g_wide_key_refs[31]) != g_wide_val_ref ||
	    CFDictionaryGetValue((CFDictionaryRef)raw_sms, CFSTR("allowCSFBInVolteMode")) != kCFBooleanTrue) {
		return false;
	}
	CFTypeRef raw_int = CFDictionaryGetValue(ims, CFSTR("Internal"));
	CFTypeRef tf = CFDictionaryGetValue((CFDictionaryRef)raw_sms, CFSTR("TransportFallback"));
	bool ap_patched = (raw_int != NULL && CFGetTypeID(raw_int) == CFDictionaryGetTypeID() &&
	    CFDictionaryGetValue(voap, CFSTR("EnableAPOnlyMode")) == kCFBooleanTrue &&
	    CFDictionaryGetValue((CFDictionaryRef)raw_int, CFSTR("UseAPMediaStack")) == kCFBooleanTrue &&
	    CFDictionaryGetValue((CFDictionaryRef)raw_int, CFSTR("AllowRTPStackHandover")) == kCFBooleanFalse);
	bool ap_unmod = (raw_int == NULL &&
	    CFDictionaryGetValue(voap, CFSTR("EnableAPOnlyMode")) == kCFBooleanFalse);
	if (mode == 0) {
		return ap_unmod && tf == kCFBooleanFalse;
	}
	if (mode == 1) {
		return ap_patched && tf == kCFBooleanTrue;
	}
	return (ap_patched || ap_unmod) && (tf == kCFBooleanTrue || tf == kCFBooleanFalse);
}

void
rw_bb26_host_cf_release(CFTypeRef cf)
{
	if (cf != NULL) {
		CFRelease(cf);
	}
}

#else /* !RW_BB26_HOST_TEST */

/* -------------------------------------------------------------------------
 * iOS 26 (arm64e) runtime logging (D4-2 hardened)
 * ------------------------------------------------------------------------- */

#define RW_BB26_LOG_CAP_BYTES (64u * 1024u)
#define RW_BB26_LOG_STALE_TRUNC_BYTES (RW_BB26_LOG_CAP_BYTES / 2u)

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static size_t g_log_bytes;
static int g_log_fd = -2;
static int g_log_capped;
static bool g_bb26_active;
static bool g_bb26_is_cc;
static int g_disable_skywalk_active;
static uint32_t g_should_ap_count;
static uint32_t g_skywalk_ff_count;

/* Belt #2 runtime state (CommCenter only, serialized mutation on ims::getQueue()) */
static volatile uintptr_t *g_ims_queue_slot;
static volatile uintptr_t *g_ipt_mgr_slot;
static void (*g_release_shared_fn)(void *);
static int g_rtp_guard_ready;
static int g_rtp_alias_done;
static int g_rtp_check_queued;
static int g_rtp_burst_active;

static void rw_bb26_maybe_nudge_rtp_guard(bool kick_burst);

__attribute__((format(printf, 1, 2)))
static void
bb_log(const char *fmt, ...)
{
	char line[320];
	va_list ap;
	int n;

	if (__builtin_expect(__atomic_load_n(&g_log_capped, __ATOMIC_ACQUIRE) != 0, 0)) {
		return;
	}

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
	if (g_log_bytes + (size_t)n <= RW_BB26_LOG_CAP_BYTES) {
		if (g_log_fd == -2) {
			struct stat st;
			if (fstat(2, &st) == 0 && S_ISREG(st.st_mode)) {
				g_log_fd = -1;
			} else {
				g_log_fd = open("/tmp/hakios_bb26.log",
				    O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC, 0644);
				if (g_log_fd >= 0) {
					struct stat fst;
					if (fstat(g_log_fd, &fst) == 0 && S_ISREG(fst.st_mode) &&
					    fst.st_size >= (off_t)RW_BB26_LOG_STALE_TRUNC_BYTES) {
						(void)ftruncate(g_log_fd, 0);
					}
				}
			}
		}
		(void)write(2, line, (size_t)n);
		if (g_log_fd >= 0) {
			(void)write(g_log_fd, line, (size_t)n);
		}
		g_log_bytes += (size_t)n;
	} else if (__atomic_load_n(&g_log_capped, __ATOMIC_RELAXED) == 0) {
		static const char k_cap_msg[] = "hakios-bb: log cap reached (64KB), further writes suppressed\n";
		size_t cap_len = sizeof(k_cap_msg) - 1u;
		if (g_log_bytes + cap_len <= RW_BB26_LOG_CAP_BYTES) {
			(void)write(2, k_cap_msg, cap_len);
			if (g_log_fd >= 0) {
				(void)write(g_log_fd, k_cap_msg, cap_len);
			}
			g_log_bytes += cap_len;
		}
		__atomic_store_n(&g_log_capped, 1, __ATOMIC_RELEASE);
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

/* Wave 20: Bounded exponential-backoff IMSConfig patch log rate-limiter (<=13 lines/process) */
#define RW_BB26_IMS_LOG_INIT_BURST  4u
#define RW_BB26_IMS_LOG_MAX_COUNT   1024u

static bool
rw_bb26_should_log_ims_patch(uint32_t patch_cnt, bool first_sms_patch)
{
	if (patch_cnt == 0u) {
		return false;
	}
	if (patch_cnt <= RW_BB26_IMS_LOG_INIT_BURST) {
		return true;
	}
	if (first_sms_patch) {
		return true;
	}
	return (patch_cnt <= RW_BB26_IMS_LOG_MAX_COUNT) &&
	    ((patch_cnt & (patch_cnt - 1u)) == 0u);
}

static bool
rw_bb26_ims_ap_already_patched(CFDictionaryRef orig_ims)
{
	CFTypeRef orig_media = CFDictionaryGetValue(orig_ims, CFSTR("Media"));
	if (orig_media == NULL || CFGetTypeID(orig_media) != CFDictionaryGetTypeID()) {
		return false;
	}
	CFTypeRef orig_voap = CFDictionaryGetValue((CFDictionaryRef)orig_media, CFSTR("VoiceOnAP"));
	if (orig_voap == NULL || CFGetTypeID(orig_voap) != CFDictionaryGetTypeID()) {
		return false;
	}
	if (CFDictionaryGetValue((CFDictionaryRef)orig_voap, CFSTR("EnableAPOnlyMode")) != kCFBooleanTrue) {
		return false;
	}
	CFTypeRef orig_int = CFDictionaryGetValue(orig_ims, CFSTR("Internal"));
	if (orig_int == NULL || CFGetTypeID(orig_int) != CFDictionaryGetTypeID()) {
		return false;
	}
	if (CFDictionaryGetValue((CFDictionaryRef)orig_int, CFSTR("UseAPMediaStack")) != kCFBooleanTrue) {
		return false;
	}
	if (CFDictionaryGetValue((CFDictionaryRef)orig_int, CFSTR("AllowRTPStackHandover")) != kCFBooleanFalse) {
		return false;
	}
	return true;
}

static bool
rw_bb26_ims_sms_already_patched(CFDictionaryRef orig_sms)
{
	return CFDictionaryGetValue(orig_sms, CFSTR("TransportFallback")) == kCFBooleanTrue;
}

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
	bool do_ap = __atomic_load_n(&g_ap_media_active, __ATOMIC_ACQUIRE) != 0;
	bool do_sms = __atomic_load_n(&g_sms_fallback_active, __ATOMIC_ACQUIRE) != 0;
	if (__builtin_expect(plist == NULL || (!do_ap && !do_sms), 1)) {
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

	/* Wave 6: only mutate IMSConfig["SMS"] when the plist already carries an SMS subdict */
	CFTypeRef orig_sms = CFDictionaryGetValue((CFDictionaryRef)orig_ims, CFSTR("SMS"));
	bool patch_sms = do_sms && orig_sms != NULL && CFGetTypeID(orig_sms) == CFDictionaryGetTypeID();
	if (!do_ap && !patch_sms) {
		return plist;
	}

	/* Wave 20: zero-allocation idempotency fast-path when all requested overrides already match */
	bool need_ap = do_ap && !rw_bb26_ims_ap_already_patched((CFDictionaryRef)orig_ims);
	bool need_sms = patch_sms && !rw_bb26_ims_sms_already_patched((CFDictionaryRef)orig_sms);
	if (!need_ap && !need_sms) {
		__atomic_fetch_add(&g_ims_idempotent_count, 1u, __ATOMIC_RELAXED);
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

	CFMutableDictionaryRef media_mut = NULL;
	CFMutableDictionaryRef voap_mut = NULL;
	CFMutableDictionaryRef int_mut = NULL;
	CFMutableDictionaryRef sms_mut = NULL;

	if (need_ap) {
		media_mut = rw_bb26_clone_or_create_subdict(ims_mut, CFSTR("Media"));
		voap_mut = media_mut != NULL
		    ? rw_bb26_clone_or_create_subdict(media_mut, CFSTR("VoiceOnAP"))
		    : NULL;
		int_mut = rw_bb26_clone_or_create_subdict(ims_mut, CFSTR("Internal"));
	}
	if (need_sms) {
		sms_mut = CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, (CFDictionaryRef)orig_sms);
	}

	if ((need_ap && (media_mut == NULL || voap_mut == NULL || int_mut == NULL)) ||
	    (need_sms && sms_mut == NULL)) {
		if (sms_mut != NULL) {
			CFRelease(sms_mut);
		}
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

	if (need_ap) {
		/* 1. Override Default.bundle/overrides_V53_V54_V57.plist EnableAPOnlyMode = False -> True */
		CFDictionarySetValue(voap_mut, CFSTR("EnableAPOnlyMode"), kCFBooleanTrue);
		CFDictionarySetValue(media_mut, CFSTR("VoiceOnAP"), voap_mut);
		CFRelease(voap_mut);
		CFDictionarySetValue(ims_mut, CFSTR("Media"), media_mut);
		CFRelease(media_mut);

		/* 2. Override ImsDefaultPrefs UseAPMediaStack = false -> true and AllowRTPStackHandover = true -> false */
		CFDictionarySetValue(int_mut, CFSTR("UseAPMediaStack"), kCFBooleanTrue);
		CFDictionarySetValue(int_mut, CFSTR("AllowRTPStackHandover"), kCFBooleanFalse);
		CFDictionarySetValue(ims_mut, CFSTR("Internal"), int_mut);
		CFRelease(int_mut);
	}
	bool first_sms_patch = false;
	uint32_t sms_total = 0u;
	if (need_sms) {
		/* 3. Wave 6: Enable IMS->NAS SMS fallback on Unicom_cn / ChinaTelecom_USIM_cn / CBN_cn */
		CFDictionarySetValue(sms_mut, CFSTR("TransportFallback"), kCFBooleanTrue);
		CFDictionarySetValue(ims_mut, CFSTR("SMS"), sms_mut);
		CFRelease(sms_mut);
		sms_total = __atomic_add_fetch(&g_sms_fallback_patch_count, 1u, __ATOMIC_RELAXED);
		first_sms_patch = (sms_total == 1u);
	} else {
		sms_total = __atomic_load_n(&g_sms_fallback_patch_count, __ATOMIC_RELAXED);
	}

	CFDictionarySetValue(root_mut, CFSTR("IMSConfig"), ims_mut);
	CFRelease(ims_mut);

	/* Release caller's original (+1) plist now that root_mut (+1) replaces it */
	CFRelease(plist);

	uint32_t cnt = __atomic_add_fetch(&g_ims_patch_count, 1u, __ATOMIC_RELAXED);
	if (rw_bb26_should_log_ims_patch(cnt, first_sms_patch)) {
		bb_log("hakios-bb: patched IMSConfig plist (src=%s count=%u ap=%d sms_fb=%u)\n",
		    src != NULL ? src : "?", cnt, do_ap ? 1 : 0, sms_total);
	}
#ifndef RW_BB26_HOST_TEST
	if (do_ap) {
		rw_bb26_maybe_nudge_rtp_guard(true);
	}
#endif
	return root_mut;
}

/* -------------------------------------------------------------------------
 * Wave-102: Per-slot IMS trusted_number cache & REST phone_numbers promoter
 * (shared between arm64e iOS CommCenter and host ASan+LSan+UBSan/TSan tests)
 * ------------------------------------------------------------------------- */

static pthread_mutex_t g_ims_num_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_ims_trusted_num[RW_BB26_PHONE_SLOTS][RW_BB26_PHONE_MAX_LEN + 1u];
static uint32_t g_ims_num_log_mask;
static _Thread_local int t_bb26_last_sim_slot;

void
rw_bb26_note_sim_slot(int slot)
{
	if (slot == 1 || slot == 2) {
		t_bb26_last_sim_slot = slot;
	} else {
		t_bb26_last_sim_slot = 0;
	}
}

int
rw_bb26_take_sim_slot(void)
{
	int s = t_bb26_last_sim_slot;
	t_bb26_last_sim_slot = 0;
	return s;
}

static bool
rw_bb26_cache_ims_trusted_num(int slot, const char *trusted_raw)
{
	char norm[RW_BB26_PHONE_MAX_LEN + 1u];
	if ((slot != 1 && slot != 2) ||
	    !rw_bb26_phone_normalize_trusted(trusted_raw, norm, sizeof(norm))) {
		return false;
	}
	pthread_mutex_lock(&g_ims_num_mu);
	bool changed = strcmp(g_ims_trusted_num[slot], norm) != 0;
	memcpy(g_ims_trusted_num[slot], norm, sizeof(norm));
	pthread_mutex_unlock(&g_ims_num_mu);
	return changed;
}

bool
rw_bb26_get_ims_trusted_num(int slot, char *out, size_t cap)
{
	if (out != NULL && cap > 0u) {
		out[0] = '\0';
	}
	if ((slot != 1 && slot != 2) || out == NULL || cap < 2u) {
		return false;
	}
	pthread_mutex_lock(&g_ims_num_mu);
	size_t len = strlen(g_ims_trusted_num[slot]);
	if (len == 0u || len >= cap) {
		pthread_mutex_unlock(&g_ims_num_mu);
		return false;
	}
	memcpy(out, g_ims_trusted_num[slot], len + 1u);
	pthread_mutex_unlock(&g_ims_num_mu);
	return true;
}

#ifdef RW_BB26_HOST_TEST
void
rw_bb26_host_reset_phone_cache(void)
{
	pthread_mutex_lock(&g_ims_num_mu);
	memset(g_ims_trusted_num, 0, sizeof(g_ims_trusted_num));
	pthread_mutex_unlock(&g_ims_num_mu);
	__atomic_store_n(&g_ims_num_log_mask, 0u, __ATOMIC_RELEASE);
	t_bb26_last_sim_slot = 0;
}
#endif

void
rw_bb26_patch_rest_phone_number(void *xpc_dict, int hint_slot)
{
#ifndef RW_BB26_HOST_TEST
	if (!g_bb26_active || !g_bb26_is_cc || xpc_dict == NULL) {
		return;
	}
	xpc_object_t dict = (xpc_object_t)xpc_dict;
	if (xpc_get_type(dict) != XPC_TYPE_DICTIONARY) {
		return;
	}
	const char *trusted = xpc_dictionary_get_string(dict, "trusted_number");
	const char *num = xpc_dictionary_get_string(dict, "number");
	const char *qnum = xpc_dictionary_get_string(dict, "qualified_number");
#else
	if (xpc_dict == NULL) {
		return;
	}
	mock_xpc_dict_t *dict = (mock_xpc_dict_t *)xpc_dict;
	const char *trusted = dict->trusted_number;
	const char *num = dict->number;
	const char *qnum = dict->qualified_number;
#endif
	char norm[RW_BB26_PHONE_MAX_LEN + 1u];
	if (!rw_bb26_phone_normalize_trusted(trusted, norm, sizeof(norm))) {
		return;
	}
	if (hint_slot == 1 || hint_slot == 2) {
		(void)rw_bb26_cache_ims_trusted_num(hint_slot, norm);
	}
	bool promoted = false;
	size_t orig_dig = rw_bb26_phone_digit_count(num);
	if (rw_bb26_phone_is_incomplete(num)) {
#ifndef RW_BB26_HOST_TEST
		xpc_dictionary_set_string(dict, "number", norm);
#else
		snprintf(dict->number, sizeof(dict->number), "%s", norm);
#endif
		promoted = true;
	}
	if (rw_bb26_phone_is_incomplete(qnum)) {
#ifndef RW_BB26_HOST_TEST
		xpc_dictionary_set_string(dict, "qualified_number", norm);
#else
		snprintf(dict->qualified_number, sizeof(dict->qualified_number), "%s", norm);
#endif
		promoted = true;
	}
	uint32_t bit = (hint_slot == 1) ? 1u : ((hint_slot == 2) ? 2u : 4u);
	if ((__atomic_fetch_or(&g_ims_num_log_mask, bit, __ATOMIC_ACQ_REL) & bit) == 0u) {
		bb_log("hakios-bb: ims trusted_number synced slot=%d orig_dig=%zu trusted_dig=%zu promoted=%d\n",
		    hint_slot, orig_dig, rw_bb26_phone_digit_count(norm), promoted ? 1 : 0);
	}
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
		rw_bb26_maybe_nudge_rtp_guard(true);
	}
	return res;
}
DYLD_INTERPOSE(rw_shouldUseAPMediaStack, orig_shouldUseAPMediaStack)

extern bool orig_os_feature_enabled_impl(const char *domain, const char *feature)
    __asm__("__os_feature_enabled_impl");

static bool
rw_os_feature_enabled_impl(const char *domain, const char *feature)
{
	rw_bb26_maybe_nudge_rtp_guard(false);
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

static const uint32_t k_rw_bb26_rtp_burst_delays_ms[] = {
	50u, 100u, 150u, 250u, 500u, 1000u, 2000u, 3000u
};

static void
rw_bb26_check_rtp_on_ims_queue(void *ctx)
{
	(void)ctx;
	__atomic_store_n(&g_rtp_check_queued, 0, __ATOMIC_RELEASE);

	if (__atomic_load_n(&g_rtp_guard_ready, __ATOMIC_ACQUIRE) == 0 ||
	    __atomic_load_n(&g_rtp_alias_done, __ATOMIC_ACQUIRE) != 0 ||
	    g_ipt_mgr_slot == NULL) {
		return;
	}

	uintptr_t mgr_raw = __atomic_load_n(g_ipt_mgr_slot, __ATOMIC_ACQUIRE);
	if (mgr_raw == 0u || (mgr_raw & 7u) != 0u) {
		return;
	}
	uintptr_t bambi_raw = *(const uintptr_t *)(const void *)(mgr_raw + RW_BB26_IPT_MGR_BAMBI_OFF);
	if (bambi_raw == 0u || (bambi_raw & 7u) != 0u) {
		return;
	}
	uintptr_t rtp_raw = *(const uintptr_t *)(const void *)(bambi_raw + RW_BB26_BAMBI_RTPMGR_OFF);
	if (rtp_raw == 0u || (rtp_raw & 7u) != 0u) {
		return;
	}

	rw_bb26_ctrl_map_t *ctrl_map = (rw_bb26_ctrl_map_t *)(void *)(rtp_raw + RW_BB26_RTPMGR_CTRL_MAP_OFF);
	rw_bb26_alias_result_t res;
	rw_bb26_alias_status_t st = rw_bb26_alias_rtp_controllers_raw(ctrl_map, g_release_shared_fn, &res);

	if (st == RW_BB26_ALIAS_APPLIED || st == RW_BB26_ALIAS_ALREADY_DONE) {
		__atomic_store_n(&g_rtp_alias_done, 1, __ATOMIC_RELEASE);
		bb_log("hakios-bb: aliased RTPManager::m_controllers[Baseband(2)] -> AVCRTPStackController "
		    "(status=%u rtp=%p avc=%p prev_qmi=%p released=%u)\n",
		    (unsigned)st, (void *)rtp_raw, res.ap_ctrl, res.prev_bb_ctrl,
		    res.released_prev ? 1u : 0u);
	} else if (st == RW_BB26_ALIAS_INVALID_LAYOUT) {
		__atomic_store_n(&g_rtp_guard_ready, 0, __ATOMIC_RELEASE);
		bb_log("hakios-bb: RTPManager::m_controllers layout mismatch at rtp=%p (fail-closed, Belt #1 remains active)\n",
		    (void *)rtp_raw);
	}
}

static void
rw_bb26_enqueue_rtp_check_if_ready(void)
{
	if (g_ims_queue_slot == NULL) {
		return;
	}
	uintptr_t q_raw = __atomic_load_n(g_ims_queue_slot, __ATOMIC_ACQUIRE);
	if (q_raw == 0u || (q_raw & 7u) != 0u) {
		return;
	}
	int expected = 0;
	if (!__atomic_compare_exchange_n(&g_rtp_check_queued, &expected, 1, false,
	    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
		return;
	}
	dispatch_async_f((dispatch_queue_t)(void *)q_raw, NULL, rw_bb26_check_rtp_on_ims_queue);
}

static void
rw_bb26_rtp_burst_step(void *ctx)
{
	size_t step = (size_t)(uintptr_t)ctx;
	size_t nsteps = sizeof(k_rw_bb26_rtp_burst_delays_ms) / sizeof(k_rw_bb26_rtp_burst_delays_ms[0]);

	if (__atomic_load_n(&g_rtp_guard_ready, __ATOMIC_ACQUIRE) == 0 ||
	    __atomic_load_n(&g_rtp_alias_done, __ATOMIC_ACQUIRE) != 0) {
		__atomic_store_n(&g_rtp_burst_active, 0, __ATOMIC_RELEASE);
		return;
	}

	rw_bb26_enqueue_rtp_check_if_ready();

	if (step < nsteps && __atomic_load_n(&g_rtp_alias_done, __ATOMIC_ACQUIRE) == 0) {
		int64_t delay_ns = (int64_t)k_rw_bb26_rtp_burst_delays_ms[step] * (int64_t)NSEC_PER_MSEC;
		dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, delay_ns),
		    dispatch_get_global_queue(QOS_CLASS_UTILITY, 0),
		    (void *)(uintptr_t)(step + 1u), rw_bb26_rtp_burst_step);
	} else {
		__atomic_store_n(&g_rtp_burst_active, 0, __ATOMIC_RELEASE);
	}
}

static void
rw_bb26_maybe_nudge_rtp_guard(bool kick_burst)
{
	if (__builtin_expect(__atomic_load_n(&g_rtp_guard_ready, __ATOMIC_ACQUIRE) == 0 ||
	    __atomic_load_n(&g_rtp_alias_done, __ATOMIC_ACQUIRE) != 0, 1)) {
		return;
	}
	rw_bb26_enqueue_rtp_check_if_ready();
	if (kick_burst) {
		int expected = 0;
		if (__atomic_compare_exchange_n(&g_rtp_burst_active, &expected, 1, false,
		    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
			int64_t delay_ns = (int64_t)k_rw_bb26_rtp_burst_delays_ms[0] * (int64_t)NSEC_PER_MSEC;
			dispatch_after_f(dispatch_time(DISPATCH_TIME_NOW, delay_ns),
			    dispatch_get_global_queue(QOS_CLASS_UTILITY, 0),
			    (void *)(uintptr_t)1u, rw_bb26_rtp_burst_step);
		}
	}
}

static void
rw_bb26_init_ipt_rtp_guard(void)
{
	void *sym_callq = dlsym(RTLD_DEFAULT, RW_BB26_IPT_CALL_QUEUE_SYM);
	void *sym_sendst = dlsym(RTLD_DEFAULT, RW_BB26_IPT_SEND_STATUS_SYM);
	if (sym_callq == NULL || sym_sendst == NULL) {
		bb_log("hakios-bb: libIPTelephony symbols unavailable (callq=%p sendst=%p; Belt #1 active)\n",
		    sym_callq, sym_sendst);
		return;
	}

	uintptr_t callq_pc = (uintptr_t)ptrauth_strip(sym_callq, ptrauth_key_function_pointer);
	uint32_t callq_insns[RW_BB26_IPT_CALL_QUEUE_INSNS];
	memcpy(callq_insns, (const void *)callq_pc, sizeof(callq_insns));

	uint64_t getq_pc = 0;
	if (!rw_bb26_decode_ipt_call_on_queue_bl((uint64_t)callq_pc, callq_insns, &getq_pc)) {
		bb_log("hakios-bb: callOnImsQueue prologue mismatch at %p (fail-closed; Belt #1 active)\n",
		    (void *)callq_pc);
		return;
	}

	uint32_t getq_insns[RW_BB26_IPT_GET_QUEUE_INSNS];
	memcpy(getq_insns, (const void *)(uintptr_t)getq_pc, sizeof(getq_insns));
	uint64_t queue_slot = 0;
	if (!rw_bb26_decode_ipt_get_queue_slot(getq_pc, getq_insns, &queue_slot)) {
		bb_log("hakios-bb: ims::getQueue prologue mismatch at %p (fail-closed; Belt #1 active)\n",
		    (void *)(uintptr_t)getq_pc);
		return;
	}

	uintptr_t sendst_pc = (uintptr_t)ptrauth_strip(sym_sendst, ptrauth_key_function_pointer);
	uint32_t sendst_insns[RW_BB26_IPT_SEND_STATUS_INSNS];
	memcpy(sendst_insns, (const void *)sendst_pc, sizeof(sendst_insns));

	uint64_t inst_pc = 0;
	if (!rw_bb26_decode_ipt_send_status_bl((uint64_t)sendst_pc, sendst_insns, &inst_pc)) {
		bb_log("hakios-bb: sendCallStatusRequest prologue mismatch at %p (fail-closed; Belt #1 active)\n",
		    (void *)sendst_pc);
		return;
	}

	uint32_t inst_insns[RW_BB26_IPT_INSTANCE_INSNS];
	memcpy(inst_insns, (const void *)(uintptr_t)inst_pc, sizeof(inst_insns));
	uint64_t mgr_slot = 0;
	if (!rw_bb26_decode_ipt_instance_slot(inst_pc, inst_insns, &mgr_slot)) {
		bb_log("hakios-bb: IPTelephonyManager::instance prologue mismatch at %p (fail-closed; Belt #1 active)\n",
		    (void *)(uintptr_t)inst_pc);
		return;
	}

	if (!rw_bb26_validate_ipt_slot_pair(mgr_slot, queue_slot)) {
		bb_log("hakios-bb: libIPTelephony slot span invalid (mgr=0x%llx queue=0x%llx; fail-closed)\n",
		    (unsigned long long)mgr_slot, (unsigned long long)queue_slot);
		return;
	}

	void *sym_rel = dlsym(RTLD_DEFAULT, RW_BB26_LIBCXX_REL_SHARED_SYM);
	typedef void (*rel_shared_fn_t)(void *);
	g_release_shared_fn = (rel_shared_fn_t)sym_rel;
	g_ims_queue_slot = (volatile uintptr_t *)(uintptr_t)queue_slot;
	g_ipt_mgr_slot = (volatile uintptr_t *)(uintptr_t)mgr_slot;
	__atomic_store_n(&g_rtp_guard_ready, 1, __ATOMIC_RELEASE);

	bb_log("hakios-bb: ipt rtp guard armed (queue_slot=0x%llx mgr_slot=0x%llx span=0x%llx rel=%d)\n",
	    (unsigned long long)queue_slot, (unsigned long long)mgr_slot,
	    (unsigned long long)(queue_slot - mgr_slot), g_release_shared_fn != NULL ? 1 : 0);
	rw_bb26_maybe_nudge_rtp_guard(true);
}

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
	if (expected_width == 1u) {
		typedef uint8_t (*cap_u8_fn_t)(void);
		cap_u8_fn_t fn = (cap_u8_fn_t)sym;
		before = (uint64_t)fn();
		if (!rw_bb26_apply_cap_override_scalar((volatile uint8_t *)(uintptr_t)cache.guard_addr,
		    (volatile void *)(uintptr_t)cache.value_addr, 1u, desired)) {
			bb_log("hakios-bb: %s guard uninitialized at 0x%llx (skipped)\n", label,
			    (unsigned long long)cache.guard_addr);
			return;
		}
		after = (uint64_t)fn();
	} else if (expected_width == 4u) {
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
	} else if (expected_width == 8u) {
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
	} else {
		bb_log("hakios-bb: %s unsupported scalar width=%u (skipped)\n", label, (unsigned)expected_width);
		return;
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

/*
 * Wave-102: CommCenter-only ObjC phone-number promotion hooks (zero new linked dylibs;
 * uses dlsym(RTLD_DEFAULT) for libobjc + CoreFoundation toll-free bridging + libSystem blocks).
 * Covers BOTH:
 *   1. CTXPCServiceSubscriptionContext encodeWithCoder: (Settings -> Cellular / SpringBoard / Phone)
 *   2. CTXPCClientHandler getPhoneNumberWithCompletion:completion: (Settings -> Phone -> My Number)
 */
static void *g_objc_msgSend_sym;
static void *g_sel_slotID;
static void *g_sel_phoneNumber;
static void *g_sel_setPhoneNumber;
static void *g_sel_number;
static void *g_sel_setNumber;
static void *g_sel_setDisplayPhoneNumber;
static void *g_sel_setIsPresent;
static void *g_sel_setIsRead;
static void (*g_orig_ctx_encode)(void *, void *, void *);
static void (*g_orig_get_phone_num)(void *, void *, void *, void *);
static uint32_t g_ctx_promote_log_mask;
static uint32_t g_info_promote_log_mask;

static void
rw_bb26_cfstr_to_cstr(CFStringRef cf, char *buf, size_t cap)
{
	if (buf == NULL || cap == 0u) {
		return;
	}
	buf[0] = '\0';
	if (cf == NULL) {
		return;
	}
	if (!CFStringGetCString(cf, buf, (CFIndex)cap, kCFStringEncodingUTF8)) {
		buf[0] = '\0';
	}
}

static void
rw_bb26_maybe_promote_phone_number_info(void *info, int slot)
{
	if (info == NULL || (slot != 1 && slot != 2) || g_objc_msgSend_sym == NULL) {
		return;
	}
	typedef void *(*msg_id_fn_t)(void *, void *);
	typedef void (*msg_void_id_fn_t)(void *, void *, void *);
	typedef void (*msg_void_bool_fn_t)(void *, void *, signed char);

	CFStringRef cur_cf = (CFStringRef)((msg_id_fn_t)g_objc_msgSend_sym)(info, g_sel_number);
	char cur_buf[64];
	char trusted[RW_BB26_PHONE_MAX_LEN + 1u];
	rw_bb26_cfstr_to_cstr(cur_cf, cur_buf, sizeof(cur_buf));
	if (!rw_bb26_phone_is_incomplete(cur_buf) ||
	    !rw_bb26_get_ims_trusted_num(slot, trusted, sizeof(trusted))) {
		return;
	}
	CFStringRef cf_num = CFStringCreateWithCString(kCFAllocatorDefault, trusted, kCFStringEncodingUTF8);
	if (cf_num == NULL) {
		return;
	}
	((msg_void_id_fn_t)g_objc_msgSend_sym)(info, g_sel_setNumber, (void *)(uintptr_t)cf_num);
	((msg_void_id_fn_t)g_objc_msgSend_sym)(info, g_sel_setDisplayPhoneNumber, (void *)(uintptr_t)cf_num);
	((msg_void_bool_fn_t)g_objc_msgSend_sym)(info, g_sel_setIsPresent, 1);
	((msg_void_bool_fn_t)g_objc_msgSend_sym)(info, g_sel_setIsRead, 1);
	CFRelease(cf_num);

	uint32_t bit = (slot == 1) ? 1u : 2u;
	if ((__atomic_fetch_or(&g_info_promote_log_mask, bit, __ATOMIC_ACQ_REL) & bit) == 0u) {
		bb_log("hakios-bb: CTPhoneNumberInfo promoted slot=%d orig_dig=%zu trusted_dig=%zu\n",
		    slot, rw_bb26_phone_digit_count(cur_buf), rw_bb26_phone_digit_count(trusted));
	}
}

static void
rw_bb26_hook_ctx_encode(void *self, void *_cmd, void *coder)
{
	if (self != NULL && g_objc_msgSend_sym != NULL) {
		typedef long (*msg_long_fn_t)(void *, void *);
		typedef void *(*msg_id_fn_t)(void *, void *);
		typedef void (*msg_void_id_fn_t)(void *, void *, void *);

		long slot = ((msg_long_fn_t)g_objc_msgSend_sym)(self, g_sel_slotID);
		if (slot == 1L || slot == 2L) {
			CFStringRef cur_cf = (CFStringRef)((msg_id_fn_t)g_objc_msgSend_sym)(self, g_sel_phoneNumber);
			char cur_buf[64];
			char trusted[RW_BB26_PHONE_MAX_LEN + 1u];
			rw_bb26_cfstr_to_cstr(cur_cf, cur_buf, sizeof(cur_buf));
			if (rw_bb26_phone_is_incomplete(cur_buf) &&
			    rw_bb26_get_ims_trusted_num((int)slot, trusted, sizeof(trusted))) {
				CFStringRef cf_num = CFStringCreateWithCString(kCFAllocatorDefault,
				    trusted, kCFStringEncodingUTF8);
				if (cf_num != NULL) {
					((msg_void_id_fn_t)g_objc_msgSend_sym)(self, g_sel_setPhoneNumber,
					    (void *)(uintptr_t)cf_num);
					CFRelease(cf_num);
					uint32_t bit = (slot == 1L) ? 1u : 2u;
					if ((__atomic_fetch_or(&g_ctx_promote_log_mask, bit, __ATOMIC_ACQ_REL) & bit) == 0u) {
						bb_log("hakios-bb: CTXPCServiceSubscriptionContext promoted slot=%ld orig_dig=%zu trusted_dig=%zu\n",
						    slot, rw_bb26_phone_digit_count(cur_buf), rw_bb26_phone_digit_count(trusted));
					}
				}
			}
		}
	}
	void (*orig_fn)(void *, void *, void *) = __atomic_load_n(&g_orig_ctx_encode, __ATOMIC_ACQUIRE);
	if (orig_fn != NULL) {
		orig_fn(self, _cmd, coder);
	}
}

static void
rw_bb26_hook_get_phone_num(void *self, void *_cmd, void *ctx, void *completion)
{
	void (*orig_fn)(void *, void *, void *, void *) = __atomic_load_n(&g_orig_get_phone_num, __ATOMIC_ACQUIRE);
	if (orig_fn == NULL) {
		return;
	}
	long slot = 0L;
	if (ctx != NULL && g_objc_msgSend_sym != NULL) {
		typedef long (*msg_long_fn_t)(void *, void *);
		slot = ((msg_long_fn_t)g_objc_msgSend_sym)(ctx, g_sel_slotID);
	}
	if ((slot != 1L && slot != 2L) || completion == NULL) {
		orig_fn(self, _cmd, ctx, completion);
		return;
	}
	typedef void (^rw_bb26_pn_comp_t)(void *info, void *err);
	rw_bb26_pn_comp_t orig_comp = (rw_bb26_pn_comp_t)completion;
	int slot_i = (int)slot;
	rw_bb26_pn_comp_t wrapped = Block_copy(^(void *info, void *err) {
		if (err == NULL && info != NULL) {
			rw_bb26_maybe_promote_phone_number_info(info, slot_i);
		}
		orig_comp(info, err);
	});
	if (wrapped == NULL) {
		orig_fn(self, _cmd, ctx, completion);
		return;
	}
	orig_fn(self, _cmd, ctx, wrapped);
	Block_release(wrapped);
}

static void
rw_bb26_init_phone_number_hooks(void)
{
	typedef void *(*objc_get_cls_fn_t)(const char *);
	typedef void *(*sel_reg_fn_t)(const char *);
	typedef void *(*cls_get_meth_fn_t)(void *, void *);
	typedef void *(*meth_get_imp_fn_t)(void *);
	typedef void *(*meth_set_imp_fn_t)(void *, void *);

	objc_get_cls_fn_t fn_get_cls = (objc_get_cls_fn_t)dlsym(RTLD_DEFAULT, "objc_getClass");
	sel_reg_fn_t fn_sel_reg = (sel_reg_fn_t)dlsym(RTLD_DEFAULT, "sel_registerName");
	cls_get_meth_fn_t fn_get_meth = (cls_get_meth_fn_t)dlsym(RTLD_DEFAULT, "class_getInstanceMethod");
	meth_get_imp_fn_t fn_get_imp = (meth_get_imp_fn_t)dlsym(RTLD_DEFAULT, "method_getImplementation");
	meth_set_imp_fn_t fn_set_imp = (meth_set_imp_fn_t)dlsym(RTLD_DEFAULT, "method_setImplementation");
	void *fn_msg = dlsym(RTLD_DEFAULT, "objc_msgSend");
	if (fn_get_cls == NULL || fn_sel_reg == NULL || fn_get_meth == NULL ||
	    fn_get_imp == NULL || fn_set_imp == NULL || fn_msg == NULL) {
		bb_log("hakios-bb: phone-number ObjC runtime unavailable (rest interpose still active)\n");
		return;
	}

	g_objc_msgSend_sym = fn_msg;
	g_sel_slotID = fn_sel_reg("slotID");
	g_sel_phoneNumber = fn_sel_reg("phoneNumber");
	g_sel_setPhoneNumber = fn_sel_reg("setPhoneNumber:");
	g_sel_number = fn_sel_reg("number");
	g_sel_setNumber = fn_sel_reg("setNumber:");
	g_sel_setDisplayPhoneNumber = fn_sel_reg("setDisplayPhoneNumber:");
	g_sel_setIsPresent = fn_sel_reg("setIsPresent:");
	g_sel_setIsRead = fn_sel_reg("setIsRead:");

	int hooked_ctx = 0;
	int hooked_pb = 0;

	void *cls_ctx = fn_get_cls("CTXPCServiceSubscriptionContext");
	if (cls_ctx != NULL) {
		void *m = fn_get_meth(cls_ctx, fn_sel_reg("encodeWithCoder:"));
		if (m != NULL) {
			void *orig = fn_get_imp(m);
			if (orig != NULL && orig != (void *)(uintptr_t)&rw_bb26_hook_ctx_encode) {
				__atomic_store_n(&g_orig_ctx_encode,
				    (void (*)(void *, void *, void *))orig, __ATOMIC_RELEASE);
				(void)fn_set_imp(m, (void *)(uintptr_t)&rw_bb26_hook_ctx_encode);
				hooked_ctx = 1;
			}
		}
	}

	void *cls_handler = fn_get_cls("CTXPCClientHandler");
	if (cls_handler != NULL) {
		void *m = fn_get_meth(cls_handler, fn_sel_reg("getPhoneNumberWithCompletion:completion:"));
		if (m != NULL) {
			void *orig = fn_get_imp(m);
			if (orig != NULL && orig != (void *)(uintptr_t)&rw_bb26_hook_get_phone_num) {
				__atomic_store_n(&g_orig_get_phone_num,
				    (void (*)(void *, void *, void *, void *))orig, __ATOMIC_RELEASE);
				(void)fn_set_imp(m, (void *)(uintptr_t)&rw_bb26_hook_get_phone_num);
				hooked_pb = 1;
			}
		}
	}

	bb_log("hakios-bb: phone-number IMS promotion hooks armed (ctx_encode=%d get_phone_num=%d)\n",
	    hooked_ctx, hooked_pb);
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
	rw_bb26_resolve_wave6_env(getenv("HAKIOS_BB_SMS_FALLBACK"), getenv("HAKIOS_BB_PKT_FILTER"),
	    getenv("HAKIOS_BB_DSDS_DUAL_SA"), &pol);
	rw_bb26_resolve_wave7_env(getenv("HAKIOS_BB_PDP_COUNT"), &pol);
	rw_bb26_resolve_wave8_env(getenv("HAKIOS_BB_EMERG_QMI_EXT"), &pol);

	bool is_cc = rw_bb26_is_commcenter(prog);
	g_bb26_is_cc = is_cc;
	bool enable_ap_hooks = pol.ap_media_stack && is_cc;
	bool enable_skywalk_fix = pol.disable_skywalk && is_cc;
	bool enable_sms_fallback = pol.sms_fallback && is_cc;
	bool enable_no_pkt_filter = pol.disable_pkt_filter && is_cc;
	bool enable_no_dsds_dual_sa = pol.disable_dsds_dual_sa && is_cc;
	bool enable_no_emerg_qmi_ext = pol.disable_emerg_qmi_ext && is_cc;
	uint32_t effective_pdp_count = is_cc ? pol.pdp_count : 0u;

	bb_log("hakios-bb: init proc=%s pid=%d fake_boot=%d ap_media=%d block_resets=%d no_reset_panic=%d no_esim=%d no_skywalk=%d sms_fb=%d no_pkt_flt=%d no_dual_sa=%d pdp_cap=%u no_emerg_ext=%d\n",
	    prog, (int)getpid(), (int)pol.fake_boot, (int)enable_ap_hooks, (int)pol.block_resets,
	    (int)pol.disable_panic_on_reset, (int)pol.no_esim, (int)enable_skywalk_fix,
	    (int)enable_sms_fallback, (int)enable_no_pkt_filter, (int)enable_no_dsds_dual_sa,
	    (unsigned)effective_pdp_count, (int)enable_no_emerg_qmi_ext);

	rw_bb26_log_mobilegestalt();

	if (is_cc) {
		rw_bb26_init_phone_number_hooks();
	}

	if (enable_sms_fallback) {
		__atomic_store_n(&g_sms_fallback_active, 1, __ATOMIC_RELEASE);
	}
	if (enable_ap_hooks) {
		__atomic_store_n(&g_ap_media_active, 1, __ATOMIC_RELEASE);
		rw_bb26_init_ipt_rtp_guard();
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
	if (enable_no_pkt_filter) {
		/*
		 * Wave 6: SM8750 MPSS has no Apple WDS 0x5559/0x555C/0x5564 dormancy packet filter.
		 * Setting getPacketFilteringVersion -> 0 makes QMIDormancyCommandDriver take its
		 * native clean no-op path (0x23e190074) on dark-screen sleep/wake transitions.
		 */
		rw_bb26_override_capability_scalar("_ZN12capabilities5radio25getPacketFilteringVersionEv",
		    "capabilities::radio::getPacketFilteringVersion", 4u, 0uLL);
	}
	if (enable_no_dsds_dual_sa) {
		/*
		 * Wave 6: Prevent CommCenter WRM DDS arbitration (0x1008f6c18/0x100907a00) from
		 * assuming simultaneous dual-SIM 5G SA on SM8750 when secondary SIM is idle/inactive.
		 */
		rw_bb26_override_capability_scalar("_ZN12capabilities2ct45supportsSimultaneousNRStandaloneInDualSIMModeEv",
		    "capabilities::ct::supportsSimultaneousNRStandaloneInDualSIMMode", 1u, 0uLL);
	}
	if (effective_pdp_count >= RW_BB26_PDP_COUNT_MIN && effective_pdp_count <= RW_BB26_PDP_COUNT_MAX) {
		/*
		 * Wave 7: Align CommCenter supportedPDPContextCount() (stock V53=10) with NX789J
		 * kernel HAKIOS_IPA_PDP_MAX = QMUX_WDS_PDP_MAX = 4 (pdp_ip0..pdp_ip3 <-> mux_id 1..4)
		 * so MMS APNs (cmwap/3gwap/CTWAP) under DSDS/Hotspot never spill to dead pdp_ip4..9.
		 */
		rw_bb26_override_capability_scalar("_ZN12capabilities2ct24supportedPDPContextCountEv",
		    "capabilities::ct::supportedPDPContextCount", 8u, (uint64_t)effective_pdp_count);
	}
	if (enable_no_emerg_qmi_ext) {
		/*
		 * Wave 8: SM8750 MPSS has no Apple NAS 0x1002/0x1004 E911 QMI extensions, but
		 * natively implements standard Qualcomm NAS 0x007A (QMI_NAS_SET_E911_STATE_REQ).
		 * Overriding supportsEmergencyQMIExtensions() 1 -> 0 steers enterE911State()
		 * (0x23e3698d4) straight to standard NAS 0x007A without Apple extension TLV 0x13.
		 */
		rw_bb26_override_capability_scalar("_ZN12capabilities2ct30supportsEmergencyQMIExtensionsEv",
		    "capabilities::ct::supportsEmergencyQMIExtensions", 1u, 0uLL);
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

static int g_mock_release_calls;
static void *g_mock_released_ptr;

static void
mock_release_shared(void *cntrl_void)
{
	rw_bb26_shared_cntrl_t *c = (rw_bb26_shared_cntrl_t *)cntrl_void;
	g_mock_release_calls++;
	g_mock_released_ptr = cntrl_void;
	(void)__atomic_fetch_sub(&c->shared_owners, 1, __ATOMIC_ACQ_REL);
}

/* Deterministic SplitMix64 PRNG for 50,000-step Wave 10 host ASan+LSan+UBSan fuzz suites */
static uint64_t
fuzz_next_u64(uint64_t *state)
{
	uint64_t z = (*state += 0x9E3779B97F4A7C15uLL);
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9uLL;
	z = (z ^ (z >> 27)) * 0x94D049BB133111EBuLL;
	return z ^ (z >> 31);
}

static uint32_t
fuzz_next_u32(uint64_t *state)
{
	return (uint32_t)(fuzz_next_u64(state) >> 32);
}

static uint32_t
fuzz_encode_adrp(uint32_t rd, int32_t page_delta)
{
	uint32_t imm21 = (uint32_t)page_delta & 0x1FFFFFu;
	uint32_t immlo = imm21 & 0x3u;
	uint32_t immhi = (imm21 >> 2) & 0x7FFFFu;
	return 0x90000000u | (immlo << 29) | (immhi << 5) | (rd & 0x1Fu);
}

static uint32_t
fuzz_encode_bl(int32_t insn_delta)
{
	uint32_t imm26 = (uint32_t)insn_delta & 0x03FFFFFFu;
	return 0x94000000u | imm26;
}

/* Suite 15 (20,000 steps): ARM64 ADRP/BL + all 7 prologue decoders (23G90 mutations, valid round-trip, wraparound) */
static int
fuzz_suite15_arm64_decoders(uint64_t *rng, uint32_t *out_steps)
{
	const uint32_t real_bools[3][RW_BB26_CAP_PROLOGUE_INSNS] = {
		{ 0xf00f9468u, 0x91158108u, 0x38bfc108u, 0x36000088u, 0xf00f9468u, 0x39532900u, 0xd65f03c0u },
		{ 0xd00f9468u, 0x9115a108u, 0x38bfc108u, 0x36000088u, 0xd00f9468u, 0x39532d00u, 0xd65f03c0u },
		{ 0xd00f9468u, 0x91164108u, 0x38bfc108u, 0x36000088u, 0xd00f9468u, 0x39533900u, 0xd65f03c0u },
	};
	const uint64_t real_bool_pcs[3] = { 0x1cde1bfacuLL, 0x1cde1c004uLL, 0x1cde1c300uLL };

	const uint32_t real_framed[6][RW_BB26_CAP_FRAMED_INSNS] = {
		{ 0xd503237fu, 0xa9be4ff4u, 0xa9017bfdu, 0x910043fdu, 0x900f93e8u, 0x91118108u, 0x38bfc108u, 0x360000c8u, 0xf00f93c8u, 0xb94f9500u, 0xa9417bfdu, 0xa8c24ff4u, 0xd65f0fffu },
		{ 0xd503237fu, 0xa9be4ff4u, 0xa9017bfdu, 0x910043fdu, 0xd00f9408u, 0x9105e108u, 0x38bfc108u, 0x360000c8u, 0xd00f9408u, 0xf940b900u, 0xa9417bfdu, 0xa8c24ff4u, 0xd65f0fffu },
		{ 0xd503237fu, 0xa9be4ff4u, 0xa9017bfdu, 0x910043fdu, 0xf00f94a8u, 0x91282108u, 0x38bfc108u, 0x360000c8u, 0xf00f94a8u, 0xb9498900u, 0xa9417bfdu, 0xa8c24ff4u, 0xd65f0fffu },
		{ 0xd503237fu, 0xa9be4ff4u, 0xa9017bfdu, 0x910043fdu, 0xf00f93c8u, 0x91158108u, 0x38bfc108u, 0x360000c8u, 0xd00f93c8u, 0x397c7500u, 0xa9417bfdu, 0xa8c24ff4u, 0xd65f0fffu },
		{ 0xd503237fu, 0xa9be4ff4u, 0xa9017bfdu, 0x910043fdu, 0xf00f94a8u, 0x910a2108u, 0x38bfc108u, 0x360000c8u, 0xf00f94a8u, 0xf9414100u, 0xa9417bfdu, 0xa8c24ff4u, 0xd65f0fffu },
		{ 0xd503237fu, 0xa9be4ff4u, 0xa9017bfdu, 0x910043fdu, 0x900f93e8u, 0x91130108u, 0x38bfc108u, 0x360000c8u, 0xf00f93c8u, 0x397c2900u, 0xa9417bfdu, 0xa8c24ff4u, 0xd65f0fffu },
	};
	const uint64_t real_framed_pcs[6] = {
		0x1cde2f210uLL, 0x1cde294fcuLL, 0x1cde144e4uLL,
		0x1cde305a4uLL, 0x1cde14468uLL, 0x1cde2f738uLL
	};

	const uint32_t real_ff[RW_BB26_FF_PROLOGUE_INSNS] = {
		0xd503237fu, 0xd101c3ffu, 0xa9035ff8u, 0xa90457f6u,
		0xa9054ff4u, 0xa9067bfdu, 0x910183fdu, 0xaa0103f4u,
		0xaa0003f5u, 0xf022a828u, 0xf9424108u, 0xf9400108u,
		0xf90017e8u, 0xf026cb08u, 0xf9436d08u, 0xb100051fu,
		0x54003c21u, 0x940001e3u, 0xb40039a0u, 0xf026cb08u,
		0x395b4108u, 0x37003948u
	};
	const uint32_t real_callq[RW_BB26_IPT_CALL_QUEUE_INSNS] = {
		0xd503237fu, 0xd100c3ffu, 0xa9014ff4u, 0xa9027bfdu,
		0x910083fdu, 0xaa0003f4u, 0x910023e8u, 0x94000013u
	};
	const uint32_t real_getq[RW_BB26_IPT_GET_QUEUE_INSNS] = {
		0xd503237fu, 0xa9bd57f6u, 0xa9014ff4u, 0xa9027bfdu,
		0x910083fdu, 0xaa0803f3u, 0xf039a995u, 0xf94532b4u,
		0xb4000074u, 0xf9000274u
	};
	const uint32_t real_sendst[RW_BB26_IPT_SEND_STATUS_INSNS] = {
		0xd503237fu, 0xd10283ffu, 0xa90757f6u, 0xa9084ff4u,
		0xa9097bfdu, 0x910243fdu, 0xaa0403f5u, 0xaa0303f6u,
		0xaa0203f3u, 0xaa0103f4u, 0xb81d83a2u, 0xd10103a8u,
		0x97fcd964u, 0xf85c03a0u
	};
	const uint32_t real_inst[RW_BB26_IPT_INSTANCE_INSNS] = {
		0xd503237fu, 0xd10103ffu, 0xa9024ff4u, 0xa9037bfdu,
		0x9100c3fdu, 0xaa0803f3u, 0xf039a994u, 0xf9452288u,
		0xb5000248u
	};

	uint32_t steps = 0u;
	uint32_t valid_ok = 0u;
	uint32_t rejected_malformed = 0u;
	uint32_t rejected_wrap = 0u;

	/* 15a. 10,000 steps: ADRP + BL instruction decoders (valid round-trip, random, misaligned, wraparound) */
	for (uint32_t i = 0u; i < 10000u; i++) {
		steps++;
		uint32_t mode = i % 5u;
		uint64_t out_v = 0uLL;
		if (mode == 0u) {
			/* Valid ADRP round-trip */
			uint32_t rd = fuzz_next_u32(rng) % 31u;
			uint64_t pc = (0x100000000uLL + ((uint64_t)fuzz_next_u32(rng) << 2)) & ~3uLL;
			int32_t delta = (int32_t)(fuzz_next_u32(rng) % 1000001u) - 500000;
			uint32_t insn = fuzz_encode_adrp(rd, delta);
			ASSERT_TRUE(rw_bb26_decode_adrp_reg(pc, insn, rd, &out_v));
			uint64_t exp = (pc & ~0xFFFuLL) + (uint64_t)((int64_t)delta * 4096LL);
			ASSERT_TRUE(out_v == exp);
			valid_ok++;
		} else if (mode == 1u) {
			/* Valid BL round-trip */
			uint64_t pc = (0x200000000uLL + ((uint64_t)fuzz_next_u32(rng) << 2)) & ~3uLL;
			int32_t delta = (int32_t)(fuzz_next_u32(rng) % 4000001u) - 2000000;
			uint32_t insn = fuzz_encode_bl(delta);
			ASSERT_TRUE(rw_bb26_decode_bl_target(pc, insn, &out_v));
			uint64_t exp = pc + (uint64_t)((int64_t)delta * 4LL);
			ASSERT_TRUE(out_v == exp && (out_v & 3u) == 0u);
			valid_ok++;
		} else if (mode == 2u) {
			/* Wraparound underflow/overflow traps for ADRP & BL */
			if ((i & 1u) == 0u) {
				uint32_t under_adrp = fuzz_encode_adrp(8u, -4);
				ASSERT_TRUE(!rw_bb26_decode_adrp_reg(0x1000uLL, under_adrp, 8u, &out_v));
				uint32_t over_adrp = fuzz_encode_adrp(8u, 4);
				ASSERT_TRUE(!rw_bb26_decode_adrp_reg(UINT64_MAX - 0xFFFuLL - 3uLL, over_adrp, 8u, &out_v));
				rejected_wrap += 2u;
			} else {
				uint32_t under_bl = fuzz_encode_bl(-64);
				ASSERT_TRUE(!rw_bb26_decode_bl_target(0x40uLL, under_bl, &out_v));
				uint32_t over_bl = fuzz_encode_bl(64);
				ASSERT_TRUE(!rw_bb26_decode_bl_target(UINT64_MAX - 0x3FuLL, over_bl, &out_v));
				rejected_wrap += 2u;
			}
		} else if (mode == 3u) {
			/* Misaligned / null / out-of-range Rd traps */
			uint32_t insn = fuzz_encode_adrp(8u, 1);
			ASSERT_TRUE(!rw_bb26_decode_adrp_reg(0uLL, insn, 8u, &out_v));
			ASSERT_TRUE(!rw_bb26_decode_adrp_reg(0x100000001uLL, insn, 8u, &out_v));
			ASSERT_TRUE(!rw_bb26_decode_adrp_reg(0x100000000uLL, insn, 31u, &out_v));
			ASSERT_TRUE(!rw_bb26_decode_bl_target(0x100000002uLL, fuzz_encode_bl(4), &out_v));
			rejected_malformed += 4u;
		} else {
			/* Pure random word stress */
			uint64_t pc = fuzz_next_u64(rng);
			uint32_t insn = fuzz_next_u32(rng);
			uint32_t rd = fuzz_next_u32(rng) % 35u;
			if (rw_bb26_decode_adrp_reg(pc, insn, rd, &out_v)) {
				ASSERT_TRUE(rd <= 30u && pc != 0u && (pc & 3u) == 0u && (out_v & 0xFFFuLL) == 0u);
			} else {
				rejected_malformed++;
			}
			if (rw_bb26_decode_bl_target(pc, insn, &out_v)) {
				ASSERT_TRUE(pc != 0u && (pc & 3u) == 0u && out_v != 0u && (out_v & 3u) == 0u);
			} else {
				rejected_malformed++;
			}
		}
	}

	/* 15b. 10,000 steps: rw_bb26_decode_cap_bool_cache (7-word bool prologue) */
	for (uint32_t i = 0u; i < 10000u; i++) {
		steps++;
		uint32_t buf[RW_BB26_CAP_PROLOGUE_INSNS];
		rw_bb26_cap_cache_t out;
		uint32_t mode = i % 4u;
		if (mode == 0u) {
			/* Pure random words */
			for (size_t k = 0; k < RW_BB26_CAP_PROLOGUE_INSNS; k++) {
				buf[k] = fuzz_next_u32(rng);
			}
			uint64_t pc = (0x100000000uLL + ((uint64_t)fuzz_next_u32(rng) << 2));
			if (rw_bb26_decode_cap_bool_cache(pc, buf, &out)) {
				uint64_t span = out.guard_addr > out.flag_addr ? (out.guard_addr - out.flag_addr) : (out.flag_addr - out.guard_addr);
				ASSERT_TRUE(out.guard_addr != 0u && out.flag_addr != 0u && span > 0u && span <= RW_BB26_CAP_MAX_DATA_SPAN);
			} else {
				rejected_malformed++;
			}
		} else if (mode == 1u) {
			/* Near-valid bit-flip mutation of real 23G90 prologues */
			uint32_t pick = fuzz_next_u32(rng) % 3u;
			memcpy(buf, real_bools[pick], sizeof(buf));
			uint32_t flips = 1u + (fuzz_next_u32(rng) % 3u);
			for (uint32_t f = 0u; f < flips; f++) {
				uint32_t idx = fuzz_next_u32(rng) % RW_BB26_CAP_PROLOGUE_INSNS;
				uint32_t bit = fuzz_next_u32(rng) % 32u;
				buf[idx] ^= (1u << bit);
			}
			if (rw_bb26_decode_cap_bool_cache(real_bool_pcs[pick], buf, &out)) {
				uint64_t span = out.guard_addr > out.flag_addr ? (out.guard_addr - out.flag_addr) : (out.flag_addr - out.guard_addr);
				ASSERT_TRUE(out.guard_addr != 0u && out.flag_addr != 0u && span > 0u && span <= RW_BB26_CAP_MAX_DATA_SPAN);
			} else {
				rejected_malformed++;
			}
		} else if (mode == 2u) {
			/* Valid synthetic bool prologue with random ASLR slide and offsets */
			uint64_t pc = (0x180000000uLL + ((uint64_t)(fuzz_next_u32(rng) & 0x0FFFFFFCu))) & ~3uLL;
			int32_t pg_d = (int32_t)(fuzz_next_u32(rng) % 4001u) - 2000;
			int32_t fp_d = pg_d + (int32_t)(fuzz_next_u32(rng) % 5u) - 2;
			uint32_t g_off = fuzz_next_u32(rng) & 0xFFFu;
			uint32_t f_off = (g_off ^ 0x40u) & 0xFFFu;
			uint32_t tbz_imm = 1u + (fuzz_next_u32(rng) % 1024u);
			buf[0] = fuzz_encode_adrp(8u, pg_d);
			buf[1] = 0x91000108u | (g_off << 10);
			buf[2] = 0x38BFC108u;
			buf[3] = 0x36000008u | (tbz_imm << 5);
			buf[4] = fuzz_encode_adrp(8u, fp_d);
			buf[5] = 0x39400100u | (f_off << 10);
			buf[6] = 0xD65F03C0u;
			uint64_t exp_g = (pc & ~0xFFFuLL) + (uint64_t)((int64_t)pg_d * 4096LL) + g_off;
			uint64_t exp_f = ((pc + 16uLL) & ~0xFFFuLL) + (uint64_t)((int64_t)fp_d * 4096LL) + f_off;
			uint64_t span = exp_g > exp_f ? (exp_g - exp_f) : (exp_f - exp_g);
			bool ok = rw_bb26_decode_cap_bool_cache(pc, buf, &out);
			if (exp_g != exp_f && span <= RW_BB26_CAP_MAX_DATA_SPAN) {
				ASSERT_TRUE(ok && out.guard_addr == exp_g && out.flag_addr == exp_f);
				valid_ok++;
			} else {
				ASSERT_TRUE(!ok);
				rejected_malformed++;
			}
		} else {
			/* Span-exceeding & PC wraparound rejection */
			memcpy(buf, real_bools[0], sizeof(buf));
			buf[0] = fuzz_encode_adrp(8u, 10);
			buf[4] = fuzz_encode_adrp(8u, 40); /* 30 pages = 0x1e000 > 0x10000 */
			ASSERT_TRUE(!rw_bb26_decode_cap_bool_cache(0x1cde1bfacuLL, buf, &out));
			ASSERT_TRUE(!rw_bb26_decode_cap_bool_cache(UINT64_MAX - 15uLL, real_bools[0], &out));
			rejected_wrap++;
		}
	}

	/* 15c. 10,000 steps: rw_bb26_decode_cap_framed_scalar_cache (13-word width 1/4/8 prologue) */
	for (uint32_t i = 0u; i < 10000u; i++) {
		steps++;
		uint32_t buf[RW_BB26_CAP_FRAMED_INSNS];
		rw_bb26_cap_scalar_cache_t sc;
		uint32_t mode = i % 4u;
		if (mode == 0u) {
			for (size_t k = 0; k < RW_BB26_CAP_FRAMED_INSNS; k++) {
				buf[k] = fuzz_next_u32(rng);
			}
			uint64_t pc = (0x100000000uLL + ((uint64_t)fuzz_next_u32(rng) << 2));
			if (rw_bb26_decode_cap_framed_scalar_cache(pc, buf, &sc)) {
				ASSERT_TRUE(sc.value_width == 1u || sc.value_width == 4u || sc.value_width == 8u);
				ASSERT_TRUE((sc.value_addr & (uint64_t)(sc.value_width - 1u)) == 0u);
			} else {
				rejected_malformed++;
			}
		} else if (mode == 1u) {
			uint32_t pick = fuzz_next_u32(rng) % 6u;
			memcpy(buf, real_framed[pick], sizeof(buf));
			uint32_t flips = 1u + (fuzz_next_u32(rng) % 3u);
			for (uint32_t f = 0u; f < flips; f++) {
				uint32_t idx = fuzz_next_u32(rng) % RW_BB26_CAP_FRAMED_INSNS;
				uint32_t bit = fuzz_next_u32(rng) % 32u;
				buf[idx] ^= (1u << bit);
			}
			if (rw_bb26_decode_cap_framed_scalar_cache(real_framed_pcs[pick], buf, &sc)) {
				uint64_t span = sc.guard_addr > sc.value_addr ? (sc.guard_addr - sc.value_addr) : (sc.value_addr - sc.guard_addr);
				ASSERT_TRUE(sc.value_width == 1u || sc.value_width == 4u || sc.value_width == 8u);
				ASSERT_TRUE((sc.value_addr & (uint64_t)(sc.value_width - 1u)) == 0u);
				ASSERT_TRUE(span > 0u && span <= RW_BB26_CAP_MAX_DATA_SPAN);
			} else {
				rejected_malformed++;
			}
		} else if (mode == 2u) {
			/* Valid synthetic framed width 1/4/8 prologue */
			uint64_t pc = (0x1a0000000uLL + ((uint64_t)(fuzz_next_u32(rng) & 0x0FFFFFFCu))) & ~3uLL;
			int32_t pg_d = (int32_t)(fuzz_next_u32(rng) % 2001u) - 1000;
			uint32_t g_off = fuzz_next_u32(rng) & 0xFFFu;
			uint32_t wsel = fuzz_next_u32(rng) % 3u;
			uint32_t imm12 = fuzz_next_u32(rng) & 0xFFFu;
			uint8_t exp_w = (wsel == 0u) ? 1u : ((wsel == 1u) ? 4u : 8u);
			uint32_t v_off = imm12 * (uint32_t)exp_w;
			if (v_off == g_off) {
				g_off ^= 0x10u;
			}
			buf[0] = 0xD503237Fu;
			buf[1] = 0xA9BE4FF4u;
			buf[2] = 0xA9017BFDu;
			buf[3] = 0x910043FDu;
			buf[4] = fuzz_encode_adrp(8u, pg_d);
			buf[5] = 0x91000108u | (g_off << 10);
			buf[6] = 0x38BFC108u;
			buf[7] = 0x36000008u | ((1u + (fuzz_next_u32(rng) % 512u)) << 5);
			buf[8] = fuzz_encode_adrp(8u, pg_d);
			buf[9] = ((wsel == 0u) ? 0x39400100u : ((wsel == 1u) ? 0xB9400100u : 0xF9400100u)) | (imm12 << 10);
			buf[10] = 0xA9417BFDu;
			buf[11] = 0xA8C24FF4u;
			buf[12] = 0xD65F0FFFu;
			uint64_t exp_g = ((pc + 16uLL) & ~0xFFFuLL) + (uint64_t)((int64_t)pg_d * 4096LL) + g_off;
			uint64_t exp_v = ((pc + 32uLL) & ~0xFFFuLL) + (uint64_t)((int64_t)pg_d * 4096LL) + v_off;
			uint64_t span = exp_g > exp_v ? (exp_g - exp_v) : (exp_v - exp_g);
			bool ok = rw_bb26_decode_cap_framed_scalar_cache(pc, buf, &sc);
			if (exp_g != exp_v && span <= RW_BB26_CAP_MAX_DATA_SPAN) {
				ASSERT_TRUE(ok && sc.guard_addr == exp_g && sc.value_addr == exp_v && sc.value_width == exp_w);
				valid_ok++;
			} else {
				ASSERT_TRUE(!ok);
				rejected_malformed++;
			}
		} else {
			/* PC wraparound + backward TBZ rejection */
			memcpy(buf, real_framed[0], sizeof(buf));
			buf[7] = 0x36000008u | (0x3FFFu << 5); /* negative TBZ offset */
			ASSERT_TRUE(!rw_bb26_decode_cap_framed_scalar_cache(real_framed_pcs[0], buf, &sc));
			ASSERT_TRUE(!rw_bb26_decode_cap_framed_scalar_cache(UINT64_MAX - 23uLL, real_framed[0], &sc));
			rejected_wrap++;
		}
	}

	/* 15d. 10,000 steps: featureflags (22-insn) + 4 libIPTelephony Belt #2 decoders + slot pair validator */
	for (uint32_t i = 0u; i < 10000u; i++) {
		steps++;
		uint32_t sub = i % 5u;
		if (sub == 0u) {
			uint32_t buf[RW_BB26_FF_PROLOGUE_INSNS];
			rw_bb26_ff_env_t ff;
			if ((i & 1u) == 0u) {
				memcpy(buf, real_ff, sizeof(buf));
				uint32_t idx = fuzz_next_u32(rng) % RW_BB26_FF_PROLOGUE_INSNS;
				buf[idx] ^= (1u << (fuzz_next_u32(rng) % 32u));
				if (rw_bb26_decode_ff_env_flag(0x232f459b8uLL, buf, &ff)) {
					ASSERT_TRUE((ff.once_addr & 7u) == 0u && ff.once_addr > ff.flag_addr &&
					    (ff.once_addr - ff.flag_addr) <= RW_BB26_FF_MAX_DATA_SPAN);
				} else {
					rejected_malformed++;
				}
			} else {
				uint64_t slide = ((uint64_t)(fuzz_next_u32(rng) & 0x0FFF0000u));
				ASSERT_TRUE(rw_bb26_decode_ff_env_flag(0x232f459b8uLL + slide, real_ff, &ff));
				ASSERT_TRUE(ff.once_addr == 0x2808a86d8uLL + slide && ff.flag_addr == 0x2808a86d0uLL + slide);
				ASSERT_TRUE(!rw_bb26_decode_ff_env_flag(UINT64_MAX - 31uLL, real_ff, &ff));
				valid_ok++;
				rejected_wrap++;
			}
		} else if (sub == 1u) {
			uint32_t buf[RW_BB26_IPT_CALL_QUEUE_INSNS];
			uint64_t dst = 0uLL;
			memcpy(buf, real_callq, sizeof(buf));
			buf[fuzz_next_u32(rng) % RW_BB26_IPT_CALL_QUEUE_INSNS] ^= (1u << (fuzz_next_u32(rng) % 32u));
			if (rw_bb26_decode_ipt_call_on_queue_bl(0x20da315e0uLL, buf, &dst)) {
				ASSERT_TRUE(dst != 0u && (dst & 3u) == 0u);
			} else {
				rejected_malformed++;
			}
		} else if (sub == 2u) {
			uint32_t buf[RW_BB26_IPT_GET_QUEUE_INSNS];
			uint64_t slot = 0uLL;
			memcpy(buf, real_getq, sizeof(buf));
			buf[fuzz_next_u32(rng) % RW_BB26_IPT_GET_QUEUE_INSNS] ^= (1u << (fuzz_next_u32(rng) % 32u));
			if (rw_bb26_decode_ipt_get_queue_slot(0x20da31648uLL, buf, &slot)) {
				ASSERT_TRUE(slot != 0u && (slot & 7u) == 0u);
			} else {
				rejected_malformed++;
			}
		} else if (sub == 3u) {
			uint32_t buf[RW_BB26_IPT_SEND_STATUS_INSNS];
			uint64_t dst = 0uLL;
			memcpy(buf, real_sendst, sizeof(buf));
			buf[fuzz_next_u32(rng) % RW_BB26_IPT_SEND_STATUS_INSNS] ^= (1u << (fuzz_next_u32(rng) % 32u));
			if (rw_bb26_decode_ipt_send_status_bl(0x20dafb30cuLL, buf, &dst)) {
				ASSERT_TRUE(dst != 0u && (dst & 3u) == 0u);
			} else {
				rejected_malformed++;
			}
		} else {
			uint32_t buf[RW_BB26_IPT_INSTANCE_INSNS];
			uint64_t slot = 0uLL;
			memcpy(buf, real_inst, sizeof(buf));
			buf[fuzz_next_u32(rng) % RW_BB26_IPT_INSTANCE_INSNS] ^= (1u << (fuzz_next_u32(rng) % 32u));
			if (rw_bb26_decode_ipt_instance_slot(0x20da318ccuLL, buf, &slot)) {
				ASSERT_TRUE(slot != 0u && (slot & 7u) == 0u);
			} else {
				rejected_malformed++;
			}
			uint64_t a = fuzz_next_u64(rng);
			uint64_t b = fuzz_next_u64(rng);
			bool sp_ok = rw_bb26_validate_ipt_slot_pair(a, b);
			ASSERT_TRUE(sp_ok == (a != 0u && b != 0u && (a & 7u) == 0u && (b & 7u) == 0u &&
			    b > a && (b - a) <= RW_BB26_IPT_MAX_SLOT_SPAN));
		}
	}

	ASSERT_TRUE(steps == 40000u && valid_ok >= 6000u && rejected_malformed >= 10000u && rejected_wrap >= 3000u);
	*out_steps += steps;
	return 0;
}

/* Suite 16 (25,000 steps): IMSConfig CF plist mutator + OOM fault injection (all 6 allocs) + VerifyGuard depth */
static int
fuzz_suite16_ims_plist_oom_verify(uint64_t *rng, uint32_t *out_steps)
{
	uint32_t steps = 0u;
	uint32_t patched_ok = 0u;
	uint32_t oom_unwinds = 0u;
	uint32_t verify_skips = 0u;
	uint32_t idemp_ok = 0u;

	g_mock_cf_fail_after = -1;
	g_mock_cf_live_objs = 0;

	for (uint32_t i = 0u; i < 25000u; i++) {
		steps++;
		bool do_ap = (fuzz_next_u32(rng) & 1u) != 0u;
		bool do_sms = (fuzz_next_u32(rng) & 1u) != 0u;
		__atomic_store_n(&g_ap_media_active, do_ap ? 1 : 0, __ATOMIC_RELEASE);
		__atomic_store_n(&g_sms_fallback_active, do_sms ? 1 : 0, __ATOMIC_RELEASE);

		/* Randomized verify guard nesting + defensive extra leaves */
		uint32_t v_depth = (fuzz_next_u32(rng) % 5u == 0u) ? (1u + (fuzz_next_u32(rng) % 5u)) : 0u;
		rw_bb26_verify_leave(); /* defensive underflow test */
		ASSERT_TRUE(!rw_bb26_in_cb_verify());
		for (uint32_t d = 0u; d < v_depth; d++) {
			rw_bb26_verify_enter();
		}
		ASSERT_TRUE(rw_bb26_in_cb_verify() == (v_depth > 0u));

		uint32_t shape = fuzz_next_u32(rng) % 10u;
		CFTypeRef input = NULL;
		bool expect_has_ims_dict = false;
		bool expect_has_sms_dict = false;
		bool has_carrier_key = false;

		g_mock_cf_fail_after = -1;
		if (shape == 0u) {
			input = NULL;
		} else if (shape == 1u) {
			input = CFSTR("ScalarPlist");
		} else {
			CFMutableDictionaryRef root = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			ASSERT_TRUE(root != NULL);
			if ((fuzz_next_u32(rng) & 1u) != 0u) {
				CFDictionarySetValue(root, CFSTR("CarrierName"), CFSTR("FuzzCarrier"));
				has_carrier_key = true;
			}
			if (shape == 2u) {
				/* Dict without IMSConfig */
				CFDictionarySetValue(root, CFSTR("SiblingA"), kCFBooleanTrue);
			} else if (shape == 3u) {
				/* Non-dict IMSConfig */
				CFDictionarySetValue(root, CFSTR("IMSConfig"), kCFBooleanFalse);
			} else {
				expect_has_ims_dict = true;
				CFMutableDictionaryRef ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
				ASSERT_TRUE(ims != NULL);
				uint32_t m_mode = fuzz_next_u32(rng) % 4u;
				if (m_mode == 1u) {
					CFDictionarySetValue(ims, CFSTR("Media"), kCFBooleanFalse); /* wrong type */
				} else if (m_mode >= 2u) {
					CFMutableDictionaryRef media = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
					if (m_mode == 3u) {
						CFMutableDictionaryRef voap = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
						CFDictionarySetValue(voap, CFSTR("EnableAPOnlyMode"),
						    (fuzz_next_u32(rng) & 1u) ? kCFBooleanTrue : kCFBooleanFalse);
						CFDictionarySetValue(voap, CFSTR("KeepExistingKey"), CFSTR("preserved"));
						CFDictionarySetValue(media, CFSTR("VoiceOnAP"), voap);
						CFRelease(voap);
					} else {
						CFDictionarySetValue(media, CFSTR("VoiceOnAP"), CFSTR("badtype"));
					}
					CFDictionarySetValue(ims, CFSTR("Media"), media);
					CFRelease(media);
				}
				uint32_t i_mode = fuzz_next_u32(rng) % 3u;
				if (i_mode == 1u) {
					CFDictionarySetValue(ims, CFSTR("Internal"), CFSTR("badtype"));
				} else if (i_mode == 2u) {
					CFMutableDictionaryRef intern = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
					CFDictionarySetValue(intern, CFSTR("AllowRTPStackHandover"), kCFBooleanTrue);
					CFDictionarySetValue(intern, CFSTR("OtherFlag"), kCFBooleanFalse);
					CFDictionarySetValue(ims, CFSTR("Internal"), intern);
					CFRelease(intern);
				}
				uint32_t s_mode = fuzz_next_u32(rng) % 3u;
				if (s_mode == 1u) {
					CFDictionarySetValue(ims, CFSTR("SMS"), kCFBooleanTrue); /* wrong type */
				} else if (s_mode == 2u) {
					expect_has_sms_dict = true;
					CFMutableDictionaryRef sms = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
					CFDictionarySetValue(sms, CFSTR("TransportFallback"), kCFBooleanFalse);
					CFDictionarySetValue(sms, CFSTR("allowCSFBInVolteMode"), kCFBooleanTrue);
					CFDictionarySetValue(ims, CFSTR("SMS"), sms);
					CFRelease(sms);
				}
				CFDictionarySetValue(root, CFSTR("IMSConfig"), ims);
				CFRelease(ims);
			}
			input = root;
		}

		/* Inject OOM on ~25% of eligible patches across allocation slots 0..5 */
		bool want_patch = expect_has_ims_dict && (do_ap || (do_sms && expect_has_sms_dict));
		bool inject_oom = (v_depth == 0u) && want_patch && ((fuzz_next_u32(rng) % 4u) == 0u);
		if (inject_oom) {
			g_mock_cf_fail_after = (int)(fuzz_next_u32(rng) % 6u);
		} else {
			g_mock_cf_fail_after = -1;
		}

		CFTypeRef out = rw_bb26_patch_ims_config_plist(input, "fuzz");
		g_mock_cf_fail_after = -1;

		if (!want_patch || v_depth > 0u) {
			ASSERT_TRUE(out == input);
			if (v_depth > 0u && (do_ap || do_sms) && input != NULL) {
				verify_skips++;
			}
		} else if (out == input) {
			/* OOM unwind triggered cleanly without leaking or consuming caller's plist */
			ASSERT_TRUE(inject_oom);
			oom_unwinds++;
		} else {
			/* Patch succeeded: verify invariants & preserved sibling keys */
			ASSERT_TRUE(out != NULL);
			CFDictionaryRef o_root = (CFDictionaryRef)out;
			if (has_carrier_key) {
				ASSERT_TRUE(CFDictionaryGetValue(o_root, CFSTR("CarrierName")) == CFSTR("FuzzCarrier"));
			}
			CFDictionaryRef o_ims = (CFDictionaryRef)CFDictionaryGetValue(o_root, CFSTR("IMSConfig"));
			ASSERT_TRUE(o_ims != NULL);
			if (do_ap) {
				CFDictionaryRef o_media = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("Media"));
				CFDictionaryRef o_voap = (CFDictionaryRef)CFDictionaryGetValue(o_media, CFSTR("VoiceOnAP"));
				CFDictionaryRef o_int = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("Internal"));
				ASSERT_TRUE(CFDictionaryGetValue(o_voap, CFSTR("EnableAPOnlyMode")) == kCFBooleanTrue);
				ASSERT_TRUE(CFDictionaryGetValue(o_int, CFSTR("UseAPMediaStack")) == kCFBooleanTrue);
				ASSERT_TRUE(CFDictionaryGetValue(o_int, CFSTR("AllowRTPStackHandover")) == kCFBooleanFalse);
			}
			if (do_sms && expect_has_sms_dict) {
				CFDictionaryRef o_sms = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("SMS"));
				ASSERT_TRUE(CFDictionaryGetValue(o_sms, CFSTR("TransportFallback")) == kCFBooleanTrue);
				ASSERT_TRUE(CFDictionaryGetValue(o_sms, CFSTR("allowCSFBInVolteMode")) == kCFBooleanTrue);
			}
			patched_ok++;
			/* 25% zero-allocation idempotent second pass */
			if ((fuzz_next_u32(rng) & 3u) == 0u) {
				CFTypeRef before_idemp = out;
				out = rw_bb26_patch_ims_config_plist(out, "fuzz_idemp");
				ASSERT_TRUE(out == before_idemp);
				idemp_ok++;
			}
		}

		if (out != NULL) {
			CFRelease(out);
		}
		ASSERT_TRUE(g_mock_cf_live_objs == 0);

		for (uint32_t d = 0u; d < v_depth + 1u; d++) {
			rw_bb26_verify_leave();
		}
		ASSERT_TRUE(!rw_bb26_in_cb_verify());
	}

	ASSERT_TRUE(steps == 25000u && patched_ok >= 4000u && oom_unwinds >= 1000u && verify_skips >= 1000u && idemp_ok >= 1000u);
	*out_steps += steps;
	return 0;
}

/* Suite 17 (20,000 steps): boot-args, env bool/u32 range, Wave 6-8 resolvers & canary-guarded FF string builder */
static int
fuzz_suite17_policy_env_ff_strings(uint64_t *rng, uint32_t *out_steps)
{
	static const char *const k_toks[] = {
		"bb_fake_boot=0", "bb_fake_boot=1", "bb_fake_boot=2", "bb_fake_boot=01",
		"xbb_fake_boot=0", "bb_ap_media=0", "bb_ap_media=1", "bb_block_resets=1",
		"bb_panic_on_reset=1", "bb_no_esim=0", "bb_skywalk=1", "bb_skywalk=0",
		"bb_pdp_count=9", "bb_emerg_qmi_ext=1", "serial=3", "debug=0x8", "="
	};
	static const char *const k_seps[] = { " ", "\t", "\n", "\r", "   ", "\t \n" };
	static const char *const k_env_vals[] = {
		NULL, "", "0", "1", "true", "false", "TRUE", "FALSE",
		"2", "-1", "+1", "10", "11", "4", " 0", "1 ", "000000000000000000000000000004",
		"4294967295", "4294967296", "99999999999999999999999999", "true1", "abc"
	};
	static const char *const k_ff_segs[] = {
		"CoreAudio/A", "SpringBoard/B", "ipTelephony/PSVoiceOnApUseSkywalk",
		"ipTelephony/PSVoiceOnApUseSkywalk2", "", "X/Y", "Z"
	};
	uint32_t steps = 0u;

	/* 17a. 8,000 steps: random boot-arg tokenization & last-valid-wins oracle */
	for (uint32_t i = 0u; i < 8000u; i++) {
		steps++;
		char ba[256];
		size_t pos = 0u;
		uint32_t ntoks = fuzz_next_u32(rng) % 10u;
		bool exp_found = false;
		bool exp_fake_boot = true;
		for (uint32_t t = 0u; t < ntoks; t++) {
			const char *sep = k_seps[fuzz_next_u32(rng) % 6u];
			const char *tok = k_toks[fuzz_next_u32(rng) % 17u];
			size_t sl = strlen(sep);
			size_t tl = strlen(tok);
			if (pos + sl + tl + 1u >= sizeof(ba)) {
				break;
			}
			memcpy(ba + pos, sep, sl);
			pos += sl;
			memcpy(ba + pos, tok, tl);
			pos += tl;
			if (strcmp(tok, "bb_fake_boot=0") == 0) {
				exp_found = true;
				exp_fake_boot = false;
			} else if (strcmp(tok, "bb_fake_boot=1") == 0) {
				exp_found = true;
				exp_fake_boot = true;
			}
		}
		ba[pos] = '\0';
		bool got_val = false;
		bool got_found = rw_bb26_parse_bootarg_bool(ba, "bb_fake_boot", &got_val);
		ASSERT_TRUE(got_found == exp_found);
		if (exp_found) {
			ASSERT_TRUE(got_val == exp_fake_boot);
		}
		rw_bb26_policy_t pol;
		rw_bb26_resolve_policy(ba, NULL, NULL, NULL, NULL, NULL, NULL, &pol);
		ASSERT_TRUE(pol.fake_boot == (exp_found ? exp_fake_boot : true));
		/* Wave 6/7/8 tokens in bootargs must NEVER mutate policy (env-only!) */
		ASSERT_TRUE(pol.pdp_count == RW_BB26_PDP_COUNT_DEFAULT);
		ASSERT_TRUE(pol.disable_emerg_qmi_ext == true);
	}

	/* 17b. 6,000 steps: env bool, env u32 range (incl. UINT32_MAX & random ascii) & Wave 6-8 resolvers */
	for (uint32_t i = 0u; i < 6000u; i++) {
		steps++;
		char rand_s[40];
		const char *s;
		if ((i & 1u) == 0u) {
			s = k_env_vals[fuzz_next_u32(rng) % 22u];
		} else {
			size_t len = (size_t)(fuzz_next_u32(rng) % 36u);
			for (size_t j = 0u; j < len; j++) {
				uint32_t c = fuzz_next_u32(rng) % 16u;
				rand_s[j] = (c < 10u) ? (char)('0' + c) : (char)('!' + (fuzz_next_u32(rng) % 90u));
			}
			rand_s[len] = '\0';
			s = rand_s;
		}
		uint32_t mn = fuzz_next_u32(rng) % 20u;
		uint32_t mx = (i % 5u == 0u) ? UINT32_MAX : (fuzz_next_u32(rng) % 30u);
		uint32_t out_u = 0xDEADBEEFu;
		bool ok_u = rw_bb26_parse_env_u32_range(s, mn, mx, &out_u);
		if (ok_u) {
			ASSERT_TRUE(mn <= mx && out_u >= mn && out_u <= mx);
		} else {
			ASSERT_TRUE(out_u == 0xDEADBEEFu);
		}
		rw_bb26_policy_t pol;
		rw_bb26_resolve_policy("", NULL, NULL, NULL, NULL, NULL, NULL, &pol);
		rw_bb26_resolve_wave6_env(s, s, s, &pol);
		rw_bb26_resolve_wave7_env(s, &pol);
		rw_bb26_resolve_wave8_env(s, &pol);
		ASSERT_TRUE(pol.pdp_count <= RW_BB26_PDP_COUNT_MAX);
	}

	/* 17c. 6,000 steps: FEATUREFLAGS_DISABLED builder with out-of-bounds canary & dedup idempotency */
	for (uint32_t i = 0u; i < 6000u; i++) {
		steps++;
		char existing[128];
		size_t epos = 0u;
		uint32_t nseg = fuzz_next_u32(rng) % 5u;
		for (uint32_t s = 0u; s < nseg; s++) {
			const char *seg = k_ff_segs[fuzz_next_u32(rng) % 7u];
			size_t sl = strlen(seg);
			if (epos + sl + 2u >= sizeof(existing)) {
				break;
			}
			if (s > 0u) {
				existing[epos++] = ':';
			}
			memcpy(existing + epos, seg, sl);
			epos += sl;
		}
		existing[epos] = '\0';
		const char *ex_arg = (fuzz_next_u32(rng) % 8u == 0u) ? NULL : existing;
		size_t cap = (size_t)(fuzz_next_u32(rng) % 129u); /* 0..128 */
		unsigned char guarded[144];
		memset(guarded, 0xA5, sizeof(guarded));
		bool ok = rw_bb26_append_ff_disabled(ex_arg, RW_BB26_FF_SKYWALK_ENTRY, (char *)guarded, cap);
		/* Canary bytes at [cap..143] must NEVER be modified */
		for (size_t k = cap; k < sizeof(guarded); k++) {
			ASSERT_TRUE(guarded[k] == 0xA5u);
		}
		if (ok) {
			ASSERT_TRUE(cap > 0u);
			size_t out_len = strnlen((const char *)guarded, cap);
			ASSERT_TRUE(out_len < cap);
			ASSERT_TRUE(strstr((const char *)guarded, RW_BB26_FF_SKYWALK_ENTRY) != NULL);
			/* Second append must be idempotent (exact same string!) */
			char again[144];
			ASSERT_TRUE(rw_bb26_append_ff_disabled((const char *)guarded, RW_BB26_FF_SKYWALK_ENTRY,
			    again, sizeof(again)));
			ASSERT_TRUE(strcmp(again, (const char *)guarded) == 0);
		}
	}

	ASSERT_TRUE(steps == 20000u);
	*out_steps += steps;
	return 0;
}

/* Suite 18 (15,000 steps): Belt #2 RTPManager::m_controllers RB-tree & refcount state machine fuzz */
static int
fuzz_suite18_rbtree_refcount(uint64_t *rng, uint32_t *out_steps)
{
	_Alignas(8) uint8_t ap_obj[0x48];
	_Alignas(8) uint8_t bb_obj[0x48];
	_Alignas(8) uint8_t unk_obj[0x48];
	memset(ap_obj, 0, sizeof(ap_obj));
	memset(bb_obj, 0, sizeof(bb_obj));
	memset(unk_obj, 0, sizeof(unk_obj));
	*(uint32_t *)(ap_obj + RW_BB26_CTRL_TYPE_OFF) = RW_BB26_RTP_TYPE_AP;
	*(uint32_t *)(bb_obj + RW_BB26_CTRL_TYPE_OFF) = RW_BB26_RTP_TYPE_BASEBAND;
	*(uint32_t *)(unk_obj + RW_BB26_CTRL_TYPE_OFF) = 77u;

	uint32_t steps = 0u;
	uint32_t applied_ok = 0u;
	uint32_t already_ok = 0u;
	uint32_t not_ready_ok = 0u;
	uint32_t invalid_ok = 0u;

	for (uint32_t i = 0u; i < 15000u; i++) {
		steps++;
		rw_bb26_ctrl_node_t nodes[20];
		rw_bb26_shared_cntrl_t ctrls[4];
		memset(nodes, 0, sizeof(nodes));
		memset(ctrls, 0, sizeof(ctrls));
		rw_bb26_alias_result_t res;
		uint32_t mode = i % 5u;

		if (mode == 0u) {
			/* Valid 2..6 node BST with AP(1) and Baseband(2) in randomized tree orders */
			uint32_t ncnt = 2u + (fuzz_next_u32(rng) % 5u);
			uint32_t keys[6] = { 1u, 2u, 0u, 3u, 4u, 5u };
			for (uint32_t j = 0u; j < ncnt; j++) {
				uint32_t sw = j + (fuzz_next_u32(rng) % (ncnt - j));
				uint32_t tmp = keys[j];
				keys[j] = keys[sw];
				keys[sw] = tmp;
			}
			int64_t ap_init = (int64_t)(fuzz_next_u32(rng) % 16u);
			int64_t bb_init = (int64_t)(fuzz_next_u32(rng) % 16u);
			ctrls[0].shared_owners = ap_init;
			ctrls[1].shared_owners = bb_init;
			rw_bb26_ctrl_node_t *root = NULL;
			rw_bb26_ctrl_node_t *bb_node = NULL;
			for (uint32_t j = 0u; j < ncnt; j++) {
				nodes[j].key = keys[j];
				if (keys[j] == RW_BB26_RTP_TYPE_AP) {
					nodes[j].ctrl_ptr = ap_obj;
					nodes[j].ctrl_cntrl = &ctrls[0];
				} else if (keys[j] == RW_BB26_RTP_TYPE_BASEBAND) {
					nodes[j].ctrl_ptr = bb_obj;
					nodes[j].ctrl_cntrl = &ctrls[1];
					bb_node = &nodes[j];
				}
				if (root == NULL) {
					root = &nodes[j];
				} else {
					rw_bb26_ctrl_node_t *cur = root;
					for (;;) {
						if (nodes[j].key < cur->key) {
							if (cur->left == NULL) {
								cur->left = &nodes[j];
								break;
							}
							cur = cur->left;
						} else {
							if (cur->right == NULL) {
								cur->right = &nodes[j];
								break;
							}
							cur = cur->right;
						}
					}
				}
			}
			rw_bb26_ctrl_map_t map = { root, root, ncnt };
			bool with_rel = (fuzz_next_u32(rng) & 1u) != 0u;
			g_mock_release_calls = 0;
			rw_bb26_alias_status_t st = rw_bb26_alias_rtp_controllers_raw(&map,
			    with_rel ? mock_release_shared : NULL, &res);
			ASSERT_TRUE(st == RW_BB26_ALIAS_APPLIED);
			ASSERT_TRUE(bb_node != NULL && bb_node->ctrl_ptr == ap_obj && bb_node->ctrl_cntrl == &ctrls[0]);
			ASSERT_TRUE(ctrls[0].shared_owners == ap_init + 1);
			ASSERT_TRUE(ctrls[1].shared_owners == bb_init - (with_rel ? 1 : 0));
			ASSERT_TRUE(g_mock_release_calls == (with_rel ? 1 : 0));
			applied_ok++;
			/* Immediate re-invocation must be ALREADY_DONE with zero refcount change */
			st = rw_bb26_alias_rtp_controllers_raw(&map, mock_release_shared, &res);
			ASSERT_TRUE(st == RW_BB26_ALIAS_ALREADY_DONE);
			ASSERT_TRUE(ctrls[0].shared_owners == ap_init + 1);
			ASSERT_TRUE(g_mock_release_calls == (with_rel ? 1 : 0));
			already_ok++;
		} else if (mode == 1u) {
			/* NOT_READY cases: NULL map, empty, size=1, or missing AP/BB key */
			uint32_t sub = fuzz_next_u32(rng) % 4u;
			if (sub == 0u) {
				ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(NULL, mock_release_shared, &res) == RW_BB26_ALIAS_NOT_READY);
			} else if (sub == 1u) {
				rw_bb26_ctrl_map_t m = { NULL, NULL, 0u };
				ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&m, mock_release_shared, &res) == RW_BB26_ALIAS_NOT_READY);
			} else if (sub == 2u) {
				nodes[0].key = RW_BB26_RTP_TYPE_AP;
				rw_bb26_ctrl_map_t m = { &nodes[0], &nodes[0], 1u };
				ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&m, mock_release_shared, &res) == RW_BB26_ALIAS_NOT_READY);
			} else {
				nodes[0].key = 0u;
				nodes[1].key = 3u;
				nodes[0].right = &nodes[1];
				rw_bb26_ctrl_map_t m = { &nodes[0], &nodes[0], 2u };
				ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&m, mock_release_shared, &res) == RW_BB26_ALIAS_NOT_READY);
			}
			not_ready_ok++;
		} else if (mode == 2u) {
			/* Cycles, self-loops & deep chains (> RW_BB26_RBTREE_MAX_DEPTH=16) -> INVALID_LAYOUT */
			uint32_t sub = fuzz_next_u32(rng) % 3u;
			if (sub == 0u) {
				nodes[0].key = 0u;
				nodes[0].right = &nodes[0]; /* self-loop searching for key=1 */
				rw_bb26_ctrl_map_t m = { &nodes[0], &nodes[0], 2u };
				ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&m, mock_release_shared, &res) == RW_BB26_ALIAS_INVALID_LAYOUT);
			} else if (sub == 1u) {
				nodes[0].key = 0u;
				nodes[1].key = 3u;
				nodes[0].right = &nodes[1];
				nodes[1].left = &nodes[0]; /* 2-cycle */
				rw_bb26_ctrl_map_t m = { &nodes[0], &nodes[0], 2u };
				ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&m, mock_release_shared, &res) == RW_BB26_ALIAS_INVALID_LAYOUT);
			} else {
				/* 18-node deep chain exceeding MAX_DEPTH=16 */
				for (uint32_t k = 0u; k < 18u; k++) {
					nodes[k].key = 100u - k;
					if (k + 1u < 18u) {
						nodes[k].left = &nodes[k + 1u];
					}
				}
				rw_bb26_ctrl_map_t m = { &nodes[17], &nodes[0], 2u };
				ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&m, mock_release_shared, &res) == RW_BB26_ALIAS_INVALID_LAYOUT);
			}
			invalid_ok++;
		} else if (mode == 3u) {
			/* Corrupt pointers, wrong m_type, negative or INT64_MAX shared_owners -> zero mutation */
			nodes[0].key = RW_BB26_RTP_TYPE_AP;
			nodes[0].ctrl_ptr = ap_obj;
			nodes[0].ctrl_cntrl = &ctrls[0];
			nodes[1].key = RW_BB26_RTP_TYPE_BASEBAND;
			nodes[1].ctrl_ptr = bb_obj;
			nodes[1].ctrl_cntrl = &ctrls[1];
			nodes[1].left = &nodes[0];
			uint32_t fault = fuzz_next_u32(rng) % 7u;
			if (fault == 0u) {
				nodes[0].ctrl_ptr = unk_obj;
			} else if (fault == 1u) {
				nodes[1].ctrl_ptr = unk_obj;
			} else if (fault == 2u) {
				nodes[1].ctrl_ptr = NULL;
			} else if (fault == 3u) {
				nodes[0].ctrl_cntrl = (rw_bb26_shared_cntrl_t *)((uintptr_t)&ctrls[0] | 1u);
			} else if (fault == 4u) {
				ctrls[0].shared_owners = -1;
			} else if (fault == 5u) {
				ctrls[1].shared_owners = -5;
			} else {
				ctrls[0].shared_owners = INT64_MAX;
			}
			void *orig_bb_ptr = nodes[1].ctrl_ptr;
			int64_t orig_ap_cnt = ctrls[0].shared_owners;
			rw_bb26_ctrl_map_t m = { &nodes[0], &nodes[1], 2u };
			ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&m, mock_release_shared, &res) == RW_BB26_ALIAS_INVALID_LAYOUT);
			ASSERT_TRUE(nodes[1].ctrl_ptr == orig_bb_ptr && ctrls[0].shared_owners == orig_ap_cnt);
			invalid_ok++;
		} else {
			/* Oversized map or misaligned root pointer -> INVALID_LAYOUT */
			if ((i & 1u) == 0u) {
				rw_bb26_ctrl_map_t m = { &nodes[0], &nodes[0], RW_BB26_RTPMGR_MAX_CTRLS + 1u + (fuzz_next_u32(rng) % 100u) };
				ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&m, mock_release_shared, &res) == RW_BB26_ALIAS_INVALID_LAYOUT);
			} else {
				rw_bb26_ctrl_node_t *bad_root = (rw_bb26_ctrl_node_t *)((uintptr_t)&nodes[0] | (1u + (fuzz_next_u32(rng) % 7u)));
				rw_bb26_ctrl_map_t m = { bad_root, bad_root, 2u };
				ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&m, mock_release_shared, &res) == RW_BB26_ALIAS_INVALID_LAYOUT);
			}
			invalid_ok++;
		}
	}

	ASSERT_TRUE(steps == 15000u && applied_ok == 3000u && already_ok == 3000u && not_ready_ok == 3000u && invalid_ok == 9000u);
	*out_steps += steps;
	return 0;
}

int rw_bb26_host_run_all_c_suites(void);

int
rw_bb26_host_run_all_c_suites(void)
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
		ASSERT_TRUE(CFDictionaryGetValue(o_int, CFSTR("AllowRTPStackHandover")) == kCFBooleanFalse);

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
		ASSERT_TRUE(CFDictionaryGetValue(o_int, CFSTR("AllowRTPStackHandover")) == kCFBooleanFalse);

		CFRelease(out);
		ASSERT_TRUE(g_mock_cf_live_objs == 0);
	}

	/* 5c. Existing Internal section preserves sibling keys & flips AllowRTPStackHandover=True->False; non-dict Media is replaced cleanly */
	{
		CFMutableDictionaryRef root = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFMutableDictionaryRef ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFMutableDictionaryRef intern = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
		CFDictionarySetValue(intern, CFSTR("OtherFlag"), kCFBooleanFalse);
		CFDictionarySetValue(intern, CFSTR("AllowRTPStackHandover"), kCFBooleanTrue);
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
		ASSERT_TRUE(CFDictionaryGetValue(o_int, CFSTR("AllowRTPStackHandover")) == kCFBooleanFalse);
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

	/* 5e. Disabled gate (g_ap_media_active=0, g_sms_fallback_active=0) passes IMSConfig through untouched */
	{
		__atomic_store_n(&g_ap_media_active, 0, __ATOMIC_RELEASE);
		__atomic_store_n(&g_sms_fallback_active, 0, __ATOMIC_RELEASE);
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
			CFDictionaryRef o_int = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("Internal"));
			ASSERT_TRUE(CFDictionaryGetValue(o_voap, CFSTR("EnableAPOnlyMode")) == kCFBooleanTrue);
			ASSERT_TRUE(CFDictionaryGetValue(o_int, CFSTR("UseAPMediaStack")) == kCFBooleanTrue);
			ASSERT_TRUE(CFDictionaryGetValue(o_int, CFSTR("AllowRTPStackHandover")) == kCFBooleanFalse);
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

	/* 10. Belt #2: Exact 23G90 libIPTelephony.dylib 4-function prologue decoding + ASLR slide + tamper rejection */
	{
		const uint32_t callq_insns[RW_BB26_IPT_CALL_QUEUE_INSNS] = {
			0xd503237fu, 0xd100c3ffu, 0xa9014ff4u, 0xa9027bfdu,
			0x910083fdu, 0xaa0003f4u, 0x910023e8u, 0x94000013u
		};
		const uint32_t getq_insns[RW_BB26_IPT_GET_QUEUE_INSNS] = {
			0xd503237fu, 0xa9bd57f6u, 0xa9014ff4u, 0xa9027bfdu,
			0x910083fdu, 0xaa0803f3u, 0xf039a995u, 0xf94532b4u,
			0xb4000074u, 0xf9000274u
		};
		const uint32_t sendst_insns[RW_BB26_IPT_SEND_STATUS_INSNS] = {
			0xd503237fu, 0xd10283ffu, 0xa90757f6u, 0xa9084ff4u,
			0xa9097bfdu, 0x910243fdu, 0xaa0403f5u, 0xaa0303f6u,
			0xaa0203f3u, 0xaa0103f4u, 0xb81d83a2u, 0xd10103a8u,
			0x97fcd964u, 0xf85c03a0u
		};
		const uint32_t inst_insns[RW_BB26_IPT_INSTANCE_INSNS] = {
			0xd503237fu, 0xd10103ffu, 0xa9024ff4u, 0xa9037bfdu,
			0x9100c3fdu, 0xaa0803f3u, 0xf039a994u, 0xf9452288u,
			0xb5000248u
		};

		uint64_t getq_pc = 0;
		uint64_t queue_slot = 0;
		uint64_t inst_pc = 0;
		uint64_t mgr_slot = 0;

		ASSERT_TRUE(rw_bb26_decode_ipt_call_on_queue_bl(0x20da315e0uLL, callq_insns, &getq_pc));
		ASSERT_TRUE(getq_pc == 0x20da31648uLL);
		ASSERT_TRUE(rw_bb26_decode_ipt_get_queue_slot(getq_pc, getq_insns, &queue_slot));
		ASSERT_TRUE(queue_slot == 0x280f64a60uLL);

		ASSERT_TRUE(rw_bb26_decode_ipt_send_status_bl(0x20dafb30cuLL, sendst_insns, &inst_pc));
		ASSERT_TRUE(inst_pc == 0x20da318ccuLL);
		ASSERT_TRUE(rw_bb26_decode_ipt_instance_slot(inst_pc, inst_insns, &mgr_slot));
		ASSERT_TRUE(mgr_slot == 0x280f64a40uLL);
		ASSERT_TRUE(rw_bb26_validate_ipt_slot_pair(mgr_slot, queue_slot));
		ASSERT_TRUE(queue_slot - mgr_slot == 0x20uLL);

		/* ASLR slide invariance (+0x1c000000) */
		const uint64_t slide = 0x1c000000uLL;
		ASSERT_TRUE(rw_bb26_decode_ipt_call_on_queue_bl(0x20da315e0uLL + slide, callq_insns, &getq_pc));
		ASSERT_TRUE(getq_pc == 0x20da31648uLL + slide);
		ASSERT_TRUE(rw_bb26_decode_ipt_get_queue_slot(getq_pc, getq_insns, &queue_slot));
		ASSERT_TRUE(queue_slot == 0x280f64a60uLL + slide);
		ASSERT_TRUE(rw_bb26_decode_ipt_send_status_bl(0x20dafb30cuLL + slide, sendst_insns, &inst_pc));
		ASSERT_TRUE(inst_pc == 0x20da318ccuLL + slide);
		ASSERT_TRUE(rw_bb26_decode_ipt_instance_slot(inst_pc, inst_insns, &mgr_slot));
		ASSERT_TRUE(mgr_slot == 0x280f64a40uLL + slide);
		ASSERT_TRUE(rw_bb26_validate_ipt_slot_pair(mgr_slot, queue_slot));

		/* Reject tampering on ANY single word of all 4 prologues */
		for (size_t i = 0; i < RW_BB26_IPT_CALL_QUEUE_INSNS; i++) {
			uint32_t bad[RW_BB26_IPT_CALL_QUEUE_INSNS];
			memcpy(bad, callq_insns, sizeof(bad));
			bad[i] = 0xd503201fu;
			ASSERT_TRUE(!rw_bb26_decode_ipt_call_on_queue_bl(0x20da315e0uLL, bad, &getq_pc));
		}
		for (size_t i = 0; i < RW_BB26_IPT_GET_QUEUE_INSNS; i++) {
			uint32_t bad[RW_BB26_IPT_GET_QUEUE_INSNS];
			memcpy(bad, getq_insns, sizeof(bad));
			bad[i] = 0xd503201fu;
			ASSERT_TRUE(!rw_bb26_decode_ipt_get_queue_slot(0x20da31648uLL, bad, &queue_slot));
		}
		for (size_t i = 0; i < RW_BB26_IPT_SEND_STATUS_INSNS; i++) {
			uint32_t bad[RW_BB26_IPT_SEND_STATUS_INSNS];
			memcpy(bad, sendst_insns, sizeof(bad));
			bad[i] = 0xd503201fu;
			ASSERT_TRUE(!rw_bb26_decode_ipt_send_status_bl(0x20dafb30cuLL, bad, &inst_pc));
		}
		for (size_t i = 0; i < RW_BB26_IPT_INSTANCE_INSNS; i++) {
			uint32_t bad[RW_BB26_IPT_INSTANCE_INSNS];
			memcpy(bad, inst_insns, sizeof(bad));
			bad[i] = 0xd503201fu;
			ASSERT_TRUE(!rw_bb26_decode_ipt_instance_slot(0x20da318ccuLL, bad, &mgr_slot));
		}

		/* Reject bad alignment / zero PCs / bad slot pairs */
		ASSERT_TRUE(!rw_bb26_decode_ipt_call_on_queue_bl(0x20da315e1uLL, callq_insns, &getq_pc));
		ASSERT_TRUE(!rw_bb26_decode_ipt_get_queue_slot(0uLL, getq_insns, &queue_slot));
		ASSERT_TRUE(!rw_bb26_decode_ipt_send_status_bl(0x20dafb30duLL, sendst_insns, &inst_pc));
		ASSERT_TRUE(!rw_bb26_decode_ipt_instance_slot(0uLL, inst_insns, &mgr_slot));
		ASSERT_TRUE(!rw_bb26_validate_ipt_slot_pair(0x280f64a60uLL, 0x280f64a40uLL));
		ASSERT_TRUE(!rw_bb26_validate_ipt_slot_pair(0x280f64a40uLL, 0x280f64a40uLL));
		ASSERT_TRUE(!rw_bb26_validate_ipt_slot_pair(0x280f64a40uLL, 0x280f66000uLL));
		ASSERT_TRUE(!rw_bb26_validate_ipt_slot_pair(0x280f64a44uLL, 0x280f64a60uLL));
	}

	/* 11. Belt #2: RTPManager::m_controllers Baseband(2)->AP(1) RB-tree alias + refcount + fail-closed checks */
	{
		_Alignas(8) uint8_t ap_obj[0x48];
		_Alignas(8) uint8_t bb_obj[0x48];
		_Alignas(8) uint8_t unk_obj[0x48];
		memset(ap_obj, 0, sizeof(ap_obj));
		memset(bb_obj, 0, sizeof(bb_obj));
		memset(unk_obj, 0, sizeof(unk_obj));
		*(uint32_t *)(ap_obj + RW_BB26_CTRL_TYPE_OFF) = RW_BB26_RTP_TYPE_AP;
		*(uint32_t *)(bb_obj + RW_BB26_CTRL_TYPE_OFF) = RW_BB26_RTP_TYPE_BASEBAND;
		*(uint32_t *)(unk_obj + RW_BB26_CTRL_TYPE_OFF) = 99u;

		/* 11a. Normal 2-node tree (root=Baseband(2), left=AP(1) — matches RTPManager::initialize insertion order!) */
		rw_bb26_shared_cntrl_t ap_cntrl = { NULL, 0, 0 }; /* 0 == 1 strong owner */
		rw_bb26_shared_cntrl_t bb_cntrl = { NULL, 0, 0 };
		rw_bb26_ctrl_node_t n_ap;
		rw_bb26_ctrl_node_t n_bb;
		memset(&n_ap, 0, sizeof(n_ap));
		memset(&n_bb, 0, sizeof(n_bb));
		n_ap.key = RW_BB26_RTP_TYPE_AP;
		n_ap.ctrl_ptr = ap_obj;
		n_ap.ctrl_cntrl = &ap_cntrl;
		n_ap.parent = &n_bb;
		n_bb.key = RW_BB26_RTP_TYPE_BASEBAND;
		n_bb.ctrl_ptr = bb_obj;
		n_bb.ctrl_cntrl = &bb_cntrl;
		n_bb.left = &n_ap;
		n_bb.is_black = 1u;

		rw_bb26_ctrl_map_t map = { &n_ap, &n_bb, 2u };
		rw_bb26_alias_result_t res;
		g_mock_release_calls = 0;
		g_mock_released_ptr = NULL;

		ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&map, mock_release_shared, &res) == RW_BB26_ALIAS_APPLIED);
		ASSERT_TRUE(res.status == RW_BB26_ALIAS_APPLIED);
		ASSERT_TRUE(res.ap_ctrl == ap_obj);
		ASSERT_TRUE(res.prev_bb_ctrl == bb_obj);
		ASSERT_TRUE(res.released_prev == true);
		ASSERT_TRUE(n_bb.ctrl_ptr == ap_obj);
		ASSERT_TRUE(n_bb.ctrl_cntrl == &ap_cntrl);
		ASSERT_TRUE(ap_cntrl.shared_owners == 1);  /* 2 strong owners now */
		ASSERT_TRUE(bb_cntrl.shared_owners == -1); /* released once */
		ASSERT_TRUE(g_mock_release_calls == 1);
		ASSERT_TRUE(g_mock_released_ptr == &bb_cntrl);

		/* 11b. Idempotent re-invocation does not double-retain or double-release */
		ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&map, mock_release_shared, &res) == RW_BB26_ALIAS_ALREADY_DONE);
		ASSERT_TRUE(ap_cntrl.shared_owners == 1);
		ASSERT_TRUE(g_mock_release_calls == 1);

		/* 11c. 3-node tree (root=AP(1), left=0, right=Baseband(2)) with release_fn == NULL */
		rw_bb26_shared_cntrl_t ap2 = { NULL, 2, 0 };
		rw_bb26_shared_cntrl_t bb2 = { NULL, 0, 0 };
		rw_bb26_ctrl_node_t n0, n1, n2;
		memset(&n0, 0, sizeof(n0));
		memset(&n1, 0, sizeof(n1));
		memset(&n2, 0, sizeof(n2));
		n0.key = 0u;
		n1.key = RW_BB26_RTP_TYPE_AP;
		n1.left = &n0;
		n1.right = &n2;
		n1.ctrl_ptr = ap_obj;
		n1.ctrl_cntrl = &ap2;
		n2.key = RW_BB26_RTP_TYPE_BASEBAND;
		n2.ctrl_ptr = bb_obj;
		n2.ctrl_cntrl = &bb2;
		rw_bb26_ctrl_map_t map3 = { &n0, &n1, 3u };
		ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&map3, NULL, &res) == RW_BB26_ALIAS_APPLIED);
		ASSERT_TRUE(res.released_prev == false);
		ASSERT_TRUE(n2.ctrl_ptr == ap_obj && n2.ctrl_cntrl == &ap2);
		ASSERT_TRUE(ap2.shared_owners == 3);
		ASSERT_TRUE(bb2.shared_owners == 0);

		/* 11d. Fail-closed NOT_READY cases (NULL, empty, 1-node, missing key) */
		ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(NULL, mock_release_shared, &res) == RW_BB26_ALIAS_NOT_READY);
		rw_bb26_ctrl_map_t empty_map = { NULL, NULL, 0u };
		ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&empty_map, mock_release_shared, &res) == RW_BB26_ALIAS_NOT_READY);
		rw_bb26_ctrl_map_t one_map = { &n_ap, &n_ap, 1u };
		ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&one_map, mock_release_shared, &res) == RW_BB26_ALIAS_NOT_READY);
		n2.key = 3u; /* missing key 2 */
		ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&map3, mock_release_shared, &res) == RW_BB26_ALIAS_NOT_READY);

		/* 11e. Fail-closed INVALID_LAYOUT cases (oversized map, cyclic tree, wrong m_type, expired refcount) */
		rw_bb26_ctrl_map_t huge_map = { &n_ap, &n_bb, 99u };
		ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&huge_map, mock_release_shared, &res) == RW_BB26_ALIAS_INVALID_LAYOUT);

		rw_bb26_ctrl_node_t cyc_a, cyc_b;
		memset(&cyc_a, 0, sizeof(cyc_a));
		memset(&cyc_b, 0, sizeof(cyc_b));
		cyc_a.key = 0u;
		cyc_a.right = &cyc_b;
		cyc_b.key = 3u;
		cyc_b.left = &cyc_a;
		rw_bb26_ctrl_map_t cyc_map = { &cyc_a, &cyc_a, 2u };
		ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&cyc_map, mock_release_shared, &res) == RW_BB26_ALIAS_INVALID_LAYOUT);

		/* Wrong m_type on Baseband slot -> must refuse without mutating */
		rw_bb26_shared_cntrl_t ap3 = { NULL, 0, 0 };
		rw_bb26_shared_cntrl_t bb3 = { NULL, 0, 0 };
		n_ap.ctrl_ptr = ap_obj;
		n_ap.ctrl_cntrl = &ap3;
		n_bb.ctrl_ptr = unk_obj;
		n_bb.ctrl_cntrl = &bb3;
		ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&map, mock_release_shared, &res) == RW_BB26_ALIAS_INVALID_LAYOUT);
		ASSERT_TRUE(n_bb.ctrl_ptr == unk_obj && ap3.shared_owners == 0);

		/* Expired/corrupt shared_owners (< 0) -> must refuse without mutating */
		n_bb.ctrl_ptr = bb_obj;
		bb3.shared_owners = -1;
		ASSERT_TRUE(rw_bb26_alias_rtp_controllers_raw(&map, mock_release_shared, &res) == RW_BB26_ALIAS_INVALID_LAYOUT);
		ASSERT_TRUE(n_bb.ctrl_ptr == bb_obj && ap3.shared_owners == 0);
	}

	/* 12. Wave 6: SMS TransportFallback + framed u32 getPacketFilteringVersion + framed u8 DSDS Dual-SA */
	{
		/* 12a. Wave 6 policy defaults & env-only overrides (zero boot-arg footprint) */
		rw_bb26_policy_t w6pol;
		rw_bb26_resolve_policy("bb_sms_fallback=0 bb_pkt_filter=1 bb_dsds_dual_sa=1",
		    NULL, NULL, NULL, NULL, NULL, NULL, &w6pol);
		ASSERT_TRUE(w6pol.sms_fallback == true);
		ASSERT_TRUE(w6pol.disable_pkt_filter == true);
		ASSERT_TRUE(w6pol.disable_dsds_dual_sa == true);

		rw_bb26_resolve_wave6_env("invalid", "maybe", "2", &w6pol);
		ASSERT_TRUE(w6pol.sms_fallback == true);
		ASSERT_TRUE(w6pol.disable_pkt_filter == true);
		ASSERT_TRUE(w6pol.disable_dsds_dual_sa == true);

		rw_bb26_resolve_wave6_env("0", "1", "true", &w6pol);
		ASSERT_TRUE(w6pol.sms_fallback == false);
		ASSERT_TRUE(w6pol.disable_pkt_filter == false);
		ASSERT_TRUE(w6pol.disable_dsds_dual_sa == false);

		rw_bb26_resolve_wave6_env("true", "0", "false", &w6pol);
		ASSERT_TRUE(w6pol.sms_fallback == true);
		ASSERT_TRUE(w6pol.disable_pkt_filter == true);
		ASSERT_TRUE(w6pol.disable_dsds_dual_sa == true);

		/* 12b. Real 23G90 framed prologues: getPacketFilteringVersion (u32) & supportsSimultaneousNRStandaloneInDualSIMMode (u8) */
		rw_bb26_cap_scalar_cache_t sc;
		const uint32_t pkt_flt_insns[RW_BB26_CAP_FRAMED_INSNS] = {
			0xd503237fu, 0xa9be4ff4u, 0xa9017bfdu, 0x910043fdu,
			0xf00f94a8u, 0x91282108u, 0x38bfc108u, 0x360000c8u,
			0xf00f94a8u, 0xb9498900u, 0xa9417bfdu, 0xa8c24ff4u,
			0xd65f0fffu
		};
		ASSERT_TRUE(rw_bb26_decode_cap_framed_scalar_cache(0x1cde144e4uLL, pkt_flt_insns, &sc));
		ASSERT_TRUE(sc.guard_addr == 0x1ed0aba08uLL);
		ASSERT_TRUE(sc.value_addr == 0x1ed0ab988uLL);
		ASSERT_TRUE(sc.value_width == 4u);

		const uint32_t dual_sa_insns[RW_BB26_CAP_FRAMED_INSNS] = {
			0xd503237fu, 0xa9be4ff4u, 0xa9017bfdu, 0x910043fdu,
			0xf00f93c8u, 0x91158108u, 0x38bfc108u, 0x360000c8u,
			0xd00f93c8u, 0x397c7500u, 0xa9417bfdu, 0xa8c24ff4u,
			0xd65f0fffu
		};
		ASSERT_TRUE(rw_bb26_decode_cap_framed_scalar_cache(0x1cde305a4uLL, dual_sa_insns, &sc));
		ASSERT_TRUE(sc.guard_addr == 0x1ed0ab560uLL);
		ASSERT_TRUE(sc.value_addr == 0x1ed0aaf1duLL);
		ASSERT_TRUE(sc.value_width == 1u);
		/* ASLR slide invariance (+0x22000000) */
		ASSERT_TRUE(rw_bb26_decode_cap_framed_scalar_cache(0x1cde305a4uLL + 0x22000000uLL, dual_sa_insns, &sc));
		ASSERT_TRUE(sc.guard_addr == 0x1ed0ab560uLL + 0x22000000uLL);
		ASSERT_TRUE(sc.value_addr == 0x1ed0aaf1duLL + 0x22000000uLL);
		ASSERT_TRUE(sc.value_width == 1u);
		/* Reject tampering on ANY single word of framed u8 prologue */
		for (size_t i = 0; i < RW_BB26_CAP_FRAMED_INSNS; i++) {
			uint32_t bad[RW_BB26_CAP_FRAMED_INSNS];
			memcpy(bad, dual_sa_insns, sizeof(bad));
			bad[i] = 0xd503201fu;
			ASSERT_TRUE(!rw_bb26_decode_cap_framed_scalar_cache(0x1cde305a4uLL, bad, &sc));
		}
		/* Atomic 1-byte framed bool override semantics */
		uint8_t g1 = 0u;
		uint8_t v1 = 1u;
		ASSERT_TRUE(!rw_bb26_apply_cap_override_scalar(&g1, &v1, 1u, 0uLL));
		ASSERT_TRUE(v1 == 1u);
		g1 = 1u;
		ASSERT_TRUE(rw_bb26_apply_cap_override_scalar(&g1, &v1, 1u, 0uLL));
		ASSERT_TRUE(v1 == 0u);
		ASSERT_TRUE(rw_bb26_apply_cap_override_scalar(&g1, &v1, 1u, 7uLL));
		ASSERT_TRUE(v1 == 1u);

		/* 12c. SMS TransportFallback patching: Chinese carrier bundles vs non-SMS plists vs VerifyGuard */
		__atomic_store_n(&g_ap_media_active, 1, __ATOMIC_RELEASE);
		__atomic_store_n(&g_sms_fallback_active, 1, __ATOMIC_RELEASE);
		g_sms_fallback_patch_count = 0u;
		g_mock_cf_live_objs = 0;

		/* Unicom_cn: TransportFallback=False -> True, allowCSFBInVolteMode preserved */
		{
			CFMutableDictionaryRef root = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			CFMutableDictionaryRef ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			CFMutableDictionaryRef sms = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			CFDictionarySetValue(sms, CFSTR("TransportFallback"), kCFBooleanFalse);
			CFDictionarySetValue(sms, CFSTR("allowCSFBInVolteMode"), kCFBooleanTrue);
			CFDictionarySetValue(ims, CFSTR("SMS"), sms);
			CFRelease(sms);
			CFDictionarySetValue(root, CFSTR("IMSConfig"), ims);
			CFRelease(ims);

			CFDictionaryRef out = (CFDictionaryRef)rw_bb26_patch_ims_config_plist(root, "Unicom_cn");
			ASSERT_TRUE(out != NULL && g_sms_fallback_patch_count == 1u);
			CFDictionaryRef o_ims = (CFDictionaryRef)CFDictionaryGetValue(out, CFSTR("IMSConfig"));
			CFDictionaryRef o_sms = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("SMS"));
			ASSERT_TRUE(o_sms != NULL);
			ASSERT_TRUE(CFDictionaryGetValue(o_sms, CFSTR("TransportFallback")) == kCFBooleanTrue);
			ASSERT_TRUE(CFDictionaryGetValue(o_sms, CFSTR("allowCSFBInVolteMode")) == kCFBooleanTrue);
			CFRelease(out);
			ASSERT_TRUE(g_mock_cf_live_objs == 0);
		}

		/* CBN_cn: IMSConfig.SMS exists without TransportFallback -> added as True; Default without SMS -> SMS NOT created */
		{
			CFMutableDictionaryRef root = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			CFMutableDictionaryRef ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			CFMutableDictionaryRef sms = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			CFDictionarySetValue(sms, CFSTR("allowCSFBInVolteMode"), kCFBooleanFalse);
			CFDictionarySetValue(ims, CFSTR("SMS"), sms);
			CFRelease(sms);
			CFDictionarySetValue(root, CFSTR("IMSConfig"), ims);
			CFRelease(ims);

			CFDictionaryRef out = (CFDictionaryRef)rw_bb26_patch_ims_config_plist(root, "CBN_cn");
			ASSERT_TRUE(out != NULL && g_sms_fallback_patch_count == 2u);
			CFDictionaryRef o_ims = (CFDictionaryRef)CFDictionaryGetValue(out, CFSTR("IMSConfig"));
			CFDictionaryRef o_sms = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("SMS"));
			ASSERT_TRUE(CFDictionaryGetValue(o_sms, CFSTR("TransportFallback")) == kCFBooleanTrue);
			ASSERT_TRUE(CFDictionaryGetValue(o_sms, CFSTR("allowCSFBInVolteMode")) == kCFBooleanFalse);
			CFRelease(out);
			ASSERT_TRUE(g_mock_cf_live_objs == 0);
		}

		/* Non-SMS override plist (Default overrides): must NOT synthesize an SMS subdict */
		{
			CFMutableDictionaryRef root = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			CFMutableDictionaryRef ims = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			CFDictionarySetValue(root, CFSTR("IMSConfig"), ims);
			CFRelease(ims);

			CFDictionaryRef out = (CFDictionaryRef)rw_bb26_patch_ims_config_plist(root, "overrides_V53");
			ASSERT_TRUE(out != NULL && g_sms_fallback_patch_count == 2u);
			CFDictionaryRef o_ims = (CFDictionaryRef)CFDictionaryGetValue(out, CFSTR("IMSConfig"));
			ASSERT_TRUE(CFDictionaryGetValue(o_ims, CFSTR("SMS")) == NULL);
			CFRelease(out);
			ASSERT_TRUE(g_mock_cf_live_objs == 0);
		}

		/* SMS-only mode (ap_media=0, sms_fallback=1): patches SMS dict without touching Media/Internal, zero-copy on non-SMS */
		{
			__atomic_store_n(&g_ap_media_active, 0, __ATOMIC_RELEASE);
			CFMutableDictionaryRef no_sms = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			CFMutableDictionaryRef ims0 = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			CFDictionarySetValue(no_sms, CFSTR("IMSConfig"), ims0);
			CFRelease(ims0);
			ASSERT_TRUE(rw_bb26_patch_ims_config_plist(no_sms, "sms_only_skip") == no_sms);
			CFRelease(no_sms);

			CFMutableDictionaryRef ctcc = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			CFMutableDictionaryRef ims1 = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			CFMutableDictionaryRef sms1 = CFDictionaryCreateMutable(NULL, 0, NULL, NULL);
			CFDictionarySetValue(sms1, CFSTR("TransportFallback"), kCFBooleanFalse);
			CFDictionarySetValue(ims1, CFSTR("SMS"), sms1);
			CFRelease(sms1);
			CFDictionarySetValue(ctcc, CFSTR("IMSConfig"), ims1);
			CFRelease(ims1);

			/* VerifyCarrierBundleSignature guard also protects SMS-only mode */
			rw_bb26_verify_enter();
			ASSERT_TRUE(rw_bb26_patch_ims_config_plist(ctcc, "verify_ctcc") == ctcc);
			rw_bb26_verify_leave();

			CFDictionaryRef out = (CFDictionaryRef)rw_bb26_patch_ims_config_plist(ctcc, "CTCC_sms_only");
			ASSERT_TRUE(out != NULL && out != ctcc && g_sms_fallback_patch_count == 3u);
			CFDictionaryRef o_ims = (CFDictionaryRef)CFDictionaryGetValue(out, CFSTR("IMSConfig"));
			CFDictionaryRef o_sms = (CFDictionaryRef)CFDictionaryGetValue(o_ims, CFSTR("SMS"));
			ASSERT_TRUE(CFDictionaryGetValue(o_sms, CFSTR("TransportFallback")) == kCFBooleanTrue);
			ASSERT_TRUE(CFDictionaryGetValue(o_ims, CFSTR("Media")) == NULL);
			ASSERT_TRUE(CFDictionaryGetValue(o_ims, CFSTR("Internal")) == NULL);
			CFRelease(out);
			ASSERT_TRUE(g_mock_cf_live_objs == 0);
		}
	}

	/* 13. Wave 7: Multi-PDP / MMS slot alignment (supportedPDPContextCount 10 -> 4, env-only) */
	{
		/* 13a. Policy default=4, zero boot-arg footprint, fail-closed env parsing */
		rw_bb26_policy_t w7pol;
		rw_bb26_resolve_policy("bb_pdp_count=0 bb_pdp_count=8",
		    NULL, NULL, NULL, NULL, NULL, NULL, &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == RW_BB26_PDP_COUNT_DEFAULT);

		rw_bb26_resolve_wave7_env(NULL, &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 4u);
		rw_bb26_resolve_wave7_env("", &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 4u);
		rw_bb26_resolve_wave7_env("-1", &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 4u);
		rw_bb26_resolve_wave7_env("+4", &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 4u);
		rw_bb26_resolve_wave7_env("11", &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 4u);
		rw_bb26_resolve_wave7_env("4x", &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 4u);
		rw_bb26_resolve_wave7_env(" 4", &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 4u);
		rw_bb26_resolve_wave7_env("999999999999999999999", &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 4u);

		rw_bb26_resolve_wave7_env("0", &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 0u);
		rw_bb26_resolve_wave7_env("1", &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 1u);
		rw_bb26_resolve_wave7_env("6", &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 6u);
		rw_bb26_resolve_wave7_env("10", &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 10u);
		/* Invalid value after valid override keeps existing value (fail-closed) */
		rw_bb26_resolve_wave7_env("abc", &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 10u);
		rw_bb26_resolve_wave7_env("4", &w7pol);
		ASSERT_TRUE(w7pol.pdp_count == 4u);

		/* 13b. Exact 23G90 framed u64 prologue: capabilities::ct::supportedPDPContextCount() @ 0x1cde14468 */
		rw_bb26_cap_scalar_cache_t sc;
		const uint32_t pdp_cnt_insns[RW_BB26_CAP_FRAMED_INSNS] = {
			0xd503237fu, 0xa9be4ff4u, 0xa9017bfdu, 0x910043fdu,
			0xf00f94a8u, 0x910a2108u, 0x38bfc108u, 0x360000c8u,
			0xf00f94a8u, 0xf9414100u, 0xa9417bfdu, 0xa8c24ff4u,
			0xd65f0fffu
		};
		ASSERT_TRUE(rw_bb26_decode_cap_framed_scalar_cache(0x1cde14468uLL, pdp_cnt_insns, &sc));
		ASSERT_TRUE(sc.guard_addr == 0x1ed0ab288uLL);
		ASSERT_TRUE(sc.value_addr == 0x1ed0ab280uLL);
		ASSERT_TRUE(sc.value_width == 8u);
		/* ASLR slide invariance (+0x26000000) */
		ASSERT_TRUE(rw_bb26_decode_cap_framed_scalar_cache(0x1cde14468uLL + 0x26000000uLL, pdp_cnt_insns, &sc));
		ASSERT_TRUE(sc.guard_addr == 0x1ed0ab288uLL + 0x26000000uLL);
		ASSERT_TRUE(sc.value_addr == 0x1ed0ab280uLL + 0x26000000uLL);
		ASSERT_TRUE(sc.value_width == 8u);
		/* Reject tampering on ANY single instruction of the 13-word prologue */
		for (size_t i = 0; i < RW_BB26_CAP_FRAMED_INSNS; i++) {
			uint32_t bad[RW_BB26_CAP_FRAMED_INSNS];
			memcpy(bad, pdp_cnt_insns, sizeof(bad));
			bad[i] = 0xd503201fu;
			ASSERT_TRUE(!rw_bb26_decode_cap_framed_scalar_cache(0x1cde14468uLL, bad, &sc));
		}
		/* Atomic 64-bit override 10 -> 4 semantics */
		uint8_t g8 = 0u;
		uint64_t v8 = 10uLL;
		ASSERT_TRUE(!rw_bb26_apply_cap_override_scalar(&g8, &v8, 8u, 4uLL));
		ASSERT_TRUE(v8 == 10uLL);
		g8 = 1u;
		ASSERT_TRUE(rw_bb26_apply_cap_override_scalar(&g8, &v8, 8u, 4uLL));
		ASSERT_TRUE(v8 == 4uLL);
	}

	/* 14. Wave 8: Emergency E911 standard-QMI path (supportsEmergencyQMIExtensions 1 -> 0, env-only) */
	{
		/* 14a. Policy default=true, zero boot-arg footprint, fail-closed env parsing */
		rw_bb26_policy_t w8pol;
		rw_bb26_resolve_policy("bb_emerg_qmi_ext=1 bb_emerg_qmi_ext=0",
		    NULL, NULL, NULL, NULL, NULL, NULL, &w8pol);
		ASSERT_TRUE(w8pol.disable_emerg_qmi_ext == true);

		rw_bb26_resolve_wave8_env(NULL, &w8pol);
		ASSERT_TRUE(w8pol.disable_emerg_qmi_ext == true);
		rw_bb26_resolve_wave8_env("invalid", &w8pol);
		ASSERT_TRUE(w8pol.disable_emerg_qmi_ext == true);
		rw_bb26_resolve_wave8_env("1", &w8pol);
		ASSERT_TRUE(w8pol.disable_emerg_qmi_ext == false);
		rw_bb26_resolve_wave8_env("0", &w8pol);
		ASSERT_TRUE(w8pol.disable_emerg_qmi_ext == true);
		rw_bb26_resolve_wave8_env("true", &w8pol);
		ASSERT_TRUE(w8pol.disable_emerg_qmi_ext == false);
		rw_bb26_resolve_wave8_env("false", &w8pol);
		ASSERT_TRUE(w8pol.disable_emerg_qmi_ext == true);

		/* 14b. Exact 23G90 framed u8 prologue: capabilities::ct::supportsEmergencyQMIExtensions() @ 0x1cde2f738 */
		rw_bb26_cap_scalar_cache_t sc;
		const uint32_t emerg_ext_insns[RW_BB26_CAP_FRAMED_INSNS] = {
			0xd503237fu, 0xa9be4ff4u, 0xa9017bfdu, 0x910043fdu,
			0x900f93e8u, 0x91130108u, 0x38bfc108u, 0x360000c8u,
			0xf00f93c8u, 0x397c2900u, 0xa9417bfdu, 0xa8c24ff4u,
			0xd65f0fffu
		};
		ASSERT_TRUE(rw_bb26_decode_cap_framed_scalar_cache(0x1cde2f738uLL, emerg_ext_insns, &sc));
		ASSERT_TRUE(sc.guard_addr == 0x1ed0ab4c0uLL);
		ASSERT_TRUE(sc.value_addr == 0x1ed0aaf0auLL);
		ASSERT_TRUE(sc.value_width == 1u);
		/* ASLR slide invariance (+0x28000000) */
		ASSERT_TRUE(rw_bb26_decode_cap_framed_scalar_cache(0x1cde2f738uLL + 0x28000000uLL, emerg_ext_insns, &sc));
		ASSERT_TRUE(sc.guard_addr == 0x1ed0ab4c0uLL + 0x28000000uLL);
		ASSERT_TRUE(sc.value_addr == 0x1ed0aaf0auLL + 0x28000000uLL);
		ASSERT_TRUE(sc.value_width == 1u);
		/* Reject tampering on ANY single instruction of the 13-word prologue */
		for (size_t i = 0; i < RW_BB26_CAP_FRAMED_INSNS; i++) {
			uint32_t bad[RW_BB26_CAP_FRAMED_INSNS];
			memcpy(bad, emerg_ext_insns, sizeof(bad));
			bad[i] = 0xd503201fu;
			ASSERT_TRUE(!rw_bb26_decode_cap_framed_scalar_cache(0x1cde2f738uLL, bad, &sc));
		}
		/* Atomic 1-byte override 1 -> 0 semantics */
		uint8_t ge = 0u;
		uint8_t ve = 1u;
		ASSERT_TRUE(!rw_bb26_apply_cap_override_scalar(&ge, &ve, 1u, 0uLL));
		ASSERT_TRUE(ve == 1u);
		ge = 1u;
		ASSERT_TRUE(rw_bb26_apply_cap_override_scalar(&ge, &ve, 1u, 0uLL));
		ASSERT_TRUE(ve == 0u);
	}

	/* 15-18. Wave 10: 50,000-step deterministic ASan+LSan+UBSan Fuzz (decoders, plist+OOM, strings, RB-tree) */
	{
		uint64_t rng = 0x584E3738394A5731uLL;
		uint32_t total_fuzz_steps = 0u;
		if (fuzz_suite15_arm64_decoders(&rng, &total_fuzz_steps) != 0) {
			return 1;
		}
		if (fuzz_suite16_ims_plist_oom_verify(&rng, &total_fuzz_steps) != 0) {
			return 1;
		}
		if (fuzz_suite17_policy_env_ff_strings(&rng, &total_fuzz_steps) != 0) {
			return 1;
		}
		if (fuzz_suite18_rbtree_refcount(&rng, &total_fuzz_steps) != 0) {
			return 1;
		}
		ASSERT_TRUE(total_fuzz_steps == 100000u);
	}

	/* 19. Wave 20-21: Zero-allocation idempotency fast-path & bounded exponential-backoff IMSConfig log limiter */
	{
		/* 19a. Rate-limiter schedule exact verification (0 -> false, 1..4 -> true, first_sms -> true, pow2 <=1024 -> true) */
		ASSERT_TRUE(!rw_bb26_should_log_ims_patch(0u, false));
		ASSERT_TRUE(!rw_bb26_should_log_ims_patch(0u, true));
		ASSERT_TRUE(rw_bb26_should_log_ims_patch(1u, false));
		ASSERT_TRUE(rw_bb26_should_log_ims_patch(4u, false));
		ASSERT_TRUE(!rw_bb26_should_log_ims_patch(5u, false));
		ASSERT_TRUE(rw_bb26_should_log_ims_patch(5u, true)); /* first SMS patch always logged once */
		ASSERT_TRUE(!rw_bb26_should_log_ims_patch(6u, false));
		ASSERT_TRUE(rw_bb26_should_log_ims_patch(8u, false));
		ASSERT_TRUE(!rw_bb26_should_log_ims_patch(9u, false));
		ASSERT_TRUE(rw_bb26_should_log_ims_patch(256u, false));
		ASSERT_TRUE(!rw_bb26_should_log_ims_patch(474u, false));
		ASSERT_TRUE(rw_bb26_should_log_ims_patch(1024u, false));
		ASSERT_TRUE(!rw_bb26_should_log_ims_patch(2048u, false)); /* hard ceiling above 1024 */

		/* 19b. Real 8.2h CommCenter replay: 474 fresh IMSConfig patches produce <= 11 log lines (down from 474!) */
		rw_bb26_host_set_gates(1, 1);
		rw_bb26_host_set_oom_after(-1);
		rw_bb26_host_reset_counters();
		ASSERT_TRUE(rw_bb26_host_live_cf_objs() == 0);
		for (uint32_t k = 1u; k <= 474u; k++) {
			int with_sms = (k > 104u) ? 1 : 0; /* first sms_fb arrives at k=105 (>4) */
			CFDictionaryRef pl = rw_bb26_host_make_ims_plist(with_sms, 1);
			CFTypeRef out = rw_bb26_patch_ims_config_plist(pl, "CFPropertyListCreateWithData");
			ASSERT_TRUE(out != NULL && out != pl);
			/* Second pass on already-patched plist MUST be zero-allocation, zero-log, exact pointer identity even under OOM=0! */
			int live_before = rw_bb26_host_live_cf_objs();
			uint32_t logs_before = rw_bb26_host_get_log_count();
			rw_bb26_host_set_oom_after(0);
			CFTypeRef out2 = rw_bb26_patch_ims_config_plist(out, "CFPropertyListCreateWithData");
			rw_bb26_host_set_oom_after(-1);
			ASSERT_TRUE(out2 == out);
			ASSERT_TRUE(rw_bb26_host_live_cf_objs() == live_before);
			ASSERT_TRUE(rw_bb26_host_get_log_count() == logs_before);
			CFRelease(out2);
		}
		uint32_t w20_ims = 0u, w20_sms = 0u, w20_byp = 0u;
		rw_bb26_host_get_counters(&w20_ims, &w20_sms, &w20_byp);
		ASSERT_TRUE(w20_ims == 474u && w20_sms == 370u && w20_byp == 0u);
		ASSERT_TRUE(rw_bb26_host_get_idemp_count() == 474u);
		/* 1,2,3,4 + 8,16,32,64 + 105(first sms_fb=1) + 128,256 = exactly 11 log lines */
		ASSERT_TRUE(rw_bb26_host_get_log_count() == 11u);
		ASSERT_TRUE(rw_bb26_host_live_cf_objs() == 0);

		/* 19c. Partial idempotency + Wave 21 cumulative sms_fb on later AP-only milestones (zero regression to sms_fb=0!) */
		{
			rw_bb26_host_reset_counters();
			CFDictionaryRef pl = rw_bb26_host_make_ims_plist(1, 1);
			/* First patch AP-only */
			rw_bb26_host_set_gates(1, 0);
			CFTypeRef p1 = rw_bb26_patch_ims_config_plist(pl, "ap_only");
			ASSERT_TRUE(p1 != pl && rw_bb26_host_verify_patched(p1, 1, 0));
			/* Now enable SMS too: only SMS is mutated while AP keys stay intact */
			rw_bb26_host_set_gates(1, 1);
			CFTypeRef p2 = rw_bb26_patch_ims_config_plist(p1, "sms_delta");
			ASSERT_TRUE(p2 != p1 && rw_bb26_host_verify_patched(p2, 1, 1));
			/* Third pass: fully idempotent */
			CFTypeRef p3 = rw_bb26_patch_ims_config_plist(p2, "fully_done");
			ASSERT_TRUE(p3 == p2 && rw_bb26_host_get_idemp_count() == 1u);
			CFRelease(p3);
			/* Calls 3..8 are AP-only (no SMS subdict): count=5,6,7 silent, count=8 logs cumulative sms_fb=1 (NOT 0!) */
			for (uint32_t k = 3u; k <= 8u; k++) {
				CFDictionaryRef ap_pl = rw_bb26_host_make_ims_plist(0, 1);
				CFTypeRef ap_out = rw_bb26_patch_ims_config_plist(ap_pl, "ap_milestone");
				ASSERT_TRUE(ap_out != ap_pl);
				CFRelease(ap_out);
			}
			/* Logs emitted at count=1,2,3,4,8 (exact 5 lines; count=5,6,7 suppressed even though sms_total==1) */
			ASSERT_TRUE(rw_bb26_host_get_log_count() == 5u);
			ASSERT_TRUE(strstr(g_mock_last_log, "count=8 ap=1 sms_fb=1") != NULL);
			ASSERT_TRUE(rw_bb26_host_live_cf_objs() == 0);
		}
	}

	/* 20. Wave-102: SIM own-phone-number IMS trusted_number promotion & strict slot isolation */
	{
		char norm[RW_BB26_PHONE_MAX_LEN + 1u];
		ASSERT_TRUE(rw_bb26_phone_digit_count(NULL) == 0u);
		ASSERT_TRUE(rw_bb26_phone_digit_count("") == 0u);
		ASSERT_TRUE(rw_bb26_phone_digit_count("+86") == 2u);
		ASSERT_TRUE(rw_bb26_phone_digit_count("86") == 2u);
		ASSERT_TRUE(rw_bb26_phone_digit_count("+8613800138000") == 13u);

		ASSERT_TRUE(rw_bb26_phone_is_incomplete(NULL));
		ASSERT_TRUE(rw_bb26_phone_is_incomplete(""));
		ASSERT_TRUE(rw_bb26_phone_is_incomplete("+86"));
		ASSERT_TRUE(rw_bb26_phone_is_incomplete("86"));
		ASSERT_TRUE(rw_bb26_phone_is_incomplete("+1-234"));
		ASSERT_TRUE(!rw_bb26_phone_is_incomplete("123456"));
		ASSERT_TRUE(!rw_bb26_phone_is_incomplete("+8613800138000"));

		ASSERT_TRUE(rw_bb26_phone_normalize_trusted("tel:+8613800138000;phone-context=ims", norm, sizeof(norm)));
		ASSERT_TRUE(strcmp(norm, "+8613800138000") == 0);
		ASSERT_TRUE(rw_bb26_phone_normalize_trusted("sip:+86 139-0000-0001@ims.mnc001.mcc460.3gppnetwork.org", norm, sizeof(norm)));
		ASSERT_TRUE(strcmp(norm, "+8613900000001") == 0);
		ASSERT_TRUE(!rw_bb26_phone_normalize_trusted("+86", norm, sizeof(norm)));
		ASSERT_TRUE(!rw_bb26_phone_normalize_trusted("sip:user@ims.example", norm, sizeof(norm)));
		ASSERT_TRUE(!rw_bb26_phone_normalize_trusted("12+34567890", norm, sizeof(norm)));
		ASSERT_TRUE(!rw_bb26_phone_normalize_trusted(NULL, norm, sizeof(norm)));

		ASSERT_TRUE(rw_bb26_phone_should_promote("+86", "+8613800138000", norm, sizeof(norm)));
		ASSERT_TRUE(strcmp(norm, "+8613800138000") == 0);
		ASSERT_TRUE(rw_bb26_phone_should_promote("", "tel:+8613800138000", norm, sizeof(norm)));
		/* NEVER override a valid >= 6-digit SIM or user-edited number */
		ASSERT_TRUE(!rw_bb26_phone_should_promote("+8613000000000", "+8613800138000", norm, sizeof(norm)));

		/* REST xpc dict promotion + per-slot isolation (Slot 1 MUST NOT leak to Slot 2) */
		rw_bb26_host_reset_phone_cache();
		ASSERT_TRUE(!rw_bb26_get_ims_trusted_num(1, norm, sizeof(norm)));
		ASSERT_TRUE(!rw_bb26_get_ims_trusted_num(2, norm, sizeof(norm)));
		rw_bb26_note_sim_slot(1);
		void *d1 = rw_bb26_host_make_xpc_phone("+86", "+86", "+8613800138000");
		ASSERT_TRUE(d1 != NULL);
		rw_bb26_patch_rest_phone_number(d1, rw_bb26_take_sim_slot());
		ASSERT_TRUE(strcmp(rw_bb26_host_xpc_get_str(d1, "number"), "+8613800138000") == 0);
		ASSERT_TRUE(strcmp(rw_bb26_host_xpc_get_str(d1, "qualified_number"), "+8613800138000") == 0);
		ASSERT_TRUE(rw_bb26_get_ims_trusted_num(1, norm, sizeof(norm)) && strcmp(norm, "+8613800138000") == 0);
		ASSERT_TRUE(!rw_bb26_get_ims_trusted_num(2, norm, sizeof(norm)));
		/* Zero-PII log verification: actual phone digits MUST NOT appear in log buffer */
		ASSERT_TRUE(strstr(g_mock_last_log, "13800138000") == NULL);
		ASSERT_TRUE(strstr(g_mock_last_log, "slot=1 orig_dig=2 trusted_dig=13 promoted=1") != NULL);
		rw_bb26_host_xpc_release(d1);

		/* Valid SIM number on Slot 2 stays untouched while Slot 2 cache updates independently */
		rw_bb26_note_sim_slot(2);
		void *d2 = rw_bb26_host_make_xpc_phone("+8613999999999", "+8613999999999", "+8613777777777");
		ASSERT_TRUE(d2 != NULL);
		rw_bb26_patch_rest_phone_number(d2, rw_bb26_take_sim_slot());
		ASSERT_TRUE(strcmp(rw_bb26_host_xpc_get_str(d2, "number"), "+8613999999999") == 0);
		ASSERT_TRUE(rw_bb26_get_ims_trusted_num(2, norm, sizeof(norm)) && strcmp(norm, "+8613777777777") == 0);
		ASSERT_TRUE(rw_bb26_get_ims_trusted_num(1, norm, sizeof(norm)) && strcmp(norm, "+8613800138000") == 0);
		rw_bb26_host_xpc_release(d2);
		ASSERT_TRUE(rw_bb26_host_live_xpc_objs() == 0);
	}

	printf("[PASS] inject_bb26 host unit tests (all 19 suites, 100000 fuzz steps, D4-1 IMSConfig+OOM+VerifyGuard+NoEsim+NoSkywalk+shouldUseAPMediaStack+ForceAPMedia+Wave6-21+W102Phone, ASan+LSan+UBSan clean)\n");
	return 0;
}

#ifndef RW_BB26_HOST_LIB
int
main(void)
{
	return rw_bb26_host_run_all_c_suites();
}
#endif

#endif /* RW_BB26_HOST_TEST */
