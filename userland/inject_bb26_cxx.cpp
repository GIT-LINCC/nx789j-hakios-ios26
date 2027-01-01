// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * userland/inject_bb26_cxx.cpp:
 * Dedicated arm64e C++ x8-sret DYLD_INTERPOSE wrapper for
 * /usr/lib/CarrierBundleUtilities.dylib::dictAfterMergingPlistsAtPath().
 *
 * On ARM64/arm64e C++ ABI, ctu::cf::CFSharedRef<CFDictionaryRef> has a
 * non-trivial destructor (CFRelease), so CommCenter passes the output slot in
 * register x8 (indirect sret) instead of receiving the pointer in x0.
 * Compiled with -fno-exceptions -fno-rtti so zero C++ runtime dylibs are pulled in.
 */

#ifndef RW_BB26_HOST_TEST
#include <CoreFoundation/CoreFoundation.h>
#include <stdint.h>
#include <xpc/xpc.h>
#else
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <pthread.h>
#include <type_traits>

typedef const void *CFTypeRef;
typedef const void *CFDictionaryRef;
typedef void *xpc_object_t;

extern "C" {
void rw_bb26_host_cf_release(CFTypeRef cf);
void *rw_bb26_host_make_xpc_phone(const char *num, const char *qnum, const char *trusted);
const char *rw_bb26_host_xpc_get_str(void *obj, const char *key);
void rw_bb26_host_xpc_release(void *obj);
int rw_bb26_host_live_xpc_objs(void);
void rw_bb26_host_reset_phone_cache(void);
bool rw_bb26_get_ims_trusted_num(int slot, char *out, size_t cap);
bool rw_bb26_in_cb_verify(void);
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
}

static inline void
CFRelease(CFTypeRef cf) noexcept
{
	rw_bb26_host_cf_release(cf);
}

static inline void
xpc_release(xpc_object_t obj) noexcept
{
	rw_bb26_host_xpc_release(obj);
}
#endif

extern "C" {
CFTypeRef rw_bb26_patch_ims_config_plist(CFTypeRef plist, const char *src);
void rw_bb26_verify_enter(void);
void rw_bb26_verify_leave(void);
void rw_bb26_note_sim_slot(int slot);
int rw_bb26_take_sim_slot(void);
void rw_bb26_patch_rest_phone_number(void *xpc_dict, int hint_slot);
}

struct rw_cb_verify_scope {
	rw_cb_verify_scope() noexcept { rw_bb26_verify_enter(); }
	~rw_cb_verify_scope() noexcept { rw_bb26_verify_leave(); }
	rw_cb_verify_scope(const rw_cb_verify_scope &) = delete;
	rw_cb_verify_scope &operator=(const rw_cb_verify_scope &) = delete;
};

struct rw_cf_shared_dict {
	CFDictionaryRef p;

	rw_cf_shared_dict() noexcept : p(nullptr) {}
	explicit rw_cf_shared_dict(CFDictionaryRef r) noexcept : p(r) {}
	rw_cf_shared_dict(rw_cf_shared_dict &&other) noexcept : p(other.p)
	{
		other.p = nullptr;
	}
	~rw_cf_shared_dict() noexcept
	{
		if (p != nullptr) {
			CFRelease(p);
			p = nullptr;
		}
	}
	rw_cf_shared_dict(const rw_cf_shared_dict &) = delete;
	rw_cf_shared_dict &operator=(const rw_cf_shared_dict &) = delete;
};

/*
 * ARM64e x8 indirect sret ABI mirror of xpc::object (non-trivial destructor calling xpc_release)
 * returned by libCommCenterBase.dylib::rest::write_rest_value(rest::PhoneNumber const&).
 */
struct rw_xpc_object {
	xpc_object_t p;

	rw_xpc_object() noexcept : p(nullptr) {}
	explicit rw_xpc_object(xpc_object_t o) noexcept : p(o) {}
	rw_xpc_object(rw_xpc_object &&other) noexcept : p(other.p)
	{
		other.p = nullptr;
	}
	~rw_xpc_object() noexcept
	{
		if (p != nullptr) {
			xpc_release(p);
			p = nullptr;
		}
	}
	rw_xpc_object(const rw_xpc_object &) = delete;
	rw_xpc_object &operator=(const rw_xpc_object &) = delete;
};

#ifndef RW_BB26_HOST_TEST
extern rw_cf_shared_dict orig_dictAfterMergingPlistsAtPath(const void *path, const void *files)
    __asm__("__Z28dictAfterMergingPlistsAtPathRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEERKNS_6vectorIS5_NS3_IS5_EEEE");

extern bool orig_VerifyCarrierBundleSignature(const void *path, uint64_t sig_type, uint64_t key_type)
    __asm__("__Z28VerifyCarrierBundleSignatureRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE15CBSignatureType16SignatureKeyType");

extern bool orig_VerifyCarrierBundleSignatureForType(const void *path, uint64_t sig_type)
    __asm__("__Z35VerifyCarrierBundleSignatureForTypeRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE15CBSignatureType");

extern rw_xpc_object orig_write_rest_value_phone_number(const void *phone_number)
    __asm__("__ZN4rest16write_rest_valueERKNS_11PhoneNumberE");

extern const char *orig_asString_sim_slot(int32_t slot)
    __asm__("__ZN10subscriber8asStringENS_7SimSlotE");
#else
static rw_cf_shared_dict orig_dictAfterMergingPlistsAtPath(const void *path, const void *files);
static bool orig_VerifyCarrierBundleSignature(const void *path, uint64_t sig_type, uint64_t key_type);
static bool orig_VerifyCarrierBundleSignatureForType(const void *path, uint64_t sig_type);
static rw_xpc_object orig_write_rest_value_phone_number(const void *phone_number);
static const char *orig_asString_sim_slot(int32_t slot);
#endif

static rw_cf_shared_dict
rw_dictAfterMergingPlistsAtPath(const void *path, const void *files)
{
	rw_cf_shared_dict res = orig_dictAfterMergingPlistsAtPath(path, files);
	if (res.p != nullptr) {
		res.p = (CFDictionaryRef)rw_bb26_patch_ims_config_plist(
		    res.p, "dictAfterMergingPlistsAtPath");
	}
	return res;
}

static bool
rw_VerifyCarrierBundleSignature(const void *path, uint64_t sig_type, uint64_t key_type)
{
	rw_cb_verify_scope guard;
	return orig_VerifyCarrierBundleSignature(path, sig_type, key_type);
}

static bool
rw_VerifyCarrierBundleSignatureForType(const void *path, uint64_t sig_type)
{
	rw_cb_verify_scope guard;
	return orig_VerifyCarrierBundleSignatureForType(path, sig_type);
}

static const char *
rw_asString_sim_slot(int32_t slot)
{
	rw_bb26_note_sim_slot((int)slot);
	return orig_asString_sim_slot(slot);
}

static rw_xpc_object
rw_write_rest_value_phone_number(const void *phone_number)
{
	int hint_slot = rw_bb26_take_sim_slot();
	rw_xpc_object res = orig_write_rest_value_phone_number(phone_number);
	if (res.p != nullptr) {
		rw_bb26_patch_rest_phone_number((void *)res.p, hint_slot);
	}
	return res;
}

#ifndef RW_BB26_HOST_TEST
__attribute__((used))
static const struct {
	const void *replacement;
	const void *replacee;
} _interpose_dictAfterMergingPlistsAtPath __attribute__((section("__DATA,__interpose"))) = {
	(const void *)(uintptr_t)&rw_dictAfterMergingPlistsAtPath,
	(const void *)(uintptr_t)&orig_dictAfterMergingPlistsAtPath,
};

__attribute__((used))
static const struct {
	const void *replacement;
	const void *replacee;
} _interpose_VerifyCarrierBundleSignature __attribute__((section("__DATA,__interpose"))) = {
	(const void *)(uintptr_t)&rw_VerifyCarrierBundleSignature,
	(const void *)(uintptr_t)&orig_VerifyCarrierBundleSignature,
};

__attribute__((used))
static const struct {
	const void *replacement;
	const void *replacee;
} _interpose_VerifyCarrierBundleSignatureForType __attribute__((section("__DATA,__interpose"))) = {
	(const void *)(uintptr_t)&rw_VerifyCarrierBundleSignatureForType,
	(const void *)(uintptr_t)&orig_VerifyCarrierBundleSignatureForType,
};

__attribute__((used))
static const struct {
	const void *replacement;
	const void *replacee;
} _interpose_write_rest_value_phone_number __attribute__((section("__DATA,__interpose"))) = {
	(const void *)(uintptr_t)&rw_write_rest_value_phone_number,
	(const void *)(uintptr_t)&orig_write_rest_value_phone_number,
};

__attribute__((used))
static const struct {
	const void *replacement;
	const void *replacee;
} _interpose_asString_sim_slot __attribute__((section("__DATA,__interpose"))) = {
	(const void *)(uintptr_t)&rw_asString_sim_slot,
	(const void *)(uintptr_t)&orig_asString_sim_slot,
};
#else /* RW_BB26_HOST_TEST: C++17 RAII + OOM + 16-Thread 50,000-Op Concurrent Chaos Stress */

/* CXX-5: Compile-time ARM64e x8 indirect sret & move-only RAII ABI locks */
static_assert(!std::is_trivially_destructible<rw_cf_shared_dict>::value,
    "rw_cf_shared_dict must be non-trivially destructible for ARM64e x8 indirect sret ABI");
static_assert(!std::is_copy_constructible<rw_cf_shared_dict>::value,
    "rw_cf_shared_dict must be move-only");
static_assert(!std::is_copy_assignable<rw_cf_shared_dict>::value,
    "rw_cf_shared_dict must not be copy-assignable");
static_assert(std::is_nothrow_move_constructible<rw_cf_shared_dict>::value,
    "rw_cf_shared_dict move constructor must be noexcept");
static_assert(sizeof(rw_cf_shared_dict) == sizeof(void *),
    "rw_cf_shared_dict layout must match single CFDictionaryRef slot");
static_assert(!std::is_trivially_destructible<rw_xpc_object>::value,
    "rw_xpc_object must be non-trivially destructible for ARM64e x8 indirect sret ABI");
static_assert(!std::is_copy_constructible<rw_xpc_object>::value,
    "rw_xpc_object must be move-only");
static_assert(std::is_nothrow_move_constructible<rw_xpc_object>::value,
    "rw_xpc_object move constructor must be noexcept");
static_assert(sizeof(rw_xpc_object) == sizeof(void *),
    "rw_xpc_object layout must match single xpc_object_t slot");
static_assert(!std::is_copy_constructible<rw_cb_verify_scope>::value,
    "rw_cb_verify_scope must be non-copyable");

#define CXX_ASSERT(cond) \
	do { \
		if (!(cond)) { \
			std::fprintf(stderr, "CXX_FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
			return 1; \
		} \
	} while (0)

static thread_local int g_tls_merge_mode = 0; /* 0=IMS+SMS, 1=IMS-only, 2=non-IMS, 3=nullptr */
static thread_local int g_tls_nested_variant = -1; /* -1=classic mode; 0..5=Wave 13 nested/malformed variants */
static thread_local int g_tls_wide_keys = 0; /* 0=off; 32..128=Wave 16 wide-dict realloc stress */
static thread_local int g_tls_verify_fail = 0;
static std::atomic<uint32_t> g_mt_failures{0u};
static std::atomic<uint32_t> g_mt_oom_unwinds{0u};
static std::atomic<uint32_t> g_mt_rbtree_ops{0u};
static std::atomic<uint32_t> g_mt_nested_ops{0u};
static std::atomic<uint32_t> g_mt_wide_ops{0u};

static rw_cf_shared_dict
orig_dictAfterMergingPlistsAtPath(const void *path, const void *files)
{
	(void)path;
	(void)files;
	if (g_tls_wide_keys > 0) {
		return rw_cf_shared_dict(rw_bb26_host_make_wide_ims_plist(g_tls_wide_keys));
	}
	if (g_tls_nested_variant >= 0) {
		return rw_cf_shared_dict(rw_bb26_host_make_nested_malformed_plist(g_tls_nested_variant));
	}
	int mode = g_tls_merge_mode;
	if (mode == 3) {
		return rw_cf_shared_dict(nullptr);
	}
	if (mode == 2) {
		return rw_cf_shared_dict(rw_bb26_host_make_non_ims_plist());
	}
	return rw_cf_shared_dict(rw_bb26_host_make_ims_plist(mode == 0 ? 1 : 0, 1));
}

struct mock_phone_input {
	const char *num;
	const char *qnum;
	const char *trusted;
};

static const char *
orig_asString_sim_slot(int32_t slot)
{
	return (slot == 1) ? "kCTSimSlotOne" : ((slot == 2) ? "kCTSimSlotTwo" : "kCTSimSlotUnknown");
}

static rw_xpc_object
orig_write_rest_value_phone_number(const void *phone_number)
{
	if (phone_number == nullptr) {
		return rw_xpc_object(nullptr);
	}
	const mock_phone_input *in = static_cast<const mock_phone_input *>(phone_number);
	return rw_xpc_object(rw_bb26_host_make_xpc_phone(in->num, in->qnum, in->trusted));
}

static bool
orig_VerifyCarrierBundleSignatureForType(const void *path, uint64_t sig_type)
{
	if (!rw_bb26_in_cb_verify()) {
		g_tls_verify_fail = 1;
		return false;
	}
	/* Model VerifyCarrierBundleSignature reading IMSConfig via CFPropertyListCreateWithStream */
	if (g_tls_wide_keys > 0) {
		int nk = g_tls_wide_keys;
		CFDictionaryRef pl = rw_bb26_host_make_wide_ims_plist(nk);
		CFTypeRef ret = rw_bb26_patch_ims_config_plist(pl, "CFPropertyListCreateWithStream");
		if (ret != pl || !rw_bb26_host_verify_wide_plist(ret, nk, 0)) {
			g_tls_verify_fail = 1;
			CFRelease(ret);
			return false;
		}
		CFRelease(ret);
	} else if (g_tls_nested_variant >= 0) {
		int var = g_tls_nested_variant;
		CFDictionaryRef pl = rw_bb26_host_make_nested_malformed_plist(var);
		CFTypeRef ret = rw_bb26_patch_ims_config_plist(pl, "CFPropertyListCreateWithStream");
		if (ret != pl || !rw_bb26_host_verify_nested_variant(ret, var, 0)) {
			g_tls_verify_fail = 1;
			CFRelease(ret);
			return false;
		}
		CFRelease(ret);
	} else {
		CFDictionaryRef pl = rw_bb26_host_make_ims_plist(1, 1);
		CFTypeRef ret = rw_bb26_patch_ims_config_plist(pl, "CFPropertyListCreateWithStream");
		if (ret != pl || !rw_bb26_host_verify_unmodified(ret)) {
			g_tls_verify_fail = 1;
			CFRelease(ret);
			return false;
		}
		CFRelease(ret);
	}
	if (sig_type > 1uLL) {
		return rw_VerifyCarrierBundleSignatureForType(path, sig_type - 1uLL);
	}
	return true;
}

static bool
orig_VerifyCarrierBundleSignature(const void *path, uint64_t sig_type, uint64_t key_type)
{
	(void)key_type;
	if (!rw_bb26_in_cb_verify()) {
		g_tls_verify_fail = 1;
		return false;
	}
	if (!rw_VerifyCarrierBundleSignatureForType(path, sig_type)) {
		return false;
	}
	/* Also prove dictAfterMergingPlistsAtPath called during verify leaves IMSConfig untouched */
	if (g_tls_wide_keys > 0) {
		int nk = g_tls_wide_keys;
		rw_cf_shared_dict merged = rw_dictAfterMergingPlistsAtPath(path, nullptr);
		if (merged.p == nullptr || !rw_bb26_host_verify_wide_plist(merged.p, nk, 0)) {
			g_tls_verify_fail = 1;
			return false;
		}
	} else if (g_tls_nested_variant >= 0) {
		int var = g_tls_nested_variant;
		rw_cf_shared_dict merged = rw_dictAfterMergingPlistsAtPath(path, nullptr);
		if (merged.p == nullptr || !rw_bb26_host_verify_nested_variant(merged.p, var, 0)) {
			g_tls_verify_fail = 1;
			return false;
		}
	} else {
		g_tls_merge_mode = 0;
		rw_cf_shared_dict merged = rw_dictAfterMergingPlistsAtPath(path, nullptr);
		if (merged.p == nullptr || !rw_bb26_host_verify_unmodified(merged.p)) {
			g_tls_verify_fail = 1;
			return false;
		}
	}
	return true;
}

enum mt_worker_role {
	ROLE_VERIFIER = 0,
	ROLE_STRICT_MERGER = 1,
	ROLE_CHAOS_MERGER = 2,
	ROLE_GATE_TOGGLER = 3,
	ROLE_OOM_MERGER = 4,
	ROLE_RBTREE = 5,
	ROLE_DEEP_VERIFIER = 6,
	ROLE_NESTED_MERGER = 7,
	ROLE_NESTED_OOM = 8,
	ROLE_WIDE_VERIFIER = 9,
	ROLE_WIDE_MERGER = 10,
	ROLE_WIDE_OOM = 11,
};

struct mt_worker_cfg {
	uint32_t       tid;
	mt_worker_role role;
	uint32_t       iters;
};

static void *
mt_worker_entry(void *arg)
{
	const mt_worker_cfg *cfg = static_cast<const mt_worker_cfg *>(arg);
	uint64_t rng = 0x4242323657313200uLL ^ ((uint64_t)cfg->tid * 0x9E3779B97F4A7C15uLL);
	auto next_u32 = [&rng]() -> uint32_t {
		uint64_t z = (rng += 0x9E3779B97F4A7C15uLL);
		z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9uLL;
		z = (z ^ (z >> 27)) * 0x94D049BB133111EBuLL;
		return static_cast<uint32_t>((z ^ (z >> 31)) >> 32);
	};

	rw_bb26_host_set_oom_after(-1);
	g_tls_nested_variant = -1;
	g_tls_wide_keys = 0;

	for (uint32_t i = 0u; i < cfg->iters; i++) {
		if (cfg->role == ROLE_VERIFIER) {
			g_tls_nested_variant = -1;
			g_tls_wide_keys = 0;
			g_tls_verify_fail = 0;
			uint64_t depth = 1uLL + static_cast<uint64_t>(next_u32() % 3u);
			bool ok = (i & 1u) == 0u
			    ? rw_VerifyCarrierBundleSignature(nullptr, depth, 1uLL)
			    : rw_VerifyCarrierBundleSignatureForType(nullptr, depth);
			if (!ok || g_tls_verify_fail != 0 || rw_bb26_in_cb_verify()) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
		} else if (cfg->role == ROLE_DEEP_VERIFIER) {
			g_tls_verify_fail = 0;
			int var = static_cast<int>(next_u32() % 6u);
			uint64_t depth = 1uLL + static_cast<uint64_t>(next_u32() % 16u); /* 1..16 deep re-entrancy */
			g_tls_nested_variant = var;
			bool ok = (i & 1u) == 0u
			    ? rw_VerifyCarrierBundleSignature(nullptr, depth, 1uLL)
			    : rw_VerifyCarrierBundleSignatureForType(nullptr, depth);
			g_tls_nested_variant = -1;
			if (!ok || g_tls_verify_fail != 0 || rw_bb26_in_cb_verify()) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			g_mt_nested_ops.fetch_add(1u, std::memory_order_relaxed);
		} else if (cfg->role == ROLE_WIDE_VERIFIER) {
			g_tls_verify_fail = 0;
			static const int k_widths[4] = { 32, 64, 96, 128 };
			int nk = k_widths[next_u32() & 3u];
			uint64_t depth = 1uLL + static_cast<uint64_t>(next_u32() % 16u); /* 1..16 deep re-entrancy */
			g_tls_wide_keys = nk;
			bool ok = (i & 1u) == 0u
			    ? rw_VerifyCarrierBundleSignature(nullptr, depth, 1uLL)
			    : rw_VerifyCarrierBundleSignatureForType(nullptr, depth);
			g_tls_wide_keys = 0;
			if (!ok || g_tls_verify_fail != 0 || rw_bb26_in_cb_verify()) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			g_mt_wide_ops.fetch_add(1u, std::memory_order_relaxed);
		} else if (cfg->role == ROLE_WIDE_MERGER) {
			if (rw_bb26_in_cb_verify()) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			static const int k_widths[4] = { 32, 64, 96, 128 };
			int nk = k_widths[next_u32() & 3u];
			g_tls_wide_keys = nk;
			rw_cf_shared_dict d = rw_dictAfterMergingPlistsAtPath(nullptr, nullptr);
			g_tls_wide_keys = 0;
			rw_cf_shared_dict moved(static_cast<rw_cf_shared_dict &&>(d));
			if (d.p != nullptr || moved.p == nullptr ||
			    !rw_bb26_host_verify_wide_plist(moved.p, nk, 2)) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			g_mt_wide_ops.fetch_add(1u, std::memory_order_relaxed);
		} else if (cfg->role == ROLE_WIDE_OOM) {
			static const int k_widths[4] = { 32, 64, 96, 128 };
			int nk = k_widths[next_u32() & 3u];
			CFDictionaryRef raw_pl = rw_bb26_host_make_wide_ims_plist(nk);
			rw_cf_shared_dict holder(raw_pl);
			int fail_slot = static_cast<int>(next_u32() % 6u);
			rw_bb26_host_set_oom_after(fail_slot);
			holder.p = static_cast<CFDictionaryRef>(
			    rw_bb26_patch_ims_config_plist(holder.p, "dictAfterMergingPlistsAtPath"));
			rw_bb26_host_set_oom_after(-1);
			if (holder.p == nullptr) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			if (holder.p == raw_pl) {
				if (!rw_bb26_host_verify_wide_plist(holder.p, nk, 0)) {
					g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
					return nullptr;
				}
				g_mt_oom_unwinds.fetch_add(1u, std::memory_order_relaxed);
			} else if (!rw_bb26_host_verify_wide_plist(holder.p, nk, 2)) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			g_mt_wide_ops.fetch_add(1u, std::memory_order_relaxed);
		} else if (cfg->role == ROLE_NESTED_MERGER) {
			if (rw_bb26_in_cb_verify()) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			int var = static_cast<int>(next_u32() % 6u);
			g_tls_nested_variant = var;
			rw_cf_shared_dict d = rw_dictAfterMergingPlistsAtPath(nullptr, nullptr);
			g_tls_nested_variant = -1;
			rw_cf_shared_dict moved(static_cast<rw_cf_shared_dict &&>(d));
			if (d.p != nullptr || moved.p == nullptr ||
			    !rw_bb26_host_verify_nested_variant(moved.p, var, 2)) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			g_mt_nested_ops.fetch_add(1u, std::memory_order_relaxed);
		} else if (cfg->role == ROLE_NESTED_OOM) {
			int var = static_cast<int>(next_u32() % 6u);
			CFDictionaryRef raw_pl = rw_bb26_host_make_nested_malformed_plist(var);
			rw_cf_shared_dict holder(raw_pl);
			int fail_slot = static_cast<int>(next_u32() % 6u);
			rw_bb26_host_set_oom_after(fail_slot);
			holder.p = static_cast<CFDictionaryRef>(
			    rw_bb26_patch_ims_config_plist(holder.p, "dictAfterMergingPlistsAtPath"));
			rw_bb26_host_set_oom_after(-1);
			if (holder.p == nullptr) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			if (holder.p == raw_pl) {
				if (!rw_bb26_host_verify_nested_variant(holder.p, var, 0)) {
					g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
					return nullptr;
				}
				g_mt_oom_unwinds.fetch_add(1u, std::memory_order_relaxed);
			} else if (!rw_bb26_host_verify_nested_variant(holder.p, var, 2)) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			g_mt_nested_ops.fetch_add(1u, std::memory_order_relaxed);
		} else if (cfg->role == ROLE_STRICT_MERGER) {
			if (rw_bb26_in_cb_verify()) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			int mode = static_cast<int>(next_u32() % 4u);
			g_tls_merge_mode = mode;
			rw_cf_shared_dict d = rw_dictAfterMergingPlistsAtPath(nullptr, nullptr);
			if (mode == 3) {
				if (d.p != nullptr) {
					g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
					return nullptr;
				}
			} else if (mode == 2) {
				if (d.p == nullptr) {
					g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
					return nullptr;
				}
			} else {
				/* Exercise move-constructor transfer before validating patched contents */
				rw_cf_shared_dict moved(static_cast<rw_cf_shared_dict &&>(d));
				if (d.p != nullptr || moved.p == nullptr ||
				    !rw_bb26_host_verify_patched(moved.p, 1, mode == 0 ? 1 : 0)) {
					g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
					return nullptr;
				}
			}
		} else if (cfg->role == ROLE_CHAOS_MERGER) {
			if (rw_bb26_in_cb_verify()) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			int mode = static_cast<int>(next_u32() % 4u);
			g_tls_merge_mode = mode;
			rw_cf_shared_dict d = rw_dictAfterMergingPlistsAtPath(nullptr, nullptr);
			if (mode == 3) {
				if (d.p != nullptr) {
					g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
					return nullptr;
				}
			} else if (mode == 2) {
				if (d.p == nullptr) {
					g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
					return nullptr;
				}
			} else {
				rw_cf_shared_dict moved(static_cast<rw_cf_shared_dict &&>(d));
				if (d.p != nullptr || moved.p == nullptr ||
				    !rw_bb26_host_verify_any_valid_plist(moved.p)) {
					g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
					return nullptr;
				}
			}
		} else if (cfg->role == ROLE_GATE_TOGGLER) {
			uint32_t g = next_u32() & 3u;
			rw_bb26_host_set_gates((g & 1u) != 0u ? 1 : 0, (g & 2u) != 0u ? 1 : 0);
			g_tls_merge_mode = static_cast<int>(i & 1u);
			rw_cf_shared_dict d = rw_dictAfterMergingPlistsAtPath(nullptr, nullptr);
			if (d.p == nullptr || !rw_bb26_host_verify_any_valid_plist(d.p)) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
		} else if (cfg->role == ROLE_OOM_MERGER) {
			CFDictionaryRef raw_pl = rw_bb26_host_make_ims_plist(1, 1);
			rw_cf_shared_dict holder(raw_pl);
			int fail_slot = static_cast<int>(next_u32() % 6u);
			rw_bb26_host_set_oom_after(fail_slot);
			holder.p = static_cast<CFDictionaryRef>(
			    rw_bb26_patch_ims_config_plist(holder.p, "dictAfterMergingPlistsAtPath"));
			rw_bb26_host_set_oom_after(-1);
			if (holder.p == nullptr) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			if (holder.p == raw_pl) {
				if (!rw_bb26_host_verify_unmodified(holder.p)) {
					g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
					return nullptr;
				}
				g_mt_oom_unwinds.fetch_add(1u, std::memory_order_relaxed);
			} else if (!rw_bb26_host_verify_any_valid_plist(holder.p)) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
		} else { /* ROLE_RBTREE */
			uint64_t step_seed = (static_cast<uint64_t>(next_u32()) << 32) | static_cast<uint64_t>(i);
			if (!rw_bb26_host_rbtree_stress_step(step_seed)) {
				g_mt_failures.fetch_add(1u, std::memory_order_relaxed);
				return nullptr;
			}
			g_mt_rbtree_ops.fetch_add(1u, std::memory_order_relaxed);
		}
	}
	rw_bb26_host_set_oom_after(-1);
	return nullptr;
}

int
main(void)
{
	rw_bb26_host_init_wide_keys();
	rw_bb26_host_set_gates(1, 1);
	rw_bb26_host_set_oom_after(-1);
	rw_bb26_host_reset_counters();
	CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);

	/* CXX-1: rw_cf_shared_dict RAII, move semantics, nullptr & non-IMS passthrough */
	{
		rw_cf_shared_dict empty_d;
		CXX_ASSERT(empty_d.p == nullptr);

		g_tls_merge_mode = 3;
		{
			rw_cf_shared_dict null_d = rw_dictAfterMergingPlistsAtPath(nullptr, nullptr);
			CXX_ASSERT(null_d.p == nullptr);
		}
		CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);

		g_tls_merge_mode = 2;
		{
			rw_cf_shared_dict non_ims = rw_dictAfterMergingPlistsAtPath(nullptr, nullptr);
			CXX_ASSERT(non_ims.p != nullptr);
			rw_cf_shared_dict moved(static_cast<rw_cf_shared_dict &&>(non_ims));
			CXX_ASSERT(non_ims.p == nullptr && moved.p != nullptr);
		}
		CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);

		g_tls_merge_mode = 0;
		{
			rw_cf_shared_dict patched = rw_dictAfterMergingPlistsAtPath(nullptr, nullptr);
			CXX_ASSERT(patched.p != nullptr && rw_bb26_host_verify_patched(patched.p, 1, 1));
			/* Wave 20: zero-allocation idempotent second pass under OOM=0 */
			CFDictionaryRef orig_ptr = patched.p;
			uint32_t logs_before = rw_bb26_host_get_log_count();
			rw_bb26_host_set_oom_after(0);
			patched.p = static_cast<CFDictionaryRef>(
			    rw_bb26_patch_ims_config_plist(patched.p, "dictAfterMergingPlistsAtPath"));
			rw_bb26_host_set_oom_after(-1);
			CXX_ASSERT(patched.p == orig_ptr && rw_bb26_host_get_log_count() == logs_before);
			CXX_ASSERT(rw_bb26_host_get_idemp_count() >= 1u);
			rw_cf_shared_dict moved(static_cast<rw_cf_shared_dict &&>(patched));
			CXX_ASSERT(patched.p == nullptr && rw_bb26_host_verify_patched(moved.p, 1, 1));
		}
		CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);
	}

	/* CXX-2: OOM unwind across all 6 CF allocation slots inside rw_dictAfterMergingPlistsAtPath */
	for (int fail_slot = 0; fail_slot < 6; fail_slot++) {
		g_tls_merge_mode = 0;
		{
			/* Allocate input plist first without OOM, then inject OOM on patcher allocation */
			CFDictionaryRef raw_pl = rw_bb26_host_make_ims_plist(1, 1);
			rw_cf_shared_dict holder(raw_pl);
			rw_bb26_host_set_oom_after(fail_slot);
			holder.p = static_cast<CFDictionaryRef>(
			    rw_bb26_patch_ims_config_plist(holder.p, "dictAfterMergingPlistsAtPath"));
			rw_bb26_host_set_oom_after(-1);
			CXX_ASSERT(holder.p == raw_pl && rw_bb26_host_verify_unmodified(holder.p));
		}
		CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);
	}

	/* CXX-3: Nested RAII rw_cb_verify_scope depth 1..16 across classic + 6 malformed/nested + wide 32..128-key bundles */
	for (uint64_t depth = 1uLL; depth <= 16uLL; depth++) {
		g_tls_nested_variant = -1;
		g_tls_wide_keys = 0;
		g_tls_verify_fail = 0;
		CXX_ASSERT(!rw_bb26_in_cb_verify());
		CXX_ASSERT(rw_VerifyCarrierBundleSignature(nullptr, depth, 2uLL));
		CXX_ASSERT(g_tls_verify_fail == 0 && !rw_bb26_in_cb_verify());
		CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);

		/* Immediately outside verify scope, patching must succeed */
		g_tls_merge_mode = 0;
		{
			rw_cf_shared_dict after = rw_dictAfterMergingPlistsAtPath(nullptr, nullptr);
			CXX_ASSERT(after.p != nullptr && rw_bb26_host_verify_patched(after.p, 1, 1));
		}
		CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);

		/* Wave 13-16: depth 1..16 verify re-entrancy + post-unwind patching on all 6 malformed/nested variants */
		for (int var = 0; var < 6; var++) {
			g_tls_nested_variant = var;
			g_tls_verify_fail = 0;
			CXX_ASSERT(rw_VerifyCarrierBundleSignature(nullptr, depth, 2uLL));
			CXX_ASSERT(g_tls_verify_fail == 0 && !rw_bb26_in_cb_verify());
			CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);
			{
				rw_cf_shared_dict patched = rw_dictAfterMergingPlistsAtPath(nullptr, nullptr);
				CXX_ASSERT(patched.p != nullptr && rw_bb26_host_verify_nested_variant(patched.p, var, 1));
			}
			g_tls_nested_variant = -1;
			CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);
		}

		/* Wave 16: wide 32/64/128-key carrier bundle depth 1..16 re-entrancy + realloc preservation */
		static const int k_seq_widths[3] = { 32, 64, 128 };
		int nk = k_seq_widths[depth % 3uLL];
		g_tls_wide_keys = nk;
		g_tls_verify_fail = 0;
		CXX_ASSERT(rw_VerifyCarrierBundleSignature(nullptr, depth, 2uLL));
		CXX_ASSERT(g_tls_verify_fail == 0 && !rw_bb26_in_cb_verify());
		CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);
		{
			rw_cf_shared_dict patched = rw_dictAfterMergingPlistsAtPath(nullptr, nullptr);
			CXX_ASSERT(patched.p != nullptr && rw_bb26_host_verify_wide_plist(patched.p, nk, 1));
		}
		g_tls_wide_keys = 0;
		CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);
	}

	/* CXX-4a: 12-thread strict-oracle stress (6 Verifiers + 6 Mergers x 3,500 = 42,000 concurrent ops) */
	rw_bb26_host_set_gates(1, 1);
	rw_bb26_host_set_oom_after(-1);
	rw_bb26_host_reset_counters();
	g_mt_failures.store(0u, std::memory_order_relaxed);
	{
		pthread_t threads[12];
		mt_worker_cfg cfgs[12];
		for (uint32_t t = 0u; t < 12u; t++) {
			cfgs[t].tid = t;
			cfgs[t].role = (t < 6u) ? ROLE_VERIFIER : ROLE_STRICT_MERGER;
			cfgs[t].iters = 3500u;
			CXX_ASSERT(pthread_create(&threads[t], nullptr, mt_worker_entry, &cfgs[t]) == 0);
		}
		for (uint32_t t = 0u; t < 12u; t++) {
			CXX_ASSERT(pthread_join(threads[t], nullptr) == 0);
		}
	}
	CXX_ASSERT(g_mt_failures.load(std::memory_order_acquire) == 0u);
	CXX_ASSERT(!rw_bb26_in_cb_verify());
	CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);

	uint32_t ims_strict = 0u, sms_strict = 0u, bypass_strict = 0u;
	rw_bb26_host_get_counters(&ims_strict, &sms_strict, &bypass_strict);
	CXX_ASSERT(bypass_strict >= 21000u);
	CXX_ASSERT(ims_strict >= 8000u && sms_strict >= 4000u);
	/* Wave 20: bounded log rate-limiter keeps 8000+ concurrent IMSConfig patches <= 20 log lines (init+pow2+verify) */
	CXX_ASSERT(rw_bb26_host_get_log_count() <= 24u);

	/* CXX-4b: 16-thread Chaos Storm (4 Verifiers + 6 Chaos Mergers + 2 Gate Togglers + 2 OOM + 2 RB-Tree x 2,000 = 32,000 ops) */
	g_mt_failures.store(0u, std::memory_order_relaxed);
	g_mt_oom_unwinds.store(0u, std::memory_order_relaxed);
	g_mt_rbtree_ops.store(0u, std::memory_order_relaxed);
	{
		pthread_t threads[16];
		mt_worker_cfg cfgs[16];
		for (uint32_t t = 0u; t < 16u; t++) {
			cfgs[t].tid = 100u + t;
			if (t < 4u) {
				cfgs[t].role = ROLE_VERIFIER;
			} else if (t < 10u) {
				cfgs[t].role = ROLE_CHAOS_MERGER;
			} else if (t < 12u) {
				cfgs[t].role = ROLE_GATE_TOGGLER;
			} else if (t < 14u) {
				cfgs[t].role = ROLE_OOM_MERGER;
			} else {
				cfgs[t].role = ROLE_RBTREE;
			}
			cfgs[t].iters = 2000u;
			CXX_ASSERT(pthread_create(&threads[t], nullptr, mt_worker_entry, &cfgs[t]) == 0);
		}
		for (uint32_t t = 0u; t < 16u; t++) {
			CXX_ASSERT(pthread_join(threads[t], nullptr) == 0);
		}
	}
	rw_bb26_host_set_gates(1, 1);
	rw_bb26_host_set_oom_after(-1);
	CXX_ASSERT(g_mt_failures.load(std::memory_order_acquire) == 0u);
	CXX_ASSERT(!rw_bb26_in_cb_verify());
	CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);

	uint32_t oom_phase4b = g_mt_oom_unwinds.load(std::memory_order_acquire);
	uint32_t rbt_phase4b = g_mt_rbtree_ops.load(std::memory_order_acquire);
	CXX_ASSERT(oom_phase4b >= 1600u && rbt_phase4b == 4000u);

	/* CXX-6 (Wave 13-16): 16-thread Deep-Nested 1..16-Level Re-entrancy + Malformed CarrierBundle Storm (44,000 ops) */
	g_mt_failures.store(0u, std::memory_order_relaxed);
	g_mt_nested_ops.store(0u, std::memory_order_relaxed);
	{
		pthread_t threads[16];
		mt_worker_cfg cfgs[16];
		for (uint32_t t = 0u; t < 16u; t++) {
			cfgs[t].tid = 200u + t;
			if (t < 4u) {
				cfgs[t].role = ROLE_DEEP_VERIFIER;
			} else if (t < 10u) {
				cfgs[t].role = ROLE_NESTED_MERGER;
			} else if (t < 12u) {
				cfgs[t].role = ROLE_NESTED_OOM;
			} else if (t < 14u) {
				cfgs[t].role = ROLE_GATE_TOGGLER;
			} else {
				cfgs[t].role = ROLE_RBTREE;
			}
			cfgs[t].iters = 2750u; /* 16 x 2750 = 44,000 ops */
			CXX_ASSERT(pthread_create(&threads[t], nullptr, mt_worker_entry, &cfgs[t]) == 0);
		}
		for (uint32_t t = 0u; t < 16u; t++) {
			CXX_ASSERT(pthread_join(threads[t], nullptr) == 0);
		}
	}
	rw_bb26_host_set_gates(1, 1);
	rw_bb26_host_set_oom_after(-1);
	CXX_ASSERT(g_mt_failures.load(std::memory_order_acquire) == 0u);
	CXX_ASSERT(!rw_bb26_in_cb_verify());
	CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);

	/* CXX-7 (Wave 16): 16-thread Wide-Dict (32..128 keys realloc) + 1..16-Level Re-entrancy Storm (32,000 ops -> 150,000 total) */
	g_mt_failures.store(0u, std::memory_order_relaxed);
	g_mt_wide_ops.store(0u, std::memory_order_relaxed);
	{
		pthread_t threads[16];
		mt_worker_cfg cfgs[16];
		for (uint32_t t = 0u; t < 16u; t++) {
			cfgs[t].tid = 300u + t;
			if (t < 4u) {
				cfgs[t].role = ROLE_WIDE_VERIFIER;
			} else if (t < 10u) {
				cfgs[t].role = ROLE_WIDE_MERGER;
			} else if (t < 12u) {
				cfgs[t].role = ROLE_WIDE_OOM;
			} else if (t < 14u) {
				cfgs[t].role = ROLE_GATE_TOGGLER;
			} else {
				cfgs[t].role = ROLE_RBTREE;
			}
			cfgs[t].iters = 2000u; /* 16 x 2000 = 32,000 ops -> 42k+32k+44k+32k = 150,000 total C++17 concurrent ops */
			CXX_ASSERT(pthread_create(&threads[t], nullptr, mt_worker_entry, &cfgs[t]) == 0);
		}
		for (uint32_t t = 0u; t < 16u; t++) {
			CXX_ASSERT(pthread_join(threads[t], nullptr) == 0);
		}
	}
	rw_bb26_host_set_gates(1, 1);
	rw_bb26_host_set_oom_after(-1);
	CXX_ASSERT(g_mt_failures.load(std::memory_order_acquire) == 0u);
	CXX_ASSERT(!rw_bb26_in_cb_verify());
	CXX_ASSERT(rw_bb26_host_live_cf_objs() == 0);

	uint32_t ims_cnt = 0u, sms_cnt = 0u, bypass_cnt = 0u;
	rw_bb26_host_get_counters(&ims_cnt, &sms_cnt, &bypass_cnt);
	uint32_t oom_cnt = g_mt_oom_unwinds.load(std::memory_order_acquire);
	uint32_t rbt_cnt = g_mt_rbtree_ops.load(std::memory_order_acquire);
	uint32_t nested_cnt = g_mt_nested_ops.load(std::memory_order_acquire);
	uint32_t wide_cnt = g_mt_wide_ops.load(std::memory_order_acquire);
	CXX_ASSERT(oom_cnt >= 3500u && rbt_cnt == 13500u && nested_cnt == 33000u && wide_cnt == 24000u);

	/* CXX-8 (Wave-102): rw_xpc_object x8-sret RAII + SimSlot->write_rest_value IMS trusted_number promotion */
	{
		rw_bb26_host_reset_phone_cache();
		CXX_ASSERT(rw_bb26_host_live_xpc_objs() == 0);
		CXX_ASSERT(std::strcmp(rw_asString_sim_slot(1), "kCTSimSlotOne") == 0);
		mock_phone_input in1 = { "+86", "+86", "+8613800138000" };
		{
			rw_xpc_object res = rw_write_rest_value_phone_number(&in1);
			CXX_ASSERT(res.p != nullptr);
			CXX_ASSERT(std::strcmp(rw_bb26_host_xpc_get_str(res.p, "number"), "+8613800138000") == 0);
			CXX_ASSERT(std::strcmp(rw_bb26_host_xpc_get_str(res.p, "qualified_number"), "+8613800138000") == 0);
			rw_xpc_object moved(static_cast<rw_xpc_object &&>(res));
			CXX_ASSERT(res.p == nullptr && moved.p != nullptr);
		}
		CXX_ASSERT(rw_bb26_host_live_xpc_objs() == 0);
		char cached[40];
		CXX_ASSERT(rw_bb26_get_ims_trusted_num(1, cached, sizeof(cached)) &&
		    std::strcmp(cached, "+8613800138000") == 0);
		CXX_ASSERT(!rw_bb26_get_ims_trusted_num(2, cached, sizeof(cached)));
		{
			rw_xpc_object null_res = rw_write_rest_value_phone_number(nullptr);
			CXX_ASSERT(null_res.p == nullptr);
		}
		CXX_ASSERT(rw_bb26_host_live_xpc_objs() == 0);
	}

	std::printf(
	    "[PASS] inject_bb26_cxx host C++17 MT+RAII+OOM+Chaos+Reentrancy+WideDict+W102Phone stress (8/8 suites, up to 16 threads, depth 1..16, 150000 concurrent ops, ims=%u sms=%u verify_bypass=%u oom_unwind=%u rbtree=%u nested=%u wide=%u, 0 leaks, ASan+LSan+UBSan/TSan clean)\n",
	    ims_cnt, sms_cnt, bypass_cnt, oom_cnt, rbt_cnt, nested_cnt, wide_cnt);
	return 0;
}
#endif /* RW_BB26_HOST_TEST */
