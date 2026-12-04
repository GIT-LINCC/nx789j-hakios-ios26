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

#include <CoreFoundation/CoreFoundation.h>
#include <stdint.h>

extern "C" {
CFTypeRef rw_bb26_patch_ims_config_plist(CFTypeRef plist, const char *src);
void rw_bb26_verify_enter(void);
void rw_bb26_verify_leave(void);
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

extern rw_cf_shared_dict orig_dictAfterMergingPlistsAtPath(const void *path, const void *files)
    __asm__("__Z28dictAfterMergingPlistsAtPathRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEERKNS_6vectorIS5_NS3_IS5_EEEE");

extern bool orig_VerifyCarrierBundleSignature(const void *path, uint64_t sig_type, uint64_t key_type)
    __asm__("__Z28VerifyCarrierBundleSignatureRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE15CBSignatureType16SignatureKeyType");

extern bool orig_VerifyCarrierBundleSignatureForType(const void *path, uint64_t sig_type)
    __asm__("__Z35VerifyCarrierBundleSignatureForTypeRKNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE15CBSignatureType");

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
