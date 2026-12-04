/*
 * libredwood26_fp.dylib -- FileProviderDaemon HFSX /private/var eligibility & Home-role shim for NX789J iOS 26 (23G90).
 *
 * Root cause (verified from 23G90 FileProviderDaemon.framework DSC ARM64e disassembly):
 *   -[FPDVolume initWithStatFS:knownRole:volumeManager:] calls FPIsVolumeEligible (0x1acb4a70c),
 *   which checks strcmp("apfs", st->f_fstypename) == 0. On NX789J where /private/var is native
 *   HFSX+Journal (f_fstypename="hfs"), FPDVolume rejects the volume as non-apfs (error -2013),
 *   leaving all 5 FileProvider domains (incl. LocalStorageFileProvider / Files.app / DocumentPicker)
 *   permanently disabled.
 *
 * Strictly process-gated via getprogname() to "fileproviderd" only:
 *   1. Swizzles -[FPDVolume initWithStatFS:knownRole:volumeManager:]: when statfs is ("hfs",
 *      "/private/var" or "/var"), passes a stack copy with f_fstypename="apfs" to original IMP.
 *   2. Swizzles +[FPDVolume volumeRoleForStatFS:]: when statfs is ("hfs", "/private/var" or "/var"),
 *      returns 1u (Home volume role), else forwards to original IMP.
 *
 * Zero private framework hard links (links only libobjc + libSystem), zero hardcoded slide offsets,
 * pure C, dual-compiled for arm64e iOS 26 and host ASan+UBSan unit tests (-DRW_FP26_HOST_TEST).
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ---- Pure host-testable logic helpers (shared by production dylib & ASan+UBSan host tests) ---- */

static inline bool
rw_fp_is_target_prog(const char *progname)
{
	return progname != NULL && strcmp(progname, "fileproviderd") == 0;
}

static inline bool
rw_fp_is_hfs_private_var(const char *fstype, const char *mnton)
{
	if (fstype == NULL || mnton == NULL) {
		return false;
	}
	if (strcmp(fstype, "hfs") != 0) {
		return false;
	}
	return strcmp(mnton, "/private/var") == 0 || strcmp(mnton, "/var") == 0;
}

static inline void
rw_fp_spoof_statfs_apfs(char *dst_fstype, size_t dst_cap)
{
	if (dst_fstype == NULL || dst_cap < 5u) {
		return;
	}
	memcpy(dst_fstype, "apfs", 5u);
}

static inline unsigned int
rw_fp_select_volume_role(const char *fstype, const char *mnton, unsigned int fallback_role)
{
	if (rw_fp_is_hfs_private_var(fstype, mnton)) {
		return 1u; /* Home volume role */
	}
	return fallback_role;
}

#ifndef RW_FP26_HOST_TEST

#include <objc/runtime.h>
#include <stdlib.h>
#include <sys/mount.h>

_Static_assert(sizeof(struct statfs) == 2168u, "iOS arm64e struct statfs ABI must be 2168 bytes");

typedef id (*rw_fp_init_statfs_fn)(id self, SEL _cmd, const struct statfs *st,
    unsigned int known_role, id volume_manager);
typedef unsigned int (*rw_fp_vol_role_fn)(Class self, SEL _cmd, const struct statfs *st);

static rw_fp_init_statfs_fn g_orig_init_with_statfs;
static rw_fp_vol_role_fn g_orig_volume_role_for_statfs;

static id
rw_fp_hook_init_with_statfs(id self, SEL _cmd, const struct statfs *st,
    unsigned int known_role, id volume_manager)
{
	rw_fp_init_statfs_fn orig = __atomic_load_n(&g_orig_init_with_statfs, __ATOMIC_ACQUIRE);

	if (orig == NULL) {
		return nil;
	}
	if (st != NULL && rw_fp_is_hfs_private_var(st->f_fstypename, st->f_mntonname)) {
		struct statfs fake = *st;
		rw_fp_spoof_statfs_apfs(fake.f_fstypename, sizeof(fake.f_fstypename));
		return orig(self, _cmd, &fake, known_role, volume_manager);
	}
	return orig(self, _cmd, st, known_role, volume_manager);
}

static unsigned int
rw_fp_hook_volume_role_for_statfs(Class self, SEL _cmd, const struct statfs *st)
{
	rw_fp_vol_role_fn orig = __atomic_load_n(&g_orig_volume_role_for_statfs, __ATOMIC_ACQUIRE);

	if (st != NULL && rw_fp_is_hfs_private_var(st->f_fstypename, st->f_mntonname)) {
		return 1u;
	}
	if (orig == NULL) {
		return 0u;
	}
	return orig(self, _cmd, st);
}

__attribute__((constructor))
static void
rw_fp26_init(void)
{
	Class cls;
	Method m_init;
	Method m_role;

	if (!rw_fp_is_target_prog(getprogname())) {
		return;
	}
	cls = objc_getClass("FPDVolume");
	if (cls == Nil) {
		return;
	}
	m_init = class_getInstanceMethod(cls, sel_registerName("initWithStatFS:knownRole:volumeManager:"));
	if (m_init != NULL) {
		IMP prev = method_getImplementation(m_init);
		__atomic_store_n(&g_orig_init_with_statfs, (rw_fp_init_statfs_fn)prev, __ATOMIC_RELEASE);
		(void)method_setImplementation(m_init, (IMP)rw_fp_hook_init_with_statfs);
	}
	m_role = class_getClassMethod(cls, sel_registerName("volumeRoleForStatFS:"));
	if (m_role != NULL) {
		IMP prev = method_getImplementation(m_role);
		__atomic_store_n(&g_orig_volume_role_for_statfs, (rw_fp_vol_role_fn)prev, __ATOMIC_RELEASE);
		(void)method_setImplementation(m_role, (IMP)rw_fp_hook_volume_role_for_statfs);
	}
}

#endif /* !RW_FP26_HOST_TEST */
