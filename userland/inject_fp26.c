/*
 * libredwood26_fp.dylib -- FileProviderDaemon HFSX /private/var shim & RunningBoard kernel-persona
 * fallback shim for NX789J iOS 26 (23G90).
 *
 * Strictly process-gated via getprogname():
 *   1. "fileproviderd":
 *      - Swizzles -[FPDVolume initWithStatFS:knownRole:volumeManager:]: when statfs is ("hfs",
 *        "/private/var" or "/var"), passes a stack copy with f_fstypename="apfs" to original IMP.
 *      - Swizzles +[FPDVolume volumeRoleForStatFS:]: when statfs is ("hfs", "/private/var" or
 *        "/var"), returns 1u (Home volume role), else forwards to original IMP.
 *   2. "runningboardd":
 *      - Swizzles -[RBPersonaManager personaForIdentity:context:personaUID:personaUniqueString:]:
 *        calls original IMP first; if NO (because _personasSupported == 0), queries real XNU
 *        kernel personas via libSystem kpersona_find() for [identity personaString] /
 *        [context managedPersona]. Only exact kernel-backed personas (rc==1 && cnt==1 && uid!=-1)
 *        succeed, leaving legacy spoofed UUIDs (11111111-...) returning NO untouched.
 *
 * Zero private framework hard links (otool -L links only libobjc + libSystem; RunningBoard is
 * resolved dynamically via dlopen(RTLD_LAZY) only when RBPersonaManager is not yet loaded).
 * Zero hardcoded slide offsets, pure C, dual-compiled for arm64e iOS 26 and host ASan+UBSan
 * unit tests (-DRW_FP26_HOST_TEST).
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ---- Pure host-testable logic helpers (shared by production dylib & ASan+UBSan host tests) ---- */

typedef int (*rw_fp_kpersona_find_fn)(const char *name, uint32_t uid,
    uint32_t *id_out, size_t *idlen);

static inline bool
rw_fp_is_target_prog(const char *progname)
{
	return progname != NULL && strcmp(progname, "fileproviderd") == 0;
}

static inline bool
rw_fp_is_rb_prog(const char *progname)
{
	return progname != NULL && strcmp(progname, "runningboardd") == 0;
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

static inline bool
rw_fp_lookup_kernel_persona(const char *utf8, uint32_t *out_uid,
    rw_fp_kpersona_find_fn lookup_fn)
{
	uint32_t uid = (uint32_t)-1;
	size_t cnt = 1u;
	int rc;

	if (utf8 == NULL || utf8[0] == '\0' || lookup_fn == NULL) {
		return false;
	}
	rc = lookup_fn(utf8, (uint32_t)-1, &uid, &cnt);
	if (rc != 1 || cnt != 1u || uid == (uint32_t)-1) {
		return false;
	}
	if (out_uid != NULL) {
		*out_uid = uid;
	}
	return true;
}

#ifndef RW_FP26_HOST_TEST

#include <dlfcn.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/types.h>

_Static_assert(sizeof(struct statfs) == 2168u, "iOS arm64e struct statfs ABI must be 2168 bytes");
_Static_assert(sizeof(uid_t) == sizeof(uint32_t), "iOS arm64e uid_t must be 32-bit");

extern int kpersona_find(const char *name, uid_t uid, uid_t *id, size_t *idlen);
extern id objc_retainAutorelease(id obj);

/* ---- Role 1: fileproviderd (FPDVolume HFSX /private/var eligibility & Home role) ---- */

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

static void
rw_fp_install_fileproviderd_hooks(void)
{
	Class cls;
	Method m_init;
	Method m_role;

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

/* ---- Role 2: runningboardd (RBPersonaManager real kernel-persona fallback) ---- */

typedef BOOL (*rw_fp_rb_persona_fn)(id self, SEL _cmd, id identity, id context,
    uint32_t *out_uid, id *out_uniq);

static rw_fp_rb_persona_fn g_orig_rb_persona;

static int
rw_fp_prod_kpersona_find(const char *name, uint32_t uid, uint32_t *id_out, size_t *idlen)
{
	uid_t tmp_id = (uid_t)-1;
	int rc = kpersona_find(name, (uid_t)uid, &tmp_id, idlen);

	if (id_out != NULL) {
		*id_out = (uint32_t)tmp_id;
	}
	return rc;
}

static bool
rw_fp_responds(id obj, SEL sel)
{
	if (obj == nil || sel == NULL) {
		return false;
	}
	return ((BOOL (*)(id, SEL, SEL))objc_msgSend)(obj, sel_registerName("respondsToSelector:"), sel) != NO;
}

static BOOL
rw_fp_hook_rb_persona(id self, SEL _cmd, id identity, id context,
    uint32_t *out_uid, id *out_uniq)
{
	rw_fp_rb_persona_fn orig = __atomic_load_n(&g_orig_rb_persona, __ATOMIC_ACQUIRE);
	SEL sel_persona_str;
	SEL sel_managed_persona;
	SEL sel_utf8;
	id cands[2];

	if (orig != NULL && orig(self, _cmd, identity, context, out_uid, out_uniq) != NO) {
		return YES;
	}

	sel_persona_str = sel_registerName("personaString");
	sel_managed_persona = sel_registerName("managedPersona");
	sel_utf8 = sel_registerName("UTF8String");
	cands[0] = nil;
	cands[1] = nil;

	if (identity != nil && rw_fp_responds(identity, sel_persona_str)) {
		cands[0] = ((id (*)(id, SEL))objc_msgSend)(identity, sel_persona_str);
	}
	if (context != nil && rw_fp_responds(context, sel_managed_persona)) {
		cands[1] = ((id (*)(id, SEL))objc_msgSend)(context, sel_managed_persona);
	}

	for (size_t i = 0u; i < 2u; i++) {
		id cand = cands[i];
		const char *utf8;
		uint32_t found_uid = (uint32_t)-1;

		if (cand == nil || !rw_fp_responds(cand, sel_utf8)) {
			continue;
		}
		utf8 = ((const char *(*)(id, SEL))objc_msgSend)(cand, sel_utf8);
		if (rw_fp_lookup_kernel_persona(utf8, &found_uid, rw_fp_prod_kpersona_find)) {
			if (out_uid != NULL) {
				*out_uid = found_uid;
			}
			if (out_uniq != NULL) {
				*out_uniq = objc_retainAutorelease(cand);
			}
			return YES;
		}
	}

	return NO;
}

static void
rw_fp_install_runningboardd_hooks(void)
{
	Class cls;
	Method m_persona;

	cls = objc_getClass("RBPersonaManager");
	if (cls == Nil) {
		(void)dlopen("/System/Library/PrivateFrameworks/RunningBoard.framework/RunningBoard", RTLD_LAZY);
		cls = objc_getClass("RBPersonaManager");
	}
	if (cls == Nil) {
		return;
	}
	m_persona = class_getInstanceMethod(cls,
	    sel_registerName("personaForIdentity:context:personaUID:personaUniqueString:"));
	if (m_persona != NULL) {
		IMP prev = method_getImplementation(m_persona);
		__atomic_store_n(&g_orig_rb_persona, (rw_fp_rb_persona_fn)prev, __ATOMIC_RELEASE);
		(void)method_setImplementation(m_persona, (IMP)rw_fp_hook_rb_persona);
	}
}

__attribute__((constructor))
static void
rw_fp26_init(void)
{
	const char *prog = getprogname();

	if (rw_fp_is_target_prog(prog)) {
		rw_fp_install_fileproviderd_hooks();
	} else if (rw_fp_is_rb_prog(prog)) {
		rw_fp_install_runningboardd_hooks();
	}
}

#endif /* !RW_FP26_HOST_TEST */
