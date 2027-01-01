/*
 * hfs_dp_compat.h -- Software data-protection class metadata compatibility
 * for built-in HFS+ / HFSX (CONFIG_PROTECT == 0, HFS_BUILTIN_XNU == 1).
 *
 * Pure-C helpers (zero floating point, host ASan+UBSan+TSan testable).
 *
 * Why this exists:
 *   When CONFIG_PROTECT == 0 on /private/var (HFSX without SEP/AKS file
 *   encryption), XNU kern_descrip.c F_GETPROTECTIONCLASS / F_SETPROTECTIONCLASS
 *   and open_dprotected_np() fail with ENOTSUP (45) if the filesystem does not
 *   support va_dataprotect_class. StreamingUnzipService / MobileAssetDaemon
 *   unconditionally call fcntl(F_GETPROTECTIONCLASS) + fcntl(F_SETPROTECTIONCLASS)
 *   before extracting archives (dictionaries, voices, fonts, ML assets), causing
 *   NSPOSIXErrorDomain Code=45 -> MADownloadNetworkingError (47).
 *
 * Semantics (honest, non-cryptographic metadata):
 *   - Default effective class when unset is PROTECTION_CLASS_D (4,
 *     NSFileProtectionNone) — accurately reflecting unencrypted storage.
 *   - Explicit classes set via F_SETPROTECTIONCLASS / open_dprotected_np /
 *     setattrlist are validated per Apple cprotect rules and preserved in-core
 *     on the cnode (inherited from parent dir for classes 1..7).
 *   - VOL_CAP_FMT_CONTENT_PROTECTION remains OFF so SEP/raw-encrypted callers
 *     never invoke O_DP_GETRAWENCRYPTED or F_TRANSCODEKEY.
 */
#ifndef _HFS_DP_COMPAT_H_
#define _HFS_DP_COMPAT_H_

#include <stdbool.h>
#include <stdint.h>
#ifdef HFS_DP_HOST_TEST
#include <errno.h>
#else
#include <sys/errno.h>
#endif

/* Matches <sys/content_protection.h> values on Darwin/XNU */
#define HFS_DP_CLASS_DEFAULT  (-1)
#define HFS_DP_CLASS_DIR_NONE 0u
#define HFS_DP_CLASS_A        1u
#define HFS_DP_CLASS_B        2u
#define HFS_DP_CLASS_C        3u
#define HFS_DP_CLASS_D        4u
#define HFS_DP_CLASS_E        5u
#define HFS_DP_CLASS_F        6u
#define HFS_DP_CLASS_CX       7u
#define HFS_DP_CLASS_MIN      HFS_DP_CLASS_A
#define HFS_DP_CLASS_MAX      HFS_DP_CLASS_CX

/* Modern iOS F_GETPROTECTIONLEVEL major version (CP_MAJOR_VERS = 5) */
#define HFS_DP_PROTECTION_LEVEL_V5 5u

/*
 * cnode.c_dp_class encoding (uint8_t, zero-initialized):
 *   0       -> unset (effective class = HFS_DP_CLASS_D = 4)
 *   1 .. 8  -> explicitly set class = (encoded - 1) in [0 .. 7]
 */
static inline uint32_t
hfs_dp_effective_class(uint8_t encoded)
{
	if (encoded == 0u || encoded > (uint8_t)(HFS_DP_CLASS_MAX + 1u)) {
		return HFS_DP_CLASS_D;
	}
	return (uint32_t)(encoded - 1u);
}

static inline int
hfs_dp_validate_and_encode(int32_t req_class, bool is_dir, uint8_t *encoded_out)
{
	if (encoded_out == NULL) {
		return EINVAL;
	}
	if (req_class == HFS_DP_CLASS_DEFAULT) {
		*encoded_out = (uint8_t)(HFS_DP_CLASS_D + 1u);
		return 0;
	}
	if (req_class == (int32_t)HFS_DP_CLASS_DIR_NONE) {
		if (!is_dir) {
			return EINVAL;
		}
		*encoded_out = (uint8_t)(HFS_DP_CLASS_DIR_NONE + 1u);
		return 0;
	}
	if (req_class >= (int32_t)HFS_DP_CLASS_MIN && req_class <= (int32_t)HFS_DP_CLASS_MAX) {
		*encoded_out = (uint8_t)((uint32_t)req_class + 1u);
		return 0;
	}
	return EINVAL;
}

static inline uint8_t
hfs_dp_inherit_from_parent(uint8_t parent_encoded, bool child_is_dir)
{
	(void)child_is_dir;
	if (parent_encoded == 0u || parent_encoded > (uint8_t)(HFS_DP_CLASS_MAX + 1u)) {
		return 0u;
	}
	uint32_t par_cls = (uint32_t)(parent_encoded - 1u);
	if (par_cls >= HFS_DP_CLASS_MIN && par_cls <= HFS_DP_CLASS_MAX) {
		return parent_encoded;
	}
	/* Parent had PROTECTION_CLASS_DIR_NONE (0): child gets default Class D (encoded 0) */
	return 0u;
}

static inline uint32_t
hfs_dp_default_level(void)
{
	return HFS_DP_CLASS_D;
}

static inline uint32_t
hfs_dp_protection_level(void)
{
	return HFS_DP_PROTECTION_LEVEL_V5;
}

#endif /* _HFS_DP_COMPAT_H_ */
