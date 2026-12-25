// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Bionic-to-Darwin ABI shim registry for running stock Android AArch64 3A/PDLib .so on iOS 26.
 */
#ifndef CAM3AD_BIONIC_SHIMS_H
#define CAM3AD_BIONIC_SHIMS_H

#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "bionic_elf.h"

int     bionic_shims_register(bionic_elf_ctx_t *ctx);
void    bionic_shims_set_camx_log(int level); /* 0=silent, 1=warn+err, 2=all */
void   *bionic_shims_get_stats_log_cb(void);  /* AAPCS64-safe 6-arg + varargs Q3A log callback */

/* Exported for multi-threaded ASan+LSan+UBSan host regression testing */
int32_t     bionic_shim_gettid(void);
long        bionic_shim_syscall(long number, ...);
long        bionic_shim_syscall6(long number, long a1, long a2, long a3, long a4, long a5, long a6);
int         bionic_shim_cxa_guard_acquire(uint64_t *guard);
void        bionic_shim_cxa_guard_release(uint64_t *guard);
void        bionic_shim_cxa_guard_abort(uint64_t *guard);
int         bionic_shim_stat_aarch64(const char *path, void *bionic_st_128b);
int         bionic_shim_fstat_aarch64(int fd, void *bionic_st_128b);
const char *bionic_shim_remap_path(const char *path, char *buf, size_t buf_sz);
int         bionic_shim_sscanf_aapcs64_test(const char *str, const char *fmt, void *out0, void *out1);

/* M0 Bionic / CamX shim entrypoints exported for direct unit verification */
int         bionic_shim_property_get(const char *key, char *val, const char *def_val);
int         bionic_shim_system_property_get(const char *key, char *val);
int8_t      bionic_shim_property_get_bool(const char *key, int8_t defv);
int32_t     bionic_shim_property_get_int32(const char *key, int32_t defv);
int         bionic_shim_pthread_once(int32_t *once_control, void (*init_routine)(void));
void       *bionic_shim_dlopen(const char *path, int flags);
void       *bionic_shim_dlsym(void *handle, const char *sym);
int         bionic_shim_dlclose(void *handle);
const char *bionic_shim_dlerror(void);

/* Virtual shared library registration (e.g. libOpenCL.so -> native C/NEON shim) */
typedef void *(*bionic_virtual_dlsym_fn)(const char *sym);
int         bionic_shims_register_virtual_lib(const char *soname, bionic_virtual_dlsym_fn lookup_fn);
void        bionic_shims_clear_virtual_libs(void);

/* M3 Bionic-to-Darwin ABI translation helpers exported for host verification */
void       *bionic_shim_mmap(void *addr, size_t len, int prot, int bflags, int fd, off_t off);
int         bionic_shim_madvise(void *addr, size_t len, int badvice);
void       *bionic_shim_memalign(size_t alignment, size_t size);
int         bionic_shim_fegetenv(void *bionic_fenv_8b);
int         bionic_shim_fesetenv(const void *bionic_fenv_8b);
int         bionic_shim_pthread_rwlock_init(void *vrw, const void *attr);
int         bionic_shim_pthread_rwlock_destroy(void *vrw);
int         bionic_shim_pthread_rwlock_rdlock(void *vrw);
int         bionic_shim_pthread_rwlock_wrlock(void *vrw);
int         bionic_shim_pthread_rwlock_unlock(void *vrw);
int         bionic_shim_pthread_attr_init(void *vattr);
int         bionic_shim_pthread_attr_destroy(void *vattr);
int         bionic_shim_pthread_attr_setstacksize(void *vattr, size_t stacksize);
int         bionic_shim_pthread_attr_getstack(const void *vattr, void **stackaddr, size_t *stacksize);
int         bionic_shim_pthread_getattr_np(pthread_t thread, void *vattr);
void       *bionic_shim_hw_iface_get_instance(void);
uint32_t    bionic_shim_hw_iface_get_titan_version(void *self);
uint32_t    bionic_shim_hw_iface_get_hw_version(void *self);
uint64_t    bionic_shim_chi_get_format_alignment(uint32_t plane_idx, const void *cam_img_fmt, int is_gralloc);

struct bionic_camx_hashmap_params {
	uint32_t capacity;
	float    load_factor;
	uint32_t key_size;
	uint32_t value_size;
	uint32_t preallocate;
	uint32_t pad;
};
void       *bionic_shim_hashmap_create(const struct bionic_camx_hashmap_params *p);
int         bionic_shim_hashmap_put(void *vhm, void *key, void *val);
int         bionic_shim_hashmap_get(const void *vhm, void *key, void *out_val);
int         bionic_shim_hashmap_get_in_place(const void *vhm, void *key, void **pp_val);
int         bionic_shim_hashmap_remove(void *vhm, void *key);
void        bionic_shim_hashmap_clear(void *vhm);
void        bionic_shim_hashmap_destroy(void *vhm);


/* Remap Android /vendor/... or /odm/... file paths to local search_dir/<basename> (e.g. ProfileDB on iOS). */
const char *bionic_shim_resolve_vendor_path_in_dir(const char *path, const char *search_dir,
    char *out_buf, size_t out_sz);

/* Virtual read-only Linux procfs/sysfs responder for Android cpuinfo/XNNPACK (exported for host unit tests) */
int         bionic_format_virtual_cpu_file(const char *path, char *buf, size_t cap);
int         bionic_try_open_virtual_cpu_fd(const char *path, int bflags);

/* Wave 22: Stock Qualcomm StripingDump / debug dump interceptor & startup cleaner
 * (redirects write-mode opens to /dev/null instead of NULL so libofestriping.so never fails). */
bool        bionic_shim_is_stock_debug_dump_path(const char *path);
uint64_t    bionic_shim_stock_dump_suppressed_count(void);
void        bionic_shim_reset_stock_dump_suppressed_count(void);
int         bionic_shim_cleanup_striping_dumps(const char *dir_path, uint32_t *out_removed, uint64_t *out_bytes);

/* Wave 23: Bounded startup/idle GC for stale mfnr_cache_* files + hardened 0660 SHM helper.
 * GC strictly operates on regular files with exact prefix "mfnr_cache_" (O_NOFOLLOW + S_ISREG);
 * never touches cam3ad_*.shm, cam3ad.sock, symlinks, or subdirectories. */
int         bionic_shim_gc_mfnr_cache(const char *dir_path, uint64_t max_age_sec,
                uint32_t max_files, uint64_t max_total_bytes,
                uint32_t *out_removed, uint64_t *out_bytes);
int         bionic_shim_harden_shm_fd(int fd, mode_t mode, const char *group_name);

#endif /* CAM3AD_BIONIC_SHIMS_H */
