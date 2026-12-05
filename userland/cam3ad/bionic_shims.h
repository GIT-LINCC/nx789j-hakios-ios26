/*
 * Bionic-to-Darwin ABI shim registry for running stock Android AArch64 3A/PDLib .so on iOS 26.
 */
#ifndef CAM3AD_BIONIC_SHIMS_H
#define CAM3AD_BIONIC_SHIMS_H

#include <stdint.h>
#include "bionic_elf.h"

int     bionic_shims_register(bionic_elf_ctx_t *ctx);
void    bionic_shims_set_camx_log(int level); /* 0=silent, 1=warn+err, 2=all */
void   *bionic_shims_get_stats_log_cb(void);  /* AAPCS64-safe 6-arg + varargs Q3A log callback */

/* Exported for multi-threaded ASan+LSan+UBSan host regression testing */
int32_t     bionic_shim_gettid(void);
long        bionic_shim_syscall(long number, ...);
int         bionic_shim_cxa_guard_acquire(uint64_t *guard);
void        bionic_shim_cxa_guard_release(uint64_t *guard);
void        bionic_shim_cxa_guard_abort(uint64_t *guard);

/* M0 Bionic / CamX shim entrypoints exported for direct unit verification */
int         bionic_shim_property_get(const char *key, char *val, const char *def_val);
int         bionic_shim_system_property_get(const char *key, char *val);
int8_t      bionic_shim_property_get_bool(const char *key, int8_t defv);
int32_t     bionic_shim_property_get_int32(const char *key, int32_t defv);
int         bionic_shim_pthread_once(int32_t *once_control, void (*init_routine)(void));
void       *bionic_shim_dlsym(void *handle, const char *sym);
int         bionic_shim_dlclose(void *handle);
const char *bionic_shim_dlerror(void);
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

#endif /* CAM3AD_BIONIC_SHIMS_H */
