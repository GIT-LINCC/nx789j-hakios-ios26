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

/* Exported for multi-threaded ASan+UBSan host regression testing */
int32_t bionic_shim_gettid(void);
long    bionic_shim_syscall(long number, ...);
int     bionic_shim_cxa_guard_acquire(uint64_t *guard);
void    bionic_shim_cxa_guard_release(uint64_t *guard);
void    bionic_shim_cxa_guard_abort(uint64_t *guard);

#endif /* CAM3AD_BIONIC_SHIMS_H */
