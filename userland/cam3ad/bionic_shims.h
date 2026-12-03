/*
 * Bionic-to-Darwin ABI shim registry for running stock Android AArch64 3A/PDLib .so on iOS 26.
 */
#ifndef CAM3AD_BIONIC_SHIMS_H
#define CAM3AD_BIONIC_SHIMS_H

#include "bionic_elf.h"

int  bionic_shims_register(bionic_elf_ctx_t *ctx);
void bionic_shims_set_camx_log(int level); /* 0=silent, 1=warn+err, 2=all */
void *bionic_shims_get_stats_log_cb(void); /* AAPCS64-safe 6-arg + varargs Q3A log callback */

#endif /* CAM3AD_BIONIC_SHIMS_H */
