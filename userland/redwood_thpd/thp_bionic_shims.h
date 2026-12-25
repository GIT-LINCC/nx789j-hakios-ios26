// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Bionic-to-Darwin THP shim layer for hosting stock Goodix GT9916 libraries
 * (libgdix_tsc.so, libgdix_tsa.so, libgdix_afeH018AM2900.so) natively on iOS 26 arm64.
 */
#ifndef REDWOOD_THP_BIONIC_SHIMS_H
#define REDWOOD_THP_BIONIC_SHIMS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include "bionic_elf.h"
#include "nx789j_thp.h"

/* Stock Linux /dev/thp ioctl codes (verified from libgdix_afeH018AM2900.so & zte_tpd.ko) */
#define LINUX_THP_IOC_GET_FRAME          0xc010b801u
#define LINUX_THP_IOC_SET_RESET          0x4004b802u
#define LINUX_THP_IOC_SET_TIMEOUT        0x4004b803u
#define LINUX_THP_IOC_SPI_SYNC           0xc018b804u
#define LINUX_THP_IOC_FINISH_NOTIFY      0x400cb805u
#define LINUX_THP_IOC_SET_BLOCK          0x4004b806u
#define LINUX_THP_IOC_SET_IRQ            0x4004b807u
#define LINUX_THP_IOC_GET_FRAME_COUNT    0x4004b808u
#define LINUX_THP_IOC_CLEAR_RING         0x4004b809u
#define LINUX_THP_IOC_GET_WORK_STATUS    0x8004b80au
#define LINUX_THP_IOC_SET_SPI_SPEED      0x4004b80du
#define LINUX_THP_IOC_ENTER_SUSPEND      0x4004b80fu
#define LINUX_THP_IOC_ENTER_RESUME       0x0000b810u
#define LINUX_THP_IOC_SEND_TSC_MSG       0x4048b811u
#define LINUX_THP_IOC_GET_CHIP_TYPE      0x8004b812u

/* Stock Linux /dev/thp structs */
struct linux_thp_get_frame {
	uint32_t offset;
	uint32_t pad;
	uint64_t ts_us;
};

struct linux_thp_spi_sync {
	uint64_t tx_buf;
	uint64_t rx_buf;
	uint32_t len;
	uint32_t pad;
};

/* Stock 472-byte touch report passed by libgdix_tsc.so to thp_set_touch_report_callback */
#define STOCK_THP_REPORT_BYTES           472u
#define STOCK_THP_SLOT_STRIDE            0x28u
#define STOCK_THP_OFF_ALL_UP             0x191u
#define STOCK_THP_OFF_TOUCH_NUM          0x1b8u

/* Bionic AArch64 struct dirent (d_name starts at offset 19, vs Darwin offset 21) */
struct bionic_dirent64 {
	uint64_t d_ino;
	int64_t  d_off;
	uint16_t d_reclen;
	uint8_t  d_type;
	char     d_name[256];
} __attribute__((packed));

/* Bionic AArch64 struct itimerspec */
struct bionic_itimerspec {
	struct {
		int64_t tv_sec;
		int64_t tv_nsec;
	} it_interval, it_value;
};

int         thp_shims_register(bionic_elf_ctx_t *ctx, const char *base_dir, bool verbose);
int         thp_shims_get_dev_fd(void);
void        thp_shims_set_dev_fd_for_test(int fd, void *ring_ptr, size_t ring_len);
const char *thp_shims_remap_path(const char *path, char *out, size_t out_sz);
void        thp_shims_parse_report_472b(const uint8_t report[STOCK_THP_REPORT_BYTES],
                struct nxthp_touch_batch *out);

/* Host-testable primitives */
typedef int (*thp_darwin_ioctl_fn)(int fd, unsigned long cmd, void *arg);
void        thp_shims_set_ioctl_backend(thp_darwin_ioctl_fn fn);
int         thp_shim_ioctl(int fd, unsigned long req, uintptr_t arg);
int         thp_shim_timerfd_create(int clockid, int flags);
int         thp_shim_timerfd_settime(int fd, int flags, const struct bionic_itimerspec *new_val,
                struct bionic_itimerspec *old_val);
ssize_t     thp_shim_read(int fd, void *buf, size_t count);
int         thp_shim_close(int fd);
int         thp_shim_sem_init(void *vsem, int pshared, unsigned int value);
int         thp_shim_sem_wait(void *vsem);
int         thp_shim_sem_post(void *vsem);
int         thp_shim_sem_destroy(void *vsem);
void       *thp_shim_opendir(const char *path);
void       *thp_shim_readdir(void *vdir);
int         thp_shim_closedir(void *vdir);

#endif /* REDWOOD_THP_BIONIC_SHIMS_H */
