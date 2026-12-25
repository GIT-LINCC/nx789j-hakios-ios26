// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Bionic-to-Darwin THP shim layer for stock Goodix GT9916 userland libraries.
 *
 * Layered on top of cam3ad's bionic_shims_register() via BIONIC_SHIM_CORE overrides:
 *  - Translates /dev/thp open/mmap(0x32000)/ioctl(0xb8xx) to /dev/nx789j-thp Darwin ioctls
 *    using a non-variadic 3-arg AAPCS64 ioctl(x0, x1, x2) entrypoint.
 *  - Remaps Android /data/vendor/touchscreen/, /vendor/lib64/, /vendor/firmware/ to base_dir.
 *  - Emulates Linux timerfd_create/timerfd_settime/read/close portably via pthread_cond_timedwait.
 *  - Emulates unnamed POSIX sem_init/wait/post/destroy inside Bionic's 16-byte sem_t slot.
 *  - Translates Darwin struct dirent (d_name @+21) to Bionic struct dirent (d_name @+19).
 *  - Provides all remaining fortify/utility symbols (__fwrite_chk, __strcpy_chk, __strcat_chk,
 *    __strncat_chk, __strncpy_chk2, __system_property_set, malloc_usable_size, mkfifo,
 *    chmod, pthread_setschedparam, sched_setscheduler, sleep, strncasecmp, strncat, system).
 */
#if !defined(__APPLE__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "thp_bionic_shims.h"
#include "bionic_shims.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#include <malloc/malloc.h>
#endif

static char g_base_dir[256] = "/private/var/hakios/thp";
static bool g_thp_verbose = false;

static pthread_mutex_t g_thp_state_mtx = PTHREAD_MUTEX_INITIALIZER;
static int   g_thp_dev_fd = -1;
static void *g_thp_ring_ptr = NULL;
static size_t g_thp_ring_len = 0u;

static int
default_darwin_ioctl(int fd, unsigned long cmd, void *arg)
{
	return ioctl(fd, cmd, arg);
}

static thp_darwin_ioctl_fn g_ioctl_backend = default_darwin_ioctl;

void
thp_shims_set_ioctl_backend(thp_darwin_ioctl_fn fn)
{
	g_ioctl_backend = fn ? fn : default_darwin_ioctl;
}

int
thp_shims_get_dev_fd(void)
{
	pthread_mutex_lock(&g_thp_state_mtx);
	int fd = g_thp_dev_fd;
	pthread_mutex_unlock(&g_thp_state_mtx);
	return fd;
}

void
thp_shims_set_dev_fd_for_test(int fd, void *ring_ptr, size_t ring_len)
{
	pthread_mutex_lock(&g_thp_state_mtx);
	g_thp_dev_fd = fd;
	g_thp_ring_ptr = ring_ptr;
	g_thp_ring_len = ring_len;
	pthread_mutex_unlock(&g_thp_state_mtx);
}

/* ---- 1. Path remapping & Linux O_* / errno translation ---- */

static int
thp_translate_oflags(int bf)
{
	int df = bf & 3;
	if (bf & 0100)     df |= O_CREAT;
	if (bf & 0200)     df |= O_EXCL;
	if (bf & 01000)    df |= O_TRUNC;
	if (bf & 02000)    df |= O_APPEND;
	if (bf & 04000)    df |= O_NONBLOCK;
	if (bf & 02000000) df |= O_CLOEXEC;
	return df;
}

static int
darwin_errno_to_linux(int e)
{
#ifdef __APPLE__
	switch (e) {
	case ETIMEDOUT: return 110;
	case ENODATA:   return 61;
	case EAGAIN:    return 11;
	default:        return e;
	}
#else
	return e;
#endif
}

static const char *
thp_shim_strerror(int err)
{
#ifdef __APPLE__
	switch (err) {
	case 110: return "Connection timed out";
	case 61:  return "No data available";
	case 11:  return "Resource temporarily unavailable";
	default:  return strerror(err);
	}
#else
	return strerror(err);
#endif
}

const char *
thp_shims_remap_path(const char *path, char *out, size_t out_sz)
{
	if (path == NULL || out == NULL || out_sz == 0u) {
		return path;
	}
	if (strcmp(path, "/dev/thp") == 0 || strcmp(path, "/dev/thp0") == 0) {
		snprintf(out, out_sz, "%s", NX789J_THP_DEVICE);
		return out;
	}
	static const char k_data_pfx[] = "/data/vendor/touchscreen";
	static const char k_vlib_pfx[] = "/vendor/lib64";
	static const char k_vfw_pfx[]  = "/vendor/firmware";

	if (strncmp(path, k_data_pfx, sizeof(k_data_pfx) - 1u) == 0) {
		const char *rest = path + (sizeof(k_data_pfx) - 1u);
		if (rest[0] == '\0' || rest[0] == '/') {
			snprintf(out, out_sz, "%s%s", g_base_dir, rest);
			return out;
		}
	}
	if (strncmp(path, k_vlib_pfx, sizeof(k_vlib_pfx) - 1u) == 0) {
		const char *rest = path + (sizeof(k_vlib_pfx) - 1u);
		if (rest[0] == '\0' || rest[0] == '/') {
			snprintf(out, out_sz, "%s%s", g_base_dir, rest);
			return out;
		}
	}
	if (strncmp(path, k_vfw_pfx, sizeof(k_vfw_pfx) - 1u) == 0) {
		const char *rest = path + (sizeof(k_vfw_pfx) - 1u);
		if (rest[0] == '\0' || rest[0] == '/') {
			snprintf(out, out_sz, "%s/fw%s", g_base_dir, rest);
			return out;
		}
	}
	return path;
}

static void
thp_mkdir_p(const char *path, mode_t mode)
{
	char tmp[512];
	size_t n = strlen(path);
	if (n == 0u || n >= sizeof(tmp)) {
		return;
	}
	memcpy(tmp, path, n + 1u);
	while (n > 1u && tmp[n - 1u] == '/') {
		tmp[--n] = '\0';
	}
	for (char *p = tmp + 1; *p != '\0'; p++) {
		if (*p == '/') {
			*p = '\0';
			(void)mkdir(tmp, mode);
			*p = '/';
		}
	}
	(void)mkdir(tmp, mode);
}

/* Non-variadic 3-arg open (matches Android AAPCS64 x0, x1, x2) */
static int
thp_shim_open(const char *path, int bflags, unsigned int mode)
{
	if (path == NULL) {
		errno = EINVAL;
		return -1;
	}
	char remapped[512];
	const char *p = thp_shims_remap_path(path, remapped, sizeof(remapped));
	bool is_thp = (strcmp(p, NX789J_THP_DEVICE) == 0);
	int df = thp_translate_oflags(bflags);
	int fd = open(p, df, (df & O_CREAT) ? (mode_t)mode : (mode_t)0);
	if (fd >= 0 && is_thp) {
		pthread_mutex_lock(&g_thp_state_mtx);
		g_thp_dev_fd = fd;
		pthread_mutex_unlock(&g_thp_state_mtx);
		if (g_thp_verbose) {
			fprintf(stderr, "[redwood_thpd] opened %s -> fd=%d\n", p, fd);
		}
	} else if (fd < 0 && g_thp_verbose && is_thp) {
		fprintf(stderr, "[redwood_thpd] open(%s) failed: %s\n", p, strerror(errno));
	}
	return fd;
}

static int
thp_shim_open_2(const char *path, int bflags)
{
	return thp_shim_open(path, bflags, 0666u);
}

static FILE *
thp_shim_fopen(const char *path, const char *mode)
{
	if (path == NULL || mode == NULL) {
		errno = EINVAL;
		return NULL;
	}
	char remapped[512];
	const char *p = thp_shims_remap_path(path, remapped, sizeof(remapped));
	FILE *fp = fopen(p, mode);
	if (fp == NULL && strchr(mode, 'r') != NULL) {
		/* Fallback: try base_dir/fw/<basename> or base_dir/<basename> */
		const char *base = strrchr(p, '/');
		base = base ? base + 1 : p;
		if (base[0] != '\0') {
			char alt[512];
			snprintf(alt, sizeof(alt), "%s/fw/%s", g_base_dir, base);
			fp = fopen(alt, mode);
			if (fp == NULL) {
				snprintf(alt, sizeof(alt), "%s/%s", g_base_dir, base);
				fp = fopen(alt, mode);
			}
		}
	}
	return fp;
}

static int
thp_shim_access(const char *path, int mode)
{
	char remapped[512];
	const char *p = thp_shims_remap_path(path, remapped, sizeof(remapped));
	return access(p, mode);
}

static int
thp_shim_mkdir(const char *path, mode_t mode)
{
	char remapped[512];
	const char *p = thp_shims_remap_path(path, remapped, sizeof(remapped));
	thp_mkdir_p(p, mode ? mode : 0755);
	struct stat st;
	return (stat(p, &st) == 0 && S_ISDIR(st.st_mode)) ? 0 : -1;
}

static int
thp_shim_mkfifo(const char *path, mode_t mode)
{
	char remapped[512];
	const char *p = thp_shims_remap_path(path, remapped, sizeof(remapped));
	/* Ensure parent directory exists */
	const char *slash = strrchr(p, '/');
	if (slash != NULL && slash > p) {
		char dir[512];
		size_t dlen = (size_t)(slash - p);
		if (dlen < sizeof(dir)) {
			memcpy(dir, p, dlen);
			dir[dlen] = '\0';
			thp_mkdir_p(dir, 0755);
		}
	}
	int rc = mkfifo(p, mode ? mode : 0666);
	if (rc != 0 && errno == EEXIST) {
		return 0;
	}
	return rc;
}

static int
thp_shim_chmod(const char *path, mode_t mode)
{
	char remapped[512];
	const char *p = thp_shims_remap_path(path, remapped, sizeof(remapped));
	return chmod(p, mode);
}

static int
thp_shim_unlink(const char *path)
{
	char remapped[512];
	const char *p = thp_shims_remap_path(path, remapped, sizeof(remapped));
	return unlink(p);
}

static int
thp_shim_remove(const char *path)
{
	char remapped[512];
	const char *p = thp_shims_remap_path(path, remapped, sizeof(remapped));
	return remove(p);
}

static int
thp_shim_rename(const char *oldpath, const char *newpath)
{
	char old_r[512];
	char new_r[512];
	const char *op = thp_shims_remap_path(oldpath, old_r, sizeof(old_r));
	const char *np = thp_shims_remap_path(newpath, new_r, sizeof(new_r));
	return rename(op, np);
}

static int
thp_shim_stat(const char *path, void *bionic_st_128b)
{
	char remapped[512];
	const char *p = thp_shims_remap_path(path, remapped, sizeof(remapped));
	return bionic_shim_stat_aarch64(p, bionic_st_128b);
}

static ssize_t
thp_shim_read_chk(int fd, void *buf, size_t count, size_t buflen)
{
	(void)buflen;
	return thp_shim_read(fd, buf, count);
}

/* ---- 2. Emulated /dev/thp mmap(0x32000) & non-variadic AAPCS64 ioctl translator ---- */

static void *
thp_shim_mmap(void *addr, size_t len, int prot, int bflags, int fd, off_t off)
{
	pthread_mutex_lock(&g_thp_state_mtx);
	bool is_thp = (fd >= 0 && fd == g_thp_dev_fd);
	pthread_mutex_unlock(&g_thp_state_mtx);

	if (is_thp) {
		size_t map_len = (len >= NX789J_THP_RING_TOTAL_BYTES) ? len : NX789J_THP_RING_TOTAL_BYTES;
		void *mem = mmap(NULL, map_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
		if (mem == MAP_FAILED) {
			return MAP_FAILED;
		}
		memset(mem, 0, map_len);
		pthread_mutex_lock(&g_thp_state_mtx);
		g_thp_ring_ptr = mem;
		g_thp_ring_len = map_len;
		pthread_mutex_unlock(&g_thp_state_mtx);
		if (g_thp_verbose) {
			fprintf(stderr, "[redwood_thpd] mmap(/dev/thp, %zu B) -> %p\n", map_len, mem);
		}
		return mem;
	}
	return bionic_shim_mmap(addr, len, prot, bflags, fd, off);
}

static int
thp_shim_munmap(void *addr, size_t len)
{
	pthread_mutex_lock(&g_thp_state_mtx);
	if (addr != NULL && addr == g_thp_ring_ptr) {
		size_t real_len = g_thp_ring_len ? g_thp_ring_len : len;
		g_thp_ring_ptr = NULL;
		g_thp_ring_len = 0u;
		pthread_mutex_unlock(&g_thp_state_mtx);
		return munmap(addr, real_len);
	}
	pthread_mutex_unlock(&g_thp_state_mtx);
	return munmap(addr, len);
}

/* Non-variadic 3-arg ioctl: Android AAPCS64 passes arg in x2 (Darwin variadic would read stack!) */
int
thp_shim_ioctl(int fd, unsigned long req, uintptr_t arg)
{
	pthread_mutex_lock(&g_thp_state_mtx);
	bool is_thp = (fd >= 0 && fd == g_thp_dev_fd);
	void *ring_ptr = g_thp_ring_ptr;
	size_t ring_len = g_thp_ring_len;
	pthread_mutex_unlock(&g_thp_state_mtx);

	if (!is_thp) {
		return g_ioctl_backend(fd, req, (void *)arg);
	}

	uint32_t req32 = (uint32_t)req;
	int rc = -1;

	switch (req32) {
	case LINUX_THP_IOC_GET_FRAME: {
		struct linux_thp_get_frame *out = (struct linux_thp_get_frame *)arg;
		if (out == NULL || ring_ptr == NULL || ring_len < NX789J_THP_RING_TOTAL_BYTES) {
			errno = EINVAL;
			return -1;
		}
		struct nxthp_get_frame dreq;
		memset(&dreq, 0, sizeof(dreq));
		dreq.ring_base = (uint64_t)(uintptr_t)ring_ptr;
		dreq.ring_size = (uint32_t)ring_len;
		rc = g_ioctl_backend(fd, NXTHP_IOC_GET_FRAME, &dreq);
		if (rc == 0) {
			out->offset = dreq.offset;
			out->pad = 0u;
			out->ts_us = dreq.ts_us;
		}
		break;
	}
	case LINUX_THP_IOC_SET_RESET: {
		uint32_t v = (uint32_t)arg;
		rc = g_ioctl_backend(fd, NXTHP_IOC_SET_RESET, &v);
		break;
	}
	case LINUX_THP_IOC_SET_TIMEOUT: {
		uint32_t v = (uint32_t)arg;
		rc = g_ioctl_backend(fd, NXTHP_IOC_SET_TIMEOUT, &v);
		break;
	}
	case LINUX_THP_IOC_SPI_SYNC: {
		const struct linux_thp_spi_sync *in = (const struct linux_thp_spi_sync *)arg;
		if (in == NULL) {
			errno = EINVAL;
			return -1;
		}
		struct nxthp_spi_sync dreq;
		dreq.tx_addr = in->tx_buf;
		dreq.rx_addr = in->rx_buf;
		dreq.len = in->len;
		dreq.flags = 0u;
		rc = g_ioctl_backend(fd, NXTHP_IOC_SPI_SYNC, &dreq);
		break;
	}
	case LINUX_THP_IOC_FINISH_NOTIFY: {
		if (arg == 0u) {
			errno = EINVAL;
			return -1;
		}
		rc = g_ioctl_backend(fd, NXTHP_IOC_FINISH_NOTIFY, (void *)arg);
		break;
	}
	case LINUX_THP_IOC_SET_BLOCK: {
		uint32_t v = (uint32_t)arg;
		rc = g_ioctl_backend(fd, NXTHP_IOC_SET_BLOCK, &v);
		break;
	}
	case LINUX_THP_IOC_SET_IRQ: {
		uint32_t v = (uint32_t)arg;
		rc = g_ioctl_backend(fd, NXTHP_IOC_SET_IRQ, &v);
		break;
	}
	case LINUX_THP_IOC_GET_FRAME_COUNT: {
		if (arg == 0u) {
			errno = EINVAL;
			return -1;
		}
		rc = g_ioctl_backend(fd, NXTHP_IOC_GET_FRAME_COUNT, (void *)arg);
		break;
	}
	case LINUX_THP_IOC_CLEAR_RING:
		rc = g_ioctl_backend(fd, NXTHP_IOC_CLEAR_RING, NULL);
		break;
	case LINUX_THP_IOC_GET_WORK_STATUS: {
		if (arg == 0u) {
			errno = EINVAL;
			return -1;
		}
		rc = g_ioctl_backend(fd, NXTHP_IOC_GET_WORK_STATUS, (void *)arg);
		break;
	}
	case LINUX_THP_IOC_SET_SPI_SPEED: {
		uint32_t hz = (uint32_t)arg;
		rc = g_ioctl_backend(fd, NXTHP_IOC_SET_SPI_SPEED, &hz);
		break;
	}
	case LINUX_THP_IOC_ENTER_SUSPEND: {
		uint32_t v = (uint32_t)arg;
		rc = g_ioctl_backend(fd, NXTHP_IOC_ENTER_SUSPEND, &v);
		break;
	}
	case LINUX_THP_IOC_ENTER_RESUME:
		rc = g_ioctl_backend(fd, NXTHP_IOC_ENTER_RESUME, NULL);
		break;
	case LINUX_THP_IOC_SEND_TSC_MSG: {
		if (arg == 0u) {
			errno = EINVAL;
			return -1;
		}
		rc = g_ioctl_backend(fd, NXTHP_IOC_SEND_TSC_MSG, (void *)arg);
		break;
	}
	case LINUX_THP_IOC_GET_CHIP_TYPE: {
		if (arg == 0u) {
			errno = EINVAL;
			return -1;
		}
		rc = g_ioctl_backend(fd, NXTHP_IOC_GET_CHIP_TYPE, (void *)arg);
		break;
	}
	default:
		if (g_thp_verbose) {
			fprintf(stderr, "[redwood_thpd] unhandled /dev/thp ioctl %#x\n", req32);
		}
		errno = ENOTTY;
		return -1;
	}

	if (rc < 0) {
		errno = darwin_errno_to_linux(errno);
	}
	return rc;
}

/* ---- 3. Portable Linux timerfd emulation (pthread_cond_timedwait, zero helper threads) ---- */

#define MAX_TIMERFDS 16

struct thp_timerfd_slot {
	bool            used;
	bool            closed;
	bool            armed;
	int             fd;             /* real pipe read-end fd so fd is unique & >= 3 */
	int             wfd;            /* paired pipe write-end fd */
	uint64_t        next_ns;        /* CLOCK_REALTIME absolute deadline in ns */
	uint64_t        interval_ns;
	pthread_mutex_t mtx;
	pthread_cond_t  cnd;
};

static pthread_mutex_t g_tfd_tbl_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct thp_timerfd_slot g_tfd_slots[MAX_TIMERFDS];

static uint64_t
realtime_now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static struct thp_timerfd_slot *
tfd_lookup(int fd)
{
	if (fd < 0) {
		return NULL;
	}
	pthread_mutex_lock(&g_tfd_tbl_mtx);
	for (int i = 0; i < MAX_TIMERFDS; i++) {
		if (g_tfd_slots[i].used && g_tfd_slots[i].fd == fd) {
			pthread_mutex_unlock(&g_tfd_tbl_mtx);
			return &g_tfd_slots[i];
		}
	}
	pthread_mutex_unlock(&g_tfd_tbl_mtx);
	return NULL;
}

int
thp_shim_timerfd_create(int clockid, int flags)
{
	(void)clockid;
	(void)flags;
	int pfd[2];
	if (pipe(pfd) != 0) {
		return -1;
	}
	pthread_mutex_lock(&g_tfd_tbl_mtx);
	for (int i = 0; i < MAX_TIMERFDS; i++) {
		if (!g_tfd_slots[i].used) {
			struct thp_timerfd_slot *s = &g_tfd_slots[i];
			memset(s, 0, sizeof(*s));
			s->used = true;
			s->fd = pfd[0];
			s->wfd = pfd[1];
			pthread_mutex_init(&s->mtx, NULL);
			pthread_cond_init(&s->cnd, NULL);
			pthread_mutex_unlock(&g_tfd_tbl_mtx);
			return pfd[0];
		}
	}
	pthread_mutex_unlock(&g_tfd_tbl_mtx);
	close(pfd[0]);
	close(pfd[1]);
	errno = EMFILE;
	return -1;
}

int
thp_shim_timerfd_settime(int fd, int flags, const struct bionic_itimerspec *new_val,
    struct bionic_itimerspec *old_val)
{
	(void)flags;
	struct thp_timerfd_slot *s = tfd_lookup(fd);
	if (s == NULL || new_val == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (old_val != NULL) {
		memset(old_val, 0, sizeof(*old_val));
	}
	uint64_t val_ns = 0ULL, int_ns = 0ULL;
	if (new_val->it_value.tv_sec > 0 || new_val->it_value.tv_nsec > 0) {
		val_ns = (uint64_t)new_val->it_value.tv_sec * 1000000000ULL +
		    (uint64_t)new_val->it_value.tv_nsec;
	}
	if (new_val->it_interval.tv_sec > 0 || new_val->it_interval.tv_nsec > 0) {
		int_ns = (uint64_t)new_val->it_interval.tv_sec * 1000000000ULL +
		    (uint64_t)new_val->it_interval.tv_nsec;
	}
	pthread_mutex_lock(&s->mtx);
	if (val_ns == 0ULL) {
		s->armed = false;
		s->next_ns = 0ULL;
		s->interval_ns = 0ULL;
	} else {
		s->armed = true;
		s->next_ns = realtime_now_ns() + val_ns;
		s->interval_ns = int_ns;
	}
	pthread_cond_broadcast(&s->cnd);
	pthread_mutex_unlock(&s->mtx);
	return 0;
}

ssize_t
thp_shim_read(int fd, void *buf, size_t count)
{
	struct thp_timerfd_slot *s = tfd_lookup(fd);
	if (s == NULL) {
		return read(fd, buf, count);
	}
	if (buf == NULL || count < sizeof(uint64_t)) {
		errno = EINVAL;
		return -1;
	}
	pthread_mutex_lock(&s->mtx);
	for (;;) {
		if (s->closed) {
			pthread_mutex_unlock(&s->mtx);
			errno = EBADF;
			return -1;
		}
		if (!s->armed) {
			pthread_cond_wait(&s->cnd, &s->mtx);
			continue;
		}
		uint64_t now = realtime_now_ns();
		if (now >= s->next_ns) {
			uint64_t exp = 1ULL;
			if (s->interval_ns > 0ULL) {
				uint64_t delta = now - s->next_ns;
				exp = 1ULL + (delta / s->interval_ns);
				s->next_ns += exp * s->interval_ns;
			} else {
				s->armed = false;
				s->next_ns = 0ULL;
			}
			pthread_mutex_unlock(&s->mtx);
			memcpy(buf, &exp, sizeof(exp));
			return (ssize_t)sizeof(exp);
		}
		struct timespec ts;
		ts.tv_sec = (time_t)(s->next_ns / 1000000000ULL);
		ts.tv_nsec = (long)(s->next_ns % 1000000000ULL);
		(void)pthread_cond_timedwait(&s->cnd, &s->mtx, &ts);
	}
}

int
thp_shim_close(int fd)
{
	struct thp_timerfd_slot *s = tfd_lookup(fd);
	if (s != NULL) {
		int rfd, wfd;
		pthread_mutex_lock(&s->mtx);
		s->closed = true;
		s->armed = false;
		rfd = s->fd;
		wfd = s->wfd;
		pthread_cond_broadcast(&s->cnd);
		pthread_mutex_unlock(&s->mtx);

		pthread_mutex_lock(&g_tfd_tbl_mtx);
		s->used = false;
		s->fd = -1;
		s->wfd = -1;
		pthread_mutex_unlock(&g_tfd_tbl_mtx);

		if (wfd >= 0) (void)close(wfd);
		if (rfd >= 0) (void)close(rfd);
		return 0;
	}
	pthread_mutex_lock(&g_thp_state_mtx);
	if (fd >= 0 && fd == g_thp_dev_fd) {
		g_thp_dev_fd = -1;
	}
	pthread_mutex_unlock(&g_thp_state_mtx);
	return close(fd);
}

/* ---- 4. Portable unnamed POSIX semaphore overlay (fits Bionic 16-byte sem_t) ---- */

#define BIONIC_SEM_MAGIC 0x4253454du /* "BSEM" */

struct thp_sem_impl {
	pthread_mutex_t mtx;
	pthread_cond_t  cnd;
	unsigned int    val;
};

struct bionic_sem_slot {
	uint32_t             magic;
	uint32_t             pad;
	struct thp_sem_impl *real;
};

_Static_assert(sizeof(struct bionic_sem_slot) == 16u, "Bionic AArch64 sem_t is 16 bytes");

int
thp_shim_sem_init(void *vsem, int pshared, unsigned int value)
{
	(void)pshared;
	if (vsem == NULL) {
		errno = EINVAL;
		return -1;
	}
	struct thp_sem_impl *impl = (struct thp_sem_impl *)calloc(1, sizeof(*impl));
	if (impl == NULL) {
		errno = ENOMEM;
		return -1;
	}
	pthread_mutex_init(&impl->mtx, NULL);
	pthread_cond_init(&impl->cnd, NULL);
	impl->val = value;

	struct bionic_sem_slot *slot = (struct bionic_sem_slot *)vsem;
	slot->pad = 0u;
	slot->real = impl;
	__atomic_store_n(&slot->magic, BIONIC_SEM_MAGIC, __ATOMIC_RELEASE);
	return 0;
}

int
thp_shim_sem_wait(void *vsem)
{
	if (vsem == NULL) {
		errno = EINVAL;
		return -1;
	}
	struct bionic_sem_slot *slot = (struct bionic_sem_slot *)vsem;
	if (__atomic_load_n(&slot->magic, __ATOMIC_ACQUIRE) != BIONIC_SEM_MAGIC || slot->real == NULL) {
		errno = EINVAL;
		return -1;
	}
	struct thp_sem_impl *impl = slot->real;
	pthread_mutex_lock(&impl->mtx);
	while (impl->val == 0u) {
		pthread_cond_wait(&impl->cnd, &impl->mtx);
	}
	impl->val--;
	pthread_mutex_unlock(&impl->mtx);
	return 0;
}

int
thp_shim_sem_post(void *vsem)
{
	if (vsem == NULL) {
		errno = EINVAL;
		return -1;
	}
	struct bionic_sem_slot *slot = (struct bionic_sem_slot *)vsem;
	if (__atomic_load_n(&slot->magic, __ATOMIC_ACQUIRE) != BIONIC_SEM_MAGIC || slot->real == NULL) {
		errno = EINVAL;
		return -1;
	}
	struct thp_sem_impl *impl = slot->real;
	pthread_mutex_lock(&impl->mtx);
	impl->val++;
	pthread_cond_signal(&impl->cnd);
	pthread_mutex_unlock(&impl->mtx);
	return 0;
}

int
thp_shim_sem_destroy(void *vsem)
{
	if (vsem == NULL) {
		errno = EINVAL;
		return -1;
	}
	struct bionic_sem_slot *slot = (struct bionic_sem_slot *)vsem;
	if (__atomic_load_n(&slot->magic, __ATOMIC_ACQUIRE) == BIONIC_SEM_MAGIC && slot->real != NULL) {
		struct thp_sem_impl *impl = slot->real;
		slot->real = NULL;
		__atomic_store_n(&slot->magic, 0u, __ATOMIC_RELEASE);
		pthread_cond_destroy(&impl->cnd);
		pthread_mutex_destroy(&impl->mtx);
		free(impl);
	}
	return 0;
}

/* ---- 5. Bionic opendir/readdir/closedir (translates Darwin d_name@+21 -> Bionic d_name@+19) ---- */

struct thp_dir_wrap {
	DIR                   *real;
	struct bionic_dirent64 ent;
};

void *
thp_shim_opendir(const char *path)
{
	if (path == NULL) {
		errno = EINVAL;
		return NULL;
	}
	char remapped[512];
	const char *p = thp_shims_remap_path(path, remapped, sizeof(remapped));
	DIR *d = opendir(p);
	if (d == NULL) {
		return NULL;
	}
	struct thp_dir_wrap *w = (struct thp_dir_wrap *)calloc(1, sizeof(*w));
	if (w == NULL) {
		closedir(d);
		errno = ENOMEM;
		return NULL;
	}
	w->real = d;
	return w;
}

void *
thp_shim_readdir(void *vdir)
{
	struct thp_dir_wrap *w = (struct thp_dir_wrap *)vdir;
	if (w == NULL || w->real == NULL) {
		errno = EBADF;
		return NULL;
	}
	struct dirent *de = readdir(w->real);
	if (de == NULL) {
		return NULL;
	}
	memset(&w->ent, 0, sizeof(w->ent));
	w->ent.d_ino = (uint64_t)de->d_ino;
#ifdef __APPLE__
	w->ent.d_off = (int64_t)de->d_seekoff;
#else
	w->ent.d_off = (int64_t)de->d_off;
#endif
	w->ent.d_reclen = (uint16_t)sizeof(w->ent);
	w->ent.d_type = (uint8_t)de->d_type;
	snprintf(w->ent.d_name, sizeof(w->ent.d_name), "%s", de->d_name);
	return &w->ent;
}

int
thp_shim_closedir(void *vdir)
{
	struct thp_dir_wrap *w = (struct thp_dir_wrap *)vdir;
	if (w == NULL) {
		errno = EBADF;
		return -1;
	}
	int rc = (w->real != NULL) ? closedir(w->real) : 0;
	free(w);
	return rc;
}

/* ---- 6. Remaining fortify / scheduling / dlopen / utility shims ---- */

static char *
thp_strcpy_chk(char *dst, const char *src, size_t dstlen)
{
	if (dst == NULL || src == NULL) {
		return dst;
	}
	if (dstlen == 0u || dstlen == (size_t)-1) {
		return strcpy(dst, src);
	}
	size_t n = strlen(src);
	if (n >= dstlen) {
		n = dstlen - 1u;
	}
	memcpy(dst, src, n);
	dst[n] = '\0';
	return dst;
}

static char *
thp_strcat_chk(char *dst, const char *src, size_t dstlen)
{
	if (dst == NULL || src == NULL) {
		return dst;
	}
	if (dstlen == 0u || dstlen == (size_t)-1) {
		return strcat(dst, src);
	}
	size_t cur = strnlen(dst, dstlen);
	if (cur >= dstlen) {
		return dst;
	}
	size_t rem = dstlen - cur - 1u;
	size_t n = strlen(src);
	if (n > rem) {
		n = rem;
	}
	memcpy(dst + cur, src, n);
	dst[cur + n] = '\0';
	return dst;
}

static char *
thp_strncat_chk(char *dst, const char *src, size_t max_add, size_t dstlen)
{
	if (dst == NULL || src == NULL) {
		return dst;
	}
	if (dstlen == 0u || dstlen == (size_t)-1) {
		return strncat(dst, src, max_add);
	}
	size_t cur = strnlen(dst, dstlen);
	if (cur >= dstlen) {
		return dst;
	}
	size_t rem = dstlen - cur - 1u;
	size_t n = strnlen(src, max_add);
	if (n > rem) {
		n = rem;
	}
	memcpy(dst + cur, src, n);
	dst[cur + n] = '\0';
	return dst;
}

static char *
thp_strncpy_chk2(char *dst, const char *src, size_t n, size_t dstlen, size_t srclen)
{
	(void)srclen;
	if (dst == NULL || src == NULL) {
		return dst;
	}
	size_t lim = (dstlen != 0u && dstlen != (size_t)-1 && n > dstlen) ? dstlen : n;
	return strncpy(dst, src, lim);
}

static int
thp_system_property_set(const char *key, const char *val)
{
	if (g_thp_verbose && key != NULL) {
		fprintf(stderr, "[redwood_thpd] prop_set %s=%s\n", key, val ? val : "");
	}
	return 0;
}

static size_t
thp_malloc_usable_size(void *ptr)
{
	if (ptr == NULL) {
		return 0u;
	}
#ifdef __APPLE__
	return malloc_size(ptr);
#else
	return 0u;
#endif
}

static int
thp_sched_setscheduler(pid_t pid, int policy, const void *param)
{
	(void)pid;
	(void)policy;
	(void)param;
#ifdef __APPLE__
	(void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
	return 0;
}

static int
thp_pthread_setschedparam(pthread_t tid, int policy, const void *param)
{
	(void)tid;
	(void)policy;
	(void)param;
	return 0;
}

static int
thp_system_noop(const char *cmd)
{
	if (g_thp_verbose && cmd != NULL) {
		fprintf(stderr, "[redwood_thpd] ignored system(\"%s\")\n", cmd);
	}
	return 0;
}

static void *
thp_shim_dlopen(const char *path, int flags)
{
	if (path == NULL) {
		return NULL;
	}
	/* Factory PC-tuning TCP server library libgdix_tsd.so is intentionally disabled */
	if (strstr(path, "libgdix_tsd.so") != NULL) {
		if (g_thp_verbose) {
			fprintf(stderr, "[redwood_thpd] skipping optional debug lib %s\n", path);
		}
		return NULL;
	}
	char remapped[512];
	const char *p = thp_shims_remap_path(path, remapped, sizeof(remapped));
	return bionic_shim_dlopen(p, flags);
}

/* ---- 7. Stock 472-byte touch report decoder (verified from zte_tpd.ko goodix_thp_input_agent_ioctl) ---- */

static inline uint32_t
rd_le32_u8(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

void
thp_shims_parse_report_472b(const uint8_t report[STOCK_THP_REPORT_BYTES],
    struct nxthp_touch_batch *out)
{
	memset(out, 0, sizeof(*out));
	if (report == NULL) {
		out->all_up = 1u;
		return;
	}
	if (report[STOCK_THP_OFF_ALL_UP] == 1u) {
		out->all_up = 1u;
		out->count = 0u;
		return;
	}
	uint32_t n = 0u;
	for (uint32_t slot = 0u; slot < NX789J_THP_MAX_CONTACTS; slot++) {
		const uint8_t *p = report + slot * STOCK_THP_SLOT_STRIDE;
		if (p[0x01] == 0u) {
			continue;
		}
		uint32_t x = rd_le32_u8(p + 0x04);
		uint32_t y = rd_le32_u8(p + 0x08);
		uint32_t major = rd_le32_u8(p + 0x1c);
		if (major > 65535u) {
			major = 65535u;
		}
		out->pts[n].x = x;
		out->pts[n].y = y;
		out->pts[n].major = (uint16_t)major;
		out->pts[n].slot = (uint8_t)slot;
		out->pts[n].active = 1u;
		n++;
	}
	out->count = n;
	out->all_up = (n == 0u) ? 1u : 0u;
}

/* ---- 8. Register THP overrides on top of bionic_shims_register() ---- */

int
thp_shims_register(bionic_elf_ctx_t *ctx, const char *base_dir, bool verbose)
{
	if (ctx == NULL) {
		return -1;
	}
	if (base_dir != NULL && base_dir[0] != '\0') {
		snprintf(g_base_dir, sizeof(g_base_dir), "%s", base_dir);
		size_t n = strlen(g_base_dir);
		while (n > 1u && g_base_dir[n - 1u] == '/') {
			g_base_dir[--n] = '\0';
		}
	}
	g_thp_verbose = verbose;

#define ADD_THP(name, fn) \
	do { \
		if (bionic_elf_add_shim(ctx, (name), (void *)(uintptr_t)(fn), BIONIC_SHIM_CORE) != 0) \
			return -1; \
	} while (0)

	/* Device, path, mmap, non-variadic AAPCS64 ioctl, timerfd & dirent overrides */
	ADD_THP("open",                   thp_shim_open);
	ADD_THP("__open_2",               thp_shim_open_2);
	ADD_THP("fopen",                  thp_shim_fopen);
	ADD_THP("access",                 thp_shim_access);
	ADD_THP("mkdir",                  thp_shim_mkdir);
	ADD_THP("mkfifo",                 thp_shim_mkfifo);
	ADD_THP("chmod",                  thp_shim_chmod);
	ADD_THP("unlink",                 thp_shim_unlink);
	ADD_THP("remove",                 thp_shim_remove);
	ADD_THP("rename",                 thp_shim_rename);
	ADD_THP("stat",                   thp_shim_stat);
	ADD_THP("mmap",                   thp_shim_mmap);
	ADD_THP("munmap",                 thp_shim_munmap);
	ADD_THP("ioctl",                  thp_shim_ioctl);
	ADD_THP("read",                   thp_shim_read);
	ADD_THP("__read_chk",             thp_shim_read_chk);
	ADD_THP("close",                  thp_shim_close);
	ADD_THP("timerfd_create",         thp_shim_timerfd_create);
	ADD_THP("timerfd_settime",        thp_shim_timerfd_settime);
	ADD_THP("opendir",                thp_shim_opendir);
	ADD_THP("readdir",                thp_shim_readdir);
	ADD_THP("closedir",               thp_shim_closedir);
	ADD_THP("dlopen",                 thp_shim_dlopen);
	ADD_THP("strerror",               thp_shim_strerror);

	/* Unnamed POSIX semaphores (16-byte Bionic sem_t overlay) */
	ADD_THP("sem_init",               thp_shim_sem_init);
	ADD_THP("sem_wait",               thp_shim_sem_wait);
	ADD_THP("sem_post",               thp_shim_sem_post);
	ADD_THP("sem_destroy",            thp_shim_sem_destroy);

	/* Missing Bionic fortify / utility symbols */
	ADD_THP("__strcpy_chk",           thp_strcpy_chk);
	ADD_THP("__strcat_chk",           thp_strcat_chk);
	ADD_THP("__strncat_chk",          thp_strncat_chk);
	ADD_THP("__strncpy_chk2",         thp_strncpy_chk2);
	ADD_THP("__system_property_set",  thp_system_property_set);
	ADD_THP("malloc_usable_size",     thp_malloc_usable_size);
	ADD_THP("sched_setscheduler",     thp_sched_setscheduler);
	ADD_THP("pthread_setschedparam",  thp_pthread_setschedparam);
	ADD_THP("sleep",                  sleep);
	ADD_THP("strncasecmp",            strncasecmp);
	ADD_THP("strncat",                strncat);
	ADD_THP("system",                 thp_system_noop);

#undef ADD_THP
	return 0;
}
