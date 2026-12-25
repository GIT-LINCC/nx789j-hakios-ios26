// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Bionic-to-Darwin ABI shim layer for AArch64 Android 3A / PDLib / libc++ / OpenCV3A .so binaries.
 *
 * Critical cross-ABI differences handled explicitly:
 *  - Bionic sizeof(pthread_mutex_t)=40 vs Darwin 64 -> 16-byte pointer overlay inside Bionic slot
 *  - Bionic sizeof(pthread_cond_t)=48  vs Darwin 48 -> 16-byte pointer overlay (handles static {0})
 *  - Bionic sizeof(pthread_key_t)=4    vs Darwin 8  -> safe 32-bit int cast without 4B overrun
 *  - Bionic CLOCK_MONOTONIC=1 / BOOTTIME=7 vs Darwin 6 / 8
 *  - Bionic O_CREAT/O_TRUNC/O_NONBLOCK/O_CLOEXEC flags vs Darwin BSD O_* flags
 *  - Bionic __errno() -> Darwin __error(); Bionic sincos/sincosf, __*_chk, __cfi_slowpath
 *  - Native libcamxcommonutils.so (CamX::Mutex/Log/OsUtils/CamxCalloc/CamxFree) implementation
 *  - Fallback com.qti.stats.common.so stubs (automatically overridden if real .so is loaded)
 */
#if !defined(__APPLE__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "bionic_shims.h"
#include "bionic_cxa_guard.h"

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <locale.h>
#include <pwd.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>
#ifdef __APPLE__
#include <xlocale.h>
#endif

static bionic_elf_ctx_t *g_shim_ctx = NULL;
static int g_camx_log_level = 1; /* 0=silent, 1=error/warn, 2=all */

static FILE *g_bionic_stdin = NULL;
static FILE *g_bionic_stdout = NULL;
static FILE *g_bionic_stderr = NULL;
/* Legacy Bionic ARM64 __sF[3] (3 x 152B struct __sFILE) referenced via GLOB_DAT by libopencv.so */
#define BIONIC_SF_ELEM_BYTES 152u
static uint8_t g_bionic_sF[3u * BIONIC_SF_ELEM_BYTES];

static FILE *
bionic_norm_fp(FILE *fp)
{
	if (fp == (FILE *)(void *)(g_bionic_sF + 0u * BIONIC_SF_ELEM_BYTES)) return stdin;
	if (fp == (FILE *)(void *)(g_bionic_sF + 1u * BIONIC_SF_ELEM_BYTES)) return stdout;
	if (fp == (FILE *)(void *)(g_bionic_sF + 2u * BIONIC_SF_ELEM_BYTES)) return stderr;
	return fp;
}

void
bionic_shims_set_camx_log(int level)
{
	g_camx_log_level = level;
}

/* ---- 1. Safe Bionic pthread_mutex_t (40B) / pthread_cond_t (48B) / pthread_key_t (4B) ---- */
#define BIONIC_MTX_MAGIC  0x424d5458u /* "BMTX" */
#define BIONIC_CND_MAGIC  0x42434e44u /* "BCND" */
#define BIONIC_MUTEX_NORMAL     0u
#define BIONIC_MUTEX_RECURSIVE  1u
#define BIONIC_MUTEX_ERRORCHECK 2u

struct bionic_mutex_slot {
	uint32_t         init_word; /* Bionic static initializer puts 0 or 0x4000 (recursive) here */
	uint32_t         magic;
	pthread_mutex_t *real;
};

struct bionic_cond_slot {
	uint32_t        init_word;
	uint32_t        magic;
	pthread_cond_t *real;
};

static pthread_mutex_t g_bionic_init_mtx = PTHREAD_MUTEX_INITIALIZER;

static pthread_mutex_t *
bionic_mutex_ensure(void *vm)
{
	struct bionic_mutex_slot *s = (struct bionic_mutex_slot *)vm;
	if (__atomic_load_n(&s->magic, __ATOMIC_ACQUIRE) == BIONIC_MTX_MAGIC && s->real != NULL) {
		return s->real;
	}
	pthread_mutex_lock(&g_bionic_init_mtx);
	if (s->magic != BIONIC_MTX_MAGIC || s->real == NULL) {
		pthread_mutex_t *m = calloc(1, sizeof(pthread_mutex_t));
		pthread_mutexattr_t attr;
		pthread_mutexattr_init(&attr);
		uint32_t w = s->init_word;
		if ((w & 0xc000u) == 0x4000u) {
			pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
		} else if ((w & 0xc000u) == 0x8000u) {
			pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_ERRORCHECK);
		} else {
			pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_NORMAL);
		}
		pthread_mutex_init(m, &attr);
		pthread_mutexattr_destroy(&attr);
		s->real = m;
		__atomic_store_n(&s->magic, BIONIC_MTX_MAGIC, __ATOMIC_RELEASE);
	}
	pthread_mutex_t *ret = s->real;
	pthread_mutex_unlock(&g_bionic_init_mtx);
	return ret;
}

static int
bionic_pthread_mutexattr_init(uint32_t *attr)
{
	if (attr == NULL) return EINVAL;
	*attr = BIONIC_MUTEX_NORMAL;
	return 0;
}

static int
bionic_pthread_mutexattr_destroy(uint32_t *attr)
{
	(void)attr;
	return 0;
}

static int
bionic_pthread_mutexattr_settype(uint32_t *attr, int type)
{
	if (attr == NULL) return EINVAL;
	*attr = (uint32_t)type;
	return 0;
}

static int
bionic_pthread_mutex_init(void *vm, const uint32_t *attr)
{
	if (vm == NULL) return EINVAL;
	struct bionic_mutex_slot *s = (struct bionic_mutex_slot *)vm;
	memset(s, 0, sizeof(*s));
	pthread_mutex_t *m = calloc(1, sizeof(pthread_mutex_t));
	if (m == NULL) return ENOMEM;
	pthread_mutexattr_t da;
	pthread_mutexattr_init(&da);
	uint32_t btype = attr ? *attr : BIONIC_MUTEX_NORMAL;
	if (btype == BIONIC_MUTEX_RECURSIVE) {
		pthread_mutexattr_settype(&da, PTHREAD_MUTEX_RECURSIVE);
	} else if (btype == BIONIC_MUTEX_ERRORCHECK) {
		pthread_mutexattr_settype(&da, PTHREAD_MUTEX_ERRORCHECK);
	} else {
		pthread_mutexattr_settype(&da, PTHREAD_MUTEX_NORMAL);
	}
	int rc = pthread_mutex_init(m, &da);
	pthread_mutexattr_destroy(&da);
	if (rc != 0) {
		free(m);
		return rc;
	}
	s->real = m;
	__atomic_store_n(&s->magic, BIONIC_MTX_MAGIC, __ATOMIC_RELEASE);
	return 0;
}

static int
bionic_pthread_mutex_destroy(void *vm)
{
	if (vm == NULL) return EINVAL;
	struct bionic_mutex_slot *s = (struct bionic_mutex_slot *)vm;
	if (__atomic_load_n(&s->magic, __ATOMIC_ACQUIRE) == BIONIC_MTX_MAGIC && s->real != NULL) {
		pthread_mutex_t *m = s->real;
		s->real = NULL;
		__atomic_store_n(&s->magic, 0, __ATOMIC_RELEASE);
		int rc = pthread_mutex_destroy(m);
		free(m);
		return rc;
	}
	return 0;
}

static int bionic_pthread_mutex_lock(void *vm)    { return pthread_mutex_lock(bionic_mutex_ensure(vm)); }
static int bionic_pthread_mutex_trylock(void *vm) { return pthread_mutex_trylock(bionic_mutex_ensure(vm)); }
static int bionic_pthread_mutex_unlock(void *vm)  { return pthread_mutex_unlock(bionic_mutex_ensure(vm)); }

static pthread_cond_t *
bionic_cond_ensure(void *vc)
{
	struct bionic_cond_slot *s = (struct bionic_cond_slot *)vc;
	if (__atomic_load_n(&s->magic, __ATOMIC_ACQUIRE) == BIONIC_CND_MAGIC && s->real != NULL) {
		return s->real;
	}
	pthread_mutex_lock(&g_bionic_init_mtx);
	if (s->magic != BIONIC_CND_MAGIC || s->real == NULL) {
		pthread_cond_t *c = calloc(1, sizeof(pthread_cond_t));
		pthread_cond_init(c, NULL);
		s->real = c;
		__atomic_store_n(&s->magic, BIONIC_CND_MAGIC, __ATOMIC_RELEASE);
	}
	pthread_cond_t *ret = s->real;
	pthread_mutex_unlock(&g_bionic_init_mtx);
	return ret;
}

static int
bionic_pthread_cond_init(void *vc, const void *attr)
{
	(void)attr;
	if (vc == NULL) return EINVAL;
	struct bionic_cond_slot *s = (struct bionic_cond_slot *)vc;
	memset(s, 0, sizeof(*s));
	pthread_cond_t *c = calloc(1, sizeof(pthread_cond_t));
	if (c == NULL) return ENOMEM;
	int rc = pthread_cond_init(c, NULL);
	if (rc != 0) {
		free(c);
		return rc;
	}
	s->real = c;
	__atomic_store_n(&s->magic, BIONIC_CND_MAGIC, __ATOMIC_RELEASE);
	return 0;
}

static int
bionic_pthread_cond_destroy(void *vc)
{
	if (vc == NULL) return EINVAL;
	struct bionic_cond_slot *s = (struct bionic_cond_slot *)vc;
	if (__atomic_load_n(&s->magic, __ATOMIC_ACQUIRE) == BIONIC_CND_MAGIC && s->real != NULL) {
		pthread_cond_t *c = s->real;
		s->real = NULL;
		__atomic_store_n(&s->magic, 0, __ATOMIC_RELEASE);
		int rc = pthread_cond_destroy(c);
		free(c);
		return rc;
	}
	return 0;
}

static int bionic_pthread_cond_signal(void *vc)    { return pthread_cond_signal(bionic_cond_ensure(vc)); }
static int bionic_pthread_cond_broadcast(void *vc) { return pthread_cond_broadcast(bionic_cond_ensure(vc)); }
static int bionic_pthread_cond_wait(void *vc, void *vm) { return pthread_cond_wait(bionic_cond_ensure(vc), bionic_mutex_ensure(vm)); }
static int bionic_pthread_cond_timedwait(void *vc, void *vm, const struct timespec *ts) { return pthread_cond_timedwait(bionic_cond_ensure(vc), bionic_mutex_ensure(vm), ts); }

static int
bionic_pthread_key_create(int *bkey, void (*dtor)(void *))
{
	pthread_key_t dk = 0;
	int rc = pthread_key_create(&dk, dtor);
	if (rc == 0 && bkey != NULL) {
		*bkey = (int)dk;
	}
	return rc;
}

static int   bionic_pthread_key_delete(int bkey) { return pthread_key_delete((pthread_key_t)(unsigned int)bkey); }
static void *bionic_pthread_getspecific(int bkey) { return pthread_getspecific((pthread_key_t)(unsigned int)bkey); }
static int   bionic_pthread_setspecific(int bkey, const void *v) { return pthread_setspecific((pthread_key_t)(unsigned int)bkey, v); }

/* ---- 1b. Safe Bionic pthread_rwlock_t (56B) & pthread_attr_t (48B) overlays ---- */
#define BIONIC_RWL_MAGIC  0x4252574cu /* "BRWL" */
#define BIONIC_ATTR_MAGIC 0x42415452u /* "BATR" */

struct bionic_rwlock_slot {
	uint32_t          init_word;
	uint32_t          magic;
	pthread_rwlock_t *real;
};

struct bionic_pthread_attr_slot {
	uint32_t magic;
	uint32_t pad;
	void    *stack_base;
	size_t   stack_size;
};

static pthread_rwlock_t *
bionic_rwlock_ensure(void *vrw)
{
	struct bionic_rwlock_slot *s = (struct bionic_rwlock_slot *)vrw;
	if (__atomic_load_n(&s->magic, __ATOMIC_ACQUIRE) == BIONIC_RWL_MAGIC && s->real != NULL) {
		return s->real;
	}
	pthread_mutex_lock(&g_bionic_init_mtx);
	if (s->magic != BIONIC_RWL_MAGIC || s->real == NULL) {
		pthread_rwlock_t *rw = calloc(1, sizeof(pthread_rwlock_t));
		if (rw != NULL) {
			pthread_rwlock_init(rw, NULL);
			s->real = rw;
			__atomic_store_n(&s->magic, BIONIC_RWL_MAGIC, __ATOMIC_RELEASE);
		}
	}
	pthread_rwlock_t *ret = s->real;
	pthread_mutex_unlock(&g_bionic_init_mtx);
	return ret;
}

int
bionic_shim_pthread_rwlock_init(void *vrw, const void *attr)
{
	(void)attr;
	if (vrw == NULL) return EINVAL;
	struct bionic_rwlock_slot *s = (struct bionic_rwlock_slot *)vrw;
	memset(s, 0, sizeof(*s));
	return bionic_rwlock_ensure(vrw) != NULL ? 0 : ENOMEM;
}

int
bionic_shim_pthread_rwlock_destroy(void *vrw)
{
	if (vrw == NULL) return EINVAL;
	struct bionic_rwlock_slot *s = (struct bionic_rwlock_slot *)vrw;
	if (__atomic_load_n(&s->magic, __ATOMIC_ACQUIRE) == BIONIC_RWL_MAGIC && s->real != NULL) {
		pthread_rwlock_t *rw = s->real;
		s->real = NULL;
		__atomic_store_n(&s->magic, 0u, __ATOMIC_RELEASE);
		int rc = pthread_rwlock_destroy(rw);
		free(rw);
		return rc;
	}
	return 0;
}

int
bionic_shim_pthread_rwlock_rdlock(void *vrw)
{
	if (vrw == NULL) return EINVAL;
	pthread_rwlock_t *rw = bionic_rwlock_ensure(vrw);
	return rw != NULL ? pthread_rwlock_rdlock(rw) : ENOMEM;
}

int
bionic_shim_pthread_rwlock_wrlock(void *vrw)
{
	if (vrw == NULL) return EINVAL;
	pthread_rwlock_t *rw = bionic_rwlock_ensure(vrw);
	return rw != NULL ? pthread_rwlock_wrlock(rw) : ENOMEM;
}

int
bionic_shim_pthread_rwlock_unlock(void *vrw)
{
	if (vrw == NULL) return EINVAL;
	pthread_rwlock_t *rw = bionic_rwlock_ensure(vrw);
	return rw != NULL ? pthread_rwlock_unlock(rw) : EINVAL;
}

int
bionic_shim_pthread_attr_init(void *vattr)
{
	if (vattr == NULL) return EINVAL;
	struct bionic_pthread_attr_slot *a = (struct bionic_pthread_attr_slot *)vattr;
	memset(a, 0, sizeof(*a));
	a->magic = BIONIC_ATTR_MAGIC;
	a->stack_base = NULL;
	a->stack_size = 2u * 1024u * 1024u;
	return 0;
}

int
bionic_shim_pthread_attr_destroy(void *vattr)
{
	if (vattr == NULL) return EINVAL;
	struct bionic_pthread_attr_slot *a = (struct bionic_pthread_attr_slot *)vattr;
	a->magic = 0u;
	return 0;
}

int
bionic_shim_pthread_attr_setstacksize(void *vattr, size_t stacksize)
{
	if (vattr == NULL || stacksize < 16384u) return EINVAL;
	struct bionic_pthread_attr_slot *a = (struct bionic_pthread_attr_slot *)vattr;
	a->magic = BIONIC_ATTR_MAGIC;
	a->stack_size = stacksize;
	return 0;
}

int
bionic_shim_pthread_attr_getstack(const void *vattr, void **stackaddr, size_t *stacksize)
{
	if (vattr == NULL) return EINVAL;
	const struct bionic_pthread_attr_slot *a = (const struct bionic_pthread_attr_slot *)vattr;
	if (a->magic != BIONIC_ATTR_MAGIC) {
		if (stackaddr != NULL) *stackaddr = NULL;
		if (stacksize != NULL) *stacksize = 2u * 1024u * 1024u;
		return 0;
	}
	if (stackaddr != NULL) *stackaddr = a->stack_base;
	if (stacksize != NULL) *stacksize = a->stack_size;
	return 0;
}

int
bionic_shim_pthread_getattr_np(pthread_t thread, void *vattr)
{
	if (vattr == NULL) return EINVAL;
	struct bionic_pthread_attr_slot *a = (struct bionic_pthread_attr_slot *)vattr;
	memset(a, 0, sizeof(*a));
	a->magic = BIONIC_ATTR_MAGIC;
#ifdef __APPLE__
	size_t sz = pthread_get_stacksize_np(thread);
	void *top = pthread_get_stackaddr_np(thread);
	if (sz == 0u) sz = 2u * 1024u * 1024u;
	a->stack_size = sz;
	a->stack_base = (top != NULL) ? (void *)((uintptr_t)top - sz) : NULL;
	return 0;
#else
	pthread_attr_t host_attr;
	if (pthread_getattr_np(thread, &host_attr) != 0) {
		a->stack_size = 2u * 1024u * 1024u;
		a->stack_base = NULL;
		return 0;
	}
	void *base = NULL;
	size_t sz = 0u;
	(void)pthread_attr_getstack(&host_attr, &base, &sz);
	pthread_attr_destroy(&host_attr);
	a->stack_base = base;
	a->stack_size = sz ? sz : (2u * 1024u * 1024u);
	return 0;
#endif
}

static int
bionic_pthread_create(pthread_t *th, const void *battr, void *(*fn)(void *), void *arg)
{
	size_t req_stack = 2u * 1024u * 1024u;
	if (battr != NULL) {
		const struct bionic_pthread_attr_slot *a = (const struct bionic_pthread_attr_slot *)battr;
		if (a->magic == BIONIC_ATTR_MAGIC && a->stack_size > req_stack) {
			req_stack = (a->stack_size <= 8u * 1024u * 1024u) ? a->stack_size : (8u * 1024u * 1024u);
		}
	}
	pthread_attr_t da;
	pthread_attr_init(&da);
	pthread_attr_setstacksize(&da, req_stack);
	int rc = pthread_create(th, &da, fn, arg);
	pthread_attr_destroy(&da);
	return rc;
}

/* Bionic sizeof(pthread_once_t) == 4 (int32_t) vs Darwin 16 bytes -> MUST NOT bind Darwin pthread_once directly! */
static pthread_mutex_t g_bionic_once_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_bionic_once_cnd = PTHREAD_COND_INITIALIZER;

int
bionic_shim_pthread_once(int32_t *once_control, void (*init_routine)(void))
{
	if (once_control == NULL || init_routine == NULL) {
		return EINVAL;
	}
	if (__atomic_load_n(once_control, __ATOMIC_ACQUIRE) == 2) {
		return 0;
	}
	pthread_mutex_lock(&g_bionic_once_mtx);
	for (;;) {
		int32_t st = __atomic_load_n(once_control, __ATOMIC_ACQUIRE);
		if (st == 2) {
			pthread_mutex_unlock(&g_bionic_once_mtx);
			return 0;
		}
		if (st == 0) {
			__atomic_store_n(once_control, 1, __ATOMIC_RELEASE);
			pthread_mutex_unlock(&g_bionic_once_mtx);
			init_routine();
			pthread_mutex_lock(&g_bionic_once_mtx);
			__atomic_store_n(once_control, 2, __ATOMIC_RELEASE);
			pthread_cond_broadcast(&g_bionic_once_cnd);
			pthread_mutex_unlock(&g_bionic_once_mtx);
			return 0;
		}
		pthread_cond_wait(&g_bionic_once_cnd, &g_bionic_once_mtx);
	}
}

/* Bionic pthread_setname_np takes 2 args (pthread_t, const char *); Darwin takes 1 arg (const char *). */
static int
bionic_pthread_setname_np(pthread_t tid, const char *name)
{
	if (name == NULL) {
		return EINVAL;
	}
#ifdef __APPLE__
	(void)tid;
	return pthread_setname_np(name);
#else
	return pthread_setname_np(tid, name);
#endif
}

/* ---- 2. Bionic clock / open / fcntl / auxval / fortify / math / cxa / android shims ---- */
static int
bionic_clock_gettime(int bclk, struct timespec *ts)
{
	clockid_t dclk = CLOCK_MONOTONIC;
	switch (bclk) {
	case 0: dclk = CLOCK_REALTIME; break;
	case 1: dclk = CLOCK_MONOTONIC; break;
	case 2: dclk = CLOCK_PROCESS_CPUTIME_ID; break;
	case 3: dclk = CLOCK_THREAD_CPUTIME_ID; break;
	case 4: /* CLOCK_MONOTONIC_RAW */
	case 6: /* CLOCK_MONOTONIC_COARSE */
		dclk = CLOCK_MONOTONIC_RAW; break;
	case 7: /* CLOCK_BOOTTIME */
#ifdef __APPLE__
		dclk = CLOCK_UPTIME_RAW; break;
#else
		dclk = CLOCK_BOOTTIME; break;
#endif
	default:
		dclk = CLOCK_MONOTONIC; break;
	}
	return clock_gettime(dclk, ts);
}

static int
translate_bionic_oflags(int bf)
{
	int df = bf & 3; /* O_RDONLY=0, O_WRONLY=1, O_RDWR=2 match on Linux & Darwin */
	if (bf & 0100)     df |= O_CREAT;
	if (bf & 0200)     df |= O_EXCL;
	if (bf & 01000)    df |= O_TRUNC;
	if (bf & 02000)    df |= O_APPEND;
	if (bf & 04000)    df |= O_NONBLOCK;
	if (bf & 02000000) df |= O_CLOEXEC;
	return df;
}

static int
translate_darwin_to_bionic_oflags(int df)
{
	int bf = df & 3;
	if (df & O_CREAT)    bf |= 0100;
	if (df & O_EXCL)     bf |= 0200;
	if (df & O_TRUNC)    bf |= 01000;
	if (df & O_APPEND)   bf |= 02000;
	if (df & O_NONBLOCK) bf |= 04000;
	if (df & O_CLOEXEC)  bf |= 02000000;
	return bf;
}

const char *
bionic_shim_resolve_vendor_path_in_dir(const char *path, const char *search_dir,
    char *out_buf, size_t out_sz)
{
	if (path == NULL || path[0] == '\0') {
		return path;
	}
	struct stat st;
	if (stat(path, &st) == 0) {
		return path;
	}
	if (search_dir == NULL || search_dir[0] == '\0' || out_buf == NULL || out_sz < 8u) {
		return path;
	}
	if (strncmp(path, "/vendor/", 8u) != 0 &&
	    strncmp(path, "/odm/", 5u) != 0 &&
	    strncmp(path, "vendor/", 7u) != 0) {
		return path;
	}
	const char *base = strrchr(path, '/');
	base = (base != NULL) ? (base + 1) : path;
	if (base[0] == '\0') {
		return path;
	}
	int n = snprintf(out_buf, out_sz, "%s/%s", search_dir, base);
	if (n > 0 && (size_t)n < out_sz && stat(out_buf, &st) == 0) {
		return out_buf;
	}
	return path;
}

const char *
bionic_shim_remap_path(const char *path, char *buf, size_t buf_sz)
{
	if (path == NULL || buf == NULL || buf_sz < 32u) return path;
	static const char k_cache_pfx[] = "/data/vendor/camera/";
	if (strcmp(path, "/data/vendor/camera") == 0 ||
	    strcmp(path, k_cache_pfx) == 0) {
#ifdef __APPLE__
		snprintf(buf, buf_sz, "/private/var/tmp");
#else
		snprintf(buf, buf_sz, "/tmp");
#endif
		return buf;
	}
	if (strncmp(path, k_cache_pfx, sizeof(k_cache_pfx) - 1u) == 0) {
		const char *rest = path + (sizeof(k_cache_pfx) - 1u);
#ifdef __APPLE__
		snprintf(buf, buf_sz, "/private/var/tmp/mfnr_cache_%s", rest);
#else
		snprintf(buf, buf_sz, "/tmp/mfnr_cache_%s", rest);
#endif
		return buf;
	}
	static const char k_local_tmp[] = "/data/local/tmp/";
	if (strncmp(path, k_local_tmp, sizeof(k_local_tmp) - 1u) == 0) {
		const char *rest = path + (sizeof(k_local_tmp) - 1u);
#ifdef __APPLE__
		snprintf(buf, buf_sz, "/private/var/tmp/%s", rest);
#else
		snprintf(buf, buf_sz, "/tmp/%s", rest);
#endif
		return buf;
	}
	static const char k_etc_pfx[] = "/vendor/etc/camera/";
	if (strncmp(path, k_etc_pfx, sizeof(k_etc_pfx) - 1u) == 0 &&
	    g_shim_ctx != NULL && g_shim_ctx->search_dir[0] != '\0') {
		const char *rest = path + (sizeof(k_etc_pfx) - 1u);
		struct stat st;
		snprintf(buf, buf_sz, "%s/etc_camera/%s", g_shim_ctx->search_dir, rest);
		if (stat(buf, &st) == 0) {
			return buf;
		}
		char flat[512];
		snprintf(flat, sizeof(flat), "%s/%s", g_shim_ctx->search_dir, rest);
		if (stat(flat, &st) == 0) {
			snprintf(buf, buf_sz, "%s", flat);
			return buf;
		}
		return buf;
	}
	if (g_shim_ctx != NULL && g_shim_ctx->search_dir[0] != '\0') {
		return bionic_shim_resolve_vendor_path_in_dir(path, g_shim_ctx->search_dir, buf, buf_sz);
	}
	return path;
}

static const char *
bionic_remap_path_for_fopen(const char *path, const char *mode, char *remapped, size_t remapped_sz)
{
	if (path == NULL || mode == NULL) return path;
	if (mode[0] == 'r') {
		return bionic_shim_remap_path(path, remapped, remapped_sz);
	}
	/* Write/append modes may remap writable Android temp/cache dirs, but NEVER overwrite /redwood/fw/cam3a */
	if (strncmp(path, "/data/vendor/camera/", 20u) == 0 ||
	    strcmp(path, "/data/vendor/camera") == 0 ||
	    strncmp(path, "/data/local/tmp/", 16u) == 0) {
		return bionic_shim_remap_path(path, remapped, remapped_sz);
	}
	return path;
}

/* Wave 22: Defense-in-depth Stock Qualcomm debug dump interceptor + startup cleaner.
 * Binary-verified in libcamxofehwl.so @ 0xbe9d0..0xbea8c, libofestriping.so @ 0x24660..0x24724 /
 * 0x21a1c..0x21a4c, and libipebpsstriping.so:
 *   - If fopen() returns NULL, libofestriping.so returns rc=1 and FAILS sl_v2_run_striping!
 *   - Redirecting write-mode dump opens to /dev/null returns a valid FILE* or fd with 0 disk bytes
 *     and 0 impact on Stock OFE/IPE striping output.
 *   - Debug opt-in: CAM3AD_ALLOW_STRIPING_DUMP=1 disables interception. */
static uint64_t g_stock_dump_suppressed = 0ULL;

static bool
bionic_striping_dump_allowed(void)
{
	const char *env = getenv("CAM3AD_ALLOW_STRIPING_DUMP");
	return (env != NULL && env[0] == '1' && env[1] == '\0');
}

static bool
bionic_has_pfx_sfx(const char *base, size_t len, const char *pfx, size_t pfx_len,
    const char *sfx, size_t sfx_len)
{
	return (len > pfx_len + sfx_len &&
	    strncmp(base, pfx, pfx_len) == 0 &&
	    strcmp(base + len - sfx_len, sfx) == 0);
}

bool
bionic_shim_is_stock_debug_dump_path(const char *path)
{
	if (path == NULL || path[0] == '\0') return false;
	const char *slash = strrchr(path, '/');
	const char *base = (slash != NULL) ? (slash + 1) : path;
	size_t len = strlen(base);
	if (len <= 13u) return false;

	if (len > 4u && strcmp(base + len - 4u, ".txt") == 0) {
		if (bionic_has_pfx_sfx(base, len, "StripingDump_", 13u, ".txt", 4u) ||
		    bionic_has_pfx_sfx(base, len, "StripingLog_", 12u, ".txt", 4u) ||
		    bionic_has_pfx_sfx(base, len, "OFEBLMemoryDump_", 16u, ".txt", 4u) ||
		    bionic_has_pfx_sfx(base, len, "OFECLKBW_", 9u, ".txt", 4u) ||
		    bionic_has_pfx_sfx(base, len, "IpeStripingLibOutput_", 21u, ".txt", 4u) ||
		    bionic_has_pfx_sfx(base, len, "BpsStripingLibOutput_", 21u, ".txt", 4u) ||
		    bionic_has_pfx_sfx(base, len, "IpeFrameInput_", 14u, ".txt", 4u) ||
		    bionic_has_pfx_sfx(base, len, "BpsFrameInput_", 14u, ".txt", 4u)) {
			return true;
		}
	} else if (len > 4u && strcmp(base + len - 4u, ".log") == 0) {
		if (bionic_has_pfx_sfx(base, len, "GeoLib_CalcFrame_", 17u, ".log", 4u) ||
		    bionic_has_pfx_sfx(base, len, "GeoLib_Init_", 12u, ".log", 4u)) {
			return true;
		}
	} else if (len > 4u && strcmp(base + len - 4u, ".csv") == 0) {
		if (bionic_has_pfx_sfx(base, len, "stripingDimDump_", 16u, ".csv", 4u) ||
		    bionic_has_pfx_sfx(base, len, "bps_stripingDimDump_", 20u, ".csv", 4u)) {
			return true;
		}
	} else if (len > 17u && strcmp(base + len - 17u, "_HWLDebugData.bin") == 0) {
		return true;
	}
	return false;
}

uint64_t
bionic_shim_stock_dump_suppressed_count(void)
{
	return __atomic_load_n(&g_stock_dump_suppressed, __ATOMIC_RELAXED);
}

void
bionic_shim_reset_stock_dump_suppressed_count(void)
{
	__atomic_store_n(&g_stock_dump_suppressed, 0ULL, __ATOMIC_RELAXED);
}

static bool
bionic_try_sink_stock_debug_dump_fp(const char *path, const char *mode, FILE **out_fp)
{
	if (out_fp != NULL) *out_fp = NULL;
	if (path == NULL || mode == NULL) return false;
	const bool is_write = (mode[0] == 'w' || mode[0] == 'a' || strchr(mode, '+') != NULL);
	if (!is_write || bionic_striping_dump_allowed() ||
	    !bionic_shim_is_stock_debug_dump_path(path)) {
		return false;
	}
	__atomic_add_fetch(&g_stock_dump_suppressed, 1ULL, __ATOMIC_RELAXED);
	if (out_fp != NULL) {
		*out_fp = fopen("/dev/null", (strchr(mode, '+') != NULL) ? "w+" : "w");
	}
	return true;
}

static int
bionic_try_sink_stock_debug_dump_fd(const char *path, int bflags)
{
	if (path == NULL) return -2;
	/* Only intercept write/create/truncate/append modes; leave pure O_RDONLY untouched. */
	if ((bflags & (3 | 0100 | 01000 | 02000)) == 0) return -2;
	if (bionic_striping_dump_allowed() || !bionic_shim_is_stock_debug_dump_path(path)) {
		return -2;
	}
	__atomic_add_fetch(&g_stock_dump_suppressed, 1ULL, __ATOMIC_RELAXED);
	int acc = ((bflags & 3) == 2) ? O_RDWR : O_WRONLY;
	if ((bflags & 02000000) != 0) acc |= O_CLOEXEC;
	return open("/dev/null", acc);
}

int
bionic_shim_cleanup_striping_dumps(const char *dir_path, uint32_t *out_removed, uint64_t *out_bytes)
{
	if (out_removed != NULL) *out_removed = 0u;
	if (out_bytes != NULL) *out_bytes = 0ULL;
	if (dir_path == NULL || dir_path[0] == '\0') return -EINVAL;

	int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dfd < 0) return -errno;
	DIR *dir = fdopendir(dfd);
	if (dir == NULL) {
		int saved = errno;
		close(dfd);
		return -saved;
	}

	uint32_t removed = 0u;
	uint64_t bytes = 0ULL;
	for (uint32_t scanned = 0u; scanned < 8192u; scanned++) {
		struct dirent *de = readdir(dir);
		if (de == NULL) break;
		const char *nm = de->d_name;
		size_t nlen = strlen(nm);
		/* Strict exact prefix + non-empty body + exact suffix (never touches .so/.bin/.xml/subdirs/symlinks). */
		if (nlen <= 17u || strchr(nm, '/') != NULL ||
		    strncmp(nm, "StripingDump_", 13u) != 0 ||
		    strcmp(nm + nlen - 4u, ".txt") != 0) {
			continue;
		}
		struct stat st;
		if (fstatat(dfd, nm, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
		if (!S_ISREG(st.st_mode)) continue;
		if (unlinkat(dfd, nm, 0) == 0) {
			removed++;
			if (st.st_size > 0) bytes += (uint64_t)st.st_size;
		}
	}
	closedir(dir);
	if (out_removed != NULL) *out_removed = removed;
	if (out_bytes != NULL) *out_bytes = bytes;
	return 0;
}

typedef struct {
	char     name[256];
	time_t   mtime;
	uint64_t size;
} bionic_mfnr_gc_ent_t;

static int
bionic_mfnr_gc_cmp(const void *a, const void *b)
{
	const bionic_mfnr_gc_ent_t *ea = (const bionic_mfnr_gc_ent_t *)a;
	const bionic_mfnr_gc_ent_t *eb = (const bionic_mfnr_gc_ent_t *)b;
	if (ea->mtime < eb->mtime) return -1;
	if (ea->mtime > eb->mtime) return 1;
	return strcmp(ea->name, eb->name);
}

int
bionic_shim_gc_mfnr_cache(const char *dir_path, uint64_t max_age_sec,
    uint32_t max_files, uint64_t max_total_bytes,
    uint32_t *out_removed, uint64_t *out_bytes)
{
	if (out_removed != NULL) *out_removed = 0u;
	if (out_bytes != NULL) *out_bytes = 0ULL;
	if (dir_path == NULL || dir_path[0] == '\0') return -EINVAL;

	int dfd = open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (dfd < 0) return -errno;
	DIR *dir = fdopendir(dfd);
	if (dir == NULL) {
		int saved = errno;
		close(dfd);
		return -saved;
	}

	enum { GC_TRACK_MAX = 256u, GC_SCAN_MAX = 4096u };
	static const char k_pfx[] = "mfnr_cache_";
	const size_t k_pfx_len = sizeof(k_pfx) - 1u;
	const time_t now_s = time(NULL);

	bionic_mfnr_gc_ent_t *ents = (bionic_mfnr_gc_ent_t *)calloc(GC_TRACK_MAX, sizeof(*ents));
	uint32_t tracked = 0u;
	uint64_t live_bytes = 0ULL;
	uint32_t removed = 0u;
	uint64_t rm_bytes = 0ULL;

	for (uint32_t scanned = 0u; scanned < GC_SCAN_MAX; scanned++) {
		struct dirent *de = readdir(dir);
		if (de == NULL) break;
		const char *nm = de->d_name;
		size_t nlen = strlen(nm);
		if (nlen <= k_pfx_len || nlen >= sizeof(ents[0].name) ||
		    strchr(nm, '/') != NULL ||
		    strncmp(nm, k_pfx, k_pfx_len) != 0) {
			continue;
		}
		struct stat st;
		if (fstatat(dfd, nm, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
		if (!S_ISREG(st.st_mode)) continue;
		uint64_t fsz = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;

		/* Pass 1: immediate TTL expiration */
		if (max_age_sec > 0ULL && now_s > (time_t)0 && st.st_mtime < now_s &&
		    (uint64_t)(now_s - st.st_mtime) >= max_age_sec) {
			if (unlinkat(dfd, nm, 0) == 0) {
				removed++;
				rm_bytes += fsz;
			}
			continue;
		}
		if (ents == NULL) {
			continue;
		}
		if (tracked < GC_TRACK_MAX) {
			memcpy(ents[tracked].name, nm, nlen + 1u);
			ents[tracked].mtime = st.st_mtime;
			ents[tracked].size = fsz;
			tracked++;
			live_bytes += fsz;
		} else {
			/* Bounded flood eviction (>256 surviving files): evict oldest immediately */
			uint32_t oldest = 0u;
			for (uint32_t j = 1u; j < GC_TRACK_MAX; j++) {
				if (ents[j].mtime < ents[oldest].mtime ||
				    (ents[j].mtime == ents[oldest].mtime &&
				     strcmp(ents[j].name, ents[oldest].name) < 0)) {
					oldest = j;
				}
			}
			if (st.st_mtime < ents[oldest].mtime ||
			    (st.st_mtime == ents[oldest].mtime && strcmp(nm, ents[oldest].name) <= 0)) {
				if (unlinkat(dfd, nm, 0) == 0) {
					removed++;
					rm_bytes += fsz;
				}
			} else {
				if (unlinkat(dfd, ents[oldest].name, 0) == 0) {
					removed++;
					rm_bytes += ents[oldest].size;
				}
				live_bytes = (live_bytes >= ents[oldest].size)
				    ? (live_bytes - ents[oldest].size) : 0ULL;
				memcpy(ents[oldest].name, nm, nlen + 1u);
				ents[oldest].mtime = st.st_mtime;
				ents[oldest].size = fsz;
				live_bytes += fsz;
			}
		}
	}

	/* Pass 2: enforce bounded count + total bytes ceiling (oldest mtime evicted first) */
	if (ents != NULL && tracked > 0u &&
	    (tracked > max_files || live_bytes > max_total_bytes)) {
		qsort(ents, tracked, sizeof(ents[0]), bionic_mfnr_gc_cmp);
		uint32_t live = tracked;
		for (uint32_t i = 0u; i < tracked && (live > max_files || live_bytes > max_total_bytes); i++) {
			if (unlinkat(dfd, ents[i].name, 0) == 0) {
				removed++;
				rm_bytes += ents[i].size;
			}
			live--;
			live_bytes = (live_bytes >= ents[i].size) ? (live_bytes - ents[i].size) : 0ULL;
		}
	}

	free(ents);
	closedir(dir);
	if (out_removed != NULL) *out_removed = removed;
	if (out_bytes != NULL) *out_bytes = rm_bytes;
	return 0;
}

static bool
bionic_resolve_group_gid(const char *group_name, gid_t *out_gid)
{
	if (out_gid == NULL || group_name == NULL || group_name[0] == '\0') {
		return false;
	}
	char buf[1024];
	struct group grp;
	struct group *gres = NULL;
	if (getgrnam_r(group_name, &grp, buf, sizeof(buf), &gres) == 0 && gres != NULL) {
		*out_gid = gres->gr_gid;
		return true;
	}
	struct passwd pwd;
	struct passwd *pres = NULL;
	if (getpwnam_r(group_name, &pwd, buf, sizeof(buf), &pres) == 0 && pres != NULL) {
		*out_gid = pres->pw_gid;
		return true;
	}
#ifdef __APPLE__
	if (strcmp(group_name, "mobile") == 0) {
		*out_gid = (gid_t)501u;
		return true;
	}
#endif
	return false;
}

int
bionic_shim_harden_shm_fd(int fd, mode_t mode, const char *group_name)
{
	if (fd < 0) return -EINVAL;
	struct stat st;
	if (fstat(fd, &st) != 0) return -errno;
	if (!S_ISREG(st.st_mode)) return -EINVAL;

	const mode_t target_mode = (mode != (mode_t)0) ? (mode & (mode_t)0777u) : (mode_t)0660u;
	if (geteuid() == 0) {
		gid_t gid = (gid_t)0;
		bool have_gid = bionic_resolve_group_gid(group_name, &gid);
		bool gid_ok = !have_gid;
		if (have_gid) {
			if (fchown(fd, (uid_t)-1, gid) == 0) {
				gid_ok = true;
			} else {
#ifdef __APPLE__
				fprintf(stderr,
				    "cam3ad: WARN shm fchown(gid=%u) failed errno=%d; keeping 0666 for cameracaptured\n",
				    (unsigned)gid, errno);
				if (fchmod(fd, (mode_t)0666u) != 0) return -errno;
				return 0;
#else
				gid_ok = false;
#endif
			}
		}
		(void)gid_ok;
		if (fchmod(fd, target_mode) != 0) return -errno;
		return 0;
	}

	if (fchmod(fd, target_mode) != 0) {
		int saved = errno;
		/* Unprivileged mobile client opening an existing root:mobile 0660 SHM gets EPERM on fchmod */
		if (saved == EPERM && (st.st_mode & (mode_t)0060u) == (mode_t)0060u) {
			return 0;
		}
		return -saved;
	}
	return 0;
}

static FILE *
bionic_fopen(const char *path, const char *mode)
{
	if (path == NULL || mode == NULL) return NULL;
	FILE *sink_fp = NULL;
	if (bionic_try_sink_stock_debug_dump_fp(path, mode, &sink_fp)) {
		return sink_fp;
	}
	const int vflags = (mode[0] == 'r' && strchr(mode, '+') == NULL) ? 0 : 2;
	int vfd = bionic_try_open_virtual_cpu_fd(path, vflags);
	if (vfd >= 0) {
		FILE *vf = fdopen(vfd, "r");
		if (vf != NULL) return vf;
		close(vfd);
		return NULL;
	}
	if (vfd == -1) return NULL;
	char remapped[512];
	const char *p = bionic_remap_path_for_fopen(path, mode, remapped, sizeof(remapped));
	return fopen(p, mode);
}

static int
bionic_access(const char *path, int amode)
{
	if (path == NULL) return -1;
	char remapped[512];
	const char *p = bionic_shim_remap_path(path, remapped, sizeof(remapped));
	return access(p, amode);
}

static int
bionic_mkdir(const char *path, mode_t mode)
{
	if (path == NULL) { errno = EINVAL; return -1; }
	char remapped[512];
	const char *p = bionic_shim_remap_path(path, remapped, sizeof(remapped));
	return mkdir(p, mode);
}

static int
bionic_remove(const char *path)
{
	if (path == NULL) { errno = EINVAL; return -1; }
	char remapped[512];
	const char *p = bionic_shim_remap_path(path, remapped, sizeof(remapped));
	return remove(p);
}

static int
bionic_rename(const char *oldpath, const char *newpath)
{
	if (oldpath == NULL || newpath == NULL) { errno = EINVAL; return -1; }
	char old_remapped[512];
	char new_remapped[512];
	const char *op = bionic_shim_remap_path(oldpath, old_remapped, sizeof(old_remapped));
	const char *np = bionic_shim_remap_path(newpath, new_remapped, sizeof(new_remapped));
	return rename(op, np);
}

/* Virtual read-only Linux procfs/sysfs responder for Android cpuinfo/XNNPACK inside libtensorflowlite_jni.so.
 * Strictly matches SM8750 NX789J (8 cores: 0-5 Perf + 6-7 Prime) and AT_HWCAP=0x3 (fp asimd, zero unsupported ISA). */
int
bionic_format_virtual_cpu_file(const char *path, char *buf, size_t cap)
{
	if (path == NULL || buf == NULL || cap < 32u) return -1;
	if (strcmp(path, "/sys/devices/system/cpu/kernel_max") == 0) {
		return snprintf(buf, cap, "7\n");
	}
	if (strcmp(path, "/sys/devices/system/cpu/possible") == 0 ||
	    strcmp(path, "/sys/devices/system/cpu/present") == 0 ||
	    strcmp(path, "/sys/devices/system/cpu/online") == 0) {
		return snprintf(buf, cap, "0-7\n");
	}
	if (strcmp(path, "/proc/cpuinfo") == 0) {
		size_t off = 0u;
		for (unsigned cpu = 0u; cpu < 8u; cpu++) {
			int n = snprintf(buf + off, cap - off,
			    "processor\t: %u\n"
			    "BogoMIPS\t: 38.40\n"
			    "Features\t: fp asimd\n"
			    "CPU implementer\t: 0x51\n"
			    "CPU architecture: 8\n"
			    "CPU variant\t: 0x0\n"
			    "CPU part\t: %s\n"
			    "CPU revision\t: 0\n\n",
			    cpu, (cpu < 6u) ? "0x001" : "0x002");
			if (n <= 0 || (size_t)n >= cap - off) return -1;
			off += (size_t)n;
		}
		return (int)off;
	}
	static const char kCpuPfx[] = "/sys/devices/system/cpu/cpu";
	const size_t pfx_len = sizeof(kCpuPfx) - 1u;
	if (strncmp(path, kCpuPfx, pfx_len) == 0 && path[pfx_len] >= '0' && path[pfx_len] <= '7' &&
	    path[pfx_len + 1u] == '/') {
		unsigned cpu = (unsigned)(path[pfx_len] - '0');
		const char *sub = path + pfx_len + 2u;
		if (strcmp(sub, "topology/physical_package_id") == 0) {
			return snprintf(buf, cap, "0\n");
		}
		if (strcmp(sub, "topology/core_siblings_list") == 0) {
			return snprintf(buf, cap, "%s\n", (cpu < 6u) ? "0-5" : "6-7");
		}
		if (strcmp(sub, "cpufreq/cpuinfo_min_freq") == 0) {
			return snprintf(buf, cap, "%s\n", (cpu < 6u) ? "384000" : "1017600");
		}
		if (strcmp(sub, "cpufreq/cpuinfo_max_freq") == 0) {
			return snprintf(buf, cap, "%s\n", (cpu < 6u) ? "3072000" : "3513600");
		}
	}
	return -1;
}

int
bionic_try_open_virtual_cpu_fd(const char *path, int bflags)
{
	if (path == NULL) return -2;
	if (strcmp(path, "/proc/cpuinfo") != 0 &&
	    strncmp(path, "/sys/devices/system/cpu/", 24u) != 0) {
		return -2;
	}
	char payload[2048];
	int len = bionic_format_virtual_cpu_file(path, payload, sizeof(payload));
	if (len <= 0 || (size_t)len >= sizeof(payload)) return -2;
	/* Fail-closed O_RDONLY guard: refuse O_WRONLY/O_RDWR/O_CREAT/O_TRUNC/O_APPEND with EROFS */
	if ((bflags & (3 | 0100 | 01000 | 02000)) != 0) {
		errno = EROFS;
		return -1;
	}
	int fds[2] = { -1, -1 };
	if (pipe(fds) != 0) return -1;
	(void)fcntl(fds[0], F_SETFD, FD_CLOEXEC);
	(void)fcntl(fds[1], F_SETFD, FD_CLOEXEC);
	size_t written = 0u;
	while (written < (size_t)len) {
		ssize_t w = write(fds[1], payload + written, (size_t)len - written);
		if (w < 0) {
			if (errno == EINTR) continue;
			int saved = errno;
			close(fds[1]);
			close(fds[0]);
			errno = saved;
			return -1;
		}
		written += (size_t)w;
	}
	close(fds[1]);
	return fds[0];
}

/* Non-variadic register-exact open/openat/fcntl (avoids Darwin ARM64 stack-vararg mismatch!) */
static int
bionic_open(const char *path, int bflags, int mode)
{
	if (path == NULL) { errno = EINVAL; return -1; }
	int sfd = bionic_try_sink_stock_debug_dump_fd(path, bflags);
	if (sfd != -2) return sfd;
	int vfd = bionic_try_open_virtual_cpu_fd(path, bflags);
	if (vfd != -2) return vfd;
	char remapped[512];
	const char *p = bionic_shim_remap_path(path, remapped, sizeof(remapped));
	int df = translate_bionic_oflags(bflags);
	return open(p, df, (df & O_CREAT) ? (mode_t)mode : (mode_t)0);
}

static int
bionic_open_2(const char *path, int bflags)
{
	if (path == NULL) { errno = EINVAL; return -1; }
	int sfd = bionic_try_sink_stock_debug_dump_fd(path, bflags);
	if (sfd != -2) return sfd;
	int vfd = bionic_try_open_virtual_cpu_fd(path, bflags);
	if (vfd != -2) return vfd;
	char remapped[512];
	const char *p = bionic_shim_remap_path(path, remapped, sizeof(remapped));
	return open(p, translate_bionic_oflags(bflags), 0);
}

static int
bionic_openat(int dirfd, const char *path, int bflags, int mode)
{
	if (path == NULL) { errno = EINVAL; return -1; }
	int sfd = bionic_try_sink_stock_debug_dump_fd(path, bflags);
	if (sfd != -2) return sfd;
	int vfd = bionic_try_open_virtual_cpu_fd(path, bflags);
	if (vfd != -2) return vfd;
	char remapped[512];
	const char *p = bionic_shim_remap_path(path, remapped, sizeof(remapped));
	int df = translate_bionic_oflags(bflags);
	return openat(dirfd, p, df, (df & O_CREAT) ? (mode_t)mode : (mode_t)0);
}

static int
bionic_fcntl(int fd, int bcmd, uintptr_t arg)
{
	switch (bcmd) {
	case 0: return fcntl(fd, F_DUPFD, (int)arg);
	case 1: return fcntl(fd, F_GETFD);
	case 2: return fcntl(fd, F_SETFD, (int)arg);
	case 3: {
		int df = fcntl(fd, F_GETFL);
		return (df >= 0) ? translate_darwin_to_bionic_oflags(df) : df;
	}
	case 4:    return fcntl(fd, F_SETFL, translate_bionic_oflags((int)arg));
	case 1030: return fcntl(fd, F_DUPFD_CLOEXEC, (int)arg);
	default:
		errno = ENOSYS;
		return -1;
	}
}

/* Exact 128-byte Android Bionic AArch64 struct stat (vs 144-byte Darwin arm64 struct stat) */
struct bionic_stat_aarch64 {
	uint64_t st_dev;         /* +0x00 */
	uint64_t st_ino;         /* +0x08 */
	uint32_t st_mode;        /* +0x10 */
	uint32_t st_nlink;       /* +0x14 */
	uint32_t st_uid;         /* +0x18 */
	uint32_t st_gid;         /* +0x1c */
	uint64_t st_rdev;        /* +0x20 */
	uint64_t __pad1;         /* +0x28 */
	int64_t  st_size;        /* +0x30 */
	int32_t  st_blksize;     /* +0x38 */
	int32_t  __pad2;         /* +0x3c */
	int64_t  st_blocks;      /* +0x40 */
	int64_t  st_atime_sec;   /* +0x48 */
	int64_t  st_atime_nsec;  /* +0x50 */
	int64_t  st_mtime_sec;   /* +0x58 */
	int64_t  st_mtime_nsec;  /* +0x60 */
	int64_t  st_ctime_sec;   /* +0x68 */
	int64_t  st_ctime_nsec;  /* +0x70 */
	uint32_t __unused4;      /* +0x78 */
	uint32_t __unused5;      /* +0x7c */
};
_Static_assert(sizeof(struct bionic_stat_aarch64) == 128u, "Bionic AArch64 struct stat must be 128 bytes");
_Static_assert(offsetof(struct bionic_stat_aarch64, st_size) == 0x30u, "Bionic AArch64 st_size at +0x30");

static void
bionic_copy_stat_to_aarch64(const struct stat *src, void *dst_128b)
{
	struct bionic_stat_aarch64 b;
	memset(&b, 0, sizeof(b));
	b.st_dev     = (uint64_t)src->st_dev;
	b.st_ino     = (uint64_t)src->st_ino;
	b.st_mode    = (uint32_t)src->st_mode;
	b.st_nlink   = (uint32_t)src->st_nlink;
	b.st_uid     = (uint32_t)src->st_uid;
	b.st_gid     = (uint32_t)src->st_gid;
	b.st_rdev    = (uint64_t)src->st_rdev;
	b.st_size    = (int64_t)src->st_size;
	b.st_blksize = (int32_t)src->st_blksize;
	b.st_blocks  = (int64_t)src->st_blocks;
#ifdef __APPLE__
	b.st_atime_sec  = (int64_t)src->st_atimespec.tv_sec;
	b.st_atime_nsec = (int64_t)src->st_atimespec.tv_nsec;
	b.st_mtime_sec  = (int64_t)src->st_mtimespec.tv_sec;
	b.st_mtime_nsec = (int64_t)src->st_mtimespec.tv_nsec;
	b.st_ctime_sec  = (int64_t)src->st_ctimespec.tv_sec;
	b.st_ctime_nsec = (int64_t)src->st_ctimespec.tv_nsec;
#else
	b.st_atime_sec  = (int64_t)src->st_atim.tv_sec;
	b.st_atime_nsec = (int64_t)src->st_atim.tv_nsec;
	b.st_mtime_sec  = (int64_t)src->st_mtim.tv_sec;
	b.st_mtime_nsec = (int64_t)src->st_mtim.tv_nsec;
	b.st_ctime_sec  = (int64_t)src->st_ctim.tv_sec;
	b.st_ctime_nsec = (int64_t)src->st_ctim.tv_nsec;
#endif
	memcpy(dst_128b, &b, sizeof(b));
}

int
bionic_shim_stat_aarch64(const char *path, void *bionic_st_128b)
{
	if (path == NULL || bionic_st_128b == NULL) { errno = EFAULT; return -1; }
	char remapped[512];
	const char *p = bionic_shim_remap_path(path, remapped, sizeof(remapped));
	struct stat hst;
	int rc = stat(p, &hst);
	if (rc == 0) bionic_copy_stat_to_aarch64(&hst, bionic_st_128b);
	return rc;
}

int
bionic_shim_fstat_aarch64(int fd, void *bionic_st_128b)
{
	if (bionic_st_128b == NULL) { errno = EFAULT; return -1; }
	struct stat hst;
	int rc = fstat(fd, &hst);
	if (rc == 0) bionic_copy_stat_to_aarch64(&hst, bionic_st_128b);
	return rc;
}

static int
bionic_lstat_aarch64(const char *path, void *bionic_st_128b)
{
	if (path == NULL || bionic_st_128b == NULL) { errno = EFAULT; return -1; }
	char remapped[512];
	const char *p = bionic_shim_remap_path(path, remapped, sizeof(remapped));
	struct stat hst;
	int rc = lstat(p, &hst);
	if (rc == 0) bionic_copy_stat_to_aarch64(&hst, bionic_st_128b);
	return rc;
}

static unsigned long
bionic_getauxval(unsigned long type)
{
	switch (type) {
	case 6:  return 16384UL; /* AT_PAGESZ */
	case 16: return 0x3UL;   /* AT_HWCAP: FP | ASIMD */
	case 26: return 0UL;     /* AT_HWCAP2 */
	default: return 0UL;
	}
}

static long
bionic_sysconf(int bname)
{
	/* Bionic _SC_PAGESIZE=39, _SC_NPROCESSORS_ONLN=97, _SC_NPROCESSORS_CONF=96 */
	switch (bname) {
	case 39: return 16384L;
	case 96:
	case 97: return 8L;
	default: return sysconf(bname);
	}
}

#ifdef __APPLE__
static int *bionic_errno(void) { return __error(); }
#else
static int *bionic_errno(void) { return &errno; }
#endif
static size_t bionic_ctype_get_mb_cur_max(void) { return (size_t)MB_CUR_MAX; }

static void bionic_sincos(double x, double *s, double *c) { *s = sin(x); *c = cos(x); }
static void bionic_sincosf(float x, float *s, float *c)   { *s = sinf(x); *c = cosf(x); }

static void *bionic_memcpy_chk(void *dst, const void *src, size_t len, size_t dstlen) { (void)dstlen; return memcpy(dst, src, len); }
static void *bionic_memmove_chk(void *dst, const void *src, size_t len, size_t dstlen) { (void)dstlen; return memmove(dst, src, len); }
static void *bionic_memset_chk(void *dst, int c, size_t len, size_t dstlen) { (void)dstlen; return memset(dst, c, len); }
static size_t bionic_strlen_chk(const char *s, size_t buflen) { (void)buflen; return strlen(s); }
static size_t bionic_strlcpy_chk(char *dst, const char *src, size_t sz, size_t dstlen) { (void)dstlen; return strlcpy(dst, src, sz); }
static size_t bionic_strlcat_chk(char *dst, const char *src, size_t sz, size_t dstlen) { (void)dstlen; return strlcat(dst, src, sz); }
static char  *bionic_strchr_chk(const char *s, int c, size_t slen) { (void)slen; return strchr(s, c); }
static char  *bionic_strrchr_chk(const char *s, int c, size_t slen) { (void)slen; return strrchr(s, c); }
static ssize_t bionic_write_chk(int fd, const void *buf, size_t count, size_t buflen) { (void)buflen; return write(fd, buf, count); }
static ssize_t bionic_read_chk(int fd, void *buf, size_t count, size_t buflen) { (void)buflen; return read(fd, buf, count); }
static size_t  bionic_fread_chk(void *ptr, size_t size, size_t count, FILE *fp, size_t buflen)
{
	(void)buflen;
	FILE *nfp = bionic_norm_fp(fp);
	return nfp != NULL ? fread(ptr, size, count, nfp) : 0u;
}
static size_t  bionic_fwrite_chk(const void *ptr, size_t size, size_t count, FILE *fp, size_t buflen)
{
	(void)buflen;
	FILE *nfp = bionic_norm_fp(fp);
	return nfp != NULL ? fwrite(ptr, size, count, nfp) : 0u;
}
static int     bionic_ferror(FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? ferror(nfp) : 1; }
static int     bionic_fileno(FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? fileno(nfp) : -1; }
static int     bionic_fclose(FILE *fp)
{
	FILE *nfp = bionic_norm_fp(fp);
	if (nfp == NULL) return EOF;
	if (nfp == stdin || nfp == stdout || nfp == stderr) return fflush(nfp);
	return fclose(nfp);
}
static int     bionic_feof(FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? feof(nfp) : 1; }
static int     bionic_fflush(FILE *fp) { return fflush(fp != NULL ? bionic_norm_fp(fp) : NULL); }
static int     bionic_fgetc(FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? fgetc(nfp) : EOF; }
static char   *bionic_fgets(char *s, int n, FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? fgets(s, n, nfp) : NULL; }
static int     bionic_fputc(int c, FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? fputc(c, nfp) : EOF; }
static int     bionic_fputs(const char *s, FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? fputs(s, nfp) : EOF; }
static size_t  bionic_fread(void *p, size_t sz, size_t n, FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? fread(p, sz, n, nfp) : 0u; }
static int     bionic_fseek(FILE *fp, long off, int w) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? fseek(nfp, off, w) : -1; }
static int     bionic_fseeko(FILE *fp, off_t off, int w) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? fseeko(nfp, off, w) : -1; }
static long    bionic_ftell(FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? ftell(nfp) : -1L; }
static off_t   bionic_ftello(FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? ftello(nfp) : (off_t)-1; }
static size_t  bionic_fwrite(const void *p, size_t sz, size_t n, FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? fwrite(p, sz, n, nfp) : 0u; }
static int     bionic_getc(FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? getc(nfp) : EOF; }
static void    bionic_rewind(FILE *fp) { FILE *nfp = bionic_norm_fp(fp); if (nfp != NULL) rewind(nfp); }
static int     bionic_ungetc(int c, FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? ungetc(c, nfp) : EOF; }
static wint_t  bionic_fputwc(wchar_t c, FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? fputwc(c, nfp) : WEOF; }
static wint_t  bionic_getwc(FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? getwc(nfp) : WEOF; }
static wint_t  bionic_ungetwc(wint_t c, FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp != NULL ? ungetwc(c, nfp) : WEOF; }
static int     bionic_mkstemp(char *tmpl)
{
	if (tmpl == NULL) { errno = EINVAL; return -1; }
	char remapped[512];
	const char *p = bionic_shim_remap_path(tmpl, remapped, sizeof(remapped));
	if (p == tmpl) {
		return mkstemp(tmpl);
	}
	int fd = mkstemp(remapped);
	if (fd >= 0 && strlen(remapped) <= strlen(tmpl)) {
		strcpy(tmpl, remapped);
	}
	return fd;
}
static locale_t
bionic_newlocale(int bmask, const char *locale, locale_t base)
{
	/* Translate Android Bionic LC_*_MASK (LC_ALL_MASK=0x1FBF, bit0=CTYPE..bit5=MESSAGES)
	 * to host Darwin/POSIX LC_*_MASK (Darwin LC_ALL_MASK=0x3F, bit0=COLLATE, bit1=CTYPE..). */
	int hmask = 0;
	if ((bmask & ~0x3F) != 0) {
		hmask = LC_ALL_MASK;
	} else {
		if (bmask & (1 << 0)) hmask |= LC_CTYPE_MASK;
		if (bmask & (1 << 1)) hmask |= LC_NUMERIC_MASK;
		if (bmask & (1 << 2)) hmask |= LC_TIME_MASK;
		if (bmask & (1 << 3)) hmask |= LC_COLLATE_MASK;
		if (bmask & (1 << 4)) hmask |= LC_MONETARY_MASK;
		if (bmask & (1 << 5)) hmask |= LC_MESSAGES_MASK;
	}
	if (hmask == 0) hmask = LC_ALL_MASK;
	const char *loc = (locale != NULL) ? locale : "C";
	locale_t res = newlocale(hmask, loc, base);
	if (res == (locale_t)0 && strcmp(loc, "C") != 0) {
		res = newlocale(hmask, "C", base);
	}
	return res;
}
static void
bionic_freelocale(locale_t loc)
{
	if (loc != (locale_t)0) {
		freelocale(loc);
	}
}
static char *
bionic_setlocale(int bcat, const char *locale)
{
	/* Android Bionic: 0=CTYPE, 1=NUMERIC, 2=TIME, 3=COLLATE, 4=MONETARY, 5=MESSAGES, 6=ALL */
	int hcat = LC_ALL;
	switch (bcat) {
	case 0: hcat = LC_CTYPE; break;
	case 1: hcat = LC_NUMERIC; break;
	case 2: hcat = LC_TIME; break;
	case 3: hcat = LC_COLLATE; break;
	case 4: hcat = LC_MONETARY; break;
	case 5: hcat = LC_MESSAGES; break;
	case 6: hcat = LC_ALL; break;
	default: hcat = LC_ALL; break;
	}
	return setlocale(hcat, locale);
}
static void
bionic_syslog(int prio, const char *fmt)
{
	if (fmt != NULL && g_camx_log_level >= 1) {
		fprintf(stderr, "[bionic syslog prio=%d] %s\n", prio, fmt);
		fflush(stderr);
	}
}
static int     bionic_fseeko64(FILE *fp, int64_t off, int whence)
{
	FILE *nfp = bionic_norm_fp(fp);
	return nfp != NULL ? fseeko(nfp, (off_t)off, whence) : -1;
}
static int64_t bionic_ftello64(FILE *fp)
{
	FILE *nfp = bionic_norm_fp(fp);
	return nfp != NULL ? (int64_t)ftello(nfp) : -1;
}

/* Bionic mmap/madvise/mremap/memalign translation (Linux MAP_ANONYMOUS=0x20 vs Darwin MAP_ANON=0x1000) */
void *
bionic_shim_mmap(void *addr, size_t len, int prot, int bflags, int fd, off_t off)
{
	int hflags = 0;
	if (bflags & 0x01) hflags |= MAP_SHARED;
	if (bflags & 0x02) hflags |= MAP_PRIVATE;
	if (bflags & 0x10) hflags |= MAP_FIXED;
	if (bflags & 0x20) {
#ifdef MAP_ANONYMOUS
		hflags |= MAP_ANONYMOUS;
#else
		hflags |= MAP_ANON;
#endif
	}
	return mmap(addr, len, prot, hflags, fd, off);
}

int
bionic_shim_madvise(void *addr, size_t len, int badvice)
{
	int hadv = MADV_NORMAL;
	switch (badvice) {
	case 0: hadv = MADV_NORMAL; break;
	case 1: hadv = MADV_RANDOM; break;
	case 2: hadv = MADV_SEQUENTIAL; break;
	case 3: hadv = MADV_WILLNEED; break;
	case 4: hadv = MADV_DONTNEED; break;
	default: return 0; /* benign hint ignored on Darwin */
	}
	return madvise(addr, len, hadv);
}

static void *
bionic_mremap(void *old_addr, size_t old_size, size_t new_size, int flags, ...)
{
	(void)old_addr; (void)old_size; (void)new_size; (void)flags;
	errno = ENOSYS;
	return MAP_FAILED;
}

void *
bionic_shim_memalign(size_t alignment, size_t size)
{
	if (alignment < sizeof(void *)) {
		alignment = sizeof(void *);
	}
	/* Round up non-power-of-2 alignments safely */
	if ((alignment & (alignment - 1u)) != 0u) {
		size_t p = sizeof(void *);
		while (p < alignment && p < (1u << 20)) p <<= 1;
		alignment = p;
	}
	void *ptr = NULL;
	if (posix_memalign(&ptr, alignment, size ? size : 1u) != 0) {
		return NULL;
	}
	return ptr;
}

/* Bionic AArch64 fenv_t is 8 bytes { uint32_t fpcr; uint32_t fpsr; } vs Darwin arm64 16 bytes! */
struct bionic_fenv_8b {
	uint32_t fpcr;
	uint32_t fpsr;
};

int
bionic_shim_fegetenv(void *bionic_fenv_8b)
{
	if (bionic_fenv_8b == NULL) return -1;
	struct bionic_fenv_8b fe = { 0u, 0u };
#if defined(__aarch64__)
	uint64_t fpcr = 0u, fpsr = 0u;
	__asm__ volatile("mrs %0, fpcr" : "=r"(fpcr));
	__asm__ volatile("mrs %0, fpsr" : "=r"(fpsr));
	fe.fpcr = (uint32_t)fpcr;
	fe.fpsr = (uint32_t)fpsr;
#endif
	memcpy(bionic_fenv_8b, &fe, sizeof(fe));
	return 0;
}

int
bionic_shim_fesetenv(const void *bionic_fenv_8b)
{
	if (bionic_fenv_8b == NULL) return -1;
	struct bionic_fenv_8b fe;
	memcpy(&fe, bionic_fenv_8b, sizeof(fe));
#if defined(__aarch64__)
	uint64_t fpcr = (uint64_t)fe.fpcr;
	uint64_t fpsr = (uint64_t)fe.fpsr;
	__asm__ volatile("msr fpcr, %0" : : "r"(fpcr));
	__asm__ volatile("msr fpsr, %0" : : "r"(fpsr));
#else
	(void)fe;
#endif
	return 0;
}

/* Explicit function wrappers for macro-backed ctype/math/unwind symbols across glibc & Darwin */
static int   bionic_isspace(int c) { return isspace(c); }
static int   bionic_tolower(int c) { return tolower(c); }
static int   bionic_toupper(int c) { return toupper(c); }
static int   bionic_isdigit_l(int c, locale_t l) { return isdigit_l(c, l); }
static int   bionic_islower_l(int c, locale_t l) { return islower_l(c, l); }
static int   bionic_isupper_l(int c, locale_t l) { return isupper_l(c, l); }
static int   bionic_isxdigit_l(int c, locale_t l) { return isxdigit_l(c, l); }
static int   bionic_tolower_l(int c, locale_t l) { return tolower_l(c, l); }
static int   bionic_toupper_l(int c, locale_t l) { return toupper_l(c, l); }
static float bionic_erfcf(float x) { return erfcf(x); }
static float bionic_expm1f(float x) { return expm1f(x); }
static float bionic_hypotf(float x, float y) { return hypotf(x, y); }
static double bionic_log1p(double x) { return log1p(x); }
static long  bionic_lrint(double x) { return lrint(x); }
static long  bionic_lrintf(float x) { return lrintf(x); }
static float bionic_nanf(const char *tag) { return nanf(tag ? tag : ""); }
static float bionic_nextafterf(float x, float y) { return nextafterf(x, y); }
static int   bionic_dl_iterate_phdr(int (*cb)(void *, size_t, void *), void *data)
{
	(void)cb; (void)data;
	return 0;
}
static int
bionic_xsi_strerror_r(int errnum, char *buf, size_t buflen)
{
	if (buf == NULL || buflen == 0u) return EINVAL;
#ifdef __APPLE__
	return strerror_r(errnum, buf, buflen);
#else
	const char *msg = strerror_r(errnum, buf, buflen);
	if (msg != NULL && msg != buf) {
		size_t n = strnlen(msg, buflen - 1u);
		memcpy(buf, msg, n);
		buf[n] = '\0';
	}
	return 0;
#endif
}

/* ---- 2b. AAPCS64 (Linux/Android) va_list <-> Darwin ARM64 variadic formatter bridge ----
 * On Android AAPCS64, `va_list` is a 32-byte struct pointing to register save areas
 * (`__gr_top` / `__vr_top`) + stack overflow area (`__stack`).
 * On Darwin ARM64, `va_list` is a simple `char *` to stack-only variadic slots.
 * Without translating AAPCS64 `va_list`, any Android `.so` calling `vsnprintf`/`snprintf`
 * (including ParameterParser::GetModule's "%u.%u"!) reads wrong stack arguments or crashes!
 */
struct aapcs64_va_list {
	void   *stack;
	void   *gr_top;
	void   *vr_top;
	int32_t gr_offs;
	int32_t vr_offs;
};

static uint64_t
aapcs64_va_arg_u64(struct aapcs64_va_list *ap)
{
	int32_t offs = ap->gr_offs;
	if (offs < 0 && offs + 8 <= 0) {
		ap->gr_offs = offs + 8;
		uint64_t v = 0;
		memcpy(&v, (const uint8_t *)ap->gr_top + offs, 8);
		return v;
	}
	uintptr_t sp = ((uintptr_t)ap->stack + 7u) & ~(uintptr_t)7u;
	uint64_t v = 0;
	memcpy(&v, (const void *)sp, 8);
	ap->stack = (void *)(sp + 8u);
	return v;
}

static double
aapcs64_va_arg_f64(struct aapcs64_va_list *ap)
{
	int32_t offs = ap->vr_offs;
	if (offs < 0 && offs + 16 <= 0) {
		ap->vr_offs = offs + 16;
		double v = 0.0;
		memcpy(&v, (const uint8_t *)ap->vr_top + offs, 8);
		return v;
	}
	uintptr_t sp = ((uintptr_t)ap->stack + 7u) & ~(uintptr_t)7u;
	double v = 0.0;
	memcpy(&v, (const void *)sp, 8);
	ap->stack = (void *)(sp + 8u);
	return v;
}

static int
aapcs64_vformat(char *dst, size_t dst_sz, const char *fmt, struct aapcs64_va_list ap)
{
	if (fmt == NULL) {
		if (dst != NULL && dst_sz > 0) dst[0] = '\0';
		return 0;
	}
	size_t out_pos = 0;
	const char *p = fmt;
	while (*p != '\0') {
		if (*p != '%') {
			if (dst != NULL && out_pos + 1 < dst_sz) dst[out_pos] = *p;
			out_pos++;
			p++;
			continue;
		}
		if (p[1] == '%') {
			if (dst != NULL && out_pos + 1 < dst_sz) dst[out_pos] = '%';
			out_pos++;
			p += 2;
			continue;
		}
		const char *spec_start = p++;
		/* Flags */
		while (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0') p++;
		/* Width */
		int star_w = 0, has_sw = 0;
		if (*p == '*') {
			has_sw = 1;
			star_w = (int)aapcs64_va_arg_u64(&ap);
			p++;
		} else {
			while (*p >= '0' && *p <= '9') p++;
		}
		/* Precision */
		int star_p = 0, has_sp = 0;
		if (*p == '.') {
			p++;
			if (*p == '*') {
				has_sp = 1;
				star_p = (int)aapcs64_va_arg_u64(&ap);
				p++;
			} else {
				while (*p >= '0' && *p <= '9') p++;
			}
		}
		/* Length modifier */
		int is_long = 0;
		if (*p == 'h') {
			p++;
			if (*p == 'h') p++;
		} else if (*p == 'l') {
			is_long = 1;
			p++;
			if (*p == 'l') { is_long = 2; p++; }
		} else if (*p == 'z' || *p == 't' || *p == 'j') {
			is_long = 2;
			p++;
		} else if (*p == 'L') {
			p++;
		}
		char conv = *p ? *p++ : '\0';
		/* Copy single format spec into small local buffer */
		char spec[48];
		size_t slen = (size_t)(p - spec_start);
		if (slen >= sizeof(spec)) slen = sizeof(spec) - 1;
		memcpy(spec, spec_start, slen);
		spec[slen] = '\0';

		char tmp[256];
		char *piece = tmp;
		int plen = 0;
		switch (conv) {
		case 'd': case 'i': {
			int64_t v = is_long ? (int64_t)aapcs64_va_arg_u64(&ap) : (int64_t)(int32_t)aapcs64_va_arg_u64(&ap);
			if (has_sw && has_sp) plen = snprintf(tmp, sizeof(tmp), spec, star_w, star_p, v);
			else if (has_sw)      plen = snprintf(tmp, sizeof(tmp), spec, star_w, v);
			else if (has_sp)      plen = snprintf(tmp, sizeof(tmp), spec, star_p, v);
			else if (is_long)     plen = snprintf(tmp, sizeof(tmp), spec, v);
			else                  plen = snprintf(tmp, sizeof(tmp), spec, (int)v);
			break;
		}
		case 'u': case 'x': case 'X': case 'o': {
			uint64_t v = is_long ? aapcs64_va_arg_u64(&ap) : (uint64_t)(uint32_t)aapcs64_va_arg_u64(&ap);
			if (has_sw && has_sp) plen = snprintf(tmp, sizeof(tmp), spec, star_w, star_p, v);
			else if (has_sw)      plen = snprintf(tmp, sizeof(tmp), spec, star_w, v);
			else if (has_sp)      plen = snprintf(tmp, sizeof(tmp), spec, star_p, v);
			else if (is_long)     plen = snprintf(tmp, sizeof(tmp), spec, v);
			else                  plen = snprintf(tmp, sizeof(tmp), spec, (unsigned int)v);
			break;
		}
		case 'c': {
			int c = (int)aapcs64_va_arg_u64(&ap);
			plen = snprintf(tmp, sizeof(tmp), spec, c);
			break;
		}
		case 'p': {
			void *ptr = (void *)(uintptr_t)aapcs64_va_arg_u64(&ap);
			/* Handle Android kernel-style %pK gracefully */
			if (*p == 'K') p++;
			plen = snprintf(tmp, sizeof(tmp), spec, ptr);
			break;
		}
		case 's': {
			const char *s = (const char *)(uintptr_t)aapcs64_va_arg_u64(&ap);
			if (s == NULL) s = "(null)";
			if (!has_sw && !has_sp && slen == 2) {
				piece = (char *)(uintptr_t)s;
				plen = (int)strlen(s);
			} else if (has_sw && has_sp) {
				plen = snprintf(tmp, sizeof(tmp), spec, star_w, star_p, s);
			} else if (has_sw) {
				plen = snprintf(tmp, sizeof(tmp), spec, star_w, s);
			} else if (has_sp) {
				plen = snprintf(tmp, sizeof(tmp), spec, star_p, s);
			} else {
				plen = snprintf(tmp, sizeof(tmp), spec, s);
			}
			break;
		}
		case 'f': case 'F': case 'e': case 'E': case 'g': case 'G': case 'a': case 'A': {
			double v = aapcs64_va_arg_f64(&ap);
			if (has_sw && has_sp) plen = snprintf(tmp, sizeof(tmp), spec, star_w, star_p, v);
			else if (has_sw)      plen = snprintf(tmp, sizeof(tmp), spec, star_w, v);
			else if (has_sp)      plen = snprintf(tmp, sizeof(tmp), spec, star_p, v);
			else                  plen = snprintf(tmp, sizeof(tmp), spec, v);
			break;
		}
		case 'n': {
			int *np = (int *)(uintptr_t)aapcs64_va_arg_u64(&ap);
			if (np != NULL) *np = (int)out_pos;
			plen = 0;
			break;
		}
		default:
			plen = (int)slen;
			memcpy(tmp, spec, slen);
			break;
		}
		if (plen < 0) plen = 0;
		if (piece == tmp && (size_t)plen >= sizeof(tmp)) plen = (int)sizeof(tmp) - 1;
		if (dst != NULL && out_pos + 1 < dst_sz) {
			size_t avail = dst_sz - 1 - out_pos;
			size_t cp = (size_t)plen < avail ? (size_t)plen : avail;
			memcpy(dst + out_pos, piece, cp);
		}
		out_pos += (size_t)plen;
	}
	if (dst != NULL && dst_sz > 0) {
		dst[out_pos < dst_sz ? out_pos : dst_sz - 1] = '\0';
	}
	return (int)out_pos;
}

/* Android vsnprintf / __vsnprintf_chk receive aapcs64_va_list by value (32B => passed by pointer in x3/x5 on ARM64!) */
static int
bionic_vsnprintf(char *dst, size_t sz, const char *fmt, const struct aapcs64_va_list *ap)
{
	if (ap == NULL) {
		return snprintf(dst, sz, "%s", fmt ? fmt : "");
	}
	return aapcs64_vformat(dst, sz, fmt, *ap);
}

static int
bionic_vsnprintf_chk(char *dst, size_t sz, int flag, size_t slen, const char *fmt, const struct aapcs64_va_list *ap)
{
	(void)flag;
	(void)slen;
	return bionic_vsnprintf(dst, sz, fmt, ap);
}

static int
bionic_vsprintf_chk(char *dst, int flag, size_t dstlen, const char *fmt, const struct aapcs64_va_list *ap)
{
	(void)flag;
	size_t sz = (dstlen != 0u && dstlen != (size_t)-1) ? dstlen : 4096u;
	return bionic_vsnprintf(dst, sz, fmt, ap);
}

static int
bionic_vfprintf(FILE *fp, const char *fmt, const struct aapcs64_va_list *ap)
{
	FILE *nfp = bionic_norm_fp(fp);
	char buf[1024];
	int n = bionic_vsnprintf(buf, sizeof(buf), fmt, ap);
	if (nfp != NULL && n > 0) {
		fwrite(buf, 1, (size_t)(n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1), nfp);
	}
	return n;
}

static int
bionic_vdprintf(int fd, const char *fmt, const struct aapcs64_va_list *ap)
{
	char buf[1024];
	int n = bionic_vsnprintf(buf, sizeof(buf), fmt, ap);
	if (fd >= 0 && n > 0) {
		size_t to_write = (size_t)(n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1);
		ssize_t w = write(fd, buf, to_write);
		if (w < 0) return -1;
	}
	return n;
}

static int
bionic_vasprintf(char **ret, const char *fmt, const struct aapcs64_va_list *ap)
{
	if (ret == NULL) return -1;
	int n = bionic_vsnprintf(NULL, 0, fmt, ap);
	if (n < 0) { *ret = NULL; return -1; }
	char *buf = malloc((size_t)n + 1u);
	if (buf == NULL) { *ret = NULL; return -1; }
	bionic_vsnprintf(buf, (size_t)n + 1u, fmt, ap);
	*ret = buf;
	return n;
}

/* Trampoline helpers capturing AAPCS64 register varargs (x0..x7, d0..d7, stack) into struct aapcs64_va_list! */
struct aapcs64_reg_frame {
	uint64_t x[8];
	uint64_t v[16]; /* 8 x 128-bit q0..q7 (16 bytes each, matching AAPCS64 vr_top layout) */
	void    *orig_sp;
};

static struct aapcs64_va_list
make_va_from_frame(struct aapcs64_reg_frame *f, int used_gr)
{
	struct aapcs64_va_list ap;
	ap.stack   = f->orig_sp;
	ap.gr_top  = (uint8_t *)f->x + 64;
	ap.vr_top  = (uint8_t *)f->v + 128;
	ap.gr_offs = -64 + used_gr * 8;
	ap.vr_offs = -128;
	return ap;
}

static int __attribute__((used))
aapcs64_snprintf_impl(struct aapcs64_reg_frame *f)
{
	char *dst = (char *)(uintptr_t)f->x[0];
	size_t sz = (size_t)f->x[1];
	const char *fmt = (const char *)(uintptr_t)f->x[2];
	return aapcs64_vformat(dst, sz, fmt, make_va_from_frame(f, 3));
}

static int __attribute__((used))
aapcs64_sprintf_impl(struct aapcs64_reg_frame *f)
{
	char *dst = (char *)(uintptr_t)f->x[0];
	const char *fmt = (const char *)(uintptr_t)f->x[1];
	return aapcs64_vformat(dst, 65536u, fmt, make_va_from_frame(f, 2));
}

static int __attribute__((used))
aapcs64_fscanf_impl(struct aapcs64_reg_frame *f)
{
	FILE *fp = bionic_norm_fp((FILE *)(uintptr_t)f->x[0]);
	const char *fmt = (const char *)(uintptr_t)f->x[1];
	if (fp == NULL || fmt == NULL) return EOF;
	struct aapcs64_va_list ap = make_va_from_frame(f, 2);
	int matched = 0;
	const char *p = fmt;
	while (*p != '\0') {
		if (isspace((unsigned char)*p)) {
			int ch;
			while ((ch = fgetc(fp)) != EOF && isspace(ch)) {}
			if (ch != EOF) ungetc(ch, fp);
			while (isspace((unsigned char)*p)) p++;
			continue;
		}
		if (*p != '%') {
			int ch = fgetc(fp);
			if (ch == EOF) return matched ? matched : EOF;
			if (ch != (unsigned char)*p) { ungetc(ch, fp); break; }
			p++;
			continue;
		}
		const char *spec_start = p++;
		int suppress = 0;
		if (*p == '*') { suppress = 1; p++; }
		while (*p >= '0' && *p <= '9') p++;
		while (*p == 'h' || *p == 'l' || *p == 'z' || *p == 'j' || *p == 't') p++;
		char conv = *p ? *p++ : '\0';
		if (conv == '%') {
			int ch = fgetc(fp);
			if (ch != '%') { if (ch != EOF) ungetc(ch, fp); break; }
			continue;
		}
		char spec[32];
		size_t slen = (size_t)(p - spec_start);
		if (slen >= sizeof(spec)) break;
		memcpy(spec, spec_start, slen);
		spec[slen] = '\0';
		if (suppress) {
			int dummy = 0;
			if (fscanf(fp, spec, &dummy) == EOF) return matched ? matched : EOF;
			continue;
		}
		void *out_ptr = (void *)(uintptr_t)aapcs64_va_arg_u64(&ap);
		if (out_ptr == NULL) break;
		int r = fscanf(fp, spec, out_ptr);
		if (r == EOF) return matched ? matched : EOF;
		if (r < 1) break;
		matched++;
	}
	return matched;
}

static int
aapcs64_vsscanf_core(const char *str, const char *fmt, struct aapcs64_va_list *ap)
{
	if (str == NULL || fmt == NULL || ap == NULL) return EOF;
	const char *s = str;
	const char *p = fmt;
	int matched = 0;

	while (*p != '\0') {
		if (isspace((unsigned char)*p)) {
			while (isspace((unsigned char)*s)) s++;
			while (isspace((unsigned char)*p)) p++;
			continue;
		}
		if (*p != '%') {
			if (*s == '\0') return matched ? matched : EOF;
			if (*s != *p) break;
			s++;
			p++;
			continue;
		}
		const char *spec_start = p++;
		int suppress = 0;
		if (*p == '*') { suppress = 1; p++; }
		while (*p >= '0' && *p <= '9') p++;
		while (*p == 'h' || *p == 'l' || *p == 'z' || *p == 'j' || *p == 't' || *p == 'L') p++;
		char conv = *p ? *p++ : '\0';
		if (conv == '\0') break;
		if (conv == '%') {
			if (*s != '%') break;
			s++;
			continue;
		}
		if (conv == '[') {
			if (*p == '^') p++;
			if (*p == ']') p++;
			while (*p != '\0' && *p != ']') p++;
			if (*p == ']') p++;
		}
		if (conv == 'n') {
			if (!suppress) {
				int *np = (int *)(uintptr_t)aapcs64_va_arg_u64(ap);
				if (np != NULL) *np = (int)(s - str);
			}
			continue;
		}

		char spec[48];
		size_t slen = (size_t)(p - spec_start);
		if (slen + 3u >= sizeof(spec)) break;
		memcpy(spec, spec_start, slen);
		spec[slen + 0u] = '%';
		spec[slen + 1u] = 'n';
		spec[slen + 2u] = '\0';

		int consumed = -1;
		if (suppress) {
			int r = sscanf(s, spec, &consumed);
			if (r == EOF && consumed < 0) return matched ? matched : EOF;
			if (consumed < 0) break;
			s += consumed;
			continue;
		}
		void *out_ptr = (void *)(uintptr_t)aapcs64_va_arg_u64(ap);
		if (out_ptr == NULL) break;
		int r = sscanf(s, spec, out_ptr, &consumed);
		if (r == EOF) return matched ? matched : EOF;
		if (r < 1 || consumed < 0) break;
		s += consumed;
		matched++;
	}
	return matched;
}

static int
bionic_vsscanf(const char *str, const char *fmt, const struct aapcs64_va_list *ap)
{
	if (str == NULL || fmt == NULL || ap == NULL) return EOF;
	struct aapcs64_va_list local_ap = *ap;
	return aapcs64_vsscanf_core(str, fmt, &local_ap);
}

static int __attribute__((used))
aapcs64_sscanf_impl(struct aapcs64_reg_frame *f)
{
	const char *str = (const char *)(uintptr_t)f->x[0];
	const char *fmt = (const char *)(uintptr_t)f->x[1];
	struct aapcs64_va_list ap = make_va_from_frame(f, 2);
	return aapcs64_vsscanf_core(str, fmt, &ap);
}

int
bionic_shim_sscanf_aapcs64_test(const char *str, const char *fmt, void *out0, void *out1)
{
	struct aapcs64_reg_frame f;
	memset(&f, 0, sizeof(f));
	f.x[0] = (uint64_t)(uintptr_t)str;
	f.x[1] = (uint64_t)(uintptr_t)fmt;
	f.x[2] = (uint64_t)(uintptr_t)out0;
	f.x[3] = (uint64_t)(uintptr_t)out1;
	return aapcs64_sscanf_impl(&f);
}

static int
bionic_android_log_vprint(int prio, const char *tag, const char *fmt, const struct aapcs64_va_list *ap)
{
	int is_striping = (tag != NULL && strcmp(tag, "STRIPINGLIB") == 0);
	if (g_camx_log_level == 0 ||
	    (prio < (is_striping ? 4 : 5) && g_camx_log_level < 2)) {
		return 0;
	}
	char buf[1024];
	int n = bionic_vsnprintf(buf, sizeof(buf), fmt, ap);
	fprintf(stderr, "[ALOG/%d %s] %s\n", prio, tag ? tag : "", buf);
	return n;
}

#if !defined(__aarch64__) || !defined(__APPLE__)
static int
bionic_fscanf_host(FILE *fp, const char *fmt, ...)
{
	FILE *nfp = bionic_norm_fp(fp);
	if (nfp == NULL || fmt == NULL) return EOF;
	va_list ap;
	va_start(ap, fmt);
	int r = vfscanf(nfp, fmt, ap);
	va_end(ap);
	return r;
}
#endif

static int __attribute__((used))
aapcs64_printf_impl(struct aapcs64_reg_frame *f)
{
	const char *fmt = (const char *)(uintptr_t)f->x[0];
	char buf[1024];
	int n = aapcs64_vformat(buf, sizeof(buf), fmt, make_va_from_frame(f, 1));
	if (n > 0) fwrite(buf, 1, (size_t)(n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1), stdout);
	return n;
}

static int __attribute__((used))
aapcs64_fprintf_impl(struct aapcs64_reg_frame *f)
{
	FILE *fp = bionic_norm_fp((FILE *)(uintptr_t)f->x[0]);
	const char *fmt = (const char *)(uintptr_t)f->x[1];
	char buf[1024];
	int n = aapcs64_vformat(buf, sizeof(buf), fmt, make_va_from_frame(f, 2));
	if (fp != NULL && n > 0) fwrite(buf, 1, (size_t)(n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1), fp);
	return n;
}

static int __attribute__((used))
aapcs64_alog_impl(struct aapcs64_reg_frame *f)
{
	int prio = (int)f->x[0];
	const char *tag = (const char *)(uintptr_t)f->x[1];
	const char *fmt = (const char *)(uintptr_t)f->x[2];
	int is_striping = (tag != NULL && strcmp(tag, "STRIPINGLIB") == 0);
	if (g_camx_log_level == 0 ||
	    (prio < (is_striping ? 4 : 5) && g_camx_log_level < 2)) {
		return 0;
	}
	char buf[1024];
	int n = aapcs64_vformat(buf, sizeof(buf), fmt, make_va_from_frame(f, 3));
	fprintf(stderr, "[ALOG/%d %s] %s\n", prio, tag ? tag : "", buf);
	return n;
}

static void __attribute__((used))
aapcs64_camx_log_impl(struct aapcs64_reg_frame *f)
{
	const char *lvl_str = (const char *)(uintptr_t)f->x[1];
	uint32_t lvl = (uint32_t)f->x[2];
	const char *fmt = (const char *)(uintptr_t)f->x[3];
	if (g_camx_log_level == 0) return;
	if (g_camx_log_level == 1 && lvl > 2u) return;
	char buf[1024];
	(void)aapcs64_vformat(buf, sizeof(buf), fmt, make_va_from_frame(f, 4));
	fprintf(stderr, "[CamX %s] %s\n", lvl_str ? lvl_str : "", buf);
}

static void __attribute__((used))
aapcs64_stats_log_cb_impl(struct aapcs64_reg_frame *f)
{
	const char *fn = (const char *)(uintptr_t)f->x[2];
	uint32_t lvl = (uint32_t)f->x[4];
	const char *fmt = (const char *)(uintptr_t)f->x[5];
	/* Q3A levels: 2=ERR, 4=WARN, 16=INFO, 32=VERB, 64=HIGH */
	if (g_camx_log_level == 0) return;
	if (g_camx_log_level == 1 && lvl > 16u && lvl != 64u) return;
	char buf[1024];
	(void)aapcs64_vformat(buf, sizeof(buf), fmt, make_va_from_frame(f, 6));
	fprintf(stderr, "[Q3A/%u %s] %s\n", lvl, fn ? fn : "", buf);
}

#if defined(__aarch64__) && defined(__APPLE__)
#define DEFINE_AAPCS64_VARARG_THUNK(sym_name, impl_fn) \
__asm__( \
	".text\n" \
	".globl _" #sym_name "\n" \
	".p2align 4\n" \
	"_" #sym_name ":\n" \
	"  mov x9, sp\n" \
	"  sub sp, sp, #224\n" \
	"  stp x29, x30, [sp, #208]\n" \
	"  add x29, sp, #208\n" \
	"  stp x0, x1, [sp, #0]\n" \
	"  stp x2, x3, [sp, #16]\n" \
	"  stp x4, x5, [sp, #32]\n" \
	"  stp x6, x7, [sp, #48]\n" \
	"  stp q0, q1, [sp, #64]\n" \
	"  stp q2, q3, [sp, #96]\n" \
	"  stp q4, q5, [sp, #128]\n" \
	"  stp q6, q7, [sp, #160]\n" \
	"  str x9,     [sp, #192]\n" \
	"  mov x0, sp\n" \
	"  bl _" #impl_fn "\n" \
	"  ldp x29, x30, [sp, #208]\n" \
	"  add sp, sp, #224\n" \
	"  ret\n" \
); \
extern int sym_name(void)

DEFINE_AAPCS64_VARARG_THUNK(bionic_snprintf_thunk, aapcs64_snprintf_impl);
DEFINE_AAPCS64_VARARG_THUNK(bionic_sprintf_thunk, aapcs64_sprintf_impl);
DEFINE_AAPCS64_VARARG_THUNK(bionic_fscanf_thunk, aapcs64_fscanf_impl);
DEFINE_AAPCS64_VARARG_THUNK(bionic_sscanf_thunk, aapcs64_sscanf_impl);
DEFINE_AAPCS64_VARARG_THUNK(bionic_printf_thunk, aapcs64_printf_impl);
DEFINE_AAPCS64_VARARG_THUNK(bionic_fprintf_thunk, aapcs64_fprintf_impl);
DEFINE_AAPCS64_VARARG_THUNK(bionic_alog_thunk, aapcs64_alog_impl);
DEFINE_AAPCS64_VARARG_THUNK(bionic_camx_log_thunk, aapcs64_camx_log_impl);
DEFINE_AAPCS64_VARARG_THUNK(bionic_stats_log_cb_thunk, aapcs64_stats_log_cb_impl);
#endif

void *
bionic_shims_get_stats_log_cb(void)
{
#if defined(__aarch64__) && defined(__APPLE__)
	return (void *)(uintptr_t)bionic_stats_log_cb_thunk;
#else
	return NULL;
#endif
}

static char *
bionic_gnu_strerror_r(int errnum, char *buf, size_t buflen)
{
#ifdef __APPLE__
	if (strerror_r(errnum, buf, buflen) != 0) {
		snprintf(buf, buflen, "errno %d", errnum);
	}
	return buf;
#else
	return strerror_r(errnum, buf, buflen);
#endif
}

static void
bionic_assert2(const char *file, int line, const char *fn, const char *msg)
{
	fprintf(stderr, "[BIONIC ASSERT] %s:%d %s: %s\n", file ? file : "?", line, fn ? fn : "?", msg ? msg : "?");
	fflush(stderr);
	abort();
}

static void
bionic_assert(const char *file, int line, const char *msg)
{
	bionic_assert2(file, line, "assert", msg);
}

static void
bionic_android_set_abort_message(const char *msg)
{
	if (msg != NULL) {
		fprintf(stderr, "[BIONIC ABORT] %s\n", msg);
		fflush(stderr);
	}
}

#if !defined(__aarch64__) || !defined(__APPLE__)
static int
bionic_android_log_print(int prio, const char *tag, const char *fmt, ...)
{
	int is_striping = (tag != NULL && strcmp(tag, "STRIPINGLIB") == 0);
	if (g_camx_log_level == 0) {
		return 0;
	}
	if (prio < (is_striping ? 4 : 5) && g_camx_log_level < 2) {
		return 0;
	}
	va_list ap;
	va_start(ap, fmt);
	fprintf(stderr, "[ALOG/%d %s] ", prio, tag ? tag : "");
	int n = vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
	return n;
}
#endif

/* ---- RedMagic 10 Pro (NX789J / SM8750 / Android 15) Read-Only Vendor Property Table ---- */
#define BIONIC_PROP_VALUE_MAX 92u

struct nx789j_prop_kv {
	const char *key;
	const char *val;
};

static const struct nx789j_prop_kv k_nx789j_props[] = {
	{ "ro.product.device",                        "NX789J" },
	{ "ro.product.model",                         "NX789J" },
	{ "ro.product.name",                          "NX789J" },
	{ "ro.product.vendor.device",                 "NX789J" },
	{ "ro.product.vendor.model",                  "NX789J" },
	{ "ro.product.vendor.name",                   "NX789J" },
	{ "ro.product.odm.device",                    "NX789J" },
	{ "ro.product.manufacturer",                  "nubia" },
	{ "ro.product.brand",                         "nubia" },
	{ "ro.board.platform",                        "sun" },
	{ "ro.vendor.qti.camera.target",              "sun" },
	{ "ro.soc.model",                             "SM8750" },
	{ "ro.hardware",                              "qcom" },
	{ "ro.build.version.sdk",                     "35" },
	{ "ro.build.version.release",                 "15" },
	{ "persist.vendor.camera.exposeAuxCameras",   "1" },
	{ "persist.vendor.camera.HAL3.enabled",       "1" },
	{ "vendor.camera.aux.packagelist",            "com.android.camera" },
};

static const char *
nx789j_lookup_prop(const char *key)
{
	if (key == NULL || key[0] == '\0') {
		return NULL;
	}
	const size_t n = sizeof(k_nx789j_props) / sizeof(k_nx789j_props[0]);
	for (size_t i = 0u; i < n; i++) {
		if (strcmp(k_nx789j_props[i].key, key) == 0) {
			return k_nx789j_props[i].val;
		}
	}
	return NULL;
}

int
bionic_shim_system_property_get(const char *name, char *val)
{
	if (val == NULL) {
		return 0;
	}
	const char *found = nx789j_lookup_prop(name);
	if (found == NULL) {
		val[0] = '\0';
		return 0;
	}
	size_t len = strnlen(found, BIONIC_PROP_VALUE_MAX - 1u);
	memcpy(val, found, len);
	val[len] = '\0';
	return (int)len;
}

int
bionic_shim_property_get(const char *key, char *val, const char *def_val)
{
	if (val == NULL) {
		return 0;
	}
	const char *src = nx789j_lookup_prop(key);
	if (src == NULL) {
		src = def_val;
	}
	if (src == NULL) {
		val[0] = '\0';
		return 0;
	}
	size_t len = strnlen(src, BIONIC_PROP_VALUE_MAX - 1u);
	memcpy(val, src, len);
	val[len] = '\0';
	return (int)len;
}

int8_t
bionic_shim_property_get_bool(const char *k, int8_t defv)
{
	const char *v = nx789j_lookup_prop(k);
	if (v == NULL || v[0] == '\0') {
		return defv;
	}
	if (strcmp(v, "1") == 0 || strcmp(v, "true") == 0 || strcmp(v, "y") == 0 ||
	    strcmp(v, "yes") == 0 || strcmp(v, "on") == 0) {
		return 1;
	}
	if (strcmp(v, "0") == 0 || strcmp(v, "false") == 0 || strcmp(v, "n") == 0 ||
	    strcmp(v, "no") == 0 || strcmp(v, "off") == 0) {
		return 0;
	}
	return defv;
}

int32_t
bionic_shim_property_get_int32(const char *k, int32_t defv)
{
	const char *v = nx789j_lookup_prop(k);
	if (v == NULL || v[0] == '\0') {
		return defv;
	}
	char *endp = NULL;
	long parsed = strtol(v, &endp, 0);
	if (endp == v || *endp != '\0') {
		return defv;
	}
	return (int32_t)parsed;
}

static uint64_t bionic_atrace_get_enabled_tags(void) { return 0ULL; }
static void     bionic_atrace_begin_body(const char *name) { (void)name; }
static void     bionic_atrace_end_body(void) {}

static void bionic_cfi_slowpath(uint64_t type_id, void *ptr) { (void)type_id; (void)ptr; }

static int bionic_cxa_atexit(void (*fn)(void *), void *arg, void *dso) { (void)fn; (void)arg; (void)dso; return 0; }
static void bionic_cxa_finalize(void *dso) { (void)dso; }
static int bionic_cxa_thread_atexit_impl(void (*fn)(void *), void *arg, void *dso) { (void)fn; (void)arg; (void)dso; return 0; }
static int bionic_register_atfork(void (*p)(void), void (*pa)(void), void (*c)(void), void *dso) { (void)p; (void)pa; (void)c; (void)dso; return 0; }

/* ---- Hardened Bionic dlopen / dlsym / dlclose / dlerror / dladdr ---- */
static _Thread_local char g_bionic_dlerr_buf[160];
static _Thread_local bool g_bionic_dlerr_set = false;

static void
bionic_set_dlerror(const char *fmt, const char *arg)
{
	snprintf(g_bionic_dlerr_buf, sizeof(g_bionic_dlerr_buf), fmt, arg ? arg : "(null)");
	g_bionic_dlerr_set = true;
}

const char *
bionic_shim_dlerror(void)
{
	if (!g_bionic_dlerr_set) {
		return NULL;
	}
	g_bionic_dlerr_set = false;
	return g_bionic_dlerr_buf;
}

/* ---- Virtual shared library registry (e.g. libOpenCL.so -> native C/NEON shim) ---- */
#define BIONIC_MAX_VIRTUAL_LIBS 8
struct bionic_virtual_lib {
	char                    soname[64];
	bionic_virtual_dlsym_fn lookup_fn;
	bool                    active;
};
static struct bionic_virtual_lib g_virtual_libs[BIONIC_MAX_VIRTUAL_LIBS];
static pthread_mutex_t g_virtual_libs_mtx = PTHREAD_MUTEX_INITIALIZER;

int
bionic_shims_register_virtual_lib(const char *soname, bionic_virtual_dlsym_fn lookup_fn)
{
	if (soname == NULL || soname[0] == '\0' || lookup_fn == NULL) {
		return -1;
	}
	pthread_mutex_lock(&g_virtual_libs_mtx);
	for (int i = 0; i < BIONIC_MAX_VIRTUAL_LIBS; i++) {
		if (g_virtual_libs[i].active && strcmp(g_virtual_libs[i].soname, soname) == 0) {
			g_virtual_libs[i].lookup_fn = lookup_fn;
			pthread_mutex_unlock(&g_virtual_libs_mtx);
			return 0;
		}
	}
	for (int i = 0; i < BIONIC_MAX_VIRTUAL_LIBS; i++) {
		if (!g_virtual_libs[i].active) {
			size_t n = strnlen(soname, sizeof(g_virtual_libs[i].soname) - 1u);
			memcpy(g_virtual_libs[i].soname, soname, n);
			g_virtual_libs[i].soname[n] = '\0';
			g_virtual_libs[i].lookup_fn = lookup_fn;
			g_virtual_libs[i].active = true;
			pthread_mutex_unlock(&g_virtual_libs_mtx);
			return 0;
		}
	}
	pthread_mutex_unlock(&g_virtual_libs_mtx);
	return -1;
}

void
bionic_shims_clear_virtual_libs(void)
{
	pthread_mutex_lock(&g_virtual_libs_mtx);
	memset(g_virtual_libs, 0, sizeof(g_virtual_libs));
	pthread_mutex_unlock(&g_virtual_libs_mtx);
}

static struct bionic_virtual_lib *
bionic_find_virtual_lib_by_name(const char *name)
{
	if (name == NULL || name[0] == '\0') return NULL;
	pthread_mutex_lock(&g_virtual_libs_mtx);
	for (int i = 0; i < BIONIC_MAX_VIRTUAL_LIBS; i++) {
		if (g_virtual_libs[i].active && strcmp(g_virtual_libs[i].soname, name) == 0) {
			struct bionic_virtual_lib *v = &g_virtual_libs[i];
			pthread_mutex_unlock(&g_virtual_libs_mtx);
			return v;
		}
	}
	pthread_mutex_unlock(&g_virtual_libs_mtx);
	return NULL;
}

static struct bionic_virtual_lib *
bionic_as_virtual_lib_handle(const void *handle)
{
	if (handle == NULL) return NULL;
	for (int i = 0; i < BIONIC_MAX_VIRTUAL_LIBS; i++) {
		if ((const void *)&g_virtual_libs[i] == handle && g_virtual_libs[i].active) {
			return &g_virtual_libs[i];
		}
	}
	return NULL;
}

static bool
bionic_is_valid_mod_handle(const bionic_elf_ctx_t *ctx, const void *handle)
{
	if (ctx == NULL || handle == NULL) {
		return false;
	}
	for (int i = 0; i < ctx->num_mods; i++) {
		if ((const void *)&ctx->mods[i] == handle) {
			return true;
		}
	}
	return false;
}

void *
bionic_shim_dlopen(const char *path, int flags)
{
	(void)flags;
	if (path == NULL || path[0] == '\0') {
		bionic_set_dlerror("dlopen: invalid path '%s'", path);
		return NULL;
	}
	const char *base = strrchr(path, '/');
	const char *name = base ? base + 1 : path;
	struct bionic_virtual_lib *vlib = bionic_find_virtual_lib_by_name(name);
	if (vlib != NULL) {
		return vlib;
	}
	if (g_shim_ctx == NULL) {
		bionic_set_dlerror("dlopen: loader not initialized for '%s'", name);
		return NULL;
	}
	size_t nlen = strlen(name);
	void *m = NULL;
	if (nlen >= 3 && strcmp(name + nlen - 3, ".so") == 0) {
		m = bionic_elf_load(g_shim_ctx, name);
	} else {
		char with_so[256];
		snprintf(with_so, sizeof(with_so), "%s.so", name);
		m = bionic_elf_load(g_shim_ctx, with_so);
		if (m == NULL) {
			m = bionic_elf_load(g_shim_ctx, name);
		}
	}
	if (m == NULL) {
		bionic_set_dlerror("dlopen: failed to load '%s'", name);
	}
	return m;
}

static void *
bionic_dlopen(const char *path, int flags)
{
	return bionic_shim_dlopen(path, flags);
}

void *
bionic_shim_dlsym(void *handle, const char *sym)
{
	if (sym == NULL || sym[0] == '\0') {
		bionic_set_dlerror("dlsym: invalid symbol '%s'", sym);
		return NULL;
	}
	struct bionic_virtual_lib *vlib = bionic_as_virtual_lib_handle(handle);
	if (vlib != NULL) {
		void *vp = vlib->lookup_fn(sym);
		if (vp == NULL) {
			bionic_set_dlerror("dlsym: virtual symbol not found '%s'", sym);
		}
		return vp;
	}
	if (g_shim_ctx == NULL) {
		bionic_set_dlerror("dlsym: loader not initialized for '%s'", sym);
		return NULL;
	}
	/* Guard Bionic RTLD_DEFAULT (NULL), Bionic RTLD_NEXT ((void*)-1), and Darwin RTLD_DEFAULT ((void*)-2) */
	if (handle == NULL ||
	    handle == (void *)(intptr_t)-1 ||
	    handle == (void *)(intptr_t)-2) {
		void *p = bionic_elf_lookup_global(g_shim_ctx, sym, NULL);
		if (p == NULL) {
			bionic_set_dlerror("dlsym: global symbol not found '%s'", sym);
		}
		return p;
	}
	if (!bionic_is_valid_mod_handle(g_shim_ctx, handle)) {
		bionic_set_dlerror("dlsym: invalid module handle for '%s'", sym);
		return NULL;
	}
	void *p = bionic_elf_sym((const bionic_elf_module_t *)handle, sym);
	if (p == NULL) {
		bionic_set_dlerror("dlsym: symbol not found '%s'", sym);
	}
	return p;
}

int
bionic_shim_dlclose(void *handle)
{
	if (bionic_as_virtual_lib_handle(handle) != NULL) {
		return 0;
	}
	if (handle == NULL || !bionic_is_valid_mod_handle(g_shim_ctx, handle)) {
		bionic_set_dlerror("dlclose: invalid module handle (%s)", handle ? "ENOENT" : "NULL");
		return -1;
	}
	/* Loaded ELF modules remain resident until bionic_elf_ctx_destroy() for safe C++ vtables/TLS */
	return 0;
}

static int
bionic_dladdr(const void *addr, void *info)
{
	(void)addr;
	(void)info;
	return 0;
}

static int
bionic_sendfile(int out_fd, int in_fd, off_t *offset, size_t count)
{
	(void)out_fd; (void)in_fd; (void)offset; (void)count;
	errno = ENOSYS;
	return -1;
}

int32_t
bionic_shim_gettid(void)
{
	return bionic_cxa_gettid_impl();
}

/* 64-bucket POSIX futex implementation for Android XNNPACK pthreadpool & Intel TBB (Linux __NR_futex=98) */
#define BIONIC_FUTEX_BUCKETS 64u
struct bionic_futex_bucket {
	pthread_mutex_t mtx;
	pthread_cond_t  cnd;
};
static struct bionic_futex_bucket g_bionic_futex[BIONIC_FUTEX_BUCKETS];
static pthread_once_t g_bionic_futex_once = PTHREAD_ONCE_INIT;

static void
bionic_futex_init_buckets(void)
{
	for (size_t i = 0u; i < BIONIC_FUTEX_BUCKETS; i++) {
		pthread_mutex_init(&g_bionic_futex[i].mtx, NULL);
		pthread_cond_init(&g_bionic_futex[i].cnd, NULL);
	}
}

static long
bionic_futex_impl(uint32_t *uaddr, int futex_op, uint32_t val, const struct timespec *timeout)
{
	if (uaddr == NULL) {
		errno = EFAULT;
		return -1L;
	}
	pthread_once(&g_bionic_futex_once, bionic_futex_init_buckets);
	const size_t idx = (size_t)((((uintptr_t)uaddr >> 2) * 2654435761u) & (BIONIC_FUTEX_BUCKETS - 1u));
	struct bionic_futex_bucket *b = &g_bionic_futex[idx];
	const int cmd = futex_op & 0x7f; /* strip FUTEX_PRIVATE_FLAG (0x80) & FUTEX_CLOCK_REALTIME (0x100) */

	if (cmd == 0 /* FUTEX_WAIT */ || cmd == 9 /* FUTEX_WAIT_BITSET */) {
		pthread_mutex_lock(&b->mtx);
		if (__atomic_load_n(uaddr, __ATOMIC_SEQ_CST) != val) {
			pthread_mutex_unlock(&b->mtx);
			errno = EAGAIN;
			return -1L;
		}
		int rc = 0;
		if (timeout == NULL) {
			rc = pthread_cond_wait(&b->cnd, &b->mtx);
		} else {
			struct timespec abs_ts;
			if (cmd == 9) {
				abs_ts = *timeout;
			} else {
				clock_gettime(CLOCK_REALTIME, &abs_ts);
				abs_ts.tv_sec += timeout->tv_sec;
				abs_ts.tv_nsec += timeout->tv_nsec;
				if (abs_ts.tv_nsec >= 1000000000L) {
					abs_ts.tv_sec += 1;
					abs_ts.tv_nsec -= 1000000000L;
				}
			}
			rc = pthread_cond_timedwait(&b->cnd, &b->mtx, &abs_ts);
		}
		pthread_mutex_unlock(&b->mtx);
		if (rc == ETIMEDOUT) {
			errno = ETIMEDOUT;
			return -1L;
		}
		return 0L;
	}

	if (cmd == 1 /* FUTEX_WAKE */ || cmd == 10 /* FUTEX_WAKE_BITSET */) {
		pthread_mutex_lock(&b->mtx);
		/* Always broadcast bucket to prevent lost wakeups across hash-colliding addresses */
		pthread_cond_broadcast(&b->cnd);
		pthread_mutex_unlock(&b->mtx);
		return (val > 0u) ? (long)val : 1L;
	}

	errno = ENOSYS;
	return -1L;
}

long
bionic_shim_syscall6(long number, long a1, long a2, long a3, long a4, long a5, long a6)
{
	(void)a5; (void)a6;
	/* Linux AArch64 syscall numbers used by Android Bionic libc++ / XNNPACK / Halide / TBB / QTI .so:
	 *   98=__NR_futex, 113=__NR_clock_gettime, 172=__NR_getpid, 173=__NR_getppid,
	 *   174=__NR_getuid, 175=__NR_geteuid, 178=__NR_gettid, 278=__NR_getrandom. */
	switch (number) {
	case 98L: /* __NR_futex */
		return bionic_futex_impl((uint32_t *)(uintptr_t)a1, (int)a2, (uint32_t)a3,
		    (const struct timespec *)(uintptr_t)a4);
	case 113L: /* __NR_clock_gettime */
		return (long)bionic_clock_gettime((int)a1, (struct timespec *)(uintptr_t)a2);
	case 178L: /* __NR_gettid */
		return (long)bionic_shim_gettid();
	case 168L: { /* __NR_getcpu (used by Android XNNPACK pthreadpool) */
		unsigned int *cpu_p = (unsigned int *)(uintptr_t)a1;
		unsigned int *node_p = (unsigned int *)(uintptr_t)a2;
		if (cpu_p != NULL) *cpu_p = 0u;
		if (node_p != NULL) *node_p = 0u;
		return 0L;
	}
	case 172L: /* __NR_getpid */
		return (long)getpid();
	case 173L: /* __NR_getppid */
		return (long)getppid();
	case 174L: /* __NR_getuid */
		return (long)getuid();
	case 175L: /* __NR_geteuid */
		return (long)geteuid();
	case 278L: { /* __NR_getrandom */
		uint8_t *dst = (uint8_t *)(uintptr_t)a1;
		size_t len = (size_t)a2;
		if (dst == NULL) { errno = EFAULT; return -1L; }
#ifdef __APPLE__
		arc4random_buf(dst, len);
#else
		for (size_t i = 0u; i < len; i++) dst[i] = (uint8_t)((i * 131u + 17u) ^ 0x5Au);
#endif
		return (long)len;
	}
	default:
		errno = ENOSYS;
		return -1L;
	}
}

long
bionic_shim_syscall(long number, ...)
{
	return bionic_shim_syscall6(number, 0L, 0L, 0L, 0L, 0L, 0L);
}

int
bionic_shim_cxa_guard_acquire(uint64_t *guard)
{
	return bionic_cxa_guard_acquire_impl(guard, NULL);
}

void
bionic_shim_cxa_guard_release(uint64_t *guard)
{
	bionic_cxa_guard_release_impl(guard);
}

void
bionic_shim_cxa_guard_abort(uint64_t *guard)
{
	bionic_cxa_guard_abort_impl(guard);
}

/* ---- 3. Native libcamxcommonutils.so implementation ---- */
static uint8_t g_camx_log_info[4096];
static int32_t g_camx_log_info_updated = 1; /* 1 => skip verbose logging fast path */
static uint8_t g_camx_trace_info[4096];

static void *camx_calloc(size_t sz, int tag, int line, const char *file, uint32_t sub)
{
	(void)tag; (void)line; (void)file; (void)sub;
	return calloc(1, sz ? sz : 1);
}
static void camx_free(void *p, int tag, int line, const char *file, uint32_t sub)
{
	(void)tag; (void)line; (void)file; (void)sub;
	free(p);
}
static void *camx_op_new(size_t sz, int tag, int line, const char *file, uint32_t sub)
{
	(void)tag; (void)line; (void)file; (void)sub;
	return calloc(1, sz ? sz : 1);
}
static void camx_op_delete(void *p, int tag, int line, const char *file, uint32_t sub)
{
	(void)tag; (void)line; (void)file; (void)sub;
	free(p);
}

static const char *camx_log_group_to_str(uint64_t grp)
{
	(void)grp;
	return "STATS";
}
static const char *camx_log_get_filename(const char *path)
{
	if (path == NULL) return "";
	const char *s = strrchr(path, '/');
	return s ? s + 1 : path;
}
#if !defined(__aarch64__) || !defined(__APPLE__)
static void camx_log_system(uint64_t grp, const char *lvl_str, uint32_t lvl, const char *fmt, ...)
{
	(void)grp;
	/* CamX log levels: 1=ERROR, 2=WARN, 3=CONFIG, 4=INFO, 5=VERB */
	if (g_camx_log_level == 0) return;
	if (g_camx_log_level == 1 && lvl > 2u) return;
	va_list ap;
	va_start(ap, fmt);
	fprintf(stderr, "[CamX %s] ", lvl_str ? lvl_str : "");
	vfprintf(stderr, fmt, ap);
	fputc('\n', stderr);
	va_end(ap);
}
#endif

typedef struct {
	pthread_mutex_t mtx;
} camx_mutex_t;

static void *camx_mutex_create(const char *name)
{
	(void)name;
	camx_mutex_t *m = calloc(1, sizeof(*m));
	if (m == NULL) return NULL;
	pthread_mutexattr_t a;
	pthread_mutexattr_init(&a);
	pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
	pthread_mutex_init(&m->mtx, &a);
	pthread_mutexattr_destroy(&a);
	return m;
}
static void camx_mutex_destroy(void *vm)
{
	camx_mutex_t *m = (camx_mutex_t *)vm;
	if (m != NULL) {
		pthread_mutex_destroy(&m->mtx);
		free(m);
	}
}
static void camx_mutex_lock(void *vm)    { if (vm) pthread_mutex_lock(&((camx_mutex_t *)vm)->mtx); }
static void camx_mutex_unlock(void *vm)  { if (vm) pthread_mutex_unlock(&((camx_mutex_t *)vm)->mtx); }
static int  camx_mutex_trylock(void *vm) { return vm ? (pthread_mutex_trylock(&((camx_mutex_t *)vm)->mtx) == 0 ? 1 : 0) : 0; }
static void *camx_mutex_get_native_handle(void *vm)
{
	camx_mutex_t *m = (camx_mutex_t *)vm;
	return (m != NULL) ? (void *)&m->mtx : NULL;
}

typedef struct {
	pthread_cond_t cond;
} camx_cond_t;

static void *camx_cond_create(const char *name)
{
	(void)name;
	camx_cond_t *c = (camx_cond_t *)calloc(1u, sizeof(*c));
	if (c == NULL) return NULL;
	if (pthread_cond_init(&c->cond, NULL) != 0) {
		free(c);
		return NULL;
	}
	return c;
}
static void camx_cond_destroy(void *vc)
{
	camx_cond_t *c = (camx_cond_t *)vc;
	if (c != NULL) {
		pthread_cond_destroy(&c->cond);
		free(c);
	}
}
static int32_t camx_cond_signal(void *vc)
{
	camx_cond_t *c = (camx_cond_t *)vc;
	if (c == NULL) return 1;
	return (pthread_cond_signal(&c->cond) == 0) ? 0 : 1;
}
static int32_t camx_cond_wait(void *vc, void *vmtx)
{
	camx_cond_t *c = (camx_cond_t *)vc;
	if (c == NULL || vmtx == NULL) return 1;
	return (pthread_cond_wait(&c->cond, (pthread_mutex_t *)vmtx) == 0) ? 0 : 1;
}
static int32_t camx_cond_timedwait(void *vc, void *vmtx, uint32_t timeout_ms)
{
	camx_cond_t *c = (camx_cond_t *)vc;
	if (c == NULL || vmtx == NULL) return 1;
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	ts.tv_sec += (time_t)(timeout_ms / 1000u);
	ts.tv_nsec += (long)(timeout_ms % 1000u) * 1000000L;
	if (ts.tv_nsec >= 1000000000L) {
		ts.tv_sec += 1;
		ts.tv_nsec -= 1000000000L;
	}
	int rc = pthread_cond_timedwait(&c->cond, (pthread_mutex_t *)vmtx, &ts);
	if (rc == 0) return 0;
	return (rc == ETIMEDOUT) ? 12 : 1;
}

static void   *camx_offline_dump_get_inst(int dump_type) { (void)dump_type; return NULL; }
static int32_t camx_offline_dump_status(void *self) { (void)self; return 0; }
static int32_t camx_offline_dump_data(void *self, const char *p, size_t n, const uint8_t *d, uint32_t f)
{
	(void)self; (void)p; (void)n; (void)d; (void)f;
	return 0;
}
static void    m2_tinyxml_doc_ctor(void *self, bool proc, int ws) { (void)self; (void)proc; (void)ws; }
static int32_t m2_tinyxml_load_file(void *self, const char *fn) { (void)self; (void)fn; return 3; }
static void   *m2_tinyxml_ret_null(const void *self, const char *name) { (void)self; (void)name; return NULL; }
static const char *m2_tinyxml_get_text(const void *self) { (void)self; return NULL; }

static FILE *
camx_os_fopen(const char *path, const char *mode)
{
	if (path == NULL || mode == NULL) return NULL;
	FILE *sink_fp = NULL;
	if (bionic_try_sink_stock_debug_dump_fp(path, mode, &sink_fp)) {
		return sink_fp;
	}
	char remapped[512];
	const char *p = bionic_remap_path_for_fopen(path, mode, remapped, sizeof(remapped));
	return fopen(p, mode);
}
static size_t camx_os_fread(void *ptr, size_t buf_sz, size_t elem_sz, size_t n, FILE *fp)
{
	FILE *nfp = bionic_norm_fp(fp);
	if (nfp == NULL || ptr == NULL || elem_sz == 0) return 0;
	if (n > buf_sz / elem_sz) n = buf_sz / elem_sz;
	return fread(ptr, elem_sz, n, nfp);
}
static size_t camx_os_fwrite(const void *ptr, size_t sz, size_t n, FILE *fp)
{
	FILE *nfp = bionic_norm_fp(fp);
	return (nfp != NULL && ptr != NULL) ? fwrite(ptr, sz, n, nfp) : 0u;
}
static int    camx_os_fclose(FILE *fp)
{
	FILE *nfp = bionic_norm_fp(fp);
	if (nfp == NULL) return 0;
	if (nfp == stdin || nfp == stdout || nfp == stderr) return fflush(nfp);
	return fclose(nfp);
}
static int    camx_os_fscanf(FILE *fp, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	int r = vfscanf(fp, fmt, ap);
	va_end(ap);
	return r;
}
static size_t camx_os_strlcpy(char *dst, const char *src, size_t sz) { return strlcpy(dst, src, sz); }
static size_t camx_os_strlcat(char *dst, const char *src, size_t sz) { return strlcat(dst, src, sz); }
static void  *camx_os_libmap(const char *path) { return bionic_dlopen(path, 0); }
static void  *camx_os_libgetaddr(void *h, const char *sym) { return bionic_shim_dlsym(h, sym); }
static int    camx_os_libunmap(void *h) { return bionic_shim_dlclose(h); }
static uint32_t camx_oem_get_timeout_ms(void) { return 5000u; }
static const char *camx_oem_get_data_dir(int dir_enum) { (void)dir_enum; return "/private/var/tmp"; }
static const char *camx_os_get_coredump_dir(void) { return "/private/var/tmp"; }

struct camx_datetime_shim_s {
	uint32_t year, month, day, hour, minute, second, millisecond;
};
static void
camx_os_get_datetime(struct camx_datetime_shim_s *dt)
{
	if (dt == NULL) return;
	time_t now = time(NULL);
	struct tm tmv;
	memset(&tmv, 0, sizeof(tmv));
	localtime_r(&now, &tmv);
	dt->year = (uint32_t)(tmv.tm_year + 1900);
	dt->month = (uint32_t)(tmv.tm_mon + 1);
	dt->day = (uint32_t)tmv.tm_mday;
	dt->hour = (uint32_t)tmv.tm_hour;
	dt->minute = (uint32_t)tmv.tm_min;
	dt->second = (uint32_t)tmv.tm_sec;
	dt->millisecond = 0u;
}

static void *
camx_os_load_prebuilt_lib(const char *lib_name, const char *sym_name, void **out_handle, const char *path)
{
	(void)path;
	if (out_handle != NULL) *out_handle = NULL;
	if (g_shim_ctx == NULL || lib_name == NULL || sym_name == NULL) return NULL;
	char soname[160];
	size_t nlen = strlen(lib_name);
	if (nlen >= 3u && strcmp(lib_name + nlen - 3u, ".so") == 0) {
		snprintf(soname, sizeof(soname), "%s", lib_name);
	} else {
		snprintf(soname, sizeof(soname), "%s.so", lib_name);
	}
	bionic_elf_module_t *mod = bionic_elf_find_mod(g_shim_ctx, soname);
	if (mod == NULL) {
		char full[420];
		snprintf(full, sizeof(full), "%s/%s", g_shim_ctx->search_dir, soname);
		struct stat st;
		if (stat(full, &st) != 0) return NULL;
		mod = bionic_elf_load(g_shim_ctx, soname);
		if (mod == NULL) return NULL;
	}
	if (out_handle != NULL) *out_handle = mod;
	return bionic_elf_sym(mod, sym_name);
}

/*
 * Titan 980 / SM8750 CamX::HwInterface singleton stubs (required by com.qti.camx.chiiqutils.so).
 * Binary-verified in com.qti.camx.chiiqutils.so @0xaecc..0xaf20:
 *   - Caller immediately executes `ldr x1, [x0]` on GetInstance() result before __cfi_slowpath,
 *     so GetInstance() MUST return a pointer to a valid static singleton whose [0] holds a vtable ptr!
 *   - GetTitanVersion() -> 0x00090800 (Titan 980 CSLCameraVersion)
 *   - GetHwVersion()    -> 0x00980100 (Titan 980 / IPE680 HW version)
 */
static void *g_camx_hw_iface_vtable[8] = { NULL };
static void *g_camx_hw_iface_singleton[4] = { (void *)g_camx_hw_iface_vtable, NULL, NULL, NULL };

void *
bionic_shim_hw_iface_get_instance(void)
{
	return (void *)g_camx_hw_iface_singleton;
}

uint32_t
bionic_shim_hw_iface_get_titan_version(void *self)
{
	(void)self;
	return 0x00090800u;
}

uint32_t
bionic_shim_hw_iface_get_hw_version(void *self)
{
	(void)self;
	return 0x00980100u;
}

/*
 * CamX::ChiImageFormatUtils::GetFormatAlignment(uint32_t plane, const CamImageFormat&, int isGralloc)
 * Binary-verified in libcamximageformatutils.so @0x259d0..0x25c30:
 *   Returns packed 64-bit struct { uint32_t strideAlignment; uint32_t scanlineAlignment; } in x0.
 *   Registered at BIONIC_SHIM_FALLBACK so loading real libcamximageformatutils.so overrides automatically.
 */
uint64_t
bionic_shim_chi_get_format_alignment(uint32_t plane_idx, const void *cam_img_fmt, int is_gralloc)
{
	(void)plane_idx;
	(void)is_gralloc;
	uint32_t stride_align = 64u;
	uint32_t scan_align = 64u;
	if (cam_img_fmt != NULL) {
		uint32_t fmt = 0u;
		memcpy(&fmt, cam_img_fmt, sizeof(fmt));
		/* UBWC formats (0x0c=TP10, 0x0d=NV12, 0x0e=NV12_4R, 0x24=GBR, 0x27=BAYER10, 0x2a=BAYER12) */
		if (fmt == 0x0cu || fmt == 0x0du || fmt == 0x0eu ||
		    fmt == 0x24u || fmt == 0x27u || fmt == 0x2au) {
			stride_align = 128u;
			scan_align = 32u;
		}
	}
	return ((uint64_t)scan_align << 32) | (uint64_t)stride_align;
}

static uint8_t g_camx_settings_mgr_fallback[65536];
static void *camx_settings_mgr_get_instance_fb(void *static_settings_out)
{
	(void)static_settings_out;
	return (void *)g_camx_settings_mgr_fallback;
}

static uint32_t g_chilog_enable_chx_fb = 0u;
static uint32_t g_chilog_enable_sys_fb = 0u;
static void camx_chilog_fb(const char *a, const char *b, const char *c, const char *d,
    const char *e, int line, const char *fmt, ...)
{
	(void)a; (void)b; (void)c; (void)d; (void)e; (void)line; (void)fmt;
}

/* Fallback zlib gz* stubs (overridden if real libz is loaded; closes libopencv.so & libswregistrationalgo.so) */
static void *bionic_gzopen_fb(const char *path, const char *mode) { (void)path; (void)mode; return NULL; }
static int   bionic_gzclose_fb(void *f) { (void)f; return -1; }
static int   bionic_gzeof_fb(void *f) { (void)f; return 1; }
static char *bionic_gzgets_fb(void *f, char *buf, int len) { (void)f; (void)buf; (void)len; return NULL; }
static int   bionic_gzputs_fb(void *f, const char *s) { (void)f; (void)s; return -1; }
static int   bionic_gzrewind_fb(void *f) { (void)f; return -1; }

struct camx_time_s {
	uint64_t seconds;
	uint64_t nanoSeconds;
};
static void camx_os_gettime(struct camx_time_s *t)
{
	if (t == NULL) return;
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	t->seconds = (uint64_t)ts.tv_sec;
	t->nanoSeconds = (uint64_t)ts.tv_nsec;
}
#if !defined(__aarch64__) || !defined(__APPLE__)
static int camx_os_fprintf(FILE *fp, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	int r = vfprintf(fp ? fp : stderr, fmt, ap);
	va_end(ap);
	return r;
}
#endif
static char *camx_os_strtok_r(char *str, const char *delim, char **saveptr)
{
	return strtok_r(str, delim, saveptr);
}
static size_t
camx_os_get_file_size(const char *path)
{
	if (path == NULL) return 0;
	char remapped[512];
	const char *p = bionic_shim_remap_path(path, remapped, sizeof(remapped));
	struct stat st;
	if (stat(p, &st) != 0 || st.st_size < 0) return 0;
	return (size_t)st.st_size;
}
static int   camx_os_fseek(FILE *fp, long off, int whence)
{
	FILE *nfp = bionic_norm_fp(fp);
	return nfp ? fseek(nfp, off, whence) : -1;
}
static long  camx_os_ftell(FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp ? ftell(nfp) : -1L; }
static int   camx_os_fflush(FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp ? fflush(nfp) : 0; }
static int   camx_os_fileno(FILE *fp) { FILE *nfp = bionic_norm_fp(fp); return nfp ? fileno(nfp) : -1; }
static void  camx_os_raise_abort(void) { abort(); }
static void  camx_log_update_info(void *dbg_info, int flags) { (void)dbg_info; (void)flags; }
static void  camx_update_assert_mask(uint32_t mask) { (void)mask; }

static void
camx_os_get_property_list(void (*cb)(const char *key, const char *val, void *cookie), void *cookie)
{
	if (cb == NULL) return;
	for (size_t i = 0; i < sizeof(k_nx789j_props) / sizeof(k_nx789j_props[0]); i++) {
		cb(k_nx789j_props[i].key, k_nx789j_props[i].val, cookie);
	}
}

static size_t
camx_os_get_files_from_path(const char *path, size_t max_name_len, char *out_files,
    const char *p0, const char *p1, const char *p2, const char *p3, const char *p4)
{
	(void)path; (void)max_name_len; (void)p0; (void)p1; (void)p2; (void)p3; (void)p4;
	if (out_files != NULL && max_name_len > 0u) out_files[0] = '\0';
	return 0u;
}

static void  m2_aibinder_dec_strong(void *b) { (void)b; }
static void *m2_asvc_get(const char *name) { (void)name; return NULL; }
static void  m2_astatus_delete(void *s) { (void)s; }
static bool  m2_astatus_is_ok(const void *s) { (void)s; return false; }
static void  m2_aidl_from_binder(const void *sp)
{
	(void)sp;
#if defined(__aarch64__)
	__asm__ volatile("cbz x8, 1f\n stp xzr, xzr, [x8]\n 1:\n" ::: "memory");
#endif
}
static int32_t m2_mapper_get_from_desc(void) { return -1; }
static void  m2_hidl_str_ctor(void *self, const void *arg)
{
	(void)arg;
	if (self != NULL) memset(self, 0, 16u);
}
static void  m2_hidl_str_dtor(void *self) { (void)self; }
static void  m2_hidl_ret_dtor(void *self) { (void)self; }
static void *m2_load_sphal_lib(const char *name, int flag) { (void)name; (void)flag; return NULL; }
static void *m2_native_handle_create(int num_fds, int num_ints)
{
	if (num_fds < 0 || num_ints < 0 || num_fds > 16 || num_ints > 256) return NULL;
	size_t bytes = sizeof(int) * (3u + (size_t)num_fds + (size_t)num_ints);
	int *h = (int *)calloc(1u, bytes);
	if (h != NULL) { h[0] = (int)bytes; h[1] = num_fds; h[2] = num_ints; }
	return h;
}
static int m2_native_handle_delete(void *h) { free(h); return 0; }
static int   camx_os_strnicmp(const char *a, const char *b, size_t n) { return strncasecmp(a, b, n); }
static uint32_t camx_atomic_inc_u(volatile uint32_t *p) { return __atomic_add_fetch(p, 1u, __ATOMIC_SEQ_CST); }
static uint32_t camx_atomic_dec_u(volatile uint32_t *p) { return __atomic_sub_fetch(p, 1u, __ATOMIC_SEQ_CST); }
static uint32_t camx_atomic_load_u(volatile uint32_t *p) { return __atomic_load_n(p, __ATOMIC_SEQ_CST); }

/* Bit-exact CamX::Hashmap (matches libcamxcommonutils.so HashmapParams & value-copy semantics) */
typedef struct {
	uint8_t *key_bytes;
	uint8_t *val_bytes;
} camx_hm_entry_t;

typedef struct {
	uint32_t         raw_key_size; /* 0 => pointer value itself (8B) */
	uint32_t         raw_val_size; /* 0 => pointer value itself (8B) */
	size_t           eff_key_size;
	size_t           eff_val_size;
	camx_hm_entry_t *entries;
	size_t           count;
	size_t           cap;
} camx_hashmap_t;

struct camx_hashmap_params {
	uint32_t capacity;
	float    load_factor;
	uint32_t key_size;
	uint32_t value_size;
	uint32_t preallocate;
	uint32_t pad;
};

static void *camx_hashmap_create(const struct camx_hashmap_params *p)
{
	camx_hashmap_t *hm = calloc(1, sizeof(*hm));
	if (hm == NULL) return NULL;
	hm->raw_key_size = p ? p->key_size : 0u;
	hm->raw_val_size = p ? p->value_size : 0u;
	hm->eff_key_size = hm->raw_key_size ? (size_t)hm->raw_key_size : sizeof(void *);
	hm->eff_val_size = hm->raw_val_size ? (size_t)hm->raw_val_size : sizeof(void *);
	size_t init_cap = (p && p->capacity > 0u) ? (size_t)p->capacity : 64u;
	if (init_cap < 16u) init_cap = 16u;
	if (init_cap > 4096u) init_cap = 4096u;
	hm->entries = calloc(init_cap, sizeof(camx_hm_entry_t));
	if (hm->entries == NULL) {
		free(hm);
		return NULL;
	}
	hm->cap = init_cap;
	return hm;
}

static const void *camx_hm_key_ptr(const camx_hashmap_t *hm, void * const *key_arg)
{
	return (hm->raw_key_size == 0u) ? (const void *)key_arg : (const void *)(*key_arg);
}

static const void *camx_hm_val_ptr(const camx_hashmap_t *hm, void * const *val_arg)
{
	return (hm->raw_val_size == 0u) ? (const void *)val_arg : (const void *)(*val_arg);
}

static int camx_hashmap_put(void *vhm, void *key, void *val)
{
	camx_hashmap_t *hm = (camx_hashmap_t *)vhm;
	if (hm == NULL || key == NULL) return 4;
	const void *kp = camx_hm_key_ptr(hm, &key);
	const void *vp = camx_hm_val_ptr(hm, &val);
	for (size_t i = 0; i < hm->count; i++) {
		if (memcmp(hm->entries[i].key_bytes, kp, hm->eff_key_size) == 0) {
			if (val != NULL || hm->raw_val_size == 0u) {
				memcpy(hm->entries[i].val_bytes, vp, hm->eff_val_size);
			} else {
				memset(hm->entries[i].val_bytes, 0, hm->eff_val_size);
			}
			return 0;
		}
	}
	if (hm->count >= hm->cap) {
		size_t ncap = hm->cap ? hm->cap * 2u : 64u;
		camx_hm_entry_t *ne = realloc(hm->entries, ncap * sizeof(camx_hm_entry_t));
		if (ne == NULL) return 2;
		hm->entries = ne;
		hm->cap = ncap;
	}
	uint8_t *kb = malloc(hm->eff_key_size);
	uint8_t *vb = calloc(1, hm->eff_val_size);
	if (kb == NULL || vb == NULL) {
		free(kb);
		free(vb);
		return 2;
	}
	memcpy(kb, kp, hm->eff_key_size);
	if (val != NULL || hm->raw_val_size == 0u) {
		memcpy(vb, vp, hm->eff_val_size);
	}
	hm->entries[hm->count].key_bytes = kb;
	hm->entries[hm->count].val_bytes = vb;
	hm->count++;
	return 0;
}

static int camx_hashmap_get(const void *vhm, void *key, void *out_val)
{
	/* Binary-verified in libcamxcommonutils.so @0x31bbc & libcamxcoreutils.so @0xeaf40..0xeaf48:
	 * NULL args return 4 (CamxResultEInvalidArg); absent key MUST return 6 (CamxResultENoSuch),
	 * which Packet::AddCmdBufferReference checks via `cmp w0, #0x6` to recurse into child CmdBuffers! */
	const camx_hashmap_t *hm = (const camx_hashmap_t *)vhm;
	if (hm == NULL || key == NULL || out_val == NULL) return 4;
	const void *kp = camx_hm_key_ptr(hm, &key);
	for (size_t i = 0; i < hm->count; i++) {
		if (memcmp(hm->entries[i].key_bytes, kp, hm->eff_key_size) == 0) {
			memcpy(out_val, hm->entries[i].val_bytes, hm->eff_val_size);
			return 0; /* CamxResultSuccess */
		}
	}
	return 6; /* CamxResultENoSuch */
}

static int camx_hashmap_get_in_place(const void *vhm, void *key, void **pp_val)
{
	/* Binary-verified in libcamxcommonutils.so @0x31bbc:
	 * NULL args return 4 (CamxResultEInvalidArg); absent key returns 6 (CamxResultENoSuch). */
	const camx_hashmap_t *hm = (const camx_hashmap_t *)vhm;
	if (pp_val != NULL) *pp_val = NULL;
	if (hm == NULL || key == NULL || pp_val == NULL) return 4;
	const void *kp = camx_hm_key_ptr(hm, &key);
	for (size_t i = 0; i < hm->count; i++) {
		if (memcmp(hm->entries[i].key_bytes, kp, hm->eff_key_size) == 0) {
			*pp_val = hm->entries[i].val_bytes;
			return 0; /* CamxResultSuccess */
		}
	}
	return 6; /* CamxResultENoSuch */
}

static int camx_hashmap_remove(void *vhm, void *key)
{
	/* Binary-verified in libcamxcommonutils.so @0x31dd0..0x322a8:
	 * returns 0 (CamxResultSuccess) if found & removed, 6 if invalid/not found. */
	camx_hashmap_t *hm = (camx_hashmap_t *)vhm;
	if (hm == NULL || key == NULL) return 6;
	const void *kp = camx_hm_key_ptr(hm, &key);
	for (size_t i = 0; i < hm->count; i++) {
		if (memcmp(hm->entries[i].key_bytes, kp, hm->eff_key_size) == 0) {
			free(hm->entries[i].key_bytes);
			free(hm->entries[i].val_bytes);
			if (i + 1u < hm->count) {
				memmove(&hm->entries[i], &hm->entries[i + 1u],
				    (hm->count - i - 1u) * sizeof(camx_hm_entry_t));
			}
			hm->count--;
			hm->entries[hm->count].key_bytes = NULL;
			hm->entries[hm->count].val_bytes = NULL;
			return 0; /* CamxResultSuccess */
		}
	}
	return 6;
}

static void camx_hashmap_clear(void *vhm)
{
	camx_hashmap_t *hm = (camx_hashmap_t *)vhm;
	if (hm == NULL) return;
	for (size_t i = 0; i < hm->count; i++) {
		free(hm->entries[i].key_bytes);
		free(hm->entries[i].val_bytes);
	}
	hm->count = 0;
}

static void camx_hashmap_foreach(void *vhm, void (*fn)(void *), int remove_nodes)
{
	camx_hashmap_t *hm = (camx_hashmap_t *)vhm;
	if (hm == NULL) return;
	for (size_t i = 0; i < hm->count; i++) {
		if (fn != NULL) {
			fn(hm->entries[i].val_bytes);
		}
		if (remove_nodes == 1) {
			free(hm->entries[i].key_bytes);
			free(hm->entries[i].val_bytes);
		}
	}
	if (remove_nodes == 1) {
		hm->count = 0;
	}
}

static void camx_hashmap_destroy(void *vhm)
{
	camx_hashmap_t *hm = (camx_hashmap_t *)vhm;
	if (hm == NULL) return;
	camx_hashmap_clear(hm);
	free(hm->entries);
	free(hm);
}

void *bionic_shim_hashmap_create(const struct bionic_camx_hashmap_params *p)
{
	struct camx_hashmap_params lp;
	if (p == NULL) return camx_hashmap_create(NULL);
	lp.capacity = p->capacity;
	lp.load_factor = p->load_factor;
	lp.key_size = p->key_size;
	lp.value_size = p->value_size;
	lp.preallocate = p->preallocate;
	lp.pad = p->pad;
	return camx_hashmap_create(&lp);
}
int  bionic_shim_hashmap_put(void *vhm, void *key, void *val)        { return camx_hashmap_put(vhm, key, val); }
int  bionic_shim_hashmap_get(const void *vhm, void *key, void *out)  { return camx_hashmap_get(vhm, key, out); }
int  bionic_shim_hashmap_get_in_place(const void *vhm, void *key, void **pp_val) { return camx_hashmap_get_in_place(vhm, key, pp_val); }
int  bionic_shim_hashmap_remove(void *vhm, void *key)                { return camx_hashmap_remove(vhm, key); }
void bionic_shim_hashmap_clear(void *vhm)                            { camx_hashmap_clear(vhm); }
void bionic_shim_hashmap_destroy(void *vhm)                          { camx_hashmap_destroy(vhm); }

/* ---- 4. Fallback com.qti.stats.common.so stubs (Tier 1: overridden if real .so loaded) ---- */
static uint8_t g_stats_algo_settings_init = 0;

static void *stub_get_algo_settings(void) { return NULL; }
static int   stub_ret_zero(void) { return 0; }
static int   stub_ret_neg1(void) { return -1; }
static void  stub_void_noop(void) {}
static double stub_q3a_get_time_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
}

static void
bind_darwin_sym(bionic_elf_ctx_t *ctx, const char *bionic_name, const char *darwin_name)
{
	void *p = dlsym(RTLD_DEFAULT, darwin_name ? darwin_name : bionic_name);
	if (p != NULL) {
		bionic_elf_add_shim(ctx, bionic_name, p, BIONIC_SHIM_CORE);
	}
}

#define ADD_CORE(nm, ptr) bionic_elf_add_shim(ctx, (nm), (void *)(uintptr_t)(ptr), BIONIC_SHIM_CORE)
#define ADD_FALLBACK(nm, ptr) bionic_elf_add_shim(ctx, (nm), (void *)(uintptr_t)(ptr), BIONIC_SHIM_FALLBACK)

int
bionic_shims_register(bionic_elf_ctx_t *ctx)
{
	g_shim_ctx = ctx;
	g_bionic_stdin  = stdin;
	g_bionic_stdout = stdout;
	g_bionic_stderr = stderr;

	/* Standard data symbols */
	ADD_CORE("stdin",  &g_bionic_stdin);
	ADD_CORE("stdout", &g_bionic_stdout);
	ADD_CORE("stderr", &g_bionic_stderr);
	ADD_CORE("__sF",   g_bionic_sF);

	/* ABI-translated pthread / time / fs / fortify / bionic symbols */
	ADD_CORE("pthread_mutexattr_init",    bionic_pthread_mutexattr_init);
	ADD_CORE("pthread_mutexattr_destroy", bionic_pthread_mutexattr_destroy);
	ADD_CORE("pthread_mutexattr_settype", bionic_pthread_mutexattr_settype);
	ADD_CORE("pthread_mutex_init",        bionic_pthread_mutex_init);
	ADD_CORE("pthread_mutex_destroy",     bionic_pthread_mutex_destroy);
	ADD_CORE("pthread_mutex_lock",        bionic_pthread_mutex_lock);
	ADD_CORE("pthread_mutex_trylock",     bionic_pthread_mutex_trylock);
	ADD_CORE("pthread_mutex_unlock",      bionic_pthread_mutex_unlock);
	ADD_CORE("pthread_cond_init",         bionic_pthread_cond_init);
	ADD_CORE("pthread_cond_destroy",      bionic_pthread_cond_destroy);
	ADD_CORE("pthread_cond_signal",       bionic_pthread_cond_signal);
	ADD_CORE("pthread_cond_broadcast",    bionic_pthread_cond_broadcast);
	ADD_CORE("pthread_cond_wait",         bionic_pthread_cond_wait);
	ADD_CORE("pthread_cond_timedwait",    bionic_pthread_cond_timedwait);
	ADD_CORE("pthread_key_create",        bionic_pthread_key_create);
	ADD_CORE("pthread_key_delete",        bionic_pthread_key_delete);
	ADD_CORE("pthread_getspecific",       bionic_pthread_getspecific);
	ADD_CORE("pthread_setspecific",       bionic_pthread_setspecific);
	ADD_CORE("pthread_create",            bionic_pthread_create);
	ADD_CORE("pthread_once",              bionic_shim_pthread_once);
	ADD_CORE("pthread_setname_np",        bionic_pthread_setname_np);
	ADD_CORE("pthread_join",              pthread_join);
	ADD_CORE("pthread_detach",            pthread_detach);
	ADD_CORE("pthread_self",              pthread_self);
	ADD_CORE("pthread_equal",             pthread_equal);
	ADD_CORE("pthread_rwlock_init",       bionic_shim_pthread_rwlock_init);
	ADD_CORE("pthread_rwlock_destroy",    bionic_shim_pthread_rwlock_destroy);
	ADD_CORE("pthread_rwlock_rdlock",     bionic_shim_pthread_rwlock_rdlock);
	ADD_CORE("pthread_rwlock_wrlock",     bionic_shim_pthread_rwlock_wrlock);
	ADD_CORE("pthread_rwlock_unlock",     bionic_shim_pthread_rwlock_unlock);
	ADD_CORE("pthread_attr_init",         bionic_shim_pthread_attr_init);
	ADD_CORE("pthread_attr_destroy",      bionic_shim_pthread_attr_destroy);
	ADD_CORE("pthread_attr_setstacksize", bionic_shim_pthread_attr_setstacksize);
	ADD_CORE("pthread_attr_getstack",     bionic_shim_pthread_attr_getstack);
	ADD_CORE("pthread_getattr_np",        bionic_shim_pthread_getattr_np);

	ADD_CORE("clock_gettime",             bionic_clock_gettime);
	ADD_CORE("fopen",                     bionic_fopen);
	ADD_CORE("open",                      bionic_open);
	ADD_CORE("__open_2",                  bionic_open_2);
	ADD_CORE("openat",                    bionic_openat);
	ADD_CORE("fcntl",                     bionic_fcntl);
	ADD_CORE("stat",                      bionic_shim_stat_aarch64);
	ADD_CORE("fstat",                     bionic_shim_fstat_aarch64);
	ADD_CORE("lstat",                     bionic_lstat_aarch64);
	ADD_CORE("mmap",                      bionic_shim_mmap);
	ADD_CORE("mprotect",                  mprotect);
	ADD_CORE("munmap",                    munmap);
	ADD_CORE("madvise",                   bionic_shim_madvise);
	ADD_CORE("mremap",                    bionic_mremap);
	ADD_CORE("memalign",                  bionic_shim_memalign);
	ADD_CORE("fegetenv",                  bionic_shim_fegetenv);
	ADD_CORE("fesetenv",                  bionic_shim_fesetenv);
	ADD_CORE("getauxval",                 bionic_getauxval);
	ADD_CORE("sysconf",                   bionic_sysconf);
	ADD_CORE("__errno",                   bionic_errno);
	ADD_CORE("__ctype_get_mb_cur_max",    bionic_ctype_get_mb_cur_max);
	ADD_CORE("sincos",                    bionic_sincos);
	ADD_CORE("sincosf",                   bionic_sincosf);
	ADD_CORE("__memcpy_chk",              bionic_memcpy_chk);
	ADD_CORE("__memmove_chk",             bionic_memmove_chk);
	ADD_CORE("__memset_chk",              bionic_memset_chk);
	ADD_CORE("__strlen_chk",              bionic_strlen_chk);
	ADD_CORE("__strlcpy_chk",             bionic_strlcpy_chk);
	ADD_CORE("__strlcat_chk",             bionic_strlcat_chk);
	ADD_CORE("__strchr_chk",              bionic_strchr_chk);
	ADD_CORE("__strrchr_chk",             bionic_strrchr_chk);
	ADD_CORE("__write_chk",               bionic_write_chk);
	ADD_CORE("__read_chk",                bionic_read_chk);
	ADD_CORE("__fread_chk",               bionic_fread_chk);
	ADD_CORE("__fwrite_chk",              bionic_fwrite_chk);
	ADD_CORE("ferror",                    bionic_ferror);
	ADD_CORE("fileno",                    bionic_fileno);
	ADD_CORE("fclose",                    bionic_fclose);
	ADD_CORE("feof",                      bionic_feof);
	ADD_CORE("fflush",                    bionic_fflush);
	ADD_CORE("fgetc",                     bionic_fgetc);
	ADD_CORE("fgets",                     bionic_fgets);
	ADD_CORE("fputc",                     bionic_fputc);
	ADD_CORE("fputs",                     bionic_fputs);
	ADD_CORE("fread",                     bionic_fread);
	ADD_CORE("fseek",                     bionic_fseek);
	ADD_CORE("fseeko",                    bionic_fseeko);
	ADD_CORE("ftell",                     bionic_ftell);
	ADD_CORE("ftello",                    bionic_ftello);
	ADD_CORE("fwrite",                    bionic_fwrite);
	ADD_CORE("getc",                      bionic_getc);
	ADD_CORE("rewind",                    bionic_rewind);
	ADD_CORE("ungetc",                    bionic_ungetc);
	ADD_CORE("fputwc",                    bionic_fputwc);
	ADD_CORE("getwc",                     bionic_getwc);
	ADD_CORE("ungetwc",                   bionic_ungetwc);
	ADD_CORE("mkstemp",                   bionic_mkstemp);
	ADD_CORE("newlocale",                 bionic_newlocale);
	ADD_CORE("freelocale",                bionic_freelocale);
	ADD_CORE("setlocale",                 bionic_setlocale);
	ADD_CORE("syslog",                    bionic_syslog);
	ADD_CORE("fseeko64",                  bionic_fseeko64);
	ADD_CORE("ftello64",                  bionic_ftello64);
	ADD_CORE("__vsnprintf_chk",           bionic_vsnprintf_chk);
	ADD_CORE("__vsprintf_chk",            bionic_vsprintf_chk);
	ADD_CORE("vsnprintf",                 bionic_vsnprintf);
	ADD_CORE("vfprintf",                  bionic_vfprintf);
	ADD_CORE("vdprintf",                  bionic_vdprintf);
	ADD_CORE("vasprintf",                 bionic_vasprintf);
	ADD_CORE("__android_log_vprint",      bionic_android_log_vprint);
	ADD_CORE("vsscanf",                   bionic_vsscanf);
#if defined(__aarch64__) && defined(__APPLE__)
	ADD_CORE("snprintf",                  bionic_snprintf_thunk);
	ADD_CORE("sprintf",                   bionic_sprintf_thunk);
	ADD_CORE("fscanf",                    bionic_fscanf_thunk);
	ADD_CORE("sscanf",                    bionic_sscanf_thunk);
	ADD_CORE("printf",                    bionic_printf_thunk);
	ADD_CORE("fprintf",                   bionic_fprintf_thunk);
	ADD_CORE("__android_log_print",       bionic_alog_thunk);
#else
	ADD_CORE("snprintf",                  snprintf);
	ADD_CORE("sprintf",                   sprintf);
	ADD_CORE("fscanf",                    bionic_fscanf_host);
	ADD_CORE("sscanf",                    sscanf);
	ADD_CORE("printf",                    printf);
	ADD_CORE("fprintf",                   fprintf);
	ADD_CORE("__android_log_print",       bionic_android_log_print);
#endif
	ADD_CORE("__gnu_strerror_r",          bionic_gnu_strerror_r);
	ADD_CORE("strerror_r",                bionic_xsi_strerror_r);
	ADD_CORE("dl_iterate_phdr",           bionic_dl_iterate_phdr);
	ADD_CORE("isspace",                   bionic_isspace);
	ADD_CORE("tolower",                   bionic_tolower);
	ADD_CORE("toupper",                   bionic_toupper);
	ADD_CORE("isdigit_l",                 bionic_isdigit_l);
	ADD_CORE("islower_l",                 bionic_islower_l);
	ADD_CORE("isupper_l",                 bionic_isupper_l);
	ADD_CORE("isxdigit_l",                bionic_isxdigit_l);
	ADD_CORE("tolower_l",                 bionic_tolower_l);
	ADD_CORE("toupper_l",                 bionic_toupper_l);
	ADD_CORE("erfcf",                     bionic_erfcf);
	ADD_CORE("expm1f",                    bionic_expm1f);
	ADD_CORE("hypotf",                    bionic_hypotf);
	ADD_CORE("log1p",                     bionic_log1p);
	ADD_CORE("lrint",                     bionic_lrint);
	ADD_CORE("lrintf",                    bionic_lrintf);
	ADD_CORE("nanf",                      bionic_nanf);
	ADD_CORE("nextafterf",                bionic_nextafterf);
	ADD_CORE("access",                    bionic_access);
	ADD_CORE("mkdir",                     bionic_mkdir);
	ADD_CORE("remove",                    bionic_remove);
	ADD_CORE("rename",                    bionic_rename);
	ADD_CORE("atof",                      atof);
	ADD_CORE("bsearch",                   bsearch);
	ADD_CORE("exit",                      exit);
	ADD_CORE("flock",                     flock);
	ADD_CORE("fsync",                     fsync);
	ADD_CORE("getpagesize",               getpagesize);
	ADD_CORE("getuid",                    getuid);
	ADD_CORE("setenv",                    setenv);
	ADD_CORE("strcpy",                    strcpy);
	ADD_CORE("strdup",                    strdup);
	ADD_CORE("strerror",                  strerror);
	ADD_CORE("strftime",                  strftime);
	ADD_CORE("strncpy",                   strncpy);
	ADD_CORE("strspn",                    strspn);
	ADD_CORE("time",                      time);
	ADD_CORE("wmemcpy",                   wmemcpy);
	ADD_CORE("wmemmove",                  wmemmove);
	ADD_CORE("wmemset",                   wmemset);
	ADD_CORE("__assert",                  bionic_assert);
	ADD_CORE("__assert2",                 bionic_assert2);
	ADD_CORE("android_set_abort_message", bionic_android_set_abort_message);
	ADD_CORE("__system_property_get",     bionic_shim_system_property_get);
	ADD_CORE("property_get",              bionic_shim_property_get);
	ADD_CORE("property_get_bool",         bionic_shim_property_get_bool);
	ADD_CORE("property_get_int32",        bionic_shim_property_get_int32);
	ADD_CORE("atrace_get_enabled_tags",   bionic_atrace_get_enabled_tags);
	ADD_CORE("atrace_begin_body",         bionic_atrace_begin_body);
	ADD_CORE("atrace_end_body",           bionic_atrace_end_body);
	ADD_CORE("__cfi_slowpath",            bionic_cfi_slowpath);
	ADD_CORE("__cxa_atexit",              bionic_cxa_atexit);
	ADD_CORE("__cxa_finalize",            bionic_cxa_finalize);
	ADD_CORE("__cxa_thread_atexit_impl",  bionic_cxa_thread_atexit_impl);
	ADD_CORE("__register_atfork",         bionic_register_atfork);
	ADD_CORE("dlopen",                    bionic_dlopen);
	ADD_CORE("dlsym",                     bionic_shim_dlsym);
	ADD_CORE("dlclose",                   bionic_shim_dlclose);
	ADD_CORE("dlerror",                   bionic_shim_dlerror);
	ADD_CORE("dladdr",                    bionic_dladdr);
	ADD_CORE("sendfile",                  bionic_sendfile);
	ADD_CORE("gettid",                    bionic_shim_gettid);
	ADD_CORE("syscall",                   bionic_shim_syscall6);
	ADD_CORE("__cxa_guard_acquire",       bionic_shim_cxa_guard_acquire);
	ADD_CORE("__cxa_guard_release",       bionic_shim_cxa_guard_release);
	ADD_CORE("__cxa_guard_abort",         bionic_shim_cxa_guard_abort);

	/* Direct Darwin libc / libm / libunwind symbols (identical AArch64 ABI) */
	static const char *const k_direct[] = {
		/* Unwind (for Android libc++ exceptions) */
		"_Unwind_DeleteException", "_Unwind_GetIP", "_Unwind_GetLanguageSpecificData",
		"_Unwind_GetRegionStart", "_Unwind_RaiseException", "_Unwind_Resume",
		"_Unwind_SetGR", "_Unwind_SetIP",
		/* Memory / string / stdio / stdlib */
		"abort", "aligned_alloc", "atoi", "calloc", "free", "getenv", "malloc",
		"posix_memalign", "qsort", "realloc",
		"__stack_chk_fail",
		"memchr", "memcmp", "memcpy", "memmove", "memset",
		"strchr", "strcmp", "strlcat", "strlcpy", "strlen", "strncmp", "strnlen",
		"strrchr", "strstr", "strtok_r",
		"strtod", "strtof", "strtol", "strtold", "strtoll", "strtoul", "strtoull",
		"strtod_l", "strtof_l", "strtold_l", "strtoll_l", "strtoull_l",
		"strcoll_l", "strftime_l", "strxfrm_l",
		"getline", "putchar", "puts",
		/* Wide / locale */
		"btowc", "localeconv", "mbrlen", "mbrtowc",
		"mbsnrtowcs", "mbsrtowcs", "mbtowc", "swprintf",
		"towlower_l", "towupper_l", "uselocale", "wcrtomb", "wcscoll_l",
		"wcslen", "wcsnrtombs", "wcstod", "wcstof", "wcstol", "wcstold", "wcstoll",
		"wcstoul", "wcstoull", "wcsxfrm_l", "wctob", "wmemchr", "wmemcmp",
		"iswalpha_l", "iswblank_l", "iswcntrl_l", "iswdigit_l", "iswlower_l",
		"iswprint_l", "iswpunct_l", "iswspace_l", "iswupper_l", "iswxdigit_l",
		/* POSIX / time / syslog */
		"chdir", "close", "closedir", "closelog", "fchmod", "fchmodat", "fdopendir",
		"ftruncate", "getcwd", "getpid", "gettimeofday", "ioctl", "link",
		"localtime", "localtime_r", "nanosleep", "opendir", "openlog",
		"pathconf", "read", "readdir", "readlink", "realpath", "rmdir", "sched_yield",
		"statvfs", "symlink", "truncate", "unlink", "unlinkat",
		"usleep", "utimensat", "write",
		/* Math */
		"acos", "acosf", "asin", "asinf", "atan", "atanf", "atan2", "atan2f",
		"cbrt", "ceil", "ceilf", "cos", "cosf", "exp", "expf", "exp2", "exp2f",
		"floor", "floorf", "fmod", "fmodf", "frexp", "frexpf", "hypot", "ldexp", "ldexpf",
		"log", "logf", "log2", "log2f", "log10", "log10f", "logb",
		"pow", "powf", "round", "roundf", "scalbn", "sin", "sinf", "sinh", "sinhf",
		"sqrt", "sqrtf", "tan", "tanf", "tanh", "tanhf", "trunc", "truncf",
	};
	for (size_t i = 0; i < sizeof(k_direct) / sizeof(k_direct[0]); i++) {
		bind_darwin_sym(ctx, k_direct[i], k_direct[i]);
	}

	/* Native libcamxcommonutils.so shims (avoids Android libutilscallstack/libutils/libsync) */
	ADD_CORE("_Z10CamxCallocmiiPKcj",                   camx_calloc);
	ADD_CORE("_Z8CamxFreePviPKcj",                      camx_free);
	ADD_CORE("_ZnwmiiPKcj",                             camx_op_new);
	ADD_CORE("_ZnamiiPKcj",                             camx_op_new);
	ADD_CORE("_ZdlPviiPKcj",                            camx_op_delete);
	ADD_CORE("_ZdaPviiPKcj",                            camx_op_delete);
	ADD_CORE("_ZN4CamX9g_logInfoE",                     g_camx_log_info);
	ADD_CORE("_ZN4CamX16g_logInfoUpdatedE",             &g_camx_log_info_updated);
	ADD_CORE("_ZN4CamX11g_traceInfoE",                  g_camx_trace_info);
	ADD_CORE("_ZN4CamX3Log13GroupToStringEm",           camx_log_group_to_str);
	ADD_CORE("_ZN4CamX3Log11GetFileNameEPKc",           camx_log_get_filename);
#if defined(__aarch64__) && defined(__APPLE__)
	ADD_CORE("_ZN4CamX3Log9LogSystemEmPKcjS2_z",        bionic_camx_log_thunk);
	ADD_CORE("_ZN4CamX7OsUtils7FPrintFEP7__sFILEPKcz",  bionic_fprintf_thunk);
#else
	ADD_CORE("_ZN4CamX3Log9LogSystemEmPKcjS2_z",        camx_log_system);
	ADD_CORE("_ZN4CamX7OsUtils7FPrintFEP7__sFILEPKcz",  camx_os_fprintf);
#endif
	ADD_CORE("_ZN4CamX5Mutex6CreateEPKc",               camx_mutex_create);
	ADD_CORE("_ZN4CamX5Mutex7DestroyEv",                camx_mutex_destroy);
	ADD_CORE("_ZN4CamX5Mutex4LockEv",                   camx_mutex_lock);
	ADD_CORE("_ZN4CamX5Mutex6UnlockEv",                 camx_mutex_unlock);
	ADD_CORE("_ZN4CamX5Mutex7TryLockEv",                camx_mutex_trylock);
	ADD_CORE("_ZN4CamX5Mutex15GetNativeHandleEv",       camx_mutex_get_native_handle);
	ADD_CORE("_ZN4CamX9Condition6CreateEPKc",           camx_cond_create);
	ADD_CORE("_ZN4CamX9Condition7DestroyEv",            camx_cond_destroy);
	ADD_CORE("_ZN4CamX9Condition6SignalEv",             camx_cond_signal);
	ADD_CORE("_ZN4CamX9Condition4WaitEP15pthread_mutex_t", camx_cond_wait);
	ADD_CORE("_ZN4CamX9Condition9TimedWaitEP15pthread_mutex_tj", camx_cond_timedwait);
	ADD_CORE("_ZN4CamX7OsUtils5FOpenEPKcS2_",           camx_os_fopen);
	ADD_CORE("_ZN4CamX7OsUtils5FReadEPvmmmP7__sFILE",   camx_os_fread);
	ADD_CORE("_ZN4CamX7OsUtils6FWriteEPKvmmP7__sFILE",  camx_os_fwrite);
	ADD_CORE("_ZN4CamX7OsUtils6FCloseEP7__sFILE",       camx_os_fclose);
	ADD_CORE("_ZN4CamX7OsUtils6FScanFEP7__sFILEPKcz",   camx_os_fscanf);
	ADD_CORE("_ZN4CamX7OsUtils7StrLCpyEPcPKcm",         camx_os_strlcpy);
	ADD_CORE("_ZN4CamX7OsUtils7StrLCatEPcPKcm",         camx_os_strlcat);
	ADD_CORE("_ZN4CamX7OsUtils6LibMapEPKc",             camx_os_libmap);
	ADD_CORE("_ZN4CamX7OsUtils10LibGetAddrEPvPKc",      camx_os_libgetaddr);
	ADD_CORE("_ZN4CamX7OsUtils8LibUnmapEPv",            camx_os_libunmap);
	ADD_CORE("_ZN4CamX7OsUtils11GetDateTimeEP12CamxDateTime", camx_os_get_datetime);
	ADD_CORE("_ZN4CamX7OsUtils24GetCoreDumpDirectoryPathEv", camx_os_get_coredump_dir);
	ADD_CORE("_ZN4CamX7OsUtils19LoadPreBuiltLibraryEPKcS2_PPvS2_", camx_os_load_prebuilt_lib);
	ADD_CORE("_ZN4CamX8OEMUtils24GetTimeoutinMillisecondsEv", camx_oem_get_timeout_ms);
	ADD_CORE("_ZN4CamX8OEMUtils20GetDataDirectoryPathENS_11OEMUTILSDIRE", camx_oem_get_data_dir);
	ADD_CORE("_ZN4CamX7OsUtils7GetTimeEP8CamxTime",     camx_os_gettime);
	ADD_CORE("_ZN4CamX7OsUtils15StrTokReentrantEPcPKcPS1_", camx_os_strtok_r);
	ADD_CORE("_ZN4CamX7OsUtils11GetFileSizeEPKc",       camx_os_get_file_size);
	ADD_CORE("_ZN4CamX7OsUtils5FSeekEP7__sFILEli",      camx_os_fseek);
	ADD_CORE("_ZN4CamX7OsUtils5FTellEP7__sFILE",        camx_os_ftell);
	ADD_CORE("_ZN4CamX7OsUtils6FFlushEP7__sFILE",       camx_os_fflush);
	ADD_CORE("_ZN4CamX7OsUtils6FileNoEP7__sFILE",       camx_os_fileno);
	ADD_CORE("_ZN4CamX7OsUtils11GetFileNameEPKc",       camx_log_get_filename);
	ADD_CORE("_ZN4CamX7OsUtils15GetPropertyListEPFvPKcS2_PvES3_", camx_os_get_property_list);
	ADD_CORE("_ZN4CamX7OsUtils16GetFilesFromPathEPKcmPcS2_S2_S2_S2_S2_", camx_os_get_files_from_path);
	ADD_CORE("_ZN4CamX7OsUtils16RaiseSignalAbortEv",    camx_os_raise_abort);
	ADD_CORE("_ZN4CamX3Log13UpdateLogInfoEP12DebugLogInfoi", camx_log_update_info);
	ADD_CORE("_Z20CamxUpdateAssertMaskj",               camx_update_assert_mask);
	ADD_CORE("_ZN4CamX7OsUtils8StrNICmpEPKcS2_m",       camx_os_strnicmp);
	ADD_CORE("_ZN4CamX14CamxAtomicIncUEPVj",            camx_atomic_inc_u);
	ADD_CORE("_ZN4CamX14CamxAtomicDecUEPVj",            camx_atomic_dec_u);
	ADD_CORE("_ZN4CamX15CamxAtomicLoadUEPVj",           camx_atomic_load_u);
	ADD_CORE("_ZN4CamX7Hashmap6CreateEPKNS_13HashmapParamsE", camx_hashmap_create);
	ADD_CORE("_ZN4CamX7Hashmap3PutEPvS1_",              camx_hashmap_put);
	ADD_CORE("_ZNK4CamX7Hashmap3GetEPvS1_",             camx_hashmap_get);
	ADD_CORE("_ZNK4CamX7Hashmap10GetInPlaceEPvPS1_",    camx_hashmap_get_in_place);
	ADD_CORE("_ZN4CamX7Hashmap6RemoveEPv",              camx_hashmap_remove);
	ADD_CORE("_ZN4CamX7Hashmap7ForeachEPFvPvEi",        camx_hashmap_foreach);
	ADD_CORE("_ZN4CamX7Hashmap7DestroyEv",              camx_hashmap_destroy);
	ADD_CORE("_ZN4CamX7Hashmap5ClearEv",                camx_hashmap_clear);

	/* Titan 980 CamX::HwInterface singleton stubs (com.qti.camx.chiiqutils.so) */
	ADD_CORE("_ZN4CamX11HwInterface11GetInstanceEv",     bionic_shim_hw_iface_get_instance);
	ADD_CORE("_ZN4CamX11HwInterface12GetHwVersionEv",    bionic_shim_hw_iface_get_hw_version);
	ADD_CORE("_ZN4CamX11HwInterface15GetTitanVersionEv", bionic_shim_hw_iface_get_titan_version);

	/* Tier-1 fallbacks (automatically overridden when real Stock .so is loaded) */
	ADD_FALLBACK("_ZN4CamX15SettingsManager11GetInstanceEPNS_14StaticSettingsE",
	    camx_settings_mgr_get_instance_fb);
	ADD_FALLBACK("_ZN4CamX19ChiImageFormatUtils18GetFormatAlignmentEjRKNS_14CamImageFormatEi",
	    bionic_shim_chi_get_format_alignment);
	ADD_FALLBACK("_ZN6ChiLog9LogSystemEPKcS1_S1_S1_S1_iS1_z", camx_chilog_fb);
	ADD_FALLBACK("g_enableChxLogs",   &g_chilog_enable_chx_fb);
	ADD_FALLBACK("g_enableSystemLog", &g_chilog_enable_sys_fb);
	ADD_FALLBACK("gzopen",   bionic_gzopen_fb);
	ADD_FALLBACK("gzclose",  bionic_gzclose_fb);
	ADD_FALLBACK("gzeof",    bionic_gzeof_fb);
	ADD_FALLBACK("gzgets",   bionic_gzgets_fb);
	ADD_FALLBACK("gzputs",   bionic_gzputs_fb);
	ADD_FALLBACK("gzrewind", bionic_gzrewind_fb);

	/* M2a: Minimal no-op Gralloc / AIDL / HIDL / sphal stubs closing real Stock libcamximageformatutils.so */
	ADD_FALLBACK("AIBinder_decStrong",             m2_aibinder_dec_strong);
	ADD_FALLBACK("AServiceManager_checkService",   m2_asvc_get);
	ADD_FALLBACK("AServiceManager_waitForService", m2_asvc_get);
	ADD_FALLBACK("AStatus_delete",                 m2_astatus_delete);
	ADD_FALLBACK("AStatus_isOk",                   m2_astatus_is_ok);
	ADD_FALLBACK("_ZN4aidl6vendor3qti8hardware7display6config14IDisplayConfig10fromBinderERKN3ndk10SpAIBinderE",
	    m2_aidl_from_binder);
	ADD_FALLBACK("_ZN4aidl7android8hardware8graphics9allocator10IAllocator10fromBinderERKN3ndk10SpAIBinderE",
	    m2_aidl_from_binder);
	ADD_FALLBACK("_ZN6mapper23GetFromBufferDescriptorEN4aidl7android8hardware8graphics9allocator20BufferDescriptorInfoE47vendor_qti_hardware_display_common_MetadataTypePvb",
	    m2_mapper_get_from_desc);
	ADD_FALLBACK("_ZN7android8hardware11hidl_stringC1EPKc", m2_hidl_str_ctor);
	ADD_FALLBACK("_ZN7android8hardware11hidl_stringC1ERKNSt3__112basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEE",
	    m2_hidl_str_ctor);
	ADD_FALLBACK("_ZN7android8hardware11hidl_stringD1Ev", m2_hidl_str_dtor);
	ADD_FALLBACK("_ZN7android8hardware7details13return_statusD2Ev", m2_hidl_ret_dtor);
	ADD_FALLBACK("android_load_sphal_library",     m2_load_sphal_lib);
	ADD_FALLBACK("native_handle_create",           m2_native_handle_create);
	ADD_FALLBACK("native_handle_delete",           m2_native_handle_delete);

	/* M2a: OfflineDump & tinyxml2 fallbacks closing libcamxcoreutils.so 100% (0 UNDEF) */
	ADD_FALLBACK("_ZN4CamX18OfflineDumpManager15GetDumpInstanceE15OfflineDumpType", camx_offline_dump_get_inst);
	ADD_FALLBACK("_ZN4CamX11OfflineDump20GetOfflineDumpStatusEv", camx_offline_dump_status);
	ADD_FALLBACK("_ZN4CamX11OfflineDump8DataDumpEPKcmPKhj",       camx_offline_dump_data);
	ADD_FALLBACK("_ZN8tinyxml211XMLDocumentC1EbNS_10WhitespaceE", m2_tinyxml_doc_ctor);
	ADD_FALLBACK("_ZN8tinyxml211XMLDocument8LoadFileEPKc",       m2_tinyxml_load_file);
	ADD_FALLBACK("_ZNK8tinyxml27XMLNode17FirstChildElementEPKc",  m2_tinyxml_ret_null);
	ADD_FALLBACK("_ZNK8tinyxml27XMLNode18NextSiblingElementEPKc", m2_tinyxml_ret_null);
	ADD_FALLBACK("_ZNK8tinyxml210XMLElement7GetTextEv",           m2_tinyxml_get_text);

	/* Tier-1 fallbacks for com.qti.stats.common.so (overridden automatically when real .so is loaded) */
	ADD_FALLBACK("GetAlgoSettings", stub_get_algo_settings);
	ADD_FALLBACK("_ZN17StatsAlgoSettings15s_isInitializedE", &g_stats_algo_settings_init);
	ADD_FALLBACK("_ZN17StatsAlgoSettings3SetERKNSt3__16vectorINS0_4pairIKNS0_12basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEKNS0_7variantIJijdbS8_EEEEENS6_ISD_EEEE", stub_void_noop);
	ADD_FALLBACK("_ZN17StatsAlgoSettings8GetValueEPKcR19AlgoSettingDataTypeRNSt3__17variantIJijdbNS4_12basic_stringIcNS4_11char_traitsIcEENS4_9allocatorIcEEEEEEE", stub_ret_zero);
	ADD_FALLBACK("_Z20IsStatsParsingToSkipPN19statsglobalelements20StatsParsingSkipTypeEf", stub_ret_zero);
	ADD_FALLBACK("_Z15q3a_get_time_msv", stub_q3a_get_time_ms);
	ADD_FALLBACK("_ZN7ROIDataC1Ev", stub_void_noop);
	ADD_FALLBACK("_ZN8ROIsData10SetAECGainEf", stub_void_noop);
	ADD_FALLBACK("_ZN8ROIsData13SetCropWindowEffff", stub_void_noop);
	ADD_FALLBACK("_ZN8ROIsData14SetLogFunctionEPKcPFvS1_iS1_jjS1_zE", stub_void_noop);
	ADD_FALLBACK("_ZN8ROIsData18SetImageResolutionEff", stub_void_noop);
	ADD_FALLBACK("_ZNK8ROIsData4SizeEv", stub_ret_zero);
	ADD_FALLBACK("_ZNK8ROIsData6GetROIEj", stub_get_algo_settings);
	ADD_FALLBACK("_ZNK8ROIsData15GetNormalizeROIEj", stub_get_algo_settings);
	ADD_FALLBACK("_ZNK8ROIsData21GetNormalizeROIInCropEj", stub_get_algo_settings);
	ADD_FALLBACK("_ZNK8ROIsData19FindROIIndexByROIIDEPK7ROIDatajj", stub_ret_neg1);
	ADD_FALLBACK("_ZN11ROIPriorityC1Ev", stub_void_noop);
	ADD_FALLBACK("_ZN11ROIPriorityD1Ev", stub_void_noop);
	ADD_FALLBACK("_ZN11ROIPriority13SetTuningDataEPKN16statsroipriority29chromatixStatsROIPriorityTypeE", stub_void_noop);
	ADD_FALLBACK("_ZN11ROIPriority13UpdateROIDataEPK19StatsROIInformationi", stub_void_noop);
	ADD_FALLBACK("_ZN11ROIPriority15GetProcessedROIEPPK7ROIDataRj", stub_void_noop);
	ADD_FALLBACK("_ZN11ROIPriority20SetAFTuningThresholdEf", stub_void_noop);
	ADD_FALLBACK("_ZNK11ROIPriority13GetDominantIDEv", stub_ret_neg1);
	ADD_FALLBACK("_ZNK11ROIPriority16GetDominantIndexEv", stub_ret_neg1);
	ADD_FALLBACK("_ZNK11ROIPriority8GetScoreEi", stub_ret_zero);
	ADD_FALLBACK("_ZN16ROIStableCheckerC1Ev", stub_void_noop);
	ADD_FALLBACK("_ZN16ROIStableCheckerD1Ev", stub_void_noop);
	ADD_FALLBACK("_ZN16ROIStableChecker13SetTuningDataEPKN18statsroidifference31chromatixStatsROIDifferenceTypeE", stub_void_noop);
	ADD_FALLBACK("_ZN16ROIStableChecker13UpdateROIDataEPK19StatsROIInformationi", stub_void_noop);
	ADD_FALLBACK("_ZN16ROIStableChecker15IsROIStableByIDEi", stub_ret_zero);
	ADD_FALLBACK("_ZN16ROIStableChecker17UpdateProcROIDataEPK7ROIDataj", stub_void_noop);

	return 0;
}
