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
#include <locale.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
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

static int
bionic_pthread_create(pthread_t *th, const void *battr, void *(*fn)(void *), void *arg)
{
	(void)battr;
	pthread_attr_t da;
	pthread_attr_init(&da);
	pthread_attr_setstacksize(&da, 2u * 1024u * 1024u);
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

static const char *
bionic_resolve_vendor_path(const char *path, char *out_buf, size_t out_sz)
{
	const char *sdir = (g_shim_ctx != NULL && g_shim_ctx->search_dir[0] != '\0')
	    ? g_shim_ctx->search_dir : NULL;
	return bionic_shim_resolve_vendor_path_in_dir(path, sdir, out_buf, out_sz);
}

static int
bionic_open(const char *path, int bflags, ...)
{
	int df = translate_bionic_oflags(bflags);
	mode_t mode = 0;
	if (df & O_CREAT) {
		va_list ap;
		va_start(ap, bflags);
		mode = (mode_t)va_arg(ap, int);
		va_end(ap);
	}
	char alt[512];
	const char *eff = ((df & O_ACCMODE) == O_RDONLY)
	    ? bionic_resolve_vendor_path(path, alt, sizeof(alt)) : path;
	return open(eff, df, mode);
}

static int
bionic_open_2(const char *path, int bflags)
{
	int df = translate_bionic_oflags(bflags);
	char alt[512];
	const char *eff = ((df & O_ACCMODE) == O_RDONLY)
	    ? bionic_resolve_vendor_path(path, alt, sizeof(alt)) : path;
	return open(eff, df, 0);
}

static int
bionic_openat(int dirfd, const char *path, int bflags, ...)
{
	int df = translate_bionic_oflags(bflags);
	mode_t mode = 0;
	if (df & O_CREAT) {
		va_list ap;
		va_start(ap, bflags);
		mode = (mode_t)va_arg(ap, int);
		va_end(ap);
	}
	return openat(dirfd, path, df, mode);
}

static int
bionic_fcntl(int fd, int bcmd, ...)
{
	va_list ap;
	va_start(ap, bcmd);
	int rc = -1;
	switch (bcmd) {
	case 0: /* F_DUPFD */
		rc = fcntl(fd, F_DUPFD, va_arg(ap, int));
		break;
	case 1: /* F_GETFD */
		rc = fcntl(fd, F_GETFD);
		break;
	case 2: /* F_SETFD */
		rc = fcntl(fd, F_SETFD, va_arg(ap, int));
		break;
	case 3: { /* F_GETFL */
		int df = fcntl(fd, F_GETFL);
		rc = (df >= 0) ? translate_darwin_to_bionic_oflags(df) : df;
		break;
	}
	case 4: /* F_SETFL */
		rc = fcntl(fd, F_SETFL, translate_bionic_oflags(va_arg(ap, int)));
		break;
	case 1030: /* Linux F_DUPFD_CLOEXEC */
		rc = fcntl(fd, F_DUPFD_CLOEXEC, va_arg(ap, int));
		break;
	default:
		errno = ENOSYS;
		rc = -1;
		break;
	}
	va_end(ap);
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

static void *
bionic_dlopen(const char *path, int flags)
{
	(void)flags;
	if (g_shim_ctx == NULL || path == NULL || path[0] == '\0') {
		bionic_set_dlerror("dlopen: invalid path '%s'", path);
		return NULL;
	}
	const char *base = strrchr(path, '/');
	const char *name = base ? base + 1 : path;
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

void *
bionic_shim_dlsym(void *handle, const char *sym)
{
	if (sym == NULL || sym[0] == '\0') {
		bionic_set_dlerror("dlsym: invalid symbol '%s'", sym);
		return NULL;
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

long
bionic_shim_syscall(long number, ...)
{
	/* Linux AArch64 syscall numbers used by Android Bionic libc++ / OpenCV / QTI .so binaries:
	 *   172=__NR_getpid, 173=__NR_getppid, 174=__NR_getuid, 175=__NR_geteuid, 178=__NR_gettid.
	 * Returning -1 for SYS_gettid (178) made libc++.so::__cxa_guard_acquire see identical
	 * owner_tid == my_tid == -1 across worker threads and abort on concurrent static init! */
	switch (number) {
	case 178L: /* __NR_gettid */
		return (long)bionic_shim_gettid();
	case 172L: /* __NR_getpid */
		return (long)getpid();
	case 173L: /* __NR_getppid */
		return (long)getppid();
	case 174L: /* __NR_getuid */
		return (long)getuid();
	case 175L: /* __NR_geteuid */
		return (long)geteuid();
	default:
		errno = ENOSYS;
		return -1;
	}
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
	if (c == NULL) {
		return NULL;
	}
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

/* M2a: OfflineDump / tinyxml2 no-op fallbacks closing libcamxcoreutils.so 100% (0 UNDEF) */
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
static void camx_mutex_lock(void *vm)    { if (vm) pthread_mutex_lock(&((camx_mutex_t *)vm)->mtx); }
static void camx_mutex_unlock(void *vm)  { if (vm) pthread_mutex_unlock(&((camx_mutex_t *)vm)->mtx); }
static int  camx_mutex_trylock(void *vm) { return vm ? (pthread_mutex_trylock(&((camx_mutex_t *)vm)->mtx) == 0 ? 1 : 0) : 0; }

static FILE *
camx_os_fopen(const char *path, const char *mode)
{
	char alt[512];
	const char *eff = (mode != NULL && mode[0] == 'r')
	    ? bionic_resolve_vendor_path(path, alt, sizeof(alt)) : path;
	return fopen(eff, mode);
}
static size_t camx_os_fread(void *ptr, size_t buf_sz, size_t elem_sz, size_t n, FILE *fp)
{
	if (fp == NULL || ptr == NULL || elem_sz == 0) return 0;
	if (n > buf_sz / elem_sz) n = buf_sz / elem_sz;
	return fread(ptr, elem_sz, n, fp);
}
static size_t camx_os_fwrite(const void *ptr, size_t sz, size_t n, FILE *fp) { return fwrite(ptr, sz, n, fp); }
static int    camx_os_fclose(FILE *fp) { return fp ? fclose(fp) : 0; }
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
	char alt[512];
	const char *eff = bionic_resolve_vendor_path(path, alt, sizeof(alt));
	struct stat st;
	if (stat(eff, &st) != 0 || st.st_size < 0) return 0;
	return (size_t)st.st_size;
}
static int   camx_os_fseek(FILE *fp, long off, int whence) { return fp ? fseek(fp, off, whence) : -1; }
static long  camx_os_ftell(FILE *fp) { return fp ? ftell(fp) : -1L; }
static int   camx_os_fflush(FILE *fp) { return fp ? fflush(fp) : 0; }
static int   camx_os_fileno(FILE *fp) { return fp ? fileno(fp) : -1; }
static void  camx_os_raise_abort(void) { abort(); }
static void  camx_log_update_info(void *dbg_info, int flags) { (void)dbg_info; (void)flags; }
static void  camx_update_assert_mask(uint32_t mask) { (void)mask; }

static void
camx_os_get_property_list(void (*cb)(const char *key, const char *val, void *cookie), void *cookie)
{
	if (cb == NULL) {
		return;
	}
	for (size_t i = 0; i < sizeof(k_nx789j_props) / sizeof(k_nx789j_props[0]); i++) {
		cb(k_nx789j_props[i].key, k_nx789j_props[i].val, cookie);
	}
}

static size_t
camx_os_get_files_from_path(const char *path, size_t max_name_len, char *out_files,
    const char *p0, const char *p1, const char *p2, const char *p3, const char *p4)
{
	(void)path; (void)max_name_len; (void)p0; (void)p1; (void)p2; (void)p3; (void)p4;
	if (out_files != NULL && max_name_len > 0u) {
		out_files[0] = '\0';
	}
	return 0u;
}

/*
 * M2a: Minimal no-op Gralloc / AIDL / HIDL / sphal stubs closing libcamximageformatutils.so.
 * Pure format/UBWC math functions (GetPlaneSize, GetTotalSize, GetUBWCTileInfo,
 * GetUBWCMetadataSize, InitializeFormatParams, IsUBWC, IsUHDResolution) never invoke Gralloc;
 * these stubs exist solely so bionic_elf_load("libcamximageformatutils.so") resolves with 0 UNDEFs.
 */
static void  m2_aibinder_dec_strong(void *b) { (void)b; }
static void *m2_asvc_get(const char *name) { (void)name; return NULL; }
static void  m2_astatus_delete(void *s) { (void)s; }
static bool  m2_astatus_is_ok(const void *s) { (void)s; return false; }
static void  m2_aidl_from_binder(const void *sp)
{
	(void)sp;
#if defined(__aarch64__)
	/* AAPCS64 indirect return for std::shared_ptr<T> (16B) arrives in x8 */
	__asm__ volatile("cbz x8, 1f\n stp xzr, xzr, [x8]\n 1:\n" ::: "memory");
#endif
}
static int32_t m2_mapper_get_from_desc(void) { return -1; }
static void  m2_hidl_str_ctor(void *self, const void *arg)
{
	(void)arg;
	if (self != NULL) {
		memset(self, 0, 16u);
	}
}
static void  m2_hidl_str_dtor(void *self) { (void)self; }
static void  m2_hidl_ret_dtor(void *self) { (void)self; }
static void *m2_load_sphal_lib(const char *name, int flag) { (void)name; (void)flag; return NULL; }
static void *m2_native_handle_create(int num_fds, int num_ints)
{
	if (num_fds < 0 || num_ints < 0 || num_fds > 16 || num_ints > 256) {
		return NULL;
	}
	size_t bytes = sizeof(int) * (3u + (size_t)num_fds + (size_t)num_ints);
	int *h = (int *)calloc(1u, bytes);
	if (h != NULL) {
		h[0] = (int)bytes;
		h[1] = num_fds;
		h[2] = num_ints;
	}
	return h;
}
static int m2_native_handle_delete(void *h)
{
	free(h);
	return 0;
}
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

	ADD_CORE("clock_gettime",             bionic_clock_gettime);
	ADD_CORE("open",                      bionic_open);
	ADD_CORE("__open_2",                  bionic_open_2);
	ADD_CORE("openat",                    bionic_openat);
	ADD_CORE("fcntl",                     bionic_fcntl);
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
	ADD_CORE("__vsnprintf_chk",           bionic_vsnprintf_chk);
	ADD_CORE("vsnprintf",                 bionic_vsnprintf);
	ADD_CORE("vfprintf",                  bionic_vfprintf);
	ADD_CORE("vdprintf",                  bionic_vdprintf);
	ADD_CORE("vasprintf",                 bionic_vasprintf);
#if defined(__aarch64__) && defined(__APPLE__)
	ADD_CORE("snprintf",                  bionic_snprintf_thunk);
	ADD_CORE("printf",                    bionic_printf_thunk);
	ADD_CORE("fprintf",                   bionic_fprintf_thunk);
	ADD_CORE("__android_log_print",       bionic_alog_thunk);
#else
	ADD_CORE("snprintf",                  snprintf);
	ADD_CORE("printf",                    printf);
	ADD_CORE("fprintf",                   fprintf);
	ADD_CORE("__android_log_print",       bionic_android_log_print);
#endif
	ADD_CORE("__gnu_strerror_r",          bionic_gnu_strerror_r);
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
	ADD_CORE("syscall",                   bionic_shim_syscall);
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
		"strchr", "strcmp", "strerror", "strlcat", "strlcpy", "strlen", "strncmp", "strnlen",
		"strrchr", "strstr", "strtok_r",
		"strtod", "strtof", "strtol", "strtold", "strtoll", "strtoul", "strtoull",
		"strtod_l", "strtof_l", "strtold_l", "strtoll_l", "strtoull_l",
		"strcoll_l", "strftime_l", "strxfrm_l",
		"fclose", "feof", "fflush", "fgetc", "fgets", "fopen", "fputc", "fputs", "fread",
		"fseek", "fseeko", "ftell", "ftello", "fwrite", "getc", "getline", "mkstemp",
		"putchar", "puts", "remove", "rename", "rewind", "sscanf", "ungetc", "vsscanf",
		/* Wide / locale */
		"btowc", "fputwc", "freelocale", "getwc", "localeconv", "mbrlen", "mbrtowc",
		"mbsnrtowcs", "mbsrtowcs", "mbtowc", "newlocale", "setlocale", "swprintf",
		"towlower_l", "towupper_l", "ungetwc", "uselocale", "wcrtomb", "wcscoll_l",
		"wcslen", "wcsnrtombs", "wcstod", "wcstof", "wcstol", "wcstold", "wcstoll",
		"wcstoul", "wcstoull", "wcsxfrm_l", "wctob", "wmemchr", "wmemcmp",
		"iswalpha_l", "iswblank_l", "iswcntrl_l", "iswdigit_l", "iswlower_l",
		"iswprint_l", "iswpunct_l", "iswspace_l", "iswupper_l", "iswxdigit_l",
		/* POSIX / time / syslog */
		"access", "chdir", "close", "closedir", "closelog", "fchmod", "fchmodat", "fdopendir",
		"fstat", "ftruncate", "getcwd", "getpid", "gettimeofday", "ioctl", "link",
		"localtime", "localtime_r", "lstat", "mkdir", "nanosleep", "opendir", "openlog",
		"pathconf", "read", "readdir", "readlink", "realpath", "rmdir", "sched_yield",
		"stat", "statvfs", "symlink", "syslog", "truncate", "unlink", "unlinkat",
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
