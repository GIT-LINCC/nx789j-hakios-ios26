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
#include <xlocale.h>

static bionic_elf_ctx_t *g_shim_ctx = NULL;
static int g_camx_log_level = 1; /* 0=silent, 1=error/warn, 2=all */

static FILE *g_bionic_stdin = NULL;
static FILE *g_bionic_stdout = NULL;
static FILE *g_bionic_stderr = NULL;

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

/* ---- 2. Bionic clock / open / auxval / fortify / math / cxa / android shims ---- */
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
		dclk = CLOCK_UPTIME_RAW; break;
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
	return open(path, df, mode);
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

static int *bionic_errno(void) { return __error(); }
static size_t bionic_ctype_get_mb_cur_max(void) { return (size_t)MB_CUR_MAX; }

static void bionic_sincos(double x, double *s, double *c) { *s = sin(x); *c = cos(x); }
static void bionic_sincosf(float x, float *s, float *c)   { *s = sinf(x); *c = cosf(x); }

static void *bionic_memcpy_chk(void *dst, const void *src, size_t len, size_t dstlen) { (void)dstlen; return memcpy(dst, src, len); }
static void *bionic_memset_chk(void *dst, int c, size_t len, size_t dstlen) { (void)dstlen; return memset(dst, c, len); }
static size_t bionic_strlen_chk(const char *s, size_t buflen) { (void)buflen; return strlen(s); }
static size_t bionic_strlcpy_chk(char *dst, const char *src, size_t sz, size_t dstlen) { (void)dstlen; return strlcpy(dst, src, sz); }
static size_t bionic_strlcat_chk(char *dst, const char *src, size_t sz, size_t dstlen) { (void)dstlen; return strlcat(dst, src, sz); }
static char  *bionic_strchr_chk(const char *s, int c, size_t slen) { (void)slen; return strchr(s, c); }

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
	char buf[1024];
	int n = bionic_vsnprintf(buf, sizeof(buf), fmt, ap);
	if (fp != NULL && n > 0) {
		fwrite(buf, 1, (size_t)(n < (int)sizeof(buf) ? n : (int)sizeof(buf) - 1), fp);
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
	FILE *fp = (FILE *)(uintptr_t)f->x[0];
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
	if (g_camx_log_level == 0 || (prio < 5 && g_camx_log_level < 2)) return 0;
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
	if (strerror_r(errnum, buf, buflen) != 0) {
		snprintf(buf, buflen, "errno %d", errnum);
	}
	return buf;
}

static void
bionic_assert2(const char *file, int line, const char *fn, const char *msg)
{
	fprintf(stderr, "[BIONIC ASSERT] %s:%d %s: %s\n", file ? file : "?", line, fn ? fn : "?", msg ? msg : "?");
	fflush(stderr);
	abort();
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
	if (prio < 5 && g_camx_log_level < 2) {
		return 0;
	}
	if (g_camx_log_level == 0) {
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

static int
bionic_system_property_get(const char *name, char *val)
{
	(void)name;
	if (val != NULL) val[0] = '\0';
	return 0;
}

static int8_t  bionic_property_get_bool(const char *k, int8_t defv) { (void)k; return defv; }
static int32_t bionic_property_get_int32(const char *k, int32_t defv) { (void)k; return defv; }

static uint64_t bionic_atrace_get_enabled_tags(void) { return 0ULL; }
static void     bionic_atrace_begin_body(const char *name) { (void)name; }
static void     bionic_atrace_end_body(void) {}

static void bionic_cfi_slowpath(uint64_t type_id, void *ptr) { (void)type_id; (void)ptr; }

static int bionic_cxa_atexit(void (*fn)(void *), void *arg, void *dso) { (void)fn; (void)arg; (void)dso; return 0; }
static void bionic_cxa_finalize(void *dso) { (void)dso; }
static int bionic_cxa_thread_atexit_impl(void (*fn)(void *), void *arg, void *dso) { (void)fn; (void)arg; (void)dso; return 0; }
static int bionic_register_atfork(void (*p)(void), void (*pa)(void), void (*c)(void), void *dso) { (void)p; (void)pa; (void)c; (void)dso; return 0; }

static void *
bionic_dlopen(const char *path, int flags)
{
	(void)flags;
	if (g_shim_ctx == NULL || path == NULL) {
		return NULL;
	}
	const char *base = strrchr(path, '/');
	const char *name = base ? base + 1 : path;
	size_t nlen = strlen(name);
	if (nlen >= 3 && strcmp(name + nlen - 3, ".so") == 0) {
		return bionic_elf_load(g_shim_ctx, name);
	}
	char with_so[256];
	snprintf(with_so, sizeof(with_so), "%s.so", name);
	void *m = bionic_elf_load(g_shim_ctx, with_so);
	return m ? m : bionic_elf_load(g_shim_ctx, name);
}

static void *
bionic_dlsym(void *handle, const char *sym)
{
	if (sym == NULL) return NULL;
	if (handle == NULL) {
		return g_shim_ctx ? bionic_elf_lookup_global(g_shim_ctx, sym, NULL) : NULL;
	}
	return bionic_elf_sym((const bionic_elf_module_t *)handle, sym);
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
static void camx_mutex_lock(void *vm)    { if (vm) pthread_mutex_lock(&((camx_mutex_t *)vm)->mtx); }
static void camx_mutex_unlock(void *vm)  { if (vm) pthread_mutex_unlock(&((camx_mutex_t *)vm)->mtx); }
static int  camx_mutex_trylock(void *vm) { return vm ? (pthread_mutex_trylock(&((camx_mutex_t *)vm)->mtx) == 0 ? 1 : 0) : 0; }

static FILE  *camx_os_fopen(const char *path, const char *mode) { return fopen(path, mode); }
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
static void  *camx_os_libgetaddr(void *h, const char *sym) { return bionic_dlsym(h, sym); }
static int    camx_os_libunmap(void *h) { (void)h; return 0; }
static uint32_t camx_oem_get_timeout_ms(void) { return 5000u; }
static const char *camx_oem_get_data_dir(int dir_enum) { (void)dir_enum; return "/private/var/tmp"; }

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
static size_t camx_os_get_file_size(const char *path)
{
	if (path == NULL) return 0;
	struct stat st;
	if (stat(path, &st) != 0 || st.st_size < 0) return 0;
	return (size_t)st.st_size;
}
static int   camx_os_fseek(FILE *fp, long off, int whence) { return fp ? fseek(fp, off, whence) : -1; }
static long  camx_os_ftell(FILE *fp) { return fp ? ftell(fp) : -1L; }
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
	const camx_hashmap_t *hm = (const camx_hashmap_t *)vhm;
	if (hm == NULL || key == NULL || out_val == NULL) return 4;
	const void *kp = camx_hm_key_ptr(hm, &key);
	for (size_t i = 0; i < hm->count; i++) {
		if (memcmp(hm->entries[i].key_bytes, kp, hm->eff_key_size) == 0) {
			memcpy(out_val, hm->entries[i].val_bytes, hm->eff_val_size);
			return 0; /* CamxResultSuccess */
		}
	}
	return 4; /* CamxResultENoSuch */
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
	ADD_CORE("pthread_join",              pthread_join);
	ADD_CORE("pthread_detach",            pthread_detach);
	ADD_CORE("pthread_self",              pthread_self);

	ADD_CORE("clock_gettime",             bionic_clock_gettime);
	ADD_CORE("open",                      bionic_open);
	ADD_CORE("openat",                    bionic_openat);
	ADD_CORE("getauxval",                 bionic_getauxval);
	ADD_CORE("sysconf",                   bionic_sysconf);
	ADD_CORE("__errno",                   bionic_errno);
	ADD_CORE("__ctype_get_mb_cur_max",    bionic_ctype_get_mb_cur_max);
	ADD_CORE("sincos",                    bionic_sincos);
	ADD_CORE("sincosf",                   bionic_sincosf);
	ADD_CORE("__memcpy_chk",              bionic_memcpy_chk);
	ADD_CORE("__memset_chk",              bionic_memset_chk);
	ADD_CORE("__strlen_chk",              bionic_strlen_chk);
	ADD_CORE("__strlcpy_chk",             bionic_strlcpy_chk);
	ADD_CORE("__strlcat_chk",             bionic_strlcat_chk);
	ADD_CORE("__strchr_chk",              bionic_strchr_chk);
	ADD_CORE("__vsnprintf_chk",           bionic_vsnprintf_chk);
	ADD_CORE("vsnprintf",                 bionic_vsnprintf);
	ADD_CORE("vfprintf",                  bionic_vfprintf);
	ADD_CORE("vasprintf",                 bionic_vasprintf);
#if defined(__aarch64__) && defined(__APPLE__)
	ADD_CORE("snprintf",                  bionic_snprintf_thunk);
	ADD_CORE("printf",                    bionic_printf_thunk);
	ADD_CORE("fprintf",                   bionic_fprintf_thunk);
	ADD_CORE("__android_log_print",       bionic_alog_thunk);
#else
	ADD_CORE("__android_log_print",       bionic_android_log_print);
#endif
	ADD_CORE("__gnu_strerror_r",          bionic_gnu_strerror_r);
	ADD_CORE("__assert2",                 bionic_assert2);
	ADD_CORE("android_set_abort_message", bionic_android_set_abort_message);
	ADD_CORE("__system_property_get",     bionic_system_property_get);
	ADD_CORE("property_get_bool",         bionic_property_get_bool);
	ADD_CORE("property_get_int32",        bionic_property_get_int32);
	ADD_CORE("atrace_get_enabled_tags",   bionic_atrace_get_enabled_tags);
	ADD_CORE("atrace_begin_body",         bionic_atrace_begin_body);
	ADD_CORE("atrace_end_body",           bionic_atrace_end_body);
	ADD_CORE("__cfi_slowpath",            bionic_cfi_slowpath);
	ADD_CORE("__cxa_atexit",              bionic_cxa_atexit);
	ADD_CORE("__cxa_finalize",            bionic_cxa_finalize);
	ADD_CORE("__cxa_thread_atexit_impl",  bionic_cxa_thread_atexit_impl);
	ADD_CORE("__register_atfork",         bionic_register_atfork);
	ADD_CORE("dlopen",                    bionic_dlopen);
	ADD_CORE("dlsym",                     bionic_dlsym);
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
		"abort", "aligned_alloc", "atoi", "calloc", "free", "getenv", "malloc", "qsort", "realloc",
		"__stack_chk_fail",
		"memchr", "memcmp", "memcpy", "memmove", "memset",
		"strchr", "strcmp", "strlcat", "strlcpy", "strlen", "strncmp", "strrchr", "strstr",
		"strtod", "strtof", "strtol", "strtold", "strtoll", "strtoul", "strtoull",
		"strtod_l", "strtof_l", "strtold_l", "strtoll_l", "strtoull_l",
		"strcoll_l", "strftime_l", "strxfrm_l",
		"fclose", "feof", "fflush", "fgets", "fopen", "fputc", "fputs", "fread",
		"fseek", "fseeko", "ftell", "ftello", "fwrite", "getc", "mkstemp",
		"remove", "rename", "rewind", "sscanf", "ungetc", "vsscanf",
		/* Wide / locale */
		"btowc", "fputwc", "freelocale", "getwc", "localeconv", "mbrlen", "mbrtowc",
		"mbsnrtowcs", "mbsrtowcs", "mbtowc", "newlocale", "setlocale", "swprintf",
		"towlower_l", "towupper_l", "ungetwc", "uselocale", "wcrtomb", "wcscoll_l",
		"wcslen", "wcsnrtombs", "wcstod", "wcstof", "wcstol", "wcstold", "wcstoll",
		"wcstoul", "wcstoull", "wcsxfrm_l", "wctob", "wmemchr", "wmemcmp",
		"iswalpha_l", "iswblank_l", "iswcntrl_l", "iswdigit_l", "iswlower_l",
		"iswprint_l", "iswpunct_l", "iswspace_l", "iswupper_l", "iswxdigit_l",
		/* POSIX / time / syslog */
		"chdir", "close", "closedir", "closelog", "fchmod", "fchmodat", "fdopendir",
		"fstat", "ftruncate", "getcwd", "gettimeofday", "ioctl", "link", "localtime",
		"lstat", "mkdir", "nanosleep", "opendir", "openlog", "pathconf", "read",
		"readdir", "readlink", "realpath", "stat", "statvfs", "symlink", "syslog",
		"truncate", "unlinkat", "utimensat", "write",
		/* Math */
		"acos", "acosf", "asin", "asinf", "atan", "atanf", "atan2", "atan2f",
		"ceil", "ceilf", "cos", "cosf", "exp", "expf", "exp2", "exp2f",
		"floor", "floorf", "fmod", "fmodf", "ldexp", "ldexpf",
		"log", "logf", "log2", "log2f", "log10", "log10f",
		"pow", "powf", "round", "roundf", "sin", "sinf", "sinh", "sinhf",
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
	ADD_CORE("_ZN4CamX8OEMUtils24GetTimeoutinMillisecondsEv", camx_oem_get_timeout_ms);
	ADD_CORE("_ZN4CamX8OEMUtils20GetDataDirectoryPathENS_11OEMUTILSDIRE", camx_oem_get_data_dir);
	ADD_CORE("_ZN4CamX7OsUtils7GetTimeEP8CamxTime",     camx_os_gettime);
	ADD_CORE("_ZN4CamX7OsUtils15StrTokReentrantEPcPKcPS1_", camx_os_strtok_r);
	ADD_CORE("_ZN4CamX7OsUtils11GetFileSizeEPKc",       camx_os_get_file_size);
	ADD_CORE("_ZN4CamX7OsUtils5FSeekEP7__sFILEli",      camx_os_fseek);
	ADD_CORE("_ZN4CamX7OsUtils5FTellEP7__sFILE",        camx_os_ftell);
	ADD_CORE("_ZN4CamX7OsUtils8StrNICmpEPKcS2_m",       camx_os_strnicmp);
	ADD_CORE("_ZN4CamX14CamxAtomicIncUEPVj",            camx_atomic_inc_u);
	ADD_CORE("_ZN4CamX14CamxAtomicDecUEPVj",            camx_atomic_dec_u);
	ADD_CORE("_ZN4CamX15CamxAtomicLoadUEPVj",           camx_atomic_load_u);
	ADD_CORE("_ZN4CamX7Hashmap6CreateEPKNS_13HashmapParamsE", camx_hashmap_create);
	ADD_CORE("_ZN4CamX7Hashmap3PutEPvS1_",              camx_hashmap_put);
	ADD_CORE("_ZNK4CamX7Hashmap3GetEPvS1_",             camx_hashmap_get);
	ADD_CORE("_ZN4CamX7Hashmap7ForeachEPFvPvEi",        camx_hashmap_foreach);
	ADD_CORE("_ZN4CamX7Hashmap7DestroyEv",              camx_hashmap_destroy);
	ADD_CORE("_ZN4CamX7Hashmap5ClearEv",                camx_hashmap_clear);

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
