// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * rtc_sync.c -- Step 24 offline wall-clock persistence for NX789J (SM8750) iOS 26.
 *
 * Strategy (ZERO PMIC / RTC hardware writes, ZERO interference with Android time_daemon):
 *   - Kernel bsd/dev/redwood_rtc.c exposes strictly read-only monotonic seconds from
 *     PMK8550 rtc@6100 (PPID 0x061) via sysctl hw.nx789j_rtc_sec.
 *   - This static -nostdlib helper keeps the signed wall-clock offset:
 *       offset = wall_epoch_sec - rtc_sec
 *     inside /private/var/redwood-rtc.offset (persisted across reboots by var_store).
 *
 * Subcommands:
 *   rtc_sync restore [PATH]      Restore wall clock via settimeofday() on early boot
 *                                (right after var_store load, before SpringBoard).
 *                                Always exits 0 on missing/stale/corrupt offset file
 *                                so early boot can never fail.
 *   rtc_sync save    [PATH]      Persist current (wall_epoch - hw.nx789j_rtc_sec)
 *                                atomically via .tmp + fsync + rename.
 *   rtc_sync watch   [SECS]      Lightweight background daemon (SIGTERM/SIGINT armed via
 *                                kqueue): tracks NTP (timed) clock updates and persists
 *                                any drift >= 2 s; saves and exits immediately on SIGTERM.
 *   rtc_sync show    [PATH]      Print live RTC seconds, wall clock, and saved offset.
 *
 * Build (identical to userland/var_store.c):
 *   xnu-clang -arch arm64e -Os -static -nostdlib -ffreestanding \
 *     -fno-stack-protector -fno-builtin -Wall -Wextra -Werror \
 *     -I$LIBMINI -Wl,-e,_start -Wl,-pagezero_size,0x100000000 \
 *     -o rtc_sync rtc_sync.c mini.o start.o
 */
#ifdef RTC_SYNC_HOST_TEST
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#else
#include "mini.h"
#endif

#define RTC_OFFSET_DEFAULT_PATH "/private/var/redwood-rtc.offset"
#define RTC_SYSCTL_NAME         "hw.nx789j_rtc_sec"
#define RTC_MAGIC_LINE          "RWRTC01"

/* Plausible Unix epoch window: 2023-11-14 22:13:20 UTC .. 2100-01-01 00:00:00 UTC */
#define RTC_EPOCH_MIN           1700000000LL
#define RTC_EPOCH_MAX           4102444800LL
#define RTC_DRIFT_THRESHOLD_S   2LL
#define RTC_WATCH_DEFAULT_S     30
#define RTC_WATCH_MIN_S         5
#define RTC_WATCH_MAX_S         3600

#ifndef RTC_SYNC_HOST_TEST
/* XNU arm64e raw syscall ABI for trampoline-free SIGTERM/SIGINT capture under -nostdlib */
#define MINI_SYS_SIGPROCMASK    48
#define MINI_SYS_KQUEUE         362
#define MINI_SYS_KEVENT         363
#define MINI_SIG_BLOCK          1
#define MINI_SIGINT             2
#define MINI_SIGTERM            15
#define MINI_EVFILT_SIGNAL      (-6)
#define MINI_EV_ADD             0x0001u
#define MINI_EV_ENABLE          0x0004u
#define MINI_EV_CLEAR           0x0020u

struct mini_kevent {
	uint64_t ident;
	int16_t  filter;
	uint16_t flags;
	uint32_t fflags;
	int64_t  data;
	void    *udata;
};

struct mini_timespec {
	int64_t tv_sec;
	int64_t tv_nsec;
};

_Static_assert(sizeof(struct mini_kevent) == 32, "kevent ABI mismatch");
_Static_assert(sizeof(struct mini_timespec) == 16, "timespec ABI mismatch");
#endif

struct rtc_offset_rec {
	int64_t  offset;
	uint64_t saved_epoch;
	uint64_t saved_rtc;
	uint32_t crc32;
};

static uint32_t
rtc_crc32(const uint8_t *data, size_t len)
{
	uint32_t c = 0xffffffffu;

	for (size_t i = 0; i < len; i++) {
		c ^= (uint32_t)data[i];
		for (unsigned b = 0; b < 8u; b++) {
			c = (c & 1u) ? ((c >> 1) ^ 0xedb88320u) : (c >> 1);
		}
	}
	return ~c;
}

static size_t
append_str(char *dst, size_t cap, size_t pos, const char *s)
{
	while (*s != '\0' && pos + 1u < cap) {
		dst[pos++] = *s++;
	}
	if (cap > 0) {
		dst[pos] = '\0';
	}
	return pos;
}

static size_t
append_u64(char *dst, size_t cap, size_t pos, uint64_t v)
{
	char tmp[24];
	size_t n = 0;

	do {
		tmp[n++] = (char)('0' + (v % 10u));
		v /= 10u;
	} while (v != 0);
	while (n > 0 && pos + 1u < cap) {
		dst[pos++] = tmp[--n];
	}
	if (cap > 0) {
		dst[pos] = '\0';
	}
	return pos;
}

static size_t
append_i64(char *dst, size_t cap, size_t pos, int64_t v)
{
	uint64_t mag;

	if (v < 0) {
		if (pos + 1u < cap) {
			dst[pos++] = '-';
		}
		mag = (uint64_t)(-(v + 1)) + 1ULL;
	} else {
		mag = (uint64_t)v;
	}
	return append_u64(dst, cap, pos, mag);
}

static size_t
append_hex32(char *dst, size_t cap, size_t pos, uint32_t v)
{
	static const char hex[] = "0123456789abcdef";

	for (int shift = 28; shift >= 0; shift -= 4) {
		if (pos + 1u < cap) {
			dst[pos++] = hex[(v >> shift) & 0xfu];
		}
	}
	if (cap > 0) {
		dst[pos] = '\0';
	}
	return pos;
}

static int
parse_u64_line(const char *s, size_t len, uint64_t *out)
{
	uint64_t v = 0;

	if (len == 0) {
		return 0;
	}
	for (size_t i = 0; i < len; i++) {
		char c = s[i];
		uint64_t d;
		if (c < '0' || c > '9') {
			return 0;
		}
		d = (uint64_t)(c - '0');
		if (v > (UINT64_MAX - d) / 10u) {
			return 0;
		}
		v = v * 10u + d;
	}
	*out = v;
	return 1;
}

static int
parse_i64_line(const char *s, size_t len, int64_t *out)
{
	int neg = 0;
	uint64_t mag = 0;

	if (len == 0) {
		return 0;
	}
	if (s[0] == '-') {
		neg = 1;
		s++;
		len--;
	} else if (s[0] == '+') {
		s++;
		len--;
	}
	if (!parse_u64_line(s, len, &mag)) {
		return 0;
	}
	if (neg) {
		if (mag > (uint64_t)INT64_MAX + 1ULL) {
			return 0;
		}
		if (mag == (uint64_t)INT64_MAX + 1ULL) {
			*out = INT64_MIN;
		} else {
			*out = -(int64_t)mag;
		}
	} else {
		if (mag > (uint64_t)INT64_MAX) {
			return 0;
		}
		*out = (int64_t)mag;
	}
	return 1;
}

static int
parse_hex32_line(const char *s, size_t len, uint32_t *out)
{
	uint32_t v = 0;

	if (len != 8u) {
		return 0;
	}
	for (size_t i = 0; i < 8u; i++) {
		char c = s[i];
		uint32_t nib;
		if (c >= '0' && c <= '9') {
			nib = (uint32_t)(c - '0');
		} else if (c >= 'a' && c <= 'f') {
			nib = (uint32_t)(10 + (c - 'a'));
		} else if (c >= 'A' && c <= 'F') {
			nib = (uint32_t)(10 + (c - 'A'));
		} else {
			return 0;
		}
		v = (v << 4) | nib;
	}
	*out = v;
	return 1;
}

static size_t
rtc_record_format(const struct rtc_offset_rec *rec, char *buf, size_t cap)
{
	size_t pos = 0;
	uint32_t crc;

	pos = append_str(buf, cap, pos, RTC_MAGIC_LINE "\n");
	pos = append_str(buf, cap, pos, "offset=");
	pos = append_i64(buf, cap, pos, rec->offset);
	pos = append_str(buf, cap, pos, "\nsaved_epoch=");
	pos = append_u64(buf, cap, pos, rec->saved_epoch);
	pos = append_str(buf, cap, pos, "\nsaved_rtc=");
	pos = append_u64(buf, cap, pos, rec->saved_rtc);
	pos = append_str(buf, cap, pos, "\n");
	crc = rtc_crc32((const uint8_t *)buf, pos);
	pos = append_str(buf, cap, pos, "crc32=");
	pos = append_hex32(buf, cap, pos, crc);
	pos = append_str(buf, cap, pos, "\n");
	return pos;
}

static const char *
find_nl(const char *p, const char *end)
{
	while (p < end) {
		if (*p == '\n') {
			return p;
		}
		p++;
	}
	return NULL;
}

static int
rtc_record_parse(const char *buf, size_t len, struct rtc_offset_rec *out)
{
	const char *p = buf;
	const char *end = buf + len;
	const char *nl;
	size_t l;
	size_t payload_len;
	uint32_t want_crc = 0, got_crc;

	memset(out, 0, sizeof(*out));
	/* Line 1: RWRTC01 */
	nl = find_nl(p, end);
	if (nl == NULL) {
		return 0;
	}
	l = (size_t)(nl - p);
	if (l != sizeof(RTC_MAGIC_LINE) - 1u || memcmp(p, RTC_MAGIC_LINE, l) != 0) {
		return 0;
	}
	p = nl + 1;

	/* Line 2: offset=<i64> */
	nl = find_nl(p, end);
	if (nl == NULL) {
		return 0;
	}
	l = (size_t)(nl - p);
	if (l <= 7u || memcmp(p, "offset=", 7u) != 0 || !parse_i64_line(p + 7, l - 7u, &out->offset)) {
		return 0;
	}
	p = nl + 1;

	/* Line 3: saved_epoch=<u64> */
	nl = find_nl(p, end);
	if (nl == NULL) {
		return 0;
	}
	l = (size_t)(nl - p);
	if (l <= 12u || memcmp(p, "saved_epoch=", 12u) != 0 || !parse_u64_line(p + 12, l - 12u, &out->saved_epoch)) {
		return 0;
	}
	p = nl + 1;

	/* Line 4: saved_rtc=<u64> */
	nl = find_nl(p, end);
	if (nl == NULL) {
		return 0;
	}
	l = (size_t)(nl - p);
	if (l <= 10u || memcmp(p, "saved_rtc=", 10u) != 0 || !parse_u64_line(p + 10, l - 10u, &out->saved_rtc)) {
		return 0;
	}
	p = nl + 1;
	payload_len = (size_t)(p - buf);

	/* Line 5: crc32=<8-hex> */
	nl = find_nl(p, end);
	l = (nl != NULL) ? (size_t)(nl - p) : (size_t)(end - p);
	if (l != 14u || memcmp(p, "crc32=", 6u) != 0 || !parse_hex32_line(p + 6, 8u, &want_crc)) {
		return 0;
	}
	got_crc = rtc_crc32((const uint8_t *)buf, payload_len);
	if (got_crc != want_crc) {
		return 0;
	}
	out->crc32 = got_crc;
	if (out->saved_epoch < (uint64_t)RTC_EPOCH_MIN || out->saved_epoch > (uint64_t)RTC_EPOCH_MAX) {
		return 0;
	}
	return 1;
}

static int
rtc_compute_target(uint64_t rtc_sec, const struct rtc_offset_rec *rec, int64_t *target_out)
{
	int64_t rtc_i64, target;

	if (rtc_sec == 0 || rtc_sec > (uint64_t)INT64_MAX) {
		return 0;
	}
	/* Reject if PMIC RTC reset / rolled back below saved_rtc (e.g. battery removed). */
	if (rtc_sec < rec->saved_rtc) {
		return 0;
	}
	rtc_i64 = (int64_t)rtc_sec;
	/* Signed overflow check for rtc_i64 + rec->offset */
	if ((rec->offset > 0 && rtc_i64 > INT64_MAX - rec->offset) ||
	    (rec->offset < 0 && rtc_i64 < INT64_MIN - rec->offset)) {
		return 0;
	}
	target = rtc_i64 + rec->offset;
	if (target < RTC_EPOCH_MIN || target > RTC_EPOCH_MAX) {
		return 0;
	}
	*target_out = target;
	return 1;
}

static int
rtc_should_apply_restore(int64_t now_epoch, int64_t target_epoch)
{
	if (target_epoch < RTC_EPOCH_MIN || target_epoch > RTC_EPOCH_MAX) {
		return 0;
	}
	/* Offline boot (no epoch= passed): clock is near 1970 -> always restore! */
	if (now_epoch < RTC_EPOCH_MIN) {
		return 1;
	}
	/* If saved RTC+offset is strictly newer than current clock by > 2 s, advance forward. */
	if (target_epoch > now_epoch + RTC_DRIFT_THRESHOLD_S) {
		return 1;
	}
	/* Never roll a valid fresher wall clock (e.g. fresh host epoch= or NTP) backward! */
	return 0;
}

static int
rtc_offset_read_file(const char *path, struct rtc_offset_rec *out)
{
	char buf[256];
	ssize_t n;
	int fd = open(path, O_RDONLY, 0);

	if (fd < 0) {
		return 0;
	}
	n = read(fd, buf, sizeof(buf) - 1u);
	close(fd);
	if (n <= 0) {
		return 0;
	}
	buf[n] = '\0';
	return rtc_record_parse(buf, (size_t)n, out);
}

static int
rtc_offset_write_atomic(const char *path, const struct rtc_offset_rec *rec)
{
	char tmp_path[256];
	char buf[256];
	size_t plen = strlen(path);
	size_t n;
	ssize_t w;
	int fd;

	if (plen + 5u >= sizeof(tmp_path)) {
		return 0;
	}
	memcpy(tmp_path, path, plen);
	memcpy(tmp_path + plen, ".tmp", 5u);

	n = rtc_record_format(rec, buf, sizeof(buf));
	fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		return 0;
	}
	w = write(fd, buf, n);
	if (w != (ssize_t)n || fsync(fd) != 0) {
		close(fd);
		unlink(tmp_path);
		return 0;
	}
	close(fd);
	if (rename(tmp_path, path) != 0) {
		unlink(tmp_path);
		return 0;
	}
	return 1;
}

#ifndef RTC_SYNC_HOST_TEST
static int
rtc_read_kernel_sec(uint64_t *sec_out)
{
	uint64_t val = 0;
	size_t len = sizeof(val);

	if (sysctlbyname(RTC_SYSCTL_NAME, &val, &len, NULL, 0) != 0 || len != sizeof(val) || val == 0) {
		return 0;
	}
	*sec_out = val;
	return 1;
}

static int64_t
wall_now_sec(void)
{
	struct timeval tv = { 0, 0 };

	if (gettimeofday(&tv, NULL) != 0) {
		return 0;
	}
	return (int64_t)tv.tv_sec;
}

static int
wall_set_sec(int64_t epoch_sec)
{
	struct timeval tv;

	tv.tv_sec = (long)epoch_sec;
	tv.tv_usec = 0;
	return settimeofday(&tv, NULL) == 0 ? 1 : 0;
}
#else
/* Host test hooks supplied by test_periph_t111_host.py */
static int rtc_read_kernel_sec(uint64_t *sec_out);
static int64_t wall_now_sec(void);
static int wall_set_sec(int64_t epoch_sec);
#endif

static int
cmd_restore(const char *path)
{
	uint64_t rtc_sec = 0;
	int64_t now_sec, target_sec = 0;
	struct rtc_offset_rec rec;

	if (!rtc_read_kernel_sec(&rtc_sec)) {
		printf("rtc_sync: restore: %s unavailable (non-fatal)\n", RTC_SYSCTL_NAME);
		return 0;
	}
	if (!rtc_offset_read_file(path, &rec)) {
		printf("rtc_sync: restore: no valid offset at %s (rtc=%llu, non-fatal)\n",
		    path, (unsigned long long)rtc_sec);
		return 0;
	}
	if (!rtc_compute_target(rtc_sec, &rec, &target_sec)) {
		printf("rtc_sync: restore: offset rejected (rtc=%llu saved_rtc=%llu offset=%lld)\n",
		    (unsigned long long)rtc_sec, (unsigned long long)rec.saved_rtc, (long long)rec.offset);
		return 0;
	}
	now_sec = wall_now_sec();
	if (!rtc_should_apply_restore(now_sec, target_sec)) {
		printf("rtc_sync: restore: keeping current wall=%lld (rtc+off=%lld)\n",
		    (long long)now_sec, (long long)target_sec);
		return 0;
	}
	if (wall_set_sec(target_sec)) {
		printf("rtc_sync: restore: set wall clock to %lld (rtc=%llu + off=%lld, prev=%lld)\n",
		    (long long)target_sec, (unsigned long long)rtc_sec, (long long)rec.offset, (long long)now_sec);
	} else {
		printf("rtc_sync: restore: settimeofday(%lld) failed: %s\n",
		    (long long)target_sec, strerror(errno));
	}
	return 0;
}

static int
cmd_save(const char *path, int force, int64_t *saved_offset_out)
{
	uint64_t rtc_sec = 0;
	int64_t now_sec, offset;
	struct rtc_offset_rec prev, rec;

	if (!rtc_read_kernel_sec(&rtc_sec)) {
		printf("rtc_sync: save: %s unavailable\n", RTC_SYSCTL_NAME);
		return 0;
	}
	now_sec = wall_now_sec();
	if (now_sec < RTC_EPOCH_MIN || now_sec > RTC_EPOCH_MAX) {
		printf("rtc_sync: save: wall clock %lld not valid yet, skipping\n", (long long)now_sec);
		return 0;
	}
	offset = now_sec - (int64_t)rtc_sec;
	if (!force && rtc_offset_read_file(path, &prev)) {
		int64_t diff = offset - prev.offset;
		if (diff < 0) {
			diff = -diff;
		}
		if (diff < RTC_DRIFT_THRESHOLD_S && rtc_sec >= prev.saved_rtc) {
			if (saved_offset_out != NULL) {
				*saved_offset_out = prev.offset;
			}
			return 1;
		}
	}
	rec.offset = offset;
	rec.saved_epoch = (uint64_t)now_sec;
	rec.saved_rtc = rtc_sec;
	rec.crc32 = 0;
	if (!rtc_offset_write_atomic(path, &rec)) {
		printf("rtc_sync: save: atomic write %s failed: %s\n", path, strerror(errno));
		return 0;
	}
	if (saved_offset_out != NULL) {
		*saved_offset_out = offset;
	}
	printf("rtc_sync: saved %s (epoch=%lld rtc=%llu off=%lld)\n",
	    path, (long long)now_sec, (unsigned long long)rtc_sec, (long long)offset);
	return 1;
}

static int
cmd_show(const char *path)
{
	uint64_t rtc_sec = 0;
	int64_t now_sec = wall_now_sec();
	int64_t target_sec = 0;
	struct rtc_offset_rec rec;
	int have_rtc = rtc_read_kernel_sec(&rtc_sec);
	int have_file = rtc_offset_read_file(path, &rec);
	int have_target = (have_rtc && have_file && rtc_compute_target(rtc_sec, &rec, &target_sec));

	printf("rtc_sync: wall=%lld rtc=%s(%llu) file=%s off=%lld saved_rtc=%llu computed=%s(%lld)\n",
	    (long long)now_sec,
	    have_rtc ? "ok" : "none", (unsigned long long)rtc_sec,
	    have_file ? "ok" : "none", (long long)rec.offset, (unsigned long long)rec.saved_rtc,
	    have_target ? "ok" : "invalid", (long long)target_sec);
	return 0;
}

#ifndef RTC_SYNC_HOST_TEST
static int
watch_signal_kq_open(void)
{
	uint32_t mask = (1u << (MINI_SIGTERM - 1)) | (1u << (MINI_SIGINT - 1));
	struct mini_kevent chg[2];
	int kq;

	if (mini_syscall(MINI_SYS_SIGPROCMASK, MINI_SIG_BLOCK, (long)&mask, 0, 0, 0, 0) < 0) {
		return -1;
	}
	kq = (int)mini_syscall(MINI_SYS_KQUEUE, 0, 0, 0, 0, 0, 0);
	if (kq < 0) {
		return -1;
	}
	memset(chg, 0, sizeof(chg));
	chg[0].ident = MINI_SIGTERM;
	chg[0].filter = MINI_EVFILT_SIGNAL;
	chg[0].flags = MINI_EV_ADD | MINI_EV_ENABLE | MINI_EV_CLEAR;
	chg[1].ident = MINI_SIGINT;
	chg[1].filter = MINI_EVFILT_SIGNAL;
	chg[1].flags = MINI_EV_ADD | MINI_EV_ENABLE | MINI_EV_CLEAR;
	if (mini_syscall(MINI_SYS_KEVENT, kq, (long)chg, 2, 0, 0, 0) < 0) {
		close(kq);
		return -1;
	}
	return kq;
}

static int
parse_positive_int(const char *s, int fallback)
{
	uint64_t v = 0;

	if (s == NULL || !parse_u64_line(s, strlen(s), &v)) {
		return fallback;
	}
	if (v < (uint64_t)RTC_WATCH_MIN_S) {
		return RTC_WATCH_MIN_S;
	}
	if (v > (uint64_t)RTC_WATCH_MAX_S) {
		return RTC_WATCH_MAX_S;
	}
	return (int)v;
}

static int
cmd_watch(const char *path, int interval_s)
{
	int kq = watch_signal_kq_open();
	int64_t last_offset = 0;
	int have_offset = 0;
	int ticks = 0;

	if (cmd_save(path, 0, &last_offset)) {
		have_offset = 1;
	}
	printf("rtc_sync: watching %s every %d s%s\n", path, interval_s, kq >= 0 ? " (SIGTERM armed)" : "");
	for (;;) {
		int signaled = 0;

		if (kq >= 0) {
			struct mini_kevent ev;
			struct mini_timespec ts = { 1, 0 }; /* 1 s wake slices for instant SIGTERM exit */
			long n = mini_syscall(MINI_SYS_KEVENT, kq, 0, 0, (long)&ev, 1, (long)&ts);
			if (n > 0 && ev.filter == MINI_EVFILT_SIGNAL) {
				signaled = (int)ev.ident;
			}
		} else {
			usleep(1000000u);
		}
		if (signaled != 0) {
			printf("rtc_sync: received signal %d: saving offset and exiting\n", signaled);
			(void)cmd_save(path, 0, &last_offset);
			if (kq >= 0) {
				close(kq);
			}
			return 0;
		}
		ticks++;
		if (ticks >= interval_s) {
			uint64_t rtc_sec = 0;
			int64_t now_sec;
			ticks = 0;
			if (rtc_read_kernel_sec(&rtc_sec)) {
				now_sec = wall_now_sec();
				if (now_sec >= RTC_EPOCH_MIN && now_sec <= RTC_EPOCH_MAX) {
					int64_t cur_off = now_sec - (int64_t)rtc_sec;
					int64_t diff = have_offset ? (cur_off - last_offset) : RTC_DRIFT_THRESHOLD_S;
					if (diff < 0) {
						diff = -diff;
					}
					if (!have_offset || diff >= RTC_DRIFT_THRESHOLD_S) {
						if (cmd_save(path, 0, &last_offset)) {
							have_offset = 1;
						}
					}
				}
			}
		}
	}
}

int
main(int argc, char **argv, char **envp)
{
	const char *cmd = argc > 1 ? argv[1] : "show";
	const char *path = RTC_OFFSET_DEFAULT_PATH;

	(void)envp;
	if (strcmp(cmd, "restore") == 0) {
		if (argc > 2) {
			path = argv[2];
		}
		return cmd_restore(path);
	}
	if (strcmp(cmd, "save") == 0) {
		if (argc > 2) {
			path = argv[2];
		}
		return cmd_save(path, 0, NULL) ? 0 : 1;
	}
	if (strcmp(cmd, "watch") == 0) {
		int interval_s = argc > 2 ? parse_positive_int(argv[2], RTC_WATCH_DEFAULT_S) : RTC_WATCH_DEFAULT_S;
		if (argc > 3) {
			path = argv[3];
		}
		return cmd_watch(path, interval_s);
	}
	if (strcmp(cmd, "show") == 0) {
		if (argc > 2) {
			path = argv[2];
		}
		return cmd_show(path);
	}
	printf("usage: rtc_sync <restore|save|watch [secs]|show> [path]\n");
	return 1;
}
#endif /* RTC_SYNC_HOST_TEST */
