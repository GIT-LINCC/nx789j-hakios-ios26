/*
 * Process 1 of the Darwin bring-up, until it hands over to the real launchd.
 *
 * It lives in the small image mounted on /redwood (see stage0.c) and
 *   - mounts a memory filesystem on /private/var and creates the directories
 *     a system expects there;
 *   - checks what the kernel can do for user space, one line per check;
 *   - runs the commands listed in etc/rc of its image: usually just
 *     "exec /sbin/launchd.ios", which turns process 1 into the iOS launchd;
 *   - halts the machine if it is still process 1 after that.
 *
 * Started with a file name by anything else, it is a command runner: that is
 * how a launchd job (LaunchDaemons/com.redwood.demo.plist) runs a list of
 * commands.
 */
#include "mini.h"

#define PATTERN_SIZE    300000
#define RB_HALT         0x08

#ifndef MNT_NOATIME
#define MNT_NOATIME             0x10000000
#endif

/* XNU arm64e raw syscall ABI for HFS standby daemon, statfs64 & sync under -nostdlib */
#define MINI_SYS_SYNC           36
#define MINI_SYS_SIGPROCMASK    48
#define MINI_SYS_IOCTL          54
#define MINI_SYS_FSCTL          242
#define MINI_SYS_STATFS64       345
#define MINI_SYS_KQUEUE         362
#define MINI_SYS_KEVENT         363
#define MINI_DKIOCGETBLOCKSIZE  0x40046418u
#define MINI_DKIOCGETBLOCKCOUNT 0x40086419u
#define MINI_HFSIOC_RESIZE_VOL  0x80086802u
#define MINI_SIG_BLOCK          1
#define MINI_SIGINT             2
#define MINI_SIGTERM            15
#define MINI_EVFILT_SIGNAL      (-6)
#define MINI_EV_ADD             0x0001u
#define MINI_EV_ENABLE          0x0004u
#define MINI_EV_CLEAR           0x0020u
#define MINI_MFSTYPENAMELEN     16
#define MINI_MAXPATHLEN         1024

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

struct mini_statfs64 {
	uint32_t f_bsize;
	int32_t  f_iosize;
	uint64_t f_blocks;
	uint64_t f_bfree;
	uint64_t f_bavail;
	uint64_t f_files;
	uint64_t f_ffree;
	int32_t  f_fsid[2];
	uint32_t f_owner;
	uint32_t f_type;
	uint32_t f_flags;
	uint32_t f_fssubtype;
	char     f_fstypename[MINI_MFSTYPENAMELEN];
	char     f_mntonname[MINI_MAXPATHLEN];
	char     f_mntfromname[MINI_MAXPATHLEN];
	uint32_t f_flags_ext;
	uint32_t f_reserved[7];
};

_Static_assert(sizeof(struct mini_kevent) == 32, "kevent ABI mismatch");
_Static_assert(sizeof(struct mini_timespec) == 16, "timespec ABI mismatch");
_Static_assert(sizeof(struct mini_statfs64) == 2168, "statfs64 ABI mismatch");
_Static_assert(offsetof(struct mini_statfs64, f_flags) == 64, "statfs64 f_flags offset mismatch");
_Static_assert(offsetof(struct mini_statfs64, f_fstypename) == 72, "statfs64 f_fstypename offset mismatch");

/* HFS_INIT_LOGIC_START */
#define HFSX_SIG_WORD           0x4858u         /* 'HX' (case-sensitive HFSX) */
#define HFSX_VERSION            5u
#define HFSX_VH_OFFSET          1024u           /* sector 2 (byte 1024) */
#define HFSX_BLOCK_SIZE         4096u
#define HFSX_VOL_JOURNALED_MASK 0x00002000u     /* kHFSVolumeJournaledMask (bit 13) */
#define HFSX_MAX_UFS_VAR_BLOCKS 134217728u      /* 512.0 GiB / 4096 B (dedicated unixnu_var or legacy unixnu) */

struct user_hfs_timezone {
	int32_t tz_minuteswest;
	int32_t tz_dsttime;
};

/* Matches Apple hfs_mount.h struct hfs_mount_args (48 B user / 40 B kernel after fspec) */
struct user_hfs_mount_args {
	const char               *fspec;
	uint32_t                  hfs_uid;
	uint32_t                  hfs_gid;
	uint16_t                  hfs_mask;
	uint16_t                  hfs_mask_pad;
	uint32_t                  hfs_encoding;
	struct user_hfs_timezone  hfs_timezone;
	int32_t                   flags;
	int32_t                   journal_tbuffer_size;
	int32_t                   journal_flags;
	int32_t                   journal_disable;
};

_Static_assert(sizeof(struct user_hfs_mount_args) == 48, "hfs_mount_args ABI mismatch");

static uint16_t
hfs_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t
hfs_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/*
 * Validate primary HFSPlusVolumeHeader at byte offset 1024 inside block 0 (4096 B).
 * Requires case-sensitive HFSX ('HX', version 5), 4096 B allocation blocks,
 * totalBlocks in (0, 5.5 GiB / 4 KiB], and (when require_journal != 0)
 * kHFSVolumeJournaledMask with a valid journalInfoBlock < totalBlocks.
 */
static int
hfs_header_is_valid(const uint8_t *blk0, size_t len, int require_journal)
{
	const uint8_t *vh;
	uint16_t sig, ver;
	uint32_t attr, jinfo, bsize, total_blocks;

	if (blk0 == NULL || len < HFSX_VH_OFFSET + 512u) {
		return 0;
	}
	vh = blk0 + HFSX_VH_OFFSET;
	sig = hfs_be16(vh + 0);
	ver = hfs_be16(vh + 2);
	attr = hfs_be32(vh + 4);
	jinfo = hfs_be32(vh + 12);
	bsize = hfs_be32(vh + 40);
	total_blocks = hfs_be32(vh + 44);

	if (sig != HFSX_SIG_WORD || ver != HFSX_VERSION) {
		return 0;
	}
	if (bsize != HFSX_BLOCK_SIZE) {
		return 0;
	}
	if (total_blocks == 0 || total_blocks > HFSX_MAX_UFS_VAR_BLOCKS) {
		return 0;
	}
	if (require_journal) {
		if ((attr & HFSX_VOL_JOURNALED_MASK) == 0) {
			return 0;
		}
		if (jinfo == 0 || jinfo >= total_blocks) {
			return 0;
		}
	}
	return 1;
}

static int
is_var_store_argv0(const char *arg0)
{
	size_t n;

	if (arg0 == NULL) {
		return 0;
	}
	if (strcmp(arg0, "var_store") == 0) {
		return 1;
	}
	n = strlen(arg0);
	return n >= 10 && strcmp(arg0 + n - 10, "/var_store") == 0;
}
/* HFS_INIT_LOGIC_END */

/* INIT_EARLY_LOGIC_START */
#define INIT_TIMEVAL_DELTA_MAX_MS 600000L

static int
init_path_join(char *dst, size_t dst_sz, const char *a, const char *b, const char *c)
{
	size_t la, lb, lc;

	if (dst == NULL || dst_sz == 0) {
		return 0;
	}
	if (a == NULL || b == NULL || c == NULL) {
		dst[0] = 0;
		return 0;
	}
	la = strlen(a);
	lb = strlen(b);
	lc = strlen(c);
	if (la >= dst_sz || lb >= dst_sz - la || lc >= dst_sz - la - lb) {
		dst[0] = 0;
		return 0;
	}
	if (la > 0) {
		memcpy(dst, a, la);
	}
	if (lb > 0) {
		memcpy(dst + la, b, lb);
	}
	memcpy(dst + la + lb, c, lc + 1);
	return 1;
}

static uint64_t
init_parse_u64_clamped(const char *text, int radix, uint64_t max_val, int *ok_out)
{
	uint64_t val = 0;
	int any = 0;
	int overflow = 0;

	if (ok_out != NULL) {
		*ok_out = 0;
	}
	if (text == NULL || (radix != 8 && radix != 10)) {
		return 0;
	}
	for (const char *p = text; *p >= '0' && *p < '0' + radix; p++) {
		uint64_t d = (uint64_t)(*p - '0');

		any = 1;
		if (!overflow) {
			if (val > (UINT64_MAX - d) / (uint64_t)radix) {
				overflow = 1;
				val = max_val;
			} else {
				val = val * (uint64_t)radix + d;
				if (val > max_val) {
					overflow = 1;
					val = max_val;
				}
			}
		}
	}
	if (ok_out != NULL) {
		*ok_out = (any && !overflow) ? 1 : 0;
	}
	return any ? val : 0;
}

static long
init_timeval_delta_ms(int64_t start_sec, int32_t start_usec, int64_t end_sec, int32_t end_usec)
{
	uint64_t ds_u;
	int64_t du, total_us;

	if (start_usec < 0 || start_usec >= 1000000 || end_usec < 0 || end_usec >= 1000000) {
		return 0;
	}
	if (end_sec < start_sec) {
		return 0;
	}
	ds_u = (uint64_t)end_sec - (uint64_t)start_sec;
	if (ds_u > (uint64_t)(INIT_TIMEVAL_DELTA_MAX_MS / 1000L) + 1ULL) {
		return 0;
	}
	du = (int64_t)end_usec - (int64_t)start_usec;
	total_us = (int64_t)ds_u * 1000000LL + du;
	if (total_us <= 0) {
		return 0;
	}
	if (total_us > (int64_t)INIT_TIMEVAL_DELTA_MAX_MS * 1000LL) {
		return 0;
	}
	return (long)(total_us / 1000LL);
}

static int
init_validate_var_pack_relpath(const char *path, size_t expected_len)
{
	size_t i;

	if (path == NULL || expected_len == 0) {
		return 0;
	}
	if (strlen(path) != expected_len) {
		return 0;
	}
	if (path[0] == '/' || path[expected_len - 1] == '/') {
		return 0;
	}
	for (i = 0; i < expected_len; i++) {
		if (path[i] == '.' && i + 1 < expected_len && path[i + 1] == '.') {
			return 0;
		}
		if (path[i] == '/' && i + 1 < expected_len && path[i + 1] == '/') {
			return 0;
		}
	}
	return 1;
}

static int
init_normalize_inject_conf(char *buf, size_t len, size_t *out_len)
{
	size_t r = 0, w = 0;

	if (out_len != NULL) {
		*out_len = 0;
	}
	if (buf == NULL) {
		return 0;
	}
	while (r < len) {
		size_t ls, le, end;

		while (r < len && (buf[r] == '\n' || buf[r] == '\r')) {
			r++;
		}
		if (r >= len) {
			break;
		}
		ls = r;
		while (r < len && buf[r] != '\n') {
			r++;
		}
		le = r;
		while (ls < le && (buf[ls] == ' ' || buf[ls] == '\t' || buf[ls] == '\r')) {
			ls++;
		}
		end = le;
		while (end > ls && (buf[end - 1] == ' ' || buf[end - 1] == '\t' || buf[end - 1] == '\r')) {
			end--;
		}
		if (ls >= end || buf[ls] == '#') {
			continue;
		}
		if (w > 0) {
			buf[w++] = ';';
		}
		for (size_t i = ls; i < end; i++) {
			if (buf[i] != '\r') {
				buf[w++] = buf[i];
			}
		}
	}
	buf[w] = 0;
	if (out_len != NULL) {
		*out_len = w;
	}
	return w > 0 ? 1 : 0;
}
/* INIT_EARLY_LOGIC_END */

struct init_boot_metrics {
	long mount_ms;
	long clean_ms;
	long skel_ms;
	long persona_ms;
	long binds_ms;
	long rc_ms;
	int  clean_rm;
	int  clean_err;
	int  skel_err;
	int  persona_err;
	int  cb_err;
	int  rc_cmds;
	int  rc_fail;
	int  in_rc;
	struct timeval rc_t0;
};

static struct init_boot_metrics boot_metrics;

static long
elapsed_ms_since(const struct timeval *t0)
{
	struct timeval now = { 0, 0 };

	if (t0 == NULL || gettimeofday(&now, NULL) != 0) {
		return 0;
	}
	return init_timeval_delta_ms((int64_t)t0->tv_sec, (int32_t)t0->tv_usec,
	    (int64_t)now.tv_sec, (int32_t)now.tv_usec);
}

static int
write_all(int fd, const void *buf, size_t len)
{
	const char *p = (const char *)buf;
	size_t done = 0;

	if (fd < 0 || (len > 0 && buf == NULL)) {
		return 0;
	}
	while (done < len) {
		ssize_t n = write(fd, p + done, len - done);

		if (n > 0) {
			done += (size_t)n;
			continue;
		}
		if (n < 0 && errno == 4 /* EINTR */) {
			continue;
		}
		return 0;
	}
	return 1;
}

static int checks, failures;
static int var_hfs_active;

/* Where this program's own image is mounted ("" when it is the root itself). */
static const char *base = "";

/* A path inside our own image; the result is valid until the next call. */
static const char *
in_image(const char *path)
{
	static char buf[256];

	if (!init_path_join(buf, sizeof(buf), base, path, "")) {
		printf("init: WARNING in_image path overflow (%s + %s)\n",
		    base ? base : "", path ? path : "");
	}
	return buf;
}

/* ---- the iOS root volume on the phone's flash as the root (boot-arg root_apfs=DEV) ---- */

/* the root is the iOS volume: its /sbin/launchd is Apple's, there is no launchd.ios */
static int flash_root_mode;

static void check(int ok, const char *what);

/* dst = a + b + c (each call's result only until the next) */
static const char *
join(const char *a, const char *b, const char *c)
{
	static char buf[1200];
	size_t la = strlen(a), lb = strlen(b), lc = strlen(c);

	if (la + lb + lc >= sizeof(buf)) {
		buf[0] = 0;
		return buf;
	}
	memcpy(buf, a, la);
	memcpy(buf + la, b, lb);
	memcpy(buf + la + lb, c, lc + 1);
	return buf;
}

/* The value of boot-arg NAME on the kernel's command line, or NULL. */
static const char *
boot_arg(const char *name)
{
	static char args[1024], value[128];
	size_t len = sizeof(args) - 1, n = strlen(name);

	if (sysctlbyname("kern.bootargs", args, &len, NULL, 0) != 0) {
		return NULL;
	}
	args[len < sizeof(args) ? len : sizeof(args) - 1] = 0;
	for (char *p = args; *p;) {
		while (*p == ' ') {
			p++;
		}
		if (strncmp(p, name, n) == 0 && p[n] == '=') {
			size_t i = 0;

			for (p += n + 1; *p && *p != ' ' && i < sizeof(value) - 1; p++) {
				value[i++] = *p;
			}
			value[i] = 0;
			return value;
		}
		while (*p && *p != ' ') {
			p++;
		}
	}
	return NULL;
}

/* A directory of this image (or anything else) shown in place of one of the volume's: bindfs. */
static int
bind_dir(const char *from, const char *to)
{
	int ok = mount("bindfs", to, MNT_RDONLY, (void *)from) == 0;

	if (!ok) {
		printf("  bindfs %s on %s: %s\n", from, to, strerror(errno));
	}
	return ok;
}

/* An empty directory that is not on the volume, for a mount point (sysctl kern.apfs_synthetic). */
static int
synthetic_dir(const char *path)
{
	int ok = sysctlbyname("kern.apfs_synthetic", NULL, NULL, (void *)path, strlen(path)) == 0;

	if (!ok) {
		printf("  synthetic directory %s: %s\n", path, strerror(errno));
	}
	return ok;
}

/*
 * root_apfs=DEV: the root is to be the iOS root volume on /dev/DEV -- the phone's flash, read
 * only.  The kernel has started off the boot volume of flashboot.apfs (the resident image, md0,
 * its first container: stage0, firmware, mount points; the OS cryptex with the dyld shared cache
 * is its second container) and stage0 has mounted this image on /redwood.  What the big system image changes in iOS (userland/build.sh) is put in place on
 * the volume instead, without writing to it:
 *   - our choice of launchd jobs instead of iOS's 500 (this image's LaunchDaemons, and
 *     nothing for NanoLaunchDaemons, LaunchAngels, nor xpc's launchd.plist, which launchd
 *     would read instead of the directory);
 *   - only our audio device among the audio server's plug-ins;
 *   - the applications iOS installs on its first boot (private/var/staged_system_apps)
 *     among the system's own in /Applications: another name for each there (a synthetic
 *     entry of the volume -- not a mount, which whatever registers the system's
 *     applications passed over), made before /private/var is covered by a memory
 *     filesystem.
 * Then the volume becomes the root (sysctl kern.redwood_switch_root) and the boot volume
 * goes to its /private/preboot, the cryptexes onto that volume's Cryptexes/OS and App: the iOS
 * volume's /System/Cryptexes/OS and App point to /private/preboot/Cryptexes/OS and App, and the
 * kernel takes a shared cache from the first.  This
 * image goes along with it, to /private/preboot/redwood, and is bound back on /redwood, a
 * synthetic directory of the volume.  The boot-args stay those of a RAM disk (rd=md0),
 * which is what launchd reads to leave out the boot tasks of a real device.
 */
#ifndef EINVAL
#define EINVAL 22
#define EEXIST 17
#endif
/*
 * Mount a cryptex on /private/preboot/Cryptexes/NAME: container C (",c=N") of md0, or, when md0 has
 * no such container (EINVAL: the RAM part of the boot is the boot volume alone), the same container
 * of the device the iOS volume came from.  Neither: said, and a check fails.
 */

static void
hot_link_dir_entries(const char *src_dir, const char *dst_dir, const char *skip_name)
{
	char dbuf[4096];
	off_t pos = 0;
	int dfd = open(src_dir, O_RDONLY | O_DIRECTORY, 0);
	ssize_t n;
	if (dfd < 0) return;
	while ((n = getdirentries(dfd, dbuf, sizeof(dbuf), &pos)) > 0) {
		ssize_t off = 0;
		while (off < n) {
			struct dirent *de = (struct dirent *)(void *)(dbuf + off);
			if (de->d_reclen == 0 || off + de->d_reclen > n) break;
			off += de->d_reclen;
			if (de->d_name[0] == '.' && (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0')))
				continue;
			if (skip_name && strcmp(de->d_name, skip_name) == 0)
				continue;
			char s_path[512], d_path[512];
			if (!init_path_join(s_path, sizeof(s_path), src_dir, "/", de->d_name) ||
			    !init_path_join(d_path, sizeof(d_path), dst_dir, "/", de->d_name)) {
				continue;
			}
			(void)symlink(s_path, d_path);
		}
	}
	close(dfd);
}

static void
hot_copy_small(const char *src_path, const char *dst_path, int mode)
{
	char buf[4096];
	int rfd = open(src_path, O_RDONLY, 0);
	if (rfd < 0) return;
	int wfd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC, mode);
	if (wfd >= 0) {
		ssize_t n;
		int ok = 1;
		while ((n = read(rfd, buf, sizeof(buf))) > 0) {
			if (!write_all(wfd, buf, (size_t)n)) {
				ok = 0;
				break;
			}
		}
		if (!ok || n < 0) {
			printf("init: hot_copy_small %s -> %s failed: %s\n", src_path, dst_path, strerror(errno));
		}
		(void)chmod(dst_path, mode);
		close(wfd);
	}
	close(rfd);
}

static int
rw_rm_rf_counted(const char *path, int depth, int *removed_out)
{
	struct stat st;
	int errs = 0;

	if (depth > 10) {
		printf("init: rw_rm_rf depth limit exceeded at %s\n", path);
		return 1;
	}
	if (lstat(path, &st) != 0) {
		return (errno == 2 /* ENOENT */) ? 0 : 1;
	}
	if ((st.st_mode & S_IFMT) == S_IFDIR) {
		char dbuf[2048];
		off_t pos = 0;
		int dfd = open(path, O_RDONLY | O_DIRECTORY, 0);
		ssize_t n;
		if (dfd >= 0) {
			while ((n = getdirentries(dfd, dbuf, sizeof(dbuf), &pos)) > 0) {
				ssize_t off = 0;
				while (off < n) {
					struct dirent *de = (struct dirent *)(void *)(dbuf + off);
					char child[512];

					if (de->d_reclen == 0 || off + de->d_reclen > n) break;
					off += de->d_reclen;
					if (de->d_name[0] == '.' && (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0')))
						continue;
					if (!init_path_join(child, sizeof(child), path, "/", de->d_name)) {
						errs++;
						continue;
					}
					errs += rw_rm_rf_counted(child, depth + 1, removed_out);
				}
			}
			close(dfd);
		} else if (errno != 2 /* ENOENT */) {
			errs++;
		}
		if (rmdir(path) == 0) {
			if (removed_out != NULL) {
				(*removed_out)++;
			}
		} else if (errno != 2 /* ENOENT */) {
			errs++;
		}
	} else {
		if (unlink(path) == 0) {
			if (removed_out != NULL) {
				(*removed_out)++;
			}
		} else if (errno != 2 /* ENOENT */) {
			errs++;
		}
	}
	return errs;
}

static void
rw_rm_rf(const char *path, int depth)
{
	(void)rw_rm_rf_counted(path, depth, NULL);
}

static void
clear_mobilegestalt_cache(void)
{
	static const char *const mg_caches[] = {
		"/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist",
		"/private/var/mobile/Library/Caches/com.apple.MobileGestalt.plist",
		"/private/var/mobile/Library/Preferences/com.apple.MobileGestalt.plist",
		"/private/var/mobile/Library/Preferences/com.apple.mobilegestalt.plist",
	};
	int removed = 0;

	for (size_t i = 0; i < sizeof(mg_caches) / sizeof(mg_caches[0]); i++) {
		if (unlink(mg_caches[i]) == 0) {
			removed++;
		}
	}
	printf("init: cleared MobileGestalt cache (%d removed)\n", removed);
}

static void
sync_gpu_build_icon_cache(void)
{
	static const char *const icon_caches[] = {
		"/Library/Caches/com.apple.iconservices.store",
		"/private/var/Caches/com.apple.iconservices.store",
		"/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.iconservices/Library/Caches/com.apple.iconservices.store",
	};
	char cur_id[128], prev_id[128];
	int cfd = open("/private/preboot/redwood/gpu-build.id", O_RDONLY, 0);
	if (cfd < 0)
		return;
	ssize_t clen = read(cfd, cur_id, sizeof(cur_id) - 1);
	close(cfd);
	if (clen <= 0)
		return;
	cur_id[clen] = '\0';

	ssize_t plen = -1;
	int pfd = open("/private/var/db/redwood-gpu-build.id", O_RDONLY, 0);
	if (pfd >= 0) {
		plen = read(pfd, prev_id, sizeof(prev_id) - 1);
		close(pfd);
	}
	if (plen == clen && memcmp(cur_id, prev_id, (size_t)clen) == 0) {
		return;
	}

	printf("init: gpu-build.id changed -> refreshing IconServices cache\n");
	for (size_t i = 0; i < sizeof(icon_caches) / sizeof(icon_caches[0]); i++) {
		rw_rm_rf(icon_caches[i], 0);
	}
	(void)mkdir("/private/var/db", 0755);
	int wfd = open("/private/var/db/redwood-gpu-build.id", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (wfd >= 0) {
		if (!write_all(wfd, cur_id, (size_t)clen)) {
			printf("init: failed to persist redwood-gpu-build.id: %s\n", strerror(errno));
		}
		(void)chmod("/private/var/db/redwood-gpu-build.id", 0644);
		close(wfd);
	}
}

static int
mount_redwood_hot_overlay(void)
{
	if (mount("ramfs", "/redwood", 0, NULL) != 0) {
		return bind_dir("/private/preboot/redwood", "/redwood");
	}
	{
		char dbuf[4096];
		off_t pos = 0;
		int dfd = open("/private/preboot/redwood", O_RDONLY | O_DIRECTORY, 0);
		ssize_t n;
		if (dfd >= 0) {
			while ((n = getdirentries(dfd, dbuf, sizeof(dbuf), &pos)) > 0) {
				ssize_t off = 0;
				while (off < n) {
					struct dirent *de = (struct dirent *)(void *)(dbuf + off);
					if (de->d_reclen == 0 || off + de->d_reclen > n) break;
					off += de->d_reclen;
					if (de->d_name[0] == '.' && (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0')))
						continue;
					if (strcmp(de->d_name, "lib") == 0 || strcmp(de->d_name, "bin") == 0)
						continue;
					char s_path[512], d_path[512];
					if (!init_path_join(s_path, sizeof(s_path), "/private/preboot/redwood/", de->d_name, "") ||
					    !init_path_join(d_path, sizeof(d_path), "/redwood/", de->d_name, "")) {
						continue;
					}
					(void)symlink(s_path, d_path);
				}
			}
			close(dfd);
		}
	}
	(void)mkdir("/redwood/bin", 0755);
	hot_link_dir_entries("/private/preboot/redwood/bin", "/redwood/bin", NULL);
	(void)mkdir("/redwood/lib", 0755);
	hot_link_dir_entries("/private/preboot/redwood/lib", "/redwood/lib", "RedwoodMetal.bundle");
	(void)mkdir("/redwood/lib/RedwoodMetal.bundle", 0755);
	hot_link_dir_entries("/private/preboot/redwood/lib/RedwoodMetal.bundle", "/redwood/lib/RedwoodMetal.bundle", "Info.plist");
	hot_copy_small("/private/preboot/redwood/lib/RedwoodMetal.bundle/Info.plist",
	    "/redwood/lib/RedwoodMetal.bundle/Info.plist", 0644);
	return 1;
}

static void
mount_cryptex(const char *name, const char *container, const char *flashdev)
{
	char at[64], spec[128], what[200], tmp[200];
	int err;

	if (!init_path_join(at, sizeof(at), "/private/preboot/Cryptexes/", name, "") ||
	    !init_path_join(spec, sizeof(spec), "/dev/md0", container, "")) {
		check(0, "cryptex path overflow");
		return;
	}
	if (mount("apfs", at, MNT_RDONLY, (void *)spec) != 0) {
		err = errno;
		if (err != EINVAL) {
			printf("  the %s cryptex from %s: %s\n", name, spec, strerror(err));
		}
		if (!init_path_join(spec, sizeof(spec), flashdev, container, "")) {
			check(0, "cryptex flashdev path overflow");
			return;
		}
		if (mount("apfs", at, MNT_RDONLY, (void *)spec) != 0) {
			printf("  the %s cryptex from %s: %s\n", name, spec, strerror(errno));
			if (!init_path_join(what, sizeof(what), "the ", name, " cryptex: in neither md0 nor the flash")) {
				check(0, "cryptex missing");
				return;
			}
			check(0, what);
			return;
		}
	}
	if (init_path_join(tmp, sizeof(tmp), "the ", name, " cryptex (") &&
	    init_path_join(what, sizeof(what), tmp, spec, ") on ") &&
	    init_path_join(tmp, sizeof(tmp), what, at, "")) {
		check(1, tmp);
	} else {
		check(1, "cryptex mounted");
	}
}

static void
flash_root(const char *dev)
{
	static char buf[8192];
	char devpath[96], name[256], from[800], to[400];
	struct stat fw_st;
	off_t pos = 0;
	ssize_t n;
	int fd, ok, apps = 0, bound = 0;

	printf("\n-- the iOS root volume on /dev/%s as the root --\n", dev);
	if (!init_path_join(devpath, sizeof(devpath), "/dev/", dev, "")) {
		check(0, "root_apfs device name too long");
		return;
	}
	ok = mount("apfs", "/flash", MNT_RDONLY, devpath) == 0;
	if (!ok) {
		printf("  mount %s: %s\n", devpath, strerror(errno));
	}
	check(ok, "mount the iOS volume read only");
	if (!ok) {
		return;
	}
	check(synthetic_dir("/flash/redwood"), "a synthetic /redwood on it, for this image");
	{
		const char *angels_rel = (stat(in_image("/LaunchAngels"), &fw_st) == 0) ? "/LaunchAngels" : "/empty";
		if (stat("/flash/System/Library/LaunchAngels", &fw_st) != 0) {
			(void)synthetic_dir("/flash/System/Library/LaunchAngels");
		}
		check(bind_dir(in_image("/LaunchDaemons"), "/flash/System/Library/LaunchDaemons") &&
		    bind_dir(in_image("/empty"), "/flash/System/Library/NanoLaunchDaemons") &&
		    bind_dir(in_image(angels_rel), "/flash/System/Library/LaunchAngels") &&
		    bind_dir(in_image("/xpc"), "/flash/System/Library/xpc"), "our launchd jobs, not iOS's");
	}
	check(bind_dir(in_image("/hal"), "/flash/System/Library/Audio/Plug-Ins/HAL"),
	    "our audio device, not Apple's plug-ins");
	if (stat("/fw", &fw_st) == 0) {
		/* the audio DSP's firmware and the speakers' configuration, from the RAM image as in a RAM boot */
		check(synthetic_dir("/flash/fw") && bind_dir("/fw", "/flash/fw"), "the firmware on /fw (adsp=1, sound=N)");
	}
	if (stat("/jb-bin", &fw_st) == 0) {
		/*
		 * The package manager's prefix is in the boot volume (/jb), and Sileo runs mv, cp, rm, mkdir
		 * and chmod from /bin, where iOS has df and ps alone (userland/build.sh, SILEO_BIN): the boot
		 * volume's jb-bin -- those five, links into the prefix -- over the volume's /bin as a union
		 * mount, through which what it does not have is found in the /bin below.
		 */
		ok = mount("bindfs", "/flash/bin", MNT_RDONLY | MNT_UNION, (void *)"/jb-bin") == 0;
		if (!ok) {
			printf("  bindfs /jb-bin on /flash/bin, union: %s\n", strerror(errno));
		}
		check(ok, "Sileo's programs in /bin, over the volume's own");
	}

	fd = open("/flash/private/var/staged_system_apps", O_RDONLY | O_DIRECTORY, 0);
	while (fd >= 0 && (n = getdirentries(fd, buf, sizeof(buf), &pos)) > 0) {
		for (char *p = buf; p < buf + n;) {
			struct dirent *de = (struct dirent *)(void *)p;
			size_t len = de->d_namlen;

			if (de->d_reclen == 0 || p + de->d_reclen > buf + n) {
				break;
			}
			p += de->d_reclen;
			if (len < 5 || len >= sizeof(name) || strncmp(de->d_name + len - 4, ".app", 4) != 0) {
				continue;
			}
			memcpy(name, de->d_name, len);
			name[len] = 0;
			apps++;
			/* another name for it in /Applications, on the same volume: no mount point to skip */
			if (init_path_join(to, sizeof(to), "/flash/Applications/", name, "=") &&
			    init_path_join(from, sizeof(from), to, "/flash/private/var/staged_system_apps/", name) &&
			    synthetic_dir(from)) {
				bound++;
			}
		}
	}
	if (fd >= 0) {
		close(fd);
	}
	printf("  %d applications waiting to be installed, %d of them in /Applications\n", apps, bound);
	check(apps > 0 && bound == apps, "the first boot's applications in /Applications");

	ok = sysctlbyname("kern.redwood_switch_root", NULL, NULL, "/flash private/preboot", 22) == 0;
	if (!ok) {
		printf("  switching the root: %s\n", strerror(errno));
	}
	check(ok, "the iOS volume is the root, the RAM part of the boot on /private/preboot");
	if (!ok) {
		return;
	}
	chdir("/");
	/*
	 * The cryptexes, where iOS grafts them: the boot volume's empty Cryptexes/OS and Cryptexes/App,
	 * now /private/preboot/Cryptexes/OS and App, where the iOS volume's /System/Cryptexes/OS and App
	 * point (and the kernel takes a shared cache from the first, bsd/vm/vm_unix.c).  Each from md0 when
	 * the RAM part of the boot has it (flashboot.apfs: the second and third containers), else from
	 * the flash -- darwin, where Apple's images lie as they are after the iOS volume (containers 1 and 2
	 * of the root's own device).
	 */
	mount_cryptex("OS", ",c=1", devpath);
	mount_cryptex("App", ",c=2", devpath);
	check(mount_redwood_hot_overlay(), "writable ramfs hot-overlay on /redwood (lib/bin)");
	flash_root_mode = 1;
}

static void
check(int ok, const char *what)
{
	checks++;
	if (!ok) {
		failures++;
	}
	printf("[%s] %s\n", ok ? " ok " : "FAIL", what);
}

/* Same formula as build.sh uses to generate the file. */
static unsigned char
pattern(unsigned long i)
{
	return (unsigned char)(i * 31 + (i >> 8));
}

static void
show_system(void)
{
	char type[32] = "?", release[32] = "?", machine[32] = "?", version[256] = "?";
	unsigned long long memsize = 0, pagesize = 0;
	int ncpu = 0;
	size_t len;

	len = sizeof(type), sysctlbyname("kern.ostype", type, &len, NULL, 0);
	len = sizeof(release), sysctlbyname("kern.osrelease", release, &len, NULL, 0);
	len = sizeof(version), sysctlbyname("kern.version", version, &len, NULL, 0);
	len = sizeof(machine), sysctlbyname("hw.machine", machine, &len, NULL, 0);
	len = sizeof(memsize), sysctlbyname("hw.memsize", &memsize, &len, NULL, 0);
	len = sizeof(pagesize), sysctlbyname("hw.pagesize", &pagesize, &len, NULL, 0);
	len = sizeof(ncpu), sysctlbyname("hw.ncpu", &ncpu, &len, NULL, 0);

	printf("%s %s %s\n%s\n", type, release, machine, version);
	printf("memory %llu MB, page size %llu, %d cpu\n\n", memsize >> 20, pagesize, ncpu);
	check(strcmp(type, "Darwin") == 0 && memsize != 0, "sysctl: kernel identifies itself");
}

static void
mode_string(unsigned mode, char *out)
{
	static const char bits[] = "rwxrwxrwx";

	out[0] = (mode & S_IFMT) == S_IFDIR ? 'd' : (mode & S_IFMT) == S_IFLNK ? 'l' :
	    (mode & S_IFMT) == S_IFCHR ? 'c' : (mode & S_IFMT) == S_IFBLK ? 'b' : (mode & S_IFMT) == S_IFSOCK ? 's' : '-';
	for (int i = 0; i < 9; i++) {
		out[1 + i] = (mode & (0400 >> i)) ? bits[i] : '-';
	}
	out[10] = 0;
}

/* ls -lR; returns the number of entries seen, or -1 */
static int
list_tree(const char *path, int depth)
{
	static char buf[8192];          /* one directory at a time: the contents are copied out before recursing */
	char names[32][64];
	int count = 0, subdirs = 0, total = 0;
	off_t position = 0;
	ssize_t n;
	int fd = open(path, O_RDONLY | O_DIRECTORY, 0);

	if (fd < 0) {
		printf("  %s: %s\n", path, strerror(errno));
		return -1;
	}
	while ((n = getdirentries(fd, buf, sizeof(buf), &position)) > 0) {
		for (ssize_t at = 0; at < n;) {
			struct dirent *de = (struct dirent *)(buf + at);
			char full[256], mode[12], target[128];
			struct stat st;
			size_t plen = strlen(path);
			const char *sep = (plen > 0 && path[plen - 1] == '/') ? "" : "/";

			if (de->d_reclen == 0 || at + de->d_reclen > n) {
				break;
			}
			at += de->d_reclen;
			if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
				continue;
			}
			if (!init_path_join(full, sizeof(full), path, sep, de->d_name)) {
				continue;
			}
			if (lstat(full, &st) != 0) {
				printf("  %s: %s\n", full, strerror(errno));
				close(fd);
				return -1;
			}
			mode_string(st.st_mode, mode);
			printf("  %s %2u %8lld %s", mode, st.st_nlink, st.st_size, full);
			if ((st.st_mode & S_IFMT) == S_IFLNK) {
				ssize_t t = readlink(full, target, sizeof(target) - 1);

				target[t > 0 ? t : 0] = 0;
				printf(" -> %s", target);
			}
			printf("\n");
			count++;
			if (de->d_type == DT_DIR && depth > 0 && subdirs < 32 && strlen(full) < 64) {
				strcpy(names[subdirs++], full);
			}
		}
	}
	close(fd);
	if (n < 0) {
		return -1;
	}
	total = count;
	for (int i = 0; i < subdirs; i++) {
		int sub = list_tree(names[i], depth - 1);

		if (sub < 0) {
			return -1;
		}
		total += sub;
	}
	return total;
}

static void
test_files(void)
{
	static unsigned char buf[65536];
	char text[128];
	struct stat st;
	int fd, good;
	ssize_t n;
	unsigned long done;
	unsigned char *map;

	printf("\n-- read-only filesystem --\n");
	check(list_tree(*base ? base : "/", 3) >= 8, "walk our image (readdir, lstat, readlink)");
	check(stat("/usr/lib/dyld", &st) != 0 || st.st_size > 100000, "the system image has the dynamic linker");

	fd = open(in_image("/etc/motd"), O_RDONLY, 0);
	n = fd >= 0 ? read(fd, text, sizeof(text) - 1) : -1;
	text[n > 0 ? n : 0] = 0;
	close(fd);
	printf("  etc/motd: %s", text);
	check(n > 0 && strncmp(text, "Darwin", 6) == 0, "read a small file");

	check(stat("/tmp", &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR, "follow a symlink to a directory");
	check(open("/nonexistent", O_RDONLY, 0) < 0 && errno == 2, "missing file gives ENOENT");
	check(open(in_image("/etc/newfile"), O_WRONLY | O_CREAT, 0644) < 0 && errno == 30, "creating a file gives EROFS");

	fd = open(in_image("/share/pattern.bin"), O_RDONLY, 0);
	good = fd >= 0 && fstat(fd, &st) == 0 && st.st_size == PATTERN_SIZE;
	for (done = 0; good && done < PATTERN_SIZE; done += (unsigned long)n) {
		n = read(fd, buf, sizeof(buf));
		if (n <= 0) {
			good = 0;
			break;
		}
		for (ssize_t i = 0; i < n; i++) {
			if (buf[i] != pattern(done + (unsigned long)i)) {
				good = 0;
			}
		}
	}
	check(good && done == PATTERN_SIZE, "read a 300 KB file and verify every byte");

	good = fd >= 0 && lseek(fd, 123457, SEEK_SET) == 123457 && read(fd, buf, 1000) == 1000;
	for (int i = 0; good && i < 1000; i++) {
		good = buf[i] == pattern(123457 + (unsigned long)i);
	}
	check(good, "seek into the middle and read");

	map = fd >= 0 ? mmap(NULL, PATTERN_SIZE, PROT_READ, MAP_PRIVATE, fd, 0) : MAP_FAILED;
	good = map != MAP_FAILED;
	for (unsigned long i = 0; good && i < PATTERN_SIZE; i++) {
		good = map[i] == pattern(i);
	}
	check(good, "mmap the file and verify every byte (page-in)");
	if (map != MAP_FAILED) {
		munmap(map, PATTERN_SIZE);
	}
	close(fd);
}

static void
test_memory(void)
{
	const size_t size = 64u << 20, step = 4096;
	unsigned long *mem = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	int good = mem != MAP_FAILED;

	printf("\n-- memory --\n");
	for (size_t off = 0; good && off < size; off += step) {
		mem[off / sizeof(*mem)] = off ^ 0x5a5a5a5a5a5a5a5aUL;
	}
	for (size_t off = 0; good && off < size; off += step) {
		good = mem[off / sizeof(*mem)] == (off ^ 0x5a5a5a5a5a5a5a5aUL);
	}
	check(good, "64 MB of anonymous memory: touch every page, read it back");
	check(good && munmap(mem, size) == 0, "unmap it");
}

static void
test_processes(void)
{
	char program[128];
	char *argv[] = { program, "one", "two", NULL };
	char *envp[] = { "GREETING=hello from init", NULL };
	int status = 0, fds[2];
	char text[16] = "";
	pid_t pid;

	strcpy(program, in_image("/bin/child"));
	printf("\n-- processes --\n");
	pid = fork();
	if (pid == 0) {
		execve(argv[0], argv, envp);
		printf("  execve: %s\n", strerror(errno));
		_exit(127);
	}
	check(pid > 1, "fork");
	check(pid > 0 && wait4(pid, &status, 0, NULL) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 42,
	    "exec a second program from the image, collect its exit status");

	if (pipe(fds) == 0) {
		pid = fork();
		if (pid == 0) {
			close(fds[0]);
			write(fds[1], "ping", 4);
			_exit(0);
		}
		close(fds[1]);
		read(fds[0], text, sizeof(text) - 1);
		close(fds[0]);
		wait4(pid, &status, 0, NULL);
	}
	check(strcmp(text, "ping") == 0, "pipe from a child process");
}

/*
 * Present only in the image that carries the iOS dyld and shared cache:
 * an ordinary dynamically linked program.
 */
static void
test_dynamic(void)
{
	char program[128];
	char *argv[] = { program, "from", "init", NULL };
	char *envp[] = { "PATH=/bin:/usr/bin", "HOME=/", NULL };
	struct stat st;
	int status = 0;
	pid_t pid;

	strcpy(program, in_image("/bin/hello_dyn"));
	if (stat(argv[0], &st) != 0 || stat("/usr/lib/dyld", &st) != 0) {
		return;
	}
	printf("\n-- dynamic linking --\n");
	pid = fork();
	if (pid == 0) {
		execve(argv[0], argv, envp);
		printf("  execve: %s\n", strerror(errno));
		_exit(127);
	}
	if (pid > 0 && wait4(pid, &status, 0, NULL) == pid) {
		if (WIFEXITED(status)) {
			printf("  %s exited with status %d\n", argv[0], WEXITSTATUS(status));
		} else {
			printf("  %s was killed by signal %d\n", argv[0], WTERMSIG(status));
		}
	}
	check(pid > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 7, "run a program through dyld and the shared cache");
}

/* One line of the skeleton list: fields are separated by tabs. Returns the number of fields found. */
static int
split_tabs(char *line, char **fields, int max)
{
	int n = 0;

	while (n < max) {
		fields[n++] = line;
		line = strchr(line, '\t');
		if (line == NULL) {
			break;
		}
		*line++ = 0;
	}
	return n;
}

static long
parse_number(const char *text, int radix)
{
	return (long)init_parse_u64_clamped(text, radix, 0x7fffffffULL, NULL);
}

/*
 * /private/var is an empty directory of the read-only root: give it a
 * memory-backed filesystem and the directories a system expects there.
 * (/tmp is a symlink to /private/var/tmp, as on iOS.)
 */
static int
copy_file(const char *from, const char *to, int mode, int uid, int gid)
{
	static char buf[4096];
	int in = open(from, O_RDONLY, 0), out, ok = 0;
	ssize_t n;

	if (in < 0) {
		return 0;
	}
	out = open(to, O_WRONLY | O_CREAT | O_TRUNC, mode);
	if (out >= 0) {
		ok = 1;
		while ((n = read(in, buf, sizeof(buf))) > 0) {
			if (!write_all(out, buf, (size_t)n)) {
				ok = 0;
				break;
			}
		}
		close(out);
		ok = ok && n == 0 && chmod(to, mode) == 0 && chown(to, uid, gid) == 0;
	}
	close(in);
	return ok;
}

/*
 * The state of earlier boots (build.sh VAR_PACK=: /etc/var.pack, built by ~/hakios-gpu2/tools/varpack.py from what
 * /redwood/bin/stateexport sent out of those boots): /private/var is memory and starts empty every boot, so iOS did
 * every first-boot job again each time -- PosterBoard rendered a gallery picture of every wallpaper there is, 1.4 to
 * 16.7 s each, with the shaders of each compiled again, on all eight cores (dada g2k34). A real phone does that once.
 * The pack is a "M2VCACH1" stream (CacheExport.h) whose directory is /private/var: per file its path below that, mode,
 * owner and group, size and contents. A directory the files need is made with the file's owner, mode 755. A path that
 * leaves /private/var, or a pack that ends early, stops the unpacking there; what was written stays.
 */
static int
var_pack_read(int fd, void *to, size_t n)
{
	char *p = to;

	while (n > 0) {
		ssize_t got = read(fd, p, n);

		if (got <= 0) {
			return 0;
		}
		p += got;
		n -= (size_t)got;
	}
	return 1;
}

static void
var_pack(void)
{
	static char buf[16384], path[1024], full[1100];
	unsigned int root_length, count, i, files = 0;
	unsigned long long bytes = 0;
	int fd = open(in_image("/etc/var.pack"), O_RDONLY, 0);

	if (fd < 0) {
		return;
	}
	if (!var_pack_read(fd, buf, 8) || memcmp(buf, "M2VCACH1", 8) != 0 || !var_pack_read(fd, &root_length, 4) ||
	    root_length != 12 || !var_pack_read(fd, buf, 12) || memcmp(buf, "/private/var", 12) != 0 ||
	    !var_pack_read(fd, &count, 4)) {
		printf("  var.pack: not a pack of /private/var\n");
		close(fd);
		return;
	}
	for (i = 0; i < count; i++) {
		unsigned int head[4];
		unsigned long long size, left;
		int out, ok;

		if (!var_pack_read(fd, head, 16) || !var_pack_read(fd, &size, 8) || head[0] == 0 || head[0] >= sizeof(path) ||
		    !var_pack_read(fd, path, head[0])) {
			break;
		}
		path[head[0]] = 0;
		if (!init_validate_var_pack_relpath(path, (size_t)head[0])) {
			break;
		}
		if (!init_path_join(full, sizeof(full), "/private/var/", path, "")) {
			break;
		}
		for (char *slash = full + 13; (slash = strchr(slash, '/')) != NULL; slash++) {
			*slash = 0;
			if (mkdir(full, 0755) == 0) {
				chown(full, (int)head[2], (int)head[3]);
			}
			*slash = '/';
		}
		out = open(full, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		ok = out >= 0;
		for (left = size; left > 0;) {
			size_t want = left < sizeof(buf) ? (size_t)left : sizeof(buf);

			if (!var_pack_read(fd, buf, want)) {
				ok = -1;
				break;
			}
			if (out >= 0 && ok > 0 && !write_all(out, buf, want)) {
				ok = 0;
			}
			left -= want;
		}
		if (out >= 0) {
			close(out);
			chmod(full, (int)(head[1] & 07777));
			chown(full, (int)head[2], (int)head[3]);
		}
		if (ok < 0) {
			break;
		}
		if (ok > 0) {
			files++;
			bytes += size;
		}
	}
	close(fd);
	printf("  var.pack: %u of %u files, %llu KB\n", files, count, bytes / 1024);
}

/*
 * Everything under a directory to one owner: the user's corner of the prefix belongs to mobile, and
 * what an application of the prefix makes there later (caches, databases) must belong to it too.
 */
static int
own_tree(const char *path, int uid)
{
	char buf[4096], child[512];
	struct stat st;
	off_t position = 0;
	ssize_t n;
	int ok, fd;

	/*
	 * A link is left alone: there is no lchown here, and the only links in a grafted tree point
	 * into the image, which is read only (the user's corner is copied for real, GRAFT_COPY).
	 */
	if (lstat(path, &st) != 0 || (st.st_mode & S_IFMT) == S_IFLNK) {
		return 1;
	}
	ok = chown(path, uid, uid) == 0;
	if ((st.st_mode & S_IFMT) != S_IFDIR) {
		return ok;
	}
	if ((fd = open(path, O_RDONLY | O_DIRECTORY, 0)) < 0) {
		return ok;
	}
	while ((n = getdirentries(fd, buf, sizeof(buf), &position)) > 0) {
		for (ssize_t at = 0; at < n;) {
			struct dirent *de = (struct dirent *)(void *)(buf + at);
			const char *name = de->d_name;

			if (de->d_reclen == 0 || at + de->d_reclen > n) {
				break;
			}
			at += de->d_reclen;
			if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
				continue;
			}
			if (!init_path_join(child, sizeof(child), path, "/", name)) {
				continue;
			}
			ok = own_tree(child, uid) && ok;
		}
	}
	close(fd);
	return ok;
}

/*
 * The rootless prefix of a package manager, /var/jb: the Procursus bootstrap with Sileo in it
 * (tools/mk-jb.sh) rides in the system image as /jb (or in the boot volume, /private/preboot/jb,
 * with the root on the flash), an APFS image that cannot be written to, while dpkg and apt must be
 * able to write anywhere in their own prefix.
 *
 * Copying all 124 MB of it into the memory filesystem is more than this machine has to spare (the
 * system image is already 2.8 GB of its 4.3 GB), so the prefix is grafted instead: every directory
 * is made for real, and every file and link in it becomes a symbolic link to its twin in /jb. The
 * directories are then writable -- a package that puts a file in /var/jb/usr/bin puts it in memory,
 * next to the links -- while the 114 MB of programs and libraries stay where they are, read only
 * and shared. What dpkg and apt write over rather than beside (their databases and settings) is
 * copied for real: GRAFT_COPY below.
 */
static int
copy_tree(const char *from, const char *to, int *files)
{
	char buf[4096], f[512], t[512], target[512];
	struct stat st;
	off_t position = 0;
	ssize_t n;
	int ok = 1, fd, mode;

	/* The mode of this directory, kept aside: st is used for its entries below. */
	if (lstat(from, &st) != 0) {
		return 0;
	}
	mode = st.st_mode & 07777;
	if (mkdir(to, mode) != 0 || chown(to, 0, 0) != 0) {
		return 0;
	}
	if ((fd = open(from, O_RDONLY | O_DIRECTORY, 0)) < 0) {
		return 0;
	}
	while (ok && (n = getdirentries(fd, buf, sizeof(buf), &position)) > 0) {
		for (ssize_t at = 0; ok && at < n;) {
			struct dirent *de = (struct dirent *)(void *)(buf + at);
			const char *name = de->d_name;

			if (de->d_reclen == 0 || at + de->d_reclen > n) {
				break;
			}
			at += de->d_reclen;
			if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
				continue;
			}
			if (!init_path_join(f, sizeof(f), from, "/", name) ||
			    !init_path_join(t, sizeof(t), to, "/", name)) {
				printf("  %s/%s: the path is too long\n", from, name);
				ok = 0;
				break;
			}
			if (lstat(f, &st) != 0) {
				ok = 0;
			} else if ((st.st_mode & S_IFMT) == S_IFDIR) {
				ok = copy_tree(f, t, files);
			} else if ((st.st_mode & S_IFMT) == S_IFLNK) {
				ssize_t length = readlink(f, target, sizeof(target) - 1);

				target[length > 0 ? length : 0] = 0;
				ok = length > 0 && symlink(target, t) == 0;
				(*files)++;
			} else {
				ok = copy_file(f, t, st.st_mode & 07777, 0, 0);
				(*files)++;
			}
			if (!ok) {
				printf("  %s: %s\n", f, strerror(errno));
			}
		}
	}
	close(fd);
	return ok && chmod(to, mode) == 0;
}

/* The parts of the prefix that are written over, not just added to, and so are copied for real. */
static const char *const graft_copy[] = { "Library", "etc", "var", "tmp" };

static int
graft_tree(const char *from, const char *to, int top, int *made, int *linked)
{
	char buf[4096], f[512], t[512];
	struct stat st;
	off_t position = 0;
	ssize_t n;
	int ok = 1, fd, mode;

	/* The mode of this directory, kept aside: st is used for its entries below. */
	if (lstat(from, &st) != 0) {
		return 0;
	}
	mode = st.st_mode & 07777;
	if (mkdir(to, mode) != 0 || chown(to, 0, 0) != 0) {
		return 0;
	}
	(*made)++;
	if ((fd = open(from, O_RDONLY | O_DIRECTORY, 0)) < 0) {
		return 0;
	}
	while (ok && (n = getdirentries(fd, buf, sizeof(buf), &position)) > 0) {
		for (ssize_t at = 0; ok && at < n;) {
			struct dirent *de = (struct dirent *)(void *)(buf + at);
			const char *name = de->d_name;
			int copy_it = 0;

			if (de->d_reclen == 0 || at + de->d_reclen > n) {
				break;
			}
			at += de->d_reclen;
			if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
				continue;
			}
			if (!init_path_join(f, sizeof(f), from, "/", name) ||
			    !init_path_join(t, sizeof(t), to, "/", name)) {
				printf("  %s/%s: the path is too long\n", from, name);
				ok = 0;
				break;
			}
			for (unsigned i = 0; top && i < sizeof(graft_copy) / sizeof(graft_copy[0]); i++) {
				copy_it = copy_it || strcmp(name, graft_copy[i]) == 0;
			}
			if (lstat(f, &st) != 0) {
				ok = 0;
			} else if (copy_it) {
				ok = copy_tree(f, t, linked);
			} else if ((st.st_mode & S_IFMT) == S_IFDIR) {
				ok = graft_tree(f, t, 0, made, linked);
			} else {
				ok = symlink(f, t) == 0;
				(*linked)++;
			}
			if (!ok) {
				printf("  %s: %s\n", f, strerror(errno));
			}
		}
	}
	close(fd);
	return ok && chmod(to, mode) == 0;
}

/*
 * A configuration file read whole into a fixed buffer, and loudly when it does not fit.
 *
 * Three places here read a file of ours this way, and all three used to do it with one
 * read() and no check at all, so a file longer than its buffer simply lost its tail. What
 * that looks like is different every time and never looks like a short read: half a program
 * name handed to kern.exec_inject, which then matches nothing and the insertion quietly does
 * not happen; directories of /private/var that are merely absent, which is what cost the
 * package manager's work a long hunt for a missing /var/mobile/tmp; job lines that do not
 * run, which reads as a test that found nothing.
 *
 * The loop matters as much as the size: read() is allowed to return less than it was asked
 * for without being at the end of the file, so a single read() is not enough even when the
 * file does fit. The buffers are still fixed -- this is an init with no allocator worth the
 * name -- but a file that does not fit now says so instead of going quiet.
 *
 * The length, or -1 if there is no such file.
 */
static ssize_t
read_whole(const char *path, char *buf, size_t size)
{
	int fd;
	size_t got = 0;
	ssize_t n = 0;
	char over;

	if (path == NULL || buf == NULL || size == 0) {
		return -1;
	}
	buf[0] = 0;
	fd = open(path, O_RDONLY, 0);
	if (fd < 0) {
		return -1;
	}
	while (got < size - 1) {
		n = read(fd, buf + got, size - 1 - got);
		if (n > 0) {
			got += (size_t)n;
			continue;
		}
		if (n < 0 && errno == 4 /* EINTR */) {
			continue;
		}
		break;
	}
	if (n < 0) {
		printf("init: read %s failed: %s\n", path, strerror(errno));
		close(fd);
		buf[got] = 0;
		return -1;
	}
	/* one byte left to read means the buffer ended, not the file */
	if (got == size - 1 && read(fd, &over, 1) > 0) {
		printf("init: %s does not fit in %zu bytes: the rest of it is not used\n", path, size - 1);
	}
	close(fd);
	buf[got] = 0;
	return (ssize_t)got;
}

static void
mini_sync(void)
{
	(void)mini_syscall(MINI_SYS_SYNC, 0, 0, 0, 0, 0, 0);
}

static int
run_tool(char *const argv[])
{
	static char *const tool_envp[] = {
		"PATH=/System/Library/Filesystems/hfs.fs:/var/jb/usr/sbin:/var/jb/usr/bin:/sbin:/bin:/usr/sbin:/usr/bin",
		"HOME=/var/root",
		NULL,
	};
	int status = 0;
	pid_t pid = fork();

	if (pid == 0) {
		execve(argv[0], argv, tool_envp);
		printf("  %s: execve failed: %s\n", argv[0], strerror(errno));
		_exit(127);
	}
	if (pid < 0 || wait4(pid, &status, 0, NULL) != pid) {
		printf("  %s: wait4 failed: %s\n", argv[0], strerror(errno));
		return -1;
	}
	if (!WIFEXITED(status)) {
		printf("  %s: killed by signal %d\n", argv[0], WTERMSIG(status));
		return -1;
	}
	return WEXITSTATUS(status);
}

static void
clean_dir_contents_counted(const char *dir, int *removed_out, int *err_out)
{
	char dbuf[4096];
	off_t pos = 0;
	int dfd = open(dir, O_RDONLY | O_DIRECTORY, 0);
	ssize_t n;

	if (dfd < 0) {
		if (errno != 2 /* ENOENT */ && err_out != NULL) {
			(*err_out)++;
		}
		return;
	}
	while ((n = getdirentries(dfd, dbuf, sizeof(dbuf), &pos)) > 0) {
		ssize_t off = 0;
		while (off < n) {
			struct dirent *de = (struct dirent *)(void *)(dbuf + off);
			char child[512];
			int rerrs;

			if (de->d_reclen == 0 || off + de->d_reclen > n) {
				break;
			}
			off += de->d_reclen;
			if (de->d_name[0] == '.' &&
			    (de->d_name[1] == '\0' || (de->d_name[1] == '.' && de->d_name[2] == '\0'))) {
				continue;
			}
			if (!init_path_join(child, sizeof(child), dir, "/", de->d_name)) {
				if (err_out != NULL) {
					(*err_out)++;
				}
				continue;
			}
			rerrs = rw_rm_rf_counted(child, 0, removed_out);
			if (rerrs > 0 && err_out != NULL) {
				*err_out += rerrs;
			}
		}
	}
	close(dfd);
}

static void
clean_dir_contents(const char *dir)
{
	clean_dir_contents_counted(dir, NULL, NULL);
}

static int
probe_ufs_var_hfs_header_ex(int require_journal, uint32_t *total_blocks_out)
{
	static uint8_t blk0[HFSX_BLOCK_SIZE];
	int fd, valid;
	ssize_t n;

	if (total_blocks_out != NULL) {
		*total_blocks_out = 0;
	}
	memset(blk0, 0, sizeof(blk0));
	fd = open("/dev/rufs_var", O_RDONLY, 0);
	if (fd < 0) {
		printf("  var_fs=hfs: open(/dev/rufs_var): %s\n", strerror(errno));
		return -1;
	}
	n = pread(fd, blk0, sizeof(blk0), 0);
	close(fd);
	if (n != (ssize_t)sizeof(blk0)) {
		printf("  var_fs=hfs: pread(/dev/rufs_var, 4096): %ld (%s)\n", (long)n, strerror(errno));
		return -1;
	}
	valid = hfs_header_is_valid(blk0, sizeof(blk0), require_journal);
	if (valid == 1 && total_blocks_out != NULL) {
		*total_blocks_out = hfs_be32(blk0 + HFSX_VH_OFFSET + 44);
	}
	return valid;
}

static int
query_ufs_var_bytes(uint64_t *bytes_out)
{
	int fd;
	uint32_t bsize = 0;
	uint64_t bcount = 0;

	if (bytes_out != NULL) {
		*bytes_out = 0;
	}
	fd = open("/dev/rufs_var", O_RDONLY, 0);
	if (fd < 0) {
		return -1;
	}
	if (mini_syscall(MINI_SYS_IOCTL, fd, (long)MINI_DKIOCGETBLOCKSIZE, (long)&bsize, 0, 0, 0) != 0 ||
	    mini_syscall(MINI_SYS_IOCTL, fd, (long)MINI_DKIOCGETBLOCKCOUNT, (long)&bcount, 0, 0, 0) != 0 ||
	    bsize == 0 || bcount == 0) {
		close(fd);
		return -1;
	}
	close(fd);
	if (bytes_out != NULL) {
		*bytes_out = (uint64_t)bsize * bcount;
	}
	return 0;
}

static void
maybe_extend_ufs_var_hfs(uint32_t vol_blocks, uint64_t dev_bytes)
{
	uint64_t vol_bytes = (uint64_t)vol_blocks * (uint64_t)HFSX_BLOCK_SIZE;
	long rc;

	if (vol_blocks == 0 || dev_bytes <= vol_bytes || (dev_bytes & 4095ULL) != 0ULL) {
		return;
	}
	if (dev_bytes - vol_bytes < (16ULL << 20)) {
		return;
	}
	printf("  var_fs=hfs: growing HFSX volume %llu MiB -> %llu MiB via HFSIOC_RESIZE_VOLUME\n",
	    (unsigned long long)(vol_bytes >> 20), (unsigned long long)(dev_bytes >> 20));
	rc = mini_syscall(MINI_SYS_FSCTL, (long)"/private/var", (long)MINI_HFSIOC_RESIZE_VOL,
	    (long)&dev_bytes, 0, 0, 0);
	if (rc == 0) {
		mini_sync();
		printf("  var_fs=hfs: HFSIOC_RESIZE_VOLUME succeeded (%llu MiB)\n",
		    (unsigned long long)(dev_bytes >> 20));
	} else {
		printf("  var_fs=hfs: HFSIOC_RESIZE_VOLUME(%llu MiB) failed rc=%ld errno=%d (continuing at %llu MiB)\n",
		    (unsigned long long)(dev_bytes >> 20), rc, errno, (unsigned long long)(vol_bytes >> 20));
	}
}

static int
mount_ufs_var_hfs(void)
{
	struct user_hfs_mount_args args;

	memset(&args, 0, sizeof(args));
	args.fspec = "/dev/ufs_var";
	args.hfs_uid = 0;
	args.hfs_gid = 0;
	args.hfs_mask = 0755;
	args.flags = 0;
	if (mount("hfs", "/private/var", MNT_NOATIME, &args) == 0) {
		return 1;
	}
	printf("  var_fs=hfs: mount(/dev/ufs_var -> /private/var): %s\n", strerror(errno));
	return 0;
}

static int
var_fs_hfs_try_mount(int *freshly_formatted_out)
{
	static const char newfs_path[] = "/System/Library/Filesystems/hfs.fs/newfs_hfs";
	static const char fsck_path[] = "/System/Library/Filesystems/hfs.fs/fsck_hfs";
	const char *vfs = boot_arg("var_fs");
	uint32_t ready = 0, vol_blocks = 0;
	uint64_t dev_bytes = 0;
	size_t rlen = sizeof(ready);
	struct stat st;
	int valid, rc;

	*freshly_formatted_out = 0;
	if (vfs == NULL || strcmp(vfs, "hfs") != 0) {
		return 0;
	}
	printf("  var_fs=hfs: opt-in native HFSX+Journal /private/var requested\n");
	if (sysctlbyname("kern.redwood.ufs_var_ready", &ready, &rlen, NULL, 0) != 0 || ready == 0) {
		printf("  var_fs=hfs: kern.redwood.ufs_var_ready=%u -> fallback to ramfs\n", ready);
		return 0;
	}
	if (stat("/dev/ufs_var", &st) != 0 || stat("/dev/rufs_var", &st) != 0) {
		printf("  var_fs=hfs: /dev/[r]ufs_var missing -> fallback to ramfs\n");
		return 0;
	}

	(void)query_ufs_var_bytes(&dev_bytes);
	valid = probe_ufs_var_hfs_header_ex(1, &vol_blocks);
	if (valid < 0) {
		printf("  var_fs=hfs: probe I/O error -> fallback to ramfs\n");
		return 0;
	}
	if (valid == 0) {
		const char *jnl_arg = (dev_bytes >= (32ULL << 30)) ? "32M" : "8M";
		char *newfs_argv[] = {
			(char *)newfs_path,
			(char *)"-s",
			(char *)"-J",
			(char *)jnl_arg,
			(char *)"-b",
			(char *)"4096",
			(char *)"-v",
			(char *)"Data",
			(char *)"/dev/rufs_var",
			NULL,
		};

		if (stat(newfs_path, &st) != 0) {
			printf("  var_fs=hfs: %s missing -> fallback to ramfs\n", newfs_path);
			return 0;
		}
		printf("  var_fs=hfs: no valid HFSX+Journal volume on /dev/rufs_var -> formatting %llu MiB HFSX (-s -J %s -b 4096)\n",
		    (unsigned long long)(dev_bytes >> 20), jnl_arg);
		rc = run_tool(newfs_argv);
		if (rc != 0) {
			printf("  var_fs=hfs: newfs_hfs exited %d -> fallback to ramfs\n", rc);
			return 0;
		}
		if (probe_ufs_var_hfs_header_ex(1, &vol_blocks) != 1) {
			printf("  var_fs=hfs: post-format HFSX header check failed -> fallback to ramfs\n");
			return 0;
		}
		*freshly_formatted_out = 1;
		printf("  var_fs=hfs: newfs_hfs succeeded and verified ('HX' v5 4096B journaled)\n");
	} else {
		printf("  var_fs=hfs: existing HFSX+Journal volume verified on /dev/rufs_var (%u blocks, dev=%llu MiB)\n",
		    vol_blocks, (unsigned long long)(dev_bytes >> 20));
	}

	if (mount_ufs_var_hfs()) {
		if (!*freshly_formatted_out) {
			maybe_extend_ufs_var_hfs(vol_blocks, dev_bytes);
		}
		return 1;
	}
	if (!*freshly_formatted_out && stat(fsck_path, &st) == 0) {
		char *fsck_argv[] = {
			(char *)fsck_path,
			(char *)"-fy",
			(char *)"/dev/rufs_var",
			NULL,
		};

		printf("  var_fs=hfs: mount failed on existing volume -> running fsck_hfs -fy once\n");
		rc = run_tool(fsck_argv);
		printf("  var_fs=hfs: fsck_hfs exited %d\n", rc);
		if (mount_ufs_var_hfs()) {
			maybe_extend_ufs_var_hfs(vol_blocks, dev_bytes);
			return 1;
		}
	}
	printf("  var_fs=hfs: mount failed -> falling back cleanly to ramfs + var_store\n");
	return 0;
}

/*
 * Standby replacement for /redwood/bin/var_store when /private/var is native HFSX+Journal.
 * Never opens the legacy var_store block/raw device and never arms the shutdown save
 * handshake sysctl, so the [6, 14 GiB) archive remains strictly untouched while orderly
 * shutdown still latches the panel dark and flushes HFS buffers in < 10 ms.
 */
static int
var_store_hfs_standby(void)
{
	uint32_t mask = (1u << (MINI_SIGTERM - 1)) | (1u << (MINI_SIGINT - 1));
	struct mini_kevent chg[2];
	int kq;

	printf("var_store[hfs-standby]: /private/var is native HFSX on /dev/ufs_var; [6, 14 GiB) archive untouched\n");
	if (mini_syscall(MINI_SYS_SIGPROCMASK, MINI_SIG_BLOCK, (long)&mask, 0, 0, 0, 0) < 0) {
		return 0;
	}
	kq = (int)mini_syscall(MINI_SYS_KQUEUE, 0, 0, 0, 0, 0, 0);
	if (kq < 0) {
		return 0;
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
		return 0;
	}
	for (;;) {
		struct mini_kevent ev;
		long n = mini_syscall(MINI_SYS_KEVENT, kq, 0, 0, (long)&ev, 1, 0);

		if (n > 0 && ev.filter == MINI_EVFILT_SIGNAL) {
			if (ev.ident == MINI_SIGTERM) {
				int one = 1, zero = 0;

				if (sysctlbyname("hw.nx789j_shutdown_blank", NULL, NULL, &one, sizeof(one)) != 0) {
					(void)sysctlbyname("hw.nx789j_panel_power", NULL, NULL, &zero, sizeof(zero));
				}
			}
			mini_sync();
			printf("var_store[hfs-standby]: signal %llu -> sync complete, exiting\n",
			    (unsigned long long)ev.ident);
			close(kq);
			return 0;
		}
		if (n < 0 && errno != 4 /* EINTR */) {
			break;
		}
	}
	close(kq);
	return 0;
}

static void
mount_writable(void)
{
	static char skeleton[16384];
	static const char hfs_migrated_marker[] = "/private/var/.redwood_hfs_migrated";
	static const char *const markers[] = { "/private/var/db/diagnostics/.migrated",
		                               "/private/var/db/diagnostics/timesync/.migrated", "/private/var/db/uuidtext/.migrated" };
	static const char *const hfs_transient_dirs[] = {
		"/private/var/run",
		"/private/var/tmp",
		"/private/var/mobile/tmp",
		"/private/var/jb/var/run",
		"/private/var/jb/tmp",
	};
	int ok, fd, made = 0, files = 0;
	int hfs_fresh = 0, hfs_first_boot = 0;
	const char *jb;
	struct stat st;
	struct timeval t_phase = { 0, 0 };

	printf("\n-- writable filesystem --\n");
	(void)gettimeofday(&t_phase, NULL);
	var_hfs_active = var_fs_hfs_try_mount(&hfs_fresh);
	if (var_hfs_active) {
		ok = 1;
		check(1, "mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)");
		hfs_first_boot = hfs_fresh || (stat(hfs_migrated_marker, &st) != 0);
	} else {
		ok = mount("ramfs", "/private/var", 0, NULL) == 0;
		if (!ok) {
			printf("  mount: %s\n", strerror(errno));
		}
		check(ok, "mount a memory filesystem on /private/var");
	}
	boot_metrics.mount_ms = elapsed_ms_since(&t_phase);

	if (var_hfs_active && !hfs_first_boot) {
		ssize_t skel_len;

		printf("  var_fs=hfs: persistent volume already migrated; cleaning transient dirs and verifying base dirs\n");
		(void)gettimeofday(&t_phase, NULL);
		for (unsigned i = 0; i < sizeof(hfs_transient_dirs) / sizeof(hfs_transient_dirs[0]); i++) {
			clean_dir_contents_counted(hfs_transient_dirs[i], &boot_metrics.clean_rm, &boot_metrics.clean_err);
		}
		boot_metrics.clean_ms = elapsed_ms_since(&t_phase);

		/* Ensure required base skeleton directories exist without clobbering user data */
		(void)gettimeofday(&t_phase, NULL);
		skel_len = read_whole(in_image("/etc/var.skel"), skeleton, sizeof(skeleton));
		if (skel_len < 0) {
			printf("  var.skel: missing or unreadable: %s\n", strerror(errno));
			boot_metrics.skel_err++;
			ok = 0;
		}
		for (char *line = skeleton; ok && *line;) {
			char *end = strchr(line, '\n'), *f[6];
			int count;

			if (end) {
				*end = 0;
			}
			count = split_tabs(line, f, 6);
			if (count == 5 && f[0][0] == 'd') {
				int mode = (int)parse_number(f[1], 8);

				if (mkdir(f[4], mode) == 0) {
					(void)chmod(f[4], mode);
					(void)chown(f[4], (int)parse_number(f[2], 10), (int)parse_number(f[3], 10));
					made++;
				} else if (errno == EEXIST) {
					made++;
				} else {
					printf("  var.skel persistent %s: %s\n", f[4], strerror(errno));
					boot_metrics.skel_err++;
				}
			} else if (count == 3 && f[0][0] == 'l') {
				if (lstat(f[2], &st) != 0) {
					if (symlink(f[1], f[2]) != 0 && errno != EEXIST) {
						printf("  var.skel symlink %s: %s\n", f[2], strerror(errno));
						boot_metrics.skel_err++;
					}
				}
			}
			if (!end) {
				break;
			}
			line = end + 1;
		}
		for (unsigned i = 0; ok && i < sizeof(markers) / sizeof(markers[0]); i++) {
			if (stat(markers[i], &st) != 0) {
				fd = open(markers[i], O_WRONLY | O_CREAT, 0644);
				if (fd >= 0) {
					(void)chown(markers[i], 272, 272);
					close(fd);
				} else {
					printf("  var.skel marker %s: %s\n", markers[i], strerror(errno));
					boot_metrics.skel_err++;
				}
			}
		}
		boot_metrics.skel_ms = elapsed_ms_since(&t_phase);
		check(ok && made > 50 && boot_metrics.skel_err == 0, "verify persistent data volume skeleton");
	} else {
		ssize_t skel_len;

		(void)gettimeofday(&t_phase, NULL);
		/* the directories of the data volume, as listed in the template that ships with iOS (ios165/mkvarskel.py) */
		skel_len = read_whole(in_image("/etc/var.skel"), skeleton, sizeof(skeleton));
		if (skel_len < 0) {
			printf("  var.skel: missing or unreadable: %s\n", strerror(errno));
			boot_metrics.skel_err++;
			ok = 0;
		}
		for (char *line = skeleton; ok && *line;) {
			char *end = strchr(line, '\n'), *f[6];
			int count;

			if (end) {
				*end = 0;
			}
			count = split_tabs(line, f, 6);
			if (count == 5 && f[0][0] == 'd') {
				int mode = (int)parse_number(f[1], 8);

				/* (one that is there already is not a failure: a template with a directory twice once
				 * stopped every line after it, and none of the files of ours were made) */
				ok = (mkdir(f[4], mode) == 0 || errno == EEXIST) && chmod(f[4], mode) == 0 &&
				    chown(f[4], (int)parse_number(f[2], 10), (int)parse_number(f[3], 10)) == 0;
				if (!ok) {
					printf("  %s: %s\n", f[4], strerror(errno));
					boot_metrics.skel_err++;
				}
				made++;
			} else if (count == 3 && f[0][0] == 'l') {
				(void)symlink(f[1], f[2]);
			} else if (count == 6 && f[0][0] == 'f') {
				/* a file of ours to start with (build.sh: the var/ directory): mode, owner, group, path, source in the image */
				if (!copy_file(in_image(f[5]), f[4], (int)parse_number(f[1], 8), (int)parse_number(f[2], 10),
				    (int)parse_number(f[3], 10))) {
					printf("  %s: %s\n", f[4], strerror(errno));
					boot_metrics.skel_err++;
				}
				files++;
			}
			if (!end) {
				break;
			}
			line = end + 1;
		}
		/*
		 * logd takes a log directory without this marker for one left by an
		 * older system, to be converted by logd_helper; these are brand new.
		 */
		for (unsigned i = 0; ok && i < sizeof(markers) / sizeof(markers[0]); i++) {
			fd = open(markers[i], O_WRONLY | O_CREAT, 0644);
			ok = fd >= 0 && chown(markers[i], 272, 272) == 0;
			if (!ok) {
				printf("  marker %s: %s\n", markers[i], strerror(errno));
				boot_metrics.skel_err++;
			}
			if (fd >= 0) {
				close(fd);
			}
		}
		printf("  %d directories, %d files\n", made, files);
		check(ok && made > 50, "create the directories of the data volume");
		if (ok) {
			var_pack();
		}
		boot_metrics.skel_ms = elapsed_ms_since(&t_phase);
	}

	/*
	 * Ensure CommCenterMobileHelper BundleSymlink target directories exist with mobile:mobile
	 * (501:501) ownership on both fresh and persistent HFS /private/var boots; BundleSymlink
	 * invokes remove()+symlink() without mkdir(). Avoid redundant chmod/chown metadata journal
	 * writes when directories already exist with expected mode and ownership.
	 */
	{
		static const char *const cb_dirs[] = {
			"/private/var/mobile/Library/Carrier Bundles",
			"/private/var/mobile/Library/Carrier Bundles/BundleLinks",
			"/private/var/mobile/Library/Carrier Bundles/Library",
			"/private/var/mobile/Library/Carrier Bundles/Library/Preferences",
			"/private/var/mobile/Library/Carrier Bundles/Overlay",
			"/private/var/mobile/Library/CountryBundles",
			"/private/var/mobile/Library/CountryBundles/BundleLinks",
		};
		for (unsigned i = 0; i < sizeof(cb_dirs) / sizeof(cb_dirs[0]); i++) {
			if (mkdir(cb_dirs[i], 0755) == 0) {
				if (chmod(cb_dirs[i], 0755) != 0 || chown(cb_dirs[i], 501, 501) != 0) {
					printf("  init: carrier bundle dir setup %s: %s\n", cb_dirs[i], strerror(errno));
					boot_metrics.cb_err++;
				}
			} else if (errno == EEXIST) {
				if (stat(cb_dirs[i], &st) != 0 || (st.st_mode & S_IFMT) != S_IFDIR) {
					printf("  init: carrier bundle path %s is not a directory\n", cb_dirs[i]);
					boot_metrics.cb_err++;
				} else {
					if ((st.st_mode & 07777) != 0755 && chmod(cb_dirs[i], 0755) != 0) {
						boot_metrics.cb_err++;
					}
					if ((st.st_uid != 501 || st.st_gid != 501) && chown(cb_dirs[i], 501, 501) != 0) {
						boot_metrics.cb_err++;
					}
				}
			} else {
				printf("  init: carrier bundle dir %s: %s\n", cb_dirs[i], strerror(errno));
				boot_metrics.cb_err++;
			}
		}
	}

	/*
	 * dark=1: the system in dark appearance (UIKit's UserInterfaceStyleMode 2), written before
	 * cfprefsd starts -- the lock screen's wallpaper has a light and a dark rendering
	 */
	{
		const char *d = boot_arg("dark");

		if (d && *d == '1') {
			static const char path[] =
			    "/private/var/mobile/Library/Preferences/com.apple.uikitservices.userInterfaceStyleMode.plist";
			static const char plist[] =
			    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
			    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
			    "<plist version=\"1.0\">\n<dict>\n\t<key>UserInterfaceStyleMode</key>\n\t<integer>2</integer>\n</dict>\n</plist>\n";
			int pfd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
			int good = pfd >= 0 && write_all(pfd, plist, sizeof(plist) - 1) && chown(path, 501, 501) == 0;

			if (pfd >= 0) {
				close(pfd);
			}
			printf("  dark appearance: %s\n", good ? "set" : strerror(errno));
		}
	}

	/*
	 * btnolpcore=1: bluetoothd (which takes our Qualcomm chip for an Apple one, BT_CHIP=ACI BT) scans through the
	 * plain HCI LE scan, not Apple's low-power-core one (vendor command 0xfdd7: "Could not start LE scan
	 * (leScanParamsLPCoreCb): STATUS 712", run w91w1): its debug preferences, before cfprefsd starts
	 */
	{
		const char *d = boot_arg("btnolpcore");

		if (d && *d == '1') {
			static const char path[] = "/private/var/mobile/Library/Preferences/com.apple.MobileBluetooth.debug.plist";
			static const char plist[] =
			    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
			    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
			    "<plist version=\"1.0\">\n<dict>\n"
			    "\t<key>DisableLowPowerCoreScan</key>\n\t<true/>\n"
			    "\t<key>LowPowerCoreScan</key>\n\t<false/>\n"
			    "\t<key>EnableScanCore</key>\n\t<false/>\n"
			    "</dict>\n</plist>\n";
			int pfd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
			int good = pfd >= 0 && write_all(pfd, plist, sizeof(plist) - 1) && chown(path, 501, 501) == 0;

			if (pfd >= 0) {
				close(pfd);
			}
			printf("  bluetoothd's low-power-core scan off: %s\n", good ? "set" : strerror(errno));
		}
	}

	/*
	 * the wall clock: the phone has no RTC driver here, so the date stays at 1 Jan 1970 and the lock
	 * screen's wallpaper (Mercury, which follows the time of day) and every calendar are wrong; the
	 * host passes its time as epoch=SECONDS (tools/dada-run.sh), a little before the kernel starts
	 */
	{
		const char *e = boot_arg("epoch");
		struct timeval tv = { 0, 0 };
		int epoch_ok = 0;
		uint64_t parsed = init_parse_u64_clamped(e, 10, 4102444800ULL, &epoch_ok);

		if (epoch_ok && parsed > 1600000000ULL) {
			tv.tv_sec = (long)parsed;
			printf("  wall clock set to %ld: %s\n", (long)tv.tv_sec, settimeofday(&tv, NULL) == 0 ? "ok" : strerror(errno));
		}
	}

	/*
	 * and the package manager's prefix, when the image was built with one (tools/mk-jb.sh): /jb of
	 * the system image in RAM, or, with the iOS volume on the flash as the root, /private/preboot/jb
	 * -- the boot volume, where a rootless jailbreak on an iPhone keeps its Procursus too
	 * (/var/jb leads into /private/preboot there)
	 */
	jb = stat("/jb", &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR ? "/jb" :
	    stat("/private/preboot/jb", &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR ? "/private/preboot/jb" : NULL;
	if (ok && jb != NULL) {
		if (var_hfs_active && stat("/private/var/jb", &st) == 0) {
			int users = 0;

			if (stat("/private/var/jb/etc/pwd.db", &st) != 0 &&
			    stat("/private/var/jb/usr/sbin/pwd_mkdb", &st) == 0) {
				char *pargv[] = {
					(char *)"/var/jb/usr/sbin/pwd_mkdb",
					(char *)"-p",
					(char *)"/var/jb/etc/master.passwd",
					NULL,
				};
				if (run_tool(pargv) == 0) {
					users = 1;
				}
			} else if (stat("/private/var/jb/etc/pwd.db", &st) == 0) {
				users = 1;
			}
			printf("  /var/jb persistent on HFSX%s\n", users ? " (pwd.db ready)" : "");
			check(1, "preserve persistent /var/jb prefix on HFSX");
		} else {
			const char *to = "/private/var/jb";
			int dirs = 0, entries = 0, grafted, users = 0;

			/*
			 * With the root on the flash, the prefix's writable copy goes into a memory filesystem of its own
			 * on the boot volume's jb-rw, as procursus, and /var/jb is a link to it: where /var/jb leads on
			 * an iPhone with a rootless jailbreak, into /private/preboot. LaunchServices registers an
			 * application from there, and from /private/var not at all -- everything a package put in
			 * /var/jb/Applications was "Unable to register", with nothing on the files even looked at.
			 */
			if (strcmp(jb, "/private/preboot/jb") == 0 && stat("/private/preboot/jb-rw", &st) == 0) {
				if (mount("ramfs", "/private/preboot/jb-rw", 0, NULL) == 0 &&
				    symlink("/private/preboot/jb-rw/procursus", "/private/var/jb") == 0) {
					to = "/private/preboot/jb-rw/procursus";
				} else {
					printf("  the prefix on /private/preboot/jb-rw: %s\n", strerror(errno));
				}
			}
			grafted = graft_tree(jb, to, 1, &dirs, &entries);

			/*
			 * All of it belongs to root, as it does on a phone, but for the user's corner of it: an
			 * application of the prefix runs as mobile and keeps its data there (Sileo's database).
			 */
			static const char *const mobiles[] = { "/private/var/jb/var/mobile", "/private/var/jb/var/mobile/Library",
				                               "/private/var/jb/var/mobile/Library/Caches",
				                               "/private/var/jb/var/mobile/Library/Preferences",
				                               "/private/var/jb/var/mobile/Documents",
				                               /*
				                                * Sileo keeps the indexes of its repositories apart from
				                                * apt's own (it runs apt with -oDir::State::lists=
				                                * sileolists/), and it is mobile who writes them.
				                                */
				                               "/private/var/jb/var/lib/apt/sileolists",
				                               "/private/var/jb/var/lib/apt/sileolists/partial" };

			for (unsigned i = 0; i < sizeof(mobiles) / sizeof(mobiles[0]); i++) {
				mkdir(mobiles[i], 0755);
				grafted = chown(mobiles[i], 501, 501) == 0 && grafted;
			}
			grafted = own_tree("/private/var/jb/var/mobile", 501) && grafted;
			/*
			 * The prefix's own user database. Its programs do not ask iOS who a user is: they are
			 * built against libiosexec, which carries an ie_getpwnam of its own and reads
			 * /var/jb/etc/pwd.db -- a Berkeley database that pwd_mkdb makes from master.passwd and
			 * that the bootstrap does not ship, only the text it is made from.
			 */
			if (stat("/private/var/jb/usr/sbin/pwd_mkdb", &st) == 0) {
				char *pargv[] = {
					(char *)"/var/jb/usr/sbin/pwd_mkdb",
					(char *)"-p",
					(char *)"/var/jb/etc/master.passwd",
					NULL,
				};
				if (run_tool(pargv) == 0) {
					users = 1;
				}
			}
			printf("  /var/jb from %s, in %s: %d directories, %d files and links%s\n", jb, to, dirs, entries,
			    users ? ", users resolvable" : "");
			check(grafted, "graft the package manager's prefix onto the data volume");
		}
	}

	if (var_hfs_active) {
		if (hfs_first_boot) {
			const char *vs = boot_arg("var_store");

			if (vs != NULL && strcmp(vs, "1") == 0) {
				char vs_path[256];
				const char *cand = in_image("/bin/var_store");

				vs_path[0] = 0;
				if (stat(cand, &st) == 0) {
					size_t len = strlen(cand);
					if (len < sizeof(vs_path)) {
						memcpy(vs_path, cand, len + 1);
					}
				} else if (stat("/private/preboot/redwood/bin/var_store", &st) == 0) {
					static const char fb[] = "/private/preboot/redwood/bin/var_store";
					memcpy(vs_path, fb, sizeof(fb));
				}
				if (vs_path[0] != 0) {
					char *load_argv[] = {
						vs_path,
						(char *)"load",
						NULL,
					};
					int rc;

					printf("  var_fs=hfs: one-time lossless migration from [6, 14 GiB) var_store via %s (read-only)\n",
					    vs_path);
					rc = run_tool(load_argv);
					printf("  var_fs=hfs: var_store load exited %d\n", rc);
					if (rc != 0) {
						printf("  var_fs=hfs: WARNING: var_store load failed (rc=%d)\n", rc);
					}
				} else {
					printf("  var_fs=hfs: WARNING: var_store binary not found (%s); skipping migration\n",
					    cand);
				}
			}
			mini_sync();
			fd = open(hfs_migrated_marker, O_WRONLY | O_CREAT | O_TRUNC, 0644);
			if (fd >= 0) {
				static const char stamp[] = "hfsx-s2-t118\n";
				if (!write_all(fd, stamp, sizeof(stamp) - 1) || fsync(fd) != 0) {
					printf("  var_fs=hfs: WARNING: failed to persist %s: %s\n",
					    hfs_migrated_marker, strerror(errno));
				}
				close(fd);
			} else {
				printf("  var_fs=hfs: WARNING: open(%s) failed: %s\n",
				    hfs_migrated_marker, strerror(errno));
			}
			mini_sync();
		}
		/*
		 * On read-only /redwood (dsu_unixnu=1 APFS ramdisk), /redwood/bin/var_store itself
		 * detects native HFSX via statfs64("/private/var") == "hfs" and enters HFS standby
		 * mode (< 10 ms SIGTERM blank+sync, [6, 14 GiB) strictly read-only) with zero symlink
		 * mutation needed. Only redirect /redwood/bin/var_store -> /redwood/sbin/init when
		 * /redwood/bin is mounted writable (legacy ramfs hot-overlay).
		 */
		{
			struct mini_statfs64 rbin_sf;
			int rbin_ro = 0;

			memset(&rbin_sf, 0, sizeof(rbin_sf));
			if (mini_syscall(MINI_SYS_STATFS64, (long)"/redwood/bin", (long)&rbin_sf, 0, 0, 0, 0) == 0) {
				rbin_sf.f_fstypename[MINI_MFSTYPENAMELEN - 1] = 0;
				rbin_ro = (rbin_sf.f_flags & MNT_RDONLY) != 0;
			}
			if (rbin_ro) {
				printf("  var_fs=hfs: /redwood/bin is read-only (%s); native /redwood/bin/var_store HFS standby armed ([6, 14 GiB) untouched)\n",
				    rbin_sf.f_fstypename);
			} else {
				const char *self_init =
				    stat("/redwood/sbin/init", &st) == 0 ? "/redwood/sbin/init" :
				    stat("/private/preboot/redwood/sbin/init", &st) == 0 ? "/private/preboot/redwood/sbin/init" : NULL;

				if (stat("/redwood/bin", &st) == 0 && self_init != NULL) {
					(void)unlink("/redwood/bin/var_store");
					if (symlink(self_init, "/redwood/bin/var_store") == 0) {
						printf("  var_fs=hfs: armed HFS standby wrapper on /redwood/bin/var_store -> %s ([6, 14 GiB) untouched)\n",
						    self_init);
					} else {
						printf("  var_fs=hfs: native /redwood/bin/var_store HFS standby active (symlink skipped: %s)\n",
						    strerror(errno));
					}
				} else {
					printf("  var_fs=hfs: native /redwood/bin/var_store HFS standby active (self_init=%s)\n",
					    self_init ? self_init : "missing");
				}
			}
		}
	}
}

/*
 * What the last boot left in /private/var, back out of the phone's flash (var_store=1): the
 * memory filesystem is empty at every boot, so everything iOS writes -- the home screen's layout,
 * the applications' own data, the snapshots and the baked wallpaper -- would otherwise be new
 * again every time. userland/src/var_store.c keeps a copy in the partition darwin, past the iOS
 * volume and the cryptexes, and puts it back here, over the skeleton: a name the skeleton has and
 * the store has too comes out as the store has it. A store that is not there or does not check
 * out leaves what the skeleton made, and the boot goes on either way -- so a bad store cannot
 * keep the phone from starting.
 */
static void
restore_var(void)
{
	const char *wanted = boot_arg("var_store");
	char *argv[3];
	int status = 0;
	pid_t pid;

	if (var_hfs_active) {
		printf("\n-- the data volume is native HFSX+Journal (/dev/ufs_var): skipping ramfs var_store load --\n");
		return;
	}
	if (wanted == NULL || strcmp(wanted, "1") != 0) {
		return;
	}
	printf("\n-- the data volume of the last boot --\n");
	argv[0] = (char *)in_image("/bin/var_store");
	argv[1] = (char *)"load";
	argv[2] = NULL;
	pid = fork();
	if (pid == 0) {
		execve(argv[0], argv, environ);
		printf("  %s: %s\n", argv[0], strerror(errno));
		_exit(127);
	}
	if (pid < 0 || wait4(pid, &status, 0, NULL) != pid || !WIFEXITED(status)) {
		printf("  var_store did not run\n");
	}
}

/* PERSONA_INIT_LOGIC_START */
#define PERSONA_STUB_KB_MAX_BYTES 160

static int
persona_should_unlink_stub_kb(int persona_exists, int persona_is_reg, int64_t persona_size,
    int usersession_exists)
{
	if (persona_exists == 0 || persona_is_reg == 0 || usersession_exists != 0) {
		return 0;
	}
	/*
	 * Early pre-init empty stub persona.kb is 133 bytes without usersession.kb.
	 * Unlink only small stub files (<= 160 B) when usersession.kb does not exist so
	 * usermanagerd --init can regenerate a complete Personal Persona manifest cleanly,
	 * while never touching real persisted user keybags.
	 */
	return (persona_size > 0 && persona_size <= PERSONA_STUB_KB_MAX_BYTES) ? 1 : 0;
}

static int
persona_mkdir_p(const char *prefix, const char *rel)
{
	char path[256];
	struct stat st;
	size_t lp = prefix != NULL ? strlen(prefix) : 0;
	size_t lr = strlen(rel);

	if (lp + lr >= sizeof(path)) {
		printf("init: persona dir path overflow (%s)\n", rel);
		return -1;
	}
	if (lp > 0) {
		memcpy(path, prefix, lp);
	}
	memcpy(path + lp, rel, lr + 1);
	if (mkdir(path, 0755) == 0) {
		return 0;
	}
	if (errno == EEXIST) {
		if (stat(path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFDIR) {
			return 0;
		}
		printf("init: persona path %s exists but is not a directory\n", path);
		return -1;
	}
	printf("init: persona dir %s: %s\n", path, strerror(errno));
	return -1;
}

static int
ensure_persona_dirs_checked(const char *prefix, int *dir_errors_out)
{
	static const char *const dirs[] = {
		"/private/var/keybags",
		"/private/var/keybags/backup",
		"/private/var/PersonaVolumes",
		"/private/var/db",
		"/private/var/db/dslocal",
		"/private/var/db/dslocal/nodes",
		"/private/var/db/dslocal/nodes/Default",
		"/private/var/db/dslocal/nodes/Default/users",
		"/private/var/db/dslocal/nodes/Default/groups",
		"/private/var/db/dslocal/nodes/Default/config",
	};
	char p_kb[256];
	char u_kb[256];
	struct stat st_p;
	struct stat st_u;
	size_t lp = prefix != NULL ? strlen(prefix) : 0;
	const char *p_rel = "/private/var/keybags/persona.kb";
	const char *u_rel = "/private/var/keybags/usersession.kb";
	int p_ok;
	int u_ok;
	int unlinked = 0;
	int dir_errs = 0;

	if (lp > 0) {
		if (persona_mkdir_p(prefix, "/private") != 0) {
			dir_errs++;
		}
		if (persona_mkdir_p(prefix, "/private/var") != 0) {
			dir_errs++;
		}
	}
	for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
		if (persona_mkdir_p(prefix, dirs[i]) != 0) {
			dir_errs++;
		}
	}
	if (lp + strlen(p_rel) < sizeof(p_kb) && lp + strlen(u_rel) < sizeof(u_kb)) {
		if (lp > 0) {
			memcpy(p_kb, prefix, lp);
			memcpy(u_kb, prefix, lp);
		}
		memcpy(p_kb + lp, p_rel, strlen(p_rel) + 1);
		memcpy(u_kb + lp, u_rel, strlen(u_rel) + 1);
		p_ok = stat(p_kb, &st_p) == 0 ? 1 : 0;
		u_ok = stat(u_kb, &st_u) == 0 ? 1 : 0;
		if (persona_should_unlink_stub_kb(p_ok,
		    p_ok && ((st_p.st_mode & S_IFMT) == S_IFREG) ? 1 : 0,
		    p_ok ? (int64_t)st_p.st_size : 0, u_ok)) {
			if (unlink(p_kb) == 0) {
				unlinked = 1;
				printf("init: removed stub persona.kb (%lld B, no usersession.kb)\n",
				    (long long)st_p.st_size);
			} else {
				printf("init: persona stub unlink %s: %s\n", p_kb, strerror(errno));
				dir_errs++;
			}
		}
	} else {
		dir_errs++;
	}
	if (dir_errors_out != NULL) {
		*dir_errors_out = dir_errs;
	}
	return unlinked;
}

static int
ensure_persona_dirs_at(const char *prefix)
{
	return ensure_persona_dirs_checked(prefix, NULL);
}
/* PERSONA_INIT_LOGIC_END */

static void
ensure_persona_dirs(void)
{
	(void)ensure_persona_dirs_checked("", &boot_metrics.persona_err);
}

static int
count_entries(const char *path)
{
	static char buf[4096];
	off_t position = 0;
	ssize_t n;
	int count = 0, fd = open(path, O_RDONLY | O_DIRECTORY, 0);

	if (fd < 0) {
		return -1;
	}
	while ((n = getdirentries(fd, buf, sizeof(buf), &position)) > 0) {
		for (ssize_t at = 0; at < n;) {
			struct dirent *de = (struct dirent *)(void *)(buf + at);
			const char *name = de->d_name;

			if (de->d_reclen == 0 || at + de->d_reclen > n) {
				break;
			}
			at += de->d_reclen;
			count += strcmp(name, ".") != 0 && strcmp(name, "..") != 0;
		}
	}
	close(fd);
	return n < 0 ? -1 : count;
}

static void
test_writable(void)
{
	static unsigned char buf[65536];
	const unsigned long total = 100000;
	struct sockaddr_un sun = { .sun_len = sizeof(sun), .sun_family = AF_UNIX, .sun_path = "/tmp/t/socket" };
	struct stat st;
	char text[64];
	unsigned char *map;
	unsigned long done;
	int fd, fd2, good, s;
	ssize_t n;

	if (mkdir("/tmp/t", 0755) != 0) {
		return;         /* no writable filesystem in this configuration */
	}
	printf("\n-- writing files --\n");

	fd = open("/tmp/t/file", O_RDWR | O_CREAT | O_EXCL, 0644);
	good = fd >= 0;
	for (done = 0; good && done < total; done += (unsigned long)n) {
		unsigned long piece = total - done < 7777 ? total - done : 7777;

		for (unsigned long i = 0; i < piece; i++) {
			buf[i] = pattern(done + i);
		}
		n = write(fd, buf, piece);
		good = n == (ssize_t)piece;
	}
	good = good && fstat(fd, &st) == 0 && st.st_size == (off_t)total && lseek(fd, 0, SEEK_SET) == 0;
	for (done = 0; good && done < total; done += (unsigned long)n) {
		n = read(fd, buf, sizeof(buf));
		good = n > 0;
		for (ssize_t i = 0; good && i < n; i++) {
			good = buf[i] == pattern(done + (unsigned long)i);
		}
	}
	check(good && done == total, "create a file, write 100 KB, read it back");

	good = pwrite(fd, "0123456789", 10, 50000) == 10 && pread(fd, text, 12, 49999) == 12 &&
	    (unsigned char)text[0] == pattern(49999) && memcmp(text + 1, "0123456789", 10) == 0 &&
	    (unsigned char)text[11] == pattern(50010);
	check(good, "overwrite in the middle");

	fd2 = open("/tmp/t/file", O_WRONLY | O_APPEND, 0);
	good = fd2 >= 0 && write(fd2, "tail!", 5) == 5 && fstat(fd, &st) == 0 && st.st_size == (off_t)total + 5 &&
	    pread(fd, text, 5, (off_t)total) == 5 && memcmp(text, "tail!", 5) == 0;
	close(fd2);
	check(good, "append");

	good = ftruncate(fd, 1000) == 0 && fstat(fd, &st) == 0 && st.st_size == 1000 && ftruncate(fd, 40000) == 0 &&
	    pread(fd, buf, 2000, 0) == 2000;
	for (int i = 0; good && i < 2000; i++) {
		good = buf[i] == (i < 1000 ? pattern((unsigned long)i) : 0);
	}
	good = good && pread(fd, buf, 100, 30000) == 100 && buf[0] == 0 && buf[99] == 0 && pread(fd, buf, 10, 40000) == 0;
	check(good, "truncate, then extend: the new part reads as zeros");

	good = rename("/tmp/t/file", "/tmp/t/renamed") == 0 && stat("/tmp/t/file", &st) != 0 && errno == 2 &&
	    stat("/tmp/t/renamed", &st) == 0 && st.st_size == 40000;
	check(good, "rename");

	good = link("/tmp/t/renamed", "/tmp/t/hard") == 0 && fstat(fd, &st) == 0 && st.st_nlink == 2 &&
	    unlink("/tmp/t/renamed") == 0 && fstat(fd, &st) == 0 && st.st_nlink == 1;
	check(good, "hard link, remove the first name");

	good = unlink("/tmp/t/hard") == 0 && stat("/tmp/t/hard", &st) != 0 && fstat(fd, &st) == 0 && st.st_nlink == 0 &&
	    pread(fd, buf, 100, 0) == 100 && buf[5] == pattern(5) && pwrite(fd, "x", 1, 0) == 1;
	close(fd);
	check(good, "a removed file stays usable while it is open");

	n = symlink("some/where else", "/tmp/t/symlink") == 0 ? readlink("/tmp/t/symlink", text, sizeof(text) - 1) : -1;
	text[n > 0 ? n : 0] = 0;
	check(n == 15 && strcmp(text, "some/where else") == 0 && lstat("/tmp/t/symlink", &st) == 0 &&
	    (st.st_mode & S_IFMT) == S_IFLNK, "symbolic link");

	good = mkdir("/tmp/t/a", 0700) == 0 && mkdir("/tmp/t/a/b", 0700) == 0 && rmdir("/tmp/t/a") != 0 && errno == 66 &&
	    rename("/tmp/t/a", "/tmp/t/c") == 0 && stat("/tmp/t/c/b", &st) == 0 && stat("/tmp/t/c/b/..", &st) == 0 &&
	    rename("/tmp/t/c", "/tmp/t/c/b/inside") != 0 && rmdir("/tmp/t/c/b") == 0 && rmdir("/tmp/t/c") == 0 &&
	    stat("/tmp/t/c", &st) != 0;
	check(good, "directories: nest, refuse to remove a full one, rename, remove");

	fd = open("/tmp/t/mapped", O_RDWR | O_CREAT, 0600);
	map = fd >= 0 && ftruncate(fd, 65536) == 0 ? mmap(NULL, 65536, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
	good = map != MAP_FAILED;
	if (good) {
		memset(map + 1000, 'M', 100);
		good = pread(fd, buf, 102, 999) == 102 && buf[0] == 0 && buf[1] == 'M' && buf[100] == 'M' && buf[101] == 0;
	}
	check(good, "shared mapping: what is stored through memory is seen by read()");
	good = good && pwrite(fd, "WWWW", 4, 40000) == 4 && map[40000] == 'W' && map[40003] == 'W' && map[1000] == 'M';
	check(good, "and what write() stores is seen through the mapping");
	if (map != MAP_FAILED) {
		munmap(map, 65536);
	}
	close(fd);

	s = socket(AF_UNIX, SOCK_STREAM, 0);
	good = s >= 0 && bind(s, &sun, sizeof(sun)) == 0 && stat(sun.sun_path, &st) == 0 && (st.st_mode & S_IFMT) == S_IFSOCK;
	close(s);
	check(good, "bind a local socket to a name");

	good = mkdir("/tmp/t/many", 0755) == 0;
	for (int i = 0; good && i < 300; i++) {
		char name[32] = "/tmp/t/many/f000";

		name[13] = (char)('0' + i / 100), name[14] = (char)('0' + i / 10 % 10), name[15] = (char)('0' + i % 10);
		fd = open(name, O_WRONLY | O_CREAT, 0644);
		good = fd >= 0 && write(fd, name, 16) == 16;
		close(fd);
	}
	good = good && count_entries("/tmp/t/many") == 300;
	for (int i = 0; good && i < 300; i++) {
		char name[32] = "/tmp/t/many/f000";

		name[13] = (char)('0' + i / 100), name[14] = (char)('0' + i / 10 % 10), name[15] = (char)('0' + i % 10);
		good = unlink(name) == 0;
	}
	check(good && count_entries("/tmp/t/many") == 0 && rmdir("/tmp/t/many") == 0, "300 files in one directory: create, list, remove");

	list_tree("/tmp/t", 1);
}

/* Run one line of /etc/rc: words separated by blanks, no quoting; a last word "&" = do not wait. */
static void
run_command(char *line)
{
	char *argv[64];
	/* /var/jb/... first: a package manager's own programs call one another by name (dpkg, dpkg-query) */
	char *envp[] = { "PATH=/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:/bin:/sbin:/usr/bin:/usr/sbin",
		         "HOME=/var/mobile", "TERM=dumb", NULL };
	const char *append_to = NULL;
	int argc = 0, status = 0, background = 0;
	struct stat st;
	pid_t pid;

	for (char *p = line; *p && argc < 63;) {
		while (*p == ' ' || *p == '\t') {
			*p++ = 0;
		}
		if (!*p) {
			break;
		}
		argv[argc++] = p;
		while (*p && *p != ' ' && *p != '\t') {
			p++;
		}
	}
	argv[argc] = NULL;
	if (argc == 0) {
		return;
	}

	printf("\n$");
	for (int i = 0; i < argc; i++) {
		printf(" %s", argv[i]);
	}
	printf("\n");
	if (argc > 1 && strcmp(argv[argc - 1], "&") == 0) {
		background = 1;
		argv[--argc] = NULL;
	}
	/* "... >> FILE": its output added to FILE (a list keeps results there and shows them at its end) */
	if (argc > 2 && strcmp(argv[argc - 2], ">>") == 0) {
		append_to = argv[argc - 1];
		argc -= 2;
		argv[argc] = NULL;
	}

	/* "sleep seconds": nothing for that long, without starting a program (a list's pause during a boot) */
	if (strcmp(argv[0], "sleep") == 0 && argc > 1) {
		uint64_t seconds = init_parse_u64_clamped(argv[1], 10, 3600ULL, NULL);

		for (uint64_t left = seconds * 5ULL; left > 0; left--) {
			usleep(200000);
		}
		return;
	}

	/* "exec program args": become that program, keeping process number 1 */
	if (strcmp(argv[0], "exec") == 0 && argc > 1) {
		/*
		 * With etc/quiet in our image (build.sh QUIET=1), what this program says on its
		 * standard error is dropped. It is meant for launchd, which says a few thousand lines
		 * about its own business in a couple of minutes and pushes everything else out of the
		 * kernel's log; the daemons it starts keep their own standard error on the console
		 * (mkjobs.py sets it), and so does everything the job runner runs.
		 */
		if (stat(in_image("/etc/quiet"), &st) == 0) {
			int null = open("/dev/null", O_WRONLY, 0);

			if (null >= 0) {
				dup2(null, 2);
				close(null);
			}
		}
		if (flash_root_mode && strcmp(argv[1], "/sbin/launchd.ios") == 0) {
			argv[1] = "/sbin/launchd";      /* the root is iOS's own volume: its launchd is that */
		}
		if (boot_metrics.in_rc) {
			boot_metrics.rc_ms = elapsed_ms_since(&boot_metrics.rc_t0);
			printf("init: handoff rc_cmds=%d rc_fail=%d rc_ms=%ld -> %s\n",
			    boot_metrics.rc_cmds, boot_metrics.rc_fail, boot_metrics.rc_ms, argv[1]);
		}
		execve(argv[1], argv + 1, envp);
		printf("%s: %s\n", argv[1], strerror(errno));
		if (boot_metrics.in_rc) {
			boot_metrics.rc_fail++;
		}
		return;
	}

	if (boot_metrics.in_rc) {
		boot_metrics.rc_cmds++;
	}
	pid = fork();
	if (pid == 0) {
		if (append_to != NULL) {
			int fd = open(append_to, O_WRONLY | O_CREAT | O_APPEND, 0644);

			if (fd >= 0) {
				dup2(fd, 1);
				dup2(fd, 2);
				close(fd);
			}
		}
		execve(argv[0], argv, envp);
		printf("%s: %s\n", argv[0], strerror(errno));
		_exit(127);
	}
	if (background && pid > 0) {
		return;
	}
	if (pid < 0 || wait4(pid, &status, 0, NULL) != pid) {
		printf("[could not run: %s]\n", strerror(errno));
		if (boot_metrics.in_rc) {
			boot_metrics.rc_fail++;
		}
	} else if (!WIFEXITED(status)) {
		printf("[killed by signal %d]\n", WTERMSIG(status));
		if (boot_metrics.in_rc) {
			boot_metrics.rc_fail++;
		}
	} else if (WEXITSTATUS(status) != 0) {
		printf("[exit status %d]\n", WEXITSTATUS(status));
		if (boot_metrics.in_rc) {
			boot_metrics.rc_fail++;
		}
	}
}

static void
run_rc(const char *path)
{
	/*
	 * 64 KB and not 8 KB: a generated job list is one line per case, and
	 * tools/air/intrincheck.py --emit writes 226 of them, 21 KB. At 8 KB this read the
	 * first 94 lines and the rest was not there -- no error, no short line, simply jobs
	 * that did not run, which looks exactly like a test that found nothing.
	 */
	static char script[65536];

	if (read_whole(path, script, sizeof(script)) < 0) {
		return;
	}

	printf("\n=== %s ===\n", path);
	boot_metrics.in_rc = 1;
	(void)gettimeofday(&boot_metrics.rc_t0, NULL);
	for (char *line = script; *line;) {
		char *end = strchr(line, '\n');

		if (end) {
			*end = 0;
		}
		if (*line != '#') {
			run_command(line);
		}
		if (!end) {
			break;
		}
		line = end + 1;
	}
	boot_metrics.in_rc = 0;
}

static void
test_devices(void)
{
	unsigned char buf[16];
	unsigned sum = 0;
	int fd, good;

	printf("\n-- devices --\n");
	check(list_tree("/dev", 0) > 3, "devfs is mounted on /dev");

	fd = open("/dev/zero", O_RDONLY, 0);
	memset(buf, 0xff, sizeof(buf));
	good = fd >= 0 && read(fd, buf, sizeof(buf)) == (ssize_t)sizeof(buf);
	for (unsigned i = 0; i < sizeof(buf); i++) {
		sum += buf[i];
	}
	close(fd);
	check(good && sum == 0, "/dev/zero");

	fd = open("/dev/null", O_WRONLY, 0);
	check(fd >= 0 && write(fd, "x", 1) == 1, "/dev/null");
	close(fd);

	fd = open("/dev/random", O_RDONLY, 0);
	memset(buf, 0, sizeof(buf));
	good = fd >= 0 && read(fd, buf, sizeof(buf)) == (ssize_t)sizeof(buf);
	close(fd);
	printf("  /dev/random:");
	for (unsigned i = 0; i < sizeof(buf); i++) {
		printf(" %02x", buf[i]);
		sum += buf[i];
	}
	printf("\n");
	check(good && sum != 0, "/dev/random");
}

static void
test_time(void)
{
	struct timeval before = { 0 }, after = { 0 };
	long elapsed;

	printf("\n-- time --\n");
	gettimeofday(&before, NULL);
	usleep(200000);
	gettimeofday(&after, NULL);
	elapsed = (after.tv_sec - before.tv_sec) * 1000 + (after.tv_usec - before.tv_usec) / 1000;
	printf("  slept 200 ms, the clock advanced %ld ms\n", elapsed);
	check(elapsed >= 190 && elapsed < 1000, "sleep and wall clock agree");
}

/*
 * etc/inject.conf is one line, "LIBRARY NAME NAME ...": the kernel starts the programs with
 * these file names with the library inserted (sysctl kern.exec_inject, see libredwood).
 */
static void
configure_inject(void)
{
	/*
	 * 4 KB and not 512 bytes: the file was already 267 bytes with three insertions in it,
	 * half the buffer, and what overflowing it does is the worst of the three places this
	 * pattern was in. The tail is not dropped -- it is handed to kern.exec_inject as half a
	 * program name, which then matches nothing, so the insertion simply never happens and
	 * nothing says why.
	 */
	char conf[4096];
	long n = (long)read_whole(in_image("/etc/inject.conf"), conf, sizeof(conf));
	size_t norm_len = 0;

	if (n < 0) {
		return;
	}
	if (n >= (long)(sizeof(conf) - 256)) {
		printf("init: WARNING inject.conf near %zu B cap (%ld B)\n", sizeof(conf) - 1, n);
	}
	if (!init_normalize_inject_conf(conf, (size_t)n, &norm_len)) {
		return;
	}
	if (sysctlbyname("kern.exec_inject", NULL, NULL, conf, norm_len + 1) == 0) {
		printf("init: library insertion: %s\n", conf);
	} else {
		printf("init: kern.exec_inject: error %d\n", errno);
	}
}

/*
 * The kernel is configured for a very small machine (the size class "xsmall" of
 * config/MASTER.arm64.bcm2837) and so stops at 1024 vnodes, whatever the memory. An iOS system
 * with an application open needs more: the table fills ("vnode: table is full"), opens wait and
 * idle daemons are killed to free vnodes. Give it what the kernel's own rule gives a bigger
 * configuration -- one for every 64 KB of memory, and 1024 -- up to MAX_VNODES.
 */
#define MAX_VNODES      32768

static void
configure_vnodes(void)
{
	unsigned long long memsize = 0;
	size_t len = sizeof(memsize);
	int vnodes;

	if (sysctlbyname("hw.memsize", &memsize, &len, NULL, 0) != 0) {
		return;
	}
	vnodes = memsize / 65536 + 1024 > MAX_VNODES ? MAX_VNODES : (int)(memsize / 65536) + 1024;
	if (sysctlbyname("kern.maxvnodes", NULL, NULL, &vnodes, sizeof(vnodes)) == 0) {
		printf("init: up to %d vnodes\n", vnodes);
	} else {
		printf("init: kern.maxvnodes: error %d\n", errno);
	}
}

static int
init_selftest_enabled(const char *arg)
{
	return arg != NULL && strcmp(arg, "1") == 0;
}

int
main(int argc, char **argv, char **envp)
{
	struct timeval t_phase = { 0, 0 };
	int fd = open("/dev/console", O_RDWR, 0);

	if (fd >= 0) {
		dup2(fd, 0);
		dup2(fd, 1);
		dup2(fd, 2);
		if (fd > 2) {
			close(fd);
		}
	}

	(void)envp;
	if (argc > 0 && strncmp(argv[0], "/redwood/", 9) == 0) {
		base = "/redwood";
	}
	/* Not process 1: either HFS-mode var_store standby wrapper or command runner ("init FILE"). */
	if (getpid() != 1) {
		if (argc > 0 && is_var_store_argv0(argv[0])) {
			if (argc > 1 && strcmp(argv[1], "watch") == 0) {
				return var_store_hfs_standby();
			}
			if (argc > 1 && (strcmp(argv[1], "save") == 0 || strcmp(argv[1], "erase") == 0)) {
				printf("var_store[hfs-standby]: refusing '%s' while /private/var is native HFSX ([6, 14 GiB) archive is read-only)\n",
				    argv[1]);
				return 0;
			}
			execve("/private/preboot/redwood/bin/var_store", argv, envp);
			printf("var_store[hfs-standby]: execve fallback failed: %s\n", strerror(errno));
			return 1;
		}
		if (argc > 1) {
			run_rc(argv[1]);
		}
		return 0;
	}

	printf("\n=== init: process %d, started as %s ===\n", getpid(), argc > 0 ? argv[0] : "?");
	{
		const char *dev = boot_arg("root_apfs");

		if (dev != NULL) {
			flash_root(dev);
		}
	}

	show_system();
	mount_writable();
	restore_var();
	(void)gettimeofday(&t_phase, NULL);
	ensure_persona_dirs();
	clear_mobilegestalt_cache();
	sync_gpu_build_icon_cache();
	boot_metrics.persona_ms = elapsed_ms_since(&t_phase);
	if (init_selftest_enabled(boot_arg("init_selftest"))) {
		test_files();
		test_writable();
		if (var_hfs_active) {
			rw_rm_rf("/tmp/t", 0);
			mini_sync();
		}
		test_memory();
		test_processes();
		test_dynamic();
		test_devices();
		test_time();
	} else {
		printf("init: fast boot (skipping bring-up self-tests; pass init_selftest=1 to run)\n");
	}
	{
		static const struct {
			const char *rel;
			const char *dst;
		} fw_binds[] = {
			{ "/LaunchDaemons", "/System/Library/LaunchDaemons" },
			{ "/LaunchAngels", "/System/Library/LaunchAngels" },
			{ "/hal", "/System/Library/Audio/Plug-Ins/HAL" },
			{ "/lib/CMCaptureResources/V53", "/System/Library/PrivateFrameworks/CMCapture.framework/V53" },
			/*
			 * Wave-79: Override /System/Library/EventTimingProfiles (V53.Touch.plist)
			 * for SM8750 19.2 MHz timebase + non-Apple-SPI touch: stock 24 MHz Period/SendPeriod
			 * truncates udiv(160027, 80014)=1 and UseNextEventInformation=true without
			 * 0xff1c/0x20 NextEventInformation arms UCDriverTimerArm to 2*uptime, freezing
			 * UIKit UpdateCycle (landscape->portrait half-screen black after system gesture).
			 */
			{ "/EventTimingProfiles", "/System/Library/EventTimingProfiles" },
			{ "/frameworks/QuartzCore.framework", "/System/Library/Frameworks/QuartzCore.framework" },
			{ "/frameworks/MPSCore.framework", "/System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSCore.framework" },
			{ "/frameworks/MPSImage.framework", "/System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSImage.framework" },
			{ "/frameworks/MPSFunctions.framework", "/System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSFunctions.framework" },
			{ "/frameworks/MPSMatrix.framework", "/System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSMatrix.framework" },
			{ "/frameworks/MPSRayIntersector.framework", "/System/Library/Frameworks/MetalPerformanceShaders.framework/Frameworks/MPSRayIntersector.framework" },
			{ "/frameworks/SiriUICore.framework", "/System/Library/PrivateFrameworks/SiriUICore.framework" },
			{ "/frameworks/SiriSharedUI.framework", "/System/Library/PrivateFrameworks/SiriSharedUI.framework" },
			{ "/frameworks/CoreUI.framework", "/System/Library/PrivateFrameworks/CoreUI.framework" },
			{ "/frameworks/RenderBox.framework", "/System/Library/PrivateFrameworks/RenderBox.framework" },
			{ "/frameworks/CoreImage.framework", "/System/Library/Frameworks/CoreImage.framework" },
			{ "/frameworks/IconRendering.framework", "/System/Library/PrivateFrameworks/IconRendering.framework" },
			{ "/frameworks/ImageIO.framework", "/System/Library/Frameworks/ImageIO.framework" },
			{ "/frameworks/Metal.framework", "/System/Library/Frameworks/Metal.framework" },
			{ "/frameworks/VectorKit.framework", "/System/Library/PrivateFrameworks/VectorKit.framework" },
			{ "/frameworks/ClockKitUI.framework", "/System/Library/PrivateFrameworks/ClockKitUI.framework" },
			{ "/frameworks/PassKitUIFoundation.framework", "/System/Library/PrivateFrameworks/PassKitUIFoundation.framework" },
			{ "/frameworks/PhotosUIPrivate.framework", "/System/Library/PrivateFrameworks/PhotosUIPrivate.framework" },
			{ "/frameworks/ActivityRingsUI.framework", "/System/Library/PrivateFrameworks/ActivityRingsUI.framework" },
			{ "/frameworks/WatchFacesWallpaperSupport.framework", "/System/Library/PrivateFrameworks/WatchFacesWallpaperSupport.framework" },
			{ "/frameworks/LocalAuthenticationPrivateUI.framework", "/System/Library/PrivateFrameworks/LocalAuthenticationPrivateUI.framework" },
			{ "/frameworks/TextAnimationSupport.framework", "/System/Library/PrivateFrameworks/TextAnimationSupport.framework" },
			{ "/frameworks/TextInputUI.framework", "/System/Library/PrivateFrameworks/TextInputUI.framework" },
			{ "/frameworks/HealthExperienceUI.framework", "/System/Library/PrivateFrameworks/HealthExperienceUI.framework" },
			{ "/frameworks/HomeAccessoryControlUI.framework", "/System/Library/PrivateFrameworks/HomeAccessoryControlUI.framework" },
			{ "/frameworks/Charts.framework", "/System/Library/Frameworks/Charts.framework" },
			{ "/frameworks/Contacts.framework", "/System/Library/Frameworks/Contacts.framework" },
			{ "/frameworks/MediaCoreUI.framework", "/System/Library/PrivateFrameworks/MediaCoreUI.framework" },
			{ "/frameworks/MusicUI.framework", "/System/Library/PrivateFrameworks/MusicUI.framework" },
			{ "/frameworks/SetupAssistantSupportUI.framework", "/System/Library/PrivateFrameworks/SetupAssistantSupportUI.framework" },
			{ "/frameworks/VisualIntelligenceUI.framework", "/System/Library/PrivateFrameworks/VisualIntelligenceUI.framework" },
			{ "/frameworks/Tungsten.framework", "/System/Library/PrivateFrameworks/Tungsten.framework" },
			{ "/frameworks/StickerKit.framework", "/System/Library/Frameworks/StickerKit.framework" },
			{ "/frameworks/MetalFX.framework", "/System/Library/Frameworks/MetalFX.framework" },
			{ "/frameworks/VisionKitCore.framework", "/System/Library/PrivateFrameworks/VisionKitCore.framework" },
		};
		struct stat fw_st;
		size_t i;

		(void)gettimeofday(&t_phase, NULL);
		for (i = 0; i < sizeof(fw_binds) / sizeof(fw_binds[0]); i++) {
			const char *from = in_image(fw_binds[i].rel);
			if (stat(from, &fw_st) == 0) {
				struct stat dst_st;
				if (stat(fw_binds[i].dst, &dst_st) != 0) {
					check(synthetic_dir(fw_binds[i].dst), fw_binds[i].dst);
				}
				check(bind_dir(from, fw_binds[i].dst),
				    fw_binds[i].rel);
			}
		}
		/*
		 * Non-destructive union bindfs overlays for:
		 *  - native VideoToolbox HW plugin discovery (/System/Library/VideoDecoders/H8.videodecoder
		 *    and /System/Library/VideoEncoders/HEVCH9.videoencoder -> /redwood/lib/libredwood-vt.dylib),
		 *  - Vision.framework CPU/Metal mrcdetector.espresso.{net,shape,weights_nonane} bridge
		 *    (enables VNDetectBarcodesRequest Rev 2/3/4 via native Quagga without H18 ANE),
		 *  - AID8021 CPU MIL2BNNS AUNeuralNet weights (/Library/Audio/Tunings/AID8021/AU/weights/*.weight.bin)
		 *    required by VPVX Voice_Processor AEC/NS in FaceTime/VoIP calls (0 ANE required).
		 * MNT_UNION keeps all underlying stock files (AV1SW.metallib, Vision Info.plist/metallibs,
		 * AID8021/AU/*.mil) visible.
		 */
		static const struct {
			const char *rel;
			const char *dst;
		} vt_union_binds[] = {
			{ "/videodecoders", "/System/Library/VideoDecoders" },
			{ "/videoencoders", "/System/Library/VideoEncoders" },
			{ "/vision", "/System/Library/Frameworks/Vision.framework" },
			{ "/tunings/AID8021/AU", "/Library/Audio/Tunings/AID8021/AU" },
		};
		for (i = 0; i < sizeof(vt_union_binds) / sizeof(vt_union_binds[0]); i++) {
			const char *from = in_image(vt_union_binds[i].rel);
			if (stat(from, &fw_st) != 0) {
				continue;
			}
			struct stat dst_st;
			int existed = (stat(vt_union_binds[i].dst, &dst_st) == 0);
			if (!existed && !synthetic_dir(vt_union_binds[i].dst)) {
				check(0, vt_union_binds[i].dst);
				continue;
			}
			int flags = MNT_RDONLY | (existed ? MNT_UNION : 0);
			int ok = mount("bindfs", vt_union_binds[i].dst, flags, (void *)from) == 0;
			if (!ok) {
				printf("  bindfs %s on %s (union=%d): %s\n", from,
				    vt_union_binds[i].dst, existed, strerror(errno));
			}
			check(ok, vt_union_binds[i].rel);
		}
		boot_metrics.binds_ms = elapsed_ms_since(&t_phase);
	}

	printf("\n=== %d checks, %d failed ===\n", checks, failures);
	/* daemons that do not run as root get the console as their standard error too */
	chmod("/dev/console", 0666);
	configure_inject();
	configure_vnodes();
	{
		long total_ms = boot_metrics.mount_ms + boot_metrics.clean_ms +
		    boot_metrics.skel_ms + boot_metrics.persona_ms + boot_metrics.binds_ms;

		printf("init: phase_ms total=%ld mount=%ld clean=%ld skel=%ld persona=%ld binds=%ld "
		    "(clean_rm=%d clean_err=%d skel_err=%d persona_err=%d cb_err=%d)\n",
		    total_ms, boot_metrics.mount_ms, boot_metrics.clean_ms,
		    boot_metrics.skel_ms, boot_metrics.persona_ms, boot_metrics.binds_ms,
		    boot_metrics.clean_rm, boot_metrics.clean_err, boot_metrics.skel_err,
		    boot_metrics.persona_err, boot_metrics.cb_err);
	}
	run_rc(in_image("/etc/rc"));
	printf("\n=== init: done ===\n");
	reboot(RB_HALT);
	return failures != 0;
}
