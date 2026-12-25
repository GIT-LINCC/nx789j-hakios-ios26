/*
 * nx789j-f2fs-resize: zero-libc arm64 Linux binary for verified online F2FS
 * shrink probing & execution on NX789J Android 15 (dm-default-key + F2FS).
 * Never touches GPT or raw block devices; never prints encryption keys.
 */
typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef int                s32;

#define AT_FDCWD            (-100)
#define O_RDONLY            0
#define O_DIRECTORY         040000
#define O_CLOEXEC           02000000
#define O_NOFOLLOW          0100000

#define F2FS_MAGIC          0xf2f52010U
#define F2FS_IOC_RESIZE_FS  0x4008f510UL  /* _IOW(0xf5, 16, u64) */
#define BLKGETSIZE64        0x80081272UL  /* _IOR(0x12, 114, size_t) */
#define DM_TABLE_STATUS     0xc138fd0cUL  /* _IOWR(0xfd, 0x0c, struct dm_ioctl) */
#define DM_STATUS_TABLE_FLAG (1u << 4)
#define DM_BUFFER_FULL_FLAG  (1u << 8)

/* arm64 Linux syscall numbers */
#define SYS_ioctl   29
#define SYS_fstatfs 44
#define SYS_openat  56
#define SYS_close   57
#define SYS_write   64
#define SYS_pread64 67
#define SYS_exit    93
#define SYS_syncfs  267

struct dm_ioctl {
	u32 version[3];   /* 0..11 */
	u32 data_size;    /* 12..15 */
	u32 data_start;   /* 16..19 */
	u32 target_count; /* 20..23 */
	s32 open_count;   /* 24..27 */
	u32 flags;        /* 28..31 */
	u32 event_nr;     /* 32..35 */
	u32 padding;      /* 36..39 */
	u64 dev;          /* 40..47 */
	char name[128];   /* 48..175 */
	char uuid[129];   /* 176..304 */
	char data[7];     /* 305..311 */
};
_Static_assert(sizeof(struct dm_ioctl) == 312, "dm_ioctl size must be 312");

struct dm_target_spec {
	u64 sector_start;
	u64 length;
	s32 status;
	u32 next;
	char target_type[16];
};
_Static_assert(sizeof(struct dm_target_spec) == 40, "dm_target_spec size must be 40");

static long sys4(long n, long a, long b, long c, long d) {
	register long x8 __asm__("x8") = n;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	__asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
	return x0;
}

static long slen(const char *s) { long n = 0; while (s[n]) n++; return n; }
static void say(const char *s) { (void)sys4(SYS_write, 1, (long)s, slen(s), 0); }
static void say_u64(u64 v) {
	char b[24]; int i = 23; b[i] = 0;
	do { b[--i] = (char)('0' + (v % 10)); v /= 10; } while (v);
	say(b + i);
}
static int streq(const char *a, const char *b) {
	while (*a && *a == *b) { a++; b++; }
	return *a == *b;
}
static void zmem(void *p, u64 n) {
	volatile u8 *q = (volatile u8 *)p;
	for (u64 i = 0; i < n; i++) q[i] = 0;
}
static u32 le32(const u8 *p) {
	return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
static u64 le64(const u8 *p) { return (u64)le32(p) | ((u64)le32(p + 4) << 32); }

static int parse_u64(const char *s, u64 *out) {
	u64 v = 0;
	if (!s || !s[0]) return -1;
	for (; *s; s++) {
		if (*s < '0' || *s > '9') return -1;
		v = v * 10 + (u64)(*s - '0');
	}
	*out = v;
	return 0;
}

static int verify_dm_userdata(u64 expected_bytes) {
	static u8 buf[16384];
	zmem(buf, sizeof(buf));
	long cfd = sys4(SYS_openat, AT_FDCWD, (long)"/dev/device-mapper", O_RDONLY | O_CLOEXEC, 0);
	if (cfd < 0) { say("dm: open /dev/device-mapper failed errno="); say_u64((u64)-cfd); say("\n"); return 0; }
	struct dm_ioctl *q = (struct dm_ioctl *)buf;
	q->version[0] = 4; q->version[1] = 0; q->version[2] = 0;
	q->data_size = sizeof(buf);
	q->data_start = sizeof(struct dm_ioctl);
	q->flags = DM_STATUS_TABLE_FLAG;
	const char *nm = "userdata";
	for (int i = 0; nm[i]; i++) q->name[i] = nm[i];
	long r = sys4(SYS_ioctl, cfd, (long)DM_TABLE_STATUS, (long)buf, 0);
	sys4(SYS_close, cfd, 0, 0, 0);
	int ok = 0;
	if (r == 0 && q->target_count == 1 && !(q->flags & DM_BUFFER_FULL_FLAG) &&
	    q->data_start <= sizeof(buf) - sizeof(struct dm_target_spec)) {
		struct dm_target_spec *t = (struct dm_target_spec *)(buf + q->data_start);
		const char *params = (const char *)(t + 1);
		const char *toks[16]; int nt = 0;
		char pcopy[1024];
		u64 room = sizeof(buf) - (u64)((const u8 *)params - buf);
		if (room > sizeof(pcopy) - 1) room = sizeof(pcopy) - 1;
		for (u64 i = 0; i < room; i++) { pcopy[i] = params[i]; if (!params[i]) break; }
		pcopy[room] = 0;
		for (char *p = pcopy; *p && nt < 16; ) {
			while (*p == ' ' || *p == '\t') p++;
			if (!*p) break;
			toks[nt++] = p;
			while (*p && *p != ' ' && *p != '\t') p++;
			if (*p) *p++ = 0;
		}
		say("dm: target_type="); say(t->target_type);
		say(" sector_start="); say_u64(t->sector_start);
		say(" length_512="); say_u64(t->length);
		say(" expected_512="); say_u64(expected_bytes / 512);
		say(" tokens="); say_u64((u64)nt);
		if (streq(t->target_type, "default-key") && nt >= 5) {
			/* tokens[0]=cipher, [1]=key(NEVER LOG), [2]=iv_offset, [3]=dev, [4]=start_sector */
			say(" dev="); say(toks[3]); say(" off="); say(toks[4]); say("\n");
			if (t->sector_start == 0 && t->length == expected_bytes / 512 && streq(toks[4], "0")) ok = 1;
		} else if (streq(t->target_type, "linear") && nt >= 2) {
			say(" dev="); say(toks[0]); say(" off="); say(toks[1]); say("\n");
			if (t->sector_start == 0 && t->length == expected_bytes / 512 && streq(toks[1], "0")) ok = 1;
		} else {
			say(" (unrecognized target)\n");
		}
		zmem(pcopy, sizeof(pcopy));
	} else {
		say("dm: DM_TABLE_STATUS failed r="); say_u64((u64)(r < 0 ? -r : r)); say("\n");
	}
	zmem(buf, sizeof(buf));
	return ok;
}

static int read_f2fs_sb(const char *dm_path, u64 *blkcnt_out, u32 *segs_main_out, u32 *main_blk_out, u32 *sec_blks_out) {
	u8 a[128], b[128];
	long fd = sys4(SYS_openat, AT_FDCWD, (long)dm_path, O_RDONLY | O_CLOEXEC, 0);
	if (fd < 0) return -1;
	long ra = sys4(SYS_pread64, fd, (long)a, sizeof(a), 1024);
	long rb = sys4(SYS_pread64, fd, (long)b, sizeof(b), 4096 + 1024);
	sys4(SYS_close, fd, 0, 0, 0);
	if (ra != (long)sizeof(a) || rb != (long)sizeof(b)) return -2;
	for (int i = 0; i < (int)sizeof(a); i++) if (a[i] != b[i]) return -3;
	if (le32(a) != F2FS_MAGIC || le32(a + 16) != 12 || le32(a + 20) != 9 || le32(a + 24) == 0) return -4;
	*blkcnt_out = le64(a + 36);
	*segs_main_out = le32(a + 68);
	*main_blk_out = le32(a + 92);
	*sec_blks_out = 512u * le32(a + 24);
	return 0;
}

int main(int argc, char **argv) {
	if (argc < 3) {
		say("usage: nx789j-f2fs-resize <dm_path> probe | status | shrink <req_blocks> <max_after_blocks>\n");
		return 2;
	}
	const char *dm_path = argv[1];
	const char *cmd = argv[2];

	long rfd = sys4(SYS_openat, AT_FDCWD, (long)"/dev/block/sda12", O_RDONLY | O_CLOEXEC, 0);
	long mfd = sys4(SYS_openat, AT_FDCWD, (long)dm_path, O_RDONLY | O_CLOEXEC, 0);
	u64 raw_bytes = 0, map_bytes = 0;
	if (rfd < 0 || mfd < 0 ||
	    sys4(SYS_ioctl, rfd, (long)BLKGETSIZE64, (long)&raw_bytes, 0) != 0 ||
	    sys4(SYS_ioctl, mfd, (long)BLKGETSIZE64, (long)&map_bytes, 0) != 0) {
		say("ERR: cannot query sda12/dm sizes\n");
		return 1;
	}
	sys4(SYS_close, rfd, 0, 0, 0);
	sys4(SYS_close, mfd, 0, 0, 0);
	say("size: sda12="); say_u64(raw_bytes); say(" dm="); say_u64(map_bytes); say("\n");
	if (raw_bytes != map_bytes || raw_bytes == 0 || (raw_bytes & 4095ULL)) {
		say("ERR: sda12 != dm size\n");
		return 1;
	}
	if (!verify_dm_userdata(raw_bytes)) {
		say("ERR: dm-userdata zero-offset full-length verification failed\n");
		return 1;
	}
	u64 blkcnt = 0; u32 segs_main = 0, main_blk = 0, sec_blks = 0;
	int sbr = read_f2fs_sb(dm_path, &blkcnt, &segs_main, &main_blk, &sec_blks);
	if (sbr != 0) { say("ERR: read_f2fs_sb failed code="); say_u64((u64)-sbr); say("\n"); return 1; }
	say("sb_before: blocks="); say_u64(blkcnt);
	say(" segs_main="); say_u64(segs_main);
	say(" main_blkaddr="); say_u64(main_blk);
	say(" sec_blks="); say_u64(sec_blks); say("\n");

	long dfd = sys4(SYS_openat, AT_FDCWD, (long)"/data", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW, 0);
	if (dfd < 0) { say("ERR: open /data failed\n"); return 1; }
	u64 sfs[16]; zmem(sfs, sizeof(sfs));
	if (sys4(SYS_fstatfs, dfd, (long)sfs, 0, 0) != 0 || (u32)sfs[0] != F2FS_MAGIC) {
		say("ERR: /data is not F2FS\n");
		sys4(SYS_close, dfd, 0, 0, 0);
		return 1;
	}
	say("statfs: f_bsize="); say_u64(sfs[1]); say(" f_blocks="); say_u64(sfs[2]); say(" f_bfree="); say_u64(sfs[3]); say("\n");

	if (streq(cmd, "status")) {
		say("STATUS_OK\n");
		sys4(SYS_close, dfd, 0, 0, 0);
		return 0;
	}
	if (streq(cmd, "probe")) {
		u64 huge = 1ULL << 40;
		long r = sys4(SYS_ioctl, dfd, (long)F2FS_IOC_RESIZE_FS, (long)&huge, 0);
		sys4(SYS_close, dfd, 0, 0, 0);
		say("probe: F2FS_IOC_RESIZE_FS(1<<40) ret=");
		if (r < 0) { say("-"); say_u64((u64)-r); } else { say_u64((u64)r); }
		say(r == -22 ? " (EINVAL => IOCTL_SUPPORTED)\n" : r == -25 ? " (ENOTTY => NOT_SUPPORTED)\n" : "\n");
		return (r == -22) ? 0 : 1;
	}
	if (streq(cmd, "shrink") && argc == 5) {
		u64 req = 0, max_after = 0;
		if (parse_u64(argv[3], &req) != 0 || parse_u64(argv[4], &max_after) != 0) {
			say("ERR: bad numeric args\n"); sys4(SYS_close, dfd, 0, 0, 0); return 2;
		}
		if (req >= blkcnt || max_after >= blkcnt || max_after > raw_bytes / 4096ULL) {
			say("ERR: invalid shrink bounds\n"); sys4(SYS_close, dfd, 0, 0, 0); return 2;
		}
		if (sfs[3] < (blkcnt - req) + 262144ULL) {
			say("ERR: insufficient free blocks\n"); sys4(SYS_close, dfd, 0, 0, 0); return 1;
		}
		if (sys4(SYS_syncfs, dfd, 0, 0, 0) != 0) {
			say("ERR: pre-syncfs failed\n"); sys4(SYS_close, dfd, 0, 0, 0); return 1;
		}
		say("shrink: calling F2FS_IOC_RESIZE_FS req="); say_u64(req); say("\n");
		long r = sys4(SYS_ioctl, dfd, (long)F2FS_IOC_RESIZE_FS, (long)&req, 0);
		if (r != 0) {
			say("ERR: F2FS_IOC_RESIZE_FS failed errno="); say_u64((u64)-r); say("\n");
			sys4(SYS_close, dfd, 0, 0, 0);
			return 1;
		}
		if (sys4(SYS_syncfs, dfd, 0, 0, 0) != 0) {
			say("ERR: post-syncfs failed\n"); sys4(SYS_close, dfd, 0, 0, 0); return 1;
		}
		sys4(SYS_close, dfd, 0, 0, 0);
		u64 after_blk = 0; u32 after_segs = 0, after_main = 0, after_sec = 0;
		sbr = read_f2fs_sb(dm_path, &after_blk, &after_segs, &after_main, &after_sec);
		if (sbr != 0) { say("ERR: post-shrink read_f2fs_sb failed\n"); return 1; }
		say("sb_after: blocks="); say_u64(after_blk);
		say(" segs_main="); say_u64(after_segs);
		say(" main_blkaddr="); say_u64(after_main);
		say(" sec_blks="); say_u64(after_sec); say("\n");
		if (after_sec != sec_blks || after_blk >= blkcnt || after_blk > max_after) {
			say("ERR: post-shrink superblock exceeds max_after; DO NOT TOUCH GPT\n");
			return 1;
		}
		say("SHRINK_VERIFIED_OK\n");
		return 0;
	}
	sys4(SYS_close, dfd, 0, 0, 0);
	return 2;
}

__attribute__((naked, noreturn)) void _start(void) {
	__asm__ volatile(
		"ldr x0, [sp]\n"
		"add x1, sp, #8\n"
		"bl main\n"
		"mov x8, #93\n"
		"svc 0\n"
	);
}

