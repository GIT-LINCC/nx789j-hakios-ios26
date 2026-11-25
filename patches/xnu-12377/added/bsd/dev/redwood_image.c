/*
 * A file of one of this port's RAM disks, by path, for the drivers that want one before there is
 * a root or without asking it: the GPU's firmware (redwood_adreno.c), the Wi-Fi DSP's
 * (redwood_wifi.c), the audio DSP's (redwood_adsp.c) -- "fw/NAME" of the image that travels with
 * the kernel (md1; md0 when there is nothing else) or of the resident one (md0).
 *
 * The image is an APFS container (tools/apfs/mkapfs.py: what userland/build.sh makes).  A file
 * stored as it is in one piece is used where it lies in the RAM disk's memory, as the drivers
 * always did (build.sh has mkapfs.py store fw/ that way: --plain fw).
 * Any other APFS file is read out once by apfs_lib -- the same code as the volume's when
 * mounted, compressed or not -- into memory of its own, and kept: firmware is asked for once
 * or twice a session and its driver keeps it while the phone runs, so nothing gives it back.
 */
#include <kern/kalloc.h>
#include <kern/locks.h>
#include <libkern/libkern.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <sys/systm.h>
#include <miscfs/apfs/apfs_lib.h>

extern dev_t mdevlookup(int devid);
extern int mdevgetkernelrange(dev_t dev, vm_offset_t *base, uint64_t *size);

const uint8_t *redwood_image_file(const char *dir, const char *name, uint64_t *size, int *disk_out);
int redwood_modem_fat_info(char *part_out, size_t part_cap, uint32_t *bps_out, uint32_t *csz_out, uint32_t *entries_out);
int redwood_modem_fat_stat(const char *name, uint64_t *size_out);
int redwood_modem_fat_iter(int (*cb)(const char *name, uint32_t size, bool is_dir, void *ctx), void *ctx);
int redwood_modem_fat_open(const char *name, void **handle_out, uint64_t *size_out);
int redwood_modem_fat_read(void *handle, uint64_t offset, void *buf, size_t len, size_t *got_out);
void redwood_modem_fat_close(void *handle);
int redwood_bt_fat_info(char *part_out, size_t part_cap, uint32_t *fat_bits_out, uint32_t *bps_out, uint32_t *csz_out, uint32_t *entries_out, bool *has_image_dir_out);
int redwood_bt_fat_iter(int (*cb)(const char *name, uint32_t size, bool is_dir, void *ctx), void *ctx);
int redwood_bt_fat_iter_subdir(const char *subdir, int (*cb)(const char *name, uint32_t size, bool is_dir, void *ctx), void *ctx);

/* ---- APFS ---- */

struct mem_dev {
	const uint8_t *base;
	uint64_t       length;
};

static int
mem_read(void *ctx, uint64_t off, void *buf, size_t len)
{
	struct mem_dev *m = ctx;

	if (off > m->length || len > m->length - off) {
		return EIO;
	}
	memcpy(buf, m->base + off, len);
	return 0;
}

static LCK_GRP_DECLARE(image_lck_grp, "redwood_image");
static LCK_MTX_DECLARE(image_lock, &image_lck_grp);    /* kept[]: the drivers start beside each other */
static struct {
	int       disk;
	char      path[96];
	uint8_t  *data;
	uint64_t  size;
} kept[128];

static const uint8_t *
apfs_file(int disk, const uint8_t *base, uint64_t length, const char *dir, const char *name, uint64_t *size)
{
	struct mem_dev m = { .base = base, .length = length };
	struct apfs_dev dev = { .ctx = &m, .size = length, .read = mem_read, .read_data = mem_read };
	struct apfs_nx *nx = NULL;
	struct apfs_vol *vol = NULL;
	struct apfs_inode ino;
	struct apfs_cfile cf;
	char path[96];
	uint64_t id = 0, fsize = 0, off = 0;
	uint8_t dt = 0, *data = NULL;
	uint32_t i;
	int error;

	if (length < 4096 || memcmp(base + 32, "NXSB", 4) != 0) {
		return NULL;
	}
	snprintf(path, sizeof(path), "/%s/%s", dir, name);
	lck_mtx_lock(&image_lock);
	for (i = 0; i < sizeof(kept) / sizeof(kept[0]) && kept[i].data != NULL; i++) {
		if (kept[i].disk == disk && strcmp(kept[i].path, path) == 0) {
			*size = kept[i].size;
			lck_mtx_unlock(&image_lock);
			return kept[i].data;
		}
	}
	nx = kalloc_type(struct apfs_nx, Z_WAITOK | Z_ZERO);
	vol = kalloc_type(struct apfs_vol, Z_WAITOK | Z_ZERO);
	if (nx == NULL || vol == NULL) {
		goto out;
	}
	if (apfs_nx_open(nx, &dev) != 0) {
		kfree_type(struct apfs_nx, nx);
		nx = NULL;
		goto out;
	}
	error = ENOENT;
	for (uint32_t v = 0; v < APFS_NX_MAX_FILE_SYSTEMS && error != 0; v++) {
		if (nx->fs_oid[v] != 0 && apfs_vol_open(nx, v, vol) == 0) {
			error = apfs_path_lookup(vol, path, &id, &dt);
		}
	}
	if (error == 0) {
		error = apfs_inode_get(vol, id, &ino);
	}
	if (error == 0 && (ino.mode & APFS_S_IFMT) != APFS_S_IFREG) {
		error = EISDIR;
	}
	if (error == 0) {
		error = apfs_inode_size(vol, &ino, &fsize);
	}
	if (error == 0 && (fsize == 0 || fsize > 256 * 1024 * 1024)) {
		error = EFBIG;
	}
	if (error == 0) {
		uint64_t addr = 0;

		/* in one piece as it is: where it lies, no copy */
		if (apfs_file_in_place(vol, &ino, &addr) == 0 && addr <= length / nx->block_size &&
		    fsize <= length - addr * nx->block_size) {
			apfs_nx_close(nx);
			*size = fsize;
			data = __DECONST(uint8_t *, base) + addr * nx->block_size;
			goto out;
		}
		if (i == sizeof(kept) / sizeof(kept[0])) {
			printf("redwood_image: %s of /dev/md%d: kept %lu files already, no room for a copy of another\n", path, disk,
			    (unsigned long)i);
			error = ENOSPC;
		}
	}
	if (error == 0) {
		data = kalloc_data((vm_size_t)fsize, Z_WAITOK);
		error = data == NULL ? ENOMEM : 0;
	}
	memset(&cf, 0, sizeof(cf));
	cf.held = APFS_NO_PIECE;
	while (error == 0 && off < fsize) {
		size_t got = 0;

		error = apfs_read_file(vol, &ino, &cf, off, data + off, (size_t)(fsize - off), &got);
		if (error == 0 && got == 0) {
			error = EIO;
		}
		off += got;
	}
	apfs_cfile_fini(&cf);
	apfs_nx_close(nx);
	if (error == 0) {
		kept[i].disk = disk;
		strlcpy(kept[i].path, path, sizeof(kept[i].path));
		kept[i].size = fsize;
		kept[i].data = data;            /* (last: a reader of the table sees all of it or none) */
		*size = fsize;
	} else if (data != NULL) {
		kfree_data(data, (vm_size_t)fsize);
		data = NULL;
	}
out:
	lck_mtx_unlock(&image_lock);
	if (vol != NULL) {
		kfree_type(struct apfs_vol, vol);
	}
	if (nx != NULL) {
		kfree_type(struct apfs_nx, nx);
	}
	return data;
}

/* ---- UFS modem_b / modem_a FAT16 read-only firmware fallback (/image, /image/peach) ---- */

extern int redwood_ufs_read_named(const char *name, uint64_t offset, void *buf, uint64_t len);

static bool     fat_probed, fat_ready;
static char     fat_part_name[16];
static uint32_t fat_bps, fat_csz, fat_entries;
static uint64_t fat_data_off;
static uint16_t *fat_table;
static uint8_t  *fat_image_dir, *fat_peach_dir;
static size_t   fat_image_dir_len, fat_peach_dir_len;

static inline uint16_t
fat_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static inline uint32_t
fat_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static char
fat_lower(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static bool
fat_name_eq(const char *a, const char *b)
{
	while (*a != 0 && *b != 0) {
		if (fat_lower(*a) != fat_lower(*b)) {
			return false;
		}
		a++;
		b++;
	}
	return *a == 0 && *b == 0;
}

static uint8_t *
fat_read_chain(uint16_t first_clus, uint32_t want_bytes, bool is_dir, size_t *out_len)
{
	uint32_t cap = is_dir ? 0 : want_bytes;
	uint8_t *buf = NULL;
	size_t pos = 0;
	uint16_t cur = first_clus;
	uint32_t guard = 0;

	if (first_clus < 2 || first_clus >= fat_entries) {
		return NULL;
	}
	if (is_dir) {
		uint16_t scan = first_clus;
		uint32_t clusters = 0;
		while (scan >= 2 && scan < 0xfff8U && scan < fat_entries && clusters < 256U) {
			clusters++;
			scan = fat_table[scan];
		}
		if (clusters == 0) {
			return NULL;
		}
		cap = clusters * fat_csz;
	} else if (cap == 0 || cap > (64U << 20)) {
		return NULL;
	}
	buf = kalloc_data((vm_size_t)cap, Z_WAITOK);
	if (buf == NULL) {
		return NULL;
	}
	while (cur >= 2 && cur < 0xfff8U && cur < fat_entries && pos < cap && guard++ < 65536U) {
		uint16_t run_start = cur;
		uint32_t run_clus = 1;

		cur = fat_table[cur];
		while (pos + (size_t)run_clus * fat_csz < cap && run_clus < 256U &&
		    cur == (uint16_t)(run_start + run_clus) && cur < 0xfff8U && cur < fat_entries) {
			run_clus++;
			cur = fat_table[cur];
		}
		uint64_t byte_off = fat_data_off + (uint64_t)(run_start - 2U) * fat_csz;
		size_t take = (size_t)run_clus * fat_csz;
		if (pos + take > cap) {
			take = cap - pos;
		}
		if (redwood_ufs_read_named(fat_part_name, byte_off, buf + pos, take) != 0) {
			kfree_data(buf, (vm_size_t)cap);
			return NULL;
		}
		pos += take;
	}
	if (!is_dir && pos < cap) {
		kfree_data(buf, (vm_size_t)cap);
		return NULL;
	}
	*out_len = cap;
	return buf;
}

struct fat_find_ctx {
	const char *want;
	bool        want_dir;
	bool        found;
	uint32_t    clus;
	uint32_t    size;
};

static int
fat_dir_walk_buf(const uint8_t *dir_buf, size_t dir_len, bool is_fat32,
    int (*cb)(const char *name, uint32_t size, bool is_dir, uint32_t clus, void *ctx), void *ctx)
{
	static const uint8_t lfn_offs[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
	char lfn[260];
	bool have_lfn = false;

	if (dir_buf == NULL || dir_len < 32U || cb == NULL) {
		return ENOENT;
	}
	memset(lfn, 0, sizeof(lfn));
	for (size_t off = 0; off + 32U <= dir_len; off += 32U) {
		const uint8_t *e = dir_buf + off;
		uint8_t attr = e[11];

		if (e[0] == 0x00) {
			break;
		}
		if (e[0] == 0xe5) {
			have_lfn = false;
			continue;
		}
		if (attr == 0x0f) {
			uint32_t ord = e[0] & 0x1fU;
			if ((e[0] & 0x40U) != 0) {
				memset(lfn, 0, sizeof(lfn));
			}
			if (ord >= 1U && ord <= 19U) {
				uint32_t base = (ord - 1U) * 13U;
				for (uint32_t k = 0; k < 13U && base + k < sizeof(lfn) - 1U; k++) {
					uint16_t ch = fat_le16(e + lfn_offs[k]);
					if (ch == 0 || ch == 0xffffU) {
						lfn[base + k] = 0;
						break;
					}
					lfn[base + k] = ch < 0x80U ? (char)ch : '?';
				}
				have_lfn = true;
			}
			continue;
		}
		if ((attr & 0x08U) != 0) {
			have_lfn = false;
			continue;
		}
		char sfn[16];
		unsigned p = 0;
		for (unsigned k = 0; k < 8U && e[k] != ' '; k++) {
			sfn[p++] = fat_lower((char)e[k]);
		}
		if (e[8] != ' ') {
			sfn[p++] = '.';
			for (unsigned k = 8U; k < 11U && e[k] != ' '; k++) {
				sfn[p++] = fat_lower((char)e[k]);
			}
		}
		sfn[p] = 0;
		const char *cand = (have_lfn && lfn[0] != 0) ? lfn : sfn;
		bool is_dir = (attr & 0x10U) != 0;
		uint32_t fsize = fat_le32(e + 28);
		uint32_t clus = (uint32_t)fat_le16(e + 26);
		if (is_fat32) {
			clus |= ((uint32_t)fat_le16(e + 20) << 16);
		}
		have_lfn = false;

		int rc = cb(cand, fsize, is_dir, clus, ctx);
		if (rc != 0) {
			return rc;
		}
	}
	return 0;
}

static int
fat_find_cb(const char *name, uint32_t size, bool is_dir, uint32_t clus, void *vctx)
{
	struct fat_find_ctx *ctx = vctx;

	if (is_dir == ctx->want_dir && fat_name_eq(name, ctx->want)) {
		ctx->found = true;
		ctx->clus = clus;
		ctx->size = size;
		return 1;
	}
	return 0;
}

static bool
fat_dir_find_ex(const uint8_t *dir_buf, size_t dir_len, const char *want, bool want_dir, bool is_fat32, uint32_t *out_clus, uint32_t *out_size)
{
	struct fat_find_ctx ctx = { .want = want, .want_dir = want_dir, .found = false, .clus = 0, .size = 0 };

	(void)fat_dir_walk_buf(dir_buf, dir_len, is_fat32, fat_find_cb, &ctx);
	if (!ctx.found) {
		return false;
	}
	*out_clus = ctx.clus;
	*out_size = ctx.size;
	return true;
}

static bool
fat_dir_find(const uint8_t *dir_buf, size_t dir_len, const char *want, bool want_dir, uint16_t *out_clus, uint32_t *out_size)
{
	uint32_t clus = 0;

	if (!fat_dir_find_ex(dir_buf, dir_len, want, want_dir, false, &clus, out_size)) {
		return false;
	}
	*out_clus = (uint16_t)clus;
	return true;
}

struct fat_iter_wrap {
	int (*cb)(const char *name, uint32_t size, bool is_dir, void *ctx);
	void *ctx;
};

static int
fat_iter_cb(const char *name, uint32_t size, bool is_dir, __unused uint32_t clus, void *vctx)
{
	struct fat_iter_wrap *w = vctx;

	if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) {
		return 0;
	}
	return w->cb(name, size, is_dir, w->ctx);
}

static int
fat_dir_iter_buf(const uint8_t *dir_buf, size_t dir_len, int (*cb)(const char *name, uint32_t size, bool is_dir, void *ctx), void *ctx)
{
	struct fat_iter_wrap w = { .cb = cb, .ctx = ctx };

	if (cb == NULL) {
		return EINVAL;
	}
	return fat_dir_walk_buf(dir_buf, dir_len, false, fat_iter_cb, &w);
}

static void
fat_init_locked(void)
{
	static const char *const candidates[] = { "modem_b", "modem_a" };
	uint8_t bpb[512];

	if (fat_probed) {
		return;
	}
	fat_probed = true;
	for (unsigned c = 0; c < sizeof(candidates) / sizeof(candidates[0]); c++) {
		uint32_t bps, spc, res, nfats, rde, spf, root_sz, fat_bytes;
		uint64_t fat_off, root_off;
		uint8_t *root_buf = NULL;
		uint16_t img_clus = 0, peach_clus = 0;
		uint32_t dummy_sz = 0;

		if (redwood_ufs_read_named(candidates[c], 0, bpb, sizeof(bpb)) != 0) {
			continue;
		}
		bps = fat_le16(bpb + 11);
		spc = bpb[13];
		res = fat_le16(bpb + 14);
		nfats = bpb[16];
		rde = fat_le16(bpb + 17);
		spf = fat_le16(bpb + 22);
		if (bpb[510] != 0x55 || bpb[511] != 0xaa || bps < 512 || bps > 16384 || (bps & (bps - 1)) != 0 ||
		    spc == 0 || res == 0 || nfats == 0 || rde == 0 || spf == 0 || spf * bps > (2U << 20)) {
			continue;
		}
		strlcpy(fat_part_name, candidates[c], sizeof(fat_part_name));
		fat_bps = bps;
		fat_csz = bps * spc;
		fat_off = (uint64_t)res * bps;
		fat_bytes = spf * bps;
		fat_entries = fat_bytes / 2U;
		root_off = fat_off + (uint64_t)nfats * fat_bytes;
		root_sz = rde * 32U;
		fat_data_off = root_off + (((uint64_t)root_sz + bps - 1ULL) / bps) * bps;

		fat_table = kalloc_data((vm_size_t)fat_bytes, Z_WAITOK);
		root_buf = kalloc_data((vm_size_t)root_sz, Z_WAITOK);
		if (fat_table == NULL || root_buf == NULL ||
		    redwood_ufs_read_named(fat_part_name, fat_off, fat_table, fat_bytes) != 0 ||
		    redwood_ufs_read_named(fat_part_name, root_off, root_buf, root_sz) != 0) {
			if (fat_table != NULL) {
				kfree_data(fat_table, (vm_size_t)fat_bytes);
				fat_table = NULL;
			}
			if (root_buf != NULL) {
				kfree_data(root_buf, (vm_size_t)root_sz);
			}
			continue;
		}
		if (fat_dir_find(root_buf, root_sz, "image", true, &img_clus, &dummy_sz)) {
			fat_image_dir = fat_read_chain(img_clus, 0, true, &fat_image_dir_len);
			if (fat_image_dir != NULL &&
			    fat_dir_find(fat_image_dir, fat_image_dir_len, "peach", true, &peach_clus, &dummy_sz)) {
				fat_peach_dir = fat_read_chain(peach_clus, 0, true, &fat_peach_dir_len);
			}
		}
		kfree_data(root_buf, (vm_size_t)root_sz);
		if (fat_image_dir != NULL) {
			fat_ready = true;
			printf("redwood_image: FAT16 firmware source /dev/rufs_%s ready (bps=%u csz=%u image_dir=%zu peach_dir=%zu)\n",
			    fat_part_name, fat_bps, fat_csz, fat_image_dir_len, fat_peach_dir_len);
			return;
		}
		kfree_data(fat_table, (vm_size_t)fat_bytes);
		fat_table = NULL;
	}
}

static const uint8_t *
ufs_modem_fat_file(const char *name, uint64_t *size)
{
	char path[96];
	uint16_t clus = 0;
	uint32_t fsize = 0, i;
	size_t got = 0;
	uint8_t *data = NULL;

	snprintf(path, sizeof(path), "/fw/%s", name);
	lck_mtx_lock(&image_lock);
	for (i = 0; i < sizeof(kept) / sizeof(kept[0]) && kept[i].data != NULL; i++) {
		if (kept[i].disk == -2 && strcmp(kept[i].path, path) == 0) {
			*size = kept[i].size;
			lck_mtx_unlock(&image_lock);
			return kept[i].data;
		}
	}
	fat_init_locked();
	if (fat_ready && i < sizeof(kept) / sizeof(kept[0])) {
		if (fat_dir_find(fat_image_dir, fat_image_dir_len, name, false, &clus, &fsize) ||
		    fat_dir_find(fat_peach_dir, fat_peach_dir_len, name, false, &clus, &fsize)) {
			if (fsize > 0 && fsize <= (64U << 20)) {
				data = fat_read_chain(clus, fsize, false, &got);
				if (data != NULL) {
					kept[i].disk = -2;
					strlcpy(kept[i].path, path, sizeof(kept[i].path));
					kept[i].size = fsize;
					kept[i].data = data;
					*size = fsize;
				}
			}
		}
	}
	lck_mtx_unlock(&image_lock);
	return data;
}

const uint8_t *
redwood_image_file(const char *dir, const char *name, uint64_t *size, int *disk_out)
{
	for (int disk = 1; disk >= 0; disk--) {
		vm_offset_t base = 0;
		uint64_t length = 0;
		const uint8_t *data;
		dev_t dev = mdevlookup(disk);

		if (dev == (dev_t)-1 || mdevgetkernelrange(dev, &base, &length) != 0) {
			continue;
		}
		data = apfs_file(disk, (const uint8_t *)base, length, dir, name, size);
		if (data != NULL) {
			if (disk_out != NULL) {
				*disk_out = disk;
			}
			return data;
		}
	}
	if (dir != NULL && strcmp(dir, "fw") == 0 && name != NULL) {
		const uint8_t *data = ufs_modem_fat_file(name, size);
		if (data != NULL) {
			if (disk_out != NULL) {
				*disk_out = -2;
			}
			return data;
		}
	}
	return NULL;
}

/*
 * ---- 256 KiB chunked read-only streaming API over UFS modem_b/modem_a FAT16 ----
 *
 * Unlike redwood_image_file(), this path never inserts into kept[128] and never
 * pins an entire firmware segment in kernel heap memory (preventing kept[]
 * exhaustion and ~70.7 MiB permanent heap retention when loading/probing MPSS).
 * Strictly read-only: only reads LUN 4 modem_b/modem_a through redwood_ufs_read_named().
 */

#define REDWOOD_MODEM_STREAM_CHUNK      (256U << 10)    /* 256 KiB per UFS read run */
#define REDWOOD_MODEM_STREAM_MAX_FILE   (256U << 20)    /* 256 MiB hard sanity cap */

struct redwood_fat_stream {
	uint16_t first_clus;
	uint16_t cur_clus;
	uint32_t cur_index;     /* cluster step index corresponding to cur_clus */
	uint32_t size;          /* file size in bytes */
	uint32_t max_clusters;  /* ceiling(size / fat_csz), loop guard against cyclic FAT chains */
};

static bool
fat_part_is_modem_ro(void)
{
	return fat_ready && fat_csz != 0 && fat_table != NULL &&
	       (strcmp(fat_part_name, "modem_b") == 0 || strcmp(fat_part_name, "modem_a") == 0);
}

static bool
fat_ensure_ready(void)
{
	bool ok;

	lck_mtx_lock(&image_lock);
	fat_init_locked();
	ok = fat_part_is_modem_ro();
	lck_mtx_unlock(&image_lock);
	return ok;
}

int
redwood_modem_fat_info(char *part_out, size_t part_cap, uint32_t *bps_out, uint32_t *csz_out, uint32_t *entries_out)
{
	if (!fat_ensure_ready()) {
		return ENOENT;
	}
	if (part_out != NULL && part_cap != 0) {
		strlcpy(part_out, fat_part_name, part_cap);
	}
	if (bps_out != NULL) {
		*bps_out = fat_bps;
	}
	if (csz_out != NULL) {
		*csz_out = fat_csz;
	}
	if (entries_out != NULL) {
		*entries_out = fat_entries;
	}
	return 0;
}

int
redwood_modem_fat_stat(const char *name, uint64_t *size_out)
{
	uint16_t clus = 0;
	uint32_t fsize = 0;

	if (name == NULL || name[0] == '\0') {
		return EINVAL;
	}
	if (!fat_ensure_ready()) {
		return ENOENT;
	}
	if (!fat_dir_find(fat_image_dir, fat_image_dir_len, name, false, &clus, &fsize) &&
	    !fat_dir_find(fat_peach_dir, fat_peach_dir_len, name, false, &clus, &fsize)) {
		return ENOENT;
	}
	if (size_out != NULL) {
		*size_out = fsize;
	}
	return 0;
}

int
redwood_modem_fat_iter(int (*cb)(const char *name, uint32_t size, bool is_dir, void *ctx), void *ctx)
{
	if (cb == NULL) {
		return EINVAL;
	}
	if (!fat_ensure_ready()) {
		return ENOENT;
	}
	/* fat_image_dir is immutable once fat_ready becomes true; iterate unlocked so callbacks cannot deadlock. */
	return fat_dir_iter_buf(fat_image_dir, fat_image_dir_len, cb, ctx);
}

int
redwood_modem_fat_open(const char *name, void **handle_out, uint64_t *size_out)
{
	struct redwood_fat_stream *s;
	uint16_t clus = 0;
	uint32_t fsize = 0;

	if (name == NULL || name[0] == '\0' || handle_out == NULL) {
		return EINVAL;
	}
	*handle_out = NULL;
	if (!fat_ensure_ready()) {
		return ENOENT;
	}
	if (!fat_dir_find(fat_image_dir, fat_image_dir_len, name, false, &clus, &fsize) &&
	    !fat_dir_find(fat_peach_dir, fat_peach_dir_len, name, false, &clus, &fsize)) {
		return ENOENT;
	}
	if (fsize > REDWOOD_MODEM_STREAM_MAX_FILE) {
		return EFBIG;
	}
	if (fsize > 0 && (clus < 2 || clus >= fat_entries)) {
		return EIO;
	}
	s = kalloc_type(struct redwood_fat_stream, Z_WAITOK | Z_ZERO);
	if (s == NULL) {
		return ENOMEM;
	}
	s->first_clus = clus;
	s->cur_clus = clus;
	s->cur_index = 0;
	s->size = fsize;
	s->max_clusters = fsize == 0 ? 0 : (uint32_t)(((uint64_t)fsize + fat_csz - 1ULL) / fat_csz);
	if (s->max_clusters > fat_entries) {
		kfree_type(struct redwood_fat_stream, s);
		return EIO;
	}
	*handle_out = s;
	if (size_out != NULL) {
		*size_out = fsize;
	}
	return 0;
}

int
redwood_modem_fat_read(void *handle, uint64_t offset, void *buf, size_t len, size_t *got_out)
{
	struct redwood_fat_stream *s = handle;
	uint8_t *dst = buf;
	size_t want, done = 0;
	uint32_t target_idx, max_run_clus;

	if (got_out != NULL) {
		*got_out = 0;
	}
	if (s == NULL || (buf == NULL && len != 0)) {
		return EINVAL;
	}
	if (!fat_part_is_modem_ro()) {
		return ENXIO;
	}
	if (offset > s->size) {
		return EINVAL;
	}
	if (len == 0 || offset == s->size) {
		return 0;
	}
	want = len;
	if (want > (size_t)(s->size - offset)) {
		want = (size_t)(s->size - offset);
	}
	target_idx = (uint32_t)(offset / fat_csz);
	if (target_idx >= s->max_clusters) {
		return EINVAL;
	}
	if (target_idx < s->cur_index) {
		s->cur_clus = s->first_clus;
		s->cur_index = 0;
	}
	while (s->cur_index < target_idx) {
		if (s->cur_clus < 2 || s->cur_clus >= 0xfff8U || s->cur_clus >= fat_entries) {
			return EIO;
		}
		s->cur_clus = fat_table[s->cur_clus];
		s->cur_index++;
	}
	max_run_clus = REDWOOD_MODEM_STREAM_CHUNK / fat_csz;
	if (max_run_clus == 0) {
		max_run_clus = 1;
	}
	while (done < want) {
		uint32_t in_clus = (uint32_t)((offset + done) % fat_csz);
		uint16_t run_start;
		uint32_t run_clus = 1;
		size_t remain = want - done;
		size_t take;
		uint64_t byte_off;
		int err;

		if (s->cur_index >= s->max_clusters || s->cur_clus < 2 || s->cur_clus >= 0xfff8U || s->cur_clus >= fat_entries) {
			return EIO;
		}
		run_start = s->cur_clus;
		if (in_clus != 0) {
			/* Finish the unaligned head of the current cluster; next iteration runs aligned. */
			take = fat_csz - in_clus;
			if (take > remain) {
				take = remain;
			}
			if (take > REDWOOD_MODEM_STREAM_CHUNK) {
				take = REDWOOD_MODEM_STREAM_CHUNK;
			}
			byte_off = fat_data_off + (uint64_t)(run_start - 2U) * fat_csz + in_clus;
			err = redwood_ufs_read_named(fat_part_name, byte_off, dst + done, take);
			if (err != 0) {
				return err;
			}
			done += take;
			if (in_clus + take == fat_csz) {
				s->cur_clus = fat_table[run_start];
				s->cur_index++;
			}
		} else {
			/* Cluster-aligned: coalesce contiguous clusters up to 256 KiB per UFS read. */
			uint16_t next_clus = fat_table[run_start];
			size_t chunk_cap = remain < REDWOOD_MODEM_STREAM_CHUNK ? remain : REDWOOD_MODEM_STREAM_CHUNK;

			while ((size_t)run_clus * fat_csz < chunk_cap && run_clus < max_run_clus &&
			    s->cur_index + run_clus < s->max_clusters &&
			    (uint32_t)next_clus == (uint32_t)run_start + run_clus &&
			    next_clus < 0xfff8U && next_clus < fat_entries) {
				run_clus++;
				next_clus = fat_table[next_clus];
			}
			take = (size_t)run_clus * fat_csz;
			if (take > chunk_cap) {
				take = chunk_cap;
			}
			byte_off = fat_data_off + (uint64_t)(run_start - 2U) * fat_csz;
			err = redwood_ufs_read_named(fat_part_name, byte_off, dst + done, take);
			if (err != 0) {
				return err;
			}
			done += take;
			if (take == (size_t)run_clus * fat_csz) {
				s->cur_clus = next_clus;
				s->cur_index += run_clus;
			} else {
				/* Stopped inside the last cluster of the run; advance cursor to that cluster. */
				uint32_t full_clus = (uint32_t)(take / fat_csz);
				s->cur_clus = (uint16_t)(run_start + full_clus);
				s->cur_index += full_clus;
			}
		}
	}
	if (got_out != NULL) {
		*got_out = done;
	}
	return 0;
}

void
redwood_modem_fat_close(void *handle)
{
	struct redwood_fat_stream *s = handle;

	if (s != NULL) {
		kfree_type(struct redwood_fat_stream, s);
	}
}

/*
 * ---- UFS bluetooth_b / bluetooth_a FAT12/FAT16/FAT32 read-only firmware survey ----
 *
 * Strictly read-only access to LUN 4 bluetooth_b (fallback bluetooth_a) through
 * redwood_ufs_read_named(). Supports FAT12, FAT16, and FAT32 per Microsoft FAT spec
 * because Qualcomm BTFM.bin partitions are often small enough (< 4085 clusters) to
 * use FAT12 or FAT16. Occupies 0 bytes of stage2 ramdisk.
 */

static bool     bt_fat_probed, bt_fat_ready, bt_fat_has_image_dir;
static char     bt_fat_part_name[16];
static uint32_t bt_fat_bits, bt_fat_bps, bt_fat_csz, bt_fat_entries, bt_fat_bytes;
static uint64_t bt_fat_data_off;
static uint8_t  *bt_fat_raw;
static uint8_t  *bt_fat_dir_buf;
static size_t   bt_fat_dir_len;

static bool
bt_fat_part_is_ro(void)
{
	return bt_fat_ready && bt_fat_csz != 0 && bt_fat_raw != NULL && bt_fat_dir_buf != NULL &&
	       (strcmp(bt_fat_part_name, "bluetooth_b") == 0 || strcmp(bt_fat_part_name, "bluetooth_a") == 0);
}

static uint32_t __attribute__((minsize))
bt_fat_next(uint32_t clus)
{
	if (bt_fat_raw == NULL || clus < 2U) {
		return 0x0fffffffU;
	}
	if (bt_fat_bits == 12U) {
		uint32_t byte_off = clus + (clus >> 1);
		uint32_t raw, val;

		if (byte_off + 1U >= bt_fat_bytes) {
			return 0x0fffffffU;
		}
		raw = (uint32_t)bt_fat_raw[byte_off] | ((uint32_t)bt_fat_raw[byte_off + 1U] << 8);
		val = (clus & 1U) ? (raw >> 4) : (raw & 0xfffU);
		return val >= 0xff8U ? 0x0fffffffU : val;
	}
	if (bt_fat_bits == 16U) {
		uint32_t byte_off = clus * 2U;
		uint32_t val;

		if (byte_off + 1U >= bt_fat_bytes) {
			return 0x0fffffffU;
		}
		val = fat_le16(bt_fat_raw + byte_off);
		return val >= 0xfff8U ? 0x0fffffffU : val;
	}
	{
		uint32_t byte_off = clus * 4U;
		uint32_t val;

		if (byte_off + 3U >= bt_fat_bytes) {
			return 0x0fffffffU;
		}
		val = fat_le32(bt_fat_raw + byte_off) & 0x0fffffffU;
		return val >= 0x0ffffff8U ? 0x0fffffffU : val;
	}
}

static uint8_t * __attribute__((minsize))
bt_fat_read_dir_chain(uint32_t first_clus, size_t *out_len)
{
	uint32_t scan = first_clus, clusters = 0, cur = first_clus, guard = 0;
	uint32_t cap;
	uint8_t *buf;
	size_t pos = 0;

	if (first_clus < 2U || first_clus >= bt_fat_entries || bt_fat_csz == 0) {
		return NULL;
	}
	while (scan >= 2U && scan < bt_fat_entries && clusters < 256U) {
		clusters++;
		scan = bt_fat_next(scan);
	}
	if (clusters == 0 || (uint64_t)clusters * bt_fat_csz > (4U << 20)) {
		return NULL;
	}
	cap = clusters * bt_fat_csz;
	buf = kalloc_data((vm_size_t)cap, Z_WAITOK);
	if (buf == NULL) {
		return NULL;
	}
	while (cur >= 2U && cur < bt_fat_entries && pos < cap && guard++ < 256U) {
		uint32_t run_start = cur;
		uint32_t run_clus = 1U;
		uint64_t byte_off;
		size_t take;

		cur = bt_fat_next(cur);
		while (pos + (size_t)run_clus * bt_fat_csz < cap && run_clus < 64U &&
		    cur == run_start + run_clus && cur < bt_fat_entries) {
			run_clus++;
			cur = bt_fat_next(cur);
		}
		byte_off = bt_fat_data_off + (uint64_t)(run_start - 2U) * bt_fat_csz;
		take = (size_t)run_clus * bt_fat_csz;
		if (pos + take > cap) {
			take = cap - pos;
		}
		if (redwood_ufs_read_named(bt_fat_part_name, byte_off, buf + pos, take) != 0) {
			kfree_data(buf, (vm_size_t)cap);
			return NULL;
		}
		pos += take;
	}
	if (pos < cap) {
		memset(buf + pos, 0, cap - pos);
	}
	*out_len = cap;
	return buf;
}

static void __attribute__((minsize))
bt_fat_init_locked(void)
{
	static const char *const candidates[] = { "bluetooth_b", "bluetooth_a" };
	uint8_t bpb[512];

	if (bt_fat_probed) {
		return;
	}
	bt_fat_probed = true;
	for (unsigned c = 0; c < sizeof(candidates) / sizeof(candidates[0]); c++) {
		uint32_t bps, spc, res, nfats, rde, tot16, spf16, tot32, spf32, spf, tot_sec;
		uint32_t root_sec, first_data_sec, data_sec, clusters, fat_bytes, bits;
		uint64_t fat_off, root_off;
		uint8_t *root_buf = NULL;
		size_t root_len = 0;
		uint32_t img_clus = 0, dummy_sz = 0;
		int err;

		err = redwood_ufs_read_named(candidates[c], 0, bpb, sizeof(bpb));
		if (err != 0) {
			printf("redwood_image: BT /dev/rufs_%s BPB err=%d\n", candidates[c], err);
			continue;
		}
		bps = fat_le16(bpb + 11);
		spc = bpb[13];
		res = fat_le16(bpb + 14);
		nfats = bpb[16];
		rde = fat_le16(bpb + 17);
		tot16 = fat_le16(bpb + 19);
		spf16 = fat_le16(bpb + 22);
		tot32 = fat_le32(bpb + 32);
		spf32 = fat_le32(bpb + 36);
		spf = spf16 != 0 ? spf16 : spf32;
		tot_sec = tot16 != 0 ? tot16 : tot32;

		if (bpb[510] != 0x55 || bpb[511] != 0xaa || bps < 512U || bps > 16384U || (bps & (bps - 1U)) != 0 ||
		    spc == 0 || res == 0 || nfats == 0 || spf == 0 || (uint64_t)spf * bps > (2U << 20)) {
			printf("redwood_image: BT /dev/rufs_%s bad BPB (%02x%02x bps=%u spc=%u spf=%u)\n",
			    candidates[c], (unsigned)bpb[510], (unsigned)bpb[511], bps, spc, spf);
			continue;
		}
		root_sec = (rde * 32U + bps - 1U) / bps;
		first_data_sec = res + nfats * spf + root_sec;
		if (tot_sec > first_data_sec) {
			data_sec = tot_sec - first_data_sec;
			clusters = data_sec / spc;
			if (spf16 == 0 && rde == 0) {
				bits = 32U;
			} else if (clusters < 4085U) {
				bits = 12U;
			} else if (clusters < 65525U) {
				bits = 16U;
			} else {
				bits = 32U;
			}
		} else {
			bits = (spf16 == 0 && rde == 0) ? 32U : 16U;
			clusters = 0;
		}

		fat_off = (uint64_t)res * bps;
		fat_bytes = spf * bps;
		root_off = fat_off + (uint64_t)nfats * fat_bytes;

		strlcpy(bt_fat_part_name, candidates[c], sizeof(bt_fat_part_name));
		bt_fat_bits = bits;
		bt_fat_bps = bps;
		bt_fat_csz = bps * spc;
		bt_fat_bytes = fat_bytes;
		bt_fat_entries = (bits == 12U) ? ((fat_bytes * 2U) / 3U) :
		    (bits == 16U) ? (fat_bytes / 2U) : (fat_bytes / 4U);
		if (clusters != 0 && clusters + 2U < bt_fat_entries) {
			bt_fat_entries = clusters + 2U;
		}
		bt_fat_data_off = root_off + (uint64_t)root_sec * bps;

		bt_fat_raw = kalloc_data((vm_size_t)fat_bytes, Z_WAITOK);
		if (bt_fat_raw == NULL || redwood_ufs_read_named(bt_fat_part_name, fat_off, bt_fat_raw, fat_bytes) != 0) {
			if (bt_fat_raw != NULL) {
				kfree_data(bt_fat_raw, (vm_size_t)fat_bytes);
				bt_fat_raw = NULL;
			}
			continue;
		}

		if (bits == 32U && rde == 0) {
			uint32_t root_clus = fat_le32(bpb + 44) & 0x0fffffffU;
			root_buf = bt_fat_read_dir_chain(root_clus, &root_len);
		} else {
			uint32_t root_sz = rde * 32U;
			if (root_sz >= 32U && root_sz <= (2U << 20)) {
				root_buf = kalloc_data((vm_size_t)root_sz, Z_WAITOK);
				if (root_buf != NULL && redwood_ufs_read_named(bt_fat_part_name, root_off, root_buf, root_sz) == 0) {
					root_len = root_sz;
				} else if (root_buf != NULL) {
					kfree_data(root_buf, (vm_size_t)root_sz);
					root_buf = NULL;
				}
			}
		}
		if (root_buf == NULL) {
			kfree_data(bt_fat_raw, (vm_size_t)fat_bytes);
			bt_fat_raw = NULL;
			continue;
		}

		if (fat_dir_find_ex(root_buf, root_len, "image", true, bits == 32U, &img_clus, &dummy_sz)) {
			bt_fat_dir_buf = bt_fat_read_dir_chain(img_clus, &bt_fat_dir_len);
			if (bt_fat_dir_buf != NULL) {
				bt_fat_has_image_dir = true;
				kfree_data(root_buf, (vm_size_t)root_len);
			}
		}
		if (bt_fat_dir_buf == NULL) {
			bt_fat_has_image_dir = false;
			bt_fat_dir_buf = root_buf;
			bt_fat_dir_len = root_len;
		}
		bt_fat_ready = true;
		printf("redwood_image: BT FAT%u /dev/rufs_%s ready (bps=%u csz=%u %s=%zu)\n",
		    bt_fat_bits, bt_fat_part_name, bt_fat_bps, bt_fat_csz,
		    bt_fat_has_image_dir ? "image" : "root", bt_fat_dir_len);
		return;
	}
}

static bool
bt_fat_ensure_ready(void)
{
	bool ok;

	lck_mtx_lock(&image_lock);
	bt_fat_init_locked();
	ok = bt_fat_part_is_ro();
	lck_mtx_unlock(&image_lock);
	return ok;
}

int
redwood_bt_fat_info(char *part_out, size_t part_cap, uint32_t *fat_bits_out, uint32_t *bps_out, uint32_t *csz_out, uint32_t *entries_out, bool *has_image_dir_out)
{
	if (!bt_fat_ensure_ready()) {
		return ENOENT;
	}
	if (part_out != NULL && part_cap != 0) {
		strlcpy(part_out, bt_fat_part_name, part_cap);
	}
	if (fat_bits_out != NULL) {
		*fat_bits_out = bt_fat_bits;
	}
	if (bps_out != NULL) {
		*bps_out = bt_fat_bps;
	}
	if (csz_out != NULL) {
		*csz_out = bt_fat_csz;
	}
	if (entries_out != NULL) {
		*entries_out = bt_fat_entries;
	}
	if (has_image_dir_out != NULL) {
		*has_image_dir_out = bt_fat_has_image_dir;
	}
	return 0;
}

int
redwood_bt_fat_iter(int (*cb)(const char *name, uint32_t size, bool is_dir, void *ctx), void *ctx)
{
	if (cb == NULL) {
		return EINVAL;
	}
	if (!bt_fat_ensure_ready()) {
		return ENOENT;
	}
	return fat_dir_iter_buf(bt_fat_dir_buf, bt_fat_dir_len, cb, ctx);
}

int
redwood_bt_fat_iter_subdir(const char *subdir, int (*cb)(const char *name, uint32_t size, bool is_dir, void *ctx), void *ctx)
{
	uint32_t clus = 0, dummy_sz = 0;
	uint8_t *sub_buf;
	size_t sub_len = 0;
	int rc;

	if (subdir == NULL || subdir[0] == '\0' || cb == NULL) {
		return EINVAL;
	}
	if (!bt_fat_ensure_ready()) {
		return ENOENT;
	}
	if (!fat_dir_find_ex(bt_fat_dir_buf, bt_fat_dir_len, subdir, true, bt_fat_bits == 32U, &clus, &dummy_sz)) {
		return ENOENT;
	}
	sub_buf = bt_fat_read_dir_chain(clus, &sub_len);
	if (sub_buf == NULL) {
		return EIO;
	}
	rc = fat_dir_iter_buf(sub_buf, sub_len, cb, ctx);
	kfree_data(sub_buf, (vm_size_t)sub_len);
	return rc;
}
