/*
 * hakios_nx789j_tftp.c -- QRTR TFTP file server (svc 4096) & read-only FAT16 path reader
 *
 * Clean-room implementation for SM8750 MPSS (NX789J) over QRTR service 4096:
 *   - /readwrite/...          -> bounded ephemeral RAM files (never touches UFS / LUN 5)
 *   - /readonly/firmware/...  -> strictly read-only FAT16 traversal on LUN 4 modem_b/modem_a
 *   - all other paths         -> TFTP ERROR(1, "file not found") + sanitized filename log
 *   - RFC 1350/2347/2348/2349/7440 + Qualcomm rsize/seek/wsize/timeoutms
 *   - Full EAGAIN queuing/retry across OACK, DATA, ACK, and ERROR when GLINK intents stall
 */

#ifdef HAKIOS_TFTP_HOST_TEST
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hakios_nx789j_tftp.h"
#else
#include <kern/kalloc.h>
#include <libkern/libkern.h>
#include <sys/errno.h>
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/hakios_nx789j_tftp.h>
#endif

/* ---- Portable allocation & string helpers (zero FP, kernel & host clean) ---- */

static void *
tftp_alloc(size_t sz)
{
	if (sz == 0) {
		return NULL;
	}
#ifdef HAKIOS_TFTP_HOST_TEST
	return malloc(sz);
#else
	return kalloc_data((vm_size_t)sz, Z_WAITOK);
#endif
}

static void *
tftp_zalloc(size_t sz)
{
	if (sz == 0) {
		return NULL;
	}
#ifdef HAKIOS_TFTP_HOST_TEST
	return calloc(1, sz);
#else
	return kalloc_data((vm_size_t)sz, Z_WAITOK | Z_ZERO);
#endif
}

static void
tftp_free(void *ptr, size_t sz)
{
	if (ptr == NULL || sz == 0) {
		return;
	}
#ifdef HAKIOS_TFTP_HOST_TEST
	(void)sz;
	free(ptr);
#else
	kfree_data(ptr, (vm_size_t)sz);
#endif
}

static size_t
tftp_strlcpy(char *dst, const char *src, size_t cap)
{
	size_t slen = strlen(src);

	if (cap > 0) {
		size_t take = slen >= cap ? cap - 1U : slen;
		if (take > 0) {
			memcpy(dst, src, take);
		}
		dst[take] = '\0';
	}
	return slen;
}

static char
tftp_ascii_lower(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static bool
tftp_str_eq_ci(const char *a, const char *b)
{
	while (*a != '\0' && *b != '\0') {
		if (tftp_ascii_lower(*a) != tftp_ascii_lower(*b)) {
			return false;
		}
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static void
tftp_sanitize(char *dst, size_t cap, const char *src, size_t max_in)
{
	size_t i = 0;

	if (cap == 0) {
		return;
	}
	while (i + 1U < cap && i < max_in && src[i] != '\0') {
		unsigned char c = (unsigned char)src[i];
		dst[i] = (c >= 0x20U && c < 0x7FU) ? (char)c : '?';
		i++;
	}
	dst[i] = '\0';
}

static uint16_t
tftp_le16(const uint8_t *p)
{
	return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t
tftp_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* ============================================================================
 * Read-only FAT16 path reader (multi-level subdirectories, VFAT LFN, 8.3 SFN)
 * ============================================================================ */

#define FAT16_MAX_DIR_CLUSTERS  256U
#define FAT16_MAX_DIR_BYTES     (4U * 1024U * 1024U)
#define FAT16_MAX_DEPTH         16U
#define FAT16_STREAM_CHUNK      (256U * 1024U)

static uint8_t
fat16_sfn_checksum(const uint8_t sfn11[11])
{
	uint8_t sum = 0;

	for (unsigned i = 0; i < 11U; i++) {
		sum = (uint8_t)(((sum & 1U) ? 0x80U : 0U) + (sum >> 1) + sfn11[i]);
	}
	return sum;
}

int
hakios_fat16_init(struct hakios_fat16_vol *vol, hakios_fat16_block_read_fn read_fn, void *read_ctx)
{
	uint8_t bpb[512];
	uint32_t bps, spc, res, nfats, rde, spf, fat_bytes, root_bytes, root_secs;
	uint64_t fat_off, root_off;
	int err;

	if (vol == NULL || read_fn == NULL) {
		return EINVAL;
	}
	memset(vol, 0, sizeof(*vol));

	err = read_fn(read_ctx, 0, bpb, sizeof(bpb));
	if (err != 0) {
		return err;
	}
	bps = tftp_le16(bpb + 11);
	spc = bpb[13];
	res = tftp_le16(bpb + 14);
	nfats = bpb[16];
	rde = tftp_le16(bpb + 17);
	spf = tftp_le16(bpb + 22);

	if (bpb[510] != 0x55U || bpb[511] != 0xAAU ||
	    bps < 512U || bps > 16384U || (bps & (bps - 1U)) != 0U ||
	    spc == 0U || spc > 128U || (spc & (spc - 1U)) != 0U ||
	    res == 0U || nfats == 0U || rde == 0U || spf == 0U ||
	    (uint64_t)spf * (uint64_t)bps > (2ULL << 20)) {
		return EINVAL;
	}

	fat_bytes = spf * bps;
	root_bytes = rde * 32U;
	if (root_bytes < 32U || root_bytes > (2U << 20)) {
		return EINVAL;
	}
	fat_off = (uint64_t)res * (uint64_t)bps;
	root_off = fat_off + (uint64_t)nfats * (uint64_t)fat_bytes;
	root_secs = (root_bytes + bps - 1U) / bps;

	vol->fat_table = (uint16_t *)tftp_alloc(fat_bytes);
	vol->root_dir = (uint8_t *)tftp_alloc(root_bytes);
	if (vol->fat_table == NULL || vol->root_dir == NULL) {
		tftp_free(vol->fat_table, fat_bytes);
		tftp_free(vol->root_dir, root_bytes);
		memset(vol, 0, sizeof(*vol));
		return ENOMEM;
	}
	err = read_fn(read_ctx, fat_off, vol->fat_table, fat_bytes);
	if (err == 0) {
		err = read_fn(read_ctx, root_off, vol->root_dir, root_bytes);
	}
	if (err != 0) {
		tftp_free(vol->fat_table, fat_bytes);
		tftp_free(vol->root_dir, root_bytes);
		memset(vol, 0, sizeof(*vol));
		return err;
	}

	vol->read_fn = read_fn;
	vol->read_ctx = read_ctx;
	vol->bps = bps;
	vol->spc = spc;
	vol->csz = bps * spc;
	vol->fat_bytes = fat_bytes;
	vol->fat_entries = fat_bytes / 2U;
	vol->root_bytes = root_bytes;
	vol->data_off = root_off + (uint64_t)root_secs * (uint64_t)bps;
	vol->ready = true;
	return 0;
}

void
hakios_fat16_fini(struct hakios_fat16_vol *vol)
{
	if (vol == NULL) {
		return;
	}
	if (vol->fat_table != NULL && vol->fat_bytes > 0U) {
		tftp_free(vol->fat_table, vol->fat_bytes);
	}
	if (vol->root_dir != NULL && vol->root_bytes > 0U) {
		tftp_free(vol->root_dir, vol->root_bytes);
	}
	memset(vol, 0, sizeof(*vol));
}

void
hakios_tftp_free_ro_buf(uint8_t *buf, uint32_t alloc_sz)
{
	if (buf != NULL && alloc_sz > 0U) {
		tftp_free(buf, alloc_sz);
	}
}

static uint16_t
fat16_entry_at(const struct hakios_fat16_vol *vol, uint16_t clus)
{
	const uint8_t *raw = (const uint8_t *)vol->fat_table;
	return tftp_le16(raw + (size_t)clus * 2U);
}

static bool
fat16_dir_lookup(const uint8_t *dir_buf, size_t dir_len, const char *target, bool want_dir,
    uint16_t *clus_out, uint32_t *size_out)
{
	static const uint8_t lfn_offs[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
	char lfn[261];
	bool lfn_active = false;
	uint8_t lfn_expect_ord = 0;
	uint8_t lfn_csum = 0;

	if (dir_buf == NULL || dir_len < 32U || target == NULL || target[0] == '\0') {
		return false;
	}
	memset(lfn, 0, sizeof(lfn));

	for (size_t off = 0; off + 32U <= dir_len; off += 32U) {
		const uint8_t *e = dir_buf + off;
		uint8_t attr = e[11];

		if (e[0] == 0x00U) {
			break;
		}
		if (e[0] == 0xE5U) {
			lfn_active = false;
			continue;
		}
		if (attr == 0x0FU) {
			uint8_t ord = e[0] & 0x1FU;
			bool is_first_chunk = (e[0] & 0x40U) != 0U;

			if (ord < 1U || ord > 20U) {
				lfn_active = false;
				continue;
			}
			if (is_first_chunk) {
				memset(lfn, 0, sizeof(lfn));
				lfn_active = true;
				lfn_csum = e[13];
				lfn_expect_ord = ord;
			} else if (!lfn_active || ord != lfn_expect_ord || e[13] != lfn_csum) {
				lfn_active = false;
				continue;
			}
			uint32_t base = (uint32_t)(ord - 1U) * 13U;
			for (uint32_t k = 0; k < 13U && base + k < sizeof(lfn) - 1U; k++) {
				uint16_t ch = tftp_le16(e + lfn_offs[k]);
				if (ch == 0x0000U || ch == 0xFFFFU) {
					lfn[base + k] = '\0';
					break;
				}
				lfn[base + k] = (ch < 0x80U) ? (char)ch : '?';
			}
			lfn_expect_ord = (uint8_t)(ord - 1U);
			continue;
		}
		if ((attr & 0x08U) != 0U) {
			/* Volume label */
			lfn_active = false;
			continue;
		}

		bool lfn_valid = lfn_active && lfn_expect_ord == 0U &&
		    fat16_sfn_checksum(e) == lfn_csum && lfn[0] != '\0';
		lfn_active = false;

		/* Decode 8.3 short name */
		char sfn[16];
		unsigned p = 0;
		unsigned name_end = 8U;
		while (name_end > 0U && e[name_end - 1U] == ' ') {
			name_end--;
		}
		for (unsigned k = 0; k < name_end; k++) {
			sfn[p++] = tftp_ascii_lower((char)e[k]);
		}
		unsigned ext_end = 11U;
		while (ext_end > 8U && e[ext_end - 1U] == ' ') {
			ext_end--;
		}
		if (ext_end > 8U) {
			sfn[p++] = '.';
			for (unsigned k = 8U; k < ext_end; k++) {
				sfn[p++] = tftp_ascii_lower((char)e[k]);
			}
		}
		sfn[p] = '\0';

		bool is_dir = (attr & 0x10U) != 0U;
		if (is_dir != want_dir) {
			continue;
		}
		if ((lfn_valid && tftp_str_eq_ci(lfn, target)) || tftp_str_eq_ci(sfn, target)) {
			*clus_out = tftp_le16(e + 26);
			*size_out = tftp_le32(e + 28);
			return true;
		}
	}
	return false;
}

static int
fat16_read_chain(const struct hakios_fat16_vol *vol, uint16_t first_clus, uint32_t want_bytes,
    bool is_dir, uint8_t **buf_out, uint32_t *out_len)
{
	uint32_t clusters = 0, cap = 0, max_clus, guard = 0;
	uint16_t cur = first_clus;
	uint8_t *buf;
	size_t pos = 0;

	if (!vol->ready || vol->csz == 0U || first_clus < 2U || first_clus >= vol->fat_entries) {
		return EIO;
	}
	if (is_dir) {
		uint16_t slow = first_clus, fast = first_clus;
		while (fast >= 2U && fast < 0xFFF8U && fast < vol->fat_entries) {
			if (clusters >= FAT16_MAX_DIR_CLUSTERS) {
				return EIO;
			}
			clusters++;
			fast = fat16_entry_at(vol, fast);
			if (fast >= 2U && fast < 0xFFF8U && fast < vol->fat_entries) {
				if (fast == slow || clusters >= FAT16_MAX_DIR_CLUSTERS) {
					return EIO;
				}
				clusters++;
				fast = fat16_entry_at(vol, fast);
				slow = fat16_entry_at(vol, slow);
				if (fast >= 2U && fast < 0xFFF8U && fast == slow) {
					return EIO;
				}
			}
		}
		if (clusters == 0U || fast < 0xFFF8U ||
		    (uint64_t)clusters * (uint64_t)vol->csz > FAT16_MAX_DIR_BYTES) {
			return EIO;
		}
		cap = clusters * vol->csz;
		max_clus = clusters;
	} else {
		uint16_t slow = first_clus, fast = first_clus;
		uint32_t steps = 0U, walk_cap;

		cap = want_bytes;
		max_clus = (uint32_t)(((uint64_t)want_bytes + vol->csz - 1ULL) / vol->csz);
		if (max_clus == 0U || max_clus > vol->fat_entries) {
			return EIO;
		}
		walk_cap = (max_clus <= vol->fat_entries / 2U) ? (max_clus * 2U + 2U) : vol->fat_entries;
		while (fast >= 2U && fast < 0xFFF8U && fast < vol->fat_entries && steps < walk_cap) {
			steps++;
			fast = fat16_entry_at(vol, fast);
			if (fast >= 2U && fast < 0xFFF8U && fast < vol->fat_entries) {
				if (fast == slow) {
					return EIO;
				}
				steps++;
				fast = fat16_entry_at(vol, fast);
				slow = fat16_entry_at(vol, slow);
				if (fast >= 2U && fast < 0xFFF8U && fast == slow) {
					return EIO;
				}
			}
		}
		if (steps < max_clus) {
			return EIO;
		}
	}

	buf = (uint8_t *)tftp_alloc(cap);
	if (buf == NULL) {
		return ENOMEM;
	}
	uint32_t max_run = FAT16_STREAM_CHUNK / vol->csz;
	if (max_run == 0U) {
		max_run = 1U;
	}

	while (pos < cap && guard < max_clus) {
		if (cur < 2U || cur >= 0xFFF8U || cur >= vol->fat_entries) {
			tftp_free(buf, cap);
			return EIO;
		}
		uint16_t run_start = cur;
		uint32_t run_clus = 1U;
		cur = fat16_entry_at(vol, cur);
		while (run_clus < max_run &&
		    guard + run_clus < max_clus &&
		    pos + (size_t)run_clus * vol->csz < cap &&
		    cur == (uint16_t)(run_start + run_clus) &&
		    cur < 0xFFF8U && cur < vol->fat_entries) {
			run_clus++;
			cur = fat16_entry_at(vol, cur);
		}
		uint64_t byte_off = vol->data_off + (uint64_t)(run_start - 2U) * (uint64_t)vol->csz;
		size_t take = (size_t)run_clus * vol->csz;
		if (take > cap - pos) {
			take = cap - pos;
		}
		int err = vol->read_fn(vol->read_ctx, byte_off, buf + pos, take);
		if (err != 0) {
			tftp_free(buf, cap);
			return err;
		}
		pos += take;
		guard += run_clus;
	}
	if (pos < cap) {
		tftp_free(buf, cap);
		return EIO;
	}
	*buf_out = buf;
	*out_len = cap;
	return 0;
}

int
hakios_fat16_read_path(const struct hakios_fat16_vol *vol, const char *rel_path,
    uint32_t max_bytes, uint8_t **buf_out, uint32_t *size_out, uint32_t *alloc_sz_out)
{
	const uint8_t *cur_dir;
	size_t cur_dir_len;
	uint8_t *owned_dir = NULL;
	uint32_t owned_dir_len = 0;
	const char *p = rel_path;
	unsigned depth = 0;

	if (buf_out == NULL || size_out == NULL || alloc_sz_out == NULL) {
		return EINVAL;
	}
	*buf_out = NULL;
	*size_out = 0;
	*alloc_sz_out = 0;
	if (vol == NULL || !vol->ready || rel_path == NULL) {
		return ENOENT;
	}

	cur_dir = vol->root_dir;
	cur_dir_len = vol->root_bytes;

	while (*p == '/') {
		p++;
	}
	if (*p == '\0') {
		return ENOENT;
	}

	for (;;) {
		char comp[256];
		size_t clen = 0;

		while (p[clen] != '\0' && p[clen] != '/') {
			if (clen >= sizeof(comp) - 1U) {
				tftp_free(owned_dir, owned_dir_len);
				return ENAMETOOLONG;
			}
			comp[clen] = p[clen];
			clen++;
		}
		comp[clen] = '\0';
		p += clen;
		while (*p == '/') {
			p++;
		}
		if (clen == 0U || strcmp(comp, ".") == 0) {
			if (*p == '\0') {
				tftp_free(owned_dir, owned_dir_len);
				return ENOENT;
			}
			continue;
		}
		if (strcmp(comp, "..") == 0 || ++depth > FAT16_MAX_DEPTH) {
			tftp_free(owned_dir, owned_dir_len);
			return EACCES;
		}

		bool is_last = (*p == '\0');
		uint16_t clus = 0;
		uint32_t fsize = 0;

		if (!fat16_dir_lookup(cur_dir, cur_dir_len, comp, !is_last, &clus, &fsize)) {
			tftp_free(owned_dir, owned_dir_len);
			return ENOENT;
		}
		if (!is_last) {
			uint8_t *next_dir = NULL;
			uint32_t next_len = 0;
			int err = fat16_read_chain(vol, clus, 0U, true, &next_dir, &next_len);
			tftp_free(owned_dir, owned_dir_len);
			owned_dir = NULL;
			owned_dir_len = 0;
			if (err != 0) {
				return err;
			}
			owned_dir = next_dir;
			owned_dir_len = next_len;
			cur_dir = owned_dir;
			cur_dir_len = owned_dir_len;
			continue;
		}

		/* Final component: regular file */
		tftp_free(owned_dir, owned_dir_len);
		owned_dir = NULL;
		owned_dir_len = 0;

		if (fsize > max_bytes) {
			return EFBIG;
		}
		if (fsize == 0U) {
			uint8_t *empty = (uint8_t *)tftp_zalloc(1U);
			if (empty == NULL) {
				return ENOMEM;
			}
			*buf_out = empty;
			*size_out = 0U;
			*alloc_sz_out = 1U;
			return 0;
		}
		uint8_t *fdata = NULL;
		uint32_t flen = 0;
		int err = fat16_read_chain(vol, clus, fsize, false, &fdata, &flen);
		if (err != 0) {
			return err;
		}
		*buf_out = fdata;
		*size_out = fsize;
		*alloc_sz_out = flen;
		return 0;
	}
}

#ifndef HAKIOS_TFTP_HOST_TEST
extern int redwood_modem_fat_info(char *part_out, size_t part_cap, uint32_t *bps_out,
    uint32_t *csz_out, uint32_t *entries_out);
extern int redwood_ufs_read_named(const char *name, uint64_t offset, void *buf, uint64_t len);

static char tftp_modem_ro_part[16];

static int
tftp_modem_ufs_ro_read(void *ctx, uint64_t offset, void *buf, size_t len)
{
	const char *part = (const char *)ctx;

	if (part == NULL || (strcmp(part, "modem_b") != 0 && strcmp(part, "modem_a") != 0)) {
		return EPERM;
	}
	return redwood_ufs_read_named(part, offset, buf, (uint64_t)len);
}

int
hakios_tftp_modem_fat_init(struct hakios_fat16_vol *vol, char *part_out, size_t part_cap)
{
	char part[16] = { 0 };
	uint32_t bps = 0, csz = 0, entries = 0;
	int err;

	err = redwood_modem_fat_info(part, sizeof(part), &bps, &csz, &entries);
	if (err != 0) {
		return err;
	}
	if (strcmp(part, "modem_b") != 0 && strcmp(part, "modem_a") != 0) {
		return EPERM;
	}
	tftp_strlcpy(tftp_modem_ro_part, part, sizeof(tftp_modem_ro_part));
	err = hakios_fat16_init(vol, tftp_modem_ufs_ro_read, tftp_modem_ro_part);
	if (err == 0 && part_out != NULL && part_cap > 0U) {
		tftp_strlcpy(part_out, tftp_modem_ro_part, part_cap);
	}
	return err;
}

int
hakios_tftp_modem_fat_ro_read(void *ctx, const char *rel_path, uint32_t max_bytes,
    uint8_t **buf_out, uint32_t *size_out, uint32_t *alloc_sz_out)
{
	const struct hakios_fat16_vol *vol = (const struct hakios_fat16_vol *)ctx;
	return hakios_fat16_read_path(vol, rel_path, max_bytes, buf_out, size_out, alloc_sz_out);
}
#endif /* !HAKIOS_TFTP_HOST_TEST */

/* ============================================================================
 * TFTP protocol engine (RFC 1350 / 2347 / 2348 / 2349 / 7440 + rsize / seek)
 * ============================================================================ */

static void
tftp_logf(struct hakios_tftp_server *srv, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

static void
tftp_logf(struct hakios_tftp_server *srv, const char *fmt, ...)
{
	char line[320];
	va_list ap;

	if (srv == NULL || srv->ops.log == NULL || srv->logged_cnt >= HAKIOS_TFTP_LOG_LIMIT) {
		return;
	}
	srv->logged_cnt++;
	va_start(ap, fmt);
	vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	srv->ops.log(srv->ops.ctx, line);
}

static uint64_t
tftp_now(const struct hakios_tftp_server *srv)
{
	return (srv != NULL && srv->ops.now_ms != NULL) ? srv->ops.now_ms(srv->ops.ctx) : 0ULL;
}

static void
tftp_session_release(struct hakios_tftp_session *s)
{
	if (s->file != NULL && s->file->refcnt > 0U) {
		s->file->refcnt--;
	}
	memset(s, 0, sizeof(*s));
}

/* D3-6: Count ERROR packets dropped when pending_errs[8] is full or send fails permanently. */
static uint32_t g_tftp_err_drop_cnt = 0U;

uint32_t hakios_tftp_err_drop_cnt(void);
uint32_t
hakios_tftp_err_drop_cnt(void)
{
	return g_tftp_err_drop_cnt;
}

static void
tftp_queue_error(struct hakios_tftp_server *srv, uint32_t local_port,
    uint32_t node, uint32_t port, uint16_t code, const char *msg)
{
	uint8_t pkt[80];
	size_t mlen;
	uint32_t plen;
	int rc;

	pkt[0] = 0U;
	pkt[1] = HAKIOS_TFTP_OP_ERROR;
	pkt[2] = (uint8_t)(code >> 8);
	pkt[3] = (uint8_t)(code & 0xFFU);
	mlen = tftp_strlcpy((char *)pkt + 4, msg != NULL ? msg : "", sizeof(pkt) - 5U);
	if (mlen > sizeof(pkt) - 5U) {
		mlen = sizeof(pkt) - 5U;
	}
	pkt[4U + mlen] = '\0';
	plen = (uint32_t)(5U + mlen);

	if (srv->ops.send == NULL) {
		g_tftp_err_drop_cnt++;
		return;
	}
	rc = srv->ops.send(srv->ops.ctx, local_port, node, port, pkt, plen);
	if (rc == 0) {
		srv->stats.err_tx_cnt++;
		return;
	}
	if (rc != EAGAIN) {
		g_tftp_err_drop_cnt++;
		return;
	}
	srv->stats.requeue_cnt++;
	for (unsigned i = 0; i < HAKIOS_TFTP_PENDING_ERRS; i++) {
		if (!srv->pending_errs[i].used) {
			srv->pending_errs[i].used = true;
			srv->pending_errs[i].local_port = local_port;
			srv->pending_errs[i].node = node;
			srv->pending_errs[i].port = port;
			srv->pending_errs[i].len = plen;
			memcpy(srv->pending_errs[i].pkt, pkt, plen);
			srv->stats.err_tx_cnt++;
			return;
		}
	}
	g_tftp_err_drop_cnt++;
	tftp_logf(srv, "mpss-tftp: pending_errs full -> dropped ERROR(%u) (err_drop_cnt=%u)\n",
	    (unsigned)code, g_tftp_err_drop_cnt);
}

static bool
tftp_flush_pending_ctrl(struct hakios_tftp_server *srv, struct hakios_tftp_session *s)
{
	int rc;

	if (!s->active || !s->ctrl_pending) {
		return true;
	}
	if (srv->ops.send == NULL) {
		s->ctrl_pending = false;
		return true;
	}
	rc = srv->ops.send(srv->ops.ctx, s->local_port, s->node, s->port,
	    s->pending_ctrl, s->pending_ctrl_len);
	if (rc == 0) {
		s->ctrl_pending = false;
		s->pending_ctrl_len = 0U;
		s->last_activity_ms = tftp_now(srv);
		if (s->writing && s->wrq_finishing) {
			srv->stats.wrq_done++;
			if (s->file != NULL) {
				tftp_logf(srv, "mpss-tftp: WRQ done \"%s\" (%u B)\n",
				    s->file->name, s->file->size);
			}
			tftp_session_release(s);
		}
		return true;
	}
	if (rc == EAGAIN) {
		srv->stats.requeue_cnt++;
		return false;
	}
	tftp_logf(srv, "mpss-tftp: ctrl send failed rc=%d -> closing session %u:%u\n",
	    rc, s->node, s->port);
	tftp_session_release(s);
	return false;
}

static void
tftp_queue_ack(struct hakios_tftp_server *srv, struct hakios_tftp_session *s, uint16_t block)
{
	s->pending_ctrl[0] = 0U;
	s->pending_ctrl[1] = HAKIOS_TFTP_OP_ACK;
	s->pending_ctrl[2] = (uint8_t)(block >> 8);
	s->pending_ctrl[3] = (uint8_t)(block & 0xFFU);
	s->pending_ctrl_len = 4U;
	s->ctrl_pending = true;
	(void)tftp_flush_pending_ctrl(srv, s);
}

static bool
tftp_pump_session(struct hakios_tftp_server *srv, struct hakios_tftp_session *s, uint32_t *budget)
{
	if (!s->active) {
		return false;
	}
	if (s->ctrl_pending) {
		if (!tftp_flush_pending_ctrl(srv, s)) {
			return s->active;
		}
		if (!s->active) {
			return false;
		}
	}
	if (s->writing || s->awaiting_oack_ack || s->sent_last || s->file == NULL) {
		return false;
	}
	while (s->active && !s->sent_last && s->next_block <= s->window_end) {
		if (budget != NULL && *budget == 0U) {
			return true;
		}
		uint64_t off = (uint64_t)s->start +
		    (uint64_t)(s->next_block - 1U) * (uint64_t)s->blksize;
		uint32_t n = 0U;
		if (off < (uint64_t)s->limit) {
			uint64_t rem = (uint64_t)s->limit - off;
			n = rem < (uint64_t)s->blksize ? (uint32_t)rem : s->blksize;
		}
		uint16_t blk16 = (uint16_t)(s->next_block & 0xFFFFU);
		srv->tx_buf[0] = 0U;
		srv->tx_buf[1] = HAKIOS_TFTP_OP_DATA;
		srv->tx_buf[2] = (uint8_t)(blk16 >> 8);
		srv->tx_buf[3] = (uint8_t)(blk16 & 0xFFU);
		if (n > 0U && s->file->data != NULL) {
			memcpy(srv->tx_buf + 4U, s->file->data + off, n);
		}
		int rc = (srv->ops.send != NULL) ?
		    srv->ops.send(srv->ops.ctx, s->local_port, s->node, s->port, srv->tx_buf, 4U + n) : 0;
		if (rc == EAGAIN) {
			srv->stats.requeue_cnt++;
			return true;
		}
		if (rc != 0) {
			tftp_logf(srv, "mpss-tftp: DATA send failed rc=%d (blk=%u) -> aborting\n",
			    rc, s->next_block);
			tftp_session_release(s);
			return false;
		}
		s->next_block++;
		s->last_activity_ms = tftp_now(srv);
		srv->stats.data_tx_blocks++;
		srv->stats.data_tx_bytes += n;
		if (budget != NULL && *budget > 0U) {
			(*budget)--;
		}
		if (n < s->blksize) {
			s->sent_last = true;
		}
	}
	return false;
}

static bool
tftp_path_valid(const char *path)
{
	if (path == NULL || path[0] != '/') {
		return false;
	}
	size_t len = strlen(path);
	if (len < 2U || len >= HAKIOS_TFTP_NAME_MAX) {
		return false;
	}
	const char *p = path;
	while (*p != '\0') {
		unsigned char c = (unsigned char)*p;
		if (c < 0x20U || c >= 0x7FU || c == '\\') {
			return false;
		}
		p++;
	}
	/* Reject any ".." path component */
	p = path;
	while (*p != '\0') {
		while (*p == '/') {
			p++;
		}
		const char *start = p;
		while (*p != '\0' && *p != '/') {
			p++;
		}
		size_t clen = (size_t)(p - start);
		if (clen == 2U && start[0] == '.' && start[1] == '.') {
			return false;
		}
	}
	return true;
}

struct tftp_parsed_opts {
	bool     any_known;
	bool     has_blksize;
	bool     has_timeout;
	bool     has_timeoutms;
	bool     has_tsize;
	bool     has_wsize;
	bool     wsize_is_rfc7440;
	bool     has_rsize;
	bool     has_seek;
	bool     has_unlink;
	uint32_t blksize;
	uint32_t timeout;
	uint32_t timeoutms;
	uint32_t tsize;
	uint32_t wsize;
	uint32_t rsize;
	uint32_t seek;
	uint32_t unlink_val;
};

static bool
tftp_parse_u32(const char *s, uint32_t *out)
{
	uint64_t acc = 0;

	if (s == NULL || *s == '\0') {
		return false;
	}
	while (*s != '\0') {
		if (*s < '0' || *s > '9') {
			return false;
		}
		acc = acc * 10ULL + (uint64_t)(*s - '0');
		if (acc > 0xFFFFFFFFULL) {
			return false;
		}
		s++;
	}
	*out = (uint32_t)acc;
	return true;
}

static bool
tftp_parse_options(const uint8_t *at, const uint8_t *end, struct tftp_parsed_opts *o)
{
	memset(o, 0, sizeof(*o));
	while (at < end) {
		const char *opt_name = (const char *)at;
		const uint8_t *z1 = (const uint8_t *)memchr(at, 0, (size_t)(end - at));
		if (z1 == NULL) {
			return false;
		}
		at = z1 + 1;
		if (at >= end) {
			return false;
		}
		const char *opt_val = (const char *)at;
		const uint8_t *z2 = (const uint8_t *)memchr(at, 0, (size_t)(end - at));
		if (z2 == NULL) {
			return false;
		}
		at = z2 + 1;

		uint32_t num = 0;
		if (tftp_str_eq_ci(opt_name, "blksize")) {
			if (!tftp_parse_u32(opt_val, &num)) {
				return false;
			}
			o->has_blksize = true;
			o->blksize = num;
			o->any_known = true;
		} else if (tftp_str_eq_ci(opt_name, "timeout")) {
			if (!tftp_parse_u32(opt_val, &num)) {
				return false;
			}
			o->has_timeout = true;
			o->timeout = num;
			o->any_known = true;
		} else if (tftp_str_eq_ci(opt_name, "timeoutms")) {
			if (!tftp_parse_u32(opt_val, &num)) {
				return false;
			}
			o->has_timeoutms = true;
			o->timeoutms = num;
			o->any_known = true;
		} else if (tftp_str_eq_ci(opt_name, "tsize")) {
			if (!tftp_parse_u32(opt_val, &num)) {
				return false;
			}
			o->has_tsize = true;
			o->tsize = num;
			o->any_known = true;
		} else if (tftp_str_eq_ci(opt_name, "wsize") || tftp_str_eq_ci(opt_name, "windowsize")) {
			if (!tftp_parse_u32(opt_val, &num)) {
				return false;
			}
			o->has_wsize = true;
			o->wsize_is_rfc7440 = tftp_str_eq_ci(opt_name, "windowsize");
			o->wsize = num;
			o->any_known = true;
		} else if (tftp_str_eq_ci(opt_name, "rsize")) {
			if (!tftp_parse_u32(opt_val, &num)) {
				return false;
			}
			o->has_rsize = true;
			o->rsize = num;
			o->any_known = true;
		} else if (tftp_str_eq_ci(opt_name, "seek")) {
			if (!tftp_parse_u32(opt_val, &num)) {
				return false;
			}
			o->has_seek = true;
			o->seek = num;
			o->any_known = true;
		} else if (tftp_str_eq_ci(opt_name, "unlink")) {
			/*
			 * Qualcomm RFS rfs_unlink() sends WRQ with option "unlink" (value "0"
			 * on SM8450/SM8750 MPSS; option presence itself requests file deletion
			 * and completes on OACK with no DATA phase — matches tqftpserv #15).
			 */
			if (!tftp_parse_u32(opt_val, &num)) {
				return false;
			}
			o->has_unlink = true;
			o->unlink_val = num;
			o->any_known = true;
		}
		/* Unknown options are ignored per RFC 2347 */
	}
	return true;
}

static bool
tftp_oack_append(uint8_t *buf, size_t cap, uint32_t *pos, const char *name, uint32_t val)
{
	char num[16];
	int nlen = snprintf(num, sizeof(num), "%u", val);
	size_t klen = strlen(name);

	if (nlen <= 0 || (size_t)nlen >= sizeof(num)) {
		return false;
	}
	if ((size_t)*pos + klen + 1U + (size_t)nlen + 1U > cap) {
		return false;
	}
	memcpy(buf + *pos, name, klen + 1U);
	*pos += (uint32_t)(klen + 1U);
	memcpy(buf + *pos, num, (size_t)nlen + 1U);
	*pos += (uint32_t)((size_t)nlen + 1U);
	return true;
}

static struct hakios_tftp_file *
tftp_ram_lookup(struct hakios_tftp_server *srv, const char *name, bool create)
{
	struct hakios_tftp_file *free_slot = NULL;

	for (unsigned i = 0; i < HAKIOS_TFTP_RAM_FILES_MAX; i++) {
		if (srv->ram_files[i].used && strcmp(srv->ram_files[i].name, name) == 0) {
			return &srv->ram_files[i];
		}
		if (!srv->ram_files[i].used && free_slot == NULL) {
			free_slot = &srv->ram_files[i];
		}
	}
	if (!create || free_slot == NULL) {
		return NULL;
	}
	memset(free_slot, 0, sizeof(*free_slot));
	free_slot->used = true;
	free_slot->readonly = false;
	tftp_strlcpy(free_slot->name, name, sizeof(free_slot->name));
	return free_slot;
}

static void
tftp_ram_unlink(struct hakios_tftp_server *srv, struct hakios_tftp_file *f)
{
	if (f == NULL || !f->used || f->readonly) {
		return;
	}
	if (f->data != NULL && f->cap > 0U) {
		if (srv->ram_total_cap >= f->cap) {
			srv->ram_total_cap -= f->cap;
		} else {
			srv->ram_total_cap = 0U;
		}
		tftp_free(f->data, f->cap);
	}
	memset(f, 0, sizeof(*f));
}

static bool
tftp_ram_ensure_room(struct hakios_tftp_server *srv, struct hakios_tftp_file *f, uint32_t need)
{
	uint32_t new_cap;
	uint8_t *new_buf;

	if (need <= f->cap) {
		return true;
	}
	if (need > HAKIOS_TFTP_RAM_FILE_MAX) {
		return false;
	}
	new_cap = (f->cap > 0U) ? f->cap : 4096U;
	while (new_cap < need) {
		if (new_cap >= HAKIOS_TFTP_RAM_FILE_MAX / 2U) {
			new_cap = HAKIOS_TFTP_RAM_FILE_MAX;
			break;
		}
		new_cap *= 2U;
	}
	uint32_t delta = new_cap - f->cap;
	if (delta > HAKIOS_TFTP_RAM_TOTAL_MAX || srv->ram_total_cap > HAKIOS_TFTP_RAM_TOTAL_MAX - delta) {
		/* Try exact tight fit before failing */
		new_cap = (need + 4095U) & ~4095U;
		if (new_cap > HAKIOS_TFTP_RAM_FILE_MAX) {
			new_cap = HAKIOS_TFTP_RAM_FILE_MAX;
		}
		delta = new_cap - f->cap;
		if (delta > HAKIOS_TFTP_RAM_TOTAL_MAX || srv->ram_total_cap > HAKIOS_TFTP_RAM_TOTAL_MAX - delta) {
			return false;
		}
	}
	new_buf = (uint8_t *)tftp_zalloc(new_cap);
	if (new_buf == NULL) {
		return false;
	}
	if (f->data != NULL) {
		if (f->size > 0U) {
			memcpy(new_buf, f->data, f->size);
		}
		tftp_free(f->data, f->cap);
	}
	f->data = new_buf;
	f->cap = new_cap;
	srv->ram_total_cap += delta;
	return true;
}

static struct hakios_tftp_file *
tftp_ro_lookup(struct hakios_tftp_server *srv, const char *full_name, const char *rel_path, int *err_out)
{
	struct hakios_tftp_file *victim = NULL;

	*err_out = ENOENT;
	for (unsigned i = 0; i < HAKIOS_TFTP_RO_CACHE_SLOTS; i++) {
		if (srv->ro_cache[i].used && strcmp(srv->ro_cache[i].name, full_name) == 0) {
			srv->ro_cache[i].last_used_seq = ++srv->ro_lru_seq;
			srv->stats.ro_cache_hits++;
			*err_out = 0;
			return &srv->ro_cache[i];
		}
	}
	if (srv->ops.ro_read == NULL) {
		return NULL;
	}

	/* Find an unpinned LRU slot BEFORE reading UFS so we never evict an active session's buffer */
	for (unsigned i = 0; i < HAKIOS_TFTP_RO_CACHE_SLOTS; i++) {
		if (!srv->ro_cache[i].used) {
			victim = &srv->ro_cache[i];
			break;
		}
		if (srv->ro_cache[i].refcnt == 0U &&
		    (victim == NULL || srv->ro_cache[i].last_used_seq < victim->last_used_seq)) {
			victim = &srv->ro_cache[i];
		}
	}
	if (victim == NULL) {
		*err_out = EBUSY;
		return NULL;
	}

	uint8_t *buf = NULL;
	uint32_t fsize = 0, alloc_sz = 0;
	int err = srv->ops.ro_read(srv->ops.ctx, rel_path, HAKIOS_TFTP_RO_FILE_MAX,
	    &buf, &fsize, &alloc_sz);
	if (err != 0) {
		*err_out = err;
		return NULL;
	}
	srv->stats.ro_cache_misses++;

	if (victim->used && victim->data != NULL && victim->cap > 0U) {
		hakios_tftp_free_ro_buf(victim->data, victim->cap);
	}
	memset(victim, 0, sizeof(*victim));
	victim->used = true;
	victim->readonly = true;
	tftp_strlcpy(victim->name, full_name, sizeof(victim->name));
	victim->data = buf;
	victim->size = fsize;
	victim->cap = alloc_sz;
	victim->last_used_seq = ++srv->ro_lru_seq;
	*err_out = 0;
	return victim;
}

static struct hakios_tftp_session *
tftp_find_session(struct hakios_tftp_server *srv, uint32_t local_port,
    uint32_t node, uint32_t port)
{
	for (unsigned i = 0; i < HAKIOS_TFTP_MAX_SESSIONS; i++) {
		if (srv->sessions[i].active &&
		    srv->sessions[i].local_port == local_port &&
		    srv->sessions[i].node == node &&
		    srv->sessions[i].port == port) {
			return &srv->sessions[i];
		}
	}
	return NULL;
}

static struct hakios_tftp_session *
tftp_alloc_session(struct hakios_tftp_server *srv, uint32_t local_port,
    uint32_t node, uint32_t port)
{
	struct hakios_tftp_session *existing = tftp_find_session(srv, local_port, node, port);
	struct hakios_tftp_session *slot = NULL;

	if (existing != NULL) {
		tftp_session_release(existing);
		slot = existing;
	} else {
		for (unsigned i = 0; i < HAKIOS_TFTP_MAX_SESSIONS; i++) {
			if (!srv->sessions[i].active) {
				slot = &srv->sessions[i];
				break;
			}
		}
	}
	if (slot == NULL) {
		/* Evict oldest idle session if table is full */
		slot = &srv->sessions[0];
		for (unsigned i = 1U; i < HAKIOS_TFTP_MAX_SESSIONS; i++) {
			if (srv->sessions[i].last_activity_ms < slot->last_activity_ms) {
				slot = &srv->sessions[i];
			}
		}
		tftp_session_release(slot);
	}
	memset(slot, 0, sizeof(*slot));
	slot->active = true;
	slot->local_port = local_port;
	slot->node = node;
	slot->port = port;
	slot->last_activity_ms = tftp_now(srv);
	return slot;
}

static void
tftp_handle_rq(struct hakios_tftp_server *srv, uint16_t opcode, uint32_t local_port,
    uint32_t node, uint32_t port, const uint8_t *buf, uint32_t len)
{
	const uint8_t *end = buf + len;
	const uint8_t *z_name = (const uint8_t *)memchr(buf + 2, 0, (size_t)(len - 2U));
	const char *name, *mode;
	const uint8_t *z_mode;
	struct tftp_parsed_opts o;
	char clean_name[HAKIOS_TFTP_NAME_MAX];

	if (opcode == HAKIOS_TFTP_OP_RRQ) {
		srv->stats.rrq_cnt++;
	} else {
		srv->stats.wrq_cnt++;
	}

	if (z_name == NULL || z_name == buf + 2 || (size_t)(z_name - (buf + 2)) >= HAKIOS_TFTP_NAME_MAX) {
		tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_ILLEGAL_OP, "bad filename");
		return;
	}
	name = (const char *)(buf + 2);
	if (z_name + 1 >= end) {
		tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_ILLEGAL_OP, "missing mode");
		return;
	}
	mode = (const char *)(z_name + 1);
	z_mode = (const uint8_t *)memchr(z_name + 1, 0, (size_t)(end - (z_name + 1)));
	if (z_mode == NULL || (!tftp_str_eq_ci(mode, "octet") && !tftp_str_eq_ci(mode, "netascii"))) {
		tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_ILLEGAL_OP, "bad mode");
		return;
	}
	tftp_sanitize(clean_name, sizeof(clean_name), name, sizeof(clean_name));

	if (!tftp_parse_options(z_mode + 1, end, &o)) {
		tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_BAD_OPT, "malformed option");
		return;
	}
	if (o.has_blksize && o.blksize < HAKIOS_TFTP_MIN_BLKSIZE) {
		tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_BAD_OPT, "blksize too small");
		return;
	}
	if (o.has_wsize && o.wsize == 0U) {
		tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_BAD_OPT, "wsize zero");
		return;
	}
	if (!tftp_path_valid(name)) {
		srv->stats.rejected_path_cnt++;
		tftp_logf(srv, "mpss-tftp: %s rejected invalid path \"%s\" from %u:%u\n",
		    opcode == HAKIOS_TFTP_OP_WRQ ? "WRQ" : "RRQ", clean_name, node, port);
		tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_ACCESS, "access violation");
		return;
	}

	/* Release any prior session from this same peer/port before checking file refcnt */
	struct hakios_tftp_session *prev = tftp_find_session(srv, local_port, node, port);
	if (prev != NULL) {
		tftp_session_release(prev);
	}

	bool is_rw = (strncmp(name, "/readwrite/", 11) == 0 && name[11] != '\0');
	bool is_ro = (strncmp(name, "/readonly/firmware/", 19) == 0 && name[19] != '\0');
	struct hakios_tftp_file *file = NULL;

	/* Qualcomm RFS rfs_unlink(): WRQ with "unlink" option deletes RAM file & finishes on OACK */
	if (o.has_unlink) {
		if (opcode != HAKIOS_TFTP_OP_WRQ) {
			tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_BAD_OPT, "unlink on rrq");
			return;
		}
		if (!is_rw) {
			srv->stats.rejected_path_cnt++;
			tftp_logf(srv, "mpss-tftp: UNLINK rejected non-rw path \"%s\"\n", clean_name);
			tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_ACCESS, "read-only path");
			return;
		}
		file = tftp_ram_lookup(srv, name, false);
		if (file == NULL) {
			tftp_logf(srv, "mpss-tftp: UNLINK \"%s\" -> not found (ram)\n", clean_name);
			tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_NOT_FOUND, "file not found");
			return;
		}
		if (file->refcnt > 0U) {
			tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_ACCESS, "file busy");
			return;
		}
		uint32_t prev_sz = file->size;
		tftp_ram_unlink(srv, file);
		tftp_logf(srv, "mpss-tftp: UNLINK \"%s\" (ram, %u B) p=0x%x<-%u:%u -> OK\n",
		    clean_name, prev_sz, local_port, node, port);

		struct hakios_tftp_session *us = tftp_alloc_session(srv, local_port, node, port);
		us->writing = true;
		us->wrq_finishing = true;
		us->file = NULL;
		uint32_t upos = 2U;
		us->pending_ctrl[0] = 0U;
		us->pending_ctrl[1] = HAKIOS_TFTP_OP_OACK;
		bool uok = true;
		if (uok && o.has_blksize) {
			uint32_t b = o.blksize > HAKIOS_TFTP_MAX_BLKSIZE ? HAKIOS_TFTP_MAX_BLKSIZE : o.blksize;
			uok = tftp_oack_append(us->pending_ctrl, sizeof(us->pending_ctrl), &upos, "blksize", b);
		}
		if (uok && o.has_timeout) {
			uint32_t tv = o.timeout < 1U ? 1U : (o.timeout > 255U ? 255U : o.timeout);
			uok = tftp_oack_append(us->pending_ctrl, sizeof(us->pending_ctrl), &upos, "timeout", tv);
		}
		if (uok && o.has_timeoutms) {
			uint32_t tv = o.timeoutms < 1U ? 1U : (o.timeoutms > 60000U ? 60000U : o.timeoutms);
			uok = tftp_oack_append(us->pending_ctrl, sizeof(us->pending_ctrl), &upos, "timeoutms", tv);
		}
		if (uok && o.has_wsize) {
			uint32_t ws = o.wsize > HAKIOS_TFTP_MAX_WSIZE ? HAKIOS_TFTP_MAX_WSIZE : o.wsize;
			uok = tftp_oack_append(us->pending_ctrl, sizeof(us->pending_ctrl), &upos,
			    o.wsize_is_rfc7440 ? "windowsize" : "wsize", ws);
		}
		if (uok) {
			uok = tftp_oack_append(us->pending_ctrl, sizeof(us->pending_ctrl), &upos, "unlink", o.unlink_val);
		}
		if (!uok) {
			tftp_session_release(us);
			tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_BAD_OPT, "oack overflow");
			return;
		}
		us->pending_ctrl_len = upos;
		us->ctrl_pending = true;
		(void)tftp_flush_pending_ctrl(srv, us);
		return;
	}

	if (is_rw) {
		if (opcode == HAKIOS_TFTP_OP_WRQ) {
			if (o.has_tsize && o.tsize > HAKIOS_TFTP_RAM_FILE_MAX) {
				tftp_logf(srv, "mpss-tftp: WRQ \"%s\" rejected tsize=%u > %u\n",
				    clean_name, o.tsize, HAKIOS_TFTP_RAM_FILE_MAX);
				tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_DISK_FULL, "file too large");
				return;
			}
			if (o.has_seek && o.seek > HAKIOS_TFTP_RAM_FILE_MAX) {
				tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_DISK_FULL, "seek too large");
				return;
			}
			file = tftp_ram_lookup(srv, name, true);
			if (file == NULL) {
				tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_DISK_FULL, "ram table full");
				return;
			}
			if (file->refcnt > 0U) {
				tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_ACCESS, "file busy");
				return;
			}
		} else {
			file = tftp_ram_lookup(srv, name, false);
			if (file == NULL) {
				tftp_logf(srv, "mpss-tftp: RRQ \"%s\" -> not found (ram)\n", clean_name);
				tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_NOT_FOUND, "file not found");
				return;
			}
		}
	} else if (is_ro) {
		if (opcode == HAKIOS_TFTP_OP_WRQ) {
			srv->stats.rejected_path_cnt++;
			tftp_logf(srv, "mpss-tftp: WRQ rejected read-only path \"%s\"\n", clean_name);
			tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_ACCESS, "read-only path");
			return;
		}
		int rerr = ENOENT;
		file = tftp_ro_lookup(srv, name, name + 19, &rerr);
		if (file == NULL) {
			tftp_logf(srv, "mpss-tftp: RRQ \"%s\" -> not found (fat err=%d)\n", clean_name, rerr);
			uint16_t ecode = (rerr == EFBIG || rerr == EBUSY || rerr == ENOMEM) ?
			    HAKIOS_TFTP_ERR_DISK_FULL : HAKIOS_TFTP_ERR_NOT_FOUND;
			tftp_queue_error(srv, local_port, node, port, ecode,
			    ecode == HAKIOS_TFTP_ERR_DISK_FULL ? "file too large or busy" : "file not found");
			return;
		}
	} else {
		srv->stats.rejected_path_cnt++;
		tftp_logf(srv, "mpss-tftp: %s unserved path \"%s\" -> file not found\n",
		    opcode == HAKIOS_TFTP_OP_WRQ ? "WRQ" : "RRQ", clean_name);
		tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_NOT_FOUND, "file not found");
		return;
	}

	uint32_t blksize = HAKIOS_TFTP_DEFAULT_BLKSIZE;
	if (o.has_blksize) {
		blksize = o.blksize > HAKIOS_TFTP_MAX_BLKSIZE ? HAKIOS_TFTP_MAX_BLKSIZE : o.blksize;
	}
	uint32_t wsize = 1U;
	if (o.has_wsize) {
		wsize = o.wsize > HAKIOS_TFTP_MAX_WSIZE ? HAKIOS_TFTP_MAX_WSIZE : o.wsize;
	}

	struct hakios_tftp_session *s = tftp_alloc_session(srv, local_port, node, port);
	s->file = file;
	file->refcnt++;
	s->writing = (opcode == HAKIOS_TFTP_OP_WRQ);
	s->blksize = blksize;
	s->wsize = wsize;

	tftp_logf(srv, "mpss-tftp: %s \"%s\" (%s, %u B) p=0x%x<-%u:%u blk=%u w=%u rsz=%u seek=%u\n",
	    s->writing ? "WRQ" : "RRQ", clean_name, file->readonly ? "ro" : "ram", file->size,
	    local_port, node, port, blksize, wsize, o.has_rsize ? o.rsize : 0U, o.has_seek ? o.seek : 0U);

	if (s->writing) {
		if (o.has_seek) {
			s->wr_offset = o.seek;
			if (o.seek > file->size) {
				if (!tftp_ram_ensure_room(srv, file, o.seek)) {
					tftp_session_release(s);
					tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_DISK_FULL, "no room");
					return;
				}
				memset(file->data + file->size, 0, o.seek - file->size);
				file->size = o.seek;
			}
		} else {
			file->size = 0U;
			s->wr_offset = 0U;
		}
		s->rx_block = 0U;
	} else {
		uint32_t start = (o.has_seek && o.seek < file->size) ? o.seek : (o.has_seek ? file->size : 0U);
		uint32_t avail = file->size - start;
		uint32_t take = (o.has_rsize && o.rsize < avail) ? o.rsize : avail;
		s->start = start;
		s->limit = start + take;
		s->window_start = 1U;
		s->next_block = 1U;
		s->window_end = 1U;
		s->sent_last = false;
	}

	if (o.any_known) {
		uint32_t pos = 2U;
		s->pending_ctrl[0] = 0U;
		s->pending_ctrl[1] = HAKIOS_TFTP_OP_OACK;
		bool ok = true;
		if (ok && o.has_blksize) {
			ok = tftp_oack_append(s->pending_ctrl, sizeof(s->pending_ctrl), &pos, "blksize", s->blksize);
		}
		if (ok && o.has_timeout) {
			uint32_t tv = o.timeout < 1U ? 1U : (o.timeout > 255U ? 255U : o.timeout);
			ok = tftp_oack_append(s->pending_ctrl, sizeof(s->pending_ctrl), &pos, "timeout", tv);
		}
		if (ok && o.has_timeoutms) {
			uint32_t tv = o.timeoutms < 1U ? 1U : (o.timeoutms > 60000U ? 60000U : o.timeoutms);
			ok = tftp_oack_append(s->pending_ctrl, sizeof(s->pending_ctrl), &pos, "timeoutms", tv);
		}
		if (ok && o.has_tsize) {
			uint32_t tsz = s->writing ? o.tsize : file->size;
			ok = tftp_oack_append(s->pending_ctrl, sizeof(s->pending_ctrl), &pos, "tsize", tsz);
		}
		if (ok && o.has_wsize) {
			ok = tftp_oack_append(s->pending_ctrl, sizeof(s->pending_ctrl), &pos,
			    o.wsize_is_rfc7440 ? "windowsize" : "wsize", s->wsize);
		}
		if (ok && o.has_rsize) {
			ok = tftp_oack_append(s->pending_ctrl, sizeof(s->pending_ctrl), &pos, "rsize", o.rsize);
		}
		if (ok && o.has_seek) {
			ok = tftp_oack_append(s->pending_ctrl, sizeof(s->pending_ctrl), &pos, "seek", o.seek);
		}
		if (!ok) {
			tftp_session_release(s);
			tftp_queue_error(srv, local_port, node, port, HAKIOS_TFTP_ERR_BAD_OPT, "oack overflow");
			return;
		}
		s->pending_ctrl_len = pos;
		s->ctrl_pending = true;
		s->awaiting_oack_ack = !s->writing;
		(void)tftp_flush_pending_ctrl(srv, s);
		return;
	}

	if (s->writing) {
		tftp_queue_ack(srv, s, 0U);
	} else {
		uint32_t budget = s->wsize;
		s->window_start = 1U;
		s->next_block = 1U;
		s->window_end = s->wsize;
		(void)tftp_pump_session(srv, s, &budget);
	}
}

void
hakios_tftp_init(struct hakios_tftp_server *srv, const struct hakios_tftp_ops *ops)
{
	if (srv == NULL) {
		return;
	}
	memset(srv, 0, sizeof(*srv));
	g_tftp_err_drop_cnt = 0U;
	if (ops != NULL) {
		srv->ops = *ops;
	}
	srv->initialized = true;
}

void
hakios_tftp_reset_sessions(struct hakios_tftp_server *srv)
{
	if (srv == NULL || !srv->initialized) {
		return;
	}
	for (unsigned i = 0; i < HAKIOS_TFTP_MAX_SESSIONS; i++) {
		if (srv->sessions[i].active) {
			tftp_session_release(&srv->sessions[i]);
		}
	}
	memset(srv->pending_errs, 0, sizeof(srv->pending_errs));
}

void
hakios_tftp_fini(struct hakios_tftp_server *srv)
{
	if (srv == NULL || !srv->initialized) {
		return;
	}
	hakios_tftp_reset_sessions(srv);
	for (unsigned i = 0; i < HAKIOS_TFTP_RAM_FILES_MAX; i++) {
		if (srv->ram_files[i].used && srv->ram_files[i].data != NULL && srv->ram_files[i].cap > 0U) {
			tftp_free(srv->ram_files[i].data, srv->ram_files[i].cap);
		}
		memset(&srv->ram_files[i], 0, sizeof(srv->ram_files[i]));
	}
	srv->ram_total_cap = 0U;
	for (unsigned i = 0; i < HAKIOS_TFTP_RO_CACHE_SLOTS; i++) {
		if (srv->ro_cache[i].used && srv->ro_cache[i].data != NULL && srv->ro_cache[i].cap > 0U) {
			hakios_tftp_free_ro_buf(srv->ro_cache[i].data, srv->ro_cache[i].cap);
		}
		memset(&srv->ro_cache[i], 0, sizeof(srv->ro_cache[i]));
	}
	srv->initialized = false;
}

void
hakios_tftp_rx(struct hakios_tftp_server *srv, uint32_t local_port,
    uint32_t from_node, uint32_t from_port, const uint8_t *data, uint32_t len)
{
	if (srv == NULL || !srv->initialized || data == NULL || len < 4U) {
		return;
	}
	uint16_t opcode = (uint16_t)(((uint16_t)data[0] << 8) | data[1]);
	uint16_t arg16 = (uint16_t)(((uint16_t)data[2] << 8) | data[3]);

	if (opcode == HAKIOS_TFTP_OP_RRQ || opcode == HAKIOS_TFTP_OP_WRQ) {
		tftp_handle_rq(srv, opcode, local_port, from_node, from_port, data, len);
		return;
	}

	struct hakios_tftp_session *s = tftp_find_session(srv, local_port, from_node, from_port);
	if (s == NULL) {
		if (opcode != HAKIOS_TFTP_OP_ERROR) {
			tftp_queue_error(srv, local_port, from_node, from_port,
			    HAKIOS_TFTP_ERR_UNKNOWN_TID, "unknown transfer");
		}
		return;
	}
	s->last_activity_ms = tftp_now(srv);

	if (opcode == HAKIOS_TFTP_OP_DATA && s->writing) {
		if (s->wrq_finishing) {
			/* Duplicate of final DATA while waiting to flush final ACK */
			(void)tftp_flush_pending_ctrl(srv, s);
			return;
		}
		uint32_t payload_len = len - 4U;
		if (payload_len > s->blksize) {
			tftp_session_release(s);
			tftp_queue_error(srv, local_port, from_node, from_port,
			    HAKIOS_TFTP_ERR_ILLEGAL_OP, "oversized data block");
			return;
		}
		uint16_t expect16 = (uint16_t)((s->rx_block + 1U) & 0xFFFFU);
		if (arg16 == expect16) {
			if (payload_len > HAKIOS_TFTP_RAM_FILE_MAX ||
			    s->wr_offset > HAKIOS_TFTP_RAM_FILE_MAX - payload_len) {
				tftp_session_release(s);
				tftp_queue_error(srv, local_port, from_node, from_port,
				    HAKIOS_TFTP_ERR_DISK_FULL, "file size cap exceeded");
				return;
			}
			uint32_t new_end = s->wr_offset + payload_len;
			if (payload_len > 0U) {
				if (!tftp_ram_ensure_room(srv, s->file, new_end)) {
					tftp_session_release(s);
					tftp_queue_error(srv, local_port, from_node, from_port,
					    HAKIOS_TFTP_ERR_DISK_FULL, "ram limit reached");
					return;
				}
				memcpy(s->file->data + s->wr_offset, data + 4U, payload_len);
			}
			s->wr_offset = new_end;
			if (new_end > s->file->size) {
				s->file->size = new_end;
			}
			s->rx_block++;
			srv->stats.data_rx_blocks++;
			srv->stats.data_rx_bytes += payload_len;

			bool is_last = (payload_len < s->blksize);
			if (is_last) {
				s->wrq_finishing = true;
			}
			if ((s->rx_block % s->wsize) == 0U || is_last) {
				tftp_queue_ack(srv, s, (uint16_t)(s->rx_block & 0xFFFFU));
			}
		} else if (arg16 == (uint16_t)(s->rx_block & 0xFFFFU)) {
			/* Duplicate DATA: re-ACK current block */
			tftp_queue_ack(srv, s, (uint16_t)(s->rx_block & 0xFFFFU));
		}
		return;
	}

	if (opcode == HAKIOS_TFTP_OP_ACK && !s->writing) {
		if (s->ctrl_pending) {
			/* Client ACKed before our OACK queue flushed; treat OACK as delivered */
			s->ctrl_pending = false;
		}
		if (s->awaiting_oack_ack) {
			if (arg16 != 0U) {
				return;
			}
			s->awaiting_oack_ack = false;
			s->window_start = 1U;
			s->next_block = 1U;
			s->window_end = s->wsize;
			s->sent_last = false;
			uint32_t budget = s->wsize;
			(void)tftp_pump_session(srv, s, &budget);
			return;
		}
		if (s->sent_last && arg16 == (uint16_t)((s->next_block - 1U) & 0xFFFFU)) {
			srv->stats.rrq_done++;
			tftp_session_release(s);
			return;
		}
		uint32_t base_prev = (s->window_start > 0U) ? (s->window_start - 1U) : 0U;
		uint16_t delta = (uint16_t)(arg16 - (uint16_t)(base_prev & 0xFFFFU));
		uint32_t ack_full;
		if (delta <= s->wsize + 1U) {
			ack_full = base_prev + (uint32_t)delta;
		} else {
			/* Out-of-window ACK: resend from start of current window */
			ack_full = base_prev;
		}
		s->window_start = ack_full + 1U;
		s->next_block = ack_full + 1U;
		s->window_end = ack_full + s->wsize;
		s->sent_last = false;
		uint32_t budget = s->wsize;
		(void)tftp_pump_session(srv, s, &budget);
		return;
	}

	if (opcode == HAKIOS_TFTP_OP_ERROR) {
		srv->stats.err_rx_cnt++;
		tftp_logf(srv, "mpss-tftp: client error %u on \"%s\" (%u:%u)\n",
		    arg16, s->file != NULL ? s->file->name : "?", from_node, from_port);
		tftp_session_release(s);
		return;
	}

	tftp_session_release(s);
	tftp_queue_error(srv, local_port, from_node, from_port, HAKIOS_TFTP_ERR_ILLEGAL_OP, "illegal op");
}

bool
hakios_tftp_has_pending(const struct hakios_tftp_server *srv)
{
	if (srv == NULL || !srv->initialized) {
		return false;
	}
	for (unsigned i = 0; i < HAKIOS_TFTP_PENDING_ERRS; i++) {
		if (srv->pending_errs[i].used) {
			return true;
		}
	}
	for (unsigned i = 0; i < HAKIOS_TFTP_MAX_SESSIONS; i++) {
		const struct hakios_tftp_session *s = &srv->sessions[i];
		if (!s->active) {
			continue;
		}
		if (s->ctrl_pending) {
			return true;
		}
		if (!s->writing && !s->awaiting_oack_ack && !s->sent_last && s->next_block <= s->window_end) {
			return true;
		}
	}
	return false;
}

bool
hakios_tftp_poll(struct hakios_tftp_server *srv)
{
	uint32_t budget = 64U;
	uint64_t now;

	if (srv == NULL || !srv->initialized) {
		return false;
	}
	now = tftp_now(srv);

	/* 1. Flush any deferred ERROR packets */
	for (unsigned i = 0; i < HAKIOS_TFTP_PENDING_ERRS && budget > 0U; i++) {
		struct hakios_tftp_pending_err *pe = &srv->pending_errs[i];
		if (!pe->used) {
			continue;
		}
		int rc = (srv->ops.send != NULL) ?
		    srv->ops.send(srv->ops.ctx, pe->local_port, pe->node, pe->port, pe->pkt, pe->len) : 0;
		if (rc == 0) {
			pe->used = false;
			budget--;
		} else if (rc == EAGAIN) {
			srv->stats.requeue_cnt++;
			break;
		} else {
			pe->used = false;
			g_tftp_err_drop_cnt++;
		}
	}

	/* 2. Resume deferred OACK / ACK / DATA transfers and reap stale sessions */
	for (unsigned i = 0; i < HAKIOS_TFTP_MAX_SESSIONS; i++) {
		struct hakios_tftp_session *s = &srv->sessions[i];
		if (!s->active) {
			continue;
		}
		if (now != 0ULL && s->last_activity_ms != 0ULL &&
		    now > s->last_activity_ms &&
		    (now - s->last_activity_ms) >= HAKIOS_TFTP_SESSION_TIMEOUT_MS) {
			srv->stats.timeout_reaps++;
			tftp_logf(srv, "mpss-tftp: session timeout (%u:%u \"%s\") -> reaped\n",
			    s->node, s->port, s->file != NULL ? s->file->name : "?");
			tftp_session_release(s);
			continue;
		}
		if (budget > 0U) {
			(void)tftp_pump_session(srv, s, &budget);
		}
	}

	return hakios_tftp_has_pending(srv);
}
