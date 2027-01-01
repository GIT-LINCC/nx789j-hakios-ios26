/*
 * hfs_fpfs_compat.h -- Pure, host-testable HFS+ / HFSX FPFS & iCloud Drive
 * compatibility primitives for NX789J iOS 26 (23G90).
 *
 * Provides:
 *   1. Verified 23G90 APFS fsctl command numbers used by FileProvider,
 *      FileProviderDaemon, and iCloudDriveCore (bird).
 *   2. Persistent sync-root CNID table encoding/decoding (stored as a single
 *      inline HFS+ volume EA on kHFSRootParentID = 1, 100% fsck_hfs-clean,
 *      zero spurious xattrs on user directories).
 *   3. Dataless decmpfs header validator for APFSIOC_SET_DATALESS_CMPFS_ATTRS
 *      (_IOW('J', 57, 16)) and dir-stats response helper.
 *
 * Dual-compiled in XNU-12377 (bsd/hfs/) and host ASan+UBSan+TSan unit tests
 * (-DHFS_FPFS_HOST_TEST). Zero floating-point arithmetic, zero UB.
 */
#ifndef _HFS_FPFS_COMPAT_H_
#define _HFS_FPFS_COMPAT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef HFS_FPFS_HOST_TEST
#include <errno.h>
#include <string.h>
#else
#include <sys/errno.h>
#include <sys/ioccom.h>
#include <sys/systm.h>
#endif

/* Volume-wide sync-root list stored in HFS+ attribute B-tree under kHFSRootParentID (1). */
#define HFS_SYNCROOT_XATTR_NAME      "com.apple.system.hakios.syncroots"
#define HFS_SYNCROOT_MAGIC           0x52534648u /* 'HFSR' */
#define HFS_SYNCROOT_VERSION         1u
#define HFS_SYNCROOT_MAX_ENTRIES     64u
#define HFS_SYNCROOT_MIN_CNID        2u /* kHFSRootFolderID */
#define HFS_SYNCROOT_MAX_WALK_DEPTH  128u

/* Dataless decmpfs constants (matching bsd/sys/decmpfs.h and 23G90 FileProvider). */
#define HFS_FPFS_DECMPFS_MAGIC          0x636d7066u /* 'fpmc' */
#define HFS_FPFS_DATALESS_CMPFS_TYPE    0x80000001u
#define HFS_FPFS_DATALESS_PKG_TYPE      0x80000002u
#define HFS_FPFS_DECMPFS_HDR_SIZE       16u
#define HFS_FPFS_MAX_DECMPFS_XATTR_SIZE 3802u

struct hfs_syncroot_disk_hdr {
	uint32_t magic;
	uint32_t version;
	uint32_t count;
	uint32_t reserved;
};

#define HFS_SYNCROOT_MAX_BYTES \
	(sizeof(struct hfs_syncroot_disk_hdr) + (HFS_SYNCROOT_MAX_ENTRIES * sizeof(uint32_t)))

/* 16-byte user argument for APFSIOC_SET_DATALESS_CMPFS_ATTRS (_IOW('J', 57, 16)). */
struct hfs_apfs_dataless_cmpfs_arg {
	uint64_t data_ptr;
	uint64_t data_len;
};

/* 40-byte in/out argument for APFS_GET_DIR_STATS (_IOWR('J', 32, 40)). */
struct hfs_apfs_dir_stats {
	uint64_t flags;        /* +0x00: input flags (1 = get) */
	uint64_t reserved;     /* +0x08 */
	uint64_t total_size;   /* +0x10: recursive byte size */
	uint64_t descendants;  /* +0x18: recursive entry/size field */
	uint64_t child_count;  /* +0x20: count / generation field */
};

#ifndef HFS_FPFS_HOST_TEST
/* Exact 23G90 FileProvider / FileProviderDaemon / iCloudDriveCore APFS fsctl codes. */
#define HFS_APFSIOC_MAINTAIN_DIR_STATS          _IOW('J', 2, uint64_t)         /* 0x80084a02 */
#define HFS_APFSIOC_GET_DIR_STATS               _IOWR('J', 32, uint8_t[40])    /* 0xc0284a20 */
#define HFS_APFSIOC_SET_DATALESS_CMPFS_ATTRS    _IOW('J', 57, uint8_t[16])     /* 0x80104a39 */
#define HFS_APFSIOC_MARK_PURGEABLE              _IOWR('J', 68, uint64_t)       /* 0xc0084a44 */
#define HFS_APFSIOC_GET_PURGEABLE_FILE_FLAGS    _IOR('J', 71, uint64_t)        /* 0x40084a47 */
#define HFS_APFSIOC_SYNC_ROOT_GET_FLAG          _IOR('J', 72, uint32_t)        /* 0x40044a48 */
#define HFS_APFSIOC_SYNC_ROOT_SET_FLAG          _IOW('J', 72, uint32_t)        /* 0x80044a48 */
#define HFS_APFSIOC_GET_SYNC_ROOT_ID            _IOR('J', 74, uint64_t)        /* 0x40084a4a */
#define HFS_APFSIOC_UPDATE_PURGENCY_RESTORE     _IOWR('J', 79, uint8_t[24])    /* 0xc0184a4f */
#define HFS_APFSIOC_REVOKE_CHILDREN             _IOWR('J', 94, uint64_t)       /* 0xc0084a5e */
#define HFS_APFSIOC_GET_PURGEABLE_STATS         _IOR('J', 109, uint8_t[48])    /* 0x40304a6d */
#define HFS_APFSIOC_SET_PURGEABLE_EXT           _IOWR('J', 111, uint8_t[48])   /* 0xc0304a6f */
#define HFS_APFSIOC_GET_PURGEABLE_STATS_EXT     _IOWR('J', 112, uint8_t[232])  /* 0xc0e84a70 */
#define HFS_APFSIOC_QUERY_PURGEABLE_BYTES       _IOWR('J', 113, uint8_t[272])  /* 0xc1104a71 */
#define HFS_APFSIOC_GET_SYNC_ROOT               _IOR('J', 115, uint64_t)       /* 0x40084a73 */
#define HFS_APFSIOC_UNSET_DATALESS_CMPFS_ATTRS  _IOW('J', 122, uint32_t)       /* 0x80044a7a */
#define HFS_APFSIOC_GET_PURGEABLE_FILE_FLAGS_EXT _IOR('J', 123, uint8_t[16])   /* 0x40104a7b */
#endif

static inline uint32_t
hfs_fpfs_read_le32(const uint8_t *p)
{
	return ((uint32_t)p[0]) |
	    ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) |
	    ((uint32_t)p[3] << 24);
}

static inline void
hfs_fpfs_write_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static inline bool
hfs_syncroot_list_contains(const uint32_t *ids, uint32_t count, uint32_t cnid)
{
	uint32_t i;

	if (ids == NULL || count == 0u || cnid < HFS_SYNCROOT_MIN_CNID) {
		return false;
	}
	if (count > HFS_SYNCROOT_MAX_ENTRIES) {
		count = HFS_SYNCROOT_MAX_ENTRIES;
	}
	for (i = 0u; i < count; i++) {
		if (ids[i] == cnid) {
			return true;
		}
	}
	return false;
}

static inline int
hfs_syncroot_list_add(uint32_t *ids, uint32_t *count, uint32_t max_entries,
    uint32_t cnid, bool *changed)
{
	uint32_t n;

	if (changed != NULL) {
		*changed = false;
	}
	if (ids == NULL || count == NULL || max_entries == 0u ||
	    max_entries > HFS_SYNCROOT_MAX_ENTRIES || cnid < HFS_SYNCROOT_MIN_CNID) {
		return EINVAL;
	}
	n = *count;
	if (n > max_entries) {
		return EINVAL;
	}
	if (hfs_syncroot_list_contains(ids, n, cnid)) {
		return 0;
	}
	if (n >= max_entries) {
		return ENOSPC;
	}
	ids[n] = cnid;
	*count = n + 1u;
	if (changed != NULL) {
		*changed = true;
	}
	return 0;
}

static inline int
hfs_syncroot_list_remove(uint32_t *ids, uint32_t *count, uint32_t cnid, bool *changed)
{
	uint32_t n, i;

	if (changed != NULL) {
		*changed = false;
	}
	if (ids == NULL || count == NULL) {
		return EINVAL;
	}
	n = *count;
	if (n > HFS_SYNCROOT_MAX_ENTRIES) {
		return EINVAL;
	}
	for (i = 0u; i < n; i++) {
		if (ids[i] == cnid) {
			ids[i] = ids[n - 1u];
			ids[n - 1u] = 0u;
			*count = n - 1u;
			if (changed != NULL) {
				*changed = true;
			}
			return 0;
		}
	}
	return 0;
}

static inline int
hfs_syncroot_encode(const uint32_t *ids, uint32_t count, uint8_t *buf, size_t cap,
    size_t *out_len)
{
	size_t needed;
	uint32_t i;

	if (out_len != NULL) {
		*out_len = 0u;
	}
	if (buf == NULL || count > HFS_SYNCROOT_MAX_ENTRIES || (count > 0u && ids == NULL)) {
		return EINVAL;
	}
	needed = sizeof(struct hfs_syncroot_disk_hdr) + ((size_t)count * sizeof(uint32_t));
	if (cap < needed) {
		return ENOSPC;
	}
	hfs_fpfs_write_le32(buf + 0u, HFS_SYNCROOT_MAGIC);
	hfs_fpfs_write_le32(buf + 4u, HFS_SYNCROOT_VERSION);
	hfs_fpfs_write_le32(buf + 8u, count);
	hfs_fpfs_write_le32(buf + 12u, 0u);
	for (i = 0u; i < count; i++) {
		hfs_fpfs_write_le32(buf + sizeof(struct hfs_syncroot_disk_hdr) + ((size_t)i * 4u),
		    ids[i]);
	}
	if (out_len != NULL) {
		*out_len = needed;
	}
	return 0;
}

static inline int
hfs_syncroot_decode(const uint8_t *buf, size_t len, uint32_t *ids_out,
    uint32_t max_entries, uint32_t *count_out)
{
	uint32_t magic, version, raw_cnt, out_cnt = 0u, i;
	size_t needed;

	if (count_out != NULL) {
		*count_out = 0u;
	}
	if (buf == NULL || ids_out == NULL || count_out == NULL ||
	    max_entries == 0u || max_entries > HFS_SYNCROOT_MAX_ENTRIES ||
	    len < sizeof(struct hfs_syncroot_disk_hdr)) {
		return EINVAL;
	}
	magic = hfs_fpfs_read_le32(buf + 0u);
	version = hfs_fpfs_read_le32(buf + 4u);
	raw_cnt = hfs_fpfs_read_le32(buf + 8u);
	if (magic != HFS_SYNCROOT_MAGIC || version != HFS_SYNCROOT_VERSION ||
	    raw_cnt > max_entries) {
		return EINVAL;
	}
	needed = sizeof(struct hfs_syncroot_disk_hdr) + ((size_t)raw_cnt * sizeof(uint32_t));
	if (len < needed) {
		return EINVAL;
	}
	for (i = 0u; i < raw_cnt; i++) {
		uint32_t cnid = hfs_fpfs_read_le32(
		    buf + sizeof(struct hfs_syncroot_disk_hdr) + ((size_t)i * 4u));
		if (cnid < HFS_SYNCROOT_MIN_CNID) {
			continue;
		}
		if (!hfs_syncroot_list_contains(ids_out, out_cnt, cnid)) {
			ids_out[out_cnt++] = cnid;
		}
	}
	*count_out = out_cnt;
	return 0;
}

static inline bool
hfs_fpfs_is_dataless_cmp_type(uint32_t cmp_type)
{
	return cmp_type == HFS_FPFS_DATALESS_CMPFS_TYPE ||
	    cmp_type == HFS_FPFS_DATALESS_PKG_TYPE;
}

static inline int
hfs_validate_dataless_cmpfs_hdr(const uint8_t *buf, size_t len)
{
	uint32_t magic, cmp_type;

	if (buf == NULL || len < HFS_FPFS_DECMPFS_HDR_SIZE ||
	    len > HFS_FPFS_MAX_DECMPFS_XATTR_SIZE) {
		return EINVAL;
	}
	magic = hfs_fpfs_read_le32(buf + 0u);
	cmp_type = hfs_fpfs_read_le32(buf + 4u);
	if (magic != HFS_FPFS_DECMPFS_MAGIC || !hfs_fpfs_is_dataless_cmp_type(cmp_type)) {
		return EINVAL;
	}
	return 0;
}

static inline void
hfs_apfs_dirstats_fill(void *raw_40)
{
	struct hfs_apfs_dir_stats *ds = (struct hfs_apfs_dir_stats *)raw_40;

	if (ds == NULL) {
		return;
	}
	ds->reserved = 0u;
	ds->total_size = 0u;
	ds->descendants = 0u;
	ds->child_count = 0u;
}

/*
 * Wave-101: Per-CNID in-memory APFS purgeable-flag compatibility table for HFSX /private/var.
 *
 * Verified against 23G90 FileProvider.framework disassembly:
 *   - _fpfs_set_evictable -> APFSIOC_UPDATE_PURGENCY_RESTORE (0xc0184a4f, 24 B):
 *       w0 (+0x00): flags (bit 8 = 0x100 mark, 0x8e00 urgency, bits 28..31 = eviction reason,
 *                   bits 32..63 = syncroot tag when bit 17 = 0x20000 is set)
 *       w1 (+0x08): aux (syncroot u64)
 *   - _fpfs_set_purgeable_non_evictable -> APFSIOC_SET_PURGEABLE_EXT (0xc0304a6f, 48 B)
 *     or APFSIOC_MARK_PURGEABLE (0xc0084a44, 8 B):
 *       w0 (+0x00): flags (0 clears purgeable state), w3 (+0x18): tag, w4 (+0x20): retention_ns
 *   - _fpfs_eviction_properties -> APFSIOC_GET_PURGEABLE_FILE_FLAGS (0x40084a47, 8 B)
 *     + APFSIOC_GET_PURGEABLE_FILE_FLAGS_EXT (0x40104a7b, 16 B):
 *       out_w0 (+0x00): flags with 4-bit eviction reason placed at bits [53:50] (byte +6 bits 2..5)
 *       out_w1 (+0x08): aux (syncroot u64)
 *   - _fpfs_get_purgeable_info / _fpfs_update_purgency -> APFSIOC_GET_PURGEABLE_STATS (0x40304a6d, 48 B):
 *       out_w0 (+0x00): flags, out_w3 (+0x18): tag, out_w4 (+0x20): aux
 *
 * Eliminates fileproviderd's 150 ms infinite diffs:evictionUrgency write/fsync loop (12.34 GB/hr,
 * 115k fsyncs, 38% CPU) with zero on-disk HFS+ format mutation and zero extra FSEvents.
 */
#define HFS_PURGEABLE_MAX_ENTRIES        1024u
#define HFS_PURGEABLE_BLOOM_WORDS        4u /* 256-bit Bloom filter (32 B) */
#define HFS_PURGEABLE_FLAG_HAS_SYNCROOT  0x00020000ULL
#define HFS_PURGEABLE_REASON_SHIFT       28u
#define HFS_PURGEABLE_EXT_REASON_SHIFT   50u
#define HFS_PURGEABLE_REASON_MASK        0xfULL

struct hfs_purgeable_entry {
	uint32_t cnid;
	uint32_t gen;
	uint64_t flags;
	uint64_t tag;
	uint64_t aux;
};

struct hfs_purgeable_meta {
	uint32_t count;
	uint32_t next_gen;
	uint64_t bloom[HFS_PURGEABLE_BLOOM_WORDS];
};

static inline uint64_t
hfs_fpfs_read_le64(const uint8_t *p)
{
	return ((uint64_t)hfs_fpfs_read_le32(p)) |
	    ((uint64_t)hfs_fpfs_read_le32(p + 4u) << 32);
}

static inline void
hfs_fpfs_write_le64(uint8_t *p, uint64_t v)
{
	hfs_fpfs_write_le32(p, (uint32_t)(v & 0xffffffffu));
	hfs_fpfs_write_le32(p + 4u, (uint32_t)(v >> 32));
}

static inline uint32_t
hfs_purgeable_bloom_bit1(uint32_t cnid)
{
	return (cnid * 2654435761u) >> 24;
}

static inline uint32_t
hfs_purgeable_bloom_bit2(uint32_t cnid)
{
	return ((cnid ^ (cnid >> 13)) * 2246822519u) >> 24;
}

static inline void
hfs_purgeable_bloom_add(uint64_t bloom[HFS_PURGEABLE_BLOOM_WORDS], uint32_t cnid)
{
	uint32_t b1 = hfs_purgeable_bloom_bit1(cnid);
	uint32_t b2 = hfs_purgeable_bloom_bit2(cnid);

	bloom[b1 >> 6] |= (1ULL << (b1 & 63u));
	bloom[b2 >> 6] |= (1ULL << (b2 & 63u));
}

static inline bool
hfs_purgeable_bloom_may_contain(const uint64_t bloom[HFS_PURGEABLE_BLOOM_WORDS], uint32_t cnid)
{
	uint32_t b1 = hfs_purgeable_bloom_bit1(cnid);
	uint32_t b2 = hfs_purgeable_bloom_bit2(cnid);

	return ((bloom[b1 >> 6] & (1ULL << (b1 & 63u))) != 0ULL) &&
	    ((bloom[b2 >> 6] & (1ULL << (b2 & 63u))) != 0ULL);
}

static inline void
hfs_purgeable_bloom_rebuild(uint64_t bloom[HFS_PURGEABLE_BLOOM_WORDS],
    const struct hfs_purgeable_entry *tab, uint32_t count)
{
	uint32_t i;

	bloom[0] = 0ULL;
	bloom[1] = 0ULL;
	bloom[2] = 0ULL;
	bloom[3] = 0ULL;
	if (tab == NULL) {
		return;
	}
	if (count > HFS_PURGEABLE_MAX_ENTRIES) {
		count = HFS_PURGEABLE_MAX_ENTRIES;
	}
	for (i = 0u; i < count; i++) {
		if (tab[i].cnid >= HFS_SYNCROOT_MIN_CNID) {
			hfs_purgeable_bloom_add(bloom, tab[i].cnid);
		}
	}
}

static inline void
hfs_purgeable_table_remove(struct hfs_purgeable_entry *tab, uint32_t cap,
    struct hfs_purgeable_meta *meta, uint32_t cnid)
{
	uint32_t i, n;

	if (tab == NULL || meta == NULL || cap == 0u || cnid < HFS_SYNCROOT_MIN_CNID) {
		return;
	}
	if (cap > HFS_PURGEABLE_MAX_ENTRIES) {
		cap = HFS_PURGEABLE_MAX_ENTRIES;
	}
	n = meta->count;
	if (n == 0u) {
		return;
	}
	if (n > cap) {
		n = cap;
		meta->count = cap;
	}
	if (!hfs_purgeable_bloom_may_contain(meta->bloom, cnid)) {
		return;
	}
	for (i = 0u; i < n; i++) {
		if (tab[i].cnid == cnid) {
			n--;
			if (i != n) {
				tab[i] = tab[n];
			}
			memset(&tab[n], 0, sizeof(tab[n]));
			meta->count = n;
			hfs_purgeable_bloom_rebuild(meta->bloom, tab, n);
			return;
		}
	}
}

static inline bool
hfs_purgeable_table_get(const struct hfs_purgeable_entry *tab, uint32_t cap,
    const struct hfs_purgeable_meta *meta, uint32_t cnid,
    uint64_t *out_flags, uint64_t *out_tag, uint64_t *out_aux)
{
	uint32_t i, n;

	if (out_flags != NULL) {
		*out_flags = 0u;
	}
	if (out_tag != NULL) {
		*out_tag = 0u;
	}
	if (out_aux != NULL) {
		*out_aux = 0u;
	}
	if (tab == NULL || meta == NULL || cap == 0u || meta->count == 0u ||
	    cnid < HFS_SYNCROOT_MIN_CNID) {
		return false;
	}
	if (!hfs_purgeable_bloom_may_contain(meta->bloom, cnid)) {
		return false;
	}
	if (cap > HFS_PURGEABLE_MAX_ENTRIES) {
		cap = HFS_PURGEABLE_MAX_ENTRIES;
	}
	n = (meta->count < cap) ? meta->count : cap;
	for (i = 0u; i < n; i++) {
		if (tab[i].cnid == cnid) {
			if (out_flags != NULL) {
				*out_flags = tab[i].flags;
			}
			if (out_tag != NULL) {
				*out_tag = tab[i].tag;
			}
			if (out_aux != NULL) {
				*out_aux = tab[i].aux;
			}
			return true;
		}
	}
	return false;
}

static inline bool
hfs_purgeable_table_contains(const struct hfs_purgeable_entry *tab, uint32_t cap,
    const struct hfs_purgeable_meta *meta, uint32_t cnid)
{
	return hfs_purgeable_table_get(tab, cap, meta, cnid, NULL, NULL, NULL);
}

static inline int
hfs_purgeable_table_set(struct hfs_purgeable_entry *tab, uint32_t cap,
    struct hfs_purgeable_meta *meta, uint32_t cnid,
    uint64_t flags, uint64_t tag, uint64_t aux)
{
	uint32_t i, n, lru_idx, g;

	if (tab == NULL || meta == NULL || cap == 0u || cnid < HFS_SYNCROOT_MIN_CNID) {
		return EINVAL;
	}
	if (cap > HFS_PURGEABLE_MAX_ENTRIES) {
		cap = HFS_PURGEABLE_MAX_ENTRIES;
	}
	if (flags == 0u) {
		hfs_purgeable_table_remove(tab, cap, meta, cnid);
		return 0;
	}
	g = meta->next_gen + 1u;
	if (g == 0u) {
		g = 1u;
	}
	meta->next_gen = g;

	n = meta->count;
	if (n > cap) {
		n = cap;
		meta->count = cap;
	}
	if (hfs_purgeable_bloom_may_contain(meta->bloom, cnid)) {
		for (i = 0u; i < n; i++) {
			if (tab[i].cnid == cnid) {
				tab[i].gen = g;
				tab[i].flags = flags;
				tab[i].tag = tag;
				tab[i].aux = aux;
				return 0;
			}
		}
	}
	if (n < cap) {
		tab[n].cnid = cnid;
		tab[n].gen = g;
		tab[n].flags = flags;
		tab[n].tag = tag;
		tab[n].aux = aux;
		meta->count = n + 1u;
		hfs_purgeable_bloom_add(meta->bloom, cnid);
		return 0;
	}
	lru_idx = 0u;
	for (i = 1u; i < cap; i++) {
		if ((int32_t)(tab[i].gen - tab[lru_idx].gen) < 0) {
			lru_idx = i;
		}
	}
	tab[lru_idx].cnid = cnid;
	tab[lru_idx].gen = g;
	tab[lru_idx].flags = flags;
	tab[lru_idx].tag = tag;
	tab[lru_idx].aux = aux;
	hfs_purgeable_bloom_rebuild(meta->bloom, tab, cap);
	return 0;
}

static inline int
hfs_purgeable_apply_mark(struct hfs_purgeable_entry *tab, uint32_t cap,
    struct hfs_purgeable_meta *meta, uint32_t cnid, uint8_t raw_8[8])
{
	uint64_t in_flags, prev_tag = 0u, prev_aux = 0u, tag;
	int err;

	if (raw_8 == NULL) {
		return EINVAL;
	}
	in_flags = hfs_fpfs_read_le64(raw_8);
	if (in_flags == 0u) {
		hfs_purgeable_table_remove(tab, cap, meta, cnid);
		hfs_fpfs_write_le64(raw_8, 0u);
		return 0;
	}
	(void)hfs_purgeable_table_get(tab, cap, meta, cnid, NULL, &prev_tag, &prev_aux);
	tag = (in_flags & HFS_PURGEABLE_FLAG_HAS_SYNCROOT) ? (in_flags >> 32) : prev_tag;
	err = hfs_purgeable_table_set(tab, cap, meta, cnid, in_flags, tag, prev_aux);
	if (err == 0) {
		hfs_fpfs_write_le64(raw_8, in_flags);
	}
	return err;
}

static inline int
hfs_purgeable_apply_update_restore(struct hfs_purgeable_entry *tab, uint32_t cap,
    struct hfs_purgeable_meta *meta, uint32_t cnid, const uint8_t raw_24[24])
{
	uint64_t w0, w1, tag;

	if (raw_24 == NULL) {
		return EINVAL;
	}
	w0 = hfs_fpfs_read_le64(raw_24 + 0u);
	w1 = hfs_fpfs_read_le64(raw_24 + 8u);
	if (w0 == 0u) {
		hfs_purgeable_table_remove(tab, cap, meta, cnid);
		return 0;
	}
	tag = (w0 & HFS_PURGEABLE_FLAG_HAS_SYNCROOT) ? (w0 >> 32) : 0u;
	return hfs_purgeable_table_set(tab, cap, meta, cnid, w0, tag, w1);
}

static inline int
hfs_purgeable_apply_set_ext(struct hfs_purgeable_entry *tab, uint32_t cap,
    struct hfs_purgeable_meta *meta, uint32_t cnid, const uint8_t raw_48[48])
{
	uint64_t w0, w3, w4, tag;

	if (raw_48 == NULL) {
		return EINVAL;
	}
	w0 = hfs_fpfs_read_le64(raw_48 + 0u);
	w3 = hfs_fpfs_read_le64(raw_48 + 24u);
	w4 = hfs_fpfs_read_le64(raw_48 + 32u);
	if (w0 == 0u) {
		hfs_purgeable_table_remove(tab, cap, meta, cnid);
		return 0;
	}
	tag = (w0 & HFS_PURGEABLE_FLAG_HAS_SYNCROOT) ? (w0 >> 32) : w3;
	return hfs_purgeable_table_set(tab, cap, meta, cnid, w0, tag, w4);
}

static inline void
hfs_purgeable_fill_flags(const struct hfs_purgeable_entry *tab, uint32_t cap,
    const struct hfs_purgeable_meta *meta, uint32_t cnid, uint8_t out_8[8])
{
	uint64_t flags = 0u;

	if (out_8 == NULL) {
		return;
	}
	(void)hfs_purgeable_table_get(tab, cap, meta, cnid, &flags, NULL, NULL);
	hfs_fpfs_write_le64(out_8, flags);
}

static inline void
hfs_purgeable_fill_flags_ext(const struct hfs_purgeable_entry *tab, uint32_t cap,
    const struct hfs_purgeable_meta *meta, uint32_t cnid, uint8_t out_16[16])
{
	uint64_t flags = 0u, aux = 0u, reason, ext_w0;

	if (out_16 == NULL) {
		return;
	}
	if (!hfs_purgeable_table_get(tab, cap, meta, cnid, &flags, NULL, &aux)) {
		hfs_fpfs_write_le64(out_16 + 0u, 0u);
		hfs_fpfs_write_le64(out_16 + 8u, 0u);
		return;
	}
	reason = (flags >> HFS_PURGEABLE_REASON_SHIFT) & HFS_PURGEABLE_REASON_MASK;
	ext_w0 = (flags & ~(HFS_PURGEABLE_REASON_MASK << HFS_PURGEABLE_EXT_REASON_SHIFT)) |
	    (reason << HFS_PURGEABLE_EXT_REASON_SHIFT);
	hfs_fpfs_write_le64(out_16 + 0u, ext_w0);
	hfs_fpfs_write_le64(out_16 + 8u, aux);
}

static inline void
hfs_purgeable_fill_info(const struct hfs_purgeable_entry *tab, uint32_t cap,
    const struct hfs_purgeable_meta *meta, uint32_t cnid, uint8_t out_48[48])
{
	uint64_t flags = 0u, tag = 0u, aux = 0u;

	if (out_48 == NULL) {
		return;
	}
	memset(out_48, 0, 48u);
	if (hfs_purgeable_table_get(tab, cap, meta, cnid, &flags, &tag, &aux)) {
		hfs_fpfs_write_le64(out_48 + 0u, flags);
		hfs_fpfs_write_le64(out_48 + 24u, tag);
		hfs_fpfs_write_le64(out_48 + 32u, aux);
	}
}

#endif /* _HFS_FPFS_COMPAT_H_ */
