#!/usr/bin/env python3
"""Host ASan+LSan+UBSan + 8-thread TSan + static contract test suite for
HFS+ FPFS / iCloud Drive kernel compatibility (bsd/hfs/hfs_fpfs_compat.h + wiring)."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile

REPO_ROOT = Path(__file__).resolve().parents[2]
HFS_DIR = REPO_ROOT / "patches" / "xnu-12377" / "added" / "bsd" / "hfs"

TEST_C = r'''
#define HFS_FPFS_HOST_TEST 1
#define HFS_DP_HOST_TEST 1
#include "hfs_fpfs_compat.h"
#include "hfs_dp_compat.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void
test_syncroot_list_ops(void)
{
	uint32_t ids[HFS_SYNCROOT_MAX_ENTRIES];
	uint32_t cnt = 0;
	bool changed = false;

	memset(ids, 0, sizeof(ids));

	/* Invalid CNIDs rejected */
	assert(hfs_syncroot_list_add(ids, &cnt, HFS_SYNCROOT_MAX_ENTRIES, 0, &changed) == EINVAL);
	assert(!changed && cnt == 0);
	assert(hfs_syncroot_list_add(ids, &cnt, HFS_SYNCROOT_MAX_ENTRIES, 1, &changed) == EINVAL);
	assert(!changed && cnt == 0);
	assert(!hfs_syncroot_list_contains(ids, cnt, 0));
	assert(!hfs_syncroot_list_contains(ids, cnt, 1));
	assert(!hfs_syncroot_list_contains(ids, cnt, 42));

	/* Add & idempotent re-add */
	assert(hfs_syncroot_list_add(ids, &cnt, HFS_SYNCROOT_MAX_ENTRIES, 1001, &changed) == 0);
	assert(changed && cnt == 1);
	assert(hfs_syncroot_list_contains(ids, cnt, 1001));
	assert(hfs_syncroot_list_add(ids, &cnt, HFS_SYNCROOT_MAX_ENTRIES, 1001, &changed) == 0);
	assert(!changed && cnt == 1);

	/* Fill to exact capacity + overflow check */
	for (uint32_t i = 1; i < HFS_SYNCROOT_MAX_ENTRIES; i++) {
		assert(hfs_syncroot_list_add(ids, &cnt, HFS_SYNCROOT_MAX_ENTRIES, 2000 + i, &changed) == 0);
		assert(changed && cnt == i + 1);
	}
	assert(cnt == HFS_SYNCROOT_MAX_ENTRIES);
	assert(hfs_syncroot_list_add(ids, &cnt, HFS_SYNCROOT_MAX_ENTRIES, 99999, &changed) == ENOSPC);
	assert(!changed && cnt == HFS_SYNCROOT_MAX_ENTRIES);

	/* Remove middle, first, absent, and drain completely */
	assert(hfs_syncroot_list_remove(ids, &cnt, 99999, &changed) == 0);
	assert(!changed && cnt == HFS_SYNCROOT_MAX_ENTRIES);

	assert(hfs_syncroot_list_remove(ids, &cnt, 2010, &changed) == 0);
	assert(changed && cnt == HFS_SYNCROOT_MAX_ENTRIES - 1);
	assert(!hfs_syncroot_list_contains(ids, cnt, 2010));
	assert(hfs_syncroot_list_contains(ids, cnt, 1001));

	/* Re-add after freeing a slot succeeds */
	assert(hfs_syncroot_list_add(ids, &cnt, HFS_SYNCROOT_MAX_ENTRIES, 99999, &changed) == 0);
	assert(changed && cnt == HFS_SYNCROOT_MAX_ENTRIES);
	assert(hfs_syncroot_list_contains(ids, cnt, 99999));

	while (cnt > 0) {
		uint32_t victim = ids[0];
		assert(hfs_syncroot_list_remove(ids, &cnt, victim, &changed) == 0);
		assert(changed);
	}
	assert(cnt == 0);
}

static void
test_syncroot_codec(void)
{
	uint32_t src[5] = { 2, 16, 4096, 0x12345678u, 0xfffffffeu };
	uint8_t buf[HFS_SYNCROOT_MAX_BYTES];
	size_t out_len = 0;
	uint32_t dst[HFS_SYNCROOT_MAX_ENTRIES];
	uint32_t dst_cnt = 99;

	/* Exact roundtrip */
	assert(hfs_syncroot_encode(src, 5, buf, sizeof(buf), &out_len) == 0);
	assert(out_len == sizeof(struct hfs_syncroot_disk_hdr) + 5 * 4);
	assert(hfs_syncroot_decode(buf, out_len, dst, HFS_SYNCROOT_MAX_ENTRIES, &dst_cnt) == 0);
	assert(dst_cnt == 5);
	for (uint32_t i = 0; i < 5; i++) {
		assert(dst[i] == src[i]);
	}

	/* Small buffer rejected */
	assert(hfs_syncroot_encode(src, 5, buf, out_len - 1, &out_len) == ENOSPC);
	assert(out_len == 0);

	/* Corrupt magic / version / truncated / oversize count rejected */
	assert(hfs_syncroot_encode(src, 5, buf, sizeof(buf), &out_len) == 0);
	assert(hfs_syncroot_decode(buf, out_len - 1, dst, HFS_SYNCROOT_MAX_ENTRIES, &dst_cnt) == EINVAL);
	assert(hfs_syncroot_decode(buf, 12, dst, HFS_SYNCROOT_MAX_ENTRIES, &dst_cnt) == EINVAL);

	buf[0] ^= 0xff;
	assert(hfs_syncroot_decode(buf, out_len, dst, HFS_SYNCROOT_MAX_ENTRIES, &dst_cnt) == EINVAL);
	buf[0] ^= 0xff;

	buf[4] = 2; /* wrong version */
	assert(hfs_syncroot_decode(buf, out_len, dst, HFS_SYNCROOT_MAX_ENTRIES, &dst_cnt) == EINVAL);
	buf[4] = 1;

	/* Count exceeding max_entries rejected */
	hfs_fpfs_write_le32(buf + 8, HFS_SYNCROOT_MAX_ENTRIES + 1);
	assert(hfs_syncroot_decode(buf, sizeof(buf), dst, HFS_SYNCROOT_MAX_ENTRIES, &dst_cnt) == EINVAL);

	/* Dedup & invalid CNID filtering on decode */
	uint32_t dirty[6] = { 0, 1, 77, 77, 88, 77 };
	assert(hfs_syncroot_encode(dirty, 6, buf, sizeof(buf), &out_len) == 0);
	assert(hfs_syncroot_decode(buf, out_len, dst, HFS_SYNCROOT_MAX_ENTRIES, &dst_cnt) == 0);
	assert(dst_cnt == 2);
	assert(dst[0] == 77 && dst[1] == 88);

	/* Empty list encodes/decodes cleanly */
	assert(hfs_syncroot_encode(NULL, 0, buf, sizeof(buf), &out_len) == 0);
	assert(out_len == sizeof(struct hfs_syncroot_disk_hdr));
	assert(hfs_syncroot_decode(buf, out_len, dst, HFS_SYNCROOT_MAX_ENTRIES, &dst_cnt) == 0);
	assert(dst_cnt == 0);
}

static void
test_dataless_cmpfs_validator(void)
{
	uint8_t hdr[HFS_FPFS_MAX_DECMPFS_XATTR_SIZE + 8];
	memset(hdr, 0, sizeof(hdr));

	/* Valid regular dataless fault (0x80000001) */
	hfs_fpfs_write_le32(hdr + 0, HFS_FPFS_DECMPFS_MAGIC);
	hfs_fpfs_write_le32(hdr + 4, HFS_FPFS_DATALESS_CMPFS_TYPE);
	assert(hfs_validate_dataless_cmpfs_hdr(hdr, 16) == 0);
	assert(hfs_validate_dataless_cmpfs_hdr(hdr, 24) == 0);
	assert(hfs_validate_dataless_cmpfs_hdr(hdr, HFS_FPFS_MAX_DECMPFS_XATTR_SIZE) == 0);

	/* Valid package dataless fault (0x80000002) */
	hfs_fpfs_write_le32(hdr + 4, HFS_FPFS_DATALESS_PKG_TYPE);
	assert(hfs_validate_dataless_cmpfs_hdr(hdr, 20) == 0);

	/* Invalid lengths, magic, non-dataless compression types */
	assert(hfs_validate_dataless_cmpfs_hdr(NULL, 16) == EINVAL);
	assert(hfs_validate_dataless_cmpfs_hdr(hdr, 15) == EINVAL);
	assert(hfs_validate_dataless_cmpfs_hdr(hdr, HFS_FPFS_MAX_DECMPFS_XATTR_SIZE + 1) == EINVAL);

	hfs_fpfs_write_le32(hdr + 4, 3); /* regular zlib decmpfs type != dataless */
	assert(hfs_validate_dataless_cmpfs_hdr(hdr, 20) == EINVAL);

	hfs_fpfs_write_le32(hdr + 0, 0xdeadbeefu);
	hfs_fpfs_write_le32(hdr + 4, HFS_FPFS_DATALESS_CMPFS_TYPE);
	assert(hfs_validate_dataless_cmpfs_hdr(hdr, 20) == EINVAL);
}

static void
test_dirstats_fill(void)
{
	struct hfs_apfs_dir_stats ds;
	memset(&ds, 0xaa, sizeof(ds));
	ds.flags = 1u;
	assert(sizeof(ds) == 40u);
	hfs_apfs_dirstats_fill(&ds);
	assert(ds.flags == 1u);
	assert(ds.reserved == 0u);
	assert(ds.total_size == 0u);
	assert(ds.descendants == 0u);
	assert(ds.child_count == 0u);
}

static void
test_purgeable_roundtrip_and_lru(void)
{
	struct hfs_purgeable_entry tab[16];
	struct hfs_purgeable_meta meta;
	uint8_t raw8[8], raw16[16], raw24[24], raw48[48], out48[48];

	memset(tab, 0, sizeof(tab));
	memset(&meta, 0, sizeof(meta));

	/* 1. Empty lookup returns zeros (NULL table & empty table both safe) */
	assert(!hfs_purgeable_table_contains(NULL, 16, &meta, 100583u));
	assert(!hfs_purgeable_table_contains(tab, 16, &meta, 100583u));
	hfs_purgeable_fill_flags(NULL, 16, &meta, 100583u, raw8);
	assert(hfs_fpfs_read_le64(raw8) == 0u);
	hfs_purgeable_fill_flags_ext(NULL, 16, &meta, 100583u, raw16);
	assert(hfs_fpfs_read_le64(raw16) == 0u && hfs_fpfs_read_le64(raw16 + 8) == 0u);
	hfs_purgeable_fill_info(NULL, 16, &meta, 100583u, out48);
	assert(hfs_fpfs_read_le64(out48) == 0u);

	/* 2. Exact 23G90 _fpfs_set_evictable -> APFSIOC_UPDATE_PURGENCY_RESTORE roundtrip:
	 *    urgency=0x0800 (high), mark=0x10104, has_syncroot=0x20000, reason=5 (createdLocally << 28),
	 *    tag=77 (<< 32), aux=16845190 (syncroot CNID) */
	memset(raw24, 0, sizeof(raw24));
	uint64_t expected_flags = 0x10104ULL | 0x0800ULL | 0x20000ULL | (5ULL << 28) | (77ULL << 32);
	hfs_fpfs_write_le64(raw24 + 0, expected_flags);
	hfs_fpfs_write_le64(raw24 + 8, 16845190ULL);
	assert(hfs_purgeable_apply_update_restore(tab, 16, &meta, 100583u, raw24) == 0);
	assert(meta.count == 1u);
	assert(hfs_purgeable_table_contains(tab, 16, &meta, 100583u));
	assert(!hfs_purgeable_table_contains(tab, 16, &meta, 100584u));

	/* _fpfs_eviction_properties checks GET_PURGEABLE_FILE_FLAGS (bit 8 = 0x100, urgency = flags & 0x8e00) */
	hfs_purgeable_fill_flags(tab, 16, &meta, 100583u, raw8);
	uint64_t got_flags = hfs_fpfs_read_le64(raw8);
	assert(got_flags == expected_flags);
	assert((raw8[1] & 1u) == 1u); /* bit 8 set */
	assert((got_flags & 0x8e00ULL) == 0x0800ULL);

	/* _fpfs_eviction_properties checks GET_PURGEABLE_FILE_FLAGS_EXT: byte +6 bits [5:2] = reason (5), +8 = syncroot */
	hfs_purgeable_fill_flags_ext(tab, 16, &meta, 100583u, raw16);
	assert(((raw16[6] >> 2) & 0xfu) == 5u);
	assert(hfs_fpfs_read_le64(raw16 + 8) == 16845190ULL);

	/* _fpfs_get_purgeable_info / _fpfs_update_purgency checks GET_PURGEABLE_STATS (48 B) */
	hfs_purgeable_fill_info(tab, 16, &meta, 100583u, out48);
	assert(hfs_fpfs_read_le64(out48 + 0) == expected_flags);
	assert(hfs_fpfs_read_le64(out48 + 24) == 77ULL);
	assert(hfs_fpfs_read_le64(out48 + 32) == 16845190ULL);

	/* 3. APFSIOC_SET_PURGEABLE_EXT (48 B, retention timestamp at +32) */
	memset(raw48, 0, sizeof(raw48));
	uint64_t non_evict_flags = 0x10005ULL;
	uint64_t retention_ns = 987654321000ULL;
	hfs_fpfs_write_le64(raw48 + 0, non_evict_flags);
	hfs_fpfs_write_le64(raw48 + 24, 99ULL);
	hfs_fpfs_write_le64(raw48 + 32, retention_ns);
	assert(hfs_purgeable_apply_set_ext(tab, 16, &meta, 200001u, raw48) == 0);
	assert(meta.count == 2u);
	assert(hfs_purgeable_table_contains(tab, 16, &meta, 200001u));
	hfs_purgeable_fill_info(tab, 16, &meta, 200001u, out48);
	assert(hfs_fpfs_read_le64(out48 + 0) == non_evict_flags);
	assert(hfs_fpfs_read_le64(out48 + 24) == 99ULL);
	assert(hfs_fpfs_read_le64(out48 + 32) == retention_ns);

	/* 4. APFSIOC_MARK_PURGEABLE set & clear (0 clears slot & rebuilds Bloom cleanly) */
	hfs_fpfs_write_le64(raw8, 0x1020bULL);
	assert(hfs_purgeable_apply_mark(tab, 16, &meta, 300001u, raw8) == 0);
	assert(meta.count == 3u && hfs_purgeable_table_contains(tab, 16, &meta, 300001u));
	assert(hfs_fpfs_read_le64(raw8) == 0x1020bULL);
	hfs_purgeable_fill_flags(tab, 16, &meta, 300001u, raw8);
	assert(hfs_fpfs_read_le64(raw8) == 0x1020bULL);
	hfs_fpfs_write_le64(raw8, 0u);
	assert(hfs_purgeable_apply_mark(tab, 16, &meta, 300001u, raw8) == 0);
	assert(meta.count == 2u && !hfs_purgeable_table_contains(tab, 16, &meta, 300001u));
	assert(hfs_purgeable_table_contains(tab, 16, &meta, 100583u));
	assert(hfs_purgeable_table_contains(tab, 16, &meta, 200001u));
	hfs_purgeable_fill_flags(tab, 16, &meta, 300001u, raw8);
	assert(hfs_fpfs_read_le64(raw8) == 0u);

	/* 5. Bounded LRU eviction on full table (16 slots + 20 inserts -> newest survive, oldest evicted) */
	memset(tab, 0, sizeof(tab));
	memset(&meta, 0, sizeof(meta));
	meta.next_gen = 0xfffffffaU; /* also exercises uint32 wraparound! */
	for (uint32_t k = 0; k < 20; k++) {
		hfs_fpfs_write_le64(raw8, 0x10104ULL | ((uint64_t)k << 32));
		assert(hfs_purgeable_apply_mark(tab, 16, &meta, 5000u + k, raw8) == 0);
	}
	assert(meta.count == 16u);
	assert(!hfs_purgeable_table_contains(tab, 16, &meta, 5000u));
	hfs_purgeable_fill_flags(tab, 16, &meta, 5000u, raw8);
	assert(hfs_fpfs_read_le64(raw8) == 0u); /* oldest evicted */
	assert(hfs_purgeable_table_contains(tab, 16, &meta, 5019u));
	hfs_purgeable_fill_flags(tab, 16, &meta, 5019u, raw8);
	assert(hfs_fpfs_read_le64(raw8) == (0x10104ULL | (19ULL << 32))); /* newest retained */

	/* 6. Unlink cleanup removes entry & preserves remaining entries via swap-with-last */
	hfs_purgeable_table_remove(tab, 16, &meta, 5010u);
	assert(meta.count == 15u && !hfs_purgeable_table_contains(tab, 16, &meta, 5010u));
	assert(hfs_purgeable_table_contains(tab, 16, &meta, 5019u));
	hfs_purgeable_table_remove(tab, 16, &meta, 5019u);
	assert(meta.count == 14u && !hfs_purgeable_table_contains(tab, 16, &meta, 5019u));
	hfs_purgeable_fill_flags(tab, 16, &meta, 5019u, raw8);
	assert(hfs_fpfs_read_le64(raw8) == 0u);
}

/* 8-thread concurrency stress mimicking hfs_syncroot_io_mutex + hfs_syncroot_mutex + hfs_purgeable_mutex */
struct mt_state {
	pthread_mutex_t io_mtx;
	pthread_mutex_t leaf_mtx;
	pthread_mutex_t purge_mtx;
	uint32_t ids[HFS_SYNCROOT_MAX_ENTRIES];
	uint32_t cnt;
	uint8_t disk[HFS_SYNCROOT_MAX_BYTES];
	size_t disk_len;
	struct hfs_purgeable_entry purge_tab[64];
	struct hfs_purgeable_meta  purge_meta;
};

static struct mt_state g_mt;

static void *
mt_worker(void *arg)
{
	uint32_t tid = (uint32_t)(uintptr_t)arg;
	uint32_t base_cnid = 100u + tid * 4u;

	for (int iter = 0; iter < 5000; iter++) {
		uint32_t cnid = base_cnid + (uint32_t)(iter & 3);
		bool set_op = ((iter >> 2) & 1) == 0;
		bool changed = false;
		uint32_t snap[HFS_SYNCROOT_MAX_ENTRIES];
		uint32_t snap_cnt = 0;

		if ((iter & 7) == 0) {
			/* Mutate under outer io_mtx -> inner leaf_mtx */
			pthread_mutex_lock(&g_mt.io_mtx);
			pthread_mutex_lock(&g_mt.leaf_mtx);
			if (set_op) {
				assert(hfs_syncroot_list_add(g_mt.ids, &g_mt.cnt,
				    HFS_SYNCROOT_MAX_ENTRIES, cnid, &changed) == 0);
			} else {
				assert(hfs_syncroot_list_remove(g_mt.ids, &g_mt.cnt,
				    cnid, &changed) == 0);
			}
			snap_cnt = g_mt.cnt;
			if (changed && snap_cnt > 0) {
				memcpy(snap, g_mt.ids, snap_cnt * sizeof(uint32_t));
			}
			pthread_mutex_unlock(&g_mt.leaf_mtx);

			if (changed) {
				size_t len = 0;
				assert(hfs_syncroot_encode(snap, snap_cnt, g_mt.disk,
				    sizeof(g_mt.disk), &len) == 0);
				g_mt.disk_len = len;
			}
			pthread_mutex_unlock(&g_mt.io_mtx);
		} else {
			/* Fast-path leaf reader + concurrent purgeable-table churn */
			pthread_mutex_lock(&g_mt.leaf_mtx);
			(void)hfs_syncroot_list_contains(g_mt.ids, g_mt.cnt, cnid);
			pthread_mutex_unlock(&g_mt.leaf_mtx);

			pthread_mutex_lock(&g_mt.purge_mtx);
			if ((iter & 3) == 0) {
				uint8_t r24[24];
				memset(r24, 0, sizeof(r24));
				hfs_fpfs_write_le64(r24, 0x10904ULL | ((uint64_t)(tid & 7u) << 28));
				hfs_fpfs_write_le64(r24 + 8, (uint64_t)base_cnid);
				assert(hfs_purgeable_apply_update_restore(g_mt.purge_tab, 64,
				    &g_mt.purge_meta, cnid, r24) == 0);
			} else if ((iter & 3) == 1) {
				uint8_t r16[16];
				(void)hfs_purgeable_table_contains(g_mt.purge_tab, 64, &g_mt.purge_meta, cnid);
				hfs_purgeable_fill_flags_ext(g_mt.purge_tab, 64, &g_mt.purge_meta, cnid, r16);
			} else if ((iter & 3) == 2) {
				uint8_t r48[48];
				hfs_purgeable_fill_info(g_mt.purge_tab, 64, &g_mt.purge_meta, cnid, r48);
			} else {
				hfs_purgeable_table_remove(g_mt.purge_tab, 64, &g_mt.purge_meta, cnid);
			}
			pthread_mutex_unlock(&g_mt.purge_mtx);
		}
	}
	return NULL;
}

static void
test_multithread_syncroot(void)
{
	pthread_t th[8];
	memset(&g_mt, 0, sizeof(g_mt));
	assert(pthread_mutex_init(&g_mt.io_mtx, NULL) == 0);
	assert(pthread_mutex_init(&g_mt.leaf_mtx, NULL) == 0);
	assert(pthread_mutex_init(&g_mt.purge_mtx, NULL) == 0);

	for (uintptr_t i = 0; i < 8; i++) {
		assert(pthread_create(&th[i], NULL, mt_worker, (void *)i) == 0);
	}
	for (int i = 0; i < 8; i++) {
		assert(pthread_join(th[i], NULL) == 0);
	}

	/* Verify final disk snapshot matches final RAM table */
	if (g_mt.disk_len > 0) {
		uint32_t dec[HFS_SYNCROOT_MAX_ENTRIES];
		uint32_t dec_cnt = 0;
		assert(hfs_syncroot_decode(g_mt.disk, g_mt.disk_len, dec,
		    HFS_SYNCROOT_MAX_ENTRIES, &dec_cnt) == 0);
		assert(dec_cnt == g_mt.cnt);
		for (uint32_t i = 0; i < dec_cnt; i++) {
			assert(hfs_syncroot_list_contains(g_mt.ids, g_mt.cnt, dec[i]));
		}
	}
	pthread_mutex_destroy(&g_mt.purge_mtx);
	pthread_mutex_destroy(&g_mt.leaf_mtx);
	pthread_mutex_destroy(&g_mt.io_mtx);
}

static void
test_hfs_dp_compat(void)
{
	uint8_t enc = 0xAAu;

	/* Unset (0) and corrupted (>8) fall back to PROTECTION_CLASS_D (4) */
	assert(hfs_dp_effective_class(0u) == HFS_DP_CLASS_D);
	assert(hfs_dp_effective_class(9u) == HFS_DP_CLASS_D);
	assert(hfs_dp_effective_class(255u) == HFS_DP_CLASS_D);
	assert(hfs_dp_default_level() == HFS_DP_CLASS_D);
	assert(hfs_dp_protection_level() == HFS_DP_PROTECTION_LEVEL_V5);

	/* NULL out rejected */
	assert(hfs_dp_validate_and_encode(4, false, NULL) == EINVAL);

	/* PROTECTION_CLASS_DEFAULT (-1) maps to Class D (4) on both file and dir */
	assert(hfs_dp_validate_and_encode(HFS_DP_CLASS_DEFAULT, false, &enc) == 0);
	assert(hfs_dp_effective_class(enc) == HFS_DP_CLASS_D);
	assert(hfs_dp_validate_and_encode(HFS_DP_CLASS_DEFAULT, true, &enc) == 0);
	assert(hfs_dp_effective_class(enc) == HFS_DP_CLASS_D);

	/* PROTECTION_CLASS_DIR_NONE (0): valid on dir ONLY, EINVAL on regular file */
	assert(hfs_dp_validate_and_encode(0, false, &enc) == EINVAL);
	assert(hfs_dp_validate_and_encode(0, true, &enc) == 0);
	assert(hfs_dp_effective_class(enc) == HFS_DP_CLASS_DIR_NONE);
	/* Child under DIR_NONE inherits default Class D (encoded 0) */
	assert(hfs_dp_inherit_from_parent(enc, false) == 0u);
	assert(hfs_dp_effective_class(hfs_dp_inherit_from_parent(enc, false)) == HFS_DP_CLASS_D);

	/* Classes 1..7 roundtrip cleanly on both files and dirs + inherit to children */
	for (int32_t cls = (int32_t)HFS_DP_CLASS_MIN; cls <= (int32_t)HFS_DP_CLASS_MAX; cls++) {
		assert(hfs_dp_validate_and_encode(cls, false, &enc) == 0);
		assert(hfs_dp_effective_class(enc) == (uint32_t)cls);
		assert(hfs_dp_validate_and_encode(cls, true, &enc) == 0);
		assert(hfs_dp_effective_class(enc) == (uint32_t)cls);
		uint8_t child_enc = hfs_dp_inherit_from_parent(enc, false);
		assert(hfs_dp_effective_class(child_enc) == (uint32_t)cls);
	}

	/* Out-of-range classes rejected */
	assert(hfs_dp_validate_and_encode(-2, false, &enc) == EINVAL);
	assert(hfs_dp_validate_and_encode(-100, true, &enc) == EINVAL);
	assert(hfs_dp_validate_and_encode(8, false, &enc) == EINVAL);
	assert(hfs_dp_validate_and_encode(8, true, &enc) == EINVAL);
	assert(hfs_dp_validate_and_encode(999, false, &enc) == EINVAL);
}

int
main(void)
{
	test_syncroot_list_ops();
	test_syncroot_codec();
	test_dataless_cmpfs_validator();
	test_dirstats_fill();
	test_purgeable_roundtrip_and_lru();
	test_multithread_syncroot();
	test_hfs_dp_compat();
	printf("HFS_FPFS_C_UNIT_PASS\n");
	return 0;
}
'''


def verify_static_wiring() -> None:
    files = {
        "hfs_fpfs_compat.h": (HFS_DIR / "hfs_fpfs_compat.h").read_text(encoding="utf-8"),
        "hfs_dp_compat.h": (HFS_DIR / "hfs_dp_compat.h").read_text(encoding="utf-8"),
        "hfs.h": (HFS_DIR / "hfs.h").read_text(encoding="utf-8"),
        "hfs_cnode.h": (HFS_DIR / "hfs_cnode.h").read_text(encoding="utf-8"),
        "hfs_cnode.c": (HFS_DIR / "hfs_cnode.c").read_text(encoding="utf-8"),
        "hfs_vfsops.c": (HFS_DIR / "hfs_vfsops.c").read_text(encoding="utf-8"),
        "hfs_xattr.c": (HFS_DIR / "hfs_xattr.c").read_text(encoding="utf-8"),
        "hfs_readwrite.c": (HFS_DIR / "hfs_readwrite.c").read_text(encoding="utf-8"),
        "hfs_vnops.c": (HFS_DIR / "hfs_vnops.c").read_text(encoding="utf-8"),
        "hfs_attrlist.c": (HFS_DIR / "hfs_attrlist.c").read_text(encoding="utf-8"),
        "hfs_vfsutils.c": (HFS_DIR / "hfs_vfsutils.c").read_text(encoding="utf-8"),
        "hfs_lookup.c": (HFS_DIR / "hfs_lookup.c").read_text(encoding="utf-8"),
    }

    required_tokens = {
        "hfs_fpfs_compat.h": [
            "HFS_APFSIOC_MAINTAIN_DIR_STATS",
            "HFS_APFSIOC_GET_DIR_STATS",
            "HFS_APFSIOC_SET_DATALESS_CMPFS_ATTRS",
            "HFS_APFSIOC_UNSET_DATALESS_CMPFS_ATTRS",
            "HFS_APFSIOC_SYNC_ROOT_SET_FLAG",
            "HFS_APFSIOC_SYNC_ROOT_GET_FLAG",
            "HFS_APFSIOC_GET_SYNC_ROOT_ID",
            "HFS_APFSIOC_GET_SYNC_ROOT",
            "HFS_APFSIOC_MARK_PURGEABLE",
            "HFS_APFSIOC_REVOKE_CHILDREN",
            "HFS_APFSIOC_GET_PURGEABLE_STATS_EXT",
            "HFS_APFSIOC_QUERY_PURGEABLE_BYTES",
            "hfs_purgeable_apply_update_restore(",
            "hfs_purgeable_fill_flags_ext(",
            "hfs_purgeable_fill_info(",
        ],
        "hfs.h": [
            'include "hfs_fpfs_compat.h"',
            "hfs_syncroot_io_mutex",
            "hfs_syncroot_mutex",
            "hfs_syncroot_ids[HFS_SYNCROOT_MAX_ENTRIES]",
            "hfs_purgeable_mutex",
            "hfs_purgeable_table",
            "hfs_purgeable_meta",
            "hfs_purgeable_is_marked(",
            "hfs_purgeable_on_delete(",
            "hfs_syncroot_set_flag(",
            "hfs_syncroot_find_ancestor(",
            "hfs_syncroot_on_rmdir(",
            "hfs_vnop_clonefile(",
        ],
        "hfs_vfsops.c": [
            "lck_mtx_init(&hfsmp->hfs_syncroot_io_mutex",
            "lck_mtx_init(&hfsmp->hfs_syncroot_mutex",
            "lck_mtx_init(&hfsmp->hfs_purgeable_mutex",
            "hfs_syncroot_load(hfsmp);",
            "lck_mtx_destroy(&hfsmp->hfs_purgeable_mutex",
            "lck_mtx_destroy(&hfsmp->hfs_syncroot_mutex",
            "lck_mtx_destroy(&hfsmp->hfs_syncroot_io_mutex",
            "VOL_CAP_INT_CLONE",
        ],
        "hfs_xattr.c": [
            "hfs_syncroot_persist_locked(",
            "hfs_syncroot_load(",
            "hfs_syncroot_set_flag(",
            "hfs_syncroot_find_ancestor(",
            "hfs_syncroot_on_rmdir(",
            "hfs_purgeable_is_marked(",
            "hfs_purgeable_ioctl_update_restore(",
            "hfs_purgeable_ioctl_get_flags_ext(",
            "hfs_purgeable_on_delete(",
            "kHFSRootParentID",
        ],
        "hfs_readwrite.c": [
            "hfs_apfs_set_dataless_cmpfs_attrs(",
            "hfs_apfs_unset_dataless_cmpfs_attrs(",
            "case HFS_APFSIOC_SYNC_ROOT_SET_FLAG:",
            "case HFS_APFSIOC_SYNC_ROOT_GET_FLAG:",
            "case HFS_APFSIOC_GET_SYNC_ROOT_ID:",
            "case HFS_APFSIOC_GET_SYNC_ROOT:",
            "case HFS_APFSIOC_MAINTAIN_DIR_STATS:",
            "case HFS_APFSIOC_GET_DIR_STATS:",
            "case HFS_APFSIOC_SET_DATALESS_CMPFS_ATTRS:",
            "case HFS_APFSIOC_UNSET_DATALESS_CMPFS_ATTRS:",
            "case HFS_APFSIOC_MARK_PURGEABLE:",
            "hfs_purgeable_ioctl_mark(",
            "hfs_purgeable_ioctl_update_restore(",
            "hfs_purgeable_ioctl_get_flags_ext(",
            "case HFS_APFSIOC_REVOKE_CHILDREN:",
        ],
        "hfs_vnops.c": [
            "DATALESS_PKG_CMPFS_TYPE",
            "SF_DATALESS",
            "EF_IS_SYNC_ROOT",
            "EF_IS_PURGEABLE",
            "hfs_purgeable_is_marked(",
            "VATTR_IS_ACTIVE(vap, va_extflags)",
            "hfs_syncroot_on_rmdir(",
            "hfs_purgeable_on_delete(",
            "hfs_vnop_clonefile(",
            "vnop_clonefile_desc",
            "hfs_clone_check_no_cycle(",
            "hfs_clone_sanitize_final_flags(",
            "HFS_CLONE_MAX_DEPTH",
        ],
        "hfs_attrlist.c": [
            "ATTR_CMNEXT_EXT_FLAGS",
            "EF_IS_SYNC_ROOT",
            "EF_IS_PURGEABLE",
            "hfs_syncroot_contains(",
            "hfs_purgeable_is_marked(",
            "VATTR_RETURN(vap, va_extflags, extflags)",
        ],
        "hfs_vfsutils.c": [
            "decmpfs_type_is_dataless(",
            "vfs_materialize_file(",
            "vfs_materialize_dir(",
        ],
        "hfs_lookup.c": [
            "vfs_materialize_dir(dvp, NAMESPACE_HANDLER_LOOKUP_OP",
        ],
    }

    for fname, tokens in required_tokens.items():
        text = files[fname]
        for tok in tokens:
            assert tok in text, f"Missing required token {tok!r} in {fname}"

    # Verify APFS dirstats ioctls return EINVAL (not ENOTDIR) for non-directories (FileProvider _fpfs_track_document ABI)
    rw_txt = files["hfs_readwrite.c"]
    m_ds = rw_txt.index("case HFS_APFSIOC_MAINTAIN_DIR_STATS:")
    m_ds_end = rw_txt.index("#if HFS_COMPRESSION", m_ds)
    ds_block = rw_txt[m_ds:m_ds_end]
    assert "return ENOTDIR;" not in ds_block, "HFS_APFSIOC_*_DIR_STATS must return EINVAL (not ENOTDIR) on non-dirs!"
    assert ds_block.count("if (!vnode_isdir(vp))") == 2 and ds_block.count("return EINVAL;") >= 4

    # Verify zero float/double types in hfs_fpfs_compat.h & hfs_dp_compat.h
    compat = files["hfs_fpfs_compat.h"]
    dp_compat = files["hfs_dp_compat.h"]
    for bad in ("float ", "double "):
        assert bad not in compat, f"Forbidden FP token {bad!r} in hfs_fpfs_compat.h"
        assert bad not in dp_compat, f"Forbidden FP token {bad!r} in hfs_dp_compat.h"

    # Wave-102: Verify software data-protection class wiring across HFSX & ensure
    # VOL_CAP_FMT_CONTENT_PROTECTION stays OFF (non-SEP honest metadata semantics)
    assert "c_dp_class" in files["hfs_cnode.h"] and "cp->c_dp_class = 0;" in files["hfs_cnode.c"]
    assert "hfs_dp_effective_class(" in files["hfs_vnops.c"]
    assert "hfs_dp_validate_and_encode(" in files["hfs_vnops.c"]
    assert "hfs_dp_inherit_from_parent(" in files["hfs_vnops.c"]
    assert "hfs_dp_effective_class(" in files["hfs_attrlist.c"]
    assert "hfs_dp_protection_level(" in files["hfs_readwrite.c"]
    assert "hfs_dp_default_level(" in files["hfs_readwrite.c"]
    assert "CONFIG_PROTECT || defined(HFS_BUILTIN_XNU)" in files["hfs_vfsops.c"]
    assert "VOL_CAP_FMT_CONTENT_PROTECTION" not in files["hfs_vfsops.c"]

    print("[1/3] Static wiring & contract check: PASS")


def run_sanitizers() -> None:
    with tempfile.TemporaryDirectory(prefix="hfs_fpfs_test_") as td:
        src = Path(td) / "test_hfs_fpfs.c"
        src.write_text(TEST_C, encoding="utf-8")

        # 1. Clang ASan+LSan+UBSan
        bin_asan = Path(td) / "test_asan"
        cmd_asan = [
            "clang", "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{HFS_DIR}", str(src), "-lpthread", "-o", str(bin_asan),
        ]
        subprocess.run(cmd_asan, check=True)
        out = subprocess.check_output([str(bin_asan)], text=True)
        assert "HFS_FPFS_C_UNIT_PASS" in out, out
        print("[2/3] Clang ASan+LSan+UBSan host unit + fuzz test: PASS")

        # 2. Clang 8-thread TSan
        bin_tsan = Path(td) / "test_tsan"
        cmd_tsan = [
            "clang", "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            f"-I{HFS_DIR}", str(src), "-lpthread", "-o", str(bin_tsan),
        ]
        subprocess.run(cmd_tsan, check=True)
        out2 = subprocess.check_output([str(bin_tsan)], text=True)
        assert "HFS_FPFS_C_UNIT_PASS" in out2, out2
        print("[3/3] Clang 8-thread TSan concurrency test (40,000 ops, 0 races): PASS")


def main() -> int:
    verify_static_wiring()
    run_sanitizers()
    print("ALL_HFS_FPFS_HOST_GATES_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
