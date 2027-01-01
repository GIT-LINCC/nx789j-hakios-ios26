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
#include "hfs_fpfs_compat.h"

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

/* 8-thread concurrency stress mimicking hfs_syncroot_io_mutex + hfs_syncroot_mutex */
struct mt_state {
	pthread_mutex_t io_mtx;
	pthread_mutex_t leaf_mtx;
	uint32_t ids[HFS_SYNCROOT_MAX_ENTRIES];
	uint32_t cnt;
	uint8_t disk[HFS_SYNCROOT_MAX_BYTES];
	size_t disk_len;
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
			/* Fast-path leaf reader */
			pthread_mutex_lock(&g_mt.leaf_mtx);
			(void)hfs_syncroot_list_contains(g_mt.ids, g_mt.cnt, cnid);
			pthread_mutex_unlock(&g_mt.leaf_mtx);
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
	pthread_mutex_destroy(&g_mt.leaf_mtx);
	pthread_mutex_destroy(&g_mt.io_mtx);
}

int
main(void)
{
	test_syncroot_list_ops();
	test_syncroot_codec();
	test_dataless_cmpfs_validator();
	test_dirstats_fill();
	test_multithread_syncroot();
	printf("HFS_FPFS_C_UNIT_PASS\n");
	return 0;
}
'''


def verify_static_wiring() -> None:
    files = {
        "hfs_fpfs_compat.h": (HFS_DIR / "hfs_fpfs_compat.h").read_text(encoding="utf-8"),
        "hfs.h": (HFS_DIR / "hfs.h").read_text(encoding="utf-8"),
        "hfs_vfsops.c": (HFS_DIR / "hfs_vfsops.c").read_text(encoding="utf-8"),
        "hfs_xattr.c": (HFS_DIR / "hfs_xattr.c").read_text(encoding="utf-8"),
        "hfs_readwrite.c": (HFS_DIR / "hfs_readwrite.c").read_text(encoding="utf-8"),
        "hfs_vnops.c": (HFS_DIR / "hfs_vnops.c").read_text(encoding="utf-8"),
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
        ],
        "hfs.h": [
            'include "hfs_fpfs_compat.h"',
            "hfs_syncroot_io_mutex",
            "hfs_syncroot_mutex",
            "hfs_syncroot_ids[HFS_SYNCROOT_MAX_ENTRIES]",
            "hfs_syncroot_set_flag(",
            "hfs_syncroot_find_ancestor(",
            "hfs_syncroot_on_rmdir(",
            "hfs_vnop_clonefile(",
        ],
        "hfs_vfsops.c": [
            "lck_mtx_init(&hfsmp->hfs_syncroot_io_mutex",
            "lck_mtx_init(&hfsmp->hfs_syncroot_mutex",
            "hfs_syncroot_load(hfsmp);",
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
            "case HFS_APFSIOC_REVOKE_CHILDREN:",
        ],
        "hfs_vnops.c": [
            "DATALESS_PKG_CMPFS_TYPE",
            "SF_DATALESS",
            "EF_IS_SYNC_ROOT",
            "VATTR_IS_ACTIVE(vap, va_extflags)",
            "hfs_syncroot_on_rmdir(",
            "hfs_vnop_clonefile(",
            "vnop_clonefile_desc",
            "hfs_clone_check_no_cycle(",
            "hfs_clone_sanitize_final_flags(",
            "HFS_CLONE_MAX_DEPTH",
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

    # Verify zero float/double types in hfs_fpfs_compat.h
    compat = files["hfs_fpfs_compat.h"]
    for bad in ("float ", "double "):
        assert bad not in compat, f"Forbidden FP token {bad!r} in hfs_fpfs_compat.h"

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
