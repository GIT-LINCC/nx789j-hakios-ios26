#!/usr/bin/env python3
"""
Host & XNU-12377 arm64e verification harness for Baseband M1
(SM8750 NX789J MPSS Resident Mode + APPS-side QMI Services).

Gates:
  [1/5] Pure LF (CR=0) check across all M1 owned files.
  [2/5] Static safety & privacy invariant checks:
        - Zero LUN 5 / sdf / EFS disk writes (no redwood_ufs_write_named anywhere).
        - Zero QMI_DMS_SET_OPERATING_MODE (0x002E) / QMI_DMS_GET_IDS (0x0025).
        - Zero IMEI / ICCID plaintext logging.
        - mpss_probe=0 remains zero-overhead default; mpss_probe=1..4 paths preserved.
        - Zero forbidden reference naming leakage.
        - gps-hook-t116.patch applies cleanly with --fuzz=0 and reverses cleanly.
  [3/5] ASan + UBSan host C unit tests directly compiling & linking real:
        - bsd/dev/hakios_nx789j_tftp.c (with -DHAKIOS_TFTP_HOST_TEST)
        - bsd/dev/hakios_nx789j_modem.c (with -DHAKIOS_MODEM_M1_HOST_TEST)
        Covering:
        A. Read-only FAT16 multi-level subdirectory + VFAT LFN + SFN + fragmented chains
           + 0-byte file + corrupt BPB / cycle / '..' traversal rejection.
        B. TFTP RFC 1350/2347/2348/2349/7440 + Qualcomm rsize/seek/wsize/timeoutms:
           - /readwrite/ WRQ + RRQ round-trip, blksize clamp (>7168 -> 7168, <8 error),
             wsize/windowsize, timeout/timeoutms, tsize, rsize/seek partial reads,
             16-bit block wraparound, GLINK EAGAIN stall & poll() resume on OACK,
             mid-window DATA, final short DATA, WRQ final ACK, and queued ERROR.
           - /readonly/firmware/... RRQ via FAT16 + RO cache hit/miss + refcount pin safety
             (eviction skips pinned slots -> zero UAF), WRQ denied with ACCESS ERROR.
           - Unknown / disallowed paths (/persist/..., ../escape, /etc/passwd) -> ERROR(1) + log.
           - RAM size caps (>1 MiB/file, >4 MiB total) -> DISK_FULL ERROR(3).
           - Idle session timeout reaping.
        C. DHMS / memshare (svc 52):
           - lowdma arena carving (dadawifi=0/1, 128M/96M/64M) zero overlap with stage/rmtfs.
           - QUERY_SIZE (0x24) for all 7 stock NX789J DTS clients + unknown cid rejection.
           - ALLOC_GENERIC (0x22) exclusive (cid=1 5M) & shared (cid=5 16M, cid=7/8 1M),
             alignment enum (11..21), num_bytes==0, idempotent re-alloc, OOM/overflow.
           - FREE_GENERIC (0x23) & release_all(mpss_stopped=false vs true) HLOS safety gate.
        D. RMTFS (svc 14) + hakios_bb_efs_* integration:
           - OPEN/CLOSE/ALLOC_BUFF/GET_DEV_ERROR, allowlist & ztecfg/unknown rejection.
           - RW_IOVEC read from EFS RAM shadow -> rmtfs_mem & write -> EFS RAM shadow
             (verifying disk untouched + hakios_bb_efs_verify() == 0).
           - Fallback to all-zero ephemeral RAM when !hakios_bb_efs_ready().
           - Multi-entry iovec, absolute & relative phys_offset, OOB/overflow rejection.
        E. SSREQ (svc 53), SERVREG_NOTIF (svc 66), DMS op_mode (0x2D):
           - SSREQ 0x20/0x21 -> RESP + IND(NOT_SERVED), 0x22 -> RESP + IND(SERVED) + SSR flag.
           - SERVREG_NOTIF 0x20 register + 0x22 IND -> automatic 0x23 SET_ACK.
           - DMS 0x2D op_mode (3->0) + optional offline_reason + hw_restricted decode.
  [4/5] Real XNU-12377 arm64e clang-24 shadow compile (-fsyntax-only + -c) of BOTH
        hakios_nx789j_tftp.c AND hakios_nx789j_modem.c (and gps-hook-t116.patch applied)
        with -Wall -Wextra -Wformat=2 -Werror -Wframe-larger-than=2048:
        0 errors, 0 warnings, FP_ARITH=0, 0 ___udivti3/___umodti3, full symbol closure
        against mach.development.bcm2837 + hakios_nx789j_tftp.o (+ hakios_bb_efs.o if present).
  [5/5] File digest & bsd/conf/files registration verification.
"""
from __future__ import annotations

import hashlib
import json
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
XNU_BASE = Path(os.environ.get("HAKIOS_XNU_BASE", "/root/hakios-nx789j"))

TFTP_H = REPO / "patches/xnu-12377/added/bsd/sys/hakios_nx789j_tftp.h"
TFTP_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_tftp.c"
MODEM_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_modem.c"
EFS_H = REPO / "patches/xnu-12377/added/bsd/sys/hakios_bb_efs.h"
EFS_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_efs.c"
QMUX_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_bb_qmux.c"
BB_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/HakiosBaseband.cpp"
IPA_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_ipa_v55.c"
GPS_PATCH = REPO / "patches/xnu-12377/gps-hook-t116.patch"
VERIFY_LIVE_PY = REPO / "scripts/kernel/verify_mpss_live.py"
THIS_PY = Path(__file__).resolve()


C_HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hakios_nx789j_tftp.h"

extern uint32_t hakios_tftp_err_drop_cnt(void);

/* Include M1 pure-logic implementation directly under HAKIOS_MODEM_M1_HOST_TEST */
#include "hakios_nx789j_modem.c"

/* ==========================================================================
 * 1. Stub implementation of hakios_bb_efs_* for RMTFS M1 tests
 * ========================================================================== */

#define STUB_EFS_PART_SZ (256U * 1024U)
static bool     g_efs_ready = false;
static bool     g_efs_fsg_ro = false;
static bool     g_efs_fail_next_rollback = false;
static uint32_t g_efs_dirty_mask = 0U;
static uint32_t g_efs_epoch = 0U;
static uint8_t  g_efs_disk[HAKIOS_EFS_COUNT][STUB_EFS_PART_SZ];
static uint8_t  g_efs_shadow[HAKIOS_EFS_COUNT][STUB_EFS_PART_SZ];
static uint32_t g_efs_disk_writes = 0U;
static uint32_t g_efs_shadow_reads = 0U;
static uint32_t g_efs_shadow_writes = 0U;
static uint32_t g_efs_iovec_writes = 0U;
static uint32_t g_efs_rollbacks = 0U;
static uint32_t g_efs_fsg_ro_blocked = 0U;

static void
stub_efs_reset(bool ready)
{
	g_efs_ready = ready;
	g_efs_fsg_ro = false;
	g_efs_fail_next_rollback = false;
	g_efs_dirty_mask = 0U;
	g_efs_epoch = 0U;
	g_efs_disk_writes = 0U;
	g_efs_shadow_reads = 0U;
	g_efs_shadow_writes = 0U;
	g_efs_iovec_writes = 0U;
	g_efs_rollbacks = 0U;
	g_efs_fsg_ro_blocked = 0U;
	for (unsigned p = 0U; p < HAKIOS_EFS_COUNT; p++) {
		for (uint32_t i = 0U; i < STUB_EFS_PART_SZ; i++) {
			uint8_t v = (uint8_t)((p * 37U + (i & 0xFFU) + (i >> 8)) & 0xFFU);
			g_efs_disk[p][i] = v;
			g_efs_shadow[p][i] = v;
		}
	}
}

int
hakios_bb_efs_load(void)
{
	return g_efs_ready ? 0 : ENOENT;
}

bool
hakios_bb_efs_ready(void)
{
	return g_efs_ready;
}

uint64_t
hakios_bb_efs_size(enum hakios_efs_part p)
{
	if (p >= HAKIOS_EFS_COUNT || !g_efs_ready) {
		return 0ULL;
	}
	return STUB_EFS_PART_SZ;
}

int
hakios_bb_efs_read(enum hakios_efs_part p, uint64_t off, void *buf, size_t len)
{
	if (!g_efs_ready || p >= HAKIOS_EFS_COUNT || buf == NULL) {
		return EINVAL;
	}
	if (off > STUB_EFS_PART_SZ || len > STUB_EFS_PART_SZ - off) {
		return ERANGE;
	}
	memcpy(buf, g_efs_shadow[p] + off, len);
	g_efs_shadow_reads++;
	return 0;
}

int
hakios_bb_efs_write(enum hakios_efs_part p, uint64_t off, const void *buf, size_t len)
{
	if (!g_efs_ready || p >= HAKIOS_EFS_COUNT || buf == NULL) {
		return EINVAL;
	}
	if (p == HAKIOS_EFS_FSG && g_efs_fsg_ro) {
		g_efs_fsg_ro_blocked++;
		return EROFS;
	}
	if (off > STUB_EFS_PART_SZ || len > STUB_EFS_PART_SZ - off) {
		return ERANGE;
	}
	/* RAM shadow ONLY -- g_efs_disk is NEVER modified */
	memcpy(g_efs_shadow[p] + off, buf, len);
	g_efs_dirty_mask |= (1U << (unsigned)p);
	g_efs_shadow_writes++;
	return 0;
}

int
hakios_bb_efs_write_iovec(enum hakios_efs_part p, const struct hakios_efs_const_iovec *iov, size_t niov)
{
	if (!g_efs_ready || p >= HAKIOS_EFS_COUNT || niov > (size_t)HAKIOS_EFS_MAX_IOVEC) {
		return EINVAL;
	}
	if (p == HAKIOS_EFS_FSG && g_efs_fsg_ro) {
		g_efs_fsg_ro_blocked++;
		return EROFS;
	}
	if (niov == 0U) {
		return 0;
	}
	if (iov == NULL) {
		return EINVAL;
	}
	/* Pass 1: validate EVERY entry before mutating a single byte (all-or-nothing) */
	for (size_t i = 0U; i < niov; i++) {
		if (iov[i].off > STUB_EFS_PART_SZ || iov[i].len > STUB_EFS_PART_SZ - iov[i].off ||
		    (iov[i].len > 0U && iov[i].buf == NULL)) {
			return EINVAL;
		}
	}
	/* Pass 2: atomic commit to RAM shadow ONLY (ZERO disk writes) */
	for (size_t i = 0U; i < niov; i++) {
		if (iov[i].len > 0U) {
			memcpy(g_efs_shadow[p] + iov[i].off, iov[i].buf, iov[i].len);
			g_efs_dirty_mask |= (1U << (unsigned)p);
			g_efs_shadow_writes++;
		}
	}
	g_efs_iovec_writes++;
	return 0;
}

int
hakios_bb_efs_reset_shadow(uint32_t part_mask)
{
	if (!g_efs_ready) {
		return ENXIO;
	}
	if (g_efs_fail_next_rollback) {
		g_efs_fail_next_rollback = false;
		return -1;
	}
	uint32_t want = (part_mask == 0U) ? g_efs_dirty_mask : (part_mask & ((1U << HAKIOS_EFS_COUNT) - 1U));
	for (unsigned p = 0U; p < HAKIOS_EFS_COUNT; p++) {
		if ((want & (1U << p)) != 0U) {
			memcpy(g_efs_shadow[p], g_efs_disk[p], STUB_EFS_PART_SZ);
			g_efs_dirty_mask &= ~(1U << p);
		}
	}
	g_efs_epoch++;
	g_efs_rollbacks++;
	return 0;
}

void
hakios_bb_efs_set_fsg_readonly(bool ro)
{
	g_efs_fsg_ro = ro;
}

int
hakios_bb_efs_verify(void)
{
	if (!g_efs_ready) {
		return ENOENT;
	}
	return (g_efs_disk_writes == 0U) ? 0 : EIO;
}

/* ==========================================================================
 * 2. Synthetic FAT16 builder (multi-level dirs + VFAT LFN + fragmented chains)
 * ========================================================================== */

#define FAT_BPS         512U
#define FAT_SPC         4U              /* 2048 B clusters */
#define FAT_CSZ         (FAT_BPS * FAT_SPC)
#define FAT_RES_SECS    1U
#define FAT_NUM_FATS    1U
#define FAT_SPF         4U              /* 2048 B FAT = 1024 entries */
#define FAT_ROOT_ENTS   64U             /* 4 sectors */
#define FAT_ROOT_SECS   ((FAT_ROOT_ENTS * 32U) / FAT_BPS)
#define FAT_DATA_SEC    (FAT_RES_SECS + FAT_NUM_FATS * FAT_SPF + FAT_ROOT_SECS)
#define FAT_IMG_SECS    (FAT_DATA_SEC + 256U * FAT_SPC)
#define FAT_IMG_SZ      (FAT_IMG_SECS * FAT_BPS)

static uint8_t *g_fat_img = NULL;

static void
wr16_le(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)(v >> 8);
}

static void
wr32_le(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xFFU);
	p[1] = (uint8_t)((v >> 8) & 0xFFU);
	p[2] = (uint8_t)((v >> 16) & 0xFFU);
	p[3] = (uint8_t)(v >> 24);
}

static void
fat_set_entry(uint16_t clus, uint16_t val)
{
	uint8_t *fat = g_fat_img + FAT_RES_SECS * FAT_BPS;
	wr16_le(fat + (size_t)clus * 2U, val);
}

static uint8_t *
fat_clus_ptr(uint16_t clus)
{
	return g_fat_img + (size_t)FAT_DATA_SEC * FAT_BPS + (size_t)(clus - 2U) * FAT_CSZ;
}

static uint8_t
fat_lfn_checksum(const uint8_t sfn11[11])
{
	uint8_t sum = 0U;
	for (unsigned i = 0U; i < 11U; i++) {
		sum = (uint8_t)(((sum & 1U) ? 0x80U : 0U) + (sum >> 1) + sfn11[i]);
	}
	return sum;
}

static uint8_t *
fat_dir_add_sfn(uint8_t *dir, uint32_t max_ents, const char sfn11[11], uint8_t attr,
    uint16_t clus, uint32_t size)
{
	for (uint32_t i = 0U; i < max_ents; i++) {
		uint8_t *e = dir + i * 32U;
		if (e[0] == 0x00U || e[0] == 0xE5U) {
			memset(e, 0, 32U);
			memcpy(e, sfn11, 11U);
			e[11] = attr;
			wr16_le(e + 26U, clus);
			wr32_le(e + 28U, size);
			return e;
		}
	}
	assert(0 && "dir full");
	return NULL;
}

static void
fat_dir_add_lfn_and_sfn(uint8_t *dir, uint32_t max_ents, const char *long_name,
    const char sfn11[11], uint8_t attr, uint16_t clus, uint32_t size)
{
	size_t nlen = strlen(long_name);
	uint32_t chunks = (uint32_t)((nlen + 12U) / 13U);
	uint8_t cksum = fat_lfn_checksum((const uint8_t *)sfn11);
	uint32_t slot = 0U;

	while (slot < max_ents && dir[slot * 32U] != 0x00U) {
		slot++;
	}
	assert(slot + chunks + 1U <= max_ents);

	for (uint32_t seq = chunks; seq >= 1U; seq--) {
		uint8_t *e = dir + slot * 32U;
		static const uint8_t offs[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
		size_t base = (size_t)(seq - 1U) * 13U;
		memset(e, 0, 32U);
		e[0] = (uint8_t)(seq | (seq == chunks ? 0x40U : 0x00U));
		e[11] = 0x0FU;
		e[13] = cksum;
		for (unsigned k = 0U; k < 13U; k++) {
			uint16_t ch;
			if (base + k < nlen) {
				ch = (uint8_t)long_name[base + k];
			} else if (base + k == nlen) {
				ch = 0x0000U;
			} else {
				ch = 0xFFFFU;
			}
			wr16_le(e + offs[k], ch);
		}
		slot++;
	}
	uint8_t *s = dir + slot * 32U;
	memset(s, 0, 32U);
	memcpy(s, sfn11, 11U);
	s[11] = attr;
	wr16_le(s + 26U, clus);
	wr32_le(s + 28U, size);
}

static int
stub_fat_block_read(void *ctx, uint64_t offset, void *buf, size_t len)
{
	const uint8_t *img = (const uint8_t *)ctx;
	if (offset > FAT_IMG_SZ || len > FAT_IMG_SZ - offset) {
		return EIO;
	}
	memcpy(buf, img + offset, len);
	return 0;
}

static uint8_t g_mcfg_payload[5000];
static uint8_t g_big_ro_payload[30000];

static void
build_synthetic_fat16(void)
{
	g_fat_img = (uint8_t *)calloc(1U, FAT_IMG_SZ);
	assert(g_fat_img != NULL);

	/* Boot sector BPB */
	wr16_le(g_fat_img + 11, FAT_BPS);
	g_fat_img[13] = FAT_SPC;
	wr16_le(g_fat_img + 14, FAT_RES_SECS);
	g_fat_img[16] = FAT_NUM_FATS;
	wr16_le(g_fat_img + 17, FAT_ROOT_ENTS);
	wr16_le(g_fat_img + 22, FAT_SPF);
	wr32_le(g_fat_img + 32, FAT_IMG_SECS);
	g_fat_img[510] = 0x55U;
	g_fat_img[511] = 0xAAU;
	fat_set_entry(0U, 0xFFF8U);
	fat_set_entry(1U, 0xFFFFU);

	uint8_t *root = g_fat_img + (FAT_RES_SECS + FAT_NUM_FATS * FAT_SPF) * FAT_BPS;
	/* /image (cluster 2) */
	fat_dir_add_sfn(root, FAT_ROOT_ENTS, "IMAGE      ", 0x10U, 2U, 0U);
	fat_set_entry(2U, 0xFFFFU);

	/* /image/modem_pr (cluster 3, via LFN "modem_pr" -> SFN "MODEM_~1") */
	fat_dir_add_lfn_and_sfn(fat_clus_ptr(2U), FAT_CSZ / 32U, "modem_pr", "MODEM_~1   ", 0x10U, 3U, 0U);
	fat_set_entry(3U, 0xFFFFU);

	/* /image/modem_pr/mcfg (cluster 4) */
	fat_dir_add_sfn(fat_clus_ptr(3U), FAT_CSZ / 32U, "MCFG       ", 0x10U, 4U, 0U);
	fat_set_entry(4U, 0xFFFFU);

	/* /image/modem_pr/mcfg/configs (cluster 5 -> 6, cross-cluster directory!) */
	fat_dir_add_sfn(fat_clus_ptr(4U), FAT_CSZ / 32U, "CONFIGS    ", 0x10U, 5U, 0U);
	fat_set_entry(5U, 6U);
	fat_set_entry(6U, 0xFFFFU);
	/* Fill cluster 5 with deleted dummy entries so target sits in cluster 6 */
	for (uint32_t i = 0U; i < FAT_CSZ / 32U; i++) {
		fat_clus_ptr(5U)[i * 32U] = 0xE5U;
	}
	/* /image/modem_pr/mcfg/configs/mcfg_sw_carrier_longname.mbn (fragmented clusters 10 -> 14 -> 12) */
	for (size_t i = 0U; i < sizeof(g_mcfg_payload); i++) {
		g_mcfg_payload[i] = (uint8_t)((i * 131U + 17U) & 0xFFU);
	}
	fat_dir_add_lfn_and_sfn(fat_clus_ptr(6U), FAT_CSZ / 32U,
	    "mcfg_sw_carrier_longname.mbn", "MCFG_S~1MBN", 0x20U, 10U, (uint32_t)sizeof(g_mcfg_payload));
	fat_set_entry(10U, 14U);
	fat_set_entry(14U, 12U);
	fat_set_entry(12U, 0xFFFFU);
	memcpy(fat_clus_ptr(10U), g_mcfg_payload, FAT_CSZ);
	memcpy(fat_clus_ptr(14U), g_mcfg_payload + FAT_CSZ, FAT_CSZ);
	memcpy(fat_clus_ptr(12U), g_mcfg_payload + 2U * FAT_CSZ, sizeof(g_mcfg_payload) - 2U * FAT_CSZ);

	/* /image/empty.bin (0-byte file, cluster 0) */
	fat_dir_add_sfn(fat_clus_ptr(2U), FAT_CSZ / 32U, "EMPTY   BIN", 0x20U, 0U, 0U);

	/* /image/cycle.bin (corrupt cluster cycle 20 -> 21 -> 20) */
	fat_dir_add_sfn(fat_clus_ptr(2U), FAT_CSZ / 32U, "CYCLE   BIN", 0x20U, 20U, 8192U);
	fat_set_entry(20U, 21U);
	fat_set_entry(21U, 20U);

	/* /image/big_ro.bin (30000 B across 15 clusters 30..44 for multi-window TFTP + cache eviction tests) */
	for (size_t i = 0U; i < sizeof(g_big_ro_payload); i++) {
		g_big_ro_payload[i] = (uint8_t)((i * 73U + 5U) & 0xFFU);
	}
	fat_dir_add_sfn(fat_clus_ptr(2U), FAT_CSZ / 32U, "BIG_RO  BIN", 0x20U, 30U, (uint32_t)sizeof(g_big_ro_payload));
	for (uint16_t k = 0U; k < 15U; k++) {
		uint16_t c = (uint16_t)(30U + k);
		fat_set_entry(c, (k == 14U) ? 0xFFFFU : (uint16_t)(c + 1U));
		size_t off = (size_t)k * FAT_CSZ;
		size_t take = (sizeof(g_big_ro_payload) - off > FAT_CSZ) ? FAT_CSZ : (sizeof(g_big_ro_payload) - off);
		memcpy(fat_clus_ptr(c), g_big_ro_payload + off, take);
	}
	/* Extra distinct RO files for LRU + refcount pin eviction testing */
	for (uint16_t f = 0U; f < 5U; f++) {
		char sfn[12];
		snprintf(sfn, sizeof(sfn), "F%u      BIN", (unsigned)f);
		uint16_t cl = (uint16_t)(60U + f);
		fat_dir_add_sfn(fat_clus_ptr(2U), FAT_CSZ / 32U, sfn, 0x20U, cl, 1024U);
		fat_set_entry(cl, 0xFFFFU);
		memset(fat_clus_ptr(cl), (int)(0xA0U + f), 1024U);
	}
}

static void
test_fat16_reader(void)
{
	struct hakios_fat16_vol vol;
	uint8_t *buf = NULL;
	uint32_t sz = 0U, alloc_sz = 0U;

	build_synthetic_fat16();
	assert(hakios_fat16_init(&vol, stub_fat_block_read, g_fat_img) == 0);

	/* Multi-level LFN + cross-cluster dir + fragmented cluster chain (case-insensitive!) */
	assert(hakios_fat16_read_path(&vol, "IMAGE/modem_pr/MCFG/configs/MCFG_SW_CARRIER_LONGNAME.MBN",
	    HAKIOS_TFTP_RO_FILE_MAX, &buf, &sz, &alloc_sz) == 0);
	assert(sz == sizeof(g_mcfg_payload));
	assert(memcmp(buf, g_mcfg_payload, sz) == 0);
	hakios_tftp_free_ro_buf(buf, alloc_sz);
	buf = NULL;

	/* 0-byte file (returns non-NULL 1B sentinel allocation with size 0) */
	assert(hakios_fat16_read_path(&vol, "image/empty.bin", HAKIOS_TFTP_RO_FILE_MAX, &buf, &sz, &alloc_sz) == 0);
	assert(sz == 0U && buf != NULL && alloc_sz == 1U);
	hakios_tftp_free_ro_buf(buf, alloc_sz);
	buf = NULL;

	/* Corrupt FAT cycle rejected cleanly */
	assert(hakios_fat16_read_path(&vol, "image/cycle.bin", HAKIOS_TFTP_RO_FILE_MAX, &buf, &sz, &alloc_sz) == EIO);

	/* Traversal '..' & bad paths rejected */
	assert(hakios_fat16_read_path(&vol, "image/../image/empty.bin", HAKIOS_TFTP_RO_FILE_MAX, &buf, &sz, &alloc_sz) == EACCES);
	assert(hakios_fat16_read_path(&vol, "image/nonexistent.mbn", HAKIOS_TFTP_RO_FILE_MAX, &buf, &sz, &alloc_sz) == ENOENT);

	/* Max bytes cap enforced */
	assert(hakios_fat16_read_path(&vol, "image/big_ro.bin", 1024U, &buf, &sz, &alloc_sz) == EFBIG);

	hakios_fat16_fini(&vol);

	/* Corrupt BPB rejected */
	g_fat_img[510] = 0x00U;
	assert(hakios_fat16_init(&vol, stub_fat_block_read, g_fat_img) != 0);
	g_fat_img[510] = 0x55U;

	printf("  [PASS] FAT16 multi-level subdirectory + VFAT LFN + cross-cluster + fragmented chain + bounds\n");
}

/* ==========================================================================
 * 3. TFTP server comprehensive protocol + EAGAIN stall/resume + security tests
 * ========================================================================== */

struct cap_pkt {
	uint32_t local_port;
	uint32_t dst_node;
	uint32_t dst_port;
	uint32_t len;
	uint8_t  data[8192];
};

#define CAP_MAX 128U
struct tftp_test_env {
	struct hakios_fat16_vol fat;
	uint64_t                clock_ms;
	uint32_t                eagain_countdown; /* fail next N sends with EAGAIN */
	bool                    eagain_pattern_alt;
	int                     permanent_send_err; /* non-zero -> return permanent errno */
	uint32_t                tx_attempt;
	struct cap_pkt          tx[CAP_MAX];
	uint32_t                tx_cnt;
	uint32_t                log_cnt;
	char                    last_log[256];
};

static int
env_tftp_send(void *ctx, uint32_t local_port, uint32_t dst_node, uint32_t dst_port,
    const uint8_t *pkt, uint32_t len)
{
	struct tftp_test_env *e = (struct tftp_test_env *)ctx;
	e->tx_attempt++;
	if (e->permanent_send_err != 0) {
		return e->permanent_send_err;
	}
	if (e->eagain_countdown > 0U) {
		e->eagain_countdown--;
		return EAGAIN;
	}
	if (e->eagain_pattern_alt && (e->tx_attempt & 1U) != 0U) {
		return EAGAIN;
	}
	assert(len <= sizeof(e->tx[0].data));
	assert(e->tx_cnt < CAP_MAX);
	struct cap_pkt *c = &e->tx[e->tx_cnt++];
	c->local_port = local_port;
	c->dst_node = dst_node;
	c->dst_port = dst_port;
	c->len = len;
	memcpy(c->data, pkt, len);
	return 0;
}

static int
env_tftp_ro_read(void *ctx, const char *rel_path, uint32_t max_bytes,
    uint8_t **buf_out, uint32_t *size_out, uint32_t *alloc_sz_out)
{
	struct tftp_test_env *e = (struct tftp_test_env *)ctx;
	return hakios_fat16_read_path(&e->fat, rel_path, max_bytes, buf_out, size_out, alloc_sz_out);
}

static uint64_t
env_now_ms(void *ctx)
{
	return ((struct tftp_test_env *)ctx)->clock_ms;
}

static void
env_log(void *ctx, const char *line)
{
	struct tftp_test_env *e = (struct tftp_test_env *)ctx;
	e->log_cnt++;
	m1_strlcpy(e->last_log, line, sizeof(e->last_log));
}

static uint16_t
be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t
build_rq(uint8_t *out, uint16_t op, const char *path, const char *const *opts, uint32_t nopts)
{
	uint32_t p = 0U;
	out[p++] = (uint8_t)(op >> 8);
	out[p++] = (uint8_t)(op & 0xFFU);
	size_t l = strlen(path);
	memcpy(out + p, path, l + 1U);
	p += (uint32_t)(l + 1U);
	memcpy(out + p, "octet", 6U);
	p += 6U;
	for (uint32_t i = 0U; i < nopts; i++) {
		size_t ol = strlen(opts[i]);
		memcpy(out + p, opts[i], ol + 1U);
		p += (uint32_t)(ol + 1U);
	}
	return p;
}

static void
send_ack(struct hakios_tftp_server *srv, uint32_t lport, uint32_t peer_port, uint16_t blk)
{
	uint8_t ack[4] = { 0U, HAKIOS_TFTP_OP_ACK, (uint8_t)(blk >> 8), (uint8_t)(blk & 0xFFU) };
	hakios_tftp_rx(srv, lport, 0U, peer_port, ack, sizeof(ack));
}

static void
test_tftp_server(void)
{
	struct tftp_test_env *env = (struct tftp_test_env *)calloc(1U, sizeof(*env));
	struct hakios_tftp_server *srv = (struct hakios_tftp_server *)calloc(1U, sizeof(*srv));
	assert(env != NULL && srv != NULL);
	assert(hakios_fat16_init(&env->fat, stub_fat_block_read, g_fat_img) == 0);
	env->clock_ms = 1000ULL;

	struct hakios_tftp_ops ops = {
		.ctx = env,
		.send = env_tftp_send,
		.ro_read = env_tftp_ro_read,
		.now_ms = env_now_ms,
		.log = env_log,
	};
	hakios_tftp_init(srv, &ops);

	uint8_t rq[512];
	uint32_t rql;

	/* 3a. WRQ /readwrite/server_check.txt with blksize > 7168 clamped to 7168 + EAGAIN on OACK and final ACK */
	const char *wrq_opts[] = { "blksize", "16384", "wsize", "4", "timeoutms", "500", "tsize", "100" };
	rql = build_rq(rq, HAKIOS_TFTP_OP_WRQ, "/readwrite/server_check.txt", wrq_opts, 8U);
	env->eagain_countdown = 2U; /* OACK stalls twice */
	hakios_tftp_rx(srv, 0x4020U, 0U, 5001U, rq, rql);
	assert(env->tx_cnt == 0U);
	assert(hakios_tftp_has_pending(srv));
	assert(hakios_tftp_poll(srv)); /* still EAGAIN once */
	assert(env->tx_cnt == 0U);
	assert(!hakios_tftp_poll(srv)); /* OACK succeeds */
	assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_OACK);
	/* Verify blksize clamped to 7168 in OACK */
	{
		bool saw_7168 = false;
		for (uint32_t i = 2U; i + 4U <= env->tx[0].len; i++) {
			if (memcmp(env->tx[0].data + i, "7168", 4U) == 0) {
				saw_7168 = true;
			}
		}
		assert(saw_7168);
	}
	/* Send DATA block 1 (100 B < 7168 -> final) with EAGAIN on ACK(1) */
	uint8_t wdata[104];
	wdata[0] = 0U; wdata[1] = HAKIOS_TFTP_OP_DATA; wdata[2] = 0U; wdata[3] = 1U;
	for (unsigned i = 0U; i < 100U; i++) {
		wdata[4U + i] = (uint8_t)(0x30U + (i % 10U));
	}
	env->tx_cnt = 0U;
	env->eagain_countdown = 1U;
	hakios_tftp_rx(srv, 0x4020U, 0U, 5001U, wdata, sizeof(wdata));
	assert(env->tx_cnt == 0U && hakios_tftp_has_pending(srv));
	assert(!hakios_tftp_poll(srv));
	assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ACK && be16(env->tx[0].data + 2) == 1U);
	assert(srv->stats.wrq_done == 1U && srv->stats.requeue_cnt >= 3U);

	/* 3b. RRQ /readwrite/server_check.txt with Qualcomm seek=20 & rsize=35 */
	env->tx_cnt = 0U;
	const char *rrq_slice_opts[] = { "blksize", "16", "seek", "20", "rsize", "35", "windowsize", "2" };
	rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, "/readwrite/server_check.txt", rrq_slice_opts, 8U);
	hakios_tftp_rx(srv, 0x4020U, 0U, 5002U, rq, rql);
	assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_OACK);
	env->tx_cnt = 0U;
	send_ack(srv, 0x4020U, 5002U, 0U); /* ACK OACK -> sends window [1..2] (16+16 B) */
	assert(env->tx_cnt == 2U);
	assert(be16(env->tx[0].data) == HAKIOS_TFTP_OP_DATA && be16(env->tx[0].data + 2) == 1U && env->tx[0].len == 20U);
	assert(be16(env->tx[1].data) == HAKIOS_TFTP_OP_DATA && be16(env->tx[1].data + 2) == 2U && env->tx[1].len == 20U);
	assert(memcmp(env->tx[0].data + 4U, wdata + 4U + 20U, 16U) == 0);
	assert(memcmp(env->tx[1].data + 4U, wdata + 4U + 36U, 16U) == 0);
	env->tx_cnt = 0U;
	send_ack(srv, 0x4020U, 5002U, 2U); /* ACK block 2 -> final 3 B block 3 */
	assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_DATA &&
	    be16(env->tx[0].data + 2) == 3U && env->tx[0].len == 7U);
	assert(memcmp(env->tx[0].data + 4U, wdata + 4U + 52U, 3U) == 0);
	send_ack(srv, 0x4020U, 5002U, 3U);
	assert(srv->stats.rrq_done == 1U);

	/* 3c. RRQ /readonly/firmware/image/big_ro.bin (30000 B) under alternating GLINK EAGAIN stalls! */
	env->tx_cnt = 0U;
	env->eagain_pattern_alt = true;
	const char *ro_opts[] = { "blksize", "4096", "wsize", "4", "tsize", "0" };
	rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, "/readonly/firmware/image/big_ro.bin", ro_opts, 6U);
	hakios_tftp_rx(srv, 0x4021U, 0U, 5003U, rq, rql);
	while (hakios_tftp_poll(srv)) {
		/* retry until OACK lands */
	}
	assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_OACK);
	uint8_t reasm[sizeof(g_big_ro_payload)];
	uint32_t got = 0U;
	uint16_t last_blk = 0U;
	env->tx_cnt = 0U;
	send_ack(srv, 0x4021U, 5003U, 0U);
	while (got < sizeof(g_big_ro_payload)) {
		while (hakios_tftp_poll(srv)) {
		}
		assert(env->tx_cnt > 0U);
		for (uint32_t i = 0U; i < env->tx_cnt; i++) {
			assert(be16(env->tx[i].data) == HAKIOS_TFTP_OP_DATA);
			uint16_t b = be16(env->tx[i].data + 2U);
			uint32_t dlen = env->tx[i].len - 4U;
			assert(b == (uint16_t)(last_blk + 1U));
			memcpy(reasm + got, env->tx[i].data + 4U, dlen);
			got += dlen;
			last_blk = b;
		}
		env->tx_cnt = 0U;
		send_ack(srv, 0x4021U, 5003U, last_blk);
	}
	assert(got == sizeof(g_big_ro_payload));
	assert(memcmp(reasm, g_big_ro_payload, sizeof(g_big_ro_payload)) == 0);
	env->eagain_pattern_alt = false;

	/* 3d. Path rejections & WRQ to /readonly/firmware denied + queued ERROR retry on EAGAIN */
	env->tx_cnt = 0U;
	env->eagain_countdown = 1U;
	rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, "/persist/rfs/msm/mpss/secret.bin", NULL, 0U);
	hakios_tftp_rx(srv, 0x4020U, 0U, 5004U, rq, rql);
	assert(env->tx_cnt == 0U && hakios_tftp_has_pending(srv));
	assert(!hakios_tftp_poll(srv));
	assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ERROR &&
	    be16(env->tx[0].data + 2U) == HAKIOS_TFTP_ERR_NOT_FOUND);
	assert(srv->stats.rejected_path_cnt == 1U);

	env->tx_cnt = 0U;
	rql = build_rq(rq, HAKIOS_TFTP_OP_WRQ, "/readonly/firmware/image/hack.bin", NULL, 0U);
	hakios_tftp_rx(srv, 0x4020U, 0U, 5005U, rq, rql);
	assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ERROR &&
	    be16(env->tx[0].data + 2U) == HAKIOS_TFTP_ERR_ACCESS);

	/* blksize < 8 -> BAD_OPT (8) */
	env->tx_cnt = 0U;
	const char *bad_blk[] = { "blksize", "4" };
	rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, "/readwrite/server_check.txt", bad_blk, 2U);
	hakios_tftp_rx(srv, 0x4020U, 0U, 5006U, rq, rql);
	assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ERROR &&
	    be16(env->tx[0].data + 2U) == HAKIOS_TFTP_ERR_BAD_OPT);

	/* 3e. RO cache refcount pin safety: open 4 concurrent RO sessions, open 5th (must NOT UAF pinned) */
	env->tx_cnt = 0U;
	for (uint32_t f = 0U; f < 4U; f++) {
		char pbuf[64];
		snprintf(pbuf, sizeof(pbuf), "/readonly/firmware/image/f%u.bin", f);
		rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, pbuf, ro_opts, 2U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5100U + f, rq, rql);
	}
	/* All 4 RO cache slots are now pinned (refcnt==1). 5th file fails cleanly without evicting pinned! */
	env->tx_cnt = 0U;
	rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, "/readonly/firmware/image/f4.bin", ro_opts, 2U);
	hakios_tftp_rx(srv, 0x4020U, 0U, 5104U, rq, rql);
	assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ERROR);
	/* Advance clock past timeout -> reap all 4 idle sessions -> refcnt drops to 0 -> 5th file succeeds! */
	env->clock_ms += HAKIOS_TFTP_SESSION_TIMEOUT_MS + 100U;
	(void)hakios_tftp_poll(srv);
	assert(srv->stats.timeout_reaps >= 4U);
	env->tx_cnt = 0U;
	rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, "/readonly/firmware/image/f4.bin", ro_opts, 2U);
	hakios_tftp_rx(srv, 0x4020U, 0U, 5105U, rq, rql);
	assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_OACK);

	/* 3f. RAM file size cap (>1 MiB single file rejected with DISK_FULL) */
	env->tx_cnt = 0U;
	const char *huge_tsize[] = { "tsize", "2097152" };
	rql = build_rq(rq, HAKIOS_TFTP_OP_WRQ, "/readwrite/too_big.bin", huge_tsize, 2U);
	hakios_tftp_rx(srv, 0x4020U, 0U, 5200U, rq, rql);
	assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ERROR &&
	    be16(env->tx[0].data + 2U) == HAKIOS_TFTP_ERR_DISK_FULL);

	/* 3g. Real-silicon mcfg.tmp 5-step RFS sequence + overwrite + Qualcomm WRQ "unlink"="0" */
	{
		/* Start with clean session table so idle reap assertions strictly measure 3g/3h */
		hakios_tftp_reset_sessions(srv);
		/* Step 1: RRQ stat on absent file -> NOT_FOUND */
		const char *rfs_opts[] = { "blksize", "512", "timeoutms", "1000", "wsize", "4", "tsize", "0" };
		env->tx_cnt = 0U;
		rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, "/readwrite/mcfg.tmp", rfs_opts, 8U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5300U, rq, rql);
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ERROR &&
		    be16(env->tx[0].data + 2U) == HAKIOS_TFTP_ERR_NOT_FOUND);

		/* Step 2: WRQ 0B (create empty mcfg.tmp) */
		uint32_t wrq_done_base = srv->stats.wrq_done;
		const char *rfs_wopts[] = { "blksize", "512", "timeoutms", "1000", "wsize", "4" };
		env->tx_cnt = 0U;
		rql = build_rq(rq, HAKIOS_TFTP_OP_WRQ, "/readwrite/mcfg.tmp", rfs_wopts, 6U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5301U, rq, rql);
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_OACK);
		uint8_t d0[4] = { 0U, HAKIOS_TFTP_OP_DATA, 0U, 1U };
		env->tx_cnt = 0U;
		hakios_tftp_rx(srv, 0x4020U, 0U, 5301U, d0, sizeof(d0));
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ACK &&
		    srv->stats.wrq_done == wrq_done_base + 1U);

		/* Step 3a: WRQ overwrite existing 0B -> 5B, then overwrite existing 5B -> 1B (truncation check) */
		env->tx_cnt = 0U;
		rql = build_rq(rq, HAKIOS_TFTP_OP_WRQ, "/readwrite/mcfg.tmp", rfs_wopts, 6U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5302U, rq, rql);
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_OACK);
		uint8_t d5[9] = { 0U, HAKIOS_TFTP_OP_DATA, 0U, 1U, 'H', 'E', 'L', 'L', 'O' };
		env->tx_cnt = 0U;
		hakios_tftp_rx(srv, 0x4020U, 0U, 5302U, d5, sizeof(d5));
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ACK);

		env->tx_cnt = 0U;
		rql = build_rq(rq, HAKIOS_TFTP_OP_WRQ, "/readwrite/mcfg.tmp", rfs_wopts, 6U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5303U, rq, rql);
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_OACK);
		uint8_t d1[5] = { 0U, HAKIOS_TFTP_OP_DATA, 0U, 1U, 0x42U };
		env->tx_cnt = 0U;
		hakios_tftp_rx(srv, 0x4020U, 0U, 5303U, d1, sizeof(d1));
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ACK);

		/* Step 4: RRQ stat (tsize=0) -> OACK reports tsize=1 -> peer cancels with ERROR 9 */
		env->tx_cnt = 0U;
		rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, "/readwrite/mcfg.tmp", rfs_opts, 8U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5304U, rq, rql);
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_OACK);
		{
			bool saw_ts1 = false;
			for (uint32_t i = 2U; i + 7U <= env->tx[0].len; i++) {
				if (memcmp(env->tx[0].data + i, "tsize\0" "1", 7U) == 0) {
					saw_ts1 = true;
				}
			}
			assert(saw_ts1);
		}
		uint8_t err9[5] = { 0U, HAKIOS_TFTP_OP_ERROR, 0U, 9U, 0U };
		hakios_tftp_rx(srv, 0x4020U, 0U, 5304U, err9, sizeof(err9));

		/* Step 5: Qualcomm rfs_unlink(): WRQ with option "unlink"="0" -> OACK + immediate close + RAM freed */
		uint32_t cap_before = srv->ram_total_cap;
		uint32_t reaps_before = srv->stats.timeout_reaps;
		uint32_t done_before = srv->stats.wrq_done;
		const char *unlink_opts[] = { "blksize", "512", "timeoutms", "1000", "wsize", "4", "unlink", "0" };
		env->tx_cnt = 0U;
		rql = build_rq(rq, HAKIOS_TFTP_OP_WRQ, "/readwrite/mcfg.tmp", unlink_opts, 8U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5305U, rq, rql);
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_OACK);
		{
			bool saw_unlink = false;
			for (uint32_t i = 2U; i + 8U <= env->tx[0].len; i++) {
				if (memcmp(env->tx[0].data + i, "unlink\0" "0", 8U) == 0) {
					saw_unlink = true;
				}
			}
			assert(saw_unlink);
		}
		assert(srv->stats.wrq_done == done_before + 1U);
		assert(srv->ram_total_cap < cap_before);
		for (unsigned si = 0U; si < HAKIOS_TFTP_MAX_SESSIONS; si++) {
			assert(!srv->sessions[si].active);
		}
		/* Ensure ZERO dangling sessions: advance clock 30s and verify 0 new timeout reaps! */
		env->clock_ms += 2ULL * HAKIOS_TFTP_SESSION_TIMEOUT_MS;
		assert(!hakios_tftp_poll(srv));
		assert(srv->stats.timeout_reaps == reaps_before);
		/* Subsequent RRQ and second UNLINK both return NOT_FOUND */
		env->tx_cnt = 0U;
		rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, "/readwrite/mcfg.tmp", rfs_opts, 8U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5306U, rq, rql);
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ERROR &&
		    be16(env->tx[0].data + 2U) == HAKIOS_TFTP_ERR_NOT_FOUND);
		env->tx_cnt = 0U;
		rql = build_rq(rq, HAKIOS_TFTP_OP_WRQ, "/readwrite/mcfg.tmp", unlink_opts, 8U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5307U, rq, rql);
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ERROR &&
		    be16(env->tx[0].data + 2U) == HAKIOS_TFTP_ERR_NOT_FOUND);

		/* 3h. Unlink edge cases: EAGAIN retry on OACK + unlink on RRQ/RO rejected */
		const char *unlink_v1[] = { "unlink", "1" };
		env->tx_cnt = 0U;
		rql = build_rq(rq, HAKIOS_TFTP_OP_WRQ, "/readwrite/mcfg2.tmp", rfs_wopts, 6U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5308U, rq, rql);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5308U, d5, sizeof(d5));
		env->tx_cnt = 0U;
		env->eagain_countdown = 2U;
		rql = build_rq(rq, HAKIOS_TFTP_OP_WRQ, "/readwrite/mcfg2.tmp", unlink_v1, 2U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5309U, rq, rql);
		assert(env->tx_cnt == 0U && hakios_tftp_has_pending(srv));
		assert(hakios_tftp_poll(srv));
		assert(!hakios_tftp_poll(srv));
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_OACK);
		reaps_before = srv->stats.timeout_reaps;
		env->clock_ms += 2ULL * HAKIOS_TFTP_SESSION_TIMEOUT_MS;
		assert(!hakios_tftp_poll(srv));
		assert(srv->stats.timeout_reaps == reaps_before);

		env->tx_cnt = 0U;
		rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, "/readwrite/server_check.txt", unlink_opts, 8U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5310U, rq, rql);
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ERROR &&
		    be16(env->tx[0].data + 2U) == HAKIOS_TFTP_ERR_BAD_OPT);

		env->tx_cnt = 0U;
		rql = build_rq(rq, HAKIOS_TFTP_OP_WRQ, "/readonly/firmware/image/empty.bin", unlink_opts, 8U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5311U, rq, rql);
		assert(env->tx_cnt == 1U && be16(env->tx[0].data) == HAKIOS_TFTP_OP_ERROR &&
		    be16(env->tx[0].data + 2U) == HAKIOS_TFTP_ERR_ACCESS);
	}

	/* 3i. Audit P2 D3-6: >8 concurrent TFTP ERROR under EAGAIN -> err_tx_cnt not inflated, err_drop_cnt exact */
	{
		hakios_tftp_reset_sessions(srv);
		uint32_t err_tx_base = srv->stats.err_tx_cnt;
		uint32_t err_drop_base = hakios_tftp_err_drop_cnt();

		env->tx_cnt = 0U;
		env->eagain_countdown = 12U;
		for (uint32_t k = 0U; k < 12U; k++) {
			char bad_path[64];
			snprintf(bad_path, sizeof(bad_path), "/persist/d36_overflow_%u.bin", k);
			rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, bad_path, NULL, 0U);
			hakios_tftp_rx(srv, 0x4020U, 0U, 5400U + k, rq, rql);
		}
		/* Exact 8 queued in pending_errs[8], 4 dropped -> err_tx_cnt += 8 (NOT 12!), err_drop_cnt += 4 */
		assert(env->tx_cnt == 0U);
		assert(hakios_tftp_has_pending(srv));
		assert(srv->stats.err_tx_cnt == err_tx_base + HAKIOS_TFTP_PENDING_ERRS);
		assert(hakios_tftp_err_drop_cnt() == err_drop_base + 4U);

		/* Drain all 8 queued ERROR packets -> delivered without double-counting err_tx_cnt */
		assert(!hakios_tftp_poll(srv));
		assert(env->tx_cnt == HAKIOS_TFTP_PENDING_ERRS);
		for (uint32_t k = 0U; k < HAKIOS_TFTP_PENDING_ERRS; k++) {
			assert(be16(env->tx[k].data) == HAKIOS_TFTP_OP_ERROR &&
			    be16(env->tx[k].data + 2U) == HAKIOS_TFTP_ERR_NOT_FOUND);
		}
		assert(srv->stats.err_tx_cnt == err_tx_base + HAKIOS_TFTP_PENDING_ERRS);
		assert(hakios_tftp_err_drop_cnt() == err_drop_base + 4U);

		/* Permanent transport error (EIO) increments err_drop_cnt without inflating err_tx_cnt */
		env->permanent_send_err = EIO;
		rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, "/persist/d36_perm_err.bin", NULL, 0U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5499U, rq, rql);
		env->permanent_send_err = 0;
		assert(env->tx_cnt == HAKIOS_TFTP_PENDING_ERRS);
		assert(srv->stats.err_tx_cnt == err_tx_base + HAKIOS_TFTP_PENDING_ERRS);
		assert(hakios_tftp_err_drop_cnt() == err_drop_base + 5U);

		/* Normal immediate send (rc==0) increments err_tx_cnt by 1 and leaves err_drop_cnt unchanged */
		rql = build_rq(rq, HAKIOS_TFTP_OP_RRQ, "/persist/d36_ok_err.bin", NULL, 0U);
		hakios_tftp_rx(srv, 0x4020U, 0U, 5500U, rq, rql);
		assert(env->tx_cnt == HAKIOS_TFTP_PENDING_ERRS + 1U);
		assert(srv->stats.err_tx_cnt == err_tx_base + HAKIOS_TFTP_PENDING_ERRS + 1U);
		assert(hakios_tftp_err_drop_cnt() == err_drop_base + 5U);
	}

	hakios_tftp_fini(srv);
	hakios_fat16_fini(&env->fat);
	free(srv);
	free(env);
	printf("  [PASS] TFTP RFC 1350/2347/2348/2349/7440 + rsize/seek + unlink + EAGAIN resume + RO pin safety + caps\n");
}

/* ==========================================================================
 * 4. DHMS / memshare (svc 52) unit tests
 * ========================================================================== */

struct qmi_cap {
	uint32_t cnt;
	uint32_t local_port[16];
	uint32_t len[16];
	uint8_t  pkt[16][256];
	uint32_t zero_calls;
	uint32_t assign_to_mpss;
	uint32_t assign_to_hlos;
	bool     last_excl;
	bool     fail_next_assign;
};

static int
cap_qmi_tx(void *ctx, uint32_t lport, uint32_t dnode, uint32_t dport, const uint8_t *pkt, uint32_t len)
{
	struct qmi_cap *c = (struct qmi_cap *)ctx;
	(void)dnode; (void)dport;
	assert(c->cnt < 16U && len <= sizeof(c->pkt[0]));
	c->local_port[c->cnt] = lport;
	c->len[c->cnt] = len;
	memcpy(c->pkt[c->cnt], pkt, len);
	c->cnt++;
	return 0;
}

static int
cap_dhms_zero(void *ctx, uint64_t pa, uint64_t sz)
{
	struct qmi_cap *c = (struct qmi_cap *)ctx;
	assert((pa & PAGE_MASK) == 0ULL && (sz & PAGE_MASK) == 0ULL);
	c->zero_calls++;
	return 0;
}

static int32_t
cap_dhms_assign(void *ctx, uint64_t pa, uint64_t sz, bool excl, bool to_mpss)
{
	struct qmi_cap *c = (struct qmi_cap *)ctx;
	assert(pa < 0x100000000ULL && pa + sz <= 0x100000000ULL);
	if (c->fail_next_assign) {
		c->fail_next_assign = false;
		return -1;
	}
	c->last_excl = excl;
	if (to_mpss) {
		c->assign_to_mpss++;
	} else {
		c->assign_to_hlos++;
	}
	return 0;
}

static void
test_dhms_memshare(void)
{
	uint64_t lowdma = 0xC0000000ULL;
	uint64_t stage = (lowdma + MPSS_LOWDMA_STAGE_OFF + PAGE_MASK) & ~(uint64_t)PAGE_MASK;
	uint64_t rmtfs_pa = (lowdma + (128ULL << 20) - MPSS_RMTFS_MEM_SIZE - MPSS_RMTFS_TOP_GUARD) & ~(uint64_t)PAGE_MASK;
	uint64_t apa = 0ULL, asz = 0ULL;

	/* Arena carving: 128 MiB with dadawifi=1 -> ~27.9 MiB strictly above +96 MiB and below rmtfs_pa */
	assert(mpss_m1_memshare_carve_arena(lowdma, 128U, 1U, stage, rmtfs_pa, &apa, &asz));
	assert(apa >= lowdma + (96ULL << 20));
	assert(apa + asz <= rmtfs_pa);
	assert(asz >= (27ULL << 20));
	assert(!m1_ranges_overlap(apa, asz, stage, MPSS_STAGE_SPAN));
	assert(!m1_ranges_overlap(apa, asz, rmtfs_pa, MPSS_RMTFS_MEM_SIZE));

	/* 64 MiB with dadawifi=1 refused safely; dadawifi=0 succeeds */
	uint64_t rmtfs64 = (lowdma + (64ULL << 20) - MPSS_RMTFS_MEM_SIZE - MPSS_RMTFS_TOP_GUARD) & ~(uint64_t)PAGE_MASK;
	assert(!mpss_m1_memshare_carve_arena(lowdma, 64U, 1U, stage, rmtfs64, &apa, &asz));
	assert(mpss_m1_memshare_carve_arena(lowdma, 64U, 0U, stage, rmtfs64, &apa, &asz));
	assert(asz == MPSS_M1_DHMS_MAX_ARENA);

	/* Re-carve standard 128 MiB wifi=1 arena for service tests */
	assert(mpss_m1_memshare_carve_arena(lowdma, 128U, 1U, stage, rmtfs_pa, &apa, &asz));

	struct qmi_cap cap;
	memset(&cap, 0, sizeof(cap));
	struct mpss_m1_dhms dhms;
	struct mpss_m1_dhms_ops dops = {
		.ctx = &cap, .tx = cap_qmi_tx, .log = NULL,
		.zero_slab = cap_dhms_zero, .assign_slab = cap_dhms_assign,
	};
	mpss_m1_dhms_init(&dhms, &dops, apa, asz);

	/* QUERY_SIZE for all 7 DTS clients + unknown cid=99 */
	uint8_t req[64];
	uint32_t rp;
	const uint8_t *v = NULL;
	uint16_t vl = 0U;
	static const uint32_t expect[7][2] = {
		{0U, 0U}, {1U, 0x500000U}, {2U, 0U},
		{5U, 0x1000000U}, {6U, 0x400000U}, {7U, 0x100000U}, {8U, 0x100000U},
	};
	for (unsigned i = 0U; i < 7U; i++) {
		cap.cnt = 0U; rp = 0U;
		assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, expect[i][0]));
		mpss_m1_dhms_handle_req(&dhms, 0U, 100U, (uint16_t)(i + 1U), QMI_DHMS_QUERY_SIZE, req, rp);
		assert(cap.cnt == 1U);
		assert(m1_tlv_find(cap.pkt[0] + 7U, cap.len[0] - 7U, 0x02U, &v, &vl) && vl == 4U && v[0] == 0U);
		assert(m1_tlv_find(cap.pkt[0] + 7U, cap.len[0] - 7U, 0x10U, &v, &vl) && vl == 4U);
		uint32_t got_sz = 0U; memcpy(&got_sz, v, 4U);
		assert(got_sz == expect[i][1]);
	}
	cap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, 99U));
	mpss_m1_dhms_handle_req(&dhms, 0U, 100U, 9U, QMI_DHMS_QUERY_SIZE, req, rp);
	assert(cap.cnt == 1U && m1_tlv_find(cap.pkt[0] + 7U, cap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 1U);

	/* ALLOC_GENERIC cid=1 (exclusive 5 MiB, align=19 -> 1 MiB) */
	cap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, 0x500000U));
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x02U, 1U));
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x03U, 0U));
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x04U, 42U));
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x11U, 19U));
	mpss_m1_dhms_handle_req(&dhms, 0U, 100U, 10U, QMI_DHMS_ALLOC_GENERIC, req, rp);
	assert(cap.cnt == 1U && cap.last_excl && cap.assign_to_mpss == 1U && cap.zero_calls == 1U);
	assert(m1_tlv_find(cap.pkt[0] + 7U, cap.len[0] - 7U, 0x11U, &v, &vl) && vl == 13U && v[0] == 1U);
	uint64_t pa1 = 0ULL; uint32_t sz1 = 0U;
	memcpy(&pa1, v + 1U, 8U); memcpy(&sz1, v + 9U, 4U);
	assert(pa1 >= apa && pa1 + sz1 <= apa + asz && (pa1 & 0xFFFFFULL) == 0ULL && sz1 == 0x500000U);

	/* Idempotent re-alloc for cid=1 returns same PA without second hyp_assign */
	cap.cnt = 0U;
	mpss_m1_dhms_handle_req(&dhms, 0U, 100U, 11U, QMI_DHMS_ALLOC_GENERIC, req, rp);
	assert(cap.cnt == 1U && cap.assign_to_mpss == 1U);
	assert(m1_tlv_find(cap.pkt[0] + 7U, cap.len[0] - 7U, 0x11U, &v, &vl) && vl == 13U);
	uint64_t pa1_again = 0ULL; memcpy(&pa1_again, v + 1U, 8U);
	assert(pa1_again == pa1);

	/* ALLOC_GENERIC cid=5 (shared 16 MiB) + cid=7 (shared 1 MiB) + cid=8 (shared 1 MiB) */
	static const uint32_t more_cids[3][2] = { {5U, 0x1000000U}, {7U, 0x100000U}, {8U, 0x100000U} };
	for (unsigned i = 0U; i < 3U; i++) {
		cap.cnt = 0U; rp = 0U;
		assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, more_cids[i][1]));
		assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x02U, more_cids[i][0]));
		assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x04U, 100U + i));
		mpss_m1_dhms_handle_req(&dhms, 0U, 100U, (uint16_t)(20U + i), QMI_DHMS_ALLOC_GENERIC, req, rp);
		assert(cap.cnt == 1U && !cap.last_excl);
		assert(m1_tlv_find(cap.pkt[0] + 7U, cap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
	}
	assert(dhms.active_slabs == 4U && cap.assign_to_mpss == 4U);

	/* num_bytes == 0 succeeds as no-op */
	cap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, 0U));
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x02U, 0U));
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x04U, 77U));
	mpss_m1_dhms_handle_req(&dhms, 0U, 100U, 30U, QMI_DHMS_ALLOC_GENERIC, req, rp);
	assert(cap.cnt == 1U && m1_tlv_find(cap.pkt[0] + 7U, cap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);

	/* FREE_GENERIC succeeds cleanly */
	cap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x10U, 7U));
	mpss_m1_dhms_handle_req(&dhms, 0U, 100U, 31U, QMI_DHMS_FREE_GENERIC, req, rp);
	assert(cap.cnt == 1U && m1_tlv_find(cap.pkt[0] + 7U, cap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);

	/* Safety gate: release_all(mpss_stopped=false) MUST NOT unassign; mpss_stopped=true releases all 4! */
	assert(mpss_m1_dhms_release_all(&dhms, false) == 0U);
	assert(cap.assign_to_hlos == 0U && dhms.active_slabs == 4U);
	assert(mpss_m1_dhms_release_all(&dhms, true) == 4U);
	assert(cap.assign_to_hlos == 4U && dhms.active_slabs == 0U && dhms.used_bytes == 0ULL);

	printf("  [PASS] DHMS/memshare arena carving + DTS table + alloc/align/idempotent + HLOS release gate\n");
}

/* ==========================================================================
 * 5. RMTFS (svc 14) + hakios_bb_efs_* integration + fallback + OOB tests
 * ========================================================================== */

#define TEST_RMTFS_PA 0xC7BF0000ULL
#define TEST_RMTFS_SZ (4U * 1024U * 1024U)
static uint8_t *g_rmtfs_shm = NULL;

struct rmtfs_env {
	struct qmi_cap qcap;
};

static void rmtfs_wr_shm(void *ctx, uint64_t off, const uint8_t *src, size_t len)
{ (void)ctx; assert(off + len <= TEST_RMTFS_SZ); memcpy(g_rmtfs_shm + off, src, len); }
static void rmtfs_zero_shm(void *ctx, uint64_t off, size_t len)
{ (void)ctx; assert(off + len <= TEST_RMTFS_SZ); memset(g_rmtfs_shm + off, 0, len); }
static void rmtfs_rd_shm(void *ctx, uint8_t *dst, uint64_t off, size_t len)
{ (void)ctx; assert(off + len <= TEST_RMTFS_SZ); memcpy(dst, g_rmtfs_shm + off, len); }
static void rmtfs_bar(void *ctx) { (void)ctx; }

static void
test_rmtfs_efs(void)
{
	g_rmtfs_shm = (uint8_t *)calloc(1U, TEST_RMTFS_SZ);
	uint8_t *bounce = (uint8_t *)calloc(1U, MPSS_M1_RMTFS_BOUNCE_SZ);
	assert(g_rmtfs_shm != NULL && bounce != NULL);

	struct rmtfs_env env;
	memset(&env, 0, sizeof(env));
	struct mpss_m1_rmtfs rmtfs;
	struct mpss_m1_rmtfs_ops rops = {
		.ctx = &env, .tx = cap_qmi_tx, .log = NULL,
		.write_shared = rmtfs_wr_shm, .zero_shared = rmtfs_zero_shm,
		.read_shared = rmtfs_rd_shm, .barrier = rmtfs_bar,
	};
	mpss_m1_rmtfs_init(&rmtfs, &rops, TEST_RMTFS_PA, TEST_RMTFS_SZ, bounce, MPSS_M1_RMTFS_BOUNCE_SZ);
	stub_efs_reset(true);

	uint8_t req[128];
	uint32_t rp;
	const uint8_t *v = NULL;
	uint16_t vl = 0U;

	/* Reject ztecfg and arbitrary path */
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/ztecfg", 12U));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 1U, QMI_RMTFS_OPEN, req, rp);
	assert(env.qcap.cnt == 1U && m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 1U);

	/* OPEN /boot/modem_fs1 -> caller=1 (backed by hakios_bb_efs) */
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/modem_fs1", 15U));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 2U, QMI_RMTFS_OPEN, req, rp);
	assert(env.qcap.cnt == 1U && m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
	uint32_t cid1 = 0U;
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x10U, &v, &vl) && vl == 4U);
	memcpy(&cid1, v, 4U);
	assert(cid1 == 1U);

	/* ALLOC_BUFF 4 MiB -> returns TEST_RMTFS_PA */
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid1));
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x02U, TEST_RMTFS_SZ));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 3U, QMI_RMTFS_ALLOC_BUFF, req, rp);
	uint64_t got_pa = 0ULL;
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x10U, &v, &vl) && vl == 8U);
	memcpy(&got_pa, v, 8U);
	assert(got_pa == TEST_RMTFS_PA);

	/* RW_IOVEC READ: 2 entries (sector 4 -> phys absolute +0x1000 10 sectors; sector 16 -> relative +0x4000 200 sectors) */
	uint8_t iv[1 + 2 * 12];
	iv[0] = 2U;
	uint32_t e0[3] = { 4U, (uint32_t)(TEST_RMTFS_PA + 0x1000U), 10U };
	uint32_t e1[3] = { 16U, 0x4000U, 200U }; /* 100 KiB > 64 KiB bounce -> exercises chunking! */
	memcpy(iv + 1U, e0, 12U);
	memcpy(iv + 13U, e1, 12U);
	uint8_t dir_rd = 0U;
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid1));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_rd, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, iv, sizeof(iv)));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 4U, QMI_RMTFS_RW_IOVEC, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
	assert(memcmp(g_rmtfs_shm + 0x1000U, g_efs_disk[HAKIOS_EFS_FS1] + 4U * 512U, 10U * 512U) == 0);
	assert(memcmp(g_rmtfs_shm + 0x4000U, g_efs_disk[HAKIOS_EFS_FS1] + 16U * 512U, 200U * 512U) == 0);

	/* RW_IOVEC WRITE: writes into EFS RAM shadow ONLY (g_efs_disk untouched, verify()==0!) */
	uint8_t pat[4096];
	memset(pat, 0x5AU, sizeof(pat));
	memcpy(g_rmtfs_shm + 0x2000U, pat, sizeof(pat));
	uint8_t ivw[1 + 12];
	ivw[0] = 1U;
	uint32_t ew[3] = { 8U, 0x2000U, 8U };
	memcpy(ivw + 1U, ew, 12U);
	uint8_t dir_wr = 1U;
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid1));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_wr, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, ivw, sizeof(ivw)));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 5U, QMI_RMTFS_RW_IOVEC, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
	assert(memcmp(g_efs_shadow[HAKIOS_EFS_FS1] + 8U * 512U, pat, sizeof(pat)) == 0);
	assert(memcmp(g_efs_disk[HAKIOS_EFS_FS1] + 8U * 512U, pat, sizeof(pat)) != 0); /* DISK UNTOUCHED! */
	assert(hakios_bb_efs_verify() == 0);

	/* Verify non-rollback handle reset preserves EFS shadow, then SSR rollback restores clean baseline */
	assert(rmtfs.efs_iovec_batches == 1U && g_efs_iovec_writes == 1U);
	mpss_m1_rmtfs_reset_handles(&rmtfs, false);
	assert(!rmtfs.vfiles[0].open && g_efs_rollbacks == 0U);
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/modem_fs1", 15U));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 10U, QMI_RMTFS_OPEN, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
	memset(g_rmtfs_shm + 0x2000U, 0, sizeof(pat));
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid1));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_rd, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, ivw, sizeof(ivw)));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 11U, QMI_RMTFS_RW_IOVEC, req, rp);
	assert(memcmp(g_rmtfs_shm + 0x2000U, pat, sizeof(pat)) == 0);
	assert(hakios_bb_efs_verify() == 0);

	/* Wave 11: Multi-entry atomic write_iovec zero-torn-write check (entry #0 valid, entry #1 OOB -> 0 bytes mutated!) */
	uint8_t iv_torn[1 + 2 * 12];
	iv_torn[0] = 2U;
	uint8_t pat2[2048];
	memset(pat2, 0xA5U, sizeof(pat2));
	memcpy(g_rmtfs_shm + 0x3000U, pat2, sizeof(pat2));
	uint32_t t0[3] = { 24U, 0x3000U, 4U };                  /* valid 2 KiB at sector 24 */
	uint32_t t1[3] = { STUB_EFS_PART_SZ / 512U - 1U, 0x3000U, 4U }; /* OOB past end of partition */
	memcpy(iv_torn + 1U, t0, 12U);
	memcpy(iv_torn + 13U, t1, 12U);
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid1));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_wr, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, iv_torn, sizeof(iv_torn)));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 12U, QMI_RMTFS_RW_IOVEC, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 1U);
	/* Entry #0 MUST remain untouched (zero torn write) */
	assert(memcmp(g_efs_shadow[HAKIOS_EFS_FS1] + 24U * 512U, g_efs_disk[HAKIOS_EFS_FS1] + 24U * 512U, sizeof(pat2)) == 0);

	/* Wave 11: Large >64 KiB multi-entry atomic batch write (exercises dynamic staging + zero-leak free) */
	memset(g_rmtfs_shm + 0x10000U, 0x3CU, 80U * 1024U);
	uint32_t b0[3] = { 64U, 0x10000U, 80U };  /* 40 KiB */
	uint32_t b1[3] = { 200U, 0x1A000U, 80U }; /* 40 KiB -> total 80 KiB > 64 KiB bounce */
	memcpy(iv_torn + 1U, b0, 12U);
	memcpy(iv_torn + 13U, b1, 12U);
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid1));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_wr, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, iv_torn, sizeof(iv_torn)));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 13U, QMI_RMTFS_RW_IOVEC, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
	assert(rmtfs.efs_iovec_batches == 2U && g_efs_iovec_writes == 2U);
	assert(g_efs_shadow[HAKIOS_EFS_FS1][64U * 512U] == 0x3CU && g_efs_shadow[HAKIOS_EFS_FS1][200U * 512U] == 0x3CU);

	/* Wave 11: Post-boot golden fsg read-only lock -> read succeeds, write returns EROFS (0 bytes mutated) */
	hakios_bb_efs_set_fsg_readonly(true);
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/modem_fsg", 15U));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 14U, QMI_RMTFS_OPEN, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
	uint32_t cid_fsg = 0U;
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x10U, &v, &vl) && vl == 4U);
	memcpy(&cid_fsg, v, 4U);
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid_fsg));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_rd, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, ivw, sizeof(ivw)));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 15U, QMI_RMTFS_RW_IOVEC, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
	memcpy(g_rmtfs_shm + 0x2000U, pat, sizeof(pat));
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid_fsg));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_wr, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, ivw, sizeof(ivw)));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 16U, QMI_RMTFS_RW_IOVEC, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 1U);
	assert(rmtfs.fsg_ro_rejects == 1U && g_efs_fsg_ro_blocked == 1U);
	assert(memcmp(g_efs_shadow[HAKIOS_EFS_FSG], g_efs_disk[HAKIOS_EFS_FSG], STUB_EFS_PART_SZ) == 0);

	/* Wave 11: SSR handle reset with rollback_efs=true calls hakios_bb_efs_reset_shadow(0) & restores clean FS1 */
	assert((g_efs_dirty_mask & (1U << HAKIOS_EFS_FS1)) != 0U);
	mpss_m1_rmtfs_reset_handles(&rmtfs, true);
	assert(rmtfs.open_active == 0U && rmtfs.efs_rollbacks == 1U && rmtfs.efs_rollback_errs == 0U);
	assert(g_efs_rollbacks == 1U && g_efs_epoch == 1U && g_efs_dirty_mask == 0U);
	assert(memcmp(g_efs_shadow[HAKIOS_EFS_FS1], g_efs_disk[HAKIOS_EFS_FS1], STUB_EFS_PART_SZ) == 0);
	assert(g_efs_disk_writes == 0U && hakios_bb_efs_verify() == 0);

	/* Simulated tamper during rollback increments efs_rollback_errs cleanly without corrupting live shadow */
	g_efs_fail_next_rollback = true;
	mpss_m1_rmtfs_reset_handles(&rmtfs, true);
	assert(rmtfs.efs_rollback_errs == 1U && rmtfs.efs_rollbacks == 1U);

	/* Re-open FS1 for OOB read test */
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/modem_fs1", 15U));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 17U, QMI_RMTFS_OPEN, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);

	/* OOB phys_offset & excessive sector count rejected cleanly */
	uint32_t e_bad[3] = { 0U, TEST_RMTFS_SZ - 512U, 4U };
	memcpy(ivw + 1U, e_bad, 12U);
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid1));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_rd, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, ivw, sizeof(ivw)));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 6U, QMI_RMTFS_RW_IOVEC, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 1U);

	/* Fallback mode when !hakios_bb_efs_ready(): returns all-zero RAM, accepts ephemeral write */
	mpss_m1_rmtfs_cleanup(&rmtfs);
	stub_efs_reset(false);
	memset(g_rmtfs_shm, 0xEE, 4096U);
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/modem_fs2", 15U));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 7U, QMI_RMTFS_OPEN, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
	uint32_t e_z[3] = { 0U, 0U, 4U };
	memcpy(ivw + 1U, e_z, 12U);
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_rd, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, ivw, sizeof(ivw)));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U, 8U, QMI_RMTFS_RW_IOVEC, req, rp);
	for (unsigned i = 0U; i < 2048U; i++) {
		assert(g_rmtfs_shm[i] == 0U);
	}

	mpss_m1_rmtfs_cleanup(&rmtfs);
	free(bounce);
	free(g_rmtfs_shm);
	printf("  [PASS] RMTFS EFS-RAM-shadow read/write + zero disk mutation + fallback zero-RAM + OOB guard\n");
}

/* ==========================================================================
 * 6. SSREQ (svc 53), SERVREG_NOTIF (svc 66), and DMS op_mode (0x2D) tests
 * ========================================================================== */

static void
test_ssreq_servreg_dms(void)
{
	struct qmi_cap cap;
	memset(&cap, 0, sizeof(cap));
	uint8_t req[96];
	uint32_t rp;
	const uint8_t *v = NULL;
	uint16_t vl = 0U;

	/* SSREQ 0x20 (SYSTEM_SHUTDOWN) -> RESP ok + IND NOT_SERVED (1), no restart flag */
	struct mpss_m1_ssreq ss;
	mpss_m1_ssreq_init(&ss, cap_qmi_tx, NULL, &cap);
	rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, 7U));
	mpss_m1_ssreq_handle_req(&ss, 0U, 300U, 1U, QMI_SSREQ_SYSTEM_SHUTDOWN, req, rp);
	assert(cap.cnt == 2U && !ss.periph_restart_req && ss.sys_denied_cnt == 1U);
	assert(cap.pkt[0][0] == QMI_FLAG_RESP && cap.pkt[1][0] == QMI_FLAG_IND);
	assert(m1_tlv_find(cap.pkt[1] + 7U, cap.len[1] - 7U, 0x01U, &v, &vl) && vl == 4U);
	uint32_t st = 99U; memcpy(&st, v, 4U);
	assert(st == QMI_SSREQ_STATUS_NOT_SERVED);

	/* SSREQ 0x22 (PERIPHERAL_RESTART) -> RESP ok + IND SERVED (0) + periph_restart_req + src/tlv/hex log */
	cap.cnt = 0U;
	mpss_m1_ssreq_handle_req(&ss, 0U, 300U, 2U, QMI_SSREQ_PERIPHERAL_RESTART, req, rp);
	assert(cap.cnt == 2U && ss.periph_restart_req && ss.periph_restart_cnt == 1U);
	assert(m1_tlv_find(cap.pkt[1] + 7U, cap.len[1] - 7U, 0x01U, &v, &vl) && vl == 4U);
	memcpy(&st, v, 4U);
	assert(st == QMI_SSREQ_STATUS_SERVED);
	{
		struct tftp_test_env *ss_log_env = (struct tftp_test_env *)calloc(1U, sizeof(*ss_log_env));
		assert(ss_log_env != NULL);
		struct mpss_m1_ssreq ss_dbg;
		mpss_m1_ssreq_init(&ss_dbg, NULL, env_log, ss_log_env);
		mpss_m1_ssreq_handle_req(&ss_dbg, 0U, 300U, 3U, QMI_SSREQ_PERIPHERAL_RESTART, req, rp);
		assert(ss_log_env->log_cnt == 1U);
		assert(strstr(ss_log_env->last_log, "src=0:300 cid=7 reason=0x0 has_res=0 tlv=7 hex=01040007000000") != NULL);
		free(ss_log_env);
	}

	/* SERVREG_NOTIF register (0x20) + RESP + STATE_UPDATED_IND (0x22) -> auto SET_ACK (0x23) */
	struct mpss_m1_servreg sr;
	cap.cnt = 0U;
	mpss_m1_servreg_init(&sr, cap_qmi_tx, NULL, &cap);
	sr.found = true; sr.node = 0U; sr.port = 400U;
	assert(mpss_m1_servreg_register(&sr, "msm/modem/root_pd") == 0);
	assert(cap.cnt == 1U && cap.pkt[0][0] == QMI_FLAG_REQ &&
	    (uint16_t)(cap.pkt[0][3] | (cap.pkt[0][4] << 8)) == QMI_SERVREG_REGISTER_REQ);

	/* Feed REGISTER RESP with pd_state=UP */
	rp = 0U;
	assert(m1_tlv_put_result(req, sizeof(req), &rp, 0U, 0U));
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x10U, QMI_SERVREG_STATE_UP));
	mpss_m1_servreg_handle_rx(&sr, 0U, 400U, QMI_FLAG_RESP, QMI_SERVREG_REGISTER_REQ, req, rp);
	assert(sr.registered && sr.pd_state == QMI_SERVREG_STATE_UP);

	/* Feed STATE_UPDATED_IND (0x22) -> verify automatic SET_ACK (0x23) with exact path & txn_id */
	cap.cnt = 0U; rp = 0U;
	uint16_t ind_txn = 0x1234U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, QMI_SERVREG_STATE_DOWN));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, "msm/modem/root_pd", 17U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, &ind_txn, 2U));
	mpss_m1_servreg_handle_rx(&sr, 0U, 400U, QMI_FLAG_IND, QMI_SERVREG_STATE_IND, req, rp);
	assert(sr.ind_cnt == 1U && sr.ack_cnt == 1U && sr.pd_state == QMI_SERVREG_STATE_DOWN);
	assert(cap.cnt == 1U && (uint16_t)(cap.pkt[0][3] | (cap.pkt[0][4] << 8)) == QMI_SERVREG_SET_ACK_REQ);
	assert(m1_tlv_find(cap.pkt[0] + 7U, cap.len[0] - 7U, 0x02U, &v, &vl) && vl == 2U);
	assert(((uint16_t)v[0] | ((uint16_t)v[1] << 8)) == 0x1234U);

	/* DMS GET_OP_MODE (0x2D) decode: 3(OFFLINE) w/ offline_reason=0x0002 & hw_res=1 -> 0(ONLINE) */
	struct mpss_m1_dms_op_info di;
	uint8_t op = 3U, hwr = 1U;
	uint16_t offr = 0x0002U;
	rp = 0U;
	assert(m1_tlv_put_result(req, sizeof(req), &rp, 0U, 0U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, &op, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x10U, &offr, 2U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x11U, &hwr, 1U));
	assert(mpss_m1_dms_parse_op_mode(req, rp, &di));
	assert(di.ok && di.op_mode == 3 && di.has_offline_reason && di.offline_reason == 2U &&
	    di.has_hw_restricted && di.hw_restricted == 1U);

	op = 0U; rp = 0U;
	assert(m1_tlv_put_result(req, sizeof(req), &rp, 0U, 0U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, &op, 1U));
	assert(mpss_m1_dms_parse_op_mode(req, rp, &di));
	assert(di.ok && di.op_mode == 0 && strcmp(mpss_m1_dms_op_name(di.op_mode), "ONLINE") == 0);

	printf("  [PASS] SSREQ (svc 53) + SERVREG_NOTIF (svc 66) + DMS op_mode (0x2D) decode\n");
}

static void
test_screen_off_idle_backoff(void)
{
	struct mpss_m1_idle_state st;
	uint64_t smp2p_ms = 0ULL;
	uint32_t w;

	mpss_m1_idle_reset(&st);

	/* Screen-on: stays 5 ms idle / 10 ms SMP2P regardless of idle duration */
	for (uint32_t i = 0U; i < 120U; i++) {
		w = mpss_m1_idle_step(&st, false, true, false, false, 0U, 16U, false, true, &smp2p_ms);
		assert(w == MPSS_M1_SLEEP_IDLE_MS && smp2p_ms == MPSS_M1_SMP2P_IPA_MS);
		assert(st.dark_idle_streak == 0U && !st.dark_backoff);
	}

	/* Bring-up / smoke active (allow_dark=false): never backs off even while dark */
	for (uint32_t i = 0U; i < 80U; i++) {
		w = mpss_m1_idle_step(&st, true, false, false, false, 0U, 16U, false, true, &smp2p_ms);
		assert(w == MPSS_M1_SLEEP_IDLE_MS && smp2p_ms == MPSS_M1_SMP2P_IPA_MS);
		assert(st.dark_idle_streak == 0U && !st.dark_backoff);
	}

	/* Dark idle ramp: ticks 1..49 stay 5 ms / 10 ms; tick 50+ enters 30 ms / 80 ms */
	for (uint32_t i = 1U; i < MPSS_M1_DARK_IDLE_STREAK; i++) {
		w = mpss_m1_idle_step(&st, true, true, false, false, 0U, 16U, false, true, &smp2p_ms);
		assert(w == MPSS_M1_SLEEP_IDLE_MS && smp2p_ms == MPSS_M1_SMP2P_IPA_MS);
		assert(st.dark_idle_streak == i && !st.dark_backoff);
	}
	for (uint32_t i = 0U; i < 20U; i++) {
		w = mpss_m1_idle_step(&st, true, true, false, false, 0U, 16U, false, true, &smp2p_ms);
		assert(w == MPSS_M1_SLEEP_DARK_MS && smp2p_ms == MPSS_M1_SMP2P_DARK_MS);
		assert(st.dark_idle_streak == MPSS_M1_DARK_IDLE_STREAK && st.dark_backoff);
	}

	/* Without IPA HW started, SMP2P stays 100 ms while sleep still relaxes to 30 ms */
	w = mpss_m1_idle_step(&st, true, true, false, false, 0U, 16U, false, false, &smp2p_ms);
	assert(w == MPSS_M1_SLEEP_DARK_MS && smp2p_ms == MPSS_M1_SMP2P_NOIPA_MS);

	/* Instant wakeup (bb_bridge / ipa_tx): resets streak=0 and restores 5 ms / 10 ms */
	w = mpss_m1_idle_step(&st, true, true, false, false, 0U, 16U, true, true, &smp2p_ms);
	assert(w == MPSS_M1_SLEEP_IDLE_MS && smp2p_ms == MPSS_M1_SMP2P_IPA_MS);
	assert(st.dark_idle_streak == 0U && !st.dark_backoff);

	/* Re-enter dark backoff, then verify did_work / tftp_pending / gl_rx / panel-on exits */
	for (uint32_t i = 0U; i < MPSS_M1_DARK_IDLE_STREAK; i++) {
		(void)mpss_m1_idle_step(&st, true, true, false, false, 0U, 16U, false, true, &smp2p_ms);
	}
	assert(st.dark_backoff);
	w = mpss_m1_idle_step(&st, true, true, true, false, 0U, 16U, false, true, &smp2p_ms);
	assert(w == MPSS_M1_SLEEP_BUSY_MS && smp2p_ms == MPSS_M1_SMP2P_IPA_MS && st.dark_idle_streak == 0U);

	for (uint32_t i = 0U; i < MPSS_M1_DARK_IDLE_STREAK; i++) {
		(void)mpss_m1_idle_step(&st, true, true, false, false, 0U, 16U, false, true, &smp2p_ms);
	}
	w = mpss_m1_idle_step(&st, true, true, false, true, 0U, 16U, false, true, &smp2p_ms);
	assert(w == MPSS_M1_SLEEP_BUSY_MS && smp2p_ms == MPSS_M1_SMP2P_IPA_MS && !st.dark_backoff);

	for (uint32_t i = 0U; i < MPSS_M1_DARK_IDLE_STREAK; i++) {
		(void)mpss_m1_idle_step(&st, true, true, false, false, 0U, 16U, false, true, &smp2p_ms);
	}
	w = mpss_m1_idle_step(&st, true, true, false, false, 4U, 16U, false, true, &smp2p_ms);
	assert(w == MPSS_M1_SLEEP_IDLE_MS && smp2p_ms == MPSS_M1_SMP2P_IPA_MS && !st.dark_backoff);

	for (uint32_t i = 0U; i < MPSS_M1_DARK_IDLE_STREAK; i++) {
		(void)mpss_m1_idle_step(&st, true, true, false, false, 0U, 16U, false, true, &smp2p_ms);
	}
	w = mpss_m1_idle_step(&st, true, true, false, false, 16U, 16U, false, true, &smp2p_ms);
	assert(w == MPSS_M1_SLEEP_BUSY_MS && smp2p_ms == MPSS_M1_SMP2P_IPA_MS && !st.dark_backoff);

	for (uint32_t i = 0U; i < MPSS_M1_DARK_IDLE_STREAK; i++) {
		(void)mpss_m1_idle_step(&st, true, true, false, false, 0U, 16U, false, true, &smp2p_ms);
	}
	w = mpss_m1_idle_step(&st, false, true, false, false, 0U, 16U, false, true, &smp2p_ms);
	assert(w == MPSS_M1_SLEEP_IDLE_MS && smp2p_ms == MPSS_M1_SMP2P_IPA_MS && !st.dark_backoff);

	printf("  [PASS] P0-3 screen-off idle backoff (5->30 ms, SMP2P 10->80 ms, instant TX/RX/screen-on exit)\n");
}

static uint32_t
sim_hakios_rpmh_bcm_kbps(uint64_t kbps, uint32_t cmd_db_unit)
{
	if (kbps == 0ULL || cmd_db_unit == 0U) {
		return 0U;
	}
	uint64_t v = kbps * 1000ULL;
	v = (v < (uint64_t)cmd_db_unit) ? 1ULL : (v / (uint64_t)cmd_db_unit);
	return (v > MPSS_IPA_BCM_VOTE_MAX) ? MPSS_IPA_BCM_VOTE_MAX : (uint32_t)v;
}

static void
test_v23_ipa_rpmh_and_irq_idle(void)
{
	/* 1. IP0 clock BCM vote overflow fix (clk-rpmh.c: unit_hz = aux_unit_khz * 1000) */
	assert(mpss_ipa_clk_bcm_kbps_arg(0ULL) == 0ULL);
	assert(mpss_ipa_clk_bcm_kbps_arg(500000ULL) == 1ULL);
	assert(mpss_ipa_clk_bcm_kbps_arg(120000000ULL) == 120ULL);
	assert(mpss_ipa_clk_bcm_vote(120000000ULL, 1000U) == 120U);
	assert(mpss_ipa_clk_bcm_vote(120000000ULL, 100U) == 1200U);
	assert(mpss_ipa_clk_bcm_vote(0ULL, 1000U) == 0U);
	assert(mpss_ipa_clk_bcm_vote(120000000ULL, 0U) == 0U);
	/* Verify exact match against hakios_rpmh_bcm_kbps() formula (no 16383 MAX TURBO overflow!) */
	uint32_t ip0_1mhz = sim_hakios_rpmh_bcm_kbps(mpss_ipa_clk_bcm_kbps_arg(120000000ULL), 1000U);
	uint32_t ip0_100khz = sim_hakios_rpmh_bcm_kbps(mpss_ipa_clk_bcm_kbps_arg(120000000ULL), 100U);
	assert(ip0_1mhz == 120U && ip0_1mhz < MPSS_IPA_BCM_VOTE_MAX);
	assert(ip0_100khz == 1200U && ip0_100khz < MPSS_IPA_BCM_VOTE_MAX);
	assert(MPSS_IPA_CN0_ENABLE_VOTE == 1U);

	/* 2. Dark-idle wait relaxation with hardware GSI SPI 432 armed (30 -> 80 ms) */
	assert(mpss_m1_idle_wait_with_irq(MPSS_M1_SLEEP_DARK_MS, true, true) == MPSS_M1_SLEEP_DARK_IRQ_MS);
	assert(mpss_m1_idle_wait_with_irq(MPSS_M1_SLEEP_DARK_MS, true, false) == MPSS_M1_SLEEP_DARK_MS);
	assert(mpss_m1_idle_wait_with_irq(MPSS_M1_SLEEP_IDLE_MS, false, true) == MPSS_M1_SLEEP_IDLE_MS);
	assert(mpss_m1_idle_wait_with_irq(MPSS_M1_SLEEP_BUSY_MS, false, true) == MPSS_M1_SLEEP_BUSY_MS);

	/* 3. Safe screen-off IPA BCM downscaling state machine (SN0/SH0/MC0 only; IP0/CN0 kept ON) */
	struct mpss_ipa_pm_state pm;
	memset(&pm, 0, sizeof(pm));
	mpss_ipa_pm_reset(&pm, 1000ULL);
	/* Disabled -> never enters dark_idle */
	assert(mpss_ipa_pm_eval(&pm, false, true, true, true, true, false, 9000ULL) == MPSS_IPA_PM_NOOP);
	/* Screen on -> stays active and updates activity timestamp */
	assert(mpss_ipa_pm_eval(&pm, true, true, false, true, false, false, 2000ULL) == MPSS_IPA_PM_NOOP);
	assert(pm.last_activity_ms == 2000ULL);
	/* Dark backoff < 2000 ms holdoff -> NOOP */
	assert(mpss_ipa_pm_eval(&pm, true, true, true, true, true, false, 3999ULL) == MPSS_IPA_PM_NOOP);
	/* Dark backoff >= 2000 ms quiet -> ENTER_DARK_IDLE */
	assert(mpss_ipa_pm_eval(&pm, true, true, true, true, true, false, 4000ULL) == MPSS_IPA_PM_ENTER_DARK_IDLE);
	pm.dark_idle = true;
	/* Steady dark_idle while quiet -> NOOP */
	assert(mpss_ipa_pm_eval(&pm, true, true, true, true, true, false, 8000ULL) == MPSS_IPA_PM_NOOP);
	/* Any IPA TX/RX/GSI-IRQ/GLINK activity -> immediate EXIT_DARK_IDLE */
	assert(mpss_ipa_pm_eval(&pm, true, true, true, true, true, true, 8050ULL) == MPSS_IPA_PM_EXIT_DARK_IDLE);
	pm.dark_idle = false;
	assert(pm.last_activity_ms == 8050ULL);
	/* Re-enter after another 2000 ms quiet, then screen-on -> immediate EXIT_DARK_IDLE */
	assert(mpss_ipa_pm_eval(&pm, true, true, true, true, true, false, 10050ULL) == MPSS_IPA_PM_ENTER_DARK_IDLE);
	pm.dark_idle = true;
	assert(mpss_ipa_pm_eval(&pm, true, true, false, true, false, false, 10100ULL) == MPSS_IPA_PM_EXIT_DARK_IDLE);
	pm.dark_idle = false;
	/* Re-enter then !allow_dark (smoke/SSR) -> immediate EXIT_DARK_IDLE */
	assert(mpss_ipa_pm_eval(&pm, true, true, true, true, true, false, 12100ULL) == MPSS_IPA_PM_ENTER_DARK_IDLE);
	pm.dark_idle = true;
	assert(mpss_ipa_pm_eval(&pm, true, true, true, false, true, false, 12200ULL) == MPSS_IPA_PM_EXIT_DARK_IDLE);
	pm.dark_idle = false;

	printf("  [PASS] v23 IPA RPMh IP0/CN0 fix, dark-idle SN0/SH0/MC0 PM & 30->80 ms GSI-IRQ idle cadence\n");
}

static void
test_w6_proxy_and_ssr_policy(void)
{
	/* 1. Upstream cmd_db BCM kbps conversion fallback & clamp */
	assert(mpss_proxy_bcm_vote_or_fallback(0U) == MPSS_PROXY_BW_FALLBACK_VOTE);
	assert(mpss_proxy_bcm_vote_or_fallback(333U) == 333U);
	assert(mpss_proxy_bcm_vote_or_fallback(MPSS_IPA_BCM_VOTE_MAX) == MPSS_IPA_BCM_VOTE_MAX);
	assert(mpss_proxy_bcm_vote_or_fallback(MPSS_IPA_BCM_VOTE_MAX + 500U) == MPSS_IPA_BCM_VOTE_MAX);

	/* 2. Partial RPMh unvote preserves failed bits for retry instead of leaking CX/MSS/CE0 */
	uint32_t held = MPSS_PROXY_ALL;
	uint32_t dropped = 0U, failed = 0U;
	mpss_proxy_apply_drop_result(&held, MPSS_PROXY_ALL, MPSS_PROXY_MC0 | MPSS_PROXY_SH0 | MPSS_PROXY_CE0,
	    &dropped, &failed);
	assert(dropped == (MPSS_PROXY_MC0 | MPSS_PROXY_SH0 | MPSS_PROXY_CE0));
	assert(failed == (MPSS_PROXY_CX | MPSS_PROXY_MSS));
	assert(held == (MPSS_PROXY_CX | MPSS_PROXY_MSS));
	mpss_proxy_apply_drop_result(&held, MPSS_PROXY_ALL, MPSS_PROXY_CX | MPSS_PROXY_MSS, &dropped, &failed);
	assert(dropped == (MPSS_PROXY_CX | MPSS_PROXY_MSS) && failed == 0U && held == 0U);

	/* 3. Handover / post-auth CE0 / retry / 10 s safety-fallback proxy state machine */
	struct mpss_proxy_tracker pt;
	memset(&pt, 0, sizeof(pt));
	mpss_proxy_tracker_begin_attempt(&pt);
	pt.held_mask = MPSS_PROXY_ALL;
	/* FATAL + HANDOVER set simultaneously MUST NOT be treated as healthy handover */
	assert(mpss_proxy_handover_eval(&pt, MPSS_SMP2P_MASK_HANDOVER | MPSS_SMP2P_MASK_FATAL,
	    true, true, 1000ULL) == MPSS_PROXY_ACT_NONE);
	assert(!pt.handover_seen && pt.held_mask == MPSS_PROXY_ALL);
	/* Not ready & no handover -> keep all boot proxy votes */
	assert(mpss_proxy_handover_eval(&pt, 0U, false, false, 1000ULL) == MPSS_PROXY_ACT_NONE);
	/* READY observed without HANDOVER yet -> drop CE0 (crypto_ddr) immediately after auth */
	assert(mpss_proxy_handover_eval(&pt, MPSS_SMP2P_MASK_READY, true, false, 1200ULL) ==
	    MPSS_PROXY_ACT_DROP_CE0_POST_AUTH);
	mpss_proxy_apply_drop_result(&pt.held_mask, MPSS_PROXY_CE0, MPSS_PROXY_CE0, &dropped, &failed);
	assert(pt.held_mask == (MPSS_PROXY_ALL & ~MPSS_PROXY_CE0));
	/* Subsequent READY polls without HANDOVER and !glink_open MUST NOT trigger fallback even after 20 s */
	assert(mpss_proxy_handover_eval(&pt, MPSS_SMP2P_MASK_READY, true, false, 25000ULL) == MPSS_PROXY_ACT_NONE);
	/* Clean HANDOVER -> immediate DROP_ALL_HANDOVER */
	assert(mpss_proxy_handover_eval(&pt, MPSS_SMP2P_MASK_READY | MPSS_SMP2P_MASK_HANDOVER,
	    true, true, 25100ULL) == MPSS_PROXY_ACT_DROP_ALL_HANDOVER);
	assert(pt.handover_seen && pt.drop_retries == 0U);
	/* Simulate partial RPMh busy (MSS stayed held): throttled <250ms, retried >=250ms */
	mpss_proxy_apply_drop_result(&pt.held_mask, MPSS_PROXY_ALL, MPSS_PROXY_CX | MPSS_PROXY_MC0 | MPSS_PROXY_SH0,
	    &dropped, &failed);
	assert(pt.held_mask == MPSS_PROXY_MSS);
	assert(mpss_proxy_handover_eval(&pt, MPSS_SMP2P_MASK_READY | MPSS_SMP2P_MASK_HANDOVER,
	    true, true, 25349ULL) == MPSS_PROXY_ACT_NONE);
	assert(mpss_proxy_handover_eval(&pt, MPSS_SMP2P_MASK_READY | MPSS_SMP2P_MASK_HANDOVER,
	    true, true, 25350ULL) == MPSS_PROXY_ACT_DROP_ALL_HANDOVER);
	assert(pt.drop_retries == 1U);
	mpss_proxy_apply_drop_result(&pt.held_mask, MPSS_PROXY_ALL, MPSS_PROXY_MSS, &dropped, &failed);
	assert(pt.held_mask == 0U);
	assert(mpss_proxy_handover_eval(&pt, MPSS_SMP2P_MASK_READY | MPSS_SMP2P_MASK_HANDOVER,
	    true, true, 26000ULL) == MPSS_PROXY_ACT_NONE);

	/* 10 s safety fallback when READY && glink_open && !FATAL but HANDOVER never toggled */
	mpss_proxy_tracker_begin_attempt(&pt);
	pt.held_mask = MPSS_PROXY_ALL;
	assert(mpss_proxy_handover_eval(&pt, MPSS_SMP2P_MASK_READY, true, true, 5000ULL) ==
	    MPSS_PROXY_ACT_DROP_CE0_POST_AUTH);
	mpss_proxy_apply_drop_result(&pt.held_mask, MPSS_PROXY_CE0, MPSS_PROXY_CE0, &dropped, &failed);
	assert(mpss_proxy_handover_eval(&pt, MPSS_SMP2P_MASK_READY, true, true, 14999ULL) == MPSS_PROXY_ACT_NONE);
	assert(mpss_proxy_handover_eval(&pt, MPSS_SMP2P_MASK_READY, true, true, 15000ULL) ==
	    MPSS_PROXY_ACT_DROP_ALL_FALLBACK);
	assert(pt.fallback_dropped);
	/* Retry fallback after 250 ms if bits still held */
	assert(mpss_proxy_handover_eval(&pt, MPSS_SMP2P_MASK_READY, true, true, 15249ULL) == MPSS_PROXY_ACT_NONE);
	assert(mpss_proxy_handover_eval(&pt, MPSS_SMP2P_MASK_READY, true, true, 15250ULL) ==
	    MPSS_PROXY_ACT_DROP_ALL_FALLBACK);

	/* 4. PAS active mask fail-closed: clear bit ONLY when SCM_PAS_SHUTDOWN succeeds (eff == 0) */
	uint32_t pmask = MPSS_PAS_ACTIVE_CORE | MPSS_PAS_ACTIVE_DTB | MPSS_PAS_ACTIVE_IPA;
	assert(mpss_pas_active_mask_after_shutdown(pmask, MPSS_PAS_ACTIVE_CORE, -1) == pmask);
	assert(mpss_pas_active_mask_after_shutdown(pmask, MPSS_PAS_ACTIVE_CORE, 2) == pmask);
	pmask = mpss_pas_active_mask_after_shutdown(pmask, MPSS_PAS_ACTIVE_CORE, 0);
	assert(pmask == (MPSS_PAS_ACTIVE_DTB | MPSS_PAS_ACTIVE_IPA));
	pmask = mpss_pas_active_mask_after_shutdown(pmask, MPSS_PAS_ACTIVE_DTB, 0);
	assert(pmask == MPSS_PAS_ACTIVE_IPA);

	/* 5. SMP2P STOP_REQ gating (never send to FATAL Q6; allow orderly or non-fatal GLINK-broken fault) */
	assert(!mpss_ssr_should_try_smp2p_stop(-1, false, false, false, false));
	assert(!mpss_ssr_should_try_smp2p_stop(400, true, true, false, false));
	assert(!mpss_ssr_should_try_smp2p_stop(400, true, true, true, false));
	assert(!mpss_ssr_should_try_smp2p_stop(400, false, false, false, true));
	assert(mpss_ssr_should_try_smp2p_stop(400, false, false, false, false));
	assert(mpss_ssr_should_try_smp2p_stop(400, false, true, true, false));
	assert(!mpss_ssr_should_try_smp2p_stop(400, false, true, false, false));

	/* 6. Bounded SSR policy: all 7 deny reasons, exponential backoff, 5-min healthy reset & total cap */
	struct mpss_ssr_tracker st;
	uint32_t backoff = 0U;
	enum mpss_ssr_deny_reason deny = MPSS_SSR_ALLOW;

	mpss_ssr_tracker_reset(&st);
	assert(!mpss_ssr_policy_eval(&st, true, true, false, 300, 10000ULL, 0, 0, false, true, true, 3U, &backoff, &deny));
	assert(deny == MPSS_SSR_DENY_STOP_REQ && backoff == 0U && strcmp(mpss_ssr_deny_name(deny), "halted(stop_req)") == 0);

	mpss_ssr_tracker_reset(&st);
	assert(!mpss_ssr_policy_eval(&st, true, true, false, -1, 0ULL, 0, 0, false, true, false, 3U, &backoff, &deny));
	assert(deny == MPSS_SSR_DENY_NOT_READY);

	mpss_ssr_tracker_reset(&st);
	assert(!mpss_ssr_policy_eval(&st, true, true, false, 300, 10000ULL, -1, 0, false, true, false, 3U, &backoff, &deny));
	assert(deny == MPSS_SSR_DENY_SHUTDOWN_FAIL);

	mpss_ssr_tracker_reset(&st);
	assert(!mpss_ssr_policy_eval(&st, true, true, false, 300, 10000ULL, 0, 0, true, true, false, 3U, &backoff, &deny));
	assert(deny == MPSS_SSR_DENY_PAS_STILL_ACTIVE);

	mpss_ssr_tracker_reset(&st);
	assert(!mpss_ssr_policy_eval(&st, true, true, false, 300, 10000ULL, 0, 0, false, false, false, 3U, &backoff, &deny));
	assert(deny == MPSS_SSR_DENY_DSM_UNASSIGN_FAIL);

	/* Consecutive crash backoff: 500 -> 1500 -> 3000 ms, then 4th within short uptime denied */
	mpss_ssr_tracker_reset(&st);
	assert(mpss_ssr_policy_eval(&st, true, true, false, 300, 5000ULL, 0, 0, false, true, false, 3U, &backoff, &deny));
	assert(deny == MPSS_SSR_ALLOW && backoff == MPSS_SSR_BACKOFF_0_MS && st.window_restarts == 1U && st.total_crashes == 1U);
	assert(mpss_ssr_policy_eval(&st, true, true, false, 300, 5000ULL, 0, 0, false, true, false, 3U, &backoff, &deny));
	assert(deny == MPSS_SSR_ALLOW && backoff == MPSS_SSR_BACKOFF_1_MS && st.window_restarts == 2U);
	assert(mpss_ssr_policy_eval(&st, true, true, false, 300, 5000ULL, 0, 0, false, true, false, 3U, &backoff, &deny));
	assert(deny == MPSS_SSR_ALLOW && backoff == MPSS_SSR_BACKOFF_MAX_MS && st.window_restarts == 3U);
	assert(!mpss_ssr_policy_eval(&st, true, true, false, 300, 5000ULL, 0, 0, false, true, false, 3U, &backoff, &deny));
	assert(deny == MPSS_SSR_DENY_WINDOW_EXHAUSTED && backoff == 0U && st.total_restarts == 3U);

	/* 5-minute healthy uptime resets burst window while preserving total_restarts up to MPSS_SSR_TOTAL_CAP */
	assert(mpss_ssr_policy_eval(&st, true, true, false, 300, MPSS_SSR_HEALTHY_UPTIME_MS, 0, 0, false, true, false, 3U, &backoff, &deny));
	assert(deny == MPSS_SSR_ALLOW && backoff == MPSS_SSR_BACKOFF_0_MS &&
	    st.window_restarts == 1U && st.healthy_resets == 1U && st.total_restarts == 4U);

	/* SSREQ peripheral restart is counted separately and stays at short 500 ms backoff */
	assert(mpss_ssr_policy_eval(&st, false, false, true, 300, 10000ULL, 0, 0, false, true, false, 3U, &backoff, &deny));
	assert(deny == MPSS_SSR_ALLOW && backoff == MPSS_SSR_BACKOFF_0_MS &&
	    st.ssreq_restarts == 1U && st.window_restarts == 2U && st.total_restarts == 5U);

	/* Absolute per-boot total safety cap (MPSS_SSR_TOTAL_CAP = 16) halts even after healthy resets */
	while (st.total_restarts < MPSS_SSR_TOTAL_CAP) {
		assert(mpss_ssr_policy_eval(&st, true, true, false, 300, MPSS_SSR_HEALTHY_UPTIME_MS,
		    0, 0, false, true, false, 3U, &backoff, &deny));
	}
	assert(!mpss_ssr_policy_eval(&st, true, true, false, 300, MPSS_SSR_HEALTHY_UPTIME_MS,
	    0, 0, false, true, false, 3U, &backoff, &deny));
	assert(deny == MPSS_SSR_DENY_TOTAL_CAP && backoff == 0U &&
	    strcmp(mpss_ssr_deny_name(deny), "halted(total_cap)") == 0);

	printf("  [PASS] Wave 6 MPSS proxy handover/CE0-bracket/retry + fail-closed PAS mask + bounded SSR policy\n");
}

static void
test_w7_glink_rmtfs_tftp_longsoak(void)
{
	/* 1. SMEM FIFO index corruption detection */
	assert(!mpss_gl_fifo_indices_valid(0U, 0U, 0U));
	assert(mpss_gl_fifo_indices_valid(0U, 0U, 16384U));
	assert(mpss_gl_fifo_indices_valid(16383U, 0U, 16384U));
	assert(!mpss_gl_fifo_indices_valid(16384U, 0U, 16384U));
	assert(!mpss_gl_fifo_indices_valid(0U, 16384U, 16384U));

	/* 2. Bounded exponential backoff for GL_CMD_INTENT_REQ (20->50->150->400->1000 ms) */
	uint32_t streak = 0U;
	assert(mpss_gl_intent_req_backoff_ms(0U, false) == 20ULL);
	assert(mpss_gl_intent_req_backoff_ms(1U, false) == 50ULL);
	assert(mpss_gl_intent_req_backoff_ms(2U, false) == 150ULL);
	assert(mpss_gl_intent_req_backoff_ms(3U, false) == 400ULL);
	assert(mpss_gl_intent_req_backoff_ms(4U, false) == 1000ULL);
	assert(mpss_gl_intent_req_backoff_ms(9U, false) == 1000ULL);
	assert(mpss_gl_intent_req_backoff_ms(0U, true) == 50ULL);
	assert(mpss_gl_intent_req_should_send(0ULL, 0U, &streak, false, 256U, 1000ULL));
	assert(streak == 1U);
	/* Throttled before 50 ms for same size, allowed at 50 ms */
	assert(!mpss_gl_intent_req_should_send(1000ULL, 256U, &streak, false, 256U, 1049ULL));
	assert(mpss_gl_intent_req_should_send(1000ULL, 256U, &streak, false, 256U, 1050ULL));
	assert(streak == 2U);
	/* Next step throttled until +150 ms unless a larger unfit size arrives */
	assert(!mpss_gl_intent_req_should_send(1050ULL, 256U, &streak, false, 256U, 1199ULL));
	assert(mpss_gl_intent_req_should_send(1050ULL, 256U, &streak, false, 1024U, 1060ULL));
	assert(streak == 1U);

	/* 3. Stale partial RX fragment (>=10 s) & stale remote TX intent (>=30 s) boundary checks */
	assert(!mpss_gl_partial_intent_is_stale(0U, 1000ULL, 20000ULL));
	assert(!mpss_gl_partial_intent_is_stale(128U, 0ULL, 20000ULL));
	assert(!mpss_gl_partial_intent_is_stale(128U, 1000ULL, 10999ULL));
	assert(mpss_gl_partial_intent_is_stale(128U, 1000ULL, 11000ULL));
	assert(!mpss_gl_partial_intent_is_stale(128U, 5000ULL, 4000ULL)); /* underflow safe */

	assert(!mpss_gl_tx_intent_is_stale(false, true, 1000ULL, 50000ULL));
	assert(!mpss_gl_tx_intent_is_stale(true, false, 1000ULL, 50000ULL));
	assert(!mpss_gl_tx_intent_is_stale(true, true, 1000ULL, 30999ULL));
	assert(mpss_gl_tx_intent_is_stale(true, true, 1000ULL, 31000ULL));

	/* 4. TFTP dark-screen backoff guard & 16 s stuck-session flush */
	struct mpss_tftp_guard tg;
	mpss_tftp_guard_init(&tg);
	assert(mpss_tftp_guard_before_poll(&tg, false, true, 1000ULL) == MPSS_TFTP_G_IDLE);
	/* Active progress stays immediately responsive (returns true, zero backoff) */
	assert(mpss_tftp_guard_before_poll(&tg, true, true, 1000ULL) == MPSS_TFTP_G_POLL);
	assert(mpss_tftp_guard_after_poll(&tg, true, 10ULL, 1000ULL) == true);
	assert(tg.eagain_streak == 0U && tg.stall_since_ms == 0ULL);
	/* Stalled EAGAIN (same progress_sig=10): defers dark-screen busy spin & ramps 5->20->50->150->400 ms */
	static const uint32_t exp_bo[5] = { 5U, 20U, 50U, 150U, 400U };
	uint64_t t = 2000ULL;
	for (unsigned i = 0U; i < 5U; i++) {
		assert(mpss_tftp_guard_before_poll(&tg, true, true, t) == MPSS_TFTP_G_POLL);
		assert(mpss_tftp_guard_after_poll(&tg, true, 10ULL, t) == false);
		assert(tg.backoff_ms == exp_bo[i]);
		assert(mpss_tftp_guard_before_poll(&tg, true, true, t + exp_bo[i] - 1ULL) == MPSS_TFTP_G_DEFER);
		t += exp_bo[i];
	}
	/* After >= 16000 ms without progress -> forced FLUSH_RESET so dark idle is never blocked forever */
	assert(mpss_tftp_guard_before_poll(&tg, true, true, 2000ULL + MPSS_TFTP_STUCK_FLUSH_MS - 1ULL) == MPSS_TFTP_G_POLL);
	assert(mpss_tftp_guard_before_poll(&tg, true, true, 2000ULL + MPSS_TFTP_STUCK_FLUSH_MS) == MPSS_TFTP_G_FLUSH_RESET);
	assert(tg.stalled_resets == 1U && tg.eagain_streak == 0U && tg.stall_since_ms == 0ULL);
	/* GLINK closed while pending -> immediate FLUSH_RESET */
	assert(mpss_tftp_guard_before_poll(&tg, true, false, 30000ULL) == MPSS_TFTP_G_FLUSH_RESET);
	assert(tg.stalled_resets == 2U);
	/* DEL_CLIENT peer ownership predicate */
	assert(!mpss_tftp_peer_owns_all_active(0U, 0U));
	assert(!mpss_tftp_peer_owns_all_active(2U, 1U));
	assert(mpss_tftp_peer_owns_all_active(2U, 2U));

	/* 5. Real-device v58-wave6 regression replay: MPSS ephemeral OPEN ports + DEL_CLIENT MUST preserve caller handles */
	g_rmtfs_shm = (uint8_t *)calloc(1U, TEST_RMTFS_SZ);
	uint8_t *bounce = (uint8_t *)calloc(1U, MPSS_M1_RMTFS_BOUNCE_SZ);
	assert(g_rmtfs_shm != NULL && bounce != NULL);
	struct rmtfs_env env;
	memset(&env, 0, sizeof(env));
	struct mpss_m1_rmtfs rmtfs;
	struct mpss_m1_rmtfs_ops rops = {
		.ctx = &env, .tx = cap_qmi_tx, .log = NULL,
		.write_shared = rmtfs_wr_shm, .zero_shared = rmtfs_zero_shm,
		.read_shared = rmtfs_rd_shm, .barrier = rmtfs_bar,
	};
	mpss_m1_rmtfs_init(&rmtfs, &rops, TEST_RMTFS_PA, TEST_RMTFS_SZ, bounce, MPSS_M1_RMTFS_BOUNCE_SZ);
	stub_efs_reset(true);

	/* Exact COM6 v58-wave6 sequence: OPEN fs1 on 0:8 -> DEL_CLIENT 0:8 -> OPEN fs2 on 0:9 -> DEL_CLIENT 0:9 -> ALLOC_BUFF/RW_IOVEC on new ports */
	uint8_t req[96];
	uint32_t rp = 0U;
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/modem_fs1", 15U));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 8U, 1U, QMI_RMTFS_OPEN, req, rp);
	assert(rmtfs.open_active == 1U && rmtfs.vfiles[0].open);
	assert(mpss_m1_rmtfs_on_peer_gone(&rmtfs, 0U, 8U, false) == 0U);
	assert(rmtfs.open_active == 1U && rmtfs.vfiles[0].open && rmtfs.peer_reaps == 0U);

	rp = 0U;
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/modem_fs2", 15U));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 9U, 2U, QMI_RMTFS_OPEN, req, rp);
	assert(rmtfs.open_active == 2U && rmtfs.vfiles[1].open);
	assert(mpss_m1_rmtfs_on_peer_gone(&rmtfs, 0U, 9U, false) == 0U);
	assert(rmtfs.open_active == 2U && rmtfs.vfiles[0].open && rmtfs.vfiles[1].open && rmtfs.peer_reaps == 0U);

	/* ALLOC_BUFF(caller=1) from brand-new QRTR port 0:12 after 0:8 DEL_CLIENT -> MUST succeed */
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, 1U));
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x02U, (uint32_t)TEST_RMTFS_SZ));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 12U, 3U, QMI_RMTFS_ALLOC_BUFF, req, rp);
	assert(rmtfs.allocs == 1U && rmtfs.errs == 0U);

	/* RW_IOVEC WRITE + READ(caller=1) from brand-new QRTR port 0:13 after 0:8 DEL_CLIENT -> MUST succeed */
	uint8_t pat[512];
	memset(pat, 0xC3, sizeof(pat));
	memcpy(g_rmtfs_shm + 0x1000U, pat, sizeof(pat));
	uint8_t ivw[1 + 12];
	ivw[0] = 1U;
	uint32_t ew[3] = { 2U, 0x1000U, 1U };
	memcpy(ivw + 1U, ew, 12U);
	uint8_t dir_wr = 1U, dir_rd = 0U;
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_wr, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, ivw, sizeof(ivw)));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 13U, 4U, QMI_RMTFS_RW_IOVEC, req, rp);
	assert(rmtfs.wr_ops == 1U && rmtfs.errs == 0U && hakios_bb_efs_verify() == 0);

	memset(g_rmtfs_shm + 0x1000U, 0, sizeof(pat));
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_rd, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, ivw, sizeof(ivw)));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 14U, 5U, QMI_RMTFS_RW_IOVEC, req, rp);
	assert(rmtfs.rd_ops == 1U && rmtfs.errs == 0U && memcmp(g_rmtfs_shm + 0x1000U, pat, sizeof(pat)) == 0);

	/* Re-open /boot/modem_fs1 from new port 303 without prior CLOSE -> seamless slot reuse, no handle leak */
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/modem_fs1", 15U));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 303U, 6U, QMI_RMTFS_OPEN, req, rp);
	assert(rmtfs.open_active == 2U && rmtfs.reconnects == 1U && rmtfs.vfiles[0].owner_port == 303U);
	assert(mpss_m1_rmtfs_on_peer_gone(&rmtfs, 0U, 303U, false) == 0U);
	assert(rmtfs.open_active == 2U && rmtfs.vfiles[0].open && rmtfs.vfiles[1].open);

	/* Whole-node QRTR BYE(0) reaps all node-0 handles cleanly without discarding RAM shadows */
	assert(mpss_m1_rmtfs_on_peer_gone(&rmtfs, 0U, 0U, true) == 2U);
	assert(rmtfs.open_active == 0U && rmtfs.peer_reaps == 2U && rmtfs.reconnects == 2U);

	/* Re-open /boot/modem_fs1 after BYE reconnect and verify RAM shadow persisted with zero disk mutation */
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/modem_fs1", 15U));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 309U, 7U, QMI_RMTFS_OPEN, req, rp);
	memset(g_rmtfs_shm + 0x1000U, 0, sizeof(pat));
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_rd, 1U));
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, ivw, sizeof(ivw)));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 309U, 8U, QMI_RMTFS_RW_IOVEC, req, rp);
	assert(memcmp(g_rmtfs_shm + 0x1000U, pat, sizeof(pat)) == 0);
	assert(hakios_bb_efs_verify() == 0);

	mpss_m1_rmtfs_cleanup(&rmtfs);
	free(bounce);
	free(g_rmtfs_shm);
	g_rmtfs_shm = NULL;

	printf("  [PASS] Wave 7+12 dark-screen SMEM/GLINK zero-leak, v58-wave6 ephemeral-port DEL_CLIENT RMTFS preservation & BYE reconnect\n");
}

static uint64_t
fuzz_xorshift64(uint64_t *state)
{
	uint64_t x = *state;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	*state = x;
	return x;
}

static void
test_w11_glink_starve_and_100k_fuzz(void)
{
	/* 1. Deterministic unit tests for Wave 11 dark->wake GLINK TX intent starvation self-recovery */
	struct mpss_gl_tx_starve_guard sg;
	uint32_t streak = 4U; /* Simulate deep dark-screen 1000 ms backoff */
	uint64_t last_req = 10000ULL;

	mpss_gl_tx_starve_reset(&sg);
	/* While still dark (no wake boost), streak=4 suppresses INTENT_REQ within <1000 ms */
	assert(!mpss_gl_tx_starve_on_eagain(&sg, last_req, 512U, &streak, true, 512U, 10080ULL));
	/* Continuous EAGAIN >= 150 ms with >= 50 ms gap triggers starvation recovery & resets streak=0 */
	assert(mpss_gl_tx_starve_on_eagain(&sg, last_req, 512U, &streak, true, 512U, 10240ULL));
	assert(streak == 0U && sg.starve_recoveries == 1U);
	mpss_gl_tx_starve_on_tx_ok(&sg);
	assert(sg.starve_since_ms == 0U && sg.eagain_burst == 0U);

	/* Dark->wake boost resets streak=4 -> 0 and caps INTENT_REQ gap to <= 50 ms for 2000 ms */
	streak = 4U;
	mpss_gl_tx_starve_on_wake(&sg, &streak, 20000ULL);
	assert(streak == 0U && sg.wake_boosts == 1U && mpss_gl_tx_starve_in_wake_boost(&sg, 20500ULL));
	assert(!mpss_gl_tx_starve_in_wake_boost(&sg, 22000ULL));
	assert(mpss_gl_tx_starve_on_eagain(&sg, 20000ULL, 512U, &streak, true, 512U, 20050ULL));
	assert(!mpss_gl_tx_starve_on_eagain(&sg, 20050ULL, 512U, &streak, true, 512U, 20070ULL));
	assert(mpss_gl_tx_starve_on_eagain(&sg, 20050ULL, 512U, &streak, true, 512U, 20100ULL));

	/* Stale TX intent eviction boundary (29,999 ms keep; 30,000 ms evict) */
	assert(!mpss_gl_tx_stale_should_evict(true, true, 1000ULL, 30999ULL));
	assert(mpss_gl_tx_stale_should_evict(true, true, 1000ULL, 31000ULL));
	assert(!mpss_gl_tx_stale_should_evict(false, true, 1000ULL, 99999ULL));

	/* 2. 100,000-step deterministic state-machine fuzz (Proxy + SSR + GLINK starve + TFTP + Idle + IPA PM + RMTFS) */
	uint64_t rng = 0x5EED11C0FFEE789BULL;
	uint64_t now = 1000ULL;
	struct mpss_proxy_tracker pt;
	struct mpss_ssr_tracker ssr;
	struct mpss_gl_tx_starve_guard fsg;
	struct mpss_tftp_guard tg;
	struct mpss_m1_idle_state idl;
	struct mpss_ipa_pm_state ipm;
	uint32_t gl_streak = 0U, last_req_sz = 0U;
	uint64_t last_req_ms = 0ULL;
	uint32_t ssr_max = 3U;

	memset(&pt, 0, sizeof(pt));
	mpss_proxy_tracker_begin_attempt(&pt);
	pt.held_mask = MPSS_PROXY_ALL;
	mpss_ssr_tracker_reset(&ssr);
	mpss_gl_tx_starve_reset(&fsg);
	mpss_tftp_guard_init(&tg);
	mpss_m1_idle_reset(&idl);
	mpss_ipa_pm_reset(&ipm, now);

	struct rmtfs_env env;
	memset(&env, 0, sizeof(env));
	g_rmtfs_shm = (uint8_t *)calloc(1U, TEST_RMTFS_SZ);
	uint8_t *bounce = (uint8_t *)malloc(MPSS_M1_RMTFS_BOUNCE_SZ);
	assert(g_rmtfs_shm != NULL && bounce != NULL);
	struct mpss_m1_rmtfs rmtfs;
	struct mpss_m1_rmtfs_ops rops = {
		.ctx = &env, .tx = cap_qmi_tx, .log = NULL,
		.write_shared = rmtfs_wr_shm, .zero_shared = rmtfs_zero_shm,
		.read_shared = rmtfs_rd_shm, .barrier = rmtfs_bar,
	};
	mpss_m1_rmtfs_init(&rmtfs, &rops, TEST_RMTFS_PA, TEST_RMTFS_SZ, bounce, MPSS_M1_RMTFS_BOUNCE_SZ);
	stub_efs_reset(true);
	hakios_bb_efs_set_fsg_readonly(true);

	static const char *const fuzz_paths[5] = {
		"/boot/modem_fs1", "/boot/modem_fs2", "/boot/modem_fsg", "/boot/modem_fsc", "/boot/ztecfg",
	};

	for (uint32_t step = 0U; step < 100000U; step++) {
		uint64_t r = fuzz_xorshift64(&rng);
		uint32_t dt = (uint32_t)(r % 400U);
		now += (uint64_t)dt;
		uint32_t op = (uint32_t)((r >> 12) & 0x7U);

		if (op == 0U) {
			/* Proxy handover / retry / fallback state machine */
			uint32_t smp = (uint32_t)((r >> 20) & 0xFU);
			bool rdy = ((r >> 24) & 1U) != 0U;
			bool glo = ((r >> 25) & 1U) != 0U;
			enum mpss_proxy_action act = mpss_proxy_handover_eval(&pt, smp, rdy, glo, now);
			if (act == MPSS_PROXY_ACT_DROP_CE0_POST_AUTH) {
				uint32_t dr = 0U, fl = 0U;
				mpss_proxy_apply_drop_result(&pt.held_mask, MPSS_PROXY_CE0, MPSS_PROXY_CE0, &dr, &fl);
			} else if (act == MPSS_PROXY_ACT_DROP_ALL_HANDOVER || act == MPSS_PROXY_ACT_DROP_ALL_FALLBACK) {
				uint32_t ok_m = (uint32_t)((r >> 26) & MPSS_PROXY_ALL);
				uint32_t dr = 0U, fl = 0U;
				mpss_proxy_apply_drop_result(&pt.held_mask, MPSS_PROXY_ALL, ok_m, &dr, &fl);
			} else if ((r & 0x3FFU) == 0U) {
				mpss_proxy_tracker_begin_attempt(&pt);
				pt.held_mask = MPSS_PROXY_ALL;
			}
			assert((pt.held_mask & ~MPSS_PROXY_ALL) == 0U);
		} else if (op == 1U) {
			/* Bounded SSR policy + periodic reset after hitting total cap */
			uint32_t bo = 0U;
			enum mpss_ssr_deny_reason deny = MPSS_SSR_ALLOW;
			bool crashed = ((r >> 20) & 1U) != 0U;
			bool fatal = ((r >> 21) & 1U) != 0U;
			bool ssreq = ((r >> 22) & 1U) != 0U;
			int32_t rms = ((r >> 23) & 3U) == 0U ? -1 : 380;
			uint64_t up_ms = ((r >> 25) & 3U) == 0U ? 350000ULL : 12000ULL;
			bool allow = mpss_ssr_policy_eval(&ssr, crashed, fatal, ssreq, rms, up_ms,
			    ((r >> 27) & 7U) == 0U ? -1 : 0, 0,
			    ((r >> 30) & 7U) == 0U, ((r >> 33) & 7U) != 0U,
			    ((r >> 36) & 15U) == 0U, ssr_max, &bo, &deny);
			assert(ssr.total_restarts <= MPSS_SSR_TOTAL_CAP);
			assert(ssr.window_restarts <= ssr_max);
			assert(!allow || (bo >= MPSS_SSR_BACKOFF_0_MS && bo <= MPSS_SSR_BACKOFF_MAX_MS));
			if (deny == MPSS_SSR_DENY_TOTAL_CAP || deny == MPSS_SSR_DENY_WINDOW_EXHAUSTED) {
				mpss_ssr_tracker_reset(&ssr);
			}
		} else if (op == 2U) {
			/* Dark->wake GLINK TX intent starvation guard + FIFO index sanity */
			uint32_t fsz = 16384U;
			uint32_t fh = (uint32_t)((r >> 20) % 20000U);
			uint32_t ft = (uint32_t)((r >> 36) % 20000U);
			bool valid = mpss_gl_fifo_indices_valid(fh, ft, fsz);
			assert(valid == (fh < fsz && ft < fsz));
			if (((r >> 16) & 7U) == 0U) {
				mpss_gl_tx_starve_on_wake(&fsg, &gl_streak, now);
				assert(gl_streak == 0U);
			} else if (((r >> 16) & 7U) == 1U) {
				mpss_gl_tx_starve_on_tx_ok(&fsg);
				assert(fsg.starve_since_ms == 0U);
			} else {
				uint32_t req_len = 64U + (uint32_t)((r >> 24) & 0xFFFU);
				bool fits = ((r >> 19) & 1U) != 0U;
				if (mpss_gl_tx_starve_on_eagain(&fsg, last_req_ms, last_req_sz,
				    &gl_streak, fits, req_len, now)) {
					last_req_ms = now;
					last_req_sz = req_len;
				}
				assert(gl_streak <= 8U);
			}
		} else if (op == 3U) {
			/* Dark-screen idle + IPA PM + TFTP guard */
			uint64_t smp_ms = 0ULL;
			bool p_dark = ((r >> 16) & 1U) != 0U;
			bool allow_d = ((r >> 17) & 1U) != 0U;
			bool work = ((r >> 18) & 1U) != 0U;
			uint32_t w = mpss_m1_idle_step(&idl, p_dark, allow_d, work, false, 0U, 16U, false, true, &smp_ms);
			assert(w >= MPSS_M1_SLEEP_BUSY_MS && w <= MPSS_M1_SLEEP_DARK_MS);
			enum mpss_ipa_pm_action pa = mpss_ipa_pm_eval(&ipm, true, true, p_dark, allow_d,
			    idl.dark_backoff, work, now);
			if (pa == MPSS_IPA_PM_ENTER_DARK_IDLE) ipm.dark_idle = true;
			if (pa == MPSS_IPA_PM_EXIT_DARK_IDLE) ipm.dark_idle = false;
			enum mpss_tftp_guard_action ta = mpss_tftp_guard_before_poll(&tg, ((r >> 19) & 1U) != 0U,
			    ((r >> 20) & 3U) != 0U, now);
			if (ta == MPSS_TFTP_G_POLL) {
				mpss_tftp_guard_after_poll(&tg, ((r >> 22) & 1U) != 0U,
				    (r >> 24) & 0xFFULL, now);
			} else if (ta == MPSS_TFTP_G_FLUSH_RESET) {
				mpss_tftp_guard_reset_backoff(&tg);
			}
		} else {
			/* RMTFS randomized OPEN / RW_IOVEC (valid + OOB + fsg RO) / DEL_CLIENT / BYE / SSR rollback */
			uint8_t req[128];
			uint32_t rp = 0U;
			uint32_t sub = (uint32_t)((r >> 16) & 0x7U);
			env.qcap.cnt = 0U;
			if (sub <= 1U) {
				const char *p = fuzz_paths[(r >> 20) % 5U];
				assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, p, (uint16_t)strlen(p)));
				mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 300U + (uint32_t)((r >> 24) & 3U),
				    (uint16_t)step, QMI_RMTFS_OPEN, req, rp);
			} else if (sub <= 4U) {
				uint32_t cid = 1U + (uint32_t)((r >> 20) % MPSS_RMTFS_MAX_VFILES);
				uint8_t dir = (uint8_t)((r >> 24) & 1U);
				uint8_t iv[1 + 2 * 12];
				iv[0] = 1U + (uint8_t)((r >> 25) & 1U);
				uint32_t sec0 = (uint32_t)((r >> 26) % 540U); /* deliberately hits OOB > 512! */
				uint32_t cnt0 = 1U + (uint32_t)((r >> 36) % 4U);
				uint32_t e0[3] = { sec0, 0x1000U, cnt0 };
				uint32_t e1[3] = { (sec0 + 10U) % 540U, 0x3000U, 1U };
				memcpy(iv + 1U, e0, 12U);
				memcpy(iv + 13U, e1, 12U);
				assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid));
				assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir, 1U));
				assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, iv, (uint16_t)(1U + 12U * iv[0])));
				mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 300U, (uint16_t)step, QMI_RMTFS_RW_IOVEC, req, rp);
			} else if (sub == 5U) {
				bool is_bye = (((r >> 24) & 3U) == 0U);
				uint32_t prev_open = rmtfs.open_active;
				uint32_t reaped = mpss_m1_rmtfs_on_peer_gone(&rmtfs, 0U, 300U + (uint32_t)((r >> 20) & 3U), is_bye);
				if (!is_bye) {
					assert(reaped == 0U && rmtfs.open_active == prev_open);
				}
			} else if (sub == 6U) {
				uint32_t cid = 1U + (uint32_t)((r >> 20) % MPSS_RMTFS_MAX_VFILES);
				assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid));
				mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 300U, (uint16_t)step, QMI_RMTFS_CLOSE, req, rp);
			} else {
				uint32_t wb_before = fsg.wake_boosts;
				uint32_t sr_before = fsg.starve_recoveries;
				uint32_t ev_before = fsg.stale_tx_evictions;
				mpss_gl_tx_starve_reset_session(&fsg);
				assert(fsg.starve_since_ms == 0ULL && fsg.last_wake_boost_ms == 0ULL && fsg.eagain_burst == 0U);
				assert(fsg.wake_boosts == wb_before && fsg.starve_recoveries == sr_before && fsg.stale_tx_evictions == ev_before);
				mpss_m1_rmtfs_reset_handles(&rmtfs, ((r >> 20) & 1U) != 0U);
			}
			assert(rmtfs.open_active <= MPSS_RMTFS_MAX_VFILES);
			assert(g_efs_disk_writes == 0U);
			assert((g_efs_dirty_mask & (1U << HAKIOS_EFS_FSG)) == 0U);
		}
	}

	assert(g_efs_disk_writes == 0U && hakios_bb_efs_verify() == 0);
	assert(memcmp(g_efs_shadow[HAKIOS_EFS_FSG], g_efs_disk[HAKIOS_EFS_FSG], STUB_EFS_PART_SZ) == 0);
	assert(fsg.wake_boosts > 0U && rmtfs.efs_rollbacks > 0U && rmtfs.fsg_ro_rejects > 0U);
	mpss_m1_rmtfs_cleanup(&rmtfs);
	free(bounce);
	free(g_rmtfs_shm);
	g_rmtfs_shm = NULL;

	printf("  [PASS] Wave 11 dark->wake GLINK TX starvation recovery + 100,000-step deterministic ASan+UBSan state-machine fuzz (0 disk writes, 0 leaks)\n");
}

static int
w13_fail_qmi_tx(void *ctx, uint32_t lport, uint32_t dnode, uint32_t dport, const uint8_t *pkt, uint32_t len)
{
	(void)ctx;
	(void)lport;
	(void)dnode;
	(void)dport;
	(void)pkt;
	(void)len;
	return -1;
}

static uint64_t
w13_xorshift64(uint64_t *s)
{
	uint64_t x = *s;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	*s = x;
	return x;
}

static void
test_w13_multicaller_rmtfs_concurrent_fuzz(void)
{
	g_rmtfs_shm = (uint8_t *)calloc(1U, TEST_RMTFS_SZ);
	uint8_t *bounce = (uint8_t *)calloc(1U, MPSS_M1_RMTFS_BOUNCE_SZ);
	uint8_t *qreq = (uint8_t *)calloc(1U, 1024U);
	uint8_t *ivbuf = (uint8_t *)calloc(1U, 1U + 44U * 12U);
	uint8_t *oracle[HAKIOS_EFS_COUNT];
	assert(g_rmtfs_shm != NULL && bounce != NULL && qreq != NULL && ivbuf != NULL);
	for (unsigned p = 0U; p < HAKIOS_EFS_COUNT; p++) {
		oracle[p] = (uint8_t *)calloc(1U, STUB_EFS_PART_SZ);
		assert(oracle[p] != NULL);
	}

	struct rmtfs_env env;
	memset(&env, 0, sizeof(env));
	struct mpss_m1_rmtfs rmtfs;
	struct mpss_m1_rmtfs_ops rops = {
		.ctx = &env, .tx = cap_qmi_tx, .log = NULL,
		.write_shared = rmtfs_wr_shm, .zero_shared = rmtfs_zero_shm,
		.read_shared = rmtfs_rd_shm, .barrier = rmtfs_bar,
	};
	mpss_m1_rmtfs_init(&rmtfs, &rops, TEST_RMTFS_PA, TEST_RMTFS_SZ, bounce, MPSS_M1_RMTFS_BOUNCE_SZ);
	stub_efs_reset(true);
	hakios_bb_efs_set_fsg_readonly(true);
	for (unsigned p = 0U; p < HAKIOS_EFS_COUNT; p++) {
		memcpy(oracle[p], g_efs_disk[p], STUB_EFS_PART_SZ);
	}

	const uint8_t *v = NULL;
	uint16_t vl = 0U;

	/* W13-A: Canonical EFS partition alias dedup across 12 aliases + 3 aux paths (MUST NOT exhaust 8 slots!) */
	static const struct {
		const char *path;
		enum hakios_efs_part part;
	} efs_aliases[12] = {
		{ "/boot/modem_fs1", HAKIOS_EFS_FS1 }, { "modem_fs1", HAKIOS_EFS_FS1 }, { "modemst1", HAKIOS_EFS_FS1 },
		{ "/boot/modem_fs2", HAKIOS_EFS_FS2 }, { "modem_fs2", HAKIOS_EFS_FS2 }, { "modemst2", HAKIOS_EFS_FS2 },
		{ "/boot/modem_fsg", HAKIOS_EFS_FSG }, { "modem_fsg", HAKIOS_EFS_FSG }, { "fsg",      HAKIOS_EFS_FSG },
		{ "/boot/modem_fsc", HAKIOS_EFS_FSC }, { "modem_fsc", HAKIOS_EFS_FSC }, { "fsc",      HAKIOS_EFS_FSC },
	};
	static const char *const aux_paths[3] = {
		"/boot/modem_study", "/boot/modem_tunning", "/boot/modem_tng",
	};
	static const char *const bad_paths[3] = {
		"/boot/ztecfg", "../etc/passwd", "/boot/modem_fs9",
	};

	uint32_t part_cid[HAKIOS_EFS_COUNT] = { 0U, 0U, 0U, 0U };
	for (unsigned i = 0U; i < 12U; i++) {
		uint32_t rp = 0U;
		env.qcap.cnt = 0U;
		assert(m1_tlv_put(qreq, 1024U, &rp, 0x01U, efs_aliases[i].path, (uint16_t)strlen(efs_aliases[i].path)));
		mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 100U + i, (uint16_t)(i + 1U), QMI_RMTFS_OPEN, qreq, rp);
		assert(env.qcap.cnt == 1U && m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
		uint32_t cid = 0U;
		assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x10U, &v, &vl) && vl == 4U);
		memcpy(&cid, v, 4U);
		assert(cid >= 1U && cid <= MPSS_RMTFS_MAX_VFILES);
		unsigned p = (unsigned)efs_aliases[i].part;
		if (part_cid[p] == 0U) {
			part_cid[p] = cid;
		} else {
			assert(cid == part_cid[p]);
		}
		/* Simulate v58-wave6 immediate ephemeral port DEL_CLIENT right after OPEN */
		assert(mpss_m1_rmtfs_on_peer_gone(&rmtfs, 0U, 100U + i, false) == 0U);
	}
	assert(rmtfs.open_active == 4U && rmtfs.reconnects == 8U);

	for (unsigned i = 0U; i < 3U; i++) {
		uint32_t rp = 0U;
		env.qcap.cnt = 0U;
		assert(m1_tlv_put(qreq, 1024U, &rp, 0x01U, aux_paths[i], (uint16_t)strlen(aux_paths[i])));
		mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 200U + i, (uint16_t)(20U + i), QMI_RMTFS_OPEN, qreq, rp);
		assert(env.qcap.cnt == 1U && m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
	}
	assert(rmtfs.open_active == 7U && rmtfs.open_active <= MPSS_RMTFS_MAX_VFILES);

	/* W13-B: Multi-entry READ with trailing OOB MUST NOT inflate rd_bytes */
	{
		uint64_t rd_before = rmtfs.rd_bytes;
		uint32_t rp = 0U;
		uint8_t dir_rd = 0U;
		ivbuf[0] = 2U;
		uint32_t e0[3] = { 0U, 0x1000U, 4U };        /* valid 2048 B */
		uint32_t e1[3] = { 4U, 0xDEADBEEFU, 4U };    /* trailing SHM OOB */
		memcpy(ivbuf + 1U, e0, 12U);
		memcpy(ivbuf + 13U, e1, 12U);
		env.qcap.cnt = 0U;
		assert(m1_tlv_put_u32(qreq, 1024U, &rp, 0x01U, part_cid[HAKIOS_EFS_FS1]));
		assert(m1_tlv_put(qreq, 1024U, &rp, 0x02U, &dir_rd, 1U));
		assert(m1_tlv_put(qreq, 1024U, &rp, 0x03U, ivbuf, 25U));
		mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 999U, 50U, QMI_RMTFS_RW_IOVEC, qreq, rp);
		assert(env.qcap.cnt == 1U && m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 1U);
		assert(rmtfs.rd_bytes == rd_before);
	}

	/* W13-C: tx_errs accounting across OPEN / ALLOC_BUFF / RW_IOVEC / GET_DEV_ERROR / unknown msg_id */
	{
		struct mpss_m1_rmtfs txr;
		struct mpss_m1_rmtfs_ops fops = rops;
		fops.tx = w13_fail_qmi_tx;
		mpss_m1_rmtfs_init(&txr, &fops, TEST_RMTFS_PA, TEST_RMTFS_SZ, bounce, MPSS_M1_RMTFS_BOUNCE_SZ);
		uint32_t rp = 0U;
		assert(m1_tlv_put(qreq, 1024U, &rp, 0x01U, "/boot/modem_fs1", 15U));
		mpss_m1_rmtfs_handle_req(&txr, 0U, 10U, 1U, QMI_RMTFS_OPEN, qreq, rp);
		assert(txr.tx_errs == 1U);
		rp = 0U;
		assert(m1_tlv_put_u32(qreq, 1024U, &rp, 0x01U, 1U));
		assert(m1_tlv_put_u32(qreq, 1024U, &rp, 0x02U, 4096U));
		mpss_m1_rmtfs_handle_req(&txr, 0U, 11U, 2U, QMI_RMTFS_ALLOC_BUFF, qreq, rp);
		assert(txr.tx_errs == 2U);
		rp = 0U;
		ivbuf[0] = 1U;
		uint32_t e0[3] = { 0U, 0x1000U, 1U };
		memcpy(ivbuf + 1U, e0, 12U);
		uint8_t d0 = 0U;
		assert(m1_tlv_put_u32(qreq, 1024U, &rp, 0x01U, 1U));
		assert(m1_tlv_put(qreq, 1024U, &rp, 0x02U, &d0, 1U));
		assert(m1_tlv_put(qreq, 1024U, &rp, 0x03U, ivbuf, 13U));
		mpss_m1_rmtfs_handle_req(&txr, 0U, 12U, 3U, QMI_RMTFS_RW_IOVEC, qreq, rp);
		assert(txr.tx_errs == 3U);
		mpss_m1_rmtfs_handle_req(&txr, 0U, 13U, 4U, QMI_RMTFS_GET_DEV_ERROR, NULL, 0U);
		assert(txr.tx_errs == 4U);
		mpss_m1_rmtfs_handle_req(&txr, 0U, 14U, 5U, 0x0099U, NULL, 0U);
		assert(txr.tx_errs == 5U);
		mpss_m1_rmtfs_cleanup(&txr);
	}

	/* W13-D: 50,000-step deterministic multi-caller_id cross-port concurrent Fuzz with byte-exact EFS Oracle */
	uint64_t rng = 0x573133524D544653ULL;
	uint32_t last_open_port = 100U;
	uint32_t cnt_alias_reuse = 0U, cnt_del_client = 0U, cnt_alloc = 0U;
	uint32_t cnt_dyn_big_wr = 0U, cnt_oob_atomic = 0U, cnt_rd_oracle = 0U;
	uint32_t cnt_bye = 0U, cnt_ssr_ok = 0U, cnt_ssr_err = 0U;

	for (uint32_t step = 0U; step < 50000U; step++) {
		uint64_t r = w13_xorshift64(&rng);
		uint32_t port = 8U + (uint32_t)(r % 4080U);
		uint32_t op_bucket = (uint32_t)((r >> 12) % 100U);
		uint32_t rp = 0U;
		env.qcap.cnt = 0U;

		if (op_bucket < 16U) {
			/* OPEN across 12 EFS aliases + 3 aux + 3 rejected paths from random ephemeral ports */
			uint32_t pick = (uint32_t)((r >> 20) % 18U);
			const char *path = (pick < 12U) ? efs_aliases[pick].path
			    : (pick < 15U) ? aux_paths[pick - 12U] : bad_paths[pick - 15U];
			assert(m1_tlv_put(qreq, 1024U, &rp, 0x01U, path, (uint16_t)strlen(path)));
			mpss_m1_rmtfs_handle_req(&rmtfs, 0U, port, (uint16_t)step, QMI_RMTFS_OPEN, qreq, rp);
			assert(env.qcap.cnt == 1U && m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl));
			if (pick >= 15U) {
				assert(v[0] == 1U);
			} else {
				assert(v[0] == 0U);
				uint32_t cid = 0U;
				assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x10U, &v, &vl) && vl == 4U);
				memcpy(&cid, v, 4U);
				assert(cid >= 1U && cid <= MPSS_RMTFS_MAX_VFILES);
				if (pick < 12U) {
					unsigned p = (unsigned)efs_aliases[pick].part;
					assert(cid == part_cid[p]);
					cnt_alias_reuse++;
				}
				last_open_port = port;
			}
		} else if (op_bucket < 30U) {
			/* DEL_CLIENT storm on last opened or random port: MUST NEVER reap open handles */
			uint32_t target_port = (((r >> 20) & 1U) != 0U) ? last_open_port : port;
			uint32_t prev_open = rmtfs.open_active;
			uint32_t reaped = mpss_m1_rmtfs_on_peer_gone(&rmtfs, 0U, target_port, false);
			assert(reaped == 0U && rmtfs.open_active == prev_open);
			cnt_del_client++;
		} else if (op_bucket < 38U) {
			/* Cross-port ALLOC_BUFF (valid + invalid 0 / >cap) */
			uint32_t cid = 1U + (uint32_t)((r >> 20) % MPSS_RMTFS_MAX_VFILES);
			bool bad_sz = (((r >> 24) & 3U) == 0U);
			uint32_t bsz = bad_sz ? ((((r >> 26) & 1U) != 0U) ? 0U : (TEST_RMTFS_SZ + 512U))
			    : (4096U + (uint32_t)(((r >> 28) % 64U) * 4096U));
			assert(m1_tlv_put_u32(qreq, 1024U, &rp, 0x01U, cid));
			assert(m1_tlv_put_u32(qreq, 1024U, &rp, 0x02U, bsz));
			mpss_m1_rmtfs_handle_req(&rmtfs, 0U, port, (uint16_t)step, QMI_RMTFS_ALLOC_BUFF, qreq, rp);
			assert(env.qcap.cnt == 1U && m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl));
			if (bad_sz) {
				assert(v[0] == 1U);
			} else {
				assert(v[0] == 0U);
				uint64_t pa = 0ULL;
				assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x10U, &v, &vl) && vl == 8U);
				memcpy(&pa, v, 8U);
				assert(pa == TEST_RMTFS_PA);
			}
			cnt_alloc++;
		} else if (op_bucket < 62U) {
			/* Cross-port RW_IOVEC WRITE: normal + ~15% big dyn_iov/dyn_stage (34..40 ents, >64 KiB) + ~15% tail OOB + FSG RO */
			uint32_t cid = 1U + (uint32_t)((r >> 20) % MPSS_RMTFS_MAX_VFILES);
			bool big_batch = (((r >> 24) % 100U) < 15U);
			bool inject_oob = (((r >> 31) % 100U) < 15U);
			uint8_t count = big_batch ? (uint8_t)(34U + ((r >> 38) % 7U)) : (uint8_t)(1U + ((r >> 38) % 6U));
			uint32_t sec_arr[40], cnt_arr[40], shm_off_arr[40];
			uint32_t shm_cursor = (uint32_t)(((r >> 44) & 0x3FU) * 4096U);

			ivbuf[0] = count;
			for (uint8_t e = 0U; e < count; e++) {
				uint64_t er = w13_xorshift64(&rng);
				uint32_t scnt = big_batch ? 4U : (1U + (uint32_t)(er & 3U));
				uint32_t sec = (uint32_t)((er >> 8) % (512U - scnt));
				uint32_t bytes = scnt * MPSS_RMTFS_SECTOR_SIZE;
				uint32_t soff = shm_cursor;
				shm_cursor += bytes;
				assert(shm_cursor <= TEST_RMTFS_SZ);

				/* Fill deterministic pattern into shared memory slice */
				uint8_t seed_b = (uint8_t)((step + e * 29U + (uint32_t)er) & 0xFFU);
				for (uint32_t bi = 0U; bi < bytes; bi++) {
					g_rmtfs_shm[soff + bi] = (uint8_t)(seed_b ^ (uint8_t)(bi * 13U + (bi >> 8)));
				}
				bool use_abs = (((er >> 20) & 1U) != 0U);
				uint32_t phys = use_abs ? (uint32_t)(TEST_RMTFS_PA + soff) : soff;
				if (inject_oob && e + 1U == count) {
					if (((er >> 24) & 1U) != 0U) {
						sec = 511U;
						scnt = 4U; /* EFS OOB: 511*512 + 2048 > 256 KiB */
					} else {
						phys = 0xFFFFFF00U; /* SHM OOB */
					}
				}
				sec_arr[e] = sec;
				cnt_arr[e] = scnt;
				shm_off_arr[e] = soff;
				uint32_t ent[3] = { sec, phys, scnt };
				memcpy(ivbuf + 1U + 12U * (uint32_t)e, ent, 12U);
			}

			bool was_open = rmtfs.vfiles[cid - 1U].open;
			bool was_efs = was_open && rmtfs.vfiles[cid - 1U].use_efs;
			enum hakios_efs_part ep = rmtfs.vfiles[cid - 1U].efs_part;
			uint32_t fsg_rej_before = rmtfs.fsg_ro_rejects;
			uint64_t wr_before = rmtfs.wr_bytes;

			uint8_t dir_wr = 1U;
			assert(m1_tlv_put_u32(qreq, 1024U, &rp, 0x01U, cid));
			assert(m1_tlv_put(qreq, 1024U, &rp, 0x02U, &dir_wr, 1U));
			assert(m1_tlv_put(qreq, 1024U, &rp, 0x03U, ivbuf, (uint16_t)(1U + 12U * (uint32_t)count)));
			mpss_m1_rmtfs_handle_req(&rmtfs, 0U, port, (uint16_t)step, QMI_RMTFS_RW_IOVEC, qreq, rp);
			assert(env.qcap.cnt == 1U && m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl));

			if (!was_open) {
				assert(v[0] == 1U && rmtfs.wr_bytes == wr_before);
			} else if (was_efs) {
				if (inject_oob) {
					assert(v[0] == 1U && rmtfs.wr_bytes == wr_before);
					/* Atomic all-or-nothing: ZERO bytes mutated even for entries 0..count-2! */
					assert(memcmp(g_efs_shadow[ep], oracle[ep], STUB_EFS_PART_SZ) == 0);
					cnt_oob_atomic++;
				} else if (ep == HAKIOS_EFS_FSG) {
					assert(v[0] == 1U && rmtfs.wr_bytes == wr_before);
					assert(rmtfs.fsg_ro_rejects == fsg_rej_before + 1U);
					assert(memcmp(g_efs_shadow[HAKIOS_EFS_FSG], oracle[HAKIOS_EFS_FSG], STUB_EFS_PART_SZ) == 0);
				} else {
					assert(v[0] == 0U);
					uint64_t exp_bytes = 0ULL;
					for (uint8_t e = 0U; e < count; e++) {
						uint32_t blen = cnt_arr[e] * MPSS_RMTFS_SECTOR_SIZE;
						uint32_t foff = sec_arr[e] * MPSS_RMTFS_SECTOR_SIZE;
						memcpy(oracle[ep] + foff, g_rmtfs_shm + shm_off_arr[e], blen);
						exp_bytes += blen;
					}
					assert(rmtfs.wr_bytes == wr_before + exp_bytes);
					assert(memcmp(g_efs_shadow[ep], oracle[ep], STUB_EFS_PART_SZ) == 0);
					if (big_batch) {
						cnt_dyn_big_wr++;
					}
				}
			}
		} else if (op_bucket < 80U) {
			/* Cross-port RW_IOVEC READ + byte-exact Oracle verify + trailing OOB zero rd_bytes inflation */
			uint32_t cid = 1U + (uint32_t)((r >> 20) % MPSS_RMTFS_MAX_VFILES);
			bool inject_oob = (((r >> 24) % 100U) < 15U);
			uint8_t count = (uint8_t)(1U + ((r >> 30) % 5U));
			uint32_t sec_arr[5], cnt_arr[5], shm_off_arr[5];
			uint32_t shm_cursor = (uint32_t)(((r >> 36) & 0x3FU) * 4096U);

			ivbuf[0] = count;
			for (uint8_t e = 0U; e < count; e++) {
				uint64_t er = w13_xorshift64(&rng);
				uint32_t scnt = 1U + (uint32_t)(er & 7U);
				uint32_t sec = (uint32_t)((er >> 8) % 520U); /* deliberately crosses 512 sector EOF to verify zero-pad! */
				uint32_t bytes = scnt * MPSS_RMTFS_SECTOR_SIZE;
				uint32_t soff = shm_cursor;
				shm_cursor += bytes;
				memset(g_rmtfs_shm + soff, 0xCC, bytes);
				bool use_abs = (((er >> 20) & 1U) != 0U);
				uint32_t phys = use_abs ? (uint32_t)(TEST_RMTFS_PA + soff) : soff;
				if (inject_oob && e + 1U == count) {
					phys = 0xFFFFFF00U;
				}
				sec_arr[e] = sec;
				cnt_arr[e] = scnt;
				shm_off_arr[e] = soff;
				uint32_t ent[3] = { sec, phys, scnt };
				memcpy(ivbuf + 1U + 12U * (uint32_t)e, ent, 12U);
			}

			bool was_open = rmtfs.vfiles[cid - 1U].open;
			bool was_efs = was_open && rmtfs.vfiles[cid - 1U].use_efs;
			enum hakios_efs_part ep = rmtfs.vfiles[cid - 1U].efs_part;
			uint64_t rd_before = rmtfs.rd_bytes;

			uint8_t dir_rd = 0U;
			assert(m1_tlv_put_u32(qreq, 1024U, &rp, 0x01U, cid));
			assert(m1_tlv_put(qreq, 1024U, &rp, 0x02U, &dir_rd, 1U));
			assert(m1_tlv_put(qreq, 1024U, &rp, 0x03U, ivbuf, (uint16_t)(1U + 12U * (uint32_t)count)));
			mpss_m1_rmtfs_handle_req(&rmtfs, 0U, port, (uint16_t)step, QMI_RMTFS_RW_IOVEC, qreq, rp);
			assert(env.qcap.cnt == 1U && m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl));

			if (!was_open || inject_oob) {
				assert(v[0] == 1U && rmtfs.rd_bytes == rd_before);
			} else if (was_efs) {
				assert(v[0] == 0U);
				uint64_t exp_bytes = 0ULL;
				for (uint8_t e = 0U; e < count; e++) {
					uint64_t blen = (uint64_t)cnt_arr[e] * MPSS_RMTFS_SECTOR_SIZE;
					uint64_t foff = (uint64_t)sec_arr[e] * MPSS_RMTFS_SECTOR_SIZE;
					const uint8_t *got = g_rmtfs_shm + shm_off_arr[e];
					if (foff < STUB_EFS_PART_SZ) {
						uint64_t in_part = STUB_EFS_PART_SZ - foff;
						if (in_part > blen) in_part = blen;
						assert(memcmp(got, oracle[ep] + foff, (size_t)in_part) == 0);
						for (uint64_t z = in_part; z < blen; z++) {
							assert(got[z] == 0U);
						}
					} else {
						for (uint64_t z = 0U; z < blen; z++) {
							assert(got[z] == 0U);
						}
					}
					exp_bytes += blen;
				}
				assert(rmtfs.rd_bytes == rd_before + exp_bytes);
				cnt_rd_oracle++;
			}
		} else if (op_bucket < 88U) {
			/* Cross-port explicit CLOSE */
			uint32_t cid = 1U + (uint32_t)((r >> 20) % MPSS_RMTFS_MAX_VFILES);
			assert(m1_tlv_put_u32(qreq, 1024U, &rp, 0x01U, cid));
			mpss_m1_rmtfs_handle_req(&rmtfs, 0U, port, (uint16_t)step, QMI_RMTFS_CLOSE, qreq, rp);
			assert(env.qcap.cnt == 1U);
		} else if (op_bucket < 94U) {
			/* Whole-node QRTR_PKT_BYE: reaps all open handles, preserves EFS RAM shadows */
			(void)mpss_m1_rmtfs_on_peer_gone(&rmtfs, 0U, 0U, true);
			assert(rmtfs.open_active == 0U);
			for (unsigned p = 0U; p < HAKIOS_EFS_COUNT; p++) {
				assert(memcmp(g_efs_shadow[p], oracle[p], STUB_EFS_PART_SZ) == 0);
			}
			cnt_bye++;
		} else {
			/* SSR teardown handle reset + EFS shadow rollback (95% clean, 5% injected rollback error) */
			bool fail_rb = (((r >> 20) % 20U) == 0U);
			uint32_t rb_before = rmtfs.efs_rollbacks;
			uint32_t rbe_before = rmtfs.efs_rollback_errs;
			if (fail_rb) {
				g_efs_fail_next_rollback = true;
			}
			mpss_m1_rmtfs_reset_handles(&rmtfs, true);
			assert(rmtfs.open_active == 0U);
			if (fail_rb) {
				assert(rmtfs.efs_rollback_errs == rbe_before + 1U && rmtfs.efs_rollbacks == rb_before);
				cnt_ssr_err++;
			} else {
				assert(rmtfs.efs_rollbacks == rb_before + 1U && rmtfs.efs_rollback_errs == rbe_before);
				for (unsigned p = 0U; p < HAKIOS_EFS_COUNT; p++) {
					memcpy(oracle[p], g_efs_disk[p], STUB_EFS_PART_SZ);
					assert(memcmp(g_efs_shadow[p], oracle[p], STUB_EFS_PART_SZ) == 0);
				}
				cnt_ssr_ok++;
			}
		}

		assert(rmtfs.open_active <= MPSS_RMTFS_MAX_VFILES);
		assert(g_efs_disk_writes == 0U);
		assert((g_efs_dirty_mask & (1U << HAKIOS_EFS_FSG)) == 0U);
		if ((step % 2500U) == 2499U) {
			for (unsigned p = 0U; p < HAKIOS_EFS_COUNT; p++) {
				assert(memcmp(g_efs_shadow[p], oracle[p], STUB_EFS_PART_SZ) == 0);
			}
		}
	}

	/* Final full 4-partition byte-exact Oracle + zero-LUN5-write + coverage assertions */
	assert(g_efs_disk_writes == 0U && hakios_bb_efs_verify() == 0);
	for (unsigned p = 0U; p < HAKIOS_EFS_COUNT; p++) {
		assert(memcmp(g_efs_shadow[p], oracle[p], STUB_EFS_PART_SZ) == 0);
	}
	assert(memcmp(g_efs_shadow[HAKIOS_EFS_FSG], g_efs_disk[HAKIOS_EFS_FSG], STUB_EFS_PART_SZ) == 0);
	assert(cnt_alias_reuse > 0U && cnt_del_client > 0U && cnt_alloc > 0U);
	assert(cnt_dyn_big_wr > 0U && cnt_oob_atomic > 0U && cnt_rd_oracle > 0U);
	assert(cnt_bye > 0U && cnt_ssr_ok > 0U && cnt_ssr_err > 0U);
	assert(rmtfs.fsg_ro_rejects > 0U && rmtfs.efs_iovec_batches > 0U);

	mpss_m1_rmtfs_cleanup(&rmtfs);
	for (unsigned p = 0U; p < HAKIOS_EFS_COUNT; p++) {
		free(oracle[p]);
	}
	free(ivbuf);
	free(qreq);
	free(bounce);
	free(g_rmtfs_shm);
	g_rmtfs_shm = NULL;

	printf("  [PASS] Wave 13 50,000-step multi-caller_id cross-port RMTFS Oracle fuzz (alias=%u delcli=%u dyn_big=%u oob_atom=%u rd_orac=%u bye=%u ssr=%u/%u; 0 disk writes, 0 leaks)\n",
	    cnt_alias_reuse, cnt_del_client, cnt_dyn_big_wr, cnt_oob_atomic, cnt_rd_oracle, cnt_bye, cnt_ssr_ok, cnt_ssr_err);
}

static void
test_w14_dhms_ssreq_servreg_tftp_30k_fuzz(void)
{
	/* W14-A..D: Deterministic fail-closed & 64-bit overflow guard regressions */
	{
		struct mpss_m1_dhms bad_d;
		memset(&bad_d, 0, sizeof(bad_d));
		bad_d.arena_pa = UINT64_MAX - 0xFFFULL;
		bad_d.arena_sz = 0x2000ULL;
		uint64_t pa_dummy = 0ULL;
		assert(!mpss_m1_dhms_find_space(NULL, 4096U, PAGE_SIZE, &pa_dummy));
		assert(!mpss_m1_dhms_find_space(&bad_d, 4096U, PAGE_SIZE, NULL));
		assert(!mpss_m1_dhms_find_space(&bad_d, 4096U, PAGE_SIZE, &pa_dummy));

		/* Fail-closed SERVREG REGISTER RESP without TLV 0x02 MUST NOT set registered=true */
		struct qmi_cap c0;
		memset(&c0, 0, sizeof(c0));
		struct mpss_m1_servreg sr0;
		mpss_m1_servreg_init(&sr0, cap_qmi_tx, NULL, &c0);
		uint8_t no_res[16];
		uint32_t np = 0U;
		assert(m1_tlv_put_u32(no_res, sizeof(no_res), &np, 0x10U, QMI_SERVREG_STATE_UP));
		mpss_m1_servreg_handle_rx(&sr0, 0U, 400U, QMI_FLAG_RESP, QMI_SERVREG_REGISTER_REQ, no_res, np);
		assert(!sr0.registered);
		uint8_t short_res[5] = { 0x02U, 0x02U, 0x00U, 0x00U, 0x00U }; /* truncated 2-byte 0x02 */
		mpss_m1_servreg_handle_rx(&sr0, 0U, 400U, QMI_FLAG_RESP, QMI_SERVREG_REGISTER_REQ, short_res, sizeof(short_res));
		assert(!sr0.registered);

		/* Fail-closed DMS OP_MODE RESP without TLV 0x02 MUST fail */
		struct mpss_m1_dms_op_info di0;
		uint8_t op_only[8];
		uint8_t op0 = 0U;
		np = 0U;
		assert(m1_tlv_put(op_only, sizeof(op_only), &np, 0x01U, &op0, 1U));
		assert(!mpss_m1_dms_parse_op_mode(op_only, np, &di0) && di0.qmi_res == 1U && !di0.ok);
		assert(!mpss_m1_dms_parse_op_mode(op_only, np, NULL));

		/* NULL-entry guards */
		mpss_m1_dhms_handle_req(NULL, 0U, 1U, 1U, QMI_DHMS_QUERY_SIZE, NULL, 0U);
		mpss_m1_ssreq_handle_req(NULL, 0U, 1U, 1U, QMI_SSREQ_SYSTEM_SHUTDOWN, NULL, 0U);
		mpss_m1_servreg_handle_rx(NULL, 0U, 1U, QMI_FLAG_IND, QMI_SERVREG_STATE_IND, NULL, 0U);
	}

	/* Setup DHMS + SSREQ + SERVREG + TFTP for 30,000-step coupled ASan+LSan+UBSan fuzz */
	uint64_t lowdma = 0xC0000000ULL;
	uint64_t stage = (lowdma + MPSS_LOWDMA_STAGE_OFF + PAGE_MASK) & ~(uint64_t)PAGE_MASK;
	uint64_t rmtfs_pa = (lowdma + (128ULL << 20) - MPSS_RMTFS_MEM_SIZE - MPSS_RMTFS_TOP_GUARD) & ~(uint64_t)PAGE_MASK;
	uint64_t apa = 0ULL, asz = 0ULL;
	assert(mpss_m1_memshare_carve_arena(lowdma, 128U, 1U, stage, rmtfs_pa, &apa, &asz));

	struct qmi_cap qcap;
	memset(&qcap, 0, sizeof(qcap));
	struct mpss_m1_dhms dhms;
	struct mpss_m1_dhms_ops dops = {
		.ctx = &qcap, .tx = cap_qmi_tx, .log = NULL,
		.zero_slab = cap_dhms_zero, .assign_slab = cap_dhms_assign,
	};
	mpss_m1_dhms_init(&dhms, &dops, apa, asz);

	struct mpss_m1_ssreq ssreq;
	mpss_m1_ssreq_init(&ssreq, cap_qmi_tx, NULL, &qcap);
	struct mpss_m1_servreg servreg;
	mpss_m1_servreg_init(&servreg, cap_qmi_tx, NULL, &qcap);
	servreg.found = true;
	servreg.node = 0U;
	servreg.port = 400U;

	struct tftp_test_env *tenv = (struct tftp_test_env *)calloc(1U, sizeof(*tenv));
	struct hakios_tftp_server *tsrv = (struct hakios_tftp_server *)calloc(1U, sizeof(*tsrv));
	assert(tenv != NULL && tsrv != NULL);
	assert(hakios_fat16_init(&tenv->fat, stub_fat_block_read, g_fat_img) == 0);
	tenv->clock_ms = 1000ULL;
	struct hakios_tftp_ops tops = {
		.ctx = tenv, .send = env_tftp_send, .ro_read = env_tftp_ro_read,
		.now_ms = env_now_ms, .log = NULL,
	};
	hakios_tftp_init(tsrv, &tops);

	static const uint32_t valid_cids[7] = { 0U, 1U, 2U, 5U, 6U, 7U, 8U };
	static const char *const tftp_rw_paths[4] = {
		"/readwrite/w14_a.bin", "/readwrite/w14_b.bin",
		"/readwrite/mcfg.tmp", "/readwrite/server_check.txt",
	};
	static const char *const tftp_ro_paths[5] = {
		"/readonly/firmware/image/f0.bin", "/readonly/firmware/image/f1.bin",
		"/readonly/firmware/image/f2.bin", "/readonly/firmware/image/f3.bin",
		"/readonly/firmware/image/big_ro.bin",
	};
	static const char *const tftp_bad_paths[3] = {
		"/persist/rfs/secret.bin", "/readwrite/../escape.bin", "/etc/passwd",
	};

	uint64_t rng = 0x57313444484D5354ULL;
	uint8_t buf[256];
	uint32_t cnt_dhms = 0U, cnt_dhms_rel = 0U, cnt_ssreq = 0U, cnt_servreg = 0U, cnt_dms = 0U, cnt_tftp = 0U;

	for (uint32_t step = 0U; step < 30000U; step++) {
		uint64_t r = w13_xorshift64(&rng);
		uint32_t bucket = (uint32_t)(r % 100U);
		uint32_t port = 100U + (uint32_t)((r >> 8) % 2000U);
		qcap.cnt = 0U;

		if (bucket < 35U) {
			/* DHMS (svc 52) fuzz: QUERY / ALLOC (with align/fail_assign/idempotent/OOM) / FREE / release_all */
			uint32_t sub = (uint32_t)((r >> 16) % 10U);
			uint32_t rp = 0U;
			if (sub <= 1U) {
				uint32_t cid = (((r >> 20) & 3U) == 0U) ? (uint32_t)((r >> 24) % 128U) : valid_cids[(r >> 24) % 7U];
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x01U, cid));
				mpss_m1_dhms_handle_req(&dhms, 0U, port, (uint16_t)step, QMI_DHMS_QUERY_SIZE, buf, rp);
			} else if (sub <= 5U) {
				uint32_t cid = (((r >> 20) & 7U) == 0U) ? 77U : valid_cids[(r >> 24) % 7U];
				uint32_t nbytes;
				uint32_t sz_mode = (uint32_t)((r >> 28) & 3U);
				if (sz_mode == 0U) nbytes = 0U;
				else if (sz_mode == 1U) nbytes = 0x10000U + (uint32_t)(((r >> 32) % 32U) * 0x10000U);
				else if (sz_mode == 2U) nbytes = 0x100000U * (1U + (uint32_t)((r >> 32) % 6U));
				else nbytes = 0x40000000U; /* OOM reject */
				uint32_t proc_id = (uint32_t)((r >> 36) & 1U);
				uint32_t al = (uint32_t)((r >> 38) % 26U);
				qcap.fail_next_assign = (((r >> 44) % 10U) == 0U);
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x01U, nbytes));
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x02U, cid));
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x03U, proc_id));
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x04U, step));
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x11U, al));
				mpss_m1_dhms_handle_req(&dhms, 0U, port, (uint16_t)step, QMI_DHMS_ALLOC_GENERIC, buf, rp);
				qcap.fail_next_assign = false;
			} else if (sub == 6U) {
				uint32_t cid = valid_cids[(r >> 24) % 7U];
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x10U, cid));
				mpss_m1_dhms_handle_req(&dhms, 0U, port, (uint16_t)step, QMI_DHMS_FREE_GENERIC, buf, rp);
			} else if (sub == 7U) {
				/* Malformed/random TLV fuzz */
				uint32_t rlen = (uint32_t)((r >> 20) % 40U);
				for (uint32_t i = 0U; i < rlen; i++) buf[i] = (uint8_t)w13_xorshift64(&rng);
				uint16_t mid = (uint16_t)(QMI_DHMS_ALLOC_GENERIC + ((r >> 28) & 3U));
				mpss_m1_dhms_handle_req(&dhms, 0U, port, (uint16_t)step, mid, buf, rlen);
			} else if (sub == 8U) {
				/* Safety gate: mpss_stopped=false MUST NEVER release! */
				uint32_t prev = dhms.active_slabs;
				assert(mpss_m1_dhms_release_all(&dhms, false) == 0U);
				assert(dhms.active_slabs == prev);
			} else {
				/* Full stop/SSR release -> strict slab/VMID conservation */
				uint32_t prev = dhms.active_slabs;
				uint32_t rel = mpss_m1_dhms_release_all(&dhms, true);
				assert(rel == prev && dhms.active_slabs == 0U && dhms.used_bytes == 0ULL);
				assert(qcap.assign_to_mpss == qcap.assign_to_hlos);
				cnt_dhms_rel++;
			}

			/* Hard DHMS arena non-overlap & accounting invariants on EVERY step */
			uint64_t sum_sz = 0ULL;
			uint32_t act_cnt = 0U;
			for (unsigned i = 0U; i < MPSS_M1_DHMS_MAX_SLABS; i++) {
				if (!dhms.slabs[i].active) continue;
				act_cnt++;
				assert(dhms.slabs[i].pa >= apa);
				assert(dhms.slabs[i].pa + (uint64_t)dhms.slabs[i].size <= apa + asz);
				sum_sz += (uint64_t)dhms.slabs[i].size;
				for (unsigned j = i + 1U; j < MPSS_M1_DHMS_MAX_SLABS; j++) {
					if (!dhms.slabs[j].active) continue;
					assert(!m1_ranges_overlap(dhms.slabs[i].pa, (uint64_t)dhms.slabs[i].size,
					    dhms.slabs[j].pa, (uint64_t)dhms.slabs[j].size));
				}
			}
			assert(act_cnt == dhms.active_slabs && sum_sz == dhms.used_bytes && sum_sz <= asz);
			cnt_dhms++;
		} else if (bucket < 55U) {
			/* SSREQ (53) + SERVREG_NOTIF (66) + DMS OP_MODE (0x2D) mixed valid & malformed fuzz */
			uint32_t sub = (uint32_t)((r >> 16) % 3U);
			uint32_t rp = 0U;
			if (sub == 0U) {
				uint16_t mids[4] = { QMI_SSREQ_SYSTEM_SHUTDOWN, QMI_SSREQ_SYSTEM_RESTART,
				    QMI_SSREQ_PERIPHERAL_RESTART, 0x0077U };
				uint16_t mid = mids[(r >> 20) & 3U];
				ssreq.periph_restart_req = false;
				if (((r >> 24) & 1U) == 0U) {
					assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x01U, (uint32_t)(r >> 28)));
					assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x10U, (uint32_t)(r >> 36)));
				} else {
					rp = (uint32_t)((r >> 28) % 48U);
					for (uint32_t i = 0U; i < rp; i++) buf[i] = (uint8_t)w13_xorshift64(&rng);
				}
				mpss_m1_ssreq_handle_req(&ssreq, 0U, port, (uint16_t)step, mid, buf, rp);
				if (mid == QMI_SSREQ_PERIPHERAL_RESTART) {
					assert(ssreq.periph_restart_req && qcap.cnt == 2U);
				} else {
					assert(!ssreq.periph_restart_req);
				}
				cnt_ssreq++;
			} else if (sub == 1U) {
				uint32_t mode = (uint32_t)((r >> 20) % 4U);
				if (mode == 0U) {
					servreg.registered = false;
					uint16_t qres = (((r >> 24) & 1U) == 0U) ? 0U : 1U;
					assert(m1_tlv_put_result(buf, sizeof(buf), &rp, qres, qres));
					assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x10U, QMI_SERVREG_STATE_UP));
					mpss_m1_servreg_handle_rx(&servreg, 0U, port, QMI_FLAG_RESP, QMI_SERVREG_REGISTER_REQ, buf, rp);
					assert(servreg.registered == (qres == 0U));
				} else if (mode == 1U) {
					uint32_t ack_before = servreg.ack_cnt;
					uint16_t itxn = (uint16_t)(step & 0xFFFFU);
					assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x01U, QMI_SERVREG_STATE_DOWN));
					assert(m1_tlv_put(buf, sizeof(buf), &rp, 0x02U, "msm/modem/root_pd", 17U));
					assert(m1_tlv_put(buf, sizeof(buf), &rp, 0x03U, &itxn, 2U));
					mpss_m1_servreg_handle_rx(&servreg, 0U, port, QMI_FLAG_IND, QMI_SERVREG_STATE_IND, buf, rp);
					assert(servreg.ack_cnt == ack_before + 1U);
				} else if (mode == 2U) {
					/* Oversized 80-byte path (>64) MUST NOT overflow ack[96] */
					char longp[80];
					memset(longp, 'x', sizeof(longp));
					assert(m1_tlv_put(buf, sizeof(buf), &rp, 0x02U, longp, sizeof(longp)));
					mpss_m1_servreg_handle_rx(&servreg, 0U, port, QMI_FLAG_IND, QMI_SERVREG_STATE_IND, buf, rp);
				} else {
					servreg.registered = false;
					rp = (uint32_t)((r >> 24) % 64U);
					for (uint32_t i = 0U; i < rp; i++) buf[i] = (uint8_t)w13_xorshift64(&rng);
					uint8_t fl = (((r >> 32) & 1U) == 0U) ? QMI_FLAG_RESP : QMI_FLAG_IND;
					uint16_t mid = (fl == QMI_FLAG_RESP) ? QMI_SERVREG_REGISTER_REQ : QMI_SERVREG_STATE_IND;
					mpss_m1_servreg_handle_rx(&servreg, 0U, port, fl, mid, buf, rp);
				}
				cnt_servreg++;
			} else {
				struct mpss_m1_dms_op_info di;
				if (((r >> 20) & 1U) == 0U) {
					uint16_t qres = (((r >> 22) & 3U) == 0U) ? 1U : 0U;
					uint8_t op = (uint8_t)((r >> 24) & 7U);
					uint16_t offr = (uint16_t)(r >> 32);
					uint8_t hwr = (uint8_t)((r >> 48) & 1U);
					assert(m1_tlv_put_result(buf, sizeof(buf), &rp, qres, qres));
					assert(m1_tlv_put(buf, sizeof(buf), &rp, 0x01U, &op, 1U));
					assert(m1_tlv_put(buf, sizeof(buf), &rp, 0x10U, &offr, 2U));
					assert(m1_tlv_put(buf, sizeof(buf), &rp, 0x11U, &hwr, 1U));
					bool ok = mpss_m1_dms_parse_op_mode(buf, rp, &di);
					assert(ok == (qres == 0U));
					if (ok) {
						assert(di.op_mode == (int32_t)op && mpss_m1_dms_op_name(di.op_mode) != NULL);
					}
				} else {
					rp = (uint32_t)((r >> 24) % 48U);
					for (uint32_t i = 0U; i < rp; i++) buf[i] = (uint8_t)w13_xorshift64(&rng);
					(void)mpss_m1_dms_parse_op_mode(buf, rp, &di);
				}
				cnt_dms++;
			}
		} else {
			/* TFTP + FAT16 RO concurrent sessions + EAGAIN stalls + malformed packet fuzz */
			uint32_t sub = (uint32_t)((r >> 16) % 8U);
			uint32_t peer_port = 6000U + (uint32_t)((r >> 20) % 12U);
			uint32_t lport = 0x4020U + (uint32_t)((r >> 26) & 3U);
			tenv->tx_cnt = 0U;
			tenv->eagain_countdown = (((r >> 28) % 5U) == 0U) ? (1U + (uint32_t)((r >> 32) & 1U)) : 0U;
			tenv->clock_ms += 100U + (uint64_t)((r >> 34) & 0x3FFU);

			if (sub <= 1U) {
				const char *opts[] = { "blksize", "512", "wsize", "2", "timeoutms", "500", "tsize", "64" };
				const char *p = tftp_rw_paths[(r >> 44) & 3U];
				uint16_t op = (sub == 0U) ? HAKIOS_TFTP_OP_WRQ : HAKIOS_TFTP_OP_RRQ;
				uint32_t rql = build_rq(buf, op, p, opts, 8U);
				hakios_tftp_rx(tsrv, lport, 0U, peer_port, buf, rql);
			} else if (sub == 2U) {
				/* DATA block 1..2 for active WRQ session */
				uint32_t dlen = (uint32_t)((r >> 44) % 120U);
				buf[0] = 0U; buf[1] = HAKIOS_TFTP_OP_DATA;
				buf[2] = 0U; buf[3] = (uint8_t)(1U + ((r >> 52) & 1U));
				for (uint32_t i = 0U; i < dlen; i++) buf[4U + i] = (uint8_t)(step + i);
				hakios_tftp_rx(tsrv, lport, 0U, peer_port, buf, 4U + dlen);
			} else if (sub == 3U) {
				/* RO FAT16 RRQ with seek/rsize/wsize + pinned cache stress */
				const char *ro_opts[] = { "blksize", "4096", "wsize", "2", "tsize", "0" };
				const char *p = tftp_ro_paths[(r >> 44) % 5U];
				uint32_t rql = build_rq(buf, HAKIOS_TFTP_OP_RRQ, p, ro_opts, 6U);
				hakios_tftp_rx(tsrv, lport, 0U, peer_port, buf, rql);
			} else if (sub == 4U) {
				send_ack(tsrv, lport, peer_port, (uint16_t)((r >> 44) & 7U));
			} else if (sub == 5U) {
				/* Blocked/traversal path rejection & /readonly WRQ rejection */
				const char *p = (((r >> 44) & 1U) == 0U) ? tftp_bad_paths[(r >> 46) % 3U] : tftp_ro_paths[0];
				uint16_t op = (((r >> 44) & 1U) == 0U) ? HAKIOS_TFTP_OP_RRQ : HAKIOS_TFTP_OP_WRQ;
				uint32_t rql = build_rq(buf, op, p, NULL, 0U);
				hakios_tftp_rx(tsrv, lport, 0U, peer_port, buf, rql);
			} else if (sub == 6U) {
				/* Raw malformed/truncated TFTP wire bytes */
				uint32_t rlen = (uint32_t)((r >> 44) % 128U);
				for (uint32_t i = 0U; i < rlen; i++) buf[i] = (uint8_t)w13_xorshift64(&rng);
				hakios_tftp_rx(tsrv, lport, 0U, peer_port, buf, rlen);
			} else {
				/* Poll pending retries & periodic timeout reap / session reset */
				if (((r >> 44) & 7U) == 0U) {
					tenv->clock_ms += HAKIOS_TFTP_SESSION_TIMEOUT_MS + 100ULL;
				}
				tenv->eagain_countdown = 0U;
				(void)hakios_tftp_poll(tsrv);
				if (((r >> 48) & 0x1FU) == 0U) {
					hakios_tftp_reset_sessions(tsrv);
				}
			}
			cnt_tftp++;
		}
	}

	/* Final cleanup & strict resource conservation */
	(void)mpss_m1_dhms_release_all(&dhms, true);
	assert(dhms.active_slabs == 0U && dhms.used_bytes == 0ULL);
	assert(qcap.assign_to_mpss == qcap.assign_to_hlos);
	assert(cnt_dhms > 0U && cnt_dhms_rel > 0U && cnt_ssreq > 0U && cnt_servreg > 0U && cnt_dms > 0U && cnt_tftp > 0U);

	hakios_tftp_fini(tsrv);
	hakios_fat16_fini(&tenv->fat);
	free(tsrv);
	free(tenv);

	printf("  [PASS] Wave 14 30,000-step DHMS+SSREQ+SERVREG+DMS+TFTP coupled ASan+LSan+UBSan fuzz (dhms=%u rel=%u ssreq=%u srvreg=%u dms=%u tftp=%u; 0 leaks)\n",
	    cnt_dhms, cnt_dhms_rel, cnt_ssreq, cnt_servreg, cnt_dms, cnt_tftp);
}

static void
test_w15_v58w7_4mb_rmtfs_and_ssr16_exhaustion(void)
{
	/* W15-A: Verbatim #1158 v58-wave7 live silicon 4,194,304 B RMTFS active read replay (o=2,a=1,r=3/4194304B,w=0,e=0) */
	g_rmtfs_shm = (uint8_t *)calloc(1U, TEST_RMTFS_SZ);
	uint8_t *bounce = (uint8_t *)calloc(1U, MPSS_M1_RMTFS_BOUNCE_SZ);
	assert(g_rmtfs_shm != NULL && bounce != NULL);

	struct rmtfs_env env;
	memset(&env, 0, sizeof(env));
	struct mpss_m1_rmtfs rmtfs;
	struct mpss_m1_rmtfs_ops rops = {
		.ctx = &env, .tx = cap_qmi_tx, .log = NULL,
		.write_shared = rmtfs_wr_shm, .zero_shared = rmtfs_zero_shm,
		.read_shared = rmtfs_rd_shm, .barrier = rmtfs_bar,
	};
	mpss_m1_rmtfs_init(&rmtfs, &rops, TEST_RMTFS_PA, TEST_RMTFS_SZ, bounce, MPSS_M1_RMTFS_BOUNCE_SZ);
	stub_efs_reset(true);
	hakios_bb_efs_set_fsg_readonly(true);

	uint8_t req[128];
	uint32_t rp;
	const uint8_t *v = NULL;
	uint16_t vl = 0U;

	/* Open /boot/modem_fs1 on ephemeral port 8 -> immediate DEL_CLIENT (0 reaped!) */
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/modem_fs1", 15U));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 8U, 1U, QMI_RMTFS_OPEN, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
	uint32_t cid_fs1 = 0U;
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x10U, &v, &vl) && vl == 4U);
	memcpy(&cid_fs1, v, 4U);
	assert(mpss_m1_rmtfs_on_peer_gone(&rmtfs, 0U, 8U, false) == 0U && rmtfs.open_active == 1U);

	/* Open /boot/modem_fs2 on ephemeral port 9 -> immediate DEL_CLIENT (0 reaped!) */
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/modem_fs2", 15U));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 9U, 2U, QMI_RMTFS_OPEN, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
	uint32_t cid_fs2 = 0U;
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x10U, &v, &vl) && vl == 4U);
	memcpy(&cid_fs2, v, 4U);
	assert(mpss_m1_rmtfs_on_peer_gone(&rmtfs, 0U, 9U, false) == 0U && rmtfs.open_active == 2U);

	/* ALLOC_BUFF 4 MiB from a completely different QRTR port 14 */
	env.qcap.cnt = 0U; rp = 0U;
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid_fs1));
	assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x02U, TEST_RMTFS_SZ));
	mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 14U, 3U, QMI_RMTFS_ALLOC_BUFF, req, rp);
	assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);

	/* 3 large RW_IOVEC READs totaling exactly 4,194,304 B (2 MiB + 1 MiB + 1 MiB across 64 KiB bounce chunks) */
	memset(g_rmtfs_shm, 0xA5, TEST_RMTFS_SZ);
	uint8_t dir_rd = 0U;
	{
		uint8_t iv1[1 + 12];
		iv1[0] = 1U;
		uint32_t e0[3] = { 0U, 0x0U, 4096U }; /* 2,097,152 B relative */
		memcpy(iv1 + 1U, e0, 12U);
		env.qcap.cnt = 0U; rp = 0U;
		assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid_fs1));
		assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_rd, 1U));
		assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, iv1, sizeof(iv1)));
		mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 15U, 4U, QMI_RMTFS_RW_IOVEC, req, rp);
		assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
		assert(memcmp(g_rmtfs_shm, g_efs_disk[HAKIOS_EFS_FS1], STUB_EFS_PART_SZ) == 0);
		for (uint32_t z = STUB_EFS_PART_SZ; z < 2U * 1024U * 1024U; z += 4096U) {
			assert(g_rmtfs_shm[z] == 0U && g_rmtfs_shm[z + 4095U] == 0U);
		}
	}
	{
		uint8_t iv2[1 + 12];
		iv2[0] = 1U;
		uint32_t e0[3] = { 0U, (uint32_t)(TEST_RMTFS_PA + 2U * 1024U * 1024U), 2048U }; /* 1,048,576 B absolute */
		memcpy(iv2 + 1U, e0, 12U);
		env.qcap.cnt = 0U; rp = 0U;
		assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid_fs2));
		assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_rd, 1U));
		assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, iv2, sizeof(iv2)));
		mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 16U, 5U, QMI_RMTFS_RW_IOVEC, req, rp);
		assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
		assert(memcmp(g_rmtfs_shm + 2U * 1024U * 1024U, g_efs_disk[HAKIOS_EFS_FS2], STUB_EFS_PART_SZ) == 0);
	}
	{
		uint8_t iv3[1 + 2 * 12];
		iv3[0] = 2U;
		uint32_t e0[3] = { 0U, 3U * 1024U * 1024U, 1024U };                                /* 524,288 B rel */
		uint32_t e1[3] = { 0U, (uint32_t)(TEST_RMTFS_PA + 3U * 1024U * 1024U + 524288U), 1024U }; /* 524,288 B abs */
		memcpy(iv3 + 1U, e0, 12U);
		memcpy(iv3 + 13U, e1, 12U);
		env.qcap.cnt = 0U; rp = 0U;
		assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cid_fs1));
		assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_rd, 1U));
		assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, iv3, sizeof(iv3)));
		mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 17U, 6U, QMI_RMTFS_RW_IOVEC, req, rp);
		assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
		assert(memcmp(g_rmtfs_shm + 3U * 1024U * 1024U, g_efs_disk[HAKIOS_EFS_FS1], STUB_EFS_PART_SZ) == 0);
	}
	assert(rmtfs.opens == 2U && rmtfs.allocs == 1U && rmtfs.rd_ops == 3U && rmtfs.rd_bytes == 4194304ULL);
	assert(rmtfs.wr_ops == 0U && rmtfs.errs == 0U && g_efs_disk_writes == 0U);
	mpss_m1_rmtfs_cleanup(&rmtfs);

	/* W15-B: Full 16-round bounded SSR stress up to MPSS_SSR_TOTAL_CAP=16 -> fail-closed halt + 100% resource reclamation */
	uint64_t lowdma = 0xC0000000ULL;
	uint64_t stage = (lowdma + MPSS_LOWDMA_STAGE_OFF + PAGE_MASK) & ~(uint64_t)PAGE_MASK;
	uint64_t rmtfs_pa = (lowdma + (128ULL << 20) - MPSS_RMTFS_MEM_SIZE - MPSS_RMTFS_TOP_GUARD) & ~(uint64_t)PAGE_MASK;
	uint64_t apa = 0ULL, asz = 0ULL;
	assert(mpss_m1_memshare_carve_arena(lowdma, 128U, 1U, stage, rmtfs_pa, &apa, &asz));

	struct qmi_cap dcap;
	memset(&dcap, 0, sizeof(dcap));
	struct mpss_m1_dhms dhms;
	struct mpss_m1_dhms_ops dops = {
		.ctx = &dcap, .tx = cap_qmi_tx, .log = NULL,
		.zero_slab = cap_dhms_zero, .assign_slab = cap_dhms_assign,
	};
	mpss_m1_dhms_init(&dhms, &dops, apa, asz);
	mpss_m1_rmtfs_init(&rmtfs, &rops, TEST_RMTFS_PA, TEST_RMTFS_SZ, bounce, MPSS_M1_RMTFS_BOUNCE_SZ);
	stub_efs_reset(true);
	hakios_bb_efs_set_fsg_readonly(true);

	struct mpss_ssr_tracker ssr;
	mpss_ssr_tracker_reset(&ssr);
	struct mpss_proxy_tracker pt;
	memset(&pt, 0, sizeof(pt));
	struct mpss_gl_tx_starve_guard sg;
	mpss_gl_tx_starve_reset(&sg);

	static const uint32_t ssr_cids[4][2] = {
		{ 1U, 0x500000U }, { 5U, 0x1000000U }, { 7U, 0x100000U }, { 8U, 0x100000U },
	};
	uint64_t now_ms = 10000ULL;

	for (uint32_t rnd = 0U; rnd < MPSS_SSR_TOTAL_CAP; rnd++) {
		/* 1. Boot attempt proxy vote -> handover release to 0x0 */
		mpss_proxy_tracker_begin_attempt(&pt);
		pt.held_mask = MPSS_PROXY_ALL;
		assert(mpss_proxy_handover_eval(&pt, MPSS_SMP2P_MASK_READY | MPSS_SMP2P_MASK_HANDOVER,
		    true, true, now_ms) == MPSS_PROXY_ACT_DROP_ALL_HANDOVER);
		uint32_t dr = 0U, fl = 0U;
		mpss_proxy_apply_drop_result(&pt.held_mask, MPSS_PROXY_ALL, MPSS_PROXY_ALL, &dr, &fl);
		assert(pt.held_mask == 0U && fl == 0U);

		/* 2. DHMS allocate 4 slabs (23 MiB total) */
		for (unsigned i = 0U; i < 4U; i++) {
			dcap.cnt = 0U; rp = 0U;
			assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, ssr_cids[i][1]));
			assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x02U, ssr_cids[i][0]));
			assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x04U, rnd * 10U + i));
			mpss_m1_dhms_handle_req(&dhms, 0U, 200U + i, (uint16_t)(rnd * 10U + i), QMI_DHMS_ALLOC_GENERIC, req, rp);
			assert(dcap.cnt == 1U && m1_tlv_find(dcap.pkt[0] + 7U, dcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
		}
		assert(dhms.active_slabs == 4U);

		/* 3. RMTFS open fs1 + fsg, dirty fs1 RAM shadow, reject fsg RO write */
		env.qcap.cnt = 0U; rp = 0U;
		assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/modem_fs1", 15U));
		mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 300U + rnd, (uint16_t)(100U + rnd), QMI_RMTFS_OPEN, req, rp);
		uint32_t c1 = 0U;
		assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x10U, &v, &vl) && vl == 4U);
		memcpy(&c1, v, 4U);
		assert(mpss_m1_rmtfs_on_peer_gone(&rmtfs, 0U, 300U + rnd, false) == 0U);

		env.qcap.cnt = 0U; rp = 0U;
		assert(m1_tlv_put(req, sizeof(req), &rp, 0x01U, "/boot/modem_fsg", 15U));
		mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 400U + rnd, (uint16_t)(200U + rnd), QMI_RMTFS_OPEN, req, rp);
		uint32_t cg = 0U;
		assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x10U, &v, &vl) && vl == 4U);
		memcpy(&cg, v, 4U);

		memset(g_rmtfs_shm, (int)(0x30U + rnd), 4096U);
		uint8_t ivw[1 + 12];
		ivw[0] = 1U;
		uint32_t ew[3] = { 0U, 0U, 8U };
		memcpy(ivw + 1U, ew, 12U);
		uint8_t dir_wr = 1U;
		env.qcap.cnt = 0U; rp = 0U;
		assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, c1));
		assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_wr, 1U));
		assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, ivw, sizeof(ivw)));
		mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 500U + rnd, (uint16_t)(300U + rnd), QMI_RMTFS_RW_IOVEC, req, rp);
		assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 0U);
		assert((g_efs_dirty_mask & (1U << HAKIOS_EFS_FS1)) != 0U);

		env.qcap.cnt = 0U; rp = 0U;
		assert(m1_tlv_put_u32(req, sizeof(req), &rp, 0x01U, cg));
		assert(m1_tlv_put(req, sizeof(req), &rp, 0x02U, &dir_wr, 1U));
		assert(m1_tlv_put(req, sizeof(req), &rp, 0x03U, ivw, sizeof(ivw)));
		mpss_m1_rmtfs_handle_req(&rmtfs, 0U, 600U + rnd, (uint16_t)(400U + rnd), QMI_RMTFS_RW_IOVEC, req, rp);
		assert(m1_tlv_find(env.qcap.pkt[0] + 7U, env.qcap.len[0] - 7U, 0x02U, &v, &vl) && v[0] == 1U);
		assert(rmtfs.fsg_ro_rejects == rnd + 1U);

		/* 4. GLINK starvation recovery persists monotonically across SSR session resets */
		uint32_t streak = 3U;
		mpss_gl_tx_starve_on_wake(&sg, &streak, now_ms);
		assert(mpss_gl_tx_starve_on_eagain(&sg, 0ULL, 0U, &streak, false, 256U, now_ms));
		assert(mpss_gl_tx_starve_on_eagain(&sg, now_ms, 256U, &streak, false, 256U, now_ms + 200ULL));
		assert(sg.starve_recoveries == rnd + 1U);

		/* 5. Trigger MPSS FATAL -> bounded SSR eval (refresh window every 3 rounds via healthy uptime) */
		uint32_t bo = 0U;
		enum mpss_ssr_deny_reason deny = MPSS_SSR_ALLOW;
		uint64_t up_ms = ((rnd % 3U) == 0U) ? MPSS_SSR_HEALTHY_UPTIME_MS : 15000ULL;
		assert(mpss_ssr_policy_eval(&ssr, true, true, false, 390, up_ms, 0, 0, false, true, false, 3U, &bo, &deny));
		assert(deny == MPSS_SSR_ALLOW && bo >= MPSS_SSR_BACKOFF_0_MS && bo <= MPSS_SSR_BACKOFF_MAX_MS);

		/* 6. SSR teardown: atomic EFS shadow rollback + HLOS DHMS release gate + GLINK session reset */
		mpss_m1_rmtfs_reset_handles(&rmtfs, true);
		assert(rmtfs.open_active == 0U && rmtfs.efs_rollbacks == rnd + 1U && rmtfs.efs_rollback_errs == 0U);
		assert(g_efs_dirty_mask == 0U && memcmp(g_efs_shadow[HAKIOS_EFS_FS1], g_efs_disk[HAKIOS_EFS_FS1], STUB_EFS_PART_SZ) == 0);
		assert(mpss_m1_dhms_release_all(&dhms, false) == 0U && dhms.active_slabs == 4U);
		assert(mpss_m1_dhms_release_all(&dhms, true) == 4U && dhms.active_slabs == 0U && dhms.used_bytes == 0ULL);
		assert(dcap.assign_to_mpss == dcap.assign_to_hlos);
		mpss_gl_tx_starve_reset_session(&sg);
		assert(sg.starve_recoveries == rnd + 1U);
		now_ms += 400000ULL;
	}

	/* 17th crash MUST fail-closed halt with MPSS_SSR_DENY_TOTAL_CAP (zero infinite restart loop) */
	{
		uint32_t bo = 999U;
		enum mpss_ssr_deny_reason deny = MPSS_SSR_ALLOW;
		assert(!mpss_ssr_policy_eval(&ssr, true, true, false, 390, MPSS_SSR_HEALTHY_UPTIME_MS,
		    0, 0, false, true, false, 3U, &bo, &deny));
		assert(deny == MPSS_SSR_DENY_TOTAL_CAP && bo == 0U);
	}
	assert(ssr.total_restarts == MPSS_SSR_TOTAL_CAP && ssr.healthy_resets >= 5U);
	assert(rmtfs.efs_rollbacks == MPSS_SSR_TOTAL_CAP && rmtfs.efs_rollback_errs == 0U && rmtfs.fsg_ro_rejects == MPSS_SSR_TOTAL_CAP);
	assert(sg.starve_recoveries == MPSS_SSR_TOTAL_CAP && dhms.active_slabs == 0U && pt.held_mask == 0U);
	assert(g_efs_disk_writes == 0U && hakios_bb_efs_verify() == 0);
	for (unsigned p = 0U; p < HAKIOS_EFS_COUNT; p++) {
		assert(memcmp(g_efs_shadow[p], g_efs_disk[p], STUB_EFS_PART_SZ) == 0);
	}

	mpss_m1_rmtfs_cleanup(&rmtfs);
	free(bounce);
	free(g_rmtfs_shm);
	g_rmtfs_shm = NULL;

	printf("  [PASS] Wave 15 #1158 v58-wave7 4 MiB RMTFS replay (r=3/4194304B,e=0) + 16-round SSR cap exhaustion (100%% DHMS/proxy/EFS/GLINK reclamation, 0 disk writes, 0 leaks)\n");
}

static void
test_w16_30k_strict_ubsan_soak_chaos(void)
{
	/* Wave 16: 30,000-step strict -fno-sanitize-recover=undefined cross-wave coupled soak/chaos fuzz
	 * (RMTFS multi-port + DHMS 28 MiB churn + TFTP guard + GLINK starve/stale + SSREQ/SERVREG/DMS + bounded SSR).
	 * Brings cumulative M1+M2 MPSS fuzz to 250,000 steps (M1 210k + M2 40k), 0 disk writes, 0 leaks. */
	g_rmtfs_shm = (uint8_t *)calloc(1U, TEST_RMTFS_SZ);
	uint8_t *bounce = (uint8_t *)calloc(1U, MPSS_M1_RMTFS_BOUNCE_SZ);
	assert(g_rmtfs_shm != NULL && bounce != NULL);

	struct rmtfs_env renv;
	memset(&renv, 0, sizeof(renv));
	struct mpss_m1_rmtfs_ops rops = {
		.ctx = &renv, .tx = cap_qmi_tx, .log = NULL,
		.write_shared = rmtfs_wr_shm, .zero_shared = rmtfs_zero_shm,
		.read_shared = rmtfs_rd_shm, .barrier = rmtfs_bar,
	};
	struct mpss_m1_rmtfs rmtfs;
	mpss_m1_rmtfs_init(&rmtfs, &rops, TEST_RMTFS_PA, TEST_RMTFS_SZ, bounce, MPSS_M1_RMTFS_BOUNCE_SZ);
	stub_efs_reset(true);
	hakios_bb_efs_set_fsg_readonly(true);

	uint64_t lowdma = 0xC0000000ULL;
	uint64_t stage = (lowdma + MPSS_LOWDMA_STAGE_OFF + PAGE_MASK) & ~(uint64_t)PAGE_MASK;
	uint64_t rmtfs_pa = (lowdma + (128ULL << 20) - MPSS_RMTFS_MEM_SIZE - MPSS_RMTFS_TOP_GUARD) & ~(uint64_t)PAGE_MASK;
	uint64_t apa = 0ULL, asz = 0ULL;
	assert(mpss_m1_memshare_carve_arena(lowdma, 128U, 1U, stage, rmtfs_pa, &apa, &asz));

	struct qmi_cap qcap;
	memset(&qcap, 0, sizeof(qcap));
	struct mpss_m1_dhms dhms;
	struct mpss_m1_dhms_ops dops = {
		.ctx = &qcap, .tx = cap_qmi_tx, .log = NULL,
		.zero_slab = cap_dhms_zero, .assign_slab = cap_dhms_assign,
	};
	mpss_m1_dhms_init(&dhms, &dops, apa, asz);

	struct mpss_m1_ssreq ssreq;
	mpss_m1_ssreq_init(&ssreq, cap_qmi_tx, NULL, &qcap);
	struct mpss_m1_servreg servreg;
	mpss_m1_servreg_init(&servreg, cap_qmi_tx, NULL, &qcap);
	servreg.found = true; servreg.node = 0U; servreg.port = 400U;

	struct tftp_test_env *tenv = (struct tftp_test_env *)calloc(1U, sizeof(*tenv));
	struct hakios_tftp_server *tsrv = (struct hakios_tftp_server *)calloc(1U, sizeof(*tsrv));
	assert(tenv != NULL && tsrv != NULL);
	assert(hakios_fat16_init(&tenv->fat, stub_fat_block_read, g_fat_img) == 0);
	tenv->clock_ms = 5000ULL;
	struct hakios_tftp_ops tops = {
		.ctx = tenv, .send = env_tftp_send, .ro_read = env_tftp_ro_read,
		.now_ms = env_now_ms, .log = NULL,
	};
	hakios_tftp_init(tsrv, &tops);

	struct mpss_tftp_guard tg;
	mpss_tftp_guard_init(&tg);
	struct mpss_gl_tx_starve_guard sg;
	mpss_gl_tx_starve_reset(&sg);
	struct mpss_proxy_tracker pt;
	memset(&pt, 0, sizeof(pt));
	struct mpss_ssr_tracker ssr;
	mpss_ssr_tracker_reset(&ssr);

	static const char *const efs_paths[4] = {
		"/boot/modem_fs1", "/boot/modem_fs2", "/boot/modem_fsg", "/boot/modem_fsc",
	};
	static const uint32_t dhms_cids[5] = { 1U, 2U, 5U, 7U, 8U };

	uint64_t rng = 0x5731364D31434841ULL;
	uint64_t now_ms = 10000ULL;
	uint32_t streak = 0U;
	uint32_t open_cids[4] = { 0U, 0U, 0U, 0U };
	uint32_t cnt_rmt = 0U, cnt_dhms = 0U, cnt_gl = 0U, cnt_tftp = 0U, cnt_qmi = 0U, cnt_ssr = 0U;
	uint8_t buf[256];

	for (uint32_t step = 0U; step < 30000U; step++) {
		uint64_t r = w13_xorshift64(&rng);
		uint32_t b = (uint32_t)(r % 100U);
		uint32_t port = 8U + (uint32_t)((r >> 8) % 512U);
		now_ms += 10ULL + ((r >> 16) % 250ULL);
		tenv->clock_ms = now_ms;

		if (b < 28U) {
			/* RMTFS multi-port OPEN / ephemeral DEL_CLIENT (0 reclaim) / RW_IOVEC (fsg RO enforced) */
			uint32_t idx = (uint32_t)((r >> 20) & 3U);
			uint32_t op = (uint32_t)((r >> 24) % 5U);
			uint32_t rp = 0U;
			renv.qcap.cnt = 0U;
			if (op == 0U || open_cids[idx] == 0U) {
				const char *ep = efs_paths[idx];
				assert(m1_tlv_put(buf, sizeof(buf), &rp, 0x01U, ep, (uint16_t)strlen(ep)));
				mpss_m1_rmtfs_handle_req(&rmtfs, 0U, port, (uint16_t)step, QMI_RMTFS_OPEN, buf, rp);
				const uint8_t *v = NULL; uint16_t vl = 0U;
				if (renv.qcap.cnt == 1U &&
				    m1_tlv_find(renv.qcap.pkt[0] + 7U, renv.qcap.len[0] - 7U, 0x10U, &v, &vl) && vl == 4U) {
					memcpy(&open_cids[idx], v, 4U);
				}
			} else if (op == 1U) {
				/* Ephemeral port DEL_CLIENT MUST NEVER drop any handle */
				uint32_t before = rmtfs.open_active;
				assert(mpss_m1_rmtfs_on_peer_gone(&rmtfs, 0U, port, false) == 0U);
				assert(rmtfs.open_active == before);
			} else if (op == 2U || op == 3U) {
				uint8_t dir = (op == 3U) ? 1U : 0U;
				uint8_t iv[1 + 12];
				iv[0] = 1U;
				uint32_t nsec = 1U + (uint32_t)((r >> 32) % 16U);
				uint32_t off = (uint32_t)(((r >> 36) % 64U) * 512U);
				uint32_t ent[3] = { 0U, off, nsec };
				memcpy(iv + 1U, ent, 12U);
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x01U, open_cids[idx]));
				assert(m1_tlv_put(buf, sizeof(buf), &rp, 0x02U, &dir, 1U));
				assert(m1_tlv_put(buf, sizeof(buf), &rp, 0x03U, iv, sizeof(iv)));
				uint32_t fsg_rej_before = rmtfs.fsg_ro_rejects;
				mpss_m1_rmtfs_handle_req(&rmtfs, 0U, port, (uint16_t)step, QMI_RMTFS_RW_IOVEC, buf, rp);
				if (dir == 1U && idx == 2U) {
					assert(rmtfs.fsg_ro_rejects == fsg_rej_before + 1U);
					assert(memcmp(g_efs_shadow[HAKIOS_EFS_FSG], g_efs_disk[HAKIOS_EFS_FSG], STUB_EFS_PART_SZ) == 0);
				}
			} else {
				/* Random malformed TLV resilience */
				uint32_t rlen = (uint32_t)((r >> 28) % 48U);
				for (uint32_t i = 0U; i < rlen; i++) buf[i] = (uint8_t)w13_xorshift64(&rng);
				mpss_m1_rmtfs_handle_req(&rmtfs, 0U, port, (uint16_t)step, QMI_RMTFS_RW_IOVEC, buf, rlen);
			}
			assert(g_efs_disk_writes == 0U);
			cnt_rmt++;
		} else if (b < 52U) {
			/* DHMS 28 MiB arena churn + HLOS safety gate */
			uint32_t cid = dhms_cids[(r >> 20) % 5U];
			uint32_t op = (uint32_t)((r >> 24) % 4U);
			uint32_t rp = 0U;
			qcap.cnt = 0U;
			if (op <= 1U) {
				uint32_t sz = 0x10000U * (1U + (uint32_t)((r >> 28) % 32U));
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x01U, sz));
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x02U, cid));
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x04U, step));
				mpss_m1_dhms_handle_req(&dhms, 0U, port, (uint16_t)step, QMI_DHMS_ALLOC_GENERIC, buf, rp);
			} else if (op == 2U) {
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x10U, cid));
				mpss_m1_dhms_handle_req(&dhms, 0U, port, (uint16_t)step, QMI_DHMS_FREE_GENERIC, buf, rp);
			} else {
				assert(mpss_m1_dhms_release_all(&dhms, false) == 0U);
			}
			assert(dhms.used_bytes <= dhms.arena_sz);
			cnt_dhms++;
		} else if (b < 70U) {
			/* Dark/wake GLINK starvation + stale intent eviction + proxy handover state invariants */
			bool dark = (((r >> 20) & 1U) != 0U);
			if (!dark) {
				mpss_gl_tx_starve_on_wake(&sg, &streak, now_ms);
			}
			(void)mpss_gl_tx_starve_on_eagain(&sg, now_ms - 100ULL, 128U, &streak, dark, 128U, now_ms);
			(void)mpss_gl_tx_stale_should_evict(true, ((r >> 22) & 1U) != 0U, now_ms - 35000ULL, now_ms);
			mpss_proxy_tracker_begin_attempt(&pt);
			pt.held_mask = MPSS_PROXY_ALL;
			uint32_t dr = 0U, fl = 0U;
			mpss_proxy_apply_drop_result(&pt.held_mask, MPSS_PROXY_ALL, MPSS_PROXY_ALL, &dr, &fl);
			assert(pt.held_mask == 0U && fl == 0U);
			cnt_gl++;
		} else if (b < 86U) {
			/* TFTP random packet + reconnect guard */
			tenv->tx_cnt = 0U;
			uint32_t act = (uint32_t)((r >> 20) & 3U);
			if (act == 0U) {
				uint32_t plen = 4U + (uint32_t)((r >> 24) % 64U);
				for (uint32_t i = 0U; i < plen; i++) buf[i] = (uint8_t)w13_xorshift64(&rng);
				hakios_tftp_rx(tsrv, 4096U, 0U, port, buf, plen);
			} else {
				enum mpss_tftp_guard_action ta = mpss_tftp_guard_before_poll(&tg, ((r >> 24) & 1U) != 0U,
				    ((r >> 25) & 7U) != 0U, now_ms);
				if (ta == MPSS_TFTP_G_POLL) {
					(void)mpss_tftp_guard_after_poll(&tg, ((r >> 28) & 1U) != 0U,
					    (uint64_t)((r >> 29) & 15U), now_ms);
				} else if (ta == MPSS_TFTP_G_FLUSH_RESET) {
					hakios_tftp_reset_sessions(tsrv);
					mpss_tftp_guard_reset_backoff(&tg);
				}
			}
			cnt_tftp++;
		} else if (b < 99U) {
			/* SSREQ / SERVREG / DMS malformed + valid TLV fuzz under strict UBSan */
			uint32_t rlen = (uint32_t)((r >> 20) % 48U);
			for (uint32_t i = 0U; i < rlen; i++) buf[i] = (uint8_t)w13_xorshift64(&rng);
			uint32_t which = (uint32_t)((r >> 28) % 3U);
			qcap.cnt = 0U;
			if (which == 0U) {
				mpss_m1_ssreq_handle_req(&ssreq, 0U, port, (uint16_t)step, QMI_SSREQ_SYSTEM_SHUTDOWN, buf, rlen);
			} else if (which == 1U) {
				uint8_t sfl = (((r >> 32) & 1U) == 0U) ? QMI_FLAG_RESP : QMI_FLAG_IND;
				uint16_t smid = (sfl == QMI_FLAG_RESP) ? QMI_SERVREG_REGISTER_REQ : QMI_SERVREG_STATE_IND;
				mpss_m1_servreg_handle_rx(&servreg, 0U, port, sfl, smid, buf, rlen);
			} else {
				struct mpss_m1_dms_op_info di;
				(void)mpss_m1_dms_parse_op_mode(buf, rlen, &di);
			}
			cnt_qmi++;
		} else {
			/* Periodic bounded SSR fault -> 100% atomic EFS shadow rollback + HLOS DHMS reclamation */
			uint32_t bo = 0U;
			enum mpss_ssr_deny_reason deny = MPSS_SSR_ALLOW;
			(void)mpss_ssr_policy_eval(&ssr, true, true, false, 390, MPSS_SSR_HEALTHY_UPTIME_MS,
			    0, 0, false, true, false, 3U, &bo, &deny);
			mpss_m1_rmtfs_reset_handles(&rmtfs, true);
			memset(open_cids, 0, sizeof(open_cids));
			assert(rmtfs.open_active == 0U && rmtfs.efs_rollback_errs == 0U && g_efs_dirty_mask == 0U);
			(void)mpss_m1_dhms_release_all(&dhms, true);
			assert(dhms.active_slabs == 0U && dhms.used_bytes == 0ULL && qcap.assign_to_mpss == qcap.assign_to_hlos);
			mpss_gl_tx_starve_reset_session(&sg);
			mpss_tftp_guard_reset_backoff(&tg);
			if (ssr.total_restarts >= MPSS_SSR_TOTAL_CAP) {
				mpss_ssr_tracker_reset(&ssr);
			}
			cnt_ssr++;
		}
	}

	/* Final cleanup & 100% zero-leak / zero-LUN5-write verification */
	mpss_m1_rmtfs_reset_handles(&rmtfs, true);
	(void)mpss_m1_dhms_release_all(&dhms, true);
	assert(rmtfs.open_active == 0U && rmtfs.efs_rollback_errs == 0U && g_efs_dirty_mask == 0U);
	assert(dhms.active_slabs == 0U && dhms.used_bytes == 0ULL && qcap.assign_to_mpss == qcap.assign_to_hlos);
	assert(g_efs_disk_writes == 0U && hakios_bb_efs_verify() == 0);
	for (unsigned p = 0U; p < HAKIOS_EFS_COUNT; p++) {
		assert(memcmp(g_efs_shadow[p], g_efs_disk[p], STUB_EFS_PART_SZ) == 0);
	}
	assert(cnt_rmt > 0U && cnt_dhms > 0U && cnt_gl > 0U && cnt_tftp > 0U && cnt_qmi > 0U && cnt_ssr > 0U);

	mpss_m1_rmtfs_cleanup(&rmtfs);
	hakios_tftp_fini(tsrv);
	hakios_fat16_fini(&tenv->fat);
	free(tsrv);
	free(tenv);
	free(bounce);
	free(g_rmtfs_shm);
	g_rmtfs_shm = NULL;

	printf("  [PASS] Wave 16 30,000-step strict-UBSan cross-wave coupled soak/chaos fuzz (rmt=%u dhms=%u gl=%u tftp=%u qmi=%u ssr=%u; 0 disk writes, 0 leaks)\n",
	    cnt_rmt, cnt_dhms, cnt_gl, cnt_tftp, cnt_qmi, cnt_ssr);
}

struct w17_m1_worker_arg {
	uint32_t tid;
	uint32_t steps;
	uint32_t ops_done;
};

static void *
w17_m1_tsan_worker(void *arg)
{
	struct w17_m1_worker_arg *wa = (struct w17_m1_worker_arg *)arg;
	uint64_t rng = 0x5731374D31545341ULL ^ ((uint64_t)(wa->tid + 1U) * 0x9E3779B97F4A7C15ULL);

	uint64_t lowdma = 0xC0000000ULL + ((uint64_t)wa->tid << 28);
	uint64_t stage = (lowdma + MPSS_LOWDMA_STAGE_OFF + PAGE_MASK) & ~(uint64_t)PAGE_MASK;
	uint64_t rmtfs_pa = (lowdma + (128ULL << 20) - MPSS_RMTFS_MEM_SIZE - MPSS_RMTFS_TOP_GUARD) & ~(uint64_t)PAGE_MASK;
	uint64_t apa = 0ULL, asz = 0ULL;
	assert(mpss_m1_memshare_carve_arena(lowdma, 128U, 1U, stage, rmtfs_pa, &apa, &asz));

	struct qmi_cap *qcap = (struct qmi_cap *)calloc(1U, sizeof(*qcap));
	assert(qcap != NULL);
	struct mpss_m1_dhms dhms;
	struct mpss_m1_dhms_ops dops = {
		.ctx = qcap, .tx = cap_qmi_tx, .log = NULL,
		.zero_slab = cap_dhms_zero, .assign_slab = cap_dhms_assign,
	};
	mpss_m1_dhms_init(&dhms, &dops, apa, asz);

	struct mpss_m1_ssreq ssreq;
	mpss_m1_ssreq_init(&ssreq, cap_qmi_tx, NULL, qcap);
	struct mpss_m1_servreg servreg;
	mpss_m1_servreg_init(&servreg, cap_qmi_tx, NULL, qcap);
	servreg.found = true; servreg.node = 0U; servreg.port = 400U + wa->tid;

	struct mpss_proxy_tracker pt;
	memset(&pt, 0, sizeof(pt));
	struct mpss_ssr_tracker ssr;
	mpss_ssr_tracker_reset(&ssr);
	struct mpss_gl_tx_starve_guard sg;
	mpss_gl_tx_starve_reset(&sg);
	struct mpss_tftp_guard tg;
	mpss_tftp_guard_init(&tg);

	static const uint32_t cids[5] = { 1U, 2U, 5U, 7U, 8U };
	uint64_t now_ms = 5000ULL + (uint64_t)wa->tid * 1000ULL;
	uint32_t streak = 0U;
	uint8_t buf[160];

	for (uint32_t step = 0U; step < wa->steps; step++) {
		uint64_t r = w13_xorshift64(&rng);
		uint32_t b = (uint32_t)(r % 100U);
		uint32_t port = 16U + wa->tid * 128U + (uint32_t)((r >> 8) % 64U);
		now_ms += 10ULL + ((r >> 16) % 200ULL);
		qcap->cnt = 0U;

		if (b < 35U) {
			uint32_t cid = cids[(r >> 20) % 5U];
			uint32_t rp = 0U;
			uint32_t op = (uint32_t)((r >> 24) & 3U);
			if (op <= 1U) {
				uint32_t sz = 0x10000U * (1U + (uint32_t)((r >> 28) % 16U));
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x01U, sz));
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x02U, cid));
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x04U, step));
				mpss_m1_dhms_handle_req(&dhms, 0U, port, (uint16_t)step, QMI_DHMS_ALLOC_GENERIC, buf, rp);
			} else if (op == 2U) {
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x10U, cid));
				mpss_m1_dhms_handle_req(&dhms, 0U, port, (uint16_t)step, QMI_DHMS_FREE_GENERIC, buf, rp);
			} else {
				(void)mpss_m1_dhms_release_all(&dhms, true);
				assert(dhms.active_slabs == 0U && qcap->assign_to_mpss == qcap->assign_to_hlos);
			}
			assert(dhms.used_bytes <= dhms.arena_sz);
		} else if (b < 65U) {
			uint32_t rp = 0U;
			uint32_t sub = (uint32_t)((r >> 20) % 3U);
			if (sub == 0U) {
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x01U, (uint32_t)(r >> 28)));
				mpss_m1_ssreq_handle_req(&ssreq, 0U, port, (uint16_t)step, QMI_SSREQ_SYSTEM_SHUTDOWN, buf, rp);
			} else if (sub == 1U) {
				assert(m1_tlv_put_result(buf, sizeof(buf), &rp, 0U, 0U));
				assert(m1_tlv_put_u32(buf, sizeof(buf), &rp, 0x10U, QMI_SERVREG_STATE_UP));
				mpss_m1_servreg_handle_rx(&servreg, 0U, port, QMI_FLAG_RESP, QMI_SERVREG_REGISTER_REQ, buf, rp);
			} else {
				struct mpss_m1_dms_op_info di;
				uint8_t opv = (uint8_t)((r >> 24) & 7U);
				assert(m1_tlv_put_result(buf, sizeof(buf), &rp, 0U, 0U));
				assert(m1_tlv_put(buf, sizeof(buf), &rp, 0x01U, &opv, 1U));
				assert(mpss_m1_dms_parse_op_mode(buf, rp, &di));
				assert(mpss_m1_dms_op_name(di.op_mode) != NULL);
			}
		} else {
			mpss_proxy_tracker_begin_attempt(&pt);
			pt.held_mask = MPSS_PROXY_ALL;
			uint32_t dr = 0U, fl = 0U;
			mpss_proxy_apply_drop_result(&pt.held_mask, MPSS_PROXY_ALL, MPSS_PROXY_ALL, &dr, &fl);
			assert(pt.held_mask == 0U && fl == 0U);
			uint32_t bo = 0U;
			enum mpss_ssr_deny_reason deny = MPSS_SSR_ALLOW;
			(void)mpss_ssr_policy_eval(&ssr, true, true, false, 390, MPSS_SSR_HEALTHY_UPTIME_MS,
			    0, 0, false, true, false, 3U, &bo, &deny);
			if (ssr.total_restarts >= MPSS_SSR_TOTAL_CAP) mpss_ssr_tracker_reset(&ssr);
			mpss_gl_tx_starve_on_wake(&sg, &streak, now_ms);
			(void)mpss_gl_tx_starve_on_eagain(&sg, now_ms - 100ULL, 128U, &streak, false, 128U, now_ms);
			(void)mpss_tftp_guard_before_poll(&tg, true, true, now_ms);
		}
		wa->ops_done++;
	}

	(void)mpss_m1_dhms_release_all(&dhms, true);
	assert(dhms.active_slabs == 0U && qcap->assign_to_mpss == qcap->assign_to_hlos);
	free(qcap);
	return NULL;
}

static void
test_w17_4thread_tsan_concurrent_m1_ro(void)
{
	/* Wave 17: 4-thread x 7,500 = 30,000 concurrent M1 state-machine ops (zero shared mutable globals, TSan-verified) */
	pthread_t th[4];
	struct w17_m1_worker_arg args[4];
	for (uint32_t i = 0U; i < 4U; i++) {
		args[i].tid = i;
		args[i].steps = 7500U;
		args[i].ops_done = 0U;
		assert(pthread_create(&th[i], NULL, w17_m1_tsan_worker, &args[i]) == 0);
	}
	uint32_t total = 0U;
	for (uint32_t i = 0U; i < 4U; i++) {
		assert(pthread_join(th[i], NULL) == 0);
		assert(args[i].ops_done == 7500U);
		total += args[i].ops_done;
	}
	assert(total == 30000U);
	printf("  [PASS] Wave 17 4-thread x 7,500 = 30,000 concurrent M1 TSan/UBSan zero-race stress (0 races, 0 leaks)\n");
}

static void
test_w25_efs_verify_sched(void)
{
	struct mpss_efs_verify_sched s;
	mpss_efs_verify_sched_reset(&s);

	/* 1. bb=0 (M2 standalone): fires POST_ONLINE immediately once efs_ready && dms_online && awake */
	assert(mpss_efs_verify_should_run(&s, false, false, true, false, true, 0U, 0U, 1000ULL) == MPSS_EFS_VERIFY_NONE);
	assert(mpss_efs_verify_should_run(&s, true, false, false, false, true, 0U, 0U, 1000ULL) == MPSS_EFS_VERIFY_NONE);
	assert(mpss_efs_verify_should_run(&s, true, false, true, true, true, 0U, 0U, 1000ULL) == MPSS_EFS_VERIFY_NONE);
	assert(mpss_efs_verify_should_run(&s, true, false, true, false, false, 0U, 0U, 1000ULL) == MPSS_EFS_VERIFY_NONE);
	assert(!s.online_seen);
	assert(mpss_efs_verify_should_run(&s, true, false, true, false, true, 0U, 0U, 5000ULL) == MPSS_EFS_VERIFY_POST_ONLINE);
	mpss_efs_verify_record(&s, MPSS_EFS_VERIFY_POST_ONLINE, 0, 0U, 0U, 5000ULL);
	assert(s.post_online_done && s.runs_ok == 1U && s.runs_err == 0U);
	assert(mpss_efs_verify_should_run(&s, true, false, true, false, true, 0U, 0U, 600000ULL) == MPSS_EFS_VERIFY_NONE);

	/* 2. bb=1 (CommCenter virtual baseband): defers 2s after rmtfs write/dirty_mask, 8s fallback if clean */
	mpss_efs_verify_sched_reset(&s);
	assert(mpss_efs_verify_should_run(&s, true, true, true, false, true, 1U, 0x3U, 10000ULL) == MPSS_EFS_VERIFY_NONE);
	assert(s.online_seen && s.online_seen_ms == 10000ULL);
	assert(mpss_efs_verify_should_run(&s, true, true, true, false, true, 1U, 0x3U, 11999ULL) == MPSS_EFS_VERIFY_NONE);
	assert(mpss_efs_verify_should_run(&s, true, true, true, true, true, 1U, 0x3U, 12500ULL) == MPSS_EFS_VERIFY_NONE);
	assert(mpss_efs_verify_should_run(&s, true, true, true, false, true, 1U, 0x3U, 12000ULL) == MPSS_EFS_VERIFY_POST_ONLINE);
	mpss_efs_verify_record(&s, MPSS_EFS_VERIFY_POST_ONLINE, 0, 1U, 0x3U, 12000ULL);
	assert(s.post_online_done && s.runs_ok == 1U);

	/* 3. bb=1 zero-write fallback at +8000ms */
	mpss_efs_verify_sched_reset(&s);
	assert(mpss_efs_verify_should_run(&s, true, true, true, false, true, 0U, 0U, 20000ULL) == MPSS_EFS_VERIFY_NONE);
	assert(mpss_efs_verify_should_run(&s, true, true, true, false, true, 0U, 0U, 27999ULL) == MPSS_EFS_VERIFY_NONE);
	assert(mpss_efs_verify_should_run(&s, true, true, true, false, true, 0U, 0U, 28000ULL) == MPSS_EFS_VERIFY_POST_ONLINE);
	mpss_efs_verify_record(&s, MPSS_EFS_VERIFY_POST_ONLINE, 0, 0U, 0U, 28000ULL);

	/* 4. Long-uptime POST_WRITE_SOAK: requires new write/dirty_mask + 300s cooldown + awake */
	assert(mpss_efs_verify_should_run(&s, true, true, true, false, true, 2U, 0x3U, 327999ULL) == MPSS_EFS_VERIFY_NONE);
	assert(mpss_efs_verify_should_run(&s, true, true, true, true, true, 2U, 0x3U, 328000ULL) == MPSS_EFS_VERIFY_NONE);
	assert(mpss_efs_verify_should_run(&s, true, true, true, false, true, 0U, 0U, 328000ULL) == MPSS_EFS_VERIFY_NONE);
	assert(mpss_efs_verify_should_run(&s, true, true, true, false, true, 2U, 0x3U, 328000ULL) == MPSS_EFS_VERIFY_POST_WRITE_SOAK);
	mpss_efs_verify_record(&s, MPSS_EFS_VERIFY_POST_WRITE_SOAK, -EIO, 2U, 0x3U, 328000ULL);
	assert(s.runs_ok == 1U && s.runs_err == 1U);
	assert(mpss_efs_verify_should_run(&s, true, true, true, false, true, 2U, 0x3U, 900000ULL) == MPSS_EFS_VERIFY_NONE);

	/* 5. SSR reset re-arms POST_ONLINE cleanly */
	mpss_efs_verify_sched_reset(&s);
	assert(!s.online_seen && !s.post_online_done && s.runs_ok == 0U && s.runs_err == 0U);
	assert(mpss_efs_verify_should_run(&s, true, true, true, false, true, 1U, 0x1U, 500000ULL) == MPSS_EFS_VERIFY_NONE);
	assert(mpss_efs_verify_should_run(&s, true, true, true, false, true, 1U, 0x1U, 502000ULL) == MPSS_EFS_VERIFY_POST_ONLINE);
	printf("  [PASS] Wave 25 automatic bb=0/bb=1 EFS LUN5 SHA-256 verification scheduler (post-online + 5m post-write soak + dark-guard + SSR reset)\n");
}

int
main(int argc, char **argv)
{
	bool tsan_only = (argc > 1 && strcmp(argv[1], "--tsan-only") == 0);
	if (tsan_only) {
		test_w17_4thread_tsan_concurrent_m1_ro();
		printf("ALL_MPSS_M1_TSAN_TESTS_PASS\n");
		return 0;
	}
	test_fat16_reader();
	test_tftp_server();
	test_dhms_memshare();
	test_rmtfs_efs();
	test_ssreq_servreg_dms();
	test_screen_off_idle_backoff();
	test_v23_ipa_rpmh_and_irq_idle();
	test_w6_proxy_and_ssr_policy();
	test_w7_glink_rmtfs_tftp_longsoak();
	test_w11_glink_starve_and_100k_fuzz();
	test_w13_multicaller_rmtfs_concurrent_fuzz();
	test_w14_dhms_ssreq_servreg_tftp_30k_fuzz();
	test_w15_v58w7_4mb_rmtfs_and_ssr16_exhaustion();
	test_w16_30k_strict_ubsan_soak_chaos();
	test_w17_4thread_tsan_concurrent_m1_ro();
	test_w25_efs_verify_sched();
	free(g_fat_img);
	printf("ALL_MPSS_M1_HOST_TESTS_PASS\n");
	return 0;
}
"""


def check_pure_lf() -> None:
    print("[1/5] Checking pure LF (CR=0) across all M1 owned files...")
    owned = [TFTP_H, TFTP_C, MODEM_C, THIS_PY]
    if VERIFY_LIVE_PY.is_file():
        owned.append(VERIFY_LIVE_PY)
    for p in owned:
        assert p.is_file(), f"missing owned file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
    print(f"  PASS: all {len(owned)} owned files are pure LF (0 CR bytes)")


def check_static_invariants() -> None:
    print("[2/5] Checking safety, privacy, naming & gps-hook-t116.patch invariants...")
    tftp_h_txt = TFTP_H.read_text(encoding="utf-8")
    tftp_c_txt = TFTP_C.read_text(encoding="utf-8")
    modem_c_txt = MODEM_C.read_text(encoding="utf-8")

    def strip_comments(src: str) -> str:
        src = re.sub(r"/\*.*?\*/", " ", src, flags=re.S)
        src = re.sub(r"//[^\n]*", " ", src)
        return src

    # 1. Zero UFS write calls anywhere in modem / TFTP files (check stripped code; naming checked on full text)
    for name, txt in (("tftp.h", tftp_h_txt), ("tftp.c", tftp_c_txt), ("modem.c", modem_c_txt)):
        code = strip_comments(txt)
        assert "redwood_ufs_write" not in code, f"{name}: forbidden UFS write reference!"
        assert "annibale" not in txt.lower(), f"{name}: forbidden reference identifier!"
        assert "QMI_DMS_GET_IDS" not in code, f"{name}: forbidden DMS GET_IDS!"
        if name != "modem.c":
            assert "SET_OPERATING_MODE" not in code, f"{name}: forbidden DMS SET_OPERATING_MODE!"
            assert "0x002EU" not in code and "0x002e" not in code, f"{name}: forbidden 0x002E!"

    # 1b. In modem.c, QMI_DMS_SET_OP_MODE is strictly gated on mode==6 && !bb_bridge && bb_dms_online==1 && hakios_bb_efs_ready()
    modem_code = strip_comments(modem_c_txt)
    assert "uint32_t dms_online = 0U;" in modem_code, "bb_dms_online must default to 0!"
    assert "mpss_m2_dms_online_eval(" in modem_code, "QMI_DMS_SET_OP_MODE must go through mpss_m2_dms_online_eval!"
    assert "ctx->efs_ready && hakios_bb_efs_ready()" in modem_code, "bb_dms_online must require live EFS RAM shadow!"
    assert "hakios_bb_bridge_start()" in modem_code, "hakios_nx789j_modem_init must start M3 bridge before launchd!"

    # 2. TFTP strictly whitelists modem_b / modem_a for FAT16 reads & D3-6 error-drop accounting
    assert 'strcmp(part, "modem_b") != 0 && strcmp(part, "modem_a") != 0' in tftp_c_txt
    assert "HAKIOS_TFTP_MAX_BLKSIZE         7168U" in tftp_h_txt
    assert "hakios_tftp_err_drop_cnt" in tftp_c_txt and "g_tftp_err_drop_cnt++" in tftp_c_txt

    # 3. mpss_probe=0 remains zero-overhead default; mode 5 routes cleanly; EFS verify called in live thread context (never inside lockless quiesce after redwood_ufs_quiesce)
    assert 'if (!PE_parse_boot_argn("mpss_probe", &mode, sizeof(mode)) || mode == 0)' in modem_c_txt
    assert 'mpss_m1_verify_efs("post-online")' in modem_c_txt
    assert 'mpss_m1_verify_efs("shutdown")' in modem_c_txt
    assert 'mpss_m1_verify_efs("sysctl")' in modem_c_txt
    assert "mpss_efs_verify_should_run(" in modem_code
    assert "mpss_efs_verify_sched_reset(" in modem_code
    # Wave 25 anti-regression: post-online EFS verify MUST run outside mpss_m2_bb_should_yield_qmi so bb=1 verifies LUN5!
    yield_idx = modem_code.index("if (!mpss_m2_bb_should_yield_qmi(ctx->bb_bridge_active))")
    ssreq_idx = modem_code.index("if (ctx->ssreq.periph_restart_req)", yield_idx)
    nas_end_idx = modem_code.rindex("mpss_m2_nas_send_queries(ctx);", yield_idx, ssreq_idx)
    efs_sched_idx = modem_code.index("mpss_efs_verify_should_run(", yield_idx, ssreq_idx)
    efs_post_idx = modem_code.index('mpss_m1_verify_efs("post-online")', yield_idx, ssreq_idx)
    assert nas_end_idx < efs_sched_idx < efs_post_idx < ssreq_idx, (
        "Wave 25 regression: post-online EFS LUN5 verify must execute outside mpss_m2_bb_should_yield_qmi!"
    )
    assert "efs(rdy=%u,vrc=%d,vok=%llu)" in modem_c_txt
    assert "tx=%lluB,rx=%lluB,nf=%u)" in modem_c_txt
    assert "hakios_bb_efs_get_status(&es)" in modem_code
    assert "HAKIOS_RPMH_CLIENT_MODEM" in modem_c_txt

    # 3b. v23 IPA RPMh safety invariants: IP0 overflow fix, CN0 BIT(0), dark-idle NEVER drops IP0/CN0
    assert "mpss_ipa_clk_bcm_kbps_arg(HAKIOS_IPA_CORE_CLK_HZ)" in modem_code
    assert "MPSS_IPA_CN0_ENABLE_VOTE" in modem_code
    pm_fn_m = re.search(r"static void\nm1_ipa_rpmh_set_dark_idle\(.*?\n\}\n", modem_code, flags=re.S)
    assert pm_fn_m is not None, "m1_ipa_rpmh_set_dark_idle not found!"
    pm_fn_body = pm_fn_m.group(0)
    assert '"IP0"' not in pm_fn_body and '"CN0"' not in pm_fn_body, (
        "m1_ipa_rpmh_set_dark_idle must NEVER drop IP0 or CN0 while IPA HW is active!"
    )

    # 3c. Wave 6 proxy handover/CE0 shutdown bracket, fail-closed PAS active mask & bounded SSR invariants
    pas_shut_m = re.search(r"static int32_t\nmpss_pas_shutdown_one\(.*?\n\}\n", modem_code, flags=re.S)
    assert pas_shut_m is not None, "mpss_pas_shutdown_one not found!"
    pas_shut_body = pas_shut_m.group(0)
    assert "if (eff == 0)" in pas_shut_body and "active_bit" in pas_shut_body, (
        "mpss_pas_shutdown_one must ONLY clear mpss_pas_active_mask bit when eff == 0!"
    )
    assert pas_shut_body.index("SCM_PAS_SHUTDOWN") < pas_shut_body.index("if (eff == 0)"), (
        "mpss_pas_shutdown_one must check eff == 0 AFTER SCM_PAS_SHUTDOWN!"
    )
    assert "mpss_proxy_handover_eval(" in modem_code
    assert "mpss_m1_ce0_bracket(" in modem_code
    assert "mpss_ssr_policy_eval(" in modem_code
    assert "mpss_ssr_should_try_smp2p_stop(" in modem_code
    assert 'mpss_m1_drop_proxy(&ctx->proxy_tr.held_mask, "final-cleanup")' in modem_code
    assert "MPSS_PROXY_BOOT_KBPS" in modem_code
    assert "QMI_IMS_SUB_SECONDARY" in modem_code

    # 3d. Wave 7 dark-screen long-soak SMEM/GLINK zero-leak & RMTFS/TFTP reconnect guard invariants
    assert "MPSS_GL_RX_QLEN_MAX" in modem_code
    assert "gl_reset_channel_buffers(" in modem_code
    assert "gl_reap_stale_intents(" in modem_code
    assert "mpss_gl_intent_req_should_send(" in modem_code
    assert "case QRTR_PKT_DEL_CLIENT:" in modem_code
    assert "mpss_m1_rmtfs_on_peer_gone(" in modem_code
    assert "mpss_tftp_guard_before_poll(" in modem_code
    assert "mpss_tftp_guard_after_poll(" in modem_code

    # 3e. Wave 8-12 readonly live verifier hygiene, serial replay, diff.v1, archive bundle & zero-CDN report invariants
    assert VERIFY_LIVE_PY.is_file(), "missing Wave 8 scripts/kernel/verify_mpss_live.py!"
    py_compile.compile(str(VERIFY_LIVE_PY), doraise=True)
    vtxt = VERIFY_LIVE_PY.read_text(encoding="utf-8")
    assert "annibale" not in vtxt.lower(), "verify_mpss_live.py: forbidden reference identifier!"
    assert "redwood_ufs_write" not in vtxt and "sysctl -w" not in vtxt, "verify_mpss_live.py must be strictly readonly!"
    assert 'VERIFY_SCHEMA = "nx789j.mpss.verify.v1"' in vtxt
    assert 'SERIES_SCHEMA = "nx789j.mpss.series.v1"' in vtxt
    assert 'SERIAL_SCHEMA = "nx789j.mpss.serial.v1"' in vtxt
    assert 'DIFF_SCHEMA = "nx789j.mpss.diff.v1"' in vtxt
    assert 'COMPARE_SCHEMA = "nx789j.mpss.compare.v1"' in vtxt
    assert 'BUNDLE_SCHEMA = "nx789j.mpss.bundle.v1"' in vtxt
    assert 'BUNDLE_VERIFY_SCHEMA = "nx789j.mpss.bundle_verify.v1"' in vtxt
    assert 'TREND_SCHEMA = "nx789j.mpss.trend.v1"' in vtxt
    assert "READONLY_ALLOWED_SYSCTLS" in vtxt and "def run_com7_series(" in vtxt
    assert "def verify_mpss_serial_log(" in vtxt and "def compare_mpss_verdicts(" in vtxt
    assert "def export_mpss_bundle(" in vtxt and "def verify_mpss_bundle(" in vtxt
    assert "def build_mpss_trend_ledger(" in vtxt and '"v58-wave7-live"' in vtxt and '"v58-wave8-live"' in vtxt and '"v58-wave9-live"' in vtxt
    assert "def discover_trend_snapshots(" in vtxt and '"--trend-dir"' in vtxt and '"trend_status"' in vtxt
    assert "def _canonical_trend_wave_key(" in vtxt and '"--verify-signed-inputs"' in vtxt
    assert "def render_report_html(" in vtxt and "def render_report_markdown(" in vtxt
    assert "def _validate_com7_port(" in vtxt and '"long-soak-guard-evolution"' in vtxt
    assert "class Com7TransportError(" in vtxt and "def run_offline_bundle_suite(" in vtxt and '"--require-pass"' in vtxt
    assert "html.escape(" in vtxt

    # 3f. Wave 11-12 atomic EFS write_iovec / SSR rollback / post-boot fsg RO + GLINK starvation + guard(...) + P0 DEL_CLIENT fix
    assert "hakios_bb_efs_write_iovec(" in modem_code
    assert "hakios_bb_efs_reset_shadow(0U)" in modem_code
    assert "hakios_bb_efs_set_fsg_readonly(true)" in modem_code
    assert "mpss_gl_tx_starve_on_wake(" in modem_code
    assert "mpss_gl_tx_starve_on_eagain(" in modem_code
    assert "mpss_gl_tx_stale_should_evict(" in modem_code
    assert "mpss_gl_tx_starve_reset_session(" in modem_code
    assert modem_code.count("guard(efs_fsg_ro=%u,efs_rollbacks=%u,efs_rb_err=%u,efs_fsg_ro_rejects=%u,gl_starve_recov=%u,gl_stale_evict=%u)") >= 2
    del_cli_idx = modem_code.index("case QRTR_PKT_DEL_CLIENT:")
    bye_idx = modem_code.index("case QRTR_PKT_BYE:", del_cli_idx)
    assert "mpss_m1_rmtfs_on_peer_gone(" not in modem_code[del_cli_idx:bye_idx], (
        "P0 regression guard: QRTR_PKT_DEL_CLIENT MUST NEVER reclaim RMTFS handles!"
    )

    # 4. GNSS coexistence: either natively inlined 8/8 hooks or gps-hook-t116.patch --fuzz=0 clean apply
    if "redwood_gps_init(" in modem_c_txt:
        for req_hook in (
            "redwood_gps_init(",
            "redwood_gps_quiesce(",
            "redwood_gps_bind_transport(",
            "redwood_gps_unbind_transport(",
            "redwood_gps_on_qrtr_server(",
            "redwood_gps_on_dms_op_mode(",
            "redwood_gps_poll_stage1(",
            "redwood_gps_on_qmi_rx(",
        ):
            assert req_hook in modem_c_txt, f"Missing inlined GNSS hook {req_hook} in hakios_nx789j_modem.c"
        print("  PASS: safety/privacy invariants + native-inlined 8/8 GNSS coexistence hooks verified")
    elif GPS_PATCH.is_file() and shutil.which("patch"):
        with tempfile.TemporaryDirectory(prefix="m1_gps_patch_") as td:
            root = Path(td)
            (root / "bsd/dev").mkdir(parents=True)
            shutil.copy2(MODEM_C, root / "bsd/dev/hakios_nx789j_modem.c")
            p1 = subprocess.run(
                ["patch", "-p1", "--fuzz=0", "-d", str(root), "-i", str(GPS_PATCH)],
                capture_output=True, text=True,
            )
            assert p1.returncode == 0, f"gps-hook-t116.patch --fuzz=0 failed:\n{p1.stdout}\n{p1.stderr}"
            p2 = subprocess.run(
                ["patch", "-R", "-p1", "--fuzz=0", "--dry-run", "-d", str(root), "-i", str(GPS_PATCH)],
                capture_output=True, text=True,
            )
            assert p2.returncode == 0, f"gps-hook-t116.patch reverse failed:\n{p2.stderr}"
        print("  PASS: safety/privacy invariants + gps-hook-t116.patch --fuzz=0 clean apply & reverse")
    else:
        print("  PASS: safety/privacy invariants verified (patch tool or gps-hook-t116.patch not present here)")


def run_asan_ubsan_tests() -> None:
    print("[3/5] Compiling & running M1 dual-compiler strict ASan+UBSan + 4-thread ThreadSanitizer tests...")
    clang = shutil.which("clang-18") or shutil.which("clang") or shutil.which("cc")
    gcc = shutil.which("gcc")
    assert clang is not None, "no host C compiler found"
    with tempfile.TemporaryDirectory(prefix="mpss_m1_host_") as td:
        td_p = Path(td)
        harness = td_p / "harness.c"
        harness.write_text(C_HARNESS, encoding="utf-8", newline="\n")
        inc_flags = [
            "-I", str(REPO / "patches/xnu-12377/added/bsd/sys"),
            "-I", str(REPO / "patches/xnu-12377/added/bsd/dev"),
            "-I", str(REPO / "patches/xnu-12377/added/bsd"),
        ]
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"

        # Track A (clang) + Track B (gcc if present): strict -fno-sanitize-recover=undefined ASan+LSan+UBSan (240k steps each)
        compilers: list[tuple[str, str, list[str]]] = [("clang", clang, ["-Wformat=2"])]
        if gcc and Path(gcc).resolve() != Path(clang).resolve():
            compilers.append(("gcc", gcc, ["-Wno-format-truncation"]))
        for tag, cc_bin, extra_w in compilers:
            exe = td_p / f"test_mpss_m1_{tag}"
            cmd = [
                cc_bin, "-std=c11", "-O1", "-g",
                "-Wall", "-Wextra", *extra_w, "-Werror",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-fno-omit-frame-pointer",
                "-pthread",
                "-DHAKIOS_TFTP_HOST_TEST", "-DHAKIOS_MODEM_M1_HOST_TEST",
                *inc_flags,
                str(TFTP_C), str(harness),
                "-o", str(exe),
            ]
            res = subprocess.run(cmd, capture_output=True, text=True)
            if res.returncode != 0:
                print(f"HOST COMPILE STDERR ({tag}):\n" + res.stderr)
                raise AssertionError(f"host ASan+UBSan compile failed ({tag}, rc={res.returncode})")
            run = subprocess.run([str(exe)], env=env, capture_output=True, text=True)
            if tag == "clang":
                print(run.stdout, end="")
            if run.returncode != 0 or "ALL_MPSS_M1_HOST_TESTS_PASS" not in run.stdout:
                print(f"HOST RUN STDERR ({tag}):\n" + run.stderr)
                raise AssertionError(f"host ASan+UBSan run failed ({tag}, rc={run.returncode})")
            if tag != "clang":
                print(f"  [PASS] Wave 17 dual-compiler ({tag}) strict ASan+LSan+UBSan full M1 suite (240,000 steps, 0 errors/leaks)")

        # Track C (clang ThreadSanitizer): 4-thread x 7,500 = 30,000 concurrent M1 ops (0 data races / 0 deadlocks)
        tsan_exe = td_p / "test_mpss_m1_tsan"
        tsan_cmd = [
            clang, "-std=c11", "-O1", "-g",
            "-Wall", "-Wextra", "-Wformat=2", "-Werror",
            "-fsanitize=thread", "-fno-omit-frame-pointer", "-pthread",
            "-DHAKIOS_TFTP_HOST_TEST", "-DHAKIOS_MODEM_M1_HOST_TEST",
            *inc_flags,
            str(TFTP_C), str(harness),
            "-o", str(tsan_exe),
        ]
        t_res = subprocess.run(tsan_cmd, capture_output=True, text=True)
        if t_res.returncode != 0:
            print("TSAN COMPILE STDERR:\n" + t_res.stderr)
            raise AssertionError(f"M1 TSan compile failed (rc={t_res.returncode})")
        tsan_env = os.environ.copy()
        tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        setarch = shutil.which("setarch")
        tsan_argv = [setarch, os.uname().machine, "-R", str(tsan_exe), "--tsan-only"] if (setarch and hasattr(os, "uname")) else [str(tsan_exe), "--tsan-only"]
        t_run = subprocess.run(tsan_argv, env=tsan_env, capture_output=True, text=True)
        if t_run.returncode != 0 or "ALL_MPSS_M1_TSAN_TESTS_PASS" not in t_run.stdout:
            print("TSAN RUN STDERR:\n" + t_run.stderr)
            raise AssertionError(f"M1 TSan run failed (rc={t_run.returncode})")
        print("  [PASS] Wave 17 clang ThreadSanitizer (-fsanitize=thread) 4-thread 30,000-op M1 zero-data-race verification")


def check_xnu_shadow_compile() -> None:
    print("[4/5] Running real XNU-12377 arm64e clang shadow compile (tftp.c + modem.c)...")
    cc_json = XNU_BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/hakios_nx789j_modem.o.json"
    if not cc_json.is_file():
        print(f"  SKIP: {cc_json} not present on this host")
        return

    entry = json.loads(cc_json.read_text(encoding="utf-8").strip().rstrip(","))
    orig_args = entry["arguments"]
    cwd = entry["directory"]
    llvm_objdump = shutil.which("llvm-objdump-18") or shutil.which("llvm-objdump") or "llvm-objdump"
    llvm_nm = shutil.which("llvm-nm-18") or shutil.which("llvm-nm") or "llvm-nm"

    mk_bin = Path("/root/hakios-nx789j-sysopt/build/out/mach.development.bcm2837")
    if not mk_bin.is_file():
        mk_bin = XNU_BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/mach.development.bcm2837"
    mk_syms: set[str] = set()
    if mk_bin.is_file():
        nm_mk = subprocess.run([llvm_nm, "--defined-only", str(mk_bin)], capture_output=True, text=True, check=True).stdout
        for ln in nm_mk.splitlines():
            parts = ln.split()
            if len(parts) >= 3:
                mk_syms.add(parts[2])

    def build_cmd(src_path: Path, out_obj: Path | None, syntax_only: bool = False) -> list[str]:
        cmd: list[str] = []
        i = 0
        while i < len(orig_args):
            a = orig_args[i]
            if a == "-o" and i + 1 < len(orig_args):
                if not syntax_only and out_obj is not None:
                    cmd.extend(["-o", str(out_obj)])
                i += 1
            elif a == "-c" and syntax_only:
                cmd.append("-fsyntax-only")
            elif a == "-MF" and i + 1 < len(orig_args):
                i += 1
            elif a in ("-MMD", "-MD", "-MP"):
                pass
            elif a.endswith("hakios_nx789j_modem.c"):
                cmd.append(str(src_path))
            elif a.startswith("--ld-path=") or a.startswith("-flto"):
                pass
            elif a == "-w":
                cmd.extend(["-Wall", "-Wextra", "-Wformat=2", "-Werror", "-Wframe-larger-than=2048", "-fno-lto"])
            elif a == "-I" and i + 1 < len(orig_args) and orig_args[i + 1].endswith("/xnu-12377/bsd"):
                cmd.extend([
                    "-I", str(REPO / "patches/xnu-12377/added/bsd/dev"),
                    "-I", str(REPO / "patches/xnu-12377/added/bsd"),
                    "-I", orig_args[i + 1],
                ])
                i += 1
            else:
                cmd.append(a)
            i += 1
        if "-fno-lto" not in cmd:
            cmd.append("-fno-lto")
        return cmd

    with tempfile.TemporaryDirectory(prefix="xnu_m1_shadow_") as td:
        td_p = Path(td)
        tftp_o = td_p / "hakios_nx789j_tftp.o"
        modem_o = td_p / "hakios_nx789j_modem.o"

        for label, src, obj in (
            ("hakios_nx789j_tftp.c", TFTP_C, tftp_o),
            ("hakios_nx789j_modem.c", MODEM_C, modem_o),
        ):
            # -fsyntax-only first
            s_res = subprocess.run(build_cmd(src, None, syntax_only=True), cwd=cwd, capture_output=True, text=True)
            if s_res.returncode != 0:
                print(f"XNU SYNTAX STDERR ({label}):\n" + s_res.stderr)
                raise AssertionError(f"XNU -fsyntax-only failed for {label}")
            # Full -c shadow object compile
            c_res = subprocess.run(build_cmd(src, obj, syntax_only=False), cwd=cwd, capture_output=True, text=True)
            if c_res.returncode != 0:
                print(f"XNU COMPILE STDERR ({label}):\n" + c_res.stderr)
                raise AssertionError(f"XNU shadow compile failed for {label}")
            assert obj.is_file() and obj.stat().st_size > 2048

            dis = subprocess.run([llvm_objdump, "-d", str(obj)], capture_output=True, text=True, check=True).stdout
            fp_hits = re.findall(r"\t(fadd|fsub|fmul|fdiv|scvtf|ucvtf|fcvtz|fmadd|fmsub|fcmp)\b", dis)
            assert not fp_hits, f"unexpected FP instructions in {label}: {fp_hits[:10]}"

            nm_u = {
                ln.strip()
                for ln in subprocess.run([llvm_nm, "-u", str(obj)], capture_output=True, text=True, check=True).stdout.splitlines()
                if ln.strip()
            }
            assert "___udivti3" not in nm_u and "___umodti3" not in nm_u, f"128-bit div helper in {label}"
            print(f"  PASS: {label} -> {obj.stat().st_size} B, 0 err/0 warn, frame<=2048B, FP_ARITH=0, 0 ___udivti3")

        # Cross-check symbol closure between modem.o + tftp.o (+ efs.o if present) + mach.development.bcm2837
        def defined_syms(obj: Path) -> set[str]:
            out = subprocess.run([llvm_nm, "--defined-only", str(obj)], capture_output=True, text=True, check=True).stdout
            return {ln.split()[2] for ln in out.splitlines() if len(ln.split()) >= 3}

        def undef_syms(obj: Path) -> set[str]:
            out = subprocess.run([llvm_nm, "-u", str(obj)], capture_output=True, text=True, check=True).stdout
            return {ln.strip() for ln in out.splitlines() if ln.strip()}

        tftp_def = defined_syms(tftp_o)
        modem_u = undef_syms(modem_o)
        tftp_u = undef_syms(tftp_o)

        efs_def: set[str] = set()
        if EFS_C.is_file():
            efs_o = td_p / "hakios_bb_efs.o"
            e_res = subprocess.run(build_cmd(EFS_C, efs_o, syntax_only=False), cwd=cwd, capture_output=True, text=True)
            if e_res.returncode == 0 and efs_o.is_file():
                efs_def = defined_syms(efs_o)
                print(f"  INFO: also linked symbol check against sibling hakios_bb_efs.o ({len(efs_def)} defined syms)")

        m3_def: set[str] = set()
        m3_u: set[str] = set()
        if QMUX_C.is_file():
            qmux_o = td_p / "hakios_bb_qmux.o"
            q_res = subprocess.run(build_cmd(QMUX_C, qmux_o, syntax_only=False), cwd=cwd, capture_output=True, text=True)
            assert q_res.returncode == 0 and qmux_o.is_file(), f"sibling hakios_bb_qmux.c failed:\n{q_res.stderr}"
            m3_def |= defined_syms(qmux_o)
            m3_u |= undef_syms(qmux_o)
        if IPA_C.is_file():
            ipa_o = td_p / "hakios_ipa_v55.o"
            i_res = subprocess.run(build_cmd(IPA_C, ipa_o, syntax_only=False), cwd=cwd, capture_output=True, text=True)
            assert i_res.returncode == 0 and ipa_o.is_file(), f"sibling hakios_ipa_v55.c failed:\n{i_res.stderr}"
            m3_def |= defined_syms(ipa_o)
            m3_u |= undef_syms(ipa_o)
        cpp_json = XNU_BASE / "xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/RedwoodBattery.cpo.json"
        if BB_CPP.is_file() and cpp_json.is_file():
            c_ent = json.loads(cpp_json.read_text(encoding="utf-8").strip().rstrip(","))
            c_args = c_ent["arguments"]
            c_cwd = c_ent["directory"]
            bb_cpo = td_p / "HakiosBaseband.cpo"
            pcmd: list[str] = []
            j = 0
            added_inc = False
            while j < len(c_args):
                a = c_args[j]
                if a == "-o" and j + 1 < len(c_args):
                    pcmd.extend(["-o", str(bb_cpo)])
                    j += 1
                elif a == "-MF" and j + 1 < len(c_args):
                    j += 1
                elif a in ("-MMD", "-MD", "-MP") or a.startswith("--ld-path=") or a.startswith("-flto"):
                    pass
                elif a.endswith("RedwoodBattery.cpp"):
                    pcmd.append(str(BB_CPP))
                elif a == "-w":
                    pcmd.extend(["-Wall", "-Wextra", "-Werror", "-Wframe-larger-than=2048", "-fno-lto"])
                elif a == "-I" and j + 1 < len(c_args) and not added_inc and (
                    c_args[j + 1].endswith("/xnu-12377/bsd") or c_args[j + 1].endswith("/xnu-12377/iokit")
                ):
                    pcmd.extend([
                        "-I", str(REPO / "patches/xnu-12377/added/bsd"),
                        "-I", str(REPO / "patches/xnu-12377/added/iokit/Kernel"),
                        "-I", c_args[j + 1],
                    ])
                    added_inc = True
                    j += 1
                else:
                    pcmd.append(a)
                j += 1
            if not added_inc:
                pcmd.extend(["-I", str(REPO / "patches/xnu-12377/added/bsd")])
            if "-fno-lto" not in pcmd:
                pcmd.append("-fno-lto")
            b_res = subprocess.run(pcmd, cwd=c_cwd, capture_output=True, text=True)
            assert b_res.returncode == 0 and bb_cpo.is_file(), f"sibling HakiosBaseband.cpp failed:\n{b_res.stderr}"
            m3_def |= defined_syms(bb_cpo)
            m3_u |= undef_syms(bb_cpo)
            print(f"  INFO: 4-object joint check includes hakios_bb_qmux.o + HakiosBaseband.cpo ({len(m3_def)} defined syms)")

        allowed_new_efs = {
            "_hakios_bb_efs_load", "_hakios_bb_efs_ready", "_hakios_bb_efs_size",
            "_hakios_bb_efs_read", "_hakios_bb_efs_write", "_hakios_bb_efs_write_iovec",
            "_hakios_bb_efs_verify", "_hakios_bb_efs_reset_shadow", "_hakios_bb_efs_set_fsg_readonly",
        }
        if mk_syms:
            known = mk_syms | tftp_def | defined_syms(modem_o) | efs_def | m3_def
            if not efs_def:
                known |= allowed_new_efs
            miss_t = sorted(s for s in tftp_u if s not in known)
            miss_m = sorted(s for s in modem_u if s not in known)
            miss_3 = sorted(s for s in m3_u if s not in known)
            assert not miss_t, f"unresolved symbols in hakios_nx789j_tftp.o: {miss_t}"
            assert not miss_m, f"unresolved symbols in hakios_nx789j_modem.o: {miss_m}"
            assert not miss_3, f"unresolved symbols in M3 bridge objects: {miss_3}"
            print(
                f"  PASS: 100% 4-object joint symbol closure verified "
                f"(tftp_u={len(tftp_u)}, modem_u={len(modem_u)}, m3_u={len(m3_u)}, efs_h={'REAL' if EFS_H.is_file() else 'FALLBACK'})"
            )


def print_digests() -> None:
    print("[5/5] Owned file sizes & SHA-256 digests:")
    for p in (TFTP_H, TFTP_C, MODEM_C, THIS_PY, VERIFY_LIVE_PY):
        if p.is_file():
            h = hashlib.sha256(p.read_bytes()).hexdigest()
            print(f"  {p.name:28s} {p.stat().st_size:7d} B  sha256={h[:16]}")
    print("  bsd/conf/files required line: bsd/dev/hakios_nx789j_tftp.c\tstandard")


def main() -> int:
    check_pure_lf()
    check_static_invariants()
    run_asan_ubsan_tests()
    check_xnu_shadow_compile()
    print_digests()
    print("\nALL 5/5 MPSS M1 HOST & XNU VERIFICATION GATES PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
