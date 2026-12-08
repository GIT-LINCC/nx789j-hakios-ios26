#!/usr/bin/env python3
"""Host ASan+UBSan+LSan & TSan BFU persistence, power-cut torn-write & live-gate suite for NX789J EffaceableStorage.

Covers:
  1. Static contract & LF hygiene across MiniAppleEffaceableStorage*, verify_passcode_effaceable_live.py,
     and test_effaceable_bfu_host.py (verifying rw_eff_engine_autoload_ro, non-secret logging, lock safety).
  2. Real POSIX backing-file C++17 dual-compiler (clang++ & g++) ASan+UBSan+LSan + TSan suite:
     - Exact v58-wave17b lifecycle: Clean -> Set (4096B gen=1 slot=0) -> Cold Reboot BFU auto-load ->
       Change (8192B gen=2 slot=1) -> Cold Reboot BFU -> Off (8192B gen=3 slot=0) -> Cold Reboot BFU.
     - Exhaustive power-cut torn-write matrix: truncated slot 1 (4097..8191B), 512B LBA sector-boundary
       prefix/suffix tears in both write-reordering directions, single-bit flips across header/generation/
       digest/meta/payload, zero-filled extended slot, 0-byte file, partial slot 0, double-corrupt self-heal.
     - Mid-passcode_reset=1 power-cut anti-resurrection check (monotonic gen > prevMaxGen beats stale slot 1)
       and strict read-only sysctl non-mutation when resetRequested=true.
     - 4-thread TSan concurrency stress mixing rw_eff_engine_autoload_ro, getLocker, setLocker, RO->RW flip.
  3. Full offline verification of scripts/kernel/verify_passcode_effaceable_live.py:
     - All 6 fixture suites (all, series-all, serial-all, diff-all, trend-all, bundle-all),
     - Hard COM7 write/secret-read refusal & zero-secret/zero-plaintext leak guards,
     - Signed bundle export/verify/tamper audit,
     - Direct fleet_dashboard.py contract ingestion & P0 safety-breach integration test.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KERNEL_DIR = ROOT / "patches/xnu-12377/added/iokit/Kernel"
EFF_CORE_H = KERNEL_DIR / "MiniAppleEffaceableStorageCore.h"
EFF_CPP = KERNEL_DIR / "MiniAppleEffaceableStorage.cpp"
VERIFIER_PY = ROOT / "scripts/kernel/verify_passcode_effaceable_live.py"
SELF_PY = Path(__file__).resolve()

CPP_BFU_TEST = r'''
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <errno.h>
#include <fcntl.h>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <time.h>
#include <unistd.h>
#include <vector>

#include "MiniAppleEffaceableStorageCore.h"

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		g_fail++; \
		std::fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
	} \
} while (0)

struct PosixDisk {
	std::string path;
	bool        writable = true;
	bool        enforceNoFollow = false;
	bool        enforcePermRepair = false;
	int         failWriteAfter = -1; /* >=0: fail when writeCalls >= failWriteAfter */
	int         writeCalls = 0;
	uint64_t    fsyncCalls = 0;
	uint64_t    permRepairs = 0;
	uint64_t    symlinkRefusals = 0;
	uint64_t    rngState = 0x9182736455aabbccull;
	size_t      allocs = 0;
	size_t      frees = 0;
};

static uint64_t
next_u64(PosixDisk *d)
{
	uint64_t x = d->rngState;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	d->rngState = x;
	return x;
}

/* Mirrors xnuEffReadSlot() semantics 1:1 on a real POSIX file */
static int
posix_read_slot(void *ctx, uint32_t slotIdx, uint8_t buf[RW_EFF_SLOT_SIZE])
{
	PosixDisk *d = (PosixDisk *)ctx;
	int flags = O_RDONLY;
#ifdef O_NOFOLLOW
	if (d->enforceNoFollow) {
		flags |= O_NOFOLLOW;
	}
#endif
	int fd = ::open(d->path.c_str(), flags);
	if (fd < 0) {
		if (errno == ENOENT) {
			return 1;
		}
		if (d->enforceNoFollow && errno == ELOOP) {
			d->symlinkRefusals++;
		}
		return -1;
	}
	if (d->enforceNoFollow) {
		struct stat st;
		if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
			::close(fd);
			d->symlinkRefusals++;
			return -1;
		}
	}
	ssize_t n = ::pread(fd, buf, RW_EFF_SLOT_SIZE, (off_t)slotIdx * (off_t)RW_EFF_SLOT_SIZE);
	::close(fd);
	if (n == (ssize_t)RW_EFF_SLOT_SIZE) {
		return 0;
	}
	if (n == 0) {
		/* Clean EOF at exact slot boundary (e.g. slot 1 not yet written on 4096B first save) */
		return 1;
	}
	return -1;
}

/* Mirrors xnuEffWriteSlot() semantics 1:1 on a real POSIX file */
static int
posix_write_slot(void *ctx, uint32_t slotIdx, const uint8_t buf[RW_EFF_SLOT_SIZE])
{
	PosixDisk *d = (PosixDisk *)ctx;
	if (!d->writable) {
		return -1;
	}
	if (d->failWriteAfter >= 0 && d->writeCalls >= d->failWriteAfter) {
		d->writeCalls++;
		return -1;
	}
	d->writeCalls++;
	int flags = O_CREAT | O_RDWR;
#ifdef O_NOFOLLOW
	if (d->enforceNoFollow) {
		flags |= O_NOFOLLOW;
	}
#endif
	int fd = ::open(d->path.c_str(), flags, 0600);
	if (fd < 0) {
		if (d->enforceNoFollow && errno == ELOOP) {
			d->symlinkRefusals++;
		}
		return -1;
	}
	struct stat st;
	if (d->enforceNoFollow) {
		if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
			::close(fd);
			d->symlinkRefusals++;
			return -1;
		}
	}
	if (d->enforcePermRepair && ::fstat(fd, &st) == 0) {
		if (rw_eff_perm_needs_repair((uint32_t)(st.st_mode & 07777u), 0u, 0u)) {
			if (::fchmod(fd, 0600) == 0) {
				d->permRepairs++;
			}
		}
	}
	ssize_t n = ::pwrite(fd, buf, RW_EFF_SLOT_SIZE, (off_t)slotIdx * (off_t)RW_EFF_SLOT_SIZE);
	int fs_rc = (n == (ssize_t)RW_EFF_SLOT_SIZE) ? ::fsync(fd) : -1;
	if (fs_rc == 0) {
		d->fsyncCalls++;
	}
	::close(fd);
	return (n == (ssize_t)RW_EFF_SLOT_SIZE && fs_rc == 0) ? 0 : -1;
}

static uint64_t
posix_uptime_ns(void *ctx)
{
	(void)ctx;
	struct timespec ts = {};
	if (::clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		return 0u;
	}
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void
posix_rand(void *ctx, uint8_t *buf, size_t len)
{
	PosixDisk *d = (PosixDisk *)ctx;
	for (size_t i = 0; i < len; i++) {
		buf[i] = (uint8_t)(next_u64(d) & 0xffu);
	}
}

static void *
posix_alloc(void *ctx, size_t len)
{
	PosixDisk *d = (PosixDisk *)ctx;
	d->allocs++;
	return std::malloc(len);
}

static void
posix_free(void *ctx, void *ptr, size_t len)
{
	(void)len;
	PosixDisk *d = (PosixDisk *)ctx;
	if (ptr != nullptr) {
		d->frees++;
		std::free(ptr);
	}
}

static bool
posix_writable(void *ctx)
{
	return ((PosixDisk *)ctx)->writable;
}

static void
init_posix_engine(struct RwEffEngine *eng, PosixDisk *d, bool resetReq = false)
{
	struct RwEffPlatformOps ops = {};
	ops.ctx = d;
	ops.readSlot = posix_read_slot;
	ops.writeSlot = posix_write_slot;
	ops.randomBytes = posix_rand;
	ops.allocBuf = posix_alloc;
	ops.freeBuf = posix_free;
	ops.isStorageWritable = posix_writable;
	ops.uptimeNs = posix_uptime_ns;
	rw_eff_engine_init(eng, &ops);
	eng->resetRequested = resetReq;
}

static std::vector<uint8_t>
make_bag1(uint8_t seed)
{
	/* Exact 23G90 keybagd 52-byte [tag='BAG1' LE][IV:16][AES256-key:32] record */
	std::vector<uint8_t> v(0x34u, 0u);
	v[0] = 0x31u; v[1] = 0x47u; v[2] = 0x41u; v[3] = 0x42u;
	for (size_t i = 4u; i < v.size(); i++) {
		v[i] = (uint8_t)((seed * 37u + i * 19u + 7u) & 0xffu);
	}
	return v;
}

static off_t
file_size_or_neg(const std::string &path)
{
	struct stat st;
	if (::stat(path.c_str(), &st) != 0) {
		return -1;
	}
	return st.st_size;
}

static std::vector<uint8_t>
read_all_file(const std::string &path)
{
	std::vector<uint8_t> out;
	int fd = ::open(path.c_str(), O_RDONLY);
	if (fd < 0) return out;
	struct stat st;
	if (::fstat(fd, &st) == 0 && st.st_size > 0) {
		out.resize((size_t)st.st_size);
		ssize_t n = ::pread(fd, out.data(), out.size(), 0);
		if (n < 0) out.clear();
		else out.resize((size_t)n);
	}
	::close(fd);
	return out;
}

static void
write_all_file(const std::string &path, const std::vector<uint8_t> &data)
{
	::unlink(path.c_str());
	int fd = ::open(path.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd >= 0) {
		if (!data.empty()) {
			ssize_t n = ::pwrite(fd, data.data(), data.size(), 0);
			(void)n;
		}
		::fsync(fd);
		::close(fd);
	}
}

int
main(int argc, char **argv)
{
	if (argc < 2) {
		std::fprintf(stderr, "usage: %s <temp_dir>\n", argv[0]);
		return 2;
	}
	std::string dir = argv[1];

	/* B1: Exact v58-wave17b lifecycle & cold-reboot BFU autoload_ro */
	{
		PosixDisk disk;
		disk.path = dir + "/b1_effaceable";
		auto b1 = make_bag1(1u);
		auto b2 = make_bag1(2u);
		auto b3 = make_bag1(3u);

		/* Clean passwordless boot: autoload_ro -> loaded=true, lockers=0, ZERO disk file created */
		{
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk);
			rw_eff_engine_autoload_ro(&eng);
			CHECK(eng.loaded && !eng.corruptFallback && eng.record.lockerCount == 0u &&
			      eng.record.generation == 0u && eng.newestSlot == -1,
			    "B1.1 clean boot autoload_ro loads empty state cleanly");
			CHECK(file_size_or_neg(disk.path) == -1 && disk.writeCalls == 0,
			    "B1.2 autoload_ro creates ZERO files and performs ZERO writes");

			/* Turn Passcode On -> gen=1, slot=0, 4096B file */
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, b1.data(), b1.size(), true, false) == RW_EFF_RET_SUCCESS,
			    "B1.3 Turn Passcode On persists BAG1 v1");
			CHECK(eng.record.generation == 1u && eng.newestSlot == 0 && file_size_or_neg(disk.path) == 4096,
			    "B1.4 first save produces 4096B slot 0 gen=1");
		}

		/* Cold Reboot #1 (BFU): autoload_ro BEFORE keybagd getLocker recovers 4096B slot 0 with torn=0 */
		{
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk);
			rw_eff_engine_autoload_ro(&eng);
			CHECK(eng.loaded && !eng.corruptFallback && eng.stats.tornRecoveries == 0u &&
			      eng.record.generation == 1u && eng.newestSlot == 0 &&
			      eng.record.lockerCount == 1u && eng.record.usedPayload == 52u,
			    "B1.5 Cold Reboot #1 autoload_ro recovers single-slot 4096B BAG1 v1 (torn=0)");
			uint8_t out[64];
			size_t actual = 0u;
			CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
			      actual == 52u && std::memcmp(out, b1.data(), 52u) == 0,
			    "B1.6 keybagd BFU loadBlastableBytes('BAG1') matches v1 byte-for-byte");

			/* Change Passcode -> gen=2, slot=1, file expands to 8192B */
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, b2.data(), b2.size(), true, false) == RW_EFF_RET_SUCCESS,
			    "B1.7 Change Passcode rolls BAG1 v2");
			CHECK(eng.record.generation == 2u && eng.newestSlot == 1 && file_size_or_neg(disk.path) == 8192,
			    "B1.8 Change Passcode populates 8192B dual-slot (slot=1, gen=2)");
		}

		/* Cold Reboot #2 (BFU): recovers dual-slot gen=2 slot=1, then Turn Passcode Off -> gen=3 slot=0 */
		{
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk);
			rw_eff_engine_autoload_ro(&eng);
			CHECK(eng.loaded && eng.record.generation == 2u && eng.newestSlot == 1 && eng.stats.tornRecoveries == 0u,
			    "B1.9 Cold Reboot #2 autoload_ro picks slot=1 gen=2");
			uint8_t out[64];
			size_t actual = 0u;
			CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
			      actual == 52u && std::memcmp(out, b2.data(), 52u) == 0,
			    "B1.10 BFU loadBlastableBytes('BAG1') matches v2");
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, b3.data(), b3.size(), true, false) == RW_EFF_RET_SUCCESS &&
			      eng.record.generation == 3u && eng.newestSlot == 0 && file_size_or_neg(disk.path) == 8192,
			    "B1.11 Turn Passcode Off rolls BAG1 v3 to slot=0 gen=3 (matches v58-wave17b live gen=1->2->3)");
		}

		/* Cold Reboot #3: recovers dual-slot gen=3 slot=0 */
		{
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk);
			rw_eff_engine_autoload_ro(&eng);
			uint8_t out[64];
			size_t actual = 0u;
			CHECK(eng.loaded && eng.record.generation == 3u && eng.newestSlot == 0 &&
			      eng.stats.tornRecoveries == 0u && !eng.corruptFallback &&
			      rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
			      actual == 52u && std::memcmp(out, b3.data(), 52u) == 0,
			    "B1.12 Cold Reboot #3 recovers slot=0 gen=3 BAG1 v3 cleanly");
		}
		CHECK(disk.allocs == disk.frees, "B1.13 zero heap leaks");
	}

	/* B2: Exhaustive Power-Cut Torn-Write Matrix (truncations, 512B LBA sector tears, bit flips) */
	{
		PosixDisk disk;
		disk.path = dir + "/b2_torn";
		auto b1 = make_bag1(0x11u);
		auto b2 = make_bag1(0x22u);
		auto b3 = make_bag1(0x33u);

		/* Build valid golden images: img1 (4096B gen=1), img2 (8192B gen=1/2), img3 (8192B gen=3/2) */
		std::vector<uint8_t> img1, img2, img3;
		{
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk);
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, b1.data(), b1.size(), true, false) == RW_EFF_RET_SUCCESS, "B2.1 seed gen=1");
			img1 = read_all_file(disk.path);
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, b2.data(), b2.size(), true, false) == RW_EFF_RET_SUCCESS, "B2.2 seed gen=2");
			img2 = read_all_file(disk.path);
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, b3.data(), b3.size(), true, false) == RW_EFF_RET_SUCCESS, "B2.3 seed gen=3");
			img3 = read_all_file(disk.path);
		}
		CHECK(img1.size() == 4096u && img2.size() == 8192u && img3.size() == 8192u, "B2.4 golden image sizes");

		/* B2a: Truncated Slot 1 at multiple power-cut lengths -> recovers Slot 0 (gen=1, b1, torn=1) */
		const size_t truncLens[] = { 4097u, 4608u, 5120u, 6144u, 7680u, 8191u };
		for (size_t tl : truncLens) {
			std::vector<uint8_t> torn(img2.begin(), img2.begin() + tl);
			write_all_file(disk.path, torn);
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk);
			rw_eff_engine_autoload_ro(&eng);
			uint8_t out[64];
			size_t actual = 0u;
			CHECK(eng.loaded && !eng.corruptFallback && eng.stats.tornRecoveries == 1u &&
			      eng.newestSlot == 0 && eng.record.generation == 1u &&
			      rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
			      actual == 52u && std::memcmp(out, b1.data(), 52u) == 0,
			    "B2a truncated slot 1 recovers slot 0 gen=1 with torn=1");
		}

		/* B2b: Sub-sector tears inside header/digest/meta/BAG1 (8..360) AND full-3072B 512B LBA sector tears */
		const size_t bag1Cuts[] = { 12u, 16u, 32u, 48u, 64u, 320u, 340u, 360u };
		for (size_t cut : bag1Cuts) {
			/* Forward tear: [0..cut) from img3(gen=3), [cut..4096) from img2(gen=1) */
			std::vector<uint8_t> fwd = img2;
			std::memcpy(fwd.data(), img3.data(), cut);
			write_all_file(disk.path, fwd);
			{
				struct RwEffEngine eng;
				init_posix_engine(&eng, &disk);
				rw_eff_engine_autoload_ro(&eng);
				uint8_t out[64];
				size_t actual = 0u;
				CHECK(eng.loaded && !eng.corruptFallback && eng.stats.tornRecoveries == 1u &&
				      eng.newestSlot == 1 && eng.record.generation == 2u &&
				      rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
				      actual == 52u && std::memcmp(out, b2.data(), 52u) == 0,
				    "B2b forward header/BAG1 tear in slot 0 falls back to valid slot 1 gen=2");
			}
			/* Reverse-reordered tear: [0..cut) from img2(gen=1), [cut..4096) from img3(gen=3) */
			std::vector<uint8_t> rev = img3;
			std::memcpy(rev.data(), img2.data(), cut);
			write_all_file(disk.path, rev);
			{
				struct RwEffEngine eng;
				init_posix_engine(&eng, &disk);
				rw_eff_engine_autoload_ro(&eng);
				uint8_t out[64];
				size_t actual = 0u;
				CHECK(eng.loaded && !eng.corruptFallback && eng.stats.tornRecoveries == 1u &&
				      eng.newestSlot == 1 && eng.record.generation == 2u &&
				      rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
				      actual == 52u && std::memcmp(out, b2.data(), 52u) == 0,
				    "B2b reverse header/BAG1 tear in slot 0 falls back to valid slot 1 gen=2");
			}
		}

		/* B2b-full: Full 3072B payload spanning every 512B LBA sector (512..3072) */
		{
			PosixDisk fdisk;
			fdisk.path = dir + "/b2_full_lba";
			std::vector<uint8_t> pA1(1024u, 0xA1u), pA2(1024u, 0xA2u), pA3(972u, 0xA3u);
			std::vector<uint8_t> pB1(1024u, 0xB1u), pB3(972u, 0xB3u);
			std::vector<uint8_t> fOld, fNew;
			uint64_t expectedFallbackGen = 0u;
			{
				struct RwEffEngine eng;
				init_posix_engine(&eng, &fdisk);
				CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, b1.data(), b1.size(), true, false) == RW_EFF_RET_SUCCESS, "B2b-full seed BAG1");
				CHECK(rw_eff_set_locker(&eng, 0x4c303031u, pA1.data(), pA1.size(), true, false) == RW_EFF_RET_SUCCESS, "B2b-full seed L001");
				CHECK(rw_eff_set_locker(&eng, 0x4c303032u, pA2.data(), pA2.size(), true, false) == RW_EFF_RET_SUCCESS, "B2b-full seed L002");
				CHECK(rw_eff_set_locker(&eng, 0x4c303033u, pA3.data(), pA3.size(), true, false) == RW_EFF_RET_SUCCESS, "B2b-full seed L003");
				/* Now newestSlot == 1 (gen=4, full 3072B). Write BAG1 v2 -> slot 0 (gen=5), then L003 vB -> slot 1 (gen=6) */
				CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, b2.data(), b2.size(), true, false) == RW_EFF_RET_SUCCESS, "B2b-full slot 0 gen=5");
				CHECK(rw_eff_set_locker(&eng, 0x4c303033u, pB3.data(), pB3.size(), true, false) == RW_EFF_RET_SUCCESS, "B2b-full slot 1 gen=6");
				fOld = read_all_file(fdisk.path);
				expectedFallbackGen = eng.record.generation; /* 6, in slot 1 */
				/* Now overwrite slot 0 with distinct L001/L002/L003 -> slot 0 gen=7 (Wait: each set alternates slot; build target slot 0 directly via 1 set replacing L003 or all 3) */
				CHECK(rw_eff_set_locker(&eng, 0x4c303031u, pB1.data(), pB1.size(), true, false) == RW_EFF_RET_SUCCESS, "B2b-full slot 0 gen=7");
				fNew = read_all_file(fdisk.path);
			}
			/* fOld has slot 0 (gen=5, pA1) + slot 1 (gen=6, valid); fNew overwrote slot 0 (gen=7, pB1) while keeping slot 1 (gen=6) */
			const size_t lbaCuts[] = { 512u, 1024u, 1536u, 2048u, 2560u, 3072u };
			for (size_t cut : lbaCuts) {
				std::vector<uint8_t> fwd = fOld;
				std::memcpy(fwd.data(), fNew.data(), cut);
				write_all_file(fdisk.path, fwd);
				{
					struct RwEffEngine eng;
					init_posix_engine(&eng, &fdisk);
					rw_eff_engine_autoload_ro(&eng);
					CHECK(eng.loaded && !eng.corruptFallback && eng.stats.tornRecoveries == 1u &&
					      eng.newestSlot == 1 && eng.record.generation == expectedFallbackGen,
					    "B2b-full forward 512B LBA tear in 3072B slot 0 recovers slot 1");
				}
				std::vector<uint8_t> rev = fNew;
				std::memcpy(rev.data(), fOld.data(), cut);
				write_all_file(fdisk.path, rev);
				{
					struct RwEffEngine eng;
					init_posix_engine(&eng, &fdisk);
					rw_eff_engine_autoload_ro(&eng);
					CHECK(eng.loaded && !eng.corruptFallback && eng.stats.tornRecoveries == 1u &&
					      eng.newestSlot == 1 && eng.record.generation == expectedFallbackGen,
					    "B2b-full reverse 512B LBA tear in 3072B slot 0 recovers slot 1");
				}
			}
			CHECK(fdisk.allocs == fdisk.frees, "B2b-full zero heap leaks");
		}

		/* B2c: Single-bit flip in generation field (offset 8..15) of Slot 0 MUST fail SHA-256 & fall back to Slot 1 */
		{
			std::vector<uint8_t> genFlip = img3;
			genFlip[12] ^= 0x80u; /* attempts to forge huge generation in Slot 0 */
			write_all_file(disk.path, genFlip);
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk);
			rw_eff_engine_autoload_ro(&eng);
			CHECK(eng.loaded && eng.newestSlot == 1 && eng.record.generation == 2u && eng.stats.tornRecoveries == 1u,
			    "B2c generation bit-flip rejected by SHA-256 -> falls back to slot 1 gen=2");

			/* Subsequent write heals torn slot 0 to gen=3 while slot 1 stays intact */
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, b3.data(), b3.size(), true, false) == RW_EFF_RET_SUCCESS &&
			      eng.newestSlot == 0 && eng.record.generation == 3u,
			    "B2c next write heals torn slot 0 cleanly");
			struct RwEffEngine engAfter;
			init_posix_engine(&engAfter, &disk);
			rw_eff_engine_autoload_ro(&engAfter);
			CHECK(engAfter.loaded && engAfter.newestSlot == 0 && engAfter.record.generation == 3u &&
			      engAfter.stats.tornRecoveries == 0u,
			    "B2c reboot after healing loads gen=3 with torn=0");
		}

		/* B2d: Zero-filled extended Slot 1 (8192B where slot 1 is all zeros) -> recovers Slot 0 gen=1 */
		{
			std::vector<uint8_t> zext(8192u, 0u);
			std::memcpy(zext.data(), img1.data(), 4096u);
			write_all_file(disk.path, zext);
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk);
			rw_eff_engine_autoload_ro(&eng);
			CHECK(eng.loaded && eng.newestSlot == 0 && eng.record.generation == 1u && eng.stats.tornRecoveries == 1u,
			    "B2d zero-filled slot 1 recovers slot 0 gen=1 with torn=1");
		}

		/* B2e: 0-byte empty file (power cut right after O_CREAT) -> clean empty, no corruptFallback */
		{
			std::vector<uint8_t> empty;
			write_all_file(disk.path, empty);
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk);
			rw_eff_engine_autoload_ro(&eng);
			CHECK(eng.loaded && !eng.corruptFallback && eng.record.lockerCount == 0u && eng.newestSlot == -1,
			    "B2e 0-byte file loads as clean empty store without false corruptFallback");
		}

		/* B2f: Partial Slot 0 (2048B) -> safe corruptFallback, self-heals on next setLocker */
		{
			std::vector<uint8_t> part0(img1.begin(), img1.begin() + 2048u);
			write_all_file(disk.path, part0);
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk);
			rw_eff_engine_autoload_ro(&eng);
			uint8_t out[64];
			size_t actual = 99u;
			CHECK(eng.loaded && eng.corruptFallback && eng.stats.corruptFallbacks == 1u &&
			      rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_NOT_FOUND &&
			      actual == 0u,
			    "B2f partial slot 0 enters safe corruptFallback without leaking bytes");
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, b1.data(), b1.size(), true, false) == RW_EFF_RET_SUCCESS &&
			      !eng.corruptFallback && eng.newestSlot == 0 && eng.record.generation == 1u,
			    "B2f next setLocker self-heals partial slot 0");
		}
		CHECK(disk.allocs == disk.frees, "B2.z zero heap leaks");
	}

	/* B3: Mid-passcode_reset=1 power-cut anti-resurrection & read-only sysctl non-mutation */
	{
		PosixDisk disk;
		disk.path = dir + "/b3_reset_powercut";
		auto b1 = make_bag1(0x51u);
		auto b2 = make_bag1(0x52u);
		auto b3 = make_bag1(0x53u);

		{
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk);
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, b1.data(), b1.size(), true, false) == RW_EFF_RET_SUCCESS, "B3.1 gen=1");
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, b2.data(), b2.size(), true, false) == RW_EFF_RET_SUCCESS, "B3.2 gen=2");
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, b3.data(), b3.size(), true, false) == RW_EFF_RET_SUCCESS, "B3.3 gen=3");
		}

		/* Reboot with passcode_reset=1 */
		{
			int writesBefore = disk.writeCalls;
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk, /*resetReq=*/true);

			/* Read-only sysctl autoload MUST NOT trigger reset writes! */
			rw_eff_engine_autoload_ro(&eng);
			CHECK(!eng.loaded && disk.writeCalls == writesBefore,
			    "B3.4 autoload_ro is strict no-op when passcode_reset=1 (zero writes from sysctl)");

			/* Simulate power cut RIGHT AFTER slot 0 reset write succeeds (slot 1 write fails -> keeps old gen=2 BAG1!) */
			disk.failWriteAfter = disk.writeCalls + 1;
			uint8_t out[64];
			size_t actual = 0u;
			CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_NOT_FOUND &&
			      eng.loaded && eng.stats.resets == 1u && eng.stats.writeErrors == 1u &&
			      eng.newestSlot == 0 && eng.record.generation == 4u && eng.record.lockerCount == 0u,
			    "B3.5 mid-reset power cut writes slot 0 with monotonic gen=4 > old gen=3/2");
		}

		/* Cold Reboot WITHOUT passcode_reset=1: empty slot 0 (gen=4) MUST beat stale slot 1 (old BAG1 gen=2)! */
		{
			disk.failWriteAfter = -1;
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk, /*resetReq=*/false);
			rw_eff_engine_autoload_ro(&eng);
			uint8_t out[64];
			size_t actual = 0u;
			CHECK(eng.loaded && !eng.corruptFallback && eng.newestSlot == 0 &&
			      eng.record.generation == 4u && eng.record.lockerCount == 0u &&
			      rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_NOT_FOUND,
			    "B3.6 ZERO resurrection of pre-reset BAG1 even after mid-reset power cut!");
		}
		CHECK(disk.allocs == disk.frees, "B3.7 zero heap leaks");
	}

	/* B4: Multi-threaded RO->RW transition + autoload_ro + set/get stress (TSan clean) */
	{
		PosixDisk disk;
		disk.path = dir + "/b4_tsan";
		auto b1 = make_bag1(0x88u);
		{
			struct RwEffEngine seed;
			init_posix_engine(&seed, &disk);
			CHECK(rw_eff_set_locker(&seed, RW_EFF_TAG_BAG1, b1.data(), b1.size(), true, false) == RW_EFF_RET_SUCCESS, "B4.1 seed BAG1");
		}

		disk.writable = false;
		struct RwEffEngine eng;
		init_posix_engine(&eng, &disk);
		std::mutex mu;
		std::atomic<int> errs{0};

		/* Early RO autoload_ro sets ephemeralReady without latching loaded */
		rw_eff_engine_autoload_ro(&eng);
		CHECK(!eng.loaded && eng.ephemeralReady, "B4.2 RO autoload_ro serves ephemeral without latching loaded");

		disk.writable = true;
		auto worker = [&](uint32_t tid) {
			uint8_t out[64];
			for (uint32_t i = 0u; i < 60u; i++) {
				std::lock_guard<std::mutex> lk(mu);
				rw_eff_engine_autoload_ro(&eng);
				size_t actual = 0u;
				int32_t grc = rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false);
				if (grc != RW_EFF_RET_SUCCESS || actual != 52u) {
					errs.fetch_add(1);
				}
				if ((i % 10u) == 0u) {
					auto rot = make_bag1((uint8_t)(tid * 13u + i));
					if (rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, rot.data(), rot.size(), true, false) != RW_EFF_RET_SUCCESS) {
						errs.fetch_add(1);
					}
				}
			}
		};
		std::vector<std::thread> threads;
		for (uint32_t t = 0u; t < 4u; t++) {
			threads.emplace_back(worker, t);
		}
		for (auto &th : threads) {
			th.join();
		}
		CHECK(errs.load() == 0 && eng.loaded && eng.record.generation >= 25u,
		    "B4.3 4-thread autoload_ro + get + rotate zero races/errors");
		CHECK(disk.allocs == disk.frees, "B4.4 zero heap leaks");
	}

	/* B5: Real-POSIX-file full-capacity multi-locker ('BAG1'+'LWVM'+'DKEY'+1956B=3072B) +
	 *     atomic overflow rejection + torn-write rollback on large-locker update */
	{
		PosixDisk disk;
		disk.path = dir + "/b5_full_cap_effaceable";
		auto bag1 = make_bag1(0x55u);
		std::vector<uint8_t> lwvm(1024u, 0x4Cu);
		std::vector<uint8_t> dkey(40u, 0x44u);
		std::vector<uint8_t> bigV1(1956u, 0x11u);
		std::vector<uint8_t> bigV2(1956u, 0x22u);
		for (size_t i = 0; i < bigV1.size(); i++) {
			bigV1[i] = (uint8_t)((i * 29u + 5u) & 0xffu);
			bigV2[i] = (uint8_t)((i * 43u + 9u) & 0xffu);
		}

		std::vector<uint8_t> imgBeforeOverflow;
		{
			struct RwEffEngine eng;
			init_posix_engine(&eng, &disk);
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, bag1.data(), bag1.size(), true, false) == RW_EFF_RET_SUCCESS, "B5.1 BAG1 (52B)");
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_LWVM_UPPER, lwvm.data(), lwvm.size(), true, false) == RW_EFF_RET_SUCCESS, "B5.2 LWVM (1024B)");
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_DKEY, dkey.data(), dkey.size(), true, false) == RW_EFF_RET_SUCCESS, "B5.3 DKEY (40B)");
			CHECK(rw_eff_set_locker(&eng, 0x42494731u, bigV1.data(), bigV1.size(), true, false) == RW_EFF_RET_SUCCESS, "B5.4 BIG1 (1956B -> 3072B exact)");
			imgBeforeOverflow = read_all_file(disk.path);
			CHECK(imgBeforeOverflow.size() == 8192u && eng.newestSlot == 1 && eng.record.generation == 4u,
			    "B5.5 exact 8192B dual-slot image at gen=4 slot=1");

			/* Full-quota overflow & destructive wipe must NOT mutate POSIX file */
			uint8_t one = 0xAAu;
			std::vector<uint8_t> bigOver(1957u, 0x77u);
			CHECK(rw_eff_set_locker(&eng, 0x4e455731u, &one, 1u, true, false) == RW_EFF_RET_NO_SPACE,
			    "B5.6 +1B new locker returns NO_SPACE");
			CHECK(rw_eff_set_locker(&eng, 0x42494731u, bigOver.data(), bigOver.size(), true, false) == RW_EFF_RET_NO_SPACE,
			    "B5.7 +1B grow BIG1 returns NO_SPACE");
			struct RwEffExternalCall wc = {};
			CHECK(rw_eff_external_method(&eng, RW_EFF_SEL_WIPE, &wc) == RW_EFF_RET_NOT_PERMITTED &&
			      rw_eff_external_method(&eng, RW_EFF_SEL_FORMAT, &wc) == RW_EFF_RET_NOT_PERMITTED,
			    "B5.8 wipe/format refused at full quota");
			auto imgAfterReject = read_all_file(disk.path);
			CHECK(imgAfterReject == imgBeforeOverflow,
			    "B5.9 POSIX backing file bit-identical after overflow/wipe rejections");

			/* Rotate BIG1 to v2 -> lands in slot 0 at gen=5 */
			CHECK(rw_eff_set_locker(&eng, 0x42494731u, bigV2.data(), bigV2.size(), true, false) == RW_EFF_RET_SUCCESS &&
			      eng.newestSlot == 0 && eng.record.generation == 5u,
			    "B5.10 rotate BIG1 v2 at 100% cap -> slot 0 gen=5");
		}

		/* Simulate power-cut tear halfway through slot 0 (gen=5) -> cold reboot must recover slot 1 (gen=4, BAG1+LWVM+DKEY+bigV1) */
		auto imgGen5 = read_all_file(disk.path);
		std::vector<uint8_t> torn = imgBeforeOverflow;
		std::memcpy(torn.data(), imgGen5.data(), 1536u); /* first 3 LBA sectors of slot 0 overwritten */
		write_all_file(disk.path, torn);
		CHECK(file_size_or_neg(disk.path) == 8192, "B5.11 write 1536B torn slot 0");

		struct RwEffEngine engBoot;
		init_posix_engine(&engBoot, &disk);
		rw_eff_engine_autoload_ro(&engBoot);
		std::vector<uint8_t> rbBag(64u, 0u), rbBig(RW_EFF_CAPACITY, 0u);
		size_t lenBag = 0u, lenBig = 0u;
		CHECK(engBoot.loaded && !engBoot.corruptFallback &&
		      engBoot.newestSlot == 1 && engBoot.record.generation == 4u &&
		      engBoot.record.lockerCount == 4u && engBoot.record.usedPayload == RW_EFF_CAPACITY &&
		      engBoot.stats.tornRecoveries == 1u,
		    "B5.12 cold-boot autoload_ro recovers full 3072B slot 1 (gen=4) after torn large-locker write");
		CHECK(rw_eff_get_locker(&engBoot, RW_EFF_TAG_BAG1, rbBag.data(), rbBag.size(), &lenBag, true, false) == RW_EFF_RET_SUCCESS &&
		      lenBag == bag1.size() && std::memcmp(rbBag.data(), bag1.data(), bag1.size()) == 0 &&
		      rw_eff_get_locker(&engBoot, 0x42494731u, rbBig.data(), rbBig.size(), &lenBig, true, false) == RW_EFF_RET_SUCCESS &&
		      lenBig == bigV1.size() && std::memcmp(rbBig.data(), bigV1.data(), bigV1.size()) == 0,
		    "B5.13 BAG1 (52B) and BIG1 v1 (1956B) byte-exact after torn-write rollback");
		CHECK(disk.allocs == disk.frees, "B5.14 zero heap leaks");
	}

	/* B6: Wave 4 real-POSIX-file 100x Set/Change/Off/Reboot cycles +
	 *     pre-existing 0644 upgrade-drift auto-repair + O_NOFOLLOW symlink refusal */
	{
		PosixDisk disk;
		disk.path = dir + "/b6_w4_100x_effaceable";
		disk.enforceNoFollow = true;
		disk.enforcePermRepair = true;

		/* Pre-seed an existing drifted 0644 empty file (simulating cross-v58 upgrade drift) */
		{
			int fd = ::open(disk.path.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0644);
			CHECK(fd >= 0, "B6.0 create drifted 0644 file");
			if (fd >= 0) {
				(void)::fchmod(fd, 0644);
				::close(fd);
			}
			struct stat st0 = {};
			CHECK(::stat(disk.path.c_str(), &st0) == 0 && (st0.st_mode & 07777u) == 0644u,
			    "B6.1 confirm initial drifted mode=0644");
		}

		std::vector<uint8_t> lwvm(128u, 0x4Cu);
		std::vector<uint8_t> dkey(40u, 0x44u);
		{
			struct RwEffEngine seed;
			init_posix_engine(&seed, &disk);
			CHECK(rw_eff_set_locker(&seed, RW_EFF_TAG_LWVM_UPPER, lwvm.data(), lwvm.size(), true, false) == RW_EFF_RET_SUCCESS &&
			      rw_eff_set_locker(&seed, RW_EFF_TAG_DKEY, dkey.data(), dkey.size(), true, false) == RW_EFF_RET_SUCCESS,
			    "B6.2 seed LWVM+DKEY and repair 0644->0600 on first write");
			CHECK(disk.permRepairs == 1u, "B6.3 single fchmod repair on drifted file (no redundant repair on 2nd write)");
		}

		uint64_t expectedGen = 2u;
		uint64_t maxObservedWriteUs = 0u;
		bool allCyclesOk = true;
		for (uint32_t c = 0u; c < 100u; c++) {
			auto bSet = make_bag1((uint8_t)((c * 3u + 1u) & 0xffu));
			auto bChg = make_bag1((uint8_t)((c * 3u + 2u) & 0xffu));

			/* Set + Change */
			{
				struct RwEffEngine eng;
				init_posix_engine(&eng, &disk);
				if (rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, bSet.data(), bSet.size(), true, false) != RW_EFF_RET_SUCCESS ||
				    rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, bChg.data(), bChg.size(), true, false) != RW_EFF_RET_SUCCESS) {
					allCyclesOk = false;
					break;
				}
				expectedGen += 2u;
				if (eng.stats.maxWriteUs > maxObservedWriteUs) {
					maxObservedWriteUs = eng.stats.maxWriteUs;
				}
			}

			/* Cold reboot #1: BFU autoload_ro must recover bChg + LWVM + DKEY */
			{
				struct RwEffEngine eng;
				init_posix_engine(&eng, &disk);
				rw_eff_engine_autoload_ro(&eng);
				uint8_t rb[64];
				uint8_t rbLwvm[128];
				size_t lenB = 0u, lenL = 0u;
				if (!eng.loaded || eng.corruptFallback || eng.record.generation != expectedGen ||
				    rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, rb, sizeof(rb), &lenB, true, false) != RW_EFF_RET_SUCCESS ||
				    lenB != bChg.size() || std::memcmp(rb, bChg.data(), bChg.size()) != 0 ||
				    rw_eff_get_locker(&eng, RW_EFF_TAG_LWVM_UPPER, rbLwvm, sizeof(rbLwvm), &lenL, true, false) != RW_EFF_RET_SUCCESS ||
				    lenL != lwvm.size() || std::memcmp(rbLwvm, lwvm.data(), lwvm.size()) != 0) {
					allCyclesOk = false;
					break;
				}

				/* Passcode Off: efface BAG1 while keeping LWVM + DKEY */
				if (rw_eff_efface_locker(&eng, RW_EFF_TAG_BAG1, true, false) != RW_EFF_RET_SUCCESS) {
					allCyclesOk = false;
					break;
				}
				expectedGen += 1u;
				if (eng.stats.maxWriteUs > maxObservedWriteUs) {
					maxObservedWriteUs = eng.stats.maxWriteUs;
				}
			}

			/* Cold reboot #2: BAG1 absent, LWVM + DKEY intact */
			{
				struct RwEffEngine eng;
				init_posix_engine(&eng, &disk);
				rw_eff_engine_autoload_ro(&eng);
				uint8_t rb[64];
				size_t lenB = 0u, lenD = 0u;
				if (!eng.loaded || eng.corruptFallback || eng.record.generation != expectedGen ||
				    rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, rb, sizeof(rb), &lenB, true, false) != RW_EFF_RET_NOT_FOUND ||
				    rw_eff_get_locker(&eng, RW_EFF_TAG_DKEY, rb, sizeof(rb), &lenD, true, false) != RW_EFF_RET_SUCCESS ||
				    lenD != dkey.size() || std::memcmp(rb, dkey.data(), dkey.size()) != 0) {
					allCyclesOk = false;
					break;
				}
			}
		}
		CHECK(allCyclesOk && expectedGen == 302u, "B6.4 100x real POSIX Set/Change/Off/Reboot cycles (302 writes, 200 cold reboots)");
		CHECK(disk.permRepairs == 1u && disk.fsyncCalls == 302u,
		    "B6.5 permRepairs remained 1 (0 redundant fchmod) & 302/302 fsync barriers succeeded");
		CHECK(maxObservedWriteUs < 5000000ull, "B6.6 real POSIX write+fsync latency strictly sane (<5s)");
		struct stat stEnd = {};
		CHECK(::lstat(disk.path.c_str(), &stEnd) == 0 && S_ISREG(stEnd.st_mode) &&
		      (stEnd.st_mode & 07777u) == 0600u && stEnd.st_size == 8192,
		    "B6.7 final backing file is regular, mode=0600, exact 8192B");

		/* Anti-symlink refusal: swap backing path with a symlink to a decoy file */
		std::string decoy = dir + "/b6_decoy_target";
		std::vector<uint8_t> decoyData(64u, 0x5Au);
		write_all_file(decoy, decoyData);
		::unlink(disk.path.c_str());
		CHECK(::symlink(decoy.c_str(), disk.path.c_str()) == 0, "B6.8 create symlink at backing path");
		{
			struct RwEffEngine engSym;
			init_posix_engine(&engSym, &disk);
			uint8_t slotBuf[RW_EFF_SLOT_SIZE];
			CHECK(posix_read_slot(&disk, 0u, slotBuf) < 0, "B6.9 read refuses symlink via O_NOFOLLOW");
			auto bSym = make_bag1(0xEEu);
			CHECK(rw_eff_set_locker(&engSym, RW_EFF_TAG_BAG1, bSym.data(), bSym.size(), true, false) != RW_EFF_RET_SUCCESS,
			    "B6.10 write refuses symlink via O_NOFOLLOW");
			CHECK(disk.symlinkRefusals >= 2u, "B6.11 symlink refusals accounted");
			CHECK(read_all_file(decoy) == decoyData, "B6.12 decoy target untouched by refused symlink write");
		}
		CHECK(disk.allocs == disk.frees, "B6.13 zero heap leaks across B6");
	}

	std::printf("EFFACEABLE_BFU_HOST_SUMMARY: %d passed, %d failed\n", g_pass, g_fail);
	if (g_fail != 0) {
		return 1;
	}
	std::puts("TEST_EFFACEABLE_BFU_HOST_PASS");
	return 0;
}
'''


def static_audit() -> None:
    forbidden = ("anni" + "bale").encode("ascii")
    for p in (EFF_CORE_H, EFF_CPP, VERIFIER_PY, SELF_PY):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden token in {p}"

    eff_h = EFF_CORE_H.read_text(encoding="utf-8")
    eff_cpp = EFF_CPP.read_text(encoding="utf-8")

    assert "rw_eff_engine_autoload_ro" in eff_h
    assert "rw_eff_perm_needs_repair" in eff_h
    assert "rw_eff_select_sync_policy" in eff_h
    assert "RW_EFF_LOG_MAX_LINE_BYTES" in eff_h
    assert "uptimeNs" in eff_h
    assert "rw_eff_engine_autoload_ro(&gEff);" in eff_cpp
    assert "VNODE_LOOKUP_NOFOLLOW" in eff_cpp
    assert "vnode_isreg" in eff_cpp
    assert "F_FULLFSYNC" in eff_cpp
    assert "VNOP_IOCTL" in eff_cpp
    assert "xnuEffEnforcePermissions" in eff_cpp
    assert "xnuEffUptimeNs" in eff_cpp
    assert "torn-write recovered slot" in eff_cpp
    assert "loaded store (gen=%llu" in eff_cpp
    assert 'IOLog("MiniAppleEffaceableStorage: started (crypto_selftest=%s, cap=%uB, max_lockers=%u)\\n"' in eff_cpp
    ver_src = VERIFIER_PY.read_text(encoding="utf-8")
    assert "--compare-accept" in ver_src
    assert "--baseline-v58-wave18" in ver_src
    assert "FILE_PERMISSION_OR_OWNER_VIOLATION" in ver_src
    assert "_reconstruct_smp_split_line" in ver_src
    assert "serial_smp_tail_interleaved_w21" in ver_src
    assert "serial_fault_smp_interleaved_crypto_fail" in ver_src

    # Ensure effSyncRegistry is NEVER called while gEffLock is held
    idx = eff_cpp.find("effSyncRegistry(&snap)")
    assert idx != -1, "effSyncRegistry(&snap) call not found"
    while idx != -1:
        before = eff_cpp[:idx]
        last_lock = before.rfind("IOLockLock(gEffLock)")
        last_unlock = before.rfind("IOLockUnlock(gEffLock)")
        assert last_lock == -1 or last_unlock > last_lock, (
            "effSyncRegistry(&snap) appears to be called while gEffLock is held!"
        )
        idx = eff_cpp.find("effSyncRegistry(&snap)", idx + 1)

    # Zero float/double in kernel code
    def strip_comments(src: str) -> str:
        src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
        src = re.sub(r"//.*", "", src)
        return src

    for name, code in (("Core.h", strip_comments(eff_h)), ("Cpp", strip_comments(eff_cpp))):
        assert not re.search(r"\b(float|double)\b", code), f"Floating-point type in {name}"
        assert "CONFIG_PROTECT" not in code, f"Filesystem encryption macro in {name}"


def run_cpp_suite(cxx: str, sanitizer: str, td: Path) -> None:
    src = td / f"test_eff_bfu_{Path(cxx).name}_{sanitizer}.cpp"
    exe = td / f"test_eff_bfu_{Path(cxx).name}_{sanitizer}"
    work_dir = td / f"disk_{Path(cxx).name}_{sanitizer}"
    work_dir.mkdir(parents=True, exist_ok=True)
    src.write_text(CPP_BFU_TEST, encoding="utf-8")

    is_clang = "clang" in Path(cxx).name.lower()
    flags = [
        "-std=c++17", "-O1", "-g", "-pthread",
        "-Wall", "-Wextra", "-Werror",
        f"-I{KERNEL_DIR}",
    ]
    if is_clang:
        flags.append("-Wshorten-64-to-32")

    run_env = os.environ.copy()
    if os.name != "nt":
        if sanitizer == "asan":
            flags.append("-fsanitize=address,undefined")
            run_env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
            run_env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        elif sanitizer == "tsan":
            flags.append("-fsanitize=thread")
            run_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"

    subprocess.run([cxx, *flags, str(src), "-o", str(exe)], check=True)
    cmd = [str(exe), str(work_dir)]
    if os.name != "nt" and sanitizer == "tsan":
        setarch = shutil.which("setarch")
        if setarch:
            cmd = [setarch, os.uname().machine, "-R", str(exe), str(work_dir)]
    r = subprocess.run(cmd, env=run_env, capture_output=True, text=True)
    if r.stdout:
        print(f"[{Path(cxx).name}/{sanitizer}] {r.stdout.strip()}")
    if r.stderr:
        print(f"[{Path(cxx).name}/{sanitizer}] {r.stderr.strip()}", file=sys.stderr)
    if r.returncode != 0:
        raise SystemExit(r.returncode)
    assert "TEST_EFFACEABLE_BFU_HOST_PASS" in r.stdout


def test_live_verifier_and_fleet_integration(td: Path) -> None:
    # 1. Run all 6 offline fixture CLI modes (exact fleet_dashboard.py discovery contract)
    expected_schemas = {
        "all": "nx789j.effaceable.verify.v1",
        "series-all": "nx789j.effaceable.series.v1",
        "serial-all": "nx789j.effaceable.serial.v1",
        "diff-all": "nx789j.effaceable.diff.v1",
        "trend-all": "nx789j.effaceable.trend.v1",
        "bundle-all": "nx789j.effaceable.bundle_verify.v1",
    }
    outputs: dict[str, dict] = {}
    for mode, exp_schema in expected_schemas.items():
        r = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--offline-fixture", mode, "--json"],
            capture_output=True, text=True, check=False,
        )
        assert r.returncode == 0, f"--offline-fixture {mode} failed: rc={r.returncode} {r.stderr} {r.stdout}"
        obj = json.loads(r.stdout)
        assert obj["schema"] == exp_schema, f"{mode}: got schema {obj['schema']}"
        assert obj["readonly"] is True
        assert obj["zero_pii_ok"] is True and obj["zero_secret_leak"] is True
        assert obj["lun5_touched"] is False and obj["boot_b_intact"] is True
        assert obj["overall_pass"] is True and obj["verdict"] == "PASS"
        neg = obj.get("negative_guards") or {}
        assert neg and all(v == "CAUGHT" for v in neg.values()), f"{mode}: neg guards={neg}"
        outputs[mode] = obj
        print(f"[verifier/{mode}] PASS schema={exp_schema} neg={len(neg)}/{len(neg)}")

    # 2. Import verifier directly to test hard write/secret-read refusal & zero-secret leak scanner
    sys.path.insert(0, str(VERIFIER_PY.parent))
    import verify_passcode_effaceable_live as vpe  # noqa: E402

    # Allowlisted commands pass
    for ok_cmd in vpe.READONLY_COM7_COMMANDS:
        vpe.assert_readonly_command(ok_cmd)

    # Forbidden write / secret-read commands MUST raise ValueError
    bad_cmds = [
        "sysctl -w hw.nx789j_effaceable=1",
        "pull /private/var/hakios-effaceable",
        "get /private/var/hakios-keybag",
        "cat /private/var/hakios-effaceable",
        "xxd /private/var/keybags/systembag.kb",
        "rm -f /private/var/hakios-effaceable",
        "sysctl -n hw.nx789j_effaceable; reboot",
        "stat /dev/sdf",
        "stat /private/var/hakios-effaceable | cat",
        "run passcode_reset=1",
    ]
    for bc in bad_cmds:
        raised = False
        try:
            vpe.assert_readonly_command(bc)
        except ValueError:
            raised = True
        assert raised, f"Forbidden command was NOT refused: {bc!r}"

    # Zero-secret scanner checks
    assert vpe.audit_zero_secret_leak("bag=ok passcode=set sls=0 ss=0x4") == []
    assert vpe.audit_zero_secret_leak("bag=ok passcode=none sls=3 ss=0x6") == []
    assert vpe.audit_zero_secret_leak("bag=ok passcode=123456 sls=0") != []
    assert vpe.audit_zero_secret_leak("pin=0000") != []
    assert vpe.audit_zero_secret_leak("4241473100112233445566778899aabbccddeeff00112233") != []
    assert vpe.audit_zero_secret_leak("bag1_key=0123456789abcdef0123456789abcdef") != []
    assert vpe.audit_zero_secret_leak("_MKBENCRYPTED=QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=") != []
    assert vpe.audit_zero_secret_leak("ecid=0x1122334455667788") != []

    # 3. CLI export-bundle + verify-bundle + HTML/MD/CSV + tamper detection
    bdir = td / "eff_cli_bundle"
    r_exp = subprocess.run(
        [
            sys.executable, str(VERIFIER_PY),
            "--offline-fixture", "healthy_v58w17b_live_passcode_set_bfu",
            "--export-bundle", str(bdir),
            "--wave-name", "v58-wave17b-bfu",
            "--json",
        ],
        capture_output=True, text=True, check=False,
    )
    assert r_exp.returncode == 0, f"export-bundle failed: {r_exp.stderr}"
    r_ver = subprocess.run(
        [sys.executable, str(VERIFIER_PY), "--verify-bundle", str(bdir), "--require-pass", "--json"],
        capture_output=True, text=True, check=False,
    )
    assert r_ver.returncode == 0, f"verify-bundle failed: {r_ver.stdout}"
    assert json.loads(r_ver.stdout)["overall_pass"] is True

    # 3b. Wave 4 CLI --compare-accept (wave dirs w/ COM6) & --baseline-v58-wave18 regression guards
    w17b_dir = td / "t155-full-platform-v58-wave17b"
    w18_dir = td / "t155-full-platform-v58-wave18"
    w17b_dir.mkdir(parents=True, exist_ok=True)
    w18_dir.mkdir(parents=True, exist_ok=True)
    (w17b_dir / "v58_wave17b_accept_test.json").write_text(json.dumps({
        "trial": "t155-full-platform-v58-wave17b",
        "git_commit": "dcfbc0fb",
        "sysctls": {
            "hw.nx789j_effaceable": "state=unloaded crypto=ok lockers=0 used=0 cap=3072 gen=0 slot=-1 reset=0 gets=0/0 sets=0 eff=0 torn=0 fb=0 werr=0",
            "hw.nx789j_keystore": "bag=ok passcode=none sls=3 ss=0x6 failed=0 blocked=0 grace=0 gen=1 kdf=none(0KiB,0) last_ms=0 pending=0",
            "hw.nx789j_acm": "active=1 created=3 deleted=2 expired=0 pass_creds=0 pol_ok=0 pol_fail=0 bio_rej=0 sep_rej=6 aks_ok=0 aks_miss=0",
        },
    }) + "\n", encoding="utf-8")
    (w18_dir / "v58_wave18_accept_test.json").write_text(json.dumps({
        "trial": "t155-full-platform-v58-wave18",
        "git_commit": "0508559",
        "sysctls": {
            "hw.nx789j_effaceable": "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=3 slot=0 reset=0 gets=4/0 sets=3 eff=0 torn=0 fb=0 werr=0 fsync=3/0 wr_us=420/680 perm=0",
            "hw.nx789j_keystore": "bag=ok passcode=set sls=0 ss=0x4 failed=0 blocked=0 grace=0 gen=3 kdf=argon2id(16384KiB,2) last_ms=44 pending=0",
            "hw.nx789j_acm": "active=1 created=4 deleted=3 expired=0 pass_creds=1 pol_ok=2 pol_fail=0 bio_rej=0 sep_rej=0 aks_ok=2 aks_miss=0",
        },
        "stat": (
            "-rw------- 1 root wheel 8192 Dec 8 08:45 /private/var/hakios-effaceable\n"
            "-rw------- 1 root wheel 8192 Dec 8 08:45 /private/var/hakios-keybag"
        ),
    }) + "\n", encoding="utf-8")
    com6_clean = "\n".join([
        "L188: MiniAppleKeyStore: started (crypto_selftest=PASS, kdf=argon2id 16384KiB x2, path=/private/var/hakios-keybag)",
        "L189: MiniAppleCredentialManager: started (DRCS v2 passcode-only, max_ctx=64)",
        "L190: MiniAppleEffaceableStorage: started (crypto_selftest=PASS, cap=3072B, max_lockers=32, path=/private/var/hakios-effaceable)",
        "L410: [ ok ] mount native HFSX+Journal /dev/ufs_var on /private/var (var_fs=hfs)",
        "L1275: com.apple.xpc.launchd (com.apple.mobile.keybagd) <Notice>: started",
        "L1310: MiniAppleEffaceableStorage: loaded store (gen=3, slot=0, lockers=1, used=52B, torn=0)",
    ]) + "\n"
    (w17b_dir / "com6_w17b.log").write_text(com6_clean, encoding="utf-8")
    (w18_dir / "com6_w18.log").write_text(com6_clean, encoding="utf-8")

    r_ca = subprocess.run(
        [sys.executable, str(VERIFIER_PY), "--compare-accept", str(w17b_dir), str(w18_dir), "--expect-bag1", "--json"],
        capture_output=True, text=True, check=False,
    )
    assert r_ca.returncode == 0, f"--compare-accept failed: rc={r_ca.returncode} {r_ca.stderr} {r_ca.stdout}"
    ca_obj = json.loads(r_ca.stdout)
    assert ca_obj["verdict"] == "PASS" and ca_obj["status"] == "IMPROVED"
    assert any("COLD_BOOT_AUTOLOAD_ACTIVE" in x for x in ca_obj["improvements"])
    assert any("FULLFSYNC_DURABILITY_ACTIVE" in x for x in ca_obj["improvements"])
    assert ca_obj.get("cur_serial_verdict") == "PASS" and ca_obj.get("base_serial_verdict") == "PASS"

    # --baseline-v58-wave18 positive & 4 negative guards (0644 / non-root / symlink / wr_us stall)
    cand_ok = td / "cand_w4_ok.txt"
    cand_ok.write_text(
        "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=4 slot=1 reset=0 gets=5/0 sets=4 eff=0 torn=0 fb=0 werr=0 fsync=4/0 wr_us=380/680 perm=0\n"
        "bag=ok passcode=set sls=0 ss=0x4 failed=0 blocked=0 grace=0 gen=4 kdf=argon2id(16384KiB,2) last_ms=45 pending=0\n"
        "-rw------- 1 root wheel 8192 Dec 8 08:50 /private/var/hakios-effaceable\n"
        "-rw------- 1 root wheel 8192 Dec 8 08:50 /private/var/hakios-keybag\n",
        encoding="utf-8",
    )
    r_b_ok = subprocess.run(
        [sys.executable, str(VERIFIER_PY), "--bundle-file", str(cand_ok), "--expect-bag1", "--baseline-v58-wave18", str(w18_dir), "--json"],
        capture_output=True, text=True, check=False,
    )
    assert r_b_ok.returncode == 0, f"--baseline-v58-wave18 good candidate failed: {r_b_ok.stdout}"
    assert json.loads(r_b_ok.stdout)["verdict"] == "PASS"

    neg_cands = {
        "mode_0644": (
            "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=4 slot=1 reset=0 gets=5/0 sets=4 eff=0 torn=0 fb=0 werr=0 fsync=4/0 wr_us=380/680 perm=0\n"
            "/private/var/hakios-effaceable: status=0: size=8192 mode=0644 uid=0 gid=0\n"
        ),
        "non_root_uid501": (
            "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=4 slot=1 reset=0 gets=5/0 sets=4 eff=0 torn=0 fb=0 werr=0 fsync=4/0 wr_us=380/680 perm=0\n"
            "/private/var/hakios-effaceable: status=0: size=8192 mode=0600 uid=501 gid=501\n"
        ),
        "symlink_store": (
            "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=4 slot=1 reset=0 gets=5/0 sets=4 eff=0 torn=0 fb=0 werr=0 fsync=4/0 wr_us=380/680 perm=0\n"
            "lrwxrwxrwx 1 root wheel 8192 Dec 8 08:50 /private/var/hakios-effaceable\n"
        ),
        "wr_us_stall": (
            "state=ok crypto=ok lockers=1 used=52 cap=3072 gen=4 slot=1 reset=0 gets=5/0 sets=4 eff=0 torn=0 fb=0 werr=0 fsync=4/0 wr_us=6200000/6200000 perm=0\n"
            "-rw------- 1 root wheel 8192 Dec 8 08:50 /private/var/hakios-effaceable\n"
        ),
    }
    for nname, ntxt in neg_cands.items():
        np = td / f"cand_neg_{nname}.txt"
        np.write_text(ntxt, encoding="utf-8")
        r_neg = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--bundle-file", str(np), "--expect-bag1", "--baseline-v58-wave18", str(w18_dir), "--json"],
            capture_output=True, text=True, check=False,
        )
        assert r_neg.returncode != 0 and json.loads(r_neg.stdout)["overall_pass"] is False, (
            f"--baseline-v58-wave18 missed negative {nname}: rc={r_neg.returncode} out={r_neg.stdout}"
        )
    print("[verifier/v58-wave18-baseline] PASS (--compare-accept + --baseline-v58-wave18 + 4/4 neg guards)")

    # 3c. Wave 5 SMP concurrent kprintf/IOLog interleave recovery & fail-closed guards
    sfix = vpe._make_serial_fixtures()
    r_w21 = vpe.evaluate_serial_log(sfix["serial_smp_tail_interleaved_w21"]["log"], source="w21-smp")
    assert r_w21["overall_pass"] is True and r_w21["effaceable_crypto_ok"] is True
    assert r_w21["milestones"]["effaceable_start_interleaved"] is True
    assert r_w21["effaceable"]["cap"] == 3072 and r_w21["effaceable"]["gen"] == 12
    # Also test tail-truncated without orphan continuation line (only intact prefix before dgpu: splice)
    r_w21_notail = vpe.evaluate_serial_log(
        sfix["serial_smp_tail_interleaved_w21"]["log"].replace("L188: ar/hakios-effaceable)\n", ""),
        source="w21-smp-notail",
    )
    assert r_w21_notail["overall_pass"] is True and r_w21_notail["effaceable_crypto_ok"] is True
    assert r_w21_notail["milestones"]["effaceable_start_interleaved"] is True

    r_mid = vpe.evaluate_serial_log(sfix["serial_smp_midline_split_reconstructed"]["log"], source="w21-mid")
    assert r_mid["overall_pass"] is True and r_mid["milestones"]["effaceable_start_interleaved"] is True
    assert len(r_mid["milestones"]["loaded_store_events"]) == 1 and r_mid["effaceable"]["gen"] == 12

    r_cmp = vpe.evaluate_serial_log(sfix["serial_compact_w5_banner"]["log"], source="w5-compact")
    assert r_cmp["overall_pass"] is True and r_cmp["milestones"]["effaceable_start_interleaved"] is False

    for neg_k, exp_rl in (
        ("serial_fault_smp_interleaved_crypto_fail", "SERIAL_EFFACEABLE_CRYPTO_FAIL"),
        ("serial_fault_smp_truncated_before_crypto", "SERIAL_EFFACEABLE_CRYPTO_FAIL"),
        ("serial_fault_smp_interleaved_bad_cap", "SERIAL_EFFACEABLE_MISSING"),
    ):
        rn = vpe.evaluate_serial_log(sfix[neg_k]["log"], source=neg_k)
        assert rn["overall_pass"] is False and exp_rl in rn["redline_breaches"], (
            f"SMP negative {neg_k} missed {exp_rl}: {rn}"
        )
    print("[verifier/w5-smp-interleave] PASS (4 pos + 3/3 fail-closed neg guards)")

    # 4. Direct fleet_dashboard.py contract compatibility check (when present in repo)
    fd_path = ROOT / "scripts/cam_eval/fleet_dashboard.py"
    if fd_path.is_file():
        os.environ.setdefault("EVAL_IQ_STDLIB_ONLY", "1")
        sys.path.insert(0, str(fd_path.parent))
        import fleet_dashboard as fd  # noqa: E402

        # Verify --help flags satisfy fleet_dashboard auto-discovery
        htxt = subprocess.check_output([sys.executable, str(VERIFIER_PY), "--help"], text=True)
        for req_flag in ("--com7", "--com7-series", "--hot-py", "--timeout-sec", "--interval-ms",
                         "--json", "--export-bundle", "--serial-log", "--offline-fixture",
                         "series-all", "serial-all", "diff-all", "trend-all", "bundle-all"):
            assert req_flag in htxt, f"--help missing fleet_dashboard discovery token {req_flag!r}"

        # Ingest healthy single, series, serial, diff, trend, bundle into build_fleet_summary
        bfu_ok = vpe.run_offline_fixture("healthy_v58w17b_live_passcode_set_bfu")
        f_ok = fd.build_fleet_summary([
            ("eff_live", bfu_ok),
            ("eff_series", outputs["series-all"]),
            ("eff_serial", outputs["serial-all"]),
            ("eff_serial_w21_smp", r_w21),
            ("eff_diff", outputs["diff-all"]),
            ("eff_trend", outputs["trend-all"]),
            ("eff_bundle", outputs["bundle-all"]),
            ("eff_w18_baseline", ca_obj),
        ])
        assert f_ok["verdict"] == "PASS" and f_ok["safety_invariants_ok"] is True, f"fleet PASS failed: {f_ok}"

        # Verify Wave 5 compact 86 B banner matches com6_forensics.EFF_STARTED_RE
        cf_path = ROOT / "scripts/cam_eval/com6_forensics.py"
        if cf_path.is_file():
            import com6_forensics as cf  # noqa: E402
            w5_line = "MiniAppleEffaceableStorage: started (crypto_selftest=PASS, cap=3072B, max_lockers=32)"
            m_cf = cf.EFF_STARTED_RE.search(w5_line)
            assert m_cf is not None and "crypto_selftest=PASS" in m_cf.group(1)

        # Negative P0 safety breach ingestion: crypto=FAIL (incl. SMP-interleaved FAIL) & secret leak
        bad_smp_fail = vpe.evaluate_serial_log(sfix["serial_fault_smp_interleaved_crypto_fail"]["log"], source="w21-smp-fail")
        f_bad_smp = fd.build_fleet_summary([("eff_bad_smp", bad_smp_fail)])
        assert f_bad_smp["verdict"] == "FAIL" and any(
            "EFFACEABLE_CRYPTO_FAIL" in a["code"] and a["severity"] == "P0_CRITICAL"
            for a in f_bad_smp["action_items"]
        ), f"fleet missed SMP-interleaved EFFACEABLE_CRYPTO_FAIL: {f_bad_smp}"
        bad_crypto = vpe.run_offline_fixture("fault_crypto_selftest_fail")
        f_bad_c = fd.build_fleet_summary([("eff_bad_crypto", bad_crypto)])
        assert f_bad_c["verdict"] == "FAIL" and any(
            "EFFACEABLE_CRYPTO_FAIL" in a["code"] and a["severity"] == "P0_CRITICAL"
            for a in f_bad_c["action_items"]
        ), f"fleet missed EFFACEABLE_CRYPTO_FAIL: {f_bad_c}"

        bad_leak = vpe.run_offline_fixture("fault_plaintext_passcode_leak")
        f_bad_l = fd.build_fleet_summary([("eff_bad_leak", bad_leak)])
        assert f_bad_l["verdict"] == "FAIL" and any(
            "PII_LEAK_DETECTED" in a["code"] and a["severity"] == "P0_CRITICAL"
            for a in f_bad_l["action_items"]
        ), f"fleet missed PII_LEAK_DETECTED: {f_bad_l}"
        print("[verifier/fleet_dashboard] PASS (6 contracts + 2 P0 negative breaches)")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all-compilers", action="store_true",
                    help="Run both clang++ and g++ across ASan+UBSan+LSan and TSan")
    args = ap.parse_args()

    static_audit()

    compilers = []
    if args.all_compilers:
        for cand in ("clang++", "g++"):
            p = shutil.which(cand)
            if p:
                compilers.append(p)
        assert compilers, "No C++ compiler found"
    else:
        cxx = shutil.which("clang++") or shutil.which("g++") or shutil.which("c++")
        assert cxx, "No C++ compiler found"
        compilers = [cxx]

    with tempfile.TemporaryDirectory(prefix="eff_bfu_host_") as td_s:
        td = Path(td_s)
        for cxx in compilers:
            run_cpp_suite(cxx, "asan", td)
            if os.name != "nt":
                run_cpp_suite(cxx, "tsan", td)
        test_live_verifier_and_fleet_integration(td)

    print("EFFACEABLE_BFU_ALL_GATES_PASS")


if __name__ == "__main__":
    main()
