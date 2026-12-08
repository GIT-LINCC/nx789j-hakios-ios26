#!/usr/bin/env python3
"""Host ASan+UBSan+LSan & TSan unit test suite for NX789J MiniAppleEffaceableStorage.

Covers:
  1. Static contract, LF hygiene, and hardware-safety redline audit on
     MiniAppleEffaceableStorageCore.h and MiniAppleEffaceableStorage.cpp.
  2. Compiled C++17 ASan+UBSan+LSan (and optional TSan) suite exercising
     MiniAppleEffaceableStorageCore.h across all state transitions:
     - SHA-256 KAT & fresh empty startup (zero regression on passwordless boot)
     - Exact 23G90 keybagd storeBlastableBytes / loadBlastableBytes / effaceBlastableBytes
       52-byte ('BAG1' = 0x42414731) & 'LwVM' round-trips, size probes & short reads
     - Cold re-open / reboot persistence (both single-slot and dual-slot)
     - Dual-slot torn-write recovery (corrupt slot 0 or slot 1, partial read, non-zero padding,
       bad SHA-256, duplicate/overlapping metadata rejection)
     - Double-corruption safe fallback (never leaks corrupt bytes, never blocks boot, self-heals)
     - Boot-arg passcode_reset=1 synchronous dual-slot clear & zero old-secret remnant check
     - Early-boot read-only /private/var deferred load & write refusal (kIOReturnNotWritable)
     - Write-error atomic rollback (RAM/disk never diverge)
     - Security/boundary invariants: 'DONE' sentinel, '****' wildcard refusal, private bit 23,
       protected bit 31, bit-31-masked tag lookup, 1024B/3072B/32-locker capacity limits,
       20B generateNonce boot caching, zero heap leaks (allocs == frees)
     - Multi-threaded mutex-guarded concurrency stress (TSan-clean).
"""
import argparse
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
SELF_PY = Path(__file__).resolve()

CPP_TEST = r'''
#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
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

struct MockDisk {
	uint8_t  slots[2][RW_EFF_SLOT_SIZE];
	int      slotState[2] = { 1, 1 }; /* 0=valid bytes, 1=ENOENT/EOF, -1=IO error/short */
	bool     writable = true;
	bool     failWrites = false;
	uint64_t rngState = 0x71e3a59c4d2b180full;
	size_t   allocs = 0;
	size_t   frees = 0;

	MockDisk() {
		std::memset(slots, 0, sizeof(slots));
	}
};

static uint64_t
next_u64(MockDisk *d)
{
	uint64_t x = d->rngState;
	x ^= x << 13;
	x ^= x >> 7;
	x ^= x << 17;
	d->rngState = x;
	return x;
}

static int
cb_read_slot(void *ctx, uint32_t slotIdx, uint8_t buf[RW_EFF_SLOT_SIZE])
{
	MockDisk *d = (MockDisk *)ctx;
	if (slotIdx >= 2u) {
		return -1;
	}
	if (d->slotState[slotIdx] != 0) {
		return d->slotState[slotIdx];
	}
	std::memcpy(buf, d->slots[slotIdx], RW_EFF_SLOT_SIZE);
	return 0;
}

static int
cb_write_slot(void *ctx, uint32_t slotIdx, const uint8_t buf[RW_EFF_SLOT_SIZE])
{
	MockDisk *d = (MockDisk *)ctx;
	if (slotIdx >= 2u || d->failWrites || !d->writable) {
		return -1;
	}
	std::memcpy(d->slots[slotIdx], buf, RW_EFF_SLOT_SIZE);
	d->slotState[slotIdx] = 0;
	return 0;
}

static void
cb_rand(void *ctx, uint8_t *buf, size_t len)
{
	MockDisk *d = (MockDisk *)ctx;
	for (size_t i = 0; i < len; i++) {
		buf[i] = (uint8_t)(next_u64(d) & 0xffu);
	}
}

static void *
cb_alloc(void *ctx, size_t len)
{
	MockDisk *d = (MockDisk *)ctx;
	d->allocs++;
	return std::malloc(len);
}

static void
cb_free(void *ctx, void *ptr, size_t len)
{
	(void)len;
	MockDisk *d = (MockDisk *)ctx;
	if (ptr != nullptr) {
		d->frees++;
		std::free(ptr);
	}
}

static bool
cb_writable(void *ctx)
{
	return ((MockDisk *)ctx)->writable;
}

static void
init_engine(struct RwEffEngine *eng, MockDisk *disk, bool resetReq = false)
{
	struct RwEffPlatformOps ops = {};
	ops.ctx = disk;
	ops.readSlot = cb_read_slot;
	ops.writeSlot = cb_write_slot;
	ops.randomBytes = cb_rand;
	ops.allocBuf = cb_alloc;
	ops.freeBuf = cb_free;
	ops.isStorageWritable = cb_writable;
	rw_eff_engine_init(eng, &ops);
	eng->resetRequested = resetReq;
}

static std::vector<uint8_t>
make_bag1_wipe_record(uint32_t tag, uint8_t seed)
{
	/* Exact 23G90 keybagd storeWipeIDInfo 0x34 (52B) layout: [tag:4 LE][iv:16][key:32] */
	std::vector<uint8_t> v(0x34u, 0u);
	v[0] = (uint8_t)(tag & 0xffu);
	v[1] = (uint8_t)((tag >> 8) & 0xffu);
	v[2] = (uint8_t)((tag >> 16) & 0xffu);
	v[3] = (uint8_t)((tag >> 24) & 0xffu);
	for (size_t i = 4u; i < v.size(); i++) {
		v[i] = (uint8_t)((seed + i * 17u) & 0xffu);
	}
	return v;
}

int
main(void)
{
	/* T1: Fresh empty startup & SHA-256 KAT */
	{
		MockDisk disk;
		struct RwEffEngine eng;
		init_engine(&eng, &disk);

		CHECK(eng.cryptoGood, "T1.1 SHA-256 startup KAT passed");
		CHECK(rw_eff_get_capacity(&eng) == RW_EFF_CAPACITY, "T1.2 capacity == 3072");
		CHECK(rw_eff_is_formatted(&eng) == 1u, "T1.3 isFormatted == 1 on fresh boot");

		uint8_t out[64];
		size_t actual = 999u;
		CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_NOT_FOUND &&
		      actual == 0u, "T1.4 BAG1 absent on fresh boot -> NOT_FOUND");

		uint32_t sp = 0u;
		CHECK(rw_eff_locker_space(&eng, RW_EFF_TAG_BAG1, &sp) == RW_EFF_RET_SUCCESS &&
		      sp == RW_EFF_MAX_LOCKER_DATA, "T1.5 lockerSpace == 1024 on empty store");
		CHECK(disk.slotState[0] == 1 && disk.slotState[1] == 1, "T1.6 read-only queries do not create disk file");
		CHECK(disk.allocs == disk.frees, "T1.7 zero heap leaks");
	}

	/* T2: Exact 23G90 keybagd BAG1 / LwVM / multi-locker store, load, probe, short-read, overwrite, efface */
	{
		MockDisk disk;
		struct RwEffEngine eng;
		init_engine(&eng, &disk);

		auto bag1_v1 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0x11u);
		auto bag1_v2 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0x55u);
		std::vector<uint8_t> lwvm(64u, 0xA3u);
		std::vector<uint8_t> emf(32u, 0x7Eu);
		std::vector<uint8_t> dkey(40u, 0x3Cu);

		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, bag1_v1.data(), bag1_v1.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T2.1 storeBlastableBytes('BAG1', 52B) succeeds");
		CHECK(eng.newestSlot == 0 && eng.record.generation == 1u, "T2.2 first write lands in slot 0 gen 1");

		/* Exact load (52B) */
		uint8_t buf[128];
		size_t actual = 0u;
		std::memset(buf, 0xcc, sizeof(buf));
		CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, buf, bag1_v1.size(), &actual, true, false) == RW_EFF_RET_SUCCESS &&
		      actual == bag1_v1.size() && std::memcmp(buf, bag1_v1.data(), bag1_v1.size()) == 0,
		    "T2.3 loadBlastableBytes('BAG1') exact 52B round-trip");

		/* Size probe (NULL buf / cap 0) */
		actual = 0u;
		CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, nullptr, 0u, &actual, true, false) == RW_EFF_RET_SUCCESS &&
		      actual == bag1_v1.size(),
		    "T2.4 getLocker size probe returns actualLen=52");

		/* Short buffer read (16B) copies prefix and still reports full 52B actualLen */
		uint8_t shortBuf[16];
		std::memset(shortBuf, 0, sizeof(shortBuf));
		actual = 0u;
		CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, shortBuf, sizeof(shortBuf), &actual, true, false) == RW_EFF_RET_SUCCESS &&
		      actual == bag1_v1.size() && std::memcmp(shortBuf, bag1_v1.data(), sizeof(shortBuf)) == 0,
		    "T2.5 short buffer copies 16B and reports actualLen=52");

		/* Multi-locker store ('LwVM', 'EMF!', 'Dkey') */
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_LWVM, lwvm.data(), lwvm.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T2.6 store LwVM (64B) -> slot 1 gen 2");
		CHECK(eng.newestSlot == 1 && eng.record.generation == 2u, "T2.7 ping-pong to slot 1 gen 2");
		CHECK(rw_eff_set_locker(&eng, 0x454d4621u, emf.data(), emf.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T2.8 store EMF! (32B)");
		CHECK(rw_eff_set_locker(&eng, 0x446b6579u, dkey.data(), dkey.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T2.9 store Dkey (40B)");
		CHECK(eng.record.lockerCount == 4u && eng.record.usedPayload == 52u + 64u + 32u + 40u,
		    "T2.10 lockerCount=4 usedPayload=188");

		/* Overwrite BAG1 with v2, resize LwVM smaller, efface middle locker EMF! */
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, bag1_v2.data(), bag1_v2.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T2.11 rotate BAG1 to v2");
		std::vector<uint8_t> lwvm_small(20u, 0x91u);
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_LWVM, lwvm_small.data(), lwvm_small.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T2.12 shrink LwVM from 64B to 20B (compaction)");
		CHECK(rw_eff_efface_locker(&eng, 0x454d4621u, true, false) == RW_EFF_RET_SUCCESS,
		    "T2.13 efface middle locker EMF!");
		CHECK(rw_eff_efface_locker(&eng, 0x454d4621u, true, false) == RW_EFF_RET_NOT_FOUND,
		    "T2.14 second efface EMF! returns NOT_FOUND");
		CHECK(eng.record.lockerCount == 3u && eng.record.usedPayload == 52u + 20u + 40u,
		    "T2.15 compacted lockerCount=3 usedPayload=112");

		/* Verify remaining lockers byte-exact */
		CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, buf, sizeof(buf), &actual, true, false) == RW_EFF_RET_SUCCESS &&
		      actual == 52u && std::memcmp(buf, bag1_v2.data(), 52u) == 0,
		    "T2.16 BAG1 v2 intact after compaction");
		CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_LWVM, buf, sizeof(buf), &actual, true, false) == RW_EFF_RET_SUCCESS &&
		      actual == 20u && std::memcmp(buf, lwvm_small.data(), 20u) == 0,
		    "T2.17 LwVM 20B intact after compaction");
		CHECK(rw_eff_get_locker(&eng, 0x446b6579u, buf, sizeof(buf), &actual, true, false) == RW_EFF_RET_SUCCESS &&
		      actual == 40u && std::memcmp(buf, dkey.data(), 40u) == 0,
		    "T2.18 Dkey 40B intact after compaction");
		CHECK(rw_eff_efface_locker(&eng, RW_EFF_TAG_BAG1, true, false) == RW_EFF_RET_SUCCESS &&
		      rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, buf, sizeof(buf), &actual, true, false) == RW_EFF_RET_NOT_FOUND,
		    "T2.19 effaceBlastableBytes('BAG1') removes BAG1");
		CHECK(disk.allocs == disk.frees, "T2.20 zero heap leaks");
	}

	/* T3: Re-open / cold reboot persistence (single-slot and dual-slot) */
	{
		MockDisk disk;
		auto bag1 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0x22u);
		std::vector<uint8_t> lwvm(48u, 0x4Du);

		/* Single-slot write -> reboot (slot 0 present, slot 1 clean EOF) */
		{
			struct RwEffEngine eng;
			init_engine(&eng, &disk);
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, bag1.data(), bag1.size(), true, false) == RW_EFF_RET_SUCCESS,
			    "T3.1 single-slot write BAG1");
		}
		{
			struct RwEffEngine eng2;
			init_engine(&eng2, &disk);
			uint8_t out[64];
			size_t actual = 0u;
			CHECK(rw_eff_get_locker(&eng2, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
			      actual == bag1.size() && std::memcmp(out, bag1.data(), bag1.size()) == 0,
			    "T3.2 cold re-open recovers single-slot BAG1");
			CHECK(eng2.stats.tornRecoveries == 0u && !eng2.corruptFallback && eng2.newestSlot == 0,
			    "T3.3 clean EOF on slot 1 does NOT flag torn recovery");
			CHECK(rw_eff_set_locker(&eng2, RW_EFF_TAG_LWVM, lwvm.data(), lwvm.size(), true, false) == RW_EFF_RET_SUCCESS,
			    "T3.4 second write populates slot 1 gen 2");
		}
		/* Dual-slot reboot -> picks higher generation (slot 1 gen 2) */
		{
			struct RwEffEngine eng3;
			init_engine(&eng3, &disk);
			uint8_t out[64];
			size_t actual = 0u;
			CHECK(rw_eff_get_locker(&eng3, RW_EFF_TAG_LWVM, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
			      actual == lwvm.size() && std::memcmp(out, lwvm.data(), lwvm.size()) == 0 &&
			      eng3.newestSlot == 1 && eng3.record.generation == 2u,
			    "T3.5 dual-slot re-open picks higher generation slot 1");
		}
		CHECK(disk.allocs == disk.frees, "T3.6 zero heap leaks");
	}

	/* T4: Dual-slot torn-write recovery (both directions + structural tampering + partial IO read) */
	{
		MockDisk disk;
		auto v1 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0x31u);
		auto v2 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0x32u);
		auto v3 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0x33u);

		{
			struct RwEffEngine eng;
			init_engine(&eng, &disk);
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, v1.data(), v1.size(), true, false) == RW_EFF_RET_SUCCESS, "T4.1 write v1 (slot 0 gen 1)");
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, v2.data(), v2.size(), true, false) == RW_EFF_RET_SUCCESS, "T4.2 write v2 (slot 1 gen 2)");
		}

		/* Flip 1 bit in slot 1 payload -> must fall back to slot 0 (v1) */
		disk.slots[1][330] ^= 0x01u;
		{
			struct RwEffEngine eng;
			init_engine(&eng, &disk);
			uint8_t out[64];
			size_t actual = 0u;
			CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
			      actual == v1.size() && std::memcmp(out, v1.data(), v1.size()) == 0,
			    "T4.3 torn slot 1 recovers slot 0 (v1)");
			CHECK(eng.stats.tornRecoveries == 1u && eng.newestSlot == 0 && !eng.corruptFallback,
			    "T4.4 tornRecoveries==1 newestSlot==0");
			/* Next write heals slot 1 with v2 at gen 2, then v3 at slot 0 gen 3 */
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, v2.data(), v2.size(), true, false) == RW_EFF_RET_SUCCESS, "T4.5 heal slot 1 with v2");
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, v3.data(), v3.size(), true, false) == RW_EFF_RET_SUCCESS, "T4.6 write v3 to slot 0 gen 3");
		}

		/* Corrupt slot 0 (non-zero trailing padding + recomputed digest? No, raw corrupt) -> recover slot 1 (v2) */
		disk.slots[0][0] ^= 0xffu;
		{
			struct RwEffEngine eng;
			init_engine(&eng, &disk);
			uint8_t out[64];
			size_t actual = 0u;
			CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
			      actual == v2.size() && std::memcmp(out, v2.data(), v2.size()) == 0 &&
			      eng.stats.tornRecoveries == 1u && eng.newestSlot == 1,
			    "T4.7 torn slot 0 recovers slot 1 (v2)");
		}

		/* Forged digest with non-zero trailing payload byte MUST fail structural validation! */
		{
			struct RwEffRecord forged;
			std::memcpy(&forged, disk.slots[1], sizeof(forged));
			forged.payload[RW_EFF_CAPACITY - 1u] = 0xAAu;
			rw_eff_record_compute_digest(&forged, forged.digest);
			CHECK(!rw_eff_record_validate(&forged), "T4.8 non-zero trailing payload rejected even with valid SHA-256");

			/* Forged duplicate tag must fail */
			std::memcpy(&forged, disk.slots[1], sizeof(forged));
			forged.lockerCount = 2u;
			forged.meta[1].typeId = RW_EFF_TAG_BAG1 | RW_EFF_TAG_PROTECTED_BIT;
			forged.meta[1].offset = forged.meta[0].length;
			forged.meta[1].length = 4u;
			forged.usedPayload = (uint32_t)forged.meta[0].length + 4u;
			rw_eff_record_compute_digest(&forged, forged.digest);
			CHECK(!rw_eff_record_validate(&forged), "T4.9 duplicate bit-31-aliased tag rejected even with valid SHA-256");
		}

		/* Partial/IO-error slot 0 (-1) still recovers valid slot 1 */
		disk.slotState[0] = -1;
		{
			struct RwEffEngine eng;
			init_engine(&eng, &disk);
			uint8_t out[64];
			size_t actual = 0u;
			CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
			      actual == v2.size() && eng.stats.tornRecoveries == 1u,
			    "T4.10 IO error on slot 0 recovers valid slot 1");
		}
		CHECK(disk.allocs == disk.frees, "T4.11 zero heap leaks");
	}

	/* T5: Double-corruption safe fallback & self-heal */
	{
		MockDisk disk;
		std::memset(disk.slots[0], 0xDE, RW_EFF_SLOT_SIZE);
		std::memset(disk.slots[1], 0xAD, RW_EFF_SLOT_SIZE);
		disk.slotState[0] = 0;
		disk.slotState[1] = 0;

		struct RwEffEngine eng;
		init_engine(&eng, &disk);
		uint8_t out[64];
		size_t actual = 77u;
		CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_NOT_FOUND &&
		      actual == 0u, "T5.1 double-corrupt falls back cleanly to NOT_FOUND (never leaks garbage)");
		CHECK(eng.corruptFallback && eng.stats.corruptFallbacks == 1u && rw_eff_is_formatted(&eng) == 1u,
		    "T5.2 corruptFallback recorded without blocking boot");

		/* Self-heal on next setLocker */
		auto fresh = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0x99u);
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, fresh.data(), fresh.size(), true, false) == RW_EFF_RET_SUCCESS &&
		      !eng.corruptFallback && eng.newestSlot == 0 && eng.record.generation == 1u,
		    "T5.3 setLocker self-heals double-corrupt store");

		/* Re-open after self-heal recovers fresh BAG1 cleanly */
		struct RwEffEngine eng2;
		init_engine(&eng2, &disk);
		CHECK(rw_eff_get_locker(&eng2, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
		      actual == fresh.size() && std::memcmp(out, fresh.data(), fresh.size()) == 0 &&
		      !eng2.corruptFallback,
		    "T5.4 re-open after self-heal loads fresh BAG1");
		CHECK(disk.allocs == disk.frees, "T5.5 zero heap leaks");
	}

	/* T6: passcode_reset=1 synchronous dual-slot clear */
	{
		MockDisk disk;
		auto bag1 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0x66u);
		std::vector<uint8_t> lwvm(36u, 0xEEu);
		{
			struct RwEffEngine eng;
			init_engine(&eng, &disk);
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, bag1.data(), bag1.size(), true, false) == RW_EFF_RET_SUCCESS, "T6.1 seed BAG1");
			CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_LWVM, lwvm.data(), lwvm.size(), true, false) == RW_EFF_RET_SUCCESS, "T6.2 seed LwVM");
		}
		/* Reboot with passcode_reset=1 */
		{
			struct RwEffEngine eng;
			init_engine(&eng, &disk, /*resetReq=*/true);
			uint8_t out[64];
			size_t actual = 0u;
			CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_NOT_FOUND &&
			      eng.stats.resets == 1u && eng.record.lockerCount == 0u && eng.newestSlot == 1 && eng.record.generation == 4u,
			    "T6.3 passcode_reset=1 clears both slots synchronously with monotonic generation > prevMaxGen");
			/* Verify old wipe bytes are completely gone from BOTH raw 4 KiB disk slots */
			bool foundOld = false;
			for (int s = 0; s < 2; s++) {
				for (size_t off = 0; off + bag1.size() <= RW_EFF_SLOT_SIZE; off++) {
					if (std::memcmp(disk.slots[s] + off, bag1.data(), bag1.size()) == 0) {
						foundOld = true;
					}
				}
			}
			CHECK(!foundOld, "T6.4 zero old BAG1 secret remnants in either disk slot");
		}
		/* Reboot normally afterwards -> clean empty valid dual-slot store */
		{
			struct RwEffEngine eng;
			init_engine(&eng, &disk, /*resetReq=*/false);
			uint8_t out[64];
			size_t actual = 0u;
			CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_NOT_FOUND &&
			      !eng.corruptFallback && eng.stats.tornRecoveries == 0u && eng.record.generation == 4u,
			    "T6.5 post-reset normal boot loads valid empty dual-slot store");
		}
		CHECK(disk.allocs == disk.frees, "T6.6 zero heap leaks");
	}

	/* T7: Early-boot read-only /private/var deferred load & write guard */
	{
		MockDisk disk;
		auto bag1 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0x44u);
		{
			struct RwEffEngine seed;
			init_engine(&seed, &disk);
			CHECK(rw_eff_set_locker(&seed, RW_EFF_TAG_BAG1, bag1.data(), bag1.size(), true, false) == RW_EFF_RET_SUCCESS, "T7.1 seed BAG1");
		}
		disk.writable = false;
		struct RwEffEngine eng;
		init_engine(&eng, &disk);
		uint8_t out[64];
		size_t actual = 0u;
		CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_NOT_FOUND &&
		      !eng.loaded && eng.ephemeralReady,
		    "T7.2 early RO boot serves ephemeral empty without latching loaded");
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, bag1.data(), bag1.size(), true, false) == RW_EFF_RET_NOT_WRITABLE,
		    "T7.3 setLocker refused with NOT_WRITABLE while /private/var RO");
		CHECK(rw_eff_efface_locker(&eng, RW_EFF_TAG_BAG1, true, false) == RW_EFF_RET_NOT_WRITABLE,
		    "T7.4 effaceLocker refused with NOT_WRITABLE while /private/var RO");

		/* /private/var mounts RW -> lazy load immediately recovers real BAG1 */
		disk.writable = true;
		CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
		      eng.loaded && actual == bag1.size() && std::memcmp(out, bag1.data(), bag1.size()) == 0,
		    "T7.5 lazy load recovers real BAG1 once /private/var becomes writable");
		CHECK(disk.allocs == disk.frees, "T7.6 zero heap leaks");
	}

	/* T8: Write-error atomic rollback (RAM never diverges from disk) */
	{
		MockDisk disk;
		struct RwEffEngine eng;
		init_engine(&eng, &disk);
		auto v1 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0x71u);
		auto v2 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0x72u);

		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, v1.data(), v1.size(), true, false) == RW_EFF_RET_SUCCESS, "T8.1 persist v1");
		uint64_t genBefore = eng.record.generation;
		int slotBefore = eng.newestSlot;

		disk.failWrites = true;
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, v2.data(), v2.size(), true, false) == RW_EFF_RET_IO_ERROR,
		    "T8.2 failed setLocker returns IO_ERROR");
		CHECK(eng.record.generation == genBefore && eng.newestSlot == slotBefore,
		    "T8.3 generation/slot unchanged on write failure");
		CHECK(rw_eff_efface_locker(&eng, RW_EFF_TAG_BAG1, true, false) == RW_EFF_RET_IO_ERROR,
		    "T8.4 failed effaceLocker returns IO_ERROR");

		uint8_t out[64];
		size_t actual = 0u;
		CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
		      actual == v1.size() && std::memcmp(out, v1.data(), v1.size()) == 0,
		    "T8.5 RAM still holds intact v1 after write failures");

		disk.failWrites = false;
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, v2.data(), v2.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T8.6 write succeeds after disk recovers");
		CHECK(disk.allocs == disk.frees, "T8.7 zero heap leaks");
	}

	/* T9: Security redlines, tag masking, capacity/locker ceilings, generateNonce */
	{
		MockDisk disk;
		struct RwEffEngine eng;
		init_engine(&eng, &disk);
		uint8_t dummy[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
		uint8_t out[1024];
		size_t actual = 0u;

		/* Sentinel 'DONE', wildcard '****', zero tag */
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_DONE, dummy, sizeof(dummy), true, false) == RW_EFF_RET_BAD_ARGUMENT,
		    "T9.1 create 'DONE' sentinel rejected");
		CHECK(rw_eff_efface_locker(&eng, RW_EFF_TAG_DONE, true, false) == RW_EFF_RET_BAD_ARGUMENT,
		    "T9.2 efface 'DONE' sentinel rejected");
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_WILDCARD, dummy, sizeof(dummy), true, false) == RW_EFF_RET_BAD_ARGUMENT,
		    "T9.3 create '****' wildcard rejected");
		CHECK(rw_eff_efface_locker(&eng, RW_EFF_TAG_WILDCARD, true, false) == RW_EFF_RET_NOT_PERMITTED,
		    "T9.4 efface '****' wildcard ALWAYS rejected (NOT_PERMITTED)");
		CHECK(rw_eff_efface_locker(&eng, RW_EFF_TAG_WILDCARD, false, false) == RW_EFF_RET_NOT_PERMITTED,
		    "T9.5 even internal wildcard efface refused (zero mass-wipe safety)");
		CHECK(rw_eff_set_locker(&eng, 0u, dummy, sizeof(dummy), true, false) == RW_EFF_RET_BAD_ARGUMENT,
		    "T9.6 zero tag rejected");

		/* Private bit 23 */
		uint32_t privTag = 0x41804243u; /* bit 23 set */
		CHECK(rw_eff_set_locker(&eng, privTag, dummy, sizeof(dummy), /*isExternal=*/true, false) == RW_EFF_RET_NOT_PRIVILEGED,
		    "T9.7 external set private locker rejected");
		CHECK(rw_eff_set_locker(&eng, privTag, dummy, sizeof(dummy), /*isExternal=*/false, false) == RW_EFF_RET_SUCCESS,
		    "T9.8 internal set private locker allowed");
		CHECK(rw_eff_get_locker(&eng, privTag, out, sizeof(out), &actual, /*isExternal=*/true, false) == RW_EFF_RET_NOT_PRIVILEGED,
		    "T9.9 external get private locker rejected");
		CHECK(rw_eff_efface_locker(&eng, privTag, /*isExternal=*/true, false) == RW_EFF_RET_NOT_PRIVILEGED,
		    "T9.10 external efface private locker rejected");
		CHECK(rw_eff_efface_locker(&eng, privTag, /*isExternal=*/false, false) == RW_EFF_RET_SUCCESS,
		    "T9.11 internal efface private locker allowed");

		/* Protected bit 31 & bit-31-masked tag lookup */
		uint32_t protBag = RW_EFF_TAG_BAG1 | RW_EFF_TAG_PROTECTED_BIT;
		CHECK(rw_eff_set_locker(&eng, protBag, dummy, sizeof(dummy), true, /*isUntrusted=*/true) == RW_EFF_RET_NOT_PRIVILEGED,
		    "T9.12 untrusted set protected locker rejected");
		CHECK(rw_eff_set_locker(&eng, protBag, dummy, sizeof(dummy), true, /*isUntrusted=*/false) == RW_EFF_RET_SUCCESS,
		    "T9.13 trusted set protected locker allowed");
		CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, /*isUntrusted=*/true) == RW_EFF_RET_NOT_PRIVILEGED,
		    "T9.14 untrusted get of protected locker via unmasked tag rejected");
		CHECK(rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, /*isUntrusted=*/false) == RW_EFF_RET_SUCCESS &&
		      actual == sizeof(dummy),
		    "T9.15 trusted get matches tag ignoring bit 31");
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, dummy, sizeof(dummy), true, /*isUntrusted=*/true) == RW_EFF_RET_NOT_PRIVILEGED,
		    "T9.16 untrusted overwrite of protected locker rejected");
		CHECK(rw_eff_efface_locker(&eng, RW_EFF_TAG_BAG1, true, /*isUntrusted=*/true) == RW_EFF_RET_NOT_PRIVILEGED,
		    "T9.17 untrusted efface of protected locker rejected");
		CHECK(rw_eff_efface_locker(&eng, RW_EFF_TAG_BAG1, true, /*isUntrusted=*/false) == RW_EFF_RET_SUCCESS,
		    "T9.18 trusted efface of protected locker allowed");

		/* Boundary sizes & 3072B capacity ceiling */
		std::vector<uint8_t> big(RW_EFF_MAX_LOCKER_DATA, 0x5Au);
		std::vector<uint8_t> tooBig(RW_EFF_MAX_LOCKER_DATA + 1u, 0x5Au);
		CHECK(rw_eff_set_locker(&eng, 0x54303031u, dummy, 0u, true, false) == RW_EFF_RET_BAD_ARGUMENT,
		    "T9.19 zero-length set rejected");
		CHECK(rw_eff_set_locker(&eng, 0x54303031u, tooBig.data(), tooBig.size(), true, false) == RW_EFF_RET_BAD_ARGUMENT,
		    "T9.20 >1024B set rejected");
		CHECK(rw_eff_set_locker(&eng, 0x54303031u, big.data(), big.size(), true, false) == RW_EFF_RET_SUCCESS, "T9.21 fill 1/3 (1024B)");
		CHECK(rw_eff_set_locker(&eng, 0x54303032u, big.data(), big.size(), true, false) == RW_EFF_RET_SUCCESS, "T9.22 fill 2/3 (2048B)");
		CHECK(rw_eff_set_locker(&eng, 0x54303033u, big.data(), big.size(), true, false) == RW_EFF_RET_SUCCESS, "T9.23 fill 3/3 (3072B)");
		CHECK(rw_eff_set_locker(&eng, 0x54303034u, dummy, 1u, true, false) == RW_EFF_RET_NO_SPACE,
		    "T9.24 4th locker returns NO_SPACE when 3072B full");
		uint32_t spNew = 99u, spExist = 0u;
		CHECK(rw_eff_locker_space(&eng, 0x54303034u, &spNew) == RW_EFF_RET_SUCCESS && spNew == 0u,
		    "T9.25 lockerSpace(newTag) == 0 when full");
		CHECK(rw_eff_locker_space(&eng, 0x54303031u, &spExist) == RW_EFF_RET_SUCCESS && spExist == RW_EFF_MAX_LOCKER_DATA,
		    "T9.26 lockerSpace(existing 1024B tag) == 1024");
		/* Replacing existing tag succeeds even at 100% capacity */
		CHECK(rw_eff_set_locker(&eng, 0x54303031u, big.data(), big.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T9.27 replacing existing locker succeeds at 100% capacity");

		/* Fill all 32 locker slots -> 33rd unique tag fails with NO_SPACE */
		MockDisk disk32;
		struct RwEffEngine eng32;
		init_engine(&eng32, &disk32);
		for (uint32_t i = 0u; i < RW_EFF_MAX_LOCKERS; i++) {
			uint32_t t = 0x41413000u + i;
			CHECK(rw_eff_set_locker(&eng32, t, dummy, 8u, true, false) == RW_EFF_RET_SUCCESS, "T9.28 fill 32 lockers");
		}
		uint32_t sp33 = 99u;
		CHECK(rw_eff_locker_space(&eng32, 0x414130ffu, &sp33) == RW_EFF_RET_SUCCESS && sp33 == 0u,
		    "T9.29 lockerSpace == 0 when 32 lockers occupied");
		CHECK(rw_eff_set_locker(&eng32, 0x414130ffu, dummy, 8u, true, false) == RW_EFF_RET_NO_SPACE,
		    "T9.30 33rd unique locker returns NO_SPACE");
		CHECK(rw_eff_set_locker(&eng32, 0x41413000u, dummy, 16u, true, false) == RW_EFF_RET_SUCCESS,
		    "T9.31 replacing existing locker succeeds at 32/32 count");

		/* generateNonce boot consistency */
		uint8_t n1[RW_EFF_NONCE_SIZE], n2[RW_EFF_NONCE_SIZE];
		CHECK(rw_eff_generate_nonce(&eng, n1) == RW_EFF_RET_SUCCESS &&
		      rw_eff_generate_nonce(&eng, n2) == RW_EFF_RET_SUCCESS &&
		      !rw_eff_is_all_zero(n1, sizeof(n1)) &&
		      std::memcmp(n1, n2, sizeof(n1)) == 0,
		    "T9.32 generateNonce returns stable non-zero 20B boot nonce");

		CHECK(disk.allocs == disk.frees && disk32.allocs == disk32.frees, "T9.33 zero heap leaks");
	}

	/* T10: Multi-threaded concurrency stress (exercises TSan + dual-slot ping-pong) */
	{
		MockDisk disk;
		struct RwEffEngine eng;
		init_engine(&eng, &disk);
		std::mutex mu;
		std::atomic<int> errs{0};

		auto worker = [&](uint32_t tid) {
			uint32_t tag = 0x54483030u + tid;
			uint8_t out[64];
			uint8_t nonce[RW_EFF_NONCE_SIZE];
			for (uint32_t iter = 0u; iter < 120u; iter++) {
				auto blob = make_bag1_wipe_record(tag, (uint8_t)((tid * 31u + iter) & 0xffu));
				{
					std::lock_guard<std::mutex> lk(mu);
					if (rw_eff_set_locker(&eng, tag, blob.data(), blob.size(), true, false) != RW_EFF_RET_SUCCESS) {
						errs.fetch_add(1);
					}
				}
				{
					std::lock_guard<std::mutex> lk(mu);
					size_t actual = 0u;
					if (rw_eff_get_locker(&eng, tag, out, sizeof(out), &actual, true, false) != RW_EFF_RET_SUCCESS ||
					    actual != blob.size() || std::memcmp(out, blob.data(), blob.size()) != 0) {
						errs.fetch_add(1);
					}
					uint32_t sp = 0u;
					if (rw_eff_locker_space(&eng, tag, &sp) != RW_EFF_RET_SUCCESS || sp < blob.size()) {
						errs.fetch_add(1);
					}
					if (rw_eff_generate_nonce(&eng, nonce) != RW_EFF_RET_SUCCESS) {
						errs.fetch_add(1);
					}
				}
				if ((iter % 15u) == 14u) {
					std::lock_guard<std::mutex> lk(mu);
					if (rw_eff_efface_locker(&eng, tag, true, false) != RW_EFF_RET_SUCCESS) {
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
		CHECK(errs.load() == 0, "T10.1 4-thread x 120-iter concurrent store/load/space/nonce/efface zero errors");
		CHECK(disk.allocs == disk.frees, "T10.2 zero heap leaks after concurrency stress");

		/* Verify final on-disk dual-slot image is valid on cold re-open */
		struct RwEffEngine engCheck;
		init_engine(&engCheck, &disk);
		rw_eff_engine_load(&engCheck);
		CHECK(!engCheck.corruptFallback && engCheck.stats.tornRecoveries == 0u && engCheck.record.generation > 400u,
		    "T10.3 final dual-slot image passes SHA-256 validation after 4-thread stress");
		CHECK(disk.allocs == disk.frees, "T10.4 zero heap leaks after re-open");
	}

	std::printf("EFFACEABLE_STORAGE_HOST_SUMMARY: %d passed, %d failed\n", g_pass, g_fail);
	if (g_fail != 0) {
		return 1;
	}
	std::puts("TEST_EFFACEABLE_STORAGE_HOST_PASS");
	return 0;
}
'''


def static_audit() -> None:
    forbidden = ("anni" + "bale").encode("ascii")
    for p in (EFF_CORE_H, EFF_CPP, SELF_PY):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        assert forbidden not in raw.lower(), f"Forbidden branding token in {p}"

    eff_h = EFF_CORE_H.read_text(encoding="utf-8")
    eff_cpp = EFF_CPP.read_text(encoding="utf-8")

    # Strip comments before checking forbidden tokens in executable code
    def strip_comments(src: str) -> str:
        src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
        src = re.sub(r"//.*", "", src)
        return src

    code_h = strip_comments(eff_h)
    code_cpp = strip_comments(eff_cpp)

    # Zero float/double arithmetic in kernel source
    for name, code in (("Core.h", code_h), ("Cpp", code_cpp)):
        assert not re.search(r"\b(float|double)\b", code), f"Floating-point type in {name}"
        assert "0xe007c008" not in code, f"Forbidden error code in {name}"
        assert "CONFIG_PROTECT" not in code, f"Filesystem encryption macro in {name}"

    # Exact service name, UserClient, privilege gate, entry point, sysctl, path
    assert 'setName("AppleEffaceableStorage")' in eff_cpp
    assert 'setProperty(kIOUserClientClassKey, "AppleEffaceableStorageUserClient")' in eff_cpp
    assert "void MiniAppleEffaceableStorageStart(void);" in eff_cpp
    assert "clientHasPrivilege(current_task(), kIOClientPrivilegeAdministrator)" in eff_cpp
    assert '"/private/var/hakios-effaceable"' in eff_h
    assert "passcode_reset" in eff_cpp
    assert "hw" in eff_cpp and "nx789j_effaceable" in eff_cpp and "CTLFLAG_RD" in eff_cpp
    assert "in->prepare()" in eff_cpp and "out->prepare()" in eff_cpp
    assert "VNOP_FSYNC" in eff_cpp and "IO_SYNC" in eff_cpp

    # Bulk format/wipe & wildcard efface hard safety gates
    assert "RW_EFF_SEL_FORMAT" in eff_cpp and "RW_EFF_SEL_WIPE" in eff_cpp
    assert "RW_EFF_TAG_WILDCARD" in eff_h and "RW_EFF_RET_NOT_PERMITTED" in eff_h
    assert "RW_EFF_TAG_DONE" in eff_h

    # Ensure IOMemoryDescriptor readInput/writeOutput execute OUTSIDE gEffLock
    for fn_call in ("readInput(args", "writeOutput(args"):
        idx = eff_cpp.find(fn_call)
        while idx != -1:
            before = eff_cpp[:idx]
            last_lock = before.rfind("IOLockLock(gEffLock)")
            last_unlock = before.rfind("IOLockUnlock(gEffLock)")
            assert last_lock == -1 or last_unlock > last_lock, (
                f"{fn_call} appears to be called while gEffLock is held!"
            )
            idx = eff_cpp.find(fn_call, idx + len(fn_call))


def run_build_and_test(cxx: str, sanitizer: str, td: Path) -> None:
    src = td / f"test_effaceable_{Path(cxx).name}_{sanitizer}.cpp"
    exe = td / f"test_effaceable_{Path(cxx).name}_{sanitizer}"
    src.write_text(CPP_TEST, encoding="utf-8")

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
    cmd = [str(exe)]
    if os.name != "nt" and sanitizer == "tsan":
        setarch = shutil.which("setarch")
        if setarch:
            cmd = [setarch, os.uname().machine, "-R", str(exe)]
    r = subprocess.run(cmd, env=run_env, capture_output=True, text=True)
    if r.stdout:
        print(f"[{Path(cxx).name}/{sanitizer}] {r.stdout.strip()}")
    if r.stderr:
        print(f"[{Path(cxx).name}/{sanitizer}] {r.stderr.strip()}", file=sys.stderr)
    if r.returncode != 0:
        raise SystemExit(r.returncode)
    assert "TEST_EFFACEABLE_STORAGE_HOST_PASS" in r.stdout


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all-compilers", action="store_true",
                    help="Run both clang++ and g++ (if present) across ASan+UBSan+LSan and TSan")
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

    with tempfile.TemporaryDirectory() as td_s:
        td = Path(td_s)
        for cxx in compilers:
            run_build_and_test(cxx, "asan", td)
            if os.name != "nt":
                run_build_and_test(cxx, "tsan", td)


if __name__ == "__main__":
    main()
