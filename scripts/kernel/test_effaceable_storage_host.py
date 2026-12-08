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
		      sp == RW_EFF_CAPACITY, "T1.5 lockerSpace == 3072 on empty store (23G90 parity)");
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

		/* Boundary sizes & 3072B capacity ceiling (23G90 allows single locker up to 3072B) */
		std::vector<uint8_t> chunk1k(1024u, 0x5Au);
		std::vector<uint8_t> overCap(RW_EFF_CAPACITY + 1u, 0x5Au);
		std::vector<uint8_t> overWire(RW_EFF_MAX_WIRE_LOCKER_DATA + 1u, 0x5Au);
		CHECK(rw_eff_set_locker(&eng, 0x54303031u, dummy, 0u, true, false) == RW_EFF_RET_BAD_ARGUMENT,
		    "T9.19 zero-length set rejected");
		CHECK(rw_eff_set_locker(&eng, 0x54303031u, overCap.data(), overCap.size(), true, false) == RW_EFF_RET_NO_SPACE,
		    "T9.20a >3072B set atomically rejected with NO_SPACE");
		CHECK(rw_eff_set_locker(&eng, 0x54303031u, overWire.data(), overWire.size(), true, false) == RW_EFF_RET_BAD_ARGUMENT,
		    "T9.20b >65535B wire length rejected with BAD_ARGUMENT");
		CHECK(rw_eff_set_locker(&eng, 0x54303031u, chunk1k.data(), chunk1k.size(), true, false) == RW_EFF_RET_SUCCESS, "T9.21 fill 1/3 (1024B)");
		CHECK(rw_eff_set_locker(&eng, 0x54303032u, chunk1k.data(), chunk1k.size(), true, false) == RW_EFF_RET_SUCCESS, "T9.22 fill 2/3 (2048B)");
		CHECK(rw_eff_set_locker(&eng, 0x54303033u, chunk1k.data(), chunk1k.size(), true, false) == RW_EFF_RET_SUCCESS, "T9.23 fill 3/3 (3072B)");
		CHECK(rw_eff_set_locker(&eng, 0x54303034u, dummy, 1u, true, false) == RW_EFF_RET_NO_SPACE,
		    "T9.24 4th locker returns NO_SPACE when 3072B full");
		uint32_t spNew = 99u, spExist = 0u;
		CHECK(rw_eff_locker_space(&eng, 0x54303034u, &spNew) == RW_EFF_RET_SUCCESS && spNew == 0u,
		    "T9.25 lockerSpace(newTag) == 0 when full");
		CHECK(rw_eff_locker_space(&eng, 0x54303031u, &spExist) == RW_EFF_RET_SUCCESS && spExist == 1024u,
		    "T9.26 lockerSpace(existing 1024B tag) == 1024");
		/* Replacing existing tag succeeds even at 100% capacity */
		CHECK(rw_eff_set_locker(&eng, 0x54303031u, chunk1k.data(), chunk1k.size(), true, false) == RW_EFF_RET_SUCCESS,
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

	/* T11: Multi-locker coexistence ('BAG1' + 'LWVM' + 'DKEY' + large >1024B locker at cap=3072),
	 *      fragmentation/compaction churn, atomic overflow rejection, and generation ceiling guard */
	{
		MockDisk disk;
		struct RwEffEngine eng;
		init_engine(&eng, &disk);

		auto bag1 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0xA1u);
		std::vector<uint8_t> lwvm(1024u, 0x4Cu);
		std::vector<uint8_t> dkey(40u, 0x44u);
		std::vector<uint8_t> largeLkr(1956u, 0xB7u); /* 52 + 1024 + 40 + 1956 == 3072 exact! */
		for (size_t i = 0; i < largeLkr.size(); i++) {
			largeLkr[i] = (uint8_t)((i * 37u + 13u) & 0xffu);
		}

		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, bag1.data(), bag1.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T11.1 store BAG1 (52B)");
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_LWVM_UPPER, lwvm.data(), lwvm.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T11.2 store LWVM (1024B)");
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_DKEY, dkey.data(), dkey.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T11.3 store DKEY (40B)");
		uint32_t spLarge = 0u;
		CHECK(rw_eff_locker_space(&eng, 0x42494731u, &spLarge) == RW_EFF_RET_SUCCESS && spLarge == 1956u,
		    "T11.4 lockerSpace reports exact remaining 1956B (>1024B) for large locker");
		CHECK(rw_eff_set_locker(&eng, 0x42494731u, largeLkr.data(), largeLkr.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T11.5 store 1956B large locker reaching exact cap=3072B");
		CHECK(eng.record.lockerCount == 4u && eng.record.usedPayload == RW_EFF_CAPACITY,
		    "T11.6 exact 4 lockers / 3072B used");

		/* Atomic full-quota rejections must NEVER touch generation, disk, or existing 'BAG1' */
		uint64_t genFull = eng.record.generation;
		uint8_t snapSlot0[RW_EFF_SLOT_SIZE], snapSlot1[RW_EFF_SLOT_SIZE];
		std::memcpy(snapSlot0, disk.slots[0], RW_EFF_SLOT_SIZE);
		std::memcpy(snapSlot1, disk.slots[1], RW_EFF_SLOT_SIZE);

		uint8_t oneByte = 0xEEu;
		std::vector<uint8_t> dkeyGrow(41u, 0x99u);
		std::vector<uint8_t> largeGrow(1957u, 0x88u);
		CHECK(rw_eff_set_locker(&eng, 0x4e455731u, &oneByte, 1u, true, false) == RW_EFF_RET_NO_SPACE,
		    "T11.7 +1B new locker at 3072B atomically returns NO_SPACE");
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_DKEY, dkeyGrow.data(), dkeyGrow.size(), true, false) == RW_EFF_RET_NO_SPACE,
		    "T11.8 +1B grow existing DKEY at 3072B atomically returns NO_SPACE");
		CHECK(rw_eff_set_locker(&eng, 0x42494731u, largeGrow.data(), largeGrow.size(), true, false) == RW_EFF_RET_NO_SPACE,
		    "T11.9 +1B grow existing 1956B locker at 3072B atomically returns NO_SPACE");
		CHECK(eng.record.generation == genFull &&
		      std::memcmp(disk.slots[0], snapSlot0, RW_EFF_SLOT_SIZE) == 0 &&
		      std::memcmp(disk.slots[1], snapSlot1, RW_EFF_SLOT_SIZE) == 0,
		    "T11.10 zero disk/generation mutation on full-quota atomic rejections");

		uint32_t spZero = 99u, spBag = 0u, spBig = 0u;
		CHECK(rw_eff_locker_space(&eng, 0u, &spZero) == RW_EFF_RET_SUCCESS && spZero == 0u &&
		      rw_eff_locker_space(&eng, RW_EFF_TAG_BAG1, &spBag) == RW_EFF_RET_SUCCESS && spBag == 52u &&
		      rw_eff_locker_space(&eng, 0x42494731u, &spBig) == RW_EFF_RET_SUCCESS && spBig == 1956u,
		    "T11.11 lockerSpace(0)==0, lockerSpace('BAG1')==52, lockerSpace('BIG1')==1956 at 100% cap");

		/* 200-iteration compaction/fragmentation/overwrite/efface churn with pinned 'BAG1' */
		bool churnOk = true;
		uint32_t churnTags[6] = {
			RW_EFF_TAG_LWVM_UPPER, RW_EFF_TAG_LWVM, RW_EFF_TAG_DKEY,
			RW_EFF_TAG_EMF, 0x42494731u, 0x42494732u
		};
		uint64_t rng = 0x123456789abcdef1ull;
		for (uint32_t step = 0u; step < 200u; step++) {
			rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
			uint32_t tag = churnTags[rng % 6u];
			uint32_t op = (uint32_t)((rng >> 8) % 4u);
			if (op == 0u) {
				int32_t rc = rw_eff_efface_locker(&eng, tag, true, false);
				if (rc != RW_EFF_RET_SUCCESS && rc != RW_EFF_RET_NOT_FOUND) {
					churnOk = false;
				}
			} else {
				uint32_t sz = (uint32_t)(16u + ((rng >> 16) % 1600u));
				std::vector<uint8_t> payload(sz, (uint8_t)(step & 0xffu));
				uint32_t sp = 0u;
				if (rw_eff_locker_space(&eng, tag, &sp) != RW_EFF_RET_SUCCESS) {
					churnOk = false;
				}
				int32_t rc = rw_eff_set_locker(&eng, tag, payload.data(), payload.size(), true, false);
				if (sz <= sp) {
					if (rc != RW_EFF_RET_SUCCESS) { churnOk = false; }
				} else {
					if (rc != RW_EFF_RET_NO_SPACE) { churnOk = false; }
				}
			}
			/* Verify pinned BAG1 byte-exact & full record structural validity on every step */
			uint8_t bagOut[64];
			size_t bagLen = 0u;
			if (rw_eff_get_locker(&eng, RW_EFF_TAG_BAG1, bagOut, sizeof(bagOut), &bagLen, true, false) != RW_EFF_RET_SUCCESS ||
			    bagLen != bag1.size() || std::memcmp(bagOut, bag1.data(), bag1.size()) != 0) {
				churnOk = false;
			}
			if (!rw_eff_record_validate(&eng.record)) {
				churnOk = false;
			}
		}
		CHECK(churnOk, "T11.12 200-iter multi-locker compaction/overflow churn keeps BAG1 & layout 100% intact");

		/* Verify full single 3072B locker fits once store is cleared and recovers on cold reboot */
		for (uint32_t i = 0u; i < 6u; i++) {
			(void)rw_eff_efface_locker(&eng, churnTags[i], true, false);
		}
		CHECK(rw_eff_efface_locker(&eng, RW_EFF_TAG_BAG1, true, false) == RW_EFF_RET_SUCCESS,
		    "T11.13 efface BAG1 before 3072B single-locker test");
		std::vector<uint8_t> fullSingle(RW_EFF_CAPACITY, 0xC5u);
		for (size_t i = 0; i < fullSingle.size(); i++) {
			fullSingle[i] = (uint8_t)((i * 53u + 7u) & 0xffu);
		}
		CHECK(rw_eff_set_locker(&eng, 0x46554c4cu, fullSingle.data(), fullSingle.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T11.14 single 3072B locker fills 100% of capacity");
		struct RwEffEngine engReboot;
		init_engine(&engReboot, &disk);
		std::vector<uint8_t> readBack(RW_EFF_CAPACITY, 0u);
		size_t rbLen = 0u;
		CHECK(rw_eff_get_locker(&engReboot, 0x46554c4cu, readBack.data(), readBack.size(), &rbLen, true, false) == RW_EFF_RET_SUCCESS &&
		      rbLen == RW_EFF_CAPACITY && std::memcmp(readBack.data(), fullSingle.data(), RW_EFF_CAPACITY) == 0,
		    "T11.15 cold reboot recovers 3072B single locker byte-exact");

		/* Generation ceiling guard (never wrap backwards to 1) */
		engReboot.record.generation = (~((uint64_t)0u) - 1u);
		CHECK(rw_eff_set_locker(&engReboot, 0x46554c4cu, &oneByte, 1u, true, false) == RW_EFF_RET_INTERNAL_ERROR &&
		      rw_eff_efface_locker(&engReboot, 0x46554c4cu, true, false) == RW_EFF_RET_INTERNAL_ERROR,
		    "T11.16 generation saturation fails closed without backwards wraparound");
		CHECK(disk.allocs == disk.frees, "T11.17 zero heap leaks");
	}

	/* T12: Complete 23G90 UserClient Selector Matrix (0..11 + >=12) via rw_eff_external_method */
	{
		MockDisk disk;
		struct RwEffEngine eng;
		init_engine(&eng, &disk);

		auto bag1 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0xD3u);
		auto runSel = [&](uint32_t sel, struct RwEffExternalCall &c) -> int32_t {
			return rw_eff_external_method(&eng, sel, &c);
		};

		/* Sel 0 (getCapacity): tolerates sIn=0 or sIn=1, requires sOut=1 */
		struct RwEffExternalCall c = {};
		c.scalarOutCount = 1u;
		CHECK(runSel(RW_EFF_SEL_GET_CAPACITY, c) == RW_EFF_RET_SUCCESS &&
		      c.scalarOutProduced == 1u && c.scalarOut[0] == RW_EFF_CAPACITY,
		    "T12.1 sel 0 getCapacity == 3072");
		c = {};
		c.scalarOutCount = 0u;
		CHECK(runSel(RW_EFF_SEL_GET_CAPACITY, c) == RW_EFF_RET_BAD_ARGUMENT,
		    "T12.2 sel 0 missing sOut -> BAD_ARGUMENT");

		/* Sel 3 (isFormatted) */
		c = {};
		c.scalarOutCount = 1u;
		CHECK(runSel(RW_EFF_SEL_IS_FORMATTED, c) == RW_EFF_RET_SUCCESS &&
		      c.scalarOutProduced == 1u && c.scalarOut[0] == 1u,
		    "T12.3 sel 3 isFormatted == 1");
		c = {};
		CHECK(runSel(RW_EFF_SEL_IS_FORMATTED, c) == RW_EFF_RET_BAD_ARGUMENT,
		    "T12.4 sel 3 missing sOut -> BAD_ARGUMENT");

		/* Sel 8 (lockerSpace): typeId=0 generic probe & named tag on empty store == 3072 */
		c = {};
		c.scalarInCount = 1u; c.scalarOutCount = 1u; c.scalarIn[0] = 0u;
		CHECK(runSel(RW_EFF_SEL_LOCKER_SPACE, c) == RW_EFF_RET_SUCCESS &&
		      c.scalarOut[0] == RW_EFF_CAPACITY,
		    "T12.5 sel 8 lockerSpace(0) non-destructive free-space probe == 3072");
		c = {};
		c.scalarInCount = 1u; c.scalarOutCount = 1u; c.scalarIn[0] = RW_EFF_TAG_LWVM_UPPER;
		CHECK(runSel(RW_EFF_SEL_LOCKER_SPACE, c) == RW_EFF_RET_SUCCESS &&
		      c.scalarOut[0] == RW_EFF_CAPACITY,
		    "T12.6 sel 8 lockerSpace('LWVM') == 3072");
		CHECK(disk.slotState[0] == 1 && disk.slotState[1] == 1,
		    "T12.7 read-only selectors 0/3/8 never create disk file");

		/* Sel 10 (generateNonce): exact 20B AP boot-cached nonce (zero disk write, zero SEP forgery) */
		uint8_t n1[RW_EFF_NONCE_SIZE], n2[RW_EFF_NONCE_SIZE];
		c = {};
		c.structOut = n1; c.structOutCap = 16u; c.callerOutCap = 16u;
		CHECK(runSel(RW_EFF_SEL_GENERATE_NONCE, c) == RW_EFF_RET_BAD_ARGUMENT && !c.hasStructOut,
		    "T12.8 sel 10 generateNonce cap!=20 -> BAD_ARGUMENT");
		c = {};
		c.structOut = n1; c.structOutCap = RW_EFF_NONCE_SIZE; c.callerOutCap = RW_EFF_NONCE_SIZE;
		CHECK(runSel(RW_EFF_SEL_GENERATE_NONCE, c) == RW_EFF_RET_SUCCESS &&
		      c.hasStructOut && c.structOutCopyLen == RW_EFF_NONCE_SIZE &&
		      !rw_eff_is_all_zero(n1, sizeof(n1)),
		    "T12.9 sel 10 generateNonce returns 20B non-zero AP nonce");
		c = {};
		c.structOut = n2; c.structOutCap = RW_EFF_NONCE_SIZE; c.callerOutCap = RW_EFF_NONCE_SIZE;
		CHECK(runSel(RW_EFF_SEL_GENERATE_NONCE, c) == RW_EFF_RET_SUCCESS &&
		      std::memcmp(n1, n2, RW_EFF_NONCE_SIZE) == 0 &&
		      disk.slotState[0] == 1 && disk.slotState[1] == 1,
		    "T12.10 sel 10 generateNonce boot-cached & zero disk mutation");

		/* Sel 6 (setLocker) + Sel 5 (getLocker) + oversize zero-alloc guards */
		c = {};
		c.scalarInCount = 1u; c.scalarIn[0] = RW_EFF_TAG_BAG1;
		c.structIn = bag1.data(); c.structInSize = bag1.size();
		CHECK(runSel(RW_EFF_SEL_SET_LOCKER, c) == RW_EFF_RET_SUCCESS,
		    "T12.11 sel 6 setLocker('BAG1', 52B) succeeds");
		c = {};
		c.scalarInCount = 1u; c.scalarIn[0] = RW_EFF_TAG_BAG1; c.structInSize = 3073u;
		CHECK(runSel(RW_EFF_SEL_SET_LOCKER, c) == RW_EFF_RET_NO_SPACE,
		    "T12.12 sel 6 oversize 3073B (structIn=NULL) -> NO_SPACE without alloc");
		c = {};
		c.scalarInCount = 1u; c.scalarIn[0] = RW_EFF_TAG_DONE; c.structInSize = 3073u;
		CHECK(runSel(RW_EFF_SEL_SET_LOCKER, c) == RW_EFF_RET_BAD_ARGUMENT,
		    "T12.13 sel 6 oversize sentinel 'DONE' -> BAD_ARGUMENT");
		c = {};
		c.scalarInCount = 1u; c.scalarIn[0] = 0x41804243u; c.structInSize = 3073u;
		CHECK(runSel(RW_EFF_SEL_SET_LOCKER, c) == RW_EFF_RET_NOT_PRIVILEGED,
		    "T12.14 sel 6 oversize private tag -> NOT_PRIVILEGED");
		c = {};
		c.scalarInCount = 1u; c.scalarIn[0] = RW_EFF_TAG_BAG1; c.structInSize = 70000u;
		CHECK(runSel(RW_EFF_SEL_SET_LOCKER, c) == RW_EFF_RET_BAD_ARGUMENT,
		    "T12.15 sel 6 >65535B wire length -> BAD_ARGUMENT");

		uint8_t gbuf[1024];
		c = {};
		c.scalarInCount = 1u; c.scalarOutCount = 1u; c.scalarIn[0] = RW_EFF_TAG_BAG1;
		c.structOut = gbuf; c.structOutCap = sizeof(gbuf); c.callerOutCap = sizeof(gbuf);
		CHECK(runSel(RW_EFF_SEL_GET_LOCKER, c) == RW_EFF_RET_SUCCESS &&
		      c.scalarOut[0] == bag1.size() && c.hasStructOut && c.structOutCopyLen == bag1.size() &&
		      std::memcmp(gbuf, bag1.data(), bag1.size()) == 0,
		    "T12.16 sel 5 getLocker('BAG1') exact 52B + trimmed structOutCopyLen");
		c = {};
		c.scalarInCount = 1u; c.scalarOutCount = 1u; c.scalarIn[0] = 0x4d495353u;
		c.structOut = gbuf; c.structOutCap = sizeof(gbuf); c.callerOutCap = sizeof(gbuf);
		CHECK(runSel(RW_EFF_SEL_GET_LOCKER, c) == RW_EFF_RET_NOT_FOUND &&
		      c.scalarOut[0] == 0u && !c.hasStructOut,
		    "T12.17 sel 5 missing locker -> NOT_FOUND & hasStructOut=false");

		/* Sel 4 (format) & Sel 9 (wipe): ALWAYS refused with NOT_PERMITTED, BAG1 intact */
		uint64_t deniedBefore = eng.stats.deniedCalls;
		uint64_t genBeforeWipe = eng.record.generation;
		c = {};
		CHECK(runSel(RW_EFF_SEL_FORMAT, c) == RW_EFF_RET_NOT_PERMITTED && c.refusedDestructive,
		    "T12.18 sel 4 format ALWAYS refused (NOT_PERMITTED)");
		c = {};
		CHECK(runSel(RW_EFF_SEL_WIPE, c) == RW_EFF_RET_NOT_PERMITTED && c.refusedDestructive,
		    "T12.19 sel 9 wipe ALWAYS refused (NOT_PERMITTED)");
		CHECK(eng.stats.deniedCalls == deniedBefore + 2u && eng.record.generation == genBeforeWipe,
		    "T12.20 format/wipe counted in deniedCalls with zero disk mutation");

		/* Sel 1/2/11 (debug-only) & unknown selectors >= 12 */
		c = {};
		CHECK(runSel(RW_EFF_SEL_GET_BYTES, c) == RW_EFF_RET_BAD_ARGUMENT, "T12.21 sel 1 missing args -> BAD_ARGUMENT");
		c = {}; c.scalarInCount = 1u; c.callerOutCap = 64u;
		CHECK(runSel(RW_EFF_SEL_GET_BYTES, c) == RW_EFF_RET_UNSUPPORTED && !c.unknownSelector,
		    "T12.22 sel 1 getBytes -> UNSUPPORTED");
		c = {};
		CHECK(runSel(RW_EFF_SEL_SET_BYTES, c) == RW_EFF_RET_BAD_ARGUMENT, "T12.23 sel 2 missing args -> BAD_ARGUMENT");
		c = {}; c.scalarInCount = 1u; c.structInSize = 64u;
		CHECK(runSel(RW_EFF_SEL_SET_BYTES, c) == RW_EFF_RET_UNSUPPORTED && !c.unknownSelector,
		    "T12.24 sel 2 setBytes -> UNSUPPORTED");
		c = {}; c.scalarInCount = 1u; c.structInSize = 64u;
		CHECK(runSel(RW_EFF_SEL_SET_LOCKER_WITH_ID, c) == RW_EFF_RET_BAD_ARGUMENT,
		    "T12.25 sel 11 wrong scalarInCount -> BAD_ARGUMENT");
		c = {}; c.scalarInCount = 2u; c.structInSize = 64u;
		CHECK(runSel(RW_EFF_SEL_SET_LOCKER_WITH_ID, c) == RW_EFF_RET_UNSUPPORTED && !c.unknownSelector,
		    "T12.26 sel 11 setLockerWithID -> UNSUPPORTED");
		c = {};
		CHECK(runSel(12u, c) == RW_EFF_RET_UNSUPPORTED && c.unknownSelector,
		    "T12.27 selector 12 -> UNSUPPORTED + unknownSelector");
		c = {};
		CHECK(runSel(0xffu, c) == RW_EFF_RET_UNSUPPORTED && c.unknownSelector,
		    "T12.28 selector 0xff -> UNSUPPORTED + unknownSelector");

		/* Sel 7 (effaceLocker): keybagd scalarOutCount=1 quirk & wildcard refusal */
		c = {}; c.scalarInCount = 1u; c.scalarOutCount = 1u; c.scalarIn[0] = RW_EFF_TAG_WILDCARD;
		CHECK(runSel(RW_EFF_SEL_EFFACE_LOCKER, c) == RW_EFF_RET_NOT_PERMITTED,
		    "T12.29 sel 7 wildcard '****' -> NOT_PERMITTED");
		c = {}; c.scalarInCount = 1u; c.scalarOutCount = 1u; c.scalarIn[0] = RW_EFF_TAG_BAG1;
		CHECK(runSel(RW_EFF_SEL_EFFACE_LOCKER, c) == RW_EFF_RET_SUCCESS && c.scalarOutProduced == 0u,
		    "T12.30 sel 7 keybagd effaceBlastableBytes(sOut=1) succeeds with scalarOutProduced=0");
		CHECK(disk.allocs == disk.frees, "T12.31 zero heap leaks");
	}

	/* T13: 6-Thread Concurrent Multi-Locker Quota Pressure + Selector Mix (TSan-clean) */
	{
		MockDisk disk;
		struct RwEffEngine eng;
		init_engine(&eng, &disk);
		auto bag1 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, 0xE7u);
		CHECK(rw_eff_set_locker(&eng, RW_EFF_TAG_BAG1, bag1.data(), bag1.size(), true, false) == RW_EFF_RET_SUCCESS,
		    "T13.1 pin BAG1 before 6-thread quota stress");

		std::mutex mu;
		std::atomic<int> errs{0};

		auto bagReader = [&]() {
			uint8_t out[64];
			for (uint32_t i = 0u; i < 200u; i++) {
				struct RwEffExternalCall c = {};
				c.scalarInCount = 1u; c.scalarOutCount = 1u; c.scalarIn[0] = RW_EFF_TAG_BAG1;
				c.structOut = out; c.structOutCap = sizeof(out); c.callerOutCap = sizeof(out);
				std::lock_guard<std::mutex> lk(mu);
				if (rw_eff_external_method(&eng, RW_EFF_SEL_GET_LOCKER, &c) != RW_EFF_RET_SUCCESS ||
				    c.scalarOut[0] != bag1.size() || std::memcmp(out, bag1.data(), bag1.size()) != 0) {
					errs.fetch_add(1);
				}
			}
		};

		auto quotaChurner = [&](uint32_t tag, uint32_t szA, uint32_t szB) {
			std::vector<uint8_t> a(szA, (uint8_t)(tag & 0xffu));
			std::vector<uint8_t> b(szB, (uint8_t)((tag >> 8) & 0xffu));
			for (uint32_t i = 0u; i < 120u; i++) {
				const auto &v = (i & 1u) ? b : a;
				struct RwEffExternalCall c = {};
				c.scalarInCount = 1u; c.scalarIn[0] = tag;
				c.structIn = v.data(); c.structInSize = v.size();
				std::lock_guard<std::mutex> lk(mu);
				int32_t rc = rw_eff_external_method(&eng, RW_EFF_SEL_SET_LOCKER, &c);
				if (rc != RW_EFF_RET_SUCCESS && rc != RW_EFF_RET_NO_SPACE) {
					errs.fetch_add(1);
				}
				if ((i % 7u) == 6u) {
					struct RwEffExternalCall ec = {};
					ec.scalarInCount = 1u; ec.scalarIn[0] = tag;
					int32_t erc = rw_eff_external_method(&eng, RW_EFF_SEL_EFFACE_LOCKER, &ec);
					if (erc != RW_EFF_RET_SUCCESS && erc != RW_EFF_RET_NOT_FOUND) {
						errs.fetch_add(1);
					}
				}
			}
		};

		auto probeAndWipeGuard = [&]() {
			uint8_t n[RW_EFF_NONCE_SIZE];
			for (uint32_t i = 0u; i < 160u; i++) {
				std::lock_guard<std::mutex> lk(mu);
				struct RwEffExternalCall c = {};
				c.scalarOutCount = 1u;
				if (rw_eff_external_method(&eng, RW_EFF_SEL_GET_CAPACITY, &c) != RW_EFF_RET_SUCCESS ||
				    c.scalarOut[0] != RW_EFF_CAPACITY) {
					errs.fetch_add(1);
				}
				c = {}; c.scalarInCount = 1u; c.scalarOutCount = 1u; c.scalarIn[0] = 0u;
				if (rw_eff_external_method(&eng, RW_EFF_SEL_LOCKER_SPACE, &c) != RW_EFF_RET_SUCCESS ||
				    c.scalarOut[0] > RW_EFF_CAPACITY) {
					errs.fetch_add(1);
				}
				c = {}; c.structOut = n; c.structOutCap = sizeof(n); c.callerOutCap = sizeof(n);
				if (rw_eff_external_method(&eng, RW_EFF_SEL_GENERATE_NONCE, &c) != RW_EFF_RET_SUCCESS) {
					errs.fetch_add(1);
				}
				c = {};
				if (rw_eff_external_method(&eng, (i & 1u) ? RW_EFF_SEL_WIPE : RW_EFF_SEL_FORMAT, &c) != RW_EFF_RET_NOT_PERMITTED) {
					errs.fetch_add(1);
				}
			}
		};

		std::thread t0(bagReader);
		std::thread t1(quotaChurner, RW_EFF_TAG_LWVM_UPPER, 1200u, 1800u);
		std::thread t2(quotaChurner, RW_EFF_TAG_DKEY, 40u, 1400u);
		std::thread t3(quotaChurner, 0x42494731u, 1600u, 2200u);
		std::thread t4(quotaChurner, RW_EFF_TAG_EMF, 64u, 900u);
		std::thread t5(probeAndWipeGuard);
		t0.join(); t1.join(); t2.join(); t3.join(); t4.join(); t5.join();

		CHECK(errs.load() == 0, "T13.2 6-thread concurrent quota overflow + selector mix zero errors");
		CHECK(eng.stats.deniedCalls >= 160u, "T13.3 all 160 concurrent wipe/format calls refused & counted");

		struct RwEffEngine engPost;
		init_engine(&engPost, &disk);
		uint8_t out[64];
		size_t actual = 0u;
		CHECK(rw_eff_get_locker(&engPost, RW_EFF_TAG_BAG1, out, sizeof(out), &actual, true, false) == RW_EFF_RET_SUCCESS &&
		      actual == bag1.size() && std::memcmp(out, bag1.data(), bag1.size()) == 0 &&
		      !engPost.corruptFallback && engPost.stats.tornRecoveries == 0u,
		    "T13.4 cold reboot after 6-thread quota stress recovers intact BAG1");
		CHECK(disk.allocs == disk.frees, "T13.5 zero heap leaks");
	}

	/* T14: 100x Passcode Set -> Change -> Off -> Cold-Reboot Persistence Loop +
	 *      0600 root:wheel permission policy + F_FULLFSYNC fallback policy + pure-int latency */
	{
		struct TimedDisk {
			MockDisk base;
			uint64_t fakeClockNs = 1000000000ull;
		} td;

		auto timedWrite = [](void *ctx, uint32_t slotIdx, const uint8_t buf[RW_EFF_SLOT_SIZE]) -> int {
			TimedDisk *t = (TimedDisk *)ctx;
			t->fakeClockNs += 350000ull + (uint64_t)(slotIdx * 100000u); /* 350..450 us simulated F_FULLFSYNC */
			return cb_write_slot(&t->base, slotIdx, buf);
		};
		auto timedRead = [](void *ctx, uint32_t slotIdx, uint8_t buf[RW_EFF_SLOT_SIZE]) -> int {
			return cb_read_slot(&((TimedDisk *)ctx)->base, slotIdx, buf);
		};
		auto timedRand = [](void *ctx, uint8_t *buf, size_t len) {
			cb_rand(&((TimedDisk *)ctx)->base, buf, len);
		};
		auto timedAlloc = [](void *ctx, size_t len) -> void * {
			return cb_alloc(&((TimedDisk *)ctx)->base, len);
		};
		auto timedFree = [](void *ctx, void *ptr, size_t len) {
			cb_free(&((TimedDisk *)ctx)->base, ptr, len);
		};
		auto timedWritable = [](void *ctx) -> bool {
			return cb_writable(&((TimedDisk *)ctx)->base);
		};
		auto timedUptime = [](void *ctx) -> uint64_t {
			return ((TimedDisk *)ctx)->fakeClockNs;
		};

		auto initTimed = [&](struct RwEffEngine *e) {
			struct RwEffPlatformOps ops = {};
			ops.ctx = &td;
			ops.readSlot = timedRead;
			ops.writeSlot = timedWrite;
			ops.randomBytes = timedRand;
			ops.allocBuf = timedAlloc;
			ops.freeBuf = timedFree;
			ops.isStorageWritable = timedWritable;
			ops.uptimeNs = timedUptime;
			rw_eff_engine_init(e, &ops);
		};

		/* Seed coexisting 'LWVM' + 'DKEY' that must survive all 100 passcode on/change/off cycles */
		std::vector<uint8_t> lwvm(512u, 0x4Cu);
		std::vector<uint8_t> dkey(40u, 0x44u);
		{
			struct RwEffEngine seed;
			initTimed(&seed);
			CHECK(rw_eff_set_locker(&seed, RW_EFF_TAG_LWVM_UPPER, lwvm.data(), lwvm.size(), true, false) == RW_EFF_RET_SUCCESS &&
			      rw_eff_set_locker(&seed, RW_EFF_TAG_DKEY, dkey.data(), dkey.size(), true, false) == RW_EFF_RET_SUCCESS,
			    "T14.1 seed coexisting LWVM(512B) + DKEY(40B)");
			CHECK(seed.stats.writeOps == 2u && seed.stats.lastWriteUs == 450u && seed.stats.maxWriteUs == 450u &&
			      seed.stats.totalWriteUs == 800u,
			    "T14.2 pure-integer write latency accounting exact (350us + 450us = 800us)");
		}

		bool loop100Ok = true;
		uint64_t totalOps = 0u;
		uint64_t peakUs = 0u;
		for (uint32_t cyc = 0u; cyc < 100u; cyc++) {
			auto bagV1 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, (uint8_t)((cyc * 3u + 1u) & 0xffu));
			auto bagV2 = make_bag1_wipe_record(RW_EFF_TAG_BAG1, (uint8_t)((cyc * 3u + 2u) & 0xffu));
			uint8_t rb[600];
			size_t rbl = 0u;

			/* 1. Set passcode + Change passcode */
			{
				struct RwEffEngine e;
				initTimed(&e);
				if (rw_eff_set_locker(&e, RW_EFF_TAG_BAG1, bagV1.data(), bagV1.size(), true, false) != RW_EFF_RET_SUCCESS ||
				    rw_eff_set_locker(&e, RW_EFF_TAG_BAG1, bagV2.data(), bagV2.size(), true, false) != RW_EFF_RET_SUCCESS) {
					loop100Ok = false;
					break;
				}
				totalOps += e.stats.writeOps;
				if (e.stats.maxWriteUs > peakUs) { peakUs = e.stats.maxWriteUs; }
			}
			/* 2. Cold reboot -> verify BAG1 v2 + LWVM + DKEY byte-exact, then turn passcode Off */
			{
				struct RwEffEngine e;
				initTimed(&e);
				rw_eff_engine_autoload_ro(&e);
				if (!e.loaded || e.corruptFallback || e.stats.tornRecoveries != 0u ||
				    rw_eff_get_locker(&e, RW_EFF_TAG_BAG1, rb, sizeof(rb), &rbl, true, false) != RW_EFF_RET_SUCCESS ||
				    rbl != bagV2.size() || std::memcmp(rb, bagV2.data(), bagV2.size()) != 0 ||
				    rw_eff_get_locker(&e, RW_EFF_TAG_LWVM_UPPER, rb, sizeof(rb), &rbl, true, false) != RW_EFF_RET_SUCCESS ||
				    rbl != lwvm.size() || std::memcmp(rb, lwvm.data(), lwvm.size()) != 0 ||
				    rw_eff_get_locker(&e, RW_EFF_TAG_DKEY, rb, sizeof(rb), &rbl, true, false) != RW_EFF_RET_SUCCESS ||
				    rbl != dkey.size() || std::memcmp(rb, dkey.data(), dkey.size()) != 0) {
					loop100Ok = false;
					break;
				}
				if (rw_eff_efface_locker(&e, RW_EFF_TAG_BAG1, true, false) != RW_EFF_RET_SUCCESS) {
					loop100Ok = false;
					break;
				}
				totalOps += e.stats.writeOps;
				if (e.stats.maxWriteUs > peakUs) { peakUs = e.stats.maxWriteUs; }
			}
			/* 3. Cold reboot after Off -> BAG1 absent, LWVM + DKEY still intact */
			{
				struct RwEffEngine e;
				initTimed(&e);
				rw_eff_engine_autoload_ro(&e);
				if (!e.loaded || e.record.lockerCount != 2u ||
				    e.record.generation != (uint64_t)(2u + (cyc + 1u) * 3u) ||
				    rw_eff_get_locker(&e, RW_EFF_TAG_BAG1, rb, sizeof(rb), &rbl, true, false) != RW_EFF_RET_NOT_FOUND ||
				    rw_eff_get_locker(&e, RW_EFF_TAG_LWVM_UPPER, rb, sizeof(rb), &rbl, true, false) != RW_EFF_RET_SUCCESS ||
				    rbl != lwvm.size() ||
				    rw_eff_get_locker(&e, RW_EFF_TAG_DKEY, rb, sizeof(rb), &rbl, true, false) != RW_EFF_RET_SUCCESS ||
				    rbl != dkey.size()) {
					loop100Ok = false;
					break;
				}
			}
		}
		CHECK(loop100Ok && totalOps == 300u && peakUs == 450u,
		    "T14.3 100x Set/Change/Off/Reboot cycles (300 writes + 200 cold reboots) 100% consistent");

		/* Permission & ownership policy (0600 root:wheel) */
		CHECK(!rw_eff_perm_needs_repair(0600u, 0u, 0u) &&
		      !rw_eff_perm_needs_repair(0100600u, 0u, 0u) &&
		      rw_eff_perm_needs_repair(0644u, 0u, 0u) &&
		      rw_eff_perm_needs_repair(0660u, 0u, 0u) &&
		      rw_eff_perm_needs_repair(0700u, 0u, 0u) &&
		      rw_eff_perm_needs_repair(04600u, 0u, 0u) &&
		      rw_eff_perm_needs_repair(0600u, 501u, 0u) &&
		      rw_eff_perm_needs_repair(0600u, 0u, 20u),
		    "T14.4 rw_eff_perm_needs_repair enforces strict 0600 root:wheel");

		/* F_FULLFSYNC fallback policy */
		CHECK(rw_eff_select_sync_policy(0) == RW_EFF_SYNC_FULL_OK &&
		      rw_eff_select_sync_policy(RW_EFF_ERRNO_ENOTSUP) == RW_EFF_SYNC_FALLBACK_FSYNC &&
		      rw_eff_select_sync_policy(RW_EFF_ERRNO_ENOTTY) == RW_EFF_SYNC_FALLBACK_FSYNC &&
		      rw_eff_select_sync_policy(RW_EFF_ERRNO_EINVAL) == RW_EFF_SYNC_FALLBACK_FSYNC &&
		      rw_eff_select_sync_policy(5) == RW_EFF_SYNC_ERR &&
		      rw_eff_select_sync_policy(28) == RW_EFF_SYNC_ERR,
		    "T14.5 rw_eff_select_sync_policy handles F_FULLFSYNC ok / fallback / real IO error");
		CHECK(td.base.allocs == td.base.frees, "T14.6 zero heap leaks across 100x persistence loop");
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
    assert "F_FULLFSYNC" in eff_cpp and "VNOP_IOCTL" in eff_cpp
    assert "VNODE_LOOKUP_NOFOLLOW" in eff_cpp and "vnode_isreg" in eff_cpp
    assert "vnode_getattr" in eff_cpp and "vnode_setattr" in eff_cpp
    assert "rw_eff_perm_needs_repair" in eff_h and "rw_eff_perm_needs_repair" in eff_cpp
    assert "rw_eff_select_sync_policy" in eff_h and "rw_eff_select_sync_policy" in eff_cpp
    assert "xnuEffUptimeNs" in eff_cpp and "gEffFullSyncOk" in eff_cpp and "gEffPermRepairs" in eff_cpp
    assert "RW_EFF_LOG_MAX_LINE_BYTES" in eff_h

    # Wave 5: Compact single-call IOLog formats (<= 96 B to stay below ~101 B SMP USB-CDC split point)
    assert 'IOLog("MiniAppleEffaceableStorage: started (crypto_selftest=%s, cap=%uB, max_lockers=%u)\\n"' in eff_cpp
    started_sample = "MiniAppleEffaceableStorage: started (crypto_selftest=PASS, cap=3072B, max_lockers=32)\n"
    assert len(started_sample.encode("ascii")) <= 96, f"started IOLog too long: {len(started_sample)}"
    corrupt_sample = "MiniAppleEffaceableStorage: dual-slot corrupt fallback active (empty)\n"
    assert len(corrupt_sample.encode("ascii")) <= 96
    reset_sample = "MiniAppleEffaceableStorage: passcode_reset=1 active (clearing on load)\n"
    assert len(reset_sample.encode("ascii")) <= 96

    # Bulk format/wipe & wildcard efface hard safety gates + single-source selector dispatch
    assert "RW_EFF_SEL_FORMAT" in eff_cpp and "RW_EFF_SEL_WIPE" in eff_cpp
    assert "RW_EFF_TAG_WILDCARD" in eff_h and "RW_EFF_RET_NOT_PERMITTED" in eff_h
    assert "RW_EFF_TAG_DONE" in eff_h
    assert "rw_eff_external_method(&gEff, selector, &call)" in eff_cpp
    assert "zeroOutputSize(args)" in eff_cpp
    assert "#define RW_EFF_MAX_LOCKER_DATA      RW_EFF_CAPACITY" in eff_h

    # Ensure gEffLogged updates happen INSIDE gEffLock (zero data race)
    glog_idx = eff_cpp.find("gEffLogged[selector / 64u]")
    assert glog_idx != -1, "gEffLogged bitmap update not found"
    before_glog = eff_cpp[:glog_idx]
    assert before_glog.rfind("IOLockLock(gEffLock)") > before_glog.rfind("IOLockUnlock(gEffLock)"), (
        "gEffLogged updated outside gEffLock!"
    )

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
