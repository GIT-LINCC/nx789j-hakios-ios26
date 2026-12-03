#!/usr/bin/env python3
"""Host ASan+UBSan unit tests for G1/T5 Turnip Darwin Redwood transport optimizations.

Verifies:
  1. O(1) submit_gen BO deduplication across IBs, RW_HOST buffers (including
     selective dirty flag clearing 0x8000 on IB/host collision), and IOSurfaces,
     plus 64-bit generation wraparound recovery.
  2. Lock-free dual-ring observed fence watermark (rw_done_ring[2]):
     - Strict ring parity isolation (even ring 0 vs odd ring 1)
     - Monotonic advancement under concurrent threads
     - 32-bit fence wraparound across 0xfffffffe -> 2 and 0xffffffff -> 1
     - Zero fence never cached; reset clears both rings cleanly.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

C_HARNESS = r"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MSM_SUBMIT_BO_READ   0x0001u
#define MSM_SUBMIT_BO_WRITE  0x0002u
#define GPU_SUBMIT_BO_TRACK  0x8000u

#define MAX_IB    32u
#define MAX_HOSTS 64u
#define MAX_SURFS 32u

struct submit_bo {
   uint32_t flags;
   uint32_t handle;
   uint64_t presumed;
};

struct submit_cmd {
   uint32_t submit_idx;
   uint32_t submit_offset;
   uint32_t size;
};

struct ib_desc {
   uint32_t handle;
   uint64_t iova;
   uint32_t bytes;
};

struct rw_bo {
   uint32_t handle;
   uint64_t iova;
   uint64_t size;
   uint64_t submit_gen;
   uint32_t submit_idx;
};

struct rw_state {
   struct rw_bo *bos;
   uint32_t capacity;
   struct { uint32_t handle; uint8_t dirty; } hosts[MAX_HOSTS];
   unsigned host_count;
   uint32_t surfs[MAX_SURFS];
   unsigned surf_count;
   uint64_t submit_gen;
};

static struct rw_bo *
rw_bo_slot(struct rw_state *rw, uint32_t hnd)
{
   if (hnd >= rw->capacity)
      return NULL;
   return &rw->bos[hnd];
}

/* Reference O(N^2) builder matching pre-T5 tu_knl_darwin_redwood.h exactly */
static int
build_submit_ref(struct rw_state *rw,
                 const struct ib_desc *ibs, unsigned ib_count,
                 bool host_selective,
                 struct submit_bo *bos, unsigned *out_nbos,
                 struct submit_cmd *cmds)
{
   unsigned nbos = 0;
   for (unsigned i = 0; i < ib_count; i++) {
      struct rw_bo *bo = rw_bo_slot(rw, ibs[i].handle);
      if (!bo || !bo->handle || !bo->iova || ibs[i].iova < bo->iova)
         return -1;
      unsigned at = 0;
      while (at < nbos && bos[at].handle != ibs[i].handle)
         at++;
      if (at == nbos)
         bos[nbos++] = (struct submit_bo){.flags = MSM_SUBMIT_BO_READ, .handle = ibs[i].handle, .presumed = bo->iova};
      cmds[i] = (struct submit_cmd){.submit_idx = at,
                                    .submit_offset = (uint32_t)(ibs[i].iova - bo->iova),
                                    .size = ibs[i].bytes};
   }
   for (unsigned h = 0; h < rw->host_count; h++) {
      const uint32_t hnd = rw->hosts[h].handle;
      uint32_t hfl = MSM_SUBMIT_BO_READ;
      if (host_selective) {
         if (!rw->hosts[h].dirty)
            hfl |= GPU_SUBMIT_BO_TRACK;
         rw->hosts[h].dirty = 0;
      }
      unsigned at = 0;
      while (at < nbos && bos[at].handle != hnd)
         at++;
      if (at == nbos) {
         struct rw_bo *hb = rw_bo_slot(rw, hnd);
         bos[nbos++] = (struct submit_bo){.flags = hfl, .handle = hnd, .presumed = hb ? hb->iova : 0};
      } else if (!(hfl & GPU_SUBMIT_BO_TRACK)) {
         bos[at].flags &= ~GPU_SUBMIT_BO_TRACK;
      }
   }
   for (unsigned h = 0; h < rw->surf_count; h++) {
      const uint32_t shnd = rw->surfs[h];
      unsigned at = 0;
      while (at < nbos && bos[at].handle != shnd)
         at++;
      if (at == nbos) {
         struct rw_bo *sb = rw_bo_slot(rw, shnd);
         bos[nbos++] = (struct submit_bo){.flags = MSM_SUBMIT_BO_READ | MSM_SUBMIT_BO_WRITE | GPU_SUBMIT_BO_TRACK,
                                          .handle = shnd, .presumed = sb ? sb->iova : 0};
      }
   }
   *out_nbos = nbos;
   return 0;
}

/* T5 O(1) generation-tagged builder */
static int
build_submit_t5(struct rw_state *rw,
                const struct ib_desc *ibs, unsigned ib_count,
                bool host_selective,
                struct submit_bo *bos, unsigned *out_nbos,
                struct submit_cmd *cmds)
{
   unsigned nbos = 0;
   uint64_t gen = ++rw->submit_gen;
   if (gen == 0) {
      for (uint32_t k = 0; k < rw->capacity; k++)
         rw->bos[k].submit_gen = 0;
      gen = ++rw->submit_gen;
   }
   for (unsigned i = 0; i < ib_count; i++) {
      const uint32_t hnd = ibs[i].handle;
      struct rw_bo *bo = rw_bo_slot(rw, hnd);
      if (!bo || !bo->handle || !bo->iova || ibs[i].iova < bo->iova)
         return -1;
      unsigned at;
      if (bo->submit_gen != gen) {
         at = nbos;
         bo->submit_gen = gen;
         bo->submit_idx = at;
         bos[nbos++] = (struct submit_bo){.flags = MSM_SUBMIT_BO_READ, .handle = hnd, .presumed = bo->iova};
      } else {
         at = bo->submit_idx;
      }
      cmds[i] = (struct submit_cmd){.submit_idx = at,
                                    .submit_offset = (uint32_t)(ibs[i].iova - bo->iova),
                                    .size = ibs[i].bytes};
   }
   for (unsigned h = 0; h < rw->host_count; h++) {
      const uint32_t hnd = rw->hosts[h].handle;
      uint32_t hfl = MSM_SUBMIT_BO_READ;
      if (host_selective) {
         if (!rw->hosts[h].dirty)
            hfl |= GPU_SUBMIT_BO_TRACK;
         rw->hosts[h].dirty = 0;
      }
      struct rw_bo *hb = rw_bo_slot(rw, hnd);
      if (hb && hb->handle) {
         if (hb->submit_gen != gen) {
            hb->submit_gen = gen;
            hb->submit_idx = nbos;
            bos[nbos++] = (struct submit_bo){.flags = hfl, .handle = hnd, .presumed = hb->iova};
         } else if (!(hfl & GPU_SUBMIT_BO_TRACK)) {
            bos[hb->submit_idx].flags &= ~GPU_SUBMIT_BO_TRACK;
         }
      } else {
         unsigned at = 0;
         while (at < nbos && bos[at].handle != hnd)
            at++;
         if (at == nbos)
            bos[nbos++] = (struct submit_bo){.flags = hfl, .handle = hnd, .presumed = 0};
         else if (!(hfl & GPU_SUBMIT_BO_TRACK))
            bos[at].flags &= ~GPU_SUBMIT_BO_TRACK;
      }
   }
   for (unsigned h = 0; h < rw->surf_count; h++) {
      const uint32_t shnd = rw->surfs[h];
      struct rw_bo *sb = rw_bo_slot(rw, shnd);
      if (sb && sb->handle) {
         if (sb->submit_gen != gen) {
            sb->submit_gen = gen;
            sb->submit_idx = nbos;
            bos[nbos++] = (struct submit_bo){.flags = MSM_SUBMIT_BO_READ | MSM_SUBMIT_BO_WRITE | GPU_SUBMIT_BO_TRACK,
                                             .handle = shnd, .presumed = sb->iova};
         }
      } else {
         unsigned at = 0;
         while (at < nbos && bos[at].handle != shnd)
            at++;
         if (at == nbos)
            bos[nbos++] = (struct submit_bo){.flags = MSM_SUBMIT_BO_READ | MSM_SUBMIT_BO_WRITE | GPU_SUBMIT_BO_TRACK,
                                             .handle = shnd, .presumed = 0};
      }
   }
   *out_nbos = nbos;
   return 0;
}

/* Lock-free dual-ring fence cache under test */
static uint64_t rw_done_ring[2];

static void rw_fence_cache_reset(void)
{
   __atomic_store_n(&rw_done_ring[0], 0ull, __ATOMIC_RELEASE);
   __atomic_store_n(&rw_done_ring[1], 0ull, __ATOMIC_RELEASE);
}

static bool rw_fence_is_done(uint32_t fence)
{
   if (!fence)
      return false;
   uint64_t v = __atomic_load_n(&rw_done_ring[fence & 1u], __ATOMIC_ACQUIRE);
   if (!(v >> 32))
      return false;
   return (int32_t)((uint32_t)v - fence) >= 0;
}

static void rw_fence_mark_done(uint32_t fence)
{
   if (!fence)
      return;
   unsigned r = fence & 1u;
   uint64_t cur = __atomic_load_n(&rw_done_ring[r], __ATOMIC_RELAXED);
   for (;;) {
      if ((cur >> 32) && (int32_t)((uint32_t)cur - fence) >= 0)
         return;
      uint64_t next = (1ull << 32) | (uint64_t)fence;
      if (__atomic_compare_exchange_n(&rw_done_ring[r], &cur, next, true,
                                      __ATOMIC_RELEASE, __ATOMIC_RELAXED))
         return;
   }
}

static void test_submit_dedup_equivalence(void)
{
   struct rw_state ref = {0}, opt = {0};
   ref.capacity = opt.capacity = 256;
   ref.bos = calloc(ref.capacity, sizeof(*ref.bos));
   opt.bos = calloc(opt.capacity, sizeof(*opt.bos));
   assert(ref.bos && opt.bos);

   for (uint32_t h = 1; h < 200; h++) {
      ref.bos[h] = (struct rw_bo){.handle = h, .iova = 0x100000000ull + (uint64_t)h * 0x10000ull, .size = 0x10000ull};
      opt.bos[h] = ref.bos[h];
   }

   /* Test generation wraparound explicitly on iteration 0 */
   opt.submit_gen = UINT64_MAX - 1ull;

   uint32_t seed = 0x12345678u;
   for (int iter = 0; iter < 500; iter++) {
      unsigned ib_count = 1u + (seed % 16u);
      struct ib_desc ibs[MAX_IB];
      for (unsigned i = 0; i < ib_count; i++) {
         seed = seed * 1664525u + 1013904223u;
         uint32_t h = 1u + (seed % 20u);
         ibs[i] = (struct ib_desc){.handle = h, .iova = ref.bos[h].iova + ((seed >> 8) & 0xff0u), .bytes = 256u};
      }
      ref.host_count = opt.host_count = (seed >> 16) % 32u;
      for (unsigned h = 0; h < ref.host_count; h++) {
         seed = seed * 1664525u + 1013904223u;
         uint32_t hnd = 10u + (seed % 40u); /* intentionally overlaps IBs (1..20) and duplicates */
         uint8_t dirty = (uint8_t)((seed >> 24) & 1u);
         ref.hosts[h].handle = opt.hosts[h].handle = hnd;
         ref.hosts[h].dirty = opt.hosts[h].dirty = dirty;
      }
      ref.surf_count = opt.surf_count = (seed >> 20) % 16u;
      for (unsigned h = 0; h < ref.surf_count; h++) {
         seed = seed * 1664525u + 1013904223u;
         uint32_t shnd = 35u + (seed % 30u); /* intentionally overlaps hosts */
         ref.surfs[h] = opt.surfs[h] = shnd;
      }

      bool selective = (iter & 1) != 0;
      struct submit_bo bos_ref[MAX_IB + MAX_HOSTS + MAX_SURFS];
      struct submit_bo bos_opt[MAX_IB + MAX_HOSTS + MAX_SURFS];
      struct submit_cmd cmds_ref[MAX_IB], cmds_opt[MAX_IB];
      unsigned n_ref = 0, n_opt = 0;

      int r1 = build_submit_ref(&ref, ibs, ib_count, selective, bos_ref, &n_ref, cmds_ref);
      int r2 = build_submit_t5(&opt, ibs, ib_count, selective, bos_opt, &n_opt, cmds_opt);
      assert(r1 == 0 && r2 == 0);
      assert(n_ref == n_opt);
      assert(memcmp(bos_ref, bos_opt, n_ref * sizeof(*bos_ref)) == 0);
      assert(memcmp(cmds_ref, cmds_opt, ib_count * sizeof(*cmds_ref)) == 0);
      for (unsigned h = 0; h < ref.host_count; h++)
         assert(ref.hosts[h].dirty == opt.hosts[h].dirty);
   }

   /* Verify explicit dirty host collision clears 0x8000 on clean host inserted first */
   ref.host_count = opt.host_count = 2;
   ref.surf_count = opt.surf_count = 0;
   ref.hosts[0].handle = opt.hosts[0].handle = 50; ref.hosts[0].dirty = opt.hosts[0].dirty = 0;
   ref.hosts[1].handle = opt.hosts[1].handle = 50; ref.hosts[1].dirty = opt.hosts[1].dirty = 1;
   struct ib_desc one_ib = {.handle = 1, .iova = ref.bos[1].iova, .bytes = 64};
   struct submit_bo bos_o[8];
   struct submit_cmd cmd_o[1];
   unsigned n_o = 0;
   assert(build_submit_t5(&opt, &one_ib, 1, true, bos_o, &n_o, cmd_o) == 0);
   assert(n_o == 2);
   assert(bos_o[1].handle == 50 && (bos_o[1].flags & GPU_SUBMIT_BO_TRACK) == 0);

   free(ref.bos);
   free(opt.bos);
   printf("PASS: test_submit_dedup_equivalence (500 randomized + wraparound + collision)\n");
}

struct fence_worker_arg {
   uint32_t parity;
   uint32_t start;
   uint32_t count;
};

static void *fence_worker(void *arg)
{
   struct fence_worker_arg *a = (struct fence_worker_arg *)arg;
   for (uint32_t i = 0; i < a->count; i++) {
      uint32_t f = a->start + i * 2u;
      if (f == 0) f = a->parity ? 1u : 2u;
      rw_fence_mark_done(f);
      assert(rw_fence_is_done(f));
   }
   return NULL;
}

static void test_dual_ring_fence_cache(void)
{
   rw_fence_cache_reset();
   assert(!rw_fence_is_done(0));
   assert(!rw_fence_is_done(1));
   assert(!rw_fence_is_done(2));

   /* Ring 0 (even) completes 100 -> must NOT mark Ring 1 (odd) 51 done! */
   rw_fence_mark_done(100);
   assert(rw_fence_is_done(2));
   assert(rw_fence_is_done(100));
   assert(!rw_fence_is_done(102));
   assert(!rw_fence_is_done(1));
   assert(!rw_fence_is_done(51));
   assert(!rw_fence_is_done(99));

   /* Out-of-order older completion must not regress watermark */
   rw_fence_mark_done(40);
   assert(rw_fence_is_done(100));
   assert(!rw_fence_is_done(102));

   /* Ring 1 (odd) completes 51 -> ring 0 stays at 100, ring 1 at 51 */
   rw_fence_mark_done(51);
   assert(rw_fence_is_done(1));
   assert(rw_fence_is_done(51));
   assert(!rw_fence_is_done(53));
   assert(rw_fence_is_done(100));

   /* 32-bit wraparound on Ring 0: 0xfffffffe -> 2 */
   rw_fence_cache_reset();
   rw_fence_mark_done(0xfffffffeu);
   assert(rw_fence_is_done(0xfffffffcu));
   assert(rw_fence_is_done(0xfffffffeu));
   assert(!rw_fence_is_done(2u));
   rw_fence_mark_done(2u);
   assert(rw_fence_is_done(0xfffffffeu));
   assert(rw_fence_is_done(2u));
   assert(!rw_fence_is_done(4u));

   /* 32-bit wraparound on Ring 1: 0xffffffff -> 1 */
   rw_fence_mark_done(0xffffffffu);
   assert(rw_fence_is_done(0xfffffffdu));
   assert(!rw_fence_is_done(1u));
   rw_fence_mark_done(1u);
   assert(rw_fence_is_done(0xffffffffu));
   assert(rw_fence_is_done(1u));
   assert(!rw_fence_is_done(3u));

   /* Reset clears both rings */
   rw_fence_cache_reset();
   assert(!rw_fence_is_done(1u));
   assert(!rw_fence_is_done(2u));

   /* Multithreaded stress across both rings */
   pthread_t th[4];
   struct fence_worker_arg args[4] = {
      {0, 2, 10000}, {0, 100, 10000}, {1, 1, 10000}, {1, 99, 10000}
   };
   for (int i = 0; i < 4; i++)
      assert(pthread_create(&th[i], NULL, fence_worker, &args[i]) == 0);
   for (int i = 0; i < 4; i++)
      assert(pthread_join(th[i], NULL) == 0);
   assert(rw_fence_is_done(100u + 9999u * 2u));
   assert(!rw_fence_is_done(100u + 10000u * 2u));
   assert(rw_fence_is_done(99u + 9999u * 2u));
   assert(!rw_fence_is_done(99u + 10000u * 2u));

   printf("PASS: test_dual_ring_fence_cache (isolation + wraparound + MT stress)\n");
}

/* T6a (Mesa 791d6d0f QCTDD10982019): Adreno 830 per-wave pvtmem doubling */
static uint32_t
calc_pvtmem_per_sp(uint32_t per_fiber_size, uint32_t fibers_per_sp, bool per_wave, bool qctdd10982019)
{
   uint32_t sz = ((per_fiber_size * fibers_per_sp) + 4095u) & ~4095u;
   if (per_wave && qctdd10982019)
      sz *= 2u;
   return sz;
}

/* T6b (Mesa 8d91b023): A830 per-stage L1 descriptor prefetch caps + UBO->sampler bucket */
enum desc_kind { DESC_TEX = 0, DESC_UBO = 1, DESC_SAMPLER = 2 };
struct t6_prefetch_budget {
   unsigned tex_cnt;
   unsigned sampler_cnt;
   unsigned cap;
};

static unsigned
stage_prefetch_cap(bool is_binning_vs, bool is_fs)
{
   if (is_binning_vs) return 32u;
   if (is_fs) return 16u;
   return 16u;
}

static bool
t6_try_prefetch(struct t6_prefetch_budget *b, enum desc_kind kind)
{
   unsigned *slot = (kind == DESC_TEX) ? &b->tex_cnt : &b->sampler_cnt;
   if (*slot >= b->cap)
      return false;
   (*slot)++;
   return true;
}

static void test_t6_a830_upstream_fixes(void)
{
   /* A830: fibers_per_sp=4096, per_fiber=512 => base 2 MiB; per-wave with QCTDD10982019 => 4 MiB */
   assert(calc_pvtmem_per_sp(512u, 4096u, false, true) == (2u << 20));
   assert(calc_pvtmem_per_sp(512u, 4096u, true, false) == (2u << 20));
   assert(calc_pvtmem_per_sp(512u, 4096u, true, true) == (4u << 20));

   /* Per-stage caps: FS=16, VS/CS=16, Binning VS=32; UBO shares sampler cache bucket */
   assert(stage_prefetch_cap(false, true) == 16u);
   assert(stage_prefetch_cap(false, false) == 16u);
   assert(stage_prefetch_cap(true, false) == 32u);

   struct t6_prefetch_budget fs = {0, 0, stage_prefetch_cap(false, true)};
   for (int i = 0; i < 16; i++) assert(t6_try_prefetch(&fs, DESC_TEX));
   assert(!t6_try_prefetch(&fs, DESC_TEX));
   /* Even when tex bucket is full, UBO uses sampler bucket! */
   for (int i = 0; i < 8; i++) assert(t6_try_prefetch(&fs, DESC_UBO));
   for (int i = 0; i < 8; i++) assert(t6_try_prefetch(&fs, DESC_SAMPLER));
   assert(!t6_try_prefetch(&fs, DESC_UBO));
   assert(!t6_try_prefetch(&fs, DESC_SAMPLER));

   struct t6_prefetch_budget bvs = {0, 0, stage_prefetch_cap(true, false)};
   for (int i = 0; i < 32; i++) assert(t6_try_prefetch(&bvs, DESC_UBO));
   assert(!t6_try_prefetch(&bvs, DESC_UBO));

   printf("PASS: test_t6_a830_upstream_fixes (QCTDD10982019 + ir3 per-stage desc prefetch)\n");
}

int main(void)
{
   test_submit_dedup_equivalence();
   test_dual_ring_fence_cache();
   test_t6_a830_upstream_fixes();
   printf("TEST_TURNIP_REDWOOD_G1_HOST_ALL_PASS\n");
   return 0;
}
"""


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="turnip_g1_test_") as td:
        src = Path(td) / "test_turnip_redwood_g1.c"
        exe = Path(td) / "test_turnip_redwood_g1"
        src.write_text(C_HARNESS, encoding="utf-8", newline="\n")
        cc = os.environ.get("CC", "clang")
        cmd = [
            cc, "-std=gnu11", "-O2", "-g",
            "-Wall", "-Wextra", "-Werror",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-pthread",
            str(src), "-o", str(exe),
        ]
        print("Compile:", " ".join(cmd))
        subprocess.run(cmd, check=True)
        print("Run:", exe)
        subprocess.run([str(exe)], check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
