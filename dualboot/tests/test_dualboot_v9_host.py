#!/usr/bin/env python3
"""Host logic unit tests + AArch64 disassembly & FP_ARITH=0 audit for NX789J DualBoot v9.

Verifies:
  1. 64-byte DUALBOOT_HANDOFF & 80-byte DUALBOOT_DIRECT_ARGS layout, alignment, and checksum
     (incl. exhaustive single-bit flip rejection across all 448 payload bits).
  2. All direct-boot precheck & fallback triggers (magic, checksum, FDT alignment/bounds/magic/size,
     ARM64 kernel magic/text_offset/image_size, Kernel Reserv window bounds, FDT & initrd overlap,
     trampoline 0xA75FE000 disjointness from UEFI_Stack [0xA760D000, 0xA764D000)).
  3. Overlap-safe relocation boundaries (same-addr, disjoint, forward overlap, backward overlap)
     & .bss zeroing, plus VIRT_WDT fallback stall computation.
  4. charger_probe.c boundary/NULL safety & AArch64 freestanding compile/FP_ARITH=0 verification.
  5. AArch64 cross-compile + disassembly audit of BootShim.Dualboot.S & DirectAndroidHandoff.S
     (handoff struct write + avalanche checksum, GICv3 NS-EL1 safe quiesce, CNTP/CNTV disable,
      PoC dc civac + LoC dc cisw, SCTLR M/C/I off, tlbi vmalle1, ic iallu, PIC trampoline
      x0=fdt/x1=x2=x3=0/br x4, BootShim <= 4 KiB).
  6. FP_ARITH=0 audit across BootShim, DirectAndroidHandoff, and (if provided) all EDK2
     BootManagerLib/*.obj files, plus CRLF=0 check on dualboot/ and docs/dualboot.md.

SPDX-License-Identifier: BSD-2-Clause-Patent
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

HOST_TEST_C = r"""
#define DUALBOOT_HOST_TEST 1
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "DualBootHandoff.h"

unsigned nx789j_is_charger_boot(const void *fdt_ptr, size_t max_bytes);
unsigned nx789j_probe_fdt_buf(const void *fdt_ptr, size_t max_bytes);
unsigned nx789j_probe_bootconfig_buf(const uint8_t *buf, size_t total);

static DUALBOOT_HANDOFF make_valid_handoff(void) {
  DUALBOOT_HANDOFF h;
  memset(&h, 0, sizeof(h));
  h.Magic            = DUALBOOT_HANDOFF_MAGIC;
  h.FdtPa            = 0xAB000000ULL;
  h.ShimHeadPa       = 0xA8000000ULL;
  h.AndroidOffset    = 0x00400000ULL;
  h.AndroidBytes     = 35904000ULL;
  h.AndroidImageSize = 0x022D0000ULL;
  h.FdtTotalSize     = 0x00110000ULL;
  h.Checksum         = DualBootHandoffChecksum(&h);
  return h;
}

static void test_layout_and_checksum(void) {
  assert(sizeof(DUALBOOT_HANDOFF) == 64);
  assert(offsetof(DUALBOOT_HANDOFF, Magic)            == 0x00);
  assert(offsetof(DUALBOOT_HANDOFF, FdtPa)            == 0x08);
  assert(offsetof(DUALBOOT_HANDOFF, ShimHeadPa)       == 0x10);
  assert(offsetof(DUALBOOT_HANDOFF, AndroidOffset)    == 0x18);
  assert(offsetof(DUALBOOT_HANDOFF, AndroidBytes)     == 0x20);
  assert(offsetof(DUALBOOT_HANDOFF, AndroidImageSize) == 0x28);
  assert(offsetof(DUALBOOT_HANDOFF, FdtTotalSize)     == 0x30);
  assert(offsetof(DUALBOOT_HANDOFF, Checksum)         == 0x38);

  assert(sizeof(DUALBOOT_DIRECT_ARGS) == 80);
  assert(offsetof(DUALBOOT_DIRECT_ARGS, DstPa)        == 0x00);
  assert(offsetof(DUALBOOT_DIRECT_ARGS, SrcPa)        == 0x08);
  assert(offsetof(DUALBOOT_DIRECT_ARGS, CopyBytes)    == 0x10);
  assert(offsetof(DUALBOOT_DIRECT_ARGS, ImageSize)    == 0x18);
  assert(offsetof(DUALBOOT_DIRECT_ARGS, FdtPa)        == 0x20);
  assert(offsetof(DUALBOOT_DIRECT_ARGS, FdtTotalSize) == 0x28);
  assert(offsetof(DUALBOOT_DIRECT_ARGS, TrampolinePa) == 0x30);
  assert(offsetof(DUALBOOT_DIRECT_ARGS, GicdBase)     == 0x38);
  assert(offsetof(DUALBOOT_DIRECT_ARGS, GicrBase)     == 0x40);
  assert(offsetof(DUALBOOT_DIRECT_ARGS, HandoffPa)    == 0x48);

  /* Trampoline @ 0xA75FE000 MUST be strictly disjoint from UEFI_Stack, Cookies, Handoff, Kernel */
  assert(!DualBootRangesOverlap(DUALBOOT_DIRECT_TRAMP_PA, DUALBOOT_DIRECT_TRAMP_SIZE,
                                DUALBOOT_UEFI_STACK_BASE, DUALBOOT_UEFI_STACK_SIZE));
  assert(!DualBootRangesOverlap(DUALBOOT_DIRECT_TRAMP_PA, DUALBOOT_DIRECT_TRAMP_SIZE,
                                0xA75FF000ULL, 0x1000ULL));
  assert(!DualBootRangesOverlap(DUALBOOT_DIRECT_TRAMP_PA, DUALBOOT_DIRECT_TRAMP_SIZE,
                                DUALBOOT_ANDROID_TARGET_PA, DUALBOOT_KERNEL_WIN_END - DUALBOOT_ANDROID_TARGET_PA));

  /* Exhaustive 1-bit flip detection across all 56 payload bytes (448 bits) */
  DUALBOOT_HANDOFF good = make_valid_handoff();
  uint64_t src = 0, cpy = 0;
  const char *err = NULL;
  assert(DualBootValidateHandoffHeader(&good, &src, &cpy, &err));
  assert(src == 0xA8400000ULL);
  assert(cpy == ((35904000ULL + 15ULL) & ~15ULL));

  for (size_t byte_i = 0; byte_i < 56; byte_i++) {
    for (int bit = 0; bit < 8; bit++) {
      DUALBOOT_HANDOFF bad = good;
      ((uint8_t *)&bad)[byte_i] ^= (uint8_t)(1U << bit);
      assert(!DualBootValidateHandoffHeader(&bad, NULL, NULL, &err));
      assert(err != NULL);
    }
  }
  /* Also flip checksum itself */
  DUALBOOT_HANDOFF bad_cs = good;
  bad_cs.Checksum ^= 1ULL;
  assert(!DualBootValidateHandoffHeader(&bad_cs, NULL, NULL, &err));
  printf("[PASS] layout & exhaustive 448-bit checksum avalanche\n");
}

static void test_validation_and_fallbacks(void) {
  const char *err = NULL;
  uint64_t src = 0, cpy = 0;
  DUALBOOT_HANDOFF h;

  /* NULL */
  assert(!DualBootValidateHandoffHeader(NULL, NULL, NULL, &err));

  /* Happy path: overlapping forward (shim_head == 0xA8000000 -> src == 0xA8400000) */
  h = make_valid_handoff();
  assert(DualBootValidateHandoffHeader(&h, &src, &cpy, &err));
  assert(DualBootValidateLiveTargets(&h, DUALBOOT_FDT_MAGIC_BE, (uint32_t)h.FdtTotalSize,
                                     DUALBOOT_ANDROID_ARM64_MAGIC, 0ULL, 0x022D0000ULL,
                                     0xB0000000ULL, 0xB1000000ULL, &err));

  /* Happy path: disjoint high shim_head == 0xAC000000 -> src == 0xAC400000 */
  h = make_valid_handoff();
  h.ShimHeadPa = 0xAC000000ULL;
  h.Checksum = DualBootHandoffChecksum(&h);
  assert(DualBootValidateHandoffHeader(&h, &src, &cpy, &err));
  assert(src == 0xAC400000ULL);

  /* Happy path: src == dst (shim_head == 0xA7C00000 -> src == 0xA8000000) */
  h = make_valid_handoff();
  h.ShimHeadPa = 0xA7C00000ULL;
  h.Checksum = DualBootHandoffChecksum(&h);
  assert(DualBootValidateHandoffHeader(&h, &src, &cpy, &err));
  assert(src == 0xA8000000ULL);

  /* Bad magic */
  h = make_valid_handoff();
  h.Magic = 0x123456789ABCDEF0ULL;
  h.Checksum = DualBootHandoffChecksum(&h);
  assert(!DualBootValidateHandoffHeader(&h, NULL, NULL, &err));

  /* Misaligned FDT (4-byte aligned, not 8-byte aligned) */
  h = make_valid_handoff();
  h.FdtPa = 0xAB000004ULL;
  h.Checksum = DualBootHandoffChecksum(&h);
  assert(!DualBootValidateHandoffHeader(&h, NULL, NULL, &err));

  /* FDT out of RAM window */
  h = make_valid_handoff();
  h.FdtPa = 0x70000000ULL;
  h.Checksum = DualBootHandoffChecksum(&h);
  assert(!DualBootValidateHandoffHeader(&h, NULL, NULL, &err));

  /* FDT > 2 MiB */
  h = make_valid_handoff();
  h.FdtTotalSize = 0x00200001ULL;
  h.Checksum = DualBootHandoffChecksum(&h);
  assert(!DualBootValidateHandoffHeader(&h, NULL, NULL, &err));

  /* FDT overlaps destination [0xA8000000, 0xAA2D0000) */
  h = make_valid_handoff();
  h.FdtPa = 0xAA2C0000ULL;
  h.Checksum = DualBootHandoffChecksum(&h);
  assert(!DualBootValidateHandoffHeader(&h, NULL, NULL, &err));

  /* Src outside Kernel Reserv window (below 0xA8000000) */
  h = make_valid_handoff();
  h.ShimHeadPa = 0xA7B00000ULL;
  h.Checksum = DualBootHandoffChecksum(&h);
  assert(!DualBootValidateHandoffHeader(&h, NULL, NULL, &err));

  /* Src + CopyBytes exceeds 0xB8000000 */
  h = make_valid_handoff();
  h.ShimHeadPa = 0xB6000000ULL;
  h.Checksum = DualBootHandoffChecksum(&h);
  assert(!DualBootValidateHandoffHeader(&h, NULL, NULL, &err));

  /* ShimHeadPa + AndroidOffset uint64 overflow */
  h = make_valid_handoff();
  h.ShimHeadPa = 0xFFFFFFFFFFFF0000ULL;
  h.Checksum = DualBootHandoffChecksum(&h);
  assert(!DualBootValidateHandoffHeader(&h, NULL, NULL, &err));

  /* AndroidImageSize < AndroidBytes */
  h = make_valid_handoff();
  h.AndroidImageSize = h.AndroidBytes - 16ULL;
  h.Checksum = DualBootHandoffChecksum(&h);
  assert(!DualBootValidateHandoffHeader(&h, NULL, NULL, &err));

  /* Live target checks: bad FDT magic */
  h = make_valid_handoff();
  assert(!DualBootValidateLiveTargets(&h, 0xDEADBEEFU, (uint32_t)h.FdtTotalSize,
                                      DUALBOOT_ANDROID_ARM64_MAGIC, 0ULL, 0x022D0000ULL,
                                      0xB0000000ULL, 0xB1000000ULL, &err));

  /* Live target checks: FDT totalsize mismatch */
  assert(!DualBootValidateLiveTargets(&h, DUALBOOT_FDT_MAGIC_BE, (uint32_t)h.FdtTotalSize + 4U,
                                      DUALBOOT_ANDROID_ARM64_MAGIC, 0ULL, 0x022D0000ULL,
                                      0xB0000000ULL, 0xB1000000ULL, &err));

  /* Live target checks: bad ARM64 kernel magic */
  assert(!DualBootValidateLiveTargets(&h, DUALBOOT_FDT_MAGIC_BE, (uint32_t)h.FdtTotalSize,
                                      0x41424344U, 0ULL, 0x022D0000ULL,
                                      0xB0000000ULL, 0xB1000000ULL, &err));

  /* Live target checks: nonzero text_offset */
  assert(!DualBootValidateLiveTargets(&h, DUALBOOT_FDT_MAGIC_BE, (uint32_t)h.FdtTotalSize,
                                      DUALBOOT_ANDROID_ARM64_MAGIC, 0x80000ULL, 0x022D0000ULL,
                                      0xB0000000ULL, 0xB1000000ULL, &err));

  /* Live target checks: handoff AndroidImageSize smaller than kernel header image_size */
  assert(!DualBootValidateLiveTargets(&h, DUALBOOT_FDT_MAGIC_BE, (uint32_t)h.FdtTotalSize,
                                      DUALBOOT_ANDROID_ARM64_MAGIC, 0ULL, 0x022E0000ULL,
                                      0xB0000000ULL, 0xB1000000ULL, &err));

  /* Live target checks: initrd overlaps destination [0xA8000000, 0xAA2D0000) */
  assert(!DualBootValidateLiveTargets(&h, DUALBOOT_FDT_MAGIC_BE, (uint32_t)h.FdtTotalSize,
                                      DUALBOOT_ANDROID_ARM64_MAGIC, 0ULL, 0x022D0000ULL,
                                      0xAA200000ULL, 0xAB000000ULL, &err));

  /* Fallback WDT stall computation */
  assert(DualBootFallbackWdtStallUs(200ULL)  == 700000ULL);
  assert(DualBootFallbackWdtStallUs(1000ULL) == 1500000ULL);
  assert(DualBootFallbackWdtStallUs(50ULL)   == 700000ULL);
  assert(DualBootFallbackWdtStallUs(9000ULL) == 2000000ULL);
  printf("[PASS] validation & fallback triggers + WDT stall margins\n");
}

static void test_overlap_copy_boundaries(void) {
  const size_t BUF_SZ = 131072;
  uint8_t *buf = (uint8_t *)malloc(BUF_SZ);
  uint8_t *ref = (uint8_t *)malloc(BUF_SZ);
  assert(buf && ref);

  const size_t sizes[] = {0, 16, 48, 64, 80, 128, 4096, 65552};
  const struct { size_t dst; size_t src; } cases[] = {
    { 0,     0     },  /* identical */
    { 0,     65552 },  /* disjoint forward */
    { 65552, 0     },  /* disjoint backward */
    { 0,     4096  },  /* overlapping forward (0xA8400000 -> 0xA8000000) */
    { 4096,  0     },  /* overlapping backward (src < dst < src + len) */
    { 16,    0     },  /* tight 16-byte backward overlap */
    { 0,     16    },  /* tight 16-byte forward overlap */
  };

  for (size_t si = 0; si < sizeof(sizes)/sizeof(sizes[0]); si++) {
    size_t len = sizes[si];
    for (size_t ci = 0; ci < sizeof(cases)/sizeof(cases[0]); ci++) {
      size_t d = cases[ci].dst, s = cases[ci].src;
      if (d + len > BUF_SZ || s + len > BUF_SZ) continue;
      for (size_t i = 0; i < BUF_SZ; i++) {
        buf[i] = ref[i] = (uint8_t)((i * 131U + 17U) & 0xFFU);
      }
      DualBootOverlapCopyModel(buf + d, buf + s, len);
      memmove(ref + d, ref + s, len);
      assert(memcmp(buf, ref, BUF_SZ) == 0);
    }
  }
  free(buf);
  free(ref);
  printf("[PASS] overlap-safe copy boundaries (7 layouts x 8 sizes)\n");
}

static void wr_be32_v9(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static void wr_le32_v9(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

static size_t build_fdt_with_bootargs(uint8_t *buf, size_t cap, const char *bootargs) {
  memset(buf, 0, cap);
  const char *strtab = "bootargs";
  uint32_t str_len = (uint32_t)strlen(strtab) + 1U;
  uint32_t ba_len  = (uint32_t)strlen(bootargs) + 1U;
  uint32_t ba_pad  = (4U - (ba_len & 3U)) & 3U;

  uint32_t off_struct = 64U;
  uint32_t p = off_struct;
  wr_be32_v9(buf + p, 1U); p += 4U; /* FDT_BEGIN_NODE "" */
  wr_be32_v9(buf + p, 0U); p += 4U;
  wr_be32_v9(buf + p, 1U); p += 4U; /* FDT_BEGIN_NODE "chosen" */
  memcpy(buf + p, "chosen\0", 7); p += 8U;
  wr_be32_v9(buf + p, 3U); p += 4U; /* FDT_PROP */
  wr_be32_v9(buf + p, ba_len); p += 4U;
  wr_be32_v9(buf + p, 0U); p += 4U; /* nameoff = 0 ("bootargs") */
  memcpy(buf + p, bootargs, ba_len); p += ba_len + ba_pad;
  wr_be32_v9(buf + p, 2U); p += 4U; /* FDT_END_NODE chosen */
  wr_be32_v9(buf + p, 2U); p += 4U; /* FDT_END_NODE root */
  wr_be32_v9(buf + p, 9U); p += 4U; /* FDT_END */

  uint32_t sz_struct = p - off_struct;
  uint32_t off_strings = p;
  memcpy(buf + off_strings, strtab, str_len);
  uint32_t total = off_strings + str_len;
  assert(total <= cap);

  wr_be32_v9(buf + 0,  0xD00DFEEDU);
  wr_be32_v9(buf + 4,  total);
  wr_be32_v9(buf + 8,  off_struct);
  wr_be32_v9(buf + 12, off_strings);
  wr_be32_v9(buf + 16, 48U);
  wr_be32_v9(buf + 20, 17U);
  wr_be32_v9(buf + 24, 16U);
  wr_be32_v9(buf + 32, str_len);
  wr_be32_v9(buf + 36, sz_struct);
  return total;
}

static size_t build_bootconfig_blob(uint8_t *buf, size_t cap, const char *text) {
  size_t tlen = strlen(text);
  assert(tlen + 24U <= cap);
  memcpy(buf, text, tlen);
  wr_le32_v9(buf + tlen, (uint32_t)tlen);
  wr_le32_v9(buf + tlen + 4U, 0U);
  memcpy(buf + tlen + 8U, "#BOOTCONFIG\n", 12U);
  return tlen + 20U;
}

static void test_charger_probe_bounds(void) {
  uint8_t dummy[64];
  memset(dummy, 0, sizeof(dummy));
  assert(nx789j_is_charger_boot(NULL, 4096) == 0);
  assert(nx789j_is_charger_boot(dummy, 16) == 0);
  assert(nx789j_is_charger_boot(dummy, 64) == 0);

  /* Real FDT /chosen/bootargs parsing (offline charger, recovery, fastboot, normal override) */
  uint8_t fdt[512];
  size_t n;
  n = build_fdt_with_bootargs(fdt, sizeof(fdt), "console=ttynull androidboot.mode=charger");
  assert(nx789j_probe_fdt_buf(fdt, n) == 1U);
  n = build_fdt_with_bootargs(fdt, sizeof(fdt), "androidboot.bootmode = \"charger\"");
  assert(nx789j_probe_fdt_buf(fdt, n) == 1U);
  n = build_fdt_with_bootargs(fdt, sizeof(fdt), "androidboot.mode=charger androidboot.mode=normal");
  assert(nx789j_probe_fdt_buf(fdt, n) == 0U);
  n = build_fdt_with_bootargs(fdt, sizeof(fdt), "androidboot.bootmode=charger androidboot.mode=normal");
  assert(nx789j_probe_fdt_buf(fdt, n) == 0U);
  n = build_fdt_with_bootargs(fdt, sizeof(fdt), "androidboot.bootmode='recovery' foo=1");
  assert(nx789j_probe_fdt_buf(fdt, n) == 2U);
  n = build_fdt_with_bootargs(fdt, sizeof(fdt), "androidboot.mode='recovery' bar=2");
  assert(nx789j_probe_fdt_buf(fdt, n) == 2U);
  n = build_fdt_with_bootargs(fdt, sizeof(fdt), "androidboot.fastboot=1");
  assert(nx789j_probe_fdt_buf(fdt, n) == 2U);
  n = build_fdt_with_bootargs(fdt, sizeof(fdt), "androidboot.fastboot = \"1\"");
  assert(nx789j_probe_fdt_buf(fdt, n) == 2U);
  /* Prefix/suffix boundary: fake keys or extended values must NOT match */
  n = build_fdt_with_bootargs(fdt, sizeof(fdt), "xandroidboot.mode=charger androidboot.mode=chargers androidboot.fastboot=10");
  assert(nx789j_probe_fdt_buf(fdt, n) == 0U);

  /* Malformed FDT near tail (tests pointer-past-end UB guard in FDT_BEGIN_NODE padding) */
  uint8_t trunc_fdt[80];
  memset(trunc_fdt, 0, sizeof(trunc_fdt));
  wr_be32_v9(trunc_fdt + 0,  0xD00DFEEDU);
  wr_be32_v9(trunc_fdt + 4,  69U);
  wr_be32_v9(trunc_fdt + 8,  64U);
  wr_be32_v9(trunc_fdt + 12, 69U);
  wr_be32_v9(trunc_fdt + 32, 0U);
  wr_be32_v9(trunc_fdt + 36, 5U); /* FDT_BEGIN_NODE (4B) + NUL (1B), needs 3B pad past end! */
  wr_be32_v9(trunc_fdt + 64, 1U);
  trunc_fdt[68] = 0U;
  assert(nx789j_probe_fdt_buf(trunc_fdt, sizeof(trunc_fdt)) == 0U);

  /* Real #BOOTCONFIG trailer parsing (GKI v4 Recovery vs normal boot vs charger) */
  uint8_t bc[512];
  size_t bn;
  bn = build_bootconfig_blob(bc, sizeof(bc), "androidboot.slot_suffix = \"_b\"\n");
  assert(nx789j_probe_bootconfig_buf(bc, bn) == 2U); /* missing force_normal_boot -> Recovery */
  bn = build_bootconfig_blob(bc, sizeof(bc), "androidboot.slot_suffix = \"_b\"\nandroidboot.force_normal_boot = \"1\"\n");
  assert(nx789j_probe_bootconfig_buf(bc, bn) == 0U); /* normal Android boot */
  bn = build_bootconfig_blob(bc, sizeof(bc), "androidboot.mode = \"charger\"\nandroidboot.force_normal_boot = \"1\"\n");
  assert(nx789j_probe_bootconfig_buf(bc, bn) == 1U); /* offline charger */
  /* Trailing 0-byte alignment padding after #BOOTCONFIG\n (GKI padded initrd trailer) */
  memset(bc + bn, 0, 8U);
  assert(nx789j_probe_bootconfig_buf(bc, bn + 4U) == 1U);
  assert(nx789j_probe_bootconfig_buf(bc, bn + 8U) == 1U);
  /* Corrupt huge size field in #BOOTCONFIG trailer -> clean 0 without OOB */
  wr_le32_v9(bc + bn - 20U, 0xFFFF0000U);
  assert(nx789j_probe_bootconfig_buf(bc, bn) == 0U);
  assert(nx789j_probe_bootconfig_buf(NULL, 64U) == 0U);
  assert(nx789j_probe_bootconfig_buf(bc, 12U) == 0U);

  printf("[PASS] charger_probe FDT/bootargs/#BOOTCONFIG & UB tail bounds (18 cases)\n");
}

int main(void) {
  test_layout_and_checksum();
  test_validation_and_fallbacks();
  test_overlap_copy_boundaries();
  test_charger_probe_bounds();
  printf("ALL_HOST_C_TESTS_PASSED\n");
  return 0;
}
"""

# Regex matching AArch64 floating-point / SIMD arithmetic mnemonics or FP/vector registers
FP_INSN_RE = re.compile(
    r"^\s*[0-9a-f]+:\s+[0-9a-f]{8}\s+"
    r"(fadd|fsub|fmul|fdiv|fmadd|fmsub|fnmadd|fnmsub|fsqrt|fcmp|fcmpe|fcvt\w*|scvtf|ucvtf|"
    r"fmov|fabs|fneg|fmin\w*|fmax\w*|frint\w*|fcsel|fmla|fmls|frecpe|frsqrte)\b",
    re.IGNORECASE,
)


def find_tool(candidates: tuple[str, ...]) -> str:
    for c in candidates:
        p = shutil.which(c)
        if p:
            return p
    raise SystemExit(f"Required tool not found: {candidates}")


def check_fp_arith_zero(objdump: str, obj_paths: list[Path]) -> tuple[int, int]:
    total_fp = 0
    checked = 0
    for p in obj_paths:
        magic = p.read_bytes()[:4]
        # Skip LLVM IR bitcode objects produced under CLANGPDB LTO (audited via linked --bds-efi)
        if magic == b"BC\xc0\xde":
            continue
        checked += 1
        out = subprocess.check_output([objdump, "-d", str(p)], text=True)
        hits = [ln.strip() for ln in out.splitlines() if FP_INSN_RE.match(ln)]
        if hits:
            print(f"[FAIL] FP_ARITH found in {p.name}: {hits[:5]}")
            total_fp += len(hits)
    return total_fp, checked


def check_crlf_zero(repo_root: Path) -> None:
    targets = list((repo_root / "dualboot").rglob("*")) + [repo_root / "docs" / "dualboot.md"]
    bad = []
    for p in targets:
        if "__pycache__" in p.parts or not p.is_file():
            continue
        if p.suffix in (".bin", ".img", ".fd", ".o", ".obj", ".elf", ".pyc"):
            continue
        raw = p.read_bytes()
        if b"\r" in raw:
            bad.append(str(p.relative_to(repo_root)))
    if bad:
        raise SystemExit(f"[FAIL] CRLF found in: {bad}")
    print("[PASS] CRLF=0 across all dualboot/ & docs/dualboot.md files")


def audit_direct_handoff_asm(disasm: str) -> None:
    low = disasm.lower()
    # Verify exact required sequence in order
    required_sequence = [
        ("DAIF mask",          r"msr\s+daifset,\s+#0xf"),
        ("CNTP timer off",     r"msr\s+cntp_ctl_el0,\s+xzr"),
        ("CNTV timer off",     r"msr\s+cntv_ctl_el0,\s+xzr"),
        ("ICC_SRE_EL1 read",   r"mrs\s+x9,\s+(icc_sre_el1|s3_0_c12_c12_5)"),
        ("ICC_IGRPEN1 off",    r"msr\s+(icc_igrpen1_el1|s3_0_c12_c12_7),\s+xzr"),
        ("DS guard for Grp0",  r"tbz\s+w9,\s+#0x6"),
        ("ICC_IGRPEN0 off",    r"msr\s+(icc_igrpen0_el1|s3_0_c12_c12_6),\s+xzr"),
        ("GICR_ICENABLER0",    r"str\s+w9,\s+\[x10,\s+#0x180\]"),
        ("GICR_ICPENDR0",      r"str\s+w9,\s+\[x10,\s+#0x280\]"),
        ("GICR_ICACTIVER0",    r"str\s+w9,\s+\[x10,\s+#0x380\]"),
        ("GICD_ICENABLERn",    r"str\s+w9,\s+\[x12,\s+#0x180\]"),
        ("GICD_ICPENDRn",      r"str\s+w9,\s+\[x12,\s+#0x280\]"),
        ("GICD_ICACTIVERn",    r"str\s+w9,\s+\[x12,\s+#0x380\]"),
        ("Handoff 64B scrub",  r"stp\s+xzr,\s+xzr,\s+\[x28,\s+#0x30\]"),
        ("PoC civac call",     r"bl\s+.*l_civacrange"),
        ("SCTLR C=0",          r"(bic\s+x9,\s+x9,\s+#0x4|and\s+x9,\s+x9,\s+#0xfffffffffffffffb)"),
        ("LoC dc cisw",        r"dc\s+cisw,\s+x11"),
        ("Level dsb sy",       r"dsb\s+sy"),
        ("SCTLR M=0",          r"(bic\s+x9,\s+x9,\s+#0x1\b|and\s+x9,\s+x9,\s+#0xfffffffffffffffe)"),
        ("SCTLR A=0",          r"(bic\s+x9,\s+x9,\s+#0x2\b|and\s+x9,\s+x9,\s+#0xfffffffffffffffd)"),
        ("SCTLR I=0",          r"(bic\s+x9,\s+x9,\s+#0x1000\b|and\s+x9,\s+x9,\s+#0xffffffffffffefff)"),
        ("SCTLR WXN=0",        r"(bic\s+x9,\s+x9,\s+#0x80000\b|and\s+x9,\s+x9,\s+#0xfffffffffff7ffff)"),
        ("TLBI VMALLE1",       r"tlbi\s+vmalle1"),
        ("IC IALLU",           r"ic\s+iallu"),
        ("Branch trampoline",  r"br\s+x25"),
        ("PoC dc civac body",  r"dc\s+civac,\s+x10"),
        ("Trampoline x1=0",    r"mov\s+x1,\s+xzr"),
        ("Trampoline x2=0",    r"mov\s+x2,\s+xzr"),
        ("Trampoline x3=0",    r"mov\s+x3,\s+xzr"),
        ("Trampoline br x4",   r"br\s+x4"),
    ]
    pos = 0
    for label, pat in required_sequence:
        m = re.search(pat, low[pos:])
        if not m:
            raise SystemExit(f"[FAIL] DirectAndroidHandoff.S missing ordered step: {label} ({pat})")
        pos += m.end()
    print(f"[PASS] DirectAndroidHandoff.S disassembly audit ({len(required_sequence)} ordered checks)")


def audit_bootshim(repo_root: Path, clang: str, lld: str, objcopy: str, objdump: str) -> None:
    shim_dir = repo_root / "dualboot" / "bootshim"
    with tempfile.TemporaryDirectory(prefix="dbv9-shim-test-") as td:
        tmp = Path(td)
        chg_o = tmp / "charger_probe.o"
        shim_o = tmp / "bootshim.o"
        shim_elf = tmp / "bootshim.elf"
        shim_bin = tmp / "bootshim.bin"

        subprocess.run(
            [
                clang, "--target=aarch64-linux-gnu", "-ffreestanding", "-fno-builtin",
                "-fno-stack-protector", "-mgeneral-regs-only", "-fPIC", "-Oz",
                "-ffunction-sections", "-fdata-sections", "-Wall", "-Werror",
                "-c", str(shim_dir / "charger_probe.c"), "-o", str(chg_o),
            ],
            check=True,
        )
        subprocess.run(
            [
                clang, "--target=aarch64-linux-gnu", "-ffreestanding",
                "-DFD_BASE=0xa7100000", "-DFD_SIZE=0x300000", "-DIMAGE_SIZE=0x26d0000",
                "-DANDROID_KERNEL_OFFSET=0x400000", "-DANDROID_KERNEL_BYTES=35904000",
                "-DANDROID_IMAGE_SIZE=0x22d0000",
                "-c", str(shim_dir / "BootShim.Dualboot.S"), "-o", str(shim_o),
            ],
            check=True,
        )
        subprocess.run(
            [
                lld, "--gc-sections", "-T", str(shim_dir / "BootShim.Dualboot.ld"),
                "-nostdlib", str(shim_o), str(chg_o), "-o", str(shim_elf),
            ],
            check=True,
        )
        subprocess.run([objcopy, "-O", "binary", str(shim_elf), str(shim_bin)], check=True)
        raw = shim_bin.read_bytes()
        headroom = 0x1000 - len(raw)
        assert len(raw) <= 0x1000, f"BootShim too large: {len(raw)} > 4096"
        assert headroom >= 256, (
            f"BootShim headroom below 256 B safety floor: {len(raw)} B / 4096 B (headroom={headroom} B)"
        )
        assert raw[0x38:0x3C] == b"ARM\x64", f"Bad BootShim ARM64 magic: {raw[0x38:0x3C]!r}"

        # Verify charger_probe.o is 100% PIC-clean (zero ABS64 / GOT relocations for flat-binary 0x0 linkage)
        relocs = subprocess.check_output([objdump, "-r", str(chg_o)], text=True)
        for bad_rel in ("R_AARCH64_ABS64", "R_AARCH64_ADR_GOT_PAGE", "R_AARCH64_LD64_GOT_LO12"):
            assert bad_rel not in relocs, f"PIC-unsafe relocation {bad_rel} in charger_probe.o!"

        # Verify handoff constants appear in binary literal pool (LE)
        for name, val in (
            ("DUALBOOT_HANDOFF_PA", 0xA75FF800),
            ("DUALBOOT_HANDOFF_MAGIC", 0x395646484244584E),
            ("DUALBOOT_HANDOFF_SEED", 0x9E3779B97F4A7C15),
            ("DUALBOOT_HANDOFF_MUL", 0xBF58476D1CE4E5B9),
        ):
            needle = val.to_bytes(8, "little")
            assert needle in raw, f"Missing {name} ({val:#x}) in BootShim binary"

        # Disassembly & FP_ARITH=0 audit (incl. _WriteHandoff avalanche checksum loop)
        dis = subprocess.check_output([objdump, "-d", str(shim_elf)], text=True)
        dis_low = dis.lower()
        for label, pat in (
            ("FDT big-endian rev", r"rev\s+w12,\s+w12"),
            ("handoff mul mix",    r"mul\s+x11,\s+x11,\s+x12"),
            ("handoff lsr #31",    r"eor\s+x11,\s+x11,\s+x11,\s+lsr\s+#0x1f|eor\s+x11,\s+x11,\s+x11,\s+lsr\s+#31"),
            ("handoff dc cvac",    r"dc\s+cvac,\s+x10"),
            ("ramoops tail clamp", r"csel\s+x11,\s+x11,\s+x13,\s+lo"),
        ):
            assert re.search(pat, dis_low), f"BootShim missing {label} ({pat})"
        # Verify _AndroidTrampoline fits strictly inside the 0x200 D-cache clean span at SHIM_TRAMPOLINE_PA
        syms_out = subprocess.check_output([objdump, "-t", str(shim_elf)], text=True)
        sym_addr = {}
        for ln in syms_out.splitlines():
            m = re.match(r"^([0-9a-fA-F]+)\s+.*\s+(_AndroidTrampoline(?:End)?)$", ln.strip())
            if m:
                sym_addr[m.group(2)] = int(m.group(1), 16)
        assert "_AndroidTrampoline" in sym_addr and "_AndroidTrampolineEnd" in sym_addr
        tramp_sz = sym_addr["_AndroidTrampolineEnd"] - sym_addr["_AndroidTrampoline"]
        assert 0 < tramp_sz <= 0x200, f"_AndroidTrampoline size {tramp_sz} exceeds 0x200 D-cache span!"

        fp_cnt, _ = check_fp_arith_zero(objdump, [shim_o, chg_o])
        assert fp_cnt == 0, f"FP_ARITH={fp_cnt} in BootShim!"
        print(
            f"[PASS] BootShim.Dualboot.S compiled ({len(raw)} B <= 4096 B, headroom={headroom} B >= 256 B, "
            f"tramp={tramp_sz} B <= 512 B, PIC-clean), handoff literals & checksum loop verified, FP_ARITH=0"
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parent.parent.parent)
    ap.add_argument("--uefi-obj-dir", type=Path, default=None, help="Optional EDK2 BootManagerLib OUTPUT dir for native obj & disasm audit")
    ap.add_argument("--bds-efi", type=Path, default=None, help="Optional LTO-linked BdsDxe.efi/dll for full BootManagerLib FP_ARITH=0 & disasm audit")
    args = ap.parse_args()

    repo = args.repo_root.resolve()
    clang = find_tool(("clang-18", "clang"))
    lld = find_tool(("ld.lld-18", "ld.lld"))
    objcopy = find_tool(("llvm-objcopy-18", "llvm-objcopy"))
    objdump = find_tool(("llvm-objdump-18", "llvm-objdump"))

    check_crlf_zero(repo)

    # 1. Host C tests (ASan + UBSan)
    with tempfile.TemporaryDirectory(prefix="dbv9-host-test-") as td:
        tmp = Path(td)
        test_c = tmp / "host_test.c"
        test_bin = tmp / "host_test"
        test_c.write_text(HOST_TEST_C, encoding="utf-8")
        subprocess.run(
            [
                clang, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-DDUALBOOT_HOST_TEST=1",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                f"-I{repo / 'dualboot' / 'uefi' / 'BootManagerLib'}",
                str(test_c),
                str(repo / "dualboot" / "bootshim" / "charger_probe.c"),
                "-o", str(test_bin),
            ],
            check=True,
        )
        subprocess.run([str(test_bin)], check=True)
        gcc = shutil.which("gcc")
        if gcc:
            gcc_bin = tmp / "host_test_gcc"
            subprocess.run(
                [
                    gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-DDUALBOOT_HOST_TEST=1",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                    f"-I{repo / 'dualboot' / 'uefi' / 'BootManagerLib'}",
                    str(test_c),
                    str(repo / "dualboot" / "bootshim" / "charger_probe.c"),
                    "-o", str(gcc_bin),
                ],
                check=True,
            )
            subprocess.run([str(gcc_bin)], check=True)
            print("[PASS] gcc dual-compiler strict ASan+UBSan v9 host + charger_probe tests")

        # 2. Cross-compile & audit DirectAndroidHandoff.S
        handoff_o = tmp / "DirectAndroidHandoff.o"
        subprocess.run(
            [
                clang, "--target=aarch64-linux-gnu", "-ffreestanding",
                "-DDUALBOOT_HOST_TEST=1", "-Wall", "-Werror",
                "-c", str(repo / "dualboot" / "uefi" / "BootManagerLib" / "DirectAndroidHandoff.S"),
                "-o", str(handoff_o),
            ],
            check=True,
        )
        dis = subprocess.check_output([objdump, "-d", str(handoff_o)], text=True)
        audit_direct_handoff_asm(dis)
        # Verify DirectAndroidHandoff.o .text fits strictly inside SelfEntryPa 8 KiB validation span
        sec_hdr = subprocess.check_output([objdump, "-h", str(handoff_o)], text=True)
        m_txt = re.search(r"\.text\s+([0-9a-fA-F]+)\s+", sec_hdr)
        assert m_txt, f"Missing .text section in {handoff_o}"
        handoff_text_sz = int(m_txt.group(1), 16)
        assert 0 < handoff_text_sz <= 0x2000, f"DirectAndroidHandoff .text ({handoff_text_sz} B) > 0x2000 SelfEntryPa span!"
        fp_h, _ = check_fp_arith_zero(objdump, [handoff_o])
        assert fp_h == 0

    # 3. BootShim audit
    audit_bootshim(repo, clang, lld, objcopy, objdump)

    # 4. Audit EDK2-built BootManagerLib/*.obj if provided
    if args.uefi_obj_dir:
        objs = sorted(args.uefi_obj_dir.rglob("*.obj"))
        assert objs, f"No .obj files found in {args.uefi_obj_dir}"
        fp_cnt, checked = check_fp_arith_zero(objdump, objs)
        assert fp_cnt == 0, f"FP_ARITH={fp_cnt} in EDK2 BootManagerLib objects!"
        handoff_objs = [p for p in objs if p.name == "DirectAndroidHandoff.obj"]
        assert handoff_objs, "DirectAndroidHandoff.obj missing from EDK2 BootManagerLib output!"
        edk2_dis = subprocess.check_output([objdump, "-d", str(handoff_objs[0])], text=True)
        audit_direct_handoff_asm(edk2_dis)
        print(f"[PASS] EDK2 BootManagerLib ({checked} native / {len(objs)} total .obj): FP_ARITH=0 & DirectAndroidHandoff.obj verified")

    # 5. Audit LTO-linked BdsDxe.efi (contains compiled XnuLoader + VisorUi + NxTouch + DirectAndroidHandoff)
    if args.bds_efi:
        fp_bds, _ = check_fp_arith_zero(objdump, [args.bds_efi])
        assert fp_bds == 0, f"FP_ARITH={fp_bds} in {args.bds_efi}!"
        bds_dis = subprocess.check_output([objdump, "-d", str(args.bds_efi)], text=True)
        # In stripped PE/COFF (.efi), symbol labels like <L_CivacRange> may not appear, so check core instruction chain
        bds_low = bds_dis.lower()
        for label, pat in (
            ("DAIF mask",          r"msr\s+daifset,\s+#0xf"),
            ("CNTP/CNTV off",      r"msr\s+cntp_ctl_el0,\s+xzr[\s\S]{0,80}msr\s+cntv_ctl_el0,\s+xzr"),
            ("ICC_IGRPEN1 off",    r"msr\s+(icc_igrpen1_el1|s3_0_c12_c12_7),\s+xzr"),
            ("ICC_IGRPEN0 off",    r"msr\s+(icc_igrpen0_el1|s3_0_c12_c12_6),\s+xzr"),
            ("PoC dc civac",       r"dc\s+civac,\s+x10"),
            ("LoC dc cisw",        r"dc\s+cisw,\s+x11"),
            ("TLBI VMALLE1 + IC",  r"tlbi\s+vmalle1[\s\S]{0,80}ic\s+iallu"),
            ("Branch trampoline",  r"br\s+x25"),
        ):
            assert re.search(pat, bds_low), f"Linked {args.bds_efi.name} missing {label} ({pat})"
        print(f"[PASS] Linked {args.bds_efi.name} ({args.bds_efi.stat().st_size} B): FP_ARITH=0 & DualBootDirectEnterAsm linked intact")

    print("DUALBOOT_V9_HOST_TESTS_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
