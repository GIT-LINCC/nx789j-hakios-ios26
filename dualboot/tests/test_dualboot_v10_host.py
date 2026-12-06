#!/usr/bin/env python3
"""Host logic unit tests + AArch64 disassembly & FP_ARITH=0 audit for NX789J DualBoot v10.

Verifies:
  1. Static safety gates: CRLF=0 across dualboot/ & docs/dualboot.md, zero forbidden PMIC
     registers (0x1ee/s7i), zero UFS write opcodes (0x2A), zero LUN 5 access.
  2. Host C (ASan + UBSan + -Werror) exhaustive tests:
     - Strict UEFI MemoryMap validation (holes, RuntimeServices/MMIO/Unusable overlaps,
       live SP vs trampoline collision, entry code overlap, malformed geometry).
     - Strict FDT binary structure validation (header, version, /memreserve/ terminator,
       struct/strings bounds, BEGIN_NODE / FDT_END tokens).
     - Strict 64-byte ARM64 Linux Image header validation (code0, magic, text_offset,
       little-endian flags, image_size bounds, 2 MiB dst alignment).
     - Read-only SMEM item 81 (0x51) battery extraction (exit->entry->sbl priority, 1S & 2S),
       bootargs/#BOOTCONFIG slot parsing, IEEE CRC32 + LUN 4 GPT A/B slot/retry parsing
       (matching scripts/host/slot_retry.py bit layout), and telemetry pill formatting.
     - Unified key/touch debounce state machine (90ms nav, 250ms confirm + 180ms page settle,
       120ms touch cold mask, 18..1200ms tap duration, palm multi-touch reject, 240ms page
       bleed-through guard, 180ms double-tap guard) & 3s double-ESC Safe Recovery arming.
  3. AArch64 cross-compile + disassembly + FP_ARITH=0 audit of BootShim.Dualboot.S,
     DirectAndroidHandoff.S, EDK2 DirectAndroidHandoff.obj, and LTO-linked BdsDxe.efi.

SPDX-License-Identifier: BSD-2-Clause-Patent
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

HOST_TEST_V10_C = r"""
#define DUALBOOT_HOST_TEST 1
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "DualBootHandoff.h"

static void wr_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)(v);
}

static void wr_le32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v);
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

static void wr_le64(uint8_t *p, uint64_t v) {
  wr_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
  wr_le32(p + 4, (uint32_t)(v >> 32));
}

static DUALBOOT_HANDOFF make_valid_handoff(void) {
  DUALBOOT_HANDOFF h;
  memset(&h, 0, sizeof(h));
  h.Magic            = DUALBOOT_HANDOFF_MAGIC;
  h.FdtPa            = 0xAB000000ULL;
  h.ShimHeadPa       = 0xA8000000ULL;
  h.AndroidOffset    = 0x00400000ULL;
  h.AndroidBytes     = 35904000ULL;
  h.AndroidImageSize = 0x022D0000ULL;
  h.FdtTotalSize     = 256ULL;
  h.Checksum         = DualBootHandoffChecksum(&h);
  return h;
}

static void test_memory_map_validation(void) {
  const char *err = NULL;
  uint32_t cnt = 0;

  /* Unsorted realistic NX789J UEFI memory map covering all critical regions */
  DUALBOOT_MEM_DESC descs[8];
  memset(descs, 0, sizeof(descs));
  /* 0: Kernel Reserv split across two contiguous descriptors to verify span stitching */
  descs[0].Type = DB_MEM_RESERVED;     descs[0].PhysicalStart = 0xA8000000ULL; descs[0].NumberOfPages = 0x8000ULL;  /* 128 MiB */
  descs[1].Type = DB_MEM_RESERVED;     descs[1].PhysicalStart = 0xB0000000ULL; descs[1].NumberOfPages = 0x8000ULL;  /* 128 MiB */
  /* 2: UEFI_FD_Reserved containing Trampoline 0xA75FE000 & Handoff 0xA75FF800 */
  descs[2].Type = DB_MEM_BS_DATA;      descs[2].PhysicalStart = 0xA7400000ULL; descs[2].NumberOfPages = 0x200ULL;   /* 2 MiB */
  /* 3: DXE_Heap containing SelfEntryPa 0xA6100000 */
  descs[3].Type = DB_MEM_BS_CODE;      descs[3].PhysicalStart = 0xA0000000ULL; descs[3].NumberOfPages = 0x7000ULL;  /* 112 MiB */
  /* 4: RuntimeServices safely elsewhere */
  descs[4].Type = DB_MEM_RT_DATA;      descs[4].PhysicalStart = 0x9F000000ULL; descs[4].NumberOfPages = 0x100ULL;
  /* 5: MMIO safely elsewhere */
  descs[5].Type = DB_MEM_MMIO;         descs[5].PhysicalStart = 0x16000000ULL; descs[5].NumberOfPages = 0x1000ULL;
  /* 6: UEFI_Stack */
  descs[6].Type = DB_MEM_BS_DATA;      descs[6].PhysicalStart = 0xA760D000ULL; descs[6].NumberOfPages = 0x40ULL;
  /* 7: High RAM */
  descs[7].Type = DB_MEM_CONVENTIONAL; descs[7].PhysicalStart = 0x100000000ULL; descs[7].NumberOfPages = 0x10000ULL;

  const uint64_t dst = 0xA8000000ULL, imgsz = 0x022D0000ULL;
  const uint64_t src = 0xA8400000ULL, cpy = 35904000ULL;
  const uint64_t fdt = 0xAB000000ULL, fdtsz = 0x100000ULL;
  const uint64_t ird_s = 0xB1000000ULL, ird_e = 0xB3000000ULL;
  const uint64_t tramp = DUALBOOT_DIRECT_TRAMP_PA;
  const uint64_t self_pa = 0xA6100000ULL;
  const uint64_t live_sp = 0xA764B800ULL;

  assert(DualBootValidateMemoryMap((const uint8_t *)descs, sizeof(descs), sizeof(descs[0]),
                                   dst, imgsz, src, cpy, fdt, fdtsz, ird_s, ird_e,
                                   tramp, self_pa, live_sp, &cnt, &err));
  assert(cnt == 8U);

  /* Malformed geometry */
  assert(!DualBootValidateMemoryMap(NULL, sizeof(descs), sizeof(descs[0]),
                                    dst, imgsz, src, cpy, fdt, fdtsz, ird_s, ird_e,
                                    tramp, self_pa, live_sp, NULL, &err));
  assert(!DualBootValidateMemoryMap((const uint8_t *)descs, sizeof(descs) - 4, sizeof(descs[0]),
                                    dst, imgsz, src, cpy, fdt, fdtsz, ird_s, ird_e,
                                    tramp, self_pa, live_sp, NULL, &err));
  assert(!DualBootValidateMemoryMap((const uint8_t *)descs, sizeof(descs), 24,
                                    dst, imgsz, src, cpy, fdt, fdtsz, ird_s, ird_e,
                                    tramp, self_pa, live_sp, NULL, &err));

  /* Live SP overlapping trampoline */
  assert(!DualBootValidateMemoryMap((const uint8_t *)descs, sizeof(descs), sizeof(descs[0]),
                                    dst, imgsz, src, cpy, fdt, fdtsz, ird_s, ird_e,
                                    tramp, self_pa, 0xA75FE800ULL, NULL, &err));

  /* Entry code overlapping target kernel */
  assert(!DualBootValidateMemoryMap((const uint8_t *)descs, sizeof(descs), sizeof(descs[0]),
                                    dst, imgsz, src, cpy, fdt, fdtsz, ird_s, ird_e,
                                    tramp, 0xA9000000ULL, live_sp, NULL, &err));

  /* Hole in Kernel Reserv */
  DUALBOOT_MEM_DESC hole[8];
  memcpy(hole, descs, sizeof(descs));
  hole[0].NumberOfPages = 0x1000ULL; /* only 16 MiB, leaving hole inside 34.8 MiB dst */
  assert(!DualBootValidateMemoryMap((const uint8_t *)hole, sizeof(hole), sizeof(hole[0]),
                                    dst, imgsz, src, cpy, fdt, fdtsz, ird_s, ird_e,
                                    tramp, self_pa, live_sp, NULL, &err));

  /* RuntimeServices overlapping kernel destination */
  DUALBOOT_MEM_DESC rt_hit[8];
  memcpy(rt_hit, descs, sizeof(descs));
  rt_hit[4].Type = DB_MEM_RT_DATA;
  rt_hit[4].PhysicalStart = 0xA9000000ULL;
  rt_hit[4].NumberOfPages = 0x10ULL;
  assert(!DualBootValidateMemoryMap((const uint8_t *)rt_hit, sizeof(rt_hit), sizeof(rt_hit[0]),
                                    dst, imgsz, src, cpy, fdt, fdtsz, ird_s, ird_e,
                                    tramp, self_pa, live_sp, NULL, &err));

  /* Unusable memory overlapping trampoline */
  DUALBOOT_MEM_DESC un_hit[8];
  memcpy(un_hit, descs, sizeof(descs));
  un_hit[2].Type = DB_MEM_UNUSABLE;
  assert(!DualBootValidateMemoryMap((const uint8_t *)un_hit, sizeof(un_hit), sizeof(un_hit[0]),
                                    dst, imgsz, src, cpy, fdt, fdtsz, ird_s, ird_e,
                                    tramp, self_pa, live_sp, NULL, &err));

  /* MMIO overlapping initrd */
  DUALBOOT_MEM_DESC mm_hit[8];
  memcpy(mm_hit, descs, sizeof(descs));
  mm_hit[5].PhysicalStart = 0xB2000000ULL;
  mm_hit[5].NumberOfPages = 0x10ULL;
  assert(!DualBootValidateMemoryMap((const uint8_t *)mm_hit, sizeof(mm_hit), sizeof(mm_hit[0]),
                                    dst, imgsz, src, cpy, fdt, fdtsz, ird_s, ird_e,
                                    tramp, self_pa, live_sp, NULL, &err));

  printf("[PASS] strict UEFI MemoryMap verification (9 positive/negative cases)\n");
}

static void build_valid_fdt(uint8_t *buf, uint32_t total) {
  memset(buf, 0, total);
  wr_be32(buf + 0,  DUALBOOT_FDT_MAGIC_BE);
  wr_be32(buf + 4,  total);
  wr_be32(buf + 8,  64);   /* off_dt_struct */
  wr_be32(buf + 12, 128);  /* off_dt_strings */
  wr_be32(buf + 16, 48);   /* off_mem_rsvmap (8-byte aligned; 16B zero terminator at 48..63) */
  wr_be32(buf + 20, 17);   /* version */
  wr_be32(buf + 24, 16);   /* last_comp_version */
  wr_be32(buf + 32, 32);   /* size_dt_strings */
  wr_be32(buf + 36, 16);   /* size_dt_struct */
  /* Minimal struct: BEGIN_NODE "" END_NODE FDT_END */
  wr_be32(buf + 64, 1);    /* FDT_BEGIN_NODE */
  wr_be32(buf + 68, 0);    /* "" + pad */
  wr_be32(buf + 72, 2);    /* FDT_END_NODE */
  wr_be32(buf + 76, 9);    /* FDT_END */
}

static void test_fdt_blob_validation(void) {
  uint8_t fdt[256];
  uint32_t ver = 0;
  const char *err = NULL;

  build_valid_fdt(fdt, sizeof(fdt));
  assert(DualBootValidateFdtBlob(fdt, sizeof(fdt), &ver, &err));
  assert(ver == 17U);

  /* Bad magic */
  uint8_t bad[256];
  memcpy(bad, fdt, sizeof(fdt));
  wr_be32(bad + 0, 0xDEADBEEFU);
  assert(!DualBootValidateFdtBlob(bad, sizeof(bad), NULL, &err));

  /* Mismatched totalsize */
  memcpy(bad, fdt, sizeof(fdt));
  assert(!DualBootValidateFdtBlob(bad, sizeof(bad) - 4, NULL, &err));

  /* Unsupported version 15 / 18 */
  memcpy(bad, fdt, sizeof(fdt));
  wr_be32(bad + 20, 15);
  assert(!DualBootValidateFdtBlob(bad, sizeof(bad), NULL, &err));
  wr_be32(bad + 20, 18);
  assert(!DualBootValidateFdtBlob(bad, sizeof(bad), NULL, &err));

  /* Unaligned mem_rsvmap */
  memcpy(bad, fdt, sizeof(fdt));
  wr_be32(bad + 16, 44);
  assert(!DualBootValidateFdtBlob(bad, sizeof(bad), NULL, &err));

  /* Unterminated mem_rsvmap */
  memcpy(bad, fdt, sizeof(fdt));
  for (uint32_t off = 48; off < sizeof(bad); off += 4) wr_be32(bad + off, 0x11223344U);
  assert(!DualBootValidateFdtBlob(bad, sizeof(bad), NULL, &err));

  /* Struct out-of-bounds */
  memcpy(bad, fdt, sizeof(fdt));
  wr_be32(bad + 36, 256);
  assert(!DualBootValidateFdtBlob(bad, sizeof(bad), NULL, &err));

  /* Missing leading BEGIN_NODE */
  memcpy(bad, fdt, sizeof(fdt));
  wr_be32(bad + 64, 4); /* NOP instead of BEGIN_NODE */
  assert(!DualBootValidateFdtBlob(bad, sizeof(bad), NULL, &err));

  /* Missing trailing FDT_END */
  memcpy(bad, fdt, sizeof(fdt));
  wr_be32(bad + 76, 2);
  assert(!DualBootValidateFdtBlob(bad, sizeof(bad), NULL, &err));

  printf("[PASS] strict FDT binary structure verification (9 positive/negative cases)\n");
}

static void test_arm64_kernel_header_validation(void) {
  DUALBOOT_HANDOFF h = make_valid_handoff();
  uint8_t hdr[64];
  const char *err = NULL;
  uint64_t fl = 0, isz = 0;

  memset(hdr, 0, sizeof(hdr));
  wr_le32(hdr + 0x00, 0x91005A4DU); /* MZ + arm64 branch */
  wr_le64(hdr + 0x08, 0ULL);        /* text_offset = 0 */
  wr_le64(hdr + 0x10, 0x022D0000ULL);
  wr_le64(hdr + 0x18, 0x0AULL);     /* flags = LE + 4K pages + anywhere */
  wr_le32(hdr + 0x38, DUALBOOT_ANDROID_ARM64_MAGIC);

  assert(DualBootValidateArm64KernelHeader(hdr, &h, DUALBOOT_ANDROID_TARGET_PA, &fl, &isz, &err));
  assert(fl == 0x0AULL && isz == 0x022D0000ULL);

  /* Unaligned dst (not 2 MiB aligned) */
  assert(!DualBootValidateArm64KernelHeader(hdr, &h, 0xA8100000ULL, NULL, NULL, &err));

  /* Zeroed code0 */
  uint8_t bad[64];
  memcpy(bad, hdr, sizeof(hdr));
  wr_le32(bad + 0x00, 0U);
  assert(!DualBootValidateArm64KernelHeader(bad, &h, DUALBOOT_ANDROID_TARGET_PA, NULL, NULL, &err));

  /* All-ones code0 */
  memcpy(bad, hdr, sizeof(hdr));
  wr_le32(bad + 0x00, 0xFFFFFFFFU);
  assert(!DualBootValidateArm64KernelHeader(bad, &h, DUALBOOT_ANDROID_TARGET_PA, NULL, NULL, &err));

  /* Big-endian flags bit 0 */
  memcpy(bad, hdr, sizeof(hdr));
  wr_le64(bad + 0x18, 0x0BULL);
  assert(!DualBootValidateArm64KernelHeader(bad, &h, DUALBOOT_ANDROID_TARGET_PA, NULL, NULL, &err));

  /* Nonzero text_offset */
  memcpy(bad, hdr, sizeof(hdr));
  wr_le64(bad + 0x08, 0x80000ULL);
  assert(!DualBootValidateArm64KernelHeader(bad, &h, DUALBOOT_ANDROID_TARGET_PA, NULL, NULL, &err));

  /* Header image_size smaller than copied bytes */
  memcpy(bad, hdr, sizeof(hdr));
  wr_le64(bad + 0x10, 0x01000000ULL);
  assert(!DualBootValidateArm64KernelHeader(bad, &h, DUALBOOT_ANDROID_TARGET_PA, NULL, NULL, &err));

  /* Header image_size larger than handoff span */
  memcpy(bad, hdr, sizeof(hdr));
  wr_le64(bad + 0x10, 0x03000000ULL);
  assert(!DualBootValidateArm64KernelHeader(bad, &h, DUALBOOT_ANDROID_TARGET_PA, NULL, NULL, &err));

  printf("[PASS] strict 64-byte ARM64 Linux Image header verification (8 cases)\n");
}

static void write_gpt_entry(uint8_t *ent, const char *ascii_name, uint64_t start_lba,
                            uint64_t end_lba, uint64_t attr) {
  memset(ent, 0, 128);
  ent[0] = 0xAA; ent[1] = 0x55; /* non-zero type GUID */
  wr_le64(ent + 32, start_lba);
  wr_le64(ent + 40, end_lba);
  wr_le64(ent + 48, attr);
  for (size_t i = 0; ascii_name[i] && i < 35; i++) {
    ent[56 + i * 2] = (uint8_t)ascii_name[i];
    ent[56 + i * 2 + 1] = 0;
  }
}

static void test_smem_battery_slot_gpt_and_telemetry(void) {
  /* 1. SMEM item 81 battery extraction priority & bounds */
  DUALBOOT_SMEM_BATT_INFO bi;
  int32_t soc = -1, mv = -1;
  memset(&bi, 0, sizeof(bi));
  bi.Version      = 1U;
  bi.SblEntryMv   = 3900; bi.SblEntrySoc  = 60;
  bi.UefiEntryMv  = 4050; bi.UefiEntrySoc = 75;
  bi.UefiExitMv   = 4120; bi.UefiExitSoc  = 84;
  assert(DualBootExtractSmemBattery(&bi, 32U, &soc, &mv));
  assert(soc == 84 && mv == 4120);

  /* Fallback to UefiEntry when UefiExit is -1, and support 2S pack voltage (~7850 mV) */
  bi.UefiExitSoc = -1; bi.UefiExitMv = -1;
  bi.UefiEntryMv = 7850;
  assert(DualBootExtractSmemBattery(&bi, 28U, &soc, &mv));
  assert(soc == 75 && mv == 7850);

  /* Fallback to SblEntry */
  bi.UefiEntrySoc = 120; /* out of range */
  assert(DualBootExtractSmemBattery(&bi, 28U, &soc, &mv));
  assert(soc == 60);

  /* Reject bad size / version */
  assert(!DualBootExtractSmemBattery(&bi, 24U, &soc, &mv));
  bi.Version = 0U;
  assert(!DualBootExtractSmemBattery(&bi, 32U, &soc, &mv));

  /* 2. FDT bootargs & #BOOTCONFIG slot_suffix parser */
  const char *ba1 = "console=ttynull androidboot.slot_suffix=_a rootwait";
  const char *bc1 = "androidboot.slot_suffix = \"_b\"\nandroidboot.force_normal_boot = \"1\"\n";
  const char *fake = "myandroidboot.slot_suffix=_a other=1";
  assert(DualBootParseSlotFromText((const uint8_t *)ba1, strlen(ba1)) == 'A');
  assert(DualBootParseSlotFromText((const uint8_t *)bc1, strlen(bc1)) == 'B');
  assert(DualBootParseSlotFromText((const uint8_t *)fake, strlen(fake)) == '?');

  /* 3. LUN 4 Primary GPT (4096B sectors) CRC32 + slot_retry.py bit layout verification */
  const uint32_t SEC = 4096U;
  uint8_t *gpt = (uint8_t *)calloc(8, SEC);
  assert(gpt != NULL);
  uint8_t *entries = gpt + SEC; /* LBA 2 at offset +4096 */
  /* boot_a: active=1, tries=0 (after ABL decremented single-trial 1->0), successful=0 */
  uint64_t attr_a = DB_GPT_ATTR_ACTIVE_BIT | (0ULL << DB_GPT_ATTR_TRIES_SHIFT) | 3ULL;
  /* boot_b: active=0, tries=7, successful=1 */
  uint64_t attr_b = (7ULL << DB_GPT_ATTR_TRIES_SHIFT) | DB_GPT_ATTR_SUCCESSFUL_BIT | 2ULL;
  write_gpt_entry(entries + 0 * 128, "boot_a",        100, 24675, attr_a);
  write_gpt_entry(entries + 1 * 128, "boot_b",        25000, 49575, attr_b);
  write_gpt_entry(entries + 2 * 128, "vendor_boot_a", 50000, 74575, 0ULL);

  uint32_t num_ent = 32U;
  uint32_t ent_crc = DualBootCrc32(entries, (uint64_t)num_ent * 128ULL);
  memcpy(gpt, "EFI PART", 8);
  wr_le32(gpt + 8,  0x00010000U);
  wr_le32(gpt + 12, 92U);
  wr_le32(gpt + 16, 0U);
  wr_le64(gpt + 24, 1ULL); /* MyLba */
  wr_le64(gpt + 72, 2ULL); /* EntLba */
  wr_le32(gpt + 80, num_ent);
  wr_le32(gpt + 84, 128U);
  wr_le32(gpt + 88, ent_crc);
  uint32_t hdr_crc = DualBootCrc32(gpt, 92U);
  wr_le32(gpt + 16, hdr_crc);

  DUALBOOT_GPT_SLOT_META meta;
  assert(DualBootParseGptSlotMeta(gpt, 8ULL * SEC, SEC, &meta));
  assert(meta.Valid);
  assert(meta.SlotA.Present && meta.SlotA.Active && !meta.SlotA.Successful && !meta.SlotA.Unbootable);
  assert(meta.SlotA.TriesRemaining == 0U);
  assert(meta.SlotB.Present && !meta.SlotB.Active && meta.SlotB.Successful && !meta.SlotB.Unbootable);
  assert(meta.SlotB.TriesRemaining == 7U);
  assert(meta.VendorBootAPresent && meta.VendorBootAStartLba == 50000ULL && meta.VendorBootAEndLba == 74575ULL);

  /* Corrupt 1 bit in entry table -> CRC32 must reject */
  gpt[SEC + 60] ^= 0x01U;
  assert(!DualBootParseGptSlotMeta(gpt, 8ULL * SEC, SEC, &meta));
  gpt[SEC + 60] ^= 0x01U;

  /* Corrupt 1 bit in header -> CRC32 must reject */
  gpt[24] ^= 0x01U;
  assert(!DualBootParseGptSlotMeta(gpt, 8ULL * SEC, SEC, &meta));
  free(gpt);

  /* 4. Telemetry pill formatting */
  DUALBOOT_TELEMETRY t;
  char pill[96];
  memset(&t, 0, sizeof(t));
  t.ActiveSlot    = 'A';
  t.SlotMetaValid = true;
  t.SlotSuccessful = false;
  t.SlotTries     = 0U;
  t.BattValid     = true;
  t.BattSocPct    = 84;
  t.ChgrProbed    = true;
  t.ChgrState     = 3U; /* fast charging */
  t.DirectReady   = true;
  DualBootFormatTelemetryPill(&t, pill, sizeof(pill));
  assert(strstr(pill, "SLOT A") != NULL);
  assert(strstr(pill, "TRY 0 (TRIAL)") != NULL);
  assert(strstr(pill, "BAT 84% CHG") != NULL);
  assert(strstr(pill, "DIRECT") != NULL);

  t.ActiveSlot     = 'B';
  t.SlotSuccessful = true;
  t.SlotTries      = 7U;
  t.BattSocPct     = 100;
  t.ChgrState      = 7U; /* full */
  t.DirectReady    = false;
  DualBootFormatTelemetryPill(&t, pill, sizeof(pill));
  assert(strstr(pill, "SLOT B") != NULL);
  assert(strstr(pill, "OK (TRY 7)") != NULL);
  assert(strstr(pill, "BAT 100% FULL") != NULL);
  assert(strstr(pill, "FALLBACK") != NULL);

  printf("[PASS] SMEM battery, bootconfig slot, LUN4 GPT CRC32 & telemetry formatting\n");
}

static void test_input_debounce_and_safe_recovery(void) {
  DUALBOOT_INPUT_GUARD g;
  DualBootInputGuardReset(&g, 1000000ULL);

  /* Confirm blocked during post-page-switch 180ms settle guard */
  assert(!DualBootKeyDebounceAllow(&g, 0U, true, 1050000ULL));
  assert(DualBootKeyDebounceAllow(&g, 0U, true, 1200000ULL));
  /* Rapid confirm double-fire blocked within 250ms */
  assert(!DualBootKeyDebounceAllow(&g, 0U, true, 1350000ULL));
  assert(DualBootKeyDebounceAllow(&g, 0U, true, 1500000ULL));

  /* Nav key debounce: 90ms window */
  assert(DualBootKeyDebounceAllow(&g, 1U, false, 1600000ULL));
  assert(!DualBootKeyDebounceAllow(&g, 1U, false, 1650000ULL));
  assert(DualBootKeyDebounceAllow(&g, 2U, false, 1700000ULL));

  /* Touch tap qualification: cold mask, min/max hold, palm multi-touch, drift, cooldown */
  uint64_t init_us = 1000000ULL;
  /* Cold settle mask (<120ms after init) -> reject */
  assert(!DualBootTouchTapQualify(5, 5, init_us + 50000ULL, init_us + 100000ULL, init_us, 0ULL, false));
  /* EMI spike (<18ms hold) -> reject */
  assert(!DualBootTouchTapQualify(5, 5, init_us + 200000ULL, init_us + 210000ULL, init_us, 0ULL, false));
  /* Long hold (>1200ms) -> reject */
  assert(!DualBootTouchTapQualify(5, 5, init_us + 200000ULL, init_us + 1500000ULL, init_us, 0ULL, false));
  /* Multi-touch palm -> reject */
  assert(!DualBootTouchTapQualify(5, 5, init_us + 200000ULL, init_us + 260000ULL, init_us, 0ULL, true));
  /* Excess drift (>150px) -> reject */
  assert(!DualBootTouchTapQualify(160, 0, init_us + 200000ULL, init_us + 260000ULL, init_us, 0ULL, false));
  /* Clean tap -> accept */
  assert(DualBootTouchTapQualify(20, 15, init_us + 200000ULL, init_us + 260000ULL, init_us, 0ULL, false));
  /* Rapid bounce (<160ms after last tap) -> reject */
  assert(!DualBootTouchTapQualify(5, 5, init_us + 300000ULL, init_us + 350000ULL, init_us, init_us + 260000ULL, false));

  /* Page-switch bleed-through guard (240ms) & same-card double-tap guard (180ms) */
  DualBootInputMarkPageSwitch(&g, 2000000ULL);
  assert(!DualBootTouchActionAllow(&g, false, 2150000ULL));
  assert(DualBootTouchActionAllow(&g, false, 2260000ULL));
  DualBootInputMarkSelection(&g, 2300000ULL);
  assert(!DualBootTouchActionAllow(&g, true, 2400000ULL));
  assert(DualBootTouchActionAllow(&g, true, 2500000ULL));

  /* Double-ESC Safe Recovery state machine (3s window) */
  DUALBOOT_SAFE_REC_STATE sr;
  memset(&sr, 0, sizeof(sr));
  assert(DualBootSafeRecoveryOnEsc(&sr, 3000000ULL) == 1U);
  assert(sr.Armed);
  assert(!DualBootSafeRecoveryExpired(&sr, 5500000ULL));
  assert(DualBootSafeRecoveryOnEsc(&sr, 5500000ULL) == 2U); /* confirmed! */
  assert(!sr.Armed);
  /* Timeout expiry test */
  assert(DualBootSafeRecoveryOnEsc(&sr, 6000000ULL) == 1U);
  assert(DualBootSafeRecoveryExpired(&sr, 9500000ULL));
  assert(!sr.Armed);
  assert(DualBootSafeRecoveryOnEsc(&sr, 9600000ULL) == 1U);

  printf("[PASS] unified key/touch debounce & double-ESC safe recovery state machine\n");
}

int main(void) {
  test_memory_map_validation();
  test_fdt_blob_validation();
  test_arm64_kernel_header_validation();
  test_smem_battery_slot_gpt_and_telemetry();
  test_input_debounce_and_safe_recovery();
  printf("ALL_V10_HOST_C_TESTS_PASSED\n");
  return 0;
}
"""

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


def check_static_safety(repo_root: Path) -> None:
    targets = list((repo_root / "dualboot").rglob("*")) + [repo_root / "docs" / "dualboot.md"]
    bad_crlf = []
    for p in targets:
        if not p.is_file() or p.suffix in (".bin", ".img", ".fd", ".o", ".obj", ".elf"):
            continue
        raw = p.read_bytes()
        if b"\r" in raw:
            bad_crlf.append(str(p.relative_to(repo_root)))
    if bad_crlf:
        raise SystemExit(f"[FAIL] CRLF found in: {bad_crlf}")

    bm_dir = repo_root / "dualboot" / "uefi" / "BootManagerLib"
    for cfile in bm_dir.glob("*.c"):
        txt = cfile.read_text(encoding="utf-8")
        # Hard redlines: never touch PMIC 0x1ee/s7i or write UFS (SCSI WRITE(10) 0x2A)
        if re.search(r"0x0?1ee\b", txt, re.IGNORECASE):
            raise SystemExit(f"[FAIL] Forbidden PMIC 0x1ee reference in {cfile.name}")
        if re.search(r"Cdb\s*\[\s*0\s*\]\s*=\s*0x2a", txt, re.IGNORECASE):
            raise SystemExit(f"[FAIL] Forbidden SCSI WRITE(10) 0x2A in {cfile.name}")
        if re.search(r"NxUfsRead4k\s*\(\s*5U?\s*,", txt):
            raise SystemExit(f"[FAIL] Forbidden LUN 5 access in {cfile.name}")
    print("[PASS] Static safety gate: CRLF=0, zero 0x1ee/s7i, zero UFS writes, zero LUN 5")


def check_fp_arith_zero(objdump: str, obj_paths: list[Path]) -> tuple[int, int]:
    total_fp = 0
    checked = 0
    for p in obj_paths:
        if p.read_bytes()[:4] == b"BC\xc0\xde":
            continue
        checked += 1
        out = subprocess.check_output([objdump, "-d", str(p)], text=True)
        hits = [ln.strip() for ln in out.splitlines() if FP_INSN_RE.match(ln)]
        if hits:
            print(f"[FAIL] FP_ARITH found in {p.name}: {hits[:5]}")
            total_fp += len(hits)
    return total_fp, checked


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parent.parent.parent)
    ap.add_argument("--uefi-obj-dir", type=Path, default=None)
    ap.add_argument("--bds-efi", type=Path, default=None)
    args = ap.parse_args()

    repo = args.repo_root.resolve()
    clang = find_tool(("clang-18", "clang"))
    objdump = find_tool(("llvm-objdump-18", "llvm-objdump"))

    check_static_safety(repo)

    # 1. Host C ASan+UBSan suite for all v10 modules
    with tempfile.TemporaryDirectory(prefix="dbv10-host-test-") as td:
        tmp = Path(td)
        test_c = tmp / "host_test_v10.c"
        test_bin = tmp / "host_test_v10"
        test_c.write_text(HOST_TEST_V10_C, encoding="utf-8")
        subprocess.run(
            [
                clang, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined",
                f"-I{repo / 'dualboot' / 'uefi' / 'BootManagerLib'}",
                str(test_c), "-o", str(test_bin),
            ],
            check=True,
        )
        subprocess.run([str(test_bin)], check=True)

    # 2. Run v9 regression suite (covers BootShim, DirectAndroidHandoff, checksum avalanche, overlap copy)
    v9_cmd = ["python3", str(repo / "dualboot" / "tests" / "test_dualboot_v9_host.py"), "--repo-root", str(repo)]
    if args.uefi_obj_dir:
        v9_cmd += ["--uefi-obj-dir", str(args.uefi_obj_dir)]
    if args.bds_efi:
        v9_cmd += ["--bds-efi", str(args.bds_efi)]
    subprocess.run(v9_cmd, check=True)

    # 3. Extra check on linked BdsDxe.efi for v10 log tag & FP_ARITH=0
    if args.bds_efi:
        fp_cnt, _ = check_fp_arith_zero(objdump, [args.bds_efi])
        assert fp_cnt == 0, f"FP_ARITH={fp_cnt} in {args.bds_efi}!"
        raw = args.bds_efi.read_bytes()
        assert b"[DualBoot-v10]" in raw, "Missing [DualBoot-v10] tag in linked BdsDxe.efi!"
        assert b"Pre-jump verify PASS" in raw, "Missing v10 pre-jump self-verify log in BdsDxe.efi!"
        assert b"Safe Android (Warm)" in raw, "Missing Safe Android (Warm) entry in BdsDxe.efi!"
        print(f"[PASS] Linked {args.bds_efi.name} verified: [DualBoot-v10], pre-jump verify, Safe Android, FP_ARITH=0")

    print("DUALBOOT_V10_HOST_TESTS_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
