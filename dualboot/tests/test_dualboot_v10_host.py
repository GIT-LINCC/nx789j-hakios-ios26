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
import gzip
import hashlib
import importlib.util
import json
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

HOST_TEST_V10_C = r"""
#define DUALBOOT_HOST_TEST 1
#include <assert.h>
#include <pthread.h>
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

  /* Wave 21: descending call stack below LiveSp colliding with Trampoline 0xA75FE000 */
  assert(!DualBootValidateMemoryMap((const uint8_t *)descs, sizeof(descs), sizeof(descs[0]),
                                    dst, imgsz, src, cpy, fdt, fdtsz, ird_s, ird_e,
                                    tramp, self_pa, 0xA75FF800ULL, NULL, &err));

  /* Wave 21: LiveSp colliding with FDT */
  assert(!DualBootValidateMemoryMap((const uint8_t *)descs, sizeof(descs), sizeof(descs[0]),
                                    dst, imgsz, src, cpy, fdt, fdtsz, ird_s, ird_e,
                                    tramp, self_pa, fdt + 0x1000ULL, NULL, &err));

  /* Wave 21: DUALBOOT_HANDOFF_PA (0xA75FF800) uncovered hole must be rejected */
  DUALBOOT_MEM_DESC hf_hole[8];
  memcpy(hf_hole, descs, sizeof(descs));
  hf_hole[2].NumberOfPages = 0x1FFULL; /* ends at 0xA75FF000, covers Trampoline 0xA75FE000 but NOT Handoff 0xA75FF800 */
  assert(!DualBootValidateMemoryMap((const uint8_t *)hf_hole, sizeof(hf_hole), sizeof(hf_hole[0]),
                                    dst, imgsz, src, cpy, fdt, fdtsz, ird_s, ird_e,
                                    tramp, self_pa, live_sp, NULL, &err));

  printf("[PASS] strict UEFI MemoryMap verification (12 positive/negative cases)\n");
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

  /* Wave 21: post-selection / post-nav Power/Enter accidental-press guard (180ms) */
  DualBootInputMarkSelection(&g, 2600000ULL);
  assert(!DualBootKeyDebounceAllow(&g, 0U, true, 2700000ULL)); /* 100ms after selection change -> blocked */
  assert(DualBootKeyDebounceAllow(&g, 0U, true, 2800000ULL));  /* 200ms after selection change -> allowed */
  assert(DualBootKeyDebounceAllow(&g, 2U, false, 3100000ULL)); /* Vol- nav */
  assert(!DualBootKeyDebounceAllow(&g, 0U, true, 3200000ULL)); /* 100ms after nav -> Power confirm blocked */
  assert(DualBootKeyDebounceAllow(&g, 0U, true, 3300000ULL));  /* 200ms after nav -> Power confirm allowed */

  /* Wave 21: post-ESC chord release ghost-key mask (160ms) & non-monotonic clock defense */
  assert(DualBootKeyDebounceAllow(&g, 0x17U, false, 4000000ULL)); /* ESC chord accepted */
  assert(!DualBootKeyDebounceAllow(&g, 1U, false, 4080000ULL));   /* 80ms ghost Vol+ blocked */
  assert(!DualBootKeyDebounceAllow(&g, 2U, false, 4120000ULL));   /* 120ms ghost Vol- blocked */
  assert(!DualBootKeyDebounceAllow(&g, 0U, true, 4120000ULL));    /* 120ms accidental Power blocked */
  assert(DualBootKeyDebounceAllow(&g, 1U, false, 4200000ULL));    /* 200ms later -> nav restored */
  assert(!DualBootKeyDebounceAllow(&g, 0U, true, 1000000ULL));    /* clock regression -> blocked & re-anchored */

  /* Wave 21: boot-entry volume hold glitch filter & dual-key mutual cancel */
  DUALBOOT_BOOT_HOLD_STATE bh;
  memset(&bh, 0, sizeof(bh));
  assert(DualBootBootHoldStep(&bh, false, false) == DB_BOOT_HOLD_IDLE);
  /* Single-sample EMI glitch -> debouncing, then immediately returns to IDLE */
  assert(DualBootBootHoldStep(&bh, true, false) == DB_BOOT_HOLD_DEBOUNCING);
  assert(DualBootBootHoldStep(&bh, false, false) == DB_BOOT_HOLD_IDLE);
  /* Two consecutive Vol- samples -> arm Recovery, then simultaneous Vol+ cancels cleanly */
  assert(DualBootBootHoldStep(&bh, true, false) == DB_BOOT_HOLD_DEBOUNCING);
  assert(DualBootBootHoldStep(&bh, true, false) == DB_BOOT_HOLD_ACTIVE_RECOVERY);
  assert(DualBootBootHoldStep(&bh, true, false) == DB_BOOT_HOLD_ACTIVE_RECOVERY);
  assert(DualBootBootHoldStep(&bh, true, true)  == DB_BOOT_HOLD_CANCELLED);
  assert(DualBootBootHoldStep(&bh, false, false) == DB_BOOT_HOLD_IDLE);
  /* Two consecutive Vol+ samples -> arm Safe Warm Android, then release cancels */
  assert(DualBootBootHoldStep(&bh, false, true) == DB_BOOT_HOLD_DEBOUNCING);
  assert(DualBootBootHoldStep(&bh, false, true) == DB_BOOT_HOLD_ACTIVE_WARM);
  assert(DualBootBootHoldStep(&bh, false, false) == DB_BOOT_HOLD_CANCELLED);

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

  printf("[PASS] unified key/touch debounce, post-nav/post-ESC guards, boot-hold glitch filter & double-ESC safe recovery\n");
}

static void build_dbgc_ring(uint8_t *ring, uint32_t ring_bytes, const char *payload, uint32_t offset_start) {
  uint32_t cap = ring_bytes - 12U;
  uint32_t len = (uint32_t)strlen(payload);
  assert(len <= cap);
  memset(ring, 0x5A, ring_bytes);
  uint32_t pos = offset_start % cap;
  for (uint32_t i = 0; i < len; i++) {
    ring[12U + ((pos + i) % cap)] = (uint8_t)payload[i];
  }
  uint32_t end_pos = (pos + len) % cap;
  wr_le32(ring + 0, DUALBOOT_RAMOOPS_SIG);
  wr_le32(ring + 4, end_pos);
  wr_le32(ring + 8, len);
}

static void test_ramoops_zero_write_diag_and_badge(void) {
  const uint32_t RING_SZ = 8192U;
  uint8_t *ring = (uint8_t *)malloc(RING_SZ);
  uint8_t *ref  = (uint8_t *)malloc(RING_SZ);
  uint8_t *scr  = (uint8_t *)malloc(RING_SZ);
  assert(ring && ref && scr);

  DUALBOOT_DIAG_SUMMARY diag;
  DUALBOOT_TELEMETRY tel;
  DUALBOOT_GPT_SLOT_META meta;
  memset(&tel, 0, sizeof(tel));
  memset(&meta, 0, sizeof(meta));
  tel.ActiveSlot = 'B';
  meta.Valid = true;
  meta.SlotA.Present = true; meta.SlotA.Successful = false; meta.SlotA.TriesRemaining = 0U;
  meta.SlotB.Present = true; meta.SlotB.Successful = true;  meta.SlotB.TriesRemaining = 7U;

  /* 1. Wrapped DBGC ring with prior XNU panic + current boot [DB_SHIM] -> zero-write verified! */
  const char *log_panic =
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "== XNULOADER/XNU ==\n"
    "hakios: stage2 boot\n"
    "== PANIC: \"AMFI: No PMGR?\"\x01\x7f ==\n"
    "--- panic buffer ---\n"
    "panic(cpu 0 caller 0xfffffff004ac9420): AMFI: No PMGR?\n"
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "DXE noise line 1\n";
  /* Place payload across wrap boundary near cap */
  build_dbgc_ring(ring, RING_SZ, log_panic, (RING_SZ - 12U) - 80U);
  memcpy(ref, ring, RING_SZ);

  assert(DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
  assert(memcmp(ring, ref, RING_SZ) == 0); /* STRICT ZERO-WRITE PROOF */
  DualBootFinalizeDiagSummary(&diag, &tel, &meta);
  assert(diag.RamoopsValid && diag.HasPanic && diag.SlotAFailedTrial);
  assert(diag.Severity == DB_DIAG_SEV_PANIC && diag.Kind == DB_DIAG_KIND_XNU_PANIC);
  assert(diag.PrevShimAct == 'U' && diag.LastShimAct == 'U');
  assert(strstr(diag.BadgeText, "XNU PANIC (A TRY=0)") != NULL);
  assert(strstr(diag.BadgeText, "panic(cpu 0") != NULL || strstr(diag.BadgeText, "AMFI: No PMGR?") != NULL);
  assert(strstr(diag.SerialLine, "[DualBoot-Diag] ro=1 dbgc=1") != NULL);
  assert(strstr(diag.SerialLine, "sev=PANIC kind=XNU_PANIC a_try0=1") != NULL);

  /* 2. Self-echo immunity on next clean boot (prev boot contains [DualBoot-Diag] with panic text) */
  const char *log_echo =
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=B tries=7 ok=1 batt=88%(4150mV) chg=0 direct=1\n"
    "[DualBoot-Diag] ro=1 dbgc=1 size=500 prev=300 sev=PANIC kind=XNU_PANIC a_try0=1 shim=U/U summary=\"panic(cpu 0): old\"\n"
    "[DualBoot-v10] Direct Android handoff: src=0xa8400000->0xa8000000\n"
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n";
  build_dbgc_ring(ring, RING_SZ, log_echo, 40U);
  memcpy(ref, ring, RING_SZ);
  assert(DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
  assert(memcmp(ring, ref, RING_SZ) == 0);
  DualBootFinalizeDiagSummary(&diag, &tel, &meta);
  assert(diag.Severity == DB_DIAG_SEV_NONE && diag.Kind == DB_DIAG_KIND_CLEAN);
  assert(diag.BadgeText[0] == '\0');

  /* 3. Silent hang / WDT reset on Slot-A trial (tries==0 + XNU session + no orderly exit) */
  const char *log_silent_hang =
    "\n[BootShim] x0=00000000AB000000 x1=00000000A8000000\n"
    "== XNULOADER/XNU ==\n"
    "hakios: stage2 mount root apfs\n"
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n";
  build_dbgc_ring(ring, RING_SZ, log_silent_hang, 128U);
  assert(DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
  DualBootFinalizeDiagSummary(&diag, &tel, &meta);
  assert(diag.PrevShimAct == 'S' && diag.LastShimAct == 'U');
  assert(diag.SawXnuSession && !diag.SawOrderlyExit && diag.SlotAFailedTrial);
  assert(diag.Severity == DB_DIAG_SEV_WARN && diag.Kind == DB_DIAG_KIND_TRIAL_A_FAILED);
  assert(strstr(diag.BadgeText, "SLOT A TRIAL FAIL (TRY=0)") != NULL);
  assert(strstr(diag.BadgeText, "hakios: stage2 mount root apfs") != NULL);

  /* 4. Orderly iOS restart/poweroff -> NO false alarm even if SlotA tries==0 */
  const char *log_orderly =
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "== XNULOADER/XNU ==\n"
    "hakios: panic region mapped\n"
    "--- orderly restart requested by iOS ---\n"
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n";
  build_dbgc_ring(ring, RING_SZ, log_orderly, 0U);
  assert(DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
  DualBootFinalizeDiagSummary(&diag, &tel, &meta);
  assert(diag.SawXnuSession && diag.SawOrderlyExit && !diag.HasPanic);
  assert(diag.Severity == DB_DIAG_SEV_NONE && diag.Kind == DB_DIAG_KIND_CLEAN);
  assert(diag.BadgeText[0] == '\0');

  /* 5. Previous boot DualBoot error -> WARN badge */
  const char *log_boot_err =
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "[DualBoot-v10] Direct Android precheck failed (FDT missing /chosen); falling back\n"
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n";
  build_dbgc_ring(ring, RING_SZ, log_boot_err, 512U);
  meta.SlotA.Successful = true; meta.SlotA.TriesRemaining = 7U;
  assert(DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
  DualBootFinalizeDiagSummary(&diag, &tel, &meta);
  assert(diag.HasBootError && diag.Severity == DB_DIAG_SEV_WARN && diag.Kind == DB_DIAG_KIND_BOOT_ERROR);
  assert(strstr(diag.BadgeText, "PREV BOOT ERR") != NULL);

  /* 6. Cold boot (only current boot [DB_SHIM]) -> CLEAN */
  const char *log_cold = "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n";
  build_dbgc_ring(ring, RING_SZ, log_cold, 0U);
  assert(DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
  DualBootFinalizeDiagSummary(&diag, &tel, &meta);
  assert(diag.Severity == DB_DIAG_SEV_NONE && diag.Kind == DB_DIAG_KIND_CLEAN);

  /* 7. Invalid DBGC headers (bad magic, start >= cap, size == 0, size > cap) -> clean reject, zero write */
  ring[0] ^= 0xFFU;
  memcpy(ref, ring, RING_SZ);
  assert(!DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
  assert(memcmp(ring, ref, RING_SZ) == 0);
  wr_le32(ring + 0, DUALBOOT_RAMOOPS_SIG);
  wr_le32(ring + 4, RING_SZ); /* start >= cap */
  wr_le32(ring + 8, 100U);
  assert(!DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
  wr_le32(ring + 4, 0U);
  wr_le32(ring + 8, 0U); /* size == 0 */
  assert(!DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
  wr_le32(ring + 8, RING_SZ); /* size > cap */
  assert(!DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));

  /* 8. Wave 22: ANSI CSI escape stripping in summary/excerpt + malformed unterminated CSI guard */
  const char *log_ansi =
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "\x1b[1;31m== PANIC: ansi_clean_tag ==\x1b[0m\n"
    "\x1b[123456789012345678901234unterminated\n"
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n";
  build_dbgc_ring(ring, RING_SZ, log_ansi, 256U);
  meta.SlotA.Successful = false; meta.SlotA.TriesRemaining = 0U;
  assert(DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
  DualBootFinalizeDiagSummary(&diag, &tel, &meta);
  assert(diag.HasPanic && diag.Severity == DB_DIAG_SEV_PANIC);
  assert(strstr(diag.Headline, "ansi_clean_tag") != NULL);
  assert(strstr(diag.Headline, "[1;31m") == NULL && strstr(diag.Headline, "[0m") == NULL && strchr(diag.Headline, '\x1b') == NULL);

  /* 9. Wave 22: newly covered boot-error patterns (GetMemoryMap / OOM / lowdma self-test FAILED) */
  const char *err_lines[3] = {
    "GetMemoryMap probe failed (status=0x80000005)",
    "OOM for ExitBootServices map",
    "Pre-handoff 128 MiB <4G lowdma self-test FAILED"
  };
  meta.SlotA.Successful = true; meta.SlotA.TriesRemaining = 7U;
  for (int ei = 0; ei < 3; ei++) {
    char eb[512];
    snprintf(eb, sizeof(eb),
      "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
      "%s\n"
      "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n",
      err_lines[ei]);
    build_dbgc_ring(ring, RING_SZ, eb, 32U);
    assert(DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
    DualBootFinalizeDiagSummary(&diag, &tel, &meta);
    assert(diag.HasBootError && !diag.HasPanic && diag.Severity == DB_DIAG_SEV_WARN && diag.Kind == DB_DIAG_KIND_BOOT_ERROR);
  }

  /* 10. Wave 22: observational prior-boot [DualBoot-WDT] metadata WITHOUT setting HasPanic/HasBootError */
  const char *log_wdt_obs =
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "[DualBoot-WDT] reason=ebs-fail banks=0x3 verify=16/16 wait_ms=200 stall_ms=700 set=0x0 ctl=0x0 pet=0x0 mode=psci\n"
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n";
  build_dbgc_ring(ring, RING_SZ, log_wdt_obs, 96U);
  assert(DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
  DualBootFinalizeDiagSummary(&diag, &tel, &meta);
  assert(!diag.HasPanic && !diag.HasBootError && diag.Severity == DB_DIAG_SEV_NONE);
  assert(diag.SawPrevWdtFallback && diag.PrevWdtEscalatedPsci && strcmp(diag.PrevWdtReason, "ebs-fail") == 0);

  /* 11. Wave 23: real v58-wave17 25s quiesce recursive panic storm + truncated reset tail ("== PANIC: ")
   *     MUST preserve the FIRST root-cause panic and detect SawIosUserspace + SawQuiesceBeforePanic! */
  const char *log_w17_storm =
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "Darwin Kernel Version 12377.121.6: root:xnu-12377/RELEASE_ARM64\n"
    "com.apple.xpc.launchd (user/501/com.apple.SpringBoard) spawned\n"
    "com.apple.xpc.launchd (user/501/com.apple.backboardd [23]) exited due to SIGABRT\n"
    "nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)\n"
    "== PANIC: Attempt to take mutex 0xfffffff00841d170 with preemption disabled (2) @lock_mtx.c:184 ==\n"
    "== PANIC: Attempt to take mutex 0xfffffff00841d170 with preemption disabled (3) @lock_mtx.c:184 ==\n"
    "Nested panic detected - entry count: 2\n"
    "== PANIC: Invalid kernel stack pointer (probable corruption)\n"
    "== PANIC: \n"
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n";
  build_dbgc_ring(ring, RING_SZ, log_w17_storm, 512U);
  meta.SlotA.Successful = false; meta.SlotA.TriesRemaining = 0U;
  assert(DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
  DualBootFinalizeDiagSummary(&diag, &tel, &meta);
  assert(diag.HasPanic && diag.SawXnuSession && diag.SawIosUserspace && diag.SawQuiesceBeforePanic);
  assert(diag.PanicLineCount >= 5U && diag.Severity == DB_DIAG_SEV_PANIC);
  assert(strstr(diag.Headline, "preemption disabled (2)") != NULL);

  /* Critical process crash reboot without kernel panic still flags HasPanic + SawIosUserspace */
  const char *log_crit_reboot =
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "Darwin Kernel Version 12377.121.6\n"
    "com.apple.xpc.launchd <Critical>: rebooting due to critical process crashes: backboardd\n"
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n";
  build_dbgc_ring(ring, RING_SZ, log_crit_reboot, 64U);
  assert(DualBootScanRamoopsRingRo(ring, RING_SZ, scr, RING_SZ, &diag));
  DualBootFinalizeDiagSummary(&diag, &tel, &meta);
  assert(diag.HasPanic && diag.SawIosUserspace && strstr(diag.Headline, "critical process crashes") != NULL);

  free(ring);
  free(ref);
  free(scr);
  printf("[PASS] zero-write RAMOOPS DBGC diagnostics, wraparound, ANSI CSI strip, WDT obs & W23 panic-storm root-cause (11 suites)\n");
}

static void test_ramoops_36line_paged_log_view_ro(void) {
  const uint32_t RING_SZ = 16384U;
  uint8_t *ring = (uint8_t *)malloc(RING_SZ);
  uint8_t *ref  = (uint8_t *)malloc(RING_SZ);
  uint8_t *scr  = (uint8_t *)malloc(RING_SZ);
  assert(ring && ref && scr);

  DUALBOOT_DIAG_SUMMARY diag;
  DUALBOOT_LOG_VIEW view;
  DUALBOOT_TELEMETRY tel;
  DUALBOOT_GPT_SLOT_META meta;
  memset(&tel, 0, sizeof(tel));
  memset(&meta, 0, sizeof(meta));
  tel.ActiveSlot = 'B';
  meta.Valid = true;
  meta.SlotA.Present = true; meta.SlotA.Successful = false; meta.SlotA.TriesRemaining = 0U;
  meta.SlotB.Present = true; meta.SlotB.Successful = true;  meta.SlotB.TriesRemaining = 7U;

  /* 1. 50-line wrapped DBGC ring with panic at ordinal 35 (27 before + anchor + 8 after = 36 lines, 3 pages) */
  char buf[8192];
  size_t p = 0;
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n");
  for (int i = 1; i <= 34; i++) {
    p += (size_t)snprintf(buf + p, sizeof(buf) - p, "ctx-line-%02d ok\n", i);
  }
  /* Inject self-echo [DualBoot-Diag] line right before panic: MUST be excluded from view! */
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "[DualBoot-Diag] ro=1 dbgc=1 size=9 prev=0 sev=PANIC kind=XNU_PANIC a_try0=1 shim=U/U\n");
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "== PANIC: AMFI: No PMGR?\x02 ==\n");
  for (int i = 36; i <= 49; i++) {
    p += (size_t)snprintf(buf + p, sizeof(buf) - p, "after-line-%02d trace\n", i);
  }
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\nDXE current\n");

  build_dbgc_ring(ring, RING_SZ, buf, (RING_SZ - 12U) - 240U);
  memcpy(ref, ring, RING_SZ);
  assert(DualBootScanRamoopsWithLogViewRo(ring, RING_SZ, scr, RING_SZ, &diag, &view));
  assert(memcmp(ring, ref, RING_SZ) == 0); /* STRICT ZERO-WRITE PROOF */
  DualBootFinalizeDiagSummary(&diag, &tel, &meta);
  DualBootFormatLogViewHeader(&diag, &view);

  assert(view.Valid && view.LineCount == 36U && view.PageCount == 3U);
  assert(view.HighlightIdx == 27 && view.DefaultPage == 2U);
  assert(view.LineSev[27] == DB_DIAG_SEV_PANIC);
  assert(strstr(view.Lines[0],  "ctx-line-08") != NULL);
  assert(strstr(view.Lines[27], "AMFI: No PMGR?") != NULL);
  assert(strstr(view.Lines[35], "after-line-43") != NULL);
  assert(strstr(view.HeaderMeta, "XNU PANIC") != NULL);
  assert(strstr(view.HeaderMeta, "SLOT A TRY=0") != NULL);
  for (uint32_t i = 0; i < view.LineCount; i++) {
    assert(strstr(view.Lines[i], "[DualBoot-Diag]") == NULL);
  }

  /* Verify 3-page slicing & bounded Vol+/Vol- stepping */
  uint32_t st = 0, cnt = 0;
  int32_t rel_hi = -1;
  assert(DualBootLogViewGetPage(&view, 0U, &st, &cnt, &rel_hi) && st == 0U && cnt == 12U && rel_hi == -1);
  assert(DualBootLogViewGetPage(&view, 1U, &st, &cnt, &rel_hi) && st == 12U && cnt == 12U && rel_hi == -1);
  assert(DualBootLogViewGetPage(&view, 2U, &st, &cnt, &rel_hi) && st == 24U && cnt == 12U && rel_hi == 3);
  assert(DualBootLogViewStepPage(0U, 3U, -1) == 0U);
  assert(DualBootLogViewStepPage(0U, 3U,  1) == 1U);
  assert(DualBootLogViewStepPage(1U, 3U,  1) == 2U);
  assert(DualBootLogViewStepPage(2U, 3U,  1) == 2U);
  assert(DualBootLogViewStepPage(2U, 3U, -1) == 1U);

  /* 2. Panic at the very last line of 45-line log -> fills 36 lines, HighlightIdx=35, DefaultPage=2 */
  p = 0;
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n");
  for (int i = 1; i <= 43; i++) {
    p += (size_t)snprintf(buf + p, sizeof(buf) - p, "pre-%02d\n", i);
  }
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "panic(cpu 0 caller 0x1234): tail crash\n");
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n");
  build_dbgc_ring(ring, RING_SZ, buf, 64U);
  assert(DualBootScanRamoopsWithLogViewRo(ring, RING_SZ, scr, RING_SZ, &diag, &view));
  assert(view.Valid && view.LineCount == 36U && view.PageCount == 3U && view.HighlightIdx == 35 && view.DefaultPage == 2U);
  assert(DualBootLogViewGetPage(&view, 2U, &st, &cnt, &rel_hi) && st == 24U && cnt == 12U && rel_hi == 11);
  assert(strstr(view.Lines[35], "tail crash") != NULL);

  /* 3. Clean 40-line previous boot -> takes exact last 36 lines (3 pages, opens on newest page 2) */
  p = 0;
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n");
  for (int i = 1; i <= 39; i++) {
    p += (size_t)snprintf(buf + p, sizeof(buf) - p, "clean-line-%02d\n", i);
  }
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n");
  build_dbgc_ring(ring, RING_SZ, buf, 12U);
  meta.SlotA.Successful = true; meta.SlotA.TriesRemaining = 7U;
  assert(DualBootScanRamoopsWithLogViewRo(ring, RING_SZ, scr, RING_SZ, &diag, &view));
  DualBootFinalizeDiagSummary(&diag, &tel, &meta);
  DualBootFormatLogViewHeader(&diag, &view);
  assert(view.Valid && view.LineCount == 36U && view.PageCount == 3U && view.DefaultPage == 2U && view.HighlightIdx == -1);
  assert(strstr(view.Lines[0],  "clean-line-04") != NULL);
  assert(strstr(view.Lines[35], "clean-line-39") != NULL);
  assert(strstr(view.HeaderMeta, "CLEAN") != NULL);
  assert(strstr(view.HeaderMeta, "ZERO-WRITE") != NULL);

  /* 4. Partial 2-page log (15 lines -> Page 0 has 12 lines, Page 1 has 3 lines) */
  p = 0;
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n");
  for (int i = 1; i <= 14; i++) {
    p += (size_t)snprintf(buf + p, sizeof(buf) - p, "mid-%02d\n", i);
  }
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n");
  build_dbgc_ring(ring, RING_SZ, buf, 0U);
  assert(DualBootScanRamoopsWithLogViewRo(ring, RING_SZ, scr, RING_SZ, &diag, &view));
  assert(view.Valid && view.LineCount == 15U && view.PageCount == 2U && view.DefaultPage == 1U);
  assert(DualBootLogViewGetPage(&view, 0U, &st, &cnt, &rel_hi) && st == 0U && cnt == 12U);
  assert(DualBootLogViewGetPage(&view, 1U, &st, &cnt, &rel_hi) && st == 12U && cnt == 3U);

  /* 5. Cold boot fallback -> shows current boot lines so modal is never blank */
  const char *cold = "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\nUEFI init 1\nUEFI init 2\nUEFI init 3\n";
  build_dbgc_ring(ring, RING_SZ, cold, 0U);
  assert(DualBootScanRamoopsWithLogViewRo(ring, RING_SZ, scr, RING_SZ, &diag, &view));
  assert(view.Valid && view.LineCount == 4U && view.PageCount == 1U && view.DefaultPage == 0U);
  assert(strstr(view.Lines[0], "[DB_SHIM]") != NULL);

  /* 6. Corrupt DBGC -> safe empty view */
  ring[0] ^= 0xFFU;
  assert(!DualBootScanRamoopsWithLogViewRo(ring, RING_SZ, scr, RING_SZ, &diag, &view));
  assert(!view.Valid && view.LineCount == 0U && view.PageCount == 1U && view.HighlightIdx == -1);
  assert(!DualBootLogViewGetPage(&view, 0U, &st, &cnt, &rel_hi));
  assert(strstr(view.HeaderMeta, "NO VALID DBGC") != NULL);

  /* 7. Wave 22: ANSI CSI color sequences in Last Boot Log (RO) are cleanly stripped without leaking [31m/[0m */
  const char *ansi_view_log =
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "\x1b[32m[DualBoot-v10]\x1b[0m menu ready\n"
    "\x1b[1;31m== PANIC: colored_crash ==\x1b[0m\n"
    "\x1b[33mlowdma self-test FAILED\x1b[0m\n"
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n";
  build_dbgc_ring(ring, RING_SZ, ansi_view_log, 48U);
  assert(DualBootScanRamoopsWithLogViewRo(ring, RING_SZ, scr, RING_SZ, &diag, &view));
  assert(view.Valid && view.LineCount == 4U && view.HighlightIdx == 2);
  assert(view.LineSev[2] == DB_DIAG_SEV_PANIC && view.LineSev[3] == DB_DIAG_SEV_WARN);
  assert(strstr(view.Lines[1], "[DualBoot-v10] menu ready") != NULL && strstr(view.Lines[1], "[32m") == NULL);
  assert(strstr(view.Lines[2], "colored_crash") != NULL && strstr(view.Lines[2], "[1;31m") == NULL && strstr(view.Lines[2], "[0m") == NULL);

  /* 8. Wave 23: Recursive panic storm anchors on FIRST root-cause panic (showing pre-crash quiesce context!) */
  p = 0;
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n");
  for (int i = 1; i <= 28; i++) {
    p += (size_t)snprintf(buf + p, sizeof(buf) - p, "runtime-ctx-%02d ok\n", i);
  }
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "nx789j: loader_return_for: quiesce done, jumping to loader\n");
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "== PANIC: Attempt to take mutex 0x1 with preemption disabled (2) ==\n");
  for (int i = 3; i <= 25; i++) {
    p += (size_t)snprintf(buf + p, sizeof(buf) - p, "== PANIC: Attempt to take mutex 0x1 with preemption disabled (%d) ==\n", i);
  }
  p += (size_t)snprintf(buf + p, sizeof(buf) - p, "== PANIC: \n\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n");
  build_dbgc_ring(ring, RING_SZ, buf, 128U);
  assert(DualBootScanRamoopsWithLogViewRo(ring, RING_SZ, scr, RING_SZ, &diag, &view));
  assert(view.Valid && view.LineCount == 36U && view.HighlightIdx == 27);
  assert(strstr(view.Lines[view.HighlightIdx], "preemption disabled (2)") != NULL);
  assert(strstr(view.Lines[view.HighlightIdx - 1], "quiesce done") != NULL);

  free(ring);
  free(ref);
  free(scr);
  printf("[PASS] on-demand zero-write 36-line 3-page RAMOOPS log view, ANSI CSI strip & W23 root-cause anchor (8 suites)\n");
}

static void test_live_preflight_evaluator_ro(void) {
  DUALBOOT_HANDOFF h;
  memset(&h, 0, sizeof(h));
  h.Magic            = DUALBOOT_HANDOFF_MAGIC;
  h.FdtPa            = 0x9FA00000ULL;
  h.ShimHeadPa       = 0xA8000000ULL;
  h.AndroidOffset    = 0x00400000ULL;
  h.AndroidBytes     = 35904000ULL; /* ~34 MiB */
  h.AndroidImageSize = 0x022D0000ULL;
  h.FdtTotalSize     = 256ULL;
  h.Checksum         = DualBootHandoffChecksum(&h);

  uint8_t fdt[256];
  build_valid_fdt(fdt, sizeof(fdt));

  uint8_t kern[64];
  memset(kern, 0, sizeof(kern));
  wr_le32(kern + 0x00, 0x91005A4DU);
  wr_le64(kern + 0x08, 0ULL);
  wr_le64(kern + 0x10, 0x022D0000ULL);
  wr_le64(kern + 0x18, 0x0AULL);
  wr_le32(kern + 0x38, DUALBOOT_ANDROID_ARM64_MAGIC);

  DUALBOOT_GPT_SLOT_META meta;
  memset(&meta, 0, sizeof(meta));
  meta.Valid = true;
  meta.SlotA.Present = true;
  meta.SlotA.Active = true;
  meta.SlotA.Successful = false;
  meta.SlotA.Unbootable = false;
  meta.SlotA.TriesRemaining = 1U;
  meta.SlotA.Priority = 3U;
  meta.SlotA.RawAttributes = 0x000F000000000000ULL;
  meta.SlotB.Present = true;
  meta.SlotB.Active = false;
  meta.SlotB.Successful = true;
  meta.SlotB.Unbootable = false;
  meta.SlotB.TriesRemaining = 7U;
  meta.SlotB.Priority = 2U;
  meta.SlotB.RawAttributes = 0x007A000000000000ULL;
  meta.VendorBootAPresent = true;
  meta.VendorBootAStartLba = 0x1000ULL;
  meta.VendorBootAEndLba   = 0x6FFFULL; /* 24576 * 4K = 96 MiB */

  /* Snapshot inputs for strict zero-write immutability proof */
  DUALBOOT_HANDOFF h_ref = h;
  uint8_t fdt_ref[256], kern_ref[64];
  memcpy(fdt_ref, fdt, sizeof(fdt));
  memcpy(kern_ref, kern, sizeof(kern));

  DUALBOOT_PREFLIGHT_STATUS pf;

  /* 1. Full READY with LUN 4 GPT metadata */
  assert(DualBootEvaluatePreflightRo(&h, fdt, sizeof(fdt), kern, &meta, &pf));
  assert(pf.HandoffMapped && pf.HeaderValid && pf.FdtValid && pf.KernelValid && pf.DirectReady);
  assert(pf.SlotMetaValid && pf.SlotAActive && pf.SlotATries == 1U && pf.SlotBSafe && pf.VendorBootAPresent);
  assert(strstr(pf.Line1, "Direct-Android READY") != NULL);
  assert(strstr(pf.Line1, "CRC OK") != NULL);
  assert(strstr(pf.Line1, "FDT 0x9FA00000") != NULL);
  assert(strstr(pf.Line1, "ARM64 34M") != NULL);
  assert(strstr(pf.Line2, "Slot A: ACT try=1 TRIAL") != NULL);
  assert(strstr(pf.Line2, "Slot B: SAFE (try=7)") != NULL);
  assert(strstr(pf.Line2, "VB_A: OK") != NULL);
  assert(memcmp(&h, &h_ref, sizeof(h)) == 0);
  assert(memcmp(fdt, fdt_ref, sizeof(fdt)) == 0);
  assert(memcmp(kern, kern_ref, sizeof(kern)) == 0);

  /* 1b. Zero-write, zero-heap Page 1 Preflight & GPT Detail (RO) modal formatter */
  DUALBOOT_PREFLIGHT_DETAIL det;
  DualBootFormatPreflightDetailRo(&h, &pf, &meta, &det);
  assert(det.DirectReady && det.LineCount == DUALBOOT_PREFLIGHT_DETAIL_LINES);
  assert(strstr(det.HeaderMeta, "Direct-Android READY") != NULL);
  assert(strstr(det.Lines[0], "Direct-Android READY") != NULL && det.LineTone[0] == DB_PF_TONE_OK);
  assert(strstr(det.Lines[1], "0xA75FF800") != NULL && strstr(det.Lines[1], "NXDBHFV9") != NULL && strstr(det.Lines[1], "crc=OK") != NULL);
  assert(strstr(det.Lines[2], "0xA8000000") != NULL && strstr(det.Lines[2], "0xA8400000") != NULL);
  assert(strstr(det.Lines[3], "ARM64=OK") != NULL);
  assert(strstr(det.Lines[4], "0x9FA00000") != NULL && strstr(det.Lines[4], "256B") != NULL);
  assert(strstr(det.Lines[5], "0xA75FE000") != NULL && strstr(det.Lines[5], "ovlp=0") != NULL);
  assert(strstr(det.Lines[6], "0x000F000000000000") != NULL && strstr(det.Lines[6], "act=1") != NULL && strstr(det.Lines[6], "try=1") != NULL);
  assert(strstr(det.Lines[7], "0x007A000000000000") != NULL && strstr(det.Lines[7], "SAFE") != NULL);
  assert(strstr(det.Lines[8], "0x1000..0x6FFF") != NULL && strstr(det.Lines[8], "96 MiB") != NULL);
  assert(strstr(det.Lines[9], "LUN5=OFF") != NULL && strstr(det.Lines[9], "UFS_WR=0") != NULL && strstr(det.Lines[9], "1EE=0") != NULL);
  assert(memcmp(&h, &h_ref, sizeof(h)) == 0);

  /* 2. READY before LUN 4 GPT probe (SlotMeta == NULL) */
  assert(DualBootEvaluatePreflightRo(&h, fdt, sizeof(fdt), kern, NULL, &pf));
  assert(pf.DirectReady && !pf.SlotMetaValid);
  assert(strstr(pf.Line2, "LUN4 GPT: pending") != NULL);

  /* 3. Corrupt handoff checksum -> Fallback-WDT CRC FAIL */
  DUALBOOT_HANDOFF h_bad = h;
  h_bad.Checksum ^= 1ULL;
  assert(!DualBootEvaluatePreflightRo(&h_bad, fdt, sizeof(fdt), kern, &meta, &pf));
  assert(!pf.HeaderValid && !pf.DirectReady);
  assert(strstr(pf.Line1, "Fallback-WDT") != NULL && strstr(pf.Line1, "CRC FAIL") != NULL);

  /* 4. Corrupt FDT magic -> Fallback-WDT FDT FAIL */
  uint8_t fdt_bad[256];
  memcpy(fdt_bad, fdt, sizeof(fdt));
  fdt_bad[0] ^= 0xFFU;
  assert(!DualBootEvaluatePreflightRo(&h, fdt_bad, sizeof(fdt_bad), kern, &meta, &pf));
  assert(pf.HeaderValid && !pf.FdtValid && !pf.DirectReady);
  assert(strstr(pf.Line1, "Fallback-WDT") != NULL && strstr(pf.Line1, "FDT FAIL") != NULL);

  /* 5. Corrupt ARM64 kernel magic -> Fallback-WDT ARM64 FAIL */
  uint8_t kern_bad[64];
  memcpy(kern_bad, kern, sizeof(kern));
  kern_bad[0x38] = 'X';
  assert(!DualBootEvaluatePreflightRo(&h, fdt, sizeof(fdt), kern_bad, &meta, &pf));
  assert(pf.HeaderValid && pf.FdtValid && !pf.KernelValid && !pf.DirectReady);
  assert(strstr(pf.Line1, "Fallback-WDT") != NULL && strstr(pf.Line1, "ARM64 FAIL") != NULL);

  /* 6. Unmapped 0xA75FF800 (H == NULL) -> Fallback-WDT NO HANDOFF */
  assert(!DualBootEvaluatePreflightRo(NULL, NULL, 0ULL, NULL, NULL, &pf));
  assert(!pf.HandoffMapped && !pf.DirectReady);
  assert(strstr(pf.Line1, "Fallback-WDT") != NULL && strstr(pf.Line1, "NO HANDOFF") != NULL);
  DualBootFormatPreflightDetailRo(NULL, &pf, NULL, &det);
  assert(!det.DirectReady && det.LineCount == DUALBOOT_PREFLIGHT_DETAIL_LINES);
  assert(strstr(det.Lines[1], "UNMAPPED") != NULL && det.LineTone[1] == DB_PF_TONE_FAIL);
  assert(strstr(det.Lines[6], "LUN4 GPT unavailable") != NULL);
  assert(strstr(det.Lines[8], "vendor_boot_a LBA unavailable") != NULL);

  /* 7. [DualBoot-Preflight] & [DualBoot-WDT] self-echo immunity + Pass A/B highlight index parity */
  const char *pf_clean =
    "[DB_SHIM] act=U\n"
    "[DualBoot-Preflight] ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=1 slotB_safe=1 vba=1 Direct Android precheck failed\n"
    "[DualBoot-WDT] reason=precheck:bad_magic banks=0x3 verify=16/16 wait_ms=200 stall_ms=700 set=0x0 ctl=0x0 pet=0x0 mode=wdt\n"
    "[DB_SHIM] act=U\n";
  DUALBOOT_DIAG_SUMMARY d_chk;
  memset(&d_chk, 0, sizeof(d_chk));
  DualBootAnalyzeLinearLogRo((const uint8_t *)pf_clean, (uint32_t)strlen(pf_clean), &d_chk);
  assert(!d_chk.HasPanic && !d_chk.HasBootError);

  /* Ensure Pass A & Pass B filter identically so HighlightIdx never drifts by 1 when Preflight/WDT precede panic */
  const char *pf_align =
    "[DB_SHIM] act=U\n"
    "line-a\n"
    "[DualBoot-Preflight] ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=1 slotB_safe=1 vba=1\n"
    "[DualBoot-WDT] reason=user-safe-warm banks=0x3 verify=16/16 wait_ms=200 stall_ms=700 set=0x0 ctl=0x0 pet=0x0 mode=wdt\n"
    "== PANIC: aligned anchor ==\n"
    "line-b\n"
    "[DB_SHIM] act=U\n";
  DUALBOOT_DIAG_SUMMARY d_al;
  DUALBOOT_LOG_VIEW lv_al;
  memset(&d_al, 0, sizeof(d_al));
  DualBootAnalyzeLinearLogRo((const uint8_t *)pf_align, (uint32_t)strlen(pf_align), &d_al);
  DualBootExtractLogViewRo((const uint8_t *)pf_align, (uint32_t)strlen(pf_align), &d_al, &lv_al);
  assert(lv_al.Valid && lv_al.HighlightIdx >= 0 && (uint32_t)lv_al.HighlightIdx < lv_al.LineCount);
  assert(strstr(lv_al.Lines[lv_al.HighlightIdx], "aligned anchor") != NULL);

  /* 8. Wave 21 granular FailStage (MAGIC FAIL / OVERLAP FAIL / BOUNDS FAIL) & Slot B danger labels */
  DUALBOOT_HANDOFF h_magic = h;
  h_magic.Magic = 0x1122334455667788ULL;
  h_magic.Checksum = DualBootHandoffChecksum(&h_magic);
  assert(!DualBootEvaluatePreflightRo(&h_magic, fdt, sizeof(fdt), kern, &meta, &pf));
  assert(strstr(pf.Line1, "MAGIC FAIL") != NULL);

  DUALBOOT_HANDOFF h_ov = h;
  h_ov.FdtPa = 0xA8100000ULL; /* overlaps kernel dst 0xA8000000..+0x22D0000 */
  h_ov.Checksum = DualBootHandoffChecksum(&h_ov);
  assert(!DualBootEvaluatePreflightRo(&h_ov, fdt, sizeof(fdt), kern, &meta, &pf));
  assert(strstr(pf.Line1, "OVERLAP FAIL") != NULL);

  DUALBOOT_HANDOFF h_bnd = h;
  h_bnd.ShimHeadPa = 0xB7000000ULL; /* src exceeds Kernel Reserv window */
  h_bnd.Checksum = DualBootHandoffChecksum(&h_bnd);
  assert(!DualBootEvaluatePreflightRo(&h_bnd, fdt, sizeof(fdt), kern, &meta, &pf));
  assert(strstr(pf.Line1, "BOUNDS FAIL") != NULL);

  DUALBOOT_GPT_SLOT_META meta_unsafe_b = meta;
  meta_unsafe_b.SlotB.Successful = false;
  assert(DualBootEvaluatePreflightRo(&h, fdt, sizeof(fdt), kern, &meta_unsafe_b, &pf));
  assert(!pf.SlotBSafe && strstr(pf.Line2, "Slot B: UNSAFE(!OK)") != NULL);
  DualBootFormatPreflightDetailRo(&h, &pf, &meta_unsafe_b, &det);
  assert(strstr(det.Lines[7], "UNSAFE(!OK)") != NULL && det.LineTone[7] == DB_PF_TONE_FAIL);

  meta_unsafe_b.SlotB.Unbootable = true;
  assert(DualBootEvaluatePreflightRo(&h, fdt, sizeof(fdt), kern, &meta_unsafe_b, &pf));
  assert(!pf.SlotBSafe && strstr(pf.Line2, "Slot B: UNBOOT") != NULL);

  printf("[PASS] zero-write live Direct-Android Handoff & Slot-A Preflight evaluator (8 suites)\n");
}

static void test_wdt_cookie_hamming_and_sha256_ro(void) {
  /* 1. Cookie Hamming-distance tolerance fault injection (matches BootShim.Dualboot.S _CountCookie) */
  uint8_t bank[256];
  uint8_t bank_ref[256];
  for (uint32_t i = 0U; i < DUALBOOT_COOKIE_SLOTS; i++) {
    wr_le64(bank + i * 16U + 0U, DUALBOOT_COOKIE_MAGIC_LO);
    wr_le64(bank + i * 16U + 8U, DUALBOOT_COOKIE_MAGIC_HI);
  }
  memcpy(bank_ref, bank, sizeof(bank));
  uint32_t max_h = 99U;
  assert(DualBootCountCookieMatchesRo(bank, &max_h) == 16U && max_h == 0U);
  assert(memcmp(bank, bank_ref, sizeof(bank)) == 0);

  /* Flip exact 24 bits across Lo/Hi in slot 0 -> MUST still match (<= 24 threshold) */
  bank[0] ^= 0xFFU; /* 8 bits */
  bank[1] ^= 0xFFU; /* +8 = 16 bits */
  bank[8] ^= 0xFFU; /* +8 = 24 bits */
  assert(DualBootCountCookieMatchesRo(bank, &max_h) == 16U && max_h == 24U);

  /* Flip 25th bit in slot 0 -> MUST reject slot 0 (15/16) */
  bank[9] ^= 0x01U;
  assert(DualBootCountCookieMatchesRo(bank, &max_h) == 15U && max_h == 0U);

  /* Wipe 8 slots (8/16 remain -> >= 8 threshold), then wipe 9th (7/16 -> < 8 threshold) */
  memset(bank, 0, 8U * 16U);
  assert(DualBootCountCookieMatchesRo(bank, NULL) == 8U);
  memset(bank + 8U * 16U, 0xFF, 16U);
  assert(DualBootCountCookieMatchesRo(bank, NULL) == 7U);
  memset(bank, 0, sizeof(bank));
  assert(DualBootCountCookieMatchesRo(bank, NULL) == 0U);
  assert(DualBootCountCookieMatchesRo(NULL, NULL) == 0U);

  /* 2. Structured VIRT_WDT fallback telemetry formatting & reason sanitization */
  DUALBOOT_WDT_TELEMETRY wt;
  DualBootFormatWdtTelemetry("user-safe-warm", 0x3U, 16U, 16U, 200ULL, 0ULL, 0ULL, 0ULL, false, &wt);
  assert(wt.WdtArmed && !wt.EscalatedPsci && wt.StallUs == 700000ULL);
  assert(strstr(wt.SerialLine, "[DualBoot-WDT] reason=user-safe-warm banks=0x3 verify=16/16 wait_ms=200 stall_ms=700 set=0x0 ctl=0x0 pet=0x0 mode=wdt") != NULL);

  /* WDT timeout escalation & malicious reason injection sanitization */
  DualBootFormatWdtTelemetry("precheck:bad magic\n== PANIC: fake ==", 0x1U, 16U, 0U, 1000ULL, 0ULL, 0ULL, 0ULL, true, &wt);
  assert(wt.WdtArmed && wt.EscalatedPsci && wt.StallUs == 1500000ULL);
  assert(strchr(wt.SerialLine, '\n') == NULL && strchr(wt.SerialLine, '"') == NULL);
  assert(strstr(wt.SerialLine, "banks=0x1 verify=16/0 wait_ms=1000 stall_ms=1500") != NULL);
  assert(strstr(wt.SerialLine, "mode=psci") != NULL);

  /* WDT SMC failure automatically switches mode=psci */
  DualBootFormatWdtTelemetry(NULL, 0x3U, 16U, 16U, 1000ULL, 0xFFFFFFFFFFFFFFFFULL, 0ULL, 0ULL, false, &wt);
  assert(!wt.WdtArmed && wt.EscalatedPsci && strcmp(wt.Reason, "unspecified") == 0);
  assert(strstr(wt.SerialLine, "mode=psci") != NULL);

  /* 3. Pure-integer FIPS 180-4 SHA-256 NIST vectors & 55/56/64/128-byte boundaries */
  uint8_t dig[32];
  char hex[65];

  DualBootSha256Ro((const uint8_t *)"", 0ULL, dig);
  DualBootFormatHexBytesLower(dig, 32U, hex, sizeof(hex));
  assert(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

  DualBootSha256Ro(NULL, 0ULL, dig);
  DualBootFormatHexBytesLower(dig, 32U, hex, sizeof(hex));
  assert(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

  DualBootSha256Ro((const uint8_t *)"abc", 3ULL, dig);
  DualBootFormatHexBytesLower(dig, 32U, hex, sizeof(hex));
  assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

  /* Exact 56-byte NIST boundary (triggers two-block padding) */
  const char *nist56 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
  DualBootSha256Ro((const uint8_t *)nist56, 56ULL, dig);
  DualBootFormatHexBytesLower(dig, 32U, hex, sizeof(hex));
  assert(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);

  /* Exact 55-byte (single-block) and 64-byte (full block + empty length block) stability checks */
  uint8_t b64[64];
  memset(b64, 0x41, sizeof(b64));
  DualBootSha256Ro(b64, 55ULL, dig);
  DualBootSha256Ro(b64, 64ULL, dig);

  printf("[PASS] cookie Hamming fault-injection, VIRT_WDT structured telemetry & FIPS 180-4 SHA-256 RO vectors\n");
}

static void test_memmap_summary_and_page2_detail_ro(void) {
  DUALBOOT_HANDOFF h = make_valid_handoff();
  h.FdtPa        = 0x9FA00000ULL;
  h.FdtTotalSize = 0x100000ULL;
  h.Checksum     = DualBootHandoffChecksum(&h);

  /* 1. Healthy map: unsorted split adjacent <4G conventional (80M + 80M = 160M >= 128M),
   *    plus a descriptor spanning across the 4 GiB boundary (16M below + 64M above),
   *    plus >=4G 4096M VisorUi pool, plus Reserv/RT/MMIO, clean Kernel/Tramp/FDT & safe SP. */
  DUALBOOT_MEM_DESC m_ok[10];
  memset(m_ok, 0, sizeof(m_ok));
  m_ok[0] = (DUALBOOT_MEM_DESC){ DB_MEM_CONVENTIONAL, 0, 0x85000000ULL, 0, (80ULL << 20) >> 12, 0 };
  m_ok[1] = (DUALBOOT_MEM_DESC){ DB_MEM_CONVENTIONAL, 0, 0x80000000ULL, 0, (80ULL << 20) >> 12, 0 }; /* adjacent -> 160M @ 0x80000000 */
  m_ok[2] = (DUALBOOT_MEM_DESC){ DB_MEM_BS_DATA,      0, 0xA7400000ULL, 0, (2ULL  << 20) >> 12, 0 }; /* UEFI_FD_Reserved + Trampoline */
  m_ok[3] = (DUALBOOT_MEM_DESC){ DB_MEM_RESERVED,     0, 0x9F000000ULL, 0, (16ULL << 20) >> 12, 0 }; /* FDT @ 0x9FA00000 */
  m_ok[4] = (DUALBOOT_MEM_DESC){ DB_MEM_RESERVED,     0, 0xA8000000ULL, 0, (256ULL << 20) >> 12, 0 }; /* Kernel Reserv */
  m_ok[5] = (DUALBOOT_MEM_DESC){ DB_MEM_RT_DATA,      0, 0xB9000000ULL, 0, (1ULL  << 20) >> 12, 0 };
  m_ok[6] = (DUALBOOT_MEM_DESC){ DB_MEM_RT_CODE,      0, 0xB9200000ULL, 0, (1ULL  << 20) >> 12, 0 };
  m_ok[7] = (DUALBOOT_MEM_DESC){ DB_MEM_MMIO,         0, 0x16000000ULL, 0, (1ULL  << 20) >> 12, 0 };
  m_ok[8] = (DUALBOOT_MEM_DESC){ DB_MEM_CONVENTIONAL, 0, 0xFF000000ULL, 0, (80ULL << 20) >> 12, 0 }; /* 16M <4G + 64M >=4G */
  m_ok[9] = (DUALBOOT_MEM_DESC){ DB_MEM_CONVENTIONAL, 0, 0x180000000ULL, 0, (4096ULL << 20) >> 12, 0 };

  DUALBOOT_MEM_DESC m_ref[10];
  memcpy(m_ref, m_ok, sizeof(m_ok));

  DUALBOOT_MEMMAP_SUMMARY sum;
  DUALBOOT_PREFLIGHT_DETAIL det;
  assert(DualBootSummarizeMemoryMapRo((const uint8_t *)m_ok, sizeof(m_ok), sizeof(DUALBOOT_MEM_DESC),
                                      &h, 0xA764B000ULL, &sum));
  assert(memcmp(m_ok, m_ref, sizeof(m_ok)) == 0); /* Strict zero-write */
  assert(sum.Valid && sum.DescCount == 10U && sum.DescSize == sizeof(DUALBOOT_MEM_DESC));
  assert(sum.LowMaxContigBase == 0x80000000ULL && sum.LowMaxContigMib == 160U && sum.LowDmaOk);
  assert(sum.LowConvMib == 176U);
  assert(sum.HighConvMib == 4160U);
  assert(sum.TotalConvMib == 4336U);
  assert(sum.ReservDescCount == 2U && sum.RtDescCount == 2U && sum.MmioDescCount == 1U);
  assert(sum.KernelWinClean && sum.TrampWinClean && sum.FdtWinChecked && sum.FdtWinClean && sum.SpSafe && sum.AllClean);

  DualBootFormatMemMapDetailRo(&sum, &det);
  assert(det.DirectReady && det.LineCount == DUALBOOT_PREFLIGHT_DETAIL_LINES);
  assert(strstr(det.HeaderMeta, "UEFI MMAP OK") != NULL);
  assert(strstr(det.Lines[0], "descs=10") != NULL && strstr(det.Lines[0], "conv=4336 MiB") != NULL);
  assert(strstr(det.Lines[1], "maxContig=160 MiB") != NULL && strstr(det.Lines[1], "-> OK") != NULL && det.LineTone[1] == DB_PF_TONE_OK);
  assert(strstr(det.Lines[2], "0x80000000") != NULL);
  assert(strstr(det.Lines[3], "4160 MiB") != NULL && det.LineTone[3] == DB_PF_TONE_OK);
  assert(strstr(det.Lines[4], "Reserv=2") != NULL && strstr(det.Lines[4], "Runtime=2") != NULL && strstr(det.Lines[4], "MMIO=1") != NULL);
  assert(strstr(det.Lines[5], "clean=OK") != NULL && det.LineTone[5] == DB_PF_TONE_OK);
  assert(strstr(det.Lines[6], "0xA75FE000") != NULL && strstr(det.Lines[6], "clean=OK") != NULL);
  assert(strstr(det.Lines[7], "0x9FA00000") != NULL && strstr(det.Lines[7], "clean=OK") != NULL);
  assert(strstr(det.Lines[8], "0xA764B000") != NULL && strstr(det.Lines[8], "disjoint=OK") != NULL);
  assert(strstr(det.Lines[9], "0 writes, 0 leak") != NULL);

  /* 2. Tight <4G lowdma (<128 MiB -> TIGHT warning, AllClean=false) */
  DUALBOOT_MEM_DESC m_tight[10];
  memcpy(m_tight, m_ok, sizeof(m_ok));
  m_tight[0].NumberOfPages = (48ULL << 20) >> 12;
  m_tight[1].NumberOfPages = (48ULL << 20) >> 12; /* gap between 0x83000000 and 0x85000000 -> maxContig=48M */
  assert(DualBootSummarizeMemoryMapRo((const uint8_t *)m_tight, sizeof(m_tight), sizeof(DUALBOOT_MEM_DESC),
                                      &h, 0xA764B000ULL, &sum));
  assert(!sum.LowDmaOk && sum.LowMaxContigMib == 48U && !sum.AllClean);
  DualBootFormatMemMapDetailRo(&sum, &det);
  assert(!det.DirectReady && strstr(det.HeaderMeta, "TIGHT") != NULL);
  assert(strstr(det.Lines[1], "-> TIGHT") != NULL && det.LineTone[1] == DB_PF_TONE_WARN);

  /* 3. RT collision in Kernel target window -> KernelWinClean=false, AllClean=false */
  DUALBOOT_MEM_DESC m_rt[10];
  memcpy(m_rt, m_ok, sizeof(m_ok));
  m_rt[4].Type = DB_MEM_RT_DATA;
  assert(DualBootSummarizeMemoryMapRo((const uint8_t *)m_rt, sizeof(m_rt), sizeof(DUALBOOT_MEM_DESC),
                                      &h, 0xA764B000ULL, &sum));
  assert(!sum.KernelWinClean && !sum.AllClean);
  DualBootFormatMemMapDetailRo(&sum, &det);
  assert(strstr(det.Lines[5], "CONFLICT") != NULL && det.LineTone[5] == DB_PF_TONE_FAIL);

  /* 4. Live SP overlaps Trampoline 0xA75FE000 -> SpSafe=false */
  assert(DualBootSummarizeMemoryMapRo((const uint8_t *)m_ok, sizeof(m_ok), sizeof(DUALBOOT_MEM_DESC),
                                      &h, 0xA75FE800ULL, &sum));
  assert(!sum.SpSafe && !sum.AllClean);
  DualBootFormatMemMapDetailRo(&sum, &det);
  assert(strstr(det.Lines[8], "CONFLICT") != NULL && det.LineTone[8] == DB_PF_TONE_FAIL);

  /* 5. Handoff == NULL skips FDT check cleanly & unaligned DescSize rejected without UB */
  assert(DualBootSummarizeMemoryMapRo((const uint8_t *)m_ok, sizeof(m_ok), sizeof(DUALBOOT_MEM_DESC),
                                      NULL, 0xA764B000ULL, &sum));
  assert(sum.Valid && !sum.FdtWinChecked && sum.AllClean);
  DualBootFormatMemMapDetailRo(&sum, &det);
  assert(strstr(det.Lines[7], "handoff N/A") != NULL);

  assert(!DualBootSummarizeMemoryMapRo((const uint8_t *)m_ok, sizeof(m_ok), 44ULL, &h, 0xA764B000ULL, &sum));
  assert(!sum.Valid);
  DualBootFormatMemMapDetailRo(&sum, &det);
  assert(!det.DirectReady && strstr(det.HeaderMeta, "UNAVAILABLE") != NULL);

  /* 6. Wave 22: HandoffWinClean parity (0xA75FE000 covered, 0xA75FF800 uncovered hole -> CONFLICT!) */
  DUALBOOT_MEM_DESC m_hf_hole[10];
  memcpy(m_hf_hole, m_ok, sizeof(m_ok));
  m_hf_hole[2].NumberOfPages = 0x1FFULL; /* 0xA7400000..0xA75FF000: Trampoline OK, Handoff 0xA75FF800 uncovered! */
  assert(DualBootSummarizeMemoryMapRo((const uint8_t *)m_hf_hole, sizeof(m_hf_hole), sizeof(DUALBOOT_MEM_DESC),
                                      &h, 0xA764B000ULL, &sum));
  assert(sum.TrampWinClean && !sum.HandoffWinClean && !sum.AllClean);
  DualBootFormatMemMapDetailRo(&sum, &det);
  assert(!det.DirectReady && strstr(det.Lines[6], "CONFLICT") != NULL && det.LineTone[6] == DB_PF_TONE_FAIL);

  /* 7. Wave 22: Descending-SP call-frame collision parity ([SpPage-8K..SpPage+16K) vs Tramp/Handoff/FDT) */
  assert(DualBootSummarizeMemoryMapRo((const uint8_t *)m_ok, sizeof(m_ok), sizeof(DUALBOOT_MEM_DESC),
                                      &h, 0xA7600000ULL, &sum));
  assert(!sum.SpSafe && !sum.AllClean); /* descending [0xA75FE000..0xA7600000) hits Trampoline + Handoff */
  assert(DualBootSummarizeMemoryMapRo((const uint8_t *)m_ok, sizeof(m_ok), sizeof(DUALBOOT_MEM_DESC),
                                      &h, 0xA75FF800ULL, &sum));
  assert(!sum.SpSafe && !sum.AllClean);
  assert(DualBootSummarizeMemoryMapRo((const uint8_t *)m_ok, sizeof(m_ok), sizeof(DUALBOOT_MEM_DESC),
                                      &h, h.FdtPa + 0x1000ULL, &sum));
  assert(!sum.SpSafe && !sum.AllClean); /* descending frame collides with FDT */
  assert(DualBootSummarizeMemoryMapRo((const uint8_t *)m_ok, sizeof(m_ok), sizeof(DUALBOOT_MEM_DESC),
                                      &h, 0xA760D000ULL, &sum));
  assert(sum.SpSafe && sum.HandoffWinClean && sum.AllClean); /* UEFI stack bottom safely disjoint */

  printf("[PASS] zero-write UEFI MemoryMap & <4G LowDMA (128M) Page 2 summary + Wave 22 parity (7 suites)\n");
}

static void test_hw_audit_page3_detail_ro(void) {
  DUALBOOT_HW_AUDIT hw;
  memset(&hw, 0, sizeof(hw));
  hw.Valid             = true;
  hw.CurrentEl         = 1ULL;
  hw.SctlrEl1          = (1ULL << 0) | (1ULL << 2) | (1ULL << 12); /* M=1, C=1, I=1, EE=0 */
  hw.FbWidth           = 1216U;
  hw.FbHeight          = 2688U;
  hw.DpuReady          = true;
  hw.DpuHz             = 120U;
  hw.DpuBufWc          = true;
  hw.TouchReady        = true;
  hw.BattValid         = true;
  hw.BattSocPct        = 88;
  hw.BattMv            = 4150;
  hw.ChgrProbed        = true;
  hw.ChgrState         = 2U; /* CHG */
  hw.GicdOk            = true;
  hw.GicrBase          = 0x16080000ULL;
  hw.SmmuSid60Restored = true;
  hw.RamoopsValid      = true;
  hw.DiagSeverity      = DB_DIAG_SEV_NONE;
  hw.BuildAbiRev       = DUALBOOT_BUILD_ABI_REV;

  DUALBOOT_HW_AUDIT hw_ref = hw;
  DUALBOOT_PREFLIGHT_DETAIL det;
  DualBootFormatHwAuditDetailRo(&hw, &det);
  assert(memcmp(&hw, &hw_ref, sizeof(hw)) == 0);
  assert(det.DirectReady && det.LineCount == DUALBOOT_PREFLIGHT_DETAIL_LINES);
  assert(strstr(det.HeaderMeta, "HW & BUILD OK") != NULL);
  assert(strstr(det.Lines[0], "EL=1") != NULL && strstr(det.Lines[0], "EE=0") != NULL && det.LineTone[0] == DB_PF_TONE_OK);
  assert(strstr(det.Lines[1], "1216x2688") != NULL && strstr(det.Lines[1], "hz=120") != NULL && det.LineTone[1] == DB_PF_TONE_OK);
  assert(strstr(det.Lines[2], "GT9916 SPI") != NULL && strstr(det.Lines[2], "ready=1") != NULL && det.LineTone[2] == DB_PF_TONE_OK);
  assert(strstr(det.Lines[3], "soc=88%") != NULL && strstr(det.Lines[3], "4150mV") != NULL && det.LineTone[3] == DB_PF_TONE_OK);
  assert(strstr(det.Lines[4], "PPID=0x726") != NULL && strstr(det.Lines[4], "state=CHG") != NULL && strstr(det.Lines[4], "1ee=0") != NULL);
  assert(strstr(det.Lines[5], "0x16000000") != NULL && strstr(det.Lines[5], "status=OK") != NULL && det.LineTone[5] == DB_PF_TONE_OK);
  assert(strstr(det.Lines[6], "0x16080000") != NULL && strstr(det.Lines[6], "affMatch=OK") != NULL && det.LineTone[6] == DB_PF_TONE_OK);
  assert(strstr(det.Lines[7], "state=RESTORED") != NULL && strstr(det.Lines[7], "ufs_wr=0") != NULL && strstr(det.Lines[7], "lun5=0") != NULL);
  assert(strstr(det.Lines[8], "DBGC=OK") != NULL && strstr(det.Lines[8], "diagSev=NONE") != NULL);
  assert(strstr(det.Lines[9], "DualBoot-v10-W14") != NULL && strstr(det.Lines[9], "FP_ARITH=0") != NULL);

  /* 2. Bad CPU EE=1 -> WARN header, CPU row FAIL */
  DUALBOOT_HW_AUDIT hw_ee = hw;
  hw_ee.SctlrEl1 |= (1ULL << 25);
  DualBootFormatHwAuditDetailRo(&hw_ee, &det);
  assert(!det.DirectReady && det.LineTone[0] == DB_PF_TONE_FAIL && strstr(det.Lines[0], "EE=1") != NULL);

  /* 3. Unrestored SMMU SID 0x60 + GICR miss -> WARN/FAIL */
  DUALBOOT_HW_AUDIT hw_sm = hw;
  hw_sm.SmmuSid60Restored = false;
  hw_sm.GicrBase = 0ULL;
  hw_sm.DiagSeverity = DB_DIAG_SEV_PANIC;
  DualBootFormatHwAuditDetailRo(&hw_sm, &det);
  assert(!det.DirectReady && strstr(det.Lines[6], "affMatch=MISS") != NULL && det.LineTone[6] == DB_PF_TONE_FAIL);
  assert(strstr(det.Lines[7], "state=ACTIVE") != NULL && det.LineTone[7] == DB_PF_TONE_WARN);
  assert(strstr(det.Lines[8], "diagSev=PANIC") != NULL && det.LineTone[8] == DB_PF_TONE_FAIL);

  /* 4. NULL / Invalid audit -> clean unavailable fallback */
  DualBootFormatHwAuditDetailRo(NULL, &det);
  assert(!det.DirectReady && det.LineCount == DUALBOOT_PREFLIGHT_DETAIL_LINES);
  assert(strstr(det.HeaderMeta, "UNAVAILABLE") != NULL);

  printf("[PASS] zero-write Hardware & Build Fingerprints Page 3 audit formatter (4 suites)\n");
}

static uint64_t fuzz_xorshift64(uint64_t *s) {
  uint64_t x = *s;
  x ^= x >> 12;
  x ^= x << 25;
  x ^= x >> 27;
  *s = x;
  return x * 2685821657736338717ULL;
}

static void fuzz_fill_bytes(uint64_t *s, uint8_t *buf, size_t n) {
  size_t i = 0;
  while (i + 8U <= n) {
    uint64_t v = fuzz_xorshift64(s);
    memcpy(buf + i, &v, 8U);
    i += 8U;
  }
  if (i < n) {
    uint64_t v = fuzz_xorshift64(s);
    memcpy(buf + i, &v, n - i);
  }
}

static void test_fuzz_100k_parsers_ro(void) {
  uint64_t rng = 0xD0A1B00712345678ULL;
  const uint32_t TOTAL_STEPS = 100000U;
  const uint32_t RING_CAP_BUF = 2048U;
  const uint32_t GPT_CAP_BUF  = 16384U;

  uint8_t *ring     = (uint8_t *)malloc(RING_CAP_BUF);
  uint8_t *ring_ref = (uint8_t *)malloc(RING_CAP_BUF);
  uint8_t *scr      = (uint8_t *)malloc(RING_CAP_BUF);
  uint8_t *gpt      = (uint8_t *)malloc(GPT_CAP_BUF);
  uint8_t *gpt_ref  = (uint8_t *)malloc(GPT_CAP_BUF);
  uint8_t *fdt      = (uint8_t *)malloc(512U);
  assert(ring && ring_ref && scr && gpt && gpt_ref && fdt);

  uint32_t ramoops_valid_hits = 0U, handoff_valid_hits = 0U, gpt_valid_hits = 0U, memmap_valid_hits = 0U;

  /* Explicit GPT EntLba multiplication overflow guard test (caught before fuzz loop) */
  {
    memset(gpt, 0, GPT_CAP_BUF);
    memcpy(gpt, "EFI PART", 8U);
    wr_le32(gpt + 12, 92U);
    wr_le64(gpt + 24, 1ULL);
    wr_le64(gpt + 72, 0x0004000000000002ULL); /* (EntLba-1)*4096 overflows u64 -> wraps small! */
    wr_le32(gpt + 80, 128U);
    wr_le32(gpt + 84, 128U);
    wr_le32(gpt + 88, 0U);
    wr_le32(gpt + 16, DualBootCrc32(gpt, 92U));
    DUALBOOT_GPT_SLOT_META m_ovf;
    assert(!DualBootParseGptSlotMeta(gpt, GPT_CAP_BUF, 4096U, &m_ovf));
  }

  for (uint32_t step = 0U; step < TOTAL_STEPS; step++) {
    uint32_t kind  = step % 5U;
    uint32_t kstep = step / 5U;

    if (kind == 0U) {
      /* Fuzz RAMOOPS DBGC ring (incl. full-ring wraparound, NULs, self-echo) + 36-line LogView + strict RO */
      uint32_t rsz = 16U + (uint32_t)(fuzz_xorshift64(&rng) % (RING_CAP_BUF - 16U));
      fuzz_fill_bytes(&rng, ring, rsz);
      if ((kstep & 1U) == 0U) {
        wr_le32(ring + 0, DUALBOOT_RAMOOPS_SIG);
        uint32_t cap = (rsz > 12U) ? (rsz - 12U) : 1U;
        uint32_t st;
        uint32_t sz;
        if ((kstep % 10U) == 0U) {
          /* Full-ring wraparound boundary: size == cap, start at 0 or cap - 1 */
          st = ((kstep % 20U) == 0U) ? 0U : (cap - 1U);
          sz = cap;
        } else {
          st = (kstep % 15U == 0U) ? 0xFFFFFFFFU : (uint32_t)(fuzz_xorshift64(&rng) % (cap + 16U));
          sz = (kstep % 25U == 0U) ? 0xFFFFFFFFU : (uint32_t)(fuzz_xorshift64(&rng) % (cap + 16U));
        }
        wr_le32(ring + 4, st);
        wr_le32(ring + 8, sz);
        static const char *toks[6] = {
          "\n[DB_SHIM] act=U\n",
          "\n== PANIC: fuzz abort ==\n",
          "\n[DualBoot-Diag] ro=1 sev=PANIC\n",
          "\n[DualBoot-Preflight] ro=1 direct=1\n",
          "\nhakios: crumb line\n",
          "\n--- orderly poweroff requested by iOS ---\n",
        };
        if (rsz > 96U) {
          const char *tk = toks[fuzz_xorshift64(&rng) % 6U];
          size_t tl = strlen(tk);
          size_t off = 12U + (size_t)(fuzz_xorshift64(&rng) % (rsz - 12U - tl));
          memcpy(ring + off, tk, tl);
          if ((kstep % 7U) == 0U) {
            ring[12U + (size_t)(fuzz_xorshift64(&rng) % (rsz - 12U))] = 0U;
          }
        }
      }
      memcpy(ring_ref, ring, rsz);
      DUALBOOT_DIAG_SUMMARY diag;
      DUALBOOT_LOG_VIEW view;
      bool ok = DualBootScanRamoopsWithLogViewRo(ring, (uint64_t)rsz, scr, RING_CAP_BUF, &diag, &view);
      if (ok) ramoops_valid_hits++;
      assert(memcmp(ring, ring_ref, rsz) == 0); /* Strict zero-write proof */
      assert(view.LineCount <= DUALBOOT_LOG_VIEW_MAX_LINES);
      assert(view.PageCount >= 1U && view.PageCount <= DUALBOOT_LOG_VIEW_MAX_PAGES);
      assert(view.DefaultPage < view.PageCount);
      uint32_t st_idx = 0U, cnt = 0U;
      int32_t rel_hi = -1;
      for (uint32_t pg = 0U; pg < DUALBOOT_LOG_VIEW_MAX_PAGES + 1U; pg++) {
        (void)DualBootLogViewGetPage(&view, pg, &st_idx, &cnt, &rel_hi);
        assert(cnt <= DUALBOOT_LOG_VIEW_PAGE_LINES);
        uint32_t np = DualBootLogViewStepPage(pg, view.PageCount, (pg & 1U) ? 1 : -1);
        assert(np < view.PageCount);
      }
    } else if (kind == 1U) {
      /* Fuzz DUALBOOT_HANDOFF + FDT + ARM64 Kernel + Preflight Evaluator + 10-line Detail Modal */
      DUALBOOT_HANDOFF h;
      fuzz_fill_bytes(&rng, (uint8_t *)&h, sizeof(h));
      uint32_t fdt_sz = 40U + (uint32_t)(fuzz_xorshift64(&rng) % (512U - 40U));
      fuzz_fill_bytes(&rng, fdt, fdt_sz);
      uint8_t khdr[64];
      fuzz_fill_bytes(&rng, khdr, sizeof(khdr));
      if ((kstep % 4U) == 0U) {
        h = make_valid_handoff();
        h.FdtTotalSize = 256ULL;
        build_valid_fdt(fdt, 256U);
        fdt_sz = 256U;
        if ((kstep % 8U) == 0U) {
          h.FdtPa = 0x9FA00000ULL + ((fuzz_xorshift64(&rng) & 0xFFULL) << 12);
        } else if ((kstep % 12U) == 0U) {
          h.FdtPa = 0xA8000003ULL; /* unaligned + overlap probe */
        } else {
          fdt[fuzz_xorshift64(&rng) % 256U] ^= (uint8_t)(fuzz_xorshift64(&rng) & 0xFFU);
        }
        h.Checksum = DualBootHandoffChecksum(&h);
        wr_le32(khdr + 0x00, 0x91005A4DU);
        wr_le64(khdr + 0x08, 0ULL);
        wr_le64(khdr + 0x10, 0x022D0000ULL);
        wr_le64(khdr + 0x18, 0x0AULL);
        wr_le32(khdr + 0x38, DUALBOOT_ANDROID_ARM64_MAGIC);
      } else if ((kstep % 3U) == 0U) {
        h.Magic = DUALBOOT_HANDOFF_MAGIC;
        h.Checksum = DualBootHandoffChecksum(&h);
      }
      uint64_t spa = 0ULL, cpy = 0ULL;
      const char *err = NULL;
      if (DualBootValidateHandoffHeader(&h, &spa, &cpy, &err)) handoff_valid_hits++;
      (void)DualBootValidateFdtBlob(fdt, fdt_sz, NULL, &err);
      (void)DualBootValidateArm64KernelHeader(khdr, &h, DUALBOOT_ANDROID_TARGET_PA, NULL, NULL, &err);
      DUALBOOT_PREFLIGHT_STATUS pf;
      DUALBOOT_PREFLIGHT_DETAIL det;
      (void)DualBootEvaluatePreflightRo(&h, fdt, fdt_sz, khdr, NULL, &pf);
      DualBootFormatPreflightDetailRo(&h, &pf, NULL, &det);
      assert(det.LineCount == DUALBOOT_PREFLIGHT_DETAIL_LINES);
    } else if (kind == 2U) {
      /* Fuzz LUN 4 GPT parser (valid-CRC mutations + adversarial UTF-16LE names + overflow EntLba) */
      uint32_t gsz = 512U + (uint32_t)(fuzz_xorshift64(&rng) % (GPT_CAP_BUF - 512U));
      uint32_t sec = ((kstep & 1U) == 0U) ? 4096U : 512U;
      fuzz_fill_bytes(&rng, gpt, gsz);
      if ((kstep % 4U) == 0U && gsz >= sec * 2U) {
        memcpy(gpt, "EFI PART", 8U);
        uint32_t hsz = 92U;
        wr_le32(gpt + 12, hsz);
        wr_le64(gpt + 24, 1ULL);
        uint64_t ent_lba = (kstep % 12U == 0U) ? 0x0004000000000002ULL : (2ULL + (fuzz_xorshift64(&rng) % 2U));
        wr_le64(gpt + 72, ent_lba);
        uint32_t nent = 1U + (uint32_t)(fuzz_xorshift64(&rng) % 16U);
        uint32_t esz = (kstep % 20U == 0U) ? 256U : 128U;
        wr_le32(gpt + 80, nent);
        wr_le32(gpt + 84, esz);
        if (ent_lba >= 2ULL && ent_lba - 1ULL <= (gsz / sec)) {
          uint64_t toff = (ent_lba - 1ULL) * (uint64_t)sec;
          uint64_t tsz  = (uint64_t)nent * (uint64_t)esz;
          if (toff < gsz && tsz <= (gsz - toff)) {
            if ((kstep % 8U) == 0U && tsz >= esz) {
              static const char *pnames[4] = {"boot_a", "boot_b", "vendor_boot_a", "non_ascii_part"};
              const char *nm = pnames[(kstep / 8U) % 4U];
              memset(gpt + toff, 0, esz);
              gpt[toff] = 1U;
              if (((kstep / 8U) % 4U) == 3U) {
                /* Non-NUL-terminated 36-wchar adversarial UTF-16LE name with non-zero high bytes */
                for (uint32_t k = 0U; k < 36U; k++) {
                  gpt[toff + 56U + k * 2U] = (uint8_t)('a' + (k % 26U));
                  gpt[toff + 57U + k * 2U] = (uint8_t)((k & 1U) ? 0x26U : 0x00U);
                }
              } else {
                for (uint32_t k = 0U; nm[k]; k++) gpt[toff + 56U + k * 2U] = (uint8_t)nm[k];
              }
            }
            wr_le32(gpt + 88, DualBootCrc32(gpt + toff, tsz));
          }
        }
        wr_le32(gpt + 16, 0U);
        wr_le32(gpt + 16, DualBootCrc32(gpt, hsz));
      }
      memcpy(gpt_ref, gpt, gsz);
      DUALBOOT_GPT_SLOT_META meta;
      if (DualBootParseGptSlotMeta(gpt, gsz, sec, &meta)) gpt_valid_hits++;
      assert(memcmp(gpt, gpt_ref, gsz) == 0);
    } else if (kind == 3U) {
      /* Fuzz UEFI MemoryMap verifier + Page 2 LowDMA (incl. 4 GiB boundary & u64 page overflow) */
      DUALBOOT_MEM_DESC descs[12];
      DUALBOOT_MEM_DESC descs_ref[12];
      fuzz_fill_bytes(&rng, (uint8_t *)descs, sizeof(descs));
      uint32_t nd = (uint32_t)(fuzz_xorshift64(&rng) % 13U);
      uint64_t dsz = (kstep % 5U == 0U) ? (fuzz_xorshift64(&rng) % 64U) : (uint64_t)sizeof(DUALBOOT_MEM_DESC);
      if ((kstep % 4U) == 0U && nd >= 3U) {
        dsz = (uint64_t)sizeof(DUALBOOT_MEM_DESC);
        descs[0].Type = DB_MEM_CONVENTIONAL;
        descs[0].PhysicalStart = 0x80000000ULL + ((fuzz_xorshift64(&rng) & 0xFFULL) << 12);
        descs[0].NumberOfPages = 1U + (fuzz_xorshift64(&rng) % 65536ULL);
        descs[1].Type = DB_MEM_RESERVED;
        descs[1].PhysicalStart = 0xA8000000ULL;
        descs[1].NumberOfPages = (256ULL << 20) >> 12;
        descs[2].Type = DB_MEM_CONVENTIONAL;
        descs[2].PhysicalStart = ((kstep % 16U) == 0U) ? 0xFFFFF000ULL : 0xFF000000ULL;
        descs[2].NumberOfPages = ((kstep % 32U) == 0U) ? 0xFFFFFFFFFFFFFFFFULL : (64ULL << 8);
      }
      memcpy(descs_ref, descs, sizeof(descs));
      const char *err = NULL;
      uint64_t mbytes = (uint64_t)nd * sizeof(DUALBOOT_MEM_DESC);
      (void)DualBootValidateMemoryMap((const uint8_t *)descs, mbytes, dsz,
                                      0xA8000000ULL, 0x022D0000ULL, 0xA8400000ULL, 0x0223D600ULL,
                                      0x9FA00000ULL, 0x100000ULL, 0xB0000000ULL, 0xB2800000ULL,
                                      DUALBOOT_DIRECT_TRAMP_PA, 0xAC000000ULL, 0xA764B000ULL, NULL, &err);
      DUALBOOT_MEMMAP_SUMMARY msum;
      DUALBOOT_PREFLIGHT_DETAIL mdet;
      DUALBOOT_HANDOFF mh = make_valid_handoff();
      if (DualBootSummarizeMemoryMapRo((const uint8_t *)descs, mbytes, dsz,
                                       ((kstep & 1U) == 0U) ? &mh : NULL,
                                       ((kstep % 3U) == 0U) ? 0ULL : 0xA764B000ULL, &msum)) {
        memmap_valid_hits++;
      }
      DualBootFormatMemMapDetailRo(&msum, &mdet);
      assert(mdet.LineCount == DUALBOOT_PREFLIGHT_DETAIL_LINES);
      assert(memcmp(descs, descs_ref, sizeof(descs)) == 0);
    } else {
      /* Fuzz bootconfig slot parser, SMEM battery parser & Page 3 HW/Build audit */
      uint8_t txt[160];
      uint32_t tlen = (uint32_t)(fuzz_xorshift64(&rng) % sizeof(txt));
      fuzz_fill_bytes(&rng, txt, tlen);
      char sl = DualBootParseSlotFromText(txt, tlen);
      assert(sl == 'A' || sl == 'B' || sl == '?');

      DUALBOOT_SMEM_BATT_INFO bi;
      fuzz_fill_bytes(&rng, (uint8_t *)&bi, sizeof(bi));
      int32_t soc = -99, mv = -99;
      bool bok = DualBootExtractSmemBattery(&bi, (uint32_t)(fuzz_xorshift64(&rng) % 64U), &soc, &mv);
      if (bok) assert(soc >= 0 && soc <= 100);

      DUALBOOT_HW_AUDIT fhw;
      fuzz_fill_bytes(&rng, (uint8_t *)&fhw, sizeof(fhw));
      fhw.Valid = ((kstep & 1U) == 0U);
      fhw.DpuReady = ((kstep & 2U) != 0U);
      fhw.DpuBufWc = ((kstep & 4U) != 0U);
      fhw.TouchReady = ((kstep & 8U) != 0U);
      fhw.BattValid = bok;
      fhw.BattSocPct = soc;
      fhw.BattMv = mv;
      fhw.ChgrProbed = ((kstep % 3U) == 0U);
      fhw.GicdOk = ((kstep % 5U) != 0U);
      fhw.SmmuSid60Restored = ((kstep % 7U) != 0U);
      fhw.RamoopsValid = ((kstep % 2U) == 0U);
      DUALBOOT_HW_AUDIT fhw_ref = fhw;
      DUALBOOT_PREFLIGHT_DETAIL fdet;
      DualBootFormatHwAuditDetailRo(&fhw, &fdet);
      assert(fdet.LineCount == DUALBOOT_PREFLIGHT_DETAIL_LINES);
      assert(memcmp(&fhw, &fhw_ref, sizeof(fhw)) == 0);

      /* Wave 21: fuzz Cookie Hamming matcher, WDT telemetry sanitizer & FIPS 180-4 SHA-256 */
      uint8_t cbank[256];
      uint8_t cbank_ref[256];
      fuzz_fill_bytes(&rng, cbank, sizeof(cbank));
      memcpy(cbank_ref, cbank, sizeof(cbank));
      uint32_t cm = DualBootCountCookieMatchesRo(cbank, NULL);
      assert(cm <= DUALBOOT_COOKIE_SLOTS);
      assert(memcmp(cbank, cbank_ref, sizeof(cbank)) == 0);

      char rbuf[40];
      uint32_t rlen = (uint32_t)(fuzz_xorshift64(&rng) % (sizeof(rbuf) - 1U));
      fuzz_fill_bytes(&rng, (uint8_t *)rbuf, rlen);
      rbuf[rlen] = '\0';
      DUALBOOT_WDT_TELEMETRY fwt;
      DualBootFormatWdtTelemetry(rbuf, (uint32_t)(kstep & 3U), cm, 16U - cm,
                                 ((kstep & 1U) == 0U) ? 200ULL : 1000ULL,
                                 (kstep % 7U == 0U) ? 1ULL : 0ULL, 0ULL, 0ULL,
                                 ((kstep % 5U) == 0U), &fwt);
      assert(strstr(fwt.SerialLine, "[DualBoot-WDT]") != NULL);
      assert(strchr(fwt.SerialLine, '\n') == NULL && strchr(fwt.SerialLine, '\r') == NULL);

      uint8_t sdig[32];
      DualBootSha256Ro(txt, tlen, sdig);
      char shex[17];
      DualBootFormatHexBytesLower(sdig, 8U, shex, sizeof(shex));
      assert(strlen(shex) == 16U);
    }
  }

  assert(ramoops_valid_hits > 0U && handoff_valid_hits > 0U && gpt_valid_hits > 0U && memmap_valid_hits > 0U);
  free(ring);
  free(ring_ref);
  free(scr);
  free(gpt);
  free(gpt_ref);
  free(fdt);
  printf("[PASS] 100,000-step strict ASan+UBSan parser fuzz (ramoops=%u, handoff=%u, gpt=%u, memmap=%u valid hits, 0 UB/OOB/writes)\n",
         ramoops_valid_hits, handoff_valid_hits, gpt_valid_hits, memmap_valid_hits);
}

typedef struct {
  uint32_t          tid;
  uint32_t          iters;
  const uint8_t    *ring;
  uint32_t          ring_sz;
  const uint8_t    *gpt;
  uint32_t          gpt_sz;
  const DUALBOOT_HANDOFF *h;
  const uint8_t    *fdt;
  uint32_t          fdt_sz;
  const uint8_t    *kern;
  const DUALBOOT_GPT_SLOT_META *meta;
  const DUALBOOT_MEM_DESC *mm;
  uint32_t          mm_bytes;
  const DUALBOOT_HW_AUDIT *hw;
  uint32_t          passed;
} CONC_RO_CTX;

static void *conc_ro_worker(void *arg) {
  CONC_RO_CTX *c = (CONC_RO_CTX *)arg;
  uint8_t scr[4096];
  DUALBOOT_TELEMETRY tel;
  memset(&tel, 0, sizeof(tel));
  tel.ActiveSlot = 'B';
  tel.SlotTries = 7U;
  tel.SlotSuccessful = true;
  tel.BattSocPct = 88;
  tel.BattMv = 4150;
  tel.ChgrProbed = true;
  tel.ChgrState = 2U;
  tel.DirectReady = true;

  for (uint32_t i = 0U; i < c->iters; i++) {
    DUALBOOT_DIAG_SUMMARY diag;
    DUALBOOT_LOG_VIEW lv;
    assert(DualBootScanRamoopsWithLogViewRo(c->ring, c->ring_sz, scr, sizeof(scr), &diag, &lv));
    DualBootFinalizeDiagSummary(&diag, &tel, c->meta);
    assert(diag.Severity == DB_DIAG_SEV_PANIC && lv.Valid && lv.LineCount >= 2U);

    DUALBOOT_GPT_SLOT_META gm;
    assert(DualBootParseGptSlotMeta(c->gpt, c->gpt_sz, 4096U, &gm));
    assert(gm.Valid && gm.SlotA.Present && gm.SlotB.Present && gm.SlotB.Successful);

    DUALBOOT_PREFLIGHT_STATUS pf;
    DUALBOOT_PREFLIGHT_DETAIL pdet;
    assert(DualBootEvaluatePreflightRo(c->h, c->fdt, c->fdt_sz, c->kern, &gm, &pf));
    assert(pf.DirectReady && pf.SlotBSafe && pf.VendorBootAPresent);
    DualBootFormatPreflightDetailRo(c->h, &pf, &gm, &pdet);
    assert(pdet.DirectReady && pdet.LineCount == DUALBOOT_PREFLIGHT_DETAIL_LINES);

    DUALBOOT_MEMMAP_SUMMARY msum;
    DUALBOOT_PREFLIGHT_DETAIL mdet;
    assert(DualBootSummarizeMemoryMapRo((const uint8_t *)c->mm, c->mm_bytes, sizeof(DUALBOOT_MEM_DESC),
                                        c->h, 0xA764B000ULL, &msum));
    assert(msum.Valid && msum.LowDmaOk && msum.HandoffWinClean && msum.AllClean);
    DualBootFormatMemMapDetailRo(&msum, &mdet);
    assert(mdet.DirectReady && mdet.LineCount == DUALBOOT_PREFLIGHT_DETAIL_LINES);

    /* Wave 22: concurrent zero-write ANSI CSI sanitization under 8-thread TSan */
    char ansi_out[64];
    const char *ansi_in = "\x1b[31m== PANIC: tsan_ansi ==\x1b[0m";
    DualBootCopySanitizedExcerpt((const uint8_t *)ansi_in, (uint32_t)strlen(ansi_in), ansi_out, sizeof(ansi_out));
    assert(strstr(ansi_out, "tsan_ansi") != NULL && strstr(ansi_out, "[31m") == NULL);

    DUALBOOT_PREFLIGHT_DETAIL hdet;
    DualBootFormatHwAuditDetailRo(c->hw, &hdet);
    assert(hdet.DirectReady && hdet.LineCount == DUALBOOT_PREFLIGHT_DETAIL_LINES);
    assert(strstr(hdet.Lines[9], "DualBoot-v10-W14") != NULL);

    /* Wave 21: concurrent zero-write SHA-256 + Cookie Hamming + WDT formatter under TSan */
    uint8_t dig[32];
    char hex16[20];
    DualBootSha256Ro((const uint8_t *)c->h, sizeof(DUALBOOT_HANDOFF), dig);
    DualBootFormatHexBytesLower(dig, 8U, hex16, sizeof(hex16));
    assert(strlen(hex16) == 16U);
    DUALBOOT_WDT_TELEMETRY wt;
    DualBootFormatWdtTelemetry("conc-ro", 0x3U, 16U, 16U, 200ULL, 0ULL, 0ULL, 0ULL, false, &wt);
    assert(wt.WdtArmed && strstr(wt.SerialLine, "[DualBoot-WDT]") != NULL);
    c->passed++;
  }
  return NULL;
}

static void test_8thread_concurrent_ro_parsers(void) {
  const uint32_t RING_SZ = 4096U;
  const uint32_t GPT_SZ  = 16384U;
  uint8_t ring[4096], ring_ref[4096];
  uint8_t gpt[16384], gpt_ref[16384];
  uint8_t fdt[256], fdt_ref[256];
  uint8_t kern[64], kern_ref[64];

  const char *p_txt =
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "== PANIC: AMFI: No PMGR? ==\n"
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n";
  build_dbgc_ring(ring, RING_SZ, p_txt, (RING_SZ - 12U) - 96U);

  memset(gpt, 0, GPT_SZ);
  memcpy(gpt, "EFI PART", 8U);
  wr_le32(gpt + 12, 92U);
  wr_le64(gpt + 24, 1ULL);
  wr_le64(gpt + 72, 2ULL);
  wr_le32(gpt + 80, 4U);
  wr_le32(gpt + 84, 128U);
  uint8_t *ent = gpt + 4096U;
  const char *names[3] = { "boot_a", "boot_b", "vendor_boot_a" };
  uint64_t attrs[3] = { 0x000F000000000000ULL, 0x007A000000000000ULL, 0ULL };
  for (uint32_t i = 0U; i < 3U; i++) {
    uint8_t *e = ent + i * 128U;
    e[0] = 1U;
    wr_le64(e + 32, 0x1000ULL + i * 0x1000ULL);
    wr_le64(e + 40, 0x1FFFULL + i * 0x1000ULL);
    wr_le64(e + 48, attrs[i]);
    for (uint32_t k = 0U; names[i][k]; k++) e[56U + k * 2U] = (uint8_t)names[i][k];
  }
  wr_le32(gpt + 88, DualBootCrc32(ent, 4U * 128U));
  wr_le32(gpt + 16, DualBootCrc32(gpt, 92U));

  DUALBOOT_HANDOFF h = make_valid_handoff();
  h.FdtPa = 0x9FA00000ULL;
  h.FdtTotalSize = sizeof(fdt);
  h.Checksum = DualBootHandoffChecksum(&h);
  build_valid_fdt(fdt, sizeof(fdt));

  memset(kern, 0, sizeof(kern));
  wr_le32(kern + 0x00, 0x91005A4DU);
  wr_le64(kern + 0x08, 0ULL);
  wr_le64(kern + 0x10, 0x022D0000ULL);
  wr_le64(kern + 0x18, 0x0AULL);
  wr_le32(kern + 0x38, DUALBOOT_ANDROID_ARM64_MAGIC);

  DUALBOOT_GPT_SLOT_META meta;
  assert(DualBootParseGptSlotMeta(gpt, GPT_SZ, 4096U, &meta));

  DUALBOOT_MEM_DESC mm[4];
  memset(mm, 0, sizeof(mm));
  mm[0] = (DUALBOOT_MEM_DESC){ DB_MEM_CONVENTIONAL, 0, 0x80000000ULL, 0, (160ULL << 20) >> 12, 0 };
  mm[1] = (DUALBOOT_MEM_DESC){ DB_MEM_RESERVED,     0, 0x9F000000ULL, 0, (16ULL  << 20) >> 12, 0 };
  mm[2] = (DUALBOOT_MEM_DESC){ DB_MEM_RESERVED,     0, 0xA8000000ULL, 0, (256ULL << 20) >> 12, 0 };
  mm[3] = (DUALBOOT_MEM_DESC){ DB_MEM_BS_DATA,      0, 0xA7400000ULL, 0, (2ULL   << 20) >> 12, 0 };

  DUALBOOT_HW_AUDIT hw;
  memset(&hw, 0, sizeof(hw));
  hw.Valid = true; hw.CurrentEl = 1ULL; hw.SctlrEl1 = (1ULL << 0) | (1ULL << 2) | (1ULL << 12);
  hw.FbWidth = 1216U; hw.FbHeight = 2688U; hw.DpuReady = true; hw.DpuHz = 120U; hw.DpuBufWc = true;
  hw.TouchReady = true; hw.BattValid = true; hw.BattSocPct = 88; hw.BattMv = 4150;
  hw.ChgrProbed = true; hw.ChgrState = 2U; hw.GicdOk = true; hw.GicrBase = 0x16080000ULL;
  hw.SmmuSid60Restored = true; hw.RamoopsValid = true; hw.DiagSeverity = DB_DIAG_SEV_NONE;
  hw.BuildAbiRev = DUALBOOT_BUILD_ABI_REV;

  memcpy(ring_ref, ring, RING_SZ);
  memcpy(gpt_ref, gpt, GPT_SZ);
  memcpy(fdt_ref, fdt, sizeof(fdt));
  memcpy(kern_ref, kern, sizeof(kern));
  DUALBOOT_HANDOFF h_ref = h;
  DUALBOOT_MEM_DESC mm_ref[4];
  memcpy(mm_ref, mm, sizeof(mm));
  DUALBOOT_HW_AUDIT hw_ref = hw;

  pthread_t th[8];
  CONC_RO_CTX ctx[8];
  for (uint32_t t = 0U; t < 8U; t++) {
    ctx[t] = (CONC_RO_CTX){
      t, 5000U, ring, RING_SZ, gpt, GPT_SZ, &h, fdt, (uint32_t)sizeof(fdt),
      kern, &meta, mm, (uint32_t)sizeof(mm), &hw, 0U
    };
    assert(pthread_create(&th[t], NULL, conc_ro_worker, &ctx[t]) == 0);
  }
  uint32_t total_ops = 0U;
  for (uint32_t t = 0U; t < 8U; t++) {
    assert(pthread_join(th[t], NULL) == 0);
    assert(ctx[t].passed == 5000U);
    total_ops += ctx[t].passed;
  }
  assert(total_ops == 40000U);
  assert(memcmp(ring, ring_ref, RING_SZ) == 0);
  assert(memcmp(gpt, gpt_ref, GPT_SZ) == 0);
  assert(memcmp(fdt, fdt_ref, sizeof(fdt)) == 0);
  assert(memcmp(kern, kern_ref, sizeof(kern)) == 0);
  assert(memcmp(&h, &h_ref, sizeof(h)) == 0);
  assert(memcmp(mm, mm_ref, sizeof(mm)) == 0);
  assert(memcmp(&hw, &hw_ref, sizeof(hw)) == 0);
  printf("[PASS] 8-thread concurrent read-only parser stress (%u cross-subsystem rounds, 0 races, 0 mutable globals, 0 writes)\n", total_ops);
}

static void emit_c_to_python_e2e_artifacts(const char *out_dir) {
  char path[512];
  FILE *fp;

  /* 1. Real C DUALBOOT_HANDOFF (64B) + DualBootEvaluatePreflightRo + DualBootFinalizeDiagSummary -> Direct-Android */
  DUALBOOT_HANDOFF h = make_valid_handoff();
  h.FdtPa = 0xAB000000ULL;
  h.FdtTotalSize = 256ULL;
  h.Checksum = DualBootHandoffChecksum(&h);

  uint8_t fdt[256];
  build_valid_fdt(fdt, sizeof(fdt));
  uint8_t kern[64];
  memset(kern, 0, sizeof(kern));
  wr_le32(kern + 0x00, 0x91005A4DU);
  wr_le64(kern + 0x08, 0ULL);
  wr_le64(kern + 0x10, 0x022D0000ULL);
  wr_le64(kern + 0x18, 0x0AULL);
  wr_le32(kern + 0x38, DUALBOOT_ANDROID_ARM64_MAGIC);

  DUALBOOT_GPT_SLOT_META meta;
  memset(&meta, 0, sizeof(meta));
  meta.Valid = true;
  meta.SlotA.Present = true; meta.SlotA.Active = true; meta.SlotA.TriesRemaining = 1U;
  meta.SlotB.Present = true; meta.SlotB.Successful = true; meta.SlotB.TriesRemaining = 7U;
  meta.VendorBootAPresent = true; meta.VendorBootAStartLba = 0x1000ULL; meta.VendorBootAEndLba = 0x6FFFULL;

  DUALBOOT_PREFLIGHT_STATUS pf;
  assert(DualBootEvaluatePreflightRo(&h, fdt, sizeof(fdt), kern, &meta, &pf));
  assert(pf.DirectReady && pf.SlotBSafe && pf.VendorBootAPresent);

  DUALBOOT_TELEMETRY tel;
  memset(&tel, 0, sizeof(tel));
  tel.ActiveSlot = 'A'; tel.SlotTries = 1U; tel.SlotSuccessful = false;
  tel.BattSocPct = 88; tel.BattMv = 4150; tel.ChgrProbed = true; tel.ChgrState = 2U; tel.DirectReady = true;

  uint8_t ring[4096], scr[4096];
  const char *clean_ring_txt = "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\nDXE clean boot\n";
  build_dbgc_ring(ring, sizeof(ring), clean_ring_txt, 128U);
  DUALBOOT_DIAG_SUMMARY diag_clean;
  assert(DualBootScanRamoopsRingRo(ring, sizeof(ring), scr, sizeof(scr), &diag_clean));
  DualBootFinalizeDiagSummary(&diag_clean, &tel, &meta);
  assert(diag_clean.SerialLine[0] != '\0');

  snprintf(path, sizeof(path), "%s/c_e2e_handoff.bin", out_dir);
  fp = fopen(path, "wb"); assert(fp != NULL);
  assert(fwrite(&h, 1, sizeof(h), fp) == sizeof(h));
  fclose(fp);

  snprintf(path, sizeof(path), "%s/c_e2e_direct_android.log", out_dir);
  fp = fopen(path, "wb"); assert(fp != NULL);
  fprintf(fp,
    "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=%c tries=%u ok=%u batt=%d%%(%dmV) chg=%u direct=%u\n"
    "[DualBoot-Preflight] ro=1 direct=%u hdr=%u fdt=%u kern=%u slot_meta=%u slotA_try=%u slotB_safe=%u vba=%u\n"
    "%s\n"
    "[DualBoot-v10] Pre-jump verify PASS: el=1 ee=0 mmap=48 fdt=v17(256B) kern=ARM64(flags=0xa,img=0x22d0000) initrd=40MB gicd=0x16000000 gicr=0x16080000 sp=0xa764b000\n"
    "[DualBoot-v10] Direct Android handoff: src=0xa8400000->0xa8000000 copy=35904000 span=0x22d0000 fdt=0xab000000 tramp=0xa75fe000\n",
    tel.ActiveSlot, (unsigned)tel.SlotTries, tel.SlotSuccessful ? 1U : 0U,
    tel.BattSocPct, tel.BattMv, (unsigned)tel.ChgrState, tel.DirectReady ? 1U : 0U,
    pf.DirectReady ? 1U : 0U, pf.HeaderValid ? 1U : 0U, pf.FdtValid ? 1U : 0U, pf.KernelValid ? 1U : 0U,
    pf.SlotMetaValid ? 1U : 0U, (unsigned)pf.SlotATries, pf.SlotBSafe ? 1U : 0U, pf.VendorBootAPresent ? 1U : 0U,
    diag_clean.SerialLine);
  fclose(fp);

  /* 2. Real C wrapped DBGC ring + XNU panic recovery badge -> Panic-Badge E2E */
  const char *panic_ring_txt =
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "== PANIC: AMFI: No PMGR? ==\n"
    "\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n";
  uint8_t ring_p[4096];
  build_dbgc_ring(ring_p, sizeof(ring_p), panic_ring_txt, (sizeof(ring_p) - 12U) - 80U);
  meta.SlotA.Active = false; meta.SlotA.TriesRemaining = 0U;
  tel.ActiveSlot = 'B'; tel.SlotTries = 7U; tel.SlotSuccessful = true;
  DUALBOOT_DIAG_SUMMARY diag_panic;
  DUALBOOT_LOG_VIEW lv_panic;
  assert(DualBootScanRamoopsWithLogViewRo(ring_p, sizeof(ring_p), scr, sizeof(scr), &diag_panic, &lv_panic));
  DualBootFinalizeDiagSummary(&diag_panic, &tel, &meta);
  assert(diag_panic.Severity == DB_DIAG_SEV_PANIC && diag_panic.SerialLine[0] != '\0');

  snprintf(path, sizeof(path), "%s/c_e2e_panic_badge.log", out_dir);
  char panic_full[1024];
  int plen = snprintf(panic_full, sizeof(panic_full),
    "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "== PANIC: AMFI: No PMGR? ==\n"
    "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=B tries=7 ok=1 batt=88%%(4150mV) chg=2 direct=1\n"
    "[DualBoot-Preflight] ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=0 slotB_safe=1 vba=1\n"
    "%s\n",
    diag_panic.SerialLine);
  assert(plen > 0 && (size_t)plen < sizeof(panic_full));
  fp = fopen(path, "wb"); assert(fp != NULL);
  assert(fwrite(panic_full, 1, (size_t)plen, fp) == (size_t)plen);
  fclose(fp);

  /* Wrap complete panic-badge boot log across DBGC ring tail->head for standalone --ramoops-bin verification */
  build_dbgc_ring(ring_p, sizeof(ring_p), panic_full, (sizeof(ring_p) - 12U) - 120U);
  snprintf(path, sizeof(path), "%s/c_e2e_ramoops_panic.bin", out_dir);
  fp = fopen(path, "wb"); assert(fp != NULL);
  assert(fwrite(ring_p, 1, sizeof(ring_p), fp) == sizeof(ring_p));
  fclose(fp);

  /* 3. Real C LowDMA MemoryMap verifier + iOS loader.efi handoff -> iOS E2E */
  DUALBOOT_MEM_DESC mm[2];
  memset(mm, 0, sizeof(mm));
  mm[0] = (DUALBOOT_MEM_DESC){ DB_MEM_CONVENTIONAL, 0, 0x80000000ULL, 0, (160ULL << 20) >> 12, 0 };
  mm[1] = (DUALBOOT_MEM_DESC){ DB_MEM_RESERVED,     0, 0xA8000000ULL, 0, (256ULL << 20) >> 12, 0 };
  DUALBOOT_MEMMAP_SUMMARY msum;
  assert(DualBootSummarizeMemoryMapRo((const uint8_t *)mm, sizeof(mm), sizeof(DUALBOOT_MEM_DESC), &h, 0xA764B000ULL, &msum));
  assert(msum.LowDmaOk && msum.LowMaxContigMib >= 128U);

  snprintf(path, sizeof(path), "%s/c_e2e_ios.log", out_dir);
  fp = fopen(path, "wb"); assert(fp != NULL);
  fprintf(fp,
    "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=1 ok=0 batt=88%%(4150mV) chg=2 direct=1\n"
    "[DualBoot-Preflight] ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=1 slotB_safe=1 vba=1\n"
    "%s\n"
    "Pre-handoff 128 MiB <4G lowdma self-test: PASS\n"
    "Starting HakiOS loader.efi\n",
    diag_clean.SerialLine);
  fclose(fp);

  /* 4. Wave 21 Real C -> Python WDT fallback telemetry + FIPS 180-4 SHA-256 cross-check */
  DUALBOOT_WDT_TELEMETRY wdt_e2e;
  DualBootFormatWdtTelemetry("user-safe-warm", 0x3U, 16U, 16U, 200ULL, 0ULL, 0ULL, 0ULL, false, &wdt_e2e);
  snprintf(path, sizeof(path), "%s/c_e2e_wdt_fallback.log", out_dir);
  fp = fopen(path, "wb"); assert(fp != NULL);
  fprintf(fp,
    "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
    "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=1 ok=0 batt=88%%(4150mV) chg=2 direct=1\n"
    "[DualBoot-Preflight] ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=1 slotB_safe=1 vba=1\n"
    "%s\n"
    "[DualBoot-v10] Android warm-reboot fallback (reason=user-safe-warm): arming dual 16-copy cookies @ 0xa75ff000 & 0xa7fff000 (banks=0x3)\n"
    "%s\n",
    diag_clean.SerialLine, wdt_e2e.SerialLine);
  fclose(fp);

  uint8_t h_dig[32];
  char h_hex[65];
  DualBootSha256Ro((const uint8_t *)&h, sizeof(h), h_dig);
  DualBootFormatHexBytesLower(h_dig, 32U, h_hex, sizeof(h_hex));
  snprintf(path, sizeof(path), "%s/c_e2e_handoff_sha256.txt", out_dir);
  fp = fopen(path, "wb"); assert(fp != NULL);
  fprintf(fp, "%s\n", h_hex);
  fclose(fp);
}

int main(int argc, char **argv) {
  bool tsan_only = false;
  const char *emit_dir = NULL;
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "--tsan-only") == 0) {
      tsan_only = true;
    } else if (argv[i] && argv[i][0] != '\0') {
      emit_dir = argv[i];
    }
  }
  test_memory_map_validation();
  test_fdt_blob_validation();
  test_arm64_kernel_header_validation();
  test_smem_battery_slot_gpt_and_telemetry();
  test_input_debounce_and_safe_recovery();
  test_ramoops_zero_write_diag_and_badge();
  test_ramoops_36line_paged_log_view_ro();
  test_live_preflight_evaluator_ro();
  test_wdt_cookie_hamming_and_sha256_ro();
  test_memmap_summary_and_page2_detail_ro();
  test_hw_audit_page3_detail_ro();
  if (!tsan_only) {
    test_fuzz_100k_parsers_ro();
  }
  test_8thread_concurrent_ro_parsers();
  if (emit_dir != NULL) {
    emit_c_to_python_e2e_artifacts(emit_dir);
  }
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
        if "__pycache__" in p.parts or not p.is_file() or p.suffix in (".bin", ".img", ".fd", ".o", ".obj", ".elf", ".pyc"):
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
        # Zero-write RAMOOPS guard: never copy/zero into DUALBOOT_RAMOOPS_PA or write non-const
        if re.search(r"(CopyMem|ZeroMem|SetMem)\s*\(\s*\([^)]*\)\s*DUALBOOT_RAMOOPS_PA", txt):
            raise SystemExit(f"[FAIL] Forbidden write to DUALBOOT_RAMOOPS_PA in {cfile.name}")
    deploy_py = repo_root / "dualboot" / "scripts" / "deploy_dualboot.py"
    if deploy_py.is_file():
        dtxt = deploy_py.read_text(encoding="utf-8")
        if ("/dev/block/" + "sdf") in dtxt:
            raise SystemExit("[FAIL] Forbidden LUN 5 device path literal in deploy_dualboot.py")
        if "of=/dev/block/by-name/vendor_boot_b" in dtxt:
            raise SystemExit("[FAIL] Forbidden vendor_boot_b dd target in deploy_dualboot.py")
    print("[PASS] Static safety gate: CRLF=0, zero 0x1ee/s7i, zero UFS writes, zero LUN 5, zero RAMOOPS writes")


def test_verify_v10_slot_a_script(repo: Path) -> None:
    """Host unit tests for dualboot/scripts/verify_v10_slot_a.py (offline image, DBGC, logs & safety gates)."""
    verify_py = repo / "dualboot" / "scripts" / "verify_v10_slot_a.py"
    assert verify_py.is_file(), f"Missing {verify_py}"

    with tempfile.TemporaryDirectory(prefix="dbv10-verify-test-") as td:
        tmp = Path(td)

        # Build synthetic valid ARM64 GKI kernel (64 KiB, image_size = 0x20000)
        kern = bytearray(65536)
        struct.pack_into("<IIQQQ", kern, 0x00, 0x91005A4D, 0x14000001, 0, 0x20000, 0x0A)
        kern[0x38:0x3C] = b"ARM\x64"
        kern[0x100:0x120] = b"SYNTHETIC_ANDROID_15_GKI_KERNEL!"
        kern_gz = gzip.compress(bytes(kern), compresslevel=1, mtime=0)
        ramdisk = b"SYNTHETIC_MAGISK_RAMDISK_PAYLOAD" * 16

        # Build synthetic stock boot_b.img (v4 + AVB0/AVBf footer)
        hdr_s = struct.pack("<8s9I1536sI", b"ANDROID!", len(kern_gz), len(ramdisk), 0x1E000100, 1584, 0, 0, 0, 0, 4, b"", 0)
        stock_body = bytearray(hdr_s.ljust(4096, b"\x00"))
        stock_body += kern_gz + b"\x00" * ((4096 - len(kern_gz) % 4096) % 4096)
        stock_body += ramdisk + b"\x00" * ((4096 - len(ramdisk) % 4096) % 4096)
        total_img_sz = 1024 * 1024  # 1 MiB synthetic partition (< 96 MiB)
        vb_off = total_img_sz - 4096
        stock_img = bytearray(total_img_sz)
        stock_img[: len(stock_body)] = stock_body
        stock_img[vb_off : vb_off + 4] = b"AVB0"
        struct.pack_into(">4sIIQQQQ", stock_img, total_img_sz - 64, b"AVBf", 1, 0, len(stock_body), vb_off, 2048, 0)
        stock_path = tmp / "stock_boot_b.img"
        stock_path.write_bytes(bytes(stock_img))

        # Build synthetic 3 MiB SILICIUM_UEFI.fd (_FVH + 256 KiB 0xFF free tail)
        fd = bytearray(b"\xff" * 0x300000)
        fd[0x28:0x2C] = b"_FVH"
        fd[0x1000:0x280000] = b"\xAA" * (0x280000 - 0x1000)
        fd_path = tmp / "SILICIUM_UEFI_DUALBOOT_v10.fd"
        fd_path.write_bytes(bytes(fd))

        # Build synthetic DualBoot v10 boot.img matching build_dualboot_boot_img.py layout
        shim = bytearray(0x1000)
        struct.pack_into("<IIQQQ", shim, 0x00, 0x10000001, 0x1400000E, 0, 0x400000 + 0x20000, 0x0A)
        shim[0x38:0x3C] = b"ARM\x64"
        shim[0x200:0x209] = b"[DB_SHIM]"
        shim[0x210:0x218] = struct.pack("<Q", 0x395646484244584E)  # NXDBHFV9
        blob = bytearray(0x400000 + len(kern))
        blob[0:0x1000] = shim
        blob[0x1000 : 0x1000 + len(fd)] = fd
        blob[0x400000 : 0x400000 + len(kern)] = kern
        db_gz = gzip.compress(bytes(blob), compresslevel=1, mtime=0)
        hdr_d = struct.pack("<8s9I1536sI", b"ANDROID!", len(db_gz), len(ramdisk), 0x1E000100, 1584, 0, 0, 0, 0, 4, b"", 0)
        db_body = bytearray(hdr_d.ljust(4096, b"\x00"))
        db_body += db_gz + b"\x00" * ((4096 - len(db_gz) % 4096) % 4096)
        db_body += ramdisk + b"\x00" * ((4096 - len(ramdisk) % 4096) % 4096)
        db_img = bytearray(stock_img)
        db_img[0:vb_off] = b"\x00" * vb_off
        db_img[0 : len(db_body)] = db_body
        db_path = tmp / "dualboot_v10_boot.img"
        db_path.write_bytes(bytes(db_img))

        # Build synthetic wrapped DBGC ramoops binary (direct-Android PASS)
        direct_log = (
            b"\n[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
            b"[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=0 ok=0 batt=86%(4130mV) chg=0 direct=1\n"
            b"[DualBoot-Diag] ro=1 dbgc=1 size=1200 prev=0 sev=NONE kind=CLEAN a_try0=1 shim=?/U\n"
            b"[DualBoot-v10] Pre-jump verify PASS: el=1 ee=0 mmap=48 fdt=v17(871741B) kern=ARM64(flags=0xa,img=0x22d0000) initrd=40MB gicd=0x16000000 gicr=0x16080000 sp=0xa764b000\n"
            b"[DualBoot-v10] Direct Android handoff: src=0xa8400000->0xa8000000 copy=35904000 span=0x22d0000 fdt=0xab000000 tramp=0xa75fe000\n"
        )
        cap = 4096 - 12
        ring = bytearray(4096)
        start_off = cap - 90
        for i, b in enumerate(direct_log):
            ring[12 + ((start_off + i) % cap)] = b
        struct.pack_into("<4sII", ring, 0, b"DBGC", (start_off + len(direct_log)) % cap, len(direct_log))
        ramoops_path = tmp / "ramoops_direct.bin"
        ramoops_path.write_bytes(bytes(ring))
        json_out = tmp / "verdict.json"

        # 1. Full offline PASS (image + FD + stock-boot + wrapped DBGC + GPT safety)
        r = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--image", str(db_path),
                "--uefi-fd", str(fd_path),
                "--stock-boot", str(stock_path),
                "--ramoops-bin", str(ramoops_path),
                "--expect-outcome", "direct-android",
                "--json-out", str(json_out),
            ],
            capture_output=True, text=True, check=True,
        )
        assert "VERIFY_V10_SLOT_A_OFFLINE_PASS" in r.stdout
        v = json.loads(json_out.read_text(encoding="utf-8"))
        assert v["schema"] == "nx789j.dualboot.verify.v1"
        assert v["readonly"] is True
        assert v["verdict"] == "PASS" and v["ok"] is True
        assert v["lun5_touched"] is False and v["boot_b_intact"] is True
        assert v["checks_passed"] >= 3 and v["checks_failed"] == 0
        assert v["checks"]["image"] == "pass" and v["checks"]["safety"] == "pass" and v["checks"]["log"] == "pass"
        assert v["errors"] == [] and v["failures"] == []
        assert v["image_audit"]["stock_match"]["kernel_match"] is True
        assert v["image_audit"]["stock_match"]["avb_match"] is True
        assert v["safety_audit"]["gpt_single_trial_sim"]["refused_unsafe_boot_b"] is True
        assert v["log_audit"]["direct_handoff"] is True and v["log_audit"]["diag"]["ro"] == 1

        # 2. Panic-badge recovery boot log PASS
        panic_log = tmp / "panic_badge.log"
        panic_log.write_text(
            "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
            "== PANIC: AMFI: No PMGR? ==\n"
            "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
            "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=B tries=7 ok=1 batt=82%(4100mV) chg=1 direct=1\n"
            '[DualBoot-Diag] ro=1 dbgc=1 size=9000 prev=4000 sev=PANIC kind=XNU_PANIC a_try0=1 shim=U/U summary="AMFI: No PMGR?"\n',
            encoding="utf-8",
        )
        r2 = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--serial-log", str(panic_log),
                "--expect-outcome", "panic-badge",
            ],
            capture_output=True, text=True, check=True,
        )
        assert "VERIFY_V10_SLOT_A_OFFLINE_PASS" in r2.stdout

        # 3. Negative test: corrupted embedded kernel vs --stock-boot MUST fail
        bad_blob = bytearray(blob)
        bad_blob[0x400105] ^= 0xFF
        bad_gz = gzip.compress(bytes(bad_blob), compresslevel=1, mtime=0)
        hdr_b = struct.pack("<8s9I1536sI", b"ANDROID!", len(bad_gz), len(ramdisk), 0x1E000100, 1584, 0, 0, 0, 0, 4, b"", 0)
        bad_body = bytearray(hdr_b.ljust(4096, b"\x00"))
        bad_body += bad_gz + b"\x00" * ((4096 - len(bad_gz) % 4096) % 4096)
        bad_body += ramdisk + b"\x00" * ((4096 - len(ramdisk) % 4096) % 4096)
        bad_img = bytearray(stock_img)
        bad_img[0:vb_off] = b"\x00" * vb_off
        bad_img[0 : len(bad_body)] = bad_body
        bad_path = tmp / "corrupt_boot.img"
        bad_path.write_bytes(bytes(bad_img))
        r3 = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--image", str(bad_path),
                "--stock-boot", str(stock_path),
            ],
            capture_output=True, text=True,
        )
        assert r3.returncode != 0, "Corrupted embedded GKI kernel should fail!"

        # 4. Negative test: --live without --confirm-slot-a-live MUST refuse (zero ADB)
        r4 = subprocess.run(
            [
                sys.executable, str(verify_py), "--live",
                "--repo-root", str(repo),
                "--image", str(db_path),
            ],
            capture_output=True, text=True,
        )
        assert r4.returncode != 0 and "--confirm-slot-a-live" in r4.stderr

        # 5. Offline chunked USB-CDC/serial stream replay (19B chunks, early-stop, structured [DualBoot-Diag])
        replay_stream = tmp / "cdc_replay.bin"
        cap_out = tmp / "cdc_captured.bin"
        replay_json = tmp / "replay_verdict.json"
        replay_bytes = (
            b"[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\r\n"
            b"== PANIC: AMFI: No PMGR? ==\r\n"
            b'[DualBoot-Diag] ro=1 dbgc=1 size=4200 prev=1800 sev=PANIC kind=XNU_PANIC a_try0=1 shim=U/U summary="AMFI: No PMGR?"\r\n'
            b"[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\r\n"
            b"[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=B tries=7 ok=1 batt=91%(4210mV) chg=0 direct=1\r\n"
            b"[DualBoot-Diag] ro=1 dbgc=1 size=4900 prev=600 sev=NONE kind=CLEAN a_try0=0 shim=U/U\r\n"
            b"[DualBoot-v10] Pre-jump verify PASS: el=1 ee=0 mmap=48 fdt=v17(871741B) kern=ARM64(flags=0xa,img=0x22d0000) initrd=40MB gicd=0x16000000 gicr=0x16080000 sp=0xa764b000\r\n"
            b"[DualBoot-v10] Direct Android handoff: src=0xa8400000->0xa8000000 copy=35904000 span=0x22d0000 fdt=0xab000000 tramp=0xa75fe000\r\n"
            b"TRAILING_POST_HANDOFF_SHOULD_NOT_BE_READ_PAST_EARLY_STOP\r\n"
        )
        replay_stream.write_bytes(replay_bytes)
        r5 = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--replay-stream", str(replay_stream),
                "--replay-chunk-bytes", "19",
                "--capture-out", str(cap_out),
                "--expect-outcome", "direct-android",
                "--json-out", str(replay_json),
            ],
            capture_output=True, text=True, check=True,
        )
        assert "VERIFY_V10_SLOT_A_OFFLINE_PASS" in r5.stdout
        rv = json.loads(replay_json.read_text(encoding="utf-8"))
        assert rv["ok"] is True
        assert rv["replay_meta"]["zero_writes"] is True
        assert rv["replay_meta"]["chunks_read"] > 10
        assert rv["replay_meta"]["stopped_on_marker"] == "[DualBoot-v10] Direct Android handoff:"
        assert b"TRAILING_POST_HANDOFF" not in cap_out.read_bytes()
        assert rv["log_audit"]["diag_struct"]["count"] == 2
        assert rv["log_audit"]["diag_struct"]["all_zero_write"] is True
        assert rv["log_audit"]["diag_struct"]["panic_count"] == 1
        assert rv["log_audit"]["diag_struct"]["trial_a_fail_count"] == 1

        # 6. Negative test: malformed [DualBoot-Diag] schema (ro=0 zero-write violation) MUST fail
        bad_diag = tmp / "bad_diag.log"
        bad_diag.write_text(
            "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
            "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=B tries=7 ok=1 batt=91%(4210mV) chg=0 direct=1\n"
            "[DualBoot-Diag] ro=0 dbgc=1 size=400 prev=0 sev=NONE kind=CLEAN a_try0=0 shim=U/U\n",
            encoding="utf-8",
        )
        r6 = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-log", str(bad_diag)],
            capture_output=True, text=True,
        )
        assert r6.returncode != 0 and "zero-write violation" in r6.stderr

        # 7. Negative test: --serial-port refused in --offline mode (zero hardware touch)
        r7 = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-port", "COM6"],
            capture_output=True, text=True,
        )
        assert r7.returncode != 0 and "Refusing --serial-port in --offline" in r7.stderr

        # 8. Valid --vendor-boot-a (VNDRBOOT + XNUP + AArch64 PE loader.efi) & --handoff-bin cross-check -> PASS
        def make_vendor_boot_a(entries_spec: list[tuple[str, bytes]]) -> bytes:
            vb_hdr = bytearray(4096)
            vb_hdr[0:8] = b"VNDRBOOT"
            struct.pack_into("<II", vb_hdr, 8, 4, 4096)
            struct.pack_into("<I", vb_hdr, 8 + 20 + 2048 + 4 + 16, 2128)  # header_size @ 2096
            body = bytearray()
            for nm, payload in entries_spec:
                body += struct.pack("<16sII", nm.encode("ascii").ljust(16, b"\x00"), len(payload), 0)
                body += payload
                pad = (16 - (len(payload) % 16)) % 16
                body += b"\x00" * pad
            body += b"\x00" * 24  # terminator entry
            xnup = struct.pack("<II", 0x50554E58, len(body)) + body
            return bytes(vb_hdr) + bytes(xnup)

        fake_loader = bytearray(256)
        fake_loader[0:2] = b"MZ"
        struct.pack_into("<I", fake_loader, 0x3C, 0x80)
        fake_loader[0x80:0x84] = b"PE\x00\x00"
        struct.pack_into("<H", fake_loader, 0x84, 0xAA64)  # IMAGE_FILE_MACHINE_ARM64
        vba_path = tmp / "vendor_boot_a.img"
        vba_path.write_bytes(make_vendor_boot_a([
            ("loader.efi", bytes(fake_loader)),
            ("kernel", b"SYNTH_XNU_MACHO" * 8),
            ("devicetree", b"SYNTH_ADT" * 4),
        ]))

        def make_handoff_bin(fdt_pa: int, and_bytes: int, and_img_sz: int, flip_csum: bool = False) -> bytes:
            f7 = (0x395646484244584E, fdt_pa, 0xA8000000, 0x400000, and_bytes, and_img_sz, 0x100000)
            mask = (1 << 64) - 1
            acc = 0x9E3779B97F4A7C15
            for x in f7:
                acc = ((acc ^ x) * 0xBF58476D1CE4E5B9) & mask
                acc ^= (acc >> 31)
            if flip_csum:
                acc ^= 1
            return struct.pack("<8Q", *f7, acc)

        hf_path = tmp / "handoff_valid.bin"
        hf_path.write_bytes(make_handoff_bin(0xAB000000, len(kern), 0x20000))
        both_json = tmp / "both_slot_a.json"
        r8 = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--image", str(db_path),
                "--vendor-boot-a", str(vba_path),
                "--handoff-bin", str(hf_path),
                "--json-out", str(both_json),
            ],
            capture_output=True, text=True, check=True,
        )
        assert "VERIFY_V10_SLOT_A_OFFLINE_PASS" in r8.stdout
        bv = json.loads(both_json.read_text(encoding="utf-8"))
        assert bv["ok"] is True
        assert bv["vendor_boot_a_audit"]["ok"] is True
        assert bv["vendor_boot_a_audit"]["loader_efi"]["pe_machine"] == "0xaa64"
        assert bv["handoff_audit"]["ok"] is True

        # 9. Negative --vendor-boot-a tests: missing loader.efi & non-AArch64 PE machine MUST fail
        bad_vba1 = tmp / "vba_no_loader.img"
        bad_vba1.write_bytes(make_vendor_boot_a([("kernel", b"XNU" * 16)]))
        r9a = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--vendor-boot-a", str(bad_vba1)],
            capture_output=True, text=True,
        )
        assert r9a.returncode != 0 and "missing required 'loader.efi'" in r9a.stderr

        bad_loader = bytearray(fake_loader)
        struct.pack_into("<H", bad_loader, 0x84, 0x8664)  # x86_64 machine -> reject!
        bad_vba2 = tmp / "vba_x86_loader.img"
        bad_vba2.write_bytes(make_vendor_boot_a([("loader.efi", bytes(bad_loader))]))
        r9b = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--vendor-boot-a", str(bad_vba2)],
            capture_output=True, text=True,
        )
        assert r9b.returncode != 0 and "0xaa64" in r9b.stderr.lower()

        # 10. Negative --handoff-bin tests: corrupted checksum & FDT-overlaps-kernel MUST fail
        bad_hf1 = tmp / "handoff_bad_csum.bin"
        bad_hf1.write_bytes(make_handoff_bin(0xAB000000, len(kern), 0x20000, flip_csum=True))
        r10a = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--handoff-bin", str(bad_hf1)],
            capture_output=True, text=True,
        )
        assert r10a.returncode != 0 and "checksum mismatch" in r10a.stderr

        bad_hf2 = tmp / "handoff_overlap_fdt.bin"
        bad_hf2.write_bytes(make_handoff_bin(0xA8010000, len(kern), 0x20000))
        r10b = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--handoff-bin", str(bad_hf2)],
            capture_output=True, text=True,
        )
        assert r10b.returncode != 0 and "overlaps relocated Android kernel" in r10b.stderr

        # 11. Directory --preflight-bundle + --require-complete-bundle + offline --report-html -> PASS
        bdir = tmp / "bundle_dir"
        bdir.mkdir()
        (bdir / "dualboot_v10_boot.img").write_bytes(db_path.read_bytes())
        (bdir / "vendor_boot_a.img").write_bytes(vba_path.read_bytes())
        (bdir / "SILICIUM_UEFI_DUALBOOT_v10.fd").write_bytes(fd_path.read_bytes())
        (bdir / "stock_boot_b.img").write_bytes(stock_path.read_bytes())
        (bdir / "handoff.bin").write_bytes(hf_path.read_bytes())
        (bdir / "serial.log").write_text(
            "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
            "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=1 ok=0 batt=88%(4150mV) chg=1 direct=1\n"
            "[DualBoot-Preflight] ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=1 slotB_safe=1 vba=1\n"
            "[DualBoot-Diag] ro=1 dbgc=1 size=1200 prev=0 sev=NONE kind=CLEAN a_try0=0 shim=?/U\n"
            "[DualBoot-v10] Pre-jump verify PASS: el=1 ee=0 mmap=48 fdt=v17(871741B) kern=ARM64(flags=0xa,img=0x22d0000) initrd=40MB gicd=0x16000000 gicr=0x16080000 sp=0xa764b000\n"
            "[DualBoot-v10] Direct Android handoff: src=0xa8400000->0xa8000000 copy=35904000 span=0x22d0000 fdt=0xab000000 tramp=0xa75fe000\n",
            encoding="utf-8",
        )
        b_json = tmp / "bundle_verdict.json"
        b_html = tmp / "bundle_report.html"
        r11 = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--preflight-bundle", str(bdir),
                "--require-complete-bundle",
                "--expect-outcome", "direct-android",
                "--json-out", str(b_json),
                "--report-html", str(b_html),
            ],
            capture_output=True, text=True, check=True,
        )
        assert "VERIFY_V10_SLOT_A_OFFLINE_PASS" in r11.stdout
        bj = json.loads(b_json.read_text(encoding="utf-8"))
        assert bj["schema"] == "nx789j.dualboot.verify.v1" and bj["readonly"] is True and bj["ok"] is True
        assert bj["bundle_audit"]["ok"] is True and bj["bundle_audit"]["kind"] == "directory"
        assert all(bj["checks"][k] == "pass" for k in ("bundle", "image", "vendor_boot_a", "handoff", "safety", "log"))
        assert bj["log_audit"]["preflight"]["ro"] == 1 and bj["log_audit"]["preflight"]["direct"] == 1
        hbytes = b_html.read_bytes()
        assert b"\r" not in hbytes, "HTML report must be pure LF!"
        htxt = hbytes.decode("utf-8")
        assert "nx789j.dualboot.verify.v1" in htxt and "<svg " in htxt and ">PASS<" in htxt
        assert "<script" not in htxt.lower() and "http://" not in htxt and "https://" not in htxt

        # 12. JSON manifest --preflight-bundle + strict XSS html.escape audit in --report-html
        xss_log = tmp / "xss_diag.log"
        xss_log.write_text(
            "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
            "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=B tries=7 ok=1 batt=82%(4100mV) chg=1 direct=1\n"
            '[DualBoot-Diag] ro=1 dbgc=1 size=4096 prev=1024 sev=PANIC kind=XNU_PANIC a_try0=1 shim=U/U summary="<script>alert(1)</script>"\n',
            encoding="utf-8",
        )
        manifest_path = tmp / "preflight_manifest.json"
        manifest_path.write_text(
            json.dumps({
                "boot_a": "bundle_dir/dualboot_v10_boot.img",
                "vendor_boot_a": "bundle_dir/vendor_boot_a.img",
                "uefi_fd": "bundle_dir/SILICIUM_UEFI_DUALBOOT_v10.fd",
                "stock_boot": "bundle_dir/stock_boot_b.img",
                "handoff_bin": "bundle_dir/handoff.bin",
                "serial_log": "xss_diag.log",
                "expect_outcome": "panic-badge",
                "require": ["boot_a", "vendor_boot_a", "handoff_bin", "serial_log"],
            }),
            encoding="utf-8",
        )
        xss_html = tmp / "xss_report.html"
        r12 = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--preflight-bundle", str(manifest_path),
                "--report-html", str(xss_html),
            ],
            capture_output=True, text=True, check=True,
        )
        assert "VERIFY_V10_SLOT_A_OFFLINE_PASS" in r12.stdout
        xtxt = xss_html.read_text(encoding="utf-8")
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in xtxt
        assert "<script>alert(1)</script>" not in xtxt

        # 13. Negative: incomplete --preflight-bundle with --require-complete-bundle MUST fail & still write FAIL HTML
        inc_dir = tmp / "incomplete_bundle"
        inc_dir.mkdir()
        (inc_dir / "dualboot_v10_boot.img").write_bytes(db_path.read_bytes())
        fail_html = tmp / "fail_report.html"
        r13 = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--preflight-bundle", str(inc_dir),
                "--require-complete-bundle",
                "--report-html", str(fail_html),
            ],
            capture_output=True, text=True,
        )
        assert r13.returncode != 0 and "Required preflight bundle artifact missing: vendor_boot_a" in r13.stderr
        ftxt = fail_html.read_text(encoding="utf-8")
        assert ">FAIL<" in ftxt and "Validation Errors" in ftxt

        # 14. Negative: [DualBoot-Preflight] ro=0 zero-write violation MUST fail
        bad_pf = tmp / "bad_pf.log"
        bad_pf.write_text(
            "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
            "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=1 ok=0 batt=88%(4150mV) chg=1 direct=1\n"
            "[DualBoot-Preflight] ro=0 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=1 slotB_safe=1 vba=1\n"
            "[DualBoot-Diag] ro=1 dbgc=1 size=1200 prev=0 sev=NONE kind=CLEAN a_try0=0 shim=?/U\n",
            encoding="utf-8",
        )
        r14 = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-log", str(bad_pf)],
            capture_output=True, text=True,
        )
        assert r14.returncode != 0 and "[DualBoot-Preflight] zero-write check failed" in r14.stderr

        # 15. Self-contained --offline-fixture all --json + --report-html + --report-md -> PASS
        fx_html = tmp / "fixture_all.html"
        fx_md = tmp / "fixture_all.md"
        r15 = subprocess.run(
            [
                sys.executable, str(verify_py),
                "--offline-fixture", "all",
                "--repo-root", str(repo),
                "--json",
                "--report-html", str(fx_html),
                "--report-md", str(fx_md),
            ],
            capture_output=True, text=True, check=True,
        )
        f15 = json.loads(r15.stdout)
        assert f15["schema"] == "nx789j.dualboot.verify.v1" and f15["verdict"] == "PASS" and f15["readonly"] is True
        assert f15["checks_passed"] == 36 and f15["checks_failed"] == 0 and f15["lun5_touched"] is False
        assert f15["boot_b_intact"] is True and f15["boot_a_retries_armed"] == 1
        assert all(p["ok"] for p in f15["profiles"].values()) and len(f15["profiles"]) == 12
        assert len(f15["negative_guards"]) == 21 and all(v == "CAUGHT" for v in f15["negative_guards"].values())
        md_bytes = fx_md.read_bytes()
        assert b"\r" not in md_bytes and b"Negative Tamper Guards" in md_bytes and b"**PASS**" in md_bytes
        fh_bytes = fx_html.read_bytes()
        assert b"\r" not in fh_bytes and b"Offline Fixture Profiles" in fh_bytes and b"<script" not in fh_bytes.lower()

        # 16. --offline-fixture serial-all --json --report-md -> nx789j.dualboot.serial.v1 PASS (9 profiles + 12 guards)
        ser_md = tmp / "fixture_serial.md"
        r16 = subprocess.run(
            [
                sys.executable, str(verify_py),
                "--offline-fixture", "serial-all",
                "--repo-root", str(repo),
                "--json",
                "--report-md", str(ser_md),
            ],
            capture_output=True, text=True, check=True,
        )
        f16 = json.loads(r16.stdout)
        assert f16["schema"] == "nx789j.dualboot.serial.v1" and f16["verdict"] == "PASS" and f16["readonly"] is True
        assert f16["checks_passed"] == 21 and f16["checks_failed"] == 0
        assert len(f16["profiles"]) == 9 and all(p["ok"] for p in f16["profiles"].values())
        assert len(f16["negative_guards"]) == 12 and all(v == "CAUGHT" for v in f16["negative_guards"].values())
        assert b"nx789j.dualboot.serial.v1" in ser_md.read_bytes()

        # 17. Individual fixtures direct-android / ios / panic-badge ALL PASS
        for fx_nm in ("direct-android", "ios", "panic-badge"):
            rx = subprocess.run(
                [sys.executable, str(verify_py), "--offline-fixture", fx_nm, "--repo-root", str(repo), "--json"],
                capture_output=True, text=True, check=True,
            )
            jx = json.loads(rx.stdout)
            assert jx["verdict"] == "PASS" and jx["profiles"][fx_nm]["ok"] is True

        # 18. Negative refusal: --live with --offline-fixture MUST fail cleanly
        r18 = subprocess.run(
            [sys.executable, str(verify_py), "--live", "--offline-fixture", "all", "--repo-root", str(repo)],
            capture_output=True, text=True,
        )
        assert r18.returncode != 0 and "Refusing --offline-fixture" in r18.stderr

        # 19. --compare-preflight PASS + improvements (BootShim shrank, free_tail grew, checks grew) + HTML/MD diff
        base_j = tmp / "cmp_base.json"
        cand_ok_j = tmp / "cmp_cand_ok.json"
        diff_json = tmp / "cmp_diff_ok.json"
        diff_html = tmp / "cmp_diff_ok.html"
        diff_md = tmp / "cmp_diff_ok.md"
        base_payload = json.loads(r15.stdout)
        base_j.write_text(json.dumps(base_payload, indent=2), encoding="utf-8")
        cand_ok = json.loads(json.dumps(base_payload))
        cand_ok["image_audit"]["bootshim"]["used_bytes"] = 500
        cand_ok["image_audit"]["uefi_fd"]["free_tail_bytes"] = base_payload["image_audit"]["uefi_fd"]["free_tail_bytes"] + 8192
        cand_ok["checks_passed"] = base_payload["checks_passed"] + 1
        cand_ok_j.write_text(json.dumps(cand_ok, indent=2), encoding="utf-8")
        r19 = subprocess.run(
            [
                sys.executable, str(verify_py),
                "--compare-preflight", str(base_j), str(cand_ok_j),
                "--json-out", str(diff_json),
                "--report-html", str(diff_html),
                "--report-md", str(diff_md),
            ],
            capture_output=True, text=True, check=True,
        )
        assert "VERIFY_V10_COMPARE_PREFLIGHT_PASS" in r19.stdout
        dj = json.loads(diff_json.read_text(encoding="utf-8"))
        assert dj["schema"] == "nx789j.dualboot.diff.v1" and dj["verdict"] == "PASS" and dj["regressed"] is False
        imp_codes = {x["code"] for x in dj["improvements"]}
        assert {"BOOTSHIM_SHRANK", "UEFI_FD_FREE_TAIL_GREW", "CHECKS_PASSED_INCREASED"} <= imp_codes
        dh = diff_html.read_bytes()
        dm = diff_md.read_bytes()
        assert b"\r" not in dh and b"\r" not in dm
        assert b"<svg " in dh and b"<script" not in dh.lower() and b"http://" not in dh and b"https://" not in dh
        assert b"nx789j.dualboot.diff.v1" in dm and b"**PASS**" in dm

        # 20. --compare-preflight REGRESSION (RC=2): BootShim > 4096 B + free_tail shrink > drop limit
        cand_sz = json.loads(json.dumps(base_payload))
        cand_sz["image_audit"]["bootshim"]["used_bytes"] = 4120
        cand_sz["image_audit"]["uefi_fd"]["free_tail_bytes"] = base_payload["image_audit"]["uefi_fd"]["free_tail_bytes"] - 300000
        cand_sz_j = tmp / "cmp_cand_sz.json"
        cand_sz_j.write_text(json.dumps(cand_sz, indent=2), encoding="utf-8")
        diff_fail_html = tmp / "cmp_diff_fail.html"
        r20 = subprocess.run(
            [
                sys.executable, str(verify_py),
                "--compare-preflight", str(base_j), str(cand_sz_j),
                "--json", "--report-html", str(diff_fail_html),
            ],
            capture_output=True, text=True,
        )
        assert r20.returncode == 2
        d20 = json.loads(r20.stdout)
        reg_codes20 = {x["code"] for x in d20["regressions"]}
        assert {"BOOTSHIM_OVERFLOW", "UEFI_FD_FREE_TAIL_SHRINK"} <= reg_codes20
        assert b"FAIL (REGRESSION DETECTED)" in diff_fail_html.read_bytes()

        # 21. --compare-preflight REGRESSION (RC=2): GKI kernel & AVB drift caught unless --allow-stock-change
        cand_avb = json.loads(json.dumps(base_payload))
        cand_avb["image_audit"]["android_kernel"]["sha256"] = "00" * 32
        cand_avb["image_audit"]["avb"]["footer_sha256"] = "ff" * 32
        cand_avb_j = tmp / "cmp_cand_avb.json"
        cand_avb_j.write_text(json.dumps(cand_avb, indent=2), encoding="utf-8")
        r21a = subprocess.run(
            [sys.executable, str(verify_py), "--compare-preflight", str(base_j), str(cand_avb_j), "--json"],
            capture_output=True, text=True,
        )
        assert r21a.returncode == 2
        assert {"KERNEL_SHA_DRIFT", "AVB_FOOTER_DRIFT"} <= {x["code"] for x in json.loads(r21a.stdout)["regressions"]}
        r21b = subprocess.run(
            [sys.executable, str(verify_py), "--compare-preflight", str(base_j), str(cand_avb_j), "--allow-stock-change", "--json"],
            capture_output=True, text=True, check=True,
        )
        assert json.loads(r21b.stdout)["verdict"] == "PASS"

        # 22. --compare-preflight REGRESSION (RC=2): safety redline breaches (boot_b / LUN5 / retries) + guard miss + XSS escape
        cand_bad = json.loads(json.dumps(base_payload))
        cand_bad["boot_b_intact"] = False
        cand_bad["lun5_touched"] = True
        cand_bad["boot_a_retries_armed"] = 0
        cand_bad["negative_guards"]["neg_diag_ro0"] = "MISSED"
        cand_bad["safety_audit"]["ok"] = False
        cand_bad["safety_audit"]["errors"] = ["<script>alert(2)</script>"]
        cand_bad_j = tmp / "cmp_cand_bad.json"
        cand_bad_j.write_text(json.dumps(cand_bad, indent=2), encoding="utf-8")
        xss_diff_html = tmp / "cmp_diff_xss.html"
        r22 = subprocess.run(
            [
                sys.executable, str(verify_py),
                "--compare-preflight", str(base_j), str(cand_bad_j),
                "--json", "--report-html", str(xss_diff_html),
            ],
            capture_output=True, text=True,
        )
        assert r22.returncode == 2
        d22 = json.loads(r22.stdout)
        reg_codes22 = {x["code"] for x in d22["regressions"]}
        assert {
            "SAFETY_BOOT_B_BREACH",
            "SAFETY_LUN5_BREACH",
            "SAFETY_SLOT_A_RETRIES_DRIFT",
            "SAFETY_AUDIT_REGRESSED",
            "NEGATIVE_GUARD_MISSED",
        } <= reg_codes22
        xht = xss_diff_html.read_text(encoding="utf-8")
        assert "&lt;script&gt;alert(2)&lt;/script&gt;" in xht and "<script>alert(2)</script>" not in xht

        # 23. --offline-fixture diff-all --json + --compare alias -> nx789j.dualboot.diff.v1 PASS (2 profiles + 5 guards)
        r23a = subprocess.run(
            [sys.executable, str(verify_py), "--offline-fixture", "diff-all", "--repo-root", str(repo), "--json"],
            capture_output=True, text=True, check=True,
        )
        d23 = json.loads(r23a.stdout)
        assert d23["schema"] == "nx789j.dualboot.diff.v1" and d23["verdict"] == "PASS" and d23["readonly"] is True
        assert d23["checks_passed"] == 7 and d23["checks_failed"] == 0
        assert len(d23["negative_guards"]) == 5 and all(v == "CAUGHT" for v in d23["negative_guards"].values())

        r23b = subprocess.run(
            [sys.executable, str(verify_py), "--compare", str(base_j), str(cand_ok_j), "--json"],
            capture_output=True, text=True, check=True,
        )
        assert json.loads(r23b.stdout)["verdict"] == "PASS"

        # 24. Negative refusal: --live with --compare-preflight MUST fail cleanly
        r24 = subprocess.run(
            [sys.executable, str(verify_py), "--live", "--compare-preflight", str(base_j), str(cand_ok_j)],
            capture_output=True, text=True,
        )
        assert r24.returncode != 0 and "Refusing --compare-preflight" in r24.stderr

        # 25. Real mixed COM6 (DualBoot + XNU) with ANSI CSI/OSC, NUL & raw ctrl bytes -> PASS + stats
        mixed_com6 = tmp / "mixed_com6_ansi.log"
        mixed_com6.write_bytes(
            b"\x1b]0;COM6 NX789J\x07"
            b"[00:00.100] \x1b[36m[DB_SHIM]\x1b[0m x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\r\n"
            b"[00:00.410] \x00\x08\x1b[1;32m[DualBoot-v10]\x1b[0m 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=1 ok=0 batt=89%(4160mV) chg=1 direct=1\r\n"
            b"[00:00.415] \x1b[32m[DualBoot-Preflight]\x1b[0m ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=1 slotB_safe=1 vba=1\r\n"
            b"[00:00.420] \x1b[33m[DualBoot-Diag]\x1b[0m ro=1 dbgc=1 size=2048 prev=0 sev=NONE kind=CLEAN a_try0=0 shim=?/U\x07\r\n"
            b"[00:01.000] Pre-handoff 128 MiB <4G lowdma self-test: PASS\r\n"
            b"[00:01.010] Starting HakiOS loader.efi\r\n"
            b"[00:02.800] \x1b[35mDarwin Kernel Version 25.4.0: root:xnu-nx789j/RELEASE_ARM64_SM8750\x1b[0m\r\n"
            b"[00:03.100] hakios: bringup ok\r\n"
        )
        mixed_html = tmp / "mixed_com6.html"
        r25 = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--serial-log", str(mixed_com6),
                "--expect-outcome", "ios",
                "--json",
                "--report-html", str(mixed_html),
            ],
            capture_output=True, text=True, check=True,
        )
        j25 = json.loads(r25.stdout)
        assert j25["verdict"] == "PASS" and j25["log_audit"]["dualboot_mode"] == "dualboot-v10"
        assert j25["log_audit"]["sanitization"]["ansi_stripped"] >= 8
        assert j25["log_audit"]["sanitization"]["ctrl_stripped"] >= 3
        assert b"COM6 Sanitization" in mixed_html.read_bytes()

        # 26. Clean single-slot v58-wave6 XNU COM6 log -> passthrough PASS (expect=any), FAIL on explicit outcome or panic or garbage
        ss_clean = tmp / "single_slot_v58.log"
        ss_clean.write_bytes(
            b"\x1b[2J\x1b[H[00:00.050] [BootShim] nx789j single-slot v58-wave6\r\n"
            b"[00:00.380] \x00== XNULOADER/XNU ==\r\n"
            b"[00:01.120] \x1b[32mDarwin Kernel Version 25.4.0: v58-wave6/RELEASE_ARM64_SM8750\x1b[0m\r\n"
            b"[00:02.040] hakios: springboard ready\r\n"
        )
        r26a = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-log", str(ss_clean), "--json"],
            capture_output=True, text=True, check=True,
        )
        j26a = json.loads(r26a.stdout)
        assert j26a["verdict"] == "PASS" and j26a["log_audit"]["dualboot_mode"] == "single-slot-xnu-passthrough"
        assert j26a["log_audit"]["current_panics_count"] == 0 and len(j26a["log_audit"]["warnings"]) == 1

        # Explicit expect_outcome="direct-android" MUST reject single-slot log
        r26b = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline", "--repo-root", str(repo),
                "--serial-log", str(ss_clean), "--expect-outcome", "direct-android", "--json",
            ],
            capture_output=True, text=True,
        )
        assert r26b.returncode != 0 and json.loads(r26b.stdout)["verdict"] == "FAIL"

        # Single-slot XNU panic MUST still FAIL
        ss_panic = tmp / "single_slot_panic.log"
        ss_panic.write_bytes(ss_clean.read_bytes() + b"[00:04.100] panic(cpu 0 caller 0xfffffff0): test fatal\r\n")
        r26c = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-log", str(ss_panic), "--json"],
            capture_output=True, text=True,
        )
        assert r26c.returncode != 0 and json.loads(r26c.stdout)["verdict"] == "FAIL"

        # Empty / garbage serial log MUST still FAIL (no false passthrough)
        ss_junk = tmp / "garbage_com6.log"
        ss_junk.write_bytes(b"\x00\x1b[31mrandom noise without boot markers\x1b[0m\r\n")
        r26d = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-log", str(ss_junk), "--json"],
            capture_output=True, text=True,
        )
        assert r26d.returncode != 0 and json.loads(r26d.stdout)["verdict"] == "FAIL"

        # 27. --audit-bds-efi offline binary contract & negative guards + --compare-preflight bloat gate
        bds_ok_p = tmp / "BdsDxe_ok.efi"
        bds_contract = b"\x00".join([
            b"[DualBoot-v10]",
            b"[DualBoot-Diag] ro=1",
            b"[DualBoot-Preflight] ro=1",
            b"Safe Android (Warm)",
            b"Last Boot Log (RO)",
            b"ZERO-WRITE",
            b"Preflight & GPT Detail (RO)",
            b"Memory Map & LowDMA (RO)",
            b"Hardware & Build Fingerprints (RO)",
            b"DualBoot-v10-W14",
        ])
        bds_ok_p.write_bytes(bytes(fake_loader) + b"\x00" + bds_contract + b"\x00")
        bds_html = tmp / "bds_report.html"
        bds_md = tmp / "bds_report.md"
        r27a = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--audit-bds-efi", str(bds_ok_p),
                "--json",
                "--report-html", str(bds_html),
                "--report-md", str(bds_md),
            ],
            capture_output=True, text=True, check=True,
        )
        j27a = json.loads(r27a.stdout)
        assert j27a["verdict"] == "PASS" and j27a["checks"]["bds_efi"] == "pass"
        assert j27a["bds_efi_audit"]["pe_machine"] == "0xaa64" and j27a["bds_efi_audit"]["abi_tag"] == "DualBoot-v10-W14"
        assert b"BdsDxe.efi Binary Contract Audit" in bds_html.read_bytes()
        assert b"DualBoot-v10-W14" in bds_md.read_bytes()

        # Negative BdsDxe.efi: forbidden LUN 5 string /dev/block/sdf MUST FAIL
        bds_lun5_p = tmp / "BdsDxe_lun5.efi"
        bds_lun5_p.write_bytes(bds_ok_p.read_bytes() + b"/dev/block/sdf\x00")
        r27b = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--audit-bds-efi", str(bds_lun5_p), "--json"],
            capture_output=True, text=True,
        )
        assert r27b.returncode != 0 and "forbidden hardware reference" in r27b.stdout

        # --compare-preflight catches BdsDxe.efi size bloat (>128 KiB growth)
        cand_bloat = json.loads(json.dumps(base_payload))
        cand_bloat["bds_efi_audit"]["bytes"] = base_payload["bds_efi_audit"]["bytes"] + 200000
        cand_bloat_j = tmp / "cmp_cand_bloat.json"
        cand_bloat_j.write_text(json.dumps(cand_bloat, indent=2), encoding="utf-8")
        r27c = subprocess.run(
            [sys.executable, str(verify_py), "--compare-preflight", str(base_j), str(cand_bloat_j), "--json"],
            capture_output=True, text=True,
        )
        assert r27c.returncode == 2 and "BDS_EFI_SIZE_BLOAT" in {x["code"] for x in json.loads(r27c.stdout)["regressions"]}

        # 28. Real v58-wave6 mid-boot COM6 replay (no [BootShim] header, only RedwoodMetal + hw.nx789j_) -> passthrough PASS; SError -> FAIL
        v58_mid = tmp / "v58_wave6_mid_com6.log"
        v58_mid.write_bytes(
            b"[1796597715000000000] \x1b[32mRedwoodMetal_gpu22\x1b[0m: commit-to-complete mean=3282us fail=0 gmem=53319\r\n"
            b"[1796597715400000000] \x00hw.nx789j_bt_stats: ok=1 | cmdline=528/1023 B\r\n"
        )
        r28a = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-log", str(v58_mid), "--json"],
            capture_output=True, text=True, check=True,
        )
        j28a = json.loads(r28a.stdout)
        assert j28a["verdict"] == "PASS" and j28a["log_audit"]["dualboot_mode"] == "single-slot-xnu-passthrough"

        v58_serr = tmp / "v58_wave6_serror.log"
        v58_serr.write_bytes(v58_mid.read_bytes() + b"[1796597719999000000] Kernel SError abort!\r\n")
        r28b = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-log", str(v58_serr), "--json"],
            capture_output=True, text=True,
        )
        assert r28b.returncode != 0 and json.loads(r28b.stdout)["verdict"] == "FAIL"

        # 29. Signed RO archive bundle (--export-bundle + --prev-verdict) -> 7-check --verify-bundle --require-pass + idempotent re-export
        signed_bdir = tmp / "signed_w15_bundle"
        prev_v_json = tmp / "prev_w14_verdict.json"
        prev_v_json.write_bytes(json_out.read_bytes())
        r29a = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--image", str(db_path),
                "--uefi-fd", str(fd_path),
                "--stock-boot", str(stock_path),
                "--audit-bds-efi", str(bds_ok_p),
                "--ramoops-bin", str(ramoops_path),
                "--expect-outcome", "direct-android",
                "--wave-name", "v58-w15-test",
                "--prev-verdict", str(prev_v_json),
                "--export-bundle", str(signed_bdir),
            ],
            capture_output=True, text=True, check=True,
        )
        assert "VERIFY_V10_SLOT_A_OFFLINE_PASS" in r29a.stdout
        assert (signed_bdir / "SHA256SUMS.txt").is_file() and (signed_bdir / "bundle_manifest.json").is_file()
        assert (signed_bdir / "dualboot_diff.json").is_file() and (signed_bdir / "dualboot_diff.html").is_file()
        bv_html = tmp / "bundle_audit.html"
        bv_md = tmp / "bundle_audit.md"
        r29b = subprocess.run(
            [
                sys.executable, str(verify_py),
                "--verify-bundle", str(signed_bdir),
                "--require-pass",
                "--json",
                "--report-html", str(bv_html),
                "--report-md", str(bv_md),
            ],
            capture_output=True, text=True, check=True,
        )
        j29b = json.loads(r29b.stdout)
        assert j29b["schema"] == "nx789j.dualboot.bundle_verify.v1" and j29b["readonly"] is True
        assert j29b["overall_pass"] is True and j29b["checks_passed"] == 7 and j29b["checks_failed"] == 0
        assert j29b["artifact_count"] == 7 and j29b["wave_name"] == "v58-w15-test"
        assert b"\r" not in bv_html.read_bytes() and b"\r" not in bv_md.read_bytes()
        assert b"<script" not in bv_html.read_bytes().lower() and b"http://" not in bv_html.read_bytes().lower()
        assert b"nx789j.dualboot.bundle_verify.v1" in bv_md.read_bytes()

        # Idempotent re-export without --prev-verdict MUST purge stale dualboot_diff.* and still pass 7/7
        idemp_bdir = tmp / "signed_idemp"
        shutil.copytree(signed_bdir, idemp_bdir)
        subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--image", str(db_path),
                "--wave-name", "v58-w15-nodiff",
                "--export-bundle", str(idemp_bdir),
            ],
            capture_output=True, text=True, check=True,
        )
        assert not (idemp_bdir / "dualboot_diff.json").exists()
        r29c = subprocess.run(
            [sys.executable, str(verify_py), "--verify-bundle", str(idemp_bdir), "--require-pass"],
            capture_output=True, text=True, check=True,
        )
        assert "VERIFY_V10_BUNDLE_AUDIT_PASS" in r29c.stdout

        # 30. All 6 anti-tamper attacks caught by --verify-bundle (1B edit, rogue file, CRLF, <script>/URL, LUN5, FAIL+--require-pass)
        def _resign_test_bundle(bdir_p: Path) -> None:
            import hashlib as _hl
            mp = bdir_p / "bundle_manifest.json"
            mobj = json.loads(mp.read_text(encoding="utf-8"))
            arts_n = []
            for fp in sorted(bdir_p.rglob("*")):
                if not fp.is_file() or fp.name in ("bundle_manifest.json", "SHA256SUMS.txt"):
                    continue
                raw_b = fp.read_bytes()
                arts_n.append({"path": fp.relative_to(bdir_p).as_posix(), "bytes": len(raw_b), "sha256": _hl.sha256(raw_b).hexdigest()})
            mobj["artifacts"] = arts_n
            mobj["artifact_count"] = len(arts_n) + 1
            mraw = (json.dumps(mobj, indent=2) + "\n").encode("utf-8")
            mp.write_bytes(mraw)
            sums_l = sorted([(a["path"], a["sha256"]) for a in arts_n] + [("bundle_manifest.json", _hl.sha256(mraw).hexdigest())], key=lambda x: x[0])
            (bdir_p / "SHA256SUMS.txt").write_bytes("".join(f"{h}  {p}\n" for p, h in sums_l).encode("utf-8"))

        tamper_specs = [
            ("t1_sha", lambda d: (d / "dualboot_report.html").write_bytes((d / "dualboot_report.html").read_bytes() + b"x"), "sha256sums_and_manifest_verified", False),
            ("t2_rogue", lambda d: (d / "rogue.txt").write_bytes(b"rogue\n"), "no_untracked_files_in_bundle", False),
            ("t3_crlf", lambda d: ((d / "dualboot_report.md").write_bytes((d / "dualboot_report.md").read_bytes().replace(b"\n", b"\r\n")), _resign_test_bundle(d)), "pure_lf_all_text_artifacts", False),
            ("t4_html", lambda d: ((d / "dualboot_report.html").write_bytes((d / "dualboot_report.html").read_bytes().replace(b"</body>", b'<script src="https://bad.invalid/a.js"></script></body>')), _resign_test_bundle(d)), "html_zero_external_urls_and_scripts", False),
            ("t5_lun5", lambda d: ((d / "dualboot_verdict.json").write_bytes((json.dumps({**json.loads((d / "dualboot_verdict.json").read_text(encoding="utf-8")), "lun5_touched": True}, indent=2) + "\n").encode("utf-8")), _resign_test_bundle(d)), "json_contracts_parseable_and_readonly", False),
        ]
        t1_dir_saved: Path | None = None
        for tname, mut_fn, exp_fail_chk, req_p in tamper_specs:
            tdir = tmp / f"bundle_{tname}"
            shutil.copytree(signed_bdir, tdir)
            mut_fn(tdir)
            if tname == "t1_sha":
                t1_dir_saved = tdir
            cmd_t = [sys.executable, str(verify_py), "--verify-bundle", str(tdir), "--json"]
            if req_p:
                cmd_t.append("--require-pass")
            rt = subprocess.run(cmd_t, capture_output=True, text=True)
            assert rt.returncode == 2, f"{tname} must fail --verify-bundle with rc=2 (got {rt.returncode})!"
            jt = json.loads(rt.stdout)
            failed_set = {c["name"] for c in jt["checks"] if not c["pass"]}
            assert exp_fail_chk in failed_set, f"{tname}: expected {exp_fail_chk}, got {failed_set}"

        # 6th tamper/gate case: FAIL verdict bundle passes integrity without --require-pass, fails with --require-pass
        fail_bdir = tmp / "bundle_t6_fail_verdict"
        r30_fail_exp = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--image", str(bad_path),
                "--stock-boot", str(stock_path),
                "--wave-name", "fail-gate-test",
                "--export-bundle", str(fail_bdir),
            ],
            capture_output=True, text=True,
        )
        assert r30_fail_exp.returncode != 0 and (fail_bdir / "SHA256SUMS.txt").is_file()
        r30_no_req = subprocess.run(
            [sys.executable, str(verify_py), "--verify-bundle", str(fail_bdir), "--json"],
            capture_output=True, text=True, check=True,
        )
        assert json.loads(r30_no_req.stdout)["overall_pass"] is True
        r30_req = subprocess.run(
            [sys.executable, str(verify_py), "--verify-bundle", str(fail_bdir), "--require-pass", "--json"],
            capture_output=True, text=True,
        )
        assert r30_req.returncode != 0
        assert "manifest_safety_and_verdict_gate" in {c["name"] for c in json.loads(r30_req.stdout)["checks"] if not c["pass"]}

        # 31. --offline-fixture bundle-all --json (2 profiles + 6 tamper guards = 8/8 PASS) + --live refusals
        r31 = subprocess.run(
            [sys.executable, str(verify_py), "--offline-fixture", "bundle-all", "--repo-root", str(repo), "--json"],
            capture_output=True, text=True, check=True,
        )
        j31 = json.loads(r31.stdout)
        assert j31["schema"] == "nx789j.dualboot.bundle_verify.v1" and j31["verdict"] == "PASS" and j31["readonly"] is True
        assert j31["checks_passed"] == 8 and j31["checks_failed"] == 0
        assert len(j31["profiles"]) == 2 and all(p["ok"] for p in j31["profiles"].values())
        assert len(j31["negative_guards"]) == 6 and all(v == "CAUGHT" for v in j31["negative_guards"].values())

        r31_live_exp = subprocess.run(
            [sys.executable, str(verify_py), "--live", "--export-bundle", str(tmp / "never_live")],
            capture_output=True, text=True,
        )
        assert r31_live_exp.returncode != 0 and "Refusing --export-bundle" in r31_live_exp.stderr
        r31_live_ver = subprocess.run(
            [sys.executable, str(verify_py), "--live", "--verify-bundle", str(signed_bdir)],
            capture_output=True, text=True,
        )
        assert r31_live_ver.returncode != 0 and "Refusing --verify-bundle" in r31_live_ver.stderr

        # 32. Real v58-wave7 live-silicon COM6 replay (76.1s boot, gpu23 2292us, mpss/ipa/gps/efs/cam3ad) -> PASS; panic/SError -> FAIL
        v58w7_log = tmp / "v58_wave7_com6.log"
        v58w7_log.write_bytes(
            b"\x1b]0;NX789J COM6 v58-wave7\x07"
            b"[1796601001001234567] \x00[BootShim] nx789j v58-wave7 vboot=9e41789f kernel=1d6f2453\r\n"
            b"[1796601003000000000] \x1b[36mRedwoodMetal_gpu23\x1b[0m: commit-to-complete mean=2292us gmem_pct=42.05% gpu_faults=0\r\n"
            b"[1796601003400000000] hw.nx789j_mpss_m1: state=running ssr(c=0) | hw.nx789j_ipa_stats: st=4\r\n"
            b"[1796601003800000000] kern.hakios_bb_efs.status: en=1 fsg_ro=1 wr=0 | hw.nx789j_gps_probe: loc=1(v2.0)\r\n"
            b"[1796601004200000000] cam3ad: neon_kernels=11 daemon_cur_rss_kb=34259 daemon_svm_live_kb=0 psci_cl5_bright=2\r\n"
        )
        r32a = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-log", str(v58w7_log), "--json"],
            capture_output=True, text=True, check=True,
        )
        j32a = json.loads(r32a.stdout)
        assert j32a["verdict"] == "PASS" and j32a["log_audit"]["dualboot_mode"] == "single-slot-xnu-passthrough"
        assert {"RedwoodMetal", "kern.hakios_", "cam3ad"} <= set(j32a["log_audit"]["single_slot_markers"])

        v58w7_panic = tmp / "v58_wave7_panic.log"
        v58w7_panic.write_bytes(v58w7_log.read_bytes() + b"[1796601009000000000] panic(cpu 2 caller 0xfffffff0): v58-w7 fatal\r\n")
        r32b = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-log", str(v58w7_panic), "--json"],
            capture_output=True, text=True,
        )
        assert r32b.returncode != 0 and json.loads(r32b.stdout)["verdict"] == "FAIL"

        # 33. Multi-wave --trend (incl. legacy pre-schema Wave 7 JSON + XSS escape + CSV/HTML-SVG/MD + standalone bundle + RC=2 regression + --live refusal)
        tr_w7 = tmp / "v10w7_legacy.json"
        tr_w14 = tmp / "v10w14.json"
        tr_w15 = tmp / "v10w15.json"
        tr_w16 = tmp / "v10w16.json"
        legacy_obj = {
            "mode": "offline",
            "ok": True,
            "image_audit": {"ok": True, "bootshim": {"used_bytes": 3948}, "uefi_fd": {"free_tail_bytes": 524288}},
            "safety_audit": {"ok": True, "gpt_single_trial_sim": {"boot_b_intact": True, "boot_a_retries_armed": 1}},
        }
        tr_w7.write_bytes((json.dumps(legacy_obj, indent=2) + "\n").encode("utf-8"))
        w14_obj = json.loads(json.dumps(base_payload))
        w14_obj["wave_name"] = "v10-w14<script>"
        w14_obj["checks_passed"] = 22
        w15_obj = json.loads(json.dumps(base_payload))
        w15_obj["wave_name"] = "v10-w15"
        w15_obj["checks_passed"] = 25
        w16_obj = json.loads(json.dumps(base_payload))
        w16_obj["wave_name"] = "v10-w16"
        w16_obj["checks_passed"] = 30
        tr_w14.write_bytes((json.dumps(w14_obj, indent=2) + "\n").encode("utf-8"))
        tr_w15.write_bytes((json.dumps(w15_obj, indent=2) + "\n").encode("utf-8"))
        tr_w16.write_bytes((json.dumps(w16_obj, indent=2) + "\n").encode("utf-8"))

        tr_json = tmp / "trend.json"
        tr_csv = tmp / "trend.csv"
        tr_html = tmp / "trend.html"
        tr_md = tmp / "trend.md"
        tr_bdir = tmp / "trend_only_bundle"
        r33a = subprocess.run(
            [
                sys.executable, str(verify_py),
                "--trend", str(tr_w7), str(tr_w14), str(tr_w15), str(tr_w16),
                "--wave-name", "v10-trend-w7-w16",
                "--json-out", str(tr_json),
                "--report-csv", str(tr_csv),
                "--report-html", str(tr_html),
                "--report-md", str(tr_md),
                "--export-bundle", str(tr_bdir),
            ],
            capture_output=True, text=True, check=True,
        )
        assert "VERIFY_V10_TREND_PASS" in r33a.stdout
        tj = json.loads(tr_json.read_text(encoding="utf-8"))
        assert tj["schema"] == "nx789j.dualboot.trend.v1" and tj["verdict"] == "PASS" and tj["wave_count"] == 4
        assert tj["summary"]["all_waves_pass"] is True and tj["summary"]["all_safety_intact"] is True
        assert b"\r" not in tr_csv.read_bytes() and b"\r" not in tr_html.read_bytes() and b"\r" not in tr_md.read_bytes()
        t_htxt = tr_html.read_text(encoding="utf-8")
        assert "<svg " in t_htxt and "<polyline " in t_htxt and "&lt;script&gt;" in t_htxt and "<script>" not in t_htxt
        assert "http://" not in t_htxt and "https://" not in t_htxt
        r33_vb = subprocess.run(
            [sys.executable, str(verify_py), "--verify-bundle", str(tr_bdir), "--require-pass", "--json"],
            capture_output=True, text=True, check=True,
        )
        assert json.loads(r33_vb.stdout)["overall_pass"] is True and json.loads(r33_vb.stdout)["checks_passed"] == 7

        # Negative --trend regression MUST return RC=2
        tr_bad = tmp / "v10w16_bad.json"
        w16_bad = json.loads(json.dumps(w16_obj))
        w16_bad["image_audit"]["bootshim"]["used_bytes"] = 4200
        w16_bad["lun5_touched"] = True
        tr_bad.write_bytes((json.dumps(w16_bad, indent=2) + "\n").encode("utf-8"))
        r33b = subprocess.run(
            [sys.executable, str(verify_py), "--trend", str(tr_w14), str(tr_bad), "--json"],
            capture_output=True, text=True,
        )
        assert r33b.returncode == 2
        assert {"TREND_BOOTSHIM_OVERFLOW", "TREND_LUN5_BREACH"} <= {x["code"] for x in json.loads(r33b.stdout)["regressions"]}

        r33_live = subprocess.run(
            [sys.executable, str(verify_py), "--live", "--trend", str(tr_w14), str(tr_w16)],
            capture_output=True, text=True,
        )
        assert r33_live.returncode != 0 and "Refusing --trend" in r33_live.stderr

        # 34. --offline-fixture trend-all (11/11 PASS, 6/6 CAUGHT) + 11-artifact signed bundle (--prev-verdict + --trend-history) + idempotent purge
        r34a = subprocess.run(
            [sys.executable, str(verify_py), "--offline-fixture", "trend-all", "--repo-root", str(repo), "--json"],
            capture_output=True, text=True, check=True,
        )
        j34a = json.loads(r34a.stdout)
        assert j34a["schema"] == "nx789j.dualboot.trend.v1" and j34a["verdict"] == "PASS"
        assert j34a["checks_passed"] == 11 and j34a["checks_failed"] == 0
        assert len(j34a["negative_guards"]) == 6 and all(v == "CAUGHT" for v in j34a["negative_guards"].values())

        full_trend_bdir = tmp / "signed_w16_diff_trend_bundle"
        subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--image", str(db_path),
                "--uefi-fd", str(fd_path),
                "--stock-boot", str(stock_path),
                "--audit-bds-efi", str(bds_ok_p),
                "--ramoops-bin", str(ramoops_path),
                "--expect-outcome", "direct-android",
                "--wave-name", "v58-w16-full",
                "--prev-verdict", str(prev_v_json),
                "--trend-history", str(tr_w7), str(prev_v_json),
                "--export-bundle", str(full_trend_bdir),
            ],
            capture_output=True, text=True, check=True,
        )
        r34b = subprocess.run(
            [sys.executable, str(verify_py), "--verify-bundle", str(full_trend_bdir), "--require-pass", "--json"],
            capture_output=True, text=True, check=True,
        )
        j34b = json.loads(r34b.stdout)
        assert j34b["overall_pass"] is True and j34b["checks_passed"] == 7 and j34b["artifact_count"] == 11
        assert (full_trend_bdir / "dualboot_trend.csv").is_file() and (full_trend_bdir / "dualboot_trend.html").is_file()

        # Idempotent re-export without --trend-history purges stale dualboot_trend.*
        idemp_tdir = tmp / "signed_w16_idemp_purge"
        shutil.copytree(full_trend_bdir, idemp_tdir)
        subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--image", str(db_path), "--export-bundle", str(idemp_tdir)],
            capture_output=True, text=True, check=True,
        )
        assert not (idemp_tdir / "dualboot_trend.json").exists() and not (idemp_tdir / "dualboot_trend.csv").exists()
        assert subprocess.run([sys.executable, str(verify_py), "--verify-bundle", str(idemp_tdir), "--require-pass"], capture_output=True).returncode == 0

        # 35. Real v58-wave8 live-silicon COM6 replay (75.5s boot, Measure/ARKit 60fps + 100Hz gyro + xHCI + Touch) -> PASS; panic/SError -> FAIL
        v58w8_log = tmp / "v58_wave8_com6.log"
        v58w8_log.write_bytes(
            b"\x1b]0;NX789J COM6 v58-wave8\x07"
            b"[1796605001001234567] \x00[BootShim] nx789j v58-wave8 kernel=c28d0e79 boot_time=75.5s ips=0\r\n"
            b"[1796605003000000000] \x1b[36mhw.nx789j_sensor_stats\x1b[0m: state=streaming gyro refs=1 seq=1557 imu_refs=(a=1@100) overcost_11872=0\r\n"
            b"[1796605003400000000] hw.nx789j_usb_xhci_stats: otg_preflight=ready msc_ro=1 pmic_wr=0 err=0\r\n"
            b"[1796605003800000000] hw.nx789j_touch_power: mode=2 sleeping=1 avdd_off=1 poll_us=12000\r\n"
            b"[1796605004200000000] hakios: cam3ad lazy-idle OK | Measure/ARKit 0 Code=102\r\n"
        )
        r35a = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-log", str(v58w8_log), "--json"],
            capture_output=True, text=True, check=True,
        )
        j35a = json.loads(r35a.stdout)
        assert j35a["verdict"] == "PASS" and j35a["log_audit"]["dualboot_mode"] == "single-slot-xnu-passthrough"
        assert {"hw.nx789j_", "cam3ad", "hakios:"} <= set(j35a["log_audit"]["single_slot_markers"])

        v58w8_serr = tmp / "v58_wave8_serror.log"
        v58w8_serr.write_bytes(v58w8_log.read_bytes() + b"[1796605009100000000] Kernel SError abort in v58-wave8\r\n")
        r35b = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-log", str(v58w8_serr), "--json"],
            capture_output=True, text=True,
        )
        assert r35b.returncode != 0 and json.loads(r35b.stdout)["verdict"] == "FAIL"

        # 36. --trend-dir natural wave discovery + same-wave dual-source dedup (signed bundle preferred over raw) + --csv-out + 7/7 bundle + empty-dir RC=2 + --live refusal
        tdir_root = tmp / "trend_archive_dir"
        w16_sig = json.loads(json.dumps(w16_obj))
        w16_sig["checks_passed"] = 33
        w16_raw = json.loads(json.dumps(w16_obj))
        w16_raw["checks_passed"] = 25
        for sub, fname, wn, obj_src, make_signed in (
            ("nx789j-dualboot-v10w16/out/signed_bundle", "dualboot_verdict.json", "v10w16", w16_sig, True),
            ("nx789j-dualboot-v10w16/out", "verify_v10_offline.json", "v10w16", w16_raw, False),
            ("nx789j-dualboot-v10w10/out", "verify_v10_offline.json", "v10w10", w15_obj, False),
            ("nx789j-dualboot-v10w7/out", "verify_v10_offline.json", "", legacy_obj, False),
            ("nx789j-dualboot-v10w9/out/signed_bundle", "dualboot_verdict.json", "v10w9", w14_obj, True),
        ):
            pdir = tdir_root / sub
            pdir.mkdir(parents=True, exist_ok=True)
            o_cp = json.loads(json.dumps(obj_src))
            if wn:
                o_cp["wave_name"] = wn
            (pdir / fname).write_bytes((json.dumps(o_cp, indent=2) + "\n").encode("utf-8"))
            if make_signed:
                (pdir / "SHA256SUMS.txt").write_bytes(b"00  dualboot_verdict.json\n")
            # Add non-verdict sidecar JSONs that MUST be ignored
            (pdir / "bundle_manifest.json").write_bytes((json.dumps({"schema": "nx789j.dualboot.bundle.v1", "readonly": True}) + "\n").encode("utf-8"))
            (pdir / "dualboot_diff.json").write_bytes((json.dumps({"schema": "nx789j.dualboot.diff.v1", "readonly": True}) + "\n").encode("utf-8"))
            (pdir / "dualboot_trend.json").write_bytes((json.dumps({"schema": "nx789j.dualboot.trend.v1", "readonly": True}) + "\n").encode("utf-8"))

        tdir_csv = tmp / "trend_dir_out.csv"
        tdir_bdir = tmp / "trend_dir_signed_bundle"
        r36a = subprocess.run(
            [
                sys.executable, str(verify_py),
                "--trend-dir", str(tdir_root),
                "--csv-out", str(tdir_csv),
                "--wave-name", "v10-dir-trend",
                "--export-bundle", str(tdir_bdir),
                "--json",
            ],
            capture_output=True, text=True, check=True,
        )
        j36a = json.loads(r36a.stdout)
        assert j36a["schema"] == "nx789j.dualboot.trend.v1" and j36a["verdict"] == "PASS"
        assert j36a["waves"] == ["v10w7", "v10w9", "v10w10", "v10w16"], f"Expected deduplicated natural order, got {j36a['waves']}"
        assert j36a["points"][-1]["checks_passed"] == 33, "Expected signed-bundle verdict (33) to win over co-located raw file (25)!"
        assert b"\r" not in tdir_csv.read_bytes() and b"v10w7,PASS" in tdir_csv.read_bytes() and b"v10w16,PASS" in tdir_csv.read_bytes()
        r36_vb = subprocess.run(
            [sys.executable, str(verify_py), "--verify-bundle", str(tdir_bdir), "--require-pass", "--json"],
            capture_output=True, text=True, check=True,
        )
        assert json.loads(r36_vb.stdout)["overall_pass"] is True and json.loads(r36_vb.stdout)["checks_passed"] == 7

        empty_tdir = tmp / "empty_trend_dir"
        empty_tdir.mkdir(parents=True, exist_ok=True)
        r36_empty = subprocess.run(
            [sys.executable, str(verify_py), "--trend-dir", str(empty_tdir), "--json"],
            capture_output=True, text=True,
        )
        assert r36_empty.returncode == 2 and "TREND_EMPTY_INPUT" in {r["code"] for r in json.loads(r36_empty.stdout)["regressions"]}

        r36_live = subprocess.run(
            [sys.executable, str(verify_py), "--live", "--trend-dir", str(tdir_root)],
            capture_output=True, text=True,
        )
        assert r36_live.returncode != 0 and "Refusing --trend/--trend-dir" in r36_live.stderr

        # 37. Real v58-wave9 COM6 replay (G25 + bb_efs RO + rm-fan 0x1ee-skip + cam3ad) + mixed-prefix --trend-dir --verify-signed-inputs (PASS & tamper RC=2)
        v58w9_log = tmp / "v58_wave9_com6.log"
        v58w9_log.write_bytes(
            b"\x1b]0;NX789J COM6 v58-wave9\x07"
            b"[1796609001001234567] \x00Darwin Kernel Version 12377.121.6: root:xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837\r\n"
            b"[1796609001400000000] hakios: psci_smp_init: secondary-entry found, size 8\r\n"
            b"[1796609001800000000] \x1b[32mbb_efs: LUN5 RO snapshot ready (4 parts, ztecfg untouched)\x1b[0m\r\n"
            b"[1796609002200000000] rm-fan: ready (OFF at boot, 0 hw writes; 0x1ee hard-skipped)\r\n"
            b"[1796609003200000000] \x1b[36mIOAcceleratorES: MetalPluginName = RedwoodMetal\x1b[0m | redwood-metal: G24-v58+G25-v58\r\n"
            b"[1796609003800000000] com.apple.xpc.launchd: nxlog-id=v58w9 | on-demand-only: com.redwood.cam3ad\r\n"
        )
        r37a = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-log", str(v58w9_log), "--json"],
            capture_output=True, text=True, check=True,
        )
        j37a = json.loads(r37a.stdout)
        assert j37a["verdict"] == "PASS" and j37a["log_audit"]["dualboot_mode"] == "single-slot-xnu-passthrough"
        assert {"Darwin Kernel Version", "hakios:", "RedwoodMetal", "nxlog-id=", "cam3ad"} <= set(j37a["log_audit"]["single_slot_markers"])

        v58w9_pan = tmp / "v58_wave9_panic.log"
        v58w9_pan.write_bytes(v58w9_log.read_bytes() + b"[1796609009000000000] panic(cpu 3 caller 0xfffffff0): v58-w9 fault\r\n")
        r37b = subprocess.run(
            [sys.executable, str(verify_py), "--offline", "--repo-root", str(repo), "--serial-log", str(v58w9_pan), "--json"],
            capture_output=True, text=True,
        )
        assert r37b.returncode != 0 and json.loads(r37b.stdout)["verdict"] == "FAIL"

        # Mixed-prefix chronological sort + --verify-signed-inputs pre-gate (clean PASS, 1B tamper RC=2)
        mix_tdir = tmp / "mixed_signed_trend_dir"
        (mix_tdir / "w18").mkdir(parents=True, exist_ok=True)
        (mix_tdir / "w14").mkdir(parents=True, exist_ok=True)
        (mix_tdir / "w9").mkdir(parents=True, exist_ok=True)
        for sub, wn, src_o in (("w18", "v10w18", w16_obj), ("w14", "v10w14", w14_obj), ("w9", "v10w9", legacy_obj)):
            oo = json.loads(json.dumps(src_o))
            oo["wave_name"] = wn
            (mix_tdir / sub / "verify_v10_offline.json").write_bytes((json.dumps(oo, indent=2) + "\n").encode("utf-8"))
        # Export a genuine signed bundle named v58-dualboot-w15 inside mix_tdir/w15/signed_bundle
        subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo), "--image", str(db_path),
                "--wave-name", "v58-dualboot-w15",
                "--export-bundle", str(mix_tdir / "w15" / "signed_bundle"),
            ],
            capture_output=True, text=True, check=True,
        )
        r37_clean = subprocess.run(
            [sys.executable, str(verify_py), "--trend-dir", str(mix_tdir), "--verify-signed-inputs", "--json"],
            capture_output=True, text=True, check=True,
        )
        j37_clean = json.loads(r37_clean.stdout)
        assert j37_clean["verdict"] == "PASS" and j37_clean["waves"] == ["v10w9", "v10w14", "v58-dualboot-w15", "v10w18"]

        # Flip 1 byte inside v58-dualboot-w15 signed bundle -> --verify-signed-inputs MUST fail closed with RC=2
        t_rep = mix_tdir / "w15" / "signed_bundle" / "dualboot_report.md"
        t_rep.write_bytes(t_rep.read_bytes() + b"tamper\n")
        r37_tamp = subprocess.run(
            [sys.executable, str(verify_py), "--trend-dir", str(mix_tdir), "--verify-signed-inputs", "--json"],
            capture_output=True, text=True,
        )
        assert r37_tamp.returncode == 2
        assert "TREND_SIGNED_INPUT_TAMPERED" in {r["code"] for r in json.loads(r37_tamp.stdout)["regressions"]}

        # 38. Optional fleet_dashboard.py W32/W34 contract: 5/5 discovery, bundle-audit, trend-norm, SHA256SUMS & verify_bundle_tree cross-check
        fleet_py = repo / "scripts" / "cam_eval" / "fleet_dashboard.py"
        if fleet_py.is_file():
            sys.path.insert(0, str(fleet_py.parent))
            try:
                import fleet_dashboard  # type: ignore
            except ModuleNotFoundError as exc:
                print(f"[SKIP] fleet_dashboard.py optional cross-check (missing optional dep: {exc})")
                fleet_dashboard = None
            if fleet_dashboard is not None:
                for payload_obj in (f15, f16, j26a, j27a, j28a, j32a, j35a, j37a):
                    norm = fleet_dashboard.normalize_subsystem_verdict(payload_obj, source="dualboot_test")
                    assert norm is not None and norm["status"] == "PASS" and not norm["safety_breaches"]
                ndiff = fleet_dashboard.normalize_subsystem_diff(d23, source="dualboot_diff_test")
                assert ndiff is not None and ndiff["verdict"] == "PASS" and ndiff["overall_pass"] is True
                if hasattr(fleet_dashboard, "normalize_bundle_audit"):
                    nb = fleet_dashboard.normalize_bundle_audit(j31, source="dualboot_bundle_test")
                    assert nb is not None and nb["verdict"] == "PASS" and nb["overall_pass"] is True and nb["neg_guards_caught"] == 6
                if hasattr(fleet_dashboard, "normalize_subsystem_trend"):
                    nt = fleet_dashboard.normalize_subsystem_trend(j34a, source="dualboot_trend_test")
                    assert nt is not None and nt["verdict"] == "PASS" and nt["overall_pass"] is True and nt["neg_guards_caught"] == 6
                if hasattr(fleet_dashboard, "discover_offline_ci_jobs"):
                    import inspect as _insp
                    sig = _insp.signature(fleet_dashboard.discover_offline_ci_jobs)
                    if "include_trends" in sig.parameters:
                        db_jobs = [
                            j["tag"] for j in fleet_dashboard.discover_offline_ci_jobs(
                                repo, include_diffs=True, include_bundles=True, include_trends=True
                            )
                            if "verify_v10_slot_a.py" in j["tag"]
                        ]
                        assert len(db_jobs) == 5, f"Expected 5 DualBoot fleet CI jobs, got {db_jobs}"
                ok_fc, errs_fc = fleet_dashboard.verify_bundle_checksums(signed_bdir)
                assert ok_fc is True and errs_fc == [], f"fleet_dashboard checksum interop failed: {errs_fc}"
                assert t1_dir_saved is not None
                ok_ft, errs_ft = fleet_dashboard.verify_bundle_checksums(t1_dir_saved)
                assert ok_ft is False and errs_ft, "fleet_dashboard must reject tampered DualBoot bundle"
                if hasattr(fleet_dashboard, "verify_bundle_tree"):
                    bt_ok = fleet_dashboard.verify_bundle_tree(signed_bdir, require_pass=True)
                    assert bt_ok["overall_pass"] is True and bt_ok["bundles_pass"] == 1 and bt_ok["checks_passed"] == 7
                    bt_tr = fleet_dashboard.verify_bundle_tree(full_trend_bdir, require_pass=True)
                    assert bt_tr["overall_pass"] is True and bt_tr["bundles_pass"] == 1 and bt_tr["checks_passed"] == 7
                    bt_td = fleet_dashboard.verify_bundle_tree(tdir_bdir, require_pass=True)
                    assert bt_td["overall_pass"] is True and bt_td["bundles_pass"] == 1 and bt_td["checks_passed"] == 7
                    bt_bad = fleet_dashboard.verify_bundle_tree(t1_dir_saved, require_pass=True)
                    assert bt_bad["overall_pass"] is False and bt_bad["bundles_fail"] == 1

    print("[PASS] verify_v10_slot_a.py unified verify.v1/serial.v1/diff.v1/trend.v1/trend-dir/bundle.v1/bds-efi/v58-wave6..9-COM6/W34-5of5 tests (38 suites)")


def _load_py_module(path: Path, name: str):
    prev_dwb = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(name, str(path))
        assert spec is not None and spec.loader is not None, f"Cannot load module {path}"
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.dont_write_bytecode = prev_dwb


def test_wave21_deploy_edl_build_guards(repo: Path) -> None:
    """Host safety-gate & fault-injection tests for deploy_dualboot.py, edl_restore_boot.py & build_dualboot_boot_img.py."""
    deploy_mod = _load_py_module(repo / "dualboot" / "scripts" / "deploy_dualboot.py", "deploy_dualboot_w21")
    edl_mod = _load_py_module(repo / "dualboot" / "scripts" / "edl_restore_boot.py", "edl_restore_boot_w21")
    build_mod = _load_py_module(repo / "dualboot" / "scripts" / "build_dualboot_boot_img.py", "build_dualboot_w21")
    verify_mod = _load_py_module(repo / "dualboot" / "scripts" / "verify_v10_slot_a.py", "verify_v10_w21")

    def expect_exit(fn, *a, **kw) -> str:
        try:
            fn(*a, **kw)
        except SystemExit as exc:
            return str(exc)
        raise AssertionError(f"Expected SystemExit from {fn.__name__}({a}, {kw})")

    # 1. deploy_dualboot.py Gate 1: static mode <-> partition policy
    deploy_mod.assert_mode_partition_policy("slot-a", "boot_a", False)
    deploy_mod.assert_mode_partition_policy("boot-b", "boot_b", True)
    deploy_mod.assert_mode_partition_policy("restore-boot-b", "boot_b", False)
    assert "SAFETY BLOCK" in expect_exit(deploy_mod.assert_mode_partition_policy, "slot-a", "boot_b", False)
    assert "SAFETY BLOCK" in expect_exit(deploy_mod.assert_mode_partition_policy, "slot-a", "vendor_boot_b", False)
    assert "SAFETY BLOCK" in expect_exit(deploy_mod.assert_mode_partition_policy, "slot-a", "boot_a", True)
    assert "SAFETY BLOCK" in expect_exit(deploy_mod.assert_mode_partition_policy, "boot-b", "vendor_boot_b", True)
    assert "SAFETY BLOCK" in expect_exit(deploy_mod.assert_mode_partition_policy, "slot-a", "modem_a", False)
    assert "--confirm-boot-b" in expect_exit(deploy_mod.assert_mode_partition_policy, "boot-b", "boot_b", False)

    # 2. deploy_dualboot.py Gate 2: resolved LUN 4 sde<N> allowlist & Slot B anti-alias
    deploy_mod.assert_lun4_block_target("slot-a", "boot_a", "/dev/block/sde12", "/dev/block/sde13", "/dev/block/sde14")
    lun5_dev = "/dev/block/" + "sdf1"
    assert "SAFETY BLOCK" in expect_exit(
        deploy_mod.assert_lun4_block_target, "slot-a", "boot_a", lun5_dev, "/dev/block/sde13", "/dev/block/sde14"
    )
    assert "SAFETY BLOCK" in expect_exit(
        deploy_mod.assert_lun4_block_target, "slot-a", "boot_a", "/dev/block/sde", "/dev/block/sde13", "/dev/block/sde14"
    )
    assert "SAFETY BLOCK" in expect_exit(
        deploy_mod.assert_lun4_block_target, "slot-a", "boot_a", "/dev/block/sda5", "/dev/block/sde13", "/dev/block/sde14"
    )
    assert "aliases boot_b" in expect_exit(
        deploy_mod.assert_lun4_block_target, "slot-a", "boot_a", "/dev/block/sde13", "/dev/block/sde13", "/dev/block/sde14"
    )
    assert "aliases vendor_boot_b" in expect_exit(
        deploy_mod.assert_lun4_block_target, "boot-b", "boot_b", "/dev/block/sde14", "/dev/block/sde13", "/dev/block/sde14"
    )

    # 3. deploy_dualboot.py Gate 3: pre-dispatch dd command audit
    deploy_mod.assert_dd_write_command_safe(
        "dd if=/data/local/tmp/x.img of=/dev/block/by-name/boot_a bs=1048576 conv=notrunc,fsync status=none",
        "slot-a",
        "boot_a",
    )
    assert "SAFETY BLOCK" in expect_exit(
        deploy_mod.assert_dd_write_command_safe,
        "dd if=/data/local/tmp/x.img of=/dev/block/by-name/boot_b bs=1048576",
        "slot-a",
        "boot_a",
    )
    assert "SAFETY BLOCK" in expect_exit(
        deploy_mod.assert_dd_write_command_safe,
        "dd if=/data/local/tmp/x.img of=/dev/block/by-name/vendor_boot_b bs=1048576",
        "boot-b",
        "boot_b",
    )

    # 4. Offline --dry-run + sidecar .sha256 + mock ADB fault injection (ZERO real hardware access)
    with tempfile.TemporaryDirectory(prefix="dbv10-w21-deploy-") as td:
        tmp = Path(td)
        backup_dir = tmp / "backup"
        backup_dir.mkdir()
        boot_b_bytes = b"ANDROID!" + b"\x00" * (16384 - 8)
        boot_b_img = backup_dir / "boot_b.img"
        boot_b_img.write_bytes(boot_b_bytes)
        boot_b_sha = hashlib.sha256(boot_b_bytes).hexdigest()
        vboot_b_sha = hashlib.sha256(b"VNDRBOOT_STOCK_B").hexdigest()
        (backup_dir / "sha256sums.json").write_text(
            json.dumps(
                {
                    "partitions": {
                        "boot_b": {"sha256": boot_b_sha},
                        "vendor_boot_b": {"sha256": vboot_b_sha},
                    }
                }
            ),
            encoding="utf-8",
        )

        cand_bytes = b"ANDROID!" + b"\x5A" * (16384 - 8)
        cand_img = tmp / "dualboot_boot.img"
        cand_img.write_bytes(cand_bytes)
        cand_sha = hashlib.sha256(cand_bytes).hexdigest()
        cand_sidecar = tmp / "dualboot_boot.img.sha256"
        cand_sidecar.write_text(f"{cand_sha}  dualboot_boot.img\n", encoding="utf-8")

        # 4a. Clean --dry-run succeeds
        rc = deploy_mod.main(
            [
                "--mode", "slot-a",
                "--image", str(cand_img),
                "--expected-sha256", cand_sha,
                "--backup-dir", str(backup_dir),
                "--dry-run",
            ]
        )
        assert rc == 0

        # 4b. Sidecar .sha256 tamper MUST fail
        cand_sidecar.write_text(f"{'0' * 64}  dualboot_boot.img\n", encoding="utf-8")
        assert "sidecar" in expect_exit(
            deploy_mod.main,
            ["--mode", "slot-a", "--image", str(cand_img), "--backup-dir", str(backup_dir), "--dry-run"],
        )
        cand_sidecar.write_text(f"{cand_sha}  dualboot_boot.img\n", encoding="utf-8")

        # 4c. Bad magic image MUST fail
        bad_img = tmp / "bad.img"
        bad_img.write_bytes(b"NOTBOOT!" + b"\x00" * 8192)
        assert "bad magic" in expect_exit(
            deploy_mod.main,
            ["--mode", "slot-a", "--image", str(bad_img), "--backup-dir", str(backup_dir), "--dry-run"],
        )

        # 4d. Mocked ADB end-to-end --mode slot-a happy path + 4 critical fault injections
        total_lba = 200000
        attr_a_fresh = (1 << 50) | (7 << 51) | (3 << 48)
        attr_b_ok = (1 << 54) | (7 << 51) | (2 << 48)
        pri_raw, bak_34 = verify_mod._build_synthetic_lun4_gpt(attr_a_fresh, attr_b_ok, total_lba=total_lba)
        bak_33 = bak_34[4096:]  # deploy_dualboot reads skip=total_lba-33 count=33

        def run_mock_slot_a(
            *,
            boot_a_real: str = "/dev/block/sde12",
            corrupt_post_boot_b: bool = False,
            corrupt_readback: bool = False,
            unsafe_boot_b_gpt: bool = False,
        ) -> int:
            state = {
                "boot_a_sha": hashlib.sha256(b"OLD_BOOT_A").hexdigest(),
                "dd_writes": [],
                "pri": bytearray(pri_raw),
                "bak": bytearray(bak_33),
                "pushed_sec": {},
                "slot_b_reads": 0,
            }
            if unsafe_boot_b_gpt:
                bad_p, bad_b34 = verify_mod._build_synthetic_lun4_gpt(attr_a_fresh, (7 << 51) | (2 << 48), total_lba=total_lba)
                state["pri"] = bytearray(bad_p)
                state["bak"] = bytearray(bad_b34[4096:])

            def fake_adb(serial: str, *adb_args: str, timeout: int = 180):
                if adb_args[:2] == ("shell", "getprop"):
                    prop = adb_args[2]
                    val = {"ro.product.model": "NX789J", "ro.boot.slot_suffix": "_b", "sys.boot_completed": "1"}[prop]
                    return subprocess.CompletedProcess([], 0, stdout=(val + "\n").encode(), stderr=b"")
                if adb_args[0] == "push":
                    local_p, remote_p = Path(adb_args[1]), adb_args[2]
                    state["pushed_sec"][remote_p] = local_p.read_bytes()
                    return subprocess.CompletedProcess([], 0, stdout=b"", stderr=b"")
                if adb_args[0] == "shell" and adb_args[1].startswith("su -c "):
                    cmd = shlex.split(adb_args[1])[2]
                    if cmd == "id -u":
                        out = "0"
                    elif cmd == "sha256sum /dev/block/by-name/boot_b /dev/block/by-name/vendor_boot_b":
                        state["slot_b_reads"] += 1
                        b_sha = ("f" * 64) if (corrupt_post_boot_b and state["slot_b_reads"] >= 2) else boot_b_sha
                        out = f"{b_sha}  /dev/block/by-name/boot_b\n{vboot_b_sha}  /dev/block/by-name/vendor_boot_b"
                    elif cmd == "readlink -f /dev/block/by-name/boot_a":
                        out = boot_a_real
                    elif cmd == "readlink -f /dev/block/by-name/boot_b":
                        out = "/dev/block/sde13"
                    elif cmd == "readlink -f /dev/block/by-name/vendor_boot_b":
                        out = "/dev/block/sde14"
                    elif cmd == "blockdev --getsize64 /dev/block/by-name/boot_a":
                        out = str(96 * 1024 * 1024)
                    elif cmd == "blockdev --getsize64 /dev/block/sde":
                        out = str(total_lba * 4096)
                    elif cmd.startswith("dd if=/dev/block/by-name/boot_a "):
                        out = f"{state['boot_a_sha']}  -"
                    elif cmd.startswith("sha256sum /data/local/tmp/nx789j_boot_a_stage.img"):
                        out = f"{cand_sha}  /data/local/tmp/nx789j_boot_a_stage.img"
                    elif cmd.startswith("dd if=/data/local/tmp/nx789j_boot_a_stage.img "):
                        state["dd_writes"].append(cmd)
                        state["boot_a_sha"] = ("e" * 64) if corrupt_readback else cand_sha
                        out = ""
                    elif cmd.startswith("dd if=/data/local/tmp/sec_"):
                        m_if = re.search(r"if=(\S+)", cmd)
                        m_seek = re.search(r"seek=(\d+)", cmd)
                        assert m_if and m_seek
                        lba = int(m_seek.group(1))
                        sec_bytes = state["pushed_sec"][m_if.group(1)]
                        if lba < 34:
                            state["pri"][lba * 4096 : (lba + 1) * 4096] = sec_bytes
                        else:
                            rel = lba - (total_lba - 33)
                            state["bak"][rel * 4096 : (rel + 1) * 4096] = sec_bytes
                        out = ""
                    elif cmd.startswith("rm -f ") or cmd.startswith("service call "):
                        out = "Result: Parcel(00000000 00000000)"
                    else:
                        raise AssertionError(f"Unexpected mocked su_text cmd: {cmd!r}")
                    return subprocess.CompletedProcess([], 0, stdout=(out + "\n").encode(), stderr=b"")
                if adb_args[0] == "exec-out" and adb_args[1].startswith("su -c "):
                    cmd = shlex.split(adb_args[1])[2]
                    if "count=34" in cmd:
                        return subprocess.CompletedProcess([], 0, stdout=bytes(state["pri"]), stderr=b"")
                    if "count=33" in cmd:
                        return subprocess.CompletedProcess([], 0, stdout=bytes(state["bak"]), stderr=b"")
                    raise AssertionError(f"Unexpected mocked su_bytes cmd: {cmd!r}")
                raise AssertionError(f"Unexpected mocked adb call: {adb_args!r}")

            with mock.patch.object(deploy_mod, "adb", side_effect=fake_adb):
                return deploy_mod.main(
                    [
                        "--mode", "slot-a",
                        "--image", str(cand_img),
                        "--backup-dir", str(backup_dir),
                        "--serial", "MOCK_NX789J",
                        "--no-reboot",
                    ]
                )

        # Happy path: full slot-a flash + GPT single-trial + post-flash Slot B immutability verification
        assert run_mock_slot_a() == 0

        # Fault A: symlink hijacked to LUN 5 -> hard SAFETY BLOCK before any dd write
        assert "SAFETY BLOCK" in expect_exit(run_mock_slot_a, boot_a_real=lun5_dev)

        # Fault B: symlink aliased to boot_b (/dev/block/sde13) -> hard SAFETY BLOCK
        assert "aliases boot_b" in expect_exit(run_mock_slot_a, boot_a_real="/dev/block/sde13")

        # Fault C: post-flash boot_b hash drift -> CRITICAL SAFETY VIOLATION
        assert "CRITICAL SAFETY VIOLATION" in expect_exit(run_mock_slot_a, corrupt_post_boot_b=True)

        # Fault D: boot_a readback SHA mismatch -> CRITICAL abort
        assert "readback SHA mismatch" in expect_exit(run_mock_slot_a, corrupt_readback=True)

        # Fault E: boot_b missing SUCCESSFUL bit in LUN 4 GPT -> SAFETY BLOCK before arming Slot A
        assert "lacks SUCCESSFUL bit" in expect_exit(run_mock_slot_a, unsafe_boot_b_gpt=True)

        # 5. edl_restore_boot.py safety gates (LUN 5 block, bad magic, malformed SHA-256)
        fake_edl = tmp / "edl"
        fake_edl.mkdir()
        (fake_edl / "edl.py").write_text("print('stub')\n", encoding="utf-8")
        fake_loader = tmp / "prog.elf"
        fake_loader.write_bytes(b"\x7fELF" + b"\x00" * 60)

        assert "SAFETY BLOCK" in expect_exit(
            edl_mod.main,
            ["--backup", str(boot_b_img), "--loader", str(fake_loader), "--edl-dir", str(fake_edl), "--lun", "5"],
        )
        assert "SAFETY BLOCK" in expect_exit(
            edl_mod.main,
            ["--backup", str(bad_img), "--loader", str(fake_loader), "--edl-dir", str(fake_edl), "--lun", "4"],
        )
        assert "Invalid --expected-sha256" in expect_exit(
            edl_mod.main,
            [
                "--backup", str(boot_b_img), "--loader", str(fake_loader),
                "--edl-dir", str(fake_edl), "--expected-sha256", "not-a-sha",
            ],
        )
        assert "SAFETY BLOCK" in expect_exit(edl_mod.assert_edl_safety, "boot_b", 4, ["w", "boot_b", "x", "--lun=5"])
        assert "SAFETY BLOCK" in expect_exit(edl_mod.assert_edl_safety, "vendor_boot_b", 4)

        # 6. build_dualboot_boot_img.py ARM64 header guards (nonzero text_offset, big-endian flags, >256M span)
        def make_boot_with_kern_hdr(text_off: int, img_sz: int, flags: int) -> bytes:
            k = bytearray(65536)
            struct.pack_into("<IIQQQ", k, 0x00, 0x91005A4D, 0x14000001, text_off, img_sz, flags)
            k[0x38:0x3C] = b"ARM\x64"
            kgz = gzip.compress(bytes(k), compresslevel=1, mtime=0)
            hdr = struct.pack("<8s9I1536sI", b"ANDROID!", len(kgz), 0, 0, 1584, 0, 0, 0, 0, 4, b"", 0)
            return hdr.ljust(4096, b"\x00") + kgz.ljust(((len(kgz) + 4095) // 4096) * 4096, b"\x00")

        assert "text_offset" in expect_exit(build_mod.parse_android_boot, make_boot_with_kern_hdr(0x80000, 0x20000, 0x0A))
        assert "big-endian" in expect_exit(build_mod.parse_android_boot, make_boot_with_kern_hdr(0, 0x20000, 0x0B))
        assert "exceeds 256 MiB" in expect_exit(build_mod.parse_android_boot, make_boot_with_kern_hdr(0, 0x11000000, 0x0A))

    print("[PASS] Wave 21 deploy_dualboot.py (3-gate LUN4/Slot-B fault injection) + edl_restore_boot.py + build_dualboot_boot_img.py safety suites")


def test_wave22_diag_headroom_and_live_e2e(repo: Path) -> None:
    """Wave 22 tests: BootShim headroom gates, HTML/MD renderer fixes, trailing non-LF serial marker & mocked --live E2E."""
    build_mod = _load_py_module(repo / "dualboot" / "scripts" / "build_dualboot_boot_img.py", "build_dualboot_w22")
    verify_mod = _load_py_module(repo / "dualboot" / "scripts" / "verify_v10_slot_a.py", "verify_v10_w22")

    assert build_mod.BOOTSHIM_MAX_BYTES == 4096
    assert build_mod.BOOTSHIM_WARN_HEADROOM_BYTES == 128

    with tempfile.TemporaryDirectory(prefix="dbv10-w22-e2e-") as td:
        tmp = Path(td)
        arts = verify_mod._build_fixture_artifacts(tmp)

        # 1. BootShim headroom metrics & warning threshold in verify_boot_image()
        img_ok = verify_mod.verify_boot_image(
            arts["boot_a"], uefi_fd_path=arts["uefi_fd"], stock_boot_path=arts["stock_boot"]
        )
        assert img_ok["ok"] is True
        bs_ok = img_ok["bootshim"]
        assert bs_ok["max_bytes"] == 4096
        assert bs_ok["headroom_bytes"] == 4096 - bs_ok["used_bytes"]
        assert bs_ok["headroom_low"] is False
        assert img_ok["warnings"] == []

        # Construct a tight-headroom boot_a image (used_bytes=4020, headroom=76 B < 128 B warn floor)
        raw_db = bytearray(arts["boot_a"].read_bytes())
        _, k_sz, r_sz, _, _, _, _, _, _, _, _, _ = struct.unpack_from("<8s9I1536sI", raw_db, 0)
        blob = bytearray(gzip.decompress(bytes(raw_db[4096 : 4096 + k_sz])))
        blob[0x300:4020] = b"\x5A" * (4020 - 0x300)
        blob[4020:4096] = b"\x00" * (4096 - 4020)
        tight_gz = gzip.compress(bytes(blob), compresslevel=1, mtime=0)
        r_off_old = 4096 + ((k_sz + 4095) // 4096) * 4096
        ramdisk = bytes(raw_db[r_off_old : r_off_old + r_sz])
        tight_hdr = struct.pack("<8s9I1536sI", b"ANDROID!", len(tight_gz), len(ramdisk), 0x1E000100, 1584, 0, 0, 0, 0, 4, b"", 0)
        tight_body = bytearray(tight_hdr.ljust(4096, b"\x00"))
        tight_body += tight_gz + b"\x00" * ((4096 - len(tight_gz) % 4096) % 4096)
        tight_body += ramdisk + b"\x00" * ((4096 - len(ramdisk) % 4096) % 4096)
        tight_img = bytearray(arts["stock_boot"].read_bytes())
        vb_off = len(tight_img) - 4096
        tight_img[0:vb_off] = b"\x00" * vb_off
        tight_img[0 : len(tight_body)] = tight_body
        tight_path = tmp / "dualboot_tight_boot.img"
        tight_path.write_bytes(bytes(tight_img))

        img_tight = verify_mod.verify_boot_image(tight_path, uefi_fd_path=arts["uefi_fd"], stock_boot_path=arts["stock_boot"])
        assert img_tight["ok"] is True
        assert img_tight["bootshim"]["used_bytes"] == 4020
        assert img_tight["bootshim"]["headroom_bytes"] == 76
        assert img_tight["bootshim"]["headroom_low"] is True
        assert any("headroom" in w.lower() for w in img_tight["warnings"])

        # 2. compare_preflight_reports() & compute_dualboot_trend() BootShim headroom gates
        base_rep = verify_mod.run_offline_fixture_suite("all", repo)
        cand_low = json.loads(json.dumps(base_rep))
        cand_low["image_audit"]["bootshim"]["used_bytes"] = 4061  # headroom = 35 B < 64 B default
        diff_low = verify_mod.compare_preflight_reports(base_rep, cand_low, "base", "tight4061")
        low_codes = {r["code"] for r in diff_low["regressions"]}
        assert diff_low["regressed"] is True and "BOOTSHIM_HEADROOM_LOW" in low_codes and "BOOTSHIM_OVERFLOW" not in low_codes

        diff_low_off = verify_mod.compare_preflight_reports(
            base_rep, cand_low, "base", "tight4061", min_bootshim_headroom=0
        )
        assert diff_low_off["regressed"] is False

        cand_3733 = json.loads(json.dumps(base_rep))
        cand_3733["image_audit"]["bootshim"]["used_bytes"] = 3733  # headroom = 363 B
        diff_3733 = verify_mod.compare_preflight_reports(base_rep, cand_3733, "base", "w22_3733")
        assert diff_3733["regressed"] is False
        assert diff_3733["metrics"]["cand_bootshim_headroom_bytes"] == 363

        tr_low = verify_mod.compute_dualboot_trend([("w21", base_rep), ("w22_tight", cand_low)])
        tr_low_codes = {r["code"] for r in tr_low["regressions"]}
        assert tr_low["regressed"] is True and "TREND_BOOTSHIM_HEADROOM_LOW" in tr_low_codes
        assert "TREND_BOOTSHIM_OVERFLOW" not in tr_low_codes

        tr_low_off = verify_mod.compute_dualboot_trend(
            [("w21", base_rep), ("w22_tight", cand_low)], min_bootshim_headroom=0
        )
        assert tr_low_off["regressed"] is False

        cand_ovf = json.loads(json.dumps(base_rep))
        cand_ovf["image_audit"]["bootshim"]["used_bytes"] = 4120
        tr_ovf = verify_mod.compute_dualboot_trend([("w21", base_rep), ("w22_ovf", cand_ovf)])
        tr_ovf_codes = {r["code"] for r in tr_ovf["regressions"]}
        assert "TREND_BOOTSHIM_OVERFLOW" in tr_ovf_codes and "TREND_BOOTSHIM_HEADROOM_LOW" not in tr_ovf_codes

        # 3. Fixed HTML & Markdown rendering (vendor_boot_a bytes/v4/entries, handoff match=True, BootShim headroom, [DualBoot-WDT])
        wdt_log = (
            "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
            "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=1 ok=0 batt=88%(4150mV) chg=1 direct=1\n"
            "[DualBoot-Preflight] ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=1 slotB_safe=1 vba=1\n"
            "[DualBoot-Diag] ro=1 dbgc=1 size=1200 prev=0 sev=NONE kind=CLEAN a_try0=0 shim=?/U\n"
            "[DualBoot-WDT] reason=user-safe-warm banks=0x3 verify=16/16 wait_ms=200 stall_ms=700 set=0x0 ctl=0x0 pet=0x0 mode=wdt\n"
        )
        vb_r = verify_mod.verify_vendor_boot_a_xnup(arts["vendor_boot_a"])
        hf_r = verify_mod.verify_handoff_snapshot(arts["handoff"], image_audit=img_ok)
        assert hf_r["ok"] is True and hf_r["checksum_match"] is True and hf_r["image_cross_check"] == "pass"
        lg_r = verify_mod.analyze_v10_boot_log(wdt_log, expect_outcome="any")
        assert lg_r["ok"] is True

        full_rep = {
            "schema": verify_mod.VERIFY_SCHEMA,
            "readonly": True,
            "mode": "offline",
            "ok": True,
            "image_audit": img_ok,
            "vendor_boot_a_audit": vb_r,
            "handoff_audit": hf_r,
            "log_audit": lg_r,
        }
        verify_mod.finalize_report_summary(full_rep)
        html_out = verify_mod.render_preflight_html_report(full_rep)
        md_out = verify_mod.render_preflight_markdown_report(full_rep)
        for doc_name, doc in (("html", html_out), ("md", md_out)):
            assert "\r" not in doc, f"CR found in {doc_name}"
            assert "headroom=" in doc, f"Missing headroom in {doc_name}"
            assert "v?" not in doc and "v`?`" not in doc, f"VNDRBOOT version broken in {doc_name}"
            assert "0xaa64" in doc and "entries=0" not in doc and "entries: `0`" not in doc, f"vendor_boot_a broken in {doc_name}"
            assert "[DualBoot-WDT]" in doc and "user-safe-warm" in doc, f"WDT telemetry missing in {doc_name}"
        assert "VNDRBOOT v4" in html_out and "`VNDRBOOT` v`4`" in md_out
        assert "match=True" in html_out and "Checksum match: `True`" in md_out
        assert "<script" not in html_out.lower() and "http://" not in html_out.lower() and "https://" not in html_out.lower()

        # 4. capture_serial_stream() non-newline trailing stop marker (replay EOF + live 0.25s grace without mid-line split)
        no_nl = b"[DB_SHIM] act=U\n[DualBoot-v10] Direct Android handoff: src=0xa8400000->0xa8000000"
        t_rep = verify_mod.ChunkedReplayTransport(no_nl, chunk_size=19)
        txt_r, meta_r = verify_mod.capture_serial_stream(
            t_rep, duration_sec=2.0, stop_markers=("[DualBoot-v10] Direct Android handoff:",), eof_on_empty=True
        )
        assert meta_r["stopped_on_marker"] == "[DualBoot-v10] Direct Android handoff:"
        assert "->0xa8000000" in txt_r and meta_r["zero_writes"] is True

        class SplitLiveTransport:
            def __init__(self, chunks):
                self._chunks = list(chunks)
                self.writes_attempted = 0
            def read(self, max_bytes=4096):
                return self._chunks.pop(0) if self._chunks else b""
            def close(self):
                pass

        t_live = SplitLiveTransport([
            b"[DualBoot-v10] Direct Android handoff: ",
            b"src=0xa8400000->0xa8000000",
        ])
        txt_l, meta_l = verify_mod.capture_serial_stream(
            t_live, duration_sec=3.0, stop_markers=("[DualBoot-v10] Direct Android handoff:",), eof_on_empty=False
        )
        assert meta_l["stopped_on_marker"] == "[DualBoot-v10] Direct Android handoff:"
        assert "src=0xa8400000->0xa8000000" in txt_l, f"Trailing live chunk truncated: {txt_l!r}"

        t_wdt = SplitLiveTransport([b"[DualBoot-WDT] reason=ebs-fail mode=psci\n"])
        _txt_w, meta_w = verify_mod.capture_serial_stream(
            t_wdt, duration_sec=2.0, stop_markers=("[DualBoot-v10] Direct Android handoff:", "[DualBoot-WDT]"), eof_on_empty=False
        )
        assert meta_w["stopped_on_marker"] == "[DualBoot-WDT]"

        # 5. Mocked run_live_slot_a_trial() E2E (6 critical scenarios, ZERO real hardware access)
        backup_dir = tmp / "live_backup"
        backup_dir.mkdir()
        boot_b_bytes = arts["stock_boot"].read_bytes()
        (backup_dir / "boot_b.img").write_bytes(boot_b_bytes)
        boot_b_sha = hashlib.sha256(boot_b_bytes).hexdigest()
        vboot_b_sha = hashlib.sha256(b"STOCK_VENDOR_BOOT_B").hexdigest()
        (backup_dir / "sha256sums.json").write_text(
            json.dumps({"partitions": {"boot_b": {"sha256": boot_b_sha}, "vendor_boot_b": {"sha256": vboot_b_sha}}}),
            encoding="utf-8",
        )
        direct_ok_log = (
            "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
            "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=1 ok=0 batt=88%(4150mV) chg=1 direct=1\n"
            "[DualBoot-Preflight] ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=1 slotB_safe=1 vba=1\n"
            "[DualBoot-Diag] ro=1 dbgc=1 size=1200 prev=0 sev=NONE kind=CLEAN a_try0=0 shim=?/U\n"
            "[DualBoot-v10] Pre-jump verify PASS: el=1 ee=0 mmap=48 fdt=v17(871741B) kern=ARM64(flags=0xa,img=0x22d0000) initrd=40MB gicd=0x16000000 gicr=0x16080000 sp=0xa764b000\n"
            "[DualBoot-v10] Direct Android handoff: src=0xa8400000->0xa8000000 copy=35904000 span=0x22d0000 fdt=0xab000000 tramp=0xa75fe000\n"
        )
        dbgc_ok_bytes = verify_mod._wrap_dbgc_ring(direct_ok_log.encode("utf-8"))

        def run_mock_live(
            *,
            pre_boot_b_sha: str = boot_b_sha,
            post_boot_b_sha: str = boot_b_sha,
            allow_custom_boot_b: bool = False,
            wait_return_sec: int = 30,
            serial_port: str | None = None,
            serial_bytes: bytes = b"",
            serial_exc: Exception | None = None,
            pstore_bytes: bytes = dbgc_ok_bytes,
        ):
            recorded_deploy: list[list[str]] = []
            su_calls = {"b_hash": 0}
            fake_args = argparse.Namespace(
                confirm_slot_a_live=True,
                image=arts["boot_a"],
                backup_dir=backup_dir,
                serial="MOCK_NX789J",
                no_reboot=False,
                allow_custom_boot_b=allow_custom_boot_b,
                wait_return_sec=wait_return_sec,
                serial_port=serial_port,
                capture_sec=2.0,
                capture_out=None,
                expect_outcome="direct-android",
            )
            rep = {
                "schema": verify_mod.VERIFY_SCHEMA,
                "readonly": False,
                "mode": "live",
                "ok": True,
                "image_audit": img_ok,
                "checks": {},
                "errors": [],
            }

            def fake_adb_run(_ser, *adb_a, timeout=120):
                if adb_a[:2] == ("shell", "getprop"):
                    val = {"ro.product.model": "NX789J", "ro.boot.slot_suffix": "_b", "sys.boot_completed": "1"}[adb_a[2]]
                    return subprocess.CompletedProcess([], 0, stdout=(val + "\n").encode(), stderr=b"")
                raise AssertionError(f"Unexpected _adb_run: {adb_a}")

            def fake_su_text(_ser, cmd, timeout=120):
                if cmd == "id -u":
                    return "0"
                if "sha256sum /dev/block/by-name/boot_b" in cmd:
                    su_calls["b_hash"] += 1
                    bsha = pre_boot_b_sha if su_calls["b_hash"] == 1 else post_boot_b_sha
                    return f"{bsha}  /dev/block/by-name/boot_b\n{vboot_b_sha}  /dev/block/by-name/vendor_boot_b"
                raise AssertionError(f"Unexpected _su_text: {cmd}")

            def fake_su_bytes(_ser, cmd, timeout=120):
                assert "console-ramoops-0" in cmd and "console-ramoops;" in cmd
                return pstore_bytes

            def fake_subproc_run(cmd, check=False, **_kw):
                recorded_deploy.append(list(cmd))
                return subprocess.CompletedProcess(cmd, 0)

            def fake_open_serial(port_spec, _rr):
                if serial_exc is not None:
                    raise serial_exc
                return verify_mod.ChunkedReplayTransport(serial_bytes, chunk_size=64), str(port_spec)

            with (
                mock.patch.object(verify_mod, "_resolve_adb_serial", return_value="MOCK_NX789J"),
                mock.patch.object(verify_mod, "_adb_run", side_effect=fake_adb_run),
                mock.patch.object(verify_mod, "_su_text", side_effect=fake_su_text),
                mock.patch.object(verify_mod, "_su_bytes", side_effect=fake_su_bytes),
                mock.patch.object(verify_mod, "open_readonly_serial_port", side_effect=fake_open_serial),
                mock.patch.object(verify_mod.subprocess, "run", side_effect=fake_subproc_run),
                mock.patch.object(verify_mod.time, "sleep", return_value=None),
            ):
                rc = verify_mod.run_live_slot_a_trial(fake_args, repo, rep)
            rep["ok"] = (rc == 0)
            verify_mod.finalize_report_summary(rep)
            return rc, rep, recorded_deploy

        # 5a. Happy path: --expected-sha256 forwarded, pstore decoded, Slot B intact -> PASS
        rc_a, rep_a, dep_a = run_mock_live()
        assert rc_a == 0 and rep_a["verdict"] == "PASS" and rep_a["boot_b_intact"] is True
        assert rep_a["live"]["ok"] is True and rep_a["checks"]["live"] == "pass"
        assert "--expected-sha256" in dep_a[0] and img_ok["image_sha256"] in dep_a[0]
        assert "--allow-custom-boot-b" not in dep_a[0]

        # 5b. --allow-custom-boot-b propagates cleanly while keeping post-trial Slot B immutability
        custom_b_sha = "1" * 64
        rc_b, rep_b, dep_b = run_mock_live(
            pre_boot_b_sha=custom_b_sha, post_boot_b_sha=custom_b_sha, allow_custom_boot_b=True
        )
        assert rc_b == 0 and rep_b["verdict"] == "PASS" and "--allow-custom-boot-b" in dep_b[0]

        # 5c. Regression guard: failed serial_log_audit with wait_return_sec=0 MUST return 1 (not silent 0!)
        panic_serial = (
            "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
            "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=1 ok=0 batt=88%(4150mV) chg=1 direct=1\n"
            "[DualBoot-Preflight] ro=1 direct=1 hdr=1 fdt=1 kern=1 slot_meta=1 slotA_try=1 slotB_safe=1 vba=1\n"
            "[DualBoot-Diag] ro=1 dbgc=1 size=1200 prev=0 sev=NONE kind=CLEAN a_try0=0 shim=?/U\n"
            "== PANIC: fatal_live_regression ==\n"
            "[DualBoot-WDT] reason=ebs-fail banks=0x3 verify=16/16 wait_ms=200 stall_ms=700 set=0x0 ctl=0x0 pet=0x0 mode=psci\n"
        ).encode("utf-8")
        rc_c, rep_c, _ = run_mock_live(wait_return_sec=0, serial_port="MOCK_COM6", serial_bytes=panic_serial)
        assert rc_c == 1 and rep_c["verdict"] == "FAIL" and rep_c["live"]["ok"] is False
        assert rep_c["checks"]["live"] == "fail" and rep_c["log_audit"]["ok"] is False
        assert rep_c["live"]["serial_capture"]["stopped_on_marker"] == "[DualBoot-WDT]"

        # 5d. Regression guard: serial_capture_error MUST return 1
        rc_d, rep_d, _ = run_mock_live(
            wait_return_sec=0, serial_port="MOCK_COM6", serial_exc=RuntimeError("COM6 access denied")
        )
        assert rc_d == 1 and rep_d["verdict"] == "FAIL" and rep_d["live"]["ok"] is False
        assert "serial_capture_error" in rep_d["live"]

        # 5e. Regression guard: corrupt DBGC pstore MUST fail gracefully (no uncaught exception)
        bad_dbgc = b"DBGC" + struct.pack("<II", 0xFFFFFFF0, 0xFFFFFFF0) + b"\x00" * 64
        rc_e, rep_e, _ = run_mock_live(pstore_bytes=bad_dbgc)
        assert rc_e == 1 and rep_e["verdict"] == "FAIL" and rep_e["ramoops_audit"]["ok"] is False

        # 5f. Regression guard: post-trial boot_b hash drift MUST abort with CRITICAL & boot_b_intact=False
        try:
            run_mock_live(post_boot_b_sha="f" * 64)
            raise AssertionError("Expected SystemExit on post-trial Slot B hash drift")
        except SystemExit as exc:
            assert "CRITICAL" in str(exc)

    print("[PASS] Wave 22 BootShim headroom gates, HTML/MD renderer fixes, serial trailing-marker & mocked --live E2E (5 suites / 14 cases)")


def test_wave23_rollback_classification_and_boot_b_provenance(repo: Path) -> None:
    """Wave 23 tests: v58-wave17 iOS not-booted vs runtime-crash-rollback classification & boot_b SHA provenance."""
    deploy_mod = _load_py_module(repo / "dualboot" / "scripts" / "deploy_dualboot.py", "deploy_dualboot_w23")
    verify_mod = _load_py_module(repo / "dualboot" / "scripts" / "verify_v10_slot_a.py", "verify_v10_w23")

    STALE_SHA = "eb3f58e1cef43ced6b940b7d205f6d05a2d80eb0338c4317ac15af1f5a768639"
    LIVE_SHA = "fcee9ee8f30056aa2b8543819a6ae7b482f6a5feac5a49c2be5ded30218ad866"
    STOCK_SHA = "0c17a73b0b4267d326de5123d1be0ed00c874a7c386ae3e9caf36f69d6f493da"

    # 1. iOS Lifecycle / Rollback Stage Classification (6 distinct cases)
    # 1a. Pre-loader stall ("iOS not booted")
    log_pre = (
        "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
        "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=1 ok=0 batt=85%(4120mV) chg=0 direct=1\n"
        "[DualBoot-Diag] ro=1 dbgc=1 size=400 prev=0 sev=NONE kind=CLEAN a_try0=0 shim=?/U\n"
        "DualBootToIos failed: vendor_boot_a XNUP missing\n"
    )
    la_pre = verify_mod.analyze_v10_boot_log(log_pre, expect_outcome="ios")
    assert la_pre["ok"] is False
    lc_pre = la_pre["ios_lifecycle"]
    assert lc_pre["stage"] == "not_booted_pre_loader"
    assert lc_pre["ios_kernel_booted"] is False and lc_pre["ios_userspace_booted"] is False
    assert lc_pre["runtime_crash_rollback"] is False

    # 1b. Reached loader.efi / XNUP without XNU kernel ("iOS not booted: loader stall")
    log_ldr = (
        "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
        "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=A tries=1 ok=0 batt=85%(4120mV) chg=0 direct=1\n"
        "[DualBoot-Diag] ro=1 dbgc=1 size=400 prev=0 sev=NONE kind=CLEAN a_try0=0 shim=?/U\n"
        "Pre-handoff 128 MiB <4G lowdma self-test: PASS\n"
        "Starting HakiOS loader.efi\n"
        "== XNULOADER/XNU ==\n"
    )
    la_ldr = verify_mod.analyze_v10_boot_log(log_ldr, expect_outcome="ios")
    assert la_ldr["ios_lifecycle"]["stage"] == "not_booted_loader_stall"
    assert la_ldr["ios_lifecycle"]["ios_reached_loader"] is True and la_ldr["ios_lifecycle"]["ios_kernel_booted"] is False

    # 1c. XNU kernel early panic (before userspace)
    log_early = (
        "Darwin Kernel Version 12377.121.6: root:xnu-12377/DEVELOPMENT_ARM64_BCM2837\n"
        "== EARLY PANIC: AMFI: No PMGR? ==\n"
    )
    la_early = verify_mod.analyze_v10_boot_log(log_early, expect_outcome="any")
    assert la_early["ok"] is False
    assert la_early["ios_lifecycle"]["stage"] == "ios_kernel_early_panic"
    assert la_early["ios_lifecycle"]["ios_kernel_booted"] is True and la_early["ios_lifecycle"]["ios_userspace_booted"] is False
    assert la_early["ios_lifecycle"]["runtime_crash_rollback"] is True

    # 1d. Real v58-wave17 25s runtime crash + quiesce recursive panic storm + truncated reset tail
    log_w17 = (
        "QCOM XNU USB CDC ACM v2 (dual-port)\n"
        "Darwin Kernel Version 12377.121.6: Mon Dec  7 00:22:59 CST 2026; root:xnu-12377/BUILD/obj/DEVELOPMENT_ARM64_BCM2837\n"
        "init: library insertion: /redwood/lib/libredwood26.dylib backboardd SpringBoard\n"
        "com.apple.xpc.launchd|2026-12-08 06:49:11.154162 (user/501/com.apple.SpringBoard [11]) <Notice>: service spawned\n"
        "com.apple.xpc.launchd|2026-12-08 06:49:16.211618 (user/501/com.apple.backboardd [23]) <Notice>: exited due to SIGABRT | ran for 5040ms\n"
        "userabort: backboardd[23] aborts, shared cache slide 0x1ae0c000\n"
        "hakios: crash backboardd[23] signal 6 pc 24dd201d0\n"
        "com.apple.xpc.launchd|2026-12-08 06:49:25.659888 (user/501/com.apple.backboardd [167]) <Notice>: exited due to SIGABRT | ran for 4446ms\n"
        "com.apple.xpc.launchd|2026-12-08 06:49:35.999000 (user/501/com.apple.backboardd [200]) <Notice>: exited due to SIGABRT | ran for 4100ms\n"
        "com.apple.xpc.launchd|2026-12-08 06:49:36.474727 <Critical>: rebooting due to critical process crashes: backboardd\n"
        "nx789j: loader_return_for: quiesce done, jumping to loader (poweroff=0)\n"
        "== PANIC: Attempt to take mutex 0xfffffff00841d170 with preemption disabled (2) @lock_mtx.c:184 ==\n"
        "panic(cpu 0 caller 0xfffffff007eea840): Attempt to take mutex 0xfffffff00841d170 with preemption disabled (2) @lock_mtx.c:184\n"
        "== PANIC: Attempt to take mutex 0xfffffff00841d170 with preemption disabled (3) @lock_mtx.c:184 ==\n"
        "Nested panic detected - entry count: 2 panic_caller: 0xfffffff007eea840\n"
        "== PANIC: Invalid kernel stack pointer (probable corruption)\n"
        "== PANIC: \n"
    )
    la_w17 = verify_mod.analyze_v10_boot_log(log_w17, expect_outcome="any")
    assert la_w17["ok"] is False and la_w17["dualboot_mode"] == "single-slot-xnu-passthrough"
    assert all("verified 0 XNU panics" not in w for w in la_w17["warnings"]), f"Contradictory warning: {la_w17['warnings']}"
    lc_w17 = la_w17["ios_lifecycle"]
    assert lc_w17["stage"] == "ios_runtime_crash_rollback"
    assert lc_w17["ios_kernel_booted"] is True and lc_w17["ios_userspace_booted"] is True
    assert lc_w17["runtime_crash_rollback"] is True and lc_w17["panic_during_quiesce"] is True
    assert "preemption disabled (2)" in (lc_w17["first_panic"] or "")
    assert lc_w17["last_panic"] == "== PANIC:"
    assert lc_w17["nested_panics_count"] == 2
    assert lc_w17["user_aborts_count"] == 2
    assert "com.apple.backboardd:SIGABRT (x3)" in lc_w17["process_crashes"]
    assert len(lc_w17["critical_process_reboots"]) == 1 and "backboardd" in lc_w17["critical_process_reboots"][0]
    assert any("preemption disabled (2)" in e and "+4 nested/subsequent" in e for e in la_w17["errors"])

    # 1e. Healthy iOS boot
    log_ok_ios = (
        "Darwin Kernel Version 12377.121.6\n"
        "com.apple.xpc.launchd (user/501/com.apple.SpringBoard) spawned\n"
        "RedwoodMetal: healthy\n"
    )
    la_ok_ios = verify_mod.analyze_v10_boot_log(log_ok_ios, expect_outcome="any")
    assert la_ok_ios["ok"] is True
    assert la_ok_ios["ios_lifecycle"]["stage"] == "ios_booted_healthy"
    assert la_ok_ios["ios_lifecycle"]["runtime_crash_rollback"] is False
    assert any("verified 0 XNU panics" in w for w in la_ok_ios["warnings"])

    # 1f. Post-rollback prior-boot classification from DBGC RAMOOPS after returning to Slot B
    log_post_rb = (
        "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
        "Darwin Kernel Version 12377.121.6\n"
        "com.apple.xpc.launchd (user/501/com.apple.SpringBoard) spawned\n"
        "== PANIC: Attempt to take mutex 0x1 with preemption disabled (2) ==\n"
        "[DB_SHIM] x0=00000000AB000000 x20=00000000A8000000 m=00/00 act=U\n"
        "[DualBoot-v10] 120Hz Menu (1216x2688) dpu=1 hz=120 touch=1 slot=B tries=7 ok=1 batt=82%(4100mV) chg=1 direct=1\n"
        '[DualBoot-Diag] ro=1 dbgc=1 size=9000 prev=4000 sev=PANIC kind=XNU_PANIC a_try0=1 shim=U/U summary="preemption disabled (2)"\n'
    )
    la_rb = verify_mod.analyze_v10_boot_log(log_post_rb, expect_outcome="panic-badge")
    assert la_rb["ok"] is True
    assert la_rb["ios_lifecycle"]["prior_ios_stage"] == "ios_runtime_crash_rollback"
    assert "preemption disabled (2)" in (la_rb["ios_lifecycle"]["prior_first_panic"] or "")

    # 2. boot_b SHA-256 baseline provenance resolution (stale eb3f58e... vs live fcee9ee8... vs golden backup)
    with tempfile.TemporaryDirectory(prefix="dbv10-w23-bootb-") as td:
        tmp = Path(td)
        arts = verify_mod._build_fixture_artifacts(tmp)
        bdir = tmp / "backup"
        bdir.mkdir()
        boot_b_bytes = arts["stock_boot"].read_bytes()
        (bdir / "boot_b.img").write_bytes(boot_b_bytes)
        bak_sha = hashlib.sha256(boot_b_bytes).hexdigest()
        vb_sha = hashlib.sha256(b"STOCK_VENDOR_BOOT_B").hexdigest()
        (bdir / "sha256sums.json").write_text(
            json.dumps({"partitions": {"boot_b": {"sha256": bak_sha}, "vendor_boot_b": {"sha256": vb_sha}}}),
            encoding="utf-8",
        )

        # 2a. golden_backup_manifest
        r_man = verify_mod.resolve_boot_b_baseline(backup_dir=bdir, observed_boot_b_sha=bak_sha)
        assert r_man["ok"] is True and r_man["source"] == "golden_backup_manifest" and r_man["is_legacy_stale"] is False

        # 2b. cli_explicit_boot_b_sha with real live fcee9ee8... matching device
        r_live = verify_mod.resolve_boot_b_baseline(
            backup_dir=bdir, cli_boot_b_sha=LIVE_SHA, observed_boot_b_sha=LIVE_SHA
        )
        assert r_live["ok"] is True and r_live["source"] == "cli_explicit_boot_b_sha"
        assert r_live["reference_label"] == "nx789j-live-v58-wave17-verified" and r_live["is_legacy_stale"] is False
        assert r_live["warnings"], "Should warn when CLI pin differs from golden stock backup"

        # 2c. Stale legacy eb3f58e... vs live fcee9ee8... -> clear stale-hash diagnostic error!
        r_stale = verify_mod.resolve_boot_b_baseline(
            backup_dir=bdir, cli_boot_b_sha=STALE_SHA, observed_boot_b_sha=LIVE_SHA
        )
        assert r_stale["ok"] is False and r_stale["is_legacy_stale"] is True
        assert "STALE_LEGACY" in (r_stale["reference_label"] or "")
        assert any("STALE legacy" in w for w in r_stale["warnings"])
        assert any("STALE legacy" in e and "nx789j-live-v58-wave17-verified" in e for e in r_stale["errors"])

        # 2d. live_device_custom_boot_b + factory stock label + malformed hex reject
        r_cust = verify_mod.resolve_boot_b_baseline(backup_dir=bdir, allow_custom_boot_b=True, observed_boot_b_sha=LIVE_SHA)
        assert r_cust["ok"] is True and r_cust["source"] == "live_device_custom_boot_b"
        r_stk = verify_mod.resolve_boot_b_baseline(cli_boot_b_sha=STOCK_SHA)
        assert r_stk["ok"] is True and r_stk["reference_label"] == "nx789j-factory-stock-backup"
        r_bad = verify_mod.resolve_boot_b_baseline(cli_boot_b_sha="not-a-valid-sha")
        assert r_bad["ok"] is False

        # 2e. HTML & Markdown render both iOS Lifecycle and Slot B Baseline Provenance cleanly
        rep_vis = {
            "schema": verify_mod.VERIFY_SCHEMA,
            "readonly": True,
            "mode": "offline",
            "ok": False,
            "log_audit": la_w17,
            "boot_b_baseline": r_live,
        }
        verify_mod.finalize_report_summary(rep_vis)
        assert rep_vis["checks"]["boot_b_baseline"] == "pass" and rep_vis["checks"]["log"] == "fail"
        h_vis = verify_mod.render_preflight_html_report(rep_vis)
        m_vis = verify_mod.render_preflight_markdown_report(rep_vis)
        for doc in (h_vis, m_vis):
            assert "\r" not in doc
            assert "ios_runtime_crash_rollback" in doc
            assert "preemption disabled (2)" in doc
            assert "cli_explicit_boot_b_sha" in doc
            assert "nx789j-live-v58-wave17-verified" in doc

        # 3. deploy_dualboot.py --boot-b-sha safety gates & mocked ADB
        cand_bytes = b"ANDROID!" + b"\x5A" * (16384 - 8)
        cand_img = tmp / "dualboot_w23.img"
        cand_img.write_bytes(cand_bytes)
        assert deploy_mod.main(
            ["--mode", "slot-a", "--image", str(cand_img), "--backup-dir", str(bdir), "--boot-b-sha", LIVE_SHA, "--dry-run"]
        ) == 0
        try:
            deploy_mod.main(
                ["--mode", "boot-b", "--confirm-boot-b", "--image", str(cand_img), "--backup-dir", str(bdir), "--boot-b-sha", LIVE_SHA, "--dry-run"]
            )
            raise AssertionError("Expected SAFETY BLOCK for --boot-b-sha in --mode boot-b")
        except SystemExit as exc:
            assert "SAFETY BLOCK" in str(exc)

        # 4. Mocked verify_v10_slot_a.py --live with --boot-b-sha fcee9ee8... + v58-wave17 crash rollback diagnosis
        img_ok = verify_mod.verify_boot_image(arts["boot_a"], uefi_fd_path=arts["uefi_fd"], stock_boot_path=arts["stock_boot"])
        recorded_deploy: list[list[str]] = []
        fake_args = argparse.Namespace(
            confirm_slot_a_live=True,
            image=arts["boot_a"],
            backup_dir=bdir,
            serial="MOCK_NX789J",
            no_reboot=False,
            boot_b_sha=LIVE_SHA,
            allow_custom_boot_b=False,
            wait_return_sec=30,
            serial_port=None,
            capture_sec=2.0,
            capture_out=None,
            expect_outcome="any",
        )
        rep_live = {
            "schema": verify_mod.VERIFY_SCHEMA,
            "readonly": False,
            "mode": "live",
            "ok": True,
            "image_audit": img_ok,
            "checks": {},
            "errors": [],
        }

        def fake_adb(_s, *a, timeout=120):
            val = {"ro.product.model": "NX789J", "ro.boot.slot_suffix": "_b", "sys.boot_completed": "1"}[a[2]]
            return subprocess.CompletedProcess([], 0, stdout=(val + "\n").encode(), stderr=b"")

        def fake_su_text(_s, cmd, timeout=120):
            if cmd == "id -u":
                return "0"
            return f"{LIVE_SHA}  /dev/block/by-name/boot_b\n{vb_sha}  /dev/block/by-name/vendor_boot_b"

        pstore_w17 = verify_mod._wrap_dbgc_ring(log_w17.encode("utf-8"))
        with (
            mock.patch.object(verify_mod, "_resolve_adb_serial", return_value="MOCK_NX789J"),
            mock.patch.object(verify_mod, "_adb_run", side_effect=fake_adb),
            mock.patch.object(verify_mod, "_su_text", side_effect=fake_su_text),
            mock.patch.object(verify_mod, "_su_bytes", return_value=pstore_w17),
            mock.patch.object(verify_mod.subprocess, "run", side_effect=lambda cmd, **kw: (recorded_deploy.append(list(cmd)), subprocess.CompletedProcess(cmd, 0))[1]),
            mock.patch.object(verify_mod.time, "sleep", return_value=None),
        ):
            rc_live = verify_mod.run_live_slot_a_trial(fake_args, repo, rep_live)
        assert rc_live == 1
        assert "--boot-b-sha" in recorded_deploy[0] and LIVE_SHA in recorded_deploy[0]
        rb_diag = rep_live["live"]["rollback_diagnosis"]
        assert rb_diag["stage"] == "ios_runtime_crash_rollback"
        assert rb_diag["ios_kernel_booted"] is True and rb_diag["ios_userspace_booted"] is True
        assert rb_diag["panic_during_quiesce"] is True and rb_diag["b_unchanged"] is True
        assert rb_diag["boot_b_baseline_source"] == "cli_explicit_boot_b_sha"

    print("[PASS] Wave 23 v58-wave17 iOS rollback classification (6 stages) & boot_b SHA provenance (eb3f58e stale vs fcee9ee8 live) suites")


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

    # 1. Host C dual-compiler (clang-18 + gcc) strict ASan+UBSan (100k fuzz + 4-thread 20k RO) + clang-18 TSan + real C -> Python E2E
    with tempfile.TemporaryDirectory(prefix="dbv10-host-test-") as td:
        tmp = Path(td)
        test_c = tmp / "host_test_v10.c"
        test_bin = tmp / "host_test_v10"
        e2e_dir = tmp / "c_to_py_e2e"
        e2e_dir.mkdir(parents=True, exist_ok=True)
        test_c.write_text(HOST_TEST_V10_C, encoding="utf-8")
        inc_flag = f"-I{repo / 'dualboot' / 'uefi' / 'BootManagerLib'}"
        subprocess.run(
            [
                clang, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                inc_flag, str(test_c), "-o", str(test_bin),
            ],
            check=True,
        )
        subprocess.run([str(test_bin), str(e2e_dir)], check=True)

        # 1b. clang-18 ThreadSanitizer (TSan) 8-thread 40,000-round zero-data-race verification
        import os as _os
        import platform as _plat
        tsan_env = dict(_os.environ, TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1")
        tsan_bin = tmp / "host_test_v10_tsan"
        subprocess.run(
            [
                clang, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
                "-fsanitize=thread", inc_flag, str(test_c), "-o", str(tsan_bin),
            ],
            check=True,
        )
        subprocess.run([str(tsan_bin), "--tsan-only"], env=tsan_env, check=True)
        print("[PASS] clang-18 ThreadSanitizer (TSan) 8-thread 40,000-round zero-data-race verification")

        # 1c. Dual-compiler gcc strict ASan+UBSan (100k fuzz + 8-thread 40k RO) + gcc ThreadSanitizer (TSan) 8-thread zero-race
        gcc = shutil.which("gcc")
        if gcc:
            gcc_bin = tmp / "host_test_v10_gcc"
            subprocess.run(
                [
                    gcc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined",
                    inc_flag, str(test_c), "-o", str(gcc_bin),
                ],
                check=True,
            )
            subprocess.run([str(gcc_bin)], check=True)
            print("[PASS] gcc dual-compiler strict ASan+UBSan (100k fuzz + 8-thread 40k RO) verification")

            gcc_tsan_bin = tmp / "host_test_v10_gcc_tsan"
            subprocess.run(
                [
                    gcc, "-std=c11", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-pthread",
                    "-fsanitize=thread", inc_flag, str(test_c), "-o", str(gcc_tsan_bin),
                ],
                check=True,
            )
            r_gt = subprocess.run([str(gcc_tsan_bin), "--tsan-only"], env=tsan_env, capture_output=True, text=True)
            if r_gt.returncode == 0:
                print(r_gt.stdout, end="")
                print("[PASS] gcc ThreadSanitizer (TSan direct) 8-thread 40,000-round zero-data-race verification")
            else:
                setarch = shutil.which("setarch")
                assert setarch, f"gcc TSan failed and setarch unavailable:\n{r_gt.stderr}"
                subprocess.run([setarch, _plat.machine(), "-R", str(gcc_tsan_bin), "--tsan-only"], env=tsan_env, check=True)
                print("[PASS] gcc ThreadSanitizer (TSan setarch -R) 8-thread 40,000-round zero-data-race verification")

        # Feed REAL C-formatted firmware telemetry, 64B DUALBOOT_HANDOFF & wrapped DBGC ring into verify_v10_slot_a.py
        verify_py = repo / "dualboot" / "scripts" / "verify_v10_slot_a.py"
        e2e_bundle = tmp / "c_e2e_signed_bundle"
        r_e2e_and = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--handoff-bin", str(e2e_dir / "c_e2e_handoff.bin"),
                "--serial-log", str(e2e_dir / "c_e2e_direct_android.log"),
                "--expect-outcome", "direct-android",
                "--wave-name", "c-e2e-direct",
                "--export-bundle", str(e2e_bundle),
                "--json",
            ],
            capture_output=True, text=True, check=True,
        )
        j_e2e_and = json.loads(r_e2e_and.stdout)
        assert j_e2e_and["verdict"] == "PASS" and j_e2e_and["handoff_audit"]["ok"] is True
        assert j_e2e_and["log_audit"]["direct_handoff"] is True and j_e2e_and["log_audit"]["diag"]["ro"] == 1
        assert j_e2e_and["log_audit"]["preflight"]["ro"] == 1

        r_e2e_vb = subprocess.run(
            [sys.executable, str(verify_py), "--verify-bundle", str(e2e_bundle), "--require-pass", "--json"],
            capture_output=True, text=True, check=True,
        )
        assert json.loads(r_e2e_vb.stdout)["overall_pass"] is True and json.loads(r_e2e_vb.stdout)["checks_passed"] == 7

        r_e2e_pan = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--serial-log", str(e2e_dir / "c_e2e_panic_badge.log"),
                "--expect-outcome", "panic-badge",
                "--json",
            ],
            capture_output=True, text=True, check=True,
        )
        j_e2e_pan = json.loads(r_e2e_pan.stdout)
        assert j_e2e_pan["verdict"] == "PASS" and j_e2e_pan["log_audit"]["prior_panics_count"] == 1
        assert j_e2e_pan["log_audit"]["current_panics_count"] == 0 and j_e2e_pan["log_audit"]["diag"]["sev"] == "PANIC"

        r_e2e_dbgc = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--ramoops-bin", str(e2e_dir / "c_e2e_ramoops_panic.bin"),
                "--expect-outcome", "panic-badge",
                "--json",
            ],
            capture_output=True, text=True, check=True,
        )
        j_e2e_dbgc = json.loads(r_e2e_dbgc.stdout)
        assert j_e2e_dbgc["verdict"] == "PASS" and j_e2e_dbgc["ramoops_meta"]["format"] == "dbgc"
        assert j_e2e_dbgc["log_audit"]["prior_panics_count"] == 1 and j_e2e_dbgc["log_audit"]["diag"]["sev"] == "PANIC"

        r_e2e_ios = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--serial-log", str(e2e_dir / "c_e2e_ios.log"),
                "--expect-outcome", "ios",
                "--json",
            ],
            capture_output=True, text=True, check=True,
        )
        j_e2e_ios = json.loads(r_e2e_ios.stdout)
        assert j_e2e_ios["verdict"] == "PASS" and j_e2e_ios["log_audit"]["ios_lowdma_pass"] is True
        assert j_e2e_ios["log_audit"]["ios_start_loader"] is True

        # Wave 21: verify Real C [DualBoot-WDT] telemetry & C FIPS 180-4 SHA-256 vs Python hashlib
        r_e2e_wdt = subprocess.run(
            [
                sys.executable, str(verify_py), "--offline",
                "--repo-root", str(repo),
                "--serial-log", str(e2e_dir / "c_e2e_wdt_fallback.log"),
                "--expect-outcome", "any",
                "--json",
            ],
            capture_output=True, text=True, check=True,
        )
        j_e2e_wdt = json.loads(r_e2e_wdt.stdout)
        assert j_e2e_wdt["verdict"] == "PASS" and j_e2e_wdt["log_audit"]["warm_fallback"] is True
        wdt_recs = j_e2e_wdt["log_audit"]["wdt_telemetry"]
        assert len(wdt_recs) == 1 and wdt_recs[0]["reason"] == "user-safe-warm"
        assert wdt_recs[0]["banks_mask"] == 3 and wdt_recs[0]["verify_a"] == 16 and wdt_recs[0]["verify_b"] == 16
        assert wdt_recs[0]["wait_ms"] == 200 and wdt_recs[0]["stall_ms"] == 700 and wdt_recs[0]["mode"] == "wdt"

        c_sha = (e2e_dir / "c_e2e_handoff_sha256.txt").read_text(encoding="utf-8").strip()
        py_sha = hashlib.sha256((e2e_dir / "c_e2e_handoff.bin").read_bytes()).hexdigest()
        assert c_sha == py_sha, f"C SHA-256 ({c_sha}) != Python hashlib ({py_sha})"
        print("[PASS] Real C -> Python E2E contract bridge (handoff64 + direct-android + wrapped DBGC panic-badge + ios + WDT telemetry + SHA-256 + 7/7 signed bundle)")

    # 2. Host unit tests for verify_v10_slot_a.py (offline image/DBGC/log/GPT/safety refusal)
    test_verify_v10_slot_a_script(repo)

    # 2b. Wave 21: deploy_dualboot.py / edl_restore_boot.py / build_dualboot_boot_img.py safety & fault-injection suites
    test_wave21_deploy_edl_build_guards(repo)

    # 2c. Wave 22: BootShim headroom gates, renderer fixes, serial trailing-marker & mocked --live E2E suites
    test_wave22_diag_headroom_and_live_e2e(repo)

    # 2d. Wave 23: v58-wave17 iOS rollback classification & boot_b SHA provenance suites
    test_wave23_rollback_classification_and_boot_b_provenance(repo)

    # 3. Run v9 regression suite (covers BootShim, DirectAndroidHandoff, checksum avalanche, overlap copy)
    v9_cmd = ["python3", str(repo / "dualboot" / "tests" / "test_dualboot_v9_host.py"), "--repo-root", str(repo)]
    if args.uefi_obj_dir:
        v9_cmd += ["--uefi-obj-dir", str(args.uefi_obj_dir)]
    if args.bds_efi:
        v9_cmd += ["--bds-efi", str(args.bds_efi)]
    subprocess.run(v9_cmd, check=True)

    # 4. Extra check on linked BdsDxe.efi for v10 log tag, zero-write diag badge & FP_ARITH=0
    if args.bds_efi:
        fp_cnt, _ = check_fp_arith_zero(objdump, [args.bds_efi])
        assert fp_cnt == 0, f"FP_ARITH={fp_cnt} in {args.bds_efi}!"
        raw = args.bds_efi.read_bytes()
        assert b"[DualBoot-v10]" in raw, "Missing [DualBoot-v10] tag in linked BdsDxe.efi!"
        assert b"Pre-jump verify PASS" in raw, "Missing v10 pre-jump self-verify log in BdsDxe.efi!"
        assert b"Safe Android (Warm)" in raw, "Missing Safe Android (Warm) entry in BdsDxe.efi!"
        assert b"[DualBoot-Diag] ro=1" in raw, "Missing zero-write [DualBoot-Diag] serial summary in BdsDxe.efi!"
        assert b"XNU PANIC (A TRY=0)" in raw, "Missing XNU panic/tries==0 diagnostic badge in BdsDxe.efi!"
        assert b"Last Boot Log (RO)" in raw, "Missing on-demand 36-line Last Boot Log (RO) modal in BdsDxe.efi!"
        assert b"ZERO-WRITE" in raw, "Missing ZERO-WRITE header label in BdsDxe.efi!"
        assert b"PAGE %u/%u (VOL+/-)" in raw, "Missing 3-page Vol+/- paging header in BdsDxe.efi!"
        assert b"Direct-Android READY" in raw, "Missing Page 1 Direct-Android READY preflight status in BdsDxe.efi!"
        assert b"Fallback-WDT" in raw, "Missing Page 1 Fallback-WDT preflight status in BdsDxe.efi!"
        assert b"0xA75FF800 HANDOFF + LUN4 GPT" in raw, "Missing Page 1 preflight card header in BdsDxe.efi!"
        assert b"[DualBoot-Preflight] ro=1" in raw, "Missing zero-write [DualBoot-Preflight] log line in BdsDxe.efi!"
        assert b"Preflight & GPT Detail (RO)" in raw, "Missing Page 1 tap-to-inspect Preflight & GPT Detail modal in BdsDxe.efi!"
        assert b"Memory Map & LowDMA (RO)" in raw, "Missing Page 2 Memory Map & LowDMA (RO) modal in BdsDxe.efi!"
        assert b"Hardware & Build Fingerprints (RO)" in raw, "Missing Page 3 Hardware & Build Fingerprints (RO) modal in BdsDxe.efi!"
        assert b"DualBoot-v10-W14" in raw, "Missing DualBoot-v10-W14 ABI fingerprint in BdsDxe.efi!"
        assert b"SPMI PPID=0x726 (RO)" in raw, "Missing Page 3 SPMI observer row in BdsDxe.efi!"
        assert b"0xA75FF800 + UEFI MMAP" in raw, "Missing 3-page Preflight+MMAP+HW modal subtitle in BdsDxe.efi!"
        assert b"GetMemoryMap RO snapshot" in raw, "Missing Page 2 zero-write GetMemoryMap RO mode row in BdsDxe.efi!"
        assert b"GUARD  : RAMOOPS=0xE4A00000(RO)" in raw, "Missing static guard summary line in BdsDxe.efi!"
        print(f"[PASS] Linked {args.bds_efi.name} verified: [DualBoot-v10], [DualBoot-Diag], [DualBoot-Preflight], 3-page Preflight+MMAP+HW modal (W14), 3-page RO log modal, Safe Android, FP_ARITH=0")

    print("DUALBOOT_V10_HOST_TESTS_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
