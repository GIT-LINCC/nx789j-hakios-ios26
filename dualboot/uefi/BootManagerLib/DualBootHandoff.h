/**
  Shared DualBoot v9 Direct-Android Handoff Contract & Validation Logic.
  Compiled cleanly in both EDK2 (AArch64 CLANGPDB) and host C unit tests (DUALBOOT_HOST_TEST).
  Pure integer math (-mno-implicit-float safe).
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef _DUALBOOT_HANDOFF_H_
#define _DUALBOOT_HANDOFF_H_

#ifdef DUALBOOT_HOST_TEST
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint8_t  DB_U8;
typedef uint32_t DB_U32;
typedef uint64_t DB_U64;
typedef bool     DB_BOOL;
#define DB_TRUE  true
#define DB_FALSE false
#else
#include <Uefi.h>
typedef UINT8    DB_U8;
typedef UINT32   DB_U32;
typedef UINT64   DB_U64;
typedef BOOLEAN  DB_BOOL;
#define DB_TRUE  TRUE
#define DB_FALSE FALSE
#endif

/* Fixed reserved physical addresses in NX789J MemoryMapLib.c:
 *   UEFI_FD_Reserved: [0xA7400000, 0xA7600000) (2 MiB, BsData, WRITE_BACK)
 *   UEFI_Stack:       [0xA760D000, 0xA764D000) (256 KiB, live DXE stack! NEVER overwrite while UEFI runs!)
 *   Kernel:           [0xA8000000, 0xB8000000) (256 MiB, Reserv, WRITE_BACK_XN)
 */
#define DUALBOOT_HANDOFF_PA          0xA75FF800ULL
#define DUALBOOT_HANDOFF_MAGIC       0x395646484244584EULL /* "NXDBHFV9" */
#define DUALBOOT_HANDOFF_SEED        0x9E3779B97F4A7C15ULL
#define DUALBOOT_HANDOFF_MUL         0xBF58476D1CE4E5B9ULL

/* Independent 4 KiB PIC trampoline page inside UEFI_FD_Reserved (disjoint from UEFI_Stack!) */
#define DUALBOOT_DIRECT_TRAMP_PA     0xA75FE000ULL
#define DUALBOOT_DIRECT_TRAMP_SIZE   0x00001000ULL

#define DUALBOOT_UEFI_STACK_BASE     0xA760D000ULL
#define DUALBOOT_UEFI_STACK_SIZE     0x00040000ULL

#define DUALBOOT_ANDROID_TARGET_PA   0xA8000000ULL
#define DUALBOOT_KERNEL_WIN_END      0xB8000000ULL
#define DUALBOOT_ANDROID_ARM64_MAGIC 0x644D5241U /* "ARM\x64" LE at offset 0x38 */
#define DUALBOOT_FDT_MAGIC_BE        0xD00DFEEDU
#define DUALBOOT_FDT_MAX_BYTES       0x00200000ULL /* ARM64 booting.rst: <= 2 MiB */
#define DUALBOOT_MAX_KERNEL_BYTES    0x08000000ULL /* 128 MiB */

#define DUALBOOT_GICD_BASE           0x16000000ULL
#define DUALBOOT_GICR_BASE           0x16080000ULL

/* 64-byte handoff block populated by BootShim.Dualboot.S before entering SILICIUM_UEFI.fd */
typedef struct {
  DB_U64  Magic;             /* +0x00 */
  DB_U64  FdtPa;             /* +0x08 */
  DB_U64  ShimHeadPa;        /* +0x10 */
  DB_U64  AndroidOffset;     /* +0x18 */
  DB_U64  AndroidBytes;      /* +0x20 */
  DB_U64  AndroidImageSize;  /* +0x28 */
  DB_U64  FdtTotalSize;      /* +0x30 */
  DB_U64  Checksum;          /* +0x38 */
} DUALBOOT_HANDOFF;

/* Argument block consumed by DualBootDirectEnterAsm() immediately after ExitBootServices() */
typedef struct {
  DB_U64  DstPa;             /* +0x00: 0xA8000000 */
  DB_U64  SrcPa;             /* +0x08: ShimHeadPa + AndroidOffset */
  DB_U64  CopyBytes;         /* +0x10: ALIGN_UP(AndroidBytes, 16) */
  DB_U64  ImageSize;         /* +0x18: AndroidImageSize */
  DB_U64  FdtPa;             /* +0x20: FDT physical address */
  DB_U64  FdtTotalSize;      /* +0x28: FDT totalsize */
  DB_U64  TrampolinePa;      /* +0x30: 0xA75FE000 */
  DB_U64  GicdBase;          /* +0x38: 0x16000000 or 0 */
  DB_U64  GicrBase;          /* +0x40: current-CPU GICR base or 0 */
  DB_U64  HandoffPa;         /* +0x48: 0xA75FF800 */
} DUALBOOT_DIRECT_ARGS;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert (sizeof (DUALBOOT_HANDOFF) == 64, "DUALBOOT_HANDOFF must be 64 bytes");
_Static_assert (sizeof (DUALBOOT_DIRECT_ARGS) == 80, "DUALBOOT_DIRECT_ARGS must be 80 bytes");
#endif

static inline DB_U64
DualBootHandoffChecksum (
  const DUALBOOT_HANDOFF  *H
  )
{
  const DB_U64  Fields[7] = {
    H->Magic,
    H->FdtPa,
    H->ShimHeadPa,
    H->AndroidOffset,
    H->AndroidBytes,
    H->AndroidImageSize,
    H->FdtTotalSize
  };
  DB_U64  Acc = DUALBOOT_HANDOFF_SEED;

  for (DB_U32 i = 0; i < 7U; i++) {
    Acc ^= Fields[i];
    Acc *= DUALBOOT_HANDOFF_MUL;
    Acc ^= (Acc >> 31);
  }

  return Acc;
}

static inline DB_BOOL
DualBootRangesOverlap (
  DB_U64  A,
  DB_U64  ALen,
  DB_U64  B,
  DB_U64  BLen
  )
{
  if (ALen == 0ULL || BLen == 0ULL) {
    return DB_FALSE;
  }
  if (A > (~0ULL - ALen) || B > (~0ULL - BLen)) {
    return DB_TRUE;
  }
  return (A < (B + BLen) && B < (A + ALen)) ? DB_TRUE : DB_FALSE;
}

static inline DB_BOOL
DualBootValidateHandoffHeader (
  const DUALBOOT_HANDOFF  *H,
  DB_U64                  *SrcPaOut,
  DB_U64                  *CopyBytesOut,
  const char              **ErrOut
  )
{
  if (H == NULL) {
    if (ErrOut) *ErrOut = "null handoff";
    return DB_FALSE;
  }
  if (H->Magic != DUALBOOT_HANDOFF_MAGIC) {
    if (ErrOut) *ErrOut = "bad handoff magic";
    return DB_FALSE;
  }
  if (H->Checksum != DualBootHandoffChecksum (H)) {
    if (ErrOut) *ErrOut = "bad handoff checksum";
    return DB_FALSE;
  }
  /* ARM64 booting.rst: FDT must be 8-byte aligned and <= 2 MiB */
  if (H->FdtPa == 0ULL || (H->FdtPa & 7ULL) != 0ULL ||
      H->FdtPa < 0x80000000ULL || H->FdtPa >= 0xFFE00000ULL) {
    if (ErrOut) *ErrOut = "invalid fdt_pa";
    return DB_FALSE;
  }
  if (H->FdtTotalSize < 40ULL || H->FdtTotalSize > DUALBOOT_FDT_MAX_BYTES ||
      H->FdtPa > (~0ULL - H->FdtTotalSize)) {
    if (ErrOut) *ErrOut = "invalid fdt_total_size";
    return DB_FALSE;
  }
  if (H->AndroidOffset < 0x1000ULL || (H->AndroidOffset & 0xFFFULL) != 0ULL ||
      H->AndroidOffset > 0x02000000ULL) {
    if (ErrOut) *ErrOut = "invalid android_offset";
    return DB_FALSE;
  }
  if (H->AndroidBytes < 0x10000ULL || H->AndroidBytes > DUALBOOT_MAX_KERNEL_BYTES) {
    if (ErrOut) *ErrOut = "invalid android_bytes";
    return DB_FALSE;
  }
  DB_U64  CopyBytes = (H->AndroidBytes + 15ULL) & ~15ULL;
  if (H->AndroidImageSize < CopyBytes || H->AndroidImageSize > DUALBOOT_MAX_KERNEL_BYTES) {
    if (ErrOut) *ErrOut = "invalid android_image_size";
    return DB_FALSE;
  }
  if (H->ShimHeadPa > (~0ULL - H->AndroidOffset)) {
    if (ErrOut) *ErrOut = "shim_head_pa overflow";
    return DB_FALSE;
  }
  DB_U64  SrcPa = H->ShimHeadPa + H->AndroidOffset;
  if (SrcPa > (~0ULL - CopyBytes)) {
    if (ErrOut) *ErrOut = "src_pa overflow";
    return DB_FALSE;
  }
  if (SrcPa < DUALBOOT_ANDROID_TARGET_PA || (SrcPa + CopyBytes) > DUALBOOT_KERNEL_WIN_END) {
    if (ErrOut) *ErrOut = "src outside Kernel Reserv window";
    return DB_FALSE;
  }
  if ((DUALBOOT_ANDROID_TARGET_PA + H->AndroidImageSize) > DUALBOOT_KERNEL_WIN_END) {
    if (ErrOut) *ErrOut = "dst exceeds Kernel Reserv window";
    return DB_FALSE;
  }
  if (DualBootRangesOverlap (DUALBOOT_ANDROID_TARGET_PA, H->AndroidImageSize,
                             H->FdtPa, H->FdtTotalSize)) {
    if (ErrOut) *ErrOut = "kernel dst overlaps FDT";
    return DB_FALSE;
  }
  if (DualBootRangesOverlap (DUALBOOT_DIRECT_TRAMP_PA, DUALBOOT_DIRECT_TRAMP_SIZE,
                             DUALBOOT_UEFI_STACK_BASE, DUALBOOT_UEFI_STACK_SIZE) ||
      DualBootRangesOverlap (DUALBOOT_DIRECT_TRAMP_PA, DUALBOOT_DIRECT_TRAMP_SIZE,
                             DUALBOOT_ANDROID_TARGET_PA, H->AndroidImageSize) ||
      DualBootRangesOverlap (DUALBOOT_DIRECT_TRAMP_PA, DUALBOOT_DIRECT_TRAMP_SIZE,
                             SrcPa, CopyBytes) ||
      DualBootRangesOverlap (DUALBOOT_DIRECT_TRAMP_PA, DUALBOOT_DIRECT_TRAMP_SIZE,
                             H->FdtPa, H->FdtTotalSize)) {
    if (ErrOut) *ErrOut = "trampoline range conflict";
    return DB_FALSE;
  }

  if (SrcPaOut)     *SrcPaOut     = SrcPa;
  if (CopyBytesOut) *CopyBytesOut = CopyBytes;
  return DB_TRUE;
}

static inline DB_BOOL
DualBootValidateLiveTargets (
  const DUALBOOT_HANDOFF  *H,
  DB_U32                  FdtMagicBe,
  DB_U32                  FdtHdrTotalSizeBe,
  DB_U32                  KernArm64MagicLe,
  DB_U64                  KernTextOffsetLe,
  DB_U64                  KernHdrImageSizeLe,
  DB_U64                  InitrdStart,
  DB_U64                  InitrdEnd,
  const char              **ErrOut
  )
{
  if (FdtMagicBe != DUALBOOT_FDT_MAGIC_BE) {
    if (ErrOut) *ErrOut = "FDT magic != 0xD00DFEED";
    return DB_FALSE;
  }
  if ((DB_U64)FdtHdrTotalSizeBe != H->FdtTotalSize) {
    if (ErrOut) *ErrOut = "FDT totalsize mismatch";
    return DB_FALSE;
  }
  if (KernArm64MagicLe != DUALBOOT_ANDROID_ARM64_MAGIC) {
    if (ErrOut) *ErrOut = "kernel magic != ARM\\x64";
    return DB_FALSE;
  }
  if (KernTextOffsetLe != 0ULL) {
    if (ErrOut) *ErrOut = "nonzero kernel text_offset";
    return DB_FALSE;
  }
  if (KernHdrImageSizeLe != 0ULL && H->AndroidImageSize < KernHdrImageSizeLe) {
    if (ErrOut) *ErrOut = "android_image_size < header image_size";
    return DB_FALSE;
  }
  if (InitrdEnd > InitrdStart) {
    DB_U64  InitrdBytes = InitrdEnd - InitrdStart;
    if (DualBootRangesOverlap (DUALBOOT_ANDROID_TARGET_PA, H->AndroidImageSize,
                               InitrdStart, InitrdBytes)) {
      if (ErrOut) *ErrOut = "kernel dst overlaps initrd";
      return DB_FALSE;
    }
    if (DualBootRangesOverlap (DUALBOOT_DIRECT_TRAMP_PA, DUALBOOT_DIRECT_TRAMP_SIZE,
                               InitrdStart, InitrdBytes)) {
      if (ErrOut) *ErrOut = "trampoline overlaps initrd";
      return DB_FALSE;
    }
  }
  return DB_TRUE;
}

/* Compute VIRT_WDT fallback stall in microseconds: programmed bite time + 500 ms margin,
 * avoiding a fixed 4-second dead wait while preserving reliable VIRT_WDT reset firing. */
static inline DB_U64
DualBootFallbackWdtStallUs (
  DB_U64  WaitMs
  )
{
  if (WaitMs < 200ULL)  WaitMs = 200ULL;
  if (WaitMs > 1500ULL) WaitMs = 1500ULL;
  return (WaitMs + 500ULL) * 1000ULL;
}

/* Overlap-safe byte copy helper (reference C model for host unit testing) */
static inline void
DualBootOverlapCopyModel (
  DB_U8        *Dst,
  const DB_U8  *Src,
  DB_U64       Bytes
  )
{
  if (Bytes == 0ULL || Dst == Src) {
    return;
  }
  if (Dst < Src || Dst >= Src + Bytes) {
    for (DB_U64 i = 0; i < Bytes; i++) {
      Dst[i] = Src[i];
    }
  } else {
    for (DB_U64 i = Bytes; i > 0; i--) {
      Dst[i - 1] = Src[i - 1];
    }
  }
}

#ifndef DUALBOOT_HOST_TEST
VOID
EFIAPI
DualBootDirectEnterAsm (
  IN CONST DUALBOOT_DIRECT_ARGS  *Args
  );
#endif

#endif /* _DUALBOOT_HANDOFF_H_ */
