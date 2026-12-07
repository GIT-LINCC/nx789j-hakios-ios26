/**
  Shared DualBoot v10 Direct-Android Handoff Contract, Strict Pre-Jump Self-Verification,
  Read-Only Battery/Slot/Retry Telemetry Parsers, and Unified Key/Touch Debounce Logic.
  Compiled cleanly in both EDK2 (AArch64 CLANGPDB) and host C unit tests (DUALBOOT_HOST_TEST).
  Pure integer math (-mno-implicit-float safe, FP_ARITH=0).
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef _DUALBOOT_HANDOFF_H_
#define _DUALBOOT_HANDOFF_H_

#ifdef DUALBOOT_HOST_TEST
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint8_t  DB_U8;
typedef uint16_t DB_U16;
typedef uint32_t DB_U32;
typedef int32_t  DB_I32;
typedef uint64_t DB_U64;
typedef bool     DB_BOOL;
#define DB_TRUE  true
#define DB_FALSE false
#else
#include <Uefi.h>
typedef UINT8    DB_U8;
typedef UINT16   DB_U16;
typedef UINT32   DB_U32;
typedef INT32    DB_I32;
typedef UINT64   DB_U64;
typedef BOOLEAN  DB_BOOL;
#define DB_TRUE  TRUE
#define DB_FALSE FALSE
#endif

/* Fixed reserved physical addresses in NX789J MemoryMapLib.c:
 *   SMEM:             [0x81D00000, 0x81F00000) (2 MiB, Reserv, UNCACHED)
 *   UEFI_FD_Reserved: [0xA7400000, 0xA7600000) (2 MiB, BsData, WRITE_BACK)
 *   UEFI_Stack:       [0xA760D000, 0xA764D000) (256 KiB, live DXE stack! NEVER overwrite while UEFI runs!)
 *   Kernel:           [0xA8000000, 0xB8000000) (256 MiB, Reserv, WRITE_BACK_XN)
 *   Ramoops:          [0xE4A00000, 0xE4C00000) (2 MiB, Reserv, UNCACHED_UNBUFFERED_XN; DBGC persistent_ram)
 */
#define DUALBOOT_SMEM_BASE           0x81D00000ULL
#define DUALBOOT_SMEM_END            0x81F00000ULL
#define DUALBOOT_SMEM_BATT_ITEM      81U   /* 0x51: verified in NX789J QcomChargerDxeLA.efi @ 0x3d2c */

#define DUALBOOT_RAMOOPS_PA          0xE4A00000ULL
#define DUALBOOT_RAMOOPS_SIZE        0x00200000U
#define DUALBOOT_RAMOOPS_HDR_BYTES   12U
#define DUALBOOT_RAMOOPS_CAP         (DUALBOOT_RAMOOPS_SIZE - DUALBOOT_RAMOOPS_HDR_BYTES)
#define DUALBOOT_RAMOOPS_SIG         0x43474244U /* 'DBGC' (Linux fs/pstore/ram_core.c) */
#define DUALBOOT_RAMOOPS_SCAN_MAX    (512U * 1024U)

/* Zero-write pre-boot diagnostic severity & classification */
#define DB_DIAG_SEV_NONE             0U
#define DB_DIAG_SEV_WARN             1U    /* Amber: failed Slot-A trial (tries==0) or prev boot error */
#define DB_DIAG_SEV_PANIC            2U    /* Crimson: previous XNU panic / fatal kernel abort */

#define DB_DIAG_KIND_NONE            0U
#define DB_DIAG_KIND_XNU_PANIC       1U
#define DB_DIAG_KIND_TRIAL_A_FAILED  2U
#define DB_DIAG_KIND_BOOT_ERROR      3U
#define DB_DIAG_KIND_CLEAN           4U

#define DUALBOOT_HANDOFF_PA          0xA75FF800ULL
#define DUALBOOT_HANDOFF_MAGIC       0x395646484244584EULL /* "NXDBHFV9" */
#define DUALBOOT_HANDOFF_SEED        0x9E3779B97F4A7C15ULL
#define DUALBOOT_HANDOFF_MUL         0xBF58476D1CE4E5B9ULL

/* Dual 16-copy Hamming-tolerant warm-reboot Android cookies (matches BootShim.Dualboot.S) */
#define DUALBOOT_COOKIE_A_PA         0xA75FF000ULL
#define DUALBOOT_COOKIE_B_PA         0xA7FFF000ULL
#define DUALBOOT_COOKIE_MAGIC_LO     0x44424F4F54414E44ULL /* "DBOOTAND" */
#define DUALBOOT_COOKIE_MAGIC_HI     (~DUALBOOT_COOKIE_MAGIC_LO)
#define DUALBOOT_COOKIE_SLOTS        16U
#define DUALBOOT_COOKIE_MAX_HAMMING  24U
#define DUALBOOT_COOKIE_MIN_MATCHES  8U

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

/* UEFI EFI_MEMORY_TYPE numeric values (UEFI Spec 2.7 Table 7-6, ABI-fixed) */
#define DB_MEM_RESERVED              0U
#define DB_MEM_LOADER_CODE           1U
#define DB_MEM_LOADER_DATA           2U
#define DB_MEM_BS_CODE               3U
#define DB_MEM_BS_DATA               4U
#define DB_MEM_RT_CODE               5U
#define DB_MEM_RT_DATA               6U
#define DB_MEM_CONVENTIONAL          7U
#define DB_MEM_UNUSABLE              8U
#define DB_MEM_ACPI_RECLAIM          9U
#define DB_MEM_ACPI_NVS              10U
#define DB_MEM_MMIO                  11U
#define DB_MEM_MMIO_PORT             12U
#define DB_MEM_PAL_CODE              13U

/* Android A/B GPT partition attribute bit layout (verified verbatim in scripts/host/slot_retry.py) */
#define DB_GPT_ATTR_PRIORITY_SHIFT   48U
#define DB_GPT_ATTR_PRIORITY_MASK    0x3ULL
#define DB_GPT_ATTR_ACTIVE_BIT       (1ULL << 50)
#define DB_GPT_ATTR_TRIES_SHIFT      51U
#define DB_GPT_ATTR_TRIES_MASK       0x7ULL
#define DB_GPT_ATTR_SUCCESSFUL_BIT   (1ULL << 54)
#define DB_GPT_ATTR_UNBOOTABLE_BIT   (1ULL << 55)

/* Input debounce & safe-recovery timing thresholds (microseconds) */
#define DB_KEY_NAV_COOLDOWN_US       90000ULL    /* 90 ms anti-bounce for Vol+/Vol- */
#define DB_KEY_CONFIRM_COOLDOWN_US   250000ULL   /* 250 ms anti-double-fire for Power/Enter */
#define DB_KEY_POST_NAV_GUARD_US     180000ULL   /* 180 ms settle after card/page change before Enter */
#define DB_KEY_ESC_COOLDOWN_US       250000ULL   /* 250 ms debounce for Vol+ & Vol- chord */
#define DB_KEY_POST_ESC_NAV_GUARD_US 160000ULL   /* 160 ms ghost-key mask after ESC chord release */
#define DB_BOOT_HOLD_CONFIRM_SAMPLES 2U          /* Consecutive SPMI samples to reject boot-entry glitch */
#define DB_TOUCH_INIT_SETTLE_US      120000ULL   /* 120 ms cold touch settle mask */
#define DB_TOUCH_MIN_TAP_US          18000ULL    /* 18 ms minimum contact duration (reject EMI spikes) */
#define DB_TOUCH_MAX_TAP_US          1200000ULL  /* 1.2 s max tap duration (long hold != tap) */
#define DB_TOUCH_TAP_COOLDOWN_US     160000ULL   /* 160 ms minimum interval between distinct taps */
#define DB_TOUCH_PAGE_GUARD_US       240000ULL   /* 240 ms guard after page switch (prevent bleed-through) */
#define DB_TOUCH_DOUBLE_TAP_GUARD_US 180000ULL   /* 180 ms guard between select-tap & confirm-tap */
#define DB_TOUCH_MAX_DRIFT_PX        150U
#define DB_SAFE_REC_ARM_WINDOW_US    3000000ULL  /* 3.0 s window to press ESC twice for Safe Recovery */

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

/* ABI-matched EFI_MEMORY_DESCRIPTOR prefix (40 bytes; walked by runtime DescSize) */
typedef struct {
  DB_U32  Type;
  DB_U32  Pad;
  DB_U64  PhysicalStart;
  DB_U64  VirtualStart;
  DB_U64  NumberOfPages;
  DB_U64  Attribute;
} DUALBOOT_MEM_DESC;

/* SMEM item 81 (0x51) written by NX789J XBL QcomChargerDxeLA.efi (@ 0x3d18..0x3dfc) */
typedef struct {
  DB_U32  Version;           /* +0x00: 1 */
  DB_I32  SblEntryMv;        /* +0x04 */
  DB_I32  SblEntrySoc;       /* +0x08 */
  DB_I32  UefiEntryMv;       /* +0x0C */
  DB_I32  UefiEntrySoc;      /* +0x10 */
  DB_I32  UefiExitMv;        /* +0x14 */
  DB_I32  UefiExitSoc;       /* +0x18 */
  DB_U32  Reserved;          /* +0x1C */
} DUALBOOT_SMEM_BATT_INFO;

/* Parsed per-slot GPT attributes */
typedef struct {
  DB_BOOL  Present;
  DB_BOOL  Active;
  DB_BOOL  Successful;
  DB_BOOL  Unbootable;
  DB_U8    TriesRemaining;   /* 0..7 */
  DB_U8    Priority;         /* 0..3 */
  DB_U64   RawAttributes;
} DUALBOOT_SLOT_INFO;

/* Full LUN 4 GPT A/B metadata snapshot (read-only) */
typedef struct {
  DB_BOOL             Valid;
  DUALBOOT_SLOT_INFO  SlotA;
  DUALBOOT_SLOT_INFO  SlotB;
  DB_BOOL             VendorBootAPresent;
  DB_U64              VendorBootAStartLba;
  DB_U64              VendorBootAEndLba;
} DUALBOOT_GPT_SLOT_META;

/* Live menu telemetry snapshot */
typedef struct {
  DB_BOOL  BattValid;
  DB_I32   BattSocPct;       /* 0..100 or -1 */
  DB_I32   BattMv;           /* mV or -1 */
  DB_BOOL  ChgrProbed;
  DB_U8    ChgrState;        /* PMIH010X CHGR_STATUS_1[2:0]: 0=off, 1..6=charging, 7=full */
  char     ActiveSlot;       /* 'A', 'B', or '?' */
  DB_BOOL  SlotMetaValid;
  DB_BOOL  SlotSuccessful;
  DB_BOOL  SlotUnbootable;
  DB_U8    SlotTries;        /* 0..7 */
  DB_BOOL  BootBSafe;        /* TRUE if boot_b has SUCCESSFUL=1 && UNBOOTABLE=0 */
  DB_BOOL  DirectReady;
} DUALBOOT_TELEMETRY;

/* Unified key/touch debounce guard state */
typedef struct {
  DB_U64   LastNavUs;
  DB_U64   LastConfirmUs;
  DB_U64   LastEscUs;
  DB_U64   LastSelectionChangeUs;
  DB_U64   LastPageChangeUs;
  DB_U64   LastTapUs;
  DB_U64   TouchInitUs;
  DB_U16   LastNavScan;
} DUALBOOT_INPUT_GUARD;

/* Safe fallback recovery double-ESC arming state */
typedef struct {
  DB_BOOL  Armed;
  DB_U64   ArmedAtUs;
} DUALBOOT_SAFE_REC_STATE;

/* Boot-entry volume hold glitch-filter & dual-key cancel state machine */
#define DB_BOOT_HOLD_IDLE            0U
#define DB_BOOT_HOLD_DEBOUNCING      1U
#define DB_BOOT_HOLD_ACTIVE_RECOVERY 2U
#define DB_BOOT_HOLD_ACTIVE_WARM     3U
#define DB_BOOT_HOLD_CANCELLED       4U

typedef struct {
  DB_U8    TargetKey;        /* 0=none, 1=Vol- (Recovery), 2=Vol+ (Warm Android) */
  DB_U8    StableSamples;    /* Consecutive clean single-key samples observed */
  DB_BOOL  Active;
} DUALBOOT_BOOT_HOLD_STATE;

/* Structured VIRT_WDT warm-reboot fallback telemetry (zero heap, zero self-echo) */
typedef struct {
  DB_U32   BanksMask;        /* bit 0 = Bank A mapped, bit 1 = Bank B mapped */
  DB_U32   VerifyA;          /* 0..16 Hamming-verified cookie copies read back in Bank A */
  DB_U32   VerifyB;          /* 0..16 Hamming-verified cookie copies read back in Bank B */
  DB_U64   WaitMs;           /* Programmed VIRT_WDT bite window (200 or 1000 ms) */
  DB_U64   StallUs;          /* Bounded wait margin before escalating to PSCI */
  DB_U64   SetRc;            /* SMC VIRT_WDT_SET_TIME return value */
  DB_U64   CtlRc;            /* SMC VIRT_WDT_CONTROL return value */
  DB_U64   PetRc;            /* SMC VIRT_WDT_PET return value */
  DB_BOOL  WdtArmed;         /* TRUE iff SetRc==0 && CtlRc==0 && PetRc==0 */
  DB_BOOL  EscalatedPsci;    /* TRUE if WDT failed or timed out and escalated to PSCI */
  char     Reason[36];       /* Sanitized trigger reason */
  char     SerialLine[224];  /* Formatted single-line [DualBoot-WDT] telemetry */
} DUALBOOT_WDT_TELEMETRY;

/* Zero-write pre-boot RAMOOPS / XNU panic diagnostic summary */
#define DUALBOOT_LOG_VIEW_PAGE_LINES  12U
#define DUALBOOT_LOG_VIEW_MAX_PAGES   3U
#define DUALBOOT_LOG_VIEW_MAX_LINES   (DUALBOOT_LOG_VIEW_PAGE_LINES * DUALBOOT_LOG_VIEW_MAX_PAGES) /* 36U */
#define DUALBOOT_LOG_VIEW_LINE_CAP    68U

typedef struct {
  DB_BOOL  RamoopsValid;
  DB_U32   RingStart;
  DB_U32   RingSize;
  DB_U32   ScannedBytes;
  DB_U32   PrevSegBytes;
  DB_U8    Severity;          /* DB_DIAG_SEV_NONE / WARN / PANIC */
  DB_U8    Kind;              /* DB_DIAG_KIND_* */
  DB_BOOL  HasPanic;
  DB_BOOL  HasBootError;
  DB_BOOL  SawXnuSession;
  DB_BOOL  SawIosUserspace;    /* Previous boot reached iOS userspace (launchd/SpringBoard/backboardd/Metal) */
  DB_BOOL  SawOrderlyExit;
  DB_BOOL  SawQuiesceBeforePanic; /* Panic struck during quiesce / shutdown handoff (e.g. loader_return_for) */
  DB_U32   PanicLineCount;     /* Total panic / fatal-abort lines in previous boot segment (storm counter) */
  DB_BOOL  SawPrevWdtFallback; /* Previous boot logged [DualBoot-WDT] warm-reboot fallback (RO) */
  DB_BOOL  PrevWdtEscalatedPsci;
  DB_BOOL  SlotAFailedTrial;   /* Slot A present && !Successful && (TriesRemaining==0 || Unbootable) */
  char     LastShimAct;        /* 'U'/'A'/'C'/'R'/'F' or '?' */
  char     PrevShimAct;        /* Previous boot [DB_SHIM] act or '?' */
  char     PrevWdtReason[36];  /* Sanitized trigger reason from prior [DualBoot-WDT] line */
  char     Headline[76];       /* Sanitized compact panic/error/breadcrumb excerpt */
  char     BadgeText[88];     /* Formatted on-screen pill string (empty if Severity == NONE) */
  char     SerialLine[208];   /* Formatted single-line zero-self-echo serial summary */
} DUALBOOT_DIAG_SUMMARY;

/* On-demand zero-write 36-line (3 pages x 12 lines) diagnostic log view for VisorUi modal */
typedef struct {
  DB_BOOL  Valid;
  DB_U8    Severity;
  DB_U32   LineCount;         /* 0..DUALBOOT_LOG_VIEW_MAX_LINES (36) */
  DB_U32   TotalSourceLines;
  DB_U32   PageCount;         /* 1..DUALBOOT_LOG_VIEW_MAX_PAGES (3) */
  DB_U32   DefaultPage;       /* 0..PageCount-1 (auto-focuses panic page or newest page) */
  DB_I32   HighlightIdx;      /* 0..LineCount-1 index of primary panic/error line, or -1 */
  char     HeaderMeta[88];
  char     Lines[DUALBOOT_LOG_VIEW_MAX_LINES][DUALBOOT_LOG_VIEW_LINE_CAP];
  DB_U8    LineSev[DUALBOOT_LOG_VIEW_MAX_LINES];
} DUALBOOT_LOG_VIEW;

/* Zero-write, zero-heap live Direct-Android Handoff & Slot-A Preflight status (VisorUi Page 1) */
typedef struct {
  DB_BOOL  HandoffMapped;
  DB_BOOL  HeaderValid;
  DB_BOOL  FdtValid;
  DB_BOOL  KernelValid;
  DB_BOOL  DirectReady;       /* TRUE iff HeaderValid && FdtValid && KernelValid */
  DB_BOOL  SlotMetaValid;
  DB_BOOL  SlotAPresent;
  DB_BOOL  SlotAActive;
  DB_BOOL  SlotASuccessful;
  DB_BOOL  SlotAUnbootable;
  DB_U8    SlotATries;        /* 0..7 */
  DB_BOOL  SlotBSafe;         /* boot_b present && successful && !unbootable */
  DB_U8    SlotBTries;        /* 0..7 */
  DB_BOOL  VendorBootAPresent;
  DB_U64   FdtPa;
  DB_U32   FdtTotalSize;
  DB_U32   AndroidMib;
  char     FailReason[40];
  char     Line1[96];
  char     Line2[96];
} DUALBOOT_PREFLIGHT_STATUS;

/* Zero-write, zero-heap detailed inspection modal rows for Page 1 Preflight & GPT Detail (RO) */
#define DUALBOOT_PREFLIGHT_DETAIL_LINES     10U
#define DUALBOOT_PREFLIGHT_DETAIL_LINE_CAP  76U
#define DB_PF_TONE_NEUTRAL                  0U
#define DB_PF_TONE_OK                       1U
#define DB_PF_TONE_WARN                     2U
#define DB_PF_TONE_FAIL                     3U

typedef struct {
  DB_BOOL  DirectReady;
  DB_U32   LineCount;
  char     HeaderMeta[88];
  char     Lines[DUALBOOT_PREFLIGHT_DETAIL_LINES][DUALBOOT_PREFLIGHT_DETAIL_LINE_CAP];
  DB_U8    LineTone[DUALBOOT_PREFLIGHT_DETAIL_LINES];
} DUALBOOT_PREFLIGHT_DETAIL;

/* Zero-write, zero-heap live UEFI MemoryMap & <4 GiB LowDMA summary (Modal Page 2) */
#define DUALBOOT_LOWDMA_REQ_MIB             128U
#define DUALBOOT_LOW4G_LIMIT                0x100000000ULL
#define DUALBOOT_MEMMAP_MAX_DESCS           4096U

typedef struct {
  DB_BOOL  Valid;
  DB_U32   DescCount;
  DB_U32   DescSize;
  DB_U32   TotalConvMib;
  DB_U32   LowConvMib;
  DB_U64   LowMaxContigBase;
  DB_U32   LowMaxContigMib;
  DB_BOOL  LowDmaOk;          /* LowMaxContigMib >= DUALBOOT_LOWDMA_REQ_MIB (128 MiB) */
  DB_U32   HighConvMib;
  DB_U32   ReservDescCount;
  DB_U32   RtDescCount;
  DB_U32   MmioDescCount;
  DB_BOOL  KernelWinClean;    /* 0xA8000000..+KernelWinSpan covered & zero RT/MMIO */
  DB_U64   KernelWinSpan;
  DB_BOOL  TrampWinClean;     /* 0xA75FE000 (4K) covered & zero RT/MMIO */
  DB_BOOL  HandoffWinClean;   /* 0xA75FF800 (64B) covered & zero RT/MMIO */
  DB_BOOL  FdtWinChecked;
  DB_BOOL  FdtWinClean;       /* H->FdtPa..+FdtTotalSize covered & zero RT/MMIO */
  DB_U64   FdtPa;
  DB_U64   LiveSp;
  DB_BOOL  SpSafe;            /* LiveSp != 0 && descending+current stack disjoint from tramp/hf/kern/FDT */
  DB_BOOL  AllClean;          /* Valid && LowDmaOk && Kernel/Tramp/Handoff/Fdt clean && SpSafe */
} DUALBOOT_MEMMAP_SUMMARY;

/* Zero-write, zero-heap live Hardware & Build Fingerprints audit (Modal Page 3) */
#define DUALBOOT_BUILD_ABI_REV              14U
#define DUALBOOT_BUILD_ABI_STR              "DualBoot-v10-W14"

typedef struct {
  DB_BOOL  Valid;
  DB_U64   CurrentEl;         /* CurrentEL >> 2 (expect 1) */
  DB_U64   SctlrEl1;          /* bit 25 EE (expect 0), bit 0 M, bit 2 C, bit 12 I */
  DB_U32   FbWidth;
  DB_U32   FbHeight;
  DB_BOOL  DpuReady;
  DB_U32   DpuHz;
  DB_BOOL  DpuBufWc;
  DB_BOOL  TouchReady;
  DB_BOOL  BattValid;
  DB_I32   BattSocPct;
  DB_I32   BattMv;
  DB_BOOL  ChgrProbed;
  DB_U8    ChgrState;         /* 0=off, 1..6=chg, 7=full */
  DB_BOOL  GicdOk;
  DB_U64   GicrBase;
  DB_BOOL  SmmuSid60Restored;
  DB_BOOL  RamoopsValid;
  DB_U8    DiagSeverity;      /* DB_DIAG_SEV_* */
  DB_U32   BuildAbiRev;
} DUALBOOT_HW_AUDIT;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert (sizeof (DUALBOOT_HANDOFF) == 64, "DUALBOOT_HANDOFF must be 64 bytes");
_Static_assert (sizeof (DUALBOOT_DIRECT_ARGS) == 80, "DUALBOOT_DIRECT_ARGS must be 80 bytes");
_Static_assert (sizeof (DUALBOOT_MEM_DESC) == 40, "DUALBOOT_MEM_DESC must be 40 bytes");
_Static_assert (sizeof (DUALBOOT_SMEM_BATT_INFO) == 32, "DUALBOOT_SMEM_BATT_INFO must be 32 bytes");
#endif

static inline DB_U32
DualBootReadBe32 (
  const DB_U8  *P
  )
{
  return ((DB_U32)P[0] << 24) | ((DB_U32)P[1] << 16) | ((DB_U32)P[2] << 8) | (DB_U32)P[3];
}

static inline DB_U32
DualBootReadLe32 (
  const DB_U8  *P
  )
{
  return (DB_U32)P[0] | ((DB_U32)P[1] << 8) | ((DB_U32)P[2] << 16) | ((DB_U32)P[3] << 24);
}

static inline DB_U64
DualBootReadLe64 (
  const DB_U8  *P
  )
{
  return (DB_U64)DualBootReadLe32 (P) | ((DB_U64)DualBootReadLe32 (P + 4) << 32);
}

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
  if (DualBootRangesOverlap (SrcPa, CopyBytes, H->FdtPa, H->FdtTotalSize)) {
    if (ErrOut) *ErrOut = "kernel src overlaps FDT";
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

/* Strict v10 FDT binary structure verifier (full 40B header, /memreserve/ bounds, tokens) */
static inline DB_BOOL
DualBootValidateFdtBlob (
  const DB_U8  *Blob,
  DB_U64       ExpectedTotalSize,
  DB_U32       *VersionOut,
  const char   **ErrOut
  )
{
  if (Blob == NULL || ExpectedTotalSize < 40ULL || ExpectedTotalSize > DUALBOOT_FDT_MAX_BYTES) {
    if (ErrOut) *ErrOut = "invalid FDT buffer/size";
    return DB_FALSE;
  }
  DB_U32 Magic      = DualBootReadBe32 (Blob + 0);
  DB_U32 TotalSize  = DualBootReadBe32 (Blob + 4);
  DB_U32 OffStruct  = DualBootReadBe32 (Blob + 8);
  DB_U32 OffStrings = DualBootReadBe32 (Blob + 12);
  DB_U32 OffMemRsv  = DualBootReadBe32 (Blob + 16);
  DB_U32 Version    = DualBootReadBe32 (Blob + 20);
  DB_U32 LastComp   = DualBootReadBe32 (Blob + 24);
  DB_U32 SzStrings  = DualBootReadBe32 (Blob + 32);
  DB_U32 SzStruct   = DualBootReadBe32 (Blob + 36);

  if (Magic != DUALBOOT_FDT_MAGIC_BE) {
    if (ErrOut) *ErrOut = "FDT magic != 0xD00DFEED";
    return DB_FALSE;
  }
  if ((DB_U64)TotalSize != ExpectedTotalSize) {
    if (ErrOut) *ErrOut = "FDT totalsize mismatch";
    return DB_FALSE;
  }
  if (Version < 16U || Version > 17U || LastComp > Version || LastComp > 17U) {
    if (ErrOut) *ErrOut = "unsupported FDT version";
    return DB_FALSE;
  }
  if (OffMemRsv < 40U || (OffMemRsv & 7U) != 0U || OffMemRsv + 16U > TotalSize) {
    if (ErrOut) *ErrOut = "invalid FDT mem_rsvmap offset";
    return DB_FALSE;
  }
  /* Bounded walk of /memreserve/ pairs until (0, 0) terminator */
  DB_BOOL RsvTerm = DB_FALSE;
  for (DB_U32 Off = OffMemRsv, Guard = 0U; Off + 16U <= TotalSize && Guard < 128U; Off += 16U, Guard++) {
    DB_U32 A0 = DualBootReadBe32 (Blob + Off + 0);
    DB_U32 A1 = DualBootReadBe32 (Blob + Off + 4);
    DB_U32 S0 = DualBootReadBe32 (Blob + Off + 8);
    DB_U32 S1 = DualBootReadBe32 (Blob + Off + 12);
    if ((A0 | A1 | S0 | S1) == 0U) {
      RsvTerm = DB_TRUE;
      break;
    }
  }
  if (!RsvTerm) {
    if (ErrOut) *ErrOut = "unterminated FDT mem_rsvmap";
    return DB_FALSE;
  }
  if (OffStruct < 40U || (OffStruct & 3U) != 0U || SzStruct < 8U || (SzStruct & 3U) != 0U ||
      OffStruct > TotalSize || SzStruct > (TotalSize - OffStruct)) {
    if (ErrOut) *ErrOut = "invalid FDT struct bounds";
    return DB_FALSE;
  }
  if (OffStrings < 40U || OffStrings > TotalSize || SzStrings > (TotalSize - OffStrings)) {
    if (ErrOut) *ErrOut = "invalid FDT strings bounds";
    return DB_FALSE;
  }
  if (DualBootReadBe32 (Blob + OffStruct) != 1U) {
    if (ErrOut) *ErrOut = "FDT struct does not start with BEGIN_NODE";
    return DB_FALSE;
  }
  if (DualBootReadBe32 (Blob + OffStruct + SzStruct - 4U) != 9U) {
    if (ErrOut) *ErrOut = "FDT struct missing trailing FDT_END";
    return DB_FALSE;
  }
  if (VersionOut) *VersionOut = Version;
  return DB_TRUE;
}

/* Strict v10 64-byte ARM64 Linux Image header verification (booting.rst) */
static inline DB_BOOL
DualBootValidateArm64KernelHeader (
  const DB_U8             *Hdr64,
  const DUALBOOT_HANDOFF  *H,
  DB_U64                  DstPa,
  DB_U64                  *FlagsOut,
  DB_U64                  *HdrImgSizeOut,
  const char              **ErrOut
  )
{
  if (Hdr64 == NULL || H == NULL) {
    if (ErrOut) *ErrOut = "null kernel header";
    return DB_FALSE;
  }
  if ((DstPa & 0x1FFFFFULL) != 0ULL) {
    if (ErrOut) *ErrOut = "kernel dst not 2 MiB aligned";
    return DB_FALSE;
  }
  DB_U32 Code0   = DualBootReadLe32 (Hdr64 + 0x00);
  DB_U64 TextOff = DualBootReadLe64 (Hdr64 + 0x08);
  DB_U64 ImgSize = DualBootReadLe64 (Hdr64 + 0x10);
  DB_U64 Flags   = DualBootReadLe64 (Hdr64 + 0x18);
  DB_U32 Magic   = DualBootReadLe32 (Hdr64 + 0x38);

  if (Code0 == 0U || Code0 == 0xFFFFFFFFU) {
    if (ErrOut) *ErrOut = "invalid kernel code0";
    return DB_FALSE;
  }
  if (Magic != DUALBOOT_ANDROID_ARM64_MAGIC) {
    if (ErrOut) *ErrOut = "kernel magic != ARM\\x64";
    return DB_FALSE;
  }
  if (TextOff != 0ULL) {
    if (ErrOut) *ErrOut = "nonzero kernel text_offset";
    return DB_FALSE;
  }
  if ((Flags & 1ULL) != 0ULL) {
    if (ErrOut) *ErrOut = "big-endian kernel unsupported";
    return DB_FALSE;
  }
  if (ImgSize != 0ULL) {
    if (ImgSize < H->AndroidBytes) {
      if (ErrOut) *ErrOut = "header image_size < android_bytes";
      return DB_FALSE;
    }
    if (ImgSize > H->AndroidImageSize || ImgSize > DUALBOOT_MAX_KERNEL_BYTES) {
      if (ErrOut) *ErrOut = "android_image_size < header image_size";
      return DB_FALSE;
    }
  }
  if (FlagsOut)      *FlagsOut      = Flags;
  if (HdrImgSizeOut) *HdrImgSizeOut = ImgSize;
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
    if (InitrdStart < 0x80000000ULL || InitrdEnd > 0x200000000ULL) {
      if (ErrOut) *ErrOut = "initrd outside valid RAM";
      return DB_FALSE;
    }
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
    if (DualBootRangesOverlap (H->FdtPa, H->FdtTotalSize, InitrdStart, InitrdBytes)) {
      if (ErrOut) *ErrOut = "FDT overlaps initrd";
      return DB_FALSE;
    }
  }
  return DB_TRUE;
}

static inline DB_BOOL
DualBootMemTypeIsForbiddenTarget (
  DB_U32  MemType
  )
{
  return (MemType == DB_MEM_RT_CODE ||
          MemType == DB_MEM_RT_DATA ||
          MemType == DB_MEM_UNUSABLE ||
          MemType == DB_MEM_MMIO ||
          MemType == DB_MEM_MMIO_PORT ||
          MemType == DB_MEM_PAL_CODE) ? DB_TRUE : DB_FALSE;
}

static inline DB_BOOL
DualBootMemRangeCoveredClean (
  const DB_U8  *MapBytes,
  DB_U64       MapSize,
  DB_U64       DescSize,
  DB_U64       RangeStart,
  DB_U64       RangeLen,
  DB_BOOL      RejectForbidden
  )
{
  if (RangeLen == 0ULL) return DB_TRUE;
  if (MapBytes == NULL || DescSize < sizeof (DUALBOOT_MEM_DESC)) return DB_FALSE;
  if (RangeStart > (~0ULL - RangeLen)) return DB_FALSE;
  DB_U64  RangeEnd = RangeStart + RangeLen;
  DB_U64  Covered  = RangeStart;

  /* Iterative sweep handles unsorted EFI memory maps in O(N * spans) with bounded steps.
   * Use alignment-safe LE readers so odd/unaligned DescSize never triggers misaligned UB. */
  for (DB_U32 Pass = 0U; Pass < 64U && Covered < RangeEnd; Pass++) {
    DB_U64  NextCovered = Covered;
    for (DB_U64 Off = 0ULL; Off + DescSize <= MapSize; Off += DescSize) {
      const DB_U8  *P        = MapBytes + Off;
      DB_U32        DType    = DualBootReadLe32 (P + 0);
      DB_U64        DStart   = DualBootReadLe64 (P + 8);
      DB_U64        NumPages = DualBootReadLe64 (P + 24);
      if (NumPages == 0ULL || NumPages > (0x000FFFFFFFFFFFFFULL >> 12)) {
        continue;
      }
      DB_U64  DLen   = NumPages << 12;
      if (DStart > (~0ULL - DLen)) continue;
      DB_U64  DEnd   = DStart + DLen;
      if (!DualBootRangesOverlap (RangeStart, RangeLen, DStart, DLen)) continue;
      if (RejectForbidden && DualBootMemTypeIsForbiddenTarget (DType)) {
        return DB_FALSE;
      }
      if (DStart <= Covered && DEnd > NextCovered) {
        NextCovered = (DEnd < RangeEnd) ? DEnd : RangeEnd;
      }
    }
    if (NextCovered == Covered) {
      return DB_FALSE;
    }
    Covered = NextCovered;
  }
  return (Covered >= RangeEnd) ? DB_TRUE : DB_FALSE;
}

/* Strict v10 UEFI MemoryMap verifier executed on the live GetMemoryMap() buffer before ExitBootServices() */
static inline DB_BOOL
DualBootValidateMemoryMap (
  const DB_U8  *MapBytes,
  DB_U64       MapSize,
  DB_U64       DescSize,
  DB_U64       DstPa,
  DB_U64       ImageSize,
  DB_U64       SrcPa,
  DB_U64       CopyBytes,
  DB_U64       FdtPa,
  DB_U64       FdtTotalSize,
  DB_U64       InitrdStart,
  DB_U64       InitrdEnd,
  DB_U64       TrampolinePa,
  DB_U64       SelfEntryPa,
  DB_U64       LiveSp,
  DB_U32       *DescCountOut,
  const char   **ErrOut
  )
{
  if (MapBytes == NULL || DescSize < sizeof (DUALBOOT_MEM_DESC) || (DescSize & 7ULL) != 0ULL ||
      MapSize < DescSize || (MapSize % DescSize) != 0ULL) {
    if (ErrOut) *ErrOut = "invalid UEFI memory map geometry";
    return DB_FALSE;
  }
  DB_U32  Count = (DB_U32)(MapSize / DescSize);
  if (DescCountOut) *DescCountOut = Count;

  /* Verify live SP (both descending call frame [SpPage-8K..SpPage) and current frame
   * [SpPage..SpPage+16K)) does not collide with Trampoline, Kernel target, or FDT */
  if (LiveSp != 0ULL) {
    DB_U64  SpPage = LiveSp & ~0xFFFULL;
    DB_U64  SpLow  = (SpPage >= 0x2000ULL) ? (SpPage - 0x2000ULL) : 0ULL;
    DB_U64  SpSpan = (SpPage - SpLow) + 0x4000ULL;
    if (DualBootRangesOverlap (SpLow, SpSpan, TrampolinePa, DUALBOOT_DIRECT_TRAMP_SIZE) ||
        DualBootRangesOverlap (SpLow, SpSpan, DstPa, ImageSize) ||
        DualBootRangesOverlap (SpLow, SpSpan, FdtPa, FdtTotalSize)) {
      if (ErrOut) *ErrOut = "live SP overlaps trampoline/kernel/FDT";
      return DB_FALSE;
    }
  }
  if (DualBootRangesOverlap (SelfEntryPa, 0x2000ULL, DstPa, ImageSize) ||
      DualBootRangesOverlap (SelfEntryPa, 0x2000ULL, TrampolinePa, DUALBOOT_DIRECT_TRAMP_SIZE) ||
      DualBootRangesOverlap (SelfEntryPa, 0x2000ULL, FdtPa, FdtTotalSize)) {
    if (ErrOut) *ErrOut = "entry code overlaps target/FDT";
    return DB_FALSE;
  }
  if (InitrdEnd > InitrdStart &&
      DualBootRangesOverlap (SelfEntryPa, 0x2000ULL, InitrdStart, InitrdEnd - InitrdStart)) {
    if (ErrOut) *ErrOut = "entry code overlaps initrd";
    return DB_FALSE;
  }
  if (!DualBootMemRangeCoveredClean (MapBytes, MapSize, DescSize, DstPa, ImageSize, DB_TRUE)) {
    if (ErrOut) *ErrOut = "kernel dst hole or Runtime/MMIO conflict";
    return DB_FALSE;
  }
  if (!DualBootMemRangeCoveredClean (MapBytes, MapSize, DescSize, SrcPa, CopyBytes, DB_TRUE)) {
    if (ErrOut) *ErrOut = "kernel src hole or Runtime/MMIO conflict";
    return DB_FALSE;
  }
  if (!DualBootMemRangeCoveredClean (MapBytes, MapSize, DescSize, FdtPa, FdtTotalSize, DB_TRUE)) {
    if (ErrOut) *ErrOut = "FDT hole or Runtime/MMIO conflict";
    return DB_FALSE;
  }
  if (!DualBootMemRangeCoveredClean (MapBytes, MapSize, DescSize, TrampolinePa, DUALBOOT_DIRECT_TRAMP_SIZE, DB_TRUE)) {
    if (ErrOut) *ErrOut = "trampoline hole or Runtime/MMIO conflict";
    return DB_FALSE;
  }
  if (!DualBootMemRangeCoveredClean (MapBytes, MapSize, DescSize, DUALBOOT_HANDOFF_PA, sizeof (DUALBOOT_HANDOFF), DB_TRUE)) {
    if (ErrOut) *ErrOut = "handoff record hole or Runtime/MMIO conflict";
    return DB_FALSE;
  }
  if (!DualBootMemRangeCoveredClean (MapBytes, MapSize, DescSize, SelfEntryPa, 0x1000ULL, DB_TRUE)) {
    if (ErrOut) *ErrOut = "entry code outside valid UEFI RAM";
    return DB_FALSE;
  }
  if (InitrdEnd > InitrdStart &&
      !DualBootMemRangeCoveredClean (MapBytes, MapSize, DescSize, InitrdStart, InitrdEnd - InitrdStart, DB_TRUE)) {
    if (ErrOut) *ErrOut = "initrd hole or Runtime/MMIO conflict";
    return DB_FALSE;
  }
  return DB_TRUE;
}

/* Extract live battery SOC (%) & voltage (mV) from SMEM item 81 (QcomChargerDxeLA.efi) */
static inline DB_BOOL
DualBootExtractSmemBattery (
  const DUALBOOT_SMEM_BATT_INFO  *Info,
  DB_U32                         SizeBytes,
  DB_I32                         *SocPctOut,
  DB_I32                         *MvOut
  )
{
  if (SocPctOut) *SocPctOut = -1;
  if (MvOut)     *MvOut     = -1;
  if (Info == NULL || SizeBytes < 28U || Info->Version == 0U || Info->Version > 4U) {
    return DB_FALSE;
  }

  DB_I32  Soc = -1;
  if (Info->UefiExitSoc >= 0 && Info->UefiExitSoc <= 100)       Soc = Info->UefiExitSoc;
  else if (Info->UefiEntrySoc >= 0 && Info->UefiEntrySoc <= 100) Soc = Info->UefiEntrySoc;
  else if (Info->SblEntrySoc >= 0 && Info->SblEntrySoc <= 100)   Soc = Info->SblEntrySoc;

  /* Support both 1S (~3000..4600 mV) and 2S dual-cell (~6000..9600 mV) battery packs */
  DB_I32  Mv = -1;
  if (Info->UefiExitMv >= 2500 && Info->UefiExitMv <= 9600)       Mv = Info->UefiExitMv;
  else if (Info->UefiEntryMv >= 2500 && Info->UefiEntryMv <= 9600) Mv = Info->UefiEntryMv;
  else if (Info->SblEntryMv >= 2500 && Info->SblEntryMv <= 9600)   Mv = Info->SblEntryMv;

  if (SocPctOut) *SocPctOut = Soc;
  if (MvOut)     *MvOut     = Mv;
  return (Soc >= 0) ? DB_TRUE : DB_FALSE;
}

/* Parse androidboot.slot_suffix (_a / _b) from either bootargs or #BOOTCONFIG text */
static inline char
DualBootParseSlotFromText (
  const DB_U8  *Buf,
  DB_U64       Len
  )
{
  static const char  Key[] = "androidboot.slot_suffix";
  const DB_U64       Kl    = 23ULL;

  if (Buf == NULL || Len < Kl + 3ULL) return '?';
  for (DB_U64 i = 0; i + Kl < Len; i++) {
    if (i > 0ULL) {
      DB_U8  Prev = Buf[i - 1ULL];
      if ((Prev >= 'a' && Prev <= 'z') || (Prev >= 'A' && Prev <= 'Z') ||
          (Prev >= '0' && Prev <= '9') || Prev == '_' || Prev == '.' || Prev == '-') {
        continue;
      }
    }
    DB_BOOL  Match = DB_TRUE;
    for (DB_U64 j = 0; j < Kl; j++) {
      if (Buf[i + j] != (DB_U8)Key[j]) { Match = DB_FALSE; break; }
    }
    if (!Match) continue;
    DB_U64  p = i + Kl;
    while (p < Len && (Buf[p] == ' ' || Buf[p] == '\t')) p++;
    if (p >= Len || Buf[p] != '=') continue;
    p++;
    while (p < Len && (Buf[p] == ' ' || Buf[p] == '\t')) p++;
    if (p < Len && (Buf[p] == '"' || Buf[p] == '\'')) p++;
    if (p + 2ULL <= Len && Buf[p] == '_') {
      if (Buf[p + 1ULL] == 'a' || Buf[p + 1ULL] == 'A') return 'A';
      if (Buf[p + 1ULL] == 'b' || Buf[p + 1ULL] == 'B') return 'B';
    }
  }
  return '?';
}

/* Standard IEEE 802.3 CRC32 (for LUN 4 GPT header & entry table integrity verification) */
static inline DB_U32
DualBootCrc32 (
  const DB_U8  *Data,
  DB_U64       Len
  )
{
  DB_U32  Crc = 0xFFFFFFFFU;
  for (DB_U64 i = 0; i < Len; i++) {
    Crc ^= (DB_U32)Data[i];
    for (DB_U32 b = 0; b < 8U; b++) {
      Crc = (Crc & 1U) ? ((Crc >> 1) ^ 0xEDB88320U) : (Crc >> 1);
    }
  }
  return ~Crc;
}

static inline DB_BOOL
DualBootGptNameEqAscii (
  const DB_U8  *Utf16Le,
  const char   *Ascii
  )
{
  for (DB_U32 i = 0; i < 36U; i++) {
    DB_U16  Ch = (DB_U16)Utf16Le[i * 2U] | ((DB_U16)Utf16Le[i * 2U + 1U] << 8);
    DB_U8   Want = (DB_U8)Ascii[i];
    if (Ch != (DB_U16)Want) return DB_FALSE;
    if (Want == 0U) return DB_TRUE;
  }
  return DB_FALSE;
}

static inline void
DualBootDecodeSlotAttr (
  DB_U64              Attr,
  DUALBOOT_SLOT_INFO  *Out
  )
{
  Out->Present        = DB_TRUE;
  Out->RawAttributes  = Attr;
  Out->Priority       = (DB_U8)((Attr >> DB_GPT_ATTR_PRIORITY_SHIFT) & DB_GPT_ATTR_PRIORITY_MASK);
  Out->Active         = ((Attr & DB_GPT_ATTR_ACTIVE_BIT) != 0ULL) ? DB_TRUE : DB_FALSE;
  Out->TriesRemaining = (DB_U8)((Attr >> DB_GPT_ATTR_TRIES_SHIFT) & DB_GPT_ATTR_TRIES_MASK);
  Out->Successful     = ((Attr & DB_GPT_ATTR_SUCCESSFUL_BIT) != 0ULL) ? DB_TRUE : DB_FALSE;
  Out->Unbootable     = ((Attr & DB_GPT_ATTR_UNBOOTABLE_BIT) != 0ULL) ? DB_TRUE : DB_FALSE;
}

/* Parse & CRC32-verify LUN 4 Primary GPT buffer (LBA 1..N, SectorBytes = 4096).
 * Extracts boot_a, boot_b A/B attributes & vendor_boot_a bounds (100% read-only). */
static inline DB_BOOL
DualBootParseGptSlotMeta (
  const DB_U8             *GptBuf,
  DB_U64                  BufBytes,
  DB_U32                  SectorBytes,
  DUALBOOT_GPT_SLOT_META  *Out
  )
{
  if (Out == NULL) return DB_FALSE;
  DB_U8  *Z = (DB_U8 *)Out;
  for (DB_U32 i = 0; i < (DB_U32)sizeof (*Out); i++) Z[i] = 0U;

  if (GptBuf == NULL || SectorBytes < 512U || BufBytes < (DB_U64)SectorBytes * 2ULL) {
    return DB_FALSE;
  }
  /* "EFI PART" */
  if (GptBuf[0] != 'E' || GptBuf[1] != 'F' || GptBuf[2] != 'I' || GptBuf[3] != ' ' ||
      GptBuf[4] != 'P' || GptBuf[5] != 'A' || GptBuf[6] != 'R' || GptBuf[7] != 'T') {
    return DB_FALSE;
  }
  DB_U32  HdrSize  = DualBootReadLe32 (GptBuf + 12);
  DB_U32  HdrCrc   = DualBootReadLe32 (GptBuf + 16);
  DB_U64  MyLba    = DualBootReadLe64 (GptBuf + 24);
  DB_U64  EntLba   = DualBootReadLe64 (GptBuf + 72);
  DB_U32  NumEnt   = DualBootReadLe32 (GptBuf + 80);
  DB_U32  EntSize  = DualBootReadLe32 (GptBuf + 84);
  DB_U32  EntCrc   = DualBootReadLe32 (GptBuf + 88);

  if (HdrSize < 92U || HdrSize > SectorBytes || HdrSize > 512U || MyLba != 1ULL ||
      EntLba < 2ULL || EntSize < 128U || EntSize > 512U || NumEnt == 0U || NumEnt > 1024U) {
    return DB_FALSE;
  }

  /* Verify GPT Header CRC32 (with header CRC field zeroed) */
  DB_U8  HdrCopy[512];
  for (DB_U32 i = 0; i < HdrSize; i++) HdrCopy[i] = GptBuf[i];
  HdrCopy[16] = HdrCopy[17] = HdrCopy[18] = HdrCopy[19] = 0U;
  if (DualBootCrc32 (HdrCopy, HdrSize) != HdrCrc) {
    return DB_FALSE;
  }

  if (EntLba - 1ULL > (BufBytes / (DB_U64)SectorBytes)) {
    return DB_FALSE;
  }
  DB_U64  TableOff  = (EntLba - 1ULL) * (DB_U64)SectorBytes;
  DB_U64  TableSize = (DB_U64)NumEnt * (DB_U64)EntSize;
  if (TableOff >= BufBytes) return DB_FALSE;

  /* Verify Entry Array CRC32 whenever full entry table fits inside BufBytes */
  if (TableSize <= (BufBytes - TableOff)) {
    if (DualBootCrc32 (GptBuf + TableOff, TableSize) != EntCrc) {
      return DB_FALSE;
    }
  }

  DB_U64  AvailEntries = (BufBytes - TableOff) / (DB_U64)EntSize;
  if (AvailEntries > (DB_U64)NumEnt) AvailEntries = (DB_U64)NumEnt;

  for (DB_U64 i = 0; i < AvailEntries; i++) {
    const DB_U8  *Ent = GptBuf + TableOff + i * (DB_U64)EntSize;
    /* Skip empty type GUID */
    DB_U8  OrAll = 0U;
    for (DB_U32 b = 0; b < 16U; b++) OrAll |= Ent[b];
    if (OrAll == 0U) continue;

    DB_U64  StartLba = DualBootReadLe64 (Ent + 32);
    DB_U64  EndLba   = DualBootReadLe64 (Ent + 40);
    DB_U64  Attr     = DualBootReadLe64 (Ent + 48);
    const DB_U8  *Nm = Ent + 56;

    if (DualBootGptNameEqAscii (Nm, "boot_a")) {
      DualBootDecodeSlotAttr (Attr, &Out->SlotA);
    } else if (DualBootGptNameEqAscii (Nm, "boot_b")) {
      DualBootDecodeSlotAttr (Attr, &Out->SlotB);
    } else if (DualBootGptNameEqAscii (Nm, "vendor_boot_a") && EndLba > StartLba) {
      Out->VendorBootAPresent  = DB_TRUE;
      Out->VendorBootAStartLba = StartLba;
      Out->VendorBootAEndLba   = EndLba;
    }
  }

  Out->Valid = (Out->SlotA.Present || Out->SlotB.Present) ? DB_TRUE : DB_FALSE;
  return Out->Valid;
}

/* Tiny zero-libc ASCII builder for top telemetry pill (works identically in EDK2 & host tests) */
static inline DB_U32
DualBootBufAppendStr (
  char        *Dst,
  DB_U32      Cap,
  DB_U32      Pos,
  const char  *Src
  )
{
  if (Dst == NULL || Cap == 0U || Src == NULL) return Pos;
  while (*Src != '\0' && Pos + 1U < Cap) {
    Dst[Pos++] = *Src++;
  }
  Dst[Pos] = '\0';
  return Pos;
}

static inline DB_U32
DualBootBufAppendU32 (
  char    *Dst,
  DB_U32  Cap,
  DB_U32  Pos,
  DB_U32  Val
  )
{
  char    Tmp[16];
  DB_U32  n = 0U;
  do {
    Tmp[n++] = (char)('0' + (Val % 10U));
    Val /= 10U;
  } while (Val > 0U && n < sizeof (Tmp));
  while (n > 0U && Pos + 1U < Cap) {
    Dst[Pos++] = Tmp[--n];
  }
  if (Cap > 0U) Dst[Pos] = '\0';
  return Pos;
}

static inline DB_U32
DualBootBufAppendHex64 (
  char    *Dst,
  DB_U32  Cap,
  DB_U32  Pos,
  DB_U64  Val,
  DB_U32  MinDigits
  )
{
  static const char  Hex[16] = {
    '0','1','2','3','4','5','6','7','8','9','A','B','C','D','E','F'
  };
  char    Tmp[16];
  DB_U32  n = 0U;
  do {
    Tmp[n++] = Hex[Val & 0xFULL];
    Val >>= 4;
  } while ((Val > 0ULL || n < MinDigits) && n < sizeof (Tmp));
  Pos = DualBootBufAppendStr (Dst, Cap, Pos, "0x");
  while (n > 0U && Pos + 1U < Cap) {
    Dst[Pos++] = Tmp[--n];
  }
  if (Cap > 0U) Dst[Pos] = '\0';
  return Pos;
}

/* Format crisp single-line telemetry pill:
 *   "SLOT A · TRY 0 (TRIAL) · BAT 84% CHG · DIRECT"
 *   "SLOT B · OK (TRY 7) · BAT 92% · DIRECT"
 */
static inline void
DualBootFormatTelemetryPill (
  const DUALBOOT_TELEMETRY  *T,
  char                      *OutBuf,
  DB_U32                    OutCap
  )
{
  if (OutBuf == NULL || OutCap == 0U) return;
  OutBuf[0] = '\0';
  if (T == NULL) return;

  DB_U32  Pos = 0U;
  Pos = DualBootBufAppendStr (OutBuf, OutCap, Pos, "SLOT ");
  if (Pos + 1U < OutCap) {
    OutBuf[Pos++] = (T->ActiveSlot == 'A' || T->ActiveSlot == 'B') ? T->ActiveSlot : '?';
    OutBuf[Pos]   = '\0';
  }

  if (T->SlotMetaValid) {
    Pos = DualBootBufAppendStr (OutBuf, OutCap, Pos, "  \xB7  ");
    if (T->SlotUnbootable) {
      Pos = DualBootBufAppendStr (OutBuf, OutCap, Pos, "UNBOOT");
    } else if (T->SlotSuccessful) {
      Pos = DualBootBufAppendStr (OutBuf, OutCap, Pos, "OK (TRY ");
      Pos = DualBootBufAppendU32 (OutBuf, OutCap, Pos, (DB_U32)T->SlotTries);
      Pos = DualBootBufAppendStr (OutBuf, OutCap, Pos, ")");
    } else {
      Pos = DualBootBufAppendStr (OutBuf, OutCap, Pos, "TRY ");
      Pos = DualBootBufAppendU32 (OutBuf, OutCap, Pos, (DB_U32)T->SlotTries);
      Pos = DualBootBufAppendStr (OutBuf, OutCap, Pos, " (TRIAL)");
    }
  }

  if (T->BattValid && T->BattSocPct >= 0 && T->BattSocPct <= 100) {
    Pos = DualBootBufAppendStr (OutBuf, OutCap, Pos, "  \xB7  BAT ");
    Pos = DualBootBufAppendU32 (OutBuf, OutCap, Pos, (DB_U32)T->BattSocPct);
    Pos = DualBootBufAppendStr (OutBuf, OutCap, Pos, "%");
    if (T->ChgrProbed && T->ChgrState >= 1U && T->ChgrState <= 6U) {
      Pos = DualBootBufAppendStr (OutBuf, OutCap, Pos, " CHG");
    } else if (T->ChgrProbed && T->ChgrState == 7U) {
      Pos = DualBootBufAppendStr (OutBuf, OutCap, Pos, " FULL");
    }
  } else if (T->ChgrProbed && T->ChgrState >= 1U && T->ChgrState <= 7U) {
    Pos = DualBootBufAppendStr (OutBuf, OutCap, Pos, "  \xB7  USB CHG");
  }

  Pos = DualBootBufAppendStr (OutBuf, OutCap, Pos, T->DirectReady ? "  \xB7  DIRECT" : "  \xB7  FALLBACK");
  (void)Pos;
}

/* Unified physical key debounce & safety guard */
static inline void
DualBootInputGuardReset (
  DUALBOOT_INPUT_GUARD  *G,
  DB_U64                NowUs
  )
{
  if (G == NULL) return;
  G->LastNavUs             = 0ULL;
  G->LastConfirmUs         = 0ULL;
  G->LastEscUs             = 0ULL;
  G->LastSelectionChangeUs = NowUs;
  G->LastPageChangeUs      = NowUs;
  G->LastTapUs             = 0ULL;
  G->TouchInitUs           = NowUs;
  G->LastNavScan           = 0U;
}

static inline void
DualBootInputMarkSelection (
  DUALBOOT_INPUT_GUARD  *G,
  DB_U64                NowUs
  )
{
  if (G != NULL) G->LastSelectionChangeUs = NowUs;
}

static inline void
DualBootInputMarkPageSwitch (
  DUALBOOT_INPUT_GUARD  *G,
  DB_U64                NowUs
  )
{
  if (G != NULL) {
    G->LastPageChangeUs      = NowUs;
    G->LastSelectionChangeUs = NowUs;
  }
}

/* Returns TRUE iff keystroke passes debounce, post-ESC ghost mask, & post-navigation settle guard.
 * ScanCode: 1=SCAN_UP, 2=SCAN_DOWN, 0x17=SCAN_ESC; IsConfirm: CR/LF/Space/Power. */
static inline DB_BOOL
DualBootKeyDebounceAllow (
  DUALBOOT_INPUT_GUARD  *G,
  DB_U16                ScanCode,
  DB_BOOL               IsConfirm,
  DB_U64                NowUs
  )
{
  if (G == NULL) return DB_TRUE;
  if (ScanCode == 0x17U) { /* SCAN_ESC */
    if (G->LastEscUs != 0ULL) {
      if (NowUs < G->LastEscUs) {
        G->LastEscUs = NowUs;
        return DB_FALSE;
      }
      if ((NowUs - G->LastEscUs) < DB_KEY_ESC_COOLDOWN_US) {
        return DB_FALSE;
      }
    }
    G->LastEscUs = NowUs;
    return DB_TRUE;
  }
  if (ScanCode == 1U || ScanCode == 2U) { /* SCAN_UP / SCAN_DOWN */
    /* Reject ghost single-key release events right after releasing a Vol+/Vol- ESC chord */
    if (G->LastEscUs != 0ULL && NowUs >= G->LastEscUs &&
        (NowUs - G->LastEscUs) < DB_KEY_POST_ESC_NAV_GUARD_US) {
      return DB_FALSE;
    }
    if (G->LastNavUs != 0ULL) {
      if (NowUs < G->LastNavUs) {
        G->LastNavUs = NowUs;
        return DB_FALSE;
      }
      if ((NowUs - G->LastNavUs) < DB_KEY_NAV_COOLDOWN_US) {
        return DB_FALSE;
      }
    }
    G->LastNavUs   = NowUs;
    G->LastNavScan = ScanCode;
    return DB_TRUE;
  }
  if (IsConfirm) {
    if (G->LastConfirmUs != 0ULL) {
      if (NowUs < G->LastConfirmUs) {
        G->LastConfirmUs = NowUs;
        return DB_FALSE;
      }
      if ((NowUs - G->LastConfirmUs) < DB_KEY_CONFIRM_COOLDOWN_US) {
        return DB_FALSE;
      }
    }
    if (G->LastPageChangeUs != 0ULL) {
      if (NowUs < G->LastPageChangeUs) {
        G->LastPageChangeUs = NowUs;
        return DB_FALSE;
      }
      if ((NowUs - G->LastPageChangeUs) < DB_KEY_POST_NAV_GUARD_US) {
        return DB_FALSE;
      }
    }
    /* Block accidental Power/Enter immediately after moving card selection via Vol+/Vol- */
    if (G->LastSelectionChangeUs != 0ULL) {
      if (NowUs < G->LastSelectionChangeUs) {
        G->LastSelectionChangeUs = NowUs;
        return DB_FALSE;
      }
      if ((NowUs - G->LastSelectionChangeUs) < DB_KEY_POST_NAV_GUARD_US) {
        return DB_FALSE;
      }
    }
    if (G->LastNavUs != 0ULL && NowUs >= G->LastNavUs &&
        (NowUs - G->LastNavUs) < DB_KEY_POST_NAV_GUARD_US) {
      return DB_FALSE;
    }
    if (G->LastEscUs != 0ULL && NowUs >= G->LastEscUs &&
        (NowUs - G->LastEscUs) < DB_KEY_POST_ESC_NAV_GUARD_US) {
      return DB_FALSE;
    }
    G->LastConfirmUs = NowUs;
    return DB_TRUE;
  }
  return DB_TRUE;
}

/* Boot-entry hardware volume-hold glitch filter & dual-key mutual-cancel state machine.
 * Requires DB_BOOT_HOLD_CONFIRM_SAMPLES consecutive identical single-key samples to arm,
 * and immediately cancels if both keys are pressed simultaneously or the target key lifts. */
static inline DB_U32
DualBootBootHoldStep (
  DUALBOOT_BOOT_HOLD_STATE  *St,
  DB_BOOL                   VolDownHeld,
  DB_BOOL                   VolUpHeld
  )
{
  if (St == NULL) return DB_BOOT_HOLD_IDLE;
  DB_U8  SampleKey = 0U;
  if (VolDownHeld && !VolUpHeld)      SampleKey = 1U;
  else if (VolUpHeld && !VolDownHeld) SampleKey = 2U;

  if (!St->Active) {
    if (SampleKey == 0U) {
      St->TargetKey     = 0U;
      St->StableSamples = 0U;
      return DB_BOOT_HOLD_IDLE;
    }
    if (St->TargetKey == SampleKey) {
      if (St->StableSamples < 255U) St->StableSamples++;
    } else {
      St->TargetKey     = SampleKey;
      St->StableSamples = 1U;
    }
    if (St->StableSamples >= DB_BOOT_HOLD_CONFIRM_SAMPLES) {
      St->Active = DB_TRUE;
      return (SampleKey == 1U) ? DB_BOOT_HOLD_ACTIVE_RECOVERY : DB_BOOT_HOLD_ACTIVE_WARM;
    }
    return DB_BOOT_HOLD_DEBOUNCING;
  }

  /* Once active, any release OR simultaneous press of opposite key cancels cleanly */
  if (SampleKey != St->TargetKey) {
    St->Active        = DB_FALSE;
    St->TargetKey     = 0U;
    St->StableSamples = 0U;
    return DB_BOOT_HOLD_CANCELLED;
  }
  return (St->TargetKey == 1U) ? DB_BOOT_HOLD_ACTIVE_RECOVERY : DB_BOOT_HOLD_ACTIVE_WARM;
}

/* Touch tap qualification (rejects EMI spikes, long holds, multi-touch palms, rapid bounces) */
static inline DB_BOOL
DualBootTouchTapQualify (
  DB_U32   Dx,
  DB_U32   Dy,
  DB_U64   DownUs,
  DB_U64   UpUs,
  DB_U64   InitUs,
  DB_U64   LastTapUs,
  DB_BOOL  MultiTouchSeen
  )
{
  if (MultiTouchSeen) return DB_FALSE;
  if (Dx > DB_TOUCH_MAX_DRIFT_PX || Dy > DB_TOUCH_MAX_DRIFT_PX) return DB_FALSE;
  if (UpUs < DownUs) return DB_FALSE;
  if (InitUs != 0ULL && DownUs >= InitUs && (DownUs - InitUs) < DB_TOUCH_INIT_SETTLE_US) {
    return DB_FALSE;
  }
  DB_U64  HoldUs = UpUs - DownUs;
  if (HoldUs < DB_TOUCH_MIN_TAP_US || HoldUs > DB_TOUCH_MAX_TAP_US) {
    return DB_FALSE;
  }
  if (LastTapUs != 0ULL && UpUs >= LastTapUs && (UpUs - LastTapUs) < DB_TOUCH_TAP_COOLDOWN_US) {
    return DB_FALSE;
  }
  return DB_TRUE;
}

/* Page-level tap action gate (blocks cross-page bleed-through & single-tap accidental confirm) */
static inline DB_BOOL
DualBootTouchActionAllow (
  DUALBOOT_INPUT_GUARD  *G,
  DB_BOOL               IsConfirmSameCard,
  DB_U64                NowUs
  )
{
  if (G == NULL) return DB_TRUE;
  if (G->LastPageChangeUs != 0ULL && NowUs >= G->LastPageChangeUs &&
      (NowUs - G->LastPageChangeUs) < DB_TOUCH_PAGE_GUARD_US) {
    return DB_FALSE;
  }
  if (IsConfirmSameCard && G->LastSelectionChangeUs != 0ULL &&
      NowUs >= G->LastSelectionChangeUs &&
      (NowUs - G->LastSelectionChangeUs) < DB_TOUCH_DOUBLE_TAP_GUARD_US) {
    return DB_FALSE;
  }
  return DB_TRUE;
}

/* Safe Recovery double-ESC state machine on Page 0:
 *   returns 0 = disarmed/noop, 1 = newly armed (show warning), 2 = confirmed -> boot Recovery! */
static inline DB_U32
DualBootSafeRecoveryOnEsc (
  DUALBOOT_SAFE_REC_STATE  *St,
  DB_U64                   NowUs
  )
{
  if (St == NULL) return 0U;
  if (St->Armed && NowUs >= St->ArmedAtUs &&
      (NowUs - St->ArmedAtUs) <= DB_SAFE_REC_ARM_WINDOW_US) {
    St->Armed = DB_FALSE;
    return 2U;
  }
  St->Armed     = DB_TRUE;
  St->ArmedAtUs = NowUs;
  return 1U;
}

static inline DB_BOOL
DualBootSafeRecoveryExpired (
  DUALBOOT_SAFE_REC_STATE  *St,
  DB_U64                   NowUs
  )
{
  if (St == NULL || !St->Armed) return DB_FALSE;
  if (NowUs >= St->ArmedAtUs && (NowUs - St->ArmedAtUs) > DB_SAFE_REC_ARM_WINDOW_US) {
    St->Armed = DB_FALSE;
    return DB_TRUE;
  }
  return DB_FALSE;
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

/* Pure-integer SWAR popcount64 (zero loops, FP_ARITH=0, exact match for BootShim _CountCookie) */
static inline DB_U32
DualBootPopcount64 (
  DB_U64  X
  )
{
  X = X - ((X >> 1) & 0x5555555555555555ULL);
  X = (X & 0x3333333333333333ULL) + ((X >> 2) & 0x3333333333333333ULL);
  X = (X + (X >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
  return (DB_U32)((X * 0x0101010101010101ULL) >> 56);
}

/* Read-only 16-slot Hamming-tolerant cookie verifier matching BootShim.Dualboot.S _CountCookie
 * (<= 24 differing bits out of 128 per slot; >= 8/16 valid slots triggers warm-reboot Android). */
static inline DB_U32
DualBootCountCookieMatchesRo (
  const DB_U8  *Bank256,
  DB_U32       *MaxHammingOut
  )
{
  if (MaxHammingOut != NULL) *MaxHammingOut = 0U;
  if (Bank256 == NULL) return 0U;
  DB_U32  Matches = 0U;
  DB_U32  MaxDist = 0U;
  for (DB_U32 i = 0U; i < DUALBOOT_COOKIE_SLOTS; i++) {
    DB_U64  Lo = DualBootReadLe64 (Bank256 + (DB_U64)i * 16ULL);
    DB_U64  Hi = DualBootReadLe64 (Bank256 + (DB_U64)i * 16ULL + 8ULL);
    DB_U32  Dist = DualBootPopcount64 (Lo ^ DUALBOOT_COOKIE_MAGIC_LO) +
                   DualBootPopcount64 (Hi ^ DUALBOOT_COOKIE_MAGIC_HI);
    if (Dist <= DUALBOOT_COOKIE_MAX_HAMMING) {
      Matches++;
      if (Dist > MaxDist) MaxDist = Dist;
    }
  }
  if (MaxHammingOut != NULL) *MaxHammingOut = MaxDist;
  return Matches;
}

/* Format structured, sanitized, zero-heap [DualBoot-WDT] warm-reboot fallback telemetry */
static inline void
DualBootFormatWdtTelemetry (
  const char              *Reason,
  DB_U32                  BanksMask,
  DB_U32                  VerifyA,
  DB_U32                  VerifyB,
  DB_U64                  WaitMs,
  DB_U64                  SetRc,
  DB_U64                  CtlRc,
  DB_U64                  PetRc,
  DB_BOOL                 EscalatedPsci,
  DUALBOOT_WDT_TELEMETRY  *Out
  )
{
  if (Out == NULL) return;
  DB_U8  *ZeroP = (DB_U8 *)Out;
  for (DB_U32 i = 0U; i < (DB_U32)sizeof (*Out); i++) ZeroP[i] = 0U;

  Out->BanksMask     = BanksMask & 0x3U;
  Out->VerifyA       = (VerifyA > DUALBOOT_COOKIE_SLOTS) ? DUALBOOT_COOKIE_SLOTS : VerifyA;
  Out->VerifyB       = (VerifyB > DUALBOOT_COOKIE_SLOTS) ? DUALBOOT_COOKIE_SLOTS : VerifyB;
  Out->WaitMs        = WaitMs;
  Out->StallUs       = DualBootFallbackWdtStallUs (WaitMs);
  Out->SetRc         = SetRc;
  Out->CtlRc         = CtlRc;
  Out->PetRc         = PetRc;
  Out->WdtArmed      = (SetRc == 0ULL && CtlRc == 0ULL && PetRc == 0ULL) ? DB_TRUE : DB_FALSE;
  Out->EscalatedPsci = (EscalatedPsci || !Out->WdtArmed) ? DB_TRUE : DB_FALSE;

  /* Sanitize trigger reason into compact token-safe ASCII ([A-Za-z0-9_.:/-]) */
  DB_U32  RPos = 0U;
  if (Reason != NULL) {
    for (DB_U32 i = 0U; Reason[i] != '\0' && RPos + 1U < (DB_U32)sizeof (Out->Reason); i++) {
      DB_U8  c = (DB_U8)Reason[i];
      DB_BOOL  Safe = ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                       (c >= '0' && c <= '9') || c == '_' || c == '-' ||
                       c == '.' || c == ':' || c == '/');
      if (Safe) {
        Out->Reason[RPos++] = (char)c;
      } else if (c == ' ' && RPos > 0U && Out->Reason[RPos - 1U] != '_') {
        Out->Reason[RPos++] = '_';
      }
    }
  }
  if (RPos == 0U) {
    (void)DualBootBufAppendStr (Out->Reason, (DB_U32)sizeof (Out->Reason), 0U, "unspecified");
  } else {
    Out->Reason[RPos] = '\0';
  }

  DB_U32  Sp = 0U;
  const DB_U32  Cap = (DB_U32)sizeof (Out->SerialLine);
  Sp = DualBootBufAppendStr (Out->SerialLine, Cap, Sp, "[DualBoot-WDT] reason=");
  Sp = DualBootBufAppendStr (Out->SerialLine, Cap, Sp, Out->Reason);
  Sp = DualBootBufAppendStr (Out->SerialLine, Cap, Sp, " banks=");
  Sp = DualBootBufAppendHex64 (Out->SerialLine, Cap, Sp, (DB_U64)Out->BanksMask, 1U);
  Sp = DualBootBufAppendStr (Out->SerialLine, Cap, Sp, " verify=");
  Sp = DualBootBufAppendU32 (Out->SerialLine, Cap, Sp, Out->VerifyA);
  Sp = DualBootBufAppendStr (Out->SerialLine, Cap, Sp, "/");
  Sp = DualBootBufAppendU32 (Out->SerialLine, Cap, Sp, Out->VerifyB);
  Sp = DualBootBufAppendStr (Out->SerialLine, Cap, Sp, " wait_ms=");
  Sp = DualBootBufAppendU32 (Out->SerialLine, Cap, Sp, (DB_U32)((Out->WaitMs > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : Out->WaitMs));
  Sp = DualBootBufAppendStr (Out->SerialLine, Cap, Sp, " stall_ms=");
  Sp = DualBootBufAppendU32 (Out->SerialLine, Cap, Sp, (DB_U32)(Out->StallUs / 1000ULL));
  Sp = DualBootBufAppendStr (Out->SerialLine, Cap, Sp, " set=");
  Sp = DualBootBufAppendHex64 (Out->SerialLine, Cap, Sp, Out->SetRc, 1U);
  Sp = DualBootBufAppendStr (Out->SerialLine, Cap, Sp, " ctl=");
  Sp = DualBootBufAppendHex64 (Out->SerialLine, Cap, Sp, Out->CtlRc, 1U);
  Sp = DualBootBufAppendStr (Out->SerialLine, Cap, Sp, " pet=");
  Sp = DualBootBufAppendHex64 (Out->SerialLine, Cap, Sp, Out->PetRc, 1U);
  Sp = DualBootBufAppendStr (Out->SerialLine, Cap, Sp, Out->EscalatedPsci ? " mode=psci" : " mode=wdt");
  (void)Sp;
}

/* Pure-integer, zero-heap, thread-safe FIPS 180-4 SHA-256 (FP_ARITH=0, 0 mutable globals) */
static inline DB_U32
DualBootRotr32 (
  DB_U32  X,
  DB_U32  N
  )
{
  return (X >> N) | (X << (32U - N));
}

static inline void
DualBootSha256Transform (
  DB_U32       State[8],
  const DB_U8  Block[64]
  )
{
  static const DB_U32  K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
  };
  DB_U32  W[64];
  for (DB_U32 i = 0U; i < 16U; i++) {
    W[i] = DualBootReadBe32 (Block + i * 4U);
  }
  for (DB_U32 i = 16U; i < 64U; i++) {
    DB_U32  S0 = DualBootRotr32 (W[i - 15U], 7U) ^ DualBootRotr32 (W[i - 15U], 18U) ^ (W[i - 15U] >> 3);
    DB_U32  S1 = DualBootRotr32 (W[i - 2U], 17U) ^ DualBootRotr32 (W[i - 2U], 19U) ^ (W[i - 2U] >> 10);
    W[i] = W[i - 16U] + S0 + W[i - 7U] + S1;
  }
  DB_U32  A = State[0], B = State[1], C = State[2], D = State[3];
  DB_U32  E = State[4], F = State[5], G = State[6], H = State[7];
  for (DB_U32 i = 0U; i < 64U; i++) {
    DB_U32  S1   = DualBootRotr32 (E, 6U) ^ DualBootRotr32 (E, 11U) ^ DualBootRotr32 (E, 25U);
    DB_U32  Ch   = (E & F) ^ ((~E) & G);
    DB_U32  Tmp1 = H + S1 + Ch + K[i] + W[i];
    DB_U32  S0   = DualBootRotr32 (A, 2U) ^ DualBootRotr32 (A, 13U) ^ DualBootRotr32 (A, 22U);
    DB_U32  Maj  = (A & B) ^ (A & C) ^ (B & C);
    DB_U32  Tmp2 = S0 + Maj;
    H = G; G = F; F = E; E = D + Tmp1;
    D = C; C = B; B = A; A = Tmp1 + Tmp2;
  }
  State[0] += A; State[1] += B; State[2] += C; State[3] += D;
  State[4] += E; State[5] += F; State[6] += G; State[7] += H;
}

static inline void
DualBootSha256Ro (
  const DB_U8  *Data,
  DB_U64       Len,
  DB_U8        OutDigest[32]
  )
{
  if (OutDigest == NULL) return;
  DB_U32  State[8] = {
    0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
    0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
  };
  DB_U64  Off = 0ULL;
  if (Data != NULL) {
    while (Off + 64ULL <= Len) {
      DualBootSha256Transform (State, Data + Off);
      Off += 64ULL;
    }
  } else {
    Len = 0ULL;
  }
  DB_U8  Tail[64];
  for (DB_U32 i = 0U; i < 64U; i++) Tail[i] = 0U;
  DB_U32  Rem = (DB_U32)(Len - Off);
  for (DB_U32 i = 0U; i < Rem; i++) Tail[i] = Data[Off + (DB_U64)i];
  Tail[Rem] = 0x80U;
  if (Rem >= 56U) {
    DualBootSha256Transform (State, Tail);
    for (DB_U32 i = 0U; i < 64U; i++) Tail[i] = 0U;
  }
  DB_U64  BitLen = Len << 3;
  for (DB_U32 i = 0U; i < 8U; i++) {
    Tail[56U + i] = (DB_U8)((BitLen >> (56U - i * 8U)) & 0xFFULL);
  }
  DualBootSha256Transform (State, Tail);
  for (DB_U32 i = 0U; i < 8U; i++) {
    OutDigest[i * 4U + 0U] = (DB_U8)((State[i] >> 24) & 0xFFU);
    OutDigest[i * 4U + 1U] = (DB_U8)((State[i] >> 16) & 0xFFU);
    OutDigest[i * 4U + 2U] = (DB_U8)((State[i] >> 8)  & 0xFFU);
    OutDigest[i * 4U + 3U] = (DB_U8)(State[i] & 0xFFU);
  }
}

static inline void
DualBootFormatHexBytesLower (
  const DB_U8  *Bytes,
  DB_U32       ByteLen,
  char         *OutBuf,
  DB_U32       OutCap
  )
{
  static const char  HexL[16] = {
    '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'
  };
  if (OutBuf == NULL || OutCap == 0U) return;
  DB_U32  Pos = 0U;
  if (Bytes != NULL) {
    for (DB_U32 i = 0U; i < ByteLen && Pos + 2U < OutCap; i++) {
      OutBuf[Pos++] = HexL[(Bytes[i] >> 4) & 0xFU];
      OutBuf[Pos++] = HexL[Bytes[i] & 0xFU];
    }
  }
  OutBuf[Pos] = '\0';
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

/* ========================================================================= */
/* Zero-Write Pre-Boot RAMOOPS (0xE4A00000 DBGC) Panic & Trial Diagnostics   */
/* Strictly const read-only on Ring; never writes RAMOOPS, UFS, or PMIC!     */
/* ========================================================================= */

static inline DB_U32
DualBootCStrLen (
  const char  *S
  )
{
  DB_U32  n = 0U;
  if (S == NULL) return 0U;
  while (S[n] != '\0') n++;
  return n;
}

static inline DB_BOOL
DualBootBytesFindSubstr (
  const DB_U8  *Hay,
  DB_U32       HayLen,
  const char   *Needle,
  DB_U32       *PosOut
  )
{
  if (PosOut != NULL) *PosOut = 0U;
  if (Hay == NULL || Needle == NULL) return DB_FALSE;
  DB_U32  NLen = DualBootCStrLen (Needle);
  if (NLen == 0U || NLen > HayLen) return DB_FALSE;
  DB_U32  Lim = HayLen - NLen;
  for (DB_U32 i = 0U; i <= Lim; i++) {
    DB_U32  j = 0U;
    while (j < NLen && Hay[i + j] == (DB_U8)Needle[j]) j++;
    if (j == NLen) {
      if (PosOut != NULL) *PosOut = i;
      return DB_TRUE;
    }
  }
  return DB_FALSE;
}

/* Copy a raw RAMOOPS line excerpt into clean, bounded 7-bit printable ASCII,
 * stripping leading/trailing whitespace, quotes, and trailing " ==" markers. */
static inline void
DualBootCopySanitizedExcerpt (
  const DB_U8  *Src,
  DB_U32       SrcLen,
  char         *Dst,
  DB_U32       DstCap
  )
{
  if (Dst == NULL || DstCap == 0U) return;
  Dst[0] = '\0';
  if (Src == NULL || SrcLen == 0U || DstCap < 2U) return;

  DB_U32  Pos = 0U;
  DB_BOOL PrevSpace = DB_TRUE;
  for (DB_U32 i = 0U; i < SrcLen && Pos + 1U < DstCap; i++) {
    DB_U8  c = Src[i];
    if (c == '\r' || c == '\n' || c == '\0') break;
    /* Cleanly skip bounded ANSI CSI escape sequences (\x1b[...<final>) so COM6 colors never leak */
    if (c == 0x1BU && (i + 1U) < SrcLen && Src[i + 1U] == '[') {
      DB_U32  j = i + 2U;
      DB_U32  Lim = (SrcLen < (j + 16U)) ? SrcLen : (j + 16U);
      while (j < Lim && ((Src[j] >= '0' && Src[j] <= '9') || Src[j] == ';' || Src[j] == '?')) {
        j++;
      }
      if (j < SrcLen && Src[j] >= 0x40U && Src[j] <= 0x7EU) {
        i = j;
        continue;
      }
    }
    if (c == '"' || c == '\'') continue;
    if (c < 0x20U || c > 0x7EU) {
      if (!PrevSpace && Pos + 1U < DstCap) {
        Dst[Pos++] = ' ';
        PrevSpace = DB_TRUE;
      }
      continue;
    }
    if (c == ' ' || c == '\t') {
      if (!PrevSpace && Pos + 1U < DstCap) {
        Dst[Pos++] = ' ';
        PrevSpace = DB_TRUE;
      }
      continue;
    }
    Dst[Pos++] = (char)c;
    PrevSpace = DB_FALSE;
  }

  /* Trim trailing spaces and trailing "==" trailer (from "== PANIC: ... ==") */
  while (Pos > 0U && Dst[Pos - 1U] == ' ') Pos--;
  if (Pos >= 2U && Dst[Pos - 1U] == '=' && Dst[Pos - 2U] == '=') {
    Pos -= 2U;
    while (Pos > 0U && Dst[Pos - 1U] == ' ') Pos--;
  }
  Dst[Pos] = '\0';
}

/* Strictly read-only linearization of the newest tail of a Linux persistent_ram
 * ('DBGC') ring buffer. NEVER modifies Ring. Returns copied bytes (0 if invalid). */
static inline DB_U32
DualBootLinearizeRamoopsTailRo (
  const DB_U8  *Ring,
  DB_U64       RingTotalBytes,
  DB_U8        *OutBuf,
  DB_U32       OutCap,
  DB_U32       *RingStartOut,
  DB_U32       *RingSizeOut
  )
{
  if (RingStartOut != NULL) *RingStartOut = 0U;
  if (RingSizeOut  != NULL) *RingSizeOut  = 0U;
  if (Ring == NULL || OutBuf == NULL || OutCap == 0U) return 0U;
  if (RingTotalBytes <= (DB_U64)DUALBOOT_RAMOOPS_HDR_BYTES ||
      RingTotalBytes > (DB_U64)DUALBOOT_RAMOOPS_SIZE) {
    return 0U;
  }

  DB_U32  Cap   = (DB_U32)(RingTotalBytes - (DB_U64)DUALBOOT_RAMOOPS_HDR_BYTES);
  DB_U32  Sig   = DualBootReadLe32 (Ring + 0);
  DB_U32  Start = DualBootReadLe32 (Ring + 4);
  DB_U32  Size  = DualBootReadLe32 (Ring + 8);
  if (Sig != DUALBOOT_RAMOOPS_SIG || Start >= Cap || Size == 0U || Size > Cap) {
    return 0U;
  }
  if (RingStartOut != NULL) *RingStartOut = Start;
  if (RingSizeOut  != NULL) *RingSizeOut  = Size;

  DB_U32  Keep    = (Size < OutCap) ? Size : OutCap;
  DB_U32  TailOff = (Start + Cap - Keep) % Cap;
  DB_U32  First   = Cap - TailOff;
  if (First > Keep) First = Keep;

  const DB_U8  *Data = Ring + DUALBOOT_RAMOOPS_HDR_BYTES;
  for (DB_U32 i = 0U; i < First; i++) {
    OutBuf[i] = Data[TailOff + i];
  }
  for (DB_U32 i = 0U; i < (Keep - First); i++) {
    OutBuf[First + i] = Data[i];
  }
  return Keep;
}

static inline char
DualBootExtractShimActFromLine (
  const DB_U8  *Line,
  DB_U32       LineLen
  )
{
  DB_U32  Pos = 0U;
  if (DualBootBytesFindSubstr (Line, LineLen, "act=", &Pos) && Pos + 4U < LineLen) {
    DB_U8  c = Line[Pos + 4U];
    if (c >= 'A' && c <= 'Z') return (char)c;
  }
  return '?';
}

/* Read-only analyzer over a linearized oldest->newest RAMOOPS / console tail.
 * Scopes crash detection strictly to the immediately preceding boot session
 * (before the current boot's final [DB_SHIM] marker) and ignores self-echo
 * [DualBoot-Diag] lines so a past panic never triggers an infinite loop. */
static inline void
DualBootAnalyzeLinearLogRo (
  const DB_U8            *LogBuf,
  DB_U32                 LogLen,
  DUALBOOT_DIAG_SUMMARY  *Out
  )
{
  if (Out == NULL) return;
  Out->ScannedBytes   = LogLen;
  Out->PrevSegBytes   = 0U;
  Out->HasPanic       = DB_FALSE;
  Out->HasBootError   = DB_FALSE;
  Out->SawXnuSession        = DB_FALSE;
  Out->SawOrderlyExit       = DB_FALSE;
  Out->SawPrevWdtFallback   = DB_FALSE;
  Out->PrevWdtEscalatedPsci = DB_FALSE;
  Out->LastShimAct          = '?';
  Out->PrevShimAct          = '?';
  Out->PrevWdtReason[0]     = '\0';
  Out->Headline[0]          = '\0';
  if (LogBuf == NULL || LogLen == 0U) return;

  /* Pass 1: Locate last two boot boundaries ([DB_SHIM] or single-slot [BootShim]) */
  DB_BOOL  HaveCurBound  = DB_FALSE;
  DB_BOOL  CurIsDbShim   = DB_FALSE;
  DB_U32   CurBoundPos   = 0U;
  DB_BOOL  HavePrevBound = DB_FALSE;
  DB_U32   PrevBoundPos  = 0U;
  char     CurAct        = '?';
  char     PrevAct       = '?';

  DB_U32  Off = 0U;
  while (Off < LogLen) {
    DB_U32  End = Off;
    while (End < LogLen && LogBuf[End] != '\n' && LogBuf[End] != '\0') End++;
    DB_U32  Len = End - Off;
    while (Len > 0U && LogBuf[Off + Len - 1U] == '\r') Len--;

    const DB_U8  *Line = LogBuf + Off;
    if (Len > 0U && !DualBootBytesFindSubstr (Line, Len, "[DualBoot-Diag]", NULL)) {
      if (DualBootBytesFindSubstr (Line, Len, "[DB_SHIM]", NULL)) {
        if (HaveCurBound) {
          PrevBoundPos  = CurBoundPos;
          HavePrevBound = DB_TRUE;
          PrevAct       = CurAct;
        }
        CurBoundPos  = Off;
        HaveCurBound = DB_TRUE;
        CurIsDbShim  = DB_TRUE;
        CurAct       = DualBootExtractShimActFromLine (Line, Len);
      } else if (DualBootBytesFindSubstr (Line, Len, "[BootShim]", NULL)) {
        if (HaveCurBound) {
          PrevBoundPos  = CurBoundPos;
          HavePrevBound = DB_TRUE;
          PrevAct       = CurAct;
        }
        CurBoundPos  = Off;
        HaveCurBound = DB_TRUE;
        CurIsDbShim  = DB_FALSE;
        CurAct       = 'S'; /* single-slot BootShim */
      }
    }
    Off = (End < LogLen) ? (End + 1U) : LogLen;
  }

  Out->LastShimAct = CurAct;
  Out->PrevShimAct = PrevAct;

  DB_U32  PrevStart = 0U;
  DB_U32  PrevEnd   = LogLen;
  if (HaveCurBound && CurIsDbShim) {
    PrevEnd   = CurBoundPos;
    PrevStart = HavePrevBound ? PrevBoundPos : 0U;
  } else if (HaveCurBound) {
    PrevStart = CurBoundPos;
    PrevEnd   = LogLen;
  }
  if (PrevEnd <= PrevStart) {
    Out->PrevSegBytes = 0U;
    return;
  }
  Out->PrevSegBytes = PrevEnd - PrevStart;

  /* Pass 2: Inspect lines strictly within [PrevStart .. PrevEnd) */
  char     PanicHead[76];
  char     ErrHead[76];
  char     CrumbHead[76];
  PanicHead[0] = '\0';
  ErrHead[0]   = '\0';
  CrumbHead[0] = '\0';
  DB_BOOL  ExpectPanicNextLine = DB_FALSE;
  DB_BOOL  PanicHasSpecificMsg = DB_FALSE;
  DB_BOOL  SawQuiesceMarker    = DB_FALSE;

  Off = PrevStart;
  while (Off < PrevEnd) {
    DB_U32  End = Off;
    while (End < PrevEnd && LogBuf[End] != '\n' && LogBuf[End] != '\0') End++;
    DB_U32  Len = End - Off;
    while (Len > 0U && LogBuf[Off + Len - 1U] == '\r') Len--;

    const DB_U8  *Line = LogBuf + Off;
    if (Len > 0U && DualBootBytesFindSubstr (Line, Len, "[DualBoot-WDT]", NULL)) {
      /* Record read-only observational prior-boot WDT fallback telemetry without setting
       * HasPanic/HasBootError (preserves zero-self-echo immunity on clean fallback boots). */
      DB_U32  RPos = 0U;
      Out->SawPrevWdtFallback   = DB_TRUE;
      Out->PrevWdtEscalatedPsci = DualBootBytesFindSubstr (Line, Len, "mode=psci", NULL);
      if (DualBootBytesFindSubstr (Line, Len, "reason=", &RPos) && (RPos + 7U) < Len) {
        DB_U32  ValOff = RPos + 7U;
        DB_U32  ValLen = 0U;
        while ((ValOff + ValLen) < Len &&
               Line[ValOff + ValLen] != ' ' && Line[ValOff + ValLen] != '\t' &&
               Line[ValOff + ValLen] != '\r' && Line[ValOff + ValLen] != '\n') {
          ValLen++;
        }
        DualBootCopySanitizedExcerpt (Line + ValOff, ValLen, Out->PrevWdtReason,
                                      (DB_U32)sizeof (Out->PrevWdtReason));
      }
      Off = (End < PrevEnd) ? (End + 1U) : PrevEnd;
      continue;
    }
    if (Len > 0U &&
        !DualBootBytesFindSubstr (Line, Len, "[DualBoot-Diag]", NULL) &&
        !DualBootBytesFindSubstr (Line, Len, "[DualBoot-Preflight]", NULL) &&
        !DualBootBytesFindSubstr (Line, Len, "Pre-boot RO diag:", NULL))
    {
      DB_U32  Pos = 0U;

      /* Track XNU kernel, iOS userspace reachability & orderly/quiesce shutdown markers */
      if (DualBootBytesFindSubstr (Line, Len, "== XNULOADER/XNU ==", NULL) ||
          DualBootBytesFindSubstr (Line, Len, "Darwin Kernel Version", NULL) ||
          DualBootBytesFindSubstr (Line, Len, "nxlog-id=", NULL) ||
          DualBootBytesFindSubstr (Line, Len, "hakios:", NULL)) {
        Out->SawXnuSession = DB_TRUE;
      }
      if (DualBootBytesFindSubstr (Line, Len, "com.apple.xpc.launchd", NULL) ||
          DualBootBytesFindSubstr (Line, Len, "init: library insertion:", NULL) ||
          DualBootBytesFindSubstr (Line, Len, "SpringBoard", NULL) ||
          DualBootBytesFindSubstr (Line, Len, "backboardd", NULL) ||
          DualBootBytesFindSubstr (Line, Len, "RedwoodMetal", NULL) ||
          DualBootBytesFindSubstr (Line, Len, "cam3ad", NULL)) {
        Out->SawXnuSession   = DB_TRUE;
        Out->SawIosUserspace = DB_TRUE;
      }
      if (DualBootBytesFindSubstr (Line, Len, "loader_return_for: quiesce done", NULL)) {
        SawQuiesceMarker = DB_TRUE;
      }
      if (DualBootBytesFindSubstr (Line, Len, "--- orderly poweroff requested by iOS ---", NULL) ||
          DualBootBytesFindSubstr (Line, Len, "--- orderly restart requested by iOS ---", NULL)) {
        Out->SawOrderlyExit = DB_TRUE;
        SawQuiesceMarker    = DB_TRUE;
      }

      /* 1. Highest priority: explicit XNU panic / fatal kernel abort / critical-process reboot.
       * Preserve the FIRST non-empty root-cause panic so a recursive nested-panic storm or
       * mid-line truncated reset tail ("== PANIC: ") never wipes out the root cause! */
      if (DualBootBytesFindSubstr (Line, Len, "== EARLY PANIC:", &Pos)) {
        Out->HasPanic       = DB_TRUE;
        Out->SawOrderlyExit = DB_FALSE;
        if (SawQuiesceMarker && Out->PanicLineCount == 0U) Out->SawQuiesceBeforePanic = DB_TRUE;
        if (Out->PanicLineCount < 0xFFFFFFFFU) Out->PanicLineCount++;
        ExpectPanicNextLine = DB_FALSE;
        if (!PanicHasSpecificMsg || PanicHead[0] == '\0') {
          DualBootCopySanitizedExcerpt (Line + Pos + 15U, Len - (Pos + 15U), PanicHead, sizeof (PanicHead));
          if (PanicHead[0] != '\0') PanicHasSpecificMsg = DB_TRUE;
        }
      } else if (DualBootBytesFindSubstr (Line, Len, "== PANIC:", &Pos)) {
        Out->HasPanic       = DB_TRUE;
        Out->SawOrderlyExit = DB_FALSE;
        if (SawQuiesceMarker && Out->PanicLineCount == 0U) Out->SawQuiesceBeforePanic = DB_TRUE;
        if (Out->PanicLineCount < 0xFFFFFFFFU) Out->PanicLineCount++;
        ExpectPanicNextLine = DB_FALSE;
        if (!PanicHasSpecificMsg || PanicHead[0] == '\0') {
          DualBootCopySanitizedExcerpt (Line + Pos + 9U, Len - (Pos + 9U), PanicHead, sizeof (PanicHead));
          if (PanicHead[0] != '\0') PanicHasSpecificMsg = DB_TRUE;
        }
      } else if (DualBootBytesFindSubstr (Line, Len, "panic(cpu ", &Pos)) {
        Out->HasPanic       = DB_TRUE;
        Out->SawOrderlyExit = DB_FALSE;
        if (SawQuiesceMarker && Out->PanicLineCount == 0U) Out->SawQuiesceBeforePanic = DB_TRUE;
        if (Out->PanicLineCount < 0xFFFFFFFFU) Out->PanicLineCount++;
        ExpectPanicNextLine = DB_FALSE;
        if (!PanicHasSpecificMsg || PanicHead[0] == '\0') {
          DualBootCopySanitizedExcerpt (Line + Pos, Len - Pos, PanicHead, sizeof (PanicHead));
          if (PanicHead[0] != '\0') PanicHasSpecificMsg = DB_TRUE;
        }
      } else if (DualBootBytesFindSubstr (Line, Len, "Debugger called:", &Pos)) {
        Out->HasPanic       = DB_TRUE;
        Out->SawOrderlyExit = DB_FALSE;
        if (SawQuiesceMarker && Out->PanicLineCount == 0U) Out->SawQuiesceBeforePanic = DB_TRUE;
        if (Out->PanicLineCount < 0xFFFFFFFFU) Out->PanicLineCount++;
        ExpectPanicNextLine = DB_FALSE;
        if (!PanicHasSpecificMsg || PanicHead[0] == '\0') {
          DualBootCopySanitizedExcerpt (Line + Pos, Len - Pos, PanicHead, sizeof (PanicHead));
          if (PanicHead[0] != '\0') PanicHasSpecificMsg = DB_TRUE;
        }
      } else if (DualBootBytesFindSubstr (Line, Len, "Kernel data abort", &Pos) ||
                 DualBootBytesFindSubstr (Line, Len, "Kernel instruction abort", &Pos) ||
                 DualBootBytesFindSubstr (Line, Len, "Kernel SError", &Pos) ||
                 DualBootBytesFindSubstr (Line, Len, "Invalid kernel stack pointer", &Pos) ||
                 DualBootBytesFindSubstr (Line, Len, "Nested panic detected", &Pos) ||
                 DualBootBytesFindSubstr (Line, Len, "rebooting due to critical process crashes", &Pos) ||
                 DualBootBytesFindSubstr (Line, Len, "Watchdog timeout", &Pos)) {
        Out->HasPanic       = DB_TRUE;
        Out->SawOrderlyExit = DB_FALSE;
        if (SawQuiesceMarker && Out->PanicLineCount == 0U) Out->SawQuiesceBeforePanic = DB_TRUE;
        if (Out->PanicLineCount < 0xFFFFFFFFU) Out->PanicLineCount++;
        ExpectPanicNextLine = DB_FALSE;
        if (!PanicHasSpecificMsg || PanicHead[0] == '\0') {
          DualBootCopySanitizedExcerpt (Line + Pos, Len - Pos, PanicHead, sizeof (PanicHead));
          if (PanicHead[0] != '\0') PanicHasSpecificMsg = DB_TRUE;
        }
      } else if (DualBootBytesFindSubstr (Line, Len, "--- panic buffer ---", NULL) ||
                 DualBootBytesFindSubstr (Line, Len, "== PANIC ==", NULL)) {
        Out->HasPanic       = DB_TRUE;
        Out->SawOrderlyExit = DB_FALSE;
        if (SawQuiesceMarker && Out->PanicLineCount == 0U) Out->SawQuiesceBeforePanic = DB_TRUE;
        if (Out->PanicLineCount < 0xFFFFFFFFU) Out->PanicLineCount++;
        ExpectPanicNextLine = DB_TRUE;
      } else if (ExpectPanicNextLine) {
        ExpectPanicNextLine = DB_FALSE;
        if ((!PanicHasSpecificMsg || PanicHead[0] == '\0') && Line[0] != '-') {
          DualBootCopySanitizedExcerpt (Line, Len, PanicHead, sizeof (PanicHead));
          if (PanicHead[0] != '\0') PanicHasSpecificMsg = DB_TRUE;
        }
      }

      /* 2. Second priority: DualBoot / xnuloader fatal error lines */
      if (DualBootBytesFindSubstr (Line, Len, "Direct Android precheck failed", &Pos) ||
          DualBootBytesFindSubstr (Line, Len, "ExitBootServices failed", &Pos) ||
          DualBootBytesFindSubstr (Line, Len, "GetMemoryMap probe failed", &Pos) ||
          DualBootBytesFindSubstr (Line, Len, "OOM for ExitBootServices map", &Pos) ||
          DualBootBytesFindSubstr (Line, Len, "lowdma self-test FAILED", &Pos) ||
          DualBootBytesFindSubstr (Line, Len, "DualBootToIos failed:", &Pos) ||
          DualBootBytesFindSubstr (Line, Len, "xnuloader: fatal", &Pos) ||
          DualBootBytesFindSubstr (Line, Len, "loader.efi not found", &Pos)) {
        Out->HasBootError = DB_TRUE;
        DualBootCopySanitizedExcerpt (Line + Pos, Len - Pos, ErrHead, sizeof (ErrHead));
      }

      /* 3. Keep last meaningful XNU/loader breadcrumb for silent-hang Slot-A trials */
      if (DualBootBytesFindSubstr (Line, Len, "hakios:", &Pos) ||
          DualBootBytesFindSubstr (Line, Len, "xnuloader:", &Pos) ||
          DualBootBytesFindSubstr (Line, Len, "nxlog-id=", &Pos)) {
        DualBootCopySanitizedExcerpt (Line + Pos, Len - Pos, CrumbHead, sizeof (CrumbHead));
      }
    }
    Off = (End < PrevEnd) ? (End + 1U) : PrevEnd;
  }

  if (Out->HasPanic) {
    DualBootBufAppendStr (Out->Headline, (DB_U32)sizeof (Out->Headline), 0U,
                          (PanicHead[0] != '\0') ? PanicHead : "XNU panic recorded in ramoops");
  } else if (Out->HasBootError) {
    DualBootBufAppendStr (Out->Headline, (DB_U32)sizeof (Out->Headline), 0U,
                          (ErrHead[0] != '\0') ? ErrHead : "boot handoff error");
  } else if (CrumbHead[0] != '\0') {
    DualBootBufAppendStr (Out->Headline, (DB_U32)sizeof (Out->Headline), 0U, CrumbHead);
  }
}

/* Complete read-only scan of raw RAMOOPS ring memory using caller-provided scratch buffer */
static inline DB_BOOL
DualBootScanRamoopsRingRo (
  const DB_U8            *Ring,
  DB_U64                 RingTotalBytes,
  DB_U8                  *ScratchBuf,
  DB_U32                 ScratchCap,
  DUALBOOT_DIAG_SUMMARY  *Out
  )
{
  if (Out == NULL) return DB_FALSE;
  DB_U8  *Z = (DB_U8 *)Out;
  for (DB_U32 i = 0U; i < (DB_U32)sizeof (*Out); i++) Z[i] = 0U;
  Out->LastShimAct = '?';
  Out->PrevShimAct = '?';

  DB_U32  Copied = DualBootLinearizeRamoopsTailRo (Ring, RingTotalBytes, ScratchBuf, ScratchCap,
                                                   &Out->RingStart, &Out->RingSize);
  if (Copied == 0U) {
    Out->RamoopsValid = DB_FALSE;
    return DB_FALSE;
  }
  Out->RamoopsValid = DB_TRUE;
  DualBootAnalyzeLinearLogRo (ScratchBuf, Copied, Out);
  return DB_TRUE;
}

/* Combine RAMOOPS analysis with LUN 4 GPT slot/retry telemetry to build final
 * on-screen diagnostic badge and single-line zero-self-echo serial dump. */
static inline void
DualBootFinalizeDiagSummary (
  DUALBOOT_DIAG_SUMMARY         *D,
  const DUALBOOT_TELEMETRY      *T,
  const DUALBOOT_GPT_SLOT_META  *SlotMeta
  )
{
  if (D == NULL) return;
  D->Severity         = DB_DIAG_SEV_NONE;
  D->Kind             = D->RamoopsValid ? DB_DIAG_KIND_CLEAN : DB_DIAG_KIND_NONE;
  D->SlotAFailedTrial = DB_FALSE;
  D->BadgeText[0]     = '\0';
  D->SerialLine[0]    = '\0';

  if (SlotMeta != NULL && SlotMeta->Valid && SlotMeta->SlotA.Present &&
      !SlotMeta->SlotA.Successful &&
      (SlotMeta->SlotA.TriesRemaining == 0U || SlotMeta->SlotA.Unbootable)) {
    D->SlotAFailedTrial = DB_TRUE;
  } else if (T != NULL && T->ActiveSlot == 'A' && T->SlotMetaValid &&
             !T->SlotSuccessful && (T->SlotTries == 0U || T->SlotUnbootable)) {
    D->SlotAFailedTrial = DB_TRUE;
  }

  DB_U32  Pos = 0U;
  if (D->HasPanic) {
    D->Severity = DB_DIAG_SEV_PANIC;
    D->Kind     = DB_DIAG_KIND_XNU_PANIC;
    Pos = DualBootBufAppendStr (D->BadgeText, (DB_U32)sizeof (D->BadgeText), Pos,
                                D->SlotAFailedTrial ? "XNU PANIC (A TRY=0)  \xB7  "
                                                    : "LAST XNU PANIC  \xB7  ");
    Pos = DualBootBufAppendStr (D->BadgeText, (DB_U32)sizeof (D->BadgeText), Pos,
                                (D->Headline[0] != '\0') ? D->Headline : "see ramoops");
  } else if (D->HasBootError) {
    D->Severity = DB_DIAG_SEV_WARN;
    D->Kind     = DB_DIAG_KIND_BOOT_ERROR;
    Pos = DualBootBufAppendStr (D->BadgeText, (DB_U32)sizeof (D->BadgeText), Pos,
                                D->SlotAFailedTrial ? "BOOT ERR (A TRY=0)  \xB7  "
                                                    : "PREV BOOT ERR  \xB7  ");
    Pos = DualBootBufAppendStr (D->BadgeText, (DB_U32)sizeof (D->BadgeText), Pos,
                                (D->Headline[0] != '\0') ? D->Headline : "handoff fallback");
  } else if (D->SlotAFailedTrial && D->SawXnuSession && !D->SawOrderlyExit) {
    D->Severity = DB_DIAG_SEV_WARN;
    D->Kind     = DB_DIAG_KIND_TRIAL_A_FAILED;
    Pos = DualBootBufAppendStr (D->BadgeText, (DB_U32)sizeof (D->BadgeText), Pos,
                                "SLOT A TRIAL FAIL (TRY=0)  \xB7  ");
    Pos = DualBootBufAppendStr (D->BadgeText, (DB_U32)sizeof (D->BadgeText), Pos,
                                (D->Headline[0] != '\0') ? D->Headline : "XNU no orderly exit");
  }
  (void)Pos;

  /* Format single-line zero-self-echo serial diagnostic summary */
  const char  *SevStr  = (D->Severity == DB_DIAG_SEV_PANIC) ? "PANIC" :
                         (D->Severity == DB_DIAG_SEV_WARN)  ? "WARN"  : "NONE";
  const char  *KindStr = "NONE";
  if (D->Kind == DB_DIAG_KIND_XNU_PANIC)           KindStr = "XNU_PANIC";
  else if (D->Kind == DB_DIAG_KIND_TRIAL_A_FAILED) KindStr = "TRIAL_A_FAIL";
  else if (D->Kind == DB_DIAG_KIND_BOOT_ERROR)     KindStr = "BOOT_ERR";
  else if (D->Kind == DB_DIAG_KIND_CLEAN)          KindStr = "CLEAN";

  DB_U32  Sp = 0U;
  Sp = DualBootBufAppendStr (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, "[DualBoot-Diag] ro=1 dbgc=");
  Sp = DualBootBufAppendU32 (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, D->RamoopsValid ? 1U : 0U);
  Sp = DualBootBufAppendStr (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, " size=");
  Sp = DualBootBufAppendU32 (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, D->RingSize);
  Sp = DualBootBufAppendStr (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, " prev=");
  Sp = DualBootBufAppendU32 (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, D->PrevSegBytes);
  Sp = DualBootBufAppendStr (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, " sev=");
  Sp = DualBootBufAppendStr (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, SevStr);
  Sp = DualBootBufAppendStr (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, " kind=");
  Sp = DualBootBufAppendStr (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, KindStr);
  Sp = DualBootBufAppendStr (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, " a_try0=");
  Sp = DualBootBufAppendU32 (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, D->SlotAFailedTrial ? 1U : 0U);
  Sp = DualBootBufAppendStr (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, " shim=");
  if (Sp + 4U < (DB_U32)sizeof (D->SerialLine)) {
    D->SerialLine[Sp++] = D->PrevShimAct;
    D->SerialLine[Sp++] = '/';
    D->SerialLine[Sp++] = D->LastShimAct;
    D->SerialLine[Sp]   = '\0';
  }
  if (D->Severity != DB_DIAG_SEV_NONE && D->Headline[0] != '\0') {
    Sp = DualBootBufAppendStr (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, " summary=\"");
    Sp = DualBootBufAppendStr (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, D->Headline);
    Sp = DualBootBufAppendStr (D->SerialLine, (DB_U32)sizeof (D->SerialLine), Sp, "\"");
  }
  (void)Sp;
}

static inline DB_U8
DualBootClassifyLogLineSev (
  const DB_U8  *Line,
  DB_U32       Len
  )
{
  if (Line == NULL || Len == 0U) return DB_DIAG_SEV_NONE;
  if (DualBootBytesFindSubstr (Line, Len, "== EARLY PANIC:", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "== PANIC:", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "== PANIC ==", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "panic(cpu ", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "Debugger called:", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "Kernel data abort", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "Kernel instruction abort", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "Kernel SError", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "Invalid kernel stack pointer", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "Nested panic detected", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "rebooting due to critical process crashes", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "Watchdog timeout", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "--- panic buffer ---", NULL)) {
    return DB_DIAG_SEV_PANIC;
  }
  if (DualBootBytesFindSubstr (Line, Len, "Direct Android precheck failed", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "ExitBootServices failed", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "GetMemoryMap probe failed", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "OOM for ExitBootServices map", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "lowdma self-test FAILED", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "DualBootToIos failed:", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "xnuloader: fatal", NULL) ||
      DualBootBytesFindSubstr (Line, Len, "loader.efi not found", NULL)) {
    return DB_DIAG_SEV_WARN;
  }
  return DB_DIAG_SEV_NONE;
}

/* Format zero-write modal header metadata from finalized summary */
static inline void
DualBootFormatLogViewHeader (
  const DUALBOOT_DIAG_SUMMARY  *D,
  DUALBOOT_LOG_VIEW            *View
  )
{
  if (View == NULL) return;
  View->HeaderMeta[0] = '\0';
  if (D == NULL || !D->RamoopsValid) {
    View->Severity = DB_DIAG_SEV_NONE;
    DualBootBufAppendStr (View->HeaderMeta, (DB_U32)sizeof (View->HeaderMeta), 0U,
                          "RO RAMOOPS  \xB7  NO VALID DBGC  \xB7  COLD DRAM");
    return;
  }
  View->Severity = D->Severity;
  DB_U32  Pos = 0U;
  Pos = DualBootBufAppendStr (View->HeaderMeta, (DB_U32)sizeof (View->HeaderMeta), Pos, "DBGC ");
  Pos = DualBootBufAppendU32 (View->HeaderMeta, (DB_U32)sizeof (View->HeaderMeta), Pos,
                              (D->RingSize + 1023U) / 1024U);
  Pos = DualBootBufAppendStr (View->HeaderMeta, (DB_U32)sizeof (View->HeaderMeta), Pos, "KB  \xB7  ");
  if (D->Kind == DB_DIAG_KIND_XNU_PANIC) {
    Pos = DualBootBufAppendStr (View->HeaderMeta, (DB_U32)sizeof (View->HeaderMeta), Pos, "XNU PANIC");
  } else if (D->Kind == DB_DIAG_KIND_TRIAL_A_FAILED) {
    Pos = DualBootBufAppendStr (View->HeaderMeta, (DB_U32)sizeof (View->HeaderMeta), Pos, "SLOT A TRIAL FAIL");
  } else if (D->Kind == DB_DIAG_KIND_BOOT_ERROR) {
    Pos = DualBootBufAppendStr (View->HeaderMeta, (DB_U32)sizeof (View->HeaderMeta), Pos, "PREV BOOT ERR");
  } else {
    Pos = DualBootBufAppendStr (View->HeaderMeta, (DB_U32)sizeof (View->HeaderMeta), Pos, "CLEAN");
  }
  if (D->SlotAFailedTrial) {
    Pos = DualBootBufAppendStr (View->HeaderMeta, (DB_U32)sizeof (View->HeaderMeta), Pos, "  \xB7  SLOT A TRY=0");
  } else {
    Pos = DualBootBufAppendStr (View->HeaderMeta, (DB_U32)sizeof (View->HeaderMeta), Pos, "  \xB7  ZERO-WRITE");
  }
  (void)Pos;
}

/* Strictly read-only, zero-heap 36-line (3 pages x 12 lines) diagnostic window
 * extractor over a linearized RAMOOPS tail. When a panic/error anchor exists,
 * captures up to 27 lines before + anchor + up to 8 lines after so DefaultPage
 * opens directly on the crash while Vol+/Vol- browse up to 24 earlier lines.
 * Never mutates LogBuf and excludes self-echo [DualBoot-Diag] lines. */
static inline void
DualBootExtractLogViewRo (
  const DB_U8                  *LogBuf,
  DB_U32                       LogLen,
  const DUALBOOT_DIAG_SUMMARY  *Diag,
  DUALBOOT_LOG_VIEW            *ViewOut
  )
{
  if (ViewOut == NULL) return;
  DB_U8  *Z = (DB_U8 *)ViewOut;
  for (DB_U32 i = 0U; i < (DB_U32)sizeof (*ViewOut); i++) Z[i] = 0U;
  ViewOut->PageCount    = 1U;
  ViewOut->DefaultPage  = 0U;
  ViewOut->HighlightIdx = -1;
  DualBootFormatLogViewHeader (Diag, ViewOut);
  if (LogBuf == NULL || LogLen == 0U) return;

  /* Locate previous boot segment [ScopeStart .. ScopeEnd), falling back to full tail on cold boot */
  DB_BOOL  HaveCur = DB_FALSE, CurDb = DB_FALSE, HavePrev = DB_FALSE;
  DB_U32   CurPos  = 0U, PrevPos = 0U;
  DB_U32   Off = 0U;
  while (Off < LogLen) {
    DB_U32  End = Off;
    while (End < LogLen && LogBuf[End] != '\n' && LogBuf[End] != '\0') End++;
    DB_U32  Len = End - Off;
    while (Len > 0U && LogBuf[Off + Len - 1U] == '\r') Len--;
    const DB_U8  *Line = LogBuf + Off;
    if (Len > 0U && !DualBootBytesFindSubstr (Line, Len, "[DualBoot-Diag]", NULL)) {
      if (DualBootBytesFindSubstr (Line, Len, "[DB_SHIM]", NULL)) {
        if (HaveCur) { PrevPos = CurPos; HavePrev = DB_TRUE; }
        CurPos = Off; HaveCur = DB_TRUE; CurDb = DB_TRUE;
      } else if (DualBootBytesFindSubstr (Line, Len, "[BootShim]", NULL)) {
        if (HaveCur) { PrevPos = CurPos; HavePrev = DB_TRUE; }
        CurPos = Off; HaveCur = DB_TRUE; CurDb = DB_FALSE;
      }
    }
    Off = (End < LogLen) ? (End + 1U) : LogLen;
  }

  DB_U32  ScopeStart = 0U, ScopeEnd = LogLen;
  if (HaveCur && CurDb) {
    ScopeStart = HavePrev ? PrevPos : 0U;
    ScopeEnd   = CurPos;
  } else if (HaveCur) {
    ScopeStart = CurPos;
    ScopeEnd   = LogLen;
  }

  /* Pass A: count sanitized non-empty non-echo lines & locate root-cause anchor ordinal.
   * Anchor on the FIRST panic line (not the last) so recursive panic storms open directly
   * on the pre-crash context + root-cause panic instead of repeated tail recursion. */
  DB_U32  TotalLines    = 0U;
  DB_I32  FirstPanicOrd = -1;
  DB_I32  LastWarnOrd   = -1;
  char    TmpLine[DUALBOOT_LOG_VIEW_LINE_CAP];

  for (DB_U32 TryFallback = 0U; TryFallback < 2U; TryFallback++) {
    TotalLines    = 0U;
    FirstPanicOrd = -1;
    LastWarnOrd   = -1;
    Off = ScopeStart;
    while (Off < ScopeEnd) {
      DB_U32  End = Off;
      while (End < ScopeEnd && LogBuf[End] != '\n' && LogBuf[End] != '\0') End++;
      DB_U32  Len = End - Off;
      while (Len > 0U && LogBuf[Off + Len - 1U] == '\r') Len--;
      const DB_U8  *Line = LogBuf + Off;
      if (Len > 0U &&
          !DualBootBytesFindSubstr (Line, Len, "[DualBoot-Diag]", NULL) &&
          !DualBootBytesFindSubstr (Line, Len, "[DualBoot-Preflight]", NULL) &&
          !DualBootBytesFindSubstr (Line, Len, "[DualBoot-WDT]", NULL) &&
          !DualBootBytesFindSubstr (Line, Len, "Pre-boot RO diag:", NULL)) {
        DualBootCopySanitizedExcerpt (Line, Len, TmpLine, (DB_U32)sizeof (TmpLine));
        if (TmpLine[0] != '\0') {
          DB_U8  Sev = DualBootClassifyLogLineSev (Line, Len);
          if (Sev == DB_DIAG_SEV_PANIC) {
            if (FirstPanicOrd < 0) FirstPanicOrd = (DB_I32)TotalLines;
          } else if (Sev == DB_DIAG_SEV_WARN) {
            LastWarnOrd = (DB_I32)TotalLines;
          }
          TotalLines++;
        }
      }
      Off = (End < ScopeEnd) ? (End + 1U) : ScopeEnd;
    }
    if (TotalLines > 0U || (ScopeStart == 0U && ScopeEnd == LogLen)) break;
    /* Previous boot segment empty (cold boot): fall back to showing current boot tail */
    ScopeStart = 0U;
    ScopeEnd   = LogLen;
  }

  ViewOut->TotalSourceLines = TotalLines;
  if (TotalLines == 0U) return;

  DB_I32  AnchorOrd = (FirstPanicOrd >= 0) ? FirstPanicOrd : LastWarnOrd;
  DB_U32  WinStart  = 0U;
  DB_U32  WinEnd    = TotalLines;
  if (AnchorOrd >= 0) {
    /* Capture up to 27 lines before anchor + anchor + up to 8 lines after (<= 36 lines total) */
    const DB_U32  PreCtx = DUALBOOT_LOG_VIEW_MAX_LINES - 9U; /* 27 */
    WinStart = ((DB_U32)AnchorOrd > PreCtx) ? ((DB_U32)AnchorOrd - PreCtx) : 0U;
    WinEnd   = WinStart + DUALBOOT_LOG_VIEW_MAX_LINES;
    if (WinEnd > TotalLines) {
      WinEnd   = TotalLines;
      WinStart = (WinEnd > DUALBOOT_LOG_VIEW_MAX_LINES) ? (WinEnd - DUALBOOT_LOG_VIEW_MAX_LINES) : 0U;
    }
  } else if (TotalLines > DUALBOOT_LOG_VIEW_MAX_LINES) {
    WinStart = TotalLines - DUALBOOT_LOG_VIEW_MAX_LINES;
    WinEnd   = TotalLines;
  }

  /* Pass B: materialize [WinStart .. WinEnd) into ViewOut->Lines */
  DB_U32  Ord = 0U;
  DB_U32  OutIdx = 0U;
  Off = ScopeStart;
  while (Off < ScopeEnd && OutIdx < DUALBOOT_LOG_VIEW_MAX_LINES) {
    DB_U32  End = Off;
    while (End < ScopeEnd && LogBuf[End] != '\n' && LogBuf[End] != '\0') End++;
    DB_U32  Len = End - Off;
    while (Len > 0U && LogBuf[Off + Len - 1U] == '\r') Len--;
    const DB_U8  *Line = LogBuf + Off;
    if (Len > 0U &&
        !DualBootBytesFindSubstr (Line, Len, "[DualBoot-Diag]", NULL) &&
        !DualBootBytesFindSubstr (Line, Len, "[DualBoot-Preflight]", NULL) &&
        !DualBootBytesFindSubstr (Line, Len, "[DualBoot-WDT]", NULL) &&
        !DualBootBytesFindSubstr (Line, Len, "Pre-boot RO diag:", NULL)) {
      DualBootCopySanitizedExcerpt (Line, Len, TmpLine, (DB_U32)sizeof (TmpLine));
      if (TmpLine[0] != '\0') {
        if (Ord >= WinStart && Ord < WinEnd) {
          DualBootBufAppendStr (ViewOut->Lines[OutIdx], DUALBOOT_LOG_VIEW_LINE_CAP, 0U, TmpLine);
          ViewOut->LineSev[OutIdx] = DualBootClassifyLogLineSev (Line, Len);
          if ((DB_I32)Ord == AnchorOrd) ViewOut->HighlightIdx = (DB_I32)OutIdx;
          OutIdx++;
        }
        Ord++;
      }
    }
    Off = (End < ScopeEnd) ? (End + 1U) : ScopeEnd;
  }
  ViewOut->LineCount = OutIdx;
  ViewOut->Valid     = (OutIdx > 0U) ? DB_TRUE : DB_FALSE;
  ViewOut->PageCount = (OutIdx > 0U)
                       ? ((OutIdx + DUALBOOT_LOG_VIEW_PAGE_LINES - 1U) / DUALBOOT_LOG_VIEW_PAGE_LINES)
                       : 1U;
  if (ViewOut->PageCount > DUALBOOT_LOG_VIEW_MAX_PAGES) {
    ViewOut->PageCount = DUALBOOT_LOG_VIEW_MAX_PAGES;
  }
  if (ViewOut->HighlightIdx >= 0) {
    DB_U32  P = (DB_U32)ViewOut->HighlightIdx / DUALBOOT_LOG_VIEW_PAGE_LINES;
    ViewOut->DefaultPage = (P < ViewOut->PageCount) ? P : (ViewOut->PageCount - 1U);
  } else {
    ViewOut->DefaultPage = (ViewOut->PageCount > 0U) ? (ViewOut->PageCount - 1U) : 0U;
  }
}

/* Compute zero-alloc 12-line slice bounds for a given page (0..PageCount-1) */
static inline DB_BOOL
DualBootLogViewGetPage (
  const DUALBOOT_LOG_VIEW  *V,
  DB_U32                   PageIdx,
  DB_U32                   *StartIdxOut,
  DB_U32                   *CountOut,
  DB_I32                   *RelHighlightOut
  )
{
  if (StartIdxOut != NULL)     *StartIdxOut     = 0U;
  if (CountOut != NULL)        *CountOut        = 0U;
  if (RelHighlightOut != NULL) *RelHighlightOut = -1;
  if (V == NULL || !V->Valid || V->LineCount == 0U) return DB_FALSE;

  DB_U32  Pages = (V->PageCount > 0U) ? V->PageCount : 1U;
  if (PageIdx >= Pages) PageIdx = Pages - 1U;
  DB_U32  Start = PageIdx * DUALBOOT_LOG_VIEW_PAGE_LINES;
  if (Start >= V->LineCount) return DB_FALSE;
  DB_U32  Rem = V->LineCount - Start;
  DB_U32  Cnt = (Rem > DUALBOOT_LOG_VIEW_PAGE_LINES) ? DUALBOOT_LOG_VIEW_PAGE_LINES : Rem;

  if (StartIdxOut != NULL) *StartIdxOut = Start;
  if (CountOut != NULL)    *CountOut    = Cnt;
  if (RelHighlightOut != NULL && V->HighlightIdx >= (DB_I32)Start &&
      V->HighlightIdx < (DB_I32)(Start + Cnt)) {
    *RelHighlightOut = V->HighlightIdx - (DB_I32)Start;
  }
  return DB_TRUE;
}

/* Bounded non-wrapping Vol+/Vol- page stepper (Delta = -1 older, +1 newer) */
static inline DB_U32
DualBootLogViewStepPage (
  DB_U32  CurPage,
  DB_U32  PageCount,
  DB_I32  Delta
  )
{
  if (PageCount <= 1U) return 0U;
  if (Delta < 0) return (CurPage > 0U) ? (CurPage - 1U) : 0U;
  if (Delta > 0) return (CurPage + 1U < PageCount) ? (CurPage + 1U) : (PageCount - 1U);
  return (CurPage < PageCount) ? CurPage : (PageCount - 1U);
}

/* Convenience read-only entry scanning raw RAMOOPS ring into BOTH summary & 12-line view */
static inline DB_BOOL
DualBootScanRamoopsWithLogViewRo (
  const DB_U8            *Ring,
  DB_U64                 RingTotalBytes,
  DB_U8                  *ScratchBuf,
  DB_U32                 ScratchCap,
  DUALBOOT_DIAG_SUMMARY  *DiagOut,
  DUALBOOT_LOG_VIEW      *ViewOut
  )
{
  DB_BOOL  Ok = DualBootScanRamoopsRingRo (Ring, RingTotalBytes, ScratchBuf, ScratchCap, DiagOut);
  if (ViewOut != NULL) {
    if (Ok && DiagOut != NULL) {
      DualBootExtractLogViewRo (ScratchBuf, DiagOut->ScannedBytes, DiagOut, ViewOut);
    } else {
      DualBootExtractLogViewRo (NULL, 0U, DiagOut, ViewOut);
    }
  }
  return Ok;
}

/* Zero-write, zero-heap live Direct-Android Handoff & Slot-A Preflight evaluator.
 * Verifies 0xA75FF800 handoff checksum/bounds, live FDT blob, live 64B ARM64 Linux kernel
 * header, and optional read-only LUN 4 GPT A/B tries to format VisorUi Page 1 status card. */
static inline DB_BOOL
DualBootEvaluatePreflightRo (
  const DUALBOOT_HANDOFF       *H,
  const DB_U8                  *FdtBlob,
  DB_U64                       FdtBytes,
  const DB_U8                  *KernHdr64,
  const DUALBOOT_GPT_SLOT_META *SlotMeta,
  DUALBOOT_PREFLIGHT_STATUS    *Out
  )
{
  if (Out == NULL) return DB_FALSE;
  DB_U8  *ZeroP = (DB_U8 *)Out;
  for (DB_U32 i = 0U; i < (DB_U32)sizeof (*Out); i++) {
    ZeroP[i] = 0U;
  }

  const char  *FailStage = "NO HANDOFF";
  const char  *FailWhy   = "0xA75FF800 unmapped";

  if (H != NULL) {
    Out->HandoffMapped = DB_TRUE;
    const char  *HdrErr = NULL;
    if (DualBootValidateHandoffHeader (H, NULL, NULL, &HdrErr)) {
      Out->HeaderValid  = DB_TRUE;
      Out->FdtPa        = H->FdtPa;
      Out->FdtTotalSize = (DB_U32)H->FdtTotalSize;
      Out->AndroidMib   = (DB_U32)((H->AndroidBytes + 524288ULL) >> 20);

      const char  *FdtErr = NULL;
      if (FdtBlob != NULL && FdtBytes >= H->FdtTotalSize &&
          DualBootValidateFdtBlob (FdtBlob, H->FdtTotalSize, NULL, &FdtErr)) {
        Out->FdtValid = DB_TRUE;
      } else {
        FailStage = "FDT FAIL";
        FailWhy   = (FdtErr != NULL) ? FdtErr : "FDT unmapped";
      }

      const char  *KernErr = NULL;
      if (KernHdr64 != NULL &&
          DualBootValidateArm64KernelHeader (KernHdr64, H, DUALBOOT_ANDROID_TARGET_PA, NULL, NULL, &KernErr)) {
        Out->KernelValid = DB_TRUE;
      } else if (Out->FdtValid) {
        FailStage = "ARM64 FAIL";
        FailWhy   = (KernErr != NULL) ? KernErr : "kernel unmapped";
      }
    } else {
      FailStage = "CRC FAIL";
      if (HdrErr != NULL) {
        DB_U32  ELen = DualBootCStrLen (HdrErr);
        if (DualBootBytesFindSubstr ((const DB_U8 *)HdrErr, ELen, "magic", NULL)) {
          FailStage = "MAGIC FAIL";
        } else if (DualBootBytesFindSubstr ((const DB_U8 *)HdrErr, ELen, "checksum", NULL)) {
          FailStage = "CRC FAIL";
        } else if (DualBootBytesFindSubstr ((const DB_U8 *)HdrErr, ELen, "overlap", NULL) ||
                   DualBootBytesFindSubstr ((const DB_U8 *)HdrErr, ELen, "conflict", NULL)) {
          FailStage = "OVERLAP FAIL";
        } else {
          FailStage = "BOUNDS FAIL";
        }
      }
      FailWhy = (HdrErr != NULL) ? HdrErr : "invalid handoff";
    }
  }

  Out->DirectReady = (Out->HeaderValid && Out->FdtValid && Out->KernelValid) ? DB_TRUE : DB_FALSE;
  if (!Out->DirectReady) {
    DualBootBufAppendStr (Out->FailReason, (DB_U32)sizeof (Out->FailReason), 0U, FailWhy);
  }

  /* Format Line 1: Direct-Android READY vs Fallback-WDT */
  DB_U32  P1 = 0U;
  if (Out->DirectReady) {
    P1 = DualBootBufAppendStr (Out->Line1, (DB_U32)sizeof (Out->Line1), P1, "Direct-Android READY  \xB7  CRC OK  \xB7  FDT ");
    P1 = DualBootBufAppendHex64 (Out->Line1, (DB_U32)sizeof (Out->Line1), P1, Out->FdtPa, 8U);
    P1 = DualBootBufAppendStr (Out->Line1, (DB_U32)sizeof (Out->Line1), P1, "  \xB7  ARM64 ");
    P1 = DualBootBufAppendU32 (Out->Line1, (DB_U32)sizeof (Out->Line1), P1, Out->AndroidMib);
    P1 = DualBootBufAppendStr (Out->Line1, (DB_U32)sizeof (Out->Line1), P1, "M");
  } else {
    P1 = DualBootBufAppendStr (Out->Line1, (DB_U32)sizeof (Out->Line1), P1, "Fallback-WDT  \xB7  ");
    P1 = DualBootBufAppendStr (Out->Line1, (DB_U32)sizeof (Out->Line1), P1, FailStage);
    P1 = DualBootBufAppendStr (Out->Line1, (DB_U32)sizeof (Out->Line1), P1, " (");
    P1 = DualBootBufAppendStr (Out->Line1, (DB_U32)sizeof (Out->Line1), P1, Out->FailReason);
    P1 = DualBootBufAppendStr (Out->Line1, (DB_U32)sizeof (Out->Line1), P1, ")");
  }
  (void)P1;

  /* Format Line 2: Read-only LUN 4 GPT Slot-A / Slot-B / vendor_boot_a status */
  DB_U32  P2 = 0U;
  if (SlotMeta != NULL && SlotMeta->Valid) {
    Out->SlotMetaValid      = DB_TRUE;
    Out->SlotAPresent       = SlotMeta->SlotA.Present;
    Out->SlotAActive        = SlotMeta->SlotA.Active;
    Out->SlotASuccessful    = SlotMeta->SlotA.Successful;
    Out->SlotAUnbootable    = SlotMeta->SlotA.Unbootable;
    Out->SlotATries         = SlotMeta->SlotA.TriesRemaining;
    Out->SlotBSafe          = (SlotMeta->SlotB.Present && SlotMeta->SlotB.Successful && !SlotMeta->SlotB.Unbootable)
                              ? DB_TRUE : DB_FALSE;
    Out->SlotBTries         = SlotMeta->SlotB.TriesRemaining;
    Out->VendorBootAPresent = SlotMeta->VendorBootAPresent;

    P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, "Slot A: ");
    if (!Out->SlotAPresent) {
      P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, "MISS");
    } else {
      P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, Out->SlotAActive ? "ACT " : "idle ");
      P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, "try=");
      P2 = DualBootBufAppendU32 (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, (DB_U32)Out->SlotATries);
      if (Out->SlotAUnbootable) {
        P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, " UNBOOT");
      } else if (Out->SlotASuccessful) {
        P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, " OK");
      } else {
        P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, " TRIAL");
      }
    }
    P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, "  \xB7  Slot B: ");
    if (Out->SlotBSafe) {
      P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, "SAFE (try=");
      P2 = DualBootBufAppendU32 (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, (DB_U32)Out->SlotBTries);
      P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, ")");
    } else if (!SlotMeta->SlotB.Present) {
      P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, "MISS");
    } else if (SlotMeta->SlotB.Unbootable) {
      P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, "UNBOOT");
    } else {
      P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2, "UNSAFE(!OK)");
    }
    P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2,
                               Out->VendorBootAPresent ? "  \xB7  VB_A: OK" : "  \xB7  VB_A: MISS");
  } else {
    P2 = DualBootBufAppendStr (Out->Line2, (DB_U32)sizeof (Out->Line2), P2,
                               "LUN4 GPT: pending/unavailable  \xB7  0xA75FF800 RO");
  }
  (void)P2;

  return Out->DirectReady;
}

/* Format 10 zero-write, zero-heap read-only detail rows for VisorUi Page 1 Preflight & GPT modal */
static inline void
DualBootFormatPreflightDetailRo (
  const DUALBOOT_HANDOFF         *H,
  const DUALBOOT_PREFLIGHT_STATUS *Pf,
  const DUALBOOT_GPT_SLOT_META   *SlotMeta,
  DUALBOOT_PREFLIGHT_DETAIL      *Out
  )
{
  if (Out == NULL) return;
  DB_U8  *ZeroP = (DB_U8 *)Out;
  for (DB_U32 i = 0U; i < (DB_U32)sizeof (*Out); i++) {
    ZeroP[i] = 0U;
  }

  DB_BOOL  Ready   = (Pf != NULL && Pf->DirectReady) ? DB_TRUE : DB_FALSE;
  DB_BOOL  HdrOk   = (Pf != NULL && Pf->HeaderValid) ? DB_TRUE : DB_FALSE;
  DB_BOOL  FdtOk   = (Pf != NULL && Pf->FdtValid) ? DB_TRUE : DB_FALSE;
  DB_BOOL  KernOk  = (Pf != NULL && Pf->KernelValid) ? DB_TRUE : DB_FALSE;
  DB_BOOL  Mapped  = (H != NULL && Pf != NULL && Pf->HandoffMapped) ? DB_TRUE : DB_FALSE;
  Out->DirectReady = Ready;

  /* HeaderMeta pill */
  DB_U32  Hm = 0U;
  if (Ready) {
    Hm = DualBootBufAppendStr (Out->HeaderMeta, (DB_U32)sizeof (Out->HeaderMeta), Hm,
                               "Direct-Android READY  \xB7  CRC+FDT+ARM64 OK");
  } else {
    Hm = DualBootBufAppendStr (Out->HeaderMeta, (DB_U32)sizeof (Out->HeaderMeta), Hm, "Fallback-WDT  \xB7  ");
    Hm = DualBootBufAppendStr (Out->HeaderMeta, (DB_U32)sizeof (Out->HeaderMeta), Hm,
                               (Pf != NULL && Pf->FailReason[0] != '\0') ? Pf->FailReason : "preflight unavailable");
  }
  (void)Hm;

  const DB_U32  Cap = DUALBOOT_PREFLIGHT_DETAIL_LINE_CAP;
  DB_U32  Row = 0U;
  DB_U32  Pos = 0U;

  /* Row 0: Overall direct boot verdict */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "STATUS : ");
  if (Ready) {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "Direct-Android READY (<1s in-place EL1 handoff)");
    Out->LineTone[Row] = DB_PF_TONE_OK;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "Fallback-WDT (");
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos,
                                (Pf != NULL && Pf->FailReason[0] != '\0') ? Pf->FailReason : "unverified");
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, ")");
    Out->LineTone[Row] = DB_PF_TONE_WARN;
  }
  Row++;

  /* Row 1: 0xA75FF800 handoff magic & checksum */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "HANDOFF: PA=");
  Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, DUALBOOT_HANDOFF_PA, 8U);
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  magic=");
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos,
                              (Mapped && H->Magic == DUALBOOT_HANDOFF_MAGIC) ? "NXDBHFV9" : (Mapped ? "BAD" : "UNMAPPED"));
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  crc=");
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, HdrOk ? "OK" : "FAIL");
  Out->LineTone[Row] = HdrOk ? DB_PF_TONE_OK : DB_PF_TONE_FAIL;
  Row++;

  /* Row 2: BootShim head + Android offset -> SrcPa */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "SHIM   : head=");
  if (Mapped) {
    DB_U64  SrcPa = (H->ShimHeadPa <= (~0ULL - H->AndroidOffset)) ? (H->ShimHeadPa + H->AndroidOffset) : 0ULL;
    Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, H->ShimHeadPa, 8U);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  off=");
    Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, H->AndroidOffset, 6U);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  src=");
    Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, SrcPa, 8U);
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "N/A (0xA75FF800 unmapped)");
  }
  Out->LineTone[Row] = HdrOk ? DB_PF_TONE_NEUTRAL : DB_PF_TONE_WARN;
  Row++;

  /* Row 3: Relocated kernel target & ARM64 header status */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "KERNEL : dst=");
  Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, DUALBOOT_ANDROID_TARGET_PA, 8U);
  if (Mapped) {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  sz=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, (DB_U32)((H->AndroidBytes + 524288ULL) >> 20));
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "M  span=");
    Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, H->AndroidImageSize, 6U);
  }
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, KernOk ? "  ARM64=OK" : "  ARM64=FAIL");
  Out->LineTone[Row] = KernOk ? DB_PF_TONE_OK : DB_PF_TONE_FAIL;
  Row++;

  /* Row 4: FDT address & totalsize */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "FDT    : pa=");
  if (Mapped) {
    Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, H->FdtPa, 8U);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  size=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, (DB_U32)H->FdtTotalSize);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "B  valid=");
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, FdtOk ? "OK" : "FAIL");
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "N/A");
  }
  Out->LineTone[Row] = FdtOk ? DB_PF_TONE_OK : DB_PF_TONE_FAIL;
  Row++;

  /* Row 5: Independent 4 KiB Trampoline & Stack disjoint window */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "TRAMP  : pa=");
  Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, DUALBOOT_DIRECT_TRAMP_PA, 8U);
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, " (4K)  stack=");
  Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, DUALBOOT_UEFI_STACK_BASE, 8U);
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, HdrOk ? "  ovlp=0" : "  ovlp=?");
  Out->LineTone[Row] = HdrOk ? DB_PF_TONE_OK : DB_PF_TONE_NEUTRAL;
  Row++;

  /* Row 6: LUN 4 GPT boot_a raw attributes */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "SLOT A : ");
  if (SlotMeta != NULL && SlotMeta->Valid && SlotMeta->SlotA.Present) {
    const DUALBOOT_SLOT_INFO  *A = &SlotMeta->SlotA;
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "attr=");
    Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, A->RawAttributes, 16U);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, A->Active ? " act=1" : " act=0");
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, A->Successful ? " ok=1" : " ok=0");
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, " try=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, (DB_U32)A->TriesRemaining);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, " p=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, (DB_U32)A->Priority);
    Out->LineTone[Row] = A->Unbootable ? DB_PF_TONE_FAIL
                                       : (A->Successful ? DB_PF_TONE_OK : DB_PF_TONE_WARN);
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "LUN4 GPT unavailable / boot_a missing");
    Out->LineTone[Row] = DB_PF_TONE_WARN;
  }
  Row++;

  /* Row 7: LUN 4 GPT boot_b raw attributes & safety invariant */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "SLOT B : ");
  if (SlotMeta != NULL && SlotMeta->Valid && SlotMeta->SlotB.Present) {
    const DUALBOOT_SLOT_INFO  *B = &SlotMeta->SlotB;
    DB_BOOL  BSafe = (B->Successful && !B->Unbootable) ? DB_TRUE : DB_FALSE;
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "attr=");
    Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, B->RawAttributes, 16U);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, " try=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, (DB_U32)B->TriesRemaining);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos,
                                BSafe ? " SAFE" : (B->Unbootable ? " UNBOOT" : " UNSAFE(!OK)"));
    Out->LineTone[Row] = BSafe ? DB_PF_TONE_OK : DB_PF_TONE_FAIL;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "LUN4 GPT unavailable / boot_b missing");
    Out->LineTone[Row] = DB_PF_TONE_WARN;
  }
  Row++;

  /* Row 8: LUN 4 GPT vendor_boot_a LBA span */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "VBA_A  : ");
  if (SlotMeta != NULL && SlotMeta->Valid && SlotMeta->VendorBootAPresent &&
      SlotMeta->VendorBootAEndLba >= SlotMeta->VendorBootAStartLba) {
    DB_U64  LbaCnt = (SlotMeta->VendorBootAEndLba - SlotMeta->VendorBootAStartLba) + 1ULL;
    DB_U32  Mib    = (DB_U32)((LbaCnt * 4096ULL) >> 20);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "lba=");
    Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, SlotMeta->VendorBootAStartLba, 4U);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "..");
    Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, SlotMeta->VendorBootAEndLba, 4U);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, " (");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, Mib);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, " MiB, XNUP)");
    Out->LineTone[Row] = DB_PF_TONE_OK;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "vendor_boot_a LBA unavailable");
    Out->LineTone[Row] = DB_PF_TONE_WARN;
  }
  Row++;

  /* Row 9: Static hardware redline guard summary */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U,
                              "GUARD  : RAMOOPS=0xE4A00000(RO)  LUN5=OFF  UFS_WR=0  1EE=0");
  Out->LineTone[Row] = DB_PF_TONE_NEUTRAL;
  Row++;

  (void)Pos;
  Out->LineCount = Row;
}

static inline DB_U64
DualBootSatAddU64 (
  DB_U64  A,
  DB_U64  B
  )
{
  return (A > (~0ULL - B)) ? (~0ULL) : (A + B);
}

/* Strictly read-only, alignment-safe, zero-heap live UEFI MemoryMap & <4 GiB LowDMA analyzer.
 * Summarizes conventional RAM headroom (<4G vs >=4G), merges adjacent/overlapping <4G conventional
 * spans to check HakiOS loader.efi's 128 MiB lowdma requirement, counts Reserv/Runtime/MMIO entries,
 * and checks Kernel/Trampoline/FDT/SP cleanliness without mutating MapBytes. */
static inline DB_BOOL
DualBootSummarizeMemoryMapRo (
  const DB_U8               *MapBytes,
  DB_U64                    MapSize,
  DB_U64                    DescSize,
  const DUALBOOT_HANDOFF    *H,
  DB_U64                    LiveSp,
  DUALBOOT_MEMMAP_SUMMARY   *Out
  )
{
  if (Out == NULL) return DB_FALSE;
  DB_U8  *ZeroP = (DB_U8 *)Out;
  for (DB_U32 i = 0U; i < (DB_U32)sizeof (*Out); i++) {
    ZeroP[i] = 0U;
  }
  Out->LiveSp = LiveSp;

  if (MapBytes == NULL || DescSize < sizeof (DUALBOOT_MEM_DESC) || (DescSize & 7ULL) != 0ULL ||
      MapSize < DescSize || (MapSize % DescSize) != 0ULL) {
    return DB_FALSE;
  }
  DB_U64  RawCount = MapSize / DescSize;
  if (RawCount == 0ULL || RawCount > (DB_U64)DUALBOOT_MEMMAP_MAX_DESCS) {
    return DB_FALSE;
  }

  Out->Valid     = DB_TRUE;
  Out->DescCount = (DB_U32)RawCount;
  Out->DescSize  = (DB_U32)((DescSize > 0xFFFFFFFFULL) ? 0xFFFFFFFFULL : DescSize);

  /* Track up to 64 <4 GiB conventional spans on stack for O(N) adjacent-span coalescing */
  DB_U64  LoS[64];
  DB_U64  LoE[64];
  DB_U32  LoCnt = 0U;

  DB_U64  TotalConvBytes = 0ULL;
  DB_U64  LowConvBytes   = 0ULL;
  DB_U64  HighConvBytes  = 0ULL;

  for (DB_U64 Off = 0ULL; Off + DescSize <= MapSize; Off += DescSize) {
    const DB_U8  *P        = MapBytes + Off;
    DB_U32        DType    = DualBootReadLe32 (P + 0);
    DB_U64        DStart   = DualBootReadLe64 (P + 8);
    DB_U64        NumPages = DualBootReadLe64 (P + 24);

    if (DType == DB_MEM_RESERVED) {
      Out->ReservDescCount++;
    } else if (DType == DB_MEM_RT_CODE || DType == DB_MEM_RT_DATA) {
      Out->RtDescCount++;
    } else if (DType == DB_MEM_MMIO || DType == DB_MEM_MMIO_PORT) {
      Out->MmioDescCount++;
    }

    if (NumPages == 0ULL || NumPages > (0x000FFFFFFFFFFFFFULL >> 12)) {
      continue;
    }
    DB_U64  DLen = NumPages << 12;
    if (DStart > (~0ULL - DLen)) {
      continue;
    }
    DB_U64  DEnd = DStart + DLen;

    if (DType != DB_MEM_CONVENTIONAL) {
      continue;
    }

    TotalConvBytes = DualBootSatAddU64 (TotalConvBytes, DLen);

    if (DStart < DUALBOOT_LOW4G_LIMIT) {
      DB_U64  SegS = DStart;
      DB_U64  SegE = (DEnd < DUALBOOT_LOW4G_LIMIT) ? DEnd : DUALBOOT_LOW4G_LIMIT;
      DB_U64  SegL = SegE - SegS;
      LowConvBytes = DualBootSatAddU64 (LowConvBytes, SegL);

      DB_BOOL  Merged = DB_FALSE;
      for (DB_U32 k = 0U; k < LoCnt; k++) {
        if (SegS <= LoE[k] && SegE >= LoS[k]) {
          if (SegS < LoS[k]) LoS[k] = SegS;
          if (SegE > LoE[k]) LoE[k] = SegE;
          Merged = DB_TRUE;
          break;
        }
      }
      if (!Merged) {
        if (LoCnt < 64U) {
          LoS[LoCnt] = SegS;
          LoE[LoCnt] = SegE;
          LoCnt++;
        } else {
          DB_U32  MinIdx = 0U;
          DB_U64  MinLen = LoE[0] - LoS[0];
          for (DB_U32 k = 1U; k < 64U; k++) {
            DB_U64  KL = LoE[k] - LoS[k];
            if (KL < MinLen) {
              MinLen = KL;
              MinIdx = k;
            }
          }
          if (SegL > MinLen) {
            LoS[MinIdx] = SegS;
            LoE[MinIdx] = SegE;
          }
        }
      }
    }

    if (DEnd > DUALBOOT_LOW4G_LIMIT) {
      DB_U64  HiS = (DStart > DUALBOOT_LOW4G_LIMIT) ? DStart : DUALBOOT_LOW4G_LIMIT;
      HighConvBytes = DualBootSatAddU64 (HighConvBytes, DEnd - HiS);
    }
  }

  /* Sort collected <4 GiB conventional spans by base PA and coalesce any chained neighbors */
  for (DB_U32 i = 1U; i < LoCnt; i++) {
    DB_U64  Ks = LoS[i];
    DB_U64  Ke = LoE[i];
    DB_U32  j  = i;
    while (j > 0U && LoS[j - 1U] > Ks) {
      LoS[j] = LoS[j - 1U];
      LoE[j] = LoE[j - 1U];
      j--;
    }
    LoS[j] = Ks;
    LoE[j] = Ke;
  }

  DB_U64  BestBase = 0ULL;
  DB_U64  BestLen  = 0ULL;
  if (LoCnt > 0U) {
    DB_U64  CurS = LoS[0];
    DB_U64  CurE = LoE[0];
    for (DB_U32 i = 1U; i < LoCnt; i++) {
      if (LoS[i] <= CurE) {
        if (LoE[i] > CurE) CurE = LoE[i];
      } else {
        if ((CurE - CurS) > BestLen) {
          BestLen  = CurE - CurS;
          BestBase = CurS;
        }
        CurS = LoS[i];
        CurE = LoE[i];
      }
    }
    if ((CurE - CurS) > BestLen) {
      BestLen  = CurE - CurS;
      BestBase = CurS;
    }
  }

  DB_U64  TotMib = TotalConvBytes >> 20;
  DB_U64  LowMib = LowConvBytes >> 20;
  DB_U64  HiMib  = HighConvBytes >> 20;
  DB_U64  MaxMib = BestLen >> 20;

  Out->TotalConvMib     = (TotMib > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (DB_U32)TotMib;
  Out->LowConvMib       = (LowMib > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (DB_U32)LowMib;
  Out->HighConvMib      = (HiMib  > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (DB_U32)HiMib;
  Out->LowMaxContigBase = BestBase;
  Out->LowMaxContigMib  = (MaxMib > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (DB_U32)MaxMib;
  Out->LowDmaOk         = (Out->LowMaxContigMib >= DUALBOOT_LOWDMA_REQ_MIB) ? DB_TRUE : DB_FALSE;

  DB_U64  KernSpan = 0x04000000ULL; /* Default 64 MiB probe inside Kernel Reserv [0xA8000000..0xB8000000) */
  if (H != NULL && DualBootValidateHandoffHeader (H, NULL, NULL, NULL)) {
    KernSpan           = H->AndroidImageSize;
    Out->FdtWinChecked = DB_TRUE;
    Out->FdtPa         = H->FdtPa;
    Out->FdtWinClean   = DualBootMemRangeCoveredClean (
                           MapBytes, MapSize, DescSize,
                           H->FdtPa, H->FdtTotalSize, DB_TRUE
                           );
  }
  Out->KernelWinSpan  = KernSpan;
  Out->KernelWinClean = DualBootMemRangeCoveredClean (
                          MapBytes, MapSize, DescSize,
                          DUALBOOT_ANDROID_TARGET_PA, KernSpan, DB_TRUE
                          );
  Out->TrampWinClean   = DualBootMemRangeCoveredClean (
                           MapBytes, MapSize, DescSize,
                           DUALBOOT_DIRECT_TRAMP_PA, DUALBOOT_DIRECT_TRAMP_SIZE, DB_TRUE
                           );
  Out->HandoffWinClean = DualBootMemRangeCoveredClean (
                           MapBytes, MapSize, DescSize,
                           DUALBOOT_HANDOFF_PA, sizeof (DUALBOOT_HANDOFF), DB_TRUE
                           );

  /* Align strictly with DualBootValidateMemoryMap(): check BOTH descending call frame
   * [SpPage-8K..SpPage) and current frame [SpPage..SpPage+16K) against Trampoline,
   * Handoff, Kernel target, and FDT (when validated). */
  if (LiveSp != 0ULL) {
    DB_U64  SpPage = LiveSp & ~0xFFFULL;
    DB_U64  SpLow  = (SpPage >= 0x2000ULL) ? (SpPage - 0x2000ULL) : 0ULL;
    DB_U64  SpSpan = (SpPage - SpLow) + 0x4000ULL;
    DB_BOOL OvTr   = DualBootRangesOverlap (SpLow, SpSpan, DUALBOOT_DIRECT_TRAMP_PA, DUALBOOT_DIRECT_TRAMP_SIZE);
    DB_BOOL OvHf   = DualBootRangesOverlap (SpLow, SpSpan, DUALBOOT_HANDOFF_PA, sizeof (DUALBOOT_HANDOFF));
    DB_BOOL OvKn   = DualBootRangesOverlap (SpLow, SpSpan, DUALBOOT_ANDROID_TARGET_PA, KernSpan);
    DB_BOOL OvFdt  = (Out->FdtWinChecked && H != NULL)
                     ? DualBootRangesOverlap (SpLow, SpSpan, H->FdtPa, H->FdtTotalSize)
                     : DB_FALSE;
    Out->SpSafe    = (!OvTr && !OvHf && !OvKn && !OvFdt) ? DB_TRUE : DB_FALSE;
  } else {
    Out->SpSafe    = DB_FALSE;
  }

  Out->AllClean = (Out->Valid &&
                   Out->LowDmaOk &&
                   Out->KernelWinClean &&
                   Out->TrampWinClean &&
                   Out->HandoffWinClean &&
                   (!Out->FdtWinChecked || Out->FdtWinClean) &&
                   Out->SpSafe) ? DB_TRUE : DB_FALSE;
  return DB_TRUE;
}

/* Format 10 zero-write, zero-heap detail rows for VisorUi Modal Page 2: Memory Map & LowDMA (RO) */
static inline void
DualBootFormatMemMapDetailRo (
  const DUALBOOT_MEMMAP_SUMMARY  *M,
  DUALBOOT_PREFLIGHT_DETAIL      *Out
  )
{
  if (Out == NULL) return;
  DB_U8  *ZeroP = (DB_U8 *)Out;
  for (DB_U32 i = 0U; i < (DB_U32)sizeof (*Out); i++) {
    ZeroP[i] = 0U;
  }

  DB_BOOL  Ok = (M != NULL && M->Valid) ? DB_TRUE : DB_FALSE;
  Out->DirectReady = (Ok && M->AllClean) ? DB_TRUE : DB_FALSE;

  DB_U32  Hm = 0U;
  if (!Ok) {
    Hm = DualBootBufAppendStr (Out->HeaderMeta, (DB_U32)sizeof (Out->HeaderMeta), Hm,
                               "UEFI MemoryMap (RO)  \xB7  UNAVAILABLE");
  } else if (M->AllClean) {
    Hm = DualBootBufAppendStr (Out->HeaderMeta, (DB_U32)sizeof (Out->HeaderMeta), Hm,
                               "UEFI MMAP OK  \xB7  LOWDMA <4G >=128M  \xB7  ZERO RT/MMIO");
  } else if (!M->LowDmaOk) {
    Hm = DualBootBufAppendStr (Out->HeaderMeta, (DB_U32)sizeof (Out->HeaderMeta), Hm,
                               "UEFI MMAP WARN  \xB7  LOWDMA <4G TIGHT (<128M)");
  } else {
    Hm = DualBootBufAppendStr (Out->HeaderMeta, (DB_U32)sizeof (Out->HeaderMeta), Hm,
                               "UEFI MMAP WARN  \xB7  TARGET WINDOW / SP CONFLICT");
  }
  (void)Hm;

  const DB_U32  Cap = DUALBOOT_PREFLIGHT_DETAIL_LINE_CAP;
  DB_U32  Row = 0U;
  DB_U32  Pos = 0U;

  /* Row 0: Descriptor count, size, total conventional MiB */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "MAP    : ");
  if (Ok) {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "descs=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, M->DescCount);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  descSz=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, M->DescSize);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "B  conv=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, M->TotalConvMib);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, " MiB");
    Out->LineTone[Row] = DB_PF_TONE_OK;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "gBS->GetMemoryMap() snapshot unavailable");
    Out->LineTone[Row] = DB_PF_TONE_FAIL;
  }
  Row++;

  /* Row 1: <4 GiB largest contiguous conventional span vs loader.efi 128 MiB lowdma req */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "LOWDMA : ");
  if (Ok) {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "<4G maxContig=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, M->LowMaxContigMib);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, " MiB (req 128M)  -> ");
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, M->LowDmaOk ? "OK" : "TIGHT");
    Out->LineTone[Row] = M->LowDmaOk ? DB_PF_TONE_OK
                                     : ((M->LowMaxContigMib > 0U) ? DB_PF_TONE_WARN : DB_PF_TONE_FAIL);
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "N/A");
    Out->LineTone[Row] = DB_PF_TONE_WARN;
  }
  Row++;

  /* Row 2: <4 GiB total conventional MiB & best contiguous base PA */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "LOW4G  : ");
  if (Ok) {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "conv=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, M->LowConvMib);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, " MiB  bestBase=");
    Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, M->LowMaxContigBase, 8U);
    Out->LineTone[Row] = M->LowDmaOk ? DB_PF_TONE_OK : DB_PF_TONE_WARN;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "N/A");
    Out->LineTone[Row] = DB_PF_TONE_NEUTRAL;
  }
  Row++;

  /* Row 3: >=4 GiB conventional MiB (where VisorUi offscreen pages live) */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "HIGH4G : ");
  if (Ok) {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, ">=4G conv=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, M->HighConvMib);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, " MiB  (VisorUi offscreen pool)");
    Out->LineTone[Row] = (M->HighConvMib >= 64U) ? DB_PF_TONE_OK : DB_PF_TONE_NEUTRAL;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "N/A");
    Out->LineTone[Row] = DB_PF_TONE_NEUTRAL;
  }
  Row++;

  /* Row 4: Reserved / Runtime / MMIO descriptor counts */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "TYPES  : ");
  if (Ok) {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "Reserv=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, M->ReservDescCount);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  Runtime=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, M->RtDescCount);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  MMIO=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, M->MmioDescCount);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  (RO scan)");
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "N/A");
  }
  Out->LineTone[Row] = DB_PF_TONE_NEUTRAL;
  Row++;

  /* Row 5: Kernel Reserv window 0xA8000000..+span clean coverage */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "KERN   : 0xA8000000 +");
  if (Ok) {
    DB_U32  SpanMib = (DB_U32)((M->KernelWinSpan + 524288ULL) >> 20);
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, SpanMib);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "M  clean=");
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, M->KernelWinClean ? "OK  (no RT/MMIO)" : "CONFLICT");
    Out->LineTone[Row] = M->KernelWinClean ? DB_PF_TONE_OK : DB_PF_TONE_FAIL;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "?  clean=N/A");
    Out->LineTone[Row] = DB_PF_TONE_WARN;
  }
  Row++;

  /* Row 6: Independent 4 KiB Trampoline 0xA75FE000 + 64B Handoff 0xA75FF800 clean coverage */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "TRAMP  : 0xA75FE000 (4K) + HF  clean=");
  if (Ok) {
    DB_BOOL  BothOk = (M->TrampWinClean && M->HandoffWinClean) ? DB_TRUE : DB_FALSE;
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, BothOk ? "OK  (no RT/MMIO)" : "CONFLICT");
    Out->LineTone[Row] = BothOk ? DB_PF_TONE_OK : DB_PF_TONE_FAIL;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "N/A");
    Out->LineTone[Row] = DB_PF_TONE_WARN;
  }
  Row++;

  /* Row 7: FDT window clean coverage (when 0xA75FF800 handoff valid) */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "FDT    : ");
  if (Ok && M->FdtWinChecked) {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "pa=");
    Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, M->FdtPa, 8U);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  clean=");
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, M->FdtWinClean ? "OK  (no RT/MMIO)" : "CONFLICT");
    Out->LineTone[Row] = M->FdtWinClean ? DB_PF_TONE_OK : DB_PF_TONE_FAIL;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "handoff N/A (FDT range check skipped)");
    Out->LineTone[Row] = DB_PF_TONE_NEUTRAL;
  }
  Row++;

  /* Row 8: Live SP address & disjointness from Trampoline / Kernel target */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "STACK  : liveSP=");
  if (M != NULL && M->LiveSp != 0ULL) {
    Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, M->LiveSp, 8U);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  disjoint=");
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, M->SpSafe ? "OK" : "CONFLICT");
    Out->LineTone[Row] = M->SpSafe ? DB_PF_TONE_OK : DB_PF_TONE_FAIL;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "0x00000000  disjoint=FAIL");
    Out->LineTone[Row] = DB_PF_TONE_FAIL;
  }
  Row++;

  /* Row 9: Zero-write / zero-leak mode invariant */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U,
                              "MODE   : GetMemoryMap RO snapshot  (0 writes, 0 leak)");
  Out->LineTone[Row] = DB_PF_TONE_NEUTRAL;
  Row++;

  (void)Pos;
  Out->LineCount = Row;
}

/* Format 10 zero-write, zero-heap detail rows for VisorUi Modal Page 3: Hardware & Build Fingerprints (RO) */
static inline void
DualBootFormatHwAuditDetailRo (
  const DUALBOOT_HW_AUDIT    *Hw,
  DUALBOOT_PREFLIGHT_DETAIL  *Out
  )
{
  if (Out == NULL) return;
  DB_U8  *ZeroP = (DB_U8 *)Out;
  for (DB_U32 i = 0U; i < (DB_U32)sizeof (*Out); i++) {
    ZeroP[i] = 0U;
  }

  DB_BOOL  Ok      = (Hw != NULL && Hw->Valid) ? DB_TRUE : DB_FALSE;
  DB_BOOL  CpuOk   = (Ok && Hw->CurrentEl == 1ULL && ((Hw->SctlrEl1 & (1ULL << 25)) == 0ULL)) ? DB_TRUE : DB_FALSE;
  DB_BOOL  GicOk   = (Ok && Hw->GicdOk && Hw->GicrBase != 0ULL) ? DB_TRUE : DB_FALSE;
  DB_BOOL  SmmuOk  = (Ok && Hw->SmmuSid60Restored) ? DB_TRUE : DB_FALSE;
  DB_BOOL  AllGood = (CpuOk && GicOk && SmmuOk) ? DB_TRUE : DB_FALSE;
  Out->DirectReady = AllGood;

  DB_U32  Hm = 0U;
  if (!Ok) {
    Hm = DualBootBufAppendStr (Out->HeaderMeta, (DB_U32)sizeof (Out->HeaderMeta), Hm,
                               "HW & BUILD AUDIT (RO)  \xB7  UNAVAILABLE");
  } else if (AllGood) {
    Hm = DualBootBufAppendStr (Out->HeaderMeta, (DB_U32)sizeof (Out->HeaderMeta), Hm,
                               "HW & BUILD OK  \xB7  EL1 LE  \xB7  GICv3+SMMU CLEAN");
  } else {
    Hm = DualBootBufAppendStr (Out->HeaderMeta, (DB_U32)sizeof (Out->HeaderMeta), Hm,
                               "HW AUDIT WARN  \xB7  CHECK EL/GICv3/SMMU STATE");
  }
  (void)Hm;

  const DB_U32  Cap = DUALBOOT_PREFLIGHT_DETAIL_LINE_CAP;
  DB_U32  Row = 0U;
  DB_U32  Pos = 0U;

  /* Row 0: ARM64 EL1 & SCTLR_EL1 (EE/M/C/I) */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "CPU    : ");
  if (Ok) {
    DB_U32  El = (Hw->CurrentEl > 3ULL) ? 3U : (DB_U32)Hw->CurrentEl;
    DB_U32  Ee = ((Hw->SctlrEl1 & (1ULL << 25)) != 0ULL) ? 1U : 0U;
    DB_U32  Mm = ((Hw->SctlrEl1 & (1ULL << 0))  != 0ULL) ? 1U : 0U;
    DB_U32  Cc = ((Hw->SctlrEl1 & (1ULL << 2))  != 0ULL) ? 1U : 0U;
    DB_U32  Ii = ((Hw->SctlrEl1 & (1ULL << 12)) != 0ULL) ? 1U : 0U;
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "EL=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, El);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  EE=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, Ee);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  MMU=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, Mm);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  C=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, Cc);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  I=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, Ii);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  (ARM64 booting.rst)");
    Out->LineTone[Row] = CpuOk ? DB_PF_TONE_OK : DB_PF_TONE_FAIL;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "N/A");
    Out->LineTone[Row] = DB_PF_TONE_FAIL;
  }
  Row++;

  /* Row 1: DPU 12.0 120Hz double-buffer & WC status */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "DPU    : ");
  if (Ok) {
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, Hw->FbWidth);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "x");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, Hw->FbHeight);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  dpu=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, Hw->DpuReady ? 1U : 0U);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  hz=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, Hw->DpuHz);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  wc=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, Hw->DpuBufWc ? 1U : 0U);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  (revert 60Hz)");
    Out->LineTone[Row] = Hw->DpuReady ? DB_PF_TONE_OK : DB_PF_TONE_WARN;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "N/A");
    Out->LineTone[Row] = DB_PF_TONE_NEUTRAL;
  }
  Row++;

  /* Row 2: Goodix GT9916 bare-metal SPI touch */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "TOUCH  : GT9916 SPI (QUP1 SE4 / GPIO162)  ready=");
  if (Ok) {
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, Hw->TouchReady ? 1U : 0U);
    Out->LineTone[Row] = Hw->TouchReady ? DB_PF_TONE_OK : DB_PF_TONE_WARN;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "?");
    Out->LineTone[Row] = DB_PF_TONE_NEUTRAL;
  }
  Row++;

  /* Row 3: SMEM Item 81 battery SOC & voltage */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "BATT   : SMEM#81  ");
  if (Ok && Hw->BattValid && Hw->BattSocPct >= 0 && Hw->BattSocPct <= 100) {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "soc=");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, (DB_U32)Hw->BattSocPct);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "%");
    if (Hw->BattMv > 0) {
      Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  mv=");
      Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, (DB_U32)Hw->BattMv);
      Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "mV");
    }
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  (zero-write RO)");
    Out->LineTone[Row] = (Hw->BattSocPct >= 15) ? DB_PF_TONE_OK : DB_PF_TONE_WARN;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "unavailable  (zero-write RO)");
    Out->LineTone[Row] = DB_PF_TONE_NEUTRAL;
  }
  Row++;

  /* Row 4: SPMI v7 PMIH010X CHGR observer (PPID 0x726, strictly read-only, 0x1ee=0) */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "CHGR   : SPMI PPID=0x726 (RO)  state=");
  if (Ok && Hw->ChgrProbed) {
    const char  *StStr = (Hw->ChgrState == 0U) ? "OFF" :
                         (Hw->ChgrState <= 6U) ? "CHG" :
                         (Hw->ChgrState == 7U) ? "FULL" : "UNK";
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, StStr);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  1ee=0");
    Out->LineTone[Row] = DB_PF_TONE_OK;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "N/A  1ee=0");
    Out->LineTone[Row] = DB_PF_TONE_NEUTRAL;
  }
  Row++;

  /* Row 5: GICv3 Distributor probe */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "GICD   : pa=");
  Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, DUALBOOT_GICD_BASE, 8U);
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  status=");
  if (Ok) {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, Hw->GicdOk ? "OK  (GICv3 Dist RO)" : "FAIL");
    Out->LineTone[Row] = Hw->GicdOk ? DB_PF_TONE_OK : DB_PF_TONE_FAIL;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "N/A");
    Out->LineTone[Row] = DB_PF_TONE_FAIL;
  }
  Row++;

  /* Row 6: GICv3 current-CPU Redistributor affinity match */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "GICR   : pa=");
  if (Ok && Hw->GicrBase != 0ULL) {
    Pos = DualBootBufAppendHex64 (Out->Lines[Row], Cap, Pos, Hw->GicrBase, 8U);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  affMatch=OK  (current CPU)");
    Out->LineTone[Row] = DB_PF_TONE_OK;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "0x00000000  affMatch=MISS");
    Out->LineTone[Row] = DB_PF_TONE_FAIL;
  }
  Row++;

  /* Row 7: APPS_SMMU SID 0x60 clean-restore state + UFS write / LUN 5 guard */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "SMMU   : SID=0x60  state=");
  if (Ok) {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, Hw->SmmuSid60Restored ? "RESTORED" : "ACTIVE");
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  ufs_wr=0  lun5=0");
    Out->LineTone[Row] = Hw->SmmuSid60Restored ? DB_PF_TONE_OK : DB_PF_TONE_WARN;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "N/A  ufs_wr=0  lun5=0");
    Out->LineTone[Row] = DB_PF_TONE_WARN;
  }
  Row++;

  /* Row 8: RAMOOPS 0xE4A00000 DBGC read-only state */
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "RAMOOPS: 0xE4A00000  DBGC=");
  if (Ok) {
    const char  *SevS = (Hw->DiagSeverity >= DB_DIAG_SEV_PANIC) ? "PANIC" :
                        (Hw->DiagSeverity == DB_DIAG_SEV_WARN)  ? "WARN"  : "NONE";
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, Hw->RamoopsValid ? "OK" : "COLD");
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  diagSev=");
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, SevS);
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  (RO)");
    Out->LineTone[Row] = (Hw->DiagSeverity >= DB_DIAG_SEV_PANIC) ? DB_PF_TONE_FAIL :
                         (Hw->DiagSeverity == DB_DIAG_SEV_WARN)  ? DB_PF_TONE_WARN : DB_PF_TONE_OK;
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "N/A");
    Out->LineTone[Row] = DB_PF_TONE_NEUTRAL;
  }
  Row++;

  /* Row 9: Build & ABI fingerprint */
  DB_U32  Rev = (Ok && Hw->BuildAbiRev > 0U) ? Hw->BuildAbiRev : DUALBOOT_BUILD_ABI_REV;
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, 0U, "BUILD  : ");
  if (Rev == DUALBOOT_BUILD_ABI_REV) {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, DUALBOOT_BUILD_ABI_STR);
  } else {
    Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "DualBoot-v10-W");
    Pos = DualBootBufAppendU32 (Out->Lines[Row], Cap, Pos, Rev);
  }
  Pos = DualBootBufAppendStr (Out->Lines[Row], Cap, Pos, "  FP_ARITH=0  TRAMP=0xA75FE000");
  Out->LineTone[Row] = DB_PF_TONE_NEUTRAL;
  Row++;

  (void)Pos;
  Out->LineCount = Row;
}

#ifndef DUALBOOT_HOST_TEST
VOID
EFIAPI
DualBootDirectEnterAsm (
  IN CONST DUALBOOT_DIRECT_ARGS  *Args
  );
#endif

#endif /* _DUALBOOT_HANDOFF_H_ */
