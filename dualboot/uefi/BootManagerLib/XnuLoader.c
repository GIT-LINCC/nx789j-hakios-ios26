/**
  NX789J Route-1 Dual-Boot Core v10 (UX, Live Telemetry, Safe Recovery & Strict Handoff Hardening)
  - DualBootToAndroidDirect(): < 1s zero-reboot in-place ARM64 Linux handoff (booting.rst)
    with strict pre-jump UEFI MemoryMap / FDT / ARM64 Kernel / GICv3 / EL1 self-verification
  - Automatic & explicit DualBootToAndroidFallback(): dual 16-copy cookies + VIRT_WDT warm reboot
  - Live read-only telemetry: SMEM item 81 battery %, PMIH010X CHGR observer, FDT/#BOOTCONFIG +
    CRC32-verified LUN 4 GPT active-slot & retry counter (instant UFSHCI + SMMU restore!)
  - Unified key/touch debounce & Safe Fallback Recovery triggers (boot-hold Vol-/Vol+, double-ESC,
    Page 2 explicit Safe Android Warm Reboot + Recovery/Fastboot/EDL/Cold Reset)
  - Proven DualBootToIos() & 120Hz Dual-Design-Language UI (VisorUi.c) & GT9916 Touch (NxTouch.c)
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/DebugLib.h>
#include <Library/FdtLib.h>
#include <Library/HobLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PrintLib.h>
#include <Library/SerialPortLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiRuntimeServicesTableLib.h>
#include <Protocol/Cpu.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/SimpleTextInEx.h>
#include "XnuLoader.h"
#include "VisorUi.h"
#include "NxTouch.h"
#include "DualBootHandoff.h"

#define DUALBOOT_COOKIE_A    0xA75FF000ULL
#define DUALBOOT_COOKIE_B    0xA7FFF000ULL
#define DUALBOOT_MAGIC_LO    0x44424F4F54414E44ULL /* "DBOOTAND" */
#define DUALBOOT_MAGIC_HI    (~DUALBOOT_MAGIC_LO)
#define DUALBOOT_SLOTS       16U

#define VIRT_WDT_CONTROL     0x86000005ULL
#define VIRT_WDT_PET         0x86000007ULL
#define VIRT_WDT_SET_TIME    0x86000008ULL
#define PSCI_SYSTEM_OFF      0x84000008ULL
#define PSCI_SYSTEM_RESET2   0xC4000012ULL

#define FALLBACK_FB_BASE     0xFC800000ULL
#define FALLBACK_FB_WIDTH    1216U
#define FALLBACK_FB_HEIGHT   2688U

/* Bare-metal NX789J UFSHCI + SMMU SID 0x60 constants (verbatim from loader.c) */
#define NX_GCC_UFS_PAGE      0x00177000ULL
#define NX_GCC_UFS_MAP_SIZE  0x00001000ULL
#define NX_GCC_UFS_PHY_GDSCR 0x00177004ULL
#define NX_UFSHC_PA          0x01D84000ULL
#define NX_UFSHC_MAP_SIZE    0x00004000ULL
#define NX_SMMU_PA           0x15000000ULL
#define NX_SMMU_MAP_SIZE     0x00200000ULL
#define NX_UFS_STREAM_ID     0x60U
#define NX_UFS_FATAL_STATUS  0x71880U

#define HC_CAP               0x00U
#define HC_VER               0x08U
#define HC_AHIT              0x18U
#define HC_IS                0x20U
#define HC_IE                0x24U
#define HC_HCS               0x30U
#define HC_HCE               0x34U
#define HC_UTRIACR           0x4CU
#define HC_UTRLBA            0x50U
#define HC_UTRLBAU           0x54U
#define HC_UTRLDBR           0x58U
#define HC_UTRLCLR           0x5CU
#define HC_UTRLRSR           0x60U
#define HC_UTMRLDBR          0x78U
#define HC_UICCMD            0x90U
#define HC_UICCMDARG1        0x94U
#define HC_UICCMDARG2        0x98U
#define HC_UICCMDARG3        0x9CU

#define UFS_UCD_OFF          4096U
#define UFS_RSP_OFF          512U
#define UFS_PRDT_OFF         1024U
#define UFS_DATA_OFF         8192U
#define UFS_DATA_MAX         262144U
#define UFS_DMA_BYTES        (UFS_DATA_OFF + UFS_DATA_MAX)

#define READ_SYSREG(Name) ({ UINT64 _v; __asm__ volatile ("mrs %0, " #Name : "=r"(_v)); _v; })

/* Self-contained Qualcomm EFI_SMEM_PROTOCOL ABI (verified in SmemDxe.efi @ 0x8098 / 0x1498) */
typedef EFI_STATUS (EFIAPI *NX_SMEM_GET_ADDR) (
  IN  INT32   ItemIndex,
  OUT UINT32  *Size,
  OUT VOID    **Addr
  );

typedef struct {
  UINT64            Revision;
  VOID              *AllocFunc;
  NX_SMEM_GET_ADDR  GetFunc;
  VOID              *Func2;
  VOID              *Func3;
} NX_EFI_SMEM_PROTOCOL;

STATIC EFI_GUID mEfiSmemProtocolGuid = {
  0xf4e5c7d0, 0xd239, 0x47cb, { 0xaa, 0xcd, 0x7f, 0x66, 0xef, 0x76, 0x32, 0x38 }
};

STATIC UINT64 NxNowUs (VOID) {
  UINT64 Cnt = READ_SYSREG (CNTVCT_EL0);
  UINT64 Frq = READ_SYSREG (CNTFRQ_EL0);
  if (Frq == 0ULL) Frq = 19200000ULL;
  return (Cnt / Frq) * 1000000ULL + ((Cnt % Frq) * 1000000ULL) / Frq;
}

STATIC VOID EFIAPI LogRaw (IN CONST CHAR8 *Format, ...) {
  CHAR8 Buf[256];
  VA_LIST Marker;
  UINTN Len;
  VA_START (Marker, Format);
  Len = AsciiVSPrint (Buf, sizeof (Buf), Format, Marker);
  VA_END (Marker);
  if (Len > 0) SerialPortWrite ((UINT8 *)Buf, Len);
}

STATIC UINT64 __attribute__((noinline))
SmcCall4 (UINT64 fid, UINT64 a1, UINT64 a2, UINT64 a3, UINT64 *r1) {
  register UINT64 x0 __asm__("x0") = fid;
  register UINT64 x1 __asm__("x1") = a1;
  register UINT64 x2 __asm__("x2") = a2;
  register UINT64 x3 __asm__("x3") = a3;
  register UINT64 x4 __asm__("x4") = 0;
  register UINT64 x5 __asm__("x5") = 0;
  register UINT64 x6 __asm__("x6") = 0;
  register UINT64 x7 __asm__("x7") = 0;
  __asm__ volatile ("dsb sy\n\tsmc #0"
    : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3), "+r"(x4), "+r"(x5), "+r"(x6), "+r"(x7)
    : : "x8","x9","x10","x11","x12","x13","x14","x15","x16","x17","memory");
  if (r1 != NULL) *r1 = x1;
  return x0;
}

STATIC UINT64 __attribute__((noinline))
HvcCall3 (UINT64 fid, UINT64 a1, UINT64 a2) {
  register UINT64 x0 __asm__("x0") = fid;
  register UINT64 x1 __asm__("x1") = a1;
  register UINT64 x2 __asm__("x2") = a2;
  register UINT64 x3 __asm__("x3") = 0;
  __asm__ volatile ("dsb sy\n\thvc #0"
    : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
    : : "x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14","x15","x16","x17","memory");
  return x0;
}

STATIC VOID ClearDloadAndSdi (VOID) {
  UINT64 r0_64 = 0, r1_64 = 0, r0_32 = 0, r1_32 = 0, scm_base, r1 = 0;
  r0_64 = SmcCall4 (0xC2000106ULL, 1ULL, 0x02000601ULL, 0ULL, &r1_64);
  r0_32 = SmcCall4 (0x82000106ULL, 1ULL, 0x02000601ULL, 0ULL, &r1_32);
  if (r0_64 == 0ULL && r1_64 == 1ULL)      scm_base = 0xC2000000ULL;
  else if (r0_32 == 0ULL && r1_32 == 1ULL) scm_base = 0x82000000ULL;
  else                                     scm_base = 0xC2000000ULL;
  (VOID)SmcCall4 (scm_base | 0x0109ULL, 2ULL, 1ULL, 0ULL, &r1);
  (VOID)SmcCall4 (scm_base | 0x0502ULL, 2ULL, 0x01fd9000ULL, 0ULL, &r1);
  (VOID)SmcCall4 (scm_base | 0x0110ULL, 2ULL, 0ULL, 0ULL, &r1);
}

STATIC VOID NxDelayUs (UINT64 Us);
STATIC BOOLEAN NxPaMapped (UINT64 Pa);

STATIC VOID DualBootToAndroidFallback (IN CONST CHAR8 *Reason OPTIONAL, IN BOOLEAN BsSafe) {
  BOOLEAN MapA = NxPaMapped (DUALBOOT_COOKIE_A);
  BOOLEAN MapB = NxPaMapped (DUALBOOT_COOKIE_B);
  UINT32  BanksMask = (MapA ? 1U : 0U) | (MapB ? 2U : 0U);
  UINT32  VerifyA = 0U, VerifyB = 0U;

  LogRaw ("[DualBoot-v10] Android warm-reboot fallback (reason=%a): arming dual 16-copy cookies @ 0x%lx & 0x%lx (banks=0x%x)\r\n",
          (Reason != NULL && Reason[0] != 0) ? Reason : "unspecified",
          DUALBOOT_COOKIE_A, DUALBOOT_COOKIE_B, BanksMask);

  /* Scrub stale 64-byte direct-handoff record so warm reboot never leaves outdated state */
  if (NxPaMapped (DUALBOOT_HANDOFF_PA)) {
    ZeroMem ((VOID *)(UINTN)DUALBOOT_HANDOFF_PA, sizeof (DUALBOOT_HANDOFF));
    WriteBackInvalidateDataCacheRange ((VOID *)(UINTN)DUALBOOT_HANDOFF_PA, sizeof (DUALBOOT_HANDOFF));
  }

  if (MapA) {
    volatile UINT64 *BankA = (volatile UINT64 *)(UINTN)DUALBOOT_COOKIE_A;
    for (UINTN i = 0; i < DUALBOOT_SLOTS; i++) {
      BankA[i * 2 + 0] = DUALBOOT_MAGIC_LO;
      BankA[i * 2 + 1] = DUALBOOT_MAGIC_HI;
    }
    WriteBackInvalidateDataCacheRange ((VOID *)(UINTN)DUALBOOT_COOKIE_A, DUALBOOT_SLOTS * 16U);
  }
  if (MapB) {
    volatile UINT64 *BankB = (volatile UINT64 *)(UINTN)DUALBOOT_COOKIE_B;
    for (UINTN i = 0; i < DUALBOOT_SLOTS; i++) {
      BankB[i * 2 + 0] = DUALBOOT_MAGIC_LO;
      BankB[i * 2 + 1] = DUALBOOT_MAGIC_HI;
    }
    WriteBackInvalidateDataCacheRange ((VOID *)(UINTN)DUALBOOT_COOKIE_B, DUALBOOT_SLOTS * 16U);
  }
  __asm__ volatile ("dsb sy" ::: "memory");

  /* Read back both cookie banks through the exact BootShim Hamming matcher */
  if (MapA) VerifyA = DualBootCountCookieMatchesRo ((CONST UINT8 *)(UINTN)DUALBOOT_COOKIE_A, NULL);
  if (MapB) VerifyB = DualBootCountCookieMatchesRo ((CONST UINT8 *)(UINTN)DUALBOOT_COOKIE_B, NULL);

  ClearDloadAndSdi ();
  UINT64 WaitMs = 200ULL;
  UINT64 rt = SmcCall4 (VIRT_WDT_SET_TIME, WaitMs, WaitMs, 0ULL, NULL);
  if (rt != 0ULL) {
    WaitMs = 1000ULL;
    rt = SmcCall4 (VIRT_WDT_SET_TIME, WaitMs, WaitMs, 0ULL, NULL);
  }
  UINT64 rc = SmcCall4 (VIRT_WDT_CONTROL, 3ULL, 0ULL, 0ULL, NULL);
  UINT64 rp = SmcCall4 (VIRT_WDT_PET, 0ULL, 0ULL, 0ULL, NULL);

  DUALBOOT_WDT_TELEMETRY WdtTel;
  DualBootFormatWdtTelemetry (Reason, BanksMask, VerifyA, VerifyB, WaitMs, rt, rc, rp, FALSE, &WdtTel);
  LogRaw ("[DualBoot-v10] VIRT_WDT(%lu ms, stall=%lu ms): set=%lx ctl=%lx pet=%lx\r\n",
          WdtTel.WaitMs, WdtTel.StallUs / 1000ULL, rt, rc, rp);
  LogRaw ("%a\r\n", WdtTel.SerialLine);

  /* Always use architectural CNTVCT_EL0 NxDelayUs (safe even after ExitBootServices!) */
  (VOID)BsSafe;
  if (WdtTel.WdtArmed) {
    NxDelayUs (WdtTel.StallUs);
    DualBootFormatWdtTelemetry (Reason, BanksMask, VerifyA, VerifyB, WaitMs, rt, rc, rp, TRUE, &WdtTel);
    LogRaw ("%a\r\n", WdtTel.SerialLine);
  }
  (VOID)HvcCall3 (PSCI_SYSTEM_RESET2, 0ULL, 0ULL);
  (VOID)HvcCall3 (0x84000009ULL, 0ULL, 0ULL);
  if (gRT != NULL) {
    gRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);
  }
  for (;;) {}
}

STATIC VOID DualBootPowerOff (VOID) {
  LogRaw ("[DualBoot-v10] Powering off via HVC PSCI_SYSTEM_OFF...\r\n");
  ClearDloadAndSdi ();
  (VOID)HvcCall3 (PSCI_SYSTEM_OFF, 0ULL, 0ULL);
  gRT->ResetSystem (EfiResetShutdown, EFI_SUCCESS, 0, NULL);
  for (;;) {}
}

/* ========================================================================= */
/* Bare-metal read-only NX789J UFSHCI driver (proven verbatim from v2)       */
/* ========================================================================= */

STATIC UINT8   *mUfsDma = NULL;
STATIC BOOLEAN  mUfsSaved = FALSE;
STATIC BOOLEAN  mUfsActive = FALSE;
STATIC UINT32   mFwUtrlba = 0, mFwUtrlbau = 0, mFwUtrlrsr = 0;
STATIC UINT32   mFwIe = 0, mFwAhit = 0, mFwUtriacr = 0;
STATIC BOOLEAN  mSmmuModified = FALSE;
STATIC BOOLEAN  mSmmuReused = FALSE;
STATIC UINT32   mSmmuSlot = 0U, mSmmuBank = 0U, mSmmuCbOff = 0U;
STATIC UINT32   mSmmuOrigSmr = 0U, mSmmuOrigS2cr = 0U;
STATIC UINT32   mSmmuOrigCbar = 0U, mSmmuOrigCba2r = 0U, mSmmuOrigCbSctlr = 0U;

STATIC UINT64 NxTicksFromUs (UINT64 Us) {
  UINT64 Freq = READ_SYSREG (CNTFRQ_EL0);
  if (Freq == 0) Freq = 19200000ULL;
  return (Us / 1000000ULL) * Freq + ((Us % 1000000ULL) * Freq + 999999ULL) / 1000000ULL;
}

STATIC VOID NxDelayUs (UINT64 Us) {
  UINT64 Start = READ_SYSREG (CNTVCT_EL0);
  UINT64 Wait  = NxTicksFromUs (Us);
  while (READ_SYSREG (CNTVCT_EL0) - Start < Wait) {}
}

STATIC BOOLEAN NxPaMapped (UINT64 Pa) {
  UINT64 Par;
  __asm__ volatile ("at s1e1r, %1\n\tisb\n\tmrs %0, par_el1" : "=r"(Par) : "r"(Pa) : "memory");
  return (Par & 1ULL) == 0;
}

STATIC BOOLEAN NxEnsureMmioMapped (UINT64 Base, UINT64 Size) {
  BOOLEAN All = TRUE;
  for (UINT64 Off = 0; Off < Size; Off += 4096ULL) {
    if (!NxPaMapped (Base + Off)) { All = FALSE; break; }
  }
  if (All) return TRUE;
  EFI_CPU_ARCH_PROTOCOL *Cpu = NULL;
  if (EFI_ERROR (gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&Cpu)) || Cpu == NULL) return FALSE;
  if (EFI_ERROR (Cpu->SetMemoryAttributes (Cpu, Base, Size, EFI_MEMORY_UC))) return FALSE;
  for (UINT64 Off = 0; Off < Size; Off += 4096ULL) {
    if (!NxPaMapped (Base + Off)) return FALSE;
  }
  return TRUE;
}

STATIC UINT32 NxRd (UINT64 Pa) { return *(volatile UINT32 *)(UINTN)Pa; }
STATIC VOID   NxWr (UINT64 Pa, UINT32 V) {
  __asm__ volatile ("dsb sy" ::: "memory");
  *(volatile UINT32 *)(UINTN)Pa = V;
  __asm__ volatile ("dsb sy" ::: "memory");
}
STATIC UINT32 HcRd (UINT32 Off) { return NxRd (NX_UFSHC_PA + Off); }
STATIC VOID   HcWr (UINT32 Off, UINT32 V) { NxWr (NX_UFSHC_PA + Off, V); }
STATIC UINT32 SmRd (UINT32 Off) { return NxRd (NX_SMMU_PA + Off); }
STATIC VOID   SmWr (UINT32 Off, UINT32 V) { NxWr (NX_SMMU_PA + Off, V); }

STATIC BOOLEAN HcWaitReg (UINT32 Off, UINT32 Mask, UINT32 Want, UINT64 TimeoutUs) {
  UINT64 Start = READ_SYSREG (CNTVCT_EL0), Limit = NxTicksFromUs (TimeoutUs);
  for (;;) {
    if ((HcRd (Off) & Mask) == Want) return TRUE;
    if (READ_SYSREG (CNTVCT_EL0) - Start >= Limit) return FALSE;
    NxDelayUs (10);
  }
}

STATIC VOID NxSmmuRestoreSid60 (VOID) {
  if (!mSmmuModified) return;
  if (!NxEnsureMmioMapped (NX_SMMU_PA, NX_SMMU_MAP_SIZE)) return;
  /* Reverse ARM SMMUv2 order: disable/restore SMR route first, then S2CR, CBAR, CB_SCTLR, CBA2R */
  if (!mSmmuReused) {
    SmWr (0x800U + 4U * mSmmuSlot, mSmmuOrigSmr);
    SmWr (0xC00U + 4U * mSmmuSlot, mSmmuOrigS2cr);
    SmWr (0x1000U + 4U * mSmmuBank, mSmmuOrigCbar);
    SmWr (mSmmuCbOff, mSmmuOrigCbSctlr);
  }
  SmWr (0x1800U + 4U * mSmmuBank, mSmmuOrigCba2r);
  SmWr (0x68U, 0xFFFFFFFFU);
  SmWr (0x70U, 0xFFFFFFFFU);
  UINT64 St = READ_SYSREG (CNTVCT_EL0), Lim = NxTicksFromUs (100000);
  while ((SmRd (0x74U) & 1U) != 0U) {
    if (READ_SYSREG (CNTVCT_EL0) - St >= Lim) break;
    NxDelayUs (10);
  }
  LogRaw ("[DualBoot-v10] SMMU sid=0x60 restored (slot=%u bank=%u smr=%08x s2cr=%08x)\r\n",
          mSmmuSlot, mSmmuBank, mSmmuOrigSmr, mSmmuOrigS2cr);
  mSmmuModified = FALSE;
}

STATIC BOOLEAN NxSmmuConfigureSid60 (VOID) {
  UINT32 Idr0 = SmRd (0x20U), Idr1 = SmRd (0x24U), Idr2 = SmRd (0x28U);
  if (!(Idr0 & (1U << 30)) || !(Idr2 & (1U << 12))) return FALSE;
  UINT32 Count = Idr0 & 255U, Banks = Idr1 & 255U;
  UINT32 Pages = 1U << (((Idr1 >> 28) & 7U) + 1U);
  if ((Idr1 >> 31) || !Count || Pages > 128U || Banks < 2U || Banks > 128U) return FALSE;
  if (Count > 128U) Count = 128U;

  for (UINT32 Attempt = 0; Attempt < 8U && Attempt < Banks - 1U; Attempt++) {
    UINT32 Bank = Banks - 1U - Attempt, Slot = 0xFFFFFFFFU, Matches = 0;
    BOOLEAN Reuse = FALSE, Bad = FALSE;
    for (UINT32 i = 0; i < Count; i++) {
      UINT32 Smr = SmRd (0x800U + 4U * i);
      if (!(Smr & 0x80000000U)) { if (Matches == 0) Slot = i; continue; }
      UINT32 S2cr = SmRd (0xC00U + 4U * i);
      UINT32 Mask = (Smr >> 16) & 0x7FFFU;
      BOOLEAN Match   = (((Smr ^ NX_UFS_STREAM_ID) & 0xFFFFU & ~Mask) == 0);
      BOOLEAN OurBank = (((S2cr >> 16) & 3U) == 0 && (S2cr & 255U) == Bank);
      if (Match) {
        BOOLEAN Usable = OurBank || (S2cr == 0U);
        Matches++;
        if (Matches > 1U || Mask || !Usable) { Bad = TRUE; break; }
        Reuse = OurBank; Slot = i;
      } else if (OurBank) { Bad = TRUE; break; }
    }
    if (Bad || Slot == 0xFFFFFFFFU) continue;
    UINT32 Cb = (Pages + Bank) * 4096U;
    UINT32 Sctlr = SmRd (Cb);
    UINT32 OrigSmr = SmRd (0x800U + 4U * Slot);
    UINT32 OrigS2cr = SmRd (0xC00U + 4U * Slot);
    UINT32 OrigCbar = SmRd (0x1000U + 4U * Bank);
    UINT32 OrigCba2r = SmRd (0x1800U + 4U * Bank);
    if ((Sctlr & 1U) || (Reuse && (Sctlr != 0 || OrigCbar != 0x10000U || (OrigCba2r & ~1U) != 0))) continue;
    if (!mSmmuModified && (!Reuse || OrigCba2r != 1U)) {
      mSmmuModified    = TRUE;
      mSmmuReused      = Reuse;
      mSmmuSlot        = Slot;
      mSmmuBank        = Bank;
      mSmmuCbOff       = Cb;
      mSmmuOrigSmr     = OrigSmr;
      mSmmuOrigS2cr    = OrigS2cr;
      mSmmuOrigCbar    = OrigCbar;
      mSmmuOrigCba2r   = OrigCba2r;
      mSmmuOrigCbSctlr = Sctlr;
    }
    if (!Reuse) SmWr (Cb, 0);
    if (SmRd (Cb) != 0) { NxSmmuRestoreSid60 (); return FALSE; }
    if (SmRd (0x1800U + 4U * Bank) != 1U) SmWr (0x1800U + 4U * Bank, 1U);
    if (!Reuse) SmWr (0x1000U + 4U * Bank, 0x10000U);
    if (SmRd (0x1800U + 4U * Bank) != 1U || SmRd (0x1000U + 4U * Bank) != 0x10000U) {
      NxSmmuRestoreSid60 ();
      return FALSE;
    }
    if (!Reuse) {
      SmWr (0xC00U + 4U * Slot, Bank);
      SmWr (0x800U + 4U * Slot, 0x80000000U | NX_UFS_STREAM_ID);
    }
    SmWr (0x68U, 0xFFFFFFFFU);
    SmWr (0x70U, 0xFFFFFFFFU);
    UINT64 St = READ_SYSREG (CNTVCT_EL0), Lim = NxTicksFromUs (100000);
    while ((SmRd (0x74U) & 1U) != 0) {
      if (READ_SYSREG (CNTVCT_EL0) - St >= Lim) { NxSmmuRestoreSid60 (); return FALSE; }
      NxDelayUs (10);
    }
    LogRaw ("[DualBoot-UFS] SMMU sid=0x60 slot=%u bank=%u reuse=%u OK\r\n", Slot, Bank, Reuse ? 1 : 0);
    return TRUE;
  }
  return FALSE;
}

STATIC BOOLEAN NxUfsUicCmd (UINT32 Cmd, UINT32 Arg) {
  UINT32 Comp = (Cmd == 0x18U) ? 0x420U : 0x400U;
  if (!HcWaitReg (HC_HCS, 8U, 8U, 100000ULL)) return FALSE;
  HcWr (HC_IS, Comp); HcWr (HC_UICCMDARG1, Arg); HcWr (HC_UICCMDARG2, 0U); HcWr (HC_UICCMDARG3, 0U); HcWr (HC_UICCMD, Cmd);
  BOOLEAN Done = HcWaitReg (HC_IS, 0x400U, 0x400U, 100000ULL);
  UINT32 Res = HcRd (HC_UICCMDARG2) & 0xFFU;
  if (Done && Res == 0U && Cmd == 0x18U && !(HcRd (HC_IS) & (NX_UFS_FATAL_STATUS | 4U))) {
    Done = HcWaitReg (HC_IS, 0x20U, 0x20U, 500000ULL);
  }
  UINT32 St = HcRd (HC_IS), Hcs = HcRd (HC_HCS);
  if (!Done || Res != 0U || (St & (NX_UFS_FATAL_STATUS | 4U)) != 0U ||
      (Cmd == 0x18U && ((Hcs >> 8) & 7U) != 1U)) return FALSE;
  HcWr (HC_IS, Comp);
  return TRUE;
}

STATIC BOOLEAN NxUfsWakeLink (VOID) {
  if (HcRd (HC_AHIT) != 0U) HcWr (HC_AHIT, 0U);
  if (HcRd (HC_AHIT) != 0U) return FALSE;
  if (!NxUfsUicCmd (0x01U, 0x00410000U)) return FALSE;
  if (HcRd (HC_UICCMDARG3) == 1U) {
    if (!NxUfsUicCmd (0x18U, 0U) || !NxUfsUicCmd (0x01U, 0x00410000U)) return FALSE;
    if (HcRd (HC_UICCMDARG3) == 1U) return FALSE;
  }
  return TRUE;
}

STATIC VOID NxUfsRestore (VOID) {
  if (!mUfsActive || !mUfsSaved) return;
  UINT64 St = READ_SYSREG (CNTVCT_EL0), Lim = NxTicksFromUs (200000);
  UINT32 Db;
  while ((Db = HcRd (HC_UTRLDBR)) != 0 && READ_SYSREG (CNTVCT_EL0) - St < Lim) NxDelayUs (10);
  if (Db != 0) { HcWr (HC_UTRLCLR, 0); HcWaitReg (HC_UTRLDBR, 0xFFFFFFFFU, 0, 100000); }
  HcWr (HC_IE, 0);
  HcWr (HC_UTRLRSR, 0);
  HcWaitReg (HC_UTRLRSR, 1U, 0, 100000);
  HcWr (HC_UTRLBA, mFwUtrlba);
  HcWr (HC_UTRLBAU, mFwUtrlbau);
  HcWr (HC_UTRIACR, mFwUtriacr);
  HcWr (HC_AHIT, mFwAhit);
  HcWr (HC_IS, HcRd (HC_IS));
  if (mFwUtrlrsr && (mFwUtrlba != 0 || mFwUtrlbau != 0)) {
    HcWr (HC_UTRLRSR, 1U);
    HcWaitReg (HC_UTRLRSR, 1U, 1U, 100000);
  }
  HcWr (HC_IE, mFwIe);
  mUfsActive = FALSE;
}

STATIC VOID NxUfsFreeDma (VOID) {
  if (mUfsDma != NULL) {
    gBS->FreePages ((EFI_PHYSICAL_ADDRESS)(UINTN)mUfsDma, EFI_SIZE_TO_PAGES (UFS_DMA_BYTES));
    mUfsDma = NULL;
  }
}

STATIC INT32 NxUfsSubmit (UINT32 Dir, UINT32 DataBytes, UINT64 TimeoutUs) {
  UINT64 DmaPa = (UINT64)(UINTN)mUfsDma, UcdPa = DmaPa + UFS_UCD_OFF;
  UINT32 *W = (UINT32 *)mUfsDma;
  if (DataBytes > UFS_DATA_MAX || (DataBytes & 3U) != 0) return -1;
  if (Dir != 0U && Dir != 2U) return -1;
  if (HcRd (HC_UTRLDBR) != 0 || (HcRd (HC_IS) & NX_UFS_FATAL_STATUS) != 0) return -3;
  ZeroMem (W, 32);
  W[0] = 0x10000000U | (Dir << 25) | (1U << 24);
  W[2] = 0x0FU;
  W[4] = (UINT32)UcdPa;
  W[5] = (UINT32)(UcdPa >> 32);
  W[6] = (512U >> 2) | ((UFS_RSP_OFF >> 2) << 16);
  W[7] = (DataBytes ? 1U : 0U) | ((UFS_PRDT_OFF >> 2) << 16);
  if (DataBytes != 0) {
    UINT64 DataPa = DmaPa + UFS_DATA_OFF;
    UINT32 *Prd = (UINT32 *)(mUfsDma + UFS_UCD_OFF + UFS_PRDT_OFF);
    Prd[0] = (UINT32)DataPa; Prd[1] = (UINT32)(DataPa >> 32); Prd[2] = 0; Prd[3] = DataBytes - 1U;
  }
  WriteBackInvalidateDataCacheRange (mUfsDma, UFS_DATA_OFF + DataBytes);
  HcWr (HC_IS, 1U);
  UINT64 Start = READ_SYSREG (CNTVCT_EL0), Limit = NxTicksFromUs (TimeoutUs);
  BOOLEAN Final = FALSE;
  HcWr (HC_UTRLDBR, 1U);
  UINT32 Ocs = 15U;
  for (;;) {
    UINT32 Db = HcRd (HC_UTRLDBR), Intr = HcRd (HC_IS);
    if (Intr & NX_UFS_FATAL_STATUS) return -4;
    if ((Db & 1U) == 0) {
      InvalidateDataCacheRange (mUfsDma, 64);
      Ocs = *(volatile UINT32 *)(mUfsDma + 8U) & 0xFFU;
      if (Ocs != 15U) break;
    }
    if (Final) return -5;
    Final = (READ_SYSREG (CNTVCT_EL0) - Start >= Limit);
    if (!Final) NxDelayUs (2);
  }
  InvalidateDataCacheRange (mUfsDma, UFS_DATA_OFF + (Dir == 2U ? DataBytes : 0U));
  return (Ocs == 0) ? 0 : -6;
}

STATIC BOOLEAN NxUfsNop (VOID) {
  ZeroMem (mUfsDma + UFS_UCD_OFF, UFS_PRDT_OFF + 16U);
  mUfsDma[UFS_UCD_OFF + 3] = 1U;
  if (NxUfsSubmit (0, 0, 200000ULL) != 0) return FALSE;
  UINT8 *Rsp = mUfsDma + UFS_UCD_OFF + UFS_RSP_OFF;
  return (Rsp[0] == 0x20U && Rsp[3] == 1U && Rsp[6] == 0 && Rsp[7] == 0);
}

STATIC BOOLEAN NxUfsQueryPower (UINT32 *PowerOut) {
  ZeroMem (mUfsDma + UFS_UCD_OFF, UFS_PRDT_OFF + 16U);
  UINT8 *Ucd = mUfsDma + UFS_UCD_OFF;
  Ucd[0] = 0x16U; Ucd[3] = 1U; Ucd[5] = 0x01U; Ucd[12] = 0x03U; Ucd[13] = 0x02U;
  if (NxUfsSubmit (0, 0, 200000ULL) != 0) return FALSE;
  UINT8 *Rsp = Ucd + UFS_RSP_OFF;
  if (Rsp[0] != 0x36U || Rsp[6] != 0) return FALSE;
  *PowerOut = ((UINT32)Rsp[20] << 24) | ((UINT32)Rsp[21] << 16) | ((UINT32)Rsp[22] << 8) | Rsp[23];
  return TRUE;
}

STATIC BOOLEAN NxUfsScsiRo (UINT8 Lun, CONST UINT8 *Cdb, UINT32 CdbLen, UINT32 DataBytes, UINT64 TimeoutUs) {
  ZeroMem (mUfsDma + UFS_UCD_OFF, UFS_PRDT_OFF + 16U);
  UINT8 *Ucd = mUfsDma + UFS_UCD_OFF;
  Ucd[0] = 0x01U; Ucd[1] = (DataBytes != 0) ? 0x40U : 0x00U; Ucd[2] = Lun;
  Ucd[12] = (UINT8)(DataBytes >> 24); Ucd[13] = (UINT8)(DataBytes >> 16);
  Ucd[14] = (UINT8)(DataBytes >> 8);  Ucd[15] = (UINT8)DataBytes;
  CopyMem (Ucd + 16, Cdb, CdbLen);
  if (NxUfsSubmit (DataBytes ? 2U : 0U, DataBytes, TimeoutUs) != 0) return FALSE;
  UINT8 *Rsp = Ucd + UFS_RSP_OFF;
  return (Rsp[0] == 0x21U && Rsp[2] == Lun && Rsp[6] == 0 && Rsp[7] == 0);
}

STATIC BOOLEAN NxUfsRead4k (UINT8 Lun, UINT64 Lba, UINT32 Blocks, VOID *Dst) {
  UINT8 Cdb[10];
  if (Blocks == 0 || Blocks > (UFS_DATA_MAX / 4096U)) return FALSE;
  ZeroMem (Cdb, sizeof (Cdb));
  Cdb[0] = 0x28U;
  Cdb[2] = (UINT8)(Lba >> 24); Cdb[3] = (UINT8)(Lba >> 16); Cdb[4] = (UINT8)(Lba >> 8); Cdb[5] = (UINT8)Lba;
  Cdb[7] = (UINT8)(Blocks >> 8); Cdb[8] = (UINT8)Blocks;
  if (!NxUfsScsiRo (Lun, Cdb, 10, Blocks * 4096U, 1500000ULL)) return FALSE;
  CopyMem (Dst, mUfsDma + UFS_DATA_OFF, (UINTN)Blocks * 4096U);
  return TRUE;
}

STATIC BOOLEAN NxUfsInitAndOpen (OUT CHAR8 *ErrBuf, IN UINTN ErrCap) {
  if (mUfsDma == NULL) {
    EFI_PHYSICAL_ADDRESS Addr = 0xFFFFFFFFULL;
    EFI_STATUS St = gBS->AllocatePages (AllocateMaxAddress, EfiBootServicesData,
                                        EFI_SIZE_TO_PAGES (UFS_DMA_BYTES), &Addr);
    if (EFI_ERROR (St)) {
      St = gBS->AllocatePages (AllocateAnyPages, EfiBootServicesData,
                               EFI_SIZE_TO_PAGES (UFS_DMA_BYTES), &Addr);
    }
    if (EFI_ERROR (St)) { AsciiSPrint (ErrBuf, ErrCap, "UFS alloc failed"); return FALSE; }
    mUfsDma = (UINT8 *)(UINTN)Addr;
  }
  UINT64 DmaPa = (UINT64)(UINTN)mUfsDma;
  if (!NxEnsureMmioMapped (NX_GCC_UFS_PAGE, NX_GCC_UFS_MAP_SIZE) ||
      !NxEnsureMmioMapped (NX_UFSHC_PA, NX_UFSHC_MAP_SIZE) ||
      !NxEnsureMmioMapped (NX_SMMU_PA, NX_SMMU_MAP_SIZE)) {
    AsciiSPrint (ErrBuf, ErrCap, "UFS MMIO map failed");
    return FALSE;
  }
  UINT32 Gdsc = NxRd (NX_GCC_UFS_PHY_GDSCR);
  UINT32 Hce = HcRd (HC_HCE), Hcs = HcRd (HC_HCS), Is = HcRd (HC_IS);
  UINT32 Lo = HcRd (HC_UTRLBA), Hi = HcRd (HC_UTRLBAU), Rsr = HcRd (HC_UTRLRSR);
  UINT32 Db = HcRd (HC_UTRLDBR), Tmdb = HcRd (HC_UTMRLDBR);
  if ((Gdsc & 0x80000000U) == 0 || (Hce & 1U) == 0 || (Hcs & 0x09U) != 0x09U ||
      Db != 0 || Tmdb != 0 || (Is & NX_UFS_FATAL_STATUS) != 0) {
    AsciiSPrint (ErrBuf, ErrCap, "UFS controller not ready");
    return FALSE;
  }
  if (!mUfsSaved && (((UINT64)Hi << 32) | Lo) != DmaPa) {
    mFwUtrlba = Lo; mFwUtrlbau = Hi; mFwUtrlrsr = Rsr & 1U;
    mFwIe = HcRd (HC_IE); mFwAhit = HcRd (HC_AHIT); mFwUtriacr = HcRd (HC_UTRIACR);
    mUfsSaved = TRUE;
  }
  ZeroMem (mUfsDma, UFS_DMA_BYTES);
  WriteBackInvalidateDataCacheRange (mUfsDma, UFS_DMA_BYTES);
  HcWr (HC_IE, 0); HcWr (HC_UTRLRSR, 0);
  if (!HcWaitReg (HC_UTRLRSR, 1U, 0, 100000)) { AsciiSPrint (ErrBuf, ErrCap, "UFS UTRL stop fail"); return FALSE; }
  mUfsActive = TRUE;
  if (!NxSmmuConfigureSid60 ()) { NxUfsRestore (); AsciiSPrint (ErrBuf, ErrCap, "UFS SMMU SID60 fail"); return FALSE; }
  if (!NxUfsWakeLink ())        { NxUfsRestore (); AsciiSPrint (ErrBuf, ErrCap, "UFS link wake fail");  return FALSE; }
  HcWr (HC_UTRIACR, 0U);
  HcWr (HC_UTRLBA, (UINT32)DmaPa); HcWr (HC_UTRLBAU, (UINT32)(DmaPa >> 32));
  HcWr (HC_IS, HcRd (HC_IS));
  HcWr (HC_UTRLRSR, 1U);
  if (!HcWaitReg (HC_UTRLRSR, 1U, 1U, 100000) || !HcWaitReg (HC_HCS, 3U, 3U, 100000)) {
    NxUfsRestore (); AsciiSPrint (ErrBuf, ErrCap, "UFS UTRL start fail"); return FALSE;
  }
  if (!NxUfsNop ()) { NxUfsRestore (); AsciiSPrint (ErrBuf, ErrCap, "UFS NOP OUT fail"); return FALSE; }
  UINT32 Power = 0;
  if (!NxUfsQueryPower (&Power)) { NxUfsRestore (); AsciiSPrint (ErrBuf, ErrCap, "UFS power query fail"); return FALSE; }
  if ((Power & 0xFFU) != 0x11U) {
    static CONST UINT8 Ssu[6] = { 0x1BU, 0, 0, 0, 0x10U, 0 };
    if (!NxUfsScsiRo (0xD0U, Ssu, 6, 0, 500000ULL)) { NxUfsRestore (); AsciiSPrint (ErrBuf, ErrCap, "UFS SSU fail"); return FALSE; }
    NxDelayUs (50000);
  }
  static CONST UINT8 Tur[6] = { 0, 0, 0, 0, 0, 0 };
  BOOLEAN Ready = FALSE;
  for (UINT32 i = 0; i < 20U; i++) {
    if (NxUfsScsiRo (4U, Tur, 6, 0, 200000ULL)) { Ready = TRUE; break; }
    NxDelayUs (10000);
  }
  if (!Ready) { NxUfsRestore (); AsciiSPrint (ErrBuf, ErrCap, "UFS LUN4 TUR fail"); return FALSE; }
  return TRUE;
}

/* Read-only LUN 4 Primary GPT slot metadata probe (instant UFSHCI + SMMU SID 0x60 restore) */
STATIC BOOLEAN
NxUfsProbeSlotMeta (
  OUT DUALBOOT_GPT_SLOT_META  *MetaOut
  )
{
  CHAR8   Diag[64];
  BOOLEAN Ok = FALSE;

  ZeroMem (MetaOut, sizeof (*MetaOut));
  if (!NxUfsInitAndOpen (Diag, sizeof (Diag))) {
    LogRaw ("[DualBoot-v10] Slot GPT probe skipped: %a\r\n", Diag);
    return FALSE;
  }

  UINT8 *Gpt = AllocatePages (EFI_SIZE_TO_PAGES (8U * 4096U));
  if (Gpt != NULL) {
    if (NxUfsRead4k (4U, 1ULL, 8U, Gpt)) {
      Ok = DualBootParseGptSlotMeta (Gpt, 8ULL * 4096ULL, 4096U, MetaOut);
    }
    FreePages (Gpt, EFI_SIZE_TO_PAGES (8U * 4096U));
  }

  /* ALWAYS restore UFSHCI + SMMU SID 0x60 + free DMA immediately so Android direct boot sees 0 dirty state */
  NxUfsRestore ();
  NxSmmuRestoreSid60 ();
  NxUfsFreeDma ();
  return Ok;
}

STATIC VOID NxUfsAbortCleanup (VOID) {
  NxUfsRestore ();
  NxSmmuRestoreSid60 ();
  NxUfsFreeDma ();
}

STATIC BOOLEAN
LoadXnupFromLun4VendorBootA (
  IN  BOOLEAN        LoadFullPayload,
  IN  VISOR_UI_CTX   *UiCtx OPTIONAL,
  OUT UINT32         *XnupSizeOut,
  OUT CHAR8          *DiagBuf,
  IN  UINTN          DiagCap
  )
{
  *XnupSizeOut = 0;
  if (!NxUfsInitAndOpen (DiagBuf, DiagCap)) {
    NxUfsAbortCleanup ();
    return FALSE;
  }

  UINT8 *Gpt = AllocatePages (EFI_SIZE_TO_PAGES (8U * 4096U));
  if (Gpt == NULL) { NxUfsAbortCleanup (); AsciiSPrint (DiagBuf, DiagCap, "OOM reading LUN4 GPT"); return FALSE; }
  DUALBOOT_GPT_SLOT_META GptMeta;
  BOOLEAN GptOk = NxUfsRead4k (4U, 1ULL, 8U, Gpt) &&
                  DualBootParseGptSlotMeta (Gpt, 8ULL * 4096ULL, 4096U, &GptMeta);
  FreePages (Gpt, EFI_SIZE_TO_PAGES (8U * 4096U));
  if (!GptOk) {
    NxUfsAbortCleanup ();
    AsciiSPrint (DiagBuf, DiagCap, "LUN4 GPT CRC32/header invalid or unreadable");
    return FALSE;
  }
  UINT64 VbStart = GptMeta.VendorBootAStartLba;
  UINT64 VbEnd   = GptMeta.VendorBootAEndLba;
  if (!GptMeta.VendorBootAPresent || VbStart == 0ULL || VbEnd <= VbStart) {
    NxUfsAbortCleanup (); AsciiSPrint (DiagBuf, DiagCap, "vendor_boot_a missing in LUN4 GPT"); return FALSE;
  }

  UINT8 *Hdr = AllocatePages (EFI_SIZE_TO_PAGES (8192U));
  if (Hdr == NULL) { NxUfsAbortCleanup (); AsciiSPrint (DiagBuf, DiagCap, "OOM reading VNDRBOOT header"); return FALSE; }
  if (!NxUfsRead4k (4U, VbStart, 2U, Hdr) || CompareMem (Hdr, "VNDRBOOT", 8) != 0) {
    FreePages (Hdr, EFI_SIZE_TO_PAGES (8192U)); NxUfsAbortCleanup ();
    AsciiSPrint (DiagBuf, DiagCap, "vendor_boot_a missing VNDRBOOT header");
    return FALSE;
  }
  UINT32 PageSz = ReadUnaligned32 ((CONST UINT32 *)(Hdr + 12));
  UINT32 HdrSz  = ReadUnaligned32 ((CONST UINT32 *)(Hdr + 8 + 20 + 2048 + 4 + 16));
  if (PageSz == 0U) PageSz = 4096U;
  if (PageSz < 2048U || PageSz > 65536U || (PageSz & (PageSz - 1U)) != 0U || HdrSz > 65536U) {
    FreePages (Hdr, EFI_SIZE_TO_PAGES (8192U)); NxUfsAbortCleanup ();
    AsciiSPrint (DiagBuf, DiagCap, "VNDRBOOT bad geometry (page=%u hdr=%u)", PageSz, HdrSz);
    return FALSE;
  }
  UINT32 RamLbaOff = ((HdrSz + PageSz - 1U) & ~(PageSz - 1U)) / 4096U;
  if (RamLbaOff == 0U) RamLbaOff = 1U;
  if (RamLbaOff > (VbEnd - VbStart)) {
    FreePages (Hdr, EFI_SIZE_TO_PAGES (8192U)); NxUfsAbortCleanup ();
    AsciiSPrint (DiagBuf, DiagCap, "VNDRBOOT XNUP offset +%u exceeds vendor_boot_a", RamLbaOff);
    return FALSE;
  }
  if (RamLbaOff != 1U && !NxUfsRead4k (4U, VbStart + RamLbaOff, 1U, Hdr + 4096U)) {
    FreePages (Hdr, EFI_SIZE_TO_PAGES (8192U)); NxUfsAbortCleanup ();
    AsciiSPrint (DiagBuf, DiagCap, "XNUP header read fail @ LBA +%u", RamLbaOff);
    return FALSE;
  }
  XNU_PAYLOAD_HEADER *Xh = (XNU_PAYLOAD_HEADER *)(Hdr + 4096U);
  UINT32 XMagic = Xh->Magic, XSize = Xh->Size;
  FreePages (Hdr, EFI_SIZE_TO_PAGES (8192U));
  if (XMagic != XNU_PAYLOAD_MAGIC || XSize == 0 || XSize > XNU_PAYLOAD_MAX_SIZE - 8U) {
    NxUfsAbortCleanup (); AsciiSPrint (DiagBuf, DiagCap, "Slot A XNUP invalid (magic=%08X, sz=%u)", XMagic, XSize); return FALSE;
  }

  *XnupSizeOut = XSize;
  if (!LoadFullPayload) {
    NxUfsAbortCleanup ();
    AsciiSPrint (DiagBuf, DiagCap, "HakiOS XNU  \xB7  vendor_boot_a (%u MB)", (XSize + 524288U) / 1048576U);
    LogRaw ("[DualBoot-v10] UFS precheck OK: vendor_boot_a LBA %lu+%u XNUP %u B\r\n", VbStart, RamLbaOff, XSize);
    return TRUE;
  }

  UINT64 TotalBytes = 8ULL + (UINT64)XSize;
  UINT64 TotalBlks  = (TotalBytes + 4095ULL) / 4096ULL;
  if (VbStart + RamLbaOff + TotalBlks - 1ULL > VbEnd) {
    NxUfsAbortCleanup ();
    AsciiSPrint (DiagBuf, DiagCap, "XNUP payload (%lu blks) exceeds vendor_boot_a", TotalBlks);
    return FALSE;
  }
  UINT64 CurLba     = VbStart + RamLbaOff;
  UINT8  *Dst       = (UINT8 *)(UINTN)XNU_PAYLOAD_BASE;
  UINT64 Rem        = TotalBlks;
  UINT32 LastPct    = 999U;

  while (Rem > 0) {
    UINT32 Take = (Rem > 64ULL) ? 64U : (UINT32)Rem;
    if (!NxUfsRead4k (4U, CurLba, Take, Dst)) {
      NxUfsAbortCleanup (); AsciiSPrint (DiagBuf, DiagCap, "UFS LUN4 read err @ blk +%lu/%lu", TotalBlks - Rem, TotalBlks); return FALSE;
    }
    Dst += (UINTN)Take * 4096U; CurLba += Take; Rem -= Take;
    if (UiCtx != NULL && TotalBlks > 0) {
      UINT32 Pct = (UINT32)(((TotalBlks - Rem) * 100ULL) / TotalBlks);
      if (LastPct == 999U || Pct >= LastPct + 2U || Rem == 0) {
        CHAR8 Prog[96];
        AsciiSPrint (Prog, sizeof (Prog), "Loading iOS 26.6.2 from UFS...  %u%%", Pct);
        VisorUiUpdateStatus (UiCtx, VISOR_PAGE_MAIN, 1, -1, 0, Prog, (INT32)Pct);
        LastPct = Pct;
      }
    }
  }

  NxUfsRestore ();
  UINTN ZeroTail = MIN ((UINTN)64, (UINTN)(XNU_PAYLOAD_MAX_SIZE - TotalBytes));
  if (ZeroTail > 0) ZeroMem ((UINT8 *)(UINTN)XNU_PAYLOAD_BASE + TotalBytes, ZeroTail);
  WriteBackInvalidateDataCacheRange ((VOID *)(UINTN)XNU_PAYLOAD_BASE,
                                     ALIGN_VALUE ((UINTN)TotalBytes + ZeroTail, 64));
  UINT8 XnupDigest[32];
  CHAR8 XnupSha16[20];
  UINT64 HashLen = (TotalBytes < 4096ULL) ? TotalBytes : 4096ULL;
  DualBootSha256Ro ((CONST UINT8 *)(UINTN)XNU_PAYLOAD_BASE, HashLen, XnupDigest);
  DualBootFormatHexBytesLower (XnupDigest, 8U, XnupSha16, (UINT32)sizeof (XnupSha16));
  LogRaw ("[DualBoot-v10] Loaded %u B XNUP (hdr_sha=%a) & restored UFSHCI OK!\r\n", (UINT32)TotalBytes, XnupSha16);
  return TRUE;
}

/* ========================================================================= */
/* NX789J Hardware Reboot Modes (Verified from stock qcom-reboot-reason.ko   */
/* & qcom-dload-mode.ko disassembly):                                        */
/*   - Recovery: PMK8550 SDAM 0x71:0x48 bits<1:7> = 0x01 + PSCI cold reset   */
/*   - Fastboot: PMK8550 SDAM 0x71:0x48 bits<1:7> = 0x02 + PSCI cold reset   */
/*   - Reboot:   PMK8550 SDAM 0x71:0x48 bits<1:7> = 0x00 + PSCI cold reset   */
/*   - EDL 9008: SCM set_download_mode(1) + PSCI_SYSTEM_RESET2 warm reset    */
/* ========================================================================= */

#define PSCI_SYSTEM_RESET_COLD  0x84000009ULL
#define SPMI_ARB_CORE           0x0C400000ULL
#define SPMI_ARB_CFG            0x0C42D000ULL
#define SPMI_ARB_OBS            0x0C440000ULL
#define SPMI_ARB_CHNLS          0x0C500000ULL
#define PPID_PMK8550_SDAM71     0x0071U
#define SDAM71_RESTART_REG      0x48U
#define PPID_PMK8550_PON_HLOS   0x0013U
#define PPID_PM8550_GPIO6       0x018DU
#define PPID_PMIH010X_CHGR      0x0726U

STATIC BOOLEAN mSpmiRoProbed;
STATIC BOOLEAN mChgrApidFound;
STATIC BOOLEAN mKeyApidsFound;
STATIC UINT16  mChgrApid;
STATIC UINT16  mPonApid;
STATIC UINT16  mVolUpApid;

STATIC BOOLEAN SpmiRoFindApid (UINT16 Ppid, BOOLEAN PreferOwner0, OUT UINT16 *ApidOut) {
  UINT32 Ver = NxRd (SPMI_ARB_CORE);
  UINT32 Cnt = NxRd (SPMI_ARB_CORE + 4ULL) & 0x7FFU;
  if (Ver < 0x70000000U || Ver >= 0x80000000U || Cnt == 0U || Cnt > 1024U) return FALSE;
  UINT32 Found = 0xFFFFFFFFU;
  for (UINT32 i = 0; i < Cnt; i++) {
    UINT32 Map = NxRd (SPMI_ARB_CORE + 0x2000ULL + 4ULL * i);
    if (Map == 0U || (((Map >> 8) & 0xFFFU) != Ppid)) continue;
    UINT32 Owner = NxRd (SPMI_ARB_CFG + 4ULL * i) & 7U;
    if (PreferOwner0 && Owner == 0U) { *ApidOut = (UINT16)i; return TRUE; }
    if (Found == 0xFFFFFFFFU) Found = i;
    if (!PreferOwner0) { *ApidOut = (UINT16)i; return TRUE; }
  }
  if (Found != 0xFFFFFFFFU) { *ApidOut = (UINT16)Found; return TRUE; }
  return FALSE;
}

/* Strictly read-only 1-byte SPMI v7 observer read (EXT_READL only, zero PMIC writes) */
STATIC BOOLEAN SpmiObserverReadByteRo (UINT16 Apid, UINT8 RegOff, OUT UINT8 *ValOut) {
  if (Apid >= 1024U || ValOut == NULL) return FALSE;
  UINT64 Ch = SPMI_ARB_OBS + 0x20ULL * (UINT64)Apid;
  NxWr (Ch + 0x00ULL, (1U << 27) | ((UINT32)RegOff << 4));
  for (UINT32 s = 0; s < 1500U; s++) {
    UINT32 St = NxRd (Ch + 0x08ULL);
    if ((St & 1U) != 0U) {
      if ((St & 0xEU) != 0U) return FALSE;
      *ValOut = (UINT8)NxRd (Ch + 0x18ULL);
      return TRUE;
    }
    gBS->Stall (1);
  }
  return FALSE;
}

STATIC VOID ProbeSpmiObserverRo (VOID) {
  if (mSpmiRoProbed) return;
  mSpmiRoProbed = TRUE;
  if (!NxEnsureMmioMapped (SPMI_ARB_CORE, 0x3000ULL) ||
      !NxEnsureMmioMapped (SPMI_ARB_CFG,  0x4000ULL) ||
      !NxEnsureMmioMapped (SPMI_ARB_OBS,  0x80000ULL)) {
    return;
  }
  mChgrApidFound = SpmiRoFindApid (PPID_PMIH010X_CHGR, FALSE, &mChgrApid);
  BOOLEAN HasPon = SpmiRoFindApid (PPID_PMK8550_PON_HLOS, TRUE, &mPonApid);
  BOOLEAN HasUp  = SpmiRoFindApid (PPID_PM8550_GPIO6, TRUE, &mVolUpApid);
  mKeyApidsFound = HasPon && HasUp;
}

STATIC BOOLEAN ReadChgrStateRo (OUT UINT8 *StateOut) {
  if (!mChgrApidFound || StateOut == NULL) return FALSE;
  UINT8 Raw = 0U;
  if (!SpmiObserverReadByteRo (mChgrApid, 0x06U, &Raw)) return FALSE;
  *StateOut = Raw & 0x07U;
  return TRUE;
}

STATIC BOOLEAN ReadRawVolKeysRo (OUT BOOLEAN *VolDownHeld, OUT BOOLEAN *VolUpHeld) {
  if (VolDownHeld) *VolDownHeld = FALSE;
  if (VolUpHeld)   *VolUpHeld   = FALSE;
  if (!mKeyApidsFound) return FALSE;
  UINT8 Pon = 0U, Gpio = 0xFFU;
  if (!SpmiObserverReadByteRo (mPonApid, 0x10U, &Pon) ||
      !SpmiObserverReadByteRo (mVolUpApid, 0x10U, &Gpio)) {
    return FALSE;
  }
  if (VolDownHeld) *VolDownHeld = ((Pon & 0x40U) != 0U);
  if (VolUpHeld)   *VolUpHeld   = ((Gpio & 0x01U) == 0U);
  return TRUE;
}

STATIC BOOLEAN ReadSmemBatteryInfo (OUT INT32 *SocOut, OUT INT32 *MvOut) {
  if (SocOut) *SocOut = -1;
  if (MvOut)  *MvOut  = -1;
  NX_EFI_SMEM_PROTOCOL *Smem = NULL;
  if (EFI_ERROR (gBS->LocateProtocol (&mEfiSmemProtocolGuid, NULL, (VOID **)&Smem)) ||
      Smem == NULL || Smem->GetFunc == NULL) {
    return FALSE;
  }
  UINT32 Size = 0U;
  VOID  *Ptr  = NULL;
  EFI_STATUS St = Smem->GetFunc ((INT32)DUALBOOT_SMEM_BATT_ITEM, &Size, &Ptr);
  if (EFI_ERROR (St) || Ptr == NULL || Size < 28U) {
    return FALSE;
  }
  UINT64 Pa = (UINT64)(UINTN)Ptr;
  if (Pa < DUALBOOT_SMEM_BASE || Pa + sizeof (DUALBOOT_SMEM_BATT_INFO) > DUALBOOT_SMEM_END ||
      !NxPaMapped (Pa)) {
    return FALSE;
  }
  DUALBOOT_SMEM_BATT_INFO Info;
  CopyMem (&Info, Ptr, sizeof (Info));
  return DualBootExtractSmemBattery (&Info, Size, SocOut, MvOut);
}

STATIC BOOLEAN WriteQcomRestartReason (UINT8 Reason) {
  if (!NxEnsureMmioMapped (SPMI_ARB_CORE, 0x3000ULL) ||
      !NxEnsureMmioMapped (SPMI_ARB_CFG,  0x4000ULL) ||
      !NxEnsureMmioMapped (SPMI_ARB_OBS,  0x8000ULL)) {
    LogRaw ("[DualBoot-v10] SPMI arbiter MMIO map failed\r\n");
    return FALSE;
  }

  UINT32 Apid = 0xFFFFFFFFU;
  for (UINT32 i = 0; i < 1024U; i++) {
    UINT32 Map = NxRd (SPMI_ARB_CORE + 0x2000ULL + 4ULL * i);
    if (((Map >> 8) & 0xFFFU) == PPID_PMK8550_SDAM71) {
      UINT32 Owner = NxRd (SPMI_ARB_CFG + 4ULL * i) & 7U;
      if (Owner == 0U) { Apid = i; break; }
      if (Apid == 0xFFFFFFFFU) Apid = i;
    }
  }
  if (Apid == 0xFFFFFFFFU) {
    LogRaw ("[DualBoot-v10] SDAM 0x71 APID not found\r\n");
    return FALSE;
  }

  UINT64 ObsCh = SPMI_ARB_OBS + 0x20ULL * Apid;
  UINT64 WrCh  = SPMI_ARB_CHNLS + 0x1000ULL * Apid;
  if (!NxEnsureMmioMapped (WrCh, 0x1000ULL)) {
    LogRaw ("[DualBoot-v10] SDAM 0x71 write channel map failed\r\n");
    return FALSE;
  }

  /* Read current byte at SDAM71:0x48 via Observer */
  UINT8 OldVal = 0U;
  NxWr (ObsCh + 0x00ULL, (1U << 27) | ((UINT32)SDAM71_RESTART_REG << 4));
  for (UINT32 s = 0; s < 2000U; s++) {
    UINT32 St = NxRd (ObsCh + 0x08ULL);
    if ((St & 1U) != 0U) {
      if ((St & 0xEU) == 0U) OldVal = (UINT8)NxRd (ObsCh + 0x18ULL);
      break;
    }
    gBS->Stall (1);
  }

  /* sm8750-nx789j.dtb restart@48: bits = <1 7> */
  UINT8 NewVal = (UINT8)((OldVal & 0x01U) | ((Reason & 0x7FU) << 1));
  NxWr (WrCh + 0x10ULL, (UINT32)NewVal);
  NxWr (WrCh + 0x00ULL, (0U << 27) | ((UINT32)SDAM71_RESTART_REG << 4));
  BOOLEAN Ok = FALSE;
  for (UINT32 s = 0; s < 2000U; s++) {
    UINT32 St = NxRd (WrCh + 0x08ULL);
    if ((St & 1U) != 0U) {
      Ok = ((St & 0xEU) == 0U);
      break;
    }
    gBS->Stall (1);
  }

  /* Readback check */
  UINT8 RbVal = 0xFFU;
  NxWr (ObsCh + 0x00ULL, (1U << 27) | ((UINT32)SDAM71_RESTART_REG << 4));
  for (UINT32 s = 0; s < 2000U; s++) {
    UINT32 St = NxRd (ObsCh + 0x08ULL);
    if ((St & 1U) != 0U) {
      if ((St & 0xEU) == 0U) RbVal = (UINT8)NxRd (ObsCh + 0x18ULL);
      break;
    }
    gBS->Stall (1);
  }
  LogRaw ("[DualBoot-v10] SDAM71:0x48 apid=%u reason=0x%02x (%02x -> %02x, rb=%02x, ok=%u)\r\n",
          Apid, Reason, OldVal, NewVal, RbVal, Ok ? 1 : 0);
  return Ok;
}

STATIC VOID DualBootToMode (UINT8 RestartReason) {
  (VOID)WriteQcomRestartReason (RestartReason);
  ClearDloadAndSdi ();
  gBS->Stall (40000);
  (VOID)HvcCall3 (PSCI_SYSTEM_RESET_COLD, 0ULL, 0ULL);
  gRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);
  for (;;) {}
}

STATIC VOID DualBootToEdl (VOID) {
  /* Exact sequence verified from stock qcom-scm.ko + qcom-dload-mode.ko + DT qcom,dload-mode:
   *   1. Clear SDAM71:0x48 restart reason so ABL doesn't override with recovery/fastboot
   *   2. Disable SDI (scm_base | 0x0109, 2, 1, 0)
   *   3. Write QCOM_DOWNLOAD_EDL (1) to TCSR_BOOT_MISC_DETECT (0x01FD9000) via QCOM_SCM_IO_WRITEL (0x0502)
   *      (with fallback to legacy 0x0110 if 0x0502 fails)
   *   4. Warm reset via HVC PSCI_SYSTEM_RESET2 (0xC4000012) */
  (VOID)WriteQcomRestartReason (0x00U);
  UINT64 r0_64 = 0, r1_64 = 0, r0_32 = 0, r1_32 = 0, scm_base;
  r0_64 = SmcCall4 (0xC2000106ULL, 1ULL, 0x02000601ULL, 0ULL, &r1_64);
  r0_32 = SmcCall4 (0x82000106ULL, 1ULL, 0x02000601ULL, 0ULL, &r1_32);
  if (r0_64 == 0ULL && r1_64 == 1ULL)      scm_base = 0xC2000000ULL;
  else if (r0_32 == 0ULL && r1_32 == 1ULL) scm_base = 0x82000000ULL;
  else                                     scm_base = 0xC2000000ULL;

  (VOID)SmcCall4 (scm_base | 0x0109ULL, 2ULL, 1ULL, 0ULL, NULL);
  UINT64 R0 = SmcCall4 (scm_base | 0x0502ULL, 2ULL, 0x01FD9000ULL, 1ULL, NULL);
  if (R0 != 0ULL) {
    R0 = SmcCall4 (scm_base | 0x0110ULL, 2ULL, 1ULL, 0ULL, NULL);
  }
  LogRaw ("[DualBoot-v10] Entering EDL 9008 (scm=%lx tcsr_wr_r0=%lx)...\r\n", scm_base, R0);
  gBS->Stall (40000);
  (VOID)HvcCall3 (PSCI_SYSTEM_RESET2, 0ULL, 0ULL);
  (VOID)HvcCall3 (PSCI_SYSTEM_RESET_COLD, 0ULL, 0ULL);
  gRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);
  for (;;) {}
}

STATIC VOID VerifyLowDmaHeadroom (VOID) {
  EFI_PHYSICAL_ADDRESS ProbeAddr = 0xFFFFFFFFULL;
  CONST UINTN LowDmaPages = (UINTN)(0x8000000ULL >> EFI_PAGE_SHIFT); /* 128 MiB */
  EFI_STATUS ProbeSt = gBS->AllocatePages (AllocateMaxAddress, EfiLoaderData, LowDmaPages, &ProbeAddr);
  if (!EFI_ERROR (ProbeSt)) {
    gBS->FreePages (ProbeAddr, LowDmaPages);
    LogRaw ("[DualBoot-v10] Pre-handoff 128 MiB <4G lowdma self-test: PASS (pa=0x%lx)\r\n", ProbeAddr);
  } else {
    LogRaw ("[DualBoot-v10] WARNING: Pre-handoff 128 MiB <4G lowdma self-test FAILED (%r)!\r\n", ProbeSt);
  }
}

/* ========================================================================= */
/* DualBoot v10: In-Place Direct ARM64 Linux Boot for Android 15 (< 1s)      */
/* Strictly follows Linux Documentation/arch/arm64/booting.rst with full     */
/* pre-jump MemoryMap / FDT / ARM64 Kernel / GICv3 / EL1 self-verification.  */
/* ========================================================================= */

STATIC BOOLEAN DualBootRangeMapped (UINT64 Base, UINT64 Size) {
  if (Size == 0ULL || Base > (~0ULL - Size)) return FALSE;
  UINT64 End = Base + Size;
  if (!NxPaMapped (Base) || !NxPaMapped (End - 1ULL)) return FALSE;
  for (UINT64 Cur = (Base & ~0x1FFFFFULL) + 0x200000ULL; Cur < End; Cur += 0x200000ULL) {
    if (!NxPaMapped (Cur)) return FALSE;
  }
  return TRUE;
}

STATIC UINT64 FindCurrentCpuGicrBase (VOID) {
  if (!NxPaMapped (DUALBOOT_GICR_BASE)) return 0ULL;
  UINT64 Mpidr  = READ_SYSREG (MPIDR_EL1);
  UINT32 CpuAff = (UINT32)((Mpidr & 0x00FFFFFFULL) | ((Mpidr >> 8) & 0xFF000000ULL));
  UINT64 Base   = DUALBOOT_GICR_BASE;
  for (UINT32 i = 0; i < 16U; i++) {
    if (!NxPaMapped (Base) || !NxPaMapped (Base + 0x10000ULL)) break;
    UINT64 Typer = *(volatile UINT64 *)(UINTN)(Base + 0x08ULL);
    UINT32 Aff   = (UINT32)(Typer >> 32);
    if (Aff == CpuAff) return Base;
    if ((Typer & (1ULL << 4)) != 0ULL) break; /* GICR_TYPER.Last */
    Base += ((Typer & (1ULL << 1)) != 0ULL) ? 0x40000ULL : 0x20000ULL;
  }
  return 0ULL;
}

STATIC VOID ReadFdtInitrdRange (IN CONST VOID *Fdt, OUT UINT64 *StartOut, OUT UINT64 *EndOut) {
  *StartOut = 0ULL;
  *EndOut   = 0ULL;
  if (Fdt == NULL || FdtCheckHeader (Fdt) != 0) return;
  INT32 Chosen = FdtPathOffset (Fdt, "/chosen");
  if (Chosen < 0) return;
  INT32 LenS = 0, LenE = 0;
  CONST VOID *PropS = FdtGetProp (Fdt, Chosen, "linux,initrd-start", &LenS);
  CONST VOID *PropE = FdtGetProp (Fdt, Chosen, "linux,initrd-end", &LenE);
  if (PropS == NULL || PropE == NULL) return;
  UINT64 S = 0ULL, E = 0ULL;
  if (LenS == 8)      S = SwapBytes64 (ReadUnaligned64 ((CONST UINT64 *)PropS));
  else if (LenS == 4) S = (UINT64)SwapBytes32 (ReadUnaligned32 ((CONST UINT32 *)PropS));
  else return;
  if (LenE == 8)      E = SwapBytes64 (ReadUnaligned64 ((CONST UINT64 *)PropE));
  else if (LenE == 4) E = (UINT64)SwapBytes32 (ReadUnaligned32 ((CONST UINT32 *)PropE));
  else return;
  if (E > S) {
    *StartOut = S;
    *EndOut   = E;
  }
}

STATIC CHAR8 DetectSlotFromFdtAndBootconfig (IN CONST DUALBOOT_HANDOFF *H) {
  if (H == NULL || !DualBootRangeMapped (H->FdtPa, H->FdtTotalSize)) return '?';
  CONST VOID *Fdt = (CONST VOID *)(UINTN)H->FdtPa;
  if (FdtCheckHeader (Fdt) != 0) return '?';
  INT32 Chosen = FdtPathOffset (Fdt, "/chosen");
  if (Chosen >= 0) {
    INT32 BaLen = 0;
    CONST VOID *Ba = FdtGetProp (Fdt, Chosen, "bootargs", &BaLen);
    if (Ba != NULL && BaLen > 0) {
      CHAR8 S = DualBootParseSlotFromText ((CONST UINT8 *)Ba, (UINT64)BaLen);
      if (S != '?') return S;
    }
  }
  UINT64 IStart = 0ULL, IEnd = 0ULL;
  ReadFdtInitrdRange (Fdt, &IStart, &IEnd);
  if (IEnd > IStart && IStart >= 0x80000000ULL && IEnd <= 0x100000000ULL &&
      (IEnd - IStart) >= 24ULL && (IEnd - IStart) <= 0x10000000ULL &&
      DualBootRangeMapped (IEnd - 65536ULL > IStart ? IEnd - 65536ULL : IStart,
                           IEnd - (IEnd - 65536ULL > IStart ? IEnd - 65536ULL : IStart))) {
    UINT64 Total = IEnd - IStart;
    for (UINT64 Back = 20ULL; Back <= 36ULL && Back <= Total; Back += 4ULL) {
      CONST UINT8 *Cand = (CONST UINT8 *)(UINTN)(IEnd - Back);
      if (CompareMem (Cand + 8, "#BOOTCONFIG\n", 12) == 0) {
        UINT32 Sz = DualBootReadLe32 (Cand);
        if (Sz > 0U && Sz <= 65536U && (UINT64)Sz <= (UINT64)((UINTN)Cand - (UINTN)IStart)) {
          return DualBootParseSlotFromText (Cand - Sz, (UINT64)Sz);
        }
        break;
      }
    }
  }
  return '?';
}

STATIC VOID DualBootToAndroidDirect (IN OUT VISOR_UI_CTX *Ui) {
  CONST CHAR8      *Err          = "unknown";
  DUALBOOT_HANDOFF  Handoff;
  UINT64            SrcPa        = 0ULL;
  UINT64            CopyBytes    = 0ULL;
  UINT64            InitrdStart  = 0ULL;
  UINT64            InitrdEnd    = 0ULL;
  UINT64            KernFlags    = 0ULL;
  UINT64            KernImgSize  = 0ULL;
  UINT32            FdtVer       = 0U;
  UINT32            MapDescCnt   = 0U;
  UINT64            CurEl        = READ_SYSREG (CurrentEL);
  UINT64            SctlrEl1     = READ_SYSREG (SCTLR_EL1);
  UINT64            LiveSp       = 0ULL;
  UINT64            SelfAddr     = (UINT64)(UINTN)&DualBootDirectEnterAsm;

  __asm__ volatile ("mov %0, sp" : "=r" (LiveSp));
  ZeroMem (&Handoff, sizeof (Handoff));

  if (CurEl != 4ULL) {
    Err = "not EL1";
    goto Fallback;
  }
  if ((SctlrEl1 & (1ULL << 25)) != 0ULL) {
    Err = "SCTLR_EL1.EE big-endian";
    goto Fallback;
  }
  if (gImageHandle == NULL) {
    Err = "null gImageHandle";
    goto Fallback;
  }
  if (!NxPaMapped (DUALBOOT_HANDOFF_PA)) {
    Err = "handoff page unmapped";
    goto Fallback;
  }

  CopyMem (&Handoff, (CONST VOID *)(UINTN)DUALBOOT_HANDOFF_PA, sizeof (Handoff));
  if (!DualBootValidateHandoffHeader (&Handoff, &SrcPa, &CopyBytes, &Err)) {
    goto Fallback;
  }
  if (!DualBootRangeMapped (Handoff.FdtPa, Handoff.FdtTotalSize)) {
    Err = "FDT range unmapped";
    goto Fallback;
  }
  if (!DualBootRangeMapped (SrcPa, CopyBytes)) {
    Err = "Android kernel src unmapped";
    goto Fallback;
  }
  if (!DualBootRangeMapped (DUALBOOT_ANDROID_TARGET_PA, Handoff.AndroidImageSize)) {
    Err = "Android kernel dst unmapped";
    goto Fallback;
  }
  if (!DualBootRangeMapped (DUALBOOT_DIRECT_TRAMP_PA, DUALBOOT_DIRECT_TRAMP_SIZE)) {
    Err = "trampoline page unmapped";
    goto Fallback;
  }
  if (DualBootRangesOverlap (SelfAddr, 0x2000ULL, DUALBOOT_ANDROID_TARGET_PA,
                             DUALBOOT_KERNEL_WIN_END - DUALBOOT_ANDROID_TARGET_PA) ||
      DualBootRangesOverlap (SelfAddr, 0x2000ULL, DUALBOOT_DIRECT_TRAMP_PA,
                             DUALBOOT_DIRECT_TRAMP_SIZE)) {
    Err = "entry code overlaps target";
    goto Fallback;
  }

  /* Strict v10 FDT binary structure + /chosen & memory node verification */
  CONST UINT8 *FdtBytes = (CONST UINT8 *)(UINTN)Handoff.FdtPa;
  if (!DualBootValidateFdtBlob (FdtBytes, Handoff.FdtTotalSize, &FdtVer, &Err)) {
    goto Fallback;
  }
  if (FdtPathOffset (FdtBytes, "/chosen") < 0) {
    Err = "FDT missing /chosen";
    goto Fallback;
  }
  if (FdtNodeOffsetByPropValue (FdtBytes, -1, "device_type", "memory", 7) < 0) {
    Err = "FDT missing memory node";
    goto Fallback;
  }

  /* Strict v10 64-byte ARM64 Linux Image header verification (booting.rst) */
  CONST UINT8 *KernHdr = (CONST UINT8 *)(UINTN)SrcPa;
  if (!DualBootValidateArm64KernelHeader (KernHdr, &Handoff, DUALBOOT_ANDROID_TARGET_PA,
                                          &KernFlags, &KernImgSize, &Err)) {
    goto Fallback;
  }

  UINT32 FdtMagicBe   = DualBootReadBe32 (FdtBytes);
  UINT32 FdtHdrSizeBe = DualBootReadBe32 (FdtBytes + 4);
  UINT32 KernMagic    = DualBootReadLe32 (KernHdr + 0x38);
  UINT64 KernTextOff  = DualBootReadLe64 (KernHdr + 0x08);
  ReadFdtInitrdRange (FdtBytes, &InitrdStart, &InitrdEnd);

  if (!DualBootValidateLiveTargets (&Handoff, FdtMagicBe, FdtHdrSizeBe,
                                    KernMagic, KernTextOff, KernImgSize,
                                    InitrdStart, InitrdEnd, &Err)) {
    goto Fallback;
  }
  if (InitrdEnd > InitrdStart && !DualBootRangeMapped (InitrdStart, InitrdEnd - InitrdStart)) {
    Err = "initrd range unmapped";
    goto Fallback;
  }

  /* Verify GICv3 Distributor & current-CPU Redistributor are reachable before committing */
  UINT64 GicdBase = NxPaMapped (DUALBOOT_GICD_BASE) ? DUALBOOT_GICD_BASE : 0ULL;
  if (GicdBase == 0ULL || (*(volatile UINT32 *)(UINTN)(GicdBase + 4ULL) == 0xFFFFFFFFU)) {
    Err = "GICv3 Distributor invalid";
    goto Fallback;
  }
  UINT64 GicrBase = FindCurrentCpuGicrBase ();
  if (GicrBase == 0ULL) {
    Err = "GICv3 Redistributor affinity mismatch";
    goto Fallback;
  }

  /* Pre-quiesce UEFI MemoryMap self-verification (catches Runtime/MMIO overlaps before UI teardown) */
  {
    UINTN                  PreSize = 0, PreKey = 0, PreDescSz = 0;
    UINT32                 PreDescVer = 0;
    EFI_STATUS             PreSt = gBS->GetMemoryMap (&PreSize, NULL, &PreKey, &PreDescSz, &PreDescVer);
    if (PreSt != EFI_BUFFER_TOO_SMALL || PreDescSz < sizeof (DUALBOOT_MEM_DESC)) {
      Err = "precheck GetMemoryMap probe fail";
      goto Fallback;
    }
    UINTN PreCap = PreSize + 16U * PreDescSz;
    UINT8 *PreBuf = (UINT8 *)AllocatePool (PreCap);
    if (PreBuf == NULL) {
      Err = "precheck GetMemoryMap OOM";
      goto Fallback;
    }
    PreSize = PreCap;
    PreSt = gBS->GetMemoryMap (&PreSize, (EFI_MEMORY_DESCRIPTOR *)PreBuf, &PreKey, &PreDescSz, &PreDescVer);
    BOOLEAN MapOk = (!EFI_ERROR (PreSt)) &&
                    DualBootValidateMemoryMap (PreBuf, (UINT64)PreSize, (UINT64)PreDescSz,
                                               DUALBOOT_ANDROID_TARGET_PA, Handoff.AndroidImageSize,
                                               SrcPa, CopyBytes,
                                               Handoff.FdtPa, Handoff.FdtTotalSize,
                                               InitrdStart, InitrdEnd,
                                               DUALBOOT_DIRECT_TRAMP_PA, SelfAddr, LiveSp,
                                               &MapDescCnt, &Err);
    FreePool (PreBuf);
    if (!MapOk) {
      goto Fallback;
    }
  }

  UINT8 HdrPair[128];
  UINT8 HdrDigest[32];
  CHAR8 HdrSha16[20];
  CopyMem (HdrPair, &Handoff, 64);
  CopyMem (HdrPair + 64, KernHdr, 64);
  DualBootSha256Ro (HdrPair, sizeof (HdrPair), HdrDigest);
  DualBootFormatHexBytesLower (HdrDigest, 8U, HdrSha16, (UINT32)sizeof (HdrSha16));

  LogRaw ("[DualBoot-v10] Pre-jump verify PASS: el=1 ee=0 mmap=%u fdt=v%u(%luB) kern=ARM64(flags=0x%lx,img=0x%lx) initrd=%luMB gicd=0x%lx gicr=0x%lx sp=0x%lx hdr_sha=%a\r\n",
          MapDescCnt, FdtVer, Handoff.FdtTotalSize, KernFlags, KernImgSize,
          (InitrdEnd > InitrdStart) ? ((InitrdEnd - InitrdStart) / 1048576ULL) : 0ULL,
          GicdBase, GicrBase, LiveSp, HdrSha16);

  /* Quiesce all menu peripherals & release all UEFI temporary allocations cleanly */
  NxTouchDeinit ();
  VisorUiDeinit (Ui, TRUE);
  NxUfsRestore ();
  NxSmmuRestoreSid60 ();
  NxUfsFreeDma ();

  DUALBOOT_DIRECT_ARGS Args;
  Args.DstPa        = DUALBOOT_ANDROID_TARGET_PA;
  Args.SrcPa        = SrcPa;
  Args.CopyBytes    = Handoff.AndroidBytes;
  Args.ImageSize    = Handoff.AndroidImageSize;
  Args.FdtPa        = Handoff.FdtPa;
  Args.FdtTotalSize = Handoff.FdtTotalSize;
  Args.TrampolinePa = DUALBOOT_DIRECT_TRAMP_PA;
  Args.GicdBase     = GicdBase;
  Args.GicrBase     = GicrBase;
  Args.HandoffPa    = DUALBOOT_HANDOFF_PA;

  LogRaw ("[DualBoot-v10] Direct Android handoff: src=0x%lx->0x%lx copy=%lu span=0x%lx fdt=0x%lx tramp=0x%lx\r\n",
          Args.SrcPa, Args.DstPa, Args.CopyBytes, Args.ImageSize,
          Args.FdtPa, Args.TrampolinePa);

  /* Standard UEFI ExitBootServices() retry loop (zero logging/allocations between GetMemoryMap & EBS) */
  UINTN                  MapSize  = 0;
  UINTN                  MapKey   = 0;
  UINTN                  DescSize = 0;
  UINT32                 DescVer  = 0;
  EFI_MEMORY_DESCRIPTOR *Map      = NULL;
  UINTN                  Capacity = 0;
  EFI_STATUS             St;

  St = gBS->GetMemoryMap (&MapSize, NULL, &MapKey, &DescSize, &DescVer);
  if (St != EFI_BUFFER_TOO_SMALL || DescSize == 0) {
    LogRaw ("[DualBoot-v10] GetMemoryMap probe failed (%r); falling back\r\n", St);
    DualBootToAndroidFallback ("getmemmap-probe-fail", TRUE);
  }
  Capacity = MapSize + 16U * DescSize;
  Map = (EFI_MEMORY_DESCRIPTOR *)AllocatePool (Capacity);
  if (Map == NULL) {
    LogRaw ("[DualBoot-v10] OOM for ExitBootServices map; falling back\r\n");
    DualBootToAndroidFallback ("ebs-map-oom", TRUE);
  }

  for (UINTN Attempt = 0; Attempt < 5U; Attempt++) {
    MapSize = Capacity;
    St = gBS->GetMemoryMap (&MapSize, Map, &MapKey, &DescSize, &DescVer);
    if (St == EFI_BUFFER_TOO_SMALL) {
      FreePool (Map);
      Capacity = MapSize + 16U * DescSize;
      Map = (EFI_MEMORY_DESCRIPTOR *)AllocatePool (Capacity);
      if (Map == NULL) break;
      continue;
    }
    if (EFI_ERROR (St)) break;
    /* Final zero-alloc in-memory sanity check right before ExitBootServices() */
    if (!DualBootValidateMemoryMap ((CONST UINT8 *)Map, (UINT64)MapSize, (UINT64)DescSize,
                                    Args.DstPa, Args.ImageSize, Args.SrcPa, CopyBytes,
                                    Args.FdtPa, Args.FdtTotalSize, InitrdStart, InitrdEnd,
                                    Args.TrampolinePa, SelfAddr, LiveSp, NULL, &Err)) {
      St = EFI_SECURITY_VIOLATION;
      break;
    }
    St = gBS->ExitBootServices (gImageHandle, MapKey);
    if (!EFI_ERROR (St)) {
      /* Point of no return: BootServices terminated; execute EL1 ARM64 Linux handoff */
      DualBootDirectEnterAsm (&Args);
      for (;;) {}
    }
    if (St != EFI_INVALID_PARAMETER) break;
  }

  if (gST != NULL && gST->BootServices != NULL) {
    if (Map != NULL) FreePool (Map);
    LogRaw ("[DualBoot-v10] ExitBootServices failed (%r, err=%a); falling back\r\n", St, Err);
  }
  DualBootToAndroidFallback ("ebs-fail", FALSE);

Fallback:
  LogRaw ("[DualBoot-v10] Direct Android precheck failed (%a); falling back to warm reboot\r\n", Err);
  NxTouchDeinit ();
  VisorUiDeinit (Ui, FALSE);
  NxUfsRestore ();
  NxSmmuRestoreSid60 ();
  NxUfsFreeDma ();
  DualBootToAndroidFallback (Err, TRUE);
}

STATIC BOOLEAN DualBootToIos (IN OUT VISOR_UI_CTX *UiCtx, OUT CHAR8 *DiagBuf, IN UINTN DiagCap) {
  UINT32 XSize = 0;
  if (!LoadXnupFromLun4VendorBootA (TRUE, UiCtx, &XSize, DiagBuf, DiagCap)) {
    NxSmmuRestoreSid60 ();
    NxUfsFreeDma ();
    LogRaw ("[DualBoot-v10] DualBootToIos failed: %a\r\n", DiagBuf);
    return FALSE;
  }
  NxUfsFreeDma ();

  /* Validate XNUP directory & LoadImage(loader.efi) BEFORE tearing down UI/touch so any
   * payload error stays cleanly visible and recoverable without freezing the menu! */
  XNU_PAYLOAD_HEADER *Header = (XNU_PAYLOAD_HEADER *)(UINTN)XNU_PAYLOAD_BASE;
  if (Header->Magic != XNU_PAYLOAD_MAGIC || Header->Size == 0U || Header->Size > XNU_PAYLOAD_MAX_SIZE - 8U) {
    NxSmmuRestoreSid60 ();
    AsciiSPrint (DiagBuf, DiagCap, "XNUP header corrupted after UFS load");
    LogRaw ("[DualBoot-v10] DualBootToIos failed: %a\r\n", DiagBuf);
    return FALSE;
  }

  UINT8 *Cursor = (UINT8 *)(Header + 1);
  UINT8 *End    = Cursor + Header->Size;
  EFI_HANDLE LoaderHandle = NULL;
  BOOLEAN    FoundLoader  = FALSE;

  while (Cursor + sizeof (XNU_PAYLOAD_ENTRY) <= End) {
    XNU_PAYLOAD_ENTRY *Entry = (XNU_PAYLOAD_ENTRY *)Cursor;
    if (Entry->Name[0] == 0) break;
    UINTN RemPayload = (UINTN)(End - (Cursor + sizeof (XNU_PAYLOAD_ENTRY)));
    if ((UINTN)Entry->Size > RemPayload) {
      NxSmmuRestoreSid60 ();
      AsciiSPrint (DiagBuf, DiagCap, "XNUP entry truncated (%u > %u B)", Entry->Size, (UINT32)RemPayload);
      LogRaw ("[DualBoot-v10] DualBootToIos failed: %a\r\n", DiagBuf);
      return FALSE;
    }
    if (AsciiStrnCmp (Entry->Name, "loader.efi", sizeof (Entry->Name)) == 0) {
      FoundLoader = TRUE;
      EFI_STATUS LoadSt = gBS->LoadImage (FALSE, gImageHandle, NULL, Entry + 1, Entry->Size, &LoaderHandle);
      if (EFI_ERROR (LoadSt)) {
        NxSmmuRestoreSid60 ();
        AsciiSPrint (DiagBuf, DiagCap, "loader.efi LoadImage failed (%r)", LoadSt);
        LogRaw ("[DualBoot-v10] DualBootToIos failed: %a\r\n", DiagBuf);
        return FALSE;
      }
      break;
    }
    UINTN Step = sizeof (XNU_PAYLOAD_ENTRY) + ALIGN_VALUE ((UINTN)Entry->Size, 16);
    if (Step > (UINTN)(End - Cursor)) break;
    Cursor += Step;
  }

  if (!FoundLoader || LoaderHandle == NULL) {
    NxSmmuRestoreSid60 ();
    AsciiSPrint (DiagBuf, DiagCap, "loader.efi not found in XNUP");
    LogRaw ("[DualBoot-v10] DualBootToIos failed: %a\r\n", DiagBuf);
    return FALSE;
  }

  VisorUiUpdateStatus (UiCtx, VISOR_PAGE_MAIN, 1, -1, 0, "Starting HakiOS loader.efi...", 100);
  NxTouchDeinit ();
  VisorUiDeinit (UiCtx, TRUE);
  VerifyLowDmaHeadroom ();

  EFI_STATUS StartSt = gBS->StartImage (LoaderHandle, NULL, NULL);
  (VOID)gBS->UnloadImage (LoaderHandle);
  NxSmmuRestoreSid60 ();
  AsciiSPrint (DiagBuf, DiagCap, "loader.efi StartImage failed (%r)", StartSt);
  LogRaw ("[DualBoot-v10] DualBootToIos failed: %a\r\n", DiagBuf);
  /* Re-initialize UI so error remains visible and user can choose Android */
  if (UiCtx != NULL && UiCtx->Fb != NULL && UiCtx->Width != 0U && UiCtx->Height != 0U) {
    (VOID)VisorUiInit (UiCtx, UiCtx->Fb, UiCtx->Width, UiCtx->Height, UiCtx->Stride, FALSE, DiagBuf);
    UiCtx->TouchReady = NxTouchInit (UiCtx->Width, UiCtx->Height);
    VisorUiRender (UiCtx, VISOR_PAGE_MAIN, 1U, -1, 0, DiagBuf, -1, FALSE, NULL, NULL, NULL);
  }
  return FALSE;
}

STATIC DUALBOOT_INPUT_GUARD      mInputGuard;
STATIC DUALBOOT_SAFE_REC_STATE   mSafeRec;
STATIC DUALBOOT_LOG_VIEW         mDiagLogView;
STATIC DUALBOOT_HANDOFF          mLastHandoff;
STATIC DUALBOOT_PREFLIGHT_STATUS mLastPreflight;
STATIC DUALBOOT_GPT_SLOT_META    mLastSlotMeta;
STATIC BOOLEAN                   mHaveLastSlotMeta = FALSE;
STATIC DUALBOOT_TELEMETRY        mLastTelem;
STATIC BOOLEAN                   mLastRamoopsValid = FALSE;
STATIC UINT8                     mLastDiagSev      = DB_DIAG_SEV_NONE;

STATIC BOOLEAN PollKeyRaw (OUT EFI_INPUT_KEY *KeyOut) {
  if (gST && gST->ConIn && !EFI_ERROR (gST->ConIn->ReadKeyStroke (gST->ConIn, KeyOut))) return TRUE;
  EFI_HANDLE *Handles = NULL;
  UINTN Count = 0;
  if (!EFI_ERROR (gBS->LocateHandleBuffer (ByProtocol, &gEfiSimpleTextInputExProtocolGuid, NULL, &Count, &Handles))) {
    for (UINTN i = 0; i < Count; i++) {
      EFI_SIMPLE_TEXT_INPUT_EX_PROTOCOL *InEx = NULL;
      EFI_KEY_DATA Kd;
      if (!EFI_ERROR (gBS->HandleProtocol (Handles[i], &gEfiSimpleTextInputExProtocolGuid, (VOID **)&InEx)) &&
          !EFI_ERROR (InEx->ReadKeyStrokeEx (InEx, &Kd))) {
        *KeyOut = Kd.Key;
        FreePool (Handles);
        return TRUE;
      }
    }
    FreePool (Handles);
  }
  return FALSE;
}

STATIC BOOLEAN PollKey (OUT EFI_INPUT_KEY *KeyOut) {
  EFI_INPUT_KEY Raw;
  for (UINT32 Guard = 0; Guard < 8U; Guard++) {
    if (!PollKeyRaw (&Raw)) return FALSE;
    BOOLEAN IsConfirm = (Raw.UnicodeChar == CHAR_CARRIAGE_RETURN ||
                         Raw.UnicodeChar == L'\n' || Raw.UnicodeChar == L' ');
    if (DualBootKeyDebounceAllow (&mInputGuard, Raw.ScanCode, IsConfirm, NxNowUs ())) {
      *KeyOut = Raw;
      return TRUE;
    }
  }
  return FALSE;
}

STATIC BOOLEAN PollEvent (OUT VISOR_INPUT_EVENT *EvOut) {
  EFI_INPUT_KEY K;
  if (PollKey (&K)) {
    EvOut->Type = VISOR_EV_KEY;
    EvOut->Key  = K;
    return TRUE;
  }
  UINT32 Tx = 0U, Ty = 0U;
  if (NxTouchPollTap (&Tx, &Ty)) {
    EvOut->Type = VISOR_EV_TAP;
    EvOut->TapX = Tx;
    EvOut->TapY = Ty;
    return TRUE;
  }
  return FALSE;
}

STATIC VOID ShowLastBootLogModal (
  IN OUT VISOR_UI_CTX       *Ui,
  IN     UINT32             Page,
  IN     UINT32             Sel,
  IN     INT32              MaxCountdownMs,
  OUT    VISOR_INPUT_EVENT  *PendingEv,
  OUT    BOOLEAN            *HasPendingEv
  )
{
  /* Strictly zero-write: renders pre-captured 3-page x 12-line read-only RAMOOPS
   * snapshot without LogRaw, heap allocations, or hardware I/O. Vol+/Vol- or Prev/Next
   * pills page through up to 36 lines; Power/ESC/Center tap closes cleanly. */
  UINT32 CurPage   = mDiagLogView.DefaultPage;
  UINT32 PageCount = (mDiagLogView.PageCount > 0U) ? mDiagLogView.PageCount : 1U;
  UINT32 StartIdx  = 0U;
  UINT32 Cnt       = 0U;
  INT32  RelHi     = -1;

  (VOID)DualBootLogViewGetPage (&mDiagLogView, CurPage, &StartIdx, &Cnt, &RelHi);
  VisorUiRenderLogModal (
    Ui,
    mDiagLogView.Severity,
    mDiagLogView.HeaderMeta,
    CurPage,
    PageCount,
    StartIdx,
    Cnt,
    (Cnt > 0U) ? &mDiagLogView.Lines[StartIdx][0] : NULL,
    DUALBOOT_LOG_VIEW_LINE_CAP,
    (Cnt > 0U) ? &mDiagLogView.LineSev[StartIdx] : NULL,
    RelHi,
    TRUE
    );

  EFI_INPUT_KEY DrainKey;
  while (PollKeyRaw (&DrainKey)) {}
  UINT32 TapX = 0U, TapY = 0U;
  if (Ui->TouchReady) {
    while (NxTouchPollTap (&TapX, &TapY)) {}
  }
  gBS->Stall (160000);
  while (PollKeyRaw (&DrainKey)) {}
  DualBootInputGuardReset (&mInputGuard, NxNowUs ());

  for (;;) {
    EFI_INPUT_KEY K;
    if (PollKey (&K)) {
      if (PageCount > 1U && (K.ScanCode == SCAN_UP || K.ScanCode == SCAN_DOWN)) {
        UINT32 NextPage = DualBootLogViewStepPage (CurPage, PageCount, (K.ScanCode == SCAN_UP) ? -1 : 1);
        if (NextPage != CurPage) {
          CurPage = NextPage;
          (VOID)DualBootLogViewGetPage (&mDiagLogView, CurPage, &StartIdx, &Cnt, &RelHi);
          VisorUiRenderLogModal (
            Ui, mDiagLogView.Severity, mDiagLogView.HeaderMeta,
            CurPage, PageCount, StartIdx, Cnt,
            (Cnt > 0U) ? &mDiagLogView.Lines[StartIdx][0] : NULL,
            DUALBOOT_LOG_VIEW_LINE_CAP,
            (Cnt > 0U) ? &mDiagLogView.LineSev[StartIdx] : NULL,
            RelHi, FALSE
            );
        }
        continue;
      }
      break;
    }
    if (Ui->TouchReady && NxTouchPollTap (&TapX, &TapY)) {
      INT32 Act = VisorUiLogModalHitTest (TapX, TapY, PageCount);
      if (Act != 0) {
        UINT32 NextPage = DualBootLogViewStepPage (CurPage, PageCount, Act);
        if (NextPage != CurPage) {
          CurPage = NextPage;
          (VOID)DualBootLogViewGetPage (&mDiagLogView, CurPage, &StartIdx, &Cnt, &RelHi);
          VisorUiRenderLogModal (
            Ui, mDiagLogView.Severity, mDiagLogView.HeaderMeta,
            CurPage, PageCount, StartIdx, Cnt,
            (Cnt > 0U) ? &mDiagLogView.Lines[StartIdx][0] : NULL,
            DUALBOOT_LOG_VIEW_LINE_CAP,
            (Cnt > 0U) ? &mDiagLogView.LineSev[StartIdx] : NULL,
            RelHi, FALSE
            );
        }
        continue;
      }
      break;
    }
    gBS->Stall (8000);
  }

  while (PollKeyRaw (&DrainKey)) {}
  DualBootInputGuardReset (&mInputGuard, NxNowUs ());
  VisorUiRender (Ui, Page, Sel, -1, MaxCountdownMs, NULL, -1, TRUE, PollEvent, PendingEv, HasPendingEv);
}

STATIC BOOLEAN CaptureMemMapSummaryRo (
  IN  CONST DUALBOOT_HANDOFF     *H OPTIONAL,
  OUT DUALBOOT_MEMMAP_SUMMARY    *Out
  )
{
  if (Out == NULL) return FALSE;
  UINT64  LiveSp = 0ULL;
  __asm__ volatile ("mov %0, sp" : "=r" (LiveSp));
  (VOID)DualBootSummarizeMemoryMapRo (NULL, 0ULL, 0ULL, H, LiveSp, Out);

  UINTN       MapSize  = 0;
  UINTN       MapKey   = 0;
  UINTN       DescSize = 0;
  UINT32      DescVer  = 0;
  EFI_STATUS  St       = gBS->GetMemoryMap (&MapSize, NULL, &MapKey, &DescSize, &DescVer);
  if (St != EFI_BUFFER_TOO_SMALL || DescSize < sizeof (DUALBOOT_MEM_DESC)) {
    return FALSE;
  }

  BOOLEAN  Ok = FALSE;
  for (UINTN Try = 0U; Try < 2U; Try++) {
    UINTN  Cap = MapSize + 16U * DescSize;
    UINT8  *Buf = (UINT8 *)AllocatePool (Cap);
    if (Buf == NULL) {
      return FALSE;
    }
    MapSize = Cap;
    St = gBS->GetMemoryMap (&MapSize, (EFI_MEMORY_DESCRIPTOR *)Buf, &MapKey, &DescSize, &DescVer);
    if (!EFI_ERROR (St)) {
      Ok = DualBootSummarizeMemoryMapRo (Buf, (UINT64)MapSize, (UINT64)DescSize, H, LiveSp, Out);
      FreePool (Buf);
      return Ok;
    }
    FreePool (Buf);
    if (St != EFI_BUFFER_TOO_SMALL) {
      break;
    }
  }
  return FALSE;
}

STATIC VOID CaptureHwAuditRo (
  IN  CONST VISOR_UI_CTX    *Ui,
  OUT DUALBOOT_HW_AUDIT     *Out
  )
{
  if (Out == NULL) return;
  ZeroMem (Out, sizeof (*Out));
  Out->Valid             = TRUE;
  Out->CurrentEl         = READ_SYSREG (CurrentEL) >> 2;
  Out->SctlrEl1          = READ_SYSREG (SCTLR_EL1);
  Out->FbWidth           = (Ui != NULL) ? Ui->Width : 0U;
  Out->FbHeight          = (Ui != NULL) ? Ui->Height : 0U;
  Out->DpuReady          = (Ui != NULL) ? Ui->Dpu.Ready : FALSE;
  Out->DpuHz             = (Ui != NULL) ? Ui->Dpu.MeasuredHz : 0U;
  Out->DpuBufWc          = (Ui != NULL) ? Ui->Dpu.BufIsWc : FALSE;
  Out->TouchReady        = (Ui != NULL) ? Ui->TouchReady : FALSE;
  Out->BattValid         = mLastTelem.BattValid;
  Out->BattSocPct        = mLastTelem.BattSocPct;
  Out->BattMv            = mLastTelem.BattMv;
  Out->ChgrProbed        = mLastTelem.ChgrProbed;
  Out->ChgrState         = mLastTelem.ChgrState;
  Out->GicdOk            = (NxPaMapped (DUALBOOT_GICD_BASE) &&
                            (*(volatile UINT32 *)(UINTN)(DUALBOOT_GICD_BASE + 4ULL) != 0xFFFFFFFFU));
  Out->GicrBase          = FindCurrentCpuGicrBase ();
  Out->SmmuSid60Restored = !mSmmuModified;
  Out->RamoopsValid      = mLastRamoopsValid;
  Out->DiagSeverity      = mLastDiagSev;
  Out->BuildAbiRev       = DUALBOOT_BUILD_ABI_REV;
}

STATIC VOID ShowPreflightDetailModal (
  IN OUT VISOR_UI_CTX       *Ui,
  IN     UINT32             Page,
  IN     UINT32             Sel,
  IN     INT32              MaxCountdownMs,
  OUT    VISOR_INPUT_EVENT  *PendingEv,
  OUT    BOOLEAN            *HasPendingEv
  )
{
  /* Strictly zero-write, zero-persistent-heap 3-page read-only detail modal:
   *   Page 0: 0xA75FF800 Handoff + LUN 4 GPT Slot A/B & vendor_boot_a
   *   Page 1: Live UEFI GetMemoryMap() + <4 GiB LowDMA (128 MiB) & target window audit
   *   Page 2: Live Hardware & Build Fingerprints (EL1/DPU/GT9916/SMEM/SPMI/GICv3/SMMU/ABI) */
  CONST DUALBOOT_HANDOFF    *HPtr = mLastPreflight.HandoffMapped ? &mLastHandoff : NULL;
  DUALBOOT_PREFLIGHT_DETAIL  Pages[3];
  DUALBOOT_MEMMAP_SUMMARY    MemSum;
  DUALBOOT_HW_AUDIT          HwAudit;

  DualBootFormatPreflightDetailRo (
    HPtr,
    &mLastPreflight,
    mHaveLastSlotMeta ? &mLastSlotMeta : NULL,
    &Pages[0]
    );
  (VOID)CaptureMemMapSummaryRo (HPtr, &MemSum);
  DualBootFormatMemMapDetailRo (&MemSum, &Pages[1]);
  CaptureHwAuditRo (Ui, &HwAudit);
  DualBootFormatHwAuditDetailRo (&HwAudit, &Pages[2]);

  UINT32  CurPage   = 0U;
  CONST UINT32 PageCount = 3U;

  VisorUiRenderPreflightModal (
    Ui,
    Pages[CurPage].DirectReady,
    Pages[CurPage].HeaderMeta,
    CurPage,
    PageCount,
    Pages[CurPage].LineCount,
    &Pages[CurPage].Lines[0][0],
    DUALBOOT_PREFLIGHT_DETAIL_LINE_CAP,
    Pages[CurPage].LineTone,
    TRUE
    );

  EFI_INPUT_KEY DrainKey;
  while (PollKeyRaw (&DrainKey)) {}
  UINT32 TapX = 0U, TapY = 0U;
  if (Ui->TouchReady) {
    while (NxTouchPollTap (&TapX, &TapY)) {}
  }
  gBS->Stall (160000);
  while (PollKeyRaw (&DrainKey)) {}
  DualBootInputGuardReset (&mInputGuard, NxNowUs ());

  for (;;) {
    EFI_INPUT_KEY K;
    if (PollKey (&K)) {
      if (K.ScanCode == SCAN_UP || K.ScanCode == SCAN_DOWN) {
        UINT32 NextPage = DualBootLogViewStepPage (CurPage, PageCount, (K.ScanCode == SCAN_UP) ? -1 : 1);
        if (NextPage != CurPage) {
          CurPage = NextPage;
          VisorUiRenderPreflightModal (
            Ui,
            Pages[CurPage].DirectReady,
            Pages[CurPage].HeaderMeta,
            CurPage,
            PageCount,
            Pages[CurPage].LineCount,
            &Pages[CurPage].Lines[0][0],
            DUALBOOT_PREFLIGHT_DETAIL_LINE_CAP,
            Pages[CurPage].LineTone,
            FALSE
            );
        }
        continue;
      }
      break;
    }
    if (Ui->TouchReady && NxTouchPollTap (&TapX, &TapY)) {
      INT32 Act = VisorUiLogModalHitTest (TapX, TapY, PageCount);
      if (Act != 0) {
        UINT32 NextPage = DualBootLogViewStepPage (CurPage, PageCount, Act);
        if (NextPage != CurPage) {
          CurPage = NextPage;
          VisorUiRenderPreflightModal (
            Ui,
            Pages[CurPage].DirectReady,
            Pages[CurPage].HeaderMeta,
            CurPage,
            PageCount,
            Pages[CurPage].LineCount,
            &Pages[CurPage].Lines[0][0],
            DUALBOOT_PREFLIGHT_DETAIL_LINE_CAP,
            Pages[CurPage].LineTone,
            FALSE
            );
        }
        continue;
      }
      break;
    }
    gBS->Stall (8000);
  }

  while (PollKeyRaw (&DrainKey)) {}
  DualBootInputGuardReset (&mInputGuard, NxNowUs ());
  VisorUiRender (Ui, Page, Sel, -1, MaxCountdownMs, NULL, -1, TRUE, PollEvent, PendingEv, HasPendingEv);
}

STATIC VOID ExecuteSelection (
  IN OUT VISOR_UI_CTX  *Ui,
  IN OUT UINT32        *Page,
  IN OUT UINT32        *Sel,
  IN     INT32         MaxCountdownMs,
  OUT    CHAR8         *ErrMsg,
  IN     UINTN         ErrCap,
  OUT    VISOR_INPUT_EVENT *PendingEv,
  OUT    BOOLEAN       *HasPendingEv
  )
{
  mSafeRec.Armed = FALSE;
  if (*Page == VISOR_PAGE_MAIN) {
    if (*Sel == 0U) {
      VisorUiUpdateStatus (Ui, VISOR_PAGE_MAIN, 0, -1, 0, "Booting Android 15...", 100);
      DualBootToAndroidDirect (Ui);
    } else if (*Sel == 1U) {
      VisorUiUpdateStatus (Ui, VISOR_PAGE_MAIN, 1, -1, 0, "Loading iOS 26.6.2 from UFS...  0%", 0);
      if (!DualBootToIos (Ui, ErrMsg, ErrCap)) {
        VisorUiUpdateStatus (Ui, VISOR_PAGE_MAIN, 1, -1, 0, ErrMsg, -1);
      }
    } else if (*Sel == 2U) {
      VisorUiUpdateStatus (Ui, VISOR_PAGE_MAIN, 2, -1, 0, "Shutting down...", -1);
      NxTouchDeinit ();
      VisorUiDeinit (Ui, FALSE);
      gBS->Stall (80000);
      DualBootPowerOff ();
    } else if (*Sel == 3U) {
      *Page = VISOR_PAGE_MODES;
      *Sel  = 0U;
      DualBootInputMarkPageSwitch (&mInputGuard, NxNowUs ());
      VisorUiRender (Ui, *Page, *Sel, -1, MaxCountdownMs, NULL, -1, TRUE, PollEvent, PendingEv, HasPendingEv);
    }
  } else {
    if (*Sel == 0U) {
      VisorUiUpdateStatus (Ui, VISOR_PAGE_MODES, 0, -1, 0, "Safe Warm-Reboot -> Android 15...", 100);
      NxTouchDeinit ();
      VisorUiDeinit (Ui, FALSE);
      NxUfsRestore ();
      NxSmmuRestoreSid60 ();
      NxUfsFreeDma ();
      DualBootToAndroidFallback ("user-safe-warm", TRUE);
    } else if (*Sel == 1U) {
      VisorUiUpdateStatus (Ui, VISOR_PAGE_MODES, 1, -1, 0, "Rebooting into Recovery...", 100);
      NxTouchDeinit ();
      VisorUiDeinit (Ui, FALSE);
      DualBootToMode (0x01U);
    } else if (*Sel == 2U) {
      VisorUiUpdateStatus (Ui, VISOR_PAGE_MODES, 2, -1, 0, "Rebooting into Fastboot / Bootloader...", 100);
      NxTouchDeinit ();
      VisorUiDeinit (Ui, FALSE);
      DualBootToMode (0x02U);
    } else if (*Sel == 3U) {
      VisorUiUpdateStatus (Ui, VISOR_PAGE_MODES, 3, -1, 0, "Entering EDL Mode (9008)...", 100);
      NxTouchDeinit ();
      VisorUiDeinit (Ui, FALSE);
      DualBootToEdl ();
    } else if (*Sel == 4U) {
      VisorUiUpdateStatus (Ui, VISOR_PAGE_MODES, 4, -1, 0, "Restarting device...", 100);
      NxTouchDeinit ();
      VisorUiDeinit (Ui, FALSE);
      DualBootToMode (0x00U);
    } else if (*Sel == 5U) {
      ShowLastBootLogModal (Ui, *Page, *Sel, MaxCountdownMs, PendingEv, HasPendingEv);
    } else if (*Sel == 6U) {
      *Page = VISOR_PAGE_MAIN;
      *Sel  = 0U;
      DualBootInputMarkPageSwitch (&mInputGuard, NxNowUs ());
      VisorUiRender (Ui, *Page, *Sel, -1, MaxCountdownMs, NULL, -1, TRUE, PollEvent, PendingEv, HasPendingEv);
    }
  }
}

STATIC VOID HandleTapAction (
  IN OUT VISOR_UI_CTX       *Ui,
  IN OUT UINT32             *Page,
  IN OUT UINT32             *Sel,
  IN     INT32              Hit,
  IN     INT32              MaxCountdownMs,
  OUT    CHAR8              *ErrMsg,
  IN     UINTN              ErrCap,
  OUT    VISOR_INPUT_EVENT  *PendingEv,
  OUT    BOOLEAN            *HasPendingEv
  )
{
  UINT64  NowUs = NxNowUs ();
  if (*Page == VISOR_PAGE_MAIN && Hit == VISOR_HIT_DIAG_BADGE) {
    if (Ui->DiagSeverity > 0U && DualBootTouchActionAllow (&mInputGuard, FALSE, NowUs)) {
      mSafeRec.Armed = FALSE;
      ShowLastBootLogModal (Ui, *Page, *Sel, MaxCountdownMs, PendingEv, HasPendingEv);
    }
    return;
  }
  if (*Page == VISOR_PAGE_MODES && Hit == VISOR_HIT_PREFLIGHT_CARD) {
    if (DualBootTouchActionAllow (&mInputGuard, FALSE, NowUs)) {
      mSafeRec.Armed = FALSE;
      ShowPreflightDetailModal (Ui, *Page, *Sel, MaxCountdownMs, PendingEv, HasPendingEv);
    }
    return;
  }
  BOOLEAN IsPageNav = (*Page == VISOR_PAGE_MAIN && Hit == 3) || (*Page == VISOR_PAGE_MODES && Hit == 6);
  BOOLEAN IsSameCard = (!IsPageNav && (UINT32)Hit == *Sel);
  if (!DualBootTouchActionAllow (&mInputGuard, IsSameCard, NowUs)) {
    return;
  }
  mSafeRec.Armed = FALSE;
  if (*Page == VISOR_PAGE_MAIN && Hit == 3) {
    *Sel = 3U;
    ExecuteSelection (Ui, Page, Sel, MaxCountdownMs, ErrMsg, ErrCap, PendingEv, HasPendingEv);
  } else if (*Page == VISOR_PAGE_MODES && Hit == 6) {
    *Sel = 6U;
    ExecuteSelection (Ui, Page, Sel, MaxCountdownMs, ErrMsg, ErrCap, PendingEv, HasPendingEv);
  } else if ((UINT32)Hit != *Sel) {
    *Sel = (UINT32)Hit;
    DualBootInputMarkSelection (&mInputGuard, NowUs);
    VisorUiRender (Ui, *Page, *Sel, -1, MaxCountdownMs, NULL, -1, TRUE, PollEvent, PendingEv, HasPendingEv);
  } else {
    ExecuteSelection (Ui, Page, Sel, MaxCountdownMs, ErrMsg, ErrCap, PendingEv, HasPendingEv);
  }
}

STATIC VOID HandleEscKey (
  IN OUT VISOR_UI_CTX       *Ui,
  IN OUT UINT32             *Page,
  IN OUT UINT32             *Sel,
  IN OUT INT32              *CountdownMs,
  IN     INT32              MaxCountdownMs,
  OUT    VISOR_INPUT_EVENT  *PendingEv,
  OUT    BOOLEAN            *HasPendingEv
  )
{
  UINT64 NowUs = NxNowUs ();
  if (*Page == VISOR_PAGE_MODES) {
    mSafeRec.Armed = FALSE;
    *Page = VISOR_PAGE_MAIN;
    *Sel  = 0U;
    DualBootInputMarkPageSwitch (&mInputGuard, NowUs);
    VisorUiRender (Ui, *Page, *Sel, -1, MaxCountdownMs, NULL, -1, TRUE, PollEvent, PendingEv, HasPendingEv);
    return;
  }
  *CountdownMs = -1;
  UINT32 Res = DualBootSafeRecoveryOnEsc (&mSafeRec, NowUs);
  if (Res == 1U) {
    LogRaw ("[DualBoot-v10] Safe Recovery armed via VOL+/VOL- chord (3s window)\r\n");
    VisorUiUpdateStatus (Ui, *Page, *Sel, -1, MaxCountdownMs,
                         "SAFE RECOVERY ARMED: Press VOL+ & VOL- again (3s)", -1);
  } else if (Res == 2U) {
    LogRaw ("[DualBoot-v10] Safe Recovery confirmed via double VOL+/VOL- chord -> SDAM 0x01\r\n");
    VisorUiUpdateStatus (Ui, *Page, *Sel, -1, MaxCountdownMs,
                         "Safe Recovery Triggered -> Android Recovery...", 100);
    NxTouchDeinit ();
    VisorUiDeinit (Ui, FALSE);
    DualBootToMode (0x01U);
  }
}

/* Boot-entry hardware safe fallback / recovery hold detector (100% read-only SPMI observer):
 *   Hold Vol- for 1.5s -> Stock Android Recovery (PMK8550 SDAM 0x01)
 *   Hold Vol+ for 1.5s -> Safe Warm-Reboot Android Fallback (bypass Direct Boot)
 *   Release early      -> Cancel cleanly and enter menu with countdown paused */
STATIC BOOLEAN CheckBootEntrySafeTrigger (IN OUT VISOR_UI_CTX *Ui, IN INT32 MaxCountdownMs) {
  DUALBOOT_BOOT_HOLD_STATE Hold;
  ZeroMem (&Hold, sizeof (Hold));
  UINT32 Phase = DB_BOOT_HOLD_IDLE;

  /* Require DB_BOOT_HOLD_CONFIRM_SAMPLES consecutive identical single-key samples (25 ms apart)
   * so transient SPMI glitches never interrupt normal auto-boot countdown. */
  for (UINT32 Sample = 0U; Sample < DB_BOOT_HOLD_CONFIRM_SAMPLES; Sample++) {
    BOOLEAN VolDn = FALSE, VolUp = FALSE;
    if (!ReadRawVolKeysRo (&VolDn, &VolUp)) return FALSE;
    Phase = DualBootBootHoldStep (&Hold, VolDn, VolUp);
    if (Phase == DB_BOOT_HOLD_IDLE || Phase == DB_BOOT_HOLD_CANCELLED) return FALSE;
    if (Phase == DB_BOOT_HOLD_DEBOUNCING) gBS->Stall (25000);
  }
  if (Phase != DB_BOOT_HOLD_ACTIVE_RECOVERY && Phase != DB_BOOT_HOLD_ACTIVE_WARM) {
    return FALSE;
  }

  BOOLEAN WantRecovery = (Phase == DB_BOOT_HOLD_ACTIVE_RECOVERY);
  CONST UINT64 HoldTargetUs = 1500000ULL;
  UINT64 StartUs = NxNowUs ();
  LogRaw ("[DualBoot-v10] Boot-entry %a hold confirmed; hold 1.5s for %a (release or press both to cancel)\r\n",
          WantRecovery ? "VOL-" : "VOL+",
          WantRecovery ? "Safe Recovery" : "Safe Warm Android");

  for (;;) {
    UINT64 Elapsed = NxNowUs () - StartUs;
    INT32 Pct = (Elapsed >= HoldTargetUs) ? 100 : (INT32)((Elapsed * 100ULL) / HoldTargetUs);
    VisorUiUpdateStatus (Ui, VISOR_PAGE_MAIN, 0U, -1, MaxCountdownMs,
                         WantRecovery ? "Hold VOL- for Safe Recovery (release for Menu)..."
                                      : "Hold VOL+ for Safe Warm Android (release for Menu)...",
                         Pct);
    if (Elapsed >= HoldTargetUs) {
      if (WantRecovery) {
        LogRaw ("[DualBoot-v10] Safe Recovery hold confirmed -> SDAM 0x01\r\n");
        VisorUiUpdateStatus (Ui, VISOR_PAGE_MAIN, 0U, -1, MaxCountdownMs,
                             "Safe Recovery Triggered -> Android Recovery...", 100);
        NxTouchDeinit ();
        VisorUiDeinit (Ui, FALSE);
        DualBootToMode (0x01U);
      } else {
        LogRaw ("[DualBoot-v10] Safe Warm Android hold confirmed -> VIRT_WDT fallback\r\n");
        VisorUiUpdateStatus (Ui, VISOR_PAGE_MAIN, 0U, -1, MaxCountdownMs,
                             "Safe Warm-Reboot -> Android 15...", 100);
        NxTouchDeinit ();
        VisorUiDeinit (Ui, FALSE);
        DualBootToAndroidFallback ("vol-up-hold", TRUE);
      }
    }
    gBS->Stall (40000);
    BOOLEAN CurDn = FALSE, CurUp = FALSE;
    if (!ReadRawVolKeysRo (&CurDn, &CurUp) ||
        DualBootBootHoldStep (&Hold, CurDn, CurUp) != Phase) {
      LogRaw ("[DualBoot-v10] Boot-entry hold cancelled; entering interactive menu\r\n");
      VisorUiUpdateStatus (Ui, VISOR_PAGE_MAIN, 0U, -1, MaxCountdownMs, NULL, -1);
      return TRUE; /* Signal caller to pause auto-countdown */
    }
  }
}

STATIC BOOLEAN ProbeRamoopsDiagRo (
  OUT DUALBOOT_DIAG_SUMMARY  *DiagOut,
  OUT DUALBOOT_LOG_VIEW      *LogViewOut
  )
{
  if (DiagOut == NULL) return FALSE;
  ZeroMem (DiagOut, sizeof (*DiagOut));
  DiagOut->LastShimAct = '?';
  DiagOut->PrevShimAct = '?';
  if (LogViewOut != NULL) {
    DualBootExtractLogViewRo (NULL, 0U, DiagOut, LogViewOut);
  }

  /* Strictly zero-write read-only check on Ramoops (0xE4A00000..0xE4C00000, UNCACHED Reserv) */
  if (!NxPaMapped (DUALBOOT_RAMOOPS_PA) ||
      !NxPaMapped (DUALBOOT_RAMOOPS_PA + (UINT64)DUALBOOT_RAMOOPS_SIZE - 4096ULL)) {
    return FALSE;
  }

  UINT8 *Scratch = (UINT8 *)AllocatePool (DUALBOOT_RAMOOPS_SCAN_MAX);
  if (Scratch == NULL) return FALSE;

  BOOLEAN Ok = DualBootScanRamoopsWithLogViewRo (
                 (CONST UINT8 *)(UINTN)DUALBOOT_RAMOOPS_PA,
                 (UINT64)DUALBOOT_RAMOOPS_SIZE,
                 Scratch,
                 DUALBOOT_RAMOOPS_SCAN_MAX,
                 DiagOut,
                 LogViewOut
                 );
  FreePool (Scratch);
  return Ok;
}

STATIC BOOLEAN ProbeDirectPreflightRo (
  IN  CONST DUALBOOT_GPT_SLOT_META  *SlotMeta OPTIONAL,
  OUT DUALBOOT_PREFLIGHT_STATUS     *PreflightOut,
  OUT DUALBOOT_HANDOFF              *HandoffOut OPTIONAL
  )
{
  DUALBOOT_HANDOFF  HLocal;
  ZeroMem (&HLocal, sizeof (HLocal));
  CONST DUALBOOT_HANDOFF  *HPtr    = NULL;
  CONST UINT8             *FdtPtr  = NULL;
  UINT64                  FdtLen   = 0ULL;
  CONST UINT8             *KernPtr = NULL;

  if (NxPaMapped (DUALBOOT_HANDOFF_PA)) {
    CopyMem (&HLocal, (CONST VOID *)(UINTN)DUALBOOT_HANDOFF_PA, sizeof (HLocal));
    HPtr = &HLocal;
    UINT64  SrcPa = 0ULL;
    if (DualBootValidateHandoffHeader (&HLocal, &SrcPa, NULL, NULL)) {
      if (HLocal.FdtTotalSize >= 40ULL &&
          NxPaMapped (HLocal.FdtPa) &&
          NxPaMapped (HLocal.FdtPa + HLocal.FdtTotalSize - 1ULL)) {
        FdtPtr = (CONST UINT8 *)(UINTN)HLocal.FdtPa;
        FdtLen = HLocal.FdtTotalSize;
      }
      if (NxPaMapped (SrcPa) && NxPaMapped (SrcPa + 63ULL)) {
        KernPtr = (CONST UINT8 *)(UINTN)SrcPa;
      }
    }
  }
  if (HandoffOut != NULL) {
    CopyMem (HandoffOut, &HLocal, sizeof (HLocal));
  }
  return DualBootEvaluatePreflightRo (HPtr, FdtPtr, FdtLen, KernPtr, SlotMeta, PreflightOut);
}

VOID XnuLoaderMain (VOID) {
  UINT32 *Fb     = (UINT32 *)(UINTN)FALLBACK_FB_BASE;
  UINT32  Width  = FALLBACK_FB_WIDTH;
  UINT32  Height = FALLBACK_FB_HEIGHT;
  UINT32  Stride = FALLBACK_FB_WIDTH;

  EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop = NULL;
  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop)) &&
      Gop && Gop->Mode && Gop->Mode->Info && Gop->Mode->FrameBufferBase) {
    Fb     = (UINT32 *)(UINTN)Gop->Mode->FrameBufferBase;
    Width  = Gop->Mode->Info->HorizontalResolution;
    Height = Gop->Mode->Info->VerticalResolution;
    Stride = Gop->Mode->Info->PixelsPerScanLine;
  }

  /* 0. Zero-UFS instant telemetry + zero-write RAMOOPS panic scan (BEFORE any LogRaw!) */
  DUALBOOT_TELEMETRY Telem;
  ZeroMem (&Telem, sizeof (Telem));
  Telem.BattSocPct = -1;
  Telem.BattMv     = -1;
  Telem.ActiveSlot = '?';

  DUALBOOT_DIAG_SUMMARY Diag;
  (VOID)ProbeRamoopsDiagRo (&Diag, &mDiagLogView);

  DUALBOOT_HANDOFF HProbe;
  DUALBOOT_PREFLIGHT_STATUS Preflight;
  mHaveLastSlotMeta = FALSE;
  ZeroMem (&mLastSlotMeta, sizeof (mLastSlotMeta));
  Telem.DirectReady = ProbeDirectPreflightRo (NULL, &Preflight, &HProbe);
  CopyMem (&mLastHandoff, &HProbe, sizeof (HProbe));
  CopyMem (&mLastPreflight, &Preflight, sizeof (Preflight));
  if (Preflight.HeaderValid && Preflight.FdtValid) {
    Telem.ActiveSlot = DetectSlotFromFdtAndBootconfig (&HProbe);
  }
  Telem.BattValid = ReadSmemBatteryInfo (&Telem.BattSocPct, &Telem.BattMv);
  ProbeSpmiObserverRo ();
  Telem.ChgrProbed = ReadChgrStateRo (&Telem.ChgrState);
  DualBootFinalizeDiagSummary (&Diag, &Telem, NULL);
  DualBootFormatLogViewHeader (&Diag, &mDiagLogView);
  CopyMem (&mLastTelem, &Telem, sizeof (Telem));
  mLastRamoopsValid = Diag.RamoopsValid;
  mLastDiagSev      = Diag.Severity;

  CHAR8 PillBuf[96];
  DualBootFormatTelemetryPill (&Telem, PillBuf, (UINT32)sizeof (PillBuf));
  CONST CHAR8 *AndroidSub = Telem.DirectReady ? "Stock OS  \xB7  Direct Boot (<1s)"
                                              : "Stock OS  \xB7  Warm Reboot Fallback";
  CONST CHAR8 *PreSub     = "HakiOS XNU  \xB7  vendor_boot_a";

  VISOR_UI_CTX Ui;
  VisorUiInit (&Ui, Fb, Width, Height, Stride, TRUE, PreSub);
  VisorUiSetTelemetry (&Ui, PillBuf, AndroidSub, PreSub, FALSE);
  VisorUiSetDiagBadge (&Ui, Diag.Severity, Diag.BadgeText, FALSE);
  VisorUiSetPreflight (&Ui, Preflight.DirectReady, Preflight.Line1, Preflight.Line2);

  EFI_INPUT_KEY DummyKey;
  while (PollKeyRaw (&DummyKey)) {}
  DualBootInputGuardReset (&mInputGuard, NxNowUs ());
  ZeroMem (&mSafeRec, sizeof (mSafeRec));

  CONST INT32 MaxCountdownMs = 8000;
  UINT32      Page           = VISOR_PAGE_MAIN;
  UINT32      Sel            = 0U;
  INT32       CountdownMs    = MaxCountdownMs;
  CHAR8       ErrMsg[96];
  ErrMsg[0] = 0;

  /* 1. Light up OLED immediately with fast 160ms 120Hz spring fade-in (iOS scene deferred!) */
  VisorUiRender (&Ui, Page, Sel, CountdownMs, MaxCountdownMs, NULL, -1, TRUE, NULL, NULL, NULL);

  /* 2. Check boot-entry hardware safe hold (Vol- -> Recovery, Vol+ -> Safe Warm Android) */
  if (CheckBootEntrySafeTrigger (&Ui, MaxCountdownMs)) {
    CountdownMs = -1;
    while (PollKeyRaw (&DummyKey)) {}
    DualBootInputGuardReset (&mInputGuard, NxNowUs ());
  }

  /* 3. Bring up Goodix GT9916 live 250Hz touch right after Frame 1 */
  Ui.TouchReady = NxTouchInit (Width, Height);

  /* 4. Fast read-only LUN 4 GPT slot/retry probe (with immediate UFSHCI + SMMU restore!) */
  DUALBOOT_GPT_SLOT_META SlotMeta;
  BOOLEAN HaveSlotMeta = NxUfsProbeSlotMeta (&SlotMeta) && SlotMeta.Valid;
  if (HaveSlotMeta) {
    if (Telem.ActiveSlot == '?') {
      if (SlotMeta.SlotA.Active && !SlotMeta.SlotB.Active)      Telem.ActiveSlot = 'A';
      else if (SlotMeta.SlotB.Active && !SlotMeta.SlotA.Active) Telem.ActiveSlot = 'B';
    }
    CONST DUALBOOT_SLOT_INFO *Cur = (Telem.ActiveSlot == 'A') ? &SlotMeta.SlotA : &SlotMeta.SlotB;
    if (Cur->Present) {
      Telem.SlotMetaValid  = TRUE;
      Telem.SlotSuccessful = Cur->Successful;
      Telem.SlotUnbootable = Cur->Unbootable;
      Telem.SlotTries      = Cur->TriesRemaining;
    }
    Telem.BootBSafe = SlotMeta.SlotB.Present && SlotMeta.SlotB.Successful && !SlotMeta.SlotB.Unbootable;
    Telem.DirectReady = ProbeDirectPreflightRo (&SlotMeta, &Preflight, NULL);
    CopyMem (&mLastSlotMeta, &SlotMeta, sizeof (SlotMeta));
    CopyMem (&mLastPreflight, &Preflight, sizeof (Preflight));
    mHaveLastSlotMeta = TRUE;
    DualBootFormatTelemetryPill (&Telem, PillBuf, (UINT32)sizeof (PillBuf));
    DualBootFinalizeDiagSummary (&Diag, &Telem, &SlotMeta);
    DualBootFormatLogViewHeader (&Diag, &mDiagLogView);
    CopyMem (&mLastTelem, &Telem, sizeof (Telem));
    mLastRamoopsValid = Diag.RamoopsValid;
    mLastDiagSev      = Diag.Severity;
    VisorUiSetPreflight (&Ui, Preflight.DirectReady, Preflight.Line1, Preflight.Line2);
    VisorUiSetDiagBadge (&Ui, Diag.Severity, Diag.BadgeText, FALSE);
    VisorUiSetTelemetry (&Ui, PillBuf, NULL, NULL, TRUE);
  }

  /* 5. Lazily pre-bake Apple Dark Glass scene now that OLED & touch are already live */
  VisorUiWarmupScenes (&Ui);

  LogRaw ("[DualBoot-v10] 120Hz Menu (%ux%u) dpu=%u hz=%u touch=%u slot=%c tries=%u ok=%u batt=%d%%(%dmV) chg=%u direct=%u\r\n",
          Width, Height, Ui.Dpu.Ready ? 1 : 0, Ui.Dpu.MeasuredHz, Ui.TouchReady ? 1 : 0,
          Telem.ActiveSlot, (UINT32)Telem.SlotTries, Telem.SlotSuccessful ? 1 : 0,
          Telem.BattSocPct, Telem.BattMv, Telem.ChgrProbed ? (UINT32)Telem.ChgrState : 99U,
          Telem.DirectReady ? 1 : 0);
  LogRaw ("[DualBoot-Preflight] ro=1 direct=%u hdr=%u fdt=%u kern=%u slot_meta=%u slotA_try=%u slotB_safe=%u vba=%u\r\n",
          Preflight.DirectReady ? 1U : 0U,
          Preflight.HeaderValid ? 1U : 0U,
          Preflight.FdtValid ? 1U : 0U,
          Preflight.KernelValid ? 1U : 0U,
          Preflight.SlotMetaValid ? 1U : 0U,
          (UINT32)Preflight.SlotATries,
          Preflight.SlotBSafe ? 1U : 0U,
          Preflight.VendorBootAPresent ? 1U : 0U);
  if (Diag.SerialLine[0] != 0) {
    LogRaw ("%a\r\n", Diag.SerialLine);
  }

  UINT64 Freq = READ_SYSREG (CNTFRQ_EL0);
  if (Freq == 0ULL) Freq = 19200000ULL;
  UINT64 CountdownStart   = READ_SYSREG (CNTVCT_EL0);
  UINT64 LastChgrPollUs   = NxNowUs ();

  BOOLEAN           HasPendingEv = FALSE;
  VISOR_INPUT_EVENT PendingEv;
  INT32             PressHit     = -1;
  INT32             PressFx      = 0;
  INT32             PressFy      = 0;
  UINT64            PressStartUs = 0ULL;

  for (;;) {
    UINT64 LoopNowUs = NxNowUs ();

    /* Expire Safe Recovery double-ESC arming window cleanly */
    if (DualBootSafeRecoveryExpired (&mSafeRec, LoopNowUs)) {
      VisorUiUpdateStatus (&Ui, Page, Sel, CountdownMs, MaxCountdownMs, NULL, -1);
    }

    /* Live 1Hz read-only PMIH010X CHGR plug/unplug refresh on Page 0 */
    if (Page == VISOR_PAGE_MAIN && PressHit < 0 && mChgrApidFound &&
        LoopNowUs >= LastChgrPollUs && (LoopNowUs - LastChgrPollUs) >= 1000000ULL) {
      LastChgrPollUs = LoopNowUs;
      UINT8 NewChg = 0U;
      if (ReadChgrStateRo (&NewChg) && (!Telem.ChgrProbed || NewChg != Telem.ChgrState)) {
        Telem.ChgrProbed = TRUE;
        Telem.ChgrState  = NewChg;
        CopyMem (&mLastTelem, &Telem, sizeof (Telem));
        DualBootFormatTelemetryPill (&Telem, PillBuf, (UINT32)sizeof (PillBuf));
        VisorUiSetTelemetry (&Ui, PillBuf, NULL, NULL, TRUE);
      }
    }

    /* A. Handle any event that interrupted a morph */
    if (HasPendingEv) {
      VISOR_INPUT_EVENT Ev = PendingEv;
      HasPendingEv = FALSE;
      if (PressHit >= 0) { VisorUiEndPress (&Ui, FALSE); PressHit = -1; }
      CountdownMs = -1; ErrMsg[0] = 0;
      if (Ev.Type == VISOR_EV_KEY) {
        UINT32 Count = (Page == VISOR_PAGE_MAIN) ? VISOR_MAIN_COUNT : VISOR_MODES_COUNT;
        if (Ev.Key.ScanCode == SCAN_ESC) {
          HandleEscKey (&Ui, &Page, &Sel, &CountdownMs, MaxCountdownMs, &PendingEv, &HasPendingEv);
          continue;
        } else if (Ev.Key.ScanCode == SCAN_UP) {
          mSafeRec.Armed = FALSE;
          Sel = (Sel + Count - 1U) % Count;
          DualBootInputMarkSelection (&mInputGuard, NxNowUs ());
          VisorUiRender (&Ui, Page, Sel, -1, MaxCountdownMs, NULL, -1, TRUE, PollEvent, &PendingEv, &HasPendingEv);
          continue;
        } else if (Ev.Key.ScanCode == SCAN_DOWN) {
          mSafeRec.Armed = FALSE;
          Sel = (Sel + 1U) % Count;
          DualBootInputMarkSelection (&mInputGuard, NxNowUs ());
          VisorUiRender (&Ui, Page, Sel, -1, MaxCountdownMs, NULL, -1, TRUE, PollEvent, &PendingEv, &HasPendingEv);
          continue;
        } else if (Ev.Key.UnicodeChar == CHAR_CARRIAGE_RETURN || Ev.Key.UnicodeChar == L'\n' || Ev.Key.UnicodeChar == L' ') {
          ExecuteSelection (&Ui, &Page, &Sel, MaxCountdownMs, ErrMsg, sizeof (ErrMsg), &PendingEv, &HasPendingEv);
          continue;
        }
      } else if (Ev.Type == VISOR_EV_TAP) {
        INT32 Hit = VisorUiHitTest (Page, Ev.TapX, Ev.TapY);
        if (Hit >= 0) {
          HandleTapAction (&Ui, &Page, &Sel, Hit, MaxCountdownMs, ErrMsg, sizeof (ErrMsg), &PendingEv, &HasPendingEv);
          continue;
        }
      }
    }

    /* B. Physical keys (debounced & responsive!) */
    EFI_INPUT_KEY Key;
    if (PollKey (&Key)) {
      if (PressHit >= 0) { VisorUiEndPress (&Ui, FALSE); PressHit = -1; }
      BOOLEAN WasCounting = (CountdownMs >= 0);
      if (WasCounting) CountdownMs = -1;
      ErrMsg[0] = 0;
      UINT32 Count = (Page == VISOR_PAGE_MAIN) ? VISOR_MAIN_COUNT : VISOR_MODES_COUNT;
      if (Key.ScanCode == SCAN_ESC) {
        HandleEscKey (&Ui, &Page, &Sel, &CountdownMs, MaxCountdownMs, &PendingEv, &HasPendingEv);
        continue;
      } else if (Key.ScanCode == SCAN_UP) {
        mSafeRec.Armed = FALSE;
        Sel = (Sel + Count - 1U) % Count;
        DualBootInputMarkSelection (&mInputGuard, NxNowUs ());
        VisorUiRender (&Ui, Page, Sel, -1, MaxCountdownMs, NULL, -1, TRUE, PollEvent, &PendingEv, &HasPendingEv);
        continue;
      } else if (Key.ScanCode == SCAN_DOWN) {
        mSafeRec.Armed = FALSE;
        Sel = (Sel + 1U) % Count;
        DualBootInputMarkSelection (&mInputGuard, NxNowUs ());
        VisorUiRender (&Ui, Page, Sel, -1, MaxCountdownMs, NULL, -1, TRUE, PollEvent, &PendingEv, &HasPendingEv);
        continue;
      } else if (Key.UnicodeChar == CHAR_CARRIAGE_RETURN || Key.UnicodeChar == L'\n' || Key.UnicodeChar == L' ') {
        ExecuteSelection (&Ui, &Page, &Sel, MaxCountdownMs, ErrMsg, sizeof (ErrMsg), &PendingEv, &HasPendingEv);
        continue;
      } else if (WasCounting) {
        VisorUiUpdateStatus (&Ui, Page, Sel, -1, MaxCountdownMs, NULL, -1);
      }
    }

    /* C. Live 250Hz Touch Stream -> Real-Time 120Hz MD3 Ink Ripple & iOS 26 Liquid Glass Press! */
    NX_TOUCH_LIVE Lv;
    if (Ui.TouchReady && NxTouchPollLive (&Lv)) {
      BOOLEAN WasCounting = (CountdownMs >= 0);
      if (WasCounting) {
        CountdownMs = -1;
        VisorUiUpdateStatus (&Ui, Page, Sel, -1, MaxCountdownMs, NULL, -1);
      }
      ErrMsg[0] = 0;

      if (Lv.JustDown && !Lv.MultiTouchSeen) {
        INT32 Hit = VisorUiHitTest (Page, Lv.X, Lv.Y);
        if (Hit == VISOR_HIT_DIAG_BADGE || Hit == VISOR_HIT_PREFLIGHT_CARD) {
          BOOLEAN Allowed = (Hit == VISOR_HIT_DIAG_BADGE)
                            ? (Page == VISOR_PAGE_MAIN && Ui.DiagSeverity > 0U)
                            : (Page == VISOR_PAGE_MODES);
          if (Allowed) {
            mSafeRec.Armed = FALSE;
            PressHit       = Hit;
            PressFx        = (INT32)Lv.X;
            PressFy        = (INT32)Lv.Y;
            PressStartUs   = Lv.DownUs;
            continue;
          }
        } else if (Hit >= 0) {
          mSafeRec.Armed = FALSE;
          PressHit       = Hit;
          PressFx        = (INT32)Lv.X;
          PressFy        = (INT32)Lv.Y;
          PressStartUs   = Lv.DownUs;
          VisorUiRenderPress (&Ui, Page, Sel, PressHit, PressFx, PressFy, 16U, 256U);
          continue;
        }
      } else if (Lv.Down && PressHit >= 0) {
        if (Lv.MultiTouchSeen) {
          VisorUiEndPress (&Ui, FALSE);
          PressHit = -1;
          continue;
        }
        if (PressHit == VISOR_HIT_DIAG_BADGE || PressHit == VISOR_HIT_PREFLIGHT_CARD) {
          continue;
        }
        PressFx = (INT32)Lv.X;
        PressFy = (INT32)Lv.Y;
        UINT32 ElapsedMs = (Lv.NowUs >= PressStartUs) ? (UINT32)((Lv.NowUs - PressStartUs) / 1000ULL) : 16U;
        VisorUiRenderPress (&Ui, Page, Sel, PressHit, PressFx, PressFy, ElapsedMs, 256U);
        continue;
      } else if (Lv.JustUp && PressHit >= 0) {
        INT32 UpHit     = VisorUiHitTest (Page, Lv.X, Lv.Y);
        INT32 SavedHit  = PressHit;
        BOOLEAN Valid   = Lv.IsCleanTap && (UpHit == SavedHit);
        PressHit        = -1;

        if (SavedHit == VISOR_HIT_DIAG_BADGE || SavedHit == VISOR_HIT_PREFLIGHT_CARD) {
          if (Valid) {
            HandleTapAction (&Ui, &Page, &Sel, SavedHit, MaxCountdownMs, ErrMsg, sizeof (ErrMsg), &PendingEv, &HasPendingEv);
          }
          continue;
        }
        if (Valid) {
          /* Commit live pressed frame into BackBuf so 120Hz morph flows right out of the press! */
          VisorUiEndPress (&Ui, TRUE);
          HandleTapAction (&Ui, &Page, &Sel, SavedHit, MaxCountdownMs, ErrMsg, sizeof (ErrMsg), &PendingEv, &HasPendingEv);
          continue;
        } else {
          /* Cancelled / dragged / palm / long hold: smooth 120Hz release fade-out */
          UINT32 El = (Lv.NowUs >= PressStartUs) ? (UINT32)((Lv.NowUs - PressStartUs) / 1000ULL) : 200U;
          for (UINT32 Step = 1U; Step <= 6U; Step++) {
            UINT32 Int256 = (256U * (6U - Step)) / 6U;
            VisorUiRenderPress (&Ui, Page, Sel, SavedHit, PressFx, PressFy, El + Step * 10U, Int256);
          }
          VisorUiEndPress (&Ui, FALSE);
          continue;
        }
      }
    }

    if (CountdownMs >= 0 && Page == VISOR_PAGE_MAIN) {
      UINT64 ElapsedMs = ((READ_SYSREG (CNTVCT_EL0) - CountdownStart) * 1000ULL) / Freq;
      CountdownMs = MaxCountdownMs - (INT32)ElapsedMs;
      if (CountdownMs <= 0) {
        VisorUiUpdateStatus (&Ui, VISOR_PAGE_MAIN, 0, -1, 0, "Auto-booting Android 15...", 100);
        DualBootToAndroidDirect (&Ui);
      } else {
        VisorUiUpdateStatus (&Ui, Page, Sel, CountdownMs, MaxCountdownMs, NULL, -1);
        if (!Ui.Dpu.Ready) gBS->Stall (4000);
      }
    } else if (PressHit < 0) {
      gBS->Stall (4000);
    }
  }
}
