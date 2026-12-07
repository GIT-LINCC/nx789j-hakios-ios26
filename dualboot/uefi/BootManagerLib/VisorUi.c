/**
  NX789J Dual-Design-Language 120Hz Touch + Multi-Page Boot Menu Engine (v10):
    - Page 0 ("Startup Options"):
        0: Android 15   — Official Google Material Design 3 Dark Tonal (Green #3DDC84)
        1: iOS 26.6.2   — Official Apple Monochrome Titanium Dark + Subtle Liquid Glass
                          (Lazily pre-baked after Frame 1 for faster OLED light-up; deep obsidian
                          canvas, smoked dark glass, 1px silver Fresnel rim, .interactive() press)
        2: Power Off    — Official Google Material Design 3 Dark Error Tonal (Red #FF453A)
        3: Other Modes  — Official Google Material Design 3 Cool Slate/Blue Tonal -> Page 1!
      + Live top telemetry pill (active slot, GPT retry counter, SMEM battery %, RO SPMI charging)
    - Page 1 ("Other Modes" — All authentic Material Design 3 Dark Tonal):
        0: Safe Android (Warm) (Explicit dual-cookie + VIRT_WDT fallback bypassing direct boot)
        1: Recovery     (PMK8550 SDAM 0x71:0x48 = 0x01)
        2: Fastboot     (PMK8550 SDAM 0x71:0x48 = 0x02)
        3: EDL (9008)   (SCM qcom_scm_set_download_mode(1) + PSCI warm reset)
        4: Reboot Menu  (Clean cold restart)
        5: Back         (120Hz spring morph back to Startup Options)
    - True 120Hz BOE NT37801 + SM8750 DPU Hardware Double-Buffering (WC) + 64-bit SWAR + Touch!
  Pure integer math (-mno-implicit-float safe).
  Font primitives adapted from IO-ZetZor/Visor-BootManager (BSD-2-Clause).
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/Cpu.h>
#include "VisorUi.h"

typedef struct {
  UINT8 R, G, B;
} VCOL;

typedef struct {
  VCOL Surface;
  VCOL GlowRgb;       /* Radial tonal warmth added to Surface (scaled >> 8) */
  UINT32 GlowYPct;
  VCOL SurfCont;
  VCOL SurfContHigh;
  VCOL SurfContHighest;
  VCOL Primary;
  VCOL OnPrimary;
  VCOL PrimaryCont;
  VCOL OnPrimaryCont;
  VCOL SecCont;
  VCOL OnSecCont;
  VCOL OnSurface;
  VCOL OnSurfaceVar;
  VCOL Outline;
  VCOL OutlineVar;
} M3_PALETTE;

/* Precomputed round(255 * exp(-i / 32.0)) for i = 0..255 */
STATIC CONST UINT8 mExpLut[256] = {
  255,247,240,232,225,218,211,205,199,192,187,181,175,170,165,160,
  155,150,145,141,136,132,128,124,121,117,113,110,106,103,100, 97,
   94, 91, 88, 86, 83, 80, 78, 75, 73, 71, 69, 67, 65, 63, 61, 59,
   57, 55, 54, 52, 50, 49, 47, 46, 44, 43, 42, 40, 39, 38, 37, 36,
   35, 33, 32, 31, 30, 29, 29, 28, 27, 26, 25, 24, 24, 23, 22, 22,
   21, 20, 20, 19, 18, 18, 17, 17, 16, 16, 15, 15, 14, 14, 14, 13,
   13, 12, 12, 12, 11, 11, 11, 10, 10, 10,  9,  9,  9,  8,  8,  8,
    8,  7,  7,  7,  7,  7,  6,  6,  6,  6,  6,  5,  5,  5,  5,  5,
    5,  5,  4,  4,  4,  4,  4,  4,  4,  4,  3,  3,  3,  3,  3,  3,
    3,  3,  3,  3,  3,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,  2,
    2,  2,  2,  2,  2,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,
    1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,  1,
    1,  1,  1,  1,  1,  1,  1,  1,  0,  0,  0,  0,  0,  0,  0,  0,
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,
    0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0,  0
};

/* Official Material Design 3 Dark Tonal Palettes */
STATIC CONST M3_PALETTE mPalGreen = {
  {0x10,0x14,0x12}, {4, 16, 10}, 28,
  {0x1C,0x21,0x1E}, {0x26,0x2B,0x28}, {0x31,0x36,0x33},
  {0x6D,0xDB,0xAB}, {0x00,0x38,0x24}, {0x00,0x51,0x36}, {0xC4,0xFC,0xD9},
  {0x2F,0x4C,0x3E}, {0xB8,0xF0,0xD2},
  {0xE0,0xE4,0xE0}, {0xBD,0xC9,0xC1}, {0x87,0x94,0x8C}, {0x3E,0x49,0x42}
};

STATIC CONST M3_PALETTE mPalRed = {
  {0x16,0x11,0x11}, {18, 4, 4}, 55,
  {0x23,0x1B,0x1B}, {0x2E,0x23,0x23}, {0x3B,0x2E,0x2E},
  {0xFF,0x6B,0x62}, {0x56,0x08,0x0A}, {0x7D,0x16,0x1A}, {0xFF,0xDA,0xD6},
  {0x4B,0x26,0x26}, {0xFF,0xCE,0xC9},
  {0xED,0xE0,0xDF}, {0xD4,0xBF,0xBE}, {0x9E,0x8B,0x8A}, {0x52,0x43,0x42}
};

STATIC CONST M3_PALETTE mPalBlue = {
  {0x10,0x13,0x18}, {5, 11, 20}, 35,
  {0x1B,0x20,0x28}, {0x25,0x2B,0x35}, {0x31,0x38,0x44},
  {0x88,0xC4,0xFF}, {0x00,0x32,0x58}, {0x0B,0x48,0x78}, {0xD2,0xE8,0xFF},
  {0x2D,0x3F,0x56}, {0xC8,0xE2,0xFF},
  {0xE2,0xE5,0xEC}, {0xC0,0xC8,0xD6}, {0x8A,0x93,0xA4}, {0x40,0x49,0x57}
};

STATIC CONST M3_PALETTE mPalAmber = {
  {0x16,0x13,0x0E}, {18, 13, 4}, 38,
  {0x23,0x1F,0x18}, {0x2E,0x28,0x1F}, {0x3A,0x33,0x28},
  {0xF5,0xC4,0x51}, {0x42,0x2E,0x00}, {0x5E,0x43,0x00}, {0xFF,0xE5,0xA8},
  {0x4A,0x3D,0x22}, {0xF8,0xDF,0xA6},
  {0xEC,0xE3,0xD8}, {0xD1,0xC5,0xB4}, {0x9A,0x8F,0x7E}, {0x4E,0x46,0x39}
};

STATIC CONST M3_PALETTE mPalOrange = {
  {0x17,0x11,0x0E}, {20, 8, 4}, 45,
  {0x24,0x1C,0x18}, {0x2F,0x24,0x1F}, {0x3C,0x2E,0x28},
  {0xFF,0x8D,0x5C}, {0x53,0x1A,0x00}, {0x76,0x2A,0x06}, {0xFF,0xDB,0xCC},
  {0x4D,0x2F,0x22}, {0xFF,0xCE,0xBA},
  {0xEE,0xE0,0xDA}, {0xD6,0xC2,0xB9}, {0x9F,0x8C,0x84}, {0x53,0x44,0x3D}
};

STATIC CONST M3_PALETTE mPalPurple = {
  {0x13,0x11,0x18}, {11, 7, 20}, 45,
  {0x1F,0x1C,0x27}, {0x2A,0x26,0x35}, {0x36,0x31,0x43},
  {0xC8,0xB4,0xFF}, {0x32,0x1B,0x66}, {0x49,0x32,0x84}, {0xE8,0xDD,0xFF},
  {0x3D,0x32,0x57}, {0xDD,0xD0,0xFF},
  {0xE6,0xE1,0xEC}, {0xC9,0xC2,0xD4}, {0x93,0x8C,0xA0}, {0x48,0x42,0x54}
};

#define APPLE_TITANIUM          ((VCOL){ 0xE5, 0xE5, 0xEA })
#define M3_ERROR_RED            ((VCOL){ 0xFF, 0xB4, 0xAB })

/* Status & Telemetry/Diagnostic band geometry for <0.25ms 120Hz partial updates */
#define TELEM_BAND_Y0           540
#define TELEM_BAND_Y1           684
#define TELEM_BAND_H            (TELEM_BAND_Y1 - TELEM_BAND_Y0)
#define STATUS_BAND_Y0          2056
#define STATUS_BAND_Y1          2218
#define STATUS_BAND_H           (STATUS_BAND_Y1 - STATUS_BAND_Y0)

/* Compile-time layout & string-capacity invariants */
_Static_assert (sizeof (mExpLut) == 256U, "mExpLut must have 256 entries");
_Static_assert (VISOR_MAIN_COUNT == 4U && VISOR_MODES_COUNT == 7U, "Unexpected VisorUi menu item counts");
_Static_assert (TELEM_BAND_Y1 > TELEM_BAND_Y0 && STATUS_BAND_Y1 > STATUS_BAND_Y0, "Invalid UI band geometry");
_Static_assert (sizeof (((VISOR_UI_CTX *)0)->DiagBadge) >= 88U, "DiagBadge buffer too small");
_Static_assert (sizeof (((VISOR_UI_CTX *)0)->TelemetryPill) >= 96U, "TelemetryPill buffer too small");
_Static_assert (sizeof (((VISOR_UI_CTX *)0)->PreflightLine1) >= 96U, "PreflightLine1 buffer too small");

/* ========================================================================= */
/* SM8750 DPU 12.0 + BOE NT37801 120Hz Hardware Double-Buffering Engine      */
/* ========================================================================= */

#define DPU_GCC_DISP_PAGE             0x00127000ULL
#define DPU_GCC_DISP_AHB_CBCR         0x00127004ULL
#define DPU_MDSS_PHYS                 0x0AE00000ULL
#define DPU_MDSS_DSI_MAP_SIZE         0x00095000ULL
#define DPU_DSI0_PHYS                 0x0AE94000ULL
#define DPU_DISPCC_PHYS               0x0AF00000ULL
#define DPU_DISPCC_SIZE               0x00010000ULL
#define DPU_MDSS_GDSCR                0x9000U
#define DPU_SPLASH_PHYS               0xFC800000ULL
#define DPU_SPLASH_SIZE               0x02B00000ULL

#define DPU_MDP_OFF                   0x1000U
#define DPU_CTL(n)                    (DPU_MDP_OFF + 0x15000U + 0x1000U * (n))
#define DPU_CTL_FLUSH                 0x018U
#define DPU_CTL_START                 0x01CU
#define DPU_CTL_INTF_ACTIVE           0x0F4U
#define DPU_CTL_FLUSH_CTL             (1U << 17)
#define DPU_INTF1                     (DPU_MDP_OFF + 0x35000U)
#define DPU_INTF_FRAME_COUNT          0x0ACU
#define DPU_INTF_TEAR_SYNC_VSYNC      0x288U
#define DPU_INTF_TEAR_AUTOREFRESH     0x2B4U
#define DPU_SSPP_SRC_SIZE             0x00U
#define DPU_SSPP_SRC0_ADDR            0x14U

typedef struct {
  UINT32  Base;
  UINT32  Flush;
} DPU_SSPP_DESC;

STATIC CONST DPU_SSPP_DESC mDpuSspp[10] = {
  { 0x04000U, 1U << 0  }, { 0x06000U, 1U << 1  }, { 0x08000U, 1U << 2  }, { 0x0A000U, 1U << 18 },
  { 0x24000U, 1U << 11 }, { 0x26000U, 1U << 12 }, { 0x28000U, 1U << 24 },
  { 0x2A000U, 1U << 25 }, { 0x2C000U, 1U << 13 }, { 0x2E000U, 1U << 14 }
};

STATIC CONST UINT8 mNx789j120HzCmds[72][2] = {
  {0xfe,0x00}, {0x2f,0x05}, {0xfe,0x5a}, {0x4a,0x1a}, {0x4b,0x00}, {0x52,0x06}, {0x53,0x08}, {0x55,0x00},
  {0x5e,0x00}, {0x60,0x00}, {0x61,0x00}, {0x66,0x00}, {0x69,0x00}, {0x6e,0x00}, {0x70,0x00}, {0x76,0x00},
  {0x78,0x00}, {0x7e,0x00}, {0x86,0x00}, {0x91,0x12}, {0x92,0x0a}, {0x93,0x10}, {0x94,0x06}, {0x98,0x10},
  {0x99,0x00}, {0x9b,0x06}, {0x9c,0x00}, {0xa2,0x00}, {0xa7,0x00}, {0xaa,0x00}, {0xab,0x00}, {0xb0,0x00},
  {0xb3,0x00}, {0xb8,0x00}, {0xba,0x00}, {0xc0,0x00}, {0xc8,0x00}, {0xd0,0x00}, {0xdb,0x66}, {0xdc,0x5a},
  {0xdd,0x40}, {0xde,0x30}, {0xe2,0x55}, {0xe3,0x3c}, {0xe4,0x36}, {0xe5,0x10}, {0xe6,0x00}, {0xea,0x20},
  {0xeb,0x1e}, {0xf0,0x00}, {0xf3,0x15}, {0xf4,0x16}, {0xf9,0x00}, {0xfe,0x5b}, {0x01,0x12}, {0x02,0x12},
  {0x07,0x00}, {0x09,0x0d}, {0x0f,0x00}, {0x11,0x0a}, {0x19,0x06}, {0x36,0x10}, {0x37,0x00}, {0x3f,0x00},
  {0x45,0xfe}, {0x46,0x00}, {0x47,0x00}, {0x4d,0xfa}, {0x55,0x00}, {0x56,0x00}, {0x5e,0x00}, {0xfe,0x00}
};

STATIC UINT64 ReadCntvct (VOID) {
  UINT64 V;
  __asm__ volatile ("mrs %0, cntvct_el0" : "=r" (V));
  return V;
}

STATIC UINT64 ReadCntfrq (VOID) {
  UINT64 V;
  __asm__ volatile ("mrs %0, cntfrq_el0" : "=r" (V));
  return (V != 0ULL) ? V : 19200000ULL;
}

STATIC UINT32 MmioRd32 (UINT64 Pa) { return *(volatile UINT32 *)(UINTN)Pa; }
STATIC VOID   MmioWr32 (UINT64 Pa, UINT32 V) { *(volatile UINT32 *)(UINTN)Pa = V; __asm__ volatile ("dsb sy" ::: "memory"); }

STATIC BOOLEAN DpuPaMapped (UINT64 Pa) {
  UINT64 Par = 1ULL;
  __asm__ volatile ("at s1e1r, %1\nisb\nmrs %0, par_el1\n" : "=r" (Par) : "r" (Pa) : "memory");
  return (Par & 1ULL) == 0ULL;
}

STATIC BOOLEAN DpuEnsureMmio (UINT64 Base, UINT64 Size) {
  BOOLEAN All = TRUE;
  for (UINT64 Off = 0; Off < Size; Off += 4096ULL) {
    if (!DpuPaMapped (Base + Off)) { All = FALSE; break; }
  }
  if (All) return TRUE;
  EFI_CPU_ARCH_PROTOCOL *Cpu = NULL;
  if (EFI_ERROR (gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&Cpu)) || Cpu == NULL) return FALSE;
  if (EFI_ERROR (Cpu->SetMemoryAttributes (Cpu, Base, Size, EFI_MEMORY_UC))) return FALSE;
  for (UINT64 Off = 0; Off < Size; Off += 4096ULL) {
    if (!DpuPaMapped (Base + Off)) return FALSE;
  }
  return TRUE;
}

STATIC BOOLEAN DpuBranchOn (UINT64 Cbcr) {
  UINT32 Was = MmioRd32 (Cbcr);
  if ((Was & 1U) == 0U) MmioWr32 (Cbcr, Was | 1U);
  for (UINT32 i = 0; i < 200U && (MmioRd32 (Cbcr) & 0x80000000U) != 0U; i++) gBS->Stall (5);
  UINT32 Now = MmioRd32 (Cbcr);
  return ((Now & 0x80000000U) == 0U) || ((Now & 2U) != 0U);
}

STATIC BOOLEAN DpuClocksOn (VOID) {
  if (!DpuBranchOn (DPU_GCC_DISP_AHB_CBCR)) return FALSE;
  if ((MmioRd32 (DPU_DISPCC_PHYS + DPU_MDSS_GDSCR) & 0x80000000U) == 0U) return FALSE;
  if (!DpuBranchOn (DPU_DISPCC_PHYS + 0x80B0ULL)) return FALSE;
  (VOID)DpuBranchOn (DPU_DISPCC_PHYS + 0xC004ULL);
  (VOID)DpuBranchOn (DPU_DISPCC_PHYS + 0xA028ULL);
  if (!DpuBranchOn (DPU_DISPCC_PHYS + 0x8010ULL)) return FALSE;
  (VOID)DpuBranchOn (DPU_DISPCC_PHYS + 0x8030ULL);
  return TRUE;
}

STATIC INT32 DsiSendDcs2 (UINT8 Reg, UINT8 Val) {
  CONST UINT32 EnableMask = 0xA222AA02U;
  if ((MmioRd32 (DPU_DSI0_PHYS + 0x04ULL) & 1U) == 0U || MmioRd32 (DPU_DSI0_PHYS + 0x15CULL) != 0U) return -19;
  UINT32 n;
  for (n = 0; n < 2000U && (MmioRd32 (DPU_DSI0_PHYS + 0x08ULL) & 6U) != 0U; n++) gBS->Stall (10);
  if (n == 2000U) return -16;

  UINT32 Dma     = MmioRd32 (DPU_DSI0_PHYS + 0x3CULL);
  UINT32 Dma1    = MmioRd32 (DPU_DSI0_PHYS + 0x390ULL);
  UINT32 Length  = MmioRd32 (DPU_DSI0_PHYS + 0x4CULL);
  UINT32 Enables = MmioRd32 (DPU_DSI0_PHYS + 0x110ULL) & EnableMask;
  UINT32 Payload = 0xFFFF0000U | ((UINT32)Val << 8) | (UINT32)Reg;

  MmioWr32 (DPU_DSI0_PHYS + 0x110ULL, Enables | 1U);
  MmioWr32 (DPU_DSI0_PHYS + 0x15CULL, 0x30006U);
  MmioWr32 (DPU_DSI0_PHYS + 0x17CULL, 0xC0390002U);
  MmioWr32 (DPU_DSI0_PHYS + 0x17CULL, Payload);
  MmioWr32 (DPU_DSI0_PHYS + 0x3CULL, (Dma & ~0xC0000000U) | 0x14000000U);
  MmioWr32 (DPU_DSI0_PHYS + 0x390ULL, Dma1 & ~2U);
  MmioWr32 (DPU_DSI0_PHYS + 0x4CULL, 8U);
  MmioWr32 (DPU_DSI0_PHYS + 0x90ULL, 1U);
  for (n = 0; n < 5000U && (MmioRd32 (DPU_DSI0_PHYS + 0x110ULL) & 1U) == 0U; n++) gBS->Stall (10);
  MmioWr32 (DPU_DSI0_PHYS + 0x110ULL, Enables | 1U);
  MmioWr32 (DPU_DSI0_PHYS + 0x15CULL, 0U);
  MmioWr32 (DPU_DSI0_PHYS + 0x1ECULL, 1U); gBS->Stall (1); MmioWr32 (DPU_DSI0_PHYS + 0x1ECULL, 0U);
  MmioWr32 (DPU_DSI0_PHYS + 0x3CULL, Dma);
  MmioWr32 (DPU_DSI0_PHYS + 0x390ULL, Dma1);
  MmioWr32 (DPU_DSI0_PHYS + 0x4CULL, Length);
  return (n == 5000U) ? -110 : 0;
}

STATIC UINT32 DpuMeasureFramesMs (UINT32 Ms) {
  UINT32 F0 = MmioRd32 (DPU_MDSS_PHYS + DPU_INTF1 + DPU_INTF_FRAME_COUNT);
  gBS->Stall ((UINTN)Ms * 1000U);
  return MmioRd32 (DPU_MDSS_PHYS + DPU_INTF1 + DPU_INTF_FRAME_COUNT) - F0;
}

STATIC BOOLEAN DpuFlushTaken (VISOR_DPU_CTX *Dpu, UINT32 LimitUs) {
  UINT64 FlushReg = DPU_MDSS_PHYS + DPU_CTL (Dpu->CtlIdx) + DPU_CTL_FLUSH;
  for (UINT32 Waited = 0; Waited < LimitUs; Waited += 40U) {
    if ((MmioRd32 (FlushReg) & Dpu->FlushMask) == 0U) return TRUE;
    gBS->Stall (40);
  }
  return (MmioRd32 (FlushReg) & Dpu->FlushMask) == 0U;
}

STATIC VOID DpuKick (VISOR_DPU_CTX *Dpu) {
  __asm__ volatile ("dsb sy" ::: "memory");
  MmioWr32 (DPU_MDSS_PHYS + DPU_CTL (Dpu->CtlIdx) + DPU_CTL_FLUSH, Dpu->FlushMask);
  if (Dpu->NeedStart) MmioWr32 (DPU_MDSS_PHYS + DPU_CTL (Dpu->CtlIdx) + DPU_CTL_START, 1U);
}

STATIC VOID DpuEnable120Hz (VISOR_DPU_CTX *Dpu) {
  UINT64 IntfBase = DPU_MDSS_PHYS + DPU_INTF1;
  UINT32 Vs = MmioRd32 (IntfBase + DPU_INTF_TEAR_SYNC_VSYNC);
  UINT32 Ar = MmioRd32 (IntfBase + DPU_INTF_TEAR_AUTOREFRESH);
  UINT32 Ar1x = Ar;
  Dpu->SavedVsync = Vs; Dpu->SavedAr = Ar;
  if ((Ar & 0x80000000U) != 0U && (Ar & 0xFFFFU) > 1U) {
    Ar1x = (Ar & ~0xFFFFU) | 1U;
    MmioWr32 (IntfBase + DPU_INTF_TEAR_AUTOREFRESH, Ar1x);
    Dpu->TearModified = TRUE;
  }
  if ((MmioRd32 (DPU_DSI0_PHYS + 0x04ULL) & 1U) == 0U || MmioRd32 (DPU_DSI0_PHYS + 0x15CULL) != 0U) {
    Dpu->MeasuredHz = 60U; return;
  }
  if ((Ar1x & 0x80000000U) != 0U) MmioWr32 (IntfBase + DPU_INTF_TEAR_AUTOREFRESH, Ar1x & ~0x80000000U);
  for (UINT32 w = 0; w < 4000U && (MmioRd32 (DPU_DSI0_PHYS + 0x08ULL) & 6U) != 0U; w++) gBS->Stall (10);

  BOOLEAN Ok = TRUE;
  for (UINT32 k = 0; k < 72U; k++) {
    if (DsiSendDcs2 (mNx789j120HzCmds[k][0], mNx789j120HzCmds[k][1]) != 0) { Ok = FALSE; break; }
    gBS->Stall (20);
  }
  if (!Ok) { MmioWr32 (IntfBase + DPU_INTF_TEAR_AUTOREFRESH, Ar1x); Dpu->MeasuredHz = 60U; return; }

  UINT32 VsCur = MmioRd32 (IntfBase + DPU_INTF_TEAR_SYNC_VSYNC);
  UINT32 Cnt   = VsCur & 0x7FFFFU;
  if (Cnt >= 80U && Cnt <= 200U) {
    MmioWr32 (IntfBase + DPU_INTF_TEAR_SYNC_VSYNC, (VsCur & ~0x7FFFFU) | (Cnt / 2U));
    Dpu->TearModified = TRUE;
  }
  MmioWr32 (IntfBase + DPU_INTF_TEAR_AUTOREFRESH, Ar1x);

  UINT32 D = DpuMeasureFramesMs (60);
  if (D >= 5U) {
    Dpu->Hz120Active = TRUE;
    Dpu->MeasuredHz  = (D * 1000U) / 60U;
  } else {
    if ((Ar1x & 0x80000000U) != 0U) MmioWr32 (IntfBase + DPU_INTF_TEAR_AUTOREFRESH, Ar1x & ~0x80000000U);
    (VOID)DsiSendDcs2 (0xFE, 0x00); gBS->Stall (20);
    (VOID)DsiSendDcs2 (0x2F, 0x07); gBS->Stall (20);
    MmioWr32 (IntfBase + DPU_INTF_TEAR_SYNC_VSYNC, Dpu->SavedVsync);
    MmioWr32 (IntfBase + DPU_INTF_TEAR_AUTOREFRESH, Ar1x);
    Dpu->MeasuredHz = 60U;
  }
}

STATIC VOID DpuInit (VISOR_UI_CTX *Ctx) {
  if (Ctx == NULL) return;
  VISOR_DPU_CTX *Dpu = &Ctx->Dpu;
  ZeroMem (Dpu, sizeof (*Dpu));
  Dpu->Shown = -1; Dpu->MeasuredHz = 60U;

  UINT64 FbPa = (UINT64)(UINTN)Ctx->Fb;
  UINT64 FrameBytes = (UINT64)Ctx->Stride * 4ULL * Ctx->Height;
  if (FbPa < DPU_SPLASH_PHYS || FbPa + FrameBytes > DPU_SPLASH_PHYS + DPU_SPLASH_SIZE) return;
  if (!DpuEnsureMmio (DPU_GCC_DISP_PAGE, 0x1000ULL) ||
      !DpuEnsureMmio (DPU_DISPCC_PHYS, DPU_DISPCC_SIZE) ||
      !DpuEnsureMmio (DPU_MDSS_PHYS, DPU_MDSS_DSI_MAP_SIZE)) return;
  if (!DpuClocksOn ()) return;
  Dpu->MmioReady = TRUE;

  DpuEnable120Hz (Dpu);

  for (UINT32 p = 0; p < 10U; p++) {
    UINT64 Base = DPU_MDSS_PHYS + DPU_MDP_OFF + mDpuSspp[p].Base;
    UINT32 Addr = MmioRd32 (Base + DPU_SSPP_SRC0_ADDR);
    UINT32 Sz   = MmioRd32 (Base + DPU_SSPP_SRC_SIZE);
    if (Addr != 0U && Sz != 0U && Addr >= (UINT32)FbPa && Addr < (UINT32)(FbPa + FrameBytes)) {
      Dpu->PipeMask |= (1U << p); Dpu->FlushMask |= mDpuSspp[p].Flush;
      Dpu->OrigSrc0[p] = Addr; Dpu->PipeAddrOff[p] = Addr - (UINT32)FbPa;
    }
  }
  if (Dpu->PipeMask == 0U) return;

  Dpu->CtlIdx = 0xFFFFFFFFU;
  for (UINT32 n = 0; n < 6U; n++) {
    if ((MmioRd32 (DPU_MDSS_PHYS + DPU_CTL (n) + DPU_CTL_INTF_ACTIVE) & 0x6U) != 0U) { Dpu->CtlIdx = n; break; }
  }
  if (Dpu->CtlIdx == 0xFFFFFFFFU) return;
  Dpu->FlushMask |= DPU_CTL_FLUSH_CTL;

  UINT64 BufBytes = (FrameBytes + 0xFFFFFULL) & ~0xFFFFFULL;
  UINT64 At       = (FbPa + FrameBytes + 0xFFFFFULL) & ~0xFFFFFULL;
  if (At + 2ULL * BufBytes > DPU_SPLASH_PHYS + DPU_SPLASH_SIZE) return;

  Dpu->BufBytes = (UINT32)BufBytes;
  Dpu->BufPa[0] = (UINT32)At;
  Dpu->BufPa[1] = (UINT32)(At + BufBytes);
  Dpu->Buf[0]   = (UINT32 *)(UINTN)Dpu->BufPa[0];
  Dpu->Buf[1]   = (UINT32 *)(UINTN)Dpu->BufPa[1];

  EFI_CPU_ARCH_PROTOCOL *Cpu = NULL;
  if (!EFI_ERROR (gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&Cpu)) && Cpu != NULL) {
    WriteBackInvalidateDataCacheRange (Dpu->Buf[0], (UINTN)(2ULL * BufBytes));
    if (!EFI_ERROR (Cpu->SetMemoryAttributes (Cpu, At, 2ULL * BufBytes, EFI_MEMORY_WC | EFI_MEMORY_XP))) {
      Dpu->BufIsWc = TRUE;
    }
  }

  DpuKick (Dpu);
  if (!DpuFlushTaken (Dpu, 50000U)) {
    Dpu->NeedStart = TRUE;
    DpuKick (Dpu);
    if (!DpuFlushTaken (Dpu, 50000U)) return;
  }
  Dpu->Ready = TRUE;
}

STATIC VOID DpuFlipBuffer (VISOR_UI_CTX *Ctx, INT32 NextIdx) {
  if (Ctx == NULL) return;
  VISOR_DPU_CTX *Dpu = &Ctx->Dpu;
  if (!Dpu->Ready) return;
  if (Dpu->BufIsWc) __asm__ volatile ("dsb sy" ::: "memory");
  else WriteBackDataCacheRange (Dpu->Buf[NextIdx], (UINTN)Ctx->Stride * 4U * Ctx->Height);
  for (UINT32 p = 0; p < 10U; p++) {
    if ((Dpu->PipeMask & (1U << p)) != 0U) {
      UINT64 Base = DPU_MDSS_PHYS + DPU_MDP_OFF + mDpuSspp[p].Base;
      MmioWr32 (Base + DPU_SSPP_SRC0_ADDR, Dpu->BufPa[NextIdx] + Dpu->PipeAddrOff[p]);
    }
  }
  DpuKick (Dpu);
  Dpu->Shown = NextIdx; Dpu->Pending = TRUE;
}

STATIC UINT32 *DpuAcquireBack (VISOR_UI_CTX *Ctx, INT32 *OutNextIdx) {
  if (Ctx == NULL) return NULL;
  VISOR_DPU_CTX *Dpu = &Ctx->Dpu;
  if (Dpu->Pending) { (VOID)DpuFlushTaken (Dpu, 25000U); Dpu->Pending = FALSE; }
  INT32 Next = (Dpu->Shown == 0) ? 1 : 0;
  *OutNextIdx = Next;
  return Dpu->Buf[Next];
}

/* ========================================================================= */
/* Pure-Integer Core Math, Geometry, Vector Material Icons & Fonts           */
/* ========================================================================= */

STATIC UINT32 ISqrt32 (UINT32 N) {
  if (N == 0) return 0;
  UINT32 X = N, Y = (X + 1U) >> 1;
  while (Y < X) { X = Y; Y = (X + N / X) >> 1; }
  return X;
}

STATIC INT32 ClampI32 (INT32 V, INT32 Lo, INT32 Hi) {
  if (V < Lo) return Lo;
  if (V > Hi) return Hi;
  return V;
}

STATIC UINT32 EaseSpring256 (UINT32 T) {
  if (T >= 256U) return 256U;
  UINT32 U = 256U - T, U2 = (U * U) >> 8, U3 = (U2 * U) >> 8, U4 = (U2 * U2) >> 8;
  UINT32 Rem = (U3 * 102U + U4 * 154U + 128U) >> 8;
  return (Rem >= 256U) ? 0U : (256U - Rem);
}

STATIC UINT8 *UnpackPackBits (const UINT8 *In, UINT32 PackedSize, UINT32 UnpackedSize) {
  UINT8 *Out = AllocatePool (UnpackedSize);
  if (Out == NULL) return NULL;
  const UINT8 *End = In + PackedSize;
  UINT32 O = 0;
  while (In < End && O < UnpackedSize) {
    INT8 N = (INT8)(*In++);
    if (N >= 0) {
      UINT32 Cnt = (UINT32)N + 1U;
      while (Cnt-- && In < End && O < UnpackedSize) Out[O++] = *In++;
    } else if (N != -128) {
      if (In >= End) break;
      UINT32 Cnt = (UINT32)(1 - (INT32)N);
      UINT8 V = *In++;
      while (Cnt-- && O < UnpackedSize) Out[O++] = V;
    }
  }
  while (O < UnpackedSize) Out[O++] = 0;
  return Out;
}

STATIC VOID BlendPixel (UINT32 *Dst, UINT8 R, UINT8 G, UINT8 B, UINT32 A) {
  if (A == 0) return;
  if (A >= 255) { *Dst = 0xFF000000U | ((UINT32)R << 16) | ((UINT32)G << 8) | (UINT32)B; return; }
  UINT32 P  = *Dst;
  UINT32 Br = (P >> 16) & 0xFFU, Bg = (P >> 8) & 0xFFU, Bb = P & 0xFFU;
  UINT32 Ia = 255U - A;
  UINT32 Nr = (R * A + Br * Ia + 127U) / 255U;
  UINT32 Ng = (G * A + Bg * Ia + 127U) / 255U;
  UINT32 Nb = (B * A + Bb * Ia + 127U) / 255U;
  *Dst = 0xFF000000U | (Nr << 16) | (Ng << 8) | Nb;
}

STATIC UINT32 RoundRectCoverage (INT32 I, INT32 J, INT32 W, INT32 H, INT32 R) {
  INT32 Dx = 0, Dy = 0;
  if (I < R) Dx = R - 1 - I; else if (I >= W - R) Dx = I - (W - R);
  if (J < R) Dy = R - 1 - J; else if (J >= H - R) Dy = J - (H - R);
  if (Dx == 0 || Dy == 0) return 255U;
  UINT32 Dist4 = ISqrt32 ((UINT32)(Dx * Dx + Dy * Dy) * 16U);
  INT32 Rim = R * 4 - (INT32)Dist4;
  if (Rim >= 4) return 255U;
  if (Rim <= 0) return 0U;
  return (UINT32)(Rim * 64);
}

STATIC VOID FillRoundRectBuf (UINT32 *Buf, UINT32 Wc, UINT32 Hc, INT32 X, INT32 Y, INT32 W, INT32 H, INT32 R, VCOL C, UINT32 A) {
  if (A == 0 || W <= 0 || H <= 0) return;
  if (R * 2 > W) R = W / 2;
  if (R * 2 > H) R = H / 2;
  for (INT32 j = 0; j < H; j++) {
    INT32 Py = Y + j;
    if (Py < 0 || Py >= (INT32)Hc) continue;
    UINT32 *Row = Buf + (UINTN)Py * Wc;
    if (j >= R && j < H - R) {
      INT32 X0 = X < 0 ? 0 : X;
      INT32 X1 = (X + W > (INT32)Wc) ? (INT32)Wc : (X + W);
      for (INT32 x = X0; x < X1; x++) BlendPixel (&Row[x], C.R, C.G, C.B, A);
    } else {
      for (INT32 i = 0; i < W; i++) {
        INT32 Px = X + i;
        if (Px < 0 || Px >= (INT32)Wc) continue;
        UINT32 Cov = RoundRectCoverage (i, j, W, H, R);
        if (Cov == 0) continue;
        BlendPixel (&Row[Px], C.R, C.G, C.B, (A * Cov) / 255U);
      }
    }
  }
}

STATIC VOID StrokeRoundRectBuf (UINT32 *Buf, UINT32 Wc, UINT32 Hc, INT32 X, INT32 Y, INT32 W, INT32 H, INT32 R, INT32 Thick, VCOL C, UINT32 A) {
  if (A == 0 || W <= 0 || H <= 0 || Thick <= 0) return;
  if (R * 2 > W) R = W / 2;
  if (R * 2 > H) R = H / 2;
  INT32 Ri = (R > Thick) ? (R - Thick) : 0;
  for (INT32 j = 0; j < H; j++) {
    INT32 Py = Y + j;
    if (Py < 0 || Py >= (INT32)Hc) continue;
    UINT32 *Row = Buf + (UINTN)Py * Wc;
    BOOLEAN TopBot = (j < R || j >= H - R);
    for (INT32 i = 0; i < W; i++) {
      if (!TopBot && i >= Thick && i < W - Thick) { i = W - Thick - 1; continue; }
      INT32 Px = X + i;
      if (Px < 0 || Px >= (INT32)Wc) continue;
      UINT32 OutCov = RoundRectCoverage (i, j, W, H, R);
      if (OutCov == 0) continue;
      UINT32 InCov = 0;
      if (i >= Thick && i < W - Thick && j >= Thick && j < H - Thick) {
        InCov = RoundRectCoverage (i - Thick, j - Thick, W - 2 * Thick, H - 2 * Thick, Ri);
      }
      if (OutCov > InCov) BlendPixel (&Row[Px], C.R, C.G, C.B, (A * (OutCov - InCov)) / 255U);
    }
  }
}

STATIC VOID FillCircleBuf (UINT32 *Buf, UINT32 Wc, UINT32 Hc, INT32 Cx, INT32 Cy, INT32 R, VCOL C, UINT32 A) {
  FillRoundRectBuf (Buf, Wc, Hc, Cx - R, Cy - R, R * 2, R * 2, R, C, A);
}

/* Thick anti-aliased line segment for crisp vector Material Symbols */
STATIC VOID DrawCapsuleLine (UINT32 *Buf, UINT32 Wc, UINT32 Hc, INT32 X0, INT32 Y0, INT32 X1, INT32 Y1, INT32 Rad, VCOL C, UINT32 A) {
  INT32 MinX = (X0 < X1 ? X0 : X1) - Rad - 1;
  INT32 MaxX = (X0 > X1 ? X0 : X1) + Rad + 1;
  INT32 MinY = (Y0 < Y1 ? Y0 : Y1) - Rad - 1;
  INT32 MaxY = (Y0 > Y1 ? Y0 : Y1) + Rad + 1;
  INT32 Vx = X1 - X0, Vy = Y1 - Y0;
  INT32 Len2 = Vx * Vx + Vy * Vy;
  if (Len2 == 0) { FillCircleBuf (Buf, Wc, Hc, X0, Y0, Rad, C, A); return; }
  for (INT32 py = MinY; py <= MaxY; py++) {
    if (py < 0 || py >= (INT32)Hc) continue;
    UINT32 *Row = Buf + (UINTN)py * Wc;
    for (INT32 px = MinX; px <= MaxX; px++) {
      if (px < 0 || px >= (INT32)Wc) continue;
      INT32 T = ((px - X0) * Vx + (py - Y0) * Vy) * 256 / Len2;
      if (T < 0) T = 0; else if (T > 256) T = 256;
      INT32 Dx = (px - X0) * 256 - T * Vx;
      INT32 Dy = (py - Y0) * 256 - T * Vy;
      INT32 D4 = (INT32)(ISqrt32 ((UINT32)((Dx >> 6) * (Dx >> 6) + (Dy >> 6) * (Dy >> 6))));
      INT32 Rim = Rad * 4 - D4;
      if (Rim <= 0) continue;
      UINT32 Cov = (Rim >= 4) ? 255U : (UINT32)(Rim * 64);
      BlendPixel (&Row[px], C.R, C.G, C.B, (A * Cov) / 255U);
    }
  }
}

/* Crisp Material Symbol Vector Icons for Other Modes & Page 2 */
STATIC VOID DrawGridIcon (UINT32 *Buf, UINT32 Wc, UINT32 Hc, INT32 Cx, INT32 Cy, INT32 Sz, VCOL C, UINT32 A) {
  INT32 Cell = (Sz * 38) / 100;
  INT32 Gap  = (Sz * 12) / 100;
  INT32 R    = Cell / 3;
  INT32 Off  = (Cell + Gap) / 2;
  FillRoundRectBuf (Buf, Wc, Hc, Cx - Off - Cell / 2, Cy - Off - Cell / 2, Cell, Cell, R, C, A);
  FillRoundRectBuf (Buf, Wc, Hc, Cx + Off - Cell / 2, Cy - Off - Cell / 2, Cell, Cell, R, C, A);
  FillRoundRectBuf (Buf, Wc, Hc, Cx - Off - Cell / 2, Cy + Off - Cell / 2, Cell, Cell, R, C, A);
  FillRoundRectBuf (Buf, Wc, Hc, Cx + Off - Cell / 2, Cy + Off - Cell / 2, Cell, Cell, R, C, A);
}

STATIC VOID DrawRecoveryIcon (UINT32 *Buf, UINT32 Wc, UINT32 Hc, INT32 Cx, INT32 Cy, INT32 Sz, VCOL C, UINT32 A) {
  INT32 R = (Sz * 46) / 100;
  StrokeRoundRectBuf (Buf, Wc, Hc, Cx - R, Cy - R, R * 2, R * 2, R / 2, 7, C, A);
  INT32 Arm = (Sz * 24) / 100;
  FillRoundRectBuf (Buf, Wc, Hc, Cx - Arm, Cy - 5, Arm * 2, 10, 5, C, A);
  FillRoundRectBuf (Buf, Wc, Hc, Cx - 5, Cy - Arm, 10, Arm * 2, 5, C, A);
}

STATIC VOID DrawFastbootIcon (UINT32 *Buf, UINT32 Wc, UINT32 Hc, INT32 Cx, INT32 Cy, INT32 Sz, VCOL C, UINT32 A) {
  INT32 W = (Sz * 88) / 100, H = (Sz * 70) / 100;
  StrokeRoundRectBuf (Buf, Wc, Hc, Cx - W / 2, Cy - H / 2, W, H, 14, 7, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx - W / 4, Cy - 12, Cx - W / 4 + 14, Cy,      4, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx - W / 4, Cy + 12, Cx - W / 4 + 14, Cy,      4, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx + 2,     Cy + 12, Cx + W / 4 + 2,  Cy + 12, 4, C, A);
}

STATIC VOID DrawEdlIcon (UINT32 *Buf, UINT32 Wc, UINT32 Hc, INT32 Cx, INT32 Cy, INT32 Sz, VCOL C, UINT32 A) {
  INT32 Arm = (Sz * 32) / 100;
  DrawCapsuleLine (Buf, Wc, Hc, Cx, Cy - Arm, Cx, Cy + 10, 5, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx - 16, Cy - 4, Cx, Cy + 12, 5, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx + 16, Cy - 4, Cx, Cy + 12, 5, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx - Arm, Cy + Arm - 4, Cx + Arm, Cy + Arm - 4, 5, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx - Arm, Cy + Arm - 14, Cx - Arm, Cy + Arm - 4, 5, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx + Arm, Cy + Arm - 14, Cx + Arm, Cy + Arm - 4, 5, C, A);
}

STATIC VOID DrawRebootIcon (UINT32 *Buf, UINT32 Wc, UINT32 Hc, INT32 Cx, INT32 Cy, INT32 Sz, VCOL C, UINT32 A) {
  INT32 R = (Sz * 38) / 100;
  StrokeRoundRectBuf (Buf, Wc, Hc, Cx - R, Cy - R, R * 2, R * 2, R, 7, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx + R - 14, Cy - R + 2, Cx + R + 2, Cy - R + 16, 4, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx + R + 2,  Cy - R + 2, Cx + R + 2, Cy - R + 16, 4, C, A);
}

STATIC VOID DrawShieldIcon (UINT32 *Buf, UINT32 Wc, UINT32 Hc, INT32 Cx, INT32 Cy, INT32 Sz, VCOL C, UINT32 A) {
  INT32 Hw = (Sz * 36) / 100, Hh = (Sz * 42) / 100;
  DrawCapsuleLine (Buf, Wc, Hc, Cx, Cy - Hh, Cx + Hw, Cy - Hh / 2, 4, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx, Cy - Hh, Cx - Hw, Cy - Hh / 2, 4, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx - Hw, Cy - Hh / 2, Cx - Hw + 4, Cy + Hh / 4, 4, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx + Hw, Cy - Hh / 2, Cx + Hw - 4, Cy + Hh / 4, 4, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx - Hw + 4, Cy + Hh / 4, Cx, Cy + Hh, 4, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx + Hw - 4, Cy + Hh / 4, Cx, Cy + Hh, 4, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx - Hw / 2 + 4, Cy + 2, Cx - 3, Cy + Hh / 3, 4, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx - 3, Cy + Hh / 3, Cx + Hw / 2 - 2, Cy - Hh / 4, 4, C, A);
}

STATIC VOID DrawBackArrowIcon (UINT32 *Buf, UINT32 Wc, UINT32 Hc, INT32 Cx, INT32 Cy, INT32 Sz, VCOL C, UINT32 A) {
  INT32 Arm = (Sz * 34) / 100;
  DrawCapsuleLine (Buf, Wc, Hc, Cx - Arm, Cy, Cx + Arm, Cy, 4, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx - Arm, Cy, Cx - 2, Cy - 14, 4, C, A);
  DrawCapsuleLine (Buf, Wc, Hc, Cx - Arm, Cy, Cx - 2, Cy + 14, 4, C, A);
}

/* ---- Visor Sub-Pixel Anti-Aliased Fonts ---- */

#define VFIXQ         16
#define VFIXONE       (1 << VFIXQ)
#define VGLYPH_PAD    1
#define VGLYPH_SLOTS  256

typedef struct {
  const VISOR_FONT *Font;
  UINT16           Cp, Px;
  UINT8            Valid;
  UINT16           W, H;
  INT16            Ox, Oy;
  UINT8            *Cov;
} VGLYPH_ENTRY;

STATIC VGLYPH_ENTRY mGlyphCache[VGLYPH_SLOTS];

STATIC VOID CovAxis (
  const UINT8 *Src, UINTN Sn, UINTN Sstride,
  UINT8 *Dst, UINTN Dn, UINTN Dstride,
  UINTN Lines, UINTN LineSrc, UINTN LineDst, UINTN Step
  )
{
  UINTN Width = Step < VFIXONE ? VFIXONE : Step;
  UINTN Half  = Width / 2;
  for (UINTN i = 0; i < Dn; i++) {
    INTN C  = ((INTN)i - VGLYPH_PAD) * (INTN)Step + (INTN)(Step / 2);
    INTN Lo = C - (INTN)Half, Hi = C + (INTN)Half;
    INTN K0 = Lo >> VFIXQ, K1 = (Hi + VFIXONE - 1) >> VFIXQ;
    if (K0 < 0) K0 = 0;
    if (K1 > (INTN)Sn) K1 = (INTN)Sn;
    for (UINTN l = 0; l < Lines; l++) {
      const UINT8 *S = Src + l * LineSrc;
      UINT64 Acc = 0;
      for (INTN k = K0; k < K1; k++) {
        INTN A = (k << VFIXQ), B = A + VFIXONE;
        if (A < Lo) A = Lo;
        if (B > Hi) B = Hi;
        if (B <= A) continue;
        Acc += (UINT64)S[(UINTN)k * Sstride] * (UINT64)(B - A);
      }
      UINT64 V = (Acc + (Width >> 1)) / Width;
      if (V > 255) V = 255;
      Dst[l * LineDst + i * Dstride] = (UINT8)V;
    }
  }
}

STATIC INTN ScaleMetric (INTN V, UINTN Dh, UINTN Size) {
  INTN Num = V * (INTN)Dh, Half = (INTN)Size / 2;
  return (Num >= 0) ? (Num + Half) / (INTN)Size : -((-Num + Half) / (INTN)Size);
}

STATIC VGLYPH_ENTRY *GlyphGet (VISOR_UI_CTX *Ctx, const VISOR_FONT *F, UINT16 Cp, UINTN Dh) {
  const UINT8 *BaseCov = (F == &gVisorFontSans) ? Ctx->FontCovSans : Ctx->FontCovMono;
  if (BaseCov == NULL || Dh == 0) return NULL;
  if (Cp < F->First || Cp > F->Last) Cp = '?';
  UINTN Tag  = (F == &gVisorFontSans) ? 1U : 2U;
  UINTN Slot = ((UINTN)Cp * 2654435761U + Dh * 97U + Tag * 31U) & (VGLYPH_SLOTS - 1U);
  VGLYPH_ENTRY *E = &mGlyphCache[Slot];
  if (E->Valid && E->Font == F && E->Cp == Cp && E->Px == Dh) return E;

  const VISOR_GLYPH *G = &F->Glyphs[Cp - F->First];
  if (E->Cov != NULL) { FreePool (E->Cov); E->Cov = NULL; }
  E->Valid = 1; E->Font = F; E->Cp = Cp; E->Px = (UINT16)Dh;
  E->W = E->H = 0; E->Ox = E->Oy = 0;
  if (G->W == 0 || G->H == 0) return E;

  UINTN Size = F->Size, Step = ((UINTN)Size << VFIXQ) / Dh;
  UINTN Dw   = ((UINTN)G->W * Dh + Size - 1) / Size + 2 * VGLYPH_PAD;
  UINTN Dhh  = ((UINTN)G->H * Dh + Size - 1) / Size + 2 * VGLYPH_PAD;
  if (Dw == 0 || Dhh == 0 || Dw > 512 || Dhh > 512) return E;

  UINT8 *Tmp = AllocatePool (Dw * G->H);
  UINT8 *Out = AllocatePool (Dw * Dhh);
  if (Tmp == NULL || Out == NULL) {
    if (Tmp) FreePool (Tmp);
    if (Out) FreePool (Out);
    return E;
  }
  const UINT8 *Cov = BaseCov + G->PixelOffset;
  CovAxis (Cov, G->W, 1, Tmp, Dw, 1, G->H, G->W, Dw, Step);
  CovAxis (Tmp, G->H, Dw, Out, Dhh, Dw, Dw, 1, 1, Step);
  FreePool (Tmp);
  E->Cov = Out; E->W = (UINT16)Dw; E->H = (UINT16)Dhh;
  E->Ox = -VGLYPH_PAD; E->Oy = -VGLYPH_PAD;
  return E;
}

STATIC UINTN TextWidthPx (const VISOR_FONT *F, CONST CHAR8 *Text, UINTN Dh) {
  if (Text == NULL || Dh == 0) return 0;
  UINTN Size = F->Size, Pen = 0;
  while (*Text) {
    UINT8 C = (UINT8)*Text++;
    if (C == 0xB7U) { Pen += (Dh * 32U); continue; }
    if (C < F->First || C > F->Last) C = '?';
    Pen += (UINTN)(((UINT64)F->Glyphs[C - F->First].AdvanceQ6 * Dh) / Size);
  }
  return (Pen + 32U) / 64U;
}

STATIC VOID DrawTextBuf (
  VISOR_UI_CTX *Ctx, UINT32 *Buf, const VISOR_FONT *F, CONST CHAR8 *Text,
  INT32 X, INT32 Y, VCOL C, UINTN Dh, UINT32 Alpha
  )
{
  if (Text == NULL || Alpha == 0 || Dh == 0) return;
  UINTN Size     = F->Size;
  INT32 Baseline = Y + (INT32)ScaleMetric (F->Ascent, Dh, Size);
  INT32 Pen64    = X * 64;
  while (*Text) {
    UINT8 Ch = (UINT8)*Text++;
    if (Ch == 0xB7U) {
      INT32 Cx = (Pen64 >> 6) + (INT32)(Dh / 4);
      INT32 Cy = Y + (INT32)(Dh * 52 / 100);
      INT32 R  = (INT32)(Dh / 10); if (R < 2) R = 2;
      FillCircleBuf (Buf, Ctx->Width, Ctx->Height, Cx, Cy, R, C, Alpha);
      Pen64 += (INT32)(Dh * 32);
      continue;
    }
    if (Ch < F->First || Ch > F->Last) Ch = '?';
    const VISOR_GLYPH *G = &F->Glyphs[Ch - F->First];
    INT32 Gx = (Pen64 + ((INT32)G->Left * (INT32)Dh * 64) / (INT32)Size) >> 6;
    INT32 Gy = Baseline - (INT32)ScaleMetric (G->Top, Dh, Size);
    VGLYPH_ENTRY *E = GlyphGet (Ctx, F, Ch, Dh);
    if (E != NULL && E->Cov != NULL) {
      INT32 Dx = Gx + E->Ox, Dy = Gy + E->Oy;
      for (UINT32 j = 0; j < E->H; j++) {
        INT32 Py = Dy + (INT32)j;
        if (Py < 0 || Py >= (INT32)Ctx->Height) continue;
        UINT32 *Row = Buf + (UINTN)Py * Ctx->Width;
        const UINT8 *Grow = E->Cov + j * E->W;
        for (UINT32 i = 0; i < E->W; i++) {
          UINT32 Ga = Grow[i];
          if (Ga == 0) continue;
          INT32 Px = Dx + (INT32)i;
          if (Px < 0 || Px >= (INT32)Ctx->Width) continue;
          BlendPixel (&Row[Px], C.R, C.G, C.B, (Ga * Alpha) / 255U);
        }
      }
    }
    Pen64 += (INT32)(((INT64)G->AdvanceQ6 * (INT64)Dh) / (INT64)Size);
  }
}

STATIC VOID DrawTextCenteredBuf (
  VISOR_UI_CTX *Ctx, UINT32 *Buf, const VISOR_FONT *F, CONST CHAR8 *Text,
  INT32 X, INT32 W, INT32 Y, VCOL C, UINTN Dh, UINT32 Alpha
  )
{
  UINTN Tw = TextWidthPx (F, Text, Dh);
  DrawTextBuf (Ctx, Buf, F, Text, X + (W - (INT32)Tw) / 2, Y, C, Dh, Alpha);
}

STATIC VOID DrawIconBuf (
  VISOR_UI_CTX *Ctx, UINT32 *Buf, UINT32 IconIdx,
  INT32 X, INT32 Y, INT32 DstSz, VCOL C, UINT32 Alpha, BOOLEAN Shadow
  )
{
  static const VISOR_ICON *Icons[3] = { &gIconAndroid, &gIconApple, &gIconPower };
  if (IconIdx >= 3 || Ctx->IconAlpha[IconIdx] == NULL || DstSz <= 0 || Alpha == 0) return;
  const UINT8 *Src = Ctx->IconAlpha[IconIdx];
  UINT32 Sw = Icons[IconIdx]->Width, Sh = Icons[IconIdx]->Height;
  for (INT32 j = 0; j < DstSz; j++) {
    INT32 Py = Y + j;
    UINT32 Sy8 = ((UINT32)j * (Sh - 1U) * 256U) / (UINT32)(DstSz > 1 ? DstSz - 1 : 1);
    UINT32 Sy0 = Sy8 >> 8, Fy = Sy8 & 0xFFU;
    UINT32 Sy1 = (Sy0 + 1U < Sh) ? (Sy0 + 1U) : Sy0;
    const UINT8 *R0 = Src + Sy0 * Sw, *R1 = Src + Sy1 * Sw;
    for (INT32 i = 0; i < DstSz; i++) {
      INT32 Px = X + i;
      if (Px < 0 || Px >= (INT32)Ctx->Width) continue;
      UINT32 Sx8 = ((UINT32)i * (Sw - 1U) * 256U) / (UINT32)(DstSz > 1 ? DstSz - 1 : 1);
      UINT32 Sx0 = Sx8 >> 8, Fx = Sx8 & 0xFFU;
      UINT32 Sx1 = (Sx0 + 1U < Sw) ? (Sx0 + 1U) : Sx0;
      UINT32 Top = R0[Sx0] * (256U - Fx) + R0[Sx1] * Fx;
      UINT32 Bot = R1[Sx0] * (256U - Fx) + R1[Sx1] * Fx;
      UINT32 A   = (Top * (256U - Fy) + Bot * Fy) >> 16;
      if (A == 0) continue;
      if (Shadow && Py + 4 >= 0 && Py + 4 < (INT32)Ctx->Height) {
        BlendPixel (&Buf[(UINTN)(Py + 4) * Ctx->Width + (UINTN)Px], 0, 0, 0, (A * 85U) / 255U);
      }
      if (Py >= 0 && Py < (INT32)Ctx->Height) {
        BlendPixel (&Buf[(UINTN)Py * Ctx->Width + (UINTN)Px], C.R, C.G, C.B, (A * Alpha) / 255U);
      }
    }
  }
}

/* ========================================================================= */
/* Apple Monochrome Titanium Dark + Subtle Liquid Glass Engine (No Wallpaper)*/
/* ========================================================================= */

STATIC VOID FillAppleDarkBackdrop (UINT32 *Buf, UINT32 W, UINT32 H) {
  INT32 Cx   = (INT32)(W / 2U);
  INT32 Gy1  = 1187; /* Center of active iOS 26.6.2 card */
  INT32 Gy2  = 345;  /* Subtle skylight behind Startup Options header */

  for (UINT32 y = 0; y < H; y++) {
    UINT32 *Row = Buf + (UINTN)y * W;
    INT32 Dy1  = ((INT32)y - Gy1) / 9;
    INT32 Dy1s = Dy1 * Dy1;
    INT32 Dy2  = ((INT32)y - Gy2) / 8;
    INT32 Dy2s = Dy2 * Dy2;
    for (UINT32 x = 0; x < W; x++) {
      INT32 Dx1  = ((INT32)x - Cx) / 10;
      UINT32 I1  = (UINT32)((Dx1 * Dx1 + Dy1s) / 68);
      UINT32 G1  = (I1 < 256U) ? mExpLut[I1] : 0U;

      INT32 Dx2  = ((INT32)x - Cx) / 12;
      UINT32 I2  = (UINT32)((Dx2 * Dx2 + Dy2s) / 72);
      UINT32 G2  = (I2 < 256U) ? mExpLut[I2] : 0U;

      /* Ultra-restrained OLED obsidian (#090A0D) + subtle monochrome titanium aura */
      UINT32 R = 9U  + ((G1 * 16U + G2 * 7U)  >> 8);
      UINT32 G = 10U + ((G1 * 17U + G2 * 8U)  >> 8);
      UINT32 B = 13U + ((G1 * 20U + G2 * 10U) >> 8);
      Row[x] = 0xFF000000U | (R << 16) | (G << 8) | B;
    }
  }
}

/* Tier: 0 = idle recessed dark glass, 1 = floating status glass, 2 = active smoked Liquid Glass */
STATIC VOID DrawAppleDarkGlass (
  UINT32 *Buf, UINT32 Wc, UINT32 Hc,
  INT32 X, INT32 Y, INT32 W, INT32 H, INT32 R,
  UINT32 Tier
  )
{
  if (R * 2 > W) R = W / 2;
  if (R * 2 > H) R = H / 2;

  VCOL Blk = { 0, 0, 0 };
  if (Tier >= 2U) {
    FillRoundRectBuf (Buf, Wc, Hc, X - 4, Y + 14, W + 8, H + 6, R + 4, Blk, 92);
    FillRoundRectBuf (Buf, Wc, Hc, X + 2, Y + 6,  W - 4, H + 4, R + 1, Blk, 58);
  } else if (Tier == 1U) {
    FillRoundRectBuf (Buf, Wc, Hc, X - 2, Y + 8,  W + 4, H + 4, R + 2, Blk, 64);
  }

  INT32 Cx2 = 2 * X + W, Cy2 = 2 * Y + H;
  INT32 Hx2 = W - 2 * R, Hy2 = H - 2 * R;

  for (INT32 j = 0; j < H; j++) {
    INT32 Py = Y + j;
    if (Py < 0 || Py >= (INT32)Hc) continue;
    UINT32 *Row = Buf + (UINTN)Py * Wc;
    INT32 Dy2 = (2 * Py + 1 >= Cy2) ? (2 * Py + 1 - Cy2) : (Cy2 - (2 * Py + 1));
    INT32 Sy  = (2 * Py + 1 >= Cy2) ? 1 : -1;
    INT32 Qy  = (Dy2 - Hy2) / 2;
    INT32 Oy  = Qy > 0 ? Qy : 0;

    UINT32 DomeV = 0;
    if (Tier >= 2U) {
      INT32 Ny1000 = (j * 1000) / (H > 1 ? H - 1 : 1);
      if (Ny1000 < 440) {
        UINT32 U = (UINT32)((440 - Ny1000) * 255 / 440);
        DomeV = (U * U * 15U) / (255U * 255U);
      }
    }

    for (INT32 i = 0; i < W; i++) {
      INT32 Px = X + i;
      if (Px < 0 || Px >= (INT32)Wc) continue;
      INT32 Dx2 = (2 * Px + 1 >= Cx2) ? (2 * Px + 1 - Cx2) : (Cx2 - (2 * Px + 1));
      INT32 Sx  = (2 * Px + 1 >= Cx2) ? 1 : -1;
      INT32 Qx  = (Dx2 - Hx2) / 2;
      INT32 Ox  = Qx > 0 ? Qx : 0;

      INT32 OutD4 = (INT32)ISqrt32 ((UINT32)(Ox * Ox + Oy * Oy) * 16U);
      INT32 MaxQ  = (Qx > Qy) ? Qx : Qy;
      INT32 InD4  = (MaxQ < 0) ? (MaxQ * 4) : 0;
      INT32 Sdf4  = OutD4 + InD4 - R * 4;
      if (Sdf4 >= 4) continue;
      UINT32 Cov  = (Sdf4 <= -4) ? 255U : (UINT32)((4 - Sdf4) * 32);
      INT32  Din4 = (Sdf4 < 0) ? -Sdf4 : 0;

      INT32 Nx256, Ny256;
      if (Qx > 0 && Qy > 0 && OutD4 > 0) {
        Nx256 = (Ox * 1024 / OutD4) * Sx;
        Ny256 = (Oy * 1024 / OutD4) * Sy;
      } else if (Qx >= Qy) { Nx256 = 256 * Sx; Ny256 = 0; }
      else                 { Nx256 = 0; Ny256 = 256 * Sy; }

      UINT32 BgP = Row[Px];
      INT32 Br = (INT32)((BgP >> 16) & 255U);
      INT32 Bg = (INT32)((BgP >> 8)  & 255U);
      INT32 Bb = (INT32)( BgP        & 255U);
      INT32 Sr, Sg, Sb;

      INT32 NdotL = (Nx256 * (-164) + Ny256 * (-197)) >> 8;
      UINT32 Tl = (NdotL > 0) ? (UINT32)NdotL : 0U;
      UINT32 BrN = (NdotL < 0) ? (UINT32)(-NdotL) : 0U;

      if (Tier >= 2U) {
        /* Active smoked dark titanium glass body */
        Sr = (Br * 104 + 34 * 152) >> 8;
        Sg = (Bg * 104 + 36 * 152) >> 8;
        Sb = (Bb * 104 + 41 * 152) >> 8;

        /* Whisper-subtle top skylight reflection */
        if (DomeV > 0) {
          UINT32 NxU = (UINT32)((i * 256) / (W > 1 ? W - 1 : 1));
          UINT32 Mod = 140U + ((116U * 4U * NxU * (256U - NxU)) >> 16);
          INT32  Add = (INT32)((DomeV * Mod) >> 8);
          Sr += (Add * 244) >> 8; Sg += (Add * 248) >> 8; Sb += Add;
        }

        /* Subtle 5.5px inner meniscus thickness shadow */
        if (Din4 < 64) {
          INT32 Dd = (Din4 - 22);
          UINT32 Idx = (UINT32)((Dd * Dd) / 14);
          if (Idx < 256U) {
            INT32 Dark = (INT32)(((UINT32)mExpLut[Idx] * 34U) >> 8);
            Sr = (Sr * (256 - Dark)) >> 8;
            Sg = (Sg * (256 - Dark)) >> 8;
            Sb = (Sb * (256 - Dark)) >> 8;
          }
        }

        /* Signature razor-thin 1px directional platinum Fresnel hairline rim */
        if (Din4 < 36) {
          INT32 Rd1 = (Din4 - 4);
          UINT32 I1 = (UINT32)((Rd1 * Rd1 * 3) / 2);
          UINT32 RimS = (I1 < 256U) ? mExpLut[I1] : 0U;
          INT32 Rd2 = (Din4 - 12);
          UINT32 I2 = (UINT32)((Rd2 * Rd2) / 10);
          UINT32 RimW = (I2 < 256U) ? mExpLut[I2] : 0U;
          if (RimS > 0U || RimW > 0U) {
            UINT32 Tl2 = (Tl * Tl) >> 8, Br2 = (BrN * BrN) >> 8;
            UINT32 Spec = ((((Tl * 148U) >> 8) * RimS) >> 8)
                        + ((((Tl2 * 28U) >> 8) * RimW) >> 8)
                        + ((((BrN * 76U) >> 8) * RimS) >> 8)
                        + ((((Br2 * 16U) >> 8) * RimW) >> 8)
                        + ((RimS * 34U) >> 8);
            Sr += (INT32)((Spec * 246U) >> 8);
            Sg += (INT32)((Spec * 250U) >> 8);
            Sb += (INT32)Spec;
          }
        }
      } else {
        /* Idle / secondary smoked dark glass (calm, recessed, ultra-thin 1px hairline) */
        INT32 BaseR = (Tier == 1U) ? 23 : 19;
        INT32 BaseG = (Tier == 1U) ? 24 : 20;
        INT32 BaseB = (Tier == 1U) ? 28 : 24;
        Sr = (Br * 64 + BaseR * 192) >> 8;
        Sg = (Bg * 64 + BaseG * 192) >> 8;
        Sb = (Bb * 64 + BaseB * 192) >> 8;

        if (Din4 < 20) {
          INT32 Rd1 = (Din4 - 4);
          UINT32 I1 = (UINT32)((Rd1 * Rd1 * 3) / 2);
          UINT32 RimS = (I1 < 256U) ? mExpLut[I1] : 0U;
          if (RimS > 0U) {
            UINT32 AmbW = (Tier == 1U) ? 24U : 18U;
            UINT32 TlW  = (Tier == 1U) ? 52U : 30U;
            UINT32 BrW  = (Tier == 1U) ? 24U : 12U;
            UINT32 Spec = (RimS * (AmbW + ((Tl * TlW + BrN * BrW) >> 8))) >> 8;
            Sr += (INT32)((Spec * 246U) >> 8);
            Sg += (INT32)((Spec * 250U) >> 8);
            Sb += (INT32)Spec;
          }
        }
      }

      BlendPixel (&Row[Px],
                  (UINT8)ClampI32 (Sr, 0, 255),
                  (UINT8)ClampI32 (Sg, 0, 255),
                  (UINT8)ClampI32 (Sb, 0, 255),
                  Cov);
    }
  }
}

/* ========================================================================= */
/* Scene Builders: Fast On-Demand M3 (Page 0 & Page 1) + Pre-Baked iOS Glass */
/* ========================================================================= */

STATIC CONST M3_PALETTE *GetM3Palette (UINT32 Page, UINT32 Sel) {
  if (Page == VISOR_PAGE_MAIN) {
    if (Sel == 2U) return &mPalRed;
    if (Sel == 3U) return &mPalBlue;
    return &mPalGreen;
  }
  /* Page 1: Other Modes */
  if (Sel == 0U) return &mPalGreen;    /* Safe Android (Warm Reboot) */
  if (Sel == 1U) return &mPalBlue;     /* Recovery */
  if (Sel == 2U) return &mPalAmber;    /* Fastboot / Bootloader */
  if (Sel == 3U) return &mPalOrange;   /* EDL 9008 */
  if (Sel == 4U) return &mPalPurple;   /* Reboot Menu */
  if (Sel == 5U) return &mPalBlue;     /* Last Boot Log (RO) */
  return &mPalGreen;                   /* Back */
}

STATIC VOID DrawLogIcon (UINT32 *Buf, UINT32 W, UINT32 H, INT32 Cx, INT32 Cy, INT32 Sz, VCOL C, UINT32 Alpha) {
  INT32 Half = Sz / 2;
  StrokeRoundRectBuf (Buf, W, H, Cx - Half, Cy - Half, Sz, Sz, 8, 3, C, Alpha);
  FillRoundRectBuf   (Buf, W, H, Cx - Half + 8, Cy - 10, Sz - 16, 4, 2, C, Alpha);
  FillRoundRectBuf   (Buf, W, H, Cx - Half + 8, Cy - 2,  Sz - 16, 4, 2, C, Alpha);
  FillRoundRectBuf   (Buf, W, H, Cx - Half + 8, Cy + 6,  (Sz * 55) / 100, 4, 2, C, Alpha);
}

STATIC VOID FillM3Backdrop (UINT32 *Buf, UINT32 W, UINT32 H, CONST M3_PALETTE *P) {
  INT32 Gy = (INT32)((H * P->GlowYPct) / 100U);
  INT32 Gx = (INT32)(W / 2U);
  for (UINT32 y = 0; y < H; y++) {
    UINT32 *Row = Buf + (UINTN)y * W;
    INT32 Dy = ((INT32)y - Gy) / 8;
    INT32 Dy2 = Dy * Dy;
    for (UINT32 x = 0; x < W; x++) {
      INT32 Dx = ((INT32)x - Gx) / 8;
      UINT32 Idx = (UINT32)((Dx * Dx + Dy2) / 96);
      UINT32 Gv  = (Idx < 256U) ? mExpLut[Idx] : 0U;
      UINT32 R   = P->Surface.R + ((Gv * P->GlowRgb.R) >> 8);
      UINT32 G   = P->Surface.G + ((Gv * P->GlowRgb.G) >> 8);
      UINT32 B   = P->Surface.B + ((Gv * P->GlowRgb.B) >> 8);
      Row[x] = 0xFF000000U | (R << 16) | (G << 8) | B;
    }
  }
}

STATIC VOID DrawM3Hints (VISOR_UI_CTX *Ctx, UINT32 *Buf, CONST M3_PALETTE *P, CONST CHAR8 *ActLabel) {
  UINT32 W = Ctx->Width, H = Ctx->Height;
  INT32 Hy = 2348;
  const CHAR8 *K1 = "VOL / TAP", *L1 = "Select", *K2 = "POWER / 2x", *L2 = ActLabel;
  INT32 Kw1 = (INT32)TextWidthPx (&gVisorFontMono, K1, 19) + 30;
  INT32 Lw1 = (INT32)TextWidthPx (&gVisorFontMono, L1, 22);
  INT32 Kw2 = (INT32)TextWidthPx (&gVisorFontMono, K2, 19) + 30;
  INT32 Lw2 = (INT32)TextWidthPx (&gVisorFontMono, L2, 22);
  INT32 Hx  = ((INT32)W - (Kw1 + 14 + Lw1 + 42 + Kw2 + 14 + Lw2)) / 2;
  const CHAR8 *Ks[2] = { K1, K2 }, *Ls[2] = { L1, L2 };
  INT32 Kws[2] = { Kw1, Kw2 }, Lws[2] = { Lw1, Lw2 };
  for (UINT32 i = 0; i < 2U; i++) {
    FillRoundRectBuf   (Buf, W, H, Hx, Hy, Kws[i], 44, 14, P->SecCont, 255);
    StrokeRoundRectBuf (Buf, W, H, Hx, Hy, Kws[i], 44, 14, 2, P->Outline, 165);
    DrawTextBuf (Ctx, Buf, &gVisorFontMono, Ks[i], Hx + 15, Hy + 12, P->OnSecCont, 19, 255);
    Hx += Kws[i] + 14;
    DrawTextBuf (Ctx, Buf, &gVisorFontMono, Ls[i], Hx, Hy + 11, P->OnSurfaceVar, 22, 230);
    Hx += Lws[i] + 42;
  }
}

STATIC VOID DrawTelemetryPill (VISOR_UI_CTX *Ctx, UINT32 *Buf, UINT32 Page, UINT32 Sel, INT32 Py) {
  if (Ctx->TelemetryPill[0] == 0) return;
  UINT32 W = Ctx->Width, H = Ctx->Height;
  UINTN Tw = TextWidthPx (&gVisorFontMono, Ctx->TelemetryPill, 21);
  INT32 Pw = (INT32)Tw + 56;
  if (Pw > (INT32)W - 96) Pw = (INT32)W - 96;
  INT32 Px = ((INT32)W - Pw) / 2;
  INT32 Ph = 48;

  if (Page == VISOR_PAGE_MAIN && Sel == 1U) {
    VCOL Wht = { 255, 255, 255 };
    FillRoundRectBuf   (Buf, W, H, Px, Py, Pw, Ph, 24, Wht, 18);
    StrokeRoundRectBuf (Buf, W, H, Px, Py, Pw, Ph, 24, 1, Wht, 52);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, Ctx->TelemetryPill, Px, Pw, Py + 13, APPLE_TITANIUM, 21, 240);
  } else {
    CONST M3_PALETTE *P = GetM3Palette (Page, Sel);
    FillRoundRectBuf   (Buf, W, H, Px, Py, Pw, Ph, 24, P->SurfContHigh, 235);
    StrokeRoundRectBuf (Buf, W, H, Px, Py, Pw, Ph, 24, 2, P->OutlineVar, 185);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, Ctx->TelemetryPill, Px, Pw, Py + 13, P->OnSurfaceVar, 21, 240);
  }
}

STATIC VOID DrawDiagBadge (VISOR_UI_CTX *Ctx, UINT32 *Buf, UINT32 Page, UINT32 Sel, INT32 Py) {
  if (Ctx->DiagSeverity == 0U || Ctx->DiagBadge[0] == 0) return;
  UINT32 W = Ctx->Width, H = Ctx->Height;
  INT32  MaxPw = (INT32)W - 120;
  INT32  MaxTw = MaxPw - 76;
  CHAR8  Fit[96];
  AsciiStrnCpyS (Fit, sizeof (Fit), Ctx->DiagBadge, sizeof (Fit) - 1U);
  UINTN  Len = AsciiStrLen (Fit);
  while (Len > 8U && (INT32)TextWidthPx (&gVisorFontMono, Fit, 19) > MaxTw) {
    Len--;
    Fit[Len] = 0;
    if (Len >= 3U) {
      Fit[Len - 3U] = '.';
      Fit[Len - 2U] = '.';
      Fit[Len - 1U] = '.';
    }
  }
  UINTN Tw = TextWidthPx (&gVisorFontMono, Fit, 19);
  INT32 Pw = (INT32)Tw + 76;
  if (Pw > MaxPw) Pw = MaxPw;
  INT32 Px = ((INT32)W - Pw) / 2;
  INT32 Ph = 46;

  BOOLEAN IsPanic = (Ctx->DiagSeverity >= 2U);
  BOOLEAN IsApple = (Page == VISOR_PAGE_MAIN && Sel == 1U);
  VCOL BgCol  = IsPanic ? (VCOL){ 0x46, 0x13, 0x16 } : (VCOL){ 0x3C, 0x2B, 0x0A };
  VCOL BdCol  = IsPanic ? (VCOL){ 0xFF, 0x6B, 0x62 } : (VCOL){ 0xF5, 0xC4, 0x51 };
  VCOL TxtCol = IsPanic ? (VCOL){ 0xFF, 0xDA, 0xD6 } : (VCOL){ 0xFF, 0xE5, 0xA8 };

  FillRoundRectBuf   (Buf, W, H, Px, Py, Pw, Ph, 23, BgCol, IsApple ? 210 : 242);
  StrokeRoundRectBuf (Buf, W, H, Px, Py, Pw, Ph, 23, IsApple ? 1 : 2, BdCol, IsApple ? 195 : 225);
  FillCircleBuf      (Buf, W, H, Px + 26, Py + Ph / 2, 6, BdCol, 255);
  DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, Fit, Px + 24, Pw - 32, Py + 13, TxtCol, 19, 250);
}

/* Page 0 ("Startup Options") in Material Design 3 Dark Tonal (Sel = 0 Android, 2 Power Off, 3 Other Modes) */
STATIC VOID BuildPageMainM3 (VISOR_UI_CTX *Ctx, UINT32 *Buf, UINT32 Sel) {
  UINT32 W = Ctx->Width, H = Ctx->Height;
  CONST M3_PALETTE *P = GetM3Palette (VISOR_PAGE_MAIN, Sel);
  FillM3Backdrop (Buf, W, H, P);

  /* Header */
  DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, "REDMAGIC 10 PRO   \xB7   SM8750", 0, (INT32)W, 310, P->OnSurfaceVar, 26, 220);
  DrawTextCenteredBuf (Ctx, Buf, &gVisorFontSans, "Startup Options", 0, (INT32)W, 372, P->OnSurface, 88, 255);
  FillRoundRectBuf (Buf, W, H, (INT32)W / 2 - 52, 504, 104, 6, 3, P->Primary, 245);

  /* Cards 0 & 1 */
  INT32 Cx = 92, Cw = 1032, Ch = 286, Cr = 64;
  INT32 Y0 = 720, Y1 = 1044;
  INT32 Wx = Cx + 44, Wsz = 154, Tx = Wx + Wsz + 42, Rx = Cx + Cw - 72;

  /* Card 0: Android 15 */
  BOOLEAN Sel0 = (Sel == 0U);
  FillRoundRectBuf   (Buf, W, H, Cx, Y0, Cw, Ch, Cr, Sel0 ? P->PrimaryCont : P->SurfCont, 255);
  StrokeRoundRectBuf (Buf, W, H, Cx, Y0, Cw, Ch, Cr, 2, Sel0 ? P->Primary : P->OutlineVar, Sel0 ? 155 : 200);
  INT32 Wy0 = Y0 + (Ch - Wsz) / 2;
  FillCircleBuf (Buf, W, H, Wx + Wsz / 2, Wy0 + Wsz / 2, Wsz / 2, Sel0 ? P->Primary : P->SurfContHigh, 255);
  DrawIconBuf   (Ctx, Buf, 0, Wx + 30, Wy0 + 30, 94, Sel0 ? P->OnPrimary : P->OnSurfaceVar, Sel0 ? 255 : 225, FALSE);
  DrawTextBuf   (Ctx, Buf, &gVisorFontSans, "Android 15", Tx, Y0 + 75, Sel0 ? P->OnPrimaryCont : P->OnSurface, 52, Sel0 ? 255 : 230);
  DrawTextBuf   (Ctx, Buf, &gVisorFontMono, Ctx->AndroidSub, Tx, Y0 + 148, Sel0 ? P->OnPrimaryCont : P->OnSurfaceVar, 26, 200);
  if (Sel0) {
    UINTN Nw0 = TextWidthPx (&gVisorFontSans, "Android 15", 52);
    UINTN Dw0 = TextWidthPx (&gVisorFontMono, "DEFAULT", 20);
    INT32 Bxp = Tx + (INT32)Nw0 + 22, Byp = Y0 + 86, Bwp = (INT32)Dw0 + 30;
    FillRoundRectBuf (Buf, W, H, Bxp, Byp, Bwp, 36, 18, P->Primary, 255);
    DrawTextBuf (Ctx, Buf, &gVisorFontMono, "DEFAULT", Bxp + 15, Byp + 8, P->OnPrimary, 20, 255);
    StrokeRoundRectBuf (Buf, W, H, Rx - 20, Y0 + Ch / 2 - 20, 40, 40, 20, 4, P->Primary, 255);
    FillCircleBuf      (Buf, W, H, Rx, Y0 + Ch / 2, 10, P->Primary, 255);
  } else {
    StrokeRoundRectBuf (Buf, W, H, Rx - 18, Y0 + Ch / 2 - 18, 36, 36, 18, 3, P->Outline, 130);
  }

  /* Card 1: iOS 26.6.2 (idle matte M3 container) */
  FillRoundRectBuf   (Buf, W, H, Cx, Y1, Cw, Ch, Cr, P->SurfCont, 255);
  StrokeRoundRectBuf (Buf, W, H, Cx, Y1, Cw, Ch, Cr, 2, P->OutlineVar, 200);
  INT32 Wy1 = Y1 + (Ch - Wsz) / 2;
  FillCircleBuf (Buf, W, H, Wx + Wsz / 2, Wy1 + Wsz / 2, Wsz / 2, P->SurfContHigh, 255);
  DrawIconBuf   (Ctx, Buf, 1, Wx + 30, Wy1 + 30, 94, P->OnSurfaceVar, 225, FALSE);
  DrawTextBuf   (Ctx, Buf, &gVisorFontSans, "iOS 26.6.2", Tx, Y1 + 75, P->OnSurface, 52, 230);
  DrawTextBuf   (Ctx, Buf, &gVisorFontMono, Ctx->IosSub, Tx, Y1 + 148, P->OnSurfaceVar, 26, 200);
  StrokeRoundRectBuf (Buf, W, H, Rx - 18, Y1 + Ch / 2 - 18, 36, 36, 18, 3, P->Outline, 130);

  /* Dual Action Pill Row: Left = Power Off (Sel==2), Right = Other Modes (Sel==3) */
  INT32 Py = 1468, Pw = 500, Ph = 118, PxL = 92, PxR = 624;
  BOOLEAN Sel2 = (Sel == 2U), Sel3 = (Sel == 3U);

  /* Left Pill: Power Off */
  FillRoundRectBuf   (Buf, W, H, PxL, Py, Pw, Ph, 59, Sel2 ? P->PrimaryCont : P->SurfContHigh, 255);
  StrokeRoundRectBuf (Buf, W, H, PxL, Py, Pw, Ph, 59, 2, Sel2 ? P->Primary : P->OutlineVar, Sel2 ? 205 : 185);
  if (Sel2) {
    FillCircleBuf (Buf, W, H, PxL + 64, Py + Ph / 2, 36, P->Primary, 255);
    DrawIconBuf   (Ctx, Buf, 2, PxL + 41, Py + Ph / 2 - 23, 46, P->OnPrimary, 255, FALSE);
    DrawTextBuf   (Ctx, Buf, &gVisorFontSans, "Power Off", PxL + 124, Py + 38, P->OnPrimaryCont, 36, 255);
    StrokeRoundRectBuf (Buf, W, H, PxL + Pw - 68, Py + Ph / 2 - 15, 30, 30, 15, 3, P->Primary, 255);
    FillCircleBuf      (Buf, W, H, PxL + Pw - 53, Py + Ph / 2, 7, P->Primary, 255);
  } else {
    DrawIconBuf (Ctx, Buf, 2, PxL + 106, Py + 35, 48, M3_ERROR_RED, 235, FALSE);
    DrawTextBuf (Ctx, Buf, &gVisorFontSans, "Power Off", PxL + 174, Py + 39, P->OnSurface, 34, 225);
  }

  /* Right Pill: Other Modes */
  FillRoundRectBuf   (Buf, W, H, PxR, Py, Pw, Ph, 59, Sel3 ? P->PrimaryCont : P->SurfContHigh, 255);
  StrokeRoundRectBuf (Buf, W, H, PxR, Py, Pw, Ph, 59, 2, Sel3 ? P->Primary : P->OutlineVar, Sel3 ? 205 : 185);
  if (Sel3) {
    FillCircleBuf (Buf, W, H, PxR + 64, Py + Ph / 2, 36, P->Primary, 255);
    DrawGridIcon  (Buf, W, H, PxR + 64, Py + Ph / 2, 42, P->OnPrimary, 255);
    DrawTextBuf   (Ctx, Buf, &gVisorFontSans, "Other Modes", PxR + 120, Py + 38, P->OnPrimaryCont, 36, 255);
    StrokeRoundRectBuf (Buf, W, H, PxR + Pw - 68, Py + Ph / 2 - 15, 30, 30, 15, 3, P->Primary, 255);
    FillCircleBuf      (Buf, W, H, PxR + Pw - 53, Py + Ph / 2, 7, P->Primary, 255);
  } else {
    DrawGridIcon (Buf, W, H, PxR + 104, Py + Ph / 2, 42, P->Primary, 235);
    DrawTextBuf  (Ctx, Buf, &gVisorFontSans, "Other Modes", PxR + 148, Py + 39, P->OnSurface, 34, 225);
  }

  /* Bottom M3 Status Container Shell */
  FillRoundRectBuf   (Buf, W, H, 138, 2060, 940, 152, 48, P->SurfCont, 255);
  StrokeRoundRectBuf (Buf, W, H, 138, 2060, 940, 152, 48, 2, P->OutlineVar, 185);

  DrawM3Hints (Ctx, Buf, P, Sel2 ? "Confirm" : (Sel3 ? "Open" : "Boot"));
}

/* Page 1 ("Other Modes") in Authentic Material Design 3 Dark Tonal */
STATIC VOID BuildPageModesM3 (VISOR_UI_CTX *Ctx, UINT32 *Buf, UINT32 Sel) {
  UINT32 W = Ctx->Width, H = Ctx->Height;
  CONST M3_PALETTE *P = GetM3Palette (VISOR_PAGE_MODES, Sel);
  FillM3Backdrop (Buf, W, H, P);

  /* Header */
  DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, "REDMAGIC 10 PRO   \xB7   ADVANCED", 0, (INT32)W, 240, P->OnSurfaceVar, 26, 220);
  DrawTextCenteredBuf (Ctx, Buf, &gVisorFontSans, "Other Modes", 0, (INT32)W, 300, P->OnSurface, 84, 255);
  FillRoundRectBuf (Buf, W, H, (INT32)W / 2 - 52, 424, 104, 6, 3, P->Primary, 245);
  DrawTelemetryPill (Ctx, Buf, VISOR_PAGE_MODES, Sel, 458);

  STATIC CONST CHAR8 *Titles[5] = {
    "Safe Android (Warm)",
    "Recovery Mode",
    "Fastboot / Bootloader",
    "EDL Mode (9008)",
    "Reboot System"
  };
  STATIC CONST CHAR8 *Subs[5] = {
    "Dual Cookie + VIRT_WDT  \xB7  Bypass Direct Boot",
    "PMK8550 SDAM 0x01  \xB7  Android Recovery",
    "PMK8550 SDAM 0x02  \xB7  ABL Fastboot",
    "SCM DLOAD 0x01  \xB7  Qualcomm 9008 Rescue",
    "PSCI Cold Reset  \xB7  Restart Menu"
  };

  INT32 Cx = 92, Cw = 1032, Ch = 196, Cr = 50, Gap = 20;
  INT32 YBase = 544;
  INT32 Wx = Cx + 36, Wsz = 112, Tx = Wx + Wsz + 34, Rx = Cx + Cw - 64;

  for (UINT32 k = 0; k < 5U; k++) {
    INT32 Cy = YBase + (INT32)k * (Ch + Gap);
    BOOLEAN Act = (Sel == k);
    FillRoundRectBuf   (Buf, W, H, Cx, Cy, Cw, Ch, Cr, Act ? P->PrimaryCont : P->SurfCont, 255);
    StrokeRoundRectBuf (Buf, W, H, Cx, Cy, Cw, Ch, Cr, 2, Act ? P->Primary : P->OutlineVar, Act ? 165 : 200);

    INT32 Icx = Wx + Wsz / 2, Icy = Cy + Ch / 2;
    FillCircleBuf (Buf, W, H, Icx, Icy, Wsz / 2, Act ? P->Primary : P->SurfContHigh, 255);
    VCOL Icol = Act ? P->OnPrimary : P->OnSurfaceVar;
    UINT32 Ia = Act ? 255 : 230;
    if (k == 0U)      DrawShieldIcon   (Buf, W, H, Icx, Icy, 68, Icol, Ia);
    else if (k == 1U) DrawRecoveryIcon (Buf, W, H, Icx, Icy, 68, Icol, Ia);
    else if (k == 2U) DrawFastbootIcon (Buf, W, H, Icx, Icy, 68, Icol, Ia);
    else if (k == 3U) DrawEdlIcon      (Buf, W, H, Icx, Icy, 68, Icol, Ia);
    else              DrawRebootIcon   (Buf, W, H, Icx, Icy, 68, Icol, Ia);

    DrawTextBuf (Ctx, Buf, &gVisorFontSans, Titles[k], Tx, Cy + 44, Act ? P->OnPrimaryCont : P->OnSurface, 44, Act ? 255 : 235);
    DrawTextBuf (Ctx, Buf, &gVisorFontMono, Subs[k],   Tx, Cy + 108, Act ? P->OnPrimaryCont : P->OnSurfaceVar, 23, 205);

    if (Act) {
      StrokeRoundRectBuf (Buf, W, H, Rx - 18, Icy - 18, 36, 36, 18, 4, P->Primary, 255);
      FillCircleBuf      (Buf, W, H, Rx, Icy, 9, P->Primary, 255);
    } else {
      StrokeRoundRectBuf (Buf, W, H, Rx - 16, Icy - 16, 32, 32, 16, 3, P->Outline, 130);
    }
  }

  /* Bottom Dual Pill Row: Left = Last Boot Log (RO) (Sel == 5), Right = Back to Menu (Sel == 6) */
  INT32 Py = 1668, Pw = 500, Ph = 112, PxL = 92, PxR = 624;
  BOOLEAN ActLog  = (Sel == 5U);
  BOOLEAN ActBack = (Sel == 6U);

  /* Left Pill: Last Boot Log (RO) */
  FillRoundRectBuf   (Buf, W, H, PxL, Py, Pw, Ph, 56, ActLog ? P->PrimaryCont : P->SurfContHigh, 255);
  StrokeRoundRectBuf (Buf, W, H, PxL, Py, Pw, Ph, 56, 2, ActLog ? P->Primary : P->OutlineVar, ActLog ? 205 : 185);
  if (ActLog) {
    FillCircleBuf (Buf, W, H, PxL + 60, Py + Ph / 2, 34, P->Primary, 255);
    DrawLogIcon   (Buf, W, H, PxL + 60, Py + Ph / 2, 34, P->OnPrimary, 255);
    DrawTextBuf   (Ctx, Buf, &gVisorFontSans, "Last Boot Log", PxL + 114, Py + 36, P->OnPrimaryCont, 34, 255);
    StrokeRoundRectBuf (Buf, W, H, PxL + Pw - 62, Py + Ph / 2 - 14, 28, 28, 14, 3, P->Primary, 255);
    FillCircleBuf      (Buf, W, H, PxL + Pw - 48, Py + Ph / 2, 6, P->Primary, 255);
  } else {
    VCOL IcCol = (Ctx->DiagSeverity >= 2U) ? (VCOL){ 0xFF, 0x6B, 0x62 } :
                 (Ctx->DiagSeverity == 1U) ? (VCOL){ 0xF5, 0xC4, 0x51 } : P->Primary;
    DrawLogIcon (Buf, W, H, PxL + 84, Py + Ph / 2, 34, IcCol, 235);
    DrawTextBuf (Ctx, Buf, &gVisorFontSans, "Last Boot Log", PxL + 122, Py + 37, P->OnSurface, 33, 225);
  }

  /* Right Pill: Back to Menu */
  FillRoundRectBuf   (Buf, W, H, PxR, Py, Pw, Ph, 56, ActBack ? P->PrimaryCont : P->SurfContHigh, 255);
  StrokeRoundRectBuf (Buf, W, H, PxR, Py, Pw, Ph, 56, 2, ActBack ? P->Primary : P->OutlineVar, ActBack ? 205 : 185);
  if (ActBack) {
    FillCircleBuf     (Buf, W, H, PxR + 60, Py + Ph / 2, 34, P->Primary, 255);
    DrawBackArrowIcon (Buf, W, H, PxR + 60, Py + Ph / 2, 38, P->OnPrimary, 255);
    DrawTextBuf       (Ctx, Buf, &gVisorFontSans, "Back to Menu", PxR + 116, Py + 36, P->OnPrimaryCont, 34, 255);
    StrokeRoundRectBuf (Buf, W, H, PxR + Pw - 62, Py + Ph / 2 - 14, 28, 28, 14, 3, P->Primary, 255);
    FillCircleBuf      (Buf, W, H, PxR + Pw - 48, Py + Ph / 2, 6, P->Primary, 255);
  } else {
    DrawBackArrowIcon (Buf, W, H, PxR + 104, Py + Ph / 2, 36, P->Primary, 235);
    DrawTextBuf       (Ctx, Buf, &gVisorFontSans, "Back to Menu", PxR + 148, Py + 37, P->OnSurface, 33, 225);
  }

  /* Zero-Write Live Direct-Android Handoff & Slot-A Preflight Status Card (y=1824..2016) */
  {
    INT32 PfX = 92, PfY = 1824, PfW = 1032, PfH = 192, PfR = 40;
    BOOLEAN Ok = Ctx->PreflightSet && Ctx->PreflightDirectReady;
    VCOL PfBg  = Ok ? (VCOL){ 0x13, 0x26, 0x19 } : (VCOL){ 0x2B, 0x20, 0x0C };
    VCOL PfBd  = Ok ? (VCOL){ 0x8A, 0xD8, 0x99 } : (VCOL){ 0xF5, 0xC4, 0x51 };
    VCOL PfHi  = Ok ? (VCOL){ 0xD9, 0xFA, 0xDF } : (VCOL){ 0xFF, 0xE8, 0xB3 };
    VCOL PfSub = Ok ? (VCOL){ 0xA8, 0xCF, 0xB1 } : (VCOL){ 0xDE, 0xC6, 0x96 };
    CONST CHAR8 *L1 = (Ctx->PreflightLine1[0] != 0) ? Ctx->PreflightLine1 : "Fallback-WDT  \xB7  Preflight pending";
    CONST CHAR8 *L2 = (Ctx->PreflightLine2[0] != 0) ? Ctx->PreflightLine2 : "LUN4 GPT: pending  \xB7  0xA75FF800 RO";

    FillRoundRectBuf   (Buf, W, H, PfX, PfY, PfW, PfH, PfR, PfBg, 245);
    StrokeRoundRectBuf (Buf, W, H, PfX, PfY, PfW, PfH, PfR, 2, PfBd, 200);
    FillCircleBuf      (Buf, W, H, PfX + 42, PfY + 38, 8, PfBd, 255);
    DrawTextBuf        (Ctx, Buf, &gVisorFontMono,
                        "PREFLIGHT (RO)  \xB7  0xA75FF800 HANDOFF + LUN4 GPT",
                        PfX + 64, PfY + 26, PfBd, 20, 235);
    DrawTextBuf        (Ctx, Buf, &gVisorFontMono,
                        "DETAILS >",
                        PfX + PfW - 150, PfY + 26, PfSub, 19, 215);

    CHAR8 Fit1[96];
    AsciiStrnCpyS (Fit1, sizeof (Fit1), L1, sizeof (Fit1) - 1U);
    UINTN F1 = AsciiStrLen (Fit1);
    while (F1 > 8U && (INT32)TextWidthPx (&gVisorFontMono, Fit1, 24) > PfW - 76) {
      F1--; Fit1[F1] = 0;
      if (F1 >= 3U) { Fit1[F1 - 3U] = '.'; Fit1[F1 - 2U] = '.'; Fit1[F1 - 1U] = '.'; }
    }
    DrawTextBuf (Ctx, Buf, &gVisorFontMono, Fit1, PfX + 38, PfY + 74, PfHi, 24, 250);

    CHAR8 Fit2[96];
    AsciiStrnCpyS (Fit2, sizeof (Fit2), L2, sizeof (Fit2) - 1U);
    UINTN F2 = AsciiStrLen (Fit2);
    while (F2 > 8U && (INT32)TextWidthPx (&gVisorFontMono, Fit2, 21) > PfW - 76) {
      F2--; Fit2[F2] = 0;
      if (F2 >= 3U) { Fit2[F2 - 3U] = '.'; Fit2[F2 - 2U] = '.'; Fit2[F2 - 1U] = '.'; }
    }
    DrawTextBuf (Ctx, Buf, &gVisorFontMono, Fit2, PfX + 38, PfY + 130, PfSub, 21, 235);
  }

  /* Bottom M3 Status Container Shell */
  FillRoundRectBuf   (Buf, W, H, 138, 2060, 940, 152, 48, P->SurfCont, 255);
  StrokeRoundRectBuf (Buf, W, H, 138, 2060, 940, 152, 48, 2, P->OutlineVar, 185);

  DrawM3Hints (Ctx, Buf, P, ActBack ? "Return" : (ActLog ? "View" : "Confirm"));
}

/* Pre-baked Page 0 Sel 1: Minimalist Apple Dark Titanium + Subtle Liquid Glass (No Wallpaper) */
STATIC VOID BuildSceneIosDarkGlass (VISOR_UI_CTX *Ctx, UINT32 *Buf) {
  UINT32 W = Ctx->Width, H = Ctx->Height;
  FillAppleDarkBackdrop (Buf, W, H);

  VCOL Wht = { 255, 255, 255 };

  /* Understated macOS Startup Options / iOS Dark Monochrome Header */
  DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, "REDMAGIC 10 PRO   \xB7   SM8750", 0, (INT32)W, 310, (VCOL){ 0x8E, 0x8E, 0x93 }, 26, 235);
  DrawTextCenteredBuf (Ctx, Buf, &gVisorFontSans, "Startup Options", 0, (INT32)W, 372, (VCOL){ 0xF5, 0xF5, 0xF7 }, 88, 255);
  FillRoundRectBuf (Buf, W, H, (INT32)W / 2 - 52, 504, 104, 6, 3, (VCOL){ 0xD1, 0xD1, 0xD6 }, 215);

  INT32 Cx = 92, Cw = 1032, Ch = 286, Cr = 56;
  INT32 Y0 = 720, Y1 = 1044;
  INT32 Wx = Cx + 44, Wsz = 154, Tx = Wx + Wsz + 42, Rx = Cx + Cw - 72;

  /* Card 0: Android 15 (quiet recessed Apple dark charcoal card) */
  DrawAppleDarkGlass (Buf, W, H, Cx, Y0, Cw, Ch, Cr, 0U);
  INT32 Wy0 = Y0 + (Ch - Wsz) / 2;
  FillRoundRectBuf   (Buf, W, H, Wx, Wy0, Wsz, Wsz, 44, (VCOL){ 0x1E, 0x1F, 0x24 }, 255);
  StrokeRoundRectBuf (Buf, W, H, Wx, Wy0, Wsz, Wsz, 44, 1, Wht, 24);
  DrawIconBuf (Ctx, Buf, 0, Wx + 30, Wy0 + 30, 94, (VCOL){ 0x98, 0x98, 0x9F }, 215, FALSE);
  DrawTextBuf (Ctx, Buf, &gVisorFontSans, "Android 15", Tx, Y0 + 75, (VCOL){ 0xC7, 0xC7, 0xCC }, 52, 235);
  DrawTextBuf (Ctx, Buf, &gVisorFontMono, Ctx->AndroidSub, Tx, Y0 + 148, (VCOL){ 0x7C, 0x7C, 0x82 }, 26, 215);
  StrokeRoundRectBuf (Buf, W, H, Rx - 18, Y0 + Ch / 2 - 18, 36, 36, 18, 2, (VCOL){ 0x48, 0x48, 0x4A }, 200);

  /* Card 1: iOS 26.6.2 (Monochrome Smoked Dark Liquid Glass + 1px Directional Silver Fresnel Rim) */
  DrawAppleDarkGlass (Buf, W, H, Cx, Y1, Cw, Ch, Cr, 2U);
  INT32 Wy1 = Y1 + (Ch - Wsz) / 2;
  FillRoundRectBuf   (Buf, W, H, Wx, Wy1, Wsz, Wsz, 44, Wht, 28);
  StrokeRoundRectBuf (Buf, W, H, Wx, Wy1, Wsz, Wsz, 44, 1, Wht, 62);
  DrawIconBuf   (Ctx, Buf, 1, Wx + 28, Wy1 + 28, 98, (VCOL){ 0xF5, 0xF5, 0xF7 }, 255, TRUE);
  DrawTextBuf   (Ctx, Buf, &gVisorFontSans, "iOS 26.6.2", Tx, Y1 + 75, (VCOL){ 0xF5, 0xF5, 0xF7 }, 52, 255);
  DrawTextBuf   (Ctx, Buf, &gVisorFontMono, Ctx->IosSub,  Tx, Y1 + 148, (VCOL){ 0xA1, 0xA1, 0xA6 }, 26, 240);
  /* Minimalist monochrome titanium active indicator */
  StrokeRoundRectBuf (Buf, W, H, Rx - 20, Y1 + Ch / 2 - 20, 40, 40, 20, 3, APPLE_TITANIUM, 185);
  FillCircleBuf      (Buf, W, H, Rx, Y1 + Ch / 2, 12, Wht, 36);
  FillCircleBuf      (Buf, W, H, Rx, Y1 + Ch / 2, 8,  (VCOL){ 0xF5, 0xF5, 0xF7 }, 255);

  /* Symmetrical quiet dark glass action pills: Power Off + Other Modes */
  INT32 Py = 1468, Pw = 500, Ph = 118, PxL = 92, PxR = 624;
  DrawAppleDarkGlass (Buf, W, H, PxL, Py, Pw, Ph, 59, 0U);
  DrawIconBuf (Ctx, Buf, 2, PxL + 106, Py + 35, 48, (VCOL){ 0xC8, 0x7A, 0x7A }, 215, FALSE);
  DrawTextBuf (Ctx, Buf, &gVisorFontSans, "Power Off", PxL + 174, Py + 39, (VCOL){ 0xB8, 0xB8, 0xBE }, 34, 225);

  DrawAppleDarkGlass (Buf, W, H, PxR, Py, Pw, Ph, 59, 0U);
  DrawGridIcon (Buf, W, H, PxR + 104, Py + Ph / 2, 42, (VCOL){ 0xAE, 0xAE, 0xB2 }, 220);
  DrawTextBuf  (Ctx, Buf, &gVisorFontSans, "Other Modes", PxR + 148, Py + 39, (VCOL){ 0xC7, 0xC7, 0xCC }, 34, 225);

  /* Subtle Floating Dark Glass Status Capsule */
  DrawAppleDarkGlass (Buf, W, H, 138, 2060, 940, 152, 48, 1U);

  /* Quiet Apple Dark Monochrome Keycap Hints */
  INT32 Hy = 2348;
  const CHAR8 *K1 = "VOL / TAP", *L1 = "Select", *K2 = "POWER / 2x", *L2 = "Boot";
  INT32 Kw1 = (INT32)TextWidthPx (&gVisorFontMono, K1, 19) + 30;
  INT32 Lw1 = (INT32)TextWidthPx (&gVisorFontMono, L1, 22);
  INT32 Kw2 = (INT32)TextWidthPx (&gVisorFontMono, K2, 19) + 30;
  INT32 Lw2 = (INT32)TextWidthPx (&gVisorFontMono, L2, 22);
  INT32 Hx  = ((INT32)W - (Kw1 + 14 + Lw1 + 42 + Kw2 + 14 + Lw2)) / 2;
  const CHAR8 *Ks[2] = { K1, K2 }, *Ls[2] = { L1, L2 };
  INT32 Kws[2] = { Kw1, Kw2 }, Lws[2] = { Lw1, Lw2 };
  for (UINT32 i = 0; i < 2U; i++) {
    FillRoundRectBuf   (Buf, W, H, Hx, Hy, Kws[i], 44, 22, Wht, 18);
    StrokeRoundRectBuf (Buf, W, H, Hx, Hy, Kws[i], 44, 22, 1,  Wht, 52);
    DrawTextBuf (Ctx, Buf, &gVisorFontMono, Ks[i], Hx + 15, Hy + 12, APPLE_TITANIUM, 19, 245);
    Hx += Kws[i] + 14;
    DrawTextBuf (Ctx, Buf, &gVisorFontMono, Ls[i], Hx, Hy + 11, (VCOL){ 0x8E, 0x8E, 0x93 }, 22, 235);
    Hx += Lws[i] + 42;
  }
}

STATIC VOID ComposeBaseScene (VISOR_UI_CTX *Ctx, UINT32 *Buf, UINT32 Page, UINT32 Sel) {
  UINTN FbBytes = (UINTN)Ctx->Width * Ctx->Height * sizeof (UINT32);
  if (Page == VISOR_PAGE_MAIN && Sel == 1U && Ctx->SceneIosBuf != NULL) {
    if (!Ctx->SceneIosBuilt) {
      BuildSceneIosDarkGlass (Ctx, Ctx->SceneIosBuf);
      Ctx->SceneIosBuilt = TRUE;
    }
    CopyMem (Buf, Ctx->SceneIosBuf, FbBytes);
  } else if (Page == VISOR_PAGE_MAIN) {
    BuildPageMainM3 (Ctx, Buf, Sel);
  } else {
    BuildPageModesM3 (Ctx, Buf, Sel);
  }
}

/* ========================================================================= */
/* Dynamic Status Bar & Ultra-Fast 64-bit Unrolled 120Hz Compositor          */
/* ========================================================================= */

STATIC VOID DrawDynamicStatus (
  VISOR_UI_CTX *Ctx, UINT32 *Buf, UINT32 Page, UINT32 Sel,
  INT32 CountdownMs, INT32 MaxCountdownMs,
  CONST CHAR8 *StatusOverride, INT32 ProgressPct
  )
{
  UINT32 W = Ctx->Width, H = Ctx->Height;
  INT32 Bx = 138, By = 2060, Bw = 940;
  CHAR8 Status[128];
  INT32 Ratio1000 = -1;

  if (StatusOverride != NULL && StatusOverride[0] != 0) {
    AsciiStrnCpyS (Status, sizeof (Status), StatusOverride, sizeof (Status) - 1U);
    if (ProgressPct >= 0) {
      if (ProgressPct > 100) ProgressPct = 100;
      Ratio1000 = ProgressPct * 10;
    }
  } else if (Page == VISOR_PAGE_MAIN && CountdownMs >= 0 && MaxCountdownMs > 0) {
    INT32 Sec = (CountdownMs + 999) / 1000;
    if (Sec < 0) Sec = 0;
    AsciiSPrint (Status, sizeof (Status), "Auto-booting Android 15 in %ds", Sec);
    Ratio1000 = (CountdownMs * 1000) / MaxCountdownMs;
  } else if (Page == VISOR_PAGE_MAIN) {
    if (Sel == 0U)      AsciiStrCpyS (Status, sizeof (Status), "Tap again or POWER  ->  Boot Android 15");
    else if (Sel == 1U) AsciiStrCpyS (Status, sizeof (Status), "Tap again or POWER  ->  Boot iOS 26.6.2");
    else if (Sel == 2U) AsciiStrCpyS (Status, sizeof (Status), "Tap again or POWER  ->  PSCI Power Off");
    else                AsciiStrCpyS (Status, sizeof (Status), "Open Recovery / Fastboot / EDL / Reboot");
  } else {
    if (Sel == 0U)      AsciiStrCpyS (Status, sizeof (Status), "Tap again or POWER  ->  Safe Warm Android");
    else if (Sel == 1U) AsciiStrCpyS (Status, sizeof (Status), "Tap again or POWER  ->  Reboot Recovery");
    else if (Sel == 2U) AsciiStrCpyS (Status, sizeof (Status), "Tap again or POWER  ->  Reboot Fastboot");
    else if (Sel == 3U) AsciiStrCpyS (Status, sizeof (Status), "Tap again or POWER  ->  Enter EDL 9008");
    else if (Sel == 4U) AsciiStrCpyS (Status, sizeof (Status), "Tap again or POWER  ->  Cold Reboot");
    else if (Sel == 5U) AsciiStrCpyS (Status, sizeof (Status), "Tap again or POWER  ->  View Last Boot Log (RO)");
    else                AsciiStrCpyS (Status, sizeof (Status), "Return to Startup Options");
  }

  INT32 Ty = By + ((Ratio1000 >= 0) ? 40 : 60);
  if (Page == VISOR_PAGE_MAIN && Sel == 1U) {
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, Status, 0, (INT32)W, Ty, (VCOL){ 0xEB, 0xEB, 0xF0 }, 25, 245);
  } else {
    CONST M3_PALETTE *P = GetM3Palette (Page, Sel);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, Status, 0, (INT32)W, Ty, P->OnSurface, 25, 245);
  }

  if (Ratio1000 >= 0) {
    INT32 BarX = Bx + 86, BarY = By + 100, BarW = Bw - 172, BarH = 12;
    if (Page == VISOR_PAGE_MAIN && Sel == 1U) {
      FillRoundRectBuf (Buf, W, H, BarX, BarY, BarW, 10, 5, (VCOL){ 255, 255, 255 }, 36);
      INT32 Fw = (BarW * Ratio1000) / 1000;
      if (Ratio1000 > 0 && Fw < 10) Fw = 10;
      if (Fw > 0) FillRoundRectBuf (Buf, W, H, BarX, BarY, Fw, 10, 5, (VCOL){ 0xF5, 0xF5, 0xF7 }, 245);
    } else {
      CONST M3_PALETTE *P = GetM3Palette (Page, Sel);
      INT32 ActiveW = (BarW * Ratio1000) / 1000;
      if (Ratio1000 > 0 && ActiveW < BarH) ActiveW = BarH;
      if (ActiveW > 0) FillRoundRectBuf (Buf, W, H, BarX, BarY, ActiveW, BarH, BarH / 2, P->Primary, 255);
      INT32 TrackX = BarX + (ActiveW > 0 ? ActiveW + 12 : 0);
      INT32 TrackW = (BarX + BarW) - TrackX;
      if (TrackW >= BarH) FillRoundRectBuf (Buf, W, H, TrackX, BarY, TrackW, BarH, BarH / 2, P->SurfContHighest, 255);
      FillCircleBuf (Buf, W, H, BarX + BarW - BarH / 2, BarY + BarH / 2, 5, P->Primary, 255);
    }
  }
}

STATIC VOID BlendBlack64 (UINT32 *Dst, UINT32 DstStride, const UINT32 *Src, UINT32 W, UINT32 H, UINT32 A) {
  CONST UINT64 MaskRb = 0x00FF00FF00FF00FFULL, MaskG = 0x0000FF000000FF00ULL, Alpha = 0xFF000000FF000000ULL;
  UINT64 A64 = (UINT64)A;
  if (DstStride == W && ((W * H) & 7U) == 0U) {
    UINTN N64 = ((UINTN)W * H) >> 1;
    UINT64 *D = (UINT64 *)Dst;
    const UINT64 *S = (const UINT64 *)Src;
    for (UINTN i = 0; i < N64; i += 4) {
      UINT64 P0 = S[i], P1 = S[i + 1], P2 = S[i + 2], P3 = S[i + 3];
      D[i]     = Alpha | ((((P0 & MaskRb) * A64) >> 8) & MaskRb) | ((((P0 & MaskG) * A64) >> 8) & MaskG);
      D[i + 1] = Alpha | ((((P1 & MaskRb) * A64) >> 8) & MaskRb) | ((((P1 & MaskG) * A64) >> 8) & MaskG);
      D[i + 2] = Alpha | ((((P2 & MaskRb) * A64) >> 8) & MaskRb) | ((((P2 & MaskG) * A64) >> 8) & MaskG);
      D[i + 3] = Alpha | ((((P3 & MaskRb) * A64) >> 8) & MaskRb) | ((((P3 & MaskG) * A64) >> 8) & MaskG);
    }
    return;
  }
  for (UINT32 y = 0; y < H; y++) {
    UINT64 *D = (UINT64 *)(Dst + (UINTN)y * DstStride);
    const UINT64 *S = (const UINT64 *)(Src + (UINTN)y * W);
    for (UINTN i = 0; i < (W >> 1); i++) {
      UINT64 P = S[i];
      D[i] = Alpha | ((((P & MaskRb) * A64) >> 8) & MaskRb) | ((((P & MaskG) * A64) >> 8) & MaskG);
    }
  }
}

STATIC VOID BlendFrames64 (UINT32 *Dst, UINT32 DstStride, const UINT32 *From, const UINT32 *To, UINT32 W, UINT32 H, UINT32 A) {
  CONST UINT64 MaskRb = 0x00FF00FF00FF00FFULL, MaskG = 0x0000FF000000FF00ULL, Alpha = 0xFF000000FF000000ULL;
  UINT64 A64 = (UINT64)A, Ia64 = (UINT64)(256U - A);
  if (DstStride == W && ((W * H) & 7U) == 0U) {
    UINTN N64 = ((UINTN)W * H) >> 1;
    UINT64 *D = (UINT64 *)Dst;
    const UINT64 *Sf = (const UINT64 *)From, *St = (const UINT64 *)To;
    for (UINTN i = 0; i < N64; i += 4) {
      UINT64 P0 = St[i], Q0 = Sf[i], P1 = St[i + 1], Q1 = Sf[i + 1];
      UINT64 P2 = St[i + 2], Q2 = Sf[i + 2], P3 = St[i + 3], Q3 = Sf[i + 3];
      D[i]     = Alpha | ((((P0 & MaskRb) * A64 + (Q0 & MaskRb) * Ia64) >> 8) & MaskRb)
                       | ((((P0 & MaskG)  * A64 + (Q0 & MaskG)  * Ia64) >> 8) & MaskG);
      D[i + 1] = Alpha | ((((P1 & MaskRb) * A64 + (Q1 & MaskRb) * Ia64) >> 8) & MaskRb)
                       | ((((P1 & MaskG)  * A64 + (Q1 & MaskG)  * Ia64) >> 8) & MaskG);
      D[i + 2] = Alpha | ((((P2 & MaskRb) * A64 + (Q2 & MaskRb) * Ia64) >> 8) & MaskRb)
                       | ((((P2 & MaskG)  * A64 + (Q2 & MaskG)  * Ia64) >> 8) & MaskG);
      D[i + 3] = Alpha | ((((P3 & MaskRb) * A64 + (Q3 & MaskRb) * Ia64) >> 8) & MaskRb)
                       | ((((P3 & MaskG)  * A64 + (Q3 & MaskG)  * Ia64) >> 8) & MaskG);
    }
    return;
  }
  for (UINT32 y = 0; y < H; y++) {
    UINT64 *D = (UINT64 *)(Dst + (UINTN)y * DstStride);
    const UINT64 *Sf = (const UINT64 *)(From + (UINTN)y * W);
    const UINT64 *St = (const UINT64 *)(To   + (UINTN)y * W);
    for (UINTN i = 0; i < (W >> 1); i++) {
      UINT64 P = St[i], Q = Sf[i];
      D[i] = Alpha | ((((P & MaskRb) * A64 + (Q & MaskRb) * Ia64) >> 8) & MaskRb)
                   | ((((P & MaskG)  * A64 + (Q & MaskG)  * Ia64) >> 8) & MaskG);
    }
  }
}

STATIC VOID CopyRowsToScanout (UINT32 *Dst, UINT32 DstStride, const UINT32 *Src, UINT32 W, INT32 Y0, INT32 Y1) {
  if (DstStride == W) {
    CopyMem (Dst + (UINTN)Y0 * W, Src + (UINTN)Y0 * W, (UINTN)(Y1 - Y0) * W * sizeof (UINT32));
  } else {
    for (INT32 y = Y0; y < Y1; y++) {
      CopyMem (Dst + (UINTN)y * DstStride, Src + (UINTN)y * W, (UINTN)W * sizeof (UINT32));
    }
  }
}

STATIC VOID PresentFullFrame (VISOR_UI_CTX *Ctx, const UINT32 *Src, BOOLEAN SyncBothDpuBufs) {
  if (Ctx->Dpu.Ready) {
    INT32 Next = 0;
    UINT32 *Dst = DpuAcquireBack (Ctx, &Next);
    CopyRowsToScanout (Dst, Ctx->Stride, Src, Ctx->Width, 0, (INT32)Ctx->Height);
    DpuFlipBuffer (Ctx, Next);
    if (SyncBothDpuBufs) {
      INT32 Other = 0;
      UINT32 *OtherDst = DpuAcquireBack (Ctx, &Other);
      CopyRowsToScanout (OtherDst, Ctx->Stride, Src, Ctx->Width, 0, (INT32)Ctx->Height);
      if (Ctx->Dpu.BufIsWc) __asm__ volatile ("dsb sy" ::: "memory");
      else WriteBackDataCacheRange (OtherDst, (UINTN)Ctx->Stride * 4U * Ctx->Height);
    }
  } else {
    CopyRowsToScanout (Ctx->Fb, Ctx->Stride, Src, Ctx->Width, 0, (INT32)Ctx->Height);
    WriteBackDataCacheRange (Ctx->Fb, (UINTN)Ctx->Stride * 4U * Ctx->Height);
  }
}

STATIC VOID PresentFadeIn120 (VISOR_UI_CTX *Ctx, const UINT32 *Target) {
  UINT64 Freq = ReadCntfrq (), DurTicks = (Freq * 160ULL) / 1000ULL, Start = ReadCntvct ();
  for (;;) {
    UINT64 Elapsed = ReadCntvct () - Start;
    UINT32 T = (Elapsed >= DurTicks) ? 256U : (UINT32)((Elapsed * 256ULL) / DurTicks);
    UINT32 A = EaseSpring256 (T);
    if (Ctx->Dpu.Ready) {
      INT32 Next = 0;
      UINT32 *Dst = DpuAcquireBack (Ctx, &Next);
      BlendBlack64 (Dst, Ctx->Stride, Target, Ctx->Width, Ctx->Height, A);
      DpuFlipBuffer (Ctx, Next);
    } else {
      BlendBlack64 (Ctx->Fb, Ctx->Stride, Target, Ctx->Width, Ctx->Height, A);
      WriteBackDataCacheRange (Ctx->Fb, (UINTN)Ctx->Stride * 4U * Ctx->Height);
      gBS->Stall (4000);
    }
    if (T >= 256U) break;
  }
  if (Ctx->Dpu.Ready) {
    INT32 Other = 0;
    UINT32 *OtherDst = DpuAcquireBack (Ctx, &Other);
    CopyRowsToScanout (OtherDst, Ctx->Stride, Target, Ctx->Width, 0, (INT32)Ctx->Height);
    if (Ctx->Dpu.BufIsWc) __asm__ volatile ("dsb sy" ::: "memory");
    else WriteBackDataCacheRange (OtherDst, (UINTN)Ctx->Stride * 4U * Ctx->Height);
  }
}

STATIC BOOLEAN PresentMorph120 (
  VISOR_UI_CTX         *Ctx,
  const UINT32         *From,
  const UINT32         *To,
  VISOR_POLL_EVENT_FN  PollEvFn,
  VISOR_INPUT_EVENT    *OutEv
  )
{
  UINT64 Freq = ReadCntfrq (), DurTicks = (Freq * 175ULL) / 1000ULL, Start = ReadCntvct ();
  UINT32 LastA = 0U;

  for (;;) {
    if (PollEvFn != NULL && OutEv != NULL && PollEvFn (OutEv)) {
      BlendFrames64 (Ctx->BackBuf, Ctx->Width, From, To, Ctx->Width, Ctx->Height, LastA);
      return TRUE;
    }
    UINT64 Elapsed = ReadCntvct () - Start;
    UINT32 T = (Elapsed >= DurTicks) ? 256U : (UINT32)((Elapsed * 256ULL) / DurTicks);
    UINT32 A = EaseSpring256 (T);
    LastA = A;

    if (Ctx->Dpu.Ready) {
      INT32 Next = 0;
      UINT32 *Dst = DpuAcquireBack (Ctx, &Next);
      BlendFrames64 (Dst, Ctx->Stride, From, To, Ctx->Width, Ctx->Height, A);
      DpuFlipBuffer (Ctx, Next);
    } else {
      BlendFrames64 (Ctx->Fb, Ctx->Stride, From, To, Ctx->Width, Ctx->Height, A);
      WriteBackDataCacheRange (Ctx->Fb, (UINTN)Ctx->Stride * 4U * Ctx->Height);
      gBS->Stall (4000);
    }
    if (T >= 256U) break;
  }

  if (Ctx->Dpu.Ready) {
    INT32 Other = 0;
    UINT32 *OtherDst = DpuAcquireBack (Ctx, &Other);
    CopyRowsToScanout (OtherDst, Ctx->Stride, To, Ctx->Width, 0, (INT32)Ctx->Height);
    if (Ctx->Dpu.BufIsWc) __asm__ volatile ("dsb sy" ::: "memory");
    else WriteBackDataCacheRange (OtherDst, (UINTN)Ctx->Stride * 4U * Ctx->Height);
  }
  return FALSE;
}

/* ========================================================================= */
/* Public VisorUi API + Touch Hit-Testing + 120Hz System Press Effects       */
/* ========================================================================= */

STATIC BOOLEAN GetItemRect (
  IN  UINT32  Page,
  IN  UINT32  Sel,
  IN  INT32   Idx,
  OUT INT32   *X,
  OUT INT32   *Y,
  OUT INT32   *W,
  OUT INT32   *H,
  OUT INT32   *R
  )
{
  if (Page == VISOR_PAGE_MAIN) {
    INT32 Cr = (Sel == 1U) ? 56 : 64;
    if (Idx == 0) { *X = 92;  *Y = 720;  *W = 1032; *H = 286; *R = Cr; return TRUE; }
    if (Idx == 1) { *X = 92;  *Y = 1044; *W = 1032; *H = 286; *R = Cr; return TRUE; }
    if (Idx == 2) { *X = 92;  *Y = 1468; *W = 500;  *H = 118; *R = 59; return TRUE; }
    if (Idx == 3) { *X = 624; *Y = 1468; *W = 500;  *H = 118; *R = 59; return TRUE; }
    return FALSE;
  }
  if (Idx >= 0 && Idx < 5) {
    *X = 92; *Y = 544 + Idx * 216; *W = 1032; *H = 196; *R = 50;
    return TRUE;
  }
  if (Idx == 5) {
    *X = 92; *Y = 1668; *W = 500; *H = 112; *R = 56;
    return TRUE;
  }
  if (Idx == 6) {
    *X = 624; *Y = 1668; *W = 500; *H = 112; *R = 56;
    return TRUE;
  }
  return FALSE;
}

/* Official Google Material Design 3 Bounded Ink Ripple (State Layer + Expanding Circle) */
STATIC VOID DrawM3RipplePress (
  VISOR_UI_CTX  *Ctx,
  UINT32        *DstBuf,
  UINT32        Page,
  INT32         HitIdx,
  INT32         Rx,
  INT32         Ry,
  INT32         Rw,
  INT32         Rh,
  INT32         Rr,
  INT32         Fx,
  INT32         Fy,
  UINT32        ElapsedMs,
  UINT32        Intensity256
  )
{
  CONST M3_PALETTE *P = GetM3Palette (Page, (UINT32)HitIdx);
  VCOL RipCol;
  RipCol.R = (UINT8)(((UINT32)P->Primary.R + (UINT32)P->OnPrimaryCont.R) >> 1);
  RipCol.G = (UINT8)(((UINT32)P->Primary.G + (UINT32)P->OnPrimaryCont.G) >> 1);
  RipCol.B = (UINT8)(((UINT32)P->Primary.B + (UINT32)P->OnPrimaryCont.B) >> 1);

  UINT32 T   = (ElapsedMs >= 260U) ? 256U : (ElapsedMs * 256U) / 260U;
  UINT32 E   = EaseSpring256 (T);
  INT32 MaxR = (Rw * 84) / 100;
  INT32 Rad  = 48 + ((MaxR * (INT32)E) >> 8);
  INT32 OuterR = Rad + 42;
  INT32 OuterR2 = OuterR * OuterR;
  UINT32 BaseA  = (26U * Intensity256) >> 8;
  UINT32 Wc     = Ctx->Width, Hc = Ctx->Height;

  for (INT32 j = 0; j < Rh; j++) {
    INT32 Py = Ry + j;
    if (Py < 0 || Py >= (INT32)Hc) continue;
    UINT32 *Row = DstBuf + (UINTN)Py * Wc;
    INT32 Dy  = Py - Fy;
    INT32 Dy2 = Dy * Dy;
    BOOLEAN TopBot = (j < Rr || j >= Rh - Rr);
    for (INT32 i = 0; i < Rw; i++) {
      INT32 Px = Rx + i;
      if (Px < 0 || Px >= (INT32)Wc) continue;
      UINT32 Cov = TopBot ? RoundRectCoverage (i, j, Rw, Rh, Rr) : 255U;
      if (Cov == 0U) continue;

      UINT32 A = BaseA;
      INT32 Dx = Px - Fx;
      INT32 D2 = Dx * Dx + Dy2;
      if (D2 < OuterR2) {
        INT32 Dist = (INT32)ISqrt32 ((UINT32)D2);
        INT32 Soft = OuterR - Dist;
        UINT32 Edge = (Soft >= 42) ? 255U : (UINT32)((Soft * 255) / 42);
        A += (Edge * 60U * Intensity256) >> 16;
      }
      if (A > 220U) A = 220U;
      BlendPixel (&Row[Px], RipCol.R, RipCol.G, RipCol.B, (A * Cov) / 255U);
    }
  }
  /* Crisp M3 pressed outline accent */
  StrokeRoundRectBuf (DstBuf, Wc, Hc, Rx, Ry, Rw, Rh, Rr, 3, P->Primary, (165U * Intensity256) >> 8);
}

/* Understated Apple iOS 26 .interactive() Dark Liquid Glass Press:
 *   - Zero distortion, zero rainbow dispersion (text & icons stay razor-sharp)
 *   - Soft neutral platinum internal luminous sheen smoothly tracking fingertip (Fx, Fy)
 *   - Subtle whole-glass buoyant lift + dynamic 1px silver specular rim illumination near finger */
STATIC VOID DrawIosLiquidPress (
  VISOR_UI_CTX  *Ctx,
  UINT32        *DstBuf,
  BOOLEAN       IsActiveCard,
  INT32         Rx,
  INT32         Ry,
  INT32         Rw,
  INT32         Rh,
  INT32         Rr,
  INT32         Fx,
  INT32         Fy,
  UINT32        ElapsedMs,
  UINT32        Intensity256
  )
{
  UINT32 T   = (ElapsedMs >= 180U) ? 256U : (ElapsedMs * 256U) / 180U;
  UINT32 E   = EaseSpring256 (T);
  UINT32 Eff = (Intensity256 * (96U + ((160U * E) >> 8))) >> 8;

  UINT32 Wc = Ctx->Width, Hc = Ctx->Height;
  const UINT32 *Src = Ctx->BackBuf;

  INT32 Cx2 = 2 * Rx + Rw, Cy2 = 2 * Ry + Rh;
  INT32 Hx2 = Rw - 2 * Rr, Hy2 = Rh - 2 * Rr;

  UINT32 LiftMax  = IsActiveCard ? 12U : 10U;
  UINT32 SheenMax = IsActiveCard ? 36U : 28U;
  UINT32 CoreMax  = IsActiveCard ? 16U : 12U;
  UINT32 RimProxM = IsActiveCard ? 128U : 96U;
  UINT32 RimAmbM  = IsActiveCard ? 22U : 16U;
  INT32  BaseLift = (INT32)((LiftMax * Eff) >> 8);

  for (INT32 j = 0; j < Rh; j++) {
    INT32 Py = Ry + j;
    if (Py < 0 || Py >= (INT32)Hc) continue;
    UINT32 *Row = DstBuf + (UINTN)Py * Wc;
    const UINT32 *Srow = Src + (UINTN)Py * Wc;
    INT32 Dy    = Py - Fy;
    INT32 Dy2   = Dy * Dy;
    INT32 Dy2c  = (2 * Py + 1 >= Cy2) ? (2 * Py + 1 - Cy2) : (Cy2 - (2 * Py + 1));
    INT32 Qy    = (Dy2c - Hy2) / 2;
    INT32 Oy    = Qy > 0 ? Qy : 0;

    for (INT32 i = 0; i < Rw; i++) {
      INT32 Px = Rx + i;
      if (Px < 0 || Px >= (INT32)Wc) continue;

      INT32 Dx2c = (2 * Px + 1 >= Cx2) ? (2 * Px + 1 - Cx2) : (Cx2 - (2 * Px + 1));
      INT32 Qx   = (Dx2c - Hx2) / 2;
      INT32 Ox   = Qx > 0 ? Qx : 0;

      INT32 OutD4 = (INT32)ISqrt32 ((UINT32)(Ox * Ox + Oy * Oy) * 16U);
      INT32 MaxQ  = (Qx > Qy) ? Qx : Qy;
      INT32 InD4  = (MaxQ < 0) ? (MaxQ * 4) : 0;
      INT32 Sdf4  = OutD4 + InD4 - Rr * 4;
      if (Sdf4 >= 4) continue;
      UINT32 Cov  = (Sdf4 <= -4) ? 255U : (UINT32)((4 - Sdf4) * 32);
      INT32  Din4 = (Sdf4 < 0) ? -Sdf4 : 0;

      UINT32 P0 = Srow[Px];
      INT32 Sr = (INT32)((P0 >> 16) & 255U);
      INT32 Sg = (INT32)((P0 >> 8)  & 255U);
      INT32 Sb = (INT32)( P0        & 255U);

      INT32 Dx = Px - Fx;
      INT32 D2 = Dx * Dx + Dy2;

      /* Soft wide monochrome luminous sheen + subtle fingertip core */
      UINT32 SheenIdx = (UINT32)(D2 / 3600);
      UINT32 CoreIdx  = (UINT32)(D2 / 650);
      UINT32 Glow = (UINT32)BaseLift;
      if (SheenIdx < 256U) Glow += (SheenMax * (UINT32)mExpLut[SheenIdx] * Eff) >> 16;
      if (CoreIdx  < 256U) Glow += (CoreMax  * (UINT32)mExpLut[CoreIdx]  * Eff) >> 16;

      /* Razor-thin 1px platinum rim specular smoothly tracking fingertip proximity */
      if (Din4 < 36) {
        INT32 Rd1 = Din4 - 4;
        UINT32 I1 = (UINT32)((Rd1 * Rd1 * 3) / 2);
        UINT32 EdgeS = (I1 < 256U) ? mExpLut[I1] : 0U;
        INT32 Rd2 = Din4 - 12;
        UINT32 I2 = (UINT32)((Rd2 * Rd2) / 10);
        UINT32 EdgeW = (I2 < 256U) ? mExpLut[I2] : 0U;
        if (EdgeS > 0U || EdgeW > 0U) {
          UINT32 Pidx = (UINT32)(D2 / 2200);
          UINT32 Prox = (Pidx < 256U) ? mExpLut[Pidx] : 0U;
          UINT32 RimAdd = ((((RimAmbM + ((Prox * RimProxM) >> 8)) * EdgeS) >> 8)
                        + ((((Prox * 28U) >> 8) * EdgeW) >> 8));
          Glow += (RimAdd * Eff) >> 8;
        }
      }

      Sr += (INT32)((Glow * 246U) >> 8);
      Sg += (INT32)((Glow * 250U) >> 8);
      Sb += (INT32)Glow;

      BlendPixel (&Row[Px],
                  (UINT8)ClampI32 (Sr, 0, 255),
                  (UINT8)ClampI32 (Sg, 0, 255),
                  (UINT8)ClampI32 (Sb, 0, 255),
                  Cov);
    }
  }
}

VOID
VisorUiRenderPress (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     UINT32        Page,
  IN     UINT32        Sel,
  IN     INT32         HitIdx,
  IN     INT32         Fx,
  IN     INT32         Fy,
  IN     UINT32        ElapsedMs,
  IN     UINT32        Intensity256
  )
{
  INT32 Rx, Ry, Rw, Rh, Rr;
  if (Ctx == NULL || Ctx->BackBuf == NULL || Ctx->TargetBuf == NULL || Ctx->Height == 0U) return;
  if (!GetItemRect (Page, Sel, HitIdx, &Rx, &Ry, &Rw, &Rh, &Rr)) return;

  INT32 BandY0 = Ry - 8;
  INT32 BandY1 = Ry + Rh + 8;
  if (BandY0 < 0) BandY0 = 0;
  if (BandY1 > (INT32)Ctx->Height) BandY1 = (INT32)Ctx->Height;
  if (BandY1 <= BandY0) return;

  /* Restore clean base band from BackBuf into TargetBuf before applying live press effect */
  CopyMem (
    Ctx->TargetBuf + (UINTN)BandY0 * Ctx->Width,
    Ctx->BackBuf   + (UINTN)BandY0 * Ctx->Width,
    (UINTN)(BandY1 - BandY0) * Ctx->Width * sizeof (UINT32)
    );

  BOOLEAN UseLiquid = (Page == VISOR_PAGE_MAIN) && (Sel == 1U || HitIdx == 1);
  if (UseLiquid) {
    BOOLEAN IsActiveCard = (Sel == 1U && HitIdx == 1);
    DrawIosLiquidPress (Ctx, Ctx->TargetBuf, IsActiveCard, Rx, Ry, Rw, Rh, Rr, Fx, Fy, ElapsedMs, Intensity256);
  } else {
    DrawM3RipplePress (Ctx, Ctx->TargetBuf, Page, HitIdx, Rx, Ry, Rw, Rh, Rr, Fx, Fy, ElapsedMs, Intensity256);
  }

  Ctx->PressActive = TRUE;
  Ctx->PressBandY0 = BandY0;
  Ctx->PressBandY1 = BandY1;

  if (Ctx->Dpu.Ready) {
    INT32 Next = 0;
    UINT32 *Dst = DpuAcquireBack (Ctx, &Next);
    CopyRowsToScanout (Dst, Ctx->Stride, Ctx->TargetBuf, Ctx->Width, BandY0, BandY1);
    DpuFlipBuffer (Ctx, Next);
  } else {
    CopyRowsToScanout (Ctx->Fb, Ctx->Stride, Ctx->TargetBuf, Ctx->Width, BandY0, BandY1);
    WriteBackDataCacheRange (Ctx->Fb + (UINTN)BandY0 * Ctx->Stride,
                             (UINTN)(BandY1 - BandY0) * Ctx->Stride * sizeof (UINT32));
  }
}

VOID
VisorUiEndPress (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     BOOLEAN       CommitToBackBuf
  )
{
  if (Ctx == NULL || !Ctx->PressActive || Ctx->BackBuf == NULL) return;
  INT32 Y0 = Ctx->PressBandY0, Y1 = Ctx->PressBandY1;
  Ctx->PressActive = FALSE;
  if (Y0 < 0) Y0 = 0;
  if (Y1 > (INT32)Ctx->Height) Y1 = (INT32)Ctx->Height;
  if (Y1 <= Y0) return;

  if (CommitToBackBuf && Ctx->TargetBuf != NULL) {
    /* Keep the live pressed frame in BackBuf so the upcoming 120Hz spring morph continues seamlessly! */
    CopyMem (
      Ctx->BackBuf   + (UINTN)Y0 * Ctx->Width,
      Ctx->TargetBuf + (UINTN)Y0 * Ctx->Width,
      (UINTN)(Y1 - Y0) * Ctx->Width * sizeof (UINT32)
      );
    return;
  }

  /* Cancelled press: cleanly restore unpressed BackBuf band to BOTH hardware DPU buffers */
  if (Ctx->Dpu.Ready) {
    INT32 Next = 0;
    UINT32 *Dst = DpuAcquireBack (Ctx, &Next);
    CopyRowsToScanout (Dst, Ctx->Stride, Ctx->BackBuf, Ctx->Width, Y0, Y1);
    DpuFlipBuffer (Ctx, Next);

    INT32 Other = 0;
    UINT32 *OtherDst = DpuAcquireBack (Ctx, &Other);
    CopyRowsToScanout (OtherDst, Ctx->Stride, Ctx->BackBuf, Ctx->Width, Y0, Y1);
    if (Ctx->Dpu.BufIsWc) __asm__ volatile ("dsb sy" ::: "memory");
    else WriteBackDataCacheRange (OtherDst + (UINTN)Y0 * Ctx->Stride,
                                  (UINTN)(Y1 - Y0) * Ctx->Stride * sizeof (UINT32));
  } else {
    CopyRowsToScanout (Ctx->Fb, Ctx->Stride, Ctx->BackBuf, Ctx->Width, Y0, Y1);
    WriteBackDataCacheRange (Ctx->Fb + (UINTN)Y0 * Ctx->Stride,
                             (UINTN)(Y1 - Y0) * Ctx->Stride * sizeof (UINT32));
  }
}

INT32
VisorUiHitTest (
  IN UINT32  Page,
  IN UINT32  X,
  IN UINT32  Y
  )
{
  if (Page == VISOR_PAGE_MAIN) {
    /* Optional diagnostic badge tap (y=600..676) -> direct 1-tap Last Boot Log (RO) modal */
    if (X >= 60U && X <= 1156U && Y >= 600U && Y <= 676U) return VISOR_HIT_DIAG_BADGE;
    /* Card 0: Android 15 (92..1124, 720..1006) */
    if (X >= 72U && X <= 1144U && Y >= 705U && Y <= 1020U) return 0;
    /* Card 1: iOS 26.6.2 (92..1124, 1044..1330) */
    if (X >= 72U && X <= 1144U && Y >= 1030U && Y <= 1350U) return 1;
    /* Left Action Pill: Power Off (92..592, 1468..1586) */
    if (X >= 72U && X <= 604U && Y >= 1440U && Y <= 1620U) return 2;
    /* Right Action Pill: Other Modes (624..1124, 1468..1586) */
    if (X >= 612U && X <= 1144U && Y >= 1440U && Y <= 1620U) return 3;
    return -1;
  }

  /* Page 1: Other Modes (5 cards + Last Boot Log pill + Back pill) */
  if (X >= 72U && X <= 1144U) {
    for (UINT32 k = 0; k < 5U; k++) {
      UINT32 Y0 = 544U + k * 216U;
      if (Y >= Y0 - 8U && Y <= Y0 + 204U) return (INT32)k;
    }
  }
  /* Left Pill: Last Boot Log (RO) (92..592, 1668..1780) */
  if (X >= 72U && X <= 604U && Y >= 1640U && Y <= 1810U) return 5;
  /* Right Pill: Back to Menu (624..1124, 1668..1780) */
  if (X >= 612U && X <= 1144U && Y >= 1640U && Y <= 1810U) return 6;
  /* Page 1 Live Preflight Card (92..1124, 1824..2016) -> tap-to-inspect detail modal */
  if (X >= 72U && X <= 1144U && Y >= 1820U && Y <= 2024U) return VISOR_HIT_PREFLIGHT_CARD;
  return -1;
}

STATIC VOID *AllocUiPages (UINTN Pages) {
  if (Pages == 0) return NULL;
  /* Prefer >= 4 GiB conventional RAM so we never consume or fragment < 4 GiB DXE_Heap
     needed by HakiOS loader.efi's 128 MiB lowdma allocation (Wi-Fi, Audio, Sensors, MPSS). */
  UINTN MapSize = 0, MapKey = 0, DescSize = 0;
  UINT32 DescVer = 0;
  EFI_STATUS St = gBS->GetMemoryMap (&MapSize, NULL, &MapKey, &DescSize, &DescVer);
  if (St == EFI_BUFFER_TOO_SMALL && DescSize > 0) {
    MapSize += DescSize * 8U;
    UINT8 *MapBuf = AllocatePool (MapSize);
    if (MapBuf != NULL) {
      if (!EFI_ERROR (gBS->GetMemoryMap (&MapSize, (EFI_MEMORY_DESCRIPTOR *)MapBuf, &MapKey, &DescSize, &DescVer))) {
        UINT64 BestEnd = 0;
        for (UINTN Off = 0; Off + DescSize <= MapSize; Off += DescSize) {
          EFI_MEMORY_DESCRIPTOR *D = (EFI_MEMORY_DESCRIPTOR *)(MapBuf + Off);
          if (D->Type != EfiConventionalMemory) continue;
          if (D->PhysicalStart < 0x100000000ULL) continue;
          if (D->NumberOfPages < Pages) continue;
          UINT64 End = D->PhysicalStart + (D->NumberOfPages << EFI_PAGE_SHIFT);
          if (End > BestEnd) BestEnd = End;
        }
        if (BestEnd >= ((UINT64)Pages << EFI_PAGE_SHIFT) + 0x100000000ULL) {
          EFI_PHYSICAL_ADDRESS Addr = BestEnd - ((UINT64)Pages << EFI_PAGE_SHIFT);
          if (!EFI_ERROR (gBS->AllocatePages (AllocateAddress, EfiBootServicesData, Pages, &Addr))) {
            UINT64 LastPage = Addr + (((UINT64)Pages - 1ULL) << EFI_PAGE_SHIFT);
            if (DpuPaMapped (Addr) && DpuPaMapped (LastPage)) {
              FreePool (MapBuf);
              return (VOID *)(UINTN)Addr;
            }
            gBS->FreePages (Addr, Pages);
          }
        }
      }
      FreePool (MapBuf);
    }
  }
  return AllocatePages (Pages);
}

STATIC VOID FreeUiPages (VOID **Ptr, UINTN Pages) {
  if (Ptr == NULL || *Ptr == NULL) return;
  if (Pages > 0) {
    gBS->FreePages ((EFI_PHYSICAL_ADDRESS)(UINTN)(*Ptr), Pages);
  }
  *Ptr = NULL;
}

STATIC VOID ClearGlyphCache (VOID) {
  for (UINTN i = 0; i < VGLYPH_SLOTS; i++) {
    if (mGlyphCache[i].Cov != NULL) {
      FreePool (mGlyphCache[i].Cov);
      mGlyphCache[i].Cov = NULL;
    }
  }
  ZeroMem (mGlyphCache, sizeof (mGlyphCache));
}

BOOLEAN
VisorUiInit (
  OUT VISOR_UI_CTX  *Ctx,
  IN  UINT32        *Fb,
  IN  UINT32        Width,
  IN  UINT32        Height,
  IN  UINT32        Stride,
  IN  BOOLEAN       PrecheckOk,
  IN  CONST CHAR8   *PrecheckSub
  )
{
  if (Ctx == NULL || Fb == NULL ||
      Width < 320U || Height < 480U || Width > 4096U || Height > 4096U ||
      Stride < Width || Stride > 8192U) {
    return FALSE;
  }
  ZeroMem (Ctx, sizeof (*Ctx));
  ClearGlyphCache ();
  Ctx->Fb = Fb; Ctx->Width = Width; Ctx->Height = Height; Ctx->Stride = Stride;
  Ctx->PrecheckOk = PrecheckOk;
  if (PrecheckSub != NULL && PrecheckSub[0] != 0) AsciiStrnCpyS (Ctx->IosSub, sizeof (Ctx->IosSub), PrecheckSub, sizeof (Ctx->IosSub) - 1U);
  else AsciiStrCpyS (Ctx->IosSub, sizeof (Ctx->IosSub), "HakiOS XNU  \xB7  vendor_boot_a");
  AsciiStrCpyS (Ctx->AndroidSub, sizeof (Ctx->AndroidSub), "Stock OS  \xB7  Direct Boot (<1s)");
  Ctx->TelemetryPill[0] = 0;

  DpuInit (Ctx);

  UINTN FbBytes = (UINTN)Width * Height * sizeof (UINT32);
  Ctx->FbPages       = EFI_SIZE_TO_PAGES (FbBytes);
  Ctx->StatusBgPages = EFI_SIZE_TO_PAGES ((UINTN)Width * STATUS_BAND_H * sizeof (UINT32));
  Ctx->TelemBgPages  = EFI_SIZE_TO_PAGES ((UINTN)Width * TELEM_BAND_H * sizeof (UINT32));
  Ctx->BackBuf       = AllocUiPages (Ctx->FbPages);
  Ctx->FromBuf       = AllocUiPages (Ctx->FbPages);
  Ctx->TargetBuf     = AllocUiPages (Ctx->FbPages);
  Ctx->SceneIosBuf   = AllocUiPages (Ctx->FbPages);
  Ctx->StatusBgBuf   = AllocUiPages (Ctx->StatusBgPages);
  Ctx->TelemBgBuf    = AllocUiPages (Ctx->TelemBgPages);
  if (!Ctx->BackBuf || !Ctx->FromBuf || !Ctx->TargetBuf || !Ctx->SceneIosBuf ||
      !Ctx->StatusBgBuf || !Ctx->TelemBgBuf) {
    VisorUiDeinit (Ctx, TRUE);
    return FALSE;
  }

  Ctx->FontCovSans  = UnpackPackBits (gVisorFontSans.Pixels, gVisorFontSans.PackedSize, gVisorFontSans.UnpackedSize);
  Ctx->FontCovMono  = UnpackPackBits (gVisorFontMono.Pixels, gVisorFontMono.PackedSize, gVisorFontMono.UnpackedSize);
  Ctx->IconAlpha[0] = UnpackPackBits (gIconAndroid.Packed, gIconAndroid.PackedSize, gIconAndroid.UnpackedSize);
  Ctx->IconAlpha[1] = UnpackPackBits (gIconApple.Packed,   gIconApple.PackedSize,   gIconApple.UnpackedSize);
  Ctx->IconAlpha[2] = UnpackPackBits (gIconPower.Packed,   gIconPower.PackedSize,   gIconPower.UnpackedSize);

  /* Defer Apple Dark Glass baking until after Frame 1 fade-in for ~150ms faster boot-to-OLED */
  Ctx->SceneIosBuilt = FALSE;

  return TRUE;
}

VOID
VisorUiRender (
  IN OUT VISOR_UI_CTX         *Ctx,
  IN     UINT32               Page,
  IN     UINT32               Sel,
  IN     INT32                CountdownMs,
  IN     INT32                MaxCountdownMs,
  IN     CONST CHAR8          *StatusOverride,
  IN     INT32                ProgressPct,
  IN     BOOLEAN              Animate,
  IN     VISOR_POLL_EVENT_FN  PollEvFn OPTIONAL,
  OUT    VISOR_INPUT_EVENT    *InterruptedEv OPTIONAL,
  OUT    BOOLEAN              *WasInterrupted OPTIONAL
  )
{
  if (WasInterrupted != NULL) *WasInterrupted = FALSE;
  if (Ctx == NULL || Ctx->BackBuf == NULL || Ctx->TargetBuf == NULL ||
      Ctx->Width < 320U || Ctx->Height < 480U) return;
  UINTN FbBytes = (UINTN)Ctx->Width * Ctx->Height * sizeof (UINT32);

  /* Compose clean static scene into TargetBuf & snapshot clean StatusBgBuf + TelemBgBuf */
  ComposeBaseScene (Ctx, Ctx->TargetBuf, Page, Sel);
  if (Ctx->StatusBgBuf != NULL && STATUS_BAND_Y1 <= (INT32)Ctx->Height) {
    CopyMem (Ctx->StatusBgBuf, Ctx->TargetBuf + (UINTN)STATUS_BAND_Y0 * Ctx->Width,
             (UINTN)STATUS_BAND_H * Ctx->Width * sizeof (UINT32));
  }
  if (Page == VISOR_PAGE_MAIN && Ctx->TelemBgBuf != NULL && TELEM_BAND_Y1 <= (INT32)Ctx->Height) {
    CopyMem (Ctx->TelemBgBuf, Ctx->TargetBuf + (UINTN)TELEM_BAND_Y0 * Ctx->Width,
             (UINTN)TELEM_BAND_H * Ctx->Width * sizeof (UINT32));
    DrawTelemetryPill (Ctx, Ctx->TargetBuf, Page, Sel, 548);
    DrawDiagBadge     (Ctx, Ctx->TargetBuf, Page, Sel, 612);
  }
  DrawDynamicStatus (Ctx, Ctx->TargetBuf, Page, Sel, CountdownMs, MaxCountdownMs, StatusOverride, ProgressPct);

  if (!Ctx->FirstFrameDone) {
    Ctx->FirstFrameDone = TRUE;
    PresentFadeIn120 (Ctx, Ctx->TargetBuf);
    CopyMem (Ctx->BackBuf, Ctx->TargetBuf, FbBytes);
  } else if (Animate && Ctx->FromBuf != NULL) {
    CopyMem (Ctx->FromBuf, Ctx->BackBuf, FbBytes);
    BOOLEAN Int = PresentMorph120 (Ctx, Ctx->FromBuf, Ctx->TargetBuf, PollEvFn, InterruptedEv);
    if (Int) {
      if (WasInterrupted != NULL) *WasInterrupted = TRUE;
      Ctx->CurrentPage = Page; Ctx->CurrentSel = Sel;
      return;
    }
    CopyMem (Ctx->BackBuf, Ctx->TargetBuf, FbBytes);
  } else {
    PresentFullFrame (Ctx, Ctx->TargetBuf, TRUE);
    CopyMem (Ctx->BackBuf, Ctx->TargetBuf, FbBytes);
  }
  Ctx->CurrentPage = Page;
  Ctx->CurrentSel  = Sel;
}

VOID
VisorUiUpdateStatus (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     UINT32        Page,
  IN     UINT32        Sel,
  IN     INT32         CountdownMs,
  IN     INT32         MaxCountdownMs,
  IN     CONST CHAR8   *StatusOverride,
  IN     INT32         ProgressPct
  )
{
  if (Ctx == NULL || Ctx->BackBuf == NULL || Ctx->StatusBgBuf == NULL ||
      STATUS_BAND_Y0 >= (INT32)Ctx->Height) return;
  INT32 Y0 = STATUS_BAND_Y0, Y1 = STATUS_BAND_Y1;
  if (Y1 > (INT32)Ctx->Height) Y1 = (INT32)Ctx->Height;
  if (Y1 <= Y0) return;

  CopyMem (Ctx->BackBuf + (UINTN)Y0 * Ctx->Width, Ctx->StatusBgBuf,
           (UINTN)(Y1 - Y0) * Ctx->Width * sizeof (UINT32));
  DrawDynamicStatus (Ctx, Ctx->BackBuf, Page, Sel, CountdownMs, MaxCountdownMs, StatusOverride, ProgressPct);

  if (Ctx->Dpu.Ready) {
    INT32 Next = 0;
    UINT32 *Dst = DpuAcquireBack (Ctx, &Next);
    CopyRowsToScanout (Dst, Ctx->Stride, Ctx->BackBuf, Ctx->Width, Y0, Y1);
    DpuFlipBuffer (Ctx, Next);
  } else {
    CopyRowsToScanout (Ctx->Fb, Ctx->Stride, Ctx->BackBuf, Ctx->Width, Y0, Y1);
    WriteBackDataCacheRange (Ctx->Fb + (UINTN)Y0 * Ctx->Stride, (UINTN)(Y1 - Y0) * Ctx->Stride * sizeof (UINT32));
  }
}

STATIC VOID
RepaintTelemetryAndDiagBand (
  IN OUT VISOR_UI_CTX  *Ctx
  )
{
  if (Ctx == NULL || !Ctx->FirstFrameDone || Ctx->CurrentPage != VISOR_PAGE_MAIN ||
      Ctx->BackBuf == NULL || Ctx->TelemBgBuf == NULL || TELEM_BAND_Y1 > (INT32)Ctx->Height) {
    return;
  }

  INT32 Y0 = TELEM_BAND_Y0, Y1 = TELEM_BAND_Y1;
  CopyMem (Ctx->BackBuf + (UINTN)Y0 * Ctx->Width, Ctx->TelemBgBuf,
           (UINTN)(Y1 - Y0) * Ctx->Width * sizeof (UINT32));
  DrawTelemetryPill (Ctx, Ctx->BackBuf, Ctx->CurrentPage, Ctx->CurrentSel, 548);
  DrawDiagBadge     (Ctx, Ctx->BackBuf, Ctx->CurrentPage, Ctx->CurrentSel, 612);

  if (Ctx->Dpu.Ready) {
    INT32 Next = 0;
    UINT32 *Dst = DpuAcquireBack (Ctx, &Next);
    CopyRowsToScanout (Dst, Ctx->Stride, Ctx->BackBuf, Ctx->Width, Y0, Y1);
    DpuFlipBuffer (Ctx, Next);

    INT32 Other = 0;
    UINT32 *OtherDst = DpuAcquireBack (Ctx, &Other);
    CopyRowsToScanout (OtherDst, Ctx->Stride, Ctx->BackBuf, Ctx->Width, Y0, Y1);
    if (Ctx->Dpu.BufIsWc) __asm__ volatile ("dsb sy" ::: "memory");
    else WriteBackDataCacheRange (OtherDst + (UINTN)Y0 * Ctx->Stride,
                                  (UINTN)(Y1 - Y0) * Ctx->Stride * sizeof (UINT32));
  } else {
    CopyRowsToScanout (Ctx->Fb, Ctx->Stride, Ctx->BackBuf, Ctx->Width, Y0, Y1);
    WriteBackDataCacheRange (Ctx->Fb + (UINTN)Y0 * Ctx->Stride, (UINTN)(Y1 - Y0) * Ctx->Stride * sizeof (UINT32));
  }
}

VOID
VisorUiSetTelemetry (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     CONST CHAR8   *TelemetryText,
  IN     CONST CHAR8   *AndroidSub OPTIONAL,
  IN     CONST CHAR8   *IosSub OPTIONAL,
  IN     BOOLEAN       LiveRepaint
  )
{
  if (Ctx == NULL) return;
  if (TelemetryText != NULL) {
    AsciiStrnCpyS (Ctx->TelemetryPill, sizeof (Ctx->TelemetryPill), TelemetryText, sizeof (Ctx->TelemetryPill) - 1U);
  }
  if (AndroidSub != NULL && AndroidSub[0] != 0) {
    AsciiStrnCpyS (Ctx->AndroidSub, sizeof (Ctx->AndroidSub), AndroidSub, sizeof (Ctx->AndroidSub) - 1U);
    Ctx->SceneIosBuilt = FALSE;
  }
  if (IosSub != NULL && IosSub[0] != 0) {
    AsciiStrnCpyS (Ctx->IosSub, sizeof (Ctx->IosSub), IosSub, sizeof (Ctx->IosSub) - 1U);
    Ctx->SceneIosBuilt = FALSE;
  }
  if (LiveRepaint) {
    RepaintTelemetryAndDiagBand (Ctx);
  }
}

VOID
VisorUiSetDiagBadge (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     UINT8         Severity,
  IN     CONST CHAR8   *BadgeText OPTIONAL,
  IN     BOOLEAN       LiveRepaint
  )
{
  if (Ctx == NULL) return;
  Ctx->DiagSeverity = Severity;
  if (Severity == 0U || BadgeText == NULL || BadgeText[0] == 0) {
    Ctx->DiagBadge[0] = 0;
  } else {
    AsciiStrnCpyS (Ctx->DiagBadge, sizeof (Ctx->DiagBadge), BadgeText, sizeof (Ctx->DiagBadge) - 1U);
  }
  if (LiveRepaint) {
    RepaintTelemetryAndDiagBand (Ctx);
  }
}

VOID
VisorUiSetPreflight (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     BOOLEAN       DirectReady,
  IN     CONST CHAR8   *Line1 OPTIONAL,
  IN     CONST CHAR8   *Line2 OPTIONAL
  )
{
  if (Ctx == NULL) return;
  Ctx->PreflightSet         = TRUE;
  Ctx->PreflightDirectReady = DirectReady;
  if (Line1 != NULL && Line1[0] != 0) {
    AsciiStrnCpyS (Ctx->PreflightLine1, sizeof (Ctx->PreflightLine1), Line1, sizeof (Ctx->PreflightLine1) - 1U);
  } else {
    Ctx->PreflightLine1[0] = 0;
  }
  if (Line2 != NULL && Line2[0] != 0) {
    AsciiStrnCpyS (Ctx->PreflightLine2, sizeof (Ctx->PreflightLine2), Line2, sizeof (Ctx->PreflightLine2) - 1U);
  } else {
    Ctx->PreflightLine2[0] = 0;
  }
}

INT32
VisorUiLogModalHitTest (
  IN UINT32  X,
  IN UINT32  Y,
  IN UINT32  PageCount
  )
{
  if (PageCount > 1U && Y >= 1950U && Y <= 2130U) {
    if (X >= 60U && X <= 296U) return -1;
    if (X >= 920U && X <= 1156U) return 1;
  }
  return 0;
}

VOID
VisorUiRenderLogModal (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     UINT8         Severity,
  IN     CONST CHAR8   *HeaderMeta OPTIONAL,
  IN     UINT32        PageIdx,
  IN     UINT32        PageCount,
  IN     UINT32        LineBaseNum,
  IN     UINT32        LineCount,
  IN     CONST CHAR8   *LinesFlat OPTIONAL,
  IN     UINT32        LineStride,
  IN     CONST UINT8   *LineSev OPTIONAL,
  IN     INT32         HighlightIdx,
  IN     BOOLEAN       Animate
  )
{
  if (Ctx == NULL || Ctx->BackBuf == NULL || Ctx->TargetBuf == NULL ||
      Ctx->Width < 320U || Ctx->Height < 480U) return;
  if (PageCount == 0U) PageCount = 1U;
  if (PageIdx >= PageCount) PageIdx = PageCount - 1U;
  UINT32 W = Ctx->Width, H = Ctx->Height;
  UINTN  FbBytes = (UINTN)W * H * sizeof (UINT32);
  CONST M3_PALETTE *P = (Severity >= 2U) ? &mPalRed : ((Severity == 1U) ? &mPalAmber : &mPalBlue);
  UINT32 *Buf = Ctx->TargetBuf;

  /* 1. Dimmed calm dark backdrop (reuses TargetBuf -> zero extra page allocations!) */
  FillM3Backdrop (Buf, W, H, P);

  /* 2. Outer Modal Card */
  INT32 Mx = 56, My = 300, Mw = (INT32)W - 112, Mh = 1860, Mr = 48;
  FillRoundRectBuf   (Buf, W, H, Mx, My, Mw, Mh, Mr, P->SurfCont, 250);
  StrokeRoundRectBuf (Buf, W, H, Mx, My, Mw, Mh, Mr, 2, P->Primary, 175);

  /* Header section */
  CHAR8 SubBanner[96];
  if (PageCount > 1U) {
    AsciiSPrint (SubBanner, sizeof (SubBanner),
                 "ZERO-WRITE  \xB7  0xE4A00000 DBGC  \xB7  PAGE %u/%u (VOL+/-)",
                 PageIdx + 1U, PageCount);
  } else {
    AsciiStrCpyS (SubBanner, sizeof (SubBanner), "ZERO-WRITE  \xB7  0xE4A00000 DBGC  \xB7  READ-ONLY");
  }
  DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, SubBanner, Mx, Mw, My + 52, P->Primary, 21, 235);
  DrawTextCenteredBuf (Ctx, Buf, &gVisorFontSans, "Last Boot Log (RO)",
                       Mx, Mw, My + 96, P->OnSurface, 64, 255);
  if (HeaderMeta != NULL && HeaderMeta[0] != 0) {
    CHAR8 FitMeta[96];
    INT32 MaxPw = Mw - 64;
    INT32 MaxTw = (MaxPw > 56) ? (MaxPw - 52) : 64;
    AsciiStrnCpyS (FitMeta, sizeof (FitMeta), HeaderMeta, sizeof (FitMeta) - 1U);
    UINTN Mlen = AsciiStrLen (FitMeta);
    while (Mlen > 8U && (INT32)TextWidthPx (&gVisorFontMono, FitMeta, 20) > MaxTw) {
      Mlen--;
      FitMeta[Mlen] = 0;
      if (Mlen >= 3U) {
        FitMeta[Mlen - 3U] = '.';
        FitMeta[Mlen - 2U] = '.';
        FitMeta[Mlen - 1U] = '.';
      }
    }
    UINTN Hw = TextWidthPx (&gVisorFontMono, FitMeta, 20);
    INT32 Pw = (INT32)Hw + 52;
    if (Pw > MaxPw) Pw = MaxPw;
    INT32 Px = Mx + (Mw - Pw) / 2;
    FillRoundRectBuf   (Buf, W, H, Px, My + 188, Pw, 44, 22, P->SurfContHigh, 240);
    StrokeRoundRectBuf (Buf, W, H, Px, My + 188, Pw, 44, 22, 1, P->OutlineVar, 200);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, FitMeta, Px, Pw, My + 200, P->OnSurfaceVar, 20, 240);
  }

  /* 3. Monospace 12-line terminal pane */
  INT32 Tx = Mx + 32, Ty = My + 266, Tw = Mw - 64, Th = 1364;
  VCOL  TermBg = { 0x0C, 0x10, 0x15 };
  FillRoundRectBuf   (Buf, W, H, Tx, Ty, Tw, Th, 32, TermBg, 255);
  StrokeRoundRectBuf (Buf, W, H, Tx, Ty, Tw, Th, 32, 2, P->OutlineVar, 180);

  if (LineCount == 0U || LinesFlat == NULL || LineStride == 0U) {
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, "No valid DBGC ring buffer found at 0xE4A00000",
                         Tx, Tw, Ty + Th / 2 - 26, P->OnSurfaceVar, 23, 225);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, "(Cold DRAM or cleared persistent_ram header)",
                         Tx, Tw, Ty + Th / 2 + 16, P->Outline, 20, 210);
  } else {
    UINT32 Show = (LineCount > 12U) ? 12U : LineCount;
    INT32  RowH = 106;
    INT32  RowY = Ty + 44;
    INT32  MaxTextW = Tw - 116;

    for (UINT32 i = 0U; i < Show; i++) {
      INT32  Ry = RowY + (INT32)i * RowH;
      UINT8  Lsev = (LineSev != NULL) ? LineSev[i] : 0U;
      BOOLEAN IsHi = ((INT32)i == HighlightIdx) || (Lsev >= 2U);

      if (Lsev >= 2U || (INT32)i == HighlightIdx) {
        VCOL HiBg = (Lsev >= 2U) ? (VCOL){ 0x46, 0x13, 0x16 } : (VCOL){ 0x3C, 0x2B, 0x0A };
        VCOL HiBd = (Lsev >= 2U) ? (VCOL){ 0xFF, 0x6B, 0x62 } : (VCOL){ 0xF5, 0xC4, 0x51 };
        FillRoundRectBuf   (Buf, W, H, Tx + 18, Ry, Tw - 36, RowH - 14, 16, HiBg, 225);
        StrokeRoundRectBuf (Buf, W, H, Tx + 18, Ry, Tw - 36, RowH - 14, 16, 1, HiBd, 185);
      } else if ((i & 1U) == 1U) {
        FillRoundRectBuf (Buf, W, H, Tx + 18, Ry, Tw - 36, RowH - 14, 16, (VCOL){ 0x14, 0x1A, 0x22 }, 190);
      }

      CHAR8 NumBuf[8];
      AsciiSPrint (NumBuf, sizeof (NumBuf), "%02u", LineBaseNum + i + 1U);
      VCOL NumCol = IsHi ? P->Primary : P->Outline;
      DrawTextBuf (Ctx, Buf, &gVisorFontMono, NumBuf, Tx + 36, Ry + 32, NumCol, 20, 220);

      CHAR8 Fit[80];
      CONST CHAR8 *SrcLine = LinesFlat + (UINTN)i * LineStride;
      UINTN MaxCopy = ((UINTN)(LineStride - 1U) < (sizeof (Fit) - 1U))
                      ? (UINTN)(LineStride - 1U) : (sizeof (Fit) - 1U);
      if (MaxCopy == 0U) {
        Fit[0] = 0;
      } else {
        AsciiStrnCpyS (Fit, sizeof (Fit), SrcLine, MaxCopy);
      }
      UINTN Flen = AsciiStrLen (Fit);
      while (Flen > 8U && (INT32)TextWidthPx (&gVisorFontMono, Fit, 21) > MaxTextW) {
        Flen--;
        Fit[Flen] = 0;
        if (Flen >= 3U) {
          Fit[Flen - 3U] = '.';
          Fit[Flen - 2U] = '.';
          Fit[Flen - 1U] = '.';
        }
      }
      VCOL TxtCol = (Lsev >= 2U) ? (VCOL){ 0xFF, 0xDA, 0xD6 } :
                    (Lsev == 1U) ? (VCOL){ 0xFF, 0xE5, 0xA8 } : (VCOL){ 0xE2, 0xE6, 0xEC };
      DrawTextBuf (Ctx, Buf, &gVisorFontMono, Fit, Tx + 86, Ry + 31, TxtCol, 21, 245);
    }
  }

  /* 4. Bottom Action Row: optional Prev/Next paging pills + Center Close pill */
  INT32 By = My + Mh - 170, Bh = 104;
  if (PageCount > 1U) {
    BOOLEAN HasPrev = (PageIdx > 0U);
    BOOLEAN HasNext = (PageIdx + 1U < PageCount);

    FillRoundRectBuf   (Buf, W, H, 92, By, 184, Bh, 52, P->SurfContHigh, HasPrev ? 255 : 130);
    StrokeRoundRectBuf (Buf, W, H, 92, By, 184, Bh, 52, 2, HasPrev ? P->Primary : P->OutlineVar, HasPrev ? 200 : 120);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, "< Prev", 92, 184, By + 38, HasPrev ? P->OnSurface : P->Outline, 24, HasPrev ? 245 : 140);

    FillRoundRectBuf   (Buf, W, H, 308, By, 600, Bh, 52, P->PrimaryCont, 255);
    StrokeRoundRectBuf (Buf, W, H, 308, By, 600, Bh, 52, 2, P->Primary, 210);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontSans, "Close  (POWER / TAP)", 308, 600, By + 32, P->OnPrimaryCont, 33, 255);

    FillRoundRectBuf   (Buf, W, H, 940, By, 184, Bh, 52, P->SurfContHigh, HasNext ? 255 : 130);
    StrokeRoundRectBuf (Buf, W, H, 940, By, 184, Bh, 52, 2, HasNext ? P->Primary : P->OutlineVar, HasNext ? 200 : 120);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, "Next >", 940, 184, By + 38, HasNext ? P->OnSurface : P->Outline, 24, HasNext ? 245 : 140);
  } else {
    INT32 Bx = (INT32)W / 2 - 280, Bw = 560;
    FillRoundRectBuf   (Buf, W, H, Bx, By, Bw, Bh, 52, P->PrimaryCont, 255);
    StrokeRoundRectBuf (Buf, W, H, Bx, By, Bw, Bh, 52, 2, P->Primary, 210);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontSans, "Close  (ANY KEY / TAP)", Bx, Bw, By + 32, P->OnPrimaryCont, 34, 255);
  }

  if (Animate && Ctx->FromBuf != NULL) {
    CopyMem (Ctx->FromBuf, Ctx->BackBuf, FbBytes);
    (VOID)PresentMorph120 (Ctx, Ctx->FromBuf, Buf, NULL, NULL);
  } else {
    PresentFullFrame (Ctx, Buf, TRUE);
  }
  CopyMem (Ctx->BackBuf, Buf, FbBytes);
}

VOID
VisorUiRenderPreflightModal (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     BOOLEAN       DirectReady,
  IN     CONST CHAR8   *HeaderMeta OPTIONAL,
  IN     UINT32        PageIdx,
  IN     UINT32        PageCount,
  IN     UINT32        LineCount,
  IN     CONST CHAR8   *LinesFlat OPTIONAL,
  IN     UINT32        LineStride,
  IN     CONST UINT8   *LineTone OPTIONAL,
  IN     BOOLEAN       Animate
  )
{
  if (Ctx == NULL || Ctx->BackBuf == NULL || Ctx->TargetBuf == NULL ||
      Ctx->Width < 320U || Ctx->Height < 480U) return;
  if (PageCount == 0U) PageCount = 1U;
  if (PageIdx >= PageCount) PageIdx = PageCount - 1U;
  UINT32 W = Ctx->Width, H = Ctx->Height;
  UINTN  FbBytes = (UINTN)W * H * sizeof (UINT32);
  CONST M3_PALETTE *P = DirectReady ? &mPalGreen : &mPalAmber;
  UINT32 *Buf = Ctx->TargetBuf;

  /* Zero extra page allocations: compose directly in existing TargetBuf */
  FillM3Backdrop (Buf, W, H, P);

  INT32 Mx = 56, My = 300, Mw = (INT32)W - 112, Mh = 1860, Mr = 48;
  FillRoundRectBuf   (Buf, W, H, Mx, My, Mw, Mh, Mr, P->SurfCont, 250);
  StrokeRoundRectBuf (Buf, W, H, Mx, My, Mw, Mh, Mr, 2, P->Primary, 175);

  CHAR8 SubBanner[96];
  if (PageCount > 1U) {
    AsciiSPrint (SubBanner, sizeof (SubBanner),
                 "ZERO-WRITE  \xB7  0xA75FF800 + UEFI MMAP  \xB7  PAGE %u/%u (VOL+/-)",
                 PageIdx + 1U, PageCount);
  } else {
    AsciiStrCpyS (SubBanner, sizeof (SubBanner), "ZERO-WRITE  \xB7  0xA75FF800 HANDOFF + LUN 4 GPT");
  }
  CONST CHAR8 *Title = (PageIdx == 0U) ? "Preflight & GPT Detail (RO)" :
                       (PageIdx == 1U) ? "Memory Map & LowDMA (RO)" :
                                         "Hardware & Build Fingerprints (RO)";
  UINT32 TitleSize = (PageIdx >= 2U) ? 48U : 60U;
  DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, SubBanner, Mx, Mw, My + 52, P->Primary, 21, 235);
  DrawTextCenteredBuf (Ctx, Buf, &gVisorFontSans, Title, Mx, Mw, My + ((PageIdx >= 2U) ? 104 : 96), P->OnSurface, TitleSize, 255);
  if (HeaderMeta != NULL && HeaderMeta[0] != 0) {
    CHAR8 FitMeta[96];
    INT32 MaxPw = Mw - 64;
    INT32 MaxTw = (MaxPw > 56) ? (MaxPw - 52) : 64;
    AsciiStrnCpyS (FitMeta, sizeof (FitMeta), HeaderMeta, sizeof (FitMeta) - 1U);
    UINTN Mlen = AsciiStrLen (FitMeta);
    while (Mlen > 8U && (INT32)TextWidthPx (&gVisorFontMono, FitMeta, 20) > MaxTw) {
      Mlen--;
      FitMeta[Mlen] = 0;
      if (Mlen >= 3U) {
        FitMeta[Mlen - 3U] = '.';
        FitMeta[Mlen - 2U] = '.';
        FitMeta[Mlen - 1U] = '.';
      }
    }
    UINTN Hw = TextWidthPx (&gVisorFontMono, FitMeta, 20);
    INT32 Pw = (INT32)Hw + 52;
    if (Pw > MaxPw) Pw = MaxPw;
    INT32 Px = Mx + (Mw - Pw) / 2;
    FillRoundRectBuf   (Buf, W, H, Px, My + 188, Pw, 44, 22, P->SurfContHigh, 240);
    StrokeRoundRectBuf (Buf, W, H, Px, My + 188, Pw, 44, 22, 1, P->OutlineVar, 200);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, FitMeta, Px, Pw, My + 200, P->OnSurfaceVar, 20, 240);
  }

  INT32 Tx = Mx + 32, Ty = My + 266, Tw = Mw - 64, Th = 1364;
  VCOL  TermBg = { 0x0C, 0x10, 0x15 };
  FillRoundRectBuf   (Buf, W, H, Tx, Ty, Tw, Th, 32, TermBg, 255);
  StrokeRoundRectBuf (Buf, W, H, Tx, Ty, Tw, Th, 32, 2, P->OutlineVar, 180);

  if (LineCount > 0U && LinesFlat != NULL && LineStride > 0U) {
    UINT32 Show = (LineCount > 10U) ? 10U : LineCount;
    INT32  RowH = 126;
    INT32  RowY = Ty + 52;
    INT32  MaxTextW = Tw - 116;

    for (UINT32 i = 0U; i < Show; i++) {
      INT32  Ry = RowY + (INT32)i * RowH;
      UINT8  Tone = (LineTone != NULL) ? LineTone[i] : 0U;

      if (Tone == 3U) {
        FillRoundRectBuf   (Buf, W, H, Tx + 18, Ry, Tw - 36, RowH - 16, 18, (VCOL){ 0x46, 0x13, 0x16 }, 225);
        StrokeRoundRectBuf (Buf, W, H, Tx + 18, Ry, Tw - 36, RowH - 16, 18, 1, (VCOL){ 0xFF, 0x6B, 0x62 }, 185);
      } else if (Tone == 2U) {
        FillRoundRectBuf   (Buf, W, H, Tx + 18, Ry, Tw - 36, RowH - 16, 18, (VCOL){ 0x3C, 0x2B, 0x0A }, 220);
        StrokeRoundRectBuf (Buf, W, H, Tx + 18, Ry, Tw - 36, RowH - 16, 18, 1, (VCOL){ 0xF5, 0xC4, 0x51 }, 180);
      } else if (Tone == 1U) {
        FillRoundRectBuf   (Buf, W, H, Tx + 18, Ry, Tw - 36, RowH - 16, 18, (VCOL){ 0x12, 0x26, 0x18 }, 220);
        StrokeRoundRectBuf (Buf, W, H, Tx + 18, Ry, Tw - 36, RowH - 16, 18, 1, (VCOL){ 0x8A, 0xD8, 0x99 }, 160);
      } else if ((i & 1U) == 1U) {
        FillRoundRectBuf   (Buf, W, H, Tx + 18, Ry, Tw - 36, RowH - 16, 18, (VCOL){ 0x14, 0x1A, 0x22 }, 195);
      }

      CHAR8 NumBuf[8];
      AsciiSPrint (NumBuf, sizeof (NumBuf), "%02u", i + 1U);
      VCOL NumCol = (Tone == 3U) ? (VCOL){ 0xFF, 0x6B, 0x62 } :
                    (Tone == 2U) ? (VCOL){ 0xF5, 0xC4, 0x51 } :
                    (Tone == 1U) ? (VCOL){ 0x8A, 0xD8, 0x99 } : P->Outline;
      DrawTextBuf (Ctx, Buf, &gVisorFontMono, NumBuf, Tx + 36, Ry + 40, NumCol, 20, 225);

      CHAR8 Fit[84];
      CONST CHAR8 *SrcLine = LinesFlat + (UINTN)i * LineStride;
      UINTN MaxCopy = ((UINTN)(LineStride - 1U) < (sizeof (Fit) - 1U))
                      ? (UINTN)(LineStride - 1U) : (sizeof (Fit) - 1U);
      if (MaxCopy == 0U) {
        Fit[0] = 0;
      } else {
        AsciiStrnCpyS (Fit, sizeof (Fit), SrcLine, MaxCopy);
      }
      UINTN Flen = AsciiStrLen (Fit);
      while (Flen > 8U && (INT32)TextWidthPx (&gVisorFontMono, Fit, 21) > MaxTextW) {
        Flen--; Fit[Flen] = 0;
        if (Flen >= 3U) { Fit[Flen - 3U] = '.'; Fit[Flen - 2U] = '.'; Fit[Flen - 1U] = '.'; }
      }
      VCOL TxtCol = (Tone == 3U) ? (VCOL){ 0xFF, 0xDA, 0xD6 } :
                    (Tone == 2U) ? (VCOL){ 0xFF, 0xE8, 0xB3 } :
                    (Tone == 1U) ? (VCOL){ 0xD9, 0xFA, 0xDF } : (VCOL){ 0xE2, 0xE6, 0xEC };
      DrawTextBuf (Ctx, Buf, &gVisorFontMono, Fit, Tx + 86, Ry + 39, TxtCol, 21, 248);
    }
  }

  INT32 By = My + Mh - 170, Bh = 104;
  if (PageCount > 1U) {
    BOOLEAN HasPrev = (PageIdx > 0U);
    BOOLEAN HasNext = (PageIdx + 1U < PageCount);

    FillRoundRectBuf   (Buf, W, H, 92, By, 184, Bh, 52, P->SurfContHigh, HasPrev ? 255 : 130);
    StrokeRoundRectBuf (Buf, W, H, 92, By, 184, Bh, 52, 2, HasPrev ? P->Primary : P->OutlineVar, HasPrev ? 200 : 120);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, "< Prev", 92, 184, By + 38, HasPrev ? P->OnSurface : P->Outline, 24, HasPrev ? 245 : 140);

    FillRoundRectBuf   (Buf, W, H, 308, By, 600, Bh, 52, P->PrimaryCont, 255);
    StrokeRoundRectBuf (Buf, W, H, 308, By, 600, Bh, 52, 2, P->Primary, 210);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontSans, "Close  (POWER / TAP)", 308, 600, By + 32, P->OnPrimaryCont, 33, 255);

    FillRoundRectBuf   (Buf, W, H, 940, By, 184, Bh, 52, P->SurfContHigh, HasNext ? 255 : 130);
    StrokeRoundRectBuf (Buf, W, H, 940, By, 184, Bh, 52, 2, HasNext ? P->Primary : P->OutlineVar, HasNext ? 200 : 120);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontMono, "Next >", 940, 184, By + 38, HasNext ? P->OnSurface : P->Outline, 24, HasNext ? 245 : 140);
  } else {
    INT32 Bx = (INT32)W / 2 - 280, Bw = 560;
    FillRoundRectBuf   (Buf, W, H, Bx, By, Bw, Bh, 52, P->PrimaryCont, 255);
    StrokeRoundRectBuf (Buf, W, H, Bx, By, Bw, Bh, 52, 2, P->Primary, 210);
    DrawTextCenteredBuf (Ctx, Buf, &gVisorFontSans, "Close  (ANY KEY / TAP)", Bx, Bw, By + 32, P->OnPrimaryCont, 34, 255);
  }

  if (Animate && Ctx->FromBuf != NULL) {
    CopyMem (Ctx->FromBuf, Ctx->BackBuf, FbBytes);
    (VOID)PresentMorph120 (Ctx, Ctx->FromBuf, Buf, NULL, NULL);
  } else {
    PresentFullFrame (Ctx, Buf, TRUE);
  }
  CopyMem (Ctx->BackBuf, Buf, FbBytes);
}

VOID
VisorUiWarmupScenes (
  IN OUT VISOR_UI_CTX  *Ctx
  )
{
  if (Ctx == NULL || Ctx->SceneIosBuf == NULL || Ctx->SceneIosBuilt) return;
  BuildSceneIosDarkGlass (Ctx, Ctx->SceneIosBuf);
  Ctx->SceneIosBuilt = TRUE;
}

VOID
VisorUiDeinit (
  IN OUT VISOR_UI_CTX  *Ctx,
  IN     BOOLEAN       RevertPanel60Hz
  )
{
  if (Ctx == NULL) return;
  VISOR_DPU_CTX *Dpu = &Ctx->Dpu;
  if (Dpu->Ready) {
    if (Dpu->Pending) { (VOID)DpuFlushTaken (Dpu, 40000U); Dpu->Pending = FALSE; }
    if (Ctx->BackBuf != NULL) {
      CopyRowsToScanout (Ctx->Fb, Ctx->Stride, Ctx->BackBuf, Ctx->Width, 0, (INT32)Ctx->Height);
      WriteBackInvalidateDataCacheRange (Ctx->Fb, (UINTN)Ctx->Stride * 4U * Ctx->Height);
      __asm__ volatile ("dsb sy" ::: "memory");
    }
    for (UINT32 p = 0; p < 10U; p++) {
      if ((Dpu->PipeMask & (1U << p)) != 0U) {
        UINT64 Base = DPU_MDSS_PHYS + DPU_MDP_OFF + mDpuSspp[p].Base;
        MmioWr32 (Base + DPU_SSPP_SRC0_ADDR, Dpu->OrigSrc0[p]);
      }
    }
    DpuKick (Dpu);
    (VOID)DpuFlushTaken (Dpu, 40000U);
    Dpu->Shown = -1; Dpu->Ready = FALSE;
  } else if (Ctx->Fb != NULL && Ctx->Stride != 0U && Ctx->Height != 0U) {
    WriteBackInvalidateDataCacheRange (Ctx->Fb, (UINTN)Ctx->Stride * 4U * Ctx->Height);
    __asm__ volatile ("dsb sy" ::: "memory");
  }

  /* Restore Display_Reserved offscreen DPU buffer pages back to original WT | XP attribute */
  if (Dpu->BufIsWc && Dpu->BufPa[0] != 0U && Dpu->Buf[0] != NULL && Dpu->BufBytes != 0U) {
    UINTN TwoBufBytes = (UINTN)Dpu->BufBytes * 2U;
    ZeroMem (Dpu->Buf[0], TwoBufBytes);
    WriteBackInvalidateDataCacheRange (Dpu->Buf[0], TwoBufBytes);
    EFI_CPU_ARCH_PROTOCOL *Cpu = NULL;
    if (!EFI_ERROR (gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&Cpu)) && Cpu != NULL) {
      (VOID)Cpu->SetMemoryAttributes (Cpu, (EFI_PHYSICAL_ADDRESS)Dpu->BufPa[0], (UINT64)TwoBufBytes,
                                      EFI_MEMORY_WT | EFI_MEMORY_XP);
    }
    Dpu->BufIsWc = FALSE;
  }

  if (RevertPanel60Hz && Dpu->MmioReady && (Dpu->Hz120Active || Dpu->TearModified)) {
    UINT64 IntfBase = DPU_MDSS_PHYS + DPU_INTF1;
    UINT32 ArCur = MmioRd32 (IntfBase + DPU_INTF_TEAR_AUTOREFRESH);
    if (Dpu->Hz120Active) {
      if ((ArCur & 0x80000000U) != 0U) MmioWr32 (IntfBase + DPU_INTF_TEAR_AUTOREFRESH, ArCur & ~0x80000000U);
      for (UINT32 w = 0; w < 4000U && (MmioRd32 (DPU_DSI0_PHYS + 0x08ULL) & 6U) != 0U; w++) gBS->Stall (10);
      (VOID)DsiSendDcs2 (0xFE, 0x00); gBS->Stall (20);
      (VOID)DsiSendDcs2 (0x2F, 0x07); gBS->Stall (20);
      Dpu->Hz120Active = FALSE;
    }
    if (Dpu->TearModified) {
      MmioWr32 (IntfBase + DPU_INTF_TEAR_SYNC_VSYNC, Dpu->SavedVsync);
      MmioWr32 (IntfBase + DPU_INTF_TEAR_AUTOREFRESH, Dpu->SavedAr);
      Dpu->TearModified = FALSE;
    } else if ((ArCur & 0x80000000U) != 0U) {
      MmioWr32 (IntfBase + DPU_INTF_TEAR_AUTOREFRESH, ArCur);
    }
  }

  /* Release ALL allocated pages, font/icon pools, and glyph cache so zero bytes leak to loader.efi */
  ClearGlyphCache ();
  if (Ctx->FontCovSans != NULL) { FreePool (Ctx->FontCovSans); Ctx->FontCovSans = NULL; }
  if (Ctx->FontCovMono != NULL) { FreePool (Ctx->FontCovMono); Ctx->FontCovMono = NULL; }
  for (UINT32 i = 0; i < 3U; i++) {
    if (Ctx->IconAlpha[i] != NULL) { FreePool (Ctx->IconAlpha[i]); Ctx->IconAlpha[i] = NULL; }
  }
  FreeUiPages ((VOID **)&Ctx->BackBuf,     Ctx->FbPages);
  FreeUiPages ((VOID **)&Ctx->FromBuf,     Ctx->FbPages);
  FreeUiPages ((VOID **)&Ctx->TargetBuf,   Ctx->FbPages);
  FreeUiPages ((VOID **)&Ctx->SceneIosBuf, Ctx->FbPages);
  FreeUiPages ((VOID **)&Ctx->StatusBgBuf, Ctx->StatusBgPages);
  FreeUiPages ((VOID **)&Ctx->TelemBgBuf,  Ctx->TelemBgPages);
  Ctx->FbPages       = 0;
  Ctx->StatusBgPages = 0;
  Ctx->TelemBgPages  = 0;
  Ctx->SceneIosBuilt = FALSE;
  Ctx->PressActive   = FALSE;
}
