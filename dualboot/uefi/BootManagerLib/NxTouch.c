/**
  Bare-metal polled UEFI Touchscreen Driver for RedMagic 10 Pro (NX789J, SM8750):
  Goodix GT9916 ("Berlin-D") on QUPv3 wrap 1 SE4 SPI (0x00A90000) with GPIO bitbang fallback,
  RPMh ldob4 (1.8V) + ldob14 (3.2V), SRAM Task Table[4] coordinate mode switch,
  and TLMM GPIO162 falling-edge raw latch (zero GIC IRQs required).

  Ported verbatim from verified NX789J hakios_nx789j_touch.c.
  Pure integer math (-mno-implicit-float safe).
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/Cpu.h>
#include "DualBootHandoff.h"
#include "NxTouch.h"

/* Hardware base addresses (sm8750-nx789j.dtb) */
#define TLMM_PHYS               0x0F100000ULL
#define TLMM_SIZE               0x00102000ULL
#define GCC_PHYS                0x00100000ULL
#define GCC_SIZE                0x00060000ULL
#define SE_PHYS                 0x00A90000ULL
#define SE_SIZE                 0x00004000ULL
#define RSC_PHYS                0x16520000ULL
#define RSC_SIZE                0x00010000ULL
#define CMD_DB_PHYS             0x81C60000ULL
#define CMD_DB_SIZE             0x00020000ULL

#define GPIO_CFG(n)             (TLMM_PHYS + 0x1000ULL * (UINT64)(n))
#define GPIO_IO(n)              (TLMM_PHYS + 0x1000ULL * (UINT64)(n) + 4ULL)
#define GPIO_INTR_CFG(n)        (TLMM_PHYS + 0x1000ULL * (UINT64)(n) + 8ULL)
#define GPIO_INTR_STATUS(n)     (TLMM_PHYS + 0x1000ULL * (UINT64)(n) + 12ULL)
#define PULL_NONE               0U
#define PULL_DOWN               1U
#define PULL_UP                 3U

#define PIN_MISO                48U
#define PIN_MOSI                49U
#define PIN_CLK                 50U
#define PIN_CS                  51U
#define PIN_RESET               161U
#define PIN_INT                 162U
#define PIN_FUNCTION_SPI        1U

/* RPMh RSC v3 */
#define TCS_BASE                0xD00ULL
#define MSGID_WRITE_4_BYTES     0x10008U
#define MSGID_RESPONSE          0x100U
#define VRM_VOLTAGE             0U
#define VRM_ENABLE              4U
#define VRM_MODE                8U
#define VRM_MODE_LDO_HPM        7U
#define TCS_IRQ_ENABLE          0x00U
#define TCS_IRQ_STATUS          0x04U
#define TCS_IRQ_CLEAR           0x08U
#define TCS_CONTROL_ENABLE      (1U << 16)
#define TCS_CONTROL_TRIGGER     (1U << 24)
#define TCS_ADDR(r)             (RSC_PHYS + TCS_BASE + (UINT64)(r))

/* GCC QUP1 SE4 */
#define GCC_VOTE                (GCC_PHYS + 0x52008ULL)
#define VOTE_QUP1_CORE_2X       (1U << 18)
#define VOTE_QUP1_CORE          (1U << 19)
#define VOTE_QUP1_M_AHB         (1U << 20)
#define VOTE_QUP1_S_AHB         (1U << 21)
#define VOTE_QUP1_S4            (1U << 26)
#define GCC_QUP1_M_AHB_CBCR     (GCC_PHYS + 0x23140ULL)
#define GCC_QUP1_S_AHB_CBCR     (GCC_PHYS + 0x23144ULL)
#define GCC_QUP1_S4_CBCR        (GCC_PHYS + 0x183CCULL)
#define GCC_QUP1_S4_CMD         (GCC_PHYS + 0x183DCULL)
#define GCC_QUP1_S4_CFG         (GCC_PHYS + 0x183E0ULL)
#define GCC_QUP1_S4_DFSR        (GCC_PHYS + 0x183F0ULL)
#define GCC_QUP1_S4_PERF_CFG(l) (GCC_PHYS + 0x183F8ULL + 4ULL * (l))
#define GCC_QUP1_S4_PERF_M(l)   (GCC_PHYS + 0x18438ULL + 4ULL * (l))
#define GCC_QUP1_S4_PERF_N(l)   (GCC_PHYS + 0x18478ULL + 4ULL * (l))
#define CLOCK_OFF               (1U << 31)
#define XO_HZ                   19200000U

/* GENI SE4 SPI */
#define GENI_FORCE_DEFAULT      (SE_PHYS + 0x020ULL)
#define GENI_OUTPUT_CTRL        (SE_PHYS + 0x024ULL)
#define GENI_CGC_CTRL           (SE_PHYS + 0x028ULL)
#define GENI_STATUS             (SE_PHYS + 0x040ULL)
#define GENI_SER_M_CLK_CFG      (SE_PHYS + 0x048ULL)
#define GENI_IF_DISABLE_RO      (SE_PHYS + 0x064ULL)
#define GENI_FW_REVISION_RO     (SE_PHYS + 0x068ULL)
#define GENI_CLK_SEL            (SE_PHYS + 0x07CULL)
#define SPI_CPHA                (SE_PHYS + 0x224ULL)
#define SPI_LOOPBACK            (SE_PHYS + 0x22CULL)
#define SPI_CPOL                (SE_PHYS + 0x230ULL)
#define SPI_DEMUX_OUTPUT_INV    (SE_PHYS + 0x24CULL)
#define SPI_DEMUX_SEL           (SE_PHYS + 0x250ULL)
#define GENI_BYTE_GRAN          (SE_PHYS + 0x254ULL)
#define GENI_DMA_MODE_EN        (SE_PHYS + 0x258ULL)
#define SPI_TRANS_CFG           (SE_PHYS + 0x25CULL)
#define GENI_TX_PACKING_CFG0    (SE_PHYS + 0x260ULL)
#define GENI_TX_PACKING_CFG1    (SE_PHYS + 0x264ULL)
#define SPI_WORD_LEN            (SE_PHYS + 0x268ULL)
#define SPI_TX_TRANS_LEN        (SE_PHYS + 0x26CULL)
#define SPI_RX_TRANS_LEN        (SE_PHYS + 0x270ULL)
#define SPI_DELAY_COUNTERS      (SE_PHYS + 0x278ULL)
#define GENI_RX_PACKING_CFG0    (SE_PHYS + 0x284ULL)
#define GENI_RX_PACKING_CFG1    (SE_PHYS + 0x288ULL)
#define GENI_M_CMD0             (SE_PHYS + 0x600ULL)
#define GENI_M_CMD_CTRL         (SE_PHYS + 0x604ULL)
#define GENI_M_IRQ_STATUS       (SE_PHYS + 0x610ULL)
#define GENI_M_IRQ_EN           (SE_PHYS + 0x614ULL)
#define GENI_M_IRQ_CLEAR        (SE_PHYS + 0x618ULL)
#define GENI_S_IRQ_EN           (SE_PHYS + 0x644ULL)
#define GENI_S_IRQ_CLEAR        (SE_PHYS + 0x648ULL)
#define GENI_TX_FIFO            (SE_PHYS + 0x700ULL)
#define GENI_RX_FIFO            (SE_PHYS + 0x780ULL)
#define GENI_TX_FIFO_STATUS     (SE_PHYS + 0x800ULL)
#define GENI_RX_FIFO_STATUS     (SE_PHYS + 0x804ULL)
#define GENI_TX_WATERMARK       (SE_PHYS + 0x80CULL)
#define GENI_RX_WATERMARK       (SE_PHYS + 0x810ULL)
#define GENI_RX_RFR_WATERMARK   (SE_PHYS + 0x814ULL)
#define SE_DMA_TX_IRQ_CLR       (SE_PHYS + 0xC44ULL)
#define SE_DMA_RX_IRQ_CLR       (SE_PHYS + 0xD44ULL)
#define SE_GSI_EVENT_EN         (SE_PHYS + 0xE18ULL)
#define SE_IRQ_EN               (SE_PHYS + 0xE1CULL)
#define SE_HW_PARAM_0           (SE_PHYS + 0xE24ULL)
#define SE_DMA_GENERAL_CFG      (SE_PHYS + 0xE30ULL)

#define M_CMD_DONE              (1U << 0)
#define M_CMD_CANCEL            (1U << 4)
#define M_CMD_ABORT             (1U << 5)
#define M_ERRORS                ((1U << 1) | (1U << 2) | (1U << 3) | (1U << 24) | (1U << 25) | (1U << 28) | (1U << 29))
#define SPI_FULL_DUPLEX         (3U << 27)

/* Goodix GT9916 Berlin-D */
#define GOODIX_DEV_CONFIRM           0x10000U
#define GOODIX_FW_VERSION            0x10014U
#define GOODIX_IC_INFO               0x10070U
#define GOODIX_MAX_READ              2048U
#define GOODIX_MAX_TOUCHES           10U
#define GOODIX_STATUS_TOUCH          0x80U
#define GOODIX_STATUS_REQUEST        0x40U
#define GOODIX_REQUEST_RESET         3U
#define GOODIX_CMD_RAWDATA_CTRL      0x90U
#define GOODIX_CMD_TOUCH_CTRL        0x91U
#define GOODIX_CMD_SCAN_RATE         0x9DU
#define GOODIX_ACK_OK                0x80U
#define GOODIX_ACK_BUSY              0x02U
#define GOODIX_ACK_BUSY_ALT          0x01U
#define GOODIX_BRL_SRAM_TASK_TABLE1  0x00026C04U
#define GOODIX_BRL_TASK_TABLE4_COUNT 0x00000024U
#define GOODIX_BRL_TASK_TABLE4_PTR   0x00026924U

#pragma pack(1)
typedef struct {
  UINT16 Id, HeaderOffset, DataOffset, Count, Version, Reserved[3];
} CMD_DB_SLAVE;

typedef struct {
  UINT32       Version;
  UINT8        Magic[4];
  CMD_DB_SLAVE Slave[8];
  UINT32       Checksum, Reserved;
  UINT8        Data[1];
} CMD_DB_HEADER;

typedef struct {
  CHAR8  Id[8];
  UINT32 Priority[2];
  UINT32 Address;
  UINT16 Length, Offset;
} CMD_DB_ENTRY;
#pragma pack()

STATIC struct {
  UINT32 Wait, Control, Status, CmdEnable, MsgId, Addr, Data, CmdSize;
} mTcsReg = { 0x10, 0x14, 0x18, 0x1C, 0x30, 0x34, 0x38, 20 };

STATIC BOOLEAN mReady;
STATIC BOOLEAN mUseBitbang;
STATIC BOOLEAN mIntLatched;
STATIC BOOLEAN mHwSaved;
STATIC BOOLEAN mClocksVoted;
STATIC UINT32  mOrigGccVote;
STATIC UINT32  mOrigGpioCfg[6];
STATIC UINT32  mOrigGpioIntrCfg;
STATIC UINT32  mBitbangIn = PIN_MISO, mBitbangOut = PIN_MOSI;
STATIC UINT32  mFifoDepth;
STATIC UINT32  mSeSourceHz, mSeClockSel;
STATIC UINT32  mTouchAddr, mFrameAddr, mCmdAddr;
STATIC UINT32  mMaxX = 19456U, mMaxY = 43008U;
STATIC UINT32  mFbW = 1216U, mFbH = 2688U;
STATIC UINT8   mSpiTx[8 + GOODIX_MAX_READ];
STATIC UINT8   mSpiRx[8 + GOODIX_MAX_READ];
STATIC UINT8   mIcInfoBuf[GOODIX_MAX_READ];
STATIC UINT64  mLastPollUs;

/* Live touch & clean tap recognizer state */
STATIC BOOLEAN mFingerDown;
STATIC BOOLEAN mMultiTouchSeen;
STATIC UINT32  mDownX, mDownY, mCurX, mCurY;
STATIC UINT64  mDownUs;
STATIC UINT64  mLastSeenUs;
STATIC UINT64  mLastTapUs;
STATIC UINT64  mInitUs;

STATIC UINT32 Rd32 (UINT64 Pa) { return *(volatile UINT32 *)(UINTN)Pa; }
STATIC VOID   Wr32 (UINT64 Pa, UINT32 V) { *(volatile UINT32 *)(UINTN)Pa = V; }

STATIC UINT64 MicrosNow (VOID) {
  UINT64 Cnt, Frq;
  __asm__ volatile ("mrs %0, cntvct_el0" : "=r" (Cnt));
  __asm__ volatile ("mrs %0, cntfrq_el0" : "=r" (Frq));
  if (Frq == 0ULL) Frq = 19200000ULL;
  return (Cnt * 1000000ULL) / Frq;
}

STATIC VOID SleepUs (UINT32 Us) { gBS->Stall (Us); }
STATIC VOID SleepMs (UINT32 Ms) { gBS->Stall ((UINTN)Ms * 1000U); }

STATIC BOOLEAN TouchPaMapped (UINT64 Pa) {
  UINT64 Par = 1ULL;
  __asm__ volatile ("at s1e1r, %1\nisb\nmrs %0, par_el1\n" : "=r" (Par) : "r" (Pa) : "memory");
  return (Par & 1ULL) == 0ULL;
}

STATIC BOOLEAN TouchEnsureMapped (UINT64 Base, UINT64 Size, UINT64 Attr) {
  BOOLEAN All = TRUE;
  for (UINT64 Off = 0; Off < Size; Off += 4096ULL) {
    if (!TouchPaMapped (Base + Off)) { All = FALSE; break; }
  }
  if (All) return TRUE;
  EFI_CPU_ARCH_PROTOCOL *Cpu = NULL;
  if (EFI_ERROR (gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&Cpu)) || Cpu == NULL) return FALSE;
  if (EFI_ERROR (Cpu->SetMemoryAttributes (Cpu, Base, Size, Attr))) return FALSE;
  for (UINT64 Off = 0; Off < Size; Off += 4096ULL) {
    if (!TouchPaMapped (Base + Off)) return FALSE;
  }
  return TRUE;
}

STATIC VOID GpioCfg (UINT32 Pin, UINT32 Func, UINT32 Pull, UINT32 Ma, BOOLEAN Out) {
  Wr32 (GPIO_CFG (Pin), Pull | (Func << 2) | ((Ma / 2U - 1U) << 6) | (Out ? (1U << 9) : 0U));
}

STATIC VOID GpioSet (UINT32 Pin, BOOLEAN High) { Wr32 (GPIO_IO (Pin), High ? 2U : 0U); }
STATIC BOOLEAN GpioGet (UINT32 Pin) { return (Rd32 (GPIO_IO (Pin)) & 1U) != 0U; }

STATIC VOID GpioOutput (UINT32 Pin, BOOLEAN High, UINT32 Pull, UINT32 Ma) {
  GpioSet (Pin, High);
  GpioCfg (Pin, 0U, Pull, Ma, TRUE);
}

/* ---- RPMh supplies (ldob4 1.8V + ldob14 3.2V) ---- */

STATIC UINT32 RpmhAddress (CONST CHAR8 *Name) {
  CONST CMD_DB_HEADER *Db = (CONST CMD_DB_HEADER *)(UINTN)CMD_DB_PHYS;
  CHAR8 Id[8];
  ZeroMem (Id, sizeof (Id));
  for (UINTN i = 0; i < 8 && Name[i] != 0; i++) Id[i] = Name[i];

  if (Db->Magic[0] != 0xDB || Db->Magic[1] != 0x30 || Db->Magic[2] != 0x03 || Db->Magic[3] != 0x0C) {
    return 0U;
  }
  for (UINT32 s = 0; s < 8U; s++) {
    CONST CMD_DB_SLAVE *Sl = &Db->Slave[s];
    if (Sl->Id == 0 || Sl->HeaderOffset >= CMD_DB_SIZE - 0x1000U || Sl->Count > 512U) continue;
    CONST CMD_DB_ENTRY *Ent = (CONST CMD_DB_ENTRY *)((CONST UINT8 *)Db->Data + Sl->HeaderOffset);
    for (UINT32 i = 0; i < Sl->Count; i++) {
      if (CompareMem (Ent[i].Id, Id, 8) == 0) return Ent[i].Address;
    }
  }
  return 0U;
}

STATIC BOOLEAN RpmhWrite (CONST UINT32 *Addr, CONST UINT32 *Data, UINT32 Count) {
  UINT32 IrqEn = Rd32 (TCS_ADDR (TCS_IRQ_ENABLE));
  for (UINT32 i = 0; Rd32 (TCS_ADDR (mTcsReg.Status)) == 0U; i++) {
    if (i > 2000U) return FALSE;
    SleepUs (100);
  }
  Wr32 (TCS_ADDR (mTcsReg.Control), Rd32 (TCS_ADDR (mTcsReg.Control)) & ~TCS_CONTROL_TRIGGER);
  Wr32 (TCS_ADDR (mTcsReg.Control), Rd32 (TCS_ADDR (mTcsReg.Control)) & ~TCS_CONTROL_ENABLE);
  Wr32 (TCS_ADDR (TCS_IRQ_CLEAR), 1U);
  for (UINT32 i = 0; i < Count; i++) {
    Wr32 (TCS_ADDR (mTcsReg.MsgId + mTcsReg.CmdSize * i), MSGID_WRITE_4_BYTES | MSGID_RESPONSE);
    Wr32 (TCS_ADDR (mTcsReg.Addr  + mTcsReg.CmdSize * i), Addr[i]);
    Wr32 (TCS_ADDR (mTcsReg.Data  + mTcsReg.CmdSize * i), Data[i]);
  }
  Wr32 (TCS_ADDR (mTcsReg.Wait), (1U << Count) - 1U);
  Wr32 (TCS_ADDR (mTcsReg.CmdEnable), (1U << Count) - 1U);
  Wr32 (TCS_ADDR (TCS_IRQ_ENABLE), IrqEn | 1U);
  Wr32 (TCS_ADDR (mTcsReg.Control), TCS_CONTROL_ENABLE);
  Wr32 (TCS_ADDR (mTcsReg.Control), TCS_CONTROL_ENABLE | TCS_CONTROL_TRIGGER);

  BOOLEAN Done = FALSE;
  for (UINT32 i = 0; i < 2000U; i++) {
    if ((Rd32 (TCS_ADDR (TCS_IRQ_STATUS)) & 1U) != 0U) { Done = TRUE; break; }
    SleepUs (100);
  }
  Wr32 (TCS_ADDR (mTcsReg.Control), Rd32 (TCS_ADDR (mTcsReg.Control)) & ~TCS_CONTROL_TRIGGER);
  Wr32 (TCS_ADDR (mTcsReg.Control), Rd32 (TCS_ADDR (mTcsReg.Control)) & ~TCS_CONTROL_ENABLE);
  Wr32 (TCS_ADDR (mTcsReg.CmdEnable), 0U);
  Wr32 (TCS_ADDR (mTcsReg.Wait), 0U);
  Wr32 (TCS_ADDR (TCS_IRQ_CLEAR), 1U);
  Wr32 (TCS_ADDR (TCS_IRQ_ENABLE), IrqEn);
  return Done;
}

STATIC VOID LdoOn (CONST CHAR8 *Name, UINT32 Mv) {
  UINT32 Base = RpmhAddress (Name);
  if (Base == 0U || ((Base >> 16) & 0xFU) != 4U) return;
  UINT32 A[3] = { Base + VRM_VOLTAGE, Base + VRM_ENABLE, Base + VRM_MODE };
  UINT32 D[3] = { Mv, 1U, VRM_MODE_LDO_HPM };
  (VOID)RpmhWrite (A, D, 3U);
}

STATIC VOID SuppliesOn (VOID) {
  UINT32 Id    = Rd32 (RSC_PHYS);
  UINT32 Major = (Id >> 16) & 0xFFU;
  if (Major >= 3U) {
    mTcsReg.Wait      = 0x20;
    mTcsReg.Control   = 0x24;
    mTcsReg.Status    = 0x28;
    mTcsReg.CmdEnable = 0x2C;
    mTcsReg.MsgId     = 0x34;
    mTcsReg.Addr      = 0x38;
    mTcsReg.Data      = 0x3C;
    mTcsReg.CmdSize   = 24;
  }
  LdoOn ("ldob4", 1800U);
  SleepMs (3);
  LdoOn ("ldob14", 3200U);
  SleepMs (15);
}

/* ---- GCC QUP1 SE4 Clocks ---- */

STATIC UINT32 RcgRate (UINT32 Cfg, UINT32 M, UINT32 NotNMinusM) {
  STATIC CONST UINT32 Parent[8] = { XO_HZ, 600000000U, 0, 0, 0, 0, 300000000U, 0 };
  UINT64 Hz   = Parent[(Cfg >> 8) & 7U];
  UINT32 Div  = Cfg & 0x1FU;
  UINT32 Mode = (Cfg >> 12) & 3U;
  if (Div != 0U) Hz = (Hz * 2ULL) / (Div + 1U);
  if (Mode != 0U) {
    UINT32 N = (~NotNMinusM & 0xFFFFU) + (M & 0xFFFFU);
    if (N != 0U) Hz = (Hz * (M & 0xFFFFU)) / N;
  }
  return (UINT32)Hz;
}

STATIC BOOLEAN ClocksOn (VOID) {
  mClocksVoted = TRUE;
  Wr32 (GCC_VOTE, Rd32 (GCC_VOTE) | VOTE_QUP1_CORE_2X | VOTE_QUP1_CORE | VOTE_QUP1_M_AHB | VOTE_QUP1_S_AHB);
  if ((Rd32 (GCC_QUP1_S4_DFSR) & 1U) != 0U) {
    mSeSourceHz = 0U;
    for (UINT32 L = 0; L < 8U; L++) {
      UINT32 Hz = RcgRate (Rd32 (GCC_QUP1_S4_PERF_CFG (L)), Rd32 (GCC_QUP1_S4_PERF_M (L)), Rd32 (GCC_QUP1_S4_PERF_N (L)));
      if (Hz >= 4000000U && (mSeSourceHz == 0U || Hz < mSeSourceHz)) {
        mSeSourceHz = Hz;
        mSeClockSel = L;
      }
    }
    if (mSeSourceHz == 0U) return FALSE;
  } else {
    Wr32 (GCC_QUP1_S4_CFG, (Rd32 (GCC_QUP1_S4_CFG) & ~0x371FU) | 1U);
    Wr32 (GCC_QUP1_S4_CMD, Rd32 (GCC_QUP1_S4_CMD) | 1U);
    for (UINT32 i = 0; i < 500U && (Rd32 (GCC_QUP1_S4_CMD) & 1U) != 0U; i++) SleepUs (10);
    if ((Rd32 (GCC_QUP1_S4_CMD) & 1U) != 0U) return FALSE;
    mSeSourceHz = XO_HZ;
    mSeClockSel = 0U;
  }
  Wr32 (GCC_VOTE, Rd32 (GCC_VOTE) | VOTE_QUP1_S4);
  for (UINT32 i = 0; i < 1000U; i++) {
    if (((Rd32 (GCC_QUP1_M_AHB_CBCR) | Rd32 (GCC_QUP1_S_AHB_CBCR) | Rd32 (GCC_QUP1_S4_CBCR)) & CLOCK_OFF) == 0U) {
      return TRUE;
    }
    SleepUs (10);
  }
  return FALSE;
}

/* ---- GENI SE4 Polled SPI + Bitbang Fallback ---- */

STATIC BOOLEAN GeniSpiInit (UINT32 Hz) {
  if (((Rd32 (GENI_FW_REVISION_RO) >> 8) & 0xFFU) != 1U) return FALSE;
  if ((Rd32 (GENI_IF_DISABLE_RO) & 1U) != 0U) return FALSE;
  mFifoDepth = (Rd32 (SE_HW_PARAM_0) >> 16) & 0x3FU;
  if (mFifoDepth < 4U) return FALSE;

  Wr32 (SE_GSI_EVENT_EN, 0U);
  Wr32 (GENI_M_IRQ_CLEAR, 0xFFFFFFFFU);
  Wr32 (GENI_S_IRQ_CLEAR, 0xFFFFFFFFU);
  Wr32 (SE_DMA_TX_IRQ_CLR, 0xFFFFFFFFU);
  Wr32 (SE_DMA_RX_IRQ_CLR, 0xFFFFFFFFU);
  Wr32 (GENI_CGC_CTRL, Rd32 (GENI_CGC_CTRL) | 0x7FU);
  Wr32 (SE_DMA_GENERAL_CFG, Rd32 (SE_DMA_GENERAL_CFG) | 0xFU);
  Wr32 (GENI_OUTPUT_CTRL, 0x7FU);
  Wr32 (GENI_FORCE_DEFAULT, 1U);
  Wr32 (GENI_DMA_MODE_EN, Rd32 (GENI_DMA_MODE_EN) & ~1U);
  Wr32 (GENI_RX_WATERMARK, mFifoDepth - 3U);
  Wr32 (GENI_RX_RFR_WATERMARK, mFifoDepth - 2U);
  Wr32 (GENI_TX_WATERMARK, 0U);
  Wr32 (SE_IRQ_EN, Rd32 (SE_IRQ_EN) | 0xFU);
  Wr32 (GENI_M_IRQ_EN, Rd32 (GENI_M_IRQ_EN) | 0x7FC0007FU);

  Wr32 (SPI_LOOPBACK, 0U);
  Wr32 (SPI_DEMUX_SEL, 0U);
  Wr32 (SPI_CPHA, 0U);
  Wr32 (SPI_CPOL, 0U);
  Wr32 (SPI_DEMUX_OUTPUT_INV, 0U);
  Wr32 (SPI_TRANS_CFG, Rd32 (SPI_TRANS_CFG) & ~2U);
  Wr32 (SPI_DELAY_COUNTERS, 0U);
  Wr32 (GENI_TX_PACKING_CFG0, 0x0007F8FEU);
  Wr32 (GENI_TX_PACKING_CFG1, 0x000FFEFEU);
  Wr32 (GENI_RX_PACKING_CFG0, 0x0007F8FEU);
  Wr32 (GENI_RX_PACKING_CFG1, 0x000FFEFEU);
  Wr32 (GENI_BYTE_GRAN, 0U);
  Wr32 (SPI_WORD_LEN, 4U);

  UINT32 Div = (mSeSourceHz + Hz - 1U) / Hz;
  Wr32 (GENI_CLK_SEL, mSeClockSel & 7U);
  Wr32 (GENI_SER_M_CLK_CFG, ((Div != 0U ? Div : 1U) << 4) | 1U);
  return TRUE;
}

STATIC VOID GeniDrain (UINT8 *Rx, UINT32 Length, UINT32 *Received) {
  UINT32 Status = Rd32 (GENI_RX_FIFO_STATUS);
  UINT32 Words  = Status & 0x01FFFFFFU;
  UINT32 Bytes  = Words * 4U;
  if ((Status & 0x80000000U) != 0U) {
    UINT32 Valid = (Status >> 28) & 7U;
    if (Valid != 0U && Valid < 4U) Bytes -= (4U - Valid);
  }
  for (UINT32 i = 0; i < Words; i++) {
    UINT32 Word = Rd32 (GENI_RX_FIFO);
    for (UINT32 j = 0; j < 4U && Bytes > 0U; j++, Bytes--) {
      if (*Received < Length) {
        if (Rx != NULL) Rx[*Received] = (UINT8)(Word >> (8U * j));
        (*Received)++;
      }
    }
  }
}

STATIC VOID GeniRecover (VOID) {
  Wr32 (GENI_M_CMD_CTRL, 1U << 2);
  for (UINT32 i = 0; i < 2000U && (Rd32 (GENI_M_IRQ_STATUS) & M_CMD_CANCEL) == 0U; i++) SleepUs (100);
  if ((Rd32 (GENI_M_IRQ_STATUS) & M_CMD_CANCEL) == 0U) {
    Wr32 (GENI_M_CMD_CTRL, 1U << 1);
    for (UINT32 i = 0; i < 2000U && (Rd32 (GENI_M_IRQ_STATUS) & M_CMD_ABORT) == 0U; i++) SleepUs (100);
  }
  for (UINT32 i = 0; i < 64U && (Rd32 (GENI_RX_FIFO_STATUS) & 0x01FFFFFFU) != 0U; i++) (VOID)Rd32 (GENI_RX_FIFO);
  Wr32 (GENI_M_IRQ_CLEAR, 0xFFFFFFFFU);
}

STATIC BOOLEAN GeniTransfer (CONST UINT8 *Tx, UINT8 *Rx, UINT32 Length) {
  UINT32 Sent = 0U, Received = 0U, Status = 0U;
  for (UINT32 i = 0; (Rd32 (GENI_STATUS) & 1U) != 0U; i++) {
    if (i > 2000U) { GeniRecover (); break; }
    SleepUs (100);
  }
  Wr32 (GENI_M_IRQ_CLEAR, 0xFFFFFFFFU);
  Wr32 (SPI_TX_TRANS_LEN, Length);
  Wr32 (SPI_RX_TRANS_LEN, Length);
  Wr32 (GENI_M_CMD0, SPI_FULL_DUPLEX);
  UINT64 Deadline = MicrosNow () + 200000ULL;
  while (MicrosNow () < Deadline) {
    while (Sent < Length && (Rd32 (GENI_TX_FIFO_STATUS) & 0x0FFFFFFFU) + 1U < mFifoDepth) {
      UINT32 Word = 0U;
      for (UINT32 j = 0; j < 4U && Sent < Length; j++, Sent++) {
        Word |= (UINT32)(Tx != NULL ? Tx[Sent] : 0U) << (8U * j);
      }
      Wr32 (GENI_TX_FIFO, Word);
    }
    Status = Rd32 (GENI_M_IRQ_STATUS);
    GeniDrain (Rx, Length, &Received);
    if ((Status & M_ERRORS) != 0U) break;
    if ((Status & M_CMD_DONE) != 0U) {
      GeniDrain (Rx, Length, &Received);
      Wr32 (GENI_M_IRQ_CLEAR, Status);
      if (Received == Length) return TRUE;
      break;
    }
  }
  GeniRecover ();
  return FALSE;
}

STATIC VOID BitbangInit (VOID) {
  GpioOutput (PIN_CS, TRUE, PULL_NONE, 6U);
  GpioOutput (PIN_CLK, FALSE, PULL_NONE, 6U);
  GpioOutput (mBitbangOut, FALSE, PULL_NONE, 6U);
  GpioCfg (mBitbangIn, 0U, PULL_DOWN, 2U, FALSE);
}

STATIC VOID BitbangWait (VOID) {
  UINT64 Cnt, Until;
  __asm__ volatile ("mrs %0, cntvct_el0" : "=r" (Cnt));
  Until = Cnt + 4ULL; /* ~200 ns @ 19.2 MHz */
  do { __asm__ volatile ("mrs %0, cntvct_el0" : "=r" (Cnt)); } while (Cnt < Until);
}

STATIC BOOLEAN BitbangTransfer (CONST UINT8 *Tx, UINT8 *Rx, UINT32 Length) {
  GpioSet (PIN_CS, FALSE); (VOID)GpioGet (PIN_CS); BitbangWait ();
  for (UINT32 i = 0; i < Length; i++) {
    UINT8 Out = (Tx != NULL) ? Tx[i] : 0U, In = 0U;
    for (INT32 Bit = 7; Bit >= 0; Bit--) {
      GpioSet (mBitbangOut, ((Out >> Bit) & 1U) != 0U);
      (VOID)GpioGet (mBitbangIn);
      BitbangWait ();
      GpioSet (PIN_CLK, TRUE);
      (VOID)GpioGet (PIN_CLK);
      BitbangWait ();
      In = (UINT8)((In << 1) | (GpioGet (mBitbangIn) ? 1U : 0U));
      GpioSet (PIN_CLK, FALSE);
    }
    if (Rx != NULL) Rx[i] = In;
  }
  (VOID)GpioGet (mBitbangIn); BitbangWait ();
  GpioSet (PIN_CS, TRUE); (VOID)GpioGet (PIN_CS); BitbangWait ();
  return TRUE;
}

STATIC BOOLEAN SpiTransfer (CONST UINT8 *Tx, UINT8 *Rx, UINT32 Length) {
  return mUseBitbang ? BitbangTransfer (Tx, Rx, Length) : GeniTransfer (Tx, Rx, Length);
}

/* ---- Goodix GT9916 Berlin-D Protocol ---- */

STATIC UINT16 Le16 (CONST UINT8 *P) { return (UINT16)((UINT16)P[0] | ((UINT16)P[1] << 8)); }
STATIC UINT32 Le32 (CONST UINT8 *P) { return (UINT32)P[0] | ((UINT32)P[1] << 8) | ((UINT32)P[2] << 16) | ((UINT32)P[3] << 24); }
STATIC VOID   WrLe32 (UINT8 *P, UINT32 V) {
  P[0] = (UINT8)(V & 0xFFU); P[1] = (UINT8)((V >> 8) & 0xFFU);
  P[2] = (UINT8)((V >> 16) & 0xFFU); P[3] = (UINT8)((V >> 24) & 0xFFU);
}

STATIC BOOLEAN GoodixRead (UINT32 Addr, UINT8 *Data, UINT32 Length) {
  if (Length > GOODIX_MAX_READ) return FALSE;
  mSpiTx[0] = 0xF1;
  mSpiTx[1] = (UINT8)(Addr >> 24); mSpiTx[2] = (UINT8)(Addr >> 16);
  mSpiTx[3] = (UINT8)(Addr >> 8);  mSpiTx[4] = (UINT8)Addr;
  mSpiTx[5] = mSpiTx[6] = mSpiTx[7] = 0xFF;
  ZeroMem (mSpiTx + 8, Length);
  if (!SpiTransfer (mSpiTx, mSpiRx, 8U + Length)) return FALSE;
  CopyMem (Data, mSpiRx + 8, Length);
  return TRUE;
}

STATIC BOOLEAN GoodixWrite (UINT32 Addr, CONST UINT8 *Data, UINT32 Length) {
  if (Length > GOODIX_MAX_READ) return FALSE;
  mSpiTx[0] = 0xF0;
  mSpiTx[1] = (UINT8)(Addr >> 24); mSpiTx[2] = (UINT8)(Addr >> 16);
  mSpiTx[3] = (UINT8)(Addr >> 8);  mSpiTx[4] = (UINT8)Addr;
  CopyMem (mSpiTx + 5, Data, Length);
  return SpiTransfer (mSpiTx, NULL, 5U + Length);
}

STATIC BOOLEAN GoodixChecksumOk (CONST UINT8 *Data, UINT32 Length) {
  if (Length < 2U) return FALSE;
  UINT32 Sum = 0U;
  BOOLEAN Blank = TRUE;
  for (UINT32 i = 0; i < Length - 2U; i++) {
    Sum += Data[i];
    if (Data[i] != 0U && Data[i] != 0xFFU) Blank = FALSE;
  }
  return !Blank && ((UINT16)Sum == Le16 (Data + Length - 2U));
}

STATIC VOID TouchReset (VOID) {
  GpioSet (PIN_RESET, FALSE);
  SleepMs (10);
  GpioSet (PIN_RESET, TRUE);
  SleepMs (160);
}

STATIC BOOLEAN GoodixDevConfirm (VOID) {
  UINT8 Tx[8], Rx[8];
  SetMem (Tx, sizeof (Tx), 0xAA);
  GpioSet (PIN_RESET, FALSE); SleepMs (5);
  GpioSet (PIN_RESET, TRUE);  SleepMs (4);
  for (UINT32 i = 0; i < 3U; i++) {
    if (!GoodixWrite (GOODIX_DEV_CONFIRM, Tx, sizeof (Tx)) ||
        !GoodixRead (GOODIX_DEV_CONFIRM, Rx, sizeof (Rx))) return FALSE;
    if (CompareMem (Tx, Rx, sizeof (Tx)) == 0) { SleepMs (160); return TRUE; }
    SleepMs (5);
  }
  return FALSE;
}

STATIC BOOLEAN ParseIcInfoV2 (CONST UINT8 *Info, UINT32 Len, UINT32 *Cmd, UINT32 *Frm, UINT32 *Td, UINT16 *Mx, UINT16 *My) {
  UINT32 Off = 12U;
  *Frm = 0U;
  while (Off + 4U <= Len - 2U) {
    UINT32 Hdr = Le32 (Info + Off);
    UINT32 Pkl = Hdr & 0xFFU;
    UINT32 Tag = (Hdr >> 20) & 0xFFFU;
    if (Pkl < 4U || Off + Pkl > Len - 2U) break;
    if (Tag == 120U && Pkl >= 8U)  *Cmd = Le32 (Info + Off + 4U);
    else if (Tag == 160U && Pkl >= 23U) *Td = Le32 (Info + Off + 11U);
    else if (Tag == 230U && Pkl >= 18U) { *Mx = Le16 (Info + Off + 14U); *My = Le16 (Info + Off + 16U); }
    Off += Pkl;
  }
  return *Td != 0U;
}

STATIC BOOLEAN ParseIcInfoV1 (CONST UINT8 *Info, UINT32 Len, UINT32 *Cmd, UINT32 *Frm, UINT32 *Td, UINT16 *Mx, UINT16 *My) {
  UINT32 Off = 32U;
  for (UINT32 i = 0; i < 5U; i++) {
    if (Off >= Len) return FALSE;
    Off += 1U + 2U * Info[Off];
  }
  if (Off + 50U > Len) return FALSE;
  *Cmd = Le32 (Info + Off);
  *Frm = Le32 (Info + Off + 24U);
  *Td  = Le32 (Info + Off + 44U);
  if (Off + 144U <= Len) {
    *Mx = Le16 (Info + Off + 138U);
    *My = Le16 (Info + Off + 140U);
  }
  return *Td != 0U;
}

STATIC BOOLEAN GoodixProbe (VOID) {
  UINT8 Ver[28];
  TouchReset ();
  if (!GoodixRead (GOODIX_FW_VERSION, Ver, sizeof (Ver))) return FALSE;
  if (!GoodixChecksumOk (Ver, sizeof (Ver))) {
    if (!GoodixDevConfirm () || !GoodixRead (GOODIX_FW_VERSION, Ver, sizeof (Ver)) ||
        !GoodixChecksumOk (Ver, sizeof (Ver))) return FALSE;
  }
  if (!GoodixRead (GOODIX_IC_INFO, mIcInfoBuf, 2U)) return FALSE;
  UINT32 Len = Le16 (mIcInfoBuf);
  if (Len < 40U || Len >= GOODIX_MAX_READ ||
      !GoodixRead (GOODIX_IC_INFO, mIcInfoBuf, Len) ||
      !GoodixChecksumOk (mIcInfoBuf, Len)) return FALSE;

  UINT32 Cmd = 0U, Frm = 0U, Td = 0U;
  UINT16 Ix = 0U, Iy = 0U;
  BOOLEAN Ok = (mIcInfoBuf[3] == 0x02U)
             ? ParseIcInfoV2 (mIcInfoBuf, Len, &Cmd, &Frm, &Td, &Ix, &Iy)
             : ParseIcInfoV1 (mIcInfoBuf, Len, &Cmd, &Frm, &Td, &Ix, &Iy);
  if (!Ok || Td == 0U) return FALSE;
  mCmdAddr   = Cmd;
  mFrameAddr = Frm;
  mTouchAddr = Td;
  if (Ix != 0U && Iy != 0U) { mMaxX = Ix; mMaxY = Iy; }
  return TRUE;
}

STATIC BOOLEAN GoodixSendCmdLen (UINT8 Cmd, UINT16 Data, UINT8 LenField) {
  if (mCmdAddr == 0U) return FALSE;
  UINT8 Buf[8];
  ZeroMem (Buf, sizeof (Buf));
  UINT8 D0 = (UINT8)(Data & 0xFFU), D1 = (UINT8)(Data >> 8);
  Buf[2] = LenField; Buf[3] = Cmd; Buf[4] = D0;
  if (LenField >= 6U) {
    UINT32 Sum = 6U + Cmd + D0 + D1;
    Buf[5] = D1; Buf[6] = (UINT8)Sum; Buf[7] = (UINT8)(Sum >> 8);
  } else {
    UINT32 Sum = 5U + Cmd + D0;
    Buf[5] = (UINT8)Sum; Buf[6] = (UINT8)(Sum >> 8);
  }
  for (UINT32 Try = 0; Try < 3U; Try++) {
    if (!GoodixWrite (mCmdAddr, Buf, sizeof (Buf))) return FALSE;
    for (UINT32 Look = 0; Look < 10U; Look++) {
      UINT8 Ans[8]; ZeroMem (Ans, sizeof (Ans));
      if (!GoodixRead (mCmdAddr, Ans, sizeof (Ans))) return FALSE;
      if (Ans[1] == GOODIX_ACK_OK) { SleepMs (8); return TRUE; }
      if (Ans[1] == 0x00U || Ans[1] == GOODIX_ACK_BUSY || Ans[1] == GOODIX_ACK_BUSY_ALT || Ans[1] == 0x04U) {
        SleepMs (4); continue;
      }
      break;
    }
  }
  return FALSE;
}

STATIC VOID GoodixCmd (UINT8 Cmd, UINT16 Data) {
  if (!GoodixSendCmdLen (Cmd, Data, 6U)) (VOID)GoodixSendCmdLen (Cmd, Data, 5U);
}

STATIC VOID GoodixEnterTouchMode (VOID) {
  GoodixCmd (GOODIX_CMD_RAWDATA_CTRL, 0U);
  GoodixCmd (GOODIX_CMD_TOUCH_CTRL, 1U);
  GoodixCmd (GOODIX_CMD_SCAN_RATE, 4U);
  UINT8 Task4[8];
  WrLe32 (Task4 + 0, GOODIX_BRL_TASK_TABLE4_COUNT);
  WrLe32 (Task4 + 4, GOODIX_BRL_TASK_TABLE4_PTR);
  (VOID)GoodixWrite (GOODIX_BRL_SRAM_TASK_TABLE1, Task4, sizeof (Task4));
  SleepMs (25);
  UINT8 Zero = 0U, Hdr[16];
  if (mTouchAddr != 0U && GoodixRead (mTouchAddr, Hdr, 8U) && Hdr[0] != 0U) (VOID)GoodixWrite (mTouchAddr, &Zero, 1U);
  if (mFrameAddr != 0U && GoodixRead (mFrameAddr, Hdr, 14U) && Hdr[0] != 0U) (VOID)GoodixWrite (mFrameAddr, &Zero, 1U);
}

BOOLEAN
NxTouchInit (
  IN UINT32  FbWidth,
  IN UINT32  FbHeight
  )
{
  mReady          = FALSE;
  mFingerDown     = FALSE;
  mMultiTouchSeen = FALSE;
  mIntLatched     = FALSE;
  mLastPollUs     = 0ULL;
  mLastTapUs      = 0ULL;
  mInitUs         = 0ULL;
  if (FbWidth  != 0U) mFbW = FbWidth;
  if (FbHeight != 0U) mFbH = FbHeight;

  if (!TouchEnsureMapped (TLMM_PHYS, TLMM_SIZE, EFI_MEMORY_UC) ||
      !TouchEnsureMapped (GCC_PHYS,  GCC_SIZE,  EFI_MEMORY_UC) ||
      !TouchEnsureMapped (SE_PHYS,   SE_SIZE,   EFI_MEMORY_UC) ||
      !TouchEnsureMapped (RSC_PHYS,  RSC_SIZE,  EFI_MEMORY_UC) ||
      !TouchEnsureMapped (CMD_DB_PHYS, CMD_DB_SIZE, EFI_MEMORY_WC)) {
    return FALSE;
  }

  if (!mHwSaved) {
    mOrigGccVote     = Rd32 (GCC_VOTE);
    mOrigGpioCfg[0]  = Rd32 (GPIO_CFG (PIN_MISO));
    mOrigGpioCfg[1]  = Rd32 (GPIO_CFG (PIN_MOSI));
    mOrigGpioCfg[2]  = Rd32 (GPIO_CFG (PIN_CLK));
    mOrigGpioCfg[3]  = Rd32 (GPIO_CFG (PIN_CS));
    mOrigGpioCfg[4]  = Rd32 (GPIO_CFG (PIN_RESET));
    mOrigGpioCfg[5]  = Rd32 (GPIO_CFG (PIN_INT));
    mOrigGpioIntrCfg = Rd32 (GPIO_INTR_CFG (PIN_INT));
    mHwSaved         = TRUE;
  }

  GpioOutput (PIN_RESET, FALSE, PULL_UP, 8U);
  GpioCfg (PIN_INT, 0U, PULL_UP, 8U, FALSE);
  SuppliesOn ();

  BOOLEAN Probed = FALSE;
  if (ClocksOn () && GeniSpiInit (1000000U)) {
    GpioCfg (PIN_MISO, PIN_FUNCTION_SPI, PULL_DOWN, 6U, FALSE);
    GpioCfg (PIN_MOSI, PIN_FUNCTION_SPI, PULL_DOWN, 6U, FALSE);
    GpioCfg (PIN_CLK,  PIN_FUNCTION_SPI, PULL_DOWN, 6U, FALSE);
    GpioCfg (PIN_CS,   PIN_FUNCTION_SPI, PULL_DOWN, 6U, FALSE);
    mUseBitbang = FALSE;
    Probed = GoodixProbe ();
  }
  if (!Probed) {
    mUseBitbang = TRUE;
    for (UINT32 Attempt = 0; Attempt < 2U && !Probed; Attempt++) {
      mBitbangIn  = (Attempt == 0U) ? PIN_MISO : PIN_MOSI;
      mBitbangOut = (Attempt == 0U) ? PIN_MOSI : PIN_MISO;
      BitbangInit ();
      Probed = GoodixProbe ();
    }
  }
  if (!Probed) { NxTouchDeinit (); return FALSE; }

  GoodixEnterTouchMode ();

  /* Enable SM8750 TLMM falling-edge raw status latch on GPIO162 (no GIC IRQ) */
  UINT32 Before = Rd32 (GPIO_INTR_CFG (PIN_INT));
  Wr32 (GPIO_INTR_CFG (PIN_INT), (Before & ~0x1FU) | (1U << 4) | (2U << 2) | (1U << 1));
  Wr32 (GPIO_INTR_STATUS (PIN_INT), 0U);
  mIntLatched = TRUE;
  mInitUs     = MicrosNow ();
  mReady      = TRUE;
  return TRUE;
}

BOOLEAN
NxTouchPollLive (
  OUT NX_TOUCH_LIVE  *Out
  )
{
  ZeroMem (Out, sizeof (*Out));
  if (!mReady) return FALSE;

  UINT64 NowUs = MicrosNow ();
  Out->NowUs = NowUs;

  BOOLEAN Lvl  = !GpioGet (PIN_INT);
  BOOLEAN Edge = FALSE;
  if (mIntLatched && (Rd32 (GPIO_INTR_STATUS (PIN_INT)) & 1U) != 0U) {
    Wr32 (GPIO_INTR_STATUS (PIN_INT), 0U);
    Edge = TRUE;
  }

  /* Fallback poll every 16ms idle / 5ms active so live press tracking runs smoothly at 120Hz+ */
  UINT64 FbUs = mFingerDown ? 5000ULL : 16000ULL;
  if (!Lvl && !Edge && mLastPollUs != 0ULL && (NowUs - mLastPollUs) < FbUs) {
    if (mFingerDown && (NowUs - mLastSeenUs) > 160000ULL) {
      mFingerDown = FALSE;
      Out->JustUp = TRUE;
      Out->X = mCurX; Out->Y = mCurY;
      Out->DownX = mDownX; Out->DownY = mDownY; Out->DownUs = mDownUs;
      return TRUE;
    }
    if (mFingerDown) {
      Out->Down = TRUE;
      Out->X = mCurX; Out->Y = mCurY;
      Out->DownX = mDownX; Out->DownY = mDownY; Out->DownUs = mDownUs;
      return TRUE;
    }
    return FALSE;
  }
  mLastPollUs = NowUs;

  UINT8 Report[8 + 8 * GOODIX_MAX_TOUCHES + 2];
  CONST UINT8 Zero = 0U;
  CONST UINT32 First = 8U + 16U + 2U;

  if (!GoodixRead (mTouchAddr, Report, First)) {
    if (mFingerDown) {
      Out->Down = TRUE; Out->X = mCurX; Out->Y = mCurY;
      Out->DownX = mDownX; Out->DownY = mDownY; Out->DownUs = mDownUs;
      return TRUE;
    }
    return FALSE;
  }
  if (Report[0] == 0U) {
    if (mFrameAddr != 0U && !GpioGet (PIN_INT)) {
      UINT8 Fh[14];
      if (GoodixRead (mFrameAddr, Fh, sizeof (Fh)) && (Fh[0] & GOODIX_STATUS_TOUCH) != 0U) {
        (VOID)GoodixWrite (mFrameAddr, &Zero, 1U);
      }
    }
    if (mFingerDown && (NowUs - mLastSeenUs) > 140000ULL) {
      mFingerDown = FALSE;
      Out->JustUp = TRUE;
      Out->X = mCurX; Out->Y = mCurY;
      Out->DownX = mDownX; Out->DownY = mDownY; Out->DownUs = mDownUs;
      return TRUE;
    }
    if (mFingerDown) {
      Out->Down = TRUE; Out->X = mCurX; Out->Y = mCurY;
      Out->DownX = mDownX; Out->DownY = mDownY; Out->DownUs = mDownUs;
      return TRUE;
    }
    return FALSE;
  }
  if (!GoodixChecksumOk (Report, 8U)) {
    (VOID)GoodixWrite (mTouchAddr, &Zero, 1U);
    if (mFingerDown) {
      Out->Down = TRUE; Out->X = mCurX; Out->Y = mCurY;
      Out->DownX = mDownX; Out->DownY = mDownY; Out->DownUs = mDownUs;
      return TRUE;
    }
    return FALSE;
  }
  if ((Report[0] & GOODIX_STATUS_REQUEST) != 0U) {
    (VOID)GoodixWrite (mTouchAddr, &Zero, 1U);
    if ((Report[2] & 0xFU) == GOODIX_REQUEST_RESET || Report[2] == GOODIX_REQUEST_RESET) {
      BOOLEAN WasDown = mFingerDown;
      mFingerDown = FALSE;
      TouchReset ();
      GoodixEnterTouchMode ();
      if (WasDown) { Out->JustUp = TRUE; Out->X = mCurX; Out->Y = mCurY; return TRUE; }
    }
    return FALSE;
  }
  if ((Report[0] & GOODIX_STATUS_TOUCH) == 0U) {
    (VOID)GoodixWrite (mTouchAddr, &Zero, 1U);
    if (mFingerDown) {
      Out->Down = TRUE; Out->X = mCurX; Out->Y = mCurY;
      Out->DownX = mDownX; Out->DownY = mDownY; Out->DownUs = mDownUs;
      return TRUE;
    }
    return FALSE;
  }

  UINT32 Count = Report[2] & 0xFU;
  if (Count > GOODIX_MAX_TOUCHES) {
    (VOID)GoodixWrite (mTouchAddr, &Zero, 1U);
    return FALSE;
  }
  if (Count > 2U && !GoodixRead (mTouchAddr + 8U, Report + 8U, 8U * Count + 2U)) {
    (VOID)GoodixWrite (mTouchAddr, &Zero, 1U);
    return FALSE;
  }
  if (Count > 0U && !GoodixChecksumOk (Report + 8U, Count * 8U + 2U)) {
    (VOID)GoodixWrite (mTouchAddr, &Zero, 1U);
    return FALSE;
  }
  (VOID)GoodixWrite (mTouchAddr, &Zero, 1U);

  BOOLEAN HasFinger = FALSE;
  UINT32  ActiveFingers = 0U;
  UINT32  Px = 0U, Py = 0U;
  for (UINT32 i = 0; i < Count; i++) {
    CONST UINT8 *T = Report + 8U + 8U * i;
    UINT32 Kind = T[0] & 0xFU;
    if (Kind == 1U || Kind == 3U || Kind == 5U) continue;
    ActiveFingers++;
    if (!HasFinger) {
      UINT32 Rx = Le16 (T + 2U), Ry = Le16 (T + 4U);
      Px = (Rx >= mMaxX) ? (mFbW - 1U) : (UINT32)(((UINT64)Rx * mFbW) / mMaxX);
      Py = (Ry >= mMaxY) ? (mFbH - 1U) : (UINT32)(((UINT64)Ry * mFbH) / mMaxY);
      HasFinger = TRUE;
    }
  }

  if (HasFinger) {
    if (!mFingerDown) {
      mFingerDown     = TRUE;
      mMultiTouchSeen = (ActiveFingers > 1U);
      mDownX          = Px;
      mDownY          = Py;
      mDownUs         = NowUs;
      Out->JustDown   = TRUE;
    } else if (ActiveFingers > 1U) {
      mMultiTouchSeen = TRUE;
    }
    mCurX = Px; mCurY = Py;
    mLastSeenUs         = NowUs;
    Out->Down           = TRUE;
    Out->FingerCount    = ActiveFingers;
    Out->MultiTouchSeen = mMultiTouchSeen;
    Out->X              = mCurX; Out->Y = mCurY;
    Out->DownX          = mDownX; Out->DownY = mDownY; Out->DownUs = mDownUs;
    return TRUE;
  }

  if (mFingerDown) {
    BOOLEAN SawMulti = mMultiTouchSeen;
    mFingerDown      = FALSE;
    mMultiTouchSeen  = FALSE;
    Out->JustUp         = TRUE;
    Out->MultiTouchSeen = SawMulti;
    Out->X              = mCurX; Out->Y = mCurY;
    Out->DownX          = mDownX; Out->DownY = mDownY; Out->DownUs = mDownUs;
    UINT32 Dx = (mCurX >= mDownX) ? (mCurX - mDownX) : (mDownX - mCurX);
    UINT32 Dy = (mCurY >= mDownY) ? (mCurY - mDownY) : (mDownY - mCurY);
    if (DualBootTouchTapQualify (Dx, Dy, mDownUs, NowUs, mInitUs, mLastTapUs, SawMulti)) {
      mLastTapUs      = NowUs;
      Out->IsCleanTap = TRUE;
    }
    return TRUE;
  }
  return FALSE;
}

BOOLEAN
NxTouchPollTap (
  OUT UINT32  *TapX,
  OUT UINT32  *TapY
  )
{
  NX_TOUCH_LIVE Lv;
  if (NxTouchPollLive (&Lv) && Lv.JustUp && Lv.IsCleanTap) {
    *TapX = Lv.X;
    *TapY = Lv.Y;
    return TRUE;
  }
  return FALSE;
}

VOID
NxTouchDeinit (
  VOID
  )
{
  if (mIntLatched) {
    UINT32 RestoreCfg = mHwSaved ? mOrigGpioIntrCfg : (Rd32 (GPIO_INTR_CFG (PIN_INT)) & ~0x1FU);
    Wr32 (GPIO_INTR_CFG (PIN_INT), RestoreCfg);
    Wr32 (GPIO_INTR_STATUS (PIN_INT), 0U);
    mIntLatched = FALSE;
  }
  if (mClocksVoted) {
    /* Quiesce QUP1 SE4 GENI SPI & DMA IRQs completely before OS handoff (Android 15 or XNU) */
    for (UINT32 i = 0; i < 200U && (Rd32 (GENI_STATUS) & 1U) != 0U; i++) {
      SleepUs (100);
    }
    if ((Rd32 (GENI_STATUS) & 1U) != 0U) {
      GeniRecover ();
    }
    Wr32 (SE_GSI_EVENT_EN, 0U);
    Wr32 (GENI_M_IRQ_EN, 0U);
    Wr32 (GENI_S_IRQ_EN, 0U);
    Wr32 (SE_IRQ_EN, 0U);
    Wr32 (GENI_M_IRQ_CLEAR, 0xFFFFFFFFU);
    Wr32 (GENI_S_IRQ_CLEAR, 0xFFFFFFFFU);
    Wr32 (SE_DMA_TX_IRQ_CLR, 0xFFFFFFFFU);
    Wr32 (SE_DMA_RX_IRQ_CLR, 0xFFFFFFFFU);
  }
  if (mHwSaved) {
    /* Hold GT9916 in hardware reset briefly to wipe SRAM patch & stop INT pulses, then restore TLMM */
    GpioOutput (PIN_RESET, FALSE, PULL_DOWN, 2U);
    SleepMs (2);
    Wr32 (GPIO_CFG (PIN_MISO),  mOrigGpioCfg[0]);
    Wr32 (GPIO_CFG (PIN_MOSI),  mOrigGpioCfg[1]);
    Wr32 (GPIO_CFG (PIN_CLK),   mOrigGpioCfg[2]);
    Wr32 (GPIO_CFG (PIN_CS),    mOrigGpioCfg[3]);
    Wr32 (GPIO_CFG (PIN_RESET), mOrigGpioCfg[4]);
    Wr32 (GPIO_CFG (PIN_INT),   mOrigGpioCfg[5]);
    Wr32 (GPIO_INTR_STATUS (PIN_INT), 0U);
    if (mClocksVoted) {
      CONST UINT32 QupVotes = VOTE_QUP1_CORE_2X | VOTE_QUP1_CORE | VOTE_QUP1_M_AHB |
                              VOTE_QUP1_S_AHB | VOTE_QUP1_S4;
      UINT32 AddedVotes = QupVotes & ~mOrigGccVote;
      if (AddedVotes != 0U) {
        Wr32 (GCC_VOTE, Rd32 (GCC_VOTE) & ~AddedVotes);
      }
      mClocksVoted = FALSE;
    }
    mHwSaved = FALSE;
  }
  __asm__ volatile ("dsb sy" ::: "memory");
  mFingerDown = FALSE;
  mReady      = FALSE;
}
