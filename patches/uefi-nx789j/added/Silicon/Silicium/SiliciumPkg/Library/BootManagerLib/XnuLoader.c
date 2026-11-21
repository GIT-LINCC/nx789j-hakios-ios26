/**
  XNU loader for nx789j: locates the "XNUP" payload either already at
  XNU_PAYLOAD_BASE (0xA8000000, copied by BootShim or USB) or passed via ABL's
  vendor_boot initrd (/chosen/linux,initrd-start..end in gSiliciumEntryArgHobGuid),
  relocates it to XNU_PAYLOAD_BASE and cleans D-cache, then launches loader.efi.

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

#include <Protocol/BlockIo.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/PartitionInfo.h>

#include "XnuLoader.h"

#define LOG_SIZE             SIZE_256KB
#define FALLBACK_FB_BASE     0xFC800000ULL
#define FALLBACK_FB_WIDTH    1216U
#define FALLBACK_FB_HEIGHT   2688U

STATIC CHAR8  *mLog;
STATIC UINTN   mLogLen;

STATIC
VOID
EFIAPI
LogRaw (
  IN CONST CHAR8 *Format,
  ...)
{
  CHAR8    Buf[192];
  VA_LIST  Marker;
  UINTN    Len;

  VA_START (Marker, Format);
  Len = AsciiVSPrint (Buf, sizeof (Buf), Format, Marker);
  VA_END (Marker);
  if (Len > 0) {
    SerialPortWrite ((UINT8 *)Buf, Len);
  }
}

STATIC
VOID
DrawStatusQuarter (
  IN UINTN   QuarterIdx,
  IN UINT32  BgraColor
  )
{
  EFI_STATUS                    Status;
  EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop = NULL;
  EFI_PHYSICAL_ADDRESS          FbBase = FALLBACK_FB_BASE;
  UINT32                        Width  = FALLBACK_FB_WIDTH;
  UINT32                        Height = FALLBACK_FB_HEIGHT;
  UINT32                        Stride = FALLBACK_FB_WIDTH;
  UINT32                        Y0;
  UINT32                        X0;
  UINT32                        X1;
  UINTN                         RowBytes;

  Status = gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop);
  if (!EFI_ERROR (Status) && (Gop != NULL) && (Gop->Mode != NULL) &&
      (Gop->Mode->Info != NULL) && (Gop->Mode->FrameBufferBase != 0))
  {
    FbBase = Gop->Mode->FrameBufferBase;
    Width  = Gop->Mode->Info->HorizontalResolution;
    Height = Gop->Mode->Info->VerticalResolution;
    Stride = Gop->Mode->Info->PixelsPerScanLine;
  }

  if ((FbBase == 0) || (Width < 4) || (Height < 16) || (Stride < Width)) {
    return;
  }

  RowBytes = (UINTN)Stride * sizeof (UINT32);
  Y0       = Height - 16;
  X0       = (UINT32)((QuarterIdx * Width) / 4);
  X1       = (UINT32)(((QuarterIdx + 1) * Width) / 4);
  for (UINT32 y = Y0; y < Height; y++) {
    UINT32 *Row = (UINT32 *)(UINTN)(FbBase + (UINTN)y * RowBytes);
    for (UINT32 x = X0; x < X1; x++) {
      Row[x] = BgraColor;
    }
  }

  WriteBackInvalidateDataCacheRange (
    (VOID *)(UINTN)(FbBase + (UINTN)Y0 * RowBytes),
    16 * RowBytes
    );
}

STATIC
VOID
EFIAPI
Log (
  IN CONST CHAR8 *Format,
  ...)
{
  VA_LIST Marker;
  UINTN   Added;

  if (mLog == NULL || mLogLen >= LOG_SIZE - 512) {
    return;
  }

  VA_START (Marker, Format);
  Added = AsciiVSPrint (mLog + mLogLen, LOG_SIZE - mLogLen, Format, Marker);
  VA_END (Marker);

  if (Added > 0) {
    SerialPortWrite ((UINT8 *)(mLog + mLogLen), Added);
    mLogLen += Added;
  }
}

#define READ_SYSREG(Name) ({ UINT64 _Value; __asm__ volatile ("mrs %0, " #Name : "=r" (_Value)); _Value; })

STATIC
UINT64
ReadFdtCells (
  IN CONST VOID  *Data,
  IN UINT32       Cells
  )
{
  if (Cells == 2) {
    return Fdt64ToCpu (ReadUnaligned64 (Data));
  }
  return Fdt32ToCpu (ReadUnaligned32 (Data));
}

STATIC
BOOLEAN
EnsurePayloadAtBase ()
{
  XNU_PAYLOAD_HEADER *BaseHdr = (XNU_PAYLOAD_HEADER *)(UINTN)XNU_PAYLOAD_BASE;
  EFI_HOB_GUID_TYPE  *Hob;
  UINT64              Dtb;
  CONST VOID         *Fdt;
  INT32               Chosen;
  CONST VOID         *StartProp;
  CONST VOID         *EndProp;
  INT32               StartLen;
  INT32               EndLen;
  UINT64              Start;
  UINT64              End;
  UINT64              InitrdSize;
  XNU_PAYLOAD_HEADER *InitrdHdr;
  UINTN               TotalBytes;
  UINTN               ZeroTail;

  if ((BaseHdr->Magic == XNU_PAYLOAD_MAGIC) &&
      (BaseHdr->Size > 0) &&
      (BaseHdr->Size <= XNU_PAYLOAD_MAX_SIZE - sizeof (XNU_PAYLOAD_HEADER)))
  {
    LogRaw ("XnuLoader: XNUP already at 0x%lx (%u bytes)\r\n", (UINT64)XNU_PAYLOAD_BASE, BaseHdr->Size);
    return TRUE;
  }

  Hob = GetFirstGuidHob (&gSiliciumEntryArgHobGuid);
  if ((Hob == NULL) || (GET_GUID_HOB_DATA_SIZE (Hob) < sizeof (UINT64))) {
    LogRaw ("XnuLoader: no gSiliciumEntryArgHobGuid (base magic=0x%08x)\r\n", BaseHdr->Magic);
    return FALSE;
  }

  Dtb = ReadUnaligned64 ((CONST UINT64 *)GET_GUID_HOB_DATA (Hob));
  if ((Dtb == 0) || ((Dtb & 3) != 0) || (FdtCheckHeader ((VOID *)(UINTN)Dtb) != 0)) {
    LogRaw ("XnuLoader: invalid DTB x0=0x%lx\r\n", Dtb);
    return FALSE;
  }

  Fdt    = (CONST VOID *)(UINTN)Dtb;
  Chosen = FdtPathOffset (Fdt, "/chosen");
  if (Chosen < 0) {
    LogRaw ("XnuLoader: DTB 0x%lx missing /chosen\r\n", Dtb);
    return FALSE;
  }

  StartProp = FdtGetProp (Fdt, Chosen, "linux,initrd-start", &StartLen);
  EndProp   = FdtGetProp (Fdt, Chosen, "linux,initrd-end", &EndLen);
  if ((StartProp == NULL) || (EndProp == NULL) ||
      ((StartLen != 4) && (StartLen != 8)) || ((EndLen != 4) && (EndLen != 8)))
  {
    LogRaw ("XnuLoader: DTB 0x%lx /chosen missing initrd\r\n", Dtb);
    return FALSE;
  }

  Start = ReadFdtCells (StartProp, (UINT32)(StartLen / 4));
  End   = ReadFdtCells (EndProp, (UINT32)(EndLen / 4));
  if (End <= Start) {
    LogRaw ("XnuLoader: empty initrd 0x%lx..0x%lx\r\n", Start, End);
    return FALSE;
  }

  InitrdSize = End - Start;
  InitrdHdr  = (XNU_PAYLOAD_HEADER *)(UINTN)Start;
  if ((InitrdSize < sizeof (XNU_PAYLOAD_HEADER)) ||
      (InitrdHdr->Magic != XNU_PAYLOAD_MAGIC) ||
      (InitrdHdr->Size == 0) ||
      (InitrdHdr->Size > InitrdSize - sizeof (XNU_PAYLOAD_HEADER)) ||
      (InitrdHdr->Size > XNU_PAYLOAD_MAX_SIZE - sizeof (XNU_PAYLOAD_HEADER)))
  {
    LogRaw ("XnuLoader: initrd 0x%lx..0x%lx bad XNUP magic=0x%08x size=0x%x\r\n",
            Start, End, InitrdHdr->Magic, InitrdHdr->Size);
    return FALSE;
  }

  TotalBytes = sizeof (XNU_PAYLOAD_HEADER) + (UINTN)InitrdHdr->Size;
  LogRaw ("XnuLoader: copying initrd XNUP 0x%lx..0x%lx (%u B) -> 0x%lx\r\n",
          Start, End, (UINT32)TotalBytes, (UINT64)XNU_PAYLOAD_BASE);
  CopyMem ((VOID *)(UINTN)XNU_PAYLOAD_BASE, (CONST VOID *)(UINTN)Start, TotalBytes);
  ZeroTail = MIN ((UINTN)64, (UINTN)(XNU_PAYLOAD_MAX_SIZE - TotalBytes));
  if (ZeroTail > 0) {
    ZeroMem ((UINT8 *)(UINTN)XNU_PAYLOAD_BASE + TotalBytes, ZeroTail);
  }
  WriteBackInvalidateDataCacheRange (
    (VOID *)(UINTN)XNU_PAYLOAD_BASE,
    ALIGN_VALUE (TotalBytes + ZeroTail, 64)
    );
  return TRUE;
}

STATIC
EFI_BLOCK_IO_PROTOCOL *
FindPartition (
  IN CONST CHAR16 *Name)
{
  EFI_STATUS  Status;
  EFI_HANDLE *Handles;
  UINTN       Count;

  Status = gBS->LocateHandleBuffer (ByProtocol, &gEfiPartitionInfoProtocolGuid, NULL, &Count, &Handles);
  if (EFI_ERROR (Status)) {
    return NULL;
  }

  for (UINTN i = 0; i < Count; i++) {
    EFI_PARTITION_INFO_PROTOCOL *Info;
    EFI_BLOCK_IO_PROTOCOL       *BlockIo;

    Status = gBS->HandleProtocol (Handles[i], &gEfiPartitionInfoProtocolGuid, (VOID **)&Info);
    if (EFI_ERROR (Status) || Info->Type != PARTITION_TYPE_GPT) {
      continue;
    }

    if (StrnCmp (Info->Info.Gpt.PartitionName, Name, 36) != 0) {
      continue;
    }

    Status = gBS->HandleProtocol (Handles[i], &gEfiBlockIoProtocolGuid, (VOID **)&BlockIo);
    if (!EFI_ERROR (Status)) {
      return BlockIo;
    }
  }

  return NULL;
}

STATIC
VOID
LogCpu ()
{
  Log ("[cpu]\n");
  Log ("CurrentEL=%lx\n", READ_SYSREG (CurrentEL) >> 2);
  Log ("MIDR_EL1=%016lx\n", READ_SYSREG (MIDR_EL1));
  Log ("ID_AA64MMFR0_EL1=%016lx\n", READ_SYSREG (ID_AA64MMFR0_EL1));
  Log ("ID_AA64MMFR1_EL1=%016lx\n", READ_SYSREG (ID_AA64MMFR1_EL1));
  Log ("ID_AA64MMFR2_EL1=%016lx\n", READ_SYSREG (ID_AA64MMFR2_EL1));
  Log ("ID_AA64PFR0_EL1=%016lx\n", READ_SYSREG (ID_AA64PFR0_EL1));
  Log ("ID_AA64PFR1_EL1=%016lx\n", READ_SYSREG (ID_AA64PFR1_EL1));
  Log ("ID_AA64ISAR0_EL1=%016lx\n", READ_SYSREG (ID_AA64ISAR0_EL1));
  Log ("ID_AA64ISAR1_EL1=%016lx\n", READ_SYSREG (ID_AA64ISAR1_EL1));
  Log ("ID_AA64DFR0_EL1=%016lx\n", READ_SYSREG (ID_AA64DFR0_EL1));
  Log ("SCTLR_EL1=%016lx\n", READ_SYSREG (SCTLR_EL1));
  Log ("TCR_EL1=%016lx\n", READ_SYSREG (TCR_EL1));
  Log ("MAIR_EL1=%016lx\n", READ_SYSREG (MAIR_EL1));
  Log ("TTBR0_EL1=%016lx\n", READ_SYSREG (TTBR0_EL1));
  Log ("VBAR_EL1=%016lx\n", READ_SYSREG (VBAR_EL1));
  Log ("CNTFRQ_EL0=%ld\n", READ_SYSREG (CNTFRQ_EL0));
  Log ("MPIDR_EL1=%016lx\n", READ_SYSREG (MPIDR_EL1));
  Log ("DAIF=%lx\n", READ_SYSREG (DAIF));
}

STATIC
VOID
LogDisplay ()
{
  EFI_STATUS                    Status;
  EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop;

  Log ("[display]\n");

  Status = gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop);
  if (EFI_ERROR (Status)) {
    Log ("gop=missing status=%r\n", Status);
    return;
  }

  Log ("fb_base=%lx fb_size=%lx\n", Gop->Mode->FrameBufferBase, (UINT64)Gop->Mode->FrameBufferSize);
  Log ("width=%d height=%d stride=%d format=%d\n",
       Gop->Mode->Info->HorizontalResolution, Gop->Mode->Info->VerticalResolution,
       Gop->Mode->Info->PixelsPerScanLine, Gop->Mode->Info->PixelFormat);
}

STATIC
VOID
LogMemoryMap ()
{
  EFI_STATUS             Status;
  EFI_MEMORY_DESCRIPTOR *Map;
  UINTN                  MapSize = 0;
  UINTN                  MapKey;
  UINTN                  DescSize;
  UINT32                 DescVersion;

  Log ("[memmap]\n");

  Status = gBS->GetMemoryMap (&MapSize, NULL, &MapKey, &DescSize, &DescVersion);
  if (Status != EFI_BUFFER_TOO_SMALL) {
    Log ("getmemorymap status=%r\n", Status);
    return;
  }

  MapSize += SIZE_4KB;
  Map      = AllocatePool (MapSize);
  if (Map == NULL) {
    return;
  }

  Status = gBS->GetMemoryMap (&MapSize, Map, &MapKey, &DescSize, &DescVersion);
  if (EFI_ERROR (Status)) {
    Log ("getmemorymap status=%r\n", Status);
    return;
  }

  for (UINTN Offset = 0; Offset < MapSize; Offset += DescSize) {
    EFI_MEMORY_DESCRIPTOR *Desc = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Map + Offset);

    Log ("%016lx %016lx type=%d attr=%lx\n", Desc->PhysicalStart,
         Desc->PhysicalStart + EFI_PAGES_TO_SIZE (Desc->NumberOfPages), Desc->Type, Desc->Attribute);
  }

  FreePool (Map);
}

STATIC
VOID
LogPayload ()
{
  XNU_PAYLOAD_HEADER *Header = (XNU_PAYLOAD_HEADER *)XNU_PAYLOAD_BASE;

  Log ("[payload]\n");
  Log ("base=%lx magic=%08x size=%x\n", (UINT64)XNU_PAYLOAD_BASE, Header->Magic, Header->Size);
}

STATIC
VOID
LogPersistence ()
{
  UINT32 *Ram = (UINT32 *)(UINTN)(XNU_PAYLOAD_BASE + XNU_PAYLOAD_MAX_SIZE - SIZE_4KB);

  Log ("[persistence]\n");
  Log ("ram_before=%08x %08x\n", Ram[0], Ram[1]);

  Ram[1] = (Ram[0] == XNU_MARKER_MAGIC) ? Ram[1] + 1 : 1;
  Ram[0] = XNU_MARKER_MAGIC;

  Log ("ram_after=%08x %08x\n", Ram[0], Ram[1]);
}

STATIC
VOID
FlushLog ()
{
  EFI_STATUS             Status;
  EFI_BLOCK_IO_PROTOCOL *BlockIo;
  UINTN                  BlockSize;
  UINTN                  WriteSize;

  BlockIo = FindPartition (XNU_LOG_PARTITION);
  if (BlockIo == NULL) {
    return;
  }

  BlockSize = BlockIo->Media->BlockSize;
  WriteSize = ALIGN_VALUE (mLogLen + 1, BlockSize);

  Status = BlockIo->WriteBlocks (BlockIo, BlockIo->Media->MediaId, 0, WriteSize, mLog);
  if (!EFI_ERROR (Status)) {
    BlockIo->FlushBlocks (BlockIo);
  }
}

STATIC
VOID
StartPayloadLoader ()
{
  XNU_PAYLOAD_HEADER *Header;
  UINT8              *Cursor;
  UINT8              *End;

  if (!EnsurePayloadAtBase ()) {
    return;
  }

  Header = (XNU_PAYLOAD_HEADER *)XNU_PAYLOAD_BASE;
  if (Header->Magic != XNU_PAYLOAD_MAGIC || Header->Size > XNU_PAYLOAD_MAX_SIZE) {
    LogRaw ("XnuLoader: bad XNUP header magic=0x%08x size=0x%x\r\n", Header->Magic, Header->Size);
    return;
  }

  Cursor = (UINT8 *)(Header + 1);
  End    = Cursor + Header->Size;

  while (Cursor + sizeof (XNU_PAYLOAD_ENTRY) <= End) {
    XNU_PAYLOAD_ENTRY *Entry = (XNU_PAYLOAD_ENTRY *)Cursor;

    if (Entry->Name[0] == 0) {
      break;
    }

    if (AsciiStrnCmp (Entry->Name, "loader.efi", sizeof (Entry->Name)) == 0) {
      EFI_HANDLE Handle;
      EFI_STATUS Status;

      LogRaw ("XnuLoader: launching loader.efi (%u bytes)\r\n", Entry->Size);
      Status = gBS->LoadImage (FALSE, gImageHandle, NULL, Entry + 1, Entry->Size, &Handle);
      if (EFI_ERROR (Status)) {
        LogRaw ("XnuLoader: LoadImage failed: %r\r\n", Status);
      } else {
        Status = gBS->StartImage (Handle, NULL, NULL);
        LogRaw ("XnuLoader: StartImage returned: %r\r\n", Status);
      }

      return;
    }

    Cursor += sizeof (XNU_PAYLOAD_ENTRY) + ALIGN_VALUE (Entry->Size, 16);
  }

  LogRaw ("XnuLoader: loader.efi entry not found in XNUP\r\n");
}

VOID
XnuLoaderMain ()
{
  EFI_TIME Time;

  LogRaw ("XnuLoaderMain: enter\r\n");
  DrawStatusQuarter (1, 0xFFFFFF00);

  // Normally does not return
  StartPayloadLoader ();

  DrawStatusQuarter (1, 0xFFFF2222);

  mLog = AllocateZeroPool (LOG_SIZE);
  if (mLog != NULL) {
    Log ("== XNULOADER LOG v1 ==\n");

    if (!EFI_ERROR (gRT->GetTime (&Time, NULL))) {
      Log ("time=%04d-%02d-%02d %02d:%02d:%02d\n", Time.Year, Time.Month, Time.Day, Time.Hour, Time.Minute, Time.Second);
    }

    FlushLog ();
    LogCpu ();
    FlushLog ();
    LogDisplay ();
    FlushLog ();
    LogMemoryMap ();
    FlushLog ();
    LogPayload ();
    FlushLog ();
    LogPersistence ();
    Log ("== END ==\n");
    FlushLog ();
  }

  gBS->Stall (3000000);

  // The phone is unattended: always come back to Android.
  gRT->ResetSystem (EfiResetCold, EFI_SUCCESS, 0, NULL);
}
