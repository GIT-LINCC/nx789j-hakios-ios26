##
#  Copyright (c) 2011 - 2022, ARM Limited. All rights reserved.
#  Copyright (c) 2014, Linaro Limited. All rights reserved.
#  Copyright (c) 2015 - 2020, Intel Corporation. All rights reserved.
#  Copyright (c) 2018, Bingxing Wang. All rights reserved.
#  Copyright (c) Microsoft Corporation.
#
#  SPDX-License-Identifier: BSD-2-Clause-Patent
##

################################################################################
#
# Defines Section - statements that will be processed to create a Makefile.
#
################################################################################
[Defines]
  PLATFORM_NAME                  = nx789j
  PLATFORM_GUID                  = C10F1976-7D78-4886-8EDB-B94CD0AFEB3F
  PLATFORM_VERSION               = 0.1
  DSC_SPECIFICATION              = 0x00010005
  OUTPUT_DIRECTORY               = Build/nx789jUsbPkg
  SUPPORTED_ARCHITECTURES        = AARCH64
  BUILD_TARGETS                  = RELEASE|DEBUG
  SKUID_IDENTIFIER               = DEFAULT
  FLASH_DEFINITION               = nx789jPkg/nx789j_usb.fdf
  USE_CUSTOM_DISPLAY_DRIVER      = 0

  #
  # 0 = SM8750-AB
  # 1 = SM8750-3-AB
  # 2 = SM8750-AC
  #
  SOC_TYPE                       = 0

!include PakalaPkg/PakalaPkg.dsc.inc

[PcdsFixedAtBuild]
  #
  # DDR Memory
  #
  gArmTokenSpaceGuid.PcdSystemMemoryBase|0x80000000

  #
  # UEFI Stack
  #
  gArmPlatformTokenSpaceGuid.PcdCPUCoresStackBase|0xA760D000
  gArmPlatformTokenSpaceGuid.PcdCPUCorePrimaryStackSize|0x40000

  #
  # SMBIOS
  #
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemManufacturer|"ZTE"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemModel|"RedMagic 10 Pro"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemRetailModel|"nx789j"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemRetailSku|"NX789J"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemBoardModel|"RedMagic 10 Pro"

  #
  # Simple Frame Buffer
  #
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferWidth|1216
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferHeight|2688
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferColorDepth|32
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferDelay|0

  #
  # Fast handoff to HakiOS XnuLoader
  #
  gEfiMdePkgTokenSpaceGuid.PcdPlatformBootTimeOut|1

  #
  # Console Input
  #
  gEfiMdeModulePkgTokenSpaceGuid.PcdConInConnectOnDemand|FALSE

  #
  # Platform PEI
  #
  gQcomPkgTokenSpaceGuid.PcdPlatformType|"LA"

[LibraryClasses]
  #
  # Memory Libraries
  #
  MemoryMapLib|nx789jPkg/Library/MemoryMapLib/MemoryMapLib.inf

  #
  # QCOM Libraries
  #
  ConfigurationMapLib|nx789jPkg/Library/ConfigurationMapLib/ConfigurationMapLib.inf

  #
  # FrameBuffer + ramoops@0xE4A00000 Serial Port Library
  #
  SerialPortLib|nx789jPkg/Library/FrameBufferSerialPortLib/FrameBufferSerialPortLib.inf

  #
  # FDT helper
  #
  FdtLib|MdePkg/Library/BaseFdtLib/BaseFdtLib.inf

[Components]
  #
  # Board Input (Read-only SPMI v7 Observer Keys)
  #
  nx789jPkg/Drivers/Nx789jKeysDxe/Nx789jKeysDxe.inf

  #
  # Qualcomm Core & Storage Drivers (trial-x hardware-verified set)
  #
  Binaries/nx789j/QcomPkg/Drivers/QcomScmiDxe/QcomScmiDxe.inf
  Binaries/nx789j/QcomPkg/Drivers/ClockDxe/ClockDxe.inf
  Binaries/nx789j/QcomPkg/Drivers/PmicDxe/PmicDxeLa.inf
  Binaries/nx789j/QcomPkg/Drivers/PmicGlinkDxe/PmicGlinkDxe.inf
  Binaries/nx789j/QcomPkg/Drivers/TLMMDxe/TLMMDxe.inf
  Binaries/nx789j/QcomPkg/Drivers/UsbfnDwc3Dxe/UsbfnDwc3Dxe.inf
  Binaries/nx789j/QcomPkg/Drivers/UsbDeviceDxe/UsbDeviceDxe.inf
  Binaries/nx789j/QcomPkg/Drivers/UsbConfigDxe/UsbConfigDxe.inf
  Binaries/nx789j/QcomPkg/Drivers/UsbInitDxe/UsbInitDxe.inf
