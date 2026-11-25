/*
 * Stand-ins for Apple's closed kernel extensions: just enough of each for the stock iOS
 * user space to work on a machine without Apple hardware. The platform expert
 * (GenericARMPE) starts them once the registry is up.
 *
 *   MiniIOSurface.cpp              IOSurface: pixel buffers shared between processes
 *   MiniM2Scaler.cpp               AppleM2ScalerCSCDriver: IOSurfaceAccelerator crop/scale/rotate/CSC
 *   MiniIOMobileFramebuffer.cpp    IOMobileFramebuffer: the display (the boot framebuffer)
 *   MiniAppleKeyStore.cpp          AppleKeyStore: the keybag of a device without a passcode
 *   MiniIONetworkStack.cpp         IONetworkStack: what configd's interface namer waits for
 */
#ifndef _IOKIT_MINIDRIVERS_H
#define _IOKIT_MINIDRIVERS_H

#include <IOKit/IOService.h>

void MiniIOSurfaceStart(IOService * provider);
void MiniM2ScalerStart(IOService * provider);
void MiniIOMobileFramebufferStart(IOService * provider);
void MiniAppleARMBacklightStart(IOService * provider);
IOReturn MiniAppleARMBacklightFramebufferProperties(OSObject * properties);
void MiniAppleKeyStoreStart(void);
void MiniIONetworkStackStart(void);

#endif /* _IOKIT_MINIDRIVERS_H */
