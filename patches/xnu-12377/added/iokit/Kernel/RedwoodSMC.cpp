/* A minimal "AppleSMC" service for a platform with no System Management Controller.
 * Adapted from iola1999/hackios-xnu-kernel (ba3aa58692).
 */
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOPlatformExpert.h>
#include <libkern/OSByteOrder.h>

#define RW_SMC_STRUCT_SIZE  0xA8
#define RW_SMC_STATUS_OFF   0x28
#define RW_SMC_KEY_NOTFOUND 0x84

class AppleSMCUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(AppleSMCUserClient);
public:
	virtual IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments * args,
	    IOExternalMethodDispatch * dispatch, OSObject * target, void * reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleSMCUserClient, IOUserClient);

IOReturn
AppleSMCUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments * args,
    IOExternalMethodDispatch * dispatch, OSObject * target, void * reference)
{
	(void)dispatch; (void)target; (void)reference;
	switch (selector) {
	case 0:
	case 1:
		return kIOReturnSuccess;
	case 2:
		if (args->structureInput == NULL || args->structureOutput == NULL ||
		    args->structureInputSize != RW_SMC_STRUCT_SIZE ||
		    args->structureOutputSize < RW_SMC_STRUCT_SIZE) {
			return kIOReturnBadArgument;
		}
		memcpy(args->structureOutput, args->structureInput, RW_SMC_STRUCT_SIZE);
		((uint8_t *)args->structureOutput)[RW_SMC_STATUS_OFF] = RW_SMC_KEY_NOTFOUND;
		args->structureOutputSize = RW_SMC_STRUCT_SIZE;
		return kIOReturnSuccess;
	default:
		return kIOReturnUnsupported;
	}
}

class AppleSMC : public IOService
{
	OSDeclareDefaultStructors(AppleSMC);
public:
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleSMC, IOService);

bool
AppleSMC::start(IOService * provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	if (!setProperty(kIOUserClientClassKey, "AppleSMCUserClient")) {
		return false;
	}
	setName("AppleSMC");
	registerService(kIOServiceSynchronous);
	return true;
}

extern "C" bool RedwoodSMCStart(void);

bool
RedwoodSMCStart(void)
{
	IOPlatformExpert * provider = IOService::getPlatform();
	if (provider == NULL) {
		return false;
	}
	AppleSMC * smc = new AppleSMC;
	if (smc == NULL || !smc->init() || !smc->attach(provider) || !smc->start(provider)) {
		if (smc != NULL) {
			smc->release();
		}
		return false;
	}
	return true;
}

/*
 * Minimal "AHSFirmwareReadyNotifier" IOKit service for iOS 26 (23G90) audiomxd.
 * AudioToolbox HapticServerManager::SetupFirmwareReadyObservation waits on an
 * IOServiceFirstMatch("AHSFirmwareReadyNotifier") notification before initializing
 * the Haptic 2.0 Engine and opening com.apple.audio.hapticd. Published only after
 * redwood_haptic.c verifies the real AW86927 hardware and loads its RAM waveforms.
 */
class AHSFirmwareReadyNotifier : public IOService
{
	OSDeclareDefaultStructors(AHSFirmwareReadyNotifier);
public:
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AHSFirmwareReadyNotifier, IOService);

bool
AHSFirmwareReadyNotifier::start(IOService * provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	setName("AHSFirmwareReadyNotifier");
	registerService(kIOServiceSynchronous);
	return true;
}

extern "C" bool RedwoodHapticsReadyStart(void);

bool
RedwoodHapticsReadyStart(void)
{
	static bool started = false;
	if (started) {
		return true;
	}
	IOPlatformExpert * provider = IOService::getPlatform();
	if (provider == NULL) {
		return false;
	}
	AHSFirmwareReadyNotifier * notifier = new AHSFirmwareReadyNotifier;
	if (notifier == NULL || !notifier->init() || !notifier->attach(provider) || !notifier->start(provider)) {
		if (notifier != NULL) {
			notifier->release();
		}
		return false;
	}
	started = true;
	return true;
}
