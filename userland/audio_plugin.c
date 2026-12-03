/*
 * RedwoodAudio.driver: the output device of iOS on this machine.
 *
 * Audio devices reach the audio server's hardware layer (the "HAL" of CoreAudio, inside
 * mediaserverd) in two ways: kernel drivers through IOAudio2 -- that is how an iPhone's own
 * speaker, codec and microphones arrive, and none of it exists here -- and plug-ins in
 * /System/Library/Audio/Plug-Ins/HAL, which is how Bluetooth, AirPlay, CarPlay and USB audio
 * arrive. This is such a plug-in. Its interface is the one macOS documents for user-space
 * audio drivers (AudioServerPlugIn: a CFPlugIn with one COM-style table of functions; the HAL
 * asks for objects and their properties, then runs the I/O); the iOS SDK has no header for it,
 * so what is needed of it is declared below.
 *
 * Above the HAL sits the virtual audio device (/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin),
 * through which everything in iOS is routed. It knows an iPhone's own devices by their names
 * (their UIDs) and makes a port of each: "Speaker" becomes the speaker port, the route an iPhone
 * with nothing plugged in plays through, with a volume, the volume display and the place in
 * Control Center that go with it. So this presents four devices under those names:
 *
 *   "Speaker"   a stereo output whose samples are written to /dev/redwood-audio, where the
 *               kernel takes them to whatever can play them (see sys/redwood_audio.h), and a
 *               stereo input that is always silent (on an iPhone: what the amplifiers measure)
 *   "Hawking"   one silent input and nothing else. The virtual audio device will not build the
 *               speaker route without a second virtual device of its own (its type 'vhaw', a
 *               mandatory companion of the default one in the iPhone X's routing tables) whose
 *               only port is this input; without it everything stays on the null port.
 *   "Actuator"  one output of one channel: the iPhone's Taptic Engine, on which iOS plays its
 *               haptics as waveforms (through the chain 'd22_actuator_general'); its samples go to
 *               the kernel's motor driver, /dev/redwood-haptic (see actuator_write())
 *   "Codec"     one input of four channels (replicating the kernel's mono /dev/redwood-mic stream
 *               across all four interleaved slots so VirtualAudio under ProductIDOverride=9 / AID8021
 *               binds Built-In Microphone regardless of which channel its DSP graph selects): on an
 *               iPhone, the audio codec that the built-in microphones are on, which listens only
 *               while this input runs (see codec_read())
 *
 * CoreAudio's own null device ("Null_Device", described in the framework's Info.plist, playing
 * into nowhere) stays as it is: it is the only device the virtual audio device takes while it
 * starts, and ours are taken a moment later, when it says it allows all devices.
 *
 * What is played through the speaker port passes the iPhone X's chain of effects for its own
 * speakers first ('d22_speaker_general', from /Library/Audio/Tunings/D22: equalisers,
 * compressors, speaker protection), at the volume iOS has set.
 *
 * The device has no clock but the system's: it claims to play exactly REDWOOD_AUDIO_RATE frames
 * a second of mach_absolute_time(), and the HAL's I/O thread paces itself by that.
 *
 * The speaker's output has a volume control, as the iPhone's own speaker has: what is set on it
 * goes to the kernel (ioctl REDWOOD_AUDIO_SET_VOLUME), which sets the amplifiers' level by it -- on
 * the phone, so far under the loudest it allows. Its scale is 48 dB in a straight line of
 * decibels, 3 dB for each of iOS's sixteen steps; 0 is silence. What iOS does with it (the phone,
 * 15 October): the virtual audio device sets it once, to its top (0 dB), when it takes the
 * device, and leaves it there -- its routing tables keep the iPhone X's speaker in software volume
 * mode, so the volume buttons and Control Center scale the samples themselves, and at 0 what is
 * written is silence (on which the kernel keeps the amplifiers off).
 */
#ifndef HAKIOS_AUDIO_PLUGIN_HOST_TEST
#include <CoreFoundation/CoreFoundation.h>
#include <CoreFoundation/CFPlugInCOM.h>
#include <CoreAudioTypes/CoreAudioTypes.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif
#include <sys/ioctl.h>
#include <sys/sysctl.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "redwood_audio.h"
#else
#include "audio_plugin_host_shim.h"
#endif

#ifndef REDWOOD_AUDIO_VOICE_NORMAL
#define REDWOOD_AUDIO_VOICE_NORMAL      0u
#define REDWOOD_AUDIO_VOICE_SPEAKER     1u
#define REDWOOD_AUDIO_VOICE_EARPIECE    2u
#endif
#ifndef REDWOOD_AUDIO_SET_VOICE_MODE
#define REDWOOD_AUDIO_SET_VOICE_MODE    _IOW('r', 5, uint32_t)
#endif
#ifndef REDWOOD_AUDIO_GET_VOICE_MODE
#define REDWOOD_AUDIO_GET_VOICE_MODE    _IOR('r', 6, uint32_t)
#endif

/* ---- the AudioServerPlugIn interface (macOS: CoreAudio/AudioServerPlugIn.h, AudioHardwareBase.h) ---- */

typedef UInt32 AudioObjectID;
typedef struct {
	UInt32 mSelector, mScope, mElement;
} AudioObjectPropertyAddress;
typedef struct {
	AudioStreamBasicDescription mFormat;
	AudioValueRange mSampleRateRange;
} AudioStreamRangedDescription;
typedef struct {
	UInt32 mClientID;
	pid_t mProcessID;
	Boolean mIsNativeEndian;
	CFStringRef mBundleID;
} AudioServerPlugInClientInfo;
typedef struct {
	UInt64 mIOCycleCounter;
	UInt32 mNominalIOBufferFrameSize;
	AudioTimeStamp mCurrentTime, mInputTime, mOutputTime;
	Float64 mMasterHostTicksPerFrame, mDeviceHostTicksPerFrame;
} AudioServerPlugInIOCycleInfo;

typedef struct AudioServerPlugInHostInterface AudioServerPlugInHostInterface;
typedef const AudioServerPlugInHostInterface *AudioServerPlugInHostRef;
struct AudioServerPlugInHostInterface {
	OSStatus (*PropertiesChanged)(AudioServerPlugInHostRef, AudioObjectID, UInt32, const AudioObjectPropertyAddress *);
	OSStatus (*CopyFromStorage)(AudioServerPlugInHostRef, CFStringRef, CFPropertyListRef *);
	OSStatus (*WriteToStorage)(AudioServerPlugInHostRef, CFStringRef, CFPropertyListRef);
	OSStatus (*DeleteFromStorage)(AudioServerPlugInHostRef, CFStringRef);
	OSStatus (*RequestDeviceConfigurationChange)(AudioServerPlugInHostRef, AudioObjectID, UInt64, void *);
};

typedef struct AudioServerPlugInDriverInterface AudioServerPlugInDriverInterface;
typedef AudioServerPlugInDriverInterface **AudioServerPlugInDriverRef;
struct AudioServerPlugInDriverInterface {
	void *_reserved;
	HRESULT (*QueryInterface)(void *, REFIID, LPVOID *);
	ULONG (*AddRef)(void *);
	ULONG (*Release)(void *);
	OSStatus (*Initialize)(AudioServerPlugInDriverRef, AudioServerPlugInHostRef);
	OSStatus (*CreateDevice)(AudioServerPlugInDriverRef, CFDictionaryRef, const AudioServerPlugInClientInfo *, AudioObjectID *);
	OSStatus (*DestroyDevice)(AudioServerPlugInDriverRef, AudioObjectID);
	OSStatus (*AddDeviceClient)(AudioServerPlugInDriverRef, AudioObjectID, const AudioServerPlugInClientInfo *);
	OSStatus (*RemoveDeviceClient)(AudioServerPlugInDriverRef, AudioObjectID, const AudioServerPlugInClientInfo *);
	OSStatus (*PerformDeviceConfigurationChange)(AudioServerPlugInDriverRef, AudioObjectID, UInt64, void *);
	OSStatus (*AbortDeviceConfigurationChange)(AudioServerPlugInDriverRef, AudioObjectID, UInt64, void *);
	Boolean (*HasProperty)(AudioServerPlugInDriverRef, AudioObjectID, pid_t, const AudioObjectPropertyAddress *);
	OSStatus (*IsPropertySettable)(AudioServerPlugInDriverRef, AudioObjectID, pid_t, const AudioObjectPropertyAddress *, Boolean *);
	OSStatus (*GetPropertyDataSize)(AudioServerPlugInDriverRef, AudioObjectID, pid_t, const AudioObjectPropertyAddress *, UInt32,
	    const void *, UInt32 *);
	OSStatus (*GetPropertyData)(AudioServerPlugInDriverRef, AudioObjectID, pid_t, const AudioObjectPropertyAddress *, UInt32,
	    const void *, UInt32, UInt32 *, void *);
	OSStatus (*SetPropertyData)(AudioServerPlugInDriverRef, AudioObjectID, pid_t, const AudioObjectPropertyAddress *, UInt32,
	    const void *, UInt32, const void *);
	OSStatus (*StartIO)(AudioServerPlugInDriverRef, AudioObjectID, UInt32);
	OSStatus (*StopIO)(AudioServerPlugInDriverRef, AudioObjectID, UInt32);
	OSStatus (*GetZeroTimeStamp)(AudioServerPlugInDriverRef, AudioObjectID, UInt32, Float64 *, UInt64 *, UInt64 *);
	OSStatus (*WillDoIOOperation)(AudioServerPlugInDriverRef, AudioObjectID, UInt32, UInt32, Boolean *, Boolean *);
	OSStatus (*BeginIOOperation)(AudioServerPlugInDriverRef, AudioObjectID, UInt32, UInt32, UInt32,
	    const AudioServerPlugInIOCycleInfo *);
	OSStatus (*DoIOOperation)(AudioServerPlugInDriverRef, AudioObjectID, AudioObjectID, UInt32, UInt32, UInt32,
	    const AudioServerPlugInIOCycleInfo *, void *, void *);
	OSStatus (*EndIOOperation)(AudioServerPlugInDriverRef, AudioObjectID, UInt32, UInt32, UInt32,
	    const AudioServerPlugInIOCycleInfo *);
};

#define kAudioServerPlugInTypeUUID CFUUIDGetConstantUUIDWithBytes(NULL, 0x44, 0x3A, 0xBA, 0xB8, 0xE7, 0xB3, 0x49, 0x1A, \
	    0xB9, 0x85, 0xBE, 0xB9, 0x18, 0x70, 0x30, 0xDB)
#define kAudioServerPlugInDriverInterfaceUUID CFUUIDGetConstantUUIDWithBytes(NULL, 0xEE, 0xA5, 0x77, 0x3D, 0xCC, 0x43, \
	    0x49, 0xF1, 0x8E, 0x00, 0x8F, 0x96, 0xE7, 0xD2, 0x3B, 0x17)

enum {
	kAudioHardwareUnknownPropertyError = 'who?', kAudioHardwareBadPropertySizeError = '!siz',
	kAudioHardwareIllegalOperationError = 'nope', kAudioHardwareBadObjectError = '!obj',
	kAudioHardwareUnsupportedOperationError = 'unop', kAudioDeviceUnsupportedFormatError = '!dat',

	kAudioObjectPropertyScopeGlobal = 'glob', kAudioObjectPropertyScopeInput = 'inpt', kAudioObjectPropertyScopeOutput = 'outp',

	kAudioObjectClassID = 'aobj', kAudioPlugInClassID = 'aplg', kAudioDeviceClassID = 'adev', kAudioStreamClassID = 'astr',

	kAudioObjectPropertyBaseClass = 'bcls', kAudioObjectPropertyClass = 'clas', kAudioObjectPropertyOwner = 'stdv',
	kAudioObjectPropertyName = 'lnam', kAudioObjectPropertyManufacturer = 'lmak', kAudioObjectPropertyOwnedObjects = 'ownd',

	kAudioPlugInPropertyBoxList = 'box#', kAudioPlugInPropertyTranslateUIDToBox = 'uidb',
	kAudioPlugInPropertyDeviceList = 'dev#', kAudioPlugInPropertyTranslateUIDToDevice = 'uidd',
	kAudioPlugInPropertyResourceBundle = 'rsrc',

	kAudioDevicePropertyDeviceUID = 'uid ', kAudioDevicePropertyModelUID = 'muid', kAudioDevicePropertyTransportType = 'tran',
	kAudioDevicePropertyRelatedDevices = 'akin', kAudioDevicePropertyClockDomain = 'clkd',
	kAudioDevicePropertyDeviceIsAlive = 'livn', kAudioDevicePropertyDeviceIsRunning = 'goin',
	kAudioDevicePropertyDeviceCanBeDefaultDevice = 'dflt', kAudioDevicePropertyDeviceCanBeDefaultSystemDevice = 'sflt',
	kAudioDevicePropertyLatency = 'ltnc', kAudioDevicePropertyStreams = 'stm#', kAudioObjectPropertyControlList = 'ctrl',
	kAudioDevicePropertySafetyOffset = 'saft', kAudioDevicePropertyNominalSampleRate = 'nsrt',
	kAudioDevicePropertyAvailableNominalSampleRates = 'nsr#', kAudioDevicePropertyIsHidden = 'hidn',
	kAudioDevicePropertyPreferredChannelsForStereo = 'dch2', kAudioDevicePropertyZeroTimeStampPeriod = 'ring',
	kAudioDevicePropertyClockAlgorithm = 'clok', kAudioDevicePropertyClockIsStable = 'cstb',
	kAudioDeviceClockAlgorithmRaw = 'raww',
	kAudioDevicePropertyDataSource = 'ssrc', kAudioDevicePropertyDataSources = 'ssc#',
	kAudioDevicePropertyVoiceProcessingSupported = 'pvpr',
	kAudioSelectorControlClassID = 'slct', kAudioDataSourceControlClassID = 'dsrc',
	kAudioSelectorControlPropertyCurrentItem = 'scci', kAudioSelectorControlPropertyAvailableItems = 'scai',
	kAudioSelectorControlPropertyItemName = 'scin', kAudioSelectorControlPropertyItemKind = 'clkk',

	kAudioStreamPropertyIsActive = 'sact', kAudioStreamPropertyDirection = 'sdir', kAudioStreamPropertyTerminalType = 'term',
	kAudioStreamPropertyStartingChannel = 'schn', kAudioStreamPropertyLatency = 'ltnc',
	kAudioStreamPropertyVirtualFormat = 'sfmt', kAudioStreamPropertyAvailableVirtualFormats = 'sfma',
	kAudioStreamPropertyPhysicalFormat = 'pft ', kAudioStreamPropertyAvailablePhysicalFormats = 'pfta',

	kAudioStreamTerminalTypeSpeaker = 'spkr', kAudioStreamTerminalTypeMicrophone = 'micr',

	kAudioServerPlugInIOOperationReadInput = 'read', kAudioServerPlugInIOOperationWriteMix = 'rite',

	kAudioLevelControlClassID = 'levl', kAudioVolumeControlClassID = 'vlme',
	kAudioControlPropertyScope = 'cscp', kAudioControlPropertyElement = 'celm',
	kAudioLevelControlPropertyScalarValue = 'lcsv', kAudioLevelControlPropertyDecibelValue = 'lcdv',
	kAudioLevelControlPropertyDecibelRange = 'lcdr', kAudioLevelControlPropertyConvertScalarToDecibels = 'lcsd',
	kAudioLevelControlPropertyConvertDecibelsToScalar = 'lcds',
};

/* ---- the devices ---------------------------------------------------------------------------------- */

/*
 * Object numbers are ours to choose. A device's streams follow it: its output (if it has one),
 * then its input.
 */
enum {
	OBJECT_PLUGIN = 1,
	OBJECT_SPEAKER, OBJECT_SPEAKER_OUTPUT, OBJECT_SPEAKER_INPUT,
	OBJECT_HAWKING, OBJECT_HAWKING_INPUT,
	OBJECT_ACTUATOR, OBJECT_ACTUATOR_OUTPUT,
	OBJECT_CODEC, OBJECT_CODEC_INPUT,
	OBJECT_SPEAKER_VOLUME,          /* the speaker output's volume control */
	OBJECT_CODEC_SOURCE,            /* the codec input's data source control: its microphones */
	OBJECT_SPEAKER_SOURCE,          /* the speaker output's data source control: Speaker ('spkr') / Receiver ('earp') */
	OBJECT_LAST = OBJECT_SPEAKER_SOURCE
};

#define VOLUME_RANGE_DB         48.0    /* from the loudest the kernel allows down to the quietest step above 0 */

struct device {
	AudioObjectID object;
	CFStringRef uid;                /* the name the virtual audio device knows it by */
	AudioObjectID output, input;    /* its streams; 0 = none */
	UInt32 output_channels, input_channels;
	/* its clock, running while anybody does I/O */
	unsigned running;               /* how many clients have started I/O */
	UInt64 anchor;                  /* mach_absolute_time() when the first of them did */
	UInt64 periods;                 /* whole timestamp periods since */
	UInt64 seed;                    /* clock epoch: incremented each time I/O restarts */
};

#define CODEC_INPUT_CHANNELS    4       /* matches AID8021 4-mic VAD graphs under ProductIDOverride=9 */
#define CODEC_READ_CHUNK        1024    /* stack-bounded mono chunk (2 KiB) per non-blocking read() */

static struct device devices[] = {
	{ .object = OBJECT_SPEAKER, .uid = CFSTR("Speaker"), .output = OBJECT_SPEAKER_OUTPUT, .input = OBJECT_SPEAKER_INPUT,
	  .output_channels = REDWOOD_AUDIO_CHANNELS, .input_channels = 2 },
	{ .object = OBJECT_HAWKING, .uid = CFSTR("Hawking"), .input = OBJECT_HAWKING_INPUT, .input_channels = 1 },
	{ .object = OBJECT_ACTUATOR, .uid = CFSTR("Actuator"), .output = OBJECT_ACTUATOR_OUTPUT, .output_channels = 1 },
	{ .object = OBJECT_CODEC, .uid = CFSTR("Codec"), .input = OBJECT_CODEC_INPUT, .input_channels = CODEC_INPUT_CHANNELS },
};
#define DEVICES                 (sizeof(devices) / sizeof(devices[0]))

#define TRANSPORT_BUILT_IN      'bltn'
/*
 * The codec's input has data sources, one for each microphone, and the virtual audio device will not
 * take a codec without them (VirtualAudio asks for kAudioDevicePropertyDataSources on its input, and
 * keeps those it knows: 'imic', 'smic', 'fmic', 'lmic', 'tmic', 'umic', 'imi1' to 'imi4'). A plug-in
 * has them as a data source control on the input, which the HAL answers those properties from. There
 * is one microphone here, at the bottom: 'imic', the iPhone's internal (bottom) one.
 */
#define MIC_SOURCE              'imic'
#define SPEAKER_SOURCE_SPEAKER  'spkr'
#define SPEAKER_SOURCE_EARPIECE 'earp'
#define MANUFACTURER            CFSTR("redwood")
/*
 * Clock anchor period (frames) & real pipeline latency reported to CoreAudio/audiomxd/VPIO:
 *   - TIMESTAMP_PERIOD = 1920 frames (40 ms, down from 16384 / 341 ms): exact multiple of 10 ms/20 ms
 *     VoLTE/VPIO quanta while still >= 1024 frames for normal media playback IO buffers.
 *   - Voice mode total loopback = 1920 (Speaker out: 1440 dev + 480 stream) + 960 (Codec in: 480 dev + 480 stream)
 *     = 2880 frames (60 ms, fits iOS VPIO software AEC convergence window).
 */
#define TIMESTAMP_PERIOD        1920
#define LATENCY_SPK_DEV_NORMAL  3840u   /* 80 ms (4 * 20 ms IN_FLIGHT) */
#define LATENCY_SPK_STR_NORMAL  960u    /* 20 ms prefill/DAC */
#define LATENCY_SPK_DEV_VOICE   1440u   /* 30 ms (2 * 20 ms voice IN_FLIGHT steady) */
#define LATENCY_SPK_STR_VOICE   480u    /* 10 ms voice prefill -> 40 ms total output */
#define LATENCY_MIC_DEV_NORMAL  1920u   /* 40 ms normal MRING_KEEP */
#define LATENCY_MIC_STR_NORMAL  960u    /* 20 ms capture period */
#define LATENCY_MIC_DEV_VOICE   480u    /* 10 ms voice MRING_KEEP */
#define LATENCY_MIC_STR_VOICE   480u    /* 10 ms capture -> 20 ms total input (60 ms loopback) */
#define SAFETY_OFFSET_NORMAL    480u    /* 10 ms */
#define SAFETY_OFFSET_VOICE     240u    /* 5 ms */
#define LATENCY_ACTUATOR_DEV    480u    /* 10 ms */
#define SAFETY_OFFSET_ACTUATOR  240u    /* 5 ms */

static AudioServerPlugInHostRef host;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int sink = -1;                   /* /dev/redwood-audio */
static Float64 ticks_per_frame;
static UInt64 written, refused;         /* frames since the speaker's I/O started */
static Boolean inactive[OBJECT_LAST + 1];       /* streams the HAL has switched off */
static Float32 volume = 1.0f;           /* the speaker's volume control, 0 to 1 (iOS sets it once it routes there) */
static UInt32 speaker_source = SPEAKER_SOURCE_SPEAKER;  /* default 'spkr' (0 regression for media) */
static uint32_t voice_mode = REDWOOD_AUDIO_VOICE_NORMAL;
static uint32_t kernel_voice_mode = REDWOOD_AUDIO_VOICE_NORMAL;

/* Microphone fd lifetime protection (eliminates stop_io() / RT codec_read() lockless race) */
static pthread_mutex_t mic_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t mic_drain_cond = PTHREAD_COND_INITIALIZER;
static int mic = -1;
static unsigned mic_active_readers;
static bool mic_closing;
static UInt64 mic_frames, mic_heard, mic_short;
static int mic_peak;

static void
say(const char *format, ...)
{
	char line[256];
	va_list ap;
	int n;

	va_start(ap, format);
	n = vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (n > (int)sizeof(line) - 1) {
		n = sizeof(line) - 1;
	}
	write(2, line, (size_t)n);
}

/* The volume control's scale: a straight line of decibels over VOLUME_RANGE_DB. */
static Float32
scalar_to_db(Float32 scalar)
{
	scalar = scalar < 0 ? 0 : scalar > 1 ? 1 : scalar;
	return (Float32)(-VOLUME_RANGE_DB * (1.0 - scalar));
}

static Float32
db_to_scalar(Float32 db)
{
	Float32 scalar = (Float32)(1.0 + db / VOLUME_RANGE_DB);

	return scalar < 0 ? 0 : scalar > 1 ? 1 : scalar;
}

/* The volume, to the kernel. With the lock held. */
static void
volume_to_kernel(void)
{
	struct redwood_audio_volume v = { (uint32_t)lround(-scalar_to_db(volume) * 8), volume <= 0 };

	if (sink < 0 || ioctl(sink, REDWOOD_AUDIO_SET_VOLUME, &v) < 0) {
		say("redwood: audio: the volume %.3f could not be given to the kernel (%s)\n", volume, strerror(errno));
		return;
	}
	say("redwood: audio: the volume is %.3f: %s%.1f dB under the loudest\n", volume, v.muted ? "silence, " : "",
	    v.below / 8.0);
}

static uint32_t
compute_voice_mode_locked(void)
{
	if (speaker_source == SPEAKER_SOURCE_EARPIECE) {
		return REDWOOD_AUDIO_VOICE_EARPIECE;
	}
	/* Full-duplex Speaker + Codec active concurrently -> VoLTE/VoNR speakerphone low-latency mode */
	if (devices[0].running > 0 && devices[3].running > 0) {
		return REDWOOD_AUDIO_VOICE_SPEAKER;
	}
	return REDWOOD_AUDIO_VOICE_NORMAL;
}

static void
voice_mode_to_kernel(uint32_t mode)
{
	int m = (int)mode;
	int fd = -1;

	if (sink >= 0 && ioctl(sink, REDWOOD_AUDIO_SET_VOICE_MODE, &mode) == 0) {
		say("redwood: audio: voice_mode -> %u (via %s ioctl)\n", mode, REDWOOD_AUDIO_DEVICE);
		return;
	}
	if (sysctlbyname("hw.nx789j_voice_mode", NULL, NULL, &m, sizeof(m)) == 0) {
		say("redwood: audio: voice_mode -> %u (via hw.nx789j_voice_mode)\n", mode);
		return;
	}
	/* Final fallback: if /dev/redwood-mic is open and not closing, send ioctl safely under refcount */
	pthread_mutex_lock(&mic_lock);
	if (mic >= 0 && !__atomic_load_n(&mic_closing, __ATOMIC_ACQUIRE)) {
		fd = mic;
		mic_active_readers++;
	}
	pthread_mutex_unlock(&mic_lock);
	if (fd >= 0) {
		int rc = ioctl(fd, REDWOOD_AUDIO_SET_VOICE_MODE, &mode);
		pthread_mutex_lock(&mic_lock);
		if (--mic_active_readers == 0 && __atomic_load_n(&mic_closing, __ATOMIC_ACQUIRE)) {
			pthread_cond_broadcast(&mic_drain_cond);
		}
		pthread_mutex_unlock(&mic_lock);
		if (rc == 0) {
			say("redwood: audio: voice_mode -> %u (via /dev/redwood-mic ioctl)\n", mode);
			return;
		}
	}
	say("redwood: audio: voice_mode %u could not be given to the kernel (%s)\n", mode, strerror(errno));
}

/* Recompute effective voice_mode with lock held; returns true if latency/voice mode changed. */
static bool
sync_voice_mode_locked(void)
{
	uint32_t next = compute_voice_mode_locked();
	bool changed = (next != __atomic_load_n(&voice_mode, __ATOMIC_RELAXED));

	__atomic_store_n(&voice_mode, next, __ATOMIC_RELEASE);
	if (next != kernel_voice_mode) {
		kernel_voice_mode = next;
		voice_mode_to_kernel(next);
	}
	return changed;
}

/* Notify CoreAudio/audiomxd outside lock when dynamic latency / safety offset changes. */
static void
notify_voice_latency_changed(void)
{
	if (host == NULL) {
		return;
	}
	AudioObjectPropertyAddress spk_changed[2] = {
		{ kAudioDevicePropertyLatency, kAudioObjectPropertyScopeOutput, 0 },
		{ kAudioDevicePropertySafetyOffset, kAudioObjectPropertyScopeOutput, 0 },
	};
	AudioObjectPropertyAddress mic_changed[2] = {
		{ kAudioDevicePropertyLatency, kAudioObjectPropertyScopeInput, 0 },
		{ kAudioDevicePropertySafetyOffset, kAudioObjectPropertyScopeInput, 0 },
	};
	AudioObjectPropertyAddress str_changed[1] = {
		{ kAudioStreamPropertyLatency, kAudioObjectPropertyScopeGlobal, 0 },
	};
	host->PropertiesChanged(host, OBJECT_SPEAKER, 2, spk_changed);
	host->PropertiesChanged(host, OBJECT_SPEAKER_OUTPUT, 1, str_changed);
	host->PropertiesChanged(host, OBJECT_CODEC, 2, mic_changed);
	host->PropertiesChanged(host, OBJECT_CODEC_INPUT, 1, str_changed);
}

static UInt32
device_latency_frames(const struct device *d, UInt32 scope)
{
	bool voice = (__atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE) != REDWOOD_AUDIO_VOICE_NORMAL);

	if (d->object == OBJECT_SPEAKER) {
		if (scope == kAudioObjectPropertyScopeInput) {
			return 0;
		}
		return voice ? LATENCY_SPK_DEV_VOICE : LATENCY_SPK_DEV_NORMAL;
	}
	if (d->object == OBJECT_CODEC) {
		if (scope == kAudioObjectPropertyScopeOutput) {
			return 0;
		}
		return voice ? LATENCY_MIC_DEV_VOICE : LATENCY_MIC_DEV_NORMAL;
	}
	if (d->object == OBJECT_ACTUATOR && scope != kAudioObjectPropertyScopeInput) {
		return LATENCY_ACTUATOR_DEV;
	}
	return 0;
}

static UInt32
device_safety_offset_frames(const struct device *d, UInt32 scope)
{
	bool voice = (__atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE) != REDWOOD_AUDIO_VOICE_NORMAL);

	if (d->object == OBJECT_SPEAKER && scope != kAudioObjectPropertyScopeInput) {
		return voice ? SAFETY_OFFSET_VOICE : SAFETY_OFFSET_NORMAL;
	}
	if (d->object == OBJECT_CODEC && scope != kAudioObjectPropertyScopeOutput) {
		return voice ? SAFETY_OFFSET_VOICE : SAFETY_OFFSET_NORMAL;
	}
	if (d->object == OBJECT_ACTUATOR && scope != kAudioObjectPropertyScopeInput) {
		return SAFETY_OFFSET_ACTUATOR;
	}
	return 0;
}

static UInt32
stream_latency_frames(AudioObjectID object)
{
	bool voice = (__atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE) != REDWOOD_AUDIO_VOICE_NORMAL);

	if (object == OBJECT_SPEAKER_OUTPUT) {
		return voice ? LATENCY_SPK_STR_VOICE : LATENCY_SPK_STR_NORMAL;
	}
	if (object == OBJECT_CODEC_INPUT) {
		return voice ? LATENCY_MIC_STR_VOICE : LATENCY_MIC_STR_NORMAL;
	}
	return 0;
}

/* The device with this object number, or the one this stream belongs to; NULL = neither. */
static struct device *
device_of(AudioObjectID object)
{
	for (unsigned i = 0; i < DEVICES; i++) {
		if (object == devices[i].object || (object != 0 && (object == devices[i].output || object == devices[i].input))) {
			return &devices[i];
		}
	}
	return NULL;
}

/* The one format of a stream: 16-bit samples at REDWOOD_AUDIO_RATE, so many channels. */
static AudioStreamBasicDescription
format_of(AudioObjectID stream)
{
	const struct device *d = device_of(stream);
	UInt32 channels = stream == d->output ? d->output_channels : d->input_channels;

	return (AudioStreamBasicDescription) {
		       .mSampleRate = REDWOOD_AUDIO_RATE, .mFormatID = kAudioFormatLinearPCM,
		       .mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked,
		       .mBytesPerPacket = 2 * channels, .mFramesPerPacket = 1, .mBytesPerFrame = 2 * channels,
		       .mChannelsPerFrame = channels, .mBitsPerChannel = 16,
	};
}

static HRESULT
query_interface(void *driver, REFIID uuid, LPVOID *interface)
{
	CFUUIDRef requested = CFUUIDCreateFromUUIDBytes(NULL, uuid);
	Boolean ours = CFEqual(requested, IUnknownUUID) || CFEqual(requested, kAudioServerPlugInDriverInterfaceUUID);

	CFRelease(requested);
	if (interface == NULL || !ours) {
		return E_NOINTERFACE;
	}
	*interface = driver;            /* one driver, never freed: no counting */
	return S_OK;
}

static ULONG
add_ref(__unused void *driver)
{
	return 1;
}

static ULONG
release(__unused void *driver)
{
	return 1;
}

/*
 * CoreAudio hardcodes Apple's 24 MHz host clock in a dyld shared cache constant read by
 * AudioGetHostClockFrequency and the HAL IO thread; SM8750's ARM timer runs at 19.2 MHz,
 * causing 25% IO cycle pacing lag (~42 kfps instead of 48 kfps) and continuous underrun crackling.
 * Modeled on UniXNU/UniXNU-sheng (ShengAudioPlugIn.c / ShengAudioService.cpp).
 */
static void
patch_host_clock(void)
{
#ifdef HAKIOS_AUDIO_PLUGIN_HOST_TEST
	return;
#else
	void *signed_sym;
	uintptr_t sym;
	Float64 (*get_freq)(void);
	const uint32_t *code;
	uint32_t adrp, ldr;
	int64_t page;
	struct redwood_audio_host_clock req;

	if (sink < 0) {
		return;
	}
	signed_sym = dlsym(RTLD_DEFAULT, "AudioGetHostClockFrequency");
	if (signed_sym == NULL) {
		say("redwood: audio: AudioGetHostClockFrequency not found\n");
		return;
	}
#if __has_feature(ptrauth_calls)
	sym = (uintptr_t)ptrauth_strip(signed_sym, ptrauth_key_function_pointer);
	get_freq = (Float64 (*)(void))signed_sym;
#else
	sym = (uintptr_t)signed_sym & (((uintptr_t)1 << 47) - 1);
	get_freq = (Float64 (*)(void))sym;
#endif
	code = (const uint32_t *)sym;
	adrp = code[0];
	ldr = code[1];
	if ((adrp & 0x9f000000u) != 0x90000000u || (ldr & 0xffc00000u) != 0xfd400000u ||
	    ((ldr >> 5) & 31) != (adrp & 31)) {
		say("redwood: audio: unexpected AudioGetHostClockFrequency insns %08x %08x\n", adrp, ldr);
		return;
	}
	page = (int64_t)(((adrp >> 5) & 0x7ffffu) << 2 | ((adrp >> 29) & 3u));
	if (page & (1 << 20)) {
		page -= 1 << 21;
	}
	memset(&req, 0, sizeof(req));
	req.address = ((uintptr_t)code & ~(uintptr_t)0xfff) + (uint64_t)(page << 12) + ((ldr >> 10) & 0xfffu) * 8;
	if (ioctl(sink, REDWOOD_AUDIO_SET_HOST_CLOCK, &req) < 0) {
		say("redwood: audio: host clock patch failed at %#llx (%s)\n", (unsigned long long)req.address, strerror(errno));
		return;
	}
	say("redwood: audio: host clock frequency %s to %llu Hz (AudioGetHostClockFrequency=%.0f Hz)\n",
	    req.status == 0 ? "patched" : "already set", (unsigned long long)req.hz_applied, get_freq());
#endif
}

static OSStatus
initialize(__unused AudioServerPlugInDriverRef driver, AudioServerPlugInHostRef the_host)
{
	mach_timebase_info_data_t timebase;

	host = the_host;
	mach_timebase_info(&timebase);
	ticks_per_frame = 1e9 * timebase.denom / timebase.numer / REDWOOD_AUDIO_RATE;
	sink = open(REDWOOD_AUDIO_DEVICE, O_RDWR);
	if (sink < 0) {
		sink = open(REDWOOD_AUDIO_DEVICE, O_WRONLY);
	}
	say("redwood: audio: the speaker is with the HAL (%s: %s)\n", REDWOOD_AUDIO_DEVICE, sink < 0 ? strerror(errno) : "open");
	if (sink >= 0) {
		pthread_mutex_lock(&lock);
		volume_to_kernel();
		pthread_mutex_unlock(&lock);
	}
	patch_host_clock();
	return 0;
}

static OSStatus
create_device(__unused AudioServerPlugInDriverRef driver, __unused CFDictionaryRef description,
    __unused const AudioServerPlugInClientInfo *client, __unused AudioObjectID *object)
{
	return kAudioHardwareUnsupportedOperationError;
}

static OSStatus
destroy_device(__unused AudioServerPlugInDriverRef driver, __unused AudioObjectID object)
{
	return kAudioHardwareUnsupportedOperationError;
}

static OSStatus
device_client(__unused AudioServerPlugInDriverRef driver, __unused AudioObjectID object,
    __unused const AudioServerPlugInClientInfo *client)
{
	return 0;
}

static OSStatus
configuration_change(__unused AudioServerPlugInDriverRef driver, __unused AudioObjectID object, __unused UInt64 action,
    __unused void *info)
{
	return 0;
}

/* A property's value: `size` bytes of it, or a list with nothing in it, or (neither) no such property. */
struct value {
	UInt32 size;
	bool empty;
	bool string;                    /* a CFString: whoever is given it gets a reference of their own */
	union {
		UInt32 words[8];
		Float64 number;
		Float32 decimal;
		CFStringRef string;
		AudioValueRange range;
		AudioStreamBasicDescription format;
		AudioStreamRangedDescription ranged;
	} u;
};

static struct value
property(AudioObjectID object, const AudioObjectPropertyAddress *address, UInt32 qualifier_size, const void *qualifier)
{
	UInt32 selector = address->mSelector, scope = address->mScope;
	const struct device *d = device_of(object);
	struct value v;

	memset(&v, 0, sizeof(v));
#define WORD(x)         (v.u.words[0] = (x), v.size = sizeof(UInt32))
#define LIST(x)         (v.u.words[v.size / sizeof(UInt32)] = (x), v.size += sizeof(UInt32))
#define STRING(x)       (v.u.string = (x), v.string = true, v.size = sizeof(CFStringRef))
#define FLOAT(x)        (v.u.decimal = (x), v.size = sizeof(Float32))
	if (object == OBJECT_SPEAKER_VOLUME) {
		switch (selector) {
		case kAudioObjectPropertyBaseClass:
			WORD(kAudioLevelControlClassID);
			break;
		case kAudioObjectPropertyClass:
			WORD(kAudioVolumeControlClassID);
			break;
		case kAudioObjectPropertyOwner:
			WORD(OBJECT_SPEAKER);
			break;
		case kAudioObjectPropertyOwnedObjects:
			v.empty = true;
			break;
		case kAudioControlPropertyScope:
			WORD(kAudioObjectPropertyScopeOutput);
			break;
		case kAudioControlPropertyElement:
			WORD(0);
			break;
		case kAudioLevelControlPropertyScalarValue:
			FLOAT(volume);
			break;
		case kAudioLevelControlPropertyDecibelValue:
			FLOAT(scalar_to_db(volume));
			break;
		case kAudioLevelControlPropertyDecibelRange:
			v.u.range.mMinimum = -VOLUME_RANGE_DB;
			v.u.range.mMaximum = 0;
			v.size = sizeof(AudioValueRange);
			break;
		case kAudioLevelControlPropertyConvertScalarToDecibels:
		case kAudioLevelControlPropertyConvertDecibelsToScalar:
			FLOAT(0);       /* (converts what it is given: get_property_data()) */
			break;
		}
		return v;
	}
	if (object == OBJECT_CODEC_SOURCE) {
		switch (selector) {
		case kAudioObjectPropertyBaseClass:
			WORD(kAudioSelectorControlClassID);
			break;
		case kAudioObjectPropertyClass:
			WORD(kAudioDataSourceControlClassID);
			break;
		case kAudioObjectPropertyOwner:
			WORD(OBJECT_CODEC);
			break;
		case kAudioObjectPropertyOwnedObjects:
			v.empty = true;
			break;
		case kAudioControlPropertyScope:
			WORD(kAudioObjectPropertyScopeInput);
			break;
		case kAudioControlPropertyElement:
			WORD(0);
			break;
		case kAudioSelectorControlPropertyCurrentItem:
		case kAudioSelectorControlPropertyAvailableItems:
			WORD(MIC_SOURCE);
			break;
		case kAudioSelectorControlPropertyItemName:
			if (qualifier_size == sizeof(UInt32) && qualifier != NULL && *(const UInt32 *)qualifier == MIC_SOURCE) {
				STRING(CFSTR("Bottom"));
			} else {
				STRING(CFSTR(""));
			}
			break;
		}
		return v;
	}
	if (object == OBJECT_SPEAKER_SOURCE) {
		switch (selector) {
		case kAudioObjectPropertyBaseClass:
			WORD(kAudioSelectorControlClassID);
			break;
		case kAudioObjectPropertyClass:
			WORD(kAudioDataSourceControlClassID);
			break;
		case kAudioObjectPropertyOwner:
			WORD(OBJECT_SPEAKER);
			break;
		case kAudioObjectPropertyOwnedObjects:
			v.empty = true;
			break;
		case kAudioControlPropertyScope:
			WORD(kAudioObjectPropertyScopeOutput);
			break;
		case kAudioControlPropertyElement:
			WORD(0);
			break;
		case kAudioSelectorControlPropertyCurrentItem:
			WORD(__atomic_load_n(&speaker_source, __ATOMIC_ACQUIRE));
			break;
		case kAudioSelectorControlPropertyAvailableItems:
			LIST(SPEAKER_SOURCE_SPEAKER);
			LIST(SPEAKER_SOURCE_EARPIECE);
			break;
		case kAudioSelectorControlPropertyItemName:
			if (qualifier_size == sizeof(UInt32) && qualifier != NULL) {
				UInt32 item = *(const UInt32 *)qualifier;

				if (item == SPEAKER_SOURCE_SPEAKER) {
					STRING(CFSTR("Speaker"));
				} else if (item == SPEAKER_SOURCE_EARPIECE) {
					STRING(CFSTR("Receiver"));
				} else {
					STRING(CFSTR(""));
				}
			} else {
				STRING(CFSTR(""));
			}
			break;
		}
		return v;
	}
	if (object != OBJECT_PLUGIN && d == NULL) {
		return v;
	}
	switch (selector) {
	case kAudioObjectPropertyBaseClass:
		WORD(kAudioObjectClassID);
		return v;
	case kAudioObjectPropertyClass:
		WORD(object == OBJECT_PLUGIN ? kAudioPlugInClassID : object == d->object ? kAudioDeviceClassID : kAudioStreamClassID);
		return v;
	case kAudioObjectPropertyOwner:
		WORD(object == OBJECT_PLUGIN ? 0 : object == d->object ? OBJECT_PLUGIN : d->object);
		return v;
	}
	if (object == OBJECT_PLUGIN) {
		switch (selector) {
		case kAudioObjectPropertyManufacturer:
			STRING(MANUFACTURER);
			break;
		case kAudioObjectPropertyOwnedObjects:
		case kAudioPlugInPropertyDeviceList:
			for (unsigned i = 0; i < DEVICES; i++) {
				LIST(devices[i].object);
			}
			break;
		case kAudioPlugInPropertyBoxList:
			v.empty = true;
			break;
		case kAudioPlugInPropertyTranslateUIDToBox:
			WORD(0);
			break;
		case kAudioPlugInPropertyTranslateUIDToDevice:
			WORD(0);
			for (unsigned i = 0; i < DEVICES; i++) {
				if (qualifier_size == sizeof(CFStringRef) && qualifier != NULL && *(const CFStringRef *)qualifier != NULL &&
				    CFEqual(*(const CFStringRef *)qualifier, devices[i].uid)) {
					WORD(devices[i].object);
				}
			}
			break;
		case kAudioPlugInPropertyResourceBundle:
			STRING(CFSTR(""));
			break;
		}
	} else if (object == d->object) {
		switch (selector) {
		case kAudioObjectPropertyManufacturer:
			STRING(MANUFACTURER);
			break;
		case kAudioObjectPropertyName:
		case kAudioDevicePropertyDeviceUID:
		case kAudioDevicePropertyModelUID:
			STRING(d->uid);
			break;
		case kAudioDevicePropertyTransportType:
			WORD(TRANSPORT_BUILT_IN);
			break;
		case kAudioDevicePropertyRelatedDevices:
			WORD(d->object);
			break;
		case kAudioDevicePropertyClockDomain:
		case kAudioDevicePropertyIsHidden:
			WORD(0);
			break;
		case kAudioDevicePropertyLatency:
			WORD(device_latency_frames(d, scope));
			break;
		case kAudioDevicePropertySafetyOffset:
			WORD(device_safety_offset_frames(d, scope));
			break;
		case kAudioDevicePropertyVoiceProcessingSupported:
			if (d->object == OBJECT_SPEAKER || d->object == OBJECT_CODEC) {
				WORD(1);
			}
			break;
		case kAudioDevicePropertyDataSource:
			if (d->object == OBJECT_SPEAKER && scope != kAudioObjectPropertyScopeInput) {
				WORD(__atomic_load_n(&speaker_source, __ATOMIC_ACQUIRE));
			} else if (d->object == OBJECT_CODEC && scope != kAudioObjectPropertyScopeOutput) {
				WORD(MIC_SOURCE);
			}
			break;
		case kAudioDevicePropertyDataSources:
			if (d->object == OBJECT_SPEAKER && scope != kAudioObjectPropertyScopeInput) {
				LIST(SPEAKER_SOURCE_SPEAKER);
				LIST(SPEAKER_SOURCE_EARPIECE);
			} else if (d->object == OBJECT_CODEC && scope != kAudioObjectPropertyScopeOutput) {
				LIST(MIC_SOURCE);
			}
			break;
		case kAudioDevicePropertyDeviceIsAlive:
			WORD(1);
			break;
		case kAudioDevicePropertyDeviceCanBeDefaultDevice:
		case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice:
			WORD(d->output != 0);
			break;
		case kAudioDevicePropertyDeviceIsRunning:
			WORD(d->running != 0);
			break;
		case kAudioObjectPropertyOwnedObjects:
		case kAudioDevicePropertyStreams:
			/* the streams of one direction, or of both (and the speaker's volume/route controls) */
			if (scope != kAudioObjectPropertyScopeInput && d->output != 0) {
				LIST(d->output);
			}
			if (scope != kAudioObjectPropertyScopeOutput && d->input != 0) {
				LIST(d->input);
			}
			if (selector == kAudioObjectPropertyOwnedObjects && d->object == OBJECT_SPEAKER &&
			    scope != kAudioObjectPropertyScopeInput) {
				LIST(OBJECT_SPEAKER_VOLUME);
				LIST(OBJECT_SPEAKER_SOURCE);
			}
			if (selector == kAudioObjectPropertyOwnedObjects && d->object == OBJECT_CODEC && scope != kAudioObjectPropertyScopeOutput) {
				LIST(OBJECT_CODEC_SOURCE);
			}
			v.empty = v.size == 0;
			break;
		case kAudioObjectPropertyControlList:
			if (d->object == OBJECT_SPEAKER && scope != kAudioObjectPropertyScopeInput) {
				LIST(OBJECT_SPEAKER_VOLUME);
				LIST(OBJECT_SPEAKER_SOURCE);
			}
			if (d->object == OBJECT_CODEC && scope != kAudioObjectPropertyScopeOutput) {
				LIST(OBJECT_CODEC_SOURCE);
			}
			v.empty = v.size == 0;
			break;
		case kAudioDevicePropertyNominalSampleRate:
			v.u.number = REDWOOD_AUDIO_RATE;
			v.size = sizeof(Float64);
			break;
		case kAudioDevicePropertyAvailableNominalSampleRates:
			v.u.range.mMinimum = v.u.range.mMaximum = REDWOOD_AUDIO_RATE;
			v.size = sizeof(AudioValueRange);
			break;
		case kAudioDevicePropertyPreferredChannelsForStereo:
			v.u.words[0] = 1;
			v.u.words[1] = 2;
			v.size = 2 * sizeof(UInt32);
			break;
		case kAudioDevicePropertyZeroTimeStampPeriod:
			WORD(TIMESTAMP_PERIOD);
			break;
		case kAudioDevicePropertyClockIsStable:
			WORD(1);
			break;
		case kAudioDevicePropertyClockAlgorithm:
			WORD(kAudioDeviceClockAlgorithmRaw);
			break;
		}
	} else {
		switch (selector) {
		case kAudioStreamPropertyIsActive:
			WORD(!inactive[object]);
			break;
		case kAudioStreamPropertyDirection:
			WORD(object == d->input);
			break;
		case kAudioStreamPropertyTerminalType:
			WORD(object == d->input ? kAudioStreamTerminalTypeMicrophone : kAudioStreamTerminalTypeSpeaker);
			break;
		case kAudioStreamPropertyStartingChannel:
			WORD(1);
			break;
		case kAudioStreamPropertyLatency:
			WORD(stream_latency_frames(object));
			break;
		case kAudioStreamPropertyVirtualFormat:
		case kAudioStreamPropertyPhysicalFormat:
			v.u.format = format_of(object);
			v.size = sizeof(AudioStreamBasicDescription);
			break;
		case kAudioStreamPropertyAvailableVirtualFormats:
		case kAudioStreamPropertyAvailablePhysicalFormats:
			v.u.ranged.mFormat = format_of(object);
			v.u.ranged.mSampleRateRange.mMinimum = v.u.ranged.mSampleRateRange.mMaximum = REDWOOD_AUDIO_RATE;
			v.size = sizeof(AudioStreamRangedDescription);
			break;
		}
	}
#undef WORD
#undef LIST
#undef STRING
#undef FLOAT
	return v;
}

/*
 * What the HAL (or the virtual audio device through it) asks of an object that it does not have,
 * the first times for each object, selector and scope: what a device it will not take may lack.
 */
#define UNKNOWN_TOLD            64
static UInt32 unknown_told[UNKNOWN_TOLD][3];
static unsigned unknown_count;

static void
unknown(AudioObjectID object, const AudioObjectPropertyAddress *address)
{
	UInt32 s = address->mSelector, c = address->mScope;

	for (unsigned i = 0; i < unknown_count; i++) {
		if (unknown_told[i][0] == object && unknown_told[i][1] == s && unknown_told[i][2] == c) {
			return;
		}
	}
	if (unknown_count >= UNKNOWN_TOLD) {
		return;
	}
	unknown_told[unknown_count][0] = object;
	unknown_told[unknown_count][1] = s;
	unknown_told[unknown_count][2] = c;
	unknown_count++;
	say("redwood: audio: asked of object %u (%s) what it does not have: '%c%c%c%c' (%#x), scope '%c%c%c%c', element %u\n",
	    (unsigned)object, device_of(object) ? CFStringGetCStringPtr(device_of(object)->uid, kCFStringEncodingUTF8) : "-",
	    (int)(s >> 24 & 0xff), (int)(s >> 16 & 0xff), (int)(s >> 8 & 0xff), (int)(s & 0xff), (unsigned)s,
	    (int)(c >> 24 & 0xff), (int)(c >> 16 & 0xff), (int)(c >> 8 & 0xff), (int)(c & 0xff), (unsigned)address->mElement);
}

static Boolean
has_property(__unused AudioServerPlugInDriverRef driver, AudioObjectID object, __unused pid_t client,
    const AudioObjectPropertyAddress *address)
{
	struct value v;

	if (address == NULL) {
		return false;
	}
	v = property(object, address, 0, NULL);
	if (v.size == 0 && !v.empty) {
		unknown(object, address);
	}
	return v.size != 0 || v.empty;
}

static OSStatus
is_property_settable(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
    const AudioObjectPropertyAddress *address, Boolean *settable)
{
	const struct device *d = device_of(object);

	if (address == NULL || settable == NULL || !has_property(driver, object, client, address)) {
		return kAudioHardwareUnknownPropertyError;
	}
	/* the rate and the formats can be "set", to the ones there are; the volume can be set */
	if (object == OBJECT_SPEAKER_VOLUME) {
		*settable = address->mSelector == kAudioLevelControlPropertyScalarValue ||
		    address->mSelector == kAudioLevelControlPropertyDecibelValue;
	} else if (object == OBJECT_CODEC_SOURCE || object == OBJECT_SPEAKER_SOURCE) {
		*settable = address->mSelector == kAudioSelectorControlPropertyCurrentItem;
	} else if (object == OBJECT_PLUGIN) {
		*settable = false;
	} else if (object == d->object) {
		*settable = address->mSelector == kAudioDevicePropertyNominalSampleRate ||
		    (d->object == OBJECT_SPEAKER && address->mSelector == kAudioDevicePropertyDataSource &&
		    address->mScope != kAudioObjectPropertyScopeInput);
	} else {
		*settable = address->mSelector == kAudioStreamPropertyIsActive ||
		    address->mSelector == kAudioStreamPropertyVirtualFormat || address->mSelector == kAudioStreamPropertyPhysicalFormat;
	}
	return 0;
}

static OSStatus
get_property_data_size(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
    const AudioObjectPropertyAddress *address, UInt32 qualifier_size, const void *qualifier, UInt32 *size)
{
	if (address == NULL || size == NULL || !has_property(driver, object, client, address)) {
		return object < OBJECT_PLUGIN || object > OBJECT_LAST ? kAudioHardwareBadObjectError : kAudioHardwareUnknownPropertyError;
	}
	*size = property(object, address, qualifier_size, qualifier).size;
	return 0;
}

static OSStatus
get_property_data(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
    const AudioObjectPropertyAddress *address, UInt32 qualifier_size, const void *qualifier, UInt32 room, UInt32 *size,
    void *data)
{
	struct value v;

	if (address == NULL || size == NULL || data == NULL || !has_property(driver, object, client, address)) {
		return object < OBJECT_PLUGIN || object > OBJECT_LAST ? kAudioHardwareBadObjectError : kAudioHardwareUnknownPropertyError;
	}
	if (object == OBJECT_SPEAKER_VOLUME && (address->mSelector == kAudioLevelControlPropertyConvertScalarToDecibels ||
	    address->mSelector == kAudioLevelControlPropertyConvertDecibelsToScalar)) {
		/* what is in the buffer, converted where it is */
		if (room < sizeof(Float32)) {
			return kAudioHardwareBadPropertySizeError;
		}
		*(Float32 *)data = address->mSelector == kAudioLevelControlPropertyConvertScalarToDecibels ?
		    scalar_to_db(*(Float32 *)data) : db_to_scalar(*(Float32 *)data);
		*size = sizeof(Float32);
		return 0;
	}
	pthread_mutex_lock(&lock);
	v = property(object, address, qualifier_size, qualifier);
	pthread_mutex_unlock(&lock);
	if (v.size > room) {
		/* a list may be asked for in part; anything else must fit */
		if (address->mSelector != kAudioObjectPropertyOwnedObjects && address->mSelector != kAudioDevicePropertyStreams &&
		    address->mSelector != kAudioPlugInPropertyDeviceList && address->mSelector != kAudioObjectPropertyControlList &&
		    address->mSelector != kAudioDevicePropertyDataSources &&
		    address->mSelector != kAudioSelectorControlPropertyAvailableItems) {
			return kAudioHardwareBadPropertySizeError;
		}
		v.size = room - room % sizeof(UInt32);
	}
	memcpy(data, &v.u, v.size);
	if (v.string) {
		CFRetain(v.u.string);
	}
	*size = v.size;
	return 0;
}

static OSStatus
set_property_data(AudioServerPlugInDriverRef driver, AudioObjectID object, pid_t client,
    const AudioObjectPropertyAddress *address, __unused UInt32 qualifier_size, __unused const void *qualifier, UInt32 size,
    const void *data)
{
	Boolean settable = false;

	if (address == NULL || data == NULL || is_property_settable(driver, object, client, address, &settable) != 0) {
		return kAudioHardwareUnknownPropertyError;
	}
	if (!settable) {
		return kAudioHardwareIllegalOperationError;
	}
	if (object == OBJECT_SPEAKER_VOLUME) {
		AudioObjectPropertyAddress changed[2] = {
			{ kAudioLevelControlPropertyScalarValue, kAudioObjectPropertyScopeGlobal, 0 },
			{ kAudioLevelControlPropertyDecibelValue, kAudioObjectPropertyScopeGlobal, 0 },
		};
		Float32 wanted;

		if (size != sizeof(Float32)) {
			return kAudioHardwareBadPropertySizeError;
		}
		wanted = *(const Float32 *)data;
		wanted = address->mSelector == kAudioLevelControlPropertyDecibelValue ? db_to_scalar(wanted) :
		    wanted < 0 ? 0 : wanted > 1 ? 1 : wanted;
		pthread_mutex_lock(&lock);
		volume = wanted;
		volume_to_kernel();
		pthread_mutex_unlock(&lock);
		if (host != NULL) {
			host->PropertiesChanged(host, OBJECT_SPEAKER_VOLUME, 2, changed);
		}
		return 0;
	}
	if (object == OBJECT_CODEC_SOURCE) {
		/* the one microphone there is */
		return size == sizeof(UInt32) ? (*(const UInt32 *)data == MIC_SOURCE ? 0 : kAudioHardwareIllegalOperationError) :
		       kAudioHardwareBadPropertySizeError;
	}
	if (object == OBJECT_SPEAKER_SOURCE ||
	    (object == OBJECT_SPEAKER && address->mSelector == kAudioDevicePropertyDataSource)) {
		UInt32 wanted;
		bool mode_changed = false;

		if (size != sizeof(UInt32)) {
			return kAudioHardwareBadPropertySizeError;
		}
		wanted = *(const UInt32 *)data;
		if (wanted != SPEAKER_SOURCE_SPEAKER && wanted != SPEAKER_SOURCE_EARPIECE) {
			return kAudioHardwareIllegalOperationError;
		}
		pthread_mutex_lock(&lock);
		__atomic_store_n(&speaker_source, wanted, __ATOMIC_RELEASE);
		mode_changed = sync_voice_mode_locked();
		pthread_mutex_unlock(&lock);
		if (host != NULL) {
			AudioObjectPropertyAddress ctrl_changed = {
				kAudioSelectorControlPropertyCurrentItem, kAudioObjectPropertyScopeGlobal, 0
			};
			AudioObjectPropertyAddress dev_changed = {
				kAudioDevicePropertyDataSource, kAudioObjectPropertyScopeOutput, 0
			};

			host->PropertiesChanged(host, OBJECT_SPEAKER_SOURCE, 1, &ctrl_changed);
			host->PropertiesChanged(host, OBJECT_SPEAKER, 1, &dev_changed);
			if (mode_changed) {
				notify_voice_latency_changed();
			}
		}
		return 0;
	}
	if (address->mSelector == kAudioStreamPropertyIsActive) {
		if (size != sizeof(UInt32)) {
			return kAudioHardwareBadPropertySizeError;
		}
		pthread_mutex_lock(&lock);
		inactive[object] = *(const UInt32 *)data == 0;
		pthread_mutex_unlock(&lock);
		return 0;
	}
	if (address->mSelector == kAudioDevicePropertyNominalSampleRate) {
		return size == sizeof(Float64) && *(const Float64 *)data == REDWOOD_AUDIO_RATE ? 0 : kAudioDeviceUnsupportedFormatError;
	}
	/* a format: the one we have, or nothing */
	if (size != sizeof(AudioStreamBasicDescription)) {
		return kAudioHardwareBadPropertySizeError;
	} else {
		const AudioStreamBasicDescription *wanted = data, format = format_of(object);

		return wanted->mSampleRate == format.mSampleRate && wanted->mFormatID == format.mFormatID &&
		       wanted->mChannelsPerFrame == format.mChannelsPerFrame && wanted->mBitsPerChannel == format.mBitsPerChannel &&
		       (wanted->mFormatFlags & kAudioFormatFlagIsSignedInteger) ? 0 : kAudioDeviceUnsupportedFormatError;
	}
}

/*
 * The microphone (the device "Codec"): /dev/redwood-mic is open while the input runs, and the kernel
 * listens only while it is open. A read gives what has come and never waits; what it does not
 * give is silence. Protected by mic_lock + active reader refcount so stop_io() -> codec_close()
 * drains any concurrent RT codec_read() before closing the fd (zero UAF / EBADF / fd-reuse race).
 */
static void
codec_open(void)
{
	int fd = open("/dev/redwood-mic", O_RDONLY | O_NONBLOCK);
	int old_fd = -1;

	pthread_mutex_lock(&mic_lock);
	if (mic >= 0) {
		__atomic_store_n(&mic_closing, true, __ATOMIC_RELEASE);
		while (mic_active_readers > 0) {
			pthread_cond_wait(&mic_drain_cond, &mic_lock);
		}
		old_fd = mic;
		mic = -1;
	}
	mic = fd;
	__atomic_store_n(&mic_closing, false, __ATOMIC_RELEASE);
	mic_frames = mic_heard = mic_short = 0;
	mic_peak = 0;
	pthread_mutex_unlock(&mic_lock);
	if (old_fd >= 0) {
		close(old_fd);
	}
	say("redwood: audio: the microphone is listened to (/dev/redwood-mic: %s)\n", fd < 0 ? strerror(errno) : "open");
}

static void
codec_close(void)
{
	int fd;
	UInt64 frames, heard, shorts;
	int peak;

	pthread_mutex_lock(&mic_lock);
	__atomic_store_n(&mic_closing, true, __ATOMIC_RELEASE);
	while (mic_active_readers > 0) {
		pthread_cond_wait(&mic_drain_cond, &mic_lock);
	}
	fd = mic;
	mic = -1;
	frames = mic_frames;
	heard = mic_heard;
	shorts = mic_short;
	peak = mic_peak;
	__atomic_store_n(&mic_closing, false, __ATOMIC_RELEASE);
	pthread_mutex_unlock(&mic_lock);

	if (fd >= 0) {
		close(fd);
	}
	say("redwood: audio: the microphone stops: %llu.%02llu s asked for, %llu.%02llu s of it from the kernel (peak %d of 32768), "
	    "%llu reads short\n", frames / REDWOOD_AUDIO_RATE, frames % REDWOOD_AUDIO_RATE * 100 / REDWOOD_AUDIO_RATE,
	    heard / REDWOOD_AUDIO_RATE, heard % REDWOOD_AUDIO_RATE * 100 / REDWOOD_AUDIO_RATE, peak, shorts);
}

static void
codec_read(int16_t *samples, UInt32 frames)
{
	int16_t mono[CODEC_READ_CHUNK];
	UInt32 have = 0;
	int fd = -1;
	int local_peak = 0;
	bool first_samples = false;
	UInt64 frames_before = 0;

	pthread_mutex_lock(&mic_lock);
	if (mic >= 0 && !__atomic_load_n(&mic_closing, __ATOMIC_ACQUIRE)) {
		fd = mic;
		mic_active_readers++;
	}
	pthread_mutex_unlock(&mic_lock);

	if (fd < 0) {
		memset(samples, 0, (size_t)frames * CODEC_INPUT_CHANNELS * sizeof(int16_t));
		return;
	}

	while (have < frames && !__atomic_load_n(&mic_closing, __ATOMIC_ACQUIRE)) {
		UInt32 chunk = frames - have;
		ssize_t got;
		UInt32 n;

		if (chunk > CODEC_READ_CHUNK) {
			chunk = CODEC_READ_CHUNK;
		}
		got = read(fd, mono, (size_t)chunk * sizeof(int16_t));
		if (got <= 0) {
			break;
		}
		n = (UInt32)((size_t)got / sizeof(int16_t));
		if (n == 0) {
			break;
		}
		if (n > chunk) {
			n = chunk;
		}
		for (UInt32 i = 0; i < n; i++) {
			int16_t s = mono[i];
			int v = s < 0 ? -(int)s : (int)s;
			int16_t *dst = samples + (size_t)(have + i) * CODEC_INPUT_CHANNELS;

			local_peak = v > local_peak ? v : local_peak;
			for (UInt32 ch = 0; ch < CODEC_INPUT_CHANNELS; ch++) {
				dst[ch] = s;
			}
		}
		have += n;
		if (n < chunk) {
			break;
		}
	}
	if (have < frames) {
		memset(samples + (size_t)have * CODEC_INPUT_CHANNELS, 0,
		    (size_t)(frames - have) * CODEC_INPUT_CHANNELS * sizeof(int16_t));
	}

	pthread_mutex_lock(&mic_lock);
	if (local_peak > mic_peak) {
		mic_peak = local_peak;
	}
	if (have > 0 && mic_heard == 0) {
		first_samples = true;
		frames_before = mic_frames;
	}
	if (have < frames && mic_heard > 0) {
		mic_short++;
	}
	mic_frames += frames;
	mic_heard += have;
	if (--mic_active_readers == 0 && __atomic_load_n(&mic_closing, __ATOMIC_ACQUIRE)) {
		pthread_cond_broadcast(&mic_drain_cond);
	}
	pthread_mutex_unlock(&mic_lock);

	if (first_samples) {
		say("redwood: audio: the microphone's first samples, %llu.%02llu s after the input started\n",
		    frames_before / REDWOOD_AUDIO_RATE, frames_before % REDWOOD_AUDIO_RATE * 100 / REDWOOD_AUDIO_RATE);
	}
}

static OSStatus
start_io(__unused AudioServerPlugInDriverRef driver, AudioObjectID object, __unused UInt32 client)
{
	struct device *d = device_of(object);
	bool mode_changed = false;

	if (d == NULL || object != d->object) {
		return kAudioHardwareBadObjectError;
	}
	pthread_mutex_lock(&lock);
	if (d->running++ == 0) {
		d->anchor = mach_absolute_time();
		d->periods = 0;
		d->seed++;
		if (d->object == OBJECT_SPEAKER) {
			written = refused = 0;
			say("redwood: audio: playing\n");
		}
		if (d->object == OBJECT_CODEC) {
			codec_open();
		}
		mode_changed = sync_voice_mode_locked();
	}
	pthread_mutex_unlock(&lock);
	if (mode_changed) {
		notify_voice_latency_changed();
	}
	return 0;
}

static OSStatus
stop_io(__unused AudioServerPlugInDriverRef driver, AudioObjectID object, __unused UInt32 client)
{
	struct device *d = device_of(object);
	bool mode_changed = false;

	if (d == NULL || object != d->object) {
		return kAudioHardwareBadObjectError;
	}
	pthread_mutex_lock(&lock);
	if (d->running != 0 && --d->running == 0) {
		if (d->object == OBJECT_CODEC) {
			codec_close();
		} else if (d->object == OBJECT_SPEAKER) {
			say("redwood: audio: stopped after %llu.%02llu s (%llu frames not taken by %s)\n", written / REDWOOD_AUDIO_RATE,
			    written % REDWOOD_AUDIO_RATE * 100 / REDWOOD_AUDIO_RATE, refused, REDWOOD_AUDIO_DEVICE);
		}
		mode_changed = sync_voice_mode_locked();
	}
	pthread_mutex_unlock(&lock);
	if (mode_changed) {
		notify_voice_latency_changed();
	}
	return 0;
}

/* Where the device's clock was last at a multiple of TIMESTAMP_PERIOD frames, and when. */
static OSStatus
get_zero_time_stamp(__unused AudioServerPlugInDriverRef driver, AudioObjectID object, __unused UInt32 client,
    Float64 *sample_time, UInt64 *host_time, UInt64 *seed)
{
	Float64 ticks_per_period = ticks_per_frame * TIMESTAMP_PERIOD;
	UInt64 now = mach_absolute_time();
	struct device *d = device_of(object);

	if (d == NULL) {
		return kAudioHardwareBadObjectError;
	}
	pthread_mutex_lock(&lock);
	if (d->anchor == 0) {
		d->anchor = now;
		d->periods = 0;
		if (d->seed == 0) {
			d->seed = 1;
		}
	} else if (now > d->anchor && ticks_per_period > 0.0) {
		UInt64 elapsed_periods = (UInt64)((Float64)(now - d->anchor) / ticks_per_period);
		if (elapsed_periods > d->periods) {
			d->periods = elapsed_periods;
		}
	}
	*sample_time = (Float64)d->periods * TIMESTAMP_PERIOD;
	*host_time = d->anchor + (UInt64)((Float64)d->periods * ticks_per_period);
	*seed = d->seed ? d->seed : 1;
	pthread_mutex_unlock(&lock);
	return 0;
}

static OSStatus
will_do_io_operation(__unused AudioServerPlugInDriverRef driver, __unused AudioObjectID object, __unused UInt32 client,
    UInt32 operation, Boolean *will_do, Boolean *in_place)
{
	*will_do = operation == kAudioServerPlugInIOOperationReadInput || operation == kAudioServerPlugInIOOperationWriteMix;
	*in_place = true;
	return 0;
}

static OSStatus
begin_end_io_operation(__unused AudioServerPlugInDriverRef driver, __unused AudioObjectID object, __unused UInt32 client,
    __unused UInt32 operation, __unused UInt32 frames, __unused const AudioServerPlugInIOCycleInfo *cycle)
{
	return 0;
}

/*
 * What iOS plays on the actuator -- the haptics: the system's feedbacks and the ringer's vibration,
 * CoreHaptics' patterns, UIKit's feedbacks, as waveforms of one channel -- goes to the kernel's motor
 * driver (/dev/redwood-haptic, bsd/dev/redwood_haptic.c, haptic=5), which plays Android's own
 * waveforms on the phone's motor by it. (iOS plays on this device at all only because the device
 * tree says the phone's haptics are "closed-loop": see mkidentity.py.) Said the first times, with
 * how loud.
 */
static int haptic = -1;          /* the motor driver; -2: not there (the kernel runs without haptic=5) */
static unsigned haptic_said;

static void
actuator_write(const int16_t *samples, UInt32 frames)
{
	int peak = 0;

	for (UInt32 i = 0; i < frames; i++) {
		int v = samples[i] < 0 ? -samples[i] : samples[i];

		peak = v > peak ? v : peak;
	}
	if (haptic == -1) {
		haptic = open("/dev/redwood-haptic", O_WRONLY | O_NONBLOCK);
		haptic = haptic >= 0 ? haptic : -2;
	}
	if (haptic >= 0) {
		(void)write(haptic, samples, (size_t)frames * 2);
	}
	if (peak > 0 && haptic_said < 12) {
		haptic_said++;
		say("redwood: audio: the actuator plays: %u frames, peak %d of 32768%s\n", (unsigned)frames, peak,
		    haptic >= 0 ? "" : " (no /dev/redwood-haptic: not felt)");
	}
}

static OSStatus
do_io_operation(__unused AudioServerPlugInDriverRef driver, __unused AudioObjectID object, AudioObjectID stream,
    __unused UInt32 client, UInt32 operation, UInt32 frames, __unused const AudioServerPlugInIOCycleInfo *cycle, void *buffer,
    __unused void *secondary)
{
	const struct device *d = device_of(stream);

	if (d == NULL) {
		return kAudioHardwareBadObjectError;
	}
	if (operation == kAudioServerPlugInIOOperationReadInput && stream == OBJECT_CODEC_INPUT) {
		codec_read(buffer, frames);
	} else if (operation == kAudioServerPlugInIOOperationReadInput) {
		/* the speaker's and Hawking's inputs: silence */
		memset(buffer, 0, (size_t)frames * 2 * d->input_channels);
	} else if (operation == kAudioServerPlugInIOOperationWriteMix && stream == OBJECT_ACTUATOR_OUTPUT) {
		actuator_write(buffer, frames);
	} else if (operation == kAudioServerPlugInIOOperationWriteMix && stream == d->output) {
		/* the kernel takes it all or leaves it: this thread must not wait */
		if (sink < 0 || write(sink, buffer, (size_t)frames * REDWOOD_AUDIO_FRAME) < 0) {
			refused += frames;
		}
		written += frames;
	}
	return 0;
}

static AudioServerPlugInDriverInterface interface = {
	NULL, query_interface, add_ref, release, initialize, create_device, destroy_device, device_client, device_client,
	configuration_change, configuration_change, has_property, is_property_settable, get_property_data_size,
	get_property_data, set_property_data, start_io, stop_io, get_zero_time_stamp, will_do_io_operation,
	begin_end_io_operation, do_io_operation, begin_end_io_operation,
};
static AudioServerPlugInDriverInterface *driver = &interface;

/* The factory named in the bundle's Info.plist. */
void *
RedwoodAudio_Create(__unused CFAllocatorRef allocator, CFUUIDRef type)
{
	return CFEqual(type, kAudioServerPlugInTypeUUID) ? &driver : NULL;
}

#ifdef HAKIOS_AUDIO_PLUGIN_HOST_TEST
AudioServerPlugInDriverRef redwood_audio_test_driver(void);
void redwood_audio_test_reset(void);

AudioServerPlugInDriverRef
redwood_audio_test_driver(void)
{
	return &driver;
}

void
redwood_audio_test_reset(void)
{
	pthread_mutex_lock(&lock);
	for (unsigned i = 0; i < DEVICES; i++) {
		devices[i].running = 0;
		devices[i].anchor = 0;
		devices[i].periods = 0;
		devices[i].seed = 0;
	}
	if (sink >= 0) {
		close(sink);
		sink = -1;
	}
	__atomic_store_n(&speaker_source, SPEAKER_SOURCE_SPEAKER, __ATOMIC_RELEASE);
	__atomic_store_n(&voice_mode, REDWOOD_AUDIO_VOICE_NORMAL, __ATOMIC_RELEASE);
	kernel_voice_mode = REDWOOD_AUDIO_VOICE_NORMAL;
	volume = 1.0f;
	written = refused = 0;
	unknown_count = 0;
	pthread_mutex_unlock(&lock);
	codec_close();
}
#endif
