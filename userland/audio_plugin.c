/*
 * RedwoodAudio.driver: the output, input, haptic, and voice-processing audio devices of iOS.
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
 * Control Center that go with it. So this presents five devices under those names:
 *
 *   "Speaker"   a stereo output whose samples are written to /dev/redwood-audio, where the
 *               kernel takes them to whatever can play them (see sys/redwood_audio.h), and a
 *               stereo input that delivers aligned post-guard playback reference samples via
 *               REDWOOD_AUDIO_READ_REF for CoreAudio VPIO acoustic echo cancellation
 *   "Hawking"   one silent input and nothing else. The virtual audio device will not build the
 *               speaker route without a second virtual device of its own (its type 'vhaw', a
 *               mandatory companion of the default one in the iPhone X's routing tables) whose
 *               only port is this input; without it everything stays on the null port.
 *   "Actuator"  one output of one channel: the iPhone's Taptic Engine, on which iOS plays its
 *               haptics as waveforms (through the chain 'd22_actuator_general'); its samples go to
 *               the kernel's motor driver, /dev/redwood-haptic (see actuator_write())
 *   "Codec"     one input of four channels supporting dynamic built-in mic source selection:
 *                 - 'imic' (Default iOS Built-In Mic -> kernel calibrated default AMIC3 on NX789J,
 *                   1ch mono replicated across all 4 slots for AID8021 + BuiltInMicSelection=1;
 *                   defers primary_amic=0 so dadamic_amic=1..5 boot-arg overrides remain respected)
 *                 - 'tmic' (Top AMIC3, 1ch mono replicated across all 4 slots)
 *                 - 'ster' (Top+Bottom AMIC3+AMIC1, 2ch stereo interleaved mapped to [L, R, L, R])
 *               The kernel listens only while /dev/redwood-mic is open (held warm during DTX).
 *   "Receiver"  dedicated earpiece device matched by VirtualAudio Device_Receiver_Aspen (Built-In
 *               Receiver), mutually exclusive with "Speaker" on /dev/redwood-audio. StartIO auto-
 *               switches kernel voice_mode=EARPIECE + route=RECEIVER (top AW88261 0x34 profile=10
 *               RCV_MODE=1 -13.5 dB, bottom 0x35 OFF) and mono-mirrors audio to slot 1 so mono/L-only
 *               voice streams always reach the top earpiece transducer, with aligned VPIO reference
 *               loopback on OBJECT_RECEIVER_INPUT.
 *
 * CoreAudio's own null device ("Null_Device", described in the framework's Info.plist, playing
 * into nowhere) stays as it is: it is the only device the virtual audio device takes while it
 * starts, and ours are taken a moment later, when it says it allows all devices.
 *
 * The device has no clock but the system's: it claims to play exactly REDWOOD_AUDIO_RATE frames
 * a second of mach_absolute_time(), and the HAL's I/O thread paces itself by that.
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
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "redwood_audio.h"
#else
#include <math.h>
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
#ifndef REDWOOD_AUDIO_ROUTE_SPEAKER
#define REDWOOD_AUDIO_ROUTE_SPEAKER     0u
#define REDWOOD_AUDIO_ROUTE_RECEIVER    1u
#define REDWOOD_AUDIO_ROUTE_BT_A2DP     2u
#define REDWOOD_AUDIO_ROUTE_BT_HFP      3u
#define REDWOOD_AUDIO_ROUTE_USBC        4u
#define REDWOOD_AUDIO_ROUTE_MAX         REDWOOD_AUDIO_ROUTE_USBC
#endif
#ifndef REDWOOD_AUDIO_SET_ROUTE
#define REDWOOD_AUDIO_SET_ROUTE         _IOW('r', 7, uint32_t)
#endif
#ifndef REDWOOD_AUDIO_GET_ROUTE
#define REDWOOD_AUDIO_GET_ROUTE         _IOR('r', 8, uint32_t)
#endif
#ifndef REDWOOD_MIC_MODE_MONO
#define REDWOOD_MIC_MODE_MONO           0u
#define REDWOOD_MIC_MODE_STEREO         1u
#define REDWOOD_MIC_MODE_DUAL_BEAM      2u
struct redwood_mic_config {
	uint32_t mode;
	uint32_t channels;
	uint32_t primary_amic;
	uint32_t secondary_amic;
	uint32_t aec_enable;
	uint32_t reserved;
};
#define REDWOOD_AUDIO_SET_MIC_CONFIG    _IOW('r', 9, struct redwood_mic_config)
#define REDWOOD_AUDIO_GET_MIC_CONFIG    _IOR('r', 10, struct redwood_mic_config)
#endif
#ifndef REDWOOD_AUDIO_REF_MAX_FRAMES
#define REDWOOD_AUDIO_REF_MAX_FRAMES    480u
struct redwood_audio_ref_chunk {
	uint32_t frames_req;
	uint32_t frames_got;
	uint32_t route;
	uint32_t active;
	int16_t  samples[REDWOOD_AUDIO_REF_MAX_FRAMES];
};
#define REDWOOD_AUDIO_READ_REF          _IOWR('r', 11, struct redwood_audio_ref_chunk)
#endif
#ifndef REDWOOD_MIC_GET_CLOCK
struct redwood_mic_clock {
	uint64_t written_frames;
	uint64_t read_frames;
	uint64_t dma_host_time;
	uint32_t target_keep;
	uint32_t sample_rate;
	uint32_t ring_frames;
	uint32_t primed;
};
#define REDWOOD_MIC_GET_CLOCK           _IOR('r', 16, struct redwood_mic_clock)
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
	OBJECT_CODEC_SOURCE,            /* the codec input's data source control: Bottom/Top/Stereo mics */
	OBJECT_SPEAKER_SOURCE,          /* the speaker output's data source control: Speaker ('spkr') / Receiver ('earp') */
	/* Dedicated VirtualAudio Receiver HAL device (UID "Receiver" -> Device_Receiver_Aspen -> Built-In Receiver) */
	OBJECT_RECEIVER, OBJECT_RECEIVER_OUTPUT, OBJECT_RECEIVER_INPUT,
	OBJECT_RECEIVER_VOLUME,         /* the receiver output's volume control (bounded by AW88261 profile=10 -13.5 dB) */
	OBJECT_LAST = OBJECT_RECEIVER_VOLUME
};

enum {
	DEV_IDX_SPEAKER  = 0,
	DEV_IDX_HAWKING  = 1,
	DEV_IDX_ACTUATOR = 2,
	DEV_IDX_CODEC    = 3,
	DEV_IDX_RECEIVER = 4,
};

#define VOLUME_RANGE_DB          48.0   /* speaker attenuation span below kernel cap */
/*
 * VirtualAudio Device_Receiver_Aspen maps Built-In Receiver ('prec') to output element 3
 * (Headphones/TTY=1, LineOut=2, Receiver=3, Speaker=4, HAC=5) with a -36..0 dB curve.
 * Reporting element 3 allows CoreAudio HALS_Device to match ('vdb#'/'vold', 'outp', 3)
 * so OutputVolumeControl_HAL_Common sets mHasHardwareVolumeControl=1 and forwards live
 * call Vol+/Vol- changes to OBJECT_RECEIVER_VOLUME instead of silently dropping them.
 */
#define RECEIVER_VOLUME_RANGE_DB 36.0   /* receiver attenuation span below AW88261 profile=10 cap */
#define RECEIVER_VOLUME_ELEMENT  3u     /* Built-In Receiver ('prec') element in VirtualAudio */

struct device {
	AudioObjectID object;
	CFStringRef uid;                /* the name the virtual audio device knows it by */
	AudioObjectID output, input;    /* its streams; 0 = none */
	UInt32 output_channels, input_channels;
	/* its clock, running while anybody does I/O */
	unsigned running;               /* how many clients have started I/O */
	UInt64 anchor;                  /* mach_absolute_time() when the first of them did */
	UInt64 last_host;               /* monotonic host_time at the end of `periods' (PLL-trimmed) */
	UInt64 periods;                 /* whole timestamp periods since */
	UInt64 seed;                    /* clock epoch: incremented each time I/O restarts */
	Float64 pll_int_ppm;            /* PI integral rate trim (+-100 ppm max) */
	Float64 pll_trim_ppm;           /* current applied rate trim (+-100 ppm max) */
	Float64 period_ticks_frac;      /* sub-tick fractional carry for zero rounding drift */
};

#define CODEC_INPUT_CHANNELS    4       /* matches AID8021 4-mic VAD graphs under ProductIDOverride=9 */
#define CODEC_READ_SAMPLES      1024    /* stack-bounded PCM buffer (2 KiB: 1024 mono or 512 stereo frames) */
/*
 * Accurate /dev/redwood-mic input pipeline latency for Camera.app A/V PTS synchronization:
 * hakios_dada_audio.c holds MRING_KEEP (1920 frames = 40 ms) plus one 10 ms ADSP capture period
 * (480 frames), so reporting 2400 frames (50 ms) total normal input latency + 480 frames (10 ms)
 * safety offset lets CoreAudio/AVAssetWriter align microphone PCM precisely with CSID video PTS.
 */
#define CODEC_INPUT_LATENCY     2400    /* 50 ms @ 48 kHz (MRING_KEEP 1920 + DSP period 480) */
#define CODEC_INPUT_SAFETY      480     /* 10 ms @ 48 kHz (one DSP DMA period) */

static struct device devices[] = {
	{ .object = OBJECT_SPEAKER, .uid = CFSTR("Speaker"), .output = OBJECT_SPEAKER_OUTPUT, .input = OBJECT_SPEAKER_INPUT,
	  .output_channels = REDWOOD_AUDIO_CHANNELS, .input_channels = 2 },
	{ .object = OBJECT_HAWKING, .uid = CFSTR("Hawking"), .input = OBJECT_HAWKING_INPUT, .input_channels = 1 },
	{ .object = OBJECT_ACTUATOR, .uid = CFSTR("Actuator"), .output = OBJECT_ACTUATOR_OUTPUT, .output_channels = 1 },
	{ .object = OBJECT_CODEC, .uid = CFSTR("Codec"), .input = OBJECT_CODEC_INPUT, .input_channels = CODEC_INPUT_CHANNELS },
	{ .object = OBJECT_RECEIVER, .uid = CFSTR("Receiver"), .output = OBJECT_RECEIVER_OUTPUT, .input = OBJECT_RECEIVER_INPUT,
	  .output_channels = REDWOOD_AUDIO_CHANNELS, .input_channels = 2 },
};
#define DEVICES                 (sizeof(devices) / sizeof(devices[0]))
_Static_assert(sizeof(devices) / sizeof(devices[0]) <= 8, "devices[] exceeds struct value.u.words[8]");

#define TRANSPORT_BUILT_IN      'bltn'
/*
 * Built-in microphone data sources recognized by VirtualAudio:
 *   'imic' = Bottom internal microphone (AMIC1, mono 1ch default for zero regression)
 *   'tmic' = Top internal microphone (AMIC3, mono 1ch for camera / far-field voice)
 *   'ster' = Dual-mic Stereo (Bottom AMIC1 in ch0/ch2 + Top AMIC3 in ch1/ch3 for video & Voice Memos)
 */
#define MIC_SOURCE_BOTTOM       'imic'
#define MIC_SOURCE_TOP          'tmic'
#define MIC_SOURCE_STEREO       'ster'
#define SPEAKER_SOURCE_SPEAKER  'spkr'
#define SPEAKER_SOURCE_EARPIECE 'earp'
#define MANUFACTURER            CFSTR("redwood")
/*
 * Clock anchor period (frames) & real pipeline latency reported to CoreAudio/audiomxd/VPIO:
 *   - TIMESTAMP_PERIOD = 1920 frames (40 ms, down from 16384 / 341 ms): exact multiple of 10 ms/20 ms
 *     VoLTE/VPIO quanta while still >= 1024 frames for normal media playback IO buffers.
 *   - Voice mode total loopback = 3360 (Speaker out: 1440 dev + 1920 stream = 70 ms matching 40 ms
 *     VOICE_RING_PREFILL + 30 ms steady DSP queue) + 1440 (Codec in: 960 dev + 480 stream = 30 ms
 *     matching 20 ms VOICE_MRING_KEEP + 10 ms capture) = 4800 frames (100 ms, fits VPIO AEC ~200 ms).
 */
#define TIMESTAMP_PERIOD        1920
/*
 * Wave-92 VPVX Mic_Ref_Sync_Node silicon-bracketed causal sweet spot:
 * CoreAudio VPVX computes Mic_Ref_Sync_Node time_delta = LATENCY_SPK_DEV_NORMAL - 576 BEFORE
 * StartIO() (while voice_mode==NORMAL) and matches Ref/Mic by mSampleTime (which already reflects
 * 2*SafetyOffset = 20 ms HAL separation -> effective mSampleTime_mic - mSampleTime_ref ~= 55..65 ms).
 * Silicon A/B proved 2400u (time_delta=38 ms) is strictly causal (50.5 dB speech / 53 dB click ERLE)
 * whereas 4560u (time_delta=83 ms) became non-causal (-0.5 dB click leak). 2640u (55 ms) yields
 * time_delta = 2064 (43.0 ms) -> +12..+22 ms causal lead right inside Mic1LECV5's 40 ms fast window.
 */
#define LATENCY_SPK_DEV_NORMAL  2640u   /* 55 ms -> VPVX time_delta=2064 (43 ms) causal sweet spot */
#define LATENCY_SPK_STR_NORMAL  960u    /* 20 ms prefill/DAC */
#define LATENCY_SPK_DEV_VOICE   1440u   /* 30 ms (2 * 20 ms voice IN_FLIGHT steady) */
#define LATENCY_SPK_STR_VOICE   1920u   /* 40 ms voice prefill -> 70 ms total output (zero-underrun) */
#define LATENCY_MIC_DEV_NORMAL  1920u   /* 40 ms normal MRING_KEEP */
#define LATENCY_MIC_STR_NORMAL  480u    /* 10 ms ADSP capture period -> 2400 (CODEC_INPUT_LATENCY = 50 ms) */
#define LATENCY_MIC_DEV_VOICE   960u    /* 20 ms voice MRING_KEEP (1 full ADSP capture period) */
#define LATENCY_MIC_STR_VOICE   480u    /* 10 ms capture -> 30 ms total input (100 ms loopback) */
#define SAFETY_OFFSET_NORMAL    ((UInt32)CODEC_INPUT_SAFETY) /* 480u = 10 ms */
#define SAFETY_OFFSET_VOICE     480u    /* 10 ms */
#define LATENCY_ACTUATOR_DEV    480u    /* 10 ms */
#define SAFETY_OFFSET_ACTUATOR  240u    /* 5 ms */

static AudioServerPlugInHostRef host;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int sink = -1;                   /* /dev/redwood-audio */
static Float64 ticks_per_frame;
static UInt64 written, refused;         /* frames since the speaker's I/O started */
static Boolean inactive[OBJECT_LAST + 1];       /* streams the HAL has switched off */
static Float32 speaker_volume = 1.0f;   /* speaker media/ringer/speakerphone volume, 0 to 1 */
static Float32 receiver_volume = 1.0f;  /* built-in receiver earpiece call volume, 0 to 1 */
static AudioObjectID kernel_volume_owner; /* last volume control pushed to /dev/redwood-audio */
static UInt32 speaker_source = SPEAKER_SOURCE_SPEAKER;  /* default 'spkr' (0 regression for media) */
static UInt32 codec_source = MIC_SOURCE_BOTTOM;         /* default 'imic' (Bottom AMIC1 mono) */
static uint32_t codec_hw_channels = 1u;                 /* 1 = mono, 2 = stereo Bottom+Top */
static uint32_t voice_mode = REDWOOD_AUDIO_VOICE_NORMAL;
static uint32_t kernel_voice_mode = REDWOOD_AUDIO_VOICE_NORMAL;
static uint32_t kernel_audio_route = REDWOOD_AUDIO_ROUTE_SPEAKER;
/* Atomic mirror of devices[DEV_IDX_RECEIVER].running > 0 for lock-free RT WriteMix mutual exclusion */
static volatile uint32_t receiver_io_active = 0u;
/*
 * Opt-in gate for kernel 64-tap Q15 NLMS AEC (Plan C / P1-1): default OFF (0) because 64 taps
 * cover only 1.33 ms @ 48 kHz vs 40-60 ms real acoustic loopback and fight iOS native VPIO
 * (which already receives aligned post-guard reference via REDWOOD_AUDIO_READ_REF).
 */
static volatile uint32_t kernel_aec_opt_in = 0u;

/* Live Bluetooth A2DP/HFP & USB-C audio transport state polled (throttled <= 10 Hz steady, 25 Hz reconnect) */
static bool bt_hfp_active_cached;
static bool bt_a2dp_active_cached;
static bool bt_acl_present_cached;
static bool usbc_audio_present_cached;
static uint32_t bt_a2dp_codec_cached;
static uint32_t bt_hfp_codec_cached;
static uint32_t bt_hfp_drop_cnt;
static uint32_t bt_a2dp_drop_cnt;
static uint32_t bt_last_acl_tx_cached;
static uint32_t bt_last_a2dp_tx_cached;
static bool bt_route_resync_needed;
static UInt64 bt_poll_last_ticks;
#define BT_LINK_EXIT_DEBOUNCE_TICKS     3u

/*
 * Wave-20 adaptive BT route poll cadence (frames @ 48 kHz):
 *   - 1920 frames (40 ms = 1 TIMESTAMP_PERIOD) when a BT headset ACL just connected before A2DP/HFP
 *     starts or while exit debounce is counting down, cutting reconnect route-switch latency 2.5x.
 *   - 4800 frames (100 ms) in steady-state local playback or established BT streaming.
 */
static inline uint32_t
redwood_audio_bt_poll_frames(bool acl_connected, bool bt_audio_active, bool debouncing)
{
	return ((acl_connected && !bt_audio_active) || debouncing) ? 1920u : 4800u;
}

/*
 * Lock-free user-space de-pop crossfade ramp (480 samples = 10 ms @ 48 kHz) for OBJECT_SPEAKER_OUTPUT:
 *   - Control thread updates spk_ramp_want_open / spk_ramp_reset_in atomically.
 *   - RT I/O thread exclusively mutates spk_ramp_mode / spk_ramp_gain_q15 with ZERO lock contention.
 *   - Steady-state OPEN path performs zero-copy direct write() to /dev/redwood-audio.
 */
#define PLUGIN_DEPOP_FRAMES             480u
#define PLUGIN_DEPOP_Q15_ONE            32768u
#define PLUGIN_DEPOP_STEP_Q15           ((PLUGIN_DEPOP_Q15_ONE + PLUGIN_DEPOP_FRAMES - 1u) / PLUGIN_DEPOP_FRAMES)
#define PLUGIN_DEPOP_SILENT             0u
#define PLUGIN_DEPOP_FADING_IN          1u
#define PLUGIN_DEPOP_OPEN               2u
#define PLUGIN_DEPOP_FADING_OUT         3u

static volatile uint32_t spk_ramp_want_open = 1u;
static volatile uint32_t spk_ramp_reset_in = 0u;
static volatile uint32_t spk_ramp_crossfade = 0u;
static uint32_t spk_ramp_mode = PLUGIN_DEPOP_OPEN;
static bool spk_ramp_pending_fadein = false;
static volatile uint32_t spk_ramp_gain_q15 = PLUGIN_DEPOP_Q15_ONE;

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

/* Deterministic 5-way dynamic audio route resolution priority: BT_HFP > USBC > BT_A2DP > RECEIVER > SPEAKER. */
uint32_t redwood_audio_resolve_route(bool bt_hfp_active, bool bt_a2dp_active, bool usbc_connected, UInt32 spk_src);

uint32_t
redwood_audio_resolve_route(bool bt_hfp_active, bool bt_a2dp_active, bool usbc_connected, UInt32 spk_src)
{
	if (bt_hfp_active) {
		return REDWOOD_AUDIO_ROUTE_BT_HFP;
	}
	if (usbc_connected) {
		return REDWOOD_AUDIO_ROUTE_USBC;
	}
	if (bt_a2dp_active) {
		return REDWOOD_AUDIO_ROUTE_BT_A2DP;
	}
	if (spk_src == SPEAKER_SOURCE_EARPIECE) {
		return REDWOOD_AUDIO_ROUTE_RECEIVER;
	}
	return REDWOOD_AUDIO_ROUTE_SPEAKER;
}

static bool
usbc_audio_present(void)
{
	return access("/dev/redwood-usbaudio", F_OK) == 0;
}

static uint32_t
parse_kv_u32_local(const char *s, const char *key)
{
	size_t klen;
	const char *p;

	if (s == NULL || key == NULL) {
		return 0u;
	}
	klen = strlen(key);
	p = s;
	while ((p = strstr(p, key)) != NULL) {
		if (p == s || p[-1] == ' ' || p[-1] == '\t') {
			const char *q = p + klen;
			uint32_t v = 0u;

			while (*q >= '0' && *q <= '9') {
				v = v * 10u + (uint32_t)(*q - '0');
				q++;
			}
			return v;
		}
		p += klen;
	}
	return 0u;
}

/* Throttled non-blocking poll of kernel BT A2DP/HFP link state (called with lock held). */
static void
poll_bt_audio_link_locked(bool force)
{
	char buf[256];
	size_t len = sizeof(buf) - 1u;
	UInt64 now = mach_absolute_time();
	uint32_t poll_frames = redwood_audio_bt_poll_frames(bt_acl_present_cached,
	    bt_hfp_active_cached || bt_a2dp_active_cached,
	    bt_hfp_drop_cnt > 0u || bt_a2dp_drop_cnt > 0u);
	UInt64 min_interval = (ticks_per_frame > 0.0) ? (UInt64)(ticks_per_frame * (Float64)poll_frames) : 0ULL;

	if (!force && bt_poll_last_ticks != 0 && now >= bt_poll_last_ticks &&
	    (now - bt_poll_last_ticks) < min_interval) {
		return;
	}
	bt_poll_last_ticks = now;
	usbc_audio_present_cached = usbc_audio_present();
	if (sysctlbyname("hw.nx789j_bt_audio_link", buf, &len, NULL, 0) != 0) {
		bt_hfp_active_cached = false;
		bt_a2dp_active_cached = false;
		bt_acl_present_cached = false;
		bt_a2dp_codec_cached = 0u;
		bt_hfp_codec_cached = 0u;
		bt_hfp_drop_cnt = 0u;
		bt_a2dp_drop_cnt = 0u;
		bt_last_acl_tx_cached = 0u;
		bt_last_a2dp_tx_cached = 0u;
		bt_route_resync_needed = false;
		return;
	}
	buf[len < sizeof(buf) ? len : sizeof(buf) - 1u] = '\0';
	uint32_t srv = parse_kv_u32_local(buf, "srv=");
	uint32_t acl = parse_kv_u32_local(buf, "acl=");
	uint32_t sco = parse_kv_u32_local(buf, "sco=");
	uint32_t a2dp = parse_kv_u32_local(buf, "a2dp=");
	uint32_t acl_tx = parse_kv_u32_local(buf, "acl_tx=");
	uint32_t a2dp_tx = parse_kv_u32_local(buf, "a2dp_tx=");
	bool prev_acl = bt_acl_present_cached;
	bool cur_acl = (srv != 0u && acl > 0u);
	bool raw_hfp = (srv != 0u && sco > 0u);
	bool raw_a2dp = (srv != 0u && a2dp != 0u);
	if (cur_acl && (!prev_acl || acl_tx < bt_last_acl_tx_cached || a2dp_tx < bt_last_a2dp_tx_cached)) {
		/* Wave-20: BT link reconnected or controller reset; force idempotent route resync */
		bt_route_resync_needed = true;
	}
	bt_acl_present_cached = cur_acl;
	bt_last_acl_tx_cached = acl_tx;
	bt_last_a2dp_tx_cached = a2dp_tx;
	/*
	 * Wave 18: When H4BC bluetoothd stops stack (BT OFF) or all BT ACL/SCO/A2DP links drop
	 * to 0, recover local speaker/receiver immediately (0-tick) without 300 ms debounce lag.
	 * Keep the 3-tick (~300 ms) anti-pop debounce when ACL remains connected (acl > 0) during
	 * brief track-change / codec-reconfig A2DP/SCO silences.
	 */
	bool link_gone = (srv == 0u) || (acl == 0u && sco == 0u && a2dp == 0u);
	if (force || link_gone) {
		bt_hfp_active_cached = raw_hfp;
		bt_a2dp_active_cached = raw_a2dp;
		bt_hfp_drop_cnt = 0u;
		bt_a2dp_drop_cnt = 0u;
	} else {
		/* Immediate entry on rising edge; 3-tick (~300 ms) debounce on background drop to avoid pops. */
		if (raw_hfp) {
			bt_hfp_active_cached = true;
			bt_hfp_drop_cnt = 0u;
		} else if (bt_hfp_active_cached) {
			if (++bt_hfp_drop_cnt >= BT_LINK_EXIT_DEBOUNCE_TICKS) {
				bt_hfp_active_cached = false;
				bt_hfp_drop_cnt = 0u;
			}
		}
		if (raw_a2dp) {
			bt_a2dp_active_cached = true;
			bt_a2dp_drop_cnt = 0u;
		} else if (bt_a2dp_active_cached) {
			if (++bt_a2dp_drop_cnt >= BT_LINK_EXIT_DEBOUNCE_TICKS) {
				bt_a2dp_active_cached = false;
				bt_a2dp_drop_cnt = 0u;
			}
		}
	}
	bt_a2dp_codec_cached = bt_a2dp_active_cached ? parse_kv_u32_local(buf, "a2dp_codec=") : 0u;
	bt_hfp_codec_cached = bt_hfp_active_cached ? parse_kv_u32_local(buf, "hfp_codec=") : 0u;
}

/* Per-device volume control scale: straight line of decibels over each device's range. */
static Float64
volume_range_db_for(AudioObjectID object)
{
	return object == OBJECT_RECEIVER_VOLUME ? RECEIVER_VOLUME_RANGE_DB : VOLUME_RANGE_DB;
}

static Float32
scalar_to_db_for(AudioObjectID object, Float32 scalar)
{
	Float64 range = volume_range_db_for(object);

	scalar = scalar < 0 ? 0 : scalar > 1 ? 1 : scalar;
	return (Float32)(-range * (1.0 - scalar));
}

static Float32
db_to_scalar_for(AudioObjectID object, Float32 db)
{
	Float64 range = volume_range_db_for(object);
	Float32 scalar = (Float32)(1.0 + db / range);

	return scalar < 0 ? 0 : scalar > 1 ? 1 : scalar;
}

/* Push the selected device's volume to the kernel. With the lock held. */
static void
volume_to_kernel_locked(AudioObjectID vol_obj)
{
	bool is_rcv = (vol_obj == OBJECT_RECEIVER_VOLUME);
	Float32 scalar = is_rcv ? receiver_volume : speaker_volume;
	Float32 db = scalar_to_db_for(vol_obj, scalar);
	struct redwood_audio_volume v = { (uint32_t)lround(-db * 8.0), scalar <= 0.0f };

	if (sink < 0 || ioctl(sink, REDWOOD_AUDIO_SET_VOLUME, &v) < 0) {
		say("redwood: audio: the %s volume %.3f could not be given to the kernel (%s)\n",
		    is_rcv ? "receiver" : "speaker", scalar, strerror(errno));
		return;
	}
	kernel_volume_owner = vol_obj;
	say("redwood: audio: the %s volume is %.3f: %s%.1f dB under the loudest\n",
	    is_rcv ? "receiver" : "speaker", scalar, v.muted ? "silence, " : "", v.below / 8.0);
}

static UInt32
effective_speaker_source_locked(void)
{
	if (devices[DEV_IDX_RECEIVER].running > 0) {
		return SPEAKER_SOURCE_EARPIECE;
	}
	return __atomic_load_n(&speaker_source, __ATOMIC_ACQUIRE);
}

static bool
receiver_route_is_active_locked(void)
{
	return devices[DEV_IDX_RECEIVER].running > 0 ||
	    kernel_audio_route == REDWOOD_AUDIO_ROUTE_RECEIVER ||
	    effective_speaker_source_locked() == SPEAKER_SOURCE_EARPIECE;
}

static uint32_t
compute_voice_mode_locked(void)
{
	if (effective_speaker_source_locked() == SPEAKER_SOURCE_EARPIECE) {
		return REDWOOD_AUDIO_VOICE_EARPIECE;
	}
	/* Full-duplex Speaker + Codec active concurrently -> VoLTE/VoNR speakerphone low-latency mode */
	if (devices[DEV_IDX_SPEAKER].running > 0 && devices[DEV_IDX_CODEC].running > 0) {
		return REDWOOD_AUDIO_VOICE_SPEAKER;
	}
	return REDWOOD_AUDIO_VOICE_NORMAL;
}

static int
mic_fd_ioctl(unsigned long req, void *arg)
{
	int fd = -1;
	int rc = -1;

	pthread_mutex_lock(&mic_lock);
	if (mic >= 0 && !__atomic_load_n(&mic_closing, __ATOMIC_ACQUIRE)) {
		fd = mic;
		mic_active_readers++;
	}
	pthread_mutex_unlock(&mic_lock);
	if (fd >= 0) {
		rc = ioctl(fd, req, arg);
		pthread_mutex_lock(&mic_lock);
		if (--mic_active_readers == 0 && __atomic_load_n(&mic_closing, __ATOMIC_ACQUIRE)) {
			pthread_cond_broadcast(&mic_drain_cond);
		}
		pthread_mutex_unlock(&mic_lock);
	}
	return rc;
}

static void
voice_mode_to_kernel(uint32_t mode)
{
	int m = (int)mode;

	if (sink >= 0 && ioctl(sink, REDWOOD_AUDIO_SET_VOICE_MODE, &mode) == 0) {
		say("redwood: audio: voice_mode -> %u (via %s ioctl)\n", mode, REDWOOD_AUDIO_DEVICE);
		return;
	}
	if (sysctlbyname("hw.nx789j_voice_mode", NULL, NULL, &m, sizeof(m)) == 0) {
		say("redwood: audio: voice_mode -> %u (via hw.nx789j_voice_mode)\n", mode);
		return;
	}
	if (mic_fd_ioctl(REDWOOD_AUDIO_SET_VOICE_MODE, &mode) == 0) {
		say("redwood: audio: voice_mode -> %u (via /dev/redwood-mic ioctl)\n", mode);
		return;
	}
	say("redwood: audio: voice_mode %u could not be given to the kernel (%s)\n", mode, strerror(errno));
}

static bool
audio_route_to_kernel(uint32_t route)
{
	int r = (int)route;

	if (sink >= 0 && ioctl(sink, REDWOOD_AUDIO_SET_ROUTE, &route) == 0) {
		say("redwood: audio: audio_route -> %u (via %s ioctl)\n", route, REDWOOD_AUDIO_DEVICE);
		return true;
	}
	if (sysctlbyname("hw.nx789j_audio_route", NULL, NULL, &r, sizeof(r)) == 0) {
		say("redwood: audio: audio_route -> %u (via hw.nx789j_audio_route)\n", route);
		return true;
	}
	return mic_fd_ioctl(REDWOOD_AUDIO_SET_ROUTE, &route) == 0;
}

static void
mic_config_for_source(UInt32 src, uint32_t vmode, uint32_t route, struct redwood_mic_config *mc)
{
	bool local_route = (route == REDWOOD_AUDIO_ROUTE_SPEAKER || route == REDWOOD_AUDIO_ROUTE_RECEIVER);

	memset(mc, 0, sizeof(*mc));
	if (src == MIC_SOURCE_STEREO) {
		mc->mode = REDWOOD_MIC_MODE_STEREO;
		mc->channels = 2u;
		mc->primary_amic = 3u;
		mc->secondary_amic = 1u;
	} else if (src == MIC_SOURCE_TOP) {
		mc->mode = REDWOOD_MIC_MODE_MONO;
		mc->channels = 1u;
		mc->primary_amic = 3u;
		mc->secondary_amic = 1u;
	} else {
		/*
		 * Default iOS Built-In Microphone ('imic'): leave primary/secondary AMIC as 0 so the
		 * kernel applies its calibrated board default (NX789J AMIC3/AMIC1) and respects any
		 * dadamic_amic=1..5 boot-arg override without userland clobbering it back to AMIC1.
		 */
		mc->mode = REDWOOD_MIC_MODE_MONO;
		mc->channels = 1u;
		mc->primary_amic = 0u;
		mc->secondary_amic = 0u;
	}
	/*
	 * Kernel 64-tap Q15 NLMS covers only 1.33 ms @ 48 kHz vs 40-60 ms acoustic loopback,
	 * fighting iOS native VoiceProcessingIO (VPIO + REDWOOD_AUDIO_READ_REF). Default OFF (0);
	 * opt-in via REDWOOD_KERNEL_AEC=1 only during local mono voice calls.
	 */
	mc->aec_enable = (__atomic_load_n(&kernel_aec_opt_in, __ATOMIC_ACQUIRE) != 0u &&
	    local_route && vmode != REDWOOD_AUDIO_VOICE_NORMAL &&
	    mc->mode != REDWOOD_MIC_MODE_STEREO) ? 1u : 0u;
}

static bool
mic_config_to_kernel_locked(void)
{
	struct redwood_mic_config mc;
	UInt32 src = __atomic_load_n(&codec_source, __ATOMIC_ACQUIRE);
	uint32_t vmode = __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE);
	bool pushed = false;

	mic_config_for_source(src, vmode, kernel_audio_route, &mc);
	if (sink >= 0 && ioctl(sink, REDWOOD_AUDIO_SET_MIC_CONFIG, &mc) == 0) {
		pushed = true;
		say("redwood: audio: mic_config -> mode=%u ch=%u amic=%u/%u aec=%u\n",
		    mc.mode, mc.channels, mc.primary_amic, mc.secondary_amic, mc.aec_enable);
	} else if (mic_fd_ioctl(REDWOOD_AUDIO_SET_MIC_CONFIG, &mc) == 0) {
		pushed = true;
	}
	/* Update RT codec_read() channel stride AFTER kernel accepts the new mic config. */
	if (pushed || (sink < 0 && mic < 0)) {
		__atomic_store_n(&codec_hw_channels, mc.channels, __ATOMIC_RELEASE);
	}
	return pushed;
}

/* Recompute effective voice_mode & 5-way BT/USB-C/local route with lock held; returns true if latency/voice mode changed. */
static bool
sync_voice_mode_locked(bool force_poll)
{
	uint32_t next;
	uint32_t next_route;
	uint32_t prev_route = kernel_audio_route;
	bool changed;
	bool local_audible;
	bool need_mic_sync = false;

	poll_bt_audio_link_locked(force_poll);
	next = compute_voice_mode_locked();
	next_route = redwood_audio_resolve_route(bt_hfp_active_cached, bt_a2dp_active_cached,
	    usbc_audio_present_cached, effective_speaker_source_locked());
	changed = (next != __atomic_load_n(&voice_mode, __ATOMIC_RELAXED));
	local_audible = (next_route == REDWOOD_AUDIO_ROUTE_SPEAKER ||
	    next_route == REDWOOD_AUDIO_ROUTE_RECEIVER);

	__atomic_store_n(&voice_mode, next, __ATOMIC_RELEASE);
	if (next_route != prev_route) {
		bool prev_local_audible = (prev_route == REDWOOD_AUDIO_ROUTE_SPEAKER ||
		    prev_route == REDWOOD_AUDIO_ROUTE_RECEIVER);
		kernel_audio_route = next_route;
		bool pushed = audio_route_to_kernel(next_route);
		bt_route_resync_needed = !pushed;
		__atomic_store_n(&spk_ramp_want_open, local_audible ? 1u : 0u, __ATOMIC_RELEASE);
		if (local_audible) {
			if (prev_local_audible) {
				/* Live local-to-local switch (SPEAKER <-> RECEIVER): smooth fade-out -> 0 -> fade-in (0 click!) */
				__atomic_store_n(&spk_ramp_crossfade, 1u, __ATOMIC_RELEASE);
			} else {
				__atomic_store_n(&spk_ramp_reset_in, 1u, __ATOMIC_RELEASE);
			}
		}
		need_mic_sync = true;
		say("redwood: audio: hot-switch route %u -> %u (bt_a2dp=%u/%u bt_hfp=%u/%u local=%u)\n",
		    prev_route, next_route, bt_a2dp_active_cached ? 1u : 0u, bt_a2dp_codec_cached,
		    bt_hfp_active_cached ? 1u : 0u, bt_hfp_codec_cached, local_audible ? 1u : 0u);
	} else {
		if (bt_route_resync_needed && !local_audible) {
			/* Wave-20: rapid BT drop->reconnect between polls; resync kernel route idempotently */
			if (audio_route_to_kernel(next_route)) {
				bt_route_resync_needed = false;
			}
		} else if (!bt_acl_present_cached && local_audible) {
			bt_route_resync_needed = false;
		}
		__atomic_store_n(&spk_ramp_want_open, local_audible ? 1u : 0u, __ATOMIC_RELEASE);
	}
	if (next != kernel_voice_mode) {
		kernel_voice_mode = next;
		voice_mode_to_kernel(next);
		need_mic_sync = true;
	}
	if (local_audible) {
		AudioObjectID want_vol_owner = (next_route == REDWOOD_AUDIO_ROUTE_RECEIVER) ?
		    OBJECT_RECEIVER_VOLUME : OBJECT_SPEAKER_VOLUME;

		if (next_route != prev_route || kernel_volume_owner != want_vol_owner) {
			volume_to_kernel_locked(want_vol_owner);
		}
	}
	if (need_mic_sync) {
		mic_config_to_kernel_locked();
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
	if (d->object == OBJECT_RECEIVER) {
		if (scope == kAudioObjectPropertyScopeInput) {
			return 0;
		}
		return LATENCY_SPK_DEV_VOICE;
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
	if (d->object == OBJECT_RECEIVER && scope != kAudioObjectPropertyScopeInput) {
		return SAFETY_OFFSET_VOICE;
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
	if (object == OBJECT_RECEIVER_OUTPUT) {
		return LATENCY_SPK_STR_VOICE;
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
	const char *aec_env = getenv("REDWOOD_KERNEL_AEC");

	__atomic_store_n(&kernel_aec_opt_in, (aec_env != NULL && aec_env[0] == '1') ? 1u : 0u, __ATOMIC_RELEASE);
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
		volume_to_kernel_locked(OBJECT_SPEAKER_VOLUME);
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

/* Called with lock held. */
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
	if (object == OBJECT_SPEAKER_VOLUME || object == OBJECT_RECEIVER_VOLUME) {
		switch (selector) {
		case kAudioObjectPropertyBaseClass:
			WORD(kAudioLevelControlClassID);
			break;
		case kAudioObjectPropertyClass:
			WORD(kAudioVolumeControlClassID);
			break;
		case kAudioObjectPropertyOwner:
			WORD(object == OBJECT_RECEIVER_VOLUME ? OBJECT_RECEIVER : OBJECT_SPEAKER);
			break;
		case kAudioObjectPropertyOwnedObjects:
			v.empty = true;
			break;
		case kAudioControlPropertyScope:
			WORD(kAudioObjectPropertyScopeOutput);
			break;
		case kAudioControlPropertyElement:
			WORD(object == OBJECT_RECEIVER_VOLUME ? RECEIVER_VOLUME_ELEMENT : 0);
			break;
		case kAudioLevelControlPropertyScalarValue:
			FLOAT(object == OBJECT_RECEIVER_VOLUME ? receiver_volume : speaker_volume);
			break;
		case kAudioLevelControlPropertyDecibelValue:
			FLOAT(scalar_to_db_for(object, object == OBJECT_RECEIVER_VOLUME ? receiver_volume : speaker_volume));
			break;
		case kAudioLevelControlPropertyDecibelRange:
			v.u.range.mMinimum = -volume_range_db_for(object);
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
			WORD(__atomic_load_n(&codec_source, __ATOMIC_ACQUIRE));
			break;
		case kAudioSelectorControlPropertyAvailableItems:
			LIST(MIC_SOURCE_BOTTOM);
			LIST(MIC_SOURCE_TOP);
			LIST(MIC_SOURCE_STEREO);
			break;
		case kAudioSelectorControlPropertyItemName:
			if (qualifier_size == sizeof(UInt32) && qualifier != NULL) {
				UInt32 item = *(const UInt32 *)qualifier;

				if (item == MIC_SOURCE_BOTTOM) {
					STRING(CFSTR("Bottom"));
				} else if (item == MIC_SOURCE_TOP) {
					STRING(CFSTR("Top"));
				} else if (item == MIC_SOURCE_STEREO) {
					STRING(CFSTR("Stereo"));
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
			if (d->object == OBJECT_SPEAKER || d->object == OBJECT_RECEIVER || d->object == OBJECT_CODEC) {
				WORD(1);
			}
			break;
		case kAudioDevicePropertyDataSource:
			if (d->object == OBJECT_SPEAKER && scope != kAudioObjectPropertyScopeInput) {
				WORD(__atomic_load_n(&speaker_source, __ATOMIC_ACQUIRE));
			} else if (d->object == OBJECT_CODEC && scope != kAudioObjectPropertyScopeOutput) {
				WORD(__atomic_load_n(&codec_source, __ATOMIC_ACQUIRE));
			}
			break;
		case kAudioDevicePropertyDataSources:
			if (d->object == OBJECT_SPEAKER && scope != kAudioObjectPropertyScopeInput) {
				LIST(SPEAKER_SOURCE_SPEAKER);
				LIST(SPEAKER_SOURCE_EARPIECE);
			} else if (d->object == OBJECT_CODEC && scope != kAudioObjectPropertyScopeOutput) {
				LIST(MIC_SOURCE_BOTTOM);
				LIST(MIC_SOURCE_TOP);
				LIST(MIC_SOURCE_STEREO);
			}
			break;
		case kAudioDevicePropertyDeviceIsAlive:
			WORD(1);
			break;
		case kAudioDevicePropertyDeviceCanBeDefaultDevice:
		case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice:
			/* Only Speaker may be default media/system output; Receiver is explicit call-route only. */
			WORD(d->object == OBJECT_SPEAKER);
			break;
		case kAudioDevicePropertyDeviceIsRunning:
			WORD(d->running != 0);
			break;
		case kAudioObjectPropertyOwnedObjects:
		case kAudioDevicePropertyStreams:
			/* the streams of one direction, or of both (and the speaker/receiver volume/route controls) */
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
			if (selector == kAudioObjectPropertyOwnedObjects && d->object == OBJECT_RECEIVER &&
			    scope != kAudioObjectPropertyScopeInput) {
				LIST(OBJECT_RECEIVER_VOLUME);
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
			if (d->object == OBJECT_RECEIVER && scope != kAudioObjectPropertyScopeInput) {
				LIST(OBJECT_RECEIVER_VOLUME);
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
	bool should_say = false;

	pthread_mutex_lock(&lock);
	for (unsigned i = 0; i < unknown_count; i++) {
		if (unknown_told[i][0] == object && unknown_told[i][1] == s && unknown_told[i][2] == c) {
			pthread_mutex_unlock(&lock);
			return;
		}
	}
	if (unknown_count < UNKNOWN_TOLD) {
		unknown_told[unknown_count][0] = object;
		unknown_told[unknown_count][1] = s;
		unknown_told[unknown_count][2] = c;
		unknown_count++;
		should_say = true;
	}
	pthread_mutex_unlock(&lock);
	if (should_say) {
		say("redwood: audio: asked of object %u (%s) what it does not have: '%c%c%c%c' (%#x), scope '%c%c%c%c', element %u\n",
		    (unsigned)object, device_of(object) ? CFStringGetCStringPtr(device_of(object)->uid, kCFStringEncodingUTF8) : "-",
		    (int)(s >> 24 & 0xff), (int)(s >> 16 & 0xff), (int)(s >> 8 & 0xff), (int)(s & 0xff), (unsigned)s,
		    (int)(c >> 24 & 0xff), (int)(c >> 16 & 0xff), (int)(c >> 8 & 0xff), (int)(c & 0xff), (unsigned)address->mElement);
	}
}

static Boolean
has_property(__unused AudioServerPlugInDriverRef driver, AudioObjectID object, __unused pid_t client,
    const AudioObjectPropertyAddress *address)
{
	struct value v;

	if (address == NULL) {
		return false;
	}
	pthread_mutex_lock(&lock);
	v = property(object, address, 0, NULL);
	pthread_mutex_unlock(&lock);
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
	/* the rate and the formats can be "set", to the ones there are; volume & data sources can be set */
	if (object == OBJECT_SPEAKER_VOLUME || object == OBJECT_RECEIVER_VOLUME) {
		*settable = address->mSelector == kAudioLevelControlPropertyScalarValue ||
		    address->mSelector == kAudioLevelControlPropertyDecibelValue;
	} else if (object == OBJECT_CODEC_SOURCE || object == OBJECT_SPEAKER_SOURCE) {
		*settable = address->mSelector == kAudioSelectorControlPropertyCurrentItem;
	} else if (object == OBJECT_PLUGIN) {
		*settable = false;
	} else if (object == d->object) {
		*settable = address->mSelector == kAudioDevicePropertyNominalSampleRate ||
		    (d->object == OBJECT_SPEAKER && address->mSelector == kAudioDevicePropertyDataSource &&
		    address->mScope != kAudioObjectPropertyScopeInput) ||
		    (d->object == OBJECT_CODEC && address->mSelector == kAudioDevicePropertyDataSource &&
		    address->mScope != kAudioObjectPropertyScopeOutput);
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
	pthread_mutex_lock(&lock);
	*size = property(object, address, qualifier_size, qualifier).size;
	pthread_mutex_unlock(&lock);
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
	if ((object == OBJECT_SPEAKER_VOLUME || object == OBJECT_RECEIVER_VOLUME) &&
	    (address->mSelector == kAudioLevelControlPropertyConvertScalarToDecibels ||
	    address->mSelector == kAudioLevelControlPropertyConvertDecibelsToScalar)) {
		/* what is in the buffer, converted where it is */
		if (room < sizeof(Float32)) {
			return kAudioHardwareBadPropertySizeError;
		}
		*(Float32 *)data = address->mSelector == kAudioLevelControlPropertyConvertScalarToDecibels ?
		    scalar_to_db_for(object, *(Float32 *)data) : db_to_scalar_for(object, *(Float32 *)data);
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
	if (object == OBJECT_SPEAKER_VOLUME || object == OBJECT_RECEIVER_VOLUME) {
		AudioObjectPropertyAddress changed[2] = {
			{ kAudioLevelControlPropertyScalarValue, kAudioObjectPropertyScopeGlobal, 0 },
			{ kAudioLevelControlPropertyDecibelValue, kAudioObjectPropertyScopeGlobal, 0 },
		};
		Float32 wanted;

		if (size != sizeof(Float32)) {
			return kAudioHardwareBadPropertySizeError;
		}
		wanted = *(const Float32 *)data;
		wanted = address->mSelector == kAudioLevelControlPropertyDecibelValue ? db_to_scalar_for(object, wanted) :
		    wanted < 0 ? 0 : wanted > 1 ? 1 : wanted;
		pthread_mutex_lock(&lock);
		if (object == OBJECT_RECEIVER_VOLUME) {
			receiver_volume = wanted;
			if (receiver_route_is_active_locked()) {
				volume_to_kernel_locked(OBJECT_RECEIVER_VOLUME);
			}
		} else {
			speaker_volume = wanted;
			if (!receiver_route_is_active_locked()) {
				volume_to_kernel_locked(OBJECT_SPEAKER_VOLUME);
			}
		}
		pthread_mutex_unlock(&lock);
		if (host != NULL) {
			host->PropertiesChanged(host, object, 2, changed);
		}
		return 0;
	}
	if (object == OBJECT_CODEC_SOURCE ||
	    (object == OBJECT_CODEC && address->mSelector == kAudioDevicePropertyDataSource)) {
		UInt32 wanted;

		if (size != sizeof(UInt32)) {
			return kAudioHardwareBadPropertySizeError;
		}
		wanted = *(const UInt32 *)data;
		if (wanted != MIC_SOURCE_BOTTOM && wanted != MIC_SOURCE_TOP && wanted != MIC_SOURCE_STEREO) {
			return kAudioHardwareIllegalOperationError;
		}
		pthread_mutex_lock(&lock);
		__atomic_store_n(&codec_source, wanted, __ATOMIC_RELEASE);
		mic_config_to_kernel_locked();
		pthread_mutex_unlock(&lock);
		if (host != NULL) {
			AudioObjectPropertyAddress ctrl_changed = {
				kAudioSelectorControlPropertyCurrentItem, kAudioObjectPropertyScopeGlobal, 0
			};
			AudioObjectPropertyAddress dev_changed = {
				kAudioDevicePropertyDataSource, kAudioObjectPropertyScopeInput, 0
			};

			host->PropertiesChanged(host, OBJECT_CODEC_SOURCE, 1, &ctrl_changed);
			host->PropertiesChanged(host, OBJECT_CODEC, 1, &dev_changed);
		}
		return 0;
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
		mode_changed = sync_voice_mode_locked(true);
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
		if (size == sizeof(Float64) && *(const Float64 *)data == REDWOOD_AUDIO_RATE) {
			return 0;
		}
		static uint32_t rate_reject_logged;
		if (__atomic_fetch_add(&rate_reject_logged, 1u, __ATOMIC_RELAXED) < 16u && size == sizeof(Float64)) {
			say("redwood: audio: rejected NominalSampleRate=%.0f Hz on object %u (only %d Hz supported)\n",
			    *(const Float64 *)data, (unsigned)object, REDWOOD_AUDIO_RATE);
		}
		return kAudioDeviceUnsupportedFormatError;
	}
	/* a format: the one we have, or nothing */
	if (size != sizeof(AudioStreamBasicDescription)) {
		return kAudioHardwareBadPropertySizeError;
	} else {
		const AudioStreamBasicDescription *wanted = data, format = format_of(object);
		bool ok = wanted->mSampleRate == format.mSampleRate && wanted->mFormatID == format.mFormatID &&
		    wanted->mChannelsPerFrame == format.mChannelsPerFrame && wanted->mBitsPerChannel == format.mBitsPerChannel &&
		    (wanted->mFormatFlags & kAudioFormatFlagIsSignedInteger);

		if (!ok) {
			static uint32_t fmt_reject_logged;
			if (__atomic_fetch_add(&fmt_reject_logged, 1u, __ATOMIC_RELAXED) < 16u) {
				say("redwood: audio: rejected format on object %u: rate=%.0f ch=%u bits=%u flags=%#x\n",
				    (unsigned)object, wanted->mSampleRate, (unsigned)wanted->mChannelsPerFrame,
				    (unsigned)wanted->mBitsPerChannel, (unsigned)wanted->mFormatFlags);
			}
			return kAudioDeviceUnsupportedFormatError;
		}
		return 0;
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
	int16_t pcm[CODEC_READ_SAMPLES];
	UInt32 have = 0;
	uint32_t hw_ch = __atomic_load_n(&codec_hw_channels, __ATOMIC_ACQUIRE);
	UInt32 max_chunk;
	int fd = -1;
	int local_peak = 0;
	bool first_samples = false;
	UInt64 frames_before = 0;

	if (hw_ch < 1u || hw_ch > 2u) {
		hw_ch = 1u;
	}
	max_chunk = CODEC_READ_SAMPLES / hw_ch;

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

		if (chunk > max_chunk) {
			chunk = max_chunk;
		}
		got = read(fd, pcm, (size_t)chunk * hw_ch * sizeof(int16_t));
		if (got <= 0) {
			break;
		}
		n = (UInt32)((size_t)got / (hw_ch * sizeof(int16_t)));
		if (n == 0) {
			break;
		}
		if (n > chunk) {
			n = chunk;
		}
		if (hw_ch == 2u) {
			/* True dual-mic stereo: Bottom (L) -> ch0 & ch2, Top (R) -> ch1 & ch3 */
			for (UInt32 i = 0; i < n; i++) {
				int16_t l = pcm[2u * i];
				int16_t r = pcm[2u * i + 1u];
				int vl = l < 0 ? -(int)l : (int)l;
				int vr = r < 0 ? -(int)r : (int)r;
				int16_t *dst = samples + (size_t)(have + i) * CODEC_INPUT_CHANNELS;

				if (vl > local_peak) {
					local_peak = vl;
				}
				if (vr > local_peak) {
					local_peak = vr;
				}
				dst[0] = l;
				dst[1] = r;
				dst[2] = l;
				dst[3] = r;
			}
		} else {
			/* Mono capture replicated across all 4 slots for VirtualAudio compatibility */
			for (UInt32 i = 0; i < n; i++) {
				int16_t s = pcm[i];
				int v = s < 0 ? -(int)s : (int)s;
				int16_t *dst = samples + (size_t)(have + i) * CODEC_INPUT_CHANNELS;

				local_peak = v > local_peak ? v : local_peak;
				for (UInt32 ch = 0; ch < CODEC_INPUT_CHANNELS; ch++) {
					dst[ch] = s;
				}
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

/*
 * Wave-22 RT lock-free speaker-ref gate (host-testable):
 * When routed to an external sink (BT A2DP / BT HFP / USB-C) and local de-pop
 * fade-out has completed (want_open == 0 && ramp_gain_q15 == 0), return pure
 * silence with zero ioctl so stale local speaker audio never leaks into VPIO.
 */
static inline bool
redwood_audio_ref_should_read_w22(int sink_fd, uint32_t want_open, uint32_t ramp_gain_q15)
{
	return sink_fd >= 0 && (want_open != 0u || ramp_gain_q15 != 0u);
}

/*
 * Speaker reference loopback input (OBJECT_SPEAKER_INPUT, stereo 16-bit PCM):
 * pulls aligned post-guard playback reference frames from /dev/redwood-audio (REDWOOD_AUDIO_READ_REF)
 * so CoreAudio VPIO / software AEC receives real far-end reference instead of constant silence.
 */
static void
speaker_ref_read(int16_t *samples, UInt32 frames)
{
	UInt32 done = 0;

	if (frames == 0) {
		return;
	}
	if (!redwood_audio_ref_should_read_w22(sink,
	    __atomic_load_n(&spk_ramp_want_open, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&spk_ramp_gain_q15, __ATOMIC_ACQUIRE))) {
		memset(samples, 0, (size_t)frames * 2 * sizeof(int16_t));
		return;
	}
	while (done < frames) {
		struct redwood_audio_ref_chunk chunk;
		UInt32 req = frames - done;

		if (req > REDWOOD_AUDIO_REF_MAX_FRAMES) {
			req = REDWOOD_AUDIO_REF_MAX_FRAMES;
		}
		memset(&chunk, 0, sizeof(chunk));
		chunk.frames_req = req;
		if (ioctl(sink, REDWOOD_AUDIO_READ_REF, &chunk) < 0 || chunk.frames_got == 0) {
			memset(samples + (size_t)done * 2, 0, (size_t)(frames - done) * 2 * sizeof(int16_t));
			return;
		}
		UInt32 got = chunk.frames_got > req ? req : chunk.frames_got;
		for (UInt32 i = 0; i < got; i++) {
			int16_t s = chunk.samples[i];
			samples[(size_t)(done + i) * 2] = s;
			samples[(size_t)(done + i) * 2 + 1] = s;
		}
		done += got;
		if (got < req) {
			memset(samples + (size_t)done * 2, 0, (size_t)(frames - done) * 2 * sizeof(int16_t));
			return;
		}
	}
}

/*
 * Bounded +-100 ppm PI PLL for /dev/redwood-mic (OBJECT_CODEC):
 * tracks ADSP audio clock vs APPS 19.2 MHz timer crystal via REDWOOD_MIC_GET_CLOCK so mring stays
 * centered around target_keep (1920 frames = 40 ms) with <= 2 ms long-term A/V PTS drift and zero
 * skip/dry glitches across long 4K30/60 video recordings.
 */
#define CODEC_PLL_MAX_PPM       100.0
#define CODEC_PLL_DEADBAND_FR   24      /* +-0.5 ms @ 48 kHz */

static Float64
codec_pll_step_ppm(Float64 *int_ppm, int64_t fill_frames, int64_t target_keep)
{
	int64_t err = fill_frames - target_keep;
	if (err > 4800) {
		err = 4800;
	} else if (err < -4800) {
		err = -4800;
	}
	/* Positive err (ring filling up -> ADSP crystal faster than host) -> positive trim_ppm
	 * shortens reported host ticks per period so CoreAudio reads slightly faster. */
	Float64 p_ppm = (Float64)err * 0.15;
	if (err > CODEC_PLL_DEADBAND_FR || err < -CODEC_PLL_DEADBAND_FR) {
		*int_ppm += (Float64)err * 0.02;
		if (*int_ppm > CODEC_PLL_MAX_PPM) {
			*int_ppm = CODEC_PLL_MAX_PPM;
		} else if (*int_ppm < -CODEC_PLL_MAX_PPM) {
			*int_ppm = -CODEC_PLL_MAX_PPM;
		}
	}
	Float64 total = *int_ppm + p_ppm;
	if (total > CODEC_PLL_MAX_PPM) {
		total = CODEC_PLL_MAX_PPM;
	} else if (total < -CODEC_PLL_MAX_PPM) {
		total = -CODEC_PLL_MAX_PPM;
	}
	return total;
}

static void
codec_pll_poll(struct device *d)
{
	struct redwood_mic_clock mc;

	memset(&mc, 0, sizeof(mc));
	/* Always route through mic_fd_ioctl() so mic_lock/active_readers protect fd lifetime. */
	if (mic_fd_ioctl(REDWOOD_MIC_GET_CLOCK, &mc) < 0 || mc.primed == 0u || mc.target_keep == 0u) {
		return;
	}
	int64_t fill = (int64_t)(mc.written_frames - mc.read_frames);
	d->pll_trim_ppm = codec_pll_step_ppm(&d->pll_int_ppm, fill, (int64_t)mc.target_keep);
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
		d->last_host = d->anchor;
		d->periods = 0;
		d->pll_int_ppm = 0.0;
		d->pll_trim_ppm = 0.0;
		d->period_ticks_frac = 0.0;
		d->seed++;
		if (d->object == OBJECT_SPEAKER) {
			if (__atomic_load_n(&receiver_io_active, __ATOMIC_ACQUIRE) == 0u) {
				__atomic_store_n(&written, 0, __ATOMIC_RELAXED);
				__atomic_store_n(&refused, 0, __ATOMIC_RELAXED);
				__atomic_store_n(&spk_ramp_reset_in, 1u, __ATOMIC_RELEASE);
			}
			say("redwood: audio: playing\n");
		} else if (d->object == OBJECT_RECEIVER) {
			__atomic_store_n(&receiver_io_active, 1u, __ATOMIC_RELEASE);
			__atomic_store_n(&written, 0, __ATOMIC_RELAXED);
			__atomic_store_n(&refused, 0, __ATOMIC_RELAXED);
			if (devices[DEV_IDX_SPEAKER].running == 0) {
				__atomic_store_n(&spk_ramp_reset_in, 1u, __ATOMIC_RELEASE);
			}
			say("redwood: audio: receiver playing\n");
		}
		if (d->object == OBJECT_CODEC) {
			/*
			 * Wave-90: sync voice_mode BEFORE opening /dev/redwood-mic so kernel mic_swr_up()
			 * boots directly into voice-calibrated WCD9395/TXM gain when Speaker/Receiver is active.
			 */
			mode_changed = sync_voice_mode_locked(true);
			/*
			 * Wave-16: push target mic_config (e.g. 2ch stereo 'ster') via /dev/redwood-audio
			 * BEFORE opening /dev/redwood-mic so kernel mic_ios_thread brings up WCD9395
			 * directly in the target channel count without a 1ch -> teardown -> 2ch double bring-up.
			 */
			bool pre_pushed = mic_config_to_kernel_locked();
			codec_open();
			if (!pre_pushed) {
				(void)mic_config_to_kernel_locked();
			}
		} else {
			mode_changed = sync_voice_mode_locked(true);
		}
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
			if (fabs(d->pll_trim_ppm) >= 0.5) {
				say("redwood: audio: mic PLL final trim %+.1f ppm (int %+.1f ppm)\n",
				    d->pll_trim_ppm, d->pll_int_ppm);
			}
			codec_close();
		} else if (d->object == OBJECT_RECEIVER) {
			UInt64 w_now = __atomic_load_n(&written, __ATOMIC_RELAXED);
			UInt64 r_now = __atomic_load_n(&refused, __ATOMIC_RELAXED);
			__atomic_store_n(&receiver_io_active, 0u, __ATOMIC_RELEASE);
			if (devices[DEV_IDX_SPEAKER].running > 0) {
				__atomic_store_n(&spk_ramp_crossfade, 1u, __ATOMIC_RELEASE);
			}
			say("redwood: audio: receiver stopped after %llu.%02llu s (%llu frames not taken by %s)\n",
			    w_now / REDWOOD_AUDIO_RATE, w_now % REDWOOD_AUDIO_RATE * 100 / REDWOOD_AUDIO_RATE,
			    r_now, REDWOOD_AUDIO_DEVICE);
		} else if (d->object == OBJECT_SPEAKER) {
			UInt64 w_now = __atomic_load_n(&written, __ATOMIC_RELAXED);
			UInt64 r_now = __atomic_load_n(&refused, __ATOMIC_RELAXED);
			say("redwood: audio: stopped after %llu.%02llu s (%llu frames not taken by %s)\n", w_now / REDWOOD_AUDIO_RATE,
			    w_now % REDWOOD_AUDIO_RATE * 100 / REDWOOD_AUDIO_RATE, r_now, REDWOOD_AUDIO_DEVICE);
		}
		mode_changed = sync_voice_mode_locked(true);
	}
	pthread_mutex_unlock(&lock);
	if (mode_changed) {
		notify_voice_latency_changed();
	}
	return 0;
}

/*
 * Wave-22 CoreAudio ZeroTimeStamp catch-up clamp (host-testable):
 * Guarantees host_time <= mach_absolute_time() (adv_i <= dt) and fractional carry
 * strictly within [0.0, 1.0) even after multi-hour sleep/wake jumps where IEEE-754
 * rounding on (steps * eff_period + frac) could otherwise overshoot dt by 1 tick.
 */
static void
redwood_audio_ts_catchup_w22(UInt64 dt, UInt64 steps, Float64 eff_period,
    Float64 *frac_io, UInt64 *adv_i_out)
{
	Float64 frac = (frac_io != NULL && *frac_io >= 0.0 && *frac_io < 1.0) ? *frac_io : 0.0;
	Float64 adv = (Float64)steps * eff_period + frac;
	UInt64 adv_i;
	Float64 next_frac;

	if (!(adv >= 0.0) || adv >= (Float64)dt) {
		adv_i = dt;
		next_frac = 0.0;
	} else {
		adv_i = (UInt64)adv;
		if (adv_i > dt) {
			adv_i = dt;
			next_frac = 0.0;
		} else {
			next_frac = adv - (Float64)adv_i;
			if (!(next_frac >= 0.0) || next_frac >= 1.0) {
				next_frac = 0.0;
			}
		}
	}
	if (frac_io != NULL) {
		*frac_io = next_frac;
	}
	if (adv_i_out != NULL) {
		*adv_i_out = adv_i;
	}
}

/* Where the device's clock was last at a multiple of TIMESTAMP_PERIOD frames, and when. */
static OSStatus
get_zero_time_stamp(__unused AudioServerPlugInDriverRef driver, AudioObjectID object, __unused UInt32 client,
    Float64 *sample_time, UInt64 *host_time, UInt64 *seed)
{
	Float64 base_period_ticks = ticks_per_frame * TIMESTAMP_PERIOD;
	UInt64 now = mach_absolute_time();
	struct device *d = device_of(object);

	if (d == NULL) {
		return kAudioHardwareBadObjectError;
	}
	pthread_mutex_lock(&lock);
	if (d->anchor == 0) {
		d->anchor = now;
		d->last_host = now;
		d->periods = 0;
		d->pll_int_ppm = 0.0;
		d->pll_trim_ppm = 0.0;
		d->period_ticks_frac = 0.0;
		if (d->seed == 0) {
			d->seed = 1;
		}
	} else if (now > d->last_host && base_period_ticks > 0.0) {
		Float64 eff_period = base_period_ticks * (1.0 - d->pll_trim_ppm * 1e-6);
		if (eff_period < base_period_ticks * 0.999) {
			eff_period = base_period_ticks * 0.999;
		}
		UInt64 dt = now - d->last_host;
		if ((Float64)dt >= eff_period) {
			UInt64 steps = (UInt64)((Float64)dt / eff_period);
			if (steps > 8) {
				/* Large wall-clock jump (e.g. wake/resume): catch up cleanly without exceeding now */
				UInt64 adv_i = 0;
				redwood_audio_ts_catchup_w22(dt, steps, eff_period, &d->period_ticks_frac, &adv_i);
				d->last_host += adv_i;
				d->periods += steps;
				if (d->object == OBJECT_CODEC) {
					codec_pll_poll(d);
				}
			} else {
				for (UInt64 k = 0; k < steps; k++) {
					Float64 adv = eff_period + d->period_ticks_frac;
					UInt64 adv_i = (UInt64)adv;
					UInt64 rem = (now > d->last_host) ? (now - d->last_host) : 0u;
					if (adv_i > rem) {
						adv_i = rem;
						d->period_ticks_frac = 0.0;
					} else {
						Float64 nf = adv - (Float64)adv_i;
						d->period_ticks_frac = (nf >= 0.0 && nf < 1.0) ? nf : 0.0;
					}
					d->last_host += adv_i;
					d->periods++;
					if (d->object == OBJECT_CODEC) {
						codec_pll_poll(d);
						eff_period = base_period_ticks * (1.0 - d->pll_trim_ppm * 1e-6);
					}
				}
			}
		}
	}
	*sample_time = (Float64)d->periods * TIMESTAMP_PERIOD;
	*host_time = d->last_host;
	*seed = d->seed ? d->seed : 1;
	bool mode_changed = false;
	if (d->object == OBJECT_SPEAKER || d->object == OBJECT_RECEIVER || d->object == OBJECT_CODEC) {
		mode_changed = sync_voice_mode_locked(false);
	}
	pthread_mutex_unlock(&lock);
	if (mode_changed) {
		notify_voice_latency_changed();
	}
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
 * waveforms on the phone's motor by it.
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

static void
speaker_write_with_depop(const int16_t *src, UInt32 frames, bool mono_mirror)
{
	uint32_t want_open = __atomic_load_n(&spk_ramp_want_open, __ATOMIC_ACQUIRE);
	uint32_t do_reset = __atomic_exchange_n(&spk_ramp_reset_in, 0u, __ATOMIC_ACQ_REL);
	uint32_t do_xfade = __atomic_exchange_n(&spk_ramp_crossfade, 0u, __ATOMIC_ACQ_REL);
	uint32_t g = __atomic_load_n(&spk_ramp_gain_q15, __ATOMIC_RELAXED);

	if (do_reset != 0u && want_open != 0u) {
		if (spk_ramp_mode == PLUGIN_DEPOP_FADING_OUT || spk_ramp_mode == PLUGIN_DEPOP_FADING_IN) {
			if (do_xfade != 0u && g > 0u) {
				/* Wave-19: route changed mid-fade -> finish smooth fade-out to 0 before fading in (0 pop) */
				spk_ramp_pending_fadein = true;
				spk_ramp_mode = PLUGIN_DEPOP_FADING_OUT;
			} else {
				/* Wave-19: rapid BT <-> local bounce mid-fade -> reverse smoothly from current g (0 snap pop) */
				spk_ramp_pending_fadein = false;
				spk_ramp_mode = PLUGIN_DEPOP_FADING_IN;
			}
		} else {
			g = 0u;
			spk_ramp_pending_fadein = false;
			spk_ramp_mode = PLUGIN_DEPOP_FADING_IN;
		}
	} else if (do_xfade != 0u && want_open != 0u) {
		if (g > 0u) {
			spk_ramp_pending_fadein = true;
			spk_ramp_mode = PLUGIN_DEPOP_FADING_OUT;
		} else {
			spk_ramp_pending_fadein = false;
			spk_ramp_mode = PLUGIN_DEPOP_FADING_IN;
		}
	} else if (want_open != 0u && (spk_ramp_mode == PLUGIN_DEPOP_SILENT ||
	    (spk_ramp_mode == PLUGIN_DEPOP_FADING_OUT && !spk_ramp_pending_fadein))) {
		spk_ramp_mode = PLUGIN_DEPOP_FADING_IN;
	} else if (want_open == 0u && (spk_ramp_mode == PLUGIN_DEPOP_OPEN || spk_ramp_mode == PLUGIN_DEPOP_FADING_IN)) {
		spk_ramp_pending_fadein = false;
		spk_ramp_mode = PLUGIN_DEPOP_FADING_OUT;
	}

	/* Steady-state stereo OPEN fast path: zero-copy direct write to /dev/redwood-audio */
	if (!mono_mirror && spk_ramp_mode == PLUGIN_DEPOP_OPEN && want_open != 0u) {
		if (sink < 0 || write(sink, src, (size_t)frames * REDWOOD_AUDIO_FRAME) < 0) {
			__atomic_fetch_add(&refused, frames, __ATOMIC_RELAXED);
		}
		__atomic_fetch_add(&written, frames, __ATOMIC_RELAXED);
		return;
	}

	/* Ramp, earpiece mono-mirror (guarantees top amp 0x34 slot 1 gets audio even on L-only streams),
	 * or external-route silent path: bounded 1 KiB stack chunk, never mutates CoreAudio buffer. */
	UInt32 done = 0;
	while (done < frames) {
		int16_t chunk_pcm[512]; /* 256 stereo frames = 1024 B */
		UInt32 n = frames - done;

		if (n > 256u) {
			n = 256u;
		}
		if (spk_ramp_mode == PLUGIN_DEPOP_SILENT && want_open == 0u) {
			memset(chunk_pcm, 0, (size_t)n * REDWOOD_AUDIO_FRAME);
		} else {
			for (UInt32 i = 0; i < n; i++) {
				int32_t l = (int32_t)src[(size_t)(done + i) * 2u];
				int32_t r = (int32_t)src[(size_t)(done + i) * 2u + 1u];

				if (mono_mirror) {
					int32_t m;
					if (l == r) {
						m = l;
					} else if (r == 0) {
						m = l;
					} else if (l == 0) {
						m = r;
					} else {
						m = (l + r) >> 1;
					}
					l = m;
					r = m;
				}
				if (g == 0u) {
					chunk_pcm[2u * i] = 0;
					chunk_pcm[2u * i + 1u] = 0;
				} else if (g >= PLUGIN_DEPOP_Q15_ONE) {
					chunk_pcm[2u * i] = (int16_t)l;
					chunk_pcm[2u * i + 1u] = (int16_t)r;
				} else {
					int64_t sl = (int64_t)l * (int64_t)g;
					int64_t sr = (int64_t)r * (int64_t)g;

					chunk_pcm[2u * i] = (int16_t)(sl >= 0 ? ((sl + 16384LL) >> 15) : -(((-sl) + 16384LL) >> 15));
					chunk_pcm[2u * i + 1u] = (int16_t)(sr >= 0 ? ((sr + 16384LL) >> 15) : -(((-sr) + 16384LL) >> 15));
				}

				if (spk_ramp_mode == PLUGIN_DEPOP_FADING_OUT) {
					if (g > PLUGIN_DEPOP_STEP_Q15) {
						g -= PLUGIN_DEPOP_STEP_Q15;
					} else {
						g = 0u;
						if (spk_ramp_pending_fadein && want_open != 0u) {
							spk_ramp_pending_fadein = false;
							spk_ramp_mode = PLUGIN_DEPOP_FADING_IN;
						} else {
							spk_ramp_mode = PLUGIN_DEPOP_SILENT;
						}
					}
				} else if (spk_ramp_mode == PLUGIN_DEPOP_FADING_IN) {
					if (g + PLUGIN_DEPOP_STEP_Q15 < PLUGIN_DEPOP_Q15_ONE) {
						g += PLUGIN_DEPOP_STEP_Q15;
					} else {
						g = PLUGIN_DEPOP_Q15_ONE;
						spk_ramp_mode = PLUGIN_DEPOP_OPEN;
					}
				}
			}
		}
		if (sink < 0 || write(sink, chunk_pcm, (size_t)n * REDWOOD_AUDIO_FRAME) < 0) {
			__atomic_fetch_add(&refused, n, __ATOMIC_RELAXED);
		}
		__atomic_fetch_add(&written, n, __ATOMIC_RELAXED);
		done += n;
	}
	__atomic_store_n(&spk_ramp_gain_q15, g, __ATOMIC_RELEASE);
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
	} else if (operation == kAudioServerPlugInIOOperationReadInput &&
	    (stream == OBJECT_SPEAKER_INPUT || stream == OBJECT_RECEIVER_INPUT)) {
		speaker_ref_read(buffer, frames);
	} else if (operation == kAudioServerPlugInIOOperationReadInput) {
		/* Hawking's companion input: silence */
		memset(buffer, 0, (size_t)frames * 2 * d->input_channels);
	} else if (operation == kAudioServerPlugInIOOperationWriteMix && stream == OBJECT_ACTUATOR_OUTPUT) {
		actuator_write(buffer, frames);
	} else if (operation == kAudioServerPlugInIOOperationWriteMix && stream == OBJECT_RECEIVER_OUTPUT) {
		/* Receiver owns /dev/redwood-audio under AW88261 profile=10 (top 0x34 slot 1) */
		speaker_write_with_depop((const int16_t *)buffer, frames, true);
	} else if (operation == kAudioServerPlugInIOOperationWriteMix && stream == OBJECT_SPEAKER_OUTPUT) {
		/* Mutual exclusion: drop concurrent Speaker writes while Receiver holds the earpiece */
		if (__atomic_load_n(&receiver_io_active, __ATOMIC_ACQUIRE) != 0u) {
			return 0;
		}
		bool earp_mirror = (__atomic_load_n(&speaker_source, __ATOMIC_ACQUIRE) == SPEAKER_SOURCE_EARPIECE);
		speaker_write_with_depop((const int16_t *)buffer, frames, earp_mirror);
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
void redwood_audio_test_poll_bt(void);
void redwood_audio_test_set_kernel_aec(uint32_t enable);
uint32_t redwood_audio_test_get_route(void);
uint32_t redwood_audio_test_ramp_gain(void);
uint32_t redwood_audio_test_bt_poll_frames(bool acl_connected, bool bt_audio_active, bool debouncing);
double redwood_audio_test_pll_step(double *int_ppm, int64_t fill_frames, int64_t target_keep);
bool redwood_audio_test_ref_should_read_w22(int sink_fd, uint32_t want_open, uint32_t ramp_gain_q15);
void redwood_audio_test_ts_catchup_w22(UInt64 dt, UInt64 steps, Float64 eff_period, Float64 *frac_io, UInt64 *adv_i_out);

AudioServerPlugInDriverRef
redwood_audio_test_driver(void)
{
	return &driver;
}

bool
redwood_audio_test_ref_should_read_w22(int sink_fd, uint32_t want_open, uint32_t ramp_gain_q15)
{
	return redwood_audio_ref_should_read_w22(sink_fd, want_open, ramp_gain_q15);
}

void
redwood_audio_test_ts_catchup_w22(UInt64 dt, UInt64 steps, Float64 eff_period, Float64 *frac_io, UInt64 *adv_i_out)
{
	redwood_audio_ts_catchup_w22(dt, steps, eff_period, frac_io, adv_i_out);
}

uint32_t
redwood_audio_test_bt_poll_frames(bool acl_connected, bool bt_audio_active, bool debouncing)
{
	return redwood_audio_bt_poll_frames(acl_connected, bt_audio_active, debouncing);
}

double
redwood_audio_test_pll_step(double *int_ppm, int64_t fill_frames, int64_t target_keep)
{
	return codec_pll_step_ppm(int_ppm, fill_frames, target_keep);
}

void
redwood_audio_test_set_kernel_aec(uint32_t enable)
{
	pthread_mutex_lock(&lock);
	__atomic_store_n(&kernel_aec_opt_in, enable ? 1u : 0u, __ATOMIC_RELEASE);
	mic_config_to_kernel_locked();
	pthread_mutex_unlock(&lock);
}

void
redwood_audio_test_poll_bt(void)
{
	bool mode_changed;

	pthread_mutex_lock(&lock);
	poll_bt_audio_link_locked(true);
	mode_changed = sync_voice_mode_locked(false);
	pthread_mutex_unlock(&lock);
	if (mode_changed) {
		notify_voice_latency_changed();
	}
}

uint32_t
redwood_audio_test_get_route(void)
{
	uint32_t r;

	pthread_mutex_lock(&lock);
	r = kernel_audio_route;
	pthread_mutex_unlock(&lock);
	return r;
}

uint32_t
redwood_audio_test_ramp_gain(void)
{
	return __atomic_load_n(&spk_ramp_gain_q15, __ATOMIC_ACQUIRE);
}

void
redwood_audio_test_reset(void)
{
	pthread_mutex_lock(&lock);
	for (unsigned i = 0; i < DEVICES; i++) {
		devices[i].running = 0;
		devices[i].anchor = 0;
		devices[i].last_host = 0;
		devices[i].periods = 0;
		devices[i].seed = 0;
		devices[i].pll_int_ppm = 0.0;
		devices[i].pll_trim_ppm = 0.0;
		devices[i].period_ticks_frac = 0.0;
	}
	if (sink >= 0) {
		close(sink);
		sink = -1;
	}
	__atomic_store_n(&speaker_source, SPEAKER_SOURCE_SPEAKER, __ATOMIC_RELEASE);
	__atomic_store_n(&codec_source, MIC_SOURCE_BOTTOM, __ATOMIC_RELEASE);
	__atomic_store_n(&codec_hw_channels, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&voice_mode, REDWOOD_AUDIO_VOICE_NORMAL, __ATOMIC_RELEASE);
	kernel_voice_mode = REDWOOD_AUDIO_VOICE_NORMAL;
	kernel_audio_route = REDWOOD_AUDIO_ROUTE_SPEAKER;
	__atomic_store_n(&receiver_io_active, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&kernel_aec_opt_in, 0u, __ATOMIC_RELEASE);
	bt_hfp_active_cached = false;
	bt_a2dp_active_cached = false;
	bt_acl_present_cached = false;
	usbc_audio_present_cached = false;
	bt_a2dp_codec_cached = 0u;
	bt_hfp_codec_cached = 0u;
	bt_hfp_drop_cnt = 0u;
	bt_a2dp_drop_cnt = 0u;
	bt_last_acl_tx_cached = 0u;
	bt_last_a2dp_tx_cached = 0u;
	bt_route_resync_needed = false;
	bt_poll_last_ticks = 0;
	__atomic_store_n(&spk_ramp_want_open, 1u, __ATOMIC_RELEASE);
	__atomic_store_n(&spk_ramp_reset_in, 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&spk_ramp_crossfade, 0u, __ATOMIC_RELEASE);
	spk_ramp_mode = PLUGIN_DEPOP_OPEN;
	spk_ramp_pending_fadein = false;
	__atomic_store_n(&spk_ramp_gain_q15, PLUGIN_DEPOP_Q15_ONE, __ATOMIC_RELEASE);
	speaker_volume = 1.0f;
	receiver_volume = 1.0f;
	kernel_volume_owner = 0;
	written = refused = 0;
	unknown_count = 0;
	pthread_mutex_unlock(&lock);
	codec_close();
}
#endif
