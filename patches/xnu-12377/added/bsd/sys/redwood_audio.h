/*
 * /dev/redwood-audio: the sound iOS plays, on its way to whatever can make it heard.
 *
 * iOS expects its output devices from Apple's audio drivers through IOAudio2; neither exists
 * here. Instead the audio server (mediaserverd) is given a plug-in of ours that presents one
 * stereo output device, and the plug-in writes what the server has mixed for that device
 * here. In the kernel the samples go to a sink -- a driver for something that plays them --
 * and, if asked for, into a recording that outlives the kernel (see dev/redwood_audio.c).
 *
 *   write(): whole frames in the format below. Never blocks: the writer is the audio server's
 *            real-time thread, which paces itself (48000 frames a second while anything
 *            plays, nothing at all otherwise). What the sink cannot take is dropped.
 */
#ifndef _SYS_REDWOOD_AUDIO_H_
#define _SYS_REDWOOD_AUDIO_H_

#include <stdint.h>

#define REDWOOD_AUDIO_DEVICE    "/dev/redwood-audio"

/* The one format: 16-bit signed little-endian samples, left then right. */
#define REDWOOD_AUDIO_RATE      48000
#define REDWOOD_AUDIO_CHANNELS  2
#define REDWOOD_AUDIO_FRAME     4       /* bytes */

/*
 * ioctl(REDWOOD_AUDIO_SET_VOLUME): the speakers' volume, as iOS sets it on the plug-in's volume
 * control -- how many eighths of a dB under the loudest they may play, and whether they are
 * muted (iOS's volume at 0). The loudest is the kernel's to say (on the phone: Android's own
 * level less sound_below, redwood_sound.c); the plug-in only says how far under it.
 */
#include <sys/ioccom.h>

struct redwood_audio_volume {
	uint32_t below;                 /* eighths of a dB */
	uint32_t muted;
};
#define REDWOOD_AUDIO_SET_VOLUME _IOW('r', 1, struct redwood_audio_volume)

/*
 * ioctl(REDWOOD_AUDIO_SET_HOST_CLOCK): patch CoreAudio's hardcoded 24 MHz host clock
 * double constant in the dyld shared cache to this board's actual timer frequency
 * (19.2 MHz on SM8750), preventing 25% IO cycle pacing lag and underrun crackling.
 */
struct redwood_audio_host_clock {
	uint64_t address;               /* in: user VA of double 24000000.0 from AudioGetHostClockFrequency */
	uint64_t hz_applied;            /* out: actual timer frequency in Hz (e.g. 19200000) */
	uint32_t status;                /* out: 0=patched, 1=already-patched */
	uint32_t reserved;
};
#define REDWOOD_AUDIO_SET_HOST_CLOCK _IOWR('r', 2, struct redwood_audio_host_clock)

/*
 * ioctl(REDWOOD_AUDIO_PATCH_SWIFT_CLOCK): patch libswift_Concurrency.dylib's hardcoded
 * 24 MHz (ns * 3 / 125) deadline-to-Mach-tick conversion slots in the dyld shared cache
 * to this board's actual timer frequency (19.2 MHz on SM8750), preventing +0.25*uptime
 * stalls in ContinuousClock.sleep / SuspendingClock.sleep / Task.sleep across all processes.
 * Requires root (kauth_cred_getuid == 0).
 */
struct redwood_swift_clock_patch {
	uint64_t slot_a_address;        /* in: user VA of 9-insn overflow-path 24 MHz slot */
	uint64_t slot_b_address;        /* in: user VA of 9-insn normal-path 24 MHz slot */
	uint64_t hz_applied;            /* out: actual timer frequency in Hz (e.g. 19200000) */
	uint32_t status;                /* out: 0=patched, 1=already-patched, 2=noop-24mhz */
	uint32_t reserved;
};
#define REDWOOD_AUDIO_PATCH_SWIFT_CLOCK _IOWR('r', 3, struct redwood_swift_clock_patch)

/*
 * ioctl(REDWOOD_AUDIO_PATCH_CLOCK_SITE): patch a single validated 24 MHz (125/3) audio/haptics
 * timebase constant or ARM64 instruction sequence (CoreAudio, AudioToolbox, CoreHaptics,
 * AVFAudio, AudioToolboxCore, caulk, AudioDSPGraph, AudioSession, libAudioToolboxUtility,
 * VirtualAudio) to the board's real hardware timebase (19.2 MHz / 625/12 on SM8750), wiring
 * each modified physical page once against VM eviction. Requires root (uid == 0).
 */
#define REDWOOD_CLK_KIND_DOUBLE_HZ      1u      /* IEEE-754 24000000.0 -> actual hz */
#define REDWOOD_CLK_KIND_DOUBLE_INV_HZ  2u      /* IEEE-754 1/24000000.0 -> 1/hz */
#define REDWOOD_CLK_KIND_DOUBLE_NS_TICK 3u      /* IEEE-754 125.0/3.0 -> numer/denom */
#define REDWOOD_CLK_KIND_INSN_TO_NS     4u      /* mov wR,#125 + mov w2,#3 -> #numer + #denom */
#define REDWOOD_CLK_KIND_INSN_FROM_NS   5u      /* mov wR,#3 + add x0,xS,xS,lsl#1 + mov w2,#125 */

struct redwood_audio_clock_site {
	uint64_t addr_a;                /* in: double VA, or mov #125 (TO_NS) / mov #3 (FROM_NS) */
	uint64_t addr_b;                /* in: 0 (double), mov w2,#3 (TO_NS), add x0 (FROM_NS) */
	uint64_t addr_c;                /* in: 0 (double/TO_NS), mov w2,#125 (FROM_NS) */
	uint32_t kind;                  /* in: REDWOOD_CLK_KIND_* */
	uint32_t status;                /* out: 0=patched, 1=already-patched, 2=noop-24mhz */
};
#define REDWOOD_AUDIO_PATCH_CLOCK_SITE _IOWR('r', 4, struct redwood_audio_clock_site)

/*
 * M7 VoLTE / VoNR full-duplex voice mode (compatible with baseband branch 5188b28):
 *   0 = normal media/mic (default, 100% stock behavior)
 *   1 = low-latency full-duplex speakerphone (<=60 ms loopback, DTX keepalive)
 *   2 = low-latency full-duplex hardware earpiece (top AW88261 0x34 profile=10, bottom 0x35 OFF)
 */
#define REDWOOD_AUDIO_VOICE_NORMAL      0u
#define REDWOOD_AUDIO_VOICE_SPEAKER     1u
#define REDWOOD_AUDIO_VOICE_EARPIECE    2u
#define REDWOOD_AUDIO_SET_VOICE_MODE    _IOW('r', 5, uint32_t)
#define REDWOOD_AUDIO_GET_VOICE_MODE    _IOR('r', 6, uint32_t)

/*
 * P1 #5 unified 5-way dynamic audio output/call route state machine:
 *   0 = SPEAKER  (dual AW88261 Music profile=0)
 *   1 = RECEIVER (top AW88261 0x34 Receiver profile=10 RCV_MODE=1, bottom 0x35 OFF)
 *   2 = BT_A2DP  (Bluetooth A2DP media via BTAudioHALPlugin; local AW88261 OFF)
 *   3 = BT_HFP   (Bluetooth HFP SCO/eSCO call; local AW88261 & local WCD9395 OFF)
 *   4 = USBC     (USB-C UAC external audio; local AW88261 OFF)
 */
#define REDWOOD_AUDIO_ROUTE_SPEAKER     0u
#define REDWOOD_AUDIO_ROUTE_RECEIVER    1u
#define REDWOOD_AUDIO_ROUTE_BT_A2DP     2u
#define REDWOOD_AUDIO_ROUTE_BT_HFP      3u
#define REDWOOD_AUDIO_ROUTE_USBC        4u
#define REDWOOD_AUDIO_ROUTE_MAX         REDWOOD_AUDIO_ROUTE_USBC
#define REDWOOD_AUDIO_SET_ROUTE         _IOW('r', 7, uint32_t)
#define REDWOOD_AUDIO_GET_ROUTE         _IOR('r', 8, uint32_t)

/*
 * P1 #5 multi-microphone capture configuration (WCD9395 ADC1+ADC2 / SoundWire DP1 ch1+ch2 /
 * LPASS TX Macro DEC0+DEC1 / AudioReach CODEC_DMA_SOURCE 1ch or 2ch):
 *   - Default mode=MONO, channels=1 preserves 100% compatibility with legacy /dev/redwood-mic readers.
 *   - mode=STEREO, channels=2 interleaves Bottom (primary_amic=1) in L and Top (secondary_amic=3) in R.
 */
#define REDWOOD_MIC_MODE_MONO           0u
#define REDWOOD_MIC_MODE_STEREO         1u
#define REDWOOD_MIC_MODE_DUAL_BEAM      2u

struct redwood_mic_config {
	uint32_t mode;                  /* REDWOOD_MIC_MODE_* */
	uint32_t channels;              /* 1 or 2 samples per frame */
	uint32_t primary_amic;          /* 1..5 (default 1 = Bottom AMIC1) */
	uint32_t secondary_amic;        /* 1..5 (default 3 = Top AMIC3) */
	uint32_t aec_enable;            /* 0=raw capture, 1=fixed-point voice AEC+HPF */
	uint32_t reserved;
};
#define REDWOOD_AUDIO_SET_MIC_CONFIG    _IOW('r', 9, struct redwood_mic_config)
#define REDWOOD_AUDIO_GET_MIC_CONFIG    _IOR('r', 10, struct redwood_mic_config)

/*
 * P1 #5 aligned playback reference loopback chunk for CoreAudio VPIO (OBJECT_SPEAKER_INPUT).
 */
#define REDWOOD_AUDIO_REF_MAX_FRAMES    480u    /* up to 10 ms mono @ 48 kHz */
struct redwood_audio_ref_chunk {
	uint32_t frames_req;            /* in: requested mono frames (<= REDWOOD_AUDIO_REF_MAX_FRAMES) */
	uint32_t frames_got;            /* out: mono frames written to samples[] */
	uint32_t route;                 /* out: active REDWOOD_AUDIO_ROUTE_* */
	uint32_t active;                /* out: 1 when playback reference is active */
	int16_t  samples[REDWOOD_AUDIO_REF_MAX_FRAMES];
};
#define REDWOOD_AUDIO_READ_REF          _IOWR('r', 11, struct redwood_audio_ref_chunk)

/*
 * P1 #5 fixed-point kernel voice AEC tuning parameters (strictly integer, FP_ARITH=0).
 */
struct redwood_aec_config {
	uint32_t enable;                /* 0=bypass, 1=enable */
	uint32_t hpf_enable;            /* 0=off, 1=150 Hz DC/rumble high-pass */
	uint32_t step_shift;            /* NLMS step shift 1..6 (default 3 -> mu=0.125) */
	uint32_t dtd_thresh_q8;         /* Geigel double-talk threshold in Q8 (default 154 -> ~0.60) */
};
#define REDWOOD_AUDIO_SET_AEC_CONFIG    _IOW('r', 12, struct redwood_aec_config)
#define REDWOOD_AUDIO_GET_AEC_CONFIG    _IOR('r', 13, struct redwood_aec_config)

/*
 * P1 #5 Wave-2 dual AW88261 fixed-point speaker DSP (5-band Q30 biquad EQ +
 * asymmetric stereo field balance + stereo-linked soft-knee DRC & zero-clip limiter).
 */
#ifndef REDWOOD_SPEAKER_DSP_CONFIG_DEFINED
#define REDWOOD_SPEAKER_DSP_CONFIG_DEFINED
struct redwood_speaker_dsp_config {
	uint32_t preset;        /* 0=BYPASS, 1=MUSIC, 2=VOICE, 3=GAME */
	uint32_t eq_enable;     /* 0/1 */
	uint32_t drc_enable;    /* 0/1 */
	uint32_t stereo_enable; /* 0/1 */
	uint32_t trim_l_q15;    /* 16384..46341 (-6..+3 dB; 0=preset default) */
	uint32_t trim_r_q15;    /* 16384..46341 (-6..+3 dB; 0=preset default) */
	uint32_t width_q15;     /* 16384..49152 (0.5x..1.5x; 0=preset default) */
	uint32_t drc_thresh;    /* 2048..28000 (0=default 8231 = -12 dBFS) */
	uint32_t drc_ceiling;   /* 8192..32000 (0=default 30920 = -0.5 dBFS) */
	uint8_t  delay_l;       /* 0..8 samples @ 48 kHz */
	uint8_t  delay_r;       /* 0..8 samples @ 48 kHz */
	uint16_t reserved;
};
#endif
#define REDWOOD_AUDIO_SET_DSP_CONFIG    _IOW('r', 14, struct redwood_speaker_dsp_config)
#define REDWOOD_AUDIO_GET_DSP_CONFIG    _IOR('r', 15, struct redwood_speaker_dsp_config)

/*
 * ioctl(REDWOOD_MIC_GET_CLOCK) on /dev/redwood-mic: lock-free snapshot of ADSP DMA capture
 * progress and ring fill level so RedwoodAudio.driver can servo its CoreAudio timestamp rate
 * within +-100 ppm to lock A/V PTS drift <= 2 ms over long 4K30/60 video recordings.
 */
struct redwood_mic_clock {
	uint64_t written_frames;        /* cumulative frames written by ADSP DMA since open */
	uint64_t read_frames;           /* cumulative frames consumed by /dev/redwood-mic reader */
	uint64_t dma_host_time;         /* mach_absolute_time() of latest ADSP DMA period */
	uint32_t target_keep;           /* active keep target (1920 normal / 480 voice) */
	uint32_t sample_rate;           /* REDWOOD_AUDIO_RATE (48000 Hz) */
	uint32_t ring_frames;           /* MRING_FRAMES (16384) */
	uint32_t primed;                /* 1 once ring reached target_keep */
};
#define REDWOOD_MIC_GET_CLOCK           _IOR('r', 16, struct redwood_mic_clock)

#ifdef KERNEL
#include <stdbool.h>

/*
 * For drivers. A sink is offered frames as they are written and says how many it took (the
 * rest are lost); it is called from the writer's thread and must not wait.
 */
typedef uint32_t (*redwood_audio_sink_t)(const int16_t *frames, uint32_t count);

void redwood_audio_set_sink(const char *name, redwood_audio_sink_t sink);
/* The volume iOS has set last (REDWOOD_AUDIO_SET_VOLUME): false if it has set none; *generation counts the settings. */
bool redwood_audio_volume(uint32_t *below, bool *muted, uint32_t *generation);
void redwood_audio_init(void);
void redwood_virtio_sound_init(void);   /* boot-arg virtio_sound=1: QEMU's virtio sound device */
void redwood_speaker_init(void);        /* boot-arg speaker_probe=N: a look at the phone's speaker amplifiers */
void redwood_haptic_init(void);         /* boot-arg haptic=N: the phone's vibration motor (bsd/dev/redwood_haptic.c) */
void redwood_haptic_quiesce(void);      /* its chip back into reset: at the run's end and on a panic's way out */
void redwood_haptic_pretend(uint32_t peak); /* a test's stand-in for iOS's waveform: as if a write of this loudness came */
void redwood_torch_init(void);          /* boot-arg torch=N: the phone's flashlight (bsd/dev/redwood_torch.c) */
void redwood_torch_quiesce(void);       /* the light off: at the run's end and on a panic's way out */
void redwood_camera_init(void);         /* boot-arg cam=N: the phone's cameras (bsd/dev/redwood_camera.c) */
void redwood_camera_quiesce(void);      /* whatever of them was switched on, off: at the run's end and on a panic's way out */

/*
 * The phone's speakers (bsd/dev/redwood_speaker.c): its two Awinic amplifiers, set up as
 * Android's driver sets them up, from Android's own configuration file (see there).
 */
bool redwood_speaker_prepare(const uint8_t *acf, uint64_t size);       /* found, reset, configured: powered down, muted */
bool redwood_speaker_start(void);       /* powered up and unmuted at the lowest volume: only while the I2S clock runs */
bool redwood_speaker_volume(uint32_t below, uint32_t step_ms); /* below Android's level, in eighths of a dB; 6 dB a step */
bool redwood_speaker_healthy(void);     /* no fault reported; on one, both are powered down at once */
void redwood_speaker_stop(void);        /* faded out, muted, powered down, in Android's order */
void redwood_speaker_quiesce(void);     /* powered down at once, without sleeping: on a panic's way out */
bool redwood_speaker_set_route(uint32_t route); /* 0=dual speaker, 1=top earpiece (profile=10), 2=external off */
uint32_t redwood_speaker_get_route(void);
bool redwood_speaker_has_receiver_profile(void);
/* the amplifiers' own temperature and battery voltage read (every second while they play): the reduction they call for */
uint32_t redwood_speaker_monitor(bool tell);

/* SM8750 AudioReach + WCD9395 + Voice/AEC/Route control hooks (bsd/dev/hakios_dada_audio.c) */
int      hakios_dada_audio_set_voice_mode(uint32_t mode);
uint32_t hakios_dada_audio_get_voice_mode(void);
int      hakios_dada_audio_set_route(uint32_t route);
uint32_t hakios_dada_audio_get_route(void);
int      hakios_dada_audio_set_mic_config(const struct redwood_mic_config *cfg);
void     hakios_dada_audio_get_mic_config(struct redwood_mic_config *out);
int      hakios_dada_audio_read_ref(struct redwood_audio_ref_chunk *chunk);
int      hakios_dada_audio_set_aec_config(const struct redwood_aec_config *cfg);
void     hakios_dada_audio_get_aec_config(struct redwood_aec_config *out);
int      hakios_dada_audio_set_dsp_config(const struct redwood_speaker_dsp_config *cfg);
void     hakios_dada_audio_get_dsp_config(struct redwood_speaker_dsp_config *out);

/*
 * The speakers' guard (bsd/dev/redwood_guard.c): what the samples go through in the feeder on their
 * way to the amplifiers, for want of the DSP's speaker protection. Levels in eighths of a dB.
 */
#define REDWOOD_GUARD_SILENT    0xffffffffu     /* the amplifiers are off: nothing reaches the speakers */
struct redwood_guard_report {
	uint32_t blocks, rms_blocks, fast_blocks, slow_blocks;  /* blocks done, and in how many each average held the level down */
	uint32_t limited_frames;        /* frames in which the peak limiter turned the level down */
	uint32_t peak_in, peak_out;     /* the largest sample that came in and that went out */
	uint32_t least_peak_gain;       /* the peak limiter's least gain, in 1/65536 */
	uint64_t least_gain, gain;      /* the power guard's (with the monitor's) least gain and the latest, Q30 */
	uint64_t rms, fast, slow;       /* the averages now, the louder speaker's: Q30 of a full-scale square wave at Android's level */
};
#define REDWOOD_GUARD_MAX_GAIN  (12 * 8)        /* the most gain before the guard: 12 dB */
void redwood_guard_configure(bool hpf, uint32_t gain);         /* the high-pass filter; `gain' before everything */
void redwood_guard_set_hpf_hz(uint32_t hz);                    /* 120 Hz (NX789J 1115K parity) or 200 Hz (legacy/voice) */
void redwood_guard_set_gain(uint32_t gain);                    /* runtime pre-guard gain in eighths of a dB (0..96) */
uint32_t redwood_guard_get_hpf_hz(void);
uint32_t redwood_guard_get_gain_eighths(void);
void redwood_guard_attenuation(uint32_t below);                 /* the amplifiers' level under Android's (or REDWOOD_GUARD_SILENT):
                                                                 * what the limits are reckoned from */
void redwood_guard_monitor(uint32_t below);                     /* a reduction asked for by redwood_speaker_monitor() */
void redwood_guard_process(int16_t *frames, uint32_t count);    /* stereo frames, in place */
void redwood_guard_take_report(struct redwood_guard_report *report);   /* what happened since the last call */
void redwood_guard_peek_report(struct redwood_guard_report *report);   /* non-destructive lock-free snapshot */
int redwood_guard_decibels(uint64_t ratio);                     /* 10 log10 of a Q30 ratio, in tenths of a dB */
/* boot-arg rec_sound_fed=1: the recording (rec_sound=N) has what the guard let through instead of what iOS wrote */
bool redwood_audio_recording_fed(void);
void redwood_audio_record_fed(const int16_t *frames, uint32_t count);

/*
 * The audio DSP's services, for the sound's path (bsd/dev/redwood_adsp.c, bsd/dev/redwood_sound.c).
 * redwood_adsp_apr() sends one APR packet to a service of the DSP (AFE 4, ASM 7, ADM 8) with the
 * given port and token (0: one of its own) and, with wait_ms, waits for the packet that carries
 * that token back. What is not waited for goes to the handler of events, if there is one and it
 * takes it (returns true). The handler is called on the link's thread and must not wait.
 */
struct redwood_apr_answer {
	uint32_t opcode, token, length;         /* length: of the payload, in bytes */
	uint32_t words[64];
};
typedef bool (*redwood_apr_events_t)(uint8_t service, uint16_t port, uint32_t opcode, uint32_t token, const uint32_t *payload,
    uint32_t length);

bool redwood_adsp_apr(uint8_t service, uint16_t port, uint32_t token, uint32_t opcode, const void *payload, uint32_t length,
    uint32_t wait_ms, struct redwood_apr_answer *answer);
void redwood_adsp_apr_events(redwood_apr_events_t handler);
const uint8_t *redwood_adsp_fw_file(const char *name, uint64_t *size);        /* /fw/name, read whole; give back with: */
void redwood_adsp_fw_free(const uint8_t *data, uint64_t size);

void redwood_sound_dsp_up(void);        /* the DSP's audio services are up (adsp=1): boot-arg sound=N begins */
void redwood_sound_dsp_down(void);      /* before the DSP is shut down at the run's end: everything of the sound's stopped */
void redwood_sound_quiesce(void);       /* on a panic's way out: the amplifiers off, without sleeping */
/* the microphones' part of the memory the DSP sees (redwood_sound.c): false if it cannot be had; given back with _put() */
bool redwood_audio_dsp_memory(uintptr_t *memory, uint64_t *dsp_address, uint32_t *bytes);
void redwood_audio_dsp_memory_put(void);
/* a second handler of the DSP's events (the microphones'), asked when the first does not take one */
void redwood_adsp_apr_events_second(redwood_apr_events_t handler);
/* boot-arg rec_sound_mic=1: the recording (rec_sound=N) has what the microphone hears (given with redwood_audio_record_fed()) */
bool redwood_audio_recording_mic(void);
void redwood_mic_dsp_up(void);          /* the DSP's audio services are up (adsp=1): boot-arg mic=N begins */
void redwood_mic_dsp_down(void);        /* before the DSP is shut down at the run's end: what the microphones' path asked for given back */
#endif

#endif /* _SYS_REDWOOD_AUDIO_H_ */
