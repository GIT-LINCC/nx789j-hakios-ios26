/*
 * The Xiaomi 15's (dada) sound: what iOS plays (/dev/redwood-audio, redwood_audio.c) through the audio DSP to the
 * two speaker amplifiers (hakios_dada_amp.c).
 *
 * The path, as UniXNU found it for the same SoC family (UniXNU-sheng, SM8650: ShengAudioReach.c, AudioProbe.cpp,
 * SmmuBypass.h) and Android's device tree for dada confirms (sec_tdm_pinctrl: gpio121 clock, gpio123 frame,
 * gpio122 data in, gpio124 data out, "i2s1" functions of the TLMM):
 *
 *   our memory  64 KiB below 4 GB (the DSP takes 32-bit addresses; the loader keeps 4 MB there for us: boot-arg
 *               lowdma=), which the DSP reads as stream 0x1001 of the application processor's SMMU. The
 *               hypervisor does not let us translate for it, so the stream passes through: the last context
 *               bank left untranslating (SCTLR 0, CBAR "stage 1 translate, stage 2 bypass") and the stream
 *               matched to it. Addresses go to the DSP as address | 1 << 32 (the stream's low four bits).
 *   the DSP     two AudioReach graphs through its graph manager (APM, over GPR, redwood_adsp.c): a device
 *               subgraph, I2S_SINK on the secondary MI2S, data line 1, the LPASS the clock master (16-bit
 *               stereo, 48 kHz: a 1.536 MHz bit clock); and a stream subgraph, WR_SHARED_MEM_EP -> PCM_DEC ->
 *               PCM_CNV -> the sink. Periods of 20 ms are handed to the endpoint one by one
 *               (DATA_CMD_WR_SH_MEM_EP_DATA_BUFFER_V2); each comes back done.
 *   the amps    clock slaves on that I2S, the bottom one the left slot, the top one the right; powered while
 *               there is sound, down after a few seconds of silence.
 *
 * Boot-args: dadaaudio=1, a look at the SMMU only (reading); dadaaudio=2, the whole path, a short quiet test tone
 * (1 kHz, -40 dBFS, half a second) to see the DSP take periods and the amplifiers' PLLs lock, then what iOS plays.
 * Needs adsp=1 dadaadsp=1 (the DSP up) and the loader's lowdma=.
 */
#ifndef HAKIOS_DAUDIO_HOST_TEST
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/libkern.h>
#include <mach/mach_types.h>
#include <pexpert/pexpert.h>
#include <miscfs/devfs/devfs.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/redwood_audio.h>
#include <sys/uio.h>
#include <sys/param.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include "hakios_soc.h"
#include "redwood_bt.h"
#else
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#endif
#include "redwood_speaker_dsp.h"

/*
 * M7 VoLTE/VoNR + P1 #5 Audio Advanced (Multi-Mic Stereo, Fixed-Point AEC, 5-Way Dynamic Routing).
 * Zero-regression invariant: when voice_mode == 0, route == SPEAKER, mic.mode == MONO (defaults),
 * playback/capture buffers, speaker routing, loudness, and power-saving timeouts match stock 100%.
 */
#define RATE                    48000
#define CHANNELS                2
#define PERIOD_FRAMES           960             /* 20 ms */
#define PERIOD_BYTES            (PERIOD_FRAMES * CHANNELS * 2)
#define SLOTS                   8
#define BUFFER_BYTES            0x10000
#define MIC_OFFSET              0x8000          /* capture periods: 1ch 0x8000..0x9dff, 2ch 0x8000..0xbbff (< CMD_OFFSET) */
#define MIC_PERIOD              (PERIOD_FRAMES * 2)     /* mono, 16-bit (1920 B) */
#define MIC_STEREO_PERIOD       (PERIOD_FRAMES * 4)     /* stereo 2ch, 16-bit (3840 B) */
#define MIC_SLOTS               4
#define CMD_OFFSET              0xc000          /* out-of-band command payloads (after the periods) */
#define IN_FLIGHT               4               /* 80 ms ahead of the DSP (normal media mode) */
#define RING_FRAMES             (RATE / 2)      /* what iOS has written and the DSP not yet taken: half a second */
#define RING_PREFILL            (2 * PERIOD_FRAMES) /* 40 ms jitter buffer before draining to DSP (normal media mode) */
#define QUIET_PERIODS           (5 * RATE / PERIOD_FRAMES)      /* the amplifiers off after 5 s of silence */

#define MRING_FRAMES            16384           /* 341 ms; a power of two */
#define MRING_KEEP              1920            /* 40 ms behind the DSP (normal recording mode) */
#define MRING_MOST              4800            /* more than 100 ms waiting: the oldest is skipped */
#define REF_RING_FRAMES         8192u           /* 170.6 ms aligned speaker reference ring (power of two) */

#ifndef REDWOOD_AUDIO_VOICE_NORMAL
#define REDWOOD_AUDIO_VOICE_NORMAL      0u
#define REDWOOD_AUDIO_VOICE_SPEAKER     1u
#define REDWOOD_AUDIO_VOICE_EARPIECE    2u
#endif
#ifndef REDWOOD_AUDIO_ROUTE_SPEAKER
#define REDWOOD_AUDIO_ROUTE_SPEAKER     0u
#define REDWOOD_AUDIO_ROUTE_RECEIVER    1u
#define REDWOOD_AUDIO_ROUTE_BT_A2DP     2u
#define REDWOOD_AUDIO_ROUTE_BT_HFP      3u
#define REDWOOD_AUDIO_ROUTE_USBC        4u
#define REDWOOD_AUDIO_ROUTE_MAX         REDWOOD_AUDIO_ROUTE_USBC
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
#define REDWOOD_AUDIO_REF_MAX_FRAMES    480u
struct redwood_audio_ref_chunk {
	uint32_t frames_req;
	uint32_t frames_got;
	uint32_t route;
	uint32_t active;
	int16_t  samples[REDWOOD_AUDIO_REF_MAX_FRAMES];
};
struct redwood_aec_config {
	uint32_t enable;
	uint32_t hpf_enable;
	uint32_t step_shift;
	uint32_t dtd_thresh_q8;
};
#endif

/*
 * Voice-mode low-latency parameters:
 *   - 40 ms prefill (1920 = 2 * PERIOD_FRAMES, leaves a full 20 ms cushion after each 960-frame pull
 *     so CoreAudio/VPIO jitter never triggers zero-padded underruns),
 *   - 2 * 20 ms DSP in-flight (40 ms max / 20 ms steady with race-free wakeup),
 *   - 100 ms trim cap (4800 > TIMESTAMP_PERIOD 1920, trimming back to 1920 >= PERIOD_FRAMES so a trim
 *     can NEVER self-inflict an underrun in the same period),
 *   - 20 ms mic keep (960 = 1 full ADSP capture period) / 60 ms mic cap (2880).
 *   Total max loopback budget = 40 + 40 + 20 = 100 ms (~80 ms steady, well inside VPIO AEC ~200 ms).
 */
#define VOICE_IN_FLIGHT         2u              /* 40 ms max (20 ms steady queued) DSP pipeline */
#define VOICE_RING_PREFILL      1920u           /* 40 ms prefill (>= 2 * PERIOD_FRAMES, zero-underrun) */
#define VOICE_RING_MOST         4800u           /* 100 ms cap (> TIMESTAMP_PERIOD, trims back to 1920) */
#define VOICE_PREFILL_FLUSH_MS  30u             /* 30 ms flush timeout for short voice prompts */
#define VOICE_MRING_KEEP        960u            /* 20 ms (1 full ADSP capture period) */
#define VOICE_MRING_MOST        2880u           /* 60 ms max capture backlog before skip */
#define VOICE_SPK_ROUTE_SPEAKER  0u
#define VOICE_SPK_ROUTE_RECEIVER 1u
#define VOICE_SPK_ROUTE_EXTERNAL 2u

#define FEEDER_IDLE_PARK_PERIODS 250u           /* >= 5 s silence @ 20 ms/period before screen-off park */
#define FEEDER_IDLE_PARK_MS      5000u          /* >= 5 s since last write/sound before park */
#define FEEDER_BRIGHT_PARK_PERIODS 500u         /* >= 10 s continuous bright silence with amps OFF */
#define FEEDER_BRIGHT_PARK_MS    10000u         /* >= 10 s since last write/sound before bright park */
#define FEEDER_SEND_MAX_RETRIES  5u             /* bounded transient GPR retry before fatal feeder stop */
#define HAKIOS_UNDERRUN_FADE_FRAMES 32u         /* 0.67 ms @ 48 kHz click-free underrun ramp */
#define MIC_IDLE_WAIT_MS         5000u          /* 0.2 Hz idle standby for mic_ios_thread (event-woken on open) */
#define AMP_WATCH_ACTIVE_MS      5u             /* 200 Hz while amps ON / voice active / route switching */
#define AMP_WATCH_IDLE_MS        200u           /* 5 Hz idle standby (event-woken in < 1 ms) */
#define DEFAULT_NX_BELOW         48u            /* 6.000 dB under Android Music (-2.125 dB) */
#define VOICE_SPK_BELOW_CAP      24u            /* 3.000 dB under Android Music during VoLTE speakerphone */

/*
 * Wave-63 NX789J Dual AW88261 (1115K) SmartPA Parity & Adaptive Low-Latency Game Audio:
 *   - Low-latency gaming playback cuts kernel queue from 120 ms (IN_FLIGHT=4 + 40 ms prefill)
 *     to 40-60 ms (IN_FLIGHT=2 + 20 ms prefill), auto-triggered by GAME preset or GPU >= 25%
 *     with 5 s hold-off hysteresis and automatic 20 -> 30 ms anti-underrun jitter backoff.
 *   - Stock-parity loudness & bass recovery uses -3.0 dB HW offset (-5.125 dB AW88261 reg 0x05),
 *     +6.0 dB pre-guard iOS speaker mix makeup, 120 Hz 1115K excursion-safe Butterworth HPF,
 *     symmetric 32768/32768 L/R trims, and -6.0 dBFS DRC threshold; VoLTE calls stay 100% untouched.
 */
#define LOWLAT_MODE_OFF                 0u
#define LOWLAT_MODE_FORCE               1u
#define LOWLAT_MODE_AUTO                2u
#define LOWLAT_REASON_OFF               0u
#define LOWLAT_REASON_MANUAL            1u
#define LOWLAT_REASON_GAME_PRESET       2u
#define LOWLAT_REASON_GPU_ACTIVE        3u
#define LOWLAT_REASON_VOICE             4u
#define LOWLAT_IN_FLIGHT                2u      /* 40 ms max / 20 ms steady DSP queue */
#define LOWLAT_RING_PREFILL             960u    /* 20 ms (1 full 20 ms period) */
#define LOWLAT_RING_BACKOFF_PREFILL     1440u   /* 30 ms adaptive jitter cushion on underrun burst */
#define LOWLAT_RING_TRIM_MAX            3840u   /* 80 ms backlog cap (trims back to 1920 >= 2*PERIOD) */
#define LOWLAT_PREFILL_FLUSH_MS         20u     /* 20 ms fast flush for game SFX & UI clicks */
#define LOWLAT_GPU_BUSY_ENTER           25u     /* >= 25% GPU busy triggers auto low-latency */
#define LOWLAT_GPU_HOLD_PERIODS         250u    /* 5 s hold-off hysteresis before leaving auto lowlat */
#define LOWLAT_UNDERRUN_WIN_PERIODS     250u    /* 5 s sliding window for >= 2 underruns -> backoff */
#define LOWLAT_BACKOFF_HOLD_PERIODS     750u    /* 15 s clean periods before relaxing 1440 -> 960 */

#define NX_W63_LOUDNESS_LEGACY          0u      /* below=48 (-6 dB), pre_gain=0, hpf=200 Hz */
#define NX_W63_LOUDNESS_STOCK_PARITY    1u      /* below=24 (-3 dB), pre_gain=48 (+6 dB), hpf=120 Hz */
#define NX_W63_BELOW_PARITY             24u     /* -3.000 dB under Android Music (-5.125 dB total) */
#define NX_W63_GAIN_PARITY              48u     /* +6.000 dB pre-guard iOS speaker mix makeup */
#define NX_W63_HPF_PARITY_HZ            120u    /* 120 Hz 1115K excursion-safe Butterworth HPF */
#define NX_W63_HPF_LEGACY_HZ            200u    /* 200 Hz legacy / VoLTE voice HPF */
#define NX_W63_DRC_THRESH_PARITY        16423u  /* -6.0 dBFS dynamic headroom */

struct hakios_dada_lowlat_state {
	bool     active;
	bool     backoff_active;
	uint32_t reason;
	uint32_t gpu_hold_rem;
	uint32_t underrun_win_rem;
	uint32_t underrun_win_cnt;
	uint32_t backoff_hold_rem;
	uint32_t backoff_count;
	uint32_t entries;
	uint32_t exits;
};

struct hakios_dada_voice_params {
	uint32_t play_prefill_frames;
	uint32_t play_in_flight;
	uint32_t play_ring_trim_max;
	uint32_t play_prefill_flush_ms;
	uint32_t mic_keep_frames;
	uint32_t mic_most_frames;
	uint32_t speaker_route;
	uint32_t loopback_budget_ms;
	bool hold_amps_on_dtx;
	bool hold_mic_warm_dtx;
	bool earpiece_mono_mix;
};

struct hakios_dada_route_plan {
	uint32_t route;
	uint32_t speaker_hw_route;      /* 0=dual speaker, 1=top earpiece profile=10, 2=external (amps OFF) */
	bool     local_amp_allowed;     /* false for BT_A2DP / BT_HFP / USBC */
	bool     local_mic_allowed;     /* false for BT_HFP (BT headset owns voice mic) */
	bool     earpiece_mono_mix;     /* true when routing to top earpiece 0x34 slot 1 */
	bool     aec_recommended;       /* true for local full-duplex voice (SPEAKER/RECEIVER) */
};

/*
 * NX789J live raw /dev/redwood-mic speech calibration (v24-all-r5):
 *   - AMIC3 (top unobstructed): peak=-2.9 dBFS, max20ms=-17.5 dBFS, hf=0.695
 *   - AMIC1 (bottom edge):      peak=-23.7 dBFS, max20ms=-31.8 dBFS, hf=0.327
 *   - AMIC4 (right side):       peak=-19.9 dBFS, max20ms=-27.1 dBFS, hf=0.306
 * Default primary AMIC is 3 (AMIC3), secondary 1 (AMIC1); overridable via dadamic_amic=1..5.
 */
#define HAKIOS_MIC_DEFAULT_PRIMARY_AMIC   3u
#define HAKIOS_MIC_DEFAULT_SECONDARY_AMIC 1u

struct hakios_dada_mic_hw_plan {
	uint32_t channels;              /* 1 or 2 */
	uint32_t period_bytes;          /* 1920 (1ch) or 3840 (2ch) */
	uint32_t dma_end_offset;        /* MIC_OFFSET + MIC_SLOTS * period_bytes (strictly < CMD_OFFSET) */
	uint8_t  primary_amic;          /* 1..5 */
	uint8_t  secondary_amic;        /* 1..5 */
	uint8_t  wcd_ch12_mux;          /* WCD_TX_NEW_CH12_MUX (0x3127): [2:0]=ADC1, [5:3]=ADC2 */
	uint8_t  wcd_hpf_mask;          /* WCD_ANA_TX_CH2 (0x300f): 0x40 (1ch) or 0x60 (2ch) */
	uint8_t  wcd_ana_mode_val;      /* WCD_CDC_TX_ANA_MODE_0_1 (0x3410): [3:0]=TXD0, [7:4]=TXD1 */
	uint8_t  wcd_dig_clk_mask;      /* WCD_CDC_DIG_CLK_CTL (0x3409): 0x10 (1ch) or 0x30 (2ch) */
	uint8_t  swr_dp1_ch_en;         /* SWRS_DP1_CH_EN / SWRM_DP_CTRL: 0x01 (1ch) or 0x03 (2ch) */
	uint32_t txm_dec1_enable;       /* 0 or 1 (LPASS TX Macro DEC1 @ 0x0108/0x0480) */
	uint32_t ar_ch_mask;            /* AudioReach CODEC_DMA_SOURCE mask: 0x1 (1ch) or 0x3 (2ch) */
};

#define HAKIOS_AEC_TAPS         64u
#define HAKIOS_AEC_DTD_HOLD     480u    /* 10 ms @ 48 kHz double-talk freeze hold */
#define HAKIOS_AEC_MIN_ENERGY   65536LL /* far-end energy floor (RMS >= 32 over 64 taps) */
#define HAKIOS_AEC_MAX_DW       4096    /* single-sample Q15 weight delta clamp (anti-burst) */
#define HAKIOS_AEC_DIV_STREAK   32u     /* 0.67 ms consecutive divergence window before guard */

struct hakios_dada_aec_state {
	int32_t  w[HAKIOS_AEC_TAPS];    /* Q15 adaptive FIR weights (clamped [-65536, 65536]) */
	int16_t  x[HAKIOS_AEC_TAPS];    /* far-end reference delay line (circular via x_pos) */
	uint32_t x_pos;
	int32_t  hpf_x1;                /* 150 Hz first-order DC/rumble HPF state */
	int32_t  hpf_y1;
	uint32_t dtd_hold;              /* remaining frames with weight updates frozen */
	uint32_t dtd_triggers;
	uint64_t frames_processed;
	uint64_t near_energy_acc;       /* sum of |near| for integer ERLE telemetry */
	uint64_t err_energy_acc;        /* sum of |err|  for integer ERLE telemetry */
	uint32_t div_guard_triggers;    /* Wave-16: divergence protection & weight pullback count */
	uint32_t div_bad_streak;        /* consecutive samples where |err| envelope > 1.25*|near| */
	uint32_t near_win_env;          /* Q0 short-window |near| envelope (shift-IIR tau ~32) */
	uint32_t err_win_env;           /* Q0 short-window |err|  envelope (shift-IIR tau ~32) */
};

void hakios_dada_voice_params_for(uint32_t mode, struct hakios_dada_voice_params *out);
void hakios_dada_earpiece_mono_mix(int16_t *pcm, uint32_t frames);
bool hakios_dada_amp_should_power_on(uint32_t mode, bool amps_on, bool given_up, bool muted,
    uint64_t now_ticks, uint64_t sounded_ticks, uint64_t start_window_ticks);
bool hakios_dada_amp_should_power_off(uint32_t mode, bool amps_on,
    uint64_t now_ticks, uint64_t sounded_ticks, uint64_t quiet_window_ticks);
bool hakios_dada_mic_should_teardown(uint32_t mode, bool keep_warm, bool up, uint32_t wants, bool quiescing);
uint32_t hakios_dada_mic_up_retry_plan(uint32_t consecutive_fails, uint32_t wants, bool quiescing,
    uint32_t *backoff_ms_out);
uint64_t hakios_dada_mring_adjust_read(uint32_t mode, uint64_t written, uint64_t *read_pos,
    bool *primed, uint64_t *skipped, uint64_t *dry, uint64_t want);
void hakios_dada_audio_plan_route(uint32_t route, uint32_t vmode, struct hakios_dada_route_plan *out);
void hakios_dada_mic_plan_hw(const struct redwood_mic_config *cfg, uint32_t adc_mode,
    struct hakios_dada_mic_hw_plan *out);
void hakios_dada_aec_reset(struct hakios_dada_aec_state *st);
void hakios_dada_aec_process(struct hakios_dada_aec_state *st, const struct redwood_aec_config *cfg,
    const int16_t *far_ref, int16_t *near_inout, uint32_t frames);
uint32_t hakios_dada_aec_erle_x10(const struct hakios_dada_aec_state *st);
void hakios_dada_mic_dual_beam_mix(const int16_t *stereo_in, int16_t *mono_out, uint32_t frames);
uint32_t hakios_dada_play_ring_plan(uint32_t mode, uint32_t ring_head_val, uint32_t *ring_tail_p,
    bool *ring_primed_p, uint32_t *empty_periods_p, uint32_t *trims_p,
    uint64_t now_ticks, uint64_t last_write_ticks, uint64_t flush_ticks);
bool hakios_dada_feeder_can_park(bool idle_en, bool panel_off, bool amps_on,
    uint32_t vmode, uint32_t ring_avail, uint32_t mic_wants,
    bool depop_busy, uint32_t silent_periods,
    uint64_t now_ticks, uint64_t last_activity_ticks, uint64_t min_quiet_ticks);
uint32_t hakios_dada_amp_watcher_sleep_ms(bool amps_on, uint32_t vmode,
    bool route_pending, uint32_t depop_wait_ticks);
uint32_t hakios_dada_amp_watcher_sleep_ms_ex(bool amps_on, uint32_t vmode,
    bool route_pending, uint32_t depop_wait_ticks, bool local_amp_allowed, bool panel_off);
bool hakios_dada_feeder_can_park_ex(bool idle_en, bool panel_off, bool amps_on,
    uint32_t vmode, uint32_t ring_avail, uint32_t mic_wants,
    bool depop_busy, uint32_t silent_periods,
    uint64_t now_ticks, uint64_t last_activity_ticks, uint64_t min_quiet_ticks,
    bool local_amp_allowed);
bool hakios_dada_depop_local_ready(bool local_amp_allowed, bool has_nx_amp,
    uint32_t want_spk_route, uint32_t hw_spk_route);
bool hakios_dada_depop_local_ready_ex(bool local_amp_allowed, bool has_nx_amp,
    uint32_t want_spk_route, uint32_t hw_spk_route, bool amps_on, bool hold_amps_on_dtx);
uint32_t hakios_dada_depop_route_key(uint32_t resolved_route, uint32_t vmode);
void hakios_dada_depop_decode_key(uint32_t key, uint32_t *route_out, uint32_t *vmode_out);
uint32_t hakios_dada_effective_below(uint32_t base_below, uint32_t spk_hw_route,
    uint32_t vmode, uint32_t ios_extra);
bool hakios_dada_feeder_can_park_w21(bool idle_en, bool panel_off, bool amps_on,
    uint32_t vmode, uint32_t ring_avail, uint32_t mic_wants,
    bool depop_busy, uint32_t silent_periods,
    uint64_t now_ticks, uint64_t last_activity_ticks,
    uint64_t min_quiet_ticks, uint64_t bright_quiet_ticks,
    bool local_amp_allowed);
bool hakios_dada_feeder_send_retry_plan(uint32_t consecutive_fails, uint32_t *backoff_ms_out);
void hakios_dada_underrun_conceal(int16_t *pcm, uint32_t take, uint32_t period_frames);
void hakios_dada_underrun_recover_fadein(int16_t *pcm, uint32_t take);
uint32_t hakios_dada_mic_idle_wait_ms(void);

void
hakios_dada_voice_params_for(uint32_t mode, struct hakios_dada_voice_params *out)
{
	if (out == NULL) {
		return;
	}
	if (mode == REDWOOD_AUDIO_VOICE_SPEAKER || mode == REDWOOD_AUDIO_VOICE_EARPIECE) {
		out->play_prefill_frames = VOICE_RING_PREFILL;
		out->play_in_flight = VOICE_IN_FLIGHT;
		out->play_ring_trim_max = VOICE_RING_MOST;
		out->play_prefill_flush_ms = VOICE_PREFILL_FLUSH_MS;
		out->mic_keep_frames = VOICE_MRING_KEEP;
		out->mic_most_frames = VOICE_MRING_MOST;
		out->speaker_route = (mode == REDWOOD_AUDIO_VOICE_EARPIECE) ?
		    VOICE_SPK_ROUTE_RECEIVER : VOICE_SPK_ROUTE_SPEAKER;
		out->loopback_budget_ms =
		    ((out->play_prefill_frames + out->play_in_flight * PERIOD_FRAMES + out->mic_keep_frames) * 1000u) / RATE;
		out->hold_amps_on_dtx = true;
		out->hold_mic_warm_dtx = true;
		out->earpiece_mono_mix = (mode == REDWOOD_AUDIO_VOICE_EARPIECE);
	} else {
		out->play_prefill_frames = RING_PREFILL;
		out->play_in_flight = IN_FLIGHT;
		out->play_ring_trim_max = 0u;
		out->play_prefill_flush_ms = 40u;
		out->mic_keep_frames = MRING_KEEP;
		out->mic_most_frames = MRING_MOST;
		out->speaker_route = VOICE_SPK_ROUTE_SPEAKER;
		out->loopback_budget_ms =
		    ((out->play_prefill_frames + out->play_in_flight * PERIOD_FRAMES + out->mic_keep_frames) * 1000u) / RATE;
		out->hold_amps_on_dtx = false;
		out->hold_mic_warm_dtx = false;
		out->earpiece_mono_mix = false;
	}
}

/*
 * Downmix stereo PCM to mono and mirror into BOTH I2S slots (L & R).
 * Stock NX789J aw882xx_acf.bin sets top earpiece amp 0x34 (dev=1) AW_I2SCTRL (0x06) = 0x34e8
 * (CHSEL=0b01 = Left slot pcm[2*i]) for both Music and Receiver profile=10, while bottom amp
 * 0x35 is hardware powered OFF & muted (PWDN|AMPPD|HMUTE) in Receiver route. Mirroring both
 * slots guarantees audible earpiece output regardless of CHSEL and full-level VPIO reference.
 */
void
hakios_dada_earpiece_mono_mix(int16_t *pcm, uint32_t frames)
{
	if (pcm == NULL) {
		return;
	}
	for (uint32_t i = 0; i < frames; i++) {
		int32_t mix = ((int32_t)pcm[2 * i] + (int32_t)pcm[2 * i + 1]) / 2;

		pcm[2 * i] = (int16_t)mix;
		pcm[2 * i + 1] = (int16_t)mix;
	}
}

bool
hakios_dada_amp_should_power_on(uint32_t mode, bool amps_on, bool given_up, bool muted,
    uint64_t now_ticks, uint64_t sounded_ticks, uint64_t start_window_ticks)
{
	struct hakios_dada_voice_params vp;

	if (amps_on || given_up || muted) {
		return false;
	}
	hakios_dada_voice_params_for(mode, &vp);
	if (vp.hold_amps_on_dtx) {
		return true;    /* keep amps hot immediately in voice mode to prevent first-syllable clipping */
	}
	return sounded_ticks != 0 && now_ticks >= sounded_ticks && (now_ticks - sounded_ticks) < start_window_ticks;
}

bool
hakios_dada_amp_should_power_off(uint32_t mode, bool amps_on,
    uint64_t now_ticks, uint64_t sounded_ticks, uint64_t quiet_window_ticks)
{
	struct hakios_dada_voice_params vp;

	if (!amps_on) {
		return false;
	}
	hakios_dada_voice_params_for(mode, &vp);
	if (vp.hold_amps_on_dtx) {
		return false;   /* disable 3 s silence power-off during VoLTE DTX pauses */
	}
	return sounded_ticks == 0 || (now_ticks >= sounded_ticks && (now_ticks - sounded_ticks) >= quiet_window_ticks);
}

bool
hakios_dada_mic_should_teardown(uint32_t mode, bool keep_warm, bool up, uint32_t wants, bool quiescing)
{
	struct hakios_dada_voice_params vp;

	if (keep_warm || !up || wants != 0u || quiescing) {
		return false;
	}
	hakios_dada_voice_params_for(mode, &vp);
	return !vp.hold_mic_warm_dtx;
}

/*
 * Wave-16 WCD9395 cold-start retry & self-healing backoff planner:
 *   - Return 0: stop retrying (quiescing or client already closed / wants==0 -> reset fails).
 *   - Return 1: retry after *backoff_ms_out (200 ms -> 500 ms bounded backoff for transient PRM/SWR busy).
 *   - Return 2: wait passively until all clients close (wants==0) and then reset mic_up_fails=0 so
 *     the kernel mic_ios_thread NEVER permanently kills itself on a transient 3x bring-up failure.
 */
uint32_t
hakios_dada_mic_up_retry_plan(uint32_t consecutive_fails, uint32_t wants, bool quiescing,
    uint32_t *backoff_ms_out)
{
	if (backoff_ms_out != NULL) {
		*backoff_ms_out = 0u;
	}
	if (quiescing || wants == 0u) {
		return 0u;
	}
	if (consecutive_fails >= 3u) {
		return 2u;
	}
	if (backoff_ms_out != NULL) {
		*backoff_ms_out = (consecutive_fails <= 1u) ? 200u : 500u;
	}
	return 1u;
}

uint64_t
hakios_dada_mring_adjust_read(uint32_t mode, uint64_t written, uint64_t *read_pos,
    bool *primed, uint64_t *skipped, uint64_t *dry, uint64_t want)
{
	struct hakios_dada_voice_params vp;
	uint64_t avail;

	hakios_dada_voice_params_for(mode, &vp);
	avail = written - *read_pos;
	if (avail > vp.mic_most_frames) {
		*skipped += avail - vp.mic_keep_frames;
		*read_pos = written - vp.mic_keep_frames;
		avail = vp.mic_keep_frames;
	}
	if (!*primed) {
		if (avail < vp.mic_keep_frames) {
			return 0;
		}
		*primed = true;
	}
	if (avail < want) {
		(*dry)++;
		/* Keep delivering partial samples without stalling 40 ms on minor jitter;
		 * only re-prime if the ring completely drains to 0 samples. */
		if (avail == 0u) {
			*primed = false;
		}
	}
	return avail;
}

/* Unified 5-way dynamic audio route arbitration (backward-compatible with M7 voice_mode). */
void
hakios_dada_audio_plan_route(uint32_t route, uint32_t vmode, struct hakios_dada_route_plan *out)
{
	if (out == NULL) {
		return;
	}
	if (route > REDWOOD_AUDIO_ROUTE_MAX) {
		route = REDWOOD_AUDIO_ROUTE_SPEAKER;
	}
	/* Preserve M7 voice_mode==EARPIECE behavior whenever route has not explicitly selected external BT/USB-C */
	if (route == REDWOOD_AUDIO_ROUTE_SPEAKER && vmode == REDWOOD_AUDIO_VOICE_EARPIECE) {
		route = REDWOOD_AUDIO_ROUTE_RECEIVER;
	}
	out->route = route;
	switch (route) {
	case REDWOOD_AUDIO_ROUTE_RECEIVER:
		out->speaker_hw_route = VOICE_SPK_ROUTE_RECEIVER;
		out->local_amp_allowed = true;
		out->local_mic_allowed = true;
		out->earpiece_mono_mix = true;
		out->aec_recommended = (vmode != REDWOOD_AUDIO_VOICE_NORMAL);
		break;
	case REDWOOD_AUDIO_ROUTE_BT_A2DP:
		out->speaker_hw_route = VOICE_SPK_ROUTE_EXTERNAL;
		out->local_amp_allowed = false;
		out->local_mic_allowed = true;
		out->earpiece_mono_mix = false;
		out->aec_recommended = false;
		break;
	case REDWOOD_AUDIO_ROUTE_BT_HFP:
		out->speaker_hw_route = VOICE_SPK_ROUTE_EXTERNAL;
		out->local_amp_allowed = false;
		out->local_mic_allowed = false;
		out->earpiece_mono_mix = false;
		out->aec_recommended = false;
		break;
	case REDWOOD_AUDIO_ROUTE_USBC:
		out->speaker_hw_route = VOICE_SPK_ROUTE_EXTERNAL;
		out->local_amp_allowed = false;
		out->local_mic_allowed = true;
		out->earpiece_mono_mix = false;
		out->aec_recommended = false;
		break;
	case REDWOOD_AUDIO_ROUTE_SPEAKER:
	default:
		out->speaker_hw_route = VOICE_SPK_ROUTE_SPEAKER;
		out->local_amp_allowed = true;
		out->local_mic_allowed = true;
		out->earpiece_mono_mix = false;
		out->aec_recommended = (vmode == REDWOOD_AUDIO_VOICE_SPEAKER);
		break;
	}
}

/* Compute exact WCD9395 + SoundWire DP1 + LPASS TX Macro + AudioReach 1ch/2ch hardware plan. */
void
hakios_dada_mic_plan_hw(const struct redwood_mic_config *cfg, uint32_t adc_mode,
    struct hakios_dada_mic_hw_plan *out)
{
	uint32_t ch = 1u;
	uint32_t pri = HAKIOS_MIC_DEFAULT_PRIMARY_AMIC, sec = HAKIOS_MIC_DEFAULT_SECONDARY_AMIC;
	uint32_t am = adc_mode & 0x0fu;

	if (out == NULL) {
		return;
	}
	if (cfg != NULL) {
		if (cfg->mode == REDWOOD_MIC_MODE_STEREO || cfg->mode == REDWOOD_MIC_MODE_DUAL_BEAM ||
		    cfg->channels >= 2u) {
			ch = 2u;
		}
		if (cfg->primary_amic >= 1u && cfg->primary_amic <= 5u) {
			pri = cfg->primary_amic;
		}
		if (cfg->secondary_amic >= 1u && cfg->secondary_amic <= 5u) {
			sec = cfg->secondary_amic;
		}
	}
	if (ch == 2u && sec == pri) {
		sec = (pri == HAKIOS_MIC_DEFAULT_PRIMARY_AMIC) ?
		    HAKIOS_MIC_DEFAULT_SECONDARY_AMIC : HAKIOS_MIC_DEFAULT_PRIMARY_AMIC;
	}
	out->channels = ch;
	out->period_bytes = (ch == 2u) ? MIC_STEREO_PERIOD : MIC_PERIOD;
	out->dma_end_offset = MIC_OFFSET + MIC_SLOTS * out->period_bytes;
	out->primary_amic = (uint8_t)pri;
	out->secondary_amic = (uint8_t)sec;
	out->wcd_ch12_mux = (uint8_t)((pri & 0x07u) | ((ch == 2u) ? ((sec & 0x07u) << 3) : 0u));
	out->wcd_hpf_mask = (ch == 2u) ? 0x60u : 0x40u;                 /* HPF1_INIT | (HPF2_INIT) */
	out->wcd_ana_mode_val = (uint8_t)(am | ((ch == 2u) ? (am << 4) : 0u));
	out->wcd_dig_clk_mask = (ch == 2u) ? 0x30u : 0x10u;             /* TXD0_CLK_EN | (TXD1_CLK_EN) */
	out->swr_dp1_ch_en = (ch == 2u) ? 0x03u : 0x01u;                /* DP1 ch1 (+ ch2) */
	out->txm_dec1_enable = (ch == 2u) ? 1u : 0u;
	out->ar_ch_mask = (ch == 2u) ? 0x03u : 0x01u;
}

static inline int16_t
sat_i16(int32_t v)
{
	if (v > 32767) {
		return 32767;
	}
	if (v < -32768) {
		return -32768;
	}
	return (int16_t)v;
}

void
hakios_dada_aec_reset(struct hakios_dada_aec_state *st)
{
	if (st == NULL) {
		return;
	}
	memset(st, 0, sizeof(*st));
}

/*
 * Pure fixed-point (FP_ARITH=0) 48 kHz 64-tap Q15 NLMS echo canceller + 150 Hz DC/rumble HPF +
 * Geigel double-talk detector (DTD). Operates in-place on near-end mono PCM using aligned far-end
 * speaker reference samples. Single 64-bit integer divide per sample (zero 128-bit helpers).
 */
void
hakios_dada_aec_process(struct hakios_dada_aec_state *st, const struct redwood_aec_config *cfg,
    const int16_t *far_ref, int16_t *near_inout, uint32_t frames)
{
	uint32_t step_shift = 3u;
	uint32_t dtd_q8 = 218u; /* ~0.85 (avoids false freeze on loud speakerphone echo) */
	bool do_hpf = true;

	if (st == NULL || near_inout == NULL || frames == 0u) {
		return;
	}
	if (cfg != NULL) {
		if (!cfg->enable) {
			return;
		}
		do_hpf = (cfg->hpf_enable != 0u);
		step_shift = cfg->step_shift;
		if (step_shift < 1u) {
			step_shift = 1u;
		} else if (step_shift > 6u) {
			step_shift = 6u;
		}
		if (cfg->dtd_thresh_q8 >= 32u && cfg->dtd_thresh_q8 <= 512u) {
			dtd_q8 = cfg->dtd_thresh_q8;
		}
	}

	for (uint32_t n = 0; n < frames; n++) {
		int32_t near_in = (int32_t)near_inout[n];
		int32_t d;

		/* 1. Optional 150 Hz first-order high-pass filter (alpha = 32113/32768 = 0.9800, trunc-toward-zero -> 0 DC limit cycle) */
		if (do_hpf) {
			int64_t hpf_prod = (int64_t)32113 * (int64_t)st->hpf_y1;
			int32_t hpf_decay = (hpf_prod >= 0) ? (int32_t)(hpf_prod >> 15) :
			    -(int32_t)((-hpf_prod) >> 15);
			int32_t y = near_in - st->hpf_x1 + hpf_decay;
			if (y > 65536) {
				y = 65536;
			} else if (y < -65536) {
				y = -65536;
			}
			st->hpf_x1 = near_in;
			st->hpf_y1 = y;
			d = sat_i16(y);
		} else {
			d = near_in;
		}

		int16_t far_s = (far_ref != NULL) ? far_ref[n] : 0;
		st->x_pos = (st->x_pos == 0u) ? (HAKIOS_AEC_TAPS - 1u) : (st->x_pos - 1u);
		st->x[st->x_pos] = far_s;

		/* 2. Compute FIR echo estimate y_hat, far-end energy, and Geigel peak */
		int64_t acc = 0;
		int64_t energy = 0;
		int32_t far_peak = 0;
		uint32_t idx = st->x_pos;

		for (uint32_t k = 0; k < HAKIOS_AEC_TAPS; k++) {
			int32_t xk = (int32_t)st->x[idx];
			int32_t ax = xk < 0 ? -xk : xk;

			if (ax > far_peak) {
				far_peak = ax;
			}
			acc += (int64_t)st->w[k] * (int64_t)xk;
			energy += (int64_t)xk * (int64_t)xk;
			idx++;
			if (idx == HAKIOS_AEC_TAPS) {
				idx = 0;
			}
		}

		int32_t y_hat = (int32_t)redwood_dsp_rshift_sym(acc, 15u);
		int32_t err = d - y_hat;
		int16_t err16 = sat_i16(err);

		int32_t near_abs = d < 0 ? -d : d;
		int32_t err_abs = err16 < 0 ? -(int32_t)err16 : (int32_t)err16;

		/*
		 * 2b. Wave-16 Divergence Guard (pure integer shift-IIR tau ~32 samples = 0.67 ms):
		 *     if adaptive residual sustains > 1.25 * near_in + 512 during far-end playback
		 *     (acoustic path jump or missed intense double-talk), fall back cleanly to raw
		 *     near-end PCM and halve FIR weights so speakerphone NEVER howls or amplifies echo.
		 */
		st->near_win_env = (uint32_t)((int32_t)st->near_win_env +
		    (((int32_t)near_abs - (int32_t)st->near_win_env) >> 5));
		st->err_win_env = (uint32_t)((int32_t)st->err_win_env +
		    (((int32_t)err_abs - (int32_t)st->err_win_env) >> 5));
		if (far_peak > 64 &&
		    st->err_win_env > st->near_win_env + (st->near_win_env >> 2) + 512u) {
			if (++st->div_bad_streak >= HAKIOS_AEC_DIV_STREAK) {
				for (uint32_t k = 0; k < HAKIOS_AEC_TAPS; k++) {
					st->w[k] = (int32_t)redwood_dsp_rshift_sym((int64_t)st->w[k], 1u);
				}
				st->dtd_hold = HAKIOS_AEC_DTD_HOLD;
				st->div_guard_triggers++;
				st->div_bad_streak = 0u;
				st->err_win_env = st->near_win_env;
				err16 = sat_i16(d);
				err_abs = err16 < 0 ? -(int32_t)err16 : (int32_t)err16;
			}
		} else {
			st->div_bad_streak = 0u;
		}

		near_inout[n] = err16;
		st->near_energy_acc += (uint64_t)near_abs;
		st->err_energy_acc += (uint64_t)err_abs;
		st->frames_processed++;

		/* 3. Geigel double-talk detector: freeze adaptation while near-end speech dominates */
		if (far_peak > 64) {
			int32_t dtd_lim = (int32_t)(((int64_t)far_peak * (int64_t)dtd_q8) >> 8) + 256;
			if (near_abs > dtd_lim) {
				if (st->dtd_hold == 0u) {
					st->dtd_triggers++;
				}
				st->dtd_hold = HAKIOS_AEC_DTD_HOLD;
			} else if (st->dtd_hold > 0u) {
				st->dtd_hold--;
			}
		} else {
			/* Decay DTD hold across far-end silence pauses so adaptation unfreezes cleanly. */
			if (st->dtd_hold > 0u) {
				st->dtd_hold--;
			}
			continue; /* far-end silent: skip adaptation to preserve converged weights */
		}

		/* 4. Normalized LMS adaptation (Q15 weights with tiny leak, energy floor & delta clamp) */
		if (st->dtd_hold == 0u && energy >= HAKIOS_AEC_MIN_ENERGY) {
			int64_t denom_s7 = (energy + (1LL << 22)) >> 7; /* >= 32768, guaranteed non-zero */
			int64_t scale = 1LL << (24u - step_shift);
			int64_t step_q24 = ((int64_t)err16 * scale) / denom_s7;

			idx = st->x_pos;
			for (uint32_t k = 0; k < HAKIOS_AEC_TAPS; k++) {
				int32_t xk = (int32_t)st->x[idx];
				int32_t dw = (int32_t)redwood_dsp_rshift_sym(step_q24 * (int64_t)xk, 16u);
				if (dw > HAKIOS_AEC_MAX_DW) {
					dw = HAKIOS_AEC_MAX_DW;
				} else if (dw < -HAKIOS_AEC_MAX_DW) {
					dw = -HAKIOS_AEC_MAX_DW;
				}
				int32_t leak = (int32_t)redwood_dsp_rshift_sym((int64_t)st->w[k], 15u);
				int32_t wk = st->w[k] - leak + dw;

				if (wk > 65536) {
					wk = 65536;
				} else if (wk < -65536) {
					wk = -65536;
				}
				st->w[k] = wk;
				idx++;
				if (idx == HAKIOS_AEC_TAPS) {
					idx = 0;
				}
			}
		}
	}
}

/* Integer ERLE estimate in tenths of dB (20 * log10(near_abs / err_abs), FP_ARITH=0). */
uint32_t
hakios_dada_aec_erle_x10(const struct hakios_dada_aec_state *st)
{
	if (st == NULL || st->err_energy_acc == 0u || st->near_energy_acc <= st->err_energy_acc) {
		return 0u;
	}
	/* Coarse integer 20*log10(ratio) via bit-length + linear mantissa interpolation (0.5 dB precision) */
	uint64_t num = st->near_energy_acc;
	uint64_t den = st->err_energy_acc;
	uint32_t db10 = 0u;

	while (num >= den * 2u && db10 < 480u) {
		den *= 2u;
		db10 += 60u; /* +6.0 dB per factor of 2 in amplitude */
	}
	/* Fine interpolation inside [1.0, 2.0) -> +0..6.0 dB */
	if (den > 0u && num > den) {
		uint64_t rem_q8 = ((num - den) * 256u) / den;
		db10 += (uint32_t)((rem_q8 * 60u) / 256u);
	}
	return db10;
}

/* Dual-mic primary-focused voice beamformer: 0.75 * Bottom(L) + 0.25 * Top(R) with soft saturation. */
void
hakios_dada_mic_dual_beam_mix(const int16_t *stereo_in, int16_t *mono_out, uint32_t frames)
{
	if (stereo_in == NULL || mono_out == NULL) {
		return;
	}
	for (uint32_t i = 0; i < frames; i++) {
		int32_t l = (int32_t)stereo_in[2u * i];
		int32_t r = (int32_t)stereo_in[2u * i + 1u];
		int32_t v = (3 * l + r) / 4;

		mono_out[i] = sat_i16(v);
	}
}

/*
 * Bound speaker reference ring lag for VPIO & kernel AEC:
 *   - Snaps stale cursor back within 20..40 ms (1..2 periods) of live DAC output
 *     instead of drifting up to 150 ms stale after call transitions or pauses.
 *   - Guards against cursor > written under reset/wrap conditions.
 */
uint32_t
hakios_dada_ref_ring_adjust(uint64_t written, uint64_t *cursor, uint32_t want)
{
	if (cursor == NULL || want == 0u) {
		return 0u;
	}
	uint64_t keep = (want > PERIOD_FRAMES) ? (uint64_t)want : (uint64_t)PERIOD_FRAMES;
	if (keep > written) {
		keep = written;
	}
	if (*cursor > written || (written - *cursor) > (uint64_t)(2u * PERIOD_FRAMES)) {
		*cursor = written - keep;
	}
	uint64_t avail = written - *cursor;
	return (avail > want) ? want : (uint32_t)avail;
}

/*
 * Playback ring pull planner (shared by kernel fill_period() and host ASan/UBSan tests):
 *   - Collapses stale backlog above play_ring_trim_max down to max(play_prefill_frames, PERIOD_FRAMES)
 *     so a trim NEVER leaves < PERIOD_FRAMES (eliminates the trim -> immediate underrun sawtooth).
 *   - On an isolated partial drain (0 < avail < PERIOD_FRAMES), plays the remaining tail and re-arms
 *     ring_primed=false so continuous streams recover cleanly to full prefill instead of stuttering.
 */
uint32_t
hakios_dada_play_ring_plan(uint32_t mode, uint32_t ring_head_val, uint32_t *ring_tail_p,
    bool *ring_primed_p, uint32_t *empty_periods_p, uint32_t *trims_p,
    uint64_t now_ticks, uint64_t last_write_ticks, uint64_t flush_ticks)
{
	struct hakios_dada_voice_params vp;
	uint32_t avail;

	if (ring_tail_p == NULL || ring_primed_p == NULL || empty_periods_p == NULL) {
		return 0u;
	}
	hakios_dada_voice_params_for(mode, &vp);
	avail = ring_head_val - *ring_tail_p;

	if (vp.play_ring_trim_max != 0u && avail > vp.play_ring_trim_max) {
		uint32_t target = vp.play_prefill_frames >= PERIOD_FRAMES ?
		    vp.play_prefill_frames : PERIOD_FRAMES;
		uint32_t drop = avail - target;

		*ring_tail_p += drop;
		avail = target;
		if (trims_p != NULL) {
			(*trims_p)++;
		}
	}
	if (!*ring_primed_p) {
		if (avail >= vp.play_prefill_frames ||
		    (avail > 0u && flush_ticks != 0u && now_ticks >= last_write_ticks &&
		    (now_ticks - last_write_ticks) >= flush_ticks)) {
			*ring_primed_p = true;
			*empty_periods_p = 0u;
		}
	}
	if (!*ring_primed_p) {
		return 0u;
	}
	if (avail == 0u) {
		(*empty_periods_p)++;
		if (*empty_periods_p >= 2u) {
			*ring_primed_p = false;
		}
		return 0u;
	}
	*empty_periods_p = 0u;
	if (avail < PERIOD_FRAMES) {
		*ring_primed_p = false;
		return avail;
	}
	return PERIOD_FRAMES;
}

/*
 * Screen-off idle feeder park gate:
 * parks feeder() (stopping silent 50 Hz GPR OP_WRITE submissions while keeping SG_SPEAKER + SG_PLAY
 * running so MI2S BCLK never drops) ONLY when display is dark, amps are OFF, normal mode, ring empty,
 * mic closed, no de-pop crossfade in flight, and >= 5 s continuous silence have elapsed.
 */
bool
hakios_dada_feeder_can_park(bool idle_en, bool panel_off, bool amps_on,
    uint32_t vmode, uint32_t ring_avail, uint32_t mic_wants,
    bool depop_busy, uint32_t silent_periods,
    uint64_t now_ticks, uint64_t last_activity_ticks, uint64_t min_quiet_ticks)
{
	if (!idle_en || !panel_off || amps_on || vmode != REDWOOD_AUDIO_VOICE_NORMAL ||
	    ring_avail != 0u || mic_wants != 0u || depop_busy ||
	    silent_periods < FEEDER_IDLE_PARK_PERIODS) {
		return false;
	}
	if (last_activity_ticks != 0u &&
	    (now_ticks < last_activity_ticks || (now_ticks - last_activity_ticks) < min_quiet_ticks)) {
		return false;
	}
	return true;
}

/*
 * AW88261 watcher sleep policy: 5 ms (200 Hz) while amps are ON, in voice mode, or awaiting route/depop;
 * 200 ms (5 Hz) when fully idle (event-woken in < 1 ms on sound, volume, route, or voice_mode change).
 */
uint32_t
hakios_dada_amp_watcher_sleep_ms(bool amps_on, uint32_t vmode,
    bool route_pending, uint32_t depop_wait_ticks)
{
	if (amps_on || vmode != REDWOOD_AUDIO_VOICE_NORMAL || route_pending || depop_wait_ticks != 0u) {
		return AMP_WATCH_ACTIVE_MS;
	}
	return AMP_WATCH_IDLE_MS;
}

/*
 * Wave-14 external-route & dark-idle watcher sleep policy:
 *   - Route switch or de-pop fade-out pending: 5 ms (200 Hz) for deterministic switchover.
 *   - External route active (BT A2DP / BT HFP / USB-C) with local amps OFF: 1000 ms (1 Hz,
 *     eliminating 200 Hz spin during BT HFP calls; event-woken in < 1 ms on route/sound change).
 *   - Dark screen idle with amps OFF and normal mode: 1000 ms (1 Hz).
 */
uint32_t
hakios_dada_amp_watcher_sleep_ms_ex(bool amps_on, uint32_t vmode,
    bool route_pending, uint32_t depop_wait_ticks, bool local_amp_allowed, bool panel_off)
{
	if (route_pending || depop_wait_ticks != 0u) {
		return AMP_WATCH_ACTIVE_MS;
	}
	if (!amps_on && !local_amp_allowed) {
		return 1000u;
	}
	if (!amps_on && panel_off && vmode == REDWOOD_AUDIO_VOICE_NORMAL) {
		return 1000u;
	}
	return hakios_dada_amp_watcher_sleep_ms(amps_on, vmode, route_pending, depop_wait_ticks);
}

/*
 * Wave-14 extended feeder park gate:
 * Preserves all 11 screen-off local guards via hakios_dada_feeder_can_park(), AND additionally
 * allows parking the silent 50 Hz ADSP playback feeder after 0.5 s (25 periods) whenever an
 * external route (BT A2DP / BT HFP / USB-C) owns playback with local amps OFF and de-pop idle.
 */
bool
hakios_dada_feeder_can_park_ex(bool idle_en, bool panel_off, bool amps_on,
    uint32_t vmode, uint32_t ring_avail, uint32_t mic_wants,
    bool depop_busy, uint32_t silent_periods,
    uint64_t now_ticks, uint64_t last_activity_ticks, uint64_t min_quiet_ticks,
    bool local_amp_allowed)
{
	if (hakios_dada_feeder_can_park(idle_en, panel_off, amps_on, vmode, ring_avail,
	    mic_wants, depop_busy, silent_periods, now_ticks, last_activity_ticks, min_quiet_ticks)) {
		return true;
	}
	if (idle_en && !local_amp_allowed && !amps_on && !depop_busy && silent_periods >= 25u) {
		return true;
	}
	return false;
}

/*
 * Wave-14 deterministic feeder <-> AW88261 watcher de-pop handshake:
 * Holds local playback at exact zero until nx_amp_watcher_thread() finishes reprogramming the
 * AW88261 hardware route profile (SPEAKER <-> RECEIVER <-> EXTERNAL), preventing fade-in races
 * and hard-cut clicks across rapid VoLTE / BT route transitions.
 */
bool
hakios_dada_depop_local_ready(bool local_amp_allowed, bool has_nx_amp,
    uint32_t want_spk_route, uint32_t hw_spk_route)
{
	if (!local_amp_allowed) {
		return false;
	}
	if (has_nx_amp && want_spk_route != hw_spk_route) {
		return false;
	}
	return true;
}

/*
 * Wave-19 extended VoLTE amp-ready de-pop gate (FP_ARITH=0):
 * Preserves hakios_dada_depop_local_ready() for normal media playback, and additionally holds
 * digital PCM at exact zero during active VoLTE calls (hold_amps_on_dtx == true) until
 * nx_amp_watcher_thread() finishes redwood_speaker_start() + volume ramp and sets amps_on=true,
 * preventing premature fade-in clipping and unmute pops on BT_HFP/A2DP -> RECEIVER/SPEAKER switches.
 */
bool
hakios_dada_depop_local_ready_ex(bool local_amp_allowed, bool has_nx_amp,
    uint32_t want_spk_route, uint32_t hw_spk_route, bool amps_on, bool hold_amps_on_dtx)
{
	if (!hakios_dada_depop_local_ready(local_amp_allowed, has_nx_amp, want_spk_route, hw_spk_route)) {
		return false;
	}
	if (has_nx_amp && hold_amps_on_dtx && !amps_on) {
		return false;
	}
	return true;
}

/*
 * Wave-19 zero-pop DSP & route crossfade key (FP_ARITH=0):
 * Encodes both resolved audio route (bits [3:0]) and active DSP voice mode (bits [7:4]:
 * NORMAL vs VOICE_SPEAKER vs VOICE_EARPIECE) into a single depop token so both route switches
 * and live Music EQ <-> VoLTE +8.5 dB voice_dl swaps crossfade strictly through exact zero
 * without wiping biquad/DRC state or jumping +8.5 dB at full scale.
 */
uint32_t
hakios_dada_depop_route_key(uint32_t resolved_route, uint32_t vmode)
{
	uint32_t dsp_vm = REDWOOD_AUDIO_VOICE_NORMAL;

	if (resolved_route == REDWOOD_AUDIO_ROUTE_RECEIVER) {
		dsp_vm = REDWOOD_AUDIO_VOICE_EARPIECE;
	} else if (resolved_route == REDWOOD_AUDIO_ROUTE_SPEAKER &&
	    vmode == REDWOOD_AUDIO_VOICE_SPEAKER) {
		dsp_vm = REDWOOD_AUDIO_VOICE_SPEAKER;
	}
	return (resolved_route & 0x0fu) | ((dsp_vm & 0x0fu) << 4);
}

void
hakios_dada_depop_decode_key(uint32_t key, uint32_t *route_out, uint32_t *vmode_out)
{
	if (route_out != NULL) {
		*route_out = key & 0x0fu;
	}
	if (vmode_out != NULL) {
		*vmode_out = (key >> 4) & 0x0fu;
	}
}

/*
 * Wave-15 zero-pop amp-off gate:
 * Wait up to 8 ticks (40 ms) for fill_period()'s 10 ms de-pop fade-out to reach exact
 * zero before cutting AW88261 amplifiers on any live local -> external (BT/USB-C) or
 * local -> route-change transition while feeder() is running.
 */
bool hakios_dada_amp_watcher_should_wait_depop(bool amps_on, bool feeder_up,
    bool depop_silent, uint32_t depop_wait_ticks);

bool
hakios_dada_amp_watcher_should_wait_depop(bool amps_on, bool feeder_up,
    bool depop_silent, uint32_t depop_wait_ticks)
{
	return amps_on && feeder_up && !depop_silent && depop_wait_ticks < 8u;
}

/*
 * Wave-18 parked feeder wake cadence (FP_ARITH=0):
 *   - Bright screen on local Speaker/Receiver: 1000 ms (1 Hz).
 *   - Screen OFF or external BT/USB-C audio route (local AW88261 idle): 5000 ms (0.2 Hz,
 *     -80% idle wakes); any playback write, mic open, or route change calls feeder_kick()
 *     for immediate <1 ms event-driven wakeup.
 */
uint32_t hakios_dada_feeder_park_wait_ms(bool panel_off, bool local_amp_allowed);

uint32_t
hakios_dada_feeder_park_wait_ms(bool panel_off, bool local_amp_allowed)
{
	return (panel_off || !local_amp_allowed) ? 5000u : 1000u;
}

/*
 * Wave-21 bright long-silence feeder park gate (layered atop Wave-14 without altering v22/w14 invariants):
 *   - Keeps SG_SPEAKER + SG_PLAY live (MI2S BCLK never drops) while stopping silent 50 Hz GPR DMA
 *     after >= 10 s continuous bright silence with local AW88261 amplifiers already powered OFF,
 *     normal voice mode, empty ring, closed mic, and idle de-pop state.
 *   - Any sink() write, mic open, route change, or voice_mode change calls feeder_kick() for < 1 ms wakeup.
 */
bool
hakios_dada_feeder_can_park_w21(bool idle_en, bool panel_off, bool amps_on,
    uint32_t vmode, uint32_t ring_avail, uint32_t mic_wants,
    bool depop_busy, uint32_t silent_periods,
    uint64_t now_ticks, uint64_t last_activity_ticks,
    uint64_t min_quiet_ticks, uint64_t bright_quiet_ticks,
    bool local_amp_allowed)
{
	if (hakios_dada_feeder_can_park_ex(idle_en, panel_off, amps_on, vmode, ring_avail,
	    mic_wants, depop_busy, silent_periods, now_ticks, last_activity_ticks,
	    min_quiet_ticks, local_amp_allowed)) {
		return true;
	}
	if (!idle_en || panel_off || amps_on || vmode != REDWOOD_AUDIO_VOICE_NORMAL ||
	    ring_avail != 0u || mic_wants != 0u || depop_busy ||
	    silent_periods < FEEDER_BRIGHT_PARK_PERIODS) {
		return false;
	}
	if (last_activity_ticks != 0u &&
	    (now_ticks < last_activity_ticks || (now_ticks - last_activity_ticks) < bright_quiet_ticks)) {
		return false;
	}
	return true;
}

/*
 * Wave-21 transient GPR send_period() retry planner (FP_ARITH=0):
 * Prevents a single transient ADSP/GLINK intent contention burst from permanently terminating
 * feeder() and nx_amp_watcher_thread() (total bounded retry span: 10+20+40+80+160 = 310 ms).
 */
bool
hakios_dada_feeder_send_retry_plan(uint32_t consecutive_fails, uint32_t *backoff_ms_out)
{
	static const uint32_t backoff_tbl[FEEDER_SEND_MAX_RETRIES] = { 10u, 20u, 40u, 80u, 160u };

	if (backoff_ms_out != NULL) {
		*backoff_ms_out = 0u;
	}
	if (consecutive_fails == 0u || consecutive_fails > FEEDER_SEND_MAX_RETRIES) {
		return false;
	}
	if (backoff_ms_out != NULL) {
		*backoff_ms_out = backoff_tbl[consecutive_fails - 1u];
	}
	return true;
}

/*
 * Wave-21 pure fixed-point (FP_ARITH=0) partial-underrun click/pop concealment:
 * Smoothly ramps stereo PCM down to exact zero across the underrun boundary instead of hard
 * zero-padding from peak amplitude; bit-identical no-op on full (take == period_frames) or
 * empty (take == 0) periods.
 */
void
hakios_dada_underrun_conceal(int16_t *pcm, uint32_t take, uint32_t period_frames)
{
	if (pcm == NULL || take >= period_frames) {
		return;
	}
	if (take == 0u) {
		memset(pcm, 0, (size_t)period_frames * CHANNELS * sizeof(int16_t));
		return;
	}
	uint32_t tail = period_frames - take;
	if (tail >= 16u) {
		uint32_t fade = (tail > 64u) ? 64u : tail;
		int32_t last_l = (int32_t)pcm[2u * (take - 1u)];
		int32_t last_r = (int32_t)pcm[2u * (take - 1u) + 1u];

		for (uint32_t i = 0u; i < fade; i++) {
			int32_t num = (int32_t)(fade - 1u - i);

			pcm[2u * (take + i)] = sat_i16((last_l * num) / (int32_t)fade);
			pcm[2u * (take + i) + 1u] = sat_i16((last_r * num) / (int32_t)fade);
		}
		if (take + fade < period_frames) {
			memset(&pcm[2u * (take + fade)], 0,
			    (size_t)(period_frames - take - fade) * CHANNELS * sizeof(int16_t));
		}
	} else {
		uint32_t fade = (take > HAKIOS_UNDERRUN_FADE_FRAMES) ? HAKIOS_UNDERRUN_FADE_FRAMES : take;
		uint32_t start = take - fade;

		for (uint32_t i = 0u; i < fade; i++) {
			int32_t num = (int32_t)(fade - 1u - i);
			uint32_t idx = start + i;

			pcm[2u * idx] = sat_i16(((int32_t)pcm[2u * idx] * num) / (int32_t)fade);
			pcm[2u * idx + 1u] = sat_i16(((int32_t)pcm[2u * idx + 1u] * num) / (int32_t)fade);
		}
		memset(&pcm[2u * take], 0, (size_t)tail * CHANNELS * sizeof(int16_t));
	}
}

void
hakios_dada_underrun_recover_fadein(int16_t *pcm, uint32_t take)
{
	if (pcm == NULL || take == 0u) {
		return;
	}
	uint32_t fade = (take > HAKIOS_UNDERRUN_FADE_FRAMES) ? HAKIOS_UNDERRUN_FADE_FRAMES : take;

	for (uint32_t i = 0u; i < fade; i++) {
		pcm[2u * i] = sat_i16(((int32_t)pcm[2u * i] * (int32_t)i) / (int32_t)fade);
		pcm[2u * i + 1u] = sat_i16(((int32_t)pcm[2u * i + 1u] * (int32_t)i) / (int32_t)fade);
	}
}

uint32_t
hakios_dada_mic_idle_wait_ms(void)
{
	return MIC_IDLE_WAIT_MS;
}

struct hakios_dada_adv_snapshot {
	uint32_t route;
	uint32_t rchg;
	uint32_t spk_route;
	uint32_t mic_mode;
	uint32_t mic_ch;
	uint32_t mic_hw_ch;
	uint32_t primary_amic;
	uint32_t secondary_amic;
	uint32_t aec_enable;
	uint32_t mic_aec_enable;
	uint64_t aec_frames;
	uint32_t aec_dtd;
	uint32_t aec_erle_x10;
	uint32_t ref_active;
	uint32_t bt_srv;
	uint32_t bt_acl;
	uint32_t bt_sco;
	uint32_t bt_iso;
	uint32_t bt_air;
};

struct hakios_dada_dsp_snapshot {
	struct redwood_speaker_dsp_config cfg;
	struct redwood_speaker_dsp_stats  stats;
	uint32_t depop_mode;
	uint32_t depop_transitions;
	uint32_t depop_silent;
	uint32_t vdl_enable;
	uint32_t vdl_gain_rcv;
	uint32_t vdl_gain_spk;
	struct redwood_voice_dl_stats     vdl_stats;
};

size_t hakios_dada_format_audio_adv_stats(const struct hakios_dada_adv_snapshot *s, char *buf, size_t cap);
size_t hakios_dada_format_audio_dsp_stats(const struct hakios_dada_dsp_snapshot *s, char *buf, size_t cap);

size_t
hakios_dada_format_audio_adv_stats(const struct hakios_dada_adv_snapshot *s, char *buf, size_t cap)
{
	int n;

	if (s == NULL || buf == NULL || cap == 0) {
		return 0;
	}
	n = snprintf(buf, cap,
	    "route=%u rchg=%u spk_route=%u mic_mode=%u mic_ch=%u mic_hw_ch=%u amic=%u/%u "
	    "aec=%u/%u aec_f=%llu aec_dtd=%u aec_erle_x10=%u ref_act=%u "
	    "bt_srv=%u bt_acl=%u bt_sco=%u bt_iso=%u bt_air=%u",
	    s->route, s->rchg, s->spk_route,
	    s->mic_mode, s->mic_ch, s->mic_hw_ch,
	    s->primary_amic, s->secondary_amic,
	    s->aec_enable, s->mic_aec_enable,
	    (unsigned long long)s->aec_frames,
	    s->aec_dtd, s->aec_erle_x10, s->ref_active,
	    s->bt_srv, s->bt_acl, s->bt_sco, s->bt_iso, s->bt_air);
	if (n < 0) {
		buf[0] = '\0';
		return 0;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

size_t
hakios_dada_format_audio_dsp_stats(const struct hakios_dada_dsp_snapshot *s, char *buf, size_t cap)
{
	int n;

	if (s == NULL || buf == NULL || cap == 0) {
		return 0;
	}
	n = snprintf(buf, cap,
	    "preset=%u eq=%u drc=%u stereo=%u trim=%u/%u width=%u delay=%u/%u "
	    "frames=%llu drc_f=%llu lim=%llu clip=%llu min_g=%u pin=%u pout=%u "
	    "depop_mode=%u depop_tr=%u depop_sil=%u "
	    "vdl_en=%u vdl_g=%u/%u vdl_f=%llu vdl_pin=%u vdl_pout=%u vdl_lim=%llu vdl_clip=%llu",
	    s->cfg.preset, s->cfg.eq_enable, s->cfg.drc_enable, s->cfg.stereo_enable,
	    s->cfg.trim_l_q15, s->cfg.trim_r_q15, s->cfg.width_q15, s->cfg.delay_l, s->cfg.delay_r,
	    (unsigned long long)s->stats.frames,
	    (unsigned long long)s->stats.drc_active_frames,
	    (unsigned long long)s->stats.limiter_hits,
	    (unsigned long long)s->stats.clipped_samples,
	    s->stats.min_gain_q15, s->stats.peak_in, s->stats.peak_out,
	    s->depop_mode, s->depop_transitions, s->depop_silent,
	    s->vdl_enable, s->vdl_gain_rcv, s->vdl_gain_spk,
	    (unsigned long long)s->vdl_stats.frames,
	    s->vdl_stats.peak_in, s->vdl_stats.peak_out,
	    (unsigned long long)s->vdl_stats.limiter_hits,
	    (unsigned long long)s->vdl_stats.clipped_samples);
	if (n < 0) {
		buf[0] = '\0';
		return 0;
	}
	return ((size_t)n >= cap) ? (cap - 1u) : (size_t)n;
}

/*
 * Effective AW88261 hardware attenuation (in eighths of a dB below the active ACF profile's
 * baseline volume_at) and matching redwood_guard attenuation reference:
 *   - Normal media (SPEAKER, voice_mode=NORMAL): full base_below (default 48 = -6.000 dB under
 *     Android Music -2.125 dB -> -8.125 dB total). Zero regression for music/video/VoiceMemos.
 *   - VoLTE Earpiece (RECEIVER, profile=10 RCV_MODE=1): stock aw882xx_acf.bin ALREADY applies
 *     -13.500 dB + RCV_MODE=1 + reduced boost (0x60=0x0f0d). Drop the Music -6.0 dB double
 *     attenuation so Receiver reaches Android's calibrated -13.500 dB ceiling (+6.0 dB recovery),
 *     while preserving any explicit debug attenuation above 48 (e.g. sound_below=720).
 *   - VoLTE Speakerphone (SPEAKER, voice_mode=VOICE_SPEAKER): band-limited high-crest speech
 *     guarded by redwood_guard + voice_dl limiter relaxes default -6.0 dB to -3.0 dB (24 eighths,
 *     -5.125 dB total under 0 dB, preserving explicit sound_below < 24 or > 48).
 */
uint32_t
hakios_dada_effective_below(uint32_t base_below, uint32_t spk_hw_route,
    uint32_t vmode, uint32_t ios_extra)
{
	uint32_t route_base = base_below;

	if (spk_hw_route == VOICE_SPK_ROUTE_RECEIVER) {
		route_base = (base_below > DEFAULT_NX_BELOW) ? (base_below - DEFAULT_NX_BELOW) : 0u;
	} else if (spk_hw_route == VOICE_SPK_ROUTE_SPEAKER && vmode == REDWOOD_AUDIO_VOICE_SPEAKER) {
		if (base_below > DEFAULT_NX_BELOW) {
			route_base = VOICE_SPK_BELOW_CAP + (base_below - DEFAULT_NX_BELOW);
		} else if (base_below > VOICE_SPK_BELOW_CAP) {
			route_base = VOICE_SPK_BELOW_CAP;
		}
	}
	return route_base + ios_extra;
}

/*
 * Wave-22 runtime console rate-limiter for repetitive routine daudio messages
 * (e.g. iOS volume sync & idle AW88261 OFF): always logs errors, logs routine events once.
 */
bool hakios_dada_should_log_runtime_event_w22(uint32_t count, bool is_error);

bool
hakios_dada_should_log_runtime_event_w22(uint32_t count, bool is_error)
{
	return is_error || count < 1u;
}

/*
 * Wave-23 pure fixed-point (FP_ARITH=0) idle silent DSP/guard/ref bypass gate:
 * Skips redundant 5-band Q30 biquad EQ + DRC + guard + ref_ring processing on pure-zero
 * DMA periods during pre-park silence (amps OFF, normal media mode, zero mic/AEC capture,
 * settled de-pop state, and >=4 consecutive silent periods = 80 ms decay after amp shutdown).
 * Preserves 100% of VoLTE DTX, active mic/AEC reference timestamps, and 10 ms de-pop ramps.
 */
#define HAKIOS_DSP_IDLE_BYPASS_PERIODS  4u

bool hakios_dada_dsp_can_bypass_idle_w23(uint32_t take, bool loud, bool amps_on,
    uint32_t vmode, uint32_t mic_wants, uint32_t depop_mode, bool local_ready,
    bool route_settled, uint32_t idle_silent_periods);

bool
hakios_dada_dsp_can_bypass_idle_w23(uint32_t take, bool loud, bool amps_on,
    uint32_t vmode, uint32_t mic_wants, uint32_t depop_mode, bool local_ready,
    bool route_settled, uint32_t idle_silent_periods)
{
	if (take != 0u || loud || amps_on || vmode != REDWOOD_AUDIO_VOICE_NORMAL ||
	    mic_wants != 0u || !route_settled ||
	    idle_silent_periods < HAKIOS_DSP_IDLE_BYPASS_PERIODS) {
		return false;
	}
	if (local_ready) {
		return depop_mode == REDWOOD_DEPOP_OPEN;
	}
	return depop_mode == REDWOOD_DEPOP_SILENT;
}

/*
 * Wave-23 adaptive idle sleep for mic_ios_thread() (FP_ARITH=0):
 *   - hw_up == true (WCD9395 capture warm-held via dadamic_keep): 5000 ms (matches legacy).
 *   - hw_up == false && !panel_off (bright idle, mic closed): 30000 ms (-83% idle wakes).
 *   - hw_up == false && panel_off  (dark screen, mic closed): 60000 ms (-91.7% dark wakes).
 * Every open("/dev/redwood-mic") immediately wakes via wakeup(&mic_ios_wants) (<1 ms latency).
 */
uint32_t hakios_dada_mic_idle_wait_ms_w23(bool hw_up, bool panel_off);

uint32_t
hakios_dada_mic_idle_wait_ms_w23(bool hw_up, bool panel_off)
{
	if (hw_up) {
		return MIC_IDLE_WAIT_MS;
	}
	return panel_off ? 60000u : 30000u;
}

/*
 * Wave-23 deep-idle adaptive sleep for nx_amp_watcher_thread() (FP_ARITH=0):
 * Preserves hakios_dada_amp_watcher_sleep_ms_ex() whenever active or feeder is running,
 * and extends sleep to 2500 ms (0.4 Hz, -60% vs 1000 ms) once AW88261 amps are OFF and
 * either external route owns audio or screen is dark with feeder parked (instant <1 ms
 * wakeup via amp_watcher_kick() on any audio write or route/volume/mode change).
 */
uint32_t hakios_dada_amp_watcher_sleep_ms_w23(bool amps_on, uint32_t vmode,
    bool route_pending, uint32_t depop_wait_ticks, bool local_amp_allowed,
    bool panel_off, bool feeder_parked);

uint32_t
hakios_dada_amp_watcher_sleep_ms_w23(bool amps_on, uint32_t vmode,
    bool route_pending, uint32_t depop_wait_ticks, bool local_amp_allowed,
    bool panel_off, bool feeder_parked)
{
	if (route_pending || depop_wait_ticks != 0u) {
		return AMP_WATCH_ACTIVE_MS;
	}
	if (!amps_on && feeder_parked &&
	    (!local_amp_allowed || (panel_off && vmode == REDWOOD_AUDIO_VOICE_NORMAL))) {
		return 2500u;
	}
	return hakios_dada_amp_watcher_sleep_ms_ex(amps_on, vmode, route_pending,
	    depop_wait_ticks, local_amp_allowed, panel_off);
}

/* ---- Wave-63 Pure Fixed-Point (FP_ARITH=0) SmartPA Parity & Low-Latency Game Audio Engine ---- */

void hakios_dada_lowlat_reset_w63(struct hakios_dada_lowlat_state *st);
bool hakios_dada_lowlat_eval_w63(struct hakios_dada_lowlat_state *st, uint32_t mode, uint32_t vmode,
    uint32_t dsp_preset, uint32_t gpu_busy_pct, bool period_underrun);
void hakios_dada_play_params_w63(uint32_t vmode, bool lowlat_active, bool backoff_active,
    struct hakios_dada_voice_params *out);
uint32_t hakios_dada_play_ring_plan_w63(uint32_t vmode, bool lowlat_active, bool backoff_active,
    uint32_t ring_head_val, uint32_t *ring_tail_p, bool *ring_primed_p,
    uint32_t *empty_periods_p, uint32_t *trims_p,
    uint64_t now_ticks, uint64_t last_write_ticks, uint64_t flush_ticks);
void hakios_dada_guard_profile_w63(uint32_t loudness_mode, uint32_t vmode, bool earpiece_mono,
    bool has_boot_below, uint32_t boot_below, bool has_boot_gain, uint32_t boot_gain,
    uint32_t *below_out, uint32_t *gain_out, uint32_t *hpf_hz_out);
void hakios_dada_apply_stereo_spin_w63(int16_t *pcm, uint32_t frames, uint32_t spin, bool earpiece_mono);
void hakios_dada_dsp_nx_preset_w63(uint32_t preset, struct redwood_speaker_dsp_config *out);
const char *hakios_dada_lowlat_reason_str_w63(uint32_t reason);

const char *
hakios_dada_lowlat_reason_str_w63(uint32_t reason)
{
	switch (reason) {
	case LOWLAT_REASON_MANUAL:
		return "manual";
	case LOWLAT_REASON_GAME_PRESET:
		return "game_preset";
	case LOWLAT_REASON_GPU_ACTIVE:
		return "gpu_active";
	case LOWLAT_REASON_VOICE:
		return "voice";
	default:
		return "off";
	}
}

void
hakios_dada_lowlat_reset_w63(struct hakios_dada_lowlat_state *st)
{
	if (st == NULL) {
		return;
	}
	memset(st, 0, sizeof(*st));
}

bool
hakios_dada_lowlat_eval_w63(struct hakios_dada_lowlat_state *st, uint32_t mode, uint32_t vmode,
    uint32_t dsp_preset, uint32_t gpu_busy_pct, bool period_underrun)
{
	bool want = false;
	uint32_t reason = LOWLAT_REASON_OFF;

	if (st == NULL) {
		return false;
	}
	if (vmode != REDWOOD_AUDIO_VOICE_NORMAL) {
		/* VoLTE voice path owns its own proven 100 ms full-duplex cadence */
		if (st->active) {
			st->active = false;
			st->exits++;
		}
		st->reason = LOWLAT_REASON_VOICE;
		st->gpu_hold_rem = 0u;
		st->underrun_win_rem = 0u;
		st->underrun_win_cnt = 0u;
		st->backoff_active = false;
		st->backoff_hold_rem = 0u;
		return false;
	}
	if (mode == LOWLAT_MODE_FORCE) {
		want = true;
		reason = LOWLAT_REASON_MANUAL;
		st->gpu_hold_rem = 0u;
	} else if (mode == LOWLAT_MODE_AUTO) {
		if (gpu_busy_pct >= LOWLAT_GPU_BUSY_ENTER) {
			st->gpu_hold_rem = LOWLAT_GPU_HOLD_PERIODS;
		} else if (st->gpu_hold_rem > 0u) {
			st->gpu_hold_rem--;
		}
		if (dsp_preset == REDWOOD_DSP_PRESET_GAME) {
			want = true;
			reason = LOWLAT_REASON_GAME_PRESET;
		} else if (st->gpu_hold_rem > 0u) {
			want = true;
			reason = LOWLAT_REASON_GPU_ACTIVE;
		}
	} else {
		st->gpu_hold_rem = 0u;
	}

	if (want && !st->active) {
		st->active = true;
		st->entries++;
		st->underrun_win_rem = 0u;
		st->underrun_win_cnt = 0u;
	} else if (!want && st->active) {
		st->active = false;
		st->exits++;
		st->underrun_win_rem = 0u;
		st->underrun_win_cnt = 0u;
		st->backoff_active = false;
		st->backoff_hold_rem = 0u;
	}
	st->reason = reason;

	if (st->active) {
		if (period_underrun) {
			if (st->underrun_win_rem == 0u) {
				st->underrun_win_rem = LOWLAT_UNDERRUN_WIN_PERIODS;
				st->underrun_win_cnt = 1u;
			} else {
				st->underrun_win_cnt++;
			}
			if (st->backoff_active) {
				st->backoff_hold_rem = LOWLAT_BACKOFF_HOLD_PERIODS;
			} else if (st->underrun_win_cnt >= 2u) {
				st->backoff_active = true;
				st->backoff_hold_rem = LOWLAT_BACKOFF_HOLD_PERIODS;
				st->backoff_count++;
				st->underrun_win_cnt = 0u;
				st->underrun_win_rem = 0u;
			}
		} else {
			if (st->underrun_win_rem > 0u) {
				st->underrun_win_rem--;
				if (st->underrun_win_rem == 0u) {
					st->underrun_win_cnt = 0u;
				}
			}
			if (st->backoff_active) {
				if (st->backoff_hold_rem > 0u) {
					st->backoff_hold_rem--;
				}
				if (st->backoff_hold_rem == 0u) {
					st->backoff_active = false;
				}
			}
		}
	}
	return st->active;
}

void
hakios_dada_play_params_w63(uint32_t vmode, bool lowlat_active, bool backoff_active,
    struct hakios_dada_voice_params *out)
{
	if (out == NULL) {
		return;
	}
	hakios_dada_voice_params_for(vmode, out);
	if (vmode == REDWOOD_AUDIO_VOICE_NORMAL && lowlat_active) {
		out->play_in_flight = LOWLAT_IN_FLIGHT;
		out->play_prefill_frames = backoff_active ? LOWLAT_RING_BACKOFF_PREFILL : LOWLAT_RING_PREFILL;
		out->play_ring_trim_max = LOWLAT_RING_TRIM_MAX;
		out->play_prefill_flush_ms = LOWLAT_PREFILL_FLUSH_MS;
		out->loopback_budget_ms =
		    ((out->play_prefill_frames + out->play_in_flight * PERIOD_FRAMES + out->mic_keep_frames) * 1000u) / RATE;
	}
}

uint32_t
hakios_dada_play_ring_plan_w63(uint32_t vmode, bool lowlat_active, bool backoff_active,
    uint32_t ring_head_val, uint32_t *ring_tail_p, bool *ring_primed_p,
    uint32_t *empty_periods_p, uint32_t *trims_p,
    uint64_t now_ticks, uint64_t last_write_ticks, uint64_t flush_ticks)
{
	struct hakios_dada_voice_params vp;
	uint32_t avail;

	if (vmode != REDWOOD_AUDIO_VOICE_NORMAL || !lowlat_active) {
		return hakios_dada_play_ring_plan(vmode, ring_head_val, ring_tail_p, ring_primed_p,
		    empty_periods_p, trims_p, now_ticks, last_write_ticks, flush_ticks);
	}
	if (ring_tail_p == NULL || ring_primed_p == NULL || empty_periods_p == NULL) {
		return 0u;
	}
	hakios_dada_play_params_w63(vmode, true, backoff_active, &vp);
	avail = ring_head_val - *ring_tail_p;

	/* Trim runaway pause/load backlog strictly to 2 * PERIOD_FRAMES (1920) so a trim NEVER self-underruns */
	if (vp.play_ring_trim_max != 0u && avail > vp.play_ring_trim_max) {
		uint32_t target = 2u * PERIOD_FRAMES;
		uint32_t drop = avail - target;

		*ring_tail_p += drop;
		avail = target;
		if (trims_p != NULL) {
			(*trims_p)++;
		}
	}
	if (!*ring_primed_p) {
		if (avail >= vp.play_prefill_frames ||
		    (avail > 0u && flush_ticks != 0u && now_ticks >= last_write_ticks &&
		    (now_ticks - last_write_ticks) >= flush_ticks)) {
			*ring_primed_p = true;
			*empty_periods_p = 0u;
		}
	}
	if (!*ring_primed_p) {
		return 0u;
	}
	if (avail == 0u) {
		(*empty_periods_p)++;
		if (*empty_periods_p >= 2u) {
			*ring_primed_p = false;
		}
		return 0u;
	}
	*empty_periods_p = 0u;
	if (avail < PERIOD_FRAMES) {
		*ring_primed_p = false;
		return avail;
	}
	return PERIOD_FRAMES;
}

void
hakios_dada_guard_profile_w63(uint32_t loudness_mode, uint32_t vmode, bool earpiece_mono,
    bool has_boot_below, uint32_t boot_below, bool has_boot_gain, uint32_t boot_gain,
    uint32_t *below_out, uint32_t *gain_out, uint32_t *hpf_hz_out)
{
	uint32_t below, gain, hpf_hz;

	if (loudness_mode == NX_W63_LOUDNESS_STOCK_PARITY) {
		below = has_boot_below ? boot_below : NX_W63_BELOW_PARITY;
		gain = has_boot_gain ? boot_gain : NX_W63_GAIN_PARITY;
		hpf_hz = NX_W63_HPF_PARITY_HZ;
	} else {
		below = has_boot_below ? boot_below : DEFAULT_NX_BELOW;
		gain = has_boot_gain ? boot_gain : 0u;
		hpf_hz = NX_W63_HPF_LEGACY_HZ;
	}
	if (vmode != REDWOOD_AUDIO_VOICE_NORMAL || earpiece_mono) {
		/* VoLTE voice_dl already applies calibrated +6.0/+8.5 dB makeup; keep guard neutral & 200 Hz */
		gain = 0u;
		hpf_hz = NX_W63_HPF_LEGACY_HZ;
	}
	if (gain > 96u) {
		gain = 96u;
	}
	if (below_out != NULL) {
		*below_out = below;
	}
	if (gain_out != NULL) {
		*gain_out = gain;
	}
	if (hpf_hz_out != NULL) {
		*hpf_hz_out = hpf_hz;
	}
}

void
hakios_dada_apply_stereo_spin_w63(int16_t *pcm, uint32_t frames, uint32_t spin, bool earpiece_mono)
{
	if (pcm == NULL || frames == 0u || spin == 0u || earpiece_mono) {
		return;
	}
	for (uint32_t i = 0u; i < frames; i++) {
		int16_t tmp = pcm[2u * i];

		pcm[2u * i] = pcm[2u * i + 1u];
		pcm[2u * i + 1u] = tmp;
	}
}

void
hakios_dada_dsp_nx_preset_w63(uint32_t preset, struct redwood_speaker_dsp_config *out)
{
	if (out == NULL) {
		return;
	}
	redwood_speaker_dsp_default_config(preset, out);
	/* NX789J dual symmetric 1115K speakers (0x34 Left=7.49 Ohm, 0x35 Right=7.20 Ohm):
	 * remove legacy asymmetric L trim (-0.54 dB on top 0x34) and lift DRC knee -12 -> -6 dBFS. */
	out->trim_l_q15 = REDWOOD_DSP_Q15_ONE;
	out->trim_r_q15 = REDWOOD_DSP_Q15_ONE;
	if (out->preset != REDWOOD_DSP_PRESET_BYPASS) {
		out->drc_thresh = NX_W63_DRC_THRESH_PARITY;
	}
}

/*
 * Wave-90 FaceTime/VPIO acoustic calibration (pure fixed-point, FP_ARITH=0):
 *   1) iOS AID8021 VPVX (uplink_built_in_mic_hardware.dspg) applies ulpg = +30.0 dB BEFORE
 *      Mic1LECV5 AEC. Normal apps (Camera / Voice Memos) bypass VPVX and need full kernel gain
 *      (WCD9395 PGA 14 = +21.0 dB, TX Macro +22 dB -> +43.0 dB). During active voice calls
 *      (VOICE_SPEAKER / VOICE_EARPIECE), attenuate WCD9395 analog PGA first (up to 10 steps =
 *      -15.0 dB so high speakerphone SPL never clips the analog front-end/ADC) and the remainder
 *      in LPASS TX Macro decimator (default total -33 dB -> WCD=4 [+6 dB], TXM=+4 dB), keeping
 *      voice_mode == NORMAL 100% unchanged.
 *   2) CoreAudio VPVX taps speaker reference via internal pstp BEFORE /dev/redwood-audio and
 *      runs downlink_voice.dspg + downlink_dynamics.dspg itself. Running nonlinear 3:1 DRC
 *      (redwood_voice_dl_process) AFTER pstp in VOICE_SPEAKER mode breaks Mic1LECV5 linear echo
 *      modeling and adds +8.5 dB acoustic coupling, so VOICE_SPEAKER stays strictly linear by
 *      default (voice_dl_spk=0) while VOICE_EARPIECE (+6.0 dB) remains active.
 */
#define HAKIOS_MIC_DEFAULT_GAIN         14u
#define HAKIOS_MIC_DEFAULT_VOL          22
#define HAKIOS_MIC_VOICE_ATT_DB_DEFAULT 33u
#define HAKIOS_MIC_VOICE_ATT_DB_MAX     48u
#define HAKIOS_MIC_VOICE_ANA_MAX_STEPS  10u     /* 10 * 1.5 dB = 15.0 dB analog headroom */

void hakios_dada_mic_gains_for_mode(uint32_t vmode, uint32_t boot_gain, int32_t boot_vol,
    uint32_t voice_att_db, uint32_t *wcd_gain_out, int32_t *txm_vol_out);
bool hakios_dada_voice_dl_should_run(uint32_t vmode, uint32_t vdl_enable,
    uint32_t vdl_spk_enable, uint32_t dsp_preset);
void hakios_dada_speakerphone_bottom_mono(int16_t *pcm, uint32_t frames);

void
hakios_dada_mic_gains_for_mode(uint32_t vmode, uint32_t boot_gain, int32_t boot_vol,
    uint32_t voice_att_db, uint32_t *wcd_gain_out, int32_t *txm_vol_out)
{
	uint32_t g = (boot_gain > 20u) ? 20u : boot_gain;
	int32_t v = boot_vol;

	if (v < -84) {
		v = -84;
	} else if (v > 40) {
		v = 40;
	}
	if (vmode != REDWOOD_AUDIO_VOICE_NORMAL && voice_att_db != 0u) {
		uint32_t att = (voice_att_db > HAKIOS_MIC_VOICE_ATT_DB_MAX) ?
		    HAKIOS_MIC_VOICE_ATT_DB_MAX : voice_att_db;
		uint32_t ana_steps = (att / 3u) * 2u;   /* even 1.5 dB steps -> exact integer 3 dB increments */
		uint32_t ana_db;
		int32_t dig_att;

		if (ana_steps > HAKIOS_MIC_VOICE_ANA_MAX_STEPS) {
			ana_steps = HAKIOS_MIC_VOICE_ANA_MAX_STEPS;
		}
		if (ana_steps > g) {
			ana_steps = g & ~1u;
		}
		ana_db = (ana_steps * 3u) / 2u;
		dig_att = (int32_t)(att - ana_db);
		g -= ana_steps;
		v -= dig_att;
		if (v < -84) {
			v = -84;
		}
	}
	if (wcd_gain_out != NULL) {
		*wcd_gain_out = g;
	}
	if (txm_vol_out != NULL) {
		*txm_vol_out = v;
	}
}

bool
hakios_dada_voice_dl_should_run(uint32_t vmode, uint32_t vdl_enable,
    uint32_t vdl_spk_enable, uint32_t dsp_preset)
{
	if (vdl_enable == 0u || dsp_preset == REDWOOD_DSP_PRESET_BYPASS) {
		return false;
	}
	if (vmode == REDWOOD_AUDIO_VOICE_EARPIECE) {
		return true;
	}
	if (vmode == REDWOOD_AUDIO_VOICE_SPEAKER) {
		return vdl_spk_enable != 0u;
	}
	return false;
}

/*
 * Wave-92 NX789J opposite-end speakerphone acoustic isolation (pure fixed-point, FP_ARITH=0):
 * On NX789J, primary mic AMIC3 sits ~5 mm from top AW88261 speaker 0x34 (Left slot) and 163 mm
 * from bottom AW88261 speaker 0x35 (Right slot). Silicon measurements proved 98.6% of AMIC3 echo
 * energy comes from top 0x34 (-1.1 dB coupling vs -19.6 dB from bottom 0x35 = -18.5 dB isolation).
 * Downmixing VOICE_SPEAKER playback into Right slot (bottom 0x35) while muting Left slot (top 0x34)
 * matches stock Android / iPhone speakerphone single-end acoustics with zero near-end voice loss
 * and zero impact on normal stereo media (voice_mode==NORMAL) or earpiece calls (VOICE_EARPIECE).
 */
void
hakios_dada_speakerphone_bottom_mono(int16_t *pcm, uint32_t frames)
{
	if (pcm == NULL || frames == 0u) {
		return;
	}
	for (uint32_t i = 0u; i < frames; i++) {
		int32_t l = (int32_t)pcm[2u * i];
		int32_t r = (int32_t)pcm[2u * i + 1u];
		int32_t mix = (l + r) / 2;

		pcm[2u * i] = 0;                /* mute top 0x34 (5 mm from AMIC3) */
		pcm[2u * i + 1u] = (int16_t)mix; /* drive bottom 0x35 (163 mm from AMIC3) */
	}
}

#ifndef HAKIOS_DAUDIO_HOST_TEST

/* ---- Pure v58-w7 NX789J audio cmdline-diet default helpers (host-testable, FP_ARITH=0) ------- */
static inline uint32_t
dada_audio_mode_resolve(bool has_arg, uint32_t arg_val, bool is_nx789j)
{
	return has_arg ? arg_val : (is_nx789j ? 2u : 0u);
}

static inline uint32_t
dada_audio_mic_resolve(bool has_arg, uint32_t arg_val, bool is_nx789j)
{
	return has_arg ? arg_val : (is_nx789j ? 3u : 0u);
}
/* ---- End pure v58-w7 NX789J audio cmdline-diet default helpers ------------------------------- */

static bool
audio_is_nx789j_board(void)
{
	const char *dev = hakios_soc_device();

	return dev != NULL && strcmp(dev, "nx789j") == 0;
}

extern bool hakios_rpmh_regulator(const char *name, uint32_t mv, bool enable, uint32_t mode);
#define say(...) redwood_tl("daudio: " __VA_ARGS__)
extern void redwood_tl(const char *format, ...) __printflike(1, 2);
extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern vm_offset_t ml_io_map_wcomb(vm_offset_t phys_addr, vm_size_t size);

extern bool hakios_adsp_gpr(uint32_t port, uint32_t opcode, const void *payload, uint32_t length, bool with_header, uint32_t ms,
    uint32_t *answer_opcode, uint32_t *words, uint32_t nwords);
extern bool hakios_adsp_gpr_raw(const void *packet, uint32_t length, uint32_t ms, uint32_t *answer_opcode, uint32_t *words,
    uint32_t nwords);
extern void (*hakios_adsp_gpr_event)(uint32_t opcode, uint32_t token, const uint32_t *words, uint32_t length);
extern bool hakios_dada_amp_setup(void);
extern void hakios_dada_amp_power(bool on);
extern void hakios_dada_amp_status(const char *when);
extern const uint8_t *redwood_wifi_file(const char *name, uint64_t *size);
extern void redwood_speaker_audio_stats_set(uint32_t periods, uint32_t refused, uint32_t last_status, bool dsp_up, bool amps_on);
extern bool hakios_dada_panel_is_off(void) __attribute__((weak));
extern uint32_t hakios_dada_cpu_gpu_busy_pct(void) __attribute__((weak));
void hakios_dada_audio_notify_volume(void);

#define APPS_SMMU_PHYS          0x15000000UL
#define APPS_SMMU_SIZE          0x100000UL
#define SMMU_SCR0               0x000
#define SMMU_IDR0               0x020
#define SMMU_IDR1               0x024
#define SMMU_IDR2               0x028
#define SMMU_CBAR(n)            (0x1000 + 4 * (n))
#define SMMU_CBA2R(n)           (0x1800 + 4 * (n))
#define SMMU_SMR(n)             (0x800 + 4 * (n))
#define SMMU_S2CR(n)            (0xc00 + 4 * (n))
#define SMMU_SMR_VALID          (1u << 31)
#define AUDIO_STREAM            0x1001u
#define AUDIO_MASK              0x80u

#define TLMM_PHYS               0x0f100000UL

/* GPR and AudioReach (Linux audioreach.h, q6apm.c) */
#define GPR_DOMAIN_ADSP         2
#define GPR_DOMAIN_APPS         3
#define OUR_PORT                0x2001
#define APM_IID                 1
#define APM_CMD_GET_SPF_STATE   0x01001021
#define APM_CMD_RSP_GET_SPF_STATE 0x02001007
#define GPR_BASIC_RSP_RESULT    0x02001005
#define OP_GRAPH_OPEN           0x01001000
#define OP_GRAPH_PREPARE        0x01001001
#define OP_GRAPH_START          0x01001002
#define OP_SET_CFG              0x01001006
#define OP_MEM_MAP              0x0100100c
#define OP_MEM_MAP_DONE         0x02001001
#define OP_WRITE                0x0400100a      /* DATA_CMD_WR_SH_MEM_EP_DATA_BUFFER_V2 */
#define OP_WRITE_DONE           0x05001004
#define MOD_WR_SHMEM            0x07001000
#define MOD_PCM_CNV             0x07001003
#define MOD_PCM_DEC             0x07001005
#define MOD_I2S_SINK            0x0700100a
#define SG_PLAY                 0x4001
#define SG_SPEAKER              0x4005
#define IID_PLAY_SHMEM          0x6001
#define IID_PLAY_DEC            0x6002
#define IID_PLAY_CNV            0x6003
#define IID_SPEAKER_I2S         0x6051

static vm_offset_t smmu;
static uint64_t buffer_pa, dsp_address;
static volatile uint8_t *buffer;
static uint32_t map_handle;
static uint32_t token = 100;
static bool nx_aw88261;                 /* SM8750 NX789J: Primary MI2S 32-bit SD1 + dual AW88261 + redwood_guard */
static uint32_t nx_below = DEFAULT_NX_BELOW; /* active HW offset (24=-3 dB parity / 48=-6 dB legacy; boot-arg sound_below=) */
static uint32_t nx_gain = 0;            /* active pre-guard gain (48=+6 dB parity / 0 legacy; boot-arg sound_gain=) */
static bool nx_has_boot_below;
static uint32_t nx_boot_below;
static bool nx_has_boot_gain;
static uint32_t nx_boot_gain;
static volatile uint32_t nx_loudness_mode = NX_W63_LOUDNESS_STOCK_PARITY; /* 0=legacy, 1=stock_parity */
static volatile uint32_t nx_audio_spin;                                   /* 0=normal, 1=swap_lr */
static volatile uint32_t nx_lowlat_mode = LOWLAT_MODE_AUTO;               /* 0=off, 1=force, 2=auto */
static volatile uint32_t nx_lowlat_active_atomic;
static volatile uint32_t nx_lowlat_backoff_atomic;
static volatile uint32_t nx_lowlat_reason_atomic;
static volatile uint32_t nx_lowlat_backoff_cnt_atomic;
static volatile uint32_t nx_lowlat_entries_atomic;
static volatile uint32_t nx_lowlat_exits_atomic;
static volatile uint32_t nx_lowlat_trims;
static struct hakios_dada_lowlat_state nx_lowlat_st;
static uint64_t lowlat_prefill_flush_ticks;
static uint32_t voice_dl_enable = 1u;   /* VoLTE downlink voice EQ + makeup + DRC (override via voice_dl_enable=0) */
static volatile uint32_t voice_dl_spk_enable = 0u; /* Speakerphone nonlinear voice_dl opt-in (default 0 for linear VPVX pstp AEC) */
static volatile uint32_t voice_spk_mono_bot = 1u;  /* Wave-92: mute top 0x34 (5mm from AMIC3) & route VOICE_SPEAKER mono to bottom 0x35 (-18.5 dB echo) */
static uint32_t voice_dl_gain_rcv = REDWOOD_VOICE_DL_GAIN_RCV_DEFAULT; /* +6.0 dB Receiver makeup (voice_dl_gain_rcv=) */
static uint32_t voice_dl_gain_spk = REDWOOD_VOICE_DL_GAIN_SPK_DEFAULT; /* +8.5 dB Speakerphone makeup (voice_dl_gain_spk=) */
static volatile uint32_t mic_voice_att_db = HAKIOS_MIC_VOICE_ATT_DB_DEFAULT; /* -33 dB voice mic calibration (dadamic_voice_att_db=) */
static uint32_t mic_boot_gain = HAKIOS_MIC_DEFAULT_GAIN;
static int32_t mic_boot_vol = HAKIOS_MIC_DEFAULT_VOL;
static uint32_t mic_applied_wcd_gain = HAKIOS_MIC_DEFAULT_GAIN;
static int32_t mic_applied_txm_vol = HAKIOS_MIC_DEFAULT_VOL;
static volatile uint32_t nx_last_eff_below = DEFAULT_NX_BELOW;
static int16_t period_pcm[PERIOD_FRAMES * CHANNELS];
static volatile uint32_t feeder_running;
static volatile uint32_t mic_ios_wants;
static volatile uint32_t nx_amps_active;
static volatile uint32_t feeder_kick_gen;
static volatile uint32_t feeder_parked;
static volatile uint32_t feeder_parks;
static volatile uint32_t amp_watch_gen;
static uint32_t dadaaudio_idle_en = 1u; /* boot-arg dadaaudio_idle=0 disables screen-off feeder park */
static int amp_watch_event;
static volatile bool mic_quiescing;
static volatile uint32_t voice_mode;    /* 0=normal (default), 1=speakerphone voice, 2=earpiece voice */
static volatile uint32_t audio_route;   /* REDWOOD_AUDIO_ROUTE_*: 0=SPEAKER,1=RECEIVER,2=BT_A2DP,3=BT_HFP,4=USBC */
static volatile uint32_t voice_mode_changes, route_changes, voice_ring_trims, voice_earpiece_periods;
static volatile uint32_t voice_dtx_amp_holds, voice_dtx_mic_holds;
static uint64_t voice_prefill_flush_ticks;
static LCK_GRP_DECLARE(daudio_group, "dada audio");
static LCK_MTX_DECLARE(cmd_lock, &daudio_group);
static LCK_SPIN_DECLARE(ref_lock, &daudio_group);
static int16_t ref_ring[REF_RING_FRAMES];
static uint64_t ref_written;
static uint64_t ref_hal_read;           /* independent cursor for CoreAudio VPIO OBJECT_SPEAKER_INPUT */
static uint64_t ref_aec_read;           /* independent cursor for kernel fixed-point AEC */
static volatile uint32_t ref_active;
static struct redwood_mic_config mic_cfg = {
	.mode = REDWOOD_MIC_MODE_MONO,
	.channels = 1u,
	.primary_amic = HAKIOS_MIC_DEFAULT_PRIMARY_AMIC,
	.secondary_amic = HAKIOS_MIC_DEFAULT_SECONDARY_AMIC,
	.aec_enable = 0u,
	.reserved = 0u,
};
static volatile uint32_t mic_boot_primary_amic = HAKIOS_MIC_DEFAULT_PRIMARY_AMIC;
static volatile uint32_t mic_cfg_gen;
static struct redwood_aec_config aec_cfg = {
	.enable = 0u,
	.hpf_enable = 1u,
	.step_shift = 3u,
	.dtd_thresh_q8 = 218u,
};
static struct hakios_dada_aec_state aec_state;
static int16_t aec_ref_tmp[PERIOD_FRAMES];
static int16_t aec_near_tmp[PERIOD_FRAMES];
static struct redwood_speaker_dsp_config spk_dsp_cfg;
static bool spk_dsp_cfg_inited;
static volatile uint32_t spk_dsp_cfg_gen;
static uint32_t spk_dsp_applied_gen;
static struct redwood_speaker_dsp_state spk_dsp;
static struct redwood_voice_dl_state voice_dl;
static struct redwood_depop_ramp spk_depop;
static volatile uint32_t spk_depop_silent;
static volatile uint32_t nx_hw_active_route = VOICE_SPK_ROUTE_SPEAKER;

static void
ref_ring_clear(void)
{
	lck_spin_lock(&ref_lock);
	memset(ref_ring, 0, sizeof(ref_ring));
	ref_written += REF_RING_FRAMES;
	lck_spin_unlock(&ref_lock);
	__atomic_store_n(&ref_active, 0u, __ATOMIC_RELEASE);
}

static void
ref_ring_resync_cursor(uint64_t *cursor)
{
	if (cursor == NULL) {
		return;
	}
	lck_spin_lock(&ref_lock);
	*cursor = ref_written;
	lck_spin_unlock(&ref_lock);
}

static void
ref_ring_push_stereo(const int16_t *stereo_pcm, uint32_t frames, bool active_sound)
{
	lck_spin_lock(&ref_lock);
	for (uint32_t i = 0; i < frames; i++) {
		int32_t mix = ((int32_t)stereo_pcm[2u * i] + (int32_t)stereo_pcm[2u * i + 1u]) / 2;

		ref_ring[ref_written & (REF_RING_FRAMES - 1u)] = (int16_t)mix;
		ref_written++;
	}
	lck_spin_unlock(&ref_lock);
	__atomic_store_n(&ref_active, active_sound ? 1u : 0u, __ATOMIC_RELEASE);
}

static uint32_t
ref_ring_pull_mono(int16_t *dst, uint32_t want, uint64_t *cursor)
{
	uint32_t got = 0;

	if (dst == NULL || want == 0u || cursor == NULL) {
		return 0u;
	}
	lck_spin_lock(&ref_lock);
	uint64_t w = ref_written;
	uint32_t avail = hakios_dada_ref_ring_adjust(w, cursor, want);
	for (uint32_t i = 0; i < avail; i++) {
		dst[i] = ref_ring[(*cursor + i) & (REF_RING_FRAMES - 1u)];
	}
	*cursor += avail;
	got = avail;
	lck_spin_unlock(&ref_lock);
	return got;
}

static bool
is_nx789j(void)
{
	const char *dev = hakios_soc_device();

	return nx_aw88261 || (dev != NULL && strcmp(dev, "nx789j") == 0);
}

static inline uint32_t
rd(vm_offset_t a)
{
	return *(volatile uint32_t *)a;
}

static inline void
wr(vm_offset_t a, uint32_t v)
{
	*(volatile uint32_t *)a = v;
	__builtin_arm_dsb(0xf);
}

/* ---- the SMMU: a look (dadaaudio=1), and the stream passed through ----------------------------------------------- */

static void
smmu_look(void)
{
	uint32_t idr0, idr1, scr0, smrs, banks, page, pages, used = 0;
	char taken[600];
	int at = 0;

	scr0 = rd(smmu + SMMU_SCR0);
	idr0 = rd(smmu + SMMU_IDR0);
	idr1 = rd(smmu + SMMU_IDR1);
	smrs = idr0 & 0xff;
	banks = idr1 & 0xff;
	page = (idr1 >> 31) ? 0x10000 : 0x1000;
	pages = 1u << (((idr1 >> 28) & 7) + 1);
	say("the application processor's SMMU: sCR0 %#x, IDR0 %#x (%u stream matches), IDR1 %#x (%u context banks from %#x), "
	    "IDR2 %#x\n", scr0, idr0, smrs, idr1, banks, pages * page, rd(smmu + SMMU_IDR2));
	for (uint32_t n = 0; n < smrs && n < 256; n++) {
		uint32_t smr = rd(smmu + SMMU_SMR(n)), s2cr = rd(smmu + SMMU_S2CR(n));

		if (!(smr & SMMU_SMR_VALID)) {
			continue;
		}
		used++;
		if (at < (int)sizeof(taken) - 24) {
			at += snprintf(taken + at, sizeof(taken) - (size_t)at, " %u:%x>%x", n, smr & 0x7fffffff, s2cr);
		}
	}
	taken[at] = 0;
	say("%u stream matches taken:%s\n", used, taken);
}

/* stream -> the last context bank, left untranslating (Linux arm-smmu-qcom's bypass quirk; UniXNU SmmuBypass.h) */
static const char *
smmu_bypass(uint16_t stream)
{
	uint32_t idr0 = rd(smmu + SMMU_IDR0), idr1 = rd(smmu + SMMU_IDR1);
	uint32_t count = MIN(idr0 & 0xff, 128u), banks = idr1 & 0xff, pages = 1u << (((idr1 >> 28) & 7) + 1);
	uint32_t bank = banks - 1, slot = ~0u, cb;
	bool have = false;

	if ((idr1 >> 31) || banks < 2 || pages > 128) {
		return "an SMMU of another shape";
	}
	cb = (pages + bank) * 0x1000;
	for (uint32_t i = 0; i < count; i++) {
		uint32_t smr = rd(smmu + SMMU_SMR(i)), s2cr, mask;

		if (!(smr & SMMU_SMR_VALID)) {
			if (slot == ~0u) {
				slot = i;
			}
			continue;
		}
		s2cr = rd(smmu + SMMU_S2CR(i));
		mask = (smr >> 16) & 0x7fff;
		if (((smr ^ stream) & 0xffff & ~mask) == 0) {
			if (((s2cr >> 16) & 3) == 0 && (s2cr & 0xff) == bank) {
				have = true;
				slot = i;
				break;
			}
			say("stream %#x is matched already (%u: %#x -> %#x)\n", stream, i, smr, s2cr);
			return "the stream is taken";
		}
	}
	if (rd(smmu + cb) & 1) {
		return "the last context bank translates";
	}
	if (rd(smmu + cb) != 0 || rd(smmu + SMMU_CBAR(bank)) != 0x10000 || rd(smmu + SMMU_CBA2R(bank)) != 1) {
		wr(smmu + cb, 0);
		wr(smmu + SMMU_CBA2R(bank), 1);
		wr(smmu + SMMU_CBAR(bank), 0x10000);
	}
	if (rd(smmu + cb) != 0 || rd(smmu + SMMU_CBA2R(bank)) != 1 || rd(smmu + SMMU_CBAR(bank)) != 0x10000) {
		return "the context bank did not take its settings";
	}
	if (slot == ~0u) {
		return "no free stream match";
	}
	if (!have) {
		wr(smmu + SMMU_S2CR(slot), bank);
		if (rd(smmu + SMMU_S2CR(slot)) != bank) {
			return "the stream's S2CR did not take";
		}
		wr(smmu + SMMU_SMR(slot), SMMU_SMR_VALID | stream);
	}
	if (rd(smmu + SMMU_SMR(slot)) != (SMMU_SMR_VALID | stream) || rd(smmu + SMMU_S2CR(slot)) != bank) {
		return "the stream's match did not take";
	}
	return NULL;
}

/* ---- GPR packets (UniXNU ShengAudioReach.c) --------------------------------------------------------------------- */

struct pkt {
	uint8_t b[1024];
	uint32_t n;
};

static void
put32(struct pkt *p, uint32_t v)
{
	if (p->n + 4 <= sizeof(p->b)) {
		memcpy(p->b + p->n, &v, 4);
		p->n += 4;
	}
}

static void
put16(struct pkt *p, uint32_t v)
{
	if (p->n + 2 <= sizeof(p->b)) {
		p->b[p->n] = (uint8_t)v;
		p->b[p->n + 1] = (uint8_t)(v >> 8);
		p->n += 2;
	}
}

static void
put8(struct pkt *p, uint32_t v)
{
	if (p->n < sizeof(p->b)) {
		p->b[p->n++] = (uint8_t)v;
	}
}

static void
set32(struct pkt *p, uint32_t at, uint32_t v)
{
	memcpy(p->b + at, &v, 4);
}

static void
pad_to(struct pkt *p, uint32_t end)
{
	while (p->n < end && p->n < sizeof(p->b)) {
		p->b[p->n++] = 0;
	}
}

static void
begin(struct pkt *p, uint32_t src, uint32_t dst, uint32_t opcode)
{
	p->n = 0;
	put32(p, 0);
	put32(p, GPR_DOMAIN_ADSP | GPR_DOMAIN_APPS << 8);
	put32(p, src);
	put32(p, dst);
	put32(p, __atomic_add_fetch(&token, 1u, __ATOMIC_RELAXED));
	put32(p, opcode);
}

static uint32_t
finish(struct pkt *p)
{
	set32(p, 0, (6u << 4) | p->n << 8);
	return p->n;
}

static uint32_t
cmd_begin(struct pkt *p)
{
	uint32_t at = p->n;

	put32(p, 0);
	put32(p, 0);
	put32(p, 0);
	put32(p, 0);
	return at;
}

static void
cmd_end(struct pkt *p, uint32_t at)
{
	set32(p, at + 12, p->n - at - 16);
}

static uint32_t
param_begin(struct pkt *p, uint32_t iid, uint32_t id)
{
	uint32_t at = p->n;

	put32(p, iid);
	put32(p, id);
	put32(p, 0);
	put32(p, 0);
	return at;
}

static void
param_end(struct pkt *p, uint32_t at)
{
	pad_to(p, at + ((p->n - at + 7) & ~7u));
	set32(p, at + 8, p->n - at - 16);
}

struct module {
	uint32_t module, iid, inputs, outputs;
};
struct link {
	uint32_t from, to;
};

static void graph_open_ex(struct pkt *p, uint32_t sg, uint32_t direction, uint32_t scenario, uint32_t position,
    const struct module *m, unsigned modules, const struct link *l, unsigned links);

static void
graph_open(struct pkt *p, uint32_t sg, uint32_t direction, const struct module *m, unsigned modules, const struct link *l,
    unsigned links)
{
	graph_open_ex(p, sg, direction, 1, 1, m, modules, l, links);
}

static void
graph_open_ex(struct pkt *p, uint32_t sg, uint32_t direction, uint32_t scenario, uint32_t position, const struct module *m,
    unsigned modules, const struct link *l, unsigned links)
{
	uint32_t cmd, at;

	begin(p, OUR_PORT, APM_IID, OP_GRAPH_OPEN);
	cmd = cmd_begin(p);
	at = param_begin(p, APM_IID, 0x08001001);       /* subgraph: low latency, direction, playback */
	put32(p, 1);
	put32(p, sg); put32(p, 3);
	put32(p, 0x0800100e); put32(p, 4); put32(p, 2);
	put32(p, 0x0800100f); put32(p, 4); put32(p, direction);
	put32(p, 0x08001010); put32(p, 4); put32(p, scenario);
	param_end(p, at);
	at = param_begin(p, APM_IID, 0x08001000);       /* its container: generic, in the stream position, 8 KiB, the ADSP */
	put32(p, 1);
	put32(p, sg); put32(p, 4);
	put32(p, 0x08001011); put32(p, 8); put32(p, 1); put32(p, 0x0b001001);
	put32(p, 0x08001012); put32(p, 4); put32(p, position);
	put32(p, 0x08001013); put32(p, 4); put32(p, 8192);
	put32(p, 0x08001014); put32(p, 4); put32(p, 2);
	param_end(p, at);
	at = param_begin(p, APM_IID, 0x08001002);       /* its modules */
	put32(p, 1);
	put32(p, sg); put32(p, sg); put32(p, modules);
	for (unsigned i = 0; i < modules; i++) {
		put32(p, m[i].module);
		put32(p, m[i].iid);
	}
	param_end(p, at);
	at = param_begin(p, APM_IID, 0x08001003);       /* their ports */
	put32(p, modules);
	for (unsigned i = 0; i < modules; i++) {
		put32(p, m[i].iid); put32(p, 1); put32(p, 0x08001015); put32(p, 8); put32(p, m[i].inputs); put32(p, m[i].outputs);
	}
	param_end(p, at);
	at = param_begin(p, APM_IID, 0x08001004);       /* their connections: output port 1 to input port 2 */
	put32(p, links);
	for (unsigned i = 0; i < links; i++) {
		put32(p, l[i].from); put32(p, 1); put32(p, l[i].to); put32(p, 2);
	}
	param_end(p, at);
	cmd_end(p, cmd);
	finish(p);
}

static void
pcm_output_bits(struct pkt *p, uint32_t iid, uint32_t interleaving, uint16_t bits)
{
	uint32_t at = param_begin(p, iid, 0x08001008);
	uint16_t container = (bits == 24) ? 32 : bits;

	put32(p, 1); put32(p, 0x09001000); put32(p, (16u + CHANNELS + 3u) & ~3u);
	put16(p, bits); put16(p, 1); put16(p, container); put16(p, (uint16_t)(bits - 1));
	put16(p, 1); put16(p, interleaving); put16(p, 0);
	put16(p, CHANNELS);
	put8(p, 1); put8(p, 2);         /* front left, front right */
	param_end(p, at);
}

static void __unused
pcm_output(struct pkt *p, uint32_t iid, uint32_t interleaving)
{
	pcm_output_bits(p, iid, interleaving, 16);
}

/* A packet sent and its answer waited for: true for a basic result of status 0 (or a map's handle). */
static bool
command(struct pkt *p, const char *what)
{
	uint32_t opcode = 0, words[4] = { 0 }, sent;
	uint64_t t0, ns = 0;
	bool answered;

	memcpy(&sent, p->b + 20, 4);
	lck_mtx_lock(&cmd_lock);
	/*
	 * The DSP's receive buffers on this link are 128 bytes: an APM command that does not fit has its payload in
	 * our mapped memory instead ("out of band": the command header's address, map handle and size), as SPF allows.
	 */
	if (p->n > 128) {
		uint32_t size = p->n - 40, header[4];
		uint64_t at = dsp_address + CMD_OFFSET;

		if (map_handle == 0 || size > BUFFER_BYTES - CMD_OFFSET) {
			lck_mtx_unlock(&cmd_lock);
			say("%s: %u bytes, too big for the link and no memory of ours mapped\n", what, p->n);
			return false;
		}
		for (uint32_t i = 0; i < size; i++) {
			buffer[CMD_OFFSET + i] = p->b[40 + i];
		}
		__builtin_arm_dsb(0xf);
		header[0] = (uint32_t)at;
		header[1] = (uint32_t)(at >> 32);
		header[2] = map_handle;
		header[3] = size;
		memcpy(p->b + 24, header, sizeof(header));
		p->n = 40;
		finish(p);
	}
	t0 = mach_absolute_time();
	answered = hakios_adsp_gpr_raw(p->b, p->n, 2000, &opcode, words, 4);
	absolutetime_to_nanoseconds(mach_absolute_time() - t0, &ns);
	if (answered && opcode == OP_MEM_MAP_DONE) {
		map_handle = words[0];
	}
	lck_mtx_unlock(&cmd_lock);
	if (ns > 100 * NSEC_PER_MSEC) {
		say("%s: the DSP took %llu ms\n", what, ns / NSEC_PER_MSEC);
	}
	if (!answered) {
		say("%s: no answer\n", what);
		return false;
	}
	if (opcode == OP_MEM_MAP_DONE) {
		return true;
	}
	if (opcode != GPR_BASIC_RSP_RESULT || words[0] != sent || words[1] != 0) {
		say("%s: answer %#x: %#x %#x\n", what, opcode, words[0], words[1]);
		return false;
	}
	return true;
}

static bool
graph_command(uint32_t opcode, uint32_t sg, const char *what)
{
	struct pkt p;
	uint32_t cmd, at;

	begin(&p, OUR_PORT, APM_IID, opcode);
	cmd = cmd_begin(&p);
	at = param_begin(&p, APM_IID, 0x08001005);
	put32(&p, 1);
	put32(&p, sg);
	param_end(&p, at);
	cmd_end(&p, cmd);
	finish(&p);
	return command(&p, what);
}

static bool
graphs_up(void)
{
	static const struct module speaker[] = { { MOD_I2S_SINK, IID_SPEAKER_I2S, 1, 0 } };
	static const struct module play[] = { { MOD_WR_SHMEM, IID_PLAY_SHMEM, 0, 1 }, { MOD_PCM_DEC, IID_PLAY_DEC, 1, 1 },
		                              { MOD_PCM_CNV, IID_PLAY_CNV, 1, 1 } };
	static const struct link links[] = { { IID_PLAY_SHMEM, IID_PLAY_DEC }, { IID_PLAY_DEC, IID_PLAY_CNV },
		                             { IID_PLAY_CNV, IID_SPEAKER_I2S } };
	struct pkt p;
	uint32_t cmd, at, body;

	/* the map: the region right after the GPR header, the command header's room at the end (as the DSP's own client) */
	begin(&p, OUR_PORT, APM_IID, OP_MEM_MAP);
	put16(&p, 3); put16(&p, 1); put32(&p, 0);
	put32(&p, (uint32_t)dsp_address); put32(&p, (uint32_t)(dsp_address >> 32)); put32(&p, BUFFER_BYTES);
	pad_to(&p, p.n + 16);
	finish(&p);
	if (!command(&p, "our memory mapped for the DSP")) {
		return false;
	}
	graph_open(&p, SG_SPEAKER, 1, speaker, 1, NULL, 0);
	if (!command(&p, "the speaker device graph")) {
		return false;
	}
	begin(&p, OUR_PORT, APM_IID, OP_SET_CFG);
	cmd = cmd_begin(&p);
	if (nx_aw88261) {
		/* NX789J MTP_acdb_cal.acdb (MTLU->MTDO+0x18 for 0x43b1/0x4075): LPAIF=0, PRIMARY=0, SD1=2 (gpio128), WS internal=1; 48 kHz 32-bit stereo */
		at = param_begin(&p, IID_SPEAKER_I2S, 0x08001019);
		put32(&p, 0); put32(&p, 0); put16(&p, 2); put16(&p, 1);
		param_end(&p, at);
		at = param_begin(&p, IID_SPEAKER_I2S, 0x08001017);
		put32(&p, RATE); put16(&p, 32); put16(&p, CHANNELS); put32(&p, 1);
		param_end(&p, at);
	} else {
		at = param_begin(&p, IID_SPEAKER_I2S, 0x08001019);      /* LPAIF, secondary, data line 1, our frame clock */
		put32(&p, 0); put32(&p, 1); put16(&p, 2); put16(&p, 1);
		param_end(&p, at);
		at = param_begin(&p, IID_SPEAKER_I2S, 0x08001017);      /* 48 kHz, 16 bits, 2 channels, fixed point */
		put32(&p, RATE); put16(&p, 16); put16(&p, CHANNELS); put32(&p, 1);
		param_end(&p, at);
	}
	at = param_begin(&p, IID_SPEAKER_I2S, 0x08001018);      /* frame size factor 1 */
	put32(&p, 1);
	param_end(&p, at);
	cmd_end(&p, cmd);
	finish(&p);
	if (!command(&p, "the I2S sink's configuration")) {
		return false;
	}
	graph_open(&p, SG_PLAY, 2, play, 3, links, 3);
	if (!command(&p, "the playback stream graph")) {
		return false;
	}
	begin(&p, OUR_PORT, APM_IID, OP_SET_CFG);
	cmd = cmd_begin(&p);
	pcm_output_bits(&p, IID_PLAY_DEC, 1, 16);
	pcm_output_bits(&p, IID_PLAY_CNV, 3, nx_aw88261 ? 32 : 16);
	cmd_end(&p, cmd);
	finish(&p);
	if (!command(&p, "the decoder's and converter's formats")) {
		return false;
	}
	begin(&p, OUR_PORT, IID_PLAY_SHMEM, OP_SET_CFG);
	cmd = cmd_begin(&p);
	at = param_begin(&p, IID_PLAY_SHMEM, 0x0800100c);
	body = (12u + 16u + CHANNELS + 7u) & ~7u;
	put32(&p, 1); put32(&p, 0x09001000); put32(&p, body + 16u - 12u);
	put32(&p, RATE); put16(&p, 16); put16(&p, 1); put16(&p, 16); put16(&p, 15); put16(&p, 1); put16(&p, CHANNELS);
	put8(&p, 1); put8(&p, 2);
	param_end(&p, at);
	cmd_end(&p, cmd);
	finish(&p);
	if (!command(&p, "the endpoint's media format")) {
		return false;
	}
	return true;

}

/* ---- the periods ----------------------------------------------------------------------------------------------- */

static volatile uint32_t done_count, done_bad, last_bad_status;
static volatile uint32_t sent_count;
static int done_event;

static void
feeder_kick(void)
{
	__atomic_add_fetch(&feeder_kick_gen, 1u, __ATOMIC_RELEASE);
	thread_wakeup((event_t)&done_event);
}

static void
amp_watcher_kick(void)
{
	__atomic_add_fetch(&amp_watch_gen, 1u, __ATOMIC_RELEASE);
	thread_wakeup((event_t)&amp_watch_event);
}

void
hakios_dada_audio_notify_volume(void)
{
	amp_watcher_kick();
}

static volatile uint32_t mic_done, mic_bytes_last, mic_status_last;
static volatile uint32_t mic_slot_bytes[MIC_SLOTS];
static volatile uint32_t mic_slot_offset[MIC_SLOTS];
static volatile uint32_t mic_slot_status[MIC_SLOTS];
static int mic_event;

static void
gpr_event(uint32_t opcode, uint32_t tok, const uint32_t *words, uint32_t length)
{
	if (opcode == 0x05001005) {     /* RD_SH_MEM_EP_DATA_BUFFER_DONE_V2: status, addr_lo, addr_hi, handle, size, offset */
		uint32_t st = length >= 4 ? words[0] : 0xffffffffu;
		uint32_t bytes = length >= 20 ? words[4] : 0;
		uint32_t off = length >= 24 ? words[5] : 0;
		uint32_t slot = __atomic_load_n(&mic_done, __ATOMIC_RELAXED) % MIC_SLOTS;

		if (length >= 16) {
			uint64_t addr = (uint64_t)words[1] | ((uint64_t)words[2] << 32);
			uint64_t base = dsp_address + MIC_OFFSET;

			if (addr >= base && addr < base + (uint64_t)MIC_SLOTS * MIC_STEREO_PERIOD) {
				slot = (uint32_t)((addr - base) / MIC_STEREO_PERIOD) % MIC_SLOTS;
			}
		}
		mic_slot_status[slot] = st;
		mic_slot_bytes[slot] = bytes;
		mic_slot_offset[slot] = off;
		mic_status_last = st;
		mic_bytes_last = bytes;
		__atomic_add_fetch(&mic_done, 1u, __ATOMIC_RELEASE);
		wakeup(&mic_event);
		return;
	}
	if (opcode == OP_WRITE_DONE) {
		if (length >= 16 && words[3] != 0) {
			__atomic_add_fetch(&done_bad, 1u, __ATOMIC_RELAXED);
			last_bad_status = words[3];
		}
		__atomic_add_fetch(&done_count, 1u, __ATOMIC_RELEASE);
		thread_wakeup((event_t)&done_event);
	}
	(void)tok;
}

static bool
send_period(uint32_t slot)
{
	struct pkt p;
	uint64_t address = dsp_address + (uint64_t)slot * PERIOD_BYTES;

	__builtin_arm_dsb(0xf);
	begin(&p, OUR_PORT, IID_PLAY_SHMEM, OP_WRITE);
	put32(&p, (uint32_t)address); put32(&p, (uint32_t)(address >> 32)); put32(&p, map_handle); put32(&p, PERIOD_BYTES);
	put32(&p, 0); put32(&p, 0); put32(&p, 0);
	put32(&p, 0); put32(&p, 0); put32(&p, 0); put32(&p, 0);
	finish(&p);
	if (!hakios_adsp_gpr_raw(p.b, p.n, 0, NULL, NULL, 0)) {
		return false;
	}
	__atomic_add_fetch(&sent_count, 1u, __ATOMIC_RELEASE);
	return true;
}

/* what iOS has written, until the DSP takes it */
static int16_t *ring;
static uint32_t ring_head, ring_tail;   /* frames, written at head, taken at tail (free running) */
static bool ring_primed;                /* true once RING_PREFILL frames accumulated (or flush timeout) */
static uint32_t ring_empty_periods;     /* consecutive empty periods after primed -> re-arm prefill */
static volatile uint32_t ring_underruns;/* mid-stream partial drains of audible audio */
static uint64_t ring_last_write;        /* mach_absolute_time() of most recent sink() write */
static volatile uint64_t last_sound_time; /* mach_absolute_time() of most recent non-silent write */
static uint64_t prefill_flush_ticks;    /* 40 ms flush timeout for short standalone writes */
static volatile bool nx_watcher_stop;
static LCK_SPIN_DECLARE(ring_lock, &daudio_group);

static uint32_t
sink(const int16_t *frames, uint32_t count)
{
	uint32_t taken = 0;
	bool has_sound = false;
	uint64_t now;
	uint32_t rmode = __atomic_load_n(&audio_route, __ATOMIC_ACQUIRE);
	uint32_t vmode = __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE);
	struct hakios_dada_route_plan rp;

	hakios_dada_audio_plan_route(rmode, vmode, &rp);
	if (!rp.local_amp_allowed && __atomic_load_n(&feeder_parked, __ATOMIC_ACQUIRE) != 0u) {
		/* External BT A2DP/HFP or USB-C route owns audio with feeder parked: absorb cleanly with 0 ADSP wakeups */
		return count;
	}
	for (uint32_t i = 0; i < count * CHANNELS; i++) {
		if (frames[i] > 8 || frames[i] < -8) {
			has_sound = true;
			break;
		}
	}
	now = mach_absolute_time();
	lck_spin_lock(&ring_lock);
	while (taken < count && ring_head - ring_tail < RING_FRAMES) {
		uint32_t at = ring_head % RING_FRAMES;

		ring[2 * at] = frames[2 * taken];
		ring[2 * at + 1] = frames[2 * taken + 1];
		ring_head++;
		taken++;
	}
	if (taken > 0) {
		ring_last_write = now;
	}
	lck_spin_unlock(&ring_lock);
	if (has_sound && rp.local_amp_allowed) {
		__atomic_store_n(&last_sound_time, now, __ATOMIC_RELEASE);
		if (__atomic_load_n(&nx_amps_active, __ATOMIC_ACQUIRE) == 0u) {
			amp_watcher_kick();
		}
	}
	if (taken > 0 && rp.local_amp_allowed && __atomic_load_n(&feeder_parked, __ATOMIC_ACQUIRE) != 0u) {
		feeder_kick();
	}
	return taken;
}

/* a period from the ring (pre-filled before drain; silence where it runs short): true if it is not silence */
static bool
fill_period(uint32_t slot)
{
	static bool ring_had_underrun;
	static bool prev_period_underrun;
	static uint32_t idle_silent_periods;
	static bool dsp_idle_bypassed;
	static uint32_t applied_guard_gain = 0xffffffffu;
	static uint32_t applied_guard_hpf = 0u;
	volatile int16_t *out = (volatile int16_t *)(buffer + slot * PERIOD_BYTES);
	uint32_t take = 0, trim_delta = 0;
	bool loud = false;
	bool cur_underrun = false;
	uint64_t now = mach_absolute_time();
	uint32_t vmode = __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE);
	uint32_t rmode = __atomic_load_n(&audio_route, __ATOMIC_ACQUIRE);
	uint32_t ll_mode = __atomic_load_n(&nx_lowlat_mode, __ATOMIC_ACQUIRE);
	uint32_t gpu_pct = (hakios_dada_cpu_gpu_busy_pct != NULL) ? hakios_dada_cpu_gpu_busy_pct() : 0u;
	struct hakios_dada_route_plan rp;
	bool ll_active, ll_backoff;
	uint64_t flush_ticks;

	/* Apply any pending speaker DSP preset/config update BEFORE evaluating GAME low-latency trigger */
	{
		uint32_t dgen = __atomic_load_n(&spk_dsp_cfg_gen, __ATOMIC_ACQUIRE);

		if (dgen != spk_dsp_applied_gen) {
			struct redwood_speaker_dsp_config dcfg;

			hakios_dada_audio_get_dsp_config(&dcfg);
			redwood_speaker_dsp_set_config(&spk_dsp, &dcfg);
			spk_dsp_applied_gen = dgen;
		}
	}

	ll_active = hakios_dada_lowlat_eval_w63(&nx_lowlat_st, ll_mode, vmode, spk_dsp.cfg.preset,
	    gpu_pct, prev_period_underrun);
	prev_period_underrun = false;
	ll_backoff = nx_lowlat_st.backoff_active;
	__atomic_store_n(&nx_lowlat_active_atomic, ll_active ? 1u : 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&nx_lowlat_backoff_atomic, ll_backoff ? 1u : 0u, __ATOMIC_RELEASE);
	__atomic_store_n(&nx_lowlat_reason_atomic, nx_lowlat_st.reason, __ATOMIC_RELEASE);
	__atomic_store_n(&nx_lowlat_backoff_cnt_atomic, nx_lowlat_st.backoff_count, __ATOMIC_RELAXED);
	__atomic_store_n(&nx_lowlat_entries_atomic, nx_lowlat_st.entries, __ATOMIC_RELAXED);
	__atomic_store_n(&nx_lowlat_exits_atomic, nx_lowlat_st.exits, __ATOMIC_RELAXED);

	hakios_dada_audio_plan_route(rmode, vmode, &rp);
	if (vmode != REDWOOD_AUDIO_VOICE_NORMAL && voice_prefill_flush_ticks != 0) {
		flush_ticks = voice_prefill_flush_ticks;
	} else if (ll_active && lowlat_prefill_flush_ticks != 0) {
		flush_ticks = lowlat_prefill_flush_ticks;
	} else {
		flush_ticks = prefill_flush_ticks;
	}

	lck_spin_lock(&ring_lock);
	take = hakios_dada_play_ring_plan_w63(vmode, ll_active, ll_backoff, ring_head, &ring_tail,
	    &ring_primed, &ring_empty_periods, &trim_delta, now, ring_last_write, flush_ticks);
	for (uint32_t i = 0; i < take; i++) {
		uint32_t at = ring_tail % RING_FRAMES;

		period_pcm[2 * i] = ring[2 * at];
		period_pcm[2 * i + 1] = ring[2 * at + 1];
		ring_tail++;
	}
	lck_spin_unlock(&ring_lock);
	if (trim_delta != 0u) {
		if (vmode != REDWOOD_AUDIO_VOICE_NORMAL) {
			__atomic_add_fetch(&voice_ring_trims, trim_delta, __ATOMIC_RELAXED);
		} else {
			__atomic_add_fetch(&nx_lowlat_trims, trim_delta, __ATOMIC_RELAXED);
		}
	}
	for (uint32_t i = 0; i < take; i++) {
		int16_t l = period_pcm[2 * i], r = period_pcm[2 * i + 1];

		if (l > 8 || l < -8 || r > 8 || r < -8) {
			loud = true;
			break;
		}
	}
	if (take > 0u && ring_had_underrun) {
		hakios_dada_underrun_recover_fadein(period_pcm, take);
		ring_had_underrun = false;
	}
	if (take < PERIOD_FRAMES) {
		hakios_dada_underrun_conceal(period_pcm, take, PERIOD_FRAMES);
	}
	if (take > 0 && take < PERIOD_FRAMES && loud) {
		ring_underruns++;
		ring_had_underrun = true;
		cur_underrun = true;
	}
	prev_period_underrun = cur_underrun;
	/* De-pop 10 ms crossfade state machine: fade out old route/DSP chain to exact zero and hold silent
	 * until nx_amp_watcher_thread() commits the new AW88261 hardware route profile (and powers amps ON
	 * during VoLTE DTX), clearing stale biquad/DRC/ref_ring/AEC history strictly at the zero crossing. */
	{
		struct hakios_dada_route_plan active_rp;
		struct hakios_dada_voice_params vp_cur;
		uint32_t hw_route = __atomic_load_n(&nx_hw_active_route, __ATOMIC_ACQUIRE);
		bool amps_now = __atomic_load_n(&nx_amps_active, __ATOMIC_ACQUIRE) != 0u;
		uint32_t mic_wants_now = __atomic_load_n(&mic_ios_wants, __ATOMIC_ACQUIRE);
		uint32_t want_key, active_route_id = REDWOOD_AUDIO_ROUTE_SPEAKER, active_vmode = REDWOOD_AUDIO_VOICE_NORMAL;
		bool local_ready;
		bool route_settled;
		bool route_switched;

		hakios_dada_voice_params_for(vmode, &vp_cur);
		local_ready = hakios_dada_depop_local_ready_ex(rp.local_amp_allowed, nx_aw88261,
		    rp.speaker_hw_route, hw_route, amps_now, vp_cur.hold_amps_on_dtx);
		want_key = hakios_dada_depop_route_key(rp.route, vmode);
		redwood_depop_request_route(&spk_depop, want_key, local_ready);
		route_settled = !spk_depop.pending_switch &&
		    spk_depop.active_route == want_key && spk_depop.target_route == want_key;
		if (take == 0u && !loud && !amps_now) {
			if (idle_silent_periods < HAKIOS_DSP_IDLE_BYPASS_PERIODS) {
				idle_silent_periods++;
			}
		} else {
			idle_silent_periods = 0u;
		}
		if (hakios_dada_dsp_can_bypass_idle_w23(take, loud, amps_now, vmode, mic_wants_now,
		    spk_depop.mode, local_ready, route_settled, idle_silent_periods)) {
			volatile uint64_t *out64 = (volatile uint64_t *)(uintptr_t)out;

			if (!dsp_idle_bypassed) {
				redwood_speaker_dsp_clear_history(&spk_dsp);
				redwood_voice_dl_clear_history(&voice_dl);
				ref_ring_clear();
				dsp_idle_bypassed = true;
			}
			__atomic_store_n(&spk_depop_silent, redwood_depop_is_silent(&spk_depop) ? 1u : 0u,
			    __ATOMIC_RELEASE);
			for (uint32_t i = 0u; i < PERIOD_BYTES / 8u; i++) {
				out64[i] = 0ULL;
			}
			return false;
		}
		dsp_idle_bypassed = false;
		hakios_dada_depop_decode_key(spk_depop.active_route, &active_route_id, &active_vmode);
		hakios_dada_audio_plan_route(active_route_id, active_vmode, &active_rp);
		if (!active_rp.local_amp_allowed && redwood_depop_is_silent(&spk_depop)) {
			/* External BT A2DP/HFP or USB-C route owns playback: emit silence to local I2S */
			memset(period_pcm, 0, sizeof(period_pcm));
			loud = false;
		} else if (active_rp.earpiece_mono_mix) {
			hakios_dada_earpiece_mono_mix(period_pcm, PERIOD_FRAMES);
			if (nx_aw88261 && hakios_dada_voice_dl_should_run(REDWOOD_AUDIO_VOICE_EARPIECE,
			    voice_dl_enable, __atomic_load_n(&voice_dl_spk_enable, __ATOMIC_ACQUIRE),
			    spk_dsp.cfg.preset)) {
				redwood_voice_dl_process(&voice_dl, period_pcm, PERIOD_FRAMES,
				    REDWOOD_AUDIO_VOICE_EARPIECE, voice_dl_gain_rcv);
			}
			voice_earpiece_periods++;
		} else if (nx_aw88261) {
			if (active_vmode == REDWOOD_AUDIO_VOICE_SPEAKER) {
				if (hakios_dada_voice_dl_should_run(REDWOOD_AUDIO_VOICE_SPEAKER,
				    voice_dl_enable, __atomic_load_n(&voice_dl_spk_enable, __ATOMIC_ACQUIRE),
				    spk_dsp.cfg.preset)) {
					/* Opt-in VoLTE speakerphone EQ+DRC (default OFF: keep VPVX pstp reference path linear) */
					redwood_voice_dl_process(&voice_dl, period_pcm, PERIOD_FRAMES,
					    REDWOOD_AUDIO_VOICE_SPEAKER, voice_dl_gain_spk);
				}
				if (__atomic_load_n(&voice_spk_mono_bot, __ATOMIC_ACQUIRE) != 0u) {
					hakios_dada_speakerphone_bottom_mono(period_pcm, PERIOD_FRAMES);
				}
			} else {
				/* Landscape stereo spin + dual AW88261 5-Band EQ + stereo balance + soft-knee DRC */
				hakios_dada_apply_stereo_spin_w63(period_pcm, PERIOD_FRAMES,
				    __atomic_load_n(&nx_audio_spin, __ATOMIC_ACQUIRE), false);
				redwood_speaker_dsp_process(&spk_dsp, period_pcm, PERIOD_FRAMES);
			}
		}
		route_switched = redwood_depop_apply(&spk_depop, period_pcm, PERIOD_FRAMES, local_ready);
		if (route_switched) {
			redwood_speaker_dsp_clear_history(&spk_dsp);
			redwood_voice_dl_clear_history(&voice_dl);
			ref_ring_clear();
			hakios_dada_aec_reset(&aec_state);
		}
		if (redwood_depop_is_silent(&spk_depop)) {
			__atomic_store_n(&spk_depop_silent, 1u, __ATOMIC_RELEASE);
			loud = false;
		} else {
			__atomic_store_n(&spk_depop_silent, 0u, __ATOMIC_RELEASE);
		}
		if (nx_aw88261) {
			uint32_t want_gain = 0u, want_hpf = NX_W63_HPF_LEGACY_HZ;

			hakios_dada_guard_profile_w63(
			    __atomic_load_n(&nx_loudness_mode, __ATOMIC_ACQUIRE),
			    active_vmode, active_rp.earpiece_mono_mix,
			    nx_has_boot_below, nx_boot_below, nx_has_boot_gain, nx_boot_gain,
			    NULL, &want_gain, &want_hpf);
			if (want_gain != applied_guard_gain) {
				redwood_guard_set_gain(want_gain);
				nx_gain = want_gain;
				applied_guard_gain = want_gain;
			}
			if (want_hpf != applied_guard_hpf) {
				redwood_guard_set_hpf_hz(want_hpf);
				applied_guard_hpf = want_hpf;
			}
		}
	}
	if (nx_aw88261) {
		/* Always run redwood_guard (120/200 Hz HPF + 0.2s/3s/60s RMS + peak + monitor limiters) */
		redwood_guard_process(period_pcm, PERIOD_FRAMES);
		if (loud && redwood_audio_recording_fed()) {
			redwood_audio_record_fed(period_pcm, PERIOD_FRAMES);
		}
	}
	/* Capture aligned post-guard speaker reference for kernel AEC & CoreAudio VPIO OBJECT_SPEAKER_INPUT */
	ref_ring_push_stereo(period_pcm, PERIOD_FRAMES, loud);
	for (uint32_t i = 0; i < PERIOD_FRAMES * CHANNELS; i++) {
		out[i] = period_pcm[i];
	}
	return loud;
}

/* a quiet tone: 1 kHz at -40 dBFS (a sixth-order table of one period, 48 samples) */
static void
tone_period(uint32_t slot)
{
	static const int16_t sine48[48] = {
		0, 43, 85, 125, 164, 200, 232, 260, 284, 303, 317, 325, 328, 325, 317, 303, 284, 260, 232, 200, 164, 125, 85, 43,
		0, -43, -85, -125, -164, -200, -232, -260, -284, -303, -317, -325, -328, -325, -317, -303, -284, -260, -232, -200,
		-164, -125, -85, -43
	};
	volatile int16_t *out = (volatile int16_t *)(buffer + slot * PERIOD_BYTES);

	for (uint32_t i = 0; i < PERIOD_FRAMES; i++) {
		out[2 * i] = sine48[i % 48];
		out[2 * i + 1] = sine48[i % 48];
	}
}

static void
silent_period(uint32_t slot)
{
	volatile int16_t *out = (volatile int16_t *)(buffer + slot * PERIOD_BYTES);

	for (uint32_t i = 0; i < PERIOD_FRAMES * CHANNELS; i++) {
		out[i] = 0;
	}
}

static void
wait_done_or_kick(uint32_t seen_done, uint32_t seen_kick, uint32_t ms)
{
	assert_wait_timeout((event_t)&done_event, THREAD_INTERRUPTIBLE, ms, NSEC_PER_MSEC);
	if (__atomic_load_n(&done_count, __ATOMIC_ACQUIRE) != seen_done ||
	    __atomic_load_n(&feeder_kick_gen, __ATOMIC_ACQUIRE) != seen_kick) {
		clear_wait(current_thread(), THREAD_AWAKENED);
		return;
	}
	(void)thread_block(THREAD_CONTINUE_NULL);
}

static bool
feeder_can_park_now(uint32_t silent_periods, uint64_t now, uint64_t min_quiet_ticks, uint64_t bright_quiet_ticks)
{
	bool panel_off = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
	bool amps_on = __atomic_load_n(&nx_amps_active, __ATOMIC_ACQUIRE) != 0u;
	uint32_t vmode = __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE);
	uint32_t rmode = __atomic_load_n(&audio_route, __ATOMIC_ACQUIRE);
	uint32_t wants = __atomic_load_n(&mic_ios_wants, __ATOMIC_ACQUIRE);
	bool depop_busy = (spk_depop.mode == REDWOOD_DEPOP_FADING_OUT ||
	    spk_depop.mode == REDWOOD_DEPOP_FADING_IN);
	struct hakios_dada_route_plan rp;
	uint32_t avail;
	uint64_t last_write, last_sound, last_act;

	hakios_dada_audio_plan_route(rmode, vmode, &rp);
	lck_spin_lock(&ring_lock);
	avail = ring_head - ring_tail;
	last_write = ring_last_write;
	lck_spin_unlock(&ring_lock);
	last_sound = __atomic_load_n(&last_sound_time, __ATOMIC_ACQUIRE);
	last_act = last_write >= last_sound ? last_write : last_sound;

	return hakios_dada_feeder_can_park_w21(dadaaudio_idle_en != 0u, panel_off, amps_on,
	    vmode, avail, wants, depop_busy, silent_periods, now, last_act, min_quiet_ticks,
	    bright_quiet_ticks, rp.local_amp_allowed);
}

/*
 * Dedicated AW88261 amplifier watcher thread (modeled on redwood_sound.c:watch):
 * keeps all I2C amp start/stop/volume/health/monitor calls off feeder() so DSP periods
 * are never stalled, powers the amps on during pre-fill before the first audible sample
 * reaches the I2S pins, and drops to 200 ms (5 Hz) event-driven sleep when fully idle.
 */
static void
nx_amp_watcher_thread(void *arg __unused, wait_result_t wr_ __unused)
{
	bool amps_on = false, given_up = false, muted = false, dtx_hold_counted = false;
	uint32_t extra = 0, vol_gen = 0, monitor = 0, mon_looks = 0, depop_wait_ticks = 0;
	uint32_t cur_route = VOICE_SPK_ROUTE_SPEAKER, failed_route_key = 0xffffffffu;
	uint32_t applied_below = 0xffffffffu;
	uint32_t vol_log_cnt = 0u, off_log_cnt = 0u;
	uint64_t last_health = 0, last_mon = 0;
	uint64_t start_window, quiet_window, health_int, mon_int;

	nanoseconds_to_absolutetime(200ull * NSEC_PER_MSEC, &start_window);
	nanoseconds_to_absolutetime(3000ull * NSEC_PER_MSEC, &quiet_window);
	nanoseconds_to_absolutetime(200ull * NSEC_PER_MSEC, &health_int);
	nanoseconds_to_absolutetime(1000ull * NSEC_PER_MSEC, &mon_int);
	redwood_guard_attenuation(nx_below);
	__atomic_store_n(&nx_last_eff_below, nx_below, __ATOMIC_RELEASE);
	__atomic_store_n(&nx_amps_active, 0u, __ATOMIC_RELEASE);

	while (!nx_watcher_stop) {
		uint32_t watch_gen = __atomic_load_n(&amp_watch_gen, __ATOMIC_ACQUIRE);
		uint32_t ex_now = 0, gen_now = 0;
		bool mut_now = false;
		uint64_t now = mach_absolute_time();
		uint64_t sounded = __atomic_load_n(&last_sound_time, __ATOMIC_ACQUIRE);
		uint32_t vmode = __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE);
		uint32_t rmode = __atomic_load_n(&audio_route, __ATOMIC_ACQUIRE);
		struct hakios_dada_voice_params vp;
		struct hakios_dada_route_plan rp;
		uint32_t route_key = (rmode << 4) | vmode;
		bool route_pending;
		uint32_t sleep_ms;
		uint32_t eff_below;

		bool vol_updated = false;
		uint32_t base_below = nx_below;

		hakios_dada_guard_profile_w63(__atomic_load_n(&nx_loudness_mode, __ATOMIC_ACQUIRE),
		    vmode, false, nx_has_boot_below, nx_boot_below, nx_has_boot_gain, nx_boot_gain,
		    &base_below, NULL, NULL);
		__atomic_store_n(&nx_below, base_below, __ATOMIC_RELEASE);
		hakios_dada_voice_params_for(vmode, &vp);
		hakios_dada_audio_plan_route(rmode, vmode, &rp);
		if (redwood_audio_volume(&ex_now, &mut_now, &gen_now) && gen_now != vol_gen) {
			vol_gen = gen_now;
			extra = ex_now;
			muted = mut_now;
			vol_updated = true;
			eff_below = hakios_dada_effective_below(base_below, cur_route, vmode, extra);
			if (hakios_dada_should_log_runtime_event_w22(vol_log_cnt, false)) {
				say("sound: iOS volume update: %s%u.%03u dB below cap (eff %u.%03u dB under Android route=%u vmode=%u)\n",
				    muted ? "muted; " : "", extra / 8, extra % 8 * 125, eff_below / 8,
				    eff_below % 8 * 125, cur_route, vmode);
			}
			vol_log_cnt++;
		}
		if (route_key != failed_route_key && rp.speaker_hw_route != cur_route && !given_up) {
			/* Wait up to 40 ms for fill_period() 10 ms de-pop fade-out to reach zero before switching amps */
			if (hakios_dada_amp_watcher_should_wait_depop(amps_on,
			    __atomic_load_n(&feeder_running, __ATOMIC_ACQUIRE) != 0u,
			    __atomic_load_n(&spk_depop_silent, __ATOMIC_ACQUIRE) != 0u,
			    depop_wait_ticks)) {
				depop_wait_ticks++;
				delay_for_interval(AMP_WATCH_ACTIVE_MS, NSEC_PER_MSEC);
				continue;
			}
			depop_wait_ticks = 0;
			/*
			 * Stop amps before reprogramming route profile so redwood_speaker_set_route()
			 * never restarts the new route with the previous route's stale last_below
			 * (e.g. blasting dual speakers at Receiver's 0 dB offset); the power-on path
			 * immediately below restarts with the new route's exact eff_below.
			 */
			if (amps_on) {
				redwood_speaker_stop();
				amps_on = false;
				applied_below = 0xffffffffu;
				dtx_hold_counted = false;
			}
			if (redwood_speaker_set_route(rp.speaker_hw_route)) {
				cur_route = rp.speaker_hw_route;
				__atomic_store_n(&nx_hw_active_route, cur_route, __ATOMIC_RELEASE);
				feeder_kick();
				failed_route_key = 0xffffffffu;
				applied_below = 0xffffffffu;
				eff_below = hakios_dada_effective_below(nx_below, cur_route, vmode, extra);
				if (!rp.local_amp_allowed || muted) {
					redwood_guard_attenuation(REDWOOD_GUARD_SILENT);
				} else {
					redwood_guard_attenuation(eff_below);
					__atomic_store_n(&nx_last_eff_below, eff_below, __ATOMIC_RELEASE);
				}
			} else if (!redwood_speaker_healthy()) {
				redwood_guard_attenuation(REDWOOD_GUARD_SILENT);
				amps_on = false;
				applied_below = 0xffffffffu;
				given_up = true;
			} else {
				/* Receiver profile unavailable in ACF: keep current route without spinning */
				failed_route_key = route_key;
			}
		}

		/* Wave-15 zero-pop external-route handoff: wait for 10 ms de-pop fade-out before cutting AW88261 */
		if (!rp.local_amp_allowed && hakios_dada_amp_watcher_should_wait_depop(amps_on,
		    __atomic_load_n(&feeder_running, __ATOMIC_ACQUIRE) != 0u,
		    __atomic_load_n(&spk_depop_silent, __ATOMIC_ACQUIRE) != 0u,
		    depop_wait_ticks)) {
			depop_wait_ticks++;
			delay_for_interval(AMP_WATCH_ACTIVE_MS, NSEC_PER_MSEC);
			continue;
		}
		depop_wait_ticks = 0;

		eff_below = hakios_dada_effective_below(nx_below, cur_route, vmode, extra);
		if (vol_updated || (amps_on && !muted && rp.local_amp_allowed && eff_below != applied_below)) {
			if (muted || !rp.local_amp_allowed) {
				redwood_guard_attenuation(REDWOOD_GUARD_SILENT);
				if (amps_on) {
					redwood_speaker_stop();
					amps_on = false;
					applied_below = 0xffffffffu;
				}
			} else if (amps_on && !given_up) {
				if (!redwood_speaker_volume(eff_below, 1)) {
					redwood_guard_attenuation(REDWOOD_GUARD_SILENT);
					amps_on = false;
					applied_below = 0xffffffffu;
					given_up = true;
				} else {
					redwood_guard_attenuation(eff_below);
					if (!vol_updated && applied_below != 0xffffffffu) {
						say("sound: voice ceiling update (route=%u vmode=%u): below=%u.%03u dB\n",
						    cur_route, vmode, eff_below / 8, eff_below % 8 * 125);
					}
					applied_below = eff_below;
					__atomic_store_n(&nx_last_eff_below, eff_below, __ATOMIC_RELEASE);
				}
			} else if (!given_up) {
				redwood_guard_attenuation(eff_below);
				__atomic_store_n(&nx_last_eff_below, eff_below, __ATOMIC_RELEASE);
			}
		}
		if (!rp.local_amp_allowed) {
			if (amps_on) {
				redwood_guard_attenuation(REDWOOD_GUARD_SILENT);
				redwood_speaker_stop();
				amps_on = false;
				applied_below = 0xffffffffu;
				dtx_hold_counted = false;
				say("sound: external audio route=%u active: dual AW88261 OFF\n", rmode);
			}
		} else if (hakios_dada_amp_should_power_on(vmode, amps_on, given_up, muted, now, sounded, start_window)) {
			if (!redwood_speaker_start() || !redwood_speaker_volume(eff_below, 1)) {
				say("sound: AW88261 amplifiers failed to start; continuing silently\n");
				redwood_guard_attenuation(REDWOOD_GUARD_SILENT);
				applied_below = 0xffffffffu;
				given_up = true;
			} else {
				uint64_t wake_ns = 0;

				redwood_guard_attenuation(eff_below);
				applied_below = eff_below;
				__atomic_store_n(&nx_last_eff_below, eff_below, __ATOMIC_RELEASE);
				amps_on = true;
				__atomic_store_n(&nx_amps_active, 1u, __ATOMIC_RELEASE);
				feeder_kick();
				dtx_hold_counted = false;
				last_health = mach_absolute_time();
				last_mon = 0;
				mon_looks = 0;
				if (sounded != 0 && last_health >= sounded) {
					absolutetime_to_nanoseconds(last_health - sounded, &wake_ns);
				}
				say("sound: AW88261 amplifiers ON (route=%u vmode=%u) in %llu ms (below=%u.%03u dB)\n",
				    cur_route, vmode, wake_ns / NSEC_PER_MSEC, eff_below / 8,
				    eff_below % 8 * 125);
			}
		} else if (hakios_dada_amp_should_power_off(vmode, amps_on, now, sounded, quiet_window)) {
			redwood_speaker_stop();
			amps_on = false;
			applied_below = 0xffffffffu;
			dtx_hold_counted = false;
			if (hakios_dada_should_log_runtime_event_w22(off_log_cnt, false)) {
				say("silence: dual AW88261 amplifiers OFF\n");
			}
			off_log_cnt++;
		} else if (amps_on && now - last_health >= health_int) {
			if (vp.hold_amps_on_dtx) {
				if (sounded == 0 || (now >= sounded && now - sounded >= quiet_window)) {
					if (!dtx_hold_counted) {
						voice_dtx_amp_holds++;
						dtx_hold_counted = true;
					}
				} else {
					dtx_hold_counted = false;
				}
			}
			last_health = now;
			if (!redwood_speaker_healthy()) {
				redwood_guard_attenuation(REDWOOD_GUARD_SILENT);
				amps_on = false;
				given_up = true;
			} else if (last_mon == 0 || now - last_mon >= mon_int) {
				uint32_t wanted = redwood_speaker_monitor((mon_looks++ % 10) == 0);

				last_mon = now;
				if (wanted != monitor) {
					say("sound: AW88261 monitor attenuation %u.%03u -> %u.%03u dB\n",
					    monitor / 8, monitor % 8 * 125, wanted / 8, wanted % 8 * 125);
					monitor = wanted;
					redwood_guard_monitor(monitor);
				}
			}
		}
		__atomic_store_n(&nx_amps_active, amps_on ? 1u : 0u, __ATOMIC_RELEASE);
		redwood_speaker_audio_stats_set(__atomic_load_n(&done_count, __ATOMIC_RELAXED),
		    __atomic_load_n(&done_bad, __ATOMIC_RELAXED), last_bad_status, true, amps_on);
		route_pending = (route_key != failed_route_key && rp.speaker_hw_route != cur_route && !given_up);
		bool panel_off = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
		bool f_parked = __atomic_load_n(&feeder_parked, __ATOMIC_ACQUIRE) != 0u;
		sleep_ms = hakios_dada_amp_watcher_sleep_ms_w23(amps_on, vmode, route_pending,
		    depop_wait_ticks, rp.local_amp_allowed, panel_off, f_parked);
		assert_wait_timeout((event_t)&amp_watch_event, THREAD_INTERRUPTIBLE, sleep_ms, NSEC_PER_MSEC);
		if (nx_watcher_stop || __atomic_load_n(&amp_watch_gen, __ATOMIC_ACQUIRE) != watch_gen) {
			clear_wait(current_thread(), THREAD_AWAKENED);
		} else {
			(void)thread_block(THREAD_CONTINUE_NULL);
		}
	}
	__atomic_store_n(&nx_amps_active, 0u, __ATOMIC_RELEASE);
	redwood_guard_attenuation(REDWOOD_GUARD_SILENT);
	if (amps_on) {
		redwood_speaker_stop();
	}
	redwood_speaker_audio_stats_set(__atomic_load_n(&done_count, __ATOMIC_RELAXED),
	    __atomic_load_n(&done_bad, __ATOMIC_RELAXED), last_bad_status, false, false);
}

static void
feeder(void)
{
	uint32_t next = 0, quiet = QUIET_PERIODS, silent_periods = FEEDER_IDLE_PARK_PERIODS, reported = 0;
	uint32_t send_fails = 0u, send_fail_logs = 0u;
	bool amps_on = false;
	uint64_t last_report = mach_absolute_time(), now, interval, park_quiet_ticks, bright_park_quiet_ticks;

	nanoseconds_to_absolutetime(10ull * NSEC_PER_SEC, &interval);
	nanoseconds_to_absolutetime((uint64_t)FEEDER_IDLE_PARK_MS * NSEC_PER_MSEC, &park_quiet_ticks);
	nanoseconds_to_absolutetime((uint64_t)FEEDER_BRIGHT_PARK_MS * NSEC_PER_MSEC, &bright_park_quiet_ticks);
	__atomic_store_n(&feeder_running, 1u, __ATOMIC_RELEASE);
	for (;;) {
		uint32_t cur_kick = __atomic_load_n(&feeder_kick_gen, __ATOMIC_ACQUIRE);
		uint32_t cur_done = __atomic_load_n(&done_count, __ATOMIC_ACQUIRE);
		uint32_t cur_sent = __atomic_load_n(&sent_count, __ATOMIC_ACQUIRE);
		uint32_t vmode = __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE);
		struct hakios_dada_voice_params vp;

		now = mach_absolute_time();
		if (feeder_can_park_now(silent_periods, now, park_quiet_ticks, bright_park_quiet_ticks)) {
			/* Drain in-flight periods cleanly (0 done_bad); keep SG_SPEAKER+SG_PLAY running so BCLK stays alive */
			for (unsigned d = 0; d < 15u; d++) {
				uint32_t dk = __atomic_load_n(&feeder_kick_gen, __ATOMIC_ACQUIRE);
				uint32_t dd = __atomic_load_n(&done_count, __ATOMIC_ACQUIRE);
				uint32_t ds = __atomic_load_n(&sent_count, __ATOMIC_ACQUIRE);

				if (ds == dd || !feeder_can_park_now(silent_periods, mach_absolute_time(),
				    park_quiet_ticks, bright_park_quiet_ticks)) {
					break;
				}
				wait_done_or_kick(dd, dk, 20u);
			}
			if (__atomic_load_n(&sent_count, __ATOMIC_ACQUIRE) == __atomic_load_n(&done_count, __ATOMIC_ACQUIRE) &&
			    feeder_can_park_now(silent_periods, mach_absolute_time(),
			        park_quiet_ticks, bright_park_quiet_ticks)) {
				__atomic_store_n(&feeder_parked, 1u, __ATOMIC_RELEASE);
				__atomic_add_fetch(&feeder_parks, 1u, __ATOMIC_RELAXED);
				while (feeder_can_park_now(silent_periods, mach_absolute_time(),
				    park_quiet_ticks, bright_park_quiet_ticks)) {
					uint32_t pk = __atomic_load_n(&feeder_kick_gen, __ATOMIC_ACQUIRE);
					uint32_t pd = __atomic_load_n(&done_count, __ATOMIC_ACQUIRE);
					bool p_off = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
					struct hakios_dada_route_plan park_rp;

					hakios_dada_audio_plan_route(__atomic_load_n(&audio_route, __ATOMIC_ACQUIRE),
					    __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE), &park_rp);
					wait_done_or_kick(pd, pk,
					    hakios_dada_feeder_park_wait_ms(p_off, park_rp.local_amp_allowed));
				}
				__atomic_store_n(&feeder_parked, 0u, __ATOMIC_RELEASE);
				silent_periods = 0u;
				last_report = mach_absolute_time();
				continue;
			}
		}

		hakios_dada_play_params_w63(vmode,
		    __atomic_load_n(&nx_lowlat_active_atomic, __ATOMIC_ACQUIRE) != 0u,
		    __atomic_load_n(&nx_lowlat_backoff_atomic, __ATOMIC_ACQUIRE) != 0u, &vp);
		while (cur_sent - cur_done < vp.play_in_flight) {
			bool loud = fill_period(next % SLOTS);

			if (loud) {
				silent_periods = 0u;
			} else if (silent_periods < 1000u) {
				silent_periods++;
			}
			if (!nx_aw88261) {
				quiet = (loud || vp.hold_amps_on_dtx) ? 0 : quiet + 1;
				if ((loud || vp.hold_amps_on_dtx) && !amps_on) {
					hakios_dada_amp_power(true);
					amps_on = true;
					__atomic_store_n(&nx_amps_active, 1u, __ATOMIC_RELEASE);
					say("sound: the amplifiers on\n");
				}
			}
			if (!send_period(next % SLOTS)) {
				uint32_t retry_ms = 0u;

				send_fails++;
				if (hakios_dada_feeder_send_retry_plan(send_fails, &retry_ms)) {
					if (send_fail_logs++ < 8u) {
						say("period send transient fail #%u/%u: retrying after %u ms\n",
						    send_fails, FEEDER_SEND_MAX_RETRIES, retry_ms);
					}
					wait_done_or_kick(__atomic_load_n(&done_count, __ATOMIC_ACQUIRE),
					    __atomic_load_n(&feeder_kick_gen, __ATOMIC_ACQUIRE), retry_ms);
					break;
				}
				say("a period could not be sent after %u retries: the feeder stops\n", send_fails);
				if (nx_aw88261) {
					nx_watcher_stop = true;
					amp_watcher_kick();
				}
				return;
			}
			send_fails = 0u;
			next++;
			cur_sent = __atomic_load_n(&sent_count, __ATOMIC_ACQUIRE);
			cur_done = __atomic_load_n(&done_count, __ATOMIC_ACQUIRE);
		}
		if (!nx_aw88261 && !vp.hold_amps_on_dtx && amps_on && quiet >= QUIET_PERIODS) {
			hakios_dada_amp_power(false);
			say("silence: the amplifiers off\n");
			amps_on = false;
			__atomic_store_n(&nx_amps_active, 0u, __ATOMIC_RELEASE);
		}
		wait_done_or_kick(cur_done, cur_kick, 100u);
		now = mach_absolute_time();
		cur_done = __atomic_load_n(&done_count, __ATOMIC_ACQUIRE);
		if (now - last_report > interval && cur_done != reported) {
			say("%u periods played (%u refused, %u underruns, last status %#x)\n",
			    cur_done, __atomic_load_n(&done_bad, __ATOMIC_RELAXED),
			    __atomic_load_n(&ring_underruns, __ATOMIC_RELAXED), last_bad_status);
			reported = cur_done;
			last_report = now;
		}
	}
}

/* ---- the whole path -------------------------------------------------------------------------------------------- */

static void
pins(void)
{
	static const unsigned i2s_dada[] = { 121, 122, 123, 124 };
	static const unsigned i2s_nx[] = { 126, 127, 128, 129 };
	const unsigned *i2s = nx_aw88261 ? i2s_nx : i2s_dada;

	for (unsigned i = 0; i < 4; i++) {
		vm_offset_t cfg = ml_io_map(TLMM_PHYS + 0x1000UL * i2s[i], 0x1000);
		uint32_t old = rd(cfg);

		/* function 1 (i2s0_* on NX789J / i2s1_* on dada), 8 mA, no pull; preserve eGPIO bit if set */
		wr(cfg, (old & (1u << 11)) | ((old & (1u << 11)) ? 1u << 12 : 0) | 1u << 2 | 3u << 6);
		(void)rd(cfg);
	}
}

static uint32_t dsp_ready_tries;

static bool
dsp_ready(void)
{
	for (unsigned tries = 0; tries < 180; tries++) {
		uint32_t opcode = 0, words[2] = { 0 };

		if (hakios_adsp_gpr(APM_IID, APM_CMD_GET_SPF_STATE, NULL, 0, true, 500, &opcode, words, 2) &&
		    opcode == APM_CMD_RSP_GET_SPF_STATE && words[0] == 1) {
			dsp_ready_tries = tries;
			return true;
		}
		delay_for_interval(1000, NSEC_PER_MSEC);
	}
	say("the DSP's audio framework never said it was ready\n");
	return false;
}

/* ---- the microphones (boot-arg dadamic=1, after the speaker's test tone) ----------------------------------------------
 *
 * dada's microphones are digital (DT dmic01/23/45/67 on the LPASS LPI pins) and go into the VA macro, as on the Xiaomi Pad
 * 8 Pro (SM8750, mainline: VA DEC0 <- DMIC0, codec DMA VA TX0). Here: the DSP's PRM votes the LPASS macros and the digital
 * codec and runs the VA core clock; the DMIC0/1 pins (LPI gpio6 clock, gpio7 data, function 1, 8 mA) and the VA macro
 * (Linux lpass-va-macro.c: MCLK and FS counter, DMIC0 clock /8 of 19.2 MHz = 2.4 MHz, decimator 0 from DMIC0 at 48 kHz,
 * HPF, +40 dB) are set; two graphs (device: CODEC_DMA_SOURCE on VA TX0; stream: PCM convert, PCM encode, shared memory
 * read endpoint) run, and two seconds of 20 ms mono periods are read into our memory after the speaker's periods. Said:
 * how many came back, their level.
 */
#define PRM_IID                 2
#define PRM_OP_REQUEST          0x0100100fu
#define PRM_OP_RELEASE          0x01001010u
#define PRM_RSP_REQUEST         0x02001002u
#define PRM_RSP_RELEASE         0x02001003u
#define PRM_PARAM_CLK           0x0800102cu
#define PRM_PARAM_HW_CORE       0x08001032u
#define PRM_BIT_MACRO           (1u << 0)
#define PRM_BIT_DCODEC          (1u << 1)
#define PRM_BIT_TX_CLK          (1u << 2)
#define PRM_BIT_VA_CLK          (1u << 3)
#define PRM_BIT_ALL             0x0fu
#define LPI_TLMM_PHYS           0x07760000UL
#define VA_MACRO_PHYS           0x07660000UL
#define SG_MIC                  0x4007
#define SG_CAPTURE              0x4003
#define IID_MIC_DMA             0x6070
#define IID_CAP_CNV             0x6022
#define IID_CAP_ENC             0x6023
#define IID_CAP_SHMEM           0x6024

static bool
prm_op(uint32_t req_opcode, uint32_t param, const uint32_t *v, unsigned n, const char *what)
{
	struct pkt p;
	uint32_t cmd, at, opcode = 0, words[4] = { 0 };
	uint32_t expected_rsp = (req_opcode == PRM_OP_RELEASE) ? PRM_RSP_RELEASE : PRM_RSP_REQUEST;
	bool answered;

	begin(&p, PRM_IID, PRM_IID, req_opcode);
	cmd = cmd_begin(&p);
	at = param_begin(&p, PRM_IID, param);
	for (unsigned i = 0; i < n; i++) {
		put32(&p, v[i]);
	}
	set32(&p, at + 8, p.n - at - 16);
	cmd_end(&p, cmd);
	finish(&p);
	lck_mtx_lock(&cmd_lock);
	answered = hakios_adsp_gpr_raw(p.b, p.n, 2000, &opcode, words, 4);
	lck_mtx_unlock(&cmd_lock);
	if (!answered) {
		say("mic: %s: no answer\n", what);
		return false;
	}
	say("mic: %s: answer %#x %#x %#x\n", what, opcode, words[0], words[1]);
	return (opcode == expected_rsp && words[1] == 0) ||
	       (opcode == GPR_BASIC_RSP_RESULT && words[0] == req_opcode && words[1] == 0);
}

static bool
prm_request(uint32_t param, const uint32_t *v, unsigned n, const char *what)
{
	return prm_op(PRM_OP_REQUEST, param, v, n, what);
}

static bool
prm_release(uint32_t param, const uint32_t *v, unsigned n, const char *what)
{
	return prm_op(PRM_OP_RELEASE, param, v, n, what);
}

static uint32_t
mic_prm_acquire_all(void)
{
	uint32_t v[5], mask = 0;

	v[0] = 1;
	if (prm_request(PRM_PARAM_HW_CORE, v, 1, "the macros vote")) {
		mask |= PRM_BIT_MACRO;
	}
	v[0] = 2;
	if (prm_request(PRM_PARAM_HW_CORE, v, 1, "the digital codec vote")) {
		mask |= PRM_BIT_DCODEC;
	}
	v[0] = 1; v[1] = 0x30c; v[2] = 19200000; v[3] = 1; v[4] = 0;
	if (prm_request(PRM_PARAM_CLK, v, 5, "the TX core clock at 19.2 MHz")) {
		mask |= PRM_BIT_TX_CLK;
	}
	v[0] = 1; v[1] = 0x307; v[2] = 19200000; v[3] = 1; v[4] = 0;
	if (prm_request(PRM_PARAM_CLK, v, 5, "the VA core clock at 19.2 MHz")) {
		mask |= PRM_BIT_VA_CLK;
	}
	return mask;
}

static uint32_t
mic_prm_release_mask(uint32_t mask)
{
	uint32_t v[2], rel = 0;

	if (mask & PRM_BIT_VA_CLK) {
		v[0] = 1; v[1] = 0x307;
		if (prm_release(PRM_PARAM_CLK, v, 2, "release VA core clock")) {
			rel |= PRM_BIT_VA_CLK;
		}
	}
	if (mask & PRM_BIT_TX_CLK) {
		v[0] = 1; v[1] = 0x30c;
		if (prm_release(PRM_PARAM_CLK, v, 2, "release TX core clock")) {
			rel |= PRM_BIT_TX_CLK;
		}
	}
	if (mask & PRM_BIT_DCODEC) {
		v[0] = 2;
		if (prm_release(PRM_PARAM_HW_CORE, v, 1, "release digital codec vote")) {
			rel |= PRM_BIT_DCODEC;
		}
	}
	if (mask & PRM_BIT_MACRO) {
		v[0] = 1;
		if (prm_release(PRM_PARAM_HW_CORE, v, 1, "release macros vote")) {
			rel |= PRM_BIT_MACRO;
		}
	}
	return rel;
}

static bool
mic_read(uint32_t slot, uint32_t period_bytes)
{
	struct pkt p;
	uint64_t address = dsp_address + MIC_OFFSET + (uint64_t)slot * MIC_STEREO_PERIOD;

	begin(&p, OUR_PORT, IID_CAP_SHMEM, 0x0400100b);
	put32(&p, (uint32_t)address); put32(&p, (uint32_t)(address >> 32)); put32(&p, map_handle); put32(&p, period_bytes);
	put32(&p, 0); put32(&p, 0); put32(&p, 0); put32(&p, 0);
	finish(&p);
	return hakios_adsp_gpr_raw(p.b, p.n, 0, NULL, NULL, 0);
}

static void
pcm_output_mono(struct pkt *p, uint32_t iid)
{
	uint32_t at = param_begin(p, iid, 0x08001008);

	put32(p, 1); put32(p, 0x09001000); put32(p, (16u + 1u + 3u) & ~3u);
	put16(p, 16); put16(p, 1); put16(p, 16); put16(p, 15); put16(p, 1); put16(p, 1); put16(p, 0);
	put16(p, 1);
	put8(p, 1);
	param_end(p, at);
}

static void
pcm_output_stereo(struct pkt *p, uint32_t iid)
{
	uint32_t at = param_begin(p, iid, 0x08001008);

	put32(p, 1); put32(p, 0x09001000); put32(p, (16u + 2u + 3u) & ~3u);
	put16(p, 16); put16(p, 1); put16(p, 16); put16(p, 15); put16(p, 1); put16(p, 1); put16(p, 0);
	put16(p, 2);
	put8(p, 1); put8(p, 2);
	param_end(p, at);
}

/* the capture graphs on a codec DMA interface (lpaif type, index), then each of `count' inputs (select(k)) listened to */
static vm_offset_t mic_va;

static void
mic_select_dmic(unsigned k)
{
	wr(mic_va + 0x0100, (rd(mic_va + 0x0100) & ~0xf0u) | (k + 1) << 4);    /* decimator 0 from DMIC k */
}

static bool mic_sg_open, cap_sg_open;
static uint32_t mic_short_periods, mic_bad_periods;
static uint32_t mic_cap_periods, mic_cap_peak;
static uint64_t mic_cap_nonzero;
static volatile uint32_t mic_opens, mic_closes;
static volatile uint32_t mic_hw_channels;

static void mic_graphs_stop(void);

static bool
mic_graphs_start(uint32_t type, uint32_t index, uint32_t channels)
{
	static const struct module dev[] = { { 0x07001024, IID_MIC_DMA, 0, 1 } };
	static const struct module cap[] = { { MOD_PCM_CNV, IID_CAP_CNV, 1, 1 }, { 0x07001004, IID_CAP_ENC, 1, 1 },
		                             { 0x07001001, IID_CAP_SHMEM, 1, 0 } };
	static const struct link links[] = { { IID_MIC_DMA, IID_CAP_CNV }, { IID_CAP_CNV, IID_CAP_ENC }, { IID_CAP_ENC, IID_CAP_SHMEM } };
	struct pkt p;
	uint32_t cmd, at;
	uint32_t ch = (channels >= 2u) ? 2u : 1u;
	uint32_t ch_mask = (ch == 2u) ? 0x03u : 0x01u;

	mic_sg_open = false;
	cap_sg_open = false;
	graph_open_ex(&p, SG_MIC, 1, 2, 4, dev, 1, NULL, 0);
	if (!command(&p, "mic: the microphone device graph")) {
		return false;
	}
	mic_sg_open = true;
	graph_open_ex(&p, SG_CAPTURE, 1, 2, 4, cap, 3, links, 3);
	if (!command(&p, "mic: the capture stream graph")) {
		mic_graphs_stop();
		return false;
	}
	cap_sg_open = true;
	begin(&p, OUR_PORT, APM_IID, OP_SET_CFG);
	cmd = cmd_begin(&p);
	at = param_begin(&p, IID_MIC_DMA, 0x08001017);           /* hardware endpoint media format */
	put32(&p, RATE); put16(&p, 16); put16(&p, ch); put32(&p, 1);
	param_end(&p, at);
	at = param_begin(&p, IID_MIC_DMA, 0x08001018);           /* frame size factor */
	put32(&p, 1);
	param_end(&p, at);
	at = param_begin(&p, IID_MIC_DMA, 0x08001063);           /* codec DMA: the interface, active channel mask */
	put32(&p, type); put32(&p, index); put32(&p, ch_mask);
	param_end(&p, at);
	at = param_begin(&p, IID_MIC_DMA, 0x08001176);           /* power mode */
	put32(&p, 0);
	param_end(&p, at);
	cmd_end(&p, cmd);
	finish(&p);
	if (!command(&p, "mic: the device graph's configuration")) {
		mic_graphs_stop();
		return false;
	}
	begin(&p, OUR_PORT, APM_IID, OP_SET_CFG);
	cmd = cmd_begin(&p);
	if (ch == 2u) {
		pcm_output_stereo(&p, IID_CAP_CNV);
		pcm_output_stereo(&p, IID_CAP_ENC);
	} else {
		pcm_output_mono(&p, IID_CAP_CNV);
		pcm_output_mono(&p, IID_CAP_ENC);
	}
	cmd_end(&p, cmd);
	finish(&p);
	if (!command(&p, "mic: the capture graph's configuration") ||
	    !graph_command(OP_GRAPH_PREPARE, SG_MIC, "mic: the device graph prepared") ||
	    !graph_command(OP_GRAPH_PREPARE, SG_CAPTURE, "mic: the capture graph prepared") ||
	    !graph_command(OP_GRAPH_START, SG_MIC, "mic: the device graph started") ||
	    !graph_command(OP_GRAPH_START, SG_CAPTURE, "mic: the capture graph started")) {
		mic_graphs_stop();
		return false;
	}
	return true;
}

static void
mic_graphs_stop(void)
{
	if (cap_sg_open) {
		(void)graph_command(0x01001003, SG_CAPTURE, "mic: the capture graph stopped");
	}
	if (mic_sg_open) {
		(void)graph_command(0x01001003, SG_MIC, "mic: the device graph stopped");
	}
	/* and closed (APM_CMD_GRAPH_CLOSE), so that the next recording can open them again */
	if (cap_sg_open) {
		(void)graph_command(0x01001004, SG_CAPTURE, "mic: the capture graph closed");
		cap_sg_open = false;
	}
	if (mic_sg_open) {
		(void)graph_command(0x01001004, SG_MIC, "mic: the device graph closed");
		mic_sg_open = false;
	}
}

static void
mic_capture_range(uint32_t type, uint32_t index, void (*select)(unsigned), unsigned start_idx, unsigned count, const char *name)
{
	uint32_t ms = 500;

	(void)PE_parse_boot_argn("dadamic_ms", &ms, sizeof(ms));
	if (!mic_graphs_start(type, index, 1u)) {
		return;
	}
	for (unsigned idx = 0; idx < count && !mic_quiescing; idx++) {
		unsigned k = start_idx + idx;
		uint32_t asked = 0, seen = 0, want = RATE * ms / 1000 / PERIOD_FRAMES, peak = 0, nonzero = 0;
		int32_t lo = 32767, hi = -32768;
		uint64_t sum = 0, samples = 0, start, ns = 0;

		if (want == 0) {
			want = 1;
		}
		select(k);
		delay_for_interval(20, NSEC_PER_MSEC);
		__atomic_store_n(&mic_done, 0u, __ATOMIC_RELEASE);
		start = mach_absolute_time();
		while (asked < MIC_SLOTS && asked < want) {
			(void)mic_read(asked % MIC_SLOTS, MIC_PERIOD);
			asked++;
		}
		while (seen < want && ns < (uint64_t)ms * 4 * NSEC_PER_MSEC && !mic_quiescing) {
			uint32_t done;

			(void)tsleep(&mic_event, PZERO, "dmic", MAX(1, (int)(100 * hz / 1000)));
			done = __atomic_load_n(&mic_done, __ATOMIC_ACQUIRE);
			while (seen < done) {
				uint32_t slot = seen % MIC_SLOTS;
				uint32_t st = mic_slot_status[slot];
				uint32_t off = mic_slot_offset[slot];
				uint32_t bytes = mic_slot_bytes[slot];
				uint32_t nframes = 0;

				if (st != 0) {
					mic_bad_periods++;
				} else {
					off = (off < MIC_PERIOD) ? (off & ~1u) : 0;
					if (bytes > MIC_PERIOD - off) {
						bytes = MIC_PERIOD - off;
					}
					nframes = bytes / 2;
					if (nframes < PERIOD_FRAMES) {
						mic_short_periods++;
					}
				}
				if (nframes > 0) {
					const volatile int16_t *x =
					    (const volatile int16_t *)(buffer + MIC_OFFSET + slot * MIC_STEREO_PERIOD + off);

					__builtin_arm_dsb(0xf);
					for (uint32_t i = 0; i < nframes; i++) {
						int32_t a = x[i] < 0 ? -x[i] : x[i];

						peak = MAX(peak, (uint32_t)a);
						lo = MIN(lo, (int32_t)x[i]);
						hi = MAX(hi, (int32_t)x[i]);
						sum += (uint64_t)a;
						nonzero += a != 0;
					}
					samples += nframes;
				}
				mic_cap_periods++;
				seen++;
				if (asked < want && !mic_quiescing) {
					(void)mic_read(asked % MIC_SLOTS, MIC_PERIOD);
					asked++;
				}
			}
			absolutetime_to_nanoseconds(mach_absolute_time() - start, &ns);
		}
		if (peak > mic_cap_peak) {
			mic_cap_peak = peak;
		}
		mic_cap_nonzero += nonzero;
		say("mic: %s%u: %u periods back, peak %u, mean %llu, range %d..%d, non-zero %u of %llu (short %u, bad %u)%s\n",
		    name, k + 1, __atomic_load_n(&mic_done, __ATOMIC_ACQUIRE), peak,
		    samples ? sum / samples : 0, lo, hi, nonzero, samples, mic_short_periods, mic_bad_periods,
		    peak > 50 ? " -- it hears" : "");
		for (unsigned i = 0; i < 6 && __atomic_load_n(&mic_done, __ATOMIC_ACQUIRE) < asked && !mic_quiescing; i++) {
			(void)tsleep(&mic_event, PZERO, "dmic", MAX(1, (int)(50 * hz / 1000)));
		}
	}
	mic_graphs_stop();
}

static void
mic_capture(uint32_t type, uint32_t index, void (*select)(unsigned), unsigned count, const char *name)
{
	mic_capture_range(type, index, select, 0, count, name);
}

/*
 * dadamic=2: the phone's real microphones. They are analog, on the WCD9395 codec (DT wcd939x-codec; routing AMIC1..5 with
 * MIC BIAS1..4), whose ADCs go out over SoundWire to the master in the VA region (0x07630000, the DT's va_swr_master with
 * wcd939x-tx-slave, mainline sm8750's swr2 "TX") and into the TX macro's decimators, then TX_CODEC_DMA_TX_3. As mainline
 * Linux has it for sm8750-mtp (lpass-tx-macro.c, soundwire/qcom.c v2.0, wcd939x.c, wcd939x-sdw.c): the codec's TX port 1
 * (ADC1..4 on channels 1..4) on the master's port 2, lane 2. Here ADC1 alone, its input (AMIC1..5, TX_NEW_CH12_MUX) swept,
 * all four mic biases on; decimator 0 from SWR_MIC0.
 * Boot-args: dadamic_lane (2), dadamic_si (1), dadamic_mport (2), dadamic_gain (ADC1 gain 0..20, 14), dadamic_mode (3 normal),
 * dadamic_rate (WCD TX clock rate field, 0 = 9.6 MHz), dadamic_div2 (0), dadamic_vol (decimator gain in dB, signed, 22).
 */
#define TX_MACRO_PHYS           0x06ae0000UL
#define SWRM_PHYS               0x07630000UL
#define SWRM_COMP_HW_VERSION    0x0000
#define SWRM_COMP_CFG           0x0004
#define SWRM_COMP_STATUS        0x0014
#define SWRM_LINK_MANAGER_EE    0x0018
#define SWRM_COMP_PARAMS        0x0100
#define SWRM_CMD_FIFO_CFG       0x0314
#define SWRM_ENUMERATOR_CFG     0x0500
#define SWRM_DEV_ID_1(m)        (0x0530 + 0x8 * (m))
#define SWRM_DEV_ID_2(m)        (0x0534 + 0x8 * (m))
#define SWRM_FRAME_CTRL(b)      (0x101c + 0x40 * (b))
#define SWRM_MCP_CFG            0x1048
#define SWRM_MCP_STATUS         0x104c
#define SWRM_SLV_STATUS         0x1090
#define SWRM_DP_CTRL(n, b)      (0x1024 + 0x100 * (n) + 0x40 * (b))
#define SWRM_DP_CTRL2(n, b)     (0x1028 + 0x100 * (n) + 0x40 * (b))
#define SWRM_DP_BLOCK_CTRL1(n)  (0x102c + 0x100 * (n))
#define SWRM_DP_HCTRL(n, b)     (0x1034 + 0x100 * (n) + 0x40 * (b))
#define SWRM_INT_STATUS         0x5000
#define SWRM_INT_CPU_EN         0x5004
#define SWRM_INT_CLEAR          0x5008
#define SWRM_WR_CMD             0x5020
#define SWRM_RD_CMD             0x5024
#define SWRM_RD_FIFO            0x5040
#define SWRM_FIFO_STATUS        0x5050
#define SWRM_CLK_CTRL           0x5060
#define SWRM_LINK_STATUS        0x5064
/* the codec's SoundWire registers (SCP, its data port 1) */
#define SWRS_SCP_CONTROL        0x0044
#define SWRS_SCP_FRAME_CTRL(b)  (0x0060 + 0x10 * (b))
#define SWRS_SCP_DIV2(b)        (0x00e0 + 0x10 * (b))
#define SWRS_DP1_BLOCK_CTRL1    0x0103
#define SWRS_DP1_CH_EN(b)       (0x0120 + 0x10 * (b))
#define SWRS_DP1_SAMPLE1(b)     (0x0122 + 0x10 * (b))
#define SWRS_DP1_SAMPLE2(b)     (0x0123 + 0x10 * (b))
#define SWRS_DP1_OFFSET1(b)     (0x0124 + 0x10 * (b))
#define SWRS_DP1_OFFSET2(b)     (0x0125 + 0x10 * (b))
#define SWRS_DP1_LANE(b)        (0x0128 + 0x10 * (b))
/* the codec's own (wcd939x.h) */
#define WCD_ANA_BIAS            0x3001
#define WCD_ANA_TX_CH1          0x300e
#define WCD_ANA_TX_CH2          0x300f
#define WCD_ANA_MICB(n)         ((n) == 1 ? 0x3022 : (n) == 2 ? 0x3023 : (n) == 3 ? 0x3025 : 0x3026)
#define WCD_MICB_TEST_CTL_1(n)  (0x306b + 3 * ((n) - 1))
#define WCD_MICB_TEST_CTL_2(n)  (0x306c + 3 * ((n) - 1))
#define WCD_TX_3_4_TEST_BLK_EN2 0x308f
#define WCD_TX_NEW_CH12_MUX     0x3127
#define WCD_FE_ICTRL_STG2MAIN_ULP 0x31df
#define WCD_FE_ICTRL_STG2CASC_ULP 0x31e1
#define WCD_CHIP_ID0            0x3401
#define WCD_SWR_TX_CLK_RATE     0x3405
#define WCD_CDC_ANA_CLK_CTL     0x3408
#define WCD_CDC_DIG_CLK_CTL     0x3409
#define WCD_CDC_TX_ANA_MODE_0_1 0x3410
#define WCD_CDC_ANA_TX_CLK_CTL  0x3417
#define WCD_CDC_REQ_CTL         0x3457
#define WCD_CDC_DMIC_CTL        0x345b
#define WCD_INTR_LEVEL_0        0x3474
#define WCD_EFUSE_REG_0         0x34b0

static vm_offset_t swrm, txm, mic_reset_va, mic_lpi_va;
static uint8_t swr_wid, swr_rid, wcd_dev, mic_last_wcd_dev, wcd_variant;
static uint32_t wcd_chip_id, wcd_dev_id_hi, wcd_dev_id_lo;
static bool swr_broken, mic_hw_active, mic_reset_released, mic_quiesced;
static bool mic_bobb1_voted, mic_lpi_saved;
static uint32_t mic_lpi_saved_cfg[4], mic_lpi_saved_io[4];
static uint32_t mic_mode, mic_prm_held_mask, mic_recordings, mic_up_fails;

static void
us_wait(uint32_t us)
{
	delay_for_interval(us, NSEC_PER_USEC);
}

static void
swr_write(uint8_t dev, uint16_t reg, uint8_t value)
{
	uint8_t id;

	if (dev == 0xf) {
		id = 0xf;
	} else {
		swr_wid = swr_wid < 14 ? swr_wid + 1 : 0;
		id = swr_wid;
	}
	for (int i = 0; i < 40 && ((rd(swrm + SWRM_FIFO_STATUS) >> 8) & 0x1f) >= 8; i++) {
		us_wait(250);
	}
	wr(swrm + SWRM_WR_CMD, reg | (uint32_t)id << 16 | (uint32_t)dev << 20 | (uint32_t)value << 24);
	us_wait(dev == 0xf ? 10000 : 160);
}

static bool
swr_read(uint8_t dev, uint16_t reg, uint8_t *value)
{
	uint32_t answer = 0;

	swr_rid = swr_rid < 14 ? swr_rid + 1 : 0;
	wr(swrm + SWRM_RD_CMD, reg | (uint32_t)swr_rid << 16 | (uint32_t)dev << 20 | 1u << 24);
	for (int tries = 0; tries < 40; tries++) {
		us_wait(250);
		if (((rd(swrm + SWRM_FIFO_STATUS) >> 16) & 0x1f) == 0) {
			continue;
		}
		answer = rd(swrm + SWRM_RD_FIFO);
		if (((answer >> 8) & 0xf) == swr_rid) {
			*value = (uint8_t)answer;
			return true;
		}
	}
	say("mic: SoundWire: device %u register %#x: no answer (fifo status %#x, last %#x, interrupts %#x)\n", dev, reg,
	    rd(swrm + SWRM_FIFO_STATUS), answer, rd(swrm + SWRM_INT_STATUS));
	return false;
}

static uint32_t
swr_drain_rd_fifo(void)
{
	uint32_t drained = 0;

	while (drained < 16u && ((rd(swrm + SWRM_FIFO_STATUS) >> 16) & 0x1fu) != 0u) {
		(void)rd(swrm + SWRM_RD_FIFO);
		drained++;
	}
	return drained;
}

static bool
swr_read_retry(uint8_t dev, uint16_t reg, uint8_t *value)
{
	if (swr_read(dev, reg, value)) {
		return true;
	}
	(void)swr_drain_rd_fifo();
	delay_for_interval(2, NSEC_PER_MSEC);
	if (swr_read(dev, reg, value)) {
		say("mic: SoundWire: device %u register %#x recovered on retry (val %#x)\n", dev, reg, *value);
		return true;
	}
	return false;
}

/* a codec register's bits set, read back */
static bool
wcd_bits(uint16_t reg, uint8_t mask, uint8_t value)
{
	uint8_t now = 0, back = 0;

	if (swr_broken || !swr_read(wcd_dev, reg, &now)) {
		swr_broken = true;
		return false;
	}
	swr_write(wcd_dev, reg, (uint8_t)((now & ~mask) | (value & mask)));
	if (!swr_read(wcd_dev, reg, &back) || (back & mask) != (value & mask)) {
		say("mic: the codec's %#x <- %#x (mask %#x) but it reads %#x: stopping\n", reg, value, mask, back);
		swr_broken = true;
		return false;
	}
	return true;
}

static uint32_t mic_mport = 2, mic_si = 1, mic_lane = 2, mic_div2;

/* the codec's DP1 and the master's port in bank b (ch_en: 0x01 mono ADC1, 0x03 stereo ADC1+ADC2) */
static void
swr_ports(uint8_t b, bool on, uint8_t ch_en)
{
	uint8_t active = on ? ch_en : 0u;

	if (mic_div2) {
		swr_write(0xf, SWRS_SCP_DIV2(b), 1);
	}
	swr_write(wcd_dev, SWRS_DP1_SAMPLE1(b), (uint8_t)mic_si);
	swr_write(wcd_dev, SWRS_DP1_SAMPLE2(b), (uint8_t)(mic_si >> 8));
	swr_write(wcd_dev, SWRS_DP1_OFFSET1(b), 0);
	swr_write(wcd_dev, SWRS_DP1_OFFSET2(b), 0);
	swr_write(wcd_dev, SWRS_DP1_LANE(b), (uint8_t)mic_lane);
	swr_write(wcd_dev, SWRS_DP1_CH_EN(b), active);
	wr(swrm + SWRM_DP_CTRL(mic_mport, b), (uint32_t)active << 24 | (mic_si & 0xff));
	wr(swrm + SWRM_DP_CTRL2(mic_mport, b), mic_lane);
	wr(swrm + SWRM_DP_HCTRL(mic_mport, b), 0xf0);
}

static void
mic_select_amic(unsigned k)
{
	/* ADC1's input: AMIC k+1 (TX_NEW_CH12_MUX bits 2:0) */
	(void)wcd_bits(WCD_TX_NEW_CH12_MUX, 0x07, (uint8_t)(k + 1));
	delay_for_interval(150, NSEC_PER_MSEC);
}

static void
mic_select_amic_pair(uint8_t primary_amic, uint8_t secondary_amic, uint32_t channels)
{
	uint8_t mask = (channels >= 2u) ? 0x3fu : 0x07u;
	uint8_t val = (uint8_t)((primary_amic & 0x07u) | ((channels >= 2u) ? ((secondary_amic & 0x07u) << 3) : 0u));

	(void)wcd_bits(WCD_TX_NEW_CH12_MUX, mask, val);
	delay_for_interval(150, NSEC_PER_MSEC);
}

static void
mic_swr_down(void)
{
	static const unsigned swr_pins[4] = { 0, 1, 2, 14 };
	bool lpass_clocked = (mic_prm_held_mask & PRM_BIT_ALL) == PRM_BIT_ALL;

	/* 1. Disable WCD9395 micbias & analog bias while SoundWire link is still up */
	if (lpass_clocked && swrm != 0 && wcd_dev != 0 && !swr_broken && (rd(swrm + SWRM_LINK_STATUS) & 1)) {
		for (unsigned n = 1; n <= 4; n++) {
			(void)wcd_bits(WCD_ANA_MICB(n), 0xc0, 0x00);
		}
		(void)wcd_bits(WCD_ANA_BIAS, 0xc0, 0x00);
		us_wait(1000);
	}
	/* 2. Mute/disable TX decimators 0 & 1, SoundWire master, and restore LPI pins before releasing PRM */
	if (lpass_clocked && txm != 0) {
		wr(txm + 0x0400, (rd(txm + 0x0400) | 0x10u) & ~0x20u);
		wr(txm + 0x0480, (rd(txm + 0x0480) | 0x10u) & ~0x20u);
	}
	if (lpass_clocked && swrm != 0) {
		wr(swrm + SWRM_COMP_CFG, 0);
		wr(swrm + SWRM_CLK_CTRL, 0);
	}
	if (lpass_clocked && mic_lpi_saved && mic_lpi_va != 0) {
		for (unsigned k = 0; k < 4; k++) {
			wr(mic_lpi_va + 0x1000 * swr_pins[k], mic_lpi_saved_cfg[k]);
			wr(mic_lpi_va + 0x1000 * swr_pins[k] + 4, mic_lpi_saved_io[k]);
		}
		mic_lpi_saved = false;
	}
	/* 3. Assert WCD9395 hardware reset (APPS TLMM gpio101) low */
	if (mic_reset_released && mic_reset_va != 0) {
		wr(mic_reset_va + 4, 0);
		wr(mic_reset_va, 7u << 6 | 1u << 9);
		us_wait(30);
		mic_reset_released = false;
	}
	/*
	 * 4. Drop ONLY dedicated bobb1 (wcd939x-codec-cdc-vdd-mic-bias sole consumer in Android
	 *    regulator_summary_all.txt). NEVER disable ldob15 (shared with active eusb2-repeater)
	 *    or ldoi2 (shared with active UFS ufshc-qcom,vddp-ref-clk).
	 */
	if (mic_bobb1_voted) {
		(void)hakios_rpmh_regulator("bobb1", 0, false, 0);
		mic_bobb1_voted = false;
	}
	/* 5. Release held ADSP PRM clocks & core votes in reverse order */
	if (mic_prm_held_mask != 0) {
		(void)mic_prm_release_mask(mic_prm_held_mask);
		mic_prm_held_mask = 0;
	}
	wcd_dev = 0;
	mic_hw_active = false;
	__atomic_store_n(&mic_hw_channels, 0u, __ATOMIC_RELEASE);
}

static bool
mic_swr_up(const struct hakios_dada_mic_hw_plan *plan)
{
	vm_offset_t lpi, tlmm, va;
	uint32_t gain = 14, mode = 3, rate = 0, vol = 22, smic = 1, hw, cfg, chen = 0, prm_mask;
	uint32_t eff_gain = 14, vmode_now, voice_att;
	int32_t boot_vol_s, eff_vol = 22;
	uint8_t id[4] = { 0 }, b, scp = 0, cur_bank = 0xff;
	bool linked = false, nx = is_nx789j(), v_l15, v_l2i, v_bob1, chip_ok = true;
	struct hakios_dada_mic_hw_plan local_plan;
	const struct hakios_dada_mic_hw_plan *p;

	(void)PE_parse_boot_argn("dadamic_lane", &mic_lane, sizeof(mic_lane));
	(void)PE_parse_boot_argn("dadamic_si", &mic_si, sizeof(mic_si));
	(void)PE_parse_boot_argn("dadamic_mport", &mic_mport, sizeof(mic_mport));
	(void)PE_parse_boot_argn("dadamic_div2", &mic_div2, sizeof(mic_div2));
	(void)PE_parse_boot_argn("dadamic_gain", &gain, sizeof(gain));
	(void)PE_parse_boot_argn("dadamic_mode", &mode, sizeof(mode));
	(void)PE_parse_boot_argn("dadamic_rate", &rate, sizeof(rate));
	(void)PE_parse_boot_argn("dadamic_vol", &vol, sizeof(vol));
	(void)PE_parse_boot_argn("dadamic_smic", &smic, sizeof(smic));
	(void)PE_parse_boot_argn("dadamic_chen", &chen, sizeof(chen));
	boot_vol_s = (int32_t)(int8_t)(vol & 0xffu);
	mic_boot_gain = gain;
	mic_boot_vol = boot_vol_s;
	vmode_now = __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE);
	voice_att = __atomic_load_n(&mic_voice_att_db, __ATOMIC_ACQUIRE);
	hakios_dada_mic_gains_for_mode(vmode_now, gain, boot_vol_s, voice_att, &eff_gain, &eff_vol);
	if (mic_mport == 0 || mic_mport > 5) {
		mic_mport = 2;
	}
	if (plan != NULL) {
		p = plan;
	} else {
		hakios_dada_mic_plan_hw(NULL, mode, &local_plan);
		p = &local_plan;
	}

	wcd_dev = 0;
	swr_broken = false;
	swr_wid = 0;
	swr_rid = 0;

	/* the DSP's votes and clocks: macros, digital codec, TX core clock (0x30c) and VA core clock (0x307) */
	prm_mask = mic_prm_acquire_all();
	if (prm_mask != PRM_BIT_ALL) {
		say("mic: the LPASS clocks are not all given (mask %#x): stopping\n", prm_mask);
		(void)mic_prm_release_mask(prm_mask);
		return false;
	}
	mic_prm_held_mask = prm_mask;
	/* the codec's supplies (verified in Android regulator_summary_all.txt & nx789j.dts: L15B 1.8V, L2I 1.2V, BOB1 3.296V) */
	v_l15 = hakios_rpmh_regulator("ldob15", 1800, true, 7);
	v_l2i = hakios_rpmh_regulator("ldoi2", 1200, true, 7);
	v_bob1 = hakios_rpmh_regulator("bobb1", nx ? 3296u : 0u, true, 0);
	mic_bobb1_voted = v_bob1;
	say("mic: supplies: L15B %s, L2I %s, BOB1 %s\n", v_l15 ? "on" : "NOT VOTED",
	    v_l2i ? "on" : "NOT VOTED", v_bob1 ? "on" : "NOT VOTED");
	if (!v_l15 || !v_l2i || !v_bob1) {
		say("mic: codec supplies incomplete: rolling back\n");
		mic_swr_down();
		return false;
	}
	delay_for_interval(5, NSEC_PER_MSEC);
	/* its reset, gpio101 (non-eGPIO verified in trial-100: cfg=0x1): gpio, 16 mA, output; low 30 us, then high */
	if (mic_reset_va == 0) {
		mic_reset_va = ml_io_map(TLMM_PHYS + 0x1000 * 101, 0x1000);
	}
	tlmm = mic_reset_va;
	if (tlmm == 0) {
		say("mic: failed to map TLMM gpio101\n");
		mic_swr_down();
		return false;
	}
	wr(tlmm + 4, 0);
	wr(tlmm, 7u << 6 | 1u << 9);
	us_wait(30);
	wr(tlmm + 4, 2);
	mic_reset_released = true;
	delay_for_interval(5, NSEC_PER_MSEC);
	say("mic: the codec's reset (gpio101) released: cfg %#x io %#x\n", rd(tlmm), rd(tlmm + 4));
	/*
	 * the master's pins: LPI gpio0 clock (function 1, no pull, slew 1), gpio1/2/14 data (same, keeper).
	 * NX789J DTS tx_swr_clk_data_pinctrl specifies 4 mA (1u << 6); dada keeps 2 mA (0).
	 */
	if (mic_lpi_va == 0) {
		mic_lpi_va = ml_io_map(LPI_TLMM_PHYS, 0x10000);
	}
	lpi = mic_lpi_va;
	if (lpi == 0) {
		say("mic: failed to map LPI TLMM\n");
		mic_swr_down();
		return false;
	}
	{
		static const unsigned swr_pins[4] = { 0, 1, 2, 14 };
		uint32_t drv = nx ? (1u << 6) : 0u;

		if (!mic_lpi_saved) {
			for (unsigned k = 0; k < 4; k++) {
				mic_lpi_saved_cfg[k] = rd(lpi + 0x1000 * swr_pins[k]);
				mic_lpi_saved_io[k] = rd(lpi + 0x1000 * swr_pins[k] + 4);
			}
			mic_lpi_saved = true;
		}
		for (unsigned k = 0; k < 4; k++) {
			wr(lpi + 0x1000 * swr_pins[k], (k ? 2u : 0u) | 1u << 2 | drv | 1u << 11);
			wr(lpi + 0x1000 * swr_pins[k] + 4, 0);
		}
		say("mic: SoundWire pins (%u mA): gpio0 %#x gpio1 %#x gpio2 %#x gpio14 %#x\n", nx ? 4u : 2u,
		    rd(lpi), rd(lpi + 0x1000), rd(lpi + 0x2000), rd(lpi + 0xe000));
	}
	/* the VA macro's frame-sync generator (the DT's qcom,fs-gen-sequence), the TX macro's clocks, its SoundWire clock */
	if (mic_va == 0) {
		mic_va = ml_io_map(VA_MACRO_PHYS, 0x1000);
	}
	va = mic_va;
	if (txm == 0) {
		txm = ml_io_map(TX_MACRO_PHYS, 0x1000);
	}
	if (swrm == 0) {
		swrm = ml_io_map(SWRM_PHYS, 0x6000);
	}
	if (va == 0 || txm == 0 || swrm == 0) {
		say("mic: failed to map LPASS/SWRM blocks\n");
		mic_swr_down();
		return false;
	}
	wr(va + 0x0000, rd(va + 0x0000) | 1);
	wr(va + 0x0004, rd(va + 0x0004) | 3);
	wr(va + 0x0004, (rd(va + 0x0004) & ~3u) | 1);
	wr(va + 0x0080, rd(va + 0x0080) | 2);
	wr(va + 0x0008, rd(va + 0x0008) | 2);                   /* (the VA macro's own SoundWire clock too) */
	wr(va + 0x0008, rd(va + 0x0008) | 1);
	wr(va + 0x0008, rd(va + 0x0008) & ~2u);
	say("mic: VA core ID %02x %02x %02x; SWR_MIC_CTL %#x %#x %#x\n", rd(va + 0xc0), rd(va + 0xc4), rd(va + 0xc8), rd(va + 0xd0),
	    rd(va + 0xd4), rd(va + 0xd8));
	for (unsigned k = 0; k < 3; k++) {                     /* va_macro_probe() with a SoundWire master: the mics' clocks, divider 1 */
		wr(va + 0xd0 + 4 * k, (rd(va + 0xd0 + 4 * k) & ~0xeeu) | 0xcc);
	}
	wr(txm + 0x0090, rd(txm + 0x0090) | 1);                 /* FREQ_MCLK: 9.6 MHz */
	wr(txm + 0x0000, rd(txm + 0x0000) | 1);                 /* MCLK */
	wr(txm + 0x0004, rd(txm + 0x0004) | 1);                 /* FS counter */
	wr(txm + 0x0008, rd(txm + 0x0008) | 2);                 /* SoundWire: reset, clock, reset over */
	wr(txm + 0x0008, rd(txm + 0x0008) | 1);
	wr(txm + 0x0008, rd(txm + 0x0008) & ~2u);
	say("mic: TX macro: mclk %#x fs %#x swr %#x freq %#x; VA: mclk %#x fs %#x top %#x swr %#x\n", rd(txm), rd(txm + 4),
	    rd(txm + 8), rd(txm + 0x90), rd(va), rd(va + 4), rd(va + 0x80), rd(va + 8));
	/* the master, as qcom_swrm_init() starts a v2.0+ one (NX789J: v2.1.0 0x2010000): frame 50 x 2 */
	hw = rd(swrm + SWRM_COMP_HW_VERSION);
	wr(swrm + SWRM_FRAME_CTRL(0), (rd(swrm + SWRM_FRAME_CTRL(0)) & ~0xffu) | 1u << 3 | 0u);
	wr(swrm + SWRM_ENUMERATOR_CFG, 1);
	cfg = (rd(swrm + SWRM_MCP_CFG) & ~0x3e0000u) | 0x1fu << 17;
	wr(swrm + SWRM_MCP_CFG, cfg);
	wr(swrm + SWRM_LINK_MANAGER_EE, 1);
	wr(swrm + SWRM_CLK_CTRL, 1);
	wr(swrm + SWRM_CMD_FIFO_CFG, 7u | 1u << 31);
	wr(swrm + SWRM_COMP_CFG, 1);
	wr(swrm + SWRM_COMP_CFG, 2);
	wr(swrm + SWRM_INT_CLEAR, 0xffffffff);
	wr(swrm + SWRM_INT_CPU_EN, 0);                          /* (polled here) */
	wr(swrm + SWRM_COMP_CFG, 3);
	for (int i = 0; i < 100 && !linked; i++) {
		linked = rd(swrm + SWRM_LINK_STATUS) & 1;
		if (!linked) {
			us_wait(1000);
		}
	}
	say("mic: SoundWire master (ver %#x, par %#x): link %s (link %#x, comp %#x)\n", hw,
	    rd(swrm + SWRM_COMP_PARAMS), linked ? "UP" : "NOT UP", rd(swrm + SWRM_LINK_STATUS), rd(swrm + SWRM_COMP_STATUS));
	if (!linked) {
		mic_swr_down();
		return false;
	}
	/* the codec's TX device enumerated: ID ...01170223 (Android regmap_ls: wcd939x-slave.e01170223) */
	for (int waited = 0; waited < 300 && wcd_dev == 0; waited++) {
		for (uint8_t d = 1; d <= 11 && wcd_dev == 0; d++) {
			uint32_t lo = rd(swrm + SWRM_DEV_ID_1(d)), st = (rd(swrm + SWRM_SLV_STATUS) >> (2 * d)) & 3;

			if (lo == 0x01170223 && (st == 1 || st == 2)) {
				wcd_dev = d;
				mic_last_wcd_dev = d;
				wcd_dev_id_lo = lo;
				wcd_dev_id_hi = rd(swrm + SWRM_DEV_ID_2(d));
				say("mic: WCD9395 TX dev=%u (ID %#x%08x, status %u) after %d ms\n", d,
				    wcd_dev_id_hi, wcd_dev_id_lo, st, waited);
			}
		}
		if (wcd_dev == 0) {
			delay_for_interval(1, NSEC_PER_MSEC);
		}
	}
	if (wcd_dev == 0) {
		say("mic: the codec did not show up on the bus: slave status %#x, interrupts %#x\n", rd(swrm + SWRM_SLV_STATUS),
		    rd(swrm + SWRM_INT_STATUS));
		for (uint8_t d = 0; d <= 11; d++) {
			if (rd(swrm + SWRM_DEV_ID_1(d)) != 0) {
				say("mic:   device %u: ID %#x%08x\n", d, rd(swrm + SWRM_DEV_ID_2(d)), rd(swrm + SWRM_DEV_ID_1(d)));
			}
		}
		mic_swr_down();
		return false;
	}
	/* Drain any stale RD_FIFO entries from a prior session and let WCD9395 SCP bridge settle after 0 ms enum */
	{
		uint32_t stale = swr_drain_rd_fifo();

		if (stale != 0u) {
			say("mic: drained %u stale SWRM RD_FIFO word(s) after enum\n", stale);
		}
		delay_for_interval(2, NSEC_PER_MSEC);
	}
	/* Strict WCD939x Chip ID (0x3401..0x3404) & EFUSE (0x34b0) validation with single-reg retry before rollback */
	for (unsigned i = 0; i < 4; i++) {
		if (!swr_read_retry(wcd_dev, WCD_CHIP_ID0 + i, &id[i])) {
			chip_ok = false;
		}
	}
	if (!swr_read_retry(wcd_dev, WCD_EFUSE_REG_0, &scp)) {
		chip_ok = false;
	}
	wcd_chip_id = ((uint32_t)id[0] << 24) | ((uint32_t)id[1] << 16) | ((uint32_t)id[2] << 8) | id[3];
	wcd_variant = (scp >> 1) & 0xf;
	say("mic: WCD chip ID %02x %02x %02x %02x (%#010x), variant %u (WCD9395=5)\n",
	    id[0], id[1], id[2], id[3], wcd_chip_id, wcd_variant);
	if (!chip_ok || wcd_chip_id == 0x00000000u || wcd_chip_id == 0xffffffffu ||
	    (nx && wcd_variant != 5 && wcd_variant != 0)) {
		say("mic: WCD chip ID/variant check FAILED (ok=%u id=%#x var=%u): rolling back\n",
		    chip_ok ? 1u : 0u, wcd_chip_id, wcd_variant);
		mic_swr_down();
		return false;
	}
	/*
	 * wcd939x_bind(): micbias voltages from DT qcom,cdc-micbiasN-mv:
	 *   - NX789J (nx789j-stock.dts): MICBIAS1/3/4 = 2500 mV, MICBIAS2 (headset) = 2700 mV
	 *   - dada (Xiaomi 15):          MICBIAS1..4  = 2750 mV
	 */
	{
		static const uint16_t nx_bias_mv[4] = { 2500, 2700, 2500, 2500 };

		for (unsigned n = 1; n <= 4; n++) {
			uint16_t mv = nx ? nx_bias_mv[n - 1] : 2750;

			(void)wcd_bits(WCD_ANA_MICB(n), 0x3f, (uint8_t)((mv - 1000) / 50));
		}
		say("mic: WCD9395 micbias %s: %u/%u/%u/%u mV\n", nx ? "NX789J" : "dada",
		    nx ? nx_bias_mv[0] : 2750, nx ? nx_bias_mv[1] : 2750,
		    nx ? nx_bias_mv[2] : 2750, nx ? nx_bias_mv[3] : 2750);
	}
	(void)wcd_bits(WCD_ANA_BIAS, 0x80, 0x80);
	(void)wcd_bits(WCD_ANA_BIAS, 0x40, 0x40);
	delay_for_interval(10, NSEC_PER_MSEC);
	(void)wcd_bits(WCD_ANA_BIAS, 0x40, 0x00);
	(void)wcd_bits(WCD_CDC_DMIC_CTL, 0x02, 0x02);
	(void)wcd_bits(WCD_FE_ICTRL_STG2CASC_ULP, 0xff, 0x14);
	(void)wcd_bits(WCD_FE_ICTRL_STG2MAIN_ULP, 0x1f, 0x08);
	for (unsigned n = 1; n <= 4; n++) {
		(void)wcd_bits(WCD_MICB_TEST_CTL_1(n), 0xe0, 0xe0);
	}
	(void)wcd_bits(WCD_TX_3_4_TEST_BLK_EN2, 0x01, 0x00);
	for (unsigned i = 0; i < 3; i++) {
		swr_write(wcd_dev, WCD_INTR_LEVEL_0 + i, 0);
	}
	/* the mic biases on (wcd939x_micbias_control(MICB_ENABLE)), all four */
	(void)wcd_bits(WCD_CDC_DIG_CLK_CTL, 0xf0, 0xf0);
	(void)wcd_bits(WCD_CDC_ANA_CLK_CTL, 0x10, 0x10);
	(void)wcd_bits(WCD_CDC_ANA_TX_CLK_CTL, 0x01, 0x01);
	for (unsigned n = 1; n <= 4; n++) {
		(void)wcd_bits(WCD_MICB_TEST_CTL_2(n), 0x07, 0x01);
	}
	for (unsigned n = 1; n <= 4; n++) {
		(void)wcd_bits(WCD_ANA_MICB(n), 0xc0, 0x40);
	}
	delay_for_interval(1, NSEC_PER_MSEC);
	/* ADC1 (+ ADC2 for dual-mic stereo/beamforming): gain, clocks, TX clock rate in both banks */
	(void)wcd_bits(WCD_ANA_TX_CH1, 0x1f, (uint8_t)eff_gain);
	if (p->channels >= 2u) {
		(void)wcd_bits(WCD_ANA_TX_CH2, 0x1f, (uint8_t)eff_gain);
	}
	(void)wcd_bits(WCD_CDC_ANA_CLK_CTL, 0x08, 0x08);
	(void)wcd_bits(WCD_CDC_ANA_CLK_CTL, 0x10, 0x10);
	(void)wcd_bits(WCD_SWR_TX_CLK_RATE, 0xff, (uint8_t)(rate | rate << 4));
	/* ADC1 (+ ADC2) enable request (wcd939x_adc_enable_req()) */
	(void)wcd_bits(WCD_CDC_REQ_CTL, 0x02, 0x02);
	(void)wcd_bits(WCD_CDC_REQ_CTL, 0x01, 0x00);
	(void)wcd_bits(WCD_ANA_TX_CH2, p->wcd_hpf_mask, p->wcd_hpf_mask);
	(void)wcd_bits(WCD_CDC_TX_ANA_MODE_0_1, (p->channels >= 2u) ? 0xffu : 0x0fu, p->wcd_ana_mode_val);
	(void)wcd_bits(WCD_CDC_DIG_CLK_CTL, p->wcd_dig_clk_mask, p->wcd_dig_clk_mask);
	(void)wcd_bits(WCD_ANA_TX_CH2, p->wcd_hpf_mask, 0x00);
	(void)wcd_bits(WCD_TX_NEW_CH12_MUX, (p->channels >= 2u) ? 0x3fu : 0x07u, p->wcd_ch12_mux);
	if (chen) {                                             /* (a test: the TX channels' enable bits by hand) */
		(void)wcd_bits(WCD_ANA_TX_CH2, 0x80, 0x80);
		(void)wcd_bits(0x3011, 0x80, 0x80);
	}
	if (swr_broken) {
		mic_swr_down();
		return false;
	}
	/* the stream: ports in the bank not in use, frame 50 x 16 there, the banks switched, then the other bank too */
	b = (rd(swrm + SWRM_MCP_STATUS) & 1) ? 0 : 1;
	swr_write(wcd_dev, SWRS_DP1_BLOCK_CTRL1, 0);            /* word length 1 */
	wr(swrm + SWRM_DP_BLOCK_CTRL1(mic_mport), 0);
	swr_ports(b, true, p->swr_dp1_ch_en);
	wr(swrm + SWRM_FRAME_CTRL(b), (rd(swrm + SWRM_FRAME_CTRL(b)) & ~0xffu) | 1u << 3 | 7u);
	swr_write(0xf, SWRS_SCP_FRAME_CTRL(b), 1u << 3 | 7u);
	for (unsigned i = 0; i < 10; i++) {
		cur_bank = (uint8_t)(rd(swrm + SWRM_MCP_STATUS) & 1);
		if (cur_bank == b) {
			break;
		}
		delay_for_interval(1, NSEC_PER_MSEC);
	}
	say("mic: banks switched: master in bank %u (asked %u)\n", cur_bank, b);
	if (cur_bank != b) {
		say("mic: SoundWire bank switch FAILED: rolling back\n");
		mic_swr_down();
		return false;
	}
	swr_ports(b ? 0 : 1, true, p->swr_dp1_ch_en);
	wr(swrm + SWRM_FRAME_CTRL(b ? 0 : 1), (rd(swrm + SWRM_FRAME_CTRL(b ? 0 : 1)) & ~0xffu) | 1u << 3 | 7u);
	(void)swr_read(wcd_dev, SWRS_SCP_CONTROL, &scp);
	{
		uint8_t ch = 0, si = 0, lane = 0;

		(void)swr_read(wcd_dev, SWRS_DP1_CH_EN(b), &ch);
		(void)swr_read(wcd_dev, SWRS_DP1_SAMPLE1(b), &si);
		(void)swr_read(wcd_dev, SWRS_DP1_LANE(b), &lane);
		say("mic: DP1(b%u): ch=%#x si=%u lane=%u scp=%#x mport%u=%#x/%#x int=%#x\n",
		    b, ch, si, lane, scp, mic_mport, rd(swrm + SWRM_DP_CTRL(mic_mport, b)),
		    rd(swrm + SWRM_DP_CTRL2(mic_mport, b)), rd(swrm + SWRM_INT_STATUS));
	}
	/* TX macro decimator 0 (SWR_MIC0 <- ADC1) + optional decimator 1 (SWR_MIC1 <- ADC2), 48 kHz, HPF 150 Hz */
	wr(txm + 0x0404, rd(txm + 0x0404) & ~0x87u);            /* not DMIC, mode 0 */
	wr(txm + 0x0100, (rd(txm + 0x0100) & ~0x0fu) | (smic & 0x0fu));
	wr(txm + 0x0104, (rd(txm + 0x0104) & ~0x03u) | 1);      /* DEC0 MUX: SWR_MIC */
	wr(txm + 0x0400, (rd(txm + 0x0400) & ~0x0fu) | 4);
	wr(txm + 0x0400, rd(txm + 0x0400) | 0x10);
	wr(txm + 0x0400, rd(txm + 0x0400) | 0x20);
	wr(txm + 0x0404, (rd(txm + 0x0404) & ~0x60u) | 2u << 5);
	wr(txm + 0x0418, (rd(txm + 0x0418) & ~3u) | 2);
	wr(txm + 0x0418, (rd(txm + 0x0418) & ~3u) | 1);
	if (p->txm_dec1_enable != 0u) {
		uint32_t smic1 = ((smic + 1u) & 0x0fu);         /* 2 = SWR_MIC1 (ADC2 -> DP1 ch2) */

		wr(txm + 0x0484, rd(txm + 0x0484) & ~0x87u);
		wr(txm + 0x0108, (rd(txm + 0x0108) & ~0x0fu) | smic1);
		wr(txm + 0x010c, (rd(txm + 0x010c) & ~0x03u) | 1); /* DEC1 MUX: SWR_MIC */
		wr(txm + 0x0480, (rd(txm + 0x0480) & ~0x0fu) | 4);
		wr(txm + 0x0480, rd(txm + 0x0480) | 0x10);
		wr(txm + 0x0480, rd(txm + 0x0480) | 0x20);
		wr(txm + 0x0484, (rd(txm + 0x0484) & ~0x60u) | 2u << 5);
		wr(txm + 0x0498, (rd(txm + 0x0498) & ~3u) | 2);
		wr(txm + 0x0498, (rd(txm + 0x0498) & ~3u) | 1);
	}
	delay_for_interval(6, NSEC_PER_MSEC);
	wr(txm + 0x040c, (uint32_t)(uint8_t)(int8_t)eff_vol);
	if (p->txm_dec1_enable != 0u) {
		wr(txm + 0x048c, (uint32_t)(uint8_t)(int8_t)eff_vol);
	}
	mic_applied_wcd_gain = eff_gain;
	mic_applied_txm_vol = eff_vol;
	delay_for_interval(100, NSEC_PER_MSEC);
	wr(txm + 0x0400, rd(txm + 0x0400) & ~0x10u);
	if (p->txm_dec1_enable != 0u) {
		wr(txm + 0x0480, rd(txm + 0x0480) & ~0x10u);
	}
	/*
	 * Settle TX macro HPF from power-on pop-suppression 150 Hz (CF_MIN_3DB_150HZ = 2) down to
	 * 75 Hz (CF_MIN_3DB_75HZ = 1, lpass-tx-macro.c) so 85-150 Hz human voice fundamentals are
	 * preserved while sub-75 Hz desk-knock rumble and DC offset remain suppressed.
	 */
	delay_for_interval(50, NSEC_PER_MSEC);
	wr(txm + 0x0404, (rd(txm + 0x0404) & ~0x60u) | (1u << 5));
	wr(txm + 0x0418, (rd(txm + 0x0418) & ~3u) | 2u);
	us_wait(25);
	wr(txm + 0x0418, (rd(txm + 0x0418) & ~3u) | 1u);
	if (p->txm_dec1_enable != 0u) {
		wr(txm + 0x0484, (rd(txm + 0x0484) & ~0x60u) | (1u << 5));
		wr(txm + 0x0498, (rd(txm + 0x0498) & ~3u) | 2u);
		us_wait(25);
		wr(txm + 0x0498, (rd(txm + 0x0498) & ~3u) | 1u);
	}
	say("mic: TX dec0: mux %#x/%#x ctl %#x cfg0 %#x sec2 %#x vol %#x (ch=%u amic=%u/%u vmode=%u wcd=%u txm=%d dB)\n",
	    rd(txm + 0x100), rd(txm + 0x104), rd(txm + 0x400), rd(txm + 0x404), rd(txm + 0x418), rd(txm + 0x40c),
	    p->channels, p->primary_amic, p->secondary_amic, vmode_now, eff_gain, eff_vol);
	if (p->txm_dec1_enable != 0u) {
		say("mic: TX dec1: mux %#x/%#x ctl %#x cfg0 %#x sec2 %#x vol %#x\n",
		    rd(txm + 0x108), rd(txm + 0x10c), rd(txm + 0x480), rd(txm + 0x484), rd(txm + 0x498), rd(txm + 0x48c));
	}
	{
		static const uint16_t regs[] = { 0x3001, 0x300e, 0x300f, 0x3010, 0x3011, 0x3012, 0x3013, 0x3022, 0x3023, 0x3025, 0x3026,
			                         0x3127, 0x3128, 0x3405, 0x3406, 0x3408, 0x3409, 0x3410, 0x3417, 0x3457, 0x345a, 0x34d0 };
		char line[160];
		int n = 0;

		for (unsigned i = 0; i < sizeof(regs) / sizeof(regs[0]); i++) {
			uint8_t x = 0xee;

			(void)swr_read(wcd_dev, regs[i], &x);
			if (n > 128) {
				say("mic: codec:%s\n", line);
				n = 0;
			}
			n += snprintf(line + n, sizeof(line) - (size_t)n, " %04x=%02x", regs[i], x);
		}
		if (n > 0) {
			say("mic: codec:%s\n", line);
		}
	}
	if (swr_broken) {
		mic_swr_down();
		return false;
	}
	mic_hw_active = true;
	__atomic_store_n(&mic_hw_channels, p->channels, __ATOMIC_RELEASE);
	return true;
}

static void
mic_swr(void)
{
	uint32_t amic = 0;

	(void)PE_parse_boot_argn("dadamic_amic", &amic, sizeof(amic));
	if (mic_swr_up(NULL)) {
		if (amic >= 1 && amic <= 5) {
			mic_capture_range(1, 4, mic_select_amic, amic - 1, 1, "AMIC");
		} else {
			mic_capture_range(1, 4, mic_select_amic, 0, 5, "AMIC");
		}
		say("mic: afterwards: SWR int %#x, slv %#x; powering down cleanly\n",
		    rd(swrm + SWRM_INT_STATUS), rd(swrm + SWRM_SLV_STATUS));
		mic_swr_down();
	}
}

static void
mic_swr_thread(void *arg __unused, wait_result_t wr_ __unused)
{
	for (unsigned i = 0; i < 50 && !__atomic_load_n(&feeder_running, __ATOMIC_ACQUIRE) && !mic_quiescing; i++) {
		delay_for_interval(100, NSEC_PER_MSEC);
	}
	if (mic_quiescing) {
		return;
	}
	delay_for_interval(1000, NSEC_PER_MSEC);
	if (mic_quiescing) {
		return;
	}
	mic_swr();
}

/*
 * dadamic=3: the microphone for iOS. /dev/redwood-mic gives RedwoodAudio.driver's input device "Codec"
 * (userland/audio_plugin.c) what the microphone hears: 16-bit samples at 48 kHz (1ch mono by default
 * for 100% legacy compatibility, or 2ch Bottom+Top interleaved stereo / dual-mic beam via
 * REDWOOD_AUDIO_SET_MIC_CONFIG). The path (mic_swr_up(): WCD9395, SoundWire DP1, TX macro) comes up
 * on first open and returns to standby after 300 ms idle (held warm during VoLTE/VoNR DTX).
 * Boot-arg dadamic_amic=N: default primary analog input (1..5, default 3 = NX789J AMIC3).
 */
#define MIC_WANT_DEV            1u              /* /dev/redwood-mic open (cleared on VFS last close) */
#define MIC_WANT_SELFTEST       2u              /* dadamic_selftest active (disjoint from userland open) */

static int16_t *mring;                          /* stereo interleaved [MRING_FRAMES * 2] (L=primary, R=secondary) */
static volatile uint64_t mring_written;
static volatile uint64_t mring_read_atomic;
static volatile uint64_t mring_dma_host_time;
static uint64_t mring_read, mring_skipped, mring_dry;
static uint32_t mring_epoch;
static volatile uint32_t mring_primed_atomic;
static bool mring_primed;
static LCK_SPIN_DECLARE(mring_lock, &daudio_group);
static LCK_SPIN_DECLARE(cfg_lock, &daudio_group);

int
hakios_dada_audio_set_voice_mode(uint32_t mode)
{
	uint32_t prev, cur_route;

	if (mode > REDWOOD_AUDIO_VOICE_EARPIECE) {
		return EINVAL;
	}
	prev = __atomic_exchange_n(&voice_mode, mode, __ATOMIC_ACQ_REL);
	if (prev != mode) {
		__atomic_add_fetch(&voice_mode_changes, 1u, __ATOMIC_RELAXED);
		/* Keep unified route synced when switching between normal and local earpiece voice modes */
		cur_route = __atomic_load_n(&audio_route, __ATOMIC_ACQUIRE);
		if (mode == REDWOOD_AUDIO_VOICE_EARPIECE && cur_route == REDWOOD_AUDIO_ROUTE_SPEAKER) {
			__atomic_store_n(&audio_route, REDWOOD_AUDIO_ROUTE_RECEIVER, __ATOMIC_RELEASE);
			__atomic_add_fetch(&route_changes, 1u, __ATOMIC_RELAXED);
		} else if (mode != REDWOOD_AUDIO_VOICE_EARPIECE && cur_route == REDWOOD_AUDIO_ROUTE_RECEIVER) {
			__atomic_store_n(&audio_route, REDWOOD_AUDIO_ROUTE_SPEAKER, __ATOMIC_RELEASE);
			__atomic_add_fetch(&route_changes, 1u, __ATOMIC_RELAXED);
		}
		say("voice_mode %u -> %u (route=%u, changes=%u)\n", prev, mode,
		    __atomic_load_n(&audio_route, __ATOMIC_ACQUIRE),
		    __atomic_load_n(&voice_mode_changes, __ATOMIC_RELAXED));
		feeder_kick();
		amp_watcher_kick();
		wakeup(&mic_event);
	}
	return 0;
}

uint32_t
hakios_dada_audio_get_voice_mode(void)
{
	return __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE);
}

int
hakios_dada_audio_set_route(uint32_t route)
{
	uint32_t prev;

	if (route > REDWOOD_AUDIO_ROUTE_MAX) {
		return EINVAL;
	}
	prev = __atomic_exchange_n(&audio_route, route, __ATOMIC_ACQ_REL);
	/* Explicit switch back to SPEAKER while voice_mode==EARPIECE downgrades voice_mode to
	 * VOICE_SPEAKER so hakios_dada_audio_plan_route() does not pin output back to RECEIVER. */
	if (route == REDWOOD_AUDIO_ROUTE_SPEAKER &&
	    __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE) == REDWOOD_AUDIO_VOICE_EARPIECE) {
		__atomic_store_n(&voice_mode, REDWOOD_AUDIO_VOICE_SPEAKER, __ATOMIC_RELEASE);
		__atomic_add_fetch(&voice_mode_changes, 1u, __ATOMIC_RELAXED);
	}
	if (prev != route) {
		__atomic_add_fetch(&route_changes, 1u, __ATOMIC_RELAXED);
		say("audio_route %u -> %u (vmode=%u, changes=%u)\n", prev, route,
		    __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE),
		    __atomic_load_n(&route_changes, __ATOMIC_RELAXED));
		feeder_kick();
		amp_watcher_kick();
		wakeup(&mic_event);
	}
	return 0;
}

uint32_t
hakios_dada_audio_get_route(void)
{
	return __atomic_load_n(&audio_route, __ATOMIC_ACQUIRE);
}

int
hakios_dada_audio_set_mic_config(const struct redwood_mic_config *cfg)
{
	struct redwood_mic_config next;

	if (cfg == NULL || cfg->mode > REDWOOD_MIC_MODE_DUAL_BEAM || cfg->channels > 2u ||
	    cfg->primary_amic > 5u || cfg->secondary_amic > 5u) {
		return EINVAL;
	}
	next = *cfg;
	if (next.primary_amic == 0u) {
		uint32_t def_pri = __atomic_load_n(&mic_boot_primary_amic, __ATOMIC_ACQUIRE);
		next.primary_amic = (def_pri >= 1u && def_pri <= 5u) ? def_pri : HAKIOS_MIC_DEFAULT_PRIMARY_AMIC;
	}
	if (next.secondary_amic == 0u) {
		next.secondary_amic = (next.primary_amic == HAKIOS_MIC_DEFAULT_PRIMARY_AMIC) ?
		    HAKIOS_MIC_DEFAULT_SECONDARY_AMIC : HAKIOS_MIC_DEFAULT_PRIMARY_AMIC;
	}
	if (next.mode == REDWOOD_MIC_MODE_STEREO) {
		next.channels = 2u;
	} else if (next.mode == REDWOOD_MIC_MODE_DUAL_BEAM) {
		next.channels = 1u;
	} else if (next.channels == 0u) {
		next.channels = 1u;
	}
	next.aec_enable = next.aec_enable ? 1u : 0u;
	next.reserved = 0u;

	lck_spin_lock(&cfg_lock);
	mic_cfg = next;
	lck_spin_unlock(&cfg_lock);
	__atomic_add_fetch(&mic_cfg_gen, 1u, __ATOMIC_RELEASE);
	wakeup(&mic_event);
	say("mic: config updated: mode=%u ch=%u amic=%u/%u aec=%u\n",
	    next.mode, next.channels, next.primary_amic, next.secondary_amic, next.aec_enable);
	return 0;
}

void
hakios_dada_audio_get_mic_config(struct redwood_mic_config *out)
{
	if (out == NULL) {
		return;
	}
	lck_spin_lock(&cfg_lock);
	*out = mic_cfg;
	lck_spin_unlock(&cfg_lock);
}

int
hakios_dada_audio_read_ref(struct redwood_audio_ref_chunk *chunk)
{
	uint32_t req, got;

	if (chunk == NULL) {
		return EINVAL;
	}
	req = chunk->frames_req;
	if (req > REDWOOD_AUDIO_REF_MAX_FRAMES) {
		req = REDWOOD_AUDIO_REF_MAX_FRAMES;
	}
	got = ref_ring_pull_mono(chunk->samples, req, &ref_hal_read);
	if (got < req) {
		memset(&chunk->samples[got], 0, (size_t)(req - got) * sizeof(int16_t));
	}
	chunk->frames_got = got;
	chunk->route = __atomic_load_n(&audio_route, __ATOMIC_ACQUIRE);
	chunk->active = __atomic_load_n(&ref_active, __ATOMIC_ACQUIRE);
	return 0;
}

int
hakios_dada_audio_set_aec_config(const struct redwood_aec_config *cfg)
{
	struct redwood_aec_config next;

	if (cfg == NULL) {
		return EINVAL;
	}
	next.enable = cfg->enable ? 1u : 0u;
	next.hpf_enable = cfg->hpf_enable ? 1u : 0u;
	next.step_shift = (cfg->step_shift >= 1u && cfg->step_shift <= 6u) ? cfg->step_shift : 3u;
	next.dtd_thresh_q8 = (cfg->dtd_thresh_q8 >= 32u && cfg->dtd_thresh_q8 <= 512u) ? cfg->dtd_thresh_q8 : 218u;

	lck_spin_lock(&cfg_lock);
	aec_cfg = next;
	lck_spin_unlock(&cfg_lock);
	say("mic: aec config: en=%u hpf=%u shift=%u dtd_q8=%u\n",
	    next.enable, next.hpf_enable, next.step_shift, next.dtd_thresh_q8);
	return 0;
}

void
hakios_dada_audio_get_aec_config(struct redwood_aec_config *out)
{
	if (out == NULL) {
		return;
	}
	lck_spin_lock(&cfg_lock);
	*out = aec_cfg;
	lck_spin_unlock(&cfg_lock);
}

int
hakios_dada_audio_set_dsp_config(const struct redwood_speaker_dsp_config *cfg)
{
	struct redwood_speaker_dsp_config clean;

	if (cfg == NULL || cfg->preset > REDWOOD_DSP_PRESET_MAX) {
		return EINVAL;
	}
	redwood_speaker_dsp_sanitize_config(cfg, &clean);
	lck_spin_lock(&cfg_lock);
	spk_dsp_cfg = clean;
	spk_dsp_cfg_inited = true;
	lck_spin_unlock(&cfg_lock);
	__atomic_add_fetch(&spk_dsp_cfg_gen, 1u, __ATOMIC_RELEASE);
	say("sound: speaker DSP updated: preset=%u eq=%u drc=%u stereo=%u trim=%u/%u width=%u delay=%u/%u\n",
	    clean.preset, clean.eq_enable, clean.drc_enable, clean.stereo_enable,
	    clean.trim_l_q15, clean.trim_r_q15, clean.width_q15, clean.delay_l, clean.delay_r);
	return 0;
}

void
hakios_dada_audio_get_dsp_config(struct redwood_speaker_dsp_config *out)
{
	if (out == NULL) {
		return;
	}
	lck_spin_lock(&cfg_lock);
	if (!spk_dsp_cfg_inited) {
		if (nx_aw88261) {
			hakios_dada_dsp_nx_preset_w63(REDWOOD_DSP_PRESET_MUSIC, &spk_dsp_cfg);
		} else {
			redwood_speaker_dsp_default_config(REDWOOD_DSP_PRESET_MUSIC, &spk_dsp_cfg);
		}
		spk_dsp_cfg_inited = true;
	}
	*out = spk_dsp_cfg;
	lck_spin_unlock(&cfg_lock);
}

static int
mic_dev_read(__unused dev_t dev, struct uio *uio, __unused int ioflag)
{
	uint64_t written = __atomic_load_n(&mring_written, __ATOMIC_ACQUIRE), avail, want;
	uint32_t vmode = __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE);
	uint32_t rmode = __atomic_load_n(&audio_route, __ATOMIC_ACQUIRE);
	struct hakios_dada_route_plan rp;
	struct redwood_mic_config cfg;
	uint32_t out_ch, frame_bytes;
	int error = 0;

	hakios_dada_audio_plan_route(rmode, vmode, &rp);
	if (!rp.local_mic_allowed) {
		/* BT HFP call owns capture; yield zero bytes so CoreAudio HAL emits clean silence */
		return 0;
	}
	hakios_dada_audio_get_mic_config(&cfg);
	out_ch = (cfg.mode == REDWOOD_MIC_MODE_STEREO ||
	    (cfg.mode == REDWOOD_MIC_MODE_MONO && cfg.channels >= 2u)) ? 2u : 1u;
	frame_bytes = out_ch * 2u;

	if (mring == NULL || uio_resid(uio) < (user_ssize_t)frame_bytes) {
		return 0;
	}
	want = (uint64_t)uio_resid(uio) / frame_bytes;
	{
		uint64_t cur_read = 0;
		uint32_t ep = 0;

		lck_spin_lock(&mring_lock);
		avail = hakios_dada_mring_adjust_read(vmode, written, &mring_read, &mring_primed,
		    &mring_skipped, &mring_dry, want);
		cur_read = mring_read;
		ep = mring_epoch;
		__atomic_store_n(&mring_read_atomic, cur_read, __ATOMIC_RELEASE);
		__atomic_store_n(&mring_primed_atomic, mring_primed ? 1u : 0u, __ATOMIC_RELEASE);
		lck_spin_unlock(&mring_lock);
		if (avail == 0u) {
			return 0;
		}
		/* Copy to stack chunk and call uiomove() strictly OUTSIDE mring_lock (sleep-safe) */
		while (want > 0u && avail > 0u && error == 0) {
			int16_t tmp[128 * 2];
			uint64_t at = cur_read % MRING_FRAMES;
			uint64_t n = want < avail ? want : avail;

			n = n < (MRING_FRAMES - at) ? n : (MRING_FRAMES - at);
			if (n > 128u) {
				n = 128u;
			}
			if (out_ch == 2u) {
				memcpy(tmp, &mring[at * 2u], (size_t)(n * 4u));
				error = uiomove((caddr_t)tmp, (int)(n * 4u), uio);
			} else {
				if (cfg.mode == REDWOOD_MIC_MODE_DUAL_BEAM) {
					hakios_dada_mic_dual_beam_mix(&mring[at * 2u], tmp, (uint32_t)n);
				} else {
					for (uint64_t i = 0; i < n; i++) {
						tmp[i] = mring[(at + i) * 2u];
					}
				}
				error = uiomove((caddr_t)tmp, (int)(n * 2u), uio);
			}
			if (error != 0) {
				break;
			}
			cur_read += n;
			lck_spin_lock(&mring_lock);
			if (mring_epoch == ep) {
				mring_read = cur_read;
				__atomic_store_n(&mring_read_atomic, mring_read, __ATOMIC_RELEASE);
			} else {
				lck_spin_unlock(&mring_lock);
				break;
			}
			lck_spin_unlock(&mring_lock);
			want -= n;
			avail -= n;
		}
	}
	return error;
}

static int
mic_dev_ioctl(__unused dev_t dev, u_long cmd, caddr_t data, __unused int fflag, __unused struct proc *p)
{
	switch (cmd) {
	case REDWOOD_AUDIO_SET_VOICE_MODE:
		return hakios_dada_audio_set_voice_mode(*(const uint32_t *)data);
	case REDWOOD_AUDIO_GET_VOICE_MODE:
		*(uint32_t *)data = hakios_dada_audio_get_voice_mode();
		return 0;
	case REDWOOD_AUDIO_SET_ROUTE:
		return hakios_dada_audio_set_route(*(const uint32_t *)data);
	case REDWOOD_AUDIO_GET_ROUTE:
		*(uint32_t *)data = hakios_dada_audio_get_route();
		return 0;
	case REDWOOD_AUDIO_SET_MIC_CONFIG:
		return hakios_dada_audio_set_mic_config((const struct redwood_mic_config *)data);
	case REDWOOD_AUDIO_GET_MIC_CONFIG:
		hakios_dada_audio_get_mic_config((struct redwood_mic_config *)data);
		return 0;
	case REDWOOD_AUDIO_SET_AEC_CONFIG:
		return hakios_dada_audio_set_aec_config((const struct redwood_aec_config *)data);
	case REDWOOD_AUDIO_GET_AEC_CONFIG:
		hakios_dada_audio_get_aec_config((struct redwood_aec_config *)data);
		return 0;
	case REDWOOD_AUDIO_SET_DSP_CONFIG:
		return hakios_dada_audio_set_dsp_config((const struct redwood_speaker_dsp_config *)data);
	case REDWOOD_AUDIO_GET_DSP_CONFIG:
		hakios_dada_audio_get_dsp_config((struct redwood_speaker_dsp_config *)data);
		return 0;
	case REDWOOD_MIC_GET_CLOCK: {
		struct redwood_mic_clock *mc = (struct redwood_mic_clock *)data;
		struct hakios_dada_voice_params vp;

		hakios_dada_voice_params_for(__atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE), &vp);
		mc->written_frames = __atomic_load_n(&mring_written, __ATOMIC_ACQUIRE);
		mc->read_frames = __atomic_load_n(&mring_read_atomic, __ATOMIC_ACQUIRE);
		mc->dma_host_time = __atomic_load_n(&mring_dma_host_time, __ATOMIC_ACQUIRE);
		mc->target_keep = vp.mic_keep_frames;
		mc->sample_rate = RATE;
		mc->ring_frames = MRING_FRAMES;
		mc->primed = __atomic_load_n(&mring_primed_atomic, __ATOMIC_ACQUIRE);
		return 0;
	}
	default:
		return ENOTTY;
	}
}

static int
mic_dev_open(__unused dev_t dev, __unused int flags, __unused int type, __unused struct proc *p)
{
	__atomic_add_fetch(&mic_opens, 1u, __ATOMIC_RELAXED);
	__atomic_or_fetch(&mic_ios_wants, MIC_WANT_DEV, __ATOMIC_ACQ_REL);
	if (__atomic_load_n(&feeder_parked, __ATOMIC_ACQUIRE) != 0u) {
		feeder_kick();
	}
	wakeup((void *)(uintptr_t)&mic_ios_wants);
	return 0;
}

/* (XNU specfs calls d_close on the last close of the vnode) */
static int
mic_dev_close(__unused dev_t dev, __unused int flags, __unused int type, __unused struct proc *p)
{
	__atomic_add_fetch(&mic_closes, 1u, __ATOMIC_RELAXED);
	uint32_t rem = __atomic_and_fetch(&mic_ios_wants, ~MIC_WANT_DEV, __ATOMIC_ACQ_REL);
	wakeup(&mic_event);
	if (rem == 0u) {
		wakeup((void *)(uintptr_t)&mic_ios_wants);
	}
	return 0;
}

static const struct cdevsw mic_cdevsw = {
	.d_open = mic_dev_open, .d_close = mic_dev_close, .d_read = mic_dev_read, .d_write = eno_rdwrt,
	.d_ioctl = mic_dev_ioctl, .d_stop = eno_stop, .d_reset = eno_reset, .d_select = eno_select,
	.d_mmap = eno_mmap, .d_strategy = eno_strat, .d_type = 0
};

static bool
mic_sync_hw_gain_if_needed(uint32_t channels)
{
	uint32_t vmode_now = __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE);
	uint32_t voice_att = __atomic_load_n(&mic_voice_att_db, __ATOMIC_ACQUIRE);
	uint32_t want_gain = mic_applied_wcd_gain;
	int32_t want_vol = mic_applied_txm_vol;

	hakios_dada_mic_gains_for_mode(vmode_now, mic_boot_gain, mic_boot_vol, voice_att, &want_gain, &want_vol);
	if (want_gain == mic_applied_wcd_gain && want_vol == mic_applied_txm_vol) {
		return true;
	}
	if (want_gain != mic_applied_wcd_gain) {
		(void)wcd_bits(WCD_ANA_TX_CH1, 0x1f, (uint8_t)want_gain);
		if (channels >= 2u) {
			(void)wcd_bits(WCD_ANA_TX_CH2, 0x1f, (uint8_t)want_gain);
		}
		if (swr_broken) {
			return false;
		}
	}
	if (want_vol != mic_applied_txm_vol && txm != 0) {
		uint32_t raw_vol = (uint32_t)(uint8_t)(int8_t)want_vol;

		wr(txm + 0x040c, raw_vol);
		if (channels >= 2u) {
			wr(txm + 0x048c, raw_vol);
		}
	}
	mic_applied_wcd_gain = want_gain;
	mic_applied_txm_vol = want_vol;
	say("mic: live gain sync (vmode=%u wcd=%u txm=%d dB ch=%u)\n", vmode_now, want_gain, want_vol, channels);
	return true;
}

static void
mic_ios_thread(void *arg __unused, wait_result_t wr_ __unused)
{
	uint32_t amic = HAKIOS_MIC_DEFAULT_PRIMARY_AMIC, keep_warm = 0, adc_mode = 3;
	uint32_t voice_att_boot = HAKIOS_MIC_VOICE_ATT_DB_DEFAULT;
	uint32_t up_hw_ch = 0, applied_gen = 0;
	uint8_t applied_pri = 0, applied_sec = 0;
	bool up = false;

	(void)PE_parse_boot_argn("dadamic_amic", &amic, sizeof(amic));
	(void)PE_parse_boot_argn("dadamic_keep", &keep_warm, sizeof(keep_warm));
	(void)PE_parse_boot_argn("dadamic_mode", &adc_mode, sizeof(adc_mode));
	if (PE_parse_boot_argn("dadamic_voice_att_db", &voice_att_boot, sizeof(voice_att_boot))) {
		if (voice_att_boot > HAKIOS_MIC_VOICE_ATT_DB_MAX) {
			voice_att_boot = HAKIOS_MIC_VOICE_ATT_DB_MAX;
		}
		__atomic_store_n(&mic_voice_att_db, voice_att_boot, __ATOMIC_RELEASE);
	}
	if (amic < 1 || amic > 5) {
		amic = HAKIOS_MIC_DEFAULT_PRIMARY_AMIC;
	}
	__atomic_store_n(&mic_boot_primary_amic, amic, __ATOMIC_RELEASE);
	lck_spin_lock(&cfg_lock);
	mic_cfg.primary_amic = amic;
	if (mic_cfg.secondary_amic == amic) {
		mic_cfg.secondary_amic = (amic == HAKIOS_MIC_DEFAULT_PRIMARY_AMIC) ?
		    HAKIOS_MIC_DEFAULT_SECONDARY_AMIC : HAKIOS_MIC_DEFAULT_PRIMARY_AMIC;
	}
	lck_spin_unlock(&cfg_lock);

	while (!mic_quiescing) {
		uint32_t asked = 0, seen = 0, peak = 0;
		uint64_t began, ns, frames = 0, nonzero = 0;
		struct redwood_mic_config cfg;
		struct hakios_dada_mic_hw_plan plan;
		uint32_t period_bytes, sample_align;

		while (!__atomic_load_n(&mic_ios_wants, __ATOMIC_ACQUIRE) && !mic_quiescing) {
			bool p_off = hakios_dada_panel_is_off != NULL && hakios_dada_panel_is_off();
			uint32_t idle_ms = hakios_dada_mic_idle_wait_ms_w23(up, p_off);
			(void)tsleep((void *)(uintptr_t)&mic_ios_wants, PZERO, "micwait",
			    MAX(1, (int)((uint64_t)idle_ms * (uint64_t)(uint32_t)hz / 1000ULL)));
		}
		if (mic_quiescing) {
			break;
		}
		applied_gen = __atomic_load_n(&mic_cfg_gen, __ATOMIC_ACQUIRE);
		hakios_dada_audio_get_mic_config(&cfg);
		hakios_dada_mic_plan_hw(&cfg, adc_mode, &plan);
		period_bytes = plan.period_bytes;
		sample_align = plan.channels * 2u;

		mic_recordings++;
		if (up && up_hw_ch != plan.channels) {
			say("mic: switching WCD9395 capture channels %u -> %u\n", up_hw_ch, plan.channels);
			mic_swr_down();
			up = false;
			up_hw_ch = 0;
		}
		if (!up) {
			up = mic_swr_up(&plan);
			if (!up) {
				uint32_t backoff_ms = 0u;
				uint32_t wants_now = __atomic_load_n(&mic_ios_wants, __ATOMIC_ACQUIRE);
				uint32_t act;

				mic_up_fails++;
				act = hakios_dada_mic_up_retry_plan(mic_up_fails, wants_now, mic_quiescing, &backoff_ms);
				say("mic: the microphone's path did not come up (attempt %u/3, act=%u): iOS hears silence\n",
				    mic_up_fails, act);
				if (act == 2u) {
					/* Self-healing park: wait for all clients to close so next open retries cleanly. */
					while (__atomic_load_n(&mic_ios_wants, __ATOMIC_ACQUIRE) != 0u && !mic_quiescing) {
						(void)tsleep((void *)(uintptr_t)&mic_ios_wants, PZERO, "micfail",
						    MAX(1, (int)(200 * hz / 1000)));
					}
					mic_up_fails = 0u;
				} else if (act == 1u && backoff_ms > 0u) {
					(void)tsleep((void *)(uintptr_t)&mic_ios_wants, PZERO, "micretry",
					    MAX(1, (int)(backoff_ms * (uint32_t)hz / 1000u)));
				} else if (wants_now == 0u) {
					mic_up_fails = 0u;
				}
				continue;
			}
			mic_up_fails = 0;
			up_hw_ch = plan.channels;
			applied_pri = plan.primary_amic;
			applied_sec = plan.secondary_amic;
			/*
			 * Wave-16: mic_swr_up(&plan) already programmed WCD_TX_NEW_CH12_MUX to
			 * plan.wcd_ch12_mux and waited >156 ms for TX macro / HPF settle; skip
			 * redundant mic_select_amic_pair() (+150 ms) on cold start.
			 */
			say("mic: the path is up (ch=%u, AMIC%u%s%u)\n", plan.channels, plan.primary_amic,
			    plan.channels >= 2u ? "+AMIC" : " secondary=", plan.secondary_amic);
		} else {
			if (applied_pri != plan.primary_amic || applied_sec != plan.secondary_amic) {
				mic_select_amic_pair(plan.primary_amic, plan.secondary_amic, plan.channels);
				applied_pri = plan.primary_amic;
				applied_sec = plan.secondary_amic;
			}
			if (swr_broken || !mic_sync_hw_gain_if_needed(plan.channels)) {
				mic_swr_down();
				up = false;
				up_hw_ch = 0;
				continue;
			}
		}
		began = mach_absolute_time();
		if (!mic_graphs_start(1, 4, plan.channels)) {
			say("mic: iOS records (%u, ch=%u), but the DSP's graphs did not start\n",
			    mic_recordings, plan.channels);
			delay_for_interval(1000, NSEC_PER_MSEC);
			if (hakios_dada_mic_should_teardown(__atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE),
			    keep_warm != 0, up, __atomic_load_n(&mic_ios_wants, __ATOMIC_ACQUIRE), mic_quiescing)) {
				mic_swr_down();
				up = false;
				up_hw_ch = 0;
			}
			continue;
		}
		lck_spin_lock(&mring_lock);
		mring_primed = false;
		mring_skipped = mring_dry = 0;
		mring_read = __atomic_load_n(&mring_written, __ATOMIC_ACQUIRE);
		mring_epoch++;
		__atomic_store_n(&mring_primed_atomic, 0u, __ATOMIC_RELEASE);
		__atomic_store_n(&mring_read_atomic, mring_read, __ATOMIC_RELEASE);
		lck_spin_unlock(&mring_lock);
		__atomic_store_n(&mring_dma_host_time, mach_absolute_time(), __ATOMIC_RELEASE);
		__atomic_store_n(&mic_done, 0u, __ATOMIC_RELEASE);
		hakios_dada_aec_reset(&aec_state);
		ref_ring_resync_cursor(&ref_aec_read);
		bool aec_was_active = false;
		uint32_t aec_last_route = REDWOOD_AUDIO_ROUTE_SPEAKER;
		absolutetime_to_nanoseconds(mach_absolute_time() - began, &ns);
		say("mic: iOS records (%u, ch=%u): the graphs started in %llu ms\n",
		    mic_recordings, plan.channels, ns / NSEC_PER_MSEC);
		began = mach_absolute_time();
		while (asked < MIC_SLOTS) {
			(void)mic_read(asked % MIC_SLOTS, period_bytes);
			asked++;
		}
		while (__atomic_load_n(&mic_ios_wants, __ATOMIC_ACQUIRE) && !mic_quiescing) {
			uint32_t done, cur_gen;

			(void)tsleep(&mic_event, PZERO, "micios", MAX(1, (int)(100 * hz / 1000)));
			done = __atomic_load_n(&mic_done, __ATOMIC_ACQUIRE);
			while (seen < done) {
				uint32_t slot = seen % MIC_SLOTS;
				uint32_t st = mic_slot_status[slot];
				uint32_t off = mic_slot_offset[slot];
				uint32_t bytes = mic_slot_bytes[slot];
				uint32_t nframes = 0;

				if (st != 0) {
					mic_bad_periods++;
				} else {
					off = (off < period_bytes) ? (off & ~(sample_align - 1u)) : 0u;
					if (bytes > period_bytes - off) {
						bytes = period_bytes - off;
					}
					nframes = bytes / sample_align;
					if (nframes > PERIOD_FRAMES) {
						nframes = PERIOD_FRAMES;
					}
					if (nframes < PERIOD_FRAMES) {
						mic_short_periods++;
					}
				}
				if (nframes > 0u) {
					const volatile int16_t *x =
					    (const volatile int16_t *)(buffer + MIC_OFFSET + slot * MIC_STEREO_PERIOD + off);
					uint64_t at = mring_written;
					struct redwood_aec_config aec_now;
					struct hakios_dada_route_plan rp;
					bool run_aec;

					__builtin_arm_dsb(0xf);
					hakios_dada_audio_get_aec_config(&aec_now);
					hakios_dada_audio_plan_route(
					    __atomic_load_n(&audio_route, __ATOMIC_ACQUIRE),
					    __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE), &rp);
					run_aec = (aec_now.enable != 0u || cfg.aec_enable != 0u) && rp.local_amp_allowed;
					if (run_aec) {
						if (!aec_was_active || rp.route != aec_last_route) {
							hakios_dada_aec_reset(&aec_state);
							ref_ring_resync_cursor(&ref_aec_read);
							aec_was_active = true;
							aec_last_route = rp.route;
						}
						uint32_t got_ref = ref_ring_pull_mono(aec_ref_tmp, nframes, &ref_aec_read);

						if (got_ref < nframes) {
							memset(&aec_ref_tmp[got_ref], 0,
							    (size_t)(nframes - got_ref) * sizeof(int16_t));
						}
						aec_now.enable = 1u;
					} else if (aec_was_active) {
						aec_was_active = false;
					}
					if (plan.channels >= 2u) {
						bool beam_aec = (run_aec && cfg.mode == REDWOOD_MIC_MODE_DUAL_BEAM);
						if (beam_aec) {
							/* Beamform L+R BEFORE AEC so mic_dev_read() never re-injects 25% raw R echo. */
							for (uint32_t i = 0; i < nframes; i++) {
								int32_t bl = (int32_t)x[2u * i];
								int32_t br = (int32_t)x[2u * i + 1u];
								aec_near_tmp[i] = sat_i16((3 * bl + br) / 4);
							}
							hakios_dada_aec_process(&aec_state, &aec_now,
							    aec_ref_tmp, aec_near_tmp, nframes);
						} else if (run_aec) {
							for (uint32_t i = 0; i < nframes; i++) {
								aec_near_tmp[i] = x[2u * i];
							}
							hakios_dada_aec_process(&aec_state, &aec_now,
							    aec_ref_tmp, aec_near_tmp, nframes);
						}
						for (uint32_t i = 0; i < nframes; i++) {
							int16_t l = run_aec ? aec_near_tmp[i] : x[2u * i];
							int16_t r = beam_aec ? aec_near_tmp[i] : x[2u * i + 1u];
							int32_t al = l < 0 ? -(int32_t)l : (int32_t)l;
							int32_t ar = r < 0 ? -(int32_t)r : (int32_t)r;
							uint64_t idx = (at + i) % MRING_FRAMES;

							peak = MAX(peak, (uint32_t)MAX(al, ar));
							if (al != 0 || ar != 0) {
								nonzero++;
							}
							mring[idx * 2u] = l;
							mring[idx * 2u + 1u] = r;
						}
					} else {
						for (uint32_t i = 0; i < nframes; i++) {
							aec_near_tmp[i] = x[i];
						}
						if (run_aec) {
							hakios_dada_aec_process(&aec_state, &aec_now,
							    aec_ref_tmp, aec_near_tmp, nframes);
						}
						for (uint32_t i = 0; i < nframes; i++) {
							int16_t s = aec_near_tmp[i];
							int32_t a = s < 0 ? -(int32_t)s : (int32_t)s;
							uint64_t idx = (at + i) % MRING_FRAMES;

							peak = MAX(peak, (uint32_t)a);
							if (a != 0) {
								nonzero++;
							}
							mring[idx * 2u] = s;
							mring[idx * 2u + 1u] = s;
						}
					}
					__atomic_store_n(&mring_dma_host_time, mach_absolute_time(), __ATOMIC_RELEASE);
					__atomic_store_n(&mring_written, at + nframes, __ATOMIC_RELEASE);
					frames += nframes;
				}
				mic_cap_periods++;
				if (__atomic_load_n(&mic_ios_wants, __ATOMIC_ACQUIRE) && !mic_quiescing) {
					(void)mic_read(slot, period_bytes);
					asked++;
				}
				seen++;
			}
			cur_gen = __atomic_load_n(&mic_cfg_gen, __ATOMIC_ACQUIRE);
			if (cur_gen != applied_gen) {
				struct redwood_mic_config next_cfg;
				struct hakios_dada_mic_hw_plan next_plan;

				hakios_dada_audio_get_mic_config(&next_cfg);
				hakios_dada_mic_plan_hw(&next_cfg, adc_mode, &next_plan);
				applied_gen = cur_gen;
				cfg = next_cfg;
				if (next_plan.channels != plan.channels) {
					/* Channel count changed (1ch <-> 2ch): cleanly restart DSP graph & WCD DP1 */
					break;
				}
				if (next_plan.primary_amic != applied_pri || next_plan.secondary_amic != applied_sec) {
					mic_select_amic_pair(next_plan.primary_amic, next_plan.secondary_amic, plan.channels);
					applied_pri = next_plan.primary_amic;
					applied_sec = next_plan.secondary_amic;
				}
			}
			if (!mic_sync_hw_gain_if_needed(plan.channels)) {
				break;
			}
		}
		for (unsigned i = 0; i < 6 && __atomic_load_n(&mic_done, __ATOMIC_ACQUIRE) < asked && !mic_quiescing; i++) {
			(void)tsleep(&mic_event, PZERO, "micios", MAX(1, (int)(50 * hz / 1000)));
		}
		mic_graphs_stop();
		if (peak > mic_cap_peak) {
			mic_cap_peak = peak;
		}
		mic_cap_nonzero += nonzero;
		{
			uint64_t snap_skip, snap_dry;

			lck_spin_lock(&mring_lock);
			snap_skip = mring_skipped;
			snap_dry = mring_dry;
			lck_spin_unlock(&mring_lock);
			absolutetime_to_nanoseconds(mach_absolute_time() - began, &ns);
			say("mic: iOS stopped (%u, ch=%u) after %llu ms: %llu ms heard, peak %u nz %llu; skip %llu dry %llu short %u bad %u\n",
			    mic_recordings, plan.channels, ns / NSEC_PER_MSEC, frames * 1000 / RATE, peak, nonzero,
			    snap_skip, snap_dry, mic_short_periods, mic_bad_periods);
		}
		/* Return hardware to zero-power standby after 2000 ms idle grace (unless dadamic_keep=1 or local voice DTX)
		 * so back-to-back video takes avoid 280 ms WCD9395 cold-start silence at clip start.
		 * When BT HFP owns capture (local_mic_allowed == false), allow clean WCD9395 teardown to save power. */
		if (!keep_warm && up && !mic_quiescing) {
			uint32_t vmode_now = __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE);
			uint32_t rmode_now = __atomic_load_n(&audio_route, __ATOMIC_ACQUIRE);
			struct hakios_dada_route_plan rp_idle;

			/* Event-driven 2000 ms idle grace: single sleep instead of 200 x 10 ms polling wakes. */
			if (!__atomic_load_n(&mic_ios_wants, __ATOMIC_ACQUIRE) && !mic_quiescing) {
				(void)tsleep((void *)(uintptr_t)&mic_ios_wants, PZERO, "micgrace",
				    MAX(1, (int)(2000 * hz / 1000)));
			}
			vmode_now = __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE);
			rmode_now = __atomic_load_n(&audio_route, __ATOMIC_ACQUIRE);
			hakios_dada_audio_plan_route(rmode_now, vmode_now, &rp_idle);
			if (hakios_dada_mic_should_teardown(rp_idle.local_mic_allowed ? vmode_now : REDWOOD_AUDIO_VOICE_NORMAL,
			    keep_warm != 0, up, __atomic_load_n(&mic_ios_wants, __ATOMIC_ACQUIRE), mic_quiescing)) {
				mic_swr_down();
				up = false;
				up_hw_ch = 0;
				say("mic: idle standby (WCD9395 reset, bobb1 off, PRM released)\n");
			} else if (!__atomic_load_n(&mic_ios_wants, __ATOMIC_ACQUIRE) && !mic_quiescing &&
			    rp_idle.local_mic_allowed && vmode_now != REDWOOD_AUDIO_VOICE_NORMAL) {
				__atomic_add_fetch(&voice_dtx_mic_holds, 1u, __ATOMIC_RELAXED);
				say("mic: voice DTX hold (keeping WCD9395 warm, holds=%u)\n",
				    __atomic_load_n(&voice_dtx_mic_holds, __ATOMIC_RELAXED));
			}
		}
	}
	if (up && !mic_quiescing) {
		mic_swr_down();
	}
}

/* dadamic_selftest=N: as if iOS recorded twice for N seconds (the device opened and closed), what came read as the plug-in would */
static void
mic_selftest_thread(void *arg __unused, wait_result_t wr_ __unused)
{
	uint32_t secs = 3;

	(void)PE_parse_boot_argn("dadamic_selftest", &secs, sizeof(secs));
	for (unsigned i = 0; i < 50 && !__atomic_load_n(&feeder_running, __ATOMIC_ACQUIRE) && !mic_quiescing; i++) {
		delay_for_interval(100, NSEC_PER_MSEC);
	}
	for (unsigned round = 1; round <= 2 && !mic_quiescing; round++) {
		uint64_t got = 0, start, ns = 0;
		int16_t chunk[480];
		uint32_t peak = 0;

		delay_for_interval(2000, NSEC_PER_MSEC);
		if (mic_quiescing) {
			break;
		}
		start = mach_absolute_time();
		__atomic_add_fetch(&mic_opens, 1u, __ATOMIC_RELAXED);
		__atomic_or_fetch(&mic_ios_wants, MIC_WANT_SELFTEST, __ATOMIC_ACQ_REL);
		wakeup((void *)(uintptr_t)&mic_ios_wants);
		while (ns < (uint64_t)secs * NSEC_PER_SEC && !mic_quiescing) {
			uio_t uio;

			delay_for_interval(10, NSEC_PER_MSEC);
			uio = uio_create(1, 0, UIO_SYSSPACE, UIO_READ);
			if (uio == NULL) {
				break;
			}
			uio_addiov(uio, (user_addr_t)(uintptr_t)chunk, sizeof(chunk));
			(void)mic_dev_read(0, uio, 0);
			for (user_ssize_t i = 0; i < ((user_ssize_t)sizeof(chunk) - uio_resid(uio)) / 2; i++) {
				peak = MAX(peak, (uint32_t)(chunk[i] < 0 ? -chunk[i] : chunk[i]));
			}
			got += (uint64_t)((user_ssize_t)sizeof(chunk) - uio_resid(uio)) / 2;
			uio_free(uio);
			absolutetime_to_nanoseconds(mach_absolute_time() - start, &ns);
		}
		__atomic_add_fetch(&mic_closes, 1u, __ATOMIC_RELAXED);
		__atomic_and_fetch(&mic_ios_wants, ~MIC_WANT_SELFTEST, __ATOMIC_ACQ_REL);
		wakeup(&mic_event);
		say("mic: self-test round %u: %llu frames read in %u s (%llu%%), peak %u\n", round, got, secs,
		    got * 100 / ((uint64_t)secs * RATE), peak);
	}
}

static void
mic_for_ios(void)
{
	int major = cdevsw_add(-1, &mic_cdevsw);
	thread_t thread;

	mring = kalloc_data(MRING_FRAMES * 2u * sizeof(int16_t), Z_WAITOK | Z_ZERO);
	if (mring == NULL || major < 0 ||
	    devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "redwood-mic") == NULL) {
		say("mic: /dev/redwood-mic cannot be made\n");
		return;
	}
	if (kernel_thread_start(mic_ios_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
		say("mic: /dev/redwood-mic is iOS's microphone: it listens only while iOS records\n");
	}
	if (PE_parse_boot_argn("dadamic_selftest", &major, sizeof(major)) &&
	    kernel_thread_start(mic_selftest_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}

static void
mic_test(void)
{
	vm_offset_t lpi, va;
	uint32_t v[5], mclk = 0, div_index;
	bool ok;

	if (is_nx789j()) {
		say("mic: dadamic=1 (VA DMIC) refused on NX789J (cdc_dmic01..67 disabled in DTS); use dadamic=4/2/3\n");
		return;
	}
	/* the DSP's votes: LPASS macros (1), digital codec (2), then the VA core clock (0x307) */
	v[0] = 1;
	ok = prm_request(PRM_PARAM_HW_CORE, v, 1, "the macros vote");
	v[0] = 2;
	ok = prm_request(PRM_PARAM_HW_CORE, v, 1, "the digital codec vote") && ok;
	if (!ok) {
		say("mic: no PRM votes: the LPASS registers stay unclocked, stopping\n");
		return;
	}
	for (unsigned i = 0; i < 2 && mclk == 0; i++) {
		v[0] = 1; v[1] = 0x307; v[2] = i == 0 ? 19200000 : 9600000; v[3] = 1; v[4] = 0;
		if (prm_request(PRM_PARAM_CLK, v, 5, i == 0 ? "the VA core clock at 19.2 MHz" : "the VA core clock at 9.6 MHz")) {
			mclk = v[2];
		}
	}
	if (mclk == 0) {
		say("mic: no VA core clock\n");
		return;
	}
	/* the pins: gpio6 DMIC0/1 clock (function 1, 8 mA, output), gpio7 its data (function 1, 8 mA) */
	lpi = ml_io_map(LPI_TLMM_PHYS, 0x17000);
	{
		/* all four pairs (clock, data): DMIC0/1 gpio6/7, DMIC2/3 gpio8/9, DMIC4/5 gpio12/13, DMIC6/7 gpio17/18 */
		static const uint32_t pairs[4][2] = { { 6, 7 }, { 8, 9 }, { 12, 13 }, { 17, 18 } };

		for (unsigned k = 0; k < 4; k++) {
			wr(lpi + 0x1000 * pairs[k][0], 1u << 2 | 3u << 6 | 1u << 9);
			wr(lpi + 0x1000 * pairs[k][0] + 4, 2);
			wr(lpi + 0x1000 * pairs[k][1], 1u << 2 | 3u << 6);
		}
		say("mic: pins: gpio6 %#x gpio7 %#x gpio8 %#x gpio12 %#x gpio17 %#x\n", rd(lpi + 0x6000), rd(lpi + 0x7000),
		    rd(lpi + 0x8000), rd(lpi + 0xc000), rd(lpi + 0x11000));
	}
	/* the VA macro */
	va = ml_io_map(VA_MACRO_PHYS, 0x1000);
	mic_va = va;
	wr(va + 0x0000, rd(va + 0x0000) | 1);                   /* MCLK */
	wr(va + 0x0004, rd(va + 0x0004) | 3);                   /* FS counter on, cleared */
	wr(va + 0x0004, (rd(va + 0x0004) & ~2u) | 1);
	wr(va + 0x0080, rd(va + 0x0080) | 2);                   /* FS broadcast */
	wr(va + 0x0094, rd(va + 0x0094) & ~0x80u);              /* DMICs out of reset (DMIC_CFG bit 7, set at reset) */
	div_index = mclk == 19200000 ? 4 : 2;                   /* divide by 8 or 4: 2.4 MHz */
	for (unsigned k = 0; k < 4; k++) {                     /* the DMIC clocks of all four pairs (0x84 .. 0x90) */
		wr(va + 0x0084 + 4 * k, (rd(va + 0x0084 + 4 * k) & ~0xfu) | div_index << 1 | 1);
	}
	wr(va + 0x0100, (rd(va + 0x0100) & ~0xf0u) | 1u << 4);  /* decimator 0 from DMIC0 */
	wr(va + 0x0104, rd(va + 0x0104) & ~1u);                 /* ... a VA DMIC, not SoundWire */
	wr(va + 0x0404, rd(va + 0x0404) | 0x80);                /* TX0: DMIC */
	wr(va + 0x0400, (rd(va + 0x0400) & ~0xfu) | 4);         /* 48 kHz */
	wr(va + 0x0400, rd(va + 0x0400) | 1u << 5);             /* TX0 clock */
	wr(va + 0x0418, rd(va + 0x0418) & ~1u);                 /* HPF zero gate */
	delay_for_interval(1, NSEC_PER_MSEC);
	wr(va + 0x0404, (rd(va + 0x0404) & ~0x60u) | 2u << 5);  /* HPF 150 Hz */
	wr(va + 0x0418, rd(va + 0x0418) | 2);
	delay_for_interval(1, NSEC_PER_MSEC);
	wr(va + 0x0418, rd(va + 0x0418) & ~2u);
	delay_for_interval(1, NSEC_PER_MSEC);
	wr(va + 0x0418, rd(va + 0x0418) | 1);                   /* no gate */
	delay_for_interval(6, NSEC_PER_MSEC);
	wr(va + 0x040c, 40);                                    /* +40 dB */
	say("mic: VA macro: dmic_cfg %#x mclk %#x fs %#x top %#x dmic0 %#x mux %#x/%#x tx0 ctl %#x cfg0 %#x sec2 %#x vol %#x\n",
	    rd(va + 0x94), rd(va + 0), rd(va + 4), rd(va + 0x80), rd(va + 0x84), rd(va + 0x100), rd(va + 0x104), rd(va + 0x400), rd(va + 0x404),
	    rd(va + 0x418), rd(va + 0x40c));
	mic_capture(3, 1, mic_select_dmic, 8, "DMIC");
}

/* ---- Stage 1 read-only microphone hardware probe (boot-arg dadamic=4) ------------------------------------------
 *
 * Strictly zero MMIO writes, zero RPMh votes, zero SoundWire bus commands, zero playback blocking:
 * runs in its own thread after dual AW88261 feeder() is live. Reads cmd_db (ldob15/ldoi2/bobb1) and
 * APPS TLMM gpio101 directly, then requests the 4 ADSP PRM LPASS votes/clocks so LPI TLMM, VA_MACRO,
 * TX_MACRO, and va_swr_master (0x07630000) are safely clocked for pure rd() inspection, and immediately
 * releases all acquired PRM votes in reverse order.
 */
#define CMD_DB_SM8750_PHYS      0x81c60000UL
#define CMD_DB_SIZE             0x20000UL

struct mic_cmd_db_slave {
	uint16_t id, header_offset, data_offset, count, version, reserved[3];
};
struct mic_cmd_db_header {
	uint32_t version;
	uint8_t magic[4];
	struct mic_cmd_db_slave slave[8];
	uint32_t checksum, reserved;
	uint8_t data[];
};
struct mic_cmd_db_entry {
	char id[8];
	uint32_t priority[2];
	uint32_t address;
	uint16_t length, offset;
};

static const struct mic_cmd_db_header *mic_cmd_db;
static bool mic_probe_done;
static uint32_t probe_prm_mask, probe_prm_rel_mask;
static uint32_t probe_cmd_db_ldob15, probe_cmd_db_ldoi2, probe_cmd_db_bobb1;
static uint32_t probe_gpio101_cfg, probe_gpio101_io;
static uint32_t probe_va_id, probe_swrm_ver, probe_swrm_link, probe_swrm_slv;

static uint32_t
mic_cmd_db_lookup(const char *name, uint16_t *slave_id_out, uint16_t *aux_len_out)
{
	char id[8] = { 0 };
	size_t nlen = strlen(name);

	if (slave_id_out != NULL) {
		*slave_id_out = 0;
	}
	if (aux_len_out != NULL) {
		*aux_len_out = 0;
	}
	if (mic_cmd_db == NULL) {
		const struct hakios_soc_facts *soc = hakios_soc_facts();
		uint64_t phys = (soc != NULL && soc->cmd_db_phys != 0) ? soc->cmd_db_phys :
		    (hakios_soc_is_sm8750() ? CMD_DB_SM8750_PHYS : 0);

		if (phys == 0) {
			return 0;
		}
		mic_cmd_db = (const struct mic_cmd_db_header *)ml_io_map_wcomb((vm_offset_t)phys, CMD_DB_SIZE);
		if (mic_cmd_db == NULL) {
			return 0;
		}
	}
	if (mic_cmd_db->magic[0] != 0xdb || mic_cmd_db->magic[1] != 0x30 ||
	    mic_cmd_db->magic[2] != 0x03 || mic_cmd_db->magic[3] != 0x0c) {
		return 0;
	}
	memcpy(id, name, MIN(nlen, sizeof(id)));
	for (unsigned s = 0; s < 8; s++) {
		const struct mic_cmd_db_slave *slave = &mic_cmd_db->slave[s];
		size_t hdr_end;

		if (slave->id == 0 || slave->count == 0 || slave->count > 512) {
			continue;
		}
		hdr_end = __builtin_offsetof(struct mic_cmd_db_header, data) + (size_t)slave->header_offset +
		    (size_t)slave->count * sizeof(struct mic_cmd_db_entry);
		if (hdr_end > CMD_DB_SIZE) {
			continue;
		}
		const struct mic_cmd_db_entry *entry =
		    (const struct mic_cmd_db_entry *)(mic_cmd_db->data + slave->header_offset);
		for (unsigned i = 0; i < slave->count; i++) {
			if (memcmp(entry[i].id, id, sizeof(id)) == 0) {
				if (slave_id_out != NULL) {
					*slave_id_out = slave->id;
				}
				if (aux_len_out != NULL) {
					*aux_len_out = entry[i].length;
				}
				return entry[i].address;
			}
		}
	}
	return 0;
}

static void
mic_probe_readonly(void)
{
	uint16_t s1 = 0, l1 = 0, s2 = 0, l2 = 0, s3 = 0, l3 = 0;
	uint32_t prm_mask = 0, rel_mask = 0;

	say("mic: probe: Stage 1 read-only survey starting (zero MMIO/RPMh/SWR writes)\n");

	/* 1. Pure read-only cmd_db presence check (DDR reserved memory, always safe) */
	probe_cmd_db_ldob15 = mic_cmd_db_lookup("ldob15", &s1, &l1);
	probe_cmd_db_ldoi2 = mic_cmd_db_lookup("ldoi2", &s2, &l2);
	probe_cmd_db_bobb1 = mic_cmd_db_lookup("bobb1", &s3, &l3);
	say("mic: probe: cmd_db: ldob15=%#x(s%u,l%u) ldoi2=%#x(s%u,l%u) bobb1=%#x(s%u,l%u)\n",
	    probe_cmd_db_ldob15, s1, l1, probe_cmd_db_ldoi2, s2, l2, probe_cmd_db_bobb1, s3, l3);

	/* 2. Pure read-only APPS TLMM gpio101 (WCD9395 reset pin, always clocked) */
	if (mic_reset_va == 0) {
		mic_reset_va = ml_io_map(TLMM_PHYS + 0x1000 * 101, 0x1000);
	}
	if (mic_reset_va != 0) {
		probe_gpio101_cfg = rd(mic_reset_va);
		probe_gpio101_io = rd(mic_reset_va + 4);
		say("mic: probe: TLMM gpio101 (WCD reset): cfg=%#x io=%#x\n", probe_gpio101_cfg, probe_gpio101_io);
	} else {
		say("mic: probe: failed to map TLMM gpio101\n");
	}

	/* 3. Request 4 ADSP PRM votes/clocks before reading LPASS/VA/TX/SWRM (unclocked reads fault) */
	prm_mask = mic_prm_acquire_all();
	probe_prm_mask = prm_mask;
	say("mic: probe: PRM acquire mask=%#x (want %#x)\n", prm_mask, PRM_BIT_ALL);

	if (prm_mask == PRM_BIT_ALL) {
		delay_for_interval(10, NSEC_PER_MSEC);

		/* 4. Pure read-only LPI TLMM SoundWire TX pins (gpio0/1/2/14) */
		if (mic_lpi_va == 0) {
			mic_lpi_va = ml_io_map(LPI_TLMM_PHYS, 0x10000);
		}
		if (mic_lpi_va != 0) {
			say("mic: probe: LPI SWR: g0=%#x/%#x g1=%#x/%#x g2=%#x/%#x g14=%#x/%#x\n",
			    rd(mic_lpi_va), rd(mic_lpi_va + 4),
			    rd(mic_lpi_va + 0x1000), rd(mic_lpi_va + 0x1004),
			    rd(mic_lpi_va + 0x2000), rd(mic_lpi_va + 0x2004),
			    rd(mic_lpi_va + 0xe000), rd(mic_lpi_va + 0xe004));
		}

		/* 5. Pure read-only VA_MACRO (0x07660000) */
		if (mic_va == 0) {
			mic_va = ml_io_map(VA_MACRO_PHYS, 0x1000);
		}
		if (mic_va != 0) {
			uint32_t c0 = rd(mic_va + 0xc0), c1 = rd(mic_va + 0xc4), c2 = rd(mic_va + 0xc8);

			probe_va_id = ((c0 & 0xffu) << 16) | ((c1 & 0xffu) << 8) | (c2 & 0xffu);
			say("mic: probe: VA_MACRO: mclk=%#x fs=%#x swr=%#x top=%#x dmic=%#x id=%02x%02x%02x\n",
			    rd(mic_va), rd(mic_va + 4), rd(mic_va + 8), rd(mic_va + 0x80), rd(mic_va + 0x94),
			    c0 & 0xffu, c1 & 0xffu, c2 & 0xffu);
			say("mic: probe: VA_MACRO swr_mic_ctl=%#x %#x %#x\n",
			    rd(mic_va + 0xd0), rd(mic_va + 0xd4), rd(mic_va + 0xd8));
		}

		/* 6. Pure read-only TX_MACRO (0x06ae0000) */
		if (txm == 0) {
			txm = ml_io_map(TX_MACRO_PHYS, 0x1000);
		}
		if (txm != 0) {
			say("mic: probe: TX_MACRO: mclk=%#x fs=%#x swr=%#x freq=%#x mux=%#x/%#x\n",
			    rd(txm), rd(txm + 4), rd(txm + 8), rd(txm + 0x90), rd(txm + 0x100), rd(txm + 0x104));
			say("mic: probe: TX_MACRO dec0: ctl=%#x cfg0=%#x vol=%#x sec2=%#x\n",
			    rd(txm + 0x400), rd(txm + 0x404), rd(txm + 0x40c), rd(txm + 0x418));
		}

		/* 7. Pure read-only va_swr_master (0x07630000, SoundWire v2.0; never reads SWRM_RD_FIFO) */
		if (swrm == 0) {
			swrm = ml_io_map(SWRM_PHYS, 0x6000);
		}
		if (swrm != 0) {
			probe_swrm_ver = rd(swrm + SWRM_COMP_HW_VERSION);
			probe_swrm_link = rd(swrm + SWRM_LINK_STATUS);
			probe_swrm_slv = rd(swrm + SWRM_SLV_STATUS);
			say("mic: probe: SWRM(0x7630000): ver=%#x cfg=%#x st=%#x ee=%#x par=%#x fcfg=%#x\n",
			    probe_swrm_ver, rd(swrm + SWRM_COMP_CFG), rd(swrm + SWRM_COMP_STATUS),
			    rd(swrm + SWRM_LINK_MANAGER_EE), rd(swrm + SWRM_COMP_PARAMS),
			    rd(swrm + SWRM_CMD_FIFO_CFG));
			say("mic: probe: SWRM link=%#x clk=%#x enum=%#x frm0=%#x mcp=%#x/%#x slv=%#x int=%#x fst=%#x\n",
			    probe_swrm_link, rd(swrm + SWRM_CLK_CTRL), rd(swrm + SWRM_ENUMERATOR_CFG),
			    rd(swrm + SWRM_FRAME_CTRL(0)), rd(swrm + SWRM_MCP_CFG), rd(swrm + SWRM_MCP_STATUS),
			    probe_swrm_slv, rd(swrm + SWRM_INT_STATUS), rd(swrm + SWRM_FIFO_STATUS));
			for (uint8_t d = 1; d <= 11; d++) {
				uint32_t lo = rd(swrm + SWRM_DEV_ID_1(d));

				if (lo != 0) {
					uint32_t hi = rd(swrm + SWRM_DEV_ID_2(d));
					uint32_t st = (probe_swrm_slv >> (2 * d)) & 3u;

					say("mic: probe: SWRM dev%u: id=%#x%08x st=%u\n", d, hi, lo, st);
				}
			}
		}
	} else {
		say("mic: probe: PRM incomplete (mask %#x): skipping LPASS/VA/TX/SWRM reads\n", prm_mask);
	}

	/* 8. Release all acquired PRM votes/clocks in reverse order */
	if (prm_mask != 0) {
		rel_mask = mic_prm_release_mask(prm_mask);
		probe_prm_rel_mask = rel_mask;
	}
	mic_probe_done = true;
	say("mic: probe: PRM release mask=%#x (of %#x); read-only survey complete\n", rel_mask, prm_mask);
}

static void
mic_probe_thread(void *arg __unused, wait_result_t wr_ __unused)
{
	for (unsigned i = 0; i < 50 && !__atomic_load_n(&feeder_running, __ATOMIC_ACQUIRE) && !mic_quiescing; i++) {
		delay_for_interval(100, NSEC_PER_MSEC);
	}
	if (mic_quiescing) {
		return;
	}
	delay_for_interval(1000, NSEC_PER_MSEC);
	if (mic_quiescing) {
		return;
	}
	mic_probe_readonly();
}

void hakios_dada_audio_quiesce(void);

/*
 * Shutdown / reboot / panic quiesce (one CPU, interrupts off, no locks, no sleeping, no GPR/RPMh/LPASS):
 * if WCD9395 reset (APPS TLMM gpio101) was ever released, assert it low to cut all 4 MICBIAS rails
 * cleanly in hardware. Complete no-op when dadamic=0 or dadamic=4.
 */
void
hakios_dada_audio_quiesce(void)
{
	mic_quiescing = true;
	nx_watcher_stop = true;
	__atomic_store_n(&mic_ios_wants, 0u, __ATOMIC_RELEASE);
	if (mic_reset_released && mic_reset_va != 0) {
		wr(mic_reset_va + 4, 0);
		wr(mic_reset_va, 7u << 6 | 1u << 9);
		mic_reset_released = false;
		mic_hw_active = false;
		mic_quiesced = true;
		say("mic: quiesce: WCD9395 reset (gpio101) asserted low\n");
	}
}

static int
sysctl_nx789j_mic_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char buf[512];
	int n;
	size_t len;

	n = snprintf(buf, sizeof(buf),
	    "nx=%u mode=%u probe=%u prm=0x%x/0x%x prm_held=0x%x db=0x%x/0x%x/0x%x g101=0x%x/0x%x "
	    "va=0x%06x swrm=0x%x link=0x%x slv=0x%x hw=%u wcd_dev=%u chip=0x%08x var=%u "
	    "open=%u close=%u rec=%u mic_periods=%u mic_peak=%u mic_nonzero=%llu "
	    "short=%u bad=%u bytes=%u st=0x%x q=%u",
	    is_nx789j() ? 1u : 0u, mic_mode, mic_probe_done ? 1u : 0u,
	    probe_prm_mask, probe_prm_rel_mask, mic_prm_held_mask,
	    probe_cmd_db_ldob15, probe_cmd_db_ldoi2, probe_cmd_db_bobb1,
	    probe_gpio101_cfg, probe_gpio101_io,
	    probe_va_id, probe_swrm_ver, probe_swrm_link, probe_swrm_slv,
	    mic_hw_active ? 1u : 0u, (uint32_t)(wcd_dev ? wcd_dev : mic_last_wcd_dev),
	    wcd_chip_id, (uint32_t)wcd_variant,
	    __atomic_load_n(&mic_opens, __ATOMIC_RELAXED),
	    __atomic_load_n(&mic_closes, __ATOMIC_RELAXED),
	    mic_recordings, mic_cap_periods, mic_cap_peak, mic_cap_nonzero,
	    mic_short_periods, mic_bad_periods,
	    mic_bytes_last, mic_status_last, mic_quiesced ? 1u : 0u);
	len = (n < 0) ? 0 : ((size_t)n >= sizeof(buf) ? sizeof(buf) - 1 : (size_t)n);
	return SYSCTL_OUT(req, buf, len + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_mic_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_mic_stats, "A", "NX789J WCD9395 microphone probe and capture stats");

static int
sysctl_nx789j_voice_mode(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	uint32_t val = hakios_dada_audio_get_voice_mode();
	int error = sysctl_io_number(req, val, sizeof(val), &val, NULL);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		error = hakios_dada_audio_set_voice_mode(val);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_voice_mode,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_voice_mode, "IU", "NX789J VoLTE/VoNR voice audio mode (0=normal, 1=speaker, 2=earpiece)");

static int
sysctl_nx789j_mic_voice_att_db(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	uint32_t val = __atomic_load_n(&mic_voice_att_db, __ATOMIC_ACQUIRE);
	int error = sysctl_io_number(req, val, sizeof(val), &val, NULL);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		if (val > HAKIOS_MIC_VOICE_ATT_DB_MAX) {
			return EINVAL;
		}
		__atomic_store_n(&mic_voice_att_db, val, __ATOMIC_RELEASE);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_mic_voice_att_db,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_mic_voice_att_db, "IU", "NX789J voice-mode WCD9395+TXM mic attenuation in dB (0..48, default 33)");

static int
sysctl_nx789j_voice_dl_spk(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	uint32_t val = __atomic_load_n(&voice_dl_spk_enable, __ATOMIC_ACQUIRE);
	int error = sysctl_io_number(req, val, sizeof(val), &val, NULL);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		if (val > 1u) {
			return EINVAL;
		}
		__atomic_store_n(&voice_dl_spk_enable, val, __ATOMIC_RELEASE);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_voice_dl_spk,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_voice_dl_spk, "IU", "NX789J speakerphone nonlinear voice_dl opt-in (0=linear VPVX AEC default, 1=enabled)");

static int
sysctl_nx789j_voice_spk_mono_bot(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	uint32_t val = __atomic_load_n(&voice_spk_mono_bot, __ATOMIC_ACQUIRE);
	int error = sysctl_io_number(req, val, sizeof(val), &val, NULL);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		if (val > 1u) {
			return EINVAL;
		}
		__atomic_store_n(&voice_spk_mono_bot, val, __ATOMIC_RELEASE);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_voice_spk_mono_bot,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_voice_spk_mono_bot, "IU", "NX789J speakerphone opposite-end bottom-only mono routing (1=bottom 0x35 only default, 0=dual)");

static int
sysctl_nx789j_voice_audio_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char buf[320];
	struct hakios_dada_voice_params vp;
	uint32_t vmode = hakios_dada_audio_get_voice_mode();
	int n;
	size_t len;

	hakios_dada_play_params_w63(vmode,
	    __atomic_load_n(&nx_lowlat_active_atomic, __ATOMIC_ACQUIRE) != 0u,
	    __atomic_load_n(&nx_lowlat_backoff_atomic, __ATOMIC_ACQUIRE) != 0u, &vp);
	n = snprintf(buf, sizeof(buf),
	    "vmode=%u changes=%u spk_route=%u trims=%u earp_periods=%u dtx_amp=%u dtx_mic=%u "
	    "play_inflight=%u play_prefill=%u mic_keep=%u parks=%u parked=%u eff_below=%u",
	    vmode,
	    __atomic_load_n(&voice_mode_changes, __ATOMIC_RELAXED),
	    nx_aw88261 ? redwood_speaker_get_route() : 0u,
	    __atomic_load_n(&voice_ring_trims, __ATOMIC_RELAXED),
	    __atomic_load_n(&voice_earpiece_periods, __ATOMIC_RELAXED),
	    __atomic_load_n(&voice_dtx_amp_holds, __ATOMIC_RELAXED),
	    __atomic_load_n(&voice_dtx_mic_holds, __ATOMIC_RELAXED),
	    vp.play_in_flight, vp.play_prefill_frames, vp.mic_keep_frames,
	    __atomic_load_n(&feeder_parks, __ATOMIC_RELAXED),
	    __atomic_load_n(&feeder_parked, __ATOMIC_ACQUIRE),
	    __atomic_load_n(&nx_last_eff_below, __ATOMIC_ACQUIRE));
	len = (n < 0) ? 0 : ((size_t)n >= sizeof(buf) ? sizeof(buf) - 1 : (size_t)n);
	return SYSCTL_OUT(req, buf, len + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_voice_audio_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_voice_audio_stats, "A", "NX789J VoLTE/VoNR full-duplex voice audio stats");

static int
sysctl_nx789j_audio_route(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	uint32_t val = hakios_dada_audio_get_route();
	int error = sysctl_io_number(req, val, sizeof(val), &val, NULL);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		error = hakios_dada_audio_set_route(val);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_audio_route,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_audio_route, "IU", "NX789J dynamic audio route (0=spk, 1=rcv, 2=bt_a2dp, 3=bt_hfp, 4=usbc)");

static int
sysctl_nx789j_audio_adv_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char buf[448];
	struct redwood_mic_config mc;
	struct redwood_aec_config ac;
	struct redwood_bt_audio_link bt;
	struct hakios_dada_adv_snapshot snap;
	size_t len;

	hakios_dada_audio_get_mic_config(&mc);
	hakios_dada_audio_get_aec_config(&ac);
	redwood_bt_get_audio_link(&bt);
	memset(&snap, 0, sizeof(snap));
	snap.route = hakios_dada_audio_get_route();
	snap.rchg = __atomic_load_n(&route_changes, __ATOMIC_RELAXED);
	snap.spk_route = nx_aw88261 ? redwood_speaker_get_route() : 0u;
	snap.mic_mode = mc.mode;
	snap.mic_ch = mc.channels;
	snap.mic_hw_ch = __atomic_load_n(&mic_hw_channels, __ATOMIC_ACQUIRE);
	snap.primary_amic = mc.primary_amic;
	snap.secondary_amic = mc.secondary_amic;
	snap.aec_enable = ac.enable;
	snap.mic_aec_enable = mc.aec_enable;
	snap.aec_frames = aec_state.frames_processed;
	snap.aec_dtd = aec_state.dtd_triggers;
	snap.aec_erle_x10 = hakios_dada_aec_erle_x10(&aec_state);
	snap.ref_active = __atomic_load_n(&ref_active, __ATOMIC_ACQUIRE);
	snap.bt_srv = bt.serving;
	snap.bt_acl = bt.acl_active_cnt;
	snap.bt_sco = bt.sco_active_cnt;
	snap.bt_iso = bt.iso_active_cnt;
	snap.bt_air = bt.sco_air_mode;
	len = hakios_dada_format_audio_adv_stats(&snap, buf, sizeof(buf));
	return SYSCTL_OUT(req, buf, len + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_audio_adv_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_audio_adv_stats, "A", "NX789J P1 #5 multi-mic, AEC, 5-way route & BT audio link stats");

static int
sysctl_nx789j_audio_dsp(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	struct redwood_speaker_dsp_config cfg;
	uint32_t val;
	int error;

	hakios_dada_audio_get_dsp_config(&cfg);
	val = cfg.preset;
	error = sysctl_io_number(req, val, sizeof(val), &val, NULL);
	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		if (val > REDWOOD_DSP_PRESET_MAX) {
			return EINVAL;
		}
		if (nx_aw88261) {
			hakios_dada_dsp_nx_preset_w63(val, &cfg);
		} else {
			redwood_speaker_dsp_default_config(val, &cfg);
		}
		error = hakios_dada_audio_set_dsp_config(&cfg);
		if (error == 0) {
			feeder_kick();
		}
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_audio_dsp,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_audio_dsp, "IU", "NX789J dual AW88261 DSP preset (0=bypass, 1=music, 2=voice, 3=game)");

static int
sysctl_nx789j_audio_lowlat(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	uint32_t val = __atomic_load_n(&nx_lowlat_mode, __ATOMIC_ACQUIRE);
	int error = sysctl_io_number(req, val, sizeof(val), &val, NULL);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		if (val > LOWLAT_MODE_AUTO) {
			return EINVAL;
		}
		__atomic_store_n(&nx_lowlat_mode, val, __ATOMIC_RELEASE);
		feeder_kick();
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_audio_lowlat,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_audio_lowlat, "IU", "NX789J low-latency game audio (0=off, 1=force, 2=auto)");

static int
sysctl_nx789j_audio_spin(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	uint32_t val = __atomic_load_n(&nx_audio_spin, __ATOMIC_ACQUIRE);
	int error = sysctl_io_number(req, val, sizeof(val), &val, NULL);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		if (val > 1u) {
			return EINVAL;
		}
		__atomic_store_n(&nx_audio_spin, val, __ATOMIC_RELEASE);
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_audio_spin,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_audio_spin, "IU", "NX789J stereo speaker channel spin (0=normal, 1=swap_lr)");

static int
sysctl_nx789j_audio_loudness(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	uint32_t val = __atomic_load_n(&nx_loudness_mode, __ATOMIC_ACQUIRE);
	int error = sysctl_io_number(req, val, sizeof(val), &val, NULL);

	if (error == 0 && req->newptr != USER_ADDR_NULL) {
		if (val > NX_W63_LOUDNESS_STOCK_PARITY) {
			return EINVAL;
		}
		__atomic_store_n(&nx_loudness_mode, val, __ATOMIC_RELEASE);
		amp_watcher_kick();
		feeder_kick();
	}
	return error;
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_audio_loudness,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_audio_loudness, "IU", "NX789J SmartPA loudness/bass parity (0=legacy, 1=stock_parity)");

static int
sysctl_nx789j_audio_w63_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char buf[448];
	struct redwood_guard_report gr;
	struct hakios_dada_voice_params vp;
	uint32_t vmode = hakios_dada_audio_get_voice_mode();
	uint32_t ll_mode = __atomic_load_n(&nx_lowlat_mode, __ATOMIC_ACQUIRE);
	bool ll_act = __atomic_load_n(&nx_lowlat_active_atomic, __ATOMIC_ACQUIRE) != 0u;
	bool ll_bo = __atomic_load_n(&nx_lowlat_backoff_atomic, __ATOMIC_ACQUIRE) != 0u;
	uint32_t ll_rsn = __atomic_load_n(&nx_lowlat_reason_atomic, __ATOMIC_ACQUIRE);
	uint32_t loud_m = __atomic_load_n(&nx_loudness_mode, __ATOMIC_ACQUIRE);
	uint32_t spin_m = __atomic_load_n(&nx_audio_spin, __ATOMIC_ACQUIRE);
	int n;
	size_t len;

	hakios_dada_play_params_w63(vmode, ll_act, ll_bo, &vp);
	redwood_guard_peek_report(&gr);
	n = snprintf(buf, sizeof(buf),
	    "ll_mode=%u ll_act=%u ll_rsn=%s inflight=%u prefill=%u backoff=%u bo_cnt=%u "
	    "ll_ent=%u ll_ext=%u ll_trims=%u underruns=%u spin=%u loud=%u "
	    "hpf_hz=%u pre_gain=%u nx_below=%u eff_below=%u "
	    "g_blk=%u g_pin=%u g_pout=%u g_lim=%u g_rms_db10=%d g_fast_db10=%d g_slow_db10=%d g_min_db10=%d",
	    ll_mode, ll_act ? 1u : 0u, hakios_dada_lowlat_reason_str_w63(ll_rsn),
	    vp.play_in_flight, vp.play_prefill_frames, ll_bo ? 1u : 0u,
	    __atomic_load_n(&nx_lowlat_backoff_cnt_atomic, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_lowlat_entries_atomic, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_lowlat_exits_atomic, __ATOMIC_RELAXED),
	    __atomic_load_n(&nx_lowlat_trims, __ATOMIC_RELAXED),
	    __atomic_load_n(&ring_underruns, __ATOMIC_RELAXED),
	    spin_m, loud_m,
	    redwood_guard_get_hpf_hz(), redwood_guard_get_gain_eighths(),
	    __atomic_load_n(&nx_below, __ATOMIC_ACQUIRE), __atomic_load_n(&nx_last_eff_below, __ATOMIC_ACQUIRE),
	    gr.blocks, gr.peak_in, gr.peak_out, gr.limited_frames,
	    redwood_guard_decibels(gr.rms), redwood_guard_decibels(gr.fast),
	    redwood_guard_decibels(gr.slow), redwood_guard_decibels(gr.least_gain));
	len = (n < 0) ? 0 : ((size_t)n >= sizeof(buf) ? sizeof(buf) - 1 : (size_t)n);
	return SYSCTL_OUT(req, buf, len + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_audio_w63_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_audio_w63_stats, "A", "NX789J Wave-63 SmartPA acoustic parity & low-latency telemetry");

static int
sysctl_nx789j_audio_dsp_stats(__unused struct sysctl_oid *oidp, __unused void *arg1, __unused int arg2, struct sysctl_req *req)
{
	char buf[480];
	struct hakios_dada_dsp_snapshot snap;
	size_t len;

	memset(&snap, 0, sizeof(snap));
	hakios_dada_audio_get_dsp_config(&snap.cfg);
	snap.stats = spk_dsp.stats;
	snap.depop_mode = spk_depop.mode;
	snap.depop_transitions = spk_depop.transitions;
	snap.depop_silent = __atomic_load_n(&spk_depop_silent, __ATOMIC_ACQUIRE);
	snap.vdl_enable = voice_dl_enable;
	snap.vdl_gain_rcv = voice_dl_gain_rcv;
	snap.vdl_gain_spk = voice_dl_gain_spk;
	snap.vdl_stats = voice_dl.stats;
	len = hakios_dada_format_audio_dsp_stats(&snap, buf, sizeof(buf));
	return SYSCTL_OUT(req, buf, len + 1);
}

SYSCTL_PROC(_hw, OID_AUTO, nx789j_audio_dsp_stats,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_LOCKED,
    NULL, 0, sysctl_nx789j_audio_dsp_stats, "A", "NX789J dual AW88261 fixed-point EQ/DRC/stereo & de-pop telemetry");

static void
audio_thread(void *arg __unused, wait_result_t wr_ __unused)
{
	const char *e;
	uint32_t mic = 0;

	hakios_adsp_gpr_event = gpr_event;
	if (!dsp_ready()) {
		return;
	}
	for (unsigned i = 0; i < 3; i++) {
		static const uint16_t streams[] = { 0x1001, 0x1081, 0x1061 };

		if ((e = smmu_bypass(streams[i])) != NULL) {
			say("stream %#x: %s\n", streams[i], e);
			if (i == 0) {
				return;
			}
		}
	}
	const uint8_t *acf = NULL;
	uint64_t acf_size = 0;

	if (hakios_soc_is_sm8750()) {
		acf = redwood_wifi_file("aw882xx_acf.bin", &acf_size);
		if (acf != NULL && acf_size >= 0x50) {
			uint32_t init_hpf = NX_W63_HPF_PARITY_HZ;

			nx_aw88261 = true;
			nx_has_boot_below = PE_parse_boot_argn("sound_below", &nx_boot_below, sizeof(nx_boot_below));
			nx_has_boot_gain = PE_parse_boot_argn("sound_gain", &nx_boot_gain, sizeof(nx_boot_gain));
			PE_parse_boot_argn("voice_dl_enable", &voice_dl_enable, sizeof(voice_dl_enable));
			{
				uint32_t vdl_spk_arg = 0u, mono_bot_arg = 1u;
				if (PE_parse_boot_argn("voice_dl_spk", &vdl_spk_arg, sizeof(vdl_spk_arg))) {
					__atomic_store_n(&voice_dl_spk_enable, vdl_spk_arg ? 1u : 0u, __ATOMIC_RELEASE);
				}
				if (PE_parse_boot_argn("voice_spk_mono_bot", &mono_bot_arg, sizeof(mono_bot_arg))) {
					__atomic_store_n(&voice_spk_mono_bot, mono_bot_arg ? 1u : 0u, __ATOMIC_RELEASE);
				}
			}
			PE_parse_boot_argn("voice_dl_gain_rcv", &voice_dl_gain_rcv, sizeof(voice_dl_gain_rcv));
			PE_parse_boot_argn("voice_dl_gain_spk", &voice_dl_gain_spk, sizeof(voice_dl_gain_spk));
			hakios_dada_guard_profile_w63(__atomic_load_n(&nx_loudness_mode, __ATOMIC_ACQUIRE),
			    REDWOOD_AUDIO_VOICE_NORMAL, false,
			    nx_has_boot_below, nx_boot_below, nx_has_boot_gain, nx_boot_gain,
			    &nx_below, &nx_gain, &init_hpf);
			if (nx_gain > REDWOOD_GUARD_MAX_GAIN) {
				nx_gain = REDWOOD_GUARD_MAX_GAIN;
			}
			if (voice_dl_gain_rcv > REDWOOD_VOICE_DL_GAIN_MAX) {
				voice_dl_gain_rcv = REDWOOD_VOICE_DL_GAIN_MAX;
			}
			if (voice_dl_gain_spk > REDWOOD_VOICE_DL_GAIN_MAX) {
				voice_dl_gain_spk = REDWOOD_VOICE_DL_GAIN_MAX;
			}
			say("NX789J SM8750 dual AW88261 mode (fw/aw882xx_acf.bin %llu B, Primary MI2S SD1 32-bit, below=%u.%03u dB, gain=%u.%03u dB, hpf=%u Hz, voice_dl=%u(spk=%u) rcv=+%u.%03u spk=+%u.%03u dB)\n",
			    acf_size, nx_below / 8, nx_below % 8 * 125, nx_gain / 8, nx_gain % 8 * 125, init_hpf,
			    voice_dl_enable, __atomic_load_n(&voice_dl_spk_enable, __ATOMIC_ACQUIRE),
			    voice_dl_gain_rcv / 8, voice_dl_gain_rcv % 8 * 125,
			    voice_dl_gain_spk / 8, voice_dl_gain_spk % 8 * 125);
		}
	}
	pins();
	if (nx_aw88261) {
		if (!redwood_speaker_prepare(acf, acf_size)) {
			say("dual AW88261 prepare failed: no sound\n");
			return;
		}
		redwood_guard_configure(true, nx_gain);
		redwood_guard_set_hpf_hz(NX_W63_HPF_PARITY_HZ);
		redwood_guard_attenuation(REDWOOD_GUARD_SILENT);
	} else if (!hakios_dada_amp_setup()) {
		say("no amplifier: no sound\n");
		return;
	}
	if (!graphs_up()) {
		return;
	}
	/* prepared and started device first, then the stream */
	if (!graph_command(OP_GRAPH_PREPARE, SG_SPEAKER, "the device graph prepared") ||
	    !graph_command(OP_GRAPH_PREPARE, SG_PLAY, "the stream graph prepared") ||
	    !graph_command(OP_GRAPH_START, SG_SPEAKER, "the device graph started") ||
	    !graph_command(OP_GRAPH_START, SG_PLAY, "the stream graph started")) {
		return;
	}
	uint32_t boot_tone = 0;
	(void)PE_parse_boot_argn("dadaaudio_boot_tone", &boot_tone, sizeof(boot_tone));
	bool test_amps_ok = false;
	if (nx_aw88261) {
		delay_for_interval(10, NSEC_PER_MSEC);
		if (redwood_speaker_start()) {
			if (boot_tone == 0) {
				/* Keep AW88261 at VOLUME_LOWEST & guard silent during boot DMA/PLL check. */
				test_amps_ok = true;
			} else if (redwood_speaker_volume(nx_below, 1)) {
				test_amps_ok = true;
				redwood_guard_attenuation(nx_below);
			} else {
				redwood_speaker_stop();
				say("dual AW88261 failed to unmute for test tone (continuing DSP check only)\n");
			}
		} else {
			say("dual AW88261 failed to start for boot check (continuing DSP check only)\n");
		}
	} else if (boot_tone != 0) {
		hakios_dada_amp_status("before");
		hakios_dada_amp_power(true);
		test_amps_ok = true;
	}
	{
		uint32_t next = 0, periods = boot_tone != 0 ? (RATE / 2 / PERIOD_FRAMES) : IN_FLIGHT;
		uint64_t start = mach_absolute_time(), end, ns;

		while (next < periods) {
			uint32_t cur_kick = __atomic_load_n(&feeder_kick_gen, __ATOMIC_ACQUIRE);
			uint32_t cur_done = __atomic_load_n(&done_count, __ATOMIC_ACQUIRE);

			while (next < periods && __atomic_load_n(&sent_count, __ATOMIC_ACQUIRE) - cur_done < IN_FLIGHT) {
				if (boot_tone != 0) {
					tone_period(next % SLOTS);
				} else {
					silent_period(next % SLOTS);
				}
				if (!send_period(next % SLOTS)) {
					say("the boot audio check: a period could not be sent\n");
					if (nx_aw88261 && test_amps_ok) {
						redwood_speaker_stop();
					}
					return;
				}
				next++;
				cur_done = __atomic_load_n(&done_count, __ATOMIC_ACQUIRE);
			}
			wait_done_or_kick(cur_done, cur_kick, 200u);
			if (__atomic_load_n(&done_count, __ATOMIC_ACQUIRE) == 0 && mach_absolute_time() - start > 0) {
				absolutetime_to_nanoseconds(mach_absolute_time() - start, &ns);
				if (ns > 2 * NSEC_PER_SEC) {
					break;
				}
			}
		}
		for (unsigned i = 0; i < 20 && __atomic_load_n(&done_count, __ATOMIC_ACQUIRE) < __atomic_load_n(&sent_count, __ATOMIC_ACQUIRE); i++) {
			wait_done_or_kick(__atomic_load_n(&done_count, __ATOMIC_ACQUIRE),
			    __atomic_load_n(&feeder_kick_gen, __ATOMIC_ACQUIRE), 100u);
		}
		end = mach_absolute_time();
		absolutetime_to_nanoseconds(end - start, &ns);
		{
			uint32_t s_cnt = __atomic_load_n(&sent_count, __ATOMIC_ACQUIRE);
			uint32_t d_cnt = __atomic_load_n(&done_count, __ATOMIC_ACQUIRE);
			uint32_t d_bad = __atomic_load_n(&done_bad, __ATOMIC_RELAXED);

			say("ADSP audio graphs ready (48 kHz stereo; dma=%#llx, fw_tries=%u, tone=%u/%u %llu ms, silent=%u, refused=%u, status=%#x)\n",
			    buffer_pa, dsp_ready_tries, d_cnt, s_cnt, ns / NSEC_PER_MSEC,
			    boot_tone == 0 ? 1u : 0u, d_bad, last_bad_status);
		}
	}
	if (nx_aw88261) {
		if (test_amps_ok) {
			(void)redwood_speaker_healthy();
			(void)redwood_speaker_monitor(true);
			redwood_guard_attenuation(REDWOOD_GUARD_SILENT);
			redwood_speaker_stop();
		}
		redwood_speaker_audio_stats_set(__atomic_load_n(&done_count, __ATOMIC_ACQUIRE),
		    __atomic_load_n(&done_bad, __ATOMIC_RELAXED), last_bad_status,
		    __atomic_load_n(&done_count, __ATOMIC_ACQUIRE) > 0, false);
	} else if (test_amps_ok) {
		hakios_dada_amp_status("with the tone");
		hakios_dada_amp_power(false);
	}
	if (__atomic_load_n(&done_count, __ATOMIC_ACQUIRE) == 0) {
		say("the DSP took no period: what iOS plays does not go to it\n");
		return;
	}
	{
		bool has_mic = PE_parse_boot_argn("dadamic", &mic, sizeof(mic));
		mic = dada_audio_mic_resolve(has_mic, mic, nx_aw88261);
	}
	if (mic != 0) {
		mic_mode = mic;
		if (mic == 3) {
			mic_for_ios();
		} else if (mic == 1) {
			mic_test();
		} else if (mic != 2 && mic != 4) {
			say("mic: unknown dadamic=%u (use 4=probe, 2=WCD9395 test, 3=/dev/redwood-mic)\n", mic);
		}
	}
	ring = (int16_t *)kalloc_data(RING_FRAMES * CHANNELS * 2, Z_WAITOK | Z_ZERO);
	if (ring == NULL) {
		return;
	}
	(void)PE_parse_boot_argn("dadaaudio_idle", &dadaaudio_idle_en, sizeof(dadaaudio_idle_en));
	nanoseconds_to_absolutetime(40ull * NSEC_PER_MSEC, &prefill_flush_ticks);
	nanoseconds_to_absolutetime((uint64_t)LOWLAT_PREFILL_FLUSH_MS * NSEC_PER_MSEC, &lowlat_prefill_flush_ticks);
	nanoseconds_to_absolutetime((uint64_t)VOICE_PREFILL_FLUSH_MS * NSEC_PER_MSEC, &voice_prefill_flush_ticks);
	hakios_dada_lowlat_reset_w63(&nx_lowlat_st);
	hakios_dada_aec_reset(&aec_state);
	{
		struct redwood_speaker_dsp_config init_dsp;

		struct hakios_dada_route_plan init_rp;
		uint32_t init_vmode = __atomic_load_n(&voice_mode, __ATOMIC_ACQUIRE);

		hakios_dada_audio_plan_route(__atomic_load_n(&audio_route, __ATOMIC_ACQUIRE), init_vmode, &init_rp);
		hakios_dada_audio_get_dsp_config(&init_dsp);
		redwood_speaker_dsp_reset(&spk_dsp, init_dsp.preset);
		redwood_speaker_dsp_set_config(&spk_dsp, &init_dsp);
		redwood_voice_dl_reset(&voice_dl);
		spk_dsp_applied_gen = __atomic_load_n(&spk_dsp_cfg_gen, __ATOMIC_ACQUIRE);
		redwood_depop_init(&spk_depop, hakios_dada_depop_route_key(init_rp.route, init_vmode), true);
		__atomic_store_n(&spk_depop_silent, 0u, __ATOMIC_RELEASE);
	}
	redwood_audio_set_sink(nx_aw88261 ? "the speakers (SM8750 AudioReach + dual AW88261)" : "the speakers (the audio DSP, dada)", sink);
	if (nx_aw88261) {
		thread_t wthread;

		nx_watcher_stop = false;
		if (kernel_thread_start(nx_amp_watcher_thread, NULL, &wthread) == KERN_SUCCESS) {
			thread_deallocate(wthread);
		} else {
			say("sound: failed to start AW88261 watcher thread\n");
		}
	}
	if (mic == 4) {
		thread_t pthread;

		if (kernel_thread_start(mic_probe_thread, NULL, &pthread) == KERN_SUCCESS) {
			thread_deallocate(pthread);
		} else {
			say("mic: failed to start Stage 1 read-only probe thread\n");
		}
	} else if (mic == 2) {
		thread_t sthread;

		if (kernel_thread_start(mic_swr_thread, NULL, &sthread) == KERN_SUCCESS) {
			thread_deallocate(sthread);
		} else {
			say("mic: failed to start Stage 2 WCD9395 capture thread\n");
		}
	}
	feeder();
}

void hakios_dada_audio_init(void);

void
hakios_dada_audio_init(void)
{
	uint32_t on = 0;
	uint64_t low = 0;
	thread_t thread;

	{
		bool has_on = PE_parse_boot_argn("dadaaudio", &on, sizeof(on));
		on = dada_audio_mode_resolve(has_on, on, audio_is_nx789j_board());
	}
	if (on == 0) {
		return;
	}
	smmu = ml_io_map(APPS_SMMU_PHYS, APPS_SMMU_SIZE);
	if (on < 2) {
		smmu_look();
		return;
	}
	if (!PE_parse_boot_argn("lowdma", &low, sizeof(low)) || low == 0 || (low & 0xfff) || low + BUFFER_BYTES > 0x100000000ULL) {
		say("no memory below 4 GB from the loader (lowdma=): no sound\n");
		return;
	}
	buffer_pa = low;
	dsp_address = low | 1ull << 32;
	buffer = (volatile uint8_t *)ml_io_map_wcomb(low, BUFFER_BYTES);
	for (uint32_t i = 0; i < BUFFER_BYTES; i += 4) {
		*(volatile uint32_t *)(buffer + i) = 0;
	}
	if (kernel_thread_start(audio_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}

#endif /* !HAKIOS_DAUDIO_HOST_TEST */
