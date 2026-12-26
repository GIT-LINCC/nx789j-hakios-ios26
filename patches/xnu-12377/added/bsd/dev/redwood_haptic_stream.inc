/*
 * redwood_haptic_stream.inc -- Per-period first-difference peak strength analyzer and
 * burst/carrier classifier for NX789J (AW86927) & redwood haptics.
 *
 * Adapted from upstream iola1999/hackios-xnu-kernel@25dc261c (annibale_haptic_stream.inc)
 * for Awinic AW86927 RAM + real-time gain control:
 *   - Pure 64-bit integer arithmetic (FP_ARITH=0), zero register I/O, host-testable verbatim.
 *   - Preserves NX789J's SILENT_BELOW=640 noise gate (dynamic `thresh` parameter) to suppress
 *     DSP/filter ring-out tails.
 *   - Computes each LRA motor period's linear strength from its steepest sample-to-sample step
 *     |x[n] - x[n-1]| * (48000 / (2 * pi * f_ref)), yielding amplitude * (f / f_ref) without
 *     floating-point or FFT, guarded by:
 *       (1) previous-period step carry when a low-frequency (< f0/2) period holds no zero crossing;
 *       (2) upper cap at the burst's largest sample (prevents >f0 boost or step-from-silence spikes).
 *   - Classifies sustained bursts past 6 motor periods whose carrier is under 160 Hz as
 *     off-resonance vibrations (weighing against the measured carrier up to 1.5 * T_LRA so
 *     low-pitch ramps such as the 129-134 Hz charger vibration keep their full envelope).
 */

#define HAPTIC_AUDIO_RATE               48000u
#define HAPTIC_STREAM_RING              256u            /* ~1.53 s at 5981 us/period */
#define HAPTIC_STREAM_SAMPLE_UNITS      1000000u
#define HAPTIC_STREAM_TRANSIENT         6u              /* first 6 motor periods: tap / transient window */
#define HAPTIC_STREAM_F0_MIN_HZ         160u            /* carriers below this after 6 periods are off-resonance */
#define HAPTIC_STREAM_STEP_GAIN         ((uint64_t)HAPTIC_AUDIO_RATE * 10000000ULL)
#define HAPTIC_STREAM_TWO_PI_MILLIONTHS 6283185ULL      /* 2 * pi * 10^6 */

#define HAPTIC_NX789J_F0_DECIDHZ        1693u           /* NX789J live stock lra_f0 = 169.3 Hz (cont_f0 169.9 Hz) */
#define HAPTIC_NX789J_PERIOD_US         5907u           /* 10^7 / 1693 */
#define HAPTIC_REDWOOD_F0_DECIDHZ       1700u           /* POCO X5 Pro nominal 170.0 Hz */
#define HAPTIC_REDWOOD_PERIOD_US        5882u           /* 10^7 / 1700 */

#define HAPTIC_STREAM_CYCLE_US          5333u           /* iOS CoreAudio actuator I/O cycle (~256 frames @ 48 kHz) */
#define HAPTIC_STREAM_IDLE_US           (3u * HAPTIC_STREAM_CYCLE_US)
#define HAPTIC_STREAM_TAP_GAP_SAMPLES   216u            /* 4.5 ms @ 48 kHz quiet gap splits rapid taps (>> 44 Hz zero-crossing) */

struct haptic_period_item {
	uint32_t burst_id;                              /* monotonically increasing per burst */
	uint16_t age;                                   /* period index within burst (0, 1, ...) */
	uint16_t strength;                              /* linear strength in 0..32768 */
	uint16_t peak;                                  /* period raw peak in 0..32768 */
	uint16_t drive_us;                              /* drive period (lra_period_us on-res, >lra_period_us off-res) */
	uint16_t sharp_hz;                              /* Wave-64 instantaneous slew-rate frequency (40..400 Hz) */
	uint8_t  gain;                                  /* AW86927 AW_PLAYCFG2 gain (1..top_gain) */
	uint8_t  off_res;                               /* 1 if sustained off-resonance (<160 Hz) segment */
	char     src;                                   /* 'I' = iOS /dev/redwood-haptic, 'P' = kernel pretend */
	uint8_t  reserved[3];                           /* explicit zero pad for deterministic memcmp */
};

struct haptic_stream {
	struct haptic_period_item ring[HAPTIC_STREAM_RING];
	uint32_t head, tail;                            /* queued and taken (unsigned wrap) */
	uint32_t lra_f0_decihz;                         /* calibrated motor f0 in 0.1 Hz */
	uint32_t lra_period_us;                         /* calibrated motor period in us */
	uint32_t drive_max_us;                          /* 1.5 * lra_period_us */
	uint64_t period_units;                          /* lra_period_us * 48000 */
	uint8_t  top_gain;                              /* hardware max gain (0x80 on NX789J) */
	uint8_t  min_tap_gain;                          /* overcome LRA stiction on weakest micro-taps */
	uint8_t  min_loop_gain;                         /* smooth floor for wav4 continuous loop */

	bool     burst;                                 /* a burst is actively being ingested */
	bool     crossed;                               /* current period holds a voiced sign change */
	uint32_t burst_id;                              /* current burst sequence number */
	char     cur_src;                               /* source of current burst */
	uint64_t elapsed;                               /* progress within current period */
	int32_t  last;                                  /* previous PCM sample (0 after flush/end) */
	uint32_t peak;                                  /* current period's max |x[n]| */
	uint32_t step, step_before;                     /* current & previous period's max |x[n] - x[n-1]| */
	uint32_t top;                                   /* burst's max |x[n]| so far */
	uint32_t age;                                   /* periods emitted in current burst */
	uint32_t at;                                    /* samples since burst began */
	uint32_t first_cross, last_cross, crosses;      /* burst voiced sign changes */
	uint32_t win_first_cross, win_last_cross;       /* Wave-13 sliding 6-period carrier window */
	uint32_t win_crosses;
	uint32_t drive_us;                              /* burst's drive period (updated every 6 periods) */
	uint16_t quiet_samples;                         /* consecutive <=thresh samples inside active transient */
	int8_t   sign;                                  /* last voiced sample sign (-1, 0, +1) */

	/* Cumulative telemetry */
	uint32_t peak_in;
	uint32_t last_chunk_peak;                       /* peak |x| of most recent push_pcm chunk */
	uint32_t last_strength;
	uint32_t last_carrier_hz;
	uint32_t periods_emitted;
	uint32_t periods_dropped;
	uint32_t stale_tails_skipped;                   /* Wave-15 superseded TAP decay tails fast-forwarded for fresh tap */
	uint32_t off_res_periods;
	uint32_t low_noise_drops;
	uint32_t bursts_seen;
};

static void
haptic_stream_init(struct haptic_stream *s, bool is_sm8750, uint8_t top_gain)
{
	memset(s, 0, sizeof(*s));
	s->lra_f0_decihz = is_sm8750 ? HAPTIC_NX789J_F0_DECIDHZ : HAPTIC_REDWOOD_F0_DECIDHZ;
	s->lra_period_us = is_sm8750 ? HAPTIC_NX789J_PERIOD_US : HAPTIC_REDWOOD_PERIOD_US;
	s->drive_max_us = s->lra_period_us * 3u / 2u;
	s->period_units = (uint64_t)s->lra_period_us * HAPTIC_AUDIO_RATE;
	s->top_gain = top_gain != 0 ? top_gain : 0x80u;
	s->min_tap_gain = 0x04u;                        /* ~3% minimum: light airy ticks without stiction drop */
	s->min_loop_gain = 0x08u;                       /* ~6% minimum for pre-scaled wav4 continuous loop */
	s->drive_us = s->lra_period_us;
}

static void
haptic_stream_flush(struct haptic_stream *s)
{
	s->tail = s->head;
	s->burst = false;
	s->elapsed = 0;
	s->peak = 0;
	s->step = 0;
	s->step_before = 0;
	s->quiet_samples = 0;
	s->last = 0;
}

static inline uint32_t
haptic_stream_queued(const struct haptic_stream *s)
{
	return s->head - s->tail;
}

static bool
haptic_stream_take_one(struct haptic_stream *s, struct haptic_period_item *out)
{
	if (haptic_stream_queued(s) == 0) {
		return false;
	}
	*out = s->ring[s->tail % HAPTIC_STREAM_RING];
	s->tail++;
	return true;
}

/* Linear gain mapping: strength (0..32768) -> hardware gain [min_gain..top_gain]. */
static uint8_t
haptic_stream_gain_for(const struct haptic_stream *s, uint32_t strength, bool is_loop)
{
	uint32_t top = s->top_gain;
	uint32_t floor_g = is_loop ? s->min_loop_gain : s->min_tap_gain;
	uint32_t g;

	if (strength >= 32768u) {
		return (uint8_t)top;
	}
	g = (strength * top + 16384u) >> 15;
	if (g < floor_g) {
		g = floor_g;
	}
	if (g > top) {
		g = top;
	}
	return (uint8_t)g;
}

/* Pick the optimal factory RAM waveform for a tap based on linear strength (NX789J 4-wav bank). */
static unsigned
haptic_stream_tap_waveform(uint32_t strength, bool is_sm8750, unsigned loaded_wavs)
{
	if (!is_sm8750 || loaded_wavs < 3u) {
		return 1u;
	}
	/*
	 * NX789J haptic_ram.bin decoded waveforms (24 kHz):
	 *   wav 3: 10.3 ms tight crisp micro-tick -> soft swipes & light taps (< 5500)
	 *   wav 2: 11.4 ms crisp medium click     -> switches & medium taps (5500..13999)
	 *   wav 1: 15.3 ms full resonant tap      -> strong taps & long presses (>= 14000)
	 */
	if (strength < 5500u) {
		return 3u;
	}
	if (strength < 14000u) {
		return 2u;
	}
	return 1u;
}

/*
 * Wave-64 CoreHaptics sharpness-aware waveform selector (FP_ARITH=0):
 *   NX789J haptic_ram.bin acoustic profiles (24 kHz):
 *     wav 3: 10.29 ms, ~243 Hz, RMS 71.7 -> ultra-crisp micro-tick (light taps & sharp clicks)
 *     wav 2: 11.38 ms, ~176 Hz, RMS 94.5 -> punchy instant-attack snap (medium & strong sharp impacts)
 *     wav 1: 15.29 ms, ~196 Hz, RMS 69.1 -> fuller warm resonant thump (strong low-sharpness taps)
 *   sharpness_mode == 0 preserves legacy strength-only selection identically.
 */
static unsigned
haptic_stream_tap_waveform_sharp(uint32_t strength, uint32_t sharp_hz,
    bool is_sm8750, unsigned loaded_wavs, uint32_t sharpness_mode)
{
	if (!is_sm8750 || loaded_wavs < 3u) {
		return 1u;
	}
	if (sharpness_mode == 0u) {
		return haptic_stream_tap_waveform(strength, is_sm8750, loaded_wavs);
	}
	if (sharp_hz >= 235u) {
		/* High-sharpness CoreHaptics (keyboard clicks, rigid impacts, camera shutter, crisp switches) */
		return strength < 18000u ? 3u : 2u;
	}
	if (sharp_hz >= 195u) {
		/* Medium-sharpness CoreHaptics (UI toggles, pickers, standard impacts) */
		if (strength < 5500u) {
			return 3u;
		}
		if (strength < 19000u) {
			return 2u;
		}
		return 1u;
	}
	/* Low-sharpness / resonant CoreHaptics (soft swipe, heavy long press, warm thump) */
	if (strength < 5500u) {
		return 3u;
	}
	if (strength < 13000u) {
		return 2u;
	}
	return 1u;
}

/*
 * Wave-64 stock AW86927 VBAT ADC decode, Boost/Bypass PLAYCFG1 selection & ram_vbat_comp
 * (verbatim equations from NX789J stock haptic.ko aw8692x_get_vbat / aw8692x_play_mode /
 * vibrator_work_routine; pure 64-bit integer arithmetic, FP_ARITH=0).
 */
#define HAPTIC_VBAT_MIN_MV              3000u
#define HAPTIC_VBAT_MAX_MV              5500u
#define HAPTIC_VBAT_COMP_REF_MV         4500u   /* stock haptic.ko 0x1194 */
#define HAPTIC_VBAT_DEFAULT_MV          4000u
#define HAPTIC_PLAYCFG1_BST_EN          0x80u   /* AW8692X_BIT_PLAYCFG1_BST_MODE_BOOST */

static inline uint32_t
haptic_aw8692x_vbat_from_regs(uint8_t reg4f, uint8_t reg50)
{
	uint32_t code = (((uint32_t)reg4f & 0x03u) << 8) | (uint32_t)reg50;
	uint32_t mv;

	if (code == 0u) {
		return 0u;
	}
	mv = (code * 6075u) >> 10;
	if (code >= 0x3a0u || mv > HAPTIC_VBAT_MAX_MV) {
		mv = HAPTIC_VBAT_MAX_MV;
	}
	if (mv < HAPTIC_VBAT_MIN_MV) {
		mv = HAPTIC_VBAT_MIN_MV;
	}
	return mv;
}

static inline uint8_t
haptic_w64_playcfg1_for(uint8_t base_vmax, bool is_sm8750, bool forever, uint32_t boost_en)
{
	uint8_t v = (uint8_t)(base_vmax & 0x7fu);

	if (is_sm8750 && !forever && boost_en != 0u) {
		return (uint8_t)(v | HAPTIC_PLAYCFG1_BST_EN);
	}
	return v;
}

static inline uint8_t
haptic_w64_compensate_gain(uint8_t raw_gain, uint8_t top_gain, uint32_t vbat_mv,
    bool boost_active, uint32_t vbat_comp_en, uint32_t gain_scale_pct)
{
	uint32_t g = raw_gain;
	uint32_t top = top_gain != 0u ? top_gain : 0x80u;
	uint32_t scale = gain_scale_pct;

	if (g == 0u) {
		g = 1u;
	}
	if (scale < 50u) {
		scale = 50u;
	} else if (scale > 100u) {
		scale = 100u;
	}
	if (scale != 100u) {
		g = (g * scale + 50u) / 100u;
		if (g < 1u) {
			g = 1u;
		}
	}
	if (!boost_active && vbat_comp_en != 0u &&
	    vbat_mv >= HAPTIC_VBAT_MIN_MV && vbat_mv < HAPTIC_VBAT_COMP_REF_MV) {
		g = (g * HAPTIC_VBAT_COMP_REF_MV + (vbat_mv >> 1)) / vbat_mv;
	}
	if (g > top) {
		g = top;
	}
	if (g == 0u) {
		g = 1u;
	}
	return (uint8_t)g;
}

/*
 * Wave-15 exact AW86927 RAM tap completion horizon (waveform duration + ~0.7 ms brake margin).
 * Enables single-shot standby wakeup instead of 4 ms I2C polling during rapid typing bursts.
 */
static inline uint32_t
haptic_stream_tap_duration_us(unsigned wav, bool is_sm8750)
{
	if (!is_sm8750) {
		return 16000u;
	}
	if (wav == 3u) {
		return 11000u;                          /* wav 3 = 10.3 ms micro-tick */
	}
	if (wav == 2u) {
		return 12000u;                          /* wav 2 = 11.4 ms crisp click */
	}
	return 16000u;                                  /* wav 1 = 15.3 ms resonant tap */
}

/*
 * Wave-15 O(1) bounded lookahead for rapid typing (15..25+ taps/s):
 * Returns true if a newer burst_id is already queued behind any trailing transient periods
 * of active_burst_id. Never scans beyond HAPTIC_STREAM_TRANSIENT + 1 slots.
 */
static inline bool
haptic_stream_has_newer_burst(const struct haptic_stream *s, uint32_t active_burst_id)
{
	uint32_t q = haptic_stream_queued(s);
	uint32_t lim = q < (HAPTIC_STREAM_TRANSIENT + 1u) ? q : (HAPTIC_STREAM_TRANSIENT + 1u);

	for (uint32_t i = 0; i < lim; i++) {
		if (s->ring[(s->tail + i) % HAPTIC_STREAM_RING].burst_id != active_burst_id) {
			return true;
		}
	}
	return false;
}

/*
 * Wave-15 zero-tap-drop stale tail fast-forward:
 * While in TAP state, if a fresher tap (burst_id != active_burst_id) is already queued behind
 * trailing transient decay periods (age < HAPTIC_STREAM_TRANSIENT) of the already-fired tap,
 * skip only those superseded trailing periods so the next keystroke fires with zero tail lag
 * and zero ring backlog (never skips any new burst_id and never skips LOOP age >= 6).
 */
static inline uint32_t
haptic_stream_skip_stale_tap_tail(struct haptic_stream *s, uint32_t active_burst_id)
{
	uint32_t skipped = 0;

	if (s == NULL || !haptic_stream_has_newer_burst(s, active_burst_id)) {
		return 0u;
	}
	while (haptic_stream_queued(s) > 0u) {
		const struct haptic_period_item *it = &s->ring[s->tail % HAPTIC_STREAM_RING];
		if (it->burst_id != active_burst_id || it->age >= HAPTIC_STREAM_TRANSIENT) {
			break;
		}
		s->tail++;
		skipped++;
	}
	s->stale_tails_skipped += skipped;
	return skipped;
}

static void
haptic_stream_begin(struct haptic_stream *s, char src)
{
	s->burst = true;
	s->crossed = false;
	s->burst_id++;
	s->cur_src = src;
	s->elapsed = 0;
	s->peak = 0;
	s->step = 0;
	s->step_before = 0;
	s->top = 0;
	s->age = 0;
	s->at = 0;
	s->first_cross = 0;
	s->last_cross = 0;
	s->crosses = 0;
	s->win_first_cross = 0;
	s->win_last_cross = 0;
	s->win_crosses = 0;
	s->drive_us = s->lra_period_us;
	s->quiet_samples = 0;
	s->sign = 0;
	s->bursts_seen++;
}

static uint32_t
haptic_stream_span_to_drive_us(const struct haptic_stream *s, uint32_t first_c,
    uint32_t last_c, uint32_t count)
{
	uint64_t span, denom;
	uint32_t us;

	if (count < 3u || last_c <= first_c) {
		return 0u;
	}
	span = (uint64_t)(last_c - first_c);
	denom = (uint64_t)HAPTIC_AUDIO_RATE * (uint64_t)(count - 1u);
	us = (uint32_t)((span * 2000000ULL) / denom);
	if (us <= 1000000u / HAPTIC_STREAM_F0_MIN_HZ) {
		return s->lra_period_us;
	}
	if (us > s->drive_max_us) {
		us = s->drive_max_us;
	}
	return us;
}

static uint32_t
haptic_stream_carrier_us(const struct haptic_stream *s)
{
	uint32_t us = haptic_stream_span_to_drive_us(s, s->win_first_cross,
	    s->win_last_cross, s->win_crosses);

	if (us != 0u) {
		return us;
	}
	us = haptic_stream_span_to_drive_us(s, s->first_cross, s->last_cross, s->crosses);
	return us != 0u ? us : s->lra_period_us;
}

static uint32_t
haptic_stream_measured_hz(const struct haptic_stream *s)
{
	if (s->crosses < 2u || s->last_cross <= s->first_cross) {
		return s->lra_f0_decihz / 10u;
	}
	uint64_t num = (uint64_t)(s->crosses - 1u) * HAPTIC_AUDIO_RATE;
	uint64_t den = 2ULL * (uint64_t)(s->last_cross - s->first_cross);
	return den ? (uint32_t)(num / den) : (s->lra_f0_decihz / 10u);
}

static uint16_t
haptic_stream_calc_sharp_hz(uint32_t step, uint32_t p_peak, bool crossed, uint32_t fallback_hz)
{
	uint64_t denom, hz;
	uint32_t fb = fallback_hz < 40u ? 40u : (fallback_hz > 400u ? 400u : fallback_hz);

	if (p_peak == 0u || step == 0u) {
		return (uint16_t)fb;
	}
	denom = HAPTIC_STREAM_TWO_PI_MILLIONTHS * (uint64_t)p_peak;
	hz = ((uint64_t)step * ((uint64_t)HAPTIC_AUDIO_RATE * 1000000ULL) + (denom >> 1)) / denom;
	if (!crossed && hz > fb) {
		/* Guard DC step-from-silence spikes without discarding genuine sub-f0 soft swipes */
		hz = fb;
	}
	if (hz < 40u) {
		hz = 40u;
	} else if (hz > 400u) {
		hz = 400u;
	}
	return (uint16_t)hz;
}

static uint32_t
haptic_stream_strength(struct haptic_stream *s, uint32_t drive_us,
    uint32_t *period_peak_out, uint16_t *sharp_hz_out)
{
	uint32_t p_peak = s->peak;
	bool was_crossed = s->crossed;
	uint32_t step = (was_crossed || s->step >= s->step_before) ? s->step : s->step_before;
	uint32_t decihz = (drive_us == s->lra_period_us || drive_us == 0) ?
	    s->lra_f0_decihz : (10000000u / drive_us);
	uint64_t strength;

	if (decihz < 400u) {
		decihz = 400u;
	}
	strength = ((uint64_t)step * HAPTIC_STREAM_STEP_GAIN) /
	    (HAPTIC_STREAM_TWO_PI_MILLIONTHS * (uint64_t)decihz);
	if (p_peak > s->top) {
		s->top = p_peak;
	}
	if (sharp_hz_out != NULL) {
		*sharp_hz_out = haptic_stream_calc_sharp_hz(s->step, p_peak, was_crossed, decihz / 10u);
	}
	s->step_before = s->step;
	s->step = 0;
	s->peak = 0;
	s->crossed = false;
	if (period_peak_out != NULL) {
		*period_peak_out = p_peak;
	}
	return strength < s->top ? (uint32_t)strength : s->top;
}

static void
haptic_stream_emit_period(struct haptic_stream *s)
{
	uint32_t period_peak = 0;
	uint16_t sharp_hz = 0;
	uint32_t strength;
	bool is_loop;
	bool off_res;
	uint8_t gain;

	if (s->age >= HAPTIC_STREAM_TRANSIENT &&
	    (s->age % HAPTIC_STREAM_TRANSIENT) == 0u) {
		uint32_t win_us = haptic_stream_span_to_drive_us(s, s->win_first_cross,
		    s->win_last_cross, s->win_crosses);
		if (win_us != 0u) {
			s->drive_us = win_us;
		} else if (s->age == HAPTIC_STREAM_TRANSIENT) {
			s->drive_us = haptic_stream_carrier_us(s);
		}
		s->win_first_cross = 0;
		s->win_last_cross = 0;
		s->win_crosses = 0;
	}
	strength = haptic_stream_strength(s, s->drive_us, &period_peak, &sharp_hz);
	is_loop = (s->age >= HAPTIC_STREAM_TRANSIENT);
	off_res = (s->drive_us > s->lra_period_us);
	gain = haptic_stream_gain_for(s, strength, is_loop);

	s->last_strength = strength;
	s->last_carrier_hz = haptic_stream_measured_hz(s);
	if (off_res) {
		s->off_res_periods++;
	}
	if (haptic_stream_queued(s) < HAPTIC_STREAM_RING) {
		struct haptic_period_item *it = &s->ring[s->head % HAPTIC_STREAM_RING];
		it->burst_id = s->burst_id;
		it->age = (uint16_t)(s->age > 0xffffu ? 0xffffu : s->age);
		it->strength = (uint16_t)(strength > 32768u ? 32768u : strength);
		it->peak = (uint16_t)(period_peak > 32768u ? 32768u : period_peak);
		it->drive_us = (uint16_t)(s->drive_us > 0xffffu ? 0xffffu : s->drive_us);
		it->sharp_hz = sharp_hz;
		it->gain = gain;
		it->off_res = off_res ? 1u : 0u;
		it->src = s->cur_src;
		it->reserved[0] = 0u;
		it->reserved[1] = 0u;
		it->reserved[2] = 0u;
		s->head++;
	} else {
		s->periods_dropped++;
	}
	s->age++;
	s->periods_emitted++;
}

static void
haptic_stream_end(struct haptic_stream *s, uint32_t thresh)
{
	if (s->burst && s->peak > thresh) {
		haptic_stream_emit_period(s);
	}
	s->burst = false;
	s->elapsed = 0;
	s->peak = 0;
	s->step = 0;
	s->step_before = 0;
	s->quiet_samples = 0;
	s->last = 0;
}

/* Feed 48 kHz mono 16-bit PCM samples. Returns true if at least one period was queued. */
static bool
haptic_stream_push_pcm(struct haptic_stream *s, const int16_t *pcm, uint32_t count, uint32_t thresh)
{
	uint32_t start_head = s->head;
	uint32_t chunk_peak = 0;
	uint32_t cross_thresh = (thresh >> 2) > 64u ? (thresh >> 2) : 64u;

	if (cross_thresh > thresh) {
		cross_thresh = thresh;
	}
	for (uint32_t i = 0; i < count; i++) {
		int32_t x = pcm[i];
		uint32_t mag = (uint32_t)(x < 0 ? -x : x);
		uint32_t diff = (uint32_t)(x > s->last ? x - s->last : s->last - x);

		s->last = x;
		if (mag > chunk_peak) {
			chunk_peak = mag;
		}
		if (!s->burst) {
			if (mag <= thresh) {
				continue;
			}
			haptic_stream_begin(s, 'I');
		}
		if (mag <= thresh) {
			if (s->quiet_samples < 0xffffu) {
				s->quiet_samples++;
			}
			if (s->age < HAPTIC_STREAM_TRANSIENT &&
			    s->quiet_samples >= HAPTIC_STREAM_TAP_GAP_SAMPLES) {
				if (s->peak > thresh) {
					haptic_stream_emit_period(s);
				}
				s->burst = false;
				s->elapsed = 0;
				s->peak = 0;
				s->step = 0;
				s->step_before = 0;
				s->quiet_samples = 0;
				continue;
			}
		} else {
			s->quiet_samples = 0;
		}
		if (mag > cross_thresh) {
			int8_t sign = x < 0 ? -1 : 1;
			bool crossing = (s->sign != 0 && sign != s->sign);

			if (crossing) {
				if (s->crosses == 0) {
					s->first_cross = s->at;
				}
				s->last_cross = s->at;
				s->crosses++;
				if (s->win_crosses == 0) {
					s->win_first_cross = s->at;
				}
				s->win_last_cross = s->at;
				s->win_crosses++;
			}
			s->crossed |= crossing;
			s->sign = sign;
		}
		if (mag > s->peak) {
			s->peak = mag;
		}
		if (diff > s->step) {
			s->step = diff;
		}
		if (mag > s->peak_in) {
			s->peak_in = mag;
		}
		s->at++;
		s->elapsed += HAPTIC_STREAM_SAMPLE_UNITS;
		if (s->elapsed >= s->period_units) {
			s->elapsed -= s->period_units;
			if (s->peak <= thresh) {
				s->burst = false;
				s->peak = 0;
				s->step = 0;
				s->step_before = 0;
			} else {
				haptic_stream_emit_period(s);
			}
		}
	}
	s->last_chunk_peak = chunk_peak;
	if (chunk_peak > 0 && chunk_peak <= thresh && s->head == start_head && !s->burst) {
		s->low_noise_drops++;
	}
	return s->head != start_head;
}

/* Synthetic crisp 2-period tap (used by redwood_haptic_pretend for RedMagic alert slider & mic_tap). */
static bool
haptic_stream_push_pretend(struct haptic_stream *s, uint32_t peak, uint32_t thresh)
{
	if (peak <= thresh) {
		s->burst = false;
		s->elapsed = 0;
		s->peak = 0;
		s->last = 0;
		return false;
	}
	if (peak > 32768u) {
		peak = 32768u;
	}
	haptic_stream_begin(s, 'P');
	s->top = peak;
	s->peak = peak;
	if (peak > s->peak_in) {
		s->peak_in = peak;
	}
	uint8_t gain = haptic_stream_gain_for(s, peak, false);
	s->last_strength = peak;
	s->last_carrier_hz = s->lra_f0_decihz / 10u;
	for (unsigned k = 0; k < 2u; k++) {
		if (haptic_stream_queued(s) < HAPTIC_STREAM_RING) {
			struct haptic_period_item *it = &s->ring[s->head % HAPTIC_STREAM_RING];
			it->burst_id = s->burst_id;
			it->age = (uint16_t)k;
			it->strength = (uint16_t)peak;
			it->peak = (uint16_t)peak;
			it->drive_us = (uint16_t)s->lra_period_us;
			it->sharp_hz = (uint16_t)(s->lra_f0_decihz / 10u);
			it->gain = gain;
			it->off_res = 0;
			it->src = 'P';
			it->reserved[0] = 0u;
			it->reserved[1] = 0u;
			it->reserved[2] = 0u;
			s->head++;
		} else {
			s->periods_dropped++;
		}
		s->age++;
		s->periods_emitted++;
	}
	s->burst = false;
	s->peak = 0;
	s->last = 0;
	return true;
}
