/*
 * redwood_speaker_dsp.h -- Pure fixed-point (FP_ARITH=0) audio DSP engine for NX789J dual AW88261:
 *   1. 5-Band Cascaded Q30 Direct-Form-I Biquad EQ (48 kHz, 24-bit Q8 internal dynamic range,
 *      symmetric rounding -> zero limit-cycle noise, 4 presets: BYPASS / MUSIC / VOICE / GAME).
 *   2. Asymmetric Dual-Speaker Stereo Field Balance (independent Q15 L/R trims for bottom 0x35 vs
 *      top 0x34 cavities, Mid-Side stereo width enhancer, 0..8 sample inter-channel phase align).
 *   3. Stereo-Linked Soft-Knee Q15/Q31 DRC Compressor + Zero-Clipping Instant Peak Limiter
 *      (strictly bounds |L|, |R| <= ceiling_q0 < 32767 -> 0 clipped samples under any EQ boost).
 *   4. De-Pop Crossfade Ramp Engine (480 samples = 10 ms Q15 fade-in / fade-out for glitch-free
 *      hot switching across SPEAKER <-> RECEIVER <-> BT A2DP <-> BT HFP <-> USB-C).
 *
 * Strictly zero floating-point instructions (FP_ARITH=0), zero 128-bit division helpers,
 * zero signed left-shift UB, safe in both XNU kernel and host ASan+UBSan builds.
 */
#ifndef _BSD_DEV_REDWOOD_SPEAKER_DSP_H_
#define _BSD_DEV_REDWOOD_SPEAKER_DSP_H_

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#define REDWOOD_DSP_BANDS               5u
#define REDWOOD_DSP_MAX_DELAY           8u
#define REDWOOD_DSP_DEPOP_FRAMES        480u    /* 10 ms @ 48 kHz */

#define REDWOOD_DSP_PRESET_BYPASS       0u
#define REDWOOD_DSP_PRESET_MUSIC        1u
#define REDWOOD_DSP_PRESET_VOICE        2u
#define REDWOOD_DSP_PRESET_GAME         3u
#define REDWOOD_DSP_PRESET_MAX          REDWOOD_DSP_PRESET_GAME

#define REDWOOD_DSP_Q15_ONE             32768u
#define REDWOOD_DSP_DEFAULT_TRIM_L      30800u  /* -0.54 dB on larger bottom 0x35 cavity */
#define REDWOOD_DSP_DEFAULT_TRIM_R      32768u  /*  0.00 dB on top 0x34 cavity */
#define REDWOOD_DSP_DEFAULT_WIDTH_MUSIC 36700u  /* 1.12x gentle stereo widening */
#define REDWOOD_DSP_DEFAULT_WIDTH_VOICE 32768u  /* 1.00x neutral */
#define REDWOOD_DSP_DEFAULT_WIDTH_GAME  40960u  /* 1.25x spatial stage widening */
#define REDWOOD_DSP_DEFAULT_DRC_THRESH  8231u   /* -12.0 dBFS */
#define REDWOOD_DSP_DEFAULT_CEILING     30920u  /* -0.50 dBFS strict zero-clipping ceiling */

#ifndef REDWOOD_SPEAKER_DSP_CONFIG_DEFINED
#define REDWOOD_SPEAKER_DSP_CONFIG_DEFINED
struct redwood_speaker_dsp_config {
	uint32_t preset;        /* REDWOOD_DSP_PRESET_*: 0=BYPASS, 1=MUSIC, 2=VOICE, 3=GAME */
	uint32_t eq_enable;     /* 0/1 */
	uint32_t drc_enable;    /* 0/1 */
	uint32_t stereo_enable; /* 0/1 */
	uint32_t trim_l_q15;    /* 16384..46341 (-6 dB .. +3 dB; 0 = preset default) */
	uint32_t trim_r_q15;    /* 16384..46341 (-6 dB .. +3 dB; 0 = preset default) */
	uint32_t width_q15;     /* 16384..49152 (0.5x .. 1.5x; 0 = preset default) */
	uint32_t drc_thresh;    /* 2048..28000 (0 = default 8231 = -12 dBFS) */
	uint32_t drc_ceiling;   /* 8192..32000 (0 = default 30920 = -0.5 dBFS) */
	uint8_t  delay_l;       /* 0..8 samples @ 48 kHz */
	uint8_t  delay_r;       /* 0..8 samples @ 48 kHz */
	uint16_t reserved;
};
#endif

struct redwood_biquad_q30 {
	int64_t b0, b1, b2, a1, a2;
};

struct redwood_biquad_ch_state {
	int64_t x1, x2, y1, y2; /* Q8 internal samples (1/256 of int16 sample) */
};

struct redwood_speaker_dsp_stats {
	uint64_t frames;
	uint64_t drc_active_frames;
	uint64_t limiter_hits;
	uint64_t clipped_samples;
	uint32_t min_gain_q15;
	uint32_t peak_in;
	uint32_t peak_out;
};

struct redwood_speaker_dsp_state {
	struct redwood_speaker_dsp_config cfg;
	struct redwood_biquad_ch_state bq[REDWOOD_DSP_BANDS][2];
	int32_t delay_buf[2][REDWOOD_DSP_MAX_DELAY];
	uint32_t delay_pos;
	uint32_t env_q15;       /* stereo-linked peak envelope in sample units * 256 (Q8) */
	uint32_t gain_q15;      /* smoothed DRC gain in Q15 (<= 32768) */
	struct redwood_speaker_dsp_stats stats;
};

enum redwood_depop_mode {
	REDWOOD_DEPOP_SILENT = 0,
	REDWOOD_DEPOP_FADING_IN = 1,
	REDWOOD_DEPOP_OPEN = 2,
	REDWOOD_DEPOP_FADING_OUT = 3,
};

struct redwood_depop_ramp {
	uint32_t mode;          /* enum redwood_depop_mode */
	uint32_t gain_q15;      /* 0 .. 32768 */
	uint32_t step_q15;      /* per-sample ramp increment (~68 for 480 samples = 10 ms) */
	uint32_t transitions;
	uint32_t active_route;  /* committed route currently rendered to local I2S */
	uint32_t target_route;  /* requested route waiting for fade-out completion */
	bool     pending_switch;
};

static inline int64_t
redwood_dsp_rshift_sym(int64_t v, unsigned shift)
{
	int64_t half = 1LL << (shift - 1u);

	if (v >= 0) {
		return (v + half) >> shift;
	}
	return -(((-v) + half) >> shift);
}

static inline int16_t
redwood_dsp_sat16(int32_t v)
{
	if (v > 32767) {
		return 32767;
	}
	if (v < -32768) {
		return -32768;
	}
	return (int16_t)v;
}

/*
 * Exact 48 kHz Q30 RBJ biquad tables verified for Jury pole stability (|a2|<1, |a1|<1+a2):
 *   MUSIC: 180 Hz LS(+1.5dB), 350 Hz PK(+2.0dB,Q1.1), 1.2 kHz PK(-2.0dB,Q1.6),
 *          3.6 kHz PK(+1.8dB,Q1.4), 9.0 kHz HS(+1.5dB)
 *   VOICE: 260 Hz LS(-4.0dB), 800 Hz PK(+1.0dB,Q1.0), 2.4 kHz PK(+2.5dB,Q1.2),
 *          5.5 kHz PK(-1.5dB,Q1.5), 9.0 kHz HS(-3.0dB)
 *   GAME:  180 Hz LS(+2.0dB), 420 Hz PK(-1.5dB,Q1.4), 1.8 kHz PK(+1.5dB,Q1.3),
 *          4.5 kHz PK(+2.2dB,Q1.2), 10 kHz HS(+1.8dB)
 */
static inline const struct redwood_biquad_q30 *
redwood_dsp_preset_table(uint32_t preset)
{
	static const struct redwood_biquad_q30 k_music[REDWOOD_DSP_BANDS] = {
		{ 1075571257LL, -2106886376LL, 1031952853LL, -2106936950LL, 1033731712LL },
		{ 1078806161LL, -2106153182LL, 1029559368LL, -2106153182LL, 1034623705LL },
		{ 1062258543LL, -2010753263LL,  973559013LL, -2010753263LL,  962075732LL },
		{ 1105275218LL, -1669390065LL,  768325053LL, -1669390065LL,  799858447LL },
		{ 1192539321LL,  -566413907LL,  159563924LL,  -414270836LL,  126218351LL },
	};
	static const struct redwood_biquad_q30 k_voice[REDWOOD_DSP_BANDS] = {
		{ 1066707028LL, -2079199546LL, 1013449434LL, -2078919699LL, 1006694485LL },
		{ 1079902289LL, -2035296714LL,  966605408LL, -2035296714LL,  972765873LL },
		{ 1109665903LL, -1837498951LL,  822394830LL, -1837498951LL,  858318910LL },
		{ 1040824404LL, -1302484645LL,  691572088LL, -1302484645LL,  658654668LL },
		{  870511845LL,  -296259335LL,   95577181LL,  -556642382LL,  152730249LL },
	};
	static const struct redwood_biquad_q30 k_game[REDWOOD_DSP_BANDS] = {
		{ 1076183343LL, -2107429099LL, 1031902284LL, -2107496614LL, 1034276288LL },
		{ 1070174572LL, -2099324095LL, 1032326196LL, -2099324095LL, 1028758945LL },
		{ 1089143106LL, -1929256556LL,  894933649LL, -1929256556LL,  910334930LL },
		{ 1126172699LL, -1483088665LL,  657522872LL, -1483088665LL,  709953747LL },
		{ 1208711317LL,  -411356537LL,  133507258LL,  -247248663LL,  104368877LL },
	};

	switch (preset) {
	case REDWOOD_DSP_PRESET_MUSIC:
		return k_music;
	case REDWOOD_DSP_PRESET_VOICE:
		return k_voice;
	case REDWOOD_DSP_PRESET_GAME:
		return k_game;
	default:
		return NULL;
	}
}

static inline void
redwood_speaker_dsp_default_config(uint32_t preset, struct redwood_speaker_dsp_config *out)
{
	if (out == NULL) {
		return;
	}
	if (preset > REDWOOD_DSP_PRESET_MAX) {
		preset = REDWOOD_DSP_PRESET_MUSIC;
	}
	memset(out, 0, sizeof(*out));
	out->preset = preset;
	out->eq_enable = (preset != REDWOOD_DSP_PRESET_BYPASS) ? 1u : 0u;
	out->drc_enable = (preset != REDWOOD_DSP_PRESET_BYPASS) ? 1u : 0u;
	out->stereo_enable = (preset == REDWOOD_DSP_PRESET_MUSIC || preset == REDWOOD_DSP_PRESET_GAME) ? 1u : 0u;
	out->trim_l_q15 = (preset == REDWOOD_DSP_PRESET_BYPASS) ? REDWOOD_DSP_Q15_ONE : REDWOOD_DSP_DEFAULT_TRIM_L;
	out->trim_r_q15 = REDWOOD_DSP_DEFAULT_TRIM_R;
	out->width_q15 = (preset == REDWOOD_DSP_PRESET_GAME) ? REDWOOD_DSP_DEFAULT_WIDTH_GAME :
	    (preset == REDWOOD_DSP_PRESET_MUSIC) ? REDWOOD_DSP_DEFAULT_WIDTH_MUSIC : REDWOOD_DSP_DEFAULT_WIDTH_VOICE;
	out->drc_thresh = REDWOOD_DSP_DEFAULT_DRC_THRESH;
	out->drc_ceiling = REDWOOD_DSP_DEFAULT_CEILING;
	out->delay_l = 0u;
	out->delay_r = 0u;
}

static inline void
redwood_speaker_dsp_sanitize_config(const struct redwood_speaker_dsp_config *in,
    struct redwood_speaker_dsp_config *out)
{
	struct redwood_speaker_dsp_config def;
	uint32_t preset = (in != NULL && in->preset <= REDWOOD_DSP_PRESET_MAX) ? in->preset : REDWOOD_DSP_PRESET_MUSIC;

	redwood_speaker_dsp_default_config(preset, &def);
	if (in == NULL) {
		*out = def;
		return;
	}
	*out = def;
	out->eq_enable = (preset != REDWOOD_DSP_PRESET_BYPASS && in->eq_enable != 0u) ? 1u : 0u;
	out->drc_enable = (preset != REDWOOD_DSP_PRESET_BYPASS && in->drc_enable != 0u) ? 1u : 0u;
	out->stereo_enable = (preset != REDWOOD_DSP_PRESET_BYPASS && in->stereo_enable != 0u) ? 1u : 0u;
	if (in->trim_l_q15 >= 16384u && in->trim_l_q15 <= 46341u) {
		out->trim_l_q15 = in->trim_l_q15;
	}
	if (in->trim_r_q15 >= 16384u && in->trim_r_q15 <= 46341u) {
		out->trim_r_q15 = in->trim_r_q15;
	}
	if (in->width_q15 >= 16384u && in->width_q15 <= 49152u) {
		out->width_q15 = in->width_q15;
	}
	if (in->drc_thresh >= 2048u && in->drc_thresh <= 28000u) {
		out->drc_thresh = in->drc_thresh;
	}
	if (in->drc_ceiling >= 8192u && in->drc_ceiling <= 32000u) {
		out->drc_ceiling = in->drc_ceiling;
	}
	if (out->drc_thresh >= out->drc_ceiling) {
		out->drc_thresh = out->drc_ceiling / 2u;
	}
	out->delay_l = (in->delay_l <= REDWOOD_DSP_MAX_DELAY) ? in->delay_l : 0u;
	out->delay_r = (in->delay_r <= REDWOOD_DSP_MAX_DELAY) ? in->delay_r : 0u;
}

static inline void
redwood_speaker_dsp_reset(struct redwood_speaker_dsp_state *st, uint32_t preset)
{
	if (st == NULL) {
		return;
	}
	memset(st, 0, sizeof(*st));
	redwood_speaker_dsp_default_config(preset, &st->cfg);
	st->gain_q15 = REDWOOD_DSP_Q15_ONE;
	st->stats.min_gain_q15 = REDWOOD_DSP_Q15_ONE;
}

/* Clear biquad, micro-delay, and DRC envelope history on zero-crossing route switch while preserving cfg & stats. */
static inline void
redwood_speaker_dsp_clear_history(struct redwood_speaker_dsp_state *st)
{
	if (st == NULL) {
		return;
	}
	memset(st->bq, 0, sizeof(st->bq));
	memset(st->delay_buf, 0, sizeof(st->delay_buf));
	st->delay_pos = 0u;
	st->env_q15 = 0u;
	st->gain_q15 = REDWOOD_DSP_Q15_ONE;
}

static inline void
redwood_speaker_dsp_set_config(struct redwood_speaker_dsp_state *st,
    const struct redwood_speaker_dsp_config *cfg)
{
	struct redwood_speaker_dsp_config clean;

	if (st == NULL) {
		return;
	}
	redwood_speaker_dsp_sanitize_config(cfg, &clean);
	if (clean.preset != st->cfg.preset) {
		memset(st->bq, 0, sizeof(st->bq));
	}
	if (clean.delay_l != st->cfg.delay_l || clean.delay_r != st->cfg.delay_r) {
		memset(st->delay_buf, 0, sizeof(st->delay_buf));
		st->delay_pos = 0u;
	}
	st->cfg = clean;
}

/*
 * In-place stereo 16-bit PCM DSP chain:
 *   5-Band Q30 Biquad EQ -> Stereo Field Balance (L/R trim + M/S width + micro-delay)
 *   -> Stereo-Linked Soft-Knee DRC + Zero-Clipping Peak Limiter.
 */
static inline void
redwood_speaker_dsp_process(struct redwood_speaker_dsp_state *st, int16_t *pcm, uint32_t frames)
{
	const struct redwood_biquad_q30 *tbl;
	uint32_t thresh, ceiling, trim_l, trim_r, width;
	bool do_eq, do_stereo, do_drc;

	if (st == NULL || pcm == NULL || frames == 0u) {
		return;
	}
	if (st->cfg.preset == REDWOOD_DSP_PRESET_BYPASS) {
		st->stats.frames += frames;
		return;
	}
	tbl = redwood_dsp_preset_table(st->cfg.preset);
	do_eq = (st->cfg.eq_enable != 0u && tbl != NULL);
	do_stereo = (st->cfg.stereo_enable != 0u);
	do_drc = (st->cfg.drc_enable != 0u);
	trim_l = st->cfg.trim_l_q15;
	trim_r = st->cfg.trim_r_q15;
	width = st->cfg.width_q15;
	thresh = st->cfg.drc_thresh;
	ceiling = st->cfg.drc_ceiling;

	for (uint32_t n = 0; n < frames; n++) {
		int32_t in_l = (int32_t)pcm[2u * n];
		int32_t in_r = (int32_t)pcm[2u * n + 1u];
		uint32_t abs_in_l = (uint32_t)(in_l < 0 ? -in_l : in_l);
		uint32_t abs_in_r = (uint32_t)(in_r < 0 ? -in_r : in_r);
		uint32_t pin = abs_in_l > abs_in_r ? abs_in_l : abs_in_r;

		if (pin > st->stats.peak_in) {
			st->stats.peak_in = pin;
		}

		/* Stage 1: 5-Band Q30 Direct-Form-I Cascaded Biquad EQ (Q8 internal precision) */
		int64_t ch[2] = { (int64_t)in_l * 256LL, (int64_t)in_r * 256LL };
		if (do_eq) {
			for (uint32_t b = 0; b < REDWOOD_DSP_BANDS; b++) {
				const struct redwood_biquad_q30 *c = &tbl[b];
				for (uint32_t k = 0; k < 2u; k++) {
					struct redwood_biquad_ch_state *s = &st->bq[b][k];
					int64_t x = ch[k];
					int64_t acc = c->b0 * x + c->b1 * s->x1 + c->b2 * s->x2 -
					    c->a1 * s->y1 - c->a2 * s->y2;
					int64_t y = redwood_dsp_rshift_sym(acc, 30u);

					/* Clamp Q8 intermediate to +-2^24 (~+-65536 samples) to prevent runaway */
					if (y > 16777216LL) {
						y = 16777216LL;
					} else if (y < -16777216LL) {
						y = -16777216LL;
					}
					s->x2 = s->x1;
					s->x1 = x;
					s->y2 = s->y1;
					s->y1 = y;
					ch[k] = y;
				}
			}
		}

		int32_t sl = (int32_t)redwood_dsp_rshift_sym(ch[0], 8u);
		int32_t sr = (int32_t)redwood_dsp_rshift_sym(ch[1], 8u);

		/* Stage 2: Stereo Field Balance (M/S width + asymmetric L/R trim + micro-delay align) */
		if (do_stereo) {
			int32_t mid = (sl + sr) / 2;
			int32_t side = (sl - sr) / 2;
			int32_t wside = (int32_t)redwood_dsp_rshift_sym((int64_t)side * (int64_t)width, 15u);

			sl = mid + wside;
			sr = mid - wside;
			sl = (int32_t)redwood_dsp_rshift_sym((int64_t)sl * (int64_t)trim_l, 15u);
			sr = (int32_t)redwood_dsp_rshift_sym((int64_t)sr * (int64_t)trim_r, 15u);

			uint32_t wpos = st->delay_pos & (REDWOOD_DSP_MAX_DELAY - 1u);
			int32_t dl_in = sl;
			int32_t dr_in = sr;
			if (st->cfg.delay_l > 0u) {
				uint32_t rpos = (st->delay_pos - st->cfg.delay_l) & (REDWOOD_DSP_MAX_DELAY - 1u);
				sl = st->delay_buf[0][rpos];
			}
			if (st->cfg.delay_r > 0u) {
				uint32_t rpos = (st->delay_pos - st->cfg.delay_r) & (REDWOOD_DSP_MAX_DELAY - 1u);
				sr = st->delay_buf[1][rpos];
			}
			st->delay_buf[0][wpos] = dl_in;
			st->delay_buf[1][wpos] = dr_in;
			st->delay_pos++;
		}

		/* Stage 3: Stereo-Linked Soft-Knee DRC + Zero-Clipping Peak Limiter */
		if (do_drc) {
			uint32_t al = (uint32_t)(sl < 0 ? -sl : sl);
			uint32_t ar = (uint32_t)(sr < 0 ? -sr : sr);
			uint32_t peak = al > ar ? al : ar;
			uint32_t peak_q8 = peak * 256u;

			/* Fast attack (~0.33 ms, >>4) / smooth release (~43 ms, >>11) */
			if (peak_q8 > st->env_q15) {
				st->env_q15 += (peak_q8 - st->env_q15 + 15u) >> 4;
			} else {
				st->env_q15 -= (st->env_q15 - peak_q8) >> 11;
			}
			uint32_t env = st->env_q15 >> 8;
			uint32_t target_gain = REDWOOD_DSP_Q15_ONE;

			if (env > thresh) {
				/* Soft-knee 2.5:1 compression above thresh, capped at ceiling */
				uint32_t over = env - thresh;
				uint32_t comp_out = thresh + (over * 2u) / 5u;

				if (comp_out > ceiling) {
					comp_out = ceiling;
				}
				target_gain = (uint32_t)(((uint64_t)comp_out * REDWOOD_DSP_Q15_ONE) / (uint64_t)env);
				if (target_gain > REDWOOD_DSP_Q15_ONE) {
					target_gain = REDWOOD_DSP_Q15_ONE;
				}
				st->stats.drc_active_frames++;
			}

			/* Smooth envelope gain: immediate down on attack, gentle up on release */
			if (target_gain < st->gain_q15) {
				st->gain_q15 = target_gain;
			} else {
				uint32_t diff = target_gain - st->gain_q15;
				st->gain_q15 += (diff + 255u) >> 8;
				if (st->gain_q15 > REDWOOD_DSP_Q15_ONE) {
					st->gain_q15 = REDWOOD_DSP_Q15_ONE;
				}
			}

			/* Instantaneous hard-ceiling guard guarantees ZERO clipping on sharp transients */
			uint32_t eff_gain = st->gain_q15;
			if (peak > 0u) {
				uint64_t proj = ((uint64_t)peak * (uint64_t)eff_gain) >> 15;
				if (proj > ceiling) {
					uint32_t lim_g = (uint32_t)(((uint64_t)ceiling * REDWOOD_DSP_Q15_ONE) / (uint64_t)peak);
					if (lim_g < eff_gain) {
						eff_gain = lim_g;
						st->gain_q15 = lim_g;
						st->stats.limiter_hits++;
					}
				}
			}
			if (eff_gain < st->stats.min_gain_q15) {
				st->stats.min_gain_q15 = eff_gain;
			}
			sl = (int32_t)redwood_dsp_rshift_sym((int64_t)sl * (int64_t)eff_gain, 15u);
			sr = (int32_t)redwood_dsp_rshift_sym((int64_t)sr * (int64_t)eff_gain, 15u);

			/* Final exact ceiling clamp (never touches +-32767 rail when ceiling <= 32000) */
			if (sl > (int32_t)ceiling) {
				sl = (int32_t)ceiling;
			} else if (sl < -(int32_t)ceiling) {
				sl = -(int32_t)ceiling;
			}
			if (sr > (int32_t)ceiling) {
				sr = (int32_t)ceiling;
			} else if (sr < -(int32_t)ceiling) {
				sr = -(int32_t)ceiling;
			}
		}

		if (sl > 32767 || sl < -32768) {
			st->stats.clipped_samples++;
		}
		if (sr > 32767 || sr < -32768) {
			st->stats.clipped_samples++;
		}
		int16_t ol = redwood_dsp_sat16(sl);
		int16_t or_ = redwood_dsp_sat16(sr);
		uint32_t aol = (uint32_t)(ol < 0 ? -(int32_t)ol : (int32_t)ol);
		uint32_t aor = (uint32_t)(or_ < 0 ? -(int32_t)or_ : (int32_t)or_);
		uint32_t pout = aol > aor ? aol : aor;

		if (pout > st->stats.peak_out) {
			st->stats.peak_out = pout;
		}
		pcm[2u * n] = ol;
		pcm[2u * n + 1u] = or_;
	}
	st->stats.frames += frames;
}

/* ---- De-Pop Crossfade Ramp Engine (480 samples = 10 ms Q15 glitch-free route switching) ---- */

static inline void
redwood_depop_init(struct redwood_depop_ramp *r, uint32_t initial_route, bool start_open)
{
	if (r == NULL) {
		return;
	}
	memset(r, 0, sizeof(*r));
	r->step_q15 = (REDWOOD_DSP_Q15_ONE + REDWOOD_DSP_DEPOP_FRAMES - 1u) / REDWOOD_DSP_DEPOP_FRAMES;
	r->active_route = initial_route;
	r->target_route = initial_route;
	if (start_open) {
		r->mode = REDWOOD_DEPOP_OPEN;
		r->gain_q15 = REDWOOD_DSP_Q15_ONE;
	} else {
		r->mode = REDWOOD_DEPOP_SILENT;
		r->gain_q15 = 0u;
	}
}

/* Request a hot route transition; triggers 10 ms fade-out first if currently audible. */
static inline void
redwood_depop_request_route(struct redwood_depop_ramp *r, uint32_t new_route, bool new_local_audible)
{
	if (r == NULL) {
		return;
	}
	if (new_route == r->target_route && !r->pending_switch) {
		/* Already settled on this route: ensure fade-in if audible and silent */
		if (new_local_audible && r->mode == REDWOOD_DEPOP_SILENT) {
			r->mode = REDWOOD_DEPOP_FADING_IN;
			r->transitions++;
		} else if (!new_local_audible && r->mode != REDWOOD_DEPOP_SILENT && r->mode != REDWOOD_DEPOP_FADING_OUT) {
			r->mode = REDWOOD_DEPOP_FADING_OUT;
			r->transitions++;
		}
		return;
	}
	r->target_route = new_route;
	r->pending_switch = true;
	if (r->gain_q15 > 0u) {
		if (r->mode != REDWOOD_DEPOP_FADING_OUT) {
			r->mode = REDWOOD_DEPOP_FADING_OUT;
			r->transitions++;
		}
	} else {
		/* Already silent: commit route immediately and fade in if local output is audible */
		r->active_route = new_route;
		r->pending_switch = false;
		r->mode = new_local_audible ? REDWOOD_DEPOP_FADING_IN : REDWOOD_DEPOP_SILENT;
		r->transitions++;
	}
}

static inline void
redwood_depop_trigger_fade_in(struct redwood_depop_ramp *r)
{
	if (r == NULL) {
		return;
	}
	r->gain_q15 = 0u;
	r->mode = REDWOOD_DEPOP_FADING_IN;
	r->transitions++;
}

static inline bool
redwood_depop_is_silent(const struct redwood_depop_ramp *r)
{
	return r == NULL || (r->mode == REDWOOD_DEPOP_SILENT && r->gain_q15 == 0u);
}

/*
 * Apply smooth Q15 de-pop gain envelope to interleaved stereo PCM.
 * Returns true if a pending route switch completed at the zero crossing inside this buffer.
 */
static inline bool
redwood_depop_apply(struct redwood_depop_ramp *r, int16_t *pcm, uint32_t frames, bool target_local_audible)
{
	bool switched = false;

	if (r == NULL || pcm == NULL || frames == 0u) {
		return false;
	}
	if (r->mode == REDWOOD_DEPOP_OPEN && !r->pending_switch) {
		return false;
	}
	if (r->mode == REDWOOD_DEPOP_SILENT && !r->pending_switch) {
		memset(pcm, 0, (size_t)frames * 2u * sizeof(int16_t));
		return false;
	}
	for (uint32_t i = 0; i < frames; i++) {
		uint32_t g = r->gain_q15;

		if (g == 0u) {
			pcm[2u * i] = 0;
			pcm[2u * i + 1u] = 0;
		} else if (g < REDWOOD_DSP_Q15_ONE) {
			int32_t l = (int32_t)redwood_dsp_rshift_sym((int64_t)pcm[2u * i] * (int64_t)g, 15u);
			int32_t rv = (int32_t)redwood_dsp_rshift_sym((int64_t)pcm[2u * i + 1u] * (int64_t)g, 15u);

			pcm[2u * i] = redwood_dsp_sat16(l);
			pcm[2u * i + 1u] = redwood_dsp_sat16(rv);
		}

		if (r->mode == REDWOOD_DEPOP_FADING_OUT) {
			if (r->gain_q15 > r->step_q15) {
				r->gain_q15 -= r->step_q15;
			} else {
				r->gain_q15 = 0u;
				if (r->pending_switch) {
					r->active_route = r->target_route;
					r->pending_switch = false;
					switched = true;
					/* Hold silent for remainder of this period so caller renders new route before fade-in */
					r->mode = REDWOOD_DEPOP_SILENT;
				} else {
					r->mode = target_local_audible ? REDWOOD_DEPOP_FADING_IN : REDWOOD_DEPOP_SILENT;
				}
			}
		} else if (r->mode == REDWOOD_DEPOP_FADING_IN) {
			if (r->gain_q15 + r->step_q15 < REDWOOD_DSP_Q15_ONE) {
				r->gain_q15 += r->step_q15;
			} else {
				r->gain_q15 = REDWOOD_DSP_Q15_ONE;
				r->mode = REDWOOD_DEPOP_OPEN;
			}
		}
	}
	return switched;
}

/* ---- Pure Fixed-Point (FP_ARITH=0) VoLTE/VoNR Downlink Voice Conditioning Engine ---- */

#define REDWOOD_VOICE_DL_GAIN_RCV_DEFAULT  48u    /* +6.000 dB makeup (paired with profile=10 -13.5 dB HW) */
#define REDWOOD_VOICE_DL_GAIN_SPK_DEFAULT  68u    /* +8.500 dB makeup (paired with -3.0 dB HW speakerphone) */
#define REDWOOD_VOICE_DL_GAIN_MAX          96u    /* +12.000 dB hard cap */
#define REDWOOD_VOICE_DL_DRC_THRESH        14000u /* -7.4 dBFS: preserves natural speech dynamics */
#define REDWOOD_VOICE_DL_CEILING_RCV       26000u /* -2.0 dBFS strict ear-safe ceiling (0 clip) */
#define REDWOOD_VOICE_DL_CEILING_SPK       29000u /* -1.06 dBFS strict speakerphone ceiling (0 clip) */
#define REDWOOD_VOICE_DL_Q15_SIX_DB        65381u /* round(32768 * 10^(6/20)) */

struct redwood_voice_dl_stats {
	uint64_t frames;
	uint64_t drc_active_frames;
	uint64_t limiter_hits;
	uint64_t clipped_samples;
	uint32_t min_gain_q15;
	uint32_t peak_in;
	uint32_t peak_out;
};

struct redwood_voice_dl_state {
	struct redwood_biquad_ch_state bq[REDWOOD_DSP_BANDS][2];
	uint32_t env_q15;       /* stereo-linked peak envelope in sample units * 256 (Q8) */
	uint32_t gain_q15;      /* smoothed DRC gain in Q15 (<= 32768) */
	uint32_t last_vmode;    /* tracks VOICE_SPEAKER (1) vs VOICE_EARPIECE (2) transitions */
	struct redwood_voice_dl_stats stats;
};

/* Convert gain_eighths (0..96 = +0.000..+12.000 dB) into exact Q15 linear multiplier (FP_ARITH=0). */
static inline uint32_t
redwood_voice_dl_gain_q15(uint32_t gain_eighths)
{
	static const uint16_t k_up_q15[48] = {
		32768u, 33243u, 33725u, 34214u, 34710u, 35213u, 35723u, 36241u,
		36766u, 37299u, 37840u, 38388u, 38945u, 39509u, 40082u, 40663u,
		41252u, 41850u, 42457u, 43072u, 43697u, 44330u, 44973u, 45625u,
		46286u, 46957u, 47638u, 48328u, 49029u, 49739u, 50460u, 51192u,
		51934u, 52687u, 53450u, 54225u, 55011u, 55808u, 56617u, 57438u,
		58271u, 59115u, 59972u, 60842u, 61723u, 62618u, 63526u, 64447u,
	};
	uint64_t q;

	if (gain_eighths > REDWOOD_VOICE_DL_GAIN_MAX) {
		gain_eighths = REDWOOD_VOICE_DL_GAIN_MAX;
	}
	q = (uint64_t)k_up_q15[gain_eighths % 48u];
	for (uint32_t i = 0; i < gain_eighths / 48u; i++) {
		q = (q * (uint64_t)REDWOOD_VOICE_DL_Q15_SIX_DB + 16384ULL) >> 15;
	}
	return (uint32_t)q;
}

static inline void
redwood_voice_dl_reset(struct redwood_voice_dl_state *st)
{
	if (st == NULL) {
		return;
	}
	memset(st, 0, sizeof(*st));
	st->gain_q15 = REDWOOD_DSP_Q15_ONE;
	st->stats.min_gain_q15 = REDWOOD_DSP_Q15_ONE;
}

/* Clear VoLTE downlink biquad & DRC envelope history on zero-crossing route switch while preserving stats. */
static inline void
redwood_voice_dl_clear_history(struct redwood_voice_dl_state *st)
{
	if (st == NULL) {
		return;
	}
	memset(st->bq, 0, sizeof(st->bq));
	st->env_q15 = 0u;
	st->gain_q15 = REDWOOD_DSP_Q15_ONE;
}

/*
 * VoLTE/VoNR downlink speech conditioner (strictly active ONLY during voice calls):
 *   1. Calibrated Q15 speech makeup gain (+6.0 dB Receiver / +8.5 dB Speakerphone) compensating
 *      for ITU-T P.56 -24 dBFS telephony speech level under DisableOutputProcessing=True.
 *   2. 5-Band Q30 VOICE Presence EQ (260 Hz LS -4 dB rumble/excursion cut, 800 Hz +1 dB,
 *      2.4 kHz +2.5 dB intelligibility boost, 5.5 kHz -1.5 dB, 9 kHz -3 dB anti-hiss).
 *   3. Stereo-linked 3:1 soft-knee speech DRC + instantaneous zero-clipping hard-ceiling limiter
 *      (<= 26000 Receiver / <= 29000 Speakerphone), feeding into redwood_depop + redwood_guard +
 *      VPIO reference loopback.
 */
static inline void
redwood_voice_dl_process(struct redwood_voice_dl_state *st, int16_t *pcm, uint32_t frames,
    uint32_t vmode, uint32_t gain_eighths)
{
	const struct redwood_biquad_q30 *tbl;
	uint32_t makeup_q15, ceiling;
	const uint32_t thresh = REDWOOD_VOICE_DL_DRC_THRESH;

	if (st == NULL || pcm == NULL || frames == 0u) {
		return;
	}
	if (st->last_vmode != vmode) {
		memset(st->bq, 0, sizeof(st->bq));
		st->env_q15 = 0u;
		st->gain_q15 = REDWOOD_DSP_Q15_ONE;
		st->last_vmode = vmode;
	}
	if (st->gain_q15 == 0u) {
		st->gain_q15 = REDWOOD_DSP_Q15_ONE;
	}
	if (st->stats.min_gain_q15 == 0u) {
		st->stats.min_gain_q15 = REDWOOD_DSP_Q15_ONE;
	}
	tbl = redwood_dsp_preset_table(REDWOOD_DSP_PRESET_VOICE);
	makeup_q15 = redwood_voice_dl_gain_q15(gain_eighths);
	ceiling = (vmode == 2u) ? REDWOOD_VOICE_DL_CEILING_RCV : REDWOOD_VOICE_DL_CEILING_SPK;

	for (uint32_t n = 0; n < frames; n++) {
		int32_t in_l = (int32_t)pcm[2u * n];
		int32_t in_r = (int32_t)pcm[2u * n + 1u];
		uint32_t abs_in_l = (uint32_t)(in_l < 0 ? -in_l : in_l);
		uint32_t abs_in_r = (uint32_t)(in_r < 0 ? -in_r : in_r);
		uint32_t pin = abs_in_l > abs_in_r ? abs_in_l : abs_in_r;

		if (pin > st->stats.peak_in) {
			st->stats.peak_in = pin;
		}

		/* Stage 1: Q15 makeup gain directly into Q8 biquad headroom (>> 7 = * 256 / 32768) */
		int64_t ch[2] = {
			redwood_dsp_rshift_sym((int64_t)in_l * (int64_t)makeup_q15, 7u),
			redwood_dsp_rshift_sym((int64_t)in_r * (int64_t)makeup_q15, 7u),
		};

		/* Stage 2: 5-Band Q30 VOICE presence EQ with +-262144 sample Q8 anti-runaway clamp */
		if (tbl != NULL) {
			for (uint32_t b = 0; b < REDWOOD_DSP_BANDS; b++) {
				const struct redwood_biquad_q30 *c = &tbl[b];
				for (uint32_t k = 0; k < 2u; k++) {
					struct redwood_biquad_ch_state *s = &st->bq[b][k];
					int64_t x = ch[k];
					int64_t acc = c->b0 * x + c->b1 * s->x1 + c->b2 * s->x2 -
					    c->a1 * s->y1 - c->a2 * s->y2;
					int64_t y = redwood_dsp_rshift_sym(acc, 30u);

					if (y > 67108864LL) {
						y = 67108864LL;
					} else if (y < -67108864LL) {
						y = -67108864LL;
					}
					s->x2 = s->x1;
					s->x1 = x;
					s->y2 = s->y1;
					s->y1 = y;
					ch[k] = y;
				}
			}
		}

		int32_t sl = (int32_t)redwood_dsp_rshift_sym(ch[0], 8u);
		int32_t sr = (int32_t)redwood_dsp_rshift_sym(ch[1], 8u);

		/* Stage 3: Stereo-linked 3:1 soft-knee speech DRC + zero-clipping peak limiter */
		uint32_t al = (uint32_t)(sl < 0 ? -sl : sl);
		uint32_t ar = (uint32_t)(sr < 0 ? -sr : sr);
		uint32_t peak = al > ar ? al : ar;
		uint32_t peak_q8 = peak * 256u;

		if (peak_q8 > st->env_q15) {
			st->env_q15 += (peak_q8 - st->env_q15 + 15u) >> 4;
		} else {
			st->env_q15 -= (st->env_q15 - peak_q8) >> 11;
		}
		uint32_t env = st->env_q15 >> 8;
		uint32_t target_gain = REDWOOD_DSP_Q15_ONE;

		if (env > thresh) {
			uint32_t over = env - thresh;
			uint32_t comp_out = thresh + over / 3u;

			if (comp_out > ceiling) {
				comp_out = ceiling;
			}
			target_gain = (uint32_t)(((uint64_t)comp_out * REDWOOD_DSP_Q15_ONE) / (uint64_t)env);
			if (target_gain > REDWOOD_DSP_Q15_ONE) {
				target_gain = REDWOOD_DSP_Q15_ONE;
			}
			st->stats.drc_active_frames++;
		}

		if (target_gain < st->gain_q15) {
			st->gain_q15 = target_gain;
		} else {
			uint32_t diff = target_gain - st->gain_q15;
			st->gain_q15 += (diff + 255u) >> 8;
			if (st->gain_q15 > REDWOOD_DSP_Q15_ONE) {
				st->gain_q15 = REDWOOD_DSP_Q15_ONE;
			}
		}

		uint32_t eff_gain = st->gain_q15;
		if (peak > 0u) {
			uint64_t proj = ((uint64_t)peak * (uint64_t)eff_gain) >> 15;
			if (proj > ceiling) {
				uint32_t lim_g = (uint32_t)(((uint64_t)ceiling * REDWOOD_DSP_Q15_ONE) / (uint64_t)peak);
				if (lim_g < eff_gain) {
					eff_gain = lim_g;
					st->gain_q15 = lim_g;
					st->stats.limiter_hits++;
				}
			}
		}
		if (eff_gain < st->stats.min_gain_q15) {
			st->stats.min_gain_q15 = eff_gain;
		}
		sl = (int32_t)redwood_dsp_rshift_sym((int64_t)sl * (int64_t)eff_gain, 15u);
		sr = (int32_t)redwood_dsp_rshift_sym((int64_t)sr * (int64_t)eff_gain, 15u);

		if (sl > (int32_t)ceiling) {
			sl = (int32_t)ceiling;
		} else if (sl < -(int32_t)ceiling) {
			sl = -(int32_t)ceiling;
		}
		if (sr > (int32_t)ceiling) {
			sr = (int32_t)ceiling;
		} else if (sr < -(int32_t)ceiling) {
			sr = -(int32_t)ceiling;
		}

		if (sl > 32767 || sl < -32768) {
			st->stats.clipped_samples++;
		}
		if (sr > 32767 || sr < -32768) {
			st->stats.clipped_samples++;
		}
		int16_t ol = redwood_dsp_sat16(sl);
		int16_t or_ = redwood_dsp_sat16(sr);
		uint32_t aol = (uint32_t)(ol < 0 ? -(int32_t)ol : (int32_t)ol);
		uint32_t aor = (uint32_t)(or_ < 0 ? -(int32_t)or_ : (int32_t)or_);
		uint32_t pout = aol > aor ? aol : aor;

		if (pout > st->stats.peak_out) {
			st->stats.peak_out = pout;
		}
		pcm[2u * n] = ol;
		pcm[2u * n + 1u] = or_;
	}
	st->stats.frames += frames;
}

#endif /* _BSD_DEV_REDWOOD_SPEAKER_DSP_H_ */
