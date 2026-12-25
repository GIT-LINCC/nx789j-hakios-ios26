/*
 * The speakers' guard: what the samples go through on their way to the phone's two amplifiers
 * (bsd/dev/redwood_sound.c's feeder), in place of the protection Android has in the audio DSP.
 *
 * Under Android the DSP runs Awinic's algorithm (SKTune, "aw882xx_rx_switch") with each
 * speaker's calibration: it keeps the cone's excursion and the voice coil's temperature in
 * bounds, measuring both through the amplifiers' current and voltage feedback. None of that runs
 * here, and nothing here knows the speakers' parameters (Android's files that can be read have
 * none: the amplifiers' register profile, the battery tables of its "monitor", and in the device
 * tree a range of 4 to 9 ohms for the calibrated resistance). So the guard holds what reaches the
 * speakers to levels that are safe for small phone speakers whatever they are exactly, measured
 * the only way there is without feedback -- from the samples and the amplifiers' level -- and
 * kept well under what the speakers can take at Android's level:
 *
 *   high-pass  a second-order Butterworth filter at 200 Hz: a phone's speaker gives out next to
 *              nothing below its resonance (several hundred Hz), and what it is given there only
 *              moves the cone further and heats the coil
 *   power      the power that would reach a speaker, averaged three ways -- over 0.2 s (the
 *              cone and coil at once), 3 s (the voice coil's warming) and 60 s (the magnet and
 *              the frame) -- and the level turned down so that none of the three averages goes
 *              over its limit: 3, 6 and 9 dB under the power of a full-scale sine at Android's
 *              level. Sound of ordinary loudness never comes near them; a sustained full-scale
 *              tone is turned down at once to the first, after seconds to the second and over a
 *              minute to the third, and the level comes back up as the averages fall, as a
 *              speaker cools. The averages go on falling while the amplifiers are off.
 *   peaks      no sample above 3 dB under full scale at Android's level: a limiter that turns
 *              the level down at the sample that would go over (so none does) and lets it come
 *              back with a time constant of 43 ms
 *   monitor    a further reduction that the amplifiers' watch asks for (redwood_speaker.c:
 *              Android's table for a cold amplifier, and a low battery)
 *
 * Before all that, a gain (sound_gain, at most 12 dB): iOS's own processing for the iPhone X's
 * speaker keeps even a full-scale tone at its top volume 12.6 to 14.3 dB under full scale, so
 * without it iOS at the top would stay that much under Android at the top. What it lifts over
 * full scale is held to full scale by the peak limiter (or to its lower limit), never clipped.
 *
 * All the limits are in terms of the speakers: a signal at full scale with the amplifiers at
 * Android's level (the loudest they are ever set to) is 0 dB. With the amplifiers turned down
 * (sound_below) the same samples are that much quieter at the speakers, and the guard holds them
 * back only that much later. Everything is integer arithmetic (the kernel's threads do no
 * floating point); fractions are in Q30 unless said otherwise.
 *
 * One caller at a time (the feeder); redwood_guard_attenuation() and redwood_guard_monitor() may
 * be called from another thread.
 */
#include <stdbool.h>
#include <stdint.h>
#ifndef HAKIOS_GUARD_HOST_TEST
#include <sys/redwood_audio.h>
#else
#include <string.h>
#define REDWOOD_GUARD_SILENT    0xffffffffu
#define REDWOOD_GUARD_MAX_GAIN  (12 * 8)
struct redwood_guard_report {
	uint32_t blocks, rms_blocks, fast_blocks, slow_blocks;
	uint32_t limited_frames;
	uint32_t peak_in, peak_out;
	uint32_t least_peak_gain;
	uint64_t least_gain, gain;
	uint64_t rms, fast, slow;
};
void redwood_guard_configure(bool hpf, uint32_t gain);
void redwood_guard_set_hpf_hz(uint32_t hz);
void redwood_guard_set_gain(uint32_t gain);
uint32_t redwood_guard_get_hpf_hz(void);
uint32_t redwood_guard_get_gain_eighths(void);
void redwood_guard_attenuation(uint32_t below);
void redwood_guard_monitor(uint32_t below);
void redwood_guard_process(int16_t *frames, uint32_t count);
void redwood_guard_take_report(struct redwood_guard_report *report);
void redwood_guard_peek_report(struct redwood_guard_report *report);
int redwood_guard_decibels(uint64_t ratio);
void redwood_guard_test_reset(void);
#endif

#define ONE                     (1ll << 30)
#define FULL_SCALE              32768

/* The limits, in eighths of a dB under full scale at Android's level (powers: under a full-scale square wave's) */
#define PEAK_LIMIT              (3 * 8)
#define RMS_LIMIT               (6 * 8)         /* a full-scale sine is 3 dB under a square wave: these are 3, 6, 9 dB under it */
#define FAST_LIMIT              (9 * 8)
#define SLOW_LIMIT              (12 * 8)
/* ... and the averages' time constants, in frames (48 kHz) */
#define RMS_FRAMES              9600            /* 0.2 s */
#define FAST_FRAMES             144000          /* 3 s */
#define SLOW_FRAMES             2880000         /* 60 s */
#define RELEASE_SHIFT           11              /* the peak limiter lets go with a time constant of 2048 frames, 43 ms */
#define MAX_FRAMES              1024            /* the most frames processed at once (the feeder's period: 960) */

/* 10^(-n/160), n = 0..47, in Q30: an attenuation of n eighths of a dB, as a factor of amplitude */
static const uint32_t eighths[48] = {
	1073741824, 1058400094, 1043277569, 1028371116, 1013677647, 999194121, 984917536, 970844937, 956973408, 943300077,
	929822112, 916536722, 903441154, 890532697, 877808678, 865266461, 852903448, 840717079, 828704830, 816864213,
	805192776, 793688102, 782347808, 771169545, 760150998, 749289885, 738583957, 728030996, 717628817, 707375265,
	697268218, 687305580, 677485290, 667805313, 658263644, 648858308, 639587356, 630448869, 621440953, 612561743,
	603809400, 595182112, 586678091, 578295576, 570032831, 561888146, 553859832, 545946228,
};
#define SIX_DB                  538145694       /* 10^(-6/20) in Q30 */

/*
 * Second-order Butterworth HPFs at 48 kHz, Q = 1/sqrt(2), Q30 (RBJ cookbook, Jury-stable):
 *   - 200 Hz: legacy / VoLTE voice rumble cut (-3.01 dB @ 200 Hz, -12.31 dB @ 100 Hz)
 *   - 120 Hz: NX789J dual 1115K parity (-3.01 dB @ 120 Hz, -0.78 dB @ 180 Hz, -19.14 dB @ 40 Hz)
 */
static const int64_t hpf200_b0 = 1054047540LL, hpf200_b1 = -2108095079LL, hpf200_b2 = 1054047540LL;
static const int64_t hpf200_a1 = -2107733822LL, hpf200_a2 = 1034714513LL;
static const int64_t hpf120_b0 = 1061881538LL, hpf120_b1 = -2123763076LL, hpf120_b2 = 1061881538LL;
static const int64_t hpf120_a1 = -2123632067LL, hpf120_a2 = 1050152262LL;

static struct {
	uint32_t hpf;                           /* atomic 0/1 */
	uint32_t hpf_hz_req;                    /* atomic requested cutoff: 120 or 200 */
	uint32_t hpf_hz_active;                 /* feeder-owned applied cutoff */
	uint32_t gain_eighths;                  /* atomic requested pre-guard gain (0..96) */
	uint64_t gain;                          /* atomic pre-guard gain, Q30 (1 to 4) */
	uint32_t attenuation;                   /* atomic amplifiers' level under Android's; REDWOOD_GUARD_SILENT: off */
	uint32_t monitor;                       /* atomic monitor's reduction, eighths of a dB */
	int64_t x1[2], x2[2], y1[2], y2[2];     /* the filter's past, in 1/256 of a sample (feeder-owned) */
	uint64_t rms[2], fast[2], slow[2];      /* average powers at each speaker, Q30 of full-scale square wave */
	uint64_t level;                         /* the power guard's and the monitor's gain at the end of the last block */
	uint64_t envelope;                      /* the peak limiter's, 1/65536 of a sample */
	struct redwood_guard_report report;     /* feeder-owned report */
	struct redwood_guard_report snap;       /* atomic-published non-destructive snapshot */
} guard = {
	.hpf = 1u,
	.hpf_hz_req = 200u,
	.hpf_hz_active = 200u,
	.gain_eighths = 0u,
	.gain = ONE,
	.attenuation = REDWOOD_GUARD_SILENT,
	.level = ONE,
	.report = { .least_gain = ONE, .least_peak_gain = 65536u },
	.snap = { .least_gain = ONE, .least_peak_gain = 65536u },
};

static int32_t work[2 * MAX_FRAMES];

/* 10^(-n/160) in Q30: n eighths of a dB under, as a factor of amplitude */
static uint64_t
amplitude(uint32_t n)
{
	uint64_t value = eighths[n % 48];

	for (uint32_t i = 0; i < n / 48 && value != 0; i++) {
		value = value * SIX_DB >> 30;
	}
	return value;
}

static uint64_t
isqrt(uint64_t value)
{
	uint64_t root = 0, bit = 1ull << 62;

	while (bit > value) {
		bit >>= 2;
	}
	while (bit != 0) {
		if (value >= root + bit) {
			value -= root + bit;
			root = (root >> 1) + bit;
		} else {
			root >>= 1;
		}
		bit >>= 2;
	}
	return root;
}

/* how much of `limit' a power is, as the square of the gain that would bring it down to it (Q30, at most 1) */
static uint64_t
headroom(uint64_t power, uint64_t limit)
{
	if (power <= limit) {
		return ONE;
	}
	return (limit << 30) / power;
}

void
redwood_guard_set_gain(uint32_t gain)
{
	uint32_t clamped = gain > REDWOOD_GUARD_MAX_GAIN ? REDWOOD_GUARD_MAX_GAIN : gain;
	uint64_t q30 = (1ull << 60) / amplitude(clamped);

	__atomic_store_n(&guard.gain_eighths, clamped, __ATOMIC_RELEASE);
	__atomic_store_n(&guard.gain, q30, __ATOMIC_RELEASE);
}

void
redwood_guard_set_hpf_hz(uint32_t hz)
{
	uint32_t norm = (hz == 120u) ? 120u : 200u;

	__atomic_store_n(&guard.hpf_hz_req, norm, __ATOMIC_RELEASE);
}

uint32_t
redwood_guard_get_hpf_hz(void)
{
	return __atomic_load_n(&guard.hpf_hz_req, __ATOMIC_ACQUIRE);
}

uint32_t
redwood_guard_get_gain_eighths(void)
{
	return __atomic_load_n(&guard.gain_eighths, __ATOMIC_ACQUIRE);
}

void
redwood_guard_configure(bool hpf, uint32_t gain)
{
	__atomic_store_n(&guard.hpf, hpf ? 1u : 0u, __ATOMIC_RELEASE);
	/* 10^(gain/160): one over the attenuation by as much */
	redwood_guard_set_gain(gain);
}

void
redwood_guard_attenuation(uint32_t below)
{
	__atomic_store_n(&guard.attenuation, below, __ATOMIC_RELEASE);
}

void
redwood_guard_monitor(uint32_t below)
{
	__atomic_store_n(&guard.monitor, below, __ATOMIC_RELEASE);
}

static void
block(int16_t *frames, uint32_t count)
{
	uint32_t attenuation = __atomic_load_n(&guard.attenuation, __ATOMIC_ACQUIRE);
	uint32_t mon_below = __atomic_load_n(&guard.monitor, __ATOMIC_ACQUIRE);
	uint32_t hpf_en = __atomic_load_n(&guard.hpf, __ATOMIC_ACQUIRE);
	uint32_t hpf_hz = __atomic_load_n(&guard.hpf_hz_req, __ATOMIC_ACQUIRE);
	uint64_t pre_gain = __atomic_load_n(&guard.gain, __ATOMIC_ACQUIRE);
	int64_t b0, b1, b2, a1, a2;
	struct redwood_guard_report *r = &guard.report;
	uint64_t to_speaker = attenuation == REDWOOD_GUARD_SILENT ? 0 : amplitude(2 * attenuation);
	uint64_t sum[2] = { 0, 0 }, g2 = ONE, g, start = guard.level, ceiling;
	uint32_t binding = 0;

	if (hpf_hz != guard.hpf_hz_active) {
		guard.x1[0] = guard.x1[1] = 0;
		guard.x2[0] = guard.x2[1] = 0;
		guard.y1[0] = guard.y1[1] = 0;
		guard.y2[0] = guard.y2[1] = 0;
		guard.hpf_hz_active = hpf_hz;
	}
	if (hpf_hz == 120u) {
		b0 = hpf120_b0; b1 = hpf120_b1; b2 = hpf120_b2;
		a1 = hpf120_a1; a2 = hpf120_a2;
	} else {
		b0 = hpf200_b0; b1 = hpf200_b1; b2 = hpf200_b2;
		a1 = hpf200_a1; a2 = hpf200_a2;
	}

	/* the high-pass filter, and what comes out of it: its power, per channel */
	for (uint32_t i = 0; i < 2 * count; i++) {
		unsigned c = i & 1;
		int64_t x = (int64_t)frames[i] * (int64_t)pre_gain >> 22, y;    /* (the gain, and 1/256 of a sample) */
		uint32_t level = frames[i] < 0 ? (uint32_t)-frames[i] : (uint32_t)frames[i];

		if (level > r->peak_in) {
			r->peak_in = level;
		}
		if (hpf_en != 0u) {
			y = (b0 * x + b1 * guard.x1[c] + b2 * guard.x2[c] - a1 * guard.y1[c] - a2 * guard.y2[c]) >> 30;
			guard.x2[c] = guard.x1[c];
			guard.x1[c] = x;
			guard.y2[c] = guard.y1[c];
			guard.y1[c] = y;
		} else {
			y = x;
		}
		work[i] = (int32_t)((y + 128) >> 8);
		sum[c] += (uint64_t)((int64_t)work[i] * work[i]);
	}

	/* the averages at the speakers, and the gain that keeps all three under their limits */
	for (unsigned c = 0; c < 2; c++) {
		/* the block's power, Q30 of full scale (a square wave at 32768), then as it reaches the speaker */
		uint64_t power = (uint64_t)((unsigned __int128)(sum[c] / count) * to_speaker >> 30), h;

		guard.rms[c] = (uint64_t)((int64_t)guard.rms[c] + ((int64_t)power - (int64_t)guard.rms[c]) * count / RMS_FRAMES);
		guard.fast[c] = (uint64_t)((int64_t)guard.fast[c] + ((int64_t)power - (int64_t)guard.fast[c]) * count / FAST_FRAMES);
		guard.slow[c] = (uint64_t)((int64_t)guard.slow[c] + ((int64_t)power - (int64_t)guard.slow[c]) * count / SLOW_FRAMES);
		if ((h = headroom(guard.rms[c], amplitude(2 * RMS_LIMIT))) < g2) {
			g2 = h;
			binding = 1;
		}
		if ((h = headroom(guard.fast[c], amplitude(2 * FAST_LIMIT))) < g2) {
			g2 = h;
			binding = 2;
		}
		if ((h = headroom(guard.slow[c], amplitude(2 * SLOW_LIMIT))) < g2) {
			g2 = h;
			binding = 3;
		}
	}
	g = isqrt(g2 << 30) * amplitude(mon_below) >> 30;
	if (g > ONE) {
		g = ONE;
	}
	r->blocks++;
	if (binding == 1) {
		r->rms_blocks++;
	} else if (binding == 2) {
		r->fast_blocks++;
	} else if (binding == 3) {
		r->slow_blocks++;
	}
	if (g < r->least_gain) {
		r->least_gain = g;
	}

	/* the peaks: no sample over the limit at the speaker (and none over full scale) */
	ceiling = FULL_SCALE - 1;
	if (attenuation != REDWOOD_GUARD_SILENT && attenuation < PEAK_LIMIT) {
		ceiling = (uint64_t)FULL_SCALE * amplitude(PEAK_LIMIT - attenuation) >> 30;
	}
	for (uint32_t f = 0; f < count; f++) {
		/* (the power guard's gain moves from the last block's to this one's across the block) */
		uint64_t gain = (uint64_t)((int64_t)start + ((int64_t)g - (int64_t)start) * (int64_t)(f + 1) / (int64_t)count);
		int64_t y[2];
		uint64_t level, peak_gain = 65536;

		for (unsigned c = 0; c < 2; c++) {
			y[c] = (int64_t)work[2 * f + c] * (int64_t)gain >> 30;
		}
		level = (uint64_t)(y[0] < 0 ? -y[0] : y[0]);
		if ((uint64_t)(y[1] < 0 ? -y[1] : y[1]) > level) {
			level = (uint64_t)(y[1] < 0 ? -y[1] : y[1]);
		}
		guard.envelope -= guard.envelope >> RELEASE_SHIFT;
		if (level << 16 > guard.envelope) {
			guard.envelope = level << 16;
		}
		if (guard.envelope > ceiling << 16) {
			peak_gain = (ceiling << 32) / guard.envelope;
			r->limited_frames++;
			if (peak_gain < r->least_peak_gain) {
				r->least_peak_gain = (uint32_t)peak_gain;
			}
		}
		for (unsigned c = 0; c < 2; c++) {
			int64_t out = y[c] * (int64_t)peak_gain >> 16;
			uint32_t magnitude;

			out = out > FULL_SCALE - 1 ? FULL_SCALE - 1 : out < -FULL_SCALE ? -FULL_SCALE : out;
			frames[2 * f + c] = (int16_t)out;
			magnitude = (uint32_t)(out < 0 ? -out : out);
			if (magnitude > r->peak_out) {
				r->peak_out = magnitude;
			}
		}
	}
	guard.level = g;
	r->gain = g;
	r->rms = guard.rms[0] > guard.rms[1] ? guard.rms[0] : guard.rms[1];
	r->fast = guard.fast[0] > guard.fast[1] ? guard.fast[0] : guard.fast[1];
	r->slow = guard.slow[0] > guard.slow[1] ? guard.slow[0] : guard.slow[1];
	__atomic_store_n(&guard.snap.blocks, r->blocks, __ATOMIC_RELAXED);
	__atomic_store_n(&guard.snap.rms_blocks, r->rms_blocks, __ATOMIC_RELAXED);
	__atomic_store_n(&guard.snap.fast_blocks, r->fast_blocks, __ATOMIC_RELAXED);
	__atomic_store_n(&guard.snap.slow_blocks, r->slow_blocks, __ATOMIC_RELAXED);
	__atomic_store_n(&guard.snap.limited_frames, r->limited_frames, __ATOMIC_RELAXED);
	__atomic_store_n(&guard.snap.peak_in, r->peak_in, __ATOMIC_RELAXED);
	__atomic_store_n(&guard.snap.peak_out, r->peak_out, __ATOMIC_RELAXED);
	__atomic_store_n(&guard.snap.least_peak_gain, r->least_peak_gain, __ATOMIC_RELAXED);
	__atomic_store_n(&guard.snap.least_gain, r->least_gain, __ATOMIC_RELAXED);
	__atomic_store_n(&guard.snap.gain, r->gain, __ATOMIC_RELAXED);
	__atomic_store_n(&guard.snap.rms, r->rms, __ATOMIC_RELAXED);
	__atomic_store_n(&guard.snap.fast, r->fast, __ATOMIC_RELAXED);
	__atomic_store_n(&guard.snap.slow, r->slow, __ATOMIC_RELEASE);
}

void
redwood_guard_process(int16_t *frames, uint32_t count)
{
	while (count > 0) {
		uint32_t n = count < MAX_FRAMES ? count : MAX_FRAMES;

		block(frames, n);
		frames += 2 * n;
		count -= n;
	}
}

/* What has happened since the last call (and the averages and the gain as they are now). */
void
redwood_guard_take_report(struct redwood_guard_report *report)
{
	*report = guard.report;
	guard.report = (struct redwood_guard_report){ .least_gain = ONE, .least_peak_gain = 65536 };
}

void
redwood_guard_peek_report(struct redwood_guard_report *report)
{
	if (!report) {
		return;
	}
	report->slow = __atomic_load_n(&guard.snap.slow, __ATOMIC_ACQUIRE);
	report->fast = __atomic_load_n(&guard.snap.fast, __ATOMIC_RELAXED);
	report->rms = __atomic_load_n(&guard.snap.rms, __ATOMIC_RELAXED);
	report->gain = __atomic_load_n(&guard.snap.gain, __ATOMIC_RELAXED);
	report->least_gain = __atomic_load_n(&guard.snap.least_gain, __ATOMIC_RELAXED);
	report->least_peak_gain = __atomic_load_n(&guard.snap.least_peak_gain, __ATOMIC_RELAXED);
	report->peak_out = __atomic_load_n(&guard.snap.peak_out, __ATOMIC_RELAXED);
	report->peak_in = __atomic_load_n(&guard.snap.peak_in, __ATOMIC_RELAXED);
	report->limited_frames = __atomic_load_n(&guard.snap.limited_frames, __ATOMIC_RELAXED);
	report->slow_blocks = __atomic_load_n(&guard.snap.slow_blocks, __ATOMIC_RELAXED);
	report->fast_blocks = __atomic_load_n(&guard.snap.fast_blocks, __ATOMIC_RELAXED);
	report->rms_blocks = __atomic_load_n(&guard.snap.rms_blocks, __ATOMIC_RELAXED);
	report->blocks = __atomic_load_n(&guard.snap.blocks, __ATOMIC_RELAXED);
}

#ifdef HAKIOS_GUARD_HOST_TEST
void
redwood_guard_test_reset(void)
{
	memset(&guard, 0, sizeof(guard));
	guard.hpf = 1u;
	guard.hpf_hz_req = 200u;
	guard.hpf_hz_active = 200u;
	guard.gain = ONE;
	guard.attenuation = REDWOOD_GUARD_SILENT;
	guard.level = ONE;
	guard.report.least_gain = ONE;
	guard.report.least_peak_gain = 65536u;
	guard.snap.least_gain = ONE;
	guard.snap.least_peak_gain = 65536u;
}
#endif

/* 10 log10 of a Q30 ratio, in tenths of a dB (for what is said) */
int
redwood_guard_decibels(uint64_t ratio)
{
	static const uint16_t fraction[17] = {
		0, 5732, 11136, 16248, 21098, 25711, 30109, 34312, 38336, 42196, 45904, 49472, 52911, 56229, 59434, 62534, 65535,
	};
	int64_t log2;                           /* Q16 */
	unsigned top = 63;

	if (ratio == 0) {
		return -999;
	}
	while (!(ratio >> top)) {
		top--;
	}
	{
		/* the 4 bits under the top one choose a segment, the next 12 where in it */
		uint64_t mantissa = top >= 16 ? ratio >> (top - 16) : ratio << (16 - top);
		unsigned index = (unsigned)(mantissa >> 12) & 15, within = (unsigned)mantissa & 4095;

		log2 = ((int64_t)top - 30) * 65536 + fraction[index] + (int64_t)(fraction[index + 1] - fraction[index]) * within / 4096;
	}
	return (int)(log2 * 30103 / 65536 / 1000);
}
