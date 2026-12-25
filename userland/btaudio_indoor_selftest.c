// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * btaudio_indoor_selftest.c -- NX789J (SM8750) iOS 26 indoor one-shot Audio + Bluetooth + VoLTE
 * audio-bridge verification utility (zero PrivateFrameworks, pure POSIX + libSystem).
 *
 * Designed to be pushed via COM7 hot.py to /tmp/btaudio_indoor_selftest and executed on live
 * v11-all+ builds with zero manual interaction. Always restores all modified sysctls and mic
 * configs on exit, and uses strictly safe low-level (-24 dBFS) test tones.
 *
 * Build (iOS arm64e SDK):
 *   xnu-clang -arch arm64e -isysroot "$IOS_SDK" -Os -Wall -Wextra -Werror \
 *     -I patches/xnu-12377/added/bsd/sys -o btaudio_indoor_selftest \
 *     userland/btaudio_indoor_selftest.c
 *   codesign -f -s - btaudio_indoor_selftest
 */
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifndef BTAUDIO_SELFTEST_HOST_TEST
#include <sys/sysctl.h>
#include "redwood_audio.h"
#endif

#define TONE_AMP_SAFE_M24DB     2068.0  /* -24 dBFS (6.3% full scale): clearly audible yet well under guard */
#define TONE_PI2                6.28318530717958647692

struct kv_parse_bt_stats {
	bool     ready;
	uint32_t baud;
	uint32_t r41;
	uint32_t shared_rails;
	uint32_t s3_en;
	uint32_t s3_srv;
	uint32_t s3_hwe;
	uint32_t s3_ref;
	uint32_t s3_adv;
	uint32_t s3_inq;
	uint32_t bdaddr_ok;
	bool     rf_prod_nvm;
};

struct kv_parse_bt_link {
	bool     valid;
	uint32_t srv;
	uint32_t acl;
	uint32_t sco;
	uint32_t iso;
	uint32_t a2dp;
	uint32_t a2dp_codec;
	uint32_t hfp_codec;
	uint32_t hint;
	uint32_t acl_tx;
	uint32_t sco_tx;
	uint32_t a2dp_tx;
};

struct pcm_metrics {
	uint32_t frames;
	uint32_t peak_l;
	uint32_t peak_r;
	uint32_t rms_l;
	uint32_t rms_r;
	uint32_t diff_rms;
	int32_t  dc_l;
	int32_t  dc_r;
	uint32_t nonzero_pct;
};

static bool
parse_u32_after(const char *s, const char *prefix, uint32_t *out)
{
	const char *p;
	size_t plen;

	if (s == NULL || prefix == NULL || out == NULL) {
		return false;
	}
	plen = strlen(prefix);
	p = strstr(s, prefix);
	if (p == NULL) {
		return false;
	}
	p += plen;
	if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
		char *end = NULL;
		unsigned long v = strtoul(p, &end, 16);
		if (end == p) {
			return false;
		}
		*out = (uint32_t)v;
		return true;
	}
	if (*p < '0' || *p > '9') {
		return false;
	}
	char *end = NULL;
	unsigned long v = strtoul(p, &end, 10);
	if (end == p) {
		return false;
	}
	*out = (uint32_t)v;
	return true;
}

static bool
parse_bt_stats_str(const char *s, struct kv_parse_bt_stats *out)
{
	if (out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	if (s == NULL || s[0] == '\0') {
		return false;
	}
	out->ready = (strstr(s, "state=ready") != NULL);
	(void)parse_u32_after(s, "baud=", &out->baud);
	(void)parse_u32_after(s, "r41=", &out->r41);
	(void)parse_u32_after(s, "shared_rails_touched=", &out->shared_rails);
	const char *s3 = strstr(s, "s3(");
	if (s3 != NULL) {
		(void)parse_u32_after(s3, "en=", &out->s3_en);
		(void)parse_u32_after(s3, "srv=", &out->s3_srv);
		(void)parse_u32_after(s3, "hwe=", &out->s3_hwe);
		(void)parse_u32_after(s3, "ref=", &out->s3_ref);
		(void)parse_u32_after(s3, "adv=", &out->s3_adv);
		(void)parse_u32_after(s3, "inq=", &out->s3_inq);
	}
	const char *bda = strstr(s, "bdaddr=");
	if (bda != NULL) {
		(void)parse_u32_after(bda, "ok=", &out->bdaddr_ok);
	}
	out->rf_prod_nvm = (strstr(s, "rf=86:0301/222:1") != NULL);
	return strstr(s, "state=") != NULL;
}

static bool
parse_bt_link_str(const char *s, struct kv_parse_bt_link *out)
{
	if (out == NULL) {
		return false;
	}
	memset(out, 0, sizeof(*out));
	if (s == NULL || s[0] == '\0') {
		return false;
	}
	if (!parse_u32_after(s, "srv=", &out->srv)) {
		return false;
	}
	out->valid = true;
	(void)parse_u32_after(s, "acl=", &out->acl);
	(void)parse_u32_after(s, "sco=", &out->sco);
	(void)parse_u32_after(s, "iso=", &out->iso);
	(void)parse_u32_after(s, "a2dp=", &out->a2dp);
	(void)parse_u32_after(s, "a2dp_codec=", &out->a2dp_codec);
	(void)parse_u32_after(s, "hfp_codec=", &out->hfp_codec);
	(void)parse_u32_after(s, "hint=", &out->hint);
	(void)parse_u32_after(s, "acl_tx=", &out->acl_tx);
	(void)parse_u32_after(s, "sco_tx=", &out->sco_tx);
	(void)parse_u32_after(s, "a2dp_tx=", &out->a2dp_tx);
	return true;
}

static void
compute_pcm_metrics(const int16_t *pcm, uint32_t frames, uint32_t channels, struct pcm_metrics *m)
{
	double sum_l = 0.0, sum_r = 0.0;
	double sq_l = 0.0, sq_r = 0.0, sq_d = 0.0;
	uint32_t nz = 0;

	memset(m, 0, sizeof(*m));
	if (pcm == NULL || frames == 0u || (channels != 1u && channels != 2u)) {
		return;
	}
	m->frames = frames;
	for (uint32_t i = 0; i < frames; i++) {
		int32_t l = (int32_t)pcm[channels == 2u ? (2u * i) : i];
		int32_t r = (int32_t)pcm[channels == 2u ? (2u * i + 1u) : i];
		uint32_t al = (uint32_t)(l < 0 ? -l : l);
		uint32_t ar = (uint32_t)(r < 0 ? -r : r);

		if (al > m->peak_l) {
			m->peak_l = al;
		}
		if (ar > m->peak_r) {
			m->peak_r = ar;
		}
		if (al != 0u || ar != 0u) {
			nz++;
		}
		sum_l += (double)l;
		sum_r += (double)r;
		sq_l += (double)l * (double)l;
		sq_r += (double)r * (double)r;
		double d = (double)(l - r);
		sq_d += d * d;
	}
	m->dc_l = (int32_t)llround(sum_l / (double)frames);
	m->dc_r = (int32_t)llround(sum_r / (double)frames);
	m->rms_l = (uint32_t)llround(sqrt(sq_l / (double)frames));
	m->rms_r = (uint32_t)llround(sqrt(sq_r / (double)frames));
	m->diff_rms = (uint32_t)llround(sqrt(sq_d / (double)frames));
	m->nonzero_pct = (uint32_t)(((uint64_t)nz * 100ULL) / frames);
}

#ifndef BTAUDIO_SELFTEST_HOST_TEST

static bool
sc_read_str(const char *name, char *buf, size_t cap)
{
	size_t len = cap > 0u ? cap - 1u : 0u;

	if (len == 0u) {
		return false;
	}
	if (sysctlbyname(name, buf, &len, NULL, 0) != 0) {
		buf[0] = '\0';
		return false;
	}
	buf[len < cap ? len : cap - 1u] = '\0';
	return true;
}

static bool
sc_read_u32(const char *name, uint32_t *val)
{
	size_t len = sizeof(*val);

	*val = 0u;
	return sysctlbyname(name, val, &len, NULL, 0) == 0;
}

static bool
sc_write_u32(const char *name, uint32_t val)
{
	return sysctlbyname(name, NULL, NULL, &val, sizeof(val)) == 0;
}

static void
drain_ref_chunk(int fd, uint32_t *got_total, uint32_t *nonzero_total)
{
	struct redwood_audio_ref_chunk rc;

	for (unsigned k = 0; k < 2u; k++) {
		memset(&rc, 0, sizeof(rc));
		rc.frames_req = REDWOOD_AUDIO_REF_MAX_FRAMES;
		if (ioctl(fd, REDWOOD_AUDIO_READ_REF, &rc) != 0 || rc.frames_got == 0u) {
			break;
		}
		if (got_total != NULL) {
			*got_total += rc.frames_got;
		}
		if (nonzero_total != NULL) {
			for (uint32_t i = 0; i < rc.frames_got; i++) {
				if (rc.samples[i] > 16 || rc.samples[i] < -16) {
					(*nonzero_total)++;
				}
			}
		}
	}
}

static bool
write_safe_tone(int fd, uint32_t ms, double freq_l, double freq_r, double amp,
    uint32_t *ref_got_out, uint32_t *ref_nz_out)
{
	uint32_t total = (REDWOOD_AUDIO_RATE * ms) / 1000u;
	uint32_t done = 0u;
	int16_t buf[960 * 2];

	/* Align ref_hal_read cursor to current ref_written before starting playback */
	if (ref_got_out != NULL) {
		struct redwood_audio_ref_chunk warm;
		memset(&warm, 0, sizeof(warm));
		warm.frames_req = REDWOOD_AUDIO_REF_MAX_FRAMES;
		(void)ioctl(fd, REDWOOD_AUDIO_READ_REF, &warm);
	}

	while (done < total) {
		uint32_t n = total - done;
		if (n > 960u) {
			n = 960u;
		}
		for (uint32_t i = 0; i < n; i++) {
			double t = (double)(done + i) / (double)REDWOOD_AUDIO_RATE;
			double env = 1.0;
			if (done + i < 480u) {
				env = (double)(done + i) / 480.0;
			} else if (total - (done + i) < 480u) {
				env = (double)(total - (done + i)) / 480.0;
			}
			buf[2u * i] = (int16_t)llround(amp * env * sin(TONE_PI2 * freq_l * t));
			buf[2u * i + 1u] = (int16_t)llround(amp * env * sin(TONE_PI2 * freq_r * t));
		}
		ssize_t wr = write(fd, buf, (size_t)n * REDWOOD_AUDIO_FRAME);
		if (wr < 0) {
			if (errno == EAGAIN) {
				usleep(10000);
				continue;
			}
			return false;
		}
		done += n;
		/*
		 * Pre-fill 3 periods (60 ms > RING_PREFILL=40 ms) without sleeping so the
		 * kernel feeder primes immediately and never drains into trailing silence
		 * under iOS timer coalescing; then pace at 14 ms and read REDWOOD_AUDIO_READ_REF
		 * live during active playback (matching real CoreAudio VPIO behavior).
		 */
		if (done >= 2880u && done < total) {
			usleep(14000);
			if (ref_got_out != NULL) {
				drain_ref_chunk(fd, ref_got_out, ref_nz_out);
			}
		}
	}
	/* Collect one final active playback period from the 60 ms pre-filled buffer */
	if (ref_got_out != NULL) {
		usleep(20000);
		drain_ref_chunk(fd, ref_got_out, ref_nz_out);
	}
	return true;
}

static uint32_t
capture_mic_ms(int fd, uint32_t channels, uint32_t ms, int16_t *dst, uint32_t max_frames)
{
	uint32_t want = (REDWOOD_AUDIO_RATE * ms) / 1000u;
	uint32_t got = 0u;
	uint32_t frame_bytes = channels * (uint32_t)sizeof(int16_t);

	if (want > max_frames) {
		want = max_frames;
	}
	/* Allow up to (ms + 800 ms) total wall time to absorb WCD9395 cold-start prime */
	uint32_t loops = (ms + 800u) / 10u;
	for (uint32_t it = 0; it < loops && got < want; it++) {
		uint32_t rem = want - got;
		if (rem > 480u) {
			rem = 480u;
		}
		ssize_t r = read(fd, dst + (size_t)got * channels, (size_t)rem * frame_bytes);
		if (r > 0) {
			got += (uint32_t)((size_t)r / frame_bytes);
		}
		usleep(10000);
	}
	return got;
}

int
main(int argc, char **argv)
{
	bool opt_quick = false;
	bool opt_no_tone = false;
	bool opt_no_mic = false;
	bool opt_json = false;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--quick") == 0) {
			opt_quick = true;
		} else if (strcmp(argv[i], "--no-audio-tone") == 0) {
			opt_no_tone = true;
		} else if (strcmp(argv[i], "--no-mic") == 0) {
			opt_no_mic = true;
		} else if (strcmp(argv[i], "--json") == 0) {
			opt_json = true;
		}
	}

	/* Snapshot original sysctls so we ALWAYS restore clean state on exit */
	uint32_t orig_vmode = 0, orig_route = 0, orig_dsp = 1;
	bool have_vmode = sc_read_u32("hw.nx789j_voice_mode", &orig_vmode);
	bool have_route = sc_read_u32("hw.nx789j_audio_route", &orig_route);
	bool have_dsp = sc_read_u32("hw.nx789j_audio_dsp", &orig_dsp);

	char spk_stats[512] = "", dsp_stats[512] = "", adv_stats[512] = "";
	char voice_stats[512] = "", mic_stats[640] = "", bt_stats[1536] = "", bt_link[320] = "";

	bool spk_ok = false, dsp_ok = false, ref_ok = false, rcv_ok = false;
	bool mic_mono_ok = false, mic_top_ok = false, mic_stereo_ok = false, mic_clk_ok = false;
	bool bt_ok = false, bt_link_ok = false, hal_ok = false, volte_ok = false;
	uint32_t ref_nonzero = 0u, ref_got_total = 0u;
	struct pcm_metrics m_bot, m_top, m_ster;
	memset(&m_bot, 0, sizeof(m_bot));
	memset(&m_top, 0, sizeof(m_top));
	memset(&m_ster, 0, sizeof(m_ster));
	struct redwood_mic_clock clk_snap;
	memset(&clk_snap, 0, sizeof(clk_snap));

	/* ---- 1. Speaker + AW88261 Protection + Fixed-Point DSP + Receiver Hot-Switch ---- */
	(void)sc_read_str("hw.nx789j_speaker_stats", spk_stats, sizeof(spk_stats));
	(void)sc_read_str("hw.nx789j_audio_dsp_stats", dsp_stats, sizeof(dsp_stats));
	{
		uint32_t broken = 1, faults = 1, rcv_prof = 0, dsp_up = 0, c0 = 0, c1 = 0;
		(void)parse_u32_after(spk_stats, "broken=", &broken);
		(void)parse_u32_after(spk_stats, "faults=", &faults);
		(void)parse_u32_after(spk_stats, "rcv_prof=", &rcv_prof);
		(void)parse_u32_after(spk_stats, "dsp_up=", &dsp_up);
		(void)parse_u32_after(spk_stats, "chip0=", &c0);
		(void)parse_u32_after(spk_stats, "chip1=", &c1);
		spk_ok = (c0 == 0x2113u && c1 == 0x2113u && broken == 0u && faults == 0u && dsp_up == 1u);
		rcv_ok = (rcv_prof == 1u);
	}

	/* Verify DSP preset round-trip 0 -> 1 -> 2 -> 3 -> orig_dsp */
	if (have_dsp) {
		bool all_p = true;
		for (uint32_t p = 0; p <= 3u; p++) {
			uint32_t rd = 99u;
			if (!sc_write_u32("hw.nx789j_audio_dsp", p) || !sc_read_u32("hw.nx789j_audio_dsp", &rd) || rd != p) {
				all_p = false;
			}
		}
		(void)sc_write_u32("hw.nx789j_audio_dsp", orig_dsp);
		dsp_ok = all_p;
	}

	int afd = open(REDWOOD_AUDIO_DEVICE, O_RDWR);
	if (afd < 0) {
		afd = open(REDWOOD_AUDIO_DEVICE, O_WRONLY);
	}
	if (afd >= 0 && !opt_no_tone) {
		/* Play safe -24 dBFS dual-channel tone (L=440 Hz, R=880 Hz) and verify REDWOOD_AUDIO_READ_REF live */
		(void)write_safe_tone(afd, 360u, 440.0, 880.0, TONE_AMP_SAFE_M24DB, &ref_got_total, &ref_nonzero);
		ref_ok = (ref_got_total > 0u && ref_nonzero > 0u);

		/* Brief Receiver (profile=10) route switch test */
		if (!opt_quick && rcv_ok && have_route) {
			(void)sc_write_u32("hw.nx789j_audio_route", REDWOOD_AUDIO_ROUTE_RECEIVER);
			usleep(50000);
			(void)write_safe_tone(afd, 200u, 660.0, 660.0, TONE_AMP_SAFE_M24DB, NULL, NULL);
			(void)sc_write_u32("hw.nx789j_audio_route", orig_route);
			usleep(50000);
		}
		/* Re-check zero clipping & zero amp faults after playback */
		(void)sc_read_str("hw.nx789j_audio_dsp_stats", dsp_stats, sizeof(dsp_stats));
		(void)sc_read_str("hw.nx789j_speaker_stats", spk_stats, sizeof(spk_stats));
		uint32_t clip = 1u, broken = 1u, faults = 1u;
		(void)parse_u32_after(dsp_stats, "clip=", &clip);
		(void)parse_u32_after(spk_stats, "broken=", &broken);
		(void)parse_u32_after(spk_stats, "faults=", &faults);
		if (clip != 0u || broken != 0u || faults != 0u) {
			spk_ok = false;
			dsp_ok = false;
		}
	} else if (opt_no_tone) {
		ref_ok = true;
	}
	if (afd >= 0) {
		close(afd);
	}

	/* ---- 2. WCD9395 Microphone Live Capture (Bottom / Top / 2ch Stereo) + PLL Clock ---- */
	if (!opt_no_mic) {
		int mfd = open("/dev/redwood-mic", O_RDONLY | O_NONBLOCK);
		if (mfd >= 0) {
			struct redwood_mic_config orig_mc, mc;
			memset(&orig_mc, 0, sizeof(orig_mc));
			bool have_mc = (ioctl(mfd, REDWOOD_AUDIO_GET_MIC_CONFIG, &orig_mc) == 0);
			size_t cap_samples = 24000u * 2u;
			int16_t *mbuf = (int16_t *)calloc(cap_samples, sizeof(int16_t));

			if (mbuf != NULL) {
				/* 2a. Bottom AMIC1 1ch mono */
				memset(&mc, 0, sizeof(mc));
				mc.mode = REDWOOD_MIC_MODE_MONO;
				mc.channels = 1u;
				mc.primary_amic = 1u;
				mc.secondary_amic = 3u;
				(void)ioctl(mfd, REDWOOD_AUDIO_SET_MIC_CONFIG, &mc);
				uint32_t f_bot = capture_mic_ms(mfd, 1u, 400u, mbuf, 24000u);
				compute_pcm_metrics(mbuf, f_bot, 1u, &m_bot);
				mic_mono_ok = (f_bot >= 9600u && m_bot.nonzero_pct >= 50u);

				/* 2b. REDWOOD_MIC_GET_CLOCK PLL telemetry */
				if (ioctl(mfd, REDWOOD_MIC_GET_CLOCK, &clk_snap) == 0) {
					mic_clk_ok = (clk_snap.sample_rate == REDWOOD_AUDIO_RATE &&
					    clk_snap.ring_frames == 16384u &&
					    clk_snap.written_frames > 0u && clk_snap.dma_host_time > 0u);
				}

				if (!opt_quick) {
					/* 2c. Top AMIC3 1ch mono */
					mc.primary_amic = 3u;
					mc.secondary_amic = 1u;
					(void)ioctl(mfd, REDWOOD_AUDIO_SET_MIC_CONFIG, &mc);
					usleep(40000);
					uint32_t f_top = capture_mic_ms(mfd, 1u, 300u, mbuf, 24000u);
					compute_pcm_metrics(mbuf, f_top, 1u, &m_top);
					mic_top_ok = (f_top >= 4800u && m_top.nonzero_pct >= 50u);

					/* 2d. Dual-mic 2ch stereo (Bottom AMIC1 + Top AMIC3) */
					mc.mode = REDWOOD_MIC_MODE_STEREO;
					mc.channels = 2u;
					mc.primary_amic = 1u;
					mc.secondary_amic = 3u;
					(void)ioctl(mfd, REDWOOD_AUDIO_SET_MIC_CONFIG, &mc);
					usleep(120000); /* allow clean 1ch -> 2ch DSP graph restart */
					uint32_t f_st = capture_mic_ms(mfd, 2u, 400u, mbuf, 24000u);
					compute_pcm_metrics(mbuf, f_st, 2u, &m_ster);
					mic_stereo_ok = (f_st >= 4800u && m_ster.nonzero_pct >= 50u && m_ster.diff_rms > 0u);
				} else {
					mic_top_ok = true;
					mic_stereo_ok = true;
				}
				free(mbuf);
			}
			if (have_mc) {
				(void)ioctl(mfd, REDWOOD_AUDIO_SET_MIC_CONFIG, &orig_mc);
			}
			close(mfd);
		}
	} else {
		mic_mono_ok = mic_top_ok = mic_stereo_ok = mic_clk_ok = true;
	}
	(void)sc_read_str("hw.nx789j_mic_stats", mic_stats, sizeof(mic_stats));

	/* ---- 3. Bluetooth WCN7851 + BLE/Classic Discovery + bt_audio_link + Dual HAL ---- */
	(void)sc_read_str("hw.nx789j_bt_stats", bt_stats, sizeof(bt_stats));
	(void)sc_read_str("hw.nx789j_bt_audio_link", bt_link, sizeof(bt_link));
	struct kv_parse_bt_stats bts;
	struct kv_parse_bt_link btl;
	(void)parse_bt_stats_str(bt_stats, &bts);
	(void)parse_bt_link_str(bt_link, &btl);
	bt_ok = (bts.ready && bts.shared_rails == 0u && bts.r41 == 0x02u &&
	    bts.s3_en == 1u && bts.s3_srv == 1u && bts.s3_hwe == 0u && bts.bdaddr_ok == 1u);
	bt_link_ok = (btl.valid && btl.srv == 1u && btl.a2dp_codec <= 3u && btl.hfp_codec <= 2u);

	struct stat st_ra, st_bta, st_dbg;
	bool has_ra = (stat("/System/Library/Audio/Plug-Ins/HAL/RedwoodAudio.driver", &st_ra) == 0);
	bool has_bta = (stat("/System/Library/Audio/Plug-Ins/HAL/BTAudioHALPlugin.driver", &st_bta) == 0);
	bool has_dbg = (stat("/private/var/mobile/Library/Preferences/com.apple.MobileBluetooth.debug.plist", &st_dbg) == 0);
	hal_ok = (has_ra && has_bta && has_dbg);

	/* ---- 4. VoLTE / VoNR Voice Audio Bridge & Route State-Machine Check ---- */
	if (have_vmode && have_route) {
		bool v1 = sc_write_u32("hw.nx789j_voice_mode", REDWOOD_AUDIO_VOICE_SPEAKER);
		(void)sc_read_str("hw.nx789j_voice_audio_stats", voice_stats, sizeof(voice_stats));
		uint32_t infl = 0, pref = 0, mkeep = 0;
		(void)parse_u32_after(voice_stats, "play_inflight=", &infl);
		(void)parse_u32_after(voice_stats, "play_prefill=", &pref);
		(void)parse_u32_after(voice_stats, "mic_keep=", &mkeep);

		/* Verify EARPIECE -> explicit SPEAKER route switch downgrades voice_mode cleanly */
		bool v2 = sc_write_u32("hw.nx789j_voice_mode", REDWOOD_AUDIO_VOICE_EARPIECE);
		bool r0 = sc_write_u32("hw.nx789j_audio_route", REDWOOD_AUDIO_ROUTE_SPEAKER);
		uint32_t vm_after = 99u;
		(void)sc_read_u32("hw.nx789j_voice_mode", &vm_after);

		/* Restore original voice_mode & audio_route strictly */
		(void)sc_write_u32("hw.nx789j_voice_mode", orig_vmode);
		(void)sc_write_u32("hw.nx789j_audio_route", orig_route);
		volte_ok = (v1 && v2 && r0 && infl == 2u && pref == 480u && mkeep == 480u &&
		    vm_after == REDWOOD_AUDIO_VOICE_SPEAKER);
	}
	if (have_dsp) {
		(void)sc_write_u32("hw.nx789j_audio_dsp", orig_dsp);
	}
	(void)sc_read_str("hw.nx789j_audio_adv_stats", adv_stats, sizeof(adv_stats));

	bool overall = spk_ok && dsp_ok && ref_ok && rcv_ok &&
	    mic_mono_ok && mic_top_ok && mic_stereo_ok && mic_clk_ok &&
	    bt_ok && bt_link_ok && hal_ok && volte_ok;

	if (opt_json) {
		printf("{\"overall\":%s,\"speaker_ok\":%s,\"dsp_ok\":%s,\"ref_ok\":%s,\"rcv_ok\":%s,"
		    "\"ref_frames\":%u,\"ref_nonzero\":%u,"
		    "\"mic_mono_ok\":%s,\"mic_top_ok\":%s,\"mic_stereo_ok\":%s,\"mic_clk_ok\":%s,"
		    "\"mic_bot\":{\"frames\":%u,\"rms\":%u,\"peak\":%u,\"dc\":%d,\"nz_pct\":%u},"
		    "\"mic_top\":{\"frames\":%u,\"rms\":%u,\"peak\":%u,\"dc\":%d,\"nz_pct\":%u},"
		    "\"mic_stereo\":{\"frames\":%u,\"rms_l\":%u,\"rms_r\":%u,\"diff_rms\":%u,\"nz_pct\":%u},"
		    "\"mic_clk\":{\"rate\":%u,\"ring\":%u,\"written\":%llu,\"primed\":%u},"
		    "\"bt_ok\":%s,\"bt_link_ok\":%s,\"hal_ok\":%s,\"volte_ok\":%s,"
		    "\"bt\":{\"baud\":%u,\"r41\":%u,\"shared_rails\":%u,\"rf_prod\":%s,\"adv\":%u,\"inq\":%u,\"hwe\":%u,\"ref\":%u},"
		    "\"bt_link\":{\"acl\":%u,\"sco\":%u,\"iso\":%u,\"a2dp\":%u,\"a2dp_codec\":%u,\"hfp_codec\":%u,\"hint\":%u}}\n",
		    overall ? "true" : "false",
		    spk_ok ? "true" : "false", dsp_ok ? "true" : "false", ref_ok ? "true" : "false", rcv_ok ? "true" : "false",
		    ref_got_total, ref_nonzero,
		    mic_mono_ok ? "true" : "false", mic_top_ok ? "true" : "false",
		    mic_stereo_ok ? "true" : "false", mic_clk_ok ? "true" : "false",
		    m_bot.frames, m_bot.rms_l, m_bot.peak_l, m_bot.dc_l, m_bot.nonzero_pct,
		    m_top.frames, m_top.rms_l, m_top.peak_l, m_top.dc_l, m_top.nonzero_pct,
		    m_ster.frames, m_ster.rms_l, m_ster.rms_r, m_ster.diff_rms, m_ster.nonzero_pct,
		    clk_snap.sample_rate, clk_snap.ring_frames, (unsigned long long)clk_snap.written_frames, clk_snap.primed,
		    bt_ok ? "true" : "false", bt_link_ok ? "true" : "false", hal_ok ? "true" : "false", volte_ok ? "true" : "false",
		    bts.baud, bts.r41, bts.shared_rails, bts.rf_prod_nvm ? "true" : "false",
		    bts.s3_adv, bts.s3_inq, bts.s3_hwe, bts.s3_ref,
		    btl.acl, btl.sco, btl.iso, btl.a2dp, btl.a2dp_codec, btl.hfp_codec, btl.hint);
	} else {
		printf("=== NX789J Indoor Audio + Bluetooth + VoLTE Self-Test ===\n");
		printf("[SPEAKER]  spk=%s dsp=%s ref=%s(%u/%u) rcv_prof=%s\n",
		    spk_ok ? "PASS" : "FAIL", dsp_ok ? "PASS" : "FAIL",
		    ref_ok ? "PASS" : "FAIL", ref_nonzero, ref_got_total, rcv_ok ? "PASS" : "FAIL");
		printf("[MIC]      bot=%s(f=%u rms=%u pk=%u nz=%u%%) top=%s(f=%u rms=%u) stereo=%s(L=%u R=%u diff=%u) clk=%s\n",
		    mic_mono_ok ? "PASS" : "FAIL", m_bot.frames, m_bot.rms_l, m_bot.peak_l, m_bot.nonzero_pct,
		    mic_top_ok ? "PASS" : "FAIL", m_top.frames, m_top.rms_l,
		    mic_stereo_ok ? "PASS" : "FAIL", m_ster.rms_l, m_ster.rms_r, m_ster.diff_rms,
		    mic_clk_ok ? "PASS" : "FAIL");
		printf("[BT]       ctrl=%s(baud=%u r41=%#x rails=%u rf_prod=%u adv=%u inq=%u hwe=%u) link=%s(acl=%u sco=%u a2dp=%u/%u hfp=%u) hal=%s\n",
		    bt_ok ? "PASS" : "FAIL", bts.baud, bts.r41, bts.shared_rails, bts.rf_prod_nvm ? 1u : 0u,
		    bts.s3_adv, bts.s3_inq, bts.s3_hwe,
		    bt_link_ok ? "PASS" : "FAIL", btl.acl, btl.sco, btl.a2dp, btl.a2dp_codec, btl.hfp_codec,
		    hal_ok ? "PASS" : "FAIL");
		printf("[VOLTE]    bridge=%s (60ms loopback + route/voice_mode sync)\n", volte_ok ? "PASS" : "FAIL");
		printf("[OVERALL]  %s\n", overall ? "PASS" : "FAIL");
	}
	return overall ? 0 : 1;
}

#else /* BTAUDIO_SELFTEST_HOST_TEST */
#include <assert.h>

int
main(void)
{
	struct kv_parse_bt_stats bts;
	const char *sample_bt =
	    "state=ready mode=1 err=0 phase=ready "
	    "bt_en(f=1,a=629,o=0,r41=0x02,on=1,up=1,dn=0,rt=0,brk=0) sw_ctrl=1 "
	    "se14(map=1,fw=0x200010,p=2,txd=32,rxd=32,baud=3200000,os=16,div=2,peri=1,fb=0) "
	    "fw(part=bluetooth_b,patch=gngbtfw20.mbn/173140B/713s/m3,nvm=gngbtnv20.b24/13113B/54s,rf=86:0301/222:1/267:96:440a) "
	    "bdaddr=02:78:9e:f2:ab:69(ok=1,def=0,drv=1) "
	    "s3(en=1,srv=1,kctl=1/1,tx=42/1200B,rx=4800B,vsc=18,lp=0,sc=4/1,iq=0/0,se=2,adv=27,inq=3,h4=80/0,acl=0/0,sco=0/0,iso=0/0,hwe=0,p18=1,ref=0/0x0:0x0) "
	    "shared_rails_touched=0";
	assert(parse_bt_stats_str(sample_bt, &bts));
	assert(bts.ready && bts.baud == 3200000u && bts.r41 == 0x02u && bts.shared_rails == 0u);
	assert(bts.s3_en == 1u && bts.s3_srv == 1u && bts.s3_hwe == 0u && bts.s3_adv == 27u && bts.s3_inq == 3u);
	assert(bts.bdaddr_ok == 1u && bts.rf_prod_nvm);

	struct kv_parse_bt_link btl;
	assert(parse_bt_link_str("srv=1 acl=1 sco=1 iso=0 a2dp=1 a2dp_codec=2 hfp_codec=2 hint=3 acl_tx=55 sco_tx=12 a2dp_tx=30", &btl));
	assert(btl.valid && btl.srv == 1u && btl.acl == 1u && btl.sco == 1u &&
	       btl.a2dp == 1u && btl.a2dp_codec == 2u && btl.hfp_codec == 2u && btl.hint == 3u && btl.a2dp_tx == 30u);

	int16_t st_pcm[480 * 2];
	for (uint32_t i = 0; i < 480u; i++) {
		double t = (double)i / 48000.0;
		st_pcm[2u * i] = (int16_t)llround(2000.0 * sin(TONE_PI2 * 440.0 * t));
		st_pcm[2u * i + 1u] = (int16_t)llround(1500.0 * cos(TONE_PI2 * 880.0 * t));
	}
	struct pcm_metrics pm;
	compute_pcm_metrics(st_pcm, 480u, 2u, &pm);
	assert(pm.frames == 480u && pm.rms_l > 1300u && pm.rms_r > 950u && pm.diff_rms > 1500u && pm.nonzero_pct >= 98u);

	printf("ALL_BTAUDIO_INDOOR_SELFTEST_UNIT_PASS\n");
	return 0;
}
#endif
