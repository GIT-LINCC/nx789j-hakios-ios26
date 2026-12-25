/* SPDX-License-Identifier: MIT */
/*
 * redwood_fbcap.c -- Zero-PrivateFrameworks arm64e CLI for high-FPS live
 * framebuffer video recording and instant full-res screenshots via /dev/redwood-fb.
 *
 * Output format (.rwv / RWV1):
 *   Header (32 bytes LE): magic "RWV1", width, height, scale, target_fps,
 *                         native_w, native_h, frame_count.
 *   Per-frame record (24 bytes LE + payload):
 *     timestamp_ns, fb_seq, flags (0=dup, 1=zlib_key, 2=zlib_xor_delta), payload_len.
 */
#define RWFB_USERSPACE 1

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>

#include "redwood_fb.h"

#define RWFB_DEV_PATH "/dev/redwood-fb"

struct rwv_header {
	char     magic[4];
	uint32_t width;
	uint32_t height;
	uint32_t scale;
	uint32_t target_fps;
	uint32_t native_w;
	uint32_t native_h;
	uint32_t frame_count;
};

struct rwv_frame_hdr {
	uint64_t timestamp_ns;
	uint64_t fb_seq;
	uint32_t flags;
	uint32_t payload_len;
};

enum {
	RWV_FRAME_DUP       = 0u,
	RWV_FRAME_KEY_ZLIB  = 1u,
	RWV_FRAME_XOR_ZLIB  = 2u,
};

static uint64_t
mono_now_ns(void)
{
	return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static void
sleep_until_ns(uint64_t target_ns)
{
	uint64_t now = mono_now_ns();

	if (target_ns <= now) {
		return;
	}
	uint64_t delta = target_ns - now;
	struct timespec req;
	req.tv_sec = (time_t)(delta / 1000000000ull);
	req.tv_nsec = (long)(delta % 1000000000ull);
	while (nanosleep(&req, &req) != 0 && errno == EINTR) {
	}
}

static void
usage(const char *prog)
{
	fprintf(stderr,
	    "usage: %s [-i] [-o path] [-d duration_ms] [-n max_frames] [-f fps] [-s scale] [-k keyint] [-q]\n",
	    prog);
}

int
main(int argc, char **argv)
{
	const char *out_path = "/tmp/fbcap.rwv";
	uint32_t duration_ms = 3000u;
	uint32_t max_frames = 0u;
	uint32_t target_fps = 30u;
	uint32_t scale = 4u;
	uint32_t key_interval = 30u;
	bool info_only = false;
	bool quiet = false;
	int opt;

	while ((opt = getopt(argc, argv, "io:d:n:f:s:k:qh")) != -1) {
		switch (opt) {
		case 'i':
			info_only = true;
			break;
		case 'o':
			out_path = optarg;
			break;
		case 'd':
			duration_ms = (uint32_t)strtoul(optarg, NULL, 10);
			break;
		case 'n':
			max_frames = (uint32_t)strtoul(optarg, NULL, 10);
			break;
		case 'f':
			target_fps = (uint32_t)strtoul(optarg, NULL, 10);
			break;
		case 's':
			scale = (uint32_t)strtoul(optarg, NULL, 10);
			break;
		case 'k':
			key_interval = (uint32_t)strtoul(optarg, NULL, 10);
			break;
		case 'q':
			quiet = true;
			break;
		default:
			usage(argv[0]);
			return 2;
		}
	}

	if (target_fps == 0u || target_fps > 120u || scale == 0u || scale > RWFB_MAX_SCALE) {
		fprintf(stderr, "rwfbcap: invalid fps=%u or scale=%u\n", target_fps, scale);
		return 2;
	}
	if (key_interval == 0u) {
		key_interval = 30u;
	}

	int fd = open(RWFB_DEV_PATH, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "rwfbcap: open(%s) failed: %s\n", RWFB_DEV_PATH, strerror(errno));
		return 1;
	}

	struct redwood_fb_info info;
	memset(&info, 0, sizeof(info));
	if (ioctl(fd, RWFB_IOC_INFO, &info) != 0) {
		fprintf(stderr, "rwfbcap: RWFB_IOC_INFO failed: %s\n", strerror(errno));
		close(fd);
		return 1;
	}

	if (info_only) {
		printf("active=%u width=%u height=%u stride=%u panel_off=%u fb_seq=%llu ts_ns=%llu\n",
		    info.active, info.width, info.height, info.stride, info.panel_off,
		    (unsigned long long)info.fb_seq, (unsigned long long)info.timestamp_ns);
		close(fd);
		return 0;
	}

	if (info.active == 0u || info.panel_off != 0u) {
		fprintf(stderr, "rwfbcap: scanout inactive (active=%u panel_off=%u)\n",
		    info.active, info.panel_off);
		close(fd);
		return 1;
	}

	uint32_t out_w = 0u, out_h = 0u, out_bytes = 0u;
	if (!redwood_fb_compute_geom(info.width, info.height, scale, &out_w, &out_h, &out_bytes)) {
		fprintf(stderr, "rwfbcap: invalid geom %ux%u scale=%u\n", info.width, info.height, scale);
		close(fd);
		return 1;
	}

	uLongf zcap = compressBound((uLong)out_bytes);
	uint8_t *cur_buf = (uint8_t *)malloc(out_bytes);
	uint8_t *prev_buf = (uint8_t *)malloc(out_bytes);
	uint8_t *xor_buf = (uint8_t *)malloc(out_bytes);
	uint8_t *z_buf = (uint8_t *)malloc(zcap);
	if (cur_buf == NULL || prev_buf == NULL || xor_buf == NULL || z_buf == NULL) {
		fprintf(stderr, "rwfbcap: out of memory (%u B/frame)\n", out_bytes);
		free(cur_buf);
		free(prev_buf);
		free(xor_buf);
		free(z_buf);
		close(fd);
		return 1;
	}

	FILE *fp = fopen(out_path, "wb");
	if (fp == NULL) {
		fprintf(stderr, "rwfbcap: fopen(%s) failed: %s\n", out_path, strerror(errno));
		free(cur_buf);
		free(prev_buf);
		free(xor_buf);
		free(z_buf);
		close(fd);
		return 1;
	}

	struct rwv_header hdr;
	memcpy(hdr.magic, "RWV1", 4);
	hdr.width = out_w;
	hdr.height = out_h;
	hdr.scale = scale;
	hdr.target_fps = target_fps;
	hdr.native_w = info.width;
	hdr.native_h = info.height;
	hdr.frame_count = 0u;
	if (fwrite(&hdr, sizeof(hdr), 1, fp) != 1) {
		fprintf(stderr, "rwfbcap: write header failed\n");
		fclose(fp);
		free(cur_buf);
		free(prev_buf);
		free(xor_buf);
		free(z_buf);
		close(fd);
		return 1;
	}

	uint64_t period_ns = 1000000000ull / (uint64_t)target_fps;
	uint64_t start_ns = mono_now_ns();
	uint64_t end_ns = start_ns + (uint64_t)duration_ms * 1000000ull;
	uint64_t next_tick_ns = start_ns;
	uint64_t last_seq = 0ull;
	bool have_prev = false;
	uint32_t frames = 0u, unique_frames = 0u, dup_frames = 0u;
	uint64_t total_bytes = sizeof(hdr);
	int rc = 0;

	for (;;) {
		if (max_frames != 0u) {
			if (frames >= max_frames) {
				break;
			}
		} else if (frames > 0u && mono_now_ns() >= end_ns) {
			break;
		}
		if (frames > 0u) {
			next_tick_ns += period_ns;
			sleep_until_ns(next_tick_ns);
		}

		struct redwood_fb_frame_req req;
		memset(&req, 0, sizeof(req));
		req.dst_addr = (uint64_t)(uintptr_t)cur_buf;
		req.dst_cap = out_bytes;
		req.scale = scale;
		req.format = RWFB_FMT_RGB24;
		req.flags = have_prev ? RWFB_FLAG_ONLY_IF_NEWER : 0u;
		req.last_seq = last_seq;

		int ioc = ioctl(fd, RWFB_IOC_CAPTURE, &req);
		if (ioc != 0) {
			if (errno == EAGAIN && have_prev) {
				struct rwv_frame_hdr fhdr;
				fhdr.timestamp_ns = req.timestamp_ns != 0ull ? req.timestamp_ns : mono_now_ns();
				fhdr.fb_seq = req.fb_seq != 0ull ? req.fb_seq : last_seq;
				fhdr.flags = RWV_FRAME_DUP;
				fhdr.payload_len = 0u;
				if (fwrite(&fhdr, sizeof(fhdr), 1, fp) != 1) {
					fprintf(stderr, "rwfbcap: write dup hdr failed\n");
					rc = 1;
					break;
				}
				frames++;
				dup_frames++;
				total_bytes += sizeof(fhdr);
				continue;
			}
			fprintf(stderr, "rwfbcap: RWFB_IOC_CAPTURE failed: %s\n", strerror(errno));
			rc = 1;
			break;
		}

		if (req.out_width != out_w || req.out_height != out_h || req.out_bytes != out_bytes) {
			fprintf(stderr, "rwfbcap: geometry changed mid-capture (%ux%u vs %ux%u)\n",
			    req.out_width, req.out_height, out_w, out_h);
			rc = 1;
			break;
		}

		bool is_key = !have_prev || (unique_frames % key_interval == 0u);
		const uint8_t *src = cur_buf;
		if (!is_key) {
			const uint64_t *a64 = (const uint64_t *)cur_buf;
			const uint64_t *b64 = (const uint64_t *)prev_buf;
			uint64_t *d64 = (uint64_t *)xor_buf;
			size_t n64 = out_bytes / sizeof(uint64_t);
			for (size_t i = 0; i < n64; i++) {
				d64[i] = a64[i] ^ b64[i];
			}
			for (size_t i = n64 * sizeof(uint64_t); i < out_bytes; i++) {
				xor_buf[i] = (uint8_t)(cur_buf[i] ^ prev_buf[i]);
			}
			src = xor_buf;
		}

		uLongf zlen = zcap;
		int zrc = compress2(z_buf, &zlen, src, (uLong)out_bytes, Z_BEST_SPEED);
		if (zrc != Z_OK) {
			fprintf(stderr, "rwfbcap: compress2 failed (%d)\n", zrc);
			rc = 1;
			break;
		}

		struct rwv_frame_hdr fhdr;
		fhdr.timestamp_ns = req.timestamp_ns;
		fhdr.fb_seq = req.fb_seq;
		fhdr.flags = is_key ? RWV_FRAME_KEY_ZLIB : RWV_FRAME_XOR_ZLIB;
		fhdr.payload_len = (uint32_t)zlen;
		if (fwrite(&fhdr, sizeof(fhdr), 1, fp) != 1 || fwrite(z_buf, 1, zlen, fp) != zlen) {
			fprintf(stderr, "rwfbcap: write frame failed\n");
			rc = 1;
			break;
		}

		uint8_t *tmp = prev_buf;
		prev_buf = cur_buf;
		cur_buf = tmp;
		have_prev = true;
		last_seq = req.fb_seq;
		frames++;
		unique_frames++;
		total_bytes += sizeof(fhdr) + zlen;
	}

	hdr.frame_count = frames;
	if (fseek(fp, 0, SEEK_SET) == 0) {
		(void)fwrite(&hdr, sizeof(hdr), 1, fp);
	}
	fclose(fp);
	close(fd);
	free(cur_buf);
	free(prev_buf);
	free(xor_buf);
	free(z_buf);

	uint64_t elapsed_ms = (mono_now_ns() - start_ns) / 1000000ull;
	if (!quiet) {
		printf("rwfbcap: frames=%u unique=%u dup=%u res=%ux%u native=%ux%u scale=%u dur_ms=%llu bytes=%llu out=%s\n",
		    frames, unique_frames, dup_frames, out_w, out_h, info.width, info.height,
		    scale, (unsigned long long)elapsed_ms, (unsigned long long)total_bytes, out_path);
	}
	return rc;
}
