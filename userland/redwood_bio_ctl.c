/*
 * redwood_bio_ctl.c -- NX789J pure-C on-device biometric controller:
 *   - Direct /dev/redwood-camera (sensor=2 Front OV16A1Q) MIPI RAW10 capture -> 8-bit luma ->
 *     256-dim Sobel + CS-LBP facial descriptor (zero AVFoundation / cameracaptured background block,
 *     guaranteed CAMIOC_STOP + close power-down!).
 *   - Direct /dev/redwood-fp (Goodix optical UFP Phase F1) capabilities & circle dwell events.
 *   - Strictly isolated /private/var/hakios/bio/ storage (NEVER touches Android /data/vendor/goodix/).
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "redwood_bio_face.h"
#include "../patches/xnu-12377/added/bsd/sys/redwood_camera.h"

#define RW_FP_DEV_PATH_LOCAL "/dev/redwood-fp"
#define RW_FP_IOC_GET_CAPS   _IOR('F', 1, struct rw_fp_caps_local)

struct rw_fp_caps_local {
	uint32_t abi_version;
	uint32_t sensor_kind;
	uint32_t spi_boundary;
	uint32_t qup_id;
	uint32_t spi_max_hz;
	uint16_t gpio_pwr;
	uint16_t gpio_rst;
	uint16_t gpio_irq;
	uint16_t ufp_center_x;
	uint16_t ufp_center_y;
	uint16_t ufp_radius;
	uint16_t hbm_dbv;
	uint16_t hbm_max_ms;
	uint32_t qsee_ta_bytes;
	uint32_t sep_apple_pay_supported;
	char     qsee_ta_name[32];
};

struct rw_fp_evt_local {
	uint32_t magic;
	uint16_t version;
	uint16_t type;
	uint64_t timestamp_abs;
	uint64_t mono_ms;
	uint16_t x_px;
	uint16_t y_px;
	uint16_t major_px;
	uint16_t dbv_value;
	uint32_t dwell_ms;
	uint32_t flags;
	uint32_t seq;
	uint32_t reserved[5];
};

static int
load_store(struct rw_bio_face_store *st)
{
	if (!rw_bio_validate_path(RW_BIO_TEMPLATE_PATH)) return RW_BIO_FACE_ERR_PATH;
	int fd = open(RW_BIO_TEMPLATE_PATH, O_RDONLY);
	if (fd < 0) return RW_BIO_FACE_ERR_IO;
	ssize_t n = read(fd, st, sizeof(*st));
	close(fd);
	if (n != (ssize_t)sizeof(*st)) return RW_BIO_FACE_ERR_CORRUPT;
	return rw_bio_store_validate(st);
}

static int
save_store(const struct rw_bio_face_store *st)
{
	if (!rw_bio_validate_path(RW_BIO_TEMPLATE_PATH)) return RW_BIO_FACE_ERR_PATH;
	mkdir("/private/var/hakios", 0755);
	mkdir("/private/var/hakios/bio", 0700);
	int fd = open(RW_BIO_TEMPLATE_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) return RW_BIO_FACE_ERR_IO;
	ssize_t n = write(fd, st, sizeof(*st));
	fsync(fd);
	close(fd);
	return (n == (ssize_t)sizeof(*st)) ? RW_BIO_FACE_OK : RW_BIO_FACE_ERR_IO;
}

static void
read_mode(char *buf, size_t cap)
{
	strlcpy(buf, "off", cap);
	int fd = open(RW_BIO_MODE_PATH, O_RDONLY);
	if (fd >= 0) {
		ssize_t n = read(fd, buf, cap - 1);
		close(fd);
		if (n > 0) {
			buf[n] = '\0';
			buf[strcspn(buf, "\r\n \t")] = '\0';
		}
	}
}

/* Unpack MIPI RAW10 (5 bytes -> 4 pixels MSBs) into 2x2 binned grayscale Y buffer for fast face extraction */
static void
unpack_raw10_half_luma(const uint8_t *raw, uint32_t w, uint32_t h, uint32_t stride, uint32_t black10,
    uint8_t *y_out, uint32_t *out_w, uint32_t *out_h)
{
	uint32_t hw = w / 2u;
	uint32_t hh = h / 2u;
	uint32_t blk8 = black10 >> 2;
	if (blk8 > 64u) blk8 = 16u;

	uint64_t sum = 0;
	for (uint32_t y = 0; y < hh; y++) {
		const uint8_t *r0 = raw + (size_t)(y * 2u) * stride;
		const uint8_t *r1 = raw + (size_t)(y * 2u + 1u) * stride;
		uint8_t *dst = y_out + (size_t)y * hw;
		for (uint32_t x = 0; x < hw; x += 2u) {
			uint32_t gx = (x * 2u / 4u) * 5u;
			/* 2x2 Bayer cell (4 pixels) average -> clean noise-free luma */
			uint32_t a0 = (uint32_t)r0[gx + 0] + r0[gx + 1] + r1[gx + 0] + r1[gx + 1];
			uint32_t a1 = (uint32_t)r0[gx + 2] + r0[gx + 3] + r1[gx + 2] + r1[gx + 3];
			int v0 = (int)(a0 >> 2) - (int)blk8;
			int v1 = (int)(a1 >> 2) - (int)blk8;
			if (v0 < 0) v0 = 0;
			if (v1 < 0) v1 = 0;
			dst[x] = (uint8_t)(v0 > 255 ? 255 : v0);
			if (x + 1u < hw) {
				dst[x + 1u] = (uint8_t)(v1 > 255 ? 255 : v1);
			}
			sum += (uint64_t)dst[x] + (x + 1u < hw ? dst[x + 1u] : 0u);
		}
	}
	/* Soft digital gain boost if raw sensor AE starts dim (target mean ~110 when signal > 2) */
	double mean = (hw * hh > 0) ? ((double)sum / (double)(hw * hh)) : 0.0;
	if (mean > 2.5 && mean < 75.0) {
		double gain = 110.0 / mean;
		if (gain > 8.0) gain = 8.0;
		for (size_t i = 0; i < (size_t)hw * hh; i++) {
			int v = (int)(y_out[i] * gain + 0.5);
			y_out[i] = (uint8_t)(v > 255 ? 255 : v);
		}
	}
	*out_w = hw;
	*out_h = hh;
}

static int
open_front_native(struct redwood_camera_info *info_out)
{
	int fd = open(REDWOOD_CAMERA_DEVICE, O_RDWR);
	if (fd < 0) {
		printf("bio_cam: open %s failed errno=%d\n", REDWOOD_CAMERA_DEVICE, errno);
		return -1;
	}
	struct redwood_camera_command sel = {
		.command = REDWOOD_CAMERA_SENSOR,
		.a = 2u, /* sensor 2 = Front OV16A1Q */
		.b = ~0u,
	};
	if (write(fd, &sel, sizeof(sel)) != (ssize_t)sizeof(sel)) {
		printf("bio_cam: select front sensor=2 failed errno=%d\n", errno);
		close(fd);
		return -1;
	}
	memset(info_out, 0, sizeof(*info_out));
	if (ioctl(fd, CAMIOC_G_INFO, info_out) != 0) {
		printf("bio_cam: CAMIOC_G_INFO failed errno=%d\n", errno);
		close(fd);
		return -1;
	}
	return fd;
}

static int
capture_front_descs(int want_frames, struct rw_bio_face_desc *out_descs, int *out_count)
{
	*out_count = 0;
	struct redwood_camera_info info;
	int fd = open_front_native(&info);
	if (fd < 0) return -1;

	printf("bio_cam: front OV16A1Q chip=0x%04x %ux%u stride=%u black=%u flags=0x%x\n",
	    info.front_chip_id, info.width, info.height, info.stride, info.black, info.flags);
	fflush(stdout);

	size_t payload_sz = (size_t)info.stride * info.height;
	size_t frame_sz = sizeof(struct redwood_camera_frame) + payload_sz;
	uint8_t *buf = (uint8_t *)malloc(frame_sz);
	uint8_t *ybuf = (uint8_t *)malloc((size_t)(info.width / 2u) * (info.height / 2u));
	if (!buf || !ybuf) {
		free(buf);
		free(ybuf);
		ioctl(fd, CAMIOC_STOP);
		close(fd);
		return -1;
	}

	int ok_frames = 0;
	int total_try = want_frames + 3; /* 3 warm-up/AE frames */
	uint32_t cur_exp = 0, cur_gain = 0;
	for (int i = 0; i < total_try; i++) {
		struct redwood_camera_capture cap;
		memset(&cap, 0, sizeof(cap));
		if (ioctl(fd, CAMIOC_CAPTURE, &cap) != 0 || !REDWOOD_CAM_CAPTURE_HAS_FRAME(&cap)) {
			printf("bio_cam: capture #%d err=%u state=%u flags=0x%x errno=%d\n",
			    i + 1, cap.error, cap.state, cap.flags, errno);
			continue;
		}
		ssize_t n = read(fd, buf, frame_sz);
		if (n != (ssize_t)frame_sz) {
			printf("bio_cam: read #%d short %zd/%zu\n", i + 1, n, frame_sz);
			continue;
		}
		const struct redwood_camera_frame *fhdr = (const struct redwood_camera_frame *)buf;
		const uint8_t *raw = buf + sizeof(struct redwood_camera_frame);
		uint32_t yw = 0, yh = 0;
		unpack_raw10_half_luma(raw, info.width, info.height, info.stride, info.black, ybuf, &yw, &yh);
		if (i < 3) {
			/* Simple closed-loop AE during warm-up frames */
			uint64_t ysum = 0;
			size_t ycnt = (size_t)yw * yh;
			for (size_t k = 0; k < ycnt; k += 4u) ysum += ybuf[k];
			double ym = ycnt > 0 ? ((double)ysum / (double)(ycnt / 4u)) : 0.0;
			if (cur_exp == 0) {
				cur_exp = fhdr->exposure_lines > 0 ? fhdr->exposure_lines : 800u;
				cur_gain = fhdr->gain > 0 ? fhdr->gain : (fhdr->gain_unity > 0 ? fhdr->gain_unity : 256u);
			}
			if (ym < 55.0) {
				uint32_t max_exp = fhdr->frame_lines_max > fhdr->margin ? (fhdr->frame_lines_max - fhdr->margin) : 4000u;
				if (max_exp > 6000u) max_exp = 6000u;
				uint32_t max_gain = fhdr->gain_max > 0 ? fhdr->gain_max : 4096u;
				cur_exp = cur_exp * 2u;
				if (cur_exp > max_exp) {
					cur_exp = max_exp;
					cur_gain = cur_gain * 2u;
					if (cur_gain > max_gain) cur_gain = max_gain;
				}
				struct redwood_camera_command ae = {
					.command = REDWOOD_CAMERA_EXPOSURE,
					.a = cur_exp,
					.b = cur_gain,
					.c = 0,
				};
				(void)write(fd, &ae, sizeof(ae));
			}
			continue;
		}
		struct rw_bio_face_desc desc;
		int erc = rw_bio_face_extract_y(ybuf, yw, yh, yw, &desc);
		printf("bio_cam: frame#%d (%ux%u->%ux%u exp=%u gain=%u) meanY=%.1f stdY=%.1f edge=%.1f usable=%d rc=%d\n",
		    i + 1, info.width, info.height, yw, yh, fhdr->exposure_lines, fhdr->gain,
		    desc.quality.mean_y, desc.quality.std_y, desc.quality.mean_edge,
		    desc.quality.usable ? 1 : 0, erc);
		fflush(stdout);
		if (ok_frames < want_frames) {
			out_descs[ok_frames++] = desc;
		}
	}

	(void)ioctl(fd, CAMIOC_STOP);
	close(fd);
	free(buf);
	free(ybuf);
	*out_count = ok_frames;
	return ok_frames > 0 ? 0 : -1;
}

static int
cmd_status(void)
{
	char mode[32];
	read_mode(mode, sizeof(mode));

	struct redwood_camera_info info;
	int cfd = open_front_native(&info);
	if (cfd >= 0) {
		printf("front_camera: /dev/redwood-camera sensor=2 LIVE (chip=0x%04x %ux%u stride=%u flags=0x%x)\n",
		    info.front_chip_id, info.width, info.height, info.stride, info.flags);
		close(cfd);
	} else {
		printf("front_camera: /dev/redwood-camera unavailable\n");
	}

	int ffd = open(RW_FP_DEV_PATH_LOCAL, O_RDONLY | O_NONBLOCK);
	if (ffd >= 0) {
		struct rw_fp_caps_local caps;
		memset(&caps, 0, sizeof(caps));
		if (ioctl(ffd, RW_FP_IOC_GET_CAPS, &caps) == 0) {
			printf("ufp_fp: /dev/redwood-fp LIVE (abi=%u qup=%u tz_boundary=%u ta=%s(%uB) circle=(%u,%u,r=%u) hbm=0x%x/%ums sep_apple_pay=%u)\n",
			    caps.abi_version, caps.qup_id, caps.spi_boundary, caps.qsee_ta_name, caps.qsee_ta_bytes,
			    caps.ufp_center_x, caps.ufp_center_y, caps.ufp_radius, caps.hbm_dbv, caps.hbm_max_ms,
			    caps.sep_apple_pay_supported);
		}
		close(ffd);
	}

	struct rw_bio_face_store st;
	int sret = load_store(&st);
	if (sret == RW_BIO_FACE_OK) {
		printf("face_store: ENROLLED poses=%u strikes=%u locked_out=%u path=%s\n",
		    st.pose_count, st.failed_strikes, st.locked_out, RW_BIO_TEMPLATE_PATH);
	} else {
		printf("face_store: NOT_ENROLLED (rc=%d)\n", sret);
	}
	printf("broker_mode: %s (opt-in only; ApplePay/SEP/Passcode=HARD_DENIED)\n", mode);
	return 0;
}

int
main(int argc, char **argv)
{
	const char *cmd = argc >= 2 ? argv[1] : "status";
	if (strcmp(cmd, "status") == 0) {
		return cmd_status();
	}
	if (strcmp(cmd, "probe-front") == 0) {
		int want = argc >= 3 ? atoi(argv[2]) : 3;
		if (want < 1) want = 1;
		if (want > 3) want = 3;
		struct rw_bio_face_desc descs[3];
		int got = 0;
		int rc = capture_front_descs(want, descs, &got);
		float self_sim = (got >= 2) ? rw_bio_face_cosine(descs[0].vec, descs[1].vec) : 0.0f;
		printf("PROBE_FRONT_DONE rc=%d got=%d frame01_cos=%.4f\n", rc, got, self_sim);
		return rc == 0 ? 0 : 1;
	}
	if (strcmp(cmd, "enroll-face") == 0) {
		struct rw_bio_face_desc descs[3];
		int got = 0;
		capture_front_descs(3, descs, &got);
		struct rw_bio_face_store st;
		rw_bio_store_init(&st);
		int added = 0;
		for (int i = 0; i < got; i++) {
			if (rw_bio_store_add_pose(&st, &descs[i]) == RW_BIO_FACE_OK) {
				added++;
			}
		}
		if (added == 0) {
			printf("ENROLL_FACE_FAIL: no usable face frame (room too dark or featureless)\n");
			return 2;
		}
		int src = save_store(&st);
		printf("ENROLL_FACE_OK poses=%d save_rc=%d path=%s\n", added, src, RW_BIO_TEMPLATE_PATH);
		return src == RW_BIO_FACE_OK ? 0 : 3;
	}
	if (strcmp(cmd, "verify-face") == 0) {
		struct rw_bio_face_store st;
		int lrc = load_store(&st);
		if (lrc != RW_BIO_FACE_OK) {
			printf("VERIFY_FACE_NO_TEMPLATE rc=%d\n", lrc);
			return 2;
		}
		struct rw_bio_face_desc descs[3];
		int got = 0;
		capture_front_descs(3, descs, &got);
		bool matched = false;
		float best = 0.0f;
		for (int i = 0; i < got; i++) {
			float s = 0.0f;
			int mrc = rw_bio_store_verify(&st, &descs[i], RW_BIO_FACE_MATCH_THRESH, &s);
			if (s > best) best = s;
			if (mrc == RW_BIO_FACE_OK) {
				matched = true;
				break;
			}
			if (mrc == RW_BIO_FACE_ERR_LOCKOUT) {
				break;
			}
		}
		save_store(&st);
		printf("VERIFY_FACE_%s best_score=%.4f strikes=%u locked=%u\n",
		    matched ? "MATCH" : "NO_MATCH", best, st.failed_strikes, st.locked_out);
		return matched ? 0 : 1;
	}
	if (strcmp(cmd, "clear-face") == 0) {
		unlink(RW_BIO_TEMPLATE_PATH);
		printf("CLEAR_FACE_OK\n");
		return 0;
	}
	if (strcmp(cmd, "mode") == 0 && argc >= 3) {
		const char *m = argv[2];
		if (strcmp(m, "off") != 0 && strcmp(m, "face") != 0 &&
		    strcmp(m, "ufp") != 0 && strcmp(m, "face+ufp") != 0) {
			printf("Invalid mode (use off|face|ufp|face+ufp)\n");
			return 2;
		}
		mkdir("/private/var/hakios", 0755);
		mkdir("/private/var/hakios/bio", 0700);
		int fd = open(RW_BIO_MODE_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (fd < 0) return 3;
		(void)write(fd, m, strlen(m));
		(void)write(fd, "\n", 1);
		close(fd);
		printf("BIO_MODE_SET=%s\n", m);
		return 0;
	}
	if (strcmp(cmd, "test-ufp") == 0) {
		int timeout = argc >= 3 ? atoi(argv[2]) : 5;
		int fd = open(RW_FP_DEV_PATH_LOCAL, O_RDONLY | O_NONBLOCK);
		if (fd < 0) return 2;
		struct pollfd pfd = { .fd = fd, .events = POLLIN };
		int pr = poll(&pfd, 1, timeout * 1000);
		if (pr > 0) {
			struct rw_fp_evt_local ev;
			ssize_t n = read(fd, &ev, sizeof(ev));
			printf("UFP_EVENT bytes=%zd type=%u pos=(%u,%u) dwell=%ums\n",
			    n, n == (ssize_t)sizeof(ev) ? ev.type : 0u,
			    n == (ssize_t)sizeof(ev) ? ev.x_px : 0u,
			    n == (ssize_t)sizeof(ev) ? ev.y_px : 0u,
			    n == (ssize_t)sizeof(ev) ? ev.dwell_ms : 0u);
		} else {
			printf("UFP_TIMEOUT (%ds)\n", timeout);
		}
		close(fd);
		return 0;
	}
	printf("Usage: redwood_bio_ctl <status|probe-front|enroll-face|verify-face|clear-face|test-ufp|mode>\n");
	return 2;
}
