/*
 * redwood_bio_ctl.c -- NX789J pure-C on-device biometric controller:
 *   - Direct /dev/redwood-camera (sensor=2 Front OV16A1Q) MIPI RAW10 capture -> 8-bit luma ->
 *     256-dim Sobel + CS-LBP facial descriptor (zero AVFoundation / cameracaptured background block,
 *     guaranteed CAMIOC_STOP + close power-down!).
 *   - Direct /dev/redwood-fp (Goodix optical UFP Phase F1) capabilities & circle dwell events.
 *   - Strictly isolated /private/var/hakios/bio/ storage owned by mobile(501:501) so both root
 *     CLI and mobile(501) AppStore/Passwords/Preferences processes can read/verify cleanly
 *     (NEVER touches Android /data/vendor/goodix/).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "redwood_bio_cam.h"

#define RW_FP_DEV_PATH_LOCAL "/dev/redwood-fp"
#define RW_FP_IOC_GET_CAPS   _IOR('F', 1, struct rw_fp_caps_local)
#define RW_FP_IOC_GET_STATE  _IOR('F', 2, struct rw_fp_state_local)

struct rw_fp_state_local {
	uint32_t power_state;
	uint32_t finger_state;
	uint32_t hbm_active;
	uint32_t hbm_policy_enabled;
	uint32_t irq_asserted;
	uint32_t irq_count;
	uint32_t reset_count;
	uint32_t ufp_down_count;
	uint32_t ufp_hold_count;
	uint32_t hbm_on_count;
	uint32_t hbm_timeout_count;
	uint32_t tz_spi_denied_count;
	uint32_t saved_dbv;
	uint32_t current_dbv;
};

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

static int
cmd_status(void)
{
	char mode[32];
	read_mode(mode, sizeof(mode));

	struct redwood_camera_info info;
	int cfd = rw_bio_open_front_native(&info, false);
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
		struct rw_fp_state_local fst;
		memset(&fst, 0, sizeof(fst));
		if (ioctl(ffd, RW_FP_IOC_GET_STATE, &fst) == 0) {
			printf("ufp_state: pwr=%u finger=%u down_cnt=%u hold_cnt=%u hbm=%u tz_denied=%u\n",
			    fst.power_state, fst.finger_state, fst.ufp_down_count, fst.ufp_hold_count,
			    fst.hbm_active, fst.tz_spi_denied_count);
		}
		close(ffd);
	}

	struct rw_bio_face_store st;
	int sret = rw_bio_load_store_file(&st);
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
		int rc = rw_bio_capture_front_descs(want, descs, &got, true);
		float self_sim = (got >= 2) ? rw_bio_face_cosine(descs[0].vec, descs[1].vec) : 0.0f;
		printf("PROBE_FRONT_DONE rc=%d got=%d frame01_cos=%.4f\n", rc, got, self_sim);
		return rc == 0 ? 0 : 1;
	}
	if (strcmp(cmd, "enroll-face") == 0) {
		struct rw_bio_face_desc descs[3];
		int got = 0;
		rw_bio_capture_front_descs(3, descs, &got, true);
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
		int src = rw_bio_save_store_file(&st);
		printf("ENROLL_FACE_OK poses=%d save_rc=%d path=%s\n", added, src, RW_BIO_TEMPLATE_PATH);
		return src == RW_BIO_FACE_OK ? 0 : 3;
	}
	if (strcmp(cmd, "verify-face") == 0) {
		float best = 0.0f;
		uint32_t strikes = 0, locked = 0;
		int vrc = rw_bio_verify_face_inproc(&best, &strikes, &locked, true);
		if (vrc == RW_BIO_FACE_ERR_IO || vrc == RW_BIO_FACE_ERR_CORRUPT || vrc == RW_BIO_FACE_ERR_PATH) {
			printf("VERIFY_FACE_NO_TEMPLATE rc=%d\n", vrc);
			return 2;
		}
		printf("VERIFY_FACE_%s best_score=%.4f strikes=%u locked=%u\n",
		    vrc == RW_BIO_FACE_OK ? "MATCH" : "NO_MATCH", best, strikes, locked);
		return vrc == RW_BIO_FACE_OK ? 0 : 1;
	}
	if (strcmp(cmd, "clear-face") == 0) {
		unlink(RW_BIO_TEMPLATE_PATH);
		printf("CLEAR_FACE_OK\n");
		return 0;
	}
	if (strcmp(cmd, "mode") == 0 && argc >= 3) {
		const char *m = argv[2];
		int mrc = rw_bio_write_mode_file(m);
		if (mrc == -2) {
			printf("Invalid mode (use off|face|ufp|face+ufp)\n");
			return 2;
		}
		if (mrc != 0) {
			return 3;
		}
		printf("BIO_MODE_SET=%s\n", m);
		return 0;
	}
	if (strcmp(cmd, "test-ufp") == 0) {
		int timeout = argc >= 3 ? atoi(argv[2]) : 5;
		if (timeout < 1) timeout = 1;
		int fd = open(RW_FP_DEV_PATH_LOCAL, O_RDONLY | O_NONBLOCK);
		if (fd < 0) return 2;
		struct rw_fp_evt_local ev;
		for (int d = 0; d < 128; d++) {
			if (read(fd, &ev, sizeof(ev)) != (ssize_t)sizeof(ev)) break;
		}
		int got_hold = 0, got_any = 0;
		for (int t = 0; t < timeout * 25 && !got_hold; t++) {
			for (int b = 0; b < 16; b++) {
				ssize_t n = read(fd, &ev, sizeof(ev));
				if (n != (ssize_t)sizeof(ev)) break;
				got_any = 1;
				printf("UFP_EVENT bytes=%zd magic=0x%08x type=%u pos=(%u,%u) dwell=%ums seq=%u\n",
				    n, ev.magic, ev.type, ev.x_px, ev.y_px, ev.dwell_ms, ev.seq);
				if (ev.magic == 0x52574650u && ev.type == 2u) {
					got_hold = 1;
					break;
				}
			}
			if (got_hold) break;
			usleep(40000);
		}
		if (!got_any) {
			printf("UFP_TIMEOUT (%ds)\n", timeout);
		}
		close(fd);
		return got_hold ? 0 : 1;
	}
	printf("Usage: redwood_bio_ctl <status|probe-front|enroll-face|verify-face|clear-face|test-ufp|mode>\n");
	return 2;
}
