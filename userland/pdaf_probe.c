// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * Standalone NX789J hardware 2PD PDAF (RDI1/WM1) & full OV50E40 EEPROM live silicon verification probe.
 * Usage: pdaf_probe [--dump <path>] [--pos1 380] [--pos2 512]
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include "redwood_camera.h"
#include <unistd.h>

#include "camera_pdaf.h"

static void
dump_hex_line(const char *label, const uint8_t *buf, size_t n)
{
	printf("  %s:", label);
	for (size_t i = 0; i < n; i++) {
		printf(" %02x", buf[i]);
	}
	printf("\n");
}

static int
set_focus(int fd, uint32_t dac)
{
	struct redwood_camera_command cmd = { .command = REDWOOD_CAMERA_FOCUS, .a = dac };
	return write(fd, &cmd, sizeof(cmd)) == (ssize_t)sizeof(cmd) ? 0 : -1;
}

static int
step_capture(int fd, uint8_t *raw_buf, size_t raw_bytes, struct redwood_camera_capture *cap)
{
	memset(cap, 0, sizeof(*cap));
	if (ioctl(fd, CAMIOC_CAPTURE, cap) != 0) {
		return -1;
	}
	if (!REDWOOD_CAM_CAPTURE_HAS_FRAME(cap)) {
		errno = cap->error ? (int)cap->error : EIO;
		return -1;
	}
	ssize_t n = read(fd, raw_buf, raw_bytes);
	return n == (ssize_t)raw_bytes ? 0 : -1;
}

int
main(int argc, char **argv)
{
	const char *dump_path = NULL;
	uint32_t pos1 = 380u, pos2 = 512u;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--dump") == 0 && i + 1 < argc) {
			dump_path = argv[++i];
		} else if (strcmp(argv[i], "--pos1") == 0 && i + 1 < argc) {
			pos1 = (uint32_t)atoi(argv[++i]);
		} else if (strcmp(argv[i], "--pos2") == 0 && i + 1 < argc) {
			pos2 = (uint32_t)atoi(argv[++i]);
		}
	}

	int fd = open(REDWOOD_CAMERA_DEVICE, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "open(%s) failed: %s\n", REDWOOD_CAMERA_DEVICE, strerror(errno));
		return 1;
	}

	struct redwood_camera_command sel = { .command = REDWOOD_CAMERA_SENSOR, .a = 1u, .b = 0u };
	if (write(fd, &sel, sizeof(sel)) != (ssize_t)sizeof(sel)) {
		fprintf(stderr, "select sensor 1 failed: %s\n", strerror(errno));
		close(fd);
		return 1;
	}

	struct redwood_camera_info info;
	memset(&info, 0, sizeof(info));
	if (ioctl(fd, CAMIOC_G_INFO, &info) != 0) {
		fprintf(stderr, "CAMIOC_G_INFO failed: %s\n", strerror(errno));
		close(fd);
		return 1;
	}
	printf("[INFO] sensor=%u %ux%u stride=%u flags=%#x pdaf_2pd=%u csid=%#x ife=%#x\n",
	    info.active_sensor, info.width, info.height, info.stride, info.flags,
	    (info.flags & REDWOOD_CAM_INFO_FLAG_PDAF_2PD) ? 1u : 0u,
	    info.csid_hw_ver, info.ife_hw_ver);

	size_t raw_bytes = sizeof(struct redwood_camera_frame) + (size_t)info.stride * info.height;
	uint8_t *raw_buf = malloc(raw_bytes);
	uint8_t *pd_buf = malloc(4096u * 768u * 5u / 4u);
	if (raw_buf == NULL || pd_buf == NULL) {
		fprintf(stderr, "malloc failed\n");
		free(raw_buf);
		free(pd_buf);
		close(fd);
		return 1;
	}

	/* Warm up 4 frames so lazy power-up, EEPROM probe, and RDI0+RDI1 DMA pipelines settle */
	struct redwood_camera_capture cap;
	for (int i = 0; i < 4; i++) {
		if (step_capture(fd, raw_buf, raw_bytes, &cap) != 0) {
			fprintf(stderr, "warmup frame %d failed: %s\n", i, strerror(errno));
			goto out;
		}
	}

	struct redwood_camera_eeprom eep;
	memset(&eep, 0, sizeof(eep));
	if (ioctl(fd, CAMIOC_G_EEPROM, &eep) != 0) {
		fprintf(stderr, "CAMIOC_G_EEPROM failed: %s\n", strerror(errno));
		goto out;
	}
	printf("[EEPROM] probed=%u valid=%#x csum=%#x af=%u/%u(mid=%u raw=%04x/%04x/%04x/%04x)\n",
	    eep.probed, eep.valid_mask, eep.csum_mask, eep.af_inf, eep.af_macro, eep.af_mid,
	    eep.af_raw[0], eep.af_raw[1], eep.af_raw[2], eep.af_raw[3]);
	printf("  awb: rg=%u bg=%u gbgr=%u | gold: rg=%u bg=%u gbgr=%u\n",
	    eep.awb_rg, eep.awb_bg, eep.awb_gbgr, eep.awb_gold_rg, eep.awb_gold_bg, eep.awb_gold_gbgr);
	printf("  pd: ver=%#x gm=%ux%u gm_center=%u/%u dcc=%ux%u(q=%u) dcc_center=%d,%d,%d,%d\n",
	    eep.pd_version, eep.pd_gm_w, eep.pd_gm_h,
	    eep.pd_gm_left[6 * 17 + 8], eep.pd_gm_right[6 * 17 + 8],
	    eep.pd_dcc_w, eep.pd_dcc_h, eep.pd_dcc_q,
	    (int)eep.pd_dcc[19], (int)eep.pd_dcc[20], (int)eep.pd_dcc[27], (int)eep.pd_dcc[28]);
	dump_hex_line("raw_head[0..39]", eep.raw_head, 40);
	dump_hex_line("raw_pd_hdr[0..15]", eep.raw_pd_hdr, 16);
	dump_hex_line("raw_dcc_hdr[0..15]", eep.raw_dcc_hdr, 16);

	uint32_t positions[2] = { pos1, pos2 };
	int ok_pd = 0;
	for (int p = 0; p < 2; p++) {
		(void)set_focus(fd, positions[p]);
		for (int k = 0; k < 4; k++) {
			if (step_capture(fd, raw_buf, raw_bytes, &cap) != 0) {
				fprintf(stderr, "capture at pos=%u failed: %s\n", positions[p], strerror(errno));
				goto out;
			}
		}
		struct redwood_camera_pd_frame pd;
		memset(&pd, 0, sizeof(pd));
		pd.user_buf = (uint64_t)(uintptr_t)pd_buf;
		pd.buf_bytes = 4096u * 768u * 5u / 4u;
		if (ioctl(fd, CAMIOC_G_PD_FRAME, &pd) != 0) {
			fprintf(stderr, "CAMIOC_G_PD_FRAME at pos=%u failed: %s (flags=%#x seq=%llu)\n",
			    positions[p], strerror(errno), pd.flags, (unsigned long long)pd.sequence);
			continue;
		}
		uint64_t nz = 0;
		for (uint32_t i = 0; i < pd.copied_bytes; i++) {
			if (pd_buf[i] != 0) {
				nz++;
			}
		}
		struct pdaf_result res;
		pdaf_compute_2pd(pd_buf, pd.width, pd.height, pd.stride, 64u, &eep,
		    0.30f, 0.30f, 0.70f, 0.70f, 1.0f, &res);
		printf("[PD pos=%u] seq=%llu(rdi0=%llu) %ux%u copied=%u flags=%#x nz=%.1f%% "
		    "L=%.1f R=%.1f phase=%+.3fpx conf=%u dcc=%.2f defocus=%+.1f (sad=%.2f/%.2f n=%u)\n",
		    pd.focus, (unsigned long long)pd.sequence, (unsigned long long)pd.rdi0_sequence,
		    pd.width, pd.height, pd.copied_bytes, pd.flags,
		    pd.copied_bytes ? (100.0 * (double)nz / (double)pd.copied_bytes) : 0.0,
		    res.mean_l, res.mean_r, res.phase_px, res.confidence, res.dcc_slope,
		    res.defocus_dac, res.sad_min, res.sad_avg, res.samples);
		if (pd.copied_bytes == 3932160u && nz > pd.copied_bytes / 4u) {
			ok_pd++;
		}
		if (p == 0 && dump_path != NULL && pd.copied_bytes > 0) {
			FILE *fp = fopen(dump_path, "wb");
			if (fp != NULL) {
				fwrite(pd_buf, 1, pd.copied_bytes, fp);
				fclose(fp);
				printf("[DUMP] wrote %u bytes -> %s\n", pd.copied_bytes, dump_path);
			}
		}
	}
	printf("%s\n", ok_pd == 2 ? "PDAF_PROBE_SILICON_PASS" : "PDAF_PROBE_SILICON_INCOMPLETE");

out:
	(void)ioctl(fd, CAMIOC_STOP);
	free(pd_buf);
	free(raw_buf);
	close(fd);
	return ok_pd == 2 ? 0 : 2;
}
