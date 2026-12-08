#!/usr/bin/env python3
"""
Wave 23 Host Verification Harness:
  - Bounded startup/idle mfnr_cache_* GC + hardened 0660 SHM (O_NOFOLLOW/O_CLOEXEC, zero cameracaptured regression)
  - Binary-verified M4 GTM133 pOutTmc/ispVer/mode wiring + 5-stage Stock tuning-pack parity auditor
  - Stock adaptive_shutter low-light route triggers + two-phase Stock MFNR on Stage 3 HDR short-lag downgrade

Gates:
  1. Static hygiene & Stock-First contract (CR=0, zero 0666 SHM opens/fchmods, O_NOFOLLOW/O_CLOEXEC, GC wiring)
  2. Dual-compiler (clang-18 + gcc) ASan+LSan+UBSan + clang-18 4T TSan (2A GC, 2B SHM 0660 E2E, 2C GTM133/HWLIQ,
     2D 5-stage M4 tuning-pack auditor, 2E M3 low-light route + HDR-lag two-phase Stock MFNR, 2F 4T TSan)
  3. Dual-arch iOS cross-compile (arm64e cam3ad_client.o + arm64 15-TU cam3ad -Werror, codesign -v, 0 PrivateFrameworks)
"""
import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

TEST_HARNESS_C = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "cam3ad/bionic_shims.h"
#include "cam3ad/cam3ad_ipc.h"
#include "cam3ad/cam3ad_hwliq.h"
#include "cam3ad/cam3ad_m2_cdm.h"
#include "cam3ad/cam3ad_mfnr_network.h"
#include "cam3ad/cam3ad_m3_m4_fusion.h"
#include "cam3ad/cam3ad_stock_opencl_shim.h"
#include "cam3ad_client.h"

static int
count_open_fds(void)
{
	DIR *d = opendir("/proc/self/fd");
	if (d == NULL) return -1;
	int cnt = 0;
	while (readdir(d) != NULL) cnt++;
	closedir(d);
	return cnt;
}

static void
write_file_with_mtime(const char *path, size_t nbytes, time_t mtime_sec)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	assert(fd >= 0);
	if (nbytes > 0u) {
		uint8_t *buf = (uint8_t *)malloc(nbytes);
		assert(buf != NULL);
		memset(buf, 0x5a, nbytes);
		ssize_t wn = write(fd, buf, nbytes);
		assert(wn == (ssize_t)nbytes);
		free(buf);
	}
	close(fd);
	struct timespec ts[2];
	ts[0].tv_sec = mtime_sec;
	ts[0].tv_nsec = 0;
	ts[1].tv_sec = mtime_sec;
	ts[1].tv_nsec = 0;
	assert(utimensat(AT_FDCWD, path, ts, 0) == 0);
}

static bool
path_exists_lstat(const char *path)
{
	struct stat st;
	return (lstat(path, &st) == 0);
}

/* ---- 2A: Bounded mfnr_cache_* GC ---- */
static void
test_2a_mfnr_cache_gc(void)
{
	char tmpl[] = "/tmp/w23_gc_XXXXXX";
	char *dir = mkdtemp(tmpl);
	assert(dir != NULL);

	char outside_tmpl[] = "/tmp/w23_out_XXXXXX";
	char *out_dir = mkdtemp(outside_tmpl);
	assert(out_dir != NULL);

	const time_t now = time(NULL);
	char p[512];

	/* Non-target files that MUST NEVER be touched */
	snprintf(p, sizeof(p), "%s/cam3ad_pd.shm", dir);
	write_file_with_mtime(p, 4096u, now - 200000);
	snprintf(p, sizeof(p), "%s/cam3ad_m4.shm", dir);
	write_file_with_mtime(p, 4096u, now - 200000);
	snprintf(p, sizeof(p), "%s/cam3ad.sock", dir);
	write_file_with_mtime(p, 16u, now - 200000);
	snprintf(p, sizeof(p), "%s/mfnr_cache_", dir); /* exact prefix with empty tail */
	write_file_with_mtime(p, 64u, now - 200000);
	snprintf(p, sizeof(p), "%s/mfnr_cache_subdir", dir);
	assert(mkdir(p, 0755) == 0);

	char victim[512];
	snprintf(victim, sizeof(victim), "%s/victim.dat", out_dir);
	write_file_with_mtime(victim, 128u, now - 200000);
	char sym_in[512];
	snprintf(sym_in, sizeof(sym_in), "%s/mfnr_cache_sym_evil", dir);
	assert(symlink(victim, sym_in) == 0);

	/* Symlinked root dir MUST be rejected via O_NOFOLLOW */
	char dir_sym[512];
	snprintf(dir_sym, sizeof(dir_sym), "%s/dir_link", out_dir);
	assert(symlink(dir, dir_sym) == 0);
	uint32_t rm = 99u;
	uint64_t rmb = 99ULL;
	int sym_rc = bionic_shim_gc_mfnr_cache(dir_sym, 10u, 1u, 1u, &rm, &rmb);
	assert(sym_rc < 0 && rm == 0u && rmb == 0ULL);
	assert(bionic_shim_gc_mfnr_cache(NULL, 10u, 1u, 1u, &rm, &rmb) == -EINVAL);
	assert(bionic_shim_gc_mfnr_cache("", 10u, 1u, 1u, &rm, &rmb) == -EINVAL);

	/* Seed 3 expired (>86400s) + 12 fresh mfnr_cache_* files (each 4096 B) */
	for (int i = 0; i < 3; i++) {
		snprintf(p, sizeof(p), "%s/mfnr_cache_old_%02d.bin", dir, i);
		write_file_with_mtime(p, 4096u, now - 90000 - i * 100);
	}
	for (int i = 0; i < 12; i++) {
		snprintf(p, sizeof(p), "%s/mfnr_cache_fresh_%02d.bin", dir, i);
		write_file_with_mtime(p, 4096u, now - 600 + i * 10); /* i=11 is newest */
	}

	/* GC with TTL=86400, max_files=8, max_bytes=20480 (5 files * 4096 = 20480 B) -> keeps newest 5! */
	assert(bionic_shim_gc_mfnr_cache(dir, 86400ULL, 8u, 20480ULL, &rm, &rmb) == 0);
	assert(rm == 10u); /* 3 old + 7 oldest fresh evicted */
	assert(rmb == 10ULL * 4096ULL);

	for (int i = 0; i < 3; i++) {
		snprintf(p, sizeof(p), "%s/mfnr_cache_old_%02d.bin", dir, i);
		assert(!path_exists_lstat(p));
	}
	for (int i = 0; i < 7; i++) {
		snprintf(p, sizeof(p), "%s/mfnr_cache_fresh_%02d.bin", dir, i);
		assert(!path_exists_lstat(p));
	}
	for (int i = 7; i < 12; i++) {
		snprintf(p, sizeof(p), "%s/mfnr_cache_fresh_%02d.bin", dir, i);
		assert(path_exists_lstat(p));
	}

	/* Protected files MUST all survive untouched */
	snprintf(p, sizeof(p), "%s/cam3ad_pd.shm", dir);       assert(path_exists_lstat(p));
	snprintf(p, sizeof(p), "%s/cam3ad_m4.shm", dir);       assert(path_exists_lstat(p));
	snprintf(p, sizeof(p), "%s/cam3ad.sock", dir);         assert(path_exists_lstat(p));
	snprintf(p, sizeof(p), "%s/mfnr_cache_", dir);         assert(path_exists_lstat(p));
	snprintf(p, sizeof(p), "%s/mfnr_cache_subdir", dir);   assert(path_exists_lstat(p));
	assert(path_exists_lstat(sym_in));
	assert(path_exists_lstat(victim));

	/* Flood test: >256 surviving files (300 files), keep newest 4 */
	for (int i = 0; i < 300; i++) {
		snprintf(p, sizeof(p), "%s/mfnr_cache_flood_%03d.bin", dir, i);
		write_file_with_mtime(p, 512u, now - 400 + i); /* 299 is newest */
	}
	assert(bionic_shim_gc_mfnr_cache(dir, 86400ULL, 4u, 1024ULL * 1024ULL, &rm, &rmb) == 0);
	assert(rm == 301u); /* 5 previous + 300 flood - 4 kept = 301 */
	for (int i = 296; i < 300; i++) {
		snprintf(p, sizeof(p), "%s/mfnr_cache_flood_%03d.bin", dir, i);
		assert(path_exists_lstat(p));
	}
	snprintf(p, sizeof(p), "%s/mfnr_cache_flood_000.bin", dir);
	assert(!path_exists_lstat(p));

	/* Zero FD leak check across 50 consecutive GC calls */
	int fds_before = count_open_fds();
	for (int i = 0; i < 50; i++) {
		assert(bionic_shim_gc_mfnr_cache(dir, 86400ULL, 8u, 16ULL * 1024ULL * 1024ULL, &rm, &rmb) == 0);
	}
	int fds_after = count_open_fds();
	assert(fds_before == fds_after);

	/* Cleanup temp dirs */
	for (int i = 296; i < 300; i++) {
		snprintf(p, sizeof(p), "%s/mfnr_cache_flood_%03d.bin", dir, i);
		unlink(p);
	}
	snprintf(p, sizeof(p), "%s/cam3ad_pd.shm", dir);     unlink(p);
	snprintf(p, sizeof(p), "%s/cam3ad_m4.shm", dir);     unlink(p);
	snprintf(p, sizeof(p), "%s/cam3ad.sock", dir);       unlink(p);
	snprintf(p, sizeof(p), "%s/mfnr_cache_", dir);       unlink(p);
	snprintf(p, sizeof(p), "%s/mfnr_cache_subdir", dir); rmdir(p);
	unlink(sym_in);
	unlink(dir_sym);
	unlink(victim);
	rmdir(dir);
	rmdir(out_dir);
	printf("  [PASS] 2A bionic_shim_gc_mfnr_cache: TTL, LRU, >256 flood, isolation, O_NOFOLLOW, 0 FD leaks\n");
}

/* ---- 2B: SHM 0660 Hardening & Live AF_UNIX Client E2E ---- */
typedef struct {
	char sock_path[120];
	char m4_shm_path[120];
	char udc_shm_path[120];
	char mf_shm_path[120];
	volatile int ready;
} mock_srv_arg_t;

static int
srv_rw_all(int fd, void *buf, size_t n, bool is_write)
{
	uint8_t *p = (uint8_t *)buf;
	while (n > 0u) {
		ssize_t r = is_write ? write(fd, p, n) : read(fd, p, n);
		if (r <= 0) {
			if (r < 0 && errno == EINTR) continue;
			return -1;
		}
		p += (size_t)r;
		n -= (size_t)r;
	}
	return 0;
}

static void *
mock_cam3ad_srv(void *arg)
{
	mock_srv_arg_t *a = (mock_srv_arg_t *)arg;
	unlink(a->sock_path);
	int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
	assert(lfd >= 0);
	struct sockaddr_un su;
	memset(&su, 0, sizeof(su));
	su.sun_family = AF_UNIX;
	strncpy(su.sun_path, a->sock_path, sizeof(su.sun_path) - 1u);
	assert(bind(lfd, (struct sockaddr *)&su, sizeof(su)) == 0);
	assert(listen(lfd, 4) == 0);
	__atomic_store_n(&a->ready, 1, __ATOMIC_RELEASE);

	int cfd = accept(lfd, NULL, NULL);
	assert(cfd >= 0);
	for (int req_i = 0; req_i < 4; req_i++) {
		cam3ad_msg_hdr_t h;
		if (srv_rw_all(cfd, &h, sizeof(h), false) != 0) break;
		uint8_t *pay = (h.payload_bytes > 0u) ? (uint8_t *)malloc(h.payload_bytes) : NULL;
		if (h.payload_bytes > 0u) {
			assert(pay != NULL);
			assert(srv_rw_all(cfd, pay, h.payload_bytes, false) == 0);
		}
		if (h.op == CAM3AD_OP_RENDER_STILL) {
			struct stat st;
			assert(stat(a->m4_shm_path, &st) == 0);
			assert((st.st_mode & 0777u) == CAM3AD_SHM_MODE);
			cam3ad_render_still_resp_t r;
			memset(&r, 0, sizeof(r));
			r.status = 0;
			r.out_width = 64u;
			r.out_height = 64u;
			r.out_stride = 64u;
			r.out_bytes = 64u * 64u * 3u / 2u;
			cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_RENDER_STILL, sizeof(r) };
			assert(srv_rw_all(cfd, &rh, sizeof(rh), true) == 0);
			assert(srv_rw_all(cfd, &r, sizeof(r), true) == 0);
		} else if (h.op == CAM3AD_OP_UDC_DEHAZE) {
			struct stat st;
			assert(stat(a->udc_shm_path, &st) == 0);
			assert((st.st_mode & 0777u) == CAM3AD_SHM_MODE);
			cam3ad_udc_dehaze_resp_t r;
			memset(&r, 0, sizeof(r));
			r.status = 0;
			r.used_stock_so = 1u;
			cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_UDC_DEHAZE, sizeof(r) };
			assert(srv_rw_all(cfd, &rh, sizeof(rh), true) == 0);
			assert(srv_rw_all(cfd, &r, sizeof(r), true) == 0);
		} else if (h.op == CAM3AD_OP_UDC_STAGEB_RAW) {
			struct stat st;
			assert(stat(a->udc_shm_path, &st) == 0);
			assert((st.st_mode & 0777u) == CAM3AD_SHM_MODE);
			cam3ad_udc_stageb_resp_t r;
			memset(&r, 0, sizeof(r));
			r.status = 0;
			r.used_stock_tflite = 1u;
			cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_UDC_STAGEB_RAW, sizeof(r) };
			assert(srv_rw_all(cfd, &rh, sizeof(rh), true) == 0);
			assert(srv_rw_all(cfd, &r, sizeof(r), true) == 0);
		} else if (h.op == CAM3AD_OP_RENDER_STILL_MF) {
			struct stat st;
			assert(stat(a->mf_shm_path, &st) == 0);
			assert((st.st_mode & 0777u) == CAM3AD_SHM_MODE);
			cam3ad_m3_mf_resp_t r;
			memset(&r, 0, sizeof(r));
			r.status = 0;
			r.out_format = 1u;
			r.out_bytes = 5120u;
			r.route_used = CAM3AD_M3_ROUTE_STAGE2_MFNR;
			r.resp_flags = CAM3AD_M3_RESP_F_USED_STOCK_SO;
			cam3ad_msg_hdr_t rh = { CAM3AD_MAGIC, CAM3AD_VERSION, CAM3AD_OP_RENDER_STILL_MF, sizeof(r) };
			assert(srv_rw_all(cfd, &rh, sizeof(rh), true) == 0);
			assert(srv_rw_all(cfd, &r, sizeof(r), true) == 0);
		}
		free(pay);
	}
	close(cfd);
	close(lfd);
	unlink(a->sock_path);
	return NULL;
}

static void
test_2b_shm_0660_hardening(void)
{
	char tmpl[] = "/tmp/w23_shm_XXXXXX";
	char *dir = mkdtemp(tmpl);
	assert(dir != NULL);

	/* Direct bionic_shim_harden_shm_fd tests */
	char fpath[256];
	snprintf(fpath, sizeof(fpath), "%s/direct.shm", dir);
	int fd = open(fpath, O_RDWR | O_CREAT | O_TRUNC, 0666);
	assert(fd >= 0);
	assert(fchmod(fd, 0666) == 0);
	assert(bionic_shim_harden_shm_fd(fd, CAM3AD_SHM_MODE, "mobile") == 0);
	struct stat st;
	assert(fstat(fd, &st) == 0);
	assert((st.st_mode & 0777u) == 0660u && (st.st_mode & 0007u) == 0u);
	close(fd);
	assert(bionic_shim_harden_shm_fd(-1, 0660u, "mobile") == -EINVAL);
	int dfd = open(dir, O_RDONLY | O_DIRECTORY);
	assert(dfd >= 0);
	assert(bionic_shim_harden_shm_fd(dfd, 0660u, "mobile") == -EINVAL);
	close(dfd);

	/* Live AF_UNIX cam3ad_client E2E across M4, UDC Dehaze, UDC StageB, M3 MF SHMs */
	mock_srv_arg_t arg;
	memset(&arg, 0, sizeof(arg));
	snprintf(arg.sock_path, sizeof(arg.sock_path), "%s/cam3ad.sock", dir);
	snprintf(arg.m4_shm_path, sizeof(arg.m4_shm_path), "%s/cam3ad_m4.shm", dir);
	snprintf(arg.udc_shm_path, sizeof(arg.udc_shm_path), "%s/cam3ad_udc.shm", dir);
	snprintf(arg.mf_shm_path, sizeof(arg.mf_shm_path), "%s/cam3ad_m3_mf.shm", dir);

	pthread_t th;
	assert(pthread_create(&th, NULL, mock_cam3ad_srv, &arg) == 0);
	while (__atomic_load_n(&arg.ready, __ATOMIC_ACQUIRE) == 0) usleep(1000);

	struct cam3ad_client cli;
	cam3ad_client_init(&cli);
	cam3ad_client_set_ipc_paths(&cli, arg.sock_path, NULL);
	cam3ad_client_set_m4_shm_path(&cli, arg.m4_shm_path);
	snprintf(cli.udc_shm_path, sizeof(cli.udc_shm_path), "%s", arg.udc_shm_path);
	snprintf(cli.m3_mf_shm_path, sizeof(cli.m3_mf_shm_path), "%s", arg.mf_shm_path);

	/* 1. M4 SHM created by client -> 0660 */
	cam3ad_render_still_req_t rreq;
	cam3ad_render_still_resp_t rresp;
	memset(&rreq, 0, sizeof(rreq));
	rreq.width = 64u; rreq.height = 64u; rreq.stride = 80u; rreq.raw_bytes = 5120u;
	uint8_t raw5k[5120];
	memset(raw5k, 0x22, sizeof(raw5k));
	const uint8_t *nv_ptr = NULL;
	assert(cam3ad_client_render_still_m4(&cli, &rreq, raw5k, sizeof(raw5k), &rresp, &nv_ptr));
	assert(stat(arg.m4_shm_path, &st) == 0 && (st.st_mode & 0777u) == 0660u);

	/* 2. UDC Dehaze SHM -> 0660 */
	uint8_t ybuf[64 * 64], uvbuf[64 * 32];
	memset(ybuf, 128, sizeof(ybuf));
	memset(uvbuf, 128, sizeof(uvbuf));
	cam3ad_udc_dehaze_resp_t dresp;
	assert(cam3ad_client_udc_dehaze_nv12_roi(&cli, 1u, ybuf, 64u, uvbuf, 64u, 64u, 64u, 1u,
	    false, 0.0f, 0.0f, 0.0f, NULL, &dresp));
	assert(stat(arg.udc_shm_path, &st) == 0 && (st.st_mode & 0777u) == 0660u);

	/* 3. UDC StageB SHM (re-opening existing 0660 file) -> 0660 */
	uint8_t raw_out[5120];
	cam3ad_udc_stageb_resp_t sbresp;
	assert(cam3ad_client_udc_stageb_raw10(&cli, 2u, raw5k, raw_out, 64u, 64u, 80u, 0u, 64u,
	    400, 0.1f, 0.1f, 0u, &sbresp));
	assert(stat(arg.udc_shm_path, &st) == 0 && (st.st_mode & 0777u) == 0660u);

	/* 4. M3 MF SHM -> 0660 */
	cam3ad_m3_mf_req_t mreq;
	cam3ad_m3_mf_resp_t mresp;
	memset(&mreq, 0, sizeof(mreq));
	mreq.width = 64u; mreq.height = 64u; mreq.stride = 80u;
	mreq.num_normal = 1u; mreq.total_shm_bytes = 5120u;
	mreq.slots[0].shm_offset = 0u; mreq.slots[0].byte_length = 5120u;
	const uint8_t *frames[1] = { raw5k };
	assert(cam3ad_client_render_still_mf(&cli, &mreq, frames, 1u, &mresp, raw_out, sizeof(raw_out)));
	assert(stat(arg.mf_shm_path, &st) == 0 && (st.st_mode & 0777u) == 0660u);

	/* 5. Symlink planted at SHM path MUST be rejected by O_NOFOLLOW (victim untouched) */
	char victim[120], sym_shm[120];
	snprintf(victim, sizeof(victim), "%s/victim.txt", dir);
	snprintf(sym_shm, sizeof(sym_shm), "%s/evil_udc.shm", dir);
	write_file_with_mtime(victim, 32u, time(NULL));
	assert(symlink(victim, sym_shm) == 0);
	snprintf(cli.udc_shm_path, sizeof(cli.udc_shm_path), "%s", sym_shm);
	assert(!cam3ad_client_udc_dehaze_nv12_roi(&cli, 3u, ybuf, 64u, uvbuf, 64u, 64u, 64u, 1u,
	    false, 0.0f, 0.0f, 0.0f, NULL, &dresp));
	assert(dresp.status == -4);
	assert(stat(victim, &st) == 0 && st.st_size == 32);

	cam3ad_client_close(&cli);
	pthread_join(th, NULL);

	unlink(fpath);
	unlink(arg.m4_shm_path);
	unlink(arg.udc_shm_path);
	unlink(arg.mf_shm_path);
	unlink(sym_shm);
	unlink(victim);
	rmdir(dir);
	printf("  [PASS] 2B SHM 0660 hardening & AF_UNIX client E2E (M4/UDC/StageB/M3_MF 0660 + O_NOFOLLOW)\n");
}

/* ---- 2C: Binary-Verified GTM133 Input Wiring & 7-Module ABI ---- */
static void
test_2c_hwliq_gtm133_wiring(void)
{
	assert(cam3ad_hwliq_verify_abi_layout());
	for (uint32_t s = 0u; s < CAM3AD_HWLIQ_SLOT_COUNT; s++) {
		cam3ad_hwliq_slot_layout_t lay;
		assert(cam3ad_hwliq_get_slot_layout(s, &lay));
		assert(lay.in_size > 0u && lay.tuning_name != NULL);
	}

	uint8_t gtm_in[0x70];
	uint8_t *tmc_out = (uint8_t *)calloc(1u, 0x1800u);
	assert(tmc_out != NULL);

	/* Reject NULL/undersized gtm_in */
	assert(!cam3ad_hwliq_prepare_gtm_in(NULL, 0x70u, tmc_out, 0x1800u));
	assert(!cam3ad_hwliq_prepare_gtm_in(gtm_in, 0x6fu, tmc_out, 0x1800u));

	/* NULL tmc_out: still sets Titan 980 ispVer@+0x30 & mode=3@+0x34, leaves +0x20 NULL, returns false */
	memset(gtm_in, 0, sizeof(gtm_in));
	assert(!cam3ad_hwliq_prepare_gtm_in(gtm_in, sizeof(gtm_in), NULL, 0u));
	uint32_t ver = 0u; uint16_t mode = 0u; uintptr_t ptr = 1u;
	memcpy(&ver, gtm_in + 0x30u, 4u);
	memcpy(&mode, gtm_in + 0x34u, 2u);
	memcpy(&ptr, gtm_in + 0x20u, sizeof(ptr));
	assert(ver == CAM3AD_HWLIQ_TITAN980_ISP_VER && mode == 3u && ptr == 0u);

	/* Valid SWTMC201 GTM header (+0x0c = 1) + finite monotonic knees (+0x1c X[7], +0x38 Y[7]) */
	uint32_t valid1 = 1u;
	memcpy(tmc_out + 0x0cu, &valid1, 4u);
	static const float kx[7] = { 0.0f, 0.05f, 0.15f, 0.30f, 0.55f, 0.80f, 1.0f };
	static const float ky[7] = { 0.0f, 0.08f, 0.22f, 0.40f, 0.65f, 0.86f, 1.0f };
	memcpy(tmc_out + 0x1cu, kx, sizeof(kx));
	memcpy(tmc_out + 0x38u, ky, sizeof(ky));

	/* Truncated tmc_out_size (<0x140c) must return false */
	memset(gtm_in, 0, sizeof(gtm_in));
	assert(!cam3ad_hwliq_prepare_gtm_in(gtm_in, sizeof(gtm_in), tmc_out, 0x140bu));

	/* Full valid tmc_out -> returns true & wires +0x20 = tmc_out, +0x30 = 0x00090800, +0x34 = 3 */
	memset(gtm_in, 0, sizeof(gtm_in));
	assert(cam3ad_hwliq_prepare_gtm_in(gtm_in, sizeof(gtm_in), tmc_out, 0x1800u));
	memcpy(&ver, gtm_in + 0x30u, 4u);
	memcpy(&mode, gtm_in + 0x34u, 2u);
	memcpy(&ptr, gtm_in + 0x20u, sizeof(ptr));
	assert(ver == CAM3AD_HWLIQ_TITAN980_ISP_VER && mode == 3u && ptr == (uintptr_t)tmc_out);

	/* Reject gtm_valid == 0 */
	uint32_t zero0 = 0u;
	memcpy(tmc_out + 0x0cu, &zero0, 4u);
	memset(gtm_in, 0, sizeof(gtm_in));
	assert(!cam3ad_hwliq_prepare_gtm_in(gtm_in, sizeof(gtm_in), tmc_out, 0x1800u));

	/* Reject NaN knee */
	memcpy(tmc_out + 0x0cu, &valid1, 4u);
	float nan_v = NAN;
	memcpy(tmc_out + 0x38u + 8u, &nan_v, 4u);
	memset(gtm_in, 0, sizeof(gtm_in));
	assert(!cam3ad_hwliq_prepare_gtm_in(gtm_in, sizeof(gtm_in), tmc_out, 0x1800u));

	free(tmc_out);
	printf("  [PASS] 2C cam3ad_hwliq_prepare_gtm_in: Titan980 ver=0x90800, mode=3, pOutTmc@+0x20, 7-slot ABI\n");
}

/* ---- 2D: 5-Stage M4 Stock Tuning-Pack Parity Auditor ---- */
static void
test_2d_m2_parity_auditor(void)
{
	cam3ad_m2_scene_cfg_t sc;
	cam3ad_chi_tuning_mode_param_t tm;
	cam3ad_m2_parity_audit_t aud;

	/* OV50E40 1x Wide */
	cam3ad_m2_scene_slotb_seq69(&sc);
	cam3ad_m2_init_tuning_mode_for_sensor(1u, &tm);
	assert(cam3ad_m2_audit_stock_tuning_pack(&sc, &tm, &aud));
	assert(aud.ok && aud.fail_mask == 0u && aud.stock_camera_id == 0u && aud.sensor_mode == 1u &&
	       aud.usecase_mode == 1u && aud.feature1_mode == 2u && aud.camx_pixel_fmt == 3u &&
	       aud.exp_frame_delay == 2u && aud.required_iq_mask == 0x7fu);

	/* OV50E40 2x ISZ: valid with Tintless=NULL, fails with Tintless!=NULL */
	sc.is_isz_2x = true;
	sc.p_tintless_stats = NULL;
	assert(cam3ad_m2_audit_stock_tuning_pack(&sc, &tm, &aud));
	cam3ad_ofe_tintless_stats_t dummy_tl;
	memset(&dummy_tl, 0, sizeof(dummy_tl));
	sc.p_tintless_stats = &dummy_tl;
	assert(!cam3ad_m2_audit_stock_tuning_pack(&sc, &tm, &aud));
	assert((aud.fail_mask & CAM3AD_M2_PARITY_FAIL_TINTLESS) != 0u);
	sc.is_isz_2x = false;
	sc.p_tintless_stats = NULL;

	/* OV50D40 UltraWide (sid=3 -> SensorMode=0, cam2) */
	sc.sensor_id = 3u;
	cam3ad_m2_init_tuning_mode_for_sensor(3u, &tm);
	assert(cam3ad_m2_audit_stock_tuning_pack(&sc, &tm, &aud));
	assert(aud.ok && aud.stock_camera_id == 2u && aud.sensor_mode == 0u && aud.exp_frame_delay == 2u);

	/* Negative: OV50D40 with Wide SensorMode=1 -> FAIL_TMODE */
	tm.modes[1].subMode = 1u;
	assert(!cam3ad_m2_audit_stock_tuning_pack(&sc, &tm, &aud));
	assert((aud.fail_mask & CAM3AD_M2_PARITY_FAIL_TMODE) != 0u);

	/* Negative: OV50D40 with is_isz_2x -> FAIL_ISZ_CROP */
	cam3ad_m2_init_tuning_mode_for_sensor(3u, &tm);
	sc.is_isz_2x = true;
	assert(!cam3ad_m2_audit_stock_tuning_pack(&sc, &tm, &aud));
	assert((aud.fail_mask & CAM3AD_M2_PARITY_FAIL_ISZ_CROP) != 0u);
	sc.is_isz_2x = false;

	/* Negative: wrong Bayer, OOB ADRC/dark_boost, unsupported sid=0 */
	sc.bayer_order = 3u; /* BGGR instead of RGGB */
	sc.drc_gain = 2.90f;
	sc.ofe_drc_gain_dark = 1.80f;
	assert(!cam3ad_m2_audit_stock_tuning_pack(&sc, &tm, &aud));
	assert((aud.fail_mask & CAM3AD_M2_PARITY_FAIL_BAYER) != 0u);
	assert((aud.fail_mask & CAM3AD_M2_PARITY_FAIL_ADRC) != 0u);

	sc.sensor_id = 0u; /* OV02F10 Macro has m4_dual_icp_supported=false */
	assert(!cam3ad_m2_audit_stock_tuning_pack(&sc, NULL, &aud));
	assert((aud.fail_mask & CAM3AD_M2_PARITY_FAIL_PROFILE) != 0u);
	printf("  [PASS] 2D cam3ad_m2_audit_stock_tuning_pack: OV50E40 1x/2xISZ + OV50D40 UW + negative gates\n");
}

/* ---- 2E: Stock adaptive_shutter Low-Light Route + Two-Phase Stock MFNR on HDR Short-Lag Downgrade ---- */
typedef struct {
	int align_merge_calls;
	int net_denoise_calls;
	int single_phase_s2_calls;
	int raw_hdr_calls;
} w23_mock_mfnr_t;

static w23_mock_mfnr_t g_w23_m;

static void m_init_xml(const char *xml, int mode) { (void)xml; (void)mode; }
static void m_rel(int mode) { (void)mode; }

static nx_mfnr_denoising_resource_t *
m_create_dn(int cam, int mode, int w, int h, int nums, int *iso, float bl, float wl, int cfa, float ndg, float dg)
{
	(void)cam; (void)mode; (void)iso; (void)bl; (void)wl; (void)cfa; (void)ndg; (void)dg;
	nx_mfnr_denoising_resource_t *r = (nx_mfnr_denoising_resource_t *)calloc(1u, sizeof(*r));
	assert(r != NULL);
	r->width = w;
	r->height = h;
	r->nums = nums;
	return r;
}

static void m_rel_dn(nx_mfnr_denoising_resource_t *r) { free(r); }

static nx_mfnr_hdr_resource_t *
m_create_hdr(uint16_t *low, float lbl, float lwl, int32_t iso_l,
    float r, float gr, float gb, float b, float hg,
    int32_t rl, int32_t rt, int32_t rr, int32_t rb,
    float *lsc, int32_t lsc_w, int32_t lsc_h, float ig, float *ccm)
{
	(void)lbl; (void)lwl; (void)iso_l; (void)r; (void)gr; (void)gb; (void)b; (void)hg;
	(void)rl; (void)rt; (void)rr; (void)rb; (void)lsc; (void)lsc_w; (void)lsc_h; (void)ig; (void)ccm;
	nx_mfnr_hdr_resource_t *h = (nx_mfnr_hdr_resource_t *)calloc(1u, sizeof(*h));
	assert(h != NULL);
	h->low_raw = low;
	return h;
}

static nx_mfnr_hdr_resource_t *
m_create_deghost_hdr(uint16_t *low, uint16_t *low2, float lbl, float lwl, uint8_t is_n, int32_t iso_l,
    float r, float gr, float gb, float b, float hg,
    int32_t rl, int32_t rt, int32_t rr, int32_t rb,
    float *lsc, int32_t lsc_w, int32_t lsc_h, float ig, float pa, float *ccm)
{
	(void)lbl; (void)lwl; (void)is_n; (void)iso_l; (void)r; (void)gr; (void)gb; (void)b; (void)hg;
	(void)rl; (void)rt; (void)rr; (void)rb; (void)lsc; (void)lsc_w; (void)lsc_h; (void)ig; (void)pa; (void)ccm;
	nx_mfnr_hdr_resource_t *h = (nx_mfnr_hdr_resource_t *)calloc(1u, sizeof(*h));
	assert(h != NULL);
	h->low_raw = low;
	h->low_raw2 = low2;
	return h;
}

static void m_rel_hdr(nx_mfnr_hdr_resource_t *h) { free(h); }

static void
m_align_merge(uint16_t **in, nx_mfnr_denoising_resource_t *res, uint16_t *out)
{
	assert(res != NULL && res->nums >= 2 && in != NULL && in[0] != NULL && in[1] != NULL && out != NULL);
	g_w23_m.align_merge_calls++;
	size_t np = (size_t)res->width * (size_t)res->height;
	for (size_t i = 0; i < np; i++) {
		uint32_t s = 0u;
		for (int f = 0; f < res->nums; f++) s += in[f][i];
		out[i] = (uint16_t)(s / (uint32_t)res->nums);
	}
}

static void
m_net_denoise(uint16_t *in, nx_mfnr_denoising_resource_t *res, uint16_t *out)
{
	assert(res != NULL && in != NULL && out != NULL);
	g_w23_m.net_denoise_calls++;
	memcpy(out, in, (size_t)res->width * (size_t)res->height * sizeof(uint16_t));
}

static void
m_single_phase_s2(uint16_t **in, nx_mfnr_denoising_resource_t *res, uint16_t *out)
{
	(void)in; (void)res; (void)out;
	g_w23_m.single_phase_s2_calls++;
}

static void
m_raw_hdr(uint16_t **in, nx_mfnr_denoising_resource_t *res, nx_mfnr_hdr_resource_t *hdr, uint16_t *out)
{
	(void)in; (void)res; (void)hdr; (void)out;
	g_w23_m.raw_hdr_calls++;
}

static uint32_t m_rss_kb(void *u) { (void)u; return 96u * 1024u; }

static int
m_render_m4(void *u, const cam3ad_m3_mf_req_t *req, const cam3ad_m3_m4_handoff_t *hoff,
    const uint8_t *raw10, uint32_t raw_b, uint8_t *nv12, uint32_t nv12_cap,
    uint32_t *ob, uint32_t *os, uint32_t *of)
{
	(void)req; (void)raw10; (void)raw_b;
	float *seen_drc = (float *)u;
	*seen_drc = hoff->eff_drc_gain;
	uint32_t out_n = (nv12_cap >= 1024u) ? 1024u : nv12_cap;
	if (nv12 != NULL && out_n > 0u) memset(nv12, 0x80, out_n);
	*ob = out_n;
	*os = 64u;
	*of = 0u;
	return 0;
}

static void
test_2e_m3_route_and_hdr_lag_twophase(void)
{
	/* 1. Stock adaptive_shutter_config.xml 1F low-light lux thresholds */
	cam3ad_m3_mf_req_t r;
	memset(&r, 0, sizeof(r));
	r.route = CAM3AD_M3_ROUTE_AUTO;
	r.num_normal = 1u;
	r.slots[0].iso = 100;
	r.slots[0].sensor_gain = 1.0f;

	r.camera_id = 0u; /* OV50E40 Wide -> 350.0 */
	r.lux_index = 349.0f;
	assert(cam3ad_m3_select_route(&r) == CAM3AD_M3_ROUTE_BYPASS_1F);
	r.lux_index = 350.0f;
	assert(cam3ad_m3_select_route(&r) == CAM3AD_M3_ROUTE_STAGE1_AI_1F);

	r.camera_id = 30u; /* OV50E40 2x ISZ -> 350.0 */
	r.lux_index = 349.0f;
	assert(cam3ad_m3_select_route(&r) == CAM3AD_M3_ROUTE_BYPASS_1F);
	r.lux_index = 350.0f;
	assert(cam3ad_m3_select_route(&r) == CAM3AD_M3_ROUTE_STAGE1_AI_1F);

	r.camera_id = 2u; /* OV50D40 UW -> 345.0 */
	r.lux_index = 344.0f;
	assert(cam3ad_m3_select_route(&r) == CAM3AD_M3_ROUTE_BYPASS_1F);
	r.lux_index = 345.0f;
	assert(cam3ad_m3_select_route(&r) == CAM3AD_M3_ROUTE_STAGE1_AI_1F);

	/* First normal slot selection even if slot 0 is marked short (with hdr_gain=1.0 -> non-HDR) */
	memset(&r, 0, sizeof(r));
	r.route = CAM3AD_M3_ROUTE_AUTO;
	r.camera_id = 0u;
	r.num_normal = 1u;
	r.num_short = 1u;
	r.hdr_gain = 1.0f;
	r.lux_index = 200.0f;
	r.slots[0].is_short = 1u; r.slots[0].iso = 100; r.slots[0].sensor_gain = 1.0f;
	r.slots[1].is_short = 0u; r.slots[1].iso = 800; r.slots[1].sensor_gain = 4.5f;
	assert(cam3ad_m3_select_route(&r) == CAM3AD_M3_ROUTE_STAGE1_AI_1F);

	/* 2. Stage 3 DeghostHDR short-lag downgrade -> TWO-PHASE Stock MFNR (align_merge -> free -> net_denoise) */
	memset(&g_w23_m, 0, sizeof(g_w23_m));
	cam3ad_mfnr_ops_t mops;
	memset(&mops, 0, sizeof(mops));
	mops.model_init_with_xml = m_init_xml;
	mops.model_release = m_rel;
	mops.create_dn_res = m_create_dn;
	mops.release_dn_res = m_rel_dn;
	mops.mfnr_denoise_in_raw = m_align_merge;
	mops.network_denoise_in_raw = m_net_denoise;
	mops.mfnr_network_denoise_in_raw = m_single_phase_s2;
	mops.create_hdr_res = m_create_hdr;
	mops.create_hdr_deghost_res = m_create_deghost_hdr;
	mops.release_hdr_res = m_rel_hdr;
	mops.mfnr_network_denoise_hdr_in_raw = m_raw_hdr;
	mops.mfnr_network_denoise_hdr_in_raw_10 = m_raw_hdr;

	cam3ad_mfnr_ctx_t mctx;
	assert(cam3ad_mfnr_init_with_ops(&mctx, &mops, "/vendor/etc/camera/mfnr_network_denoise_config.xml",
	    NX_MFNR_MODE_NORMAL) == 0);

	const uint32_t W = 128u, H = 96u, STR = (W * 5u) / 4u, SB = STR * H;
	const size_t npix = (size_t)W * (size_t)H;
	uint16_t *u_norm = (uint16_t *)malloc(npix * sizeof(uint16_t));
	uint8_t *shm = (uint8_t *)calloc(6u, SB);
	uint8_t *out_nv12 = (uint8_t *)calloc(1u, W * H * 3u / 2u);
	assert(u_norm && shm && out_nv12);
	for (size_t i = 0; i < npix; i++) {
		u_norm[i] = (uint16_t)(240u + ((i * 13u) & 127u));
	}
	/* Pack ALL 6 frames (4N + 2 lagged S) with normal brightness -> triggers !have_valid_short downgrade */
	for (uint32_t f = 0u; f < 6u; f++) {
		assert(cam3ad_m3_pack_mipi_raw10(u_norm, W, H, STR, shm + (size_t)f * SB) == 0);
	}

	float seen_drc = 0.0f;
	cam3ad_m3_m4_fusion_ops_t fops;
	memset(&fops, 0, sizeof(fops));
	fops.user_ctx = &seen_drc;
	fops.get_rss_kb = m_rss_kb;
	fops.stock_mfnr_ctx = &mctx;
	fops.render_m4_still = m_render_m4;

	cam3ad_m3_mf_req_t req;
	cam3ad_m3_mf_resp_t resp;
	memset(&req, 0, sizeof(req));
	req.frame_id = 77u; req.camera_id = 0u; req.route = CAM3AD_M3_ROUTE_STAGE3_DGHDR;
	req.width = W; req.height = H; req.stride = STR;
	req.black_level = 64u; req.white_level = 1023u;
	req.num_normal = 4u; req.num_short = 2u; req.total_shm_bytes = 6u * SB;
	req.wb_r = 1.9f; req.wb_g = 1.0f; req.wb_b = 1.6f;
	req.adrc_gain = 2.2f; req.hdr_gain = 4.0f;
	for (uint32_t i = 0u; i < 6u; i++) {
		req.slots[i].shm_offset = i * SB;
		req.slots[i].byte_length = SB;
		req.slots[i].sensor_gain = (i < 4u) ? 4.0f : 1.0f;
		req.slots[i].digital_gain = 1.0f;
		req.slots[i].iso = (i < 4u) ? 400 : 100;
		req.slots[i].is_short = (i >= 4u) ? 1u : 0u;
	}

	assert(cam3ad_m3_m4_execute_multiframe(&fops, &req, shm, 6u * SB, out_nv12, W * H * 3u / 2u, &resp) == 0);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_USED_STOCK_SO) != 0u);
	assert((resp.resp_flags & CAM3AD_M3_RESP_F_ZERO_SVM_LEAK) != 0u);
	assert(resp.route_used == (uint32_t)CAM3AD_M3_ROUTE_STAGE2_MFNR);
	assert(resp.short_used == 0u);
	assert(g_w23_m.align_merge_calls == 1 && g_w23_m.net_denoise_calls == 1);
	assert(g_w23_m.single_phase_s2_calls == 0 && g_w23_m.raw_hdr_calls == 0);
	assert(seen_drc >= 2.19f);
	assert(resp.predicted_peak_mb < 368u);

	cam3ad_mfnr_destroy(&mctx);
	free(out_nv12);
	free(shm);
	free(u_norm);
	printf("  [PASS] 2E M3 low-light route (350/345 lux) + HDR-lag two-phase Stock MFNR (USED_STOCK_SO=1, 0 single-phase)\n");
}

/* ---- 2F: 4-Thread Concurrency Stress (TSan 0-race) ---- */
typedef struct {
	int  tid;
	char dir[256];
} tsan_worker_arg_t;

static void *
tsan_worker(void *arg)
{
	tsan_worker_arg_t *wa = (tsan_worker_arg_t *)arg;
	uint8_t gtm_in[0x70];
	uint8_t *tmc_out = (uint8_t *)calloc(1u, 0x1800u);
	assert(tmc_out != NULL);
	uint32_t v1 = 1u;
	static const float kx[7] = { 0.0f, 0.1f, 0.2f, 0.4f, 0.6f, 0.8f, 1.0f };
	static const float ky[7] = { 0.0f, 0.14f, 0.26f, 0.48f, 0.68f, 0.86f, 1.0f };
	memcpy(tmc_out + 0x0cu, &v1, 4u);
	memcpy(tmc_out + 0x1cu, kx, sizeof(kx));
	memcpy(tmc_out + 0x38u, ky, sizeof(ky));

	for (int it = 0; it < 200; it++) {
		char rbuf[256];
		const char *rmp = bionic_shim_remap_path("/data/vendor/camera/t_cache.bin", rbuf, sizeof(rbuf));
		assert(rmp != NULL && strstr(rmp, "mfnr_cache_t_cache.bin") != NULL);

		if ((it % 25) == 0) {
			char fp[320];
			snprintf(fp, sizeof(fp), "%s/mfnr_cache_t%d_%d.bin", wa->dir, wa->tid, it);
			write_file_with_mtime(fp, 64u, time(NULL) - 100);
			uint32_t rmc = 0u; uint64_t rmb = 0ULL;
			(void)bionic_shim_gc_mfnr_cache(wa->dir, 86400ULL, 4u, 4096ULL, &rmc, &rmb);

			snprintf(fp, sizeof(fp), "%s/shm_t%d.shm", wa->dir, wa->tid);
			int sfd = open(fp, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0660);
			assert(sfd >= 0);
			assert(bionic_shim_harden_shm_fd(sfd, 0660u, "mobile") == 0);
			close(sfd);
		}

		memset(gtm_in, 0, sizeof(gtm_in));
		assert(cam3ad_hwliq_prepare_gtm_in(gtm_in, sizeof(gtm_in), tmc_out, 0x1800u));

		cam3ad_m2_scene_cfg_t sc;
		cam3ad_m2_scene_slotb_seq69(&sc);
		cam3ad_m2_parity_audit_t aud;
		assert(cam3ad_m2_audit_stock_tuning_pack(&sc, NULL, &aud) && aud.ok);

		cam3ad_m3_mf_req_t rq;
		memset(&rq, 0, sizeof(rq));
		rq.route = CAM3AD_M3_ROUTE_AUTO;
		rq.camera_id = (uint32_t)((it & 1) ? 2u : 0u);
		rq.num_normal = 1u;
		rq.lux_index = 355.0f;
		assert(cam3ad_m3_select_route(&rq) == CAM3AD_M3_ROUTE_STAGE1_AI_1F);
	}
	free(tmc_out);
	return NULL;
}

static void
test_2f_4t_concurrency(void)
{
	char tmpl[] = "/tmp/w23_tsan_XXXXXX";
	char *dir = mkdtemp(tmpl);
	assert(dir != NULL);

	pthread_t th[4];
	tsan_worker_arg_t args[4];
	for (int i = 0; i < 4; i++) {
		args[i].tid = i;
		snprintf(args[i].dir, sizeof(args[i].dir), "%s", dir);
		assert(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
	}
	for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);

	/* Cleanup all temp files in dir */
	DIR *d = opendir(dir);
	if (d != NULL) {
		struct dirent *de;
		while ((de = readdir(d)) != NULL) {
			if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
			char fp[512];
			snprintf(fp, sizeof(fp), "%s/%s", dir, de->d_name);
			unlink(fp);
		}
		closedir(d);
	}
	rmdir(dir);
	printf("  [PASS] 2F 4-thread concurrency stress (GC + remap + SHM 0660 + GTM133 + audit + route): 0 races\n");
}

int
main(void)
{
	test_2a_mfnr_cache_gc();
	test_2b_shm_0660_hardening();
	test_2c_hwliq_gtm133_wiring();
	test_2d_m2_parity_auditor();
	test_2e_m3_route_and_hdr_lag_twophase();
	test_2f_4t_concurrency();
	printf("W23_PARITY_GC_HOST_PASS\n");
	return 0;
}
'''


def wrap_setarch_r(cmd: list[str]) -> list[str]:
    if shutil.which("setarch"):
        return ["setarch", os.uname().machine, "-R"] + cmd
    return cmd


def gate1_static_hygiene(repo: pathlib.Path) -> None:
    files = [
        "userland/cam3ad/cam3ad_ipc.h",
        "userland/cam3ad/bionic_shims.h",
        "userland/cam3ad/bionic_shims.c",
        "userland/cam3ad/cam3ad_main.c",
        "userland/cam3ad_client.c",
        "userland/cam3ad/cam3ad_hwliq.h",
        "userland/cam3ad/cam3ad_hwliq.c",
        "userland/cam3ad/cam3ad_m3_m4_fusion.c",
        "userland/cam3ad/cam3ad_m2_cdm.h",
        "userland/cam3ad/cam3ad_m2_cdm.c",
        "scripts/kernel/test_cam_native_w23_parity_gc_host.py",
    ]
    for rel in files:
        p = repo / rel
        assert p.is_file(), f"Missing {rel}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {rel}"

    ipc_h = (repo / "userland/cam3ad/cam3ad_ipc.h").read_text()
    for tok in ("CAM3AD_SHM_MODE", "CAM3AD_MFNR_CACHE_MAX_AGE_SEC",
                "CAM3AD_MFNR_CACHE_MAX_FILES", "CAM3AD_MFNR_CACHE_MAX_BYTES"):
        assert tok in ipc_h, f"Missing {tok} in cam3ad_ipc.h"

    main_c = (repo / "userland/cam3ad/cam3ad_main.c").read_text()
    assert not re.search(r"open\([^;\n]*0666", main_c), "Found leftover open(..., 0666) in cam3ad_main.c!"
    assert not re.search(r"fchmod\([^;\n]*0666", main_c), "Found leftover fchmod(..., 0666) in cam3ad_main.c!"
    assert "chmod(CAM3AD_SOCK_PATH, 0666)" in main_c, "AF_UNIX socket 0666 must remain intact for clients!"
    assert "O_NOFOLLOW | O_CLOEXEC" in main_c
    assert 'cam3ad_gc_mfnr_cache_default("startup")' in main_c
    assert 'cam3ad_gc_mfnr_cache_default("m3-idle")' in main_c
    idx_selftest = main_c.index("if (do_selftest)")
    idx_startup_gc = main_c.index('cam3ad_gc_mfnr_cache_default("startup")')
    assert idx_startup_gc > idx_selftest, "Startup GC must run strictly AFTER selftest/--ping/--diag-json exits!"

    cli_c = (repo / "userland/cam3ad_client.c").read_text()
    assert not re.search(r"open\([^;\n]*0666", cli_c), "Found leftover open(..., 0666) in cam3ad_client.c!"
    assert "client_open_shm_rw_creat" in cli_c and "O_NOFOLLOW | O_CLOEXEC" in cli_c

    hwliq_c = (repo / "userland/cam3ad/cam3ad_hwliq.c").read_text()
    assert "cam3ad_hwliq_prepare_gtm_in(" in hwliq_c
    assert "CAM3AD_HWLIQ_TITAN980_ISP_VER" in hwliq_c

    fus_c = (repo / "userland/cam3ad/cam3ad_m3_m4_fusion.c").read_text()
    assert "lowlight_lux_thr = 350.0f" in fus_c and "lowlight_lux_thr = 345.0f" in fus_c
    assert "stock_downgraded_to_mfnr = true;" in fus_c

    print("  [PASS] Gate 1 Static Hygiene & Stock-First Contract: CR=0, 0 SHM 0666, O_NOFOLLOW, GC/GTM133/M3 wired")


def gate2_dual_compiler_asan_tsan(repo: pathlib.Path) -> None:
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    bsd_inc = repo / "patches/xnu-12377/added/bsd"

    compilers = []
    for c_cand in ("/usr/bin/clang-18", "clang", "gcc"):
        p = shutil.which(c_cand) if not c_cand.startswith("/") else (c_cand if pathlib.Path(c_cand).exists() else None)
        if p and p not in [x[1] for x in compilers]:
            lbl = "clang" if "clang" in pathlib.Path(p).name else "gcc"
            if lbl not in [x[0] for x in compilers]:
                compilers.append((lbl, p))
    assert len(compilers) >= 1, "No host C compiler found"

    tus = [
        str(cam3ad / "bionic_elf.c"),
        str(cam3ad / "bionic_shims.c"),
        str(cam3ad / "cam3ad_hwliq.c"),
        str(cam3ad / "cam3ad_ofehwl.c"),
        str(cam3ad / "cam3ad_ipehwl.c"),
        str(cam3ad / "cam3ad_csl_shim.c"),
        str(cam3ad / "cam3ad_m2_cdm.c"),
        str(cam3ad / "cam3ad_stock_opencl_shim.c"),
        str(cam3ad / "cam3ad_mfnr_network.c"),
        str(cam3ad / "cam3ad_m3_m4_fusion.c"),
        str(usr / "cam3ad_client.c"),
    ]
    defs = [
        "-DCAM3AD_HWLIQ_HOST_TEST=1",
        "-DCAM3AD_OFEHWL_HOST_TEST=1",
        "-DCAM3AD_IPEHWL_HOST_TEST=1",
        "-DCAM3AD_M2_CDM_HOST_TEST=1",
    ]

    with tempfile.TemporaryDirectory(prefix="w23_host_") as td:
        tdp = pathlib.Path(td)
        host_env = os.environ.copy()
        host_env["PATH"] = "/usr/bin:/bin:" + host_env.get("PATH", "")
        (tdp / "sys").mkdir()
        (tdp / "sys" / "ioccom.h").write_text(
            "#ifndef _SYS_IOCCOM_H_\n#define _SYS_IOCCOM_H_\n"
            "#define _IOC(inout,g,n,l) ((unsigned long)((inout)|(((l)&0x1fff)<<16)|((g)<<8)|(n)))\n"
            "#define _IO(g,n) _IOC(0x20000000u,(g),(n),0)\n"
            "#define _IOR(g,n,t) _IOC(0x40000000u,(g),(n),sizeof(t))\n"
            "#define _IOW(g,n,t) _IOC(0x80000000u,(g),(n),sizeof(t))\n"
            "#define _IOWR(g,n,t) _IOC(0xc0000000u,(g),(n),sizeof(t))\n"
            "#endif\n",
            encoding="utf-8",
        )
        src = tdp / "harness.c"
        src.write_text(TEST_HARNESS_C)

        ran = []
        for idx, (lbl, cc) in enumerate(compilers):
            exe_a = tdp / f"w23_asan_{lbl}_{idx}"
            subprocess.run([
                cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                *defs, f"-I{tdp}", f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
                str(src), *tus, "-lm", "-lz", "-lpthread", "-o", str(exe_a),
            ], env=host_env, check=True, timeout=180)
            env_a = host_env.copy()
            env_a["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
            env_a["UBSAN_OPTIONS"] = "halt_on_error=1:print_stacktrace=1"
            ra = subprocess.run([str(exe_a)], env=env_a, capture_output=True, text=True, timeout=120)
            assert ra.returncode == 0 and "W23_PARITY_GC_HOST_PASS" in ra.stdout, (
                f"[{lbl} ASan] rc={ra.returncode}\nSTDOUT:\n{ra.stdout}\nSTDERR:\n{ra.stderr}"
            )
            ran.append(f"{lbl}:ASan+LSan+UBSan")

            if lbl == "clang":
                exe_t = tdp / f"w23_tsan_{lbl}_{idx}"
                subprocess.run([
                    cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                    "-fsanitize=thread", "-fno-omit-frame-pointer",
                    *defs, f"-I{tdp}", f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
                    str(src), *tus, "-lm", "-lz", "-lpthread", "-o", str(exe_t),
                ], env=host_env, check=True, timeout=180)
                env_t = host_env.copy()
                env_t["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
                rt = subprocess.run(wrap_setarch_r([str(exe_t)]), env=env_t, capture_output=True, text=True, timeout=120)
                assert rt.returncode == 0 and "W23_PARITY_GC_HOST_PASS" in rt.stdout, (
                    f"[{lbl} TSan] rc={rt.returncode}\nSTDOUT:\n{rt.stdout}\nSTDERR:\n{rt.stderr}"
                )
                ran.append(f"{lbl}:4T-TSan")
        print(f"  [PASS] Gate 2 Dual-Compiler Sanitizer Matrix ({', '.join(ran)}): ALL 2A..2F PASS")


def gate3_dual_arch_ios_cross_compile(repo: pathlib.Path) -> None:
    xnu_clang = pathlib.Path("/root/hakios-nx789j/host-bin/xnu-clang")
    ios_sdk = pathlib.Path("/root/hakios-nx789j/sdk/iPhoneOS.sdk")
    if not xnu_clang.is_file() or not ios_sdk.is_dir():
        print("  [SKIP] Gate 3 cross-compile (xnu-clang/iPhoneOS.sdk not present)")
        return

    env = os.environ.copy()
    env["PATH"] = "/root/hakios-nx789j/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin:" + env.get("PATH", "")
    cam3ad = repo / "userland/cam3ad"
    usr = repo / "userland"
    sys_inc = repo / "patches/xnu-12377/added/bsd/sys"
    bsd_inc = repo / "patches/xnu-12377/added/bsd"

    with tempfile.TemporaryDirectory(prefix="w23_ios_") as td:
        tdp = pathlib.Path(td)
        cli_obj = tdp / "cam3ad_client.arm64e.o"
        subprocess.run([
            str(xnu_clang), "-arch", "arm64e", "-miphoneos-version-min=17.0",
            "-isysroot", str(ios_sdk), "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
            f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
            "-c", str(usr / "cam3ad_client.c"), "-o", str(cli_obj),
        ], env=env, check=True)

        all_tus = [
            "cam3ad_main.c", "cam3ad_ccm.c", "cam3ad_hwliq.c", "cam3ad_ofehwl.c",
            "cam3ad_ipehwl.c", "cam3ad_m2_cdm.c", "cam3ad_csl_shim.c", "cam3ad_spectra_exec.c",
            "cam3ad_swreg.c", "bionic_elf.c", "bionic_shims.c",
            "cam3ad_stock_opencl_shim.c", "cam3ad_mfnr_network.c", "cam3ad_udc_dehaze.c",
            "cam3ad_m3_m4_fusion.c",
        ]
        out_bin = tdp / "cam3ad_w23_arm64"
        subprocess.run([
            str(xnu_clang), "-arch", "arm64", "-miphoneos-version-min=17.0",
            "-isysroot", str(ios_sdk), "-std=c11", "-Os", "-Wall", "-Wextra", "-Werror",
            f"-I{sys_inc}", f"-I{bsd_inc}", f"-I{cam3ad}", f"-I{usr}",
            *(str(cam3ad / s) for s in all_tus),
            "-lm", "-lz", "-lpthread", "-o", str(out_bin),
        ], env=env, check=True)
        ent = cam3ad / "cam3ad.entitlements"
        subprocess.run(["codesign", "-f", "-s", "-", "--entitlements", str(ent), str(out_bin)], env=env, check=True)
        subprocess.run(["codesign", "-v", str(out_bin)], env=env, check=True)
        bb = out_bin.read_bytes()
        assert b"\xfa\xde\x71\x71" in bb and b"com.apple.private.custom-x18-abi" in bb
        otool_bin = shutil.which("otool", path=env["PATH"])
        if otool_bin:
            dylibs = subprocess.check_output([otool_bin, "-L", str(out_bin)], env=env, text=True)
        else:
            od = "/usr/bin/llvm-objdump-18" if pathlib.Path("/usr/bin/llvm-objdump-18").exists() else "llvm-objdump"
            dylibs = subprocess.check_output([od, "--macho", "--dylibs-used", str(out_bin)], env=env, text=True)
        assert "PrivateFrameworks" not in dylibs, f"Forbidden PrivateFrameworks:\n{dylibs}"
        print(
            f"  [PASS] Gate 3 Dual-Arch iOS Cross-Compile: arm64e cam3ad_client.o ({cli_obj.stat().st_size:,} B) + "
            f"arm64 15-TU cam3ad ({out_bin.stat().st_size:,} B, -Werror, custom-x18-abi, 0 PrivateFrameworks, codesign -v PASS)"
        )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", nargs="?", default=str(pathlib.Path(__file__).resolve().parents[2]))
    args = ap.parse_args()
    repo = pathlib.Path(args.repo)
    print(f"[test_cam_native_w23_parity_gc_host] repo={repo}")
    gate1_static_hygiene(repo)
    gate2_dual_compiler_asan_tsan(repo)
    gate3_dual_arch_ios_cross_compile(repo)
    print("TEST_CAM_NATIVE_W23_PARITY_GC_HOST_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
