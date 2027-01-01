#!/usr/bin/env python3
"""Host ASan+UBSan+TSan, fault-injection & arm64e PAC00 verification suite for Wave 29:
  1. userland/hotd.c CPU burn elimination (64 KiB buffered RX, exponential backoff,
     writev_exact atomic HOTR replies, pread() full loop, lazy on-demand /redwood/lib
     overlay + incremental copy_tree_hot_incremental, Interactive QoS + OP_RUN exemption)
  2. scripts/pack/pack_t155_full_platform.py com.redwood.hotd.plist Interactive +
     LegacyTimers=True + ExitTimeOut=3 hardening & idempotency
  3. scripts/host/hot.py pull DWC3 single-TRB chunking (32,736 B -> 32,764 B wire,
     non-512B short-packet tail), adaptive shrink + drain_rx retry on >100 KB tail stalls
     (reproducing real-silicon 203,406 B stalled at 202,382 B), strict completeness &
     atomic replace, plus live socketpair E2E against ASan+UBSan hotd
  4. scripts/kernel/build_kernel_perf1.sh sync backfill, fail-fast preflight audit for
     userland/cam3ad/* + all [6/7] host suites, and protected/peer isolation guard
  5. Real xnu-clang arm64e iOS 26.0 -O2 -Wall -Wextra -Werror build + codesign -v +
     0 PrivateFrameworks check (when toolchain is present on xiaoxin)
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import os
import plistlib
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import zlib
from pathlib import Path

FORBIDDEN = b"anni" + b"bale"

C_UNIT_HARNESS = r'''
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#define HOTD_HOST_TEST 1

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "hotd.c"

static void test_backoff_and_wakeup_reduction(void)
{
    uint32_t cur = 0u;
    const uint32_t expect[] = { 1000u, 2000u, 4000u, 8000u, 16000u, 32000u, 50000u, 50000u };
    for (size_t i = 0; i < sizeof(expect) / sizeof(expect[0]); i++) {
        cur = hotd_backoff_next_us(cur, HOTD_BACKOFF_MAX_US);
        assert(cur == expect[i]);
    }
    /* Degenerate max_us clamps to HOTD_BACKOFF_MIN_US */
    assert(hotd_backoff_next_us(0u, 100u) == HOTD_BACKOFF_MIN_US);
    assert(hotd_backoff_next_us(50000u, 100u) == HOTD_BACKOFF_MIN_US);

    /* Quantify wakeup reduction over 1,000,000 us idle window vs legacy 1000 Hz usleep(1000) */
    uint64_t total_us = 0ULL;
    uint32_t wakeups = 0u;
    cur = 0u;
    while (total_us < 1000000ULL) {
        cur = hotd_backoff_next_us(cur, HOTD_BACKOFF_MAX_US);
        total_us += cur;
        wakeups++;
    }
    assert(wakeups <= 26u); /* >97.4% reduction vs 1000 wakeups/s */
    printf("  [PASS] backoff curve + idle wakeups/s=%u (vs 1000 legacy, >97%% cut)\n", wakeups);
}

static void test_rx_buf_single_syscall_framing(void)
{
    int pfd[2];
    assert(pipe(pfd) == 0);

    uint8_t wire[128];
    size_t pos = 0u;
    /* Noise + 512B-boundary pad + partial 'HO' false start */
    wire[pos++] = 0x00;
    wire[pos++] = 'H';
    wire[pos++] = 'O';
    wire[pos++] = 'X';
    wire[pos++] = 0x00;

    struct hot_req_hdr h1;
    memcpy(h1.magic, "HOT1", 4);
    h1.op = OP_PING;
    h1.seq = 11u;
    h1.payload_len = 5u;
    h1.payload_crc32 = crc32_calc("hello", 5u);
    memcpy(wire + pos, &h1, sizeof(h1));
    pos += sizeof(h1);
    memcpy(wire + pos, "hello", 5u);
    pos += 5u;

    /* Pad byte + second frame coalesced in the exact same read() chunk */
    wire[pos++] = 0x00;
    struct hot_req_hdr h2;
    memcpy(h2.magic, "HOT1", 4);
    h2.op = OP_STAT;
    h2.seq = 12u;
    h2.payload_len = 4u;
    h2.payload_crc32 = crc32_calc("/tmp", 4u);
    memcpy(wire + pos, &h2, sizeof(h2));
    pos += sizeof(h2);
    memcpy(wire + pos, "/tmp", 4u);
    pos += 4u;

    assert(write(pfd[1], wire, pos) == (ssize_t)pos);
    close(pfd[1]);

    struct hotd_rx_buf rx;
    hotd_rx_reset(&rx);

    struct hot_req_hdr got1, got2;
    uint8_t pay1[16], pay2[16];
    assert(hotd_rx_read_frame_magic(pfd[0], &rx) == 0);
    assert(hotd_rx_read_exact(pfd[0], &rx, ((uint8_t *)&got1) + 4u, sizeof(got1) - 4u) == 0);
    assert(got1.op == OP_PING && got1.seq == 11u && got1.payload_len == 5u);
    assert(hotd_rx_read_exact(pfd[0], &rx, pay1, 5u) == 0);
    assert(memcmp(pay1, "hello", 5u) == 0);

    assert(hotd_rx_read_frame_magic(pfd[0], &rx) == 0);
    assert(hotd_rx_read_exact(pfd[0], &rx, ((uint8_t *)&got2) + 4u, sizeof(got2) - 4u) == 0);
    assert(got2.op == OP_STAT && got2.seq == 12u && got2.payload_len == 4u);
    assert(hotd_rx_read_exact(pfd[0], &rx, pay2, 4u) == 0);
    assert(memcmp(pay2, "/tmp", 4u) == 0);

    /* Both frames parsed in ONE single read() syscall (vs 12+ syscalls legacy) */
    assert(rx.read_syscalls == 1ULL);
    /* Subsequent EOF returns cleanly without hanging */
    assert(hotd_rx_read_frame_magic(pfd[0], &rx) == -1);
    close(pfd[0]);
    printf("  [PASS] hotd_rx_buf 2-frame + noise sync in 1 read() syscall (EOF clean)\n");
}

struct nb_writer_ctx {
    int fd;
    const uint8_t *hdr;
    size_t hdr_len;
    const uint8_t *body;
    size_t body_len;
    int rc;
};

static void *nb_writer_thread(void *arg)
{
    struct nb_writer_ctx *ctx = (struct nb_writer_ctx *)arg;
    /* Delay 6 ms so reader hits real O_NONBLOCK EAGAIN backoff at least once */
    struct timespec ts = { 0, 6000000L };
    nanosleep(&ts, NULL);
    ctx->rc = writev_exact(ctx->fd, ctx->hdr, ctx->hdr_len, ctx->body, ctx->body_len);
    return NULL;
}

static void test_nonblock_eagain_and_writev_exact(void)
{
    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    int fl0 = fcntl(sp[0], F_GETFL, 0);
    int fl1 = fcntl(sp[1], F_GETFL, 0);
    assert(fl0 >= 0 && fl1 >= 0);
    assert(fcntl(sp[0], F_SETFL, fl0 | O_NONBLOCK) == 0);
    assert(fcntl(sp[1], F_SETFL, fl1 | O_NONBLOCK) == 0);
    int small_buf = 16384;
    (void)setsockopt(sp[0], SOL_SOCKET, SO_RCVBUF, &small_buf, sizeof(small_buf));
    (void)setsockopt(sp[1], SOL_SOCKET, SO_SNDBUF, &small_buf, sizeof(small_buf));

    const size_t body_len = 131072u;
    uint8_t hdr[20];
    uint8_t *body = (uint8_t *)malloc(body_len);
    uint8_t *got = (uint8_t *)malloc(20u + body_len);
    assert(body && got);
    for (size_t i = 0; i < sizeof(hdr); i++) hdr[i] = (uint8_t)(0xA0u + i);
    for (size_t i = 0; i < body_len; i++) body[i] = (uint8_t)((i * 37u + 13u) & 0xffu);

    struct nb_writer_ctx wctx = { sp[1], hdr, sizeof(hdr), body, body_len, -99 };
    pthread_t th;
    assert(pthread_create(&th, NULL, nb_writer_thread, &wctx) == 0);

    struct hotd_rx_buf rx;
    hotd_rx_reset(&rx);
    assert(hotd_rx_read_exact(sp[0], &rx, got, sizeof(hdr) + body_len) == 0);
    assert(pthread_join(th, NULL) == 0);
    assert(wctx.rc == 0);
    assert(rx.backoff_sleeps >= 1ULL);
    assert(memcmp(got, hdr, sizeof(hdr)) == 0);
    assert(memcmp(got + sizeof(hdr), body, body_len) == 0);

    free(body);
    free(got);
    close(sp[0]);
    close(sp[1]);
    printf("  [PASS] O_NONBLOCK writev_exact + hotd_rx_read_exact (131 KiB bit-exact, sleeps=%llu)\n",
           (unsigned long long)rx.backoff_sleeps);
}

static void write_file_with_mtime(const char *path, const char *data, time_t mt)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    size_t n = strlen(data);
    assert(write(fd, data, n) == (ssize_t)n);
    close(fd);
    struct timespec ts[2] = { { mt, 0 }, { mt, 0 } };
    assert(utimensat(AT_FDCWD, path, ts, 0) == 0);
}

static void test_copy_tree_hot_incremental(const char *tmp_root)
{
    char src[256], dst[256], sub[384], f1[384], f2[384], f3[512], lnk[384];
    snprintf(src, sizeof(src), "%s/inc_src", tmp_root);
    snprintf(dst, sizeof(dst), "%s/inc_dst", tmp_root);
    snprintf(sub, sizeof(sub), "%s/sub", src);
    snprintf(f1, sizeof(f1), "%s/libA.dylib", src);
    snprintf(f2, sizeof(f2), "%s/libB.dylib", src);
    snprintf(f3, sizeof(f3), "%s/nested.bin", sub);
    snprintf(lnk, sizeof(lnk), "%s/latest.dylib", src);

    assert(mkdir(src, 0755) == 0);
    assert(mkdir(sub, 0755) == 0);
    write_file_with_mtime(f1, "payload-alpha-1111", 1700000100);
    write_file_with_mtime(f2, "payload-beta-222222", 1700000200);
    write_file_with_mtime(f3, "nested-gamma-3333333", 1700000300);
    assert(symlink("libA.dylib", lnk) == 0);

    struct hotd_copy_stats st1;
    memset(&st1, 0, sizeof(st1));
    assert(copy_tree_hot_incremental(src, dst, &st1) == 0);
    assert(st1.copied_files == 3u && st1.skipped_files == 0u && st1.copied_bytes > 0ULL);

    /* Second pass: 0 files copied, 3 skipped, 0 bytes written */
    struct hotd_copy_stats st2;
    memset(&st2, 0, sizeof(st2));
    assert(copy_tree_hot_incremental(src, dst, &st2) == 0);
    assert(st2.copied_files == 0u && st2.skipped_files == 3u && st2.copied_bytes == 0ULL);

    /* Modify 1 file -> only that 1 file is re-copied */
    write_file_with_mtime(f2, "payload-beta-UPDATED-222222", 1700000999);
    struct hotd_copy_stats st3;
    memset(&st3, 0, sizeof(st3));
    assert(copy_tree_hot_incremental(src, dst, &st3) == 0);
    assert(st3.copied_files == 1u && st3.skipped_files == 2u && st3.copied_bytes == 27ULL);

    /* Symlink mirrored intact */
    char dst_lnk[384], target[128] = {0};
    snprintf(dst_lnk, sizeof(dst_lnk), "%s/latest.dylib", dst);
    ssize_t rl = readlink(dst_lnk, target, sizeof(target) - 1u);
    assert(rl > 0 && strcmp(target, "libA.dylib") == 0);
    printf("  [PASS] copy_tree_hot_incremental (pass1=3/0, pass2=0/3 0B, pass3=1/2)\n");
}

static void test_tun_wait_and_idle_sleep(void)
{
    assert(hotd_clamp_tun_wait_ms(0u) == 0u);
    assert(hotd_clamp_tun_wait_ms(50u) == 50u);
    assert(hotd_clamp_tun_wait_ms(250u) == 250u);
    assert(hotd_clamp_tun_wait_ms(9999u) == 250u);

    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    uint8_t req[12];
    uint32_t wait_ms = 25u, max_rx = 4096u, tx_cnt = 0u;
    memcpy(req + 0, &wait_ms, 4);
    memcpy(req + 4, &max_rx, 4);
    memcpy(req + 8, &tx_cnt, 4);

    uint64_t t0 = hotd_monotonic_ms();
    handle_tun_xfer(sp[0], 77u, req, sizeof(req));
    uint64_t dt = hotd_monotonic_ms() - t0;
    assert(dt >= 18ULL); /* Proves nfds==0 honors wait_ms via poll(NULL,0,wait_ms) */

    struct hot_rep_hdr rep;
    assert(read_exact(sp[1], (uint8_t *)&rep, sizeof(rep)) == 0);
    assert(memcmp(rep.magic, "HOTR", 4) == 0 && rep.status == 0u && rep.seq == 77u);
    assert(rep.payload_len == sizeof(struct hot_tun_xfer_rep_hdr));
    uint8_t body[sizeof(struct hot_tun_xfer_rep_hdr)];
    assert(read_exact(sp[1], body, sizeof(body)) == 0);
    assert(crc32_calc(body, sizeof(body)) == rep.payload_crc32);
    close(sp[0]);
    close(sp[1]);
    printf("  [PASS] handle_tun_xfer nfds=0 wait_ms=25 slept %llu ms (no 0-delay spin)\n",
           (unsigned long long)dt);
}

static void *serve_thread_fn(void *arg)
{
    int fd = *(int *)arg;
    hotd_serve_fd(fd);
    return NULL;
}

static void test_serve_fd_get_file_203406b_and_revert(const char *tmp_root)
{
    char big_path[256];
    snprintf(big_path, sizeof(big_path), "%s/sample_203406.bin", tmp_root);
    const size_t fsz = 203406u;
    uint8_t *expected = (uint8_t *)malloc(fsz);
    assert(expected != NULL);
    for (size_t i = 0; i < fsz; i++) expected[i] = (uint8_t)((i * 131u + (i >> 8)) & 0xffu);
    int wfd = open(big_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(wfd >= 0);
    assert(write(wfd, expected, fsz) == (ssize_t)fsz);
    close(wfd);

    int sp[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    pthread_t srv;
    assert(pthread_create(&srv, NULL, serve_thread_fn, &sp[0]) == 0);

    uint8_t *got = (uint8_t *)malloc(fsz);
    assert(got != NULL);
    size_t off = 0u;
    uint32_t seq = 1u;
    const uint32_t chunk_sz = 32736u;
    while (off < fsz) {
        uint8_t req_pay[512];
        uint64_t off64 = (uint64_t)off;
        size_t plen = strlen(big_path) + 1u;
        memcpy(req_pay, &off64, 8);
        memcpy(req_pay + 8, &chunk_sz, 4);
        memcpy(req_pay + 12, big_path, plen);
        uint32_t rlen = (uint32_t)(12u + plen);

        struct hot_req_hdr rh;
        memcpy(rh.magic, "HOT1", 4);
        rh.op = OP_GET_FILE;
        rh.seq = seq;
        rh.payload_len = rlen;
        rh.payload_crc32 = crc32_calc(req_pay, rlen);
        assert(writev_exact(sp[1], &rh, sizeof(rh), req_pay, rlen) == 0);

        struct hot_rep_hdr rep;
        assert(read_exact(sp[1], (uint8_t *)&rep, sizeof(rep)) == 0);
        assert(memcmp(rep.magic, "HOTR", 4) == 0 && rep.status == 0u && rep.seq == seq);
        assert(rep.payload_len >= 8u);
        uint8_t *rbuf = (uint8_t *)malloc(rep.payload_len);
        assert(rbuf != NULL);
        assert(read_exact(sp[1], rbuf, rep.payload_len) == 0);
        assert(crc32_calc(rbuf, rep.payload_len) == rep.payload_crc32);
        uint64_t rep_fsz = 0ULL;
        memcpy(&rep_fsz, rbuf, 8);
        assert(rep_fsz == fsz);
        size_t take = rep.payload_len - 8u;
        assert(take > 0u && off + take <= fsz);
        memcpy(got + off, rbuf + 8u, take);
        free(rbuf);
        off += take;
        seq++;
    }
    assert(off == fsz);
    assert(memcmp(got, expected, fsz) == 0);

    /* Also verify lazy baseline revert shortcut when g_redwood_lib_needs_overlay=true */
    g_redwood_lib_needs_overlay = true;
    const char *rev_arg = "/redwood/lib/missing_nonexistent_sentinel.dylib";
    struct hot_req_hdr rvh;
    memcpy(rvh.magic, "HOT1", 4);
    rvh.op = OP_REVERT;
    rvh.seq = seq;
    rvh.payload_len = (uint32_t)strlen(rev_arg);
    rvh.payload_crc32 = crc32_calc(rev_arg, rvh.payload_len);
    assert(writev_exact(sp[1], &rvh, sizeof(rvh), rev_arg, rvh.payload_len) == 0);
    struct hot_rep_hdr rvrep;
    assert(read_exact(sp[1], (uint8_t *)&rvrep, sizeof(rvrep)) == 0);
    assert(rvrep.seq == seq && rvrep.status != 0u);
    uint8_t *rvbuf = (uint8_t *)malloc(rvrep.payload_len + 1u);
    assert(rvbuf != NULL);
    assert(read_exact(sp[1], rvbuf, rvrep.payload_len) == 0);
    free(rvbuf);
    g_redwood_lib_needs_overlay = false;

    shutdown(sp[1], SHUT_WR);
    assert(pthread_join(srv, NULL) == 0);
    close(sp[0]);
    close(sp[1]);
    free(expected);
    free(got);
    printf("  [PASS] live hotd_serve_fd OP_GET_FILE 203,406 B in %u chunks (CRC32 + bit-exact)\n", seq - 1u);
}

static void test_run_argv_bounded_pgroup_and_cap(const char *tmp_root)
{
    uint8_t out[8192];
    size_t used = 0u;
    int serr = 0;

    /* 1. Normal fast command */
    char *av_ok[] = { "/bin/sh", "-c", "printf hello_hotd", NULL };
    int32_t rc = hotd_run_argv_bounded(av_ok, out, sizeof(out), &used, 5000ULL, 500ULL, 2000ULL, &serr);
    assert(serr == 0 && rc == 0 && used == 10u && memcmp(out, "hello_hotd", 10u) == 0);

    /* 2. Output cap overflow (> 4 KiB) with stubborn sleep-30 grandchild: must kill entire pgroup & never hang */
    char pidf1[320], cmd1[512];
    snprintf(pidf1, sizeof(pidf1), "%s/hotd_cap_gc.pid", tmp_root);
    snprintf(cmd1, sizeof(cmd1), "sleep 30 & echo $! > '%s'; yes XXXXXXXXXXXXXXXX", pidf1);
    char *av_cap[] = { "/bin/sh", "-c", cmd1, NULL };
    uint64_t t0 = hotd_monotonic_ms();
    rc = hotd_run_argv_bounded(av_cap, out, 4096u, &used, 5000ULL, 500ULL, 2000ULL, &serr);
    uint64_t dt_cap = hotd_monotonic_ms() - t0;
    assert(serr == 0 && rc == -SIGKILL && used == 4096u && dt_cap < 2000ULL);
    usleep(50000);
    FILE *fp1 = fopen(pidf1, "r");
    if (fp1 != NULL) {
        long gpid = 0;
        if (fscanf(fp1, "%ld", &gpid) == 1 && gpid > 1) {
            assert(kill((pid_t)gpid, 0) < 0 && errno == ESRCH);
        }
        fclose(fp1);
    }

    /* 3. Monotonic timeout (250 ms) with stubborn sleep-30 grandchild: kills entire pgroup cleanly */
    char pidf2[320], cmd2[512];
    snprintf(pidf2, sizeof(pidf2), "%s/hotd_tmo_gc.pid", tmp_root);
    snprintf(cmd2, sizeof(cmd2), "sleep 30 & echo $! > '%s'; sleep 30", pidf2);
    char *av_tmo[] = { "/bin/sh", "-c", cmd2, NULL };
    t0 = hotd_monotonic_ms();
    rc = hotd_run_argv_bounded(av_tmo, out, sizeof(out), &used, 250ULL, 500ULL, 2000ULL, &serr);
    uint64_t dt_tmo = hotd_monotonic_ms() - t0;
    assert(serr == 0 && rc == -SIGKILL && dt_tmo >= 200ULL && dt_tmo < 2000ULL);
    usleep(50000);
    FILE *fp2 = fopen(pidf2, "r");
    assert(fp2 != NULL);
    long gpid2 = 0;
    assert(fscanf(fp2, "%ld", &gpid2) == 1 && gpid2 > 1);
    fclose(fp2);
    assert(kill((pid_t)gpid2, 0) < 0 && errno == ESRCH);

    printf("  [PASS] hotd_run_argv_bounded (ok + 4KiB cap kill-pgroup %llums + 250ms timeout kill-pgroup %llums, 0 orphan grandchildren)\n",
           (unsigned long long)dt_cap, (unsigned long long)dt_tmo);
}

int main(int argc, char **argv)
{
    assert(argc >= 2);
    crc32_init();
    for (uint32_t i = 0; i < HOT_MAX_TUNNELS; i++) g_tunnels[i].fd = -1;
    start_time = time(NULL);

    test_backoff_and_wakeup_reduction();
    test_rx_buf_single_syscall_framing();
    test_nonblock_eagain_and_writev_exact();
    test_copy_tree_hot_incremental(argv[1]);
    test_tun_wait_and_idle_sleep();
    test_serve_fd_get_file_203406b_and_revert(argv[1]);
    test_run_argv_bounded_pgroup_and_cap(argv[1]);
    puts("HOTD_WAVE29_C_UNIT_PASS");
    return 0;
}
'''

C_TSAN_HARNESS = r'''
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#define HOTD_HOST_TEST 1

#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "hotd.c"

struct tsan_worker_arg {
    int tid;
    const char *root;
};

static void *tsan_worker(void *arg)
{
    struct tsan_worker_arg *a = (struct tsan_worker_arg *)arg;
    /* Concurrent pure helpers + independent hotd_rx_buf pipelines + incremental copies */
    for (int iter = 0; iter < 64; iter++) {
        uint32_t b = 0u;
        for (int k = 0; k < 8; k++) b = hotd_backoff_next_us(b, HOTD_BACKOFF_MAX_US);
        assert(b == HOTD_BACKOFF_MAX_US);
        assert(hotd_clamp_tun_wait_ms((uint32_t)(iter * 10)) <= HOTD_TUN_WAIT_MAX_MS);
        uint64_t t0 = hotd_monotonic_ms();
        uint64_t t1 = hotd_monotonic_ms();
        assert(t1 >= t0);
    }

    int pfd[2];
    assert(pipe(pfd) == 0);
    struct hot_req_hdr rh;
    memcpy(rh.magic, "HOT1", 4);
    rh.op = OP_PING;
    rh.seq = (uint32_t)(100 + a->tid);
    rh.payload_len = 0u;
    rh.payload_crc32 = crc32_calc("", 0u);
    assert(write_exact(pfd[1], (const uint8_t *)&rh, sizeof(rh)) == 0);
    close(pfd[1]);
    struct hotd_rx_buf rx;
    hotd_rx_reset(&rx);
    struct hot_req_hdr got;
    assert(hotd_rx_read_frame_magic(pfd[0], &rx) == 0);
    assert(hotd_rx_read_exact(pfd[0], &rx, ((uint8_t *)&got) + 4u, sizeof(got) - 4u) == 0);
    assert(got.seq == rh.seq && rx.read_syscalls == 1ULL);
    close(pfd[0]);

    char src[256], dst[256], fn[256];
    snprintf(src, sizeof(src), "%s/tsan_s_%d", a->root, a->tid);
    snprintf(dst, sizeof(dst), "%s/tsan_d_%d", a->root, a->tid);
    snprintf(fn, sizeof(fn), "%s/item.bin", src);
    assert(mkdir(src, 0755) == 0);
    int fd = open(fn, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    assert(write(fd, "tsan-data", 9) == 9);
    close(fd);
    struct hotd_copy_stats st;
    memset(&st, 0, sizeof(st));
    assert(copy_tree_hot_incremental(src, dst, &st) == 0);
    assert(st.copied_files == 1u && st.skipped_files == 0u);
    memset(&st, 0, sizeof(st));
    assert(copy_tree_hot_incremental(src, dst, &st) == 0);
    assert(st.copied_files == 0u && st.skipped_files == 1u);
    return NULL;
}

int main(int argc, char **argv)
{
    assert(argc >= 2);
    crc32_init();
    pthread_t th[4];
    struct tsan_worker_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].tid = i;
        args[i].root = argv[1];
        assert(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
    }
    for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
    puts("HOTD_WAVE29_TSAN_4T_PASS");
    return 0;
}
'''

C_SERVER_E2E_HARNESS = r'''
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#define HOTD_HOST_TEST 1

#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "hotd.c"

int main(int argc, char **argv)
{
    if (argc < 2) return 2;
    int fd = atoi(argv[1]);
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    crc32_init();
    for (uint32_t i = 0; i < HOT_MAX_TUNNELS; i++) g_tunnels[i].fd = -1;
    start_time = time(NULL);
    hotd_serve_fd(fd);
    return 0;
}
'''


def load_module_from_path(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader, f"Cannot load module {name} from {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def pick_compilers() -> list[str]:
    ccs: list[str] = []
    for cand in ("clang", "gcc"):
        p = shutil.which(cand)
        if p and p not in ccs:
            ccs.append(p)
    assert ccs, "No host C compiler (clang/gcc) found"
    return ccs


def gate1_static_hygiene(repo: Path) -> None:
    print("=== Gate 1: Static Hygiene, Pure LF & Contract Audit ===")
    targets = [
        repo / "userland/hotd.c",
        repo / "scripts/host/hot.py",
        repo / "scripts/pack/pack_t155_full_platform.py",
        repo / "scripts/kernel/build_kernel_perf1.sh",
        repo / "scripts/kernel/test_dualboot_hotd_pull_sync_ufs_host.py",
    ]
    for p in targets:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"
        if p.name != "pack_t155_full_platform.py":
            assert FORBIDDEN not in raw.lower(), f"Forbidden token in {p}"

    hotd_s = (repo / "userland/hotd.c").read_text(encoding="utf-8")
    assert "/private/var/tmp" not in hotd_s, "hotd.c must NEVER contain /private/var/tmp"
    assert "TASK_CATEGORY_POLICY" not in hotd_s, "TASK_CATEGORY_POLICY fails on embedded iOS"
    assert "static int read_frame_magic(" not in hotd_s, "legacy 1-byte read_frame_magic must be removed"
    for tok in (
        "hotd_configure_interactive_policy",
        "PRIO_DARWIN_PROCESS",
        "TASK_BASE_QOS_POLICY",
        "LATENCY_QOS_TIER_0",
        "pthread_set_qos_class_self_np",
        "QOS_CLASS_USER_INTERACTIVE",
        "hotd_rx_read_frame_magic",
        "hotd_rx_read_exact",
        "writev_exact",
        "copy_tree_hot_incremental",
        "g_redwood_lib_needs_overlay",
        "ensure_writable_redwood_lib_materialize",
        "hotd_clamp_tun_wait_ms",
    ):
        assert tok in hotd_s, f"Missing expected Wave 29 symbol in userland/hotd.c: {tok}"

    for py_path in (
        repo / "scripts/host/hot.py",
        repo / "scripts/pack/pack_t155_full_platform.py",
        repo / "scripts/kernel/test_dualboot_hotd_pull_sync_ufs_host.py",
    ):
        ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))

    build_sh = repo / "scripts/kernel/build_kernel_perf1.sh"
    subprocess.run(["bash", "-n", str(build_sh)], check=True)
    btxt = build_sh.read_text(encoding="utf-8")
    for tok in (
        "REQUIRED_SYNC_SUBDIRS=",
        "REQUIRED_SYNC_FILES=",
        "HOST_SUITES=",
        "userland/cam3ad/cam3ad_csl_shim.h",
        "--source-repo",
        "--sync-check-only",
        "--no-auto-backfill",
        "test_dualboot_hotd_pull_sync_ufs_host.py",
    ):
        assert tok in btxt, f"Missing {tok!r} in build_kernel_perf1.sh"

    print(f"  [PASS] Gate 1: {len(targets)} files CR=0, 0 forbidden tokens, AST + bash -n + contracts OK")


def gate2_dual_compiler_c_sanitizers(repo: Path) -> None:
    print("=== Gate 2: Dual-Compiler (clang + gcc) ASan+UBSan + 4-Thread TSan on real hotd.c ===")
    ccs = pick_compilers()
    userland = repo / "userland"
    env = dict(os.environ)
    env.setdefault("ASAN_OPTIONS", "detect_leaks=1:halt_on_error=1:abort_on_error=1")
    env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")

    with tempfile.TemporaryDirectory(prefix="wave29_hotd_c_") as td:
        tdp = Path(td)
        unit_c = tdp / "unit_hotd.c"
        unit_c.write_text(C_UNIT_HARNESS, encoding="utf-8")
        tsan_c = tdp / "tsan_hotd.c"
        tsan_c.write_text(C_TSAN_HARNESS, encoding="utf-8")

        for cc in ccs:
            cc_name = Path(cc).name
            exe = tdp / f"unit_hotd_{cc_name}"
            extra_w = ["-Wno-format-truncation"] if "gcc" in cc_name else []
            subprocess.run([
                cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                *extra_w,
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                f"-I{userland}", str(unit_c), "-pthread", "-o", str(exe),
            ], check=True)
            work = tdp / f"work_{cc_name}"
            work.mkdir()
            out = subprocess.check_output([str(exe), str(work)], env=env, text=True)
            assert "HOTD_WAVE29_C_UNIT_PASS" in out, out
            print(f"  [PASS] {cc_name} ASan+UBSan unit suite passed")

        # 4-thread TSan pass on clang (or first compiler supporting TSan)
        tsan_cc = next((c for c in ccs if "clang" in Path(c).name), ccs[0])
        tsan_exe = tdp / "tsan_hotd"
        r_tsan = subprocess.run([
            tsan_cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            f"-I{userland}", str(tsan_c), "-pthread", "-o", str(tsan_exe),
        ], capture_output=True, text=True)
        assert r_tsan.returncode == 0, f"TSan compile failed:\n{r_tsan.stderr}"
        tsan_work = tdp / "tsan_work"
        tsan_work.mkdir()
        tsan_env = dict(os.environ)
        tsan_env.setdefault("TSAN_OPTIONS", "halt_on_error=1:second_deadlock_stack=1")
        out_t = subprocess.check_output([str(tsan_exe), str(tsan_work)], env=tsan_env, text=True)
        assert "HOTD_WAVE29_TSAN_4T_PASS" in out_t, out_t
        print(f"  [PASS] {Path(tsan_cc).name} 4-thread TSan suite passed (0 races)")


class MockFaultHotSerial:
    """In-memory HOT1/HOTR serial transport with configurable USB Bulk-IN tail stall & CRC faults."""

    def __init__(
        self,
        files: dict[str, bytes],
        stall_over_wire_bytes: int | None = None,
        stall_drop_tail_bytes: int = 1024,
        corrupt_crc_once_at_chunk: int | None = None,
        always_empty_after_off: int | None = None,
    ):
        self.files = files
        self.stall_over_wire_bytes = stall_over_wire_bytes
        self.stall_drop_tail_bytes = stall_drop_tail_bytes
        self.corrupt_crc_once_at_chunk = corrupt_crc_once_at_chunk
        self.always_empty_after_off = always_empty_after_off
        self.rx = bytearray()
        self.tx_buf = bytearray()
        self.chunk_calls = 0
        self.crc_fault_injected = False
        self.stalls_injected = 0

    def write(self, data: bytes) -> int:
        self.tx_buf.extend(data)
        self._process_frames()
        return len(data)

    def _process_frames(self) -> None:
        while True:
            idx = self.tx_buf.find(b"HOT1")
            if idx < 0:
                if len(self.tx_buf) > 3:
                    del self.tx_buf[:-3]
                return
            if idx > 0:
                del self.tx_buf[:idx]
            if len(self.tx_buf) < 20:
                return
            op, seq, plen, pcrc = struct.unpack_from("<IIII", self.tx_buf, 4)
            if len(self.tx_buf) < 20 + plen:
                return
            payload = bytes(self.tx_buf[20:20 + plen])
            del self.tx_buf[:20 + plen]
            assert (zlib.crc32(payload) & 0xFFFFFFFF) == pcrc, "Client request CRC mismatch"
            assert op == 5, f"Unexpected mock op {op}"
            self.chunk_calls += 1
            off, max_len = struct.unpack_from("<QI", payload, 0)
            remote = payload[12:].split(b"\x00", 1)[0].decode("utf-8")
            if remote not in self.files:
                self._queue_reply(seq, 2, b"ENOENT")
                continue
            blob = self.files[remote]
            fsz = len(blob)
            if self.always_empty_after_off is not None and off >= self.always_empty_after_off:
                chunk = b""
            else:
                chunk = blob[off:off + max_len]
            rpay = struct.pack("<Q", fsz) + chunk
            rcrc = zlib.crc32(rpay) & 0xFFFFFFFF
            if (
                self.corrupt_crc_once_at_chunk is not None
                and self.chunk_calls == self.corrupt_crc_once_at_chunk
                and not self.crc_fault_injected
                and len(rpay) > 8
            ):
                self.crc_fault_injected = True
                mut = bytearray(rpay)
                mut[-1] ^= 0xFF
                rpay = bytes(mut)
            frame = b"HOTR" + struct.pack("<IIII", 0, seq, len(rpay), rcrc) + rpay
            if self.stall_over_wire_bytes is not None and len(frame) > self.stall_over_wire_bytes:
                # Reproduce real-silicon 203,406 B -> stalled at 202,382 B (missing final 1,024 B)
                drop = min(self.stall_drop_tail_bytes, max(1, len(frame) - 24))
                self.rx.extend(frame[:-drop])
                self.stalls_injected += 1
            else:
                self.rx.extend(frame)

    def _queue_reply(self, seq: int, status: int, rpay: bytes) -> None:
        rcrc = zlib.crc32(rpay) & 0xFFFFFFFF
        self.rx.extend(b"HOTR" + struct.pack("<IIII", status, seq, len(rpay), rcrc) + rpay)

    def read(self, n: int) -> bytes:
        if not self.rx:
            time.sleep(0.002)
            return b""
        take = min(n, len(self.rx))
        out = bytes(self.rx[:take])
        del self.rx[:take]
        return out


class SocketSerialAdapter:
    """Wrap a non-blocking/timeout UNIX socket as hot.HotClient's serial transport."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.sock.settimeout(0.02)

    def write(self, data: bytes) -> int:
        self.sock.sendall(data)
        return len(data)

    def read(self, n: int) -> bytes:
        try:
            return self.sock.recv(n)
        except socket.timeout:
            return b""


def gate3_hot_pull_fault_injection_and_live_e2e(repo: Path) -> None:
    print("=== Gate 3: hot.py pull Fault Injection (203,406B -> 202,382B Stall) + Live hotd E2E ===")
    hot_mod = load_module_from_path("wave29_hot_mod", repo / "scripts/host/hot.py")

    # 1. Verify DWC3 single-TRB chunk math (wire <= 32768 and wire % 512 != 0)
    assert hot_mod.PULL_CHUNK_SIZE == 32736
    wire_full = 20 + 8 + hot_mod.PULL_CHUNK_SIZE
    assert wire_full == 32764 < 32768 and (wire_full % 512) == 508 != 0
    for req_c in (32736, 32740, 32768, 16384, 8192, 4096, 512, 262144):
        safe = hot_mod._choose_safe_pull_chunk(req_c)
        assert hot_mod.PULL_MIN_CHUNK_SIZE <= safe <= hot_mod.PULL_MAX_CHUNK_SIZE
        assert ((20 + 8 + safe) % 512) != 0, f"Chunk {safe} lands on 512B ZLP boundary!"

    # 2. Reproduce real-silicon 203,406 B -> 202,382 B (-1,024 B) tail stall on >32 KiB TRBs
    blob_203k = bytes(((i * 73 + (i >> 7)) & 0xFF) for i in range(203406))
    sha_203k = hashlib.sha256(blob_203k).hexdigest()

    # 2a. Default safe chunk (32,736 B): 0 stalls, 0 retries, 7 chunks, bit-exact
    ser_ok = MockFaultHotSerial({"/tmp/203k.bin": blob_203k}, stall_over_wire_bytes=32768, stall_drop_tail_bytes=1024)
    cli_ok = hot_mod.HotClient(transport=ser_ok)
    got_ok, st_ok = cli_ok.pull_bytes("/tmp/203k.bin", timeout_s=0.25)
    assert len(got_ok) == 203406 and hashlib.sha256(got_ok).hexdigest() == sha_203k
    assert st_ok["chunks"] == 7 and st_ok["retries"] == 0 and ser_ok.stalls_injected == 0
    print(f"  [PASS] Default 32,736B chunk pull 203,406B: chunks={st_ok['chunks']} retries=0 stalls=0 SHA256 OK")

    # 2b. Forced legacy 256 KiB chunk: hits exact -1024 B tail stall -> drain_rx + adaptive shrink -> recovers 100%
    ser_rec = MockFaultHotSerial({"/tmp/203k.bin": blob_203k}, stall_over_wire_bytes=32768, stall_drop_tail_bytes=1024)
    cli_rec = hot_mod.HotClient(transport=ser_rec)
    got_rec, st_rec = cli_rec.pull_bytes("/tmp/203k.bin", chunk_size=262144, retries=6, timeout_s=0.12)
    assert len(got_rec) == 203406 and hashlib.sha256(got_rec).hexdigest() == sha_203k
    assert ser_rec.stalls_injected >= 1 and st_rec["retries"] >= 1 and st_rec["final_chunk_size"] <= 32736
    print(
        f"  [PASS] Adaptive recovery from 202,382B (-1024B) tail stall: stalls={ser_rec.stalls_injected} "
        f"retries={st_rec['retries']} final_chunk={st_rec['final_chunk_size']}B SHA256 OK"
    )

    # 2c. CRC corruption on chunk 2 -> drain_rx + retry -> recovers 100%
    ser_crc = MockFaultHotSerial({"/tmp/203k.bin": blob_203k}, corrupt_crc_once_at_chunk=2)
    cli_crc = hot_mod.HotClient(transport=ser_crc)
    got_crc, st_crc = cli_crc.pull_bytes("/tmp/203k.bin", retries=3, timeout_s=0.2)
    assert len(got_crc) == 203406 and hashlib.sha256(got_crc).hexdigest() == sha_203k
    assert ser_crc.crc_fault_injected and st_crc["retries"] == 1
    print("  [PASS] Reply CRC corruption recovery via drain_rx + retry (SHA256 OK)")

    # 2d. Edge sizes (0 B, 1 B, 484 B, 512 B, 32736 B, 32740 B, 32768 B, 300000 B)
    edge_sizes = (0, 1, 484, 512, 32736, 32740, 32768, 300000)
    edge_files = {
        f"/tmp/edge_{sz}.bin": bytes(((i * 29 + sz) & 0xFF) for i in range(sz))
        for sz in edge_sizes
    }
    ser_edge = MockFaultHotSerial(edge_files, stall_over_wire_bytes=32768)
    cli_edge = hot_mod.HotClient(transport=ser_edge)
    for sz in edge_sizes:
        got_e, _ = cli_edge.pull_bytes(f"/tmp/edge_{sz}.bin", timeout_s=0.25)
        assert got_e == edge_files[f"/tmp/edge_{sz}.bin"], f"Edge size {sz} mismatch"
    print(f"  [PASS] Edge sizes verified bit-exact: {edge_sizes}")

    # 2e. Strict completeness & atomic replace: persistent truncation NEVER overwrites existing destination
    with tempfile.TemporaryDirectory(prefix="wave29_pull_atomic_") as td:
        tdp = Path(td)
        dst = tdp / "existing.bin"
        dst.write_bytes(b"KEEP_ME_INTACT")
        ser_bad = MockFaultHotSerial({"/tmp/trunc.bin": blob_203k}, always_empty_after_off=65472)
        cli_bad = hot_mod.HotClient(transport=ser_bad)
        raised = False
        try:
            cli_bad.pull_bytes("/tmp/trunc.bin", retries=1, timeout_s=0.15)
        except IOError:
            raised = True
        assert raised, "pull_bytes() must raise IOError on unexpected empty chunk before EOF!"

        ser_bad2 = MockFaultHotSerial({"/tmp/trunc.bin": blob_203k}, always_empty_after_off=65472)
        cli_bad2 = hot_mod.HotClient(transport=ser_bad2)
        args = types.SimpleNamespace(
            remote="/tmp/trunc.bin",
            local=str(dst),
            chunk_size=hot_mod.PULL_CHUNK_SIZE,
            retries=1,
            timeout=0.15,
        )
        rc_bad = hot_mod.cmd_pull(cli_bad2, args)
        assert rc_bad != 0, f"cmd_pull() must return non-zero on truncated transfer, got {rc_bad}"
        assert dst.read_bytes() == b"KEEP_ME_INTACT", "Existing file was corrupted on failed pull!"
        leftovers = list(tdp.glob("*.hotpull.tmp"))
        assert not leftovers, f"Temporary files leaked: {leftovers}"
    print("  [PASS] Atomic pull guard: failed/truncated pull preserves existing file & cleans .hotpull.tmp")

    # 3. Live E2E: real ASan+UBSan compiled hotd_serve_fd process <-> hot.HotClient cmd_pull() over socketpair
    cc = pick_compilers()[0]
    with tempfile.TemporaryDirectory(prefix="wave29_live_e2e_") as td:
        tdp = Path(td)
        srv_c = tdp / "hotd_e2e.c"
        srv_exe = tdp / "hotd_e2e"
        srv_c.write_text(C_SERVER_E2E_HARNESS, encoding="utf-8")
        subprocess.run([
            cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            f"-I{repo / 'userland'}", str(srv_c), "-o", str(srv_exe),
        ], check=True)

        src_file = tdp / "remote_203406.bin"
        dst_file = tdp / "pulled_203406.bin"
        src_file.write_bytes(blob_203k)

        s_srv, s_cli = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        os.set_inheritable(s_srv.fileno(), True)
        proc = subprocess.Popen(
            [str(srv_exe), str(s_srv.fileno())],
            pass_fds=(s_srv.fileno(),),
        )
        s_srv.close()
        try:
            cli = hot_mod.HotClient(transport=SocketSerialAdapter(s_cli))
            args = types.SimpleNamespace(
                remote=str(src_file),
                local=str(dst_file),
                chunk_size=hot_mod.PULL_CHUNK_SIZE,
                retries=3,
                timeout=5.0,
            )
            rc = hot_mod.cmd_pull(cli, args)
            assert rc == 0
            pulled = dst_file.read_bytes()
            assert len(pulled) == 203406 and hashlib.sha256(pulled).hexdigest() == sha_203k
        finally:
            s_cli.close()
            proc.wait(timeout=5)
        assert proc.returncode == 0, f"hotd E2E server exited {proc.returncode}"
    print("  [PASS] Live ASan+UBSan hotd <-> hot.py cmd_pull 203,406B socketpair E2E (SHA256 OK)")


def gate4_pack_hotd_plist(repo: Path) -> None:
    print("=== Gate 4: pack_t155_full_platform.patch_hotd_plist() Hardening & Idempotency ===")
    pack_mod = load_module_from_path("wave29_pack_mod", repo / "scripts/pack/pack_t155_full_platform.py")

    stock_obj = {
        "Label": "com.redwood.hotd",
        "ProgramArguments": ["/redwood/bin/hotd"],
        "RunAtLoad": True,
        "KeepAlive": True,
        "UserName": "root",
        "StandardOutPath": "/dev/null",
        "StandardErrorPath": "/dev/null",
        "JetsamProperties": {
            "JetsamMemoryLimit": 128,
            "JetsamPriority": 140,
        },
    }
    raw_stock = plistlib.dumps(stock_obj, fmt=plistlib.FMT_XML, sort_keys=True)
    patched_bytes, info1 = pack_mod.patch_hotd_plist(raw_stock)
    assert info1["changed"] is True
    assert info1["process_type"] == "Interactive"
    assert info1["legacy_timers"] is True
    assert info1["exit_timeout"] == 3
    assert info1["enable_pressured_exit"] is False

    parsed = plistlib.loads(patched_bytes)
    assert parsed["Label"] == "com.redwood.hotd"
    assert parsed["ProcessType"] == "Interactive"
    assert parsed["LegacyTimers"] is True
    assert parsed["ExitTimeOut"] == 3
    assert parsed["EnablePressuredExit"] is False
    assert parsed["KeepAlive"] is True
    assert parsed["RunAtLoad"] is True
    assert parsed["UserName"] == "root"
    assert parsed["JetsamProperties"]["JetsamMemoryLimit"] == 128
    assert parsed["JetsamProperties"]["JetsamPriority"] == 140
    assert parsed["JetsamProperties"]["ActiveSoftMemoryLimit"] == 128
    assert parsed["JetsamProperties"]["InactiveHardMemoryLimit"] == 128

    # Idempotency on second pass
    patched2, info2 = pack_mod.patch_hotd_plist(patched_bytes)
    assert info2["changed"] is False and patched2 == patched_bytes

    # Negative guard: refuse wrong plist label
    bad_raw = plistlib.dumps({"Label": "com.apple.other"}, fmt=plistlib.FMT_XML)
    rejected = False
    try:
        pack_mod.patch_hotd_plist(bad_raw)
    except ValueError:
        rejected = True
    assert rejected, "patch_hotd_plist must reject non-hotd plist"

    # Also verify Wave 29 cross-team pack_t155_full_platform.py hooks & embedded PYSEC syntax
    pack_src = (repo / "scripts/pack/pack_t155_full_platform.py").read_text(encoding="utf-8")
    for tok in (
        "com.redwood.gnssd.plist",
        'store_entry = old_store_entry_v2 + " passd"',
        'store_entry_w21 = store_entry + " itunescloudd"',
        "sanitize_security_daemons",
        "sanitize_launch_daemons_dir",
        "assert_security_daemons_audit_ok",
    ):
        assert tok in pack_src, f"Missing expected hook token {tok!r} in pack_t155_full_platform.py"
    p0 = pack_src.index("<<'PYSEC'\n") + len("<<'PYSEC'\n")
    p1 = pack_src.index("\nPYSEC\n", p0)
    ast.parse(pack_src[p0:p1].replace("{{", "{").replace("}}", "}"), filename="PYSEC")
    print("  [PASS] patch_hotd_plist Interactive+LegacyTimers+ExitTimeOut=3 + gnssd/itunescloudd/PYSEC hooks OK")


def gate5_build_kernel_sync_preflight(repo: Path) -> None:
    print("=== Gate 5: build_kernel_perf1.sh Sync Backfill, Fail-Fast Preflight & Isolation Guard ===")
    build_sh = repo / "scripts/kernel/build_kernel_perf1.sh"

    with tempfile.TemporaryDirectory(prefix="wave29_sync_test_") as td:
        tdp = Path(td)
        partial = tdp / "partial_sync"
        partial.mkdir()
        # Only copy patches/xnu-12377/added marker, deliberately omit userland/cam3ad
        (partial / "patches/xnu-12377").mkdir(parents=True)

        # 1. Fail-fast with --no-auto-backfill MUST fail and name missing userland/cam3ad/*
        r_fail = subprocess.run(
            ["bash", str(build_sh), "--sync-check-only", "--no-auto-backfill", "--sync-dir", str(partial)],
            capture_output=True, text=True,
        )
        assert r_fail.returncode == 1, f"Expected exit 1 on partial sync, got {r_fail.returncode}"
        assert "MISSING: userland/cam3ad/" in r_fail.stderr, r_fail.stderr
        assert "MISSING: userland/cam3ad/cam3ad_csl_shim.h" in r_fail.stderr, r_fail.stderr
        print("  [PASS] Fail-fast preflight detects missing userland/cam3ad/* immediately")

        # 2. Explicit --source-repo sync populates full required trees & passes preflight
        r_src = subprocess.run(
            ["bash", str(build_sh), "--sync-check-only", "--sync-dir", str(partial), "--source-repo", str(repo)],
            capture_output=True, text=True,
        )
        assert r_src.returncode == 0, f"--source-repo sync failed:\n{r_src.stdout}\n{r_src.stderr}"
        assert "PERF1_SYNC_PREFLIGHT_OK" in r_src.stdout, r_src.stdout
        assert (partial / "userland/cam3ad/cam3ad_csl_shim.h").is_file()
        assert (partial / "userland/cam3ad/cam3ad_swreg.c").is_file()
        assert (partial / "scripts/kernel/test_dualboot_hotd_pull_sync_ufs_host.py").is_file()
        print("  [PASS] --source-repo sync populates userland/cam3ad/* & all suites (PERF1_SYNC_PREFLIGHT_OK)")

        # 3. Auto-backfill restores deleted userland/cam3ad files WITHOUT clobbering existing staged files
        sentinel_marker = "/* WAVE29_STAGED_SENTINEL_DO_NOT_CLOBBER */\n"
        staged_hotd = partial / "userland/hotd.c"
        staged_hotd.write_text(sentinel_marker + staged_hotd.read_text(encoding="utf-8"), encoding="utf-8")
        (partial / "userland/cam3ad/cam3ad_csl_shim.h").unlink()
        (partial / "userland/cam3ad/cam3ad_swreg.c").unlink()
        r_bf = subprocess.run(
            ["bash", str(build_sh), "--sync-check-only", "--sync-dir", str(partial)],
            capture_output=True, text=True,
        )
        assert r_bf.returncode == 0, f"Auto-backfill failed:\n{r_bf.stdout}\n{r_bf.stderr}"
        assert (partial / "userland/cam3ad/cam3ad_csl_shim.h").is_file()
        assert (partial / "userland/cam3ad/cam3ad_swreg.c").is_file()
        assert staged_hotd.read_text(encoding="utf-8").startswith(sentinel_marker), "Auto-backfill clobbered staged file!"
        print("  [PASS] Auto-backfill restores missing cam3ad files without clobbering staged files")

        # 4. Protected/peer tree hard isolation guard (exit 99)
        r_guard = subprocess.run(
            ["bash", str(build_sh), "--sync-check-only", "--sync-dir", "/root/hakios-nx789j/wave29_forbidden"],
            capture_output=True, text=True,
        )
        assert r_guard.returncode == 99, f"Expected exit 99 guard, got {r_guard.returncode}"
        print("  [PASS] Protected/peer hard isolation guard refuses /root/hakios-nx789j/* (exit 99)")


def gate6_arm64e_ios_cross_compile(repo: Path) -> None:
    print("=== Gate 6: Real iOS 26.0 arm64e PAC00 hotd Cross-Compile + codesign -v ===")
    env = dict(os.environ)
    extra = "/root/hakios-nx789j/host-bin:/opt/unixnu-linux/CommandLineTools/usr/bin"
    env["PATH"] = f"{extra}:{env.get('PATH', '')}"
    xnu_clang = shutil.which("xnu-clang", path=env["PATH"])
    ios_sdk = Path(os.environ.get("IOS_SDK", "/root/hakios-nx789j/sdk/iPhoneOS.sdk"))
    if not (xnu_clang and ios_sdk.is_dir()):
        print("  [SKIP] Gate 6: xnu-clang or iPhoneOS.sdk not present on this host")
        return

    with tempfile.TemporaryDirectory(prefix="wave29_hotd_arm64e_") as td:
        out_bin = Path(td) / "hotd"
        cmd = [
            xnu_clang, "-arch", "arm64e",
            "-isysroot", str(ios_sdk),
            "-miphoneos-version-min=26.0",
            "-O2", "-Wall", "-Wextra", "-Werror",
            str(repo / "userland/hotd.c"),
            "-o", str(out_bin),
        ]
        r = subprocess.run(cmd, env=env, capture_output=True, text=True)
        assert r.returncode == 0, f"arm64e hotd compile failed:\n{r.stdout}\n{r.stderr}"

        codesign = shutil.which("codesign", path=env["PATH"])
        if codesign:
            subprocess.run([codesign, "-f", "-s", "-", str(out_bin)], env=env, check=True)
            subprocess.run([codesign, "-v", str(out_bin)], env=env, check=True)

        otool = shutil.which("otool", path=env["PATH"])
        if otool:
            deps = subprocess.check_output([otool, "-L", str(out_bin)], env=env, text=True)
            assert "PrivateFrameworks" not in deps, f"Unexpected PrivateFrameworks dep:\n{deps}"

        nm_bin = shutil.which("llvm-nm-18", path=env["PATH"]) or shutil.which("nm", path=env["PATH"])
        if nm_bin:
            undefs = subprocess.check_output([nm_bin, "-u", str(out_bin)], env=env, text=True)
            for sym in ("_setpriority", "_task_policy_set", "_pthread_set_qos_class_self_np", "_writev", "_pread"):
                assert sym in undefs, f"Missing expected Mach-O undef {sym} in arm64e hotd"

        raw = out_bin.read_bytes()
        assert FORBIDDEN not in raw.lower(), "Forbidden token in arm64e hotd binary"
        for marker in (
            b"qos=interactive",
            b"lazy ramfs overlay armed",
            b"AudioToolboxCore",
            b"CoreAudio.framework",
            b"libAudioDSP.dylib",
            b"libAudioToolboxUtility.dylib",
        ):
            assert marker in raw, f"Missing expected string {marker!r} in arm64e hotd"

        print(f"  [PASS] Gate 6 arm64e PAC00 hotd compiled, codesigned & audited ({len(raw):,} B, 0 warn, 0 PrivateFrameworks)")


def main() -> int:
    repo = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    print(f"[test_dualboot_hotd_pull_sync_ufs_host] repo={repo}")
    gate1_static_hygiene(repo)
    gate2_dual_compiler_c_sanitizers(repo)
    gate3_hot_pull_fault_injection_and_live_e2e(repo)
    gate4_pack_hotd_plist(repo)
    gate5_build_kernel_sync_preflight(repo)
    gate6_arm64e_ios_cross_compile(repo)
    print("ALL_WAVE29_HOTD_PULL_SYNC_HOST_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
