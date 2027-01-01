// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (c) 2026 GIT-LINCC & contributors
// Upstream: https://github.com/GIT-LINCC/nx789j-hakios-ios26
// Notice: Keep this header and license intact; if porting or re-implementing
// this module's design, please credit the upstream repository in your README.

/*
 * /redwood/bin/hotd: High-speed USB hot-update, file transfer, exec & respring daemon for NX789J iOS 26.
 * Talks binary HOT1/HOTR protocol over /dev/redwood-usb (DWC3 Port 1).
 */
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef HOTD_HOST_TEST
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/task_policy.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <pthread/qos.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#endif

extern char **environ;

#define HOT_DEV_PATH "/dev/redwood-usb"
#define HOT_MAX_PAYLOAD (512u * 1024u)
#define HOT_MAX_TUNNELS 16u
#define HOT_TUN_TX_CAP  65536u
#define HOT_TUN_TX_FLAG_EOF    (1u << 0)
#define HOT_TUN_CLOSE_SHUT_WR  (1u << 0)
#define HOTD_RX_BUF_CAP         65536u
#define HOTD_BACKOFF_MIN_US     1000u
#define HOTD_BACKOFF_MAX_US     50000u
#define HOTD_READ_EOF_MAX_RETRY 10u
#define HOTD_WRITE_ZERO_MAX_RETRY 16u
#define HOTD_TUN_WAIT_MAX_MS    250u

#define OP_PING        1u
#define OP_PUT_BEGIN   2u
#define OP_PUT_CHUNK   3u
#define OP_PUT_FINISH  4u
#define OP_GET_FILE    5u
#define OP_SYSCTL      6u
#define OP_RESPRING    7u
#define OP_REVERT      8u
#define OP_PS          9u
#define OP_RUN        10u
#define OP_BENCH_RX   11u
#define OP_BENCH_TX   12u
#define OP_STAT       13u
#define OP_TUN_OPEN   14u
#define OP_TUN_CLOSE  15u
#define OP_TUN_XFER   16u
#define OP_TUN_RESET  17u

struct __attribute__((packed)) hot_req_hdr {
    uint8_t  magic[4]; /* "HOT1" */
    uint32_t op;
    uint32_t seq;
    uint32_t payload_len;
    uint32_t payload_crc32;
};

struct __attribute__((packed)) hot_rep_hdr {
    uint8_t  magic[4]; /* "HOTR" */
    uint32_t status;
    uint32_t seq;
    uint32_t payload_len;
    uint32_t payload_crc32;
};

static uint32_t crc_tab[256];
static uint8_t req_buf[HOT_MAX_PAYLOAD + 16];
static uint8_t rep_buf[HOT_MAX_PAYLOAD + 16];
static time_t start_time;
static volatile sig_atomic_t g_stop;
static bool g_redwood_lib_needs_overlay;

static uint32_t hotd_backoff_next_us(uint32_t cur_us, uint32_t max_us)
{
    if (max_us < HOTD_BACKOFF_MIN_US) max_us = HOTD_BACKOFF_MIN_US;
    if (cur_us < HOTD_BACKOFF_MIN_US) return HOTD_BACKOFF_MIN_US;
    if (cur_us >= max_us) return max_us;
    uint32_t nxt = (cur_us > (max_us / 2u)) ? max_us : (cur_us * 2u);
    return (nxt > max_us) ? max_us : nxt;
}

static void hotd_sleep_us(uint32_t us)
{
    if (us == 0u || g_stop) return;
    struct timespec ts;
    ts.tv_sec = (time_t)(us / 1000000u);
    ts.tv_nsec = (long)((us % 1000000u) * 1000u);
    (void)nanosleep(&ts, NULL);
}

static uint64_t hotd_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
    struct timeval tv;
    if (gettimeofday(&tv, NULL) == 0) {
        return (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000L);
    }
    return 0ULL;
}

static uint32_t hotd_clamp_tun_wait_ms(uint32_t wait_ms)
{
    return (wait_ms > HOTD_TUN_WAIT_MAX_MS) ? HOTD_TUN_WAIT_MAX_MS : wait_ms;
}

#ifndef HOTD_HOST_TEST
static void hotd_configure_interactive_policy(void)
{
    /* Opt out of XNU background/daemon 100 ms timer coalescing so both hotd and
     * every OP_RUN child spawned via posix_spawn get precise Interactive timers. */
    (void)setpriority(PRIO_DARWIN_PROCESS, 0, 0);
    (void)setpriority(PRIO_DARWIN_THREAD, 0, 0);
    struct task_qos_policy qos;
    qos.task_latency_qos_tier = LATENCY_QOS_TIER_0;
    qos.task_throughput_qos_tier = THROUGHPUT_QOS_TIER_0;
    (void)task_policy_set(mach_task_self(), TASK_BASE_QOS_POLICY,
                          (task_policy_t)&qos, TASK_QOS_POLICY_COUNT);
    (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
}
#endif

struct hotd_rx_buf {
    uint8_t  data[HOTD_RX_BUF_CAP];
    size_t   pos;
    size_t   len;
    uint64_t read_syscalls;
    uint64_t backoff_sleeps;
};

static void hotd_rx_reset(struct hotd_rx_buf *rx)
{
    rx->pos = 0u;
    rx->len = 0u;
    rx->read_syscalls = 0ULL;
    rx->backoff_sleeps = 0ULL;
}

static int hotd_rx_fill(int fd, struct hotd_rx_buf *rx)
{
    uint32_t backoff_us = 0u;
#ifndef HOTD_HOST_TEST
    uint32_t eof_retries = 0u;
#endif
    rx->pos = 0u;
    rx->len = 0u;
    for (;;) {
        if (g_stop) return -1;
        rx->read_syscalls++;
        ssize_t r = read(fd, rx->data, sizeof(rx->data));
        if (r > 0) {
            rx->len = (size_t)r;
            return 0;
        }
        if (r == 0) {
#ifdef HOTD_HOST_TEST
            return -1;
#else
            if (g_stop) return -1;
            if (++eof_retries >= HOTD_READ_EOF_MAX_RETRY) return -1;
            backoff_us = hotd_backoff_next_us(backoff_us, HOTD_BACKOFF_MAX_US);
            rx->backoff_sleeps++;
            hotd_sleep_us(backoff_us);
#endif
        } else {
            if (errno == EINTR) {
                if (g_stop) return -1;
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (g_stop) return -1;
                backoff_us = hotd_backoff_next_us(backoff_us, HOTD_BACKOFF_MAX_US);
                rx->backoff_sleeps++;
                hotd_sleep_us(backoff_us);
                continue;
            }
            return -1;
        }
    }
}

static int hotd_rx_read_exact(int fd, struct hotd_rx_buf *rx, uint8_t *buf, size_t n)
{
    size_t off = 0u;
    uint32_t backoff_us = 0u;
#ifndef HOTD_HOST_TEST
    uint32_t eof_retries = 0u;
#endif
    while (off < n) {
        if (g_stop) return -1;
        if (rx->pos < rx->len) {
            size_t avail = rx->len - rx->pos;
            size_t take = (n - off < avail) ? (n - off) : avail;
            memcpy(buf + off, rx->data + rx->pos, take);
            rx->pos += take;
            off += take;
            continue;
        }
        size_t rem = n - off;
        if (rem >= sizeof(rx->data)) {
            /* Direct read into destination buffer for large payloads (0 extra copy) */
            rx->read_syscalls++;
            ssize_t r = read(fd, buf + off, rem);
            if (r > 0) {
                off += (size_t)r;
                backoff_us = 0u;
#ifndef HOTD_HOST_TEST
                eof_retries = 0u;
#endif
            } else if (r == 0) {
#ifdef HOTD_HOST_TEST
                return -1;
#else
                if (g_stop) return -1;
                if (++eof_retries >= HOTD_READ_EOF_MAX_RETRY) return -1;
                backoff_us = hotd_backoff_next_us(backoff_us, HOTD_BACKOFF_MAX_US);
                rx->backoff_sleeps++;
                hotd_sleep_us(backoff_us);
#endif
            } else {
                if (errno == EINTR) {
                    if (g_stop) return -1;
                    continue;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (g_stop) return -1;
                    backoff_us = hotd_backoff_next_us(backoff_us, HOTD_BACKOFF_MAX_US);
                    rx->backoff_sleeps++;
                    hotd_sleep_us(backoff_us);
                    continue;
                }
                return -1;
            }
        } else {
            if (hotd_rx_fill(fd, rx) < 0) return -1;
        }
    }
    return 0;
}

static int hotd_rx_read_frame_magic(int fd, struct hotd_rx_buf *rx)
{
    static const uint8_t want[4] = {'H', 'O', 'T', '1'};
    size_t matched = 0u;
    while (matched < 4u) {
        if (rx->pos >= rx->len) {
            if (hotd_rx_fill(fd, rx) < 0) return -1;
        }
        while (rx->pos < rx->len && matched < 4u) {
            uint8_t b = rx->data[rx->pos++];
            if (b == want[matched]) {
                matched++;
            } else {
                matched = (b == want[0]) ? 1u : 0u;
            }
        }
    }
    return 0;
}

static void on_term_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void crc32_init(void)
{
    for (uint32_t i = 0; i < 256u; i++) {
        uint32_t c = i;
        for (int b = 0; b < 8; b++)
            c = (c & 1u) ? ((c >> 1) ^ 0xedb88320u) : (c >> 1);
        crc_tab[i] = c;
    }
}

static uint32_t crc32_update(uint32_t crc, const uint8_t *p, size_t n)
{
    while (n--) crc = crc_tab[(crc ^ *p++) & 0xffu] ^ (crc >> 8);
    return crc;
}

static uint32_t crc32_calc(const void *data, size_t n)
{
    return ~crc32_update(0xffffffffu, (const uint8_t *)data, n);
}

static void klog(const char *fmt, ...)
{
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
#ifdef HOTD_HOST_TEST
    (void)msg;
#else
    int fd = open("/dev/console", O_WRONLY);
    if (fd >= 0) {
        (void)write(fd, msg, (size_t)n);
        close(fd);
    }
#endif
}

#ifdef HOTD_HOST_TEST
static int read_exact(int fd, uint8_t *buf, size_t n)
{
    size_t off = 0u;
    uint32_t backoff_us = 0u;
    while (off < n) {
        if (g_stop) return -1;
        ssize_t r = read(fd, buf + off, n - off);
        if (r > 0) {
            off += (size_t)r;
            backoff_us = 0u;
        } else if (r == 0) {
            return -1;
        } else {
            if (errno == EINTR) {
                if (g_stop) return -1;
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (g_stop) return -1;
                backoff_us = hotd_backoff_next_us(backoff_us, HOTD_BACKOFF_MAX_US);
                hotd_sleep_us(backoff_us);
                continue;
            }
            return -1;
        }
    }
    return 0;
}
#endif

static int write_exact(int fd, const uint8_t *buf, size_t n)
{
    size_t off = 0u;
    uint32_t backoff_us = 0u;
    uint32_t zero_retries = 0u;
    while (off < n) {
        if (g_stop) return -1;
        ssize_t w = write(fd, buf + off, n - off);
        if (w > 0) {
            off += (size_t)w;
            backoff_us = 0u;
            zero_retries = 0u;
        } else if (w == 0) {
            if (g_stop || ++zero_retries >= HOTD_WRITE_ZERO_MAX_RETRY) return -1;
            backoff_us = hotd_backoff_next_us(backoff_us, HOTD_BACKOFF_MAX_US);
            hotd_sleep_us(backoff_us);
        } else {
            if (errno == EINTR) {
                if (g_stop) return -1;
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (g_stop) return -1;
                backoff_us = hotd_backoff_next_us(backoff_us, HOTD_BACKOFF_MAX_US);
                hotd_sleep_us(backoff_us);
                continue;
            }
            return -1;
        }
    }
    return 0;
}

static int writev_exact(int fd, const void *p0, size_t n0, const void *p1, size_t n1)
{
    if (n1 == 0u) return write_exact(fd, (const uint8_t *)p0, n0);
    if (n0 == 0u) return write_exact(fd, (const uint8_t *)p1, n1);
    const uint8_t *b0 = (const uint8_t *)p0;
    const uint8_t *b1 = (const uint8_t *)p1;
    size_t o0 = 0u, o1 = 0u;
    uint32_t backoff_us = 0u;
    uint32_t zero_retries = 0u;
    while (o0 < n0 || o1 < n1) {
        if (g_stop) return -1;
        struct iovec iov[2];
        int iovcnt = 0;
        if (o0 < n0) {
            iov[iovcnt].iov_base = (void *)(uintptr_t)(b0 + o0);
            iov[iovcnt].iov_len = n0 - o0;
            iovcnt++;
        }
        if (o1 < n1) {
            iov[iovcnt].iov_base = (void *)(uintptr_t)(b1 + o1);
            iov[iovcnt].iov_len = n1 - o1;
            iovcnt++;
        }
        ssize_t w = writev(fd, iov, iovcnt);
        if (w > 0) {
            size_t rem = (size_t)w;
            if (o0 < n0) {
                size_t a0 = n0 - o0;
                size_t take0 = (rem < a0) ? rem : a0;
                o0 += take0;
                rem -= take0;
            }
            if (rem > 0u && o1 < n1) {
                size_t a1 = n1 - o1;
                size_t take1 = (rem < a1) ? rem : a1;
                o1 += take1;
            }
            backoff_us = 0u;
            zero_retries = 0u;
        } else if (w == 0) {
            if (g_stop || ++zero_retries >= HOTD_WRITE_ZERO_MAX_RETRY) return -1;
            backoff_us = hotd_backoff_next_us(backoff_us, HOTD_BACKOFF_MAX_US);
            hotd_sleep_us(backoff_us);
        } else {
            if (errno == EINTR) {
                if (g_stop) return -1;
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (g_stop) return -1;
                backoff_us = hotd_backoff_next_us(backoff_us, HOTD_BACKOFF_MAX_US);
                hotd_sleep_us(backoff_us);
                continue;
            }
            return -1;
        }
    }
    return 0;
}

static int send_reply(int fd, uint32_t seq, uint32_t status, const void *payload, uint32_t len)
{
    struct hot_rep_hdr hdr;
    memcpy(hdr.magic, "HOTR", 4);
    hdr.status = status;
    hdr.seq = seq;
    hdr.payload_len = len;
    hdr.payload_crc32 = crc32_calc(payload, len);
    return writev_exact(fd, &hdr, sizeof(hdr), payload, len);
}

static int send_text(int fd, uint32_t seq, uint32_t status, const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if ((size_t)n > sizeof(buf)) n = (int)sizeof(buf);
    return send_reply(fd, seq, status, buf, (uint32_t)n);
}

/* Active upload state */
static struct {
    int      fd;
    uint32_t mode;
    uint64_t expected;
    uint64_t received;
    uint32_t crc;
    char     target[512];
    char     tmp[544];
} up = { .fd = -1 };

static void upload_abort(void)
{
    if (up.fd >= 0) {
        close(up.fd);
        up.fd = -1;
    }
    if (up.tmp[0]) {
        unlink(up.tmp);
        up.tmp[0] = '\0';
    }
    up.target[0] = '\0';
    up.expected = up.received = 0;
}

#ifndef HOTD_HOST_TEST
static bool ensure_writable_redwood_lib_materialize(void);
#endif

static void handle_put_begin(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    if (len < 13u) {
        send_text(fd, seq, EINVAL, "put_begin too short");
        return;
    }
    uint32_t mode = 0;
    uint64_t total = 0;
    memcpy(&mode, p, 4);
    memcpy(&total, p + 4, 8);
    size_t plen = len - 12u;
    if (plen >= sizeof(up.target) || p[12] != '/') {
        send_text(fd, seq, EINVAL, "invalid target path");
        return;
    }
    upload_abort();
    memcpy(up.target, p + 12, plen);
    up.target[plen] = '\0';
    /* Strip trailing NULs if caller included them */
    up.target[strnlen(up.target, sizeof(up.target) - 1)] = '\0';
    snprintf(up.tmp, sizeof(up.tmp), "%s.hot.tmp", up.target);
    int ufd = open(up.tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
#ifndef HOTD_HOST_TEST
    if (ufd < 0 && errno == EROFS && strncmp(up.target, "/redwood/lib/", 13) == 0) {
        if (ensure_writable_redwood_lib_materialize()) {
            ufd = open(up.tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        }
    }
#endif
    if (ufd < 0) {
        int e = errno;
        send_text(fd, seq, (uint32_t)e, "open %s failed: %s", up.tmp, strerror(e));
        up.tmp[0] = '\0';
        return;
    }
    up.fd = ufd;
    up.mode = mode ? (mode & 07777u) : 0644u;
    up.expected = total;
    up.received = 0;
    up.crc = 0xffffffffu;
    send_text(fd, seq, 0, "ready %s (%llu B)", up.target, (unsigned long long)total);
}

static void handle_put_chunk(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    if (up.fd < 0) {
        send_text(fd, seq, EBADF, "no active upload");
        return;
    }
    if (up.received + len > up.expected) {
        upload_abort();
        send_text(fd, seq, EFBIG, "upload overflow");
        return;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(up.fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            upload_abort();
            send_text(fd, seq, (uint32_t)e, "write failed: %s", strerror(e));
            return;
        }
        off += (size_t)w;
    }
    up.crc = crc32_update(up.crc, p, len);
    up.received += len;
    send_reply(fd, seq, 0, &up.received, sizeof(up.received));
}

static void handle_put_finish(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    if (up.fd < 0 || len < 4u) {
        send_text(fd, seq, EINVAL, "no active upload or missing crc");
        return;
    }
    uint32_t want_crc = 0;
    memcpy(&want_crc, p, 4);
    uint32_t got_crc = ~up.crc;
    if (up.received != up.expected || got_crc != want_crc) {
        uint64_t r = up.received, e = up.expected;
        upload_abort();
        send_text(fd, seq, EIO, "verify mismatch: got=%llu/%llu crc=%08x!=%08x",
                  (unsigned long long)r, (unsigned long long)e, got_crc, want_crc);
        return;
    }
    if (fchmod(up.fd, (mode_t)up.mode) < 0) {
        int err = errno;
        upload_abort();
        send_text(fd, seq, (uint32_t)err, "fchmod failed: %s", strerror(err));
        return;
    }
    (void)fsync(up.fd);
    close(up.fd);
    up.fd = -1;
    if (rename(up.tmp, up.target) < 0) {
        int err = errno;
        unlink(up.tmp);
        up.tmp[0] = '\0';
        send_text(fd, seq, (uint32_t)err, "rename failed: %s", strerror(err));
        return;
    }
    klog("hotd: installed %s (%llu B mode=%04o crc=%08x)\n",
         up.target, (unsigned long long)up.received, up.mode, got_crc);
    char saved[512];
    strncpy(saved, up.target, sizeof(saved) - 1);
    saved[sizeof(saved) - 1] = '\0';
    uint64_t sz = up.received;
    up.tmp[0] = '\0';
    up.target[0] = '\0';
    send_text(fd, seq, 0, "installed %s (%llu B crc=%08x)", saved, (unsigned long long)sz, got_crc);
}

static void handle_get_file(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    if (len < 13u) {
        send_text(fd, seq, EINVAL, "get_file too short");
        return;
    }
    uint64_t off = 0;
    uint32_t max_len = 0;
    memcpy(&off, p, 8);
    memcpy(&max_len, p + 8, 4);
    if (max_len > HOT_MAX_PAYLOAD - 8u) max_len = HOT_MAX_PAYLOAD - 8u;
    char path[512];
    size_t plen = len - 12u;
    if (plen >= sizeof(path)) {
        send_text(fd, seq, ENAMETOOLONG, "path too long");
        return;
    }
    memcpy(path, p + 12, plen);
    path[plen] = '\0';
    int rfd = open(path, O_RDONLY);
    if (rfd < 0) {
        int e = errno;
        send_text(fd, seq, (uint32_t)e, "open %s: %s", path, strerror(e));
        return;
    }
    struct stat st;
    if (fstat(rfd, &st) < 0) {
        int e = errno;
        close(rfd);
        send_text(fd, seq, (uint32_t)e, "fstat: %s", strerror(e));
        return;
    }
    uint64_t fsz = (st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
    memcpy(rep_buf, &fsz, 8);
    size_t got = 0u;
    if (max_len > 0u && off < fsz) {
        uint64_t rem64 = fsz - off;
        size_t want = (rem64 < (uint64_t)max_len) ? (size_t)rem64 : (size_t)max_len;
        while (got < want) {
            ssize_t r = pread(rfd, rep_buf + 8u + got, want - got, (off_t)(off + (uint64_t)got));
            if (r > 0) {
                got += (size_t)r;
            } else if (r == 0) {
                break;
            } else if (errno == EINTR) {
                if (g_stop) break;
                continue;
            } else {
                int e = errno;
                close(rfd);
                send_text(fd, seq, (uint32_t)e, "pread: %s", strerror(e));
                return;
            }
        }
    }
    close(rfd);
    send_reply(fd, seq, 0, rep_buf, (uint32_t)(8u + got));
}

static void handle_stat(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    char path[512];
    if (len == 0 || len >= sizeof(path)) {
        send_text(fd, seq, EINVAL, "bad path");
        return;
    }
    memcpy(path, p, len);
    path[len] = '\0';
    struct stat st;
    if (lstat(path, &st) < 0) {
        int e = errno;
        send_text(fd, seq, (uint32_t)e, "lstat %s: %s", path, strerror(e));
        return;
    }
    char link_target[512] = "";
    const char *kind = "other";
    if (S_ISREG(st.st_mode)) kind = "file";
    else if (S_ISDIR(st.st_mode)) kind = "dir";
    else if (S_ISLNK(st.st_mode)) {
        kind = "symlink";
        ssize_t n = readlink(path, link_target, sizeof(link_target) - 1);
        if (n > 0) link_target[n] = '\0';
    }
    send_text(fd, seq, 0, "type=%s mode=%04o size=%llu link=%s",
              kind, (unsigned)(st.st_mode & 07777u), (unsigned long long)st.st_size, link_target);
}

static void handle_revert(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    char path[512];
    if (len == 0 || len >= sizeof(path)) {
        send_text(fd, seq, EINVAL, "bad path");
        return;
    }
    memcpy(path, p, len);
    path[len] = '\0';
    if (strncmp(path, "/redwood/", 9) != 0) {
        send_text(fd, seq, EINVAL, "revert only supports /redwood/ paths");
        return;
    }
    if (g_redwood_lib_needs_overlay && strncmp(path, "/redwood/lib/", 13) == 0) {
        struct stat cur_st;
        if (lstat(path, &cur_st) == 0) {
            send_text(fd, seq, 0, "already pristine baseline %s (read-only)", path);
            return;
        }
    }
    char base[600];
    struct stat st;
    snprintf(base, sizeof(base), "/private/preboot/redwood/%s", path + 9);
    if (lstat(base, &st) < 0) {
        snprintf(base, sizeof(base), "/private/var/redwood-lib-orig/%s",
                 strncmp(path, "/redwood/lib/", 13) == 0 ? path + 13 : path + 9);
    }
    if (lstat(base, &st) < 0) {
        int e = errno;
        send_text(fd, seq, (uint32_t)e, "baseline missing %s: %s", base, strerror(e));
        return;
    }
    (void)unlink(path);
    if (symlink(base, path) < 0) {
        int e = errno;
        send_text(fd, seq, (uint32_t)e, "symlink failed: %s", strerror(e));
        return;
    }
    klog("hotd: reverted %s -> %s\n", path, base);
    send_text(fd, seq, 0, "reverted %s -> %s", path, base);
}

#ifndef HOTD_HOST_TEST
static struct kinfo_proc *fetch_procs(size_t *out_count)
{
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
    size_t sz = 0;
    if (sysctl(mib, 4, NULL, &sz, NULL, 0) < 0 || sz == 0) return NULL;
    sz += sz / 4 + 4096;
    struct kinfo_proc *kp = malloc(sz);
    if (!kp) return NULL;
    if (sysctl(mib, 4, kp, &sz, NULL, 0) < 0) {
        free(kp);
        return NULL;
    }
    *out_count = sz / sizeof(struct kinfo_proc);
    return kp;
}

static void handle_ps(int fd, uint32_t seq)
{
    size_t count = 0;
    struct kinfo_proc *kp = fetch_procs(&count);
    if (!kp) {
        send_text(fd, seq, errno ? (uint32_t)errno : EIO, "sysctl KERN_PROC_ALL failed");
        return;
    }
    size_t used = 0;
    for (size_t i = 0; i < count && used + 128 < HOT_MAX_PAYLOAD; i++) {
        int n = snprintf((char *)rep_buf + used, HOT_MAX_PAYLOAD - used, "%d\t%d\t%.16s\n",
                         (int)kp[i].kp_proc.p_pid, (int)kp[i].kp_eproc.e_ppid, kp[i].kp_proc.p_comm);
        if (n > 0) used += (size_t)n;
    }
    free(kp);
    send_reply(fd, seq, 0, rep_buf, (uint32_t)used);
}

static void handle_respring(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    const char *def = "backboardd SpringBoard WidgetRenderer_Default iconservicesagent";
    char names_buf[1024];
    if (len == 0) {
        strncpy(names_buf, def, sizeof(names_buf) - 1);
        names_buf[sizeof(names_buf) - 1] = '\0';
    } else {
        size_t n = len < sizeof(names_buf) - 1 ? len : sizeof(names_buf) - 1;
        memcpy(names_buf, p, n);
        names_buf[n] = '\0';
    }
    char *targets[32];
    int ntargets = 0;
    char *tok = strtok(names_buf, " \t\r\n,");
    while (tok && ntargets < 32) {
        targets[ntargets++] = tok;
        tok = strtok(NULL, " \t\r\n,");
    }

    size_t count = 0;
    struct kinfo_proc *kp = fetch_procs(&count);
    if (!kp) {
        send_text(fd, seq, EIO, "sysctl KERN_PROC_ALL failed");
        return;
    }
    pid_t self = getpid();
    char out[2048];
    size_t used = 0;
    int killed = 0;
    for (size_t i = 0; i < count; i++) {
        pid_t pid = kp[i].kp_proc.p_pid;
        if (pid <= 1 || pid == self) continue;
        for (int t = 0; t < ntargets; t++) {
            if (strncmp(kp[i].kp_proc.p_comm, targets[t], MAXCOMLEN) == 0) {
                int rc = kill(pid, SIGKILL);
                int n = snprintf(out + used, sizeof(out) - used, "%s[%d]=%s ",
                                 kp[i].kp_proc.p_comm, (int)pid, rc == 0 ? "killed" : strerror(errno));
                if (n > 0 && used + (size_t)n < sizeof(out)) used += (size_t)n;
                if (rc == 0) killed++;
                break;
            }
        }
    }
    free(kp);
    if (used == 0) snprintf(out, sizeof(out), "no matching processes");
    klog("hotd: respring (%d killed): %s\n", killed, out);
    send_reply(fd, seq, 0, out, (uint32_t)strlen(out));
}

static void handle_sysctl(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    char buf[1536];
    if (len == 0 || len >= sizeof(buf)) {
        send_text(fd, seq, EINVAL, "bad sysctl arg");
        return;
    }
    memcpy(buf, p, len);
    buf[len] = '\0';
    char *eq = strchr(buf, '=');
    if (eq) {
        *eq = '\0';
        const char *val = eq + 1;
        if (sysctlbyname(buf, NULL, NULL, (void *)val, strlen(val)) < 0) {
            int e = errno;
            send_text(fd, seq, (uint32_t)e, "sysctl set %s: %s", buf, strerror(e));
            return;
        }
    }
    char out[2048];
    size_t olen = sizeof(out) - 1;
    if (sysctlbyname(buf, out, &olen, NULL, 0) < 0) {
        int e = errno;
        send_text(fd, seq, (uint32_t)e, "sysctl get %s: %s", buf, strerror(e));
        return;
    }
    out[olen] = '\0';
    send_reply(fd, seq, 0, out, (uint32_t)olen);
}
#else
static void handle_ps(int fd, uint32_t seq)
{
    send_text(fd, seq, ENOSYS, "ps disabled in host test");
}
static void handle_respring(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    (void)p; (void)len;
    send_text(fd, seq, ENOSYS, "respring disabled in host test");
}
static void handle_sysctl(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    (void)p; (void)len;
    send_text(fd, seq, ENOSYS, "sysctl disabled in host test");
}
#endif

#define HOTD_RUN_DEFAULT_TIMEOUT_MS 20000ULL
#define HOTD_RUN_EOF_GRACE_MS       500ULL
#define HOTD_RUN_REAP_LIMIT_MS      2000ULL

static void
hotd_kill_pgroup(pid_t pid)
{
    if (pid <= 1) return;
    (void)kill(-pid, SIGKILL);
    (void)kill(pid, SIGKILL);
}

static bool
hotd_reap_child_bounded(pid_t pid, bool already_killed, uint64_t grace_ms,
    uint64_t limit_ms, int *wstat_out)
{
    int wstat = 0;
    uint64_t t0 = hotd_monotonic_ms();
    bool killed = already_killed;
    for (;;) {
        pid_t r = waitpid(pid, &wstat, WNOHANG);
        if (r == pid) {
            if (wstat_out != NULL) *wstat_out = wstat;
            return true;
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            if (wstat_out != NULL) *wstat_out = 0;
            return true;
        }
        uint64_t now = hotd_monotonic_ms();
        uint64_t elapsed = (now >= t0) ? (now - t0) : limit_ms;
        if (!killed && elapsed >= grace_ms) {
            hotd_kill_pgroup(pid);
            killed = true;
        }
        if (elapsed >= limit_ms) {
            hotd_kill_pgroup(pid);
            if (waitpid(pid, &wstat, WNOHANG) == pid) {
                if (wstat_out != NULL) *wstat_out = wstat;
                return true;
            }
            return false;
        }
        usleep(10000);
    }
}

static int32_t
hotd_run_argv_bounded(char *const argv[], uint8_t *out_buf, size_t out_cap,
    size_t *out_used, uint64_t timeout_ms, uint64_t grace_ms, uint64_t reap_limit_ms,
    int *spawn_err_out)
{
    if (out_used != NULL) *out_used = 0u;
    if (spawn_err_out != NULL) *spawn_err_out = 0;
    if (argv == NULL || argv[0] == NULL) {
        if (spawn_err_out != NULL) *spawn_err_out = EINVAL;
        return -EINVAL;
    }

    /* Reap any straggling zombies from an earlier uninterruptible child */
    while (waitpid(-1, NULL, WNOHANG) > 0) {}

    int pfd[2];
    if (pipe(pfd) < 0) {
        int e = errno;
        if (spawn_err_out != NULL) *spawn_err_out = e;
        return -e;
    }
    int fl = fcntl(pfd[0], F_GETFL, 0);
    if (fl >= 0) {
        (void)fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
    }
    (void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addclose(&fa, pfd[0]);
    posix_spawn_file_actions_adddup2(&fa, pfd[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&fa, pfd[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&fa, pfd[1]);

    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    (void)posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
    (void)posix_spawnattr_setpgroup(&attr, 0);

    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], &fa, &attr, argv, environ);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&fa);
    close(pfd[1]);
    if (rc != 0) {
        close(pfd[0]);
        if (spawn_err_out != NULL) *spawn_err_out = rc;
        return -rc;
    }
#ifndef HOTD_HOST_TEST
    /* Ensure spawned child does not inherit PRIO_DARWIN_BG timer coalescing */
    (void)setpriority(PRIO_DARWIN_PROCESS, (id_t)pid, 0);
#endif

    /* Collect up to out_cap output with bounded monotonic timeout & full pgroup teardown */
    size_t used = 0u;
    bool killed = false;
    uint64_t t0_ms = hotd_monotonic_ms();
    for (;;) {
        if (g_stop) {
            hotd_kill_pgroup(pid);
            killed = true;
            break;
        }
        uint64_t now_ms = hotd_monotonic_ms();
        if (now_ms >= t0_ms && (now_ms - t0_ms) >= timeout_ms) {
            hotd_kill_pgroup(pid);
            killed = true;
            break;
        }
        struct pollfd pf = { .fd = pfd[0], .events = POLLIN };
        int pr = poll(&pf, 1, 100);
        if (pr < 0 && errno == EINTR) {
            if (g_stop) {
                hotd_kill_pgroup(pid);
                killed = true;
                break;
            }
            continue;
        }
        if (pr > 0) {
            bool eof = false;
            while (used < out_cap) {
                size_t chunk = (out_cap - used > 16384u) ? 16384u : (out_cap - used);
                ssize_t r = read(pfd[0], out_buf + used, chunk);
                if (r > 0) {
                    used += (size_t)r;
                } else if (r == 0) {
                    eof = true;
                    break;
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    break;
                } else if (errno == EINTR) {
                    continue;
                } else {
                    eof = true;
                    break;
                }
            }
            if (used >= out_cap) {
                /* Cap reached: kill entire pgroup so waitpid never hangs on noisy/long commands */
                hotd_kill_pgroup(pid);
                killed = true;
                break;
            }
            if (eof || (pf.revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
                break;
            }
        }
    }
    close(pfd[0]);
    if (out_used != NULL) *out_used = used;

    int wstat = 0;
    bool reaped = hotd_reap_child_bounded(pid, killed, grace_ms, reap_limit_ms, &wstat);
    if (!reaped) {
        return -SIGKILL;
    }
    if (WIFEXITED(wstat)) {
        return (int32_t)WEXITSTATUS(wstat);
    }
    if (WIFSIGNALED(wstat)) {
        return -(int32_t)WTERMSIG(wstat);
    }
    return -SIGKILL;
}

static void handle_run(int fd, uint32_t seq, const uint8_t *payload, uint32_t len)
{
    if (len == 0 || len > 4096) {
        send_text(fd, seq, EINVAL, "invalid argv payload");
        return;
    }
    static char argbuf[4098];
    memcpy(argbuf, payload, len);
    argbuf[len] = '\0';
    argbuf[len + 1] = '\0';

    char *argv[64];
    int argc = 0;
    size_t pos = 0;
    while (pos < len && argc < 63) {
        if (argbuf[pos] == '\0') { pos++; continue; }
        argv[argc++] = argbuf + pos;
        pos += strlen(argbuf + pos) + 1;
    }
    argv[argc] = NULL;
    if (argc == 0) {
        send_text(fd, seq, EINVAL, "empty argv");
        return;
    }

    size_t out_used = 0u;
    int spawn_err = 0;
    int32_t exit_code = hotd_run_argv_bounded(argv, rep_buf + 4u, 256u * 1024u - 4u,
        &out_used, HOTD_RUN_DEFAULT_TIMEOUT_MS, HOTD_RUN_EOF_GRACE_MS,
        HOTD_RUN_REAP_LIMIT_MS, &spawn_err);
    if (spawn_err != 0) {
        send_text(fd, seq, (uint32_t)spawn_err, "posix_spawn %s failed: %s",
            argv[0], strerror(spawn_err));
        return;
    }
    memcpy(rep_buf, &exit_code, 4);
    send_reply(fd, seq, 0, rep_buf, (uint32_t)(4u + out_used));
}

/* ---- Step 26: Multiplexed non-blocking TCP port-forwarding tunnel (SSH/SFTP over USB-C) ---------- */

struct hot_tunnel {
    int      fd;
    bool     used;
    bool     shut_wr;
    bool     want_shut_wr;
    uint32_t tx_off;
    uint32_t tx_len;
    uint8_t  tx_buf[HOT_TUN_TX_CAP];
};

struct __attribute__((packed)) hot_tun_xfer_rep_hdr {
    uint32_t active_mask;
    uint32_t eof_mask;
    uint32_t rx_count;
    uint32_t reserved;
    uint32_t tx_free[HOT_MAX_TUNNELS];
};
_Static_assert(sizeof(struct hot_tun_xfer_rep_hdr) == 80, "hot_tun_xfer_rep_hdr ABI size");

static struct hot_tunnel g_tunnels[HOT_MAX_TUNNELS];

static void tun_slot_close(uint32_t id)
{
    if (id >= HOT_MAX_TUNNELS) return;
    if (g_tunnels[id].used) {
        if (g_tunnels[id].fd >= 0) {
            close(g_tunnels[id].fd);
        }
        g_tunnels[id].fd = -1;
        g_tunnels[id].used = false;
        g_tunnels[id].shut_wr = false;
        g_tunnels[id].want_shut_wr = false;
        g_tunnels[id].tx_off = 0;
        g_tunnels[id].tx_len = 0;
    }
}

static uint32_t tun_close_all(void)
{
    uint32_t closed = 0;
    for (uint32_t i = 0; i < HOT_MAX_TUNNELS; i++) {
        if (g_tunnels[i].used) {
            tun_slot_close(i);
            closed++;
        }
    }
    return closed;
}

static uint32_t tun_active_count(void)
{
    uint32_t cnt = 0;
    for (uint32_t i = 0; i < HOT_MAX_TUNNELS; i++) {
        if (g_tunnels[i].used) cnt++;
    }
    return cnt;
}

static int tun_set_nonblock_nodelay(int sfd)
{
    int fl = fcntl(sfd, F_GETFL, 0);
    if (fl < 0 || fcntl(sfd, F_SETFL, fl | O_NONBLOCK) < 0) return -1;
    int one = 1;
    (void)setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    (void)setsockopt(sfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    return 0;
}

static bool tun_flush_tx(uint32_t id)
{
    struct hot_tunnel *t = &g_tunnels[id];
    while (t->tx_len > 0) {
        ssize_t w = send(t->fd, t->tx_buf + t->tx_off, t->tx_len, MSG_DONTWAIT);
        if (w > 0) {
            t->tx_off += (uint32_t)w;
            t->tx_len -= (uint32_t)w;
            if (t->tx_len == 0) t->tx_off = 0;
        } else if (w < 0 && (errno == EINTR)) {
            continue;
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            return false;
        }
    }
    if (t->tx_len == 0 && t->want_shut_wr && !t->shut_wr) {
        (void)shutdown(t->fd, SHUT_WR);
        t->shut_wr = true;
    }
    return true;
}

static bool tun_queue_tx(uint32_t id, const uint8_t *data, uint32_t len, bool eof)
{
    struct hot_tunnel *t = &g_tunnels[id];
    if (!t->used || t->shut_wr) return false;

    /* Fast path: write directly when nothing is queued */
    uint32_t off = 0;
    if (t->tx_len == 0 && len > 0) {
        while (off < len) {
            ssize_t w = send(t->fd, data + off, len - off, MSG_DONTWAIT);
            if (w > 0) {
                off += (uint32_t)w;
            } else if (w < 0 && errno == EINTR) {
                continue;
            } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            } else {
                return false;
            }
        }
    }
    uint32_t rem = len - off;
    if (rem > 0) {
        if (t->tx_off > 0) {
            if (t->tx_len > 0) {
                memmove(t->tx_buf, t->tx_buf + t->tx_off, t->tx_len);
            }
            t->tx_off = 0;
        }
        if (rem > HOT_TUN_TX_CAP - t->tx_len) {
            return false; /* Host violated flow control credit */
        }
        memcpy(t->tx_buf + t->tx_len, data + off, rem);
        t->tx_len += rem;
    }
    if (eof) {
        t->want_shut_wr = true;
        if (t->tx_len == 0 && !t->shut_wr) {
            (void)shutdown(t->fd, SHUT_WR);
            t->shut_wr = true;
        }
    }
    return true;
}

static void handle_tun_open(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    if (len < 4u) {
        send_text(fd, seq, EINVAL, "tun_open too short");
        return;
    }
    uint16_t port = 0, flags = 0;
    memcpy(&port, p, 2);
    memcpy(&flags, p + 2, 2);
    (void)flags;
    if (port == 0) {
        send_text(fd, seq, EINVAL, "tun_open port=0");
        return;
    }

    char host[64] = "127.0.0.1";
    if (len > 4u) {
        size_t hlen = len - 4u;
        if (hlen >= sizeof(host)) hlen = sizeof(host) - 1u;
        memcpy(host, p + 4, hlen);
        host[hlen] = '\0';
        host[strnlen(host, sizeof(host) - 1u)] = '\0';
        if (host[0] == '\0' || strcmp(host, "localhost") == 0) {
            strcpy(host, "127.0.0.1");
        }
    }

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &sin.sin_addr) != 1) {
        send_text(fd, seq, EINVAL, "tun_open bad ipv4: %s", host);
        return;
    }

    uint32_t slot = HOT_MAX_TUNNELS;
    for (uint32_t i = 0; i < HOT_MAX_TUNNELS; i++) {
        if (!g_tunnels[i].used) {
            slot = i;
            break;
        }
    }
    if (slot >= HOT_MAX_TUNNELS) {
        send_text(fd, seq, EMFILE, "max %u tunnels reached", HOT_MAX_TUNNELS);
        return;
    }

    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) {
        int e = errno;
        send_text(fd, seq, (uint32_t)e, "socket: %s", strerror(e));
        return;
    }
    if (tun_set_nonblock_nodelay(sfd) < 0) {
        int e = errno;
        close(sfd);
        send_text(fd, seq, (uint32_t)e, "fcntl: %s", strerror(e));
        return;
    }

    int rc = connect(sfd, (struct sockaddr *)&sin, sizeof(sin));
    if (rc < 0 && errno != EINPROGRESS) {
        int e = errno;
        close(sfd);
        send_text(fd, seq, (uint32_t)e, "connect %s:%u: %s", host, (unsigned)port, strerror(e));
        return;
    }
    if (rc < 0) {
        int waited = 0;
        bool connected = false;
        while (waited < 3000 && !g_stop) {
            struct pollfd pf = { .fd = sfd, .events = POLLOUT };
            int pr = poll(&pf, 1, 50);
            if (pr < 0) {
                if (errno == EINTR) continue;
                int e = errno;
                close(sfd);
                send_text(fd, seq, (uint32_t)e, "connect poll: %s", strerror(e));
                return;
            }
            if (pr > 0) {
                int soerr = 0;
                socklen_t slen = sizeof(soerr);
                if (getsockopt(sfd, SOL_SOCKET, SO_ERROR, &soerr, &slen) < 0) soerr = errno;
                if (soerr != 0) {
                    close(sfd);
                    send_text(fd, seq, (uint32_t)soerr, "connect %s:%u: %s",
                              host, (unsigned)port, strerror(soerr));
                    return;
                }
                connected = true;
                break;
            }
            waited += 50;
        }
        if (!connected) {
            close(sfd);
            send_text(fd, seq, ETIMEDOUT, "connect %s:%u timed out", host, (unsigned)port);
            return;
        }
    }

    g_tunnels[slot].fd = sfd;
    g_tunnels[slot].used = true;
    g_tunnels[slot].shut_wr = false;
    g_tunnels[slot].want_shut_wr = false;
    g_tunnels[slot].tx_off = 0;
    g_tunnels[slot].tx_len = 0;

    uint32_t rep[2] = { slot, HOT_TUN_TX_CAP };
    send_reply(fd, seq, 0, rep, sizeof(rep));
}

static void handle_tun_close(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    if (len < 4u) {
        send_text(fd, seq, EINVAL, "tun_close too short");
        return;
    }
    uint32_t id = 0, flags = 0;
    memcpy(&id, p, 4);
    if (len >= 8u) memcpy(&flags, p + 4, 4);
    if (id >= HOT_MAX_TUNNELS) {
        send_text(fd, seq, EINVAL, "bad tun_id %u", id);
        return;
    }
    if (g_tunnels[id].used) {
        if (flags & HOT_TUN_CLOSE_SHUT_WR) {
            g_tunnels[id].want_shut_wr = true;
            if (!tun_flush_tx(id)) tun_slot_close(id);
        } else {
            tun_slot_close(id);
        }
    }
    send_reply(fd, seq, 0, &id, sizeof(id));
}

static void handle_tun_xfer(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    if (len < 12u) {
        send_text(fd, seq, EINVAL, "tun_xfer too short");
        return;
    }
    uint32_t wait_ms = 0, max_rx = 0, tx_count = 0;
    memcpy(&wait_ms, p, 4);
    memcpy(&max_rx, p + 4, 4);
    memcpy(&tx_count, p + 8, 4);
    wait_ms = hotd_clamp_tun_wait_ms(wait_ms);
    uint32_t max_payload_rx = HOT_MAX_PAYLOAD - (uint32_t)sizeof(struct hot_tun_xfer_rep_hdr) - 256u;
    if (max_rx > max_payload_rx) max_rx = max_payload_rx;

    uint32_t eof_mask = 0;
    size_t pos = 12u;
    for (uint32_t i = 0; i < tx_count; i++) {
        if (pos + 12u > len) {
            send_text(fd, seq, EINVAL, "tun_xfer truncated tx header");
            return;
        }
        uint32_t tid = 0, tflags = 0, dlen = 0;
        memcpy(&tid, p + pos, 4);
        memcpy(&tflags, p + pos + 4, 4);
        memcpy(&dlen, p + pos + 8, 4);
        pos += 12u;
        if (dlen > len - pos) {
            send_text(fd, seq, EINVAL, "tun_xfer truncated tx data");
            return;
        }
        if (tid < HOT_MAX_TUNNELS && g_tunnels[tid].used) {
            bool want_eof = (tflags & HOT_TUN_TX_FLAG_EOF) != 0;
            if (!tun_queue_tx(tid, p + pos, dlen, want_eof)) {
                eof_mask |= (1u << tid);
                tun_slot_close(tid);
            }
        } else if (tid < HOT_MAX_TUNNELS) {
            eof_mask |= (1u << tid);
        }
        pos += dlen;
    }

    /* Flush pending TX and collect active sockets for poll() */
    struct pollfd pfds[HOT_MAX_TUNNELS];
    uint32_t pids[HOT_MAX_TUNNELS];
    nfds_t nfds = 0;
    for (uint32_t i = 0; i < HOT_MAX_TUNNELS; i++) {
        if (!g_tunnels[i].used) continue;
        if (g_tunnels[i].tx_len > 0 && !tun_flush_tx(i)) {
            eof_mask |= (1u << i);
            tun_slot_close(i);
            continue;
        }
        pfds[nfds].fd = g_tunnels[i].fd;
        pfds[nfds].events = POLLIN | (g_tunnels[i].tx_len > 0 ? POLLOUT : 0);
        pfds[nfds].revents = 0;
        pids[nfds] = i;
        nfds++;
    }

    int pr = 0;
    if (nfds > 0) {
        pr = poll(pfds, nfds, 0);
        if (pr == 0 && wait_ms > 0 && !g_stop && eof_mask == 0) {
            pr = poll(pfds, nfds, (int)wait_ms);
        }
    } else if (wait_ms > 0 && !g_stop && eof_mask == 0) {
        (void)poll(NULL, 0, (int)wait_ms);
    }

    size_t out_pos = sizeof(struct hot_tun_xfer_rep_hdr);
    uint32_t rx_count = 0;
    uint32_t rx_budget = max_rx;
    uint32_t per_tun_cap = (nfds > 1u) ? 65536u : rx_budget;
    if (per_tun_cap < 4096u) per_tun_cap = rx_budget;

    if (pr > 0) {
        for (nfds_t k = 0; k < nfds; k++) {
            uint32_t id = pids[k];
            if (!g_tunnels[id].used) continue;
            short rev = pfds[k].revents;
            if ((rev & POLLOUT) && g_tunnels[id].tx_len > 0) {
                if (!tun_flush_tx(id)) {
                    eof_mask |= (1u << id);
                    tun_slot_close(id);
                    continue;
                }
            }
            if ((rev & (POLLIN | POLLHUP | POLLERR)) && rx_budget > 8u && out_pos + 8u < HOT_MAX_PAYLOAD) {
                uint32_t want = rx_budget;
                if (want > per_tun_cap) want = per_tun_cap;
                uint32_t room = (uint32_t)(HOT_MAX_PAYLOAD - out_pos - 8u);
                if (want > room) want = room;
                ssize_t r = recv(g_tunnels[id].fd, rep_buf + out_pos + 8u, want, MSG_DONTWAIT);
                if (r > 0) {
                    uint32_t rlen = (uint32_t)r;
                    memcpy(rep_buf + out_pos, &id, 4);
                    memcpy(rep_buf + out_pos + 4, &rlen, 4);
                    out_pos += 8u + rlen;
                    rx_budget -= rlen;
                    rx_count++;
                } else if (r == 0) {
                    eof_mask |= (1u << id);
                    tun_slot_close(id);
                } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    eof_mask |= (1u << id);
                    tun_slot_close(id);
                }
            } else if ((rev & (POLLERR | POLLNVAL)) != 0) {
                eof_mask |= (1u << id);
                tun_slot_close(id);
            }
        }
    }

    struct hot_tun_xfer_rep_hdr rhdr;
    memset(&rhdr, 0, sizeof(rhdr));
    rhdr.eof_mask = eof_mask;
    rhdr.rx_count = rx_count;
    for (uint32_t i = 0; i < HOT_MAX_TUNNELS; i++) {
        if (g_tunnels[i].used) {
            rhdr.active_mask |= (1u << i);
            rhdr.tx_free[i] = g_tunnels[i].shut_wr ? 0u : (HOT_TUN_TX_CAP - g_tunnels[i].tx_len);
        }
    }
    memcpy(rep_buf, &rhdr, sizeof(rhdr));
    send_reply(fd, seq, 0, rep_buf, (uint32_t)out_pos);
}

static void handle_tun_reset(int fd, uint32_t seq)
{
    uint32_t closed = tun_close_all();
    send_text(fd, seq, 0, "reset closed=%u", closed);
}

struct hotd_copy_stats {
    uint32_t copied_files;
    uint32_t skipped_files;
    uint64_t copied_bytes;
};

static int copy_tree_hot_incremental(const char *src_dir, const char *dst_dir,
                                     struct hotd_copy_stats *stats_out)
{
    mkdir(dst_dir, 0755);
    DIR *d = opendir(src_dir);
    if (!d) return -1;
    struct dirent *de;
    uint8_t *buf = malloc(262144);
    if (!buf) { closedir(d); return -1; }
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sp[512], dp[512];
        int sn = snprintf(sp, sizeof(sp), "%s/%s", src_dir, de->d_name);
        int dn = snprintf(dp, sizeof(dp), "%s/%s", dst_dir, de->d_name);
        if (sn <= 0 || (size_t)sn >= sizeof(sp) || dn <= 0 || (size_t)dn >= sizeof(dp)) continue;
        struct stat st;
        if (lstat(sp, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (copy_tree_hot_incremental(sp, dp, stats_out) != 0) { free(buf); closedir(d); return -1; }
        } else if (S_ISLNK(st.st_mode)) {
            char lnk[512] = {0};
            ssize_t n = readlink(sp, lnk, sizeof(lnk) - 1);
            if (n > 0) {
                unlink(dp);
                if (symlink(lnk, dp) < 0) { /* best-effort symlink mirror */ }
            }
        } else if (S_ISREG(st.st_mode)) {
            struct stat dst_st;
            if (lstat(dp, &dst_st) == 0 && S_ISREG(dst_st.st_mode) &&
                dst_st.st_size == st.st_size &&
                dst_st.st_mtime == st.st_mtime &&
                (dst_st.st_mode & 0777) == (st.st_mode & 0777)) {
                if (stats_out) stats_out->skipped_files++;
                continue;
            }
            int rfd = open(sp, O_RDONLY);
            int wfd = open(dp, O_WRONLY | O_CREAT | O_TRUNC, st.st_mode & 0777);
            if (rfd < 0 || wfd < 0) {
                if (rfd >= 0) close(rfd);
                if (wfd >= 0) close(wfd);
                free(buf); closedir(d); return -1;
            }
            ssize_t r;
            bool ok = true;
            uint64_t written_total = 0ULL;
            while ((r = read(rfd, buf, 262144)) > 0) {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = write(wfd, buf + off, (size_t)(r - off));
                    if (w < 0 && errno == EINTR) continue;
                    if (w <= 0) { ok = false; break; }
                    off += w;
                    written_total += (uint64_t)w;
                }
                if (!ok) break;
            }
            if (r < 0) ok = false;
            (void)fchmod(wfd, st.st_mode & 0777);
            close(rfd);
            close(wfd);
            if (!ok) {
                (void)unlink(dp);
                free(buf); closedir(d); return -1;
            }
            struct timespec ts[2];
            ts[0].tv_sec = st.st_mtime;
            ts[0].tv_nsec = 0;
            ts[1].tv_sec = st.st_mtime;
            ts[1].tv_nsec = 0;
            (void)utimensat(AT_FDCWD, dp, ts, 0);
            if (stats_out) {
                stats_out->copied_files++;
                stats_out->copied_bytes += written_total;
            }
        }
    }
    free(buf);
    closedir(d);
    return 0;
}

#ifndef HOTD_HOST_TEST
static void mirror_symlinks_hot(const char *src_dir, const char *dst_dir)
{
    mkdir(dst_dir, 0755);
    DIR *d = opendir(src_dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sp[512], dp[512];
        snprintf(sp, sizeof(sp), "%s/%s", src_dir, de->d_name);
        snprintf(dp, sizeof(dp), "%s/%s", dst_dir, de->d_name);
        struct stat st;
        if (lstat(sp, &st) == 0 && S_ISDIR(st.st_mode)) {
            mirror_symlinks_hot(sp, dp);
        } else {
            unlink(dp);
            symlink(sp, dp);
        }
    }
    closedir(d);
}

static bool ensure_writable_redwood_lib_materialize(void)
{
    int tfd = open("/redwood/lib/.hot_probe", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (tfd >= 0) {
        close(tfd);
        unlink("/redwood/lib/.hot_probe");
        g_redwood_lib_needs_overlay = false;
        return true;
    }
    if (errno != EROFS) return false;
    struct stat pre_st;
    const char *backing = "/private/var/redwood-lib-orig";
    struct hotd_copy_stats cstats;
    memset(&cstats, 0, sizeof(cstats));
    if (lstat("/private/preboot/redwood/lib", &pre_st) == 0 && S_ISDIR(pre_st.st_mode)) {
        backing = "/private/preboot/redwood/lib";
    } else {
        if (copy_tree_hot_incremental("/redwood/lib", backing, &cstats) != 0) return false;
    }
    if (mount("ramfs", "/redwood/lib", 0, NULL) != 0) return false;
    mirror_symlinks_hot(backing, "/redwood/lib");
    g_redwood_lib_needs_overlay = false;
    klog("hotd: mounted writable ramfs overlay on /redwood/lib (src=%s copied=%u skipped=%u bytes=%llu)\n",
         backing, cstats.copied_files, cstats.skipped_files,
         (unsigned long long)cstats.copied_bytes);
    return true;
}

static void ensure_writable_redwood_lib(void)
{
    /* Wave 29: Do NOT copy 38 MiB /redwood/lib to HFS+ on every cold boot (~20.1s stall &
     * heavy boot CPU/UFS contention). Arm lazy on-demand ramfs overlay materialized on the
     * first OP_PUT_BEGIN write targeting /redwood/lib/. */
    int tfd = open("/redwood/lib/.hot_probe", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (tfd >= 0) {
        close(tfd);
        unlink("/redwood/lib/.hot_probe");
        g_redwood_lib_needs_overlay = false;
        return;
    }
    if (errno == EROFS) {
        g_redwood_lib_needs_overlay = true;
        klog("hotd: /redwood/lib read-only -> lazy ramfs overlay armed (0B boot copy)\n");
    }
}

struct redwood_swift_clock_patch {
    uint64_t slot_a_address;
    uint64_t slot_b_address;
    uint64_t hz_applied;
    uint32_t status;
    uint32_t reserved;
};
_Static_assert(sizeof(struct redwood_swift_clock_patch) == 32, "redwood_swift_clock_patch ABI size");
#define REDWOOD_AUDIO_PATCH_SWIFT_CLOCK _IOWR('r', 3, struct redwood_swift_clock_patch)

static bool build_expected_swift_patch(uint32_t out[9], uint32_t numer, uint32_t denom)
{
    if (numer == 0 || denom == 0 || denom >= numer) return false;
    unsigned s = 0;
    uint64_t rem = (uint64_t)denom;
    while ((rem << 1) < (uint64_t)numer && s < 63u) {
        rem <<= 1;
        s++;
    }
    if ((rem << 1) < (uint64_t)numer) return false;
    uint64_t hi_num = rem << 32;
    uint64_t q_hi = hi_num / (uint64_t)numer;
    uint64_t r_hi = hi_num % (uint64_t)numer;
    uint64_t lo_num = r_hi << 32;
    uint64_t q_lo = lo_num / (uint64_t)numer;
    uint64_t r_lo = lo_num % (uint64_t)numer;
    uint64_t magic = (q_hi << 32) | q_lo;
    if (r_lo != 0) {
        if (magic == ~0ULL) return false;
        magic++;
    }
    out[0] = 0xd2800009u | ((uint32_t)(magic & 0xffffu) << 5);
    out[1] = 0xf2a00009u | ((uint32_t)((magic >> 16) & 0xffffu) << 5);
    out[2] = 0xf2c00009u | ((uint32_t)((magic >> 32) & 0xffffu) << 5);
    out[3] = 0xf2e00009u | ((uint32_t)((magic >> 48) & 0xffffu) << 5);
    out[4] = 0x9bc97d09u;
    out[5] = 0xd340fd35u | ((s & 63u) << 16);
    out[6] = 0xd503201fu;
    out[7] = 0xd503201fu;
    out[8] = 0xd503201fu;
    return true;
}

/*
 * Patch libswift_Concurrency.dylib's hardcoded 24 MHz (ns * 3 / 125) deadline-to-Mach-tick
 * conversion slots in the dyld shared cache to the board's real hardware timebase (19.2 MHz on
 * SM8750) via /dev/redwood-audio, then mlock() the single 16 KiB page so memory pressure never
 * evicts the patched page back to the unpatched on-disk shared cache. Runs once at hotd startup
 * independently of USB attachment.
 */
static int patch_swift_concurrency_timebase(void)
{
    static const uint32_t k_slot_a[9] = {
        0xd297cee9u, 0xf2a353e9u, 0xf2dba5e9u, 0xf2e0c489u,
        0x9bc97d09u, 0xcb090108u, 0x8b480528u, 0xd346fd08u, 0x8b080515u,
    };
    static const uint32_t k_slot_b[9] = {
        0x8b080508u, 0xd297cee9u, 0xf2a353e9u, 0xf2dba5e9u,
        0xf2e0c489u, 0x9bc97d09u, 0xcb090108u, 0x8b480528u, 0xd346fd15u,
    };
    static void *s_swift_handle = NULL;

    mach_timebase_info_data_t tb = { 0, 0 };
    if (mach_timebase_info(&tb) != KERN_SUCCESS || tb.numer == 0 || tb.denom == 0) {
        klog("hotd: swift-clock: mach_timebase_info failed\n");
        return -1;
    }
    if (tb.numer == 125u && tb.denom == 3u) {
        return 1;
    }
    uint32_t expected[9];
    if (!build_expected_swift_patch(expected, tb.numer, tb.denom)) {
        klog("hotd: swift-clock: unsupported timebase %u/%u\n", tb.numer, tb.denom);
        return -1;
    }

    if (!s_swift_handle) {
        s_swift_handle = dlopen("/usr/lib/swift/libswift_Concurrency.dylib", RTLD_LAZY);
    }
    void *sym = dlsym(s_swift_handle ? s_swift_handle : RTLD_DEFAULT, "swift_task_enqueueGlobal");
    Dl_info dli;
    if (!sym || !dladdr(sym, &dli) || !dli.dli_fbase) {
        klog("hotd: swift-clock: libswift_Concurrency symbol lookup failed\n");
        return -1;
    }
    const struct mach_header_64 *mh = (const struct mach_header_64 *)dli.dli_fbase;
    if (mh->magic != MH_MAGIC_64) {
        klog("hotd: swift-clock: unexpected mach header 0x%x\n", mh->magic);
        return -1;
    }

    uintptr_t text_addr = 0;
    size_t text_size = 0;
    const uint8_t *cmdp = (const uint8_t *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cmdp;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)cmdp;
            if (strcmp(seg->segname, "__TEXT") == 0) {
                uintptr_t slide = (uintptr_t)mh - (uintptr_t)seg->vmaddr;
                const struct section_64 *sec = (const struct section_64 *)(seg + 1);
                for (uint32_t j = 0; j < seg->nsects; j++) {
                    if (strcmp(sec[j].sectname, "__text") == 0) {
                        text_addr = (uintptr_t)sec[j].addr + slide;
                        text_size = (size_t)sec[j].size;
                    }
                }
            }
        }
        cmdp += lc->cmdsize;
    }
    if (!text_addr || text_size < sizeof(k_slot_a)) {
        klog("hotd: swift-clock: __TEXT,__text not found\n");
        return -1;
    }

    const uint32_t *insns = (const uint32_t *)text_addr;
    size_t n = text_size / sizeof(uint32_t);
    uintptr_t slot_a = 0, slot_b = 0;
    unsigned hits_a = 0, hits_b = 0;
    for (size_t i = 0; i + 9u <= n; i++) {
        if (insns[i] == k_slot_a[0] && memcmp(&insns[i], k_slot_a, sizeof(k_slot_a)) == 0) {
            slot_a = (uintptr_t)&insns[i];
            hits_a++;
        } else if (insns[i] == k_slot_b[0] && memcmp(&insns[i], k_slot_b, sizeof(k_slot_b)) == 0) {
            slot_b = (uintptr_t)&insns[i];
            hits_b++;
        }
    }
    if (hits_a == 0 && hits_b == 0) {
        /* Handle hotd restart after page was already patched in-place: locate patched pair to re-mlock */
        for (size_t i = 0; i + 61u <= n; i++) {
            if (insns[i] == expected[0] &&
                memcmp(&insns[i], expected, sizeof(expected)) == 0 &&
                memcmp(&insns[i + 52u], expected, sizeof(expected)) == 0) {
                slot_a = (uintptr_t)&insns[i];
                slot_b = (uintptr_t)&insns[i + 52u];
                hits_a = 1;
                hits_b = 1;
                break;
            }
        }
    }
    if (hits_a != 1 || hits_b != 1 || !slot_a || !slot_b) {
        klog("hotd: swift-clock: signature scan failed (hits_a=%u hits_b=%u)\n", hits_a, hits_b);
        return -1;
    }

    int afd = open("/dev/redwood-audio", O_RDWR);
    if (afd < 0) {
        klog("hotd: swift-clock: open /dev/redwood-audio failed: %s\n", strerror(errno));
        return -1;
    }
    struct redwood_swift_clock_patch req;
    memset(&req, 0, sizeof(req));
    req.slot_a_address = (uint64_t)slot_a;
    req.slot_b_address = (uint64_t)slot_b;
    int rc = ioctl(afd, REDWOOD_AUDIO_PATCH_SWIFT_CLOCK, &req);
    int saved_err = errno;
    close(afd);
    if (rc != 0) {
        klog("hotd: swift-clock: ioctl failed: %s\n", strerror(saved_err));
        return -1;
    }

    uintptr_t page_start = slot_a & ~(uintptr_t)0x3fffu;
    int mrc = mlock((const void *)page_start, 16384u);
    klog("hotd: swift-clock: status=%u hz=%llu a=0x%llx b=0x%llx mlock=%d(%s)\n",
         req.status, (unsigned long long)req.hz_applied,
         (unsigned long long)slot_a, (unsigned long long)slot_b,
         mrc, mrc == 0 ? "ok" : strerror(errno));
    return (int)req.status;
}

#define REDWOOD_CLK_KIND_DOUBLE_HZ      1u
#define REDWOOD_CLK_KIND_DOUBLE_INV_HZ  2u
#define REDWOOD_CLK_KIND_DOUBLE_NS_TICK 3u
#define REDWOOD_CLK_KIND_INSN_TO_NS     4u
#define REDWOOD_CLK_KIND_INSN_FROM_NS   5u

struct redwood_audio_clock_site {
    uint64_t addr_a;
    uint64_t addr_b;
    uint64_t addr_c;
    uint32_t kind;
    uint32_t status;
};
_Static_assert(sizeof(struct redwood_audio_clock_site) == 32, "redwood_audio_clock_site ABI size");
#define REDWOOD_AUDIO_PATCH_CLOCK_SITE _IOWR('r', 4, struct redwood_audio_clock_site)

static bool clk_has_adrp_ldr_ref(const uint32_t *ins, size_t n, uintptr_t text_start, uintptr_t target)
{
    for (size_t k = 0; k + 1u < n; k++) {
        uint32_t a = ins[k], b = ins[k + 1u];
        if ((a & 0x9f000000u) == 0x90000000u && (b & 0xffc00000u) == 0xfd400000u &&
            ((b >> 5) & 31u) == (a & 31u)) {
            int64_t pg = (int64_t)(((a >> 5) & 0x7ffffu) << 2 | ((a >> 29) & 3u));
            if (pg & (1 << 20)) pg -= (1 << 21);
            uintptr_t pc = text_start + k * 4u;
            uintptr_t addr = (pc & ~(uintptr_t)0xfffu) + (uint64_t)(pg << 12) + ((b >> 10) & 0xfffu) * 8u;
            if (addr == target) return true;
        }
    }
    return false;
}

static bool clk_is_umulh(uint32_t w) { return (w & 0xffe0fc00u) == 0x9bc07c00u; }
static bool clk_is_mul(uint32_t w)   { return (w & 0xffe0fc00u) == 0x9b007c00u; }
static bool clk_is_bl(uint32_t w)    { return (w & 0xfc000000u) == 0x94000000u; }
static bool clk_is_udiv(uint32_t w)  { return (w & 0x7fe0fc00u) == 0x1ac00800u; }

/*
 * Patch hardcoded Apple 24 MHz (125/3) audio & haptics timebase constants and inlined
 * HostTime <-> Nanos ARM64 instruction pairs across iOS 26 audio/haptics frameworks
 * (CoreAudio, AudioToolbox, AudioToolboxCore, CoreHaptics, AVFAudio, caulk, AudioDSPGraph,
 * AudioSession, AudioSessionServer, libAudioToolboxUtility, VirtualAudio) so CoreHaptics /
 * AVHapticServer / AudioSessionClock / AVAudioTime all agree with SM8750's 19.2 MHz clock
 * instead of jumping -0.2x*uptime and stalling video recording.
 */
static bool patch_audio_haptic_timebase(const char *phase)
{
    static const char *const k_libs[] = {
        "/System/Library/Frameworks/CoreAudio.framework/CoreAudio",
        "/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox",
        "/System/Library/PrivateFrameworks/AudioToolboxCore.framework/AudioToolboxCore",
        "/System/Library/Frameworks/CoreHaptics.framework/CoreHaptics",
        "/System/Library/Frameworks/AVFAudio.framework/AVFAudio",
        "/System/Library/PrivateFrameworks/caulk.framework/caulk",
        "/usr/lib/libAudioToolboxUtility.dylib",
        "/System/Library/PrivateFrameworks/AudioSession.framework/AudioSession",
        "/System/Library/PrivateFrameworks/AudioSessionServer.framework/AudioSessionServer",
        "/System/Library/PrivateFrameworks/AudioDSPGraph.framework/AudioDSPGraph",
        "/Library/Audio/Plug-Ins/HAL/VirtualAudio.plugin/VirtualAudio",
        "/System/Library/Frameworks/AudioToolbox.framework/libEmbeddedSystemAUs.dylib",
        "/System/Library/Frameworks/AudioToolbox.framework/libAudioDSP.dylib",
        "/System/Library/PrivateFrameworks/VoiceProcessor.framework/VoiceProcessor",
        "/usr/lib/libAudioDSPCore.dylib",
    };
    const size_t n_libs = sizeof(k_libs) / sizeof(k_libs[0]);
    mach_timebase_info_data_t tb = { 0, 0 };

    if (mach_timebase_info(&tb) != KERN_SUCCESS || tb.numer == 0 || tb.denom == 0) {
        return false;
    }
    if (tb.numer == 125u && tb.denom == 3u) {
        return true;
    }
    if (tb.numer > 65535u || tb.denom > 65535u) {
        klog("hotd: audio-clock: unsupported timebase %u/%u\n", tb.numer, tb.denom);
        return false;
    }

    int afd = open("/dev/redwood-audio", O_RDWR);
    if (afd < 0) {
        klog("hotd: audio-clock: open /dev/redwood-audio failed: %s\n", strerror(errno));
        return false;
    }

    for (size_t i = 0; i < n_libs; i++) {
        (void)dlopen(k_libs[i], RTLD_LAZY | RTLD_LOCAL);
    }

    unsigned libs_hit = 0;
    unsigned c_ok = 0, c_alr = 0, c_err = 0;
    unsigned t_ok = 0, t_alr = 0, t_err = 0;
    unsigned f_ok = 0, f_alr = 0, f_err = 0;
    uint32_t img_cnt = _dyld_image_count();

    for (uint32_t idx = 0; idx < img_cnt; idx++) {
        const char *nm = _dyld_get_image_name(idx);
        if (!nm) continue;
        bool want = false;
        bool is_audio_session = false;
        for (size_t j = 0; j < n_libs; j++) {
            if (strcmp(nm, k_libs[j]) == 0) {
                want = true;
                is_audio_session = (strstr(nm, "/AudioSession") != NULL);
                break;
            }
        }
        if (!want) continue;

        const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(idx);
        if (!mh || mh->magic != MH_MAGIC_64) continue;
        intptr_t slide = _dyld_get_image_vmaddr_slide(idx);
        libs_hit++;

        uintptr_t text_start = 0;
        size_t text_size = 0;
        const uint8_t *cmdp = (const uint8_t *)(mh + 1);
        for (uint32_t c = 0; c < mh->ncmds; c++) {
            const struct load_command *lc = (const struct load_command *)cmdp;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                const struct section_64 *secs = (const struct section_64 *)(seg + 1);
                for (uint32_t s = 0; s < seg->nsects; s++) {
                    if (strcmp(secs[s].sectname, "__text") == 0 && strcmp(seg->segname, "__TEXT") == 0) {
                        text_start = (uintptr_t)secs[s].addr + (uintptr_t)slide;
                        text_size = (size_t)secs[s].size;
                    }
                }
            }
            cmdp += lc->cmdsize;
        }
        if (!text_start || text_size < 32u) continue;

        const uint32_t *ins = (const uint32_t *)text_start;
        size_t n_ins = text_size / sizeof(uint32_t);

        /* Pass 1: __TEXT.__const / __literal8 24 MHz double constants referenced by __text */
        cmdp = (const uint8_t *)(mh + 1);
        for (uint32_t c = 0; c < mh->ncmds; c++) {
            const struct load_command *lc = (const struct load_command *)cmdp;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                const struct section_64 *secs = (const struct section_64 *)(seg + 1);
                for (uint32_t s = 0; s < seg->nsects; s++) {
                    if (!strstr(secs[s].sectname, "const") && !strstr(secs[s].sectname, "literal")) continue;
                    uintptr_t s_start = (uintptr_t)secs[s].addr + (uintptr_t)slide;
                    size_t s_size = (size_t)secs[s].size;
                    if (s_size < 8u || s_size > 32u * 1024u * 1024u) continue;
                    const uint64_t *q = (const uint64_t *)((s_start + 7u) & ~(uintptr_t)7u);
                    size_t nq = (s_start + s_size - (uintptr_t)q) / 8u;
                    for (size_t k = 0; k < nq; k++) {
                        uint64_t v = q[k];
                        uint32_t kind = 0;
                        if (v == 0x4176e36000000000ULL) {
                            kind = REDWOOD_CLK_KIND_DOUBLE_HZ;
                        } else if (v == 0x3e665e9f80f29212ULL) {
                            kind = REDWOOD_CLK_KIND_DOUBLE_INV_HZ;
                        } else if (is_audio_session &&
                                   (v == 0x4044d55555555555ULL || v == 0x4044d55555555556ULL)) {
                            kind = REDWOOD_CLK_KIND_DOUBLE_NS_TICK;
                        }
                        if (kind == 0) continue;
                        uintptr_t ca = (uintptr_t)&q[k];
                        if (!clk_has_adrp_ldr_ref(ins, n_ins, text_start, ca)) continue;
                        struct redwood_audio_clock_site req;
                        memset(&req, 0, sizeof(req));
                        req.addr_a = (uint64_t)ca;
                        req.kind = kind;
                        if (ioctl(afd, REDWOOD_AUDIO_PATCH_CLOCK_SITE, &req) == 0) {
                            if (req.status == 0u) c_ok++;
                            else c_alr++;
                        } else {
                            c_err++;
                        }
                    }
                }
            }
            cmdp += lc->cmdsize;
        }

        /* Pass 2: __TEXT.__text 125/3 HostTime <-> Nanos instruction sequences */
        for (size_t k = 0; k + 8u < n_ins; k++) {
            uint32_t wa = ins[k];
            if ((wa & 0xffffffe0u) == 0x52800fa0u) {
                uint32_t r = wa & 31u;
                int pos_b = -1;
                bool has_umulh = false, has_mul = false, has_div = false;
                for (int d = 1; d <= 6 && k + (size_t)d < n_ins; d++) {
                    uint32_t u = ins[k + (size_t)d];
                    if ((u & 0xffffffe0u) == 0x52800060u && pos_b < 0) pos_b = d;
                    if (clk_is_umulh(u) && ((((u >> 16) & 31u) == r) || (((u >> 5) & 31u) == r))) has_umulh = true;
                    if (clk_is_mul(u) && ((((u >> 16) & 31u) == r) || (((u >> 5) & 31u) == r))) has_mul = true;
                }
                if (pos_b > 0) {
                    for (int d = pos_b + 1; d <= pos_b + 8 && k + (size_t)d < n_ins; d++) {
                        uint32_t u = ins[k + (size_t)d];
                        if (clk_is_umulh(u) && ((((u >> 16) & 31u) == r) || (((u >> 5) & 31u) == r))) has_umulh = true;
                        if (clk_is_mul(u) && ((((u >> 16) & 31u) == r) || (((u >> 5) & 31u) == r))) has_mul = true;
                        if (clk_is_bl(u) || clk_is_udiv(u)) {
                            has_div = true;
                        }
                    }
                }
                if (pos_b > 0 && has_umulh && has_mul && has_div) {
                    struct redwood_audio_clock_site req;
                    memset(&req, 0, sizeof(req));
                    req.addr_a = (uint64_t)(text_start + k * 4u);
                    req.addr_b = (uint64_t)(text_start + (k + (size_t)pos_b) * 4u);
                    req.kind = REDWOOD_CLK_KIND_INSN_TO_NS;
                    if (ioctl(afd, REDWOOD_AUDIO_PATCH_CLOCK_SITE, &req) == 0) {
                        if (req.status == 0u) t_ok++;
                        else t_alr++;
                    } else {
                        t_err++;
                    }
                }
            }
            if ((wa & 0xffffffe0u) == 0x52800060u && k + 6u < n_ins) {
                uint32_t r = wa & 31u;
                uint32_t u1 = ins[k + 1u];
                uint32_t u2 = ins[k + 2u];
                uint32_t u3 = ins[k + 3u];
                uint32_t u4 = ins[k + 4u];
                uint32_t u5 = ins[k + 5u];
                if ((u1 & 0xffe0fc1fu) == 0x9bc07c01u && ((u1 >> 16) & 31u) == r) {
                    uint32_t sreg = (u1 >> 5) & 31u;
                    uint32_t expect_add = 0x8b000400u | (sreg << 16) | (sreg << 5);
                    if (u2 == expect_add && u3 == 0x52800fa2u && u4 == 0xd2800003u && clk_is_bl(u5)) {
                        struct redwood_audio_clock_site req;
                        memset(&req, 0, sizeof(req));
                        req.addr_a = (uint64_t)(text_start + k * 4u);
                        req.addr_b = (uint64_t)(text_start + (k + 2u) * 4u);
                        req.addr_c = (uint64_t)(text_start + (k + 3u) * 4u);
                        req.kind = REDWOOD_CLK_KIND_INSN_FROM_NS;
                        if (ioctl(afd, REDWOOD_AUDIO_PATCH_CLOCK_SITE, &req) == 0) {
                            if (req.status == 0u) f_ok++;
                            else f_alr++;
                        } else {
                            f_err++;
                        }
                    }
                }
            }
        }
    }

    close(afd);
    klog("hotd: audio-clock[%s]: libs=%u/%u const(ok=%u alr=%u err=%u) to_ns(ok=%u alr=%u err=%u) from_ns(ok=%u alr=%u err=%u)\n",
         phase ? phase : "daemon",
         libs_hit, (unsigned)n_libs, c_ok, c_alr, c_err, t_ok, t_alr, t_err, f_ok, f_alr, f_err);
    return (libs_hit == (unsigned)n_libs && c_err == 0u && t_err == 0u && f_err == 0u &&
            (c_ok + c_alr + t_ok + t_alr + f_ok + f_alr) > 0u);
}
#endif /* !HOTD_HOST_TEST */

static void hotd_serve_fd(int fd)
{
    static struct hotd_rx_buf rx;
    hotd_rx_reset(&rx);
    while (!g_stop) {
        if (hotd_rx_read_frame_magic(fd, &rx) < 0) break;
        struct hot_req_hdr hdr;
        memcpy(hdr.magic, "HOT1", 4);
        if (hotd_rx_read_exact(fd, &rx, ((uint8_t *)&hdr) + 4, sizeof(hdr) - 4) < 0) break;
        if (hdr.payload_len > HOT_MAX_PAYLOAD) {
            send_text(fd, hdr.seq, EMSGSIZE, "payload_len %u > max", hdr.payload_len);
            continue;
        }
        if (hdr.payload_len > 0) {
            if (hotd_rx_read_exact(fd, &rx, req_buf, hdr.payload_len) < 0) break;
        }
        uint32_t calc = crc32_calc(req_buf, hdr.payload_len);
        if (calc != hdr.payload_crc32) {
            send_text(fd, hdr.seq, EILSEQ, "crc mismatch %08x!=%08x", calc, hdr.payload_crc32);
            continue;
        }

        switch (hdr.op) {
        case OP_PING:
            send_text(fd, hdr.seq, 0, "hotd-v1 pid=%d up=%lds tun=%u",
                      (int)getpid(), (long)(time(NULL) - start_time), tun_active_count());
            break;
        case OP_PUT_BEGIN:
            handle_put_begin(fd, hdr.seq, req_buf, hdr.payload_len);
            break;
        case OP_PUT_CHUNK:
            handle_put_chunk(fd, hdr.seq, req_buf, hdr.payload_len);
            break;
        case OP_PUT_FINISH:
            handle_put_finish(fd, hdr.seq, req_buf, hdr.payload_len);
            break;
        case OP_GET_FILE:
            handle_get_file(fd, hdr.seq, req_buf, hdr.payload_len);
            break;
        case OP_SYSCTL:
            handle_sysctl(fd, hdr.seq, req_buf, hdr.payload_len);
            break;
        case OP_RESPRING:
            handle_respring(fd, hdr.seq, req_buf, hdr.payload_len);
            break;
        case OP_REVERT:
            handle_revert(fd, hdr.seq, req_buf, hdr.payload_len);
            break;
        case OP_PS:
            handle_ps(fd, hdr.seq);
            break;
        case OP_RUN:
            handle_run(fd, hdr.seq, req_buf, hdr.payload_len);
            break;
        case OP_BENCH_RX:
            send_reply(fd, hdr.seq, 0, &hdr.payload_len, 4);
            break;
        case OP_BENCH_TX: {
            uint32_t want = 65536u;
            if (hdr.payload_len >= 4u) memcpy(&want, req_buf, 4);
            if (want > HOT_MAX_PAYLOAD) want = HOT_MAX_PAYLOAD;
            for (uint32_t i = 0; i < want; i++) rep_buf[i] = (uint8_t)(i & 0xffu);
            send_reply(fd, hdr.seq, 0, rep_buf, want);
            break;
        }
        case OP_STAT:
            handle_stat(fd, hdr.seq, req_buf, hdr.payload_len);
            break;
        case OP_TUN_OPEN:
            handle_tun_open(fd, hdr.seq, req_buf, hdr.payload_len);
            break;
        case OP_TUN_CLOSE:
            handle_tun_close(fd, hdr.seq, req_buf, hdr.payload_len);
            break;
        case OP_TUN_XFER:
            handle_tun_xfer(fd, hdr.seq, req_buf, hdr.payload_len);
            break;
        case OP_TUN_RESET:
            handle_tun_reset(fd, hdr.seq);
            break;
        default:
            send_text(fd, hdr.seq, ENOSYS, "unknown op %u", hdr.op);
            break;
        }
    }
    (void)tun_close_all();
    upload_abort();
}

/* ========================================================================== *
 * v37 Boot-Time Stale GPU Shader Cache GC (RedwoodMetal/m2v + legacy shared) *
 *                                                                            *
 * Prevents unbounded HFS+ /private/var growth across GPU upgrades (~90 MiB   *
 * per RedwoodMetal runtime-<hash> generation) while keeping the newest warm  *
 * active runtime-<hash> cache, prime-* tables, and mesa_shader_cache intact. *
 * Runs ONCE at early boot (--patch-clocks-only, before launchd/SpringBoard). *
 * ========================================================================== */

struct hotd_cache_gc_stats {
    uint32_t kept_runtime_dirs;
    uint32_t pruned_runtime_dirs;
    uint32_t pruned_legacy_shared;
    uint32_t removed_dirs;
    uint32_t removed_files;
    uint64_t freed_bytes;
    char     kept_name[80];
};

static bool hotd_is_runtime_cache_name(const char *name)
{
    if (name == NULL || strncmp(name, "runtime-", 8) != 0) return false;
    const char *hex = name + 8;
    size_t hlen = strlen(hex);
    if (hlen < 16u || hlen > 64u) return false;
    for (size_t i = 0; i < hlen; i++) {
        char c = hex[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

static time_t hotd_dir_max_mtime(const char *path, int depth)
{
    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    time_t best = st.st_mtime;
    if (!S_ISDIR(st.st_mode) || depth >= 6) return best;

    DIR *d = opendir(path);
    if (d == NULL) return best;
    struct dirent *de;
    char child[512];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) continue;
        struct stat cst;
        if (lstat(child, &cst) != 0) continue;
        if (S_ISLNK(cst.st_mode)) continue;
        if (cst.st_mtime > best) best = cst.st_mtime;
        if (S_ISDIR(cst.st_mode)) {
            time_t sub = hotd_dir_max_mtime(child, depth + 1);
            if (sub > best) best = sub;
        }
    }
    closedir(d);
    return best;
}

static bool hotd_rm_tree_safe(const char *path, int depth,
    uint32_t *dirs_rm, uint32_t *files_rm, uint64_t *bytes_freed)
{
    if (depth > 8) return false;
    struct stat st;
    if (lstat(path, &st) != 0) return false;
    if (!S_ISDIR(st.st_mode)) {
        /* Never follow symlinks: unlink symlink or regular file directly */
        uint64_t sz = S_ISREG(st.st_mode) && st.st_size > 0 ? (uint64_t)st.st_size : 0ULL;
        if (unlink(path) != 0) return false;
        if (files_rm != NULL) (*files_rm)++;
        if (bytes_freed != NULL) (*bytes_freed) += sz;
        return true;
    }

    DIR *d = opendir(path);
    if (d == NULL) return false;
    bool all_ok = true;
    struct dirent *de;
    char child[512];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) {
            all_ok = false;
            continue;
        }
        if (!hotd_rm_tree_safe(child, depth + 1, dirs_rm, files_rm, bytes_freed)) {
            all_ok = false;
        }
    }
    closedir(d);
    if (rmdir(path) != 0) return false;
    if (dirs_rm != NULL) (*dirs_rm)++;
    return all_ok;
}

#ifdef HOTD_HOST_TEST
void hotd_prune_stale_gpu_caches(const char *caches_root, struct hotd_cache_gc_stats *stats_out);
#else
static
#endif
void hotd_prune_stale_gpu_caches(const char *caches_root, struct hotd_cache_gc_stats *stats_out)
{
    struct hotd_cache_gc_stats st;
    memset(&st, 0, sizeof(st));
    if (caches_root == NULL || caches_root[0] == '\0') {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    char m2v_dir[512];
    int n = snprintf(m2v_dir, sizeof(m2v_dir), "%s/RedwoodMetal/m2v", caches_root);
    if (n <= 0 || (size_t)n >= sizeof(m2v_dir)) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct stat dst;
    if (lstat(m2v_dir, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct rt_entry {
        char   name[80];
        time_t mtime;
    };
    struct rt_entry entries[64];
    uint32_t count = 0;

    DIR *d = opendir(m2v_dir);
    if (d != NULL) {
        struct dirent *de;
        char full[512];
        while ((de = readdir(d)) != NULL && count < 64u) {
            if (!hotd_is_runtime_cache_name(de->d_name)) continue;
            if (strlen(de->d_name) >= sizeof(entries[0].name)) continue;
            int fn = snprintf(full, sizeof(full), "%s/%s", m2v_dir, de->d_name);
            if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
            struct stat est;
            if (lstat(full, &est) != 0 || !S_ISDIR(est.st_mode)) continue; /* skips symlinks */
            snprintf(entries[count].name, sizeof(entries[count].name), "%s", de->d_name);
            entries[count].mtime = hotd_dir_max_mtime(full, 0);
            count++;
        }
        closedir(d);
    }

    if (count > 0u) {
        uint32_t best = 0u;
        for (uint32_t i = 1u; i < count; i++) {
            if (entries[i].mtime > entries[best].mtime ||
                (entries[i].mtime == entries[best].mtime &&
                 strcmp(entries[i].name, entries[best].name) > 0)) {
                best = i;
            }
        }
        st.kept_runtime_dirs = 1u;
        snprintf(st.kept_name, sizeof(st.kept_name), "%s", entries[best].name);

        char target[512];
        for (uint32_t i = 0u; i < count; i++) {
            if (i == best) continue;
            int tn = snprintf(target, sizeof(target), "%s/%s", m2v_dir, entries[i].name);
            if (tn <= 0 || (size_t)tn >= sizeof(target)) continue;
            if (hotd_rm_tree_safe(target, 0, &st.removed_dirs, &st.removed_files, &st.freed_bytes)) {
                st.pruned_runtime_dirs++;
            }
        }

        /* Remove abandoned legacy com.redwood.m2v-shared ONLY if imported sentinel & active runtime-* exist */
        char imp_path[512], leg_path[512];
        int in = snprintf(imp_path, sizeof(imp_path), "%s/imported", m2v_dir);
        int ln = snprintf(leg_path, sizeof(leg_path), "%s/com.redwood.m2v-shared", caches_root);
        struct stat imp_st, leg_st;
        if (in > 0 && (size_t)in < sizeof(imp_path) &&
            ln > 0 && (size_t)ln < sizeof(leg_path) &&
            lstat(imp_path, &imp_st) == 0 && S_ISREG(imp_st.st_mode) &&
            lstat(leg_path, &leg_st) == 0 && S_ISDIR(leg_st.st_mode)) {
            if (hotd_rm_tree_safe(leg_path, 0, &st.removed_dirs, &st.removed_files, &st.freed_bytes)) {
                st.pruned_legacy_shared = 1u;
            }
        }
    }

    if (st.pruned_runtime_dirs > 0u || st.pruned_legacy_shared > 0u) {
        klog("hotd: gpu-cache-gc kept=%s pruned_rt=%u legacy=%u dirs=%u files=%u freed=%llu KiB\n",
            st.kept_name[0] ? st.kept_name : "none",
            st.pruned_runtime_dirs, st.pruned_legacy_shared,
            st.removed_dirs, st.removed_files,
            (unsigned long long)(st.freed_bytes / 1024ULL));
    }
    if (stats_out != NULL) *stats_out = st;
}

/* ========================================================================== *
 * v39 Boot-Time Bounded Log Rotation (e.g. /private/var/sapd.log > 2 MiB)    *
 * Retains the newest tail bytes in-place without temp-file disk spikes and   *
 * strictly refuses symlinks / non-regular files via lstat + O_NOFOLLOW.      *
 * ========================================================================== */
#ifdef HOTD_HOST_TEST
bool hotd_rotate_oversized_log(const char *path, uint64_t max_bytes, uint64_t keep_bytes);
#else
static
#endif
bool hotd_rotate_oversized_log(const char *path, uint64_t max_bytes, uint64_t keep_bytes)
{
    if (path == NULL || path[0] == '\0' || max_bytes == 0ULL || keep_bytes == 0ULL) return false;
    if (keep_bytes > max_bytes) keep_bytes = max_bytes;
    if (keep_bytes > 256ULL * 1024ULL) keep_bytes = 256ULL * 1024ULL;

    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) return false;
    if (st.st_size <= 0 || (uint64_t)st.st_size <= max_bytes) return false;

    int fd = open(path, O_RDWR | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
        fst.st_size <= 0 || (uint64_t)fst.st_size <= max_bytes) {
        close(fd);
        return false;
    }

    size_t keep = (size_t)keep_bytes;
    uint8_t *buf = (uint8_t *)malloc(keep);
    if (buf == NULL) {
        close(fd);
        return false;
    }

    off_t src_off = fst.st_size - (off_t)keep;
    size_t got = 0;
    while (got < keep) {
        ssize_t r = pread(fd, buf + got, keep - got, src_off + (off_t)got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
    }

    bool ok = false;
    if (got == keep) {
        size_t put = 0;
        while (put < keep) {
            ssize_t w = pwrite(fd, buf + put, keep - put, (off_t)put);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) break;
            put += (size_t)w;
        }
        if (put == keep && ftruncate(fd, (off_t)keep) == 0) {
            ok = true;
            klog("hotd: log-rotate %s %llu -> %llu B\n",
                path, (unsigned long long)fst.st_size, (unsigned long long)keep);
        }
    }
    free(buf);
    close(fd);
    return ok;
}

/* ========================================================================== *
 * v41 Boot-Time Bounded logd diagnostics tracev3 Retention Cap               *
 * Runs ONCE in --patch-clocks-only BEFORE launchd starts logd so the 5.5 GiB *
 * HFS+ /private/var partition never fills with hundreds of MiB of old logs.  *
 * Keeps newest keep_count monotonic <hex>.tracev3 files; NEVER touches       *
 * timesync/, uuidtext/, version.plist, or any symlink.                       *
 * ========================================================================== */
struct hotd_tracev3_stats {
    uint32_t kept_files;
    uint32_t pruned_files;
    uint64_t freed_bytes;
};

static bool hotd_is_tracev3_name(const char *name)
{
    if (name == NULL) return false;
    size_t len = strlen(name);
    if (len < 16u || len > 40u) return false;
    if (strcmp(name + (len - 8u), ".tracev3") != 0) return false;
    size_t hlen = len - 8u;
    for (size_t i = 0; i < hlen; i++) {
        char c = name[i];
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

#ifdef HOTD_HOST_TEST
void hotd_prune_tracev3_dir(const char *dir_path, uint32_t keep_count, struct hotd_tracev3_stats *stats_out);
#else
static
#endif
void hotd_prune_tracev3_dir(const char *dir_path, uint32_t keep_count, struct hotd_tracev3_stats *stats_out)
{
    struct hotd_tracev3_stats st;
    memset(&st, 0, sizeof(st));
    if (dir_path == NULL || dir_path[0] == '\0' || keep_count == 0u) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct stat dst;
    if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct tv3_ent {
        char     name[48];
        uint64_t size;
    };
    const uint32_t max_ents = 512u;
    struct tv3_ent *ents = (struct tv3_ent *)calloc(max_ents, sizeof(*ents));
    if (ents == NULL) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    uint32_t count = 0u;
    DIR *d = opendir(dir_path);
    if (d != NULL) {
        struct dirent *de;
        char full[512];
        while ((de = readdir(d)) != NULL && count < max_ents) {
            if (!hotd_is_tracev3_name(de->d_name)) continue;
            if (strlen(de->d_name) >= sizeof(ents[0].name)) continue;
            int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
            if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
            struct stat est;
            if (lstat(full, &est) != 0 || !S_ISREG(est.st_mode) || est.st_dev != dst.st_dev) continue;
            snprintf(ents[count].name, sizeof(ents[count].name), "%s", de->d_name);
            ents[count].size = est.st_size > 0 ? (uint64_t)est.st_size : 0ULL;
            count++;
        }
        closedir(d);
    }

    /* Sort descending by (strlen, strcmp) so highest sequence numbers come first */
    for (uint32_t i = 1u; i < count; i++) {
        struct tv3_ent key = ents[i];
        size_t klen = strlen(key.name);
        uint32_t j = i;
        while (j > 0u) {
            size_t plen = strlen(ents[j - 1u].name);
            bool newer = (klen > plen) || (klen == plen && strcmp(key.name, ents[j - 1u].name) > 0);
            if (!newer) break;
            ents[j] = ents[j - 1u];
            j--;
        }
        ents[j] = key;
    }

    st.kept_files = count < keep_count ? count : keep_count;
    char target[512];
    for (uint32_t i = keep_count; i < count; i++) {
        int tn = snprintf(target, sizeof(target), "%s/%s", dir_path, ents[i].name);
        if (tn <= 0 || (size_t)tn >= sizeof(target)) continue;
        if (unlink(target) == 0) {
            st.pruned_files++;
            st.freed_bytes += ents[i].size;
        }
    }

    free(ents);
    if (st.pruned_files > 0u) {
        klog("hotd: tracev3-gc dir=%s kept=%u pruned=%u freed=%llu KiB\n",
            dir_path, st.kept_files, st.pruned_files,
            (unsigned long long)(st.freed_bytes / 1024ULL));
    }
    if (stats_out != NULL) *stats_out = st;
}

static bool hotd_is_hex_ch(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/* Match strictly "<UUID>.microstackshots.<suffix>.gz" (never touches current_boot_uuid/last_boot_uuid/last_build) */
static bool hotd_is_systemstats_microstackshot(const char *name)
{
    if (name == NULL) return false;
    size_t len = strlen(name);
    if (len < 57u || len >= 96u) return false;
    for (size_t i = 0; i < 36u; i++) {
        if (i == 8u || i == 13u || i == 18u || i == 23u) {
            if (name[i] != '-') return false;
        } else {
            if (!hotd_is_hex_ch(name[i])) return false;
        }
    }
    if (strncmp(name + 36u, ".microstackshots.", 17u) != 0) return false;
    if (strcmp(name + (len - 3u), ".gz") != 0) return false;
    return true;
}

#ifdef HOTD_HOST_TEST
void hotd_prune_systemstats_dir(const char *dir_path, uint32_t keep_count, struct hotd_tracev3_stats *stats_out);
#else
static
#endif
void hotd_prune_systemstats_dir(const char *dir_path, uint32_t keep_count, struct hotd_tracev3_stats *stats_out)
{
    struct hotd_tracev3_stats st;
    memset(&st, 0, sizeof(st));
    if (dir_path == NULL || dir_path[0] == '\0' || keep_count == 0u) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct stat dst;
    if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct ss_ent {
        char     name[96];
        time_t   mtime;
        uint64_t size;
    };
    const uint32_t max_ents = 512u;
    struct ss_ent *ents = (struct ss_ent *)calloc(max_ents, sizeof(*ents));
    if (ents == NULL) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    uint32_t count = 0u;
    DIR *d = opendir(dir_path);
    if (d != NULL) {
        struct dirent *de;
        char full[512];
        while ((de = readdir(d)) != NULL && count < max_ents) {
            if (!hotd_is_systemstats_microstackshot(de->d_name)) continue;
            if (strlen(de->d_name) >= sizeof(ents[0].name)) continue;
            int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
            if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
            struct stat est;
            if (lstat(full, &est) != 0 || !S_ISREG(est.st_mode) || est.st_dev != dst.st_dev) continue;
            snprintf(ents[count].name, sizeof(ents[count].name), "%s", de->d_name);
            ents[count].mtime = est.st_mtime;
            ents[count].size = est.st_size > 0 ? (uint64_t)est.st_size : 0ULL;
            count++;
        }
        closedir(d);
    }

    /* Sort descending by (mtime, name) so newest boot microstackshot pairs stay first */
    for (uint32_t i = 1u; i < count; i++) {
        struct ss_ent key = ents[i];
        uint32_t j = i;
        while (j > 0u) {
            bool newer = (key.mtime > ents[j - 1u].mtime) ||
                         (key.mtime == ents[j - 1u].mtime && strcmp(key.name, ents[j - 1u].name) > 0);
            if (!newer) break;
            ents[j] = ents[j - 1u];
            j--;
        }
        ents[j] = key;
    }

    st.kept_files = count < keep_count ? count : keep_count;
    char target[512];
    for (uint32_t i = keep_count; i < count; i++) {
        int tn = snprintf(target, sizeof(target), "%s/%s", dir_path, ents[i].name);
        if (tn <= 0 || (size_t)tn >= sizeof(target)) continue;
        if (unlink(target) == 0) {
            st.pruned_files++;
            st.freed_bytes += ents[i].size;
        }
    }

    free(ents);
    if (st.pruned_files > 0u) {
        klog("hotd: systemstats-gc dir=%s kept=%u pruned=%u freed=%llu KiB\n",
            dir_path, st.kept_files, st.pruned_files,
            (unsigned long long)(st.freed_bytes / 1024ULL));
    }
    if (stats_out != NULL) *stats_out = st;
}

/* ========================================================================== *
 * v54 Boot-Time Bounded coresymbolicationd Cache Watermark Reset             *
 * On 5.5 GiB HFS+ /private/var (no APFS F_PUNCHHOLE/purgeable), the mmap     *
 * symbol cache under /private/var/root/Library/Caches/com.apple.coresymb*    *
 * grows monotonically (observed 171 MiB). When total regular-file bytes      *
 * exceed watermark_bytes pre-launchd, unlink top-level regular files on the  *
 * same filesystem (preserving directory/mode, never following symlinks or    *
 * descending into subdirs); coresymbolicationd resets cleanly on demand.     *
 * ========================================================================== */
#ifdef HOTD_HOST_TEST
void hotd_prune_coresymbolication_cache(const char *dir_path, uint64_t watermark_bytes,
    struct hotd_tracev3_stats *stats_out);
#else
static
#endif
void hotd_prune_coresymbolication_cache(const char *dir_path, uint64_t watermark_bytes,
    struct hotd_tracev3_stats *stats_out)
{
    struct hotd_tracev3_stats st;
    memset(&st, 0, sizeof(st));
    if (dir_path == NULL || dir_path[0] == '\0' || watermark_bytes == 0ULL) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct stat dst;
    if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    dev_t dir_dev = dst.st_dev;

    uint64_t total_bytes = 0ULL;
    uint32_t reg_count = 0u;
    DIR *d = opendir(dir_path);
    if (d == NULL) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    struct dirent *de;
    char full[512];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
        struct stat est;
        if (lstat(full, &est) != 0 || !S_ISREG(est.st_mode) || est.st_dev != dir_dev) continue;
        uint64_t sz = est.st_size > 0 ? (uint64_t)est.st_size : 0ULL;
        if (UINT64_MAX - total_bytes < sz) {
            total_bytes = UINT64_MAX;
        } else {
            total_bytes += sz;
        }
        reg_count++;
    }
    closedir(d);

    if (total_bytes <= watermark_bytes) {
        st.kept_files = reg_count;
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    d = opendir(dir_path);
    if (d != NULL) {
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
            if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
            struct stat est;
            if (lstat(full, &est) != 0 || !S_ISREG(est.st_mode) || est.st_dev != dir_dev) continue;
            uint64_t sz = est.st_size > 0 ? (uint64_t)est.st_size : 0ULL;
            if (unlink(full) == 0) {
                st.pruned_files++;
                st.freed_bytes += sz;
            } else {
                st.kept_files++;
            }
        }
        closedir(d);
    }

    if (st.pruned_files > 0u) {
        klog("hotd: coresym-gc dir=%s total=%llu KiB wm=%llu KiB pruned=%u freed=%llu KiB\n",
            dir_path,
            (unsigned long long)(total_bytes / 1024ULL),
            (unsigned long long)(watermark_bytes / 1024ULL),
            st.pruned_files,
            (unsigned long long)(st.freed_bytes / 1024ULL));
    }
    if (stats_out != NULL) *stats_out = st;
}

/* ========================================================================== *
 * v54 Boot-Time Bounded CrashReporter Retention Cap (top-level .ips/.crash)  *
 * Strictly matches non-hidden top-level regular files ending in .ips,        *
 * .ips.synced, .crash, or .diag on the same filesystem (never descends into  *
 * subdirs or follows symlinks); keeps newest keep_count by (mtime, name).    *
 * ========================================================================== */
static bool hotd_has_suffix(const char *s, size_t len, const char *suf)
{
    size_t slen = strlen(suf);
    return len > slen && strcmp(s + (len - slen), suf) == 0;
}

static bool hotd_is_crash_report_name(const char *name)
{
    if (name == NULL || name[0] == '\0' || name[0] == '.') return false;
    size_t len = strlen(name);
    if (len < 5u || len >= 192u) return false;
    if (strchr(name, '/') != NULL) return false;
    return hotd_has_suffix(name, len, ".ips") ||
           hotd_has_suffix(name, len, ".ips.synced") ||
           hotd_has_suffix(name, len, ".crash") ||
           hotd_has_suffix(name, len, ".diag");
}

#ifdef HOTD_HOST_TEST
void hotd_prune_crash_reports_dir(const char *dir_path, uint32_t keep_count,
    struct hotd_tracev3_stats *stats_out);
#else
static
#endif
void hotd_prune_crash_reports_dir(const char *dir_path, uint32_t keep_count,
    struct hotd_tracev3_stats *stats_out)
{
    struct hotd_tracev3_stats st;
    memset(&st, 0, sizeof(st));
    if (dir_path == NULL || dir_path[0] == '\0' || keep_count == 0u) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct stat dst;
    if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    dev_t dir_dev = dst.st_dev;

    struct cr_ent {
        char     name[192];
        time_t   mtime;
        uint64_t size;
    };
    const uint32_t max_ents = 1024u;
    struct cr_ent *ents = (struct cr_ent *)calloc(max_ents, sizeof(*ents));
    if (ents == NULL) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    uint32_t count = 0u;
    DIR *d = opendir(dir_path);
    if (d != NULL) {
        struct dirent *de;
        char full[512];
        while ((de = readdir(d)) != NULL && count < max_ents) {
            if (!hotd_is_crash_report_name(de->d_name)) continue;
            if (strlen(de->d_name) >= sizeof(ents[0].name)) continue;
            int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
            if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
            struct stat est;
            if (lstat(full, &est) != 0 || !S_ISREG(est.st_mode) || est.st_dev != dir_dev) continue;
            snprintf(ents[count].name, sizeof(ents[count].name), "%s", de->d_name);
            ents[count].mtime = est.st_mtime;
            ents[count].size = est.st_size > 0 ? (uint64_t)est.st_size : 0ULL;
            count++;
        }
        closedir(d);
    }

    for (uint32_t i = 1u; i < count; i++) {
        struct cr_ent key = ents[i];
        uint32_t j = i;
        while (j > 0u) {
            bool newer = (key.mtime > ents[j - 1u].mtime) ||
                         (key.mtime == ents[j - 1u].mtime && strcmp(key.name, ents[j - 1u].name) > 0);
            if (!newer) break;
            ents[j] = ents[j - 1u];
            j--;
        }
        ents[j] = key;
    }

    st.kept_files = count < keep_count ? count : keep_count;
    char target[512];
    for (uint32_t i = keep_count; i < count; i++) {
        int tn = snprintf(target, sizeof(target), "%s/%s", dir_path, ents[i].name);
        if (tn <= 0 || (size_t)tn >= sizeof(target)) continue;
        if (unlink(target) == 0) {
            st.pruned_files++;
            st.freed_bytes += ents[i].size;
        }
    }

    free(ents);
    if (st.pruned_files > 0u) {
        klog("hotd: crash-gc dir=%s kept=%u pruned=%u freed=%llu KiB\n",
            dir_path, st.kept_files, st.pruned_files,
            (unsigned long long)(st.freed_bytes / 1024ULL));
    }
    if (stats_out != NULL) *stats_out = st;
}

/* ========================================================================== *
 * v57 Boot-Time Extended /private/var Safe Storage GC (Pass 9..12)           *
 * Supplements Pass 1..8 (untouched) for uncovered 5.5 GiB HFSX bloat:        *
 *   - Pass 9 : HFSX-stranded Apple CacheDelete trash/deathrow/dirs_cleaner   *
 *              & dead MobileSoftwareUpdate / SoftwareUpdate OTA assets       *
 *   - Pass 10: installd.staging/temp.* orphans, apt/archives .deb watermark  *
 *              (32->16 MiB), and regeneratable system cache watermarks       *
 *              (GeoServices, amsengagementd, AppleMediaServices, Photos      *
 *              thumbnail cache ONLY - never touches Media/DCIM or PhotoData) *
 *   - Pass 11: CrashReporter/Retired, /private/var/logs/CrashReporter, and   *
 *              /private/var/db/sysdiagnose/sysdiagnose_*.tar.* retention     *
 *   - Pass 12: /private/var/db/diagnostics/timesync/<hex>.timesync cap,      *
 *              statvfs() /private/var telemetry & read-only --gc-var-audit   *
 * All passes enforce lstat(), same st_dev, depth <= 8, root-dir retention,   *
 * and zero symlink traversal.                                                *
 * ========================================================================== */
static bool hotd_rm_tree_samedev(const char *path, dev_t root_dev, int depth,
    uint32_t *dirs_rm, uint32_t *files_rm, uint64_t *bytes_freed)
{
    if (depth > 8) return false;
    struct stat st;
    if (lstat(path, &st) != 0 || st.st_dev != root_dev) return false;
    if (!S_ISDIR(st.st_mode)) {
        /* Never follow symlinks: unlink symlink or regular file directly */
        uint64_t sz = (S_ISREG(st.st_mode) && st.st_size > 0) ? (uint64_t)st.st_size : 0ULL;
        if (unlink(path) != 0) return false;
        if (files_rm != NULL) (*files_rm)++;
        if (bytes_freed != NULL) (*bytes_freed) += sz;
        return true;
    }

    DIR *d = opendir(path);
    if (d == NULL) return false;
    bool all_ok = true;
    struct dirent *de;
    char child[512];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) {
            all_ok = false;
            continue;
        }
        if (!hotd_rm_tree_samedev(child, root_dev, depth + 1, dirs_rm, files_rm, bytes_freed)) {
            all_ok = false;
        }
    }
    closedir(d);
    if (rmdir(path) != 0) return false;
    if (dirs_rm != NULL) (*dirs_rm)++;
    return all_ok;
}

static void hotd_dir_tree_bytes_samedev(const char *path, dev_t root_dev, int depth,
    uint64_t *total_bytes, uint32_t *reg_files)
{
    if (depth > 8) return;
    struct stat st;
    if (lstat(path, &st) != 0 || st.st_dev != root_dev) return;
    if (S_ISREG(st.st_mode)) {
        uint64_t sz = st.st_size > 0 ? (uint64_t)st.st_size : 0ULL;
        if (total_bytes != NULL) {
            if (UINT64_MAX - *total_bytes < sz) {
                *total_bytes = UINT64_MAX;
            } else {
                *total_bytes += sz;
            }
        }
        if (reg_files != NULL) (*reg_files)++;
        return;
    }
    if (!S_ISDIR(st.st_mode)) return;

    DIR *d = opendir(path);
    if (d == NULL) return;
    struct dirent *de;
    char child[512];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) continue;
        hotd_dir_tree_bytes_samedev(child, root_dev, depth + 1, total_bytes, reg_files);
    }
    closedir(d);
}

/* Pass 9: Safely empty all children of a known trash/OTA dir while preserving root dir itself */
#ifdef HOTD_HOST_TEST
void hotd_prune_dir_tree_contents_safe(const char *dir_path, struct hotd_tracev3_stats *stats_out);
#else
static
#endif
void hotd_prune_dir_tree_contents_safe(const char *dir_path, struct hotd_tracev3_stats *stats_out)
{
    struct hotd_tracev3_stats st;
    memset(&st, 0, sizeof(st));
    if (dir_path == NULL || dir_path[0] == '\0') {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct stat dst;
    if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    dev_t root_dev = dst.st_dev;

    DIR *d = opendir(dir_path);
    if (d == NULL) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    uint32_t rm_dirs = 0u;
    struct dirent *de;
    char child[512];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        int n = snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) continue;
        (void)hotd_rm_tree_samedev(child, root_dev, 0, &rm_dirs, &st.pruned_files, &st.freed_bytes);
    }
    closedir(d);

    if (st.pruned_files > 0u || rm_dirs > 0u) {
        klog("hotd: var-trash-gc dir=%s files=%u dirs=%u freed=%llu KiB\n",
            dir_path, st.pruned_files, rm_dirs,
            (unsigned long long)(st.freed_bytes / 1024ULL));
    }
    if (stats_out != NULL) *stats_out = st;
}

/* Pass 10a: Remove orphaned installd.staging/temp.* directories pre-launchd (never symlinks/other) */
#ifdef HOTD_HOST_TEST
void hotd_prune_installd_staging_orphans(const char *staging_dir, struct hotd_tracev3_stats *stats_out);
#else
static
#endif
void hotd_prune_installd_staging_orphans(const char *staging_dir, struct hotd_tracev3_stats *stats_out)
{
    struct hotd_tracev3_stats st;
    memset(&st, 0, sizeof(st));
    if (staging_dir == NULL || staging_dir[0] == '\0') {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct stat dst;
    if (lstat(staging_dir, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    dev_t root_dev = dst.st_dev;

    DIR *d = opendir(staging_dir);
    if (d == NULL) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    uint32_t rm_dirs = 0u, rm_files = 0u;
    struct dirent *de;
    char child[512];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        int n = snprintf(child, sizeof(child), "%s/%s", staging_dir, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) continue;
        struct stat est;
        if (lstat(child, &est) != 0 || est.st_dev != root_dev) continue;
        if (strncmp(de->d_name, "temp.", 5u) != 0 || de->d_name[5] == '\0' || !S_ISDIR(est.st_mode)) {
            st.kept_files++;
            continue;
        }
        uint64_t sub_bytes = 0ULL;
        if (hotd_rm_tree_samedev(child, root_dev, 0, &rm_dirs, &rm_files, &sub_bytes)) {
            st.pruned_files++;
            st.freed_bytes += sub_bytes;
        } else {
            st.kept_files++;
            st.freed_bytes += sub_bytes;
        }
    }
    closedir(d);

    if (st.pruned_files > 0u) {
        klog("hotd: installd-gc dir=%s pruned_temp=%u files=%u freed=%llu KiB\n",
            staging_dir, st.pruned_files, rm_files,
            (unsigned long long)(st.freed_bytes / 1024ULL));
    }
    if (stats_out != NULL) *stats_out = st;
}

/* Pass 10b: Watermark-bounded apt/archives .deb cleanup (oldest first; preserves partial/lock/non-deb) */
#ifdef HOTD_HOST_TEST
void hotd_prune_deb_archives_watermark(const char *dir_path, uint64_t watermark_bytes,
    uint64_t target_bytes, struct hotd_tracev3_stats *stats_out);
#else
static
#endif
void hotd_prune_deb_archives_watermark(const char *dir_path, uint64_t watermark_bytes,
    uint64_t target_bytes, struct hotd_tracev3_stats *stats_out)
{
    struct hotd_tracev3_stats st;
    memset(&st, 0, sizeof(st));
    if (dir_path == NULL || dir_path[0] == '\0' || watermark_bytes == 0ULL ||
        target_bytes > watermark_bytes) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct stat dst;
    if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    dev_t root_dev = dst.st_dev;

    struct deb_ent {
        char     name[192];
        time_t   mtime;
        uint64_t size;
    };
    const uint32_t max_ents = 1024u;
    struct deb_ent *ents = (struct deb_ent *)calloc(max_ents, sizeof(*ents));
    if (ents == NULL) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    uint32_t count = 0u;
    uint64_t total_bytes = 0ULL;
    DIR *d = opendir(dir_path);
    if (d != NULL) {
        struct dirent *de;
        char full[512];
        while ((de = readdir(d)) != NULL && count < max_ents) {
            if (de->d_name[0] == '.') continue;
            size_t nlen = strlen(de->d_name);
            if (nlen < 5u || nlen >= sizeof(ents[0].name)) continue;
            if (!hotd_has_suffix(de->d_name, nlen, ".deb")) continue;
            int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
            if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
            struct stat est;
            if (lstat(full, &est) != 0 || !S_ISREG(est.st_mode) || est.st_dev != root_dev) continue;
            uint64_t sz = est.st_size > 0 ? (uint64_t)est.st_size : 0ULL;
            snprintf(ents[count].name, sizeof(ents[count].name), "%s", de->d_name);
            ents[count].mtime = est.st_mtime;
            ents[count].size = sz;
            if (UINT64_MAX - total_bytes < sz) {
                total_bytes = UINT64_MAX;
            } else {
                total_bytes += sz;
            }
            count++;
        }
        closedir(d);
    }

    if (total_bytes <= watermark_bytes) {
        st.kept_files = count;
        free(ents);
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    /* Sort ascending by (mtime, name) so oldest .deb packages are pruned first */
    for (uint32_t i = 1u; i < count; i++) {
        struct deb_ent key = ents[i];
        uint32_t j = i;
        while (j > 0u) {
            bool older = (key.mtime < ents[j - 1u].mtime) ||
                         (key.mtime == ents[j - 1u].mtime && strcmp(key.name, ents[j - 1u].name) < 0);
            if (!older) break;
            ents[j] = ents[j - 1u];
            j--;
        }
        ents[j] = key;
    }

    uint64_t remaining = total_bytes;
    char target[512];
    for (uint32_t i = 0u; i < count; i++) {
        if (remaining <= target_bytes) {
            st.kept_files++;
            continue;
        }
        int tn = snprintf(target, sizeof(target), "%s/%s", dir_path, ents[i].name);
        if (tn <= 0 || (size_t)tn >= sizeof(target)) {
            st.kept_files++;
            continue;
        }
        if (unlink(target) == 0) {
            st.pruned_files++;
            st.freed_bytes += ents[i].size;
            remaining = (remaining > ents[i].size) ? (remaining - ents[i].size) : 0ULL;
        } else {
            st.kept_files++;
        }
    }

    free(ents);
    if (st.pruned_files > 0u) {
        klog("hotd: deb-gc dir=%s total=%llu KiB kept=%u pruned=%u freed=%llu KiB\n",
            dir_path, (unsigned long long)(total_bytes / 1024ULL),
            st.kept_files, st.pruned_files,
            (unsigned long long)(st.freed_bytes / 1024ULL));
    }
    if (stats_out != NULL) *stats_out = st;
}

/* Pass 10c: Recursive watermark-gated reset of strictly regeneratable cache trees (preserves root dir) */
#ifdef HOTD_HOST_TEST
void hotd_prune_cache_tree_watermark(const char *dir_path, uint64_t watermark_bytes,
    struct hotd_tracev3_stats *stats_out);
#else
static
#endif
void hotd_prune_cache_tree_watermark(const char *dir_path, uint64_t watermark_bytes,
    struct hotd_tracev3_stats *stats_out)
{
    struct hotd_tracev3_stats st;
    memset(&st, 0, sizeof(st));
    if (dir_path == NULL || dir_path[0] == '\0' || watermark_bytes == 0ULL) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct stat dst;
    if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    dev_t root_dev = dst.st_dev;

    uint64_t total_bytes = 0ULL;
    uint32_t reg_files = 0u;
    hotd_dir_tree_bytes_samedev(dir_path, root_dev, 0, &total_bytes, &reg_files);
    if (total_bytes <= watermark_bytes) {
        st.kept_files = reg_files;
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    DIR *d = opendir(dir_path);
    if (d != NULL) {
        uint32_t rm_dirs = 0u;
        struct dirent *de;
        char child[512];
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            int n = snprintf(child, sizeof(child), "%s/%s", dir_path, de->d_name);
            if (n <= 0 || (size_t)n >= sizeof(child)) continue;
            (void)hotd_rm_tree_samedev(child, root_dev, 0, &rm_dirs, &st.pruned_files, &st.freed_bytes);
        }
        closedir(d);
        if (st.pruned_files > 0u || rm_dirs > 0u) {
            klog("hotd: cache-tree-gc dir=%s total=%llu KiB wm=%llu KiB files=%u dirs=%u freed=%llu KiB\n",
                dir_path,
                (unsigned long long)(total_bytes / 1024ULL),
                (unsigned long long)(watermark_bytes / 1024ULL),
                st.pruned_files, rm_dirs,
                (unsigned long long)(st.freed_bytes / 1024ULL));
        }
    }
    if (stats_out != NULL) *stats_out = st;
}

/* Pass 13 (Wave 19): Bounded recursive oldest-first coresymbolicationd cache governance.
 * Complements Pass 7 (32 MiB top-level regular-file reset) by bounding nested cache shard
 * subdirectories (e.g. historical >170 MiB growth) at watermark_bytes (64 MiB) down to
 * target_bytes (32 MiB), deleting oldest immediate entries (files or subdirs, ranked by
 * newest subtree mtime) first while preserving recent shards, root dir, and skipping symlinks. */
static void hotd_dir_tree_stats_samedev(const char *path, dev_t root_dev, int depth,
    uint64_t *total_bytes, uint32_t *reg_files, time_t *newest_mtime)
{
    if (depth > 8) return;
    struct stat st;
    if (lstat(path, &st) != 0 || st.st_dev != root_dev) return;
    if (S_ISREG(st.st_mode)) {
        uint64_t sz = st.st_size > 0 ? (uint64_t)st.st_size : 0ULL;
        if (total_bytes != NULL) {
            if (UINT64_MAX - *total_bytes < sz) {
                *total_bytes = UINT64_MAX;
            } else {
                *total_bytes += sz;
            }
        }
        if (reg_files != NULL) (*reg_files)++;
        if (newest_mtime != NULL && st.st_mtime > *newest_mtime) {
            *newest_mtime = st.st_mtime;
        }
        return;
    }
    if (!S_ISDIR(st.st_mode)) return;
    if (newest_mtime != NULL && st.st_mtime > *newest_mtime) {
        *newest_mtime = st.st_mtime;
    }

    DIR *d = opendir(path);
    if (d == NULL) return;
    struct dirent *de;
    char child[512];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        int n = snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) continue;
        hotd_dir_tree_stats_samedev(child, root_dev, depth + 1, total_bytes, reg_files, newest_mtime);
    }
    closedir(d);
}

#ifdef HOTD_HOST_TEST
void hotd_prune_coresymbolication_tree_oldest_first(const char *dir_path,
    uint64_t watermark_bytes, uint64_t target_bytes, struct hotd_tracev3_stats *stats_out);
#else
static
#endif
void hotd_prune_coresymbolication_tree_oldest_first(const char *dir_path,
    uint64_t watermark_bytes, uint64_t target_bytes, struct hotd_tracev3_stats *stats_out)
{
    struct hotd_tracev3_stats st;
    memset(&st, 0, sizeof(st));
    if (dir_path == NULL || dir_path[0] == '\0' || watermark_bytes == 0ULL) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    if (target_bytes > watermark_bytes) {
        target_bytes = watermark_bytes;
    }

    struct stat dst;
    if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    dev_t root_dev = dst.st_dev;

    struct csym_ent {
        char     name[192];
        time_t   mtime;
        uint64_t bytes;
        uint32_t files;
        bool     is_dir;
    };
    const uint32_t max_ents = 512u;
    struct csym_ent *ents = (struct csym_ent *)calloc(max_ents, sizeof(*ents));
    if (ents == NULL) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    uint32_t count = 0u;
    uint64_t total_bytes = 0ULL;
    uint32_t total_files = 0u;
    DIR *d = opendir(dir_path);
    if (d == NULL) {
        free(ents);
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    struct dirent *de;
    char full[512];
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        size_t nlen = strlen(de->d_name);
        if (nlen == 0u || nlen >= sizeof(ents[0].name)) continue;
        int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
        struct stat est;
        if (lstat(full, &est) != 0 || est.st_dev != root_dev) continue;
        if (!S_ISREG(est.st_mode) && !S_ISDIR(est.st_mode)) continue;

        uint64_t eb = 0ULL;
        uint32_t ef = 0u;
        time_t em = est.st_mtime;
        bool is_dir = S_ISDIR(est.st_mode);
        if (is_dir) {
            hotd_dir_tree_stats_samedev(full, root_dev, 0, &eb, &ef, &em);
        } else {
            eb = est.st_size > 0 ? (uint64_t)est.st_size : 0ULL;
            ef = 1u;
        }
        if (UINT64_MAX - total_bytes < eb) {
            total_bytes = UINT64_MAX;
        } else {
            total_bytes += eb;
        }
        total_files += ef;
        if (count < max_ents) {
            memcpy(ents[count].name, de->d_name, nlen + 1u);
            ents[count].mtime = em;
            ents[count].bytes = eb;
            ents[count].files = ef;
            ents[count].is_dir = is_dir;
            count++;
        }
    }
    closedir(d);

    if (total_bytes <= watermark_bytes) {
        st.kept_files = total_files;
        free(ents);
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    /* Insertion sort ascending by (mtime, name) so oldest shards are reclaimed first */
    for (uint32_t i = 1u; i < count; i++) {
        struct csym_ent key = ents[i];
        uint32_t j = i;
        while (j > 0u &&
               (ents[j - 1u].mtime > key.mtime ||
                (ents[j - 1u].mtime == key.mtime && strcmp(ents[j - 1u].name, key.name) > 0))) {
            ents[j] = ents[j - 1u];
            j--;
        }
        ents[j] = key;
    }

    uint64_t remaining = total_bytes;
    uint32_t rm_dirs = 0u;
    for (uint32_t i = 0u; i < count; i++) {
        if (remaining <= target_bytes) {
            st.kept_files += ents[i].files;
            continue;
        }
        int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, ents[i].name);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) {
            st.kept_files += ents[i].files;
            continue;
        }
        if (ents[i].is_dir) {
            uint32_t sub_files = 0u;
            uint64_t sub_freed = 0ULL;
            (void)hotd_rm_tree_samedev(full, root_dev, 0, &rm_dirs, &sub_files, &sub_freed);
            st.pruned_files += sub_files;
            st.freed_bytes += sub_freed;
            remaining = (remaining > sub_freed) ? (remaining - sub_freed) : 0ULL;
        } else {
            if (unlink(full) == 0) {
                st.pruned_files++;
                st.freed_bytes += ents[i].bytes;
                remaining = (remaining > ents[i].bytes) ? (remaining - ents[i].bytes) : 0ULL;
            } else {
                st.kept_files += ents[i].files;
            }
        }
    }

    free(ents);
    if (st.pruned_files > 0u || rm_dirs > 0u) {
        klog("hotd: coresym-tree-gc dir=%s total=%llu KiB wm=%llu KiB tgt=%llu KiB kept=%u pruned=%u dirs=%u freed=%llu KiB\n",
            dir_path,
            (unsigned long long)(total_bytes / 1024ULL),
            (unsigned long long)(watermark_bytes / 1024ULL),
            (unsigned long long)(target_bytes / 1024ULL),
            st.kept_files, st.pruned_files, rm_dirs,
            (unsigned long long)(st.freed_bytes / 1024ULL));
    }
    if (stats_out != NULL) *stats_out = st;
}

/* Pass 11: Bounded sysdiagnose archive retention (strictly top-level sysdiagnose_*.tar.gz/.xz/.tgz) */
static bool hotd_is_sysdiagnose_archive(const char *name)
{
    if (name == NULL || name[0] == '\0' || name[0] == '.') return false;
    size_t len = strlen(name);
    if (len < 18u || len >= 192u) return false;
    if (strchr(name, '/') != NULL) return false;
    if (strncmp(name, "sysdiagnose_", 12u) != 0) return false;
    return hotd_has_suffix(name, len, ".tar.gz") ||
           hotd_has_suffix(name, len, ".tar.xz") ||
           hotd_has_suffix(name, len, ".tgz");
}

#ifdef HOTD_HOST_TEST
void hotd_prune_sysdiagnose_archives(const char *dir_path, uint32_t keep_count,
    struct hotd_tracev3_stats *stats_out);
#else
static
#endif
void hotd_prune_sysdiagnose_archives(const char *dir_path, uint32_t keep_count,
    struct hotd_tracev3_stats *stats_out)
{
    struct hotd_tracev3_stats st;
    memset(&st, 0, sizeof(st));
    if (dir_path == NULL || dir_path[0] == '\0' || keep_count == 0u) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct stat dst;
    if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    dev_t root_dev = dst.st_dev;

    struct sd_ent {
        char     name[192];
        time_t   mtime;
        uint64_t size;
    };
    const uint32_t max_ents = 256u;
    struct sd_ent *ents = (struct sd_ent *)calloc(max_ents, sizeof(*ents));
    if (ents == NULL) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    uint32_t count = 0u;
    DIR *d = opendir(dir_path);
    if (d != NULL) {
        struct dirent *de;
        char full[512];
        while ((de = readdir(d)) != NULL && count < max_ents) {
            if (!hotd_is_sysdiagnose_archive(de->d_name)) continue;
            int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
            if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
            struct stat est;
            if (lstat(full, &est) != 0 || !S_ISREG(est.st_mode) || est.st_dev != root_dev) continue;
            snprintf(ents[count].name, sizeof(ents[count].name), "%s", de->d_name);
            ents[count].mtime = est.st_mtime;
            ents[count].size = est.st_size > 0 ? (uint64_t)est.st_size : 0ULL;
            count++;
        }
        closedir(d);
    }

    for (uint32_t i = 1u; i < count; i++) {
        struct sd_ent key = ents[i];
        uint32_t j = i;
        while (j > 0u) {
            bool newer = (key.mtime > ents[j - 1u].mtime) ||
                         (key.mtime == ents[j - 1u].mtime && strcmp(key.name, ents[j - 1u].name) > 0);
            if (!newer) break;
            ents[j] = ents[j - 1u];
            j--;
        }
        ents[j] = key;
    }

    st.kept_files = count < keep_count ? count : keep_count;
    char target[512];
    for (uint32_t i = keep_count; i < count; i++) {
        int tn = snprintf(target, sizeof(target), "%s/%s", dir_path, ents[i].name);
        if (tn <= 0 || (size_t)tn >= sizeof(target)) continue;
        if (unlink(target) == 0) {
            st.pruned_files++;
            st.freed_bytes += ents[i].size;
        }
    }

    free(ents);
    if (st.pruned_files > 0u) {
        klog("hotd: sysdiag-gc dir=%s kept=%u pruned=%u freed=%llu KiB\n",
            dir_path, st.kept_files, st.pruned_files,
            (unsigned long long)(st.freed_bytes / 1024ULL));
    }
    if (stats_out != NULL) *stats_out = st;
}

/* Pass 12: Bounded diagnostics/timesync/<hex>.timesync retention (never touches .migrated/symlinks) */
static bool hotd_is_timesync_name(const char *name)
{
    if (name == NULL || name[0] == '\0' || name[0] == '.') return false;
    size_t len = strlen(name);
    if (len < 17u || len > 25u) return false; /* 8..16 hex digits + ".timesync" (9) */
    if (!hotd_has_suffix(name, len, ".timesync")) return false;
    size_t hex_len = len - 9u;
    for (size_t i = 0u; i < hex_len; i++) {
        if (!hotd_is_hex_ch(name[i])) return false;
    }
    return true;
}

#ifdef HOTD_HOST_TEST
void hotd_prune_timesync_dir(const char *dir_path, uint32_t keep_count,
    struct hotd_tracev3_stats *stats_out);
#else
static
#endif
void hotd_prune_timesync_dir(const char *dir_path, uint32_t keep_count,
    struct hotd_tracev3_stats *stats_out)
{
    struct hotd_tracev3_stats st;
    memset(&st, 0, sizeof(st));
    if (dir_path == NULL || dir_path[0] == '\0' || keep_count == 0u) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    struct stat dst;
    if (lstat(dir_path, &dst) != 0 || !S_ISDIR(dst.st_mode)) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }
    dev_t root_dev = dst.st_dev;

    struct ts_ent {
        char     name[32];
        uint64_t size;
    };
    const uint32_t max_ents = 512u;
    struct ts_ent *ents = (struct ts_ent *)calloc(max_ents, sizeof(*ents));
    if (ents == NULL) {
        if (stats_out != NULL) *stats_out = st;
        return;
    }

    uint32_t count = 0u;
    DIR *d = opendir(dir_path);
    if (d != NULL) {
        struct dirent *de;
        char full[512];
        while ((de = readdir(d)) != NULL && count < max_ents) {
            if (!hotd_is_timesync_name(de->d_name)) continue;
            if (strlen(de->d_name) >= sizeof(ents[0].name)) continue;
            int fn = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
            if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
            struct stat est;
            if (lstat(full, &est) != 0 || !S_ISREG(est.st_mode) || est.st_dev != root_dev) continue;
            snprintf(ents[count].name, sizeof(ents[count].name), "%s", de->d_name);
            ents[count].size = est.st_size > 0 ? (uint64_t)est.st_size : 0ULL;
            count++;
        }
        closedir(d);
    }

    /* Sort descending by (strlen, strcmp) so highest boot sequence numbers stay first */
    for (uint32_t i = 1u; i < count; i++) {
        struct ts_ent key = ents[i];
        size_t klen = strlen(key.name);
        uint32_t j = i;
        while (j > 0u) {
            size_t plen = strlen(ents[j - 1u].name);
            bool newer = (klen > plen) || (klen == plen && strcmp(key.name, ents[j - 1u].name) > 0);
            if (!newer) break;
            ents[j] = ents[j - 1u];
            j--;
        }
        ents[j] = key;
    }

    st.kept_files = count < keep_count ? count : keep_count;
    char target[512];
    for (uint32_t i = keep_count; i < count; i++) {
        int tn = snprintf(target, sizeof(target), "%s/%s", dir_path, ents[i].name);
        if (tn <= 0 || (size_t)tn >= sizeof(target)) continue;
        if (unlink(target) == 0) {
            st.pruned_files++;
            st.freed_bytes += ents[i].size;
        }
    }

    free(ents);
    if (st.pruned_files > 0u) {
        klog("hotd: timesync-gc dir=%s kept=%u pruned=%u freed=%llu KiB\n",
            dir_path, st.kept_files, st.pruned_files,
            (unsigned long long)(st.freed_bytes / 1024ULL));
    }
    if (stats_out != NULL) *stats_out = st;
}

static void hotd_log_var_space_summary(const char *mount_path)
{
    if (mount_path == NULL || mount_path[0] == '\0') return;
    struct statvfs vfs;
    if (statvfs(mount_path, &vfs) != 0) return;
    uint64_t fr = vfs.f_frsize ? (uint64_t)vfs.f_frsize : (uint64_t)vfs.f_bsize;
    if (fr == 0ULL) return;
    uint64_t total_b = (uint64_t)vfs.f_blocks * fr;
    uint64_t bfree = (uint64_t)vfs.f_bfree;
    uint64_t used_b = ((uint64_t)vfs.f_blocks > bfree) ? (((uint64_t)vfs.f_blocks - bfree) * fr) : 0ULL;
    uint64_t avail_b = (uint64_t)vfs.f_bavail * fr;
    klog("hotd: var-space path=%s total=%llu MiB used=%llu MiB avail=%llu MiB\n",
        mount_path,
        (unsigned long long)(total_b / (1024ULL * 1024ULL)),
        (unsigned long long)(used_b / (1024ULL * 1024ULL)),
        (unsigned long long)(avail_b / (1024ULL * 1024ULL)));
}

static int hotd_run_var_space_audit(const char *mount_path)
{
    const char *mp = (mount_path && mount_path[0]) ? mount_path : "/private/var";
    struct statvfs vfs;
    if (statvfs(mp, &vfs) == 0) {
        uint64_t fr = vfs.f_frsize ? (uint64_t)vfs.f_frsize : (uint64_t)vfs.f_bsize;
        uint64_t total_b = (uint64_t)vfs.f_blocks * fr;
        uint64_t bfree = (uint64_t)vfs.f_bfree;
        uint64_t used_b = ((uint64_t)vfs.f_blocks > bfree) ? (((uint64_t)vfs.f_blocks - bfree) * fr) : 0ULL;
        uint64_t avail_b = (uint64_t)vfs.f_bavail * fr;
        printf("VAR_SPACE path=%s total_mib=%llu used_mib=%llu avail_mib=%llu\n",
            mp,
            (unsigned long long)(total_b / (1024ULL * 1024ULL)),
            (unsigned long long)(used_b / (1024ULL * 1024ULL)),
            (unsigned long long)(avail_b / (1024ULL * 1024ULL)));
    }
    static const char *const kAuditDirs[] = {
        "/private/var/.CacheDeleteDiscardedCaches",
        "/private/var/dirs_cleaner",
        "/private/var/mobile/dirs_cleaner",
        "/private/var/mobile/Library/Caches/com.apple.CacheDeleteAppContainerCaches.deathrow",
        "/private/var/mobile/Library/Caches/com.apple.CacheDeleteAppContainerCaches.discardedCaches",
        "/private/var/mobile/Library/Caches/com.apple.cache_delete/com.apple.CacheDeleteAppContainerCaches.discardedCaches",
        "/private/var/MobileSoftwareUpdate",
        "/private/var/MobileAsset/AssetsV2/com_apple_MobileAsset_SoftwareUpdate",
        "/private/var/mobile/Library/AssetsV2/com_apple_MobileAsset_SoftwareUpdate",
        "/private/var/installd/Library/Caches/com.apple.mobile.installd.staging",
        "/private/var/jb/var/cache/apt/archives",
        "/private/var/mobile/Library/Caches/GeoServices",
        "/private/var/mobile/Library/Caches/com.apple.amsengagementd",
        "/private/var/mobile/Library/Caches/com.apple.AppleMediaServices",
        "/private/var/mobile/Library/Caches/com.apple.Photos",
        "/private/var/mobile/Library/Caches/RedwoodMetal",
        "/private/var/root/Library/Caches/com.apple.coresymbolicationd",
        "/private/var/mobile/Library/Logs/CrashReporter",
        "/private/var/mobile/Library/Logs/CrashReporter/Retired",
        "/private/var/logs/CrashReporter",
        "/private/var/db/sysdiagnose",
        "/private/var/db/diagnostics",
        "/private/var/db/diagnostics/timesync",
        "/private/var/db/systemstats",
        "/private/var/mobile/tmp",
        "/private/var/containers",
        "/private/var/mobile/Media",
        "/private/var/jb",
    };
    for (size_t i = 0u; i < sizeof(kAuditDirs) / sizeof(kAuditDirs[0]); i++) {
        struct stat st;
        if (lstat(kAuditDirs[i], &st) != 0 || !S_ISDIR(st.st_mode)) continue;
        uint64_t bytes = 0ULL;
        uint32_t files = 0u;
        hotd_dir_tree_bytes_samedev(kAuditDirs[i], st.st_dev, 0, &bytes, &files);
        printf("VAR_AUDIT kib=%llu files=%u path=%s\n",
            (unsigned long long)(bytes / 1024ULL), files, kAuditDirs[i]);
    }
    return 0;
}

#ifndef HOTD_HOST_TEST
int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--gc-var-audit") == 0) {
        const char *mp = (argc >= 3 && argv[2][0] != '\0') ? argv[2] : "/private/var";
        return hotd_run_var_space_audit(mp);
    }
    if (argc >= 2 && strcmp(argv[1], "--prune-gpu-caches") == 0) {
        struct hotd_cache_gc_stats st;
        const char *root = (argc >= 3 && argv[2][0] != '\0') ? argv[2] : "/private/var/mobile/Library/Caches";
        hotd_prune_stale_gpu_caches(root, &st);
        printf("GPU_CACHE_GC kept=%s pruned_rt=%u legacy=%u dirs=%u files=%u freed_kib=%llu\n",
            st.kept_name[0] ? st.kept_name : "none",
            st.pruned_runtime_dirs, st.pruned_legacy_shared,
            st.removed_dirs, st.removed_files,
            (unsigned long long)(st.freed_bytes / 1024ULL));
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--prune-coresym-cache") == 0) {
        struct hotd_tracev3_stats st;
        const char *root = (argc >= 3 && argv[2][0] != '\0')
            ? argv[2]
            : "/private/var/root/Library/Caches/com.apple.coresymbolicationd";
        hotd_prune_coresymbolication_tree_oldest_first(root,
            64ULL * 1024ULL * 1024ULL, 32ULL * 1024ULL * 1024ULL, &st);
        printf("CORESYM_CACHE_GC kept=%u pruned=%u freed_kib=%llu\n",
            st.kept_files, st.pruned_files,
            (unsigned long long)(st.freed_bytes / 1024ULL));
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--patch-clocks-only") == 0) {
        /* Patch & kernel-wire all 10 audio/haptic frameworks FIRST (outside launchd's 6 MB
         * Jetsam limit), then commit swift-clock as the completion sentinel for hotd daemon. */
        bool audio_ok = patch_audio_haptic_timebase("pre-launchd");
        if (audio_ok) {
            (void)patch_swift_concurrency_timebase();
        } else {
            klog("hotd: audio-clock[pre-launchd] incomplete; deferring swift-clock sentinel to daemon\n");
        }
        /* Reclaim stale GPU runtime-* shader caches, cap logs & bound diagnostic/symbol caches before launchd */
        hotd_prune_stale_gpu_caches("/private/var/mobile/Library/Caches", NULL);
        (void)hotd_rotate_oversized_log("/private/var/sapd.log", 2ULL * 1024ULL * 1024ULL, 64ULL * 1024ULL);
        (void)hotd_rotate_oversized_log("/private/var/anisetted.log", 2ULL * 1024ULL * 1024ULL, 64ULL * 1024ULL);
        (void)hotd_rotate_oversized_log("/private/var/hakios_clash/clashmgr.log", 2ULL * 1024ULL * 1024ULL, 64ULL * 1024ULL);
        (void)hotd_rotate_oversized_log("/private/var/hakios_clash/mihomo.log", 2ULL * 1024ULL * 1024ULL, 64ULL * 1024ULL);
        hotd_prune_tracev3_dir("/private/var/db/diagnostics/Persist", 4u, NULL);
        hotd_prune_tracev3_dir("/private/var/db/diagnostics/Special", 8u, NULL);
        hotd_prune_tracev3_dir("/private/var/db/diagnostics/Signpost", 4u, NULL);
        hotd_prune_tracev3_dir("/private/var/db/diagnostics/HighVolume", 2u, NULL);
        hotd_prune_systemstats_dir("/private/var/db/systemstats", 6u, NULL);
        hotd_prune_coresymbolication_cache("/private/var/root/Library/Caches/com.apple.coresymbolicationd",
            32ULL * 1024ULL * 1024ULL, NULL);
        hotd_prune_coresymbolication_tree_oldest_first("/private/var/root/Library/Caches/com.apple.coresymbolicationd",
            64ULL * 1024ULL * 1024ULL, 32ULL * 1024ULL * 1024ULL, NULL);
        hotd_prune_crash_reports_dir("/private/var/mobile/Library/Logs/CrashReporter", 24u, NULL);
        /* v57 Pass 9..12: Reclaim HFSX-stranded CacheDelete trash, dead OTA assets, installd temp.* orphans,
         * oversized apt .deb / regeneratable system caches, retired/system crash logs, sysdiagnose & timesync. */
        hotd_prune_dir_tree_contents_safe("/private/var/.CacheDeleteDiscardedCaches", NULL);
        hotd_prune_dir_tree_contents_safe("/private/var/dirs_cleaner", NULL);
        hotd_prune_dir_tree_contents_safe("/private/var/mobile/dirs_cleaner", NULL);
        hotd_prune_dir_tree_contents_safe("/private/var/mobile/Library/Caches/com.apple.CacheDeleteAppContainerCaches.deathrow", NULL);
        hotd_prune_dir_tree_contents_safe("/private/var/mobile/Library/Caches/com.apple.CacheDeleteAppContainerCaches.discardedCaches", NULL);
        hotd_prune_dir_tree_contents_safe("/private/var/mobile/Library/Caches/com.apple.cache_delete/com.apple.CacheDeleteAppContainerCaches.discardedCaches", NULL);
        hotd_prune_dir_tree_contents_safe("/private/var/MobileSoftwareUpdate", NULL);
        hotd_prune_dir_tree_contents_safe("/private/var/MobileAsset/AssetsV2/com_apple_MobileAsset_SoftwareUpdate", NULL);
        hotd_prune_dir_tree_contents_safe("/private/var/mobile/Library/AssetsV2/com_apple_MobileAsset_SoftwareUpdate", NULL);
        hotd_prune_installd_staging_orphans("/private/var/installd/Library/Caches/com.apple.mobile.installd.staging", NULL);
        hotd_prune_deb_archives_watermark("/private/var/jb/var/cache/apt/archives",
            32ULL * 1024ULL * 1024ULL, 16ULL * 1024ULL * 1024ULL, NULL);
        hotd_prune_cache_tree_watermark("/private/var/mobile/Library/Caches/GeoServices",
            64ULL * 1024ULL * 1024ULL, NULL);
        hotd_prune_cache_tree_watermark("/private/var/mobile/Library/Caches/com.apple.amsengagementd",
            32ULL * 1024ULL * 1024ULL, NULL);
        hotd_prune_cache_tree_watermark("/private/var/mobile/Library/Caches/com.apple.AppleMediaServices",
            32ULL * 1024ULL * 1024ULL, NULL);
        hotd_prune_cache_tree_watermark("/private/var/mobile/Library/Caches/com.apple.Photos",
            48ULL * 1024ULL * 1024ULL, NULL);
        hotd_prune_crash_reports_dir("/private/var/mobile/Library/Logs/CrashReporter/Retired", 16u, NULL);
        hotd_prune_crash_reports_dir("/private/var/logs/CrashReporter", 16u, NULL);
        hotd_prune_sysdiagnose_archives("/private/var/db/sysdiagnose", 1u, NULL);
        hotd_prune_timesync_dir("/private/var/db/diagnostics/timesync", 16u, NULL);
        hotd_log_var_space_summary("/private/var");
        return 0;
    }
    signal(SIGPIPE, SIG_IGN);
    {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_term_signal;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0; /* no SA_RESTART so blocking /dev/redwood-usb read exits immediately on SIGTERM */
        (void)sigaction(SIGTERM, &sa, NULL);
        (void)sigaction(SIGINT, &sa, NULL);
    }
    hotd_configure_interactive_policy();
    crc32_init();
    for (uint32_t i = 0; i < HOT_MAX_TUNNELS; i++) g_tunnels[i].fd = -1;
    start_time = time(NULL);
    /* Verify swift-clock (small ~1 MB footprint). When --patch-clocks-only already ran before
     * launchd, swift-clock returns status==1, proving all 10 audio/haptic frameworks are already
     * kernel-wired so the 6 MB Jetsam-capped hotd daemon does NOT dlopen those 10 frameworks. */
    int swift_st = patch_swift_concurrency_timebase();
    if (swift_st == 1) {
        klog("hotd: audio-clock[daemon]: already wired pre-launchd (skipping 10-lib dlopen)\n");
    } else {
        pid_t cp = fork();
        if (cp == 0) {
            (void)patch_audio_haptic_timebase("daemon");
            _exit(0);
        } else if (cp > 0) {
            int wst = 0;
            while (waitpid(cp, &wst, 0) < 0 && errno == EINTR) {}
        } else {
            (void)patch_audio_haptic_timebase("daemon");
        }
    }
    ensure_writable_redwood_lib();
    klog("hotd: starting (pid=%d, dev=%s, qos=interactive)\n", (int)getpid(), HOT_DEV_PATH);

    while (!g_stop) {
        int fd = open(HOT_DEV_PATH, O_RDWR);
        if (fd < 0) {
            if (g_stop) break;
            sleep(1);
            continue;
        }
        klog("hotd: attached %s\n", HOT_DEV_PATH);
        hotd_serve_fd(fd);
        close(fd);
        if (g_stop) break;
        sleep(1);
    }
    klog("hotd: exiting cleanly on shutdown signal\n");
    return 0;
}
#endif /* !HOTD_HOST_TEST */
