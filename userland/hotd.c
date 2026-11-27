/*
 * /redwood/bin/hotd: High-speed USB hot-update, file transfer, exec & respring daemon for NX789J iOS 26.
 * Talks binary HOT1/HOTR protocol over /dev/redwood-usb (DWC3 Port 1).
 */
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <mach/mach_time.h>
#include <mach-o/loader.h>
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
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#define HOT_DEV_PATH "/dev/redwood-usb"
#define HOT_MAX_PAYLOAD (512u * 1024u)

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
    int fd = open("/dev/console", O_WRONLY);
    if (fd >= 0) {
        (void)write(fd, msg, (size_t)n);
        close(fd);
    }
}

static int read_exact(int fd, uint8_t *buf, size_t n)
{
    size_t off = 0;
    while (off < n) {
        if (g_stop) return -1;
        ssize_t r = read(fd, buf + off, n - off);
        if (r > 0) {
            off += (size_t)r;
        } else if (r == 0) {
            if (g_stop) return -1;
            usleep(1000);
        } else {
            if (errno == EINTR) {
                if (g_stop) return -1;
                continue;
            }
            if (errno == EAGAIN) continue;
            return -1;
        }
    }
    return 0;
}

static int write_exact(int fd, const uint8_t *buf, size_t n)
{
    size_t off = 0;
    while (off < n) {
        if (g_stop) return -1;
        ssize_t w = write(fd, buf + off, n - off);
        if (w > 0) {
            off += (size_t)w;
        } else if (w < 0) {
            if (errno == EINTR) {
                if (g_stop) return -1;
                continue;
            }
            if (errno == EAGAIN) continue;
            return -1;
        }
    }
    return 0;
}

static int read_frame_magic(int fd)
{
    static const uint8_t want[4] = {'H', 'O', 'T', '1'};
    size_t matched = 0;
    uint8_t b;
    while (matched < 4u) {
        if (read_exact(fd, &b, 1u) < 0) return -1;
        if (b == want[matched]) {
            matched++;
        } else {
            matched = (b == want[0]) ? 1u : 0u;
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
    if (write_exact(fd, (const uint8_t *)&hdr, sizeof(hdr)) < 0) return -1;
    if (len > 0 && write_exact(fd, (const uint8_t *)payload, len) < 0) return -1;
    return 0;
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
    uint64_t fsz = (uint64_t)st.st_size;
    memcpy(rep_buf, &fsz, 8);
    ssize_t got = 0;
    if (max_len > 0 && off < fsz) {
        got = pread(rfd, rep_buf + 8, max_len, (off_t)off);
        if (got < 0) {
            int e = errno;
            close(rfd);
            send_text(fd, seq, (uint32_t)e, "pread: %s", strerror(e));
            return;
        }
    }
    close(rfd);
    send_reply(fd, seq, 0, rep_buf, (uint32_t)(8 + got));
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
    char base[600];
    snprintf(base, sizeof(base), "/private/var/redwood-lib-orig/%s",
             strncmp(path, "/redwood/lib/", 13) == 0 ? path + 13 : path + 9);
    struct stat st;
    if (lstat(base, &st) < 0) {
        snprintf(base, sizeof(base), "/private/preboot/redwood/%s", path + 9);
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

static void handle_run(int fd, uint32_t seq, const uint8_t *p, uint32_t len)
{
    if (len == 0 || len >= 4096u) {
        send_text(fd, seq, EINVAL, "bad argv");
        return;
    }
    char argbuf[4096];
    memcpy(argbuf, p, len);
    argbuf[len] = '\0';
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

    int pfd[2];
    if (pipe(pfd) < 0) {
        send_text(fd, seq, (uint32_t)errno, "pipe failed");
        return;
    }
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addclose(&fa, pfd[0]);
    posix_spawn_file_actions_adddup2(&fa, pfd[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&fa, pfd[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&fa, pfd[1]);

    pid_t pid = 0;
    int rc = posix_spawn(&pid, argv[0], &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(pfd[1]);
    if (rc != 0) {
        close(pfd[0]);
        send_text(fd, seq, (uint32_t)rc, "posix_spawn %s failed: %s", argv[0], strerror(rc));
        return;
    }

    /* Collect up to 256 KiB output with 20s timeout */
    size_t used = 4;
    size_t cap = 256u * 1024u;
    struct timeval tv0, tv1;
    gettimeofday(&tv0, NULL);
    for (;;) {
        if (g_stop) {
            kill(pid, SIGKILL);
            break;
        }
        gettimeofday(&tv1, NULL);
        long elapsed_ms = (tv1.tv_sec - tv0.tv_sec) * 1000L + (tv1.tv_usec - tv0.tv_usec) / 1000L;
        if (elapsed_ms >= 20000L) {
            kill(pid, SIGKILL);
            break;
        }
        struct pollfd pf = { .fd = pfd[0], .events = POLLIN };
        int pr = poll(&pf, 1, 200);
        if (pr < 0 && errno == EINTR) {
            if (g_stop) {
                kill(pid, SIGKILL);
                break;
            }
            continue;
        }
        if (pr > 0) {
            ssize_t r = read(pfd[0], rep_buf + used, (cap - used > 4096) ? 4096 : (cap - used));
            if (r > 0) {
                used += (size_t)r;
                if (used >= cap) break;
            } else if (r == 0) {
                break;
            }
        }
    }
    close(pfd[0]);
    int wstat = 0;
    (void)waitpid(pid, &wstat, 0);
    int32_t exit_code = WIFEXITED(wstat) ? (int32_t)WEXITSTATUS(wstat) : -WTERMSIG(wstat);
    memcpy(rep_buf, &exit_code, 4);
    send_reply(fd, seq, 0, rep_buf, (uint32_t)used);
}

static int copy_tree_hot(const char *src_dir, const char *dst_dir)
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
        snprintf(sp, sizeof(sp), "%s/%s", src_dir, de->d_name);
        snprintf(dp, sizeof(dp), "%s/%s", dst_dir, de->d_name);
        struct stat st;
        if (lstat(sp, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (copy_tree_hot(sp, dp) != 0) { free(buf); closedir(d); return -1; }
        } else if (S_ISLNK(st.st_mode)) {
            char lnk[512] = {0};
            ssize_t n = readlink(sp, lnk, sizeof(lnk) - 1);
            if (n > 0) { unlink(dp); symlink(lnk, dp); }
        } else if (S_ISREG(st.st_mode)) {
            int rfd = open(sp, O_RDONLY);
            int wfd = open(dp, O_WRONLY | O_CREAT | O_TRUNC, st.st_mode & 0777);
            if (rfd < 0 || wfd < 0) {
                if (rfd >= 0) close(rfd);
                if (wfd >= 0) close(wfd);
                free(buf); closedir(d); return -1;
            }
            ssize_t r;
            while ((r = read(rfd, buf, 262144)) > 0) {
                ssize_t off = 0;
                while (off < r) {
                    ssize_t w = write(wfd, buf + off, (size_t)(r - off));
                    if (w <= 0) break;
                    off += w;
                }
            }
            fchmod(wfd, st.st_mode & 0777);
            close(rfd);
            close(wfd);
        }
    }
    free(buf);
    closedir(d);
    return 0;
}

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

static void ensure_writable_redwood_lib(void)
{
    int tfd = open("/redwood/lib/.hot_probe", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (tfd >= 0) {
        close(tfd);
        unlink("/redwood/lib/.hot_probe");
        return;
    }
    if (errno != EROFS) return;
    if (copy_tree_hot("/redwood/lib", "/private/var/redwood-lib-orig") != 0) return;
    if (mount("ramfs", "/redwood/lib", 0, NULL) != 0) return;
    mirror_symlinks_hot("/private/var/redwood-lib-orig", "/redwood/lib");
    klog("hotd: mounted writable ramfs overlay on /redwood/lib\n");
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
static void patch_swift_concurrency_timebase(void)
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
        return;
    }
    if (tb.numer == 125u && tb.denom == 3u) {
        return;
    }
    uint32_t expected[9];
    if (!build_expected_swift_patch(expected, tb.numer, tb.denom)) {
        klog("hotd: swift-clock: unsupported timebase %u/%u\n", tb.numer, tb.denom);
        return;
    }

    if (!s_swift_handle) {
        s_swift_handle = dlopen("/usr/lib/swift/libswift_Concurrency.dylib", RTLD_LAZY);
    }
    void *sym = dlsym(s_swift_handle ? s_swift_handle : RTLD_DEFAULT, "swift_task_enqueueGlobal");
    Dl_info dli;
    if (!sym || !dladdr(sym, &dli) || !dli.dli_fbase) {
        klog("hotd: swift-clock: libswift_Concurrency symbol lookup failed\n");
        return;
    }
    const struct mach_header_64 *mh = (const struct mach_header_64 *)dli.dli_fbase;
    if (mh->magic != MH_MAGIC_64) {
        klog("hotd: swift-clock: unexpected mach header 0x%x\n", mh->magic);
        return;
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
        return;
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
        return;
    }

    int afd = open("/dev/redwood-audio", O_RDWR);
    if (afd < 0) {
        klog("hotd: swift-clock: open /dev/redwood-audio failed: %s\n", strerror(errno));
        return;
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
        return;
    }

    uintptr_t page_start = slot_a & ~(uintptr_t)0x3fffu;
    int mrc = mlock((const void *)page_start, 16384u);
    klog("hotd: swift-clock: status=%u hz=%llu a=0x%llx b=0x%llx mlock=%d(%s)\n",
         req.status, (unsigned long long)req.hz_applied,
         (unsigned long long)slot_a, (unsigned long long)slot_b,
         mrc, mrc == 0 ? "ok" : strerror(errno));
}

int main(void)
{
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
    crc32_init();
    start_time = time(NULL);
    ensure_writable_redwood_lib();
    patch_swift_concurrency_timebase();
    klog("hotd: starting (pid=%d, dev=%s)\n", (int)getpid(), HOT_DEV_PATH);

    while (!g_stop) {
        int fd = open(HOT_DEV_PATH, O_RDWR);
        if (fd < 0) {
            if (g_stop) break;
            sleep(1);
            continue;
        }
        klog("hotd: attached %s\n", HOT_DEV_PATH);
        while (!g_stop) {
            if (read_frame_magic(fd) < 0) break;
            struct hot_req_hdr hdr;
            memcpy(hdr.magic, "HOT1", 4);
            if (read_exact(fd, ((uint8_t *)&hdr) + 4, sizeof(hdr) - 4) < 0) break;
            if (hdr.payload_len > HOT_MAX_PAYLOAD) {
                send_text(fd, hdr.seq, EMSGSIZE, "payload_len %u > max", hdr.payload_len);
                continue;
            }
            if (hdr.payload_len > 0) {
                if (read_exact(fd, req_buf, hdr.payload_len) < 0) break;
            }
            uint32_t calc = crc32_calc(req_buf, hdr.payload_len);
            if (calc != hdr.payload_crc32) {
                send_text(fd, hdr.seq, EILSEQ, "crc mismatch %08x!=%08x", calc, hdr.payload_crc32);
                continue;
            }

            switch (hdr.op) {
            case OP_PING:
                send_text(fd, hdr.seq, 0, "hotd-v1 pid=%d up=%lds",
                          (int)getpid(), (long)(time(NULL) - start_time));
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
            default:
                send_text(fd, hdr.seq, ENOSYS, "unknown op %u", hdr.op);
                break;
            }
        }
        upload_abort();
        close(fd);
        if (g_stop) break;
        sleep(1);
    }
    klog("hotd: exiting cleanly on shutdown signal\n");
    return 0;
}
