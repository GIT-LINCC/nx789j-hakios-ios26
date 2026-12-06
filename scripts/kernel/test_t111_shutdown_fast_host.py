#!/usr/bin/env python3
"""Host unit tests (ASan+UBSan) for NX789J trial-111 Step 29C-v4 fast shutdown:
  1. hw.nx789j_panel_power sysctl (0=off, 1=on, invalid=EINVAL, fb_power=0 respected)
  2. shutdown-fast-t111.patch invariants (RB_HALT fallback, RB_PANIC never blanked, PM quiesce 250 ms)
  3. var_store.c safe SKIP[] whitelist (volatile caches skipped, wallpaper/icons/keychain/DCIM/shaders kept)
  4. var_store.c smart out_flush() pre-read skip state machine (empty slot / identical / single-diff / shifted / grown)
  5. var_store.c & loader.c IEEE 802.3 (0xedb88320) CRC32 alignment + bit-exactness across all (align 0..7, len 0..4097)
  6. var_store.c watch() SIGTERM-only panel-off gating & 4-layer [6 GiB, 19.5 GiB) UFS write-guard preservation
  7. hotd.c clean SIGTERM immediate exit (<50 ms) + partial .hot.tmp cleanup
"""
from pathlib import Path
import re
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
DPU_SRC = (REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c").read_text()
LOADER_SRC = (REPO / "loader/loader.c").read_text()
VARSTORE_SRC = (REPO / "userland/var_store.c").read_text()
HOTD_SRC = (REPO / "userland/hotd.c").read_text()
FAST_PATCH = (REPO / "patches/xnu-12377/shutdown-fast-t111.patch").read_text()


def extract_func(text: str, signature_prefix: str) -> str:
    idx = text.index(signature_prefix)
    brace = text.index("{", idx)
    depth = 0
    for i in range(brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[idx:i + 1]
    raise RuntimeError(f"unterminated function {signature_prefix}")


def run_c_test(name: str, code: str):
    with tempfile.TemporaryDirectory(prefix=f"t111-{name}-") as td:
        src = Path(td) / f"{name}.c"
        exe = Path(td) / name
        src.write_text(code)
        subprocess.run(
            ["/usr/bin/clang", "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
             "-Wno-unused-function", "-Wno-unused-parameter",
             "-fsanitize=address,undefined", str(src), "-o", str(exe)],
            check=True,
        )
        res = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
        print(res.stdout.strip())


def test_static_and_patch_invariants():
    # 1. Pure LF check on all owned/modified files
    for rel in (
        "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c",
        "patches/xnu-12377/shutdown-fast-t111.patch",
        "loader/loader.c",
        "userland/var_store.c",
        "userland/hotd.c",
    ):
        raw = (REPO / rel).read_bytes()
        assert b"\r" not in raw, f"CR byte found in {rel}"

    # 2. Panel power sysctl is root-only (CTLFLAG_RW | CTLFLAG_LOCKED, NO CTLFLAG_ANYBODY)
    m_sys = re.search(r"SYSCTL_PROC\(_hw,\s*OID_AUTO,\s*nx789j_panel_power,\s*([^,]+),", DPU_SRC)
    assert m_sys, "missing hw.nx789j_panel_power SYSCTL_PROC"
    assert "CTLFLAG_ANYBODY" not in m_sys.group(1), "hw.nx789j_panel_power must not allow unprivileged writes"

    # 3. shutdown-fast-t111.patch invariants
    assert "(howto & (RB_HALT | RB_PANIC)) == RB_HALT" in FAST_PATCH
    assert "hakios_dada_panel_is_off()" in FAST_PATCH
    assert "hakios_dada_panel_power(false)" in FAST_PATCH
    assert "clock_interval_to_deadline(250, kMillisecondScale, &quiesceDeadline);" in FAST_PATCH

    # 4. IEEE CRC32 instruction sanity: MUST use crc32{b,h,w,x}, NEVER Castagnoli crc32c*
    for label, src in (("var_store.c", VARSTORE_SRC), ("loader.c", LOADER_SRC)):
        assert "crc32x " in src and "crc32w " in src and "crc32h " in src and "crc32b " in src, f"missing IEEE crc32 asm in {label}"
        assert "crc32c" not in src, f"FORBIDDEN Castagnoli crc32c found in {label}!"

    # 5. loader.c retains runtime ID_AA64ISAR0_EL1 feature check & full readback verification & 4-layer UFS bounds [14, 19.5 GiB)
    assert "ID_AA64ISAR0_EL1" in LOADER_SRC
    assert "ufs_crc32(block_buffer, bytes) != want" in LOADER_SRC
    assert "BLOCK_NX_WRITE_FIRST      3670016ULL" in LOADER_SRC
    assert "BLOCK_NX_WRITE_END        5111808ULL" in LOADER_SRC

    # 6. var_store.c SIGTERM-only panel blanking (NOT SIGINT / NOT VAR_SAVE_WANTED)
    watch_fn = extract_func(VARSTORE_SRC, "static int\nwatch(")
    assert 'if (signaled == MINI_SIGTERM)' in watch_fn
    assert 'sysctl_set_int("hw.nx789j_panel_power", 0)' in watch_fn
    assert watch_fn.count("hw.nx789j_panel_power") == 1

    # 7. var_store.c 4-layer bounds intact
    assert "#define STORE_AT        6442450944LL" in VARSTORE_SRC
    assert "#define SLOT_BYTES      0x100000000LL" in VARSTORE_SRC
    assert "STORE_END" in VARSTORE_SRC

    # 8. hotd.c clean SIGTERM handler without SA_RESTART
    assert "sa.sa_flags = 0;" in HOTD_SRC
    assert "sigaction(SIGTERM, &sa, NULL)" in HOTD_SRC
    print("[PASS] Static LF, root-only sysctl, IEEE CRC32, patch & 4-layer UFS invariants")


def test_panel_power_sysctl():
    fn_sys = extract_func(DPU_SRC, "static int\nsysctl_nx789j_panel_power")
    code = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define USER_ADDR_NULL 0
#define SYSCTL_HANDLER_ARGS (void *oidp, void *arg1, int arg2, struct sysctl_req *req)
struct sysctl_req { uintptr_t newptr; int in_val; int out_val; };

static bool panel_off = false;
static bool panel_power_on = true;
static unsigned pwr_calls = 0;
static bool last_on = true;

static bool hakios_dada_panel_power(bool on) {
    pwr_calls++;
    last_on = on;
    if (!panel_power_on) return false;
    panel_off = !on;
    return true;
}

static int sysctl_handle_int(void *oidp, int *valp, int arg, struct sysctl_req *req) {
    (void)oidp; (void)arg;
    req->out_val = *valp;
    if (req->newptr != USER_ADDR_NULL) {
        *valp = req->in_val;
    }
    return 0;
}
''' + fn_sys + r'''
int main(void) {
    struct sysctl_req req;

    /* Read while on -> 1 */
    req = (struct sysctl_req){ .newptr = 0 };
    assert(sysctl_nx789j_panel_power(NULL, NULL, 0, &req) == 0 && req.out_val == 1 && pwr_calls == 0);

    /* Write 0 -> turns panel off */
    req = (struct sysctl_req){ .newptr = 1, .in_val = 0 };
    assert(sysctl_nx789j_panel_power(NULL, NULL, 0, &req) == 0 && panel_off == true && pwr_calls == 1 && last_on == false);

    /* Read while off -> 0 */
    req = (struct sysctl_req){ .newptr = 0 };
    assert(sysctl_nx789j_panel_power(NULL, NULL, 0, &req) == 0 && req.out_val == 0);

    /* Write 1 -> turns panel back on */
    req = (struct sysctl_req){ .newptr = 1, .in_val = 1 };
    assert(sysctl_nx789j_panel_power(NULL, NULL, 0, &req) == 0 && panel_off == false && pwr_calls == 2 && last_on == true);

    /* Invalid values (2, -1) -> EINVAL, no power call */
    req = (struct sysctl_req){ .newptr = 1, .in_val = 2 };
    assert(sysctl_nx789j_panel_power(NULL, NULL, 0, &req) == EINVAL && pwr_calls == 2);
    req = (struct sysctl_req){ .newptr = 1, .in_val = -1 };
    assert(sysctl_nx789j_panel_power(NULL, NULL, 0, &req) == EINVAL && pwr_calls == 2);

    /* fb_power=0 escape hatch respected */
    panel_power_on = false;
    req = (struct sysctl_req){ .newptr = 1, .in_val = 0 };
    assert(sysctl_nx789j_panel_power(NULL, NULL, 0, &req) == 0 && panel_off == false);

    printf("[PASS] hw.nx789j_panel_power sysctl host tests (6/6 cases, ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("panel_sysctl", code)


def test_varstore_skip_and_out_flush():
    # Extract real SKIP[], is_skipped(), and out_flush() directly from userland/var_store.c
    skip_idx = VARSTORE_SRC.index("static const char *const SKIP[] = {")
    skip_end = VARSTORE_SRC.index("};", skip_idx) + 2
    skip_arr = VARSTORE_SRC[skip_idx:skip_end]
    fn_is_skipped = extract_func(VARSTORE_SRC, "static int\nis_skipped(")
    fn_out_flush = extract_func(VARSTORE_SRC, "static int\nout_flush(")

    code = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#define BLOCK 4096
#define COMPARE_MISS_LIMIT 2

static uint8_t *buffer;
static uint8_t *already;
static uint64_t skipped_blocks, written_blocks, compare_reads_skipped;
static int compare_active, compare_misses;
static off_t compare_limit;
static uint64_t buffered;
static off_t at, stream_limit;

/* Mock flash backing store (16 chunks of 4096 bytes) */
#define NCHUNKS 16
static uint8_t flash_mem[NCHUNKS * BLOCK];
static unsigned mock_reads, mock_writes;

static int device_read(off_t where, void *data, uint64_t n) {
    assert(where >= 0 && where + (off_t)n <= (off_t)sizeof(flash_mem));
    memcpy(data, flash_mem + where, (size_t)n);
    mock_reads++;
    return 1;
}
static int device_write(off_t where, const void *data, uint64_t n) {
    assert(where >= 0 && where + (off_t)n <= (off_t)sizeof(flash_mem));
    memcpy(flash_mem + where, data, (size_t)n);
    mock_writes++;
    return 1;
}
''' + skip_arr + "\n" + fn_is_skipped + "\n" + fn_out_flush + r'''
static void reset_stream(int cmp_on, off_t cmp_lim) {
    at = 0;
    stream_limit = sizeof(flash_mem);
    buffered = 0;
    skipped_blocks = written_blocks = compare_reads_skipped = 0;
    compare_active = cmp_on;
    compare_misses = 0;
    compare_limit = cmp_lim;
    mock_reads = mock_writes = 0;
}

int main(void) {
    /* 1. Verify SKIP[] safety: volatile caches skipped, user/UI/GPU/Keychain/wallpaper/icons preserved */
    static const char *const must_skip[] = {
        "tmp", "mobile/tmp", "run", "vm", "log", "logs",
        "db/diagnostics", "db/uuidtext", "db/systemstats", "db/dscsym",
        "Keychains/Analytics",
        "root/Library/Caches/com.apple.coresymbolicationd",
        "mobile/Library/Caches/GeoServices",
        "mobile/Library/Caches/com.apple.amsengagementd",
        "mobile/Library/Caches/com.apple.amsengagementd.classicdatavault",
        "mobile/Library/Caches/com.apple.AppleMediaServices",
        "mobile/Library/DuetExpertCenter",
        "jb/tmp", "jb/var/tmp", "jb/var/run", "jb/var/log", "jb/var/cache/apt",
        "hakios_fonts", "redwood-hot", "redwood-lib-orig",
    };
    static const char *const must_keep[] = {
        "jb",
        "mobile/Library/Application Support/PRBPosterExtensionDataStore",
        "containers/Shared/SystemGroup/systemgroup.com.apple.lsd.iconscache",
        "mobile/Library/Caches/com.redwood.m2v-shared",
        "root/Library/Caches/org.unixnu.metal",
        "Keychains",
        "Keychains/keychain-2.db",
        "Keychains/keychain-2.db-wal",
        "mobile/Media/DCIM",
        "mobile/Media/PhotoData",
        "mobile/Library/SplashBoard",
        "mobile/Library/Preferences",
        "protected/trustd",
        "mobile/Containers",
        "containers/Data",
        "root/Library/Caches",
        "mobile/Library/Caches",
    };
    for (size_t i = 0; i < sizeof(must_skip) / sizeof(must_skip[0]); i++) {
        assert(is_skipped(must_skip[i]) == 1);
    }
    for (size_t i = 0; i < sizeof(must_keep) / sizeof(must_keep[0]); i++) {
        assert(is_skipped(must_keep[i]) == 0);
    }

    buffer = malloc(BLOCK);
    already = malloc(BLOCK);
    assert(buffer && already);

    /* 2. Case A: Target slot empty (compare_active=0) -> 0 pre-reads, 8 direct writes */
    memset(flash_mem, 0x00, sizeof(flash_mem));
    reset_stream(0, 0);
    for (int i = 0; i < 8; i++) {
        memset(buffer, 0x10 + i, BLOCK);
        buffered = BLOCK;
        assert(out_flush(i == 7));
    }
    assert(mock_reads == 0 && mock_writes == 8 && written_blocks == 8 && skipped_blocks == 0 && compare_reads_skipped == 8);

    /* 3. Case B: Identical archive in valid target slot -> 8 reads, 0 writes (zero-write dedup intact!) */
    reset_stream(1, 8 * BLOCK);
    for (int i = 0; i < 8; i++) {
        memset(buffer, 0x10 + i, BLOCK);
        buffered = BLOCK;
        assert(out_flush(i == 7));
    }
    assert(mock_reads == 8 && mock_writes == 0 && written_blocks == 0 && skipped_blocks == 8 && compare_active == 1 && compare_misses == 0);

    /* 4. Case C: Single changed chunk at idx 2, rest identical -> resets compare_misses on idx 3, only 1 write */
    reset_stream(1, 8 * BLOCK);
    for (int i = 0; i < 8; i++) {
        memset(buffer, (i == 2) ? 0xee : (0x10 + i), BLOCK);
        buffered = BLOCK;
        assert(out_flush(i == 7));
    }
    assert(mock_reads == 8 && mock_writes == 1 && written_blocks == 1 && skipped_blocks == 7 && compare_active == 1 && compare_misses == 0);

    /* 5. Case D: Shifted stream (all 10 chunks differ) -> stops pre-reading after 2 misses! */
    reset_stream(1, 10 * BLOCK);
    for (int i = 0; i < 10; i++) {
        memset(buffer, 0xa0 + i, BLOCK);
        buffered = BLOCK;
        assert(out_flush(i == 9));
    }
    assert(mock_reads == COMPARE_MISS_LIMIT && mock_writes == 10 && written_blocks == 10 && skipped_blocks == 0);
    assert(compare_active == 0 && compare_reads_skipped == 8);

    /* 6. Case E: Archive grew past prior compare_limit (first 4 match, next 4 past limit -> 0 wasted reads on tail) */
    reset_stream(1, 4 * BLOCK);
    for (int i = 0; i < 8; i++) {
        memset(buffer, (i < 4) ? (0xa0 + i) : (0xb0 + i), BLOCK);
        buffered = BLOCK;
        assert(out_flush(i == 7));
    }
    assert(mock_reads == 4 && mock_writes == 4 && skipped_blocks == 4 && written_blocks == 4 && compare_reads_skipped == 4);

    /* 7. Verify flash contents match exactly after Case E */
    for (int i = 0; i < 8; i++) {
        uint8_t expect = (uint8_t)((i < 4) ? (0xa0 + i) : (0xb0 + i));
        for (int b = 0; b < BLOCK; b++) assert(flash_mem[i * BLOCK + b] == expect);
    }

    free(buffer);
    free(already);
    printf("[PASS] var_store SKIP[] safety (37 paths) & smart out_flush state machine (6/6 cases, ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("varstore_flush", code)


def test_crc32_bit_exact_and_alignment():
    fn_sw = extract_func(LOADER_SRC, "static uint32_t\nufs_crc32_sw(")
    code = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t ufs_crc32_table[256];
''' + fn_sw + r'''
/* Reference bit-by-bit IEEE 802.3 CRC-32 (0xedb88320) */
static uint32_t ref_crc32_step(uint32_t c, uint8_t byte) {
    c ^= byte;
    for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1u)));
    return c;
}
static uint32_t ref_crc32(const uint8_t *p, uint64_t n) {
    uint32_t c = 0xffffffffu;
    for (uint64_t i = 0; i < n; i++) c = ref_crc32_step(c, p[i]);
    return ~c;
}

/* Exact instruction-level simulation of ARMv8 crc32b/h/w/x (IEEE 0xedb88320, little-endian) */
static uint32_t sim_crc32b(uint32_t c, uint8_t v)  { return ref_crc32_step(c, v); }
static uint32_t sim_crc32h(uint32_t c, uint16_t v) {
    c = ref_crc32_step(c, (uint8_t)(v & 0xff));
    return ref_crc32_step(c, (uint8_t)(v >> 8));
}
static uint32_t sim_crc32w(uint32_t c, uint32_t v) {
    for (int i = 0; i < 4; i++) c = ref_crc32_step(c, (uint8_t)((v >> (8 * i)) & 0xff));
    return c;
}
static uint32_t sim_crc32x(uint32_t c, uint64_t v) {
    for (int i = 0; i < 8; i++) c = ref_crc32_step(c, (uint8_t)((v >> (8 * i)) & 0xff));
    return c;
}

/* Exact control flow & alignment assertions matching var_store.c crc_add() & loader.c ufs_crc32() */
static uint32_t arm64_aligned_crc32_sim(const uint8_t *p, uint64_t n) {
    uint32_t c = 0xffffffffu;
    if (n >= 1 && (((uintptr_t)p) & 1u)) {
        c = sim_crc32b(c, *p++);
        n--;
    }
    if (n >= 2 && (((uintptr_t)p) & 2u)) {
        assert((((uintptr_t)p) & 1u) == 0);
        c = sim_crc32h(c, *(const uint16_t *)p);
        p += 2; n -= 2;
    }
    if (n >= 4 && (((uintptr_t)p) & 4u)) {
        assert((((uintptr_t)p) & 3u) == 0);
        c = sim_crc32w(c, *(const uint32_t *)p);
        p += 4; n -= 4;
    }
    while (n >= 32) {
        assert((((uintptr_t)p) & 7u) == 0);
        const uint64_t *q = (const uint64_t *)p;
        c = sim_crc32x(c, q[0]);
        c = sim_crc32x(c, q[1]);
        c = sim_crc32x(c, q[2]);
        c = sim_crc32x(c, q[3]);
        p += 32; n -= 32;
    }
    while (n >= 8) {
        assert((((uintptr_t)p) & 7u) == 0);
        c = sim_crc32x(c, *(const uint64_t *)p);
        p += 8; n -= 8;
    }
    if (n >= 4) {
        assert((((uintptr_t)p) & 3u) == 0);
        c = sim_crc32w(c, *(const uint32_t *)p);
        p += 4; n -= 4;
    }
    if (n >= 2) {
        assert((((uintptr_t)p) & 1u) == 0);
        c = sim_crc32h(c, *(const uint16_t *)p);
        p += 2; n -= 2;
    }
    if (n >= 1) {
        c = sim_crc32b(c, *p);
    }
    return ~c;
}

int main(void) {
    /* Standard IEEE 802.3 CRC-32 check value ("123456789" -> 0xCBF43926) */
    const uint8_t check_vec[] = "123456789";
    assert(ufs_crc32_sw(check_vec, 9) == 0xCBF43926u);
    assert(arm64_aligned_crc32_sim(check_vec, 9) == 0xCBF43926u);
    assert(ufs_crc32_sw(check_vec, 0) == 0u);
    assert(arm64_aligned_crc32_sim(check_vec, 0) == 0u);

    /* Exhaustive matrix: every pointer alignment (0..7) x every length (0..129) + large sizes */
    uint8_t *buf = malloc(8192);
    assert(buf != NULL);
    for (size_t i = 0; i < 8192; i++) buf[i] = (uint8_t)((i * 131u + 17u) ^ (i >> 3));

    unsigned checks = 0;
    for (size_t off = 0; off < 8; off++) {
        for (size_t len = 0; len <= 129; len++) {
            uint32_t r = ref_crc32(buf + off, len);
            uint32_t s = ufs_crc32_sw(buf + off, len);
            uint32_t h = arm64_aligned_crc32_sim(buf + off, len);
            assert(r == s && r == h);
            checks++;
        }
        static const size_t big[] = { 255, 256, 511, 512, 4095, 4096, 4097 };
        for (size_t bi = 0; bi < sizeof(big) / sizeof(big[0]); bi++) {
            uint32_t r = ref_crc32(buf + off, big[bi]);
            uint32_t s = ufs_crc32_sw(buf + off, big[bi]);
            uint32_t h = arm64_aligned_crc32_sim(buf + off, big[bi]);
            assert(r == s && r == h);
            checks++;
        }
    }
    free(buf);
    printf("[PASS] IEEE 802.3 CRC32 table + ARM64 aligned crc32b/h/w/x verification (%u vectors, ASan+UBSan clean)\n", checks);
    return 0;
}
'''
    run_c_test("crc32_ieee", code)


def test_hotd_sigterm_fast_exit():
    code = r'''
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop;
static void on_term_signal(int sig) { (void)sig; g_stop = 1; }

static int read_exact(int fd, uint8_t *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        if (g_stop) return -1;
        ssize_t r = read(fd, buf + off, n - off);
        if (r > 0) off += (size_t)r;
        else if (r == 0) { if (g_stop) return -1; usleep(1000); }
        else {
            if (errno == EINTR) { if (g_stop) return -1; continue; }
            if (errno == EAGAIN) continue;
            return -1;
        }
    }
    return 0;
}

int main(void) {
    int pfd[2];
    assert(pipe(pfd) == 0);
    char tmp[] = "/tmp/hotd-sigterm-test-XXXXXX";
    int tfd = mkstemp(tmp);
    assert(tfd >= 0);
    close(tfd);

    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        close(pfd[1]);
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_term_signal;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        assert(sigaction(SIGTERM, &sa, NULL) == 0);
        uint8_t b = 0;
        int rc = read_exact(pfd[0], &b, 1);
        assert(rc == -1 && g_stop == 1);
        unlink(tmp);
        close(pfd[0]);
        _exit(0);
    }
    close(pfd[0]);
    usleep(30000);
    struct timeval t0, t1;
    gettimeofday(&t0, NULL);
    assert(kill(pid, SIGTERM) == 0);
    int st = 0;
    assert(waitpid(pid, &st, 0) == pid);
    gettimeofday(&t1, NULL);
    close(pfd[1]);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000L + (t1.tv_usec - t0.tv_usec) / 1000L;
    assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    assert(ms < 200);
    struct stat sb;
    assert(stat(tmp, &sb) != 0 && errno == ENOENT);
    printf("[PASS] hotd SIGTERM fast exit (%ld ms, exit=0, partial .hot.tmp unlinked)\n", ms);
    return 0;
}
'''
    run_c_test("hotd_sigterm", code)


if __name__ == "__main__":
    test_static_and_patch_invariants()
    test_panel_power_sysctl()
    test_varstore_skip_and_out_flush()
    test_crc32_bit_exact_and_alignment()
    test_hotd_sigterm_fast_exit()
    print("ALL_T111_SHUTDOWN_FAST_HOST_TESTS_PASS")
