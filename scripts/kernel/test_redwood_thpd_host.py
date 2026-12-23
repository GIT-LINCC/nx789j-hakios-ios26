#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for redwood_thpd (stock Goodix GT9916 THP daemon).

Verifies:
  1. Source hygiene (pure LF, zero forbidden branding, valid LaunchDaemon plist & entitlements).
  2. Dual-compiler (Clang + GCC) ASan+UBSan C unit tests against real bionic_elf.c +
     bionic_shims.c + thp_bionic_shims.c:
     - All 15 stock Linux /dev/thp 0xb8xx ioctls -> Darwin NXTHP_IOC_* translations
     - Path remapping (/dev/thp, /data/vendor/touchscreen, /vendor/lib64, /vendor/firmware)
     - Portable timerfd_create / timerfd_settime (one-shot + periodic + disarm) / read / close-wake
     - Multi-threaded unnamed POSIX sem_init / sem_wait / sem_post / sem_destroy inside 16B sem_t
     - Bionic opendir / readdir / closedir (exact d_name offset == 19)
     - Stock 472-byte touch report decoder (all_up, multi-touch 1..10, clamp, sparse slots)
     - 100% undefined symbol closure across real stock MR1 libgdix_{tsc,tsa,afeH018AM2900}.so
       when present on build host (/root/hakios-nx789j-sysopt/stock_touch_mr1).
"""
from __future__ import annotations

import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[2]
THP_DIR = REPO / "userland" / "redwood_thpd"
CAM_DIR = REPO / "userland" / "cam3ad"
SYS_INC = REPO / "patches" / "xnu-12377" / "added" / "bsd" / "sys"
PLIST = REPO / "userland" / "com.redwood.thpd.plist"
ENTITLEMENTS = THP_DIR / "redwood_thpd.entitlements"
STOCK_DIR = Path(os.environ.get("NX789J_STOCK_TOUCH_DIR", "/root/hakios-nx789j-sysopt/stock_touch_mr1"))

FORBIDDEN_BRANDING = ("annibale", "xiaomi", "sheng", "mipad")

HOST_HARNESS = r"""
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "bionic_elf.h"
#include "bionic_shims.h"
#include "thp_bionic_shims.h"
#include "nx789j_thp.h"

/* ---- Mock Darwin ioctl backend recording every translated call ---- */
static unsigned long g_last_cmd = 0;
static int g_last_fd = -1;
static uint32_t g_last_u32 = 0;
static struct nxthp_get_frame g_last_gf;
static struct nxthp_spi_sync g_last_spi;
static int g_ioctl_calls = 0;
static int g_force_err = 0;

static int
mock_darwin_ioctl(int fd, unsigned long cmd, void *arg)
{
	g_ioctl_calls++;
	g_last_fd = fd;
	g_last_cmd = cmd;
	if (g_force_err != 0) {
		errno = g_force_err;
		return -1;
	}
	if (cmd == NXTHP_IOC_GET_FRAME) {
		struct nxthp_get_frame *gf = (struct nxthp_get_frame *)arg;
		g_last_gf = *gf;
		gf->offset = 3u * NX789J_THP_SLOT_BYTES;
		gf->ts_us = 123456789ULL;
		return 0;
	}
	if (cmd == NXTHP_IOC_SPI_SYNC) {
		g_last_spi = *(const struct nxthp_spi_sync *)arg;
		return 0;
	}
	if (cmd == NXTHP_IOC_SET_RESET || cmd == NXTHP_IOC_SET_TIMEOUT ||
	    cmd == NXTHP_IOC_SET_BLOCK || cmd == NXTHP_IOC_SET_IRQ ||
	    cmd == NXTHP_IOC_SET_SPI_SPEED || cmd == NXTHP_IOC_ENTER_SUSPEND) {
		g_last_u32 = *(const uint32_t *)arg;
		return 0;
	}
	if (cmd == NXTHP_IOC_GET_FRAME_COUNT) {
		*(uint32_t *)arg = 7u;
		return 0;
	}
	if (cmd == NXTHP_IOC_GET_WORK_STATUS) {
		*(uint32_t *)arg = 1u;
		return 0;
	}
	if (cmd == NXTHP_IOC_GET_CHIP_TYPE) {
		*(uint32_t *)arg = 2u;
		return 0;
	}
	if (cmd == NXTHP_IOC_FINISH_NOTIFY || cmd == NXTHP_IOC_SEND_TSC_MSG ||
	    cmd == NXTHP_IOC_CLEAR_RING || cmd == NXTHP_IOC_ENTER_RESUME) {
		return 0;
	}
	errno = ENOTTY;
	return -1;
}

static void
test_path_remap(void)
{
	char out[256];
	assert(strcmp(thp_shims_remap_path("/dev/thp", out, sizeof(out)), "/dev/nx789j-thp") == 0);
	assert(strcmp(thp_shims_remap_path("/dev/thp0", out, sizeof(out)), "/dev/nx789j-thp") == 0);
	assert(strcmp(thp_shims_remap_path("/data/vendor/touchscreen/tp_logs/a.log", out, sizeof(out)),
	    "/tmp/thp_test/tp_logs/a.log") == 0);
	assert(strcmp(thp_shims_remap_path("/vendor/lib64/libgdix_tsa.so", out, sizeof(out)),
	    "/tmp/thp_test/libgdix_tsa.so") == 0);
	assert(strcmp(thp_shims_remap_path("/vendor/firmware/thp_cfg_9916.bin", out, sizeof(out)),
	    "/tmp/thp_test/fw/thp_cfg_9916.bin") == 0);
	assert(strcmp(thp_shims_remap_path("/etc/passwd", out, sizeof(out)), "/etc/passwd") == 0);
}

static void
test_all_15_ioctls(void)
{
	uint8_t fake_ring[NX789J_THP_RING_TOTAL_BYTES];
	memset(fake_ring, 0, sizeof(fake_ring));
	thp_shims_set_ioctl_backend(mock_darwin_ioctl);
	thp_shims_set_dev_fd_for_test(77, fake_ring, sizeof(fake_ring));

	/* 1. GET_FRAME */
	struct linux_thp_get_frame gf;
	memset(&gf, 0, sizeof(gf));
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_GET_FRAME, (uintptr_t)&gf) == 0);
	assert(g_last_cmd == NXTHP_IOC_GET_FRAME);
	assert(g_last_gf.ring_base == (uint64_t)(uintptr_t)fake_ring);
	assert(g_last_gf.ring_size == NX789J_THP_RING_TOTAL_BYTES);
	assert(gf.offset == 3u * NX789J_THP_SLOT_BYTES && gf.ts_us == 123456789ULL);

	/* 2. SET_RESET (value passed directly in x2) */
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_SET_RESET, 1u) == 0);
	assert(g_last_cmd == NXTHP_IOC_SET_RESET && g_last_u32 == 1u);

	/* 3. SET_TIMEOUT */
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_SET_TIMEOUT, 250u) == 0);
	assert(g_last_cmd == NXTHP_IOC_SET_TIMEOUT && g_last_u32 == 250u);

	/* 4. SPI_SYNC */
	uint8_t tx[16], rx[16];
	struct linux_thp_spi_sync sp = { (uint64_t)(uintptr_t)tx, (uint64_t)(uintptr_t)rx, 16u, 0u };
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_SPI_SYNC, (uintptr_t)&sp) == 0);
	assert(g_last_cmd == NXTHP_IOC_SPI_SYNC);
	assert(g_last_spi.tx_addr == (uint64_t)(uintptr_t)tx);
	assert(g_last_spi.rx_addr == (uint64_t)(uintptr_t)rx);
	assert(g_last_spi.len == 16u);

	/* 5. FINISH_NOTIFY */
	struct nxthp_finish_notify fn = { 1, 2, 3 };
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_FINISH_NOTIFY, (uintptr_t)&fn) == 0);
	assert(g_last_cmd == NXTHP_IOC_FINISH_NOTIFY);

	/* 6. SET_BLOCK */
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_SET_BLOCK, 1u) == 0);
	assert(g_last_cmd == NXTHP_IOC_SET_BLOCK && g_last_u32 == 1u);

	/* 7. SET_IRQ */
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_SET_IRQ, 1u) == 0);
	assert(g_last_cmd == NXTHP_IOC_SET_IRQ && g_last_u32 == 1u);

	/* 8. GET_FRAME_COUNT */
	uint32_t fcnt = 0;
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_GET_FRAME_COUNT, (uintptr_t)&fcnt) == 0);
	assert(g_last_cmd == NXTHP_IOC_GET_FRAME_COUNT && fcnt == 7u);

	/* 9. CLEAR_RING */
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_CLEAR_RING, 0u) == 0);
	assert(g_last_cmd == NXTHP_IOC_CLEAR_RING);

	/* 10. GET_WORK_STATUS */
	uint32_t ws = 0;
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_GET_WORK_STATUS, (uintptr_t)&ws) == 0);
	assert(g_last_cmd == NXTHP_IOC_GET_WORK_STATUS && ws == 1u);

	/* 11. SET_SPI_SPEED */
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_SET_SPI_SPEED, 20000000u) == 0);
	assert(g_last_cmd == NXTHP_IOC_SET_SPI_SPEED && g_last_u32 == 20000000u);

	/* 12. ENTER_SUSPEND */
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_ENTER_SUSPEND, 1u) == 0);
	assert(g_last_cmd == NXTHP_IOC_ENTER_SUSPEND && g_last_u32 == 1u);

	/* 13. ENTER_RESUME */
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_ENTER_RESUME, 0u) == 0);
	assert(g_last_cmd == NXTHP_IOC_ENTER_RESUME);

	/* 14. SEND_TSC_MSG */
	struct nxthp_tsc_msg msg;
	memset(&msg, 0, sizeof(msg));
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_SEND_TSC_MSG, (uintptr_t)&msg) == 0);
	assert(g_last_cmd == NXTHP_IOC_SEND_TSC_MSG);

	/* 15. GET_CHIP_TYPE */
	uint32_t ctype = 0;
	assert(thp_shim_ioctl(77, LINUX_THP_IOC_GET_CHIP_TYPE, (uintptr_t)&ctype) == 0);
	assert(g_last_cmd == NXTHP_IOC_GET_CHIP_TYPE && ctype == 2u);

	/* Unhandled ioctl returns -1 / ENOTTY */
	errno = 0;
	assert(thp_shim_ioctl(77, 0xdeadbeefu, 0u) == -1 && errno == ENOTTY);

	thp_shims_set_dev_fd_for_test(-1, NULL, 0u);
	thp_shims_set_ioctl_backend(NULL);
}

struct tfd_reader_arg {
	int fd;
	ssize_t rc;
	int err;
};

static void *
tfd_reader_thread(void *v)
{
	struct tfd_reader_arg *a = (struct tfd_reader_arg *)v;
	uint64_t exp = 0;
	a->rc = thp_shim_read(a->fd, &exp, sizeof(exp));
	a->err = errno;
	return NULL;
}

static void
test_timerfd(void)
{
	int fd = thp_shim_timerfd_create(1, 0);
	assert(fd >= 0);

	/* Periodic 15ms timer */
	struct bionic_itimerspec it;
	memset(&it, 0, sizeof(it));
	it.it_value.tv_nsec = 15000000LL;
	it.it_interval.tv_nsec = 15000000LL;
	assert(thp_shim_timerfd_settime(fd, 0, &it, NULL) == 0);

	uint64_t exp = 0;
	assert(thp_shim_read(fd, &exp, sizeof(exp)) == (ssize_t)sizeof(exp));
	assert(exp >= 1ULL);
	assert(thp_shim_read(fd, &exp, sizeof(exp)) == (ssize_t)sizeof(exp));
	assert(exp >= 1ULL);

	/* Disarm, park a reader thread, then close(fd) to verify deadlock-free wakeup */
	memset(&it, 0, sizeof(it));
	assert(thp_shim_timerfd_settime(fd, 0, &it, NULL) == 0);

	struct tfd_reader_arg arg = { fd, 0, 0 };
	pthread_t th;
	assert(pthread_create(&th, NULL, tfd_reader_thread, &arg) == 0);
	usleep(20000);
	assert(thp_shim_close(fd) == 0);
	assert(pthread_join(th, NULL) == 0);
	assert(arg.rc == -1 && arg.err == EBADF);
}

struct sem_worker_arg {
	uint8_t *sem_slot;
	int count;
};

static void *
sem_poster_thread(void *v)
{
	struct sem_worker_arg *a = (struct sem_worker_arg *)v;
	for (int i = 0; i < a->count; i++) {
		assert(thp_shim_sem_post(a->sem_slot) == 0);
	}
	return NULL;
}

static void
test_semaphores(void)
{
	uint8_t sem_slot[16];
	memset(sem_slot, 0, sizeof(sem_slot));
	assert(thp_shim_sem_init(sem_slot, 0, 0u) == 0);

	struct sem_worker_arg a = { sem_slot, 200 };
	pthread_t t1, t2;
	assert(pthread_create(&t1, NULL, sem_poster_thread, &a) == 0);
	assert(pthread_create(&t2, NULL, sem_poster_thread, &a) == 0);
	for (int i = 0; i < 400; i++) {
		assert(thp_shim_sem_wait(sem_slot) == 0);
	}
	assert(pthread_join(t1, NULL) == 0);
	assert(pthread_join(t2, NULL) == 0);
	assert(thp_shim_sem_destroy(sem_slot) == 0);
}

static void
test_dirent_layout(const char *tmp_dir)
{
	_Static_assert(offsetof(struct bionic_dirent64, d_name) == 19u, "Bionic d_name offset must be 19");
	void *d = thp_shim_opendir(tmp_dir);
	assert(d != NULL);
	bool found = false;
	for (;;) {
		struct bionic_dirent64 *de = (struct bionic_dirent64 *)thp_shim_readdir(d);
		if (de == NULL) {
			break;
		}
		if (strcmp(de->d_name, "sentinel_cfg.bin") == 0) {
			found = true;
		}
	}
	assert(found);
	assert(thp_shim_closedir(d) == 0);
}

static void
wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffu);
	p[1] = (uint8_t)((v >> 8) & 0xffu);
	p[2] = (uint8_t)((v >> 16) & 0xffu);
	p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void
test_report_472b_parser(void)
{
	uint8_t rep[STOCK_THP_REPORT_BYTES];
	struct nxthp_touch_batch b;

	/* all_up=1 overrides all slots */
	memset(rep, 0, sizeof(rep));
	rep[STOCK_THP_OFF_ALL_UP] = 1u;
	rep[0x01] = 1u;
	thp_shims_parse_report_472b(rep, &b);
	assert(b.all_up == 1u && b.count == 0u);

	/* Multi-finger sparse slots 0, 3, 9 */
	memset(rep, 0, sizeof(rep));
	rep[0 * STOCK_THP_SLOT_STRIDE + 0x01] = 1u;
	wr_le32(rep + 0 * STOCK_THP_SLOT_STRIDE + 0x04, 608u);
	wr_le32(rep + 0 * STOCK_THP_SLOT_STRIDE + 0x08, 1344u);
	wr_le32(rep + 0 * STOCK_THP_SLOT_STRIDE + 0x1c, 42u);

	rep[3 * STOCK_THP_SLOT_STRIDE + 0x01] = 1u;
	wr_le32(rep + 3 * STOCK_THP_SLOT_STRIDE + 0x04, 100u);
	wr_le32(rep + 3 * STOCK_THP_SLOT_STRIDE + 0x08, 2500u);
	wr_le32(rep + 3 * STOCK_THP_SLOT_STRIDE + 0x1c, 99999u); /* clamped to 65535 */

	rep[9 * STOCK_THP_SLOT_STRIDE + 0x01] = 1u;
	wr_le32(rep + 9 * STOCK_THP_SLOT_STRIDE + 0x04, 1215u);
	wr_le32(rep + 9 * STOCK_THP_SLOT_STRIDE + 0x08, 2687u);
	wr_le32(rep + 9 * STOCK_THP_SLOT_STRIDE + 0x1c, 12u);

	thp_shims_parse_report_472b(rep, &b);
	assert(b.all_up == 0u && b.count == 3u);
	assert(b.pts[0].slot == 0 && b.pts[0].x == 608 && b.pts[0].y == 1344 && b.pts[0].major == 42);
	assert(b.pts[1].slot == 3 && b.pts[1].x == 100 && b.pts[1].y == 2500 && b.pts[1].major == 65535);
	assert(b.pts[2].slot == 9 && b.pts[2].x == 1215 && b.pts[2].y == 2687 && b.pts[2].major == 12);
}

int
main(int argc, char **argv)
{
	assert(argc >= 2);
	const char *tmp_dir = argv[1];

	bionic_elf_ctx_t ctx;
	assert(bionic_elf_ctx_init(&ctx, "/tmp/thp_test") == 0);
	assert(bionic_shims_register(&ctx) == 0);
	assert(thp_shims_register(&ctx, "/tmp/thp_test", false) == 0);

	test_path_remap();
	test_all_15_ioctls();
	test_timerfd();
	test_semaphores();
	test_dirent_layout(tmp_dir);
	test_report_472b_parser();

	/* Optional symbol closure check against argv[2..] */
	int missing = 0;
	for (int i = 2; i < argc; i++) {
		const char *sym = argv[i];
		void *p = bionic_elf_lookup_global(&ctx, sym, NULL);
		if (p == NULL) {
			fprintf(stderr, "MISSING_SHIM_SYM: %s\n", sym);
			missing++;
		}
	}
	assert(missing == 0);

	bionic_elf_ctx_destroy(&ctx);
	printf("THP_SHIMS_HOST_PASS: checked_syms=%d\n", argc - 2);
	return 0;
}
"""


def check_hygiene() -> None:
    files = [
        THP_DIR / "thp_bionic_shims.h",
        THP_DIR / "thp_bionic_shims.c",
        THP_DIR / "redwood_thpd.c",
        ENTITLEMENTS,
        PLIST,
    ]
    for p in files:
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        txt = raw.decode("utf-8").lower()
        for bad in FORBIDDEN_BRANDING:
            assert bad not in txt, f"Forbidden branding {bad!r} in {p}"

    pl = plistlib.loads(PLIST.read_bytes())
    assert pl["Label"] == "com.redwood.thpd"
    assert pl["ProgramArguments"] == ["/redwood/bin/redwood_thpd"]
    assert pl["RunAtLoad"] is True
    assert pl["EnablePressuredExit"] is False
    assert pl["KeepAlive"] == {"SuccessfulExit": False}
    assert pl.get("LowPriorityBackgroundIO") is None
    assert pl["JetsamProperties"]["JetsamPriority"] >= 140

    ent = plistlib.loads(ENTITLEMENTS.read_bytes())
    assert ent.get("com.apple.private.custom-x18-abi") is True
    print("  [1/3] Static hygiene, plist & custom-x18-abi entitlement checks PASS")


def collect_stock_undef_syms() -> list[str]:
    libs = [
        STOCK_DIR / "libgdix_tsc.so",
        STOCK_DIR / "libgdix_tsa.so",
        STOCK_DIR / "libgdix_afeH018AM2900.so",
    ]
    if not all(p.is_file() for p in libs):
        print(f"  [INFO] Stock MR1 .so dir not present at {STOCK_DIR}; using built-in required symbol set")
        return [
            "__android_log_print", "__cxa_atexit", "__cxa_finalize", "__errno",
            "__fwrite_chk", "__memcpy_chk", "__open_2", "__read_chk",
            "__register_atfork", "__stack_chk_fail", "__strcat_chk", "__strcpy_chk",
            "__strlen_chk", "__strncat_chk", "__strncpy_chk2", "__system_property_set",
            "__vsnprintf_chk", "__vsprintf_chk", "__write_chk",
            "access", "calloc", "chmod", "close", "closedir", "dlclose", "dlerror",
            "dlopen", "dlsym", "exit", "fclose", "fopen", "fread", "free", "fseek",
            "ftell", "ftruncate", "gettimeofday", "ioctl", "localtime_r", "malloc",
            "malloc_usable_size", "memcmp", "memcpy", "memset", "mkdir", "mkfifo",
            "mmap", "munmap", "open", "opendir", "pthread_cond_destroy",
            "pthread_cond_init", "pthread_cond_signal", "pthread_cond_wait",
            "pthread_create", "pthread_join", "pthread_mutex_destroy",
            "pthread_mutex_init", "pthread_mutex_lock", "pthread_mutex_trylock",
            "pthread_mutex_unlock", "pthread_setschedparam", "qsort", "read",
            "readdir", "remove", "rename", "sched_setscheduler", "sem_destroy",
            "sem_init", "sem_post", "sem_wait", "sleep", "stat", "strerror",
            "strftime", "strlen", "strncasecmp", "strncat", "strncmp", "strncpy",
            "strstr", "strtol", "system", "timerfd_create", "timerfd_settime",
            "unlink", "usleep", "vsnprintf", "write",
        ]

    nm = shutil.which("llvm-nm-18") or shutil.which("llvm-nm") or shutil.which("nm")
    assert nm is not None, "No nm binary found to inspect stock .so"
    undef: set[str] = set()
    defined: set[str] = set()
    for lib in libs:
        out_u = subprocess.check_output([nm, "-D", "--undefined-only", str(lib)], text=True)
        for line in out_u.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                sym = parts[-1].split("@", 1)[0]
                undef.add(sym)
        out_d = subprocess.check_output([nm, "-D", "--defined-only", str(lib)], text=True)
        for line in out_d.splitlines():
            parts = line.split()
            if len(parts) >= 3:
                sym = parts[-1].split("@", 1)[0]
                defined.add(sym)
    needed = sorted(undef - defined)
    assert len(needed) >= 80, f"Unexpectedly few stock undefined symbols: {len(needed)}"
    return needed


def run_host_sanitizers(syms: list[str]) -> None:
    compilers: list[str] = []
    for name in ("clang", "gcc"):
        sys_cc = Path("/usr/bin") / name
        if sys_cc.is_file():
            compilers.append(str(sys_cc))
        else:
            found = shutil.which(name)
            if found:
                compilers.append(found)
    assert compilers, "Neither clang nor gcc found"
    with tempfile.TemporaryDirectory(prefix="thpd_host_") as td:
        tdir = Path(td)
        (tdir / "sentinel_cfg.bin").write_bytes(b"ok")
        harness_c = tdir / "harness.c"
        harness_c.write_text(HOST_HARNESS, encoding="utf-8")

        for cc in compilers:
            out_bin = tdir / f"test_thpd_{Path(cc).name}"
            cmd = [
                cc, "-std=c11", "-O1", "-g",
                "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                f"-I{SYS_INC}", f"-I{CAM_DIR}", f"-I{THP_DIR}",
                str(harness_c),
                str(THP_DIR / "thp_bionic_shims.c"),
                str(CAM_DIR / "bionic_elf.c"),
                str(CAM_DIR / "bionic_shims.c"),
                "-lpthread", "-lm", "-ldl", "-lz",
                "-o", str(out_bin),
            ]
            subprocess.run(cmd, check=True)
            env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:halt_on_error=1", UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1")
            r = subprocess.run([str(out_bin), str(tdir), *syms], check=True, capture_output=True, text=True, env=env)
            assert "THP_SHIMS_HOST_PASS" in r.stdout, r.stdout
            print(f"  [2/3] {cc} ASan+LSan+UBSan PASS ({r.stdout.strip()})")


def main() -> int:
    print("=== redwood_thpd Host Verification Suite ===")
    check_hygiene()
    syms = collect_stock_undef_syms()
    print(f"  [INFO] Verifying 100% shim closure for {len(syms)} unique stock Goodix THP undefined symbols")
    run_host_sanitizers(syms)
    print("  [3/3] ALL redwood_thpd host checks PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
