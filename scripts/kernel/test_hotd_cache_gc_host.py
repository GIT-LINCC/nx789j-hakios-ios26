#!/usr/bin/env python3
"""Host ASan+UBSan verification suite for v37 hotd boot-time GPU shader cache GC."""
from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HOTD_C = REPO / "userland/hotd.c"

HARNESS_C = r"""
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE 1
#define _DEFAULT_SOURCE 1
#define HOTD_HOST_TEST 1

#include <assert.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include "hotd.c"

static void mkdir_p(const char *p) {
    assert(mkdir(p, 0755) == 0 || errno == EEXIST);
}

static void write_dummy(const char *p, size_t sz, time_t mtime) {
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(fd >= 0);
    char buf[1024];
    memset(buf, 0x5a, sizeof(buf));
    size_t rem = sz;
    while (rem > 0) {
        size_t chunk = rem > sizeof(buf) ? sizeof(buf) : rem;
        assert(write(fd, buf, chunk) == (ssize_t)chunk);
        rem -= chunk;
    }
    close(fd);
    struct timespec ts[2] = { { mtime, 0 }, { mtime, 0 } };
    assert(utimensat(AT_FDCWD, p, ts, 0) == 0);
}

static void set_mtime(const char *p, time_t mtime) {
    struct timespec ts[2] = { { mtime, 0 }, { mtime, 0 } };
    assert(utimensat(AT_FDCWD, p, ts, AT_SYMLINK_NOFOLLOW) == 0);
}

static bool exists_lstat(const char *p) {
    struct stat st;
    return lstat(p, &st) == 0;
}

int main(void) {
    char base[] = "/tmp/hotd_gc_test_XXXXXX";
    assert(mkdtemp(base) != NULL);

    char caches[256], rm[256], m2v[256], mesa[256], legacy[256], victim_dir[256], victim_file[256];
    snprintf(caches, sizeof(caches), "%s/Caches", base);
    snprintf(rm, sizeof(rm), "%s/RedwoodMetal", caches);
    snprintf(m2v, sizeof(m2v), "%s/m2v", rm);
    snprintf(mesa, sizeof(mesa), "%s/mesa", rm);
    snprintf(legacy, sizeof(legacy), "%s/com.redwood.m2v-shared", caches);
    snprintf(victim_dir, sizeof(victim_dir), "%s/outside_victim_dir", base);
    snprintf(victim_file, sizeof(victim_file), "%s/keep.txt", victim_dir);

    mkdir_p(caches);
    mkdir_p(rm);
    mkdir_p(m2v);
    mkdir_p(mesa);
    mkdir_p(legacy);
    mkdir_p(victim_dir);
    write_dummy(victim_file, 128, 1700000000);

    /* Non-runtime artifacts that MUST survive */
    char prime[320], mesa_f[320], bad_rt[320], leg_f[320];
    snprintf(prime, sizeof(prime), "%s/prime-fn2", m2v);
    snprintf(mesa_f, sizeof(mesa_f), "%s/shader.bin", mesa);
    snprintf(bad_rt, sizeof(bad_rt), "%s/runtime-not_hex_keep_me_12345", m2v);
    snprintf(leg_f, sizeof(leg_f), "%s/old.bin", legacy);
    write_dummy(prime, 2048, 1700000000);
    write_dummy(mesa_f, 4096, 1700000000);
    mkdir_p(bad_rt);
    write_dummy(leg_f, 8192, 1700000000);

    /* Create 3 runtime-* dirs:
     *   rt_a: parent mtime=1000, child mtime=5000 (NEWEST by child mtime -> MUST BE KEPT!)
     *   rt_b: parent mtime=3000, child mtime=3000 (older -> MUST BE PRUNED)
     *   rt_c: parent mtime=2000, contains symlink to victim_file (older -> PRUNED, victim untouched!)
     *   rt_sym: symlink to victim_dir (MUST NOT be followed or deleted!)
     */
    char rt_a[320], rt_a_sub[384], rt_a_f[420];
    char rt_b[320], rt_b_f[384];
    char rt_c[320], rt_c_f[384], rt_c_sym[384];
    char rt_sym[320];

    snprintf(rt_a, sizeof(rt_a), "%s/runtime-11111111111111111111111111111111", m2v);
    snprintf(rt_a_sub, sizeof(rt_a_sub), "%s/sub", rt_a);
    snprintf(rt_a_f, sizeof(rt_a_f), "%s/pipe.bin", rt_a_sub);
    mkdir_p(rt_a); mkdir_p(rt_a_sub);
    write_dummy(rt_a_f, 1024, 1700005000);
    set_mtime(rt_a_sub, 1700001000);
    set_mtime(rt_a, 1700001000);

    snprintf(rt_b, sizeof(rt_b), "%s/runtime-22222222222222222222222222222222", m2v);
    snprintf(rt_b_f, sizeof(rt_b_f), "%s/old1.bin", rt_b);
    mkdir_p(rt_b);
    write_dummy(rt_b_f, 4096, 1700003000);
    set_mtime(rt_b, 1700003000);

    snprintf(rt_c, sizeof(rt_c), "%s/runtime-33333333333333333333333333333333", m2v);
    snprintf(rt_c_f, sizeof(rt_c_f), "%s/old2.bin", rt_c);
    snprintf(rt_c_sym, sizeof(rt_c_sym), "%s/escape_link", rt_c);
    mkdir_p(rt_c);
    write_dummy(rt_c_f, 2048, 1700002000);
    assert(symlink(victim_file, rt_c_sym) == 0);
    set_mtime(rt_c, 1700002000);

    snprintf(rt_sym, sizeof(rt_sym), "%s/runtime-44444444444444444444444444444444", m2v);
    assert(symlink(victim_dir, rt_sym) == 0);

    /* Pass 1: WITHOUT imported sentinel -> prunes rt_b & rt_c, KEEPS rt_a & legacy & victims */
    struct hotd_cache_gc_stats st;
    hotd_prune_stale_gpu_caches(caches, &st);
    assert(st.kept_runtime_dirs == 1u);
    assert(strcmp(st.kept_name, "runtime-11111111111111111111111111111111") == 0);
    assert(st.pruned_runtime_dirs == 2u);
    assert(st.pruned_legacy_shared == 0u);
    assert(st.freed_bytes == 6144ULL);
    assert(exists_lstat(rt_a) && exists_lstat(rt_a_f));
    assert(!exists_lstat(rt_b) && !exists_lstat(rt_c));
    assert(exists_lstat(prime) && exists_lstat(mesa_f) && exists_lstat(bad_rt));
    assert(exists_lstat(legacy) && exists_lstat(leg_f));
    assert(exists_lstat(victim_dir) && exists_lstat(victim_file));
    assert(exists_lstat(rt_sym));

    /* Pass 2: Add imported sentinel -> removes legacy com.redwood.m2v-shared, keeps rt_a */
    char imp[320];
    snprintf(imp, sizeof(imp), "%s/imported", m2v);
    write_dummy(imp, 0, 1700004000);
    hotd_prune_stale_gpu_caches(caches, &st);
    assert(st.kept_runtime_dirs == 1u);
    assert(st.pruned_runtime_dirs == 0u);
    assert(st.pruned_legacy_shared == 1u);
    assert(st.freed_bytes == 8192ULL);
    assert(!exists_lstat(legacy));
    assert(exists_lstat(rt_a) && exists_lstat(rt_a_f) && exists_lstat(imp));
    assert(exists_lstat(victim_dir) && exists_lstat(victim_file));

    /* Pass 3: Idempotent no-op when already clean */
    hotd_prune_stale_gpu_caches(caches, &st);
    assert(st.kept_runtime_dirs == 1u && st.pruned_runtime_dirs == 0u &&
           st.pruned_legacy_shared == 0u && st.freed_bytes == 0ULL);

    /* Pass 4: v39 Bounded log rotation (small no-op, oversized tail-preserve, symlink immunity) */
    char small_log[320], big_log[320], sym_log[320];
    snprintf(small_log, sizeof(small_log), "%s/small.log", base);
    snprintf(big_log, sizeof(big_log), "%s/big.log", base);
    snprintf(sym_log, sizeof(sym_log), "%s/sym.log", base);

    write_dummy(small_log, 4096, 1700001000);
    assert(hotd_rotate_oversized_log(small_log, 16384ULL, 2048ULL) == false);
    struct stat lst;
    assert(lstat(small_log, &lst) == 0 && lst.st_size == 4096);

    int bfd = open(big_log, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    assert(bfd >= 0);
    for (int blk = 0; blk < 32; blk++) {
        uint8_t page[1024];
        memset(page, (uint8_t)(0x20 + blk), sizeof(page));
        assert(write(bfd, page, sizeof(page)) == (ssize_t)sizeof(page));
    }
    close(bfd);
    /* Symlink pointing to oversized big_log MUST be ignored (big_log still 32 KiB) */
    assert(symlink(big_log, sym_log) == 0);
    assert(hotd_rotate_oversized_log(sym_log, 16384ULL, 4096ULL) == false);
    assert(lstat(big_log, &lst) == 0 && lst.st_size == 32768);

    /* Direct rotation of 32 KiB big_log -> retains exact last 4 KiB (blocks 28..31) */
    assert(hotd_rotate_oversized_log(big_log, 16384ULL, 4096ULL) == true);
    assert(lstat(big_log, &lst) == 0 && lst.st_size == 4096);
    bfd = open(big_log, O_RDONLY);
    assert(bfd >= 0);
    uint8_t verify_buf[4096];
    assert(read(bfd, verify_buf, sizeof(verify_buf)) == (ssize_t)sizeof(verify_buf));
    close(bfd);
    for (int i = 0; i < 4; i++) {
        uint8_t expect = (uint8_t)(0x20 + 28 + i);
        assert(verify_buf[i * 1024] == expect && verify_buf[i * 1024 + 1023] == expect);
    }
    /* Already rotated -> idempotent no-op */
    assert(hotd_rotate_oversized_log(big_log, 16384ULL, 4096ULL) == false);

    /* Pass 5: v41 Bounded diagnostics tracev3 pruning (highest-seq kept, non-hex & symlink untouched) */
    char diag_p[320];
    snprintf(diag_p, sizeof(diag_p), "%s/Persist", base);
    mkdir_p(diag_p);
    char tv[384];
    for (int seq = 0x170; seq <= 0x176; seq++) {
        snprintf(tv, sizeof(tv), "%s/%016x.tracev3", diag_p, seq);
        write_dummy(tv, 4096, 1700001000 + seq);
    }
    char non_hex[384], non_tv3[384], sym_tv3[384];
    snprintf(non_hex, sizeof(non_hex), "%s/nothex_keep_0001.tracev3", diag_p);
    snprintf(non_tv3, sizeof(non_tv3), "%s/version.plist", diag_p);
    snprintf(sym_tv3, sizeof(sym_tv3), "%s/0000000000000100.tracev3", diag_p);
    write_dummy(non_hex, 512, 1700000500);
    write_dummy(non_tv3, 256, 1700000500);
    assert(symlink(victim_file, sym_tv3) == 0);

    struct hotd_tracev3_stats tst;
    hotd_prune_tracev3_dir(diag_p, 3u, &tst);
    /* 7 real files -> keep 0x176, 0x175, 0x174; prune 0x170..0x173 (4 files * 4096 = 16384 B) */
    assert(tst.kept_files == 3u && tst.pruned_files == 4u && tst.freed_bytes == 16384ULL);
    snprintf(tv, sizeof(tv), "%s/0000000000000176.tracev3", diag_p); assert(exists_lstat(tv));
    snprintf(tv, sizeof(tv), "%s/0000000000000175.tracev3", diag_p); assert(exists_lstat(tv));
    snprintf(tv, sizeof(tv), "%s/0000000000000174.tracev3", diag_p); assert(exists_lstat(tv));
    snprintf(tv, sizeof(tv), "%s/0000000000000173.tracev3", diag_p); assert(!exists_lstat(tv));
    snprintf(tv, sizeof(tv), "%s/0000000000000170.tracev3", diag_p); assert(!exists_lstat(tv));
    assert(exists_lstat(non_hex) && exists_lstat(non_tv3));
    assert(exists_lstat(sym_tv3) && exists_lstat(victim_file));
    /* Idempotent second pass */
    hotd_prune_tracev3_dir(diag_p, 3u, &tst);
    assert(tst.kept_files == 3u && tst.pruned_files == 0u && tst.freed_bytes == 0ULL);

    /* Pass 6: v44 Bounded systemstats microstackshots.gz pruning (control files & symlinks untouched) */
    char ss_dir[320];
    snprintf(ss_dir, sizeof(ss_dir), "%s/systemstats", base);
    mkdir_p(ss_dir);
    char ssf[420];
    for (int idx = 0; idx < 8; idx++) {
        snprintf(ssf, sizeof(ssf), "%s/%08X-10B6-44A4-8111-200A860B6861.microstackshots.bootinfo.gz", ss_dir, 0x1000 + idx);
        write_dummy(ssf, 8192, 1700002000 + idx * 100);
    }
    char ss_cur[384], ss_last[384], ss_bld[384], ss_bad[384], ss_sym[420];
    snprintf(ss_cur, sizeof(ss_cur), "%s/current_boot_uuid", ss_dir);
    snprintf(ss_last, sizeof(ss_last), "%s/last_boot_uuid", ss_dir);
    snprintf(ss_bld, sizeof(ss_bld), "%s/last_build", ss_dir);
    snprintf(ss_bad, sizeof(ss_bad), "%s/not-a-uuid.microstackshots.bootinfo.gz", ss_dir);
    snprintf(ss_sym, sizeof(ss_sym), "%s/00000001-10B6-44A4-8111-200A860B6861.microstackshots.bootinfo.gz", ss_dir);
    write_dummy(ss_cur, 37, 1700000100);
    write_dummy(ss_last, 37, 1700000100);
    write_dummy(ss_bld, 6, 1700000100);
    write_dummy(ss_bad, 1024, 1700000100);
    assert(symlink(victim_file, ss_sym) == 0);

    struct hotd_tracev3_stats sst;
    hotd_prune_systemstats_dir(ss_dir, 4u, &sst);
    /* 8 real microstackshots -> keep newest 4 (0x1004..0x1007), prune 0x1000..0x1003 (4 * 8192 = 32768 B) */
    assert(sst.kept_files == 4u && sst.pruned_files == 4u && sst.freed_bytes == 32768ULL);
    snprintf(ssf, sizeof(ssf), "%s/00001007-10B6-44A4-8111-200A860B6861.microstackshots.bootinfo.gz", ss_dir); assert(exists_lstat(ssf));
    snprintf(ssf, sizeof(ssf), "%s/00001004-10B6-44A4-8111-200A860B6861.microstackshots.bootinfo.gz", ss_dir); assert(exists_lstat(ssf));
    snprintf(ssf, sizeof(ssf), "%s/00001003-10B6-44A4-8111-200A860B6861.microstackshots.bootinfo.gz", ss_dir); assert(!exists_lstat(ssf));
    snprintf(ssf, sizeof(ssf), "%s/00001000-10B6-44A4-8111-200A860B6861.microstackshots.bootinfo.gz", ss_dir); assert(!exists_lstat(ssf));
    assert(exists_lstat(ss_cur) && exists_lstat(ss_last) && exists_lstat(ss_bld) && exists_lstat(ss_bad));
    assert(exists_lstat(ss_sym) && exists_lstat(victim_file));
    /* Idempotent second pass */
    hotd_prune_systemstats_dir(ss_dir, 4u, &sst);
    assert(sst.kept_files == 4u && sst.pruned_files == 0u && sst.freed_bytes == 0ULL);

    /* Pass 7: v54 Bounded coresymbolicationd cache watermark reset (below wm no-op, above wm clears reg files, preserves dir/subdir/symlink/victim) */
    char cs_dir[320], cs_sub[384], cs_sub_f[420], cs_f1[384], cs_f2[384], cs_sym[384], cs_dir_sym[320];
    snprintf(cs_dir, sizeof(cs_dir), "%s/coresym", base);
    snprintf(cs_sub, sizeof(cs_sub), "%s/nested", cs_dir);
    snprintf(cs_sub_f, sizeof(cs_sub_f), "%s/stay.bin", cs_sub);
    snprintf(cs_f1, sizeof(cs_f1), "%s/data1", cs_dir);
    snprintf(cs_f2, sizeof(cs_f2), "%s/data2", cs_dir);
    snprintf(cs_sym, sizeof(cs_sym), "%s/link_escape", cs_dir);
    snprintf(cs_dir_sym, sizeof(cs_dir_sym), "%s/coresym_sym", base);
    mkdir_p(cs_dir);
    mkdir_p(cs_sub);
    write_dummy(cs_sub_f, 4096, 1700003000);
    write_dummy(cs_f1, 10240, 1700003000);
    write_dummy(cs_f2, 10240, 1700003100);
    assert(symlink(victim_file, cs_sym) == 0);
    assert(symlink(victim_dir, cs_dir_sym) == 0);

    struct hotd_tracev3_stats cst;
    /* Symlink directory root MUST be ignored completely */
    hotd_prune_coresymbolication_cache(cs_dir_sym, 1ULL, &cst);
    assert(cst.pruned_files == 0u && exists_lstat(victim_file));
    /* Total = 20480 B <= 32768 B watermark -> NO-OP */
    hotd_prune_coresymbolication_cache(cs_dir, 32768ULL, &cst);
    assert(cst.kept_files == 2u && cst.pruned_files == 0u && cst.freed_bytes == 0ULL);
    assert(exists_lstat(cs_f1) && exists_lstat(cs_f2));
    /* Total = 20480 B > 16384 B watermark -> clears cs_f1 & cs_f2, preserves dir, nested subdir, symlink & victim */
    hotd_prune_coresymbolication_cache(cs_dir, 16384ULL, &cst);
    assert(cst.kept_files == 0u && cst.pruned_files == 2u && cst.freed_bytes == 20480ULL);
    assert(exists_lstat(cs_dir));
    assert(!exists_lstat(cs_f1) && !exists_lstat(cs_f2));
    assert(exists_lstat(cs_sub) && exists_lstat(cs_sub_f));
    assert(exists_lstat(cs_sym) && exists_lstat(victim_file));
    /* Idempotent second pass */
    hotd_prune_coresymbolication_cache(cs_dir, 16384ULL, &cst);
    assert(cst.kept_files == 0u && cst.pruned_files == 0u && cst.freed_bytes == 0ULL);

    /* Pass 8: v54 Bounded CrashReporter top-level .ips/.ips.synced/.crash/.diag retention (keeps newest N, skips hidden/other/subdirs/symlinks) */
    char cr_dir[320], cr_retired[384], cr_retired_ips[420], cr_other[384], cr_hidden[384], cr_sym[384], crf[420];
    snprintf(cr_dir, sizeof(cr_dir), "%s/CrashReporter", base);
    snprintf(cr_retired, sizeof(cr_retired), "%s/Retired", cr_dir);
    snprintf(cr_retired_ips, sizeof(cr_retired_ips), "%s/old_retired.ips", cr_retired);
    snprintf(cr_other, sizeof(cr_other), "%s/user_notes.txt", cr_dir);
    snprintf(cr_hidden, sizeof(cr_hidden), "%s/.hidden.ips", cr_dir);
    snprintf(cr_sym, sizeof(cr_sym), "%s/00_symlink.ips", cr_dir);
    mkdir_p(cr_dir);
    mkdir_p(cr_retired);
    write_dummy(cr_retired_ips, 2048, 1700000100);
    write_dummy(cr_other, 1024, 1700000100);
    write_dummy(cr_hidden, 1024, 1700000100);
    assert(symlink(victim_file, cr_sym) == 0);

    const char *cr_names[6] = {
        "app0.ips",
        "app1.ips.synced",
        "app2.crash",
        "app3.diag",
        "app4.ips",
        "app5.ips.synced",
    };
    for (int i = 0; i < 6; i++) {
        snprintf(crf, sizeof(crf), "%s/%s", cr_dir, cr_names[i]);
        write_dummy(crf, 4096, 1700004000 + i * 100);
    }

    struct hotd_tracev3_stats crt;
    hotd_prune_crash_reports_dir(cr_dir, 3u, &crt);
    /* Keep newest 3: app5, app4, app3; prune oldest 3: app0, app1, app2 (3 * 4096 = 12288 B) */
    assert(crt.kept_files == 3u && crt.pruned_files == 3u && crt.freed_bytes == 12288ULL);
    snprintf(crf, sizeof(crf), "%s/app5.ips.synced", cr_dir); assert(exists_lstat(crf));
    snprintf(crf, sizeof(crf), "%s/app4.ips", cr_dir); assert(exists_lstat(crf));
    snprintf(crf, sizeof(crf), "%s/app3.diag", cr_dir); assert(exists_lstat(crf));
    snprintf(crf, sizeof(crf), "%s/app2.crash", cr_dir); assert(!exists_lstat(crf));
    snprintf(crf, sizeof(crf), "%s/app1.ips.synced", cr_dir); assert(!exists_lstat(crf));
    snprintf(crf, sizeof(crf), "%s/app0.ips", cr_dir); assert(!exists_lstat(crf));
    assert(exists_lstat(cr_retired) && exists_lstat(cr_retired_ips));
    assert(exists_lstat(cr_other) && exists_lstat(cr_hidden));
    assert(exists_lstat(cr_sym) && exists_lstat(victim_file));
    /* Idempotent second pass */
    hotd_prune_crash_reports_dir(cr_dir, 3u, &crt);
    assert(crt.kept_files == 3u && crt.pruned_files == 0u && crt.freed_bytes == 0ULL);

    /* Cleanup temp test root */
    (void)hotd_rm_tree_safe(base, 0, NULL, NULL, NULL);
    printf("HOTD_GPU_CACHE_GC_ASAN_TESTS_PASS\n");
    return 0;
}
"""


def main() -> int:
    hotd_bytes = HOTD_C.read_bytes()
    assert b"\r" not in hotd_bytes, "CR found in userland/hotd.c"
    assert b"\r" not in Path(__file__).read_bytes(), "CR found in test script"
    hotd_txt = hotd_bytes.decode("utf-8")
    for req in (
        "/private/var/db/diagnostics/HighVolume",
        "/private/var/root/Library/Caches/com.apple.coresymbolicationd",
        "/private/var/mobile/Library/Logs/CrashReporter",
        "/private/var/anisetted.log",
        "/private/var/hakios_clash/clashmgr.log",
        "/private/var/hakios_clash/mihomo.log",
    ):
        assert req in hotd_txt, f"Missing expected v54 hotd GC wiring: {req}"
    assert "/private/var/tmp" not in hotd_txt, "Must NEVER auto-prune /private/var/tmp"
    cc = shutil.which("clang") or shutil.which("gcc")
    assert cc is not None, "No host C compiler"
    with tempfile.TemporaryDirectory(prefix="hotd_gc_test_") as td:
        src = Path(td) / "harness.c"
        exe = Path(td) / "harness"
        src.write_text(HARNESS_C, encoding="utf-8")
        cmd = [
            cc, "-std=c11", "-O2", "-g",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
            "-I", str(HOTD_C.parent),
            str(src), "-o", str(exe),
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            print(r.stderr)
            raise AssertionError(f"compile failed rc={r.returncode}")
        run = subprocess.run([str(exe)], capture_output=True, text=True)
        print(run.stdout.strip())
        if run.returncode != 0 or "HOTD_GPU_CACHE_GC_ASAN_TESTS_PASS" not in run.stdout:
            print(run.stderr)
            raise AssertionError(f"test run failed rc={run.returncode}")
    print("ALL_HOTD_CACHE_GC_HOST_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
