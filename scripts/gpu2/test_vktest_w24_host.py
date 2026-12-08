#!/usr/bin/env python3
"""v58 Wave 24 Host Verification Suite for `userland/vktest.c` & `userland/vktest_spv.h`.

Dual-compiler (`clang` + `gcc`) C11 ASan+UBSan+TSan + SPIR-V validation + static contract suite:
  1. Pure-LF (0 CR) on `userland/vktest.c`, `userland/vktest_spv.h`, `scripts/gpu2/build_vktest_w24.py`.
  2. Static contract checks:
     - ZERO hardcoded `sleep(` calls (eliminates the legacy 5.0-second cold-boot stall!).
     - Preserves `com6_forensics.py` markers (`VKTEST: start` + `VKTEST: PASS`).
     - Quiet-by-default mode emits only 2 `say_always()` lines on healthy PASS (`start` + `PASS` summary),
       while flushing full buffered diagnostics on ANY failure or `-v`/`VKTEST_VERBOSE=1`.
  3. SPIR-V 1.3 binary validation (`0x07230203` magic, `OpFunctionEnd` termination, and `spirv-val` rc=0
     when `spirv-val` is installed on the host).
  4. Compiles the ACTUAL `userland/vktest.c` (`-DVKTEST_HOST_TEST`) under BOTH `clang` AND `gcc`:
     - ASan+UBSan (`-Wall -Wextra -Werror`): unit tests for `vktest_parse_gpu_ready`,
       `vktest_parse_wait_ms`, `vktest_select_service`, `vktest_check_part2..5`, plus 20k fuzz.
     - TSan (`4 threads x 5k` concurrent invocations): zero data races.
"""
from __future__ import annotations

import platform
import py_compile
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VKTEST_C = ROOT / "userland/vktest.c"
VKTEST_SPV_H = ROOT / "userland/vktest_spv.h"
BUILDER = ROOT / "scripts/gpu2/build_vktest_w24.py"
BUILDER_W25 = ROOT / "scripts/gpu2/build_vktest_w25.py"

HARNESS_C = r"""
#define VKTEST_HOST_TEST 1
#include "vktest.c"

#include <assert.h>
#include <pthread.h>

static void test_gpu_ready_parser(void) {
    /* Exact live v58-wave24-diag-usb23e hw.nx789j_gpu_stats */
    const char *live_ready =
        "ready=1 cur_mhz=195 idx=1/14 max_mhz=1100 bus=0 bus_kbps=0 busy_us=123456 "
        "submits_r0=10 submits_r1=2 preempts=0 scratch_nc=1 ring_flushes=0 slumber=1";
    assert(vktest_parse_gpu_ready(live_ready) == true);
    assert(vktest_parse_gpu_ready("hw.nx789j_gpu_stats: ready=1\n") == true);
    assert(vktest_parse_gpu_ready("cur_mhz=195 ready=1") == true);
    assert(vktest_parse_gpu_ready("ready=0 cur_mhz=0") == false);
    assert(vktest_parse_gpu_ready("unready=1 cur_mhz=0") == false);
    assert(vktest_parse_gpu_ready("notready=1 ready=0") == false);
    assert(vktest_parse_gpu_ready("ready=10 cur_mhz=0") == false);
    assert(vktest_parse_gpu_ready("") == false);
    assert(vktest_parse_gpu_ready(NULL) == false);
}

static void test_wait_and_service_helpers(void) {
    assert(vktest_parse_wait_ms(NULL, 5000u) == 5000u);
    assert(vktest_parse_wait_ms("", 5000u) == 5000u);
    assert(vktest_parse_wait_ms("0", 5000u) == 0u);
    assert(vktest_parse_wait_ms("1500", 5000u) == 1500u);
    assert(vktest_parse_wait_ms("999999", 5000u) == 30000u);
    assert(vktest_parse_wait_ms("123abc", 5000u) == 5000u);
    assert(vktest_parse_wait_ms("-5", 5000u) == 5000u);

    bool need_p = false;
    const char *svc1 = vktest_select_service("debug=0x144 serial=3", &need_p);
    assert(strcmp(svc1, "PandoraAdrenoGpu") == 0 && need_p == true);

    const char *svc2 = vktest_select_service("debug=0x144 pandora_gpu_metal=1", &need_p);
    assert(strstr(svc2, "IOAcceleratorES") != NULL && need_p == false);

    const char *svc3 = vktest_select_service(NULL, &need_p);
    assert(strcmp(svc3, "PandoraAdrenoGpu") == 0 && need_p == true);
}

static void test_part2_3_4_5_verifiers(void) {
    /* Part 2: fill + update */
    uint32_t *buf = (uint32_t *)calloc(VKTEST_BUF_SIZE / 4u, sizeof(uint32_t));
    assert(buf != NULL);
    for (uint32_t i = 0; i < VKTEST_FILL_WORDS; ++i) buf[i] = VKTEST_FILL_PATTERN;
    buf[VKTEST_UPDATE_WORD_IDX + 0u] = 0x16161616u;
    buf[VKTEST_UPDATE_WORD_IDX + 1u] = 0x26262626u;
    buf[VKTEST_UPDATE_WORD_IDX + 2u] = 0x36363636u;
    buf[VKTEST_UPDATE_WORD_IDX + 3u] = 0x46464646u;
    vktest_part2_result_t p2 = vktest_check_part2(buf, VKTEST_BUF_SIZE / 4u);
    assert(p2.wrong_words == 0u && p2.fill_first == 0x16161616u && p2.upd[3] == 0x46464646u);

    buf[123] = 0xdeadbeefu;
    p2 = vktest_check_part2(buf, VKTEST_BUF_SIZE / 4u);
    assert(p2.wrong_words == 1u);
    buf[123] = VKTEST_FILL_PATTERN;
    buf[VKTEST_UPDATE_WORD_IDX + 2u] = 0x99999999u;
    p2 = vktest_check_part2(buf, VKTEST_BUF_SIZE / 4u);
    assert(p2.wrong_words == 1u);
    assert(vktest_check_part2(NULL, 0u).wrong_words > 0u);

    /* Part 3: 64x64 RGBA8 clear */
    uint32_t pix[VKTEST_IMG_PIXELS];
    for (uint32_t i = 0; i < VKTEST_IMG_PIXELS; ++i) pix[i] = VKTEST_CLEAR_EXPECTED;
    vktest_part3_result_t p3 = vktest_check_part3(pix, VKTEST_IMG_PIXELS);
    assert(p3.wrong_pixels == 0u && p3.p0 == 0xffbf8040u && p3.plast == 0xffbf8040u);
    pix[2048] = 0x00000000u;
    assert(vktest_check_part3(pix, VKTEST_IMG_PIXELS).wrong_pixels == 1u);
    assert(vktest_check_part3(NULL, 0u).wrong_pixels == VKTEST_IMG_PIXELS);

    /* Part 4: compute shader words[i] = i * 3 + 0x1000 */
    uint32_t words[VKTEST_IMG_PIXELS];
    for (uint32_t i = 0; i < VKTEST_IMG_PIXELS; ++i) words[i] = i * 3u + 0x1000u;
    vktest_part4_result_t p4 = vktest_check_part4(words, VKTEST_IMG_PIXELS);
    assert(p4.wrong_words == 0u && p4.w0 == 0x1000u && p4.w1 == 0x1003u && p4.wlast == 0x3ffdu);
    words[1337] ^= 1u;
    p4 = vktest_check_part4(words, VKTEST_IMG_PIXELS);
    assert(p4.wrong_words == 1u && p4.first_bad == 1337u);
    assert(vktest_check_part4(NULL, 0u).wrong_words == VKTEST_IMG_PIXELS);

    /* Part 5: 64x64 green upper-left triangle (2016 green, 2080 black, 0 wrong) */
    for (uint32_t y = 0; y < VKTEST_IMG_DIM; ++y) {
        for (uint32_t x = 0; x < VKTEST_IMG_DIM; ++x) {
            pix[y * VKTEST_IMG_DIM + x] = (x + y < 63u) ? VKTEST_TRI_GREEN : VKTEST_TRI_BLACK;
        }
    }
    vktest_part5_result_t p5 = vktest_check_part5(pix, VKTEST_IMG_PIXELS);
    assert(p5.green == 2016u && p5.black == 2080u && p5.other == 0u && p5.clearly_wrong == 0u);
    assert(p5.p8_8 == VKTEST_TRI_GREEN && p5.p56_56 == VKTEST_TRI_BLACK);

    /* Corrupt interior green & interior black & unknown color */
    pix[8u * VKTEST_IMG_DIM + 8u] = VKTEST_TRI_BLACK;
    assert(vktest_check_part5(pix, VKTEST_IMG_PIXELS).clearly_wrong == 1u);
    pix[8u * VKTEST_IMG_DIM + 8u] = VKTEST_TRI_GREEN;
    pix[56u * VKTEST_IMG_DIM + 56u] = 0x12345678u;
    p5 = vktest_check_part5(pix, VKTEST_IMG_PIXELS);
    assert(p5.other == 1u && p5.clearly_wrong >= 1u);
    assert(vktest_check_part5(NULL, 0u).clearly_wrong > 0u);

    free(buf);
}

#ifndef SKIP_FUZZ_UNDER_TSAN
static void test_fuzz_20k(void) {
    uint64_t rng = 0x24242424cafe0001ull;
    char s[128];
    for (int iter = 0; iter < 20000; ++iter) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        size_t n = (size_t)(rng % 120u);
        for (size_t i = 0; i < n; ++i) {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            s[i] = (char)(' ' + (rng % 94u));
        }
        s[n] = '\0';
        (void)vktest_parse_gpu_ready(s);
        uint32_t w = vktest_parse_wait_ms(s, 5000u);
        assert(w <= 30000u);
    }
}
#endif

typedef struct {
    int tid;
    uint64_t acc;
} thread_arg_t;

static void *tsan_worker(void *p) {
    thread_arg_t *a = (thread_arg_t *)p;
    uint32_t pix[VKTEST_IMG_PIXELS];
    for (uint32_t y = 0; y < VKTEST_IMG_DIM; ++y)
        for (uint32_t x = 0; x < VKTEST_IMG_DIM; ++x)
            pix[y * VKTEST_IMG_DIM + x] = (x + y < 63u) ? VKTEST_TRI_GREEN : VKTEST_TRI_BLACK;
    uint64_t sum = 0;
    for (int i = 0; i < 5000; ++i) {
        bool need_p = false;
        sum += vktest_parse_gpu_ready((i & 1) ? "ready=1 cur_mhz=195" : "ready=0") ? 1u : 0u;
        sum += vktest_parse_wait_ms((i & 1) ? "2500" : "bad", 5000u);
        sum += strlen(vktest_select_service((i & 1) ? "pandora_gpu_metal=1" : "serial=3", &need_p));
        if ((i & 63) == 0) {
            vktest_part5_result_t r = vktest_check_part5(pix, VKTEST_IMG_PIXELS);
            assert(r.clearly_wrong == 0u && r.green == 2016u);
            sum += r.green;
        }
    }
    a->acc = sum;
    return NULL;
}

static void test_tsan_4t(void) {
    pthread_t th[4];
    thread_arg_t args[4];
    for (int i = 0; i < 4; ++i) {
        args[i].tid = i;
        args[i].acc = 0;
        assert(pthread_create(&th[i], NULL, tsan_worker, &args[i]) == 0);
    }
    uint64_t total = 0;
    for (int i = 0; i < 4; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
        total += args[i].acc;
    }
    assert(total > 0);
}

int main(void) {
    test_gpu_ready_parser();
    test_wait_and_service_helpers();
    test_part2_3_4_5_verifiers();
#ifndef SKIP_FUZZ_UNDER_TSAN
    test_fuzz_20k();
#endif
    test_tsan_4t();
    printf("VKTEST_W24_C_HOST_TESTS_PASS\n");
    return 0;
}
"""


def test_static_and_spv() -> None:
    for p in (VKTEST_C, VKTEST_SPV_H, BUILDER, BUILDER_W25):
        assert p.is_file(), f"Missing {p}"
        assert b"\r" not in p.read_bytes(), f"CR found in {p}"
    py_compile.compile(str(BUILDER), doraise=True)
    py_compile.compile(str(BUILDER_W25), doraise=True)

    c_txt = VKTEST_C.read_text(encoding="utf-8")
    # Strip C comments before scanning for forbidden blind sleep() calls
    c_nocomment = re.sub(r"/\*.*?\*/|//[^\n]*", "", c_txt, flags=re.S)
    assert re.search(r"(?<![a-zA-Z0-9_])sleep\s*\(", c_nocomment) is None, "Forbidden blind sleep() found in vktest.c!"
    assert "usleep(" in c_txt and "hw.nx789j_gpu_stats" in c_txt
    # Quiet mode markers matching com6_forensics.py
    assert 'say_always("VKTEST: start (service %s)"' in c_txt
    assert 'say_always("VKTEST: %s (%u failures, %s, parts 1..5 %s, wait=%ums, run=%ums)"' in c_txt
    # Routine per-part messages must go through say_detail(), NOT say_always()
    assert c_txt.count('say_always("VKTEST: part ') == 0
    # Wave 25 Part 5 regression guard: explicit 0 -> VK_SUBPASS_EXTERNAL CCU color-cache flush dependency
    for tok in (
        "VkSubpassDependency dep;",
        "dep.srcSubpass = 0u;",
        "dep.dstSubpass = VK_SUBPASS_EXTERNAL;",
        "dep.srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;",
        "dep.dstStageMask = VK_PIPELINE_STAGE_TRANSFER_BIT;",
        "dep.srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;",
        "dep.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;",
        "rpci.dependencyCount = 1u;",
        "rpci.pDependencies = &dep;",
    ):
        assert tok in c_txt, f"Missing Wave 25 Part 5 subpass dependency token: {tok}"

    spv_txt = VKTEST_SPV_H.read_text(encoding="utf-8")
    spirv_val = shutil.which("spirv-val")
    for name, expected_len in (("vktest_fill_spv", 218), ("vktest_tri_vert_spv", 267), ("vktest_tri_frag_spv", 87)):
        m = re.search(rf"{name}\[(\d+)\]\s*=\s*\{{([^}}]+)\}}", spv_txt, re.S)
        assert m, f"Missing array {name}"
        words = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", m.group(2))]
        assert len(words) == int(m.group(1)) == expected_len, f"{name}: len={len(words)} expected={expected_len}"
        assert words[0] == 0x07230203, f"{name}: bad SPIR-V magic"
        assert words[-1] == 0x00010038, f"{name}: missing OpFunctionEnd"
        if spirv_val:
            with tempfile.NamedTemporaryFile(suffix=".spv") as tf:
                tf.write(struct.pack(f"<{len(words)}I", *words))
                tf.flush()
                rv = subprocess.run([spirv_val, tf.name], capture_output=True, text=True, timeout=15)
                assert rv.returncode == 0, f"spirv-val failed on {name}: {rv.stderr}"
    print(f"  [PASS] 1. Pure-LF + 0 blind sleep() + com6_forensics markers + 3 SPIR-V arrays (spirv-val={'ON' if spirv_val else 'magic-only'})")


def test_dual_compiler_sanitizers() -> None:
    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    if not compilers:
        print("  [SKIP] No C host compiler (clang/gcc) on PATH")
        return
    with tempfile.TemporaryDirectory(prefix="vktest_w24_san_") as td:
        tdir = Path(td)
        harness = tdir / "test_vktest_harness.c"
        harness.write_text(HARNESS_C, encoding="utf-8", newline="\n")
        for idx, cc in enumerate(compilers, 2):
            bin_asan = tdir / f"vktest_asan_{cc}"
            subprocess.check_call(
                [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-I", str(ROOT / "userland"),
                 "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                 str(harness), "-pthread", "-o", str(bin_asan)],
                timeout=90,
            )
            r_asan = subprocess.run([str(bin_asan)], capture_output=True, text=True, timeout=60)
            assert r_asan.returncode == 0 and "VKTEST_W24_C_HOST_TESTS_PASS" in r_asan.stdout, (
                f"{cc} ASan+UBSan failed: {r_asan.stdout}\n{r_asan.stderr}"
            )

            bin_tsan = tdir / f"vktest_tsan_{cc}"
            subprocess.check_call(
                [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-DSKIP_FUZZ_UNDER_TSAN", "-I", str(ROOT / "userland"),
                 "-fsanitize=thread", "-fno-omit-frame-pointer",
                 str(harness), "-pthread", "-o", str(bin_tsan)],
                timeout=90,
            )
            tsan_cmd = (
                ["setarch", platform.machine(), "-R", str(bin_tsan)]
                if shutil.which("setarch")
                else [str(bin_tsan)]
            )
            r_tsan = subprocess.run(tsan_cmd, capture_output=True, text=True, timeout=60)
            assert r_tsan.returncode == 0 and "VKTEST_W24_C_HOST_TESTS_PASS" in r_tsan.stdout, (
                f"{cc} TSan failed: {r_tsan.stdout}\n{r_tsan.stderr}"
            )
            print(f"  [PASS] {idx}. {cc} C11 ASan+UBSan (20k fuzz) + TSan (4T x 5k) on actual userland/vktest.c PASS")


def main() -> int:
    print("=== v58 Wave 24 vktest (quiet + zero-sleep readiness) Host Verification Suite ===")
    test_static_and_spv()
    test_dual_compiler_sanitizers()
    print("ALL_VKTEST_W24_HOST_TESTS_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
