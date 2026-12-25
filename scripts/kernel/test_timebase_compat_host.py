#!/usr/bin/env python3
"""Host ASan+LSan+UBSan and TSan unit tests for Wave-59 32-bit mach_timebase_info compat.

Verifies:
  1. Static invariants on redwood_audio.c and timebase-compat-32bit-w59.patch
     (only hooks mach_timebase_info_trap, never mutates kernel clock_timebase_info,
      fast-path bypasses platform binaries and mode=0, root-only sysctl writes).
  2. Mathematical properties of 625/12 -> 52/1:
     - Raw 625/12 overflows uint32_t(1e9 * 12) / 625 == 5456104 Hz (3.519x bug).
     - Compat 52/1 gives uint32_t(1e9 * 1) / 52 == 19230769 Hz (-0.16%, 0 overflow in u32/i32).
     - gcd(52, 1) == 1 (canonical reduced ratio).
  3. Process allowlist parsing, whitespace trimming, empty tokens, wildcard '*',
     prefix matching for all Capcom RE Engine iOS titles, non-match for WeChat/Alipay/banking.
  4. Mode 0 (off), Mode 1 (list), Mode 2 (all non-platform), invalid modes (fail-closed),
     platform-binary bypass, non-625/12 hardware no-op (125/3, 1/1), and sanitizer fuzzing.
  5. Multi-threaded TSan stress test for concurrent sysctl list updates + trap queries.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AUDIO_C = ROOT / "patches/xnu-12377/added/bsd/dev/redwood_audio.c"
CLOCK_PATCH = ROOT / "patches/xnu-12377/timebase-compat-32bit-w59.patch"


def between(src: str, start: str, end: str) -> str:
    i = src.index(start)
    j = src.index(end, i)
    return src[i:j]


def main() -> int:
    audio_src = AUDIO_C.read_text(encoding="utf-8")
    patch_src = CLOCK_PATCH.read_text(encoding="utf-8")

    # 1. Static safety invariants
    assert "mach_timebase_info_trap(" in patch_src
    assert "+extern void nx789j_timebase_info_compat(mach_timebase_info_t info);" in patch_src
    assert "+\tnx789j_timebase_info_compat(&info);" in patch_src
    assert "clock_timebase_info(" in patch_src and "-clock_timebase_info" not in patch_src

    assert "task_get_platform_binary(current_task())" in audio_src
    assert "proc_selfname(proc_name," in audio_src
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_tb_compat," in audio_src
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_tb3_procs," in audio_src
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_tb_compat_stats," in audio_src
    assert 'static char nx789j_tb3_procs[NX789J_TB_PROCS_MAX] = "Resident Evil";' in audio_src
    assert audio_src.count("kauth_cred_getuid(kauth_cred_get()) != 0") >= 4

    core = between(
        audio_src,
        "/* ---- Pure 32-bit timebase compatibility core (Wave-59, host-testable) ---- */",
        "/* ---- End pure 32-bit timebase compatibility core ---- */",
    )

    unit_c = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

{core}

static uint32_t gcd32(uint32_t a, uint32_t b) {{
    while (b != 0u) {{
        uint32_t t = a % b;
        a = b;
        b = t;
    }}
    return a;
}}

int main(void) {{
    /* 1. Verify exact 32-bit overflow math */
    uint32_t raw_u32_prod = (uint32_t)(1000000000u * NX789J_TB_RAW_DENOM);
    uint32_t raw_u32_hz = raw_u32_prod / NX789J_TB_RAW_NUMER;
    assert(raw_u32_hz == 5456104u);

    uint64_t compat_prod64 = 1000000000ULL * (uint64_t)NX789J_TB_COMPAT_DENOM;
    assert(compat_prod64 <= 0x7fffffffULL); /* no overflow in int32_t OR uint32_t */
    uint32_t compat_u32_hz = (uint32_t)(1000000000u * NX789J_TB_COMPAT_DENOM) / NX789J_TB_COMPAT_NUMER;
    assert(compat_u32_hz == 19230769u);
    assert(gcd32(NX789J_TB_COMPAT_NUMER, NX789J_TB_COMPAT_DENOM) == 1u);

    /* 2. Default mode=1 matches RE Engine titles, leaves unrelated 3p apps untouched */
    const char *def_list = "Resident Evil";
    const char *re_titles[] = {{
        "Resident Evil 4",
        "Resident Evil Village",
        "Resident Evil Vi",
        "Resident Evil 2",
        "Resident Evil 3",
        "Resident Evil 7",
    }};
    for (size_t i = 0; i < sizeof(re_titles) / sizeof(re_titles[0]); i++) {{
        uint32_t n = 625u, d = 12u;
        assert(nx789j_tb_compat_decide(&n, &d, NX789J_TB_MODE_LIST, false, re_titles[i], def_list));
        assert(n == 52u && d == 1u);
    }}

    const char *other_apps[] = {{
        "WeChat", "AlipayWallet", "Bilibili", "Wuthering Waves", "MobileSafari", "", "Resident"
    }};
    for (size_t i = 0; i < sizeof(other_apps) / sizeof(other_apps[0]); i++) {{
        uint32_t n = 625u, d = 12u;
        assert(!nx789j_tb_compat_decide(&n, &d, NX789J_TB_MODE_LIST, false, other_apps[i], def_list));
        assert(n == 625u && d == 12u);
    }}

    /* 3. Platform binaries NEVER mutated in any mode (even mode=2 or wildcard '*') */
    for (int m = 0; m <= 2; m++) {{
        uint32_t n = 625u, d = 12u;
        assert(!nx789j_tb_compat_decide(&n, &d, m, true, "Resident Evil 4", "*"));
        assert(n == 625u && d == 12u);
        assert(!nx789j_tb_compat_decide(&n, &d, m, true, "SpringBoard", "*"));
        assert(n == 625u && d == 12u);
        assert(!nx789j_tb_compat_decide(&n, &d, m, true, "audiomxd", "*"));
        assert(n == 625u && d == 12u);
    }}

    /* 4. Mode 0 disables compat; invalid modes fail closed */
    {{
        uint32_t n = 625u, d = 12u;
        assert(!nx789j_tb_compat_decide(&n, &d, NX789J_TB_MODE_OFF, false, "Resident Evil 4", def_list));
        assert(n == 625u && d == 12u);
        assert(!nx789j_tb_compat_decide(&n, &d, -1, false, "Resident Evil 4", def_list));
        assert(!nx789j_tb_compat_decide(&n, &d, 3, false, "Resident Evil 4", def_list));
        assert(n == 625u && d == 12u);
    }}

    /* 5. Mode 2 applies to all non-platform apps */
    {{
        uint32_t n = 625u, d = 12u;
        assert(nx789j_tb_compat_decide(&n, &d, NX789J_TB_MODE_ALL_3P, false, "AnyGame", ""));
        assert(n == 52u && d == 1u);
    }}

    /* 6. Non-625/12 hardware timebases are strict no-ops */
    {{
        uint32_t n = 125u, d = 3u;
        assert(!nx789j_tb_compat_decide(&n, &d, NX789J_TB_MODE_ALL_3P, false, "Resident Evil 4", "*"));
        assert(n == 125u && d == 3u);
        n = 1u; d = 1u;
        assert(!nx789j_tb_compat_decide(&n, &d, NX789J_TB_MODE_ALL_3P, false, "Resident Evil 4", "*"));
        assert(n == 1u && d == 1u);
        assert(!nx789j_tb_compat_decide(NULL, &d, NX789J_TB_MODE_ALL_3P, false, "Resident Evil 4", "*"));
        assert(!nx789j_tb_compat_decide(&n, NULL, NX789J_TB_MODE_ALL_3P, false, "Resident Evil 4", "*"));
    }}

    /* 7. CSV list parsing edge cases: whitespace, empty items, multiple entries, wildcard */
    assert(nx789j_tb_proc_matches_list("Death Stranding", " , Resident Evil ,  Death Stranding  , "));
    assert(nx789j_tb_proc_matches_list("Resident Evil 4", " , Resident Evil ,  Death Stranding  , "));
    assert(!nx789j_tb_proc_matches_list("WeChat", " , ,   , "));
    assert(!nx789j_tb_proc_matches_list("WeChat", ""));
    assert(!nx789j_tb_proc_matches_list(NULL, "Resident Evil"));
    assert(!nx789j_tb_proc_matches_list("Resident Evil 4", NULL));
    assert(nx789j_tb_proc_matches_list("Anything", "Foo, * , Bar"));
    assert(!nx789j_tb_proc_matches_list("", "*"));

    /* 8. Sanitizer strips control chars & enforces truncation */
    {{
        char out[16];
        nx789j_tb_sanitize_procs("RE4\\n\\r\\x01,Village\\t!", out, sizeof(out));
        assert(strcmp(out, "RE4,Village!") == 0);
        nx789j_tb_sanitize_procs("0123456789ABCDEFGH", out, sizeof(out));
        assert(strlen(out) == 15u && strcmp(out, "0123456789ABCDE") == 0);
        nx789j_tb_sanitize_procs(NULL, out, sizeof(out));
        assert(out[0] == '\\0');
    }}

    printf("TB_COMPAT_UNIT_OK\\n");
    return 0;
}}
"""

    tsan_c = f"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

{core}

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_mode = NX789J_TB_MODE_LIST;
static char g_procs[NX789J_TB_PROCS_MAX] = "Resident Evil";
static uint64_t g_hits = 0;

static void *writer_thread(void *arg) {{
    (void)arg;
    const char *lists[3] = {{
        "Resident Evil",
        "Resident Evil, Death Stranding",
        "  , Resident Evil  "
    }};
    for (int i = 0; i < 4000; i++) {{
        char clean[NX789J_TB_PROCS_MAX];
        nx789j_tb_sanitize_procs(lists[i % 3], clean, sizeof(clean));
        pthread_mutex_lock(&g_lock);
        strncpy(g_procs, clean, sizeof(g_procs) - 1u);
        g_procs[sizeof(g_procs) - 1u] = '\\0';
        pthread_mutex_unlock(&g_lock);
        __atomic_store_n(&g_mode, (i % 7 == 0) ? NX789J_TB_MODE_ALL_3P : NX789J_TB_MODE_LIST,
            __ATOMIC_RELAXED);
    }}
    return NULL;
}}

static void *reader_thread(void *arg) {{
    int tid = *(int *)arg;
    for (int i = 0; i < 4000; i++) {{
        uint32_t n = 625u, d = 12u;
        bool is_plat = ((i + tid) % 4 == 0);
        const char *name = ((i + tid) % 2 == 0) ? "Resident Evil 4" : "WeChat";
        if (!is_plat && __atomic_load_n(&g_mode, __ATOMIC_RELAXED) != NX789J_TB_MODE_OFF) {{
            pthread_mutex_lock(&g_lock);
            int mode = __atomic_load_n(&g_mode, __ATOMIC_RELAXED);
            if (nx789j_tb_compat_decide(&n, &d, mode, false, name, g_procs)) {{
                assert(n == 52u && d == 1u);
                g_hits++;
            }} else {{
                assert(n == 625u && d == 12u);
            }}
            pthread_mutex_unlock(&g_lock);
        }}
    }}
    return NULL;
}}

int main(void) {{
    pthread_t wt, rt[3];
    int tids[3] = {{0, 1, 2}};
    assert(pthread_create(&wt, NULL, writer_thread, NULL) == 0);
    for (int i = 0; i < 3; i++) {{
        assert(pthread_create(&rt[i], NULL, reader_thread, &tids[i]) == 0);
    }}
    pthread_join(wt, NULL);
    for (int i = 0; i < 3; i++) {{
        pthread_join(rt[i], NULL);
    }}
    assert(g_hits > 0);
    printf("TB_COMPAT_TSAN_OK hits=%llu\\n", (unsigned long long)g_hits);
    return 0;
}}
"""

    with tempfile.TemporaryDirectory(prefix="tb_compat_host_") as td:
        td_p = Path(td)
        u_src = td_p / "unit.c"
        t_src = td_p / "tsan.c"
        u_src.write_text(unit_c, encoding="utf-8")
        t_src.write_text(tsan_c, encoding="utf-8")

        compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
        assert compilers, "Neither clang nor gcc found"
        for cc in compilers:
            u_bin = td_p / f"unit_{cc}"
            subprocess.run(
                [cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
                 "-fsanitize=address,undefined", str(u_src), "-o", str(u_bin)],
                check=True,
            )
            out = subprocess.check_output([str(u_bin)], text=True).strip()
            assert "TB_COMPAT_UNIT_OK" in out, out
            print(f"  [{cc} ASan+UBSan] {out}")

        tsan_cc = shutil.which("clang") or shutil.which("gcc")
        t_bin = td_p / "tsan_bin"
        subprocess.run(
            [tsan_cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror",
             "-fsanitize=thread", "-pthread", str(t_src), "-o", str(t_bin)],
            check=True,
        )
        tout = subprocess.check_output([str(t_bin)], text=True).strip()
        assert "TB_COMPAT_TSAN_OK" in tout, tout
        print(f"  [{Path(tsan_cc).name} TSan] {tout}")

    print("PASS: test_timebase_compat_host.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
