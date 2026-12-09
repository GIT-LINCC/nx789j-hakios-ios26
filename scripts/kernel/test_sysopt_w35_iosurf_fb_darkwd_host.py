#!/usr/bin/env python3
"""Host ASan+UBSan+TSan regression test for v58-w35 backboardd crash & unwakeable-respring fixes:
  1. MiniIOSurface.cpp: bulk-attachment valuesSize sync (fixes iOS 26 HLG/BT.2020
     _IOSurfaceClientCopyAllValues NULL -> backboardd CA::HDRProcessorInternal SIGSEGV far=0x0).
  2. MiniIOMobileFramebuffer.cpp: overlapping backboardd crash-respawn client handoff
     (purges stale dead-client committed layers / unlatched swap IDs / slowed VSync without
     clobbering a live respawned backboardd when the dead client closes later).
  3. redwood_buttons.c: kernel dark power-wake-stall self-heal watchdog FSM
     (0 false positives on lock/wake/double-tap/shutdown; 3 unhandled dark presses -> respring).
"""
from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile


def extract_block(text: str, start_marker: str, end_marker: str, label: str) -> str:
    s = text.find(start_marker)
    assert s != -1, f"Missing start marker for {label}: {start_marker}"
    e = text.find(end_marker, s)
    assert e != -1, f"Missing end marker for {label}: {end_marker}"
    return text[s : e + len(end_marker)]


def check_pure_lf(path: Path) -> None:
    raw = path.read_bytes()
    assert b"\r" not in raw, f"CR byte detected in {path}"


def check_static_contracts(repo: Path) -> None:
    surf_h = (repo / "patches/xnu-12377/added/iokit/Kernel/MiniIOSurface.h").read_text(encoding="utf-8")
    surf_c = (repo / "patches/xnu-12377/added/iokit/Kernel/MiniIOSurface.cpp").read_text(encoding="utf-8")
    fb_c = (repo / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp").read_text(encoding="utf-8")
    btn_c = (repo / "patches/xnu-12377/added/bsd/dev/redwood_buttons.c").read_text(encoding="utf-8")

    for p in (
        repo / "patches/xnu-12377/added/iokit/Kernel/MiniIOSurface.h",
        repo / "patches/xnu-12377/added/iokit/Kernel/MiniIOSurface.cpp",
        repo / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp",
        repo / "patches/xnu-12377/added/bsd/dev/redwood_buttons.c",
    ):
        check_pure_lf(p)

    # 1. MiniIOSurface static wiring
    assert "uint32_t                        valuesSerializedSize;" in surf_h
    assert "void syncBulkValuesSize(void);" in surf_h
    assert "valuesSerializedSize = 0;" in surf_h
    assert "valuesSerializedSize = size;" in surf_c
    assert "sh->valuesSize = minisurf_effective_values_size(size, sh->attachments, sizeof(sh->attachments));" in surf_c
    assert "minisurf_should_serialize_copy_all(" in surf_c
    assert surf_c.count("syncBulkValuesSize();") >= 4, (
        f"Expected >=4 syncBulkValuesSize() call sites (create/setBulk/setYCbCr/removeBulk), got {surf_c.count('syncBulkValuesSize();')}"
    )
    # Verify syncBulkValuesSize does NOT bump valuesSeed
    m = re.search(r"MiniIOSurface::syncBulkValuesSize\(void\)\s*\{([^}]+)\}", surf_c)
    assert m is not None, "Missing MiniIOSurface::syncBulkValuesSize body"
    assert "valuesSeed" not in m.group(1), "syncBulkValuesSize must NOT bump valuesSeed"

    # 2. MiniIOMobileFramebuffer static wiring
    assert "uint32_t        fSwapClientGen;" in fb_c
    assert "void claimSwapClient(void);" in fb_c
    assert "fb_handoff_on_claim_w35(" in fb_c
    assert "fb_handoff_on_close_w35(" in fb_c
    assert fb_c.count("claimSwapClient();") >= 3, (
        f"Expected >=3 claimSwapClient() call sites (SwapBegin/SwapEnd/Notifications), got {fb_c.count('claimSwapClient();')}"
    )

    # 3. redwood_buttons.c static wiring
    assert "redwood_dark_wd_on_power_down(" in btn_c
    assert "redwood_dark_wd_on_power_up(" in btn_c
    assert "redwood_dark_wd_tick(" in btn_c
    assert "dark_wd_execute_recovery(" in btn_c
    assert "nx789j_dark_wake_wd" in btn_c
    # Verify lock-safe PID collection outside proc_iterate
    assert "proc_find(t.sb_pid)" in btn_c and "proc_rele(sp)" in btn_c
    assert "proc_find(t.bb_pid)" in btn_c and "proc_rele(bp)" in btn_c
    print("STATIC_CONTRACTS_OK")


def build_c_harness(repo: Path) -> str:
    surf_c = (repo / "patches/xnu-12377/added/iokit/Kernel/MiniIOSurface.cpp").read_text(encoding="utf-8")
    fb_c = (repo / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp").read_text(encoding="utf-8")
    btn_c = (repo / "patches/xnu-12377/added/bsd/dev/redwood_buttons.c").read_text(encoding="utf-8")

    surf_helpers = extract_block(
        surf_c,
        "/* ---- Pure v58-w35 IOSurface bulk-attachment valuesSize sync helpers (host-testable, FP_ARITH=0) ---- */",
        "/* ---- End pure v58-w35 IOSurface bulk-attachment valuesSize sync helpers ---------------------------- */",
        "MiniIOSurface helpers",
    )
    fb_helpers = extract_block(
        fb_c,
        "/* ---- Pure v58-w35 overlapping backboardd crash-respawn handoff helpers (host-testable, FP_ARITH=0) ---- */",
        "/* ---- End pure v58-w35 overlapping backboardd crash-respawn handoff helpers --------------------------- */",
        "MiniIOMobileFramebuffer handoff helpers",
    )
    btn_helpers = extract_block(
        btn_c,
        "/* ---- Pure v58-w35 dark power-wake-stall self-heal watchdog (host-testable, FP_ARITH=0) ------- */",
        "/* ---- End pure v58-w35 dark power-wake-stall self-heal watchdog ------------------------------- */",
        "redwood_buttons dark watchdog helpers",
    )

    return f"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

{surf_helpers}

{fb_helpers}

{btn_helpers}

static void test_iosurface_bulk_values_size(void) {{
    uint8_t att[0x84];
    memset(att, 0, sizeof(att));

    /* Empty surface: no bulk, no non-bulk -> valuesSize=0, CopyAllValues returns NULL (Apple parity). */
    assert(!minisurf_has_bulk_attachments(NULL, 0));
    assert(!minisurf_has_bulk_attachments(att, sizeof(att)));
    assert(minisurf_effective_values_size(0u, att, sizeof(att)) == 0u);
    assert(!minisurf_should_serialize_copy_all(false, 0u, att, sizeof(att)));
    assert(minisurf_should_serialize_copy_all(true, 0u, att, sizeof(att)));

    /* HLG BT.2020 bulk-only surface (Iris VT decoder repro): valuesSize must become non-zero! */
    att[0x3a] = 1u;  /* YCbCrMatrix */
    att[0x50] = 9u;  /* ColorPrimaries = ITU_R_2020 */
    att[0x54] = 18u; /* TransferFunction = ITU_R_2100_HLG */
    assert(minisurf_has_bulk_attachments(att, sizeof(att)));
    assert(minisurf_effective_values_size(0u, att, sizeof(att)) == MINISURF_BULK_ONLY_VALUES_SIZE);
    assert(minisurf_should_serialize_copy_all(false, 0u, att, sizeof(att)));

    /* Mixed surface (non-bulk + bulk): preserve exact non-bulk serialized size. */
    assert(minisurf_effective_values_size(196u, att, sizeof(att)) == 196u);
    assert(minisurf_should_serialize_copy_all(false, 3u, att, sizeof(att)));

    /* Non-bulk removed while bulk still present: stay non-zero (64B). */
    assert(minisurf_effective_values_size(0u, att, sizeof(att)) == MINISURF_BULK_ONLY_VALUES_SIZE);

    /* Partial bulk removal (clear YCbCrMatrix & Primaries, keep TransferFunction): still non-zero. */
    att[0x3a] = 0u;
    att[0x50] = 0u;
    assert(minisurf_has_bulk_attachments(att, sizeof(att)));
    assert(minisurf_effective_values_size(0u, att, sizeof(att)) == MINISURF_BULK_ONLY_VALUES_SIZE);

    /* Edge byte at last offset 0x83. */
    att[0x54] = 0u;
    assert(!minisurf_has_bulk_attachments(att, sizeof(att)));
    assert(minisurf_effective_values_size(0u, att, sizeof(att)) == 0u);
    att[0x83] = 0x01u;
    assert(minisurf_has_bulk_attachments(att, sizeof(att)));
    assert(minisurf_effective_values_size(0u, att, sizeof(att)) == MINISURF_BULK_ONLY_VALUES_SIZE);

    /* Full bulk removal with 0 non-bulk keys -> drops cleanly back to 0. */
    memset(att, 0, sizeof(att));
    assert(minisurf_effective_values_size(0u, att, sizeof(att)) == 0u);
    assert(!minisurf_should_serialize_copy_all(false, 0u, att, sizeof(att)));
}}

static void test_fb_overlapping_handoff(void) {{
    struct fb_client_handoff_plan p;

    /* Cold boot first backboardd claim (prev_owner_gen == 0, lit panel): kick VSync only. */
    p = fb_handoff_on_claim_w35(0u, false);
    assert(!p.clear_committed && !p.advance_latched && p.kick_vsync_full_rate);

    /* Cold boot while dark: no VSync kick. */
    p = fb_handoff_on_claim_w35(0u, true);
    assert(!p.clear_committed && !p.advance_latched && !p.kick_vsync_full_rate);

    /* Crash-respawn overlap (14:58:13.363): new backboardd claims BEFORE dead backboardd closes! */
    p = fb_handoff_on_claim_w35(1u, false);
    assert(p.clear_committed && p.advance_latched && p.kick_vsync_full_rate);

    /* 807 ms later (14:58:14.170): dead backboardd (gen=1) finishes clientClose while gen=2 is live! */
    p = fb_handoff_on_close_w35(true, 1u, 2u, 1u);
    assert(!p.clear_committed); /* MUST NOT wipe live backboardd[772]'s layers! */
    assert(p.advance_latched);

    /* Non-overlapping close: dead backboardd (gen=1) closes BEFORE respawn (owner_gen==1, read-only client left). */
    p = fb_handoff_on_close_w35(true, 1u, 1u, 1u);
    assert(p.clear_committed && p.advance_latched);

    /* Read-only client (SpringBoard GetDisplaySize) closes while backboardd is live: untouched. */
    p = fb_handoff_on_close_w35(false, 0u, 2u, 1u);
    assert(!p.clear_committed && !p.advance_latched);

    /* Last remaining client closes (remaining == 0): full cleanup. */
    p = fb_handoff_on_close_w35(false, 0u, 2u, 0u);
    assert(p.clear_committed && p.advance_latched);
}}

static void test_dark_wake_watchdog_fsm(void) {{
    struct redwood_dark_wd_state st;
    const uint64_t MS = 1000000ULL;
    uint64_t t = 100000ULL * MS;

    memset(&st, 0, sizeof(st));

    /* 1. Normal bright-to-dark lock press: pressed while bright, released after dark -> NEVER counted. */
    assert(redwood_dark_wd_on_power_down(&st, false, false, t) == REDWOOD_DARK_WD_NONE);
    t += 150ULL * MS;
    redwood_dark_wd_on_power_up(&st, true, false, 150ULL * MS, t);
    t += 2000ULL * MS;
    assert(redwood_dark_wd_tick(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    assert(st.unhandled_count == 0u && !st.pending_unack);

    /* 2. Normal dark wake press: panel wakes 200 ms later -> immediately cleared. */
    assert(redwood_dark_wd_on_power_down(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    t += 140ULL * MS;
    redwood_dark_wd_on_power_up(&st, true, false, 140ULL * MS, t);
    assert(st.pending_unack);
    t += 200ULL * MS;
    assert(redwood_dark_wd_tick(&st, false, false, t) == REDWOOD_DARK_WD_NONE);
    assert(st.unhandled_count == 0u && !st.pending_unack && st.consecutive_recoveries == 0u);

    /* 3. Rapid double-press (Apple Pay, 200 ms gap) while dark without waking -> counts at most 1. */
    t += 1000ULL * MS;
    assert(redwood_dark_wd_on_power_down(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    t += 100ULL * MS;
    redwood_dark_wd_on_power_up(&st, true, false, 100ULL * MS, t);
    t += 200ULL * MS; /* < 500 ms NEXT_UNACK_NS */
    assert(redwood_dark_wd_on_power_down(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    t += 100ULL * MS;
    redwood_dark_wd_on_power_up(&st, true, false, 100ULL * MS, t);
    t += 2000ULL * MS;
    assert(redwood_dark_wd_tick(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    assert(st.unhandled_count == 1u);

    /* Reset via panel wake */
    assert(redwood_dark_wd_tick(&st, false, false, t + 10ULL * MS) == REDWOOD_DARK_WD_NONE);
    assert(st.unhandled_count == 0u);

    /* 4. Exact 14:58:41 / 42 / 42.9 real-world wedged-dark sequence (3 rapid presses ~800ms apart)! */
    t += 5000ULL * MS;
    /* Press 1: down 180ms */
    assert(redwood_dark_wd_on_power_down(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    t += 180ULL * MS;
    redwood_dark_wd_on_power_up(&st, true, false, 180ULL * MS, t);
    /* Press 2: 814 ms after release 1 */
    t += 814ULL * MS;
    assert(redwood_dark_wd_on_power_down(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    assert(st.unhandled_count == 1u);
    t += 150ULL * MS;
    redwood_dark_wd_on_power_up(&st, true, false, 150ULL * MS, t);
    /* Press 3: 732 ms after release 2 */
    t += 732ULL * MS;
    assert(redwood_dark_wd_on_power_down(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    assert(st.unhandled_count == 2u);
    t += 140ULL * MS;
    redwood_dark_wd_on_power_up(&st, true, false, 140ULL * MS, t);
    /* 1.0s after release 3: still < 1.5s */
    t += 1000ULL * MS;
    assert(redwood_dark_wd_tick(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    /* 1.6s after release 3: 3rd press unacked -> RESPRING SpringBoard! */
    t += 600ULL * MS;
    assert(redwood_dark_wd_tick(&st, true, false, t) == REDWOOD_DARK_WD_RESPRING_SB);
    assert(st.total_recoveries == 1u && st.consecutive_recoveries == 1u && st.unhandled_count == 0u);

    /* 5. Anti-loop cooldown: 3 more presses 5s later must NOT trigger during 30s cooldown. */
    for (int i = 0; i < 3; i++) {{
        t += 2000ULL * MS;
        assert(redwood_dark_wd_on_power_down(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
        t += 120ULL * MS;
        redwood_dark_wd_on_power_up(&st, true, false, 120ULL * MS, t);
        t += 1600ULL * MS;
        assert(redwood_dark_wd_tick(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    }}
    assert(st.total_recoveries == 1u && st.unhandled_count == 3u);

    /* 6. Once 30s cooldown expires while still dark -> escalates to BB+SB respring! */
    t += 25000ULL * MS;
    assert(redwood_dark_wd_tick(&st, true, false, t) == REDWOOD_DARK_WD_RESPRING_BB_AND_SB);
    assert(st.total_recoveries == 2u && st.consecutive_recoveries == 2u);

    /* 7. Panel wakes -> resets consecutive_recoveries back to 0 (next stall starts with SB-only). */
    t += 1000ULL * MS;
    assert(redwood_dark_wd_tick(&st, false, false, t) == REDWOOD_DARK_WD_NONE);
    assert(st.consecutive_recoveries == 0u && st.unhandled_count == 0u);

    /* 8. Shutdown inhibits watchdog completely. */
    t += 40000ULL * MS;
    for (int i = 0; i < 4; i++) {{
        assert(redwood_dark_wd_on_power_down(&st, true, true, t) == REDWOOD_DARK_WD_NONE);
        t += 150ULL * MS;
        redwood_dark_wd_on_power_up(&st, true, true, 150ULL * MS, t);
        t += 2000ULL * MS;
        assert(redwood_dark_wd_tick(&st, true, true, t) == REDWOOD_DARK_WD_NONE);
    }}
    assert(st.total_recoveries == 2u);

    /* 9. 8s force-reset hold and 5ms glitch are ignored. */
    assert(redwood_dark_wd_on_power_down(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    t += 8000ULL * MS;
    redwood_dark_wd_on_power_up(&st, true, false, 8000ULL * MS, t);
    t += 2000ULL * MS;
    assert(redwood_dark_wd_tick(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    assert(st.unhandled_count == 0u);

    assert(redwood_dark_wd_on_power_down(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    t += 5ULL * MS;
    redwood_dark_wd_on_power_up(&st, true, false, 5ULL * MS, t);
    t += 2000ULL * MS;
    assert(redwood_dark_wd_tick(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
    assert(st.unhandled_count == 0u);

    /* 10. 30s window expiry resets count so scattered accidental pocket presses never accumulate. */
    for (int i = 0; i < 4; i++) {{
        t += 35000ULL * MS;
        assert(redwood_dark_wd_on_power_down(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
        t += 150ULL * MS;
        redwood_dark_wd_on_power_up(&st, true, false, 150ULL * MS, t);
        t += 2000ULL * MS;
        assert(redwood_dark_wd_tick(&st, true, false, t) == REDWOOD_DARK_WD_NONE);
        assert(st.unhandled_count == 1u);
    }}
    assert(st.total_recoveries == 2u);
}}

static void *tsan_worker(void *arg) {{
    int tid = *(int *)arg;
    for (int iter = 0; iter < 5000; iter++) {{
        uint8_t att[0x84];
        memset(att, 0, sizeof(att));
        if ((iter + tid) & 1) {{
            att[(size_t)((iter + tid) % 0x84)] = (uint8_t)((iter & 0x7f) + 1);
            assert(minisurf_effective_values_size(0u, att, sizeof(att)) == MINISURF_BULK_ONLY_VALUES_SIZE);
        }} else {{
            assert(minisurf_effective_values_size(0u, att, sizeof(att)) == 0u);
        }}
        struct fb_client_handoff_plan p = fb_handoff_on_close_w35(true, 1u, (uint32_t)((iter & 1) + 1), 1u);
        assert(p.advance_latched);
        assert(p.clear_committed == (((iter & 1) + 1) == 1));
    }}
    return NULL;
}}

static void test_tsan_concurrent(void) {{
    pthread_t th[4];
    int ids[4] = {{0, 1, 2, 3}};
    for (int i = 0; i < 4; i++) {{
        assert(pthread_create(&th[i], NULL, tsan_worker, &ids[i]) == 0);
    }}
    for (int i = 0; i < 4; i++) {{
        assert(pthread_join(th[i], NULL) == 0);
    }}
}}

int main(void) {{
    test_iosurface_bulk_values_size();
    test_fb_overlapping_handoff();
    test_dark_wake_watchdog_fsm();
    test_tsan_concurrent();
    puts("W35_HOST_TESTS_ALL_PASS");
    return 0;
}}
"""


def main() -> int:
    repo = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    check_static_contracts(repo)
    src = build_c_harness(repo)

    compilers = [c for c in ("clang", "gcc") if shutil.which(c)]
    assert compilers, "No host C compiler (clang/gcc) found"

    with tempfile.TemporaryDirectory(prefix="w35_host_") as td:
        cfile = Path(td) / "test_w35.c"
        cfile.write_text(src, encoding="utf-8", newline="\n")

        for cc in compilers:
            # 1. ASan + UBSan
            bin_asan = Path(td) / f"test_w35_{cc}_asan"
            cmd_asan = [
                cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(cfile), "-o", str(bin_asan),
            ]
            subprocess.run(cmd_asan, check=True)
            out = subprocess.check_output([str(bin_asan)], text=True)
            assert "W35_HOST_TESTS_ALL_PASS" in out, out
            print(f"{cc}_ASAN_UBSAN_PASS")

            # 2. 4-thread TSan (disable ASLR via setarch when available to avoid Linux 6.6+ TSan mapping flake)
            bin_tsan = Path(td) / f"test_w35_{cc}_tsan"
            cmd_tsan = [
                cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                "-fsanitize=thread", "-fno-omit-frame-pointer",
                str(cfile), "-o", str(bin_tsan),
            ]
            subprocess.run(cmd_tsan, check=True)
            env = os.environ.copy()
            env["TSAN_OPTIONS"] = "halt_on_error=1"
            setarch_bin = shutil.which("setarch")
            run_tsan = [setarch_bin, "-R", str(bin_tsan)] if setarch_bin else [str(bin_tsan)]
            out2 = subprocess.check_output(run_tsan, text=True, env=env)
            assert "W35_HOST_TESTS_ALL_PASS" in out2, out2
            print(f"{cc}_TSAN_PASS")

    print("ALL_W35_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
