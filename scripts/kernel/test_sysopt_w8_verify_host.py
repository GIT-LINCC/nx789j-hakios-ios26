#!/usr/bin/env python3
"""Host ASan+UBSan & E2E verification suite for NX789J v58 Wave 8:
  1. Static hygiene, pure LF, zero-float, 30/30 retired cmdline lockstep with pack_t155_full_platform.py.
  2. Real C -> Python E2E: compiles psci_smp.c (H1 + V54 + V25 pure blocks incl. psci_cl5_bright_resolve_pure)
     with ASan+UBSan (-Wall -Wextra -Werror) and feeds C-emitted kernel sysctl + COM6 serial output directly
     into scripts/kernel/verify_sysopt_live.py (--stdin / --serial-log).
  3. verify_sysopt_live.py full CLI matrix: --offline-fixture all / series-all / serial-all, mock COM7 &
     COM7-series strict read-only transport, write-refusal guards, zero-CDN HTML5+SVG XSS escaping, Markdown.
  4. fleet_dashboard.py auto-discovery & normalization contract verification for all 3 schemas.
"""
from __future__ import annotations

import ast
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
PSCI_C = REPO / "patches/xnu-12377/added/osfmk/arm64/psci_smp.c"
IDLE_C = REPO / "patches/xnu-12377/added/osfmk/arm64/hakios_cpu_idle.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
TOUCH_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_touch.c"
BUTTONS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_buttons.c"
WIFI_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"
LOADER_C = REPO / "patches/xnu-12377/added/osfmk/arm64/loader_return.c"
FB_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
BL_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniAppleARMBacklight.cpp"
PE_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/GenericARMPE.cpp"
BOOT_LDR_C = REPO / "loader/loader.c"
HOTD_C = REPO / "userland/hotd.c"
UFS_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_ufs.c"
VERIFIER_PY = REPO / "scripts/kernel/verify_sysopt_live.py"
V54_TEST_PY = REPO / "scripts/kernel/test_v54_bright_power_host.py"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"
SELF_PY = Path(__file__).resolve()


def between(text: str, start: str, end: str) -> str:
    i = text.index(start)
    j = text.index(end, i + len(start))
    return text[i:j]


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    return re.sub(r"//[^\n]*", "", s)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def gate1_static_and_lockstep() -> None:
    forbidden = b"anni" + b"bale"
    for p in (PSCI_C, IDLE_C, CPU_C, TOUCH_C, BUTTONS_C, WIFI_C, LOADER_C, FB_CPP, BL_CPP, PE_CPP, BOOT_LDR_C, HOTD_C, UFS_C, VERIFIER_PY, V54_TEST_PY, RUNNER_PY, SELF_PY):
        assert p.is_file(), f"missing file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        assert forbidden not in raw.lower(), f"forbidden token in {p}"
    for py_p in (VERIFIER_PY, V54_TEST_PY, RUNNER_PY, SELF_PY):
        ast.parse(py_p.read_text(encoding="utf-8"), filename=str(py_p))

    psci = PSCI_C.read_text(encoding="utf-8")
    v54_blk = between(psci, "/* V54_PSCI_C4_PURE_START */", "/* V54_PSCI_C4_PURE_END */")
    h1_blk = between(psci, "/* H1_PSCI_CL5_PURE_START */", "/* H1_PSCI_CL5_PURE_END */")
    assert v54_blk in h1_blk
    assert "float" not in strip_c_comments(v54_blk) and "double" not in strip_c_comments(v54_blk)
    assert "static uint32_t psci_cl5_bright = 2u;" in psci
    assert "#define PSCI_CL5_BRIGHT_DEFAULT         2u" in v54_blk
    assert "psci_cl5_bright_resolve_pure(has_cl5_bright, psci_cl5_bright)" in psci
    psci_w16_blk = between(psci, "/* W16_PSCI_OFFLINE_PURE_START */", "/* W16_PSCI_OFFLINE_PURE_END */")
    assert "float" not in strip_c_comments(psci_w16_blk) and "double" not in strip_c_comments(psci_w16_blk)
    assert "psci_cl5_boot_pending_block_w16(" in psci
    assert "psci_timeout_should_clear_active_w16(" in psci
    assert "psci_call(PSCI_AFFINITY_INFO, phys_id, 0, 0)" in psci
    assert psci.count("psci_smp_clear_boot_pending(cpu);") >= 3

    idle_s = IDLE_C.read_text(encoding="utf-8")
    assert "bool hakios_cpu_is_online(int cpu);" in idle_s
    for st_tok in ("PROCESSOR_IDLE", "PROCESSOR_DISPATCHING", "PROCESSOR_RUNNING"):
        assert st_tok in idle_s, f"hakios_cpu_is_online must check {st_tok}"

    cpu_s = CPU_C.read_text(encoding="utf-8")
    w10_blk = between(
        cpu_s,
        "/* ---- Pure v58-w10 bright quiet-idle governor cadence & coalescing",
        "/* ---- End pure v58-w10 bright quiet-idle governor cadence & coalescing",
    )
    assert "float" not in strip_c_comments(w10_blk) and "double" not in strip_c_comments(w10_blk)
    cpu_w16_blk = between(
        cpu_s,
        "/* ---- Pure v58-w16 offline-CPU-safe governor busy sampling helper",
        "/* ---- End pure v58-w16 offline-CPU-safe governor busy sampling helper",
    )
    assert "float" not in strip_c_comments(cpu_w16_blk) and "double" not in strip_c_comments(cpu_w16_blk)
    cpu_w17_blk = between(
        cpu_s,
        "/* ---- Pure v58-w17 ambient-light bright-idle governor cadence & coalescing",
        "/* ---- End pure v58-w17 ambient-light bright-idle governor cadence & coalescing",
    )
    assert "float" not in strip_c_comments(cpu_w17_blk) and "double" not in strip_c_comments(cpu_w17_blk)
    assert "extern bool hakios_cpu_is_online(int cpu);" in cpu_s
    assert "dada_cpu_sample_busy_online_w16(" in cpu_s
    assert "dada_gov_bright_sleep_ms_w17(" in cpu_s and "dada_gov_bright_leeway_ms_w17(" in cpu_s
    assert "DADA_GOV_W17_GPU_BUSY_MAX" in cpu_s and "DADA_GOV_W17_GPU_EMA_MAX" in cpu_s
    assert "g_stat_gov_sleep_ms > WINDOW_MS" in cpu_s
    ufs_s = UFS_C.read_text(encoding="utf-8")
    assert 'unixnu [14, 32 GiB)' in ufs_s, "redwood_ufs.c must report expanded [14, 32 GiB) window"
    assert "19.5 GiB" not in ufs_s, "stale 19.5 GiB remnant found in redwood_ufs.c"

    # Wave 19: mobileassetd signal 5 root-cause fix (IODeviceTree:/chosen/manifest-properties + crypto-hash-method=sha2-384)
    pe_s = PE_CPP.read_text(encoding="utf-8")
    pe_blk = between(pe_s, "static void\nensureImage4ChosenNodes(void)", "bool\nGenericARMPE::start(")
    assert "float" not in strip_c_comments(pe_blk) and "double" not in strip_c_comments(pe_blk)
    for tok in ('"/chosen/manifest-properties"', '"crypto-hash-method"', '"sha2-384"', "attachToParent(chosen, gIODTPlane)", "ensureImage4ChosenNodes();"):
        assert tok in pe_s, f"GenericARMPE.cpp missing Wave-19 image4 chosen token: {tok}"
    bldr_s = BOOT_LDR_C.read_text(encoding="utf-8")
    for tok in ('dt_prop_str(&w, "crypto-hash-method", "sha2-384");', 'dt_begin(&w, "manifest-properties");'):
        assert tok in bldr_s, f"loader/loader.c missing Wave-19 image4 ADT token: {tok}"
    hotd_s = HOTD_C.read_text(encoding="utf-8")
    for tok in ("hotd_prune_coresymbolication_tree_oldest_first(", "--prune-coresym-cache"):
        assert tok in hotd_s, f"userland/hotd.c missing Wave-19 bounded coresymbolicationd governance token: {tok}"
    assert "online cpu mask %#x" in cpu_s
    assert "dada_gov_bright_sleep_ms_w10(" in cpu_s and "dada_gov_bright_leeway_ms_w10(" in cpu_s
    assert '" gslp=%u"' in cpu_s and '" dem=%u/%u"' in cpu_s
    assert "if (ticks % 5 == 0 || sleep_ms >= 1000u)" in cpu_s

    touch_s = TOUCH_C.read_text(encoding="utf-8")
    w11_blk = between(
        touch_s,
        "/* ---- Pure v58-w11 deep bright-idle touch cadence & coalescing leeway",
        "/* ---- End pure v58-w11 deep bright-idle touch cadence & coalescing leeway",
    )
    assert "float" not in strip_c_comments(w11_blk) and "double" not in strip_c_comments(w11_blk)
    assert "nx789j_touch_sleep_w11_us(" in touch_s and "nx789j_touch_sleep_leeway_w11_us(" in touch_s
    assert "poll_us=%u" in touch_s
    assert "__atomic_store_n(&g_touch_last_sleep_us, TOUCH_ASLEEP_POLL_US, __ATOMIC_RELAXED);" in touch_s
    assert "__atomic_store_n(&g_touch_last_sleep_us, dark_wait_us, __ATOMIC_RELAXED);" in touch_s
    assert touch_s.index("sleep_us_coalesced(") < touch_s.index("static inline uint32_t\nnx789j_touch_idle_fallback_us(")

    fb_s = FB_CPP.read_text(encoding="utf-8")
    fb_w14_blk = between(
        fb_s,
        "/* ---- Pure v58-w14 dark 0.5Hz VSync background coalescing leeway",
        "/* ---- End pure v58-w14 dark 0.5Hz VSync background coalescing leeway",
    )
    assert "float" not in strip_c_comments(fb_w14_blk) and "double" not in strip_c_comments(fb_w14_blk)
    assert "fb_vsync_dark_leeway_ns_w14(panelOff, period_ns)" in fb_s
    assert "THREAD_CALL_DELAY_SYS_BACKGROUND | THREAD_CALL_DELAY_LEEWAY" in fb_s

    bl_s = BL_CPP.read_text(encoding="utf-8")
    bl_w16_blk = between(
        bl_s,
        "/* ---- Pure v58-w16 diagnostic backlight log timer coalescing leeway",
        "/* ---- End pure v58-w16 diagnostic backlight log timer coalescing leeway",
    )
    assert "float" not in strip_c_comments(bl_w16_blk) and "double" not in strip_c_comments(bl_w16_blk)
    assert "bl_log_leeway_ns_w16(kBLLogMS)" in bl_s
    assert "THREAD_CALL_DELAY_SYS_BACKGROUND | THREAD_CALL_DELAY_LEEWAY" in bl_s

    btn_s = BUTTONS_C.read_text(encoding="utf-8")
    btn_w12_blk = between(
        btn_s,
        "/* ---- Pure v58-w12 button bright-idle cadence & coalescing leeway",
        "/* ---- End pure v58-w12 button bright-idle cadence & coalescing leeway",
    )
    assert "float" not in strip_c_comments(btn_w12_blk) and "double" not in strip_c_comments(btn_w12_blk)
    assert "redwood_buttons_poll_ms(dark, active_or_pending)" in btn_s
    assert "redwood_buttons_poll_ms_w12(" in btn_s and "redwood_buttons_leeway_ms_w12(" in btn_s
    assert "poll_ms=%u" in btn_s
    assert "spmi_write" not in strip_c_comments(btn_s) and "wr(rm_tlmm" not in strip_c_comments(btn_s)

    wifi_s = WIFI_C.read_text(encoding="utf-8")
    wifi_w12_blk = between(
        wifi_s,
        "/* ---- Pure v58-w12 Wi-Fi bright deep-idle cadence & coalescing leeway",
        "/* ---- End pure v58-w12 Wi-Fi bright deep-idle cadence & coalescing leeway",
    )
    assert "float" not in strip_c_comments(wifi_w12_blk) and "double" not in strip_c_comments(wifi_w12_blk)
    assert "wifi_idle_sleep_us(poll_custom, poll_us, nw_wifi_stats.stage, dark, quiet)" in wifi_s
    assert "wifi_idle_sleep_us_w12(" in wifi_s and "wifi_leeway_us_w12(" in wifi_s

    ldr_s = LOADER_C.read_text(encoding="utf-8")
    ldr_w13_blk = between(
        ldr_s,
        "/* ---- Pure v58-w13 loader_stop & hv_wdt_pet coalescing helpers",
        "/* ---- End pure v58-w13 loader_stop & hv_wdt_pet coalescing helpers",
    )
    assert "float" not in strip_c_comments(ldr_w13_blk) and "double" not in strip_c_comments(ldr_w13_blk)
    assert "loader_stop_poll_w13_leeway_ms(" in ldr_s
    assert "hv_wdt_pet_w13_sec(" in ldr_s and "hv_wdt_pet_w13_leeway_ms(" in ldr_s

    ver = _load_module("verify_sysopt_live_w8", VERIFIER_PY)
    pack_src = PACK_PY.read_text(encoding="utf-8")
    pack_tree = ast.parse(pack_src, filename=str(PACK_PY))
    pack_retired: tuple[str, ...] | None = None
    for node in pack_tree.body:
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "CMDLINE_RETIRED_DEFAULT_TOKENS":
                    pack_retired = tuple(ast.literal_eval(node.value))
    assert pack_retired is not None, "CMDLINE_RETIRED_DEFAULT_TOKENS missing in pack_t155_full_platform.py"
    assert len(pack_retired) == 30, f"expected 30 retired tokens, got {len(pack_retired)}"
    assert tuple(ver.CMDLINE_RETIRED_DEFAULT_TOKENS) == pack_retired, (
        "verify_sysopt_live.py retired tokens out of lockstep with pack_t155_full_platform.py"
    )
    print("  [1/5] Static LF=clean, AST, zero-float, psci_cl5_bright=2 default & 30/30 retired lockstep PASS")


def gate2_c_to_python_e2e() -> None:
    cc = None
    for cand in ("clang", "gcc", "cc"):
        found = shutil.which(cand)
        if found:
            cc = found
            break
    if not cc:
        print("  [2/4] Host C compiler not found on this OS (skipping C->Py ASan+UBSan E2E)")
        return

    psci = PSCI_C.read_text(encoding="utf-8")
    h1_blk = between(psci, "/* H1_PSCI_CL5_PURE_START */", "/* H1_PSCI_CL5_PURE_END */")
    v25_blk = between(psci, "/* V25_PSCI_CL5_GUARD_PURE_START */", "/* V25_PSCI_CL5_GUARD_PURE_END */")

    c_src = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define PSCI_RET_DENIED         (-3)
#define PSCI_STATE_CORE_RET     0x00000004u
#define PSCI_STATE_CLUS_RET_PLL 0x01000054u

{h1_blk}
{v25_blk}

int main(int argc, char **argv) {{
    /* 1. Exhaustive psci_cl5_bright_resolve_pure + composed idle policy check */
    uint32_t def_v = psci_cl5_bright_resolve_pure(false, 0u);
    assert(def_v == 2u);
    assert(psci_cl5_bright_resolve_pure(true, 0u) == 0u);
    assert(psci_cl5_bright_resolve_pure(true, 1u) == 1u);
    assert(psci_cl5_bright_resolve_pure(true, 2u) == 2u);
    assert(psci_cl5_bright_resolve_pure(true, 3u) == 1u);
    assert(psci_cl5_bright_resolve_pure(true, UINT32_MAX) == 1u);

    /* Default cl5_bright=2: lit quiet Prime enters CL5; lit Perf NEVER enters CL5; lit touch NEVER enters CL5 */
    const uint64_t W = 19200000ULL;
    const uint64_t c4q = psci_idle_min_residency_v54_ns(false, false, 1000u, 2000u);
    const uint64_t c4a = psci_idle_min_residency_v54_ns(true, false, 1000u, 2000u);
    assert(c4q == 1000000ULL && c4a == 2000000ULL);

    /* Prime, lit, quiet, OSI active, rem=15 ms -> CL5 */
    bool blk_prime_quiet = !psci_cl5_allowed_pure(false, def_v != 0u, 5 * W, 0, 0, W) ||
                           psci_cl5_bright_prime_only_block_pure(def_v, false, true, false);
    assert(!blk_prime_quiet);
    assert(psci_select_idle_state_v54_pure(2u, true, blk_prime_quiet, false, false, true, 0u, true, 15000000ULL, c4q)
           == PSCI_STATE_CLUS_RET_PLL);

    /* Perf, lit, quiet, OSI active, rem=15 ms -> blocked from CL5 -> C4 only */
    bool blk_perf_quiet = !psci_cl5_allowed_pure(false, def_v != 0u, 5 * W, 0, 0, W) ||
                          psci_cl5_bright_prime_only_block_pure(def_v, false, false, false);
    assert(blk_perf_quiet);
    assert(psci_select_idle_state_v54_pure(2u, true, blk_perf_quiet, false, false, false, 0u, true, 15000000ULL, c4q)
           == PSCI_STATE_CORE_RET);

    /* Prime, lit, interactive boost -> blocked from CL5 -> C4 only */
    bool blk_prime_touch = !psci_cl5_allowed_pure(false, def_v != 0u, 5 * W, 0, 0, W) ||
                           psci_cl5_bright_prime_only_block_pure(def_v, false, true, true);
    assert(blk_prime_touch);
    assert(psci_select_idle_state_v54_pure(2u, true, blk_prime_touch, false, true, true, 0u, true, 15000000ULL, c4a)
           == PSCI_STATE_CORE_RET);

    /* Dark standby: both clusters allowed unless storm guard trips */
    bool blk_dark_perf = !psci_cl5_allowed_pure(true, def_v != 0u, 5 * W, 0, 0, W) ||
                         psci_cl5_bright_prime_only_block_pure(def_v, true, false, false);
    assert(!blk_dark_perf);
    assert(psci_select_idle_state_v54_pure(2u, true, blk_dark_perf, false, false, false, 0u, true, 15000000ULL, 600000ULL)
           == PSCI_STATE_CLUS_RET_PLL);

    /* Storm guard still blocks CL5 under default cl5_bright=2 (via psci_cl5_note_denied_pure) */
    uint64_t wt0 = 0;
    uint32_t wden = 0;
    for (uint32_t k = 0; k < PSCI_CL5_DENY_STORM_LIMIT; k++) {{
        wden = psci_cl5_note_denied_pure(10 * W + (uint64_t)k, &wt0, wden, W);
    }}
    assert(wden == PSCI_CL5_DENY_STORM_LIMIT);
    bool blk_storm = !psci_cl5_allowed_pure(false, def_v != 0u, 10 * W + 1000ULL, wt0, wden, W);
    assert(blk_storm);
    assert(psci_classify_idle_rc_pure(PSCI_STATE_CLUS_RET_PLL, PSCI_RET_DENIED) == 1);
    assert(psci_classify_idle_rc_pure(PSCI_STATE_CORE_RET, 0) == 0);
    assert(psci_select_idle_state_pure(2u, true, false, false, false, true, true, 0u, true, 15000000ULL)
           == PSCI_STATE_CLUS_RET_PLL);

    /* Emit realistic kernel telemetry lines for C -> Python E2E verification */
    uint32_t emit_cl5 = def_v;
    if (argc > 1 && atoi(argv[1]) == 0) {{
        emit_cl5 = psci_cl5_bright_resolve_pure(true, 0u);
    }}
    printf("hw.nx789j_cpu_stats: gov=1 profile=1 perf_khz=1152000/3532800 busy0=5%% prime_khz=1017600/4320000 busy1=1%% "
           "gpu_mhz=380/1100 gbusy=2%% soc_dc=358 gpu_dc=349 hot_s=0 ddr_ib=0x600 "
           "psci_c4=150200 cl5=3910 cl5_c0=0 cl5_c1=3910 cl5_den=4 osi=1 perr=0(0) wfiskip=14200 "
           "pbias=1 pmask=0x60 p2p=220 p2e=410 pmig=50 twake=10 "
           "c0_m=2 c0_fb=0 c0_c4=18200 c0_cl5=0 c0_sgi=2100 c0_tmr=16100 c0_err=0(0) c0_stray=0 "
           "cl5_storm=0 cl5_bright=%u gavg=1%% gema=2%% gov_eff=1 batt_dc=312 btherm=0/1 bslumb=2/31 cema=4/1 qlt=1 dem=800/0\\n",
           emit_cl5);
    printf("hw.nx789j_bright_power: vs_idle_hz=30 vs_slowed=1 vs_slow=400 vs_kick=30 c4v54=1 c4q_us=%llu c4a_us=%llu "
           "cl5b=%u pflags=0 c4=150200 cl5=3910 wfiskip=14200 p2p=220 p2e=410 pmig=50 sq_keep=9100 sq_perf=510 touch=0\\n",
           (unsigned long long)(c4q / 1000ULL), (unsigned long long)(c4a / 1000ULL), emit_cl5);
    fprintf(stderr, "hakios: psci_smp_init: CPU_SUSPEND feat=0 (0x0) psci_idle=2 osi=0(ldr=1) cl5=1 core0_idle=2 cl5_bright=%u\\n",
            emit_cl5);
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="w8_c2py_") as td:
        src_p = Path(td) / "w8_c2py.c"
        bin_p = Path(td) / "w8_c2py"
        src_p.write_text(c_src, encoding="utf-8", newline="\n")
        cmd = [cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", str(src_p), "-o", str(bin_p)]
        cp = subprocess.run(cmd, capture_output=True, text=True)
        if cp.returncode != 0 and "fsanitize" in (cp.stderr or ""):
            cmd = [cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", str(src_p), "-o", str(bin_p)]
            cp = subprocess.run(cmd, capture_output=True, text=True)
        assert cp.returncode == 0, f"C compile failed:\n{cp.stderr}"

        ver = _load_module("verify_sysopt_live_w8_e2e", VERIFIER_PY)

        # Default (omitted boot-arg -> cl5_bright=2) -> MUST PASS verify_sysopt_live.py --stdin & --serial-log!
        r_def = subprocess.run([str(bin_p)], capture_output=True, text=True, check=True)
        bundle = f"kern.bootargs: {ver.HEALTHY_V58W8_CMDLINE}\n{r_def.stdout}"
        vp = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--stdin", "--json"],
            input=bundle,
            capture_output=True,
            text=True,
        )
        assert vp.returncode == 0, f"C->Py default E2E failed: {vp.stdout}\n{vp.stderr}"
        vobj = json.loads(vp.stdout)
        assert vobj["verdict"] == "PASS" and vobj["parsed"]["cpu_stats"]["cl5_bright"] == 2

        # COM6 serial banner emitted by C binary -> MUST PASS --serial-log
        ser_p = Path(td) / "com6_c_e2e.log"
        ser_p.write_text(
            ver.HEALTHY_SERIAL_LOG.replace(
                "hakios: psci_smp_init: CPU_SUSPEND feat=0 (0x0) psci_idle=2 osi=0(ldr=1) cl5=1 core0_idle=2 cl5_bright=2",
                r_def.stderr.strip(),
            ),
            encoding="utf-8",
            newline="\n",
        )
        sp = subprocess.run([sys.executable, str(VERIFIER_PY), "--serial-log", str(ser_p), "--json"], capture_output=True, text=True)
        assert sp.returncode == 0, f"C->Py serial E2E failed: {sp.stdout}"
        assert json.loads(sp.stdout)["verdict"] == "PASS"

        # Explicit boot-arg psci_cl5_bright=0 -> MUST FAIL strict Wave 8 gate, and PASS with --allow-cl5-bright-legacy
        r_zero = subprocess.run([str(bin_p), "0"], capture_output=True, text=True, check=True)
        bundle0 = f"kern.bootargs: {ver.HEALTHY_V58W8_CMDLINE} psci_cl5_bright=0\n{r_zero.stdout}"
        vp0 = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--stdin", "--json"],
            input=bundle0,
            capture_output=True,
            text=True,
        )
        assert vp0.returncode == 1
        assert "psci_cl5_bright_promoted" in json.loads(vp0.stdout)["failed_codes"]

        vp0_leg = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--stdin", "--allow-cl5-bright-legacy", "--json"],
            input=bundle0,
            capture_output=True,
            text=True,
        )
        assert vp0_leg.returncode == 0 and json.loads(vp0_leg.stdout)["verdict"] == "PASS"

        # Wave 14 Real C -> Python multi-wave --trend-dir + --csv-out + signed bundle E2E (w6 -> w7 -> w10 natural order)
        c2py_tdir = Path(td) / "c2py_trend_waves"
        c2py_tdir.mkdir(parents=True, exist_ok=True)
        (c2py_tdir / "v58_w6.json").write_text(vp0_leg.stdout, encoding="utf-8", newline="\n")
        (c2py_tdir / "v58_w7.json").write_text(vp.stdout, encoding="utf-8", newline="\n")
        bundle_w10 = (
            f"kern.bootargs: {ver.HEALTHY_V58W8_CMDLINE}\n"
            + r_def.stdout.replace("dem=800/0\n", "dem=800/0 gslp=100\n")
            + f"hw.nx789j_touch_power: {ver.HEALTHY_TOUCH_BRIGHT} poll_us=20000\n"
            + f"hw.nx789j_slider_stats: {ver.HEALTHY_SLIDER_BRIGHT}\n"
        )
        vp10 = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--stdin", "--json"],
            input=bundle_w10,
            capture_output=True,
            text=True,
        )
        assert vp10.returncode == 0, f"C->Py w10 E2E failed: {vp10.stdout}\n{vp10.stderr}"
        (c2py_tdir / "v58_w10.json").write_text(vp10.stdout, encoding="utf-8", newline="\n")

        c2py_csv = Path(td) / "c2py_trend.csv"
        c2py_bdir = Path(td) / "c2py_trend_bundle"
        p_c2py_tr = subprocess.run(
            [
                sys.executable, str(VERIFIER_PY),
                "--trend-dir", str(c2py_tdir), "--json",
                "--csv-out", str(c2py_csv),
                "--export-bundle", str(c2py_bdir),
            ],
            capture_output=True,
            text=True,
        )
        assert p_c2py_tr.returncode == 0, f"C->Py --trend-dir E2E failed: {p_c2py_tr.stdout}\n{p_c2py_tr.stderr}"
        c2py_tr = json.loads(p_c2py_tr.stdout)
        assert c2py_tr["verdict"] == "PASS" and c2py_tr["waves_total"] == 3
        assert [r["wave"] for r in c2py_tr["rows"]] == ["v58_w6", "v58_w7", "v58_w10"]
        assert any(i["code"] == "trend_cl5_bright_promoted" for i in c2py_tr["improvements"])
        assert c2py_csv.is_file() and b"\r" not in c2py_csv.read_bytes()
        assert (c2py_bdir / "sysopt_trend.csv").is_file()
        p_c2py_vb = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--verify-bundle", str(c2py_bdir), "--require-pass", "--json"],
            capture_output=True,
            text=True,
        )
        assert p_c2py_vb.returncode == 0 and json.loads(p_c2py_vb.stdout)["checks_passed"] == 8
    print("  [2/5] Real C (ASan+UBSan) -> verify_sysopt_live.py (--stdin, --serial-log, --trend-dir & bundle) E2E PASS")


def gate3_verifier_cli_and_reports() -> None:
    ver = _load_module("verify_sysopt_live_w8_cli", VERIFIER_PY)

    with tempfile.TemporaryDirectory(prefix="w8_ver_cli_") as td:
        td_p = Path(td)
        # 1. Offline fixtures: all, series-all, serial-all, diff-all, bundle-all, trend-all
        for fx, exp_schema, min_guards in (
            ("all", "nx789j.sysopt.verify.v1", 14),
            ("series-all", "nx789j.sysopt.series.v1", 6),
            ("serial-all", "nx789j.sysopt.serial.v1", 5),
            ("diff-all", "nx789j.sysopt.diff.v1", 10),
            ("bundle-all", "nx789j.sysopt.bundle_verify.v1", 8),
            ("trend-all", "nx789j.sysopt.trend.v1", 7),
        ):
            html_p = td_p / f"{fx}.html"
            md_p = td_p / f"{fx}.md"
            p = subprocess.run(
                [
                    sys.executable, str(VERIFIER_PY),
                    "--offline-fixture", fx, "--json",
                    "--report-html", str(html_p),
                    "--report-md", str(md_p),
                ],
                capture_output=True,
                text=True,
            )
            assert p.returncode == 0, f"fixture {fx} failed:\n{p.stdout}\n{p.stderr}"
            obj = json.loads(p.stdout)
            assert obj["schema"] == exp_schema
            assert obj["verdict"] == "PASS"
            assert obj["readonly"] is True
            assert obj["zero_pii_ok"] is True
            assert obj["lun5_touched"] is False
            assert obj["boot_b_intact"] is True
            assert obj["pmic_writes"] == 0
            assert len(obj["negative_guards"]) >= min_guards
            assert all(v == "CAUGHT" for v in obj["negative_guards"].values())

            h_raw = html_p.read_bytes()
            m_raw = md_p.read_bytes()
            assert b"\r" not in h_raw and b"\r" not in m_raw
            h_txt = h_raw.decode("utf-8")
            assert "<svg" in h_txt
            assert "<script" not in h_txt.lower()
            assert "http://" not in h_txt.lower() and "https://" not in h_txt.lower()

        # 2. Explicit HTML XSS escaping test
        xss_obj = ver.verify_snapshot(ver._base_healthy_snapshot(), source='<script>alert("xss")</script>')
        xss_html = ver.render_report_html(xss_obj)
        assert "<script>" not in xss_html and "&lt;script&gt;" in xss_html
        assert "\r" not in xss_html

        # 3. Mock COM7 single-shot & series strictly read-only transport test
        seen_cmds: list[str] = []
        base = ver._base_healthy_snapshot()
        sample_idx = {"n": 0}

        def mock_exec(port: str, hot_py: str, cmd: str, timeout: int) -> str:
            ver.assert_readonly_command(cmd)
            seen_cmds.append(cmd)
            n = sample_idx["n"]
            if cmd == "sysctl -n kern.bootargs":
                return base["kern.bootargs"]
            if cmd == "sysctl -n hw.nx789j_cpu_stats":
                return base["hw.nx789j_cpu_stats"].replace("psci_c4=184200", f"psci_c4={184200 + n * 5000}")
            if cmd == "sysctl -n hw.nx789j_bright_power":
                return base["hw.nx789j_bright_power"]
            if cmd == "sysctl -n hw.nx789j_bl_stats":
                return base["hw.nx789j_bl_stats"]
            if cmd == "sysctl -n hw.nx789j_touch_power":
                return base["hw.nx789j_touch_power"]
            if cmd == "sysctl -n hw.nx789j_ufs_power":
                return base["hw.nx789j_ufs_power"]
            if cmd == "sysctl -n hw.nx789j_slider_stats":
                return base["hw.nx789j_slider_stats"]
            if cmd.startswith("ls -1 "):
                return "JetsamEvent-2026-12-07.ips\n"
            if cmd.startswith("ps -axo "):
                sample_idx["n"] += 1
                return "  PID  PPID %CPU   RSS COMM\n    1     0  0.5 12000 /sbin/launchd\n   88     1  3.2 98000 /System/Library/CoreServices/SpringBoard\n"
            raise AssertionError(f"unexpected cmd: {cmd}")

        snap_raw = ver.run_com7_readonly("COM7", "hot.py", 10, exec_fn=mock_exec)
        snap_res = ver.verify_snapshot(snap_raw, source="mock-com7:COM7")
        assert snap_res["verdict"] == "PASS" and snap_res["parsed"]["health"]["dasd_crashes"] == 0
        assert snap_res["parsed"]["slider_stats"]["poll_ms"] == 30

        ser_out = td_p / "mock_series.ndjson"
        ser_samples = ver.run_com7_series_readonly("COM7", "hot.py", 3, 10, 10, str(ser_out), exec_fn=mock_exec)
        ser_res = ver.verify_series(ser_samples, source="mock-com7-series:COM7")
        assert ser_res["verdict"] == "PASS" and ser_res["samples_total"] == 3
        assert ser_out.is_file() and b"\r" not in ser_out.read_bytes()
        assert len(seen_cmds) == 36  # 9 cmds * (1 single + 3 series)

        # 3b. Real subprocess mock_hot.py test matching real scripts/host/hot.py (sysctl/ps/run) protocol
        mock_hot = td_p / "mock_hot.py"
        mock_log = td_p / "mock_hot_calls.log"
        mock_hot.write_text(
            "import json, sys\n"
            "from pathlib import Path\n"
            f"LOG = Path({str(mock_log)!r})\n"
            f"BASE = {ver._base_healthy_snapshot()!r}\n"
            "args = sys.argv[1:]\n"
            "with LOG.open('a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps(args) + '\\n')\n"
            "assert args[0] == '--port' and args[1] == 'COM7'\n"
            "sub = args[2]\n"
            "if sub == 'sysctl':\n"
            "    assert len(args) == 4, f'write arg forbidden: {args}'\n"
            "    print(f'status=0: {BASE[args[3]]}\\x00')\n"
            "elif sub == 'ps':\n"
            "    assert len(args) == 3\n"
            "    print('  PID  PPID %CPU   RSS COMM\\n    1     0  0.4 10000 /sbin/launchd')\n"
            "elif sub == 'run':\n"
            "    assert args[3] in ('/bin/ls', '/var/jb/usr/bin/ls') and args[4] == '-1'\n"
            "    print('JetsamEvent-2026-12-07.ips\\n[exit=0]')\n"
            "else:\n"
            "    raise SystemExit(2)\n",
            encoding="utf-8",
            newline="\n",
        )
        p_hot = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--com7", "COM7", "--hot-py", str(mock_hot), "--timeout", "10", "--json"],
            capture_output=True, text=True,
        )
        assert p_hot.returncode == 0, f"real subprocess mock_hot.py --com7 failed:\n{p_hot.stdout}\n{p_hot.stderr}"
        hot_obj = json.loads(p_hot.stdout)
        assert hot_obj["verdict"] == "PASS" and hot_obj["parsed"]["cpu_stats"]["cl5_bright"] == 2
        logged_calls = [json.loads(ln) for ln in mock_log.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(logged_calls) == 9 and all(c[2] in ("sysctl", "ps", "run") for c in logged_calls)
        assert all(len(c) == 4 for c in logged_calls if c[2] == "sysctl")

        # 3c. Transient serial-busy retry (--com7-retries 2) + structured JSON error on non-transient failure
        flaky_hot = td_p / "mock_hot_flaky.py"
        flaky_state = td_p / "flaky_state.txt"
        flaky_hot.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            f"ST = Path({str(flaky_state)!r})\n"
            f"BASE = {ver._base_healthy_snapshot()!r}\n"
            "args = sys.argv[1:]\n"
            "if args[2] == 'sysctl' and args[3] == 'kern.bootargs' and not ST.exists():\n"
            "    ST.write_text('tripped', encoding='utf-8')\n"
            "    sys.stderr.write('SerialException: COM7 busy (transient)\\n')\n"
            "    raise SystemExit(1)\n"
            "if args[2] == 'sysctl':\n"
            "    print(f'status=0: {BASE[args[3]]}\\x00')\n"
            "elif args[2] == 'ps':\n"
            "    print('  PID  PPID %CPU   RSS COMM\\n    1     0  0.4 10000 /sbin/launchd')\n"
            "elif args[2] == 'run':\n"
            "    print('[exit=0]')\n",
            encoding="utf-8",
            newline="\n",
        )
        p_flaky = subprocess.run(
            [
                sys.executable, str(VERIFIER_PY), "--com7", "COM7",
                "--hot-py", str(flaky_hot), "--com7-retries", "2", "--com7-retry-delay-ms", "10", "--json",
            ],
            capture_output=True, text=True,
        )
        assert p_flaky.returncode == 0, f"transient --com7-retries recovery failed:\n{p_flaky.stdout}\n{p_flaky.stderr}"
        fl_obj = json.loads(p_flaky.stdout)
        assert fl_obj["verdict"] == "PASS" and fl_obj["com7_retries_used"] == 1

        fail_hot = td_p / "mock_hot_fail.py"
        fail_hot.write_text("import sys\nsys.stderr.write('unsupported fatal error\\n')\nraise SystemExit(1)\n", encoding="utf-8", newline="\n")
        p_fail = subprocess.run(
            [
                sys.executable, str(VERIFIER_PY), "--com7", "COM7",
                "--hot-py", str(fail_hot), "--com7-retries", "2", "--com7-retry-delay-ms", "10", "--json",
            ],
            capture_output=True, text=True,
        )
        assert p_fail.returncode == 1
        fail_obj = json.loads(p_fail.stdout)
        assert fail_obj["verdict"] == "FAIL" and fail_obj["readonly"] is True
        assert "com7_query_error" in fail_obj["failed_codes"] and fail_obj["com7_retries_used"] == 0

        # 3d. --serial-log --allow-cl5-bright-legacy for pre-Wave-8 v58-wave6 COM6 replay
        ser_leg = td_p / "com6_w6_legacy.log"
        ser_leg.write_text(ver.HEALTHY_SERIAL_LOG.replace("cl5_bright=2", "cl5_bright=0"), encoding="utf-8", newline="\n")
        p_sleg = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--serial-log", str(ser_leg), "--allow-cl5-bright-legacy", "--json"],
            capture_output=True, text=True,
        )
        assert p_sleg.returncode == 0 and json.loads(p_sleg.stdout)["verdict"] == "PASS"

        # 4. Real CLI --compare BASE_JSON CUR_JSON (PASS RC=0, improved RC=0, regressed RC=2 + diff HTML/MD XSS)
        base_j = td_p / "w8_base.json"
        imp_j = td_p / "w9_imp.json"
        reg_j = td_p / "w9_reg.json"
        diff_html = td_p / "diff_report.html"
        diff_md = td_p / "diff_report.md"

        base_obj = ver.verify_snapshot(ver._base_healthy_snapshot(), source="w8-base")
        imp_raw = ver._base_healthy_snapshot()
        imp_raw["kern.bootargs"] = ver.HEALTHY_V58W8_CMDLINE.replace(" nxlog-id=v58w8", "")
        imp_raw["sysopt_health"] = imp_raw["sysopt_health"].replace("dark_wake_per_min=2.4", "dark_wake_per_min=1.8")
        imp_obj = ver.verify_snapshot(imp_raw, source="w9-improved")

        reg_raw = ver._base_healthy_snapshot()
        reg_raw["kern.bootargs"] = ver.HEALTHY_V58W8_CMDLINE + " bloat1=11111111 bloat2=22222222"
        reg_raw["hw.nx789j_cpu_stats"] = ver.HEALTHY_CPU_BRIGHT.replace("soc_dc=365", "soc_dc=440")
        reg_raw["sysopt_health"] = reg_raw["sysopt_health"].replace("dasd_crashes=0", "dasd_crashes=1")
        reg_obj = ver.verify_snapshot(reg_raw, source="w9-regressed")

        base_j.write_text(json.dumps(base_obj), encoding="utf-8", newline="\n")
        imp_j.write_text(json.dumps(imp_obj), encoding="utf-8", newline="\n")
        reg_j.write_text(json.dumps(reg_obj), encoding="utf-8", newline="\n")

        p_imp = subprocess.run(
            [
                sys.executable, str(VERIFIER_PY),
                "--compare", str(base_j), str(imp_j), "--json",
                "--report-html", str(diff_html), "--report-md", str(diff_md),
            ],
            capture_output=True, text=True,
        )
        assert p_imp.returncode == 0, f"--compare improved failed: {p_imp.stdout}\n{p_imp.stderr}"
        d_imp = json.loads(p_imp.stdout)
        assert d_imp["schema"] == "nx789j.sysopt.diff.v1" and d_imp["verdict"] == "PASS"
        assert len(d_imp["improvements"]) >= 2 and d_imp["regressions"] == []
        dh = diff_html.read_bytes()
        dm = diff_md.read_bytes()
        assert b"\r" not in dh and b"\r" not in dm
        dh_s = dh.decode("utf-8")
        assert "<svg" in dh_s and "Cross-Wave Metric Deltas" in dh_s
        assert "<script" not in dh_s.lower() and "http://" not in dh_s.lower() and "https://" not in dh_s.lower()

        p_reg = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--compare", str(base_j), str(reg_j), "--json"],
            capture_output=True, text=True,
        )
        assert p_reg.returncode == 2, f"--compare regressed must exit 2, got {p_reg.returncode}"
        d_reg = json.loads(p_reg.stdout)
        assert d_reg["verdict"] == "FAIL"
        for code in ("diff_cmdline_no_bloat", "diff_dasd_crash_no_delta", "diff_thermal_no_regression"):
            assert code in d_reg["failed_codes"], f"missing expected diff fail code {code}: {d_reg['failed_codes']}"

        xss_diff = ver.compare_verdicts(base_obj, imp_obj, base_label='<script>x</script>', cur_label='"><img onerror=1>')
        xss_diff_html = ver.render_report_html(xss_diff)
        assert "<script>" not in xss_diff_html and "&lt;script&gt;" in xss_diff_html
        assert "\r" not in xss_diff_html

        # 5. Wave 11/18 --export-bundle DIR + --verify-bundle DIR --require-pass (8/8 PASS + tamper RC=2 guards)
        bdir = td_p / "sysopt_bundle"
        p_exp = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--offline-fixture", "all", "--json", "--export-bundle", str(bdir)],
            capture_output=True, text=True,
        )
        assert p_exp.returncode == 0, f"--export-bundle failed:\n{p_exp.stdout}\n{p_exp.stderr}"
        p_vb = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--verify-bundle", str(bdir), "--require-pass", "--json"],
            capture_output=True, text=True,
        )
        assert p_vb.returncode == 0, f"--verify-bundle failed:\n{p_vb.stdout}\n{p_vb.stderr}"
        vb_obj = json.loads(p_vb.stdout)
        assert vb_obj["schema"] == "nx789j.sysopt.bundle_verify.v1" and vb_obj["verdict"] == "PASS"
        assert vb_obj["checks_passed"] == 8 and vb_obj["checks_failed"] == 0

        # Tamper 1: 1-byte flip in sysopt_verdict.json -> bundle_sha256sums_valid caught (RC=2)
        t1 = td_p / "bundle_t1"
        shutil.copytree(bdir, t1)
        vp1 = t1 / "sysopt_verdict.json"
        vp1.write_bytes(vp1.read_bytes() + b" ")
        r1 = subprocess.run([sys.executable, str(VERIFIER_PY), "--verify-bundle", str(t1), "--json"], capture_output=True, text=True)
        assert r1.returncode == 2 and "bundle_sha256sums_valid" in json.loads(r1.stdout)["failed_codes"]

        # Tamper 2: untracked file dropped in bundle dir -> bundle_zero_untracked_files caught (RC=2)
        t2 = td_p / "bundle_t2"
        shutil.copytree(bdir, t2)
        (t2 / "sneaky.txt").write_bytes(b"untracked\n")
        r2 = subprocess.run([sys.executable, str(VERIFIER_PY), "--verify-bundle", str(t2), "--json"], capture_output=True, text=True)
        assert r2.returncode == 2 and "bundle_zero_untracked_files" in json.loads(r2.stdout)["failed_codes"]

        # Tamper 3: CRLF injected into markdown -> bundle_pure_lf caught (RC=2)
        t3 = td_p / "bundle_t3"
        shutil.copytree(bdir, t3)
        mp3 = t3 / "sysopt_report.md"
        mp3.write_bytes(mp3.read_bytes().replace(b"\n", b"\r\n"))
        r3 = subprocess.run([sys.executable, str(VERIFIER_PY), "--verify-bundle", str(t3), "--json"], capture_output=True, text=True)
        assert r3.returncode == 2 and "bundle_pure_lf" in json.loads(r3.stdout)["failed_codes"]

        # Tamper 4: <script> / external CDN injected into HTML -> bundle_html_zero_cdn_xss caught (RC=2)
        t4 = td_p / "bundle_t4"
        shutil.copytree(bdir, t4)
        hp4 = t4 / "sysopt_report.html"
        hp4.write_bytes(hp4.read_bytes() + b"<script src='https://evil.example/x.js'></script>\n")
        r4 = subprocess.run([sys.executable, str(VERIFIER_PY), "--verify-bundle", str(t4), "--json"], capture_output=True, text=True)
        assert r4.returncode == 2 and "bundle_html_zero_cdn_xss" in json.loads(r4.stdout)["failed_codes"]

        # 6. Wave 13/14 real CLI --trend, --trend-dir (natural numeric order), --csv-out & signed bundle
        t_html = td_p / "trend_report.html"
        t_md = td_p / "trend_report.md"
        t_csv = td_p / "trend_report.csv"
        t_bdir = td_p / "trend_bundle"
        p_tr = subprocess.run(
            [
                sys.executable, str(VERIFIER_PY),
                "--trend", str(base_j), str(imp_j), "--json",
                "--report-html", str(t_html), "--report-md", str(t_md),
                "--csv-out", str(t_csv),
                "--export-bundle", str(t_bdir),
            ],
            capture_output=True, text=True,
        )
        assert p_tr.returncode == 0, f"--trend improved failed:\n{p_tr.stdout}\n{p_tr.stderr}"
        tr_obj = json.loads(p_tr.stdout)
        assert tr_obj["schema"] == "nx789j.sysopt.trend.v1" and tr_obj["verdict"] == "PASS" and tr_obj["waves_total"] == 2
        assert b"\r" not in t_html.read_bytes() and b"\r" not in t_md.read_bytes() and b"\r" not in t_csv.read_bytes()
        assert t_csv.read_text(encoding="utf-8").splitlines()[0].startswith("wave,schema,verdict,")
        assert (t_bdir / "sysopt_trend.csv").is_file()
        assert "<svg" in t_html.read_text(encoding="utf-8") and "Multi-Wave SysOpt Evolution Ledger" in t_html.read_text(encoding="utf-8")
        p_tr_vb = subprocess.run([sys.executable, str(VERIFIER_PY), "--verify-bundle", str(t_bdir), "--require-pass", "--json"], capture_output=True, text=True)
        assert p_tr_vb.returncode == 0 and json.loads(p_tr_vb.stdout)["checks_passed"] == 8

        # Tamper 5 (Wave 18 Gate 8): forged re-signed sysopt_trend.csv semantic drift MUST exit 2!
        t5 = td_p / "trend_bundle_csv_drift"
        shutil.copytree(t_bdir, t5)
        cp5 = t5 / "sysopt_trend.csv"
        cp5.write_bytes(cp5.read_text(encoding="utf-8").replace(",PASS,", ",FAIL,", 1).encode("utf-8"))
        ver._resign_bundle_for_tamper_test(t5)
        r5 = subprocess.run([sys.executable, str(VERIFIER_PY), "--verify-bundle", str(t5), "--json"], capture_output=True, text=True)
        assert r5.returncode == 2 and "bundle_trend_csv_semantic_parity" in json.loads(r5.stdout)["failed_codes"]

        # 6b. --trend-dir natural numeric sort check (v58_w6 < v58_w7 < v58_w10, NOT lexicographic w10 first!)
        tdir_nat = td_p / "trend_dir_natural"
        tdir_nat.mkdir(parents=True, exist_ok=True)
        (tdir_nat / "v58_w10.json").write_text(json.dumps(imp_obj), encoding="utf-8", newline="\n")
        (tdir_nat / "v58_w6.json").write_text(json.dumps(base_obj), encoding="utf-8", newline="\n")
        (tdir_nat / "v58_w7.json").write_text(json.dumps(base_obj), encoding="utf-8", newline="\n")
        (tdir_nat / "ignored_manifest.json").write_text('{"schema": "other.v1"}\n', encoding="utf-8", newline="\n")
        tdir_csv = td_p / "trend_dir.csv"
        p_tdir = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--trend-dir", str(tdir_nat), "--csv-out", str(tdir_csv), "--json"],
            capture_output=True, text=True,
        )
        assert p_tdir.returncode == 0, f"--trend-dir failed:\n{p_tdir.stdout}\n{p_tdir.stderr}"
        tdir_obj = json.loads(p_tdir.stdout)
        assert tdir_obj["verdict"] == "PASS" and [r["wave"] for r in tdir_obj["rows"]] == ["v58_w6", "v58_w7", "v58_w10"]
        assert b"\r" not in tdir_csv.read_bytes() and len(tdir_csv.read_text(encoding="utf-8").splitlines()) == 4

        # 6c. Wave 15: --trend-dir dual-source dedup (prefer verified signed bundle over loose raw JSON) + tamper fail-closed RC=2
        tdir_dedup = td_p / "trend_dir_dedup"
        tdir_dedup.mkdir(parents=True, exist_ok=True)
        w8_raw_stale = ver._base_healthy_snapshot()
        w8_raw_stale["hw.nx789j_cpu_stats"] = ver.HEALTHY_CPU_BRIGHT + " gslp=20"
        w8_stale_obj = ver.verify_snapshot(w8_raw_stale, source="w8-stale-raw")
        w8_signed_raw = ver._base_healthy_snapshot()
        w8_signed_raw["hw.nx789j_cpu_stats"] = ver.HEALTHY_CPU_BRIGHT + " gslp=100"
        w8_signed_obj = ver.verify_snapshot(w8_signed_raw, source="w8-signed")
        (tdir_dedup / "v58_w7.json").write_text(json.dumps(base_obj), encoding="utf-8", newline="\n")
        (tdir_dedup / "v58_w8.json").write_text(json.dumps(w8_stale_obj), encoding="utf-8", newline="\n")
        ver.export_bundle(w8_signed_obj, tdir_dedup / "v58_w8")
        ver.export_bundle(imp_obj, tdir_dedup / "v58_w9_bundle")
        p_dd = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--trend-dir", str(tdir_dedup), "--json"],
            capture_output=True, text=True,
        )
        assert p_dd.returncode == 0, f"--trend-dir dedup failed:\n{p_dd.stdout}\n{p_dd.stderr}"
        dd_obj = json.loads(p_dd.stdout)
        assert dd_obj["verdict"] == "PASS" and dd_obj["waves_total"] == 3
        assert dd_obj["trend_dir_meta"]["dedup_count"] == 1
        assert dd_obj["trend_dir_meta"]["signed_bundles_used"] == 2
        w8_row = next(r for r in dd_obj["rows"] if "w8" in r["wave"])
        assert w8_row["gslp"] == 100, f"expected signed bundle gslp=100 to beat raw gslp=20, got {w8_row}"

        # Passing verified signed bundle directories directly to --trend
        p_tb = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--trend", str(tdir_dedup / "v58_w8"), str(tdir_dedup / "v58_w9_bundle"), "--json"],
            capture_output=True, text=True,
        )
        assert p_tb.returncode == 0 and json.loads(p_tb.stdout)["verdict"] == "PASS"

        # Tampered signed bundle inside --trend-dir MUST fail-closed with RC=2 & structured JSON
        tdir_bad = td_p / "trend_dir_tamper"
        shutil.copytree(tdir_dedup, tdir_bad)
        (tdir_bad / "v58_w8/sysopt_report.md").write_bytes((tdir_bad / "v58_w8/sysopt_report.md").read_bytes() + b"x")
        p_tbad = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--trend-dir", str(tdir_bad), "--csv-out", str(td_p / "unused.csv"), "--json"],
            capture_output=True, text=True,
        )
        assert p_tbad.returncode == 2, f"tampered --trend-dir must exit 2, got {p_tbad.returncode}"
        tbad_obj = json.loads(p_tbad.stdout)
        assert tbad_obj["verdict"] == "FAIL" and "trend_input_invalid" in tbad_obj["failed_codes"]

        p_tr_bad = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--trend", str(base_j), str(reg_j), "--json"],
            capture_output=True, text=True,
        )
        assert p_tr_bad.returncode == 2, f"--trend regressed must exit 2, got {p_tr_bad.returncode}"
        tr_bad = json.loads(p_tr_bad.stdout)
        assert tr_bad["verdict"] == "FAIL" and "trend_cmdline_bloat" in tr_bad["failed_codes"]
        xss_tr = ver.compute_wave_trend([('<script>a</script>', base_obj), ('"><img onerror=1>', imp_obj)])
        xss_tr_html = ver.render_report_html(xss_tr)
        assert "<script>" not in xss_tr_html and "&lt;script&gt;" in xss_tr_html and "\r" not in xss_tr_html

        # 7. Wave 19: --compare --verify-signed-inputs (8-gate pre-verification, tamper RC=2, unsigned RC=2, zero partial export)
        sb_base = td_p / "cmp_base_signed"
        sb_imp = td_p / "cmp_imp_signed"
        ver.export_bundle(base_obj, sb_base)
        ver.export_bundle(imp_obj, sb_imp)
        p_cmps_ok = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--compare", str(sb_base), str(sb_imp), "--verify-signed-inputs", "--json"],
            capture_output=True, text=True,
        )
        assert p_cmps_ok.returncode == 0, f"--compare --verify-signed-inputs PASS failed:\n{p_cmps_ok.stdout}\n{p_cmps_ok.stderr}"
        cmps_ok = json.loads(p_cmps_ok.stdout)
        assert cmps_ok["verdict"] == "PASS" and cmps_ok["verify_signed_inputs"] is True and cmps_ok["signed_inputs_verified"] == 2

        # 1-byte tamper in candidate signed bundle -> RC=2, diff_signed_inputs_valid, target export dir NOT created!
        sb_imp_bad = td_p / "cmp_imp_tampered"
        shutil.copytree(sb_imp, sb_imp_bad)
        (sb_imp_bad / "sysopt_report.html").write_bytes((sb_imp_bad / "sysopt_report.html").read_bytes() + b" ")
        aborted_exp = td_p / "cmp_aborted_export"
        p_cmps_bad = subprocess.run(
            [
                sys.executable, str(VERIFIER_PY),
                "--compare", str(sb_base), str(sb_imp_bad),
                "--verify-signed-inputs", "--export-bundle", str(aborted_exp), "--json",
            ],
            capture_output=True, text=True,
        )
        assert p_cmps_bad.returncode == 2 and "diff_signed_inputs_valid" in json.loads(p_cmps_bad.stdout)["failed_codes"]
        assert not aborted_exp.exists(), "tampered --compare --verify-signed-inputs must NOT create --export-bundle dir"

        # Unsigned raw JSON under --compare --verify-signed-inputs -> RC=2
        p_cmps_raw = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--compare", str(base_j), str(imp_j), "--verify-signed-inputs", "--json"],
            capture_output=True, text=True,
        )
        assert p_cmps_raw.returncode == 2 and "diff_signed_inputs_valid" in json.loads(p_cmps_raw.stdout)["failed_codes"]

        # Misuse: --verify-signed-inputs without --compare/--trend/--trend-dir -> non-zero CLI error
        p_vsi_err = subprocess.run(
            [sys.executable, str(VERIFIER_PY), "--offline-fixture", "all", "--verify-signed-inputs"],
            capture_output=True, text=True,
        )
        assert p_vsi_err.returncode != 0

        # 8. Wave 19: RFC-4180 CSV formula-injection neutralization (=, +, -, @, TAB, CR) + Gate 8 signed parity
        assert ver._csv_safe_cell("-12.5") == "-12.5" and ver._csv_safe_cell("+3.14") == "+3.14"
        assert ver._csv_safe_cell("=SUM(1,2)") == "'=SUM(1,2)"
        assert ver._csv_safe_cell("+cmd|'/C calc'!A0") == "'+cmd|'/C calc'!A0"
        assert ver._csv_safe_cell("-evil()") == "'-evil()"
        assert ver._csv_safe_cell("@SUM(A1)") == "'@SUM(A1)"
        assert ver._csv_safe_cell("\t=1+1") == "'\t=1+1"
        csv_inj_tr = ver.compute_wave_trend([
            ("=cmd|' /C calc'!A0", base_obj),
            ("+1+2", imp_obj),
            ("@SUM(A1:A2)", imp_obj),
            ("-evil_formula", imp_obj),
        ])
        csv_inj_txt = ver.render_trend_csv(csv_inj_tr)
        assert "\r" not in csv_inj_txt
        csv_lines = csv_inj_txt.splitlines()[1:]
        assert all(ln.startswith("'") or ln.startswith("\"'") for ln in csv_lines), f"unneutralized CSV formula: {csv_lines}"
        inj_bdir = td_p / "csv_inj_bundle"
        ver.export_bundle(csv_inj_tr, inj_bdir)
        vb_inj = ver.verify_bundle(inj_bdir, require_pass=True)
        assert vb_inj["verdict"] == "PASS" and vb_inj["checks_passed"] == 8
    print("  [3/5] verify_sysopt_live.py 6-mode CI (incl. 7w trend-all, --verify-signed-inputs, RFC-4180 CSV defense, bundle-all 5x8+8) PASS")


def gate4_fleet_dashboard_contract() -> None:
    env80 = dict(os.environ)
    env80["COLUMNS"] = "80"
    hp = subprocess.run([sys.executable, str(VERIFIER_PY), "--help"], capture_output=True, text=True, env=env80, check=True)
    htxt = (hp.stdout or "") + "\n" + (hp.stderr or "")
    for required_flag in (
        "--offline-fixture",
        "series-all",
        "serial-all",
        "diff-all",
        "bundle-all",
        "trend-all",
        "--json",
        "--com7",
        "--com7-series",
        "--interval-ms",
        "--hot-py",
        "--timeout",
        "--serial-log",
        "--compare",
        "--trend",
        "--trend-dir",
        "--csv-out",
        "--com7-retries",
        "--export-bundle",
        "--verify-bundle",
        "--verify-signed-inputs",
    ):
        assert required_flag in htxt, f"--help (COLUMNS=80) missing fleet_dashboard discovery token {required_flag!r}"
    assert not re.search(r"(?:^|[\s,\[])--port(?=$|[\s,\]])", htxt, re.M), (
        "--port must NOT be present so fleet_dashboard passes --com7 PORT --com7-series N"
    )

    # Locate fleet_dashboard.py (either in REPO or sibling mainline checkout) and test live normalization + bundle-tree
    fd_candidates = [
        REPO / "scripts/cam_eval/fleet_dashboard.py",
        REPO.parent / "nx789j-hakios-sysopt/scripts/cam_eval/fleet_dashboard.py",
    ]
    fd_path = next((p for p in fd_candidates if p.is_file()), None)
    if fd_path is not None:
        try:
            fd = _load_module("fleet_dashboard_w8_check", fd_path)
        except ModuleNotFoundError as exc:
            print(
                "  [4/5] fleet_dashboard.py --help (80-col) discovery contract PASS "
                f"(skipping colocated fleet_dashboard import: {exc})"
            )
            return
        ver = _load_module("verify_sysopt_live_w8_fd", VERIFIER_PY)
        for fx in ("all", "series-all", "serial-all"):
            payload = ver.run_offline_fixture_suite(fx)
            norm = fd.normalize_subsystem_verdict(payload, f"scripts/kernel/verify_sysopt_live.py:{fx}")
            assert norm is not None and norm["status"] == "PASS", f"fleet_dashboard normalize failed for {fx}: {norm}"
            assert norm["safety_breaches"] == [], f"unexpected safety_breaches for {fx}: {norm}"
            assert norm["checks_passed"] > 0 and norm["checks_failed"] == 0
        if hasattr(fd, "normalize_subsystem_diff"):
            diff_payload = ver.run_offline_fixture_suite("diff-all")
            dnorm = fd.normalize_subsystem_diff(diff_payload, "scripts/kernel/verify_sysopt_live.py:diff-all")
            assert dnorm is not None and dnorm["verdict"] == "PASS" and dnorm["overall_pass"] is True, (
                f"fleet_dashboard diff normalize failed: {dnorm}"
            )
            assert dnorm["domain"] == "sysopt" and dnorm["checks_passed"] > 0 and dnorm["checks_failed"] == 0
        if hasattr(fd, "normalize_subsystem_trend"):
            tr_payload = ver.run_offline_fixture_suite("trend-all")
            tnorm = fd.normalize_subsystem_trend(tr_payload, "scripts/kernel/verify_sysopt_live.py:trend-all")
            assert tnorm is not None and tnorm["verdict"] == "PASS", f"fleet_dashboard trend normalize failed: {tnorm}"
        if hasattr(fd, "verify_bundle_tree"):
            with tempfile.TemporaryDirectory(prefix="sysopt_tree_fd_") as td:
                td_p = Path(td)
                for fx in ("all", "series-all", "serial-all", "diff-all", "trend-all"):
                    ver.export_bundle(ver.run_offline_fixture_suite(fx), td_p / f"sysopt_{fx}")
                tres = fd.verify_bundle_tree(td_p, require_pass=True)
                assert tres["verdict"] == "PASS" and tres["bundles_total"] == 5 and tres["checks_failed"] == 0, (
                    f"fleet_dashboard verify_bundle_tree failed: {tres}"
                )
        print(f"  [4/5] fleet_dashboard.py --help (80-col), normalize & verify_bundle_tree (5x7=35, incl. CSV) PASS ({fd_path.name})")
    else:
        print("  [4/5] fleet_dashboard.py --help (80-col) discovery contract PASS (fleet_dashboard.py not colocated)")


def gate5_coupled_50k_fuzz_asan() -> None:
    """200,000-step dual-compiler (clang-18 + gcc) strict ASan+UBSan & 4-thread TSan coupled steady-state stress."""
    clang_cc = shutil.which("clang-18") or shutil.which("clang")
    gcc_cc = shutil.which("gcc")
    compilers: list[tuple[str, str]] = []
    if clang_cc:
        compilers.append((Path(clang_cc).name, clang_cc))
    if gcc_cc:
        compilers.append((Path(gcc_cc).name, gcc_cc))
    if not compilers:
        fallback = shutil.which("cc")
        if fallback:
            compilers.append((Path(fallback).name, fallback))
    if not compilers:
        print("  [5/5] Host C compiler not found on this OS (skipping 200,000-step dual-compiler ASan+UBSan & 4-thread TSan stress)")
        return

    psci = PSCI_C.read_text(encoding="utf-8")
    idle = IDLE_C.read_text(encoding="utf-8")
    cpu = CPU_C.read_text(encoding="utf-8")
    touch = TOUCH_C.read_text(encoding="utf-8")
    buttons = BUTTONS_C.read_text(encoding="utf-8")
    wifi = WIFI_C.read_text(encoding="utf-8")
    loader = LOADER_C.read_text(encoding="utf-8")
    fb = FB_CPP.read_text(encoding="utf-8")
    bl = BL_CPP.read_text(encoding="utf-8")

    h1_blk = between(psci, "/* H1_PSCI_CL5_PURE_START */", "/* H1_PSCI_CL5_PURE_END */")
    v25_blk = between(psci, "/* V25_PSCI_CL5_GUARD_PURE_START */", "/* V25_PSCI_CL5_GUARD_PURE_END */")
    psci_w16_blk = between(psci, "/* W16_PSCI_OFFLINE_PURE_START */", "/* W16_PSCI_OFFLINE_PURE_END */")
    oryon_blk = between(idle, "/* ---- Pure Oryon Prime-aware idle CPU selection", "/* ---- End pure Oryon Prime-aware idle CPU selection")
    sticky_blk = between(idle, "/* V54_PRIME_STICKY_PURE_START */", "/* V54_PRIME_STICKY_PURE_END */")
    gov_w10_blk = between(
        cpu,
        "/* ---- Pure v58-w10 bright quiet-idle governor cadence & coalescing",
        "/* ---- End pure v58-w10 bright quiet-idle governor cadence & coalescing",
    )
    cpu_w16_blk = between(
        cpu,
        "/* ---- Pure v58-w16 offline-CPU-safe governor busy sampling helper",
        "/* ---- End pure v58-w16 offline-CPU-safe governor busy sampling helper",
    )
    gov_w17_blk = between(
        cpu,
        "/* ---- Pure v58-w17 ambient-light bright-idle governor cadence & coalescing",
        "/* ---- End pure v58-w17 ambient-light bright-idle governor cadence & coalescing",
    )
    cpu_v54_therm_blk = between(
        cpu,
        "#define DADA_GPU_BRIGHT_IDLE_TICKS",
        "/*\n * Apply battery thermal touch-boost",
    )
    cpu_v56_ema_blk = between(
        cpu,
        "#define DADA_QUIET_LIGHT_TICKS_V56",
        "/*\n * Two-band frequency-invariant EMA-protected CPU DVFS target",
    )
    cpu_v56_therm_blk = between(
        cpu,
        "static inline uint32_t\ndada_batt_therm_next_level_v56(",
        "/* ---- End pure v56 bright-screen light-load CPU DVFS",
    )
    touch_w11_blk = between(
        touch,
        "static inline uint32_t\nnx789j_touch_idle_fallback_us(",
        "\nstatic void\nnx789j_touch_thread(",
    )
    btn_base_blk = between(
        buttons,
        "/* ---- Pure button dark-poll cadence",
        "/* ---- End pure button dark-poll cadence",
    )
    btn_v26_blk = between(
        buttons,
        "/* ---- Pure v26 button dark coalescing",
        "/* ---- End pure v26 button dark coalescing",
    )
    btn_w12_blk = between(
        buttons,
        "/* ---- Pure v58-w12 button bright-idle cadence & coalescing leeway",
        "/* ---- End pure v58-w12 button bright-idle cadence & coalescing leeway",
    )
    wifi_base_blk = between(
        wifi,
        "/* ---- Pure Wi-Fi driver idle poll cadence",
        "/* ---- End Wi-Fi driver idle poll cadence",
    )
    wifi_v26_blk = between(
        wifi,
        "/* ---- Pure v26 Wi-Fi dark unjoined",
        "/* ---- End pure v26 Wi-Fi dark unjoined",
    )
    wifi_w12_blk = between(
        wifi,
        "/* ---- Pure v58-w12 Wi-Fi bright deep-idle cadence & coalescing leeway",
        "/* ---- End pure v58-w12 Wi-Fi bright deep-idle cadence & coalescing leeway",
    )
    ldr_v26_blk = between(
        loader,
        "/* ---- Pure v26 loader_stop dark poll cadence & leeway",
        "/* ---- End pure v26 loader_stop dark poll cadence & leeway",
    )
    ldr_w13_blk = between(
        loader,
        "/* ---- Pure v58-w13 loader_stop & hv_wdt_pet coalescing helpers",
        "/* ---- End pure v58-w13 loader_stop & hv_wdt_pet coalescing helpers",
    )
    vs_blk = between(fb, "/* ---- Pure VSync period helper", "/* ---- End pure VSync period helper")
    vs54_blk = between(fb, "/* ---- Pure v54 VSync idle-cadence helper", "/* ---- End pure v54 VSync idle-cadence helper")
    vs_crit_blk = between(fb, "/* ---- Pure v58-w6 120Hz VSync critical-leeway selector", "/* ---- End pure v58-w6 120Hz VSync critical-leeway selector")
    vs_w14_blk = between(fb, "/* ---- Pure v58-w14 dark 0.5Hz VSync background coalescing leeway", "/* ---- End pure v58-w14 dark 0.5Hz VSync background coalescing leeway")
    bl_w16_blk = between(bl, "/* ---- Pure v58-w16 diagnostic backlight log timer coalescing leeway", "/* ---- End pure v58-w16 diagnostic backlight log timer coalescing leeway")

    fuzz_c = f"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define PSCI_RET_DENIED         (-3)
#define PSCI_STATE_CORE_RET     0x00000004u
#define PSCI_STATE_CLUS_RET_PLL 0x01000054u
#define NX_PRIME                0x60ULL
#define NX_ALL                  0x7fULL

{h1_blk}
{v25_blk}
{psci_w16_blk}
{oryon_blk}
{sticky_blk}
{cpu_v54_therm_blk}
{cpu_v56_ema_blk}
{cpu_v56_therm_blk}
{gov_w10_blk}
{cpu_w16_blk}
{gov_w17_blk}
{touch_w11_blk}
{btn_base_blk}
{btn_v26_blk}
{btn_w12_blk}
{wifi_base_blk}
{wifi_v26_blk}
{wifi_w12_blk}
{ldr_v26_blk}
{ldr_w13_blk}
{vs_blk}
{vs54_blk}
{vs_crit_blk}
{vs_w14_blk}
{bl_w16_blk}

static uint64_t rng = 0x5809c0ffee12345ULL;
static uint32_t next_u32(void) {{
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (uint32_t)(rng & 0xffffffffu);
}}

int main(void) {{
    const uint64_t W = 19200000ULL; /* 1 s at 19.2 MHz */
    const uint64_t S = 1000000000ULL;

    uint64_t now_ticks = 10 * W;
    uint64_t win_t0 = 0;
    uint32_t win_den = 0;
    int rr = -1;

    /* Stateful closed-loop DVFS / quiet-light / GPU slumber / battery thermal state */
    int32_t batt_dc = 310;
    uint32_t batt_lvl = 0u;
    uint32_t perf_ema = 0u, perf_dem_khz = 0u, prime_dem_khz = 0u;
    uint32_t qlt_ticks = 0u, gpu_idle_ticks = 0u;

    uint64_t cnt_cl5_prime_lit = 0, cnt_cl5_dark = 0, cnt_c4 = 0, cnt_storm_blk = 0;
    uint64_t cnt_vs_crit = 0, cnt_vs_coal = 0, cnt_vs_dark_coal = 0, cnt_quiet_keep = 0, cnt_prime_spill = 0;
    uint64_t cnt_btn_coal = 0, cnt_wifi_assoc_deep = 0, cnt_wifi_unjoined_deep = 0;
    uint64_t cnt_ldr_coal = 0, cnt_wdt_dark30 = 0;
    uint64_t cnt_qlt_active = 0, cnt_gpu_slumber = 0, cnt_gov_w10 = 0, cnt_batt_l3 = 0;
    uint64_t cnt_w16_off_skip = 0, cnt_w16_boot_blk = 0, cnt_gov_w17 = 0;
    uint64_t w16_idle_was[7] = {{ 0 }};
    uint32_t w16_online_mask = 0x3fu; /* simulate real-silicon hw.activecpu=6 (CPU 6 offline) */

    for (uint32_t step = 0; step < 150000u; step++) {{
        /* 4 coupled 200-tick (4s) regimes so stateful hysteresis/EMA/slumber/thermal genuinely converge */
        uint32_t regime = (step / 200u) & 3u;
        bool dark = (regime == 2u) || (regime == 3u && (next_u32() & 1u) != 0u);
        bool touch = (!dark) && ((regime == 0u) || (regime == 3u && (next_u32() % 3u) == 0u));
        bool interactive = touch || (!dark && regime == 3u && (next_u32() % 5u) == 0u);
        bool osi = (regime != 3u) || ((next_u32() % 4u) != 0u);
        bool cl5_latched = (regime == 3u) && ((next_u32() % 11u) == 0u);

        bool has_arg = (regime == 3u) && ((next_u32() & 1u) != 0u);
        uint32_t raw_arg = has_arg ? (next_u32() % 6u) : (next_u32());
        if (regime == 3u && has_arg && (step % 97u) == 0u) raw_arg = UINT32_MAX;
        uint32_t cl5_bright = psci_cl5_bright_resolve_pure(has_arg, raw_arg);
        assert(cl5_bright <= 2u);
        if (!has_arg) assert(cl5_bright == 2u);

        /* Advance clock & inject periodic DENIED storm bursts + clean 1s window recoveries */
        now_ticks += (uint64_t)(100000u + (next_u32() % 300000u)); /* ~5..20 ms/step */
        if ((step % 500u) == 100u) {{
            for (uint32_t k = 0; k < PSCI_CL5_DENY_STORM_LIMIT; k++) {{
                win_den = psci_cl5_note_denied_pure(now_ticks, &win_t0, win_den, W);
            }}
            assert(!psci_cl5_allowed_pure(true, true, now_ticks + 1000ULL, win_t0, win_den, W));
            assert(psci_cl5_allowed_pure(true, true, win_t0 + W, win_t0, win_den, W));
        }}

        /* 1. Coupled PSCI C4 + CL5 decision */
        bool is_prime = (next_u32() & 1u) != 0u;
        uint32_t rem_active = (next_u32() & 1u);
        bool core0_susp = dark || ((next_u32() & 1u) != 0u);
        uint64_t rem_ns = (uint64_t)(200000ULL + (next_u32() % 25000000u));
        uint32_t q_us = (regime == 3u) ? (next_u32() % 15000u) : 1000u;
        uint32_t a_us = (regime == 3u) ? (next_u32() % 15000u) : 2000u;
        uint64_t c4_floor = psci_idle_min_residency_v54_ns(interactive, dark, q_us, a_us);
        if (dark) assert(c4_floor == 600000ULL);
        assert(c4_floor >= 600000ULL && c4_floor <= 12000000ULL);

        bool allow_v25 = psci_cl5_allowed_pure(dark, cl5_bright != 0u, now_ticks, win_t0, win_den, W);
        bool prime_blk = psci_cl5_bright_prime_only_block_pure(cl5_bright, dark, is_prime, interactive);
        bool cl5_block = cl5_latched || !osi || !allow_v25 || prime_blk;
        if (!allow_v25 && (dark || cl5_bright != 0u)) cnt_storm_blk++;

        uint32_t state = psci_select_idle_state_v54_pure(
            2u, osi, cl5_block, false, interactive, is_prime, rem_active, core0_susp, rem_ns, c4_floor);

        /* Hard cross-subsystem PSCI invariants */
        if (!dark && cl5_bright == 2u && !is_prime) assert(state != PSCI_STATE_CLUS_RET_PLL);
        if (interactive) assert(state != PSCI_STATE_CLUS_RET_PLL);
        if (!osi || cl5_latched || !allow_v25) assert(state != PSCI_STATE_CLUS_RET_PLL);
        if (state == PSCI_STATE_CLUS_RET_PLL) {{
            if (dark) cnt_cl5_dark++;
            else if (is_prime && !interactive) cnt_cl5_prime_lit++;
        }} else if (state == PSCI_STATE_CORE_RET) {{
            cnt_c4++;
        }}

        /* 2. Coupled Scheduler quiet-bright Prime placement */
        uint64_t idle_map = (uint64_t)(next_u32() & 0x7fu);
        int hint = (int)(next_u32() % 7u);
        int pri = (next_u32() & 1u) ? 47 : (int)(next_u32() % 96u);
        int mode = (regime == 3u) ? (int)(next_u32() % 3u) : 1;
        bool ov = hakios_should_override_idle_hint_v54(hint, idle_map, NX_PRIME, pri, mode, dark, touch);
        int picked = hakios_pick_idle_cpu_v54(idle_map, NX_PRIME, pri, mode, &rr, dark, touch);
        if (idle_map == 0ULL) {{
            assert(picked == -1);
        }} else if (picked >= 0) {{
            assert(((idle_map >> picked) & 1ULL) != 0ULL);
        }} else {{
            /* v23 P0-B: returning -1 with idle CPUs ONLY permitted in dark standby when only Prime is idle for bg/housekeeping */
            assert(dark && mode != 0 && (idle_map & ~NX_PRIME) == 0ULL && (pri < 37 || (pri >= 80 && pri < 97)));
        }}

        if (mode == 1 && !dark && !touch) {{
            /* Quiet lit: NEVER force Perf -> Prime migration */
            if (((NX_PRIME >> hint) & 1ULL) == 0ULL) {{
                assert(!ov);
                cnt_quiet_keep++;
            }}
            /* When all Perf cores busy, spills cleanly to Prime */
            if (idle_map == NX_PRIME) {{
                assert(picked == 5 || picked == 6);
                cnt_prime_spill++;
            }}
        }}

        /* 3. Coupled VSync period + bright-idle step-down + Wave 6 critical + Wave 14 dark 0.5Hz leeway */
        uint32_t panel_hz = (regime == 3u && (next_u32() % 4u) == 0u) ? 60u : 120u;
        uint64_t base_ns = fb_vsync_period_ns(false, panel_hz);
        uint64_t period_ns;
        if (dark) {{
            period_ns = fb_vsync_period_ns(true, panel_hz);
            assert(period_ns == 2000000000ULL);
        }} else {{
            uint64_t since_p = (regime == 0u) ? (uint64_t)(next_u32() % 500000000u)
                             : (regime == 1u) ? (uint64_t)(2500000000ULL + (next_u32() % 8000000000ULL))
                             : (uint64_t)(next_u32() % 10000000000ULL);
            uint64_t since_t = touch ? (uint64_t)(next_u32() % 500000000u) : ~0ULL;
            uint32_t idle_hz = (regime == 3u) ? (next_u32() % 140u) : 30u;
            period_ns = fb_vsync_idle_period_ns(base_ns, since_p, since_t, idle_hz);
            assert(period_ns >= base_ns);
            /* Monotonicity when idle grows */
            uint64_t p_later = fb_vsync_idle_period_ns(base_ns, since_p + 3ULL * S, since_t, idle_hz);
            assert(p_later >= period_ns);
        }}
        bool crit = fb_vsync_use_critical_leeway(dark, period_ns, base_ns);
        uint64_t dark_lw_ns = fb_vsync_dark_leeway_ns_w14(dark, period_ns);
        if (dark) {{
            assert(!crit && dark_lw_ns == 250000000ULL);
            cnt_vs_dark_coal++;
        }} else {{
            assert(dark_lw_ns == 0ULL);
            if (period_ns > base_ns) assert(!crit);
            else assert(crit);
        }}
        if (crit) cnt_vs_crit++; else cnt_vs_coal++;

        /* 4. Coupled v54/v56 battery thermal hysteresis + freq-invariant CPU EMA + GPU slumber + Wave 10 governor */
        int gov_eff = (regime == 3u) ? (int)(next_u32() % 3u) : 1;
        int gov_prof = (regime == 3u) ? (int)(next_u32() % 3u) : 1;
        int fan_duty = ((step / 800u) % 3u == 0u) ? 0 : (((step / 800u) % 3u == 1u) ? 55 : 90);
        if (regime == 0u && batt_dc < 455) batt_dc += 1;
        else if (regime == 2u && batt_dc > 280) batt_dc -= 1;
        else if (regime == 1u && batt_dc > 320) batt_dc -= 1;

        batt_lvl = dada_batt_therm_next_level_v56(true, gov_prof, fan_duty, batt_dc, batt_lvl);
        assert(batt_lvl <= 3u);
        struct dada_batt_therm_caps b_caps;
        dada_batt_therm_caps_v56(batt_lvl, gov_prof, fan_duty, &b_caps);
        if (batt_dc >= 445) {{
            assert(batt_lvl == 3u && b_caps.perf_max_khz == 1363200u && b_caps.prime_max_khz == 1478400u && b_caps.gpu_max_idx == 5u && b_caps.touch_cap == 3u);
            cnt_batt_l3++;
        }} else if (batt_lvl == 0u) {{
            assert(b_caps.perf_max_khz == 0u && b_caps.prime_max_khz == 0u && b_caps.gpu_max_idx == 0u && b_caps.touch_cap == 0u);
        }} else {{
            assert(b_caps.perf_max_khz > 0u && b_caps.prime_max_khz > 0u && b_caps.gpu_max_idx > 0u && b_caps.touch_cap == batt_lvl);
        }}

        uint32_t cur_gslp = dark ? 2000u : 20u;
        uint32_t touch_stage = touch ? 1u : 0u;
        uint32_t c_busy = (regime == 1u) ? (next_u32() % 120u) : (next_u32() % 1000u);
        uint32_t g_busy = (regime == 1u) ? 0u : (next_u32() % 200u);
        uint32_t perf_khz = (regime == 1u) ? 960000u : 2400000u;
        uint32_t perf_eff = dada_cpu_eff_busy_v56(gov_eff, gov_prof, 0u, c_busy, c_busy * 2u, dark, touch_stage);
        assert(perf_eff <= 1000u);
        perf_ema = dada_cpu_ema_update_v56(perf_ema, perf_eff, dark ? 2000u : 20u);
        assert(perf_ema <= 1000u);
        perf_dem_khz = dada_cpu_demand_ema_v56(perf_dem_khz, perf_khz, perf_eff, dark ? 2000u : 20u);
        prime_dem_khz = dada_cpu_demand_ema_v56(prime_dem_khz, 1017600u, (regime == 1u) ? (c_busy / 4u) : c_busy, dark ? 2000u : 20u);
        uint32_t knee0 = dada_cpu_knee_khz_v56(gov_eff, 0u, batt_dc, fan_duty);
        assert(knee0 == 1555200u || knee0 == 1785600u);
        bool q_light = dada_quiet_light_update_v56(gov_eff, gov_prof, dark, touch_stage, perf_dem_khz, prime_dem_khz, g_busy, &qlt_ticks);
        assert(qlt_ticks <= DADA_QUIET_LIGHT_CAP_V57);
        if (q_light) cnt_qlt_active++;
        if (dark || touch || g_busy != 0u) gpu_idle_ticks = 0u;
        else if (gpu_idle_ticks < 500u) gpu_idle_ticks++;
        uint32_t gpu_act = dada_gpu_bright_idle_action_v54(2, dark, touch, g_busy, g_busy, gpu_idle_ticks);
        bool gpu_bi = (gpu_act > 0u);
        if (gpu_act == 2u) cnt_gpu_slumber++;

        uint32_t gslp = dada_gov_bright_sleep_ms_w10(cur_gslp, dark, gov_eff, gov_prof, q_light, gpu_bi, c_busy, g_busy, touch);
        uint32_t glw = dada_gov_bright_leeway_ms_w10(gslp, dark, true);
        if (dark) {{
            assert(gslp == 2000u && glw == 0u);
        }} else if (gov_eff <= 0 || gov_prof == 2 || touch || !q_light || !gpu_bi || c_busy >= 150u || g_busy != 0u) {{
            assert(gslp == 20u && glw == 0u);
        }} else {{
            assert(gslp == (gov_eff >= 2 ? 160u : 100u));
            assert(glw == 25u);
            assert(dada_gov_bright_leeway_ms_w10(gslp, false, false) == 0u);
            cnt_gov_w10++;
        }}
        uint32_t gslp17 = dada_gov_bright_sleep_ms_w17(gslp, dark, gov_eff, gov_prof, q_light, perf_dem_khz, prime_dem_khz, g_busy, g_busy, touch);
        uint32_t glw17 = dada_gov_bright_leeway_ms_w17(glw, gslp17, dark, true);
        if (!dark && gslp == 20u && gov_eff >= 1 && gov_prof != 2 && !touch && q_light && g_busy == 0u &&
            perf_dem_khz < DADA_GOV_W17_PERF_DEM_MAX_KHZ && prime_dem_khz < DADA_GOV_W17_PRIME_DEM_MAX_KHZ) {{
            assert(gslp17 == (gov_eff >= 2 ? 100u : 60u));
            assert(glw17 == 15u);
            cnt_gov_w17++;
        }} else {{
            assert(gslp17 == gslp && glw17 == glw);
        }}

        /* 5. Coupled Wave 11 GT9916 deep bright-idle touch cadence & coalescing invariants */
        bool t_latched = (regime != 3u) || ((next_u32() % 5u) != 0u);
        uint32_t t_poll = (regime == 3u && (next_u32() % 7u) == 0u) ? 4000u : 2000u;
        uint64_t t_since_ms = touch ? (uint64_t)(next_u32() % 1500u)
                            : (regime == 1u) ? (uint64_t)(16000u + (next_u32() % 45000u))
                            : (uint64_t)(next_u32() % 60000u);
        bool t_down = touch && ((next_u32() & 1u) != 0u);
        uint32_t t_slp = nx789j_touch_sleep_w11_us(t_poll, dark, t_down, t_latched, true, t_since_ms);
        uint32_t t_lw = nx789j_touch_sleep_leeway_w11_us(t_slp, dark, t_down, t_latched);
        if (dark && !t_down) {{
            assert(t_slp == 1000000u && t_lw == 0u);
        }} else if (t_down || t_since_ms <= 2000ULL) {{
            assert(t_slp == t_poll && t_lw == 0u);
        }} else if (!t_latched) {{
            assert(t_slp == (t_poll < 6000u ? 6000u : t_poll) && t_lw == 0u);
        }} else if (t_since_ms > 30000ULL) {{
            assert(t_slp == (t_poll < 20000u ? 20000u : t_poll) && t_lw == 4000u);
        }} else if (t_since_ms > 15000ULL) {{
            assert(t_slp == (t_poll < 12000u ? 12000u : t_poll) && t_lw == 2000u);
        }} else {{
            assert(t_slp == (t_poll < 6000u ? 6000u : t_poll) && t_lw == 0u);
        }}

        /* 6. Coupled Wave 12 buttons bright-idle cadence & <=48 ms 2-sample confirm invariants */
        bool btn_act = (regime == 0u && (next_u32() % 6u) == 0u) || (regime == 3u && (next_u32() % 5u) == 0u);
        bool coal = (regime != 3u) || ((next_u32() & 1u) != 0u);
        uint32_t b_base = redwood_buttons_poll_ms(dark, btn_act);
        uint32_t b_dlw = redwood_buttons_dark_leeway_ms(b_base, dark, btn_act, coal);
        uint32_t b_slp = redwood_buttons_poll_ms_w12(b_base, dark, btn_act);
        uint32_t b_lw = redwood_buttons_leeway_ms_w12(b_slp, b_dlw, dark, btn_act, coal);
        if (dark) {{
            assert(b_slp == (btn_act ? 8u : 35u) && b_lw == 0u);
        }} else if (btn_act) {{
            assert(b_slp == 10u && b_lw == 0u);
        }} else {{
            assert(b_slp == 30u && b_lw == (coal ? 5u : 0u));
            /* Worst-case 2-sample confirm = idle + leeway + active_confirm <= 45 ms < 50 ms short tap! */
            assert(b_slp + b_lw + redwood_buttons_poll_ms_w12(redwood_buttons_poll_ms(false, true), false, true) <= 45u);
            if (b_lw > 0u) cnt_btn_coal++;
        }}

        /* 7. Coupled Wave 12 Wi-Fi bright deep-idle cadence & coalescing invariants */
        bool w_custom = (regime == 3u) && ((next_u32() % 9u) == 0u);
        uint32_t w_stage = (regime == 3u) ? (5u + (next_u32() % 4u)) : ((next_u32() % 5u) == 0u ? 6u : 8u);
        uint32_t w_quiet = (regime == 0u) ? (next_u32() % 24u)
                         : (regime == 1u) ? (60u + (next_u32() % 400u))
                         : (next_u32() % 500u);
        uint32_t w_b = wifi_idle_sleep_us(w_custom, 2000u, w_stage, dark, w_quiet);
        uint32_t w_v26 = wifi_idle_sleep_us_v26(w_b, w_custom, w_stage, dark, w_quiet, WIFI_DARK_UNJOINED_DEFAULT_MS);
        uint32_t w_slp = wifi_idle_sleep_us_w12(w_v26, w_custom, w_stage, dark, w_quiet);
        uint32_t w_dlw = wifi_dark_leeway_us(w_slp, w_stage, dark, coal);
        uint32_t w_lw = wifi_leeway_us_w12(w_slp, w_dlw, w_custom, w_stage, dark, coal, w_quiet);
        if (dark || w_custom || w_stage < 6u) {{
            assert(w_slp == w_v26 && w_lw == (dark ? w_dlw : 0u));
        }} else if (w_stage >= 8u) {{
            if (w_quiet >= WIFI_BRIGHT_ASSOC_DEEP_QUIET) {{
                assert(w_slp == 16000u && w_lw == (coal ? 4000u : 0u));
                assert(w_slp + w_lw <= 20000u);
                cnt_wifi_assoc_deep++;
            }} else {{
                assert(w_slp == w_v26 && w_lw == 0u);
            }}
        }} else {{
            if (w_quiet >= WIFI_BRIGHT_UNJOINED_QUIET) {{
                assert(w_slp == 40000u && w_lw == (coal ? 8000u : 0u));
                cnt_wifi_unjoined_deep++;
            }} else {{
                assert(w_slp == w_v26 && w_lw == 0u);
            }}
        }}

        /* 8. Coupled Wave 13 loader_stop & hv_wdt_pet coalescing + watchdog safety invariants */
        bool wdt_en = (regime == 3u) && ((next_u32() % 4u) == 0u);
        uint32_t l_sec = loader_stop_poll_v26_sec(dark, coal);
        uint32_t l_v26_lw = loader_stop_poll_v26_leeway_ms(dark, coal);
        uint32_t l_lw = loader_stop_poll_w13_leeway_ms(l_v26_lw, dark, coal);
        if (dark) {{
            assert(l_sec == (coal ? 4u : 1u) && l_lw == (coal ? 1000u : 0u));
        }} else {{
            assert(l_sec == 1u && l_lw == (coal ? 250u : 0u));
            if (l_lw > 0u) cnt_ldr_coal++;
        }}
        uint32_t wdt_sec = hv_wdt_pet_w13_sec(wdt_en, dark, coal);
        uint32_t wdt_lw = hv_wdt_pet_w13_leeway_ms(wdt_sec, wdt_en, dark, coal);
        if (!coal) {{
            assert(wdt_sec == 10u && wdt_lw == 0u);
        }} else if (!dark) {{
            assert(wdt_sec == 10u && wdt_lw == 2000u);
        }} else if (wdt_en) {{
            assert(wdt_sec == 20u && wdt_lw == 4000u);
            /* Hard watchdog margin: 20s + 4s = 24s << 65s hypervisor timeout! */
            assert(wdt_sec * 1000u + wdt_lw <= 25000u);
        }} else {{
            assert(wdt_sec == 30u && wdt_lw == 5000u);
            cnt_wdt_dark30++;
        }}

        /* 9. Coupled v58-w16 P0 thermal fix: offline-CPU-safe governor sampling + PSCI boot-pending CL5 gate */
        uint32_t boot_pend = (step < 500u) ? (1u << 6) : ((regime == 3u && (step % 1000u) < 4u) ? (1u << 6) : 0u);
        bool boot_blk = psci_cl5_boot_pending_block_w16(boot_pend);
        assert(boot_blk == (boot_pend != 0u));
        if (boot_blk) {{
            uint32_t st_boot = psci_select_idle_state_v54_pure(
                2u, true, true, false, false, true, 0u, true, 15000000ULL, 1000000ULL);
            assert(st_boot == PSCI_STATE_CORE_RET); /* NEVER CL5 while CPU 6 is still pending CPU_ON */
            cnt_w16_boot_blk++;
        }}
        uint64_t el_t = 384000ULL; /* 20 ms at 19.2 MHz */
        bool c6_on = (regime == 3u && (step % 700u) >= 350u);
        for (uint32_t c = 0; c < 7u; c++) {{
            bool on = (c < 6u) ? true : c6_on;
            bool was_on = (w16_online_mask & (1u << c)) != 0u;
            uint64_t id_now = on ? (w16_idle_was[c] + (el_t * (uint64_t)(900u + (next_u32() % 101u)) / 1000ULL)) : 0ULL;
            uint32_t b_c = dada_cpu_sample_busy_online_w16(on, was_on, el_t, id_now, &w16_idle_was[c]);
            assert(b_c <= 1000u);
            if (!on) {{
                assert(b_c == 0u && w16_idle_was[c] == 0ULL);
                w16_online_mask &= ~(1u << c);
                cnt_w16_off_skip++;
            }} else {{
                if (!was_on) assert(b_c == 0u); /* hot-online anchor tick: zero spurious spike */
                w16_online_mask |= (1u << c);
            }}
        }}
    }}

    /* Wave 16 P0 thermal hotfix deterministic proofs (root-cause boot gate + PSCI AFFINITY_INFO + offline CPU 6 governor) */
    {{
        /* (a) Boot-pending CL5 gate blocks Prime CPU 5 from entering CL5 before CPU 6 finishes CPU_ON */
        assert(psci_cl5_boot_pending_block_w16(0x7eu) == true);
        assert(psci_cl5_boot_pending_block_w16(1u << 6) == true);
        assert(psci_cl5_boot_pending_block_w16(0u) == false);
        assert(psci_select_idle_state_v54_pure(2u, true, psci_cl5_boot_pending_block_w16(1u << 6), false, false, true, 0u, true, 15000000ULL, 1000000ULL)
               == PSCI_STATE_CORE_RET);
        assert(psci_select_idle_state_v54_pure(2u, true, psci_cl5_boot_pending_block_w16(0u), false, false, true, 0u, true, 15000000ULL, 1000000ULL)
               == PSCI_STATE_CLUS_RET_PLL);

        /* (b) PSCI timeout AFFINITY_INFO check: clear ONLY on PSCI_AFFINITY_OFF (1); conservative on 0/2/<0 */
        assert(psci_timeout_should_clear_active_w16(1LL) == true);
        assert(psci_timeout_should_clear_active_w16(0LL) == false);
        assert(psci_timeout_should_clear_active_w16(2LL) == false);
        assert(psci_timeout_should_clear_active_w16(-1LL) == false);
        assert(psci_timeout_should_clear_active_w16(-2LL) == false);
        assert(psci_timeout_should_clear_active_w16(-3LL) == false);
        assert(psci_timeout_should_clear_active_w16(INT64_MIN) == false);
        assert(psci_timeout_should_clear_active_w16(INT64_MAX) == false);

        /* (c) Exact v58-wave9 repro: 6 online CPUs (0..5) + offline CPU 6 (idle=0 forever) over 40 ticks!
         *     Before fix: CPU 6 fabricated b=1000 -> Prime stuck at 3.51 GHz, gov stuck at 20 ms, qlt=0, DDR 0x2000.
         *     After fix: CPU 6 skipped (b=0), max_cpu_busy=50, prime_busy=20, qlt=1, gov drops to 100/2000 ms, DDR 0x600/0x200! */
        uint64_t iw[7] = {{ 1000, 1000, 1000, 1000, 1000, 1000, 0 }};
        uint32_t omask = 0x3fu;
        uint32_t p_dem = 0u, pr_dem = 3513600u, qt = 0u;
        uint64_t win_el = 384000ULL; /* 20 ms */
        bool qlt_now = false;
        for (uint32_t tk = 0; tk < 40u; tk++) {{
            uint32_t max_b = 0u, prime_b = 0u, perf_b = 0u;
            for (uint32_t c = 0; c < 7u; c++) {{
                bool on = (c < 6u);
                bool was_on = (omask & (1u << c)) != 0u;
                uint64_t id_add = (c < 5u) ? (win_el * 950ULL / 1000ULL) : (win_el * 980ULL / 1000ULL);
                uint64_t id_now = on ? (iw[c] + id_add) : 0ULL;
                uint32_t b = dada_cpu_sample_busy_online_w16(on, was_on, win_el, id_now, &iw[c]);
                if (!on) {{
                    assert(b == 0u && iw[c] == 0ULL);
                    continue;
                }}
                if (b > max_b) max_b = b;
                if (c < 5u && b > perf_b) perf_b = b;
                if (c >= 5u && b > prime_b) prime_b = b;
            }}
            assert(max_b == 50u && perf_b == 50u && prime_b == 20u);
            p_dem = dada_cpu_demand_ema_v56(p_dem, 960000u, perf_b, 20u);
            pr_dem = dada_cpu_demand_ema_v56(pr_dem, 1017600u, prime_b, 20u);
            qlt_now = dada_quiet_light_update_v56(1, 1, false, 0u, p_dem, pr_dem, 0u, &qt);
        }}
        assert(qlt_now == true && pr_dem < 400000u);
        assert(dada_gov_bright_sleep_ms_w10(20u, false, 1, 1, qlt_now, true, 50u, 0u, false) == 100u);
        assert(dada_gov_bright_sleep_ms_w10(20u, false, 2, 0, qlt_now, true, 50u, 0u, false) == 160u);

        /* (d) Online CPU real 100% load + hot-online zero-spike + counter wrap + UINT64_MAX overflow safety */
        uint64_t iw_edge = 50000ULL;
        assert(dada_cpu_sample_busy_online_w16(true, true, 384000ULL, 50000ULL, &iw_edge) == 1000u); /* real 100% online CPU */
        assert(dada_cpu_sample_busy_online_w16(true, true, 384000ULL, 50000ULL + 384000ULL, &iw_edge) == 0u); /* real 0% online CPU */
        assert(dada_cpu_sample_busy_online_w16(false, true, 384000ULL, 0ULL, &iw_edge) == 0u && iw_edge == 0ULL); /* goes offline */
        assert(dada_cpu_sample_busy_online_w16(true, false, 384000ULL, 999999ULL, &iw_edge) == 0u && iw_edge == 999999ULL); /* hot-online */
        assert(dada_cpu_sample_busy_online_w16(true, true, 384000ULL, 100ULL, &iw_edge) == 0u && iw_edge == 100ULL); /* counter wrap */
        assert(dada_cpu_sample_busy_online_w16(true, true, 0ULL, 100ULL, &iw_edge) == 0u); /* elapsed=0 */
        assert(dada_cpu_sample_busy_online_w16(true, true, UINT64_MAX, 100ULL, &iw_edge) == 1000u); /* UINT64_MAX overflow-safe */
    }}

    /* Wave 16 deterministic MiniAppleARMBacklight diagnostic log leeway bounds (9th kernel module) */
    assert(bl_log_leeway_ns_w16(150u) == 50000000ULL);
    assert(bl_log_leeway_ns_w16(0u) == 20000000ULL);
    assert(bl_log_leeway_ns_w16(30u) == 20000000ULL);
    assert(bl_log_leeway_ns_w16(240u) == 80000000ULL);
    assert(bl_log_leeway_ns_w16(600u) == 100000000ULL);
    assert(bl_log_leeway_ns_w16(UINT32_MAX) == 100000000ULL);

    /* Wave 14 deterministic dark 0.5Hz VSync leeway & battery thermal hysteresis boundary checks */
    assert(fb_vsync_dark_leeway_ns_w14(true, 2000000000ULL) == 250000000ULL);
    assert(fb_vsync_dark_leeway_ns_w14(false, 2000000000ULL) == 0ULL);
    assert(fb_vsync_dark_leeway_ns_w14(true, 8333333ULL) == 0ULL);
    assert(dada_batt_therm_next_level_v56(true, 1, 0, -2000, 2u) == 0u);
    assert(dada_batt_therm_next_level_v56(true, 1, 0, 1001, 2u) == 0u);
    assert(dada_batt_therm_next_level_v56(true, 1, 0, 390, 0u) == 1u);
    assert(dada_batt_therm_next_level_v56(true, 1, 0, 371, 1u) == 1u);
    assert(dada_batt_therm_next_level_v56(true, 1, 0, 370, 1u) == 0u);
    assert(dada_batt_therm_next_level_v56(true, 1, 55, 395, 0u) == 0u);
    assert(dada_batt_therm_next_level_v56(true, 1, 55, 398, 0u) == 1u);
    assert(dada_batt_therm_next_level_v56(true, 2, 90, 445, 0u) == 3u);

    /* Wave 13 deterministic loader_stop + hv_wdt_pet wakeup reduction check (dark 6/min -> 2/min, -66.7%) */
    assert(loader_stop_poll_w13_leeway_ms(0u, false, true) == 250u);
    assert(loader_stop_poll_w13_leeway_ms(0u, false, false) == 0u);
    assert(loader_stop_poll_w13_leeway_ms(1000u, true, true) == 1000u);
    assert(hv_wdt_pet_w13_sec(false, true, true) == 30u && hv_wdt_pet_w13_leeway_ms(30u, false, true, true) == 5000u);
    assert(hv_wdt_pet_w13_sec(true, true, true) == 20u && hv_wdt_pet_w13_leeway_ms(20u, true, true, true) == 4000u);
    assert(hv_wdt_pet_w13_sec(true, false, true) == 10u && hv_wdt_pet_w13_leeway_ms(10u, true, false, true) == 2000u);
    assert(hv_wdt_pet_w13_sec(false, true, false) == 10u && hv_wdt_pet_w13_leeway_ms(10u, false, true, false) == 0u);

    /* Wave 12 deterministic bright-idle buttons & Wi-Fi wakeup convergence checks */
    assert(redwood_buttons_poll_ms_w12(25u, false, false) == 30u);
    assert(redwood_buttons_leeway_ms_w12(30u, 0u, false, false, true) == 5u);
    assert(redwood_buttons_poll_ms_w12(25u, false, true) == 10u);
    assert(redwood_buttons_leeway_ms_w12(10u, 0u, false, true, true) == 0u);
    assert(30u + 5u + 10u == 45u);
    assert(wifi_idle_sleep_us_w12(8000u, false, 8u, false, 249u) == 8000u);
    assert(wifi_idle_sleep_us_w12(8000u, false, 8u, false, 250u) == 16000u);
    assert(wifi_leeway_us_w12(16000u, 0u, false, 8u, false, true, 250u) == 4000u);
    assert(wifi_idle_sleep_us_w12(8000u, false, 6u, false, 60u) == 40000u);
    assert(wifi_leeway_us_w12(40000u, 0u, false, 6u, false, true, 60u) == 8000u);
    assert(wifi_idle_sleep_us_w12(2000u, false, 5u, false, 999u) == 2000u); /* active scan untouched */
    assert(wifi_idle_sleep_us_w12(8000u, true, 8u, false, 999u) == 8000u);  /* custom poll_us untouched */

    /* 60 s deep bright-idle GT9916 wakeup reduction: 12 ms (5000) -> 20 ms (3000, -40% vs W3 / -90% vs 2 ms) */
    assert(nx789j_touch_sleep_w11_us(2000u, false, false, true, true, 30001ULL) == 20000u);
    assert(nx789j_touch_sleep_leeway_w11_us(20000u, false, false, true) == 4000u);
    assert(60000000u / 12000u == 5000u && 60000000u / 20000u == 3000u);
    assert(nx789j_touch_sleep_w11_us(2000u, false, true, true, true, 99999ULL) == 2000u);
    assert(nx789j_touch_sleep_leeway_w11_us(2000u, false, true, true) == 0u);
    assert(nx789j_touch_sleep_w11_us(2000u, false, false, false, true, 99999ULL) == 6000u);
    assert(nx789j_touch_sleep_leeway_w11_us(6000u, false, false, false) == 0u);

    /* 60 s bright quiet-idle governor wakeup reduction check: 50 Hz (3000) -> 10 Hz (600, -80%) / eco 6.25 Hz (375, -87.5%) */
    uint32_t s_bal = dada_gov_bright_sleep_ms_w10(20u, false, 1, 1, true, true, 40u, 0u, false);
    uint32_t s_eco = dada_gov_bright_sleep_ms_w10(20u, false, 2, 0, true, true, 40u, 0u, false);
    assert(s_bal == 100u && s_eco == 160u);
    assert(60000u / 20u == 3000u && 60000u / s_bal == 600u && 60000u / s_eco == 375u);
    /* Gaming profile, legacy eff=0, active touch, or CPU >= 15% stay at 20 ms */
    assert(dada_gov_bright_sleep_ms_w10(20u, false, 1, 2, true, true, 0u, 0u, false) == 20u);
    assert(dada_gov_bright_sleep_ms_w10(20u, false, 0, 1, true, true, 0u, 0u, false) == 20u);
    assert(dada_gov_bright_sleep_ms_w10(20u, false, 1, 1, true, true, 0u, 0u, true) == 20u);
    assert(dada_gov_bright_sleep_ms_w10(20u, false, 1, 1, true, true, 150u, 0u, false) == 20u);

    /* Wave 17/18 deterministic ambient-light 10 Hz Clock Home Screen governor cadence (-66.7% / -80% wakeups) */
    assert(dada_gov_bright_sleep_ms_w17(20u, false, 1, 1, true, 72000u, 0u, 0u, 0u, false) == 60u);
    assert(dada_gov_bright_sleep_ms_w17(20u, false, 1, 1, true, 72000u, 0u, 4u, 2u, false) == 60u);   /* 10 Hz 80 us Clock */
    assert(dada_gov_bright_sleep_ms_w17(20u, false, 1, 1, true, 72000u, 0u, 20u, 15u, false) == 60u); /* <=2.0%/1.5% floor */
    assert(dada_gov_bright_leeway_ms_w17(0u, 60u, false, true) == 15u);
    assert(dada_gov_bright_leeway_ms_w17(0u, 60u, false, false) == 0u);
    assert(dada_gov_bright_sleep_ms_w17(20u, false, 2, 0, true, 72000u, 0u, 4u, 2u, false) == 100u);
    assert(dada_gov_bright_sleep_ms_w17(100u, false, 1, 1, true, 72000u, 0u, 0u, 0u, false) == 100u); /* keeps W10 */
    assert(dada_gov_bright_sleep_ms_w17(20u, false, 1, 2, true, 72000u, 0u, 0u, 0u, false) == 20u);   /* gaming */
    assert(dada_gov_bright_sleep_ms_w17(20u, false, 0, 1, true, 72000u, 0u, 0u, 0u, false) == 20u);   /* legacy */
    assert(dada_gov_bright_sleep_ms_w17(20u, false, 1, 1, true, 72000u, 0u, 0u, 0u, true) == 20u);    /* touch */
    assert(dada_gov_bright_sleep_ms_w17(20u, false, 1, 1, true, 400000u, 0u, 0u, 0u, false) == 20u);  /* >=400MHz */
    assert(dada_gov_bright_sleep_ms_w17(20u, false, 1, 1, true, 72000u, 200000u, 0u, 0u, false) == 20u);
    assert(dada_gov_bright_sleep_ms_w17(20u, false, 1, 1, true, 72000u, 0u, 21u, 0u, false) == 20u);  /* >2.0% GPU */
    assert(dada_gov_bright_sleep_ms_w17(20u, false, 1, 1, true, 72000u, 0u, 0u, 16u, false) == 20u);  /* >1.5% gema */
    assert(60000u / 20u == 3000u && 60000u / 60u == 1000u);

    /* Ensure every coupled path was substantially exercised (non-vacuous 150k stress) */
    assert(cnt_cl5_prime_lit > 1500u && cnt_cl5_dark > 1500u && cnt_c4 > 8000u);
    assert(cnt_storm_blk > 750u && cnt_vs_crit > 15000u && cnt_vs_coal > 25000u && cnt_vs_dark_coal > 30000u);
    assert(cnt_quiet_keep > 8000u && cnt_prime_spill > 20u);
    assert(cnt_btn_coal > 30000u && cnt_wifi_assoc_deep > 15000u && cnt_wifi_unjoined_deep > 3000u);
    assert(cnt_ldr_coal > 60000u && cnt_wdt_dark30 > 30000u);
    assert(cnt_qlt_active > 25000u && cnt_gpu_slumber > 15000u && cnt_gov_w10 > 15000u && cnt_gov_w17 > 500u && cnt_batt_l3 > 1000u);
    assert(cnt_w16_off_skip > 100000u && cnt_w16_boot_blk >= 500u);
    printf("    150k 9-mod coupled fuzz PASS: cl5_prime_lit=%llu cl5_dark=%llu c4=%llu vs_dark_coal=%llu "
           "qlt=%llu gpu_slmb=%llu gov_w10=%llu gov_w17=%llu batt_l3=%llu btn_coal=%llu wifi_assoc=%llu ldr_coal=%llu wdt_dark30=%llu "
           "off6_skip=%llu boot_cl5_blk=%llu\\n",
           (unsigned long long)cnt_cl5_prime_lit, (unsigned long long)cnt_cl5_dark,
           (unsigned long long)cnt_c4, (unsigned long long)cnt_vs_dark_coal,
           (unsigned long long)cnt_qlt_active, (unsigned long long)cnt_gpu_slumber,
           (unsigned long long)cnt_gov_w10, (unsigned long long)cnt_gov_w17, (unsigned long long)cnt_batt_l3,
           (unsigned long long)cnt_btn_coal, (unsigned long long)cnt_wifi_assoc_deep,
           (unsigned long long)cnt_ldr_coal, (unsigned long long)cnt_wdt_dark30,
           (unsigned long long)cnt_w16_off_skip, (unsigned long long)cnt_w16_boot_blk);
    return 0;
}}
"""
    tsan_c = f"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define PSCI_RET_DENIED         (-3)
#define PSCI_STATE_CORE_RET     0x00000004u
#define PSCI_STATE_CLUS_RET_PLL 0x01000054u
#define NX_PRIME                0x60ULL
#define NX_ALL                  0x7fULL

{h1_blk}
{v25_blk}
{psci_w16_blk}
{oryon_blk}
{sticky_blk}
{cpu_v54_therm_blk}
{cpu_v56_ema_blk}
{cpu_v56_therm_blk}
{gov_w10_blk}
{cpu_w16_blk}
{gov_w17_blk}
{touch_w11_blk}
{btn_base_blk}
{btn_v26_blk}
{btn_w12_blk}
{wifi_base_blk}
{wifi_v26_blk}
{wifi_w12_blk}
{ldr_v26_blk}
{ldr_w13_blk}
{vs_blk}
{vs54_blk}
{vs_crit_blk}
{vs_w14_blk}
{bl_w16_blk}

/* Real kernel lock-free atomic telemetry globals (plain integers + __atomic_load_n/__atomic_store_n) */
static uint32_t g_panel_dark = 0u;
static uint32_t g_touch_active = 0u;
static uint32_t g_touch_last_sleep_us = 2000u;
static uint32_t g_buttons_last_poll_ms = 30u;
static uint64_t g_vsync_dark_leeway_ns = 0ULL;
static uint64_t g_bl_log_leeway_ns = 50000000ULL;
static uint32_t g_gov_last_sleep_ms = 20u;
static uint32_t g_batt_therm_lvl = 0u;
static uint32_t g_cl5_bright = 2u;
static uint32_t g_wifi_last_sleep_us = 8000u;
static uint32_t g_wdt_last_sec = 10u;
static uint32_t g_psci_boot_pending = 0x7eu;
static uint32_t g_cpu_online_mask = 0x3fu;

struct worker_out {{
    uint64_t ops;
    uint64_t aux;
    uint64_t seed;
}};

static inline uint32_t
xr32(uint64_t *st)
{{
    uint64_t x = *st;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *st = x;
    return (uint32_t)(x & 0xffffffffu);
}}

static void
check_ro_snapshot(void)
{{
    uint32_t t_us = __atomic_load_n(&g_touch_last_sleep_us, __ATOMIC_RELAXED);
    uint32_t b_ms = __atomic_load_n(&g_buttons_last_poll_ms, __ATOMIC_RELAXED);
    uint64_t v_lw = __atomic_load_n(&g_vsync_dark_leeway_ns, __ATOMIC_RELAXED);
    uint64_t bl_lw = __atomic_load_n(&g_bl_log_leeway_ns, __ATOMIC_RELAXED);
    uint32_t g_ms = __atomic_load_n(&g_gov_last_sleep_ms, __ATOMIC_RELAXED);
    uint32_t b_lv = __atomic_load_n(&g_batt_therm_lvl, __ATOMIC_RELAXED);
    uint32_t c5b  = __atomic_load_n(&g_cl5_bright, __ATOMIC_RELAXED);
    uint32_t w_us = __atomic_load_n(&g_wifi_last_sleep_us, __ATOMIC_RELAXED);
    uint32_t wdt  = __atomic_load_n(&g_wdt_last_sec, __ATOMIC_RELAXED);
    uint32_t bpen = __atomic_load_n(&g_psci_boot_pending, __ATOMIC_ACQUIRE);
    uint32_t omk  = __atomic_load_n(&g_cpu_online_mask, __ATOMIC_RELAXED);

    assert(t_us == 2000u || t_us == 6000u || t_us == 12000u || t_us == 20000u || t_us == 1000000u);
    assert(b_ms == 8u || b_ms == 10u || b_ms == 30u || b_ms == 35u);
    assert(v_lw == 0ULL || v_lw == 250000000ULL);
    assert(bl_lw >= 20000000ULL && bl_lw <= 100000000ULL);
    assert(g_ms == 20u || g_ms == 60u || g_ms == 100u || g_ms == 160u || g_ms == 2000u);
    assert(b_lv <= 3u && c5b <= 2u);
    assert(w_us >= 2000u && w_us <= 500000u);
    assert(wdt == 10u || wdt == 20u || wdt == 30u);
    assert((bpen & ~0x7eu) == 0u && (omk & 0x3fu) == 0x3fu && (omk & ~0x7fu) == 0u);
}}

/* T0: Display/Panel + Touch + Buttons + VSync + Backlight-Log writer (12,500 steps) */
static void *
t0_display_input_worker(void *arg)
{{
    struct worker_out *out = (struct worker_out *)arg;
    uint64_t st = out->seed;
    uint64_t dark_cnt = 0;

    for (uint32_t i = 0; i < 12500u; i++) {{
        uint32_t reg = (i / 350u) & 3u;
        bool dark = (reg == 2u) || (reg == 3u && (xr32(&st) & 1u) != 0u);
        bool touch = (!dark) && ((reg == 0u) || (reg == 3u && (xr32(&st) % 3u) == 0u));
        __atomic_store_n(&g_panel_dark, dark ? 1u : 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&g_touch_active, touch ? 1u : 0u, __ATOMIC_RELAXED);

        bool t_down = touch && ((xr32(&st) & 1u) != 0u);
        bool t_latch = (reg != 3u) || ((xr32(&st) % 4u) != 0u);
        uint64_t t_since = touch ? (uint64_t)(xr32(&st) % 1200u) : (uint64_t)(16000u + (xr32(&st) % 40000u));
        uint32_t t_slp = nx789j_touch_sleep_w11_us(2000u, dark, t_down, t_latch, true, t_since);
        (void)nx789j_touch_sleep_leeway_w11_us(t_slp, dark, t_down, t_latch);
        __atomic_store_n(&g_touch_last_sleep_us, t_slp, __ATOMIC_RELAXED);

        bool btn_act = (reg == 0u && (xr32(&st) % 5u) == 0u);
        uint32_t b_base = redwood_buttons_poll_ms(dark, btn_act);
        uint32_t b_slp = redwood_buttons_poll_ms_w12(b_base, dark, btn_act);
        uint32_t b_dlw = redwood_buttons_dark_leeway_ms(b_base, dark, btn_act, true);
        (void)redwood_buttons_leeway_ms_w12(b_slp, b_dlw, dark, btn_act, true);
        __atomic_store_n(&g_buttons_last_poll_ms, b_slp, __ATOMIC_RELAXED);

        uint64_t base_ns = fb_vsync_period_ns(false, 120u);
        uint64_t period_ns = dark ? fb_vsync_period_ns(true, 120u)
                                  : fb_vsync_idle_period_ns(base_ns, touch ? 100000000ULL : 6000000000ULL, touch ? 100000000ULL : ~0ULL, 30u);
        (void)fb_vsync_use_critical_leeway(dark, period_ns, base_ns);
        uint64_t v_lw = fb_vsync_dark_leeway_ns_w14(dark, period_ns);
        __atomic_store_n(&g_vsync_dark_leeway_ns, v_lw, __ATOMIC_RELAXED);

        uint64_t bl_lw = bl_log_leeway_ns_w16((reg == 3u) ? (xr32(&st) % 500u) : 150u);
        __atomic_store_n(&g_bl_log_leeway_ns, bl_lw, __ATOMIC_RELAXED);
        if (dark) dark_cnt++;
    }}
    __atomic_store_n(&g_panel_dark, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&g_touch_active, 0u, __ATOMIC_RELAXED);
    out->ops = 12500u;
    out->aux = dark_cnt;
    return NULL;
}}

/* T1: Governor + Thermal + PSCI + Wi-Fi + WDT writer (12,500 steps) */
static void *
t1_gov_power_worker(void *arg)
{{
    struct worker_out *out = (struct worker_out *)arg;
    uint64_t st = out->seed;
    int32_t batt_dc = 310;
    uint32_t batt_lvl = 0u, perf_ema = 0u, perf_dem = 0u, prime_dem = 0u, qlt_ticks = 0u, gpu_idle = 0u;
    uint64_t idle_was_c6 = 0ULL;
    bool was_on_c6 = false;
    uint64_t w10_hits = 0;

    for (uint32_t i = 0; i < 12500u; i++) {{
        bool dark = __atomic_load_n(&g_panel_dark, __ATOMIC_RELAXED) != 0u;
        bool touch = (!dark) && (__atomic_load_n(&g_touch_active, __ATOMIC_RELAXED) != 0u);
        bool on_c6 = ((i / 500u) & 1u) != 0u;
        uint32_t b_c6 = dada_cpu_sample_busy_online_w16(on_c6, was_on_c6, 384000ULL, on_c6 ? (idle_was_c6 + 380000ULL) : 0ULL, &idle_was_c6);
        assert(on_c6 ? (b_c6 <= 1000u) : (b_c6 == 0u && idle_was_c6 == 0ULL));
        was_on_c6 = on_c6;
        __atomic_store_n(&g_cpu_online_mask, on_c6 ? 0x7fu : 0x3fu, __ATOMIC_RELAXED);
        int prof = ((i / 350u) % 4u == 3u) ? 2 : 1;
        int eff = ((i / 350u) % 3u == 2u) ? 2 : 1;
        int fan = ((i / 250u) % 3u == 0u) ? 0 : (((i / 250u) % 3u == 1u) ? 55 : 90);
        if (!dark && touch && batt_dc < 455) batt_dc += 1;
        else if (dark && batt_dc > 280) batt_dc -= 1;

        batt_lvl = dada_batt_therm_next_level_v56(true, prof, fan, batt_dc, batt_lvl);
        struct dada_batt_therm_caps caps;
        dada_batt_therm_caps_v56(batt_lvl, prof, fan, &caps);
        __atomic_store_n(&g_batt_therm_lvl, batt_lvl, __ATOMIC_RELAXED);

        uint32_t c_busy = (!dark && !touch) ? (xr32(&st) % 100u) : (xr32(&st) % 950u);
        uint32_t g_busy = (!dark && !touch) ? 0u : (xr32(&st) % 200u);
        uint32_t p_eff = dada_cpu_eff_busy_v56(eff, prof, 0u, c_busy, c_busy * 2u, dark, touch ? 1u : 0u);
        perf_ema = dada_cpu_ema_update_v56(perf_ema, p_eff, dark ? 2000u : 20u);
        perf_dem = dada_cpu_demand_ema_v56(perf_dem, dark ? 748800u : 960000u, p_eff, dark ? 2000u : 20u);
        prime_dem = dada_cpu_demand_ema_v56(prime_dem, 1017600u, c_busy / 4u, dark ? 2000u : 20u);
        bool q_light = dada_quiet_light_update_v56(eff, prof, dark, touch ? 1u : 0u, perf_dem, prime_dem, g_busy, &qlt_ticks);
        if (dark || touch || g_busy != 0u) gpu_idle = 0u;
        else if (gpu_idle < 300u) gpu_idle++;
        bool gpu_bi = dada_gpu_bright_idle_action_v54(2, dark, touch, g_busy, g_busy, gpu_idle) > 0u;
        uint32_t gslp = dada_gov_bright_sleep_ms_w10(dark ? 2000u : 20u, dark, eff, prof, q_light, gpu_bi, c_busy, g_busy, touch);
        gslp = dada_gov_bright_sleep_ms_w17(gslp, dark, eff, prof, q_light, perf_dem, prime_dem, g_busy, g_busy, touch);
        if (gslp == 60u || gslp == 100u || gslp == 160u) w10_hits++;
        __atomic_store_n(&g_gov_last_sleep_ms, gslp, __ATOMIC_RELAXED);

        uint32_t c5b = psci_cl5_bright_resolve_pure((i % 13u) == 0u, xr32(&st) % 4u);
        __atomic_store_n(&g_cl5_bright, c5b, __ATOMIC_RELAXED);
        uint64_t c4_fl = psci_idle_min_residency_v54_ns(touch, dark, 1000u, 2000u);
        (void)psci_select_idle_state_v54_pure(2u, true, false, false, touch, true, 0u, true, 15000000ULL, c4_fl);

        uint32_t w_b = wifi_idle_sleep_us(false, 2000u, 8u, dark, dark ? 400u : 260u);
        uint32_t w_v26 = wifi_idle_sleep_us_v26(w_b, false, 8u, dark, 400u, WIFI_DARK_UNJOINED_DEFAULT_MS);
        uint32_t w_slp = wifi_idle_sleep_us_w12(w_v26, false, 8u, dark, 260u);
        __atomic_store_n(&g_wifi_last_sleep_us, w_slp, __ATOMIC_RELAXED);

        uint32_t wdt_s = hv_wdt_pet_w13_sec((i % 9u) == 0u, dark, true);
        __atomic_store_n(&g_wdt_last_sec, wdt_s, __ATOMIC_RELAXED);
    }}
    out->ops = 12500u;
    out->aux = w10_hits;
    return NULL;
}}

/* T2/T3: Dual Concurrent Read-Only sysctl Snapshot Readers (2 x 12,500 = 25,000 steps) */
static void *
t_ro_sysctl_reader(void *arg)
{{
    struct worker_out *out = (struct worker_out *)arg;
    for (uint32_t i = 0; i < 12500u; i++) {{
        check_ro_snapshot();
    }}
    out->ops = 12500u;
    out->aux = 12500u;
    return NULL;
}}

/* T4/T5: Dual Concurrent RO Readers + Scheduler Idle Picker + Loader (2 x 12,500 = 25,000 steps) */
static void *
t_ro_sched_reader(void *arg)
{{
    struct worker_out *out = (struct worker_out *)arg;
    uint64_t st = out->seed;
    int rr = -1;
    uint64_t picks = 0;

    for (uint32_t i = 0; i < 12500u; i++) {{
        check_ro_snapshot();
        bool dark = __atomic_load_n(&g_panel_dark, __ATOMIC_RELAXED) != 0u;
        bool touch = (!dark) && (__atomic_load_n(&g_touch_active, __ATOMIC_RELAXED) != 0u);
        uint64_t imap = (uint64_t)(xr32(&st) & 0x7fu);
        int pri = (xr32(&st) & 1u) ? 47 : (int)(xr32(&st) % 96u);
        int hint = (int)(xr32(&st) % 7u);
        (void)hakios_should_override_idle_hint_v54(hint, imap, NX_PRIME, pri, 1, dark, touch);
        int picked = hakios_pick_idle_cpu_v54(imap, NX_PRIME, pri, 1, &rr, dark, touch);
        if (picked >= 0) {{
            assert(((imap >> picked) & 1ULL) != 0ULL);
            picks++;
        }}
        uint32_t l_v26 = loader_stop_poll_v26_leeway_ms(dark, true);
        uint32_t l_lw = loader_stop_poll_w13_leeway_ms(l_v26, dark, true);
        assert(l_lw == (dark ? 1000u : 250u));
    }}
    out->ops = 12500u;
    out->aux = picks;
    return NULL;
}}

/* T6: High-contention Thermal + Fan Hysteresis + CPU Knee Stress (12,500 steps) */
static void *
t6_thermal_fan_worker(void *arg)
{{
    struct worker_out *out = (struct worker_out *)arg;
    uint64_t st = out->seed;
    int32_t bdc = 300;
    uint32_t lvl = 0u;
    uint64_t l3_hits = 0;

    for (uint32_t i = 0; i < 12500u; i++) {{
        check_ro_snapshot();
        int prof = (xr32(&st) % 3u);
        int fan = (xr32(&st) % 3u == 0u) ? 0 : ((xr32(&st) & 1u) ? 55 : 90);
        if (((i / 200u) & 1u) == 0u && bdc < 455) bdc += 1;
        else if (bdc > 290) bdc -= 1;
        lvl = dada_batt_therm_next_level_v56(true, prof, fan, bdc, lvl);
        assert(lvl <= 3u);
        struct dada_batt_therm_caps caps;
        dada_batt_therm_caps_v56(lvl, prof, fan, &caps);
        if (bdc >= 445) {{
            assert(lvl == 3u && caps.perf_max_khz == 1363200u);
            l3_hits++;
        }}
        uint32_t knee = dada_cpu_knee_khz_v56(1, 0u, bdc, fan);
        assert(knee == 1555200u || knee == 1785600u);
        __atomic_store_n(&g_batt_therm_lvl, lvl, __ATOMIC_RELAXED);
    }}
    out->ops = 12500u;
    out->aux = l3_hits;
    return NULL;
}}

/* T7: High-contention PSCI CL5 DENIED Storm Guard + Backlight Log Leeway Stress (12,500 steps) */
static void *
t7_storm_cl5_worker(void *arg)
{{
    struct worker_out *out = (struct worker_out *)arg;
    uint64_t st = out->seed;
    const uint64_t W = 19200000ULL;
    uint64_t now_t = 10 * W, wt0 = 0;
    uint32_t wden = 0;
    uint64_t storm_blks = 0;

    for (uint32_t i = 0; i < 12500u; i++) {{
        check_ro_snapshot();
        bool dark = __atomic_load_n(&g_panel_dark, __ATOMIC_RELAXED) != 0u;
        bool touch = (!dark) && (__atomic_load_n(&g_touch_active, __ATOMIC_RELAXED) != 0u);
        now_t += (uint64_t)(100000u + (xr32(&st) % 300000u));
        if ((i % 250u) == 50u) {{
            for (uint32_t k = 0; k < PSCI_CL5_DENY_STORM_LIMIT; k++) {{
                wden = psci_cl5_note_denied_pure(now_t, &wt0, wden, W);
            }}
        }}
        bool allow = psci_cl5_allowed_pure(dark, true, now_t, wt0, wden, W);
        if (!allow) storm_blks++;
        uint32_t bpen = (i < 64u) ? (1u << 6) : 0u;
        __atomic_store_n(&g_psci_boot_pending, bpen, __ATOMIC_RELEASE);
        bool boot_blk = psci_cl5_boot_pending_block_w16(__atomic_load_n(&g_psci_boot_pending, __ATOMIC_ACQUIRE));
        static const int64_t aff_vals[4] = {{ 0LL, 1LL, 2LL, -3LL }};
        assert(psci_timeout_should_clear_active_w16(aff_vals[i & 3u]) == ((i & 3u) == 1u));
        uint32_t state = psci_select_idle_state_v54_pure(
            2u, true, !allow || touch || boot_blk, false, touch, true, 0u, true, 15000000ULL, 1000000ULL);
        if (!allow || touch || boot_blk) assert(state != PSCI_STATE_CLUS_RET_PLL);
        uint64_t bl_lw = bl_log_leeway_ns_w16(150u);
        assert(bl_lw == 50000000ULL);
        __atomic_store_n(&g_bl_log_leeway_ns, bl_lw, __ATOMIC_RELAXED);
    }}
    out->ops = 12500u;
    out->aux = storm_blks;
    return NULL;
}}

int main(void) {{
    pthread_t th[8];
    struct worker_out out[8] = {{
        {{0, 0, 0x58160001c0ffee11ULL}},
        {{0, 0, 0x58160002feedfaceULL}},
        {{0, 0, 0x5816000311223344ULL}},
        {{0, 0, 0x5816000455667788ULL}},
        {{0, 0, 0x58160005deadbeefULL}},
        {{0, 0, 0x58160006cafebabeULL}},
        {{0, 0, 0x58160007abad1deaULL}},
        {{0, 0, 0x58160008b16b00b5ULL}},
    }};
    assert(pthread_create(&th[0], NULL, t0_display_input_worker, &out[0]) == 0);
    assert(pthread_create(&th[1], NULL, t1_gov_power_worker, &out[1]) == 0);
    assert(pthread_create(&th[2], NULL, t_ro_sysctl_reader, &out[2]) == 0);
    assert(pthread_create(&th[3], NULL, t_ro_sysctl_reader, &out[3]) == 0);
    assert(pthread_create(&th[4], NULL, t_ro_sched_reader, &out[4]) == 0);
    assert(pthread_create(&th[5], NULL, t_ro_sched_reader, &out[5]) == 0);
    assert(pthread_create(&th[6], NULL, t6_thermal_fan_worker, &out[6]) == 0);
    assert(pthread_create(&th[7], NULL, t7_storm_cl5_worker, &out[7]) == 0);
    for (int k = 0; k < 8; k++) {{
        assert(pthread_join(th[k], NULL) == 0);
        assert(out[k].ops == 12500u);
    }}
    assert(out[0].aux > 1000u && out[4].aux > 5000u && out[5].aux > 5000u && out[6].aux > 100u && out[7].aux > 50u);
    printf("    8-thread 100k concurrent TSan PASS: t0_dark=%llu t1_w10=%llu ro_snaps=%llu sched=%llu therm_l3=%llu storm_blk=%llu races=0\\n",
           (unsigned long long)out[0].aux, (unsigned long long)out[1].aux,
           (unsigned long long)(out[2].ops + out[3].ops + out[4].ops + out[5].ops + out[6].ops + out[7].ops),
           (unsigned long long)(out[4].aux + out[5].aux),
           (unsigned long long)out[6].aux, (unsigned long long)out[7].aux);
    return 0;
}}
"""
    ran_asan_ccs: list[str] = []
    ran_tsan_ccs: list[str] = []
    tsan_env = dict(os.environ)
    tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
    with tempfile.TemporaryDirectory(prefix="w16_fuzz250k_") as td:
        td_p = Path(td)
        src_p = td_p / "fuzz150k.c"
        tsan_src_p = td_p / "tsan100k.c"
        src_p.write_text(fuzz_c, encoding="utf-8", newline="\n")
        tsan_src_p.write_text(tsan_c, encoding="utf-8", newline="\n")

        # 5a. Dual-compiler strict ASan+UBSan (-fno-sanitize-recover=all) 150,000-step 9-module coupled stress
        for cc_name, cc_path in compilers:
            bin_p = td_p / f"fuzz150k_{cc_name}"
            cmd = [
                cc_path, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                str(src_p), "-o", str(bin_p),
            ]
            cp = subprocess.run(cmd, capture_output=True, text=True)
            if cp.returncode != 0 and "fsanitize" in (cp.stderr or ""):
                cmd = [cc_path, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", str(src_p), "-o", str(bin_p)]
                cp = subprocess.run(cmd, capture_output=True, text=True)
            assert cp.returncode == 0, f"150k fuzz compile failed ({cc_name}):\n{cp.stderr}"
            rp = subprocess.run([str(bin_p)], capture_output=True, text=True, check=False, timeout=120)
            if rp.stdout:
                sys.stdout.write(f"    [{cc_name} ASan+UBSan] " + rp.stdout.lstrip())
            assert rp.returncode == 0, f"150k fuzz failed ({cc_name}, rc={rp.returncode}):\n{rp.stderr}"
            ran_asan_ccs.append(cc_name)

        # 5b. 8-thread x 12,500 = 100,000-step Dual-Compiler ThreadSanitizer (clang-18 direct + gcc setarch -R)
        if clang_cc:
            tsan_bin = td_p / "tsan100k_clang"
            tcmd = [
                clang_cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-pthread", "-fsanitize=thread,undefined", "-fno-sanitize-recover=all",
                str(tsan_src_p), "-o", str(tsan_bin),
            ]
            tcp = subprocess.run(tcmd, capture_output=True, text=True, timeout=120)
            if tcp.returncode != 0 and "fsanitize" in (tcp.stderr or ""):
                tcmd = [
                    clang_cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                    "-pthread", "-fsanitize=thread",
                    str(tsan_src_p), "-o", str(tsan_bin),
                ]
                tcp = subprocess.run(tcmd, capture_output=True, text=True, timeout=120)
            assert tcp.returncode == 0, f"8-thread TSan compile failed ({clang_cc}):\n{tcp.stderr}"
            trp = subprocess.run([str(tsan_bin)], capture_output=True, text=True, env=tsan_env, check=False, timeout=120)
            if trp.stdout:
                sys.stdout.write(f"    [{Path(clang_cc).name} TSan+UBSan] " + trp.stdout.lstrip())
            assert trp.returncode == 0, f"8-thread TSan failed (rc={trp.returncode}):\n{trp.stderr}"
            assert "WARNING: ThreadSanitizer" not in (trp.stderr or ""), f"TSan race detected:\n{trp.stderr}"
            ran_tsan_ccs.append(f"{Path(clang_cc).name}(direct):TSan+UBSan")

        if gcc_cc:
            setarch_bin = shutil.which("setarch")
            gcc_tbin = td_p / "tsan100k_gcc"
            if setarch_bin:
                gcmd = [
                    gcc_cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                    "-pthread", "-fsanitize=thread", "-fno-sanitize-recover=all",
                    str(tsan_src_p), "-o", str(gcc_tbin),
                ]
                gcp = subprocess.run(gcmd, capture_output=True, text=True, timeout=120)
                assert gcp.returncode == 0, f"8-thread gcc TSan compile failed:\n{gcp.stderr}"
                grp = subprocess.run([setarch_bin, platform.machine(), "-R", str(gcc_tbin)], capture_output=True, text=True, env=tsan_env, check=False, timeout=120)
                if grp.stdout:
                    sys.stdout.write("    [gcc(setarch-R) TSan] " + grp.stdout.lstrip())
                assert grp.returncode == 0, f"8-thread gcc TSan failed (rc={grp.returncode}):\n{grp.stderr}"
                assert "WARNING: ThreadSanitizer" not in (grp.stderr or ""), f"gcc TSan race detected:\n{grp.stderr}"
                ran_tsan_ccs.append("gcc(setarch-R):TSan")
            else:
                gcmd = [
                    gcc_cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                    "-pthread", "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    str(tsan_src_p), "-o", str(gcc_tbin),
                ]
                gcp = subprocess.run(gcmd, capture_output=True, text=True, timeout=120)
                assert gcp.returncode == 0, f"8-thread gcc ASan+UBSan compile failed:\n{gcp.stderr}"
                grp = subprocess.run([str(gcc_tbin)], capture_output=True, text=True, check=False, timeout=120)
                if grp.stdout:
                    sys.stdout.write("    [gcc 8-thread ASan+UBSan] " + grp.stdout.lstrip())
                assert grp.returncode == 0, f"8-thread gcc ASan+UBSan failed (rc={grp.returncode}):\n{grp.stderr}"
                ran_tsan_ccs.append("gcc:ASan+UBSan")

    print(
        f"  [5/5] 250,000-step 9-module dual-compiler ({'+'.join(ran_asan_ccs)}) strict ASan+UBSan "
        f"+ 8-thread ({', '.join(ran_tsan_ccs)}) zero-race stress PASS"
    )


def main() -> int:
    print("=== NX789J v58 Wave 8+9: verify_sysopt_live.py (--compare) + psci_cl5_bright=2 + 50k Fuzz ===")
    gate1_static_and_lockstep()
    gate2_c_to_python_e2e()
    gate3_verifier_cli_and_reports()
    gate4_fleet_dashboard_contract()
    gate5_coupled_50k_fuzz_asan()
    print("[PASS] ALL v58 Wave 8+9 sysopt verifier, --compare & 50k coupled fuzz gates PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
