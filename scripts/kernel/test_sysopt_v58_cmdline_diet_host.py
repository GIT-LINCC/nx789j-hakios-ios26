#!/usr/bin/env python3
"""Host verification suite for NX789J v58 Wave 6:
  1. P1 cmdline diet (-325 B: 1010 -> 685 / 1023 B effective, <= 890 B target):
     - hakios_dada_wifi.c (14 WCN7860 NX789J defaults, -255 B, 100% boot-arg overridable)
     - hakios_dada_cpu.c (3 DDR floor defaults: 0x2000 / 0x600 / 0x200, -53 B, 100% overridable)
     - MiniIOSurface.cpp (surf_keep_b3a8 default 0 -> 1, -17 B, overridable via surf_keep_b3a8=0)
     - pack_t155_full_platform.py (CMDLINE_RETIRED_DEFAULT_TOKENS in both reuse & full pack paths)
  2. 120 Hz VSync zero-coalescing critical-leeway selector (MiniIOMobileFramebuffer.cpp):
     - Active 120 Hz & panel wake use THREAD_CALL_DELAY_SYS_CRITICAL (0 coalescing jitter);
     - Dark standby (0.5 Hz) & bright-idle (60/30 Hz) keep default coalescing (0 battery regression).
  3. Unified host regression runner (scripts/kernel/run_all_host_tests.py) discovery & JSON schema.
"""
from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
WIFI_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_wifi.c"
CPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_cpu.c"
SOC_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_soc.c"
DPU_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_dpu.c"
TOUCH_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_nx789j_touch.c"
BTN_C = REPO / "patches/xnu-12377/added/bsd/dev/redwood_buttons.c"
AUDIO_C = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_audio.c"
SURF_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOSurface.cpp"
FB_CPP = REPO / "patches/xnu-12377/added/iokit/Kernel/MiniIOMobileFramebuffer.cpp"
PACK_PY = REPO / "scripts/pack/pack_t155_full_platform.py"
RUNNER_PY = REPO / "scripts/kernel/run_all_host_tests.py"
PROJECT_MD = REPO / "docs/PROJECT.md"
SELF_PY = Path(__file__).resolve()

REAL_TRIAL154_BASE_CMDLINE = (
    "rd=md0 ufs=2 dsu_unixnu=1 ufs_write=1 var_store=1 fbwidth=1216 fbheight=2688 "
    "vm_compression_limit=262144 nx789jtouch=1 nx789jbuttons=1 torch=3 dadaaudio=2 "
    "cam=5 mpss_probe=1 dadamic=3 cpus=8 bootcpu=2 psci_idle=2 dadagpu=6 metal=1 "
    "dadascan=1 fb_hz=120 fb_threads=4 nx789j_panel_hz=120 nx789j_bl=900 dadacpu=3 "
    "dadagpu_mhz=832 dadaddr=0x2000 dadaddr_idle=0x600 dadaddr_dark=0x200 "
    "pandora_tu_debug=nocb surf_keep_b3a8=1 adsp=1 dadawifi=4 dadawifi_gen=2 "
    "dadawifi_mrrs=2 dadawifi_nocbc=1 dadawifi_smps_auto=1 dadawifi_nmmodem=1 "
    "dadawifi_features=0x50 dadawifi_antshare=1 dadawifi_ltr=1 dadawifi_aspm=1 "
    "dadawifi_staps=200 dadawifi_coexidle=1 dadawifi_credits=1 dadawifi_nonss=1 "
    "dadawifi_vcmode=5 dadawifi_sar=28 dadawifi_vdev_ac=1 qcom-usb-debug=1 "
    "qcom-usb-ctl=1 caenv=CA_DISABLE_FILTER_MERGING=1 caenv=CA_DISABLE_TILE_SHADERS=1 "
    "caenv=CA_DISABLE_INLINE_SDFS=1 var_fs=hfs epoch=1796354480 nxlog-id=t154"
)

LIVE_V58_ADD_ARGS = [
    "m2v-dyn-fb=1",
    "tu-autotune=0",
    "dadagpu_mhz=1100",
    "dadascan_zc=1",
    "sample=0",
    "core0_idle=2",
]
LIVE_V58_DROP_ARGS = ["caenv=CA_DISABLE_FILTER_MERGING=1", "dadagpu_mhz=832"]


def between(text: str, start_marker: str, end_marker: str) -> str:
    i = text.index(start_marker)
    j = text.index(end_marker, i)
    return text[i:j]


def strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    s = re.sub(r"//[^\n]*", "", s)
    return s


def gate1_static() -> None:
    forbidden = b"anni" + b"bale"
    for p in (
        WIFI_C, CPU_C, SOC_C, DPU_C, TOUCH_C, BTN_C, AUDIO_C,
        SURF_CPP, FB_CPP, PACK_PY, RUNNER_PY, PROJECT_MD, SELF_PY,
    ):
        assert p.is_file(), f"Missing required file: {p}"
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        if p != PACK_PY:
            assert forbidden not in raw.lower(), f"Forbidden token found in {p}"

    for py_p in (PACK_PY, RUNNER_PY, SELF_PY):
        ast.parse(py_p.read_text(encoding="utf-8"), filename=str(py_p))

    wifi_s = WIFI_C.read_text(encoding="utf-8")
    wifi_blk = strip_c_comments(
        between(
            wifi_s,
            "/* ---- Pure v58-w6 NX789J Wi-Fi cmdline-diet default helpers",
            "/* ---- End pure v58-w6 NX789J Wi-Fi cmdline-diet default helpers",
        )
    )
    assert "float" not in wifi_blk and "double" not in wifi_blk
    for macro in (
        "NX789J_WIFI_DEF_ANTSHARE",
        "NX789J_WIFI_DEF_SMPS_AUTO",
        "NX789J_WIFI_DEF_COEXIDLE",
        "NX789J_WIFI_DEF_GEN",
        "NX789J_WIFI_DEF_LTR",
        "NX789J_WIFI_DEF_MRRS",
        "NX789J_WIFI_DEF_NONSS",
        "NX789J_WIFI_DEF_SAR",
        "NX789J_WIFI_DEF_VDEV_AC",
        "NX789J_WIFI_DEF_NMMODEM",
        "NX789J_WIFI_DEF_CREDITS",
        "NX789J_WIFI_DEF_VCMODE",
        "NX789J_WIFI_DEF_FEATURES",
        "NX789J_WIFI_DEF_NOCBC",
    ):
        assert wifi_s.count(macro) >= 2, f"{macro} must be defined and referenced in hakios_dada_wifi.c"
    assert wifi_s.count("NX789J_WIFI_DEF_LTR") >= 3, "Both LTR sites in hakios_dada_wifi.c must use NX789J_WIFI_DEF_LTR"

    cpu_s = CPU_C.read_text(encoding="utf-8")
    cpu_blk = strip_c_comments(
        between(
            cpu_s,
            "/* ---- Pure v58-w6 NX789J DDR cmdline-diet default helper",
            "/* ---- End pure v58-w6 NX789J DDR cmdline-diet default helper",
        )
    )
    assert "float" not in cpu_blk and "double" not in cpu_blk
    assert "dada_cpu_stage_resolve(" in cpu_s
    assert "dada_cpu_ddr_boot_ib(" in cpu_s
    assert "dada_cpu_ddr_gov_resolve(" in cpu_s

    for name, src_p, sm, em in (
        ("hakios_soc.c", SOC_C, "/* ---- Pure v58-w7 NX789J SoC panel-geometry matcher", "/* ---- End pure v58-w7 NX789J SoC panel-geometry matcher"),
        ("hakios_dada_dpu.c", DPU_C, "/* ---- Pure v58-w7 NX789J DPU cmdline-diet default helpers", "/* ---- End pure v58-w7 NX789J DPU cmdline-diet default helpers"),
        ("hakios_nx789j_touch.c", TOUCH_C, "/* ---- Pure v58-w7 NX789J touch cmdline-diet default helper", "/* ---- End pure v58-w7 NX789J touch cmdline-diet default helper"),
        ("redwood_buttons.c", BTN_C, "/* ---- Pure v58-w7 NX789J buttons cmdline-diet default helper", "/* ---- End pure v58-w7 NX789J buttons cmdline-diet default helper"),
        ("hakios_dada_audio.c", AUDIO_C, "/* ---- Pure v58-w7 NX789J audio cmdline-diet default helpers", "/* ---- End pure v58-w7 NX789J audio cmdline-diet default helpers"),
        ("MiniIOMobileFramebuffer.cpp", FB_CPP, "/* ---- Pure v58-w7 NX789J FB cmdline-diet default helpers", "/* ---- End pure v58-w7 NX789J FB cmdline-diet default helpers"),
    ):
        blk = strip_c_comments(between(src_p.read_text(encoding="utf-8"), sm, em))
        assert "float" not in blk and "double" not in blk, f"Float keyword in {name} helper"

    surf_s = SURF_CPP.read_text(encoding="utf-8")
    assert 'static TUNABLE(uint32_t, gSurfaceKeepB3a8, "surf_keep_b3a8", 1);' in surf_s

    fb_s = FB_CPP.read_text(encoding="utf-8")
    fb_blk = strip_c_comments(
        between(
            fb_s,
            "/* ---- Pure v58-w6 120Hz VSync critical-leeway selector",
            "/* ---- End pure v58-w6 120Hz VSync critical-leeway selector",
        )
    )
    assert "float" not in fb_blk and "double" not in fb_blk
    assert fb_s.count("thread_call_enter_delayed_with_leeway(") >= 2
    assert "THREAD_CALL_DELAY_SYS_CRITICAL" in fb_s
    assert "fb_vsync_use_critical_leeway(panelOff, period_ns, base_ns)" in fb_s

    pack_s = PACK_PY.read_text(encoding="utf-8")
    assert pack_s.count("retired_args = set(json.loads(sys.argv[6]))") == 2
    assert pack_s.count("| drop_args | retired_args") == 2

    proj_s = PROJECT_MD.read_text(encoding="utf-8")
    assert "HTP V79" in proj_s and "ewokos.hardwares" in proj_s and "run_all_host_tests.py" in proj_s
    print("  [1/4] Static LF=clean, AST, zero-float helpers, kernel/packager/PROJECT.md invariants PASS")


def gate2_asan_c_helpers() -> None:
    cc = None
    for cand in ("clang", "gcc", "cc"):
        p = shutil.which(cand)
        if p:
            cc = p
            break
    if not cc:
        print("  [2/4] Host C compiler not found on this OS (skipping ASan+UBSan C harness)")
        return

    wifi_s = WIFI_C.read_text(encoding="utf-8")
    cpu_s = CPU_C.read_text(encoding="utf-8")
    soc_s = SOC_C.read_text(encoding="utf-8")
    dpu_s = DPU_C.read_text(encoding="utf-8")
    touch_s = TOUCH_C.read_text(encoding="utf-8")
    btn_s = BTN_C.read_text(encoding="utf-8")
    audio_s = AUDIO_C.read_text(encoding="utf-8")
    fb_s = FB_CPP.read_text(encoding="utf-8")

    wifi_blk = between(
        wifi_s,
        "/* ---- Pure v58-w6 NX789J Wi-Fi cmdline-diet default helpers",
        "/* ---- End pure v58-w6 NX789J Wi-Fi cmdline-diet default helpers",
    )
    cpu_blk = between(
        cpu_s,
        "/* ---- Pure v58-w6 NX789J DDR cmdline-diet default helper",
        "/* ---- End pure v58-w6 NX789J DDR cmdline-diet default helper",
    )
    soc_blk = between(
        soc_s,
        "/* ---- Pure v58-w7 NX789J SoC panel-geometry matcher",
        "/* ---- End pure v58-w7 NX789J SoC panel-geometry matcher",
    )
    dpu_blk = between(
        dpu_s,
        "/* ---- Pure v58-w7 NX789J DPU cmdline-diet default helpers",
        "/* ---- End pure v58-w7 NX789J DPU cmdline-diet default helpers",
    )
    touch_blk = between(
        touch_s,
        "/* ---- Pure v58-w7 NX789J touch cmdline-diet default helper",
        "/* ---- End pure v58-w7 NX789J touch cmdline-diet default helper",
    )
    btn_blk = between(
        btn_s,
        "/* ---- Pure v58-w7 NX789J buttons cmdline-diet default helper",
        "/* ---- End pure v58-w7 NX789J buttons cmdline-diet default helper",
    )
    audio_blk = between(
        audio_s,
        "/* ---- Pure v58-w7 NX789J audio cmdline-diet default helpers",
        "/* ---- End pure v58-w7 NX789J audio cmdline-diet default helpers",
    )
    fb_w7_blk = between(
        fb_s,
        "/* ---- Pure v58-w7 NX789J FB cmdline-diet default helpers",
        "/* ---- End pure v58-w7 NX789J FB cmdline-diet default helpers",
    )
    fb_blk = between(
        fb_s,
        "/* ---- Pure v58-w6 120Hz VSync critical-leeway selector",
        "/* ---- End pure v58-w6 120Hz VSync critical-leeway selector",
    )

    harness = (
        "#include <assert.h>\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "#include <stdio.h>\n\n"
        + wifi_blk
        + "\n"
        + cpu_blk
        + "\n"
        + soc_blk
        + "\n"
        + dpu_blk
        + "\n"
        + touch_blk
        + "\n"
        + btn_blk
        + "\n"
        + audio_blk
        + "\n"
        + fb_w7_blk
        + "\n"
        + fb_blk
        + r"""

static void test_wifi_defaults(void)
{
    /* NX789J compiled-in defaults match exact retired cmdline tokens */
    assert(dada_wifi_nx_default_u32(true, NX789J_WIFI_DEF_ANTSHARE, 0u) == 1u);
    assert(dada_wifi_nx_default_u32(true, NX789J_WIFI_DEF_SMPS_AUTO, 0u) == 1u);
    assert(dada_wifi_nx_default_u32(true, NX789J_WIFI_DEF_COEXIDLE, 0u) == 1u);
    assert(dada_wifi_nx_default_u32(true, NX789J_WIFI_DEF_GEN, 0u) == 2u);
    assert(dada_wifi_nx_default_u32(true, NX789J_WIFI_DEF_LTR, 0u) == 1u);
    assert(dada_wifi_nx_default_u32(true, NX789J_WIFI_DEF_MRRS, 0u) == 2u);
    assert(dada_wifi_nx_default_u32(true, NX789J_WIFI_DEF_NONSS, 0u) == 1u);
    assert(dada_wifi_nx_default_u32(true, NX789J_WIFI_DEF_SAR, 0u) == 28u);
    assert(dada_wifi_nx_default_u32(true, NX789J_WIFI_DEF_VDEV_AC, 0u) == 1u);
    assert(dada_wifi_nx_default_u32(true, NX789J_WIFI_DEF_NMMODEM, 0u) == 1u);
    assert(dada_wifi_nx_default_u32(true, NX789J_WIFI_DEF_CREDITS, 0u) == 1u);
    assert(dada_wifi_nx_default_u32(true, NX789J_WIFI_DEF_VCMODE, 0u) == 5u);
    assert(dada_wifi_nx_default_u64(true, NX789J_WIFI_DEF_FEATURES, 0x1234ULL) == 0x50ULL);
    assert(dada_wifi_nx_default_u32(true, NX789J_WIFI_DEF_NOCBC, 0u) == 1u);

    /* Non-NX789J boards retain original 0 / own defaults untouched */
    assert(dada_wifi_nx_default_u32(false, NX789J_WIFI_DEF_GEN, 0u) == 0u);
    assert(dada_wifi_nx_default_u32(false, NX789J_WIFI_DEF_SAR, 0u) == 0u);
    assert(dada_wifi_nx_default_u64(false, NX789J_WIFI_DEF_FEATURES, 0x1234ULL) == 0x1234ULL);
    assert(dada_wifi_nx_default_u32(false, NX789J_WIFI_DEF_VCMODE, 0u) == 0u);
}

static void test_ddr_defaults_and_overrides(void)
{
    uint32_t act = 0, idl = 0, drk = 0;
    bool dyn = false;

    /* Boot IB: NX789J default 0x2000, non-NX 0x1000, memlat_on -> 0 unless explicit */
    assert(dada_cpu_ddr_boot_ib(true, false, false, 0u) == 0x2000u);
    assert(dada_cpu_ddr_boot_ib(false, false, false, 0u) == 0x1000u);
    assert(dada_cpu_ddr_boot_ib(true, true, false, 0u) == 0u);
    assert(dada_cpu_ddr_boot_ib(true, true, true, 0x1800u) == 0x1800u);
    assert(dada_cpu_ddr_boot_ib(true, false, true, 0u) == 0u);

    /* Governor: NX789J default with Wi-Fi ON -> 0x2000 active, 0x600 idle, 0x200 dark, dynamic=true */
    dada_cpu_ddr_gov_resolve(true, true, false, 0, false, 0, false, 0, &act, &idl, &drk, &dyn);
    assert(act == 0x2000u && idl == 0x600u && drk == 0x200u && dyn == true);

    /* Override: explicit dadaddr_idle=0x2000 disables dynamic idle on NX789J */
    dada_cpu_ddr_gov_resolve(true, true, false, 0, true, 0x2000u, false, 0, &act, &idl, &drk, &dyn);
    assert(act == 0x2000u && idl == 0x2000u && dyn == false);

    /* Override: Wi-Fi ON clamps too-low explicit idle floor (<0x600) up to 0x600 safe DMA floor */
    dada_cpu_ddr_gov_resolve(true, true, false, 0, true, 0x200u, true, 0x100u, &act, &idl, &drk, &dyn);
    assert(act == 0x2000u && idl == 0x600u && drk == 0x100u && dyn == true);

    /* Override: explicit dadaddr=0 disables dynamic DDR */
    dada_cpu_ddr_gov_resolve(true, true, true, 0u, false, 0, false, 0, &act, &idl, &drk, &dyn);
    assert(act == 0u && dyn == false);

    /* Non-NX789J with Wi-Fi ON and no explicit dadaddr_idle keeps legacy dynamic=false */
    dada_cpu_ddr_gov_resolve(false, true, false, 0, false, 0, false, 0, &act, &idl, &drk, &dyn);
    assert(act == 0x1000u && idl == 0x200u && drk == 0x400u && dyn == false);
    /* Non-NX789J with Wi-Fi OFF keeps legacy dynamic=true */
    dada_cpu_ddr_gov_resolve(false, false, false, 0, false, 0, false, 0, &act, &idl, &drk, &dyn);
    assert(act == 0x1000u && idl == 0x200u && drk == 0x400u && dyn == true);
}

static void test_vsync_critical_leeway(void)
{
    const uint64_t ns_120 = 8333333ULL;
    const uint64_t ns_60  = 16666666ULL;
    const uint64_t ns_30  = 33333333ULL;
    const uint64_t ns_05  = 2000000000ULL;

    /* Active 120 Hz on lit panel -> critical leeway (zero timer-coalescing jitter) */
    assert(fb_vsync_use_critical_leeway(false, ns_120, ns_120) == true);
    /* Bright-idle step-down (60 Hz / 30 Hz) -> coalesced default (power saving preserved) */
    assert(fb_vsync_use_critical_leeway(false, ns_60, ns_120) == false);
    assert(fb_vsync_use_critical_leeway(false, ns_30, ns_120) == false);
    /* Dark standby (0.5 Hz) -> coalesced default (C4 dark power preserved) */
    assert(fb_vsync_use_critical_leeway(true, ns_05, ns_05) == false);
    assert(fb_vsync_use_critical_leeway(true, ns_120, ns_120) == false);
    /* Zero base_ns defensive guard */
    assert(fb_vsync_use_critical_leeway(false, 0ULL, 0ULL) == false);
}

static void test_phase2_display_touch_btn_audio_defaults(void)
{
    /* SoC panel geometry matcher fallback (UEFI PE_state.video) */
    assert(hakios_soc_panel_geom_matches(1216u, 2688u, 1216ull, 2688ull) == true);
    assert(hakios_soc_panel_geom_matches(1440u, 3168u, 1440ull, 3168ull) == true);
    assert(hakios_soc_panel_geom_matches(1200u, 2670u, 1200ull, 2670ull) == true);
    assert(hakios_soc_panel_geom_matches(1216u, 2688u, 1125ull, 2436ull) == false);
    assert(hakios_soc_panel_geom_matches(1216u, 2688u, 0ull, 0ull) == false);
    assert(hakios_soc_panel_geom_matches(1216u, 2688u, 0x10000ull, 2688ull) == false);

    /* MiniIOMobileFramebuffer width/height/refresh defaults + overrides */
    assert(fb_resolve_display_dim(false, 1125u, 1216u, 1125u, true) == 1216u);
    assert(fb_resolve_display_dim(false, 2436u, 2688u, 2436u, true) == 2688u);
    assert(fb_resolve_display_dim(true, 1125u, 1216u, 1125u, true) == 1125u);
    assert(fb_resolve_display_dim(true, 0u, 1216u, 1125u, false) == 1216u);
    assert(fb_resolve_display_dim(false, 1125u, 1080u, 1125u, false) == 1125u);
    assert(fb_resolve_refresh_hz(false, 60u, 60u, true) == 120u);
    assert(fb_resolve_refresh_hz(true, 60u, 60u, true) == 60u);
    assert(fb_resolve_refresh_hz(true, 144u, 60u, true) == 144u);
    assert(fb_resolve_refresh_hz(false, 60u, 60u, false) == 60u);

    /* DPU panel_hz, boot backlight, dadascan defaults + overrides */
    assert(dpu_nx_panel_hz(false, 0u, true) == 120u);
    assert(dpu_nx_panel_hz(true, 60u, true) == 60u);
    assert(dpu_nx_panel_hz(true, 0u, true) == 0u);
    assert(dpu_nx_panel_hz(false, 0u, false) == 0u);
    assert(dpu_nx_boot_bl(false, 0u, true) == 900u);
    assert(dpu_nx_boot_bl(true, 0u, true) == 0u);
    assert(dpu_nx_boot_bl(true, 1500u, true) == 1500u);
    assert(dpu_nx_boot_bl(false, 0u, false) == 0u);
    assert(dpu_nx_scan_mode(false, 0u, true) == 1u);
    assert(dpu_nx_scan_mode(true, 0u, true) == 0u);
    assert(dpu_nx_scan_mode(true, 2u, true) == 2u);
    assert(dpu_nx_scan_mode(false, 0u, false) == 0u);

    /* Touch & Buttons defaults + overrides */
    assert(nx789j_touch_should_enable(false, 0u, true) == true);
    assert(nx789j_touch_should_enable(true, 0u, true) == false);
    assert(nx789j_touch_should_enable(true, 1u, false) == true);
    assert(nx789j_touch_should_enable(false, 0u, false) == false);

    uint32_t ben = 0u;
    bool bdada = false;
    redwood_buttons_resolve_cfg(false, 0, false, 0, false, 0, false, 0, true, true, &ben, &bdada);
    assert(ben == 1u && bdada == true);
    redwood_buttons_resolve_cfg(false, 0, false, 0, false, 0, true, 0, true, true, &ben, &bdada);
    assert(ben == 0u);
    redwood_buttons_resolve_cfg(true, 0, false, 0, false, 0, false, 0, true, true, &ben, &bdada);
    assert(ben == 0u);
    redwood_buttons_resolve_cfg(false, 0, false, 0, false, 0, false, 0, false, false, &ben, &bdada);
    assert(ben == 0u && bdada == false);
    redwood_buttons_resolve_cfg(false, 0, true, 1, false, 0, false, 0, false, true, &ben, &bdada);
    assert(ben == 1u && bdada == true);

    /* CPU stage & Audio/Mic defaults + overrides */
    assert(dada_cpu_stage_resolve(false, 0u, true) == 3u);
    assert(dada_cpu_stage_resolve(true, 0u, true) == 0u);
    assert(dada_cpu_stage_resolve(false, 0u, false) == 0u);
    assert(dada_audio_mode_resolve(false, 0u, true) == 2u);
    assert(dada_audio_mode_resolve(true, 0u, true) == 0u);
    assert(dada_audio_mode_resolve(true, 1u, true) == 1u);
    assert(dada_audio_mode_resolve(false, 0u, false) == 0u);
    assert(dada_audio_mic_resolve(false, 0u, true) == 3u);
    assert(dada_audio_mic_resolve(true, 0u, true) == 0u);
    assert(dada_audio_mic_resolve(true, 4u, true) == 4u);
    assert(dada_audio_mic_resolve(false, 0u, false) == 0u);
}

int main(void)
{
    test_wifi_defaults();
    test_ddr_defaults_and_overrides();
    test_vsync_critical_leeway();
    test_phase2_display_touch_btn_audio_defaults();
    printf("V58_W6_W7_C_HELPERS_ASAN_PASS\n");
    return 0;
}
"""
    )

    with tempfile.TemporaryDirectory(prefix="v58-w6-asan-") as td:
        src = Path(td) / "t_w6.c"
        exe = Path(td) / "t_w6"
        src.write_text(harness, encoding="utf-8")
        flags = [cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", str(src), "-o", str(exe)]
        if os.name == "posix":
            flags.insert(3, "-fsanitize=address,undefined")
        subprocess.run(flags, check=True)
        out = subprocess.check_output([str(exe)], text=True)
        assert "V58_W6_W7_C_HELPERS_ASAN_PASS" in out
    print(f"  [2/4] ASan+UBSan C unit tests (Wave 6+7: 30 defaults + 120Hz VSync leeway, cc={Path(cc).name}) PASS")


def gate3_cmdline_diet_e2e() -> None:
    sys.path.insert(0, str(PACK_PY.parent))
    import pack_t155_full_platform as pack  # noqa: E402

    retired = set(pack.CMDLINE_RETIRED_DEFAULT_TOKENS)
    assert len(retired) == 30, f"Expected 30 retired tokens (18 Wave 6 + 12 Wave 7), got {len(retired)}"

    def sim_pack(add_args: list[str], drop_args: list[str], apply_retired: bool) -> str:
        base_tokens = REAL_TRIAL154_BASE_CMDLINE.split()
        drop_prefixes = (
            "mpss_probe=", "mpss_keep=", "mpss_probe_timeout=",
            "bb_efs=", "bb=", "bb_ipa=", "bb_fake_boot=", "bb_ap_media=",
            "epoch=", "nxlog-id=", "dadawifi_aspm=",
        )
        drop_exact = {"dadawifi_staps=200", "caenv=CA_DISABLE_TILE_SHADERS=1"} | set(drop_args)
        if apply_retired:
            drop_exact |= retired
        tokens = [t for t in base_tokens if not t.startswith(drop_prefixes) and t not in drop_exact]
        if not any(t.startswith("dadawifi_aspm=") for t in add_args) and "dadawifi_aspm=2" not in drop_args:
            tokens.append("dadawifi_aspm=2")
        tokens.extend([
            "mpss_probe=6", "bb_efs=1", "bb=1", "bb_ipa=1", "bb_fake_boot=1",
            "epoch=1796585929", "nxlog-id=t155fp",
        ])
        for tok in add_args:
            if tok not in tokens:
                tokens.append(tok)
        return " ".join(tokens)

    before_live = sim_pack(LIVE_V58_ADD_ARGS, LIVE_V58_DROP_ARGS, apply_retired=False)
    after_live = sim_pack(LIVE_V58_ADD_ARGS, LIVE_V58_DROP_ARGS, apply_retired=True)
    saved = len(before_live) - len(after_live)
    eff_before = len(before_live) + pack.LOADER_CMDLINE_MARGIN
    eff_after = len(after_live) + pack.LOADER_CMDLINE_MARGIN

    assert eff_before == 1010, f"Unexpected baseline effective cmdline len: {eff_before}"
    assert saved >= 480, f"Expected >=480 B recovered across Wave 6+7, got {saved} B"
    assert eff_after < 550, f"Effective cmdline {eff_after} >= 550 B Wave 7 target!"

    # Verify NONE of the 30 retired tokens remain in default output
    after_toks = set(after_live.split())
    for tok in retired:
        assert tok not in after_toks, f"Retired token leaked: {tok}"

    # Verify ALL critical non-retired tokens stay intact
    for req in (
        "rd=md0", "ufs=2", "ufs_write=1", "var_store=1", "var_fs=hfs",
        "dadawifi=4", "dadawifi_aspm=2", "dadagpu=6", "adsp=1",
        "mpss_probe=6", "bb_efs=1", "bb=1", "bb_ipa=1", "bb_fake_boot=1",
        "caenv=CA_DISABLE_INLINE_SDFS=1",
    ):
        assert req in after_toks, f"Missing required token after diet: {req}"

    # Verify --add-boot-arg can still override any retired Wave 6 or Wave 7 token cleanly
    ov_args = [
        "dadawifi_sar=30", "surf_keep_b3a8=0", "fbwidth=1125", "fb_hz=60",
        "nx789j_panel_hz=60", "nx789j_bl=1500", "dadascan=0",
        "nx789jtouch=0", "nx789jbuttons=0", "dadacpu=0", "dadaaudio=0", "dadamic=0",
    ]
    ov_live = sim_pack(LIVE_V58_ADD_ARGS + ov_args, LIVE_V58_DROP_ARGS, apply_retired=True)
    ov_toks = set(ov_live.split())
    for tok in ov_args:
        assert tok in ov_toks, f"Override token dropped: {tok}"

    # Verify NativeMetal mode drops obsolete Turnip CA_DISABLE_FILTER_MERGING=1 by default
    # while keeping CA_DISABLE_INLINE_SDFS=1 and honoring explicit --add-boot-arg override,
    # and legacy m2v mode (nativemetal=False) keeps CA_DISABLE_FILTER_MERGING=1 intact.
    _, m2v_drops = pack.resolve_effective_boot_args(None, None, nativemetal=False)
    assert "caenv=CA_DISABLE_FILTER_MERGING=1" not in m2v_drops
    nm_adds, nm_drops = pack.resolve_effective_boot_args(None, None, nativemetal=True)
    assert "caenv=CA_DISABLE_FILTER_MERGING=1" in nm_drops
    nm_live = sim_pack(nm_adds, nm_drops, apply_retired=True)
    nm_toks = set(nm_live.split())
    assert "caenv=CA_DISABLE_FILTER_MERGING=1" not in nm_toks
    assert "caenv=CA_DISABLE_INLINE_SDFS=1" in nm_toks
    nm_ov_adds, nm_ov_drops = pack.resolve_effective_boot_args(
        ["caenv=CA_DISABLE_FILTER_MERGING=1"], None, nativemetal=True
    )
    assert "caenv=CA_DISABLE_FILTER_MERGING=1" not in nm_ov_drops
    assert "caenv=CA_DISABLE_FILTER_MERGING=1" in nm_ov_adds

    # Verify pack_t155_full_platform.py defaults to NativeMetal A830 (gpu67-tu42-nm830)
    assert pack.DEFAULT_GPU_TIER == "gpu67-tu42-nm830"
    assert pack.DEFAULT_METAL_REMOTE_PATH.endswith("RedwoodMetal_gpu67")
    assert pack.DEFAULT_TURNIP_REMOTE_PATH.endswith("libvulkan_freedreno_gpu42.dylib")
    assert pack.DEFAULT_NATIVEMETAL_REMOTE_PATH.endswith("libNativeMetalA830.dylib")
    assert pack.EXPECTED_METAL_GPU67_SHA == "c5d273b2c1c5a5917b0129fbba88c724167bfd588e444675e2502a88c60b6794"
    assert pack.EXPECTED_TURNIP_GPU42_SHA == "b9e8593676b68eb3ec4af1188c827d0e347552a510cc78264310af750ed33df0"
    assert pack.EXPECTED_NATIVEMETAL_A830_SHA == "6fbde9ef9db4082de7f8c295b52a268a526c955861a8d889dbb8b5dbe5074a2d"
    assert "--no-nativemetal" in PACK_PY.read_text(encoding="utf-8")

    print(
        f"  [3/4] cmdline diet E2E PASS: {len(before_live)}->{len(after_live)} B raw "
        f"({eff_before}->{eff_after}/{pack.BOOT_LINE_MAX_EFFECTIVE} B effective, -{saved} B saved, "
        f"{pack.BOOT_LINE_MAX_EFFECTIVE - eff_after} B headroom)"
    )


def gate4_unified_runner_discovery() -> None:
    with tempfile.TemporaryDirectory(prefix="v58-w6-runner-") as td:
        out_json = Path(td) / "list.json"
        proc = subprocess.run(
            [sys.executable, str(RUNNER_PY), "--repo", str(REPO), "--list", "--json", str(out_json)],
            capture_output=True,
            text=True,
            check=True,
        )
        data = json.loads(out_json.read_text(encoding="utf-8"))
        assert data["discovered_total"] >= 115, f"Expected >=115 suites, got {data['discovered_total']}"
        assert data["selected_total"] == data["discovered_total"]
        assert "sysopt" in data["by_subsystem"] and "cam" in data["by_subsystem"] and "gpu" in data["by_subsystem"]

        # Verify --fast tier subset
        fast_json = Path(td) / "fast.json"
        subprocess.run(
            [sys.executable, str(RUNNER_PY), "--repo", str(REPO), "--fast", "--list", "--json", str(fast_json)],
            capture_output=True,
            text=True,
            check=True,
        )
        fast_data = json.loads(fast_json.read_text(encoding="utf-8"))
        assert 5 <= fast_data["selected_total"] <= 20, f"Unexpected fast tier size: {fast_data['selected_total']}"
        fast_names = {s["name"] for s in fast_data["suites"]}
        assert "test_sysopt_v58_cmdline_diet_host.py" in fast_names
        assert "test_sysopt_v56_cloudkit_storm_host.py" in fast_names
        assert "DISCOVERED=" in proc.stdout
    print(
        f"  [4/4] Unified runner discovery PASS (discovered={data['discovered_total']} suites, "
        f"fast_tier={fast_data['selected_total']}, subsystems={len(data['by_subsystem'])})"
    )


def main() -> int:
    print(f"=== NX789J v58 Wave 6 Cmdline Diet + 120Hz VSync + Unified Runner Suite (repo={REPO}) ===")
    gate1_static()
    gate2_asan_c_helpers()
    gate3_cmdline_diet_e2e()
    gate4_unified_runner_discovery()
    print("=== ALL V58 WAVE 6 SYSOPT GATES PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
