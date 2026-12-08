#!/usr/bin/env python3
"""Host unit tests for NX789J (SM8750) Step 22 QCC2072 / WCN7851 Bluetooth Stage 2 driver:
  - Static hardware redline & LF / ml_io_unmap / shared-rail (s7i) / SPMI lock invariants
  - QCA EDL_PATCH_VER_REQ (soc_ver/rom_ver/peach quirk) & EDL_GET_BID_REQ / build_info / HCI parsers
  - SM8750 gcc_qupv3_wrap2_s6_clk_src + GENI SE14 baudrate/divider math (115200..3.2 Mbps)
  - TLV/ELF (.tlv/.mbn) header validation, 243-byte H4 segment packing, NVM Tag 2/17/27 patching
  - SPMI v7 single-PPID (0x58a) + register whitelist (0x41 DIG_VIN_CTL forbidden, s7i forbidden)
  - Zero-ramdisk FAT16 /image/ chunked streaming + full Stage 2 mock hardware state machine
    (3.2 Mbps fast path, Peach no-0xFC48 automatic fallback to 115200, clean power-off, panic quiesce)
"""
from pathlib import Path
import json
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile

REPO = Path(__file__).resolve().parents[2]
BT_H_PATH = REPO / "patches/xnu-12377/added/bsd/dev/redwood_bt.h"
BT_C_PATH = REPO / "patches/xnu-12377/added/bsd/dev/redwood_bt.c"
BTSK_C_PATH = REPO / "patches/xnu-12377/added/bsd/dev/hakios_dada_btsk.c"
HOOK_PATH = REPO / "patches/xnu-12377/bt-hook-t111.patch"
STAGE3_PATCH_PATH = REPO / "patches/xnu-12377/bt-stage3-t112.patch"
BLUETOOL_PATH = REPO / "userland/bluetool_nx789j.c"
VERIFIER_PATH = REPO / "scripts/kernel/verify_bt_audio_iris_live.py"
SELF_PATH = Path(__file__).resolve()

BT_H = BT_H_PATH.read_text(encoding="utf-8")
BT_C = BT_C_PATH.read_text(encoding="utf-8")
BTSK_C = BTSK_C_PATH.read_text(encoding="utf-8")
HOOK = HOOK_PATH.read_text(encoding="utf-8")
STAGE3_PATCH = STAGE3_PATCH_PATH.read_text(encoding="utf-8")
BLUETOOL_C = BLUETOOL_PATH.read_text(encoding="utf-8")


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


def strip_c_comments(src: str) -> str:
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    return src


def find_host_compilers():
    found = []
    seen = set()
    for cand in ("/usr/bin/clang", "/usr/bin/gcc", "clang", "gcc", "clang.exe"):
        path = cand if cand.startswith("/") and Path(cand).is_file() else shutil.which(cand)
        if not path or "unixnu-linux" in path or "clang-bin" in path:
            continue
        rp = str(Path(path).resolve())
        if rp not in seen:
            seen.add(rp)
            found.append(path)
    if not found:
        raise RuntimeError("host C compiler not found in PATH")
    return found


def find_host_clang() -> str:
    compilers = find_host_compilers()
    return next((c for c in compilers if "clang" in Path(c).name.lower()), compilers[0])


def run_c_test(name: str, code: str):
    compilers = find_host_compilers()
    last_out = ""
    with tempfile.TemporaryDirectory(prefix=f"t111-bt-{name}-") as td:
        src = Path(td) / f"{name}.c"
        src.write_text(code, encoding="utf-8")
        for idx, cc in enumerate(compilers):
            exe = Path(td) / f"{name}_{idx}"
            extra = ["-Wno-sign-compare", "-Wno-unknown-pragmas", "-Wno-attributes"] if "gcc" in Path(cc).name.lower() else []
            cmd = [
                cc, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", "-Wno-unused-parameter", *extra,
                "-I", str(BT_H_PATH.parent),
                str(src), "-o", str(exe),
            ]
            if not cc.lower().endswith(".exe"):
                cmd.insert(-3, "-fsanitize=address,undefined")
            subprocess.run(cmd, check=True, timeout=60)
            res = subprocess.run([str(exe)], capture_output=True, text=True, timeout=90)
            if res.returncode != 0:
                raise RuntimeError(f"{name} ({Path(cc).name}) failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
            if idx == 0:
                for ln in res.stdout.strip().splitlines():
                    if not ln.startswith("C2PY_"):
                        print(ln)
            last_out = res.stdout
    return last_out


def test_static_redlines():
    # 1. Pure LF (CR=0) on all Stage 2 + Stage 3 deliverables
    for p in (BT_H_PATH, BT_C_PATH, BTSK_C_PATH, HOOK_PATH, STAGE3_PATCH_PATH, BLUETOOL_PATH, VERIFIER_PATH, SELF_PATH):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"

    code_only = strip_c_comments(BT_C)

    # 2. ZERO ml_io_unmap
    assert "ml_io_unmap" not in code_only, "ml_io_unmap is forbidden"

    # 3. ZERO shared Wi-Fi/BT power-rail calls or RPMh / AOP rail names in executable code
    forbidden_tokens = [
        "hakios_rpmh_regulator",
        "hakios_rpmh_level",
        "hakios_rpmh_write",
        "hakios_aop_send",
        '"smpi7"',
        '"s7i"',
        '"smpd4"',
        '"smpf5"',
        '"smpg3"',
        '"ldof2"',
        '"ldof3"',
        '"ldok6"',
        '"clka1"',
        "PIN_WLAN_EN",
    ]
    for tok in forbidden_tokens:
        assert tok not in code_only, f"FORBIDDEN shared-rail token found in code: {tok}"

    # 4. ZERO forbidden PPIDs (flash 0x1ee, RTC 0x061, SDAM 0x071) written anywhere
    for bad_ppid in ("0x1ee", "0x061", "0x071"):
        assert bad_ppid not in code_only, f"FORBIDDEN PPID {bad_ppid} referenced in redwood_bt.c"

    # 5. DIG_VIN_CTL (0x41) is NEVER passed to bt_bten_write_reg
    assert "bt_bten_write_reg(REDWOOD_BT_PMIC_REG_VIN_RO" not in code_only
    assert "bt_bten_write_reg(0x41" not in code_only

    # 6. Shared SW_CTRL (gpio18) is NEVER written via bt_tlmm_set_pin
    assert "bt_tlmm_set_pin(REDWOOD_BT_GPIO_SW_CTRL" not in code_only
    assert "bt_tlmm_set_pin(18" not in code_only

    # 7. All SPMI transfers use redwood_spmi_lock / redwood_spmi_unlock via bt_spmi_lock/unlock
    assert "redwood_spmi_lock();" in code_only
    assert "redwood_spmi_unlock();" in code_only
    assert "bt_spmi_lock();" in extract_func(BT_C, "static int BT_COLD\nbt_spmi_read_once(")
    assert "bt_spmi_unlock();" in extract_func(BT_C, "static int BT_COLD\nbt_spmi_read_once(")
    assert "bt_spmi_lock();" in extract_func(BT_C, "static int BT_COLD\nbt_bten_write_reg(")
    assert "bt_spmi_unlock();" in extract_func(BT_C, "static int BT_COLD\nbt_bten_write_reg(")

    # 8. Boot default Stage 1 (redwood_bt_init) performs ZERO hardware writes & ZERO boot-arg additions
    init_fn = strip_c_comments(extract_func(BT_C, "void\nredwood_bt_init("))
    for mmio_fn in ("mmio_wr32", "ml_io_map", "bt_bten_set", "bt_se14_setup", "bt_pins_activate"):
        assert mmio_fn not in init_fn, f"redwood_bt_init must be zero-write Stage 1 (found {mmio_fn})"

    # 9. Panic / IRQ-off quiesce performs ZERO blocking lock or sleep calls
    quiesce_fn = strip_c_comments(extract_func(BT_C, "void\nredwood_bt_quiesce("))
    for bad in ("lck_mtx_lock", "IOSleep", "delay_for_interval", "redwood_spmi_lock"):
        assert bad not in quiesce_fn, f"redwood_bt_quiesce must be IRQ/panic-safe (found {bad})"
    assert "__atomic_store_n(&g_bt_leaving, 1u" in quiesce_fn

    # 10. Sysctls present and zero symbol collision with hakios_dada_wifi.c
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_bt_ctl" in code_only
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_bt_nvm" in code_only
    assert "SYSCTL_PROC(_hw, OID_AUTO, nx789j_bt_stats" in code_only
    assert 'REDWOOD_BT_PEACH_PROD_NVM_EXT   "b24"' in BT_H
    assert "hakios_bt_put" not in code_only
    assert "hakios_bt_take" not in code_only

    # 11. Minimal hook patches reference all expected kernel files cleanly
    for expected in ("bsd/dev/redwood_bt.c\tstandard", "redwood_bt_init()", "redwood_bt_stop()", "redwood_bt_quiesce()"):
        assert expected in HOOK, f"missing {expected} in bt-hook-t111.patch"
    for expected in (
        "bsd/dev/hakios_dada_btsk.c",
        "bsd/kern/kern_exec.c",
        "redwood_bt_sk_active()",
        "redwood_bt_sk_put(",
        "redwood_bt_sk_take(",
        "BlueTool:/redwood/bin/bluetool",
        "bluetoothd:BT_HCI_TRANSPORT=H4BC:POSIX;BT_CHIP=ACI~BT",
    ):
        assert expected in STAGE3_PATCH, f"missing {expected} in bt-stage3-t112.patch"
    # Wave 17: guard against regression back to H4:POSIX (23G90 H4[+0x60]==NULL braaz x0 PAC 0x105 crash)
    assert "BT_HCI_TRANSPORT=H4:POSIX" not in STAGE3_PATCH, (
        "bt-stage3-t112.patch must use H4BC:POSIX, not H4:POSIX"
    )
    srp_path = REPO / "scripts/pack/sysopt_rootfs_patch.py"
    srp_txt = srp_path.read_text(encoding="utf-8")
    assert '"BT_HCI_TRANSPORT": "H4BC:POSIX"' in srp_txt, (
        "sysopt_rootfs_patch.py must configure BT_HCI_TRANSPORT=H4BC:POSIX"
    )
    assert '"BT_HCI_TRANSPORT": "H4:POSIX"' not in srp_txt, (
        "sysopt_rootfs_patch.py must not retain legacy BT_HCI_TRANSPORT=H4:POSIX"
    )
    # Wave 17: redwood_rtc.c periph-bt FAT enumeration must stay compact (0 per-file say() spam),
    # while keeping hw.nx789j_bt_probe fat_list intact and absolute zero PMIC writes.
    rtc_path = REPO / "patches/xnu-12377/added/bsd/dev/redwood_rtc.c"
    rtc_txt = rtc_path.read_text(encoding="utf-8")
    rtc_cb = strip_c_comments(extract_func(rtc_txt, "static int\nbt_fat_enum_cb("))
    assert "say(" not in rtc_cb, "bt_fat_enum_cb must not spam console with per-file/per-dir say() lines"
    assert "ctx->files++" in rtc_cb and "ctx->dirs++" in rtc_cb and "ctx->list_pos" in rtc_cb
    assert "periph-bt: [2/4] QCC2072 BT RO (zero BT_EN/rails) FAT%u /dev/rufs_%s%s:" in rtc_txt
    assert "sysctl_nx789j_bt_probe" in rtc_txt and "g_bt.fat_list" in rtc_txt
    rtc_nocmt = strip_c_comments(rtc_txt)
    assert "ARB_CHNLS_PHYS" not in rtc_nocmt and "COMMAND_WRITE" not in rtc_nocmt

    # 12. Skywalk kpipe routes cleanly to redwood_bt_sk_{put,take} without touching s7i,
    #     supports full 2060 B A2DP/HID H4 frames, and uses atomic ring/pool lifecycle ops
    btsk_code = strip_c_comments(BTSK_C)
    assert "redwood_bt_sk_active()" in btsk_code
    assert "redwood_bt_sk_put(" in btsk_code
    assert "redwood_bt_sk_take(" in btsk_code
    assert "#define BTSK_MAX_H4_FRAME       2060u" in BTSK_C
    assert "hakios_btsk_rx_slot_cap(" in btsk_code
    assert "__atomic_load_n(&btsk_rx_pp" in btsk_code
    assert "__atomic_load_n(&btsk_rxring" in btsk_code
    assert "btsk_kick_inflight" in btsk_code and "btsk_drain_kicks_bounded" in btsk_code
    assert "btsk_conn_gen" in btsk_code

    # Wave 18 + Wave 21: BT console quiet (<=4 unique LE ADV dedup + bounded budgets) +
    # atomic kctl_up inside g_h4_lock + detached standby backoff + 16 KiB FAT16 cluster streaming + cold-boot timing
    assert "#define BT_FAT_STREAM_BUF_SZ    16384u" in BT_C, "FAT16 streaming buffer must match 16 KiB cluster size"
    assert "#define REDWOOD_BT_LOG_LOCAL_CC_MAX     1u" in BT_C
    assert "#define REDWOOD_BT_LOG_SCAN_CMD_MAX     1u" in BT_C
    assert "#define REDWOOD_BT_LOG_LE_ADV_MAX       4u" in BT_C
    assert "if (logged++ < REDWOOD_BT_LOG_LOCAL_CC_MAX)" in code_only
    for w21_tok in (
        "redwood_bt_disc_log_would_emit(",
        "redwood_bt_disc_log_record(",
        "redwood_bt_tx_wait_us(",
        "redwood_bt_rx_event_poll_us(",
        "redwood_bt_handshake_settle_ms(",
        "redwood_bt_handshake_probe_count_w23(",
        "redwood_bt_handshake_probe_timeout_ms(",
        "redwood_bt_bten_reset_pulse_ms_w23(",
        "redwood_bt_remaining_settle_ms_w23(",
        "redwood_bt_patch_batch_segs_w23(",
        "redwood_bt_stage2_evt_hdr_valid_w24(",
        "redwood_bt_remaining_deadline_ms_w24(",
        "redwood_bt_hci_reset_timeout_ms_w24(",
        "redwood_bt_hci_reset_backoff_ms_w24(",
        "bt_hci_drain_quiet_w24(",
        "REDWOOD_BT_PERI_BAUD_SETTLE_MS",
        "REDWOOD_BT_POST_NVM_SETTLE_MS",
        "REDWOOD_BT_POST_DLOG_QUIET_MS",
        "REDWOOD_BT_PATCH_BATCH_MAX_SEGS",
        "bringup_ms=%u bphase=%u/%u/%u/%u s2r=%u",
        "bt: Stage 3 serving",
    ):
        assert w21_tok in code_only, f"Wave-21/23/24 BT symbol missing: {w21_tok}"
    assert "#define REDWOOD_BT_PERI_BAUD_SETTLE_MS  5u" in BT_C
    assert "#define REDWOOD_BT_POST_NVM_SETTLE_MS   30u" in BT_C
    assert "#define REDWOOD_BT_POST_DLOG_QUIET_MS   3u" in BT_C
    assert "#define REDWOOD_BT_PATCH_BATCH_MAX_SEGS 16u" in BT_C
    kconn_fn = strip_c_comments(extract_func(BT_C, "static errno_t\nbt_kctl_connect("))
    idx_h4_lock = kconn_fn.index("lck_mtx_lock(&g_h4_lock);")
    idx_kctl_up = kconn_fn.index("__atomic_store_n(&g_bt_kctl_up, 1u")
    idx_h4_unlock = kconn_fn.index("lck_mtx_unlock(&g_h4_lock);")
    assert idx_h4_lock < idx_kctl_up < idx_h4_unlock, "g_bt_kctl_up=1 must be updated inside g_h4_lock!"
    kdisc_fn = strip_c_comments(extract_func(BT_C, "static errno_t\nbt_kctl_disconnect("))
    assert "__atomic_store_n(&g_bt_last_io_at, 0ULL" in kdisc_fn
    assert "bt_pump_sleep_us_w18(" in code_only

    # 13. BlueTool userland shim enforces Broadcom manufacturer=15, nested-dict scan overrides
    #     (verified against iOS 26 23G90 bluetoothd DebugPrefs::getBool @ 0x10005ee00), cfprefsd
    #     uid-501 cache sync, <1ms SIGTERM, nx789j_bt=0 escape hatch (s3(en=0)), 45s wait,
    #     38s idle fallback trigger, and non-zero failure reporting (no silent fake success)
    bt_tool_code = strip_c_comments(BLUETOOL_C)
    for tok in (
        '"manufacturer", 15',
        "DisableLowPowerCoreScan",
        "DisableLowPowerCoreScanWithLimitedRSSIReading",
        "DisableLEConnectionStatsV1",
        "DisableVSCScanParams",
        "DisableScanEnhancements",
        "DisableRemoveMultipleDupliateEntries",
        "KeepDupFilterWhenScanEnable",
        "DisableExtScans",
        "EnableScanCore",
        "AppleExtendedAdvertisingReport",
        "DisableADVBuffers",
        "DisableMatchBuffers",
        "DisableMatchTableConfigV2",
        "DisableMatchTableConfigV3",
        "CFPreferencesSetAppValue",
        "CFPreferencesAppSynchronize",
        "setuid(501)",
        "SIGTERM",
        "hw.nx789j_bt_stats",
        "hw.nx789j_bt_ctl",
        'strstr(stats, "s3(en=0")',
        "180u",
        "152u",
        "ready ? 0 : -1",
        "O_CLOEXEC | O_NOFOLLOW",
    ):
        assert tok in bt_tool_code, f"missing {tok} in bluetool_nx789j.c"

    # Extract kMobileBtDebugPlistXml string literal and validate exact 7-dict schema
    m_xml = re.search(r"kMobileBtDebugPlistXml\[\]\s*=\s*(.*?);\n", BLUETOOL_C, flags=re.S)
    assert m_xml is not None, "kMobileBtDebugPlistXml not found in bluetool_nx789j.c"
    parts = re.findall(r'"((?:\\.|[^"\\])*)"', m_xml.group(1))
    plist_xml = "".join(bytes(p, "utf-8").decode("unicode_escape") for p in parts)
    parsed = plistlib.loads(plist_xml.encode("utf-8"))
    assert parsed == {
        "AE": {"DisableExtScans": True},
        "LE": {
            "AppleExtendedAdvertisingReport": False,
            "DisableADVBuffers": True,
            "DisableMatchBuffers": True,
        },
        "LowPowerCoreScan": {
            "DisableLEConnectionStatsV1": True,
            "DisableLowPowerCoreScan": True,
            "DisableLowPowerCoreScanWithLimitedRSSIReading": True,
        },
        "Scan": {
            "DisableMatchTableConfigV2": True,
            "DisableMatchTableConfigV3": True,
        },
        "ScanCore": {"EnableScanCore": False},
        "ScanEnhancements": {
            "DisableRemoveMultipleDupliateEntries": True,
            "DisableScanEnhancements": True,
            "KeepDupFilterWhenScanEnable": True,
        },
        "VSCScanParams": {"DisableVSCScanParams": True},
    }, f"unexpected MobileBluetooth.debug.plist schema: {parsed}"

    # 14. Zero hardcoded fake device name in BT driver or BlueTool (belongs to SystemConfiguration)
    assert "iPhone" not in bt_tool_code, "bluetool_nx789j.c must not hardcode device name"

    # 15. bt_se14_pull never calls say() while holding g_h4_lock
    pull_fn = strip_c_comments(extract_func(BT_C, "static uint32_t\nbt_se14_pull("))
    lock_pos = pull_fn.index("lck_mtx_lock(&g_h4_lock);")
    unlock_pos = pull_fn.index("lck_mtx_unlock(&g_h4_lock);")
    assert "say(" not in pull_fn[lock_pos:unlock_pos], "bt_se14_pull must never call say() under g_h4_lock"

    # 16. trial-116 A2DP/HFP/HID readiness: UART_PARAM_RFR_OPEN, 2060 B H4 frame, 32 KiB ring,
    #     Peach PERI 0x31/0x34 protocol, termios ABI, and zero chip I/O under g_h4_lock
    assert "UART_PARAM_RFR_OPEN" in code_only and "(1u << 7)" in code_only
    assert "#define REDWOOD_BT_H4_MAX_FRAME         2060u" in BT_H
    assert "#define BT_H4_RING_CAP          (32u << 10)" in code_only
    assert "#define QCA_PERI_PKT_CMD                0x31u" in BT_H
    assert "#define QCA_PERI_PKT_EVT                0x34u" in BT_H
    assert "struct bt_termios64" in code_only and "BT_TIOCGETA" in code_only
    disp_fn = strip_c_comments(extract_func(BT_C, "static bool\nbt_h4_dispatch_tx("))
    d_lock = disp_fn.index("lck_mtx_lock(&g_h4_lock);")
    d_unlock = disp_fn.index("lck_mtx_unlock(&g_h4_lock);")
    assert "bt_h4_send_chip" not in disp_fn[d_lock:d_unlock]
    assert "say(" not in disp_fn[d_lock:d_unlock]

    # 17. Phase B1+B2 full-stack invariants: early deterministic MAC pre-publish, kctl ready barrier,
    #     ACL/SCO/ISO link tracking & audio-route integration export
    assert "redwood_bt_early_bdaddr(" in code_only
    assert "redwood_bt_sk_is_serving(" in code_only
    assert "redwood_bt_get_audio_link(" in code_only
    assert "g_bt.s3_kctl_waits" in code_only

    # 18. Wave-15 hardening invariants: 0x01ffffffu RX FIFO word-count mask (bit 28 excluded!),
    #     M+S engine stop on baud switch, GENI S_IRQ drain clear, split-chunk H4 command reassembly,
    #     and HCI_Reset clearing s3_scan_en_mode.
    kctl_conn_fn = strip_c_comments(extract_func(BT_C, "static errno_t\nbt_kctl_connect("))
    assert "0x01ffffffu" in kctl_conn_fn and "0x0fffffffu" not in kctl_conn_fn
    reconf_fn = strip_c_comments(extract_func(BT_C, "static int BT_COLD\nbt_se14_reconfig_baud("))
    assert "bt_se14_stop_m_cmd();" in reconf_fn and "bt_se14_stop_s_cmd();" in reconf_fn
    assert "redwood_bt_se14_s_irq_plan(" in pull_fn
    assert "redwood_bt_h4_tx_step_ex(" in disp_fn
    obs_fn = strip_c_comments(extract_func(BT_C, "static void\nbt_h4_observe_tx_cmd("))
    assert "__atomic_store_n(&g_bt.s3_scan_en_mode, 0u" in obs_fn

    # 19. Wave-16 BT 5.4 LE/SCO reconnect & disconnect cleanup invariants:
    #     LE Enhanced Conn Complete v2 (0x29), Sync Conn Changed (0x2d), per-SCO tracker,
    #     multi-disconnect burst list, blocking g_bt_lock in bt_kctl_connect, cdev close cleanup,
    #     and BlueTool zero-link instant local route recovery.
    assert "QCA_HCI_LE_SUB_ENH_CONN_COMP_V2" in code_only
    assert "QCA_HCI_EVT_SYNC_CONN_CHANGED" in code_only
    assert "struct redwood_bt_link_tracker" in code_only
    assert "redwood_bt_filter_rx_stream_ex(" in code_only
    assert "redwood_bt_link_tracker_saw_disconn(" in code_only
    assert "lck_mtx_lock(&g_bt_lock);" in kctl_conn_fn and "lck_mtx_try_lock(&g_bt_lock)" not in kctl_conn_fn
    dev_close_fn = strip_c_comments(extract_func(BT_C, "static int\nbt_dev_close("))
    assert "bt_h4_ring_reset();" in dev_close_fn
    assert "all_links_gone" in bt_tool_code

    # 20. Wave-20 LE scan power/ADV dedup + H4 ring frame alignment + Skywalk lost-wakeup
    #     guard + BlueTool fast-reconnect invariants (0 new boot-args, FP_ARITH=0).
    for tok in (
        "redwood_bt_rx_adv_admit(",
        "redwood_bt_h4_ring_push(",
        "redwood_bt_h4_ring_take_aligned(",
        "bt_pump_sleep_us_w20(",
        "s3_inq_active",
        "s3_adv_filtered",
        "s3_h4_ring_hwm",
    ):
        assert tok in code_only, f"Wave-20 missing {tok} in redwood_bt.c"
    assert "btsk_kick_missed" in btsk_code
    for tok in (
        "ensure_bt_scan_debug_prefs_if_needed(",
        "bluetool_ctl_trigger_accepted(",
        "bluetool_ready_wait_step_us(",
        "bluetool_route_poll_interval_ms_w20(",
        "bt_route_notify_xpc_event(",
        "bluetool_should_sync_cfprefsd(",
        "com.redwood.bluetool.xpc",
        "XPC_TYPE_ERROR",
        "xpc_connection_cancel(",
    ):
        assert tok in bt_tool_code, f"Wave-20/22 missing {tok} in bluetool_nx789j.c"
    # Wave-25: strict zero fork()/vfork() in bluetool_nx789j.c (fixes ObjC +[NSString initialize]
    # fork-safety SIGABRT namespace=8 code=0x1 via posix_spawn self-reexec --sync-cfprefsd)
    assert "fork(" not in bt_tool_code, "Wave-25 forbids fork() in bluetool_nx789j.c (must use posix_spawn self-reexec)"
    assert "vfork(" not in bt_tool_code, "Wave-25 forbids vfork() in bluetool_nx789j.c"
    for tok in (
        '__asm__("_posix_spawn")',
        "bt_posix_spawn(",
        "_NSGetExecutablePath(",
        '"--sync-cfprefsd"',
        "bluetool_is_cfprefsd_helper_argv_w25(",
        "bluetool_select_self_exec_path_w25(",
        "run_cfprefsd_helper_mode(",
    ):
        assert tok in bt_tool_code, f"Wave-25 missing {tok} in bluetool_nx789j.c"
    w20_pure_bt = strip_c_comments(
        BT_C[BT_C.index("#define REDWOOD_BT_ADV_CACHE_SLOTS"):BT_C.index("static bool\nredwood_bt_inspect_acl_audio(")]
        + "\n" + extract_func(BT_C, "static inline uint32_t\nbt_pump_sleep_us_w20(")
    )
    assert not re.search(r"\b(float|double)\b", w20_pure_bt), "FP type found in Wave-20 BT kernel helpers"

    print("[PASS] Static redline, s7i protection, SPMI-lock, 7-dict debug plist & Phase B1/B2/Wave-15/16/20 checks (20/20 PASS)")


def test_suite_protocol_and_policy():
    funcs = [
        extract_func(BT_C, "static inline uint16_t\nbt_le16("),
        extract_func(BT_C, "static inline uint32_t\nbt_le32("),
        extract_func(BT_C, "static bool\nredwood_bt_spmi_write_allowed("),
        extract_func(BT_C, "static bool\nredwood_bt_is_peach_no_fc48_tuple("),
        extract_func(BT_C, "static bool\nredwood_bt_calc_baud_cfg("),
        extract_func(BT_C, "static bool\nredwood_bt_parse_edl_version("),
        extract_func(BT_C, "static bool\nredwood_bt_parse_edl_board_id("),
        extract_func(BT_C, "static bool\nredwood_bt_parse_edl_build_info("),
        extract_func(BT_C, "static bool\nredwood_bt_parse_hci_local_ver("),
        extract_func(BT_C, "static bool\nredwood_bt_parse_hci_bdaddr("),
        extract_func(BT_C, "static int\nredwood_bt_validate_patch_hdr("),
        extract_func(BT_C, "static int\nredwood_bt_patch_nvm_blob("),
        extract_func(BT_C, "static int\nredwood_bt_pack_tlv_segment("),
        extract_func(BT_C, "static void\nredwood_bt_format_fw_names("),
        extract_func(BT_C, "static bool\nredwood_bt_nvm_ext_valid("),
        extract_func(BT_C, "static void\nredwood_bt_select_nvm_candidates("),
        extract_func(BT_C, "static void\nredwood_bt_derive_fallback_bdaddr("),
        extract_func(BT_C, "static void\nredwood_bt_early_bdaddr("),
        extract_func(BT_C, "static bool\nredwood_bt_vsc_build_reply("),
        extract_func(BT_C, "static bool\nredwood_bt_h4_rx_feed_byte("),
        extract_func(BT_C, "static void\nredwood_bt_build_peri_baud_cmd("),
        extract_func(BT_C, "static bool\nredwood_bt_parse_peri_event("),
        extract_func(BT_C, "static bool\nredwood_bt_h4_tx_step("),
        BT_C[BT_C.index("struct redwood_bt_h4_cmd_reasm {"):BT_C.index("static bool\nredwood_bt_h4_tx_step_ex(")],
        extract_func(BT_C, "static bool\nredwood_bt_h4_tx_step_ex("),
        extract_func(BT_C, "static inline uint32_t\nredwood_bt_se14_s_irq_plan("),
        BT_C[BT_C.index("#define REDWOOD_BT_ADV_CACHE_SLOTS"):BT_C.index("static bool\nredwood_bt_rx_adv_admit(")],
        extract_func(BT_C, "static bool\nredwood_bt_rx_adv_admit("),
        extract_func(BT_C, "static inline void\nredwood_bt_h4_ring_push("),
        extract_func(BT_C, "static uint32_t\nredwood_bt_h4_ring_peek_frame_len("),
        extract_func(BT_C, "static uint32_t\nredwood_bt_h4_ring_take_aligned("),
        extract_func(BT_C, "static bool\nredwood_bt_inspect_acl_audio("),
        extract_func(BT_C, "static uint8_t\nredwood_bt_compute_hfp_codec("),
        extract_func(BT_C, "static uint8_t\nredwood_bt_compute_route_hint("),
        extract_func(BT_C, "static inline bool\nbt_ascii_ieq_at("),
        extract_func(BT_C, "static void\nredwood_bt_sanitize_log_name("),
        extract_func(BT_C, "static void\nredwood_bt_parse_ad_summary("),
        extract_func(BT_C, "static bool\nbt_handle_list_contains("),
        extract_func(BT_C, "static void\nbt_handle_list_add("),
        extract_func(BT_C, "static bool\nbt_handle_list_remove("),
        BT_C[BT_C.index("#define REDWOOD_BT_BURST_DISCONN_CAP"):BT_C.index("static void\nredwood_bt_rx_filter_clear_links(")],
        extract_func(BT_C, "static void\nredwood_bt_rx_filter_clear_links("),
        extract_func(BT_C, "static void\nredwood_bt_filter_rx_stream_ex("),
        extract_func(BT_C, "static void\nredwood_bt_filter_rx_stream("),
        extract_func(BT_C, "static inline uint32_t\nbt_pump_sleep_us("),
        extract_func(BT_C, "static inline uint32_t\nbt_pump_sleep_us_v26("),
        extract_func(BT_C, "static inline uint32_t\nbt_pump_dark_leeway_us("),
        extract_func(BT_C, "static inline uint32_t\nbt_pump_voice_cap_us("),
        extract_func(BT_C, "static inline uint32_t\nbt_pump_sleep_us_w14("),
        extract_func(BT_C, "static inline uint32_t\nbt_pump_sleep_us_w18("),
        extract_func(BT_C, "static inline uint32_t\nbt_pump_sleep_us_w20("),
        BT_C[BT_C.index("struct redwood_bt_disc_log_filter {"):BT_C.index("/*\n * Wave-20 LE Advertising Report")],
        extract_func(BLUETOOL_C, "static bool\nbluetool_plist_needs_upgrade("),
        extract_func(BLUETOOL_C, "static inline bool\nbluetool_should_sync_cfprefsd("),
        extract_func(BLUETOOL_C, "static inline bool\nbluetool_is_cfprefsd_helper_argv_w25("),
        extract_func(BLUETOOL_C, "static inline const char *\nbluetool_select_self_exec_path_w25("),
        BLUETOOL_C[BLUETOOL_C.index("enum bt_wait_action {"):BLUETOOL_C.index("static bool\nensure_kernel_bt_ready(")],
        BLUETOOL_C[BLUETOOL_C.index("#define BT_ROUTE_POLL_ACTIVE_MS"):BLUETOOL_C.index("static void\nwrite_bt_audio_state_file(")],
        extract_func(BLUETOOL_C, "static void\nbluetool_bt_audio_route_commit("),
    ]

    code = r'''
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef EFTYPE
#define EFTYPE 79
#endif
#define BT_NVM_MAX_FILE_SZ   (64u << 10)
#define BT_PATCH_MAX_FILE_SZ (1u << 20)
#define BT_DARK_IDLE_DEFAULT_MS 200u
#define BT_DARK_IDLE_MIN_MS     45u
#define BT_DARK_IDLE_MAX_MS     500u
#define GENI_IRQ_CMD_DONE       (1u << 0)
#define GENI_IRQ_CMD_CANCEL     (1u << 2)
#define GENI_IRQ_CMD_ABORT      (1u << 5)
#define GENI_S_IRQ_RX_FIFO_RD_ERR   (1u << 24)
#define GENI_S_IRQ_RX_FIFO_WR_ERR   (1u << 25)
#define GENI_S_IRQ_RX_FIFO_WM       (1u << 26)
#define GENI_S_IRQ_RX_FIFO_LAST     (1u << 27)
#define GENI_S_IRQ_RX_DRAIN_MASK    (GENI_S_IRQ_RX_FIFO_RD_ERR | GENI_S_IRQ_RX_FIFO_WR_ERR | \
                                     GENI_S_IRQ_RX_FIFO_WM | GENI_S_IRQ_RX_FIFO_LAST)
#define REDWOOD_BT_H4_CMD_MAX_LEN   259u
#define REDWOOD_BT_LOG_LE_ADV_MAX   4u
#define REDWOOD_BT_PATCH_BATCH_MAX_SEGS 16u
#define QCA_HCI_EVT_SYNC_CONN_CHANGED   0x2du
#define QCA_HCI_LE_SUB_ENH_CONN_COMP_V2 0x29u
#include "redwood_bt.h"

''' + "\n".join(funcs) + r'''

static void put_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

int main(void) {
    /* 1. SPMI write policy: ONLY 0x58a + APSS(0) + GPIO(0x10/0x10..0x13) + regs {0x40,0x42,0x44,0x46} */
    assert(redwood_bt_spmi_write_allowed(0x58a, 0, 0x10, 0x13, 0x40));
    assert(redwood_bt_spmi_write_allowed(0x58a, 0, 0x10, 0x13, 0x42));
    assert(redwood_bt_spmi_write_allowed(0x58a, 0, 0x10, 0x13, 0x44));
    assert(redwood_bt_spmi_write_allowed(0x58a, 0, 0x10, 0x13, 0x46));
    assert(!redwood_bt_spmi_write_allowed(0x58a, 0, 0x10, 0x13, 0x41)); /* DIG_VIN_CTL (0x02) FORBIDDEN! */
    assert(!redwood_bt_spmi_write_allowed(0x58a, 0, 0x10, 0x13, 0x45)); /* DRV_CTL not whitelisted */
    assert(!redwood_bt_spmi_write_allowed(0x58a, 1, 0x10, 0x13, 0x44)); /* non-APSS owner FORBIDDEN */
    assert(!redwood_bt_spmi_write_allowed(0x58a, 0, 0x18, 0x07, 0x44)); /* non-GPIO peripheral FORBIDDEN */
    assert(!redwood_bt_spmi_write_allowed(0x58d, 0, 0x10, 0x13, 0x44)); /* BT_FMD read-only */
    assert(!redwood_bt_spmi_write_allowed(0x1ee, 0, 0x10, 0x13, 0x44)); /* Flash LED FORBIDDEN */
    assert(!redwood_bt_spmi_write_allowed(0x061, 0, 0x10, 0x13, 0x44)); /* PMK8550 RTC FORBIDDEN */
    assert(!redwood_bt_spmi_write_allowed(0x071, 0, 0x10, 0x13, 0x44)); /* PMK8550 SDAM FORBIDDEN */
    assert(!redwood_bt_spmi_write_allowed(0x826, 0, 0x10, 0x13, 0x44)); /* PM8550VE SMPS s7i FORBIDDEN */

    /* 2. SM8750 GCC wrap2_s6 + GENI SE14 baudrate / divider calculation */
    struct redwood_bt_uart_clk_cfg clk;
    assert(redwood_bt_calc_baud_cfg(115200u, 16u, &clk));
    assert(clk.src_hz == 7372800u && clk.src_sel == 6u && clk.m == 384u && clk.n == 15625u && clk.d == 15625u);
    assert(clk.divider == 4u && clk.qca_baud_code == QCA_BAUDRATE_115200);
    assert((300000000ULL * clk.m) / clk.n == (uint64_t)clk.baud * clk.oversampling * clk.divider);

    assert(redwood_bt_calc_baud_cfg(115200u, 32u, &clk));
    assert(clk.divider == 2u && clk.src_hz == 7372800u);

    assert(redwood_bt_calc_baud_cfg(3200000u, 16u, &clk));
    assert(clk.src_hz == 102400000u && clk.src_sel == 6u && clk.m == 128u && clk.n == 375u && clk.d == 375u);
    assert(clk.divider == 2u && clk.qca_baud_code == QCA_BAUDRATE_3200000);
    assert((300000000ULL * clk.m) / clk.n == (uint64_t)clk.baud * clk.oversampling * clk.divider);

    assert(redwood_bt_calc_baud_cfg(3200000u, 32u, &clk));
    assert(clk.divider == 1u && clk.src_hz == 102400000u);

    assert(redwood_bt_calc_baud_cfg(921600u, 16u, &clk) && clk.divider == 2u);
    assert(redwood_bt_calc_baud_cfg(3000000u, 16u, &clk) && clk.divider == 2u);
    assert(!redwood_bt_calc_baud_cfg(57600u, 16u, &clk));   /* unsupported */
    assert(!redwood_bt_calc_baud_cfg(3200000u, 8u, &clk));  /* invalid oversampling */

    /* 3. EDL_PATCH_VER_REQ parsing (Ganges v2.0 + v1.0 + malformed rejection) */
    uint8_t ver_ev[21] = {
        0x04, 0x0e, 0x12, 0x01, 0x00, 0xfc, 0x00, 0x19, 0x00,
        0x21, 0x00, 0x00, 0x00, /* product_id = 0x21 */
        0x00, 0x00,             /* patch_ver = 0 */
        0x00, 0x02,             /* rom_ver = 0x0200 */
        0x00, 0x02, 0x21, 0x40  /* soc_id = 0x40210200 */
    };
    struct redwood_bt_edl_version v;
    assert(redwood_bt_parse_edl_version(ver_ev, sizeof(ver_ev), &v));
    assert(v.product_id == 0x21u && v.rom_ver == 0x0200u && v.soc_id == 0x40210200u);
    assert(v.soc_ver == 0x02000200u && v.rom_ver_byte == 0x20u && v.peach_no_fc48 == true);
    assert(!redwood_bt_parse_edl_version(ver_ev, 20u, &v)); /* truncated */
    ver_ev[7] = 0x18;
    assert(!redwood_bt_parse_edl_version(ver_ev, sizeof(ver_ev), &v)); /* wrong rtype */

    /* Non-Peach WCN7850 v2.1 tuple */
    uint8_t ver_wcn[21] = {
        0x04, 0x0e, 0x12, 0x01, 0x00, 0xfc, 0x00, 0x19, 0x00,
        0x17, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x02, 0x00, 0x02, 0x17, 0x40
    };
    assert(redwood_bt_parse_edl_version(ver_wcn, sizeof(ver_wcn), &v));
    assert(v.rom_ver_byte == 0x21u && v.peach_no_fc48 == false);

    /* 4. EDL_GET_BID_REQ, EDL_GET_BUILD_INFO, HCI_Read_Local_Version, HCI_Read_BD_ADDR */
    uint8_t bid_ev[11] = { 0x04, 0x0e, 0x08, 0x01, 0x00, 0xfc, 0x00, 0x23, 0x00, 0x00, 0x2a };
    uint16_t bid = 0;
    assert(redwood_bt_parse_edl_board_id(bid_ev, sizeof(bid_ev), &bid) && bid == 0x002au);
    assert(!redwood_bt_parse_edl_board_id(bid_ev, 10u, &bid));

    uint8_t bld_ev[20] = { 0x04, 0x0e, 0x11, 0x01, 0x00, 0xfc, 0x00, 0x20, 0x09, 'G','N','G','-','2','0','"','\n','!' };
    char bld[32];
    assert(redwood_bt_parse_edl_build_info(bld_ev, 18u, bld, sizeof(bld)));
    assert(strcmp(bld, "GNG-20  !") == 0);

    uint8_t lver_ev[15] = { 0x04, 0x0e, 0x0c, 0x01, 0x01, 0x10, 0x00, 13, 0x34, 0x12, 13, 0x1d, 0x00, 0x78, 0x56 };
    struct redwood_bt_hci_local_ver lv;
    assert(redwood_bt_parse_hci_local_ver(lver_ev, sizeof(lver_ev), &lv));
    assert(lv.hci_ver == 13u && lv.hci_rev == 0x1234u && lv.lmp_ver == 13u && lv.manufacturer == 0x001du && lv.lmp_subver == 0x5678u);

    uint8_t bda_ev[13] = { 0x04, 0x0e, 0x0a, 0x01, 0x09, 0x10, 0x00, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11 };
    uint8_t disp[6];
    bool is_ph = false;
    assert(redwood_bt_parse_hci_bdaddr(bda_ev, sizeof(bda_ev), disp, &is_ph));
    assert(disp[0] == 0x11 && disp[5] == 0x66 && is_ph == false);
    uint8_t bda_ph[13] = { 0x04, 0x0e, 0x0a, 0x01, 0x09, 0x10, 0x00, 0x00, 0xbd, 0x00, 0x00, 0xbd, 0x00 };
    assert(redwood_bt_parse_hci_bdaddr(bda_ph, sizeof(bda_ph), disp, &is_ph) && is_ph == true);

    /* 5. TLV & ELF (.mbn) rampatch header validation + 243-byte segment packing */
    uint8_t elf_hdr[64] = { 0x7f, 'E', 'L', 'F', 1, 1, 1, 0 };
    uint8_t dm = 0xff;
    assert(redwood_bt_validate_patch_hdr(QCA_ELF_TYPE_PATCH, elf_hdr, sizeof(elf_hdr), 173140u, &dm) == 0);
    assert(dm == QCA_SKIP_EVT_VSE_CC);
    elf_hdr[0] = 0x00;
    assert(redwood_bt_validate_patch_hdr(QCA_ELF_TYPE_PATCH, elf_hdr, sizeof(elf_hdr), 173140u, &dm) == EFTYPE);

    uint8_t tlv_hdr[64] = { 0 };
    put_le32(tlv_hdr, (225096u << 8) | QCA_TLV_TYPE_PATCH);
    tlv_hdr[14] = QCA_SKIP_EVT_VSE_CC;
    assert(redwood_bt_validate_patch_hdr(QCA_TLV_TYPE_PATCH, tlv_hdr, sizeof(tlv_hdr), 225100u, &dm) == 0);
    assert(dm == QCA_SKIP_EVT_VSE_CC);
    tlv_hdr[14] = 9u;
    assert(redwood_bt_validate_patch_hdr(QCA_TLV_TYPE_PATCH, tlv_hdr, sizeof(tlv_hdr), 225100u, &dm) == EINVAL);

    uint8_t seg_in[243], pkt[256];
    uint32_t pkt_len = 0;
    for (unsigned i = 0; i < 243u; i++) seg_in[i] = (uint8_t)(i ^ 0x5au);
    assert(redwood_bt_pack_tlv_segment(seg_in, 243u, pkt, sizeof(pkt), &pkt_len) == 0);
    assert(pkt_len == 249u && pkt[0] == 0x01 && pkt[1] == 0x00 && pkt[2] == 0xfc && pkt[3] == 245u && pkt[4] == 0x1e && pkt[5] == 243u);
    assert(memcmp(pkt + 6, seg_in, 243u) == 0);
    assert(redwood_bt_pack_tlv_segment(seg_in, 0u, pkt, sizeof(pkt), &pkt_len) == EINVAL);
    assert(redwood_bt_pack_tlv_segment(seg_in, 244u, pkt, sizeof(pkt), &pkt_len) == EINVAL);
    assert(redwood_bt_pack_tlv_segment(seg_in, 10u, pkt, 15u, &pkt_len) == ENOSPC);

    /* 6. NVM TLV patching (direct type=2 AND wrapped type=4->2, plus malformed bounds rejection) */
    uint8_t nvm[128] = { 0 };
    /* Enclosing type=4 header + inner type=2 header containing tags 2 (6B), 17 (4B), 27 (1B) */
    uint32_t inner_len = (12u + 6u) + (12u + 4u) + (12u + 1u); /* 47 bytes */
    put_le32(nvm + 0, ((4u + inner_len) << 8) | QCA_TLV_TYPE_NVM_WRAP);
    put_le32(nvm + 4, (inner_len << 8) | QCA_TLV_TYPE_NVM);
    uint8_t *t = nvm + 8;
    /* Tag 2: BD_ADDR */
    put_le16(t + 0, QCA_EDL_TAG_ID_BD_ADDR); put_le16(t + 2, 6u);
    t[12] = 0xaa; t[13] = 0xbb; t[14] = 0xcc; t[15] = 0xdd; t[16] = 0xee; t[17] = 0xff;
    t += 18;
    /* Tag 17: HCI transport (IBS=0x80 set, baud=0x00) */
    put_le16(t + 0, QCA_EDL_TAG_ID_HCI); put_le16(t + 2, 4u);
    t[12] = 0x85; t[13] = 0x00; t[14] = 0x01; t[15] = 0x02;
    t += 16;
    /* Tag 27: Deep sleep (bit 0 set) */
    put_le16(t + 0, QCA_EDL_TAG_ID_DEEP_SLEEP); put_le16(t + 2, 1u);
    t[12] = 0x03;

    struct redwood_bt_nvm_info ninfo;
    assert(redwood_bt_patch_nvm_blob(nvm, 8u + inner_len, QCA_BAUDRATE_3200000, true, true, NULL, &ninfo) == 0);
    assert(ninfo.total_tags == 3u && ninfo.has_bdaddr_tag && !ninfo.patched_bdaddr_tag &&
           ninfo.patched_hci_tag && ninfo.patched_ds_tag);
    assert(ninfo.nvm_bdaddr_le[0] == 0xaa && ninfo.nvm_bdaddr_le[5] == 0xff);
    assert(ninfo.old_hci_flags == 0x85 && ninfo.new_hci_flags == 0x05);
    assert(ninfo.old_hci_baud == 0x00 && ninfo.new_hci_baud == QCA_BAUDRATE_3200000);
    assert(ninfo.old_ds_flags == 0x03 && ninfo.new_ds_flags == 0x02);
    assert(nvm[8 + 18 + 12] == 0x05 && nvm[8 + 18 + 13] == QCA_BAUDRATE_3200000);
    assert(nvm[8 + 18 + 16 + 12] == 0x02);
    /* Override Tag 2 BD_ADDR in RAM so controller MAC survives subsequent HCI_Reset */
    const uint8_t ov_mac[6] = { 0x69, 0xab, 0xf2, 0x9e, 0x78, 0x02 };
    assert(redwood_bt_patch_nvm_blob(nvm, 8u + inner_len, QCA_BAUDRATE_115200, true, true, ov_mac, &ninfo) == 0);
    assert(ninfo.patched_bdaddr_tag && ninfo.nvm_bdaddr_le[0] == 0xaa && memcmp(nvm + 8 + 12, ov_mac, 6u) == 0);
    /* Corrupt tag_len overflowing inner_len must be rejected */
    put_le16(nvm + 8 + 2, 999u);
    assert(redwood_bt_patch_nvm_blob(nvm, 8u + inner_len, QCA_BAUDRATE_115200, true, true, NULL, &ninfo) == EINVAL);

    /* 7. Firmware filename selection */
    char f1[32], f2[32], f3[32], f4[32];
    redwood_bt_format_fw_names("gng", 0x20u, 0x002au, f1, sizeof(f1), f2, sizeof(f2), f3, sizeof(f3), f4, sizeof(f4));
    assert(strcmp(f1, "gngbtfw20.tlv") == 0 && strcmp(f2, "gngbtfw20.mbn") == 0);
    assert(strcmp(f3, "gngbtnv20.b2a") == 0 && strcmp(f4, "gngbtnv20.bin") == 0);
    redwood_bt_format_fw_names("gng", 0x10u, 0xffffu, f1, sizeof(f1), f2, sizeof(f2), f3, sizeof(f3), f4, sizeof(f4));
    assert(strcmp(f1, "gngbtfw10.tlv") == 0 && f3[0] == '\0' && strcmp(f4, "gngbtnv10.bin") == 0);

    /* 8. Stage 3: deterministic fallback BD_ADDR (locally-administered unicast) */
    uint8_t fb1[6], fb2[6];
    redwood_bt_derive_fallback_bdaddr(&v, fb1);
    redwood_bt_derive_fallback_bdaddr(&v, fb2);
    assert(memcmp(fb1, fb2, 6u) == 0);
    assert((fb1[0] & 0x03u) == 0x02u); /* bit1=1 locally-admin, bit0=0 unicast */
    assert(fb1[1] == 0x78u && fb1[2] == 0x9eu);

    /* 9. Stage 3: Broadcom/Apple VSC & iOS 26 bluetoothd HCI shim */
    uint8_t ev16[16];
    uint32_t ev_len = 0;
    /* 9a. Broadcom/Apple OGF 0x3f VSC -> 16-byte CC echoing pkt[4] + 8 zero bytes */
    uint8_t vsc_cmd[6] = { 0x01, 0xd7, 0xfd, 0x02, 0x3a, 0x99 };
    assert(redwood_bt_vsc_build_reply(vsc_cmd, sizeof(vsc_cmd), false, NULL, 0, NULL, 0, ev16, &ev_len));
    assert(ev_len == 16u && ev16[0] == 0x04 && ev16[1] == 0x0e && ev16[2] == 13u &&
           ev16[4] == 0xd7 && ev16[5] == 0xfd && ev16[6] == 0x00 && ev16[7] == 0x3a);
    for (unsigned k = 8u; k < 16u; k++) assert(ev16[k] == 0x00u);
    /* 9b. dadabt_short override collapses VSC to 7-byte status-only CC */
    uint16_t short_list[1] = { 0xfdd7u };
    assert(redwood_bt_vsc_build_reply(vsc_cmd, sizeof(vsc_cmd), false, NULL, 0, short_list, 1u, ev16, &ev_len));
    assert(ev_len == 7u && ev16[2] == 4u && ev16[6] == 0x00u);
    /* 9c. pass_all_vsc=true passes VSC through */
    assert(!redwood_bt_vsc_build_reply(vsc_cmd, sizeof(vsc_cmd), true, NULL, 0, NULL, 0, ev16, &ev_len));
    /* 9d. Read Default Erroneous Data Reporting (0x0c5a) -> 8-byte CC with setting=0x00 */
    uint8_t rd_err[4] = { 0x01, 0x5a, 0x0c, 0x00 };
    assert(redwood_bt_vsc_build_reply(rd_err, sizeof(rd_err), false, NULL, 0, NULL, 0, ev16, &ev_len));
    assert(ev_len == 8u && ev16[2] == 5u && ev16[4] == 0x5a && ev16[5] == 0x0c && ev16[6] == 0x00 && ev16[7] == 0x00);
    /* 9e. 0x0c5b and 4 iOS 26 bluetoothd LE opcodes -> 7-byte status=0 CC;
     *     0x204a (LE_Read_Periodic_Advertiser_List_Size) -> 8-byte CC (status=0, size=0) */
    uint16_t fake_ops[5] = { 0x0c5bu, 0x2074u, 0x207du, 0x2031u, 0x2024u };
    for (unsigned i = 0; i < 5u; i++) {
        uint8_t cmd[4] = { 0x01, (uint8_t)fake_ops[i], (uint8_t)(fake_ops[i] >> 8), 0x00 };
        assert(redwood_bt_vsc_build_reply(cmd, sizeof(cmd), false, NULL, 0, NULL, 0, ev16, &ev_len));
        assert(ev_len == 7u && ev16[2] == 4u && ev16[4] == cmd[1] && ev16[5] == cmd[2] && ev16[6] == 0x00);
    }
    uint8_t rd_per_sz[4] = { 0x01, 0x4a, 0x20, 0x00 };
    assert(redwood_bt_vsc_build_reply(rd_per_sz, sizeof(rd_per_sz), false, NULL, 0, NULL, 0, ev16, &ev_len));
    assert(ev_len == 8u && ev16[2] == 5u && ev16[4] == 0x4a && ev16[5] == 0x20 && ev16[6] == 0x00 && ev16[7] == 0x00);
    /* 9f. Real standard HCI commands & ACL packets are NOT intercepted */
    uint8_t hci_rst[4] = { 0x01, 0x03, 0x0c, 0x00 };
    uint8_t le_scan[6] = { 0x01, 0x0c, 0x20, 0x02, 0x01, 0x00 };
    uint8_t acl_pkt[8] = { 0x02, 0x01, 0x20, 0x03, 0x00, 0xfc, 0xfd, 0xfe };
    assert(!redwood_bt_vsc_build_reply(hci_rst, sizeof(hci_rst), false, NULL, 0, NULL, 0, ev16, &ev_len));
    assert(!redwood_bt_vsc_build_reply(le_scan, sizeof(le_scan), false, NULL, 0, NULL, 0, ev16, &ev_len));
    assert(!redwood_bt_vsc_build_reply(acl_pkt, sizeof(acl_pkt), false, NULL, 0, NULL, 0, ev16, &ev_len));

    /* 10. Stage 3: H4-frame-aware RX stream filter (0x1002 octet 18 |= 0x0c + ACL framing immunity
     *     + refusal/LE-adv/inquiry observers across 1-byte splits) */
    struct redwood_bt_rx_filter_state flt;
    memset(&flt, 0, sizeof(flt));
    uint8_t supp_ev[71];
    memset(supp_ev, 0, sizeof(supp_ev));
    supp_ev[0] = 0x04; supp_ev[1] = 0x0e; supp_ev[2] = 0x44;
    supp_ev[3] = 0x01; supp_ev[4] = 0x02; supp_ev[5] = 0x10; supp_ev[6] = 0x00;
    supp_ev[7 + 18] = 0x01; /* bit 0 already set -> must become 0x0d */
    /* Feed 1 byte at a time to stress chunk-boundary matching */
    for (unsigned i = 0; i < sizeof(supp_ev); i++) {
        redwood_bt_filter_rx_stream(&flt, supp_ev + i, 1u);
    }
    assert(flt.supp_patched == 1u && supp_ev[7 + 18] == 0x0du && flt.refused_cnt == 0u);
    /* Feed ACL packet whose payload embeds a fake 0x04 refused-CC byte sequence -> MUST be ignored & untouched! */
    uint8_t acl_tricky[12] = { 0x02, 0x01, 0x20, 0x07, 0x00, 0x04, 0x0e, 0x04, 0x01, 0x99, 0x20, 0x01 };
    uint8_t acl_copy[12];
    memcpy(acl_copy, acl_tricky, sizeof(acl_tricky));
    for (unsigned i = 0; i < sizeof(acl_copy); i++) {
        redwood_bt_filter_rx_stream(&flt, acl_copy + i, 1u);
    }
    assert(memcmp(acl_copy, acl_tricky, sizeof(acl_tricky)) == 0 && flt.refused_cnt == 0u);
    /* Feed refused Command Complete (0x2099 status=0x01) + refused Command Status (0x0405 status=0x11) */
    uint8_t ref_cc[7] = { 0x04, 0x0e, 0x04, 0x01, 0x99, 0x20, 0x01 };
    uint8_t ref_cs[7] = { 0x04, 0x0f, 0x04, 0x11, 0x01, 0x05, 0x04 };
    redwood_bt_filter_rx_stream(&flt, ref_cc, 3u);
    redwood_bt_filter_rx_stream(&flt, ref_cc + 3u, 4u);
    assert(flt.refused_cnt == 1u && flt.last_refused_op == 0x2099u && flt.last_refused_st == 0x01u);
    redwood_bt_filter_rx_stream(&flt, ref_cs, sizeof(ref_cs));
    assert(flt.refused_cnt == 2u && flt.last_refused_op == 0x0405u && flt.last_refused_st == 0x11u);
    /* Feed LE Advertising Report (sub 0x02) + LE Extended Adv Report (sub 0x0d) across 1-byte splits */
    uint8_t le_adv[10] = { 0x04, 0x3e, 0x07, 0x02, 0x01, 0x00, 0x01, 0xaa, 0xbb, 0xcc };
    uint8_t le_ext[10] = { 0x04, 0x3e, 0x07, 0x0d, 0x01, 0x13, 0x00, 0x11, 0x22, 0x33 };
    uint8_t le_adv_orig[10], le_ext_orig[10];
    memcpy(le_adv_orig, le_adv, sizeof(le_adv));
    memcpy(le_ext_orig, le_ext, sizeof(le_ext));
    for (unsigned i = 0; i < sizeof(le_adv); i++) redwood_bt_filter_rx_stream(&flt, le_adv + i, 1u);
    for (unsigned i = 0; i < sizeof(le_ext); i++) redwood_bt_filter_rx_stream(&flt, le_ext + i, 1u);
    assert(flt.le_adv_evts == 2u && memcmp(le_adv, le_adv_orig, sizeof(le_adv)) == 0 &&
           memcmp(le_ext, le_ext_orig, sizeof(le_ext)) == 0);
    /* Feed Classic Inquiry (0x02), Inquiry w/ RSSI (0x22), Extended Inquiry (0x2f), Inquiry Complete (0x01) */
    uint8_t inq1[5] = { 0x04, 0x02, 0x02, 0x01, 0x00 };
    uint8_t inq2[5] = { 0x04, 0x22, 0x02, 0x01, 0x00 };
    uint8_t inq3[5] = { 0x04, 0x2f, 0x02, 0x01, 0x00 };
    uint8_t inqc[4] = { 0x04, 0x01, 0x01, 0x00 };
    redwood_bt_filter_rx_stream(&flt, inq1, sizeof(inq1));
    redwood_bt_filter_rx_stream(&flt, inq2, sizeof(inq2));
    redwood_bt_filter_rx_stream(&flt, inq3, sizeof(inq3));
    redwood_bt_filter_rx_stream(&flt, inqc, sizeof(inqc));
    assert(flt.inq_evts == 3u && flt.inq_comp_evts == 1u && flt.refused_cnt == 2u && flt.acl_rx_pkts == 1u);
    /* Feed SCO (0x03), ISO (0x05), and HCI Hardware Error (0x10) across 1-byte splits */
    uint8_t sco_rx_f[7] = { 0x03, 0x02, 0x00, 0x03, 0xaa, 0xbb, 0xcc };
    uint8_t iso_rx_f[8] = { 0x05, 0x03, 0x00, 0x03, 0x00, 0x11, 0x22, 0x33 };
    uint8_t hwe_rx_f[4] = { 0x04, 0x10, 0x01, 0x2a };
    for (unsigned i = 0; i < sizeof(sco_rx_f); i++) redwood_bt_filter_rx_stream(&flt, sco_rx_f + i, 1u);
    for (unsigned i = 0; i < sizeof(iso_rx_f); i++) redwood_bt_filter_rx_stream(&flt, iso_rx_f + i, 1u);
    for (unsigned i = 0; i < sizeof(hwe_rx_f); i++) redwood_bt_filter_rx_stream(&flt, hwe_rx_f + i, 1u);
    assert(flt.sco_rx_pkts == 1u && flt.iso_rx_pkts == 1u && flt.hw_err_evts == 1u && flt.last_hw_err == 0x2au);

    /* 10b. Atomic H4 RX frame assembler (IBS stripping between frames, IBS preserved inside ACL,
     *      0-byte payload event, 2055 B full A2DP ACL, oversized frame resync) + AD/EIR summary parser */
    struct redwood_bt_h4_rx_asm rxasm;
    memset(&rxasm, 0, sizeof(rxasm));
    uint32_t flen = 0;
    /* Inter-frame IBS bytes dropped cleanly */
    assert(!redwood_bt_h4_rx_feed_byte(&rxasm, QCA_IBS_SLEEP_IND, &flen));
    assert(!redwood_bt_h4_rx_feed_byte(&rxasm, QCA_IBS_WAKE_IND, &flen));
    assert(!redwood_bt_h4_rx_feed_byte(&rxasm, QCA_IBS_WAKE_ACK, &flen));
    assert(rxasm.ibs_dropped == 3u && rxasm.resync_drops == 0u);
    /* ACL packet carrying 0xFC/0xFD/0xFE in payload MUST NOT drop them */
    uint8_t acl_ibs[8] = { 0x02, 0x01, 0x20, 0x03, 0x00, 0xfc, 0xfd, 0xfe };
    for (unsigned i = 0; i < sizeof(acl_ibs) - 1u; i++) {
        assert(!redwood_bt_h4_rx_feed_byte(&rxasm, acl_ibs[i], &flen));
    }
    assert(redwood_bt_h4_rx_feed_byte(&rxasm, acl_ibs[7], &flen) && flen == 8u);
    assert(memcmp(rxasm.buf, acl_ibs, sizeof(acl_ibs)) == 0 && rxasm.ibs_dropped == 3u && rxasm.frames_ok == 1u);
    /* 0-byte payload event completes immediately on 3rd byte */
    assert(!redwood_bt_h4_rx_feed_byte(&rxasm, 0x04, &flen));
    assert(!redwood_bt_h4_rx_feed_byte(&rxasm, 0xff, &flen));
    assert(redwood_bt_h4_rx_feed_byte(&rxasm, 0x00, &flen) && flen == 3u && rxasm.frames_ok == 2u);
    /* Valid 2055 B A2DP ACL (5 B hdr + 2050 B payload <= REDWOOD_BT_H4_MAX_FRAME) assembles cleanly */
    uint8_t big_acl_hdr[5] = { 0x02, 0x0b, 0x20, 0x02, 0x08 }; /* 0x0802 = 2050 */
    for (unsigned i = 0; i < sizeof(big_acl_hdr); i++) {
        assert(!redwood_bt_h4_rx_feed_byte(&rxasm, big_acl_hdr[i], &flen));
    }
    for (unsigned i = 0; i < 2049u; i++) {
        assert(!redwood_bt_h4_rx_feed_byte(&rxasm, (uint8_t)(i & 0xffu), &flen));
    }
    assert(redwood_bt_h4_rx_feed_byte(&rxasm, 0x5au, &flen) && flen == 2055u && rxasm.frames_ok == 3u);
    /* Oversized ACL header (len=2500 > REDWOOD_BT_H4_MAX_FRAME=2060) resyncs cleanly */
    uint8_t bad_acl[5] = { 0x02, 0x01, 0x20, 0xc4, 0x09 };
    for (unsigned i = 0; i < sizeof(bad_acl); i++) {
        assert(!redwood_bt_h4_rx_feed_byte(&rxasm, bad_acl[i], &flen));
    }
    assert(rxasm.resync_drops == 1u);
    /* Next valid event still assembles cleanly after resync */
    for (unsigned i = 0; i < sizeof(inqc) - 1u; i++) {
        assert(!redwood_bt_h4_rx_feed_byte(&rxasm, inqc[i], &flen));
    }
    assert(redwood_bt_h4_rx_feed_byte(&rxasm, inqc[3], &flen) && flen == 4u && rxasm.frames_ok == 4u);

    /* 10c. Peach PERI 0x31/0x34 baud command/event + stateful H4 TX framer (coalesced [ACL][VSC] & split ACL) */
    uint8_t peri_cmd[7];
    redwood_bt_build_peri_baud_cmd(QCA_BAUDRATE_3200000, peri_cmd);
    assert(peri_cmd[0] == 0x31 && peri_cmd[1] == 0x00 && peri_cmd[2] == 0xf1 && peri_cmd[3] == 0xff &&
           peri_cmd[4] == 0x02 && peri_cmd[5] == 0x02 && peri_cmd[6] == QCA_BAUDRATE_3200000);
    uint8_t peri_ev_ok[9] = { 0x34, 0x00, 0x0e, 0x05, 0x01, 0xf1, 0xff, 0x00, 0x02 };
    uint32_t peri_flen = 0;
    uint8_t peri_st = 0xff;
    assert(redwood_bt_parse_peri_event(peri_ev_ok, sizeof(peri_ev_ok), &peri_flen, &peri_st));
    assert(peri_flen == 9u && peri_st == 0x00u);
    assert(!redwood_bt_parse_peri_event(peri_ev_ok, 8u, &peri_flen, &peri_st)); /* truncated */
    uint8_t peri_ev_err[9] = { 0x34, 0x00, 0x0e, 0x05, 0x01, 0xf1, 0xff, 0x0c, 0x02 };
    assert(redwood_bt_parse_peri_event(peri_ev_err, sizeof(peri_ev_err), &peri_flen, &peri_st) && peri_st == 0x0cu);

    struct redwood_bt_h4_tx_state txst;
    memset(&txst, 0, sizeof(txst));
    uint8_t tx_combo[] = {
        0x02, 0x0b, 0x20, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44, /* 9 B ACL */
        0x01, 0xd7, 0xfd, 0x01, 0x42,                         /* 5 B VSC */
        0x03, 0x01, 0x00, 0x03, 0xaa, 0xbb, 0xcc,             /* 7 B SCO */
        0x05, 0x02, 0x00, 0x04, 0x00, 0xde, 0xad, 0xbe, 0xef, /* 9 B ISO */
    };
    uint32_t tx_off = 0, span = 0;
    bool is_cmd = false;
    assert(redwood_bt_h4_tx_step(&txst, tx_combo + tx_off, (uint32_t)sizeof(tx_combo) - tx_off, &span, &is_cmd));
    assert(span == 9u && !is_cmd); tx_off += span;
    assert(redwood_bt_h4_tx_step(&txst, tx_combo + tx_off, (uint32_t)sizeof(tx_combo) - tx_off, &span, &is_cmd));
    assert(span == 5u && is_cmd); tx_off += span;
    assert(redwood_bt_h4_tx_step(&txst, tx_combo + tx_off, (uint32_t)sizeof(tx_combo) - tx_off, &span, &is_cmd));
    assert(span == 7u && !is_cmd); tx_off += span;
    assert(redwood_bt_h4_tx_step(&txst, tx_combo + tx_off, (uint32_t)sizeof(tx_combo) - tx_off, &span, &is_cmd));
    assert(span == 9u && !is_cmd); tx_off += span;
    assert(tx_off == sizeof(tx_combo) && txst.rem_bytes == 0u &&
           txst.acl_pkts == 1u && txst.acl_bytes == 9u &&
           txst.sco_pkts == 1u && txst.sco_bytes == 7u && txst.iso_pkts == 1u);
    /* Split 1029 B ACL whose chunk 2 starts with raw audio bytes matching a Broadcom VSC (0x01 d7 fd 01 42) */
    uint8_t split_c1[512], split_c2[512], split_c3[10];
    memset(split_c1, 0xaa, sizeof(split_c1));
    split_c1[0] = 0x02; split_c1[1] = 0x0b; split_c1[2] = 0x20; split_c1[3] = 0x00; split_c1[4] = 0x04; /* 1024 B payload -> 1029 B total */
    memset(split_c2, 0xbb, sizeof(split_c2));
    split_c2[0] = 0x01; split_c2[1] = 0xd7; split_c2[2] = 0xfd; split_c2[3] = 0x01; split_c2[4] = 0x42; /* tricky audio payload! */
    split_c3[0] = 0xcc; split_c3[1] = 0xdd; split_c3[2] = 0xee; split_c3[3] = 0xff; split_c3[4] = 0x99; /* last 5 B of ACL */
    split_c3[5] = 0x01; split_c3[6] = 0xd7; split_c3[7] = 0xfd; split_c3[8] = 0x01; split_c3[9] = 0x77; /* real trailing VSC */
    assert(redwood_bt_h4_tx_step(&txst, split_c1, sizeof(split_c1), &span, &is_cmd) && span == 512u && !is_cmd && txst.rem_bytes == 517u);
    assert(redwood_bt_h4_tx_step(&txst, split_c2, sizeof(split_c2), &span, &is_cmd) && span == 512u && !is_cmd && txst.rem_bytes == 5u);
    assert(redwood_bt_h4_tx_step(&txst, split_c3, sizeof(split_c3), &span, &is_cmd) && span == 5u && !is_cmd && txst.rem_bytes == 0u);
    assert(redwood_bt_h4_tx_step(&txst, split_c3 + 5u, 5u, &span, &is_cmd) && span == 5u && is_cmd);
    assert(txst.acl_pkts == 2u && txst.acl_bytes == 9u + 1029u);

    /* 10d. Wave-15 split-chunk H4 command (0x01) reassembly across every split boundary 1..5
     *      (prevents 512 B kctl chunking from leaking Broadcom VSC prefix to QCC2072!) */
    {
        uint8_t vsc_full[6] = { 0x01, 0xd7, 0xfd, 0x02, 0x3a, 0x99 };
        for (uint32_t split = 1u; split < sizeof(vsc_full); split++) {
            struct redwood_bt_h4_tx_state ts;
            struct redwood_bt_h4_cmd_reasm rm;
            memset(&ts, 0, sizeof(ts));
            memset(&rm, 0, sizeof(rm));
            uint32_t sp = 0, clen = 0;
            bool ic = false, bufed = false;
            uint8_t assembled[REDWOOD_BT_H4_CMD_MAX_LEN];

            assert(redwood_bt_h4_tx_step_ex(&ts, &rm, vsc_full, split, &sp, &ic, &bufed, assembled, &clen));
            assert(sp == split && !ic && bufed && rm.active && clen == 0u);

            assert(redwood_bt_h4_tx_step_ex(&ts, &rm, vsc_full + split, (uint32_t)sizeof(vsc_full) - split,
                &sp, &ic, &bufed, assembled, &clen));
            assert(sp == (uint32_t)sizeof(vsc_full) - split && ic && !bufed && !rm.active);
            assert(clen == sizeof(vsc_full) && memcmp(assembled, vsc_full, sizeof(vsc_full)) == 0);
            uint8_t ev_out[16]; uint32_t ev_n = 0;
            assert(redwood_bt_vsc_build_reply(assembled, clen, false, NULL, 0, NULL, 0, ev_out, &ev_n));
            assert(ev_n == 16u && ev_out[4] == 0xd7u && ev_out[5] == 0xfdu && ev_out[7] == 0x3au);
        }

        /* Wave-15 GENI SE14 S_IRQ drain clear + overrun detection + rearm policy */
        bool rearm = false, ovr = false;
        uint32_t clr = redwood_bt_se14_s_irq_plan(GENI_S_IRQ_RX_FIFO_LAST | GENI_S_IRQ_RX_FIFO_WM, false, 0u, &rearm, &ovr);
        assert(clr == (GENI_S_IRQ_RX_FIFO_LAST | GENI_S_IRQ_RX_FIFO_WM) && !rearm && !ovr);
        clr = redwood_bt_se14_s_irq_plan(GENI_S_IRQ_RX_FIFO_WR_ERR, false, 2u, &rearm, &ovr);
        assert(clr == GENI_S_IRQ_RX_FIFO_WR_ERR && !rearm && ovr);
        clr = redwood_bt_se14_s_irq_plan(GENI_IRQ_CMD_CANCEL, false, 0u, &rearm, &ovr);
        assert(clr == 0xffffffffu && rearm && !ovr);
        clr = redwood_bt_se14_s_irq_plan(GENI_IRQ_CMD_CANCEL, false, 1u, &rearm, &ovr);
        assert(clr == 0u && !rearm && !ovr); /* non-empty FIFO must finish draining before rearm */
    }

    /* Non-mutating AD / EIR parser (name + UUID16 + mfg + malformed bounds) */
    uint8_t ad_sample[] = {
        0x02, 0x01, 0x06,                                 /* Flags */
        0x03, 0x03, 0x12, 0x18,                           /* Complete 16-bit UUID: 0x1812 (HID) */
        0x05, 0xff, 0x4c, 0x00, 0x10, 0x05,               /* Manufacturer: 0x004c (Apple) */
        0x08, 0x09, 'K', 'e', 'y', '"', 'P', 'a', 'd',    /* Complete Local Name with quote */
    };
    char ad_name[24];
    uint16_t ad_u16 = 0, ad_mfg = 0;
    redwood_bt_parse_ad_summary(ad_sample, sizeof(ad_sample), ad_name, sizeof(ad_name), NULL, &ad_u16, &ad_mfg);
    assert(strcmp(ad_name, "Key?Pad") == 0 && ad_u16 == 0x1812u && ad_mfg == 0x004cu);
    uint8_t ad_trunc[] = { 0x09, 0x09, 'A', 'B' }; /* length overflows buffer -> must not OOB read */
    redwood_bt_parse_ad_summary(ad_trunc, sizeof(ad_trunc), ad_name, sizeof(ad_name), NULL, &ad_u16, &ad_mfg);
    assert(ad_name[0] == '\0' && ad_u16 == 0u && ad_mfg == 0u);

    /* Wave-13: Zero-PII BLE/Classic/LocalName serial diagnostic sanitizer (v58-wave11 L7848 15-digit 86... fix) */
    {
        uint32_t ad_nlen = 0;
        /* 15-digit IMEI-like BLE ADV name (exact v58-wave11 L7848 class) -> masked with '*' + exact nm_len */
        uint8_t ad_imei15[] = {
            0x10, 0x09, '8','6','1','2','3','4','5','6','7','8','9','0','1','2','3'
        };
        redwood_bt_parse_ad_summary(ad_imei15, sizeof(ad_imei15), ad_name, sizeof(ad_name), &ad_nlen, &ad_u16, &ad_mfg);
        assert(ad_nlen == 15u && strcmp(ad_name, "***************") == 0);

        /* 19-digit ICCID-like BLE ADV name */
        uint8_t ad_iccid19[] = {
            0x14, 0x09, '8','9','8','6','0','1','2','3','4','5','6','7','8','9','0','1','2','3','4'
        };
        redwood_bt_parse_ad_summary(ad_iccid19, sizeof(ad_iccid19), ad_name, sizeof(ad_name), &ad_nlen, &ad_u16, &ad_mfg);
        assert(ad_nlen == 19u && strcmp(ad_name, "*******************") == 0);

        /* 8-digit prefixed BLE ADV name (exact v58-wave11 L7742 class: "J12345678") */
        uint8_t ad_j8[] = { 0x0a, 0x09, 'J','1','2','3','4','5','6','7','8' };
        redwood_bt_parse_ad_summary(ad_j8, sizeof(ad_j8), ad_name, sizeof(ad_name), &ad_nlen, &ad_u16, &ad_mfg);
        assert(ad_nlen == 9u && strcmp(ad_name, "J********") == 0);

        /* 6-digit contiguous run ("BT-123456") + spaced 11-digit phone ("138-1234-5678") */
        char sn[32];
        redwood_bt_sanitize_log_name((const uint8_t *)"BT-123456", 9u, sn, sizeof(sn));
        assert(strcmp(sn, "BT-******") == 0);
        redwood_bt_sanitize_log_name((const uint8_t *)"138-1234-5678", 13u, sn, sizeof(sn));
        assert(strcmp(sn, "***-****-****") == 0);

        /* Emails, MAC-like strings, and subscriber PII labels -> "[redacted]" */
        redwood_bt_sanitize_log_name((const uint8_t *)"alice@icloud.com", 16u, sn, sizeof(sn));
        assert(strcmp(sn, "[redacted]") == 0);
        redwood_bt_sanitize_log_name((const uint8_t *)"AA:BB:CC:DD:EE:FF", 17u, sn, sizeof(sn));
        assert(strcmp(sn, "[redacted]") == 0);
        redwood_bt_sanitize_log_name((const uint8_t *)"aa-bb-cc-dd-ee-ff", 17u, sn, sizeof(sn));
        assert(strcmp(sn, "[redacted]") == 0);
        redwood_bt_sanitize_log_name((const uint8_t *)"IMEI:1234", 9u, sn, sizeof(sn));
        assert(strcmp(sn, "[redacted]") == 0);
        redwood_bt_sanitize_log_name((const uint8_t *)"imsi=46001", 10u, sn, sizeof(sn));
        assert(strcmp(sn, "[redacted]") == 0);
        redwood_bt_sanitize_log_name((const uint8_t *)"apple_id=x", 10u, sn, sizeof(sn));
        assert(strcmp(sn, "[redacted]") == 0);

        /* Benign names & word-boundary checks stay intact */
        redwood_bt_sanitize_log_name((const uint8_t *)"AIMA-37B7B8", 11u, sn, sizeof(sn));
        assert(strcmp(sn, "AIMA-37B7B8") == 0);
        redwood_bt_sanitize_log_name((const uint8_t *)"VOLME_GATE", 10u, sn, sizeof(sn));
        assert(strcmp(sn, "VOLME_GATE") == 0);
        redwood_bt_sanitize_log_name((const uint8_t *)"BYD BLE3", 8u, sn, sizeof(sn));
        assert(strcmp(sn, "BYD BLE3") == 0);
        redwood_bt_sanitize_log_name((const uint8_t *)"Paid:1", 6u, sn, sizeof(sn));
        assert(strcmp(sn, "Paid:1") == 0);

        /* Tiny output buffer safety (no OOB) */
        char tiny[4];
        redwood_bt_sanitize_log_name((const uint8_t *)"alice@icloud.com", 16u, tiny, sizeof(tiny));
        assert(strcmp(tiny, "[re") == 0);
    }

    /* 11. Stage 3 BlueTool policy: 7-dict plist upgrade detection + nx789j_bt=0 + no Wi-Fi race */
    assert(bluetool_plist_needs_upgrade(NULL) == true);
    assert(bluetool_plist_needs_upgrade("") == true);
    assert(bluetool_plist_needs_upgrade(
        "<plist><dict><key>LowPowerCoreScan</key><false/>"
        "<key>DisableLowPowerCoreScan</key><true/><key>ScanCore</key><false/></dict></plist>") == true);
    /* Legacy trial-114 5-dict plist (missing LE/Scan HW-offload disable keys) MUST trigger upgrade! */
    assert(bluetool_plist_needs_upgrade(
        "<plist><dict><key>AE</key><dict><key>DisableExtScans</key><true/></dict>"
        "<key>LowPowerCoreScan</key><dict><key>DisableLowPowerCoreScan</key><true/></dict>"
        "<key>ScanCore</key><dict><key>EnableScanCore</key><false/></dict>"
        "<key>ScanEnhancements</key><dict><key>DisableScanEnhancements</key><true/>"
        "<key>KeepDupFilterWhenScanEnable</key><true/></dict>"
        "<key>VSCScanParams</key><dict><key>DisableVSCScanParams</key><true/></dict></dict></plist>") == true);
    /* Full trial-114-v2 7-dict plist passes without rewrite */
    assert(bluetool_plist_needs_upgrade(
        "<plist><dict><key>AE</key><dict><key>DisableExtScans</key><true/></dict>"
        "<key>LE</key><dict><key>AppleExtendedAdvertisingReport</key><false/>"
        "<key>DisableADVBuffers</key><true/><key>DisableMatchBuffers</key><true/></dict>"
        "<key>LowPowerCoreScan</key><dict><key>DisableLowPowerCoreScan</key><true/></dict>"
        "<key>Scan</key><dict><key>DisableMatchTableConfigV2</key><true/>"
        "<key>DisableMatchTableConfigV3</key><true/></dict>"
        "<key>ScanCore</key><dict><key>EnableScanCore</key><false/></dict>"
        "<key>ScanEnhancements</key><dict><key>DisableScanEnhancements</key><true/>"
        "<key>KeepDupFilterWhenScanEnable</key><true/></dict>"
        "<key>VSCScanParams</key><dict><key>DisableVSCScanParams</key><true/></dict></dict></plist>") == false);

    assert(bluetool_decide_action("boot", "state=idle s3(en=0,srv=0)") == BT_ACT_DISABLED);
    assert(bluetool_decide_action("init", "state=off s3(en=0,srv=0)") == BT_ACT_DISABLED);
    assert(bluetool_decide_action("boot", "state=idle s3(en=1,srv=0)") == BT_ACT_WAIT_AUTO);
    assert(bluetool_decide_action("boot", "state=probing s3(en=1,srv=0)") == BT_ACT_WAIT_AUTO);
    assert(bluetool_decide_action("boot", "state=ready s3(en=1,srv=1)") == BT_ACT_READY);
    assert(bluetool_decide_action("boot", "state=off s3(en=1,srv=0)") == BT_ACT_TRIGGER_UP);
    assert(bluetool_decide_action("init", "state=error s3(en=1,srv=0)") == BT_ACT_TRIGGER_UP);
    assert(bluetool_decide_action("deepsleep", "state=idle s3(en=0,srv=0)") == BT_ACT_READY);

    /* 12. trial-117 Peach/Ganges 2.0 production RF NVM selection, RF tag extraction & RSSI telemetry */
    assert(redwood_bt_nvm_ext_valid("b24") == true);
    assert(redwood_bt_nvm_ext_valid("b2d") == true);
    assert(redwood_bt_nvm_ext_valid("b2e") == true);
    assert(redwood_bt_nvm_ext_valid("bin") == true);
    assert(redwood_bt_nvm_ext_valid(NULL) == false);
    assert(redwood_bt_nvm_ext_valid("") == false);
    assert(redwood_bt_nvm_ext_valid("B24") == false);
    assert(redwood_bt_nvm_ext_valid("../bin") == false);
    assert(redwood_bt_nvm_ext_valid("123456789") == false);

    char p_nvm[32], f_nvm[32];
    /* Peach 2.0 with unprogrammed OTP bid=0x0000 MUST select production gngbtnv20.b24 (fallback .bin) */
    redwood_bt_select_nvm_candidates("gng", 0x40210200u, 0x20u, 0x0000u, NULL, p_nvm, sizeof(p_nvm), f_nvm, sizeof(f_nvm));
    assert(strcmp(p_nvm, "gngbtnv20.b24") == 0 && strcmp(f_nvm, "gngbtnv20.bin") == 0);
    /* Peach 2.0 with bid=0xffff also selects gngbtnv20.b24 */
    redwood_bt_select_nvm_candidates("gng", 0x40210200u, 0x20u, 0xffffu, NULL, p_nvm, sizeof(p_nvm), f_nvm, sizeof(f_nvm));
    assert(strcmp(p_nvm, "gngbtnv20.b24") == 0 && strcmp(f_nvm, "gngbtnv20.bin") == 0);
    /* Peach 2.0 with valid OTP bid=0x002d honors OTP gngbtnv20.b2d */
    redwood_bt_select_nvm_candidates("gng", 0x40210200u, 0x20u, 0x002du, NULL, p_nvm, sizeof(p_nvm), f_nvm, sizeof(f_nvm));
    assert(strcmp(p_nvm, "gngbtnv20.b2d") == 0 && strcmp(f_nvm, "gngbtnv20.bin") == 0);
    /* Explicit override "bin" forces gngbtnv20.bin with empty fallback */
    redwood_bt_select_nvm_candidates("gng", 0x40210200u, 0x20u, 0x0000u, "bin", p_nvm, sizeof(p_nvm), f_nvm, sizeof(f_nvm));
    assert(strcmp(p_nvm, "gngbtnv20.bin") == 0 && f_nvm[0] == '\0');
    /* Explicit override "b2e" tries gngbtnv20.b2e -> fallback gngbtnv20.bin */
    redwood_bt_select_nvm_candidates("gng", 0x40210200u, 0x20u, 0x002du, "b2e", p_nvm, sizeof(p_nvm), f_nvm, sizeof(f_nvm));
    assert(strcmp(p_nvm, "gngbtnv20.b2e") == 0 && strcmp(f_nvm, "gngbtnv20.bin") == 0);
    /* Non-Peach or ROM 1.0 with bid=0 falls back to standard .bin */
    redwood_bt_select_nvm_candidates("gng", 0x40210100u, 0x10u, 0x0000u, NULL, p_nvm, sizeof(p_nvm), f_nvm, sizeof(f_nvm));
    assert(strcmp(p_nvm, "gngbtnv10.bin") == 0 && f_nvm[0] == '\0');

    /* Verify RF Tag 86 / Tag 222 / Tag 267 telemetry extraction in redwood_bt_patch_nvm_blob */
    {
        uint8_t rf_nvm[256];
        memset(rf_nvm, 0, sizeof(rf_nvm));
        uint32_t body_len = (12u + 4u) + (12u + 52u) + (12u + 96u); /* 188 B */
        rf_nvm[0] = QCA_TLV_TYPE_NVM;
        rf_nvm[1] = (uint8_t)(body_len & 0xffu);
        rf_nvm[2] = (uint8_t)((body_len >> 8) & 0xffu);
        rf_nvm[3] = 0u;
        uint8_t *p = rf_nvm + 4u;
        /* Tag 86 (len 4): b24 production header 03 01 aa 01 */
        p[0] = 86u; p[1] = 0u; p[2] = 4u; p[3] = 0u;
        p[12] = 0x03u; p[13] = 0x01u; p[14] = 0xaau; p[15] = 0x01u;
        p += 16u;
        /* Tag 222 (len 52): offset 44 = 0x01 (RFFE enabled) */
        p[0] = 222u; p[1] = 0u; p[2] = 52u; p[3] = 0u;
        p[12 + 44] = 0x01u;
        p += 64u;
        /* Tag 267 (len 96): offset 12..13 = 44 0a (production FEM op0) */
        p[0] = (uint8_t)(267u & 0xffu); p[1] = (uint8_t)(267u >> 8);
        p[2] = 96u; p[3] = 0u;
        p[12 + 12] = 0x44u; p[12 + 13] = 0x0au;
        struct redwood_bt_nvm_info rfi;
        assert(redwood_bt_patch_nvm_blob(rf_nvm, 4u + body_len, QCA_BAUDRATE_3200000, true, true, NULL, &rfi) == 0);
        assert(rfi.has_tag86 && rfi.tag86_b0 == 0x03u && rfi.tag86_b1 == 0x01u);
        assert(rfi.has_tag222 && rfi.tag222_en == 0x01u);
        assert(rfi.has_tag267 && rfi.tag267_len == 96u && rfi.tag267_op0 == 0x440au);
    }

    /* Verify non-mutating RSSI telemetry in redwood_bt_filter_rx_stream across 1-byte chunk splits */
    {
        struct redwood_bt_rx_filter_state rfst;
        memset(&rfst, 0, sizeof(rfst));
        /* LE Adv Report #1: RSSI = -98 (0x9e) */
        uint8_t adv1[16] = { 0x04, 0x3e, 13, 0x02, 0x01, 0x00, 0x01, 1,2,3,4,5,6, 0x01, 0xaa, (uint8_t)(int8_t)-98 };
        /* LE Adv Report #2: RSSI = -48 (0xd0) */
        uint8_t adv2[16] = { 0x04, 0x3e, 13, 0x02, 0x01, 0x00, 0x01, 1,2,3,4,5,6, 0x01, 0xbb, (uint8_t)(int8_t)-48 };
        /* LE Adv Report #3: invalid/unavailable RSSI = +127 (0x7f) -> must NOT overwrite best/last */
        uint8_t adv3[16] = { 0x04, 0x3e, 13, 0x02, 0x01, 0x00, 0x01, 1,2,3,4,5,6, 0x01, 0xcc, 0x7fu };
        /* Classic EIR (0x2f): Num=1, param[14] = -53 (0xcb) */
        uint8_t eir1[258];
        memset(eir1, 0, sizeof(eir1));
        eir1[0] = 0x04; eir1[1] = 0x2f; eir1[2] = 255u; eir1[3] = 1u; eir1[3 + 14] = (uint8_t)(int8_t)-53;
        uint8_t eir_copy[258];
        memcpy(eir_copy, eir1, sizeof(eir1));
        for (size_t i = 0; i < sizeof(adv1); i++) redwood_bt_filter_rx_stream(&rfst, &adv1[i], 1u);
        assert(rfst.has_adv_rssi && rfst.best_adv_rssi == -98 && rfst.last_adv_rssi == -98);
        for (size_t i = 0; i < sizeof(adv2); i++) redwood_bt_filter_rx_stream(&rfst, &adv2[i], 1u);
        assert(rfst.has_adv_rssi && rfst.best_adv_rssi == -48 && rfst.last_adv_rssi == -48);
        for (size_t i = 0; i < sizeof(adv3); i++) redwood_bt_filter_rx_stream(&rfst, &adv3[i], 1u);
        assert(rfst.le_adv_evts == 3u && rfst.best_adv_rssi == -48 && rfst.last_adv_rssi == -48);
        for (size_t i = 0; i < sizeof(eir1); i++) redwood_bt_filter_rx_stream(&rfst, &eir1[i], 1u);
        assert(rfst.inq_evts == 1u && rfst.has_inq_rssi && rfst.best_inq_rssi == -53 && rfst.last_inq_rssi == -53);
        assert(memcmp(eir1, eir_copy, sizeof(eir1)) == 0); /* ZERO mutation! */
    }

    /* 13. Phase B1+B2: deterministic early MAC + non-mutating ACL/SCO/ISO handle tracker */
    {
        uint8_t emac[6];
        redwood_bt_early_bdaddr(emac);
        assert((emac[0] & 0x03u) == 0x02u && emac[1] == 0x78u && emac[2] == 0x9eu);
        /* Must match Peach 2.0 fallback MAC bit-for-bit so bluetoothd sees identical MAC pre/post ready */
        uint8_t peach_mac[6];
        struct redwood_bt_edl_version pv;
        memset(&pv, 0, sizeof(pv));
        pv.soc_id = 0x40210200u; pv.product_id = 0x21u; pv.rom_ver = 0x0200u; pv.patch_ver = 0u;
        redwood_bt_derive_fallback_bdaddr(&pv, peach_mac);
        assert(memcmp(emac, peach_mac, 6u) == 0);

        struct redwood_bt_rx_filter_state lflt;
        memset(&lflt, 0, sizeof(lflt));
        /* Classic Connection Complete (0x03): status=0, handle=0x000b, link_type=0x01 (ACL) */
        uint8_t acl_cc[14] = { 0x04, 0x03, 0x0b, 0x00, 0x0b, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x01, 0x00 };
        uint8_t acl_cc_orig[14];
        memcpy(acl_cc_orig, acl_cc, sizeof(acl_cc));
        for (unsigned i = 0; i < sizeof(acl_cc); i++) redwood_bt_filter_rx_stream(&lflt, acl_cc + i, 1u);
        assert(memcmp(acl_cc, acl_cc_orig, sizeof(acl_cc)) == 0);
        assert(lflt.acl_handle_cnt == 1u && lflt.acl_handles[0] == 0x000bu);

        /* Synchronous Connection Complete (0x2c): status=0, handle=0x0041, link_type=0x02 (eSCO), air_mode=0x03 (transparent mSBC) */
        uint8_t sco_cc[20] = {
            0x04, 0x2c, 0x11, 0x00, 0x41, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x02, 0x0c, 0x02, 0x3c, 0x00, 0x3c, 0x00, 0x03
        };
        for (unsigned i = 0; i < sizeof(sco_cc); i++) redwood_bt_filter_rx_stream(&lflt, sco_cc + i, 1u);
        assert(lflt.sco_handle_cnt == 1u && lflt.sco_handles[0] == 0x0041u &&
               lflt.sco_link_type == 0x02u && lflt.sco_air_mode == 0x03u);

        /* LE CIS Established (0x3e sub 0x19): status=0, handle=0x0101 */
        uint8_t cis_ev[32];
        memset(cis_ev, 0, sizeof(cis_ev));
        cis_ev[0] = 0x04; cis_ev[1] = 0x3e; cis_ev[2] = 29u; cis_ev[3] = 0x19; cis_ev[4] = 0x00;
        cis_ev[5] = 0x01; cis_ev[6] = 0x01;
        for (unsigned i = 0; i < sizeof(cis_ev); i++) redwood_bt_filter_rx_stream(&lflt, cis_ev + i, 1u);
        assert(lflt.iso_handle_cnt == 1u && lflt.iso_handles[0] == 0x0101u);

        /* Disconnection Complete (0x05) removes SCO handle 0x0041 cleanly while preserving ACL & ISO */
        uint8_t disc_sco[7] = { 0x04, 0x05, 0x04, 0x00, 0x41, 0x00, 0x13 };
        redwood_bt_filter_rx_stream(&lflt, disc_sco, sizeof(disc_sco));
        assert(lflt.sco_handle_cnt == 0u && lflt.acl_handle_cnt == 1u && lflt.iso_handle_cnt == 1u);

        /* Clear on HCI_Reset wipes remaining handles cleanly */
        redwood_bt_rx_filter_clear_links(&lflt);
        assert(lflt.acl_handle_cnt == 0u && lflt.sco_handle_cnt == 0u && lflt.iso_handle_cnt == 0u);
    }

    /* 14. Wave-2: A2DP SBC/AAC ACL inspector, HFP CVSD/mSBC codec, & BlueTool glitch-free route FSM */
    {
        uint8_t codec = 0xffu;
        /* Valid A2DP SBC media packet: ACL(5) + L2CAP(4, cid=0x0044) + RTPv2(12, pt=96) + AVDTP_SBC(0x03, 0x9c...) */
        uint8_t acl_sbc[32];
        memset(acl_sbc, 0, sizeof(acl_sbc));
        acl_sbc[0] = QCA_HCI_PKT_ACL;
        acl_sbc[1] = 0x0b; acl_sbc[2] = 0x20; /* handle=0x000b, PB=2 (First) */
        put_le16(acl_sbc + 3, 27u);
        put_le16(acl_sbc + 5, 23u);
        put_le16(acl_sbc + 7, 0x0044u); /* dynamic L2CAP CID */
        acl_sbc[9] = 0x80; acl_sbc[10] = 96u; /* RTP v2, PT=96 */
        acl_sbc[21] = 0x03; acl_sbc[22] = 0x9c; /* 3 SBC frames + syncword 0x9c */
        assert(redwood_bt_inspect_acl_audio(acl_sbc, sizeof(acl_sbc), &codec));
        assert(codec == REDWOOD_BT_A2DP_CODEC_SBC);

        /* Valid A2DP AAC LATM media packet (RFC 3016 0x47 header) */
        uint8_t acl_aac[48];
        memset(acl_aac, 0, sizeof(acl_aac));
        acl_aac[0] = QCA_HCI_PKT_ACL;
        acl_aac[1] = 0x0b; acl_aac[2] = 0x20;
        put_le16(acl_aac + 3, 43u);
        put_le16(acl_aac + 5, 39u);
        put_le16(acl_aac + 7, 0x0045u);
        acl_aac[9] = 0x80; acl_aac[10] = 96u;
        acl_aac[21] = 0x47; acl_aac[22] = 0xfc;
        assert(redwood_bt_inspect_acl_audio(acl_aac, sizeof(acl_aac), &codec));
        assert(codec == REDWOOD_BT_A2DP_CODEC_AAC);

        /* Valid A2DP AAC ADTS framing (0xff 0xf1) */
        acl_aac[21] = 0xff; acl_aac[22] = 0xf1;
        assert(redwood_bt_inspect_acl_audio(acl_aac, sizeof(acl_aac), &codec));
        assert(codec == REDWOOD_BT_A2DP_CODEC_AAC);

        /* Negative tests: fixed signaling CID (0x0001 / 0x0004), continuation PB=1, static PT must be rejected */
        uint8_t bad_sig[32];
        memcpy(bad_sig, acl_sbc, sizeof(bad_sig));
        put_le16(bad_sig + 7, 0x0001u); /* L2CAP Signaling */
        assert(!redwood_bt_inspect_acl_audio(bad_sig, sizeof(bad_sig), &codec));
        put_le16(bad_sig + 7, 0x0004u); /* GATT/ATT */
        assert(!redwood_bt_inspect_acl_audio(bad_sig, sizeof(bad_sig), &codec));
        memcpy(bad_sig, acl_sbc, sizeof(bad_sig));
        bad_sig[2] = 0x10; /* PB=1 continuation fragment */
        assert(!redwood_bt_inspect_acl_audio(bad_sig, sizeof(bad_sig), &codec));
        memcpy(bad_sig, acl_sbc, sizeof(bad_sig));
        bad_sig[10] = 0x00; /* non-dynamic RTP PT */
        assert(!redwood_bt_inspect_acl_audio(bad_sig, sizeof(bad_sig), &codec));

        /* HFP codec & route hint helpers */
        assert(redwood_bt_compute_hfp_codec(0u, 3u) == REDWOOD_BT_HFP_CODEC_NONE);
        assert(redwood_bt_compute_hfp_codec(1u, 2u) == REDWOOD_BT_HFP_CODEC_CVSD);
        assert(redwood_bt_compute_hfp_codec(1u, 3u) == REDWOOD_BT_HFP_CODEC_MSBC);
        assert(redwood_bt_compute_route_hint(0u, 1u, 1u) == REDWOOD_BT_ROUTE_HINT_LOCAL);
        assert(redwood_bt_compute_route_hint(1u, 1u, 1u) == REDWOOD_BT_ROUTE_HINT_HFP);
        assert(redwood_bt_compute_route_hint(1u, 0u, 1u) == REDWOOD_BT_ROUTE_HINT_A2DP);
        assert(redwood_bt_compute_route_hint(1u, 0u, 0u) == REDWOOD_BT_ROUTE_HINT_LOCAL);

        /* BlueTool sysctl parser + glitch-free route FSM */
        struct bt_audio_link_state lnk;
        assert(bluetool_parse_bt_audio_link(
            "srv=1 acl=2 sco=1 iso=0 a2dp=1 a2dp_codec=2 hfp_codec=2 hint=3 acl_tx=99 sco_tx=42 a2dp_tx=77",
            &lnk));
        assert(lnk.serving == 1u && lnk.acl == 2u && lnk.sco == 1u && lnk.a2dp == 1u &&
               lnk.a2dp_codec == 2u && lnk.hfp_codec == 2u && lnk.hint == 3u && lnk.a2dp_tx == 77u);
        assert(!bluetool_parse_bt_audio_link("", &lnk));

        struct bt_route_fsm fsm;
        memset(&fsm, 0, sizeof(fsm));
        bool apply = false;
        uint32_t target = 0;
        uint32_t cur_route = BT_AUDIO_ROUTE_RECEIVER;

        /* Idle BT on RECEIVER -> remembers RECEIVER, no switch */
        struct bt_audio_link_state s_idle = { .serving = 1u, .acl = 1u };
        bluetool_bt_audio_route_step(&fsm, &s_idle, cur_route, &apply, &target);
        assert(!apply && fsm.saved_local_route == BT_AUDIO_ROUTE_RECEIVER);

        /* A2DP starts -> immediate (0-tick) switch to BT_A2DP */
        struct bt_audio_link_state s_a2dp = { .serving = 1u, .acl = 1u, .a2dp = 1u, .a2dp_codec = 1u, .hint = 2u };
        bluetool_bt_audio_route_step(&fsm, &s_a2dp, cur_route, &apply, &target);
        assert(apply && target == BT_AUDIO_ROUTE_BT_A2DP);
        cur_route = target;

        /* Incoming HFP call -> immediate (0-tick) upgrade to BT_HFP */
        struct bt_audio_link_state s_hfp = { .serving = 1u, .acl = 1u, .sco = 1u, .a2dp = 1u, .hfp_codec = 2u, .hint = 3u };
        bluetool_bt_audio_route_step(&fsm, &s_hfp, cur_route, &apply, &target);
        assert(apply && target == BT_AUDIO_ROUTE_BT_HFP);
        cur_route = target;

        /* Brief 2-tick HFP glitch followed by HFP resume -> debounced, ZERO premature pop to A2DP! */
        bluetool_bt_audio_route_step(&fsm, &s_a2dp, cur_route, &apply, &target);
        assert(!apply);
        bluetool_bt_audio_route_step(&fsm, &s_a2dp, cur_route, &apply, &target);
        assert(!apply);
        bluetool_bt_audio_route_step(&fsm, &s_hfp, cur_route, &apply, &target);
        assert(!apply && fsm.exit_debounce == 0u);

        /* Clean call end -> 3-tick (750 ms) debounce drops smoothly to BT_A2DP */
        bluetool_bt_audio_route_step(&fsm, &s_a2dp, cur_route, &apply, &target);
        assert(!apply);
        bluetool_bt_audio_route_step(&fsm, &s_a2dp, cur_route, &apply, &target);
        assert(!apply);
        bluetool_bt_audio_route_step(&fsm, &s_a2dp, cur_route, &apply, &target);
        assert(apply && target == BT_AUDIO_ROUTE_BT_A2DP);
        cur_route = target;

        /* A2DP stops -> 3-tick debounce restores previously remembered RECEIVER */
        bluetool_bt_audio_route_step(&fsm, &s_idle, cur_route, &apply, &target);
        assert(!apply);
        bluetool_bt_audio_route_step(&fsm, &s_idle, cur_route, &apply, &target);
        assert(!apply);
        bluetool_bt_audio_route_step(&fsm, &s_idle, cur_route, &apply, &target);
        assert(apply && target == BT_AUDIO_ROUTE_RECEIVER);
        cur_route = target;

        /* USB-C audio active: A2DP MUST NOT steal from USB-C, while HFP call still takes top priority */
        cur_route = BT_AUDIO_ROUTE_USBC;
        bluetool_bt_audio_route_step(&fsm, &s_a2dp, cur_route, &apply, &target);
        assert(!apply);
        bluetool_bt_audio_route_step(&fsm, &s_hfp, cur_route, &apply, &target);
        assert(apply && target == BT_AUDIO_ROUTE_BT_HFP);
        cur_route = target;

        /* Controller power-down (serving=0) restores local route immediately without debounce delay */
        struct bt_audio_link_state s_down = { .serving = 0u };
        bluetool_bt_audio_route_step(&fsm, &s_down, cur_route, &apply, &target);
        assert(apply && target == BT_AUDIO_ROUTE_RECEIVER);
    }

    /* 15. Wave-6 BT reliability: split H4 TX header buffering, dark HFP/ISO voice cap & BlueTool FSM rollback */
    {
        /* 15a. Split 5-byte ACL header across 2 chunks ([2 B] + [3 B + 4 B pay] + [7 B pay]) followed by VSC */
        struct redwood_bt_h4_tx_state txst;
        memset(&txst, 0, sizeof(txst));
        uint8_t acl_and_vsc[16 + 5] = {
            0x02, 0x0b, 0x20, 0x0b, 0x00,             /* 5 B ACL header (11 B payload -> 16 B total) */
            0x01, 0xd7, 0xfd, 0x01, 0x42, 0xaa, 0xbb, /* payload starting with VSC-like bytes! */
            0xcc, 0xdd, 0xee, 0xff,
            0x01, 0xd7, 0xfd, 0x01, 0x77              /* real trailing VSC after ACL ends */
        };
        uint32_t span = 0;
        bool is_cmd = false;
        /* Chunk 1: first 2 bytes of ACL header only */
        assert(redwood_bt_h4_tx_step(&txst, acl_and_vsc, 2u, &span, &is_cmd));
        assert(span == 2u && !is_cmd && txst.hdr_got == 2u && txst.hdr_need == 5u && txst.acl_pkts == 0u);
        /* Chunk 2: remaining 3 header bytes + 4 payload bytes */
        assert(redwood_bt_h4_tx_step(&txst, acl_and_vsc + 2u, 7u, &span, &is_cmd));
        assert(span == 7u && !is_cmd && txst.hdr_got == 0u && txst.acl_pkts == 1u &&
               txst.acl_bytes == 9u && txst.rem_bytes == 7u && txst.rem_type == QCA_HCI_PKT_ACL);
        /* Chunk 3: remaining 7 ACL payload bytes + 5-byte VSC coalesced */
        assert(redwood_bt_h4_tx_step(&txst, acl_and_vsc + 9u, 12u, &span, &is_cmd));
        assert(span == 7u && !is_cmd && txst.rem_bytes == 0u && txst.acl_bytes == 16u);
        assert(redwood_bt_h4_tx_step(&txst, acl_and_vsc + 16u, 5u, &span, &is_cmd));
        assert(span == 5u && is_cmd);

        /* 15b. Split 4-byte CMD header ([1 B] + [2 B] + [3 B]) followed by complete HCI_Reset */
        uint8_t split_cmd[6 + 4] = {
            0x01, 0x01, 0x04, 0x02, 0xaa, 0xbb,
            0x01, 0x03, 0x0c, 0x00
        };
        assert(redwood_bt_h4_tx_step(&txst, split_cmd, 1u, &span, &is_cmd));
        assert(span == 1u && !is_cmd && txst.hdr_got == 1u && txst.hdr_need == 4u);
        assert(redwood_bt_h4_tx_step(&txst, split_cmd + 1u, 2u, &span, &is_cmd));
        assert(span == 2u && !is_cmd && txst.hdr_got == 3u);
        assert(redwood_bt_h4_tx_step(&txst, split_cmd + 3u, 7u, &span, &is_cmd));
        assert(span == 3u && !is_cmd && txst.hdr_got == 0u && txst.rem_bytes == 0u);
        assert(redwood_bt_h4_tx_step(&txst, split_cmd + 6u, 4u, &span, &is_cmd));
        assert(span == 4u && is_cmd);

        /* 15c. Dark-screen HFP SCO / LE Audio ISO voice pump cap (<= 4 ms, 0 leeway) vs idle preservation */
        assert(bt_pump_voice_cap_us(45000u, true) == 4000u);
        assert(bt_pump_voice_cap_us(200000u, true) == 4000u);
        assert(bt_pump_voice_cap_us(1000u, true) == 1000u);
        assert(bt_pump_voice_cap_us(200000u, false) == 200000u);
        assert(bt_pump_voice_cap_us(45000u, false) == 45000u);

        /* 15d. BlueTool sysctlbyname failure rolls back FSM cleanly so next tick retries */
        struct bt_route_fsm rfsm, saved;
        memset(&rfsm, 0, sizeof(rfsm));
        struct bt_audio_link_state s_hfp2 = { .serving = 1u, .acl = 1u, .sco = 1u, .hfp_codec = 2u, .hint = 3u };
        bool apply2 = false;
        uint32_t target2 = BT_AUDIO_ROUTE_SPEAKER;
        saved = rfsm;
        bluetool_bt_audio_route_step(&rfsm, &s_hfp2, BT_AUDIO_ROUTE_SPEAKER, &apply2, &target2);
        assert(apply2 && target2 == BT_AUDIO_ROUTE_BT_HFP && rfsm.active_bt_route == BT_AUDIO_ROUTE_BT_HFP);
        /* Simulate sysctl failure -> rollback restores active_bt_route=0 and switches=0 */
        bluetool_bt_audio_route_commit(&rfsm, &saved, -1);
        assert(rfsm.active_bt_route == 0u && rfsm.switches == 0u);
        /* Next tick retries and succeeds */
        saved = rfsm;
        bluetool_bt_audio_route_step(&rfsm, &s_hfp2, BT_AUDIO_ROUTE_SPEAKER, &apply2, &target2);
        assert(apply2 && target2 == BT_AUDIO_ROUTE_BT_HFP);
        bluetool_bt_audio_route_commit(&rfsm, &saved, 0);
        assert(rfsm.active_bt_route == BT_AUDIO_ROUTE_BT_HFP && rfsm.switches == 1u);
    }

    /* 16. Wave-8: 50,000-step deterministic ASan+UBSan state-machine fuzz
     *     (H4 split-chunk TX framing + ACL/SCO/ISO handle lifecycle + voice pump cap + BlueTool route FSM rollback) */
    {
        uint32_t rng = 0x57415638u;
        struct redwood_bt_h4_tx_state ftx;
        struct redwood_bt_rx_filter_state frx;
        struct bt_route_fsm frfsm;
        memset(&ftx, 0, sizeof(ftx));
        memset(&frx, 0, sizeof(frx));
        memset(&frfsm, 0, sizeof(frfsm));
        uint8_t cur_route = BT_AUDIO_ROUTE_SPEAKER;
        uint32_t h4_pkts_fuzz = 0u;
        uint32_t rx_evts_fuzz = 0u;
        uint32_t route_rollbacks = 0u;

        for (uint32_t step = 0u; step < 50000u; step++) {
            rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
            uint32_t op = rng % 5u;

            if (op == 0u || op == 1u) {
                /* Arbitrary split-chunk H4 TX packet (CMD / A2DP AAC / SCO / ISO) */
                uint8_t pkt[56];
                uint32_t plen = 0u;
                uint32_t kind = (rng >> 4) & 3u;
                uint16_t hdl = (uint16_t)(0x0010u + ((rng >> 8) & 7u));
                if (kind == 0u) {
                    uint8_t pl = (uint8_t)((rng >> 12) & 7u);
                    pkt[0] = QCA_HCI_PKT_CMD;
                    pkt[1] = (uint8_t)((rng >> 16) & 0xffu);
                    pkt[2] = (uint8_t)(0x0cu | ((rng >> 20) & 0x03u));
                    pkt[3] = pl;
                    for (uint8_t k = 0; k < pl; k++) pkt[4u + k] = (uint8_t)(k ^ step);
                    plen = 4u + pl;
                } else if (kind == 1u) {
                    /* 48-byte A2DP AAC ACL packet */
                    memset(pkt, 0, 48u);
                    pkt[0] = QCA_HCI_PKT_ACL;
                    pkt[1] = (uint8_t)(hdl & 0xffu);
                    pkt[2] = (uint8_t)(0x20u | ((hdl >> 8) & 0x0fu));
                    pkt[3] = 43u; pkt[4] = 0u;
                    pkt[5] = 39u; pkt[6] = 0u;
                    pkt[7] = 0x45u; pkt[8] = 0x00u;
                    pkt[9] = 0x80u; pkt[10] = 96u;
                    pkt[21] = 0x47u; pkt[22] = 0xfcu;
                    plen = 48u;
                } else if (kind == 2u) {
                    uint8_t sl = (uint8_t)(4u + ((rng >> 12) & 15u));
                    pkt[0] = QCA_HCI_PKT_SCO;
                    pkt[1] = (uint8_t)(hdl & 0xffu);
                    pkt[2] = (uint8_t)((hdl >> 8) & 0x0fu);
                    pkt[3] = sl;
                    memset(pkt + 4u, 0x55, sl);
                    plen = 4u + sl;
                } else {
                    uint16_t il = (uint16_t)(4u + ((rng >> 12) & 15u));
                    pkt[0] = QCA_HCI_PKT_ISO;
                    pkt[1] = (uint8_t)(hdl & 0xffu);
                    pkt[2] = (uint8_t)((hdl >> 8) & 0x0fu);
                    pkt[3] = (uint8_t)(il & 0xffu);
                    pkt[4] = (uint8_t)((il >> 8) & 0x3fu);
                    memset(pkt + 5u, 0xaa, il);
                    plen = 5u + il;
                }
                uint32_t off = 0u;
                while (off < plen) {
                    rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
                    uint32_t ch = 1u + (rng % 7u);
                    if (ch > plen - off) ch = plen - off;
                    uint32_t fspan = 0u;
                    bool fis_cmd = false;
                    uint32_t sub = 0u;
                    while (sub < ch) {
                        assert(redwood_bt_h4_tx_step(&ftx, pkt + off + sub, ch - sub, &fspan, &fis_cmd));
                        assert(fspan > 0u && fspan <= (ch - sub));
                        assert(ftx.hdr_got <= sizeof(ftx.hdr_buf));
                        sub += fspan;
                    }
                    off += ch;
                }
                assert(ftx.rem_bytes == 0u && ftx.hdr_got == 0u);
                h4_pkts_fuzz++;
            } else if (op == 2u || op == 3u) {
                /* Random HCI RX ACL/SCO/ISO connect, disconnect & LE adv split across 1..5 byte chunks */
                uint8_t ev[24];
                uint32_t elen = 0u;
                uint16_t hdl = (uint16_t)(0x0010u + ((rng >> 8) & 15u));
                uint32_t ek = (rng >> 4) & 3u;
                if (ek == 0u) {
                    /* Connection Complete (ACL) */
                    memset(ev, 0, 14u);
                    ev[0] = 0x04u; ev[1] = 0x03u; ev[2] = 0x0bu; ev[3] = 0x00u;
                    ev[4] = (uint8_t)(hdl & 0xffu); ev[5] = (uint8_t)(hdl >> 8);
                    ev[12] = 0x01u;
                    elen = 14u;
                } else if (ek == 1u) {
                    /* Synchronous Connection Complete (eSCO) */
                    memset(ev, 0, 20u);
                    ev[0] = 0x04u; ev[1] = 0x2cu; ev[2] = 0x11u; ev[3] = 0x00u;
                    ev[4] = (uint8_t)(hdl & 0xffu); ev[5] = (uint8_t)(hdl >> 8);
                    ev[12] = 0x02u; ev[19] = (uint8_t)(2u + (rng & 1u));
                    elen = 20u;
                } else if (ek == 2u) {
                    /* Disconnection Complete */
                    ev[0] = 0x04u; ev[1] = 0x05u; ev[2] = 0x04u; ev[3] = 0x00u;
                    ev[4] = (uint8_t)(hdl & 0xffu); ev[5] = (uint8_t)(hdl >> 8); ev[6] = 0x13u;
                    elen = 7u;
                } else {
                    /* LE Adv Report */
                    uint8_t adv_e[16] = { 0x04, 0x3e, 13, 0x02, 0x01, 0x00, 0x01, 1,2,3,4,5,6, 0x01, 0xaa, (uint8_t)(int8_t)-62 };
                    memcpy(ev, adv_e, 16u);
                    elen = 16u;
                }
                uint32_t off = 0u;
                while (off < elen) {
                    uint32_t ch = 1u + ((rng >> (off & 7u)) % 5u);
                    if (ch > elen - off) ch = elen - off;
                    redwood_bt_filter_rx_stream(&frx, ev + off, ch);
                    off += ch;
                }
                assert(frx.acl_handle_cnt <= REDWOOD_BT_MAX_ACL_HANDLES);
                assert(frx.sco_handle_cnt <= REDWOOD_BT_MAX_SCO_HANDLES);
                assert(frx.iso_handle_cnt <= REDWOOD_BT_MAX_ISO_HANDLES);
                for (uint8_t a = 0; a < frx.acl_handle_cnt; a++) {
                    for (uint8_t b = a + 1u; b < frx.acl_handle_cnt; b++) {
                        assert(frx.acl_handles[a] != frx.acl_handles[b]);
                    }
                }
                bool has_voice = (frx.sco_handle_cnt != 0u || frx.iso_handle_cnt != 0u);
                bool has_link = (frx.acl_handle_cnt != 0u || has_voice);
                bool dark_f = ((rng >> 2) & 1u) != 0u;
                bool att_f = ((rng >> 3) & 1u) != 0u;
                bool scan_f = ((rng >> 4) & 1u) != 0u;
                bool rec_f = ((rng >> 5) & 1u) != 0u;
                uint32_t req_sleep = 1000u + (rng % 200000u);
                uint32_t capped = bt_pump_voice_cap_us(req_sleep, has_voice);
                if (has_voice) {
                    assert(capped <= 4000u && capped <= req_sleep);
                } else {
                    assert(capped == req_sleep);
                }
                uint32_t b_us = bt_pump_sleep_us(0u, rec_f, att_f, dark_f);
                uint32_t v26_us = bt_pump_sleep_us_v26(b_us, 0u, rec_f, att_f, dark_f, has_link, 200u);
                uint32_t w14_us = bt_pump_sleep_us_w14(v26_us, 0u, rec_f, att_f, dark_f, has_link, scan_f, has_voice);
                if (has_voice) {
                    assert(w14_us <= 4000u && bt_pump_dark_leeway_us(w14_us, dark_f, true) == 0u);
                } else if (!rec_f && !has_link && !scan_f) {
                    if (att_f && !dark_f) assert(w14_us == 50000u);
                    if (!att_f && !dark_f) assert(w14_us == 100000u);
                    if (!att_f && dark_f) assert(w14_us == 250000u);
                }
                rx_evts_fuzz++;
            } else {
                /* BlueTool 5-way route FSM + random sysctl failure rollback */
                struct bt_audio_link_state flnk;
                memset(&flnk, 0, sizeof(flnk));
                flnk.serving = (rng & 8u) ? 1u : 0u;
                flnk.acl = frx.acl_handle_cnt;
                flnk.sco = frx.sco_handle_cnt;
                flnk.iso = frx.iso_handle_cnt;
                flnk.a2dp = (flnk.serving && flnk.acl > 0u && ((rng >> 4) & 1u)) ? 1u : 0u;
                flnk.hint = (flnk.sco > 0u || flnk.iso > 0u) ? 3u : (flnk.a2dp ? 2u : 0u);
                struct bt_route_fsm fsave = frfsm;
                bool fapply = false;
                uint32_t ftgt = cur_route;
                bluetool_bt_audio_route_step(&frfsm, &flnk, cur_route, &fapply, &ftgt);
                assert(ftgt <= BT_AUDIO_ROUTE_USBC);
                if (fapply) {
                    int rc = ((rng >> 6) & 3u) == 0u ? -1 : 0;
                    bluetool_bt_audio_route_commit(&frfsm, &fsave, rc);
                    if (rc != 0) {
                        assert(memcmp(&frfsm, &fsave, sizeof(frfsm)) == 0);
                        route_rollbacks++;
                    } else {
                        cur_route = (uint8_t)ftgt;
                    }
                }
                assert(frfsm.active_bt_route == 0u ||
                       frfsm.active_bt_route == BT_AUDIO_ROUTE_BT_A2DP ||
                       frfsm.active_bt_route == BT_AUDIO_ROUTE_BT_HFP);
            }
        }
        assert(h4_pkts_fuzz > 15000u && rx_evts_fuzz > 15000u && route_rollbacks > 100u);
        printf("[PASS] Wave-8/14 50,000-step BT H4-split/ACL-SCO-ISO/voice-cap/w14-power/route-FSM fuzz (h4=%u rx=%u rollbacks=%u, ASan+UBSan clean)\n",
               h4_pkts_fuzz, rx_evts_fuzz, route_rollbacks);
    }

    /* 11. Wave-14 deterministic bt_pump_sleep_us_w14 bright-idle & detached zero-polling truth table */
    {
        /* Bright idle (attached, 0 links, 0 scan, 0 recent_io): 8 ms -> 50 ms (-84% wakeups) */
        uint32_t b = bt_pump_sleep_us(0u, false, true, false);
        uint32_t v = bt_pump_sleep_us_v26(b, 0u, false, true, false, false, 200u);
        assert(b == 8000u && v == 8000u);
        assert(bt_pump_sleep_us_w14(v, 0u, false, true, false, false, false, false) == 50000u);
        /* Bright active LE scan or active ACL/HID/A2DP link: keeps responsive 8 ms */
        assert(bt_pump_sleep_us_w14(v, 0u, false, true, false, false, true, false) == 8000u);
        assert(bt_pump_sleep_us_w14(v, 0u, false, true, false, true, false, false) == 8000u);
        /* Active HFP SCO / LE Audio ISO: strictly <= 4 ms & 0 coalescing leeway even dark/detached */
        assert(bt_pump_sleep_us_w14(200000u, 0u, false, true, true, true, false, true) == 4000u);
        assert(bt_pump_dark_leeway_us(4000u, true, true) == 0u);
        /* Dark idle attached (0 links): preserves v26 200 ms */
        uint32_t bd = bt_pump_sleep_us(0u, false, true, true);
        uint32_t vd = bt_pump_sleep_us_v26(bd, 0u, false, true, true, false, 200u);
        assert(vd == 200000u && bt_pump_sleep_us_w14(vd, 0u, false, true, true, false, false, false) == 200000u);
        /* Detached standby: 100 ms bright / 250 ms dark */
        assert(bt_pump_sleep_us_w14(25000u, 0u, false, false, false, false, false, false) == 100000u);
        assert(bt_pump_sleep_us_w14(100000u, 0u, false, false, true, false, false, false) == 250000u);
        printf("[PASS] Wave-14 bt_pump_sleep_us_w14 bright-idle 50ms / detached 100-250ms / HFP<=4ms verified\n");

        /* 11b. Wave-18 H4BC detached standby backoff: 500 ms bright (2 Hz) / 2000 ms dark (0.5 Hz) */
        assert(bt_pump_sleep_us_w18(100000u, 0u, false, false, false, false, false, false) == 500000u);
        assert(bt_pump_sleep_us_w18(250000u, 0u, false, false, true,  false, false, false) == 2000000u);
        /* Attached / active-link / scan / recent-IO / pulled-bytes stay unchanged; HFP voice <= 4 ms */
        assert(bt_pump_sleep_us_w18(50000u,  0u, false, true,  false, false, false, false) == 50000u);
        assert(bt_pump_sleep_us_w18(100000u, 4u, false, false, true,  false, false, false) == 100000u);
        assert(bt_pump_sleep_us_w18(100000u, 0u, true,  false, true,  false, false, false) == 100000u);
        assert(bt_pump_sleep_us_w18(100000u, 0u, false, false, true,  true,  false, false) == 100000u);
        assert(bt_pump_sleep_us_w18(100000u, 0u, false, false, true,  false, true,  false) == 100000u);
        assert(bt_pump_sleep_us_w18(200000u, 0u, false, false, true,  true,  false, true)  == 4000u);
        printf("[PASS] Wave-18 bt_pump_sleep_us_w18 H4BC detached 500ms/2000ms standby & active invariants verified\n");
    }

    /* 17. Wave-16: BT 5.4 LE Enh Conn v2 (0x29), dual-SCO codec isolation, Legacy SCO CVSD clear,
     *     multi-disconnect burst tracking, & BlueTool zero-link immediate local route recovery */
    {
        struct redwood_bt_rx_filter_state w16_rx;
        struct redwood_bt_link_tracker w16_tr;
        memset(&w16_rx, 0, sizeof(w16_rx));
        memset(&w16_tr, 0, sizeof(w16_tr));

        /* 17a. BT 5.4 LE Enhanced Connection Complete v2 (0x3e sub 0x29): handle=0x0052 across 1-byte chunks */
        uint8_t le_v2[36];
        memset(le_v2, 0, sizeof(le_v2));
        le_v2[0] = 0x04u; le_v2[1] = 0x3eu; le_v2[2] = 33u;
        le_v2[3] = 0x29u; le_v2[4] = 0x00u; le_v2[5] = 0x52u; le_v2[6] = 0x00u;
        for (size_t i = 0; i < sizeof(le_v2); i++) {
            redwood_bt_filter_rx_stream_ex(&w16_rx, &w16_tr, &le_v2[i], 1u);
        }
        assert(w16_rx.acl_handle_cnt == 1u && w16_rx.acl_handles[0] == 0x0052u);

        /* 17b. Dual SCO (eSCO 0x0041 mSBC air_mode=3 + Legacy SCO 0x0042 CVSD ltype=0):
         *      Legacy SCO clears air_mode=0 (zero stale mSBC pollution), and disconnecting 0x0042
         *      restores surviving 0x0041 mSBC (air_mode=3); disconnecting 0x0041 first preserves CVSD! */
        uint8_t esco41[20] = {
            0x04, 0x2c, 0x11, 0x00, 0x41, 0x00, 1,2,3,4,5,6,
            0x02, 0x0c, 0x02, 0x3c, 0x00, 0x3c, 0x00, 0x03
        };
        uint8_t lsco42[14] = {
            0x04, 0x03, 0x0b, 0x00, 0x42, 0x00, 1,2,3,4,5,6, 0x00, 0x00
        };
        redwood_bt_filter_rx_stream_ex(&w16_rx, &w16_tr, esco41, sizeof(esco41));
        assert(w16_rx.sco_handle_cnt == 1u && w16_rx.sco_air_mode == 3u && w16_rx.sco_link_type == 2u);
        redwood_bt_filter_rx_stream_ex(&w16_rx, &w16_tr, lsco42, sizeof(lsco42));
        assert(w16_rx.sco_handle_cnt == 2u && w16_rx.sco_air_mode == 0u && w16_rx.sco_link_type == 0u);
        uint8_t disc41[7] = { 0x04, 0x05, 0x04, 0x00, 0x41, 0x00, 0x13 };
        redwood_bt_filter_rx_stream_ex(&w16_rx, &w16_tr, disc41, sizeof(disc41));
        assert(w16_rx.sco_handle_cnt == 1u && w16_rx.sco_handles[0] == 0x0042u &&
               w16_rx.sco_air_mode == 0u && w16_rx.sco_link_type == 0u);
        /* Re-add eSCO 0x0041, then disconnect 0x0042 -> surviving 0x0041 restores mSBC air_mode=3 */
        redwood_bt_filter_rx_stream_ex(&w16_rx, &w16_tr, esco41, sizeof(esco41));
        assert(w16_rx.sco_handle_cnt == 2u && w16_rx.sco_air_mode == 3u);
        uint8_t disc42[7] = { 0x04, 0x05, 0x04, 0x00, 0x42, 0x00, 0x13 };
        redwood_bt_filter_rx_stream_ex(&w16_rx, &w16_tr, disc42, sizeof(disc42));
        assert(w16_rx.sco_handle_cnt == 1u && w16_rx.sco_handles[0] == 0x0041u &&
               w16_rx.sco_air_mode == 3u && w16_rx.sco_link_type == 2u);

        /* 17c. HCI Synchronous Connection Changed (0x2d) re-tracks a missing SCO handle */
        uint8_t sync_chg[12] = { 0x04, 0x2d, 0x09, 0x00, 0x49, 0x00, 0x0c, 0x02, 0x3c, 0x00, 0x3c, 0x00 };
        redwood_bt_filter_rx_stream_ex(&w16_rx, &w16_tr, sync_chg, sizeof(sync_chg));
        assert(w16_rx.sco_handle_cnt == 2u && w16_rx.sco_handles[1] == 0x0049u);

        /* 17d. Single-burst multi-disconnect [Disconn 0x0052][Disconn 0x0041][LE Enh Conn v2 0x0052]:
         *      both handles captured in burst_disconn[] even when last_disconn_handle is overwritten! */
        uint8_t burst[7 + 7 + sizeof(le_v2)];
        uint8_t d52[7] = { 0x04, 0x05, 0x04, 0x00, 0x52, 0x00, 0x13 };
        memcpy(burst, d52, 7u);
        memcpy(burst + 7u, disc41, 7u);
        memcpy(burst + 14u, le_v2, sizeof(le_v2));
        redwood_bt_filter_rx_stream_ex(&w16_rx, &w16_tr, burst, (uint32_t)sizeof(burst));
        assert(w16_rx.last_disconn_handle == 0x0041u);
        assert(redwood_bt_link_tracker_saw_disconn(&w16_tr, 0x0052u));
        assert(redwood_bt_link_tracker_saw_disconn(&w16_tr, 0x0041u));
        assert(!redwood_bt_link_tracker_saw_disconn(&w16_tr, 0x0099u));
        assert(w16_rx.acl_handle_cnt == 1u && w16_rx.acl_handles[0] == 0x0052u);

        /* 17e. BlueTool route FSM: all physical links gone (acl=0,sco=0,iso=0,a2dp=0) exits in 0 ticks,
         *      while connected headset (acl=1,a2dp=0) still enforces 3-tick (750 ms) anti-pop debounce! */
        struct bt_route_fsm w16_fsm;
        memset(&w16_fsm, 0, sizeof(w16_fsm));
        bool w16_ap = false;
        uint32_t w16_tgt = BT_AUDIO_ROUTE_SPEAKER;
        struct bt_audio_link_state w16_a2dp = { .serving = 1u, .acl = 1u, .a2dp = 1u, .hint = 2u };
        struct bt_audio_link_state w16_acl_idle = { .serving = 1u, .acl = 1u };
        struct bt_audio_link_state w16_zero_links = { .serving = 1u };
        bluetool_bt_audio_route_step(&w16_fsm, &w16_a2dp, BT_AUDIO_ROUTE_SPEAKER, &w16_ap, &w16_tgt);
        assert(w16_ap && w16_tgt == BT_AUDIO_ROUTE_BT_A2DP);
        /* Connected headset pauses A2DP (acl=1) -> debounced (no immediate switch) */
        bluetool_bt_audio_route_step(&w16_fsm, &w16_acl_idle, BT_AUDIO_ROUTE_BT_A2DP, &w16_ap, &w16_tgt);
        assert(!w16_ap);
        /* Headset powers off completely (acl=0, sco=0, iso=0, a2dp=0) -> IMMEDIATE 0-tick restore! */
        bluetool_bt_audio_route_step(&w16_fsm, &w16_zero_links, BT_AUDIO_ROUTE_BT_A2DP, &w16_ap, &w16_tgt);
        assert(w16_ap && w16_tgt == BT_AUDIO_ROUTE_SPEAKER);
        printf("[PASS] Wave-16 BT 5.4 LE Enh Conn v2, dual-SCO codec isolation, multi-disconn burst & 0-link route exit verified\n");

        /* 17f. Wave-19 BlueTool <-> RedwoodAudio cross-component sync & VoLTE RECEIVER protection:
         *  (a) Fresh FSM (active_bt_route=0) seeing kernel already at BT_HFP (set by audio_plugin.c 100 ms poll)
         *      MUST adopt BT_HFP and immediately restore SPEAKER when BT disconnects (0 dangling mute!).
         *  (b) Fresh FSM seeing dangling BT_A2DP with acl=1 MUST adopt BT_A2DP and exit after 3-tick debounce.
         *  (c) When VoLTE call already switched kernel to RECEIVER while BT drops, BlueTool MUST adopt RECEIVER
         *      and NEVER clobber it back to stale saved_local_route==SPEAKER! */
        struct bt_route_fsm w19_fsm;
        memset(&w19_fsm, 0, sizeof(w19_fsm));
        w19_fsm.saved_local_route = BT_AUDIO_ROUTE_SPEAKER;
        bluetool_bt_audio_route_step(&w19_fsm, &w16_zero_links, BT_AUDIO_ROUTE_BT_HFP, &w16_ap, &w16_tgt);
        assert(w16_ap && w16_tgt == BT_AUDIO_ROUTE_SPEAKER && w19_fsm.active_bt_route == 0u);

        memset(&w19_fsm, 0, sizeof(w19_fsm));
        bluetool_bt_audio_route_step(&w19_fsm, &w16_acl_idle, BT_AUDIO_ROUTE_BT_A2DP, &w16_ap, &w16_tgt);
        assert(!w16_ap && w19_fsm.active_bt_route == BT_AUDIO_ROUTE_BT_A2DP);
        bluetool_bt_audio_route_step(&w19_fsm, &w16_acl_idle, BT_AUDIO_ROUTE_BT_A2DP, &w16_ap, &w16_tgt);
        assert(!w16_ap);
        bluetool_bt_audio_route_step(&w19_fsm, &w16_acl_idle, BT_AUDIO_ROUTE_BT_A2DP, &w16_ap, &w16_tgt);
        assert(w16_ap && w16_tgt == BT_AUDIO_ROUTE_SPEAKER && w19_fsm.active_bt_route == 0u);

        memset(&w19_fsm, 0, sizeof(w19_fsm));
        bluetool_bt_audio_route_step(&w19_fsm, &w16_a2dp, BT_AUDIO_ROUTE_SPEAKER, &w16_ap, &w16_tgt);
        assert(w16_ap && w16_tgt == BT_AUDIO_ROUTE_BT_A2DP && w19_fsm.saved_local_route == BT_AUDIO_ROUTE_SPEAKER);
        /* Incoming VoLTE answered on RECEIVER while BT disconnects -> MUST NOT overwrite RECEIVER to SPEAKER! */
        bluetool_bt_audio_route_step(&w19_fsm, &w16_zero_links, BT_AUDIO_ROUTE_RECEIVER, &w16_ap, &w16_tgt);
        assert(!w16_ap && w19_fsm.active_bt_route == 0u && w19_fsm.saved_local_route == BT_AUDIO_ROUTE_RECEIVER);
        printf("[PASS] Wave-19 BlueTool cross-component dangling-BT adoption & VoLTE RECEIVER anti-clobber verified\n");

        /* 18a. Wave-20 LE ADV admission & dark/audio duplicate suppression + ring headroom guard */
        struct redwood_bt_adv_cache advc;
        memset(&advc, 0, sizeof(advc));
        uint8_t adv_a[18] = {
            0x04, 0x3e, 0x0f, 0x02, 0x01, 0x00, 0x01,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x03, 0x02, 0x01, 0x06, (uint8_t)(int8_t)-60
        };
        uint8_t adv_a_rssi[18];
        memcpy(adv_a_rssi, adv_a, sizeof(adv_a));
        adv_a_rssi[17] = (uint8_t)(int8_t)-62; /* +/-2 dBm RSSI jitter only -> same AD payload */
        uint8_t adv_a_chg[18];
        memcpy(adv_a_chg, adv_a, sizeof(adv_a));
        adv_a_chg[16] = 0x1au; /* AD payload changed (e.g. case-open status) -> MUST pass immediately */
        uint8_t ext_adv[33];
        memset(ext_adv, 0, sizeof(ext_adv));
        ext_adv[0] = 0x04; ext_adv[1] = 0x3e; ext_adv[2] = 30u; ext_adv[3] = 0x0d; ext_adv[4] = 0x01;
        ext_adv[5] = 0x13; ext_adv[7] = 0x01; ext_adv[8] = 0xaa; ext_adv[28] = 4u;
        ext_adv[29] = 0x03; ext_adv[30] = 0x19; ext_adv[31] = 0x80; ext_adv[32] = 0x01;
        uint8_t non_adv_cc[7] = { 0x04, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00 };
        uint8_t non_adv_le_conn[22] = { 0x04, 0x3e, 19u, 0x01, 0x00, 0x25, 0x00 };
        uint8_t sco_f[64] = { 0x03, 0x01, 0x00, 60u };

        /* Bright non-audio discovery: 100% pass-through (0 dedup) */
        for (int k = 0; k < 5; k++) {
            assert(redwood_bt_rx_adv_admit(&advc, adv_a, sizeof(adv_a), 0u, 32768u, false, false, false,
                1000ULL + (uint64_t)k * 10ULL, 1500ULL, 500ULL));
        }
        assert(advc.throttled_dedup == 0u && advc.throttled_ring == 0u);

        /* Dark screen: 1st passes, RSSI-only dup within 1500 ms suppressed, AD change passes, >1500 ms passes */
        assert(redwood_bt_rx_adv_admit(&advc, adv_a, sizeof(adv_a), 0u, 32768u, true, false, false, 10000ULL, 1500ULL, 500ULL));
        assert(!redwood_bt_rx_adv_admit(&advc, adv_a_rssi, sizeof(adv_a_rssi), 0u, 32768u, true, false, false, 10200ULL, 1500ULL, 500ULL));
        assert(advc.throttled_dedup == 1u);
        assert(redwood_bt_rx_adv_admit(&advc, adv_a_chg, sizeof(adv_a_chg), 0u, 32768u, true, false, false, 10300ULL, 1500ULL, 500ULL));
        assert(!redwood_bt_rx_adv_admit(&advc, adv_a_chg, sizeof(adv_a_chg), 0u, 32768u, true, false, false, 11000ULL, 1500ULL, 500ULL));
        assert(redwood_bt_rx_adv_admit(&advc, adv_a_chg, sizeof(adv_a_chg), 0u, 32768u, true, false, false, 11800ULL, 1500ULL, 500ULL));
        /* Ext ADV (0x0d) dedup + cache clear on fresh scan */
        assert(redwood_bt_rx_adv_admit(&advc, ext_adv, sizeof(ext_adv), 0u, 32768u, true, false, false, 12000ULL, 1500ULL, 500ULL));
        assert(!redwood_bt_rx_adv_admit(&advc, ext_adv, sizeof(ext_adv), 0u, 32768u, true, false, false, 12500ULL, 1500ULL, 500ULL));
        redwood_bt_adv_cache_clear_entries(&advc);
        assert(redwood_bt_rx_adv_admit(&advc, ext_adv, sizeof(ext_adv), 0u, 32768u, true, false, false, 12510ULL, 1500ULL, 500ULL));

        /* Bright active audio (500 ms dedup window) */
        assert(redwood_bt_rx_adv_admit(&advc, adv_a, sizeof(adv_a), 0u, 32768u, false, true, false, 20000ULL, 1500ULL, 500ULL));
        assert(!redwood_bt_rx_adv_admit(&advc, adv_a_rssi, sizeof(adv_a_rssi), 0u, 32768u, false, true, false, 20400ULL, 1500ULL, 500ULL));
        assert(redwood_bt_rx_adv_admit(&advc, adv_a_rssi, sizeof(adv_a_rssi), 0u, 32768u, false, true, false, 20500ULL, 1500ULL, 500ULL));

        /* Ring headroom guard (free < flen + 8192) & voice ring guard (used >= 4096): ADV throttled, control/SCO NEVER dropped */
        assert(!redwood_bt_rx_adv_admit(&advc, adv_a, sizeof(adv_a), 25000u, 32768u, false, false, false, 30000ULL, 1500ULL, 500ULL));
        assert(!redwood_bt_rx_adv_admit(&advc, adv_a, sizeof(adv_a), 4096u, 32768u, false, true, true, 30010ULL, 1500ULL, 500ULL));
        assert(redwood_bt_rx_adv_admit(&advc, non_adv_cc, sizeof(non_adv_cc), 32000u, 32768u, true, true, true, 30020ULL, 1500ULL, 500ULL));
        assert(redwood_bt_rx_adv_admit(&advc, non_adv_le_conn, sizeof(non_adv_le_conn), 32000u, 32768u, true, true, true, 30020ULL, 1500ULL, 500ULL));
        assert(redwood_bt_rx_adv_admit(&advc, sco_f, sizeof(sco_f), 32000u, 32768u, true, true, true, 30020ULL, 1500ULL, 500ULL));
        assert(advc.throttled_ring == 2u);

        /* 16-slot eviction wrap-around safety (24 distinct peers) + multi-report fail-open */
        for (uint8_t p = 0; p < 24u; p++) {
            uint8_t peer_adv[18];
            memcpy(peer_adv, adv_a, sizeof(adv_a));
            peer_adv[7] = p;
            assert(redwood_bt_rx_adv_admit(&advc, peer_adv, sizeof(peer_adv), 0u, 32768u, true, false, false, 40000ULL + p, 1500ULL, 500ULL));
        }
        uint8_t multi_adv[18];
        memcpy(multi_adv, adv_a, sizeof(adv_a));
        multi_adv[4] = 2u; /* num_reports == 2 -> fail-open */
        assert(redwood_bt_rx_adv_admit(&advc, multi_adv, sizeof(multi_adv), 0u, 32768u, true, false, false, 40100ULL, 1500ULL, 500ULL));

        /* 18b. Wave-20 H4 ring frame-aligned consumer across wrap-around + small-reader in_frame_rem + 5000-step fuzz */
        {
            static uint8_t rbuf[4096];
            uint32_t rin = 3800u, rout = 3800u, rrem = 0u; /* force wrap-around across 4096 */
            uint8_t f_acl1[1000], f_acl2[1000], f_sco[64], f_cc[7];
            f_acl1[0] = 0x02; f_acl1[1] = 0x0b; f_acl1[2] = 0x20; f_acl1[3] = (uint8_t)(995u & 0xffu); f_acl1[4] = (uint8_t)(995u >> 8);
            memset(f_acl1 + 5, 0x04, 995u); /* hostile 0x04 bytes inside ACL payload */
            memcpy(f_acl2, f_acl1, sizeof(f_acl2));
            f_sco[0] = 0x03; f_sco[1] = 0x41; f_sco[2] = 0x00; f_sco[3] = 60u; memset(f_sco + 4, 0x5a, 60u);
            f_cc[0] = 0x04; f_cc[1] = 0x0e; f_cc[2] = 0x04; f_cc[3] = 0x01; f_cc[4] = 0x03; f_cc[5] = 0x0c; f_cc[6] = 0x00;

            redwood_bt_h4_ring_push(rbuf, sizeof(rbuf), &rin, f_acl1, sizeof(f_acl1));
            redwood_bt_h4_ring_push(rbuf, sizeof(rbuf), &rin, f_acl2, sizeof(f_acl2));
            redwood_bt_h4_ring_push(rbuf, sizeof(rbuf), &rin, f_sco, sizeof(f_sco));
            redwood_bt_h4_ring_push(rbuf, sizeof(rbuf), &rin, f_cc, sizeof(f_cc));
            uint8_t out1[2060], out2[2060];
            uint32_t n1 = redwood_bt_h4_ring_take_aligned(rbuf, sizeof(rbuf), rin, &rout, &rrem, out1, 2060u);
            /* Must stop cleanly at 2000 B (2 complete ACL frames) instead of splitting 64 B SCO into 60+4! */
            assert(n1 == 2000u && rrem == 0u);
            assert(memcmp(out1, f_acl1, 1000u) == 0 && memcmp(out1 + 1000u, f_acl2, 1000u) == 0);
            uint32_t n2 = redwood_bt_h4_ring_take_aligned(rbuf, sizeof(rbuf), rin, &rout, &rrem, out2, 2060u);
            assert(n2 == 71u && rrem == 0u && rin == rout);
            assert(memcmp(out2, f_sco, 64u) == 0 && memcmp(out2 + 64u, f_cc, 7u) == 0);

            /* Small reader (257 B) on 1000 B ACL filled with 0x04 + 64 B SCO: exact in_frame_rem tracking */
            redwood_bt_h4_ring_push(rbuf, sizeof(rbuf), &rin, f_acl1, sizeof(f_acl1));
            redwood_bt_h4_ring_push(rbuf, sizeof(rbuf), &rin, f_sco, sizeof(f_sco));
            uint8_t sm_acc[1200];
            uint32_t sm_got = 0u;
            uint32_t c1 = redwood_bt_h4_ring_take_aligned(rbuf, sizeof(rbuf), rin, &rout, &rrem, sm_acc + sm_got, 257u);
            assert(c1 == 257u && rrem == 743u); sm_got += c1;
            uint32_t c2 = redwood_bt_h4_ring_take_aligned(rbuf, sizeof(rbuf), rin, &rout, &rrem, sm_acc + sm_got, 257u);
            assert(c2 == 257u && rrem == 486u); sm_got += c2;
            uint32_t c3 = redwood_bt_h4_ring_take_aligned(rbuf, sizeof(rbuf), rin, &rout, &rrem, sm_acc + sm_got, 257u);
            assert(c3 == 257u && rrem == 229u); sm_got += c3;
            uint32_t c4 = redwood_bt_h4_ring_take_aligned(rbuf, sizeof(rbuf), rin, &rout, &rrem, sm_acc + sm_got, 257u);
            assert(c4 == 229u && rrem == 0u); sm_got += c4; /* stops at exact end of ACL; 64 B SCO doesn't fit in 28 B left! */
            uint32_t c5 = redwood_bt_h4_ring_take_aligned(rbuf, sizeof(rbuf), rin, &rout, &rrem, sm_acc + sm_got, 257u);
            assert(c5 == 64u && rrem == 0u && rin == rout); sm_got += c5;
            assert(sm_got == 1064u && memcmp(sm_acc, f_acl1, 1000u) == 0 && memcmp(sm_acc + 1000u, f_sco, 64u) == 0);
        }

        /* 18c. Wave-20 bt_pump_sleep_us_w20: SCO<=2.5ms, backlog<=2ms, dark A2DP<=8ms, dark scan quiet 16ms */
        assert(bt_pump_sleep_us_w20(4000u, 0u, false, true, true, true, false, true, false, false) == 2500u);
        assert(bt_pump_sleep_us_w20(1000u, 0u, true,  true, true, true, false, true, false, false) == 1000u);
        assert(bt_pump_sleep_us_w20(200000u, 0u, false, true, true, false, false, false, false, true) == 2000u);
        assert(bt_pump_sleep_us_w20(45000u, 0u, false, true, true, true, false, false, true, false) == 8000u);
        assert(bt_pump_dark_leeway_us(8000u, true, true) == 0u); /* dark A2DP has strict 0 leeway! */
        assert(bt_pump_sleep_us_w20(1000u, 0u, true, true, true, false, true, false, false, false) == 16000u);
        assert(bt_pump_sleep_us_w20(1000u, 0u, true, true, false, false, true, false, false, false) == 1000u); /* bright scan untouched */
        assert(bt_pump_sleep_us_w20(2000000u, 0u, false, false, true, false, false, false, false, false) == 2000000u); /* detached untouched */

        /* 18d. Wave-20 BlueTool fast-reconnect helpers + cross-component A2DP desync self-heal */
        assert(bluetool_ctl_trigger_accepted(0, false));
        assert(bluetool_ctl_trigger_accepted(-1, true));  /* EBUSY = concurrent kernel bring-up -> accepted! */
        assert(!bluetool_ctl_trigger_accepted(-1, false));
        assert(bluetool_ready_wait_step_us(0u, true) == 100000u);
        assert(bluetool_ready_wait_step_us(9u, true) == 100000u);
        assert(bluetool_ready_wait_step_us(10u, true) == 250000u);
        assert(bluetool_ready_wait_step_us(0u, false) == 250000u);
        struct bt_route_fsm w20_fsm;
        memset(&w20_fsm, 0, sizeof(w20_fsm));
        assert(bluetool_route_poll_interval_ms_w20(&w16_zero_links, &w20_fsm, BT_AUDIO_ROUTE_SPEAKER, 16u) == 250u);
        assert(bluetool_route_poll_interval_ms_w20(&w16_zero_links, &w20_fsm, BT_AUDIO_ROUTE_SPEAKER, 0u) == 2000u);
        /* Cross-component desync self-heal: FSM thinks BT_A2DP active, but kernel was briefly reset to SPEAKER
         * (or RECEIVER) by audio_plugin.c before rapid reconnect -> MUST immediately re-apply BT_A2DP! */
        w20_fsm.active_bt_route = BT_AUDIO_ROUTE_BT_A2DP;
        w20_fsm.saved_local_route = BT_AUDIO_ROUTE_SPEAKER;
        bluetool_bt_audio_route_step(&w20_fsm, &w16_a2dp, BT_AUDIO_ROUTE_RECEIVER, &w16_ap, &w16_tgt);
        assert(w16_ap && w16_tgt == BT_AUDIO_ROUTE_BT_A2DP && w20_fsm.saved_local_route == BT_AUDIO_ROUTE_RECEIVER);
        /* Already synced on BT_A2DP -> no redundant switch */
        bluetool_bt_audio_route_step(&w20_fsm, &w16_a2dp, BT_AUDIO_ROUTE_BT_A2DP, &w16_ap, &w16_tgt);
        assert(!w16_ap);
        /* HFP -> A2DP downgrade still respects 3-tick anti-pop debounce */
        w20_fsm.active_bt_route = BT_AUDIO_ROUTE_BT_HFP;
        w20_fsm.exit_debounce = 0u;
        bluetool_bt_audio_route_step(&w20_fsm, &w16_a2dp, BT_AUDIO_ROUTE_BT_HFP, &w16_ap, &w16_tgt);
        assert(!w16_ap && w20_fsm.exit_debounce == 1u);
        printf("[PASS] Wave-20 LE ADV dedup/headroom, H4 aligned ring, pump_w20 & BlueTool fast-reconnect verified\n");

        /* 18e. Wave-21: discovery console dedup filter + Stage 2 high-baud spin/sleep & handshake timing */
        {
            struct redwood_bt_disc_log_filter dflt;
            memset(&dflt, 0, sizeof(dflt));
            const uint8_t p1[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x01 };
            const uint8_t p2[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x02 };
            const uint8_t p3[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x03 };
            const uint8_t p4[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x04 };
            const uint8_t p5[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x05 };
            /* Simulate v58-wave21 real log: 16 interleaved reports from 3 nearby peers -> exactly 3 lines! */
            uint32_t emitted = 0u;
            for (int r = 0; r < 16; r++) {
                const uint8_t *addr = (r % 3 == 0) ? p1 : ((r % 3 == 1) ? p2 : p3);
                if (redwood_bt_disc_log_would_emit(&dflt, addr, REDWOOD_BT_LOG_LE_ADV_MAX)) {
                    assert(redwood_bt_disc_log_record(&dflt, addr, REDWOOD_BT_LOG_LE_ADV_MAX));
                    emitted++;
                } else {
                    assert(!redwood_bt_disc_log_record(&dflt, addr, REDWOOD_BT_LOG_LE_ADV_MAX));
                }
            }
            assert(emitted == 3u && dflt.seen_cnt == 3u && dflt.total_logged == 3u);
            /* 4th distinct peer passes; 5th distinct peer capped at REDWOOD_BT_LOG_LE_ADV_MAX (4) */
            assert(redwood_bt_disc_log_record(&dflt, p4, REDWOOD_BT_LOG_LE_ADV_MAX));
            assert(dflt.seen_cnt == 4u && dflt.total_logged == 4u);
            assert(!redwood_bt_disc_log_would_emit(&dflt, p5, REDWOOD_BT_LOG_LE_ADV_MAX));
            assert(!redwood_bt_disc_log_record(&dflt, p5, REDWOOD_BT_LOG_LE_ADV_MAX));
            assert(!redwood_bt_disc_log_would_emit(NULL, p1, 4u));
            assert(!redwood_bt_disc_log_record(&dflt, NULL, 4u));

            /* Wave-22 Stage 2 high-baud TX wait: 15 us spin for iter 0..47 (720 us covers 192 B FIFO @ 3.2 Mbps),
             * then 50 us sleep; Stage 3 & 115200 NEVER spin */
            bool spin = false;
            assert(redwood_bt_tx_wait_us(3200000u, 0u,  false, &spin) == 15u && spin == true);
            assert(redwood_bt_tx_wait_us(3200000u, 47u, false, &spin) == 15u && spin == true);
            assert(redwood_bt_tx_wait_us(3200000u, 48u, false, &spin) == 50u && spin == false);
            assert(redwood_bt_tx_wait_us(115200u,  0u,  false, &spin) == 50u && spin == false);
            assert(redwood_bt_tx_wait_us(3200000u, 0u,  true,  &spin) == 50u && spin == false);

            /* Wave-23 Stage 2 high-baud RX event poll: 25 us spin for iter 0..47 (1200 us ACK window for 54 NVM segs),
             * then 100 us sleep; 115200 NEVER spins */
            assert(redwood_bt_rx_event_poll_us(3200000u, 0u,  &spin) == 25u  && spin == true);
            assert(redwood_bt_rx_event_poll_us(3200000u, 47u, &spin) == 25u  && spin == true);
            assert(redwood_bt_rx_event_poll_us(3200000u, 48u, &spin) == 100u && spin == false);
            assert(redwood_bt_rx_event_poll_us(115200u,  0u,  &spin) == 100u && spin == false);

            /* Wave-22 BlueTool cfprefsd fork gate: sync only when plist was missing/upgraded */
            assert(bluetool_should_sync_cfprefsd(true) == true);
            assert(bluetool_should_sync_cfprefsd(false) == false);

            /* Wave-24 Handshake settle + 4-probe schedule preserves exact 560 ms worst-case ROM window
             * while preventing early-ROM Probe 0 misses (40ms overlapped with ~15ms FAT16 mount) */
            assert(redwood_bt_handshake_settle_ms(0u) == 40u);
            assert(redwood_bt_handshake_settle_ms(1u) == 20u);
            assert(redwood_bt_handshake_probe_count_w23(0u) == 4u);
            assert(redwood_bt_handshake_probe_count_w23(1u) == 1u);
            assert(redwood_bt_handshake_probe_timeout_ms(0u, 0u) == 50u);
            uint32_t win0 = redwood_bt_handshake_settle_ms(0u);
            for (unsigned p = 0u; p < redwood_bt_handshake_probe_count_w23(0u); p++) {
                win0 += redwood_bt_handshake_probe_timeout_ms(0u, p);
            }
            assert(win0 == 560u);
            assert(redwood_bt_handshake_probe_timeout_ms(1u, 0u) == 300u);

            /* Wave-23/24 cold BT_EN reset pulse + FAT-mount settle overlap + 16-seg pipelined rampatch TX */
            assert(redwood_bt_bten_reset_pulse_ms_w23(true)  == 10u);
            assert(redwood_bt_bten_reset_pulse_ms_w23(false) == 100u);
            assert(redwood_bt_remaining_settle_ms_w23(40u, 0u)  == 40u);
            assert(redwood_bt_remaining_settle_ms_w23(40u, 15u) == 25u);
            assert(redwood_bt_remaining_settle_ms_w23(40u, 40u) == 0u);
            assert(redwood_bt_remaining_settle_ms_w23(40u, 65u) == 0u);
            assert(redwood_bt_patch_batch_segs_w23(3200000u, QCA_SKIP_EVT_VSE_CC) == 16u);
            assert(redwood_bt_patch_batch_segs_w23(921600u,  QCA_SKIP_EVT_VSE_CC) == 16u);
            assert(redwood_bt_patch_batch_segs_w23(115200u,  QCA_SKIP_EVT_VSE_CC) == 1u);
            assert(redwood_bt_patch_batch_segs_w23(3200000u, QCA_SKIP_EVT_NONE)   == 1u);
            assert(redwood_bt_patch_batch_segs_w23(3200000u, QCA_SKIP_EVT_VSE)    == 1u);

            /* Wave-24 Stage-2 HCI header validator (rejects ev1=0x00/0x01 real-silicon desyncs!),
             * shared overall command deadline math, and fast HCI_RESET timeout/backoff schedule */
            assert( redwood_bt_stage2_evt_hdr_valid_w24(QCA_HCI_EVT_CMD_COMPLETE, 3u));
            assert( redwood_bt_stage2_evt_hdr_valid_w24(QCA_HCI_EVT_CMD_COMPLETE, 4u));
            assert(!redwood_bt_stage2_evt_hdr_valid_w24(QCA_HCI_EVT_CMD_COMPLETE, 2u));
            assert( redwood_bt_stage2_evt_hdr_valid_w24(QCA_HCI_EVT_CMD_STATUS, 4u));
            assert(!redwood_bt_stage2_evt_hdr_valid_w24(QCA_HCI_EVT_CMD_STATUS, 3u));
            assert(!redwood_bt_stage2_evt_hdr_valid_w24(QCA_HCI_EVT_CMD_STATUS, 5u));
            assert( redwood_bt_stage2_evt_hdr_valid_w24(QCA_HCI_EVT_HW_ERROR, 1u));
            assert(!redwood_bt_stage2_evt_hdr_valid_w24(QCA_HCI_EVT_HW_ERROR, 0u));
            assert(!redwood_bt_stage2_evt_hdr_valid_w24(QCA_HCI_EVT_HW_ERROR, 2u));
            assert( redwood_bt_stage2_evt_hdr_valid_w24(QCA_HCI_EVT_LE_META, 1u));
            assert( redwood_bt_stage2_evt_hdr_valid_w24(QCA_HCI_EVT_VENDOR, 1u));
            assert(!redwood_bt_stage2_evt_hdr_valid_w24(QCA_HCI_EVT_VENDOR, 0u));
            assert(!redwood_bt_stage2_evt_hdr_valid_w24(0x00u, 0x0cu)); /* wave6/15b/23b ev1=0 */
            assert(!redwood_bt_stage2_evt_hdr_valid_w24(0x01u, 0x40u)); /* wave16/23/25 ev1=0x1 st=0x40 */
            assert(!redwood_bt_stage2_evt_hdr_valid_w24(0x01u, 0x01u)); /* impossible in Stage 2 */
            assert(!redwood_bt_stage2_evt_hdr_valid_w24(0x05u, 0x04u));
            assert(redwood_bt_remaining_deadline_ms_w24(400000000ULL, 0ULL)         == 400u);
            assert(redwood_bt_remaining_deadline_ms_w24(400000000ULL, 1ULL)         == 400u);
            assert(redwood_bt_remaining_deadline_ms_w24(400000000ULL, 1000000ULL)   == 399u);
            assert(redwood_bt_remaining_deadline_ms_w24(400000000ULL, 399999999ULL) == 1u);
            assert(redwood_bt_remaining_deadline_ms_w24(400000000ULL, 400000000ULL) == 0u);
            assert(redwood_bt_remaining_deadline_ms_w24(400000000ULL, 900000000ULL) == 0u);
            assert(redwood_bt_hci_reset_timeout_ms_w24(0u) == 400u);
            assert(redwood_bt_hci_reset_timeout_ms_w24(1u) == 1000u);
            assert(redwood_bt_hci_reset_backoff_ms_w24()   == 50u);

            /* Wave-25 BlueTool posix_spawn self-reexec helpers (ObjC fork-safety, zero fork()) */
            const char *const argv_help[]  = { "/redwood/bin/bluetool", "--sync-cfprefsd", NULL };
            const char *const argv_help3[] = { "/usr/sbin/BlueTool", "--sync-cfprefsd", "--extra", NULL };
            const char *const argv_main[]  = { "/redwood/bin/bluetool", NULL };
            const char *const argv_other[] = { "/redwood/bin/bluetool", "--sync-cfprefsd-bad", NULL };
            const char *const argv_null1[] = { "/redwood/bin/bluetool", NULL, NULL };
            assert( bluetool_is_cfprefsd_helper_argv_w25(2, argv_help));
            assert( bluetool_is_cfprefsd_helper_argv_w25(3, argv_help3));
            assert(!bluetool_is_cfprefsd_helper_argv_w25(0, NULL));
            assert(!bluetool_is_cfprefsd_helper_argv_w25(1, argv_main));
            assert(!bluetool_is_cfprefsd_helper_argv_w25(2, NULL));
            assert(!bluetool_is_cfprefsd_helper_argv_w25(2, argv_null1));
            assert(!bluetool_is_cfprefsd_helper_argv_w25(2, argv_other));
            assert(strcmp(bluetool_select_self_exec_path_w25("/redwood/bin/bluetool", "/usr/sbin/BlueTool"),
                "/redwood/bin/bluetool") == 0);
            assert(strcmp(bluetool_select_self_exec_path_w25("/tmp/test_bt", "/redwood/bin/bluetool"),
                "/tmp/test_bt") == 0);
            assert(strcmp(bluetool_select_self_exec_path_w25("/usr/sbin/BlueTool", "/redwood/bin/bluetool"),
                "/redwood/bin/bluetool") == 0);
            assert(strcmp(bluetool_select_self_exec_path_w25("/usr/sbin/BlueTool", "/usr/sbin/BlueTool"),
                "/redwood/bin/bluetool") == 0);
            assert(strcmp(bluetool_select_self_exec_path_w25(NULL, "/opt/bt_custom"),
                "/opt/bt_custom") == 0);
            assert(strcmp(bluetool_select_self_exec_path_w25("", "/opt/bt_custom"),
                "/opt/bt_custom") == 0);
            assert(strcmp(bluetool_select_self_exec_path_w25("rel/bt", "rel/bt2"),
                "/redwood/bin/bluetool") == 0);
            assert(strcmp(bluetool_select_self_exec_path_w25("/", "/"),
                "/redwood/bin/bluetool") == 0);
            assert(strcmp(bluetool_select_self_exec_path_w25(NULL, NULL),
                "/redwood/bin/bluetool") == 0);
            printf("[PASS] Wave-21..25 dedup, spin, 40ms+4probe(560ms), 16-seg batch, Stage-2 resync & BlueTool posix_spawn verified\n");
        }
    }

    printf("[PASS] Suite 1 QCA protocol, baudrate, TLV/ELF/NVM, RF-NVM, A2DP/HFP router & Stage 3 VSC/BlueTool (ASan+UBSan clean)\n");
    return 0;
}
'''
    run_c_test("proto_policy", code)


def test_suite_fat_and_stage2_mock():
    """Extract and run the real FAT16 streaming engine + SPMI/TLMM/GCC/SE14 Stage 2 state machine
    against an in-memory FAT16 bluetooth_b partition and a simulated QCC2072 controller."""
    # Extract everything from BT_C after the kernel #includes and externs, replacing kernel primitives with mocks
    marker = "/* ---- SPMI v7 arbiter registers"
    body = BT_C[BT_C.index(marker):]
    # Remove SYSCTL_PROC macros & sysctl handlers that reference XNU struct sysctl_oid / struct sysctl_req
    cut_sysctl = body.index("/* ========================================================================== */\n/* Sysctls:")
    cut_life = body.index("/* ========================================================================== */\n/* Lifecycle hooks")
    fmt_stats_fn = extract_func(BT_C, "size_t BT_COLD\nredwood_bt_format_stats(")
    fmt_link_fn = extract_func(BT_C, "size_t\nredwood_bt_format_audio_link(")
    body_mock = body[:cut_sysctl] + "\n" + fmt_stats_fn + "\n" + fmt_link_fn + "\n" + body[cut_life:]
    # Remove XNU-only attributes/builtins
    body_mock = body_mock.replace("__unused ", "")
    body_mock = body_mock.replace("__printflike(1, 2)", "")
    body_mock = body_mock.replace("__printflike(4, 5)", "")

    code = r'''
#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef EFTYPE
#define EFTYPE 79
#endif
#ifndef ECANCELED
#define ECANCELED 125
#endif
#ifndef NSEC_PER_USEC
#define NSEC_PER_USEC 1000ULL
#define NSEC_PER_MSEC 1000000ULL
#define NSEC_PER_SEC  1000000000ULL
#endif

typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
typedef int wait_result_t;
typedef void *thread_t;
typedef int kern_return_t;
#define KERN_SUCCESS 0
#define Z_WAITOK 0
#define LCK_GRP_DECLARE(n, s) int n __attribute__((unused)) = 0
#define LCK_MTX_DECLARE(n, g) int n __attribute__((unused)) = 0
#define __builtin_arm_dsb(x) ((void)(x))
#define __builtin_arm_yield() ((void)0)

#include "redwood_bt.h"

/* ---- Mock kernel primitives & hardware registers ---- */
static uint64_t mock_time_ns = 1000000ULL;
static int mock_spmi_lock_depth = 0;
static int mock_spmi_lock_ops = 0;
static int mock_mtx_lock_ops = 0;
static int mock_sleep_calls = 0;
static uint32_t mock_sleep_ms_log[64];
static uint32_t mock_sleep_ms_cnt = 0;
static bool mock_irqs_enabled = true;

static uint64_t mach_absolute_time(void) { mock_time_ns += 1000ULL; return mock_time_ns; }
static void nanoseconds_to_absolutetime(uint64_t ns, uint64_t *out) { *out = ns; }
static void absolutetime_to_nanoseconds(uint64_t a, uint64_t *out) { *out = a; }
static bool ml_get_interrupts_enabled(void) { return mock_irqs_enabled; }
static void loader_log_putc(char c) { (void)c; }
static bool hakios_soc_is_sm8750(void) { return true; }
static void delay_for_interval(uint32_t v, uint64_t scale) {
    if (scale == NSEC_PER_MSEC && mock_sleep_ms_cnt < 64u) {
        mock_sleep_ms_log[mock_sleep_ms_cnt++] = v;
    }
    mock_sleep_calls++;
}
static void *kalloc_data(vm_size_t sz, int fl) { (void)fl; return calloc(1, sz); }
static void kfree_data(void *p, vm_size_t sz) { (void)sz; free(p); }
static void lck_mtx_lock(int *l) { (void)l; mock_mtx_lock_ops++; }
static void lck_mtx_unlock(int *l) { (void)l; }
static bool lck_mtx_try_lock(int *l) { (void)l; return true; }
static bool PE_parse_boot_argn(const char *arg, void *buf, int len) { (void)arg; (void)buf; (void)len; return false; }
static kern_return_t thread_terminate(thread_t t) { (void)t; return KERN_SUCCESS; }
static thread_t current_thread(void) { return NULL; }
static size_t strlcpy(char *dst, const char *src, size_t cap) {
    size_t n = strlen(src);
    if (cap > 0) {
        size_t c = n < cap - 1 ? n : cap - 1;
        memcpy(dst, src, c);
        dst[c] = '\0';
    }
    return n;
}
static void redwood_spmi_lock(void) { assert(mock_spmi_lock_depth == 0); mock_spmi_lock_depth++; mock_spmi_lock_ops++; }
static void redwood_spmi_unlock(void) { assert(mock_spmi_lock_depth == 1); mock_spmi_lock_depth--; }

/* Synthetic FAT16 /dev/rufs_bluetooth_b image (128 KiB, bps=512, spc=4 -> csz=2048) */
static uint8_t mock_fat_img[128 * 1024];
static uint32_t mock_ufs_reads = 0;

static int redwood_ufs_read_named(const char *name, uint64_t offset, void *buf, uint64_t len) {
    /* Strict read-only partition whitelist assertion */
    assert(strcmp(name, "bluetooth_b") == 0 || strcmp(name, "bluetooth_a") == 0);
    if (strcmp(name, "bluetooth_b") != 0) return ENOENT;
    if (offset + len > sizeof(mock_fat_img)) return EINVAL;
    memcpy(buf, mock_fat_img + offset, (size_t)len);
    mock_ufs_reads++;
    return 0;
}

/* Mock hardware MMIO spaces */
static uint8_t mock_arb_core[0x3000];
static uint8_t mock_arb_cnfg[0x4000];
static uint8_t mock_arb_obs[0x8000];
static uint8_t mock_arb_chnl_bten[0x1000];
static uint8_t mock_tlmm[0x102000];
static uint8_t mock_gcc[0x60000];
static uint8_t mock_se14[0x4000];

static uint8_t mock_bten_regs[256];
static bool mock_r41_written = false;
static bool mock_gpio18_written = false;

/* Simulated QCC2072 controller attached to SE14 */
static bool mock_chip_ignore_fc48 = false;
static bool mock_chip_is_peach = true;
static uint16_t mock_chip_board_id = 0x002au;
static bool mock_chip_accept_peri_baud = true;
static bool mock_pending_peri_reply = false;
static bool mock_chip_placeholder_mac = false;
static uint32_t mock_fail_hci_reset_cnt = 0;
static bool mock_inject_w24_reset_tail_glitch = false;
static uint32_t mock_inject_w24_vse_burst_cnt = 0;
static bool mock_inject_w24_post_dlog_vse = false;
static uint8_t mock_chip_bdaddr_le[6] = { 0x66, 0x55, 0x44, 0x33, 0x22, 0x12 };
static bool mock_got_write_bdaddr = false;
static uint8_t mock_acl_rx[2060];
static uint32_t mock_acl_rx_len = 0;
static uint32_t mock_acl_rem = 0;
static uint32_t mock_sco_rx_cnt = 0;
static uint32_t mock_sco_rx_bytes = 0;
static uint32_t mock_s3_notify_calls = 0;
static uint32_t mock_s3_on_ready_calls = 0;
static uint32_t mock_s3_plumbing_calls = 0;
static uint32_t mock_s3_auto_calls = 0;
static uint32_t mock_chip_baud = 115200u;
static uint32_t mock_host_baud = 115200u;
static uint8_t mock_tx_acc[8192];
static uint32_t mock_tx_expect = 0, mock_tx_have = 0;
static uint8_t mock_rx_q[8192];
static uint32_t mock_rx_head = 0, mock_rx_tail = 0;
static uint8_t mock_patch_rx[16384];
static uint32_t mock_patch_rx_len = 0, mock_patch_segs = 0, mock_patch_tx_calls = 0;
static uint8_t mock_nvm_rx[4096];
static uint32_t mock_nvm_rx_len = 0, mock_nvm_segs = 0;
static bool mock_got_preshutdown = false;

static void q_push(const uint8_t *p, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        mock_rx_q[mock_rx_tail++ % sizeof(mock_rx_q)] = p[i];
    }
}
static uint32_t q_used(void) { return mock_rx_tail - mock_rx_head; }

static void mock_chip_handle_cmd(const uint8_t *p, uint32_t n) {
    if (mock_bten_regs[0x44] != 0x80u) return; /* chip powered off */
    if (mock_host_baud != mock_chip_baud) return; /* baud mismatch -> silent */
    if (mock_acl_rem > 0) {
        uint32_t take = n < mock_acl_rem ? n : mock_acl_rem;
        if (mock_acl_rx_len + take <= sizeof(mock_acl_rx)) {
            memcpy(mock_acl_rx + mock_acl_rx_len, p, take);
            mock_acl_rx_len += take;
        }
        mock_acl_rem -= take;
        return;
    }
    if (n == 7 && p[0] == QCA_PERI_PKT_CMD && p[1] == 0x00 && p[2] == 0xf1 && p[3] == 0xff &&
        p[4] == 0x02 && p[5] == QCA_PERI_SUB_SET_BAUD) {
        /* Host must have disabled HW flow control before PERI set-baud */
        assert((*(uint32_t *)(mock_se14 + 0x25cu) & (1u << 1)) != 0);
        assert(*(uint32_t *)(mock_se14 + 0x2acu) == ((1u << 31) | (1u << 1)));
        if (mock_chip_accept_peri_baud && p[6] == QCA_BAUDRATE_3200000) {
            mock_chip_baud = 3200000u;
            mock_pending_peri_reply = true; /* delivered once host switches rate & drops RFR */
        }
        return;
    }
    if (n >= 5 && p[0] == 0x02) {
        /* Raw ACL packet (single or first chunk of split frame): capture verbatim */
        uint32_t total = 5u + (uint32_t)p[3] + ((uint32_t)p[4] << 8);
        mock_acl_rx_len = n < sizeof(mock_acl_rx) ? n : (uint32_t)sizeof(mock_acl_rx);
        memcpy(mock_acl_rx, p, mock_acl_rx_len);
        mock_acl_rem = total > n ? (total - n) : 0u;
        return;
    }
    if (n >= 4 && p[0] == 0x03) {
        mock_sco_rx_cnt++;
        mock_sco_rx_bytes += n;
        return;
    }
    if (n < 4 || p[0] != 0x01) return;
    uint16_t op = (uint16_t)(p[1] | (p[2] << 8));
    if (op == 0xfc48 && n >= 5) {
        if (!mock_chip_ignore_fc48 && p[4] == QCA_BAUDRATE_3200000) {
            mock_chip_baud = 3200000u;
        }
        return;
    }
    if (op == 0xfc00 && n >= 5) {
        uint8_t sub = p[4];
        if (sub == 0x19) {
            uint8_t ev[21] = {
                0x04, 0x0e, 0x12, 0x01, 0x00, 0xfc, 0x00, 0x19, 0x00,
                0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
                0x00, 0x02, mock_chip_is_peach ? 0x21u : 0x20u, 0x40
            };
            q_push(ev, sizeof(ev));
        } else if (sub == 0x1e && n >= 6) {
            /* Wave-23: parse 1 or more concatenated H4 TLV commands in a single GENI TX burst */
            uint32_t off = 0u;
            bool counted_patch_tx = false;
            while (off < n) {
                assert(off + 6u <= n);
                assert(p[off] == 0x01u && p[off + 1u] == 0x00u && p[off + 2u] == 0xfcu && p[off + 4u] == 0x1eu);
                uint8_t slen = p[off + 5u];
                assert(p[off + 3u] == (uint8_t)(2u + slen));
                assert(off + 6u + (uint32_t)slen <= n);
                if (mock_patch_rx_len < 6000u) {
                    if (!counted_patch_tx) {
                        mock_patch_tx_calls++;
                        counted_patch_tx = true;
                    }
                    memcpy(mock_patch_rx + mock_patch_rx_len, p + off + 6u, slen);
                    mock_patch_rx_len += slen;
                    mock_patch_segs++;
                    if (slen < 243u || mock_patch_rx_len == 6000u) {
                        uint8_t ev[8] = { 0x04, 0x0e, 0x05, 0x01, 0x00, 0xfc, 0x00, 0x1e };
                        q_push(ev, sizeof(ev));
                    }
                } else {
                    memcpy(mock_nvm_rx + mock_nvm_rx_len, p + off + 6u, slen);
                    mock_nvm_rx_len += slen;
                    mock_nvm_segs++;
                    uint8_t ev[8] = { 0x04, 0x0e, 0x05, 0x01, 0x00, 0xfc, 0x00, 0x1e };
                    q_push(ev, sizeof(ev));
                }
                off += 6u + (uint32_t)slen;
            }
            assert(off == n);
        } else if (sub == 0x23) {
            uint8_t ev[11] = {
                0x04, 0x0e, 0x08, 0x01, 0x00, 0xfc, 0x00, 0x23, 0x00,
                (uint8_t)(mock_chip_board_id >> 8), (uint8_t)(mock_chip_board_id & 0xffu)
            };
            q_push(ev, sizeof(ev));
        } else if (sub == 0x20) {
            const char *lbl = "GANGES-20-TEST";
            uint8_t ev[32] = { 0x04, 0x0e, (uint8_t)(6 + strlen(lbl)), 0x01, 0x00, 0xfc, 0x00, 0x20, (uint8_t)strlen(lbl) };
            memcpy(ev + 9, lbl, strlen(lbl));
            q_push(ev, (uint32_t)(9 + strlen(lbl)));
        }
    } else if (op == 0xfc14 && n >= 10) {
        mock_got_write_bdaddr = true;
        memcpy(mock_chip_bdaddr_le, p + 4, 6u);
        mock_chip_placeholder_mac = false;
        uint8_t ev[7] = { 0x04, 0x0e, 0x04, 0x01, 0x14, 0xfc, 0x00 };
        q_push(ev, sizeof(ev));
    } else if (op == 0xfc17) {
        uint8_t ev[7] = { 0x04, 0x0e, 0x04, 0x01, 0x17, 0xfc, 0x00 };
        q_push(ev, sizeof(ev));
        if (mock_inject_w24_post_dlog_vse) {
            /* Simulate trailing unsolicited QCA boot/log VSE containing interior 0x04 0x01 ... 0x40 */
            uint8_t vse[12] = { 0x04, 0xff, 0x09, 0x01, 0xaa, 0x04, 0x01, 0x40, 0x11, 0x22, 0x33, 0x40 };
            q_push(vse, sizeof(vse));
        }
    } else if (op == 0x0c03) {
        if (mock_inject_w24_reset_tail_glitch) {
            /* Exact v58-wave25 / wave15b / wave23b real-silicon repro:
             *   IBS 0xFE + chopped tail bytes [0x04 0x01 0x40 ... 0x40] + [0x04 0x00 0x20 ... 0x0c]
             *   + valid QCA VSE + real HCI_RESET Command Complete right behind them! */
            uint8_t glitch[] = {
                0xfe,
                0x04, 0x01, 0x40, 0x11, 0x22, 0x33, 0x40,
                0x04, 0x00, 0x20, 0xaa, 0xbb, 0x0c,
                0x04, 0xff, 0x04, 0x01, 0x55, 0x66, 0x77,
            };
            q_push(glitch, sizeof(glitch));
            mock_inject_w24_reset_tail_glitch = false;
        }
        if (mock_inject_w24_vse_burst_cnt > 0u) {
            /* Simulate >32 QCA VSE burst (wave16/wave23 exhaustion repro) before HCI_RESET CC */
            uint8_t vse_one[6] = { 0x04, 0xff, 0x03, 0x01, 0x02, 0x03 };
            for (uint32_t k = 0u; k < mock_inject_w24_vse_burst_cnt; k++) {
                q_push(vse_one, sizeof(vse_one));
            }
            mock_inject_w24_vse_burst_cnt = 0u;
        }
        if (mock_fail_hci_reset_cnt > 0) {
            mock_fail_hci_reset_cnt--;
            uint8_t ev[7] = { 0x04, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x01 }; /* simulate transient warm-reboot error */
            q_push(ev, sizeof(ev));
            return;
        }
        uint8_t ev[7] = { 0x04, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00 };
        q_push(ev, sizeof(ev));
    } else if (op == 0x1001) {
        uint8_t ev[15] = { 0x04, 0x0e, 0x0c, 0x01, 0x01, 0x10, 0x00, 13, 0x00, 0x20, 13, 0x1d, 0x00, 0x02, 0x00 };
        q_push(ev, sizeof(ev));
    } else if (op == 0x1002) {
        /* Read Local Supported Commands: octet 18 initially 0x00 -> Stage 3 filter must patch |= 0x0c! */
        uint8_t ev[71];
        memset(ev, 0, sizeof(ev));
        ev[0] = 0x04; ev[1] = 0x0e; ev[2] = 0x44; ev[3] = 0x01; ev[4] = 0x02; ev[5] = 0x10; ev[6] = 0x00;
        q_push(ev, sizeof(ev));
    } else if (op == 0x1009) {
        uint8_t ev[13] = { 0x04, 0x0e, 0x0a, 0x01, 0x09, 0x10, 0x00, 0, 0, 0, 0, 0, 0 };
        if (mock_chip_placeholder_mac) {
            uint8_t ph[6] = { 0x00, 0xbd, 0x00, 0x00, 0xbd, 0x00 };
            memcpy(ev + 7, ph, 6u);
        } else {
            memcpy(ev + 7, mock_chip_bdaddr_le, 6u);
        }
        q_push(ev, sizeof(ev));
    } else if (op == 0xfc08) {
        mock_got_preshutdown = true;
        uint8_t ev[7] = { 0x04, 0x0e, 0x04, 0x01, 0x08, 0xfc, 0x00 };
        q_push(ev, sizeof(ev));
    } else if (op == 0x200b) {
        uint8_t ev[7] = { 0x04, 0x0e, 0x04, 0x01, 0x0b, 0x20, 0x00 };
        q_push(ev, sizeof(ev));
    } else if (op == 0x200c) {
        uint8_t ev[7] = { 0x04, 0x0e, 0x04, 0x01, 0x0c, 0x20, 0x00 };
        q_push(ev, sizeof(ev));
        if (n >= 5u && p[4] == 1u) {
            /* Emit realistic 18-byte HCI LE Advertising Report (subevent 0x02) */
            uint8_t adv[18] = {
                0x04, 0x3e, 0x0f, 0x02, 0x01, 0x00, 0x01,
                0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x03, 0x02, 0x01, 0x06, 0xc8
            };
            q_push(adv, sizeof(adv));
        }
    } else if (op == 0x0c13) {
        uint8_t ev[7] = { 0x04, 0x0e, 0x04, 0x01, 0x13, 0x0c, 0x00 };
        q_push(ev, sizeof(ev));
    } else if (op == 0x0c1a) {
        uint8_t ev[7] = { 0x04, 0x0e, 0x04, 0x01, 0x1a, 0x0c, 0x00 };
        q_push(ev, sizeof(ev));
    } else if (op == 0x0401) {
        /* Command Status (0x0f) + 258-byte Extended Inquiry Result (0x2f) + Inquiry Complete (0x01) */
        uint8_t cs[7] = { 0x04, 0x0f, 0x04, 0x00, 0x01, 0x01, 0x04 };
        q_push(cs, sizeof(cs));
        uint8_t eir[258];
        memset(eir, 0, sizeof(eir));
        eir[0] = 0x04; eir[1] = 0x2f; eir[2] = 0xff; eir[3] = 0x01;
        eir[4] = 0xaa; eir[5] = 0xbb; eir[6] = 0xcc; eir[7] = 0xdd; eir[8] = 0xee; eir[9] = 0x10;
        eir[10] = 0x01; eir[11] = 0x00;
        eir[12] = 0x0c; eir[13] = 0x02; eir[14] = 0x5a; /* CoD: Smartphone */
        eir[17] = (uint8_t)(int8_t)-52;
        eir[18] = 0x0a; eir[19] = 0x09;
        memcpy(eir + 20, "TestPhone", 9u);
        q_push(eir, sizeof(eir));
        uint8_t ic[4] = { 0x04, 0x01, 0x01, 0x00 };
        q_push(ic, sizeof(ic));
    }
}

static vm_offset_t ml_io_map(vm_offset_t phys, vm_size_t sz) {
    (void)sz;
    if (phys == REDWOOD_BT_ARB_CORE_PHYS) return (vm_offset_t)mock_arb_core;
    if (phys == REDWOOD_BT_ARB_CNFG_PHYS) return (vm_offset_t)mock_arb_cnfg;
    if (phys == REDWOOD_BT_ARB_OBSERVER_PHYS) return (vm_offset_t)mock_arb_obs;
    if (phys == REDWOOD_BT_ARB_CHNLS_PHYS + REDWOOD_BT_ARB_CHNL_STRIDE * 629u) return (vm_offset_t)mock_arb_chnl_bten;
    if (phys == REDWOOD_BT_TLMM_PHYS) return (vm_offset_t)mock_tlmm;
    if (phys == REDWOOD_BT_GCC_PHYS) return (vm_offset_t)mock_gcc;
    if (phys == REDWOOD_BT_SE14_PHYS) return (vm_offset_t)mock_se14;
    return 0;
}

/* Intercept mmio_rd32 / mmio_wr32 by renaming real ones inside body_mock */
static uint32_t mock_mmio_rd32(vm_offset_t addr);
static void mock_mmio_wr32(vm_offset_t addr, uint32_t val);

#define mmio_rd32 mock_mmio_rd32
#define mmio_wr32 mock_mmio_wr32
''' + body_mock.replace("static inline uint32_t\nmmio_rd32(", "static inline uint32_t\nunused_mmio_rd32(").replace("static inline void\nmmio_wr32(", "static inline void\nunused_mmio_wr32(") + r'''
#undef mmio_rd32
#undef mmio_wr32

static void bt_stage3_notify_rx(void) { (void)g_bt_kctl_up; mock_s3_notify_calls++; }
static void bt_stage3_setup_plumbing(void) {
    mock_s3_plumbing_calls++;
    g_bt.s3_node_made = true;
    g_bt.s3_kctl_reg = true;
    __atomic_store_n(&g_bt_s3_owned, 1u, __ATOMIC_RELEASE);
}
static void bt_stage3_spawn_auto(void) { mock_s3_auto_calls++; }
static void bt_stage3_on_ready(void) {
    mock_s3_on_ready_calls++;
    bt_h4_ring_reset();
    __atomic_store_n(&g_bt_kctl_up, 1u, __ATOMIC_RELEASE);
    __atomic_store_n(&g_bt_serving, 1u, __ATOMIC_RELEASE);
}
static void bt_stage3_parse_boot_overrides(bool *pass_all_vsc,
    uint16_t extra_fake[8], uint32_t *extra_fake_cnt,
    uint16_t short_ops[8], uint32_t *short_ops_cnt) {
    *pass_all_vsc = false;
    *extra_fake_cnt = 0;
    *short_ops_cnt = 0;
    (void)extra_fake;
    (void)short_ops;
}

static uint32_t mock_mmio_rd32(vm_offset_t addr) {
    if (addr >= (vm_offset_t)mock_se14 && addr < (vm_offset_t)mock_se14 + sizeof(mock_se14)) {
        uint32_t off = (uint32_t)(addr - (vm_offset_t)mock_se14);
        if (off == SE_GENI_RX_FIFO_STATUS) {
            uint32_t avail = q_used();
            if (avail == 0) return 0;
            uint32_t words = (avail + 3u) / 4u;
            uint32_t rem = avail % 4u;
            return words | (1u << 31) | ((rem ? rem : 4u) << 28);
        }
        if (off == SE_GENI_RX_FIFO) {
            uint32_t w = 0;
            for (unsigned k = 0; k < 4u && q_used() > 0; k++) {
                w |= (uint32_t)mock_rx_q[mock_rx_head++ % sizeof(mock_rx_q)] << (8u * k);
            }
            return w;
        }
    }
    return *(volatile uint32_t *)addr;
}

static void mock_mmio_wr32(vm_offset_t addr, uint32_t val) {
    /* SPMI Observer read */
    if (addr >= (vm_offset_t)mock_arb_obs && addr < (vm_offset_t)mock_arb_obs + sizeof(mock_arb_obs)) {
        uint32_t off = (uint32_t)(addr - (vm_offset_t)mock_arb_obs);
        if ((off & 0x1fu) == CH_COMMAND) {
            uint32_t ch_base = off & ~0x1fu;
            uint8_t reg = (uint8_t)((val >> 4) & 0xffu);
            uint32_t cnt = (val & 7u) + 1u;
            uint32_t d0 = 0, d1 = 0;
            for (uint32_t i = 0; i < cnt; i++) {
                uint8_t b = mock_bten_regs[(reg + i) & 0xffu];
                if (i < 4u) d0 |= (uint32_t)b << (8u * i);
                else d1 |= (uint32_t)b << (8u * (i - 4u));
            }
            *(uint32_t *)(mock_arb_obs + ch_base + OBS_DATA0) = d0;
            *(uint32_t *)(mock_arb_obs + ch_base + OBS_DATA1) = d1;
            *(uint32_t *)(mock_arb_obs + ch_base + CH_STATUS) = STATUS_DONE;
        }
        return;
    }
    /* SPMI BT_EN write channel */
    if (addr >= (vm_offset_t)mock_arb_chnl_bten && addr < (vm_offset_t)mock_arb_chnl_bten + sizeof(mock_arb_chnl_bten)) {
        uint32_t off = (uint32_t)(addr - (vm_offset_t)mock_arb_chnl_bten);
        *(uint32_t *)(mock_arb_chnl_bten + off) = val;
        if (off == CH_COMMAND) {
            uint8_t reg = (uint8_t)((val >> 4) & 0xffu);
            uint8_t wv = (uint8_t)(*(uint32_t *)(mock_arb_chnl_bten + CH_WDATA0) & 0xffu);
            if (reg == 0x41u) mock_r41_written = true;
            mock_bten_regs[reg] = wv;
            if (reg == 0x44u && wv == 0x00u) {
                /* Chip reset when BT_EN lowered */
                mock_chip_baud = 115200u;
                mock_pending_peri_reply = false;
                mock_acl_rem = 0;
                mock_rx_head = mock_rx_tail = 0;
                mock_patch_rx_len = mock_patch_segs = mock_patch_tx_calls = 0;
                mock_nvm_rx_len = mock_nvm_segs = 0;
            }
            *(uint32_t *)(mock_arb_chnl_bten + CH_STATUS) = STATUS_DONE;
        }
        return;
    }
    /* TLMM */
    if (addr >= (vm_offset_t)mock_tlmm && addr < (vm_offset_t)mock_tlmm + sizeof(mock_tlmm)) {
        uint32_t off = (uint32_t)(addr - (vm_offset_t)mock_tlmm);
        if (off / 0x1000u == REDWOOD_BT_GPIO_SW_CTRL) mock_gpio18_written = true;
        *(uint32_t *)(mock_tlmm + off) = val;
        return;
    }
    /* GCC RCG update clears bit 0 immediately and updates mock_host_baud */
    if (addr >= (vm_offset_t)mock_gcc && addr < (vm_offset_t)mock_gcc + sizeof(mock_gcc)) {
        uint32_t off = (uint32_t)(addr - (vm_offset_t)mock_gcc);
        if (off == REDWOOD_BT_GCC_QUP2_S6_RCG) val &= ~1u;
        *(uint32_t *)(mock_gcc + off) = val;
        if (off == REDWOOD_BT_GCC_QUP2_S6_RCG) {
            uint32_t m = *(uint32_t *)(mock_gcc + REDWOOD_BT_GCC_QUP2_S6_RCG + 8u);
            mock_host_baud = (m == 128u) ? 3200000u : 115200u;
        }
        return;
    }
    /* GENI SE14 */
    if (addr >= (vm_offset_t)mock_se14 && addr < (vm_offset_t)mock_se14 + sizeof(mock_se14)) {
        uint32_t off = (uint32_t)(addr - (vm_offset_t)mock_se14);
        *(uint32_t *)(mock_se14 + off) = val;
        if (off == SE_GENI_S_CMD0) {
            /* Every secondary UART_START_READ MUST include UART_PARAM_RFR_OPEN (bit 7)! */
            assert((val & UART_PARAM_RFR_OPEN) != 0);
        } else if (off == SE_UART_MANUAL_RFR && val == 0u) {
            /* Host released RFR -> deliver pending PERI baudreply if clocks match */
            if (mock_pending_peri_reply && mock_host_baud == mock_chip_baud) {
                static const uint8_t peri_cc[9] = { 0x34, 0x00, 0x0e, 0x05, 0x01, 0xf1, 0xff, 0x00, 0x02 };
                mock_pending_peri_reply = false;
                q_push(peri_cc, sizeof(peri_cc));
            }
        } else if (off == SE_UART_TX_TRANS_LEN) {
            assert(val <= sizeof(mock_tx_acc));
            mock_tx_expect = val;
            mock_tx_have = 0;
        } else if (off == SE_GENI_TX_FIFO) {
            for (unsigned k = 0; k < 4u && mock_tx_have < mock_tx_expect; k++) {
                mock_tx_acc[mock_tx_have++] = (uint8_t)(val >> (8u * k));
            }
            if (mock_tx_have >= mock_tx_expect) {
                *(uint32_t *)(mock_se14 + SE_GENI_M_IRQ_STATUS) = GENI_IRQ_CMD_DONE;
                mock_chip_handle_cmd(mock_tx_acc, mock_tx_expect);
            }
        } else if (off == SE_GENI_M_IRQ_CLEAR) {
            *(uint32_t *)(mock_se14 + SE_GENI_M_IRQ_STATUS) &= ~val;
        } else if (off == SE_GENI_S_IRQ_CLEAR) {
            *(uint32_t *)(mock_se14 + SE_GENI_S_IRQ_STATUS) &= ~val;
        }
        return;
    }
}

/* Build a valid FAT16 image with /image/gngbtfw20.mbn (6000 B across 3 clusters),
 * /image/gngbtnv20.b2a, /image/gngbtnv20.b24 (production RF tags), and /image/gngbtnv20.bin (QRD tags) */
static uint8_t expected_mbn[6000];
static uint8_t expected_nvm[55];
static uint8_t expected_nvm_b24[240];
static uint8_t expected_nvm_bin[240];

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static void build_mock_fat16(void) {
    memset(mock_fat_img, 0, sizeof(mock_fat_img));
    /* BPB: bps=512, spc=4 (csz=2048), res=1, nfats=1, rde=64 (root_sec=4), tot16=256, spf16=2
     * Note: put tot32=20000 (>4085 clusters) so FAT16 is selected per MS FAT spec! */
    put16(mock_fat_img + 11, 512u);
    mock_fat_img[13] = 4u;
    put16(mock_fat_img + 14, 1u);
    mock_fat_img[16] = 1u;
    put16(mock_fat_img + 17, 64u);
    put16(mock_fat_img + 22, 32u); /* 32 sectors FAT = 16384 B = 8192 entries */
    put32(mock_fat_img + 32, 20000u);
    mock_fat_img[510] = 0x55u;
    mock_fat_img[511] = 0xaau;

    uint32_t fat_off = 1u * 512u;
    uint32_t root_off = fat_off + 32u * 512u;
    uint32_t data_off = root_off + 4u * 512u; /* cluster 2 starts here */
    uint32_t csz = 2048u;

    /* FAT chain:
     * clus 2: /image dir (EOC)
     * clus 3 -> 4 -> 5: gngbtfw20.mbn (6000 B across 3 clusters)
     * clus 6: gngbtnv20.b2a (55 B)
     * clus 7: gngbtnv20.b24 (239 B, production RF/eLNA/RFFE tags)
     * clus 8: gngbtnv20.bin (239 B, QRD eval tags) */
    put16(mock_fat_img + fat_off + 2 * 2, 0xffffu);
    put16(mock_fat_img + fat_off + 3 * 2, 4u);
    put16(mock_fat_img + fat_off + 4 * 2, 5u);
    put16(mock_fat_img + fat_off + 5 * 2, 0xffffu);
    put16(mock_fat_img + fat_off + 6 * 2, 0xffffu);
    put16(mock_fat_img + fat_off + 7 * 2, 0xffffu);
    put16(mock_fat_img + fat_off + 8 * 2, 0xffffu);

    /* Root dir entry 0: IMAGE (dir, clus 2) */
    memcpy(mock_fat_img + root_off, "IMAGE      ", 11);
    mock_fat_img[root_off + 11] = 0x10u;
    put16(mock_fat_img + root_off + 26, 2u);

    /* /image/ dir at cluster 2 */
    uint8_t *idir = mock_fat_img + data_off;
    /* LFN + SFN for gngbtfw20.mbn (name length > 8 -> LFN!) */
    const char *lfn1 = "gngbtfw20.mbn";
    static const uint8_t lfn_offs[13] = { 1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30 };
    idir[0] = 0x41u;
    idir[11] = 0x0fu;
    for (unsigned i = 0; i < 13u; i++) put16(idir + lfn_offs[i], (uint16_t)lfn1[i]);
    memcpy(idir + 32, "GNGBTF~1MBN", 11);
    idir[32 + 11] = 0x20u;
    put16(idir + 32 + 26, 3u);
    put32(idir + 32 + 28, sizeof(expected_mbn));

    /* LFN + SFN for gngbtnv20.b2a */
    const char *lfn2 = "gngbtnv20.b2a";
    idir[64 + 0] = 0x41u;
    idir[64 + 11] = 0x0fu;
    for (unsigned i = 0; i < 13u; i++) put16(idir + 64 + lfn_offs[i], (uint16_t)lfn2[i]);
    memcpy(idir + 96, "GNGBTN~1B2A", 11);
    idir[96 + 11] = 0x20u;
    put16(idir + 96 + 26, 6u);
    put32(idir + 96 + 28, sizeof(expected_nvm));

    /* LFN + SFN for gngbtnv20.b24 */
    const char *lfn3 = "gngbtnv20.b24";
    idir[128 + 0] = 0x41u;
    idir[128 + 11] = 0x0fu;
    for (unsigned i = 0; i < 13u; i++) put16(idir + 128 + lfn_offs[i], (uint16_t)lfn3[i]);
    memcpy(idir + 160, "GNGBTN~2B24", 11);
    idir[160 + 11] = 0x20u;
    put16(idir + 160 + 26, 7u);
    put32(idir + 160 + 28, 239u);

    /* LFN + SFN for gngbtnv20.bin */
    const char *lfn4 = "gngbtnv20.bin";
    idir[192 + 0] = 0x41u;
    idir[192 + 11] = 0x0fu;
    for (unsigned i = 0; i < 13u; i++) put16(idir + 192 + lfn_offs[i], (uint16_t)lfn4[i]);
    memcpy(idir + 224, "GNGBTN~3BIN", 11);
    idir[224 + 11] = 0x20u;
    put16(idir + 224 + 26, 8u);
    put32(idir + 224 + 28, 239u);

    /* Populate gngbtfw20.mbn with valid ELF header + deterministic payload */
    memset(expected_mbn, 0, sizeof(expected_mbn));
    expected_mbn[0] = 0x7fu; expected_mbn[1] = 'E'; expected_mbn[2] = 'L'; expected_mbn[3] = 'F';
    expected_mbn[4] = 1u; expected_mbn[5] = 1u; expected_mbn[6] = 1u;
    for (uint32_t i = 16u; i < sizeof(expected_mbn); i++) expected_mbn[i] = (uint8_t)((i * 37u + 11u) & 0xffu);
    memcpy(mock_fat_img + data_off + (3u - 2u) * csz, expected_mbn, sizeof(expected_mbn));

    /* Populate gngbtnv20.b2a with direct TLV type 2 + Tag 2/17/27 */
    memset(expected_nvm, 0, sizeof(expected_nvm));
    uint32_t inner = (12u + 6u) + (12u + 4u) + (12u + 1u); /* 47 B -> total 51 B */
    put32(expected_nvm + 0, (inner << 8) | QCA_TLV_TYPE_NVM);
    uint8_t *t = expected_nvm + 4;
    put16(t + 0, QCA_EDL_TAG_ID_BD_ADDR); put16(t + 2, 6u);
    t[12] = 0x10; t[13] = 0x20; t[14] = 0x30; t[15] = 0x40; t[16] = 0x50; t[17] = 0x60;
    t += 18;
    put16(t + 0, QCA_EDL_TAG_ID_HCI); put16(t + 2, 4u);
    t[12] = 0x80; t[13] = 0x00; t[14] = 0x01; t[15] = 0x00;
    t += 16;
    put16(t + 0, QCA_EDL_TAG_ID_DEEP_SLEEP); put16(t + 2, 1u);
    t[12] = 0x01;
    memcpy(mock_fat_img + data_off + (6u - 2u) * csz, expected_nvm, sizeof(expected_nvm));

    /* Populate gngbtnv20.b24 (production RF tags) and gngbtnv20.bin (QRD RF tags), 239 B each */
    for (unsigned variant = 0u; variant < 2u; variant++) {
        uint8_t *dst = (variant == 0u) ? expected_nvm_b24 : expected_nvm_bin;
        memset(dst, 0, 240u);
        uint32_t body = (12u + 6u) + (12u + 4u) + (12u + 1u) + (12u + 4u) + (12u + 52u) + (12u + 96u); /* 235 B -> total 239 B */
        put32(dst, (body << 8) | QCA_TLV_TYPE_NVM);
        uint8_t *p = dst + 4u;
        put16(p, QCA_EDL_TAG_ID_BD_ADDR); put16(p + 2, 6u);
        p[12] = 0x10; p[13] = 0x20; p[14] = 0x30; p[15] = 0x40; p[16] = 0x50; p[17] = 0x60;
        p += 18u;
        put16(p, QCA_EDL_TAG_ID_HCI); put16(p + 2, 4u);
        p[12] = 0x15; p[13] = 0x11; p[14] = 0x01; p[15] = 0x00;
        p += 16u;
        put16(p, QCA_EDL_TAG_ID_DEEP_SLEEP); put16(p + 2, 1u);
        p[12] = 0x01;
        p += 13u;
        put16(p, QCA_EDL_TAG_ID_ELNA_ANT); put16(p + 2, 4u);
        p[12] = (variant == 0u) ? 0x03u : 0x01u;
        p[13] = (variant == 0u) ? 0x01u : 0x02u;
        p += 16u;
        put16(p, QCA_EDL_TAG_ID_RFFE_CTL); put16(p + 2, 52u);
        p[12 + 44] = (variant == 0u) ? 0x01u : 0x00u;
        p += 64u;
        put16(p, QCA_EDL_TAG_ID_RFFE_SEQ); put16(p + 2, 96u);
        p[12 + 12] = (variant == 0u) ? 0x44u : 0x42u;
        p[12 + 13] = (variant == 0u) ? 0x0au : 0xafu;
        memcpy(mock_fat_img + data_off + ((variant == 0u ? 7u : 8u) - 2u) * csz, dst, 239u);
    }
}

static void init_mock_hw(void) {
    memset(mock_arb_core, 0, sizeof(mock_arb_core));
    memset(mock_arb_cnfg, 0, sizeof(mock_arb_cnfg));
    memset(mock_arb_obs, 0, sizeof(mock_arb_obs));
    memset(mock_arb_chnl_bten, 0, sizeof(mock_arb_chnl_bten));
    memset(mock_tlmm, 0, sizeof(mock_tlmm));
    memset(mock_gcc, 0, sizeof(mock_gcc));
    memset(mock_se14, 0, sizeof(mock_se14));
    memset(mock_bten_regs, 0, sizeof(mock_bten_regs));
    mock_r41_written = false;
    mock_gpio18_written = false;
    mock_got_preshutdown = false;
    mock_chip_baud = 115200u;
    mock_host_baud = 115200u;
    mock_rx_head = mock_rx_tail = 0;
    mock_patch_rx_len = mock_patch_segs = mock_patch_tx_calls = 0;
    mock_nvm_rx_len = mock_nvm_segs = 0;
    mock_sleep_ms_cnt = 0;

    /* Match exact trial-108 NX789J hardware truth */
    *(uint32_t *)(mock_arb_core + ARB_VERSION) = 0x70020000u;
    *(uint32_t *)(mock_arb_core + ARB_FEATURES) = 896u;
    *(uint32_t *)(mock_arb_core + ARB_CHANNEL(629u)) = (0x58au << 8);
    *(uint32_t *)(mock_arb_cnfg + ARB_OWNER(629u)) = 0u; /* APSS */
    mock_bten_regs[0x04] = 0x10u; /* GPIO */
    mock_bten_regs[0x05] = 0x13u; /* MV_VIN3 */
    mock_bten_regs[0x40] = 0x01u;
    mock_bten_regs[0x41] = 0x02u; /* NX789J DIG_VIN_CTL = 0x02 */
    mock_bten_regs[0x42] = 0x04u;
    mock_bten_regs[0x44] = 0x00u; /* BT_EN initially LOW */
    mock_bten_regs[0x46] = 0x80u;

    for (unsigned g = 24u; g <= 27u; g++) *(uint32_t *)(mock_tlmm + 0x1000u * g) = 0x1u;
    *(uint32_t *)(mock_tlmm + 0x1000u * 18u + 4u) = 0x0u;

    *(uint32_t *)(mock_gcc + REDWOOD_BT_GCC_QUP_VOTE) = 0xf10000u;
    *(uint32_t *)(mock_gcc + REDWOOD_BT_GCC_QUP2_S6_RCG + 4u) = 0x100000u; /* bit 20 HW_CLK_CTRL */

    *(uint32_t *)(mock_se14 + SE_GENI_FW_REVISION_RO) = 0x206u; /* proto 2 = UART */
    *(uint32_t *)(mock_se14 + SE_HW_PARAM_0) = 0x203029e4u;     /* txd=48 */
    *(uint32_t *)(mock_se14 + SE_HW_PARAM_1) = 0x20304800u;     /* rxd=48 */
}

int main(void) {
    build_mock_fat16();
    init_mock_hw();

    /* Case 1: Boot zero-write invariant + Stage 3 software plumbing armed */
    redwood_bt_init();
    assert(g_bt.state == REDWOOD_BT_STATE_IDLE);
    assert(mock_spmi_lock_ops == 0 && mock_bten_regs[0x44] == 0x00u);
    assert(mock_s3_plumbing_calls == 1u && mock_s3_auto_calls == 1u);
    assert(redwood_bt_stage3_enabled() && redwood_bt_sk_active());

    /* Case 2: NX789J Peach chip (soc=0x40210200 rom=0x200 prod=0x21) ctl=1 switches to 3.2 Mbps via PERI 0x31/0x34 (0 BT_EN bounce!) */
    mock_chip_is_peach = true;
    mock_chip_ignore_fc48 = true;
    mock_chip_accept_peri_baud = true;
    mock_sleep_ms_cnt = 0;
    bt_stage2_worker((void *)(uintptr_t)REDWOOD_BT_CTL_UP_FAST, 0);
    assert(g_bt.state == REDWOOD_BT_STATE_READY && g_bt.last_err == 0);
    assert(g_bt.baud_active == 3200000u && g_bt.peri_baud_ok == true && g_bt.baud_fallback_115200 == false);
    assert(g_bt.power_up_cnt == 1u); /* ZERO wasted BT_EN bounce on Peach! */
    assert(g_bt.tx_fifo_depth == 48u && g_bt.rx_fifo_depth == 48u);
    assert(strcmp(g_bt.patch_name, "gngbtfw20.mbn") == 0 && g_bt.patch_bytes == sizeof(expected_mbn));
    assert(mock_patch_rx_len == sizeof(expected_mbn) && memcmp(mock_patch_rx, expected_mbn, sizeof(expected_mbn)) == 0);
    /* Wave-23/24 fast cold bring-up assertions:
     *   - 25 TLV segments (6000 B, m3 @ 3.2 Mbps) sent in just 3 pipelined GENI TX bursts (16 + 8 + 1)!
     *   - Cold boot with BT_EN already physically LOW uses 10 ms pulse + 40 ms overlapped settle + 30 ms post-NVM
     *     (total fixed sleeps = 95 ms vs Wave-22 235 ms, quiescent RX drain replaces blind 5 ms mid-frame wipe!) */
    assert(mock_patch_segs == 25u && mock_patch_tx_calls == 3u);
    assert(mock_sleep_ms_cnt == 5u && mock_sleep_ms_log[0] == 10u && mock_sleep_ms_log[1] == 40u &&
           mock_sleep_ms_log[2] == 5u && mock_sleep_ms_log[3] == 10u &&
           mock_sleep_ms_log[4] == 30u);
    assert(g_bt_fat.ready == true); /* Overlapped FAT16 mount succeeded during handshake settle */
    assert(strcmp(g_bt.nvm_name, "gngbtnv20.b2a") == 0 && g_bt.nvm_bytes == sizeof(expected_nvm));
    assert(g_bt.nvm_info.patched_bdaddr_tag == true); /* Tag 2 BD_ADDR patched in RAM for HCI_Reset persistence */
    assert(g_bt.nvm_info.new_hci_baud == QCA_BAUDRATE_3200000 && g_bt.nvm_info.new_hci_flags == 0x00);
    assert(g_bt.nvm_info.new_ds_flags == 0x00);
    assert(g_bt.hci_reset_ok && g_bt.local_ver_ok && g_bt.local_ver.manufacturer == 0x001du);
    assert(g_bt.bdaddr_ok && g_bt.bdaddr_disp[0] == 0x12u && g_bt.bdaddr_disp[5] == 0x66u);
    assert(strcmp(g_bt.build_info, "GANGES-20-TEST") == 0);
    assert(mock_r41_written == false && mock_bten_regs[0x41] == 0x02u); /* 0x41 NEVER clobbered! */
    assert(mock_gpio18_written == false);                               /* SW_CTRL NEVER written! */
    assert(g_bt.shared_rails_touched == 0u);                            /* s7i NEVER touched! */
    assert(mock_spmi_lock_ops > 0 && mock_spmi_lock_depth == 0);        /* SPMI lock balanced */
    assert(redwood_bt_is_ready() && mock_s3_on_ready_calls == 1u && g_bt_serving == 1u);
    printf("W21_COLD_BOOT_END\n");

    /* Case 3: Stage 3 Skywalk H4 session (coalesced VSC/fake + real 0x1002 chunked octet18 patch + transparent ACL) */
    uint8_t coalesced_tx[] = {
        0x01, 0xd7, 0xfd, 0x01, 0x42,       /* Broadcom/Apple VSC -> local 16 B CC echoing 0x42 */
        0x01, 0x5a, 0x0c, 0x00,             /* Read Default Erroneous Data Reporting -> local 8 B CC */
        0x01, 0x74, 0x20, 0x01, 0x00,       /* LE Set Host Feature -> local 7 B CC */
        0x01, 0x02, 0x10, 0x00,             /* Read Local Supported Commands -> real chip -> 71 B CC */
    };
    mock_s3_notify_calls = 0;
    redwood_bt_sk_put(coalesced_tx, sizeof(coalesced_tx));
    assert(mock_s3_notify_calls == 3u && g_bt.s3_vsc_answered == 3u);
    /* Pump SE14 RX FIFO into g_h4_ring and read out in 3-byte fragmented chunks */
    assert(bt_se14_pull() == 71u);
    uint8_t rx_all[128];
    uint32_t rx_total = 0;
    for (;;) {
        uint32_t got = redwood_bt_sk_take(rx_all + rx_total, 3u);
        if (got == 0) break;
        rx_total += got;
    }
    assert(rx_total == 16u + 8u + 7u + 71u);
    /* Verify 16 B VSC CC */
    assert(rx_all[0] == 0x04 && rx_all[1] == 0x0e && rx_all[2] == 13u && rx_all[4] == 0xd7 && rx_all[5] == 0xfd && rx_all[7] == 0x42);
    /* Verify 8 B 0x0c5a CC */
    assert(rx_all[16] == 0x04 && rx_all[17] == 0x0e && rx_all[18] == 5u && rx_all[20] == 0x5a && rx_all[23] == 0x00);
    /* Verify 7 B 0x2074 CC */
    assert(rx_all[24] == 0x04 && rx_all[25] == 0x0e && rx_all[26] == 4u && rx_all[28] == 0x74 && rx_all[30] == 0x00);
    /* Verify 71 B real chip 0x1002 CC has octet 18 patched 0x00 -> 0x0c */
    assert(rx_all[31] == 0x04 && rx_all[32] == 0x0e && rx_all[33] == 0x44 && rx_all[35] == 0x02 && rx_all[36] == 0x10);
    assert(rx_all[31 + 7 + 18] == 0x0cu && g_h4_rx_filter.supp_patched == 1u);
    /* Verify raw ACL with 0xFC/0xFD/0xFE passes verbatim to chip */
    uint8_t acl_tx[9] = { 0x02, 0x40, 0x20, 0x04, 0x00, 0xfc, 0xfd, 0xfe, 0x99 };
    mock_acl_rx_len = 0;
    redwood_bt_sk_put(acl_tx, sizeof(acl_tx));
    assert(mock_acl_rx_len == sizeof(acl_tx) && memcmp(mock_acl_rx, acl_tx, sizeof(acl_tx)) == 0);
    /* 0xfdd7 (_ACI_LEMetaMatchingRules) is NOT counted as disabled HW-offload VSC */
    assert(g_bt.s3_lpcore_vsc == 0u);

    /* Case 3b: Standard HCI LE scan (0x200b + 0x200c) + Write_Local_Name (0x0c13) telemetry & LE adv RX */
    uint8_t std_scan_tx[] = {
        0x01, 0x0b, 0x20, 0x07, 0x01, 0x30, 0x00, 0x30, 0x00, 0x00, 0x00, /* LE_Set_Scan_Parameters */
        0x01, 0x0c, 0x20, 0x02, 0x01, 0x00,                               /* LE_Set_Scan_Enable=1 */
        0x01, 0x13, 0x0c, 0x07, 'i', 'P', 'h', 'o', 'n', 'e', '\0',       /* Write_Local_Name */
    };
    redwood_bt_sk_put(std_scan_tx, sizeof(std_scan_tx));
    assert(g_bt.s3_scan_cmds == 2u && g_bt.s3_scan_enabled == 1u);
    assert(bt_se14_pull() == 7u + 7u + 18u + 7u);
    uint8_t scan_rx[64];
    uint32_t scan_rx_total = 0;
    for (;;) {
        uint32_t got = redwood_bt_sk_take(scan_rx + scan_rx_total, 5u);
        if (got == 0) break;
        scan_rx_total += got;
    }
    assert(scan_rx_total == 39u);
    assert(g_h4_rx_filter.le_adv_evts == 1u && g_h4_rx_filter.refused_cnt == 0u);

    /* Case 3c: 115200 bps VSC/Event anti-splicing test (exact trial-114 root-cause regression!)
     * Partial LE AdvReport arrives on SE14 -> synchronous VSC CC (0xfff0) fires mid-frame ->
     * remaining LE AdvReport bytes arrive -> g_h4_ring MUST contain [16 B VSC CC][28 B intact AdvReport]
     * with ZERO byte interleaving, plus leading QCA IBS 0xFE stripped cleanly! */
    uint8_t adv_split[28] = {
        0x04, 0x3e, 0x19, 0x02, 0x01, 0x00, 0x01,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x0d,                                     /* AD length = 13 */
        0x03, 0x03, 0x12, 0x18,                   /* UUID16 = 0x1812 (HID) */
        0x08, 0x09, 'H', 'I', 'D', '-', 'P', 'a', 'd', /* Complete Local Name */
        (uint8_t)(int8_t)-48,                     /* RSSI */
    };
    uint32_t ibs_before = g_bt.rx_ibs_dropped;
    uint8_t ibs_byte = QCA_IBS_WAKE_IND;
    q_push(&ibs_byte, 1u);
    q_push(adv_split, 10u);                       /* First 10 bytes only (mid-frame @ 115200 bps) */
    assert(bt_se14_pull() == 11u);
    assert(g_bt.rx_ibs_dropped == ibs_before + 1u);
    uint8_t tmp_chk[64];
    assert(redwood_bt_sk_take(tmp_chk, sizeof(tmp_chk)) == 0u); /* Partial frame NOT leaked to ring! */
    /* Synchronous Broadcom VSC (0xfff0 MatchTableConfigV2) arrives mid-frame */
    uint8_t vsc_fff0[6] = { 0x01, 0xf0, 0xff, 0x02, 0x07, 0x01 };
    redwood_bt_sk_put(vsc_fff0, sizeof(vsc_fff0));
    assert(g_bt.s3_lpcore_vsc == 1u);
    /* Remaining 18 bytes of the LE AdvReport finish arriving */
    q_push(adv_split + 10u, 18u);
    assert(bt_se14_pull() == 18u);
    uint32_t unspliced_len = redwood_bt_sk_take(tmp_chk, sizeof(tmp_chk));
    assert(unspliced_len == 16u + 28u);
    /* First 16 bytes: intact synthetic CC for 0xfff0 */
    assert(tmp_chk[0] == 0x04 && tmp_chk[1] == 0x0e && tmp_chk[2] == 13u &&
           tmp_chk[4] == 0xf0 && tmp_chk[5] == 0xff && tmp_chk[6] == 0x00 && tmp_chk[7] == 0x07);
    /* Next 28 bytes: intact LE AdvReport with ZERO splicing */
    assert(memcmp(tmp_chk + 16u, adv_split, sizeof(adv_split)) == 0);
    assert(g_h4_rx_filter.le_adv_evts == 2u && g_h4_rx_asm.resync_drops == 0u);

    /* Case 3c-pii (Wave-13): Nearby 15-digit IMEI-like BLE ADV (v58-wave11 L7848) + email BLE ADV +
     * phone-number Write_Local_Name -> COM6 log MUST be zero-PII sanitized while HCI/Skywalk payload
     * delivered to bluetoothd userland MUST remain 100% byte-for-byte UNTOUCHED! */
    {
        uint8_t adv_pii_15d[32] = {
            0x04, 0x3e, 0x1d, 0x02, 0x01, 0x04, 0x00,
            0x92, 0x70, 0x58, 0x30, 0x05, 0x82, /* peer MAC 82:05:30:58:70:92 */
            0x11,                               /* AD length = 17 */
            0x10, 0x09, '8','6','1','2','3','4','5','6','7','8','9','0','1','2','3',
            (uint8_t)(int8_t)-105,
        };
        uint8_t adv_pii_email[31] = {
            0x04, 0x3e, 0x1c, 0x02, 0x01, 0x00, 0x01,
            0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, /* peer MAC aa:bb:cc:dd:ee:ff */
            0x10,                               /* AD length = 16 */
            0x0f, 0x09, 'b','o','b','@','i','c','l','o','u','d','.','c','o','m',
            (uint8_t)(int8_t)-92,
        };
        uint8_t rx_pii[64];
        q_push(adv_pii_15d, sizeof(adv_pii_15d));
        assert(bt_se14_pull() == sizeof(adv_pii_15d));
        assert(redwood_bt_sk_take(rx_pii, sizeof(rx_pii)) == sizeof(adv_pii_15d));
        assert(memcmp(rx_pii, adv_pii_15d, sizeof(adv_pii_15d)) == 0); /* 100% untouched userland payload! */

        q_push(adv_pii_email, sizeof(adv_pii_email));
        assert(bt_se14_pull() == sizeof(adv_pii_email));
        assert(redwood_bt_sk_take(rx_pii, sizeof(rx_pii)) == sizeof(adv_pii_email));
        assert(memcmp(rx_pii, adv_pii_email, sizeof(adv_pii_email)) == 0); /* 100% untouched userland payload! */

        uint8_t wln_pii[] = { 0x01, 0x13, 0x0c, 0x0c, '1','3','8','1','2','3','4','5','6','7','8','\0' };
        redwood_bt_sk_put(wln_pii, sizeof(wln_pii));
        assert(bt_se14_pull() == 7u);
        assert(redwood_bt_sk_take(rx_pii, sizeof(rx_pii)) == 7u);
        assert(g_h4_rx_filter.le_adv_evts == 4u && g_h4_rx_asm.resync_drops == 0u);

        /* Wave-21 quiet-boot replay: 10 duplicate ADV reports + 5th peer + 10 LE scan cmds + 5 VSCs
         * MUST add ZERO extra bt: console lines while delivering 100% of frames intact to bluetoothd! */
        for (int dup = 0; dup < 10; dup++) {
            q_push(adv_pii_15d, sizeof(adv_pii_15d));
            assert(bt_se14_pull() == sizeof(adv_pii_15d));
            assert(redwood_bt_sk_take(rx_pii, sizeof(rx_pii)) == sizeof(adv_pii_15d));
            assert(memcmp(rx_pii, adv_pii_15d, sizeof(adv_pii_15d)) == 0);
        }
        uint8_t adv_peer5[32];
        memcpy(adv_peer5, adv_pii_15d, sizeof(adv_pii_15d));
        adv_peer5[7] = 0x99u; /* 5th distinct peer -> suppressed from console by cap=4, still delivered! */
        q_push(adv_peer5, sizeof(adv_peer5));
        assert(bt_se14_pull() == sizeof(adv_peer5));
        assert(redwood_bt_sk_take(rx_pii, sizeof(rx_pii)) == sizeof(adv_peer5));
        uint8_t scan_rep[6] = { 0x01, 0x0c, 0x20, 0x02, 0x01, 0x00 };
        uint8_t vsc_rep[5] = { 0x01, 0xd7, 0xfd, 0x01, 0x42 };
        for (int rep = 0; rep < 5; rep++) {
            redwood_bt_sk_put(scan_rep, sizeof(scan_rep));
            assert(bt_se14_pull() > 0u);
            while (redwood_bt_sk_take(rx_pii, sizeof(rx_pii)) > 0u) {}
            redwood_bt_sk_put(vsc_rep, sizeof(vsc_rep));
            assert(redwood_bt_sk_take(rx_pii, sizeof(rx_pii)) == 16u);
        }
        printf("W21_BOOT_AND_SCAN_END\n");
    }

    /* Case 3d: Classic Inquiry (0x0401) + Write_Scan_Enable (0x0c1a) + 258-byte EIR (0x2f) + Inquiry Complete (0x01) */
    uint8_t classic_tx[] = {
        0x01, 0x1a, 0x0c, 0x01, 0x03,                         /* Write_Scan_Enable = Inq+Page */
        0x01, 0x01, 0x04, 0x05, 0x33, 0x8b, 0x9e, 0x08, 0x00, /* HCI_Inquiry GIAC 8*1.28s */
    };
    redwood_bt_sk_put(classic_tx, sizeof(classic_tx));
    assert(g_bt.s3_scan_en_mode == 0x03u && g_bt.s3_inq_cmds == 1u);
    assert(bt_se14_pull() == 7u + 7u + 258u + 4u);
    uint8_t classic_rx[320];
    uint32_t classic_got = 0;
    for (;;) {
        uint32_t got = redwood_bt_sk_take(classic_rx + classic_got, 31u);
        if (got == 0) break;
        classic_got += got;
    }
    assert(classic_got == 7u + 7u + 258u + 4u);
    assert(g_h4_rx_filter.inq_evts == 1u && g_h4_rx_filter.inq_comp_evts == 1u &&
           g_h4_rx_filter.refused_cnt == 0u && g_h4_rx_asm.resync_drops == 0u);

    /* Case 3e: A2DP/HFP/HID high-throughput data path at 3.2 Mbps:
     *   - Coalesced [1029 B ACL][5 B VSC 0xfdd7] -> ACL intact at chip, VSC answered locally
     *   - Split 1400 B ACL whose 2nd chunk starts with raw audio bytes 0x01 d7 fd 01 42 -> ZERO false VSC!
     *   - TX 64 B HFP SCO forwarded verbatim
     *   - RX 1200 B ACL (> old 1100 B cap!) + RX 64 B SCO + RX 0x10 HW Error -> assembled atomically */
    uint32_t vsc_before_3e = g_bt.s3_vsc_answered;
    uint8_t coal_acl_vsc[1029 + 5];
    coal_acl_vsc[0] = 0x02; coal_acl_vsc[1] = 0x0b; coal_acl_vsc[2] = 0x20;
    coal_acl_vsc[3] = 0x00; coal_acl_vsc[4] = 0x04; /* 1024 B ACL payload -> 1029 B frame */
    for (unsigned i = 5u; i < 1029u; i++) coal_acl_vsc[i] = (uint8_t)(i ^ 0x33u);
    coal_acl_vsc[1029] = 0x01; coal_acl_vsc[1030] = 0xd7; coal_acl_vsc[1031] = 0xfd;
    coal_acl_vsc[1032] = 0x01; coal_acl_vsc[1033] = 0x55;
    mock_acl_rx_len = 0; mock_acl_rem = 0;
    redwood_bt_sk_put(coal_acl_vsc, sizeof(coal_acl_vsc));
    assert(mock_acl_rx_len == 1029u && memcmp(mock_acl_rx, coal_acl_vsc, 1029u) == 0);
    assert(g_bt.s3_vsc_answered == vsc_before_3e + 1u);
    uint8_t vsc_cc_3e[32];
    assert(redwood_bt_sk_take(vsc_cc_3e, sizeof(vsc_cc_3e)) == 16u && vsc_cc_3e[7] == 0x55u);

    uint8_t big_split_acl[1400];
    big_split_acl[0] = 0x02; big_split_acl[1] = 0x0b; big_split_acl[2] = 0x20;
    big_split_acl[3] = (uint8_t)(1395u & 0xffu); big_split_acl[4] = (uint8_t)(1395u >> 8);
    for (unsigned i = 5u; i < sizeof(big_split_acl); i++) big_split_acl[i] = (uint8_t)((i * 13u) & 0xffu);
    /* Inject VSC-looking audio bytes at offset 512 (start of chunk 2) */
    big_split_acl[512] = 0x01; big_split_acl[513] = 0xd7; big_split_acl[514] = 0xfd;
    big_split_acl[515] = 0x01; big_split_acl[516] = 0x42;
    mock_acl_rx_len = 0; mock_acl_rem = 0;
    uint32_t vsc_before_split = g_bt.s3_vsc_answered;
    redwood_bt_sk_put(big_split_acl, 512u);
    redwood_bt_sk_put(big_split_acl + 512u, 512u);
    redwood_bt_sk_put(big_split_acl + 1024u, 376u);
    assert(g_bt.s3_vsc_answered == vsc_before_split); /* ZERO false VSC interception! */
    assert(mock_acl_rx_len == sizeof(big_split_acl) && mock_acl_rem == 0u);
    assert(memcmp(mock_acl_rx, big_split_acl, sizeof(big_split_acl)) == 0);

    uint8_t sco_tx_pkt[64];
    sco_tx_pkt[0] = 0x03; sco_tx_pkt[1] = 0x01; sco_tx_pkt[2] = 0x00; sco_tx_pkt[3] = 60u;
    memset(sco_tx_pkt + 4, 0x77, 60u);
    mock_sco_rx_cnt = 0; mock_sco_rx_bytes = 0;
    redwood_bt_sk_put(sco_tx_pkt, sizeof(sco_tx_pkt));
    assert(mock_sco_rx_cnt == 1u && mock_sco_rx_bytes == 64u && g_h4_tx_state.sco_pkts == 1u);

    uint8_t rx_big_acl[1200];
    rx_big_acl[0] = 0x02; rx_big_acl[1] = 0x0b; rx_big_acl[2] = 0x20;
    rx_big_acl[3] = (uint8_t)(1195u & 0xffu); rx_big_acl[4] = (uint8_t)(1195u >> 8);
    for (unsigned i = 5u; i < sizeof(rx_big_acl); i++) rx_big_acl[i] = (uint8_t)(i ^ 0xa5u);
    uint8_t rx_sco_pkt[64];
    rx_sco_pkt[0] = 0x03; rx_sco_pkt[1] = 0x01; rx_sco_pkt[2] = 0x00; rx_sco_pkt[3] = 60u;
    memset(rx_sco_pkt + 4, 0x88, 60u);
    uint8_t rx_hwe_pkt[4] = { 0x04, 0x10, 0x01, 0x2a };
    q_push(rx_big_acl, sizeof(rx_big_acl));
    q_push(rx_sco_pkt, sizeof(rx_sco_pkt));
    q_push(rx_hwe_pkt, sizeof(rx_hwe_pkt));
    assert(bt_se14_pull() == 1200u + 64u + 4u);
    uint8_t rx_3e_out[1400];
    uint32_t rx_3e_got = 0;
    for (;;) {
        uint32_t g = redwood_bt_sk_take(rx_3e_out + rx_3e_got, 257u);
        if (g == 0) break;
        rx_3e_got += g;
    }
    assert(rx_3e_got == 1200u + 64u + 4u);
    assert(memcmp(rx_3e_out, rx_big_acl, sizeof(rx_big_acl)) == 0);
    assert(memcmp(rx_3e_out + 1200u, rx_sco_pkt, sizeof(rx_sco_pkt)) == 0);
    assert(memcmp(rx_3e_out + 1264u, rx_hwe_pkt, sizeof(rx_hwe_pkt)) == 0);
    assert(g_h4_rx_filter.acl_rx_pkts == 1u && g_h4_rx_filter.sco_rx_pkts == 1u &&
           g_h4_rx_filter.hw_err_evts == 1u && g_h4_rx_filter.last_hw_err == 0x2au &&
           g_h4_rx_asm.resync_drops == 0u);

    /* Case 3f: Phase B1+B2 early MAC, HID/HFP/ISO link-state tracking, HCI_Reset cleanup & audio link export */
    {
        uint8_t early_mac[6];
        redwood_bt_early_bdaddr(early_mac);
        assert((early_mac[0] & 0x03u) == 0x02u && early_mac[1] == 0x78u && early_mac[2] == 0x9eu);
        assert(redwood_bt_sk_is_serving() == true);

        /* HID policy commands (0x0803 Sniff, 0x080d Write_Link_Policy, 0x080f Write_Default_Link_Policy) +
         * HFP/ISO commands (0x0428 Setup_Sync_Conn, 0x2062 LE_Create_CIS) */
        uint8_t b2_cmds[] = {
            0x01, 0x03, 0x08, 0x02, 0x0b, 0x00,
            0x01, 0x0d, 0x08, 0x02, 0x0b, 0x00,
            0x01, 0x0f, 0x08, 0x02, 0x05, 0x00,
            0x01, 0x28, 0x04, 0x02, 0x0b, 0x00,
            0x01, 0x64, 0x20, 0x01, 0x01,
        };
        uint32_t hid_before = g_bt.s3_hid_policy_cmds;
        uint32_t aud_before = g_bt.s3_audio_cmds;
        redwood_bt_sk_put(b2_cmds, sizeof(b2_cmds));
        assert(g_bt.s3_hid_policy_cmds == hid_before + 3u);
        assert(g_bt.s3_audio_cmds == aud_before + 2u);

        /* Push ACL (0x03) + eSCO (0x2c) + LE CIS (0x3e/0x19) connection events from chip */
        uint8_t ev_acl[14] = { 0x04, 0x03, 0x0b, 0x00, 0x0b, 0x00, 1, 2, 3, 4, 5, 6, 0x01, 0x00 };
        uint8_t ev_sco[20] = { 0x04, 0x2c, 0x11, 0x00, 0x41, 0x00, 1, 2, 3, 4, 5, 6, 0x02, 12, 2, 60, 0, 60, 0, 0x03 };
        uint8_t ev_cis[32];
        memset(ev_cis, 0, sizeof(ev_cis));
        ev_cis[0] = 0x04; ev_cis[1] = 0x3e; ev_cis[2] = 29u; ev_cis[3] = 0x19; ev_cis[4] = 0x00;
        ev_cis[5] = 0x01; ev_cis[6] = 0x01;
        q_push(ev_acl, sizeof(ev_acl));
        q_push(ev_sco, sizeof(ev_sco));
        q_push(ev_cis, sizeof(ev_cis));
        assert(bt_se14_pull() == sizeof(ev_acl) + sizeof(ev_sco) + sizeof(ev_cis));
        uint8_t drain_b2[128];
        assert(redwood_bt_sk_take(drain_b2, sizeof(drain_b2)) == sizeof(ev_acl) + sizeof(ev_sco) + sizeof(ev_cis));

        struct redwood_bt_audio_link alink;
        redwood_bt_get_audio_link(&alink);
        assert(alink.serving == 1u && alink.acl_active_cnt == 1u &&
               alink.sco_active_cnt == 1u && alink.iso_active_cnt == 1u);
        assert(alink.sco_handle == 0x0041u && alink.sco_link_type == 0x02u && alink.sco_air_mode == 0x03u);
        assert(alink.hfp_codec == REDWOOD_BT_HFP_CODEC_MSBC && alink.route_hint == REDWOOD_BT_ROUTE_HINT_HFP);

        /* Stream an A2DP SBC media ACL frame while SCO is still up -> detected without mutating ACL payload */
        uint8_t tx_a2dp_sbc[32];
        memset(tx_a2dp_sbc, 0, sizeof(tx_a2dp_sbc));
        tx_a2dp_sbc[0] = QCA_HCI_PKT_ACL;
        tx_a2dp_sbc[1] = 0x0b; tx_a2dp_sbc[2] = 0x20;
        tx_a2dp_sbc[3] = 27u; tx_a2dp_sbc[4] = 0u;
        tx_a2dp_sbc[5] = 23u; tx_a2dp_sbc[6] = 0u;
        tx_a2dp_sbc[7] = 0x44; tx_a2dp_sbc[8] = 0x00;
        tx_a2dp_sbc[9] = 0x80; tx_a2dp_sbc[10] = 96u;
        tx_a2dp_sbc[21] = 0x02; tx_a2dp_sbc[22] = 0x9c;
        redwood_bt_sk_put(tx_a2dp_sbc, sizeof(tx_a2dp_sbc));
        redwood_bt_get_audio_link(&alink);
        assert(alink.a2dp_active == 1u && alink.a2dp_codec == REDWOOD_BT_A2DP_CODEC_SBC && alink.a2dp_tx_pkts >= 1u);
        assert(alink.route_hint == REDWOOD_BT_ROUTE_HINT_HFP); /* HFP still takes priority over A2DP */

        /* Disconnect SCO -> route_hint transitions seamlessly from HFP to A2DP (SBC) */
        uint8_t ev_dsco[7] = { 0x04, 0x05, 0x04, 0x00, 0x41, 0x00, 0x13 };
        q_push(ev_dsco, sizeof(ev_dsco));
        assert(bt_se14_pull() == sizeof(ev_dsco));
        assert(redwood_bt_sk_take(drain_b2, sizeof(drain_b2)) == sizeof(ev_dsco));
        redwood_bt_get_audio_link(&alink);
        assert(alink.sco_active_cnt == 0u && alink.sco_handle == REDWOOD_BT_HANDLE_NONE &&
               alink.acl_active_cnt == 1u && alink.iso_active_cnt == 1u);
        assert(alink.hfp_codec == REDWOOD_BT_HFP_CODEC_NONE &&
               alink.a2dp_active == 1u && alink.route_hint == REDWOOD_BT_ROUTE_HINT_A2DP);

        /* Switch A2DP stream to AAC (RFC 3016 LATM 0x47) -> codec updates live */
        uint8_t tx_a2dp_aac[48];
        memset(tx_a2dp_aac, 0, sizeof(tx_a2dp_aac));
        tx_a2dp_aac[0] = QCA_HCI_PKT_ACL;
        tx_a2dp_aac[1] = 0x0b; tx_a2dp_aac[2] = 0x20;
        tx_a2dp_aac[3] = 43u; tx_a2dp_aac[4] = 0u;
        tx_a2dp_aac[5] = 39u; tx_a2dp_aac[6] = 0u;
        tx_a2dp_aac[7] = 0x45; tx_a2dp_aac[8] = 0x00;
        tx_a2dp_aac[9] = 0x80; tx_a2dp_aac[10] = 96u;
        tx_a2dp_aac[21] = 0x47; tx_a2dp_aac[22] = 0xfc;
        redwood_bt_sk_put(tx_a2dp_aac, sizeof(tx_a2dp_aac));
        redwood_bt_get_audio_link(&alink);
        assert(alink.a2dp_active == 1u && alink.a2dp_codec == REDWOOD_BT_A2DP_CODEC_AAC &&
               alink.route_hint == REDWOOD_BT_ROUTE_HINT_A2DP);

        /* Wave-6 BT-2: Coexisting BLE peripheral (handle=0x000c) stays connected while A2DP headset (0x000b)
         * disconnects -> a2dp_active MUST clear immediately (ZERO 2.75 s dead-silence leak!) */
        uint8_t ev_ble_acl[14] = { 0x04, 0x03, 0x0b, 0x00, 0x0c, 0x00, 7, 8, 9, 10, 11, 12, 0x01, 0x00 };
        q_push(ev_ble_acl, sizeof(ev_ble_acl));
        assert(bt_se14_pull() == sizeof(ev_ble_acl));
        assert(redwood_bt_sk_take(drain_b2, sizeof(drain_b2)) == sizeof(ev_ble_acl));
        redwood_bt_get_audio_link(&alink);
        assert(alink.acl_active_cnt == 2u && alink.a2dp_active == 1u);

        uint8_t ev_disc_a2dp[7] = { 0x04, 0x05, 0x04, 0x00, 0x0b, 0x00, 0x13 };
        q_push(ev_disc_a2dp, sizeof(ev_disc_a2dp));
        assert(bt_se14_pull() == sizeof(ev_disc_a2dp));
        assert(redwood_bt_sk_take(drain_b2, sizeof(drain_b2)) == sizeof(ev_disc_a2dp));
        redwood_bt_get_audio_link(&alink);
        assert(alink.acl_active_cnt == 1u); /* BLE peripheral 0x000c still connected */
        assert(alink.a2dp_active == 0u && alink.a2dp_codec == REDWOOD_BT_A2DP_CODEC_NONE &&
               alink.route_hint == REDWOOD_BT_ROUTE_HINT_LOCAL);

        /* Wave-6 BT-4a: SE14 RX engine cancelled/inactive -> bt_se14_pull() auto-rearms UART_START_READ_CMD */
        *(uint32_t *)(mock_se14 + SE_GENI_S_IRQ_STATUS) = GENI_IRQ_CMD_CANCEL;
        *(uint32_t *)(mock_se14 + SE_GENI_S_CMD0) = 0u;
        assert(bt_se14_pull() == 0u);
        assert(*(uint32_t *)(mock_se14 + SE_GENI_S_CMD0) == UART_START_READ_CMD);
        assert(*(uint32_t *)(mock_se14 + SE_GENI_S_IRQ_STATUS) == 0u);

        /* Wave-15: split-chunk Broadcom VSC across 512 B kctl boundary is reassembled & answered locally
         *          (ZERO VSC fragment leaked to QCC2072!), and Write_Scan_Enable(0x03) -> HCI_Reset clears
         *          s3_scan_en_mode back to 0 per BT Core Spec 7.3.2. */
        {
            uint32_t vsc_before_w15 = __atomic_load_n(&g_bt.s3_vsc_answered, __ATOMIC_RELAXED);
            uint8_t split_vsc_c1[512];
            memset(split_vsc_c1, 0xaa, sizeof(split_vsc_c1));
            split_vsc_c1[0] = 0x02; split_vsc_c1[1] = 0x0b; split_vsc_c1[2] = 0x20;
            split_vsc_c1[3] = (uint8_t)(505u & 0xffu); split_vsc_c1[4] = (uint8_t)(505u >> 8); /* 510 B ACL */
            /* Trailing 2 bytes of 512 B chunk = prefix of 6 B Broadcom VSC 0xFDD7 */
            split_vsc_c1[510] = 0x01; split_vsc_c1[511] = 0xd7;
            uint8_t split_vsc_c2[4] = { 0xfd, 0x02, 0x7b, 0x00 };
            mock_acl_rx_len = 0; mock_acl_rem = 0;
            redwood_bt_sk_put(split_vsc_c1, sizeof(split_vsc_c1));
            assert(__atomic_load_n(&g_bt.s3_vsc_answered, __ATOMIC_RELAXED) == vsc_before_w15);
            assert(mock_acl_rx_len == 510u && mock_acl_rem == 0u);
            redwood_bt_sk_put(split_vsc_c2, sizeof(split_vsc_c2));
            assert(__atomic_load_n(&g_bt.s3_vsc_answered, __ATOMIC_RELAXED) == vsc_before_w15 + 1u);
            uint8_t w15_cc[32];
            assert(redwood_bt_sk_take(w15_cc, sizeof(w15_cc)) == 16u &&
                   w15_cc[4] == 0xd7u && w15_cc[5] == 0xfdu && w15_cc[7] == 0x7bu);

            /* Confirm SE14 RX_FIFO_LAST status bit is cleared by bt_se14_pull() even when idle */
            *(uint32_t *)(mock_se14 + SE_GENI_S_IRQ_STATUS) = GENI_S_IRQ_RX_FIFO_LAST | GENI_S_IRQ_RX_FIFO_WM;
            assert(bt_se14_pull() == 0u);
            assert(*(uint32_t *)(mock_se14 + SE_GENI_S_IRQ_STATUS) == 0u);
        }

        /* Host HCI_Reset (0x0c03) clears all stale ACL/SCO/ISO handles, A2DP active state & s3_scan_en_mode */
        assert(__atomic_load_n(&g_bt.s3_scan_en_mode, __ATOMIC_ACQUIRE) == 0x03u);
        uint8_t hci_rst_cmd[4] = { 0x01, 0x03, 0x0c, 0x00 };
        uint32_t rst_before = __atomic_load_n(&g_bt.s3_hci_resets, __ATOMIC_RELAXED);
        redwood_bt_sk_put(hci_rst_cmd, sizeof(hci_rst_cmd));
        assert(__atomic_load_n(&g_bt.s3_hci_resets, __ATOMIC_RELAXED) == rst_before + 1u);
        assert(__atomic_load_n(&g_bt.s3_scan_en_mode, __ATOMIC_ACQUIRE) == 0u);
        assert(bt_se14_pull() == 7u);
        assert(redwood_bt_sk_take(drain_b2, sizeof(drain_b2)) == 7u);
        redwood_bt_get_audio_link(&alink);
        assert(alink.acl_active_cnt == 0u && alink.sco_active_cnt == 0u && alink.iso_active_cnt == 0u);
        assert(alink.a2dp_active == 0u && alink.a2dp_codec == REDWOOD_BT_A2DP_CODEC_NONE &&
               alink.hfp_codec == REDWOOD_BT_HFP_CODEC_NONE &&
               alink.route_hint == REDWOOD_BT_ROUTE_HINT_LOCAL);

        /* Wave-7 C->Py negative contract snapshot (captures real hwe=1 from Case 3 Hardware Error 0x10) */
        char c2py_hwe[1280];
        redwood_bt_format_stats(c2py_hwe, sizeof(c2py_hwe));
        printf("C2PY_BT_STATS_HWE:%s\n", c2py_hwe);
    }

    /* Case 4: Clean power-down clears g_bt_serving, lowers ONLY BT_EN, preserves 0x41 */
    assert(bt_power_down_locked(true) == 0);
    assert(mock_got_preshutdown == true && g_bt_serving == 0u);
    assert(g_bt.state == REDWOOD_BT_STATE_OFF && mock_bten_regs[0x44] == 0x00u);
    assert(mock_bten_regs[0x41] == 0x02u && mock_r41_written == false);
    for (unsigned g = 24u; g <= 27u; g++) assert(*(uint32_t *)(mock_tlmm + 0x1000u * g) == 0x1u);

    /* Case 4a: Peach PERI silent -> automatic clean BT_EN-only fallback to 115200 bps */
    mock_chip_is_peach = true;
    mock_chip_ignore_fc48 = true;
    mock_chip_accept_peri_baud = false;
    mock_sleep_ms_cnt = 0;
    bt_stage2_worker((void *)(uintptr_t)REDWOOD_BT_CTL_UP_FAST, 0);
    assert(g_bt.state == REDWOOD_BT_STATE_READY && g_bt.last_err == 0);
    assert(g_bt.baud_active == 115200u && g_bt.peri_baud_ok == false && g_bt.baud_fallback_115200 == true);
    /* Wave-23 safety: warm reset/fallback ALWAYS uses full 100 ms BT_EN discharge pulse & 1 seg/call at 115200 bps! */
    assert(mock_sleep_ms_cnt >= 4u && mock_sleep_ms_log[0] == 100u);
    assert(mock_patch_segs == 25u && mock_patch_tx_calls == 25u);
    assert(mock_patch_rx_len == sizeof(expected_mbn) && memcmp(mock_patch_rx, expected_mbn, sizeof(expected_mbn)) == 0);
    assert(g_bt.nvm_info.new_hci_baud == QCA_BAUDRATE_115200);
    assert(mock_r41_written == false && g_bt.shared_rails_touched == 0u);

    /* Case 4b: Attempt 1 succeeds PERI 3.2M but fails HCI_RESET twice -> Attempt 2 auto-drops ONLY BT_EN
     *          and forces safe 115200 bps with zero s7i/r41 touch! */
    uint32_t retries_before = g_bt.bringup_retries;
    uint32_t pups_before = g_bt.power_up_cnt;
    mock_chip_is_peach = true;
    mock_chip_ignore_fc48 = true;
    mock_chip_accept_peri_baud = true;
    mock_chip_placeholder_mac = false;
    mock_fail_hci_reset_cnt = 2u; /* fail both in-place HCI_RESET tries on attempt 1 -> force full BT_EN retry */
    bt_stage2_worker((void *)(uintptr_t)REDWOOD_BT_CTL_UP_FAST, 0);
    assert(g_bt.state == REDWOOD_BT_STATE_READY && g_bt.last_err == 0);
    assert(g_bt.bringup_retries == retries_before + 1u);
    assert(g_bt.power_up_cnt == pups_before + 2u); /* attempt 1 + clean BT_EN retry 2 */
    assert(g_bt.baud_active == 115200u && g_bt.peri_baud_ok == false && g_bt.baud_fallback_115200 == true);
    assert(mock_fail_hci_reset_cnt == 0u && g_bt_serving == 1u);
    assert(mock_r41_written == false && mock_bten_regs[0x41] == 0x02u && g_bt.shared_rails_touched == 0u);

    /* Case 5: Diagnostic ctl=5 (FORCE_3200K) on silent Peach -> automatic BT_EN-only 115200 recovery + fallback MAC via 0xFC14 */
    mock_chip_is_peach = true;
    mock_chip_ignore_fc48 = true;
    mock_chip_placeholder_mac = true;
    mock_got_write_bdaddr = false;
    bt_stage2_worker((void *)(uintptr_t)REDWOOD_BT_CTL_FORCE_3200K, 0);
    assert(g_bt.state == REDWOOD_BT_STATE_READY && g_bt.baud_active == 115200u && g_bt.baud_fallback_115200 == true);
    assert(mock_got_write_bdaddr == true && g_bt.bdaddr_derived == true && g_bt.bdaddr_is_default == false);
    assert((g_bt.bdaddr_disp[0] & 0x03u) == 0x02u);

    /* Case 6: Non-Peach chip (soc=0x40200200) ctl=1 switches to 3.2 Mbps cleanly */
    mock_chip_is_peach = false;
    mock_chip_ignore_fc48 = false;
    bt_stage2_worker((void *)(uintptr_t)REDWOOD_BT_CTL_UP_FAST, 0);
    assert(g_bt.state == REDWOOD_BT_STATE_READY && g_bt.baud_active == 3200000u && g_bt.baud_fallback_115200 == false);
    assert(g_bt.nvm_info.new_hci_baud == QCA_BAUDRATE_3200000);
    assert(mock_r41_written == false && g_bt.shared_rails_touched == 0u);

    /* Case 6b: NX789J real-hardware Peach 2.0 unprogrammed OTP (board_id=0x0000):
     *          MUST auto-select production gngbtnv20.b24 (Tag 86=0301, Tag 222=1, Tag 267=440a)
     *          instead of QRD eval outlier gngbtnv20.bin, while nvm_override="bin" still works! */
    mock_chip_is_peach = true;
    mock_chip_ignore_fc48 = true;
    mock_chip_accept_peri_baud = true;
    mock_chip_board_id = 0x0000u;
    g_bt.nvm_override[0] = '\0';
    bt_stage2_worker((void *)(uintptr_t)REDWOOD_BT_CTL_UP_FAST, 0);
    assert(g_bt.state == REDWOOD_BT_STATE_READY && g_bt.last_err == 0);
    assert(g_bt.board_id == 0x0000u && g_bt.bid_ok == true);
    assert(g_bt.baud_active == 3200000u && g_bt.peri_baud_ok == true);
    assert(strcmp(g_bt.nvm_name, "gngbtnv20.b24") == 0);
    assert(g_bt.nvm_info.tag86_b0 == 0x03u && g_bt.nvm_info.tag86_b1 == 0x01u &&
           g_bt.nvm_info.tag222_en == 0x01u && g_bt.nvm_info.tag267_op0 == 0x440au);
    strlcpy(g_bt.nvm_override, "bin", sizeof(g_bt.nvm_override));
    bt_stage2_worker((void *)(uintptr_t)REDWOOD_BT_CTL_UP_FAST, 0);
    assert(g_bt.state == REDWOOD_BT_STATE_READY && strcmp(g_bt.nvm_name, "gngbtnv20.bin") == 0);
    assert(g_bt.nvm_info.tag86_b0 == 0x01u && g_bt.nvm_info.tag86_b1 == 0x02u &&
           g_bt.nvm_info.tag222_en == 0x00u && g_bt.nvm_info.tag267_op0 == 0x42afu);
    g_bt.nvm_override[0] = '\0';
    mock_chip_board_id = 0x002au;

    /* Wave-7 C->Py positive contract: emit real redwood_bt_format_stats + redwood_bt_format_audio_link
     * across A2DP active -> per-handle A2DP disconnect (keeping BLE ACL alive) on fresh clean state */
    {
        struct redwood_bt_audio_link alink7;
        char c2py_s[1280], c2py_l[256];
        uint8_t drain7[128];
        uint8_t ev_acl_a[14] = { 0x04, 0x03, 0x0b, 0x00, 0x15, 0x00, 1,2,3,4,5,6, 0x01, 0x00 };
        uint8_t ev_acl_b[14] = { 0x04, 0x03, 0x0b, 0x00, 0x16, 0x00, 6,5,4,3,2,1, 0x01, 0x00 };
        uint8_t acl_a2dp7[48];
        memset(acl_a2dp7, 0, sizeof(acl_a2dp7));
        acl_a2dp7[0] = QCA_HCI_PKT_ACL;
        acl_a2dp7[1] = 0x15; acl_a2dp7[2] = 0x20;
        acl_a2dp7[3] = 43u; acl_a2dp7[4] = 0u;
        acl_a2dp7[5] = 39u; acl_a2dp7[6] = 0u;
        acl_a2dp7[7] = 0x45; acl_a2dp7[8] = 0x00;
        acl_a2dp7[9] = 0x80; acl_a2dp7[10] = 96u;
        acl_a2dp7[21] = 0x47; acl_a2dp7[22] = 0xfc;
        q_push(ev_acl_a, sizeof(ev_acl_a));
        q_push(ev_acl_b, sizeof(ev_acl_b));
        assert(bt_se14_pull() == sizeof(ev_acl_a) + sizeof(ev_acl_b));
        assert(redwood_bt_sk_take(drain7, sizeof(drain7)) == sizeof(ev_acl_a) + sizeof(ev_acl_b));
        redwood_bt_sk_put(acl_a2dp7, sizeof(acl_a2dp7));
        redwood_bt_get_audio_link(&alink7);
        assert(alink7.serving == 1u && alink7.acl_active_cnt == 2u && alink7.a2dp_active == 1u);
        redwood_bt_format_stats(c2py_s, sizeof(c2py_s));
        redwood_bt_format_audio_link(&alink7, c2py_l, sizeof(c2py_l));
        printf("C2PY_BT_STATS_A2DP:%s\n", c2py_s);
        printf("C2PY_BT_LINK_A2DP:%s\n", c2py_l);

        uint8_t ev_disc_a[7] = { 0x04, 0x05, 0x04, 0x00, 0x15, 0x00, 0x13 };
        q_push(ev_disc_a, sizeof(ev_disc_a));
        assert(bt_se14_pull() == sizeof(ev_disc_a));
        assert(redwood_bt_sk_take(drain7, sizeof(drain7)) == sizeof(ev_disc_a));
        redwood_bt_get_audio_link(&alink7);
        assert(alink7.acl_active_cnt == 1u && alink7.a2dp_active == 0u);
        redwood_bt_format_stats(c2py_s, sizeof(c2py_s));
        redwood_bt_format_audio_link(&alink7, c2py_l, sizeof(c2py_l));
        printf("C2PY_BT_STATS_DISC:%s\n", c2py_s);
        printf("C2PY_BT_LINK_DISC:%s\n", c2py_l);
    }

    /* Case 6c (Wave-14): Same-burst A2DP handle disconnect + immediate BLE reconnect reusing exact handle 0x0025
     * MUST clear a2dp_active immediately (defeating 2 s ghost-mute on same-handle reuse!) */
    {
        struct redwood_bt_audio_link al14;
        uint8_t dr14[128];
        uint8_t ev_c25[14] = { 0x04, 0x03, 0x0b, 0x00, 0x25, 0x00, 1,2,3,4,5,6, 0x01, 0x00 };
        uint8_t acl_a2dp25[48];
        memset(acl_a2dp25, 0, sizeof(acl_a2dp25));
        acl_a2dp25[0] = QCA_HCI_PKT_ACL;
        acl_a2dp25[1] = 0x25; acl_a2dp25[2] = 0x20;
        acl_a2dp25[3] = 43u; acl_a2dp25[4] = 0u;
        acl_a2dp25[5] = 39u; acl_a2dp25[6] = 0u;
        acl_a2dp25[7] = 0x45; acl_a2dp25[8] = 0x00;
        acl_a2dp25[9] = 0x80; acl_a2dp25[10] = 96u;
        acl_a2dp25[21] = 0x47; acl_a2dp25[22] = 0xfc;
        q_push(ev_c25, sizeof(ev_c25));
        assert(bt_se14_pull() == sizeof(ev_c25));
        assert(redwood_bt_sk_take(dr14, sizeof(dr14)) == sizeof(ev_c25));
        redwood_bt_sk_put(acl_a2dp25, sizeof(acl_a2dp25));
        redwood_bt_get_audio_link(&al14);
        assert(al14.a2dp_active == 1u && al14.route_hint == REDWOOD_BT_ROUTE_HINT_A2DP);

        /* Single burst: Disconn(0x0025) immediately followed by LE_Conn_Complete(0x0025) */
        uint8_t ev_d25[7] = { 0x04, 0x05, 0x04, 0x00, 0x25, 0x00, 0x13 };
        uint8_t ev_le25[22] = {
            0x04, 0x3e, 19u, 0x01, 0x00, 0x25, 0x00, 0x00, 0x00,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x18, 0x00, 0x00, 0x00, 0x48, 0x00, 0x00
        };
        q_push(ev_d25, sizeof(ev_d25));
        q_push(ev_le25, sizeof(ev_le25));
        assert(bt_se14_pull() == sizeof(ev_d25) + sizeof(ev_le25));
        assert(redwood_bt_sk_take(dr14, sizeof(dr14)) == sizeof(ev_d25) + sizeof(ev_le25));
        redwood_bt_get_audio_link(&al14);
        assert(al14.acl_active_cnt >= 1u); /* Reused 0x0025 BLE ACL is alive */
        assert(al14.a2dp_active == 0u && al14.a2dp_codec == REDWOOD_BT_A2DP_CODEC_NONE &&
               al14.route_hint == REDWOOD_BT_ROUTE_HINT_LOCAL);

        /* Case 6d (Wave-14): HCI Hardware Error (0x10) during active ACL+SCO+A2DP MUST immediately
         * purge all dead links & clear a2dp_active / route_hint so local audio is never left muted! */
        uint8_t ev_sco46[20] = {
            0x04, 0x2c, 17u, 0x00, 0x46, 0x00, 1,2,3,4,5,6, 0x02, 12u, 1u, 60u, 0u, 60u, 0u, 0x03
        };
        q_push(ev_sco46, sizeof(ev_sco46));
        assert(bt_se14_pull() == sizeof(ev_sco46));
        assert(redwood_bt_sk_take(dr14, sizeof(dr14)) == sizeof(ev_sco46));
        redwood_bt_sk_put(acl_a2dp25, sizeof(acl_a2dp25));
        redwood_bt_get_audio_link(&al14);
        assert(al14.acl_active_cnt >= 1u && al14.sco_active_cnt == 1u &&
               al14.a2dp_active == 1u && al14.route_hint == REDWOOD_BT_ROUTE_HINT_HFP);

        uint8_t ev_hwe[4] = { 0x04, 0x10, 0x01, 0x42 };
        q_push(ev_hwe, sizeof(ev_hwe));
        assert(bt_se14_pull() == sizeof(ev_hwe));
        assert(redwood_bt_sk_take(dr14, sizeof(dr14)) == sizeof(ev_hwe));
        redwood_bt_get_audio_link(&al14);
        assert(al14.acl_active_cnt == 0u && al14.sco_active_cnt == 0u && al14.iso_active_cnt == 0u);
        assert(al14.a2dp_active == 0u && al14.a2dp_codec == REDWOOD_BT_A2DP_CODEC_NONE &&
               al14.hfp_codec == REDWOOD_BT_HFP_CODEC_NONE &&
               al14.route_hint == REDWOOD_BT_ROUTE_HINT_LOCAL);
        printf("[PASS] Wave-14 Case 6c/6d: same-burst A2DP handle-reuse clear + HCI HW Error instant link purge verified\n");
    }

    /* Case 6e (Wave-16): Same-burst [Disconn A2DP 0x0031][Disconn BLE 0x0032] clears A2DP immediately
     * (never missed when trailing BLE disconnect overwrites last_disconn_handle!) + dual-SCO codec survival */
    {
        struct redwood_bt_audio_link al16;
        uint8_t dr16[128];
        uint8_t ev_c31[14] = { 0x04, 0x03, 0x0b, 0x00, 0x31, 0x00, 1,2,3,4,5,6, 0x01, 0x00 };
        uint8_t ev_le32[36];
        memset(ev_le32, 0, sizeof(ev_le32));
        ev_le32[0] = 0x04u; ev_le32[1] = 0x3eu; ev_le32[2] = 33u;
        ev_le32[3] = 0x29u; ev_le32[4] = 0x00u; ev_le32[5] = 0x32u; ev_le32[6] = 0x00u; /* LE Enh Conn v2 */
        uint8_t acl_a2dp31[48];
        memset(acl_a2dp31, 0, sizeof(acl_a2dp31));
        acl_a2dp31[0] = QCA_HCI_PKT_ACL;
        acl_a2dp31[1] = 0x31; acl_a2dp31[2] = 0x20;
        acl_a2dp31[3] = 43u; acl_a2dp31[4] = 0u;
        acl_a2dp31[5] = 39u; acl_a2dp31[6] = 0u;
        acl_a2dp31[7] = 0x45; acl_a2dp31[8] = 0x00;
        acl_a2dp31[9] = 0x80; acl_a2dp31[10] = 96u;
        acl_a2dp31[21] = 0x47; acl_a2dp31[22] = 0xfc;

        q_push(ev_c31, sizeof(ev_c31));
        q_push(ev_le32, sizeof(ev_le32));
        assert(bt_se14_pull() == sizeof(ev_c31) + sizeof(ev_le32));
        assert(redwood_bt_sk_take(dr16, sizeof(dr16)) == sizeof(ev_c31) + sizeof(ev_le32));
        redwood_bt_sk_put(acl_a2dp31, sizeof(acl_a2dp31));
        redwood_bt_get_audio_link(&al16);
        assert(al16.acl_active_cnt == 2u && al16.a2dp_active == 1u && al16.route_hint == REDWOOD_BT_ROUTE_HINT_A2DP);

        /* Single RX burst: Disconn(0x0031 A2DP) followed immediately by Disconn(0x0032 BLE) */
        uint8_t ev_d31[7] = { 0x04, 0x05, 0x04, 0x00, 0x31, 0x00, 0x13 };
        uint8_t ev_d32[7] = { 0x04, 0x05, 0x04, 0x00, 0x32, 0x00, 0x13 };
        q_push(ev_d31, sizeof(ev_d31));
        q_push(ev_d32, sizeof(ev_d32));
        assert(bt_se14_pull() == sizeof(ev_d31) + sizeof(ev_d32));
        assert(redwood_bt_sk_take(dr16, sizeof(dr16)) == sizeof(ev_d31) + sizeof(ev_d32));
        redwood_bt_get_audio_link(&al16);
        assert(al16.acl_active_cnt == 0u && al16.a2dp_active == 0u && al16.route_hint == REDWOOD_BT_ROUTE_HINT_LOCAL);

        /* Dual-SCO handoff: eSCO 0x0047 (mSBC) + Legacy SCO 0x0048 (CVSD) -> disconnect 0x0047 -> stays CVSD! */
        uint8_t ev_s47[20] = { 0x04, 0x2c, 17u, 0x00, 0x47, 0x00, 1,2,3,4,5,6, 0x02, 12u, 1u, 60u, 0u, 60u, 0u, 0x03 };
        uint8_t ev_s48[14] = { 0x04, 0x03, 11u, 0x00, 0x48, 0x00, 1,2,3,4,5,6, 0x00, 0x00 };
        uint8_t ev_d47[7]  = { 0x04, 0x05, 4u,  0x00, 0x47, 0x00, 0x13 };
        uint8_t ev_d48[7]  = { 0x04, 0x05, 4u,  0x00, 0x48, 0x00, 0x13 };
        q_push(ev_s47, sizeof(ev_s47));
        q_push(ev_s48, sizeof(ev_s48));
        assert(bt_se14_pull() == sizeof(ev_s47) + sizeof(ev_s48));
        assert(redwood_bt_sk_take(dr16, sizeof(dr16)) == sizeof(ev_s47) + sizeof(ev_s48));
        redwood_bt_get_audio_link(&al16);
        assert(al16.sco_active_cnt == 2u && al16.hfp_codec == REDWOOD_BT_HFP_CODEC_CVSD);
        q_push(ev_d47, sizeof(ev_d47));
        assert(bt_se14_pull() == sizeof(ev_d47));
        assert(redwood_bt_sk_take(dr16, sizeof(dr16)) == sizeof(ev_d47));
        redwood_bt_get_audio_link(&al16);
        assert(al16.sco_active_cnt == 1u && al16.hfp_codec == REDWOOD_BT_HFP_CODEC_CVSD);
        q_push(ev_d48, sizeof(ev_d48));
        assert(bt_se14_pull() == sizeof(ev_d48));
        assert(redwood_bt_sk_take(dr16, sizeof(dr16)) == sizeof(ev_d48));
        redwood_bt_get_audio_link(&al16);
        assert(al16.sco_active_cnt == 0u && al16.hfp_codec == REDWOOD_BT_HFP_CODEC_NONE);
        printf("[PASS] Wave-16 Case 6e: same-burst multi-disconn A2DP clear + LE v2 + dual-SCO codec survival verified\n");
    }

    /* Case 6f (Wave-20): End-to-end dark-screen LE ADV dedup + ring headroom protection for SCO/CC
     * + Classic Inquiry & HW_Error scan-state cleanup */
    {
        uint8_t dr20[256];
        uint32_t filt_before = __atomic_load_n(&g_bt.s3_adv_filtered, __ATOMIC_RELAXED);
        uint32_t drop_before = g_bt.s3_h4_dropped;
        uint8_t adv_w20[18] = {
            0x04, 0x3e, 0x0f, 0x02, 0x01, 0x00, 0x01,
            0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x03, 0x02, 0x01, 0x06, (uint8_t)(int8_t)-58
        };
        /* Dark screen: 1st ADV commits, 4 identical repeats (with RSSI jitter) are filtered with 0 committed bytes! */
        __atomic_store_n(&g_bt_mock_dark, 1u, __ATOMIC_RELEASE);
        q_push(adv_w20, sizeof(adv_w20));
        assert(bt_se14_pull() == sizeof(adv_w20) && g_bt.s3_last_pull_committed == sizeof(adv_w20));
        assert(redwood_bt_sk_take(dr20, sizeof(dr20)) == sizeof(adv_w20));
        for (int r = 0; r < 4; r++) {
            adv_w20[17] = (uint8_t)(int8_t)(-58 - r);
            q_push(adv_w20, sizeof(adv_w20));
            assert(bt_se14_pull() == sizeof(adv_w20));
            assert(g_bt.s3_last_pull_committed == 0u); /* dark dup does NOT trigger recent_io spin! */
        }
        assert(__atomic_load_n(&g_bt.s3_adv_filtered, __ATOMIC_RELAXED) == filt_before + 4u);
        assert(redwood_bt_sk_take(dr20, sizeof(dr20)) == 0u);

        /* Fresh LE_Set_Scan_Enable(1) flushes dedup cache so peer reports immediately even while dark */
        uint8_t scan_on[6] = { 0x01, 0x0c, 0x20, 0x02, 0x01, 0x00 };
        redwood_bt_sk_put(scan_on, sizeof(scan_on));
        assert(__atomic_load_n(&g_bt.s3_scan_enabled, __ATOMIC_ACQUIRE) == 1u);
        assert(bt_se14_pull() > 0u);
        while (redwood_bt_sk_take(dr20, sizeof(dr20)) > 0u) {}
        q_push(adv_w20, sizeof(adv_w20));
        assert(bt_se14_pull() == sizeof(adv_w20) && g_bt.s3_last_pull_committed == sizeof(adv_w20));
        assert(redwood_bt_sk_take(dr20, sizeof(dr20)) == sizeof(adv_w20));

        /* Ring headroom guard: pre-fill 26 KiB in g_h4_ring -> LE ADV throttled (0 h4_dropped), SCO + CC admitted intact! */
        __atomic_store_n(&g_bt_mock_dark, 0u, __ATOMIC_RELEASE);
        lck_mtx_lock(&g_h4_lock);
        uint32_t saved_in = g_h4_in, saved_out = g_h4_out, saved_rem = g_h4_out_in_frame_rem;
        g_h4_out = 0u;
        g_h4_in = 26000u; /* only 6768 B free < 8192 B ADV reserve */
        g_h4_out_in_frame_rem = 0u;
        lck_mtx_unlock(&g_h4_lock);

        uint8_t sco_hi[64] = { 0x03, 0x41, 0x00, 60u };
        memset(sco_hi + 4, 0x6b, 60u);
        uint8_t cc_hi[7] = { 0x04, 0x0e, 0x04, 0x01, 0x03, 0x0c, 0x00 };
        q_push(adv_w20, sizeof(adv_w20));
        q_push(sco_hi, sizeof(sco_hi));
        q_push(cc_hi, sizeof(cc_hi));
        assert(bt_se14_pull() == sizeof(adv_w20) + sizeof(sco_hi) + sizeof(cc_hi));
        assert(g_bt.s3_last_pull_committed == sizeof(sco_hi) + sizeof(cc_hi));
        assert(g_bt.s3_h4_dropped == drop_before);
        lck_mtx_lock(&g_h4_lock);
        g_h4_out = 26000u; /* skip synthetic filler, verify SCO + CC intact at tail */
        lck_mtx_unlock(&g_h4_lock);
        assert(redwood_bt_sk_take(dr20, sizeof(dr20)) == sizeof(sco_hi) + sizeof(cc_hi));
        assert(memcmp(dr20, sco_hi, sizeof(sco_hi)) == 0 && memcmp(dr20 + sizeof(sco_hi), cc_hi, sizeof(cc_hi)) == 0);
        lck_mtx_lock(&g_h4_lock);
        g_h4_in = saved_in; g_h4_out = saved_out; g_h4_out_in_frame_rem = saved_rem;
        lck_mtx_unlock(&g_h4_lock);

        /* Classic Inquiry active tracking + HCI HW Error scan-state purge (no leaked 8 ms poll!) */
        uint8_t inq_cmd[9] = { 0x01, 0x01, 0x04, 0x05, 0x33, 0x8b, 0x9e, 0x04, 0x00 };
        redwood_bt_sk_put(inq_cmd, sizeof(inq_cmd));
        assert(__atomic_load_n(&g_bt.s3_inq_active, __ATOMIC_ACQUIRE) == 1u);
        assert(bt_se14_pull() > 0u); /* mock_chip emits Inquiry_Complete (0x01) -> clears s3_inq_active! */
        assert(__atomic_load_n(&g_bt.s3_inq_active, __ATOMIC_ACQUIRE) == 0u);
        while (redwood_bt_sk_take(dr20, sizeof(dr20)) > 0u) {}

        assert(__atomic_load_n(&g_bt.s3_scan_enabled, __ATOMIC_ACQUIRE) == 1u);
        uint8_t ev_hwe20[4] = { 0x04, 0x10, 0x01, 0x11 };
        q_push(ev_hwe20, sizeof(ev_hwe20));
        assert(bt_se14_pull() == sizeof(ev_hwe20));
        assert(__atomic_load_n(&g_bt.s3_scan_enabled, __ATOMIC_ACQUIRE) == 0u &&
               __atomic_load_n(&g_bt.s3_inq_active, __ATOMIC_ACQUIRE) == 0u);
        while (redwood_bt_sk_take(dr20, sizeof(dr20)) > 0u) {}
        printf("[PASS] Wave-20 Case 6f: dark ADV dedup + ring headroom SCO/CC guard + Inquiry/HWE scan cleanup verified\n");
    }

    /* Case 6g (Wave-24): Exact v58-wave25 real-silicon repro (ev1=0x01 st=0x40 & ev1=0x00 st=0x0c/0x20
     * mid-frame tail glitch + post-dlog VSE burst + 40-VSE storm > old 32 cap) -> HCI_RESET succeeds on TRY 1/2! */
    {
        char st_w24[1280];
        uint32_t lost_before = g_bt.rx_lost;
        mock_chip_is_peach = true;
        mock_chip_ignore_fc48 = true;
        mock_chip_accept_peri_baud = true;
        mock_chip_board_id = 0x0000u;
        mock_inject_w24_post_dlog_vse = true;
        mock_inject_w24_reset_tail_glitch = true;
        mock_inject_w24_vse_burst_cnt = 40u;
        bt_stage2_worker((void *)(uintptr_t)REDWOOD_BT_CTL_UP_FAST, 0);
        mock_inject_w24_post_dlog_vse = false;
        assert(g_bt.state == REDWOOD_BT_STATE_READY && g_bt.last_err == 0);
        assert(g_bt.baud_active == 3200000u && g_bt.hci_reset_ok == true);
        assert(g_bt.s2_rx_resyncs >= 2u); /* Both bogus 0x04 0x01 0x40 and 0x04 0x00 0x20 rejected & resynced! */
        assert(g_bt.rx_lost == lost_before && g_bt.shared_rails_touched == 0u);
        assert(mock_patch_segs == 25u && mock_patch_tx_calls == 3u);
        redwood_bt_format_stats(st_w24, sizeof(st_w24));
        assert(strstr(st_w24, "bphase=") != NULL && strstr(st_w24, "s2r=") != NULL);
        printf("W24_CASE6G_END\n");
        printf("[PASS] Wave-24 Case 6g: ev1=0x1/st=0x40 + ev1=0x0/st=0x0c resync (s2r=%u) + 40-VSE burst + post-dlog quiet drain -> HCI_RESET try 1/2 PASS\n",
            g_bt.s2_rx_resyncs);
    }

    /* Case 7: IRQ-off / panic redwood_bt_quiesce() -> ZERO sleeps, ZERO blocking locks, serving=0, BT_EN=0 */
    int spmi_ops_before = mock_spmi_lock_ops;
    int mtx_ops_before = mock_mtx_lock_ops;
    int sleeps_before = mock_sleep_calls;
    mock_irqs_enabled = false;
    redwood_bt_quiesce();
    assert(g_bt_serving == 0u);
    assert(mock_sleep_calls == sleeps_before);     /* ZERO sleep in panic context */
    assert(mock_mtx_lock_ops == mtx_ops_before);   /* ZERO mutex in panic context */
    assert(mock_spmi_lock_ops == spmi_ops_before); /* ZERO spinlock in single-CPU panic context */
    assert(mock_bten_regs[0x44] == 0x00u && mock_bten_regs[0x41] == 0x02u);
    assert(g_bt.state == REDWOOD_BT_STATE_OFF && g_bt.shared_rails_touched == 0u);
    for (unsigned g = 24u; g <= 27u; g++) assert(*(uint32_t *)(mock_tlmm + 0x1000u * g) == 0x1u);

    /* Cleanup FAT buffers for clean LeakSanitizer exit */
    free(g_bt_fat.fat_raw);
    free(g_bt_fat.dir_buf);

    printf("[PASS] Suite 2+3 FAT16 streaming + Stage 2/3 mock HW (Peach zero-bounce + Skywalk H4 VSC/0x1002/ACL + 0xFC14 + 3.2M + fallback + panic quiesce, ASan+UBSan clean)\n");
    return 0;
}
'''
    out_txt = run_c_test("stage2_mock", code)

    # Wave-7 real C -> Python E2E verification through verify_bt_audio_iris_live.py
    c2py: dict[str, str] = {}
    for ln in out_txt.splitlines():
        for key in ("C2PY_BT_STATS_A2DP", "C2PY_BT_LINK_A2DP", "C2PY_BT_STATS_DISC", "C2PY_BT_LINK_DISC", "C2PY_BT_STATS_HWE"):
            if ln.startswith(key + ":"):
                c2py[key] = ln[len(key) + 1:]
    assert len(c2py) == 5, f"Missing C2PY BT snapshots: {sorted(c2py.keys())}"
    iris_idle = "fw=1 hw=0 active=0 enc_sess=0 enc_frames=0 enc_avg_us=0 enc_max_us=0 dec_sess=0 dec_frames=0 last_err=0 dec_avg_us=0 dec_max_us=0 rpmh_active=0 dma_live=0"
    s_a2dp = {
        "hw.nx789j_bt_stats": c2py["C2PY_BT_STATS_A2DP"],
        "hw.nx789j_bt_audio_link": c2py["C2PY_BT_LINK_A2DP"],
        "hw.nx789j_audio_route": "2",
        "hw.nx789j_audio_adv_stats": "route=2 rchg=2 spk_route=0 mic_mode=0 mic_ch=1 mic_hw_ch=1 amic=3/1 aec=1/0 aec_f=0 aec_dtd=0 aec_erle_x10=0 ref_act=0 bt_srv=1 bt_acl=2 bt_sco=0 bt_iso=0 bt_air=0",
        "hw.nx789j_iris_diag": iris_idle,
    }
    s_disc = {
        "hw.nx789j_bt_stats": c2py["C2PY_BT_STATS_DISC"],
        "hw.nx789j_bt_audio_link": c2py["C2PY_BT_LINK_DISC"],
        "hw.nx789j_audio_route": "0",
        "hw.nx789j_audio_adv_stats": "route=0 rchg=3 spk_route=0 mic_mode=0 mic_ch=1 mic_hw_ch=1 amic=3/1 aec=1/0 aec_f=0 aec_dtd=0 aec_erle_x10=0 ref_act=0 bt_srv=1 bt_acl=1 bt_sco=0 bt_iso=0 bt_air=0",
        "hw.nx789j_iris_diag": iris_idle,
    }
    p1 = subprocess.run(
        [sys.executable, str(VERIFIER_PATH), "--stdin", "--profile", "bt-a2dp", "--json"],
        input=json.dumps(s_a2dp), capture_output=True, text=True, check=False, timeout=30,
    )
    assert p1.returncode == 0, f"BT C->Py bt-a2dp failed:\n{p1.stdout}\n{p1.stderr}"
    assert json.loads(p1.stdout)["verdict"] == "PASS"

    p2 = subprocess.run(
        [sys.executable, str(VERIFIER_PATH), "--series-stdin", "--series-profile", "a2dp-disconnect", "--json"],
        input=json.dumps([s_a2dp, s_disc]), capture_output=True, text=True, check=False, timeout=30,
    )
    assert p2.returncode == 0, f"BT C->Py a2dp-disconnect series failed:\n{p2.stdout}\n{p2.stderr}"
    assert json.loads(p2.stdout)["verdict"] == "PASS"

    s_hwe = dict(s_disc)
    s_hwe["hw.nx789j_bt_stats"] = c2py["C2PY_BT_STATS_HWE"]
    p3 = subprocess.run(
        [sys.executable, str(VERIFIER_PATH), "--stdin", "--json"],
        input=json.dumps(s_hwe), capture_output=True, text=True, check=False, timeout=30,
    )
    assert p3.returncode == 1, f"BT C->Py HWE negative guard missed:\n{p3.stdout}"
    obj_hwe = json.loads(p3.stdout)
    assert any("bt_zero_hw_errors" in f for f in obj_hwe["failures"]), obj_hwe["failures"]

    # Wave-13: Verify real kernel C COM6 stdout sanitized BLE 15-digit/email/MAC & Write_Local_Name with ZERO PII leak
    assert '82:05:xx:xx:70:92' in out_txt and 'nm_len=15,nm="***************"' in out_txt, out_txt
    assert 'aa:bb:xx:xx:ee:ff' in out_txt and 'nm_len=14,nm="[redacted]"' in out_txt, out_txt
    assert 'Write_Local_Name (0x0c13): nm_len=11 nm="***********"' in out_txt, out_txt
    for leaked in ("861234567890123", "bob@icloud.com", "13812345678", "82:05:30:58:70:92", "aa:bb:cc:dd:ee:ff"):
        assert leaked not in out_txt, f"PII leaked in kernel COM6 output: {leaked}"

    # Wave-21: Serial boot + Stage 3 scan quiet gate (v58-wave21 62 bt: lines -> strictly < 20 lines)
    assert "W21_COLD_BOOT_END" in out_txt and "W21_BOOT_AND_SCAN_END" in out_txt
    cold_boot_section = out_txt.split("W21_COLD_BOOT_END", 1)[0]
    boot_and_scan_section = out_txt.split("W21_BOOT_AND_SCAN_END", 1)[0]
    cold_bt_lines = [ln for ln in cold_boot_section.splitlines() if ln.startswith("bt: ")]
    boot_scan_bt_lines = [ln for ln in boot_and_scan_section.splitlines() if ln.startswith("bt: ")]
    assert len(cold_bt_lines) <= 6, f"Wave-21 cold boot bt: lines={len(cold_bt_lines)} > 6:\n" + "\n".join(cold_bt_lines)
    assert len(boot_scan_bt_lines) < 20, (
        f"Wave-21 boot+scan bt: lines={len(boot_scan_bt_lines)} >= 20:\n" + "\n".join(boot_scan_bt_lines)
    )
    for req_tok in (
        "Stage 3 armed",
        "bt: BT_EN(0x58a)",
        "bt: BD_ADDR",
        "bt: Stage 2 READY",
    ):
        assert any(req_tok in ln for ln in cold_bt_lines), f"Wave-21 missing critical boot line '{req_tok}'"
    assert "bringup_ms=" in c2py["C2PY_BT_STATS_A2DP"], f"Missing bringup_ms telemetry: {c2py['C2PY_BT_STATS_A2DP']}"
    assert "bphase=" in c2py["C2PY_BT_STATS_A2DP"] and "s2r=" in c2py["C2PY_BT_STATS_A2DP"]
    # Wave-24: Case 6g (ev1=0x1 st=0x40 tail glitch + 40-VSE storm + post-dlog VSE) MUST pass on HCI_RESET try 1/2!
    assert "W24_CASE6G_END" in out_txt
    w24_section = out_txt.split("Wave-20 Case 6f:", 1)[1].split("W24_CASE6G_END", 1)[0]
    assert "HCI_RESET try 1/2 failed" not in w24_section, f"Wave-24 Case 6g must NOT retry HCI_RESET!\n{w24_section}"
    print(f"[PASS] Wave-21 quiet-boot gate: cold_boot={len(cold_bt_lines)} bt: lines (<=6), boot+scan+burst={len(boot_scan_bt_lines)} bt: lines (<20)")
    # Feed captured kernel C BT COM6 log (stripped of intentional Case 3e HW Error) straight into verifier --serial-log
    clean_bt_com6 = "\n".join(
        ln for ln in out_txt.splitlines()
        if not ln.startswith("C2PY_") and "Hardware Error" not in ln and "HCI_RESET try" not in ln
    )
    syn_full_com6 = "\n".join([
        clean_bt_com6,
        "speaker: the amplifier bottom: chip ID 0x2013, AW88261",
        "speaker: the amplifier top: chip ID 0x2013, AW88261",
        "speaker: the amplifier top: Receiver profile (profile=10) of 42 registers; RCV_MODE=1, -13.500 dB (0x006c)",
        "speaker: BOTH AMPLIFIERS ARE CONFIGURED as Android's Music profile has them: powered down, muted, at the lowest volume",
        "daudio: ADSP audio graphs ready (48 kHz stereo)",
    ])
    with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False, encoding="utf-8", newline="\n") as tf:
        tf.write(syn_full_com6 + "\n")
        tf_path = Path(tf.name)
    try:
        p4 = subprocess.run(
            [sys.executable, str(VERIFIER_PATH), "--serial-log", str(tf_path), "--serial-profile", "clean-boot", "--json"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        assert p4.returncode == 0, f"Wave-13 BT C->Py COM6 zero-PII replay failed:\n{p4.stdout}\n{p4.stderr}"
        obj_com6 = json.loads(p4.stdout)
        assert obj_com6["verdict"] == "PASS" and obj_com6["zero_pii_ok"] is True
    finally:
        tf_path.unlink(missing_ok=True)
    print("[PASS] Wave-7/13 real C->Python BT E2E (bt-a2dp PASS + a2dp-disconnect PASS + hwe=1 CAUGHT + BLE ADV zero-PII COM6 PASS)")


def test_suite_btsk_host():
    """Compile and test real bsd/dev/hakios_dada_btsk.c under ASan+UBSan:
    - Verifies full 2060 B A2DP/HID RX slot capacity (no legacy 1024 B truncation)
    - Verifies bufsz clamping when Skywalk slot < 2060 B
    - Verifies atomic disconnect / ring teardown safety (zero UAF on concurrent kick/sync_rx)."""
    shim_h = r'''
#ifndef BTSK_HOST_SHIM_H
#define BTSK_HOST_SHIM_H
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef __unused
#define __unused __attribute__((unused))
#endif

typedef int errno_t;
typedef int boolean_t;
typedef uint8_t uuid_t[16];
typedef char uuid_string_t[37];
typedef void *proc_t;
typedef void *nexus_controller_t;
typedef void *nexus_attr_t;
typedef void *kern_nexus_domain_provider_t;
typedef void *kern_nexus_provider_t;
typedef void *kern_nexus_t;
typedef void *kern_channel_t;
typedef void *kern_pbufpool_t;
typedef void *kern_channel_ring_t;
typedef void *kern_channel_slot_t;
typedef void *channel_slot_t;
typedef uint64_t kern_packet_t;
typedef void *kern_buflet_t;
typedef uint32_t nexus_port_t;
struct kern_slot_prop { uint32_t dummy; };

#define KERN_NEXUS_DOMAIN_PROVIDER_CURRENT_VERSION 1
#define KERN_NEXUS_CURRENT_VERSION 1
#define NEXUS_TYPE_KERNEL_PIPE 1
#define NXPIF_VIRTUAL_DEVICE 1
#define NEXUS_ATTR_ANONYMOUS 1
#define NEXUS_ATTR_SLOT_BUF_SIZE 2

struct kern_nexus_domain_provider_init {
    uint32_t nxdpi_version, nxdpi_flags;
    errno_t (*nxdpi_init)(kern_nexus_domain_provider_t);
    void (*nxdpi_fini)(kern_nexus_domain_provider_t);
};
struct kern_nexus_provider_init {
    uint32_t nxpi_version, nxpi_flags;
    errno_t (*nxpi_pre_connect)(kern_nexus_provider_t, proc_t, kern_nexus_t, nexus_port_t, kern_channel_t, void **);
    errno_t (*nxpi_connected)(kern_nexus_provider_t, kern_nexus_t, kern_channel_t);
    void (*nxpi_pre_disconnect)(kern_nexus_provider_t, kern_nexus_t, kern_channel_t);
    void (*nxpi_disconnected)(kern_nexus_provider_t, kern_nexus_t, kern_channel_t);
    errno_t (*nxpi_ring_init)(kern_nexus_provider_t, kern_nexus_t, kern_channel_t, kern_channel_ring_t, boolean_t, void **);
    void (*nxpi_ring_fini)(kern_nexus_provider_t, kern_nexus_t, kern_channel_ring_t);
    errno_t (*nxpi_slot_init)(kern_nexus_provider_t, kern_nexus_t, kern_channel_ring_t, channel_slot_t, uint32_t, struct kern_slot_prop **, void **);
    void (*nxpi_slot_fini)(kern_nexus_provider_t, kern_nexus_t, kern_channel_ring_t, channel_slot_t, uint32_t);
    errno_t (*nxpi_sync_tx)(kern_nexus_provider_t, kern_nexus_t, kern_channel_ring_t, uint32_t);
    errno_t (*nxpi_sync_rx)(kern_nexus_provider_t, kern_nexus_t, kern_channel_ring_t, uint32_t);
    void *nxpi_tx_doorbell;
};
struct kern_nexus_init {
    uint32_t nxi_version, nxi_flags;
    kern_pbufpool_t nxi_tx_pbufpool, nxi_rx_pbufpool;
};

static inline int uuid_is_null(const uuid_t u) {
    for (int i = 0; i < 16; i++) if (u[i]) return 0;
    return 1;
}
static inline void uuid_unparse_upper(const uuid_t u, uuid_string_t out) {
    (void)u; strcpy(out, "00000000-0000-0000-0000-000000000001");
}

extern errno_t kern_nexus_get_pbufpool(kern_nexus_t, kern_pbufpool_t *, kern_pbufpool_t *);
extern kern_channel_slot_t kern_channel_get_next_slot(kern_channel_ring_t, kern_channel_slot_t, void *);
extern kern_packet_t kern_channel_slot_get_packet(kern_channel_ring_t, kern_channel_slot_t);
extern kern_buflet_t kern_packet_get_next_buflet(kern_packet_t, kern_buflet_t);
extern uint8_t *kern_buflet_get_data_address(kern_buflet_t);
extern uint32_t kern_buflet_get_data_length(kern_buflet_t);
extern uint32_t kern_buflet_get_data_offset(kern_buflet_t);
extern errno_t kern_buflet_set_data_offset(kern_buflet_t, uint16_t);
extern errno_t kern_buflet_set_data_length(kern_buflet_t, uint16_t);
extern errno_t kern_packet_finalize(kern_packet_t);
extern errno_t kern_channel_slot_attach_packet(kern_channel_ring_t, kern_channel_slot_t, kern_packet_t);
extern void kern_channel_advance_slot(kern_channel_ring_t, kern_channel_slot_t);
extern errno_t kern_channel_reclaim(kern_channel_ring_t);
extern errno_t kern_pbufpool_alloc_nosleep(kern_pbufpool_t, uint32_t, kern_packet_t *);
extern void kern_pbufpool_free(kern_pbufpool_t, kern_packet_t);
extern void kern_channel_notify(kern_channel_ring_t, uint32_t);
extern void *kern_channel_get_context(const kern_channel_t);
extern errno_t kern_nexus_register_domain_provider(uint32_t, const uint8_t *, struct kern_nexus_domain_provider_init *, size_t, uuid_t *);
extern errno_t kern_nexus_controller_create(nexus_controller_t *);
extern errno_t kern_nexus_attr_create(nexus_attr_t *);
extern errno_t kern_nexus_attr_set(nexus_attr_t, uint32_t, uint64_t);
extern errno_t kern_nexus_controller_register_provider(nexus_controller_t, const uuid_t, const uint8_t *, struct kern_nexus_provider_init *, size_t, nexus_attr_t, uuid_t *);
extern errno_t kern_nexus_controller_read_provider_attr(nexus_controller_t, const uuid_t, nexus_attr_t);
extern errno_t kern_nexus_attr_get(nexus_attr_t, uint32_t, uint64_t *);
extern errno_t kern_nexus_controller_alloc_provider_instance(nexus_controller_t, const uuid_t, void *, void *, uuid_t *, struct kern_nexus_init *);
extern void kern_nexus_attr_destroy(nexus_attr_t);
#endif
'''
    harness_c = r'''
#include "btsk_host_shim.h"
#include <assert.h>

extern void hakios_btsk_start(void);
extern bool hakios_btsk_uuid(uint8_t uuid[16]);
extern void hakios_btsk_kick(void);
extern uint32_t hakios_btsk_rx_slot_cap(uint64_t bufsz);

static struct kern_nexus_provider_init g_prov;
static uint64_t g_mock_bufsz = 4096u;
static uint8_t g_rx_src[2060];
static uint32_t g_rx_src_len = 0;
static uint32_t g_rx_src_pos = 0;
static uint32_t g_notify_cnt = 0;
static uint32_t g_tx_put_bytes = 0;

struct mock_pkt { uint8_t data[4096]; uint16_t off, len; bool in_use; };
static struct mock_pkt g_pkts[4];
static uint32_t g_slot_idx = 0;
static struct mock_pkt *g_attached[4];
static uint32_t g_attached_cnt = 0;
static int g_dummy_pool = 1, g_dummy_ring = 2;

void hakios_bt_put(const uint8_t *p, uint32_t n) { (void)p; (void)n; }
uint32_t hakios_bt_take(uint8_t *p, uint32_t most) { (void)p; (void)most; return 0; }
bool redwood_bt_sk_active(void) { return true; }
void redwood_bt_sk_put(const uint8_t *p, uint32_t n) { (void)p; g_tx_put_bytes += n; }
uint32_t redwood_bt_sk_take(uint8_t *p, uint32_t most) {
    uint32_t avail = g_rx_src_len - g_rx_src_pos;
    if (avail == 0) return 0;
    uint32_t take = avail < most ? avail : most;
    memcpy(p, g_rx_src + g_rx_src_pos, take);
    g_rx_src_pos += take;
    return take;
}

errno_t kern_nexus_get_pbufpool(kern_nexus_t nx, kern_pbufpool_t *tx, kern_pbufpool_t *rx) {
    (void)nx; *tx = &g_dummy_pool; *rx = &g_dummy_pool; return 0;
}
kern_channel_slot_t kern_channel_get_next_slot(kern_channel_ring_t r, kern_channel_slot_t prev, void *prop) {
    (void)r; (void)prop;
    if (prev == NULL) { g_slot_idx = 0; return (kern_channel_slot_t)(uintptr_t)1; }
    if (g_slot_idx + 1u < 4u) { g_slot_idx++; return (kern_channel_slot_t)(uintptr_t)(g_slot_idx + 1u); }
    return NULL;
}
kern_packet_t kern_channel_slot_get_packet(kern_channel_ring_t r, kern_channel_slot_t s) { (void)r; (void)s; return 0; }
kern_buflet_t kern_packet_get_next_buflet(kern_packet_t ph, kern_buflet_t prev) { (void)prev; return (kern_buflet_t)(uintptr_t)ph; }
uint8_t *kern_buflet_get_data_address(kern_buflet_t b) { return ((struct mock_pkt *)b)->data; }
uint32_t kern_buflet_get_data_length(kern_buflet_t b) { return ((struct mock_pkt *)b)->len; }
uint32_t kern_buflet_get_data_offset(kern_buflet_t b) { return ((struct mock_pkt *)b)->off; }
errno_t kern_buflet_set_data_offset(kern_buflet_t b, uint16_t off) { ((struct mock_pkt *)b)->off = off; return 0; }
errno_t kern_buflet_set_data_length(kern_buflet_t b, uint16_t len) { ((struct mock_pkt *)b)->len = len; return 0; }
errno_t kern_packet_finalize(kern_packet_t ph) { (void)ph; return 0; }
errno_t kern_channel_slot_attach_packet(kern_channel_ring_t r, kern_channel_slot_t s, kern_packet_t ph) {
    (void)r; (void)s;
    g_attached[g_attached_cnt++] = (struct mock_pkt *)(uintptr_t)ph;
    return 0;
}
void kern_channel_advance_slot(kern_channel_ring_t r, kern_channel_slot_t s) { (void)r; (void)s; }
errno_t kern_channel_reclaim(kern_channel_ring_t r) { (void)r; return 0; }
errno_t kern_pbufpool_alloc_nosleep(kern_pbufpool_t pp, uint32_t n, kern_packet_t *ph) {
    (void)pp; (void)n;
    for (int i = 0; i < 4; i++) {
        if (!g_pkts[i].in_use) { g_pkts[i].in_use = true; *ph = (kern_packet_t)(uintptr_t)&g_pkts[i]; return 0; }
    }
    return 12;
}
void kern_pbufpool_free(kern_pbufpool_t pp, kern_packet_t ph) {
    (void)pp; ((struct mock_pkt *)(uintptr_t)ph)->in_use = false;
}
void kern_channel_notify(kern_channel_ring_t r, uint32_t f) { (void)r; (void)f; g_notify_cnt++; }
struct mock_chan { void *ctx; };
void *kern_channel_get_context(const kern_channel_t ch) {
    return ch != NULL ? ((const struct mock_chan *)ch)->ctx : NULL;
}
errno_t kern_nexus_register_domain_provider(uint32_t t, const uint8_t *n, struct kern_nexus_domain_provider_init *i, size_t sz, uuid_t *u) {
    (void)t; (void)n; (void)i; (void)sz; memset(*u, 0x11, 16); return 0;
}
errno_t kern_nexus_controller_create(nexus_controller_t *c) { *c = &g_dummy_pool; return 0; }
errno_t kern_nexus_attr_create(nexus_attr_t *a) { *a = &g_dummy_pool; return 0; }
errno_t kern_nexus_attr_set(nexus_attr_t a, uint32_t k, uint64_t v) { (void)a; (void)k; (void)v; return 0; }
errno_t kern_nexus_controller_register_provider(nexus_controller_t c, const uuid_t d, const uint8_t *n, struct kern_nexus_provider_init *p, size_t sz, nexus_attr_t a, uuid_t *u) {
    (void)c; (void)d; (void)n; (void)sz; (void)a; g_prov = *p; memset(*u, 0x22, 16); return 0;
}
errno_t kern_nexus_controller_read_provider_attr(nexus_controller_t c, const uuid_t p, nexus_attr_t a) { (void)c; (void)p; (void)a; return 0; }
errno_t kern_nexus_attr_get(nexus_attr_t a, uint32_t k, uint64_t *v) { (void)a; (void)k; *v = g_mock_bufsz; return 0; }
errno_t kern_nexus_controller_alloc_provider_instance(nexus_controller_t c, const uuid_t p, void *x, void *y, uuid_t *u, struct kern_nexus_init *i) {
    (void)c; (void)p; (void)x; (void)y; (void)i; memset(*u, 0x33, 16); return 0;
}
void kern_nexus_attr_destroy(nexus_attr_t a) { (void)a; }

int main(void) {
    /* 1. RX slot capacity math: full 2060 B A2DP/HID frame (old 1024 B truncation gone!) */
    assert(hakios_btsk_rx_slot_cap(0u) == 0u);
    assert(hakios_btsk_rx_slot_cap(512u) == 512u);
    assert(hakios_btsk_rx_slot_cap(2060u) == 2060u);
    assert(hakios_btsk_rx_slot_cap(4096u) == 2060u);

    /* 2. Start nexus & connect channel */
    hakios_btsk_start();
    uint8_t u[16] = {0};
    assert(hakios_btsk_uuid(u) && u[0] == 0x33u);
    void *ctx = NULL;
    assert(g_prov.nxpi_pre_connect(NULL, NULL, NULL, 0, NULL, &ctx) == 0);
    assert(g_prov.nxpi_ring_init(NULL, NULL, NULL, &g_dummy_ring, 0, &ctx) == 0);
    assert(g_prov.nxpi_connected(NULL, NULL, NULL) == 0);

    /* 3. Kick while connected delivers notification */
    hakios_btsk_kick();
    assert(g_notify_cnt == 1u);

    /* 4. Full 2060-byte A2DP H4 ACL frame arrives in ONE Skywalk RX slot with ZERO truncation */
    for (uint32_t i = 0; i < 2060u; i++) g_rx_src[i] = (uint8_t)((i * 29u + 7u) & 0xffu);
    g_rx_src_len = 2060u; g_rx_src_pos = 0; g_attached_cnt = 0;
    assert(g_prov.nxpi_sync_rx(NULL, NULL, &g_dummy_ring, 0) == 0);
    assert(g_attached_cnt == 1u && g_attached[0]->len == 2060u);
    assert(memcmp(g_attached[0]->data, g_rx_src, 2060u) == 0);
    assert(g_rx_src_pos == 2060u);
    g_attached[0]->in_use = false;

    /* 5. Atomic disconnect & ring teardown: subsequent kick() / sync_rx() are safe no-ops (ZERO UAF) */
    g_prov.nxpi_pre_disconnect(NULL, NULL, NULL);
    g_prov.nxpi_ring_fini(NULL, NULL, &g_dummy_ring);
    g_prov.nxpi_disconnected(NULL, NULL, NULL);
    hakios_btsk_kick();
    assert(g_notify_cnt == 1u);
    g_rx_src_pos = 0; g_attached_cnt = 0;
    assert(g_prov.nxpi_sync_rx(NULL, NULL, &g_dummy_ring, 0) == 0);
    assert(g_attached_cnt == 0u && g_rx_src_pos == 0u);

    /* 6. Wave 18 H4BC rapid OFF<->ON overlap guard: stale ch1 disconnect must NOT tear down live ch2 */
    struct mock_chan ch1 = {0}, ch2 = {0};
    void *rctx = NULL;
    assert(g_prov.nxpi_pre_connect(NULL, NULL, NULL, 0, &ch1, &ch1.ctx) == 0);
    assert(g_prov.nxpi_ring_init(NULL, NULL, &ch1, &g_dummy_ring, 0, &rctx) == 0);
    assert(g_prov.nxpi_connected(NULL, NULL, &ch1) == 0);
    /* New channel ch2 connects before stale ch1 finishes disconnecting */
    assert(g_prov.nxpi_pre_connect(NULL, NULL, NULL, 0, &ch2, &ch2.ctx) == 0);
    assert(g_prov.nxpi_connected(NULL, NULL, &ch2) == 0);
    g_prov.nxpi_pre_disconnect(NULL, NULL, &ch1);
    g_prov.nxpi_disconnected(NULL, NULL, &ch1);
    /* Live ch2 MUST remain up & deliver kicks and RX frames cleanly */
    uint32_t before_k = g_notify_cnt;
    hakios_btsk_kick();
    assert(g_notify_cnt == before_k + 1u);
    g_rx_src_len = 64u; g_rx_src_pos = 0; g_attached_cnt = 0;
    assert(g_prov.nxpi_sync_rx(NULL, NULL, &g_dummy_ring, 0) == 0);
    assert(g_attached_cnt == 1u && g_attached[0]->len == 64u);
    g_attached[0]->in_use = false;
    g_prov.nxpi_pre_disconnect(NULL, NULL, &ch2);
    g_prov.nxpi_ring_fini(NULL, NULL, &g_dummy_ring);
    g_prov.nxpi_disconnected(NULL, NULL, &ch2);
    hakios_btsk_kick();
    assert(g_notify_cnt == before_k + 1u);

    /* 7. Wave-20 reconnect lost-wakeup guard: kick arriving during pre_connect -> connected
     *    window MUST be replayed immediately in btsk_connected(), while stale kicks before
     *    pre_connect are NOT spuriously replayed! */
    struct mock_chan ch3 = {0};
    uint32_t before_w20 = g_notify_cnt;
    hakios_btsk_kick(); /* stale kick while completely disconnected */
    assert(g_notify_cnt == before_w20);
    assert(g_prov.nxpi_pre_connect(NULL, NULL, NULL, 0, &ch3, &ch3.ctx) == 0);
    assert(g_prov.nxpi_ring_init(NULL, NULL, &ch3, &g_dummy_ring, 0, &rctx) == 0);
    assert(g_prov.nxpi_connected(NULL, NULL, &ch3) == 0);
    assert(g_notify_cnt == before_w20); /* stale pre-connect kick NOT replayed */
    g_prov.nxpi_pre_disconnect(NULL, NULL, &ch3);
    g_prov.nxpi_ring_fini(NULL, NULL, &g_dummy_ring);
    g_prov.nxpi_disconnected(NULL, NULL, &ch3);

    struct mock_chan ch4 = {0};
    assert(g_prov.nxpi_pre_connect(NULL, NULL, NULL, 0, &ch4, &ch4.ctx) == 0);
    assert(g_prov.nxpi_ring_init(NULL, NULL, &ch4, &g_dummy_ring, 0, &rctx) == 0);
    hakios_btsk_kick(); /* RX frame arrives BEFORE btsk_connected() flips btsk_up=1 */
    assert(g_notify_cnt == before_w20);
    assert(g_prov.nxpi_connected(NULL, NULL, &ch4) == 0);
    assert(g_notify_cnt == before_w20 + 1u); /* replayed immediately on connect! */
    g_prov.nxpi_pre_disconnect(NULL, NULL, &ch4);
    g_prov.nxpi_ring_fini(NULL, NULL, &g_dummy_ring);
    g_prov.nxpi_disconnected(NULL, NULL, &ch4);

    printf("[PASS] Suite 4 hakios_dada_btsk.c Skywalk 2060B full-frame + atomic disconnect + Wave-18/20 overlap & lost-wakeup safety (ASan+UBSan clean)\n");
    return 0;
}
'''
    clang = find_host_clang()
    with tempfile.TemporaryDirectory(prefix="t111-btsk-") as td:
        td_p = Path(td)
        (td_p / "btsk_host_shim.h").write_text(shim_h, encoding="utf-8")
        harness = td_p / "btsk_test.c"
        exe = td_p / "btsk_test"
        harness.write_text(harness_c, encoding="utf-8")
        cmd = [
            clang, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
            "-DHAKIOS_BTSK_HOST_TEST=1",
            "-I", str(td_p),
            str(BTSK_C_PATH), str(harness), "-o", str(exe),
        ]
        if not clang.lower().endswith(".exe"):
            cmd.insert(-3, "-fsanitize=address,undefined")
        subprocess.run(cmd, check=True, timeout=60)
        res = subprocess.run([str(exe)], capture_output=True, text=True, timeout=90)
        if res.returncode != 0:
            raise RuntimeError(f"btsk_host failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        print(res.stdout.strip())


def test_suite_bt_tsan():
    """Wave-16 ThreadSanitizer (-fsanitize=thread) 2-thread 20,000-op concurrency test for
    BT RX/TX H4 framing, LE/SCO link tracker, and BlueTool route FSM."""
    clang = find_host_clang()
    if clang.lower().endswith(".exe"):
        return
    funcs = [
        extract_func(BT_C, "static inline uint16_t\nbt_le16("),
        extract_func(BT_C, "static bool\nredwood_bt_h4_tx_step("),
        BT_C[BT_C.index("struct redwood_bt_h4_cmd_reasm {"):BT_C.index("static bool\nredwood_bt_h4_tx_step_ex(")],
        extract_func(BT_C, "static bool\nredwood_bt_h4_tx_step_ex("),
        BT_C[BT_C.index("#define REDWOOD_BT_ADV_CACHE_SLOTS"):BT_C.index("static bool\nredwood_bt_rx_adv_admit(")],
        extract_func(BT_C, "static bool\nredwood_bt_rx_adv_admit("),
        extract_func(BT_C, "static inline void\nredwood_bt_h4_ring_push("),
        extract_func(BT_C, "static uint32_t\nredwood_bt_h4_ring_peek_frame_len("),
        extract_func(BT_C, "static uint32_t\nredwood_bt_h4_ring_take_aligned("),
        extract_func(BT_C, "static bool\nbt_handle_list_contains("),
        extract_func(BT_C, "static void\nbt_handle_list_add("),
        extract_func(BT_C, "static bool\nbt_handle_list_remove("),
        BT_C[BT_C.index("#define REDWOOD_BT_BURST_DISCONN_CAP"):BT_C.index("static void\nredwood_bt_rx_filter_clear_links(")],
        extract_func(BT_C, "static void\nredwood_bt_rx_filter_clear_links("),
        extract_func(BT_C, "static void\nredwood_bt_filter_rx_stream_ex("),
        extract_func(BT_C, "static uint8_t\nredwood_bt_compute_hfp_codec("),
        extract_func(BT_C, "static uint8_t\nredwood_bt_compute_route_hint("),
        BLUETOOL_C[BLUETOOL_C.index("enum bt_wait_action {"):BLUETOOL_C.index("static bool\nensure_kernel_bt_ready(")],
    ]
    code = r'''
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define REDWOOD_BT_H4_CMD_MAX_LEN   259u
#define REDWOOD_BT_LOG_LE_ADV_MAX   4u
#define REDWOOD_BT_PATCH_BATCH_MAX_SEGS 16u
#define QCA_HCI_EVT_SYNC_CONN_CHANGED   0x2du
#define QCA_HCI_LE_SUB_ENH_CONN_COMP_V2 0x29u
#include "redwood_bt.h"

''' + "\n".join(funcs) + r'''

static pthread_mutex_t g_tsan_mtx = PTHREAD_MUTEX_INITIALIZER;
static struct redwood_bt_rx_filter_state g_rx;
static struct redwood_bt_link_tracker g_tr;
static struct redwood_bt_h4_tx_state g_tx;
static struct redwood_bt_h4_cmd_reasm g_cmd;
static struct redwood_bt_adv_cache g_advc;
static uint8_t g_tsan_ring[4096];
static uint32_t g_tsan_in = 0u, g_tsan_out = 0u, g_tsan_rem = 0u;
static uint32_t g_a2dp_active = 0u;
static uint16_t g_a2dp_handle = 0u;
static uint32_t g_done_ops[2];

static void *bt_tsan_rx_worker(void *arg) {
    (void)arg;
    for (uint32_t i = 0; i < 10000u; i++) {
        uint16_t h = (uint16_t)(0x0010u + (i & 7u));
        uint8_t pkt[36];
        uint32_t plen = 0u;
        uint32_t kind = i % 5u;
        if (kind == 0u) {
            memset(pkt, 0, 36u);
            pkt[0] = 0x04u; pkt[1] = 0x3eu; pkt[2] = 33u; pkt[3] = 0x29u;
            pkt[5] = (uint8_t)h; pkt[6] = (uint8_t)(h >> 8);
            plen = 36u;
        } else if (kind == 1u) {
            uint8_t esco[20] = { 0x04, 0x2c, 17u, 0, (uint8_t)h, (uint8_t)(h >> 8), 1,2,3,4,5,6, 2u, 12u, 1u, 60u, 0, 60u, 0, (uint8_t)((i & 4u) ? 3u : 2u) };
            memcpy(pkt, esco, 20u); plen = 20u;
        } else if (kind == 2u) {
            uint8_t disc[7] = { 0x04, 0x05, 4u, 0, (uint8_t)h, (uint8_t)(h >> 8), 0x13u };
            memcpy(pkt, disc, 7u); plen = 7u;
        } else if (kind == 3u) {
            uint8_t lsco[14] = { 0x04, 0x03, 11u, 0, (uint8_t)h, (uint8_t)(h >> 8), 1,2,3,4,5,6, 0u, 0u };
            memcpy(pkt, lsco, 14u); plen = 14u;
        } else {
            uint8_t adv[18] = { 0x04, 0x3e, 0x0f, 0x02, 0x01, 0x00, 0x01, (uint8_t)(i & 15u), 2,3,4,5,6, 3u, 2,1,6, 0xc4 };
            memcpy(pkt, adv, 18u); plen = 18u;
        }
        pthread_mutex_lock(&g_tsan_mtx);
        uint32_t used = g_tsan_in - g_tsan_out;
        if (redwood_bt_rx_adv_admit(&g_advc, pkt, plen, used, sizeof(g_tsan_ring),
            (i & 1u) != 0u, g_a2dp_active != 0u, g_rx.sco_handle_cnt != 0u,
            (uint64_t)i * 100ULL, 1500ULL, 500ULL) && (sizeof(g_tsan_ring) - used) >= plen) {
            redwood_bt_h4_ring_push(g_tsan_ring, sizeof(g_tsan_ring), &g_tsan_in, pkt, plen);
        }
        uint8_t out_b[256];
        uint32_t got = redwood_bt_h4_ring_take_aligned(g_tsan_ring, sizeof(g_tsan_ring), g_tsan_in,
            &g_tsan_out, &g_tsan_rem, out_b, sizeof(out_b));
        if (got > 0u) {
            redwood_bt_filter_rx_stream_ex(&g_rx, &g_tr, out_b, got);
        }
        if (g_a2dp_active && redwood_bt_link_tracker_saw_disconn(&g_tr, g_a2dp_handle)) {
            g_a2dp_active = 0u;
            g_a2dp_handle = 0u;
        }
        assert(g_rx.acl_handle_cnt <= REDWOOD_BT_MAX_ACL_HANDLES);
        assert(g_rx.sco_handle_cnt <= REDWOOD_BT_MAX_SCO_HANDLES);
        pthread_mutex_unlock(&g_tsan_mtx);
    }
    __atomic_store_n(&g_done_ops[0], 10000u, __ATOMIC_RELEASE);
    return NULL;
}

static void *bt_tsan_tx_fsm_worker(void *arg) {
    (void)arg;
    struct bt_route_fsm fsm;
    memset(&fsm, 0, sizeof(fsm));
    uint32_t cur_rt = BT_AUDIO_ROUTE_SPEAKER;
    for (uint32_t i = 0; i < 10000u; i++) {
        uint8_t cmd_rst[4] = { 0x01, 0x03, 0x0c, 0x00 };
        uint8_t cmd_out[REDWOOD_BT_H4_CMD_MAX_LEN];
        uint32_t span = 0u, cmd_len = 0u;
        bool is_cmd = false, reasm = false;
        struct bt_audio_link_state lnk;
        memset(&lnk, 0, sizeof(lnk));

        pthread_mutex_lock(&g_tsan_mtx);
        assert(redwood_bt_h4_tx_step_ex(&g_tx, &g_cmd, cmd_rst, 2u, &span, &is_cmd, &reasm, cmd_out, &cmd_len));
        assert(redwood_bt_h4_tx_step_ex(&g_tx, &g_cmd, cmd_rst + 2u, 2u, &span, &is_cmd, &reasm, cmd_out, &cmd_len));
        assert(is_cmd && cmd_len == 4u);
        if ((i & 31u) == 0u && g_rx.acl_handle_cnt > 0u) {
            g_a2dp_active = 1u;
            g_a2dp_handle = g_rx.acl_handles[0];
        }
        lnk.serving = 1u;
        lnk.acl = g_rx.acl_handle_cnt;
        lnk.sco = g_rx.sco_handle_cnt;
        lnk.iso = g_rx.iso_handle_cnt;
        lnk.a2dp = g_a2dp_active;
        lnk.hfp_codec = redwood_bt_compute_hfp_codec(lnk.sco, g_rx.sco_air_mode);
        lnk.hint = redwood_bt_compute_route_hint(1u, lnk.sco, lnk.a2dp);
        pthread_mutex_unlock(&g_tsan_mtx);

        bool ap = false;
        uint32_t tgt = cur_rt;
        bluetool_bt_audio_route_step(&fsm, &lnk, cur_rt, &ap, &tgt);
        if (ap) cur_rt = tgt;
        assert(cur_rt <= BT_AUDIO_ROUTE_USBC);
    }
    __atomic_store_n(&g_done_ops[1], 10000u, __ATOMIC_RELEASE);
    return NULL;
}

int main(void) {
    pthread_t t0, t1;
    assert(pthread_create(&t0, NULL, bt_tsan_rx_worker, NULL) == 0);
    assert(pthread_create(&t1, NULL, bt_tsan_tx_fsm_worker, NULL) == 0);
    assert(pthread_join(t0, NULL) == 0);
    assert(pthread_join(t1, NULL) == 0);
    assert(__atomic_load_n(&g_done_ops[0], __ATOMIC_ACQUIRE) == 10000u);
    assert(__atomic_load_n(&g_done_ops[1], __ATOMIC_ACQUIRE) == 10000u);
    printf("[PASS] Suite 5 Wave-16 2-Thread 20,000-op BT RX/TX/SCO/Route-FSM TSan stress (0 races)\n");
    return 0;
}
'''
    import os
    with tempfile.TemporaryDirectory(prefix="t111-bt-tsan-") as td:
        src = Path(td) / "bt_tsan.c"
        exe = Path(td) / "bt_tsan"
        src.write_text(code, encoding="utf-8")
        cmd = [
            clang, "-std=c11", "-O1", "-g", "-pthread",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-Wno-unused-parameter",
            "-I", str(BT_H_PATH.parent),
            str(src), "-o", str(exe),
        ]
        subprocess.run(cmd, check=True, timeout=60)
        tsan_env = dict(os.environ)
        tsan_env["TSAN_OPTIONS"] = "halt_on_error=1:second_deadlock_stack=1"
        setarch_bin = shutil.which("setarch")
        prefix = [setarch_bin, os.uname().machine, "-R"] if (setarch_bin and hasattr(os, "uname")) else []
        res = subprocess.run(prefix + [str(exe)], capture_output=True, text=True, env=tsan_env, timeout=120)
        if res.returncode != 0 or "WARNING: ThreadSanitizer" in res.stderr:
            raise RuntimeError(f"bt_tsan failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        print(res.stdout.strip())


def test_suite_bluetool_posix_spawn_reexec():
    """Wave-25 POSIX host end-to-end verification of multi-threaded posix_spawn self-reexec
    (--sync-cfprefsd) + bounded waitpid(WNOHANG) reap using the real extracted BlueTool helpers."""
    if sys.platform == "win32":
        return
    funcs = "\n".join([
        extract_func(BLUETOOL_C, "static inline bool\nbluetool_is_cfprefsd_helper_argv_w25("),
        extract_func(BLUETOOL_C, "static inline const char *\nbluetool_select_self_exec_path_w25("),
    ])
    code = r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

''' + funcs + r'''

static volatile int g_bg_stop = 0;
static void *bg_spinner(void *arg) {
    (void)arg;
    struct timespec ts = { 0, 1000000 };
    while (!__atomic_load_n(&g_bg_stop, __ATOMIC_ACQUIRE)) {
        nanosleep(&ts, NULL);
    }
    return NULL;
}

static bool spawn_self_and_reap(const char *self_path, const char *mode_env) {
    char arg0[512];
    char arg1[] = "--sync-cfprefsd";
    char env_home[] = "HOME=/private/var/mobile";
    char env_mode[64];
    snprintf(arg0, sizeof(arg0), "%s", self_path);
    snprintf(env_mode, sizeof(env_mode), "BT_W25_TEST_MODE=%s", mode_env);
    char *argv[3] = { arg0, arg1, NULL };
    char *envp[3] = { env_home, env_mode, NULL };
    pid_t pid = -1;
    int rc = posix_spawn(&pid, self_path, NULL, NULL, argv, envp);
    if (rc != 0 || pid <= 0) {
        return false;
    }
    int status = 0;
    for (unsigned i = 0; i < 200u; i++) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) {
            return WIFEXITED(status) && WEXITSTATUS(status) == 0;
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        struct timespec ts = { 0, 5000000 };
        nanosleep(&ts, NULL);
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    return false;
}

int main(int argc, char **argv) {
    if (bluetool_is_cfprefsd_helper_argv_w25(argc, (const char *const *)argv)) {
        const char *home = getenv("HOME");
        const char *mode = getenv("BT_W25_TEST_MODE");
        if (home == NULL || strcmp(home, "/private/var/mobile") != 0) {
            _exit(3);
        }
        if (mode != NULL && strcmp(mode, "fail") == 0) {
            _exit(1);
        }
        _exit(0);
    }
    const char *exec_path = bluetool_select_self_exec_path_w25(argv[0], NULL);
    assert(exec_path != NULL && exec_path[0] == '/');
    pthread_t th;
    assert(pthread_create(&th, NULL, bg_spinner, NULL) == 0);
    for (int i = 0; i < 4; i++) {
        assert(spawn_self_and_reap(exec_path, "ok") == true);
    }
    assert(spawn_self_and_reap(exec_path, "fail") == false);
    __atomic_store_n(&g_bg_stop, 1, __ATOMIC_RELEASE);
    assert(pthread_join(th, NULL) == 0);
    printf("[PASS] Suite 6 Wave-25 multi-threaded posix_spawn self-reexec (--sync-cfprefsd) round-trip (4x ok + 1x fail, 0 fork)\n");
    return 0;
}
'''
    compilers = find_host_compilers()
    with tempfile.TemporaryDirectory(prefix="t111-bt-w25-spawn-") as td:
        src = Path(td) / "bt_w25_spawn.c"
        src.write_text(code, encoding="utf-8")
        for idx, cc in enumerate(compilers):
            exe = Path(td) / f"bt_w25_spawn_{idx}"
            extra = ["-Wno-sign-compare"] if "gcc" in Path(cc).name.lower() else []
            cmd = [
                cc, "-std=c11", "-O1", "-pthread", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-function", *extra,
                str(src), "-o", str(exe),
            ]
            if not cc.lower().endswith(".exe"):
                cmd.insert(-2, "-fsanitize=address,undefined")
            subprocess.run(cmd, check=True, timeout=60)
            res = subprocess.run([str(exe.resolve())], capture_output=True, text=True, timeout=60)
            if res.returncode != 0:
                raise RuntimeError(f"bt_w25_spawn ({Path(cc).name}) failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
            if idx == 0:
                print(res.stdout.strip())


if __name__ == "__main__":
    test_static_redlines()
    test_suite_protocol_and_policy()
    test_suite_fat_and_stage2_mock()
    test_suite_btsk_host()
    test_suite_bt_tsan()
    test_suite_bluetool_posix_spawn_reexec()
    print("ALL_BT_STAGE2_STAGE3_HOST_TESTS_PASS")
