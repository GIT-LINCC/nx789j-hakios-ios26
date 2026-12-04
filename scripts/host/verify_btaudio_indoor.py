#!/usr/bin/env python3
"""Indoor one-shot Audio + Bluetooth + VoLTE Audio-Bridge verification over COM7 (hotd).

Usage (on next v11-all+ live boot):
  # 1. Full hardware + live tone/mic/stereo/BT/VoLTE verification (uploads arm64e selftest to /tmp & cleans up):
  python scripts/host/verify_btaudio_indoor.py --port COM7 --bin path/to/btaudio_indoor_selftest

  # 2. Zero-upload fast telemetry & process/crash health sweep (~2 seconds):
  python scripts/host/verify_btaudio_indoor.py --port COM7 --sysctl-only

  # 3. 100% offline self-test (no hardware / no serial port touched):
  python scripts/host/verify_btaudio_indoor.py --self-test
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import struct
import sys
import time

HOST_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(HOST_DIR))

from hot import (  # noqa: E402
    CHUNK_SIZE,
    HotClient,
    OP_PING,
    OP_PS,
    OP_PUT_BEGIN,
    OP_PUT_CHUNK,
    OP_PUT_FINISH,
    OP_RUN,
    OP_STAT,
    OP_SYSCTL,
    crc32_ieee,
    find_hotd_port,
)

REMOTE_SELFTEST_PATH = "/tmp/btaudio_indoor_selftest"

KEY_SYSCTLS = (
    "hw.nx789j_speaker_stats",
    "hw.nx789j_audio_dsp_stats",
    "hw.nx789j_audio_adv_stats",
    "hw.nx789j_voice_audio_stats",
    "hw.nx789j_mic_stats",
    "hw.nx789j_bt_stats",
    "hw.nx789j_bt_audio_link",
)

REQUIRED_PROCS = ("bluetoothd", "bluetool", "audiomxd")
OPTIONAL_PROCS = ("CommCenter", "callservicesd")
HAL_PATHS = (
    "/System/Library/Audio/Plug-Ins/HAL/RedwoodAudio.driver",
    "/System/Library/Audio/Plug-Ins/HAL/BTAudioHALPlugin.driver",
    "/private/var/mobile/Library/Preferences/com.apple.MobileBluetooth.debug.plist",
)


def _kv_int(text: str, key: str, default: int | None = None) -> int | None:
    m = re.search(rf"(?:^|[\s,(]){re.escape(key)}=(0x[0-9a-fA-F]+|-?\d+)", text)
    if not m:
        return default
    return int(m.group(1), 0)


def _hot_sysctl_read(c: HotClient, name: str) -> tuple[bool, str]:
    st, data = c.call(OP_SYSCTL, name.encode("utf-8"), timeout_s=10.0)
    txt = data.decode("utf-8", errors="replace").strip("\x00\r\n ")
    return st == 0, txt


def _hot_stat(c: HotClient, remote_path: str) -> bool:
    st, _ = c.call(OP_STAT, remote_path.encode("utf-8"), timeout_s=10.0)
    return st == 0


def _hot_ps(c: HotClient) -> str:
    st, data = c.call(OP_PS, b"", timeout_s=10.0)
    if st != 0:
        return ""
    return data.decode("utf-8", errors="replace")


def _hot_push(c: HotClient, local_path: Path, remote_path: str, mode: int = 0o755) -> None:
    raw = local_path.read_bytes()
    full_crc = crc32_ieee(raw)
    begin_payload = struct.pack("<IQ", mode, len(raw)) + remote_path.encode("utf-8") + b"\x00"
    st, msg = c.call(OP_PUT_BEGIN, begin_payload, timeout_s=15.0)
    if st != 0:
        raise RuntimeError(f"PUT_BEGIN failed (st={st}): {msg.decode('utf-8', 'replace')}")
    off = 0
    while off < len(raw):
        part = raw[off : off + CHUNK_SIZE]
        st, msg = c.call(OP_PUT_CHUNK, part, timeout_s=15.0)
        if st != 0:
            raise RuntimeError(f"PUT_CHUNK failed at {off} (st={st}): {msg.decode('utf-8', 'replace')}")
        off += len(part)
    st, msg = c.call(OP_PUT_FINISH, struct.pack("<I", full_crc), timeout_s=15.0)
    if st != 0:
        raise RuntimeError(f"PUT_FINISH failed (st={st}): {msg.decode('utf-8', 'replace')}")


def _hot_run(c: HotClient, argv: list[str], timeout_s: float = 30.0) -> tuple[int, str]:
    payload = b"\x00".join(a.encode("utf-8") for a in argv) + b"\x00"
    st, data = c.call(OP_RUN, payload, timeout_s=timeout_s)
    if st != 0 or len(data) < 4:
        return -1, data.decode("utf-8", errors="replace")
    rc = struct.unpack_from("<i", data, 0)[0]
    out = data[4:].decode("utf-8", errors="replace")
    return rc, out


def evaluate_telemetry(sysctls: dict[str, str], ps_out: str, hal_ok_map: dict[str, bool]) -> dict:
    checks: list[dict] = []

    def add(name: str, ok: bool, detail: str, level: str = "PASS") -> None:
        checks.append({"name": name, "status": "PASS" if ok else level, "detail": detail})

    # 1. Dual AW88261 Speaker & Protection
    spk = sysctls.get("hw.nx789j_speaker_stats", "")
    c0 = _kv_int(spk, "chip0", 0)
    c1 = _kv_int(spk, "chip1", 0)
    broken = _kv_int(spk, "broken", 1)
    faults = _kv_int(spk, "faults", 1)
    rcv_prof = _kv_int(spk, "rcv_prof", 0)
    dsp_up = _kv_int(spk, "dsp_up", 0)
    add(
        "aw88261_dual_speaker_guard",
        c0 == 0x2113 and c1 == 0x2113 and broken == 0 and faults == 0 and rcv_prof == 1 and dsp_up == 1,
        f"chip0={hex(c0 or 0)} chip1={hex(c1 or 0)} broken={broken} faults={faults} rcv_prof={rcv_prof} dsp_up={dsp_up}",
        level="FAIL",
    )

    # 2. Fixed-Point Speaker DSP + De-Pop
    dsp = sysctls.get("hw.nx789j_audio_dsp_stats", "")
    clip = _kv_int(dsp, "clip", -1)
    preset = _kv_int(dsp, "preset", -1)
    add(
        "aw88261_fixed_point_dsp",
        bool(dsp) and clip == 0 and preset in (0, 1, 2, 3),
        f"preset={preset} clip={clip} raw={dsp[:120]}",
        level="FAIL",
    )

    # 3. WCD9395 Microphone Standby & Sanity
    mic = sysctls.get("hw.nx789j_mic_stats", "")
    mic_q = _kv_int(mic, "q", 1)
    mic_bad = _kv_int(mic, "bad", 1)
    add(
        "wcd9395_mic_driver",
        bool(mic) and mic_q == 0 and mic_bad == 0,
        f"q={mic_q} bad={mic_bad} mode={_kv_int(mic, 'mode')} hw={_kv_int(mic, 'hw')}",
        level="FAIL",
    )

    # 4. Bluetooth WCN7851 Stage 2/3 & Hardware Redlines
    bt = sysctls.get("hw.nx789j_bt_stats", "")
    bt_s3 = bt[bt.find("s3(") :] if "s3(" in bt else bt
    bt_ready = "state=ready" in bt
    bt_rails = _kv_int(bt, "shared_rails_touched", 1)
    bt_r41 = _kv_int(bt, "r41", 0)
    bt_baud = _kv_int(bt, "baud", 0)
    bt_hwe = _kv_int(bt_s3, "hwe", 1)
    bt_rf_ok = "rf=86:0301/222:1" in bt
    bt_srv = 1 if "s3(en=1,srv=1" in bt else 0
    add(
        "bt_wcn7851_controller",
        bt_ready and bt_rails == 0 and bt_r41 == 0x02 and bt_srv == 1 and bt_hwe == 0 and bt_rf_ok,
        f"ready={bt_ready} baud={bt_baud} r41={hex(bt_r41 or 0)} rails={bt_rails} srv={bt_srv} hwe={bt_hwe} rf_prod={bt_rf_ok}",
        level="FAIL",
    )

    # 5. Bluetooth BLE/Classic Discovery & A2DP/HFP Audio Link
    btl = sysctls.get("hw.nx789j_bt_audio_link", "")
    btl_srv = _kv_int(btl, "srv", 0)
    bt_adv = _kv_int(bt_s3, "adv", 0) or 0
    bt_inq = _kv_int(bt_s3, "inq", 0) or 0
    add(
        "bt_audio_link_telemetry",
        bool(btl) and btl_srv == 1,
        f"link=({btl}) ble_adv={bt_adv} classic_inq={bt_inq}",
        level="FAIL",
    )

    # 6. VoLTE / VoNR Voice Audio Bridge Stats
    va = sysctls.get("hw.nx789j_voice_audio_stats", "")
    adv = sysctls.get("hw.nx789j_audio_adv_stats", "")
    add(
        "volte_audio_bridge_sysctls",
        bool(va) and bool(adv) and ("vmode=" in va) and ("route=" in adv),
        f"voice=({va[:90]}) adv=({adv[:90]})",
        level="FAIL",
    )

    # 7. Dual HAL & Debug Plist Presence
    missing_hal = [p for p, ok in hal_ok_map.items() if not ok]
    add(
        "dual_hal_and_bt_debug_plist",
        len(missing_hal) == 0,
        "all 3 present" if not missing_hal else f"missing={missing_hal}",
        level="FAIL",
    )

    # 8. Core Daemons Liveness
    missing_req = [p for p in REQUIRED_PROCS if p not in ps_out]
    missing_opt = [p for p in OPTIONAL_PROCS if p not in ps_out]
    add(
        "core_daemons_alive",
        len(missing_req) == 0,
        f"required_missing={missing_req} optional_missing={missing_opt}",
        level="FAIL",
    )

    fails = [x for x in checks if x["status"] == "FAIL"]
    return {
        "overall_telemetry_pass": len(fails) == 0,
        "fail_count": len(fails),
        "checks": checks,
    }


def run_indoor_verify(client: HotClient, bin_path: Path | None, sysctl_only: bool, quick: bool, no_tone: bool) -> dict:
    t0 = time.monotonic()
    st, pong = client.call(OP_PING, b"", timeout_s=10.0)
    if st != 0:
        raise RuntimeError(f"hotd PING failed (st={st})")

    sysctls: dict[str, str] = {}
    for k in KEY_SYSCTLS:
        ok, val = _hot_sysctl_read(client, k)
        sysctls[k] = val if ok else ""

    ps_out = _hot_ps(client)
    hal_map = {p: _hot_stat(client, p) for p in HAL_PATHS}
    telem = evaluate_telemetry(sysctls, ps_out, hal_map)

    # Check CrashReporter for recent BT/Audio crashes (best-effort)
    crash_rc, crash_out = _hot_run(
        client,
        [
            "/bin/sh",
            "-c",
            "ls -1 /private/var/mobile/Library/Logs/CrashReporter/ 2>/dev/null | "
            "grep -Ei 'bluetoothd|bluetool|mediaserverd|audiomxd' | head -n 20 || true",
        ],
        timeout_s=10.0,
    )
    crashes = [ln.strip() for ln in crash_out.splitlines() if ln.strip()] if crash_rc == 0 else []

    selftest_res: dict | None = None
    selftest_rc = 0
    if not sysctl_only and bin_path is not None:
        if not bin_path.is_file():
            raise FileNotFoundError(f"arm64e selftest binary not found: {bin_path}")
        _hot_push(client, bin_path, REMOTE_SELFTEST_PATH, mode=0o755)
        try:
            cmd = [REMOTE_SELFTEST_PATH, "--json"]
            if quick:
                cmd.append("--quick")
            if no_tone:
                cmd.append("--no-audio-tone")
            selftest_rc, out = _hot_run(client, cmd, timeout_s=40.0)
            for ln in reversed(out.splitlines()):
                ln = ln.strip()
                if ln.startswith("{") and ln.endswith("}"):
                    selftest_res = json.loads(ln)
                    break
            if selftest_res is None:
                selftest_res = {"overall": False, "raw_output": out}
        finally:
            _hot_run(client, ["/bin/rm", "-f", REMOTE_SELFTEST_PATH], timeout_s=10.0)

    overall = (
        telem["overall_telemetry_pass"]
        and len(crashes) == 0
        and (selftest_res is None or (selftest_rc == 0 and bool(selftest_res.get("overall"))))
    )
    return {
        "overall": overall,
        "elapsed_s": round(time.monotonic() - t0, 2),
        "hotd_ping": pong.decode("utf-8", errors="replace").strip("\x00\r\n "),
        "telemetry": telem,
        "bt_audio_crashes": crashes,
        "device_selftest": selftest_res,
    }


# ---- 100% Offline Self-Test Harness (MockHotTransport, ZERO serial/hardware touch) ----

class _MockHotTransport:
    def __init__(self, fail_bt: bool = False):
        self._rx = bytearray()
        self._fail_bt = fail_bt
        self.pushed_size = 0
        self.cleaned_remote = False

    def close(self) -> None:
        pass

    def _enqueue(self, status: int, seq: int, payload: bytes) -> None:
        hdr = struct.pack("<4sIIII", b"HOTR", status, seq, len(payload), crc32_ieee(payload))
        self._rx.extend(hdr + payload)

    def write(self, data: bytes) -> int:
        magic, op, seq, plen, _crc = struct.unpack_from("<4sIIII", data, 0)
        assert magic == b"HOT1"
        payload = data[20 : 20 + plen]
        if op == OP_PING:
            self._enqueue(0, seq, b"pong-mock")
        elif op == OP_SYSCTL:
            name = payload.decode("utf-8")
            table = {
                "hw.nx789j_speaker_stats": (
                    "sm8750=1 probe=0 chip0=0x2113 chip1=0x2113 prep=1/1 on=0/0 broken=0 "
                    "vol=65/65 temp=31/31 vbat=4120/4120 starts=2 stops=2 faults=0 "
                    "route=0 rcv_prof=1 rsw=0 dsp_up=1 periods=1527 refused=0 last_st=0x0 active=0"
                ),
                "hw.nx789j_audio_dsp_stats": (
                    "preset=1 eq=1 drc=1 stereo=1 trim=30800/32768 width=36700 delay=0/0 "
                    "frames=144000 drc_f=120 lim=0 clip=0 min_g=29800 pin=18000 pout=17200 "
                    "depop_mode=2 depop_tr=2 depop_sil=0"
                ),
                "hw.nx789j_audio_adv_stats": (
                    "route=0 rchg=0 spk_route=0 mic_mode=0 mic_ch=1 mic_hw_ch=1 amic=1/3 "
                    "aec=0/0 aec_f=0 aec_dtd=0 aec_erle_x10=0 ref_act=0 bt_srv=1 bt_acl=0 bt_sco=0 bt_iso=0 bt_air=0"
                ),
                "hw.nx789j_voice_audio_stats": (
                    "vmode=0 changes=0 spk_route=0 trims=0 earp_periods=0 dtx_amp=0 dtx_mic=0 "
                    "play_inflight=4 play_prefill=1920 mic_keep=1920"
                ),
                "hw.nx789j_mic_stats": "nx=1 mode=3 probe=0 hw=0 wcd_dev=4 chip=0x00010500 var=5 bad=0 q=0",
                "hw.nx789j_bt_stats": (
                    f"state={'error' if self._fail_bt else 'ready'} mode=1 err=0 phase=ready "
                    "bt_en(f=1,a=629,o=0,r41=0x02,on=1) se14(baud=3200000) "
                    "fw(rf=86:0301/222:1/267:96:440a) bdaddr=02:78:9e:f2:ab:69(ok=1) "
                    "rssi(adv=-51/-72,inq=-127/-127) "
                    "s3(en=1,srv=1,adv=19,inq=2,hwe=0,ref=0/0x0:0x0) shared_rails_touched=0"
                ),
                "hw.nx789j_bt_audio_link": (
                    "srv=1 acl=0 sco=0 iso=0 a2dp=0 a2dp_codec=0 hfp_codec=0 hint=0 acl_tx=0 sco_tx=0 a2dp_tx=0"
                ),
            }
            if name in table:
                self._enqueue(0, seq, table[name].encode("utf-8"))
            else:
                self._enqueue(2, seq, b"ENOENT")
        elif op == OP_PS:
            self._enqueue(0, seq, b"47 bluetoothd\n76 bluetool\n91 audiomxd\n99 CommCenter\n")
        elif op == OP_STAT:
            self._enqueue(0, seq, b"ok")
        elif op == OP_PUT_BEGIN:
            self.pushed_size = 0
            self._enqueue(0, seq, b"ready")
        elif op == OP_PUT_CHUNK:
            self.pushed_size += len(payload)
            self._enqueue(0, seq, b"ok")
        elif op == OP_PUT_FINISH:
            self._enqueue(0, seq, b"done")
        elif op == OP_RUN:
            args = [a.decode("utf-8") for a in payload.rstrip(b"\x00").split(b"\x00")]
            if args[0] == "/bin/rm":
                self.cleaned_remote = True
                self._enqueue(0, seq, struct.pack("<i", 0))
            elif args[0] == REMOTE_SELFTEST_PATH:
                j = json.dumps({"overall": True, "speaker_ok": True, "mic_stereo_ok": True, "bt_ok": True, "volte_ok": True})
                self._enqueue(0, seq, struct.pack("<i", 0) + j.encode("utf-8") + b"\n")
            else:
                self._enqueue(0, seq, struct.pack("<i", 0))
        else:
            self._enqueue(1, seq, b"unsupported")
        return len(data)

    def read(self, n: int) -> bytes:
        out = bytes(self._rx[:n])
        del self._rx[:n]
        return out


def run_offline_self_test() -> int:
    import tempfile

    # 1. Full PASS simulation (with mock arm64e binary upload + execution + cleanup)
    tr = _MockHotTransport(fail_bt=False)
    with tempfile.TemporaryDirectory(prefix="bta_verify_") as td:
        fake_bin = Path(td) / "btaudio_indoor_selftest"
        fake_bin.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 1020)
        with HotClient(transport=tr) as c:
            res = run_indoor_verify(c, bin_path=fake_bin, sysctl_only=False, quick=False, no_tone=False)
    assert res["overall"] is True, f"expected overall PASS: {res}"
    assert tr.pushed_size == 1024 and tr.cleaned_remote is True
    assert res["telemetry"]["fail_count"] == 0
    bt_link_chk = next(x for x in res["telemetry"]["checks"] if x["name"] == "bt_audio_link_telemetry")
    assert "ble_adv=19 classic_inq=2" in bt_link_chk["detail"], f"unexpected s3 adv/inq parse: {bt_link_chk}"

    # 2. Failure detection simulation (BT error state must trip FAIL)
    tr_bad = _MockHotTransport(fail_bt=True)
    with HotClient(transport=tr_bad) as c:
        res_bad = run_indoor_verify(c, bin_path=None, sysctl_only=True, quick=True, no_tone=True)
    assert res_bad["overall"] is False and res_bad["telemetry"]["fail_count"] == 1
    print("ALL_VERIFY_BTAUDIO_INDOOR_SELF_TESTS_PASS")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="NX789J indoor Audio + Bluetooth + VoLTE one-shot verifier")
    ap.add_argument("--port", default=None, help="COM port for hotd (auto-detect if omitted)")
    ap.add_argument("--bin", type=Path, default=None, help="Path to arm64e btaudio_indoor_selftest binary")
    ap.add_argument("--sysctl-only", action="store_true", help="Read-only sysctl/ps/crash sweep without binary upload")
    ap.add_argument("--quick", action="store_true", help="Skip stereo mic & receiver tone steps")
    ap.add_argument("--no-audio-tone", action="store_true", help="Do not emit -24 dBFS speaker test tone")
    ap.add_argument("--out-json", type=Path, default=None, help="Optional path to save full JSON report")
    ap.add_argument("--self-test", action="store_true", help="Run 100% offline mock self-test (no hardware touched)")
    args = ap.parse_args()

    if args.self_test:
        return run_offline_self_test()

    port = find_hotd_port(args.port)
    with HotClient(port=port) as c:
        report = run_indoor_verify(
            c,
            bin_path=args.bin,
            sysctl_only=args.sysctl_only,
            quick=args.quick,
            no_tone=args.no_audio_tone,
        )

    print(f"=== NX789J Indoor Audio/BT/VoLTE Verification ({report['elapsed_s']}s) ===")
    for chk in report["telemetry"]["checks"]:
        print(f"  [{chk['status']:4s}] {chk['name']}: {chk['detail']}")
    print(f"  [{'PASS' if not report['bt_audio_crashes'] else 'FAIL':4s}] crash_reporter: {len(report['bt_audio_crashes'])} crashes")
    if report["device_selftest"] is not None:
        ds = report["device_selftest"]
        print(f"  [{'PASS' if ds.get('overall') else 'FAIL':4s}] device_selftest: {json.dumps(ds)}")
    print(f"OVERALL: {'PASS' if report['overall'] else 'FAIL'}")

    if args.out_json is not None:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return 0 if report["overall"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
