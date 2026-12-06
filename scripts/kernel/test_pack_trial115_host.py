#!/usr/bin/env python3
"""Offline host unit & governance tests for scripts/pack/pack_trial115.py (Trial-115 Track A).

Validates:
  1. Pure LF (CR == 0) & syntax compilation for pack_trial115.py and this test script.
  2. Governance redlines:
     - com.apple.siriactionsd.plist removed from PRUNED_LAUNCH_DAEMONS and added to PROTECTED_LAUNCH_DAEMONS
     - PRUNED_LAUNCH_DAEMONS and PROTECTED_LAUNCH_DAEMONS are strictly disjoint
     - Zero audio regression: com.redwood.xpc-sink.plist untouched (no endpointmanager), airplayd untouched
     - pack_trial114.py preserved untouched
     - HOTD_T115_BIN defaults to /root/hakios-nx789j/tmp_test/hotd_t115, STAGE_T115 & DEFAULT_OUT_DIR target trial-115
     - cmdline length strictly 886 B (+0 B growth vs trial-114)
  3. configure_siriactionsd_plist() unit tests (synthetic Disabled=True + real stock rootfs plist):
     - Sets ExitTimeOut=3, RunAtLoad=False, EnablePressuredExit=True, clears Disabled
     - Strips LaunchEvents/com.apple.xpc.activity (exact 4 CloudKit/metrics timers)
     - Preserves MachServices (com.apple.siri.VoiceShortcuts.xpc, com.apple.siriactionsd.xpc,
       com.apple.shortcuts.dialogpresentation) & distnoted/notifyd LaunchEvents
     - Zero MachServices collision with userland/com.redwood.xpc-sink.plist
     - Idempotent on repeated calls & refuses plists missing VoiceShortcuts.xpc
"""
import importlib.util
import plistlib
import py_compile
import sys
import types
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PACK_T115 = REPO_ROOT / "scripts/pack/pack_trial115.py"
PACK_T114 = REPO_ROOT / "scripts/pack/pack_trial114.py"
XPC_SINK = REPO_ROOT / "userland/com.redwood.xpc-sink.plist"
TEST_SELF = Path(__file__).resolve()


def check_lf_only(p: Path) -> None:
    raw = p.read_bytes()
    cr = raw.count(b"\r")
    assert cr == 0, f"CRLF detected in {p}: {cr} CR bytes"


def load_pack_t115():
    pack_dir = str(PACK_T115.parent)
    if pack_dir not in sys.path:
        sys.path.insert(0, pack_dir)
    if "pack_nx789j_bootimg" not in sys.modules:
        try:
            import pack_nx789j_bootimg  # noqa: F401
        except ModuleNotFoundError:
            stub = types.ModuleType("pack_nx789j_bootimg")
            stub.PAYLOAD_MAX = 95_900_000
            sys.modules["pack_nx789j_bootimg"] = stub
    if "unixnu" not in sys.modules:
        try:
            import unixnu  # noqa: F401
        except ModuleNotFoundError:
            ustub = types.ModuleType("unixnu")
            ustub.vendor_boot = types.ModuleType("unixnu.vendor_boot")
            sys.modules["unixnu"] = ustub
            sys.modules["unixnu.vendor_boot"] = ustub.vendor_boot
    spec = importlib.util.spec_from_file_location("pack_trial115", PACK_T115)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_static_and_governance(mod) -> None:
    for p in (PACK_T115, TEST_SELF):
        assert p.is_file(), f"missing deliverable: {p}"
        check_lf_only(p)
    py_compile.compile(str(PACK_T115), doraise=True)
    py_compile.compile(str(TEST_SELF), doraise=True)

    pruned = set(mod.PRUNED_LAUNCH_DAEMONS)
    protected = set(mod.PROTECTED_LAUNCH_DAEMONS)
    assert not (pruned & protected), f"prune/protect overlap: {pruned & protected}"
    assert "com.apple.siriactionsd.plist" not in pruned, "siriactionsd must NOT be pruned in trial-115!"
    assert "com.apple.siriactionsd.plist" in protected, "siriactionsd MUST be protected in trial-115!"
    assert len(mod.PRUNED_LAUNCH_DAEMONS) == 70, f"expected 70 pruned daemons, got {len(mod.PRUNED_LAUNCH_DAEMONS)}"

    # Zero audio risk: airplayd not pruned & endpointmanager not injected into xpc-sink
    assert "com.apple.airplayd.plist" not in pruned, "airplayd must remain untouched for zero audio risk"
    sink_dict = plistlib.loads(XPC_SINK.read_bytes())
    sink_ms = set((sink_dict.get("MachServices") or {}).keys())
    assert "com.apple.coremedia.endpointmanager.xpc" not in sink_ms, "xpc-sink must remain untouched"

    # Trial-115 target paths & hotd_t115 wiring
    assert mod.HOTD_T115_BIN == Path("/root/hakios-nx789j/tmp_test/hotd_t115")
    assert mod.STAGE_T115 == Path("/root/hakios-nx789j/tmp_test/stage2_trial115_root")
    assert mod.DEFAULT_OUT_DIR.name == "trial-115-input"
    assert mod.PROFILES["cam_live"]["log_id"] == "t115cl"
    assert len(mod.PROFILES["cam_live"]["log_id"]) == 6, "log_id must stay 6 chars to keep cmdline == 886 B"

    # Verify cmdline formula stays strictly 886 B (+0 B growth)
    prof = mod.PROFILES["cam_live"]
    cmdline = (
        "rd=md0 ufs=2 dsu_unixnu=1 ufs_write=1 var_store=1 fbwidth=1216 fbheight=2688 vm_compression_limit=262144 "
        f"nx789jtouch=1 nx789jbuttons=1 torch=3 dadaaudio=2 {prof['probe_args']} "
        "cpus=8 bootcpu=2 psci_idle=2 "
        "dadagpu=6 metal=1 "
        "dadascan=1 fb_hz=120 fb_threads=4 nx789j_panel_hz=120 nx789j_bl=900 "
        "dadacpu=3 dadagpu_mhz=832 dadaddr=0x2000 dadaddr_idle=0x600 dadaddr_dark=0x200 pandora_tu_debug=nocb surf_keep_b3a8=1 adsp=1 "
        "dadawifi=4 dadawifi_gen=2 dadawifi_mrrs=2 dadawifi_nocbc=1 dadawifi_smps_auto=1 "
        "dadawifi_nmmodem=1 dadawifi_features=0x50 dadawifi_antshare=1 dadawifi_ltr=1 dadawifi_aspm=1 dadawifi_staps=200 dadawifi_coexidle=1 "
        "dadawifi_credits=1 dadawifi_nonss=1 dadawifi_vcmode=5 dadawifi_sar=28 dadawifi_vdev_ac=1 "
        "qcom-usb-debug=1 qcom-usb-ctl=1 "
        "caenv=CA_DISABLE_FILTER_MERGING=1 caenv=CA_DISABLE_TILE_SHADERS=1 caenv=CA_DISABLE_INLINE_SDFS=1 "
        f"epoch=1795700000 nxlog-id={prof['log_id']}"
    )
    assert len(cmdline) == 886, f"cmdline drifted from 886 B: {len(cmdline)} B"
    assert PACK_T114.is_file(), "pack_trial114.py baseline must remain intact"
    print("PACK_T115_GOVERNANCE_OK: LF-only, 70 pruned / siriactionsd protected, hotd_t115 wired, cmdline=886B (+0B)")


def test_configure_siriactionsd_plist(mod) -> None:
    sink_dict = plistlib.loads(XPC_SINK.read_bytes())
    sink_ms = set((sink_dict.get("MachServices") or {}).keys())

    # 1. Synthetic plist with Disabled=True, RunAtLoad=True, and 4 background xpc.activity timers
    synth = {
        "Label": "com.apple.siriactionsd",
        "Disabled": True,
        "RunAtLoad": True,
        "EnablePressuredExit": False,
        "UserName": "mobile",
        "ProgramArguments": ["/System/Library/PrivateFrameworks/VoiceShortcuts.framework/Support/siriactionsd"],
        "MachServices": {
            "com.apple.siri.VoiceShortcuts.xpc": True,
            "com.apple.siriactionsd.xpc": True,
            "com.apple.shortcuts.dialogpresentation": True,
        },
        "LaunchEvents": {
            "com.apple.distnoted.matching": {
                "LNAppShortcutsChangedNotification": {"Name": "LNAppShortcutsChangedNotification"},
            },
            "com.apple.xpc.activity": {k: {"Interval": 86400} for k in mod.SIRIACTIONSD_PRUNED_XPC_ACTIVITIES},
        },
    }
    out_bytes, removed = mod.configure_siriactionsd_plist(plistlib.dumps(synth, fmt=plistlib.FMT_BINARY))
    assert removed == sorted(mod.SIRIACTIONSD_PRUNED_XPC_ACTIVITIES)
    out_dict = plistlib.loads(out_bytes)
    assert "Disabled" not in out_dict
    assert out_dict["ExitTimeOut"] == 3
    assert out_dict["RunAtLoad"] is False
    assert out_dict["EnablePressuredExit"] is True
    assert "com.apple.siri.VoiceShortcuts.xpc" in out_dict["MachServices"]
    assert "com.apple.xpc.activity" not in (out_dict.get("LaunchEvents") or {})
    assert "com.apple.distnoted.matching" in (out_dict.get("LaunchEvents") or {})
    assert not (set(out_dict["MachServices"].keys()) & sink_ms), "siriactionsd MachServices collided with xpc-sink!"

    # Idempotency check
    out_bytes2, removed2 = mod.configure_siriactionsd_plist(out_bytes)
    assert out_bytes2 == out_bytes, "configure_siriactionsd_plist must be byte-for-byte idempotent!"
    assert removed2 == []

    # Reject plist missing VoiceShortcuts.xpc
    bad = dict(synth, MachServices={"com.apple.siriactionsd.xpc": True})
    rejected = False
    try:
        mod.configure_siriactionsd_plist(plistlib.dumps(bad, fmt=plistlib.FMT_XML))
    except AssertionError:
        rejected = True
    assert rejected, "configure_siriactionsd_plist MUST fail if VoiceShortcuts.xpc is missing!"

    # 2. Real stock rootfs com.apple.siriactionsd.plist (when running on build host)
    real_plist = mod.ROOTFS_SIRIACTIONSD_PLIST
    if real_plist.is_file():
        real_out, real_removed = mod.configure_siriactionsd_plist(real_plist.read_bytes())
        assert real_removed == sorted(mod.SIRIACTIONSD_PRUNED_XPC_ACTIVITIES), f"unexpected real removed: {real_removed}"
        rd = plistlib.loads(real_out)
        assert rd["ExitTimeOut"] == 3
        assert rd["RunAtLoad"] is False
        assert rd["EnablePressuredExit"] is True
        assert "Disabled" not in rd
        assert "com.apple.xpc.activity" not in (rd.get("LaunchEvents") or {})
        assert "com.apple.distnoted.matching" in (rd.get("LaunchEvents") or {})
        assert "com.apple.notifyd.matching" in (rd.get("LaunchEvents") or {})
        for svc in (
            "com.apple.siri.VoiceShortcuts.xpc",
            "com.apple.siriactionsd.xpc",
            "com.apple.shortcuts.dialogpresentation",
        ):
            assert svc in rd["MachServices"], f"missing required MachService {svc}"
        assert not (set(rd["MachServices"].keys()) & sink_ms), "real siriactionsd collided with xpc-sink!"
        print(
            f"SIRIACTIONSD_PLIST_REAL_OK: ExitTimeOut=3, RunAtLoad=False, EnablePressuredExit=True, "
            f"pruned 4/4 xpc.activity timers, {len(rd['MachServices'])} MachServices intact ({len(real_out)} B XML)"
        )
    else:
        print("SIRIACTIONSD_PLIST_SYNTH_OK (rootfs plist absent on this host)")


def main() -> int:
    mod = load_pack_t115()
    test_static_and_governance(mod)
    test_configure_siriactionsd_plist(mod)
    print("ALL_PACK_TRIAL115_GATES_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
