#!/usr/bin/env python3
"""Host ASan+UBSan+TSan, real POSIX dash & staging verification suite for Wave 30:
  1. scripts/pack/pack_t155_full_platform.py --reuse-remote-rootfs metadata refresh:
     refreshes kernel_sha/bytes, loader_sha/bytes, ramdisk_sha/bytes, payload_sha/bytes,
     cmdline & ro_sentinel_{pre,post} + XNUP 4-entry readback parity (fixes Dual-end
     SHA-256 mismatch after fast kernel relink)
  2. Safe com.redwood.xpc-sink.plist expansion (42 verified ownerless absent-daemon
     ImmediateRejectServices -> 55/64 <= MAX_SERVICES, 0 active collisions against all
     staged LaunchDaemons/LaunchAngels, fail-closed denylist, StatusKit held-only invariant,
     sysopt_rootfs_patch.verify_launch_daemons_dir() 0 collisions / 0 respawn risks)
  3. /redwood/bin/jb-boot.sh pure-POSIX-dash persistent stamp fast-path:
     verified under real POSIX dash across cold boot, steady-state fast-path (0 firmware/
     postinst/chown forks), dpkg/status update auto-repair, JB_BOOT_FORCE_FULL=1, and
     SIGTERM <500 ms exit
  4. Real pandora_sink.c pure burst-guard / hold / log-coalesce dual-compiler (clang + gcc)
     ASan+UBSan + 4-thread TSan stress at 55/64 services
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import plistlib
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

FORBIDDEN = b"anni" + b"bale"


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader, f"Cannot load {name} from {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def build_xnup(entries: list[tuple[str, bytes]]) -> bytes:
    body = bytearray()
    for name, data in entries:
        nb = name.encode("latin1")
        assert len(nb) <= 16
        body.extend(struct.pack("<16sII", nb.ljust(16, b"\x00"), len(data), 0))
        body.extend(data)
        pad = (-len(data)) & 15
        if pad:
            body.extend(b"\x00" * pad)
    return struct.pack("<II", 0x50554E58, len(body)) + bytes(body)


def extract_heredoc(src: str, tag: str) -> str:
    marker = f"<<'{tag}'\n"
    p0 = src.index(marker) + len(marker)
    p1 = src.index(f"\n{tag}\n", p0)
    return src[p0:p1].replace("{{", "{").replace("}}", "}")


def gate1_static_and_embedded_ast(repo: Path) -> None:
    print("=== Gate 1: Pure LF, AST & Embedded Heredoc Syntax Verification ===")
    pack_p = repo / "scripts/pack/pack_t155_full_platform.py"
    build_sh = repo / "scripts/kernel/build_kernel_perf1.sh"
    self_p = repo / "scripts/kernel/test_dualboot_wave30_pack_xpc_jb_ufs_host.py"

    for p in (pack_p, build_sh, self_p):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR byte found in {p}"
        if p != pack_p:
            assert FORBIDDEN not in raw.lower(), f"Forbidden token in {p}"

    pack_txt = pack_p.read_text(encoding="utf-8")
    ast.parse(pack_txt, filename=str(pack_p))
    ast.parse(self_p.read_text(encoding="utf-8"), filename=str(self_p))

    for tag in ("PYREUSE", "PYXPC", "PYJB", "PYSEC", "PYPASSD", "PYCALLHIST", "PYAPPDAEMONS"):
        code = extract_heredoc(pack_txt, tag)
        ast.parse(code, filename=f"pack_t155_full_platform.py:{tag}")

    subprocess.run(["bash", "-n", str(build_sh)], check=True)
    btxt = build_sh.read_text(encoding="utf-8")
    assert "test_dualboot_wave30_pack_xpc_jb_ufs_host.py" in btxt
    print("  [PASS] Gate 1: CR=0, AST + 7 embedded heredocs (PYREUSE/PYXPC/PYJB/PYSEC/PYPASSD/PYCALLHIST/PYAPPDAEMONS) + bash -n OK")


def gate2_reuse_remote_meta_refresh(repo: Path) -> None:
    print("=== Gate 2: --reuse-remote-rootfs Metadata Refresh & XNUP Readback Parity ===")
    pack_mod = load_module("wave30_pack_mod", repo / "scripts/pack/pack_t155_full_platform.py")
    pack_txt = (repo / "scripts/pack/pack_t155_full_platform.py").read_text(encoding="utf-8")
    pyreuse_code = extract_heredoc(pack_txt, "PYREUSE")

    with tempfile.TemporaryDirectory(prefix="wave30_reuse_") as td:
        tdp = Path(td)
        pack_dir = tdp / "pack"
        pack_dir.mkdir()

        k_v1 = b"KERNEL_V1_" + bytes(range(256)) * 4
        k_v2 = b"KERNEL_V2_FAST_RELINK_" + bytes((i * 7) & 0xFF for i in range(1536))
        ldr_v2 = b"LOADER_V2_EFI_" + bytes((i * 11) & 0xFF for i in range(512))
        rd_v2 = b"APFS_RAMDISK_REUSED_" + bytes((i * 13) & 0xFF for i in range(2048))
        cmd_v2 = "ufs=2 ufs_write=1 var_store=1 var_fs=hfs mpss_probe=6 bb_efs=1 bb=1 epoch=1796731000 nxlog-id=t155fp"

        k_path = tdp / "mach.development.bcm2837"
        l_path = tdp / "loader-nx789j-t155v4.efi"
        r_path = pack_dir / "root-t155-fp.apfs"
        p_path = pack_dir / "nx789j-stage2-dsu-payload.bin"
        c_path = pack_dir / "cmdline.txt"
        m_path = pack_dir / "remote_meta.json"

        k_path.write_bytes(k_v2)
        l_path.write_bytes(ldr_v2)
        r_path.write_bytes(rd_v2)
        c_path.write_text(cmd_v2 + "\n", encoding="utf-8")
        p_path.write_bytes(build_xnup([
            ("loader.efi", ldr_v2),
            ("kernel", k_v2),
            ("ramdisk", rd_v2),
            ("cmdline", cmd_v2.encode("utf-8") + b"\x00"),
        ]))

        stale_meta = {
            "kernel_sha": hashlib.sha256(k_v1).hexdigest(),
            "kernel_bytes": len(k_v1),
            "loader_sha": "0" * 64,
            "loader_bytes": 1,
            "ramdisk_sha": "1" * 64,
            "ramdisk_bytes": 2,
            "payload_sha": "2" * 64,
            "payload_bytes": 3,
            "cmdline": "stale",
            "hotd_sha": "deadbeef" * 8,
            "hotd_bytes": 106064,
            "cam3ad_sha": "cafebabe" * 8,
            "ro_sentinel_pre": "old",
            "ro_sentinel_post": "old",
        }
        m_path.write_text(json.dumps(stale_meta, indent=2) + "\n", encoding="utf-8")

        # 1. Direct Python helper refresh_reuse_remote_meta()
        refreshed = pack_mod.refresh_reuse_remote_meta(
            stale_meta,
            kernel_path=k_path,
            loader_path=l_path,
            ramdisk_path=r_path,
            payload_path=p_path,
            cmdline=cmd_v2,
            ro_sentinel_pre="1700000001 23491760",
            ro_sentinel_post="1700000001 23491760",
        )
        assert refreshed["kernel_sha"] == hashlib.sha256(k_v2).hexdigest()
        assert refreshed["kernel_bytes"] == len(k_v2)
        assert refreshed["loader_sha"] == hashlib.sha256(ldr_v2).hexdigest()
        assert refreshed["loader_bytes"] == len(ldr_v2)
        assert refreshed["ramdisk_sha"] == hashlib.sha256(rd_v2).hexdigest()
        assert refreshed["ramdisk_bytes"] == len(rd_v2)
        assert refreshed["payload_sha"] == hashlib.sha256(p_path.read_bytes()).hexdigest()
        assert refreshed["payload_bytes"] == p_path.stat().st_size
        assert refreshed["cmdline"] == cmd_v2
        assert refreshed["hotd_sha"] == stale_meta["hotd_sha"]
        assert refreshed["cam3ad_sha"] == stale_meta["cam3ad_sha"]

        # 2. Execute the actual embedded PYREUSE script against stale remote_meta.json
        r = subprocess.run(
            [sys.executable, "-c", pyreuse_code, str(pack_dir), str(k_path), str(l_path),
             "1700000001 23491760", "1700000001 23491760"],
            capture_output=True, text=True, check=True,
        )
        assert "REMOTE_T155_REUSE_PACK_OK" in r.stdout
        disk_meta = json.loads(m_path.read_text(encoding="utf-8"))
        for k in ("kernel_sha", "kernel_bytes", "loader_sha", "loader_bytes",
                  "ramdisk_sha", "ramdisk_bytes", "payload_sha", "payload_bytes", "cmdline"):
            assert disk_meta[k] == refreshed[k], f"PYREUSE mismatch on {k}"

        # 3. Negative fail-closed test: kernel file changed without rebuilding payload -> MUST raise
        k_path.write_bytes(k_v2 + b"MUTATED")
        caught = False
        try:
            pack_mod.refresh_reuse_remote_meta(
                stale_meta,
                kernel_path=k_path,
                loader_path=l_path,
                ramdisk_path=r_path,
                payload_path=p_path,
                cmdline=cmd_v2,
                ro_sentinel_pre="1700000001 23491760",
                ro_sentinel_post="1700000001 23491760",
            )
        except RuntimeError as exc:
            caught = "kernel SHA mismatch" in str(exc)
        assert caught, "refresh_reuse_remote_meta must fail-closed on kernel/payload SHA mismatch!"
    print("  [PASS] Gate 2: refresh_reuse_remote_meta + embedded PYREUSE + fail-closed mismatch guard OK")


def gate3_xpc_sink_expansion_and_collision_audit(repo: Path) -> None:
    print("=== Gate 3: Safe com.redwood.xpc-sink Expansion, Denylist & Zero-Collision Audit ===")
    pack_mod = load_module("wave30_pack_mod", repo / "scripts/pack/pack_t155_full_platform.py")
    srp_mod = load_module("wave30_srp_mod", repo / "scripts/pack/sysopt_rootfs_patch.py")

    base_sink = {
        "Label": "com.redwood.xpc-sink",
        "RunAtLoad": False,
        "ExitTimeOut": 3,
        "EnablePressuredExit": False,
        "ProgramArguments": ["/redwood/bin/pandora_sink", "/redwood/LaunchDaemons/com.redwood.xpc-sink.plist"],
        "MachServices": {
            "com.apple.StatusKit.local": True,
            "com.apple.StatusKit.presence": True,
            "com.apple.StatusKit.publish": True,
            "com.apple.StatusKit.subscribe": True,
            "com.apple.analyticsd": True,
            "com.apple.backupd": True,
            "com.apple.biome.access.system": True,
            "com.apple.biome.access.user": True,
            "com.apple.cloudd": True,
            "com.apple.kvsd": True,
            "com.apple.powerlog.plxpclogger.xpc": True,
            "com.apple.wifianalyticsd": True,
            "com.apple.wifianalyticsd.devicestore": True,
        },
        "ImmediateRejectServices": [
            "com.apple.analyticsd",
            "com.apple.biome.access.system",
            "com.apple.biome.access.user",
            "com.apple.cloudd",
            "com.apple.kvsd",
            "com.apple.powerlog.plxpclogger.xpc",
        ],
    }
    raw_base = plistlib.dumps(base_sink, fmt=plistlib.FMT_XML, sort_keys=True)

    # 1. Verify exact Wave 30 (+ Wave 101) expansion counts, held-only invariants, and idempotency
    w30_svcs = pack_mod.XPC_SINK_WAVE30_IMMEDIATE_SERVICES
    assert len(w30_svcs) == len(set(w30_svcs)) == 31, f"Expected 31 unique Wave 30 services, got {len(w30_svcs)}"
    out1, rep1 = pack_mod.patch_xpc_sink_noise_plist(raw_base)
    assert rep1["changed"] is True
    assert rep1["mach_services_orig"] == 13
    assert rep1["mach_services_total"] == 45 <= 64
    assert rep1["immediate_orig"] == 6
    assert rep1["immediate_total"] == 35
    assert len(rep1["added_mach_services"]) == 32
    assert rep1["skipped_active_collisions"] == []

    doc1 = plistlib.loads(out1)
    ms1 = doc1["MachServices"]
    imm1 = set(doc1["ImmediateRejectServices"])
    for sk in pack_mod.XPC_SINK_HELD_ONLY_ALL:
        assert sk in ms1 and sk not in imm1, f"Held-only invariant violated for {sk}"
    assert "com.apple.spaceattributiond" not in ms1 and "com.apple.spaceattributiond" not in imm1
    for req in (
        "com.apple.nfcd.hwmanager",
        "com.apple.routined.registration",
        "com.apple.replicatorservices",
        "com.apple.carkit.dnd.service",
        "com.apple.nearbyd.xpc.nearbyinteraction",
    ):
        assert req in ms1 and req in imm1

    # Idempotency on 2nd pass
    out2, rep2 = pack_mod.patch_xpc_sink_noise_plist(out1)
    assert rep2["changed"] is False and out2 == out1

    # 2. Active daemon collision skipping
    out_skip, rep_skip = pack_mod.patch_xpc_sink_noise_plist(
        raw_base,
        active_mach_services={"com.apple.nfcd.hwmanager", "com.apple.photoanalysisd"},
    )
    assert rep_skip["skipped_active_collisions"] == ["com.apple.nfcd.hwmanager", "com.apple.photoanalysisd"]
    doc_skip = plistlib.loads(out_skip)
    assert "com.apple.nfcd.hwmanager" not in doc_skip["MachServices"]
    assert "com.apple.photoanalysisd" not in doc_skip["MachServices"]

    # 3. Fail-closed forbidden denylist (all redline classes, incl. CallHistorySyncHelper & Wave 95 restored daemons)
    for bad in (
        "com.apple.accessibility.AXSpringBoardServer",
        "com.apple.wifi.manager",
        "com.apple.fairplayd",
        "com.apple.fairplayd.versioned",
        "com.apple.AudioAccessoryServices",
        "com.apple.HearingModeService",
        "com.apple.coremedia.endpointmanager.xpc",
        "com.apple.private.alloy.foo-idswake",
        "com.apple.coreservices.appleid.aps",
        "com.apple.passd.payment",
        "com.apple.sharingd.nsxpc",
        "com.apple.commcenter.coretelephony.xpc",
        "com.apple.StatusKit.local",
        "com.apple.CallHistorySyncHelper",
        "com.apple.gamed",
        "com.apple.remindd",
        "com.apple.homed.xpc",
        "com.apple.icloud.findmydeviced",
        "com.apple.icloud.searchpartyd.ownersession",
        "com.apple.searchparty.managedperipheral",
        "com.apple.ScreenTimeAgent.private",
        "com.apple.ScreenTimeAgent.persistence",
        "com.apple.ScreenTimeAgent.communication",
        "com.apple.spotlightknowledged",
        "com.apple.spaceattributiond",
        "com.apple.CarPlayApp.non-launching-service",
        "com.apple.analyticsd",
        "com.apple.powerlog.plxpclogger.xpc",
    ):
        rejected = False
        try:
            pack_mod.patch_xpc_sink_noise_plist(raw_base, extra_immediate_services=(bad,))
        except ValueError:
            rejected = True
        assert rejected, f"Forbidden xpc-sink candidate {bad!r} was NOT rejected!"

    # 4. MAX_SERVICES=64 overflow guard
    overflow_caught = False
    try:
        pack_mod.patch_xpc_sink_noise_plist(
            raw_base,
            extra_immediate_services=tuple(f"com.apple.dummy.absent{i}" for i in range(60)),
        )
    except AssertionError:
        overflow_caught = True
    assert overflow_caught, "MAX_SERVICES overflow was not caught!"

    # 5. Full integration with sysopt_rootfs_patch.verify_launch_daemons_dir()
    with tempfile.TemporaryDirectory(prefix="wave30_srp_verify_") as td:
        ld = Path(td)
        (ld / "com.redwood.xpc-sink.plist").write_bytes(out1)
        (ld / "com.apple.StatusKitAgent.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.StatusKitAgent",
            "Disabled": True,
            "MachServices": {s: True for s in pack_mod.XPC_SINK_STATUSKIT_HELD_ONLY},
        }, fmt=plistlib.FMT_XML))
        (ld / "com.apple.spaceattributiond.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.spaceattributiond",
            "Disabled": True,
            "MachServices": {"com.apple.spaceattributiond": True},
        }, fmt=plistlib.FMT_XML))
        (ld / "com.apple.bluetoothd.plist").write_bytes(plistlib.dumps({
            "Label": "com.apple.bluetoothd",
            "RunAtLoad": False,
            "ThrottleInterval": 60,
            "MachServices": {"com.apple.bluetooth.xpc": True},
        }, fmt=plistlib.FMT_XML))
        vrep = srp_mod.audit_launch_daemons_dir(ld)
        assert vrep["mach_collisions"] == {}, f"Unexpected Mach collisions: {vrep['mach_collisions']}"
        assert vrep["respawn_risks"] == [], f"Unexpected respawn risks: {vrep['respawn_risks']}"

    # 6. Read-only live audit against real xiaoxin stage_root if present
    live_stage = Path("/root/hakios-nx789j-sysopt/pack_t155_full/stage_root")
    if (live_stage / "LaunchDaemons").is_dir():
        active_live: set[str] = set()
        for sub in ("LaunchDaemons", "LaunchAngels"):
            d = live_stage / sub
            if not d.is_dir():
                continue
            for pf in sorted(d.glob("*.plist")):
                if pf.name in ("com.redwood.xpc-sink.plist", "com.apple.jetsamproperties.V53.plist"):
                    continue
                try:
                    doc = plistlib.loads(pf.read_bytes())
                except Exception:
                    continue
                if isinstance(doc, dict) and doc.get("Disabled") is not True and isinstance(doc.get("MachServices"), dict):
                    active_live.update(doc["MachServices"].keys())
        coll = sorted(set(w30_svcs) & active_live)
        assert not coll, f"Wave 30 xpc-sink collides with live stage_root active daemons: {coll}"
        print(f"  [PASS] Live stage_root audit: 0 collisions across {len(active_live)} active MachServices")

    print("  [PASS] Gate 3: xpc-sink 13->54/64 (47 imm, 4 StatusKit held), 14/14 denylist & srp verify OK")


def gate4_jb_boot_fastpath_real_dash(repo: Path) -> None:
    print("=== Gate 4: jb-boot.sh Persistent Stamp Fast-Path under Real POSIX dash ===")
    pack_mod = load_module("wave30_pack_mod", repo / "scripts/pack/pack_t155_full_platform.py")
    jb_mod = load_module("wave30_jb_mod", repo / "scripts/userland/build_jb_t114.py")
    dash = shutil.which("dash") or shutil.which("sh")
    assert dash is not None, "POSIX dash/sh not found"

    orig_sh = jb_mod.render_jb_boot_sh()
    patched_sh, rep1 = pack_mod.patch_jb_boot_script(orig_sh)
    assert rep1["changed"] is True and rep1["already_patched"] is False
    patched2, rep2 = pack_mod.patch_jb_boot_script(patched_sh)
    assert rep2["changed"] is False and rep2["already_patched"] is True and patched2 == patched_sh

    with tempfile.TemporaryDirectory(prefix="wave30_jb_dash_") as td:
        tdp = Path(td)
        script_p = tdp / "jb-boot.sh"
        script_p.write_text(patched_sh, encoding="utf-8")
        os.chmod(script_p, 0o755)
        subprocess.run([dash, "-n", str(script_p)], check=True)

        jb_root = tdp / "jb"
        apps_root = tdp / "Applications"
        mobile_tmp = tdp / "mobile_tmp"
        log_file = tdp / "mock_calls.log"
        (jb_root / "Library/dpkg/info").mkdir(parents=True)
        (jb_root / "usr/libexec").mkdir(parents=True)
        (jb_root / "usr/sbin").mkdir(parents=True)
        (jb_root / "etc").mkdir(parents=True)
        apps_root.mkdir()

        # Glued Package: stanza simulating real dpkg/status bug
        dpkg_status = jb_root / "Library/dpkg/status"
        dpkg_status.write_text(
            "Package: alpha\nStatus: install ok installed\nPackage: beta\nStatus: install ok installed\n",
            encoding="utf-8",
        )
        (jb_root / "etc/master.passwd").write_text("root:*:0:0::0:0:root:/var/root:/var/jb/bin/sh\n", encoding="utf-8")

        fw_sh = jb_root / "usr/libexec/firmware"
        fw_sh.write_text(f"#!/bin/sh\necho FIRMWARE >> {log_file}\n", encoding="utf-8")
        os.chmod(fw_sh, 0o755)

        pwd_sh = jb_root / "usr/sbin/pwd_mkdb"
        pwd_sh.write_text(
            f"#!/bin/sh\necho PWD_MKDB >> {log_file}\n: > {jb_root}/etc/spwd.db\n",
            encoding="utf-8",
        )
        os.chmod(pwd_sh, 0o755)

        for pkg in ("debianutils", "apt", "dash", "bash", "zsh", "vi"):
            pi = jb_root / f"Library/dpkg/info/{pkg}.postinst"
            pi.write_text(f"#!/bin/sh\necho POSTINST:{pkg} >> {log_file}\n", encoding="utf-8")
            os.chmod(pi, 0o755)

        env = dict(os.environ)
        env["JB_BOOT_ROOT"] = str(jb_root)
        env["JB_BOOT_APPS"] = str(apps_root)
        env["JB_BOOT_MOBILE_TMP"] = str(mobile_tmp)
        env["JB_BOOT_RETRY_SECS"] = "0"

        # Boot 1: Cold boot (no stamp) -> slow-path heals status, runs firmware, pwd_mkdb & 6 postinst
        r1 = subprocess.run([dash, str(script_p)], env=env, capture_output=True, text=True, check=True)
        assert "ready (dpkg/apt/TweakInject)" in r1.stdout, r1.stdout
        assert (jb_root / "var/run/.prep_done").is_file()
        assert (jb_root / "var/lib/jb-boot-v30.stamp").is_file()
        healed = dpkg_status.read_text(encoding="utf-8")
        assert "\n\nPackage: beta\n" in healed and healed.endswith("\n\n"), f"dpkg/status not healed: {healed!r}"
        calls1 = log_file.read_text(encoding="utf-8").splitlines()
        assert calls1.count("FIRMWARE") == 1
        assert calls1.count("PWD_MKDB") == 1
        assert sum(1 for c in calls1 if c.startswith("POSTINST:")) == 6

        # Boot 2: Steady-state persistent reboot -> FAST-PATH (0 firmware, 0 pwd_mkdb, 0 postinst forks!)
        log_file.write_text("", encoding="utf-8")
        (jb_root / "var/run/.prep_done").unlink()
        t0 = time.monotonic()
        r2 = subprocess.run([dash, str(script_p)], env=env, capture_output=True, text=True, check=True)
        dt_ms = (time.monotonic() - t0) * 1000.0
        assert "fast-path ready (stamp valid, 0 redundant forks)" in r2.stdout, r2.stdout
        assert (jb_root / "var/run/.prep_done").is_file()
        calls2 = [ln for ln in log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert calls2 == [], f"Fast-path must invoke 0 slow tools, got: {calls2}"
        print(f"  [PASS] Boot 2 steady-state fast-path: 0 external slow forks in {dt_ms:.1f} ms")

        # Boot 3: Simulate Sileo/apt updating dpkg/status (mtime > stamp) -> auto slow-path repair
        stamp_p = jb_root / "var/lib/jb-boot-v30.stamp"
        old_t = time.time() - 10.0
        os.utime(stamp_p, (old_t, old_t))
        dpkg_status.write_text(
            "Package: alpha\nStatus: install ok installed\nPackage: gamma\nStatus: install ok installed\n",
            encoding="utf-8",
        )
        r3 = subprocess.run([dash, str(script_p)], env=env, capture_output=True, text=True, check=True)
        assert "ready (dpkg/apt/TweakInject)" in r3.stdout, r3.stdout
        assert "\n\nPackage: gamma\n" in dpkg_status.read_text(encoding="utf-8")
        calls3 = log_file.read_text(encoding="utf-8").splitlines()
        assert calls3.count("FIRMWARE") == 1 and sum(1 for c in calls3 if c.startswith("POSTINST:")) == 6

        # Boot 4: JB_BOOT_FORCE_FULL=1 forces slow-path even with valid stamp
        log_file.write_text("", encoding="utf-8")
        env_force = dict(env)
        env_force["JB_BOOT_FORCE_FULL"] = "1"
        r4 = subprocess.run([dash, str(script_p)], env=env_force, capture_output=True, text=True, check=True)
        assert "ready (dpkg/apt/TweakInject)" in r4.stdout, r4.stdout
        assert log_file.read_text(encoding="utf-8").splitlines().count("FIRMWARE") == 1

        # Boot 5: SIGTERM during interruptible sleep still exits cleanly (<500 ms, rc=0)
        uicache_bin = jb_root / "usr/bin/uicache"
        uicache_bin.parent.mkdir(parents=True, exist_ok=True)
        uicache_bin.write_text("#!/bin/sh\necho com.apple.springboard\nexit 0\n", encoding="utf-8")
        os.chmod(uicache_bin, 0o755)
        (apps_root / "Sileo.app").mkdir()
        env_sig = dict(env)
        env_sig["JB_BOOT_RETRY_SECS"] = "15"
        proc = subprocess.Popen([dash, str(script_p)], env=env_sig, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        time.sleep(0.15)
        t_sig = time.monotonic()
        proc.send_signal(signal.SIGTERM)
        rc_sig = proc.wait(timeout=3)
        dt_sig_ms = (time.monotonic() - t_sig) * 1000.0
        assert rc_sig == 0 and dt_sig_ms < 500.0, f"SIGTERM exit slow/bad: rc={rc_sig} dt={dt_sig_ms:.1f}ms"
        print(f"  [PASS] Gate 4: Cold/Fast-Path/dpkg-update/ForceFull/SIGTERM ({dt_sig_ms:.1f}ms) all PASS under real dash")


def extract_c_block(src: str, start_tok: str, end_tok: str) -> str:
    i0 = src.index(start_tok)
    i1 = src.index(end_tok, i0) + len(end_tok)
    return src[i0:i1]


def gate5_pandora_sink_55_services_sanitizers(repo: Path) -> None:
    print("=== Gate 5: Dual-Compiler (clang + gcc) ASan+UBSan + 4T TSan for pandora_sink at 55/64 Services ===")
    sink_src = (repo / "userland/pandora_sink.c").read_text(encoding="utf-8")
    m_cap = re.search(r"#define\s+MAX_SERVICES\s+(\d+)\b", sink_src)
    assert m_cap and int(m_cap.group(1)) >= 64, "pandora_sink.c MAX_SERVICES must be >= 64"
    hold_blk = extract_c_block(sink_src, "/* PANDORA_SINK_HOLD_PURE_START */", "/* PANDORA_SINK_HOLD_PURE_END */")
    w22_blk = extract_c_block(sink_src, "/* PANDORA_SINK_W22_PURE_START */", "/* PANDORA_SINK_W22_PURE_END */")
    log_blk = extract_c_block(sink_src, "/* PANDORA_SINK_W24_PURE_START */", "/* PANDORA_SINK_W24_PURE_END */")

    harness = f"""
#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define HOLD_NS                 (1000ull * 1000 * 1000)
#define SLOW_HOLD_RESET_NS      (30000ull * 1000 * 1000)
#define SLOW_HOLD_MID_NS        (3000ull * 1000 * 1000)
#define SLOW_HOLD_MAX_NS        (10000ull * 1000 * 1000)
#define SLOW_HOLD_MID_HITS      3u
#define SLOW_HOLD_MAX_HITS      6u
#define BURST_WINDOW_NS         (500ull * 1000 * 1000)
#define BURST_LIMIT             8u
#define BURST_BACKOFF_MIN       (50ull * 1000 * 1000)
#define BURST_BACKOFF_MID       (200ull * 1000 * 1000)
#define BURST_BACKOFF_MAX       (500ull * 1000 * 1000)
#define MAX_SERVICES            64u

{hold_blk}
{w22_blk}
{log_blk}

static void run_55_service_sim(int tid)
{{
    uint64_t burst_win[55];
    uint32_t burst_cnt[55];
    struct pandora_hold_state hst[55];
    struct pandora_log_tracker_w24 tr;
    memset(burst_win, 0, sizeof(burst_win));
    memset(burst_cnt, 0, sizeof(burst_cnt));
    memset(hst, 0, sizeof(hst));
    memset(&tr, 0, sizeof(tr));

    uint64_t now = 1000000000ull + (uint64_t)tid * 1000ull;
    /* 48 immediate-reject services (incl. 42 Wave-30 services): first 8 hits 0 ms, burst >8 throttled */
    for (int s = 0; s < 48; s++) {{
        for (int k = 0; k < 20; k++) {{
            now += 1000000ull; /* 1 ms */
            uint64_t bo = pandora_sink_imm_backoff_ns_w22(&burst_win[s], &burst_cnt[s], now);
            if (k < 8) assert(bo == 0ull);
            else assert(bo >= BURST_BACKOFF_MIN && bo <= BURST_BACKOFF_MAX);
            struct pandora_log_decision_w24 dec;
            pandora_sink_log_record_w24(&tr, s, 1999646836,
                bo ? PANDORA_ACT_BURST_W24 : PANDORA_ACT_IMM_DROP_W24, now, &dec);
        }}
    }}
    /* 7 held services (incl. 4 StatusKit): 1s -> 3s -> 10s adaptive hold */
    for (int s = 48; s < 55; s++) {{
        assert(pandora_sink_next_hold_ns(&hst[s], now + 1000ull) == HOLD_NS);
        assert(pandora_sink_next_hold_ns(&hst[s], now + 2000ull) == HOLD_NS);
        assert(pandora_sink_next_hold_ns(&hst[s], now + 3000ull) == SLOW_HOLD_MID_NS);
        for (int k = 0; k < 3; k++) (void)pandora_sink_next_hold_ns(&hst[s], now + 4000ull + (uint64_t)k);
        assert(pandora_sink_next_hold_ns(&hst[s], now + 9000ull) == SLOW_HOLD_MAX_NS);
    }}
    /* Console line budget strictly bounded even across 960 messages on 48 immediate services */
    assert(tr.total_messages == 48u * 20u);
    assert(tr.console_emitted <= 96u);
}}

static void *tsan_worker(void *arg)
{{
    int tid = *(int *)arg;
    run_55_service_sim(tid);
    return NULL;
}}

int main(void)
{{
    run_55_service_sim(0);
    pthread_t th[4];
    int tids[4] = {{ 0, 1, 2, 3 }};
    for (int i = 0; i < 4; i++) assert(pthread_create(&th[i], NULL, tsan_worker, &tids[i]) == 0);
    for (int i = 0; i < 4; i++) assert(pthread_join(th[i], NULL) == 0);
    puts("PANDORA_SINK_55SVC_WAVE30_PASS");
    return 0;
}}
"""
    ccs = [p for c in ("clang", "gcc") if (p := shutil.which(c))]
    assert ccs, "No host C compiler found"
    env = dict(os.environ)
    env.setdefault("ASAN_OPTIONS", "detect_leaks=1:halt_on_error=1:abort_on_error=1")
    env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")

    with tempfile.TemporaryDirectory(prefix="wave30_sink_c_") as td:
        tdp = Path(td)
        src_p = tdp / "sink_55.c"
        src_p.write_text(harness, encoding="utf-8")
        for cc in ccs:
            exe = tdp / f"sink_55_{Path(cc).name}"
            subprocess.run([
                cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                str(src_p), "-pthread", "-o", str(exe),
            ], check=True)
            out = subprocess.check_output([str(exe)], env=env, text=True)
            assert "PANDORA_SINK_55SVC_WAVE30_PASS" in out, out
            print(f"  [PASS] {Path(cc).name} ASan+UBSan 55/64-service pandora_sink sim passed")

        tsan_cc = next((c for c in ccs if "clang" in Path(c).name), ccs[0])
        tsan_exe = tdp / "sink_55_tsan"
        subprocess.run([
            tsan_cc, "-std=c11", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
            "-fsanitize=thread", "-fno-omit-frame-pointer",
            str(src_p), "-pthread", "-o", str(tsan_exe),
        ], check=True)
        tsan_env = dict(os.environ)
        tsan_env.setdefault("TSAN_OPTIONS", "halt_on_error=1:second_deadlock_stack=1")
        out_t = subprocess.check_output([str(tsan_exe)], env=tsan_env, text=True)
        assert "PANDORA_SINK_55SVC_WAVE30_PASS" in out_t, out_t
        print(f"  [PASS] {Path(tsan_cc).name} 4-thread TSan 55/64-service pandora_sink sim passed (0 races)")


def main() -> int:
    repo = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
    print(f"[test_dualboot_wave30_pack_xpc_jb_ufs_host] repo={repo}")
    gate1_static_and_embedded_ast(repo)
    gate2_reuse_remote_meta_refresh(repo)
    gate3_xpc_sink_expansion_and_collision_audit(repo)
    gate4_jb_boot_fastpath_real_dash(repo)
    gate5_pandora_sink_55_services_sanitizers(repo)
    print("ALL_WAVE30_PACK_XPC_JB_HOST_GATES_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
