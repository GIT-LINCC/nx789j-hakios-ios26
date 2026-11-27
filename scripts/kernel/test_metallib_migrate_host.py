#!/usr/bin/env python3
"""Host verification & APFS end-to-end tests for Step 28C (trial-114) metallib migration:
  1. Static & LF (CR=0) redline audit on metallib_migrate_t114.py & userland/init.c fw_binds[] guard.
  2. Live 122-entry inventory, MTLB magic, 0 overlap, 0 system-zh.manifest collision, 882/882 non-metallib
     parity, and 110 unshadowed system-zh entries (53 CoreImage/*.scube + 20 zh_CN/zh-Hans.lproj).
  3. End-to-end ramdisk slimming (prune_ramdisk_metallibs) + mkapfs.py -z + check-image.sh + apfs-tool stat,
     proving >= 48 MiB freed in vendor_boot.img and zero leftover .metallib in ramdisk.
  4. End-to-end system-zh staging (apply_to_system_zh_manifest + stage_into_sysroot) + idempotency +
     mkapfs.py -z + check-image.sh + apfs-tool stat on all 122 migrated metallibs & CoreImage/*.scube.
  5. Faithful simulation of NativeBridgeMetalFrontend.mm resolveCachedMetallibPath() across direct,
     /redwood/metallib-cache fallback, and /System/Cryptexes/OS fallback paths for all 122 entries.

Runs cleanly on Linux/WSL host in /tmp with ZERO writes to repo, /mnt/l, or physical device.
"""
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_WIN = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_WIN / "scripts/pack"))

import metallib_migrate_t114 as mm  # noqa: E402

BASE = Path("/root/hakios-nx789j")
REPO_UP = BASE / "repo"
MKAPFS = REPO_UP / "userland/tools/apfs/mkapfs.py"
CHECK_IMAGE = REPO_UP / "userland/tools/apfs/check-image.sh"
APFS_TOOL = REPO_UP / "userland/apfs-work/apfs-tool"
IOS_ROOTFS = REPO_UP / "ios26pro/rootfs"
ZH_WORK = BASE / "tmp_test/ios26pro_zh"
STAGE_T71 = BASE / "tmp_test/stage2_trial71_root"
STAGE_T113 = BASE / "tmp_test/stage2_trial113_root"
OLD_RAMDISK = Path("/mnt/l/hakios-artifacts/nx789j/stage2/trial-113-input/root-trial113.apfs")
OLD_PAYLOAD = Path("/mnt/l/hakios-artifacts/nx789j/stage2/trial-113-input/nx789j-stage2-dsu-payload.bin")


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def test_static_and_init_guard():
    for p in (
        REPO_WIN / "scripts/pack/metallib_migrate_t114.py",
        REPO_WIN / "scripts/kernel/test_metallib_migrate_host.py",
    ):
        raw = p.read_bytes()
        assert b"\r" not in raw, f"CR found in {p}"

    # Verify userland/init.c safely skips missing /frameworks/* bind mounts without error
    init_c = (REPO_WIN / "userland/init.c").read_text(encoding="utf-8")
    assert "if (stat(from, &fw_st) == 0)" in init_c, "init.c missing stat(from) guard on fw_binds[]"
    init_fws = re.findall(r'\{\s*"/frameworks/([^"]+)",\s*"/([^"]+)"\s*\}', init_c)
    assert len(init_fws) == mm.EXPECTED_FW_DIRS, f"init.c fw_binds count mismatch: {len(init_fws)}"
    for name, dst in init_fws:
        assert mm.FRAMEWORK_OVERLAY_MAP.get(name) == dst, (
            f"FRAMEWORK_OVERLAY_MAP mismatch for {name}: {mm.FRAMEWORK_OVERLAY_MAP.get(name)} != {dst}"
        )
    print(f"[PASS] Static & init.c fw_binds[] guard check (CR=0, {len(init_fws)}/35 exact 1-to-1 map)")


def test_live_inventory_and_parity():
    entries = mm.collect_migrated_metallibs(STAGE_T71, strict_counts=True)
    digest = mm.compute_migration_digest(entries)
    assert len(entries) == 122
    assert sum(1 for e in entries if e.kind == "reg") == 116
    assert sum(1 for e in entries if e.kind == "lnk") == 6
    assert sum(1 for e in entries if e.origin == "frameworks") == 52
    assert sum(1 for e in entries if e.origin == "metallib-cache") == 70

    # Parity check against STAGE_T113 if present (must have identical digest!)
    if STAGE_T113.is_dir():
        entries_113 = mm.collect_migrated_metallibs(STAGE_T113, strict_counts=True)
        assert mm.compute_migration_digest(entries_113) == digest, "stage2_trial71 vs stage2_trial113 metallib drift!"

    # Verify ZERO collisions with existing system-zh.manifest & 100% parity on non-metallib framework files
    zh_man_path = ZH_WORK / "system-zh.manifest"
    zh_meta = {}
    zh_chosen = set()
    for ln in zh_man_path.read_text(errors="replace").splitlines():
        parts = ln.split("\t")
        if len(parts) >= 4:
            mode = int(parts[0], 8)
            zh_meta[parts[3]] = (mode, int(parts[1]), int(parts[2]), parts[4] if len(parts) > 4 else "", 0)
            zh_chosen.add(parts[3])

    collisions = [e.dst_rel for e in entries if e.dst_rel in zh_chosen]
    assert not collisions, f"Unexpected collisions with system-zh.manifest: {collisions[:5]}"

    # Check every non-metallib file in STAGE_T71/frameworks/ exists identically in system-zh.manifest
    nonml_checked = 0
    for fw_name, sys_base in mm.FRAMEWORK_OVERLAY_MAP.items():
        fdir = STAGE_T71 / "frameworks" / fw_name
        for rdir, _, files in os.walk(fdir):
            for fn in files:
                if fn.endswith(".metallib"):
                    continue
                fp = Path(rdir) / fn
                sub = fp.relative_to(fdir).as_posix()
                sys_rel = f"{sys_base}/{sub}"
                assert sys_rel in zh_chosen, f"Non-metallib file in frameworks/ missing from system-zh: {sys_rel}"
                if not fp.is_symlink():
                    ref = IOS_ROOTFS / sys_rel
                    if not ref.is_file():
                        ref = ZH_WORK / "delta_rootfs" / sys_rel
                    assert ref.is_file(), f"Missing reference file on disk: {sys_rel}"
                    assert sha256_file(fp) == sha256_file(ref), f"Content diff on non-metallib {sys_rel}"
                nonml_checked += 1
    assert nonml_checked >= 880, f"Unexpectedly few non-metallib files checked: {nonml_checked}"

    # Verify CoreImage/*.scube and Simplified Chinese lproj unshadowing
    sh = mm.audit_shadowed_entries(STAGE_T71, zh_man_path)
    assert sh["shadowed_scubes"] == 53, f"Expected 53 shadowed CoreImage .scube, got {sh['shadowed_scubes']}"
    assert sh["shadowed_zh_lproj"] == 20, f"Expected 20 shadowed zh lproj, got {sh['shadowed_zh_lproj']}"
    assert sh["shadowed_total"] == 109, f"Expected 109 shadowed entries vs STAGE_T71, got {sh['shadowed_total']}"
    if STAGE_T113.is_dir():
        sh113 = mm.audit_shadowed_entries(STAGE_T113, zh_man_path)
        assert sh113["shadowed_total"] == 110, (
            f"Expected 110 shadowed entries vs STAGE_T113 (+1 instrumented.rtlib), got {sh113['shadowed_total']}"
        )

    # Verify idempotent merge into (zh_meta, zh_chosen)
    stats1 = mm.apply_to_system_zh_manifest(zh_meta, zh_chosen, entries)
    assert stats1["added_reg"] == 116 and stats1["added_lnk"] == 6 and stats1["added_dirs"] > 0
    prev_chosen = set(zh_chosen)
    stats2 = mm.apply_to_system_zh_manifest(zh_meta, zh_chosen, entries)
    assert stats2["added_reg"] == 0 and stats2["added_lnk"] == 0 and stats2["added_dirs"] == 0
    assert not (prev_chosen - zh_chosen), "Idempotency check lost paths!"
    for spot in mm.SPOT_CHECK_METALLIBS:
        assert spot.lstrip("/") in zh_chosen, f"Spot-check metallib missing from merged chosen: {spot}"

    print(
        f"[PASS] Live 122-entry inventory & parity (digest={digest[:16]}..., "
        f"non-metallib={nonml_checked}/{nonml_checked} identical, "
        f"unshadowed={sh['shadowed_total']} incl. 53 CoreImage .scube & 20 zh lproj, idempotent)"
    )
    return entries


def test_end_to_end_apfs_and_lookup(entries):
    with tempfile.TemporaryDirectory(prefix="nx789j_metallib_t114_") as td:
        tmp = Path(td)

        # ---- Test A: Ramdisk slimming + mkapfs.py -z + check-image.sh + apfs-tool ----
        src_stage = STAGE_T113 if STAGE_T113.is_dir() else STAGE_T71
        slim_stage = tmp / "stage2_slim"
        subprocess.run(["cp", "-al", str(src_stage), str(slim_stage)], check=True)
        pruned = mm.prune_ramdisk_metallibs(slim_stage)
        assert pruned["removed_files"] >= 1000, f"Too few removed ramdisk files: {pruned}"
        assert pruned["removed_bytes"] > 130_000_000, f"Too few removed raw bytes: {pruned}"

        # Ensure critical non-metallib ramdisk payloads remain untouched
        assert (slim_stage / "LaunchDaemons/com.apple.SpringBoard.plist").is_file()
        assert (slim_stage / "lib/RedwoodMetal.bundle/RedwoodMetal").is_file()
        if src_stage == STAGE_T113:
            assert len(list((slim_stage / "lib/CMCaptureResources/V53").glob("*.plist"))) == 19
            assert (slim_stage / "LaunchAngels/com.apple.PosterBoard.plist").is_file()

        slim_apfs = tmp / "root-t114-test.apfs"
        subprocess.run(
            [sys.executable, str(MKAPFS), "-z", "--plain", "fw", "-o", str(slim_apfs), f"redwood={slim_stage}"],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [str(CHECK_IMAGE), str(slim_apfs), f"redwood={slim_stage}"],
            check=True,
            capture_output=True,
        )

        # Verify via apfs-tool stat inside packed APFS image
        r_fw = subprocess.run([str(APFS_TOOL), "stat", str(slim_apfs), "/frameworks"], capture_output=True, text=True)
        assert r_fw.returncode != 0, "/frameworks unexpectedly exists in slim ramdisk APFS!"
        r_mc = subprocess.run(
            [str(APFS_TOOL), "stat", str(slim_apfs), "/metallib-cache/System/Library"],
            capture_output=True, text=True,
        )
        assert r_mc.returncode == 0, f"apfs-tool stat failed for /metallib-cache/System/Library: {r_mc.stderr}"
        assert "/System/Library" in r_mc.stdout, f"Unexpected symlink stat output: {r_mc.stdout}"

        slim_sz = slim_apfs.stat().st_size
        saved_msg = f"slim_ramdisk={slim_sz:,} B ({slim_sz/1048576:.2f} MiB)"
        if OLD_RAMDISK.is_file() and OLD_PAYLOAD.is_file() and src_stage == STAGE_T113:
            saved = OLD_RAMDISK.stat().st_size - slim_sz
            est_payload = OLD_PAYLOAD.stat().st_size - saved
            assert saved >= 48 * 1024 * 1024, f"Expected >= 48 MiB ramdisk savings, got {saved/1048576:.2f} MiB"
            assert est_payload < 46_000_000, f"Unexpected estimated payload size: {est_payload}"
            saved_msg += (
                f", freed={saved:,} B ({saved/1048576:.2f} MiB), "
                f"est_payload={est_payload:,} B (headroom={(95_900_000 - est_payload)/1048576:.2f} MiB)"
            )
        print(f"[PASS] Ramdisk slimming + mkapfs -z + check-image.sh ({saved_msg})")

        # ---- Test B: system-zh staging + manifest + mkapfs.py -z + check-image.sh + apfs-tool ----
        sysroot = tmp / "sysroot_test"
        sysroot.mkdir()
        # Seed a real unshadowed CoreImage .scube & zh_CN.lproj marker to prove coexistence
        scube_rel = "System/Library/Frameworks/CoreImage.framework/CIPhotoEffect3DVivid.scube"
        zh_rel = "System/Library/Frameworks/CoreImage.framework/zh_CN.lproj"
        (sysroot / scube_rel).parent.mkdir(parents=True, exist_ok=True)
        (sysroot / scube_rel).write_bytes(b"SCUBE_TEST_DATA")
        (sysroot / zh_rel).mkdir(parents=True, exist_ok=True)

        meta = {
            "System": (stat.S_IFDIR | 0o755, 0, 0, "", 0),
            "System/Library": (stat.S_IFDIR | 0o755, 0, 0, "", 0),
            "System/Library/Frameworks": (stat.S_IFDIR | 0o755, 0, 0, "", 0),
            "System/Library/Frameworks/CoreImage.framework": (stat.S_IFDIR | 0o755, 0, 0, "", 0),
            scube_rel: (stat.S_IFREG | 0o644, 0, 0, "", 15),
            zh_rel: (stat.S_IFDIR | 0o755, 0, 0, "", 0),
        }
        chosen = set(meta.keys())
        mm.apply_to_system_zh_manifest(meta, chosen, entries)
        staged = mm.stage_into_sysroot(sysroot, entries)
        assert staged["reg_staged"] == 116 and staged["lnk_staged"] == 6

        man_file = tmp / "test-system-zh.manifest"
        with man_file.open("w", encoding="utf-8") as mf:
            for path in sorted(chosen):
                mode, uid, gid, target, _ = meta[path]
                mf.write(f"{mode:o}\t{uid}\t{gid}\t{path}\t{target if stat.S_ISLNK(mode) else ''}\n")

        sys_apfs = tmp / "sysroot-t114-test.apfs"
        subprocess.run(
            [sys.executable, str(MKAPFS), "-z", "-o", str(sys_apfs), f"System={sysroot},manifest={man_file}"],
            check=True,
            capture_output=True,
        )
        subprocess.run(
            [str(CHECK_IMAGE), str(sys_apfs), f"System={sysroot},manifest={man_file}"],
            check=True,
            capture_output=True,
        )

        # Verify ALL 122 migrated metallibs + unshadowed CoreImage .scube & zh_CN.lproj exist via apfs-tool stat
        for check_path in list(mm.SPOT_CHECK_METALLIBS) + ["/" + scube_rel, "/" + zh_rel]:
            r = subprocess.run([str(APFS_TOOL), "stat", str(sys_apfs), check_path], capture_output=True, text=True)
            assert r.returncode == 0, f"apfs-tool stat FAILED for {check_path}: {r.stderr}"
        # Also verify every single one of the 122 entries via apfs-tool
        for e in entries:
            r = subprocess.run([str(APFS_TOOL), "stat", str(sys_apfs), "/" + e.dst_rel], capture_output=True, text=True)
            assert r.returncode == 0, f"apfs-tool stat FAILED for /{e.dst_rel}: {r.stderr}"

        sys_apfs_sz = sys_apfs.stat().st_size
        assert sys_apfs_sz < 32 * 1024 * 1024, f"Unexpectedly large compressed metallib APFS: {sys_apfs_sz}"
        projected_zh = 5_562_384_384 + sys_apfs_sz
        assert projected_zh < int(5.8 * (1 << 30)), f"Projected system-zh.apfs exceeds 5.8 GiB: {projected_zh}"
        print(
            f"[PASS] system-zh staging + mkapfs -z + check-image.sh + 122/122 apfs-tool stat "
            f"(metallib APFS-z={sys_apfs_sz:,} B / {sys_apfs_sz/1048576:.2f} MiB, "
            f"projected system-zh={projected_zh/(1024**3):.3f} GiB < 5.800 GiB)"
        )

        # ---- Test C: NativeBridgeMetalFrontend.mm resolveCachedMetallibPath() 3-mode simulation ----
        def file_has_mtlb(p: Path) -> bool:
            if not p.is_file():
                return False
            return p.read_bytes()[:4] == b"MTLB"

        # Build simulated root containing sysroot + /redwood/metallib-cache/System/Library -> sysroot/System/Library
        sim_mc_lib = tmp / "sim_redwood/metallib-cache/System/Library"
        sim_mc_lib.parent.mkdir(parents=True, exist_ok=True)
        sim_mc_lib.symlink_to(sysroot / "System/Library")

        def resolve_sim(ios_path: str) -> Path:
            # Mode 1: direct path in system-zh.apfs
            direct = sysroot / ios_path.lstrip("/")
            if file_has_mtlb(direct):
                return direct
            # Mode 2/3: strip Cryptex prefixes and check /redwood/metallib-cache/<rel>
            rel = ios_path
            for pref in ("/private/preboot/Cryptexes/OS", "/System/Cryptexes/OS", "/private/preboot"):
                if rel.startswith(pref):
                    rel = rel[len(pref):]
                    break
            cand = tmp / "sim_redwood/metallib-cache" / rel.lstrip("/")
            assert file_has_mtlb(cand), f"Failed fallback lookup for {ios_path} -> {cand}"
            return cand

        for e in entries:
            ios_p = "/" + e.dst_rel
            # 1. Direct canonical lookup
            r1 = resolve_sim(ios_p)
            assert file_has_mtlb(r1)
            # 2. Direct /redwood/metallib-cache lookup
            r2 = tmp / "sim_redwood/metallib-cache" / e.dst_rel
            assert file_has_mtlb(r2)
            # 3. Cryptex prefix-stripped lookup
            r3 = resolve_sim("/System/Cryptexes/OS" + ios_p)
            assert file_has_mtlb(r3)
            # All 3 paths must resolve to the exact same underlying MTLB file
            assert r1.resolve() == r2.resolve() == r3.resolve()

        print("[PASS] AdrenoMetal resolveCachedMetallibPath() 3-mode lookup simulation (122/122 x 3 = 366/366 MTLB OK)")


def main() -> int:
    test_static_and_init_guard()
    entries = test_live_inventory_and_parity()
    test_end_to_end_apfs_and_lookup(entries)
    print("ALL_METALLIB_MIGRATE_T114_TESTS_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
